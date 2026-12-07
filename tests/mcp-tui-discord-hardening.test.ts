import { describe, expect, test } from "bun:test";
import { EventEmitter } from "node:events";
import type { ChildProcess, spawn } from "node:child_process";
import { chmodSync, existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { createServer, type Server } from "node:http";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { PassThrough } from "node:stream";
import {
  attachPickerShutdownHandlers,
  cleanupShareResources,
  createShareCleanup,
  createShareShutdown,
  fetchWatchEvents,
  fetchWatchEventsAdaptive,
  formatRedactedShareUrlForLog,
  formatShareCliCommands,
  formatShareMcpOutputLines,
  formatWatchEventLine,
  knockAndWaitForApproval,
  stringifySafeJsonLine,
  WatchResponseTooLargeError,
} from "../src/cli.ts";
import { SharedStreamSession } from "../src/core/stream.ts";
import {
  PeekfeedPublisherMcpServer,
  PublisherConfigError,
  resolveLocalHostConnection,
  servePublisherMcpOverStdio,
} from "../src/mcp/publisher-server.ts";
import {
  buildEndpointUrl,
  createTokenScrubber,
  handleMcpJsonRpcRequest,
  LocalGuestStreamClient,
  MAX_MCP_TOOL_OUTPUT_BYTES,
  MAX_REMOTE_ERROR_BYTES,
  MAX_REMOTE_RESPONSE_BYTES,
  parseProjectedStreamEvent,
  parseStreamStatusSnapshot,
  readBoundedResponseText,
  RemoteHttpStreamClient,
  ResponseTooLargeError,
  serializeBoundedCompactJson,
  serveMcpOverStdio,
  type ReadOnlyStreamClient,
} from "../src/mcp/server.ts";
import { scrubSecretsAndPii } from "../src/security/scrubber.ts";
import { DEFAULT_HOST_FILE } from "../src/server/host-meta.ts";
import { PeekfeedSidecarServer } from "../src/server/http.ts";
import { PeekfeedLauncherServer } from "../src/server/launcher.ts";
import { CommandTunnelAdapter, createDiagnosticLogBuffer } from "../src/transport/command.ts";
import type { TransportErrorWithPendingHandle } from "../src/transport/types.ts";
import { HostTerminalTui } from "../src/tui/host-tui.ts";
import {
  canShellQuoteCmd,
  canShellQuotePowerShell,
  deriveDefaultContextUrl,
  formatDiscordShareMessage,
  isCrossShellSafeArg,
  isWindowsDualShellSafeArg,
  renderOpenGraphMetaTags,
  shellQuoteCmd,
  shellQuotePosix,
  shellQuotePowerShell,
  shellQuoteWindows,
} from "../src/web/discord.ts";
import { renderGuestUiHtml } from "../src/web/ui.ts";

const CLI_ENTRY_PATH = resolve(import.meta.dir, "../src/cli.ts");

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
        "/prefix/share/api/stream/search?route=eu1&tenant=alpha&afterSeq=999&limit=200&q=deploy",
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
            id: "evt_7",
            ts: 1_700_000_000_700,
            kind: "goal_update",
            payload: { goal: "Minimal compatible goal" },
            redactions: { count: 0, categories: [] },
          },
        ]);
        const normalizedEvent = result?.structuredContent?.events?.[0] as {
          id?: unknown;
          redactions?: { count?: unknown; categories?: unknown };
        };
        expect(typeof normalizedEvent.id).toBe("string");
        expect((normalizedEvent.id as string).length).toBeGreaterThan(0);
        expect(typeof normalizedEvent.redactions?.count).toBe("number");
        expect(Array.isArray(normalizedEvent.redactions?.categories)).toBe(true);
      }

      // Invalid explicit id or redactions must still be rejected strictly.
      const badMetaCases: unknown[][] = [
        [
          {
            seq: 8,
            id: "",
            ts: 1_700_000_000_800,
            kind: "goal_update",
            payload: { goal: "Empty id" },
          },
        ],
        [
          {
            seq: 9,
            id: "ev-9",
            ts: 1_700_000_000_900,
            kind: "goal_update",
            payload: { goal: "Negative count" },
            redactions: { count: -1, categories: [] },
          },
        ],
        [
          {
            seq: 10,
            id: "ev-10",
            ts: 1_700_000_001_000,
            kind: "goal_update",
            payload: { goal: "Bad redactions" },
            redactions: { count: 0 },
          },
        ],
      ];
      for (const badEvents of badMetaCases) {
        currentEvents = badEvents;
        const badResp = await handleMcpJsonRpcRequest(
          {
            jsonrpc: "2.0",
            id: "bad-meta",
            method: "tools/call",
            params: { name: "peek_recent_events", arguments: {} },
          },
          client,
        );
        expect((badResp?.result as { isError?: boolean })?.isError).toBe(true);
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
      expect(text).not.toContain("\n  ");
      expect(JSON.parse(text)).toEqual(result?.structuredContent);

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

  test("keeps peek_status MCP JSON-RPC output compact and bounded for deep and oversized subagent trees", async () => {
    // 1. Deep 1,500-level nested tree (< 2 MiB wire payload) must serialize compactly without
    // quadratic pretty-print blowup or stack overflow across both RPC and stdio.
    const deepLevels = 1500;
    let nestedChildren: Record<string, unknown>[] = [];
    for (let i = deepLevels - 1; i >= 0; i -= 1) {
      nestedChildren = [
        {
          childId: `d-${i}`,
          parentEventId: "root",
          title: `D${i}`,
          status: "done",
          touchedFiles: [],
          startedAt: 1_700_000_000_000,
          updatedAt: 1_700_000_000_000,
          children: nestedChildren,
        },
      ];
    }
    const deepStatus = {
      ...VALID_STATUS_SNAPSHOT,
      allowedGuestViews: [...VALID_STATUS_SNAPSHOT.allowedGuestViews],
      subagents: nestedChildren,
    };
    const deepWire = serializeBoundedCompactJson(deepStatus, MAX_REMOTE_RESPONSE_BYTES);
    expect(Buffer.byteLength(deepWire, "utf8")).toBeLessThan(512 * 1024);

    const { baseUrl, close } = await startTempServer((req, res) => {
      res.statusCode = 200;
      res.setHeader("Content-Type", "application/json");
      if (req.url?.startsWith("/api/stream/status")) {
        res.end(deepWire);
        return;
      }
      res.statusCode = 404;
      res.end("{}");
    });

    try {
      const client = new RemoteHttpStreamClient(baseUrl, "DUMMY_DEEP_TOKEN");
      const resp = await handleMcpJsonRpcRequest(
        {
          jsonrpc: "2.0",
          id: "deep-1500",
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
      const compactText = result?.content?.[0]?.text ?? "";
      expect(compactText).not.toContain("\n  ");
      // Compact output stays linear (< 512 KiB) instead of ~25+ MiB with 2-space indentation.
      expect(Buffer.byteLength(compactText, "utf8")).toBeLessThan(512 * 1024);

      let depthCount = 0;
      let cursor = result?.structuredContent?.subagents?.[0];
      while (cursor) {
        depthCount += 1;
        cursor = (cursor.children as Array<Record<string, unknown>>)[0];
      }
      expect(depthCount).toBe(deepLevels);

      // Verify full stdio framing path also handles the 1,500-deep tree cleanly.
      const input = new PassThrough();
      const output = new PassThrough();
      let stdioOut = "";
      output.on("data", (chunk) => {
        stdioOut += chunk.toString("utf8");
      });
      const handle = serveMcpOverStdio(client, input, output);
      input.write(
        `${JSON.stringify({
          jsonrpc: "2.0",
          id: "stdio-deep",
          method: "tools/call",
          params: { name: "peek_status", arguments: {} },
        })}\n`,
      );
      await new Promise((r) => setTimeout(r, 120));
      handle.close();
      const stdioResp = JSON.parse(stdioOut.trim()) as {
        id: string;
        result?: { isError?: boolean; content?: Array<{ text: string }> };
      };
      expect(stdioResp.id).toBe("stdio-deep");
      expect(stdioResp.result?.isError).toBe(false);
      expect(Buffer.byteLength(stdioResp.result?.content?.[0]?.text ?? "", "utf8")).toBeLessThan(
        512 * 1024,
      );
    } finally {
      await close();
    }

    // 2. Oversized output exceeding MAX_MCP_TOOL_OUTPUT_BYTES fails closed cleanly with isError: true.
    const oversizedClient: ReadOnlyStreamClient = {
      ...dummyClient,
      getStatus: () => ({
        ...VALID_STATUS_SNAPSHOT,
        allowedGuestViews: [...VALID_STATUS_SNAPSHOT.allowedGuestViews],
        currentGoal: "G".repeat(MAX_MCP_TOOL_OUTPUT_BYTES + 1024),
      }),
    };
    const oversizedResp = await handleMcpJsonRpcRequest(
      {
        jsonrpc: "2.0",
        id: "oversized-status",
        method: "tools/call",
        params: { name: "peek_status", arguments: {} },
      },
      oversizedClient,
    );
    const oversizedResult = oversizedResp?.result as {
      isError?: boolean;
      content?: Array<{ text: string }>;
    };
    expect(oversizedResult?.isError).toBe(true);
    expect(oversizedResult?.content?.[0]?.text).toMatch(/exceeded.*limit/i);
  });

  test("scrubs echoed guest bearer token from successful MCP status, events, diff, and search responses", async () => {
    const token = "DUMMY_ECHOED_GUEST_BEARER_888999";
    const { baseUrl, close } = await startTempServer((req, res) => {
      res.statusCode = 200;
      res.setHeader("Content-Type", "application/json");
      if (req.url?.startsWith("/api/stream/status")) {
        res.end(
          JSON.stringify({
            ...VALID_STATUS_SNAPSHOT,
            title: `Session using ${token}`,
            currentGoal: `Reflected currentGoal Bearer ${token}`,
            activeFiles: [`src/${token}.ts`],
            subagents: [
              {
                childId: `child-${token}`,
                parentEventId: "ev-1",
                title: `Worker ${token}`,
                status: "running",
                touchedFiles: [`lib/${token}.ts`],
                finalSummary: `Done with ${token}`,
                startedAt: 1_700_000_000_000,
                updatedAt: 1_700_000_000_100,
                children: [],
              },
            ],
          }),
        );
        return;
      }
      if (req.url?.startsWith("/api/stream/events") || req.url?.startsWith("/api/stream/search")) {
        res.end(
          JSON.stringify({
            events: [
              {
                seq: 1,
                id: `ev-${token}`,
                ts: 1_700_000_000_100,
                kind: "goal_update",
                payload: { goal: `Reflected goal ${token}` },
                redactions: { count: 0, categories: [] },
              },
              {
                seq: 2,
                id: "ev-2",
                ts: 1_700_000_000_200,
                kind: "chat",
                payload: {
                  role: "assistant",
                  speaker: { name: `Bot ${token}`, kind: "agent" },
                  text: `Echoed ${token} in chat`,
                },
                redactions: { count: 0, categories: [] },
              },
            ],
          }),
        );
        return;
      }
      if (req.url?.startsWith("/api/stream/diff")) {
        res.end(
          JSON.stringify({
            files: [
              {
                filePath: `src/${token}.ts`,
                lastChangeType: "modify",
                touchCount: 1,
                lastUpdatedAt: 1_700_000_000_300,
                lastDiffSummary: `Updated ${token}`,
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
      const calls: Array<[string, Record<string, unknown>]> = [
        ["peek_status", {}],
        ["peek_recent_events", {}],
        ["peek_diff_summary", {}],
        ["peek_search", { query: "Reflected" }],
      ];
      for (const [toolName, args] of calls) {
        const resp = await handleMcpJsonRpcRequest(
          {
            jsonrpc: "2.0",
            id: `scrub-${toolName}`,
            method: "tools/call",
            params: { name: toolName, arguments: args },
          },
          client,
        );
        const result = resp?.result as {
          isError?: boolean;
          content?: Array<{ type: string; text: string }>;
          structuredContent?: unknown;
        };
        expect(result?.isError).toBe(false);
        const contentText = result?.content?.[0]?.text ?? "";
        const structuredText = JSON.stringify(result?.structuredContent);
        expect(contentText).not.toContain(token);
        expect(structuredText).not.toContain(token);
        expect(contentText).toContain("[REDACTED:TOKEN]");
        expect(structuredText).toContain("[REDACTED:TOKEN]");
      }
    } finally {
      await close();
    }
  });
});

describe("CLI admission and watch hardening", () => {
  test("preserves query-routed share URLs across knock, approval polling, watch, and MCP CLI without --token", async () => {
    const seenRequests: Array<{ method: string; url: string }> = [];
    let pollCount = 0;
    const guestId = "guest-q-1";
    const guestToken = "DUMMY_ADMISSION_QUERY_TOKEN_111222";

    const { baseUrl, close } = await startTempServer((req, res) => {
      const url = req.url ?? "";
      seenRequests.push({ method: req.method ?? "GET", url });
      res.setHeader("Content-Type", "application/json");
      const parsed = new URL(url, "http://127.0.0.1");
      if (parsed.searchParams.get("route") !== "eu1") {
        res.statusCode = 400;
        res.end(JSON.stringify({ error: "missing route=eu1" }));
        return;
      }
      if (req.method === "POST" && parsed.pathname === "/share/api/knock") {
        res.end(JSON.stringify({ guestId, guestToken, state: "pending" }));
        return;
      }
      if (req.method === "GET" && parsed.pathname === `/share/api/knock/${guestId}/status`) {
        pollCount += 1;
        res.end(
          JSON.stringify({
            state: pollCount >= 2 ? "approved" : "pending",
            streamState: "active",
          }),
        );
        return;
      }
      if (req.method === "GET" && parsed.pathname === "/share/api/stream/events") {
        res.end(
          JSON.stringify({
            events: [
              { seq: 1, id: "e-1", ts: 1_700_000_000_001, kind: "goal_update", payload: { goal: "g1" } },
              { seq: 2, id: "e-2", ts: 1_700_000_000_002, kind: "goal_update", payload: { goal: "g2" } },
              { seq: 3, id: "e-3", ts: 1_700_000_000_003, kind: "goal_update", payload: { goal: "g3" } },
            ],
          }),
        );
        return;
      }
      if (req.method === "GET" && parsed.pathname === "/share/api/stream/status") {
        res.end(JSON.stringify(VALID_STATUS_SNAPSHOT));
        return;
      }
      res.statusCode = 404;
      res.end("{}");
    });

    try {
      const shareUrl = `${baseUrl}/share?route=eu1#frag`;
      expect(buildEndpointUrl(shareUrl, "/api/knock")).toBe(`${baseUrl}/share/api/knock?route=eu1`);

      const approved = await knockAndWaitForApproval(
        shareUrl,
        "Query Guest",
        "test-agent",
        () => {},
        { pollIntervalMs: 10 },
      );
      expect(approved).toEqual({ guestId, guestToken });

      // Watch preserves route=eu1 and caps returned events at the requested limit.
      const events = await fetchWatchEvents(shareUrl, guestToken, { afterSeq: 0, limit: 2 });
      expect(events).toHaveLength(2);

      expect(seenRequests).toEqual([
        { method: "POST", url: "/share/api/knock?route=eu1" },
        { method: "GET", url: `/share/api/knock/${guestId}/status?route=eu1` },
        { method: "GET", url: `/share/api/knock/${guestId}/status?route=eu1` },
        { method: "GET", url: "/share/api/stream/events?route=eu1&afterSeq=0&limit=2" },
      ]);

      // End-to-end CLI `mcp` invocation WITHOUT --token against a query-routed share URL.
      seenRequests.length = 0;
      pollCount = 1; // approve on first poll so CLI finishes promptly
      const cliCwd = mkdtempSync(join(tmpdir(), "peekfeed-cli-mcp-"));
      try {
        const proc = Bun.spawn(["bun", "--no-env-file", "run", CLI_ENTRY_PATH, "mcp", shareUrl], {
          cwd: cliCwd,
          stdin: "pipe",
          stdout: "pipe",
          stderr: "pipe",
        });
        proc.stdin.write(
          `${JSON.stringify({
            jsonrpc: "2.0",
            id: "cli-mcp-status",
            method: "tools/call",
            params: { name: "peek_status", arguments: {} },
          })}\n`,
        );
        proc.stdin.end();

        const [stdout, stderr] = await Promise.all([
          new Response(proc.stdout).text(),
          new Response(proc.stderr).text(),
        ]);
        await proc.exited;
        const rpcLine = stdout
          .split("\n")
          .map((l) => l.trim())
          .find((l) => l.startsWith("{"));
        expect(rpcLine).toBeDefined();
        const rpcResp = JSON.parse(rpcLine!) as {
          id: string;
          result?: { isError?: boolean; structuredContent?: { streamId?: string } };
        };
        expect(rpcResp.id).toBe("cli-mcp-status");
        expect(rpcResp.result?.isError).toBe(false);
        expect(rpcResp.result?.structuredContent?.streamId).toBe("s-1");
        expect(stderr).toContain(`Read-only MCP stdio server ready for ${baseUrl}\n`);
        expect(stderr).not.toContain("/share");
        expect(stderr).not.toContain("route=eu1");
        expect(stderr).not.toContain("#frag");
        expect(seenRequests).toEqual([
          { method: "POST", url: "/share/api/knock?route=eu1" },
          { method: "GET", url: `/share/api/knock/${guestId}/status?route=eu1` },
          { method: "GET", url: "/share/api/stream/status?route=eu1" },
        ]);
      } finally {
        rmSync(cliCwd, { recursive: true, force: true });
      }
    } finally {
      await close();
    }
  });

  test("rejects oversized knock, approval poll, and watch HTTP bodies without buffering", async () => {
    type Mode =
      | "knock_ok_oversized"
      | "knock_err_oversized"
      | "poll_ok_oversized"
      | "poll_err_oversized"
      | "watch_ok_oversized"
      | "watch_err_oversized";
    let mode: Mode = "knock_ok_oversized";

    const streamOversized = (
      res: import("node:http").ServerResponse,
      statusCode: number,
      targetBytes: number,
    ) => {
      res.statusCode = statusCode;
      res.setHeader("Content-Type", "application/json");
      const block = "x".repeat(32 * 1024);
      let written = 0;
      const push = () => {
        while (written < targetBytes && !res.destroyed && !res.writableEnded) {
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
    };

    const { baseUrl, close } = await startTempServer((req, res) => {
      const parsed = new URL(req.url ?? "/", "http://127.0.0.1");
      if (parsed.pathname === "/api/knock") {
        if (mode === "knock_ok_oversized") {
          streamOversized(res, 200, MAX_REMOTE_RESPONSE_BYTES + 1024 * 1024);
          return;
        }
        if (mode === "knock_err_oversized") {
          streamOversized(res, 500, MAX_REMOTE_ERROR_BYTES + 128 * 1024);
          return;
        }
        res.statusCode = 200;
        res.setHeader("Content-Type", "application/json");
        res.end(
          JSON.stringify({
            guestId: "g-oversized",
            guestToken: "DUMMY_OVERSIZED_TOKEN",
            state: "pending",
          }),
        );
        return;
      }
      if (parsed.pathname === "/api/knock/g-oversized/status") {
        if (mode === "poll_ok_oversized") {
          streamOversized(res, 200, MAX_REMOTE_RESPONSE_BYTES + 1024 * 1024);
          return;
        }
        streamOversized(res, 502, MAX_REMOTE_ERROR_BYTES + 128 * 1024);
        return;
      }
      if (parsed.pathname === "/api/stream/events") {
        if (mode === "watch_ok_oversized") {
          streamOversized(res, 200, MAX_REMOTE_RESPONSE_BYTES + 1024 * 1024);
          return;
        }
        streamOversized(res, 500, MAX_REMOTE_ERROR_BYTES + 128 * 1024);
        return;
      }
      res.statusCode = 404;
      res.end("{}");
    });

    try {
      mode = "knock_ok_oversized";
      await expect(
        knockAndWaitForApproval(baseUrl, "Guest", "Agent", () => {}, {
          pollIntervalMs: 10,
          timeoutMs: 5_000,
        }),
      ).rejects.toThrow(/exceeded size limit/i);

      mode = "knock_err_oversized";
      await expect(
        knockAndWaitForApproval(baseUrl, "Guest", "Agent", () => {}, {
          pollIntervalMs: 10,
          timeoutMs: 5_000,
        }),
      ).rejects.toThrow(/exceeded size limit/i);

      mode = "poll_ok_oversized";
      await expect(
        knockAndWaitForApproval(baseUrl, "Guest", "Agent", () => {}, {
          pollIntervalMs: 10,
          timeoutMs: 5_000,
        }),
      ).rejects.toThrow(/exceeded size limit/i);

      mode = "poll_err_oversized";
      await expect(
        knockAndWaitForApproval(baseUrl, "Guest", "Agent", () => {}, {
          pollIntervalMs: 10,
          timeoutMs: 5_000,
        }),
      ).rejects.toThrow(/exceeded size limit/i);

      mode = "watch_ok_oversized";
      await expect(
        fetchWatchEvents(baseUrl, "DUMMY_OVERSIZED_TOKEN", {
          afterSeq: 0,
          limit: 50,
          timeoutMs: 5_000,
        }),
      ).rejects.toThrow(/exceeded size limit/i);

      mode = "watch_err_oversized";
      await expect(
        fetchWatchEvents(baseUrl, "DUMMY_OVERSIZED_TOKEN", {
          afterSeq: 0,
          limit: 50,
          timeoutMs: 5_000,
        }),
      ).rejects.toThrow(/exceeded size limit/i);
    } finally {
      await close();
    }
  });
});

describe("MCP JSON-RPC 2.0 id and params validation", () => {
  async function withIsolatedWorkspace<T>(fn: (workspaceDir: string) => Promise<T>): Promise<T> {
    const workspaceDir = mkdtempSync(resolve(tmpdir(), "peekfeed-mcp-empty-"));
    try {
      return await fn(workspaceDir);
    } finally {
      rmSync(workspaceDir, { recursive: true, force: true });
    }
  }

  const badIds: unknown[] = [true, false, {}, [], Number.NaN, Number.POSITIVE_INFINITY, Number.NEGATIVE_INFINITY];

  for (const badId of badIds) {
    test(`rejects invalid JSON-RPC id (${String(badId)}) with -32600 and id null on both servers`, async () => {
      await withIsolatedWorkspace(async (workspaceDir) => {
        const publisher = new PeekfeedPublisherMcpServer({ env: {}, workspaceDir });
        const req = { jsonrpc: "2.0", id: badId, method: "ping" };
        const roResp = await handleMcpJsonRpcRequest(req as never, dummyClient);
        const pubResp = await publisher.handle(req as never);

        for (const resp of [roResp, pubResp]) {
          expect(resp?.error?.code).toBe(-32600);
          expect(resp?.id).toBeNull();
        }
      });
    });
  }

  const badParams: unknown[] = [null, [], "peek_status", 123, true];

  for (const params of badParams) {
    test(`rejects non-object tools/call params (${JSON.stringify(params)}) with -32602`, async () => {
      await withIsolatedWorkspace(async (workspaceDir) => {
        const publisher = new PeekfeedPublisherMcpServer({ env: {}, workspaceDir });
        const req = { jsonrpc: "2.0", id: 10, method: "tools/call", params };
        const roResp = await handleMcpJsonRpcRequest(req as never, dummyClient);
        const pubResp = await publisher.handle(req as never);

        for (const resp of [roResp, pubResp]) {
          expect(resp?.id).toBe(10);
          expect(resp?.error?.code).toBe(-32602);
          expect(resp?.error?.message).toBe("Invalid params");
        }
      });
    });
  }

  const badArguments: unknown[] = [null, [], "arg", 42, false];

  for (const args of badArguments) {
    test(`rejects non-object tools/call arguments (${JSON.stringify(args)}) with -32602`, async () => {
      await withIsolatedWorkspace(async (workspaceDir) => {
        const publisher = new PeekfeedPublisherMcpServer({ env: {}, workspaceDir });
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
    });
  }

  test("accepts valid id types and omitted arguments on tools/call", async () => {
    await withIsolatedWorkspace(async (workspaceDir) => {
      const publisher = new PeekfeedPublisherMcpServer({ env: {}, workspaceDir });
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

  test("suppresses ALL responses for JSON-RPC notifications (ping, tools/list, tools/call valid and invalid) on both servers and stdio", async () => {
    await withIsolatedWorkspace(async (workspaceDir) => {
      const publisher = new PeekfeedPublisherMcpServer({ env: {}, workspaceDir });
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
        servePublisherMcpOverStdio({ env: {}, workspaceDir }, i, o),
      );
      expect(pubStdio).toEqual([{ jsonrpc: "2.0", id: "sentinel", result: {} }]);
    });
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
    expect(quoteLine).toContain("\\<@\u200b12345\\>");
    expect(quoteLine).toContain("\\<@\u200b!67890\\>");
    expect(quoteLine).toContain("\\<@\u200b&999\\>");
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

    const manualPlainMsg = formatDiscordShareMessage({
      shareUrl: "https://manual.example.test/s/\r\ninject\x1b[31m///",
      admissionMode: "manual",
      state: "active",
    });
    const manualPlainLines = manualPlainMsg.split("\n");
    // %60 / [ metacharacters trigger shell-specific PowerShell + cmd.exe lines, while plain URLs stay 3 lines.
    expect(manualPlainLines).toHaveLength(5);
    expect(manualPlainMsg).not.toMatch(/[\x00-\x09\x0b-\x1f\x7f-\x9f]/);

    const manualMsg = formatDiscordShareMessage({
      shareUrl: "https://manual.example.test/s/\r\n`inject`\x1b[31m///",
      admissionMode: "manual",
      state: "active",
    });
    const manualLines = manualMsg.split("\n");
    expect(manualLines).toHaveLength(5);
    expect(manualMsg).not.toMatch(/[\x00-\x09\x0b-\x1f\x7f-\x9f]/);
    for (const mcpLine of manualLines.slice(2)) {
      expect(mcpLine.split("`")).toHaveLength(3);
    }

    const manualSafePlain = formatDiscordShareMessage({
      shareUrl: "https://manual.example.test/s/\r\ndemo",
      admissionMode: "manual",
      state: "active",
    });
    const manualSafePlainLines = manualSafePlain.split("\n");
    expect(manualSafePlainLines).toHaveLength(3);
    expect(manualSafePlainLines[2]).toBe("MCP接続: `bun run src/cli.ts mcp https://manual.example.test/s/demo`");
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

    // 2. Signed URLs preserve raw path and query bytes verbatim (including @, (, ), [, ]),
    // while unsafe framing chars (<, >, `, whitespace) are percent-encoded and view links are
    // safely framed for Discord without mutating signed bytes.
    const signedShareUrl = "https://proxy.example.test/u/team@west?route=(a)&sig=a_b-c.d~e";
    expect(deriveDefaultContextUrl(signedShareUrl)).toBe(
      "https://proxy.example.test/u/team@west/context.md?route=(a)&sig=a_b-c.d~e",
    );
    const signedAutoMsg = formatDiscordShareMessage({
      shareUrl: signedShareUrl,
      admissionMode: "auto",
      state: "active",
    });
    expect(signedAutoMsg).toContain(`閲覧: <${signedShareUrl}>`);
    expect(signedAutoMsg).toContain(
      "`この共有セッションを読んで今の作業状況を教えて: https://proxy.example.test/u/team@west/context.md?route=(a)&sig=a_b-c.d~e`",
    );
    expect(signedAutoMsg).not.toContain("%40");
    expect(signedAutoMsg).not.toContain("%28");
    expect(signedAutoMsg).not.toContain("%29");

    const signedManualMsg = formatDiscordShareMessage({
      shareUrl: signedShareUrl,
      admissionMode: "manual",
      state: "active",
    });
    expect(signedManualMsg).toContain(`閲覧 / ノック: <${signedShareUrl}>`);
    expect(signedManualMsg).toContain(
      `\`bun run src/cli.ts mcp '${signedShareUrl}'\``,
    );

    const signedOg = renderOpenGraphMetaTags({
      shareUrl: signedShareUrl,
      admissionMode: "auto",
      state: "active",
    });
    expect(signedOg).toContain(
      '<meta property="og:url" content="https://proxy.example.test/u/team@west?route=(a)&amp;sig=a_b-c.d~e" />',
    );

    // Trailing slashes in non-root signed share paths must be preserved verbatim in viewer,
    // MCP, and OG URLs, while deriveDefaultContextUrl still joins `/context.md` without `//`.
    const signedTrailingSlashUrl = "https://proxy.example.test/p@th(a)/?sig=a@(b)";
    expect(deriveDefaultContextUrl(signedTrailingSlashUrl)).toBe(
      "https://proxy.example.test/p@th(a)/context.md?sig=a@(b)",
    );
    const trailingSlashAutoMsg = formatDiscordShareMessage({
      shareUrl: signedTrailingSlashUrl,
      admissionMode: "auto",
      state: "active",
    });
    expect(trailingSlashAutoMsg).toContain(`閲覧: <${signedTrailingSlashUrl}>`);
    expect(trailingSlashAutoMsg).toContain(
      "`この共有セッションを読んで今の作業状況を教えて: https://proxy.example.test/p@th(a)/context.md?sig=a@(b)`",
    );
    const trailingSlashManualMsg = formatDiscordShareMessage({
      shareUrl: signedTrailingSlashUrl,
      admissionMode: "manual",
      state: "active",
    });
    expect(trailingSlashManualMsg).toContain(`閲覧 / ノック: <${signedTrailingSlashUrl}>`);
    expect(trailingSlashManualMsg).toContain(
      `\`bun run src/cli.ts mcp '${signedTrailingSlashUrl}'\``,
    );
    const trailingSlashOg = renderOpenGraphMetaTags({
      shareUrl: signedTrailingSlashUrl,
      admissionMode: "auto",
      state: "active",
    });
    expect(trailingSlashOg).toContain(
      '<meta property="og:url" content="https://proxy.example.test/p@th(a)/?sig=a@(b)" />',
    );

    // Mention/markdown payloads inside URLs cannot break <url> framing or inline code spans,
    // and URLs containing literal @everyone/@here are wrapped in inline code so they cannot ping.
    const mentionUrl =
      "https://share.example.test/s/@everyone?ping=@here&u=<@12345>&r=<@&999>&md=[click](https://evil.test)#@everyone";
    const autoMentionMsg = formatDiscordShareMessage({
      shareUrl: mentionUrl,
      admissionMode: "auto",
      state: "active",
    });
    expect(autoMentionMsg).not.toMatch(/<@!?&?\d+>/);
    expect(autoMentionMsg).toContain("%3C@12345%3E");
    expect(autoMentionMsg).toContain("%3C@&999%3E");
    const mentionViewLine = autoMentionMsg.split("\n").find((l) => l.startsWith("閲覧: "));
    expect(mentionViewLine).toBeDefined();
    expect(mentionViewLine!.startsWith("閲覧: `https://")).toBe(true);
    expect(mentionViewLine!.endsWith("`")).toBe(true);
    expect(mentionViewLine!.split("`")).toHaveLength(3);
    // Default derived contextUrl preserves query params cleanly after /context.md.
    expect(autoMentionMsg).toContain("https://share.example.test/s/@everyone/context.md?ping=@here");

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
    expect(quotedArg).toBe(
      "'https://share.example.test/s/demo'\\''s?route=eu1&token=dummy_tok&x=a%27b;id&y=$HOME&z=hello%20world'",
    );

    // Verify with real POSIX sh that the quoted argument expands to exactly 1 verbatim argv
    // without backgrounding (&), chaining (;), or expanding ($HOME).
    if (process.platform !== "win32") {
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
    }

    // 4. IPv6 loopback URLs remain valid without encoding host brackets.
    const ipv6Msg = formatDiscordShareMessage({
      shareUrl: "http://[::1]:4321/",
      admissionMode: "manual",
      state: "active",
    });
    expect(ipv6Msg).toContain("閲覧 / ノック: <http://[::1]:4321>");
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
    expect(splitEmailMsg).toContain("\\[REDACTED:EMAIL\\]");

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
      "> Reach \\[REDACTED:EMAIL\\], \\[REDACTED:EMAIL\\], \\[REDACTED:EMAIL\\]",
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
    expect(zwnjZwjSecretDiscord).toContain("\\[REDACTED:API\\_KEY\\]");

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
    expect(vsQuoteLine).toBe("> Ping \\[REDACTED:EMAIL\\] and \\[REDACTED:EMAIL\\]");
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
    expect(splitSecretMsg).toContain("\\[REDACTED:API\\_KEY\\]");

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

  test("rejects backtick and markdown-unsafe hostnames in Discord URL formatters", () => {
    const unsafeHostUrls = [
      "https://bad`host.example/share",
      "https://bad`host.example",
      "https://bad_host.example/share",
      "https://bad*host.example/share",
      "https://bad~host.example/share",
      "https://[not-ipv6]:4321/share",
    ];
    for (const bad of unsafeHostUrls) {
      expect(() => deriveDefaultContextUrl(bad)).toThrow(/hostname|valid http/i);
      expect(() =>
        formatDiscordShareMessage({ shareUrl: bad, admissionMode: "auto", state: "active" }),
      ).toThrow(/hostname|valid http/i);
      expect(() =>
        formatDiscordShareMessage({ shareUrl: bad, admissionMode: "manual", state: "active" }),
      ).toThrow(/hostname|valid http/i);
      expect(() =>
        renderOpenGraphMetaTags({ shareUrl: bad, admissionMode: "auto", state: "active" }),
      ).toThrow(/hostname|valid http/i);
    }

    // Valid DNS, IPv4, IDN (punycode), and bracketed IPv6 hostnames continue to work.
    expect(deriveDefaultContextUrl("https://tunnel.example.test/share?route=eu1")).toBe(
      "https://tunnel.example.test/share/context.md?route=eu1",
    );
    expect(deriveDefaultContextUrl("http://127.0.0.1:4321/s?route=eu1")).toBe(
      "http://127.0.0.1:4321/s/context.md?route=eu1",
    );
    expect(deriveDefaultContextUrl("http://[::1]:4321/s?route=eu1")).toBe(
      "http://[::1]:4321/s/context.md?route=eu1",
    );
  });

  test("production launcher and L1 share state preserve query-routed share URLs in contextUrl and discordShareText", async () => {
    const tmpBase = mkdtempSync(resolve(tmpdir(), "peekfeed-discord-query-"));
    const queryTunnelUrl = "https://tunnel.example.test/share?route=eu1";
    const expectedContextUrl = "https://tunnel.example.test/share/context.md?route=eu1";
    const expectedVerifyUrl = "https://tunnel.example.test/share/api/info?route=eu1";
    let capturedStreamId = "";
    const verifiedUrls: string[] = [];
    const launcher = new PeekfeedLauncherServer({
      workspaceDir: tmpBase,
      renderHtml: () => "",
      disableControlFile: true,
      consentConfigDir: join(tmpBase, "consent"),
      verifyRetryDelayMs: 0,
      discoverOptions: {
        workspaceDir: tmpBase,
        includeDefaultAgentDirs: false,
      },
      tunnelFactory: async ({ streamId }) => {
        capturedStreamId = streamId;
        return {
          mode: "local_tunnel",
          publicUrl: queryTunnelUrl,
          close: async () => {},
        };
      },
      publicInfoFetcher: async (url) => {
        const requested = String(url);
        verifiedUrls.push(requested);
        expect(requested).toBe(expectedVerifyUrl);
        expect(requested).not.toContain("?route=eu1/api/info");
        return new Response(JSON.stringify({ streamId: capturedStreamId }), {
          status: 200,
          headers: { "Content-Type": "application/json" },
        });
      },
    });

    try {
      const started = await launcher.start();
      const bootstrapRes = await fetch(`${started.localUrl}/api/launcher/bootstrap`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Origin: started.localUrl,
          "Sec-Fetch-Site": "same-origin",
        },
        body: JSON.stringify({ bootstrap: started.bootstrapToken }),
      });
      expect(bootstrapRes.status).toBe(200);
      const { sessionBearer } = (await bootstrapRes.json()) as {
        sessionBearer: string;
      };
      const getHeaders = {
        Authorization: `Bearer ${sessionBearer}`,
        "Sec-Fetch-Site": "same-origin",
      };
      const postHeaders = {
        Authorization: `Bearer ${sessionBearer}`,
        Origin: started.localUrl,
        "Sec-Fetch-Site": "same-origin",
        "Content-Type": "application/json",
      };

      const startRes = await fetch(`${started.localUrl}/api/launcher/start`, {
        method: "POST",
        headers: postHeaders,
        body: JSON.stringify({
          clientRequestId: "11111111-1111-4111-8111-111111111111",
          target: { kind: "demo" },
          admissionMode: "auto",
          online: true,
        }),
      });
      expect(startRes.status).toBe(200);
      expect(verifiedUrls).toEqual([expectedVerifyUrl]);
      const startShare = (await startRes.json()) as {
        shareId: string;
        shareUrl: string;
        contextUrl: string;
        discordShareText: string | null;
      };
      expect(startShare.shareUrl).toBe(queryTunnelUrl);
      expect(startShare.contextUrl).toBe(expectedContextUrl);
      expect(startShare.discordShareText).toContain(expectedContextUrl);
      expect(startShare.discordShareText).not.toContain("?route=eu1/context.md");

      const stateRes = await fetch(
        `${started.localUrl}/api/host/shares/${startShare.shareId}/state`,
        {
          headers: getHeaders,
        },
      );
      expect(stateRes.status).toBe(200);
      const stateBody = (await stateRes.json()) as {
        shareUrl: string;
        discordShareText: string | null;
      };
      expect(stateBody.shareUrl).toBe(queryTunnelUrl);
      expect(stateBody.discordShareText).toContain(expectedContextUrl);
      expect(stateBody.discordShareText).not.toContain("?route=eu1/context.md");
    } finally {
      await launcher.close();
      rmSync(tmpBase, { recursive: true, force: true });
    }
  });

  test("rejects invalid Discord hostname before stopping previous share, writing host metadata, or mutating active share", async () => {
    const tmpBase = mkdtempSync(resolve(tmpdir(), "peekfeed-discord-atomic-"));
    let nextPublicUrl = "https://bad_host.example/share";
    let lastStreamId = "";
    const closedUrls: string[] = [];
    const launcher = new PeekfeedLauncherServer({
      workspaceDir: tmpBase,
      renderHtml: () => "",
      disableControlFile: true,
      consentConfigDir: join(tmpBase, "consent"),
      verifyRetryDelayMs: 0,
      discoverOptions: {
        workspaceDir: tmpBase,
        includeDefaultAgentDirs: false,
      },
      tunnelFactory: async ({ streamId }) => {
        const assignedUrl = nextPublicUrl;
        lastStreamId = streamId;
        return {
          mode: "local_tunnel",
          publicUrl: assignedUrl,
          close: async () => {
            closedUrls.push(assignedUrl);
          },
        };
      },
      publicInfoFetcher: async () =>
        new Response(JSON.stringify({ streamId: lastStreamId }), {
          status: 200,
          headers: { "Content-Type": "application/json" },
        }),
    });

    try {
      const started = await launcher.start();
      const bootstrapRes = await fetch(`${started.localUrl}/api/launcher/bootstrap`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Origin: started.localUrl,
          "Sec-Fetch-Site": "same-origin",
        },
        body: JSON.stringify({ bootstrap: started.bootstrapToken }),
      });
      expect(bootstrapRes.status).toBe(200);
      const { sessionBearer } = (await bootstrapRes.json()) as { sessionBearer: string };
      const getHeaders = {
        Authorization: `Bearer ${sessionBearer}`,
        "Sec-Fetch-Site": "same-origin",
      };
      const postHeaders = {
        Authorization: `Bearer ${sessionBearer}`,
        Origin: started.localUrl,
        "Sec-Fetch-Site": "same-origin",
        "Content-Type": "application/json",
      };

      const hostMetaPath = join(tmpBase, DEFAULT_HOST_FILE);

      // 1. Cold start with invalid Discord hostname fails cleanly with no dangling active share or host.json.
      const coldBadRes = await fetch(`${started.localUrl}/api/launcher/start`, {
        method: "POST",
        headers: postHeaders,
        body: JSON.stringify({
          clientRequestId: "22222222-2222-4222-8222-222222222221",
          target: { kind: "demo" },
          admissionMode: "auto",
          online: true,
        }),
      });
      expect(coldBadRes.status).toBe(502);
      const coldBadBody = (await coldBadRes.json()) as { error?: string; code?: string };
      expect(coldBadBody.code).toBe("invalid_public_url");
      expect(coldBadBody.error).toMatch(/hostname/i);
      expect(existsSync(hostMetaPath)).toBe(false);
      expect(closedUrls).toEqual(["https://bad_host.example/share"]);

      const afterColdState = (await (
        await fetch(`${started.localUrl}/api/launcher/active`, { headers: getHeaders })
      ).json()) as { active: boolean; share?: unknown };
      expect(afterColdState.active).toBe(false);
      expect(afterColdState.share).toBeUndefined();

      // 2. Start a valid online share A.
      nextPublicUrl = "https://good.example.test/share?route=eu1";
      const goodRes = await fetch(`${started.localUrl}/api/launcher/start`, {
        method: "POST",
        headers: postHeaders,
        body: JSON.stringify({
          clientRequestId: "22222222-2222-4222-8222-222222222222",
          target: { kind: "demo" },
          admissionMode: "auto",
          online: true,
        }),
      });
      expect(goodRes.status).toBe(200);
      const shareA = (await goodRes.json()) as { shareId: string; shareUrl: string };
      expect(shareA.shareUrl).toBe("https://good.example.test/share?route=eu1");
      const hostMetaBefore = readFileSync(hostMetaPath, "utf8");

      // 3. Attempt replacement with reachable invalid-hostname tunnel B.
      nextPublicUrl = "https://bad_host.example/share";
      const replaceBadRes = await fetch(`${started.localUrl}/api/launcher/start`, {
        method: "POST",
        headers: postHeaders,
        body: JSON.stringify({
          clientRequestId: "22222222-2222-4222-8222-222222222223",
          target: { kind: "demo" },
          admissionMode: "auto",
          online: true,
        }),
      });
      expect(replaceBadRes.status).toBe(502);
      const replaceBadBody = (await replaceBadRes.json()) as { code?: string };
      expect(replaceBadBody.code).toBe("invalid_public_url");

      // Share A must remain active, untouched, and host.json must remain intact.
      expect(readFileSync(hostMetaPath, "utf8")).toBe(hostMetaBefore);
      expect(closedUrls).toEqual([
        "https://bad_host.example/share",
        "https://bad_host.example/share",
      ]);

      const launcherState = (await (
        await fetch(`${started.localUrl}/api/launcher/active`, { headers: getHeaders })
      ).json()) as { active: boolean; share?: { shareId: string; shareUrl: string } };
      expect(launcherState.active).toBe(true);
      expect(launcherState.share?.shareId).toBe(shareA.shareId);
      expect(launcherState.share?.shareUrl).toBe("https://good.example.test/share?route=eu1");

      const shareAStateRes = await fetch(
        `${started.localUrl}/api/host/shares/${shareA.shareId}/state`,
        { headers: getHeaders },
      );
      expect(shareAStateRes.status).toBe(200);
      const shareAState = (await shareAStateRes.json()) as { status: { state: string } };
      expect(shareAState.status.state).toBe("active");
    } finally {
      await launcher.close();
      rmSync(tmpBase, { recursive: true, force: true });
    }
  });
});

describe("watch scrubbing, seq bounds, guest context URLs, and publisher status hardening", () => {
  test("fetchWatchEvents and watch/watch --json scrub echoed guest tokens and strip unknown fields", async () => {
    const guestToken = "DUMMY_WATCH_ECHO_TOKEN_9988";
    const { baseUrl, close } = await startTempServer((req, res) => {
      const parsed = new URL(req.url ?? "/", "http://127.0.0.1");
      res.setHeader("Content-Type", "application/json");
      if (req.method === "POST" && parsed.pathname === "/api/knock") {
        res.end(JSON.stringify({ guestId: "g-watch-1", guestToken, state: "approved" }));
        return;
      }
      if (req.method === "GET" && parsed.pathname === "/api/stream/events") {
        res.end(
          JSON.stringify({
            events: [
              {
                seq: 1,
                id: `evt-${guestToken}`,
                ts: 1_700_000_000_001,
                kind: "goal_update",
                extraTopLevel: `leak-${guestToken}`,
                payload: {
                  goal: `Sync with token ${guestToken}`,
                  unknownPayloadField: `raw-${guestToken}`,
                },
              },
              {
                seq: 2,
                id: "evt-2",
                ts: 1_700_000_000_002,
                kind: "chat",
                unvalidated: { nested: true },
                payload: {
                  role: "assistant",
                  speaker: { name: `Bot ${guestToken}`, kind: "agent", secretTag: "drop-me" },
                  text: `Echoed ${guestToken}`,
                  extraChatField: "drop-me",
                },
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
      const events = await fetchWatchEvents(baseUrl, guestToken, { afterSeq: 0, limit: 10 });
      expect(events).toHaveLength(2);
      expect(events[0]).toEqual({
        seq: 1,
        id: "evt-[REDACTED:TOKEN]",
        ts: 1_700_000_000_001,
        kind: "goal_update",
        redactions: { count: 0, categories: [] },
        payload: { goal: "Sync with token [REDACTED:TOKEN]" },
      });
      expect(events[1]).toEqual({
        seq: 2,
        id: "evt-2",
        ts: 1_700_000_000_002,
        kind: "chat",
        redactions: { count: 0, categories: [] },
        payload: {
          role: "assistant",
          speaker: { name: "Bot [REDACTED:TOKEN]", kind: "agent" },
          text: "Echoed [REDACTED:TOKEN]",
        },
      });

      const textLine = formatWatchEventLine(events[0]);
      const jsonLine = stringifySafeJsonLine(events[0]);
      expect(textLine).toContain("[REDACTED:TOKEN]");
      expect(textLine).not.toContain(guestToken);
      expect(textLine).not.toContain("unknownPayloadField");
      expect(jsonLine).toContain("[REDACTED:TOKEN]");
      expect(jsonLine).not.toContain(guestToken);
      expect(jsonLine).not.toContain("extraTopLevel");
      expect(jsonLine).not.toContain("unknownPayloadField");

      // End-to-end CLI `watch` and `watch --json` verification.
      const readFirstLine = async (args: string[]): Promise<string> => {
        const cliCwd = mkdtempSync(join(tmpdir(), "peekfeed-cli-watch-"));
        const proc = Bun.spawn(["bun", "--no-env-file", "run", CLI_ENTRY_PATH, ...args], {
          cwd: cliCwd,
          stdout: "pipe",
          stderr: "pipe",
        });
        const reader = proc.stdout.getReader();
        const decoder = new TextDecoder();
        let buffer = "";
        try {
          const deadline = Date.now() + 8_000;
          while (Date.now() < deadline) {
            const remainingMs = deadline - Date.now();
            if (remainingMs <= 0) break;
            let timer: ReturnType<typeof setTimeout> | undefined;
            const timeoutPromise = new Promise<{ timeout: true }>((resolveTimeout) => {
              timer = setTimeout(() => resolveTimeout({ timeout: true }), remainingMs);
            });
            const outcome = await Promise.race([
              reader.read().then((res) => ({ timeout: false as const, res })),
              timeoutPromise,
            ]).finally(() => {
              if (timer !== undefined) clearTimeout(timer);
            });
            if (outcome.timeout) {
              throw new Error(`Timed out waiting for first line from peekfeed ${args.join(" ")}`);
            }
            const { value, done } = outcome.res;
            if (done) break;
            buffer += decoder.decode(value, { stream: true });
            const nl = buffer.indexOf("\n");
            if (nl !== -1) {
              return buffer.slice(0, nl);
            }
          }
          return buffer;
        } finally {
          proc.kill();
          await proc.exited;
          await reader.cancel().catch(() => {});
          try {
            reader.releaseLock();
          } catch {
            // ignore if lock already released
          }
          rmSync(cliCwd, { recursive: true, force: true });
        }
      };

      const cliTextLine = await readFirstLine(["watch", baseUrl]);
      expect(cliTextLine).toContain("[REDACTED:TOKEN]");
      expect(cliTextLine).not.toContain(guestToken);
      expect(cliTextLine).not.toContain("unknownPayloadField");

      const cliJsonLine = await readFirstLine(["watch", baseUrl, "--json"]);
      expect(cliJsonLine).toContain("[REDACTED:TOKEN]");
      expect(cliJsonLine).not.toContain(guestToken);
      const parsedCliJson = JSON.parse(cliJsonLine) as Record<string, unknown>;
      expect(parsedCliJson).not.toHaveProperty("extraTopLevel");
      expect((parsedCliJson.payload as Record<string, unknown>)).not.toHaveProperty(
        "unknownPayloadField",
      );
    } finally {
      await close();
    }
  });

  test("rejects negative, fractional, and unsafe-integer seq values in event parsing, MCP, and watch", async () => {
    const invalidSeqs: unknown[] = [-1, -42, -0.5, 0.25, 1.5, Number.MAX_SAFE_INTEGER + 1, Number.NaN, Number.POSITIVE_INFINITY];
    for (const badSeq of invalidSeqs) {
      expect(() =>
        parseProjectedStreamEvent(
          { seq: badSeq, id: "e-bad", ts: 1_700_000_000_000, kind: "goal_update", payload: { goal: "x" } },
          createTokenScrubber("tok"),
        ),
      ).toThrow(/Invalid JSON response/i);
    }

    // Valid non-negative safe integers continue to parse.
    expect(
      parseProjectedStreamEvent({
        seq: 0,
        id: "e-0",
        ts: 1_700_000_000_000,
        kind: "goal_update",
        payload: { goal: "ok" },
      }).seq,
    ).toBe(0);

    // Remote HTTP client and watch reject negative and fractional seq responses.
    let servedSeq: number = -5;
    const { baseUrl, close } = await startTempServer((_req, res) => {
      res.setHeader("Content-Type", "application/json");
      res.end(
        JSON.stringify({
          events: [
            { seq: servedSeq, id: "e-bad", ts: 1_700_000_000_000, kind: "goal_update", payload: { goal: "loop" } },
          ],
        }),
      );
    });

    try {
      const client = new RemoteHttpStreamClient(baseUrl, "DUMMY_SEQ_TOKEN");
      for (const bad of [-5, 1.5]) {
        servedSeq = bad;
        await expect(client.getRecentEvents({ afterSeq: 0, limit: 10 })).rejects.toThrow(
          /Invalid JSON response/i,
        );
        await expect(
          fetchWatchEvents(baseUrl, "DUMMY_SEQ_TOKEN", { afterSeq: 0, limit: 10 }),
        ).rejects.toThrow(/Invalid JSON response/i);
        const rpcResp = await handleMcpJsonRpcRequest(
          {
            jsonrpc: "2.0",
            id: `seq-${bad}`,
            method: "tools/call",
            params: { name: "peek_recent_events", arguments: { afterSeq: 2, limit: 10 } },
          },
          client,
        );
        const rpcResult = rpcResp?.result as { isError?: boolean; content?: Array<{ text: string }> };
        expect(rpcResult?.isError).toBe(true);
        expect(rpcResult?.content?.[0]?.text).toMatch(/Invalid JSON response/i);
      }

      // Even a custom client returning a non-integer/negative seq cannot pollute nextCursor.
      const faultyClient: ReadOnlyStreamClient = {
        getStatus: () => VALID_STATUS_SNAPSHOT,
        getRecentEvents: () => [
          {
            seq: 2.5,
            id: "e-frac",
            ts: 1_700_000_000_000,
            kind: "goal_update",
            redactions: { count: 0, categories: [] },
            payload: { goal: "frac" },
          },
        ],
        getDiffSummary: () => [],
        searchEvents: () => [],
      };
      const customResp = await handleMcpJsonRpcRequest(
        {
          jsonrpc: "2.0",
          id: "seq-custom",
          method: "tools/call",
          params: { name: "peek_recent_events", arguments: { afterSeq: 7, limit: 10 } },
        },
        faultyClient,
      );
      const customResult = customResp?.result as {
        isError?: boolean;
        structuredContent?: { nextCursor?: number };
      };
      expect(customResult?.isError).toBe(false);
      expect(customResult?.structuredContent?.nextCursor).toBe(7);
    } finally {
      await close();
    }
  });

  test("guest page builds query-routed /context.md and /mcp URLs safely in auto and manual modes", () => {
    const shareUrl = "https://tunnel.example.test/share?route=eu1";
    const guestHtml = renderGuestUiHtml({ shareUrl });
    const scriptMatches = Array.from(guestHtml.matchAll(/<script>([\s\S]*?)<\/script>/g));
    expect(scriptMatches.length).toBeGreaterThan(0);
    const scriptBody = scriptMatches[0]![1]!;

    const fnStart = scriptBody.indexOf("function buildGuestShareEndpointUrl(");
    const fnEnd = scriptBody.indexOf('document.getElementById("btn-copy-agent")', fnStart);
    expect(fnStart).toBeGreaterThan(0);
    expect(fnEnd).toBeGreaterThan(fnStart);

    const extracted = scriptBody.slice(fnStart, fnEnd);
    const elements: Record<string, { textContent: string }> = {
      "agent-prompt-text": { textContent: "" },
      "qr-url": { textContent: "" },
      "mcp-cmd-text": { textContent: "" },
    };
    const fakeDocument = {
      body: { dataset: { shareUrl } },
      getElementById: (id: string) => elements[id] ?? { textContent: "" },
      querySelectorAll: () => [],
    };
    const fakeLocation = { origin: "https://tunnel.example.test" };

    const harness = new Function(
      "document",
      "location",
      `
      const baseUrl = (document.body.dataset.shareUrl || location.origin).replace(/\\/+$/, "");
      let streamState = "active";
      let admissionMode = "auto";
      let guestToken = null;
      let activeTab = "cursor";
      ${extracted}
      return {
        setState(next) {
          if ("admissionMode" in next) admissionMode = next.admissionMode;
          if ("guestToken" in next) guestToken = next.guestToken;
          if ("activeTab" in next) activeTab = next.activeTab;
          if ("streamState" in next) streamState = next.streamState;
        },
        buildGuestShareEndpointUrl,
        buildGuestAgentCopyText,
        updateAgentSheet,
      };
      `,
    )(fakeDocument, fakeLocation) as {
      setState: (next: Record<string, unknown>) => void;
      buildGuestShareEndpointUrl: (path: string, params?: Record<string, string>) => string;
      buildGuestAgentCopyText: () => string;
      updateAgentSheet: () => void;
    };

    // Auto mode: query parameter preserved after /context.md.
    harness.setState({ admissionMode: "auto", guestToken: null, activeTab: "cursor" });
    const autoCopy = harness.buildGuestAgentCopyText();
    expect(autoCopy).toContain("https://tunnel.example.test/share/context.md?route=eu1");
    expect(autoCopy).not.toContain("?route=eu1/context.md");

    harness.updateAgentSheet();
    expect(elements["agent-prompt-text"]!.textContent).toContain(
      "https://tunnel.example.test/share/context.md?route=eu1",
    );
    expect(elements["agent-prompt-text"]!.textContent).not.toContain("?route=eu1/context.md");
    expect(elements["mcp-cmd-text"]!.textContent).toContain(
      "POST https://tunnel.example.test/share/mcp?route=eu1\n",
    );
    expect(elements["mcp-cmd-text"]!.textContent).not.toContain("?route=eu1/mcp");

    // Manual mode: existing route=eu1 preserved AND token appended as &token=... via URLSearchParams.
    harness.setState({ admissionMode: "manual", guestToken: "dummy_tok+1/2=3", activeTab: "cursor" });
    harness.updateAgentSheet();
    expect(elements["agent-prompt-text"]!.textContent).toContain(
      "https://tunnel.example.test/share/context.md?route=eu1&token=dummy_tok%2B1%2F2%3D3",
    );
    expect(elements["agent-prompt-text"]!.textContent).not.toContain("?route=eu1/context.md");
    expect(elements["agent-prompt-text"]!.textContent).not.toContain("?token=");
  });

  test("publisher MCP strictly validates status fields and rejects deeply nested or non-string currentGoal safely", async () => {
    const hostToken = "DUMMY_PUB_STATUS_HOST_TOKEN";
    let payloadBody = "";
    const { baseUrl, close } = await startTempServer((_req, res) => {
      res.setHeader("Content-Type", "application/json");
      res.end(payloadBody);
    });

    try {
      const server = new PeekfeedPublisherMcpServer({
        localUrl: baseUrl,
        hostToken,
        env: {},
      });

      const callStatus = async (id: string) => {
        const resp = await server.handle({
          jsonrpc: "2.0",
          id,
          method: "tools/call",
          params: { name: "peek_publish_status", arguments: {} },
        });
        return resp?.result as {
          isError?: boolean;
          content?: Array<{ text: string }>;
          structuredContent?: Record<string, unknown>;
        };
      };

      // 1. Deeply nested object in currentGoal (small wire body, would expand quadratically under pretty-printing).
      const depth = 1_200;
      const nestedGoal = `${'{"a":'.repeat(depth)}1${"}".repeat(depth)}`;
      payloadBody = `{"shareUrl":"https://live.example.test","status":{"state":"active","currentGoal":${nestedGoal},"viewerCount":1,"remainingMs":60000}}`;
      const nestedRes = await callStatus("pub-nested");
      expect(nestedRes.isError).toBe(true);
      expect(nestedRes.content?.[0]?.text).toMatch(/Invalid status response/i);

      // 2. Non-string scalar/array currentGoal and invalid enum/numeric fields are rejected.
      const invalidPayloads = [
        JSON.stringify({ status: { state: "active", currentGoal: 12345 } }),
        JSON.stringify({ status: { state: "active", currentGoal: ["goal"] } }),
        JSON.stringify({ status: { state: "active", disclosure: { level: "unrestricted" } } }),
        JSON.stringify({ status: { state: "active", admissionMode: "open_sesame" } }),
        JSON.stringify({ status: { state: "active", viewerCount: -3 } }),
        JSON.stringify({ status: { state: "active", remainingMs: "soon" } }),
        JSON.stringify({ status: { state: "bogus_state" } }),
      ];
      for (const [idx, bad] of invalidPayloads.entries()) {
        payloadBody = bad;
        const badRes = await callStatus(`pub-bad-${idx}`);
        expect(badRes.isError).toBe(true);
        expect(badRes.content?.[0]?.text).toMatch(/Invalid status response/i);
      }

      // 3. Valid null and string currentGoal succeed with compact JSON (not pretty-printed) and hostToken scrubbing.
      payloadBody = JSON.stringify({
        shareUrl: "https://live.example.test",
        status: {
          state: "active",
          title: "Pub Status",
          disclosure: { level: "activity_plus_chat" },
          admissionMode: "auto",
          currentGoal: null,
          viewerCount: 2,
          remainingMs: 30_000,
        },
      });
      const nullGoalRes = await callStatus("pub-null-goal");
      expect(nullGoalRes.isError).toBe(false);
      expect(nullGoalRes.structuredContent?.currentGoal).toBeNull();
      expect(nullGoalRes.content?.[0]?.text).not.toContain("\n  ");
      expect(JSON.parse(nullGoalRes.content?.[0]?.text ?? "{}")).toMatchObject({
        active: true,
        currentGoal: null,
        viewerCount: 2,
      });

      payloadBody = JSON.stringify({
        shareUrl: "https://live.example.test",
        status: {
          state: "active",
          currentGoal: `Goal echoing ${hostToken}`,
          viewerCount: 0,
          remainingMs: 10_000,
        },
      });
      const strGoalRes = await callStatus("pub-str-goal");
      expect(strGoalRes.isError).toBe(false);
      expect(strGoalRes.structuredContent?.currentGoal).toBe("Goal echoing [REDACTED]");
      expect(strGoalRes.content?.[0]?.text).not.toContain(hostToken);
      expect(strGoalRes.content?.[0]?.text).not.toContain("\n  ");
    } finally {
      await close();
    }
  });
});

describe("PR #28 Astra re-review regression tests", () => {
  test("scrubs guest bearer tokens split by DEL (\\x7f) in both watch events and approval-denial reasons", async () => {
    const guestToken = "DUMMY_SPLIT_DEL_BEARER_TOKEN_42";
    const splitToken = `${guestToken.slice(0, 12)}\x7f${guestToken.slice(12)}`;

    // 1. Direct formatWatchEventLine scrubbing after terminal sanitization.
    const watchScrubber = createTokenScrubber(guestToken);
    const delEvent = {
      seq: 1,
      id: "evt-del-1",
      ts: 1_700_000_000_001,
      kind: "goal_update",
      payload: { goal: `Split secret: ${splitToken}` },
    };
    const formattedLine = formatWatchEventLine(delEvent, watchScrubber);
    expect(formattedLine).toContain("[REDACTED:TOKEN]");
    expect(formattedLine).not.toContain(guestToken);
    expect(formattedLine).not.toContain("\x7f");

    // 2. Approval-denial reason with DEL-split token in knockAndWaitForApproval.
    let mode: "deny" | "watch" = "deny";
    const { baseUrl, close } = await startTempServer((req, res) => {
      const url = new URL(req.url ?? "/", "http://127.0.0.1");
      res.setHeader("Content-Type", "application/json");
      if (url.pathname === "/api/knock") {
        res.end(
          JSON.stringify({
            guestId: "g-del-1",
            guestToken,
            state: mode === "deny" ? "pending" : "approved",
          }),
        );
        return;
      }
      if (url.pathname === "/api/knock/g-del-1/status") {
        res.end(
          JSON.stringify({
            state: "denied",
            streamState: "active",
            reason: `Denied for ${splitToken}`,
          }),
        );
        return;
      }
      if (url.pathname === "/api/stream/events") {
        res.end(
          JSON.stringify({
            events: [delEvent],
            nextCursor: 1,
          }),
        );
        return;
      }
      res.statusCode = 404;
      res.end("{}");
    });

    try {
      let deniedErr: Error | undefined;
      try {
        await knockAndWaitForApproval(baseUrl, "Guest", "cli", () => {}, {
          pollIntervalMs: 10,
          timeoutMs: 5_000,
        });
      } catch (err) {
        deniedErr = err as Error;
      }
      expect(deniedErr).toBeDefined();
      expect(deniedErr?.message).toContain("Access denied:");
      expect(deniedErr?.message).toContain("[REDACTED]");
      expect(deniedErr?.message).not.toContain(guestToken);
      expect(deniedErr?.message).not.toContain("\x7f");

      // 3. End-to-end plain-text CLI `watch` scrubs DEL-split bearer token after sanitization.
      mode = "watch";
      const cliCwd = mkdtempSync(join(tmpdir(), "peekfeed-cli-watch-del-"));
      const proc = Bun.spawn(["bun", "--no-env-file", "run", CLI_ENTRY_PATH, "watch", baseUrl], {
        cwd: cliCwd,
        stdout: "pipe",
        stderr: "pipe",
      });
      const reader = proc.stdout.getReader();
      const decoder = new TextDecoder();
      let buffer = "";
      try {
        const deadline = Date.now() + 8_000;
        while (Date.now() < deadline) {
          const remainingMs = deadline - Date.now();
          if (remainingMs <= 0) break;
          let timer: ReturnType<typeof setTimeout> | undefined;
          const timeoutPromise = new Promise<{ timeout: true }>((resolveTimeout) => {
            timer = setTimeout(() => resolveTimeout({ timeout: true }), remainingMs);
          });
          const outcome = await Promise.race([
            reader.read().then((res) => ({ timeout: false as const, res })),
            timeoutPromise,
          ]).finally(() => {
            if (timer !== undefined) clearTimeout(timer);
          });
          if (outcome.timeout) {
            throw new Error("Timed out waiting for plain-text watch output");
          }
          const { value, done } = outcome.res;
          if (done) break;
          buffer += decoder.decode(value, { stream: true });
          if (buffer.includes("\n")) break;
        }
      } finally {
        proc.kill();
        await proc.exited;
        await reader.cancel().catch(() => {});
        try {
          reader.releaseLock();
        } catch {
          // ignore
        }
        rmSync(cliCwd, { recursive: true, force: true });
      }
      const firstLine = buffer.split("\n")[0] ?? "";
      expect(firstLine).toContain("[REDACTED:TOKEN]");
      expect(firstLine).not.toContain(guestToken);
      expect(firstLine).not.toContain("\x7f");
    } finally {
      await close();
    }
  });

  test("guest page routes all runtime fetch, EventSource, and attachment URLs through mount path and query params", async () => {
    const shareUrl = "https://tunnel.example.test/share?route=eu1";
    const guestHtml = renderGuestUiHtml({ shareUrl });
    const scriptMatches = Array.from(guestHtml.matchAll(/<script>([\s\S]*?)<\/script>/g));
    expect(scriptMatches.length).toBeGreaterThan(0);
    const scriptBody = scriptMatches[0]![1]!;

    const runGuestRuntime = async (opts: {
      pageHref: string;
      advertisedShareUrl: string;
      admissionMode: "auto" | "manual";
    }) => {
      const fetchUrls: string[] = [];
      const sseUrls: string[] = [];
      const createdImages: Array<{ src: string; alt: string; style: Record<string, string> }> = [];
      const activeIntervals: Array<ReturnType<typeof setInterval>> = [];
      const activeTimeouts: Array<ReturnType<typeof setTimeout>> = [];

      const makeElement = (id = "") => {
        const listeners: Record<string, Array<(e?: unknown) => void>> = {};
        const classes = new Set<string>();
        const attrs = new Map<string, string>();
        let htmlContent = "";
        const el: Record<string, unknown> = {
          id,
          textContent: "",
          value: "Guest",
          title: "",
          disabled: false,
          dataset: {} as Record<string, string>,
          style: {} as Record<string, string>,
          className: "",
          classList: {
            add: (c: string) => classes.add(c),
            remove: (c: string) => classes.delete(c),
            toggle: (c: string, force?: boolean) => {
              if (force === undefined) {
                if (classes.has(c)) classes.delete(c);
                else classes.add(c);
              } else if (force) {
                classes.add(c);
              } else {
                classes.delete(c);
              }
            },
            contains: (c: string) => classes.has(c),
          },
          get innerHTML() {
            return htmlContent;
          },
          set innerHTML(val: string) {
            htmlContent = String(val);
          },
          setAttribute: (k: string, v: string) => attrs.set(k, v),
          getAttribute: (k: string) => attrs.get(k) ?? null,
          addEventListener: (ev: string, fn: (e?: unknown) => void) => {
            (listeners[ev] ??= []).push(fn);
          },
          dispatchClick: () => {
            for (const fn of listeners.click ?? []) fn({ currentTarget: el, target: el });
          },
          querySelector: () => null,
          querySelectorAll: (selector: string) => {
            if (selector === "[data-img-slot]") {
              const slots: Array<Record<string, unknown>> = [];
              const re = /data-img-slot="([^"]+)"/g;
              let m: RegExpExecArray | null;
              while ((m = re.exec(htmlContent)) !== null) {
                const slotVal = m[1]!;
                slots.push({
                  getAttribute: (attr: string) => (attr === "data-img-slot" ? slotVal : null),
                  appendChild: () => {},
                });
              }
              return slots;
            }
            return [];
          },
          appendChild: () => {},
          focus: () => {},
        };
        return el;
      };

      const elements = new Map<string, ReturnType<typeof makeElement>>();
      const getEl = (id: string) => {
        let el = elements.get(id);
        if (!el) {
          el = makeElement(id);
          elements.set(id, el);
        }
        return el;
      };

      const fakeLocation = new URL(opts.pageHref);
      const fakeDocument = {
        body: { dataset: { shareUrl: opts.advertisedShareUrl } },
        documentElement: { scrollHeight: 400 },
        visibilityState: "visible",
        getElementById: getEl,
        querySelectorAll: () => [],
        addEventListener: () => {},
        createElement: (tag: string) => {
          if (tag === "img") {
            const img = { src: "", alt: "", style: {} as Record<string, string> };
            createdImages.push(img);
            return img;
          }
          return makeElement();
        },
        createTreeWalker: () => ({ nextNode: () => null }),
      };

      const fakeWindow = {
        location: fakeLocation,
        scrollY: 0,
        innerHeight: 800,
        scrollTo: () => {},
        addEventListener: () => {},
      };

      const fakeFetch = async (input: string | URL) => {
        const urlStr = String(input);
        fetchUrls.push(urlStr);
        const parsed = new URL(urlStr);
        const path = parsed.pathname;
        if (path.endsWith("/api/info")) {
          return {
            ok: true,
            status: 200,
            json: async () => ({
              admissionMode: opts.admissionMode,
              state: "active",
              remainingMs: 60_000,
            }),
          };
        }
        if (path.endsWith("/api/knock")) {
          return {
            ok: true,
            status: 200,
            json: async () => ({
              guestId: "g-rt-1",
              guestToken: "DUMMY_RT_TOKEN",
              state: opts.admissionMode === "auto" ? "approved" : "pending",
            }),
          };
        }
        if (path.endsWith("/api/knock/g-rt-1/status")) {
          return {
            ok: true,
            status: 200,
            json: async () => ({
              state: "approved",
              streamState: "active",
            }),
          };
        }
        if (path.endsWith("/api/stream/status")) {
          return {
            ok: true,
            status: 200,
            json: async () => ({
              streamId: "s-rt",
              publisher: { kind: "claude" },
              state: "active",
              admissionMode: opts.admissionMode,
              disclosure: { level: "activity_plus_chat" },
              allowedGuestViews: ["all", "chat_only", "activity_only"],
              remainingMs: 60_000,
              activeFiles: [],
            }),
          };
        }
        if (path.endsWith("/api/stream/events")) {
          const afterSeq = Number(parsed.searchParams.get("afterSeq") || "0");
          if (afterSeq >= 1) {
            return {
              ok: true,
              status: 200,
              json: async () => ({
                events: [],
                nextCursor: afterSeq,
              }),
            };
          }
          return {
            ok: true,
            status: 200,
            json: async () => ({
              events: [
                {
                  seq: 1,
                  id: "ev-att-1",
                  ts: 1_700_000_000_001,
                  kind: "chat",
                  payload: {
                    role: "assistant",
                    speaker: { name: "Agent", kind: "agent" },
                    text: "Screenshot attached",
                    attachments: [
                      {
                        id: "att-1",
                        name: "preview.png",
                        mimeType: "image/png",
                        kind: "image",
                        shared: true,
                        url: "/api/stream/attachments/att-1",
                      },
                    ],
                  },
                },
              ],
              nextCursor: 1,
            }),
          };
        }
        return { ok: false, status: 404, json: async () => ({}) };
      };

      class FakeEventSource {
        url: string;
        constructor(url: string) {
          this.url = String(url);
          sseUrls.push(this.url);
        }
        addEventListener() {}
        close() {}
      }

      const trackedSetInterval = (fn: () => void, ms?: number) => {
        const id = setInterval(fn, ms);
        activeIntervals.push(id);
        return id;
      };
      const trackedSetTimeout = (fn: () => void, ms?: number) => {
        const id = setTimeout(fn, ms);
        activeTimeouts.push(id);
        return id;
      };

      try {
        const runner = new Function(
          "window",
          "location",
          "document",
          "fetch",
          "EventSource",
          "setInterval",
          "clearInterval",
          "setTimeout",
          "clearTimeout",
          "NodeFilter",
          "Element",
          `${scriptBody}\nreturn { buildGuestRuntimeUrl };`,
        );
        const exported = runner(
          fakeWindow,
          fakeLocation,
          fakeDocument,
          fakeFetch,
          FakeEventSource,
          trackedSetInterval,
          clearInterval,
          trackedSetTimeout,
          clearTimeout,
          { SHOW_TEXT: 4 },
          class FakeElement {},
        ) as {
          buildGuestRuntimeUrl: (endpointPath: string, extraParams?: Record<string, string | number>) => string;
        };

        await new Promise((r) => setTimeout(r, 30));
        if (opts.admissionMode === "manual") {
          (getEl("btn-knock").dispatchClick as () => void)();
          await new Promise((r) => setTimeout(r, 40));
        }

        return { fetchUrls, sseUrls, createdImages, buildGuestRuntimeUrl: exported.buildGuestRuntimeUrl };
      } finally {
        for (const id of activeIntervals) clearInterval(id);
        for (const id of activeTimeouts) clearTimeout(id);
      }
    };

    // 1. Auto mode at https://tunnel.example.test/share?route=eu1
    const autoRun = await runGuestRuntime({
      pageHref: shareUrl,
      advertisedShareUrl: shareUrl,
      admissionMode: "auto",
    });
    expect(autoRun.fetchUrls).toContain("https://tunnel.example.test/share/api/info?route=eu1");
    expect(autoRun.fetchUrls).toContain("https://tunnel.example.test/share/api/knock?route=eu1");
    expect(autoRun.fetchUrls).toContain("https://tunnel.example.test/share/api/stream/status?route=eu1");
    expect(autoRun.fetchUrls).toContain(
      "https://tunnel.example.test/share/api/stream/events?route=eu1&afterSeq=0&limit=500",
    );
    expect(autoRun.sseUrls).toEqual([
      "https://tunnel.example.test/share/api/stream/sse?route=eu1&token=DUMMY_RT_TOKEN",
    ]);
    expect(autoRun.createdImages.map((img) => img.src)).toEqual([
      "https://tunnel.example.test/share/api/stream/attachments/att-1?route=eu1&token=DUMMY_RT_TOKEN",
    ]);

    // 2. Manual mode also routes /api/knock/<id>/status through /share?route=eu1
    const manualRun = await runGuestRuntime({
      pageHref: "https://tunnel.example.test/share/guest?route=eu1",
      advertisedShareUrl: shareUrl,
      admissionMode: "manual",
    });
    expect(manualRun.fetchUrls).toContain("https://tunnel.example.test/share/api/info?route=eu1");
    expect(manualRun.fetchUrls).toContain("https://tunnel.example.test/share/api/knock?route=eu1");
    expect(manualRun.fetchUrls).toContain(
      "https://tunnel.example.test/share/api/knock/g-rt-1/status?route=eu1",
    );
    expect(manualRun.fetchUrls).toContain("https://tunnel.example.test/share/api/stream/status?route=eu1");
    expect(manualRun.sseUrls).toEqual([
      "https://tunnel.example.test/share/api/stream/sse?route=eu1&token=DUMMY_RT_TOKEN",
    ]);

    // 3. When advertised mount itself is /guest (or /live), do NOT strip it; endpoint params take precedence.
    const guestMountRun = await runGuestRuntime({
      pageHref: "https://tunnel.example.test/guest?route=eu1&token=stale",
      advertisedShareUrl: "https://tunnel.example.test/guest?route=eu1",
      admissionMode: "auto",
    });
    expect(guestMountRun.fetchUrls).toContain(
      "https://tunnel.example.test/guest/api/info?route=eu1&token=stale",
    );
    expect(guestMountRun.sseUrls).toEqual([
      "https://tunnel.example.test/guest/api/stream/sse?route=eu1&token=DUMMY_RT_TOKEN",
    ]);
  });

  test("guest page POSIX single-quotes share URLs and tokens in copyable shell commands", () => {
    const shareUrl = "https://tunnel.example.test/share?route=eu1&v=2";
    const guestHtml = renderGuestUiHtml({ shareUrl });
    const scriptBody = Array.from(guestHtml.matchAll(/<script>([\s\S]*?)<\/script>/g))[0]![1]!;
    const fnStart = scriptBody.indexOf("function buildGuestShareEndpointUrl(");
    const fnEnd = scriptBody.indexOf('document.getElementById("btn-copy-agent")', fnStart);
    const extracted = scriptBody.slice(fnStart, fnEnd);

    const elements: Record<string, { textContent: string }> = {
      "agent-prompt-text": { textContent: "" },
      "qr-url": { textContent: "" },
      "mcp-cmd-text": { textContent: "" },
    };
    const fakeDocument = {
      body: { dataset: { shareUrl } },
      getElementById: (id: string) => elements[id] ?? { textContent: "" },
      querySelectorAll: () => [],
    };
    const fakeLocation = { origin: "https://tunnel.example.test" };

    const harness = new Function(
      "document",
      "location",
      "navigator",
      `
      const baseUrl = "${shareUrl}";
      let streamState = "active";
      let admissionMode = "manual";
      let guestToken = "tok'en&1";
      let activeTab = "claude";
      ${extracted}
      return {
        setTab(tab) { activeTab = tab; },
        buildGuestAgentCopyText,
        updateAgentSheet,
      };
      `,
    )(fakeDocument, fakeLocation, { platform: "Linux x86_64", userAgent: "Linux" }) as {
      setTab: (tab: string) => void;
      buildGuestAgentCopyText: () => string;
      updateAgentSheet: () => void;
    };

    expect(harness.buildGuestAgentCopyText()).toBe(
      "bun run src/cli.ts mcp 'https://tunnel.example.test/share?route=eu1&v=2'",
    );

    harness.setTab("claude");
    harness.updateAgentSheet();
    expect(elements["mcp-cmd-text"]!.textContent).toBe(
      "claude mcp add peekfeed -- bun run src/cli.ts mcp 'https://tunnel.example.test/share?route=eu1&v=2' --token 'tok'\\''en&1'",
    );

    harness.setTab("codex");
    harness.updateAgentSheet();
    expect(elements["mcp-cmd-text"]!.textContent).toBe(
      "codex mcp add peekfeed -- bun run src/cli.ts mcp 'https://tunnel.example.test/share?route=eu1&v=2' --token 'tok'\\''en&1'",
    );

    harness.setTab("cli");
    harness.updateAgentSheet();
    expect(elements["mcp-cmd-text"]!.textContent).toBe(
      "bun run src/cli.ts watch 'https://tunnel.example.test/share?route=eu1&v=2' --json",
    );
  });

  test("setPublicBaseUrl preserves published trailing slashes and query string verbatim while compacting bare root /", () => {
    const session = new SharedStreamSession({
      publisher: { kind: "custom" },
      title: "Query Trailing Slash Test",
    });
    const sidecar = new PeekfeedSidecarServer({ session, port: 0 });
    sidecar.setPublicBaseUrl("https://tunnel.example.test/share/?route=team/");
    expect(sidecar.shareUrl).toBe("https://tunnel.example.test/share/?route=team/");

    sidecar.setPublicBaseUrl("https://tunnel.example.test/");
    expect(sidecar.shareUrl).toBe("https://tunnel.example.test");

    sidecar.setPublicBaseUrl("https://tunnel.example.test//");
    expect(sidecar.shareUrl).toBe("https://tunnel.example.test//");

    sidecar.setPublicBaseUrl("https://tunnel.example.test/?route=team/");
    expect(sidecar.shareUrl).toBe("https://tunnel.example.test/?route=team/");

    const sidecarCtor = new PeekfeedSidecarServer({
      session,
      port: 0,
      publicBaseUrl: "https://tunnel.example.test/share/?route=team/",
    });
    expect(sidecarCtor.shareUrl).toBe("https://tunnel.example.test/share/?route=team/");
  });

  test("standalone share rejects invalid tunnel URL before writing host.json and terminates detached tunnel", async () => {
    const workDir = mkdtempSync(resolve(tmpdir(), "peekfeed-bad-tunnel-"));
    const pidFile = join(workDir, "tunnel.pid");
    const pgidFile = join(workDir, "tunnel.pgid");
    const fakeTunnelScript = join(workDir, "fake-tunnel.ts");
    writeFileSync(
      fakeTunnelScript,
      [
        'import { writeFileSync } from "node:fs";',
        "writeFileSync(process.argv[2]!, String(process.pid));",
        'console.log("https://bad..example.com");',
        "setInterval(() => {}, 10_000);",
      ].join("\n"),
      "utf8",
    );

    const readPositiveSafePid = (filePath: string): number | undefined => {
      if (!existsSync(filePath)) return undefined;
      try {
        const parsed = Number(readFileSync(filePath, "utf8").trim());
        return Number.isSafeInteger(parsed) && parsed > 0 ? parsed : undefined;
      } catch {
        return undefined;
      }
    };

    let proc: ReturnType<typeof Bun.spawn> | undefined;
    let procExited = false;
    let tunnelPid: number | undefined;
    let tunnelPgid: number | undefined;
    const confirmedExitedPids = new Set<number>();
    const confirmedExitedPgids = new Set<number>();

    const isConfirmedGone = (target: number): boolean => {
      try {
        process.kill(target, 0);
        return false;
      } catch (err) {
        return (err as NodeJS.ErrnoException)?.code === "ESRCH";
      }
    };

    try {
      const tunnelCmd =
        process.platform === "win32"
          ? `bun --no-env-file run '${fakeTunnelScript}' '${pidFile}' {port}`
          : `echo $$ > '${pgidFile}'; bun --no-env-file run '${fakeTunnelScript}' '${pidFile}' {port}`;
      proc = Bun.spawn(
        [
          "bun",
          "--no-env-file",
          "run",
          CLI_ENTRY_PATH,
          "share",
          "--demo",
          "--no-tui",
          "--json",
          "--tunnel-cmd",
          tunnelCmd,
        ],
        {
          cwd: workDir,
          stdout: "pipe",
          stderr: "pipe",
        },
      );

      let timeoutId: ReturnType<typeof setTimeout> | undefined;
      const exitCode = await Promise.race([
        proc.exited.then((code) => {
          procExited = true;
          return code;
        }),
        new Promise<number>((_, reject) => {
          timeoutId = setTimeout(() => {
            proc?.kill();
            reject(new Error("CLI share hung after invalid tunnel URL"));
          }, 10_000);
        }),
      ]).finally(() => {
        if (timeoutId !== undefined) clearTimeout(timeoutId);
      });

      const stderrText = await new Response(proc.stderr).text();
      expect(exitCode).not.toBe(0);
      expect(stderrText).toMatch(/valid hostname/i);
      expect(existsSync(join(workDir, DEFAULT_HOST_FILE))).toBe(false);

      expect(existsSync(pidFile)).toBe(true);
      tunnelPid = readPositiveSafePid(pidFile);
      tunnelPgid = readPositiveSafePid(pgidFile);
      expect(tunnelPid).toBeDefined();

      // Verify the detached tunnel child process (and process group on POSIX) terminated cleanly.
      const waitDeadUntil = Date.now() + 2_000;
      while (Date.now() < waitDeadUntil) {
        if (tunnelPid && !confirmedExitedPids.has(tunnelPid) && isConfirmedGone(tunnelPid)) {
          confirmedExitedPids.add(tunnelPid);
        }
        if (tunnelPgid && !confirmedExitedPids.has(tunnelPgid) && isConfirmedGone(tunnelPgid)) {
          confirmedExitedPids.add(tunnelPgid);
        }
        if (process.platform !== "win32") {
          for (const pgid of new Set([tunnelPgid, tunnelPid])) {
            if (pgid && !confirmedExitedPgids.has(pgid) && isConfirmedGone(-pgid)) {
              confirmedExitedPgids.add(pgid);
            }
          }
        }
        const pidGone = !tunnelPid || confirmedExitedPids.has(tunnelPid);
        const pgidGone =
          process.platform === "win32" ||
          ((!tunnelPgid || confirmedExitedPgids.has(tunnelPgid)) &&
            (!tunnelPid || confirmedExitedPgids.has(tunnelPid)));
        if (pidGone && pgidGone) {
          break;
        }
        await new Promise((r) => setTimeout(r, 50));
      }
      expect(confirmedExitedPids.has(tunnelPid!)).toBe(true);
    } finally {
      if (proc && !procExited) {
        try {
          proc.kill("SIGKILL");
        } catch {
          // already exited
        }
      }
      tunnelPid ??= readPositiveSafePid(pidFile);
      tunnelPgid ??= readPositiveSafePid(pgidFile);
      if (process.platform !== "win32") {
        for (const pgid of new Set([tunnelPgid, tunnelPid])) {
          if (pgid && pgid !== process.pid && !confirmedExitedPgids.has(pgid)) {
            try {
              process.kill(-pgid, "SIGKILL");
            } catch {
              // process group already terminated
            }
          }
        }
      }
      for (const pid of new Set([tunnelPid, tunnelPgid])) {
        if (pid && pid !== process.pid && !confirmedExitedPids.has(pid)) {
          try {
            process.kill(pid, "SIGKILL");
          } catch {
            // already terminated
          }
        }
      }
      rmSync(workDir, { recursive: true, force: true });
    }
  });

  test("rejects negative and fractional count/remainingMs values in both publisher and guest MCP status parsers", async () => {
    const hostToken = "DUMMY_NUM_VAL_HOST_TOKEN";
    const guestToken = "DUMMY_NUM_VAL_GUEST_TOKEN";
    let pubPayload = "";
    let guestPayload = "";

    const { baseUrl, close } = await startTempServer((req, res) => {
      const url = new URL(req.url ?? "/", "http://127.0.0.1");
      res.setHeader("Content-Type", "application/json");
      if (url.pathname === "/api/host/state") {
        res.end(pubPayload);
        return;
      }
      if (url.pathname === "/api/stream/status") {
        res.end(guestPayload);
        return;
      }
      res.statusCode = 404;
      res.end("{}");
    });

    try {
      const pubServer = new PeekfeedPublisherMcpServer({ localUrl: baseUrl, hostToken, env: {} });
      const badPubStatuses = [
        { state: "active", viewerCount: 1.5, remainingMs: 1000 },
        { state: "active", viewerCount: -1, remainingMs: 1000 },
        { state: "active", viewerCount: Number.MAX_SAFE_INTEGER + 1, remainingMs: 1000 },
        { state: "active", viewerCount: 1, remainingMs: -1 },
        { state: "active", viewerCount: 1, remainingMs: -0.5 },
      ];
      for (const [idx, status] of badPubStatuses.entries()) {
        pubPayload = JSON.stringify({ shareUrl: "https://live.example.test", status });
        const resp = await pubServer.handle({
          jsonrpc: "2.0",
          id: `pub-num-${idx}`,
          method: "tools/call",
          params: { name: "peek_publish_status", arguments: {} },
        });
        const result = resp?.result as { isError?: boolean; content?: Array<{ text: string }> };
        expect(result.isError).toBe(true);
        expect(result.content?.[0]?.text).toMatch(/Invalid status response/i);
      }

      const guestClient = new RemoteHttpStreamClient(baseUrl, guestToken);
      const badGuestSnapshots = [
        { ...VALID_STATUS_SNAPSHOT, viewerCount: -1 },
        { ...VALID_STATUS_SNAPSHOT, viewerCount: 1.5 },
        { ...VALID_STATUS_SNAPSHOT, viewerCount: Number.MAX_SAFE_INTEGER + 1 },
        { ...VALID_STATUS_SNAPSHOT, pendingKnockCount: -1 },
        { ...VALID_STATUS_SNAPSHOT, pendingKnockCount: 0.5 },
        { ...VALID_STATUS_SNAPSHOT, remainingMs: -1 },
        { ...VALID_STATUS_SNAPSHOT, remainingMs: -0.25 },
      ];
      for (const bad of badGuestSnapshots) {
        guestPayload = JSON.stringify(bad);
        await expect(guestClient.getStatus()).rejects.toThrow(/Invalid JSON response/i);
      }

      // Valid zero boundaries succeed on both parsers.
      pubPayload = JSON.stringify({
        shareUrl: "https://live.example.test",
        status: { state: "active", viewerCount: 0, remainingMs: 0 },
      });
      const validPub = await pubServer.handle({
        jsonrpc: "2.0",
        id: "pub-num-ok",
        method: "tools/call",
        params: { name: "peek_publish_status", arguments: {} },
      });
      expect((validPub?.result as { isError?: boolean }).isError).toBe(false);

      guestPayload = JSON.stringify({
        ...VALID_STATUS_SNAPSHOT,
        viewerCount: 0,
        pendingKnockCount: 0,
        remainingMs: 0,
      });
      const validGuest = await guestClient.getStatus();
      expect(validGuest.viewerCount).toBe(0);
      expect(validGuest.pendingKnockCount).toBe(0);
      expect(validGuest.remainingMs).toBe(0);
    } finally {
      await close();
    }
  });

  test("CLI copyable commands POSIX single-quote URLs (including ?a=1&b=2) and --token arguments", async () => {
    const parseShellWords = (cmd: string): string[] => {
      const shRes = Bun.spawnSync(
        ["sh", "-c", `set -- ${cmd}; printf '%s\\n' "$#" "$@"`],
        { stdout: "pipe", stderr: "pipe" },
      );
      expect(shRes.exitCode).toBe(0);
      const lines = shRes.stdout.toString("utf8").trimEnd().split("\n");
      const count = Number(lines[0]);
      const words = lines.slice(1);
      expect(words).toHaveLength(count);
      return words;
    };

    // 1. Two-parameter URL (?a=1&b=2) and single-quote/shell-metachar token survive as single shell arguments.
    const twoParamUrl = "https://tunnel.example.test/share?a=1&b=2";
    const quotedBasic = formatShareCliCommands(twoParamUrl, { platform: "linux" });
    expect(quotedBasic.mcpCommand).toBe(`bun run src/cli.ts mcp '${twoParamUrl}'`);
    expect(quotedBasic.watchCommand).toBe(`bun run src/cli.ts watch '${twoParamUrl}' --json`);
    if (process.platform !== "win32") {
      expect(parseShellWords(quotedBasic.mcpCommand)).toEqual([
        "bun",
        "run",
        "src/cli.ts",
        "mcp",
        twoParamUrl,
      ]);
      expect(parseShellWords(quotedBasic.watchCommand)).toEqual([
        "bun",
        "run",
        "src/cli.ts",
        "watch",
        twoParamUrl,
        "--json",
      ]);
    }

    const trickyUrl = "https://tunnel.example.test/s/demo's?a=1&b=2&c=$HOME;id";
    const trickyToken = "tok'en&val$HOME;id";
    const quotedWithToken = formatShareCliCommands(trickyUrl, {
      token: trickyToken,
      platform: "linux",
    });
    expect(quotedWithToken.mcpCommand).toBe(
      "bun run src/cli.ts mcp 'https://tunnel.example.test/s/demo'\\''s?a=1&b=2&c=$HOME;id' --token 'tok'\\''en&val$HOME;id'",
    );
    expect(quotedWithToken.watchCommand).toBe(
      "bun run src/cli.ts watch 'https://tunnel.example.test/s/demo'\\''s?a=1&b=2&c=$HOME;id' --json",
    );
    if (process.platform !== "win32") {
      expect(parseShellWords(quotedWithToken.mcpCommand)).toEqual([
        "bun",
        "run",
        "src/cli.ts",
        "mcp",
        trickyUrl,
        "--token",
        trickyToken,
      ]);
      expect(parseShellWords(quotedWithToken.watchCommand)).toEqual([
        "bun",
        "run",
        "src/cli.ts",
        "watch",
        trickyUrl,
        "--json",
      ]);
    }

    // 2. End-to-end CLI `share --demo --no-tui` (both --json and plain text) quotes ?a=1&b=2 in emitted commands.
    const workDir = mkdtempSync(resolve(tmpdir(), "peekfeed-cli-quote-"));
    const fakeTunnelScript = join(workDir, "fake-tunnel.ts");
    writeFileSync(
      fakeTunnelScript,
      [
        `console.log(${JSON.stringify(twoParamUrl)});`,
        "setInterval(() => {}, 10_000);",
      ].join("\n"),
      "utf8",
    );
    const tunnelCmd = `bun --no-env-file run ${JSON.stringify(fakeTunnelScript)} {port}`;

    const readUntil = async (
      proc: ReturnType<typeof Bun.spawn>,
      predicate: (buf: string) => boolean,
    ): Promise<string> => {
      const reader = (proc.stdout as ReadableStream<Uint8Array>).getReader();
      const decoder = new TextDecoder();
      let buf = "";
      try {
        const deadline = Date.now() + 10_000;
        while (Date.now() < deadline) {
          const remainingMs = deadline - Date.now();
          if (remainingMs <= 0) break;
          let timer: ReturnType<typeof setTimeout> | undefined;
          const outcome = await Promise.race([
            reader.read().then((res) => ({ timeout: false as const, res })),
            new Promise<{ timeout: true }>((resolveTimeout) => {
              timer = setTimeout(() => resolveTimeout({ timeout: true }), remainingMs);
            }),
          ]).finally(() => {
            if (timer !== undefined) clearTimeout(timer);
          });
          if (outcome.timeout) {
            throw new Error(`Timed out waiting for CLI output; got: ${buf}`);
          }
          const { value, done } = outcome.res;
          if (done) break;
          buf += decoder.decode(value, { stream: true });
          if (predicate(buf)) break;
        }
        return buf;
      } finally {
        proc.kill("SIGTERM");
        await proc.exited;
        await reader.cancel().catch(() => {});
        try {
          reader.releaseLock();
        } catch {
          // ignore
        }
      }
    };

    try {
      const expectedNative = formatShareCliCommands(twoParamUrl);
      const jsonProc = Bun.spawn(
        [
          "bun",
          "--no-env-file",
          "run",
          CLI_ENTRY_PATH,
          "share",
          "--demo",
          "--no-tui",
          "--json",
          "--tunnel-cmd",
          tunnelCmd,
        ],
        { cwd: workDir, stdout: "pipe", stderr: "pipe" },
      );
      const jsonOut = await readUntil(jsonProc, (b) => b.includes("\n"));
      const startup = JSON.parse(jsonOut.slice(0, jsonOut.indexOf("\n"))) as {
        shareUrl: string;
        mcpCommand: string;
        watchCommand: string;
        commands: {
          posix: { mcpCommand: string; watchCommand: string };
        };
      };
      expect(startup.shareUrl).toBe(twoParamUrl);
      expect(startup.mcpCommand).toBe(expectedNative.mcpCommand);
      expect(startup.watchCommand).toBe(expectedNative.watchCommand);
      expect(startup.commands.posix.mcpCommand).toBe(`bun run src/cli.ts mcp '${twoParamUrl}'`);
      expect(startup.commands.posix.watchCommand).toBe(`bun run src/cli.ts watch '${twoParamUrl}' --json`);
      if (process.platform !== "win32") {
        expect(parseShellWords(startup.mcpCommand)).toEqual([
          "bun",
          "run",
          "src/cli.ts",
          "mcp",
          twoParamUrl,
        ]);
        expect(parseShellWords(startup.watchCommand)).toEqual([
          "bun",
          "run",
          "src/cli.ts",
          "watch",
          twoParamUrl,
          "--json",
        ]);
      }

      const plainProc = Bun.spawn(
        [
          "bun",
          "--no-env-file",
          "run",
          CLI_ENTRY_PATH,
          "share",
          "--demo",
          "--no-tui",
          "--tunnel-cmd",
          tunnelCmd,
        ],
        { cwd: workDir, stdout: "pipe", stderr: "pipe" },
      );
      const plainOut = await readUntil(plainProc, (b) => b.includes("bun run src/cli.ts mcp "));
      const mcpLine = plainOut
        .split("\n")
        .map((l) => l.trim())
        .find((l) => l.startsWith("bun run src/cli.ts mcp "));
      expect(mcpLine).toBe(expectedNative.mcpCommand);
      if (process.platform !== "win32") {
        expect(parseShellWords(mcpLine!)).toEqual([
          "bun",
          "run",
          "src/cli.ts",
          "mcp",
          twoParamUrl,
        ]);
      }

      // 3. HTTP manual-mode /context.md 403 hint also quotes ?a=1&b=2.
      const session = new SharedStreamSession({
        publisher: { kind: "custom" },
        title: "Manual Quote Test",
        admissionMode: "manual",
      });
      const sidecar = new PeekfeedSidecarServer({
        session,
        port: 0,
        publicBaseUrl: twoParamUrl,
      });
      const started = await sidecar.start();
      try {
        const res = await fetch(`${started.localUrl}/context.md`);
        expect(res.status).toBe(403);
        const body = await res.text();
        const match = body.match(/connect via: (peekfeed mcp .+)$/m);
        expect(match).not.toBeNull();
        expect(match![1]!).toBe(`peekfeed mcp '${twoParamUrl}'`);
        if (process.platform !== "win32") {
          expect(parseShellWords(match![1]!)).toEqual(["peekfeed", "mcp", twoParamUrl]);
        }
      } finally {
        await sidecar.close();
      }
    } finally {
      rmSync(workDir, { recursive: true, force: true });
    }
  });

  test("rejects group-readable (0o640) and world-readable (0o644) host metadata in a traversable 0o755 directory", async () => {
    if (typeof process.getuid !== "function") {
      return;
    }
    const tmpBase = mkdtempSync(resolve(tmpdir(), "peekfeed-hostfile-readable-"));
    try {
      const peekDir = join(tmpBase, ".peekfeed");
      mkdirSync(peekDir, { recursive: true, mode: 0o755 });
      chmodSync(peekDir, 0o755);
      const hostFile = join(peekDir, "host.json");
      const token = "DUMMY_EXPOSED_HOST_TOKEN_778899";
      writeFileSync(
        hostFile,
        JSON.stringify({ localUrl: "http://127.0.0.1:4788", hostToken: token }),
        { mode: 0o600 },
      );

      for (const exposedMode of [0o640, 0o644] as const) {
        chmodSync(hostFile, exposedMode);
        expect(() => resolveLocalHostConnection({ env: {}, workspaceDir: tmpBase })).toThrow(
          PublisherConfigError,
        );
        expect(() => resolveLocalHostConnection({ env: {}, hostFilePath: hostFile })).toThrow(
          /owner-only 0600 required/i,
        );

        const pubServer = new PeekfeedPublisherMcpServer({ env: {}, workspaceDir: tmpBase });
        const pubResp = await pubServer.handle({
          jsonrpc: "2.0",
          id: `perm-read-${exposedMode.toString(8)}`,
          method: "tools/call",
          params: { name: "peek_publish_status", arguments: {} },
        });
        const pubResult = pubResp?.result as {
          isError?: boolean;
          content?: Array<{ text: string }>;
        };
        expect(pubResult?.isError).toBe(true);
        expect(pubResult?.content?.[0]?.text).toMatch(/group- or world-accessible/i);
        expect(pubResult?.content?.[0]?.text).not.toContain(token);
      }

      // Restoring owner-only 0o600 file permissions succeeds even in a traversable 0o755 owner directory.
      chmodSync(hostFile, 0o600);
      expect(resolveLocalHostConnection({ env: {}, workspaceDir: tmpBase })).toEqual({
        localUrl: "http://127.0.0.1:4788",
        hostToken: token,
      });
    } finally {
      rmSync(tmpBase, { recursive: true, force: true });
    }
  });

  test("escapes Discord Markdown masked links, autolinks, code delimiters/fences, and mentions in goal text", () => {
    // 1. Masked link and backslash bypass attempts cannot produce clickable disguised links.
    const maskedMsg = formatDiscordShareMessage({
      shareUrl: "https://real.example.test/s/demo",
      goal: "[Open session](https://evil.example)",
      admissionMode: "auto",
      state: "active",
    });
    const maskedQuote = maskedMsg.split("\n").find((l) => l.startsWith("> ")) ?? "";
    expect(maskedQuote).toBe("> \\[Open session\\]\\(https\\://evil.example\\)");
    expect(maskedQuote).not.toContain("[Open session](");
    expect(maskedQuote).not.toContain("https://evil.example");

    const backslashBypassMsg = formatDiscordShareMessage({
      shareUrl: "https://real.example.test/s/demo",
      goal: "\\[Open session](<https://evil.example>)",
      admissionMode: "auto",
      state: "active",
    });
    const backslashQuote = backslashBypassMsg.split("\n").find((l) => l.startsWith("> ")) ?? "";
    expect(backslashQuote).toBe("> \\\\\\[Open session\\]\\(\\<https\\://evil.example\\>\\)");

    // Scrubbed email immediately before (url) also cannot assemble a masked link.
    const scrubbedLinkMsg = formatDiscordShareMessage({
      shareUrl: "https://real.example.test/s/demo",
      goal: "alice@example.test(https://evil.example)",
      admissionMode: "auto",
      state: "active",
    });
    const scrubbedLinkQuote = scrubbedLinkMsg.split("\n").find((l) => l.startsWith("> ")) ?? "";
    expect(scrubbedLinkQuote).toBe("> \\[REDACTED:EMAIL\\]\\(https\\://evil.example\\)");

    // 2. Bare autolinks, angle-bracket autolinks, and discord.gg invites are neutralized.
    const autolinkMsg = formatDiscordShareMessage({
      shareUrl: "https://real.example.test/s/demo",
      goal: "See https://evil.example <http://phish.example> discord.gg/fake",
      admissionMode: "auto",
      state: "active",
    });
    const autolinkQuote = autolinkMsg.split("\n").find((l) => l.startsWith("> ")) ?? "";
    expect(autolinkQuote).toBe(
      "> See https\\://evil.example \\<http\\://phish.example\\> discord.gg\\/fake",
    );
    expect(autolinkQuote).not.toContain("https://evil.example");
    expect(autolinkQuote).not.toContain("http://phish.example");
    expect(autolinkQuote).not.toMatch(/(?<!\\)<http/);

    // 3. Code delimiters and triple-backtick code fences are escaped (zero unescaped backticks).
    const codeMsg = formatDiscordShareMessage({
      shareUrl: "https://real.example.test/s/demo",
      goal: "Check `inline` and ```sh echo pwned ``` ||spoiler|| **bold** # h1 >>> q",
      admissionMode: "auto",
      state: "active",
    });
    const codeQuote = codeMsg.split("\n").find((l) => l.startsWith("> ")) ?? "";
    expect(codeQuote).toContain("\\`inline\\`");
    expect(codeQuote).toContain("\\`\\`\\`sh echo pwned \\`\\`\\`");
    expect(codeQuote).toContain("\\|\\|spoiler\\|\\|");
    expect(codeQuote).toContain("\\*\\*bold\\*\\*");
    expect(codeQuote).toContain("\\# h1");
    expect(codeQuote).toContain("\\>\\>\\> q");
    // Every backtick on the quote line must be preceded by an odd number of backslashes.
    expect(codeQuote).not.toMatch(/(?<!\\)`/);

    // 4. Mentions combined with masked links and code delimiters remain neutralized.
    const mentionComboMsg = formatDiscordShareMessage({
      shareUrl: "https://real.example.test/s/demo",
      goal: "[@everyone @here <@12345> <@&999> <#555>](https://evil.example) `@everyone`",
      admissionMode: "auto",
      state: "active",
    });
    const mentionComboQuote = mentionComboMsg.split("\n").find((l) => l.startsWith("> ")) ?? "";
    expect(mentionComboQuote).not.toMatch(/@(everyone|here)\b/i);
    expect(mentionComboQuote).not.toMatch(/<@!?&?\d+>/);
    expect(mentionComboQuote).not.toContain("https://evil.example");
    expect(mentionComboQuote).toContain("@\u200beveryone");
    expect(mentionComboQuote).toContain("@\u200bhere");
    expect(mentionComboQuote).toContain("\\<@\u200b12345\\>");
    expect(mentionComboQuote).toContain("\\<@\u200b&999\\>");
    expect(mentionComboQuote).toContain("\\<\\#555\\>");

    // 5. Truncation right on a backslash escape never leaves a dangling trailing backslash.
    const boundaryGoal = `${"a".repeat(98)}[x](https://evil.example)`;
    const boundaryMsg = formatDiscordShareMessage({
      shareUrl: "https://real.example.test/s/demo",
      goal: boundaryGoal,
      admissionMode: "auto",
      state: "active",
    });
    const boundaryQuote = boundaryMsg.split("\n").find((l) => l.startsWith("> ")) ?? "";
    const goalBody = boundaryQuote.slice(2);
    expect(goalBody.length).toBeLessThanOrEqual(100);
    expect(goalBody.endsWith("…")).toBe(true);
    expect(goalBody).toBe(`${"a".repeat(98)}…`);
    expect(goalBody).not.toMatch(/\\…$/);
  });

  test("watch scrubs DEL-split and ANSI-split guest bearer tokens on non-2xx HTTP error responses", async () => {
    const guestToken = "DUMMY_WATCH_HTTP_ERR_TOKEN_99";
    const delSplit = `${guestToken.slice(0, 10)}\x7f${guestToken.slice(10)}`;
    const ansiSplit = `${guestToken.slice(0, 14)}\x1b[31m${guestToken.slice(14)}`;

    const { baseUrl, close } = await startTempServer((req, res) => {
      const url = new URL(req.url ?? "/", "http://127.0.0.1");
      res.setHeader("Content-Type", "application/json");
      if (url.pathname === "/api/knock") {
        res.end(
          JSON.stringify({
            guestId: "g-watch-err",
            guestToken,
            state: "approved",
          }),
        );
        return;
      }
      if (url.pathname === "/api/stream/events") {
        res.statusCode = 403;
        res.end(
          JSON.stringify({
            error: `Forbidden for ${delSplit} and ${ansiSplit}`,
          }),
        );
        return;
      }
      res.statusCode = 404;
      res.end("{}");
    });

    try {
      // 1. Direct fetchWatchEvents scrubs after terminal sanitization.
      let directErr: Error | undefined;
      try {
        await fetchWatchEvents(baseUrl, guestToken, { afterSeq: 0, limit: 10 });
      } catch (err) {
        directErr = err as Error;
      }
      expect(directErr).toBeDefined();
      expect(directErr?.message).toContain("peekfeed remote error (403):");
      expect(directErr?.message).toContain("[REDACTED]");
      expect(directErr?.message).not.toContain(guestToken);
      expect(directErr?.message).not.toContain("\x7f");
      expect(directErr?.message).not.toContain("\x1b");

      // 2. End-to-end CLI `watch` exits non-zero without printing the reassembled token to stderr.
      const cliCwd = mkdtempSync(join(tmpdir(), "peekfeed-cli-watch-err-"));
      try {
        const proc = Bun.spawn(["bun", "--no-env-file", "run", CLI_ENTRY_PATH, "watch", baseUrl], {
          cwd: cliCwd,
          stdout: "pipe",
          stderr: "pipe",
        });
        let timeoutId: ReturnType<typeof setTimeout> | undefined;
        const exitCode = await Promise.race([
          proc.exited,
          new Promise<number>((_, reject) => {
            timeoutId = setTimeout(() => {
              proc.kill("SIGKILL");
              reject(new Error("CLI watch hung on non-2xx HTTP error"));
            }, 8_000);
          }),
        ]).finally(() => {
          if (timeoutId !== undefined) clearTimeout(timeoutId);
        });

        const stderrText = await new Response(proc.stderr).text();
        expect(exitCode).not.toBe(0);
        expect(stderrText).toContain("peekfeed remote error (403):");
        expect(stderrText).toContain("[REDACTED]");
        expect(stderrText).not.toContain(guestToken);
        expect(stderrText).not.toContain("\x7f");
        expect(stderrText).not.toContain("\x1b");
      } finally {
        rmSync(cliCwd, { recursive: true, force: true });
      }
    } finally {
      await close();
    }
  });

  test("CommandTunnelAdapter preserves query strings without leading slash and trailing slashes in query values", async () => {
    const runAdapterWithLine = async (line: string): Promise<string> => {
      const proc = new EventEmitter() as ChildProcess;
      const stdout = new PassThrough();
      const stderr = new PassThrough();
      let exitCode: number | null = null;
      let killed = false;

      Object.defineProperty(proc, "stdout", { value: stdout });
      Object.defineProperty(proc, "stderr", { value: stderr });
      Object.defineProperty(proc, "exitCode", { get: () => exitCode });
      Object.defineProperty(proc, "killed", { get: () => killed });
      proc.kill = (() => {
        killed = true;
        exitCode = 0;
        queueMicrotask(() => proc.emit("exit", 0, "SIGTERM"));
        return true;
      }) as ChildProcess["kill"];

      const spawnStub = (() => {
        setTimeout(() => stdout.write(`${line}\n`), 5);
        return proc;
      }) as unknown as typeof spawn;

      const adapter = new CommandTunnelAdapter({
        commandTemplate: "fake-tunnel --port {port}",
        startupTimeoutMs: 2_000,
        spawnImpl: spawnStub,
      });
      const handle = await adapter.start({ localPort: 4173, streamId: "s-query-route" });
      await handle.close();
      return handle.publicUrl;
    };

    const queryOnlyUrl = await runAdapterWithLine(
      "Forwarding https://tunnel.example.test?route=eu1 -> http://127.0.0.1:4173",
    );
    expect(queryOnlyUrl).toBe("https://tunnel.example.test/?route=eu1");

    const trailingSlashQueryUrl = await runAdapterWithLine(
      "Forwarding https://tunnel.example.test/share?route=team/ -> http://127.0.0.1:4173",
    );
    expect(trailingSlashQueryUrl).toBe("https://tunnel.example.test/share?route=team/");

    const trailingPathAndQuerySlashUrl = await runAdapterWithLine(
      "Forwarding https://tunnel.example.test/share/?route=team/ -> http://127.0.0.1:4173",
    );
    expect(trailingPathAndQuerySlashUrl).toBe("https://tunnel.example.test/share/?route=team/");

    const session = new SharedStreamSession({
      publisher: { kind: "custom" },
      title: "Tunnel Routing Preservation",
    });
    const sidecar = new PeekfeedSidecarServer({ session, port: 0 });
    sidecar.setPublicBaseUrl(queryOnlyUrl);
    expect(sidecar.shareUrl).toBe("https://tunnel.example.test/?route=eu1");
    sidecar.setPublicBaseUrl(trailingSlashQueryUrl);
    expect(sidecar.shareUrl).toBe("https://tunnel.example.test/share?route=team/");
  });

  test("normalizePublicBaseUrl rejects credentials, unsupported protocols, and fragments in constructor and setPublicBaseUrl", () => {
    const session = new SharedStreamSession({
      publisher: { kind: "custom" },
      title: "Public Base URL Hardening",
    });

    const invalidCases: Array<{ url: string; pattern: RegExp }> = [
      { url: "https://user:dummy@example.test/share", pattern: /credentials/i },
      { url: "https://user@example.test/share", pattern: /credentials/i },
      { url: "https://:dummy@example.test/share", pattern: /credentials/i },
      { url: "javascript:alert(1)", pattern: /http or https/i },
      { url: "ftp://example.test/share", pattern: /http or https/i },
      { url: "file:///etc/hosts", pattern: /http or https/i },
      { url: "https://example.test/share#frag", pattern: /fragment/i },
      { url: "https://example.test/share#", pattern: /fragment/i },
      { url: "not-a-valid-url", pattern: /valid http/i },
    ];

    const sidecar = new PeekfeedSidecarServer({ session, port: 0 });
    sidecar.setPublicBaseUrl("https://valid.example.test/share/?route=eu1");
    expect(sidecar.shareUrl).toBe("https://valid.example.test/share/?route=eu1");

    for (const { url, pattern } of invalidCases) {
      expect(
        () => new PeekfeedSidecarServer({ session, port: 0, publicBaseUrl: url }),
      ).toThrow(pattern);
      expect(() => sidecar.setPublicBaseUrl(url)).toThrow(pattern);
    }

    // Rejected updates must fail closed and leave the previously valid publicBaseUrl intact.
    expect(sidecar.shareUrl).toBe("https://valid.example.test/share/?route=eu1");
  });

  test("peek_recent_events rejects unsafe, negative, and non-integer afterSeq before calling client", async () => {
    let clientCalls = 0;
    const emptyPageClient: ReadOnlyStreamClient = {
      getStatus: () => VALID_STATUS_SNAPSHOT,
      getRecentEvents: () => {
        clientCalls += 1;
        return [];
      },
      getDiffSummary: () => [],
      searchEvents: () => [],
    };

    const invalidAfterSeqs: unknown[] = [
      9007199254740992, // Number.MAX_SAFE_INTEGER + 1
      -1,
      1.5,
      Number.POSITIVE_INFINITY,
      Number.NaN,
      "5",
      null,
    ];

    for (const [idx, badAfterSeq] of invalidAfterSeqs.entries()) {
      const resp = await handleMcpJsonRpcRequest(
        {
          jsonrpc: "2.0",
          id: `unsafe-afterseq-${idx}`,
          method: "tools/call",
          params: {
            name: "peek_recent_events",
            arguments: { afterSeq: badAfterSeq, limit: 10 },
          },
        },
        emptyPageClient,
      );
      const result = resp?.result as {
        isError?: boolean;
        content?: Array<{ text: string }>;
        structuredContent?: unknown;
      };
      expect(result?.isError).toBe(true);
      expect(result?.structuredContent).toBeUndefined();
      expect(result?.content?.[0]?.text).toMatch(/afterSeq.*non-negative safe integer/i);
    }
    expect(clientCalls).toBe(0);

    // Safe boundary values succeed on an empty page and echo a safe integer nextCursor.
    for (const safeAfterSeq of [0, Number.MAX_SAFE_INTEGER]) {
      const resp = await handleMcpJsonRpcRequest(
        {
          jsonrpc: "2.0",
          id: `safe-afterseq-${safeAfterSeq}`,
          method: "tools/call",
          params: {
            name: "peek_recent_events",
            arguments: { afterSeq: safeAfterSeq, limit: 10 },
          },
        },
        emptyPageClient,
      );
      const result = resp?.result as {
        isError?: boolean;
        structuredContent?: { events: unknown[]; nextCursor: number };
      };
      expect(result?.isError).toBe(false);
      expect(result?.structuredContent?.events).toEqual([]);
      expect(result?.structuredContent?.nextCursor).toBe(safeAfterSeq);
      expect(Number.isSafeInteger(result?.structuredContent?.nextCursor)).toBe(true);
    }
    expect(clientCalls).toBe(2);

    // Direct stream clients and fetchWatchEvents also reject unsafe afterSeq before making requests.
    const session = new SharedStreamSession({
      publisher: { kind: "custom" },
      admissionMode: "auto",
    });
    const guest = session.knock({ guestName: "MCP Guest", agentName: "test" });
    const localClient = new LocalGuestStreamClient(session, guest.guestId);
    expect(() => localClient.getRecentEvents({ afterSeq: 9007199254740992 })).toThrow(
      /afterSeq.*non-negative safe integer/i,
    );

    const remoteClient = new RemoteHttpStreamClient("http://127.0.0.1:1", "DUMMY_TOKEN");
    await expect(remoteClient.getRecentEvents({ afterSeq: 9007199254740992 })).rejects.toThrow(
      /afterSeq.*non-negative safe integer/i,
    );
    await expect(
      fetchWatchEvents("http://127.0.0.1:1", "DUMMY_TOKEN", {
        afterSeq: 9007199254740992,
        limit: 10,
      }),
    ).rejects.toThrow(/afterSeq.*non-negative safe integer/i);
  });

  test("CommandTunnelAdapter buffers split URL chunks per stream and flushes complete tokens on delimiter or EOF", async () => {
    const createMockProc = () => {
      const proc = new EventEmitter() as ChildProcess;
      const stdout = new PassThrough();
      const stderr = new PassThrough();
      let exitCode: number | null = null;
      let killed = false;

      Object.defineProperty(proc, "stdout", { value: stdout });
      Object.defineProperty(proc, "stderr", { value: stderr });
      Object.defineProperty(proc, "exitCode", { get: () => exitCode });
      Object.defineProperty(proc, "killed", { get: () => killed });
      proc.kill = (() => {
        killed = true;
        exitCode = 0;
        queueMicrotask(() => proc.emit("exit", 0, "SIGTERM"));
        return true;
      }) as ChildProcess["kill"];
      return { proc, stdout, stderr };
    };

    // (a) Split write where chunk 1 ends right after the hostname and chunk 2 delivers ?route=eu1\n,
    // with interleaved stderr output that must not corrupt stdout's pending token.
    {
      const { proc, stdout, stderr } = createMockProc();
      const spawnStub = (() => {
        setTimeout(() => stdout.write("Forwarding https://tunnel.example.test"), 5);
        setTimeout(() => stderr.write("INFO tunnel handshake complete\n"), 12);
        setTimeout(() => stdout.write("?route=eu1\n"), 20);
        return proc;
      }) as unknown as typeof spawn;

      const adapter = new CommandTunnelAdapter({
        commandTemplate: "fake-tunnel --port {port}",
        startupTimeoutMs: 2_000,
        spawnImpl: spawnStub,
      });
      const handle = await adapter.start({ localPort: 4173, streamId: "s-split-query" });
      expect(handle.publicUrl).toBe("https://tunnel.example.test/?route=eu1");
      await handle.close();
    }

    // Split across port, path, and a multi-byte UTF-8 sequence in the query string.
    {
      const { proc, stdout } = createMockProc();
      const spawnStub = (() => {
        setTimeout(() => stdout.write(Buffer.from("https://tunnel.example.test")), 5);
        setTimeout(
          () => stdout.write(Buffer.concat([Buffer.from(":8443/share?route=caf"), Buffer.from([0xc3])])),
          12,
        );
        setTimeout(
          () => stdout.write(Buffer.concat([Buffer.from([0xa9]), Buffer.from("\n")])),
          20,
        );
        return proc;
      }) as unknown as typeof spawn;

      const adapter = new CommandTunnelAdapter({
        commandTemplate: "fake-tunnel --port {port}",
        startupTimeoutMs: 2_000,
        spawnImpl: spawnStub,
      });
      const handle = await adapter.start({ localPort: 4173, streamId: "s-split-utf8" });
      expect(handle.publicUrl).toBe("https://tunnel.example.test:8443/share?route=caf%C3%A9");
      await handle.close();
    }

    // EOF terminates a complete URL token even when no trailing whitespace/newline is written.
    {
      const { proc, stdout } = createMockProc();
      const spawnStub = (() => {
        setTimeout(() => {
          stdout.write("https://eof-only.example.test/prefix?route=us1");
          stdout.end();
        }, 5);
        return proc;
      }) as unknown as typeof spawn;

      const adapter = new CommandTunnelAdapter({
        commandTemplate: "fake-tunnel --port {port}",
        startupTimeoutMs: 2_000,
        spawnImpl: spawnStub,
      });
      const handle = await adapter.start({ localPort: 4173, streamId: "s-eof" });
      expect(handle.publicUrl).toBe("https://eof-only.example.test/prefix?route=us1");
      await handle.close();
    }
  });

  test("CommandTunnelAdapter rejects credential-bearing authority URLs instead of partially matching a hostname prefix", async () => {
    const createMockProc = () => {
      const proc = new EventEmitter() as ChildProcess;
      const stdout = new PassThrough();
      const stderr = new PassThrough();
      let exitCode: number | null = null;
      let killed = false;

      Object.defineProperty(proc, "stdout", { value: stdout });
      Object.defineProperty(proc, "stderr", { value: stderr });
      Object.defineProperty(proc, "exitCode", { get: () => exitCode });
      Object.defineProperty(proc, "killed", { get: () => killed });
      proc.kill = (() => {
        killed = true;
        exitCode = 0;
        queueMicrotask(() => proc.emit("exit", 0, "SIGTERM"));
        return true;
      }) as ChildProcess["kill"];
      return { proc, stdout, stderr };
    };

    const credentialCases = [
      {
        line: "Forwarding https://user.example:synthetic-pass@host.example/path -> http://127.0.0.1:4173\n",
        forbidden: ["synthetic-pass", "user.example"],
      },
      {
        line: "Forwarding https://user.example:syn'pass@host.example/path -> http://127.0.0.1:4173\n",
        forbidden: ["syn'pass", "user.example"],
      },
      {
        line: "Forwarding https://user.example:8443@host.example/path -> http://127.0.0.1:4173\n",
        forbidden: ["user.example:8443"],
      },
      {
        line: "Forwarding https://synthetic-token@host.example/path -> http://127.0.0.1:4173\n",
        forbidden: ["synthetic-token"],
      },
      {
        line: "Forwarding https://@host.example/path -> http://127.0.0.1:4173\n",
        forbidden: [],
      },
      {
        line: "Forwarding https://:@host.example/path -> http://127.0.0.1:4173\n",
        forbidden: [],
      },
    ];

    for (const [idx, testCase] of credentialCases.entries()) {
      const { proc, stdout } = createMockProc();
      const spawnStub = (() => {
        setTimeout(() => {
          stdout.write(testCase.line);
          stdout.end();
          setTimeout(() => proc.emit("exit", 0, null), 10);
        }, 5);
        return proc;
      }) as unknown as typeof spawn;

      const adapter = new CommandTunnelAdapter({
        commandTemplate: "fake-tunnel --port {port}",
        startupTimeoutMs: 1_000,
        spawnImpl: spawnStub,
      });
      let earlyExitErr: Error | undefined;
      try {
        await adapter.start({ localPort: 4173, streamId: `s-cred-${idx}` });
      } catch (err) {
        earlyExitErr = err as Error;
      }
      expect(earlyExitErr).toBeDefined();
      expect(earlyExitErr!.message).toMatch(/exited early/i);
      expect(earlyExitErr!.message).toContain("[REDACTED:CREDENTIALS]");
      for (const secret of testCase.forbidden) {
        expect(earlyExitErr!.message).not.toContain(secret);
      }
    }

    // Timeout failure must also redact rejected URL credentials from diagnostic output (even with interleaved stderr).
    {
      const { proc, stdout, stderr } = createMockProc();
      const spawnStub = (() => {
        setTimeout(() => stdout.write("Forwarding https://user.example:synthetic-pass"), 5);
        setTimeout(() => stderr.write("INFO waiting for tunnel\n"), 10);
        setTimeout(() => stdout.write("@host.example/path\n"), 15);
        return proc;
      }) as unknown as typeof spawn;

      const adapter = new CommandTunnelAdapter({
        commandTemplate: "fake-tunnel --port {port}",
        startupTimeoutMs: 80,
        spawnImpl: spawnStub,
      });
      let timeoutErr: Error | undefined;
      try {
        await adapter.start({ localPort: 4173, streamId: "s-cred-timeout" });
      } catch (err) {
        timeoutErr = err as Error;
      }
      expect(timeoutErr).toBeDefined();
      expect(timeoutErr!.message).toMatch(/Timed out/i);
      expect(timeoutErr!.message).toContain("[REDACTED:CREDENTIALS]");
      expect(timeoutErr!.message).not.toContain("synthetic-pass");
      expect(timeoutErr!.message).not.toContain("user.example");
    }

    // Even with a permissive custom urlPattern, credential-bearing URLs must still be rejected without leaking secrets.
    {
      const { proc, stdout } = createMockProc();
      const spawnStub = (() => {
        setTimeout(() => {
          stdout.write("Forwarding https://user.example:synthetic-pass@host.example/path\n");
          stdout.end();
          setTimeout(() => proc.emit("exit", 0, null), 10);
        }, 5);
        return proc;
      }) as unknown as typeof spawn;

      const adapter = new CommandTunnelAdapter({
        commandTemplate: "fake-tunnel --port {port}",
        urlPattern: /https:\/\/\S+/i,
        startupTimeoutMs: 1_000,
        spawnImpl: spawnStub,
      });
      let customPatternErr: Error | undefined;
      try {
        await adapter.start({ localPort: 4173, streamId: "s-cred-custom-pattern" });
      } catch (err) {
        customPatternErr = err as Error;
      }
      expect(customPatternErr).toBeDefined();
      expect(customPatternErr!.message).toMatch(/exited early/i);
      expect(customPatternErr!.message).not.toContain("synthetic-pass");
    }

    // When a credential-bearing URL precedes a valid tunnel URL, skip the credential URL and publish the valid one.
    {
      const { proc, stdout } = createMockProc();
      const spawnStub = (() => {
        setTimeout(() => {
          stdout.write("Proxy https://user.example:pass@host.example/path\n");
          stdout.write("Forwarding https://safe-tunnel.example.test?route=eu1\n");
        }, 5);
        return proc;
      }) as unknown as typeof spawn;

      const adapter = new CommandTunnelAdapter({
        commandTemplate: "fake-tunnel --port {port}",
        startupTimeoutMs: 2_000,
        spawnImpl: spawnStub,
      });
      const handle = await adapter.start({ localPort: 4173, streamId: "s-cred-then-valid" });
      expect(handle.publicUrl).toBe("https://safe-tunnel.example.test/?route=eu1");
      await handle.close();
    }
  });

  test("Read-only and publisher MCP handlers return JSON-RPC errors when notification methods carry an id and null when id-less", async () => {
    const readOnlyClient: ReadOnlyStreamClient = {
      getStatus: () => VALID_STATUS_SNAPSHOT,
      getRecentEvents: () => [],
      getDiffSummary: () => [],
      searchEvents: () => [],
    };
    const publisherServer = new PeekfeedPublisherMcpServer();
    const notificationMethods = ["notifications/initialized", "notifications/cancelled"] as const;
    const validRequestIds: Array<string | number | null> = ["notif-req-1", 42, 0, "", null];

    for (const method of notificationMethods) {
      // True notifications (omitted id or undefined id) must return null on both servers.
      expect(await handleMcpJsonRpcRequest({ jsonrpc: "2.0", method }, readOnlyClient)).toBeNull();
      expect(
        await handleMcpJsonRpcRequest({ jsonrpc: "2.0", id: undefined, method }, readOnlyClient),
      ).toBeNull();
      expect(await publisherServer.handle({ jsonrpc: "2.0", method })).toBeNull();
      expect(await publisherServer.handle({ jsonrpc: "2.0", id: undefined, method })).toBeNull();

      // Requests carrying an id on notification methods must return a JSON-RPC error with matching id.
      for (const id of validRequestIds) {
        const readOnlyResp = await handleMcpJsonRpcRequest(
          { jsonrpc: "2.0", id, method },
          readOnlyClient,
        );
        expect(readOnlyResp).not.toBeNull();
        expect(readOnlyResp?.jsonrpc).toBe("2.0");
        expect(readOnlyResp?.id).toBe(id);
        expect(readOnlyResp?.result).toBeUndefined();
        expect(readOnlyResp?.error?.code).toBe(-32600);
        expect(readOnlyResp?.error?.message).toContain(method);

        const publisherResp = await publisherServer.handle({ jsonrpc: "2.0", id, method });
        expect(publisherResp).not.toBeNull();
        expect(publisherResp?.jsonrpc).toBe("2.0");
        expect(publisherResp?.id).toBe(id);
        expect(publisherResp?.result).toBeUndefined();
        expect(publisherResp?.error?.code).toBe(-32600);
        expect(publisherResp?.error?.message).toContain(method);
      }
    }

    // Verify end-to-end stdio framing for both servers: no output for notifications, error frames for ID-bearing requests.
    const runStdioCheck = async (
      startStdio: (input: PassThrough, output: PassThrough) => { close: () => void },
    ) => {
      const input = new PassThrough();
      const output = new PassThrough();
      let outText = "";
      output.on("data", (chunk) => {
        outText += chunk.toString("utf8");
      });

      const handle = startStdio(input, output);
      try {
        input.write(`${JSON.stringify({ jsonrpc: "2.0", method: "notifications/initialized" })}\n`);
        input.write(`${JSON.stringify({ jsonrpc: "2.0", method: "notifications/cancelled" })}\n`);
        input.write(
          `${JSON.stringify({ jsonrpc: "2.0", id: "init-with-id", method: "notifications/initialized" })}\n`,
        );
        input.write(
          `${JSON.stringify({ jsonrpc: "2.0", id: 7, method: "notifications/cancelled" })}\n`,
        );
        input.end();

        await new Promise((r) => setTimeout(r, 30));
        const lines = outText
          .trim()
          .split("\n")
          .filter(Boolean)
          .map((line) => JSON.parse(line) as { jsonrpc: string; id: unknown; error?: { code: number; message: string } });

        expect(lines).toHaveLength(2);
        expect(lines[0]).toMatchObject({
          jsonrpc: "2.0",
          id: "init-with-id",
          error: { code: -32600 },
        });
        expect(lines[1]).toMatchObject({
          jsonrpc: "2.0",
          id: 7,
          error: { code: -32600 },
        });
      } finally {
        handle.close();
      }
    };

    await runStdioCheck((input, output) => serveMcpOverStdio(readOnlyClient, input, output));
    await runStdioCheck((input, output) => servePublisherMcpOverStdio({}, input, output));
  });

  test("CommandTunnelAdapter preserves apostrophes in unquoted URLs and strips balanced single quotes cleanly", async () => {
    const createMockProc = () => {
      const proc = new EventEmitter() as ChildProcess;
      const stdout = new PassThrough();
      const stderr = new PassThrough();
      let exitCode: number | null = null;
      let killed = false;

      Object.defineProperty(proc, "stdout", { value: stdout });
      Object.defineProperty(proc, "stderr", { value: stderr });
      Object.defineProperty(proc, "exitCode", { get: () => exitCode });
      Object.defineProperty(proc, "killed", { get: () => killed });
      proc.kill = (() => {
        killed = true;
        exitCode = 0;
        queueMicrotask(() => proc.emit("exit", 0, "SIGTERM"));
        return true;
      }) as ChildProcess["kill"];
      return { proc, stdout, stderr };
    };

    // Unquoted URL with apostrophe in path and query string must not be truncated.
    {
      const { proc, stdout } = createMockProc();
      const spawnStub = (() => {
        setTimeout(() => {
          stdout.write("It's forwarding https://host.example/team/o'brien?route=eu1 -> http://127.0.0.1:4173\n");
        }, 5);
        return proc;
      }) as unknown as typeof spawn;

      const adapter = new CommandTunnelAdapter({
        commandTemplate: "fake-tunnel --port {port}",
        startupTimeoutMs: 2_000,
        spawnImpl: spawnStub,
      });
      const handle = await adapter.start({ localPort: 4173, streamId: "s-apostrophe-unquoted" });
      expect(handle.publicUrl).toBe("https://host.example/team/o'brien?route=eu1");
      await handle.close();
    }

    // Unquoted URL split across chunks right around the apostrophe must also publish intact.
    {
      const { proc, stdout } = createMockProc();
      const spawnStub = (() => {
        setTimeout(() => stdout.write("Forwarding https://host.example/team/o"), 5);
        setTimeout(() => stdout.write("'brien?route=eu1\n"), 15);
        return proc;
      }) as unknown as typeof spawn;

      const adapter = new CommandTunnelAdapter({
        commandTemplate: "fake-tunnel --port {port}",
        startupTimeoutMs: 2_000,
        spawnImpl: spawnStub,
      });
      const handle = await adapter.start({ localPort: 4173, streamId: "s-apostrophe-split" });
      expect(handle.publicUrl).toBe("https://host.example/team/o'brien?route=eu1");
      await handle.close();
    }

    // Single-quoted URL must strip surrounding quotes cleanly and publish the full URL.
    {
      const { proc, stdout } = createMockProc();
      const spawnStub = (() => {
        setTimeout(() => {
          stdout.write("Tunnel ready: 'https://host.example/team/alpha?route=eu1'\n");
        }, 5);
        return proc;
      }) as unknown as typeof spawn;

      const adapter = new CommandTunnelAdapter({
        commandTemplate: "fake-tunnel --port {port}",
        startupTimeoutMs: 2_000,
        spawnImpl: spawnStub,
      });
      const handle = await adapter.start({ localPort: 4173, streamId: "s-single-quoted" });
      expect(handle.publicUrl).toBe("https://host.example/team/alpha?route=eu1");
      await handle.close();
    }

    // Key-assigned single-quoted URL and double-quoted JSON URL containing an apostrophe must both work cleanly.
    for (const [idx, outputLine, expectedUrl] of [
      [
        0,
        "url='https://host.example/team/alpha?route=eu1', status='ok'\n",
        "https://host.example/team/alpha?route=eu1",
      ],
      [
        1,
        '{"url":"https://host.example/team/o\'brien?route=eu1"}\n',
        "https://host.example/team/o'brien?route=eu1",
      ],
    ] as const) {
      const { proc, stdout } = createMockProc();
      const spawnStub = (() => {
        setTimeout(() => stdout.write(outputLine), 5);
        return proc;
      }) as unknown as typeof spawn;

      const adapter = new CommandTunnelAdapter({
        commandTemplate: "fake-tunnel --port {port}",
        startupTimeoutMs: 2_000,
        spawnImpl: spawnStub,
      });
      const handle = await adapter.start({ localPort: 4173, streamId: `s-quoted-extra-${idx}` });
      expect(handle.publicUrl).toBe(expectedUrl);
      await handle.close();
    }
  });

  test("verifyPublicInfo rejects redirecting tunnels with redirect: error and leaves active share intact", async () => {
    const tmpBase = mkdtempSync(resolve(tmpdir(), "peekfeed-redirect-verify-"));
    let redirectTarget = "";
    let redirectHits = 0;
    const redirectServer = await startTempServer((req, res) => {
      redirectHits += 1;
      const reqPath = req.url ?? "/";
      res.writeHead(302, { Location: `${redirectTarget}${reqPath}` });
      res.end();
    });

    let launchCount = 0;
    let redirectingTunnelClosed = false;
    const launcher = new PeekfeedLauncherServer({
      workspaceDir: tmpBase,
      renderHtml: () => "",
      disableControlFile: true,
      consentConfigDir: join(tmpBase, "consent"),
      verifyRetryDelayMs: 0,
      discoverOptions: {
        workspaceDir: tmpBase,
        includeDefaultAgentDirs: false,
      },
      tunnelFactory: async ({ localPort }) => {
        launchCount += 1;
        if (launchCount === 1) {
          // Share A: direct, non-redirecting endpoint that serves /api/info with 200 OK.
          return {
            mode: "local_tunnel",
            publicUrl: `http://127.0.0.1:${localPort}`,
            close: async () => {},
          };
        }
        // Share B: redirecting tunnel whose 302 points at Share B's real sidecar /api/info.
        // If verifyPublicInfo followed redirects, it would see Share B's streamId and replace Share A.
        redirectTarget = `http://127.0.0.1:${localPort}`;
        return {
          mode: "local_tunnel",
          publicUrl: redirectServer.baseUrl,
          close: async () => {
            redirectingTunnelClosed = true;
          },
        };
      },
    });

    try {
      const started = await launcher.start();
      const bootstrapRes = await fetch(`${started.localUrl}/api/launcher/bootstrap`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Origin: started.localUrl,
          "Sec-Fetch-Site": "same-origin",
        },
        body: JSON.stringify({ bootstrap: started.bootstrapToken }),
      });
      expect(bootstrapRes.status).toBe(200);
      const { sessionBearer } = (await bootstrapRes.json()) as { sessionBearer: string };
      const getHeaders = {
        Authorization: `Bearer ${sessionBearer}`,
        "Sec-Fetch-Site": "same-origin",
      };
      const postHeaders = {
        Authorization: `Bearer ${sessionBearer}`,
        Origin: started.localUrl,
        "Sec-Fetch-Site": "same-origin",
        "Content-Type": "application/json",
      };

      // 1. Start Share A (non-redirecting) and verify it is active.
      const startARes = await fetch(`${started.localUrl}/api/launcher/start`, {
        method: "POST",
        headers: postHeaders,
        body: JSON.stringify({
          clientRequestId: "33333333-3333-4333-8333-333333333331",
          target: { kind: "demo" },
          admissionMode: "auto",
          online: true,
        }),
      });
      expect(startARes.status).toBe(200);
      const shareA = (await startARes.json()) as { shareId: string; shareUrl: string };
      expect(shareA.shareId).toBeTruthy();

      // 2. Attempt to start Share B over a redirecting tunnel; must fail verification (502 tunnel_unverified).
      const startBRes = await fetch(`${started.localUrl}/api/launcher/start`, {
        method: "POST",
        headers: postHeaders,
        body: JSON.stringify({
          clientRequestId: "33333333-3333-4333-8333-333333333332",
          target: { kind: "demo" },
          admissionMode: "auto",
          online: true,
        }),
      });
      expect(startBRes.status).toBe(502);
      const startBBody = (await startBRes.json()) as { code?: string; error?: string };
      expect(startBBody.code).toBe("tunnel_unverified");
      expect(redirectHits).toBeGreaterThan(0);
      expect(redirectingTunnelClosed).toBe(true);

      // 3. Previously active Share A must remain intact and active.
      const activeRes = await fetch(`${started.localUrl}/api/launcher/active`, {
        headers: getHeaders,
      });
      expect(activeRes.status).toBe(200);
      const activeBody = (await activeRes.json()) as {
        active: boolean;
        share?: { shareId: string; shareUrl: string };
      };
      expect(activeBody.active).toBe(true);
      expect(activeBody.share?.shareId).toBe(shareA.shareId);
      expect(activeBody.share?.shareUrl).toBe(shareA.shareUrl);

      const stateARes = await fetch(`${started.localUrl}/api/host/shares/${shareA.shareId}/state`, {
        headers: getHeaders,
      });
      expect(stateARes.status).toBe(200);
      const stateABody = (await stateARes.json()) as { shareUrl: string; state?: string };
      expect(stateABody.shareUrl).toBe(shareA.shareUrl);

      const infoARes = await fetch(`${shareA.shareUrl}/api/info`, { redirect: "error" });
      expect(infoARes.status).toBe(200);
      const infoABody = (await infoARes.json()) as { streamId?: string };
      expect(infoABody.streamId).toBe(shareA.shareId);
    } finally {
      await launcher.close();
      await redirectServer.close();
      rmSync(tmpBase, { recursive: true, force: true });
    }
  });

  test("CommandTunnelAdapter withholds unfinished credential lines on timeout and redacts incomplete URL credentials on exit", async () => {
    const createMockProc = () => {
      const proc = new EventEmitter() as ChildProcess;
      const stdout = new PassThrough();
      const stderr = new PassThrough();
      let exitCode: number | null = null;
      let killed = false;

      Object.defineProperty(proc, "stdout", { value: stdout });
      Object.defineProperty(proc, "stderr", { value: stderr });
      Object.defineProperty(proc, "exitCode", { get: () => exitCode });
      Object.defineProperty(proc, "killed", { get: () => killed });
      proc.kill = (() => {
        killed = true;
        exitCode = 0;
        queueMicrotask(() => proc.emit("exit", 0, "SIGTERM"));
        return true;
      }) as ChildProcess["kill"];
      return { proc, stdout, stderr };
    };

    // 1. Timeout occurs AFTER "https://dummy-user:synthetic-pass" and BEFORE "@host.example/path\n" arrives.
    {
      const { proc, stdout } = createMockProc();
      let delayedTimer: ReturnType<typeof setTimeout> | undefined;
      const spawnStub = (() => {
        setTimeout(() => {
          stdout.write("INFO booting tunnel\nForwarding https://dummy-user:synthetic-pass");
        }, 5);
        delayedTimer = setTimeout(() => {
          if (!stdout.destroyed) {
            stdout.write("@host.example/path\n");
          }
        }, 250);
        return proc;
      }) as unknown as typeof spawn;

      const adapter = new CommandTunnelAdapter({
        commandTemplate: "fake-tunnel --port {port}",
        startupTimeoutMs: 60,
        spawnImpl: spawnStub,
      });
      let err: Error | undefined;
      try {
        await adapter.start({ localPort: 4173, streamId: "s-timeout-between-cred-chunks" });
      } catch (e) {
        err = e as Error;
      } finally {
        if (delayedTimer) clearTimeout(delayedTimer);
      }
      expect(err).toBeDefined();
      expect(err!.message).toMatch(/Timed out/i);
      expect(err!.message).toContain("INFO booting tunnel");
      expect(err!.message).not.toContain("synthetic-pass");
      expect(err!.message).not.toContain("dummy-user");
    }

    // 2. Timeout occurs after numeric-looking password "https://dummy-user:844399" before "@host" arrives.
    {
      const { proc, stdout } = createMockProc();
      const spawnStub = (() => {
        setTimeout(() => {
          stdout.write("Forwarding https://dummy-user:844399");
        }, 5);
        return proc;
      }) as unknown as typeof spawn;

      const adapter = new CommandTunnelAdapter({
        commandTemplate: "fake-tunnel --port {port}",
        startupTimeoutMs: 50,
        spawnImpl: spawnStub,
      });
      let err: Error | undefined;
      try {
        await adapter.start({ localPort: 4173, streamId: "s-timeout-numeric-pass" });
      } catch (e) {
        err = e as Error;
      }
      expect(err).toBeDefined();
      expect(err!.message).toMatch(/Timed out/i);
      expect(err!.message).not.toContain("dummy-user");
      expect(err!.message).not.toContain("844399");
    }

    // 3. Early exit with unfinished (non-newline-terminated) diagnostic lines must withhold them
    //    even when stream EOF arrives before child exit (e.g. numeric password URLs or unterminated JSON).
    const unfinishedEarlyExitCases: Array<{
      label: string;
      payload: string;
      endBeforeExit: boolean;
      forbidden: string[];
    }> = [
      {
        label: "incomplete credential URL with EOF before exit",
        payload: "INFO booting tunnel\nForwarding https://dummy-user:synthetic-pass",
        endBeforeExit: true,
        forbidden: ["synthetic-pass", "dummy-user"],
      },
      {
        label: "numeric-looking password URL (https://dummy-user:844399) with EOF before exit",
        payload: "INFO booting tunnel\nForwarding https://dummy-user:844399",
        endBeforeExit: true,
        forbidden: ["dummy-user", "844399"],
      },
      {
        label: "numeric-looking password URL (https://dummy-user:844399) with exit before EOF",
        payload: "INFO booting tunnel\nForwarding https://dummy-user:844399",
        endBeforeExit: false,
        forbidden: ["dummy-user", "844399"],
      },
      {
        label: 'unterminated JSON secret ({"token":"synthetic-pass) with EOF before exit',
        payload: 'INFO booting tunnel\n{"token":"synthetic-pass',
        endBeforeExit: true,
        forbidden: ["synthetic-pass"],
      },
      {
        label: 'unterminated JSON secret ({"token":"synthetic-pass) with exit before EOF',
        payload: 'INFO booting tunnel\n{"token":"synthetic-pass',
        endBeforeExit: false,
        forbidden: ["synthetic-pass"],
      },
    ];

    for (const [idx, testCase] of unfinishedEarlyExitCases.entries()) {
      const { proc, stdout } = createMockProc();
      const spawnStub = (() => {
        setTimeout(() => {
          stdout.write(testCase.payload);
          if (testCase.endBeforeExit) {
            stdout.end();
          }
          setTimeout(() => proc.emit("exit", 1, null), 10);
        }, 5);
        return proc;
      }) as unknown as typeof spawn;

      const adapter = new CommandTunnelAdapter({
        commandTemplate: "fake-tunnel --port {port}",
        startupTimeoutMs: 1_000,
        spawnImpl: spawnStub,
      });
      let err: Error | undefined;
      try {
        await adapter.start({ localPort: 4173, streamId: `s-exit-unfinished-${idx}` });
      } catch (e) {
        err = e as Error;
      }
      expect(err, testCase.label).toBeDefined();
      expect(err!.message, testCase.label).toMatch(/exited early/i);
      expect(err!.message, testCase.label).toContain("INFO booting tunnel");
      for (const secret of testCase.forbidden) {
        expect(err!.message, testCase.label).not.toContain(secret);
      }
    }

    // 4. Completed (newline-terminated) lines with incomplete URL credentials or unterminated JSON still redact cleanly.
    {
      const { proc, stdout } = createMockProc();
      const spawnStub = (() => {
        setTimeout(() => {
          stdout.write('Forwarding https://dummy-user:synthetic-pass\n{"token":"synthetic-json-pass\n');
          stdout.end();
          setTimeout(() => proc.emit("exit", 1, null), 10);
        }, 5);
        return proc;
      }) as unknown as typeof spawn;

      const adapter = new CommandTunnelAdapter({
        commandTemplate: "fake-tunnel --port {port}",
        startupTimeoutMs: 1_000,
        spawnImpl: spawnStub,
      });
      let err: Error | undefined;
      try {
        await adapter.start({ localPort: 4173, streamId: "s-exit-completed-incomplete-cred" });
      } catch (e) {
        err = e as Error;
      }
      expect(err).toBeDefined();
      expect(err!.message).toMatch(/exited early/i);
      expect(err!.message).toContain("[REDACTED:CREDENTIALS]");
      expect(err!.message).toContain("[REDACTED:SECRET]");
      expect(err!.message).not.toContain("synthetic-pass");
      expect(err!.message).not.toContain("synthetic-json-pass");
      expect(err!.message).not.toContain("dummy-user");
    }
  });

  test("CommandTunnelAdapter redacts YAML literal (|) and folded (>) block scalar secret bodies across indented and blank lines", async () => {
    const createMockProc = () => {
      const proc = new EventEmitter() as ChildProcess;
      const stdout = new PassThrough();
      const stderr = new PassThrough();
      let exitCode: number | null = null;
      let killed = false;

      Object.defineProperty(proc, "stdout", { value: stdout });
      Object.defineProperty(proc, "stderr", { value: stderr });
      Object.defineProperty(proc, "exitCode", { get: () => exitCode });
      Object.defineProperty(proc, "killed", { get: () => killed });
      proc.kill = (() => {
        killed = true;
        exitCode = 0;
        queueMicrotask(() => proc.emit("exit", 0, "SIGTERM"));
        return true;
      }) as ChildProcess["kill"];
      return { proc, stdout, stderr };
    };

    const yamlCases: Array<{
      label: string;
      payload: string;
      forbidden: string[];
      expectedVisible: string[];
    }> = [
      {
        label: "literal block scalar (|) with blank lines inside body",
        payload: [
          "password: |",
          "  synthetic-literal-one",
          "",
          "  synthetic-literal-two",
          "username: public-literal-user",
          "",
        ].join("\n"),
        forbidden: ["synthetic-literal-one", "synthetic-literal-two"],
        expectedVisible: ["password: [REDACTED:SECRET]", "username: public-literal-user"],
      },
      {
        label: "folded block scalar with strip chomping (>-) and nested indentation",
        payload: [
          "config:",
          "  password: >-",
          "    synthetic-folded-one",
          "      synthetic-folded-nested",
          "  ",
          "    synthetic-folded-two",
          "  username: public-folded-user",
          "",
        ].join("\n"),
        forbidden: ["synthetic-folded-one", "synthetic-folded-nested", "synthetic-folded-two"],
        expectedVisible: ["config:", "  password: [REDACTED:SECRET]", "  username: public-folded-user"],
      },
      {
        label: "explicit indentation and chomping indicators (|2-, >+2, |-2, >2+)",
        payload: [
          "password: |2-",
          "  synthetic-indented-literal",
          "api_key: >+2 # trailing comment",
          "",
          "  synthetic-indented-folded",
          "db_secret: |-2",
          "  synthetic-strip-first",
          "auth_token: >2+",
          "  synthetic-keep-second",
          "status: public-ok",
          "",
        ].join("\n"),
        forbidden: [
          "synthetic-indented-literal",
          "synthetic-indented-folded",
          "synthetic-strip-first",
          "synthetic-keep-second",
          "trailing comment",
        ],
        expectedVisible: ["status: public-ok"],
      },
      {
        label: "sequence item YAML block scalar and quoted secret key",
        payload: [
          "entries:",
          "  - client_secret: |+",
          "      synthetic-seq-secret",
          "    role: public-entry",
          '  "access_token": >',
          "    synthetic-quoted-key-secret",
          "  region: eu-central",
          "",
        ].join("\n"),
        forbidden: ["synthetic-seq-secret", "synthetic-quoted-key-secret"],
        expectedVisible: ["    role: public-entry", "  region: eu-central"],
      },
    ];

    for (const [idx, testCase] of yamlCases.entries()) {
      const { proc, stdout } = createMockProc();
      const spawnStub = (() => {
        setTimeout(() => {
          stdout.write(testCase.payload);
          stdout.end();
          setTimeout(() => proc.emit("exit", 1, null), 10);
        }, 5);
        return proc;
      }) as unknown as typeof spawn;

      const adapter = new CommandTunnelAdapter({
        commandTemplate: "fake-tunnel --port {port}",
        startupTimeoutMs: 1_000,
        spawnImpl: spawnStub,
      });

      let err: Error | undefined;
      try {
        await adapter.start({ localPort: 4173, streamId: `s-yaml-block-${idx}` });
      } catch (e) {
        err = e as Error;
      }
      expect(err, testCase.label).toBeDefined();
      expect(err!.message, testCase.label).toMatch(/exited early/i);
      for (const secret of testCase.forbidden) {
        expect(err!.message, testCase.label).not.toContain(secret);
      }
      for (const visible of testCase.expectedVisible) {
        expect(err!.message, testCase.label).toContain(visible);
      }
    }
  });

  test("CommandTunnelAdapter suppresses multiline quoted secret continuations on stderr across exit, timeout, and oversized lines", async () => {
    const createMockProc = () => {
      const proc = new EventEmitter() as ChildProcess;
      const stdout = new PassThrough();
      const stderr = new PassThrough();
      let exitCode: number | null = null;
      let killed = false;

      Object.defineProperty(proc, "stdout", { value: stdout });
      Object.defineProperty(proc, "stderr", { value: stderr });
      Object.defineProperty(proc, "exitCode", { get: () => exitCode });
      Object.defineProperty(proc, "killed", { get: () => killed });
      proc.kill = (() => {
        killed = true;
        exitCode = 0;
        queueMicrotask(() => proc.emit("exit", 0, "SIGTERM"));
        return true;
      }) as ChildProcess["kill"];
      return { proc, stdout, stderr };
    };

    const cases: Array<{
      label: string;
      payload: string;
      mode: "exit" | "timeout";
      forbidden: string[];
      expectedVisible: string[];
    }> = [
      {
        label: "two-line JSON quoted token on stderr (early exit)",
        payload: 'INFO booting\n{"token": "line1-part\nline2-secret"}\nINFO done\n',
        mode: "exit",
        forbidden: ["line1-part", "line2-secret"],
        expectedVisible: ["INFO booting", "INFO done", "[REDACTED:SECRET]"],
      },
      {
        label: "two-line JSON quoted token on stderr (timeout)",
        payload: 'INFO booting\n{"token": "timeout-line1-part\ntimeout-line2-secret"}\nINFO waiting\n',
        mode: "timeout",
        forbidden: ["timeout-line1-part", "timeout-line2-secret"],
        expectedVisible: ["INFO booting", "INFO waiting", "[REDACTED:SECRET]"],
      },
      {
        label: "multi-line (3+ lines) JSON password with escaped quotes in continuation",
        payload: [
          "INFO starting",
          '{"password": "multi-line-one',
          'multi-line-two-\\"escaped\\"',
          "multi-line-three",
          'multi-line-four", "status": "ok"}',
          "INFO finished",
          "",
        ].join("\n"),
        mode: "exit",
        forbidden: [
          "multi-line-one",
          "multi-line-two",
          "escaped",
          "multi-line-three",
          "multi-line-four",
        ],
        expectedVisible: ["INFO starting", '"status": "ok"', "INFO finished"],
      },
      {
        label: "multi-line KV double- and single-quoted secrets on stderr",
        payload: [
          'api_key="kv-double-line1',
          "kv-double-line2",
          'kv-double-line3"',
          "password='kv-single-line1",
          "kv-single-line2'",
          "INFO kv-complete",
          "",
        ].join("\n"),
        mode: "exit",
        forbidden: [
          "kv-double-line1",
          "kv-double-line2",
          "kv-double-line3",
          "kv-single-line1",
          "kv-single-line2",
        ],
        expectedVisible: ["INFO kv-complete"],
      },
      {
        label: "unterminated JSON secret line followed by another JSON/KV secret line",
        payload: [
          '{"password": "truncated-line1-secret',
          '{"token": "following-json-secret"}',
          '{"client_secret": "truncated-line3-secret',
          'auth_token="following-kv-secret"',
          "INFO after-truncated",
          "",
        ].join("\n"),
        mode: "exit",
        forbidden: [
          "truncated-line1-secret",
          "following-json-secret",
          "truncated-line3-secret",
          "following-kv-secret",
        ],
        expectedVisible: ["INFO after-truncated", "[REDACTED:SECRET]"],
      },
      {
        label: "oversized opening line with unterminated quoted secret fails closed on continuation line",
        payload: `{"token": "${"x".repeat(17_000)}\noversized-line2-secret"}\nINFO after-oversized-open\n`,
        mode: "exit",
        forbidden: ["oversized-line2-secret"],
        expectedVisible: ["INFO after-oversized-open"],
      },
      {
        label: "oversized continuation line inside open quoted secret fails closed through later line",
        payload: `{"password": "open-line1-secret\n${"y".repeat(17_000)}"\npost-oversized-secret"}\nINFO after-oversized-cont\n`,
        mode: "exit",
        forbidden: ["open-line1-secret", "post-oversized-secret"],
        expectedVisible: ["INFO after-oversized-cont"],
      },
    ];

    for (const [idx, testCase] of cases.entries()) {
      const { proc, stderr } = createMockProc();
      const spawnStub = (() => {
        setTimeout(() => {
          stderr.write(testCase.payload);
          if (testCase.mode === "exit") {
            stderr.end();
            setTimeout(() => proc.emit("exit", 1, null), 10);
          }
        }, 5);
        return proc;
      }) as unknown as typeof spawn;

      const adapter = new CommandTunnelAdapter({
        commandTemplate: "fake-tunnel --port {port}",
        startupTimeoutMs: testCase.mode === "timeout" ? 60 : 1_000,
        spawnImpl: spawnStub,
      });

      let err: Error | undefined;
      try {
        await adapter.start({ localPort: 4173, streamId: `s-multiline-quoted-${idx}` });
      } catch (e) {
        err = e as Error;
      }
      expect(err, testCase.label).toBeDefined();
      expect(err!.message, testCase.label).toMatch(
        testCase.mode === "timeout" ? /Timed out/i : /exited early/i,
      );
      for (const secret of testCase.forbidden) {
        expect(err!.message, testCase.label).not.toContain(secret);
      }
      for (const visible of testCase.expectedVisible) {
        expect(err!.message, testCase.label).toContain(visible);
      }
    }
  });

  test("CommandTunnelAdapter diagnostic truncation never leaks password values when 4000-char cutoff lands inside the key", async () => {
    const createMockProc = () => {
      const proc = new EventEmitter() as ChildProcess;
      const stdout = new PassThrough();
      const stderr = new PassThrough();
      let exitCode: number | null = null;
      let killed = false;

      Object.defineProperty(proc, "stdout", { value: stdout });
      Object.defineProperty(proc, "stderr", { value: stderr });
      Object.defineProperty(proc, "exitCode", { get: () => exitCode });
      Object.defineProperty(proc, "killed", { get: () => killed });
      proc.kill = (() => {
        killed = true;
        exitCode = 0;
        queueMicrotask(() => proc.emit("exit", 0, "SIGTERM"));
        return true;
      }) as ChildProcess["kill"];
      return { proc, stdout, stderr };
    };

    // Total raw length = 101 + 25 + 3983 = 4109; raw slice(-4000) starts at offset 109 ("ord: synthetic-pass\n...").
    const cases: Array<{ label: string; payload: string }> = [
      {
        label: "multiline cutoff inside password key",
        payload: `${"a".repeat(100)}\npassword: synthetic-pass\n${"b".repeat(3982)}\n`,
      },
      {
        label: "single-line cutoff inside password key",
        payload: `${"a".repeat(100)} password: synthetic-pass ${"b".repeat(3982)}\n`,
      },
      {
        label: "YAML indented multiline password pushed past 4000-char boundary",
        payload: `${"a".repeat(100)}\npassword:\n  synthetic-pass\n${"b".repeat(3982)}\n`,
      },
      {
        label: "oversized single line exceeding pending line cap",
        payload: `${"a".repeat(17_000)} password: synthetic-pass ${"b".repeat(500)}\nINFO tail line\n`,
      },
    ];

    for (const [idx, testCase] of cases.entries()) {
      const { proc, stdout } = createMockProc();
      const spawnStub = (() => {
        setTimeout(() => {
          stdout.write(testCase.payload);
          stdout.end();
          setTimeout(() => proc.emit("exit", 1, null), 10);
        }, 5);
        return proc;
      }) as unknown as typeof spawn;

      const adapter = new CommandTunnelAdapter({
        commandTemplate: "fake-tunnel --port {port}",
        startupTimeoutMs: 1_000,
        spawnImpl: spawnStub,
      });

      let err: Error | undefined;
      try {
        await adapter.start({ localPort: 4173, streamId: `s-trunc-${idx}` });
      } catch (e) {
        err = e as Error;
      }
      expect(err, testCase.label).toBeDefined();
      expect(err!.message, testCase.label).toMatch(/exited early/i);
      expect(err!.message, testCase.label).not.toContain("synthetic-pass");
    }
  });

  test("CommandTunnelAdapter preserves interior apostrophes inside single-quoted URLs including across chunk boundaries", async () => {
    const createMockProc = () => {
      const proc = new EventEmitter() as ChildProcess;
      const stdout = new PassThrough();
      const stderr = new PassThrough();
      let exitCode: number | null = null;
      let killed = false;

      Object.defineProperty(proc, "stdout", { value: stdout });
      Object.defineProperty(proc, "stderr", { value: stderr });
      Object.defineProperty(proc, "exitCode", { get: () => exitCode });
      Object.defineProperty(proc, "killed", { get: () => killed });
      proc.kill = (() => {
        killed = true;
        exitCode = 0;
        queueMicrotask(() => proc.emit("exit", 0, "SIGTERM"));
        return true;
      }) as ChildProcess["kill"];
      return { proc, stdout, stderr };
    };

    const cases: Array<{
      label: string;
      chunks: string[];
      endStream?: boolean;
      expectedUrl: string;
    }> = [
      {
        label: "single-quoted URL with interior apostrophe in one chunk",
        chunks: ["Tunnel ready: 'https://host.example/team/o'brien?route=eu1'\n"],
        expectedUrl: "https://host.example/team/o'brien?route=eu1",
      },
      {
        label: "single-quoted URL split right BEFORE interior apostrophe and BEFORE closing quote",
        chunks: [
          "Tunnel ready: 'https://host.example/team/o",
          "'brien",
          "?route=eu1'",
          "\n",
        ],
        expectedUrl: "https://host.example/team/o'brien?route=eu1",
      },
      {
        label: "single-quoted URL split right AFTER interior apostrophe",
        chunks: [
          "Tunnel ready: 'https://host.example/team/o'",
          "brien?route=eu1'\n",
        ],
        expectedUrl: "https://host.example/team/o'brien?route=eu1",
      },
      {
        label: "key-assigned single-quoted URL with interior apostrophe and trailing comma + space",
        chunks: ["url='https://host.example/team/o", "'brien?route=eu1', status='ok'\n"],
        expectedUrl: "https://host.example/team/o'brien?route=eu1",
      },
      {
        label: "key-assigned single-quoted URL with interior apostrophe and adjacent field without space",
        chunks: ["url='https://host.example/team/o'brien?route=eu1',status='ok'\n"],
        expectedUrl: "https://host.example/team/o'brien?route=eu1",
      },
      {
        label: "parenthesized single-quoted URL with interior apostrophe",
        chunks: ["('https://host.example/team/o'brien?route=eu1')\n"],
        expectedUrl: "https://host.example/team/o'brien?route=eu1",
      },
      {
        label: "multiple interior apostrophes in single-quoted URL terminated by EOF",
        chunks: ["'https://host.example/team/o'brien", "/d'angelo?route=eu1'"],
        endStream: true,
        expectedUrl: "https://host.example/team/o'brien/d'angelo?route=eu1",
      },
    ];

    for (const [idx, testCase] of cases.entries()) {
      const { proc, stdout } = createMockProc();
      const spawnStub = (() => {
        testCase.chunks.forEach((chunk, chunkIdx) => {
          setTimeout(() => {
            stdout.write(chunk);
            if (testCase.endStream && chunkIdx === testCase.chunks.length - 1) {
              stdout.end();
            }
          }, 5 + chunkIdx * 10);
        });
        return proc;
      }) as unknown as typeof spawn;

      const adapter = new CommandTunnelAdapter({
        commandTemplate: "fake-tunnel --port {port}",
        startupTimeoutMs: 2_000,
        spawnImpl: spawnStub,
      });

      const handle = await adapter.start({ localPort: 4173, streamId: `s-quoted-apostrophe-${idx}` });
      expect(handle.publicUrl, testCase.label).toBe(testCase.expectedUrl);
      await handle.close();
    }
  });

  test("CLI shutdown surfaces teardown failures, retains cleanup handle for retry, and exits cleanly once retry succeeds", async () => {
    // 1. Tunnel transport close() failure must not exit immediately; it retains the handle so retry can succeed.
    {
      const calls: string[] = [];
      const errors: string[] = [];
      const exitCodes: number[] = [];
      let retainedCalls = 0;
      let completeCalls = 0;
      let transportCloseAttempts = 0;

      const cleanup = createShareCleanup(() => ({
        removeHostMetadata: () => {
          calls.push("removeHostMetadata");
        },
        guestSidecar: {
          stopAndTerminate: (reason) => {
            calls.push(`guestSidecar.stopAndTerminate:${reason}`);
          },
          close: async () => {
            calls.push("guestSidecar.close");
          },
        },
        hostServer: {
          stopAndTerminate: (reason) => {
            calls.push(`hostServer.stopAndTerminate:${reason}`);
          },
          close: async () => {
            calls.push("hostServer.close");
          },
        },
        adapterStops: [
          async () => {
            calls.push("adapter[0].stop");
          },
        ],
        transportHandle: {
          close: async () => {
            transportCloseAttempts += 1;
            calls.push(`transportHandle.close#${transportCloseAttempts}`);
            if (transportCloseAttempts === 1) {
              throw new Error("Failed to terminate tunnel process tree\x1b[31m (taskkill exit code 1)\x1b[0m");
            }
          },
        },
      }));

      const shutdown = createShareShutdown({
        clearExpiryWatcher: () => calls.push("clearExpiryWatcher"),
        stopTui: () => calls.push("stopTui"),
        cleanup,
        onError: (msg) => errors.push(msg),
        onFailureRetained: () => {
          retainedCalls += 1;
        },
        onComplete: () => {
          completeCalls += 1;
        },
        exit: (code) => exitCodes.push(code),
      });

      await shutdown();
      expect(calls).toEqual([
        "clearExpiryWatcher",
        "stopTui",
        "removeHostMetadata",
        "guestSidecar.stopAndTerminate:stream_stopped",
        "hostServer.stopAndTerminate:stream_stopped",
        "adapter[0].stop",
        "transportHandle.close#1",
        "guestSidecar.close",
        "hostServer.close",
      ]);
      // Handle is retained on failure instead of immediately calling process.exit(1).
      expect(exitCodes).toEqual([]);
      expect(retainedCalls).toBe(1);
      expect(completeCalls).toBe(0);
      expect(errors.some((e) => e.includes("tunnel transport"))).toBe(true);
      expect(
        errors.some((e) => e.includes("Failed to terminate tunnel process tree (taskkill exit code 1)")),
      ).toBe(true);
      expect(errors.every((e) => !e.includes("\x1b"))).toBe(true);

      // Retrying shutdown only re-attempts the failed transportHandle.close() and exits 0 once clean.
      await shutdown();
      expect(calls).toEqual([
        "clearExpiryWatcher",
        "stopTui",
        "removeHostMetadata",
        "guestSidecar.stopAndTerminate:stream_stopped",
        "hostServer.stopAndTerminate:stream_stopped",
        "adapter[0].stop",
        "transportHandle.close#1",
        "guestSidecar.close",
        "hostServer.close",
        "clearExpiryWatcher",
        "stopTui",
        "transportHandle.close#2",
      ]);
      expect(exitCodes).toEqual([0]);
      expect(completeCalls).toBe(1);

      // Once completed, subsequent shutdown calls are idempotent no-ops.
      await shutdown();
      expect(transportCloseAttempts).toBe(2);
      expect(exitCodes).toEqual([0]);
    }

    // 2. Multiple cleanup failures across sync/async steps still run all remaining steps and report every failure.
    {
      const calls: string[] = [];
      const errors: string[] = [];
      const exitCodes: number[] = [];

      const shutdown = createShareShutdown({
        cleanup: () =>
          cleanupShareResources({
            removeHostMetadata: () => {
              calls.push("removeHostMetadata");
              throw new Error("host.json unlink failed");
            },
            guestSidecar: {
              stopAndTerminate: () => {
                calls.push("guestSidecar.stop");
              },
              close: async () => {
                calls.push("guestSidecar.close");
                throw new Error("guest socket close failed");
              },
            },
            hostServer: {
              stopAndTerminate: () => {
                calls.push("hostServer.stop");
              },
              close: async () => {
                calls.push("hostServer.close");
              },
            },
            adapterStops: [
              async () => {
                calls.push("adapter[0].stop");
                throw new Error("watcher stop failed");
              },
              () => {
                calls.push("adapter[1].stop");
              },
            ],
            transportHandle: {
              close: async () => {
                calls.push("transportHandle.close");
                throw new Error("tunnel teardown failed");
              },
            },
          }),
        onError: (msg) => errors.push(msg),
        exit: (code) => exitCodes.push(code),
        maxFailedAttempts: 1,
      });

      await shutdown();
      expect(calls).toEqual([
        "removeHostMetadata",
        "guestSidecar.stop",
        "hostServer.stop",
        "adapter[0].stop",
        "adapter[1].stop",
        "transportHandle.close",
        "guestSidecar.close",
        "hostServer.close",
      ]);
      expect(exitCodes).toEqual([1]);
      expect(errors).toHaveLength(4);
      expect(errors.some((e) => e.includes("host.json unlink failed"))).toBe(true);
      expect(errors.some((e) => e.includes("watcher stop failed"))).toBe(true);
      expect(errors.some((e) => e.includes("tunnel teardown failed"))).toBe(true);
      expect(errors.some((e) => e.includes("guest socket close failed"))).toBe(true);
    }

    // 3. Clean teardown exits 0 and concurrent shutdown invocations share one cleanup run.
    {
      let cleanupCalls = 0;
      const errors: string[] = [];
      const exitCodes: number[] = [];

      const shutdown = createShareShutdown({
        cleanup: async () => {
          cleanupCalls += 1;
          return cleanupShareResources({
            guestSidecar: { stopAndTerminate: () => {}, close: async () => {} },
            hostServer: { stopAndTerminate: () => {}, close: async () => {} },
            adapterStops: [],
            transportHandle: { close: async () => {} },
          });
        },
        onError: (msg) => errors.push(msg),
        exit: (code) => exitCodes.push(code),
      });

      await Promise.all([shutdown(), shutdown()]);
      expect(cleanupCalls).toBe(1);
      expect(errors).toEqual([]);
      expect(exitCodes).toEqual([0]);
    }
  });

  test("CommandTunnelAdapter tracks multiline secrets opened past the 16 KiB oversized-line cap", async () => {
    const createMockProc = () => {
      const proc = new EventEmitter() as ChildProcess;
      const stdout = new PassThrough();
      const stderr = new PassThrough();
      let exitCode: number | null = null;
      let killed = false;

      Object.defineProperty(proc, "stdout", { value: stdout });
      Object.defineProperty(proc, "stderr", { value: stderr });
      Object.defineProperty(proc, "exitCode", { get: () => exitCode });
      Object.defineProperty(proc, "killed", { get: () => killed });
      proc.kill = (() => {
        killed = true;
        exitCode = 0;
        queueMicrotask(() => proc.emit("exit", 0, "SIGTERM"));
        return true;
      }) as ChildProcess["kill"];
      return { proc, stdout, stderr };
    };

    const cases: Array<{
      label: string;
      payload: string;
      mode: "exit" | "timeout";
      forbidden: string[];
      expectedVisible: string[];
    }> = [
      {
        label: "PEM private key opened in discarded overflow suffix (exit)",
        payload: `${"a".repeat(17_000)} -----BEGIN RSA PRIVATE KEY-----\nMIIE-overflow-pem-secret-body\n-----END RSA PRIVATE KEY-----\nINFO after-overflow-pem\n`,
        mode: "exit",
        forbidden: ["MIIE-overflow-pem-secret-body"],
        expectedVisible: ["INFO after-overflow-pem"],
      },
      {
        label: "curl credential continued from discarded overflow suffix",
        payload: `${"a".repeat(17_000)} curl -u \\\n  alice:buttercup\n`,
        mode: "exit",
        forbidden: ["alice:buttercup"],
        expectedVisible: ["oversized line omitted"],
      },
      {
        label: "PEM private key split across 16 KiB boundary (timeout)",
        payload: `${"a".repeat(16_380)}-----BEGIN PRIVATE KEY-----\nMIIE-split-pem-secret-body\n-----END PRIVATE KEY-----\nINFO after-split-pem\n`,
        mode: "timeout",
        forbidden: ["MIIE-split-pem-secret-body"],
        expectedVisible: ["INFO after-split-pem"],
      },
      {
        label: "JSON multiline quoted password opened in discarded overflow suffix",
        payload: `${"a".repeat(17_000)} {"password": "overflow-json-line1\noverflow-json-line2-secret"}\nINFO after-overflow-json\n`,
        mode: "exit",
        forbidden: ["overflow-json-line1", "overflow-json-line2-secret"],
        expectedVisible: ["INFO after-overflow-json"],
      },
      {
        label: "KV single-quoted multiline secret split across 16 KiB boundary",
        payload: `${"a".repeat(16_379)} api_key='split-kv-line1\nsplit-kv-line2-secret'\nINFO after-split-kv\n`,
        mode: "exit",
        forbidden: ["split-kv-line1", "split-kv-line2-secret"],
        expectedVisible: ["INFO after-split-kv"],
      },
      {
        label: "Prefixed KV single-quoted multiline secret split across 16 KiB boundary",
        payload: `${"a".repeat(16_380)}_api_key='prefixed-kv-line1\nprefixed-kv-line2-secret'\nINFO after-prefixed-kv\n`,
        mode: "exit",
        forbidden: ["prefixed-kv-line1", "prefixed-kv-line2-secret"],
        expectedVisible: ["INFO after-prefixed-kv"],
      },
      {
        label: "YAML block scalar opened past 16 KiB of spaces",
        payload: `password:${" ".repeat(17_000)}|\n  yaml-overflow-secret-line2\nINFO after-overflow-yaml\n`,
        mode: "exit",
        forbidden: ["yaml-overflow-secret-line2"],
        expectedVisible: ["INFO after-overflow-yaml"],
      },
      {
        label: "secret-key-only line with >16 KiB spaces and comment",
        payload: `password:${" ".repeat(17_000)}# trailing note\n  indented-overflow-secret\nINFO after-overflow-indented\n`,
        mode: "exit",
        forbidden: ["indented-overflow-secret"],
        expectedVisible: ["[REDACTED:SECRET]", "INFO after-overflow-indented"],
      },
      {
        label: "indented quoted secret under secret-key-only line overflowing before closing quote",
        payload: `password:\n  "${"x".repeat(17_000)}\nunindented-overflow-secret"\nINFO after-indented-quote\n`,
        mode: "exit",
        forbidden: ["unindented-overflow-secret"],
        expectedVisible: ["INFO after-indented-quote"],
      },
    ];

    for (const [idx, testCase] of cases.entries()) {
      const { proc, stderr } = createMockProc();
      const spawnStub = (() => {
        setTimeout(() => {
          stderr.write(testCase.payload);
          if (testCase.mode === "exit") {
            stderr.end();
            setTimeout(() => proc.emit("exit", 1, null), 10);
          }
        }, 5);
        return proc;
      }) as unknown as typeof spawn;

      const adapter = new CommandTunnelAdapter({
        commandTemplate: "fake-tunnel --port {port}",
        startupTimeoutMs: testCase.mode === "timeout" ? 60 : 1_000,
        spawnImpl: spawnStub,
      });

      let err: Error | undefined;
      try {
        await adapter.start({ localPort: 4173, streamId: `s-overflow-state-${idx}` });
      } catch (e) {
        err = e as Error;
      }
      expect(err, testCase.label).toBeDefined();
      expect(err!.message, testCase.label).toMatch(
        testCase.mode === "timeout" ? /Timed out/i : /exited early/i,
      );
      for (const secret of testCase.forbidden) {
        expect(err!.message, testCase.label).not.toContain(secret);
      }
      for (const visible of testCase.expectedVisible) {
        expect(err!.message, testCase.label).toContain(visible);
      }
    }
  });

  test("MCP startup banner logs only origin, redacting path credentials, query credentials, fragments, and userinfo", async () => {
    expect(
      formatRedactedShareUrlForLog(
        "https://user:DUMMY_PASS_1@share.example.test/s/DUMMY_CAP_PATH_TOK?route=eu1&token=DUMMY_QUERY_TOK#DUMMY_FRAG",
      ),
    ).toBe("https://share.example.test");
    expect(formatRedactedShareUrlForLog("https://share.example.test/s/demo#DUMMY_FRAG")).toBe(
      "https://share.example.test",
    );
    expect(formatRedactedShareUrlForLog("https://share.example.test/")).toBe(
      "https://share.example.test",
    );
    expect(formatRedactedShareUrlForLog("not-a-valid-url?token=DUMMY_TOK")).toBe("[redacted-url]");
    expect(formatRedactedShareUrlForLog("javascript:alert(1)?token=DUMMY_TOK")).toBe(
      "[redacted-url]",
    );

    const guestToken = "DUMMY_MCP_BANNER_GUEST_TOKEN";
    const pathCapToken = "DUMMY_PATH_CAP_TOKEN_42";
    const { baseUrl, close } = await startTempServer((req, res) => {
      const parsed = new URL(req.url ?? "/", "http://127.0.0.1");
      res.setHeader("Content-Type", "application/json");
      if (
        req.method === "GET" &&
        parsed.pathname === `/s/${pathCapToken}/api/stream/status` &&
        parsed.searchParams.get("token") === "DUMMY_QUERY_CRED_99"
      ) {
        res.end(JSON.stringify(VALID_STATUS_SNAPSHOT));
        return;
      }
      res.statusCode = 404;
      res.end("{}");
    });

    const cliCwd = mkdtempSync(join(tmpdir(), "peekfeed-cli-mcp-banner-"));
    try {
      const shareUrl = `${baseUrl}/s/${pathCapToken}?route=eu1&token=DUMMY_QUERY_CRED_99&sig=DUMMY_SIG_88#DUMMY_HASH_77`;
      const proc = Bun.spawn(
        ["bun", "--no-env-file", "run", CLI_ENTRY_PATH, "mcp", shareUrl, "--token", guestToken],
        {
          cwd: cliCwd,
          stdin: "pipe",
          stdout: "pipe",
          stderr: "pipe",
        },
      );
      proc.stdin.write(
        `${JSON.stringify({
          jsonrpc: "2.0",
          id: "mcp-banner-redaction",
          method: "tools/call",
          params: { name: "peek_status", arguments: {} },
        })}\n`,
      );
      proc.stdin.end();

      const [stdout, stderr] = await Promise.all([
        new Response(proc.stdout).text(),
        new Response(proc.stderr).text(),
      ]);
      await proc.exited;

      const rpcLine = stdout
        .split("\n")
        .map((l) => l.trim())
        .find((l) => l.startsWith("{"));
      expect(rpcLine).toBeDefined();
      const rpcResp = JSON.parse(rpcLine!) as {
        id: string;
        result?: { isError?: boolean; structuredContent?: { streamId?: string } };
      };
      expect(rpcResp.id).toBe("mcp-banner-redaction");
      expect(rpcResp.result?.isError).toBe(false);
      expect(rpcResp.result?.structuredContent?.streamId).toBe("s-1");

      expect(stderr).toContain(`Read-only MCP stdio server ready for ${baseUrl}\n`);
      expect(stderr).not.toContain(pathCapToken);
      expect(stderr).not.toContain("/s/");
      expect(stderr).not.toContain("DUMMY_QUERY_CRED_99");
      expect(stderr).not.toContain("DUMMY_SIG_88");
      expect(stderr).not.toContain("DUMMY_HASH_77");
      expect(stderr).not.toContain("route=eu1");
      expect(stderr).not.toContain(guestToken);
    } finally {
      rmSync(cliCwd, { recursive: true, force: true });
      await close();
    }
  });

  test("PeekfeedLauncherServer caps public /api/info verification response size and cancels oversized streams", async () => {
    const tmpBase = mkdtempSync(resolve(tmpdir(), "peekfeed-launcher-info-cap-"));
    const chunkBytes = 16 * 1024;
    const totalTargetBytes = 10 * 1024 * 1024;
    let mode: "streaming" | "content_length" = "streaming";
    let streamingBytesProduced = 0;
    let streamingCancelledCount = 0;
    let streamingAbortedCount = 0;
    let contentLengthBodyReadCount = 0;
    let contentLengthCancelledCount = 0;
    let tunnelClosedCount = 0;

    const launcher = new PeekfeedLauncherServer({
      workspaceDir: tmpBase,
      renderHtml: () => "",
      disableControlFile: true,
      consentConfigDir: join(tmpBase, "consent"),
      verifyRetryDelayMs: 0,
      discoverOptions: {
        workspaceDir: tmpBase,
        includeDefaultAgentDirs: false,
      },
      tunnelFactory: async () => ({
        mode: "local_tunnel",
        publicUrl: "https://untrusted-tunnel.example.test",
        close: async () => {
          tunnelClosedCount += 1;
        },
      }),
      publicInfoFetcher: async (_url, init) => {
        if (mode === "streaming") {
          let producedThisAttempt = 0;
          init?.signal?.addEventListener("abort", () => {
            streamingAbortedCount += 1;
          });
          const stream = new ReadableStream<Uint8Array>({
            pull(controller) {
              if (producedThisAttempt >= totalTargetBytes) {
                controller.close();
                return;
              }
              producedThisAttempt += chunkBytes;
              streamingBytesProduced += chunkBytes;
              controller.enqueue(new Uint8Array(chunkBytes).fill(0x78));
            },
            cancel() {
              streamingCancelledCount += 1;
            },
          });
          return new Response(stream, {
            status: 200,
            headers: { "Content-Type": "application/json" },
          });
        }

        const stream = new ReadableStream<Uint8Array>({
          pull(controller) {
            contentLengthBodyReadCount += 1;
            controller.enqueue(new Uint8Array(1024).fill(0x78));
          },
          cancel() {
            contentLengthCancelledCount += 1;
          },
        });
        return new Response(stream, {
          status: 200,
          headers: {
            "Content-Type": "application/json",
            "Content-Length": String(50 * 1024 * 1024),
          },
        });
      },
    });

    try {
      const started = await launcher.start();
      const bootstrapRes = await fetch(`${started.localUrl}/api/launcher/bootstrap`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Origin: started.localUrl,
          "Sec-Fetch-Site": "same-origin",
        },
        body: JSON.stringify({ bootstrap: started.bootstrapToken }),
      });
      expect(bootstrapRes.status).toBe(200);
      const { sessionBearer } = (await bootstrapRes.json()) as { sessionBearer: string };
      const postHeaders = {
        Authorization: `Bearer ${sessionBearer}`,
        Origin: started.localUrl,
        "Sec-Fetch-Site": "same-origin",
        "Content-Type": "application/json",
      };

      // 1. Oversized chunked stream (no Content-Length) is aborted/cancelled shortly after 64 KiB cap.
      mode = "streaming";
      const streamRes = await fetch(`${started.localUrl}/api/launcher/start`, {
        method: "POST",
        headers: postHeaders,
        body: JSON.stringify({
          clientRequestId: "22222222-2222-4222-8222-222222222221",
          target: { kind: "demo" },
          admissionMode: "auto",
          online: true,
        }),
      });
      expect(streamRes.status).toBeGreaterThanOrEqual(400);
      expect(tunnelClosedCount).toBe(1);
      expect(streamingCancelledCount).toBeGreaterThanOrEqual(1);
      expect(streamingAbortedCount).toBeGreaterThanOrEqual(1);
      // 3 attempts * ~80 KiB (<= 512 KiB total), nowhere near 10 MiB.
      expect(streamingBytesProduced).toBeLessThan(512 * 1024);

      // 2. Oversized Content-Length header is rejected immediately without reading body chunks.
      mode = "content_length";
      const headerRes = await fetch(`${started.localUrl}/api/launcher/start`, {
        method: "POST",
        headers: postHeaders,
        body: JSON.stringify({
          clientRequestId: "22222222-2222-4222-8222-222222222222",
          target: { kind: "demo" },
          admissionMode: "auto",
          online: true,
        }),
      });
      expect(headerRes.status).toBeGreaterThanOrEqual(400);
      expect(tunnelClosedCount).toBe(2);
      expect(contentLengthCancelledCount).toBeGreaterThanOrEqual(1);
      expect(contentLengthBodyReadCount).toBeLessThanOrEqual(3);
    } finally {
      await launcher.close();
      rmSync(tmpBase, { recursive: true, force: true });
    }
  });

  test("PeekfeedLauncherServer retains failed transport handles on stop, replacement, and close retries, withholding onShareStopped until teardown succeeds", async () => {
    const tmpBase = mkdtempSync(resolve(tmpdir(), "peekfeed-launcher-transport-retry-"));
    let stopCallbacks = 0;
    const closeAttemptsByShare: number[] = [];
    const failCountByShare: number[] = [1, 1, 2]; // share 0 fails once (retry via stop), share 1 fails once (retry via replacement), share 2 fails twice (retry via launcher.close())

    let nextShareIdx = 0;
    const launcher = new PeekfeedLauncherServer({
      workspaceDir: tmpBase,
      renderHtml: () => "",
      disableControlFile: true,
      consentConfigDir: join(tmpBase, "consent"),
      verifyRetryDelayMs: 0,
      discoverOptions: {
        workspaceDir: tmpBase,
        includeDefaultAgentDirs: false,
      },
      onShareStopped: () => {
        stopCallbacks += 1;
      },
      tunnelFactory: async ({ streamId }) => {
        const idx = nextShareIdx++;
        closeAttemptsByShare[idx] = 0;
        return {
          mode: "local_tunnel",
          publicUrl: `https://retry-${idx}.example.test`,
          close: async () => {
            closeAttemptsByShare[idx] = (closeAttemptsByShare[idx] ?? 0) + 1;
            const maxFails = failCountByShare[idx] ?? 0;
            if (closeAttemptsByShare[idx]! <= maxFails) {
              throw new Error(`synthetic cloudflared SIGKILL survival #${idx}-${closeAttemptsByShare[idx]}`);
            }
          },
        };
      },
      publicInfoFetcher: async (url) => {
        // Extract share index from publicUrl and return matching streamId via live launcher active/prepare
        return new Response(JSON.stringify({ streamId: currentExpectedStreamId }), {
          status: 200,
          headers: { "Content-Type": "application/json" },
        });
      },
    });
    // Use tunnelFactory to capture streamId for verifyPublicInfo cleanly.
    let currentExpectedStreamId = "";
    const origFactory = (launcher as unknown as { options: { tunnelFactory: (...args: unknown[]) => Promise<unknown> } }).options.tunnelFactory;
    (launcher as unknown as { options: { tunnelFactory: (params: { streamId: string }) => Promise<unknown> } }).options.tunnelFactory = async (params) => {
      currentExpectedStreamId = params.streamId;
      return origFactory(params);
    };

    try {
      const started = await launcher.start();
      const bootstrapRes = await fetch(`${started.localUrl}/api/launcher/bootstrap`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Origin: started.localUrl,
          "Sec-Fetch-Site": "same-origin",
        },
        body: JSON.stringify({ bootstrap: started.bootstrapToken }),
      });
      const { sessionBearer } = (await bootstrapRes.json()) as { sessionBearer: string };
      const postHeaders = {
        Authorization: `Bearer ${sessionBearer}`,
        Origin: started.localUrl,
        "Sec-Fetch-Site": "same-origin",
        "Content-Type": "application/json",
      };

      const startDemo = async (reqId: string) => {
        const res = await fetch(`${started.localUrl}/api/launcher/start`, {
          method: "POST",
          headers: postHeaders,
          body: JSON.stringify({
            clientRequestId: reqId,
            target: { kind: "demo" },
            admissionMode: "auto",
            online: true,
          }),
        });
        expect(res.status).toBe(200);
        return (await res.json()) as { shareId: string; localUrl: string };
      };

      // 1. Stop failure propagates error, terminates guest access & host.json, withholds onShareStopped,
      //    and retains handle so retrying stop succeeds.
      const share0 = await startDemo("33333333-3333-4333-8333-333333333301");
      expect(existsSync(join(tmpBase, DEFAULT_HOST_FILE))).toBe(true);

      const stop0Fail = await fetch(`${started.localUrl}/api/host/shares/${share0.shareId}/stop`, {
        method: "POST",
        headers: postHeaders,
        body: "{}",
      });
      expect(stop0Fail.status).toBe(500);
      expect(closeAttemptsByShare[0]).toBe(1);
      expect(stopCallbacks).toBe(0);
      // Guest access and host metadata are already terminated even though transport.close() rejected.
      expect(existsSync(join(tmpBase, DEFAULT_HOST_FILE))).toBe(false);
      await expect(fetch(`${share0.localUrl}/api/info`)).rejects.toThrow();

      // Retry stop for share0 -> transport.close() now succeeds, onShareStopped fires!
      const stop0Retry = await fetch(`${started.localUrl}/api/host/shares/${share0.shareId}/stop`, {
        method: "POST",
        headers: postHeaders,
        body: "{}",
      });
      expect(stop0Retry.status).toBe(200);
      expect(closeAttemptsByShare[0]).toBe(2);
      expect(stopCallbacks).toBe(1);

      // 2. Replacement failure retains share1's transport handle and withholds onShareStopped
      //    until a subsequent replacement retries and closes it.
      const share1 = await startDemo("33333333-3333-4333-8333-333333333302");
      const share2 = await startDemo("33333333-3333-4333-8333-333333333303");
      // share1's transport failed once during replacement by share2: guest access closed, onShareStopped withheld.
      expect(closeAttemptsByShare[1]).toBe(1);
      expect(stopCallbacks).toBe(1);
      await expect(fetch(`${share1.localUrl}/api/info`)).rejects.toThrow();

      // Starting share3 (local) replaces share2 (whose transport fails attempt #1) AND retries share1 (succeeds attempt #2!).
      const share3Res = await fetch(`${started.localUrl}/api/launcher/start`, {
        method: "POST",
        headers: postHeaders,
        body: JSON.stringify({
          clientRequestId: "33333333-3333-4333-8333-333333333304",
          target: { kind: "demo" },
          admissionMode: "auto",
          online: false,
        }),
      });
      expect(share3Res.status).toBe(200);
      expect(closeAttemptsByShare[1]).toBe(2); // share1 retried and succeeded!
      expect(closeAttemptsByShare[2]).toBe(1); // share2 tried once and failed!
      expect(stopCallbacks).toBe(2); // share1 notified; share2 still withheld!
      await expect(fetch(`${share2.localUrl}/api/info`)).rejects.toThrow();

      // 3. launcher.close() retries share2's retained transport; first close() rejects (attempt #2 fails),
      //    second close() retries (attempt #3 succeeds) and fires onShareStopped for share2!
      await expect(launcher.close()).rejects.toThrow(/synthetic cloudflared SIGKILL survival #2-2/);
      expect(closeAttemptsByShare[2]).toBe(2);
      expect(stopCallbacks).toBe(3); // share3 stopped cleanly; share2 still withheld!

      await launcher.close();
      expect(closeAttemptsByShare[2]).toBe(3);
      expect(stopCallbacks).toBe(4); // share2 finally notified!
    } finally {
      await launcher.close().catch(() => {});
      rmSync(tmpBase, { recursive: true, force: true });
    }
  });

  test("buildEndpointUrl, RemoteHttpStreamClient, fetchWatchEvents, and peekfeed watch preserve raw signed routing query bytes across pagination", async () => {
    // 1. Direct buildEndpointUrl verification: preserves %20, %2F, empty segments &&, strips fragments,
    //    and replaces/deletes colliding keys without mutating untouched raw segments.
    const signedBase = "https://signed.example.test/share///?route=a%20b&&sig=x%2Fy#frag";
    expect(buildEndpointUrl(signedBase, "/api/stream/events", { afterSeq: "0", limit: "50" })).toBe(
      "https://signed.example.test/share/api/stream/events?route=a%20b&&sig=x%2Fy&afterSeq=0&limit=50",
    );
    expect(
      buildEndpointUrl(
        "https://signed.example.test/share?route=a%20b&&afterSeq=99&sig=x%2Fy#frag",
        "/api/stream/events#ignored",
        { afterSeq: "12", limit: "25" },
      ),
    ).toBe(
      "https://signed.example.test/share/api/stream/events?route=a%20b&&afterSeq=12&sig=x%2Fy&limit=25",
    );
    expect(
      buildEndpointUrl(
        "https://signed.example.test/share?route=a%20b&&afterSeq=99&limit=99&sig=x%2Fy#frag",
        "/api/stream/events",
        { afterSeq: undefined, limit: undefined },
      ),
    ).toBe("https://signed.example.test/share/api/stream/events?route=a%20b&&sig=x%2Fy");

    // 2. End-to-end HTTP verification for RemoteHttpStreamClient (MCP), fetchWatchEvents, and `peekfeed watch`.
    const seenUrls: string[] = [];
    const { baseUrl, close } = await startTempServer((req, res) => {
      const rawUrl = req.url ?? "";
      seenUrls.push(rawUrl);
      res.setHeader("Content-Type", "application/json");
      if (rawUrl.includes("/api/knock")) {
        if (rawUrl !== "/share/api/knock?route=a%20b&&sig=x%2Fy") {
          res.statusCode = 403;
          res.end(JSON.stringify({ error: "signature mismatch" }));
          return;
        }
        res.end(
          JSON.stringify({
            guestId: "g-signed-1",
            state: "approved",
            guestToken: "DUMMY_SIGNED_QUERY_TOKEN",
          }),
        );
        return;
      }
      if (rawUrl.includes("/api/stream/status")) {
        res.end(JSON.stringify(VALID_STATUS_SNAPSHOT));
        return;
      }
      if (rawUrl.includes("/api/stream/events")) {
        // Verify the signed raw routing query prefix is untouched byte-for-byte before responding!
        if (!rawUrl.includes("?route=a%20b&&sig=x%2Fy")) {
          res.statusCode = 403;
          res.end(JSON.stringify({ error: "signature mismatch" }));
          return;
        }
        const events = rawUrl.includes("afterSeq=0")
          ? [
              {
                id: "ev-signed-1",
                seq: 1,
                ts: 1_700_000_000_001,
                kind: "chat",
                redacted: false,
                payload: {
                  role: "assistant",
                  speaker: { name: "Assistant", kind: "agent" },
                  text: "signed-route-ok",
                },
              },
            ]
          : [];
        res.end(JSON.stringify({ events }));
        return;
      }
      if (rawUrl.includes("/api/stream/search")) {
        if (!rawUrl.includes("?route=a%20b&&sig=x%2Fy")) {
          res.statusCode = 403;
          res.end(JSON.stringify({ error: "signature mismatch" }));
          return;
        }
        res.end(JSON.stringify({ events: [] }));
        return;
      }
      res.statusCode = 404;
      res.end("{}");
    });

    const cliCwd = mkdtempSync(join(tmpdir(), "peekfeed-watch-signed-query-"));
    try {
      const shareUrl = `${baseUrl}/share?route=a%20b&&sig=x%2Fy#frag`;
      const guestToken = "DUMMY_SIGNED_QUERY_TOKEN";

      // MCP RemoteHttpStreamClient paginated and search calls
      const client = new RemoteHttpStreamClient(shareUrl, guestToken);
      await client.getStatus();
      const mcpEvents = await client.getRecentEvents({ afterSeq: 0, limit: 25 });
      expect(mcpEvents).toHaveLength(1);
      await client.searchEvents("signed");

      // CLI fetchWatchEvents pagination
      const watchPage0 = await fetchWatchEvents(shareUrl, guestToken, { afterSeq: 0, limit: 50 });
      expect(watchPage0).toHaveLength(1);
      const watchPage1 = await fetchWatchEvents(shareUrl, guestToken, { afterSeq: 1, limit: 50 });
      expect(watchPage1).toEqual([]);

      expect(seenUrls.slice(0, 5)).toEqual([
        "/share/api/stream/status?route=a%20b&&sig=x%2Fy",
        "/share/api/stream/events?route=a%20b&&sig=x%2Fy&afterSeq=0&limit=25",
        "/share/api/stream/search?route=a%20b&&sig=x%2Fy&q=signed&limit=200",
        "/share/api/stream/events?route=a%20b&&sig=x%2Fy&afterSeq=0&limit=50",
        "/share/api/stream/events?route=a%20b&&sig=x%2Fy&afterSeq=1&limit=50",
      ]);

      // Real `peekfeed watch` CLI subprocess knocking and polling across pages
      const watchStartIdx = seenUrls.length;
      const proc = Bun.spawn(
        ["bun", "--no-env-file", "run", CLI_ENTRY_PATH, "watch", shareUrl, "--json"],
        {
          cwd: cliCwd,
          stdout: "pipe",
          stderr: "pipe",
        },
      );
      let stdoutText = "";
      const reader = proc.stdout.getReader();
      const decoder = new TextDecoder();
      const pump = (async () => {
        try {
          while (true) {
            const { value, done } = await reader.read();
            if (done) break;
            stdoutText += decoder.decode(value, { stream: true });
          }
        } finally {
          reader.releaseLock();
        }
      })();
      const stderrPromise = new Response(proc.stderr).text().catch(() => "");
      try {
        const deadline = Date.now() + 8_000;
        while (
          (!stdoutText.includes("signed-route-ok") || seenUrls.length < watchStartIdx + 3) &&
          Date.now() < deadline
        ) {
          await Bun.sleep(40);
        }
      } finally {
        proc.kill("SIGTERM");
        await Promise.allSettled([proc.exited, pump, stderrPromise]);
      }

      const cliWatchUrls = seenUrls.slice(watchStartIdx);
      expect(cliWatchUrls.length).toBeGreaterThanOrEqual(3);
      expect(cliWatchUrls[0]).toBe("/share/api/knock?route=a%20b&&sig=x%2Fy");
      expect(cliWatchUrls[1]).toBe(
        "/share/api/stream/events?route=a%20b&&sig=x%2Fy&afterSeq=0&limit=50",
      );
      expect(cliWatchUrls[2]).toBe(
        "/share/api/stream/events?route=a%20b&&sig=x%2Fy&afterSeq=1&limit=50",
      );
      expect(stdoutText).toContain("signed-route-ok");
    } finally {
      rmSync(cliCwd, { recursive: true, force: true });
      await close();
    }
  });

  test("CommandTunnelAdapter and CloudflareTunnelAdapter redact explicit YAML secret keys split across stderr lines/chunks on exit and timeout", async () => {
    const { CloudflareTunnelAdapter } = await import("../src/transport/cloudflare.ts");
    const createMockProc = () => {
      const proc = new EventEmitter() as ChildProcess;
      const stdout = new PassThrough();
      const stderr = new PassThrough();
      let exitCode: number | null = null;
      let killed = false;

      Object.defineProperty(proc, "stdout", { value: stdout });
      Object.defineProperty(proc, "stderr", { value: stderr });
      Object.defineProperty(proc, "exitCode", { get: () => exitCode });
      Object.defineProperty(proc, "killed", { get: () => killed });
      proc.kill = (() => {
        killed = true;
        exitCode = 0;
        queueMicrotask(() => proc.emit("exit", 0, "SIGTERM"));
        return true;
      }) as ChildProcess["kill"];
      const emitEarlyExit = () => {
        exitCode = 1;
        proc.emit("exit", 1, null);
      };
      return { proc, stdout, stderr, emitEarlyExit };
    };

    const cases: Array<{
      label: string;
      chunks: string[];
      mode: "exit" | "timeout";
      forbidden: string[];
      expectedVisible: string[];
    }> = [
      {
        label: "basic explicit YAML password split across chunks (early exit)",
        chunks: ["? password\n", ": dummy marker\n", "INFO after-explicit-exit\n"],
        mode: "exit",
        forbidden: ["dummy marker", "dummy", "marker"],
        expectedVisible: ["[REDACTED:SECRET]", "INFO after-explicit-exit"],
      },
      {
        label: "basic explicit YAML password split across chunks (startup timeout)",
        chunks: ["? password\n", ": dummy marker\n", "INFO after-explicit-timeout\n"],
        mode: "timeout",
        forbidden: ["dummy marker", "dummy", "marker"],
        expectedVisible: ["[REDACTED:SECRET]", "INFO after-explicit-timeout"],
      },
      {
        label: "explicit YAML password with Unicode \\U escape and inline/intervening comments (early exit)",
        chunks: [
          '? "pass\\U00000077ord" # token=dummycomment1\n',
          "# api_key=dummycomment2\n",
          ": dummy marker\n",
          "INFO after-unicode-explicit\n",
        ],
        mode: "exit",
        forbidden: ["dummycomment1", "dummycomment2", "dummy marker"],
        expectedVisible: ["[REDACTED:SECRET]", "INFO after-unicode-explicit"],
      },
      {
        label: "explicit YAML password with block scalar body split across chunks (early exit)",
        chunks: ["? password\n", ": |\n", "  dummy block secret line\n", "INFO after-explicit-block\n"],
        mode: "exit",
        forbidden: ["dummy block secret line", "dummy"],
        expectedVisible: ["INFO after-explicit-block"],
      },
      {
        label: "explicit YAML password evicted past 4000-char buffer before colon line arrives",
        chunks: [
          "? password\n",
          `${"# filler comment line\n".repeat(220)}`,
          ": dummy evicted marker\n",
          "INFO after-evicted-explicit\n",
        ],
        mode: "exit",
        forbidden: ["dummy evicted marker", "dummy"],
        expectedVisible: ["[REDACTED:SECRET]", "INFO after-evicted-explicit"],
      },
      {
        label: "folded quoted explicit YAML secret key (? \"pass\\\\\\n  word\"\\n: dummy marker)",
        chunks: ['? "pass\\\n', '  word"\n', ": dummy marker\n", "INFO after-folded-explicit\n"],
        mode: "exit",
        forbidden: ["dummy marker", "dummy", "marker"],
        expectedVisible: ["[REDACTED:SECRET]", "INFO after-folded-explicit"],
      },
      {
        label: "explicit YAML key following another flow-mapping entry ({safe: yes, ? password\\n : dummy marker})",
        chunks: ["{safe: yes, ? password\n", " : dummy marker}\n", "INFO after-flow-explicit\n"],
        mode: "exit",
        forbidden: ["dummy marker", "dummy", "marker"],
        expectedVisible: ["safe: yes", "[REDACTED:SECRET]", "INFO after-flow-explicit"],
      },
      {
        label: "escaped double-quoted secret key followed by block-scalar indicator (\"pass\\U00000077ord\": |\\n  dummy marker)",
        chunks: ['"pass\\U00000077ord": |\n', "  dummy marker\n", "INFO after-escaped-block\n"],
        mode: "exit",
        forbidden: ["dummy marker", "dummy", "marker"],
        expectedVisible: ["[REDACTED:SECRET]", "INFO after-escaped-block"],
      },
      {
        label: "same-indent YAML sequence under explicit secret key (? password\\n:\\n- dummy marker)",
        chunks: [
          "? password\n",
          ":\n",
          "- dummy marker\n",
          "- second secret item\n",
          "  wrapped secret line\n",
          "INFO after-same-indent-seq\n",
        ],
        mode: "exit",
        forbidden: ["dummy marker", "second secret item", "wrapped secret line"],
        expectedVisible: ["[REDACTED:SECRET]", "INFO after-same-indent-seq"],
      },
      {
        label: "same-indent YAML sequence under regular secret key (password:\\n- dummy marker)",
        chunks: [
          "password:\n",
          "- dummy marker\n",
          "INFO after-regular-seq\n",
        ],
        mode: "timeout",
        forbidden: ["dummy marker", "dummy", "marker"],
        expectedVisible: ["[REDACTED:SECRET]", "INFO after-regular-seq"],
      },
    ];

    // Direct createDiagnosticLogBuffer().getSanitized() regression checks for multiline YAML edge cases.
    const directDiagCases: Array<{ label: string; input: string; forbidden: string[]; visible: string[] }> = [
      {
        label: "direct buffer: folded quoted explicit key",
        input: '? "pass\\\n  word"\n: dummy marker\nINFO ok-folded\n',
        forbidden: ["dummy marker", "dummy", "marker"],
        visible: ["[REDACTED:SECRET]", "INFO ok-folded"],
      },
      {
        label: "direct buffer: explicit key following flow-mapping entry",
        input: "{safe: yes, ? password\n : dummy marker}\nINFO ok-flow\n",
        forbidden: ["dummy marker", "dummy", "marker"],
        visible: ["safe: yes", "[REDACTED:SECRET]", "INFO ok-flow"],
      },
      {
        label: "direct buffer: escaped key followed by block-scalar indicator",
        input: '"pass\\U00000077ord": |\n  dummy marker\nINFO ok-esc-block\n',
        forbidden: ["dummy marker", "dummy", "marker"],
        visible: ["[REDACTED:SECRET]", "INFO ok-esc-block"],
      },
      {
        label: "direct buffer: same-indent YAML sequence under explicit key",
        input: "? password\n:\n- dummy marker\n- second secret\nsafe: visible\n",
        forbidden: ["dummy marker", "second secret"],
        visible: ["[REDACTED:SECRET]", "safe: visible"],
      },
      {
        label: "direct buffer: explicit key header comment with brace-delimited credential",
        input: "? password # api_key={DUMMY}\n: dummyvalue\nsafe: visible\n",
        forbidden: ["{DUMMY}", "DUMMY", "dummyvalue"],
        visible: ["# api_key=[REDACTED:SECRET]", ": [REDACTED:SECRET]", "safe: visible"],
      },
      {
        label: "direct buffer: single-line comment with brace-delimited credential",
        input: "# api_key={DUMMY}\nsafe: visible\n",
        forbidden: ["{DUMMY}", "DUMMY"],
        visible: ["# api_key=[REDACTED:SECRET]", "safe: visible"],
      },
      {
        label: "direct buffer: secret sequence containing nested block scalar (token: |) keeps redacting subsequent items",
        input: "password:\n- token: |\n    inner\n- DUMMY\nsafe: visible\n",
        forbidden: ["inner", "DUMMY"],
        visible: ["- [REDACTED:SECRET]", "safe: visible"],
      },
      {
        label: "direct buffer: secret sequence with nested indented block scalar under dash item keeps redacting subsequent items",
        input: "password:\n-\n  token: |\n    inner\n- DUMMY\nsafe: visible\n",
        forbidden: ["inner", "DUMMY"],
        visible: ["- [REDACTED:SECRET]", "safe: visible"],
      },
      {
        label: "direct buffer: secret sequence with prior item and nested block scalar keeps redacting subsequent items",
        input: "password:\n- first_secret\n- token: |\n    inner\n- DUMMY\nsafe: visible\n",
        forbidden: ["first_secret", "inner", "DUMMY"],
        visible: ["- [REDACTED:SECRET]", "safe: visible"],
      },
      {
        label: "direct buffer: explicit secret sequence with nested block scalar keeps redacting subsequent items",
        input: "? password\n:\n- token: |\n    inner\n- DUMMY\nsafe: visible\n",
        forbidden: ["inner", "DUMMY"],
        visible: ["- [REDACTED:SECRET]", "safe: visible"],
      },
    ];
    for (const dc of directDiagCases) {
      const buf = createDiagnosticLogBuffer();
      buf.append(dc.input);
      const out = buf.getSanitized();
      for (const bad of dc.forbidden) {
        expect(out, dc.label).not.toContain(bad);
      }
      for (const ok of dc.visible) {
        expect(out, dc.label).toContain(ok);
      }
    }

    for (const [idx, c] of cases.entries()) {
      const { proc, stderr, emitEarlyExit } = createMockProc();
      const spawnStub = (() => {
        setTimeout(() => {
          for (const chunk of c.chunks) {
            stderr.write(chunk);
          }
          if (c.mode === "exit") {
            stderr.end();
            setTimeout(emitEarlyExit, 10);
          }
        }, 5);
        return proc;
      }) as unknown as typeof spawn;

      const adapter = new CommandTunnelAdapter({
        commandTemplate: "fake-tunnel --port {port}",
        startupTimeoutMs: c.mode === "timeout" ? 60 : 1_000,
        spawnImpl: spawnStub,
      });

      let err: Error | undefined;
      try {
        await adapter.start({ localPort: 4173, streamId: `s-explicit-yaml-${idx}` });
      } catch (e) {
        err = e as Error;
      }
      expect(err, c.label).toBeDefined();
      expect(err!.message, c.label).toMatch(c.mode === "timeout" ? /Timed out/i : /exited early/i);
      for (const secret of c.forbidden) {
        expect(err!.message, c.label).not.toContain(secret);
      }
      for (const visible of c.expectedVisible) {
        expect(err!.message, c.label).toContain(visible);
      }
    }

    // Verify CloudflareTunnelAdapter also redacts multiline explicit YAML secrets on exit and timeout.
    for (const mode of ["exit", "timeout"] as const) {
      const { proc, stderr, emitEarlyExit } = createMockProc();
      const spawnStub = (() => {
        setTimeout(() => {
          stderr.write("? password\n");
          stderr.write(": dummy cf marker\n");
          stderr.write("INFO cf-visible\n");
          if (mode === "exit") {
            stderr.end();
            setTimeout(emitEarlyExit, 10);
          }
        }, 5);
        return proc;
      }) as unknown as typeof spawn;

      const adapter = new CloudflareTunnelAdapter({
        binaryPath: process.execPath,
        startupTimeoutMs: mode === "timeout" ? 60 : 1_000,
        spawnImpl: spawnStub,
      });

      let err: Error | undefined;
      try {
        await adapter.start({ localPort: 4173, streamId: `s-cf-explicit-${mode}` });
      } catch (e) {
        err = e as Error;
      }
      expect(err, `cf-${mode}`).toBeDefined();
      expect(err!.message, `cf-${mode}`).not.toContain("dummy cf marker");
      expect(err!.message, `cf-${mode}`).toContain("[REDACTED:SECRET]");
      expect(err!.message, `cf-${mode}`).toContain("INFO cf-visible");
    }
  });

  test("guest UI buildGuestRuntimeUrl and buildGuestShareEndpointUrl preserve raw signed routing queries byte-for-byte", async () => {
    const signedShareUrl = "https://signed.example.test/share?route=a%20b&&sig=x%2Fy";
    const guestHtml = renderGuestUiHtml({ shareUrl: signedShareUrl });
    const scriptBody = Array.from(guestHtml.matchAll(/<script>([\s\S]*?)<\/script>/g))[0]![1]!;

    // 1. Standalone slice check for buildGuestShareEndpointUrl (auto & manual modes + token)
    const fnStart = scriptBody.indexOf("function buildGuestShareEndpointUrl(");
    const fnEnd = scriptBody.indexOf('document.getElementById("btn-copy-agent")', fnStart);
    expect(fnStart).toBeGreaterThan(0);
    expect(fnEnd).toBeGreaterThan(fnStart);
    const extracted = scriptBody.slice(fnStart, fnEnd);

    const shareElements: Record<string, { textContent: string }> = {
      "agent-prompt-text": { textContent: "" },
      "qr-url": { textContent: "" },
      "mcp-cmd-text": { textContent: "" },
    };
    const shareHarness = new Function(
      "document",
      "location",
      `
      const baseUrl = "${signedShareUrl}";
      let streamState = "active";
      let admissionMode = "auto";
      let guestToken = "DUMMY_SIGNED_TOK";
      let activeTab = "cursor";
      ${extracted}
      return {
        buildGuestShareEndpointUrl,
        buildGuestAgentCopyText,
        updateAgentSheet,
        setMode(m) { admissionMode = m; },
      };
      `,
    )(
      {
        body: { dataset: { shareUrl: signedShareUrl } },
        getElementById: (id: string) => shareElements[id] ?? { textContent: "" },
        querySelectorAll: () => [],
      },
      { origin: "https://signed.example.test" },
    ) as {
      buildGuestShareEndpointUrl: (path: string, params?: Record<string, string>) => string;
      buildGuestAgentCopyText: () => string;
      updateAgentSheet: () => void;
      setMode: (mode: string) => void;
    };

    expect(shareHarness.buildGuestShareEndpointUrl("/context.md")).toBe(
      "https://signed.example.test/share/context.md?route=a%20b&&sig=x%2Fy",
    );
    expect(
      shareHarness.buildGuestShareEndpointUrl("/context.md", { token: "DUMMY_SIGNED_TOK" }),
    ).toBe(
      "https://signed.example.test/share/context.md?route=a%20b&&sig=x%2Fy&token=DUMMY_SIGNED_TOK",
    );
    expect(shareHarness.buildGuestShareEndpointUrl("/mcp")).toBe(
      "https://signed.example.test/share/mcp?route=a%20b&&sig=x%2Fy",
    );
    shareHarness.setMode("manual");
    shareHarness.updateAgentSheet();
    expect(shareElements["agent-prompt-text"]!.textContent).toContain(
      "https://signed.example.test/share/context.md?route=a%20b&&sig=x%2Fy&token=DUMMY_SIGNED_TOK",
    );
    expect(shareElements["mcp-cmd-text"]!.textContent).toContain(
      "POST https://signed.example.test/share/mcp?route=a%20b&&sig=x%2Fy",
    );

    // 2. Full Guest UI runtime execution verifying the first /api/info request and subsequent
    //    /api/knock, /api/stream/status, /api/stream/events, SSE, and token replacement URLs.
    const fetchUrls: string[] = [];
    const sseUrls: string[] = [];
    const createdImages: Array<{ src: string }> = [];
    const elements = new Map<string, Record<string, unknown>>();
    const makeEl = (id = ""): Record<string, unknown> => {
      const listeners = new Map<string, Array<(e?: unknown) => void>>();
      const el: Record<string, unknown> = {
        id,
        className: "",
        textContent: "",
        innerHTML: "",
        value: "",
        disabled: false,
        dataset: id === "body" ? { shareUrl: signedShareUrl } : {},
        style: {},
        scrollTop: 0,
        scrollHeight: 0,
        clientHeight: 0,
        children: [] as unknown[],
        classList: {
          add: () => {},
          remove: () => {},
          toggle: () => {},
          contains: () => false,
        },
        addEventListener: (ev: string, fn: (e?: unknown) => void) => {
          const list = listeners.get(ev) ?? [];
          list.push(fn);
          listeners.set(ev, list);
        },
        appendChild: (child: unknown) => {
          (el.children as unknown[]).push(child);
          return child;
        },
        setAttribute: () => {},
        querySelectorAll: () => [],
        querySelector: () => null,
      };
      return el;
    };
    const getEl = (id: string) => {
      let el = elements.get(id);
      if (!el) {
        el = makeEl(id);
        elements.set(id, el);
      }
      return el;
    };
    const bodyEl = makeEl("body");
    const fakeDocument = {
      body: bodyEl,
      getElementById: (id: string) => getEl(id),
      querySelectorAll: () => [],
      querySelector: () => null,
      createElement: (tag: string) => {
        const el = makeEl(tag);
        if (tag === "img") createdImages.push(el as { src: string });
        return el;
      },
      createDocumentFragment: () => ({ appendChild: () => {} }),
      createTreeWalker: () => ({ nextNode: () => null }),
      addEventListener: () => {},
    };
    const fakeLocation = {
      href: signedShareUrl,
      origin: "https://signed.example.test",
      pathname: "/share",
      search: "?route=a%20b&&sig=x%2Fy",
      hash: "",
    };
    const fakeWindow = {
      location: fakeLocation,
      addEventListener: () => {},
    };
    class FakeEventSource {
      url: string;
      constructor(url: string) {
        this.url = url;
        sseUrls.push(url);
      }
      addEventListener() {}
      close() {}
    }
    const fakeFetch = async (url: string) => {
      fetchUrls.push(String(url));
      const parsed = new URL(String(url));
      if (parsed.pathname.endsWith("/api/info")) {
        return {
          ok: true,
          status: 200,
          json: async () => ({
            state: "active",
            admissionMode: "auto",
            remainingMs: 60_000,
            title: "Signed Route Test",
            goal: "Verify raw query bytes",
          }),
        };
      }
      if (parsed.pathname.endsWith("/api/knock")) {
        return {
          ok: true,
          status: 200,
          json: async () => ({
            state: "approved",
            guestId: "g-signed-1",
            guestToken: "DUMMY_SIGNED_TOK",
          }),
        };
      }
      if (parsed.pathname.endsWith("/api/stream/status")) {
        return {
          ok: true,
          status: 200,
          json: async () => ({
            streamId: "s-signed",
            publisher: { kind: "claude" },
            state: "active",
            admissionMode: "auto",
            remainingMs: 60_000,
            disclosure: { level: "activity_plus_chat" },
            disclosureRevision: 1,
            allowedGuestViews: ["all"],
            activeFiles: [],
          }),
        };
      }
      if (parsed.pathname.endsWith("/api/stream/events")) {
        return {
          ok: true,
          status: 200,
          json: async () => ({ events: [], nextCursor: 0 }),
        };
      }
      return { ok: false, status: 404, json: async () => ({}) };
    };

    const activeIntervals: ReturnType<typeof setInterval>[] = [];
    const activeTimeouts: ReturnType<typeof setTimeout>[] = [];
    try {
      const runner = new Function(
        "window",
        "location",
        "document",
        "fetch",
        "EventSource",
        "setInterval",
        "clearInterval",
        "setTimeout",
        "clearTimeout",
        "NodeFilter",
        "Element",
        `${scriptBody}\nreturn { buildGuestRuntimeUrl, buildGuestShareEndpointUrl };`,
      );
      const exported = runner(
        fakeWindow,
        fakeLocation,
        fakeDocument,
        fakeFetch,
        FakeEventSource,
        (fn: () => void, ms?: number) => {
          const id = setInterval(fn, ms);
          activeIntervals.push(id);
          return id;
        },
        clearInterval,
        (fn: () => void, ms?: number) => {
          const id = setTimeout(fn, ms);
          activeTimeouts.push(id);
          return id;
        },
        clearTimeout,
        { SHOW_TEXT: 4 },
        class FakeElement {},
      ) as {
        buildGuestRuntimeUrl: (path: string, params?: Record<string, string | number>) => string;
        buildGuestShareEndpointUrl: (path: string, params?: Record<string, string>) => string;
      };

      await new Promise((r) => setTimeout(r, 30));

      // First request (/api/info) must keep ?route=a%20b&&sig=x%2Fy byte-for-byte untouched!
      expect(fetchUrls[0]).toBe(
        "https://signed.example.test/share/api/info?route=a%20b&&sig=x%2Fy",
      );
      expect(fetchUrls).toContain(
        "https://signed.example.test/share/api/knock?route=a%20b&&sig=x%2Fy",
      );
      expect(fetchUrls).toContain(
        "https://signed.example.test/share/api/stream/status?route=a%20b&&sig=x%2Fy",
      );
      expect(fetchUrls).toContain(
        "https://signed.example.test/share/api/stream/events?route=a%20b&&sig=x%2Fy&afterSeq=0&limit=500",
      );
      expect(sseUrls).toEqual([
        "https://signed.example.test/share/api/stream/sse?route=a%20b&&sig=x%2Fy&token=DUMMY_SIGNED_TOK",
      ]);

      // Replacing an existing token parameter preserves untouched signed segments verbatim.
      fakeLocation.href =
        "https://signed.example.test/share?route=a%20b&&token=stale&sig=x%2Fy#frag";
      fakeLocation.search = "?route=a%20b&&token=stale&sig=x%2Fy";
      expect(exported.buildGuestRuntimeUrl("/api/info")).toBe(
        "https://signed.example.test/share/api/info?route=a%20b&&token=stale&sig=x%2Fy",
      );
      expect(
        exported.buildGuestRuntimeUrl("/api/stream/sse", { token: "FRESH_TOK" }),
      ).toBe(
        "https://signed.example.test/share/api/stream/sse?route=a%20b&&token=FRESH_TOK&sig=x%2Fy",
      );
      expect(
        exported.buildGuestRuntimeUrl("/api/stream/attachments/a1?dl=1", { token: "FRESH_TOK" }),
      ).toBe(
        "https://signed.example.test/share/api/stream/attachments/a1?route=a%20b&&token=FRESH_TOK&sig=x%2Fy&dl=1",
      );
    } finally {
      for (const id of activeIntervals) clearInterval(id);
      for (const id of activeTimeouts) clearTimeout(id);
    }
  });

  test("Finding 4: strips inherited waitMs (including percent-encoded key variants) on immediate /api/stream/events reads across MCP, CLI watch, and Web UI viewer while preserving signed query bytes", async () => {
    // 1. Live empty stream sidecar: if waitMs=25000 leaked through, a 600ms timeout would fail.
    const session = new SharedStreamSession({
      publisher: { kind: "custom" },
      title: "Empty Stream Inherited WaitMs Test",
      admissionMode: "auto",
    });
    const sidecar = new PeekfeedSidecarServer({ session, port: 0 });
    const started = await sidecar.start();

    try {
      const knockRes = await fetch(`${started.localUrl}/api/knock`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ name: "Guest", agent: "TestAgent" }),
      });
      expect(knockRes.ok).toBe(true);
      const { guestToken } = (await knockRes.json()) as { guestToken: string };

      const shareUrlVariants = [
        `${started.localUrl}?sig=a%2Bb&waitMs=25000`,
        `${started.localUrl}?sig=a%2Bb&%77aitMs=25000`,
        `${started.localUrl}?sig=a%2Bb&wait%4Ds=25000&after%53eq=999&%6cimit=1`,
      ];

      for (const shareUrl of shareUrlVariants) {
        // Verify URL construction strips waitMs (and percent-encoded variants) while preserving sig=a%2Bb verbatim.
        const builtImmediate = buildEndpointUrl(shareUrl, "/api/stream/events", {
          afterSeq: "0",
          limit: "50",
          waitMs: undefined,
        });
        expect(builtImmediate).toContain("sig=a%2Bb");
        expect(builtImmediate.toLowerCase()).not.toContain("waitms");
        expect(builtImmediate.toLowerCase()).not.toContain("%77aitms");
        expect(builtImmediate.toLowerCase()).not.toContain("wait%4ds");

        // Verify bare buildEndpointUrl("/api/stream/events") with no query object also strips owned keys.
        const builtBare = buildEndpointUrl(shareUrl, "/api/stream/events");
        expect(builtBare).toBe(`${started.localUrl}/api/stream/events?sig=a%2Bb`);

        // MCP RemoteHttpStreamClient.getRecentEvents completes immediately against empty stream (< 600ms).
        const mcpClient = new RemoteHttpStreamClient(shareUrl, guestToken, { timeoutMs: 600 });
        const mcpStart = Date.now();
        const mcpEvents = await mcpClient.getRecentEvents({ afterSeq: 0, limit: 50 });
        expect(mcpEvents).toEqual([]);
        expect(Date.now() - mcpStart).toBeLessThan(600);

        const mcpLatest = await mcpClient.getRecentEvents();
        expect(mcpLatest).toEqual([]);

        // CLI fetchWatchEvents completes immediately against empty stream (< 600ms).
        const watchStart = Date.now();
        const watchEvents = await fetchWatchEvents(shareUrl, guestToken, {
          afterSeq: 0,
          limit: 50,
          timeoutMs: 600,
        });
        expect(watchEvents).toEqual([]);
        expect(Date.now() - watchStart).toBeLessThan(600);
      }

      // 2. Web UI viewer runtime: backlog/resync and immediate poll strip waitMs / %77aitMs,
      //    while explicit long-poll sets caller's waitMs and preserves sig=a%2Bb byte-for-byte.
      const seenUiEventUrls: string[] = [];
      const guestShareUrl = `${started.localUrl}?sig=a%2Bb&waitMs=25000&%77aitMs=24000`;
      const guestHtml = renderGuestUiHtml({ shareUrl: guestShareUrl });
      const scriptBody = Array.from(guestHtml.matchAll(/<script>([\s\S]*?)<\/script>/g))[0]![1]!;

      const elements = new Map<string, Record<string, unknown>>();
      const makeEl = (id = ""): Record<string, unknown> => {
        const el: Record<string, unknown> = {
          id,
          className: "",
          textContent: "",
          innerHTML: "",
          value: "",
          hidden: false,
          disabled: false,
          dataset: id === "body" ? { shareUrl: guestShareUrl } : {},
          style: {},
          classList: { toggle() {}, add() {}, remove() {}, contains: () => false },
          addEventListener() {},
          removeEventListener() {},
          appendChild: (c: unknown) => c,
          querySelector: () => null,
          querySelectorAll: () => [],
          setAttribute() {},
          getAttribute: () => null,
        };
        if (id) elements.set(id, el);
        return el;
      };
      const bodyEl = makeEl("body");
      const fakeDocument = {
        body: bodyEl,
        visibilityState: "visible",
        documentElement: { style: {} },
        getElementById: (id: string) => elements.get(id) ?? makeEl(id),
        querySelector: () => null,
        querySelectorAll: () => [],
        createElement: () => makeEl(),
        createTextNode: (t: string) => ({ textContent: t }),
        createDocumentFragment: () => ({ appendChild: (c: unknown) => c }),
        addEventListener() {},
      };
      const fakeLocation = {
        href: guestShareUrl,
        origin: started.localUrl,
        pathname: "/",
        search: "?sig=a%2Bb&waitMs=25000&%77aitMs=24000",
      };
      const fakeWindow = {
        location: fakeLocation,
        addEventListener() {},
        removeEventListener() {},
      };
      class FakeEventSource {
        close() {}
      }

      const activeIntervals: ReturnType<typeof setInterval>[] = [];
      const activeTimeouts: ReturnType<typeof setTimeout>[] = [];
      try {
        const runner = new Function(
          "window",
          "location",
          "document",
          "fetch",
          "EventSource",
          "setInterval",
          "clearInterval",
          "setTimeout",
          "clearTimeout",
          "NodeFilter",
          "Element",
          `${scriptBody}\nreturn { buildGuestRuntimeUrl, fetchAuthorizedBacklog, pollIncrementalEvents };`,
        );

        const realFetchSpy = (input: string | URL, init?: RequestInit) => {
          const urlStr = String(input);
          if (new URL(urlStr).pathname.endsWith("/api/stream/events")) {
            seenUiEventUrls.push(urlStr);
          }
          return fetch(input, init);
        };

        const exported = runner(
          fakeWindow,
          fakeLocation,
          fakeDocument,
          realFetchSpy,
          FakeEventSource,
          (fn: () => void, ms?: number) => {
            const id = setInterval(fn, ms);
            activeIntervals.push(id);
            return id;
          },
          clearInterval,
          (fn: () => void, ms?: number) => {
            const id = setTimeout(fn, ms);
            activeTimeouts.push(id);
            return id;
          },
          clearTimeout,
          { SHOW_TEXT: 4 },
          class FakeElement {},
        ) as {
          buildGuestRuntimeUrl: (path: string, params?: Record<string, string | number | undefined>) => string;
          fetchAuthorizedBacklog: (epoch: number, opts?: Record<string, unknown>) => Promise<{ aborted: boolean }>;
          pollIncrementalEvents: (opts?: { waitMs?: number }) => Promise<void>;
        };

        // Direct buildGuestRuntimeUrl checks:
        expect(
          exported.buildGuestRuntimeUrl("/api/stream/events", { afterSeq: 0, limit: 500, waitMs: undefined }),
        ).toBe(`${started.localUrl}/api/stream/events?sig=a%2Bb&afterSeq=0&limit=500`);
        expect(
          exported.buildGuestRuntimeUrl("/api/stream/events", { afterSeq: 0, limit: 200, waitMs: 20000 }),
        ).toBe(`${started.localUrl}/api/stream/events?sig=a%2Bb&waitMs=20000&afterSeq=0&limit=200`);
        expect(exported.buildGuestRuntimeUrl("/api/stream/events")).toBe(
          `${started.localUrl}/api/stream/events?sig=a%2Bb`,
        );

        // Wait briefly for initial guest bootstrap (knock + backlog fetch) against the real empty sidecar.
        const uiStart = Date.now();
        while (seenUiEventUrls.length === 0 && Date.now() - uiStart < 600) {
          await new Promise((r) => setTimeout(r, 15));
        }
        expect(seenUiEventUrls.length).toBeGreaterThanOrEqual(1);
        expect(Date.now() - uiStart).toBeLessThan(600);
        for (const evUrl of seenUiEventUrls) {
          expect(evUrl).toContain("sig=a%2Bb");
          expect(evUrl.toLowerCase()).not.toContain("waitms");
          expect(evUrl.toLowerCase()).not.toContain("%77aitms");
        }
      } finally {
        for (const id of activeIntervals) clearInterval(id);
        for (const id of activeTimeouts) clearTimeout(id);
      }
    } finally {
      await sidecar.close();
    }
  });

  describe("Finding 5: plain HTTPS URLs stay unquoted for cross-shell/cmd.exe compatibility while query/metachar URLs receive shell-specific POSIX, PowerShell, and cmd.exe quoting", () => {
    const posixTest = process.platform === "win32" ? test.skip : test;
    const win32Test = process.platform === "win32" ? test : test.skip;

    // Helper: faithful synthetic Windows cmd.exe + CommandLineToArgvW parser.
    // Models cmd.exe %VAR% expansion, quote-mode protection of metacharacters (& | < > ^ ( )),
    // literal single quotes (NOT quote characters in cmd.exe!), and CommandLineToArgvW argv splitting.
    const parseCmdExeArgv = (cmd: string, env: Record<string, string>): string[] => {
      // Phase 1: cmd.exe interactive %VAR% expansion (before quotes/carets).
      let expanded = "";
      for (let i = 0; i < cmd.length; i += 1) {
        if (cmd[i] === "%") {
          const end = cmd.indexOf("%", i + 1);
          if (end !== -1) {
            const varName = cmd.slice(i + 1, end);
            const envKey = Object.keys(env).find((k) => k.toLowerCase() === varName.toLowerCase());
            if (envKey !== undefined) {
              expanded += env[envKey]!;
              i = end;
              continue;
            }
          }
        }
        expanded += cmd[i]!;
      }

      // Phase 2: cmd.exe metacharacter check outside double quotes (single quotes do NOT quote!).
      let inDoubleQuotes = false;
      for (let i = 0; i < expanded.length; i += 1) {
        const ch = expanded[i]!;
        if (ch === '"') {
          inDoubleQuotes = !inDoubleQuotes;
          continue;
        }
        if (!inDoubleQuotes && /[&|<>()^;,]/.test(ch)) {
          throw new Error(`cmd.exe split/metacharacter outside double quotes: '${ch}' in ${expanded}`);
        }
      }

      // Phase 3: CommandLineToArgvW argv parsing (double quotes + backslash escaping; single quotes are literal).
      const argv: string[] = [];
      let i = 0;
      while (i < expanded.length) {
        while (i < expanded.length && (expanded[i] === " " || expanded[i] === "\t")) i += 1;
        if (i >= expanded.length) break;
        let arg = "";
        let inQuotes = false;
        while (i < expanded.length) {
          const ch = expanded[i]!;
          if (!inQuotes && (ch === " " || ch === "\t")) break;
          if (ch === "\\") {
            let bsCount = 0;
            while (i < expanded.length && expanded[i] === "\\") {
              bsCount += 1;
              i += 1;
            }
            if (i < expanded.length && expanded[i] === '"') {
              arg += "\\".repeat(Math.floor(bsCount / 2));
              if (bsCount % 2 === 1) {
                arg += '"';
                i += 1;
              }
            } else {
              arg += "\\".repeat(bsCount);
            }
            continue;
          }
          if (ch === '"') {
            inQuotes = !inQuotes;
            i += 1;
            continue;
          }
          arg += ch;
          i += 1;
        }
        argv.push(arg);
      }
      return argv;
    };

    // Helper: faithful synthetic PowerShell command parser (single-quoted verbatim strings with '' escape,
    // double-quoted strings rejecting unescaped $ or backtick expansion).
    const parsePowerShellArgv = (cmd: string): string[] => {
      const argv: string[] = [];
      let i = 0;
      while (i < cmd.length) {
        while (i < cmd.length && (cmd[i] === " " || cmd[i] === "\t")) i += 1;
        if (i >= cmd.length) break;
        if (cmd[i] === "'") {
          i += 1;
          let arg = "";
          while (i < cmd.length) {
            if (cmd[i] === "'" && cmd[i + 1] === "'") {
              arg += "'";
              i += 2;
            } else if (cmd[i] === "'") {
              i += 1;
              break;
            } else {
              arg += cmd[i]!;
              i += 1;
            }
          }
          argv.push(arg);
        } else if (cmd[i] === '"') {
          i += 1;
          let arg = "";
          while (i < cmd.length && cmd[i] !== '"') {
            if (cmd[i] === "$" || cmd[i] === "`") {
              throw new Error(`PowerShell expands '${cmd[i]}' inside double quotes: ${cmd}`);
            }
            arg += cmd[i]!;
            i += 1;
          }
          i += 1;
          argv.push(arg);
        } else {
          let arg = "";
          while (i < cmd.length && cmd[i] !== " " && cmd[i] !== "\t") {
            if (/[&|<>()^;,$`"'{}[\]?*=]/.test(cmd[i]!)) {
              throw new Error(`PowerShell unquoted metacharacter '${cmd[i]}' in ${cmd}`);
            }
            arg += cmd[i]!;
            i += 1;
          }
          argv.push(arg);
        }
      }
      return argv;
    };

    const cmdEnv = { PATH: "C:\\Windows\\System32", OS: "Windows_NT" };
    const plainUrl = "https://host.example/share/demo_1-2~team@west";
    const metaUrl = "https://host.example/s/o'neil?a=1&b=^caret&sig=a%2Bb&env=%PATH%&dup=x%%y&v=$HOME";
    const twoParamUrl = "https://host.example/share?a=1&b=2";
    const bangUrl = "https://host.example/share?a=1&b=!PATH!";
    const trailingBsUrl = "https://host.example/share?p=foo\\";

    test("verifies POSIX and Windows quoting strings, synthetic cmd.exe/PowerShell parsing, Discord formatting, and Web UI on every platform", async () => {
      // 1. Plain HTTPS URL is cross-shell-safe: left UNQUOTED across CLI, Discord, HTTP 403, and Web UI.
      expect(isCrossShellSafeArg(plainUrl)).toBe(true);
      expect(shellQuotePosix(plainUrl)).toBe(plainUrl);
      expect(shellQuotePowerShell(plainUrl)).toBe(plainUrl);
      expect(shellQuoteCmd(plainUrl)).toBe(plainUrl);
      expect(shellQuoteWindows(plainUrl)).toBe(plainUrl);

      const plainPosixCmds = formatShareCliCommands(plainUrl, { platform: "linux" });
      const plainWinCmds = formatShareCliCommands(plainUrl, { platform: "win32" });
      expect(plainPosixCmds.needsShellQuoting).toBe(false);
      expect(plainPosixCmds.mcpCommand).toBe(`bun run src/cli.ts mcp ${plainUrl}`);
      expect(plainWinCmds.mcpCommand).toBe(`bun run src/cli.ts mcp ${plainUrl}`);
      expect(plainPosixCmds.watchCommand).toBe(`bun run src/cli.ts watch ${plainUrl} --json`);
      expect(plainWinCmds.watchCommand).toBe(`bun run src/cli.ts watch ${plainUrl} --json`);
      expect(parseCmdExeArgv(plainWinCmds.mcpCommand, cmdEnv)).toEqual(["bun", "run", "src/cli.ts", "mcp", plainUrl]);
      expect(parsePowerShellArgv(plainWinCmds.mcpCommand)).toEqual(["bun", "run", "src/cli.ts", "mcp", plainUrl]);

      // Demonstrate that POSIX single quotes WOULD fail on cmd.exe (literal single quotes passed to executable):
      expect(parseCmdExeArgv(`bun run src/cli.ts mcp '${plainUrl}'`, cmdEnv)[4]).toBe(`'${plainUrl}'`);

      const plainDiscord = formatDiscordShareMessage({
        shareUrl: plainUrl,
        admissionMode: "manual",
        state: "active",
      });
      expect(plainDiscord.split("\n")).toHaveLength(3);
      expect(plainDiscord).toContain(`MCP接続: \`bun run src/cli.ts mcp ${plainUrl}\``);

      // 2. URLs with query metacharacters (&, ^, %, ', $, =) receive proper shell-specific quoting.
      expect(isCrossShellSafeArg(metaUrl)).toBe(false);
      expect(canShellQuoteCmd(metaUrl)).toBe(true);

      const metaCmds = formatShareCliCommands(metaUrl, { platform: "linux" });
      expect(metaCmds.needsShellQuoting).toBe(true);
      expect(metaCmds.posix.mcpCommand).toBe(
        `bun run src/cli.ts mcp 'https://host.example/s/o'\\''neil?a=1&b=^caret&sig=a%2Bb&env=%PATH%&dup=x%%y&v=$HOME'`,
      );
      expect(metaCmds.posix.watchCommand).toBe(
        `bun run src/cli.ts watch 'https://host.example/s/o'\\''neil?a=1&b=^caret&sig=a%2Bb&env=%PATH%&dup=x%%y&v=$HOME' --json`,
      );
      expect(metaCmds.powershell).not.toBeNull();
      expect(metaCmds.powershell!.mcpCommand).toBe(
        `bun run src/cli.ts mcp 'https://host.example/s/o''neil?a=1&b=^caret&sig=a%2Bb&env=%PATH%&dup=x%%y&v=$HOME'`,
      );
      expect(parsePowerShellArgv(metaCmds.powershell!.mcpCommand)).toEqual(["bun", "run", "src/cli.ts", "mcp", metaUrl]);
      expect(metaCmds.cmd).not.toBeNull();
      expect(parseCmdExeArgv(metaCmds.cmd!.mcpCommand, cmdEnv)).toEqual(["bun", "run", "src/cli.ts", "mcp", metaUrl]);

      // Simple two-param URL uses single quotes on POSIX and dual-safe double quotes on Windows.
      const twoParamPosix = formatShareCliCommands(twoParamUrl, { platform: "linux" });
      expect(twoParamPosix.mcpCommand).toBe(`bun run src/cli.ts mcp '${twoParamUrl}'`);
      expect(twoParamPosix.watchCommand).toBe(`bun run src/cli.ts watch '${twoParamUrl}' --json`);
      const twoParamWin = formatShareCliCommands(twoParamUrl, { platform: "win32" });
      expect(twoParamWin.mcpCommand).toBe(`bun run src/cli.ts mcp "${twoParamUrl}"`);
      expect(parseCmdExeArgv(twoParamWin.mcpCommand, cmdEnv)).toEqual(["bun", "run", "src/cli.ts", "mcp", twoParamUrl]);
      expect(parsePowerShellArgv(twoParamWin.mcpCommand)).toEqual(["bun", "run", "src/cli.ts", "mcp", twoParamUrl]);

      // Bang (!) cannot be reliably quoted under cmd /v:on delayed expansion -> cmd is null, PowerShell stays exact.
      expect(canShellQuoteCmd(bangUrl)).toBe(false);
      const bangCmds = formatShareCliCommands(bangUrl, { platform: "win32" });
      expect(bangCmds.cmd).toBeNull();
      expect(bangCmds.posix.mcpCommand).toBe(`bun run src/cli.ts mcp '${bangUrl}'`);
      expect(bangCmds.powershell).not.toBeNull();
      expect(parsePowerShellArgv(bangCmds.powershell!.mcpCommand)).toEqual(["bun", "run", "src/cli.ts", "mcp", bangUrl]);

      // Trailing backslash before closing quote in cmd.exe is escaped cleanly.
      expect(parseCmdExeArgv(`bun run src/cli.ts mcp ${shellQuoteCmd(trailingBsUrl)}`, cmdEnv)).toEqual([
        "bun",
        "run",
        "src/cli.ts",
        "mcp",
        trailingBsUrl,
      ]);

      // Discord manual mode includes shell-specific PowerShell + cmd.exe commands for query/metachar URLs.
      const metaDiscord = formatDiscordShareMessage({
        shareUrl: metaUrl,
        admissionMode: "manual",
        state: "active",
      });
      const psMatch = metaDiscord.match(/^MCP接続 \(PowerShell\): `(.+)`$/m);
      const cmdMatch = metaDiscord.match(/^MCP接続 \(cmd\.exe\): `(.+)`$/m);
      expect(psMatch).not.toBeNull();
      expect(cmdMatch).not.toBeNull();
      expect(parsePowerShellArgv(psMatch![1]!)).toEqual(["bun", "run", "src/cli.ts", "mcp", metaUrl]);
      expect(parseCmdExeArgv(cmdMatch![1]!, cmdEnv)).toEqual(["bun", "run", "src/cli.ts", "mcp", metaUrl]);

      // 3. Web UI leaves plain HTTPS URLs unquoted on all platforms and adapts metachar quoting on Windows.
      const testUiQuoting = (url: string, platform: string, token: string) => {
        const html = renderGuestUiHtml({ shareUrl: url });
        const scriptBody = Array.from(html.matchAll(/<script>([\s\S]*?)<\/script>/g))[0]![1]!;
        const fnStart = scriptBody.indexOf("function buildGuestShareEndpointUrl(");
        const fnEnd = scriptBody.indexOf('document.getElementById("btn-copy-agent")', fnStart);
        const extracted = scriptBody.slice(fnStart, fnEnd);
        const els: Record<string, { textContent: string }> = {
          "agent-prompt-text": { textContent: "" },
          "qr-url": { textContent: "" },
          "mcp-cmd-text": { textContent: "" },
        };
        const harness = new Function(
          "document",
          "location",
          "navigator",
          `
          const baseUrl = ${JSON.stringify(url)};
          let streamState = "active";
          let admissionMode = "manual";
          let guestToken = ${JSON.stringify(token)};
          let activeTab = "cli";
          ${extracted}
          return { buildGuestAgentCopyText, updateAgentSheet };
          `,
        )(
          {
            body: { dataset: { shareUrl: url } },
            getElementById: (id: string) => els[id] ?? { textContent: "" },
            querySelectorAll: () => [],
          },
          { origin: new URL(url).origin },
          { platform },
        ) as { buildGuestAgentCopyText: () => string; updateAgentSheet: () => void };
        harness.updateAgentSheet();
        return { copyText: harness.buildGuestAgentCopyText(), cliCmd: els["mcp-cmd-text"]!.textContent };
      };

      const uiPlainLinux = testUiQuoting(plainUrl, "Linux x86_64", "tok_plain_123");
      const uiPlainWin = testUiQuoting(plainUrl, "Win32", "tok_plain_123");
      expect(uiPlainLinux.copyText).toBe(`bun run src/cli.ts mcp ${plainUrl}`);
      expect(uiPlainWin.copyText).toBe(`bun run src/cli.ts mcp ${plainUrl}`);
      expect(uiPlainWin.cliCmd).toBe(`bun run src/cli.ts watch ${plainUrl} --json`);

      const uiQueryWin = testUiQuoting(twoParamUrl, "Win32", "tok_plain_123");
      expect(uiQueryWin.copyText).toBe(`bun run src/cli.ts mcp "${twoParamUrl}"`);
      expect(parseCmdExeArgv(uiQueryWin.copyText, cmdEnv)).toEqual(["bun", "run", "src/cli.ts", "mcp", twoParamUrl]);
      expect(parsePowerShellArgv(uiQueryWin.copyText)).toEqual(["bun", "run", "src/cli.ts", "mcp", twoParamUrl]);

      const uiMetaWin = testUiQuoting(metaUrl, "Win32", "tok_plain_123");
      expect(parsePowerShellArgv(uiMetaWin.copyText)).toEqual(["bun", "run", "src/cli.ts", "mcp", metaUrl]);
    });

    posixTest("executes POSIX sh to verify plain and metachar POSIX commands produce verbatim argv", () => {
      const parsePosixArgv = (cmd: string): string[] => {
        const res = Bun.spawnSync(
          ["sh", "-c", `set -- ${cmd}; printf '%s\\n' "$#" "$@"`],
          { stdout: "pipe", stderr: "pipe" },
        );
        expect(res.exitCode).toBe(0);
        const lines = res.stdout.toString("utf8").trimEnd().split("\n");
        const count = Number(lines[0]);
        const words = lines.slice(1);
        expect(words).toHaveLength(count);
        return words;
      };

      const plainPosixCmds = formatShareCliCommands(plainUrl, { platform: "linux" });
      const metaCmds = formatShareCliCommands(metaUrl, { platform: "linux" });
      const twoParamPosix = formatShareCliCommands(twoParamUrl, { platform: "linux" });
      expect(parsePosixArgv(plainPosixCmds.mcpCommand)).toEqual(["bun", "run", "src/cli.ts", "mcp", plainUrl]);
      expect(parsePosixArgv(plainPosixCmds.watchCommand)).toEqual([
        "bun",
        "run",
        "src/cli.ts",
        "watch",
        plainUrl,
        "--json",
      ]);
      expect(parsePosixArgv(metaCmds.posix.mcpCommand)).toEqual(["bun", "run", "src/cli.ts", "mcp", metaUrl]);
      expect(parsePosixArgv(twoParamPosix.mcpCommand)).toEqual(["bun", "run", "src/cli.ts", "mcp", twoParamUrl]);
    });

    win32Test("executes native Windows PowerShell against a real native bun executable to verify verbatim argv", () => {
      const candidates = [
        Bun.which("powershell.exe") ?? Bun.which("powershell"),
        Bun.which("pwsh"),
      ].filter((exe, idx, arr): exe is string => Boolean(exe) && arr.indexOf(exe) === idx);
      expect(candidates.length).toBeGreaterThan(0);

      const dir = mkdtempSync(resolve(tmpdir(), "peekfeed-ps-native-argv-"));
      try {
        const dumpScript = join(dir, "dump-argv.js");
        writeFileSync(dumpScript, "console.log(JSON.stringify(process.argv.slice(2)));\n", "utf8");
        const escapedBun = process.execPath.replace(/'/g, "''");
        const escapedDump = dumpScript.replace(/'/g, "''");

        const evalNativePowerShellCmd = (psExe: string, cmd: string): string[] => {
          expect(cmd.startsWith("bun ")).toBe(true);
          const nativeCmd = `& '${escapedBun}' '${escapedDump}' ${cmd.slice("bun ".length)}`;
          const encoded = Buffer.from(nativeCmd, "utf16le").toString("base64");
          const res = Bun.spawnSync(
            [psExe, "-NoProfile", "-NonInteractive", "-EncodedCommand", encoded],
            { stdout: "pipe", stderr: "pipe" },
          );
          expect(res.exitCode).toBe(0);
          return JSON.parse(res.stdout.toString("utf8").trim()) as string[];
        };

        const plainWinCmds = formatShareCliCommands(plainUrl, { platform: "win32" });
        const twoParamWin = formatShareCliCommands(twoParamUrl, { platform: "win32" });
        const metaWinCmds = formatShareCliCommands(metaUrl, { platform: "win32" });
        const bangWinCmds = formatShareCliCommands(bangUrl, { platform: "win32" });
        expect(plainWinCmds.mcpCommand).not.toBeNull();
        expect(twoParamWin.mcpCommand).not.toBeNull();
        expect(metaWinCmds.powershell).not.toBeNull();
        expect(bangWinCmds.powershell).not.toBeNull();

        for (const psExe of candidates) {
          expect(evalNativePowerShellCmd(psExe, plainWinCmds.mcpCommand!)).toEqual(["run", "src/cli.ts", "mcp", plainUrl]);
          expect(evalNativePowerShellCmd(psExe, twoParamWin.mcpCommand!)).toEqual(["run", "src/cli.ts", "mcp", twoParamUrl]);
          expect(evalNativePowerShellCmd(psExe, metaWinCmds.powershell!.mcpCommand)).toEqual(["run", "src/cli.ts", "mcp", metaUrl]);
          expect(evalNativePowerShellCmd(psExe, bangWinCmds.powershell!.mcpCommand)).toEqual(["run", "src/cli.ts", "mcp", bangUrl]);
        }
      } finally {
        rmSync(dir, { recursive: true, force: true });
      }
    });
  });

  test("Finding 6: both read-only and publisher MCP JSON-RPC servers reject malformed params on ping, initialize, tools/list, tools/call, and unknown methods", async () => {
    const workspaceDir = mkdtempSync(resolve(tmpdir(), "peekfeed-mcp-params-"));
    try {
      const publisher = new PeekfeedPublisherMcpServer({ env: {}, workspaceDir });

      const nonObjectParams: unknown[] = [123, "bad", null, true, false, []];
      const earlyMethods = ["ping", "initialize", "tools/list"] as const;

      for (const method of earlyMethods) {
        for (const badParams of nonObjectParams) {
          const req = { jsonrpc: "2.0", id: `${method}-${JSON.stringify(badParams)}`, method, params: badParams };
          const roResp = await handleMcpJsonRpcRequest(req as never, dummyClient);
          const pubResp = await publisher.handle(req as never);
          for (const resp of [roResp, pubResp]) {
            expect(resp?.id).toBe(req.id);
            expect(resp?.result).toBeUndefined();
            expect(resp?.error).toEqual({ code: -32602, message: "Invalid params" });
          }
        }
      }

      // Per-method field schema validation on initialize, ping, tools/list, and tools/call.
      const invalidMethodPayloads: Array<{ method: string; params: unknown }> = [
        { method: "ping", params: { _meta: "not-an-object" } },
        { method: "initialize", params: { protocolVersion: 20241105 } },
        { method: "initialize", params: { capabilities: [] } },
        { method: "initialize", params: { clientInfo: "agent" } },
        { method: "initialize", params: { _meta: 123 } },
        { method: "tools/list", params: { cursor: 99 } },
        { method: "tools/list", params: { _meta: null } },
        { method: "tools/call", params: undefined },
        { method: "tools/call", params: {} },
        { method: "tools/call", params: { name: 123 } },
        { method: "tools/call", params: { name: "" } },
        { method: "tools/call", params: { name: "peek_status", _meta: [] } },
      ];

      for (const payload of invalidMethodPayloads) {
        const req = { jsonrpc: "2.0", id: 77, method: payload.method, params: payload.params };
        const roResp = await handleMcpJsonRpcRequest(req as never, dummyClient);
        const pubResp = await publisher.handle(req as never);
        for (const resp of [roResp, pubResp]) {
          expect(resp?.id).toBe(77);
          expect(resp?.result).toBeUndefined();
          expect(resp?.error).toEqual({ code: -32602, message: "Invalid params" });
        }
      }

      // Envelope check runs BEFORE method dispatch: scalar/null params on unknown method return -32602,
      // while valid JSON-RPC 2.0 envelope (undefined, {}, []) on unknown method returns -32601.
      for (const badEnvelope of [123, "bad", null, true]) {
        const req = { jsonrpc: "2.0", id: 88, method: "nonexistent/method", params: badEnvelope };
        const roResp = await handleMcpJsonRpcRequest(req as never, dummyClient);
        const pubResp = await publisher.handle(req as never);
        for (const resp of [roResp, pubResp]) {
          expect(resp?.id).toBe(88);
          expect(resp?.error).toEqual({ code: -32602, message: "Invalid params" });
        }
      }
      for (const validEnvelope of [undefined, {}, []]) {
        const req = { jsonrpc: "2.0", id: 89, method: "nonexistent/method", params: validEnvelope };
        const roResp = await handleMcpJsonRpcRequest(req as never, dummyClient);
        const pubResp = await publisher.handle(req as never);
        for (const resp of [roResp, pubResp]) {
          expect(resp?.id).toBe(89);
          expect(resp?.error?.code).toBe(-32601);
        }
      }

      // Notifications (no id) with malformed params MUST still return null on both servers.
      for (const method of ["ping", "initialize", "tools/list", "tools/call"] as const) {
        const notif = { jsonrpc: "2.0", method, params: 123 };
        expect(await handleMcpJsonRpcRequest(notif as never, dummyClient)).toBeNull();
        expect(await publisher.handle(notif as never)).toBeNull();
      }

      // Valid requests with omitted or well-formed object params continue to succeed on both servers.
      const validReqs = [
        { jsonrpc: "2.0" as const, id: 1, method: "ping" },
        { jsonrpc: "2.0" as const, id: 2, method: "ping", params: {} },
        { jsonrpc: "2.0" as const, id: 3, method: "initialize" },
        {
          jsonrpc: "2.0" as const,
          id: 4,
          method: "initialize",
          params: { protocolVersion: "2024-11-05", capabilities: {}, clientInfo: { name: "test", version: "1.0" } },
        },
        { jsonrpc: "2.0" as const, id: 5, method: "tools/list" },
        { jsonrpc: "2.0" as const, id: 6, method: "tools/list", params: { cursor: "page-2" } },
      ];
      for (const req of validReqs) {
        const roResp = await handleMcpJsonRpcRequest(req, dummyClient);
        const pubResp = await publisher.handle(req);
        expect(roResp?.error).toBeUndefined();
        expect(roResp?.result).toBeDefined();
        expect(pubResp?.error).toBeUndefined();
        expect(pubResp?.result).toBeDefined();
      }
    } finally {
      rmSync(workspaceDir, { recursive: true, force: true });
    }
  });

  test("PR #28 Astra Finding 1: createDiagnosticLogBuffer suppresses comment-looking lines inside literal (|) and folded (>) scalars under secret sequences and mappings", () => {
    const cases: Array<{ label: string; input: string; forbidden: string[]; visible: string[] }> = [
      {
        label: "secret sequence with nested literal (|) scalar containing #-prefixed secret content",
        input: "password:\n- token: |\n    # DUMMY LITERAL VALUE\n    second_literal_secret\n- DUMMY_NEXT_ITEM\nsafe: visible-literal\n",
        forbidden: ["# DUMMY LITERAL VALUE", "DUMMY LITERAL VALUE", "second_literal_secret", "DUMMY_NEXT_ITEM"],
        visible: ["- [REDACTED:SECRET]", "safe: visible-literal"],
      },
      {
        label: "secret sequence with nested folded (>) scalar containing #-prefixed secret content",
        input: "password:\n- token: >\n    # DUMMY FOLDED VALUE\n    second_folded_secret\n- DUMMY_NEXT_FOLDED\nsafe: visible-folded\n",
        forbidden: ["# DUMMY FOLDED VALUE", "DUMMY FOLDED VALUE", "second_folded_secret", "DUMMY_NEXT_FOLDED"],
        visible: ["- [REDACTED:SECRET]", "safe: visible-folded"],
      },
      {
        label: "secret sequence direct literal (|) and folded (>) items containing #-prefixed lines",
        input: "password:\n- |\n  # DUMMY DIRECT LITERAL\n- >\n  # DUMMY DIRECT FOLDED\nsafe: visible-direct\n",
        forbidden: ["DUMMY DIRECT LITERAL", "DUMMY DIRECT FOLDED"],
        visible: ["- [REDACTED:SECRET]", "safe: visible-direct"],
      },
      {
        label: "secret mapping with nested non-secret key literal (|) and folded (>) scalars containing #-prefixed lines",
        input: "password:\n  nested_lit: |\n    # DUMMY MAP LITERAL\n  nested_fold: >\n    # DUMMY MAP FOLDED\nsafe: visible-map\n",
        forbidden: ["DUMMY MAP LITERAL", "DUMMY MAP FOLDED"],
        visible: ["[REDACTED:SECRET]", "safe: visible-map"],
      },
      {
        label: "same-indent comment between secret sequence items stays visible while deeper #-lines are suppressed",
        input: "  password:\n  - |\n    # DUMMY INNER COMMENT DATA\n  # safe sibling comment\n  - DUMMY_SECOND\nsafe: visible-sibling\n",
        forbidden: ["DUMMY INNER COMMENT DATA", "DUMMY_SECOND"],
        visible: ["# safe sibling comment", "safe: visible-sibling"],
      },
    ];

    for (const c of cases) {
      const buf = createDiagnosticLogBuffer();
      buf.append(c.input);
      const out = buf.getSanitized();
      for (const bad of c.forbidden) {
        expect(out, c.label).not.toContain(bad);
      }
      for (const ok of c.visible) {
        expect(out, c.label).toContain(ok);
      }
    }
  });

  test("PR #28 Astra Finding 2: scrubYamlCommentKvSecrets consumes horizontal whitespace (tabs) inside open braces and brackets across scrubber and diagnostic buffer", () => {
    const cases: Array<{ label: string; input: string; forbidden: string[]; expected: string }> = [
      {
        label: "brace-delimited comment secret containing tab",
        input: "# api_key={first\tsecond}",
        forbidden: ["first", "second", "\tsecond"],
        expected: "# api_key=[REDACTED:SECRET]",
      },
      {
        label: "bracket-delimited comment secret containing tab",
        input: "# api_key=[first\tsecond]",
        forbidden: ["first", "second", "\tsecond"],
        expected: "# api_key=[REDACTED:SECRET]",
      },
      {
        label: "nested brace+bracket comment secret containing tab with trailing safe text",
        input: "# api_key={[first\tsecond]} trailing-ok",
        forbidden: ["first", "second"],
        expected: "# api_key=[REDACTED:SECRET] trailing-ok",
      },
      {
        label: "already-redacted bracket token in comment is not double-redacted",
        input: "# api_key=[REDACTED:SECRET] ok",
        forbidden: [],
        expected: "# api_key=[REDACTED:SECRET] ok",
      },
    ];

    for (const c of cases) {
      const scrubbed = scrubSecretsAndPii(c.input, { redactPii: true, redactHighEntropy: false }).text;
      expect(scrubbed, `scrubber: ${c.label}`).toBe(c.expected);
      for (const bad of c.forbidden) {
        expect(scrubbed, `scrubber forbidden: ${c.label}`).not.toContain(bad);
      }

      const buf = createDiagnosticLogBuffer();
      buf.append(`${c.input}\nsafe: visible\n`);
      const diagOut = buf.getSanitized();
      expect(diagOut, `diag: ${c.label}`).toContain(c.expected);
      expect(diagOut, `diag: ${c.label}`).toContain("safe: visible");
      for (const bad of c.forbidden) {
        expect(diagOut, `diag forbidden: ${c.label}`).not.toContain(bad);
      }
    }
  });

  test("PR #28 Astra Finding 4: PeekfeedLauncherServer adopts error.pendingHandle and onPendingHandle on failed tunnel startup and retries closing on launcher.close()", async () => {
    for (const mode of ["errorPendingHandle", "onPendingHandle"] as const) {
      const tmpBase = mkdtempSync(resolve(tmpdir(), `peekfeed-launcher-pending-${mode}-`));
      let closeCalls = 0;
      const launcher = new PeekfeedLauncherServer({
        workspaceDir: tmpBase,
        renderHtml: () => "",
        disableControlFile: true,
        consentConfigDir: join(tmpBase, "consent"),
        verifyRetryDelayMs: 0,
        discoverOptions: {
          workspaceDir: tmpBase,
          includeDefaultAgentDirs: false,
        },
        tunnelFactory: async ({ onPendingHandle }) => {
          const pendingHandle = {
            close: async () => {
              closeCalls += 1;
              if (closeCalls === 1) {
                throw new Error(`synthetic initial close failure (${mode})`);
              }
            },
          };
          if (mode === "onPendingHandle") {
            await onPendingHandle?.(pendingHandle);
            throw new Error("synthetic startup timeout after registration");
          }
          const err = new Error("synthetic startup failed with lingering tunnel") as TransportErrorWithPendingHandle;
          err.pendingHandle = pendingHandle;
          throw err;
        },
      });

      try {
        const addr = await launcher.start();
        const bootRes = await fetch(`${addr.localUrl}/api/launcher/bootstrap`, {
          method: "POST",
          headers: {
            "Content-Type": "application/json",
            Origin: addr.localUrl,
            "Sec-Fetch-Site": "same-origin",
          },
          body: JSON.stringify({ bootstrap: addr.bootstrapToken }),
        });
        expect(bootRes.status).toBe(200);
        const { sessionBearer } = (await bootRes.json()) as { sessionBearer: string };

        const startRes = await fetch(`${addr.localUrl}/api/launcher/start`, {
          method: "POST",
          headers: {
            "Content-Type": "application/json",
            Origin: addr.localUrl,
            "Sec-Fetch-Site": "same-origin",
            Authorization: `Bearer ${sessionBearer}`,
          },
          body: JSON.stringify({
            clientRequestId: "11111111-1111-4111-8111-111111111111",
            target: { kind: "demo" },
            online: true,
          }),
        });
        expect(startRes.status).toBe(500);
        // Initial disposal attempted closing the pending handle once and failed -> retained for retry.
        expect(closeCalls).toBe(1);

        // Subsequent launcher.close() retries the retained pending handle and closes it cleanly.
        await expect(launcher.close()).resolves.toBeUndefined();
        expect(closeCalls).toBe(2);
      } finally {
        await launcher.close().catch(() => undefined);
        rmSync(tmpBase, { recursive: true, force: true });
      }
    }
  });

  test("PR #28 Astra Finding 5: PeekfeedLauncherServer retains pending disposal when stopAdapter or sidecar.close fails and does not re-run already-closed components on retry", async () => {
    for (const failingComponent of ["adapter", "sidecar"] as const) {
      const tmpBase = mkdtempSync(resolve(tmpdir(), `peekfeed-launcher-comp-${failingComponent}-`));
      let transportCloseCalls = 0;
      let adapterStopCalls = 0;
      let sidecarCloseCalls = 0;
      let currentStreamId = "";

      const launcher = new PeekfeedLauncherServer({
        workspaceDir: tmpBase,
        renderHtml: () => "",
        disableControlFile: true,
        consentConfigDir: join(tmpBase, "consent"),
        verifyRetryDelayMs: 0,
        discoverOptions: {
          workspaceDir: tmpBase,
          includeDefaultAgentDirs: false,
        },
        tunnelFactory: async ({ streamId }) => {
          currentStreamId = streamId;
          return {
            mode: "local_tunnel",
            publicUrl: "https://comp-retry.example.test/share",
            close: async () => {
              transportCloseCalls += 1;
            },
          };
        },
        publicInfoFetcher: async () =>
          new Response(JSON.stringify({ streamId: currentStreamId }), {
            status: 200,
            headers: { "Content-Type": "application/json" },
          }),
      });

      try {
        const addr = await launcher.start();
        const bootRes = await fetch(`${addr.localUrl}/api/launcher/bootstrap`, {
          method: "POST",
          headers: {
            "Content-Type": "application/json",
            Origin: addr.localUrl,
            "Sec-Fetch-Site": "same-origin",
          },
          body: JSON.stringify({ bootstrap: addr.bootstrapToken }),
        });
        expect(bootRes.status).toBe(200);
        const { sessionBearer } = (await bootRes.json()) as { sessionBearer: string };

        const startRes = await fetch(`${addr.localUrl}/api/launcher/start`, {
          method: "POST",
          headers: {
            "Content-Type": "application/json",
            Origin: addr.localUrl,
            "Sec-Fetch-Site": "same-origin",
            Authorization: `Bearer ${sessionBearer}`,
          },
          body: JSON.stringify({
            clientRequestId: "22222222-2222-4222-8222-222222222222",
            target: { kind: "demo" },
            online: true,
          }),
        });
        expect(startRes.status).toBe(200);
        const started = (await startRes.json()) as { shareId: string };

        // Instrument active share's stopAdapter and sidecar.close() to fail once on the target component.
        const activeShare = (
          launcher as unknown as {
            active?: {
              stopAdapter?: () => Promise<void>;
              sidecar: { close: () => Promise<void> };
            };
          }
        ).active!;
        expect(activeShare).toBeDefined();

        const origSidecarClose = activeShare.sidecar.close.bind(activeShare.sidecar);
        activeShare.stopAdapter = async () => {
          adapterStopCalls += 1;
          if (failingComponent === "adapter" && adapterStopCalls === 1) {
            throw new Error("synthetic adapter stop failure");
          }
        };
        activeShare.sidecar.close = async () => {
          sidecarCloseCalls += 1;
          if (failingComponent === "sidecar" && sidecarCloseCalls === 1) {
            throw new Error("synthetic sidecar close failure");
          }
          await origSidecarClose();
        };

        // First stop attempt fails because adapter or sidecar cleanup rejected while transport succeeded.
        const stopRes = await fetch(
          `${addr.localUrl}/api/host/shares/${encodeURIComponent(started.shareId)}/stop`,
          {
            method: "POST",
            headers: {
              "Content-Type": "application/json",
              Origin: addr.localUrl,
              "Sec-Fetch-Site": "same-origin",
              Authorization: `Bearer ${sessionBearer}`,
            },
            body: "{}",
          },
        );
        expect(stopRes.status).toBe(500);
        expect(transportCloseCalls).toBe(1);
        expect(adapterStopCalls).toBe(1);
        expect(sidecarCloseCalls).toBe(1);

        // Retry via launcher.close() MUST re-run ONLY the failed component and NOT re-run already-closed ones.
        await expect(launcher.close()).resolves.toBeUndefined();
        expect(transportCloseCalls).toBe(1);
        if (failingComponent === "adapter") {
          expect(adapterStopCalls).toBe(2);
          expect(sidecarCloseCalls).toBe(1);
        } else {
          expect(adapterStopCalls).toBe(1);
          expect(sidecarCloseCalls).toBe(2);
        }
      } finally {
        await launcher.close().catch(() => undefined);
        rmSync(tmpBase, { recursive: true, force: true });
      }
    }
  });

  test("PR #28 Astra Finding 7: buildEndpointUrl and Guest UI query merging preserve literal ? and percent-encoded %3F routing keys without colliding with limit/waitMs/afterSeq", () => {
    const literalQuestionBase = "https://tunnel.example.test/share?sig=a&?limit=routing&?waitMs=keep";
    const encodedQuestionBase = "https://tunnel.example.test/share?sig=a&%3Flimit=routing&%3FwaitMs=keep";

    // 1. Server buildEndpointUrl (src/mcp/server.ts)
    const mcpLiteralSet = buildEndpointUrl(literalQuestionBase, "/api/stream/events", { limit: "10" });
    expect(mcpLiteralSet).toBe(
      "https://tunnel.example.test/share/api/stream/events?sig=a&?limit=routing&?waitMs=keep&limit=10",
    );
    const mcpEncodedSet = buildEndpointUrl(encodedQuestionBase, "/api/stream/events", { limit: "10" });
    expect(mcpEncodedSet).toBe(
      "https://tunnel.example.test/share/api/stream/events?sig=a&%3Flimit=routing&%3FwaitMs=keep&limit=10",
    );
    const mcpLiteralStrip = buildEndpointUrl(
      "https://tunnel.example.test/share?sig=a&?limit=routing&limit=99&waitMs=5000",
      "/api/stream/events",
      { afterSeq: "0" },
    );
    expect(mcpLiteralStrip).toBe(
      "https://tunnel.example.test/share/api/stream/events?sig=a&?limit=routing&afterSeq=0",
    );

    // 2. Guest UI buildGuestShareEndpointUrl & buildGuestRuntimeUrl (src/web/ui.ts)
    for (const base of [literalQuestionBase, encodedQuestionBase]) {
      const html = renderGuestUiHtml({ shareUrl: base });
      const scriptBody = Array.from(html.matchAll(/<script>([\s\S]*?)<\/script>/g))[0]![1]!;
      const fnStart = scriptBody.indexOf("function getAdvertisedMountPath(");
      const fnEnd = scriptBody.indexOf("function isCrossShellSafeArg(", fnStart);
      const extracted = scriptBody.slice(fnStart, fnEnd);

      const harness = new Function(
        "document",
        "location",
        `
        const baseUrl = ${JSON.stringify(base)};
        ${extracted}
        return { buildGuestRuntimeUrl, buildGuestShareEndpointUrl };
        `,
      )(
        { body: { dataset: { shareUrl: base } } },
        { origin: "https://tunnel.example.test", href: base },
      ) as {
        buildGuestRuntimeUrl: (ep: string, extra?: Record<string, string>) => string;
        buildGuestShareEndpointUrl: (ep: string, extra?: Record<string, string>) => string;
      };

      const expectedQueryPrefix = base.includes("%3F")
        ? "sig=a&%3Flimit=routing&%3FwaitMs=keep"
        : "sig=a&?limit=routing&?waitMs=keep";

      expect(harness.buildGuestShareEndpointUrl("/api/stream/events", { limit: "10" })).toBe(
        `https://tunnel.example.test/share/api/stream/events?${expectedQueryPrefix}&limit=10`,
      );
      expect(harness.buildGuestRuntimeUrl("/api/stream/events", { limit: "10" })).toBe(
        `https://tunnel.example.test/share/api/stream/events?${expectedQueryPrefix}&limit=10`,
      );
      expect(harness.buildGuestRuntimeUrl("/api/stream/events")).toBe(
        `https://tunnel.example.test/share/api/stream/events?${expectedQueryPrefix}`,
      );
    }
  });

  test("PR #28 Astra Finding 8: normal startup path preserves signed trailing slashes (/room/?sig=...) and distinct // pathnames through transport, sidecar, Discord display, and UI while trimming only child endpoints", async () => {
    const runTunnelLine = async (line: string): Promise<string> => {
      const proc = new EventEmitter() as ChildProcess;
      const stdout = new PassThrough();
      const stderr = new PassThrough();
      let exitCode: number | null = null;
      Object.defineProperty(proc, "stdout", { value: stdout });
      Object.defineProperty(proc, "stderr", { value: stderr });
      Object.defineProperty(proc, "exitCode", { get: () => exitCode });
      proc.kill = (() => {
        exitCode = 0;
        queueMicrotask(() => proc.emit("exit", 0, "SIGTERM"));
        return true;
      }) as ChildProcess["kill"];
      const adapter = new CommandTunnelAdapter({
        commandTemplate: "fake-tunnel --port {port}",
        startupTimeoutMs: 2_000,
        spawnImpl: (() => {
          setTimeout(() => stdout.write(`${line}\n`), 5);
          return proc;
        }) as unknown as typeof spawn,
      });
      const handle = await adapter.start({ localPort: 4173, streamId: "s-signed-slash" });
      await handle.close();
      return handle.publicUrl;
    };

    // 1. Transport -> Sidecar -> Discord -> Guest UI for `/room/?sig=abc`
    const signedRoomUrl = await runTunnelLine(
      "Forwarding https://tunnel.example.test/room/?sig=abc -> http://127.0.0.1:4173",
    );
    expect(signedRoomUrl).toBe("https://tunnel.example.test/room/?sig=abc");

    const session = new SharedStreamSession({
      publisher: { kind: "custom" },
      title: "Signed Trailing Slash Share",
      admissionMode: "auto",
    });
    const sidecar = new PeekfeedSidecarServer({ session, port: 0 });
    sidecar.setPublicBaseUrl(signedRoomUrl);
    expect(sidecar.shareUrl).toBe("https://tunnel.example.test/room/?sig=abc");

    const roomDiscord = formatDiscordShareMessage({
      shareUrl: sidecar.shareUrl,
      admissionMode: "auto",
      state: "active",
    });
    expect(roomDiscord).toContain("閲覧: <https://tunnel.example.test/room/?sig=abc>");
    expect(roomDiscord).toContain("https://tunnel.example.test/room/context.md?sig=abc");

    // 2. Distinct `//` pathname (both without and with query) is preserved, never collapsed to `/`.
    const doubleSlashUrl = await runTunnelLine(
      "Forwarding https://tunnel.example.test// -> http://127.0.0.1:4173",
    );
    expect(doubleSlashUrl).toBe("https://tunnel.example.test//");
    sidecar.setPublicBaseUrl(doubleSlashUrl);
    expect(sidecar.shareUrl).toBe("https://tunnel.example.test//");
    const doubleSlashDiscord = formatDiscordShareMessage({
      shareUrl: sidecar.shareUrl,
      admissionMode: "auto",
      state: "active",
    });
    expect(doubleSlashDiscord).toContain("閲覧: <https://tunnel.example.test//>");
    expect(doubleSlashDiscord).toContain("https://tunnel.example.test/context.md");

    const doubleSlashQueryUrl = await runTunnelLine(
      "Forwarding https://tunnel.example.test//?sig=abc -> http://127.0.0.1:4173",
    );
    expect(doubleSlashQueryUrl).toBe("https://tunnel.example.test//?sig=abc");
    const doubleSlashQueryDiscord = formatDiscordShareMessage({
      shareUrl: doubleSlashQueryUrl,
      admissionMode: "auto",
      state: "active",
    });
    expect(doubleSlashQueryDiscord).toContain("閲覧: <https://tunnel.example.test//?sig=abc>");
    expect(doubleSlashQueryDiscord).toContain("https://tunnel.example.test/context.md?sig=abc");

    // 3. Normal launcher startup path preserves `/room/?sig=abc` in shareUrl and discordShareText.
    const tmpBase = mkdtempSync(resolve(tmpdir(), "peekfeed-launcher-slash-"));
    let expectedStreamId = "";
    const launcher = new PeekfeedLauncherServer({
      workspaceDir: tmpBase,
      renderHtml: () => "",
      disableControlFile: true,
      consentConfigDir: join(tmpBase, "consent"),
      verifyRetryDelayMs: 0,
      discoverOptions: { workspaceDir: tmpBase, includeDefaultAgentDirs: false },
      tunnelFactory: async ({ streamId }) => {
        expectedStreamId = streamId;
        return {
          mode: "local_tunnel",
          publicUrl: signedRoomUrl,
          close: async () => {},
        };
      },
      publicInfoFetcher: async () =>
        new Response(JSON.stringify({ streamId: expectedStreamId }), {
          status: 200,
          headers: { "Content-Type": "application/json" },
        }),
    });
    try {
      const addr = await launcher.start();
      const bootRes = await fetch(`${addr.localUrl}/api/launcher/bootstrap`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Origin: addr.localUrl,
          "Sec-Fetch-Site": "same-origin",
        },
        body: JSON.stringify({ bootstrap: addr.bootstrapToken }),
      });
      expect(bootRes.status).toBe(200);
      const { sessionBearer } = (await bootRes.json()) as { sessionBearer: string };
      const startRes = await fetch(`${addr.localUrl}/api/launcher/start`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Origin: addr.localUrl,
          "Sec-Fetch-Site": "same-origin",
          Authorization: `Bearer ${sessionBearer}`,
        },
        body: JSON.stringify({
          clientRequestId: "33333333-3333-4333-8333-333333333333",
          target: { kind: "demo" },
          admissionMode: "auto",
          online: true,
        }),
      });
      expect(startRes.status).toBe(200);
      const summary = (await startRes.json()) as {
        shareUrl: string;
        contextUrl: string;
        discordShareText: string;
      };
      expect(summary.shareUrl).toBe("https://tunnel.example.test/room/?sig=abc");
      expect(summary.contextUrl).toBe("https://tunnel.example.test/room/context.md?sig=abc");
      expect(summary.discordShareText).toContain("<https://tunnel.example.test/room/?sig=abc>");
    } finally {
      await launcher.close().catch(() => undefined);
      rmSync(tmpBase, { recursive: true, force: true });
    }
  });

  test("PR #28 Astra Finding 9: Windows copy UI and CLI JSON output expose explicit shell labels and cmd.exe vs PowerShell choices for percent-encoded two-param URLs", async () => {
    const pctTwoParamUrl = "https://tunnel.example.test/share?path=%2Froom&sig=abc";
    const dualSafeWinUrl = "https://tunnel.example.test/share?a=1&b=2";
    const cmdEnv = { PATH: "C:\\Windows" };

    // 1. CLI formatShareCliCommands labels PowerShell-only vs dual-compatible Windows vs cross-shell URLs.
    const pctWinCmds = formatShareCliCommands(pctTwoParamUrl, { platform: "win32" });
    expect(pctWinCmds.commandShell).toBe("powershell");
    expect(pctWinCmds.cmd).not.toBeNull();
    expect(pctWinCmds.powershell.mcpCommand).toBe(`bun run src/cli.ts mcp '${pctTwoParamUrl}'`);
    expect(pctWinCmds.cmd!.mcpCommand).toBe(
      'bun run src/cli.ts mcp "https://tunnel.example.test/share?path="%"2Froom&sig=abc"',
    );
    expect(pctWinCmds.cmd!.watchCommand).toBe(
      'bun run src/cli.ts watch "https://tunnel.example.test/share?path="%"2Froom&sig=abc" --json',
    );
    expect(formatShareCliCommands(dualSafeWinUrl, { platform: "win32" }).commandShell).toBe("windows");
    expect(
      formatShareCliCommands("https://tunnel.example.test/share", { platform: "win32" }).commandShell,
    ).toBe("any");

    // 2. CLI `share --demo --json` includes commandShell and shell-specific commands map (posix, powershell, cmd).
    const workDir = mkdtempSync(resolve(tmpdir(), "peekfeed-cli-json-shells-"));
    try {
      const fakeTunnelScript = join(workDir, "pct-tunnel.ts");
      writeFileSync(
        fakeTunnelScript,
        `console.log(${JSON.stringify(`Forwarding ${pctTwoParamUrl} -> http://127.0.0.1:4173`)});\nsetInterval(() => {}, 1000);\n`,
      );
      const tunnelCmd = `bun run ${JSON.stringify(fakeTunnelScript)}`;
      const jsonProc = Bun.spawn(
        [
          "bun",
          "--no-env-file",
          "run",
          CLI_ENTRY_PATH,
          "share",
          "--demo",
          "--json",
          "--tunnel-cmd",
          tunnelCmd,
        ],
        { cwd: workDir, stdout: "pipe", stderr: "pipe" },
      );
      const readFirstLine = async (proc: ReturnType<typeof Bun.spawn>): Promise<string> => {
        const reader = proc.stdout.getReader();
        const decoder = new TextDecoder();
        let buf = "";
        try {
          while (!buf.includes("\n")) {
            const { value, done } = await reader.read();
            if (done) break;
            buf += decoder.decode(value, { stream: true });
          }
          return buf.slice(0, buf.indexOf("\n"));
        } finally {
          reader.releaseLock();
        }
      };
      try {
        const line = await readFirstLine(jsonProc);
        const payload = JSON.parse(line) as {
          shareUrl: string;
          commandShell: string;
          mcpCommand: string;
          watchCommand: string;
          commands: {
            posix: { mcpCommand: string; watchCommand: string };
            powershell: { mcpCommand: string; watchCommand: string };
            cmd: { mcpCommand: string; watchCommand: string } | null;
          };
        };
        expect(payload.shareUrl).toBe(pctTwoParamUrl);
        expect(["posix", "powershell", "windows", "any"]).toContain(payload.commandShell);
        expect(payload.commands.powershell.mcpCommand).toBe(`bun run src/cli.ts mcp '${pctTwoParamUrl}'`);
        expect(payload.commands.cmd).not.toBeNull();
        expect(payload.commands.cmd!.mcpCommand).toBe(
          'bun run src/cli.ts mcp "https://tunnel.example.test/share?path="%"2Froom&sig=abc"',
        );
        expect(payload.commands.cmd!.watchCommand).toBe(
          'bun run src/cli.ts watch "https://tunnel.example.test/share?path="%"2Froom&sig=abc" --json',
        );
      } finally {
        jsonProc.kill("SIGTERM");
        await jsonProc.exited;
      }
    } finally {
      rmSync(workDir, { recursive: true, force: true });
    }

    // 3. Web UI on Windows exposes shell label + PowerShell/cmd.exe selector and separate cmd.exe copy option.
    const html = renderGuestUiHtml({ shareUrl: pctTwoParamUrl });
    expect(html).toContain('id="btn-copy-agent-cmd"');
    expect(html).toContain('id="mcp-shell-bar"');
    expect(html).toContain('id="mcp-shell-label"');
    expect(html).toContain('data-shell="powershell"');
    expect(html).toContain('data-shell="cmd"');

    const scriptBody = Array.from(html.matchAll(/<script>([\s\S]*?)<\/script>/g))[0]![1]!;
    const fnStart = scriptBody.indexOf("function buildGuestShareEndpointUrl(");
    const fnEnd = scriptBody.indexOf('document.getElementById("btn-copy-agent")', fnStart);
    const extracted = scriptBody.slice(fnStart, fnEnd);

    const makeMockEl = (initialHidden = false) => {
      const classes = new Set<string>(initialHidden ? ["hidden"] : []);
      return {
        textContent: "",
        dataset: {} as Record<string, string>,
        classList: {
          add: (c: string) => classes.add(c),
          remove: (c: string) => classes.delete(c),
          toggle: (c: string, force?: boolean) => {
            if (force === undefined) {
              if (classes.has(c)) classes.delete(c);
              else classes.add(c);
            } else if (force) {
              classes.add(c);
            } else {
              classes.delete(c);
            }
          },
          contains: (c: string) => classes.has(c),
        },
      };
    };

    const els: Record<string, ReturnType<typeof makeMockEl>> = {
      "agent-prompt-text": makeMockEl(false),
      "qr-url": makeMockEl(false),
      "mcp-cmd-text": makeMockEl(false),
      "mcp-shell-bar": makeMockEl(true),
      "mcp-shell-label": makeMockEl(false),
      "btn-copy-agent": makeMockEl(false),
      "btn-copy-agent-cmd": makeMockEl(true),
    };
    const psShellBtn = makeMockEl(false);
    psShellBtn.dataset.shell = "powershell";
    const cmdShellBtn = makeMockEl(false);
    cmdShellBtn.dataset.shell = "cmd";

    const uiHarness = new Function(
      "document",
      "location",
      "navigator",
      `
      const baseUrl = ${JSON.stringify(pctTwoParamUrl)};
      let streamState = "active";
      let admissionMode = "manual";
      let guestToken = "tok_plain_123";
      let activeTab = "cli";
      ${extracted}
      return {
        buildGuestAgentCopyText,
        getGuestAgentCopyMeta,
        updateAgentSheet,
        setWindowsShell: (shell) => { activeWindowsShell = shell; updateAgentSheet(); },
      };
      `,
    )(
      {
        body: { dataset: { shareUrl: pctTwoParamUrl } },
        getElementById: (id: string) => els[id] ?? makeMockEl(false),
        querySelectorAll: (sel: string) =>
          sel === "#mcp-shell-tabs button" ? [psShellBtn, cmdShellBtn] : [],
      },
      { origin: new URL(pctTwoParamUrl).origin },
      { platform: "Win32" },
    ) as {
      buildGuestAgentCopyText: (shell?: string) => string;
      getGuestAgentCopyMeta: (shell?: string) => {
        text: string;
        shell: string | null;
        buttonLabel: string;
        showCmdButton: boolean;
      };
      updateAgentSheet: () => void;
      setWindowsShell: (shell: string) => void;
    };

    uiHarness.updateAgentSheet();
    // Quick copy button is clearly labeled PowerShell AND exposes cmd.exe button.
    expect(els["btn-copy-agent"]!.textContent).toBe("Agent用にコピー (PowerShell)");
    expect(els["btn-copy-agent-cmd"]!.classList.contains("hidden")).toBe(false);
    expect(uiHarness.getGuestAgentCopyMeta("powershell").shell).toBe("powershell");
    expect(uiHarness.buildGuestAgentCopyText("powershell")).toBe(
      `bun run src/cli.ts mcp '${pctTwoParamUrl}'`,
    );
    expect(uiHarness.getGuestAgentCopyMeta("cmd").shell).toBe("cmd");
    expect(uiHarness.buildGuestAgentCopyText("cmd")).toBe(
      'bun run src/cli.ts mcp "https://tunnel.example.test/share?path="%"2Froom&sig=abc"',
    );
    expect(cmdEnv.PATH).toBeDefined();

    // Agent sheet shows shell selector bar and labels PowerShell vs cmd.exe.
    expect(els["mcp-shell-bar"]!.classList.contains("hidden")).toBe(false);
    expect(els["mcp-shell-label"]!.textContent).toBe("Shell: PowerShell");
    expect(els["mcp-cmd-text"]!.textContent).toBe(
      `bun run src/cli.ts watch '${pctTwoParamUrl}' --json`,
    );

    // Switching selector to cmd.exe updates label and produces a cmd.exe-safe command.
    uiHarness.setWindowsShell("cmd");
    expect(els["mcp-shell-label"]!.textContent).toBe("Shell: cmd.exe");
    expect(els["mcp-cmd-text"]!.textContent).toBe(
      'bun run src/cli.ts watch "https://tunnel.example.test/share?path="%"2Froom&sig=abc" --json',
    );
  });

  test("PR #28 Astra Finding 10: both read-only and publisher MCP servers reject malformed nested clientInfo fields on initialize", async () => {
    const workspaceDir = mkdtempSync(resolve(tmpdir(), "peekfeed-mcp-clientinfo-"));
    try {
      const publisher = new PeekfeedPublisherMcpServer({ env: {}, workspaceDir });

      const malformedClientInfos: unknown[] = [
        { name: 42, version: [] },
        {},
        { name: "only-name" },
        { version: "1.0.0" },
        { name: "valid-name", version: 123 },
        { name: null, version: "1.0.0" },
        { name: ["arr"], version: "1.0.0" },
        { name: "valid-name", version: { major: 1 } },
      ];

      for (const clientInfo of malformedClientInfos) {
        const req = {
          jsonrpc: "2.0" as const,
          id: 91,
          method: "initialize",
          params: {
            protocolVersion: "2024-11-05",
            capabilities: {},
            clientInfo,
          },
        };
        const roResp = await handleMcpJsonRpcRequest(req as never, dummyClient);
        const pubResp = await publisher.handle(req as never);
        for (const resp of [roResp, pubResp]) {
          expect(resp?.id).toBe(91);
          expect(resp?.result).toBeUndefined();
          expect(resp?.error).toEqual({ code: -32602, message: "Invalid params" });
        }
      }

      // Well-formed clientInfo with string name and version still succeeds on both servers.
      const validReq = {
        jsonrpc: "2.0" as const,
        id: 92,
        method: "initialize",
        params: {
          protocolVersion: "2024-11-05",
          capabilities: {},
          clientInfo: { name: "synthetic-client", version: "2.0.0" },
        },
      };
      const roOk = await handleMcpJsonRpcRequest(validReq, dummyClient);
      const pubOk = await publisher.handle(validReq);
      expect(roOk?.error).toBeUndefined();
      expect(roOk?.result).toBeDefined();
      expect(pubOk?.error).toBeUndefined();
      expect(pubOk?.result).toBeDefined();
    } finally {
      rmSync(workspaceDir, { recursive: true, force: true });
    }
  });
});

describe("PR #28 Astra review: peekfeed watch adaptive batching under 2 MiB response cap", () => {
  test("runWatch retries with halved limits when 50 valid ~48 KiB chat messages exceed 2 MiB, emits all 50 sequences once, and recovers batch size", async () => {
    const dummyToken = "DUMMY_ADAPTIVE_WATCH_TOKEN_50x48K";
    const payloadChunk = "A".repeat(48 * 1024);
    const allEvents = Array.from({ length: 50 }, (_, idx) => {
      const seq = idx + 1;
      return {
        seq,
        id: `evt_${seq}`,
        ts: 1_700_000_000_000 + seq * 1000,
        kind: "chat",
        redactions: { count: 0, categories: [] },
        payload: {
          role: "assistant",
          speaker: { kind: "agent", id: "synthetic-agent", name: "Synthetic Agent" },
          text: `[MSG-${seq}] ${payloadChunk}`,
        },
      };
    });
    const fullPageBytes = Buffer.byteLength(JSON.stringify({ events: allEvents }), "utf8");
    expect(fullPageBytes).toBeGreaterThan(MAX_REMOTE_RESPONSE_BYTES);
    const halfPageBytes = Buffer.byteLength(JSON.stringify({ events: allEvents.slice(0, 25) }), "utf8");
    expect(halfPageBytes).toBeLessThanOrEqual(MAX_REMOTE_RESPONSE_BYTES);

    const seenEventReqs: Array<{ afterSeq: number; limit: number; bodyBytes: number }> = [];
    const server = createServer((req, res) => {
      const url = new URL(req.url ?? "/", "http://127.0.0.1");
      if (url.pathname === "/api/knock" && req.method === "POST") {
        res.writeHead(200, { "Content-Type": "application/json" });
        res.end(
          JSON.stringify({
            state: "approved",
            guestId: "guest-adaptive-1",
            guestToken: dummyToken,
          }),
        );
        return;
      }
      if (url.pathname === "/api/stream/events" && req.method === "GET") {
        if (req.headers.authorization !== `Bearer ${dummyToken}`) {
          res.writeHead(401, { "Content-Type": "application/json" });
          res.end(JSON.stringify({ error: "unauthorized" }));
          return;
        }
        const afterSeq = Number(url.searchParams.get("afterSeq") ?? "0");
        const limit = Number(url.searchParams.get("limit") ?? "50");
        const slice = allEvents.filter((ev) => ev.seq > afterSeq).slice(0, limit);
        const body = JSON.stringify({ events: slice });
        const bodyBytes = Buffer.byteLength(body, "utf8");
        seenEventReqs.push({ afterSeq, limit, bodyBytes });
        res.writeHead(200, {
          "Content-Type": "application/json",
          "Content-Length": String(bodyBytes),
        });
        res.end(body);
        return;
      }
      res.writeHead(404, { "Content-Type": "application/json" });
      res.end(JSON.stringify({ error: "not_found" }));
    });

    await new Promise<void>((resolveListen) => server.listen(0, "127.0.0.1", () => resolveListen()));
    const address = server.address();
    if (!address || typeof address === "string") {
      throw new Error("Expected numeric server port");
    }
    const baseUrl = `http://127.0.0.1:${address.port}`;
    const cliCwd = mkdtempSync(resolve(tmpdir(), "peekfeed-watch-adaptive-"));

    try {
      // 1. Direct fetchWatchEvents strictly preserves the 2 MiB response byte cap.
      await expect(
        fetchWatchEvents(baseUrl, dummyToken, { afterSeq: 0, limit: 50, timeoutMs: 5_000 }),
      ).rejects.toThrow(WatchResponseTooLargeError);

      // 2. fetchWatchEventsAdaptive retries from the exact same cursor with halved limit (50 -> 25).
      seenEventReqs.length = 0;
      const adaptivePage = await fetchWatchEventsAdaptive(baseUrl, dummyToken, {
        afterSeq: 0,
        limit: 50,
        timeoutMs: 5_000,
      });
      expect(adaptivePage.effectiveLimit).toBe(25);
      expect(adaptivePage.events.map((ev) => ev.seq)).toEqual(
        Array.from({ length: 25 }, (_, i) => i + 1),
      );
      expect(seenEventReqs.map((r) => ({ afterSeq: r.afterSeq, limit: r.limit }))).toEqual([
        { afterSeq: 0, limit: 50 },
        { afterSeq: 0, limit: 25 },
      ]);

      // 3. End-to-end `peekfeed watch --json` retries smaller batches, emits all 50 sequences exactly once,
      //    and gradually recovers its batch size after consecutive clean polls without livelocking.
      seenEventReqs.length = 0;
      const proc = Bun.spawn(
        ["bun", "--no-env-file", "run", CLI_ENTRY_PATH, "watch", baseUrl, "--json"],
        {
          cwd: cliCwd,
          stdout: "pipe",
          stderr: "pipe",
        },
      );
      let stdoutText = "";
      const reader = proc.stdout.getReader();
      const decoder = new TextDecoder();
      const pump = (async () => {
        try {
          while (true) {
            const { value, done } = await reader.read();
            if (done) break;
            stdoutText += decoder.decode(value, { stream: true });
          }
        } finally {
          reader.releaseLock();
        }
      })();
      const stderrPromise = new Response(proc.stderr).text().catch(() => "");

      try {
        const deadline = Date.now() + 10_000;
        while (Date.now() < deadline) {
          const lineCount = stdoutText.split("\n").filter((line) => line.trim().length > 0).length;
          const recovered = seenEventReqs.some((r) => r.afterSeq === 50 && r.limit > 25);
          if (lineCount >= 50 && recovered) {
            break;
          }
          await Bun.sleep(40);
        }
      } finally {
        proc.kill("SIGTERM");
        await Promise.allSettled([proc.exited, pump, stderrPromise]);
      }

      const emittedLines = stdoutText.split("\n").filter((line) => line.trim().length > 0);
      expect(emittedLines).toHaveLength(50);
      const parsedEvents = emittedLines.map(
        (line) => JSON.parse(line) as { seq: number; payload: { text: string } },
      );
      const seqs = parsedEvents.map((ev) => ev.seq);
      expect(seqs).toEqual(Array.from({ length: 50 }, (_, i) => i + 1));
      expect(new Set(seqs).size).toBe(50);
      expect(parsedEvents[0]!.payload.text).toStartWith("[MSG-1] ");
      expect(parsedEvents[49]!.payload.text).toStartWith("[MSG-50] ");

      // Request trace: initial 50-item page hit the 2 MiB cap, immediately retried at limit=25 from cursor=0,
      // drained remaining 25 events from cursor=25, polled empty at cursor=50, then recovered limit (> 25).
      expect(seenEventReqs.slice(0, 4).map((r) => ({ afterSeq: r.afterSeq, limit: r.limit }))).toEqual([
        { afterSeq: 0, limit: 50 },
        { afterSeq: 0, limit: 25 },
        { afterSeq: 25, limit: 25 },
        { afterSeq: 50, limit: 25 },
      ]);
      expect(seenEventReqs[0]!.bodyBytes).toBeGreaterThan(MAX_REMOTE_RESPONSE_BYTES);
      expect(seenEventReqs.some((r) => r.afterSeq === 50 && r.limit === 37)).toBe(true);
    } finally {
      await new Promise<void>((resolveClose) => server.close(() => resolveClose()));
      rmSync(cliCwd, { recursive: true, force: true });
    }
  });

  test("runWatch still fails closed with size-cap error when even a single event (limit=1) exceeds 2 MiB", async () => {
    const dummyToken = "DUMMY_SINGLE_OVERSIZED_WATCH_TOKEN";
    const oversizedEvent = {
      seq: 1,
      id: "evt_oversized_1",
      ts: 1_700_000_001_000,
      kind: "chat",
      redactions: { count: 0, categories: [] },
      payload: {
        role: "assistant",
        speaker: { kind: "agent", id: "synthetic-agent", name: "Synthetic Agent" },
        text: "X".repeat(MAX_REMOTE_RESPONSE_BYTES + 64 * 1024),
      },
    };
    const oversizedBody = JSON.stringify({ events: [oversizedEvent] });
    const oversizedBytes = Buffer.byteLength(oversizedBody, "utf8");
    expect(oversizedBytes).toBeGreaterThan(MAX_REMOTE_RESPONSE_BYTES);

    const seenEventReqs: Array<{ afterSeq: number; limit: number }> = [];
    const server = createServer((req, res) => {
      const url = new URL(req.url ?? "/", "http://127.0.0.1");
      if (url.pathname === "/api/knock" && req.method === "POST") {
        res.writeHead(200, { "Content-Type": "application/json" });
        res.end(
          JSON.stringify({
            state: "approved",
            guestId: "guest-oversized-1",
            guestToken: dummyToken,
          }),
        );
        return;
      }
      if (url.pathname === "/api/stream/events" && req.method === "GET") {
        const afterSeq = Number(url.searchParams.get("afterSeq") ?? "0");
        const limit = Number(url.searchParams.get("limit") ?? "50");
        seenEventReqs.push({ afterSeq, limit });
        res.writeHead(200, {
          "Content-Type": "application/json",
          "Content-Length": String(oversizedBytes),
        });
        res.end(oversizedBody);
        return;
      }
      res.writeHead(404, { "Content-Type": "application/json" });
      res.end(JSON.stringify({ error: "not_found" }));
    });

    await new Promise<void>((resolveListen) => server.listen(0, "127.0.0.1", () => resolveListen()));
    const address = server.address();
    if (!address || typeof address === "string") {
      throw new Error("Expected numeric server port");
    }
    const baseUrl = `http://127.0.0.1:${address.port}`;
    const cliCwd = mkdtempSync(resolve(tmpdir(), "peekfeed-watch-oversized-single-"));

    try {
      // 1. Adaptive helper halves 50 -> 25 -> 12 -> 6 -> 3 -> 1 and fails closed at limit=1.
      await expect(
        fetchWatchEventsAdaptive(baseUrl, dummyToken, { afterSeq: 0, limit: 50, timeoutMs: 5_000 }),
      ).rejects.toThrow(/exceeded size limit/i);
      expect(seenEventReqs).toEqual([
        { afterSeq: 0, limit: 50 },
        { afterSeq: 0, limit: 25 },
        { afterSeq: 0, limit: 12 },
        { afterSeq: 0, limit: 6 },
        { afterSeq: 0, limit: 3 },
        { afterSeq: 0, limit: 1 },
      ]);

      // 2. End-to-end `peekfeed watch --json` halves down to limit=1, prints nothing, and exits non-zero.
      seenEventReqs.length = 0;
      const proc = Bun.spawn(
        ["bun", "--no-env-file", "run", CLI_ENTRY_PATH, "watch", baseUrl, "--json"],
        {
          cwd: cliCwd,
          stdout: "pipe",
          stderr: "pipe",
        },
      );
      const [exitCode, stdoutText, stderrText] = await Promise.all([
        proc.exited,
        new Response(proc.stdout).text(),
        new Response(proc.stderr).text(),
      ]);
      expect(exitCode).not.toBe(0);
      expect(stdoutText.trim()).toBe("");
      expect(stderrText).toMatch(/exceeded size limit/i);
      expect(stderrText).not.toContain(dummyToken);
      expect(seenEventReqs).toEqual([
        { afterSeq: 0, limit: 50 },
        { afterSeq: 0, limit: 25 },
        { afterSeq: 0, limit: 12 },
        { afterSeq: 0, limit: 6 },
        { afterSeq: 0, limit: 3 },
        { afterSeq: 0, limit: 1 },
      ]);
    } finally {
      await new Promise<void>((resolveClose) => server.close(() => resolveClose()));
      rmSync(cliCwd, { recursive: true, force: true });
    }
  });
});

describe("PR #28 Astra re-review: status-only host state & server-side search limit", () => {
  test("peek_publish_status succeeds on populated sessions where full /api/host/state exceeds 2 MiB while retaining the 2 MiB cap", async () => {
    const session = new SharedStreamSession({
      publisher: { kind: "custom" },
      title: "Populated Session Status",
      admissionMode: "auto",
      disclosure: { level: "activity_plus_chat" },
      scope: { kind: "session", cutoff: { mode: "all" } },
    });
    expect(
      session.ingest({
        id: "goal-populated",
        ts: 1_700_000_000_000,
        kind: "goal_update",
        goal: "Ship populated status check",
      }).status,
    ).toBe("emitted");
    const bigChat = "m".repeat(48 * 1024);
    for (let i = 1; i <= 50; i += 1) {
      expect(
        session.ingest({
          id: `populated-msg-${i}`,
          ts: 1_700_000_000_000 + i,
          kind: "message",
          role: "assistant",
          text: `entry-${i}:${bigChat}`,
        }).status,
      ).toBe("emitted");
    }

    const sidecar = new PeekfeedSidecarServer({
      session,
      port: 0,
      publicBaseUrl: "https://populated.example.test/share",
    });
    const started = await sidecar.start();
    const hostHeaders = { Authorization: `Bearer ${sidecar.hostToken}` };
    try {
      // 1. Confirm full /api/host/state genuinely exceeds the 2 MiB publisher response cap.
      const fullRes = await fetch(`${started.localUrl}/api/host/state`, { headers: hostHeaders });
      expect(fullRes.status).toBe(200);
      const fullText = await fullRes.text();
      expect(Buffer.byteLength(fullText, "utf8")).toBeGreaterThan(MAX_REMOTE_RESPONSE_BYTES);

      // 2. Status-only query still enforces full host-bearer auth, rejects query tokens, and omits CORS & preview events.
      const unauthStatus = await fetch(`${started.localUrl}/api/host/state?includePreview=0`);
      expect(unauthStatus.status).toBe(403);
      expect(unauthStatus.headers.get("access-control-allow-origin")).toBeNull();

      const queryTokenStatus = await fetch(
        `${started.localUrl}/api/host/state?includePreview=0&token=${encodeURIComponent(sidecar.hostToken)}`,
      );
      expect(queryTokenStatus.status).toBe(403);

      for (const query of ["includePreview=0", "summaryOnly=1"]) {
        const statusOnlyRes = await fetch(`${started.localUrl}/api/host/state?${query}`, {
          headers: hostHeaders,
        });
        expect(statusOnlyRes.status).toBe(200);
        expect(statusOnlyRes.headers.get("access-control-allow-origin")).toBeNull();
        const statusOnlyText = await statusOnlyRes.text();
        expect(Buffer.byteLength(statusOnlyText, "utf8")).toBeLessThan(16 * 1024);
        const statusOnlyJson = JSON.parse(statusOnlyText) as Record<string, unknown>;
        expect(statusOnlyJson.shareUrl).toBe("https://populated.example.test/share");
        expect(statusOnlyJson.events).toBeUndefined();
        expect(statusOnlyJson.diffs).toBeUndefined();
        expect(statusOnlyJson.status).toBeDefined();
      }

      // 3. PeekfeedPublisherMcpServer peek_publish_status succeeds cleanly on this populated session.
      const pubServer = new PeekfeedPublisherMcpServer({
        localUrl: started.localUrl,
        hostToken: sidecar.hostToken,
        env: {},
      });
      const resp = await pubServer.handle({
        jsonrpc: "2.0",
        id: "pub-populated-ok",
        method: "tools/call",
        params: { name: "peek_publish_status", arguments: {} },
      });
      const result = resp?.result as {
        isError?: boolean;
        content?: Array<{ text: string }>;
        structuredContent?: Record<string, unknown>;
      };
      expect(result.isError).toBe(false);
      expect(result.structuredContent).toMatchObject({
        active: true,
        shareUrl: "https://populated.example.test/share",
        title: "Populated Session Status",
        state: "active",
        disclosureLevel: "activity_plus_chat",
        admissionMode: "auto",
        currentGoal: "Ship populated status check",
        viewerCount: 0,
      });
      expect(result.content?.[0]?.text).not.toContain(sidecar.hostToken);
    } finally {
      await sidecar.close();
    }

    // 4. Strict 2 MiB response cap is still enforced if a misbehaving host sends >2 MiB even for ?includePreview=0.
    const oversizedPayload = JSON.stringify({
      shareUrl: "https://populated.example.test/share",
      status: { state: "active", title: "x".repeat(MAX_REMOTE_RESPONSE_BYTES + 4096) },
    });
    const oversizedBytes = Buffer.byteLength(oversizedPayload, "utf8");
    const { baseUrl: badBaseUrl, close: closeBad } = await startTempServer((_req, res) => {
      res.writeHead(200, {
        "Content-Type": "application/json",
        "Content-Length": String(oversizedBytes),
      });
      res.end(oversizedPayload);
    });
    try {
      const pubServer = new PeekfeedPublisherMcpServer({
        localUrl: badBaseUrl,
        hostToken: "DUMMY_POPULATED_CAP_TOKEN",
        env: {},
      });
      const resp = await pubServer.handle({
        jsonrpc: "2.0",
        id: "pub-populated-cap",
        method: "tools/call",
        params: { name: "peek_publish_status", arguments: {} },
      });
      const result = resp?.result as { isError?: boolean; content?: Array<{ text: string }> };
      expect(result.isError).toBe(true);
      expect(result.content?.[0]?.text).toMatch(/exceeded size limit/i);
    } finally {
      await closeBad();
    }
  });

  test("RemoteHttpStreamClient.searchEvents passes limit to /api/stream/search so >200 matches exceeding 2 MiB in total succeed and match local search", async () => {
    const session = new SharedStreamSession({
      publisher: { kind: "custom" },
      title: "Large Search Limit Test",
      admissionMode: "auto",
      disclosure: { level: "activity_plus_chat" },
      scope: { kind: "session", cutoff: { mode: "all" } },
      maxBufferedEvents: 500,
    });
    const smallBody = "a".repeat(4 * 1024);
    const largeTailBody = "b".repeat(36 * 1024);
    for (let i = 1; i <= 260; i += 1) {
      const body = i <= 200 ? smallBody : largeTailBody;
      expect(
        session.ingest({
          id: `search-ev-${i}`,
          ts: 1_700_000_000_000 + i,
          kind: "message",
          role: "assistant",
          text: `needle-match-${i}:${body}`,
        }).status,
      ).toBe("emitted");
    }

    const sidecar = new PeekfeedSidecarServer({ session, port: 0 });
    const started = await sidecar.start();
    try {
      const knockRes = await fetch(`${started.localUrl}/api/knock`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ guestName: "Search Guest" }),
      });
      expect(knockRes.status).toBe(201);
      const { guestId, guestToken } = (await knockRes.json()) as {
        guestId: string;
        guestToken: string;
      };
      const authHeaders = { Authorization: `Bearer ${guestToken}` };

      // 1. Without a limit, serializing all 260 matches genuinely exceeds the 2 MiB HTTP cap.
      const unlimitedRes = await fetch(`${started.localUrl}/api/stream/search?q=needle-match`, {
        headers: authHeaders,
      });
      expect(unlimitedRes.status).toBe(200);
      const unlimitedText = await unlimitedRes.text();
      expect(Buffer.byteLength(unlimitedText, "utf8")).toBeGreaterThan(MAX_REMOTE_RESPONSE_BYTES);

      // 2. Server-side limit parameter enforces bounds before serialization (consistent with /api/stream/events).
      const limited200Res = await fetch(
        `${started.localUrl}/api/stream/search?q=needle-match&limit=200`,
        { headers: authHeaders },
      );
      expect(limited200Res.status).toBe(200);
      const limited200Text = await limited200Res.text();
      expect(Buffer.byteLength(limited200Text, "utf8")).toBeLessThan(MAX_REMOTE_RESPONSE_BYTES);
      expect((JSON.parse(limited200Text) as { events: unknown[] }).events).toHaveLength(200);

      const zeroRes = await fetch(`${started.localUrl}/api/stream/search?q=needle-match&limit=0`, {
        headers: authHeaders,
      });
      expect(zeroRes.status).toBe(200);
      expect(((await zeroRes.json()) as { events: unknown[] }).events).toHaveLength(0);

      const negRes = await fetch(`${started.localUrl}/api/stream/search?q=needle-match&limit=-5`, {
        headers: authHeaders,
      });
      expect(negRes.status).toBe(200);
      expect(((await negRes.json()) as { events: unknown[] }).events).toHaveLength(0);

      const nanRes = await fetch(`${started.localUrl}/api/stream/search?q=needle-match&limit=NaN`, {
        headers: authHeaders,
      });
      expect(nanRes.status).toBe(200);
      expect(((await nanRes.json()) as { events: unknown[] }).events).toHaveLength(50);

      // 3. RemoteHttpStreamClient.searchEvents succeeds over HTTP and matches LocalGuestStreamClient identically.
      const localClient = new LocalGuestStreamClient(session, guestId);
      const remoteClient = new RemoteHttpStreamClient(started.localUrl, guestToken);

      const localDefault = localClient.searchEvents("needle-match");
      const remoteDefault = await remoteClient.searchEvents("needle-match");
      expect(remoteDefault).toHaveLength(200);
      expect(remoteDefault).toEqual(localDefault);

      const local25 = localClient.searchEvents("needle-match", { limit: 25 });
      const remote25 = await remoteClient.searchEvents("needle-match", { limit: 25 });
      expect(remote25).toHaveLength(25);
      expect(remote25).toEqual(local25);

      // 4. End-to-end MCP peek_search tool succeeds over HTTP and matches local client output.
      const remoteMcpResp = await handleMcpJsonRpcRequest(
        {
          jsonrpc: "2.0",
          id: "search-remote-200",
          method: "tools/call",
          params: { name: "peek_search", arguments: { query: "needle-match" } },
        },
        remoteClient,
      );
      const localMcpResp = await handleMcpJsonRpcRequest(
        {
          jsonrpc: "2.0",
          id: "search-local-200",
          method: "tools/call",
          params: { name: "peek_search", arguments: { query: "needle-match" } },
        },
        localClient,
      );
      const remoteMcpResult = remoteMcpResp?.result as {
        isError?: boolean;
        structuredContent?: { query: string; count: number; events: unknown[] };
      };
      const localMcpResult = localMcpResp?.result as {
        isError?: boolean;
        structuredContent?: { query: string; count: number; events: unknown[] };
      };
      expect(remoteMcpResult.isError).toBe(false);
      expect(remoteMcpResult.structuredContent?.count).toBe(200);
      expect(remoteMcpResult.structuredContent).toEqual(localMcpResult.structuredContent);
    } finally {
      await sidecar.close();
    }
  });

  test("PR #28 launcher shutdown waits for in-flight tunnel startup/verification and keeps close() retryable if transport cleanup fails", async () => {
    for (const phase of ["tunnelStart", "publicVerify"] as const) {
      const tmpBase = mkdtempSync(resolve(tmpdir(), `peekfeed-launcher-close-race-${phase}-`));
      let closeCalls = 0;

      let markPhaseEntered!: () => void;
      const phaseEntered = new Promise<void>((res) => {
        markPhaseEntered = res;
      });
      let releasePhase!: () => void;
      const phaseGate = new Promise<void>((res) => {
        releasePhase = res;
      });

      const launcher = new PeekfeedLauncherServer({
        workspaceDir: tmpBase,
        renderHtml: () => "",
        disableControlFile: true,
        consentConfigDir: join(tmpBase, "consent"),
        verifyRetryDelayMs: 0,
        discoverOptions: {
          workspaceDir: tmpBase,
          includeDefaultAgentDirs: false,
        },
        tunnelFactory: async () => {
          if (phase === "tunnelStart") {
            markPhaseEntered();
            await phaseGate;
          }
          return {
            publicUrl: "https://delayed-close-race.example.test",
            close: async () => {
              closeCalls += 1;
              if (closeCalls === 1) {
                throw new Error(`synthetic delayed transport cleanup failure (${phase})`);
              }
            },
          };
        },
        publicInfoFetcher: async () => {
          if (phase === "publicVerify") {
            markPhaseEntered();
            await phaseGate;
          }
          return new Response(JSON.stringify({ streamId: "never-matches" }), {
            status: 200,
            headers: { "Content-Type": "application/json" },
          });
        },
      });

      try {
        const addr = await launcher.start();
        const bootRes = await fetch(`${addr.localUrl}/api/launcher/bootstrap`, {
          method: "POST",
          headers: {
            "Content-Type": "application/json",
            Origin: addr.localUrl,
            "Sec-Fetch-Site": "same-origin",
          },
          body: JSON.stringify({ bootstrap: addr.bootstrapToken }),
        });
        expect(bootRes.status).toBe(200);
        const { sessionBearer } = (await bootRes.json()) as { sessionBearer: string };

        // Start a share that pauses during delayed tunnel startup or public verification.
        const startFetchPromise = fetch(`${addr.localUrl}/api/launcher/start`, {
          method: "POST",
          headers: {
            "Content-Type": "application/json",
            Origin: addr.localUrl,
            "Sec-Fetch-Site": "same-origin",
            Authorization: `Bearer ${sessionBearer}`,
          },
          body: JSON.stringify({
            clientRequestId: "22222222-2222-4222-8222-222222222222",
            target: { kind: "demo" },
            online: true,
          }),
        }).catch(() => undefined);

        await phaseEntered;

        // Call close() while the in-flight start has neither committed nor entered pendingDisposals.
        const firstClose = launcher.close();
        if (phase === "tunnelStart") {
          const earlyState = await Promise.race([
            firstClose.then(
              () => "resolved",
              () => "rejected",
            ),
            new Promise<string>((r) => setTimeout(() => r("pending"), 50)),
          ]);
          expect(earlyState).toBe("pending");
          expect(closeCalls).toBe(0);
        }

        // Release the delayed tunnel startup / verification; first transport cleanup fails.
        releasePhase();

        await expect(firstClose).rejects.toThrow(
          new RegExp(`synthetic delayed transport cleanup failure \\(${phase}\\)`),
        );
        expect(closeCalls).toBe(1);

        // Launcher must NOT have marked itself closed early: retryable close() cleans up and succeeds.
        await expect(launcher.close()).resolves.toBeUndefined();
        expect(closeCalls).toBe(2);

        // Once cleanly closed, subsequent close() is idempotent and does not re-close transport.
        await expect(launcher.close()).resolves.toBeUndefined();
        expect(closeCalls).toBe(2);

        await startFetchPromise;
      } finally {
        releasePhase();
        await launcher.close().catch(() => undefined);
        rmSync(tmpBase, { recursive: true, force: true });
      }
    }
  });

  test("PR #28 Windows copy commands safely quote PowerShell Unicode typographic quotes in discord.ts and ui.ts", () => {
    const isPsSingleQuote = (ch: string | undefined): boolean =>
      ch === "'" || ch === "\u2018" || ch === "\u2019" || ch === "\u201a" || ch === "\u201b";
    const isPsDoubleQuote = (ch: string | undefined): boolean =>
      ch === '"' || ch === "\u201c" || ch === "\u201d" || ch === "\u201e" || ch === "\u201f";

    // Faithful PowerShell tokenizer recognizing both ASCII and Unicode typographic quote delimiters.
    const parsePowerShellUnicodeArgv = (cmd: string): string[] => {
      const argv: string[] = [];
      let i = 0;
      while (i < cmd.length) {
        while (i < cmd.length && (cmd[i] === " " || cmd[i] === "\t")) i += 1;
        if (i >= cmd.length) break;
        if (isPsSingleQuote(cmd[i])) {
          i += 1;
          let arg = "";
          let closed = false;
          while (i < cmd.length) {
            if (isPsSingleQuote(cmd[i])) {
              if (isPsSingleQuote(cmd[i + 1])) {
                arg += cmd[i + 1]!;
                i += 2;
              } else {
                i += 1;
                closed = true;
                break;
              }
            } else {
              arg += cmd[i]!;
              i += 1;
            }
          }
          if (!closed) {
            throw new Error(`Unterminated PowerShell single-quoted string in: ${cmd}`);
          }
          argv.push(arg);
        } else if (isPsDoubleQuote(cmd[i])) {
          i += 1;
          let arg = "";
          let closed = false;
          while (i < cmd.length) {
            if (isPsDoubleQuote(cmd[i])) {
              i += 1;
              closed = true;
              break;
            }
            if (cmd[i] === "$" || cmd[i] === "`") {
              throw new Error(`PowerShell expands '${cmd[i]}' inside double quotes: ${cmd}`);
            }
            arg += cmd[i]!;
            i += 1;
          }
          if (!closed) {
            throw new Error(`Unterminated PowerShell double-quoted string in: ${cmd}`);
          }
          argv.push(arg);
        } else {
          let arg = "";
          while (i < cmd.length && cmd[i] !== " " && cmd[i] !== "\t") {
            if (/[&|<>()^;,$`"'{}[\]?*=]/.test(cmd[i]!)) {
              throw new Error(`PowerShell unquoted metacharacter '${cmd[i]}' in: ${cmd}`);
            }
            arg += cmd[i]!;
            i += 1;
          }
          argv.push(arg);
        }
      }
      return argv;
    };

    const parseCmdArgv = (cmd: string): string[] => {
      const argv: string[] = [];
      let i = 0;
      while (i < cmd.length) {
        while (i < cmd.length && (cmd[i] === " " || cmd[i] === "\t")) i += 1;
        if (i >= cmd.length) break;
        let arg = "";
        let inQuotes = false;
        while (i < cmd.length) {
          const ch = cmd[i]!;
          if (!inQuotes && (ch === " " || ch === "\t")) break;
          if (!inQuotes && /[&|<>^();]/.test(ch)) {
            throw new Error(`cmd.exe unquoted metacharacter '${ch}' in: ${cmd}`);
          }
          if (ch === '"') {
            inQuotes = !inQuotes;
            i += 1;
            continue;
          }
          arg += ch;
          i += 1;
        }
        argv.push(arg);
      }
      return argv;
    };

    const plainUrl = "https://host.example/share/demo";
    const pctUrl = "https://host.example/share?sig=a%2Bb&room=1";
    const curlyDoubleQuotes = ["\u201c", "\u201d", "\u201e", "\u201f"] as const;
    const curlySingleQuotes = ["\u2018", "\u2019", "\u201a", "\u201b"] as const;

    const runUiAgentSheet = (
      url: string,
      token: string,
      tab: "claude" | "codex",
      shell: "powershell" | "cmd" = "powershell",
    ) => {
      const html = renderGuestUiHtml({ shareUrl: url });
      const scriptBody = Array.from(html.matchAll(/<script>([\s\S]*?)<\/script>/g))[0]![1]!;
      const fnStart = scriptBody.indexOf("function buildGuestShareEndpointUrl(");
      const fnEnd = scriptBody.indexOf('document.getElementById("btn-copy-agent")', fnStart);
      const extracted = scriptBody.slice(fnStart, fnEnd);

      const makeEl = () => {
        const classes = new Set<string>();
        return {
          textContent: "",
          dataset: {} as Record<string, string>,
          classList: {
            toggle: (cls: string, force?: boolean) => {
              if (force === undefined) {
                if (classes.has(cls)) classes.delete(cls);
                else classes.add(cls);
              } else if (force) {
                classes.add(cls);
              } else {
                classes.delete(cls);
              }
            },
            contains: (cls: string) => classes.has(cls),
          },
        };
      };

      const els: Record<string, ReturnType<typeof makeEl>> = {
        "agent-prompt-text": makeEl(),
        "qr-url": makeEl(),
        "mcp-cmd-text": makeEl(),
        "mcp-shell-bar": makeEl(),
        "mcp-shell-label": makeEl(),
        "btn-copy-agent": makeEl(),
        "btn-copy-agent-cmd": makeEl(),
      };
      const harness = new Function(
        "document",
        "location",
        "navigator",
        `
        const baseUrl = ${JSON.stringify(url)};
        let streamState = "active";
        let admissionMode = "manual";
        let guestToken = ${JSON.stringify(token)};
        let activeTab = ${JSON.stringify(tab)};
        ${extracted}
        activeWindowsShell = ${JSON.stringify(shell)};
        return { updateAgentSheet };
        `,
      )(
        {
          body: { dataset: { shareUrl: url } },
          getElementById: (id: string) => els[id] ?? makeEl(),
          querySelectorAll: () => [],
        },
        { origin: new URL(url).origin },
        { platform: "Win32" },
      ) as { updateAgentSheet: () => void };

      harness.updateAgentSheet();
      return {
        cmd: els["mcp-cmd-text"]!.textContent,
        shellBarHidden: els["mcp-shell-bar"]!.classList.contains("hidden"),
        shellLabel: els["mcp-shell-label"]!.textContent,
      };
    };

    // 1. Curly double quotes (\u201c, \u201d, \u201e, \u201f) MUST fail dual-shell double-quote check
    //    and fall back to single-quoted PowerShell without breaking out of the argument.
    for (const q of curlyDoubleQuotes) {
      const token = `tok_dbl_${q}; calc`;
      expect(isWindowsDualShellSafeArg(token)).toBe(false);
      expect(shellQuoteWindows(token)).toBe(`'${token}'`);
      expect(shellQuotePowerShell(token)).toBe(`'${token}'`);
      expect(
        parsePowerShellUnicodeArgv(`bun run src/cli.ts mcp ${plainUrl} --token ${shellQuoteWindows(token)}`),
      ).toEqual(["bun", "run", "src/cli.ts", "mcp", plainUrl, "--token", token]);

      const winCli = formatShareCliCommands(plainUrl, { platform: "win32", token });
      expect(winCli.commandShell).toBe("powershell");
      expect(winCli.mcpCommand).not.toBeNull();
      expect(parsePowerShellUnicodeArgv(winCli.mcpCommand!)).toEqual([
        "bun",
        "run",
        "src/cli.ts",
        "mcp",
        plainUrl,
        "--token",
        token,
      ]);
      expect(winCli.cmd).not.toBeNull();
      expect(parseCmdArgv(winCli.cmd!.mcpCommand)).toEqual([
        "bun",
        "run",
        "src/cli.ts",
        "mcp",
        plainUrl,
        "--token",
        token,
      ]);

      for (const tab of ["claude", "codex"] as const) {
        const uiPs = runUiAgentSheet(plainUrl, token, tab, "powershell");
        expect(uiPs.shellBarHidden).toBe(false);
        expect(parsePowerShellUnicodeArgv(uiPs.cmd)).toEqual([
          tab,
          "mcp",
          "add",
          "peekfeed",
          "--",
          "bun",
          "run",
          "src/cli.ts",
          "mcp",
          plainUrl,
          "--token",
          token,
        ]);

        const uiCmd = runUiAgentSheet(plainUrl, token, tab, "cmd");
        expect(uiCmd.shellBarHidden).toBe(false);
        expect(parseCmdArgv(uiCmd.cmd)).toEqual([
          tab,
          "mcp",
          "add",
          "peekfeed",
          "--",
          "bun",
          "run",
          "src/cli.ts",
          "mcp",
          plainUrl,
          "--token",
          token,
        ]);
      }
    }

    // 2. Curly single quotes (\u2018, \u2019, \u201a, \u201b) MUST be escaped in shellQuotePowerShell
    //    so PowerShell verbatim strings cannot break out even when combined with $ / % / curly double quotes.
    for (const q of curlySingleQuotes) {
      const plainSingleTok = `tok_sgl_${q}; calc`;
      const psFallbackTok = `tok_sgl_${q}$HOME; calc`;
      const mixedQuoteTok = `tok_mix_\u201c${q}; calc`;

      for (const token of [plainSingleTok, psFallbackTok, mixedQuoteTok]) {
        const psQuoted = shellQuotePowerShell(token);
        expect(psQuoted).toContain(q + q);
        expect(
          parsePowerShellUnicodeArgv(`bun run src/cli.ts mcp ${plainUrl} --token ${psQuoted}`),
        ).toEqual(["bun", "run", "src/cli.ts", "mcp", plainUrl, "--token", token]);

        const winCli = formatShareCliCommands(pctUrl, { platform: "win32", token });
        expect(winCli.commandShell).toBe("powershell");
        expect(winCli.mcpCommand).not.toBeNull();
        expect(parsePowerShellUnicodeArgv(winCli.mcpCommand!)).toEqual([
          "bun",
          "run",
          "src/cli.ts",
          "mcp",
          pctUrl,
          "--token",
          token,
        ]);

        for (const tab of ["claude", "codex"] as const) {
          const uiFromPct = runUiAgentSheet(pctUrl, token, tab, "powershell");
          expect(parsePowerShellUnicodeArgv(uiFromPct.cmd)).toEqual([
            tab,
            "mcp",
            "add",
            "peekfeed",
            "--",
            "bun",
            "run",
            "src/cli.ts",
            "mcp",
            pctUrl,
            "--token",
            token,
          ]);

          const uiFromPlain = runUiAgentSheet(plainUrl, token, tab, "powershell");
          expect(parsePowerShellUnicodeArgv(uiFromPlain.cmd)).toEqual([
            tab,
            "mcp",
            "add",
            "peekfeed",
            "--",
            "bun",
            "run",
            "src/cli.ts",
            "mcp",
            plainUrl,
            "--token",
            token,
          ]);
        }
      }
    }
  });

  test("rejects unknown knock/status states and stopped/expired streams even when guest state is approved", async () => {
    const guestId = "g-state-hardening";
    const guestToken = "DUMMY_STATE_HARDENING_TOKEN_001";
    let initialState: string = "pending";
    let pollState: string = "pending";
    let pollStreamState: string = "active";
    let pollCalls = 0;

    const { baseUrl, close } = await startTempServer((req, res) => {
      const parsed = new URL(req.url ?? "/", "http://127.0.0.1");
      res.setHeader("Content-Type", "application/json");
      if (req.method === "POST" && parsed.pathname === "/api/knock") {
        res.end(
          JSON.stringify({
            guestId,
            guestToken,
            state: initialState,
          }),
        );
        return;
      }
      if (req.method === "GET" && parsed.pathname === `/api/knock/${guestId}/status`) {
        pollCalls += 1;
        res.end(
          JSON.stringify({
            guestId,
            state: pollState,
            streamState: pollStreamState,
          }),
        );
        return;
      }
      res.statusCode = 404;
      res.end("{}");
    });

    try {
      // 1. Unknown guest state on active stream must fail immediately (never poll forever).
      initialState = "pending";
      pollState = "mystery_state";
      pollStreamState = "active";
      pollCalls = 0;
      await expect(
        knockAndWaitForApproval(baseUrl, "Guest", "Agent", () => {}, {
          pollIntervalMs: 10,
          timeoutMs: 5_000,
        }),
      ).rejects.toThrow(/Invalid JSON response from peekfeed host/i);
      expect(pollCalls).toBe(1);

      // 2. Unknown streamState on pending guest must fail immediately (never poll forever).
      initialState = "pending";
      pollState = "pending";
      pollStreamState = "draining";
      pollCalls = 0;
      await expect(
        knockAndWaitForApproval(baseUrl, "Guest", "Agent", () => {}, {
          pollIntervalMs: 10,
          timeoutMs: 5_000,
        }),
      ).rejects.toThrow(/Invalid JSON response from peekfeed host/i);
      expect(pollCalls).toBe(1);

      // 3. Approved guest on a stopped or expired stream must fail with lifecycle error, never return credentials.
      for (const endedState of ["stopped", "expired"] as const) {
        initialState = "pending";
        pollState = "approved";
        pollStreamState = endedState;
        pollCalls = 0;
        await expect(
          knockAndWaitForApproval(baseUrl, "Guest", "Agent", () => {}, {
            pollIntervalMs: 10,
            timeoutMs: 5_000,
          }),
        ).rejects.toThrow(new RegExp(`Stream is ${endedState}`, "i"));
        expect(pollCalls).toBe(1);
      }

      // 4. Unknown initial state from POST /api/knock fails immediately without entering the poll loop.
      initialState = "bogus";
      pollCalls = 0;
      await expect(
        knockAndWaitForApproval(baseUrl, "Guest", "Agent", () => {}, {
          pollIntervalMs: 10,
          timeoutMs: 5_000,
        }),
      ).rejects.toThrow(/Invalid JSON response from peekfeed host/i);
      expect(pollCalls).toBe(0);

      // 5. Denied initial state from POST /api/knock fails immediately without polling.
      initialState = "denied";
      pollCalls = 0;
      await expect(
        knockAndWaitForApproval(baseUrl, "Guest", "Agent", () => {}, {
          pollIntervalMs: 10,
          timeoutMs: 5_000,
        }),
      ).rejects.toThrow(/Access denied/i);
      expect(pollCalls).toBe(0);
    } finally {
      await close();
    }
  });

  test("unifies publicBaseUrl and Discord/OG hostname validation so accepted URLs render guest pages cleanly", async () => {
    const session = new SharedStreamSession({
      publisher: { kind: "custom" },
      title: "Unified Hostname Policy",
      admissionMode: "auto",
    });

    const invalidHostnameUrls = [
      "http://peekfeed_demo:4321",
      "https://bad_host.example/share",
      "https://bad`host.example/share",
      "https://bad*host.example/share",
      "https://bad~host.example/share",
    ];
    for (const badUrl of invalidHostnameUrls) {
      expect(
        () => new PeekfeedSidecarServer({ session, port: 0, publicBaseUrl: badUrl }),
      ).toThrow(/valid hostname/i);
      expect(() =>
        renderOpenGraphMetaTags({
          shareUrl: badUrl,
          admissionMode: "auto",
          state: "active",
        }),
      ).toThrow(/valid hostname/i);
    }

    const configuredUrl = "https://peekfeed-demo.example.test/share/?route=eu1";
    const sidecar = new PeekfeedSidecarServer({
      session,
      port: 0,
      publicBaseUrl: configuredUrl,
    });
    const started = await sidecar.start();
    try {
      // Actual guest-page HTTP requests succeed with OG tags referencing the configured share URL.
      for (const path of ["/", "/guest"]) {
        const res = await fetch(`${started.localUrl}${path}`, {
          headers: { Accept: "text/html" },
        });
        expect(res.status).toBe(200);
        const html = await res.text();
        expect(html).toContain(
          `<meta property="og:url" content="https://peekfeed-demo.example.test/share/?route=eu1" />`,
        );
      }

      // Attempting to switch to an unsafe underscore hostname is rejected up front,
      // preserving the valid publicBaseUrl and keeping guest-page rendering healthy.
      expect(() => sidecar.setPublicBaseUrl("http://peekfeed_demo:4321")).toThrow(/valid hostname/i);
      expect(sidecar.shareUrl).toBe(configuredUrl);

      const afterRes = await fetch(`${started.localUrl}/guest`, {
        headers: { Accept: "text/html" },
      });
      expect(afterRes.status).toBe(200);
      const afterHtml = await afterRes.text();
      expect(afterHtml).toContain(
        `<meta property="og:url" content="https://peekfeed-demo.example.test/share/?route=eu1" />`,
      );
    } finally {
      await sidecar.close();
    }
  });
});

describe("PR #28 Astra re-review round 2: launcher host state, picker retryable shutdown, compact status, peek_search limit, and PowerShell 5.1 quote safety", () => {
  test("Finding 1: peek_publish_status works end-to-end through host.json written by PeekfeedLauncherServer with strict loopback/bearer/no-Origin checks", async () => {
    const workspaceDir = mkdtempSync(resolve(tmpdir(), "peekfeed-launcher-pub-status-"));
    const controlFilePath = join(workspaceDir, ".peekfeed-control.json");
    const launcher = new PeekfeedLauncherServer({
      workspaceDir,
      port: 0,
      controlFilePath,
      renderHtml: () => "<!doctype html><title>test</title>",
    });

    try {
      const started = await launcher.start();
      const bootstrapToken = new URL(started.launcherUrl).hash.replace(/^#bootstrap=/, "");
      const bootRes = await fetch(`${started.localUrl}/api/launcher/bootstrap`, {
        method: "POST",
        headers: {
          Origin: started.localUrl,
          "Content-Type": "application/json",
          "Sec-Fetch-Site": "same-origin",
        },
        body: JSON.stringify({ bootstrap: decodeURIComponent(bootstrapToken) }),
      });
      expect(bootRes.status).toBe(200);
      const { sessionBearer } = (await bootRes.json()) as { sessionBearer: string };

      // Before any share is active, unauthenticated /api/host/state returns 403 (never 200 or 404).
      const beforeShareRes = await fetch(`${started.localUrl}/api/host/state?includePreview=0`);
      expect(beforeShareRes.status).toBe(403);
      expect(beforeShareRes.headers.get("access-control-allow-origin")).toBeNull();

      // Start a real share through PeekfeedLauncherServer, which publishes host.json pointing at launcher.localUrl.
      const startRes = await fetch(`${started.localUrl}/api/launcher/start`, {
        method: "POST",
        headers: {
          Origin: started.localUrl,
          Authorization: `Bearer ${sessionBearer}`,
          "Content-Type": "application/json",
          "Sec-Fetch-Site": "same-origin",
        },
        body: JSON.stringify({
          clientRequestId: "11111111-1111-4111-8111-111111111111",
          target: { kind: "demo" },
          online: false,
        }),
      });
      expect(startRes.status).toBe(200);
      const summary = (await startRes.json()) as { shareId: string; shareUrl: string };

      const hostMetaPath = join(workspaceDir, DEFAULT_HOST_FILE);
      expect(existsSync(hostMetaPath)).toBe(true);
      const writtenMeta = JSON.parse(readFileSync(hostMetaPath, "utf8")) as {
        localUrl: string;
        hostToken: string;
        shareUrl: string;
      };
      expect(writtenMeta.localUrl).toBe(started.localUrl);
      expect(writtenMeta.shareUrl).toBe(summary.shareUrl);

      // Security checks on launcher's GET /api/host/state:
      // 1. Missing bearer -> 403, no CORS.
      const noAuth = await fetch(`${started.localUrl}/api/host/state?includePreview=0`);
      expect(noAuth.status).toBe(403);
      expect(noAuth.headers.get("access-control-allow-origin")).toBeNull();

      // 2. Wrong bearer -> 403, no CORS.
      const badAuth = await fetch(`${started.localUrl}/api/host/state?includePreview=0`, {
        headers: { Authorization: "Bearer wrong-host-token" },
      });
      expect(badAuth.status).toBe(403);
      expect(badAuth.headers.get("access-control-allow-origin")).toBeNull();

      // 3. Query token -> 403, no CORS.
      const queryTok = await fetch(
        `${started.localUrl}/api/host/state?includePreview=0&token=${encodeURIComponent(writtenMeta.hostToken)}`,
      );
      expect(queryTok.status).toBe(403);
      expect(queryTok.headers.get("access-control-allow-origin")).toBeNull();

      // 4. Origin header present (even with valid host bearer) -> 403, no CORS.
      const withOrigin = await fetch(`${started.localUrl}/api/host/state?includePreview=0`, {
        headers: {
          Authorization: `Bearer ${writtenMeta.hostToken}`,
          Origin: "http://evil.example.test",
        },
      });
      expect(withOrigin.status).toBe(403);
      expect(withOrigin.headers.get("access-control-allow-origin")).toBeNull();

      // 5. Valid host bearer without Origin -> 200 compact payload, no CORS.
      const validStateRes = await fetch(`${started.localUrl}/api/host/state?includePreview=0`, {
        headers: { Authorization: `Bearer ${writtenMeta.hostToken}` },
      });
      expect(validStateRes.status).toBe(200);
      expect(validStateRes.headers.get("access-control-allow-origin")).toBeNull();
      const validState = (await validStateRes.json()) as {
        shareUrl: string;
        status: Record<string, unknown>;
      };
      expect(validState.shareUrl).toBe(summary.shareUrl);
      expect(validState.status.state).toBe("active");
      expect(validState.status.activeFiles).toBeUndefined();
      expect(validState.status.subagents).toBeUndefined();
      expect(typeof validState.status.activeFileCount).toBe("number");
      expect(typeof validState.status.subagentCount).toBe("number");

      // 6. End-to-end PeekfeedPublisherMcpServer reads host.json written by launcher and succeeds.
      const pubServer = new PeekfeedPublisherMcpServer({ workspaceDir, env: {} });
      const statusResp = await pubServer.handle({
        jsonrpc: "2.0",
        id: "launcher-e2e-status",
        method: "tools/call",
        params: { name: "peek_publish_status", arguments: {} },
      });
      const statusResult = statusResp?.result as {
        isError?: boolean;
        content?: Array<{ text: string }>;
        structuredContent?: Record<string, unknown>;
      };
      expect(statusResult.isError).toBe(false);
      expect(statusResult.structuredContent).toMatchObject({
        active: true,
        shareUrl: summary.shareUrl,
        state: "active",
        disclosureLevel: "activity_plus_chat",
        admissionMode: "manual",
        viewerCount: 0,
      });
      expect(statusResult.content?.[0]?.text).not.toContain(writtenMeta.hostToken);

      // 7. Stop share -> host.json removed, peek_publish_status reports active: false cleanly,
      //    and stale host token is rejected with 403 on launcher.
      const stopRes = await fetch(
        `${started.localUrl}/api/host/shares/${encodeURIComponent(summary.shareId)}/stop`,
        {
          method: "POST",
          headers: {
            Origin: started.localUrl,
            Authorization: `Bearer ${sessionBearer}`,
            "Content-Type": "application/json",
            "Sec-Fetch-Site": "same-origin",
          },
          body: JSON.stringify({}),
        },
      );
      expect(stopRes.status).toBe(200);
      expect(existsSync(hostMetaPath)).toBe(false);

      const staleHostRes = await fetch(`${started.localUrl}/api/host/state?includePreview=0`, {
        headers: { Authorization: `Bearer ${writtenMeta.hostToken}` },
      });
      expect(staleHostRes.status).toBe(403);

      const afterStopResp = await pubServer.handle({
        jsonrpc: "2.0",
        id: "launcher-e2e-after-stop",
        method: "tools/call",
        params: { name: "peek_publish_status", arguments: {} },
      });
      const afterStopResult = afterStopResp?.result as {
        isError?: boolean;
        structuredContent?: Record<string, unknown>;
      };
      expect(afterStopResult.isError).toBe(false);
      expect(afterStopResult.structuredContent?.active).toBe(false);
    } finally {
      await launcher.close();
      rmSync(workspaceDir, { recursive: true, force: true });
    }
  });

  test("Finding 2: picker CLI shutdown retains cleanup handle across retryable launcher.close() failure and exits cleanly on retry", async () => {
    const workspaceDir = mkdtempSync(resolve(tmpdir(), "peekfeed-picker-retry-"));
    const controlFilePath = join(workspaceDir, ".peekfeed-control.json");
    let transportCloseAttempts = 0;
    let capturedLocalPort = 0;

    const launcher = new PeekfeedLauncherServer({
      workspaceDir,
      port: 0,
      controlFilePath,
      renderHtml: () => "<!doctype html><title>picker</title>",
      publicInfoFetcher: async () => fetch(`http://127.0.0.1:${capturedLocalPort}/api/info`),
      tunnelFactory: async ({ localPort }) => {
        capturedLocalPort = localPort;
        return {
          publicUrl: "https://picker-retry.example.test/share",
          close: async () => {
            transportCloseAttempts += 1;
            if (transportCloseAttempts === 1) {
              throw new Error("synthetic transient tunnel stop failure");
            }
          },
        };
      },
    });

    const signalBus = new EventEmitter();
    const errors: string[] = [];
    const exitCalls: number[] = [];
    let recordedExitCode: number | undefined;
    let pickerControl: ReturnType<typeof attachPickerShutdownHandlers> | undefined;

    try {
      const started = await launcher.start();
      const bootstrapToken = new URL(started.launcherUrl).hash.replace(/^#bootstrap=/, "");
      const bootRes = await fetch(`${started.localUrl}/api/launcher/bootstrap`, {
        method: "POST",
        headers: {
          Origin: started.localUrl,
          "Content-Type": "application/json",
          "Sec-Fetch-Site": "same-origin",
        },
        body: JSON.stringify({ bootstrap: decodeURIComponent(bootstrapToken) }),
      });
      expect(bootRes.status).toBe(200);
      const { sessionBearer } = (await bootRes.json()) as { sessionBearer: string };

      const startRes = await fetch(`${started.localUrl}/api/launcher/start`, {
        method: "POST",
        headers: {
          Origin: started.localUrl,
          Authorization: `Bearer ${sessionBearer}`,
          "Content-Type": "application/json",
          "Sec-Fetch-Site": "same-origin",
        },
        body: JSON.stringify({
          clientRequestId: "22222222-2222-4222-8222-222222222222",
          target: { kind: "demo" },
          online: true,
        }),
      });
      expect(startRes.status).toBe(200);

      pickerControl = attachPickerShutdownHandlers({
        launcher,
        signalTarget: signalBus as unknown as Pick<NodeJS.Process, "on" | "off">,
        onError: (msg) => errors.push(msg),
        exit: (code) => exitCalls.push(code),
        setExitCode: (code) => {
          recordedExitCode = code;
        },
      });
      expect(signalBus.listenerCount("SIGINT")).toBe(1);
      expect(signalBus.listenerCount("SIGTERM")).toBe(1);

      // 1. First SIGINT triggers launcher.close() which fails on transport.close():
      //    picker MUST NOT call process.exit(1), MUST keep retry keep-alive armed, and MUST keep signal listeners attached.
      signalBus.emit("SIGINT");
      const waitForCondition = async (pred: () => boolean) => {
        const deadline = Date.now() + 3000;
        while (!pred() && Date.now() < deadline) {
          await new Promise((r) => setTimeout(r, 15));
        }
        expect(pred()).toBe(true);
      };
      await waitForCondition(() => errors.some((m) => m.includes("Retaining cleanup handle")));

      expect(transportCloseAttempts).toBe(1);
      expect(exitCalls).toEqual([]);
      expect(recordedExitCode).toBe(1);
      expect(pickerControl.isKeepAliveActive()).toBe(true);
      expect(signalBus.listenerCount("SIGINT")).toBe(1);
      expect(signalBus.listenerCount("SIGTERM")).toBe(1);
      expect(errors.some((m) => m.includes("synthetic transient tunnel stop failure"))).toBe(true);

      // 2. Second signal (SIGTERM) retries launcher.close(), succeeds, clears keep-alive, detaches handlers, and exits 0.
      signalBus.emit("SIGTERM");
      await waitForCondition(() => exitCalls.length === 1);

      expect(transportCloseAttempts).toBe(2);
      expect(exitCalls).toEqual([0]);
      expect(recordedExitCode).toBe(0);
      expect(pickerControl.isKeepAliveActive()).toBe(false);
      expect(signalBus.listenerCount("SIGINT")).toBe(0);
      expect(signalBus.listenerCount("SIGTERM")).toBe(0);
    } finally {
      pickerControl?.detach();
      await launcher.close().catch(() => {});
      rmSync(workspaceDir, { recursive: true, force: true });
    }
  });

  test("Finding 4: status-only /api/host/state stays compact well under 2 MiB when subagent tree entries alone exceed 2 MiB", async () => {
    const session = new SharedStreamSession({
      publisher: { kind: "custom" },
      title: "Massive Subagent Tree Session",
      admissionMode: "auto",
      disclosure: { level: "activity_plus_chat" },
      scope: { kind: "session", cutoff: { mode: "all" } },
    });
    expect(
      session.ingest({
        id: "goal-subagent-heavy",
        ts: 1_700_000_000_000,
        kind: "goal_update",
        goal: "Keep status-only compact despite huge subagents",
      }).status,
    ).toBe("emitted");

    // 60 subagents × 48 KiB title (~2.88 MiB; projected summary is capped at 220 chars) + 120 active files.
    const hugeTitle = "w".repeat(48 * 1024);
    const hugeSummary = "s".repeat(48 * 1024);
    for (let i = 1; i <= 60; i += 1) {
      expect(
        session.ingest({
          id: `sub-done-${i}`,
          ts: 1_700_000_000_000 + i,
          kind: "subagent_event",
          parentEventId: "goal-subagent-heavy",
          childId: `child-${i}`,
          title: `Worker ${i}:${hugeTitle}`,
          status: "completed",
          summary: `summary-${i}:${hugeSummary}`,
        }).status,
      ).toBe("emitted");
    }
    for (let i = 1; i <= 120; i += 1) {
      expect(
        session.ingest({
          id: `file-touch-${i}`,
          ts: 1_700_000_001_000 + i,
          kind: "file_change",
          filePath: `src/module-${i}/file-${i}.ts`,
          changeType: "modify",
          diffSummary: "+1 -0",
        }).status,
      ).toBe("emitted");
    }

    // Confirm full getHostPreviewStatus() alone exceeds the 2 MiB cap due to the subagent tree.
    const fullStatusBytes = Buffer.byteLength(
      JSON.stringify(session.getHostPreviewStatus()),
      "utf8",
    );
    expect(fullStatusBytes).toBeGreaterThan(MAX_REMOTE_RESPONSE_BYTES);

    const sidecar = new PeekfeedSidecarServer({
      session,
      port: 0,
      publicBaseUrl: "https://subagents-heavy.example.test/share",
    });
    const started = await sidecar.start();
    try {
      const hostHeaders = { Authorization: `Bearer ${sidecar.hostToken}` };
      for (const query of ["includePreview=0", "summaryOnly=1"]) {
        const res = await fetch(`${started.localUrl}/api/host/state?${query}`, {
          headers: hostHeaders,
        });
        expect(res.status).toBe(200);
        expect(res.headers.get("access-control-allow-origin")).toBeNull();
        const text = await res.text();
        expect(Buffer.byteLength(text, "utf8")).toBeLessThan(16 * 1024);
        const parsed = JSON.parse(text) as {
          shareUrl: string;
          status: Record<string, unknown>;
        };
        expect(parsed.shareUrl).toBe("https://subagents-heavy.example.test/share");
        expect(parsed.status.subagents).toBeUndefined();
        expect(parsed.status.activeFiles).toBeUndefined();
        expect(parsed.status.subagentCount).toBe(60);
        expect(parsed.status.activeFileCount).toBe(120);
      }

      // End-to-end peek_publish_status succeeds cleanly well under the 2 MiB cap.
      const pubServer = new PeekfeedPublisherMcpServer({
        localUrl: started.localUrl,
        hostToken: sidecar.hostToken,
        env: {},
      });
      const resp = await pubServer.handle({
        jsonrpc: "2.0",
        id: "pub-subagent-heavy-ok",
        method: "tools/call",
        params: { name: "peek_publish_status", arguments: {} },
      });
      const result = resp?.result as {
        isError?: boolean;
        structuredContent?: Record<string, unknown>;
      };
      expect(result.isError).toBe(false);
      expect(result.structuredContent).toMatchObject({
        active: true,
        shareUrl: "https://subagents-heavy.example.test/share",
        title: "Massive Subagent Tree Session",
        state: "active",
        disclosureLevel: "activity_plus_chat",
        admissionMode: "auto",
        currentGoal: "Keep status-only compact despite huge subagents",
        viewerCount: 0,
      });
    } finally {
      await sidecar.close();
    }
  });

  test("Finding 5: MCP peek_search exposes and forwards bounded limit (1..200) on local and remote clients so broad searches fit under 2 MiB", async () => {
    // 1. tools/list schema exposes optional bounded integer limit on peek_search.
    const listResp = await handleMcpJsonRpcRequest(
      { jsonrpc: "2.0", id: "list-search", method: "tools/list" },
      dummyClient,
    );
    const tools = (listResp?.result as { tools: Array<{ name: string; inputSchema: Record<string, unknown> }> }).tools;
    const searchTool = tools.find((t) => t.name === "peek_search");
    expect(searchTool).toBeDefined();
    expect((searchTool!.inputSchema.properties as Record<string, unknown>).limit).toEqual(
      expect.objectContaining({ type: "integer", minimum: 1, maximum: 200 }),
    );

    // 2. Populate 50 × 48 KiB matching events (~2.4 MiB total, exceeding 2 MiB cap if all 50 are returned).
    const session = new SharedStreamSession({
      publisher: { kind: "custom" },
      title: "Broad Search Limit Session",
      admissionMode: "auto",
      disclosure: { level: "activity_plus_chat" },
      scope: { kind: "session", cutoff: { mode: "all" } },
    });
    const bigChunk = "k".repeat(48 * 1024);
    for (let i = 1; i <= 50; i += 1) {
      expect(
        session.ingest({
          id: `broad-match-${i}`,
          ts: 1_700_000_000_000 + i,
          kind: "message",
          role: "assistant",
          text: `broad-needle-${i}:${bigChunk}`,
        }).status,
      ).toBe("emitted");
    }

    const sidecar = new PeekfeedSidecarServer({ session, port: 0 });
    const started = await sidecar.start();
    try {
      const knockRes = await fetch(`${started.localUrl}/api/knock`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ guestName: "SearchLimitGuest" }),
      });
      expect(knockRes.status).toBe(201);
      const knocked = (await knockRes.json()) as { guestId: string; guestToken: string };
      const localClient = new LocalGuestStreamClient(session, knocked.guestId);
      const remoteClient = new RemoteHttpStreamClient(started.localUrl, knocked.guestToken);

      for (const [label, client] of [
        ["local", localClient],
        ["remote", remoteClient],
      ] as const) {
        // Without limit, 50 × 48 KiB exceeds the 2 MiB cap.
        const unboundedResp = await handleMcpJsonRpcRequest(
          {
            jsonrpc: "2.0",
            id: `search-unbounded-${label}`,
            method: "tools/call",
            params: { name: "peek_search", arguments: { query: "broad-needle" } },
          },
          client,
        );
        const unboundedResult = unboundedResp?.result as { isError?: boolean; content?: Array<{ text: string }> };
        expect(unboundedResult.isError).toBe(true);
        expect(unboundedResult.content?.[0]?.text).toMatch(/exceeded|size limit|byte limit/i);

        // With limit: 10, tools/call succeeds well below 2 MiB and returns <= 10 matches.
        const limitedResp = await handleMcpJsonRpcRequest(
          {
            jsonrpc: "2.0",
            id: `search-limited-${label}`,
            method: "tools/call",
            params: { name: "peek_search", arguments: { query: "broad-needle", limit: 10 } },
          },
          client,
        );
        const limitedResult = limitedResp?.result as {
          isError?: boolean;
          content?: Array<{ text: string }>;
          structuredContent?: { query: string; count: number; events: Array<{ seq: number }> };
        };
        expect(limitedResult.isError).toBe(false);
        expect(limitedResult.structuredContent?.query).toBe("broad-needle");
        expect(limitedResult.structuredContent?.count).toBe(10);
        expect(limitedResult.structuredContent?.events).toHaveLength(10);
        expect(Buffer.byteLength(limitedResult.content?.[0]?.text ?? "", "utf8")).toBeLessThan(
          MAX_MCP_TOOL_OUTPUT_BYTES,
        );
      }

      // 3. Invalid limit values are strictly rejected with isError: true.
      for (const badLimit of [0, -1, 201, 1.5, "10", null, true, Number.NaN, Number.POSITIVE_INFINITY]) {
        const badResp = await handleMcpJsonRpcRequest(
          {
            jsonrpc: "2.0",
            id: `search-bad-limit-${String(badLimit)}`,
            method: "tools/call",
            params: { name: "peek_search", arguments: { query: "broad-needle", limit: badLimit } },
          },
          localClient,
        );
        const badResult = badResp?.result as { isError?: boolean; content?: Array<{ text: string }> };
        expect(badResult.isError).toBe(true);
        expect(badResult.content?.[0]?.text).toContain("limit must be an integer between 1 and 200");
      }
    } finally {
      await sidecar.close();
    }
  });

  test("Finding 6: embedded ASCII double quotes cannot silently mutate Windows PowerShell 5.1 native argv and suppress paste-ready Windows commands cleanly", () => {
    const plainUrl = "https://host.example/share/demo";
    const asciiQuoteToken = 'tok"quoted_evil';
    const wsTrailingBsToken = "tok trailing\\";

    // 1. Helper predicates reject embedded ASCII ", control chars, empty string, and whitespace+trailing backslash.
    expect(canShellQuotePowerShell(plainUrl)).toBe(true);
    expect(canShellQuotePowerShell("tok_safe-123.abc")).toBe(true);
    expect(canShellQuotePowerShell("https://host.example/share?p=foo\\")).toBe(true);
    expect(canShellQuotePowerShell(asciiQuoteToken)).toBe(false);
    expect(canShellQuotePowerShell(wsTrailingBsToken)).toBe(false);
    expect(canShellQuotePowerShell("tok\nline")).toBe(false);
    expect(canShellQuotePowerShell("tok\rline")).toBe(false);
    expect(canShellQuotePowerShell("tok\0nul")).toBe(false);
    expect(canShellQuotePowerShell("")).toBe(false);

    expect(() => shellQuotePowerShell(asciiQuoteToken)).toThrow(/PowerShell native commands/);
    expect(() => shellQuoteWindows(asciiQuoteToken)).toThrow(/PowerShell native commands/);

    // 2. formatShareCliCommands suppresses Windows command generation when token contains ASCII "
    //    (instead of emitting a PowerShell command that PS 5.1 would silently strip '"' from).
    const winUnsupported = formatShareCliCommands(plainUrl, {
      platform: "win32",
      token: asciiQuoteToken,
    });
    expect(winUnsupported.powershell).toBeNull();
    expect(winUnsupported.cmd).toBeNull();
    expect(winUnsupported.mcpCommand).toBeNull();
    expect(winUnsupported.watchCommand).toBeNull();
    expect(winUnsupported.commandShell).toBe("unsupported");
    // POSIX still quotes embedded ASCII " verbatim inside single quotes.
    expect(winUnsupported.posix.mcpCommand).toBe(
      `bun run src/cli.ts mcp ${plainUrl} --token '${asciiQuoteToken}'`,
    );

    // 3. Guest Web UI suppresses paste-ready Windows claude/codex commands when guestToken contains ASCII ",
    //    displays manual fallback instructions with exact URL/token, disables copy-cmd, and keeps cursor tab usable.
    const runGuestUiOnWin = (url: string, token: string, tab: "claude" | "codex" | "cursor" | "cli") => {
      const html = renderGuestUiHtml({ shareUrl: url });
      const scriptBody = Array.from(html.matchAll(/<script>([\s\S]*?)<\/script>/g))[0]![1]!;
      const fnStart = scriptBody.indexOf("function buildGuestShareEndpointUrl(");
      const fnEnd = scriptBody.indexOf('document.getElementById("btn-copy-agent")', fnStart);
      const extracted = scriptBody.slice(fnStart, fnEnd);

      const makeEl = () => {
        const classes = new Set<string>();
        return {
          textContent: "",
          disabled: false,
          dataset: {} as Record<string, string>,
          classList: {
            toggle: (cls: string, force?: boolean) => {
              if (force === undefined) {
                if (classes.has(cls)) classes.delete(cls);
                else classes.add(cls);
              } else if (force) {
                classes.add(cls);
              } else {
                classes.delete(cls);
              }
            },
            contains: (cls: string) => classes.has(cls),
          },
        };
      };

      const els: Record<string, ReturnType<typeof makeEl>> = {
        "agent-prompt-text": makeEl(),
        "qr-url": makeEl(),
        "mcp-cmd-text": makeEl(),
        "mcp-shell-bar": makeEl(),
        "mcp-shell-label": makeEl(),
        "copy-cmd": makeEl(),
        "btn-copy-agent": makeEl(),
        "btn-copy-agent-cmd": makeEl(),
      };
      const shellButtons = [
        Object.assign(makeEl(), { dataset: { shell: "powershell" } }),
        Object.assign(makeEl(), { dataset: { shell: "cmd" } }),
      ];
      const harness = new Function(
        "document",
        "location",
        "navigator",
        `
        const baseUrl = ${JSON.stringify(url)};
        let streamState = "active";
        let admissionMode = "manual";
        let guestToken = ${JSON.stringify(token)};
        let activeTab = ${JSON.stringify(tab)};
        ${extracted}
        return { updateAgentSheet, getGuestAgentCopyMeta };
        `,
      )(
        {
          body: { dataset: { shareUrl: url } },
          getElementById: (id: string) => els[id] ?? makeEl(),
          querySelectorAll: (sel: string) => (sel === "#mcp-shell-tabs button" ? shellButtons : []),
        },
        { origin: "https://host.example" },
        { platform: "Win32" },
      ) as {
        updateAgentSheet: () => void;
        getGuestAgentCopyMeta: (shell?: string) => { text: string; shell: string | null; unsupportedReason?: string };
      };

      harness.updateAgentSheet();
      return {
        cmd: els["mcp-cmd-text"]!.textContent,
        copyDisabled: els["copy-cmd"]!.disabled,
        shellBarHidden: els["mcp-shell-bar"]!.classList.contains("hidden"),
        shellLabel: els["mcp-shell-label"]!.textContent,
        psBtnHidden: shellButtons[0]!.classList.contains("hidden"),
        cmdBtnHidden: shellButtons[1]!.classList.contains("hidden"),
        copyMeta: harness.getGuestAgentCopyMeta("powershell"),
      };
    };

    for (const tab of ["claude", "codex"] as const) {
      const ui = runGuestUiOnWin(plainUrl, asciiQuoteToken, tab);
      expect(ui.cmd).not.toContain(`${tab} mcp add`);
      expect(ui.cmd).toContain(`URL: ${plainUrl}`);
      expect(ui.cmd).toContain(`Token: ${asciiQuoteToken}`);
      expect(ui.copyDisabled).toBe(true);
      expect(ui.shellBarHidden).toBe(false);
      expect(ui.psBtnHidden).toBe(true);
      expect(ui.cmdBtnHidden).toBe(true);
      expect(ui.shellLabel).toContain("手動設定");
    }

    // Cursor HTTP/Bearer tab remains unaffected and usable.
    const cursorUi = runGuestUiOnWin(plainUrl, asciiQuoteToken, "cursor");
    expect(cursorUi.cmd).toContain(`Authorization: Bearer ${asciiQuoteToken}`);
    expect(cursorUi.copyDisabled).toBe(false);

    // CLI watch tab does not use guestToken, so it stays usable on Windows even when guestToken contains ASCII ".
    const cliUi = runGuestUiOnWin(plainUrl, asciiQuoteToken, "cli");
    expect(cliUi.cmd).toBe(`bun run src/cli.ts watch ${plainUrl} --json`);
    expect(cliUi.copyDisabled).toBe(false);
    expect(cliUi.shellBarHidden).toBe(true);

    // CLI watch tab with a URL requiring Windows shell quoting also ignores unsafe guestToken characters.
    const pctUrl = "https://host.example/share?path=%2Froom&sig=abc";
    const cliPctUi = runGuestUiOnWin(pctUrl, asciiQuoteToken, "cli");
    expect(cliPctUi.cmd).toBe(`bun run src/cli.ts watch '${pctUrl}' --json`);
    expect(cliPctUi.copyDisabled).toBe(false);
    expect(cliPctUi.shellBarHidden).toBe(false);

    // POSIX CLI share output null-guards safeCommands.powershell (both when cmd is also null and when cmd is non-null).
    const posixUnsafeBoth = formatShareCliCommands('https://host.example/share?raw="1"', {
      platform: "linux",
    });
    expect(posixUnsafeBoth.powershell).toBeNull();
    expect(posixUnsafeBoth.cmd).toBeNull();
    const posixLinesBothNull = formatShareMcpOutputLines(posixUnsafeBoth, "linux");
    expect(posixLinesBothNull).toEqual([`  ${posixUnsafeBoth.posix.mcpCommand}`]);

    const posixUnsafePsOnly = formatShareCliCommands("https://host.example/share?q=hello world\\", {
      platform: "linux",
    });
    expect(posixUnsafePsOnly.powershell).toBeNull();
    expect(posixUnsafePsOnly.cmd).not.toBeNull();
    const posixLinesPsNull = formatShareMcpOutputLines(posixUnsafePsOnly, "linux");
    expect(posixLinesPsNull).toEqual([
      `  ${posixUnsafePsOnly.posix.mcpCommand}`,
      `  cmd.exe         : ${posixUnsafePsOnly.cmd!.mcpCommand}`,
    ]);

    // If baseUrl itself contains ASCII " on Windows, getGuestAgentCopyMeta suppresses paste-ready copy too.
    const unsafeUrlUi = runGuestUiOnWin('https://host.example/share?raw="1"', "tok_ok", "cli");
    expect(unsafeUrlUi.copyMeta.text).toBe("");
    expect(unsafeUrlUi.copyMeta.shell).toBeNull();
    expect(unsafeUrlUi.copyMeta.unsupportedReason).toBe("windows_shell_unsafe");
    expect(unsafeUrlUi.cmd).not.toContain("bun run src/cli.ts watch");
    expect(unsafeUrlUi.copyDisabled).toBe(true);
  });

  test("rejects contradictory private/suppressed fields in parseProjectedStreamEvent and remote MCP responses", async () => {
    const secretSentinel = "SYNTH_PRIVATE_SECRET_99412";
    const token = "pf_guest_contradictory_99412";

    const contradictoryCases: Array<{ label: string; event: unknown }> = [
      {
        label: "subagent_summary with logsHidden=true and transcript",
        event: {
          seq: 1,
          id: "ev-sub-1",
          ts: 1_700_000_000_100,
          kind: "subagent_summary",
          payload: {
            parentEventId: "ev-parent",
            childId: "child-1",
            title: "Worker",
            status: "done",
            touchedFiles: [],
            logsHidden: true,
            transcript: `hidden transcript ${secretSentinel}`,
          },
          redactions: { count: 0, categories: [] },
        },
      },
      {
        label: "subagent_summary with logsHidden=true and toolLog",
        event: {
          seq: 2,
          id: "ev-sub-2",
          ts: 1_700_000_000_200,
          kind: "subagent_summary",
          payload: {
            parentEventId: "ev-parent",
            childId: "child-2",
            title: "Worker",
            status: "done",
            touchedFiles: [],
            logsHidden: true,
            toolLog: `hidden tool log ${secretSentinel}`,
          },
          redactions: { count: 0, categories: [] },
        },
      },
      {
        label: "subagent_summary with logsHidden=true and empty transcript",
        event: {
          seq: 3,
          id: "ev-sub-3",
          ts: 1_700_000_000_300,
          kind: "subagent_summary",
          payload: {
            parentEventId: "ev-parent",
            childId: "child-3",
            title: "Worker",
            status: "running",
            touchedFiles: [],
            logsHidden: true,
            transcript: "",
          },
          redactions: { count: 0, categories: [] },
        },
      },
      {
        label: "subagent_summary with logsHidden=true and empty toolLog",
        event: {
          seq: 4,
          id: "ev-sub-4",
          ts: 1_700_000_000_400,
          kind: "subagent_summary",
          payload: {
            parentEventId: "ev-parent",
            childId: "child-4",
            title: "Worker",
            status: "running",
            touchedFiles: [],
            logsHidden: true,
            toolLog: "",
          },
          redactions: { count: 0, categories: [] },
        },
      },
      {
        label: "activity with suppressedFields=['rawStdout'] and rawStdout present",
        event: {
          seq: 5,
          id: "ev-act-1",
          ts: 1_700_000_000_500,
          kind: "activity",
          payload: {
            toolName: "Bash",
            summary: "Ran command",
            suppressedFields: ["rawStdout"],
            rawStdout: `leaked stdout ${secretSentinel}`,
          },
          redactions: { count: 0, categories: [] },
        },
      },
      {
        label: "activity with suppressedFields=['rawFileContent'] and rawFileContent present",
        event: {
          seq: 6,
          id: "ev-act-2",
          ts: 1_700_000_000_600,
          kind: "activity",
          payload: {
            toolName: "Read",
            summary: "Read file",
            suppressedFields: ["rawFileContent"],
            rawFileContent: `leaked file ${secretSentinel}`,
          },
          redactions: { count: 0, categories: [] },
        },
      },
      {
        label: "activity with both suppressedFields and empty rawStdout",
        event: {
          seq: 7,
          id: "ev-act-3",
          ts: 1_700_000_000_700,
          kind: "activity",
          payload: {
            toolName: "Bash",
            summary: "Ran command",
            suppressedFields: ["rawStdout", "rawFileContent"],
            rawStdout: "",
          },
          redactions: { count: 0, categories: [] },
        },
      },
      {
        label: "file_change with suppressedFields=['rawFileContent'] and rawFileContent present",
        event: {
          seq: 8,
          id: "ev-fc-1",
          ts: 1_700_000_000_800,
          kind: "file_change",
          payload: {
            filePath: "src/app.ts",
            changeType: "modify",
            suppressedFields: ["rawFileContent"],
            rawFileContent: `leaked file change ${secretSentinel}`,
          },
          redactions: { count: 0, categories: [] },
        },
      },
      {
        label: "file_change with suppressedFields=['rawFileContent'] and empty rawFileContent",
        event: {
          seq: 9,
          id: "ev-fc-2",
          ts: 1_700_000_000_900,
          kind: "file_change",
          payload: {
            filePath: "src/app.ts",
            changeType: "modify",
            suppressedFields: ["rawFileContent"],
            rawFileContent: "",
          },
          redactions: { count: 0, categories: [] },
        },
      },
      {
        label: "chat attachment with shared=false and url present",
        event: {
          seq: 10,
          id: "ev-chat-1",
          ts: 1_700_000_001_000,
          kind: "chat",
          payload: {
            role: "assistant",
            speaker: { name: "Agent", kind: "agent" },
            text: "Attached file",
            attachments: [
              {
                id: "att-hidden",
                name: "diagram.png",
                mimeType: "image/png",
                kind: "image",
                shared: false,
                url: `/api/stream/attachments/att-hidden?leak=${secretSentinel}`,
              },
            ],
          },
          redactions: { count: 0, categories: [] },
        },
      },
    ];

    // 1. Direct parser fails closed on every contradictory event.
    for (const tc of contradictoryCases) {
      expect(() => parseProjectedStreamEvent(tc.event)).toThrow(
        "Invalid JSON response from peekfeed host",
      );
    }

    // 2. Valid non-contradictory counterparts continue to parse cleanly.
    const validEvents = [
      {
        seq: 11,
        id: "ev-sub-hidden-ok",
        ts: 1_700_000_001_100,
        kind: "subagent_summary",
        payload: {
          parentEventId: "ev-parent",
          childId: "child-ok-1",
          title: "Worker",
          status: "done",
          touchedFiles: ["src/a.ts"],
          summary: "Safe summary while logs hidden",
          logsHidden: true,
        },
        redactions: { count: 0, categories: [] },
      },
      {
        seq: 12,
        id: "ev-sub-visible-ok",
        ts: 1_700_000_001_200,
        kind: "subagent_summary",
        payload: {
          parentEventId: "ev-parent",
          childId: "child-ok-2",
          title: "Worker",
          status: "done",
          touchedFiles: [],
          logsHidden: false,
          transcript: "Allowed transcript",
          toolLog: "Allowed tool log",
        },
        redactions: { count: 0, categories: [] },
      },
      {
        seq: 13,
        id: "ev-act-partial-ok",
        ts: 1_700_000_001_300,
        kind: "activity",
        payload: {
          toolName: "Read",
          summary: "Read file",
          suppressedFields: ["rawStdout"],
          rawFileContent: "Allowed file content",
        },
        redactions: { count: 0, categories: [] },
      },
      {
        seq: 14,
        id: "ev-fc-ok",
        ts: 1_700_000_001_400,
        kind: "file_change",
        payload: {
          filePath: "src/app.ts",
          changeType: "modify",
          suppressedFields: [],
          rawFileContent: "Allowed file change content",
        },
        redactions: { count: 0, categories: [] },
      },
      {
        seq: 15,
        id: "ev-chat-att-ok",
        ts: 1_700_000_001_500,
        kind: "chat",
        payload: {
          role: "assistant",
          speaker: { name: "Agent", kind: "agent" },
          text: "Attachments",
          attachments: [
            {
              id: "att-unshared",
              name: "private.png",
              mimeType: "image/png",
              kind: "image",
              shared: false,
            },
            {
              id: "att-shared",
              name: "public.png",
              mimeType: "image/png",
              kind: "image",
              shared: true,
              url: "/api/stream/attachments/att-shared",
            },
          ],
        },
        redactions: { count: 0, categories: [] },
      },
    ];
    for (const validEv of validEvents) {
      expect(parseProjectedStreamEvent(validEv)).toEqual(validEv);
    }

    // 3. End-to-end RemoteHttpStreamClient + MCP JSON-RPC rejects contradictory events without leaking private fields.
    let currentEvents: unknown[] = [];
    const srv = await startTempServer((req, res) => {
      const url = new URL(req.url ?? "/", "http://127.0.0.1");
      if (url.pathname === "/api/stream/events" || url.pathname === "/api/stream/search") {
        res.statusCode = 200;
        res.setHeader("content-type", "application/json");
        res.end(JSON.stringify({ events: currentEvents, nextCursor: 10 }));
        return;
      }
      res.statusCode = 404;
      res.end("{}");
    });

    try {
      const client = new RemoteHttpStreamClient(srv.baseUrl, token);
      for (const tc of contradictoryCases) {
        currentEvents = [tc.event];
        for (const [toolName, args] of [
          ["peek_recent_events", {}],
          ["peek_search", { query: "Worker" }],
        ] as const) {
          const resp = await handleMcpJsonRpcRequest(
            {
              jsonrpc: "2.0",
              id: `contradictory-${toolName}-${tc.label}`,
              method: "tools/call",
              params: { name: toolName, arguments: args },
            },
            client,
          );
          const result = resp?.result as {
            isError?: boolean;
            content?: Array<{ type: string; text: string }>;
            structuredContent?: unknown;
          };
          expect(result?.isError).toBe(true);
          expect(result?.structuredContent).toBeUndefined();
          const serialized = JSON.stringify(resp);
          expect(result?.content?.[0]?.text).toBe("Invalid JSON response from peekfeed host");
          expect(serialized).not.toContain(secretSentinel);
          expect(serialized).not.toContain(token);
        }
      }
    } finally {
      await srv.close();
    }
  });

  test("rejects contradictory chat_only status payloads with activeFiles or subagents in parseStreamStatusSnapshot, RemoteHttpStreamClient, and peek_status", async () => {
    const token = "pf_guest_chat_only_status_99513";
    const privateFile = "synthetic-private.ts";
    const privateSubagentTitle = "Synthetic Private Subagent";
    const privateSubagentSummary = "Synthetic private subagent summary";

    const makeChatOnlyStatus = (overrides: Record<string, unknown> = {}) => ({
      ...VALID_STATUS_SNAPSHOT,
      disclosure: {
        ...VALID_STATUS_SNAPSHOT.disclosure,
        level: "chat_only" as const,
      },
      allowedGuestViews: ["chat_only"],
      activeFiles: [],
      subagents: [],
      ...overrides,
    });

    const contradictoryStatusCases: Array<{ label: string; status: unknown }> = [
      {
        label: "chat_only with populated activeFiles",
        status: makeChatOnlyStatus({ activeFiles: [privateFile] }),
      },
      {
        label: "chat_only with empty-string activeFiles entry",
        status: makeChatOnlyStatus({ activeFiles: [""] }),
      },
      {
        label: "chat_only with populated subagents",
        status: makeChatOnlyStatus({
          subagents: [
            {
              childId: "sub-chat-only-1",
              parentEventId: "ev-parent-1",
              title: privateSubagentTitle,
              status: "running",
              touchedFiles: [privateFile],
              finalSummary: privateSubagentSummary,
              startedAt: 1_700_000_000_100,
              updatedAt: 1_700_000_000_200,
              children: [],
            },
          ],
        }),
      },
      {
        label: "chat_only with both activeFiles and subagents populated",
        status: makeChatOnlyStatus({
          activeFiles: [privateFile],
          subagents: [
            {
              childId: "sub-chat-only-2",
              parentEventId: "ev-parent-2",
              title: privateSubagentTitle,
              status: "done",
              touchedFiles: [],
              startedAt: 1_700_000_000_100,
              updatedAt: 1_700_000_000_300,
              children: [],
            },
          ],
        }),
      },
    ];

    // 1. Direct parser fails closed on every contradictory chat_only status payload.
    for (const tc of contradictoryStatusCases) {
      expect(() => parseStreamStatusSnapshot(tc.status), tc.label).toThrow(
        "Invalid JSON response from peekfeed host",
      );
    }

    // 2. Valid chat_only (empty activeFiles & subagents) and non-chat_only payloads continue to parse cleanly.
    const validChatOnly = makeChatOnlyStatus({ currentGoal: "Chat-only goal" });
    expect(parseStreamStatusSnapshot(validChatOnly)).toEqual(validChatOnly);

    const validActivityStatus = {
      ...VALID_STATUS_SNAPSHOT,
      disclosure: { ...VALID_STATUS_SNAPSHOT.disclosure, level: "activity_only" as const },
      allowedGuestViews: ["activity_only"],
      activeFiles: ["src/visible-activity.ts"],
      subagents: [
        {
          childId: "sub-act-1",
          parentEventId: "ev-act-1",
          title: "Visible Worker",
          status: "done" as const,
          touchedFiles: ["src/visible-activity.ts"],
          startedAt: 1_700_000_000_100,
          updatedAt: 1_700_000_000_200,
          children: [],
        },
      ],
    };
    expect(parseStreamStatusSnapshot(validActivityStatus)).toEqual(validActivityStatus);

    // 3. End-to-end RemoteHttpStreamClient + MCP peek_status rejects contradictory chat_only payloads without forwarding metadata.
    let currentStatus: unknown = validChatOnly;
    const srv = await startTempServer((req, res) => {
      const url = new URL(req.url ?? "/", "http://127.0.0.1");
      if (url.pathname === "/api/stream/status") {
        res.statusCode = 200;
        res.setHeader("content-type", "application/json");
        res.end(JSON.stringify(currentStatus));
        return;
      }
      res.statusCode = 404;
      res.end("{}");
    });

    try {
      const client = new RemoteHttpStreamClient(srv.baseUrl, token);

      // Valid chat_only passes through cleanly.
      const okResp = await handleMcpJsonRpcRequest(
        {
          jsonrpc: "2.0",
          id: "chat-only-valid-status",
          method: "tools/call",
          params: { name: "peek_status", arguments: {} },
        },
        client,
      );
      const okResult = okResp?.result as {
        isError?: boolean;
        structuredContent?: { activeFiles?: string[]; subagents?: unknown[] };
      };
      expect(okResult?.isError).toBe(false);
      expect(okResult?.structuredContent?.activeFiles).toEqual([]);
      expect(okResult?.structuredContent?.subagents).toEqual([]);

      // Contradictory chat_only payloads fail closed on both client.getStatus() and peek_status.
      for (const tc of contradictoryStatusCases) {
        currentStatus = tc.status;
        await expect(client.getStatus()).rejects.toThrow(
          "Invalid JSON response from peekfeed host",
        );

        const resp = await handleMcpJsonRpcRequest(
          {
            jsonrpc: "2.0",
            id: `contradictory-status-${tc.label}`,
            method: "tools/call",
            params: { name: "peek_status", arguments: {} },
          },
          client,
        );
        const result = resp?.result as {
          isError?: boolean;
          content?: Array<{ type: string; text: string }>;
          structuredContent?: unknown;
        };
        expect(result?.isError).toBe(true);
        expect(result?.structuredContent).toBeUndefined();
        expect(result?.content?.[0]?.text).toBe("Invalid JSON response from peekfeed host");
        const serialized = JSON.stringify(resp);
        expect(serialized).not.toContain(privateFile);
        expect(serialized).not.toContain(privateSubagentTitle);
        expect(serialized).not.toContain(privateSubagentSummary);
        expect(serialized).not.toContain(token);
      }
    } finally {
      await srv.close();
    }
  });
});
