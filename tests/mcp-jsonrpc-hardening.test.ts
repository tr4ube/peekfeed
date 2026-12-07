import { describe, expect, test } from "bun:test";
import { PassThrough, Writable } from "node:stream";
import { PeekfeedPublisherMcpServer, servePublisherMcpOverStdio } from "../src/mcp/publisher-server.ts";
import {
  handleMcpJsonRpcRequest,
  MAX_MCP_STDIO_IN_FLIGHT_REQUESTS,
  MAX_MCP_STDIO_REQUEST_BYTES,
  MIN_MCP_STDIO_RESPONSE_FRAME_BYTES,
  serveJsonRpcOverStdio,
  serveMcpOverStdio,
  type ReadOnlyStreamClient,
  type StdioJsonRpcServerOptions,
} from "../src/mcp/server.ts";

const client: ReadOnlyStreamClient = {
  getStatus: () => {
    throw new Error("not used");
  },
  getRecentEvents: () => [],
  getDiffSummary: () => [],
  searchEvents: () => [],
};

const BAD_REQUESTS: unknown[] = [null, [], 42, "str", {}, true, [1, 2], { jsonrpc: "2.0" }, { jsonrpc: "2.0", id: 5, method: 7 }];

async function runStdio(
  serve: (input: PassThrough, output: PassThrough) => { close: () => void },
  lines: string,
): Promise<Record<string, unknown>[]> {
  const input = new PassThrough();
  const output = new PassThrough();
  let buf = "";
  output.on("data", (chunk) => {
    buf += chunk.toString("utf8");
  });
  const handle = serve(input, output);
  input.write(lines);
  // Allow the async line handlers to flush.
  await new Promise((r) => setTimeout(r, 100));
  handle.close();
  return buf
    .split("\n")
    .filter(Boolean)
    .map((l) => JSON.parse(l) as Record<string, unknown>);
}

describe("MCP JSON-RPC hardening: direct handlers", () => {
  const publisher = new PeekfeedPublisherMcpServer({});
  for (const bad of BAD_REQUESTS) {
    test(`read-only server rejects ${JSON.stringify(bad)} with -32600`, async () => {
      const resp = await handleMcpJsonRpcRequest(bad as never, client);
      expect(resp?.error?.code).toBe(-32600);
      if (bad === null || typeof bad !== "object" || Array.isArray(bad)) {
        expect(resp?.id).toBeNull();
      }
    });
    test(`publisher server rejects ${JSON.stringify(bad)} with -32600`, async () => {
      const resp = await publisher.handle(bad as never);
      expect(resp?.error?.code).toBe(-32600);
      if (bad === null || typeof bad !== "object" || Array.isArray(bad)) {
        expect(resp?.id).toBeNull();
      }
    });
  }

  test("empty object yields -32600 with id null on both servers", async () => {
    const a = await handleMcpJsonRpcRequest({} as never, client);
    const b = await publisher.handle({} as never);
    for (const resp of [a, b]) {
      expect(resp?.error?.code).toBe(-32600);
      expect(resp?.id).toBeNull();
    }
  });
});

describe("MCP JSON-RPC hardening: stdio survives non-object input", () => {
  const input = [
    "null",
    "[]",
    "42",
    '"hello"',
    "{}",
    "not json",
    '{"jsonrpc":"2.0","id":1,"method":"ping"}',
  ].join("\n") + "\n";

  function check(responses: Record<string, unknown>[]) {
    // Parse errors are written synchronously, so response order is not guaranteed; match by shape.
    expect(responses).toHaveLength(7);
    const code = (r: Record<string, unknown>) => (r.error as { code: number } | undefined)?.code;
    const invalid = responses.filter((r) => code(r) === -32600);
    expect(invalid).toHaveLength(5);
    for (const r of invalid) {
      expect(r.id).toBeNull();
    }
    expect(responses.filter((r) => code(r) === -32700)).toHaveLength(1);
    expect(responses).toContainEqual({ jsonrpc: "2.0", id: 1, result: {} });
  }

  test("serveMcpOverStdio replies -32600 for non-objects, stays alive, answers ping", async () => {
    check(await runStdio((i, o) => serveMcpOverStdio(client, i, o), input));
  });

  test("servePublisherMcpOverStdio replies -32600 for non-objects, stays alive, answers ping", async () => {
    check(await runStdio((i, o) => servePublisherMcpOverStdio({}, i, o), input));
  });

  test("unexpected handler throw yields -32603 and the server keeps serving", async () => {
    const throwing: ReadOnlyStreamClient = {
      ...client,
      getStatus: () => {
        throw new Error("boom");
      },
    };
    const lines =
      '{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"peek_status","arguments":{}}}\n' +
      '{"jsonrpc":"2.0","id":2,"method":"ping"}\n';
    const responses = await runStdio((i, o) => serveMcpOverStdio(throwing, i, o), lines);
    expect(responses.at(-1)).toEqual({ jsonrpc: "2.0", id: 2, result: {} });
    const first = responses[0] as { id: unknown; error?: { code: number }; result?: unknown };
    // Either the handler converts the failure itself, or the stdio guard returns -32603; never a crash.
    expect(first.error?.code === -32603 || first.result !== undefined).toBe(true);
  });
});

describe("MCP JSON-RPC hardening: bounded chunked stdio frame limits", () => {
  async function runChunkedStdio(
    serve: (input: PassThrough, output: PassThrough) => { close: () => void },
    chunks: Array<string | Buffer>,
    options?: { endInput?: boolean },
  ): Promise<Record<string, unknown>[]> {
    const input = new PassThrough();
    const output = new PassThrough();
    let buf = "";
    output.on("data", (chunk) => {
      buf += chunk.toString("utf8");
    });
    const handle = serve(input, output);
    try {
      for (const chunk of chunks) {
        input.write(chunk);
        await new Promise((r) => setTimeout(r, 5));
      }
      if (options?.endInput) {
        input.end();
      }
      await new Promise((r) => setTimeout(r, 60));
    } finally {
      handle.close();
    }
    return buf
      .split("\n")
      .filter(Boolean)
      .map((l) => JSON.parse(l) as Record<string, unknown>);
  }

  for (const [label, serve] of [
    ["serveMcpOverStdio", (i: PassThrough, o: PassThrough) => serveMcpOverStdio(client, i, o)],
    ["servePublisherMcpOverStdio", (i: PassThrough, o: PassThrough) => servePublisherMcpOverStdio({}, i, o)],
  ] as const) {
    test(`${label} rejects oversized frame split across multiple chunks before newline and recovers on next frame`, async () => {
      const input = new PassThrough();
      const output = new PassThrough();
      let buf = "";
      output.on("data", (chunk) => {
        buf += chunk.toString("utf8");
      });
      const handle = serve(input, output);
      try {
        // Send > MAX_MCP_STDIO_REQUEST_BYTES across multiple 64 KiB chunks WITHOUT any newline.
        const chunkSize = 64 * 1024;
        const prefix = '{"jsonrpc":"2.0","id":99,"method":"ping","params":{"pad":"';
        input.write(prefix);
        const chunksNeeded = Math.ceil((MAX_MCP_STDIO_REQUEST_BYTES + chunkSize) / chunkSize);
        for (let i = 0; i < chunksNeeded; i += 1) {
          input.write(Buffer.alloc(chunkSize, 0x61));
        }
        await new Promise((r) => setTimeout(r, 30));

        // Even before '\n' arrives, the server must reject the oversized frame once without waiting for EOF/newline.
        const midResponses = buf
          .split("\n")
          .filter(Boolean)
          .map((l) => JSON.parse(l) as Record<string, unknown>);
        expect(midResponses).toHaveLength(1);
        expect(midResponses[0]).toEqual({
          jsonrpc: "2.0",
          id: null,
          error: {
            code: -32600,
            message: `Request frame exceeded ${MAX_MCP_STDIO_REQUEST_BYTES} byte limit`,
          },
        });

        // Additional oversized chunks for the same unterminated line are discarded silently (no duplicate error).
        input.write(Buffer.alloc(chunkSize, 0x62));
        input.write(Buffer.alloc(chunkSize, 0x63));
        await new Promise((r) => setTimeout(r, 20));
        expect(buf.split("\n").filter(Boolean)).toHaveLength(1);

        // Terminate the discarded oversized frame and send a valid ping on the next line.
        input.write('"}}\n{"jsonrpc":"2.0","id":7,"method":"ping"}\n');
        await new Promise((r) => setTimeout(r, 60));

        const allResponses = buf
          .split("\n")
          .filter(Boolean)
          .map((l) => JSON.parse(l) as Record<string, unknown>);
        expect(allResponses).toHaveLength(2);
        expect(allResponses[1]).toEqual({ jsonrpc: "2.0", id: 7, result: {} });
      } finally {
        handle.close();
      }
    });

    test(`${label} handles exact-limit frames, +1 byte chunked overflow, and split multi-byte UTF-8`, async () => {
      // 1. Frame of exact MAX_MCP_STDIO_REQUEST_BYTES bytes (with spaces padding) succeeds.
      const pingJson = '{"jsonrpc":"2.0","id":1,"method":"ping"}';
      const exactPad = " ".repeat(MAX_MCP_STDIO_REQUEST_BYTES - Buffer.byteLength(pingJson, "utf8"));
      const exactFrame = `${pingJson}${exactPad}\n`;
      const half = Math.floor(exactFrame.length / 2);

      // 2. Frame of MAX_MCP_STDIO_REQUEST_BYTES + 1 bytes split across two chunks fails with -32600.
      const overChunk1 = Buffer.alloc(Math.floor(MAX_MCP_STDIO_REQUEST_BYTES / 2), 0x78);
      const overChunk2 = Buffer.concat([
        Buffer.alloc(MAX_MCP_STDIO_REQUEST_BYTES - overChunk1.length + 1, 0x79),
        Buffer.from("\n", "utf8"),
      ]);

      // 3. Valid JSON frame containing a 3-byte UTF-8 character split mid-sequence across two chunks.
      const utf8Frame = Buffer.from('{"jsonrpc":"2.0","id":"テスト","method":"ping"}\n', "utf8");
      const splitPoint = utf8Frame.indexOf(0xe3) + 1;

      const responses = await runChunkedStdio(serve, [
        exactFrame.slice(0, half),
        exactFrame.slice(half),
        overChunk1,
        overChunk2,
        utf8Frame.subarray(0, splitPoint),
        utf8Frame.subarray(splitPoint),
      ]);

      expect(responses).toEqual([
        { jsonrpc: "2.0", id: 1, result: {} },
        {
          jsonrpc: "2.0",
          id: null,
          error: {
            code: -32600,
            message: `Request frame exceeded ${MAX_MCP_STDIO_REQUEST_BYTES} byte limit`,
          },
        },
        { jsonrpc: "2.0", id: "テスト", result: {} },
      ]);
    });

    test(`${label} accepts exact-limit CRLF frames (single-chunk and split) and rejects non-LF bytes after trailing CR`, async () => {
      const makeExactPayload = (id: number): string => {
        const json = `{"jsonrpc":"2.0","id":${id},"method":"ping"}`;
        const pad = " ".repeat(MAX_MCP_STDIO_REQUEST_BYTES - Buffer.byteLength(json, "utf8"));
        return `${json}${pad}`;
      };
      const oversizedError = {
        jsonrpc: "2.0",
        id: null,
        error: {
          code: -32600,
          message: `Request frame exceeded ${MAX_MCP_STDIO_REQUEST_BYTES} byte limit`,
        },
      };

      // 1. Exact-limit payload + \r\n in one chunk succeeds.
      const singleChunkCrlf = `${makeExactPayload(10)}\r\n`;
      // 2. Exact-limit payload + \r at end of chunk 1 and \n at start of chunk 2 succeeds.
      const splitCrlfChunk1 = `${makeExactPayload(11)}\r`;
      const splitCrlfChunk2 = "\n";
      // 3. Exact-limit payload, then \r, then \n across 3 chunks succeeds.
      const threeChunkPayload = makeExactPayload(12);
      // 4. Exact-limit payload + \r followed by x\n (single chunk and split) is rejected with -32600.
      const crThenXSingle = `${makeExactPayload(13)}\rx\n`;
      const crThenXSplit1 = `${makeExactPayload(14)}\r`;
      const crThenXSplit2 = "x\n";
      // 5. Exact-limit payload + \r\r\n (single chunk and split) is rejected with -32600.
      const crCrLfSingle = `${makeExactPayload(15)}\r\r\n`;
      const crCrLfSplit1 = `${makeExactPayload(16)}\r`;
      const crCrLfSplit2 = "\r\n";
      // 6. Subsequent valid frame still succeeds after rejections.
      const followUp = '{"jsonrpc":"2.0","id":17,"method":"ping"}\r\n';

      const responses = await runChunkedStdio(serve, [
        singleChunkCrlf,
        splitCrlfChunk1,
        splitCrlfChunk2,
        threeChunkPayload,
        "\r",
        "\n",
        crThenXSingle,
        crThenXSplit1,
        crThenXSplit2,
        crCrLfSingle,
        crCrLfSplit1,
        crCrLfSplit2,
        followUp,
      ]);

      expect(responses).toEqual([
        { jsonrpc: "2.0", id: 10, result: {} },
        { jsonrpc: "2.0", id: 11, result: {} },
        { jsonrpc: "2.0", id: 12, result: {} },
        oversizedError,
        oversizedError,
        oversizedError,
        oversizedError,
        { jsonrpc: "2.0", id: 17, result: {} },
      ]);

      // 7. Exact-limit payload + dangling \r at EOF (never followed by \n) is rejected with -32600.
      const eofResponses = await runChunkedStdio(serve, [`${makeExactPayload(18)}\r`], { endInput: true });
      expect(eofResponses).toEqual([oversizedError]);
    });
  }
});

describe("MCP JSON-RPC hardening: bounded stdio concurrency and output backpressure", () => {
  const waitTick = (ms = 15) => new Promise((r) => setTimeout(r, ms));

  async function waitUntil(predicate: () => boolean, timeoutMs = 2_000): Promise<void> {
    const deadline = Date.now() + timeoutMs;
    while (!predicate()) {
      if (Date.now() > deadline) {
        throw new Error("Timed out waiting for condition");
      }
      await waitTick(5);
    }
  }

  test("serveMcpOverStdio bounds in-flight concurrency, pauses stdin, and preserves EOF tail line", async () => {
    let activeInFlight = 0;
    let maxObservedInFlight = 0;
    const pendingResolvers: Array<() => void> = [];

    const slowClient: ReadOnlyStreamClient = {
      getStatus: () =>
        new Promise((resolve) => {
          activeInFlight += 1;
          if (activeInFlight > maxObservedInFlight) {
            maxObservedInFlight = activeInFlight;
          }
          pendingResolvers.push(() => {
            activeInFlight -= 1;
            resolve({
              streamId: "stream-bound",
              publisher: { kind: "codex" },
              state: "active",
              admissionMode: "auto",
              disclosure: {
                level: "activity_only",
                includeRawStdout: false,
                includeRawFileContent: false,
                includeSubagentLogs: false,
                attachmentPolicy: "summary_only",
                redactPii: true,
              },
              allowedGuestViews: ["activity_only"],
              createdAt: 1_700_000_000_000,
              expiresAt: 1_700_003_600_000,
              remainingMs: 3_600_000,
              viewerCount: 0,
              pendingKnockCount: 0,
              activeFiles: [],
              subagents: [],
              latestSeq: 0,
            });
          });
        }),
      getRecentEvents: () => [],
      getDiffSummary: () => [],
      searchEvents: () => [],
    };

    const totalRequests = MAX_MCP_STDIO_IN_FLIGHT_REQUESTS * 2 + 5;
    const input = new PassThrough();
    const output = new PassThrough();
    let outBuf = "";
    output.on("data", (chunk) => {
      outBuf += chunk.toString("utf8");
    });

    const handle = serveMcpOverStdio(slowClient, input, output);
    try {
      // Send all requests in a single chunk, omitting the final trailing newline to verify EOF tail preservation.
      const lines = Array.from({ length: totalRequests }, (_, idx) =>
        JSON.stringify({
          jsonrpc: "2.0",
          id: idx + 1,
          method: "tools/call",
          params: { name: "peek_status", arguments: {} },
        }),
      );
      input.write(lines.join("\n"));
      input.end();

      await waitUntil(() => pendingResolvers.length === MAX_MCP_STDIO_IN_FLIGHT_REQUESTS);
      await waitTick(25);
      expect(activeInFlight).toBe(MAX_MCP_STDIO_IN_FLIGHT_REQUESTS);
      expect(maxObservedInFlight).toBe(MAX_MCP_STDIO_IN_FLIGHT_REQUESTS);
      expect(input.isPaused()).toBe(true);

      // Release one request at a time initially and verify concurrency stays strictly bounded.
      const first = pendingResolvers.shift()!;
      first();
      await waitUntil(() => pendingResolvers.length === MAX_MCP_STDIO_IN_FLIGHT_REQUESTS);
      expect(maxObservedInFlight).toBe(MAX_MCP_STDIO_IN_FLIGHT_REQUESTS);

      // Drain the remaining requests in waves.
      while (pendingResolvers.length > 0 || outBuf.split("\n").filter(Boolean).length < totalRequests) {
        const batch = pendingResolvers.splice(0, pendingResolvers.length);
        for (const release of batch) {
          release();
        }
        await waitTick(10);
      }

      const responses = outBuf
        .split("\n")
        .filter(Boolean)
        .map((line) => JSON.parse(line) as { id: number; result?: { isError?: boolean } });
      expect(responses).toHaveLength(totalRequests);
      expect(maxObservedInFlight).toBe(MAX_MCP_STDIO_IN_FLIGHT_REQUESTS);
      const seenIds = new Set(responses.map((r) => r.id));
      for (let id = 1; id <= totalRequests; id += 1) {
        expect(seenIds.has(id)).toBe(true);
      }
      for (const resp of responses) {
        expect(resp.result?.isError).toBe(false);
      }
    } finally {
      handle.close();
    }
  });

  test("servePublisherMcpOverStdio bounds in-flight concurrency, pauses stdin, and preserves EOF tail line", async () => {
    let activeInFlight = 0;
    let maxObservedInFlight = 0;
    const pendingResolvers: Array<() => void> = [];

    const sidecar = Bun.serve({
      hostname: "127.0.0.1",
      port: 0,
      fetch: () =>
        new Promise<Response>((resolve) => {
          activeInFlight += 1;
          if (activeInFlight > maxObservedInFlight) {
            maxObservedInFlight = activeInFlight;
          }
          pendingResolvers.push(() => {
            activeInFlight -= 1;
            resolve(
              Response.json({
                status: {
                  streamId: "pub-bound",
                  state: "active",
                  admissionMode: "auto",
                  disclosure: { level: "activity_only" },
                  viewerCount: 0,
                  pendingKnockCount: 0,
                  remainingMs: 60_000,
                },
              }),
            );
          });
        }),
    });

    const totalRequests = MAX_MCP_STDIO_IN_FLIGHT_REQUESTS * 2 + 3;
    const input = new PassThrough();
    const output = new PassThrough();
    let outBuf = "";
    output.on("data", (chunk) => {
      outBuf += chunk.toString("utf8");
    });

    const handle = servePublisherMcpOverStdio(
      {
        localUrl: `http://127.0.0.1:${sidecar.port}`,
        hostToken: "synth_host_token_bound",
        env: {},
      },
      input,
      output,
    );
    try {
      const lines = Array.from({ length: totalRequests }, (_, idx) =>
        JSON.stringify({
          jsonrpc: "2.0",
          id: idx + 1,
          method: "tools/call",
          params: { name: "peek_publish_status", arguments: {} },
        }),
      );
      input.write(lines.join("\n"));
      input.end();

      await waitUntil(() => pendingResolvers.length === MAX_MCP_STDIO_IN_FLIGHT_REQUESTS);
      await waitTick(25);
      expect(activeInFlight).toBe(MAX_MCP_STDIO_IN_FLIGHT_REQUESTS);
      expect(maxObservedInFlight).toBe(MAX_MCP_STDIO_IN_FLIGHT_REQUESTS);
      expect(input.isPaused()).toBe(true);

      // Drain requests and verify every response completes without exceeding the bound.
      while (pendingResolvers.length > 0 || outBuf.split("\n").filter(Boolean).length < totalRequests) {
        const batch = pendingResolvers.splice(0, pendingResolvers.length);
        for (const release of batch) {
          release();
        }
        await waitTick(10);
      }

      const responses = outBuf
        .split("\n")
        .filter(Boolean)
        .map((line) => JSON.parse(line) as { id: number; result?: { isError?: boolean } });
      expect(responses).toHaveLength(totalRequests);
      expect(maxObservedInFlight).toBe(MAX_MCP_STDIO_IN_FLIGHT_REQUESTS);
      const seenIds = new Set(responses.map((r) => r.id));
      for (let id = 1; id <= totalRequests; id += 1) {
        expect(seenIds.has(id)).toBe(true);
      }
      for (const resp of responses) {
        expect(resp.result?.isError).toBe(false);
      }
    } finally {
      handle.close();
      sidecar.stop(true);
    }
  });

  for (const [label, startServer] of [
    [
      "serveMcpOverStdio",
      (i: PassThrough, o: Writable) => serveMcpOverStdio(client, i, o),
    ],
    [
      "servePublisherMcpOverStdio",
      (i: PassThrough, o: Writable) => servePublisherMcpOverStdio({ env: {} }, i, o),
    ],
  ] as const) {
    test(`${label} respects output.write() === false backpressure and resumes only after drain`, async () => {
      const input = new PassThrough();
      const writtenFrames: string[] = [];
      const pendingWriteCallbacks: Array<() => void> = [];
      let writeCalls = 0;

      // highWaterMark: 1 guarantees every frame returns false from output.write() until its callback fires + drain emits.
      const slowOutput = new Writable({
        highWaterMark: 1,
        write(chunk, _encoding, callback) {
          writtenFrames.push(Buffer.isBuffer(chunk) ? chunk.toString("utf8") : String(chunk));
          pendingWriteCallbacks.push(() => callback());
        },
      });
      const origWrite = slowOutput.write.bind(slowOutput);
      slowOutput.write = ((...args: Parameters<Writable["write"]>) => {
        writeCalls += 1;
        return origWrite(...args);
      }) as Writable["write"];

      const totalRequests = 24;
      const handle = startServer(input, slowOutput);
      try {
        const lines = Array.from({ length: totalRequests }, (_, idx) =>
          idx === 0
            ? "not-valid-json"
            : JSON.stringify({ jsonrpc: "2.0", id: idx, method: "ping" }),
        );
        input.write(`${lines.join("\n")}\n`);
        input.end();

        await waitUntil(() => writeCalls >= 1);
        await waitTick(30);

        // First synchronous parse-error write returned false -> reader paused immediately mid-chunk;
        // no further output.write() calls may happen while waiting for drain.
        expect(writeCalls).toBe(1);
        expect(pendingWriteCallbacks).toHaveLength(1);
        expect(input.isPaused()).toBe(true);

        // Release drain one frame at a time and verify writes never outrun drain.
        let drained = 0;
        while (writtenFrames.length < totalRequests || pendingWriteCallbacks.length > 0) {
          const cb = pendingWriteCallbacks.shift();
          if (cb) {
            drained += 1;
            cb();
            await waitTick(8);
            // At most one new write is accepted per drain cycle before output.write() returns false again.
            expect(writeCalls).toBeLessThanOrEqual(drained + 1);
          } else {
            await waitTick(8);
          }
        }

        const parsed = writtenFrames
          .join("")
          .split("\n")
          .filter(Boolean)
          .map((line) => JSON.parse(line) as { id: number | null; error?: { code: number }; result?: unknown });
        expect(parsed).toHaveLength(totalRequests);
        expect(parsed[0]).toEqual({
          jsonrpc: "2.0",
          id: null,
          error: { code: -32700, message: "Parse error" },
        });
        const seenPingIds = new Set(parsed.slice(1).map((r) => r.id));
        for (let id = 1; id < totalRequests; id += 1) {
          expect(seenPingIds.has(id)).toBe(true);
        }
      } finally {
        handle.close();
        expect(slowOutput.listenerCount("drain")).toBe(0);
      }
    });

    test(`${label} cleans up drain listeners and drops late writes on close()`, async () => {
      const input = new PassThrough();
      let writeCalls = 0;
      const pendingCbs: Array<() => void> = [];
      const slowOutput = new Writable({
        highWaterMark: 1,
        write(_chunk, _enc, cb) {
          pendingCbs.push(() => cb());
        },
      });
      const origWrite = slowOutput.write.bind(slowOutput);
      slowOutput.write = ((...args: Parameters<Writable["write"]>) => {
        writeCalls += 1;
        return origWrite(...args);
      }) as Writable["write"];

      const handle = startServer(input, slowOutput);
      input.write(
        'not-json\n{"jsonrpc":"2.0","id":1,"method":"ping"}\n{"jsonrpc":"2.0","id":2,"method":"ping"}\n',
      );
      await waitUntil(() => writeCalls === 1);
      expect(slowOutput.listenerCount("drain")).toBe(1);

      handle.close();
      expect(slowOutput.listenerCount("drain")).toBe(0);
      expect(input.listenerCount("data")).toBe(0);

      // Draining after close must not resume reading or write buffered lines.
      for (const cb of pendingCbs.splice(0)) {
        cb();
      }
      await waitTick(25);
      expect(writeCalls).toBe(1);
    });
  }

  test("serveMcpOverStdio keeps input paused when in-flight requests drain into a backpressured output", async () => {
    const resolvers: Array<() => void> = [];
    const startedIds: number[] = [];
    let callIdx = 0;
    const deferredClient: ReadOnlyStreamClient = {
      getStatus: () =>
        new Promise((resolve) => {
          callIdx += 1;
          startedIds.push(callIdx);
          resolvers.push(() =>
            resolve({
              streamId: "stream-combo",
              publisher: { kind: "codex" },
              state: "active",
              admissionMode: "auto",
              disclosure: {
                level: "activity_only",
                includeRawStdout: false,
                includeRawFileContent: false,
                includeSubagentLogs: false,
                attachmentPolicy: "summary_only",
                redactPii: true,
              },
              allowedGuestViews: ["activity_only"],
              createdAt: 1_700_000_000_000,
              expiresAt: 1_700_003_600_000,
              remainingMs: 3_600_000,
              viewerCount: 0,
              pendingKnockCount: 0,
              activeFiles: [],
              subagents: [],
              latestSeq: 0,
            }),
          );
        }),
      getRecentEvents: () => [],
      getDiffSummary: () => [],
      searchEvents: () => [],
    };

    const input = new PassThrough();
    const writtenFrames: string[] = [];
    const pendingWriteCbs: Array<() => void> = [];
    let writeCalls = 0;
    const slowOutput = new Writable({
      highWaterMark: 1,
      write(chunk, _enc, cb) {
        writtenFrames.push(Buffer.isBuffer(chunk) ? chunk.toString("utf8") : String(chunk));
        pendingWriteCbs.push(() => cb());
      },
    });
    const origWrite = slowOutput.write.bind(slowOutput);
    slowOutput.write = ((...args: Parameters<Writable["write"]>) => {
      writeCalls += 1;
      return origWrite(...args);
    }) as Writable["write"];

    const total = MAX_MCP_STDIO_IN_FLIGHT_REQUESTS + 6;
    const handle = serveMcpOverStdio(deferredClient, input, slowOutput);
    try {
      const lines = Array.from({ length: total }, (_, idx) =>
        JSON.stringify({
          jsonrpc: "2.0",
          id: idx + 1,
          method: "tools/call",
          params: { name: "peek_status", arguments: {} },
        }),
      );
      input.write(`${lines.join("\n")}\n`);
      input.end();

      // Wait until the first batch of MAX_MCP_STDIO_IN_FLIGHT_REQUESTS is in flight.
      await waitUntil(() => resolvers.length === MAX_MCP_STDIO_IN_FLIGHT_REQUESTS);
      expect(input.isPaused()).toBe(true);

      // Resolve ALL 16 in-flight requests while output is stalled; only 1 write may hit output.write(),
      // and no 17th request may start even though inFlight has dropped to 0!
      for (const release of resolvers.splice(0)) {
        release();
      }
      await waitTick(30);
      expect(writeCalls).toBe(1);
      expect(startedIds).toHaveLength(MAX_MCP_STDIO_IN_FLIGHT_REQUESTS);
      expect(input.isPaused()).toBe(true);

      // Drain writes and resolve any newly started requests until all responses are written.
      while (writtenFrames.length < total || pendingWriteCbs.length > 0 || resolvers.length > 0) {
        const cb = pendingWriteCbs.shift();
        if (cb) {
          cb();
        }
        for (const release of resolvers.splice(0)) {
          release();
        }
        await waitTick(8);
      }

      const parsed = writtenFrames
        .join("")
        .split("\n")
        .filter(Boolean)
        .map((line) => JSON.parse(line) as { id: number; result?: { isError?: boolean } });
      expect(parsed).toHaveLength(total);
      expect(new Set(parsed.map((r) => r.id)).size).toBe(total);
      for (const resp of parsed) {
        expect(resp.result?.isError).toBe(false);
      }
    } finally {
      handle.close();
    }
  });
});

describe("MCP JSON-RPC hardening: async output errors, fallback error IDs, and EOF cleanup", () => {
  const waitTick = (ms = 15) => new Promise((r) => setTimeout(r, ms));

  async function waitUntil(predicate: () => boolean, timeoutMs = 2_000): Promise<void> {
    const deadline = Date.now() + timeoutMs;
    while (!predicate()) {
      if (Date.now() > deadline) {
        throw new Error("Timed out waiting for condition");
      }
      await waitTick(5);
    }
  }

  for (const [label, startServer] of [
    [
      "serveMcpOverStdio",
      (i: PassThrough, o: Writable, opts?: StdioJsonRpcServerOptions) =>
        serveMcpOverStdio(client, i, o, opts),
    ],
    [
      "servePublisherMcpOverStdio",
      (i: PassThrough, o: Writable, opts?: StdioJsonRpcServerOptions) =>
        servePublisherMcpOverStdio({ env: {} }, i, o, opts),
    ],
  ] as const) {
    test(`${label} handles async output write error without crashing, detaches reader, and discards pending writes`, async () => {
      const input = new PassThrough();
      let writeCalls = 0;
      const pendingWriteCallbacks: Array<(err?: Error | null) => void> = [];

      const failingOutput = new Writable({
        highWaterMark: 1,
        write(_chunk, _enc, cb) {
          pendingWriteCallbacks.push(cb);
        },
      });
      const origWrite = failingOutput.write.bind(failingOutput);
      failingOutput.write = ((...args: Parameters<Writable["write"]>) => {
        writeCalls += 1;
        return origWrite(...args);
      }) as Writable["write"];

      // Attach server without any external error listener on failingOutput; an unhandled
      // error event would crash the process / fail the test.
      startServer(input, failingOutput);
      expect(failingOutput.listenerCount("error")).toBe(1);

      input.write(
        '{"jsonrpc":"2.0","id":1,"method":"ping"}\n' +
          '{"jsonrpc":"2.0","id":2,"method":"ping"}\n' +
          '{"jsonrpc":"2.0","id":3,"method":"ping"}\n',
      );
      await waitUntil(() => pendingWriteCallbacks.length === 1);
      // Let additional responses queue in pendingWrites behind the stalled write.
      await waitTick(25);
      expect(writeCalls).toBe(1);

      // Fail the write callback asynchronously, which emits 'error' on failingOutput.
      const failWrite = pendingWriteCallbacks.shift()!;
      failWrite(new Error("synthetic broken pipe"));

      await waitUntil(
        () =>
          input.listenerCount("data") === 0 &&
          input.listenerCount("end") === 0 &&
          failingOutput.listenerCount("error") === 0 &&
          failingOutput.listenerCount("close") === 0 &&
          failingOutput.listenerCount("drain") === 0,
      );

      // Pending writes were discarded and subsequent input produces no further writes.
      input.write('{"jsonrpc":"2.0","id":4,"method":"ping"}\n');
      await waitTick(30);
      expect(writeCalls).toBe(1);
    });

    test(`${label} handles delayed async output error even after input EOF without premature listener removal`, async () => {
      const input = new PassThrough();
      const failingOutput = new Writable({
        // Default highWaterMark ensures write() returns true while _write fails asynchronously later.
        write(_chunk, _enc, cb) {
          setTimeout(() => cb(new Error("synthetic delayed EPIPE")), 15);
        },
      });

      startServer(input, failingOutput);
      input.write('{"jsonrpc":"2.0","id":1,"method":"ping"}');
      input.end();

      await waitUntil(
        () =>
          input.listenerCount("data") === 0 &&
          input.listenerCount("end") === 0 &&
          failingOutput.listenerCount("error") === 0 &&
          failingOutput.listenerCount("close") === 0 &&
          failingOutput.listenerCount("drain") === 0,
      );
    });

    test(`${label} preserves request ID on -32603 response-cap fallback and falls back to null for huge IDs`, async () => {
      const input = new PassThrough();
      const output = new PassThrough();
      let buf = "";
      output.on("data", (chunk) => {
        buf += chunk.toString("utf8");
      });

      const hugeId = "x".repeat(200);
      const handle = startServer(input, output, { maxResponseFrameBytes: 160 });
      try {
        input.write(
          `${JSON.stringify({ jsonrpc: "2.0", id: 42, method: "tools/list" })}\n` +
            `${JSON.stringify({ jsonrpc: "2.0", id: hugeId, method: "tools/list" })}\n` +
            `${JSON.stringify({ jsonrpc: "2.0", id: 43, method: "ping" })}\n`,
        );
        input.end();

        await waitUntil(() => buf.split("\n").filter(Boolean).length === 3);
      } finally {
        handle.close();
      }

      const rawLines = buf.split("\n").filter(Boolean);
      expect(rawLines).toHaveLength(3);
      for (const line of rawLines) {
        expect(Buffer.byteLength(line, "utf8")).toBeLessThanOrEqual(160);
      }
      const parsed = rawLines.map((line) => JSON.parse(line) as Record<string, unknown>);
      expect(parsed).toContainEqual({
        jsonrpc: "2.0",
        id: 42,
        error: { code: -32603, message: "Internal error" },
      });
      expect(parsed).toContainEqual({
        jsonrpc: "2.0",
        id: null,
        error: { code: -32603, message: "Internal error" },
      });
      expect(parsed).toContainEqual({
        jsonrpc: "2.0",
        id: 43,
        result: {},
      });
    });

    test(`${label} auto-detaches all input/output listeners after EOF and final write/drain without close()`, async () => {
      const writtenFrames: string[] = [];
      const pendingCbs: Array<() => void> = [];
      const reusedOutput = new Writable({
        highWaterMark: 1,
        write(chunk, _enc, cb) {
          writtenFrames.push(Buffer.isBuffer(chunk) ? chunk.toString("utf8") : String(chunk));
          pendingCbs.push(() => cb());
        },
      });

      // Run two sequential sessions against the same long-lived output stream without ever calling handle.close().
      for (const reqId of [101, 102]) {
        const input = new PassThrough();
        startServer(input, reusedOutput);

        // Send an unterminated final request (no trailing newline) and end input immediately.
        input.write(JSON.stringify({ jsonrpc: "2.0", id: reqId, method: "ping" }));
        input.end();

        await waitUntil(() => pendingCbs.length === 1);
        expect(reusedOutput.listenerCount("drain")).toBe(1);

        // Complete write + drain; server must automatically detach every listener on input and output.
        pendingCbs.shift()!();

        await waitUntil(
          () =>
            input.listenerCount("data") === 0 &&
            input.listenerCount("end") === 0 &&
            reusedOutput.listenerCount("close") === 0 &&
            reusedOutput.listenerCount("error") === 0 &&
            reusedOutput.listenerCount("drain") === 0,
        );
      }

      const parsed = writtenFrames
        .join("")
        .split("\n")
        .filter(Boolean)
        .map((line) => JSON.parse(line) as Record<string, unknown>);
      expect(parsed).toEqual([
        { jsonrpc: "2.0", id: 101, result: {} },
        { jsonrpc: "2.0", id: 102, result: {} },
      ]);
    });
  }

  test("serveJsonRpcOverStdio preserves validated request ID on handler throw and rejects invalid IDs to null", async () => {
    const input = new PassThrough();
    const output = new PassThrough();
    let buf = "";
    output.on("data", (chunk) => {
      buf += chunk.toString("utf8");
    });

    serveJsonRpcOverStdio(
      async () => {
        throw new Error("synthetic handler failure");
      },
      input,
      output,
      { maxResponseFrameBytes: 160 },
    );

    input.write(
      '{"jsonrpc":"2.0","id":"req-9","method":"ping"}\n' +
        '{"jsonrpc":"2.0","id":{"bad":true},"method":"ping"}\n' +
        '{"jsonrpc":"2.0","method":"notifications/initialized"}',
    );
    input.end();

    await waitUntil(
      () =>
        buf.split("\n").filter(Boolean).length === 2 &&
        input.listenerCount("data") === 0 &&
        input.listenerCount("end") === 0 &&
        output.listenerCount("close") === 0 &&
        output.listenerCount("error") === 0 &&
        output.listenerCount("drain") === 0,
    );

    const parsed = buf
      .split("\n")
      .filter(Boolean)
      .map((line) => JSON.parse(line) as Record<string, unknown>);
    expect(parsed).toContainEqual({
      jsonrpc: "2.0",
      id: "req-9",
      error: { code: -32603, message: "Internal error" },
    });
    expect(parsed).toContainEqual({
      jsonrpc: "2.0",
      id: null,
      error: { code: -32603, message: "Internal error" },
    });
  });

  for (const [label, startServer] of [
    [
      "serveMcpOverStdio",
      (i: PassThrough, o: Writable, opts?: StdioJsonRpcServerOptions) =>
        serveMcpOverStdio(client, i, o, opts),
    ],
    [
      "servePublisherMcpOverStdio",
      (i: PassThrough, o: Writable, opts?: StdioJsonRpcServerOptions) =>
        servePublisherMcpOverStdio({ env: {} }, i, o, opts),
    ],
  ] as const) {
    test(`${label} explicit handle.close() retains output error listener until an in-flight write fails and then detaches cleanly`, async () => {
      const input = new PassThrough();
      let writeCalls = 0;
      const pendingWriteCallbacks: Array<(err?: Error | null) => void> = [];

      const failingOutput = new Writable({
        highWaterMark: 1,
        write(_chunk, _enc, cb) {
          pendingWriteCallbacks.push(cb);
        },
      });
      const origWrite = failingOutput.write.bind(failingOutput);
      failingOutput.write = ((...args: Parameters<Writable["write"]>) => {
        writeCalls += 1;
        return origWrite(...args);
      }) as Writable["write"];

      const handle = startServer(input, failingOutput);
      input.write(
        '{"jsonrpc":"2.0","id":1,"method":"ping"}\n' +
          '{"jsonrpc":"2.0","id":2,"method":"ping"}\n',
      );
      await waitUntil(() => pendingWriteCallbacks.length === 1);
      // Allow the second response to queue behind backpressure.
      await waitTick(25);
      expect(writeCalls).toBe(1);
      expect(failingOutput.listenerCount("drain")).toBe(1);
      expect(failingOutput.listenerCount("error")).toBe(1);

      // Explicitly close BEFORE the in-flight write settles.
      handle.close();

      // Input listeners and drain listener detach immediately, while error listener stays attached
      // because an in-flight write can still emit 'error'.
      expect(input.listenerCount("data")).toBe(0);
      expect(input.listenerCount("end")).toBe(0);
      expect(failingOutput.listenerCount("drain")).toBe(0);
      expect(failingOutput.listenerCount("error")).toBe(1);

      // Trigger the delayed write failure; must NOT throw an uncaught 'error' event and must
      // detach the remaining output listeners cleanly once the error fires.
      pendingWriteCallbacks.shift()!(new Error("synthetic delayed close-race EPIPE"));

      await waitUntil(
        () =>
          failingOutput.listenerCount("error") === 0 &&
          failingOutput.listenerCount("close") === 0 &&
          failingOutput.listenerCount("drain") === 0,
      );
      expect(writeCalls).toBe(1);
    });

    test(`${label} explicit handle.close() detaches retained output error listener once an in-flight write succeeds`, async () => {
      const input = new PassThrough();
      const pendingWriteCallbacks: Array<(err?: Error | null) => void> = [];

      const slowOutput = new Writable({
        highWaterMark: 1,
        write(_chunk, _enc, cb) {
          pendingWriteCallbacks.push(cb);
        },
      });

      const handle = startServer(input, slowOutput);
      input.write('{"jsonrpc":"2.0","id":1,"method":"ping"}\n');
      await waitUntil(() => pendingWriteCallbacks.length === 1);

      handle.close();
      expect(input.listenerCount("data")).toBe(0);
      expect(input.listenerCount("end")).toBe(0);
      expect(slowOutput.listenerCount("drain")).toBe(0);
      expect(slowOutput.listenerCount("error")).toBe(1);

      // Once the in-flight write completes successfully, retained lifecycle listeners detach.
      pendingWriteCallbacks.shift()!(null);
      await waitUntil(
        () =>
          slowOutput.listenerCount("error") === 0 &&
          slowOutput.listenerCount("close") === 0 &&
          slowOutput.listenerCount("drain") === 0,
      );
    });

    test(`${label} explicit handle.close() + output.destroy(err) keeps error listener until queued error fires even if pending write callback succeeds first`, async () => {
      const input = new PassThrough();
      const pendingWriteCallbacks: Array<(err?: Error | null) => void> = [];
      let uncaught: unknown;
      const onUncaught = (err: unknown) => {
        uncaught = err;
      };

      const erroredOutput = new Writable({
        highWaterMark: 1,
        write(_chunk, _enc, cb) {
          pendingWriteCallbacks.push(cb);
        },
      });

      process.on("uncaughtException", onUncaught);
      try {
        const handle = startServer(input, erroredOutput);
        input.write('{"jsonrpc":"2.0","id":1,"method":"ping"}\n');
        await waitUntil(() => pendingWriteCallbacks.length === 1);

        // Close explicitly while the write is still in flight.
        handle.close();
        expect(input.listenerCount("data")).toBe(0);
        expect(input.listenerCount("end")).toBe(0);
        expect(erroredOutput.listenerCount("drain")).toBe(0);
        expect(erroredOutput.listenerCount("error")).toBe(1);

        // Destroy the output with an error (sets output.errored synchronously and queues 'error').
        erroredOutput.destroy(new Error("synthetic destroy-err before write cb"));
        expect(erroredOutput.errored).toBeInstanceOf(Error);

        // Complete the pending write callback with err = null BEFORE the queued 'error' event fires.
        // The error listener MUST stay attached until the queued 'error' event is handled.
        pendingWriteCallbacks.shift()!(null);
        expect(erroredOutput.listenerCount("error")).toBe(1);

        // Allow the queued 'error' and 'close' events to fire; no uncaught error may escape,
        // and all retained lifecycle listeners must detach cleanly afterward.
        await waitUntil(
          () =>
            erroredOutput.listenerCount("error") === 0 &&
            erroredOutput.listenerCount("close") === 0 &&
            erroredOutput.listenerCount("drain") === 0,
        );
        await waitTick(20);
        expect(uncaught).toBeUndefined();
      } finally {
        process.off("uncaughtException", onUncaught);
      }
    });

    test(`${label} rejects too-small or invalid maxResponseFrameBytes explicitly`, () => {
      const invalidCaps = [
        32,
        0,
        -1,
        MIN_MCP_STDIO_RESPONSE_FRAME_BYTES - 1,
        Number.NaN,
        Number.POSITIVE_INFINITY,
        MIN_MCP_STDIO_RESPONSE_FRAME_BYTES + 0.5,
      ];
      for (const cap of invalidCaps) {
        const input = new PassThrough();
        const output = new PassThrough();
        expect(() => startServer(input, output, { maxResponseFrameBytes: cap })).toThrow(RangeError);
        expect(input.listenerCount("data")).toBe(0);
        expect(output.listenerCount("error")).toBe(0);
      }
    });

    test(`${label} enforces maxResponseFrameBytes at minimum cap across parse error, oversized request, fallback, and normal responses`, async () => {
      const input = new PassThrough();
      const rawFrames: string[] = [];
      const output = new Writable({
        write(chunk, _enc, cb) {
          rawFrames.push(Buffer.isBuffer(chunk) ? chunk.toString("utf8") : String(chunk));
          cb();
        },
      });

      const cap = MIN_MCP_STDIO_RESPONSE_FRAME_BYTES;
      const handle = startServer(input, output, {
        maxLineBytes: 256,
        maxResponseFrameBytes: cap,
      });
      try {
        // 1. Parse error (-32700)
        input.write("{bad json\n");
        // 2. Oversized request (-32600)
        input.write(`${"a".repeat(300)}\n`);
        // 3. Oversized normal response whose small ID still fits in -32603 fallback
        input.write(`${JSON.stringify({ jsonrpc: "2.0", id: 7, method: "tools/list" })}\n`);
        // 4. Oversized normal response whose huge ID exceeds cap -> null-ID -32603 fallback
        input.write(
          `${JSON.stringify({ jsonrpc: "2.0", id: "z".repeat(80), method: "tools/list" })}\n`,
        );
        // 5. Normal compact response that fits within cap
        input.write(`${JSON.stringify({ jsonrpc: "2.0", id: 8, method: "ping" })}\n`);
        input.end();

        await waitUntil(() => rawFrames.join("").split("\n").filter(Boolean).length === 5);
      } finally {
        handle.close();
      }

      const frames = rawFrames
        .join("")
        .split("\n")
        .filter(Boolean)
        .map((line) => `${line}\n`);
      expect(frames).toHaveLength(5);
      for (const frame of frames) {
        expect(Buffer.byteLength(frame, "utf8")).toBeLessThanOrEqual(cap);
      }

      const parsed = frames.map((frame) => JSON.parse(frame) as Record<string, unknown>);
      expect(parsed).toContainEqual({
        jsonrpc: "2.0",
        id: null,
        error: { code: -32700, message: "Parse error" },
      });
      expect(parsed).toContainEqual({
        jsonrpc: "2.0",
        id: null,
        error: { code: -32600, message: "Request frame exceeded 256 byte limit" },
      });
      expect(parsed).toContainEqual({
        jsonrpc: "2.0",
        id: 7,
        error: { code: -32603, message: "Internal error" },
      });
      expect(parsed).toContainEqual({
        jsonrpc: "2.0",
        id: null,
        error: { code: -32603, message: "Internal error" },
      });
      expect(parsed).toContainEqual({
        jsonrpc: "2.0",
        id: 8,
        result: {},
      });
    });
  }

  test("serveJsonRpcOverStdio rejects too-small maxResponseFrameBytes and enforces exact frame cap including newline", async () => {
    expect(() =>
      serveJsonRpcOverStdio(
        async () => null,
        new PassThrough(),
        new PassThrough(),
        { maxResponseFrameBytes: 32 },
      ),
    ).toThrow(RangeError);

    const input = new PassThrough();
    const rawFrames: string[] = [];
    const output = new Writable({
      write(chunk, _enc, cb) {
        rawFrames.push(Buffer.isBuffer(chunk) ? chunk.toString("utf8") : String(chunk));
        cb();
      },
    });

    const cap = MIN_MCP_STDIO_RESPONSE_FRAME_BYTES;
    serveJsonRpcOverStdio(
      async (req) => {
        if (req.id === "exact") {
          // Craft a response whose JSON + '\n' is strictly > cap (exact cap + 1 byte) to verify
          // the newline byte is accounted for in maxResponseFrameBytes.
          const base = JSON.stringify({ jsonrpc: "2.0", id: "exact", result: { p: "" } });
          const padLen = cap - Buffer.byteLength(base, "utf8");
          return { jsonrpc: "2.0", id: "exact", result: { p: "x".repeat(padLen) } };
        }
        return { jsonrpc: "2.0", id: req.id ?? null, result: {} };
      },
      input,
      output,
      { maxResponseFrameBytes: cap, maxLineBytes: Number.MAX_SAFE_INTEGER },
    );

    input.write('{"jsonrpc":"2.0","id":"exact","method":"ping"}\n');
    input.write('{"jsonrpc":"2.0","id":"ok","method":"ping"}\n');
    input.end();

    await waitUntil(() => rawFrames.join("").split("\n").filter(Boolean).length === 2);

    const frames = rawFrames
      .join("")
      .split("\n")
      .filter(Boolean)
      .map((line) => `${line}\n`);
    expect(frames).toHaveLength(2);
    for (const frame of frames) {
      expect(Buffer.byteLength(frame, "utf8")).toBeLessThanOrEqual(cap);
    }
    const parsed = frames.map((frame) => JSON.parse(frame) as Record<string, unknown>);
    expect(parsed).toContainEqual({
      jsonrpc: "2.0",
      id: "exact",
      error: { code: -32603, message: "Internal error" },
    });
    expect(parsed).toContainEqual({
      jsonrpc: "2.0",
      id: "ok",
      result: {},
    });
  });
});
