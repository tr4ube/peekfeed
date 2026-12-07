import { describe, expect, test } from "bun:test";
import { PassThrough } from "node:stream";
import { PeekfeedPublisherMcpServer, servePublisherMcpOverStdio } from "../src/mcp/publisher-server.ts";
import {
  handleMcpJsonRpcRequest,
  MAX_MCP_STDIO_REQUEST_BYTES,
  serveMcpOverStdio,
  type ReadOnlyStreamClient,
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
