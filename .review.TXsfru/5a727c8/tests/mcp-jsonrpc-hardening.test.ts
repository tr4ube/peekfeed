import { describe, expect, test } from "bun:test";
import { PassThrough } from "node:stream";
import { PeekfeedPublisherMcpServer, servePublisherMcpOverStdio } from "../src/mcp/publisher-server.ts";
import { handleMcpJsonRpcRequest, serveMcpOverStdio, type ReadOnlyStreamClient } from "../src/mcp/server.ts";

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
