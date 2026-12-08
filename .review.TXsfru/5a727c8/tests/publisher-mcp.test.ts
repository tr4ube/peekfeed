import { describe, expect, test } from "bun:test";
import { mkdirSync, mkdtempSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { resolve } from "node:path";
import { SharedStreamSession } from "../src/core/stream.ts";
import { RemoteHttpStreamClient } from "../src/mcp/server.ts";
import {
  PeekfeedPublisherMcpServer,
  resolveLocalHostConnection,
} from "../src/mcp/publisher-server.ts";
import { publishHostMetadata } from "../src/server/host-meta.ts";
import { PeekfeedSidecarServer } from "../src/server/http.ts";

let rpcId = 0;
async function call(server: PeekfeedPublisherMcpServer, name: string, args: Record<string, unknown> = {}) {
  const resp = await server.handle({
    jsonrpc: "2.0",
    id: ++rpcId,
    method: "tools/call",
    params: { name, arguments: args },
  });
  return resp!.result as {
    isError: boolean;
    content: { type: string; text: string }[];
    structuredContent?: Record<string, unknown>;
  };
}

async function withShare<T>(
  fn: (ctx: {
    dir: string;
    sidecar: PeekfeedSidecarServer;
    session: SharedStreamSession;
    localUrl: string;
    server: PeekfeedPublisherMcpServer;
  }) => Promise<T>,
  envLiterals: string[] = [],
): Promise<T> {
  const dir = mkdtempSync(resolve(tmpdir(), "peekfeed-pub-"));
  const session = new SharedStreamSession({
    title: "Publisher e2e",
    publisher: { kind: "custom" },
    admissionMode: "auto",
    scope: { kind: "session", cutoff: { mode: "all" } },
    envLiterals,
  });
  const sidecar = new PeekfeedSidecarServer({ session });
  const { localUrl } = await sidecar.start();
  const unpublish = publishHostMetadata(
    {
      localUrl,
      hostToken: sidecar.hostToken,
      ingestUrl: `${localUrl}/api/host/ingest`,
      t3IngestUrl: `${localUrl}/api/host/ingest/t3`,
      shareUrl: sidecar.shareUrl,
      startedAt: Date.now(),
    },
    dir,
  );
  try {
    // Isolate from the real environment: only host.json in the temp dir is used.
    const server = new PeekfeedPublisherMcpServer({ workspaceDir: dir, env: {} });
    return await fn({ dir, sidecar, session, localUrl, server });
  } finally {
    unpublish();
    await sidecar.close();
    rmSync(dir, { recursive: true, force: true });
  }
}

async function knockGuest(localUrl: string): Promise<RemoteHttpStreamClient> {
  const res = await fetch(`${localUrl}/api/knock`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ guestName: "Synthetic guest" }),
  });
  const { guestToken } = (await res.json()) as { guestToken: string };
  return new RemoteHttpStreamClient(localUrl, guestToken);
}

describe("publisher MCP protocol", () => {
  test("initialize, ping and tools/list expose exactly the 3 publisher tools", async () => {
    const server = new PeekfeedPublisherMcpServer({ env: {}, workspaceDir: tmpdir() });
    const init = await server.handle({ jsonrpc: "2.0", id: 1, method: "initialize", params: {} });
    expect((init!.result as any).serverInfo.name).toBe("peekfeed-publisher-mcp");
    expect((init!.result as any).capabilities.tools).toBeDefined();
    expect(await server.handle({ jsonrpc: "2.0", method: "notifications/initialized" })).toBeNull();
    expect((await server.handle({ jsonrpc: "2.0", id: 2, method: "ping" }))!.result).toEqual({});
    const list = await server.handle({ jsonrpc: "2.0", id: 3, method: "tools/list" });
    expect((list!.result as any).tools.map((t: any) => t.name)).toEqual([
      "peek_publish_status",
      "peek_set_goal",
      "peek_post_update",
    ]);
    const unknown = await server.handle({
      jsonrpc: "2.0",
      id: 4,
      method: "tools/call",
      params: { name: "nope", arguments: {} },
    });
    expect(unknown!.error?.code).toBe(-32601);
  });
});

describe("publisher MCP credential resolution", () => {
  test("prefers options, then env, then host.json; validates loopback URLs", () => {
    const opts = resolveLocalHostConnection({
      localUrl: "http://localhost:1234/ignored/path",
      hostToken: "tok-a",
      env: { PEEKFEED_HOST_URL: "http://127.0.0.1:9", PEEKFEED_HOST_TOKEN: "tok-b" },
    });
    expect(opts).toEqual({ localUrl: "http://localhost:1234", hostToken: "tok-a" });
    const env = resolveLocalHostConnection({
      env: { PEEKFEED_HOST_URL: "http://[::1]:4321", PEEKFEED_HOST_TOKEN: "tok-b" },
      workspaceDir: tmpdir(),
    });
    expect(env).toEqual({ localUrl: "http://[::1]:4321", hostToken: "tok-b" });
    expect(resolveLocalHostConnection({ env: {}, workspaceDir: resolve(tmpdir(), "does-not-exist-xyz") })).toBeUndefined();

    // Symlinked .peekfeed directory and symlinked host.json must be refused.
    const tmpBase = mkdtempSync(resolve(tmpdir(), "peekfeed-pub-symlink-"));
    try {
      const otherDir = resolve(tmpBase, "other");
      const victimDir = resolve(tmpBase, "victim");
      mkdirSync(resolve(otherDir, ".peekfeed"), { recursive: true });
      mkdirSync(victimDir, { recursive: true });
      writeFileSync(
        resolve(otherDir, ".peekfeed", "host.json"),
        JSON.stringify({ localUrl: "http://127.0.0.1:4444", hostToken: "stolen-token" }),
        { mode: 0o600 },
      );
      symlinkSync(resolve(otherDir, ".peekfeed"), resolve(victimDir, ".peekfeed"));
      expect(resolveLocalHostConnection({ env: {}, workspaceDir: victimDir })).toBeUndefined();

      const fileVictimDir = resolve(tmpBase, "file-victim");
      mkdirSync(resolve(fileVictimDir, ".peekfeed"), { recursive: true });
      symlinkSync(resolve(otherDir, ".peekfeed", "host.json"), resolve(fileVictimDir, ".peekfeed", "host.json"));
      expect(resolveLocalHostConnection({ env: {}, workspaceDir: fileVictimDir })).toBeUndefined();
    } finally {
      rmSync(tmpBase, { recursive: true, force: true });
    }
  });

  test("rejects non-loopback hosts, bad schemes and URL credentials", async () => {
    for (const bad of [
      "https://example.com",
      "http://192.0.2.1:80",
      "http://localhost.evil.example",
      "ftp://127.0.0.1",
      "http://user:pass@127.0.0.1:80",
      "not a url",
    ]) {
      expect(() =>
        resolveLocalHostConnection({ env: { PEEKFEED_HOST_URL: bad, PEEKFEED_HOST_TOKEN: "DUMMY_HOST_TOKEN" } }),
      ).toThrow();
    }
    const server = new PeekfeedPublisherMcpServer({
      env: { PEEKFEED_HOST_URL: "https://example.com", PEEKFEED_HOST_TOKEN: "DUMMY_HOST_TOKEN" },
    });
    for (const [tool, args] of [
      ["peek_publish_status", {}],
      ["peek_set_goal", { goal: "x" }],
      ["peek_post_update", { text: "x" }],
    ] as const) {
      const result = await call(server, tool, args);
      expect(result.isError).toBe(true);
      const text = JSON.stringify(result);
      expect(text).toContain("loopback");
      expect(text).not.toContain("DUMMY_HOST_TOKEN");
    }
  });
});

describe("publisher MCP end-to-end", () => {
  test("status, goal and chat/subagent updates reach an approved guest redacted", async () => {
    const secret = "DUMMY_PUBLISHER_ENV_112233";
    const home = "/home/synthetic-user";
    await withShare(async ({ sidecar, localUrl, server, session }) => {
      const guest = await knockGuest(localUrl);
      const responses: unknown[] = [];

      const status = await call(server, "peek_publish_status");
      responses.push(status);
      expect(status.isError).toBe(false);
      expect(status.structuredContent).toMatchObject({
        active: true,
        shareUrl: localUrl,
        title: "Publisher e2e",
        state: "active",
        admissionMode: "auto",
        viewerCount: 1,
      });
      expect(Object.keys(status.structuredContent!).sort()).toEqual(
        ["active", "admissionMode", "currentGoal", "disclosureLevel", "remainingMs", "shareUrl", "state", "title", "viewerCount"].sort(),
      );

      const goal = await call(server, "peek_set_goal", { goal: `  Ship publisher using ${secret}  ` });
      responses.push(goal);
      expect(goal.isError).toBe(false);
      expect(goal.structuredContent).toMatchObject({ ok: true });

      const chat = await call(server, "peek_post_update", {
        text: `Milestone: edited ${home}/workspace/src/index.ts`,
        speakerName: "Antigravity",
      });
      responses.push(chat);
      expect(chat.isError).toBe(false);

      const human = await call(server, "peek_post_update", { text: "Looks good", role: "human", speakerName: "Sam" });
      responses.push(human);
      expect(human.isError).toBe(false);

      const sub = await call(server, "peek_post_update", {
        text: "Reviewing tests",
        subagentTitle: "Test reviewer",
        subagentStatus: "done",
      });
      responses.push(sub);
      expect(sub.isError).toBe(false);

      session.setDisclosure({ level: "activity_plus_chat" });
      const events = await guest.getRecentEvents();
      const kinds = events.map((e) => e.kind);
      // Guests receive projected kinds (chat / subagent_summary), not raw ones.
      expect(kinds).toEqual(["goal_update", "chat", "chat", "subagent_summary"]);

      const guestPayload = JSON.stringify(events);
      expect(guestPayload).toContain("[REDACTED:ENV]");
      expect(guestPayload).toContain("[REDACTED:HOME]/workspace/src/index.ts");
      expect(guestPayload).toContain("Antigravity");
      expect(guestPayload).toContain("Reviewing tests");
      expect(guestPayload).toContain("Test reviewer");
      expect(guestPayload).not.toContain(secret);
      expect(guestPayload).not.toContain(home);

      const after = await call(server, "peek_publish_status");
      responses.push(after);
      expect((after.structuredContent as any).currentGoal).toContain("[REDACTED:ENV]");

      const everything = JSON.stringify(responses);
      expect(everything).not.toContain(sidecar.hostToken);
      expect(everything).not.toContain(sidecar.hostUiUrl);
      expect(everything).not.toContain("hostToken");
      expect(everything).not.toContain("hostUiUrl");
      expect(everything).not.toContain("/host?token=");
    }, ["DUMMY_PUBLISHER_ENV_112233"]);
  });

  test("validates tool arguments without leaking tokens", async () => {
    await withShare(async ({ sidecar, server, session }) => {
      const bad: [string, Record<string, unknown>][] = [
        ["peek_set_goal", {}],
        ["peek_set_goal", { goal: "   " }],
        ["peek_set_goal", { goal: "x".repeat(501) }],
        ["peek_set_goal", { goal: 42 }],
        ["peek_post_update", { text: "" }],
        ["peek_post_update", { text: "x".repeat(4001) }],
        ["peek_post_update", { text: "hi", role: "system" }],
        ["peek_post_update", { text: "hi", subagentTitle: "t", subagentStatus: "weird" }],
      ];
      for (const [tool, args] of bad) {
        const result = await call(server, tool, args);
        expect(result.isError).toBe(true);
        expect(JSON.stringify(result)).not.toContain(sidecar.hostToken);
      }
      expect(session.getHostPreviewEvents()).toHaveLength(0);
      expect((await call(server, "peek_set_goal", { goal: "x".repeat(500) })).isError).toBe(false);
    });
  });

  test("a wrong host token surfaces a sanitized error", async () => {
    await withShare(async ({ localUrl, sidecar }) => {
      const wrong = "DUMMY_WRONG_TOKEN_445566";
      const server = new PeekfeedPublisherMcpServer({ localUrl, hostToken: wrong, env: {} });
      for (const [tool, args] of [
        ["peek_set_goal", { goal: "g" }],
        ["peek_publish_status", {}],
      ] as const) {
        const result = await call(server, tool, args);
        expect(result.isError).toBe(true);
        const text = JSON.stringify(result);
        expect(text).not.toContain(wrong);
        expect(text).not.toContain(sidecar.hostToken);
      }
    });
  });
});

describe("publisher MCP without an active share", () => {
  test("missing host.json yields a clean inactive status and a clear error", async () => {
    const dir = mkdtempSync(resolve(tmpdir(), "peekfeed-pub-empty-"));
    try {
      const server = new PeekfeedPublisherMcpServer({ workspaceDir: dir, env: {} });
      const status = await call(server, "peek_publish_status");
      expect(status.isError).toBe(false);
      expect(status.structuredContent).toEqual({
        active: false,
        message: "No active peekfeed share found. Start peekfeed first.",
      });
      const goal = await call(server, "peek_set_goal", { goal: "g" });
      expect(goal.isError).toBe(true);
      expect(goal.content[0]!.text).toContain("Start peekfeed first");
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  test("a stopped share (stale host.json, dead sidecar) is reported as inactive, not a crash", async () => {
    const dir = mkdtempSync(resolve(tmpdir(), "peekfeed-pub-stale-"));
    const session = new SharedStreamSession({ title: "Stale", publisher: { kind: "custom" } });
    const sidecar = new PeekfeedSidecarServer({ session });
    const { localUrl } = await sidecar.start();
    publishHostMetadata(
      {
        localUrl,
        hostToken: sidecar.hostToken,
        ingestUrl: `${localUrl}/api/host/ingest`,
        t3IngestUrl: `${localUrl}/api/host/ingest/t3`,
        shareUrl: localUrl,
        startedAt: Date.now(),
      },
      dir,
    );
    await sidecar.close();
    try {
      const server = new PeekfeedPublisherMcpServer({ workspaceDir: dir, env: {} });
      const status = await call(server, "peek_publish_status");
      expect(status.isError).toBe(false);
      expect(status.structuredContent).toMatchObject({ active: false });
      const post = await call(server, "peek_post_update", { text: "hello" });
      expect(post.isError).toBe(true);
      expect(JSON.stringify(post)).not.toContain(sidecar.hostToken);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});
