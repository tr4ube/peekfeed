import { describe, expect, test } from "bun:test";
import {
  chmodSync,
  existsSync,
  lstatSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  realpathSync,
  renameSync,
  rmSync,
  statSync,
  symlinkSync,
  unlinkSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { basename, dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { parsePortFlag } from "../src/cli.ts";
import type { ProjectedStreamEvent, SubagentTrack } from "../src/core/model.ts";
import { MAX_TREE_DEPTH, SubagentTracker } from "../src/core/subagent.ts";
import {
  getCurrentLockProcessIdentity,
  HOST_META_LOCK_FILE,
  parseProcStatStartTicks,
  publishHostMetadata,
  type HostMetadata,
} from "../src/server/host-meta.ts";

const CLI_PATH = fileURLToPath(new URL("../src/cli.ts", import.meta.url));
const HOST_META_MODULE_PATH = fileURLToPath(new URL("../src/server/host-meta.ts", import.meta.url));

function makeTempDir(prefix: string): string {
  return realpathSync.native(mkdtempSync(join(tmpdir(), `peekfeed-${prefix}-`)));
}

function canonicalLockPath(filePath: string): string {
  return resolve(realpathSync.native(dirname(filePath)), basename(filePath));
}

function makeSyntheticLockPayload(
  overrides: {
    pid?: number;
    token?: string;
    createdAt?: number;
    hostname?: string | undefined;
    pidNamespace?: string | undefined;
    bootId?: string | undefined;
    processStartTicks?: string | undefined;
  } = {},
): string {
  const current = getCurrentLockProcessIdentity();
  const payload: Record<string, unknown> = {
    pid: "pid" in overrides ? overrides.pid : current.pid,
    token: overrides.token ?? "synthetic-lock-token",
    createdAt: overrides.createdAt ?? Date.now(),
  };
  const hostname = "hostname" in overrides ? overrides.hostname : current.hostname;
  if (hostname !== undefined) {
    payload.hostname = hostname;
  }
  const pidNamespace = "pidNamespace" in overrides ? overrides.pidNamespace : current.pidNamespace;
  if (pidNamespace !== undefined) {
    payload.pidNamespace = pidNamespace;
  }
  const bootId = "bootId" in overrides ? overrides.bootId : current.bootId;
  if (bootId !== undefined) {
    payload.bootId = bootId;
  }
  const processStartTicks =
    "processStartTicks" in overrides ? overrides.processStartTicks : current.processStartTicks;
  if (processStartTicks !== undefined) {
    payload.processStartTicks = processStartTicks;
  }
  return `${JSON.stringify(payload)}\n`;
}

async function readFirstJsonLine(proc: Bun.Subprocess<"ignore", "pipe", "pipe">): Promise<any> {
  const decoder = new TextDecoder();
  const reader = proc.stdout.getReader();
  let output = "";
  try {
    while (!output.includes("\n")) {
      const { value, done } = await reader.read();
      if (done) {
        const stderrText = await new Response(proc.stderr).text();
        throw new Error(`Process exited before printing startup JSON. stderr=${stderrText}`);
      }
      output += decoder.decode(value, { stream: true });
    }
    return JSON.parse(output.slice(0, output.indexOf("\n")));
  } finally {
    reader.releaseLock();
  }
}

function collectIds(tracks: SubagentTrack[]): string[] {
  const out: string[] = [];
  const stack: SubagentTrack[] = [];
  for (let i = tracks.length - 1; i >= 0; i--) {
    stack.push(tracks[i]!);
  }
  while (stack.length > 0) {
    const node = stack.pop()!;
    out.push(node.childId);
    for (let i = node.children.length - 1; i >= 0; i--) {
      stack.push(node.children[i]!);
    }
  }
  return out;
}

function measureMaxDepth(tracks: SubagentTrack[]): number {
  let maxDepth = 0;
  const stack: Array<{ node: SubagentTrack; depth: number }> = [];
  for (const root of tracks) {
    stack.push({ node: root, depth: 1 });
  }
  while (stack.length > 0) {
    const { node, depth } = stack.pop()!;
    if (depth > maxDepth) {
      maxDepth = depth;
    }
    for (const child of node.children) {
      stack.push({ node: child, depth: depth + 1 });
    }
  }
  return maxDepth;
}

function makeSubagentEvent(opts: {
  seq: number;
  ts: number;
  childId: string;
  parentChildId?: string;
  title?: string;
  status?: "running" | "done" | "failed";
}): ProjectedStreamEvent {
  return {
    seq: opts.seq,
    id: `proj-subagent-${opts.seq}`,
    ts: opts.ts,
    kind: "subagent_summary",
    payload: {
      childId: opts.childId,
      parentEventId: `evt-${opts.seq}`,
      parentChildId: opts.parentChildId,
      title: opts.title ?? `Task ${opts.childId}`,
      status: opts.status ?? "running",
      touchedFiles: [],
      logsHidden: true,
    },
    redactions: { count: 0, categories: [] },
  };
}

describe("parsePortFlag", () => {
  test("accepts undefined and valid integer ports in 0..65535", () => {
    expect(parsePortFlag(undefined)).toBe(0);
    expect(parsePortFlag("0")).toBe(0);
    expect(parsePortFlag("80")).toBe(80);
    expect(parsePortFlag(" 8080 ")).toBe(8080);
    expect(parsePortFlag("65535")).toBe(65535);
  });

  test("rejects NaN, negative, fractional, scientific, hex, empty, and > 65535 ports", () => {
    for (const bad of ["", "   ", "abc", "NaN", "-1", "3.14", "65536", "70000", "1e3", "0x50", "Infinity"]) {
      expect(() => parsePortFlag(bad)).toThrow(/Invalid --port/);
    }
  });
});

describe("CLI --workspace host.json placement, ingest t3 hardening, and --port validation", () => {
  test("peekfeed share --demo --workspace <tempWs> --json writes host.json inside <tempWs>, not cwd, and cleans up on SIGTERM", async () => {
    const cwdDir = makeTempDir("cli-cwd");
    const wsDir = makeTempDir("cli-ws");
    const proc = Bun.spawn(
      [process.execPath, CLI_PATH, "share", "--demo", "--workspace", wsDir, "--json"],
      { cwd: cwdDir, env: {}, stdout: "pipe", stderr: "pipe" },
    );
    try {
      const startup = await readFirstJsonLine(proc);
      const wsHostFile = resolve(wsDir, ".peekfeed/host.json");
      const cwdHostFile = resolve(cwdDir, ".peekfeed/host.json");
      expect(startup.hostMetaPath).toBe(wsHostFile);
      expect(resolve(cwdDir, startup.hostMetaPath)).toBe(wsHostFile);
      expect(existsSync(wsHostFile)).toBe(true);
      expect(existsSync(cwdHostFile)).toBe(false);
      expect(statSync(wsHostFile).mode & 0o777).toBe(0o600);

      const meta = JSON.parse(readFileSync(resolve(cwdDir, startup.hostMetaPath), "utf8"));
      expect(meta.localUrl).toBe(startup.localUrl);
      expect(meta.hostToken).toMatch(/^[0-9a-f]{48}$/);

      proc.kill("SIGTERM");
      expect(await proc.exited).toBe(0);
      expect(existsSync(wsHostFile)).toBe(false);
    } finally {
      proc.kill();
      await proc.exited;
      rmSync(cwdDir, { recursive: true, force: true });
      rmSync(wsDir, { recursive: true, force: true });
    }
  });

  test("peekfeed ingest t3 supports --workspace <tempWs> from a different cwd", async () => {
    const cwdDir = makeTempDir("ingest-cwd");
    const wsDir = makeTempDir("ingest-ws");
    const shareProc = Bun.spawn(
      [
        process.execPath,
        CLI_PATH,
        "share",
        "--agent",
        "t3",
        "--source",
        "ingest",
        "--workspace",
        wsDir,
        "--json",
      ],
      { cwd: cwdDir, env: {}, stdout: "pipe", stderr: "pipe" },
    );
    try {
      const startup = await readFirstJsonLine(shareProc);
      const wsHostFile = resolve(wsDir, ".peekfeed/host.json");
      expect(startup.hostMetaPath).toBe(wsHostFile);
      expect(existsSync(wsHostFile)).toBe(true);
      expect(existsSync(resolve(cwdDir, ".peekfeed/host.json"))).toBe(false);

      const payloadPath = resolve(cwdDir, "page.json");
      writeFileSync(
        payloadPath,
        JSON.stringify({
          thread: { threadId: "thread:ws-test" },
          items: [{ itemId: "item-1", position: 1, type: "user_message", text: "Hello workspace" }],
          hasMore: false,
          nextPosition: 1,
        }),
      );

      const ingestProc = Bun.spawn(
        [process.execPath, CLI_PATH, "ingest", "t3", "--workspace", wsDir, "--file", payloadPath],
        { cwd: cwdDir, env: {}, stdout: "pipe", stderr: "pipe" },
      );
      const stdout = await new Response(ingestProc.stdout).text();
      const exitCode = await ingestProc.exited;
      expect(exitCode).toBe(0);
      expect(JSON.parse(stdout)).toMatchObject({ accepted: 1, skipped: 0 });

      // Passing startup.hostMetaPath directly from caller's original cwd via --host-file must also hit the share.
      const payloadPath2 = resolve(cwdDir, "page2.json");
      writeFileSync(
        payloadPath2,
        JSON.stringify({
          thread: { threadId: "thread:ws-test" },
          items: [
            { itemId: "item-2", position: 2, type: "assistant_message", text: "Via hostMetaPath" },
          ],
          hasMore: false,
          nextPosition: 2,
        }),
      );
      const ingestByHostFile = Bun.spawn(
        [
          process.execPath,
          CLI_PATH,
          "ingest",
          "t3",
          "--host-file",
          startup.hostMetaPath,
          "--file",
          payloadPath2,
        ],
        { cwd: cwdDir, env: {}, stdout: "pipe", stderr: "pipe" },
      );
      const stdout2 = await new Response(ingestByHostFile.stdout).text();
      expect(await ingestByHostFile.exited).toBe(0);
      expect(JSON.parse(stdout2)).toMatchObject({ accepted: 1, skipped: 0 });
    } finally {
      shareProc.kill("SIGTERM");
      await shareProc.exited;
      rmSync(cwdDir, { recursive: true, force: true });
      rmSync(wsDir, { recursive: true, force: true });
    }
  });

  test("peekfeed ingest t3 refuses symlinked .peekfeed directory and symlinked host.json", async () => {
    const baseDir = makeTempDir("ingest-symlink");
    const targetDir = makeTempDir("ingest-target");
    try {
      const dummyMeta = JSON.stringify({
        localUrl: "http://127.0.0.1:19999",
        hostToken: "dummy-token-symlink-test",
        ingestUrl: "http://127.0.0.1:19999/api/host/ingest",
        t3IngestUrl: "http://127.0.0.1:19999/api/host/ingest/t3",
        shareUrl: "http://127.0.0.1:19998",
        startedAt: Date.now(),
      });
      const realHostFile = resolve(targetDir, "host.json");
      writeFileSync(realHostFile, dummyMeta, { mode: 0o600 });

      const payloadPath = resolve(baseDir, "payload.json");
      writeFileSync(payloadPath, JSON.stringify({ thread: { threadId: "t:1" }, items: [] }));

      // Case 1: symlinked .peekfeed directory
      const wsSymDir = resolve(baseDir, "ws-sym-dir");
      mkdirSync(wsSymDir, { recursive: true });
      symlinkSync(targetDir, resolve(wsSymDir, ".peekfeed"));
      const procSymDir = Bun.spawn(
        [process.execPath, CLI_PATH, "ingest", "t3", "--workspace", wsSymDir, "--file", payloadPath],
        { cwd: baseDir, env: {}, stdout: "pipe", stderr: "pipe" },
      );
      expect(await procSymDir.exited).toBe(1);
      expect(await new Response(procSymDir.stderr).text()).toContain("No valid peekfeed host metadata");

      // Case 2: symlinked host.json inside real .peekfeed directory
      const wsSymFile = resolve(baseDir, "ws-sym-file");
      mkdirSync(resolve(wsSymFile, ".peekfeed"), { recursive: true });
      symlinkSync(realHostFile, resolve(wsSymFile, ".peekfeed/host.json"));
      const procSymFile = Bun.spawn(
        [process.execPath, CLI_PATH, "ingest", "t3", "--workspace", wsSymFile, "--file", payloadPath],
        { cwd: baseDir, env: {}, stdout: "pipe", stderr: "pipe" },
      );
      expect(await procSymFile.exited).toBe(1);
      expect(await new Response(procSymFile.stderr).text()).toContain("No valid peekfeed host metadata");

      // Case 3: explicit --host-file pointing to a symlink
      const explicitSym = resolve(baseDir, "link-host.json");
      symlinkSync(realHostFile, explicitSym);
      const procExplicitSym = Bun.spawn(
        [process.execPath, CLI_PATH, "ingest", "t3", "--host-file", explicitSym, "--file", payloadPath],
        { cwd: baseDir, env: {}, stdout: "pipe", stderr: "pipe" },
      );
      expect(await procExplicitSym.exited).toBe(1);
      expect(await new Response(procExplicitSym.stderr).text()).toContain("No valid peekfeed host metadata");
    } finally {
      rmSync(baseDir, { recursive: true, force: true });
      rmSync(targetDir, { recursive: true, force: true });
    }
  });

  test("peekfeed ingest t3 rejects partial env vars and handles non-JSON/malformed responses cleanly", async () => {
    const dir = makeTempDir("ingest-env-nonjson");
    let responseMode: "502-text" | "200-malformed" | "200-empty" = "502-text";
    const fakeServer = Bun.serve({
      hostname: "127.0.0.1",
      port: 0,
      fetch() {
        if (responseMode === "200-malformed") {
          return new Response("<html>not json</html>", {
            status: 200,
            headers: { "Content-Type": "text/html" },
          });
        }
        if (responseMode === "200-empty") {
          return new Response("", {
            status: 200,
            headers: { "Content-Type": "application/json" },
          });
        }
        return new Response("Upstream Gateway Error", {
          status: 502,
          headers: { "Content-Type": "text/plain" },
        });
      },
    });
    try {
      const payloadPath = resolve(dir, "payload.json");
      writeFileSync(payloadPath, JSON.stringify({ thread: { threadId: "t:1" }, items: [] }));

      // Partial env var: only PEEKFEED_HOST_URL set
      const onlyUrl = Bun.spawn(
        [process.execPath, CLI_PATH, "ingest", "t3", "--file", payloadPath],
        {
          cwd: dir,
          env: { PEEKFEED_HOST_URL: `http://127.0.0.1:${fakeServer.port}` },
          stdout: "pipe",
          stderr: "pipe",
        },
      );
      expect(await onlyUrl.exited).toBe(1);
      expect(await new Response(onlyUrl.stderr).text()).toContain("PEEKFEED_HOST_URL");

      // Partial env var: only PEEKFEED_HOST_TOKEN set
      const onlyToken = Bun.spawn(
        [process.execPath, CLI_PATH, "ingest", "t3", "--file", payloadPath],
        {
          cwd: dir,
          env: { PEEKFEED_HOST_TOKEN: "dummy-token-only" },
          stdout: "pipe",
          stderr: "pipe",
        },
      );
      expect(await onlyToken.exited).toBe(1);
      expect(await new Response(onlyToken.stderr).text()).toContain("PEEKFEED_HOST_TOKEN");

      // Non-JSON 502 error response does not crash with SyntaxError and exits non-zero
      responseMode = "502-text";
      const nonJson = Bun.spawn(
        [process.execPath, CLI_PATH, "ingest", "t3", "--file", payloadPath],
        {
          cwd: dir,
          env: {
            PEEKFEED_HOST_URL: `http://127.0.0.1:${fakeServer.port}`,
            PEEKFEED_HOST_TOKEN: "dummy-token-nonjson",
          },
          stdout: "pipe",
          stderr: "pipe",
        },
      );
      const stdout = await new Response(nonJson.stdout).text();
      const stderr = await new Response(nonJson.stderr).text();
      expect(await nonJson.exited).toBe(1);
      expect(stderr).toBe("");
      expect(JSON.parse(stdout)).toEqual({ error: "Upstream Gateway Error" });

      // Malformed JSON on HTTP 200 prints error JSON and exits with non-zero code 1
      responseMode = "200-malformed";
      const malformed200 = Bun.spawn(
        [process.execPath, CLI_PATH, "ingest", "t3", "--file", payloadPath],
        {
          cwd: dir,
          env: {
            PEEKFEED_HOST_URL: `http://127.0.0.1:${fakeServer.port}`,
            PEEKFEED_HOST_TOKEN: "dummy-token-malformed200",
          },
          stdout: "pipe",
          stderr: "pipe",
        },
      );
      const malformedStdout = await new Response(malformed200.stdout).text();
      const malformedStderr = await new Response(malformed200.stderr).text();
      expect(await malformed200.exited).toBe(1);
      expect(malformedStderr).toBe("");
      expect(JSON.parse(malformedStdout)).toEqual({ error: "<html>not json</html>" });

      // Empty body on HTTP 200 prints error JSON and exits with non-zero code 1
      responseMode = "200-empty";
      const empty200 = Bun.spawn(
        [process.execPath, CLI_PATH, "ingest", "t3", "--file", payloadPath],
        {
          cwd: dir,
          env: {
            PEEKFEED_HOST_URL: `http://127.0.0.1:${fakeServer.port}`,
            PEEKFEED_HOST_TOKEN: "dummy-token-empty200",
          },
          stdout: "pipe",
          stderr: "pipe",
        },
      );
      const emptyStdout = await new Response(empty200.stdout).text();
      const emptyStderr = await new Response(empty200.stderr).text();
      expect(await empty200.exited).toBe(1);
      expect(emptyStderr).toBe("");
      expect(JSON.parse(emptyStdout)).toEqual({ error: "HTTP 200" });
    } finally {
      fakeServer.stop(true);
      rmSync(dir, { recursive: true, force: true });
    }
  });

  test("peekfeed ingest t3 preserves env credential precedence and partial-pair rejection even with --host-file or --workspace", async () => {
    const dir = makeTempDir("ingest-env-precedence");
    const wsDir = resolve(dir, "workspace");
    mkdirSync(resolve(wsDir, ".peekfeed"), { recursive: true, mode: 0o700 });
    const envHits: Array<{ auth: string | null; path: string }> = [];
    const fileHits: Array<{ auth: string | null; path: string }> = [];

    const envServer = Bun.serve({
      hostname: "127.0.0.1",
      port: 0,
      fetch(req) {
        envHits.push({
          auth: req.headers.get("authorization"),
          path: new URL(req.url).pathname,
        });
        return new Response(JSON.stringify({ accepted: 1, skipped: 0, destination: "env" }), {
          status: 200,
          headers: { "Content-Type": "application/json" },
        });
      },
    });
    const fileServer = Bun.serve({
      hostname: "127.0.0.1",
      port: 0,
      fetch(req) {
        fileHits.push({
          auth: req.headers.get("authorization"),
          path: new URL(req.url).pathname,
        });
        return new Response(JSON.stringify({ accepted: 1, skipped: 0, destination: "file" }), {
          status: 200,
          headers: { "Content-Type": "application/json" },
        });
      },
    });

    try {
      const fileMeta = JSON.stringify({
        localUrl: `http://127.0.0.1:${fileServer.port}`,
        hostToken: "dummy-file-token",
        ingestUrl: `http://127.0.0.1:${fileServer.port}/api/host/ingest`,
        t3IngestUrl: `http://127.0.0.1:${fileServer.port}/api/host/ingest/t3`,
        shareUrl: `http://127.0.0.1:${fileServer.port}`,
        startedAt: Date.now(),
      });
      const wsHostFile = resolve(wsDir, ".peekfeed/host.json");
      const explicitHostFile = resolve(dir, "explicit-host.json");
      writeFileSync(wsHostFile, `${fileMeta}\n`, { mode: 0o600 });
      writeFileSync(explicitHostFile, `${fileMeta}\n`, { mode: 0o600 });

      const payloadPath = resolve(dir, "payload.json");
      writeFileSync(payloadPath, JSON.stringify({ thread: { threadId: "t:env" }, items: [] }));

      const fullEnv = {
        PEEKFEED_HOST_URL: `http://127.0.0.1:${envServer.port}`,
        PEEKFEED_HOST_TOKEN: "dummy-env-token",
      };

      // (a) Complete env pair takes precedence over --workspace pointing to a distinct destination.
      const envOverWs = Bun.spawn(
        [process.execPath, CLI_PATH, "ingest", "t3", "--workspace", wsDir, "--file", payloadPath],
        { cwd: dir, env: fullEnv, stdout: "pipe", stderr: "pipe" },
      );
      const envOverWsStdout = await new Response(envOverWs.stdout).text();
      expect(await envOverWs.exited).toBe(0);
      expect(JSON.parse(envOverWsStdout)).toMatchObject({ destination: "env" });
      expect(envHits).toHaveLength(1);
      expect(envHits[0]).toEqual({ auth: "Bearer dummy-env-token", path: "/api/host/ingest/t3" });
      expect(fileHits).toHaveLength(0);

      // (a) Complete env pair takes precedence over --host-file pointing to a distinct destination.
      const envOverHostFile = Bun.spawn(
        [
          process.execPath,
          CLI_PATH,
          "ingest",
          "t3",
          "--host-file",
          explicitHostFile,
          "--file",
          payloadPath,
        ],
        { cwd: dir, env: fullEnv, stdout: "pipe", stderr: "pipe" },
      );
      const envOverHostFileStdout = await new Response(envOverHostFile.stdout).text();
      expect(await envOverHostFile.exited).toBe(0);
      expect(JSON.parse(envOverHostFileStdout)).toMatchObject({ destination: "env" });
      expect(envHits).toHaveLength(2);
      expect(envHits[1]).toEqual({ auth: "Bearer dummy-env-token", path: "/api/host/ingest/t3" });
      expect(fileHits).toHaveLength(0);

      // (b) Partial env pairs fail closed WITHOUT falling back to --workspace or --host-file.
      const partialCases: Array<{
        args: string[];
        env: Record<string, string>;
        expectedErr: string;
      }> = [
        {
          args: ["--workspace", wsDir],
          env: { PEEKFEED_HOST_URL: `http://127.0.0.1:${envServer.port}` },
          expectedErr: "PEEKFEED_HOST_URL",
        },
        {
          args: ["--workspace", wsDir],
          env: { PEEKFEED_HOST_TOKEN: "dummy-env-only-token" },
          expectedErr: "PEEKFEED_HOST_TOKEN",
        },
        {
          args: ["--host-file", explicitHostFile],
          env: { PEEKFEED_HOST_URL: `http://127.0.0.1:${envServer.port}` },
          expectedErr: "PEEKFEED_HOST_URL",
        },
        {
          args: ["--host-file", explicitHostFile],
          env: { PEEKFEED_HOST_TOKEN: "dummy-env-only-token" },
          expectedErr: "PEEKFEED_HOST_TOKEN",
        },
      ];

      for (const tc of partialCases) {
        const proc = Bun.spawn(
          [process.execPath, CLI_PATH, "ingest", "t3", ...tc.args, "--file", payloadPath],
          { cwd: dir, env: tc.env, stdout: "pipe", stderr: "pipe" },
        );
        const stderrText = await new Response(proc.stderr).text();
        expect(await proc.exited).toBe(1);
        expect(stderrText).toContain(tc.expectedErr);
      }
      expect(envHits).toHaveLength(2);
      expect(fileHits).toHaveLength(0);
    } finally {
      envServer.stop(true);
      fileServer.stop(true);
      rmSync(dir, { recursive: true, force: true });
    }
  });

  test("CLI rejects invalid --port values in share and picker modes", async () => {
    const dir = makeTempDir("cli-bad-port");
    try {
      for (const badPort of ["abc", "-1", "70000", "3.14"]) {
        const shareProc = Bun.spawn(
          [process.execPath, CLI_PATH, "share", "--demo", "--port", badPort, "--json"],
          { cwd: dir, env: {}, stdout: "pipe", stderr: "pipe" },
        );
        expect(await shareProc.exited).toBe(1);
        expect(await new Response(shareProc.stderr).text()).toContain("Invalid --port");

        const pickerProc = Bun.spawn(
          [process.execPath, CLI_PATH, "--port", badPort, "--json"],
          { cwd: dir, env: {}, stdout: "pipe", stderr: "pipe" },
        );
        expect(await pickerProc.exited).toBe(1);
        expect(await new Response(pickerProc.stderr).text()).toContain("Invalid --port");
      }
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});

describe("publishHostMetadata symlink-safe write and cleanup", () => {
  const sampleMeta = (token: string, port = 41001): HostMetadata => ({
    localUrl: `http://127.0.0.1:${port}`,
    hostToken: token,
    ingestUrl: `http://127.0.0.1:${port}/api/host/ingest`,
    t3IngestUrl: `http://127.0.0.1:${port}/api/host/ingest/t3`,
    shareUrl: `http://127.0.0.1:${port + 1}`,
    startedAt: 1700000000000,
  });

  test("writes mode 0600 file and cleanup removes only matching owned file", () => {
    const dir = makeTempDir("host-meta-basic");
    try {
      const cleanup = publishHostMetadata(sampleMeta("dummy-token-basic"), dir);
      const hostMetaPath = resolve(dir, ".peekfeed/host.json");
      expect(existsSync(hostMetaPath)).toBe(true);
      expect(statSync(hostMetaPath).mode & 0o777).toBe(0o600);
      expect(JSON.parse(readFileSync(hostMetaPath, "utf8")).hostToken).toBe("dummy-token-basic");

      cleanup();
      expect(existsSync(hostMetaPath)).toBe(false);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  test("cleanup refuses to follow or delete a symlink swapped into host.json", () => {
    const dir = makeTempDir("host-meta-symlink");
    const victimDir = makeTempDir("host-meta-victim");
    try {
      const meta = sampleMeta("dummy-token-symlink-swap");
      const cleanup = publishHostMetadata(meta, dir);
      const hostMetaPath = resolve(dir, ".peekfeed/host.json");

      // Create a victim file with the EXACT same JSON payload (including matching hostToken!)
      const victimFile = resolve(victimDir, "precious.json");
      writeFileSync(victimFile, `${JSON.stringify(meta)}\n`, { mode: 0o600 });

      // Swap host.json with a symlink pointing to victimFile
      unlinkSync(hostMetaPath);
      symlinkSync(victimFile, hostMetaPath);

      cleanup();

      // Neither the symlink nor the victim file should be deleted or modified
      expect(lstatSync(hostMetaPath).isSymbolicLink()).toBe(true);
      expect(existsSync(victimFile)).toBe(true);
      expect(JSON.parse(readFileSync(victimFile, "utf8")).hostToken).toBe(meta.hostToken);
    } finally {
      rmSync(dir, { recursive: true, force: true });
      rmSync(victimDir, { recursive: true, force: true });
    }
  });

  test("cleanup refuses to delete a newer share's replaced host.json", () => {
    const dir = makeTempDir("host-meta-replace");
    try {
      const cleanupFirst = publishHostMetadata(sampleMeta("dummy-token-first", 42001), dir);
      const cleanupSecond = publishHostMetadata(sampleMeta("dummy-token-second", 42003), dir);
      const hostMetaPath = resolve(dir, ".peekfeed/host.json");

      cleanupFirst();
      expect(existsSync(hostMetaPath)).toBe(true);
      expect(JSON.parse(readFileSync(hostMetaPath, "utf8")).hostToken).toBe("dummy-token-second");

      cleanupSecond();
      expect(existsSync(hostMetaPath)).toBe(false);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  test("refuses to publish when .peekfeed is a symlink", () => {
    const dir = makeTempDir("host-meta-symdir");
    const targetDir = makeTempDir("host-meta-symdir-target");
    try {
      symlinkSync(targetDir, resolve(dir, ".peekfeed"));
      expect(() => publishHostMetadata(sampleMeta("dummy-token-symdir"), dir)).toThrow(
        /non-directory or symlink/,
      );
      expect(existsSync(resolve(targetDir, "host.json"))).toBe(false);
    } finally {
      rmSync(dir, { recursive: true, force: true });
      rmSync(targetDir, { recursive: true, force: true });
    }
  });

  test("serializes exiting share cleanup and newer share publication under host.lock so newer metadata survives", async () => {
    const dir = makeTempDir("host-meta-lock-race");
    const hostMetaPath = resolve(dir, ".peekfeed/host.json");
    const lockPath = resolve(dir, HOST_META_LOCK_FILE);
    const metaFirst = sampleMeta("dummy-token-exiting-share", 43001);
    const metaSecond = sampleMeta("dummy-token-newer-share", 43003);

    const script = `
      import { publishHostMetadata } from ${JSON.stringify(HOST_META_MODULE_PATH)};
      const cleanup = publishHostMetadata(${JSON.stringify(metaFirst)}, ${JSON.stringify(dir)}, { lockTimeoutMs: 3000 });
      process.stdout.write("PUBLISHED\\n");
      const reader = Bun.stdin.stream().getReader();
      await reader.read();
      cleanup();
      process.stdout.write("CLEANED\\n");
      process.exit(0);
    `;

    const child = Bun.spawn([process.execPath, "-e", script], {
      cwd: dir,
      env: {},
      stdin: "pipe",
      stdout: "pipe",
      stderr: "pipe",
    });

    const decoder = new TextDecoder();
    const stdoutReader = child.stdout.getReader();
    let stdoutBuf = "";
    const waitForLine = async (expected: string) => {
      while (!stdoutBuf.includes(`${expected}\n`)) {
        const { value, done } = await stdoutReader.read();
        if (done) {
          const stderrText = await new Response(child.stderr).text();
          throw new Error(`Child exited before ${expected}. stdout=${stdoutBuf} stderr=${stderrText}`);
        }
        stdoutBuf += decoder.decode(value, { stream: true });
      }
    };

    try {
      await waitForLine("PUBLISHED");
      expect(existsSync(hostMetaPath)).toBe(true);
      expect(existsSync(lockPath)).toBe(false);

      // Hold host.lock as a live process (simulating a newer share in its publish critical section).
      writeFileSync(
        lockPath,
        makeSyntheticLockPayload({ pid: process.pid, token: "live-holder-token" }),
        { mode: 0o600 },
      );

      // Tell the exiting share to start cleanup while the lock is held.
      child.stdin.write("GO\n");
      await child.stdin.end();

      // Wait briefly and confirm the exiting share is blocked by the lock and cannot unlink host.json yet.
      await Bun.sleep(80);
      expect(existsSync(hostMetaPath)).toBe(true);
      expect(JSON.parse(readFileSync(hostMetaPath, "utf8")).hostToken).toBe(metaFirst.hostToken);

      // While still holding the lock, atomically replace host.json with the newer share's metadata,
      // then release the lock so the exiting share proceeds into its critical section.
      const stagedPath = resolve(dir, ".peekfeed/staged-newer.json");
      writeFileSync(stagedPath, `${JSON.stringify(metaSecond)}\n`, { mode: 0o600 });
      renameSync(stagedPath, hostMetaPath);
      unlinkSync(lockPath);

      await waitForLine("CLEANED");
      expect(await child.exited).toBe(0);

      // The exiting share must have observed the newer share's inode/token under the lock and left it intact.
      expect(existsSync(hostMetaPath)).toBe(true);
      expect(JSON.parse(readFileSync(hostMetaPath, "utf8")).hostToken).toBe(metaSecond.hostToken);
      expect(existsSync(lockPath)).toBe(false);

      // Verify publishHostMetadata itself also waits on host.lock and publishes once the holder releases it.
      const metaThird = sampleMeta("dummy-token-third-share", 43005);
      writeFileSync(
        lockPath,
        makeSyntheticLockPayload({ pid: process.pid, token: "publish-wait-holder" }),
        { mode: 0o600 },
      );
      const publishScript = `
        import { publishHostMetadata } from ${JSON.stringify(HOST_META_MODULE_PATH)};
        publishHostMetadata(${JSON.stringify(metaThird)}, ${JSON.stringify(dir)}, { lockTimeoutMs: 3000 });
        process.exit(0);
      `;
      const publishChild = Bun.spawn([process.execPath, "-e", publishScript], {
        cwd: dir,
        env: {},
        stdout: "ignore",
        stderr: "pipe",
      });
      try {
        await Bun.sleep(60);
        // While lock is held, host.json must still hold metaSecond (publication is serialized behind host.lock).
        expect(JSON.parse(readFileSync(hostMetaPath, "utf8")).hostToken).toBe(metaSecond.hostToken);
        unlinkSync(lockPath);
        expect(await publishChild.exited).toBe(0);
        expect(JSON.parse(readFileSync(hostMetaPath, "utf8")).hostToken).toBe(metaThird.hostToken);
        expect(existsSync(lockPath)).toBe(false);
      } finally {
        publishChild.kill();
        await publishChild.exited;
      }
    } finally {
      stdoutReader.releaseLock();
      child.kill();
      await child.exited;
      rmSync(dir, { recursive: true, force: true });
    }
  });

  test("recovers stale dead-PID lockfile, enforces bounded timeout on live lock, and refuses symlinked lockfile", async () => {
    const dir = makeTempDir("host-meta-stale-lock");
    const targetDir = makeTempDir("host-meta-lock-target");
    const hostMetaPath = resolve(dir, ".peekfeed/host.json");
    const lockPath = resolve(dir, HOST_META_LOCK_FILE);
    try {
      mkdirSync(resolve(dir, ".peekfeed"), { recursive: true, mode: 0o700 });

      // Obtain a guaranteed-dead PID by spawning a short-lived process and waiting for exit.
      const deadProc = Bun.spawn([process.execPath, "-e", "process.exit(0)"], {
        stdout: "ignore",
        stderr: "ignore",
      });
      const deadPid = deadProc.pid;
      await deadProc.exited;

      // Plant a stale lockfile owned by the dead PID.
      writeFileSync(
        lockPath,
        makeSyntheticLockPayload({
          pid: deadPid,
          token: "dead-owner",
          createdAt: Date.now() - 10_000,
        }),
        { mode: 0o600 },
      );

      // Publish must recover the stale lock, succeed, and leave no lockfile behind.
      const cleanup = publishHostMetadata(sampleMeta("dummy-token-after-stale"), dir, {
        lockTimeoutMs: 100,
      });
      expect(existsSync(hostMetaPath)).toBe(true);
      expect(existsSync(lockPath)).toBe(false);

      // Hold a live lockfile owned by this process; another publish must time out without stealing it.
      const liveLockPayload = makeSyntheticLockPayload({
        pid: process.pid,
        token: "live-owner",
      });
      writeFileSync(lockPath, liveLockPayload, { mode: 0o600 });
      expect(() =>
        publishHostMetadata(sampleMeta("dummy-token-blocked"), dir, { lockTimeoutMs: 60 }),
      ).toThrow(/Timed out waiting for host metadata lock/);
      expect(readFileSync(lockPath, "utf8")).toBe(liveLockPayload);
      expect(JSON.parse(readFileSync(hostMetaPath, "utf8")).hostToken).toBe(
        "dummy-token-after-stale",
      );

      // Cleanup while live lock is held must fail safe without deleting host.json or the live lockfile.
      cleanup();
      expect(existsSync(hostMetaPath)).toBe(true);
      expect(readFileSync(lockPath, "utf8")).toBe(liveLockPayload);
      unlinkSync(lockPath);

      // Symlinked lockfile must be refused without touching its target or host.json.
      const victimLock = resolve(targetDir, "victim.lock");
      writeFileSync(victimLock, "do-not-touch\n", { mode: 0o600 });
      symlinkSync(victimLock, lockPath);
      expect(() =>
        publishHostMetadata(sampleMeta("dummy-token-symlock"), dir, { lockTimeoutMs: 60 }),
      ).toThrow(/non-regular host metadata lockfile/);
      cleanup();
      expect(lstatSync(lockPath).isSymbolicLink()).toBe(true);
      expect(readFileSync(victimLock, "utf8")).toBe("do-not-touch\n");
      expect(existsSync(hostMetaPath)).toBe(true);

      // Once symlink lock is removed, normal cleanup deletes host.json cleanly.
      unlinkSync(lockPath);
      cleanup();
      expect(existsSync(hostMetaPath)).toBe(false);
      expect(existsSync(lockPath)).toBe(false);
    } finally {
      rmSync(dir, { recursive: true, force: true });
      rmSync(targetDir, { recursive: true, force: true });
    }
  });

  test("serializes concurrent stale-lock reclamation per inode so a losing reclaimer never deletes the winner's fresh lock", async () => {
    const dir = makeTempDir("host-meta-reclaim-race");
    const targetDir = makeTempDir("host-meta-reclaim-target");
    const peekfeedDir = resolve(dir, ".peekfeed");
    const hostMetaPath = resolve(dir, ".peekfeed/host.json");
    const lockPath = resolve(dir, HOST_META_LOCK_FILE);

    const getDeadPid = async (): Promise<number> => {
      const deadProc = Bun.spawn([process.execPath, "-e", "process.exit(0)"], {
        stdout: "ignore",
        stderr: "ignore",
      });
      const deadPid = deadProc.pid;
      await deadProc.exited;
      return deadPid;
    };

    try {
      mkdirSync(peekfeedDir, { recursive: true, mode: 0o700 });
      const deadPid = await getDeadPid();

      // Case 1: Deterministic interleaving — Reclaimer B observes stale (dev, ino) and pauses right before
      // reclaiming while Reclaimer A unlinks the stale inode and acquires a fresh live host.lock.
      writeFileSync(
        lockPath,
        makeSyntheticLockPayload({
          pid: deadPid,
          token: "stale-owner-interleave",
          createdAt: Date.now() - 10_000,
        }),
        { mode: 0o600 },
      );
      const staleStat = lstatSync(lockPath);
      const liveLockPayload = makeSyntheticLockPayload({
        pid: process.pid,
        token: "winner-live-lock",
      });
      let freshLiveStat: { dev: number; ino: number } | undefined;
      let hookCalls = 0;

      expect(() =>
        publishHostMetadata(sampleMeta("dummy-token-loser-b", 44001), dir, {
          lockTimeoutMs: 80,
          onBeforeStaleReclaim: (observedStale) => {
            hookCalls += 1;
            if (hookCalls === 1) {
              expect(observedStale.dev).toBe(staleStat.dev);
              expect(observedStale.ino).toBe(staleStat.ino);
              // Reclaimer A finishes unlinking the stale lock and acquires a fresh live lock.
              unlinkSync(lockPath);
              writeFileSync(lockPath, liveLockPayload, { mode: 0o600 });
              const st = lstatSync(lockPath);
              freshLiveStat = { dev: st.dev, ino: st.ino };
            }
          },
        }),
      ).toThrow(/Timed out waiting for host metadata lock/);

      expect(hookCalls).toBe(1);
      expect(freshLiveStat).toBeDefined();
      // Reclaimer B must NOT have deleted Reclaimer A's live lockfile or written host.json.
      expect(existsSync(lockPath)).toBe(true);
      const afterRaceStat = lstatSync(lockPath);
      expect(afterRaceStat.dev).toBe(freshLiveStat!.dev);
      expect(afterRaceStat.ino).toBe(freshLiveStat!.ino);
      expect(readFileSync(lockPath, "utf8")).toBe(liveLockPayload);
      expect(existsSync(hostMetaPath)).toBe(false);
      // Reclaimer B must have cleaned up its per-inode reclaim lockfile in finally.
      expect(readdirSync(peekfeedDir)).toEqual(["host.lock"]);
      unlinkSync(lockPath);

      // Case 2: Active per-inode reclaim lock blocks a concurrent reclaimer from unlinking host.lock,
      // and mutual exclusion holds across the handoff to Reclaimer A's fresh live host.lock.
      writeFileSync(
        lockPath,
        makeSyntheticLockPayload({
          pid: deadPid,
          token: "stale-owner-contended",
          createdAt: Date.now() - 10_000,
        }),
        { mode: 0o600 },
      );
      const contendedStaleStat = lstatSync(lockPath);
      const reclaimLockPath = `${lockPath}.reclaim.${contendedStaleStat.dev}.${contendedStaleStat.ino}`;
      writeFileSync(
        reclaimLockPath,
        makeSyntheticLockPayload({
          pid: process.pid,
          token: "reclaimer-a-reclaim-lock",
        }),
        { mode: 0o600 },
      );

      const metaB = sampleMeta("dummy-token-contender-b", 44003);
      const contenderScript = `
        import { publishHostMetadata } from ${JSON.stringify(HOST_META_MODULE_PATH)};
        publishHostMetadata(${JSON.stringify(metaB)}, ${JSON.stringify(dir)}, { lockTimeoutMs: 3000 });
        process.exit(0);
      `;
      const contenderProc = Bun.spawn([process.execPath, "-e", contenderScript], {
        cwd: dir,
        env: {},
        stdout: "ignore",
        stderr: "pipe",
      });
      try {
        // While Reclaimer A holds host.lock.reclaim.<dev>.<ino>, Reclaimer B must NOT unlink stale host.lock.
        await Bun.sleep(80);
        expect(existsSync(lockPath)).toBe(true);
        const stillStaleStat = lstatSync(lockPath);
        expect(stillStaleStat.dev).toBe(contendedStaleStat.dev);
        expect(stillStaleStat.ino).toBe(contendedStaleStat.ino);
        expect(existsSync(hostMetaPath)).toBe(false);

        // Reclaimer A unlinks the stale inode, acquires a fresh live lock, and releases the reclaim lock.
        const freshWinnerPayload = makeSyntheticLockPayload({
          pid: process.pid,
          token: "reclaimer-a-fresh-lock",
        });
        unlinkSync(lockPath);
        writeFileSync(lockPath, freshWinnerPayload, { mode: 0o600 });
        const freshWinnerStat = lstatSync(lockPath);
        unlinkSync(reclaimLockPath);

        // Reclaimer B must NOT unlink Reclaimer A's fresh live host.lock while A is in its critical section.
        await Bun.sleep(80);
        expect(existsSync(lockPath)).toBe(true);
        const preservedWinnerStat = lstatSync(lockPath);
        expect(preservedWinnerStat.dev).toBe(freshWinnerStat.dev);
        expect(preservedWinnerStat.ino).toBe(freshWinnerStat.ino);
        expect(readFileSync(lockPath, "utf8")).toBe(freshWinnerPayload);
        expect(existsSync(hostMetaPath)).toBe(false);

        // Reclaimer A finishes and releases its live lock; Reclaimer B now acquires and publishes cleanly.
        unlinkSync(lockPath);
        const contenderStderr = await new Response(contenderProc.stderr).text();
        expect(await contenderProc.exited).toBe(0);
        expect(contenderStderr).toBe("");
        expect(JSON.parse(readFileSync(hostMetaPath, "utf8")).hostToken).toBe(metaB.hostToken);
        expect(readdirSync(peekfeedDir)).toEqual(["host.json"]);
      } finally {
        contenderProc.kill();
        await contenderProc.exited;
      }

      // Case 3: Stale per-inode reclaim lock left by a crashed reclaimer is recovered cleanly,
      // and a symlinked per-inode reclaim lock is refused without touching its target.
      writeFileSync(
        lockPath,
        makeSyntheticLockPayload({
          pid: deadPid,
          token: "stale-owner-crashed-reclaimer",
          createdAt: Date.now() - 10_000,
        }),
        { mode: 0o600 },
      );
      const crashedTargetStat = lstatSync(lockPath);
      const staleReclaimPath = `${lockPath}.reclaim.${crashedTargetStat.dev}.${crashedTargetStat.ino}`;
      writeFileSync(
        staleReclaimPath,
        makeSyntheticLockPayload({
          pid: deadPid,
          token: "dead-reclaimer",
          createdAt: Date.now() - 10_000,
        }),
        { mode: 0o600 },
      );
      publishHostMetadata(sampleMeta("dummy-token-after-crashed-reclaimer", 44005), dir, {
        lockTimeoutMs: 500,
      });
      expect(JSON.parse(readFileSync(hostMetaPath, "utf8")).hostToken).toBe(
        "dummy-token-after-crashed-reclaimer",
      );
      expect(readdirSync(peekfeedDir)).toEqual(["host.json"]);

      // Symlink planted at the per-inode reclaim lock path must be refused fail-closed.
      writeFileSync(
        lockPath,
        makeSyntheticLockPayload({
          pid: deadPid,
          token: "stale-owner-sym-reclaim",
          createdAt: Date.now() - 10_000,
        }),
        { mode: 0o600 },
      );
      const symTargetStat = lstatSync(lockPath);
      const symReclaimPath = `${lockPath}.reclaim.${symTargetStat.dev}.${symTargetStat.ino}`;
      const victimReclaim = resolve(targetDir, "victim-reclaim.lock");
      writeFileSync(victimReclaim, "keep-me\n", { mode: 0o600 });
      symlinkSync(victimReclaim, symReclaimPath);
      expect(() =>
        publishHostMetadata(sampleMeta("dummy-token-sym-reclaim", 44007), dir, {
          lockTimeoutMs: 100,
        }),
      ).toThrow(/non-regular host metadata lockfile/);
      expect(lstatSync(symReclaimPath).isSymbolicLink()).toBe(true);
      expect(readFileSync(victimReclaim, "utf8")).toBe("keep-me\n");
      unlinkSync(symReclaimPath);
      unlinkSync(lockPath);

      // Case 4: Multi-process concurrent stale-lock race — 6 processes contend over the same stale lockfile.
      writeFileSync(
        lockPath,
        makeSyntheticLockPayload({
          pid: deadPid,
          token: "stale-owner-multiproc",
          createdAt: Date.now() - 10_000,
        }),
        { mode: 0o600 },
      );
      const tokens = Array.from({ length: 6 }, (_, i) => `dummy-token-multiproc-${i}`);
      const racers = tokens.map((token, i) => {
        const meta = sampleMeta(token, 44100 + i * 2);
        const racerScript = `
          import { publishHostMetadata } from ${JSON.stringify(HOST_META_MODULE_PATH)};
          publishHostMetadata(${JSON.stringify(meta)}, ${JSON.stringify(dir)}, { lockTimeoutMs: 5000 });
          process.exit(0);
        `;
        return Bun.spawn([process.execPath, "-e", racerScript], {
          cwd: dir,
          env: {},
          stdout: "ignore",
          stderr: "pipe",
        });
      });
      try {
        const results = await Promise.all(
          racers.map(async (proc) => ({
            exitCode: await proc.exited,
            stderr: await new Response(proc.stderr).text(),
          })),
        );
        for (const res of results) {
          expect(res.exitCode).toBe(0);
          expect(res.stderr).toBe("");
        }
        const finalMeta = JSON.parse(readFileSync(hostMetaPath, "utf8")) as HostMetadata;
        expect(tokens).toContain(finalMeta.hostToken);
        expect(readdirSync(peekfeedDir)).toEqual(["host.json"]);
      } finally {
        for (const proc of racers) {
          proc.kill();
          await proc.exited;
        }
      }
    } finally {
      rmSync(dir, { recursive: true, force: true });
      rmSync(targetDir, { recursive: true, force: true });
    }
  });

  test("publishes populated lockfiles atomically via linkSync so no empty lockfile is ever visible and paused creators retry on EEXIST", async () => {
    const dir = makeTempDir("host-meta-atomic-lock");
    const peekfeedDir = resolve(dir, ".peekfeed");
    const hostMetaPath = resolve(dir, ".peekfeed/host.json");
    const lockPath = resolve(dir, HOST_META_LOCK_FILE);
    const sleepBuf = new Int32Array(new SharedArrayBuffer(4));
    const syncSleep = (ms: number) => {
      Atomics.wait(sleepBuf, 0, 0, ms);
    };

    try {
      // Case 1: Creator pauses past staleLockMs after staging and before linkSync.
      // No empty lockfile is ever visible at host.lock, and the staging file already holds the full JSON payload.
      let publishHookCalls = 0;
      let observedStagingPath = "";
      const cleanupPaused = publishHostMetadata(sampleMeta("dummy-token-atomic-pause", 45001), dir, {
        staleLockMs: 25,
        lockTimeoutMs: 500,
        onBeforeLockPublish: ({ lockPath: hookLockPath, stagingPath }) => {
          publishHookCalls += 1;
          if (publishHookCalls === 1) {
            observedStagingPath = stagingPath;
            expect(canonicalLockPath(hookLockPath)).toBe(canonicalLockPath(lockPath));
            expect(existsSync(lockPath)).toBe(false);
            expect(existsSync(stagingPath)).toBe(true);
            expect(statSync(stagingPath).mode & 0o777).toBe(0o600);
            const stagedPayload = JSON.parse(readFileSync(stagingPath, "utf8")) as {
              pid?: number;
              token?: string;
              createdAt?: number;
              hostname?: string;
              pidNamespace?: string;
              bootId?: string;
              processStartTicks?: string;
            };
            const currentIdentity = getCurrentLockProcessIdentity();
            expect(stagedPayload.pid).toBe(process.pid);
            expect(typeof stagedPayload.token).toBe("string");
            expect(typeof stagedPayload.createdAt).toBe("number");
            expect(stagedPayload.hostname).toBe(currentIdentity.hostname);
            expect(stagedPayload.pidNamespace).toBe(currentIdentity.pidNamespace);
            expect(stagedPayload.bootId).toBe(currentIdentity.bootId);
            expect(stagedPayload.processStartTicks).toBe(currentIdentity.processStartTicks);

            // Pause longer than staleLockMs: lockPath must still not exist for any contender to reclaim.
            syncSleep(45);
            expect(existsSync(lockPath)).toBe(false);
          }
        },
      });
      expect(publishHookCalls).toBe(1);
      expect(existsSync(observedStagingPath)).toBe(false);
      expect(JSON.parse(readFileSync(hostMetaPath, "utf8")).hostToken).toBe(
        "dummy-token-atomic-pause",
      );
      expect(readdirSync(peekfeedDir)).toEqual(["host.json"]);
      cleanupPaused();
      expect(readdirSync(peekfeedDir)).toEqual([]);

      // Case 2: While Creator pauses past staleLockMs before publishing, a contender acquires a live host.lock
      // and holds it past Creator's timeout. Creator gets EEXIST, cleans up staging, and never enters critical section.
      let contendedStagingPath = "";
      let contenderLockStat: { dev: number; ino: number } | undefined;
      const contenderLockPayload = makeSyntheticLockPayload({
        pid: process.pid,
        token: "live-contender-lock",
      });
      let contendedHookCalls = 0;

      expect(() =>
        publishHostMetadata(sampleMeta("dummy-token-eexist-timeout", 45003), dir, {
          staleLockMs: 25,
          lockTimeoutMs: 120,
          onBeforeLockPublish: ({ stagingPath }) => {
            contendedHookCalls += 1;
            if (contendedHookCalls === 1) {
              contendedStagingPath = stagingPath;
              expect(existsSync(lockPath)).toBe(false);
              syncSleep(40);
              writeFileSync(lockPath, contenderLockPayload, { mode: 0o600 });
              const st = lstatSync(lockPath);
              contenderLockStat = { dev: st.dev, ino: st.ino };
            }
          },
        }),
      ).toThrow(/Timed out waiting for host metadata lock/);

      expect(contendedHookCalls).toBeGreaterThanOrEqual(1);
      expect(existsSync(contendedStagingPath)).toBe(false);
      expect(existsSync(hostMetaPath)).toBe(false);
      expect(contenderLockStat).toBeDefined();
      const preservedContenderStat = lstatSync(lockPath);
      expect(preservedContenderStat.dev).toBe(contenderLockStat!.dev);
      expect(preservedContenderStat.ino).toBe(contenderLockStat!.ino);
      expect(readFileSync(lockPath, "utf8")).toBe(contenderLockPayload);
      expect(readdirSync(peekfeedDir)).toEqual(["host.lock"]);
      unlinkSync(lockPath);

      // Case 3: Multi-process interleaving — Creator pauses before linkSync; Contender acquires live host.lock,
      // writes its metadata, and signals Creator to resume; Creator gets EEXIST, waits without entering
      // concurrently, and publishes cleanly only after Contender releases host.lock.
      const proceedFlagPath = resolve(dir, "proceed.flag");
      const metaContender = sampleMeta("dummy-token-contender-winner", 45005);
      const metaCreator = sampleMeta("dummy-token-creator-after-wait", 45007);
      const creatorScript = `
        import { existsSync, readFileSync } from "node:fs";
        import { publishHostMetadata } from ${JSON.stringify(HOST_META_MODULE_PATH)};
        const sleepBuf = new Int32Array(new SharedArrayBuffer(4));
        let hooked = false;
        publishHostMetadata(${JSON.stringify(metaCreator)}, ${JSON.stringify(dir)}, {
          staleLockMs: 25,
          lockTimeoutMs: 3000,
          onBeforeLockPublish: ({ lockPath, stagingPath }) => {
            if (hooked) return;
            hooked = true;
            if (existsSync(lockPath)) {
              throw new Error("Unexpected lockPath visible before publish");
            }
            const parsed = JSON.parse(readFileSync(stagingPath, "utf8"));
            if (parsed.pid !== process.pid || typeof parsed.token !== "string") {
              throw new Error("Staging lockfile missing populated payload");
            }
            process.stdout.write("STAGED\\n");
            const deadline = Date.now() + 3000;
            while (!existsSync(${JSON.stringify(proceedFlagPath)}) && Date.now() < deadline) {
              Atomics.wait(sleepBuf, 0, 0, 5);
            }
          },
        });
        process.stdout.write("PUBLISHED\\n");
        process.exit(0);
      `;
      const creatorProc = Bun.spawn([process.execPath, "-e", creatorScript], {
        cwd: dir,
        env: {},
        stdout: "pipe",
        stderr: "pipe",
      });
      const decoder = new TextDecoder();
      const stdoutReader = creatorProc.stdout.getReader();
      let stdoutBuf = "";
      const waitForChildLine = async (expected: string) => {
        while (!stdoutBuf.includes(`${expected}\n`)) {
          const { value, done } = await stdoutReader.read();
          if (done) {
            const stderrText = await new Response(creatorProc.stderr).text();
            throw new Error(`Child exited before ${expected}. stdout=${stdoutBuf} stderr=${stderrText}`);
          }
          stdoutBuf += decoder.decode(value, { stream: true });
        }
      };

      try {
        await waitForChildLine("STAGED");
        // Wait past staleLockMs while Creator is paused before linkSync: no empty lockfile exists.
        await Bun.sleep(45);
        expect(existsSync(lockPath)).toBe(false);

        // Contender acquires live host.lock and writes its metadata while holding it.
        const activeContenderLock = makeSyntheticLockPayload({
          pid: process.pid,
          token: "active-contender-mp",
        });
        writeFileSync(lockPath, activeContenderLock, { mode: 0o600 });
        const activeContenderStat = lstatSync(lockPath);
        writeFileSync(hostMetaPath, `${JSON.stringify(metaContender)}\n`, { mode: 0o600 });

        // Unblock Creator so its linkSync hits EEXIST and retries while Contender still holds host.lock.
        writeFileSync(proceedFlagPath, "go\n");
        await Bun.sleep(80);

        // Creator must NOT enter the critical section concurrently with Contender or touch Contender's lock.
        expect(stdoutBuf).not.toContain("PUBLISHED\n");
        expect(JSON.parse(readFileSync(hostMetaPath, "utf8")).hostToken).toBe(
          metaContender.hostToken,
        );
        const stillContenderStat = lstatSync(lockPath);
        expect(stillContenderStat.dev).toBe(activeContenderStat.dev);
        expect(stillContenderStat.ino).toBe(activeContenderStat.ino);
        expect(readFileSync(lockPath, "utf8")).toBe(activeContenderLock);

        // Contender releases host.lock; Creator now retries, acquires lock, and publishes cleanly.
        unlinkSync(lockPath);
        await waitForChildLine("PUBLISHED");
        const creatorStderr = await new Response(creatorProc.stderr).text();
        expect(await creatorProc.exited).toBe(0);
        expect(creatorStderr).toBe("");
        expect(JSON.parse(readFileSync(hostMetaPath, "utf8")).hostToken).toBe(
          metaCreator.hostToken,
        );
        expect(readdirSync(peekfeedDir)).toEqual(["host.json"]);
      } finally {
        stdoutReader.releaseLock();
        creatorProc.kill();
        await creatorProc.exited;
      }
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  test("handles hard-link fallback, fails closed on empty/ownerless locks, and verifies live-link ownership post-write/post-publish", async () => {
    const dir = makeTempDir("host-meta-fallback-verify");
    const targetDir = makeTempDir("host-meta-fallback-target");
    const peekfeedDir = resolve(dir, ".peekfeed");
    const hostMetaPath = resolve(dir, ".peekfeed/host.json");
    const lockPath = resolve(dir, HOST_META_LOCK_FILE);
    const sleepBuf = new Int32Array(new SharedArrayBuffer(4));
    const syncSleep = (ms: number) => {
      Atomics.wait(sleepBuf, 0, 0, ms);
    };

    try {
      // Case 1: Simulated filesystems without hard links (EXDEV / EPERM / ENOSYS) fall back cleanly
      // and leave no staging or lock artifacts behind.
      for (const code of ["EXDEV", "EPERM", "ENOSYS"] as const) {
        const cleanup = publishHostMetadata(sampleMeta(`dummy-token-fallback-${code}`, 45101), dir, {
          simulateLinkErrorCode: code,
        });
        expect(JSON.parse(readFileSync(hostMetaPath, "utf8")).hostToken).toBe(
          `dummy-token-fallback-${code}`,
        );
        expect(statSync(hostMetaPath).mode & 0o777).toBe(0o600);
        expect(readdirSync(peekfeedDir)).toEqual(["host.json"]);
        cleanup();
        expect(readdirSync(peekfeedDir)).toEqual([]);
      }

      // Case 2: Fallback direct-create unlinked-inode race — if an external actor unlinks/replaces
      // host.lock while creator pauses after O_CREAT|O_EXCL before writing, creator writes to its
      // unlinked fd, detects the inode mismatch post-write, and NEVER returns an owning handle.
      const winnerLockPayload = makeSyntheticLockPayload({
        pid: process.pid,
        token: "fallback-race-winner",
      });
      let winnerStat: { dev: number; ino: number } | undefined;
      let createHookCalls = 0;

      expect(() =>
        publishHostMetadata(sampleMeta("dummy-token-fallback-loser", 45103), dir, {
          staleLockMs: 25,
          lockTimeoutMs: 120,
          simulateLinkErrorCode: "ENOSYS",
          onAfterLockFileCreate: ({ lockPath: createdPath, dev, ino }) => {
            createHookCalls += 1;
            if (createHookCalls === 1) {
              expect(canonicalLockPath(createdPath)).toBe(canonicalLockPath(lockPath));
              expect(readFileSync(lockPath, "utf8")).toBe("");
              syncSleep(40);
              const beforeUnlink = lstatSync(lockPath);
              expect(beforeUnlink.dev).toBe(dev);
              expect(beforeUnlink.ino).toBe(ino);
              unlinkSync(lockPath);
              writeFileSync(lockPath, winnerLockPayload, { mode: 0o600 });
              const st = lstatSync(lockPath);
              winnerStat = { dev: st.dev, ino: st.ino };
            }
          },
        }),
      ).toThrow(/Timed out waiting for host metadata lock/);

      expect(createHookCalls).toBe(1);
      expect(existsSync(hostMetaPath)).toBe(false);
      expect(winnerStat).toBeDefined();
      const postRaceWinnerStat = lstatSync(lockPath);
      expect(postRaceWinnerStat.dev).toBe(winnerStat!.dev);
      expect(postRaceWinnerStat.ino).toBe(winnerStat!.ino);
      expect(readFileSync(lockPath, "utf8")).toBe(winnerLockPayload);
      expect(readdirSync(peekfeedDir)).toEqual(["host.lock"]);
      unlinkSync(lockPath);

      // Case 3a: Aged empty/ownerless fallback lock fails closed — while Creator pauses after
      // O_CREAT|O_EXCL past staleLockMs before writing its payload, a real contender MUST NOT
      // reclaim/unlink the empty lockfile; it times out cleanly, and Creator finishes writing,
      // publishes without double-entry, and releases host.lock.
      let pausedFallbackHookCalls = 0;
      const cleanupAfterPausedFallback = publishHostMetadata(
        sampleMeta("dummy-token-fallback-creator-wins", 45105),
        dir,
        {
          staleLockMs: 25,
          lockTimeoutMs: 500,
          simulateLinkErrorCode: "EXDEV",
          onAfterLockFileCreate: ({ dev, ino }) => {
            pausedFallbackHookCalls += 1;
            if (pausedFallbackHookCalls === 1) {
              syncSleep(40);
              // A real contender sees the aged empty fallback lockfile and must fail closed without unlinking it.
              expect(() =>
                publishHostMetadata(sampleMeta("dummy-token-contender-blocked", 45107), dir, {
                  staleLockMs: 25,
                  lockTimeoutMs: 80,
                }),
              ).toThrow(/Timed out waiting for host metadata lock/);
              const stillEmptyStat = lstatSync(lockPath);
              expect(stillEmptyStat.dev).toBe(dev);
              expect(stillEmptyStat.ino).toBe(ino);
              expect(readFileSync(lockPath, "utf8")).toBe("");
              expect(existsSync(hostMetaPath)).toBe(false);
            }
          },
        },
      );
      expect(pausedFallbackHookCalls).toBe(1);
      expect(JSON.parse(readFileSync(hostMetaPath, "utf8")).hostToken).toBe(
        "dummy-token-fallback-creator-wins",
      );
      expect(readdirSync(peekfeedDir)).toEqual(["host.json"]);
      cleanupAfterPausedFallback();
      expect(readdirSync(peekfeedDir)).toEqual([]);

      // Case 3b: Multi-process fallback interleaving — Creator pauses with an empty fallback lock
      // past staleLockMs while a contender process inspects it; contender never unlinks the empty
      // lock or enters concurrently, and only acquires after Creator finishes writing, publishing,
      // and releasing host.lock.
      const proceedFlag = resolve(dir, "fallback-proceed.flag");
      const metaFallbackCreator = sampleMeta("dummy-token-mp-fallback-creator", 45108);
      const metaFallbackContender = sampleMeta("dummy-token-mp-fallback-contender", 45110);
      const fallbackCreatorScript = `
        import { existsSync } from "node:fs";
        import { publishHostMetadata } from ${JSON.stringify(HOST_META_MODULE_PATH)};
        const sleepBuf = new Int32Array(new SharedArrayBuffer(4));
        publishHostMetadata(${JSON.stringify(metaFallbackCreator)}, ${JSON.stringify(dir)}, {
          staleLockMs: 25,
          lockTimeoutMs: 3000,
          simulateLinkErrorCode: "ENOSYS",
          onAfterLockFileCreate: () => {
            process.stdout.write("EMPTY_LOCK_CREATED\\n");
            const deadline = Date.now() + 3000;
            while (!existsSync(${JSON.stringify(proceedFlag)}) && Date.now() < deadline) {
              Atomics.wait(sleepBuf, 0, 0, 5);
            }
          },
          onBeforeMetadataPublish: () => {
            process.stdout.write("IN_CRITICAL_SECTION\\n");
            Atomics.wait(sleepBuf, 0, 0, 60);
          },
        });
        process.stdout.write("CREATOR_DONE\\n");
        process.exit(0);
      `;
      const fallbackCreatorProc = Bun.spawn([process.execPath, "-e", fallbackCreatorScript], {
        cwd: dir,
        env: {},
        stdout: "pipe",
        stderr: "pipe",
      });
      const fallbackDecoder = new TextDecoder();
      const creatorStdoutReader = fallbackCreatorProc.stdout.getReader();
      let creatorStdoutBuf = "";
      const waitForCreatorLine = async (expected: string) => {
        while (!creatorStdoutBuf.includes(`${expected}\n`)) {
          const { value, done } = await creatorStdoutReader.read();
          if (done) {
            const stderrText = await new Response(fallbackCreatorProc.stderr).text();
            throw new Error(
              `Fallback creator exited before ${expected}. stdout=${creatorStdoutBuf} stderr=${stderrText}`,
            );
          }
          creatorStdoutBuf += fallbackDecoder.decode(value, { stream: true });
        }
      };

      const contenderScript = `
        import { publishHostMetadata } from ${JSON.stringify(HOST_META_MODULE_PATH)};
        publishHostMetadata(${JSON.stringify(metaFallbackContender)}, ${JSON.stringify(dir)}, {
          staleLockMs: 25,
          lockTimeoutMs: 3000,
        });
        process.stdout.write("CONTENDER_DONE\\n");
        process.exit(0);
      `;
      let mpContenderProc: Bun.Subprocess<"ignore", "pipe", "pipe"> | undefined;
      try {
        await waitForCreatorLine("EMPTY_LOCK_CREATED");
        const createdEmptyStat = lstatSync(lockPath);
        expect(readFileSync(lockPath, "utf8")).toBe("");
        // Wait past staleLockMs so the empty lock is aged before the contender inspects it.
        await Bun.sleep(45);

        mpContenderProc = Bun.spawn([process.execPath, "-e", contenderScript], {
          cwd: dir,
          env: {},
          stdout: "pipe",
          stderr: "pipe",
        });

        // Give contender time to inspect the aged empty lock; it must NOT unlink it or publish.
        await Bun.sleep(60);
        const stillSameEmptyStat = lstatSync(lockPath);
        expect(stillSameEmptyStat.dev).toBe(createdEmptyStat.dev);
        expect(stillSameEmptyStat.ino).toBe(createdEmptyStat.ino);
        expect(existsSync(hostMetaPath)).toBe(false);

        // Let Creator finish writing its payload and enter its critical section.
        writeFileSync(proceedFlag, "go\n");
        await waitForCreatorLine("IN_CRITICAL_SECTION");
        // While Creator holds the now-populated lock, contender still must not have entered.
        expect(existsSync(hostMetaPath)).toBe(false);

        await waitForCreatorLine("CREATOR_DONE");
        expect(await fallbackCreatorProc.exited).toBe(0);
        expect(await new Response(fallbackCreatorProc.stderr).text()).toBe("");

        // Only after Creator released host.lock does contender acquire and publish.
        const contenderStdout = await new Response(mpContenderProc.stdout).text();
        const contenderStderr = await new Response(mpContenderProc.stderr).text();
        expect(await mpContenderProc.exited).toBe(0);
        expect(contenderStderr).toBe("");
        expect(contenderStdout).toContain("CONTENDER_DONE\n");
        expect(JSON.parse(readFileSync(hostMetaPath, "utf8")).hostToken).toBe(
          metaFallbackContender.hostToken,
        );
        expect(readdirSync(peekfeedDir)).toEqual(["host.json"]);
        unlinkSync(hostMetaPath);
      } finally {
        creatorStdoutReader.releaseLock();
        fallbackCreatorProc.kill();
        await fallbackCreatorProc.exited;
        if (mpContenderProc) {
          mpContenderProc.kill();
          await mpContenderProc.exited;
        }
      }

      // Case 3c: Standalone aged empty, malformed, and incomplete/ownerless lockfiles all fail closed.
      for (const badPayload of [
        "",
        "{truncated-json",
        `${JSON.stringify({ pid: 99999999 })}\n`,
        `${JSON.stringify({ pid: 99999999, token: "missing-host", createdAt: Date.now() - 10_000 })}\n`,
      ]) {
        writeFileSync(lockPath, badPayload, { mode: 0o600 });
        syncSleep(35);
        expect(() =>
          publishHostMetadata(sampleMeta("dummy-token-ownerless-blocked", 45112), dir, {
            staleLockMs: 10,
            lockTimeoutMs: 70,
          }),
        ).toThrow(/Timed out waiting for host metadata lock/);
        expect(readFileSync(lockPath, "utf8")).toBe(badPayload);
        expect(existsSync(hostMetaPath)).toBe(false);
        unlinkSync(lockPath);
      }

      // Case 4: Belt-and-suspenders post-publish verification on primary linkSync path —
      // if lockPath is unlinked/replaced after linkSync (and after stagingPath is unlinked),
      // creator never returns an owning handle and fails closed on symlink swaps.
      const replacementLockPayload = makeSyntheticLockPayload({
        pid: process.pid,
        token: "post-link-replacement",
      });
      let replacementStat: { dev: number; ino: number } | undefined;
      let verifyHookCalls = 0;

      expect(() =>
        publishHostMetadata(sampleMeta("dummy-token-post-link-replaced", 45109), dir, {
          lockTimeoutMs: 120,
          onBeforeLockVerify: ({ lockPath: publishedPath }) => {
            verifyHookCalls += 1;
            if (verifyHookCalls === 1) {
              expect(canonicalLockPath(publishedPath)).toBe(canonicalLockPath(lockPath));
              // Staging lockfile must already be unlinked before post-publish verification runs.
              expect(readdirSync(peekfeedDir).filter((name) => name.startsWith("host.lock"))).toEqual([
                "host.lock",
              ]);
              unlinkSync(lockPath);
              writeFileSync(lockPath, replacementLockPayload, { mode: 0o600 });
              const st = lstatSync(lockPath);
              replacementStat = { dev: st.dev, ino: st.ino };
            }
          },
        }),
      ).toThrow(/Timed out waiting for host metadata lock/);

      expect(verifyHookCalls).toBe(1);
      expect(existsSync(hostMetaPath)).toBe(false);
      expect(replacementStat).toBeDefined();
      const postVerifyStat = lstatSync(lockPath);
      expect(postVerifyStat.dev).toBe(replacementStat!.dev);
      expect(postVerifyStat.ino).toBe(replacementStat!.ino);
      expect(readFileSync(lockPath, "utf8")).toBe(replacementLockPayload);
      unlinkSync(lockPath);

      // Symlink swapped in right before post-publish verification must fail closed without touching target.
      const victimLock = resolve(targetDir, "post-verify-victim.lock");
      writeFileSync(victimLock, "keep-victim\n", { mode: 0o600 });
      expect(() =>
        publishHostMetadata(sampleMeta("dummy-token-post-link-symlink", 45111), dir, {
          lockTimeoutMs: 120,
          onBeforeLockVerify: () => {
            unlinkSync(lockPath);
            symlinkSync(victimLock, lockPath);
          },
        }),
      ).toThrow(/non-regular host metadata lockfile/);
      expect(lstatSync(lockPath).isSymbolicLink()).toBe(true);
      expect(readFileSync(victimLock, "utf8")).toBe("keep-victim\n");
      expect(existsSync(hostMetaPath)).toBe(false);
      unlinkSync(lockPath);
    } finally {
      rmSync(dir, { recursive: true, force: true });
      rmSync(targetDir, { recursive: true, force: true });
    }
  });

  test("verifies host, bootId, PID namespace, and processStartTicks before reclaiming stale locks", async () => {
    // Unit-check /proc/<pid>/stat field-22 parsing, including spaces and nested parens in comm.
    const syntheticStat =
      "4242 (bun (worker pool) #1) S 1 4242 4242 0 -1 4194304 10 0 0 0 1 2 0 0 20 0 4 0 987654321 1000 50";
    expect(parseProcStatStartTicks(syntheticStat)).toBe("987654321");
    expect(parseProcStatStartTicks("4242 no-parens S 1 2 3")).toBeUndefined();
    expect(parseProcStatStartTicks("4242 (short) S 1 2")).toBeUndefined();

    const dir = makeTempDir("host-meta-lock-identity");
    const peekfeedDir = resolve(dir, ".peekfeed");
    const hostMetaPath = resolve(dir, ".peekfeed/host.json");
    const lockPath = resolve(dir, HOST_META_LOCK_FILE);

    const deadProc = Bun.spawn([process.execPath, "-e", "process.exit(0)"], {
      stdout: "ignore",
      stderr: "ignore",
    });
    const deadPid = deadProc.pid;
    await deadProc.exited;

    try {
      mkdirSync(peekfeedDir, { recursive: true, mode: 0o700 });
      const current = getCurrentLockProcessIdentity();

      // 1. Mismatched hostname fails closed even when the recorded PID does not exist locally.
      const otherHostPayload = makeSyntheticLockPayload({
        pid: deadPid,
        token: "other-host-owner",
        hostname: `${current.hostname}-other.invalid`,
        createdAt: Date.now() - 10_000,
      });
      writeFileSync(lockPath, otherHostPayload, { mode: 0o600 });
      expect(() =>
        publishHostMetadata(sampleMeta("dummy-token-other-host", 45201), dir, {
          lockTimeoutMs: 70,
        }),
      ).toThrow(/Timed out waiting for host metadata lock/);
      expect(readFileSync(lockPath, "utf8")).toBe(otherHostPayload);
      expect(existsSync(hostMetaPath)).toBe(false);
      unlinkSync(lockPath);

      // 2. Mismatched pidNamespace fails closed even when hostname, bootId match and PID is dead locally.
      const otherNsPayload = makeSyntheticLockPayload({
        pid: deadPid,
        token: "other-pidns-owner",
        pidNamespace: "pid:[9999999999]",
        createdAt: Date.now() - 10_000,
      });
      writeFileSync(lockPath, otherNsPayload, { mode: 0o600 });
      expect(() =>
        publishHostMetadata(sampleMeta("dummy-token-other-pidns", 45203), dir, {
          lockTimeoutMs: 70,
        }),
      ).toThrow(/Timed out waiting for host metadata lock/);
      expect(readFileSync(lockPath, "utf8")).toBe(otherNsPayload);
      expect(existsSync(hostMetaPath)).toBe(false);
      unlinkSync(lockPath);

      // 3. Missing pidNamespace fails closed when the current process has a pidNamespace (Linux).
      if (current.pidNamespace !== undefined) {
        const missingNsPayload = makeSyntheticLockPayload({
          pid: deadPid,
          token: "missing-pidns-owner",
          pidNamespace: undefined,
          createdAt: Date.now() - 10_000,
        });
        writeFileSync(lockPath, missingNsPayload, { mode: 0o600 });
        expect(() =>
          publishHostMetadata(sampleMeta("dummy-token-missing-pidns", 45205), dir, {
            lockTimeoutMs: 70,
          }),
        ).toThrow(/Timed out waiting for host metadata lock/);
        expect(readFileSync(lockPath, "utf8")).toBe(missingNsPayload);
        expect(existsSync(hostMetaPath)).toBe(false);
        unlinkSync(lockPath);
      }

      // 4. Mismatched bootId on the same hostname proves the host rebooted -> reclaimable even if
      // the numeric PID happens to be live after reboot!
      if (current.bootId !== undefined) {
        const rebootedPayload = makeSyntheticLockPayload({
          pid: process.pid,
          token: "pre-reboot-owner",
          bootId: "00000000-0000-0000-0000-000000000000",
          createdAt: Date.now() - 10_000,
        });
        writeFileSync(lockPath, rebootedPayload, { mode: 0o600 });
        const cleanupRebooted = publishHostMetadata(
          sampleMeta("dummy-token-after-reboot", 45207),
          dir,
          { lockTimeoutMs: 200 },
        );
        expect(JSON.parse(readFileSync(hostMetaPath, "utf8")).hostToken).toBe(
          "dummy-token-after-reboot",
        );
        expect(existsSync(lockPath)).toBe(false);
        cleanupRebooted();
        expect(existsSync(hostMetaPath)).toBe(false);
      }

      // 5. Reused PID with different processStartTicks proves the original owner died -> reclaimable!
      if (current.processStartTicks !== undefined) {
        const differentStartTicks = String(BigInt(current.processStartTicks) + 1n);
        const reusedPidPayload = makeSyntheticLockPayload({
          pid: process.pid,
          token: "reused-pid-old-owner",
          processStartTicks: differentStartTicks,
          createdAt: Date.now() - 10_000,
        });
        writeFileSync(lockPath, reusedPidPayload, { mode: 0o600 });
        const cleanupReused = publishHostMetadata(
          sampleMeta("dummy-token-after-pid-reuse", 45209),
          dir,
          { lockTimeoutMs: 200 },
        );
        expect(JSON.parse(readFileSync(hostMetaPath, "utf8")).hostToken).toBe(
          "dummy-token-after-pid-reuse",
        );
        expect(existsSync(lockPath)).toBe(false);
        cleanupReused();
        expect(existsSync(hostMetaPath)).toBe(false);
      }

      // 6. Live same-PID / same-start-ticks (matching current identity) is NOT reclaimable.
      const liveSameOwnerPayload = makeSyntheticLockPayload({
        pid: process.pid,
        token: "live-same-start-ticks",
        processStartTicks: current.processStartTicks,
      });
      writeFileSync(lockPath, liveSameOwnerPayload, { mode: 0o600 });
      expect(() =>
        publishHostMetadata(sampleMeta("dummy-token-live-same-owner", 45211), dir, {
          lockTimeoutMs: 70,
        }),
      ).toThrow(/Timed out waiting for host metadata lock/);
      expect(readFileSync(lockPath, "utf8")).toBe(liveSameOwnerPayload);
      expect(existsSync(hostMetaPath)).toBe(false);
      unlinkSync(lockPath);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  test("enforces POSIX ancestor ownership, permission, and non-symlink verification unconditionally", () => {
    if (process.platform === "win32" || typeof process.getuid !== "function") {
      return;
    }
    // Explicitly construct both a workspace directly under tmpdir() and a private 0700 parent
    // without assuming os.tmpdir() is /tmp or has any particular permission bits.
    const privateParent = makeTempDir("host-meta-private-parent");
    const directWs = makeTempDir("host-meta-direct-ws");
    const linkTarget = makeTempDir("host-meta-ancestor-link-target");
    try {
      chmodSync(privateParent, 0o700);
      expect(statSync(privateParent).mode & 0o777).toBe(0o700);

      // 1. Directly under tmpdir(): world-writable workspace is rejected.
      chmodSync(directWs, 0o777);
      expect(() =>
        publishHostMetadata(sampleMeta("dummy-token-world-ws", 46001), directWs),
      ).toThrow(/world-writable/);
      expect(existsSync(resolve(directWs, ".peekfeed"))).toBe(false);

      // 2. Non-root sticky world-writable directory (0o1777 owned by current user) is rejected
      // (sticky bit only exempts root-owned ancestors like /tmp).
      if (process.getuid() !== 0) {
        chmodSync(directWs, 0o1777);
        expect(() =>
          publishHostMetadata(sampleMeta("dummy-token-user-sticky", 46003), directWs),
        ).toThrow(/world-writable/);
        expect(existsSync(resolve(directWs, ".peekfeed"))).toBe(false);
      }

      // 3. Directly under tmpdir(): group-writable workspace is rejected.
      chmodSync(directWs, 0o775);
      expect(() =>
        publishHostMetadata(sampleMeta("dummy-token-group-ws", 46005), directWs),
      ).toThrow(/group-writable/);
      expect(existsSync(resolve(directWs, ".peekfeed"))).toBe(false);

      // 4. Directly under tmpdir(): group-writable .peekfeed under a 0755 workspace is rejected.
      chmodSync(directWs, 0o755);
      const directPeekfeed = resolve(directWs, ".peekfeed");
      mkdirSync(directPeekfeed, { mode: 0o700 });
      chmodSync(directPeekfeed, 0o775);
      expect(() =>
        publishHostMetadata(sampleMeta("dummy-token-group-peekfeed", 46007), directWs),
      ).toThrow(/group-writable/);
      expect(existsSync(resolve(directPeekfeed, "host.json"))).toBe(false);

      // 5. Beneath an explicitly 0700 parent: world-writable workspace and world-writable .peekfeed are rejected.
      const nestedWorldWs = resolve(privateParent, "world-ws");
      mkdirSync(nestedWorldWs, { mode: 0o700 });
      chmodSync(nestedWorldWs, 0o777);
      expect(() =>
        publishHostMetadata(sampleMeta("dummy-token-nested-world", 46009), nestedWorldWs),
      ).toThrow(/world-writable/);

      const nestedSafeWs = resolve(privateParent, "safe-ws");
      mkdirSync(resolve(nestedSafeWs, ".peekfeed"), { recursive: true, mode: 0o700 });
      chmodSync(resolve(nestedSafeWs, ".peekfeed"), 0o777);
      expect(() =>
        publishHostMetadata(sampleMeta("dummy-token-peekfeed-world", 46011), nestedSafeWs),
      ).toThrow(/world-writable/);

      // 6. Beneath an explicitly 0700 parent: group-writable workspace AND group-writable .peekfeed
      // are BOTH rejected unconditionally (no 0700 private-ancestor exemption).
      const nestedGroupWs = resolve(privateParent, "group-ws");
      mkdirSync(nestedGroupWs, { mode: 0o755 });
      chmodSync(nestedGroupWs, 0o775);
      expect(() =>
        publishHostMetadata(sampleMeta("dummy-token-nested-group-ws", 46017), nestedGroupWs),
      ).toThrow(/group-writable/);
      expect(existsSync(resolve(nestedGroupWs, ".peekfeed"))).toBe(false);

      const nestedGroupPeekfeedWs = resolve(privateParent, "group-peekfeed-ws");
      mkdirSync(nestedGroupPeekfeedWs, { mode: 0o755 });
      chmodSync(nestedGroupPeekfeedWs, 0o755);
      const nestedGroupPeekfeed = resolve(nestedGroupPeekfeedWs, ".peekfeed");
      mkdirSync(nestedGroupPeekfeed, { mode: 0o700 });
      chmodSync(nestedGroupPeekfeed, 0o775);
      expect(() =>
        publishHostMetadata(
          sampleMeta("dummy-token-nested-group-peekfeed", 46019),
          nestedGroupPeekfeedWs,
        ),
      ).toThrow(/group-writable/);
      expect(existsSync(resolve(nestedGroupPeekfeed, "host.json"))).toBe(false);

      // 7. Symlinked workspace ancestor is rejected fail-closed without touching the target.
      const symWs = resolve(privateParent, "ws-link");
      symlinkSync(linkTarget, symWs);
      expect(() =>
        publishHostMetadata(sampleMeta("dummy-token-sym-ancestor", 46013), symWs),
      ).toThrow(/non-directory or symlink/);
      expect(existsSync(resolve(linkTarget, ".peekfeed"))).toBe(false);

      // 8. Legitimate 0755 workspace with 0700 .peekfeed succeeds both directly under tmpdir()
      // and beneath the 0700 parent.
      chmodSync(directPeekfeed, 0o700);
      const cleanupDirect = publishHostMetadata(
        sampleMeta("dummy-token-valid-direct-755", 46015),
        directWs,
      );
      expect(JSON.parse(readFileSync(resolve(directPeekfeed, "host.json"), "utf8")).hostToken).toBe(
        "dummy-token-valid-direct-755",
      );
      cleanupDirect();
      expect(existsSync(resolve(directPeekfeed, "host.json"))).toBe(false);

      chmodSync(nestedGroupPeekfeed, 0o700);
      const cleanupNestedValid = publishHostMetadata(
        sampleMeta("dummy-token-valid-nested-755", 46021),
        nestedGroupPeekfeedWs,
      );
      expect(
        JSON.parse(readFileSync(resolve(nestedGroupPeekfeed, "host.json"), "utf8")).hostToken,
      ).toBe("dummy-token-valid-nested-755");
      cleanupNestedValid();
      expect(existsSync(resolve(nestedGroupPeekfeed, "host.json"))).toBe(false);
    } finally {
      rmSync(privateParent, { recursive: true, force: true });
      rmSync(directWs, { recursive: true, force: true });
      rmSync(linkTarget, { recursive: true, force: true });
    }
  });

  test("aborts fail-closed and leaves replacement tree untouched when .peekfeed, ancestor, or stageDir is swapped mid-publication or before cleanup", () => {
    const dir = makeTempDir("host-meta-swap-race");
    const victimDir = makeTempDir("host-meta-swap-victim");
    const movedRoot = makeTempDir("host-meta-swap-moved");
    try {
      // Case 1: .peekfeed is swapped with a symlink to victimDir AFTER initial validation and staging,
      // right BEFORE publication (renameSync) and finally cleanup.
      const ws1 = resolve(dir, "ws-symlink-swap");
      mkdirSync(ws1, { mode: 0o700 });
      const peekfeed1 = resolve(ws1, ".peekfeed");
      const victim1 = resolve(victimDir, "victim-1");
      mkdirSync(victim1, { mode: 0o700 });
      writeFileSync(resolve(victim1, "host.json"), "victim-host-json\n", { mode: 0o600 });
      writeFileSync(resolve(victim1, "host.lock"), "victim-host-lock\n", { mode: 0o600 });

      let observedStageName1 = "";
      expect(() =>
        publishHostMetadata(sampleMeta("dummy-token-swap-symlink", 46101), ws1, {
          onBeforeMetadataPublish: ({ stageDir }) => {
            observedStageName1 = basename(stageDir);
            const victimStageDir = resolve(victim1, observedStageName1);
            mkdirSync(victimStageDir, { mode: 0o700 });
            writeFileSync(resolve(victimStageDir, "host.json"), "victim-staged-file\n", {
              mode: 0o600,
            });
            writeFileSync(resolve(victimStageDir, "precious.txt"), "do-not-delete\n", {
              mode: 0o600,
            });
            renameSync(peekfeed1, resolve(movedRoot, "moved-1"));
            symlinkSync(victim1, peekfeed1);
          },
        }),
      ).toThrow(/non-directory or symlink/);

      expect(observedStageName1).toMatch(/^host-/);
      expect(lstatSync(peekfeed1).isSymbolicLink()).toBe(true);
      expect(readFileSync(resolve(victim1, "host.json"), "utf8")).toBe("victim-host-json\n");
      expect(readFileSync(resolve(victim1, "host.lock"), "utf8")).toBe("victim-host-lock\n");
      expect(readFileSync(resolve(victim1, observedStageName1, "host.json"), "utf8")).toBe(
        "victim-staged-file\n",
      );
      expect(readFileSync(resolve(victim1, observedStageName1, "precious.txt"), "utf8")).toBe(
        "do-not-delete\n",
      );

      // Case 2: .peekfeed is replaced with a DIFFERENT real directory (same pathname, new inode)
      // right BEFORE staging (onBeforeStage).
      const ws2 = resolve(dir, "ws-before-stage-swap");
      mkdirSync(ws2, { mode: 0o700 });
      const peekfeed2 = resolve(ws2, ".peekfeed");
      expect(() =>
        publishHostMetadata(sampleMeta("dummy-token-before-stage-swap", 46103), ws2, {
          onBeforeStage: () => {
            renameSync(peekfeed2, resolve(movedRoot, "moved-2"));
            mkdirSync(peekfeed2, { mode: 0o700 });
            writeFileSync(resolve(peekfeed2, "keep.txt"), "keep-before-stage\n", { mode: 0o600 });
          },
        }),
      ).toThrow(/validated directory was replaced/);
      expect(readdirSync(peekfeed2)).toEqual(["keep.txt"]);
      expect(readFileSync(resolve(peekfeed2, "keep.txt"), "utf8")).toBe("keep-before-stage\n");

      // Case 3: .peekfeed is replaced with a DIFFERENT real directory (same pathname, new inode)
      // holding decoy host.json, host.lock, and matching host-XXXXXX dir right BEFORE publication.
      const ws3 = resolve(dir, "ws-realdir-swap");
      mkdirSync(ws3, { mode: 0o700 });
      const peekfeed3 = resolve(ws3, ".peekfeed");
      let observedStageName3 = "";
      expect(() =>
        publishHostMetadata(sampleMeta("dummy-token-realdir-swap", 46105), ws3, {
          onBeforeMetadataPublish: ({ stageDir }) => {
            observedStageName3 = basename(stageDir);
            renameSync(peekfeed3, resolve(movedRoot, "moved-3"));
            mkdirSync(peekfeed3, { mode: 0o700 });
            writeFileSync(resolve(peekfeed3, "host.json"), "replacement-host-json\n", {
              mode: 0o600,
            });
            writeFileSync(resolve(peekfeed3, "host.lock"), "replacement-host-lock\n", {
              mode: 0o600,
            });
            const decoyStageDir = resolve(peekfeed3, observedStageName3);
            mkdirSync(decoyStageDir, { mode: 0o700 });
            writeFileSync(resolve(decoyStageDir, "host.json"), "replacement-staged-json\n", {
              mode: 0o600,
            });
            writeFileSync(resolve(decoyStageDir, "precious.txt"), "replacement-precious\n", {
              mode: 0o600,
            });
          },
        }),
      ).toThrow(/validated directory was replaced/);

      expect(observedStageName3).toMatch(/^host-/);
      expect(readFileSync(resolve(peekfeed3, "host.json"), "utf8")).toBe("replacement-host-json\n");
      expect(readFileSync(resolve(peekfeed3, "host.lock"), "utf8")).toBe("replacement-host-lock\n");
      expect(readFileSync(resolve(peekfeed3, observedStageName3, "host.json"), "utf8")).toBe(
        "replacement-staged-json\n",
      );
      expect(readFileSync(resolve(peekfeed3, observedStageName3, "precious.txt"), "utf8")).toBe(
        "replacement-precious\n",
      );

      // Case 4: .peekfeed is replaced right BEFORE finally stage-directory cleanup (onBeforeStageCleanup)
      // with a replacement directory containing an EMPTY decoy directory matching basename(stageDir).
      // Verified cleanup must refuse to rmdirSync the replacement directory's decoy dir.
      const ws4 = resolve(dir, "ws-cleanup-swap");
      mkdirSync(ws4, { mode: 0o700 });
      const peekfeed4 = resolve(ws4, ".peekfeed");
      let observedStageName4 = "";
      const meta4 = sampleMeta("dummy-token-cleanup-swap", 46107);
      const cleanup4 = publishHostMetadata(meta4, ws4, {
        onBeforeStageCleanup: ({ stageDir }) => {
          observedStageName4 = basename(stageDir);
          renameSync(peekfeed4, resolve(movedRoot, "moved-4"));
          mkdirSync(peekfeed4, { mode: 0o700 });
          mkdirSync(resolve(peekfeed4, observedStageName4), { mode: 0o700 });
          writeFileSync(resolve(peekfeed4, "host.json"), `${JSON.stringify(meta4)}\n`, {
            mode: 0o600,
          });
        },
      });
      expect(observedStageName4).toMatch(/^host-/);
      expect(existsSync(resolve(peekfeed4, observedStageName4))).toBe(true);
      expect(lstatSync(resolve(peekfeed4, observedStageName4)).isDirectory()).toBe(true);

      // Returned cleanup() must ALSO refuse to touch or lock the replaced .peekfeed directory,
      // even though it contains a decoy host.json with the identical hostToken.
      cleanup4();
      expect(readFileSync(resolve(peekfeed4, "host.json"), "utf8")).toBe(
        `${JSON.stringify(meta4)}\n`,
      );
      expect(existsSync(resolve(peekfeed4, "host.lock"))).toBe(false);
      expect(existsSync(resolve(peekfeed4, observedStageName4))).toBe(true);

      // Case 5: An ANCESTOR directory above workspace is replaced with a symlink mid-publication.
      const projParent = resolve(dir, "proj-parent");
      const ws5 = resolve(projParent, "ws-ancestor-swap");
      mkdirSync(ws5, { recursive: true, mode: 0o700 });
      const victimParent = resolve(victimDir, "victim-parent");
      const victimPeekfeed5 = resolve(victimParent, "ws-ancestor-swap", ".peekfeed");
      mkdirSync(victimPeekfeed5, { recursive: true, mode: 0o700 });
      writeFileSync(resolve(victimPeekfeed5, "host.json"), "victim-ancestor-host\n", {
        mode: 0o600,
      });

      let observedStageName5 = "";
      expect(() =>
        publishHostMetadata(sampleMeta("dummy-token-ancestor-swap", 46109), ws5, {
          onBeforeMetadataPublish: ({ stageDir }) => {
            observedStageName5 = basename(stageDir);
            const victimStage5 = resolve(victimPeekfeed5, observedStageName5);
            mkdirSync(victimStage5, { mode: 0o700 });
            writeFileSync(resolve(victimStage5, "precious.txt"), "victim-ancestor-precious\n", {
              mode: 0o600,
            });
            renameSync(projParent, resolve(movedRoot, "moved-5"));
            symlinkSync(victimParent, projParent);
          },
        }),
      ).toThrow(/non-directory or symlink/);

      expect(observedStageName5).toMatch(/^host-/);
      expect(readFileSync(resolve(victimPeekfeed5, "host.json"), "utf8")).toBe(
        "victim-ancestor-host\n",
      );
      expect(readFileSync(resolve(victimPeekfeed5, observedStageName5, "precious.txt"), "utf8")).toBe(
        "victim-ancestor-precious\n",
      );

      // Case 6: Staging directory itself is swapped inside the same .peekfeed right before publication.
      const ws6 = resolve(dir, "ws-stagedir-swap");
      mkdirSync(ws6, { mode: 0o700 });
      const peekfeed6 = resolve(ws6, ".peekfeed");
      let swappedStageDir6 = "";
      expect(() =>
        publishHostMetadata(sampleMeta("dummy-token-stagedir-swap", 46111), ws6, {
          onBeforeMetadataPublish: ({ stageDir }) => {
            swappedStageDir6 = stageDir;
            renameSync(stageDir, resolve(movedRoot, "moved-6"));
            mkdirSync(stageDir, { mode: 0o700 });
            writeFileSync(resolve(stageDir, "host.json"), "decoy-stage-file\n", { mode: 0o600 });
            writeFileSync(resolve(stageDir, "precious.txt"), "decoy-stage-precious\n", {
              mode: 0o600,
            });
          },
        }),
      ).toThrow(/staging directory was replaced/);

      expect(existsSync(resolve(peekfeed6, "host.json"))).toBe(false);
      expect(existsSync(resolve(peekfeed6, "host.lock"))).toBe(false);
      expect(readFileSync(resolve(swappedStageDir6, "host.json"), "utf8")).toBe(
        "decoy-stage-file\n",
      );
      expect(readFileSync(resolve(swappedStageDir6, "precious.txt"), "utf8")).toBe(
        "decoy-stage-precious\n",
      );
    } finally {
      rmSync(dir, { recursive: true, force: true });
      rmSync(victimDir, { recursive: true, force: true });
      rmSync(movedRoot, { recursive: true, force: true });
    }
  });
});

describe("SubagentTracker.getTree() cycle safety", () => {
  test("preserves self-parented node as a root without vanishing or recursing infinitely", () => {
    const tracker = new SubagentTracker();
    tracker.applyProjectedEvent(
      makeSubagentEvent({ seq: 1, ts: 1000, childId: "a", parentChildId: "a" }),
    );
    tracker.applyProjectedEvent(
      makeSubagentEvent({ seq: 2, ts: 1100, childId: "b", parentChildId: "a" }),
    );

    const tree = tracker.getTree();
    expect(tree).toHaveLength(1);
    expect(tree[0]!.childId).toBe("a");
    expect(tree[0]!.children.map((c) => c.childId)).toEqual(["b"]);
    expect(collectIds(tree).sort()).toEqual(["a", "b"]);
  });

  test("handles mutual 2-node cycle with attached child and preserves every node", () => {
    const tracker = new SubagentTracker();
    tracker.applyProjectedEvent(
      makeSubagentEvent({ seq: 1, ts: 1000, childId: "a", parentChildId: "b" }),
    );
    tracker.applyProjectedEvent(
      makeSubagentEvent({ seq: 2, ts: 2000, childId: "b", parentChildId: "a" }),
    );
    tracker.applyProjectedEvent(
      makeSubagentEvent({ seq: 3, ts: 3000, childId: "c", parentChildId: "a" }),
    );

    const tree = tracker.getTree();
    expect(tree).toHaveLength(1);
    expect(tree[0]!.childId).toBe("a");
    expect(tree[0]!.children.map((c) => c.childId)).toEqual(["b", "c"]);
    expect(collectIds(tree).sort()).toEqual(["a", "b", "c"]);
  });

  test("handles mutual 2-node cycle even when attached child has an earlier timestamp", () => {
    const tracker = new SubagentTracker();
    tracker.applyProjectedEvent(
      makeSubagentEvent({ seq: 1, ts: 500, childId: "c", parentChildId: "a" }),
    );
    tracker.applyProjectedEvent(
      makeSubagentEvent({ seq: 2, ts: 1000, childId: "a", parentChildId: "b" }),
    );
    tracker.applyProjectedEvent(
      makeSubagentEvent({ seq: 3, ts: 2000, childId: "b", parentChildId: "a" }),
    );

    const tree = tracker.getTree();
    expect(tree).toHaveLength(1);
    expect(tree[0]!.childId).toBe("a");
    expect(tree[0]!.children.map((c) => c.childId)).toEqual(["c", "b"]);
    expect(collectIds(tree).sort()).toEqual(["a", "b", "c"]);
  });

  test("handles mutual 3-node cycle with nested descendant and normal roots together", () => {
    const tracker = new SubagentTracker();
    // Normal root + child
    tracker.applyProjectedEvent(makeSubagentEvent({ seq: 1, ts: 100, childId: "root-1" }));
    tracker.applyProjectedEvent(
      makeSubagentEvent({ seq: 2, ts: 200, childId: "child-1", parentChildId: "root-1" }),
    );
    // 3-node cycle: x -> y -> z -> x, plus leaf d -> y
    tracker.applyProjectedEvent(
      makeSubagentEvent({ seq: 3, ts: 300, childId: "x", parentChildId: "z" }),
    );
    tracker.applyProjectedEvent(
      makeSubagentEvent({ seq: 4, ts: 400, childId: "y", parentChildId: "x" }),
    );
    tracker.applyProjectedEvent(
      makeSubagentEvent({ seq: 5, ts: 500, childId: "z", parentChildId: "y" }),
    );
    tracker.applyProjectedEvent(
      makeSubagentEvent({ seq: 6, ts: 600, childId: "d", parentChildId: "y" }),
    );

    const tree = tracker.getTree();
    expect(tree.map((r) => r.childId)).toEqual(["root-1", "x"]);
    expect(collectIds(tree).sort()).toEqual(["child-1", "d", "root-1", "x", "y", "z"]);
    expect(tree[0]!.children.map((c) => c.childId)).toEqual(["child-1"]);
    const xNode = tree[1]!;
    expect(xNode.children.map((c) => c.childId)).toEqual(["y"]);
    expect(xNode.children[0]!.children.map((c) => c.childId)).toEqual(["z", "d"]);
  });

  test("preserves normal nested trees identically", () => {
    const tracker = new SubagentTracker();
    tracker.applyProjectedEvent(makeSubagentEvent({ seq: 1, ts: 10, childId: "r1" }));
    tracker.applyProjectedEvent(
      makeSubagentEvent({ seq: 2, ts: 20, childId: "c2", parentChildId: "r1" }),
    );
    tracker.applyProjectedEvent(
      makeSubagentEvent({ seq: 3, ts: 15, childId: "c1", parentChildId: "r1" }),
    );
    tracker.applyProjectedEvent(
      makeSubagentEvent({ seq: 4, ts: 30, childId: "gc1", parentChildId: "c1" }),
    );

    const tree = tracker.getTree();
    expect(tree).toHaveLength(1);
    expect(tree[0]!.childId).toBe("r1");
    expect(tree[0]!.children.map((c) => c.childId)).toEqual(["c1", "c2"]);
    expect(tree[0]!.children[0]!.children.map((c) => c.childId)).toEqual(["gc1"]);
  });

  test("builds and JSON-serializes a 16,000-node cycle without stack overflow and emits every childId exactly once", () => {
    const count = 16_000;
    const tracker = new SubagentTracker();
    for (let i = 0; i < count; i++) {
      const parentIndex = i === 0 ? count - 1 : i - 1;
      tracker.applyProjectedEvent(
        makeSubagentEvent({
          seq: i + 1,
          ts: 1000 + i,
          childId: `cycle-${i}`,
          parentChildId: `cycle-${parentIndex}`,
        }),
      );
    }

    const tree = tracker.getTree();
    expect(measureMaxDepth(tree)).toBeLessThanOrEqual(MAX_TREE_DEPTH);
    expect(tree.length).toBe(Math.ceil(count / MAX_TREE_DEPTH));

    const serialized = JSON.stringify(tree);
    expect(typeof serialized).toBe("string");
    const parsed = JSON.parse(serialized) as SubagentTrack[];
    const ids = collectIds(parsed);
    expect(ids).toHaveLength(count);
    const unique = new Set(ids);
    expect(unique.size).toBe(count);
    expect(unique.has("cycle-0")).toBe(true);
    expect(unique.has(`cycle-${count - 1}`)).toBe(true);
  });

  test("builds and JSON-serializes a 16,000-node deep linear chain with bounded depth and zero duplicates", () => {
    const count = 16_000;
    const tracker = new SubagentTracker();
    for (let i = 0; i < count; i++) {
      tracker.applyProjectedEvent(
        makeSubagentEvent({
          seq: i + 1,
          ts: 1000 + i,
          childId: `chain-${i}`,
          parentChildId: i === 0 ? undefined : `chain-${i - 1}`,
        }),
      );
    }

    const tree = tracker.getTree();
    expect(measureMaxDepth(tree)).toBeLessThanOrEqual(MAX_TREE_DEPTH);
    expect(tree.length).toBe(Math.ceil(count / MAX_TREE_DEPTH));

    const serialized = JSON.stringify(tree);
    const parsed = JSON.parse(serialized) as SubagentTrack[];
    const ids = collectIds(parsed);
    expect(ids).toHaveLength(count);
    expect(new Set(ids).size).toBe(count);
  });
});
