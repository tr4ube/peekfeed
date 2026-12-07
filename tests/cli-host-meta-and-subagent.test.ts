import { describe, expect, test } from "bun:test";
import type { ChildProcess, execFileSync, spawn } from "node:child_process";
import { randomUUID } from "node:crypto";
import { EventEmitter } from "node:events";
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
  utimesSync,
  writeFileSync,
} from "node:fs";
import { createServer } from "node:http";
import { tmpdir } from "node:os";
import { basename, dirname, isAbsolute, join, resolve } from "node:path";
import { PassThrough } from "node:stream";
import { fileURLToPath } from "node:url";
import { parsePortFlag, runShare } from "../src/cli.ts";
import type { ProjectedStreamEvent, SubagentTrack } from "../src/core/model.ts";
import { MAX_TREE_DEPTH, SubagentTracker } from "../src/core/subagent.ts";
import {
  getCurrentLockProcessIdentity,
  HOST_META_LOCK_FILE,
  HostMetadataCleanupError,
  parseAndHashDarwinPlatformUuid,
  parseAndHashLinuxMachineId,
  parseAndHashWindowsMachineGuid,
  parseDarwinLsExtendedAclStatus,
  parseNonZeroUuid,
  parseProcStatStartTicks,
  publishHostMetadata,
  publishHostMetadataAsync,
  type HostMetadata,
  type LockProcessIdentity,
} from "../src/server/host-meta.ts";
import { verifyWindowsPrivateAcl, writeLauncherControlFile } from "../src/server/control-file.ts";
import { PeekfeedLauncherServer, type ActiveShareSummary } from "../src/server/launcher.ts";
import {
  CloudflareTunnelAdapter,
  ensureCloudflaredBinary,
  ensureCloudflaredBinDirectory,
  parseDarwinCloudflaredLsAclStatus,
  resolveCloudflaredBinary,
  TunnelTerminationError,
} from "../src/transport/cloudflare.ts";
import { CommandTunnelAdapter, terminate as terminateCommandTunnel } from "../src/transport/command.ts";

const CLI_PATH = fileURLToPath(new URL("../src/cli.ts", import.meta.url));
const HOST_META_MODULE_PATH = fileURLToPath(new URL("../src/server/host-meta.ts", import.meta.url));

function makeTempDir(prefix: string): string {
  return realpathSync.native(mkdtempSync(join(tmpdir(), `peekfeed-${prefix}-`)));
}

function canonicalLockPath(filePath: string): string {
  return resolve(realpathSync.native(dirname(filePath)), basename(filePath));
}

function expectPrivateFilePermissions(filePath: string): void {
  if (process.platform === "win32") {
    expect(() => verifyWindowsPrivateAcl(filePath, { isDirectory: false })).not.toThrow();
  } else {
    expect(statSync(filePath).mode & 0o777).toBe(0o600);
  }
}

const SYNTHETIC_LOCK_IDENTITY_BASE: Omit<LockProcessIdentity, "pid"> = {
  hostname: "synthetic-test-host.local",
  machineId: "0".repeat(64),
  pidNamespace: "pid:[4026531836]",
  bootId: "11111111-1111-4111-8111-111111111111",
  processStartTicks: undefined,
};

function getSyntheticLockProcessIdentity(
  overrides: Partial<LockProcessIdentity> = {},
): LockProcessIdentity {
  return {
    ...SYNTHETIC_LOCK_IDENTITY_BASE,
    pid: process.pid,
    ...overrides,
  };
}

function makeSyntheticLockPayload(
  overrides: {
    pid?: number;
    token?: string;
    createdAt?: number;
    hostname?: string | undefined;
    machineId?: string | undefined;
    pidNamespace?: string | undefined;
    bootId?: string | undefined;
    processStartTicks?: string | undefined;
  } = {},
): string {
  const base = getSyntheticLockProcessIdentity();
  const payload: Record<string, unknown> = {
    pid: "pid" in overrides ? overrides.pid : base.pid,
    token: overrides.token ?? "synthetic-lock-token",
    createdAt: overrides.createdAt ?? Date.now(),
  };
  const hostname = "hostname" in overrides ? overrides.hostname : base.hostname;
  if (hostname !== undefined) {
    payload.hostname = hostname;
  }
  const machineId = "machineId" in overrides ? overrides.machineId : base.machineId;
  if (machineId !== undefined) {
    payload.machineId = machineId;
  }
  const pidNamespace = "pidNamespace" in overrides ? overrides.pidNamespace : base.pidNamespace;
  if (pidNamespace !== undefined) {
    payload.pidNamespace = pidNamespace;
  }
  const bootId = "bootId" in overrides ? overrides.bootId : base.bootId;
  if (bootId !== undefined) {
    payload.bootId = bootId;
  }
  const processStartTicks =
    "processStartTicks" in overrides ? overrides.processStartTicks : base.processStartTicks;
  if (processStartTicks !== undefined) {
    payload.processStartTicks = processStartTicks;
  }
  return `${JSON.stringify(payload)}\n`;
}

function createStdoutLineMonitor(
  stdout: ReadableStream<Uint8Array>,
  stderr: ReadableStream<Uint8Array>,
) {
  const decoder = new TextDecoder();
  const reader = stdout.getReader();
  let buffer = "";
  let closed = false;
  const waiters: Array<{
    expected: string;
    resolve: () => void;
    reject: (err: Error) => void;
  }> = [];

  const flushWaiters = () => {
    for (let i = waiters.length - 1; i >= 0; i -= 1) {
      const waiter = waiters[i]!;
      if (buffer.includes(`${waiter.expected}\n`)) {
        waiters.splice(i, 1);
        waiter.resolve();
      }
    }
  };

  const pump = (async () => {
    try {
      while (true) {
        const { value, done } = await reader.read();
        if (done) {
          break;
        }
        buffer += decoder.decode(value, { stream: true });
        flushWaiters();
      }
      buffer += decoder.decode();
      flushWaiters();
    } catch {
      // Stream cancelled during teardown.
    } finally {
      closed = true;
      if (waiters.length > 0) {
        let stderrText = "";
        try {
          stderrText = await new Response(stderr).text();
        } catch {
          // ignore
        }
        for (const waiter of waiters.splice(0)) {
          waiter.reject(
            new Error(
              `Child exited before ${waiter.expected}. stdout=${buffer} stderr=${stderrText}`,
            ),
          );
        }
      }
    }
  })();

  return {
    getBuffer: () => buffer,
    waitForLine: (expected: string) => {
      if (buffer.includes(`${expected}\n`)) {
        return Promise.resolve();
      }
      if (closed) {
        return Promise.reject(new Error(`Child stdout closed before ${expected}. stdout=${buffer}`));
      }
      return new Promise<void>((resolvePromise, rejectPromise) => {
        waiters.push({ expected, resolve: resolvePromise, reject: rejectPromise });
      });
    },
    close: async () => {
      try {
        await reader.cancel();
      } catch {
        // ignore
      }
      await pump;
    },
  };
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
      expectPrivateFilePermissions(wsHostFile);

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
          items: [
            {
              itemId: "item-1",
              position: 1,
              type: "user_message",
              text: "Hello workspace",
              createdAt: new Date().toISOString(),
            },
          ],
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
            {
              itemId: "item-2",
              position: 2,
              type: "assistant_message",
              text: "Via hostMetaPath",
              createdAt: new Date().toISOString(),
            },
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
      expectPrivateFilePermissions(hostMetaPath);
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
      import { readFileSync } from "node:fs";
      import { publishHostMetadata } from ${JSON.stringify(HOST_META_MODULE_PATH)};
      let cleanupPhase = false;
      let cleanupAttempts = 0;
      const cleanup = publishHostMetadata(${JSON.stringify(metaFirst)}, ${JSON.stringify(dir)}, {
        lockTimeoutMs: 3000,
        onBeforeLockPublish: ({ lockPath }) => {
          if (!cleanupPhase) {
            return;
          }
          try {
            const current = JSON.parse(readFileSync(lockPath, "utf8"));
            if (current?.token === "live-holder-token") {
              cleanupAttempts += 1;
              if (cleanupAttempts === 2) {
                // Attempt 2 proves attempt 1 hit EEXIST against parent's live lock, respected it
                // without unlinking host.lock or host.json, backed off, and retried.
                process.stdout.write("CLEANUP_RETRYING\\n");
              }
            }
          } catch {
            // Lock released between attempts.
          }
        },
      });
      process.stdout.write("PUBLISHED\\n");
      const reader = Bun.stdin.stream().getReader();
      await reader.read();
      cleanupPhase = true;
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
    const childMonitor = createStdoutLineMonitor(child.stdout, child.stderr);

    try {
      await childMonitor.waitForLine("PUBLISHED");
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

      // Wait for explicit proof that the exiting share attempted acquisition against the held lock,
      // respected it without unlinking host.json, backed off, and retried.
      await childMonitor.waitForLine("CLEANUP_RETRYING");
      expect(childMonitor.getBuffer()).not.toContain("CLEANED\n");
      expect(existsSync(hostMetaPath)).toBe(true);
      expect(JSON.parse(readFileSync(hostMetaPath, "utf8")).hostToken).toBe(metaFirst.hostToken);

      // While still holding the lock, atomically replace host.json with the newer share's metadata,
      // then release the lock so the exiting share proceeds into its critical section.
      const stagedPath = resolve(dir, ".peekfeed/staged-newer.json");
      writeFileSync(stagedPath, `${JSON.stringify(metaSecond)}\n`, { mode: 0o600 });
      renameSync(stagedPath, hostMetaPath);
      unlinkSync(lockPath);

      await childMonitor.waitForLine("CLEANED");
      expect(await child.exited).toBe(0);

      // The exiting share must have observed the newer share's inode/token under the lock and left it intact.
      expect(existsSync(hostMetaPath)).toBe(true);
      expect(JSON.parse(readFileSync(hostMetaPath, "utf8")).hostToken).toBe(metaSecond.hostToken);
      expect(existsSync(lockPath)).toBe(false);

      // Verify publishHostMetadata itself also waits on host.lock and publishes once the holder releases it.
      const metaThird = sampleMeta("dummy-token-third-share", 43005);
      const publishWaitLockPayload = makeSyntheticLockPayload({
        pid: process.pid,
        token: "publish-wait-holder",
      });
      writeFileSync(lockPath, publishWaitLockPayload, { mode: 0o600 });
      const publishScript = `
        import { readFileSync } from "node:fs";
        import { publishHostMetadata } from ${JSON.stringify(HOST_META_MODULE_PATH)};
        let publishContendedAttempts = 0;
        publishHostMetadata(${JSON.stringify(metaThird)}, ${JSON.stringify(dir)}, {
          lockTimeoutMs: 3000,
          onBeforeLockPublish: ({ lockPath }) => {
            try {
              const current = JSON.parse(readFileSync(lockPath, "utf8"));
              if (current?.token === "publish-wait-holder") {
                publishContendedAttempts += 1;
                if (publishContendedAttempts === 2) {
                  // Attempt 2 proves attempt 1 attempted acquisition against the held lock,
                  // respected it, backed off, and retried without publishing metaThird.
                  process.stdout.write("PUBLISH_RETRYING\\n");
                }
              }
            } catch {
              // Lock released between attempts.
            }
          },
        });
        process.stdout.write("PUBLISH_DONE\\n");
        process.exit(0);
      `;
      const publishChild = Bun.spawn([process.execPath, "-e", publishScript], {
        cwd: dir,
        env: {},
        stdout: "pipe",
        stderr: "pipe",
      });
      const publishMonitor = createStdoutLineMonitor(publishChild.stdout, publishChild.stderr);
      try {
        await publishMonitor.waitForLine("PUBLISH_RETRYING");
        // While lock is held, host.json must still hold metaSecond (publication is serialized behind host.lock).
        expect(publishMonitor.getBuffer()).not.toContain("PUBLISH_DONE\n");
        expect(JSON.parse(readFileSync(hostMetaPath, "utf8")).hostToken).toBe(metaSecond.hostToken);
        expect(readFileSync(lockPath, "utf8")).toBe(publishWaitLockPayload);
        unlinkSync(lockPath);
        await publishMonitor.waitForLine("PUBLISH_DONE");
        expect(await publishChild.exited).toBe(0);
        expect(await new Response(publishChild.stderr).text()).toBe("");
        expect(JSON.parse(readFileSync(hostMetaPath, "utf8")).hostToken).toBe(metaThird.hostToken);
        expect(existsSync(lockPath)).toBe(false);
      } finally {
        await publishMonitor.close();
        publishChild.kill();
        await publishChild.exited;
      }
    } finally {
      await childMonitor.close();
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
      const syntheticLockOpts = {
        platformOverride: "linux" as const,
        getLockProcessIdentity: () => getSyntheticLockProcessIdentity(),
        readProcessStartTicks: () => undefined,
      };
      const cleanup = publishHostMetadata(sampleMeta("dummy-token-after-stale"), dir, {
        lockTimeoutMs: 100,
        ...syntheticLockOpts,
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
        publishHostMetadata(sampleMeta("dummy-token-blocked"), dir, {
          lockTimeoutMs: 60,
          ...syntheticLockOpts,
        }),
      ).toThrow(/Timed out waiting for host metadata lock/);
      expect(readFileSync(lockPath, "utf8")).toBe(liveLockPayload);
      expect(JSON.parse(readFileSync(hostMetaPath, "utf8")).hostToken).toBe(
        "dummy-token-after-stale",
      );

      // Cleanup while live lock is held must fail closed and surface the lock timeout error
      // without deleting host.json or the live lockfile.
      expect(() => cleanup()).toThrow(/Timed out waiting for host metadata lock/);
      expect(existsSync(hostMetaPath)).toBe(true);
      expect(readFileSync(lockPath, "utf8")).toBe(liveLockPayload);
      unlinkSync(lockPath);

      // Symlinked lockfile must be refused and surface the error without touching its target or host.json.
      const victimLock = resolve(targetDir, "victim.lock");
      writeFileSync(victimLock, "do-not-touch\n", { mode: 0o600 });
      symlinkSync(victimLock, lockPath);
      expect(() =>
        publishHostMetadata(sampleMeta("dummy-token-symlock"), dir, { lockTimeoutMs: 60 }),
      ).toThrow(/non-regular host metadata lockfile/);
      expect(() => cleanup()).toThrow(/non-regular host metadata lockfile/);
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
          platformOverride: "linux",
          getLockProcessIdentity: () => getSyntheticLockProcessIdentity(),
          readProcessStartTicks: () => undefined,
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
        import { readFileSync } from "node:fs";
        import { publishHostMetadata } from ${JSON.stringify(HOST_META_MODULE_PATH)};
        let reclaimContentionAttempts = 0;
        let freshLockContentionAttempts = 0;
        publishHostMetadata(${JSON.stringify(metaB)}, ${JSON.stringify(dir)}, {
          lockTimeoutMs: 3000,
          platformOverride: "linux",
          getLockProcessIdentity: () => ({
            ...${JSON.stringify(SYNTHETIC_LOCK_IDENTITY_BASE)},
            pid: process.pid,
          }),
          readProcessStartTicks: () => undefined,
          onBeforeStaleReclaim: ({ dev, ino }) => {
            if (dev === ${contendedStaleStat.dev} && ino === ${contendedStaleStat.ino}) {
              reclaimContentionAttempts += 1;
              if (reclaimContentionAttempts === 2) {
                // Attempt 2 proves Reclaimer B attempted to acquire the per-inode reclaim lock,
                // respected Reclaimer A's live reclaim lock without unlinking stale host.lock,
                // backed off, and retried.
                process.stdout.write("CONTENDED_ON_RECLAIM_LOCK\\n");
              }
            }
          },
          onBeforeLockPublish: ({ lockPath }) => {
            try {
              const current = JSON.parse(readFileSync(lockPath, "utf8"));
              if (current?.token === "reclaimer-a-fresh-lock") {
                freshLockContentionAttempts += 1;
                if (freshLockContentionAttempts === 2) {
                  // Attempt 2 proves Reclaimer B attempted acquisition against Reclaimer A's fresh
                  // live lock, respected it without unlinking, backed off, and retried.
                  process.stdout.write("CONTENDED_ON_FRESH_LOCK\\n");
                }
              }
            } catch {
              // Lock transitioned between attempts.
            }
          },
        });
        process.stdout.write("CONTENDER_DONE\\n");
        process.exit(0);
      `;
      const contenderProc = Bun.spawn([process.execPath, "-e", contenderScript], {
        cwd: dir,
        env: {},
        stdout: "pipe",
        stderr: "pipe",
      });
      const contenderMonitor = createStdoutLineMonitor(contenderProc.stdout, contenderProc.stderr);
      try {
        // Wait for deterministic proof that Reclaimer B contended against Reclaimer A's live
        // per-inode reclaim lock and retried without unlinking stale host.lock.
        await contenderMonitor.waitForLine("CONTENDED_ON_RECLAIM_LOCK");
        expect(contenderMonitor.getBuffer()).not.toContain("CONTENDER_DONE\n");
        expect(existsSync(lockPath)).toBe(true);
        const stillStaleStat = lstatSync(lockPath);
        expect(stillStaleStat.dev).toBe(contendedStaleStat.dev);
        expect(stillStaleStat.ino).toBe(contendedStaleStat.ino);
        expect(existsSync(reclaimLockPath)).toBe(true);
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

        // Wait for deterministic proof that Reclaimer B contended against Reclaimer A's fresh live
        // host.lock and retried without unlinking it while A holds its critical section.
        await contenderMonitor.waitForLine("CONTENDED_ON_FRESH_LOCK");
        expect(contenderMonitor.getBuffer()).not.toContain("CONTENDER_DONE\n");
        expect(existsSync(lockPath)).toBe(true);
        const preservedWinnerStat = lstatSync(lockPath);
        expect(preservedWinnerStat.dev).toBe(freshWinnerStat.dev);
        expect(preservedWinnerStat.ino).toBe(freshWinnerStat.ino);
        expect(readFileSync(lockPath, "utf8")).toBe(freshWinnerPayload);
        expect(existsSync(hostMetaPath)).toBe(false);

        // Reclaimer A finishes and releases its live lock; Reclaimer B now acquires and publishes cleanly.
        unlinkSync(lockPath);
        await contenderMonitor.waitForLine("CONTENDER_DONE");
        const contenderStderr = await new Response(contenderProc.stderr).text();
        expect(await contenderProc.exited).toBe(0);
        expect(contenderStderr).toBe("");
        expect(JSON.parse(readFileSync(hostMetaPath, "utf8")).hostToken).toBe(metaB.hostToken);
        expect(readdirSync(peekfeedDir)).toEqual(["host.json"]);
      } finally {
        await contenderMonitor.close();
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
        platformOverride: "linux",
        getLockProcessIdentity: () => getSyntheticLockProcessIdentity(),
        readProcessStartTicks: () => undefined,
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
          platformOverride: "linux",
          getLockProcessIdentity: () => getSyntheticLockProcessIdentity(),
          readProcessStartTicks: () => undefined,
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
          publishHostMetadata(${JSON.stringify(meta)}, ${JSON.stringify(dir)}, {
            lockTimeoutMs: 5000,
            platformOverride: "linux",
            getLockProcessIdentity: () => ({
              ...${JSON.stringify(SYNTHETIC_LOCK_IDENTITY_BASE)},
              pid: process.pid,
            }),
            readProcessStartTicks: () => undefined,
          });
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
      const expectedSyntheticIdentity = getSyntheticLockProcessIdentity({
        processStartTicks: "123456",
      });
      const cleanupPaused = publishHostMetadata(sampleMeta("dummy-token-atomic-pause", 45001), dir, {
        staleLockMs: 25,
        lockTimeoutMs: 500,
        platformOverride: "linux",
        getLockProcessIdentity: () => expectedSyntheticIdentity,
        readProcessStartTicks: () => expectedSyntheticIdentity.processStartTicks,
        onBeforeLockPublish: ({ lockPath: hookLockPath, stagingPath }) => {
          publishHookCalls += 1;
          if (publishHookCalls === 1) {
            observedStagingPath = stagingPath;
            expect(canonicalLockPath(hookLockPath)).toBe(canonicalLockPath(lockPath));
            expect(existsSync(lockPath)).toBe(false);
            expect(existsSync(stagingPath)).toBe(true);
            if (process.platform !== "win32") {
              expect(statSync(stagingPath).mode & 0o777).toBe(0o600);
            }
            const stagedPayload = JSON.parse(readFileSync(stagingPath, "utf8")) as {
              pid?: number;
              token?: string;
              createdAt?: number;
              hostname?: string;
              machineId?: string;
              pidNamespace?: string;
              bootId?: string;
              processStartTicks?: string;
            };
            expect(stagedPayload.pid).toBe(expectedSyntheticIdentity.pid);
            expect(typeof stagedPayload.token).toBe("string");
            expect(typeof stagedPayload.createdAt).toBe("number");
            expect(stagedPayload.hostname).toBe(expectedSyntheticIdentity.hostname);
            expect(stagedPayload.machineId).toBe(expectedSyntheticIdentity.machineId);
            expect(stagedPayload.pidNamespace).toBe(expectedSyntheticIdentity.pidNamespace);
            expect(stagedPayload.bootId).toBe(expectedSyntheticIdentity.bootId);
            expect(stagedPayload.processStartTicks).toBe(expectedSyntheticIdentity.processStartTicks);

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
        let hookCalls = 0;
        publishHostMetadata(${JSON.stringify(metaCreator)}, ${JSON.stringify(dir)}, {
          staleLockMs: 25,
          lockTimeoutMs: 3000,
          onBeforeLockPublish: ({ lockPath, stagingPath }) => {
            hookCalls += 1;
            if (hookCalls === 1) {
              if (existsSync(lockPath)) {
                throw new Error("Unexpected lockPath visible before publish");
              }
              const parsed = JSON.parse(readFileSync(stagingPath, "utf8"));
              if (parsed.pid !== process.pid || typeof parsed.token !== "string") {
                throw new Error("Staging lockfile missing populated payload");
              }
              process.stdout.write("STAGED\\n");
              const deadline = Date.now() + 5000;
              while (!existsSync(${JSON.stringify(proceedFlagPath)}) && Date.now() < deadline) {
                Atomics.wait(sleepBuf, 0, 0, 5);
              }
              if (!existsSync(${JSON.stringify(proceedFlagPath)})) {
                throw new Error("Timed out waiting for proceedFlagPath from parent");
              }
            } else if (hookCalls === 2) {
              // Deterministic proof that Creator resumed, hit EEXIST on its first linkSync,
              // respected Contender's live lock, backed off, and is actively retrying.
              process.stdout.write("RETRYING\\n");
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
      const creatorMonitor = createStdoutLineMonitor(creatorProc.stdout, creatorProc.stderr);

      try {
        await creatorMonitor.waitForLine("STAGED");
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
        await creatorMonitor.waitForLine("RETRYING");
        await Bun.sleep(30);

        // Creator's stdout is continuously drained by creatorMonitor, so this live buffer check
        // verifies Creator has NOT entered the critical section concurrently with Contender.
        expect(creatorMonitor.getBuffer()).not.toContain("PUBLISHED\n");
        expect(JSON.parse(readFileSync(hostMetaPath, "utf8")).hostToken).toBe(
          metaContender.hostToken,
        );
        const stillContenderStat = lstatSync(lockPath);
        expect(stillContenderStat.dev).toBe(activeContenderStat.dev);
        expect(stillContenderStat.ino).toBe(activeContenderStat.ino);
        expect(readFileSync(lockPath, "utf8")).toBe(activeContenderLock);

        // Contender releases host.lock; Creator now retries, acquires lock, and publishes cleanly.
        unlinkSync(lockPath);
        await creatorMonitor.waitForLine("PUBLISHED");
        const creatorStderr = await new Response(creatorProc.stderr).text();
        expect(await creatorProc.exited).toBe(0);
        expect(creatorStderr).toBe("");
        expect(JSON.parse(readFileSync(hostMetaPath, "utf8")).hostToken).toBe(
          metaCreator.hostToken,
        );
        expect(readdirSync(peekfeedDir)).toEqual(["host.json"]);
      } finally {
        await creatorMonitor.close();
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
        expectPrivateFilePermissions(hostMetaPath);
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
      // and releasing host.lock. Both release waits fail the child if the parent signal is missed,
      // and the parent waits for explicit contender retry acknowledgements before checking exclusion
      // and releasing Creator.
      const proceedFlag = resolve(dir, "fallback-proceed.flag");
      const releaseCriticalFlag = resolve(dir, "fallback-release-critical.flag");
      const metaFallbackCreator = sampleMeta("dummy-token-mp-fallback-creator", 45108);
      const metaFallbackContender = sampleMeta("dummy-token-mp-fallback-contender", 45110);
      const fallbackCreatorScript = `
        import { existsSync } from "node:fs";
        import { publishHostMetadata } from ${JSON.stringify(HOST_META_MODULE_PATH)};
        const sleepBuf = new Int32Array(new SharedArrayBuffer(4));
        const waitForSignal = (flagPath, label, timeoutMs) => {
          const deadline = Date.now() + timeoutMs;
          while (!existsSync(flagPath) && Date.now() < deadline) {
            Atomics.wait(sleepBuf, 0, 0, 5);
          }
          if (!existsSync(flagPath)) {
            throw new Error(\`Timed out waiting for parent signal (\${label})\`);
          }
        };
        publishHostMetadata(${JSON.stringify(metaFallbackCreator)}, ${JSON.stringify(dir)}, {
          staleLockMs: 25,
          lockTimeoutMs: 5000,
          simulateLinkErrorCode: "ENOSYS",
          onAfterLockFileCreate: () => {
            process.stdout.write("EMPTY_LOCK_CREATED\\n");
            waitForSignal(${JSON.stringify(proceedFlag)}, "proceedFlag", 5000);
          },
          onBeforeMetadataPublish: () => {
            process.stdout.write("IN_CRITICAL_SECTION\\n");
            waitForSignal(${JSON.stringify(releaseCriticalFlag)}, "releaseCriticalFlag", 5000);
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
      const creatorMonitor = createStdoutLineMonitor(
        fallbackCreatorProc.stdout,
        fallbackCreatorProc.stderr,
      );

      const contenderScript = `
        import { readFileSync } from "node:fs";
        import { publishHostMetadata } from ${JSON.stringify(HOST_META_MODULE_PATH)};
        let emptyLockAttempts = 0;
        let populatedLockAttempts = 0;
        publishHostMetadata(${JSON.stringify(metaFallbackContender)}, ${JSON.stringify(dir)}, {
          staleLockMs: 25,
          lockTimeoutMs: 5000,
          onBeforeLockPublish: ({ lockPath }) => {
            let currentLockText = null;
            try {
              currentLockText = readFileSync(lockPath, "utf8");
            } catch {
              currentLockText = null;
            }
            if (currentLockText === "") {
              emptyLockAttempts += 1;
              if (emptyLockAttempts === 2) {
                // Attempt 2 proves attempt 1 hit EEXIST, inspected the aged empty lock,
                // refused to unlink it, backed off, and retried.
                process.stdout.write("CONTENDER_RETRIED_ON_EMPTY\\n");
              }
            } else if (currentLockText !== null && currentLockText.trim().length > 0) {
              populatedLockAttempts += 1;
              if (populatedLockAttempts === 2) {
                // Attempt 2 on the populated lock proves contender also inspected Creator's
                // live lock while Creator held its critical section, refused to steal it,
                // backed off, and retried.
                process.stdout.write("CONTENDER_RETRIED_ON_POPULATED\\n");
              }
            }
          },
        });
        process.stdout.write("CONTENDER_DONE\\n");
        process.exit(0);
      `;
      let mpContenderProc: Bun.Subprocess<"ignore", "pipe", "pipe"> | undefined;
      let contenderMonitor: ReturnType<typeof createStdoutLineMonitor> | undefined;
      try {
        await creatorMonitor.waitForLine("EMPTY_LOCK_CREATED");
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
        contenderMonitor = createStdoutLineMonitor(mpContenderProc.stdout, mpContenderProc.stderr);

        // Wait for explicit proof that contender attempted acquisition against the aged empty lock,
        // respected it without unlinking, backed off, and retried.
        await contenderMonitor.waitForLine("CONTENDER_RETRIED_ON_EMPTY");
        const stillSameEmptyStat = lstatSync(lockPath);
        expect(stillSameEmptyStat.dev).toBe(createdEmptyStat.dev);
        expect(stillSameEmptyStat.ino).toBe(createdEmptyStat.ino);
        expect(readFileSync(lockPath, "utf8")).toBe("");
        expect(existsSync(hostMetaPath)).toBe(false);
        expect(contenderMonitor.getBuffer()).not.toContain("CONTENDER_DONE\n");

        // Let Creator finish writing its payload and enter its critical section; Creator blocks
        // deterministically until the parent writes releaseCriticalFlag after asserting.
        writeFileSync(proceedFlag, "go\n");
        await creatorMonitor.waitForLine("IN_CRITICAL_SECTION");

        // Wait for explicit proof that contender also attempted acquisition and retried while
        // Creator held the populated lock inside its critical section.
        await contenderMonitor.waitForLine("CONTENDER_RETRIED_ON_POPULATED");
        expect(existsSync(hostMetaPath)).toBe(false);
        expect(contenderMonitor.getBuffer()).not.toContain("CONTENDER_DONE\n");

        // Explicitly acknowledge and release Creator from its critical section.
        writeFileSync(releaseCriticalFlag, "go\n");
        await creatorMonitor.waitForLine("CREATOR_DONE");
        expect(await fallbackCreatorProc.exited).toBe(0);
        expect(await new Response(fallbackCreatorProc.stderr).text()).toBe("");

        // Only after Creator released host.lock does contender acquire and publish.
        await contenderMonitor.waitForLine("CONTENDER_DONE");
        const contenderStderr = await new Response(mpContenderProc.stderr).text();
        expect(await mpContenderProc.exited).toBe(0);
        expect(contenderStderr).toBe("");
        expect(contenderMonitor.getBuffer()).toContain("CONTENDER_DONE\n");
        expect(JSON.parse(readFileSync(hostMetaPath, "utf8")).hostToken).toBe(
          metaFallbackContender.hostToken,
        );
        expect(readdirSync(peekfeedDir)).toEqual(["host.json"]);
        unlinkSync(hostMetaPath);
      } finally {
        await creatorMonitor.close();
        fallbackCreatorProc.kill();
        await fallbackCreatorProc.exited;
        if (contenderMonitor) {
          await contenderMonitor.close();
        }
        if (mpContenderProc) {
          mpContenderProc.kill();
          await mpContenderProc.exited;
        }
      }

      // Case 3b-guard: A missed release signal MUST fail the child rather than letting it proceed.
      const neverWrittenReleaseFlag = resolve(dir, "never-written-release.flag");
      const missedSignalCreatorScript = `
        import { existsSync } from "node:fs";
        import { publishHostMetadata } from ${JSON.stringify(HOST_META_MODULE_PATH)};
        const sleepBuf = new Int32Array(new SharedArrayBuffer(4));
        publishHostMetadata(${JSON.stringify(metaFallbackCreator)}, ${JSON.stringify(dir)}, {
          lockTimeoutMs: 1000,
          onBeforeMetadataPublish: () => {
            const deadline = Date.now() + 40;
            while (!existsSync(${JSON.stringify(neverWrittenReleaseFlag)}) && Date.now() < deadline) {
              Atomics.wait(sleepBuf, 0, 0, 5);
            }
            if (!existsSync(${JSON.stringify(neverWrittenReleaseFlag)})) {
              throw new Error("Timed out waiting for parent signal (releaseCriticalFlag)");
            }
          },
        });
        process.stdout.write("CREATOR_DONE\\n");
        process.exit(0);
      `;
      const missedSignalProc = Bun.spawn([process.execPath, "-e", missedSignalCreatorScript], {
        cwd: dir,
        env: {},
        stdout: "pipe",
        stderr: "pipe",
      });
      const missedSignalStdout = await new Response(missedSignalProc.stdout).text();
      const missedSignalStderr = await new Response(missedSignalProc.stderr).text();
      expect(await missedSignalProc.exited).not.toBe(0);
      expect(missedSignalStdout).toBe("");
      expect(missedSignalStderr).toContain("Timed out waiting for parent signal");
      expect(existsSync(hostMetaPath)).toBe(false);
      expect(readdirSync(peekfeedDir)).toEqual([]);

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

    // Unit-check strict 32-hex Linux machine-id validation (rejecting systemd "uninitialized",
    // all-zeros, wrong length, hyphens, and non-hex; normalizing hex case before hashing).
    expect(parseAndHashLinuxMachineId("uninitialized\n")).toBeUndefined();
    expect(parseAndHashLinuxMachineId("UNINITIALIZED")).toBeUndefined();
    expect(parseAndHashLinuxMachineId("")).toBeUndefined();
    expect(parseAndHashLinuxMachineId("   \n")).toBeUndefined();
    expect(parseAndHashLinuxMachineId("0".repeat(32))).toBeUndefined();
    expect(parseAndHashLinuxMachineId("a".repeat(31))).toBeUndefined();
    expect(parseAndHashLinuxMachineId("a".repeat(33))).toBeUndefined();
    expect(parseAndHashLinuxMachineId("g".repeat(32))).toBeUndefined();
    expect(parseAndHashLinuxMachineId("11111111-1111-1111-1111-111111111111")).toBeUndefined();
    const hashedLower = parseAndHashLinuxMachineId("0123456789abcdef0123456789abcdef\n");
    const hashedUpper = parseAndHashLinuxMachineId("0123456789ABCDEF0123456789ABCDEF");
    expect(hashedLower).toMatch(/^[0-9a-f]{64}$/);
    expect(hashedUpper).toBe(hashedLower);

    // Unit-check strict non-zero UUID parsing (boot IDs & macOS kern.bootsessionuuid) and
    // macOS ioreg IOPlatformUUID parsing.
    expect(parseNonZeroUuid("00000000-0000-0000-0000-000000000000")).toBeUndefined();
    expect(parseNonZeroUuid("uninitialized")).toBeUndefined();
    expect(parseNonZeroUuid("not-a-uuid")).toBeUndefined();
    expect(parseNonZeroUuid("A1B2C3D4-E5F6-4789-ABCD-0123456789EF\n")).toBe(
      "a1b2c3d4-e5f6-4789-abcd-0123456789ef",
    );
    const syntheticIoreg = `
      +-o Root  <class IORegistryEntry, id 0x100000100, retain 25>
        {
          "IOPlatformSerialNumber" = "SYNTHETIC001"
          "IOPlatformUUID" = "A1B2C3D4-E5F6-4789-ABCD-0123456789EF"
        }
    `;
    const syntheticIoregLower = `"IOPlatformUUID" = "a1b2c3d4-e5f6-4789-abcd-0123456789ef"`;
    const darwinMachineHash = parseAndHashDarwinPlatformUuid(syntheticIoreg);
    expect(darwinMachineHash).toMatch(/^[0-9a-f]{64}$/);
    expect(parseAndHashDarwinPlatformUuid(syntheticIoregLower)).toBe(darwinMachineHash);
    expect(
      parseAndHashDarwinPlatformUuid(`"IOPlatformUUID" = "00000000-0000-0000-0000-000000000000"`),
    ).toBeUndefined();
    expect(parseAndHashDarwinPlatformUuid(`"IOPlatformUUID" = "uninitialized"`)).toBeUndefined();
    expect(parseAndHashDarwinPlatformUuid(`"OtherKey" = "value"`)).toBeUndefined();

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
      const current = getSyntheticLockProcessIdentity({ processStartTicks: "123456" });
      const syntheticCurrentOpts = {
        platformOverride: "linux" as const,
        getLockProcessIdentity: () => current,
        readProcessStartTicks: () => current.processStartTicks,
      };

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
          ...syntheticCurrentOpts,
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
          ...syntheticCurrentOpts,
        }),
      ).toThrow(/Timed out waiting for host metadata lock/);
      expect(readFileSync(lockPath, "utf8")).toBe(otherNsPayload);
      expect(existsSync(hostMetaPath)).toBe(false);
      unlinkSync(lockPath);

      // 3. Missing pidNamespace fails closed when the current process has a pidNamespace (Linux).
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
          ...syntheticCurrentOpts,
        }),
      ).toThrow(/Timed out waiting for host metadata lock/);
      expect(readFileSync(lockPath, "utf8")).toBe(missingNsPayload);
      expect(existsSync(hostMetaPath)).toBe(false);
      unlinkSync(lockPath);

      // 3b. On Linux, two missing pidNamespace identifiers (undefined === undefined) MUST fail
      // closed rather than probing PID in a potentially different container namespace.
      const syntheticMachineA = "a".repeat(64);
      const syntheticMachineB = "b".repeat(64);
      const syntheticBoot1 = "11111111-1111-1111-1111-111111111111";
      const syntheticBoot2 = "22222222-2222-2222-2222-222222222222";
      const bothMissingNsCurrent: LockProcessIdentity = {
        pid: process.pid,
        hostname: "synthetic-shared-host",
        machineId: syntheticMachineA,
        bootId: syntheticBoot1,
        pidNamespace: undefined,
      };
      const bothMissingNsPayload = makeSyntheticLockPayload({
        pid: deadPid,
        token: "both-missing-pidns",
        hostname: "synthetic-shared-host",
        machineId: syntheticMachineA,
        bootId: syntheticBoot1,
        pidNamespace: undefined,
        processStartTicks: undefined,
        createdAt: Date.now() - 10_000,
      });
      writeFileSync(lockPath, bothMissingNsPayload, { mode: 0o600 });
      expect(() =>
        publishHostMetadata(sampleMeta("dummy-token-both-missing-pidns", 45206), dir, {
          lockTimeoutMs: 70,
          platformOverride: "linux",
          getLockProcessIdentity: () => bothMissingNsCurrent,
          readProcessStartTicks: () => undefined,
        }),
      ).toThrow(/Timed out waiting for host metadata lock/);
      expect(readFileSync(lockPath, "utf8")).toBe(bothMissingNsPayload);
      expect(existsSync(hostMetaPath)).toBe(false);
      unlinkSync(lockPath);

      // 4. bootId mismatch requires a matching non-empty persistent machineId:
      // 4a. Same hostname + differing bootId + differing machineId MUST fail closed (two distinct
      // live machines with the same hostname sharing a mounted workspace).
      if (current.machineId !== undefined) {
        expect(current.machineId).toMatch(/^[0-9a-f]{64}$/);
      }
      const currentMachineA: LockProcessIdentity = {
        pid: process.pid,
        hostname: "synthetic-shared-host",
        machineId: syntheticMachineA,
        bootId: syntheticBoot2,
        pidNamespace: "pid:[4026531836]",
      };
      const differingMachinePayload = makeSyntheticLockPayload({
        pid: deadPid,
        token: "other-machine-same-hostname",
        hostname: "synthetic-shared-host",
        machineId: syntheticMachineB,
        bootId: syntheticBoot1,
        pidNamespace: "pid:[4026539999]",
        processStartTicks: undefined,
        createdAt: Date.now() - 10_000,
      });
      writeFileSync(lockPath, differingMachinePayload, { mode: 0o600 });
      expect(() =>
        publishHostMetadata(sampleMeta("dummy-token-diff-machine", 45207), dir, {
          lockTimeoutMs: 70,
          platformOverride: "linux",
          getLockProcessIdentity: () => currentMachineA,
          readProcessStartTicks: () => undefined,
        }),
      ).toThrow(/Timed out waiting for host metadata lock/);
      expect(readFileSync(lockPath, "utf8")).toBe(differingMachinePayload);
      expect(existsSync(hostMetaPath)).toBe(false);
      unlinkSync(lockPath);

      // 4b. Same hostname + differing bootId + missing machineId on lock MUST fail closed.
      const missingLockMachinePayload = makeSyntheticLockPayload({
        pid: deadPid,
        token: "missing-lock-machine-id",
        hostname: "synthetic-shared-host",
        machineId: undefined,
        bootId: syntheticBoot1,
        pidNamespace: "pid:[4026531836]",
        processStartTicks: undefined,
        createdAt: Date.now() - 10_000,
      });
      writeFileSync(lockPath, missingLockMachinePayload, { mode: 0o600 });
      expect(() =>
        publishHostMetadata(sampleMeta("dummy-token-missing-lock-machine", 45208), dir, {
          lockTimeoutMs: 70,
          platformOverride: "linux",
          getLockProcessIdentity: () => currentMachineA,
          readProcessStartTicks: () => undefined,
        }),
      ).toThrow(/Timed out waiting for host metadata lock/);
      expect(readFileSync(lockPath, "utf8")).toBe(missingLockMachinePayload);
      expect(existsSync(hostMetaPath)).toBe(false);
      unlinkSync(lockPath);

      // 4c. Same hostname + differing bootId + BOTH missing machineId MUST fail closed.
      const currentNoMachine: LockProcessIdentity = {
        pid: process.pid,
        hostname: "synthetic-shared-host",
        machineId: undefined,
        bootId: syntheticBoot2,
        pidNamespace: "pid:[4026531836]",
      };
      writeFileSync(lockPath, missingLockMachinePayload, { mode: 0o600 });
      expect(() =>
        publishHostMetadata(sampleMeta("dummy-token-both-missing-machine", 45210), dir, {
          lockTimeoutMs: 70,
          platformOverride: "linux",
          getLockProcessIdentity: () => currentNoMachine,
          readProcessStartTicks: () => undefined,
        }),
      ).toThrow(/Timed out waiting for host metadata lock/);
      expect(readFileSync(lockPath, "utf8")).toBe(missingLockMachinePayload);
      expect(existsSync(hostMetaPath)).toBe(false);
      unlinkSync(lockPath);

      // 4d. Mismatched bootId with matching hostname AND matching non-empty machineId proves the
      // same machine rebooted -> reclaimable even if the numeric PID happens to be live after reboot!
      const rebootedPayload = makeSyntheticLockPayload({
        pid: process.pid,
        token: "pre-reboot-owner",
        hostname: "synthetic-shared-host",
        machineId: syntheticMachineA,
        bootId: syntheticBoot1,
        pidNamespace: "pid:[4026539999]",
        processStartTicks: undefined,
        createdAt: Date.now() - 10_000,
      });
      writeFileSync(lockPath, rebootedPayload, { mode: 0o600 });
      const cleanupRebooted = publishHostMetadata(
        sampleMeta("dummy-token-after-reboot", 45212),
        dir,
        {
          lockTimeoutMs: 200,
          platformOverride: "linux",
          getLockProcessIdentity: () => currentMachineA,
          readProcessStartTicks: () => undefined,
        },
      );
      expect(JSON.parse(readFileSync(hostMetaPath, "utf8")).hostToken).toBe(
        "dummy-token-after-reboot",
      );
      expect(existsSync(lockPath)).toBe(false);
      cleanupRebooted();
      expect(existsSync(hostMetaPath)).toBe(false);

      // 5. Reused PID with different processStartTicks proves the original owner died -> reclaimable!
      const differentStartTicks = String(BigInt(current.processStartTicks!) + 1n);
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
        { lockTimeoutMs: 200, ...syntheticCurrentOpts },
      );
      expect(JSON.parse(readFileSync(hostMetaPath, "utf8")).hostToken).toBe(
        "dummy-token-after-pid-reuse",
      );
      expect(existsSync(lockPath)).toBe(false);
      cleanupReused();
      expect(existsSync(hostMetaPath)).toBe(false);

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
          ...syntheticCurrentOpts,
        }),
      ).toThrow(/Timed out waiting for host metadata lock/);
      expect(readFileSync(lockPath, "utf8")).toBe(liveSameOwnerPayload);
      expect(existsSync(hostMetaPath)).toBe(false);
      unlinkSync(lockPath);

      // 7. Two same-hostname Linux machines with "uninitialized" /etc/machine-id both parse to
      // machineId=undefined, so differing boot IDs MUST fail closed instead of reclaiming live locks.
      const uninitMachineId = parseAndHashLinuxMachineId("uninitialized\n");
      expect(uninitMachineId).toBeUndefined();
      const uninitHostA: LockProcessIdentity = {
        pid: process.pid,
        hostname: "synthetic-uninit-host",
        machineId: uninitMachineId,
        bootId: syntheticBoot2,
        pidNamespace: "pid:[4026531836]",
      };
      const uninitHostBLock = makeSyntheticLockPayload({
        pid: deadPid,
        token: "uninit-host-b-live",
        hostname: "synthetic-uninit-host",
        machineId: uninitMachineId,
        bootId: syntheticBoot1,
        pidNamespace: "pid:[4026531836]",
        processStartTicks: undefined,
        createdAt: Date.now() - 10_000,
      });
      writeFileSync(lockPath, uninitHostBLock, { mode: 0o600 });
      expect(() =>
        publishHostMetadata(sampleMeta("dummy-token-uninit-fail-closed", 45213), dir, {
          lockTimeoutMs: 70,
          platformOverride: "linux",
          getLockProcessIdentity: () => uninitHostA,
          readProcessStartTicks: () => undefined,
        }),
      ).toThrow(/Timed out waiting for host metadata lock/);
      expect(readFileSync(lockPath, "utf8")).toBe(uninitHostBLock);
      expect(existsSync(hostMetaPath)).toBe(false);
      unlinkSync(lockPath);

      // 8. Hostname-only matching (no machineId AND no bootId) MUST NEVER permit local PID
      // reclamation on macOS (or any other platform, including Linux with constant init pidNamespace).
      const macHostnameOnlyCurrent: LockProcessIdentity = {
        pid: process.pid,
        hostname: "synthetic-mac.local",
        machineId: undefined,
        bootId: undefined,
        pidNamespace: undefined,
      };
      const macHostnameOnlyLock = makeSyntheticLockPayload({
        pid: deadPid,
        token: "other-mac-same-hostname-only",
        hostname: "synthetic-mac.local",
        machineId: undefined,
        bootId: undefined,
        pidNamespace: undefined,
        processStartTicks: undefined,
        createdAt: Date.now() - 10_000,
      });
      writeFileSync(lockPath, macHostnameOnlyLock, { mode: 0o600 });
      expect(() =>
        publishHostMetadata(sampleMeta("dummy-token-mac-hostname-only", 45214), dir, {
          lockTimeoutMs: 70,
          platformOverride: "darwin",
          checkDirectoryExtendedAcl: () => "none",
          getLockProcessIdentity: () => macHostnameOnlyCurrent,
        }),
      ).toThrow(/Timed out waiting for host metadata lock/);
      expect(readFileSync(lockPath, "utf8")).toBe(macHostnameOnlyLock);
      expect(existsSync(hostMetaPath)).toBe(false);
      unlinkSync(lockPath);

      // Linux with missing machineId AND missing bootId (even when default init pidNamespace matches)
      // must also fail closed rather than probing PID on hostname + default init ns alone.
      const linuxNoHostOrBootCurrent: LockProcessIdentity = {
        pid: process.pid,
        hostname: "synthetic-linux-box",
        machineId: undefined,
        bootId: undefined,
        pidNamespace: "pid:[4026531836]",
      };
      const linuxNoHostOrBootLock = makeSyntheticLockPayload({
        pid: deadPid,
        token: "other-linux-init-ns-only",
        hostname: "synthetic-linux-box",
        machineId: undefined,
        bootId: undefined,
        pidNamespace: "pid:[4026531836]",
        processStartTicks: undefined,
        createdAt: Date.now() - 10_000,
      });
      writeFileSync(lockPath, linuxNoHostOrBootLock, { mode: 0o600 });
      expect(() =>
        publishHostMetadata(sampleMeta("dummy-token-linux-no-host-boot", 45215), dir, {
          lockTimeoutMs: 70,
          platformOverride: "linux",
          getLockProcessIdentity: () => linuxNoHostOrBootCurrent,
          readProcessStartTicks: () => undefined,
        }),
      ).toThrow(/Timed out waiting for host metadata lock/);
      expect(readFileSync(lockPath, "utf8")).toBe(linuxNoHostOrBootLock);
      expect(existsSync(hostMetaPath)).toBe(false);
      unlinkSync(lockPath);

      // 9. macOS with real strong host/boot identity:
      // 9a. Two Macs with same hostname and different bootId/machineId fail closed.
      const macACurrent: LockProcessIdentity = {
        pid: process.pid,
        hostname: "synthetic-mac.local",
        machineId: syntheticMachineA,
        bootId: syntheticBoot2,
        pidNamespace: undefined,
      };
      const macBDiffLock = makeSyntheticLockPayload({
        pid: deadPid,
        token: "mac-b-live",
        hostname: "synthetic-mac.local",
        machineId: syntheticMachineB,
        bootId: syntheticBoot1,
        pidNamespace: undefined,
        processStartTicks: undefined,
        createdAt: Date.now() - 10_000,
      });
      writeFileSync(lockPath, macBDiffLock, { mode: 0o600 });
      expect(() =>
        publishHostMetadata(sampleMeta("dummy-token-mac-b-blocked", 45216), dir, {
          lockTimeoutMs: 70,
          platformOverride: "darwin",
          checkDirectoryExtendedAcl: () => "none",
          getLockProcessIdentity: () => macACurrent,
        }),
      ).toThrow(/Timed out waiting for host metadata lock/);
      expect(readFileSync(lockPath, "utf8")).toBe(macBDiffLock);
      expect(existsSync(hostMetaPath)).toBe(false);
      unlinkSync(lockPath);

      // 9b. Same Mac (matching hostname + machineId + bootId) reclaims a dead PID cleanly.
      const macASameBootDeadLock = makeSyntheticLockPayload({
        pid: deadPid,
        token: "mac-a-dead-pid",
        hostname: "synthetic-mac.local",
        machineId: syntheticMachineA,
        bootId: syntheticBoot2,
        pidNamespace: undefined,
        processStartTicks: undefined,
        createdAt: Date.now() - 10_000,
      });
      writeFileSync(lockPath, macASameBootDeadLock, { mode: 0o600 });
      const cleanupMacSameBoot = publishHostMetadata(
        sampleMeta("dummy-token-mac-same-boot", 45217),
        dir,
        {
          lockTimeoutMs: 200,
          platformOverride: "darwin",
          checkDirectoryExtendedAcl: () => "none",
          getLockProcessIdentity: () => macACurrent,
        },
      );
      expect(JSON.parse(readFileSync(hostMetaPath, "utf8")).hostToken).toBe(
        "dummy-token-mac-same-boot",
      );
      expect(existsSync(lockPath)).toBe(false);
      cleanupMacSameBoot();
      expect(existsSync(hostMetaPath)).toBe(false);

      // 9c. Same Mac after reboot (matching hostname + matching machineId + differing bootId)
      // reclaims even when the recorded PID happens to be live after reboot.
      const macARebootedLock = makeSyntheticLockPayload({
        pid: process.pid,
        token: "mac-a-pre-reboot",
        hostname: "synthetic-mac.local",
        machineId: syntheticMachineA,
        bootId: syntheticBoot1,
        pidNamespace: undefined,
        processStartTicks: undefined,
        createdAt: Date.now() - 10_000,
      });
      writeFileSync(lockPath, macARebootedLock, { mode: 0o600 });
      const cleanupMacRebooted = publishHostMetadata(
        sampleMeta("dummy-token-mac-rebooted", 45218),
        dir,
        {
          lockTimeoutMs: 200,
          platformOverride: "darwin",
          checkDirectoryExtendedAcl: () => "none",
          getLockProcessIdentity: () => macACurrent,
        },
      );
      expect(JSON.parse(readFileSync(hostMetaPath, "utf8")).hostToken).toBe(
        "dummy-token-mac-rebooted",
      );
      expect(existsSync(lockPath)).toBe(false);
      cleanupMacRebooted();
      expect(existsSync(hostMetaPath)).toBe(false);

      // 9d. Same Mac with matching bootId only (IOPlatformUUID unavailable) reclaims dead local PID,
      // while a different Mac with a different bootId and no machineId fails closed.
      const macBootOnlyCurrent: LockProcessIdentity = {
        pid: process.pid,
        hostname: "synthetic-mac.local",
        machineId: undefined,
        bootId: syntheticBoot1,
        pidNamespace: undefined,
      };
      const macBootOnlyDiffLock = makeSyntheticLockPayload({
        pid: deadPid,
        token: "mac-boot-only-other",
        hostname: "synthetic-mac.local",
        machineId: undefined,
        bootId: syntheticBoot2,
        pidNamespace: undefined,
        processStartTicks: undefined,
        createdAt: Date.now() - 10_000,
      });
      writeFileSync(lockPath, macBootOnlyDiffLock, { mode: 0o600 });
      expect(() =>
        publishHostMetadata(sampleMeta("dummy-token-mac-boot-only-diff", 45219), dir, {
          lockTimeoutMs: 70,
          platformOverride: "darwin",
          checkDirectoryExtendedAcl: () => "none",
          getLockProcessIdentity: () => macBootOnlyCurrent,
        }),
      ).toThrow(/Timed out waiting for host metadata lock/);
      expect(readFileSync(lockPath, "utf8")).toBe(macBootOnlyDiffLock);
      unlinkSync(lockPath);

      const macBootOnlySameLock = makeSyntheticLockPayload({
        pid: deadPid,
        token: "mac-boot-only-same-dead",
        hostname: "synthetic-mac.local",
        machineId: undefined,
        bootId: syntheticBoot1,
        pidNamespace: undefined,
        processStartTicks: undefined,
        createdAt: Date.now() - 10_000,
      });
      writeFileSync(lockPath, macBootOnlySameLock, { mode: 0o600 });
      const cleanupMacBootOnly = publishHostMetadata(
        sampleMeta("dummy-token-mac-boot-only-same", 45220),
        dir,
        {
          lockTimeoutMs: 200,
          platformOverride: "darwin",
          checkDirectoryExtendedAcl: () => "none",
          getLockProcessIdentity: () => macBootOnlyCurrent,
        },
      );
      expect(JSON.parse(readFileSync(hostMetaPath, "utf8")).hostToken).toBe(
        "dummy-token-mac-boot-only-same",
      );
      cleanupMacBootOnly();
      expect(existsSync(hostMetaPath)).toBe(false);

      // 10. Malformed stored bootId MUST NEVER be treated as evidence of a reboot (even with
      // matching hostname and machineId) and must leave a live-PID lockfile completely intact.
      for (const badBootId of [
        "invalid",
        "00000000-0000-0000-0000-000000000000",
        "not-a-uuid",
        ` ${syntheticBoot1} `,
      ]) {
        const malformedBootLiveLock = makeSyntheticLockPayload({
          pid: process.pid,
          token: `live-malformed-boot-${badBootId.trim()}`,
          hostname: "synthetic-shared-host",
          machineId: syntheticMachineA,
          bootId: badBootId,
          pidNamespace: "pid:[4026531836]",
          processStartTicks: undefined,
          createdAt: Date.now() - 10_000,
        });
        writeFileSync(lockPath, malformedBootLiveLock, { mode: 0o600 });
        expect(() =>
          publishHostMetadata(sampleMeta("dummy-token-malformed-boot-live", 45221), dir, {
            lockTimeoutMs: 70,
            platformOverride: "linux",
            getLockProcessIdentity: () => currentMachineA,
            readProcessStartTicks: () => undefined,
          }),
        ).toThrow(/Timed out waiting for host metadata lock/);
        expect(readFileSync(lockPath, "utf8")).toBe(malformedBootLiveLock);
        expect(existsSync(hostMetaPath)).toBe(false);
        unlinkSync(lockPath);

        // Even with a dead PID, a malformed bootId is treated as an unverified lock payload (fail closed).
        const malformedBootDeadLock = makeSyntheticLockPayload({
          pid: deadPid,
          token: `dead-malformed-boot-${badBootId.trim()}`,
          hostname: "synthetic-shared-host",
          machineId: syntheticMachineA,
          bootId: badBootId,
          pidNamespace: "pid:[4026531836]",
          processStartTicks: undefined,
          createdAt: Date.now() - 10_000,
        });
        writeFileSync(lockPath, malformedBootDeadLock, { mode: 0o600 });
        expect(() =>
          publishHostMetadata(sampleMeta("dummy-token-malformed-boot-dead", 45222), dir, {
            lockTimeoutMs: 70,
            platformOverride: "linux",
            getLockProcessIdentity: () => currentMachineA,
            readProcessStartTicks: () => undefined,
          }),
        ).toThrow(/Timed out waiting for host metadata lock/);
        expect(readFileSync(lockPath, "utf8")).toBe(malformedBootDeadLock);
        expect(existsSync(hostMetaPath)).toBe(false);
        unlinkSync(lockPath);
      }
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  test("enforces strict POSIX directory modes (0700 .peekfeed, no group-writable dirs) and Darwin extended ACL validation unconditionally", () => {
    // Unit tests for macOS `/bin/ls -ldeq --` extended ACL parser.
    expect(
      parseDarwinLsExtendedAclStatus(
        "drwxr-xr-x  5 alice  staff  160 Dec  7 16:00 /Users/alice/ws\n",
      ),
    ).toBe("none");
    expect(
      parseDarwinLsExtendedAclStatus(
        "drwxr-xr-x@ 5 alice  staff  160 Dec  7 16:00 /Users/alice/ws\n",
      ),
    ).toBe("none");
    // Standard macOS home-directory `deny delete` ACE is benign on both ancestors and .peekfeed.
    const denyDeleteAcl =
      "drwxr-xr-x+ 5 alice  staff  160 Dec  7 16:00 /Users/alice\n" +
      " 0: group:everyone deny delete\n";
    expect(parseDarwinLsExtendedAclStatus(denyDeleteAcl, { isTargetDir: false })).toBe("none");
    expect(parseDarwinLsExtendedAclStatus(denyDeleteAcl, { isTargetDir: true })).toBe("none");

    // Benign read-only extended ACL passes on a 0755 ancestor, but is rejected on 0700 .peekfeed.
    const readOnlyAcl =
      "drwxr-xr-x+ 5 alice  staff  160 Dec  7 16:00 /Users/alice/ws\n" +
      " 0: user:bob allow list,search,readattr,readextattr,readsecurity\n";
    expect(parseDarwinLsExtendedAclStatus(readOnlyAcl, { isTargetDir: false })).toBe("none");
    expect(parseDarwinLsExtendedAclStatus(readOnlyAcl, { isTargetDir: true })).toBe("present");

    // Every Darwin write/delete/modify/security/ownership/unknown permission must be rejected!
    for (const unsafePerm of [
      "add_file",
      "delete_child",
      "add_subdirectory",
      "delete",
      "write",
      "append",
      "writeattr",
      "writeextattr",
      "writesecurity",
      "chown",
      "list,add_file,search",
      "list,delete_child,file_inherit",
      "future_unknown_perm",
    ]) {
      const writableAcl =
        "drwxr-xr-x+ 5 alice  staff  160 Dec  7 16:00 /Users/alice/ws\n" +
        ` 0: user:bob allow ${unsafePerm}\n`;
      expect(parseDarwinLsExtendedAclStatus(writableAcl, { isTargetDir: false })).toBe("present");

      const inheritedWritableAcl =
        "drwxr-xr-x+ 5 alice  staff  160 Dec  7 16:00 /Users/alice/ws\n" +
        ` 0: group:staff inherited allow ${unsafePerm}\n`;
      expect(parseDarwinLsExtendedAclStatus(inheritedWritableAcl, { isTargetDir: false })).toBe(
        "present",
      );
    }

    // In BSD/macOS ls -le, `@` (extended attributes) masks `+` on line 0, while ACE lines still print.
    const xattrMaskedWritableAcl =
      "drwxr-xr-x@ 5 alice  staff  160 Dec  7 16:00 /Users/alice/ws\n" +
      " 0: user:bob allow add_file,delete_child\n";
    expect(parseDarwinLsExtendedAclStatus(xattrMaskedWritableAcl, { isTargetDir: false })).toBe(
      "present",
    );

    // Fail closed ("unknown") on empty, truncated (+ with no ACE lines), unexpected extra lines,
    // non-directory mode, or malformed ACE lines.
    expect(parseDarwinLsExtendedAclStatus("")).toBe("unknown");
    expect(
      parseDarwinLsExtendedAclStatus(
        "drwxr-xr-x+ 5 alice  staff  160 Dec  7 16:00 /Users/alice/ws\n",
      ),
    ).toBe("unknown");
    expect(
      parseDarwinLsExtendedAclStatus(
        "drwxr-xr-x  5 alice  staff  160 Dec  7 16:00 /Users/alice/ws\n" +
          " 0: user:bob allow list\n",
      ),
    ).toBe("unknown");
    expect(
      parseDarwinLsExtendedAclStatus(
        "lrwxr-xr-x  1 root   wheel  11 Dec  7 16:00 /tmp -> private/tmp\n",
      ),
    ).toBe("unknown");
    expect(
      parseDarwinLsExtendedAclStatus(
        "drwxr-xr-x+ 5 alice  staff  160 Dec  7 16:00 /Users/alice/ws\n" +
          " 0: malformed ace line\n",
      ),
    ).toBe("unknown");
    expect(
      parseDarwinLsExtendedAclStatus(
        "drwxr-xr-x+ 5 alice  staff  160 Dec  7 16:00 /Users/alice/ws\n" +
          " 0: user:bob allow list,\n",
      ),
    ).toBe("unknown");

    if (process.platform === "win32" || typeof process.getuid !== "function") {
      return;
    }
    const uid = process.getuid();

    // Explicitly construct both a workspace directly under tmpdir() and a private 0700 parent
    // without assuming os.tmpdir() is /tmp or has any particular permission bits.
    const privateParent = makeTempDir("host-meta-private-parent");
    const directWs = makeTempDir("host-meta-direct-ws");
    const linkTarget = makeTempDir("host-meta-ancestor-link-target");
    try {
      chmodSync(privateParent, 0o700);
      expect(statSync(privateParent).mode & 0o777).toBe(0o700);
      const directPeekfeed = resolve(directWs, ".peekfeed");

      // 1. World-writable workspace is strictly rejected.
      chmodSync(directWs, 0o777);
      expect(() =>
        publishHostMetadata(sampleMeta("dummy-token-world-ws", 46001), directWs),
      ).toThrow(/world-writable/);
      expect(existsSync(directPeekfeed)).toBe(false);

      // 2. Non-root sticky world-writable directory (0o1777 owned by current user) is rejected
      // (sticky bit only exempts root-owned ancestors like /tmp).
      if (uid !== 0) {
        chmodSync(directWs, 0o1777);
        expect(() =>
          publishHostMetadata(sampleMeta("dummy-token-user-sticky", 46003), directWs),
        ).toThrow(/world-writable/);
        expect(existsSync(directPeekfeed)).toBe(false);
      }

      // 3. Group-writable workspaces (0770 and 0775) are strictly rejected on POSIX — even when
      // owned by the current user and primary group (no UPG database bypass).
      for (const groupWritableMode of [0o770, 0o775]) {
        chmodSync(directWs, groupWritableMode);
        expect(() =>
          publishHostMetadata(
            sampleMeta(`dummy-token-group-ws-${groupWritableMode.toString(8)}`, 46004),
            directWs,
          ),
        ).toThrow(/group-writable/);
        expect(existsSync(directPeekfeed)).toBe(false);
      }

      // 4. Group-writable (0770 / 0775) AND non-0700 (0755 / 0750 / 0711) .peekfeed directories
      // under a clean 0755 workspace are strictly rejected (OpenSSH StrictModes 0700 on .peekfeed).
      chmodSync(directWs, 0o755);
      mkdirSync(directPeekfeed, { mode: 0o700 });
      for (const groupWritableMode of [0o770, 0o775]) {
        chmodSync(directPeekfeed, groupWritableMode);
        expect(() =>
          publishHostMetadata(
            sampleMeta(`dummy-token-group-peekfeed-${groupWritableMode.toString(8)}`, 46005),
            directWs,
          ),
        ).toThrow(/group-writable/);
        expect(existsSync(resolve(directPeekfeed, "host.json"))).toBe(false);
      }
      for (const nonStrictMode of [0o755, 0o750, 0o711]) {
        chmodSync(directPeekfeed, nonStrictMode);
        expect(() =>
          publishHostMetadata(
            sampleMeta(`dummy-token-nonstrict-peekfeed-${nonStrictMode.toString(8)}`, 46006),
            directWs,
          ),
        ).toThrow(/strict 0700 permissions/);
        expect(existsSync(resolve(directPeekfeed, "host.json"))).toBe(false);
      }

      // 5. Synthetic macOS (darwin) regression tests: extended ACL checks run INDEPENDENTLY of
      // the POSIX group-write bit on both 0755 ancestors and 0700 .peekfeed.
      chmodSync(directWs, 0o755);
      chmodSync(directPeekfeed, 0o700);
      const checkedDarwinPaths: Array<{ path: string; isTargetDir: boolean }> = [];

      // 5a. 0755 workspace with a writable macOS extended ACL (`add_file` / `delete_child`) MUST reject!
      const writableWsLsOutput =
        `drwxr-xr-x+ 3 alice staff 96 Dec  7 16:00 ${directWs}\n` +
        " 0: user:bob allow list,add_file,delete_child\n";
      const cleanPeekfeedLsOutput = `drwx------  2 alice staff 64 Dec  7 16:00 ${directPeekfeed}\n`;
      expect(() =>
        publishHostMetadata(sampleMeta("dummy-token-darwin-755-writable-acl", 46022), directWs, {
          platformOverride: "darwin",
          checkDirectoryExtendedAcl: (p, ctx) => {
            checkedDarwinPaths.push({ path: p, isTargetDir: Boolean(ctx?.isTargetDir) });
            if (p === directWs) {
              return parseDarwinLsExtendedAclStatus(writableWsLsOutput, ctx);
            }
            return parseDarwinLsExtendedAclStatus(cleanPeekfeedLsOutput, ctx);
          },
        }),
      ).toThrow(/unsafe extended ACL/);
      expect(existsSync(resolve(directPeekfeed, "host.json"))).toBe(false);
      expect(checkedDarwinPaths.some((entry) => entry.path === directWs && !entry.isTargetDir)).toBe(
        true,
      );

      // 5b. 0700 .peekfeed with an extended `allow` ACL MUST reject even when 0755 workspace is clean!
      const writablePeekfeedLsOutput =
        `drwx------+ 2 alice staff 64 Dec  7 16:00 ${directPeekfeed}\n` +
        " 0: user:bob allow add_file,delete_child\n";
      const cleanWsLsOutput = `drwxr-xr-x  3 alice staff 96 Dec  7 16:00 ${directWs}\n`;
      expect(() =>
        publishHostMetadata(sampleMeta("dummy-token-darwin-700-peekfeed-acl", 46023), directWs, {
          platformOverride: "darwin",
          checkDirectoryExtendedAcl: (p, ctx) => {
            if (p === directPeekfeed) {
              return parseDarwinLsExtendedAclStatus(writablePeekfeedLsOutput, ctx);
            }
            return parseDarwinLsExtendedAclStatus(cleanWsLsOutput, ctx);
          },
        }),
      ).toThrow(/unsafe extended ACL/);
      expect(existsSync(resolve(directPeekfeed, "host.json"))).toBe(false);

      // 5c. Failed / unknown Darwin ACL inspection MUST fail closed on 0755/0700!
      expect(() =>
        publishHostMetadata(sampleMeta("dummy-token-darwin-acl-unknown", 46024), directWs, {
          platformOverride: "darwin",
          checkDirectoryExtendedAcl: () => "unknown",
        }),
      ).toThrow(/verified absence of unsafe extended ACL/);
      expect(existsSync(resolve(directPeekfeed, "host.json"))).toBe(false);

      if (process.platform !== "darwin") {
        // Without an injected hook on non-Darwin, `/bin/ls -ldeq` fails -> fails closed!
        expect(() =>
          publishHostMetadata(sampleMeta("dummy-token-darwin-ls-fail-closed", 46025), directWs, {
            platformOverride: "darwin",
          }),
        ).toThrow(/verified absence of unsafe extended ACL/);
        expect(existsSync(resolve(directPeekfeed, "host.json"))).toBe(false);
      }

      // 5d. Benign read-only ACL or absent ACL (and `group:everyone deny delete`) on 0755 workspace
      // with clean 0700 .peekfeed PASSES cleanly on darwin!
      const darwinVerifiedPaths = new Set<string>();
      const benignReadOnlyWsLsOutput =
        `drwxr-xr-x+ 3 alice staff 96 Dec  7 16:00 ${directWs}\n` +
        " 0: group:everyone deny delete\n" +
        " 1: user:bob allow list,search,readattr,readextattr,readsecurity\n";
      const cleanupDarwinBenign = publishHostMetadata(
        sampleMeta("dummy-token-darwin-755-benign-acl", 46026),
        directWs,
        {
          platformOverride: "darwin",
          checkDirectoryExtendedAcl: (p, ctx) => {
            darwinVerifiedPaths.add(p);
            if (p === directWs) {
              return parseDarwinLsExtendedAclStatus(benignReadOnlyWsLsOutput, ctx);
            }
            return parseDarwinLsExtendedAclStatus(cleanPeekfeedLsOutput, ctx);
          },
        },
      );
      expect(darwinVerifiedPaths.has(directWs)).toBe(true);
      expect(darwinVerifiedPaths.has(directPeekfeed)).toBe(true);
      expect(JSON.parse(readFileSync(resolve(directPeekfeed, "host.json"), "utf8")).hostToken).toBe(
        "dummy-token-darwin-755-benign-acl",
      );
      cleanupDarwinBenign();
      expect(existsSync(resolve(directPeekfeed, "host.json"))).toBe(false);

      // Absent ACL on 0755 workspace + absent ACL on 0700 .peekfeed also passes cleanly on darwin.
      const cleanupDarwinAbsent = publishHostMetadata(
        sampleMeta("dummy-token-darwin-755-absent-acl", 46027),
        directWs,
        {
          platformOverride: "darwin",
          checkDirectoryExtendedAcl: (_p, ctx) =>
            parseDarwinLsExtendedAclStatus(cleanWsLsOutput, ctx),
        },
      );
      expect(JSON.parse(readFileSync(resolve(directPeekfeed, "host.json"), "utf8")).hostToken).toBe(
        "dummy-token-darwin-755-absent-acl",
      );
      cleanupDarwinAbsent();
      expect(existsSync(resolve(directPeekfeed, "host.json"))).toBe(false);

      // 6. Beneath an explicitly 0700 parent: world-writable and group-writable (0770/0775)
      // workspaces and .peekfeed directories are ALL rejected unconditionally.
      const nestedWorldWs = resolve(privateParent, "world-ws");
      mkdirSync(nestedWorldWs, { mode: 0o700 });
      chmodSync(nestedWorldWs, 0o777);
      expect(() =>
        publishHostMetadata(sampleMeta("dummy-token-nested-world", 46011), nestedWorldWs),
      ).toThrow(/world-writable/);

      const nestedSafeWs = resolve(privateParent, "safe-ws");
      mkdirSync(resolve(nestedSafeWs, ".peekfeed"), { recursive: true, mode: 0o700 });
      chmodSync(resolve(nestedSafeWs, ".peekfeed"), 0o777);
      expect(() =>
        publishHostMetadata(sampleMeta("dummy-token-peekfeed-world", 46012), nestedSafeWs),
      ).toThrow(/world-writable/);

      const nestedGroupWs = resolve(privateParent, "group-ws");
      mkdirSync(nestedGroupWs, { mode: 0o755 });
      for (const groupWritableMode of [0o770, 0o775]) {
        chmodSync(nestedGroupWs, groupWritableMode);
        expect(() =>
          publishHostMetadata(
            sampleMeta(`dummy-token-nested-group-ws-${groupWritableMode.toString(8)}`, 46017),
            nestedGroupWs,
          ),
        ).toThrow(/group-writable/);
        expect(existsSync(resolve(nestedGroupWs, ".peekfeed"))).toBe(false);
      }

      const nestedGroupPeekfeedWs = resolve(privateParent, "group-peekfeed-ws");
      mkdirSync(nestedGroupPeekfeedWs, { mode: 0o755 });
      chmodSync(nestedGroupPeekfeedWs, 0o755);
      const nestedGroupPeekfeed = resolve(nestedGroupPeekfeedWs, ".peekfeed");
      mkdirSync(nestedGroupPeekfeed, { mode: 0o700 });
      for (const groupWritableMode of [0o770, 0o775]) {
        chmodSync(nestedGroupPeekfeed, groupWritableMode);
        expect(() =>
          publishHostMetadata(
            sampleMeta(`dummy-token-nested-group-peekfeed-${groupWritableMode.toString(8)}`, 46019),
            nestedGroupPeekfeedWs,
          ),
        ).toThrow(/group-writable/);
        expect(existsSync(resolve(nestedGroupPeekfeed, "host.json"))).toBe(false);
      }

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

  test("publishHostMetadataAsync and launcher share replacement keep timers and HTTP requests responsive during lock contention", async () => {
    const dir = makeTempDir("host-meta-async-nonblocking");
    const peekfeedDir = resolve(dir, ".peekfeed");
    const hostMetaPath = resolve(peekfeedDir, "host.json");
    const lockPath = resolve(dir, HOST_META_LOCK_FILE);

    // Part A: Direct publishHostMetadataAsync stays off the event loop while waiting on a contested lock.
    const pingServer = createServer((_req, res) => {
      res.writeHead(200, { "Content-Type": "text/plain" });
      res.end("pong");
    });
    await new Promise<void>((resolveListen) => pingServer.listen(0, "127.0.0.1", resolveListen));
    const pingAddr = pingServer.address();
    const pingPort = typeof pingAddr === "object" && pingAddr ? pingAddr.port : 0;

    let launcher: PeekfeedLauncherServer | undefined;
    try {
      mkdirSync(peekfeedDir, { recursive: true, mode: 0o700 });
      const liveLock = makeSyntheticLockPayload({ pid: process.pid, token: "async-contender-a" });
      writeFileSync(lockPath, liveLock, { mode: 0o600 });

      let timerTicks = 0;
      const timer = setInterval(() => {
        timerTicks += 1;
      }, 15);
      let publishResolved = false;

      const publishPromise = publishHostMetadataAsync(
        sampleMeta("dummy-token-async-published", 46201),
        dir,
        { lockTimeoutMs: 2000 },
      ).then((cleanup) => {
        publishResolved = true;
        return cleanup;
      });

      try {
        // While publishHostMetadataAsync waits on host.lock, timers and HTTP requests must remain responsive.
        const httpLatencies: number[] = [];
        for (let i = 0; i < 3; i += 1) {
          await Bun.sleep(35);
          expect(publishResolved).toBe(false);
          const startedAt = Date.now();
          const res = await fetch(`http://127.0.0.1:${pingPort}/ping`, {
            signal: AbortSignal.timeout(500),
          });
          expect(res.status).toBe(200);
          expect(await res.text()).toBe("pong");
          httpLatencies.push(Date.now() - startedAt);
        }
        expect(timerTicks).toBeGreaterThanOrEqual(4);
        expect(Math.max(...httpLatencies)).toBeLessThan(250);
        expect(publishResolved).toBe(false);

        // Release lock; publishPromise completes and writes host.json cleanly.
        unlinkSync(lockPath);
        const cleanupAsync = await publishPromise;
        expect(publishResolved).toBe(true);
        expect(JSON.parse(readFileSync(hostMetaPath, "utf8")).hostToken).toBe(
          "dummy-token-async-published",
        );

        // Cleanup also stays off the event loop when contested.
        writeFileSync(lockPath, liveLock, { mode: 0o600 });
        const ticksBeforeCleanup = timerTicks;
        let cleanupDone = false;
        const cleanupPromise = cleanupAsync().then(() => {
          cleanupDone = true;
        });
        await Bun.sleep(80);
        expect(cleanupDone).toBe(false);
        expect(timerTicks).toBeGreaterThanOrEqual(ticksBeforeCleanup + 2);
        unlinkSync(lockPath);
        await cleanupPromise;
        expect(existsSync(hostMetaPath)).toBe(false);
      } finally {
        clearInterval(timer);
        if (existsSync(lockPath)) {
          unlinkSync(lockPath);
        }
      }

      // Part B: Real PeekfeedLauncherServer share replacement keeps active Share A and launcher
      // endpoints responsive while Share B waits on a contested host.lock.
      const launcherWs = resolve(dir, "launcher-ws");
      mkdirSync(launcherWs, { recursive: true, mode: 0o700 });
      const launcherLockPath = resolve(launcherWs, HOST_META_LOCK_FILE);
      const launcherHostMetaPath = resolve(launcherWs, ".peekfeed/host.json");

      launcher = new PeekfeedLauncherServer({
        workspaceDir: launcherWs,
        discoverOptions: {
          workspaceDir: launcherWs,
          includeDefaultAgentDirs: false,
        },
        renderHtml: () => "<!doctype html><html><body>picker</body></html>",
        consentConfigDir: resolve(dir, "launcher-consents"),
        controlFilePath: resolve(dir, "launcher-control.json"),
      });
      const started = await launcher.start();
      const bootstrapRes = await fetch(`${started.localUrl}/api/launcher/bootstrap`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Origin: started.localUrl,
          "Sec-Fetch-Site": "same-origin",
        },
        body: JSON.stringify({ bootstrap: started.bootstrapToken }),
        signal: AbortSignal.timeout(2000),
      });
      expect(bootstrapRes.status).toBe(200);
      const { sessionBearer } = (await bootstrapRes.json()) as { sessionBearer: string };
      const getHeaders = {
        Authorization: `Bearer ${sessionBearer}`,
        "Sec-Fetch-Site": "same-origin",
      };
      const postHeaders = {
        "Content-Type": "application/json",
        Authorization: `Bearer ${sessionBearer}`,
        Origin: started.localUrl,
        "Sec-Fetch-Site": "same-origin",
      };

      // Start Share A cleanly.
      const startARes = await fetch(`${started.localUrl}/api/launcher/start`, {
        method: "POST",
        headers: postHeaders,
        body: JSON.stringify({
          clientRequestId: randomUUID(),
          target: { kind: "demo", title: "Synthetic Share A" },
          level: "activity_only",
          admissionMode: "auto",
          online: false,
        }),
        signal: AbortSignal.timeout(2000),
      });
      expect(startARes.status).toBe(200);
      const shareA = (await startARes.json()) as ActiveShareSummary;
      expect(existsSync(launcherHostMetaPath)).toBe(true);

      // Hold a live host.lock and begin replacing Share A with Share B.
      writeFileSync(
        launcherLockPath,
        makeSyntheticLockPayload({ pid: process.pid, token: "launcher-replace-contender" }),
        { mode: 0o600 },
      );

      let replaceSettled = false;
      const replacePromise = fetch(`${started.localUrl}/api/launcher/start`, {
        method: "POST",
        headers: postHeaders,
        body: JSON.stringify({
          clientRequestId: randomUUID(),
          target: { kind: "demo", title: "Synthetic Share B" },
          level: "activity_only",
          admissionMode: "auto",
          online: false,
        }),
        signal: AbortSignal.timeout(4000),
      }).then((response) => {
        replaceSettled = true;
        return response;
      });

      let launcherTimerTicks = 0;
      const launcherTimer = setInterval(() => {
        launcherTimerTicks += 1;
      }, 15);

      try {
        await Bun.sleep(100);
        expect(replaceSettled).toBe(false);
        expect(launcherTimerTicks).toBeGreaterThanOrEqual(4);

        // Both the launcher HTTP server (/api/launcher/sessions) and active Share A's guest
        // sidecar (/api/info) must answer promptly while Share B is waiting on host.lock.
        const sessionsRes = await fetch(`${started.localUrl}/api/launcher/sessions`, {
          headers: getHeaders,
          signal: AbortSignal.timeout(500),
        });
        expect(sessionsRes.status).toBe(200);

        const shareAInfoRes = await fetch(`${shareA.localUrl}/api/info`, {
          signal: AbortSignal.timeout(500),
        });
        expect(shareAInfoRes.status).toBe(200);
        const shareAInfo = (await shareAInfoRes.json()) as {
          streamId?: string;
          state?: string;
        };
        expect(typeof shareAInfo.streamId).toBe("string");
        expect(shareAInfo.state).toBe("active");
        expect(replaceSettled).toBe(false);

        // Release host.lock and verify Share B commits and replaces Share A cleanly.
        unlinkSync(launcherLockPath);
        const startBRes = await replacePromise;
        expect(startBRes.status).toBe(200);
        const shareB = (await startBRes.json()) as ActiveShareSummary;
        expect(shareB.shareId).not.toBe(shareA.shareId);
        const publishedAfterB = JSON.parse(readFileSync(launcherHostMetaPath, "utf8")) as {
          shareUrl: string;
        };
        expect(publishedAfterB.shareUrl).toBe(shareB.shareUrl);
      } finally {
        clearInterval(launcherTimer);
        if (existsSync(launcherLockPath)) {
          unlinkSync(launcherLockPath);
        }
        await replacePromise.catch(() => undefined);
      }
    } finally {
      await launcher?.close();
      await new Promise<void>((resolveClose) => pingServer.close(() => resolveClose()));
      rmSync(dir, { recursive: true, force: true });
    }
  });

  test("publishHostMetadataAsync and PeekfeedLauncherServer keep HTTP requests responsive during delayed async Darwin ACL checks and deduplicate ancestor checks", async () => {
    if (process.platform === "win32" || typeof process.getuid !== "function") {
      return;
    }
    const dir = makeTempDir("host-meta-async-darwin-acl");
    const peekfeedDir = resolve(dir, ".peekfeed");
    const hostMetaPath = resolve(peekfeedDir, "host.json");

    const pingServer = createServer((_req, res) => {
      res.writeHead(200, { "Content-Type": "text/plain" });
      res.end("pong");
    });
    await new Promise<void>((resolveListen) => pingServer.listen(0, "127.0.0.1", resolveListen));
    const pingAddr = pingServer.address();
    const pingPort = typeof pingAddr === "object" && pingAddr ? pingAddr.port : 0;

    let launcher: PeekfeedLauncherServer | undefined;
    let releaseCurrentGate: (() => void) | undefined;
    try {
      // Part A: Direct publishHostMetadataAsync stays non-blocking while an async Darwin ACL
      // check is pending, deduplicates unchanged ancestor checks, and catches mid-await chmods.
      const publishCounts = new Map<string, number>();
      const cleanupCounts = new Map<string, number>();
      let phase: "publish" | "cleanup" = "publish";
      let pauseNextAclCheck = true;
      let notifyAclEntered: (() => void) | undefined;
      let aclEnteredPromise = new Promise<void>((resolveEntered) => {
        notifyAclEntered = resolveEntered;
      });
      let aclGatePromise = new Promise<void>((resolveGate) => {
        releaseCurrentGate = resolveGate;
      });

      const resetAclGate = () => {
        pauseNextAclCheck = true;
        aclEnteredPromise = new Promise<void>((resolveEntered) => {
          notifyAclEntered = resolveEntered;
        });
        aclGatePromise = new Promise<void>((resolveGate) => {
          releaseCurrentGate = resolveGate;
        });
      };

      let publishResolved = false;
      const publishPromise = publishHostMetadataAsync(
        sampleMeta("dummy-token-async-darwin-acl", 46301),
        dir,
        {
          platformOverride: "darwin",
          checkDirectoryExtendedAclAsync: async (checkedPath) => {
            const counts = phase === "publish" ? publishCounts : cleanupCounts;
            counts.set(checkedPath, (counts.get(checkedPath) ?? 0) + 1);
            if (pauseNextAclCheck && checkedPath === dir) {
              pauseNextAclCheck = false;
              notifyAclEntered?.();
              await aclGatePromise;
            }
            return "none";
          },
        },
      ).then((cleanup) => {
        publishResolved = true;
        return cleanup;
      });

      await aclEnteredPromise;
      expect(publishResolved).toBe(false);

      // While Darwin ACL validation is pending, HTTP requests and timers must complete promptly.
      let timerTicks = 0;
      const timer = setInterval(() => {
        timerTicks += 1;
      }, 15);
      try {
        const startedAt = Date.now();
        const pingRes = await fetch(`http://127.0.0.1:${pingPort}/ping`, {
          signal: AbortSignal.timeout(500),
        });
        expect(pingRes.status).toBe(200);
        expect(await pingRes.text()).toBe("pong");
        expect(Date.now() - startedAt).toBeLessThan(250);
        await Bun.sleep(60);
        expect(timerTicks).toBeGreaterThanOrEqual(2);
        expect(publishResolved).toBe(false);
      } finally {
        clearInterval(timer);
      }

      releaseCurrentGate?.();
      const cleanupAsync = await publishPromise;
      expect(publishResolved).toBe(true);
      expect(JSON.parse(readFileSync(hostMetaPath, "utf8")).hostToken).toBe(
        "dummy-token-async-darwin-acl",
      );
      // Unchanged ancestors are checked at most twice (entry + fresh pre-rename commit), and the
      // workspace dir itself is checked at most 3 times when newly creating `.peekfeed` bumps its
      // ctime — instead of 16 redundant subprocess checks across staging/locking/release/cleanup.
      expect(publishCounts.get("/") ?? 0).toBeGreaterThanOrEqual(1);
      expect(publishCounts.get("/") ?? 0).toBeLessThanOrEqual(2);
      expect(publishCounts.get(dir) ?? 0).toBeGreaterThanOrEqual(1);
      expect(publishCounts.get(dir) ?? 0).toBeLessThanOrEqual(3);

      // Cleanup also keeps the event loop responsive during pending async Darwin ACL checks
      // and deduplicates redundant ancestor re-checks.
      phase = "cleanup";
      resetAclGate();
      let cleanupResolved = false;
      const cleanupPromise = cleanupAsync().then(() => {
        cleanupResolved = true;
      });

      await aclEnteredPromise;
      expect(cleanupResolved).toBe(false);
      const cleanupPingStarted = Date.now();
      const cleanupPingRes = await fetch(`http://127.0.0.1:${pingPort}/ping`, {
        signal: AbortSignal.timeout(500),
      });
      expect(cleanupPingRes.status).toBe(200);
      expect(Date.now() - cleanupPingStarted).toBeLessThan(250);
      expect(cleanupResolved).toBe(false);

      releaseCurrentGate?.();
      await cleanupPromise;
      expect(cleanupResolved).toBe(true);
      expect(existsSync(hostMetaPath)).toBe(false);
      expect(cleanupCounts.get(dir) ?? 0).toBeGreaterThanOrEqual(1);
      expect(cleanupCounts.get(dir) ?? 0).toBeLessThanOrEqual(2);

      // Mid-await TOCTOU check: if a directory's mode changes while async ACL inspection is pending,
      // publishHostMetadataAsync must reject fail-closed without writing host.json.
      const toctouWs = resolve(dir, "toctou-ws");
      mkdirSync(toctouWs, { mode: 0o755 });
      await expect(
        publishHostMetadataAsync(sampleMeta("dummy-token-async-toctou", 46302), toctouWs, {
          platformOverride: "darwin",
          checkDirectoryExtendedAclAsync: async (checkedPath) => {
            if (checkedPath === toctouWs) {
              chmodSync(toctouWs, 0o777);
            }
            return "none";
          },
        }),
      ).rejects.toThrow(/verified absence of unsafe extended ACL/);
      expect(existsSync(resolve(toctouWs, ".peekfeed", "host.json"))).toBe(false);
      chmodSync(toctouWs, 0o755);

      if (process.platform !== "darwin") {
        // Without a hook on non-Darwin, async `/bin/ls -ldeq` fails closed without throwing unhandled errors.
        await expect(
          publishHostMetadataAsync(sampleMeta("dummy-token-async-darwin-ls-fail", 46303), dir, {
            platformOverride: "darwin",
          }),
        ).rejects.toThrow(/verified absence of unsafe extended ACL/);
      }

      // Part B: Real PeekfeedLauncherServer keeps HTTP requests to the launcher and active share
      // responsive while Darwin ACL validation is pending during share start/replacement and stop.
      const launcherWs = resolve(dir, "launcher-darwin-ws");
      mkdirSync(launcherWs, { mode: 0o700 });
      const launcherHostMetaPath = resolve(launcherWs, ".peekfeed", "host.json");

      let launcherPauseActive = false;
      let notifyLauncherAclEntered: (() => void) | undefined;
      let launcherAclEntered = new Promise<void>((resolveEntered) => {
        notifyLauncherAclEntered = resolveEntered;
      });
      let launcherAclGate = Promise.resolve();
      let releaseLauncherAclGate: (() => void) | undefined;

      const armLauncherAclDelay = () => {
        launcherPauseActive = true;
        launcherAclEntered = new Promise<void>((resolveEntered) => {
          notifyLauncherAclEntered = resolveEntered;
        });
        launcherAclGate = new Promise<void>((resolveGate) => {
          releaseLauncherAclGate = resolveGate;
        });
      };

      launcher = new PeekfeedLauncherServer({
        workspaceDir: launcherWs,
        discoverOptions: {
          workspaceDir: launcherWs,
          includeDefaultAgentDirs: false,
        },
        renderHtml: () => "<!doctype html><html><body>picker</body></html>",
        consentConfigDir: resolve(dir, "launcher-darwin-consents"),
        controlFilePath: resolve(dir, "launcher-darwin-control.json"),
        hostMetaOptions: {
          platformOverride: "darwin",
          checkDirectoryExtendedAclAsync: async (checkedPath) => {
            if (launcherPauseActive && checkedPath === launcherWs) {
              launcherPauseActive = false;
              notifyLauncherAclEntered?.();
              await launcherAclGate;
            }
            return "none";
          },
        },
      });

      const started = await launcher.start();
      const bootstrapRes = await fetch(`${started.localUrl}/api/launcher/bootstrap`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Origin: started.localUrl,
          "Sec-Fetch-Site": "same-origin",
        },
        body: JSON.stringify({ bootstrap: started.bootstrapToken }),
        signal: AbortSignal.timeout(2000),
      });
      expect(bootstrapRes.status).toBe(200);
      const { sessionBearer } = (await bootstrapRes.json()) as { sessionBearer: string };
      const getHeaders = {
        Authorization: `Bearer ${sessionBearer}`,
        "Sec-Fetch-Site": "same-origin",
      };
      const postHeaders = {
        "Content-Type": "application/json",
        Authorization: `Bearer ${sessionBearer}`,
        Origin: started.localUrl,
        "Sec-Fetch-Site": "same-origin",
      };

      // Start Share A immediately.
      const startARes = await fetch(`${started.localUrl}/api/launcher/start`, {
        method: "POST",
        headers: postHeaders,
        body: JSON.stringify({
          clientRequestId: randomUUID(),
          target: { kind: "demo", title: "Synthetic Darwin Share A" },
          level: "activity_only",
          admissionMode: "auto",
          online: false,
        }),
        signal: AbortSignal.timeout(2000),
      });
      expect(startARes.status).toBe(200);
      const shareA = (await startARes.json()) as ActiveShareSummary;
      expect(existsSync(launcherHostMetaPath)).toBe(true);

      // Arm delayed async Darwin ACL validation and start Share B replacement.
      armLauncherAclDelay();
      let startBSettled = false;
      const startBPromise = fetch(`${started.localUrl}/api/launcher/start`, {
        method: "POST",
        headers: postHeaders,
        body: JSON.stringify({
          clientRequestId: randomUUID(),
          target: { kind: "demo", title: "Synthetic Darwin Share B" },
          level: "activity_only",
          admissionMode: "auto",
          online: false,
        }),
        signal: AbortSignal.timeout(4000),
      }).then((response) => {
        startBSettled = true;
        return response;
      });

      let shareBId = "";
      try {
        await launcherAclEntered;
        expect(startBSettled).toBe(false);

        // Launcher HTTP endpoint and active Share A endpoint must both respond promptly while
        // Darwin ACL validation is pending.
        const reqStartedAt = Date.now();
        const sessionsRes = await fetch(`${started.localUrl}/api/launcher/sessions`, {
          headers: getHeaders,
          signal: AbortSignal.timeout(500),
        });
        expect(sessionsRes.status).toBe(200);
        const shareAInfoRes = await fetch(`${shareA.localUrl}/api/info`, {
          signal: AbortSignal.timeout(500),
        });
        expect(shareAInfoRes.status).toBe(200);
        expect(Date.now() - reqStartedAt).toBeLessThan(350);
        expect(startBSettled).toBe(false);

        releaseLauncherAclGate?.();
        const startBRes = await startBPromise;
        expect(startBRes.status).toBe(200);
        const shareB = (await startBRes.json()) as ActiveShareSummary;
        shareBId = shareB.shareId;
        expect(shareB.shareId).not.toBe(shareA.shareId);
        expect(JSON.parse(readFileSync(launcherHostMetaPath, "utf8")).shareUrl).toBe(
          shareB.shareUrl,
        );
      } finally {
        releaseLauncherAclGate?.();
        await startBPromise.catch(() => undefined);
      }

      // Also verify launcher remains responsive while async Darwin ACL validation is pending during stop.
      armLauncherAclDelay();
      let stopSettled = false;
      const stopPromise = fetch(
        `${started.localUrl}/api/host/shares/${encodeURIComponent(shareBId)}/stop`,
        {
          method: "POST",
          headers: postHeaders,
          body: JSON.stringify({}),
          signal: AbortSignal.timeout(4000),
        },
      ).then((response) => {
        stopSettled = true;
        return response;
      });
      try {
        await launcherAclEntered;
        expect(stopSettled).toBe(false);
        const stopCheckStarted = Date.now();
        const sessionsRes = await fetch(`${started.localUrl}/api/launcher/sessions`, {
          headers: getHeaders,
          signal: AbortSignal.timeout(500),
        });
        expect(sessionsRes.status).toBe(200);
        expect(Date.now() - stopCheckStarted).toBeLessThan(350);
        expect(stopSettled).toBe(false);

        releaseLauncherAclGate?.();
        const stopRes = await stopPromise;
        expect(stopRes.status).toBe(200);
        expect(existsSync(launcherHostMetaPath)).toBe(false);
      } finally {
        releaseLauncherAclGate?.();
        await stopPromise.catch(() => undefined);
      }
    } finally {
      releaseCurrentGate?.();
      await launcher?.close();
      await new Promise<void>((resolveClose) => pingServer.close(() => resolveClose()));
      rmSync(dir, { recursive: true, force: true });
    }
  });

  test("publishHostMetadataAsync and launcher replacement run Windows ACL checks asynchronously without blocking active share HTTP requests, cancellation, or identity rechecks", async () => {
    const dir = mkdtempSync(resolve(tmpdir(), "peekfeed-win-async-acl-"));
    const prevSystemRoot = process.env.SystemRoot;
    const prevWindir = process.env.WINDIR;
    process.env.SystemRoot = "C:\\Windows";
    const userSid = "S-1-5-21-3623811015-3361044348-30300820-1013";
    const otherUserSid = "S-1-5-21-3623811015-3361044348-30300820-1099";
    const WIN_FULL = 0x001f01ff;
    const WIN_READ = 0x001200a9;

    const makePrivateSd = (isDir: boolean) => ({
      ownerSid: userSid,
      protected: true,
      aces: [
        {
          sid: userSid,
          type: "Allow" as const,
          rights: WIN_FULL,
          inherited: false,
          inheritanceFlags: isDir ? 3 : 0,
          propagationFlags: 0,
        },
      ],
    });
    const makeAncestorSd = () => ({
      ownerSid: userSid,
      protected: true,
      aces: [
        {
          sid: userSid,
          type: "Allow" as const,
          rights: WIN_FULL,
          inherited: false,
          inheritanceFlags: 3,
          propagationFlags: 0,
        },
        {
          sid: otherUserSid,
          type: "Allow" as const,
          rights: WIN_READ,
          inherited: false,
          inheritanceFlags: 3,
          propagationFlags: 0,
        },
      ],
    });

    let launcher: PeekfeedLauncherServer | undefined;
    let releaseGate: (() => void) | undefined;
    try {
      // 1. Launcher replacement + stop cleanup: active Share A guest HTTP request & launcher API
      //    complete promptly while Share B's async Windows ACL inspection is pending.
      const launcherWs = resolve(dir, "win-launcher-ws");
      mkdirSync(launcherWs, { mode: 0o700 });
      const launcherHostMetaPath = resolve(launcherWs, ".peekfeed", "host.json");
      const lockedPaths = new Set<string>();

      let pauseArmed = false;
      let aclEntered = Promise.resolve();
      let notifyAclEntered: (() => void) | undefined;
      let aclGate = Promise.resolve();

      const armAclDelay = () => {
        pauseArmed = true;
        aclEntered = new Promise<void>((res) => {
          notifyAclEntered = res;
        });
        aclGate = new Promise<void>((res) => {
          releaseGate = res;
        });
      };

      const asyncWinExec = async (
        cmd: string,
        args: readonly string[],
        opts: { env?: NodeJS.ProcessEnv },
      ): Promise<string> => {
        const lowerCmd = cmd.toLowerCase();
        if (lowerCmd.endsWith("\\whoami.exe")) {
          return `"TESTHOST\\\\devuser","${userSid}"\r\n`;
        }
        if (lowerCmd.endsWith("\\icacls.exe")) {
          const target = args[0] ?? "";
          lockedPaths.add(target);
          return "processed 1 files\r\n";
        }
        if (lowerCmd.endsWith("\\powershell.exe")) {
          const target = opts.env?.PEEKFEED_ACL_PATH ?? "";
          if (pauseArmed && target === launcherWs) {
            pauseArmed = false;
            notifyAclEntered?.();
            await aclGate;
          }
          const isDir = existsSync(target) ? lstatSync(target).isDirectory() : true;
          if (lockedPaths.has(target) || target.includes(".peekfeed")) {
            return JSON.stringify(makePrivateSd(isDir));
          }
          return JSON.stringify(makeAncestorSd());
        }
        throw new Error(`Unexpected Windows command: ${cmd}`);
      };

      launcher = new PeekfeedLauncherServer({
        workspaceDir: launcherWs,
        discoverOptions: {
          workspaceDir: launcherWs,
          includeDefaultAgentDirs: false,
        },
        renderHtml: () => "<!doctype html><html><body>picker</body></html>",
        consentConfigDir: resolve(dir, "launcher-win-consents"),
        controlFilePath: resolve(dir, "launcher-win-control.json"),
        hostMetaOptions: {
          platformOverride: "win32",
          windowsExecFileAsync: asyncWinExec,
        },
      });

      const started = await launcher.start();
      const bootstrapRes = await fetch(`${started.localUrl}/api/launcher/bootstrap`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Origin: started.localUrl,
          "Sec-Fetch-Site": "same-origin",
        },
        body: JSON.stringify({ bootstrap: started.bootstrapToken }),
        signal: AbortSignal.timeout(2000),
      });
      expect(bootstrapRes.status).toBe(200);
      const { sessionBearer } = (await bootstrapRes.json()) as { sessionBearer: string };
      const getHeaders = {
        Authorization: `Bearer ${sessionBearer}`,
        "Sec-Fetch-Site": "same-origin",
      };
      const postHeaders = {
        "Content-Type": "application/json",
        Authorization: `Bearer ${sessionBearer}`,
        Origin: started.localUrl,
        "Sec-Fetch-Site": "same-origin",
      };

      const startARes = await fetch(`${started.localUrl}/api/launcher/start`, {
        method: "POST",
        headers: postHeaders,
        body: JSON.stringify({
          clientRequestId: randomUUID(),
          target: { kind: "demo", title: "Synthetic Win Share A" },
          level: "activity_only",
          admissionMode: "auto",
          online: false,
        }),
        signal: AbortSignal.timeout(2000),
      });
      expect(startARes.status).toBe(200);
      const shareA = (await startARes.json()) as ActiveShareSummary;
      expect(existsSync(launcherHostMetaPath)).toBe(true);

      // Arm delayed async Windows ACL verification and start Share B replacement.
      armAclDelay();
      let startBSettled = false;
      const startBPromise = fetch(`${started.localUrl}/api/launcher/start`, {
        method: "POST",
        headers: postHeaders,
        body: JSON.stringify({
          clientRequestId: randomUUID(),
          target: { kind: "demo", title: "Synthetic Win Share B" },
          level: "activity_only",
          admissionMode: "auto",
          online: false,
        }),
        signal: AbortSignal.timeout(4000),
      }).then((response) => {
        startBSettled = true;
        return response;
      });

      let shareBId = "";
      try {
        await aclEntered;
        expect(startBSettled).toBe(false);

        const reqStartedAt = Date.now();
        const [sessionsRes, shareAInfoRes] = await Promise.all([
          fetch(`${started.localUrl}/api/launcher/sessions`, {
            headers: getHeaders,
            signal: AbortSignal.timeout(500),
          }),
          fetch(`${shareA.localUrl}/api/info`, {
            signal: AbortSignal.timeout(500),
          }),
        ]);
        expect(sessionsRes.status).toBe(200);
        expect(shareAInfoRes.status).toBe(200);
        expect(Date.now() - reqStartedAt).toBeLessThan(350);
        expect(startBSettled).toBe(false);

        releaseGate?.();
        const startBRes = await startBPromise;
        expect(startBRes.status).toBe(200);
        const shareB = (await startBRes.json()) as ActiveShareSummary;
        shareBId = shareB.shareId;
        expect(shareB.shareId).not.toBe(shareA.shareId);
        expect(JSON.parse(readFileSync(launcherHostMetaPath, "utf8")).shareUrl).toBe(
          shareB.shareUrl,
        );
      } finally {
        releaseGate?.();
        await startBPromise.catch(() => undefined);
      }

      // Stop cleanup must also keep the event loop responsive while Windows ACL verification awaits.
      armAclDelay();
      let stopSettled = false;
      const stopPromise = fetch(
        `${started.localUrl}/api/host/shares/${encodeURIComponent(shareBId)}/stop`,
        {
          method: "POST",
          headers: postHeaders,
          body: JSON.stringify({}),
          signal: AbortSignal.timeout(4000),
        },
      ).then((response) => {
        stopSettled = true;
        return response;
      });
      try {
        await aclEntered;
        expect(stopSettled).toBe(false);
        const stopCheckStarted = Date.now();
        const sessionsRes = await fetch(`${started.localUrl}/api/launcher/sessions`, {
          headers: getHeaders,
          signal: AbortSignal.timeout(500),
        });
        expect(sessionsRes.status).toBe(200);
        expect(Date.now() - stopCheckStarted).toBeLessThan(350);
        expect(stopSettled).toBe(false);

        releaseGate?.();
        const stopRes = await stopPromise;
        expect(stopRes.status).toBe(200);
        expect(existsSync(launcherHostMetaPath)).toBe(false);
      } finally {
        releaseGate?.();
        await stopPromise.catch(() => undefined);
      }

      // 2. Post-await identity recheck: swapping `.peekfeed` while async Windows ACL verification
      //    is pending must fail closed and never publish host.json.
      const wsSwap = resolve(dir, "win-swap-ws");
      const peekfeedSwap = resolve(wsSwap, ".peekfeed");
      mkdirSync(peekfeedSwap, { recursive: true, mode: 0o700 });
      const swapReplacement = resolve(dir, "win-swap-replacement");
      mkdirSync(swapReplacement, { mode: 0o700 });
      let swapped = false;

      await expect(
        publishHostMetadataAsync(sampleMeta("dummy-token-win-swap", 46901), wsSwap, {
          platformOverride: "win32",
          verifyWindowsTrustedAncestorAsync: async () => {
            await new Promise((r) => setTimeout(r, 5));
          },
          enforceWindowsPrivateAclAsync: async () => {},
          verifyWindowsPrivateAclAsync: async (targetPath) => {
            await new Promise((r) => setTimeout(r, 5));
            if (!swapped && targetPath === peekfeedSwap) {
              swapped = true;
              rmSync(peekfeedSwap, { recursive: true, force: true });
              renameSync(swapReplacement, peekfeedSwap);
            }
          },
        }),
      ).rejects.toThrow(/identity changed during Windows ACL verification/i);
      expect(existsSync(resolve(peekfeedSwap, "host.json"))).toBe(false);

      // 3. Cancellation while async Windows ACL check is pending aborts cleanly before staging/rename.
      const wsCancel = resolve(dir, "win-cancel-ws");
      mkdirSync(wsCancel, { mode: 0o700 });
      const controller = new AbortController();
      let cancelEntered!: () => void;
      const cancelEnteredPromise = new Promise<void>((res) => {
        cancelEntered = res;
      });
      let releaseCancelGate!: () => void;
      const cancelGate = new Promise<void>((res) => {
        releaseCancelGate = res;
      });
      let pausedCancel = false;
      const cancelPublish = publishHostMetadataAsync(
        sampleMeta("dummy-token-win-cancel", 46902),
        wsCancel,
        {
          platformOverride: "win32",
          signal: controller.signal,
          verifyWindowsTrustedAncestorAsync: async (ancestorPath) => {
            if (!pausedCancel && ancestorPath === wsCancel) {
              pausedCancel = true;
              cancelEntered();
              await cancelGate;
            }
          },
          enforceWindowsPrivateAclAsync: async () => {},
          verifyWindowsPrivateAclAsync: async () => {},
        },
      );
      await cancelEnteredPromise;
      controller.abort();
      releaseCancelGate();
      await expect(cancelPublish).rejects.toThrow(/aborted/i);
      expect(existsSync(resolve(wsCancel, ".peekfeed", "host.json"))).toBe(false);
    } finally {
      releaseGate?.();
      await launcher?.close();
      if (prevSystemRoot === undefined) {
        delete process.env.SystemRoot;
      } else {
        process.env.SystemRoot = prevSystemRoot;
      }
      if (prevWindir === undefined) {
        delete process.env.WINDIR;
      } else {
        process.env.WINDIR = prevWindir;
      }
      rmSync(dir, { recursive: true, force: true });
    }
  });

  test("root-owned sticky ancestors (e.g. /tmp) still undergo Darwin extended ACL validation and reject unsafe grants like writesecurity", async () => {
    if (process.platform === "win32" || typeof process.getuid !== "function") {
      return;
    }
    const stickyRoot = realpathSync.native("/tmp");
    const stickyStat = lstatSync(stickyRoot);
    if (stickyStat.uid !== 0 || (stickyStat.mode & 0o1000) === 0) {
      return;
    }

    const ws = realpathSync.native(mkdtempSync(join(stickyRoot, "peekfeed-sticky-acl-")));
    const peekfeedDir = resolve(ws, ".peekfeed");
    const hostMetaPath = resolve(peekfeedDir, "host.json");
    try {
      chmodSync(ws, 0o755);

      // 1. A root-owned sticky ancestor with `writesecurity` (or other unsafe grants) MUST be
      // inspected and rejected by both sync and async publication.
      for (const unsafePerm of [
        "writesecurity",
        "takeownership",
        "writeattr",
        "writeextattr",
        "delete",
        "chown",
      ]) {
        const inspectedSync: string[] = [];
        const stickyUnsafeLsOutput =
          `drwxrwxrwt+ 10 root wheel 320 Dec  7 16:00 ${stickyRoot}\n` +
          ` 0: user:mallory allow ${unsafePerm}\n`;
        const cleanLsOutput = (p: string, isTargetDir: boolean) =>
          isTargetDir
            ? `drwx------  2 alice staff 64 Dec  7 16:00 ${p}\n`
            : `drwxr-xr-x  3 alice staff 96 Dec  7 16:00 ${p}\n`;

        expect(() =>
          publishHostMetadata(sampleMeta(`dummy-token-sticky-${unsafePerm}-sync`, 46310), ws, {
            platformOverride: "darwin",
            checkDirectoryExtendedAcl: (p, ctx) => {
              inspectedSync.push(p);
              if (p === stickyRoot) {
                return parseDarwinLsExtendedAclStatus(stickyUnsafeLsOutput, ctx);
              }
              return parseDarwinLsExtendedAclStatus(
                cleanLsOutput(p, Boolean(ctx?.isTargetDir)),
                ctx,
              );
            },
          }),
        ).toThrow(/unsafe extended ACL/);
        expect(inspectedSync).toContain(stickyRoot);
        expect(existsSync(hostMetaPath)).toBe(false);

        const inspectedAsync: string[] = [];
        await expect(
          publishHostMetadataAsync(
            sampleMeta(`dummy-token-sticky-${unsafePerm}-async`, 46311),
            ws,
            {
              platformOverride: "darwin",
              checkDirectoryExtendedAclAsync: async (p, ctx) => {
                inspectedAsync.push(p);
                if (p === stickyRoot) {
                  return parseDarwinLsExtendedAclStatus(stickyUnsafeLsOutput, ctx);
                }
                return parseDarwinLsExtendedAclStatus(
                  cleanLsOutput(p, Boolean(ctx?.isTargetDir)),
                  ctx,
                );
              },
            },
          ),
        ).rejects.toThrow(/unsafe extended ACL/);
        expect(inspectedAsync).toContain(stickyRoot);
        expect(existsSync(hostMetaPath)).toBe(false);
      }

      // 2. Unknown/failed ACL inspection on a root-owned sticky ancestor MUST fail closed.
      await expect(
        publishHostMetadataAsync(sampleMeta("dummy-token-sticky-unknown", 46312), ws, {
          platformOverride: "darwin",
          checkDirectoryExtendedAclAsync: async (p) => (p === stickyRoot ? "unknown" : "none"),
        }),
      ).rejects.toThrow(/verified absence of unsafe extended ACL/);
      expect(existsSync(hostMetaPath)).toBe(false);

      // 3. Clean root-owned sticky ancestor (no ACL or benign `deny delete`) still PASSES
      // because the POSIX sticky write-bit exception is preserved.
      const inspectedClean = new Set<string>();
      const stickyCleanLsOutput = `drwxrwxrwt  10 root wheel 320 Dec  7 16:00 ${stickyRoot}\n`;
      const cleanupAsync = await publishHostMetadataAsync(
        sampleMeta("dummy-token-sticky-clean", 46313),
        ws,
        {
          platformOverride: "darwin",
          checkDirectoryExtendedAclAsync: async (p, ctx) => {
            inspectedClean.add(p);
            if (p === stickyRoot) {
              return parseDarwinLsExtendedAclStatus(stickyCleanLsOutput, ctx);
            }
            return "none";
          },
        },
      );
      expect(inspectedClean.has(stickyRoot)).toBe(true);
      expect(JSON.parse(readFileSync(hostMetaPath, "utf8")).hostToken).toBe(
        "dummy-token-sticky-clean",
      );
      await cleanupAsync();
      expect(existsSync(hostMetaPath)).toBe(false);
    } finally {
      rmSync(ws, { recursive: true, force: true });
    }
  });

  test("normalizes newly created .peekfeed to exact 0700 under a Linux setgid (02755) workspace while still rejecting pre-existing 02700 .peekfeed", async () => {
    if (process.platform !== "linux" || typeof process.getuid !== "function") {
      return;
    }
    const dir = makeTempDir("host-meta-setgid-ws");
    const ws = resolve(dir, "setgid-workspace");
    const peekfeedDir = resolve(ws, ".peekfeed");
    const hostMetaPath = resolve(peekfeedDir, "host.json");
    try {
      mkdirSync(ws, { mode: 0o755 });
      chmodSync(ws, 0o2755);
      expect(lstatSync(ws).mode & 0o7777).toBe(0o2755);

      // Confirm Linux kernel setgid inheritance is active in this workspace.
      const probeDir = resolve(ws, "setgid-probe");
      mkdirSync(probeDir, { mode: 0o700 });
      expect(lstatSync(probeDir).mode & 0o7777).toBe(0o2700);
      rmSync(probeDir, { recursive: true, force: true });

      // 1. Sync publication newly creating .peekfeed strips inherited setgid to exact 0700.
      const cleanupSync = publishHostMetadata(
        sampleMeta("dummy-token-setgid-sync", 46320),
        ws,
      );
      expect(lstatSync(peekfeedDir).mode & 0o7777).toBe(0o700);
      expect(lstatSync(hostMetaPath).mode & 0o777).toBe(0o600);
      expect(JSON.parse(readFileSync(hostMetaPath, "utf8")).hostToken).toBe(
        "dummy-token-setgid-sync",
      );
      cleanupSync();
      expect(existsSync(hostMetaPath)).toBe(false);
      expect(lstatSync(peekfeedDir).mode & 0o7777).toBe(0o700);

      // 2. Async publication newly creating .peekfeed also strips inherited setgid to exact 0700,
      // and subsequent retries/publications succeed cleanly.
      rmSync(peekfeedDir, { recursive: true, force: true });
      const cleanupAsync = await publishHostMetadataAsync(
        sampleMeta("dummy-token-setgid-async", 46321),
        ws,
      );
      expect(lstatSync(peekfeedDir).mode & 0o7777).toBe(0o700);
      expect(JSON.parse(readFileSync(hostMetaPath, "utf8")).hostToken).toBe(
        "dummy-token-setgid-async",
      );
      await cleanupAsync();
      expect(existsSync(hostMetaPath)).toBe(false);

      // 3. Pre-existing 02700 .peekfeed (NOT created by publishHostMetadata) MUST still be
      // rejected by both sync and async publication without silently mutating its mode.
      rmSync(peekfeedDir, { recursive: true, force: true });
      mkdirSync(peekfeedDir, { mode: 0o700 });
      expect(lstatSync(peekfeedDir).mode & 0o7777).toBe(0o2700);

      expect(() =>
        publishHostMetadata(sampleMeta("dummy-token-preexisting-setgid-sync", 46322), ws),
      ).toThrow(/strict 0700 permissions \(got 02700\)/);
      expect(lstatSync(peekfeedDir).mode & 0o7777).toBe(0o2700);
      expect(existsSync(hostMetaPath)).toBe(false);

      await expect(
        publishHostMetadataAsync(sampleMeta("dummy-token-preexisting-setgid-async", 46323), ws),
      ).rejects.toThrow(/strict 0700 permissions \(got 02700\)/);
      expect(lstatSync(peekfeedDir).mode & 0o7777).toBe(0o2700);
      expect(existsSync(hostMetaPath)).toBe(false);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  test("tunnel installer creates .peekfeed with strict 0700 permissions under default umask 022 and setgid workspaces so subsequent host metadata publication succeeds", async () => {
    if (process.platform === "win32" || typeof process.getuid !== "function") {
      return;
    }
    const dir = makeTempDir("host-meta-tunnel-install-share");
    const savedUmask = process.umask(0o022);
    const savedPath = process.env.PATH;
    try {
      // 1. Fresh 0755 checkout with default umask 022: install cloudflared into .peekfeed/bin,
      // then publish host metadata in the same workspace.
      const freshCheckout = resolve(dir, "fresh-checkout");
      mkdirSync(freshCheckout, { mode: 0o755 });
      const peekfeedDir = resolve(freshCheckout, ".peekfeed");
      const hostMetaPath = resolve(peekfeedDir, "host.json");

      if (process.platform === "linux") {
        process.env.PATH = "";
        const installedBin = await ensureCloudflaredBinary({
          workspaceDir: freshCheckout,
          fetchImpl: (async () =>
            new Response(new Uint8Array([0x23, 0x21, 0x2f, 0x62, 0x69, 0x6e, 0x2f, 0x73, 0x68, 0x0a]), {
              status: 200,
            })) as typeof fetch,
        });
        expect(installedBin).toBe(resolve(peekfeedDir, "bin", "cloudflared"));
        expect(existsSync(installedBin)).toBe(true);
      } else {
        const binDir = ensureCloudflaredBinDirectory(freshCheckout);
        expect(binDir).toBe(resolve(peekfeedDir, "bin"));
      }
      expect(lstatSync(peekfeedDir).mode & 0o7777).toBe(0o700);
      expect(lstatSync(resolve(peekfeedDir, "bin")).mode & 0o7777).toBe(0o700);

      // Publishing host metadata into the same checkout must succeed (sync + async).
      const cleanupSync = publishHostMetadata(
        sampleMeta("dummy-token-after-tunnel-install-sync", 46330),
        freshCheckout,
      );
      expect(JSON.parse(readFileSync(hostMetaPath, "utf8")).hostToken).toBe(
        "dummy-token-after-tunnel-install-sync",
      );
      cleanupSync();
      expect(existsSync(hostMetaPath)).toBe(false);

      const cleanupAsync = await publishHostMetadataAsync(
        sampleMeta("dummy-token-after-tunnel-install-async", 46331),
        freshCheckout,
      );
      expect(JSON.parse(readFileSync(hostMetaPath, "utf8")).hostToken).toBe(
        "dummy-token-after-tunnel-install-async",
      );
      await cleanupAsync();
      expect(existsSync(hostMetaPath)).toBe(false);

      // 2. Under a Linux 02755 setgid workspace with default umask 022, tunnel installer also
      // strips inherited setgid on newly created .peekfeed so subsequent sharing succeeds.
      if (process.platform === "linux") {
        const setgidCheckout = resolve(dir, "setgid-checkout");
        mkdirSync(setgidCheckout, { mode: 0o755 });
        chmodSync(setgidCheckout, 0o2755);
        expect(lstatSync(setgidCheckout).mode & 0o7777).toBe(0o2755);

        const setgidPeekfeed = resolve(setgidCheckout, ".peekfeed");
        const binDir = ensureCloudflaredBinDirectory(setgidCheckout);
        expect(binDir).toBe(resolve(setgidPeekfeed, "bin"));
        expect(lstatSync(setgidPeekfeed).mode & 0o7777).toBe(0o700);
        expect(lstatSync(binDir).mode & 0o7777).toBe(0o700);

        const cleanupSetgid = await publishHostMetadataAsync(
          sampleMeta("dummy-token-after-setgid-tunnel-install", 46332),
          setgidCheckout,
        );
        expect(
          JSON.parse(readFileSync(resolve(setgidPeekfeed, "host.json"), "utf8")).hostToken,
        ).toBe("dummy-token-after-setgid-tunnel-install");
        await cleanupSetgid();
      }
    } finally {
      process.umask(savedUmask);
      if (savedPath === undefined) {
        delete process.env.PATH;
      } else {
        process.env.PATH = savedPath;
      }
      rmSync(dir, { recursive: true, force: true });
    }
  });

  test("launcher switches active share atomically on host.json rename so publishers immediately posting with the new token get HTTP 200 during delayed post-rename ACL cleanup", async () => {
    if (process.platform === "win32" || typeof process.getuid !== "function") {
      return;
    }
    const dir = makeTempDir("host-meta-atomic-on-published");
    const syncWs = resolve(dir, "sync-ws");
    const launcherWs = resolve(dir, "launcher-ws");
    mkdirSync(syncWs, { mode: 0o700 });
    mkdirSync(launcherWs, { mode: 0o700 });
    const launcherHostMetaPath = resolve(launcherWs, ".peekfeed", "host.json");

    let launcher: PeekfeedLauncherServer | undefined;
    let releasePostRenameGate: (() => void) | undefined;
    try {
      // Part A: Sync publishHostMetadata invokes onPublished synchronously right after renameSync
      // (with host.json already visible on disk) and before onBeforeStageCleanup runs.
      const order: string[] = [];
      const syncHostMetaPath = resolve(syncWs, ".peekfeed", "host.json");
      const cleanupSync = publishHostMetadata(
        sampleMeta("dummy-token-sync-on-published", 46401),
        syncWs,
        {
          onPublished: (pub) => {
            order.push("onPublished");
            expect(pub.hostMetaPath).toBe(syncHostMetaPath);
            expect(existsSync(syncHostMetaPath)).toBe(true);
            expect(JSON.parse(readFileSync(syncHostMetaPath, "utf8")).hostToken).toBe(
              "dummy-token-sync-on-published",
            );
          },
          onBeforeStageCleanup: () => {
            order.push("onBeforeStageCleanup");
          },
        },
      );
      expect(order).toEqual(["onPublished", "onBeforeStageCleanup"]);
      cleanupSync();

      // Part B: During launcher share replacement, a delayed post-rename ACL check runs while
      // publishHostMetadataAsync awaits lock release / staging cleanup. A publisher reading the
      // newly visible host.json token and posting to /api/host/ingest MUST immediately get HTTP 200
      // (not 403) while Share A's old token is immediately rejected with HTTP 403.
      let armPostRenameDelay = false;
      let postRenamePublished = false;
      let postRenamePausedOnce = false;
      let notifyPostRenameEntered: (() => void) | undefined;
      const postRenameEntered = new Promise<void>((resolveEntered) => {
        notifyPostRenameEntered = resolveEntered;
      });
      const postRenameGate = new Promise<void>((resolveGate) => {
        releasePostRenameGate = resolveGate;
      });

      launcher = new PeekfeedLauncherServer({
        workspaceDir: launcherWs,
        discoverOptions: {
          workspaceDir: launcherWs,
          includeDefaultAgentDirs: false,
        },
        renderHtml: () => "<!doctype html><html><body>picker</body></html>",
        consentConfigDir: resolve(dir, "consents"),
        controlFilePath: resolve(dir, "control.json"),
        hostMetaOptions: {
          platformOverride: "darwin",
          onPublished: (pub) => {
            if (armPostRenameDelay) {
              expect(existsSync(pub.hostMetaPath)).toBe(true);
              postRenamePublished = true;
            }
          },
          // Ensure post-rename staging cleanup invalidates the ACL cache even on coarse-ctime FSes.
          onBeforeStageCleanup: () => {},
          checkDirectoryExtendedAclAsync: async () => {
            if (armPostRenameDelay && postRenamePublished && !postRenamePausedOnce) {
              postRenamePausedOnce = true;
              notifyPostRenameEntered?.();
              await postRenameGate;
            }
            return "none";
          },
        },
      });

      const started = await launcher.start();
      const bootstrapRes = await fetch(`${started.localUrl}/api/launcher/bootstrap`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Origin: started.localUrl,
          "Sec-Fetch-Site": "same-origin",
        },
        body: JSON.stringify({ bootstrap: started.bootstrapToken }),
        signal: AbortSignal.timeout(2000),
      });
      expect(bootstrapRes.status).toBe(200);
      const { sessionBearer } = (await bootstrapRes.json()) as { sessionBearer: string };
      const postHeaders = {
        "Content-Type": "application/json",
        Authorization: `Bearer ${sessionBearer}`,
        Origin: started.localUrl,
        "Sec-Fetch-Site": "same-origin",
      };

      // Start Share A and verify ingest works with Share A's token.
      const startARes = await fetch(`${started.localUrl}/api/launcher/start`, {
        method: "POST",
        headers: postHeaders,
        body: JSON.stringify({
          clientRequestId: randomUUID(),
          target: { kind: "demo", title: "Synthetic Atomic Share A" },
          level: "activity_plus_chat",
          admissionMode: "auto",
          online: false,
        }),
        signal: AbortSignal.timeout(2000),
      });
      expect(startARes.status).toBe(200);
      const shareA = (await startARes.json()) as ActiveShareSummary;
      const metaA = JSON.parse(readFileSync(launcherHostMetaPath, "utf8")) as HostMetadata;

      const ingestARes = await fetch(metaA.ingestUrl, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Authorization: `Bearer ${metaA.hostToken}`,
        },
        body: JSON.stringify({
          id: "evt-share-a-1",
          ts: Date.now(),
          kind: "message",
          role: "assistant",
          text: "Synthetic Share A event",
        }),
        signal: AbortSignal.timeout(2000),
      });
      expect(ingestARes.status).toBe(200);

      // Arm the post-rename cleanup/ACL delay and start Share B replacement.
      armPostRenameDelay = true;
      let startBSettled = false;
      const startBPromise = fetch(`${started.localUrl}/api/launcher/start`, {
        method: "POST",
        headers: postHeaders,
        body: JSON.stringify({
          clientRequestId: randomUUID(),
          target: { kind: "demo", title: "Synthetic Atomic Share B" },
          level: "activity_plus_chat",
          admissionMode: "auto",
          online: false,
        }),
        signal: AbortSignal.timeout(4000),
      }).then((res) => {
        startBSettled = true;
        return res;
      });

      try {
        // Wait until renameSync has succeeded and post-rename cleanup/ACL check is paused.
        await postRenameEntered;
        expect(postRenamePublished).toBe(true);
        expect(startBSettled).toBe(false);

        // Read the newly published host.json token while post-rename cleanup is still in flight.
        const metaB = JSON.parse(readFileSync(launcherHostMetaPath, "utf8")) as HostMetadata;
        expect(metaB.hostToken).not.toBe(metaA.hostToken);

        // Immediate ingest with the new Share B token MUST return HTTP 200 (not 403).
        const ingestBRes = await fetch(metaB.ingestUrl, {
          method: "POST",
          headers: {
            "Content-Type": "application/json",
            Authorization: `Bearer ${metaB.hostToken}`,
          },
          body: JSON.stringify({
            id: "evt-share-b-post-rename",
            ts: Date.now(),
            kind: "message",
            role: "assistant",
            text: "Immediate post-rename ingest while cleanup awaits",
          }),
          signal: AbortSignal.timeout(2000),
        });
        expect(ingestBRes.status).toBe(200);
        const ingestBBody = (await ingestBRes.json()) as { status?: string };
        expect(ingestBBody.status).toBe("emitted");

        // Share A's old token MUST already be rejected with HTTP 403.
        const staleIngestRes = await fetch(metaA.ingestUrl, {
          method: "POST",
          headers: {
            "Content-Type": "application/json",
            Authorization: `Bearer ${metaA.hostToken}`,
          },
          body: JSON.stringify({
            id: "evt-share-a-stale",
            ts: Date.now(),
            kind: "message",
            role: "assistant",
            text: "Stale Share A event",
          }),
          signal: AbortSignal.timeout(2000),
        });
        expect(staleIngestRes.status).toBe(403);
        expect(startBSettled).toBe(false);

        releasePostRenameGate?.();
        const startBRes = await startBPromise;
        expect(startBRes.status).toBe(200);
        const shareB = (await startBRes.json()) as ActiveShareSummary;
        expect(shareB.shareId).not.toBe(shareA.shareId);
        expect(JSON.parse(readFileSync(launcherHostMetaPath, "utf8")).hostToken).toBe(
          metaB.hostToken,
        );
      } finally {
        releasePostRenameGate?.();
        await startBPromise.catch(() => undefined);
      }
    } finally {
      releasePostRenameGate?.();
      await launcher?.close();
      rmSync(dir, { recursive: true, force: true });
    }
  });

  test("picker launcher startup and share publication succeed in a fresh Linux 02755 setgid workspace when XDG_RUNTIME_DIR is unset", async () => {
    if (process.platform !== "linux" || typeof process.getuid !== "function") {
      return;
    }
    const dir = makeTempDir("host-meta-picker-setgid-no-xdg");
    const ws = resolve(dir, "fresh-setgid-workspace");
    const peekfeedDir = resolve(ws, ".peekfeed");
    const controlFilePath = resolve(peekfeedDir, "launcher.json");
    const hostMetaPath = resolve(peekfeedDir, "host.json");
    const savedXdgRuntimeDir = process.env.XDG_RUNTIME_DIR;
    const savedUmask = process.umask(0o022);
    let launcher: PeekfeedLauncherServer | undefined;
    try {
      mkdirSync(ws, { mode: 0o755 });
      chmodSync(ws, 0o2755);
      expect(lstatSync(ws).mode & 0o7777).toBe(0o2755);

      // Confirm Linux kernel setgid inheritance is active in this fresh workspace.
      const probeDir = resolve(ws, "setgid-probe");
      mkdirSync(probeDir, { mode: 0o700 });
      expect(lstatSync(probeDir).mode & 0o7777).toBe(0o2700);
      rmSync(probeDir, { recursive: true, force: true });

      // Unset XDG_RUNTIME_DIR so the launcher falls back to <workspace>/.peekfeed/launcher.json.
      delete process.env.XDG_RUNTIME_DIR;

      launcher = new PeekfeedLauncherServer({
        workspaceDir: ws,
        discoverOptions: {
          workspaceDir: ws,
          includeDefaultAgentDirs: false,
        },
        renderHtml: () => "<!doctype html><html><body>picker</body></html>",
        consentConfigDir: resolve(dir, "consents"),
      });

      const started = await launcher.start();
      expect(started.controlFilePath).toBe(controlFilePath);
      expect(existsSync(controlFilePath)).toBe(true);
      expect(lstatSync(controlFilePath).mode & 0o777).toBe(0o600);
      // Control-file writer must normalize newly created .peekfeed to strict 0700 (stripping setgid).
      expect(lstatSync(peekfeedDir).mode & 0o7777).toBe(0o700);

      const bootstrapRes = await fetch(`${started.localUrl}/api/launcher/bootstrap`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Origin: started.localUrl,
          "Sec-Fetch-Site": "same-origin",
        },
        body: JSON.stringify({ bootstrap: started.bootstrapToken }),
        signal: AbortSignal.timeout(2000),
      });
      expect(bootstrapRes.status).toBe(200);
      const { sessionBearer } = (await bootstrapRes.json()) as { sessionBearer: string };

      const startRes = await fetch(`${started.localUrl}/api/launcher/start`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Authorization: `Bearer ${sessionBearer}`,
          Origin: started.localUrl,
          "Sec-Fetch-Site": "same-origin",
        },
        body: JSON.stringify({
          clientRequestId: randomUUID(),
          target: { kind: "demo", title: "Synthetic Setgid Picker Share" },
          level: "activity_only",
          admissionMode: "auto",
          online: false,
        }),
        signal: AbortSignal.timeout(2000),
      });
      expect(startRes.status).toBe(200);
      const summary = (await startRes.json()) as ActiveShareSummary;
      expect(existsSync(hostMetaPath)).toBe(true);
      expect(lstatSync(hostMetaPath).mode & 0o777).toBe(0o600);
      expect(lstatSync(peekfeedDir).mode & 0o7777).toBe(0o700);
      expect(JSON.parse(readFileSync(hostMetaPath, "utf8")).shareUrl).toBe(summary.shareUrl);

      await launcher.close();
      launcher = undefined;
      expect(existsSync(hostMetaPath)).toBe(false);
      expect(existsSync(controlFilePath)).toBe(false);

      // Pre-existing 02700 .peekfeed NOT created by control-file writer must not have setgid stripped.
      const preexistingWs = resolve(dir, "preexisting-setgid-ws");
      const preexistingPeekfeed = resolve(preexistingWs, ".peekfeed");
      mkdirSync(preexistingWs, { mode: 0o755 });
      chmodSync(preexistingWs, 0o2755);
      mkdirSync(preexistingPeekfeed, { mode: 0o700 });
      expect(lstatSync(preexistingPeekfeed).mode & 0o7777).toBe(0o2700);
      const removeCtl = writeLauncherControlFile(resolve(preexistingPeekfeed, "launcher.json"), {
        pid: process.pid,
        port: 46410,
        localUrl: "http://127.0.0.1:46410",
        controlSecret: "synthetic-control-secret-0123456789abcdef",
        workspaceDir: preexistingWs,
        startedAt: Date.now(),
      });
      try {
        expect(lstatSync(preexistingPeekfeed).mode & 0o7777).toBe(0o2700);
      } finally {
        removeCtl();
      }
    } finally {
      await launcher?.close();
      process.umask(savedUmask);
      if (savedXdgRuntimeDir === undefined) {
        delete process.env.XDG_RUNTIME_DIR;
      } else {
        process.env.XDG_RUNTIME_DIR = savedXdgRuntimeDir;
      }
      rmSync(dir, { recursive: true, force: true });
    }
  });

  test("publishHostMetadata and publishHostMetadataAsync reject invalid non-finite or negative lockTimeoutMs immediately even under lock contention", async () => {
    const dir = makeTempDir("host-meta-invalid-lock-timeout");
    const peekfeedDir = resolve(dir, ".peekfeed");
    const lockPath = resolve(dir, HOST_META_LOCK_FILE);
    const hostMetaPath = resolve(peekfeedDir, "host.json");
    try {
      mkdirSync(peekfeedDir, { mode: 0o700 });
      // Hold an active lock owned by the current live process so any unvalidated lock loop would contend.
      writeFileSync(lockPath, makeSyntheticLockPayload({ token: "held-live-lock-token" }), {
        mode: 0o600,
      });

      const invalidTimeouts = [
        Number.NaN,
        Number.POSITIVE_INFINITY,
        Number.NEGATIVE_INFINITY,
        -1,
        -0.5,
      ];
      for (const badTimeout of invalidTimeouts) {
        const syncStartedAt = Date.now();
        expect(() =>
          publishHostMetadata(sampleMeta("dummy-token-bad-timeout-sync", 46420), dir, {
            lockTimeoutMs: badTimeout,
          }),
        ).toThrow(RangeError);
        expect(Date.now() - syncStartedAt).toBeLessThan(500);
        expect(existsSync(hostMetaPath)).toBe(false);

        const asyncStartedAt = Date.now();
        await expect(
          publishHostMetadataAsync(sampleMeta("dummy-token-bad-timeout-async", 46421), dir, {
            lockTimeoutMs: badTimeout,
          }),
        ).rejects.toThrow(RangeError);
        expect(Date.now() - asyncStartedAt).toBeLessThan(500);
        expect(existsSync(hostMetaPath)).toBe(false);
      }

      // Finite 0ms timeout fails immediately under contention without sleeping or hanging.
      const zeroSyncStart = Date.now();
      expect(() =>
        publishHostMetadata(sampleMeta("dummy-token-zero-timeout-sync", 46422), dir, {
          lockTimeoutMs: 0,
        }),
      ).toThrow(/Timed out waiting for host metadata lock/);
      expect(Date.now() - zeroSyncStart).toBeLessThan(500);

      const zeroAsyncStart = Date.now();
      await expect(
        publishHostMetadataAsync(sampleMeta("dummy-token-zero-timeout-async", 46423), dir, {
          lockTimeoutMs: 0,
        }),
      ).rejects.toThrow(/Timed out waiting for host metadata lock/);
      expect(Date.now() - zeroAsyncStart).toBeLessThan(500);
      expect(existsSync(hostMetaPath)).toBe(false);

      // Once the held lock is released, finite 0ms timeout succeeds cleanly in both sync and async modes.
      unlinkSync(lockPath);
      const cleanupZeroSync = publishHostMetadata(
        sampleMeta("dummy-token-zero-uncontested-sync", 46424),
        dir,
        { lockTimeoutMs: 0 },
      );
      expect(JSON.parse(readFileSync(hostMetaPath, "utf8")).hostToken).toBe(
        "dummy-token-zero-uncontested-sync",
      );
      cleanupZeroSync();
      expect(existsSync(hostMetaPath)).toBe(false);

      const cleanupZeroAsync = await publishHostMetadataAsync(
        sampleMeta("dummy-token-zero-uncontested-async", 46425),
        dir,
        { lockTimeoutMs: 0 },
      );
      expect(JSON.parse(readFileSync(hostMetaPath, "utf8")).hostToken).toBe(
        "dummy-token-zero-uncontested-async",
      );
      await cleanupZeroAsync();
      expect(existsSync(hostMetaPath)).toBe(false);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  test("publishHostMetadataAsync rechecks stageDir identity synchronously before openSync so a symlink swap during async validation never creates or writes outside .peekfeed", async () => {
    if (process.platform === "win32" || typeof process.getuid !== "function") {
      return;
    }
    const dir = makeTempDir("host-meta-stage-dir-symlink-toctou");
    const ws = resolve(dir, "ws");
    const peekfeedDir = resolve(ws, ".peekfeed");
    const outsideTarget = resolve(dir, "outside-target");
    const movedStageRoot = resolve(dir, "moved-stage");
    mkdirSync(ws, { mode: 0o700 });
    mkdirSync(outsideTarget, { mode: 0o700 });
    mkdirSync(movedStageRoot, { mode: 0o700 });

    try {
      let swappedStageDir: string | undefined;
      await expect(
        publishHostMetadataAsync(sampleMeta("dummy-token-stage-symlink-toctou", 46431), ws, {
          platformOverride: "darwin",
          checkDirectoryExtendedAclAsync: async (checkedPath) => {
            if (checkedPath === peekfeedDir && !swappedStageDir) {
              const stageEntries = readdirSync(peekfeedDir).filter((name) =>
                name.startsWith("host-"),
              );
              if (stageEntries.length === 0) {
                // Advance the clock before mkdtempSync so `.peekfeed`'s ctime changes even on
                // coarse-resolution filesystems, ensuring the post-mkdtempSync validation awaits here.
                await new Promise((resolveDelay) => setTimeout(resolveDelay, 20));
              } else {
                const stageName = stageEntries[0]!;
                const stageDir = resolve(peekfeedDir, stageName);
                swappedStageDir = stageDir;
                renameSync(stageDir, resolve(movedStageRoot, stageName));
                symlinkSync(outsideTarget, stageDir);
              }
            }
            return "none";
          },
        }),
      ).rejects.toThrow(/staging directory is not a real directory/);

      expect(swappedStageDir).toBeDefined();
      expect(existsSync(resolve(outsideTarget, "host.json"))).toBe(false);
      expect(readdirSync(outsideTarget)).toEqual([]);
      expect(existsSync(resolve(peekfeedDir, "host.json"))).toBe(false);
      expect(lstatSync(swappedStageDir!).isSymbolicLink()).toBe(true);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  test("cleanupStagingDirectoryAsync rechecks staged file type, dev, and inode synchronously before unlinkSync so a replacement file or symlink swapped during async cleanup is preserved", async () => {
    if (process.platform === "win32" || typeof process.getuid !== "function") {
      return;
    }
    const dir = makeTempDir("host-meta-cleanup-stage-file-toctou");
    try {
      // Case 1: Regular file with a different inode replaces stageFile during the async validation
      // between the initial lstat(stageFile) and unlinkSync(stageFile).
      const ws1 = resolve(dir, "ws-regular");
      const peekfeedDir1 = resolve(ws1, ".peekfeed");
      mkdirSync(ws1, { mode: 0o700 });

      let inCleanup1 = false;
      let stageFile1: string | undefined;
      let cleanupChecks1 = 0;
      let replaced1 = false;
      const replacementContent = "synthetic-replacement-must-survive\n";

      await expect(
        publishHostMetadataAsync(sampleMeta("dummy-token-cleanup-file-toctou-1", 46432), ws1, {
          platformOverride: "darwin",
          assertCanPublishMetadata: () => {
            throw new Error("simulated publish abort before rename");
          },
          onBeforeStageCleanup: ({ stageFile }) => {
            inCleanup1 = true;
            stageFile1 = stageFile;
          },
          checkDirectoryExtendedAclAsync: async (checkedPath) => {
            if (inCleanup1 && checkedPath === peekfeedDir1 && stageFile1) {
              cleanupChecks1 += 1;
              if (cleanupChecks1 === 1) {
                // Bump `.peekfeed` ctime (preserving 0700 mode) during the first cleanup check so
                // the second validation after lstat(stageFile) must re-await this hook.
                await new Promise((resolveDelay) => setTimeout(resolveDelay, 20));
                chmodSync(peekfeedDir1, 0o700);
              } else if (cleanupChecks1 === 2 && !replaced1) {
                replaced1 = true;
                const originalIno = lstatSync(stageFile1).ino;
                const replacementTmp = resolve(dir, "replacement-stage-file");
                writeFileSync(replacementTmp, replacementContent, { mode: 0o600 });
                renameSync(replacementTmp, stageFile1);
                expect(lstatSync(stageFile1).ino).not.toBe(originalIno);
              }
            }
            return "none";
          },
        }),
      ).rejects.toThrow(/simulated publish abort before rename/);

      expect(replaced1).toBe(true);
      expect(stageFile1).toBeDefined();
      expect(existsSync(stageFile1!)).toBe(true);
      expect(readFileSync(stageFile1!, "utf8")).toBe(replacementContent);
      expect(existsSync(resolve(peekfeedDir1, "host.json"))).toBe(false);

      // Case 2: Symlink replaces stageFile during that same async validation window.
      const ws2 = resolve(dir, "ws-symlink");
      const peekfeedDir2 = resolve(ws2, ".peekfeed");
      const externalFile = resolve(dir, "external-keep.txt");
      mkdirSync(ws2, { mode: 0o700 });
      writeFileSync(externalFile, "external-target-must-survive\n", { mode: 0o600 });

      let inCleanup2 = false;
      let stageFile2: string | undefined;
      let cleanupChecks2 = 0;
      let replaced2 = false;

      await expect(
        publishHostMetadataAsync(sampleMeta("dummy-token-cleanup-file-toctou-2", 46433), ws2, {
          platformOverride: "darwin",
          assertCanPublishMetadata: () => {
            throw new Error("simulated publish abort before rename");
          },
          onBeforeStageCleanup: ({ stageFile }) => {
            inCleanup2 = true;
            stageFile2 = stageFile;
          },
          checkDirectoryExtendedAclAsync: async (checkedPath) => {
            if (inCleanup2 && checkedPath === peekfeedDir2 && stageFile2) {
              cleanupChecks2 += 1;
              if (cleanupChecks2 === 1) {
                await new Promise((resolveDelay) => setTimeout(resolveDelay, 20));
                chmodSync(peekfeedDir2, 0o700);
              } else if (cleanupChecks2 === 2 && !replaced2) {
                replaced2 = true;
                unlinkSync(stageFile2);
                symlinkSync(externalFile, stageFile2);
              }
            }
            return "none";
          },
        }),
      ).rejects.toThrow(/simulated publish abort before rename/);

      expect(replaced2).toBe(true);
      expect(stageFile2).toBeDefined();
      expect(lstatSync(stageFile2!).isSymbolicLink()).toBe(true);
      expect(readFileSync(externalFile, "utf8")).toBe("external-target-must-survive\n");
      expect(existsSync(resolve(peekfeedDir2, "host.json"))).toBe(false);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  test("tryCreateOwnedLockFileAsync and tryCreateOwnedLockFile synchronously recheck staged lockfile identity immediately before linkSync so a replacement never creates host.lock", async () => {
    if (process.platform === "win32" || typeof process.getuid !== "function") {
      return;
    }
    const dir = makeTempDir("host-meta-lock-link-toctou");
    try {
      // Case 1: Async pre-link regular-file swap on every attempt never creates host.lock
      // and never blocks subsequent publications.
      const wsAsyncRegular = resolve(dir, "ws-async-regular");
      const peekfeedAsyncRegular = resolve(wsAsyncRegular, ".peekfeed");
      const lockPathAsyncRegular = resolve(peekfeedAsyncRegular, "host.lock");
      const hostMetaAsyncRegular = resolve(peekfeedAsyncRegular, "host.json");
      mkdirSync(wsAsyncRegular, { mode: 0o700 });

      const replacedPaths: string[] = [];
      const roguePayload = "synthetic-rogue-lock-replacement\n";

      await expect(
        publishHostMetadataAsync(sampleMeta("dummy-token-lock-link-async-1", 46441), wsAsyncRegular, {
          lockTimeoutMs: 120,
          platformOverride: "darwin",
          checkDirectoryExtendedAclAsync: async () => "none",
          onBeforeLockLink: ({ lockPath, stagingPath, ino }) => {
            expect(existsSync(lockPath)).toBe(false);
            const swapTmp = resolve(dir, `swap-async-reg-${replacedPaths.length}`);
            writeFileSync(swapTmp, roguePayload, { mode: 0o600 });
            renameSync(swapTmp, stagingPath);
            expect(lstatSync(stagingPath).ino).not.toBe(ino);
            replacedPaths.push(stagingPath);
          },
        }),
      ).rejects.toThrow(/Timed out waiting for host metadata lock/);

      expect(replacedPaths.length).toBeGreaterThanOrEqual(1);
      expect(existsSync(lockPathAsyncRegular)).toBe(false);
      expect(existsSync(hostMetaAsyncRegular)).toBe(false);
      for (const replacedPath of replacedPaths) {
        expect(existsSync(replacedPath)).toBe(true);
        expect(readFileSync(replacedPath, "utf8")).toBe(roguePayload);
      }

      // Subsequent publication succeeds immediately because no rogue host.lock was left behind.
      const cleanupAfterAsyncSwap = await publishHostMetadataAsync(
        sampleMeta("dummy-token-lock-link-async-follow-up", 46442),
        wsAsyncRegular,
        { lockTimeoutMs: 250 },
      );
      expect(JSON.parse(readFileSync(hostMetaAsyncRegular, "utf8")).hostToken).toBe(
        "dummy-token-lock-link-async-follow-up",
      );
      await cleanupAfterAsyncSwap();
      expect(existsSync(lockPathAsyncRegular)).toBe(false);
      expect(existsSync(hostMetaAsyncRegular)).toBe(false);

      // Case 2: Async pre-link swap on attempt 1 only — attempt 1 does NOT create host.lock,
      // and attempt 2 immediately acquires the lock and publishes cleanly.
      const wsAsyncRetry = resolve(dir, "ws-async-retry");
      const peekfeedAsyncRetry = resolve(wsAsyncRetry, ".peekfeed");
      const lockPathAsyncRetry = resolve(peekfeedAsyncRetry, "host.lock");
      const hostMetaAsyncRetry = resolve(peekfeedAsyncRetry, "host.json");
      mkdirSync(wsAsyncRetry, { mode: 0o700 });

      let attemptCount = 0;
      let sawLockMissingOnRetry = false;
      const cleanupAsyncRetry = await publishHostMetadataAsync(
        sampleMeta("dummy-token-lock-link-async-retry", 46443),
        wsAsyncRetry,
        {
          lockTimeoutMs: 500,
          platformOverride: "darwin",
          checkDirectoryExtendedAclAsync: async () => "none",
          onBeforeLockPublish: ({ lockPath }) => {
            if (attemptCount === 1) {
              sawLockMissingOnRetry = !existsSync(lockPath);
            }
          },
          onBeforeLockLink: ({ lockPath, stagingPath, ino }) => {
            attemptCount += 1;
            if (attemptCount === 1) {
              expect(existsSync(lockPath)).toBe(false);
              const swapTmp = resolve(dir, "swap-async-retry-1");
              writeFileSync(swapTmp, roguePayload, { mode: 0o600 });
              renameSync(swapTmp, stagingPath);
              expect(lstatSync(stagingPath).ino).not.toBe(ino);
            }
          },
        },
      );
      expect(attemptCount).toBe(2);
      expect(sawLockMissingOnRetry).toBe(true);
      expect(JSON.parse(readFileSync(hostMetaAsyncRetry, "utf8")).hostToken).toBe(
        "dummy-token-lock-link-async-retry",
      );
      await cleanupAsyncRetry();
      expect(existsSync(lockPathAsyncRetry)).toBe(false);

      // Case 3: Async pre-link symlink swap rejects immediately without creating host.lock or unlinking target.
      const wsAsyncSymlink = resolve(dir, "ws-async-symlink");
      const peekfeedAsyncSymlink = resolve(wsAsyncSymlink, ".peekfeed");
      const lockPathAsyncSymlink = resolve(peekfeedAsyncSymlink, "host.lock");
      const externalKeep = resolve(dir, "external-lock-target.txt");
      mkdirSync(wsAsyncSymlink, { mode: 0o700 });
      writeFileSync(externalKeep, "external-target-untouched\n", { mode: 0o600 });

      let swappedSymlinkStaging: string | undefined;
      await expect(
        publishHostMetadataAsync(sampleMeta("dummy-token-lock-link-async-sym", 46444), wsAsyncSymlink, {
          platformOverride: "darwin",
          checkDirectoryExtendedAclAsync: async () => "none",
          onBeforeLockLink: ({ lockPath, stagingPath }) => {
            expect(existsSync(lockPath)).toBe(false);
            swappedSymlinkStaging = stagingPath;
            unlinkSync(stagingPath);
            symlinkSync(externalKeep, stagingPath);
          },
        }),
      ).rejects.toThrow(/Refusing to use non-regular host metadata lockfile/);

      expect(swappedSymlinkStaging).toBeDefined();
      expect(existsSync(lockPathAsyncSymlink)).toBe(false);
      expect(lstatSync(swappedSymlinkStaging!).isSymbolicLink()).toBe(true);
      expect(readFileSync(externalKeep, "utf8")).toBe("external-target-untouched\n");

      // Case 4: Sync tryCreateOwnedLockFile also rechecks staged lockfile identity immediately before linkSync.
      const wsSync = resolve(dir, "ws-sync-recheck");
      const peekfeedSync = resolve(wsSync, ".peekfeed");
      const lockPathSync = resolve(peekfeedSync, "host.lock");
      const hostMetaSync = resolve(peekfeedSync, "host.json");
      mkdirSync(wsSync, { mode: 0o700 });

      let syncAttempts = 0;
      let syncSwappedPath: string | undefined;
      expect(() =>
        publishHostMetadata(sampleMeta("dummy-token-lock-link-sync-reg", 46445), wsSync, {
          lockTimeoutMs: 80,
          onBeforeLockLink: ({ lockPath, stagingPath, ino }) => {
            syncAttempts += 1;
            expect(existsSync(lockPath)).toBe(false);
            const swapTmp = resolve(dir, `swap-sync-reg-${syncAttempts}`);
            writeFileSync(swapTmp, roguePayload, { mode: 0o600 });
            renameSync(swapTmp, stagingPath);
            expect(lstatSync(stagingPath).ino).not.toBe(ino);
            syncSwappedPath = stagingPath;
          },
        }),
      ).toThrow(/Timed out waiting for host metadata lock/);

      expect(syncAttempts).toBeGreaterThanOrEqual(1);
      expect(syncSwappedPath).toBeDefined();
      expect(existsSync(lockPathSync)).toBe(false);
      expect(existsSync(hostMetaSync)).toBe(false);
      expect(readFileSync(syncSwappedPath!, "utf8")).toBe(roguePayload);

      // Sync pre-link symlink swap also rejects without creating host.lock.
      expect(() =>
        publishHostMetadata(sampleMeta("dummy-token-lock-link-sync-sym", 46446), wsSync, {
          onBeforeLockLink: ({ lockPath, stagingPath }) => {
            expect(existsSync(lockPath)).toBe(false);
            unlinkSync(stagingPath);
            symlinkSync(externalKeep, stagingPath);
          },
        }),
      ).toThrow(/Refusing to use non-regular host metadata lockfile/);
      expect(existsSync(lockPathSync)).toBe(false);
      expect(readFileSync(externalKeep, "utf8")).toBe("external-target-untouched\n");
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  test("ensureCloudflaredBinary resists pre-existing temp symlinks, mid-download directory swaps, and pre-rename temp swaps without touching external targets", async () => {
    if (process.platform === "win32" || typeof process.getuid !== "function") {
      return;
    }
    const dir = makeTempDir("cloudflared-toctou-symlink");
    const savedPath = process.env.PATH;
    const savedUmask = process.umask(0o022);
    const syntheticBinBytes = new TextEncoder().encode("#!/bin/sh\necho synthetic-cloudflared\n");
    const makeFetch =
      (onFetch?: () => void | Promise<void>): typeof fetch =>
      (async () => {
        if (onFetch) {
          await onFetch();
        }
        return new Response(syntheticBinBytes, { status: 200 });
      }) as typeof fetch;

    try {
      // Directory validation rejects unsafe pre-existing permissions on all POSIX platforms.
      const wsUnsafeDir = resolve(dir, "ws-unsafe-dir");
      mkdirSync(resolve(wsUnsafeDir, ".peekfeed", "bin"), { recursive: true, mode: 0o700 });
      chmodSync(resolve(wsUnsafeDir, ".peekfeed"), 0o700);
      chmodSync(resolve(wsUnsafeDir, ".peekfeed", "bin"), 0o777);
      expect(() => ensureCloudflaredBinDirectory(wsUnsafeDir)).toThrow(/strict 0700 permissions/);

      if (process.platform !== "linux") {
        return;
      }
      process.env.PATH = "";

      // Case 1: Pre-existing symlink at the old predictable temp path (`cloudflared.tmp-<pid>`)
      // is never opened, overwritten, or chmodded because randomized O_CREAT|O_EXCL|O_NOFOLLOW is used.
      const ws1 = resolve(dir, "ws-predictable-symlink");
      const binDir1 = resolve(ws1, ".peekfeed", "bin");
      mkdirSync(resolve(ws1, ".peekfeed"), { recursive: true, mode: 0o700 });
      mkdirSync(binDir1, { mode: 0o700 });
      chmodSync(resolve(ws1, ".peekfeed"), 0o700);
      chmodSync(binDir1, 0o700);

      const externalTarget1 = resolve(dir, "external-target-1.txt");
      const sentinel1 = "external-target-1-must-not-change\n";
      writeFileSync(externalTarget1, sentinel1, { mode: 0o600 });
      chmodSync(externalTarget1, 0o600);

      const predictableTmpPath = resolve(binDir1, `cloudflared.tmp-${process.pid}`);
      symlinkSync(externalTarget1, predictableTmpPath);

      const installedBin1 = await ensureCloudflaredBinary({
        workspaceDir: ws1,
        fetchImpl: makeFetch(),
      });
      expect(installedBin1).toBe(resolve(binDir1, "cloudflared"));
      expect(readFileSync(installedBin1, "utf8")).toBe("#!/bin/sh\necho synthetic-cloudflared\n");
      expect(lstatSync(installedBin1).mode & 0o7777).toBe(0o755);
      expect(lstatSync(predictableTmpPath).isSymbolicLink()).toBe(true);
      expect(readFileSync(externalTarget1, "utf8")).toBe(sentinel1);
      expect(lstatSync(externalTarget1).mode & 0o7777).toBe(0o600);

      // Case 2: Pre-existing symlink at the exact temporary path fails closed via O_CREAT|O_EXCL|O_NOFOLLOW
      // without overwriting or chmodding the external target.
      const ws2 = resolve(dir, "ws-exact-tmp-symlink");
      const binDir2 = resolve(ws2, ".peekfeed", "bin");
      mkdirSync(resolve(ws2, ".peekfeed"), { recursive: true, mode: 0o700 });
      mkdirSync(binDir2, { mode: 0o700 });
      chmodSync(resolve(ws2, ".peekfeed"), 0o700);
      chmodSync(binDir2, 0o700);

      const externalTarget2 = resolve(dir, "external-target-2.txt");
      const sentinel2 = "external-target-2-must-not-change\n";
      writeFileSync(externalTarget2, sentinel2, { mode: 0o600 });
      chmodSync(externalTarget2, 0o600);

      const collidingTmpName = ".cloudflared.tmp.colliding";
      const collidingTmpPath = resolve(binDir2, collidingTmpName);
      symlinkSync(externalTarget2, collidingTmpPath);

      await expect(
        ensureCloudflaredBinary({
          workspaceDir: ws2,
          tempFileName: collidingTmpName,
          fetchImpl: makeFetch(),
        }),
      ).rejects.toThrow();

      expect(existsSync(resolve(binDir2, "cloudflared"))).toBe(false);
      expect(lstatSync(collidingTmpPath).isSymbolicLink()).toBe(true);
      expect(readFileSync(externalTarget2, "utf8")).toBe(sentinel2);
      expect(lstatSync(externalTarget2).mode & 0o7777).toBe(0o600);

      // Case 3: Mid-download swap of `.peekfeed/bin` to a symlink pointing to an external directory
      // is caught on post-download revalidation before opening/writing/chmodding any temp file.
      const ws3 = resolve(dir, "ws-mid-download-bin-swap");
      const externalDir3 = resolve(dir, "external-dir-3");
      const movedBin3 = resolve(dir, "moved-bin-3");
      mkdirSync(ws3, { mode: 0o700 });
      mkdirSync(externalDir3, { mode: 0o700 });
      const externalSentinel3 = resolve(externalDir3, "sentinel.txt");
      writeFileSync(externalSentinel3, "external-dir-3-sentinel\n", { mode: 0o600 });
      chmodSync(externalSentinel3, 0o600);

      await expect(
        ensureCloudflaredBinary({
          workspaceDir: ws3,
          fetchImpl: makeFetch(() => {
            const binDir3 = resolve(ws3, ".peekfeed", "bin");
            renameSync(binDir3, movedBin3);
            symlinkSync(externalDir3, binDir3);
          }),
        }),
      ).rejects.toThrow(/non-directory or symlink/);

      expect(readdirSync(externalDir3)).toEqual(["sentinel.txt"]);
      expect(readFileSync(externalSentinel3, "utf8")).toBe("external-dir-3-sentinel\n");
      expect(lstatSync(externalSentinel3).mode & 0o7777).toBe(0o600);

      // Case 4: Mid-download swap of `.peekfeed` itself to a symlink pointing to an external dir
      // with a 0700 `bin` subdirectory is also caught before any file creation.
      const ws4 = resolve(dir, "ws-mid-download-peekfeed-swap");
      const externalPeekfeed4 = resolve(dir, "external-peekfeed-4");
      const externalBin4 = resolve(externalPeekfeed4, "bin");
      const movedPeekfeed4 = resolve(dir, "moved-peekfeed-4");
      mkdirSync(ws4, { mode: 0o700 });
      mkdirSync(externalPeekfeed4, { mode: 0o700 });
      mkdirSync(externalBin4, { mode: 0o700 });

      await expect(
        ensureCloudflaredBinary({
          workspaceDir: ws4,
          fetchImpl: makeFetch(() => {
            const peekfeedDir4 = resolve(ws4, ".peekfeed");
            renameSync(peekfeedDir4, movedPeekfeed4);
            symlinkSync(externalPeekfeed4, peekfeedDir4);
          }),
        }),
      ).rejects.toThrow(/non-directory or symlink/);

      expect(readdirSync(externalBin4)).toEqual([]);

      // Case 5: Mid-download permission widening on `.peekfeed/bin` is rejected before openSync.
      const ws5 = resolve(dir, "ws-mid-download-chmod");
      mkdirSync(ws5, { mode: 0o700 });

      await expect(
        ensureCloudflaredBinary({
          workspaceDir: ws5,
          fetchImpl: makeFetch(() => {
            chmodSync(resolve(ws5, ".peekfeed", "bin"), 0o777);
          }),
        }),
      ).rejects.toThrow(/strict 0700 permissions/);
      expect(existsSync(resolve(ws5, ".peekfeed", "bin", "cloudflared"))).toBe(false);

      // Case 6: Pre-rename swap of the temporary file to a symlink is rejected before renameSync
      // and leaves both the symlink and external target untouched.
      const ws6 = resolve(dir, "ws-pre-rename-tmp-swap");
      mkdirSync(ws6, { mode: 0o700 });
      const externalTarget6 = resolve(dir, "external-target-6.txt");
      const sentinel6 = "external-target-6-must-not-change\n";
      writeFileSync(externalTarget6, sentinel6, { mode: 0o600 });
      chmodSync(externalTarget6, 0o600);

      let swappedTmp6: string | undefined;
      await expect(
        ensureCloudflaredBinary({
          workspaceDir: ws6,
          fetchImpl: makeFetch(),
          onBeforeRename: ({ tmpDest }) => {
            swappedTmp6 = tmpDest;
            unlinkSync(tmpDest);
            symlinkSync(externalTarget6, tmpDest);
          },
        }),
      ).rejects.toThrow(/identity changed/);

      expect(swappedTmp6).toBeDefined();
      expect(lstatSync(swappedTmp6!).isSymbolicLink()).toBe(true);
      expect(existsSync(resolve(ws6, ".peekfeed", "bin", "cloudflared"))).toBe(false);
      expect(readFileSync(externalTarget6, "utf8")).toBe(sentinel6);
      expect(lstatSync(externalTarget6).mode & 0o7777).toBe(0o600);

      // Case 7: When renameSync fails (e.g. destination is a directory), the temporary file is cleaned up.
      const ws7 = resolve(dir, "ws-rename-failure-cleanup");
      mkdirSync(ws7, { mode: 0o700 });
      let createdTmp7: string | undefined;
      await expect(
        ensureCloudflaredBinary({
          workspaceDir: ws7,
          fetchImpl: makeFetch(),
          onBeforeRename: ({ tmpDest, dest }) => {
            createdTmp7 = tmpDest;
            mkdirSync(dest, { mode: 0o700 });
          },
        }),
      ).rejects.toThrow();

      expect(createdTmp7).toBeDefined();
      expect(existsSync(createdTmp7!)).toBe(false);
    } finally {
      process.umask(savedUmask);
      if (savedPath === undefined) {
        delete process.env.PATH;
      } else {
        process.env.PATH = savedPath;
      }
      rmSync(dir, { recursive: true, force: true });
    }
  });

  test("ensureCloudflaredBinary and resolveCloudflaredBinary validate existing workspace binary and ancestor directories before reuse", async () => {
    if (process.platform === "win32" || typeof process.getuid !== "function") {
      return;
    }
    const dir = makeTempDir("cloudflared-existing-validation");
    const savedPath = process.env.PATH;
    const savedUmask = process.umask(0o022);
    let fetchCalls = 0;
    const failingFetch = (async () => {
      fetchCalls += 1;
      throw new Error("fetchImpl must not be called when validating an existing workspace binary");
    }) as typeof fetch;

    try {
      process.env.PATH = "";

      // Case 1: Valid existing workspace binary in strict 0700 .peekfeed and 0700 .peekfeed/bin is reused.
      const wsValid = resolve(dir, "ws-valid");
      const validPeekfeed = resolve(wsValid, ".peekfeed");
      const validBinDir = resolve(validPeekfeed, "bin");
      const validBin = resolve(validBinDir, "cloudflared");
      mkdirSync(validPeekfeed, { recursive: true, mode: 0o700 });
      mkdirSync(validBinDir, { mode: 0o700 });
      chmodSync(validPeekfeed, 0o700);
      chmodSync(validBinDir, 0o700);
      writeFileSync(validBin, "#!/bin/sh\necho valid-synthetic-cloudflared\n", { mode: 0o755 });
      chmodSync(validBin, 0o755);

      expect(resolveCloudflaredBinary({ workspaceDir: wsValid })).toBe(validBin);
      const reused = await ensureCloudflaredBinary({
        workspaceDir: wsValid,
        fetchImpl: failingFetch,
      });
      expect(reused).toBe(validBin);
      expect(fetchCalls).toBe(0);

      // Wrong-owner rejection (simulated via posixIdentityOverride) rejects existing workspace binary.
      await expect(
        ensureCloudflaredBinary({
          workspaceDir: wsValid,
          fetchImpl: failingFetch,
          posixIdentityOverride: { uid: process.getuid() + 1 },
        }),
      ).rejects.toThrow(/not owned by current user/);
      expect(fetchCalls).toBe(0);

      // Case 2: Symlinked existing workspace binary (valid target and dangling) is rejected.
      const wsSymlinkBin = resolve(dir, "ws-symlink-bin");
      const externalBinary = resolve(dir, "external-cloudflared");
      writeFileSync(externalBinary, "#!/bin/sh\necho external\n", { mode: 0o755 });
      chmodSync(externalBinary, 0o755);
      mkdirSync(resolve(wsSymlinkBin, ".peekfeed", "bin"), { recursive: true, mode: 0o700 });
      chmodSync(resolve(wsSymlinkBin, ".peekfeed"), 0o700);
      chmodSync(resolve(wsSymlinkBin, ".peekfeed", "bin"), 0o700);
      const symlinkBinPath = resolve(wsSymlinkBin, ".peekfeed", "bin", "cloudflared");
      symlinkSync(externalBinary, symlinkBinPath);

      expect(resolveCloudflaredBinary({ workspaceDir: wsSymlinkBin })).toBeUndefined();
      await expect(
        ensureCloudflaredBinary({
          workspaceDir: wsSymlinkBin,
          fetchImpl: failingFetch,
        }),
      ).rejects.toThrow(/non-regular or symlinked workspace cloudflared binary/);
      expect(fetchCalls).toBe(0);

      // Dangling symlink at existing workspace binary path is also rejected.
      unlinkSync(symlinkBinPath);
      symlinkSync(resolve(dir, "does-not-exist-target"), symlinkBinPath);
      expect(resolveCloudflaredBinary({ workspaceDir: wsSymlinkBin })).toBeUndefined();
      await expect(
        ensureCloudflaredBinary({
          workspaceDir: wsSymlinkBin,
          fetchImpl: failingFetch,
        }),
      ).rejects.toThrow(/non-regular or symlinked workspace cloudflared binary/);
      expect(fetchCalls).toBe(0);

      // Case 3: Non-regular entry (directory) at workspace binary path is rejected.
      const wsDirBin = resolve(dir, "ws-dir-bin");
      mkdirSync(resolve(wsDirBin, ".peekfeed", "bin", "cloudflared"), {
        recursive: true,
        mode: 0o700,
      });
      chmodSync(resolve(wsDirBin, ".peekfeed"), 0o700);
      chmodSync(resolve(wsDirBin, ".peekfeed", "bin"), 0o700);
      expect(resolveCloudflaredBinary({ workspaceDir: wsDirBin })).toBeUndefined();
      await expect(
        ensureCloudflaredBinary({
          workspaceDir: wsDirBin,
          fetchImpl: failingFetch,
        }),
      ).rejects.toThrow(/non-regular or symlinked workspace cloudflared binary/);
      expect(fetchCalls).toBe(0);

      // Case 4: Group-writable (0775), world-writable (0777), and setgid (02755) binaries are rejected.
      for (const [label, mode, pattern] of [
        ["group-writable", 0o775, /group- or world-writable/],
        ["world-writable", 0o777, /group- or world-writable/],
        ["setgid", 0o2755, /special mode bits/],
      ] as const) {
        const wsMode = resolve(dir, `ws-mode-${label}`);
        const modeBinDir = resolve(wsMode, ".peekfeed", "bin");
        const modeBin = resolve(modeBinDir, "cloudflared");
        mkdirSync(modeBinDir, { recursive: true, mode: 0o700 });
        chmodSync(resolve(wsMode, ".peekfeed"), 0o700);
        chmodSync(modeBinDir, 0o700);
        writeFileSync(modeBin, "#!/bin/sh\necho bad-mode\n", { mode: 0o755 });
        chmodSync(modeBin, mode);
        if ((lstatSync(modeBin).mode & 0o7777) !== mode) {
          continue;
        }
        expect(resolveCloudflaredBinary({ workspaceDir: wsMode })).toBeUndefined();
        await expect(
          ensureCloudflaredBinary({
            workspaceDir: wsMode,
            fetchImpl: failingFetch,
          }),
        ).rejects.toThrow(pattern);
      }
      expect(fetchCalls).toBe(0);

      // Case 5: Legacy non-writable 0755 `.peekfeed` is rejected by passive discovery
      // (`resolveCloudflaredBinary`), safely migrated in-place to strict 0700 by `ensureCloudflaredBinary`,
      // while group-writable (0775) or symlinked `.peekfeed` is always rejected fail-closed.
      const wsLegacyPeekfeedMode = resolve(dir, "ws-legacy-peekfeed-mode");
      mkdirSync(resolve(wsLegacyPeekfeedMode, ".peekfeed", "bin"), {
        recursive: true,
        mode: 0o700,
      });
      chmodSync(resolve(wsLegacyPeekfeedMode, ".peekfeed"), 0o755);
      chmodSync(resolve(wsLegacyPeekfeedMode, ".peekfeed", "bin"), 0o700);
      writeFileSync(resolve(wsLegacyPeekfeedMode, ".peekfeed", "bin", "cloudflared"), "#!/bin/sh\n", {
        mode: 0o755,
      });
      chmodSync(resolve(wsLegacyPeekfeedMode, ".peekfeed", "bin", "cloudflared"), 0o755);

      expect(resolveCloudflaredBinary({ workspaceDir: wsLegacyPeekfeedMode })).toBeUndefined();
      const migratedPeekfeedBin = await ensureCloudflaredBinary({
        workspaceDir: wsLegacyPeekfeedMode,
        fetchImpl: failingFetch,
      });
      expect(migratedPeekfeedBin).toBe(resolve(wsLegacyPeekfeedMode, ".peekfeed", "bin", "cloudflared"));
      expect(lstatSync(resolve(wsLegacyPeekfeedMode, ".peekfeed")).mode & 0o7777).toBe(0o700);
      expect(resolveCloudflaredBinary({ workspaceDir: wsLegacyPeekfeedMode })).toBe(migratedPeekfeedBin);

      const wsWritablePeekfeedMode = resolve(dir, "ws-writable-peekfeed-mode");
      mkdirSync(resolve(wsWritablePeekfeedMode, ".peekfeed", "bin"), {
        recursive: true,
        mode: 0o700,
      });
      chmodSync(resolve(wsWritablePeekfeedMode, ".peekfeed"), 0o775);
      chmodSync(resolve(wsWritablePeekfeedMode, ".peekfeed", "bin"), 0o700);
      writeFileSync(resolve(wsWritablePeekfeedMode, ".peekfeed", "bin", "cloudflared"), "#!/bin/sh\n", {
        mode: 0o755,
      });
      chmodSync(resolve(wsWritablePeekfeedMode, ".peekfeed", "bin", "cloudflared"), 0o755);

      expect(resolveCloudflaredBinary({ workspaceDir: wsWritablePeekfeedMode })).toBeUndefined();
      await expect(
        ensureCloudflaredBinary({
          workspaceDir: wsWritablePeekfeedMode,
          fetchImpl: failingFetch,
        }),
      ).rejects.toThrow(/group- or world-writable directory/);
      expect(lstatSync(resolve(wsWritablePeekfeedMode, ".peekfeed")).mode & 0o7777).toBe(0o775);

      const wsSymlinkPeekfeed = resolve(dir, "ws-symlink-peekfeed");
      const externalPeekfeed = resolve(dir, "external-peekfeed-existing");
      mkdirSync(wsSymlinkPeekfeed, { mode: 0o700 });
      mkdirSync(resolve(externalPeekfeed, "bin"), { recursive: true, mode: 0o700 });
      chmodSync(externalPeekfeed, 0o700);
      chmodSync(resolve(externalPeekfeed, "bin"), 0o700);
      writeFileSync(resolve(externalPeekfeed, "bin", "cloudflared"), "#!/bin/sh\n", { mode: 0o755 });
      chmodSync(resolve(externalPeekfeed, "bin", "cloudflared"), 0o755);
      symlinkSync(externalPeekfeed, resolve(wsSymlinkPeekfeed, ".peekfeed"));

      expect(resolveCloudflaredBinary({ workspaceDir: wsSymlinkPeekfeed })).toBeUndefined();
      await expect(
        ensureCloudflaredBinary({
          workspaceDir: wsSymlinkPeekfeed,
          fetchImpl: failingFetch,
        }),
      ).rejects.toThrow(/non-directory or symlink/);

      // Case 6: Legacy non-writable 0755 `.peekfeed/bin` is rejected by passive discovery,
      // safely migrated in-place to strict 0700 by `ensureCloudflaredBinary`, while group-writable
      // (0775) or symlinked `.peekfeed/bin` is always rejected fail-closed.
      const wsLegacyBinDirMode = resolve(dir, "ws-legacy-bindir-mode");
      mkdirSync(resolve(wsLegacyBinDirMode, ".peekfeed", "bin"), { recursive: true, mode: 0o700 });
      chmodSync(resolve(wsLegacyBinDirMode, ".peekfeed"), 0o700);
      chmodSync(resolve(wsLegacyBinDirMode, ".peekfeed", "bin"), 0o755);
      writeFileSync(resolve(wsLegacyBinDirMode, ".peekfeed", "bin", "cloudflared"), "#!/bin/sh\n", {
        mode: 0o755,
      });
      chmodSync(resolve(wsLegacyBinDirMode, ".peekfeed", "bin", "cloudflared"), 0o755);

      expect(resolveCloudflaredBinary({ workspaceDir: wsLegacyBinDirMode })).toBeUndefined();
      const migratedBinDirBin = await ensureCloudflaredBinary({
        workspaceDir: wsLegacyBinDirMode,
        fetchImpl: failingFetch,
      });
      expect(migratedBinDirBin).toBe(resolve(wsLegacyBinDirMode, ".peekfeed", "bin", "cloudflared"));
      expect(lstatSync(resolve(wsLegacyBinDirMode, ".peekfeed", "bin")).mode & 0o7777).toBe(0o700);
      expect(resolveCloudflaredBinary({ workspaceDir: wsLegacyBinDirMode })).toBe(migratedBinDirBin);

      const wsWritableBinDirMode = resolve(dir, "ws-writable-bindir-mode");
      mkdirSync(resolve(wsWritableBinDirMode, ".peekfeed", "bin"), { recursive: true, mode: 0o700 });
      chmodSync(resolve(wsWritableBinDirMode, ".peekfeed"), 0o700);
      chmodSync(resolve(wsWritableBinDirMode, ".peekfeed", "bin"), 0o775);
      writeFileSync(resolve(wsWritableBinDirMode, ".peekfeed", "bin", "cloudflared"), "#!/bin/sh\n", {
        mode: 0o755,
      });
      chmodSync(resolve(wsWritableBinDirMode, ".peekfeed", "bin", "cloudflared"), 0o755);

      expect(resolveCloudflaredBinary({ workspaceDir: wsWritableBinDirMode })).toBeUndefined();
      await expect(
        ensureCloudflaredBinary({
          workspaceDir: wsWritableBinDirMode,
          fetchImpl: failingFetch,
        }),
      ).rejects.toThrow(/group- or world-writable directory/);
      expect(lstatSync(resolve(wsWritableBinDirMode, ".peekfeed", "bin")).mode & 0o7777).toBe(0o775);

      const wsSymlinkBinDir = resolve(dir, "ws-symlink-bindir");
      const externalBinDir = resolve(dir, "external-bindir-existing");
      mkdirSync(resolve(wsSymlinkBinDir, ".peekfeed"), { recursive: true, mode: 0o700 });
      chmodSync(resolve(wsSymlinkBinDir, ".peekfeed"), 0o700);
      mkdirSync(externalBinDir, { mode: 0o700 });
      chmodSync(externalBinDir, 0o700);
      writeFileSync(resolve(externalBinDir, "cloudflared"), "#!/bin/sh\n", { mode: 0o755 });
      chmodSync(resolve(externalBinDir, "cloudflared"), 0o755);
      symlinkSync(externalBinDir, resolve(wsSymlinkBinDir, ".peekfeed", "bin"));

      expect(resolveCloudflaredBinary({ workspaceDir: wsSymlinkBinDir })).toBeUndefined();
      await expect(
        ensureCloudflaredBinary({
          workspaceDir: wsSymlinkBinDir,
          fetchImpl: failingFetch,
        }),
      ).rejects.toThrow(/non-directory or symlink/);
      expect(fetchCalls).toBe(0);
    } finally {
      process.umask(savedUmask);
      if (savedPath === undefined) {
        delete process.env.PATH;
      } else {
        process.env.PATH = savedPath;
      }
      rmSync(dir, { recursive: true, force: true });
    }
  });

  test("reclaims stale Windows locks with matching machineId and dead PID while preserving live-PID and cross-machine Windows locks", async () => {
    // Unit-check Windows reg.exe MachineGuid parsing and hashing.
    const syntheticRegUpper = [
      "",
      "HKEY_LOCAL_MACHINE\\SOFTWARE\\Microsoft\\Cryptography",
      "    MachineGuid    REG_SZ    A1B2C3D4-E5F6-4789-ABCD-0123456789EF",
      "",
    ].join("\r\n");
    const syntheticRegLower =
      "    MachineGuid    REG_SZ    a1b2c3d4-e5f6-4789-abcd-0123456789ef\n";
    const syntheticRegBraced =
      "    MachineGuid    REG_SZ    {A1B2C3D4-E5F6-4789-ABCD-0123456789EF}\r\n";

    const winMachineA = parseAndHashWindowsMachineGuid(syntheticRegUpper);
    expect(winMachineA).toMatch(/^[0-9a-f]{64}$/);
    expect(parseAndHashWindowsMachineGuid(syntheticRegLower)).toBe(winMachineA);
    expect(parseAndHashWindowsMachineGuid(syntheticRegBraced)).toBe(winMachineA);

    const winMachineB = parseAndHashWindowsMachineGuid(
      "    MachineGuid    REG_SZ    11223344-5566-4778-899A-AABBCCDDEEFF\r\n",
    );
    expect(winMachineB).toMatch(/^[0-9a-f]{64}$/);
    expect(winMachineB).not.toBe(winMachineA);

    expect(
      parseAndHashWindowsMachineGuid(
        "    MachineGuid    REG_SZ    00000000-0000-0000-0000-000000000000\r\n",
      ),
    ).toBeUndefined();
    expect(
      parseAndHashWindowsMachineGuid(
        "    MachineGuid    REG_SZ    {00000000-0000-0000-0000-000000000000}\r\n",
      ),
    ).toBeUndefined();
    expect(
      parseAndHashWindowsMachineGuid(
        "    MachineGuid    REG_SZ    {A1B2C3D4-E5F6-4789-ABCD-0123456789EF\r\n",
      ),
    ).toBeUndefined();
    expect(
      parseAndHashWindowsMachineGuid("    MachineGuid    REG_SZ    uninitialized\r\n"),
    ).toBeUndefined();
    expect(
      parseAndHashWindowsMachineGuid("    MachineGuid    REG_DWORD    0x1\r\n"),
    ).toBeUndefined();
    expect(
      parseAndHashWindowsMachineGuid(
        "    OtherKey    REG_SZ    A1B2C3D4-E5F6-4789-ABCD-0123456789EF\r\n",
      ),
    ).toBeUndefined();

    const dir = makeTempDir("host-meta-windows-lock-recovery");
    const peekfeedDir = resolve(dir, ".peekfeed");
    const hostMetaPath = resolve(peekfeedDir, "host.json");
    const lockPath = resolve(dir, HOST_META_LOCK_FILE);

    const deadProc = Bun.spawn([process.execPath, "-e", "process.exit(0)"], {
      stdout: "ignore",
      stderr: "ignore",
    });
    const deadPid = deadProc.pid;
    await deadProc.exited;

    const winHost = "SYNTHETIC-WIN-WORKSTATION";
    const winCurrentA: LockProcessIdentity = {
      pid: process.pid,
      hostname: winHost,
      machineId: winMachineA,
    };

    try {
      mkdirSync(peekfeedDir, { recursive: true, mode: 0o700 });

      // 1. Interrupted Windows publication (dead PID + matching Windows machineId, no bootId/pidNamespace):
      //    fresh sync publisher reclaims stale lock cleanly and publishes host.json.
      const crashedWinLockSync = makeSyntheticLockPayload({
        pid: deadPid,
        token: "crashed-win-publisher-sync",
        hostname: winHost,
        machineId: winMachineA,
        bootId: undefined,
        pidNamespace: undefined,
        processStartTicks: undefined,
        createdAt: Date.now() - 5_000,
      });
      writeFileSync(lockPath, crashedWinLockSync, { mode: 0o600 });

      const syntheticWinAclOk = {
        verifyWindowsTrustedAncestor: () => {},
        enforceWindowsPrivateAcl: () => {},
        verifyWindowsPrivateAcl: () => {},
      };

      const cleanupSync = publishHostMetadata(sampleMeta("dummy-token-win-reclaim-sync", 46501), dir, {
        lockTimeoutMs: 500,
        platformOverride: "win32",
        getLockProcessIdentity: () => winCurrentA,
        ...syntheticWinAclOk,
      });
      expect(existsSync(lockPath)).toBe(false);
      expect(JSON.parse(readFileSync(hostMetaPath, "utf8")).hostToken).toBe(
        "dummy-token-win-reclaim-sync",
      );
      cleanupSync();
      expect(existsSync(hostMetaPath)).toBe(false);

      // 2. Interrupted Windows publication via async publisher also reclaims stale lock cleanly.
      const crashedWinLockAsync = makeSyntheticLockPayload({
        pid: deadPid,
        token: "crashed-win-publisher-async",
        hostname: winHost,
        machineId: winMachineA,
        bootId: undefined,
        pidNamespace: undefined,
        processStartTicks: undefined,
        createdAt: Date.now() - 5_000,
      });
      writeFileSync(lockPath, crashedWinLockAsync, { mode: 0o600 });

      const cleanupAsync = await publishHostMetadataAsync(
        sampleMeta("dummy-token-win-reclaim-async", 46502),
        dir,
        {
          lockTimeoutMs: 500,
          platformOverride: "win32",
          getLockProcessIdentity: () => winCurrentA,
          ...syntheticWinAclOk,
        },
      );
      expect(existsSync(lockPath)).toBe(false);
      expect(JSON.parse(readFileSync(hostMetaPath, "utf8")).hostToken).toBe(
        "dummy-token-win-reclaim-async",
      );
      await cleanupAsync();
      expect(existsSync(hostMetaPath)).toBe(false);

      // 3. Live-PID Windows lock with matching machineId MUST be preserved (sync + async).
      const liveWinLock = makeSyntheticLockPayload({
        pid: process.pid,
        token: "live-win-publisher",
        hostname: winHost,
        machineId: winMachineA,
        bootId: undefined,
        pidNamespace: undefined,
        processStartTicks: undefined,
        createdAt: Date.now() - 10_000,
      });
      writeFileSync(lockPath, liveWinLock, { mode: 0o600 });

      expect(() =>
        publishHostMetadata(sampleMeta("dummy-token-win-live-sync", 46503), dir, {
          lockTimeoutMs: 70,
          platformOverride: "win32",
          getLockProcessIdentity: () => winCurrentA,
          ...syntheticWinAclOk,
        }),
      ).toThrow(/Timed out waiting for host metadata lock/);
      expect(readFileSync(lockPath, "utf8")).toBe(liveWinLock);
      expect(existsSync(hostMetaPath)).toBe(false);

      await expect(
        publishHostMetadataAsync(sampleMeta("dummy-token-win-live-async", 46504), dir, {
          lockTimeoutMs: 70,
          platformOverride: "win32",
          getLockProcessIdentity: () => winCurrentA,
          ...syntheticWinAclOk,
        }),
      ).rejects.toThrow(/Timed out waiting for host metadata lock/);
      expect(readFileSync(lockPath, "utf8")).toBe(liveWinLock);
      expect(existsSync(hostMetaPath)).toBe(false);
      unlinkSync(lockPath);

      // 4. Cross-machine Windows lock (same hostname, different machineId, dead local PID) MUST fail closed.
      const otherWinMachineLock = makeSyntheticLockPayload({
        pid: deadPid,
        token: "other-win-machine-owner",
        hostname: winHost,
        machineId: winMachineB,
        bootId: undefined,
        pidNamespace: undefined,
        processStartTicks: undefined,
        createdAt: Date.now() - 10_000,
      });
      writeFileSync(lockPath, otherWinMachineLock, { mode: 0o600 });

      expect(() =>
        publishHostMetadata(sampleMeta("dummy-token-win-cross-machine", 46505), dir, {
          lockTimeoutMs: 70,
          platformOverride: "win32",
          getLockProcessIdentity: () => winCurrentA,
          ...syntheticWinAclOk,
        }),
      ).toThrow(/Timed out waiting for host metadata lock/);
      expect(readFileSync(lockPath, "utf8")).toBe(otherWinMachineLock);
      expect(existsSync(hostMetaPath)).toBe(false);
      unlinkSync(lockPath);

      // 5. Hostname-only Windows lock (missing machineId on both sides) MUST still fail closed.
      const winHostnameOnlyCurrent: LockProcessIdentity = {
        pid: process.pid,
        hostname: winHost,
      };
      const hostnameOnlyWinLock = makeSyntheticLockPayload({
        pid: deadPid,
        token: "win-hostname-only-owner",
        hostname: winHost,
        machineId: undefined,
        bootId: undefined,
        pidNamespace: undefined,
        processStartTicks: undefined,
        createdAt: Date.now() - 10_000,
      });
      writeFileSync(lockPath, hostnameOnlyWinLock, { mode: 0o600 });

      expect(() =>
        publishHostMetadata(sampleMeta("dummy-token-win-hostname-only", 46506), dir, {
          lockTimeoutMs: 70,
          platformOverride: "win32",
          getLockProcessIdentity: () => winHostnameOnlyCurrent,
          ...syntheticWinAclOk,
        }),
      ).toThrow(/Timed out waiting for host metadata lock/);
      expect(readFileSync(lockPath, "utf8")).toBe(hostnameOnlyWinLock);
      expect(existsSync(hostMetaPath)).toBe(false);
      unlinkSync(lockPath);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  test("enforces and verifies Windows private DACLs on .peekfeed and staged host.json before writing bearer token, and rejects inherited read grants", async () => {
    const dir = makeTempDir("host-meta-win-acl");
    const savedSystemRoot = process.env.SystemRoot;
    const savedWinDir = process.env.WINDIR;
    const userSid = "S-1-5-21-1000000000-2000000000-3000000000-1001";
    const otherUserSid = "S-1-5-21-1000000000-2000000000-3000000000-1002";
    const WIN_FULL = 0x001f01ff;
    const WIN_READ = 0x001200a9; // ReadAndExecute + Synchronize
    const WIN_WRITE = 0x001201bf; // Modify / Write

    type MockSd = {
      ownerSid: string;
      protected: boolean;
      aces: Array<{
        sid: string;
        type: "Allow" | "Deny";
        rights: number;
        inherited: boolean;
        inheritanceFlags: number;
        propagationFlags: number;
      }>;
    };

    try {
      // 1. Fail-closed when Windows system tool root is unavailable.
      delete process.env.SystemRoot;
      delete process.env.WINDIR;
      const wsFailClosed = resolve(dir, "ws-fail-closed");
      mkdirSync(wsFailClosed, { mode: 0o700 });
      expect(() =>
        publishHostMetadata(sampleMeta("dummy-token-win-no-sysroot", 46601), wsFailClosed, {
          platformOverride: "win32",
        }),
      ).toThrow(/SystemRoot\/WINDIR/);
      expect(existsSync(resolve(wsFailClosed, ".peekfeed/host.json"))).toBe(false);

      process.env.SystemRoot = "C:\\Windows";
      const makeInheritedReadSd = (isDir: boolean): MockSd => ({
        ownerSid: userSid,
        protected: false,
        aces: [
          {
            sid: userSid,
            type: "Allow",
            rights: WIN_FULL,
            inherited: true,
            inheritanceFlags: isDir ? 3 : 0,
            propagationFlags: 0,
          },
          {
            sid: otherUserSid,
            type: "Allow",
            rights: WIN_READ,
            inherited: true,
            inheritanceFlags: isDir ? 3 : 0,
            propagationFlags: 0,
          },
        ],
      });
      const makePrivateSd = (isDir: boolean): MockSd => ({
        ownerSid: userSid,
        protected: true,
        aces: [
          {
            sid: userSid,
            type: "Allow",
            rights: WIN_FULL,
            inherited: false,
            inheritanceFlags: isDir ? 3 : 0,
            propagationFlags: 0,
          },
        ],
      });

      const createMockWinExec = (config: {
        sds: Map<string, MockSd>;
        defaultAncestorSd?: MockSd;
        icaclsCalls: Array<{ target: string; args: string[]; fileSizeAtCall?: number }>;
        failIcaclsOn?: (target: string) => Error | undefined;
        leaveInheritedReadOn?: (target: string) => boolean;
      }): typeof execFileSync => {
        return ((cmd: string, args: readonly string[] = [], opts?: { env?: NodeJS.ProcessEnv }) => {
          const lowerCmd = cmd.toLowerCase();
          if (lowerCmd.endsWith("\\whoami.exe")) {
            return `"TESTHOST\\\\devuser","${userSid}"\r\n`;
          }
          if (lowerCmd.endsWith("\\icacls.exe")) {
            const target = args[0]!;
            let fileSizeAtCall: number | undefined;
            if (existsSync(target) && lstatSync(target).isFile()) {
              fileSizeAtCall = lstatSync(target).size;
            }
            config.icaclsCalls.push({ target, args: [...args], fileSizeAtCall });
            const forcedErr = config.failIcaclsOn?.(target);
            if (forcedErr) {
              throw forcedErr;
            }
            const isDir = args.some((a) => a.includes("(OI)(CI)F"));
            if (config.leaveInheritedReadOn?.(target)) {
              config.sds.set(target, makeInheritedReadSd(isDir));
            } else {
              config.sds.set(target, makePrivateSd(isDir));
            }
            return "processed file\r\n";
          }
          if (lowerCmd.endsWith("\\powershell.exe")) {
            const target = opts?.env?.PEEKFEED_ACL_PATH ?? "";
            const explicit = config.sds.get(target);
            if (explicit) {
              return JSON.stringify(explicit);
            }
            // Newly created child directories/files inherit shared workspace read ACL until icacls locks them down.
            const isDir = existsSync(target) ? lstatSync(target).isDirectory() : true;
            if (target.includes(".peekfeed")) {
              return JSON.stringify(makeInheritedReadSd(isDir));
            }
            return JSON.stringify(
              config.defaultAncestorSd ?? {
                ownerSid: userSid,
                protected: true,
                aces: [
                  {
                    sid: userSid,
                    type: "Allow",
                    rights: WIN_FULL,
                    inherited: false,
                    inheritanceFlags: 3,
                    propagationFlags: 0,
                  },
                  {
                    sid: otherUserSid,
                    type: "Allow",
                    rights: WIN_READ,
                    inherited: false,
                    inheritanceFlags: 3,
                    propagationFlags: 0,
                  },
                ],
              },
            );
          }
          throw new Error(`Unexpected Windows command: ${cmd}`);
        }) as unknown as typeof execFileSync;
      };

      // 2. Fresh share into a shared workspace with an inheritable read grant:
      //    hardens `.peekfeed`, staging dir, and empty staged `host.json` BEFORE writing bearer token.
      for (const mode of ["sync", "async"] as const) {
        const ws = resolve(dir, `ws-shared-${mode}`);
        mkdirSync(ws, { mode: 0o755 });
        const sds = new Map<string, MockSd>();
        const icaclsCalls: Array<{ target: string; args: string[]; fileSizeAtCall?: number }> = [];
        const mockExec = createMockWinExec({ sds, icaclsCalls });
        const token = `dummy-token-win-hardened-${mode}`;

        const remove =
          mode === "sync"
            ? publishHostMetadata(sampleMeta(token, 46602), ws, {
                platformOverride: "win32",
                windowsExecFileSync: mockExec,
              })
            : await publishHostMetadataAsync(sampleMeta(token, 46603), ws, {
                platformOverride: "win32",
                windowsExecFileSync: mockExec,
              });

        const peekfeedDir = resolve(ws, ".peekfeed");
        const hostMetaPath = resolve(peekfeedDir, "host.json");
        expect(existsSync(hostMetaPath)).toBe(true);
        expect(JSON.parse(readFileSync(hostMetaPath, "utf8")).hostToken).toBe(token);

        // Verify icacls locked down `.peekfeed` with /inheritance:r and (OI)(CI)F.
        const peekfeedCall = icaclsCalls.find((c) => c.target === peekfeedDir);
        expect(peekfeedCall).toBeDefined();
        expect(peekfeedCall!.args).toContain("/inheritance:r");
        expect(peekfeedCall!.args).toContain(`*${userSid}:(OI)(CI)F`);

        // Verify icacls locked down the staged host.json file while it was STILL EMPTY (0 bytes, before bearer token write!).
        const stagedFileCall = icaclsCalls.find(
          (c) => c.target.endsWith("host.json") && c.target !== hostMetaPath,
        );
        expect(stagedFileCall).toBeDefined();
        expect(stagedFileCall!.args).toContain("/inheritance:r");
        expect(stagedFileCall!.args).toContain(`*${userSid}:F`);
        expect(stagedFileCall!.fileSizeAtCall).toBe(0);

        await remove();
        expect(existsSync(hostMetaPath)).toBe(false);
      }

      // 3. Pre-existing `.peekfeed` that has an inherited read grant MUST be rejected fail-closed (sync + async).
      const wsPreExistingReadGrant = resolve(dir, "ws-preexisting-inherited-read");
      const prePeekfeed = resolve(wsPreExistingReadGrant, ".peekfeed");
      mkdirSync(prePeekfeed, { recursive: true, mode: 0o700 });
      const preSds = new Map<string, MockSd>([[prePeekfeed, makeInheritedReadSd(true)]]);
      const preIcaclsCalls: Array<{ target: string; args: string[]; fileSizeAtCall?: number }> = [];
      const preMockExec = createMockWinExec({ sds: preSds, icaclsCalls: preIcaclsCalls });

      expect(() =>
        publishHostMetadata(sampleMeta("dummy-token-win-pre-read-sync", 46604), wsPreExistingReadGrant, {
          platformOverride: "win32",
          windowsExecFileSync: preMockExec,
        }),
      ).toThrow(/unprotected Windows DACL inheritance|unauthorized Windows ACL SID/);
      await expect(
        publishHostMetadataAsync(
          sampleMeta("dummy-token-win-pre-read-async", 46605),
          wsPreExistingReadGrant,
          {
            platformOverride: "win32",
            windowsExecFileSync: preMockExec,
          },
        ),
      ).rejects.toThrow(/unprotected Windows DACL inheritance|unauthorized Windows ACL SID/);
      expect(preIcaclsCalls).toHaveLength(0);
      expect(existsSync(resolve(prePeekfeed, "host.json"))).toBe(false);

      // 4. If icacls leaves an inherited read grant on the staged host.json file, fail closed BEFORE writing the bearer token.
      const wsStagedReadLeak = resolve(dir, "ws-staged-read-leak");
      mkdirSync(wsStagedReadLeak, { mode: 0o755 });
      const leakSds = new Map<string, MockSd>();
      const leakIcaclsCalls: Array<{ target: string; args: string[]; fileSizeAtCall?: number }> = [];
      const leakMockExec = createMockWinExec({
        sds: leakSds,
        icaclsCalls: leakIcaclsCalls,
        leaveInheritedReadOn: (target) => target.endsWith("host.json"),
      });

      await expect(
        publishHostMetadataAsync(sampleMeta("dummy-token-must-never-be-written", 46606), wsStagedReadLeak, {
          platformOverride: "win32",
          windowsExecFileSync: leakMockExec,
        }),
      ).rejects.toThrow(/unprotected Windows DACL inheritance|unauthorized Windows ACL SID/);
      expect(existsSync(resolve(wsStagedReadLeak, ".peekfeed/host.json"))).toBe(false);
      // Staged file was checked while empty and cleaned up; no leftover host-* dirs remain.
      expect(
        readdirSync(resolve(wsStagedReadLeak, ".peekfeed")).filter((n) => n.startsWith("host-")),
      ).toEqual([]);

      // 5. Shared workspace ancestor granting write rights to an untrusted SID MUST be rejected fail-closed.
      const wsWritableAncestor = resolve(dir, "ws-writable-ancestor");
      mkdirSync(wsWritableAncestor, { mode: 0o755 });
      const writableSds = new Map<string, MockSd>([
        [
          wsWritableAncestor,
          {
            ownerSid: userSid,
            protected: true,
            aces: [
              {
                sid: userSid,
                type: "Allow",
                rights: WIN_FULL,
                inherited: false,
                inheritanceFlags: 3,
                propagationFlags: 0,
              },
              {
                sid: otherUserSid,
                type: "Allow",
                rights: WIN_WRITE,
                inherited: false,
                inheritanceFlags: 3,
                propagationFlags: 0,
              },
            ],
          },
        ],
      ]);
      const writableExec = createMockWinExec({ sds: writableSds, icaclsCalls: [] });
      expect(() =>
        publishHostMetadata(sampleMeta("dummy-token-win-writable-ancestor", 46607), wsWritableAncestor, {
          platformOverride: "win32",
          windowsExecFileSync: writableExec,
        }),
      ).toThrow(/unsafe Windows rights/);
      expect(existsSync(resolve(wsWritableAncestor, ".peekfeed/host.json"))).toBe(false);
    } finally {
      if (savedSystemRoot === undefined) {
        delete process.env.SystemRoot;
      } else {
        process.env.SystemRoot = savedSystemRoot;
      }
      if (savedWinDir === undefined) {
        delete process.env.WINDIR;
      } else {
        process.env.WINDIR = savedWinDir;
      }
      rmSync(dir, { recursive: true, force: true });
    }
  });

  test("picker launcher re-validates auto-discovered workspace cloudflared binary after startup and rejects symlink/group-writable tampering while honoring explicit --tunnel-bin override", async () => {
    if (process.platform === "win32" || typeof process.getuid !== "function") {
      return;
    }
    const dir = makeTempDir("picker-tunnel-revalidate");
    const savedPath = process.env.PATH;
    try {
      process.env.PATH = "";
      const wsDir = resolve(dir, "workspace");
      const trustedRoot = resolve(dir, "trusted-peekfeed-root");
      const peekfeedDir = resolve(trustedRoot, ".peekfeed");
      const binDir = resolve(peekfeedDir, "bin");
      const localBin = resolve(binDir, "cloudflared");
      const markerFile = resolve(dir, "executed.marker");

      mkdirSync(wsDir, { mode: 0o700 });
      mkdirSync(binDir, { recursive: true, mode: 0o700 });
      chmodSync(peekfeedDir, 0o700);
      chmodSync(binDir, 0o700);
      writeFileSync(
        localBin,
        `#!/bin/sh\necho "TAMPERED_EXEC" >> "${markerFile}"\nexit 1\n`,
        { mode: 0o755 },
      );
      chmodSync(localBin, 0o755);

      const launcher = new PeekfeedLauncherServer({
        workspaceDir: wsDir,
        port: 0,
        controlFilePath: resolve(dir, "launcher.json"),
        consentConfigDir: resolve(dir, "consents"),
        tunnelWorkspaceDir: trustedRoot,
        discoverOptions: { workspaceDir: wsDir, includeDefaultAgentDirs: false },
        renderHtml: (opts) => JSON.stringify({ tunnelAvailable: opts.tunnelAvailable }),
      });
      const started = await launcher.start();
      try {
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

        // 1. Initially, auto-discovered valid workspace binary makes tunnelAvailable true.
        const initialHtmlRes = await fetch(`${started.localUrl}/`);
        expect(initialHtmlRes.status).toBe(200);
        expect((JSON.parse(await initialHtmlRes.text()) as { tunnelAvailable: boolean }).tunnelAvailable).toBe(true);

        // 2. Tamper #1: replace workspace cloudflared with a symlink while picker is open.
        const externalScript = resolve(dir, "external-cloudflared");
        writeFileSync(
          externalScript,
          `#!/bin/sh\necho "SYMLINK_EXEC" >> "${markerFile}"\nexit 1\n`,
          { mode: 0o755 },
        );
        chmodSync(externalScript, 0o755);
        unlinkSync(localBin);
        symlinkSync(externalScript, localBin);

        const symlinkHtmlRes = await fetch(`${started.localUrl}/`);
        expect((JSON.parse(await symlinkHtmlRes.text()) as { tunnelAvailable: boolean }).tunnelAvailable).toBe(false);

        const symlinkStartRes = await fetch(`${started.localUrl}/api/launcher/start`, {
          method: "POST",
          headers: {
            "Content-Type": "application/json",
            Authorization: `Bearer ${sessionBearer}`,
            Origin: started.localUrl,
            "Sec-Fetch-Site": "same-origin",
          },
          body: JSON.stringify({
            clientRequestId: randomUUID(),
            target: { kind: "demo" },
            online: true,
            admissionMode: "manual",
            level: "activity_plus_chat",
          }),
        });
        expect(symlinkStartRes.status).toBe(400);
        expect(existsSync(markerFile)).toBe(false);

        // 3. Tamper #2: restore regular file, then make it group-writable (0775) while picker is open.
        unlinkSync(localBin);
        writeFileSync(
          localBin,
          `#!/bin/sh\necho "GROUP_WRITABLE_EXEC" >> "${markerFile}"\nexit 1\n`,
          { mode: 0o755 },
        );
        chmodSync(localBin, 0o775);

        const writableStartRes = await fetch(`${started.localUrl}/api/launcher/start`, {
          method: "POST",
          headers: {
            "Content-Type": "application/json",
            Authorization: `Bearer ${sessionBearer}`,
            Origin: started.localUrl,
            "Sec-Fetch-Site": "same-origin",
          },
          body: JSON.stringify({
            clientRequestId: randomUUID(),
            target: { kind: "demo" },
            online: true,
            admissionMode: "manual",
            level: "activity_plus_chat",
          }),
        });
        expect(writableStartRes.status).toBe(400);
        expect(existsSync(markerFile)).toBe(false);
      } finally {
        await launcher.close();
      }

      // 4. Verify CLI `runPicker` itself does NOT pin the auto-discovered workspace binary as an explicit override.
      chmodSync(localBin, 0o755);
      const pickerScript = `
        import { runPicker } from ${JSON.stringify(CLI_PATH)};
        await runPicker(
          {
            workspace: ${JSON.stringify(wsDir)},
            "control-file": ${JSON.stringify(resolve(dir, "cli-picker.json"))},
            "no-default-dirs": true,
            json: true,
          },
          { tunnelWorkspaceDir: ${JSON.stringify(trustedRoot)} },
        );
      `;
      const pickerProc = Bun.spawn([process.execPath, "-e", pickerScript], {
        cwd: dir,
        env: { PATH: "" },
        stdout: "pipe",
        stderr: "pipe",
      });
      try {
        const startup = await readFirstJsonLine(pickerProc);
        expect(startup.tunnelAvailable).toBe(true);
        const bootstrapTok = new URL(startup.launcherUrl).hash.replace(/^#bootstrap=/, "");
        const bootstrapRes = await fetch(`${startup.localUrl}/api/launcher/bootstrap`, {
          method: "POST",
          headers: {
            "Content-Type": "application/json",
            Origin: startup.localUrl,
            "Sec-Fetch-Site": "same-origin",
          },
          body: JSON.stringify({ bootstrap: bootstrapTok }),
        });
        expect(bootstrapRes.status).toBe(200);
        const { sessionBearer } = (await bootstrapRes.json()) as { sessionBearer: string };

        // Make workspace binary group-writable AFTER runPicker started.
        chmodSync(localBin, 0o775);
        const startRes = await fetch(`${startup.localUrl}/api/launcher/start`, {
          method: "POST",
          headers: {
            "Content-Type": "application/json",
            Authorization: `Bearer ${sessionBearer}`,
            Origin: startup.localUrl,
            "Sec-Fetch-Site": "same-origin",
          },
          body: JSON.stringify({
            clientRequestId: randomUUID(),
            target: { kind: "demo" },
            online: true,
            admissionMode: "manual",
            level: "activity_plus_chat",
          }),
        });
        expect(startRes.status).toBe(400);
        expect(existsSync(markerFile)).toBe(false);
        pickerProc.kill("SIGTERM");
        expect(await pickerProc.exited).toBe(0);
      } finally {
        pickerProc.kill();
        await pickerProc.exited;
      }

      // 5. Explicit `--tunnel-bin` / `tunnelBinaryPath` override continues to work intentionally.
      const explicitBin = resolve(dir, "explicit-cloudflared");
      const explicitMarker = resolve(dir, "explicit-executed.marker");
      writeFileSync(
        explicitBin,
        `#!/bin/sh\necho "EXPLICIT_OK" > "${explicitMarker}"\necho "https://explicit-override-test.trycloudflare.com" >&2\nexit 1\n`,
        { mode: 0o755 },
      );
      chmodSync(explicitBin, 0o755);

      const explicitLauncher = new PeekfeedLauncherServer({
        workspaceDir: wsDir,
        port: 0,
        controlFilePath: resolve(dir, "launcher-explicit.json"),
        consentConfigDir: resolve(dir, "consents"),
        tunnelBinaryPath: explicitBin,
        tunnelWorkspaceDir: trustedRoot,
        verifyRetryDelayMs: 5,
        publicInfoFetcher: async () => new Response("synthetic", { status: 502 }),
        discoverOptions: { workspaceDir: wsDir, includeDefaultAgentDirs: false },
        renderHtml: (opts) => JSON.stringify({ tunnelAvailable: opts.tunnelAvailable }),
      });
      const explicitStarted = await explicitLauncher.start();
      try {
        const bootstrapRes = await fetch(`${explicitStarted.localUrl}/api/launcher/bootstrap`, {
          method: "POST",
          headers: {
            "Content-Type": "application/json",
            Origin: explicitStarted.localUrl,
            "Sec-Fetch-Site": "same-origin",
          },
          body: JSON.stringify({ bootstrap: explicitStarted.bootstrapToken }),
        });
        expect(bootstrapRes.status).toBe(200);
        const { sessionBearer } = (await bootstrapRes.json()) as { sessionBearer: string };
        const htmlRes = await fetch(`${explicitStarted.localUrl}/`);
        expect((JSON.parse(await htmlRes.text()) as { tunnelAvailable: boolean }).tunnelAvailable).toBe(true);

        // Launching online share invokes the explicit override binary (fails later at tunnel exit, not 400 tunnel_unavailable).
        const startRes = await fetch(`${explicitStarted.localUrl}/api/launcher/start`, {
          method: "POST",
          headers: {
            "Content-Type": "application/json",
            Authorization: `Bearer ${sessionBearer}`,
            Origin: explicitStarted.localUrl,
            "Sec-Fetch-Site": "same-origin",
          },
          body: JSON.stringify({
            clientRequestId: randomUUID(),
            target: { kind: "demo" },
            online: true,
            admissionMode: "manual",
            level: "activity_plus_chat",
          }),
        });
        expect(startRes.status).not.toBe(400);
        expect(existsSync(explicitMarker)).toBe(true);
      } finally {
        await explicitLauncher.close();
      }
    } finally {
      if (savedPath === undefined) {
        delete process.env.PATH;
      } else {
        process.env.PATH = savedPath;
      }
      rmSync(dir, { recursive: true, force: true });
    }
  });

  test("tunnel install upgrades legacy 0755/0750 .peekfeed and .peekfeed/bin layouts in-place to strict 0700 while rejecting group-writable 0775 and symlinked directories", async () => {
    if (process.platform === "win32" || typeof process.getuid !== "function") {
      return;
    }
    const dir = makeTempDir("tunnel-legacy-upgrade");
    const savedUmask = process.umask(0o022);
    const savedPath = process.env.PATH;
    try {
      process.env.PATH = "";
      let fetchCalls = 0;
      const fakeFetch = (async () => {
        fetchCalls += 1;
        return new Response(new Uint8Array(Buffer.from("#!/bin/sh\necho ok\n", "utf8")), {
          status: 200,
        });
      }) as typeof fetch;

      // 1. Existing legacy 0755 `.peekfeed` + 0755 `.peekfeed/bin` with existing binary upgrades cleanly without re-downloading.
      const wsLegacyBoth = resolve(dir, "ws-legacy-0755-both");
      const legacyPeekfeed = resolve(wsLegacyBoth, ".peekfeed");
      const legacyBinDir = resolve(legacyPeekfeed, "bin");
      const legacyBin = resolve(legacyBinDir, "cloudflared");
      mkdirSync(legacyBinDir, { recursive: true, mode: 0o755 });
      chmodSync(legacyPeekfeed, 0o755);
      chmodSync(legacyBinDir, 0o755);
      writeFileSync(legacyBin, "#!/bin/sh\necho legacy\n", { mode: 0o755 });
      chmodSync(legacyBin, 0o755);

      const upgraded = await ensureCloudflaredBinary({
        workspaceDir: wsLegacyBoth,
        fetchImpl: fakeFetch,
      });
      expect(upgraded).toBe(legacyBin);
      expect(fetchCalls).toBe(0);
      expect(lstatSync(legacyPeekfeed).mode & 0o7777).toBe(0o700);
      expect(lstatSync(legacyBinDir).mode & 0o7777).toBe(0o700);
      expect(resolveCloudflaredBinary({ workspaceDir: wsLegacyBoth })).toBe(legacyBin);

      // Subsequent host.json publication in the upgraded workspace now succeeds too.
      const cleanupMeta = publishHostMetadata(sampleMeta("dummy-token-after-legacy-upgrade", 46610), wsLegacyBoth);
      expect(existsSync(resolve(legacyPeekfeed, "host.json"))).toBe(true);
      cleanupMeta();

      // 2. Legacy 0750 directories without an existing binary migrate cleanly during fresh install (Linux only for download URL).
      if (process.platform === "linux") {
        const wsLegacyInstall = resolve(dir, "ws-legacy-0750-install");
        mkdirSync(resolve(wsLegacyInstall, ".peekfeed", "bin"), { recursive: true, mode: 0o750 });
        chmodSync(resolve(wsLegacyInstall, ".peekfeed"), 0o750);
        chmodSync(resolve(wsLegacyInstall, ".peekfeed", "bin"), 0o750);

        const installed = await ensureCloudflaredBinary({
          workspaceDir: wsLegacyInstall,
          fetchImpl: fakeFetch,
        });
        expect(installed).toBe(resolve(wsLegacyInstall, ".peekfeed", "bin", "cloudflared"));
        expect(fetchCalls).toBe(1);
        expect(lstatSync(resolve(wsLegacyInstall, ".peekfeed")).mode & 0o7777).toBe(0o700);
        expect(lstatSync(resolve(wsLegacyInstall, ".peekfeed", "bin")).mode & 0o7777).toBe(0o700);
      }

      // 3. Group-writable (0775) directories and symlinks MUST still fail closed without mutating modes.
      const wsGroupWritable = resolve(dir, "ws-group-writable-0775");
      mkdirSync(resolve(wsGroupWritable, ".peekfeed", "bin"), { recursive: true, mode: 0o755 });
      chmodSync(resolve(wsGroupWritable, ".peekfeed"), 0o775);
      chmodSync(resolve(wsGroupWritable, ".peekfeed", "bin"), 0o755);
      writeFileSync(resolve(wsGroupWritable, ".peekfeed", "bin", "cloudflared"), "#!/bin/sh\n", { mode: 0o755 });

      await expect(
        ensureCloudflaredBinary({ workspaceDir: wsGroupWritable, fetchImpl: fakeFetch }),
      ).rejects.toThrow(/group- or world-writable directory/);
      expect(lstatSync(resolve(wsGroupWritable, ".peekfeed")).mode & 0o7777).toBe(0o775);

      const wsForeignOwner = resolve(dir, "ws-foreign-owner");
      mkdirSync(resolve(wsForeignOwner, ".peekfeed", "bin"), { recursive: true, mode: 0o755 });
      chmodSync(resolve(wsForeignOwner, ".peekfeed"), 0o755);
      chmodSync(resolve(wsForeignOwner, ".peekfeed", "bin"), 0o755);
      writeFileSync(resolve(wsForeignOwner, ".peekfeed", "bin", "cloudflared"), "#!/bin/sh\n", { mode: 0o755 });

      const fakeUid = (process.getuid() ?? 1000) + 1;
      await expect(
        ensureCloudflaredBinary({
          workspaceDir: wsForeignOwner,
          fetchImpl: fakeFetch,
          posixIdentityOverride: { uid: fakeUid },
        }),
      ).rejects.toThrow(/not owned by current user/);
      expect(lstatSync(resolve(wsForeignOwner, ".peekfeed")).mode & 0o7777).toBe(0o755);
    } finally {
      process.umask(savedUmask);
      if (savedPath === undefined) {
        delete process.env.PATH;
      } else {
        process.env.PATH = savedPath;
      }
      rmSync(dir, { recursive: true, force: true });
    }
  });

  test("startup SIGTERM during in-flight post-rename and pre-rename host metadata publication cleans up host.json and lockfile cleanly", async () => {
    const dir = makeTempDir("cli-startup-sigterm");
    try {
      const readLineContaining = async (
        proc: ReturnType<typeof Bun.spawn>,
        marker: string,
        timeoutMs = 5000,
      ): Promise<string> => {
        const reader = proc.stdout.getReader();
        const decoder = new TextDecoder();
        let buf = "";
        const deadline = Date.now() + timeoutMs;
        try {
          while (Date.now() < deadline) {
            const { value, done } = await Promise.race([
              reader.read(),
              new Promise<{ value: undefined; done: true }>((r) =>
                setTimeout(() => r({ value: undefined, done: true }), Math.max(50, deadline - Date.now())),
              ),
            ]);
            if (value) {
              buf += decoder.decode(value, { stream: true });
              const lines = buf.split("\n");
              for (const line of lines) {
                if (line.includes(marker)) {
                  return line.trim();
                }
              }
            }
            if (done) break;
          }
          throw new Error(`Timed out waiting for marker "${marker}". Captured stdout: ${buf}`);
        } finally {
          reader.releaseLock();
        }
      };

      // 1. SIGTERM arrives AFTER host.json is renamed onto disk, during the post-rename async
      //    lock-release / staging-cleanup window of publishHostMetadataAsync.
      const wsPostRename = resolve(dir, "ws-post-rename");
      mkdirSync(wsPostRename, { mode: 0o700 });
      const postHostMeta = resolve(wsPostRename, ".peekfeed/host.json");
      const postLock = resolve(wsPostRename, ".peekfeed/host.lock");
      const postScript = `
        import { existsSync } from "node:fs";
        import { runShare } from ${JSON.stringify(CLI_PATH)};
        let signaled = false;
        await runShare(
          { demo: true, workspace: ${JSON.stringify(wsPostRename)}, json: true },
          {
            publishHostMetadataOptions: {
              platformOverride: "darwin",
              checkDirectoryExtendedAclAsync: async () => {
                if (!signaled && existsSync(${JSON.stringify(postHostMeta)})) {
                  signaled = true;
                  process.stdout.write("POST_RENAME_WINDOW\\n");
                  await new Promise((r) => setTimeout(r, 250));
                }
                return "none";
              },
            },
          },
        );
      `;
      const postProc = Bun.spawn([process.execPath, "-e", postScript], {
        cwd: dir,
        stdout: "pipe",
        stderr: "pipe",
      });
      try {
        await readLineContaining(postProc, "POST_RENAME_WINDOW");
        // Confirm host.json really was already renamed onto disk when SIGTERM arrives.
        expect(existsSync(postHostMeta)).toBe(true);
        postProc.kill("SIGTERM");
        expect(await postProc.exited).toBe(0);
        // Must have removed host.json, released host.lock, and removed staging directories.
        expect(existsSync(postHostMeta)).toBe(false);
        expect(existsSync(postLock)).toBe(false);
        expect(
          readdirSync(resolve(wsPostRename, ".peekfeed")).filter((n) => n.startsWith("host-")),
        ).toEqual([]);
      } finally {
        postProc.kill();
        await postProc.exited;
      }

      // 2. SIGTERM arrives BEFORE renameSync during the pre-rename async publication window:
      //    publication aborts without ever creating host.json and cleans up staging/lock cleanly.
      const wsPreRename = resolve(dir, "ws-pre-rename");
      mkdirSync(wsPreRename, { mode: 0o700 });
      const preHostMeta = resolve(wsPreRename, ".peekfeed/host.json");
      const preLock = resolve(wsPreRename, ".peekfeed/host.lock");
      const preScript = `
        import { existsSync } from "node:fs";
        import { runShare } from ${JSON.stringify(CLI_PATH)};
        let paused = false;
        await runShare(
          { demo: true, workspace: ${JSON.stringify(wsPreRename)}, json: true },
          {
            publishHostMetadataOptions: {
              platformOverride: "darwin",
              checkDirectoryExtendedAclAsync: async (_dirPath, ctx) => {
                if (!paused && ctx?.isTargetDir && existsSync(${JSON.stringify(preLock)})) {
                  paused = true;
                  process.stdout.write("PRE_RENAME_WINDOW\\n");
                  await new Promise((r) => setTimeout(r, 250));
                }
                return "none";
              },
            },
          },
        );
      `;
      const preProc = Bun.spawn([process.execPath, "-e", preScript], {
        cwd: dir,
        stdout: "pipe",
        stderr: "pipe",
      });
      try {
        await readLineContaining(preProc, "PRE_RENAME_WINDOW");
        expect(existsSync(preHostMeta)).toBe(false);
        preProc.kill("SIGTERM");
        expect(await preProc.exited).toBe(0);
        expect(existsSync(preHostMeta)).toBe(false);
        expect(existsSync(preLock)).toBe(false);
        expect(
          readdirSync(resolve(wsPreRename, ".peekfeed")).filter((n) => n.startsWith("host-")),
        ).toEqual([]);
      } finally {
        preProc.kill();
        await preProc.exited;
      }

      // 3. Direct AbortSignal test on publishHostMetadataAsync: post-rename abort still allows
      //    the captured remover to clean up host.json without failing on the aborted signal.
      const wsSignal = resolve(dir, "ws-signal");
      mkdirSync(wsSignal, { mode: 0o700 });
      const signalHostMeta = resolve(wsSignal, ".peekfeed/host.json");
      const controller = new AbortController();
      let capturedRemover: (() => Promise<void> | void) | undefined;
      const returnedRemover = await publishHostMetadataAsync(
        sampleMeta("dummy-token-signal-post-rename", 46620),
        wsSignal,
        {
          signal: controller.signal,
          onPublished: (pub) => {
            capturedRemover = pub.removeHostMetadata;
            controller.abort();
          },
        },
      );
      expect(existsSync(signalHostMeta)).toBe(true);
      expect(capturedRemover).toBeDefined();
      await returnedRemover();
      expect(existsSync(signalHostMeta)).toBe(false);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  test("resolveCloudflaredBinary skips PATH candidates resolving to a rejected workspace binary and falls back only to an independent installation", () => {
    if (process.platform === "win32" || typeof process.getuid !== "function") {
      return;
    }
    const dir = makeTempDir("cf-path-skip-rejected");
    const savedPath = process.env.PATH;
    const savedCwd = process.cwd();
    const binName = "cloudflared";
    try {
      const goodBinDir = resolve(dir, "independent-bin");
      const goodBin = resolve(goodBinDir, binName);
      mkdirSync(goodBinDir, { mode: 0o755 });
      writeFileSync(goodBin, "#!/bin/sh\necho independent\n", { mode: 0o755 });

      // 1. Unsafe workspace binary (group-writable 0777) with `.peekfeed/bin` directly on PATH:
      //    must NOT be returned via PATH scan, and must fall through to independent PATH binary.
      const wsUnsafe = resolve(dir, "ws-unsafe");
      const wsPeekfeed = resolve(wsUnsafe, ".peekfeed");
      const wsBinDir = resolve(wsPeekfeed, "bin");
      const wsBin = resolve(wsBinDir, binName);
      mkdirSync(wsBinDir, { recursive: true, mode: 0o700 });
      chmodSync(wsPeekfeed, 0o700);
      chmodSync(wsBinDir, 0o700);
      writeFileSync(wsBin, "#!/bin/sh\necho unsafe\n", { mode: 0o777 });
      chmodSync(wsBin, 0o777);

      process.env.PATH = wsBinDir;
      expect(resolveCloudflaredBinary({ workspaceDir: wsUnsafe })).toBeUndefined();

      process.env.PATH = `${wsBinDir}:${goodBinDir}`;
      expect(resolveCloudflaredBinary({ workspaceDir: wsUnsafe })).toBe(goodBin);

      // 2. Symlinked workspace alias on PATH (`wsLink/.peekfeed/bin`) and symlinked bin dir
      //    on PATH (`binLink -> ws/.peekfeed/bin`) must also be skipped.
      const wsLink = resolve(dir, "ws-link");
      symlinkSync(wsUnsafe, wsLink);
      const binLink = resolve(dir, "bin-link");
      symlinkSync(wsBinDir, binLink);

      process.env.PATH = `${resolve(wsLink, ".peekfeed", "bin")}:${binLink}`;
      expect(resolveCloudflaredBinary({ workspaceDir: wsUnsafe })).toBeUndefined();

      process.env.PATH = `${resolve(wsLink, ".peekfeed", "bin")}:${binLink}:${goodBinDir}`;
      expect(resolveCloudflaredBinary({ workspaceDir: wsUnsafe })).toBe(goodBin);

      // 3. Symlinked binary file on PATH (`wrapperDir/cloudflared -> ws/.peekfeed/bin/cloudflared`)
      //    resolves to the rejected workspace binary and must be skipped.
      const wrapperDir = resolve(dir, "wrapper-bin");
      mkdirSync(wrapperDir, { mode: 0o755 });
      symlinkSync(wsBin, resolve(wrapperDir, binName));

      process.env.PATH = wrapperDir;
      expect(resolveCloudflaredBinary({ workspaceDir: wsUnsafe })).toBeUndefined();

      process.env.PATH = `${wrapperDir}:${goodBinDir}`;
      expect(resolveCloudflaredBinary({ workspaceDir: wsUnsafe })).toBe(goodBin);

      // 4. Relative PATH entry `.peekfeed/bin` while cwd === wsUnsafe must also be skipped.
      process.chdir(wsUnsafe);
      process.env.PATH = `.peekfeed/bin:${goodBinDir}`;
      expect(resolveCloudflaredBinary({ workspaceDir: wsUnsafe })).toBe(goodBin);
      process.chdir(savedCwd);

      // 5. Symlinked workspace binary pointing to `goodBin` with `.peekfeed/bin` ahead of `goodBin`
      //    on PATH must skip the rejected workspace path while still returning `goodBin`.
      const wsSymBin = resolve(dir, "ws-sym-bin");
      const wsSymPeekfeed = resolve(wsSymBin, ".peekfeed");
      const wsSymBinDir = resolve(wsSymPeekfeed, "bin");
      mkdirSync(wsSymBinDir, { recursive: true, mode: 0o700 });
      chmodSync(wsSymPeekfeed, 0o700);
      chmodSync(wsSymBinDir, 0o700);
      symlinkSync(goodBin, resolve(wsSymBinDir, binName));

      process.env.PATH = wsSymBinDir;
      expect(resolveCloudflaredBinary({ workspaceDir: wsSymBin })).toBeUndefined();

      process.env.PATH = `${wsSymBinDir}:${goodBinDir}`;
      expect(resolveCloudflaredBinary({ workspaceDir: wsSymBin })).toBe(goodBin);

      // 6. Symlinked `.peekfeed/bin -> goodBinDir` with `.peekfeed/bin` ahead of `goodBinDir`
      //    on PATH must skip the workspace symlink entry while still returning `goodBin`.
      const wsSymDir = resolve(dir, "ws-sym-dir");
      const wsSymDirPeekfeed = resolve(wsSymDir, ".peekfeed");
      const wsSymDirBin = resolve(wsSymDirPeekfeed, "bin");
      mkdirSync(wsSymDirPeekfeed, { recursive: true, mode: 0o700 });
      chmodSync(wsSymDirPeekfeed, 0o700);
      symlinkSync(goodBinDir, wsSymDirBin);

      process.env.PATH = wsSymDirBin;
      expect(resolveCloudflaredBinary({ workspaceDir: wsSymDir })).toBeUndefined();

      process.env.PATH = `${wsSymDirBin}:${goodBinDir}`;
      expect(resolveCloudflaredBinary({ workspaceDir: wsSymDir })).toBe(goodBin);
    } finally {
      process.chdir(savedCwd);
      if (savedPath === undefined) {
        delete process.env.PATH;
      } else {
        process.env.PATH = savedPath;
      }
      rmSync(dir, { recursive: true, force: true });
    }
  });

  test("runShare SIGTERM during in-flight tunnel startup cancels startup and awaits tunnel child termination before exiting", async () => {
    if (process.platform === "win32") {
      return;
    }
    const dir = makeTempDir("cli-tunnel-sigterm");
    const isPidAlive = (pid: number): boolean => {
      try {
        process.kill(pid, 0);
        return true;
      } catch (err) {
        return (err as NodeJS.ErrnoException)?.code !== "ESRCH";
      }
    };
    const waitForPidFile = async (pidFile: string, timeoutMs = 5000): Promise<number> => {
      const deadline = Date.now() + timeoutMs;
      while (Date.now() < deadline) {
        if (existsSync(pidFile)) {
          const text = readFileSync(pidFile, "utf8").trim();
          const pid = Number(text);
          if (Number.isInteger(pid) && pid > 0) {
            return pid;
          }
        }
        await Bun.sleep(15);
      }
      throw new Error(`Timed out waiting for pid file ${pidFile}`);
    };

    try {
      // 1. End-to-end runShare with CloudflareTunnelAdapter (`--tunnel cloudflare --tunnel-bin`):
      //    fake cloudflared starts, records its PID, and blocks without printing a public URL.
      //    SIGTERM arrives while `adapter.start()` is in-flight; runShare MUST terminate the child
      //    and await its exit BEFORE exiting (no orphan process).
      const wsCf = resolve(dir, "ws-cf");
      mkdirSync(wsCf, { mode: 0o700 });
      const cfPidFile = resolve(dir, "cf-child.pid");
      const fakeCfBin = resolve(dir, "fake-cloudflared.sh");
      writeFileSync(
        fakeCfBin,
        `#!/bin/sh\necho $$ > ${JSON.stringify(cfPidFile)}\nexec sleep 60\n`,
        { mode: 0o755 },
      );
      chmodSync(fakeCfBin, 0o755);

      const cfShareScript = `
        import { runShare } from ${JSON.stringify(CLI_PATH)};
        await runShare({
          demo: true,
          workspace: ${JSON.stringify(wsCf)},
          tunnel: "cloudflare",
          "tunnel-bin": ${JSON.stringify(fakeCfBin)},
          json: true,
        });
      `;
      const cfProc = Bun.spawn([process.execPath, "-e", cfShareScript], {
        cwd: dir,
        stdout: "pipe",
        stderr: "pipe",
      });
      let cfChildPid: number | undefined;
      try {
        cfChildPid = await waitForPidFile(cfPidFile);
        expect(isPidAlive(cfChildPid)).toBe(true);
        cfProc.kill("SIGTERM");
        expect(await cfProc.exited).toBe(0);
        // Immediately upon runShare exit, the tunnel child MUST already be terminated.
        expect(isPidAlive(cfChildPid)).toBe(false);
        expect(existsSync(resolve(wsCf, ".peekfeed/host.json"))).toBe(false);
      } finally {
        cfProc.kill("SIGKILL");
        await cfProc.exited;
        if (cfChildPid !== undefined && isPidAlive(cfChildPid)) {
          try {
            process.kill(cfChildPid, "SIGKILL");
          } catch {
            // ignore
          }
        }
      }

      // 2. End-to-end runShare with CommandTunnelAdapter (`--tunnel-cmd`, detached process group):
      //    SIGTERM during startup cancels startup and tears down the detached child process group
      //    before runShare exits.
      const wsCmd = resolve(dir, "ws-cmd");
      mkdirSync(wsCmd, { mode: 0o700 });
      const cmdPidFile = resolve(dir, "cmd-child.pid");
      const cmdScript = `echo $$ > ${JSON.stringify(cmdPidFile)}; exec sleep 60`;
      const cmdShareScript = `
        import { runShare } from ${JSON.stringify(CLI_PATH)};
        await runShare({
          demo: true,
          workspace: ${JSON.stringify(wsCmd)},
          "tunnel-cmd": ${JSON.stringify(cmdScript)},
          json: true,
        });
      `;
      const cmdProc = Bun.spawn([process.execPath, "-e", cmdShareScript], {
        cwd: dir,
        stdout: "pipe",
        stderr: "pipe",
      });
      let cmdChildPid: number | undefined;
      try {
        cmdChildPid = await waitForPidFile(cmdPidFile);
        expect(isPidAlive(cmdChildPid)).toBe(true);
        cmdProc.kill("SIGTERM");
        expect(await cmdProc.exited).toBe(0);
        expect(isPidAlive(cmdChildPid)).toBe(false);
        expect(existsSync(resolve(wsCmd, ".peekfeed/host.json"))).toBe(false);
      } finally {
        cmdProc.kill("SIGKILL");
        await cmdProc.exited;
        if (cmdChildPid !== undefined && isPidAlive(cmdChildPid)) {
          try {
            process.kill(-cmdChildPid, "SIGKILL");
          } catch {
            // ignore
          }
        }
      }

      // 3. Direct AbortSignal tests on CloudflareTunnelAdapter and CommandTunnelAdapter:
      //    - Pre-aborted signal rejects immediately without spawning.
      //    - Mid-startup abort terminates the spawned child and only rejects after exit.
      const preAborted = new AbortController();
      preAborted.abort();
      let spawnedCount = 0;
      const cfPreAbortAdapter = new CloudflareTunnelAdapter({
        binaryPath: fakeCfBin,
        spawnImpl: (() => {
          spawnedCount += 1;
          throw new Error("should not spawn");
        }) as never,
      });
      await expect(
        cfPreAbortAdapter.start({ localPort: 4173, streamId: "pre-abort", signal: preAborted.signal }),
      ).rejects.toThrow(/aborted/i);
      expect(spawnedCount).toBe(0);

      const cmdPreAbortAdapter = new CommandTunnelAdapter({
        commandTemplate: "sleep 60",
        spawnImpl: (() => {
          spawnedCount += 1;
          throw new Error("should not spawn");
        }) as never,
      });
      await expect(
        cmdPreAbortAdapter.start({ localPort: 4173, streamId: "pre-abort-cmd", signal: preAborted.signal }),
      ).rejects.toThrow(/aborted/i);
      expect(spawnedCount).toBe(0);

      const directPidFile = resolve(dir, "direct-cf.pid");
      const directFakeBin = resolve(dir, "direct-fake-cf.sh");
      writeFileSync(
        directFakeBin,
        `#!/bin/sh\necho $$ > ${JSON.stringify(directPidFile)}\nexec sleep 60\n`,
        { mode: 0o755 },
      );
      chmodSync(directFakeBin, 0o755);

      const midAbort = new AbortController();
      const cfDirectAdapter = new CloudflareTunnelAdapter({
        binaryPath: directFakeBin,
        startupTimeoutMs: 10_000,
      });
      const startPromise = cfDirectAdapter.start({
        localPort: 4173,
        streamId: "mid-abort",
        signal: midAbort.signal,
      });
      const directChildPid = await waitForPidFile(directPidFile);
      expect(isPidAlive(directChildPid)).toBe(true);
      midAbort.abort();
      await expect(startPromise).rejects.toThrow(/aborted/i);
      expect(isPidAlive(directChildPid)).toBe(false);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  test("legacy tunnel directory migration rejects read-only 0555/0500 and special-bit 02755 directories without modifying permissions", async () => {
    if (process.platform === "win32" || typeof process.getuid !== "function") {
      return;
    }
    const dir = makeTempDir("tunnel-legacy-readonly");
    const savedPath = process.env.PATH;
    const dirsToRestore: string[] = [];
    try {
      process.env.PATH = "";
      const fakeFetch = (async () =>
        new Response(new Uint8Array(Buffer.from("#!/bin/sh\necho ok\n", "utf8")), {
          status: 200,
        })) as typeof fetch;

      // 1. Read-only 0555 `.peekfeed` (with existing binary) MUST fail closed without becoming 0700.
      const wsRo555 = resolve(dir, "ws-ro-0555");
      const ro555Peekfeed = resolve(wsRo555, ".peekfeed");
      const ro555BinDir = resolve(ro555Peekfeed, "bin");
      mkdirSync(ro555BinDir, { recursive: true, mode: 0o700 });
      writeFileSync(resolve(ro555BinDir, "cloudflared"), "#!/bin/sh\necho ro\n", { mode: 0o755 });
      chmodSync(ro555BinDir, 0o700);
      chmodSync(ro555Peekfeed, 0o555);
      dirsToRestore.push(ro555Peekfeed);

      await expect(
        ensureCloudflaredBinary({ workspaceDir: wsRo555, fetchImpl: fakeFetch }),
      ).rejects.toThrow(/without strict 0700 or legacy 0755\/0750 permissions \(got 0555\)/);
      expect(lstatSync(ro555Peekfeed).mode & 0o7777).toBe(0o555);

      expect(() => ensureCloudflaredBinDirectory(wsRo555)).toThrow(
        /without strict 0700 or legacy 0755\/0750 permissions \(got 0555\)/,
      );
      expect(lstatSync(ro555Peekfeed).mode & 0o7777).toBe(0o555);

      // 2. Read-only 0500 `.peekfeed/bin` MUST also fail closed without gaining write permission.
      const wsRo500 = resolve(dir, "ws-ro-0500");
      const ro500Peekfeed = resolve(wsRo500, ".peekfeed");
      const ro500BinDir = resolve(ro500Peekfeed, "bin");
      mkdirSync(ro500BinDir, { recursive: true, mode: 0o700 });
      chmodSync(ro500Peekfeed, 0o700);
      chmodSync(ro500BinDir, 0o500);
      dirsToRestore.push(ro500BinDir);

      expect(() => ensureCloudflaredBinDirectory(wsRo500)).toThrow(
        /without strict 0700 or legacy 0755\/0750 permissions \(got 0500\)/,
      );
      expect(lstatSync(ro500BinDir).mode & 0o7777).toBe(0o500);

      // 3. Special-bit 02755 `.peekfeed` MUST NOT be auto-migrated.
      const wsSetgid = resolve(dir, "ws-setgid-02755");
      const setgidPeekfeed = resolve(wsSetgid, ".peekfeed");
      const setgidBinDir = resolve(setgidPeekfeed, "bin");
      mkdirSync(setgidBinDir, { recursive: true, mode: 0o700 });
      chmodSync(setgidPeekfeed, 0o2755);
      dirsToRestore.push(setgidPeekfeed);
      if ((lstatSync(setgidPeekfeed).mode & 0o7777) === 0o2755) {
        expect(() => ensureCloudflaredBinDirectory(wsSetgid)).toThrow(
          /without strict 0700 or legacy 0755\/0750 permissions \(got 02755\)/,
        );
        expect(lstatSync(setgidPeekfeed).mode & 0o7777).toBe(0o2755);
      }
    } finally {
      for (const d of dirsToRestore) {
        try {
          chmodSync(d, 0o700);
        } catch {
          // ignore
        }
      }
      if (savedPath === undefined) {
        delete process.env.PATH;
      } else {
        process.env.PATH = savedPath;
      }
      rmSync(dir, { recursive: true, force: true });
    }
  });

  test("Windows staging-directory ACL failure removes the abandoned host-* directory in both sync and async publication paths", async () => {
    const dir = makeTempDir("host-meta-win-stage-acl-cleanup");
    const peekfeedDir = resolve(dir, ".peekfeed");
    const hostMetaPath = resolve(peekfeedDir, "host.json");
    try {
      const makeWinFailOpts = (failOn: "enforce" | "verify") => ({
        platformOverride: "win32" as const,
        getLockProcessIdentity: () =>
          getSyntheticLockProcessIdentity({
            hostname: "synthetic-win-host",
            machineId: "c".repeat(64),
            pidNamespace: undefined,
            bootId: undefined,
          }),
        verifyWindowsTrustedAncestor: () => undefined,
        enforceWindowsPrivateAcl: (targetPath: string, opts: { isDirectory: boolean }) => {
          if (failOn === "enforce" && opts.isDirectory && basename(targetPath).startsWith("host-")) {
            throw new Error("synthetic icacls enforce failure on stageDir");
          }
        },
        verifyWindowsPrivateAcl: (targetPath: string, opts: { isDirectory: boolean }) => {
          if (failOn === "verify" && opts.isDirectory && basename(targetPath).startsWith("host-")) {
            throw new Error("synthetic icacls verify failure on stageDir");
          }
        },
      });

      // 1. Sync publishHostMetadata: enforce & verify failures on stageDir leave zero `host-*` dirs.
      for (const failOn of ["enforce", "verify"] as const) {
        expect(() =>
          publishHostMetadata(
            sampleMeta(`dummy-token-win-sync-${failOn}`, 46710),
            dir,
            makeWinFailOpts(failOn),
          ),
        ).toThrow(new RegExp(`synthetic icacls ${failOn} failure on stageDir`));
        expect(existsSync(hostMetaPath)).toBe(false);
        expect(readdirSync(peekfeedDir).filter((name) => name.startsWith("host-"))).toEqual([]);
      }

      // 2. Async publishHostMetadataAsync: enforce & verify failures on stageDir leave zero `host-*` dirs.
      for (const failOn of ["enforce", "verify"] as const) {
        await expect(
          publishHostMetadataAsync(
            sampleMeta(`dummy-token-win-async-${failOn}`, 46720),
            dir,
            makeWinFailOpts(failOn),
          ),
        ).rejects.toThrow(new RegExp(`synthetic icacls ${failOn} failure on stageDir`));
        expect(existsSync(hostMetaPath)).toBe(false);
        expect(readdirSync(peekfeedDir).filter((name) => name.startsWith("host-"))).toEqual([]);
      }

      // 3. If stageDir is swapped during Windows ACL enforcement, both sync and async paths detect
      //    the dev/ino mismatch, abort, and refuse to remove the replacement directory.
      //    Move the original directory aside via renameSync before mkdirSync so the filesystem
      //    cannot immediately reuse the freed inode number.
      const makeWinSwapOpts = (
        onSwap: (stageDir: string, asidePath: string) => void,
      ) => ({
        platformOverride: "win32" as const,
        getLockProcessIdentity: () =>
          getSyntheticLockProcessIdentity({
            hostname: "synthetic-win-host",
            machineId: "c".repeat(64),
            pidNamespace: undefined,
            bootId: undefined,
          }),
        verifyWindowsTrustedAncestor: () => undefined,
        enforceWindowsPrivateAcl: (targetPath: string, opts: { isDirectory: boolean }) => {
          if (opts.isDirectory && basename(targetPath).startsWith("host-")) {
            const asidePath = resolve(dir, `swapped-aside-${basename(targetPath)}`);
            renameSync(targetPath, asidePath);
            mkdirSync(targetPath, { mode: 0o700 });
            onSwap(targetPath, asidePath);
          }
        },
        verifyWindowsPrivateAcl: () => undefined,
      });

      let swappedStageDirSync: string | undefined;
      let swappedAsideSync: string | undefined;
      try {
        expect(() =>
          publishHostMetadata(
            sampleMeta("dummy-token-win-swap-stage-sync", 46730),
            dir,
            makeWinSwapOpts((stageDir, asidePath) => {
              swappedStageDirSync = stageDir;
              swappedAsideSync = asidePath;
            }),
          ),
        ).toThrow(/staging directory changed during Windows ACL enforcement/);
        expect(swappedStageDirSync).toBeDefined();
        expect(swappedAsideSync).toBeDefined();
        expect(existsSync(swappedStageDirSync!)).toBe(true);
        expect(lstatSync(swappedStageDirSync!).ino).not.toBe(lstatSync(swappedAsideSync!).ino);
      } finally {
        if (swappedStageDirSync) {
          rmSync(swappedStageDirSync, { recursive: true, force: true });
        }
        if (swappedAsideSync) {
          rmSync(swappedAsideSync, { recursive: true, force: true });
        }
      }

      let swappedStageDirAsync: string | undefined;
      let swappedAsideAsync: string | undefined;
      try {
        await expect(
          publishHostMetadataAsync(
            sampleMeta("dummy-token-win-swap-stage-async", 46731),
            dir,
            makeWinSwapOpts((stageDir, asidePath) => {
              swappedStageDirAsync = stageDir;
              swappedAsideAsync = asidePath;
            }),
          ),
        ).rejects.toThrow(/staging directory changed during Windows ACL enforcement/);
        expect(swappedStageDirAsync).toBeDefined();
        expect(swappedAsideAsync).toBeDefined();
        expect(existsSync(swappedStageDirAsync!)).toBe(true);
        expect(lstatSync(swappedStageDirAsync!).ino).not.toBe(lstatSync(swappedAsideAsync!).ino);
      } finally {
        if (swappedStageDirAsync) {
          rmSync(swappedStageDirAsync, { recursive: true, force: true });
        }
        if (swappedAsideAsync) {
          rmSync(swappedAsideAsync, { recursive: true, force: true });
        }
      }
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  test("non-hardlink fallback reclaims abandoned empty or partial lockfiles after grace window without racing active writers", async () => {
    const dir = makeTempDir("host-meta-abandoned-incomplete-lock");
    const peekfeedDir = resolve(dir, ".peekfeed");
    const hostMetaPath = resolve(peekfeedDir, "host.json");
    const lockPath = resolve(dir, HOST_META_LOCK_FILE);
    const syntheticIdentity = getSyntheticLockProcessIdentity({ processStartTicks: "123456" });
    const syntheticIdentityOpts = {
      platformOverride: "linux" as const,
      getLockProcessIdentity: () => syntheticIdentity,
      readProcessStartTicks: () => syntheticIdentity.processStartTicks,
    };

    try {
      mkdirSync(peekfeedDir, { recursive: true, mode: 0o700 });

      // 1. Invalid abandonedIncompleteLockMs values fail fast with RangeError even under lock contention.
      writeFileSync(
        lockPath,
        makeSyntheticLockPayload({
          pid: process.pid,
          token: "active-guard",
          processStartTicks: syntheticIdentity.processStartTicks,
        }),
        { mode: 0o600 },
      );
      for (const badGrace of [0, -10, Number.NaN, Number.POSITIVE_INFINITY]) {
        expect(() =>
          publishHostMetadata(sampleMeta("dummy-token-bad-grace-sync", 46801), dir, {
            abandonedIncompleteLockMs: badGrace,
            lockTimeoutMs: 500,
            ...syntheticIdentityOpts,
          }),
        ).toThrow(RangeError);
        await expect(
          publishHostMetadataAsync(sampleMeta("dummy-token-bad-grace-async", 46802), dir, {
            abandonedIncompleteLockMs: badGrace,
            lockTimeoutMs: 500,
            ...syntheticIdentityOpts,
          }),
        ).rejects.toThrow(RangeError);
      }
      unlinkSync(lockPath);

      // 2. Empty ("") and partial ('{"pid":123,"tok') lockfiles aged past the default 30s grace window
      //    are safely reclaimed on non-hardlink filesystems in BOTH sync and async paths.
      const backdatedSeconds = (Date.now() - 35_000) / 1000;
      for (const [label, payload] of [
        ["empty", ""],
        ["partial", '{"pid":12345,"token":"half-written'],
      ] as const) {
        // Sync path
        writeFileSync(lockPath, payload, { mode: 0o600 });
        utimesSync(lockPath, backdatedSeconds, backdatedSeconds);
        const cleanupSync = publishHostMetadata(
          sampleMeta(`dummy-token-reclaim-sync-${label}`, 46810),
          dir,
          {
            simulateLinkErrorCode: "ENOSYS",
            lockTimeoutMs: 500,
            ...syntheticIdentityOpts,
          },
        );
        expect(JSON.parse(readFileSync(hostMetaPath, "utf8")).hostToken).toBe(
          `dummy-token-reclaim-sync-${label}`,
        );
        expect(readdirSync(peekfeedDir)).toEqual(["host.json"]);
        cleanupSync();
        expect(readdirSync(peekfeedDir)).toEqual([]);

        // Async path
        writeFileSync(lockPath, payload, { mode: 0o600 });
        utimesSync(lockPath, backdatedSeconds, backdatedSeconds);
        const cleanupAsync = await publishHostMetadataAsync(
          sampleMeta(`dummy-token-reclaim-async-${label}`, 46820),
          dir,
          {
            simulateLinkErrorCode: "EXDEV",
            lockTimeoutMs: 500,
            ...syntheticIdentityOpts,
          },
        );
        expect(JSON.parse(readFileSync(hostMetaPath, "utf8")).hostToken).toBe(
          `dummy-token-reclaim-async-${label}`,
        );
        expect(readdirSync(peekfeedDir)).toEqual(["host.json"]);
        await cleanupAsync();
        expect(readdirSync(peekfeedDir)).toEqual([]);
      }

      // 3. Fresh empty/partial lockfile younger than grace window is NOT reclaimed (protects active writers).
      writeFileSync(lockPath, "", { mode: 0o600 });
      const freshStat = lstatSync(lockPath);
      expect(() =>
        publishHostMetadata(sampleMeta("dummy-token-fresh-empty-protected", 46830), dir, {
          simulateLinkErrorCode: "ENOSYS",
          abandonedIncompleteLockMs: 5_000,
          lockTimeoutMs: 60,
          ...syntheticIdentityOpts,
        }),
      ).toThrow(/Timed out waiting for host metadata lock/);
      expect(lstatSync(lockPath).ino).toBe(freshStat.ino);
      expect(existsSync(hostMetaPath)).toBe(false);
      unlinkSync(lockPath);

      // 4. Race protection: if an active writer finishes populating the aged empty lockfile right before
      //    reclamation acquires the per-inode reclaim lock, reclaimer MUST abort without unlinking it.
      writeFileSync(lockPath, "", { mode: 0o600 });
      utimesSync(lockPath, backdatedSeconds, backdatedSeconds);
      const agedEmptyStat = lstatSync(lockPath);
      const completedLivePayload = makeSyntheticLockPayload({
        pid: process.pid,
        token: "writer-completed-in-time",
        processStartTicks: syntheticIdentity.processStartTicks,
      });
      let hookRan = false;
      expect(() =>
        publishHostMetadata(sampleMeta("dummy-token-race-writer-wins", 46840), dir, {
          simulateLinkErrorCode: "ENOSYS",
          lockTimeoutMs: 80,
          ...syntheticIdentityOpts,
          onBeforeStaleReclaim: ({ dev, ino }) => {
            if (!hookRan) {
              hookRan = true;
              expect(dev).toBe(agedEmptyStat.dev);
              expect(ino).toBe(agedEmptyStat.ino);
              // Active writer finishes writing its valid payload in place (same inode!).
              writeFileSync(lockPath, completedLivePayload, { mode: 0o600 });
            }
          },
        }),
      ).toThrow(/Timed out waiting for host metadata lock/);
      expect(hookRan).toBe(true);
      expect(lstatSync(lockPath).ino).toBe(agedEmptyStat.ino);
      expect(readFileSync(lockPath, "utf8")).toBe(completedLivePayload);
      expect(existsSync(hostMetaPath)).toBe(false);
      unlinkSync(lockPath);

      // 5. Abandoned empty per-inode reclaim lock left by a crashed reclaimer past the grace window
      //    is recursively recovered on a non-hardlink filesystem too.
      writeFileSync(lockPath, "", { mode: 0o600 });
      utimesSync(lockPath, backdatedSeconds, backdatedSeconds);
      const targetEmptyStat = lstatSync(lockPath);
      const abandonedReclaimPath = `${lockPath}.reclaim.${targetEmptyStat.dev}.${targetEmptyStat.ino}`;
      writeFileSync(abandonedReclaimPath, "", { mode: 0o600 });
      utimesSync(abandonedReclaimPath, backdatedSeconds, backdatedSeconds);

      const cleanupNested = await publishHostMetadataAsync(
        sampleMeta("dummy-token-reclaim-nested-empty", 46850),
        dir,
        {
          simulateLinkErrorCode: "ENOSYS",
          lockTimeoutMs: 500,
          ...syntheticIdentityOpts,
        },
      );
      expect(JSON.parse(readFileSync(hostMetaPath, "utf8")).hostToken).toBe(
        "dummy-token-reclaim-nested-empty",
      );
      expect(readdirSync(peekfeedDir)).toEqual(["host.json"]);
      await cleanupNested();
      expect(readdirSync(peekfeedDir)).toEqual([]);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  test("resolveCloudflaredBinary skips relative/dot PATH entries and rejects symlink chains traversing a rejected workspace symlink", () => {
    if (process.platform === "win32") {
      return;
    }
    const dir = makeTempDir("cloudflared-path-dot-and-chain");
    const savedPath = process.env.PATH;
    const savedCwd = process.cwd();
    const binName = "cloudflared";
    try {
      const goodBinDir = resolve(dir, "good-bin");
      mkdirSync(goodBinDir, { mode: 0o755 });
      const goodBin = resolve(goodBinDir, binName);
      writeFileSync(goodBin, "#!/bin/sh\necho good\n", { mode: 0o755 });
      chmodSync(goodBin, 0o755);

      // Workspace with a rejected symlinked binary: ws/.peekfeed/bin/cloudflared -> goodBin.
      const wsSym = resolve(dir, "ws-sym-chain");
      const wsPeekfeed = resolve(wsSym, ".peekfeed");
      const wsBinDir = resolve(wsPeekfeed, "bin");
      mkdirSync(wsBinDir, { recursive: true, mode: 0o700 });
      chmodSync(wsPeekfeed, 0o700);
      chmodSync(wsBinDir, 0o700);
      const wsBin = resolve(wsBinDir, binName);
      symlinkSync(goodBin, wsBin);

      // 1. Relative and "." PATH entries MUST be skipped during automatic discovery so cwd-anchored
      //    entries can never execute an untrusted workspace binary.
      process.chdir(goodBinDir);
      process.env.PATH = `${wsBinDir}:.`;
      expect(resolveCloudflaredBinary({ workspaceDir: wsSym })).toBeUndefined();

      // Relative "./good-bin" from parent dir is also skipped during automatic discovery.
      process.chdir(dir);
      process.env.PATH = `${wsBinDir}:./good-bin`;
      expect(resolveCloudflaredBinary({ workspaceDir: wsSym })).toBeUndefined();

      // When cwd IS the rejected workspace bin dir, "." on PATH is skipped and falls through to
      // an independent absolute PATH entry.
      process.chdir(wsBinDir);
      process.env.PATH = ".";
      expect(resolveCloudflaredBinary({ workspaceDir: wsSym })).toBeUndefined();
      process.env.PATH = `.:${goodBinDir}`;
      const resolvedAfterDot = resolveCloudflaredBinary({ workspaceDir: wsSym });
      expect(resolvedAfterDot).toBe(goodBin);
      expect(isAbsolute(resolvedAfterDot!)).toBe(true);
      process.chdir(savedCwd);

      // 2. PATH symlink chaining through the rejected workspace symlink (`pathBin -> wsBin -> goodBin`
      //    and multi-hop `pathBin -> midLink -> wsBin -> goodBin`) MUST be rejected while the
      //    independent `goodBinDir` candidate is still accepted.
      const chainDir1 = resolve(dir, "chain-dir-1");
      mkdirSync(chainDir1, { mode: 0o755 });
      symlinkSync(wsBin, resolve(chainDir1, binName));

      const midLink = resolve(dir, "mid-link-cloudflared");
      symlinkSync(wsBin, midLink);
      const chainDir2 = resolve(dir, "chain-dir-2");
      mkdirSync(chainDir2, { mode: 0o755 });
      symlinkSync(midLink, resolve(chainDir2, binName));

      process.env.PATH = chainDir1;
      expect(resolveCloudflaredBinary({ workspaceDir: wsSym })).toBeUndefined();

      process.env.PATH = chainDir2;
      expect(resolveCloudflaredBinary({ workspaceDir: wsSym })).toBeUndefined();

      process.env.PATH = `${chainDir1}:${chainDir2}:${goodBinDir}`;
      const resolvedAfterChains = resolveCloudflaredBinary({ workspaceDir: wsSym });
      expect(resolvedAfterChains).toBe(goodBin);
      expect(isAbsolute(resolvedAfterChains!)).toBe(true);

      // 3. Directory symlink chaining through a rejected symlinked `.peekfeed/bin -> goodBinDir`
      //    (`dirAlias -> wsSymDir/.peekfeed/bin -> goodBinDir`) MUST also be rejected while
      //    independent `goodBinDir` is accepted.
      const wsSymDir = resolve(dir, "ws-sym-dir-chain");
      const wsSymDirPeekfeed = resolve(wsSymDir, ".peekfeed");
      const wsSymDirBin = resolve(wsSymDirPeekfeed, "bin");
      mkdirSync(wsSymDirPeekfeed, { recursive: true, mode: 0o700 });
      chmodSync(wsSymDirPeekfeed, 0o700);
      symlinkSync(goodBinDir, wsSymDirBin);

      const dirAlias = resolve(dir, "dir-alias");
      symlinkSync(wsSymDirBin, dirAlias);

      process.env.PATH = dirAlias;
      expect(resolveCloudflaredBinary({ workspaceDir: wsSymDir })).toBeUndefined();

      process.env.PATH = `${dirAlias}:${goodBinDir}`;
      expect(resolveCloudflaredBinary({ workspaceDir: wsSymDir })).toBe(goodBin);
    } finally {
      process.chdir(savedCwd);
      if (savedPath === undefined) {
        delete process.env.PATH;
      } else {
        process.env.PATH = savedPath;
      }
      rmSync(dir, { recursive: true, force: true });
    }
  });

  test("non-hardlink direct writer serializes against abandoned-lock reclaimers via the per-inode reclaim lock in both sync and async paths", async () => {
    const dir = makeTempDir("host-meta-direct-reclaim-mutex");
    const peekfeedDir = resolve(dir, ".peekfeed");
    const hostMetaPath = resolve(peekfeedDir, "host.json");
    const lockPath = resolve(dir, HOST_META_LOCK_FILE);
    const syntheticIdentity = getSyntheticLockProcessIdentity({ processStartTicks: "654321" });
    const syntheticIdentityOpts = {
      platformOverride: "linux" as const,
      getLockProcessIdentity: () => syntheticIdentity,
      readProcessStartTicks: () => syntheticIdentity.processStartTicks,
    };

    try {
      mkdirSync(peekfeedDir, { recursive: true, mode: 0o700 });

      // 1. Sync path: paused writer wakes up while a live reclaimer holds the per-inode reclaim lock
      //    (simulating reclaimer between lstatSync and unlinkSync). Writer MUST abort without
      //    writing its payload or entering the critical section.
      let syncReclaimPath = "";
      let syncEmptyStat: { dev: number; ino: number } | undefined;
      expect(() =>
        publishHostMetadata(sampleMeta("dummy-token-paused-writer-sync", 46901), dir, {
          simulateLinkErrorCode: "ENOSYS",
          abandonedIncompleteLockMs: 50,
          lockTimeoutMs: 90,
          ...syntheticIdentityOpts,
          onAfterLockFileCreate: ({ dev, ino }) => {
            if (!syncEmptyStat) {
              syncEmptyStat = { dev, ino };
              const backdated = (Date.now() - 5_000) / 1000;
              utimesSync(lockPath, backdated, backdated);
              syncReclaimPath = `${lockPath}.reclaim.${dev}.${ino}`;
              // Live reclaimer currently holds the per-inode reclaim lock for (dev, ino).
              writeFileSync(
                syncReclaimPath,
                makeSyntheticLockPayload({
                  pid: process.pid,
                  token: "active-reclaimer-sync",
                  processStartTicks: syntheticIdentity.processStartTicks,
                }),
                { mode: 0o600 },
              );
            }
          },
        }),
      ).toThrow(/Timed out waiting for host metadata lock/);
      expect(syncEmptyStat).toBeDefined();
      expect(existsSync(hostMetaPath)).toBe(false);
      // Lockfile remains untouched (still empty, same inode) so the live reclaimer can unlink it safely.
      expect(lstatSync(lockPath).dev).toBe(syncEmptyStat!.dev);
      expect(lstatSync(lockPath).ino).toBe(syncEmptyStat!.ino);
      expect(readFileSync(lockPath, "utf8")).toBe("");
      unlinkSync(syncReclaimPath);
      unlinkSync(lockPath);

      // 2. Async path: same serialization when a live reclaimer holds the per-inode reclaim lock.
      let asyncReclaimPath = "";
      let asyncEmptyStat: { dev: number; ino: number } | undefined;
      await expect(
        publishHostMetadataAsync(sampleMeta("dummy-token-paused-writer-async", 46902), dir, {
          simulateLinkErrorCode: "EXDEV",
          abandonedIncompleteLockMs: 50,
          lockTimeoutMs: 90,
          ...syntheticIdentityOpts,
          onAfterLockFileCreate: ({ dev, ino }) => {
            if (!asyncEmptyStat) {
              asyncEmptyStat = { dev, ino };
              const backdated = (Date.now() - 5_000) / 1000;
              utimesSync(lockPath, backdated, backdated);
              asyncReclaimPath = `${lockPath}.reclaim.${dev}.${ino}`;
              writeFileSync(
                asyncReclaimPath,
                makeSyntheticLockPayload({
                  pid: process.pid,
                  token: "active-reclaimer-async",
                  processStartTicks: syntheticIdentity.processStartTicks,
                }),
                { mode: 0o600 },
              );
            }
          },
        }),
      ).rejects.toThrow(/Timed out waiting for host metadata lock/);
      expect(asyncEmptyStat).toBeDefined();
      expect(existsSync(hostMetaPath)).toBe(false);
      expect(lstatSync(lockPath).dev).toBe(asyncEmptyStat!.dev);
      expect(lstatSync(lockPath).ino).toBe(asyncEmptyStat!.ino);
      expect(readFileSync(lockPath, "utf8")).toBe("");
      unlinkSync(asyncReclaimPath);
      unlinkSync(lockPath);

      // 3. Sync & Async: writer pauses past grace window, a real reclaimer reclaims the empty lock
      //    and publishes while a live successor holds host.lock; when the paused writer resumes, it
      //    acquires the per-inode reclaim lock, observes the inode mismatch, and NEVER enters the
      //    critical section or disturbs the reclaimer's publication.
      for (const mode of ["sync", "async"] as const) {
        let reclaimerRan = false;
        let successorLockPayload = "";
        const runWriter = () => {
          const opts = {
            simulateLinkErrorCode: "ENOSYS" as const,
            abandonedIncompleteLockMs: 50,
            lockTimeoutMs: 90,
            ...syntheticIdentityOpts,
            onAfterLockFileCreate: () => {
              if (!reclaimerRan) {
                reclaimerRan = true;
                const backdated = (Date.now() - 5_000) / 1000;
                utimesSync(lockPath, backdated, backdated);
                // Reclaimer reclaims the aged empty lock and publishes its own host.json.
                publishHostMetadata(sampleMeta(`dummy-token-reclaimer-${mode}`, 46910), dir, {
                  simulateLinkErrorCode: "ENOSYS",
                  abandonedIncompleteLockMs: 50,
                  lockTimeoutMs: 500,
                  ...syntheticIdentityOpts,
                });
                // Hold a live successor lock so the paused writer cannot subsequently acquire a new lock.
                successorLockPayload = makeSyntheticLockPayload({
                  pid: process.pid,
                  token: `live-successor-${mode}`,
                  processStartTicks: syntheticIdentity.processStartTicks,
                });
                writeFileSync(lockPath, successorLockPayload, { mode: 0o600 });
              }
            },
          };
          if (mode === "sync") {
            publishHostMetadata(sampleMeta(`dummy-token-late-writer-${mode}`, 46911), dir, opts);
          } else {
            return publishHostMetadataAsync(
              sampleMeta(`dummy-token-late-writer-${mode}`, 46911),
              dir,
              opts,
            );
          }
        };

        if (mode === "sync") {
          expect(runWriter).toThrow(/Timed out waiting for host metadata lock/);
        } else {
          await expect(runWriter()!).rejects.toThrow(/Timed out waiting for host metadata lock/);
        }
        expect(reclaimerRan).toBe(true);
        expect(JSON.parse(readFileSync(hostMetaPath, "utf8")).hostToken).toBe(
          `dummy-token-reclaimer-${mode}`,
        );
        expect(readFileSync(lockPath, "utf8")).toBe(successorLockPayload);
        unlinkSync(lockPath);
        unlinkSync(hostMetaPath);
      }
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  test("CloudflareTunnelAdapter escalates to SIGKILL and rejects teardown when child never exits", async () => {
    const makeStubbornFakeChild = () => {
      const proc = new EventEmitter() as ChildProcess;
      const stdout = new PassThrough();
      const stderr = new PassThrough();
      const signals: string[] = [];
      Object.defineProperty(proc, "stdout", { value: stdout });
      Object.defineProperty(proc, "stderr", { value: stderr });
      Object.defineProperty(proc, "exitCode", { get: () => null });
      Object.defineProperty(proc, "signalCode", { get: () => null });
      Object.defineProperty(proc, "killed", { get: () => signals.length > 0 });
      proc.kill = ((signal?: NodeJS.Signals | number) => {
        signals.push(String(signal ?? "SIGTERM"));
        // Intentionally never emits "exit" or "close" to simulate an unkillable/stuck child.
        return true;
      }) as ChildProcess["kill"];
      return { proc, stdout, stderr, signals };
    };

    // 1. Mid-startup abort: if child never exits after SIGTERM -> SIGKILL escalation,
    //    adapter.start() MUST reject with TunnelTerminationError (never resolve cleanly).
    const stubbornAbortChild = makeStubbornFakeChild();
    const abortAdapter = new CloudflareTunnelAdapter({
      binaryPath: "/fake/cloudflared",
      startupTimeoutMs: 5_000,
      termGraceMs: 40,
      killWaitMs: 40,
      spawnImpl: (() => stubbornAbortChild.proc) as unknown as typeof spawn,
    });
    const abortController = new AbortController();
    const abortStartPromise = abortAdapter.start({
      localPort: 4173,
      streamId: "stubborn-abort",
      signal: abortController.signal,
    });
    abortController.abort();
    await expect(abortStartPromise).rejects.toBeInstanceOf(TunnelTerminationError);
    expect(stubbornAbortChild.signals).toContain("SIGTERM");
    expect(stubbornAbortChild.signals).toContain("SIGKILL");

    // 2. Active tunnel handle.close(): if child never exits after SIGTERM -> SIGKILL escalation,
    //    handle.close() MUST reject with TunnelTerminationError (never resolve as terminated).
    const stubbornCloseChild = makeStubbornFakeChild();
    const closeAdapter = new CloudflareTunnelAdapter({
      binaryPath: "/fake/cloudflared",
      startupTimeoutMs: 5_000,
      termGraceMs: 40,
      killWaitMs: 40,
      spawnImpl: (() => {
        setTimeout(() => {
          stubbornCloseChild.stderr.write("INF https://stubborn-test-99.trycloudflare.com\n");
        }, 10);
        return stubbornCloseChild.proc;
      }) as unknown as typeof spawn,
    });
    const handle = await closeAdapter.start({
      localPort: 4173,
      streamId: "stubborn-close",
    });
    expect(handle.publicUrl).toBe("https://stubborn-test-99.trycloudflare.com");
    await expect(handle.close()).rejects.toBeInstanceOf(TunnelTerminationError);
    expect(stubbornCloseChild.signals).toContain("SIGTERM");
    expect(stubbornCloseChild.signals).toContain("SIGKILL");

    // 3. Real POSIX child that traps SIGTERM: escalation to SIGKILL terminates it cleanly and resolves.
    if (process.platform !== "win32") {
      const dir = makeTempDir("cf-sigterm-trap-escalation");
      try {
        const pidFile = resolve(dir, "trap.pid");
        const trapBin = resolve(dir, "trap-cloudflared.sh");
        writeFileSync(
          trapBin,
          `#!/bin/sh\ntrap '' TERM\necho $$ > ${JSON.stringify(pidFile)}\necho "INF https://trap-term-77.trycloudflare.com" >&2\nwhile true; do sleep 1; done\n`,
          { mode: 0o755 },
        );
        chmodSync(trapBin, 0o755);

        const trapAdapter = new CloudflareTunnelAdapter({
          binaryPath: trapBin,
          startupTimeoutMs: 5_000,
          termGraceMs: 120,
          killWaitMs: 1_000,
        });
        const trapHandle = await trapAdapter.start({
          localPort: 4173,
          streamId: "trap-sigterm",
        });
        expect(trapHandle.publicUrl).toBe("https://trap-term-77.trycloudflare.com");
        const trappedPid = Number(readFileSync(pidFile, "utf8").trim());
        expect(Number.isInteger(trappedPid) && trappedPid > 0).toBe(true);

        await trapHandle.close();
        let stillAlive = true;
        try {
          process.kill(trappedPid, 0);
        } catch (err) {
          stillAlive = (err as NodeJS.ErrnoException)?.code !== "ESRCH";
        }
        expect(stillAlive).toBe(false);
      } finally {
        rmSync(dir, { recursive: true, force: true });
      }
    }
  });

  test("Windows automatic tunnel discovery validates owner SID and DACL on cloudflared.exe and containing directories and fails closed", async () => {
    const dir = makeTempDir("cloudflared-win-acl");
    const savedPath = process.env.PATH;
    const savedSystemRoot = process.env.SystemRoot;
    const savedSYSTEMROOT = process.env.SYSTEMROOT;
    const savedWindir = process.env.WINDIR;
    const savedLowerWindir = process.env.windir;

    const currentUserSid = "S-1-5-21-3623811015-3361044348-30300820-1001";
    const otherUserSid = "S-1-5-21-3623811015-3361044348-30300820-1002";
    const systemSid = "S-1-5-18";
    const adminsSid = "S-1-5-32-544";
    const usersSid = "S-1-5-32-545";
    const everyoneSid = "S-1-1-0";
    const creatorOwnerSid = "S-1-3-0";

    const WIN_FULL = 0x001f01ff;
    const WIN_MODIFY = 0x001301bf;
    const WIN_READ_EXEC = 0x001200a9;
    const WIN_WRITE_DATA = 0x00000002;
    const WIN_APPEND_DATA = 0x00000004;
    const WIN_DELETE_CHILD = 0x00000040;
    const WIN_WRITE_DAC = 0x00040000;
    const WIN_TAKE_OWNERSHIP = 0x00080000;
    const WIN_GENERIC_WRITE = 0x40000000;
    const WIN_GENERIC_ALL = 0x10000000;
    const WIN_PROP_INHERIT_ONLY = 2;

    type MockWinAce = {
      sid: string;
      type: "Allow" | "Deny";
      rights: number;
      inherited: boolean;
      inheritanceFlags: number;
      propagationFlags: number;
    };
    type MockWinSd = {
      ownerSid: string;
      protected: boolean;
      aces: MockWinAce[];
    };

    const makeTrustedSd = (
      ownerSid: string,
      isDir: boolean,
      extraAces: MockWinAce[] = [],
    ): MockWinSd => ({
      ownerSid,
      protected: true,
      aces: [
        {
          sid: currentUserSid,
          type: "Allow",
          rights: WIN_FULL,
          inherited: false,
          inheritanceFlags: isDir ? 3 : 0,
          propagationFlags: 0,
        },
        {
          sid: systemSid,
          type: "Allow",
          rights: WIN_FULL,
          inherited: false,
          inheritanceFlags: isDir ? 3 : 0,
          propagationFlags: 0,
        },
        {
          sid: adminsSid,
          type: "Allow",
          rights: WIN_FULL,
          inherited: false,
          inheritanceFlags: isDir ? 3 : 0,
          propagationFlags: 0,
        },
        ...extraAces,
      ],
    });

    const createMockWinExec = (config: {
      sds: Map<string, MockWinSd | string | Error>;
      whoamiResult?: string | Error;
    }): typeof execFileSync => {
      return ((cmd: string, _args: readonly string[] = [], opts?: { env?: NodeJS.ProcessEnv }) => {
        const lowerCmd = cmd.toLowerCase();
        if (lowerCmd.endsWith("\\whoami.exe")) {
          if (config.whoamiResult instanceof Error) {
            throw config.whoamiResult;
          }
          return config.whoamiResult ?? `"TESTHOST\\\\devuser","${currentUserSid}"\r\n`;
        }
        if (lowerCmd.endsWith("\\powershell.exe")) {
          const target = opts?.env?.PEEKFEED_ACL_PATH ?? "";
          const entry = config.sds.get(target);
          if (entry instanceof Error) {
            throw entry;
          }
          if (typeof entry === "string") {
            return entry;
          }
          if (entry) {
            return JSON.stringify(entry);
          }
          throw new Error(`No synthetic Windows SD configured for ${target}`);
        }
        throw new Error(`Unexpected Windows command: ${cmd}`);
      }) as unknown as typeof execFileSync;
    };

    let fetchCalls = 0;
    const failingFetch = (async () => {
      fetchCalls += 1;
      throw new Error("fetchImpl must not be called when validating existing Windows cloudflared.exe");
    }) as typeof fetch;

    const createWorkspace = (name: string) => {
      const ws = resolve(dir, name);
      const peekfeedDir = resolve(ws, ".peekfeed");
      const binDir = resolve(peekfeedDir, "bin");
      const binPath = resolve(binDir, "cloudflared.exe");
      mkdirSync(binDir, { recursive: true, mode: 0o700 });
      writeFileSync(binPath, "MZ-synthetic-cloudflared-exe\n", { mode: 0o755 });
      return { ws, peekfeedDir, binDir, binPath };
    };

    try {
      process.env.PATH = "";
      process.env.SystemRoot = "C:\\Windows";
      delete process.env.SYSTEMROOT;
      delete process.env.WINDIR;
      delete process.env.windir;

      // 1. Trusted owner (current user / SYSTEM / Administrators) with trusted-only ACEs passes
      //    (including optional read-only Users RX and inherit-only CREATOR OWNER on directories).
      for (const ownerSid of [currentUserSid, systemSid, adminsSid]) {
        const { ws, peekfeedDir, binDir, binPath } = createWorkspace(`trusted-${ownerSid}`);
        const sds = new Map<string, MockWinSd>([
          [
            peekfeedDir,
            makeTrustedSd(ownerSid, true, [
              {
                sid: creatorOwnerSid,
                type: "Allow",
                rights: WIN_FULL,
                inherited: false,
                inheritanceFlags: 3,
                propagationFlags: WIN_PROP_INHERIT_ONLY,
              },
            ]),
          ],
          [
            binDir,
            makeTrustedSd(ownerSid, true, [
              {
                sid: usersSid,
                type: "Allow",
                rights: WIN_READ_EXEC,
                inherited: true,
                inheritanceFlags: 3,
                propagationFlags: 0,
              },
            ]),
          ],
          [
            binPath,
            makeTrustedSd(ownerSid, false, [
              {
                sid: usersSid,
                type: "Allow",
                rights: WIN_READ_EXEC,
                inherited: true,
                inheritanceFlags: 0,
                propagationFlags: 0,
              },
            ]),
          ],
        ]);
        const winExec = createMockWinExec({ sds });
        expect(
          resolveCloudflaredBinary({
            workspaceDir: ws,
            platformOverride: "win32",
            windowsExecFileSync: winExec,
          }),
        ).toBe(binPath);
        const ensured = await ensureCloudflaredBinary({
          workspaceDir: ws,
          fetchImpl: failingFetch,
          platformOverride: "win32",
          windowsExecFileSync: winExec,
        });
        expect(ensured).toBe(binPath);
      }

      // 2. Writable cloudflared.exe by Users, Everyone, or another local account (across write,
      //    append, modify, full-control, WRITE_DAC, TakeOwnership, GenericWrite, GenericAll, and
      //    even when paired with a Deny ACE) MUST fail closed and never be reused even via PATH.
      const independentPathDir = resolve(dir, "good-win-path");
      mkdirSync(independentPathDir, { mode: 0o755 });
      const independentPathBin = resolve(independentPathDir, "cloudflared.exe");
      writeFileSync(independentPathBin, "MZ-independent-path-cloudflared\n", { mode: 0o755 });

      const unsafeBinaryCases: Array<{ label: string; sid: string; rights: number; withDeny?: boolean }> = [
        { label: "users-write-data", sid: usersSid, rights: WIN_WRITE_DATA },
        { label: "users-append-data", sid: usersSid, rights: WIN_APPEND_DATA },
        { label: "users-modify", sid: usersSid, rights: WIN_MODIFY },
        { label: "users-full-control", sid: usersSid, rights: WIN_FULL },
        { label: "users-write-dac", sid: usersSid, rights: WIN_WRITE_DAC },
        { label: "users-take-ownership", sid: usersSid, rights: WIN_TAKE_OWNERSHIP },
        { label: "everyone-generic-write", sid: everyoneSid, rights: WIN_GENERIC_WRITE, withDeny: true },
        { label: "everyone-generic-all", sid: everyoneSid, rights: WIN_GENERIC_ALL },
        { label: "other-account-write", sid: otherUserSid, rights: WIN_READ_EXEC | WIN_WRITE_DATA },
      ];

      for (const tc of unsafeBinaryCases) {
        const { ws, peekfeedDir, binDir, binPath } = createWorkspace(`unsafe-bin-${tc.label}`);
        const extraAces: MockWinAce[] = [];
        if (tc.withDeny) {
          extraAces.push({
            sid: tc.sid,
            type: "Deny",
            rights: tc.rights,
            inherited: true,
            inheritanceFlags: 0,
            propagationFlags: 0,
          });
        }
        extraAces.push({
          sid: tc.sid,
          type: "Allow",
          rights: tc.rights,
          inherited: true,
          inheritanceFlags: 0,
          propagationFlags: 0,
        });
        const sds = new Map<string, MockWinSd>([
          [peekfeedDir, makeTrustedSd(currentUserSid, true)],
          [binDir, makeTrustedSd(currentUserSid, true)],
          [binPath, makeTrustedSd(currentUserSid, false, extraAces)],
        ]);
        const winExec = createMockWinExec({ sds });

        // Even when `.peekfeed/bin` is on PATH, the rejected binary MUST NOT be returned.
        process.env.PATH = binDir;
        expect(
          resolveCloudflaredBinary({
            workspaceDir: ws,
            platformOverride: "win32",
            windowsExecFileSync: winExec,
          }),
        ).toBeUndefined();

        // With an independent PATH entry after `.peekfeed/bin`, fallback skips the unsafe workspace binary.
        process.env.PATH = `${binDir};${independentPathDir}`;
        expect(
          resolveCloudflaredBinary({
            workspaceDir: ws,
            platformOverride: "win32",
            windowsExecFileSync: winExec,
          }),
        ).toBe(independentPathBin);

        process.env.PATH = "";
        await expect(
          ensureCloudflaredBinary({
            workspaceDir: ws,
            fetchImpl: failingFetch,
            platformOverride: "win32",
            windowsExecFileSync: winExec,
          }),
        ).rejects.toThrow(/unsafe Windows rights/);
      }

      // 3. Untrusted owner on binary or containing directory fails closed, and CloudflareTunnelAdapter refuses to spawn it.
      for (const targetKind of ["binary", "binDir", "peekfeedDir"] as const) {
        const { ws, peekfeedDir, binDir, binPath } = createWorkspace(`untrusted-owner-${targetKind}`);
        const sds = new Map<string, MockWinSd>([
          [peekfeedDir, makeTrustedSd(targetKind === "peekfeedDir" ? otherUserSid : currentUserSid, true)],
          [binDir, makeTrustedSd(targetKind === "binDir" ? otherUserSid : currentUserSid, true)],
          [binPath, makeTrustedSd(targetKind === "binary" ? otherUserSid : currentUserSid, false)],
        ]);
        const winExec = createMockWinExec({ sds });
        let spawnCalled = false;
        const adapter = new CloudflareTunnelAdapter({
          workspaceDir: ws,
          platformOverride: "win32",
          windowsExecFileSync: winExec,
          spawnImpl: (() => {
            spawnCalled = true;
            throw new Error("spawnImpl must not be called for untrusted Windows binary");
          }) as unknown as typeof spawn,
        });

        expect(
          resolveCloudflaredBinary({
            workspaceDir: ws,
            platformOverride: "win32",
            windowsExecFileSync: winExec,
          }),
        ).toBeUndefined();
        await expect(
          ensureCloudflaredBinary({
            workspaceDir: ws,
            fetchImpl: failingFetch,
            platformOverride: "win32",
            windowsExecFileSync: winExec,
          }),
        ).rejects.toThrow(/owned by untrusted Windows SID/);
        await expect(
          adapter.start({ localPort: 4173, streamId: `win-owner-${targetKind}` }),
        ).rejects.toThrow(/cloudflared not found/);
        expect(spawnCalled).toBe(false);
      }

      // 4. Writable containing directory (`.peekfeed` or `.peekfeed/bin`) by Users / Everyone / another account fails closed.
      const unsafeDirCases: Array<{
        label: string;
        dirKind: "peekfeedDir" | "binDir";
        sid: string;
        rights: number;
      }> = [
        { label: "peekfeed-users-append", dirKind: "peekfeedDir", sid: usersSid, rights: WIN_APPEND_DATA },
        { label: "peekfeed-everyone-delete-child", dirKind: "peekfeedDir", sid: everyoneSid, rights: WIN_DELETE_CHILD },
        { label: "bindir-users-write", dirKind: "binDir", sid: usersSid, rights: WIN_WRITE_DATA },
        { label: "bindir-everyone-modify", dirKind: "binDir", sid: everyoneSid, rights: WIN_MODIFY },
        { label: "bindir-other-write-dac", dirKind: "binDir", sid: otherUserSid, rights: WIN_WRITE_DAC },
      ];
      for (const tc of unsafeDirCases) {
        const { ws, peekfeedDir, binDir, binPath } = createWorkspace(`unsafe-dir-${tc.label}`);
        const badAce: MockWinAce = {
          sid: tc.sid,
          type: "Allow",
          rights: tc.rights,
          inherited: false,
          inheritanceFlags: 3,
          propagationFlags: 0,
        };
        const sds = new Map<string, MockWinSd>([
          [peekfeedDir, makeTrustedSd(currentUserSid, true, tc.dirKind === "peekfeedDir" ? [badAce] : [])],
          [binDir, makeTrustedSd(currentUserSid, true, tc.dirKind === "binDir" ? [badAce] : [])],
          [binPath, makeTrustedSd(currentUserSid, false)],
        ]);
        const winExec = createMockWinExec({ sds });
        process.env.PATH = binDir;
        expect(
          resolveCloudflaredBinary({
            workspaceDir: ws,
            platformOverride: "win32",
            windowsExecFileSync: winExec,
          }),
        ).toBeUndefined();
        process.env.PATH = "";
        await expect(
          ensureCloudflaredBinary({
            workspaceDir: ws,
            fetchImpl: failingFetch,
            platformOverride: "win32",
            windowsExecFileSync: winExec,
          }),
        ).rejects.toThrow(/unsafe Windows rights/);
      }

      // 5. Uninspectable ACLs fail closed (whoami error, powershell error/reparse point, malformed JSON, empty ACEs/NULL DACL, missing SystemRoot).
      const { ws: wsInspect, peekfeedDir: inspectPeekfeed, binDir: inspectBinDir, binPath: inspectBin } =
        createWorkspace("uninspectable");
      const uninspectableCases: Array<{
        label: string;
        exec: typeof execFileSync;
        pattern: RegExp;
      }> = [
        {
          label: "whoami-error",
          exec: createMockWinExec({ sds: new Map(), whoamiResult: new Error("whoami failed") }),
          pattern: /Failed to resolve current Windows user SID/,
        },
        {
          label: "powershell-reparse-error",
          exec: createMockWinExec({
            sds: new Map<string, MockWinSd | Error>([
              [inspectPeekfeed, makeTrustedSd(currentUserSid, true)],
              [inspectBinDir, makeTrustedSd(currentUserSid, true)],
              [inspectBin, new Error("PowerShell exited with code 2 (reparse point)")],
            ]),
          }),
          pattern: /Failed to verify Windows security descriptor/,
        },
        {
          label: "malformed-json",
          exec: createMockWinExec({
            sds: new Map<string, MockWinSd | string>([
              [inspectPeekfeed, makeTrustedSd(currentUserSid, true)],
              [inspectBinDir, makeTrustedSd(currentUserSid, true)],
              [inspectBin, "{not-valid-json"],
            ]),
          }),
          pattern: /malformed JSON/,
        },
        {
          label: "null-dacl-empty-aces",
          exec: createMockWinExec({
            sds: new Map<string, MockWinSd>([
              [inspectPeekfeed, makeTrustedSd(currentUserSid, true)],
              [inspectBinDir, makeTrustedSd(currentUserSid, true)],
              [inspectBin, { ownerSid: currentUserSid, protected: true, aces: [] }],
            ]),
          }),
          pattern: /no ACE entries found/,
        },
      ];
      for (const tc of uninspectableCases) {
        expect(
          resolveCloudflaredBinary({
            workspaceDir: wsInspect,
            platformOverride: "win32",
            windowsExecFileSync: tc.exec,
          }),
        ).toBeUndefined();
        await expect(
          ensureCloudflaredBinary({
            workspaceDir: wsInspect,
            fetchImpl: failingFetch,
            platformOverride: "win32",
            windowsExecFileSync: tc.exec,
          }),
        ).rejects.toThrow(tc.pattern);
      }

      // Missing SystemRoot/WINDIR also fails closed without invoking any external tool.
      delete process.env.SystemRoot;
      expect(
        resolveCloudflaredBinary({
          workspaceDir: wsInspect,
          platformOverride: "win32",
        }),
      ).toBeUndefined();
      await expect(
        ensureCloudflaredBinary({
          workspaceDir: wsInspect,
          fetchImpl: failingFetch,
          platformOverride: "win32",
        }),
      ).rejects.toThrow(/SystemRoot\/WINDIR/);

      // Direct injectable Windows ACL hooks also pass when trusted and fail closed when writable.
      const trustedHooks = {
        platformOverride: "win32" as const,
        resolveWindowsUserSid: () => currentUserSid,
        inspectWindowsSecurityDescriptor: (targetPath: string) =>
          makeTrustedSd(currentUserSid, targetPath !== inspectBin),
      };
      expect(resolveCloudflaredBinary({ workspaceDir: wsInspect, ...trustedHooks })).toBe(inspectBin);
      expect(
        resolveCloudflaredBinary({
          workspaceDir: wsInspect,
          platformOverride: "win32",
          resolveWindowsUserSid: () => currentUserSid,
          inspectWindowsSecurityDescriptor: () => {
            throw new Error("ACL query denied");
          },
        }),
      ).toBeUndefined();
      expect(fetchCalls).toBe(0);
    } finally {
      if (savedPath === undefined) delete process.env.PATH;
      else process.env.PATH = savedPath;
      if (savedSystemRoot === undefined) delete process.env.SystemRoot;
      else process.env.SystemRoot = savedSystemRoot;
      if (savedSYSTEMROOT === undefined) delete process.env.SYSTEMROOT;
      else process.env.SYSTEMROOT = savedSYSTEMROOT;
      if (savedWindir === undefined) delete process.env.WINDIR;
      else process.env.WINDIR = savedWindir;
      if (savedLowerWindir === undefined) delete process.env.windir;
      else process.env.windir = savedLowerWindir;
      rmSync(dir, { recursive: true, force: true });
    }
  });

  test("CloudflareTunnelAdapter rejects teardown with TunnelTerminationError (and does not cache success) when signaling throws EPERM", async () => {
    const makeErrno = (code: string, message: string): NodeJS.ErrnoException => {
      const err = new Error(message) as NodeJS.ErrnoException;
      err.code = code;
      return err;
    };

    // 1. child.kill() throws EPERM (even if a stray close(null, null) event fires):
    //    handle.close() MUST reject with TunnelTerminationError (preserving EPERM cause)
    //    and MUST NOT cache success on subsequent close() retries.
    const makeEpermChild = (opts?: { pid?: number; failOnlyOnSigkill?: boolean }) => {
      const proc = new EventEmitter() as ChildProcess;
      const stdout = new PassThrough();
      const stderr = new PassThrough();
      const signals: string[] = [];
      Object.defineProperty(proc, "stdout", { value: stdout });
      Object.defineProperty(proc, "stderr", { value: stderr });
      if (opts?.pid !== undefined) {
        Object.defineProperty(proc, "pid", { value: opts.pid });
      }
      Object.defineProperty(proc, "exitCode", { get: () => null });
      Object.defineProperty(proc, "signalCode", { get: () => null });
      Object.defineProperty(proc, "killed", { get: () => false });
      proc.kill = ((signal?: NodeJS.Signals | number) => {
        const sig = String(signal ?? "SIGTERM");
        signals.push(sig);
        // Simulate a stray stdio close without process exit; must NOT be treated as termination.
        proc.emit("close", null, null);
        if (!opts?.failOnlyOnSigkill || sig === "SIGKILL") {
          throw makeErrno("EPERM", `kill ${sig} EPERM`);
        }
        return true;
      }) as ChildProcess["kill"];
      return { proc, stdout, stderr, signals };
    };

    const epermChild = makeEpermChild();
    const epermAdapter = new CloudflareTunnelAdapter({
      binaryPath: "/fake/cloudflared",
      startupTimeoutMs: 5_000,
      termGraceMs: 40,
      killWaitMs: 40,
      spawnImpl: (() => {
        setTimeout(() => {
          epermChild.stderr.write("INF https://eperm-close-11.trycloudflare.com\n");
        }, 10);
        return epermChild.proc;
      }) as unknown as typeof spawn,
    });
    const handle = await epermAdapter.start({ localPort: 4173, streamId: "eperm-close" });
    expect(handle.publicUrl).toBe("https://eperm-close-11.trycloudflare.com");

    let firstErr: unknown;
    try {
      await handle.close();
    } catch (err) {
      firstErr = err;
    }
    expect(firstErr).toBeInstanceOf(TunnelTerminationError);
    expect(((firstErr as Error).cause as NodeJS.ErrnoException)?.code).toBe("EPERM");
    expect(epermChild.signals).toEqual(["SIGTERM", "SIGKILL"]);

    // Second close() call MUST also reject (never cache success) and re-attempt signaling.
    let secondErr: unknown;
    try {
      await handle.close();
    } catch (err) {
      secondErr = err;
    }
    expect(secondErr).toBeInstanceOf(TunnelTerminationError);
    expect(((secondErr as Error).cause as NodeJS.ErrnoException)?.code).toBe("EPERM");
    expect(epermChild.signals).toEqual(["SIGTERM", "SIGKILL", "SIGTERM", "SIGKILL"]);

    // 2. Mid-startup abort when child.kill() throws EPERM rejects with TunnelTerminationError.
    const abortEpermChild = makeEpermChild();
    const abortEpermAdapter = new CloudflareTunnelAdapter({
      binaryPath: "/fake/cloudflared",
      startupTimeoutMs: 5_000,
      termGraceMs: 40,
      killWaitMs: 40,
      spawnImpl: (() => abortEpermChild.proc) as unknown as typeof spawn,
    });
    const abortController = new AbortController();
    const abortPromise = abortEpermAdapter.start({
      localPort: 4173,
      streamId: "eperm-abort",
      signal: abortController.signal,
    });
    abortController.abort();
    await expect(abortPromise).rejects.toBeInstanceOf(TunnelTerminationError);

    // 3. Detached process group signaling (`process.kill(-pid, ...)`) throwing EPERM MUST reject
    //    with TunnelTerminationError (even if SIGTERM on leader succeeded or child.kill did not throw).
    const groupKillCalls: Array<{ target: number; signal: string | number }> = [];
    const groupChild = new EventEmitter() as ChildProcess;
    const groupStdout = new PassThrough();
    const groupStderr = new PassThrough();
    Object.defineProperty(groupChild, "stdout", { value: groupStdout });
    Object.defineProperty(groupChild, "stderr", { value: groupStderr });
    Object.defineProperty(groupChild, "pid", { value: 424242 });
    Object.defineProperty(groupChild, "exitCode", { get: () => null });
    Object.defineProperty(groupChild, "signalCode", { get: () => null });
    Object.defineProperty(groupChild, "killed", { get: () => false });
    groupChild.kill = (() => true) as ChildProcess["kill"];

    const groupEpermAdapter = new CloudflareTunnelAdapter({
      binaryPath: "/fake/cloudflared",
      platformOverride: "linux",
      startupTimeoutMs: 5_000,
      termGraceMs: 40,
      killWaitMs: 40,
      spawnImpl: (() => {
        setTimeout(() => {
          groupStderr.write("INF https://eperm-pgid-22.trycloudflare.com\n");
        }, 10);
        return groupChild;
      }) as unknown as typeof spawn,
      processKillImpl: ((target: number, signal?: string | number) => {
        groupKillCalls.push({ target, signal: signal ?? "SIGTERM" });
        throw makeErrno("EPERM", `kill(${target}, ${String(signal)}) EPERM`);
      }) as typeof process.kill,
    });
    const groupHandle = await groupEpermAdapter.start({ localPort: 4173, streamId: "eperm-pgid" });
    let groupErr: unknown;
    try {
      await groupHandle.close();
    } catch (err) {
      groupErr = err;
    }
    expect(groupErr).toBeInstanceOf(TunnelTerminationError);
    expect(((groupErr as Error).cause as NodeJS.ErrnoException)?.code).toBe("EPERM");
    expect(groupKillCalls.some((c) => c.target === -424242 && c.signal === "SIGTERM")).toBe(true);
    expect(groupKillCalls.some((c) => c.target === -424242 && c.signal === "SIGKILL")).toBe(true);

    // 4. SIGTERM succeeds without exit, then SIGKILL throws EPERM -> rejects with TunnelTerminationError.
    const sigkillEpermChild = makeEpermChild({ failOnlyOnSigkill: true });
    const sigkillEpermAdapter = new CloudflareTunnelAdapter({
      binaryPath: "/fake/cloudflared",
      startupTimeoutMs: 5_000,
      termGraceMs: 30,
      killWaitMs: 30,
      spawnImpl: (() => {
        setTimeout(() => {
          sigkillEpermChild.stderr.write("INF https://eperm-sigkill-33.trycloudflare.com\n");
        }, 10);
        return sigkillEpermChild.proc;
      }) as unknown as typeof spawn,
    });
    const sigkillHandle = await sigkillEpermAdapter.start({
      localPort: 4173,
      streamId: "eperm-sigkill",
    });
    let sigkillErr: unknown;
    try {
      await sigkillHandle.close();
    } catch (err) {
      sigkillErr = err;
    }
    expect(sigkillErr).toBeInstanceOf(TunnelTerminationError);
    expect(((sigkillErr as Error).cause as NodeJS.ErrnoException)?.code).toBe("EPERM");
    expect(sigkillEpermChild.signals).toEqual(["SIGTERM", "SIGKILL"]);

    // 5. Benign ESRCH when process has already exited still resolves cleanly.
    const esrchChild = new EventEmitter() as ChildProcess;
    const esrchStdout = new PassThrough();
    const esrchStderr = new PassThrough();
    let esrchExitCode: number | null = null;
    Object.defineProperty(esrchChild, "stdout", { value: esrchStdout });
    Object.defineProperty(esrchChild, "stderr", { value: esrchStderr });
    Object.defineProperty(esrchChild, "exitCode", { get: () => esrchExitCode });
    Object.defineProperty(esrchChild, "signalCode", { get: () => null });
    esrchChild.kill = (() => {
      esrchExitCode = 0;
      queueMicrotask(() => esrchChild.emit("exit", 0, null));
      throw makeErrno("ESRCH", "No such process");
    }) as ChildProcess["kill"];
    const esrchAdapter = new CloudflareTunnelAdapter({
      binaryPath: "/fake/cloudflared",
      startupTimeoutMs: 5_000,
      termGraceMs: 100,
      killWaitMs: 100,
      spawnImpl: (() => {
        setTimeout(() => {
          esrchStderr.write("INF https://esrch-ok-44.trycloudflare.com\n");
        }, 10);
        return esrchChild;
      }) as unknown as typeof spawn,
    });
    const esrchHandle = await esrchAdapter.start({ localPort: 4173, streamId: "esrch-ok" });
    await expect(esrchHandle.close()).resolves.toBeUndefined();
  });

  test("Finding 1: CloudflareTunnelAdapter retires PGID once confirmed gone at exit and never signals a reused PGID on close()", async () => {
    if (process.platform === "win32") {
      return;
    }
    const makeErrno = (code: string, message: string): NodeJS.ErrnoException => {
      const err = new Error(message) as NodeJS.ErrnoException;
      err.code = code;
      return err;
    };

    // 1. Child exits cleanly and the group is confirmed absent (ESRCH) at exit.
    //    Later, the OS reuses the numeric PGID for an unrelated live process group.
    //    Calling handle.close() MUST NOT probe or send SIGTERM/SIGKILL to the reused PGID.
    const fakePid = 515151;
    let groupAlive = true;
    const killLog: Array<{ target: number; signal: string | number | undefined }> = [];
    let childKillCalls = 0;

    const child = new EventEmitter() as ChildProcess;
    const stdout = new PassThrough();
    const stderr = new PassThrough();
    let exitCode: number | null = null;
    Object.defineProperty(child, "pid", { value: fakePid });
    Object.defineProperty(child, "stdout", { value: stdout });
    Object.defineProperty(child, "stderr", { value: stderr });
    Object.defineProperty(child, "exitCode", { get: () => exitCode });
    Object.defineProperty(child, "signalCode", { get: () => null });
    child.kill = (() => {
      childKillCalls += 1;
      return true;
    }) as ChildProcess["kill"];

    const processKillImpl = ((target: number, signal?: NodeJS.Signals | number) => {
      killLog.push({ target, signal });
      if (target === -fakePid) {
        if (!groupAlive) {
          throw makeErrno("ESRCH", "No such process group");
        }
        return true;
      }
      throw makeErrno("ESRCH", "No such process");
    }) as typeof process.kill;

    const adapter = new CloudflareTunnelAdapter({
      binaryPath: "/fake/cloudflared",
      startupTimeoutMs: 5_000,
      termGraceMs: 40,
      killWaitMs: 40,
      processKillImpl,
      spawnImpl: (() => {
        setTimeout(() => {
          stderr.write("INF https://pgid-reuse-guard-1.trycloudflare.com\n");
        }, 10);
        return child;
      }) as unknown as typeof spawn,
    });

    const handle = await adapter.start({ localPort: 4173, streamId: "pgid-reuse-1" });
    expect(handle.publicUrl).toBe("https://pgid-reuse-guard-1.trycloudflare.com");

    // Original cloudflared process and its group disappear at exit.
    groupAlive = false;
    exitCode = 0;
    child.emit("exit", 0, null);
    expect(killLog).toEqual([{ target: -fakePid, signal: 0 }]);

    // Simulate OS reusing numeric PGID 515151 for an unrelated process group before close().
    groupAlive = true;
    killLog.length = 0;

    await handle.close();
    await handle.close();

    expect(killLog).toEqual([]);
    expect(childKillCalls).toBe(0);

    // 2. If a descendant keeps the PGID alive at child exit, ownership of the numeric PGID
    //    can no longer be verified once the leader has exited: close() MUST NOT send
    //    SIGTERM/SIGKILL to a potentially recycled PGID and must fail closed until ESRCH.
    const descPid = 515152;
    let descGroupAlive = true;
    const descKillLog: Array<{ target: number; signal: string | number | undefined }> = [];
    const descChild = new EventEmitter() as ChildProcess;
    const descStdout = new PassThrough();
    const descStderr = new PassThrough();
    let descExitCode: number | null = null;
    Object.defineProperty(descChild, "pid", { value: descPid });
    Object.defineProperty(descChild, "stdout", { value: descStdout });
    Object.defineProperty(descChild, "stderr", { value: descStderr });
    Object.defineProperty(descChild, "exitCode", { get: () => descExitCode });
    Object.defineProperty(descChild, "signalCode", { get: () => null });
    descChild.kill = (() => true) as ChildProcess["kill"];

    const descKillImpl = ((target: number, signal?: NodeJS.Signals | number) => {
      descKillLog.push({ target, signal });
      if (target === -descPid) {
        if (!descGroupAlive) {
          throw makeErrno("ESRCH", "No such process group");
        }
        return true;
      }
      throw makeErrno("ESRCH", "No such process");
    }) as typeof process.kill;

    const descAdapter = new CloudflareTunnelAdapter({
      binaryPath: "/fake/cloudflared",
      startupTimeoutMs: 5_000,
      termGraceMs: 40,
      killWaitMs: 40,
      processKillImpl: descKillImpl,
      spawnImpl: (() => {
        setTimeout(() => {
          descStderr.write("INF https://pgid-reuse-guard-2.trycloudflare.com\n");
        }, 10);
        return descChild;
      }) as unknown as typeof spawn,
    });

    const descHandle = await descAdapter.start({ localPort: 4173, streamId: "pgid-reuse-2" });
    descExitCode = 0;
    descChild.emit("exit", 0, null);
    await expect(descHandle.close()).rejects.toBeInstanceOf(TunnelTerminationError);
    expect(
      descKillLog.some(
        (c) => c.target === -descPid && (c.signal === "SIGTERM" || c.signal === "SIGKILL"),
      ),
    ).toBe(false);

    // Once the non-destructive probe confirms ESRCH, close() resolves cleanly and retires the PGID.
    descGroupAlive = false;
    await descHandle.close();
    descGroupAlive = true;
    const logLenAfterClose = descKillLog.length;
    await descHandle.close();
    expect(descKillLog.length).toBe(logLenAfterClose);
  });

  test("Finding 2: resolveCloudflaredBinary rejects symlink targets using directory-link/../cloudflared that traverse a rejected workspace entry", () => {
    if (process.platform === "win32") {
      return;
    }
    const dir = makeTempDir("cloudflared-dotdot-symlink-walk");
    const savedPath = process.env.PATH;
    const binName = "cloudflared";
    try {
      // Independent legitimate binary on PATH.
      const goodBinDir = resolve(dir, "good-bin");
      const goodNested = resolve(goodBinDir, "nested");
      mkdirSync(goodNested, { recursive: true, mode: 0o755 });
      const goodBin = resolve(goodBinDir, binName);
      writeFileSync(goodBin, "#!/bin/sh\necho good\n", { mode: 0o755 });
      chmodSync(goodBin, 0o755);

      // Workspace with a rejected world-writable `.peekfeed/bin/cloudflared` and a nested subdir.
      const ws = resolve(dir, "ws-dotdot");
      const wsPeekfeed = resolve(ws, ".peekfeed");
      const wsBinDir = resolve(wsPeekfeed, "bin");
      const wsBinNested = resolve(wsBinDir, "nested");
      const wsPeekfeedSub = resolve(wsPeekfeed, "sub");
      mkdirSync(wsBinNested, { recursive: true, mode: 0o700 });
      mkdirSync(wsPeekfeedSub, { recursive: true, mode: 0o700 });
      chmodSync(wsPeekfeed, 0o700);
      chmodSync(wsBinDir, 0o700);
      const wsUnsafeBin = resolve(wsBinDir, binName);
      writeFileSync(wsUnsafeBin, "#!/bin/sh\necho unsafe\n", { mode: 0o777 });
      chmodSync(wsUnsafeBin, 0o777);
      // Also create a decoy binary inside `.peekfeed/cloudflared` for `directory-link/../cloudflared`.
      const wsPeekfeedDecoy = resolve(wsPeekfeed, binName);
      writeFileSync(wsPeekfeedDecoy, "#!/bin/sh\necho peekfeed-decoy\n", { mode: 0o755 });

      // Case A: `pathA/cloudflared` -> `sub/directory-link/../cloudflared`, where
      // `pathA/sub/directory-link` -> `ws/.peekfeed/bin/nested` and `pathA/sub/cloudflared` is a
      // benign decoy file. Lexical `resolve()` would collapse `directory-link/..` to
      // `pathA/sub/cloudflared`, whereas real POSIX traversal resolves to `ws/.peekfeed/bin/cloudflared`!
      const pathA = resolve(dir, "path-a");
      const pathASub = resolve(pathA, "sub");
      mkdirSync(pathASub, { recursive: true, mode: 0o755 });
      writeFileSync(resolve(pathASub, binName), "#!/bin/sh\necho decoy-never-executed\n", {
        mode: 0o755,
      });
      symlinkSync(wsBinNested, resolve(pathASub, "directory-link"));
      symlinkSync("sub/directory-link/../cloudflared", resolve(pathA, binName));

      process.env.PATH = pathA;
      expect(resolveCloudflaredBinary({ workspaceDir: ws })).toBeUndefined();
      process.env.PATH = `${pathA}:${goodBinDir}`;
      expect(resolveCloudflaredBinary({ workspaceDir: ws })).toBe(goodBin);

      // Case B: `pathB/cloudflared` -> `directory-link/../cloudflared`, where
      // `pathB/directory-link` -> `ws/.peekfeed/bin` (traverses rejected `.peekfeed/bin` and `.peekfeed`).
      const pathB = resolve(dir, "path-b");
      mkdirSync(pathB, { mode: 0o755 });
      symlinkSync(wsBinDir, resolve(pathB, "directory-link"));
      symlinkSync("directory-link/../cloudflared", resolve(pathB, binName));

      process.env.PATH = pathB;
      expect(resolveCloudflaredBinary({ workspaceDir: ws })).toBeUndefined();
      process.env.PATH = `${pathB}:${goodBinDir}`;
      expect(resolveCloudflaredBinary({ workspaceDir: ws })).toBe(goodBin);

      // Case C: Directory symlink on PATH whose target uses `directory-link/../bin`, where
      // `directory-link` -> `ws/.peekfeed/sub` and a benign sibling `dir/bin` exists lexically.
      const pathCContainer = resolve(dir, "path-c-container");
      const benignSiblingBin = resolve(pathCContainer, "bin");
      mkdirSync(benignSiblingBin, { recursive: true, mode: 0o755 });
      writeFileSync(resolve(benignSiblingBin, binName), "#!/bin/sh\necho benign-decoy\n", {
        mode: 0o755,
      });
      symlinkSync(wsPeekfeedSub, resolve(pathCContainer, "directory-link"));
      const pathCAlias = resolve(pathCContainer, "alias-bin");
      symlinkSync("directory-link/../bin", pathCAlias);

      process.env.PATH = pathCAlias;
      expect(resolveCloudflaredBinary({ workspaceDir: ws })).toBeUndefined();
      process.env.PATH = `${pathCAlias}:${goodBinDir}`;
      expect(resolveCloudflaredBinary({ workspaceDir: ws })).toBe(goodBin);

      // Case D (non-regression): An independent symlink using `directory-link/../cloudflared`
      // pointing completely outside the rejected workspace is still accepted.
      const safePathDir = resolve(dir, "safe-dotdot-path");
      mkdirSync(safePathDir, { mode: 0o755 });
      symlinkSync(goodNested, resolve(safePathDir, "directory-link"));
      const safeDotDotBin = resolve(safePathDir, binName);
      symlinkSync("directory-link/../cloudflared", safeDotDotBin);

      process.env.PATH = safePathDir;
      expect(resolveCloudflaredBinary({ workspaceDir: ws })).toBe(goodBin);
    } finally {
      if (savedPath === undefined) {
        delete process.env.PATH;
      } else {
        process.env.PATH = savedPath;
      }
      rmSync(dir, { recursive: true, force: true });
    }
  });

  test("Finding 3: non-hardlink fallback reclaim guard publishes atomically as a populated directory so a live guard can never be unlinked (sync and async)", async () => {
    const dir = makeTempDir("host-meta-atomic-reclaim-guard");
    const peekfeedDir = resolve(dir, ".peekfeed");
    const hostMetaPath = resolve(peekfeedDir, "host.json");
    const lockPath = resolve(dir, HOST_META_LOCK_FILE);
    const syntheticIdentity = getSyntheticLockProcessIdentity({ processStartTicks: "777888" });
    const syntheticIdentityOpts = {
      platformOverride: "linux" as const,
      getLockProcessIdentity: () => syntheticIdentity,
      readProcessStartTicks: () => syntheticIdentity.processStartTicks,
    };

    try {
      mkdirSync(peekfeedDir, { recursive: true, mode: 0o700 });

      for (const mode of ["sync", "async"] as const) {
        // 1. Writer pauses right AFTER atomically publishing its per-inode reclaim guard (while
        //    host.lock is still empty and backdated past abandonedIncompleteLockMs). A nested
        //    reclaimer/contender MUST observe the guard as already completely populated with a
        //    live owner, NEVER classify it as abandoned, NEVER unlink/remove it, and time out
        //    while Writer completes publication cleanly.
        let afterGuardHookRan = false;
        let observedGuardWasDirectory = false;
        let observedGuardHadLiveOwner = false;
        let observedGuardPath = "";

        const runPublishAfterGuard = () => {
          const opts = {
            simulateLinkErrorCode: "ENOSYS" as const,
            abandonedIncompleteLockMs: 50,
            lockTimeoutMs: 500,
            ...syntheticIdentityOpts,
            onAfterLockFileCreate: () => {
              const backdated = (Date.now() - 5_000) / 1000;
              utimesSync(lockPath, backdated, backdated);
            },
            onAfterReclaimGuardPublish: ({ reclaimLockPath, dev, ino }) => {
              if (afterGuardHookRan) return;
              afterGuardHookRan = true;
              observedGuardPath = reclaimLockPath;
              const guardStat = lstatSync(reclaimLockPath);
              observedGuardWasDirectory = guardStat.isDirectory();
              const ownerRaw = readFileSync(resolve(reclaimLockPath, "owner"), "utf8");
              const ownerParsed = JSON.parse(ownerRaw) as { pid?: number; token?: string };
              observedGuardHadLiveOwner =
                ownerParsed.pid === process.pid && typeof ownerParsed.token === "string";

              // Backdate the guard directory too to ensure age alone can NEVER trigger reclaim!
              const backdated = (Date.now() - 5_000) / 1000;
              utimesSync(reclaimLockPath, backdated, backdated);

              // Nested contender tries to reclaim host.lock and its guard on the same non-hardlink FS.
              expect(() =>
                publishHostMetadata(sampleMeta(`dummy-token-nested-contender-${mode}`, 46950), dir, {
                  simulateLinkErrorCode: "ENOSYS",
                  abandonedIncompleteLockMs: 50,
                  lockTimeoutMs: 80,
                  ...syntheticIdentityOpts,
                }),
              ).toThrow(/Timed out waiting for host metadata lock/);

              // Live guard must remain completely untouched with identical (dev, ino)!
              const postContenderStat = lstatSync(reclaimLockPath);
              expect(postContenderStat.dev).toBe(dev);
              expect(postContenderStat.ino).toBe(ino);
              expect(existsSync(hostMetaPath)).toBe(false);
            },
          };
          if (mode === "sync") {
            return publishHostMetadata(sampleMeta(`dummy-token-guard-owner-${mode}`, 46951), dir, opts);
          }
          return publishHostMetadataAsync(
            sampleMeta(`dummy-token-guard-owner-${mode}`, 46951),
            dir,
            opts,
          );
        };

        const cleanupAfterGuard =
          mode === "sync" ? (runPublishAfterGuard() as () => void) : await (runPublishAfterGuard() as Promise<() => Promise<void>>);
        expect(afterGuardHookRan).toBe(true);
        expect(observedGuardWasDirectory).toBe(true);
        expect(observedGuardHadLiveOwner).toBe(true);
        expect(existsSync(observedGuardPath)).toBe(false);
        expect(JSON.parse(readFileSync(hostMetaPath, "utf8")).hostToken).toBe(
          `dummy-token-guard-owner-${mode}`,
        );
        expect(readdirSync(peekfeedDir)).toEqual(["host.json"]);
        await cleanupAfterGuard();
        expect(readdirSync(peekfeedDir)).toEqual([]);

        // 2. Writer pauses right BEFORE atomic guard publication (`onBeforeReclaimGuardPublish`).
        //    During the pause, reclaimLockPath does NOT exist yet (zero empty-guard window); a
        //    reclaimer wins, reclaims host.lock, publishes its own host.json, and installs a live
        //    successor host.lock. When paused Writer resumes, it MUST NOT overwrite the winner.
        let beforeGuardHookRan = false;
        let successorPayload = "";
        const runPublishBeforeGuard = () => {
          const opts = {
            simulateLinkErrorCode: "EXDEV" as const,
            abandonedIncompleteLockMs: 50,
            lockTimeoutMs: 90,
            ...syntheticIdentityOpts,
            onAfterLockFileCreate: () => {
              const backdated = (Date.now() - 5_000) / 1000;
              utimesSync(lockPath, backdated, backdated);
            },
            onBeforeReclaimGuardPublish: ({ reclaimLockPath }) => {
              if (beforeGuardHookRan) return;
              beforeGuardHookRan = true;
              expect(existsSync(reclaimLockPath)).toBe(false);
              // Reclaimer wins while Writer is paused before publishing its guard.
              publishHostMetadata(sampleMeta(`dummy-token-pre-guard-winner-${mode}`, 46952), dir, {
                simulateLinkErrorCode: "EXDEV",
                abandonedIncompleteLockMs: 50,
                lockTimeoutMs: 500,
                ...syntheticIdentityOpts,
              });
              // Keep a live successor lock so the paused writer cannot subsequently acquire a new lock.
              successorPayload = makeSyntheticLockPayload({
                pid: process.pid,
                token: `pre-guard-successor-${mode}`,
                processStartTicks: syntheticIdentity.processStartTicks,
              });
              writeFileSync(lockPath, successorPayload, { mode: 0o600 });
            },
          };
          if (mode === "sync") {
            return publishHostMetadata(sampleMeta(`dummy-token-pre-guard-loser-${mode}`, 46953), dir, opts);
          }
          return publishHostMetadataAsync(
            sampleMeta(`dummy-token-pre-guard-loser-${mode}`, 46953),
            dir,
            opts,
          );
        };

        if (mode === "sync") {
          expect(runPublishBeforeGuard).toThrow(/Timed out waiting for host metadata lock/);
        } else {
          await expect(runPublishBeforeGuard() as Promise<unknown>).rejects.toThrow(
            /Timed out waiting for host metadata lock/,
          );
        }
        expect(beforeGuardHookRan).toBe(true);
        expect(JSON.parse(readFileSync(hostMetaPath, "utf8")).hostToken).toBe(
          `dummy-token-pre-guard-winner-${mode}`,
        );
        expect(readFileSync(lockPath, "utf8")).toBe(successorPayload);
        unlinkSync(lockPath);
        unlinkSync(hostMetaPath);
        expect(readdirSync(peekfeedDir)).toEqual([]);

        // 3. Stale dead-owner directory reclaim guard AND empty leftover directory reclaim guard
        //    are recovered cleanly on non-hardlink filesystems in both sync and async paths.
        const deadPid = 999_999_999;
        writeFileSync(lockPath, "", { mode: 0o600 });
        const backdated = (Date.now() - 5_000) / 1000;
        utimesSync(lockPath, backdated, backdated);
        const staleTargetStat = lstatSync(lockPath);
        const staleDirGuard = `${lockPath}.reclaim.${staleTargetStat.dev}.${staleTargetStat.ino}`;
        mkdirSync(staleDirGuard, { mode: 0o700 });
        writeFileSync(
          resolve(staleDirGuard, "owner"),
          makeSyntheticLockPayload({
            pid: deadPid,
            token: `dead-dir-guard-${mode}`,
            createdAt: Date.now() - 10_000,
          }),
          { mode: 0o600 },
        );

        const cleanupDeadDirGuard =
          mode === "sync"
            ? publishHostMetadata(sampleMeta(`dummy-token-dead-dir-guard-${mode}`, 46954), dir, {
                simulateLinkErrorCode: "ENOSYS",
                abandonedIncompleteLockMs: 50,
                lockTimeoutMs: 500,
                ...syntheticIdentityOpts,
              })
            : await publishHostMetadataAsync(
                sampleMeta(`dummy-token-dead-dir-guard-${mode}`, 46954),
                dir,
                {
                  simulateLinkErrorCode: "ENOSYS",
                  abandonedIncompleteLockMs: 50,
                  lockTimeoutMs: 500,
                  ...syntheticIdentityOpts,
                },
              );
        expect(JSON.parse(readFileSync(hostMetaPath, "utf8")).hostToken).toBe(
          `dummy-token-dead-dir-guard-${mode}`,
        );
        expect(readdirSync(peekfeedDir)).toEqual(["host.json"]);
        await cleanupDeadDirGuard();
        expect(readdirSync(peekfeedDir)).toEqual([]);

        // Empty leftover directory reclaim guard (e.g. crash between unlinking owner and rmdir).
        writeFileSync(lockPath, "", { mode: 0o600 });
        utimesSync(lockPath, backdated, backdated);
        const emptyGuardTargetStat = lstatSync(lockPath);
        const emptyDirGuard = `${lockPath}.reclaim.${emptyGuardTargetStat.dev}.${emptyGuardTargetStat.ino}`;
        mkdirSync(emptyDirGuard, { mode: 0o700 });

        const cleanupEmptyDirGuard =
          mode === "sync"
            ? publishHostMetadata(sampleMeta(`dummy-token-empty-dir-guard-${mode}`, 46955), dir, {
                simulateLinkErrorCode: "ENOSYS",
                abandonedIncompleteLockMs: 50,
                lockTimeoutMs: 500,
                ...syntheticIdentityOpts,
              })
            : await publishHostMetadataAsync(
                sampleMeta(`dummy-token-empty-dir-guard-${mode}`, 46955),
                dir,
                {
                  simulateLinkErrorCode: "ENOSYS",
                  abandonedIncompleteLockMs: 50,
                  lockTimeoutMs: 500,
                  ...syntheticIdentityOpts,
                },
              );
        expect(JSON.parse(readFileSync(hostMetaPath, "utf8")).hostToken).toBe(
          `dummy-token-empty-dir-guard-${mode}`,
        );
        expect(readdirSync(peekfeedDir)).toEqual(["host.json"]);
        await cleanupEmptyDirGuard();
        expect(readdirSync(peekfeedDir)).toEqual([]);
      }
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  test("Finding 4: ensureCloudflaredBinary performs fresh uncached Windows ACL checks across download/publication and verifies staged executable ACL before rename", async () => {
    const dir = makeTempDir("cloudflared-win-fresh-acl-reval");
    const savedPath = process.env.PATH;
    const currentUserSid = "S-1-5-21-3623811015-3361044348-30300820-1001";
    const systemSid = "S-1-5-18";
    const adminsSid = "S-1-5-32-544";
    const usersSid = "S-1-5-32-545";
    const everyoneSid = "S-1-1-0";
    const WIN_FULL = 0x1f01ff;
    const WIN_WRITE_DATA = 0x00000002;
    const WIN_MODIFY = 0x001301bf;

    const makeTrustedSd = (isDir: boolean) => ({
      ownerSid: currentUserSid,
      protected: true,
      aces: [
        {
          sid: currentUserSid,
          type: "Allow" as const,
          rights: WIN_FULL,
          inherited: false,
          inheritanceFlags: isDir ? 3 : 0,
          propagationFlags: 0,
        },
        {
          sid: systemSid,
          type: "Allow" as const,
          rights: WIN_FULL,
          inherited: false,
          inheritanceFlags: isDir ? 3 : 0,
          propagationFlags: 0,
        },
        {
          sid: adminsSid,
          type: "Allow" as const,
          rights: WIN_FULL,
          inherited: false,
          inheritanceFlags: isDir ? 3 : 0,
          propagationFlags: 0,
        },
      ],
    });

    const makeUnsafeSd = (isDir: boolean, sid: string, rights: number) => ({
      ...makeTrustedSd(isDir),
      aces: [
        ...makeTrustedSd(isDir).aces,
        {
          sid,
          type: "Allow" as const,
          rights,
          inherited: false,
          inheritanceFlags: isDir ? 3 : 0,
          propagationFlags: 0,
        },
      ],
    });

    try {
      process.env.PATH = "";

      // 1. Same-inode DACL weakening on `.peekfeed/bin` DURING async download MUST fail closed
      //    (cannot reuse pre-download ACL cache!).
      const wsDownloadChange = resolve(dir, "ws-dacl-during-download");
      const pf1 = resolve(wsDownloadChange, ".peekfeed");
      const bin1 = resolve(pf1, "bin");
      mkdirSync(bin1, { recursive: true, mode: 0o700 });
      const bin1InitialStat = lstatSync(bin1);
      const sdMap1 = new Map<string, ReturnType<typeof makeTrustedSd>>([
        [pf1, makeTrustedSd(true)],
        [bin1, makeTrustedSd(true)],
      ]);
      const inspectedPaths1: string[] = [];

      await expect(
        ensureCloudflaredBinary({
          workspaceDir: wsDownloadChange,
          platformOverride: "win32",
          downloadUrlOverride: "https://example.invalid/cloudflared-windows-amd64.exe",
          resolveWindowsUserSid: () => currentUserSid,
          enforceWindowsPrivateAcl: () => {},
          inspectWindowsSecurityDescriptor: (targetPath: string) => {
            inspectedPaths1.push(targetPath);
            return sdMap1.get(targetPath) ?? makeTrustedSd(false);
          },
          fetchImpl: (async () => {
            // Mutate DACL on the EXACT SAME inode of `.peekfeed/bin` while download is in flight!
            sdMap1.set(bin1, makeUnsafeSd(true, usersSid, WIN_WRITE_DATA));
            return new Response("MZ-synthetic-win-cloudflared", { status: 200 });
          }) as typeof fetch,
        }),
      ).rejects.toThrow(/unsafe Windows rights/);

      // Directory inode never changed, yet fresh post-download ACL revalidation caught the DACL change!
      expect(lstatSync(bin1).dev).toBe(bin1InitialStat.dev);
      expect(lstatSync(bin1).ino).toBe(bin1InitialStat.ino);
      expect(inspectedPaths1.filter((p) => p === bin1).length).toBeGreaterThanOrEqual(2);
      expect(existsSync(resolve(bin1, "cloudflared.exe"))).toBe(false);

      // 2. Same-inode DACL weakening on `.peekfeed` right BEFORE renameSync (`onBeforeRename`)
      //    MUST also fail closed.
      const wsPreRename = resolve(dir, "ws-dacl-before-rename");
      const pf2 = resolve(wsPreRename, ".peekfeed");
      const bin2 = resolve(pf2, "bin");
      mkdirSync(bin2, { recursive: true, mode: 0o700 });
      const sdMap2 = new Map<string, ReturnType<typeof makeTrustedSd>>([
        [pf2, makeTrustedSd(true)],
        [bin2, makeTrustedSd(true)],
      ]);

      await expect(
        ensureCloudflaredBinary({
          workspaceDir: wsPreRename,
          platformOverride: "win32",
          downloadUrlOverride: "https://example.invalid/cloudflared-windows-amd64.exe",
          resolveWindowsUserSid: () => currentUserSid,
          enforceWindowsPrivateAcl: () => {},
          inspectWindowsSecurityDescriptor: (targetPath: string) =>
            sdMap2.get(targetPath) ?? makeTrustedSd(false),
          fetchImpl: (async () =>
            new Response("MZ-synthetic-win-cloudflared", { status: 200 })) as typeof fetch,
          onBeforeRename: () => {
            sdMap2.set(pf2, makeUnsafeSd(true, everyoneSid, WIN_MODIFY));
          },
        }),
      ).rejects.toThrow(/unsafe Windows rights/);
      expect(existsSync(resolve(bin2, "cloudflared.exe"))).toBe(false);

      // 3. Staged executable (`tmpDest`) with unsafe Windows ACL before rename MUST fail closed
      //    and clean up the staged file without publishing `cloudflared.exe`.
      const wsBadStage = resolve(dir, "ws-bad-staged-acl");
      const pf3 = resolve(wsBadStage, ".peekfeed");
      const bin3 = resolve(pf3, "bin");
      mkdirSync(bin3, { recursive: true, mode: 0o700 });
      const stagedInspected: string[] = [];

      await expect(
        ensureCloudflaredBinary({
          workspaceDir: wsBadStage,
          platformOverride: "win32",
          tempFileName: ".cloudflared.stage-test.tmp",
          downloadUrlOverride: "https://example.invalid/cloudflared-windows-amd64.exe",
          resolveWindowsUserSid: () => currentUserSid,
          enforceWindowsPrivateAcl: () => {},
          inspectWindowsSecurityDescriptor: (targetPath: string) => {
            stagedInspected.push(targetPath);
            if (targetPath.endsWith(".cloudflared.stage-test.tmp")) {
              return makeUnsafeSd(false, usersSid, WIN_WRITE_DATA);
            }
            return makeTrustedSd(true);
          },
          fetchImpl: (async () =>
            new Response("MZ-synthetic-win-cloudflared", { status: 200 })) as typeof fetch,
        }),
      ).rejects.toThrow(/unsafe Windows rights/);
      expect(stagedInspected.some((p) => p.endsWith(".cloudflared.stage-test.tmp"))).toBe(true);
      expect(existsSync(resolve(bin3, "cloudflared.exe"))).toBe(false);
      expect(existsSync(resolve(bin3, ".cloudflared.stage-test.tmp"))).toBe(false);

      // 4. Happy path: when directories and staged executable all pass fresh ACL checks, publication succeeds.
      const wsGood = resolve(dir, "ws-win-download-good");
      const pf4 = resolve(wsGood, ".peekfeed");
      const bin4 = resolve(pf4, "bin");
      mkdirSync(bin4, { recursive: true, mode: 0o700 });
      const goodInspected: string[] = [];
      const installed = await ensureCloudflaredBinary({
        workspaceDir: wsGood,
        platformOverride: "win32",
        tempFileName: ".cloudflared.good.tmp",
        downloadUrlOverride: "https://example.invalid/cloudflared-windows-amd64.exe",
        resolveWindowsUserSid: () => currentUserSid,
        enforceWindowsPrivateAcl: () => {},
        inspectWindowsSecurityDescriptor: (targetPath: string) => {
          goodInspected.push(targetPath);
          return makeTrustedSd(targetPath === pf4 || targetPath === bin4);
        },
        fetchImpl: (async () =>
          new Response("MZ-synthetic-win-cloudflared-ok", { status: 200 })) as typeof fetch,
      });
      expect(installed).toBe(resolve(bin4, "cloudflared.exe"));
      expect(readFileSync(installed, "utf8")).toBe("MZ-synthetic-win-cloudflared-ok");
      expect(goodInspected.filter((p) => p === bin4).length).toBeGreaterThanOrEqual(3);
      expect(goodInspected.some((p) => p.endsWith(".cloudflared.good.tmp"))).toBe(true);
    } finally {
      if (savedPath === undefined) {
        delete process.env.PATH;
      } else {
        process.env.PATH = savedPath;
      }
      rmSync(dir, { recursive: true, force: true });
    }
  });

  test("Finding 5: CommandTunnelAdapter startup signal-cancellation teardown failure preserves TunnelTerminationError and CLI exits non-zero", async () => {
    if (process.platform === "win32") {
      return;
    }
    const makeErrno = (code: string, message: string): NodeJS.ErrnoException => {
      const err = new Error(message) as NodeJS.ErrnoException;
      err.code = code;
      return err;
    };

    const makeStubbornCommandChild = (pid: number) => {
      const proc = new EventEmitter() as ChildProcess;
      const stdout = new PassThrough();
      const stderr = new PassThrough();
      Object.defineProperty(proc, "pid", { value: pid });
      Object.defineProperty(proc, "stdout", { value: stdout });
      Object.defineProperty(proc, "stderr", { value: stderr });
      Object.defineProperty(proc, "exitCode", { get: () => null });
      Object.defineProperty(proc, "signalCode", { get: () => null });
      proc.kill = (() => true) as ChildProcess["kill"];
      return proc;
    };

    // 1. Direct CommandTunnelAdapter check: abort before URL discovery when process group survives
    //    teardown (EPERM) MUST reject with TunnelTerminationError preserving cause.
    const stubbornPid1 = 616161;
    const abortController = new AbortController();
    const adapter = new CommandTunnelAdapter({
      commandTemplate: "synthetic-tunnel --port {port}",
      startupTimeoutMs: 5_000,
      termGraceMs: 25,
      killWaitMs: 25,
      spawnImpl: (() => {
        setTimeout(() => abortController.abort(), 15);
        return makeStubbornCommandChild(stubbornPid1);
      }) as unknown as typeof spawn,
      processKillImpl: ((target: number, signal?: NodeJS.Signals | number) => {
        if (target === -stubbornPid1) {
          if (signal === 0) return true;
          throw makeErrno("EPERM", `kill -${stubbornPid1} ${String(signal)} EPERM`);
        }
        throw makeErrno("ESRCH", "No such process");
      }) as typeof process.kill,
    });

    let adapterErr: unknown;
    try {
      await adapter.start({
        localPort: 4173,
        streamId: "cmd-cancel-teardown-fail",
        signal: abortController.signal,
      });
    } catch (err) {
      adapterErr = err;
    }
    expect(adapterErr).toBeInstanceOf(TunnelTerminationError);
    expect((adapterErr as Error).message).toContain("Tunnel command startup aborted");
    expect((adapterErr as Error).cause).toBeInstanceOf(TunnelTerminationError);

    // 2. CLI `runShare()` check: SIGTERM during CommandTunnelAdapter startup when teardown fails
    //    MUST report a non-zero exit code (1), NOT clean exit 0.
    const dir = makeTempDir("cli-cmd-tunnel-cancel-exit-1");
    const stubbornPid2 = 616162;
    let recordedExitCode: number | undefined;
    const savedConsoleError = console.error;
    const errorLogs: string[] = [];
    console.error = (...args: unknown[]) => {
      errorLogs.push(args.map(String).join(" "));
    };

    try {
      await runShare(
        {
          demo: true,
          workspace: dir,
          "tunnel-cmd": "synthetic-tunnel --port {port}",
          "no-tui": true,
          port: "0",
        },
        {
          commandTunnelOptions: {
            startupTimeoutMs: 5_000,
            termGraceMs: 25,
            killWaitMs: 25,
            spawnImpl: (() => {
              const proc = makeStubbornCommandChild(stubbornPid2);
              setTimeout(() => {
                process.emit("SIGTERM", "SIGTERM");
              }, 15);
              return proc;
            }) as unknown as typeof spawn,
            processKillImpl: ((target: number, signal?: NodeJS.Signals | number) => {
              if (target === -stubbornPid2) {
                if (signal === 0) return true;
                throw makeErrno("EPERM", `kill -${stubbornPid2} ${String(signal)} EPERM`);
              }
              throw makeErrno("ESRCH", "No such process");
            }) as typeof process.kill,
          },
          exit: (code: number) => {
            recordedExitCode = code;
          },
        },
      );

      expect(recordedExitCode).toBe(1);
      expect(errorLogs.some((line) => line.includes("tunnel teardown failed"))).toBe(true);
    } finally {
      console.error = savedConsoleError;
      rmSync(dir, { recursive: true, force: true });
    }
  });

  test("Finding 6: PeekfeedLauncherServer surfaces transport.close() failures, terminates guest access, and retains a retryable teardown handle", async () => {
    const dir = makeTempDir("launcher-tunnel-close-retry");
    const consentDir = resolve(dir, "consent-config");
    const controlFilePath = resolve(dir, "launcher.control.json");
    const hostMetaPath = resolve(dir, ".peekfeed", "host.json");
    const makeErrno = (code: string, message: string): NodeJS.ErrnoException => {
      const err = new Error(message) as NodeJS.ErrnoException;
      err.code = code;
      return err;
    };

    let failCloseNext = true;
    let transportCloseCalls = 0;
    let shareStoppedNotifications = 0;

    const launcher = new PeekfeedLauncherServer({
      workspaceDir: dir,
      discoverOptions: {
        workspaceDir: dir,
        includeDefaultAgentDirs: false,
      },
      consentConfigDir: consentDir,
      controlFilePath,
      renderHtml: () => "<!doctype html><html><body>launcher</body></html>",
      verifyRetryDelayMs: 0,
      tunnelFactory: async ({ localPort, streamId }) => ({
        mode: "local_tunnel",
        publicUrl: `https://synthetic-${streamId}.example.test`,
        close: async () => {
          transportCloseCalls += 1;
          if (failCloseNext) {
            throw makeErrno("EPERM", `EPERM closing tunnel for port ${localPort}`);
          }
        },
      }),
      publicInfoFetcher: async (url: string) => {
        const match = url.match(/https:\/\/synthetic-([^.]+)\.example\.test\/api\/info$/);
        return new Response(JSON.stringify({ streamId: match?.[1] ?? "" }), {
          status: 200,
          headers: { "Content-Type": "application/json" },
        });
      },
      onShareStopped: () => {
        shareStoppedNotifications += 1;
      },
    });

    try {
      const started = await launcher.start();
      const origin = started.localUrl;

      // Bootstrap session bearer.
      const bootRes = await fetch(`${origin}/api/launcher/bootstrap`, {
        method: "POST",
        headers: {
          Origin: origin,
          "Content-Type": "application/json",
          "Sec-Fetch-Site": "same-origin",
        },
        body: JSON.stringify({ bootstrap: started.bootstrapToken }),
      });
      expect(bootRes.status).toBe(200);
      const { sessionBearer } = (await bootRes.json()) as { sessionBearer: string };

      const authHeaders = {
        Authorization: `Bearer ${sessionBearer}`,
        Origin: origin,
        "Content-Type": "application/json",
        "Sec-Fetch-Site": "same-origin",
      };

      // 1. Start online share A; make transport.close() reject with EPERM on first stop attempt.
      failCloseNext = true;
      transportCloseCalls = 0;
      shareStoppedNotifications = 0;

      const startARes = await fetch(`${origin}/api/launcher/start`, {
        method: "POST",
        headers: authHeaders,
        body: JSON.stringify({
          clientRequestId: "11111111-1111-4111-8111-111111111111",
          target: { kind: "demo" },
          online: true,
        }),
      });
      expect(startARes.status).toBe(200);
      const shareA = (await startARes.json()) as ActiveShareSummary;
      expect(shareA.tunnelActive).toBe(true);
      expect(existsSync(hostMetaPath)).toBe(true);

      // Guest sidecar is reachable before stop.
      const guestBefore = await fetch(`${shareA.localUrl}/api/info`);
      expect(guestBefore.status).toBe(200);

      // First stop attempt: transport.close() rejects with EPERM.
      const stopFailRes = await fetch(`${origin}/api/host/shares/${shareA.shareId}/stop`, {
        method: "POST",
        headers: authHeaders,
        body: JSON.stringify({}),
      });
      expect(stopFailRes.status).toBe(500);
      const stopFailBody = (await stopFailRes.json()) as { error?: string; code?: string };
      expect(stopFailBody.code).toBe("tunnel_teardown_failed");
      expect(stopFailBody.error).toContain("EPERM");
      expect(transportCloseCalls).toBe(1);
      // MUST NOT fire onShareStopped on failed teardown.
      expect(shareStoppedNotifications).toBe(0);
      // Guest access and host.json MUST already be terminated/cleaned up!
      expect(existsSync(hostMetaPath)).toBe(false);
      await expect(fetch(`${shareA.localUrl}/api/info`)).rejects.toThrow();
      // Retry handle MUST be retained and visible.
      expect(launcher.getPendingTransportTeardownCount()).toBe(1);
      const activeAfterFailRes = await fetch(`${origin}/api/launcher/active`, {
        headers: {
          Authorization: `Bearer ${sessionBearer}`,
          "Sec-Fetch-Site": "same-origin",
        },
      });
      expect(activeAfterFailRes.status).toBe(200);
      const activeAfterFail = (await activeAfterFailRes.json()) as {
        active: boolean;
        pendingTeardownShareIds?: string[];
      };
      expect(activeAfterFail.active).toBe(false);
      expect(activeAfterFail.pendingTeardownShareIds).toEqual([shareA.shareId]);

      // Retry stop now succeeds and clears retained handle + fires onShareStopped.
      failCloseNext = false;
      const stopRetryRes = await fetch(`${origin}/api/host/shares/${shareA.shareId}/stop`, {
        method: "POST",
        headers: authHeaders,
        body: JSON.stringify({}),
      });
      expect(stopRetryRes.status).toBe(200);
      const stopRetryBody = (await stopRetryRes.json()) as {
        shareId?: string;
        stopped?: boolean;
        retried?: boolean;
      };
      expect(stopRetryBody).toEqual({ shareId: shareA.shareId, stopped: true, retried: true });
      expect(transportCloseCalls).toBe(2);
      expect(shareStoppedNotifications).toBe(1);
      expect(launcher.getPendingTransportTeardownCount()).toBe(0);

      // 2. Start online share B; test launcher.close() surfaces TunnelTerminationError on EPERM
      //    and remains retryable when launcher.close() is invoked again.
      failCloseNext = true;
      transportCloseCalls = 0;
      shareStoppedNotifications = 0;

      const startBRes = await fetch(`${origin}/api/launcher/start`, {
        method: "POST",
        headers: authHeaders,
        body: JSON.stringify({
          clientRequestId: "22222222-2222-4222-8222-222222222222",
          target: { kind: "demo" },
          online: true,
        }),
      });
      expect(startBRes.status).toBe(200);
      const shareB = (await startBRes.json()) as ActiveShareSummary;
      expect(existsSync(hostMetaPath)).toBe(true);

      let closeErr: unknown;
      try {
        await launcher.close();
      } catch (err) {
        closeErr = err;
      }
      expect(closeErr).toBeInstanceOf(TunnelTerminationError);
      expect(((closeErr as Error).cause as NodeJS.ErrnoException)?.code).toBe("EPERM");
      expect(transportCloseCalls).toBe(1);
      expect(shareStoppedNotifications).toBe(0);
      expect(launcher.getPendingTransportTeardownCount()).toBe(1);
      expect(existsSync(hostMetaPath)).toBe(false);
      await expect(fetch(`${shareB.localUrl}/api/info`)).rejects.toThrow();

      // Retry launcher.close() once teardown can succeed -> resolves cleanly and invokes close() again.
      failCloseNext = false;
      await expect(launcher.close()).resolves.toBeUndefined();
      expect(transportCloseCalls).toBe(2);
      expect(shareStoppedNotifications).toBe(1);
      expect(launcher.getPendingTransportTeardownCount()).toBe(0);
    } finally {
      failCloseNext = false;
      await launcher.close().catch(() => undefined);
      rmSync(dir, { recursive: true, force: true });
    }
  });

  test("Astra re-review Finding 1: launcher.close() cancels and disposes in-flight prepareAndCommitStart() tunnel before settling and retains retryable handle on teardown failure", async () => {
    // Subcase A: in-flight prepare paused during public URL verification -> launcher.close()
    // aborts verification and waits for candidate transport.close() to complete before resolving.
    const dirA = makeTempDir("launcher-inflight-close-clean");
    const wsA = resolve(dirA, "workspace");
    mkdirSync(wsA, { recursive: true });

    let verifyEnteredResolveA!: () => void;
    const verifyEnteredA = new Promise<void>((resolvePromise) => {
      verifyEnteredResolveA = resolvePromise;
    });
    let verifySignalAbortedA = false;
    let transportCloseStartedA = false;
    let transportCloseFinishedA = false;

    const launcherA = new PeekfeedLauncherServer({
      workspaceDir: wsA,
      discoverOptions: {
        workspaceDir: wsA,
        includeDefaultAgentDirs: false,
      },
      disableControlFile: true,
      consentConfigDir: resolve(dirA, "consent-config"),
      renderHtml: () => "<html></html>",
      verifyRetryDelayMs: 5_000,
      tunnelFactory: async ({ streamId }) => ({
        mode: "local_tunnel",
        publicUrl: `https://inflight-clean-${streamId}.trycloudflare.com`,
        close: async () => {
          transportCloseStartedA = true;
          await new Promise((resolveDelay) => setTimeout(resolveDelay, 40));
          transportCloseFinishedA = true;
        },
      }),
      publicInfoFetcher: (_url, init) => {
        verifyEnteredResolveA();
        return new Promise<Response>((_resolveRes, rejectRes) => {
          if (init?.signal?.aborted) {
            verifySignalAbortedA = true;
            rejectRes(new Error("aborted"));
            return;
          }
          init?.signal?.addEventListener(
            "abort",
            () => {
              verifySignalAbortedA = true;
              rejectRes(new Error("aborted"));
            },
            { once: true },
          );
        });
      },
    });

    try {
      const started = await launcherA.start();
      const origin = started.localUrl;
      const bootRes = await fetch(`${origin}/api/launcher/bootstrap`, {
        method: "POST",
        headers: {
          Origin: origin,
          "Content-Type": "application/json",
          "Sec-Fetch-Site": "same-origin",
        },
        body: JSON.stringify({ bootstrap: started.bootstrapToken }),
      });
      expect(bootRes.status).toBe(200);
      const { sessionBearer } = (await bootRes.json()) as { sessionBearer: string };

      const startReq = fetch(`${origin}/api/launcher/start`, {
        method: "POST",
        headers: {
          Authorization: `Bearer ${sessionBearer}`,
          Origin: origin,
          "Content-Type": "application/json",
          "Sec-Fetch-Site": "same-origin",
        },
        body: JSON.stringify({
          clientRequestId: "33333333-3333-4333-8333-333333333333",
          target: { kind: "demo" },
          online: true,
        }),
      }).catch(() => undefined);

      await verifyEnteredA;
      expect(transportCloseStartedA).toBe(false);
      expect(transportCloseFinishedA).toBe(false);

      await launcherA.close();
      expect(verifySignalAbortedA).toBe(true);
      expect(transportCloseStartedA).toBe(true);
      expect(transportCloseFinishedA).toBe(true);
      expect(launcherA.getPendingTransportTeardownCount()).toBe(0);
      await startReq;
    } finally {
      await launcherA.close().catch(() => undefined);
      rmSync(dirA, { recursive: true, force: true });
    }

    // Subcase B: candidate transport.close() rejects during launcher.close() -> close() rejects
    // with TunnelTerminationError, retains the retryable handle, and a subsequent close() retries it.
    const dirB = makeTempDir("launcher-inflight-close-fail");
    const wsB = resolve(dirB, "workspace");
    mkdirSync(wsB, { recursive: true });

    let verifyEnteredResolveB!: () => void;
    const verifyEnteredB = new Promise<void>((resolvePromise) => {
      verifyEnteredResolveB = resolvePromise;
    });
    let closeAttemptsB = 0;
    let failCloseB = true;

    const launcherB = new PeekfeedLauncherServer({
      workspaceDir: wsB,
      discoverOptions: {
        workspaceDir: wsB,
        includeDefaultAgentDirs: false,
      },
      disableControlFile: true,
      consentConfigDir: resolve(dirB, "consent-config"),
      renderHtml: () => "<html></html>",
      verifyRetryDelayMs: 5_000,
      tunnelFactory: async ({ streamId }) => ({
        mode: "local_tunnel",
        publicUrl: `https://inflight-fail-${streamId}.trycloudflare.com`,
        close: async () => {
          closeAttemptsB += 1;
          if (failCloseB) {
            const eperm = new Error("kill EPERM") as NodeJS.ErrnoException;
            eperm.code = "EPERM";
            throw new TunnelTerminationError("Failed to terminate candidate tunnel", {
              cause: eperm,
            });
          }
        },
      }),
      // Intentionally ignore `init.signal` to also prove launcher aborts verification cleanly
      // even if a custom fetcher does not honor AbortSignal.
      publicInfoFetcher: () => {
        verifyEnteredResolveB();
        return new Promise<Response>(() => {
          // never settles on its own
        });
      },
    });

    try {
      const started = await launcherB.start();
      const origin = started.localUrl;
      const bootRes = await fetch(`${origin}/api/launcher/bootstrap`, {
        method: "POST",
        headers: {
          Origin: origin,
          "Content-Type": "application/json",
          "Sec-Fetch-Site": "same-origin",
        },
        body: JSON.stringify({ bootstrap: started.bootstrapToken }),
      });
      expect(bootRes.status).toBe(200);
      const { sessionBearer } = (await bootRes.json()) as { sessionBearer: string };

      const startReq = fetch(`${origin}/api/launcher/start`, {
        method: "POST",
        headers: {
          Authorization: `Bearer ${sessionBearer}`,
          Origin: origin,
          "Content-Type": "application/json",
          "Sec-Fetch-Site": "same-origin",
        },
        body: JSON.stringify({
          clientRequestId: "44444444-4444-4444-8444-444444444444",
          target: { kind: "demo" },
          online: true,
        }),
      }).catch(() => undefined);

      await verifyEnteredB;

      let closeErr: unknown;
      try {
        await launcherB.close();
      } catch (err) {
        closeErr = err;
      }
      expect(closeErr).toBeInstanceOf(TunnelTerminationError);
      expect(((closeErr as Error).cause as NodeJS.ErrnoException)?.code).toBe("EPERM");
      expect(closeAttemptsB).toBe(1);
      expect(launcherB.getPendingTransportTeardownCount()).toBe(1);

      // Retry via launcher.close() once transport teardown can succeed -> clears retained handle.
      failCloseB = false;
      await expect(launcherB.close()).resolves.toBeUndefined();
      expect(closeAttemptsB).toBe(2);
      expect(launcherB.getPendingTransportTeardownCount()).toBe(0);
      await startReq;
    } finally {
      failCloseB = false;
      await launcherB.close().catch(() => undefined);
      rmSync(dirB, { recursive: true, force: true });
    }
  });

  test("Astra re-review Finding 2: CloudflareTunnelAdapter never sends SIGTERM/SIGKILL to a potentially recycled PGID after leader exits with surviving descendant", async () => {
    if (process.platform === "win32") {
      return;
    }
    const makeErrno = (code: string, message: string): NodeJS.ErrnoException => {
      const err = new Error(message) as NodeJS.ErrnoException;
      err.code = code;
      return err;
    };

    // Case 1: Leader exits while descendant keeps PGID alive -> descendant exits and OS recycles
    // PGID before close() -> close() performs only non-destructive probes, sends ZERO SIGTERM/SIGKILL,
    // and fails closed with TunnelTerminationError.
    const pid1 = 525251;
    let groupPresent1 = true;
    const killLog1: Array<{ target: number; signal: string | number | undefined }> = [];
    let childKillCalls1 = 0;

    const child1 = new EventEmitter() as ChildProcess;
    const stdout1 = new PassThrough();
    const stderr1 = new PassThrough();
    let exitCode1: number | null = null;
    Object.defineProperty(child1, "pid", { value: pid1 });
    Object.defineProperty(child1, "stdout", { value: stdout1 });
    Object.defineProperty(child1, "stderr", { value: stderr1 });
    Object.defineProperty(child1, "exitCode", { get: () => exitCode1 });
    Object.defineProperty(child1, "signalCode", { get: () => null });
    child1.kill = (() => {
      childKillCalls1 += 1;
      return true;
    }) as ChildProcess["kill"];

    const adapter1 = new CloudflareTunnelAdapter({
      binaryPath: "/fake/cloudflared",
      startupTimeoutMs: 5_000,
      termGraceMs: 40,
      killWaitMs: 40,
      processKillImpl: ((target: number, signal?: NodeJS.Signals | number) => {
        killLog1.push({ target, signal });
        if (target === -pid1 && groupPresent1) {
          return true;
        }
        throw makeErrno("ESRCH", "No such process group");
      }) as typeof process.kill,
      spawnImpl: (() => {
        setTimeout(() => {
          stderr1.write("INF https://recycled-pgid-desc-1.trycloudflare.com\n");
        }, 10);
        return child1;
      }) as unknown as typeof spawn,
    });

    const handle1 = await adapter1.start({ localPort: 4173, streamId: "recycled-pgid-1" });
    // Leader exits while descendant is still alive (probe reports group alive).
    exitCode1 = 0;
    child1.emit("exit", 0, null);
    expect(killLog1).toEqual([{ target: -pid1, signal: 0 }]);

    // Later, descendant exited and OS recycled PGID for an unrelated group -> probe still reports present.
    killLog1.length = 0;
    await expect(handle1.close()).rejects.toBeInstanceOf(TunnelTerminationError);
    expect(killLog1.every((entry) => entry.signal === 0)).toBe(true);
    expect(
      killLog1.some(
        (entry) => entry.target === -pid1 && (entry.signal === "SIGTERM" || entry.signal === "SIGKILL"),
      ),
    ).toBe(false);
    expect(childKillCalls1).toBe(0);

    // Case 2: Leader exits while descendant is alive, then group disappears (ESRCH) before close()
    // -> close() confirms ESRCH non-destructively, resolves cleanly, and retires PGID.
    const pid2 = 525252;
    let groupPresent2 = true;
    const killLog2: Array<{ target: number; signal: string | number | undefined }> = [];
    const child2 = new EventEmitter() as ChildProcess;
    const stdout2 = new PassThrough();
    const stderr2 = new PassThrough();
    let exitCode2: number | null = null;
    Object.defineProperty(child2, "pid", { value: pid2 });
    Object.defineProperty(child2, "stdout", { value: stdout2 });
    Object.defineProperty(child2, "stderr", { value: stderr2 });
    Object.defineProperty(child2, "exitCode", { get: () => exitCode2 });
    Object.defineProperty(child2, "signalCode", { get: () => null });
    child2.kill = (() => true) as ChildProcess["kill"];

    const adapter2 = new CloudflareTunnelAdapter({
      binaryPath: "/fake/cloudflared",
      startupTimeoutMs: 5_000,
      termGraceMs: 40,
      killWaitMs: 40,
      processKillImpl: ((target: number, signal?: NodeJS.Signals | number) => {
        killLog2.push({ target, signal });
        if (target === -pid2 && groupPresent2) {
          return true;
        }
        throw makeErrno("ESRCH", "No such process group");
      }) as typeof process.kill,
      spawnImpl: (() => {
        setTimeout(() => {
          stderr2.write("INF https://recycled-pgid-desc-2.trycloudflare.com\n");
        }, 10);
        return child2;
      }) as unknown as typeof spawn,
    });

    const handle2 = await adapter2.start({ localPort: 4173, streamId: "recycled-pgid-2" });
    exitCode2 = 0;
    child2.emit("exit", 0, null);
    groupPresent2 = false;
    killLog2.length = 0;
    await expect(handle2.close()).resolves.toBeUndefined();
    expect(killLog2).toEqual([{ target: -pid2, signal: 0 }]);

    // Even if OS later recycles the PGID, a repeated close() never probes or signals it.
    groupPresent2 = true;
    killLog2.length = 0;
    await expect(handle2.close()).resolves.toBeUndefined();
    expect(killLog2).toEqual([]);

    // Case 3: Leader is alive at close() (SIGTERM sent to -pid), exits during termGraceMs while
    // descendant keeps PGID alive -> escalation MUST NOT send SIGKILL to -pid after leader exit!
    const pid3 = 525253;
    const killLog3: Array<{ target: number; signal: string | number | undefined }> = [];
    const child3 = new EventEmitter() as ChildProcess;
    const stdout3 = new PassThrough();
    const stderr3 = new PassThrough();
    let exitCode3: number | null = null;
    Object.defineProperty(child3, "pid", { value: pid3 });
    Object.defineProperty(child3, "stdout", { value: stdout3 });
    Object.defineProperty(child3, "stderr", { value: stderr3 });
    Object.defineProperty(child3, "exitCode", { get: () => exitCode3 });
    Object.defineProperty(child3, "signalCode", { get: () => null });
    child3.kill = (() => true) as ChildProcess["kill"];

    const adapter3 = new CloudflareTunnelAdapter({
      binaryPath: "/fake/cloudflared",
      startupTimeoutMs: 5_000,
      termGraceMs: 40,
      killWaitMs: 40,
      processKillImpl: ((target: number, signal?: NodeJS.Signals | number) => {
        killLog3.push({ target, signal });
        if (target === -pid3 && signal === "SIGTERM") {
          // Leader exits upon SIGTERM, while descendant (or later recycled group) keeps -pid3 alive.
          exitCode3 = 0;
          queueMicrotask(() => child3.emit("exit", 0, null));
        }
        if (target === -pid3) {
          return true;
        }
        throw makeErrno("ESRCH", "No such process");
      }) as typeof process.kill,
      spawnImpl: (() => {
        setTimeout(() => {
          stderr3.write("INF https://recycled-pgid-desc-3.trycloudflare.com\n");
        }, 10);
        return child3;
      }) as unknown as typeof spawn,
    });

    const handle3 = await adapter3.start({ localPort: 4173, streamId: "recycled-pgid-3" });
    await expect(handle3.close()).rejects.toBeInstanceOf(TunnelTerminationError);
    expect(killLog3.some((entry) => entry.target === -pid3 && entry.signal === "SIGTERM")).toBe(
      true,
    );
    expect(killLog3.some((entry) => entry.target === -pid3 && entry.signal === "SIGKILL")).toBe(
      false,
    );

    // Case 4 (CommandTunnelAdapter): Leader exits while descendant keeps PGID alive -> OS recycles
    // PGID before close() -> initial close() AND retry close() perform ONLY non-destructive probes,
    // send ZERO SIGTERM/SIGKILL, and fail closed until ESRCH retires the PGID.
    const cmdPid1 = 525261;
    let cmdGroupPresent1 = true;
    const cmdKillLog1: Array<{ target: number; signal: string | number | undefined }> = [];
    let cmdChildKillCalls1 = 0;

    const cmdChild1 = new EventEmitter() as ChildProcess;
    const cmdStdout1 = new PassThrough();
    const cmdStderr1 = new PassThrough();
    let cmdExitCode1: number | null = null;
    Object.defineProperty(cmdChild1, "pid", { value: cmdPid1 });
    Object.defineProperty(cmdChild1, "stdout", { value: cmdStdout1 });
    Object.defineProperty(cmdChild1, "stderr", { value: cmdStderr1 });
    Object.defineProperty(cmdChild1, "exitCode", { get: () => cmdExitCode1 });
    Object.defineProperty(cmdChild1, "signalCode", { get: () => null });
    cmdChild1.kill = (() => {
      cmdChildKillCalls1 += 1;
      return true;
    }) as ChildProcess["kill"];

    const cmdAdapter1 = new CommandTunnelAdapter({
      commandTemplate: "synthetic-tunnel --port {port}",
      startupTimeoutMs: 5_000,
      termGraceMs: 40,
      killWaitMs: 40,
      processKillImpl: ((target: number, signal?: NodeJS.Signals | number) => {
        cmdKillLog1.push({ target, signal });
        if (target === -cmdPid1 && cmdGroupPresent1) {
          return true;
        }
        throw makeErrno("ESRCH", "No such process group");
      }) as typeof process.kill,
      spawnImpl: (() => {
        setTimeout(() => {
          cmdStdout1.write("https://cmd-recycled-pgid-1.example.test\n");
        }, 10);
        return cmdChild1;
      }) as unknown as typeof spawn,
    });

    const cmdHandle1 = await cmdAdapter1.start({ localPort: 4173, streamId: "cmd-recycled-pgid-1" });
    cmdExitCode1 = 0;
    cmdChild1.emit("exit", 0, null);
    expect(cmdKillLog1).toEqual([{ target: -cmdPid1, signal: 0 }]);

    // Descendant exits and OS recycles PGID -> initial close() and retry close() never send SIGTERM/SIGKILL.
    cmdKillLog1.length = 0;
    await expect(cmdHandle1.close()).rejects.toBeInstanceOf(TunnelTerminationError);
    await expect(cmdHandle1.close()).rejects.toBeInstanceOf(TunnelTerminationError);
    expect(cmdKillLog1).toEqual([
      { target: -cmdPid1, signal: 0 },
      { target: -cmdPid1, signal: 0 },
    ]);
    expect(cmdChildKillCalls1).toBe(0);

    // Once probe observes ESRCH, retry close() resolves cleanly and retires PGID permanently.
    cmdGroupPresent1 = false;
    cmdKillLog1.length = 0;
    await expect(cmdHandle1.close()).resolves.toBeUndefined();
    expect(cmdKillLog1).toEqual([{ target: -cmdPid1, signal: 0 }]);

    // Even if OS later recycles the PGID again, subsequent close() never probes or signals it.
    cmdGroupPresent1 = true;
    cmdKillLog1.length = 0;
    await expect(cmdHandle1.close()).resolves.toBeUndefined();
    expect(cmdKillLog1).toEqual([]);

    // Case 5 (CommandTunnelAdapter): Leader is alive at close() (SIGTERM sent to -pid), exits
    // during termGraceMs while descendant (or recycled PGID) keeps -pid alive -> escalation MUST
    // NOT send SIGKILL to -pid, retries MUST NOT send SIGTERM/SIGKILL, and retry resolves on ESRCH.
    const cmdPid2 = 525262;
    let cmdGroupPresent2 = true;
    const cmdKillLog2: Array<{ target: number; signal: string | number | undefined }> = [];
    const cmdChild2 = new EventEmitter() as ChildProcess;
    const cmdStdout2 = new PassThrough();
    const cmdStderr2 = new PassThrough();
    let cmdExitCode2: number | null = null;
    Object.defineProperty(cmdChild2, "pid", { value: cmdPid2 });
    Object.defineProperty(cmdChild2, "stdout", { value: cmdStdout2 });
    Object.defineProperty(cmdChild2, "stderr", { value: cmdStderr2 });
    Object.defineProperty(cmdChild2, "exitCode", { get: () => cmdExitCode2 });
    Object.defineProperty(cmdChild2, "signalCode", { get: () => null });
    cmdChild2.kill = (() => true) as ChildProcess["kill"];

    const cmdAdapter2 = new CommandTunnelAdapter({
      commandTemplate: "synthetic-tunnel --port {port}",
      startupTimeoutMs: 5_000,
      termGraceMs: 40,
      killWaitMs: 40,
      processKillImpl: ((target: number, signal?: NodeJS.Signals | number) => {
        cmdKillLog2.push({ target, signal });
        if (target === -cmdPid2 && signal === "SIGTERM") {
          cmdExitCode2 = 0;
          queueMicrotask(() => cmdChild2.emit("exit", 0, null));
        }
        if (target === -cmdPid2 && cmdGroupPresent2) {
          return true;
        }
        throw makeErrno("ESRCH", "No such process group");
      }) as typeof process.kill,
      spawnImpl: (() => {
        setTimeout(() => {
          cmdStdout2.write("https://cmd-recycled-pgid-2.example.test\n");
        }, 10);
        return cmdChild2;
      }) as unknown as typeof spawn,
    });

    const cmdHandle2 = await cmdAdapter2.start({ localPort: 4173, streamId: "cmd-recycled-pgid-2" });
    await expect(cmdHandle2.close()).rejects.toBeInstanceOf(TunnelTerminationError);
    expect(cmdKillLog2.some((entry) => entry.target === -cmdPid2 && entry.signal === "SIGTERM")).toBe(
      true,
    );
    expect(cmdKillLog2.some((entry) => entry.target === -cmdPid2 && entry.signal === "SIGKILL")).toBe(
      false,
    );

    // Retrying while group is still present sends ZERO SIGTERM/SIGKILL (non-destructive probe only).
    cmdKillLog2.length = 0;
    await expect(cmdHandle2.close()).rejects.toBeInstanceOf(TunnelTerminationError);
    expect(cmdKillLog2).toEqual([{ target: -cmdPid2, signal: 0 }]);

    // Once group disappears (ESRCH), retry resolves cleanly and retires PGID.
    cmdGroupPresent2 = false;
    cmdKillLog2.length = 0;
    await expect(cmdHandle2.close()).resolves.toBeUndefined();
    expect(cmdKillLog2).toEqual([{ target: -cmdPid2, signal: 0 }]);
    cmdGroupPresent2 = true;
    cmdKillLog2.length = 0;
    await expect(cmdHandle2.close()).resolves.toBeUndefined();
    expect(cmdKillLog2).toEqual([]);
  });

  test("Astra re-review Finding 3: PATH entries containing symlink/.. select the OS-resolved executable (/b/cloudflared) instead of lexically collapsing to /a/cloudflared", async () => {
    if (process.platform === "win32") {
      return;
    }
    const dir = makeTempDir("cloudflared-path-dotdot-entry");
    const savedPath = process.env.PATH;
    const savedCwd = process.cwd();
    const binName = "cloudflared";
    try {
      const emptyWs = resolve(dir, "empty-ws");
      mkdirSync(emptyWs, { recursive: true });

      const dirA = resolve(dir, "a");
      const dirB = resolve(dir, "b");
      const dirBSub = resolve(dirB, "subdir");
      mkdirSync(dirA, { recursive: true, mode: 0o755 });
      mkdirSync(dirBSub, { recursive: true, mode: 0o755 });

      const binA = resolve(dirA, binName);
      const binB = resolve(dirB, binName);
      writeFileSync(binA, "#!/bin/sh\necho wrong-a\n", { mode: 0o755 });
      writeFileSync(binB, "#!/bin/sh\necho right-b\n", { mode: 0o755 });
      chmodSync(binA, 0o755);
      chmodSync(binB, 0o755);

      // `/a/link -> /b/subdir`, so OS lookup for `/a/link/../cloudflared` executes `/b/cloudflared`.
      symlinkSync(dirBSub, resolve(dirA, "link"));

      // 1. Absolute PATH entry `/a/link/..` must select `/b/cloudflared`, NOT `/a/cloudflared`.
      process.env.PATH = `${dirA}/link/..`;
      const resolvedAbs = resolveCloudflaredBinary({ workspaceDir: emptyWs });
      expect(resolvedAbs).toBe(binB);
      expect(resolvedAbs).not.toBe(binA);
      expect(readFileSync(resolvedAbs!, "utf8")).toContain("right-b");

      // ensureCloudflaredBinary must also resolve `/b/cloudflared` without downloading.
      const ensuredAbs = await ensureCloudflaredBinary({
        workspaceDir: emptyWs,
        fetchImpl: (async () => {
          throw new Error("should not download when PATH binary exists");
        }) as unknown as typeof fetch,
      });
      expect(ensuredAbs).toBe(binB);

      // 2. Relative PATH entry `a/link/..` from parent dir MUST be ignored during automatic discovery
      //    so relative PATH entries never anchor lookups to an untrusted working directory.
      process.chdir(dir);
      process.env.PATH = "a/link/..";
      const resolvedRel = resolveCloudflaredBinary({ workspaceDir: emptyWs });
      expect(resolvedRel).toBeUndefined();
      process.chdir(savedCwd);

      // 3. When `/a/link -> <ws>/.peekfeed/bin/subdir` (rejected world-writable workspace binary),
      //    `PATH=/a/link/..` must reject it (NOT return decoy `/a/cloudflared` or unsafe ws binary).
      const unsafeWs = resolve(dir, "unsafe-ws");
      const unsafePeekfeed = resolve(unsafeWs, ".peekfeed");
      const unsafeBinDir = resolve(unsafePeekfeed, "bin");
      const unsafeBinSub = resolve(unsafeBinDir, "subdir");
      mkdirSync(unsafeBinSub, { recursive: true, mode: 0o700 });
      chmodSync(unsafePeekfeed, 0o700);
      chmodSync(unsafeBinDir, 0o700);
      const unsafeBin = resolve(unsafeBinDir, binName);
      writeFileSync(unsafeBin, "#!/bin/sh\necho unsafe-ws\n", { mode: 0o777 });
      chmodSync(unsafeBin, 0o777);

      const decoyDir = resolve(dir, "decoy");
      mkdirSync(decoyDir, { recursive: true, mode: 0o755 });
      writeFileSync(resolve(decoyDir, binName), "#!/bin/sh\necho decoy\n", { mode: 0o755 });
      symlinkSync(unsafeBinSub, resolve(decoyDir, "link"));

      process.env.PATH = `${decoyDir}/link/..`;
      expect(resolveCloudflaredBinary({ workspaceDir: unsafeWs })).toBeUndefined();
      process.env.PATH = `${decoyDir}/link/..:${dirA}/link/..`;
      expect(resolveCloudflaredBinary({ workspaceDir: unsafeWs })).toBe(binB);
    } finally {
      process.chdir(savedCwd);
      if (savedPath === undefined) {
        delete process.env.PATH;
      } else {
        process.env.PATH = savedPath;
      }
      rmSync(dir, { recursive: true, force: true });
    }
  });

  test("Astra PR #21 Finding 4: automatic tunnel discovery ignores relative/empty PATH entries in cwd while explicit --tunnel-bin still works", async () => {
    if (process.platform === "win32") {
      return;
    }
    const dir = makeTempDir("cloudflared-relative-path-ignore");
    const savedPath = process.env.PATH;
    const savedCwd = process.cwd();
    try {
      const trustedRoot = resolve(dir, "trusted-install-root");
      const untrustedCwd = resolve(dir, "untrusted-workspace");
      const untrustedCwdAlias = resolve(dir, "untrusted-workspace-alias");
      const externalSymlinkDir = resolve(dir, "external-symlink-dir");
      const relNodeBin = resolve(untrustedCwd, "node_modules", ".bin");
      const absGoodBinDir = resolve(dir, "abs-system-bin");
      mkdirSync(trustedRoot, { recursive: true, mode: 0o700 });
      mkdirSync(relNodeBin, { recursive: true, mode: 0o755 });
      mkdirSync(absGoodBinDir, { recursive: true, mode: 0o755 });
      mkdirSync(externalSymlinkDir, { recursive: true, mode: 0o755 });
      symlinkSync(untrustedCwd, untrustedCwdAlias);

      const markerFile = resolve(dir, "untrusted-executed.marker");
      const fakeRelBin = resolve(relNodeBin, "cloudflared");
      const fakeDotBin = resolve(untrustedCwd, "cloudflared");
      const absGoodBin = resolve(absGoodBinDir, "cloudflared");
      symlinkSync(fakeRelBin, resolve(externalSymlinkDir, "cloudflared"));

      const fakeScript = [
        "#!/bin/sh",
        `echo executed >> ${JSON.stringify(markerFile)}`,
        "echo 'INF | https://explicit-rel-bin.trycloudflare.com |' >&2",
        "exec sleep 30",
      ].join("\n");
      writeFileSync(fakeRelBin, `${fakeScript}\n`, { mode: 0o755 });
      chmodSync(fakeRelBin, 0o755);
      writeFileSync(fakeDotBin, `${fakeScript}\n`, { mode: 0o755 });
      chmodSync(fakeDotBin, 0o755);
      writeFileSync(absGoodBin, "#!/bin/sh\necho good\n", { mode: 0o755 });
      chmodSync(absGoodBin, 0o755);

      process.chdir(untrustedCwd);

      // 1. Relative and empty PATH entries (node_modules/.bin, ., ./node_modules/.bin, "") must all be ignored.
      process.env.PATH = "node_modules/.bin:.:./node_modules/.bin:";
      expect(resolveCloudflaredBinary({ workspaceDir: trustedRoot })).toBeUndefined();

      // 2. When a legitimate absolute PATH directory follows relative entries, automatic discovery skips
      //    the relative entries and selects only the absolute binary.
      process.env.PATH = `node_modules/.bin:.:${absGoodBinDir}`;
      expect(resolveCloudflaredBinary({ workspaceDir: trustedRoot })).toBe(absGoodBin);

      // 3. Synthetic Windows relative / drive-relative PATH entries are also skipped.
      process.env.PATH = "node_modules\\.bin;.;.\\node_modules\\.bin;C:relative;\\drive-relative";
      expect(
        resolveCloudflaredBinary({ workspaceDir: trustedRoot, platformOverride: "win32" }),
      ).toBeUndefined();

      // 3b. Astra re-review Finding 1: absolute `$PWD/node_modules/.bin`, symlink alias to workspace,
      //     and external symlink pointing into the workspace MUST all be rejected during automatic
      //     discovery (both from `cwd === untrustedCwd` and from another cwd via `untrustedWorkspaceDirs`),
      //     falling through only to an independent binary outside the workspace.
      const absAliasNodeBin = resolve(untrustedCwdAlias, "node_modules", ".bin");
      process.env.PATH = `${relNodeBin}:${absAliasNodeBin}:${externalSymlinkDir}`;
      expect(resolveCloudflaredBinary({ workspaceDir: trustedRoot })).toBeUndefined();
      process.env.PATH = `${relNodeBin}:${absAliasNodeBin}:${externalSymlinkDir}:${absGoodBinDir}`;
      expect(resolveCloudflaredBinary({ workspaceDir: trustedRoot })).toBe(absGoodBin);

      // ensureCloudflaredBinary must also reject absolute `$PWD/node_modules/.bin` on PATH rather than reusing it.
      process.env.PATH = `${relNodeBin}:${absAliasNodeBin}`;
      let downloadAttempted = false;
      await expect(
        ensureCloudflaredBinary({
          workspaceDir: trustedRoot,
          downloadUrlOverride: "https://downloads.example.test/cloudflared",
          fetchImpl: (async () => {
            downloadAttempted = true;
            return new Response("not found", { status: 404, statusText: "Not Found" });
          }) as unknown as typeof fetch,
        }),
      ).rejects.toThrow(/Failed to download cloudflared/i);
      expect(downloadAttempted).toBe(true);

      // Even when invoked from a different cwd, passing `untrustedWorkspaceDirs: [untrustedCwd]`
      // rejects absolute and symlink-aliased workspace PATH entries.
      process.chdir(savedCwd);
      process.env.PATH = `${relNodeBin}:${absAliasNodeBin}:${externalSymlinkDir}`;
      expect(
        resolveCloudflaredBinary({
          workspaceDir: trustedRoot,
          untrustedWorkspaceDirs: [untrustedCwd],
        }),
      ).toBeUndefined();
      process.env.PATH = `${relNodeBin}:${absAliasNodeBin}:${externalSymlinkDir}:${absGoodBinDir}`;
      expect(
        resolveCloudflaredBinary({
          workspaceDir: trustedRoot,
          untrustedWorkspaceDirs: [untrustedCwd],
        }),
      ).toBe(absGoodBin);

      // End-to-end CLI runShare from another cwd with `--workspace untrustedCwd` and absolute
      // workspace PATH entry MUST fail closed and never execute the workspace fake binary.
      process.env.PATH = `${relNodeBin}:${absAliasNodeBin}:${externalSymlinkDir}`;
      await expect(
        runShare(
          {
            demo: true,
            workspace: untrustedCwd,
            tunnel: "cloudflare",
            json: true,
          },
          { tunnelWorkspaceDir: trustedRoot },
        ),
      ).rejects.toThrow(/cloudflared not found/i);
      expect(existsSync(markerFile)).toBe(false);

      // End-to-end CLI runShare from `cwd === untrustedCwd` with absolute `$PWD/node_modules/.bin`
      // first on PATH and NO `--tunnel-bin` MUST also fail closed without executing the workspace binary.
      process.chdir(untrustedCwd);
      process.env.PATH = `${relNodeBin}:${absAliasNodeBin}:${externalSymlinkDir}`;
      await expect(
        runShare(
          {
            demo: true,
            workspace: untrustedCwd,
            tunnel: "cloudflare",
            json: true,
          },
          { tunnelWorkspaceDir: trustedRoot },
        ),
      ).rejects.toThrow(/cloudflared not found/i);
      expect(existsSync(markerFile)).toBe(false);

      // 4. End-to-end CLI runShare from untrusted cwd with relative PATH entries and NO --tunnel-bin:
      //    must fail with "cloudflared not found" and MUST NOT execute the workspace fake binary.
      process.env.PATH = "node_modules/.bin:.:./node_modules/.bin";
      await expect(
        runShare(
          {
            demo: true,
            workspace: untrustedCwd,
            tunnel: "cloudflare",
            json: true,
          },
          { tunnelWorkspaceDir: trustedRoot },
        ),
      ).rejects.toThrow(/cloudflared not found/i);
      expect(existsSync(markerFile)).toBe(false);

      // 5. Explicit --tunnel-bin pointing to the workspace-relative binary MUST still work intentionally.
      const explicitShareScript = `
        import { runShare } from ${JSON.stringify(CLI_PATH)};
        await runShare(
          {
            demo: true,
            workspace: ${JSON.stringify(untrustedCwd)},
            tunnel: "cloudflare",
            "tunnel-bin": "./node_modules/.bin/cloudflared",
            json: true,
          },
          { tunnelWorkspaceDir: ${JSON.stringify(trustedRoot)} },
        );
      `;
      const explicitProc = Bun.spawn([process.execPath, "-e", explicitShareScript], {
        cwd: untrustedCwd,
        env: {
          ...process.env,
          PATH: "node_modules/.bin:.:/usr/bin:/bin",
        },
        stdout: "pipe",
        stderr: "pipe",
      });
      try {
        const deadline = Date.now() + 5000;
        let sawMarker = false;
        while (Date.now() < deadline) {
          if (existsSync(markerFile)) {
            sawMarker = true;
            break;
          }
          await Bun.sleep(25);
        }
        expect(sawMarker).toBe(true);
        explicitProc.kill("SIGTERM");
        expect(await explicitProc.exited).toBe(0);
      } finally {
        explicitProc.kill("SIGKILL");
        await explicitProc.exited;
      }
    } finally {
      process.chdir(savedCwd);
      if (savedPath === undefined) {
        delete process.env.PATH;
      } else {
        process.env.PATH = savedPath;
      }
      rmSync(dir, { recursive: true, force: true });
    }
  });

  test("Astra re-review Finding 4: macOS (Darwin) extended ACLs are inspected on install directories and workspace executables and fail closed", async () => {
    if (process.platform === "win32") {
      return;
    }
    const dir = makeTempDir("cloudflared-darwin-acl");
    const savedPath = process.env.PATH;
    try {
      process.env.PATH = "";

      // Direct parser unit checks covering clean, xattr-only, deny-only, unsafe allow, and malformed output.
      expect(
        parseDarwinCloudflaredLsAclStatus(
          "drwx------  2 alice  staff  64 Dec  7 12:00 /ws/.peekfeed\n",
          { isDirectory: true, mode: 0o700 },
        ),
      ).toBe("none");
      expect(
        parseDarwinCloudflaredLsAclStatus(
          "drwx------@ 2 alice  staff  64 Dec  7 12:00 /ws/.peekfeed\n 0: group:everyone deny delete\n",
          { isDirectory: true, mode: 0o700 },
        ),
      ).toBe("none");
      expect(
        parseDarwinCloudflaredLsAclStatus(
          "drwx------+ 2 alice  staff  64 Dec  7 12:00 /ws/.peekfeed\n 0: user:bob allow search\n",
          { isDirectory: true, mode: 0o700 },
        ),
      ).toBe("present");
      expect(
        parseDarwinCloudflaredLsAclStatus(
          "-rwxr-xr-x  1 alice  staff  100 Dec  7 12:00 /ws/.peekfeed/bin/cloudflared\n",
          { isDirectory: false, mode: 0o755 },
        ),
      ).toBe("none");
      expect(
        parseDarwinCloudflaredLsAclStatus(
          "-rwxr-xr-x+ 1 alice  staff  100 Dec  7 12:00 /ws/.peekfeed/bin/cloudflared\n 0: user:bob allow write\n",
          { isDirectory: false, mode: 0o755 },
        ),
      ).toBe("present");
      expect(
        parseDarwinCloudflaredLsAclStatus(
          "-rwxr-xr-x+ 1 alice  staff  100 Dec  7 12:00 /ws/.peekfeed/bin/cloudflared\n",
          { isDirectory: false, mode: 0o755 },
        ),
      ).toBe("unknown");
      expect(
        parseDarwinCloudflaredLsAclStatus("", { isDirectory: true, mode: 0o700 }),
      ).toBe("unknown");

      const makeCleanDarwinWorkspace = (name: string) => {
        const ws = resolve(dir, name);
        const pf = resolve(ws, ".peekfeed");
        const binDir = resolve(pf, "bin");
        mkdirSync(binDir, { recursive: true, mode: 0o700 });
        chmodSync(pf, 0o700);
        chmodSync(binDir, 0o700);
        const binPath = resolve(binDir, "cloudflared");
        writeFileSync(binPath, "#!/bin/sh\necho darwin-ok\n", { mode: 0o755 });
        chmodSync(binPath, 0o755);
        return { ws, pf, binDir, binPath };
      };

      const makeMockDarwinLs =
        (outputs: Map<string, string | Error>) =>
        ((file: string, args?: readonly string[]) => {
          expect(file).toBe("/bin/ls");
          expect(args?.[0]).toBe("-ldeq");
          expect(args?.[1]).toBe("--");
          const targetPath = args?.[2] ?? "";
          const entry = outputs.get(targetPath);
          if (entry instanceof Error) {
            throw entry;
          }
          if (entry !== undefined) {
            return entry;
          }
          const st = lstatSync(targetPath);
          return st.isDirectory()
            ? `drwx------  2 alice  staff  64 Dec  7 12:00 ${targetPath}\n`
            : `-rwxr-xr-x  1 alice  staff  100 Dec  7 12:00 ${targetPath}\n`;
        }) as unknown as typeof execFileSync;

      // (a) Clean Darwin directory & binary with no extended ACLs -> accepted.
      const clean = makeCleanDarwinWorkspace("darwin-clean");
      const cleanLs = makeMockDarwinLs(new Map());
      expect(
        resolveCloudflaredBinary({
          workspaceDir: clean.ws,
          platformOverride: "darwin",
          darwinLsExecFileSync: cleanLs,
        }),
      ).toBe(clean.binPath);
      expect(
        ensureCloudflaredBinDirectory(clean.ws, {
          platformOverride: "darwin",
          darwinLsExecFileSync: cleanLs,
        }),
      ).toBe(clean.binDir);
      await expect(
        ensureCloudflaredBinary({
          workspaceDir: clean.ws,
          platformOverride: "darwin",
          darwinLsExecFileSync: cleanLs,
        }),
      ).resolves.toBe(clean.binPath);

      // (b) Mode-0700 install dir (`.peekfeed` or `.peekfeed/bin`) with an extended ACL granting
      //     another user traversal (`search`) or write -> rejected.
      const dirAcl = makeCleanDarwinWorkspace("darwin-dir-acl");
      const badDirLs = makeMockDarwinLs(
        new Map([
          [
            dirAcl.binDir,
            `drwx------+ 2 alice  staff  64 Dec  7 12:00 ${dirAcl.binDir}\n 0: user:other allow search,add_file\n`,
          ],
        ]),
      );
      expect(
        resolveCloudflaredBinary({
          workspaceDir: dirAcl.ws,
          platformOverride: "darwin",
          darwinLsExecFileSync: badDirLs,
        }),
      ).toBeUndefined();
      expect(() =>
        ensureCloudflaredBinDirectory(dirAcl.ws, {
          platformOverride: "darwin",
          darwinLsExecFileSync: badDirLs,
        }),
      ).toThrow(/unsafe macOS extended ACL/);
      await expect(
        ensureCloudflaredBinary({
          workspaceDir: dirAcl.ws,
          platformOverride: "darwin",
          darwinLsExecFileSync: badDirLs,
        }),
      ).rejects.toThrow(/unsafe macOS extended ACL/);

      // Traversal-only (`search`) on `.peekfeed` (mode 0700) is also rejected.
      const badPeekfeedLs = makeMockDarwinLs(
        new Map([
          [
            dirAcl.pf,
            `drwx------+ 2 alice  staff  64 Dec  7 12:00 ${dirAcl.pf}\n 0: user:other allow search\n`,
          ],
        ]),
      );
      expect(
        resolveCloudflaredBinary({
          workspaceDir: dirAcl.ws,
          platformOverride: "darwin",
          darwinLsExecFileSync: badPeekfeedLs,
        }),
      ).toBeUndefined();
      await expect(
        ensureCloudflaredBinary({
          workspaceDir: dirAcl.ws,
          platformOverride: "darwin",
          darwinLsExecFileSync: badPeekfeedLs,
        }),
      ).rejects.toThrow(/unsafe macOS extended ACL/);

      // (c) Mode-0755 binary with an extended ACL granting write to another user -> rejected.
      const binAcl = makeCleanDarwinWorkspace("darwin-bin-acl");
      const badBinLs = makeMockDarwinLs(
        new Map([
          [
            binAcl.binPath,
            `-rwxr-xr-x+ 1 alice  staff  100 Dec  7 12:00 ${binAcl.binPath}\n 0: user:other allow write,append\n`,
          ],
        ]),
      );
      expect(
        resolveCloudflaredBinary({
          workspaceDir: binAcl.ws,
          platformOverride: "darwin",
          darwinLsExecFileSync: badBinLs,
        }),
      ).toBeUndefined();
      await expect(
        ensureCloudflaredBinary({
          workspaceDir: binAcl.ws,
          platformOverride: "darwin",
          darwinLsExecFileSync: badBinLs,
        }),
      ).rejects.toThrow(/unsafe macOS extended ACL/);

      // Staged executable during download on Darwin also inspects Darwin ACL before renameSync.
      const stageWs = resolve(dir, "darwin-stage-acl");
      mkdirSync(stageWs, { recursive: true });
      const stageTmpName = ".cloudflared.tmp.darwin-acl-test";
      const stageTmpPath = resolve(stageWs, ".peekfeed", "bin", stageTmpName);
      const badStageLs = makeMockDarwinLs(
        new Map([
          [
            stageTmpPath,
            `-rwxr-xr-x+ 1 alice  staff  100 Dec  7 12:00 ${stageTmpPath}\n 0: user:other allow write\n`,
          ],
        ]),
      );
      await expect(
        ensureCloudflaredBinary({
          workspaceDir: stageWs,
          platformOverride: "darwin",
          downloadUrlOverride: "https://example.invalid/cloudflared-synthetic-darwin",
          tempFileName: stageTmpName,
          darwinLsExecFileSync: badStageLs,
          fetchImpl: (async () =>
            new Response(new Uint8Array(Buffer.from("#!/bin/sh\necho staged\n")), {
              status: 200,
            })) as unknown as typeof fetch,
        }),
      ).rejects.toThrow(/unsafe macOS extended ACL/);
      expect(existsSync(resolve(stageWs, ".peekfeed", "bin", "cloudflared"))).toBe(false);
      expect(existsSync(stageTmpPath)).toBe(false);

      // (d) ACL inspection command error / unverifiable output -> fails closed.
      const errAcl = makeCleanDarwinWorkspace("darwin-err-acl");
      const failingLs = makeMockDarwinLs(
        new Map([[errAcl.binPath, new Error("ls timed out")]]),
      );
      expect(
        resolveCloudflaredBinary({
          workspaceDir: errAcl.ws,
          platformOverride: "darwin",
          darwinLsExecFileSync: failingLs,
        }),
      ).toBeUndefined();
      await expect(
        ensureCloudflaredBinary({
          workspaceDir: errAcl.ws,
          platformOverride: "darwin",
          darwinLsExecFileSync: failingLs,
        }),
      ).rejects.toThrow(/without verified absence of unsafe macOS extended ACL/);

      const truncatedLs = makeMockDarwinLs(
        new Map([
          [errAcl.pf, `drwx------+ 2 alice  staff  64 Dec  7 12:00 ${errAcl.pf}\n`],
        ]),
      );
      await expect(
        ensureCloudflaredBinary({
          workspaceDir: errAcl.ws,
          platformOverride: "darwin",
          darwinLsExecFileSync: truncatedLs,
        }),
      ).rejects.toThrow(/without verified absence of unsafe macOS extended ACL/);

      // Even if `.peekfeed/bin` is on PATH, a workspace binary or directory rejected for an unsafe
      // Darwin extended ACL must never be selected via PATH fallback, while an independent clean
      // PATH installation remains usable.
      process.env.PATH = `${dirAcl.binDir}:${clean.binDir}`;
      expect(
        resolveCloudflaredBinary({
          workspaceDir: dirAcl.ws,
          platformOverride: "darwin",
          darwinLsExecFileSync: badDirLs,
        }),
      ).toBe(clean.binPath);
      process.env.PATH = dirAcl.binDir;
      expect(
        resolveCloudflaredBinary({
          workspaceDir: dirAcl.ws,
          platformOverride: "darwin",
          darwinLsExecFileSync: badDirLs,
        }),
      ).toBeUndefined();
      process.env.PATH = binAcl.binDir;
      expect(
        resolveCloudflaredBinary({
          workspaceDir: binAcl.ws,
          platformOverride: "darwin",
          darwinLsExecFileSync: badBinLs,
        }),
      ).toBeUndefined();
      process.env.PATH = "";

      // CloudflareTunnelAdapter.start() also refuses the workspace binary when Darwin ACL check fails.
      const adapter = new CloudflareTunnelAdapter({
        workspaceDir: binAcl.ws,
        platformOverride: "darwin",
        darwinLsExecFileSync: badBinLs,
      });
      await expect(
        adapter.start({ localPort: 4173, streamId: "darwin-acl-refuse" }),
      ).rejects.toThrow(/cloudflared not found/);
    } finally {
      if (savedPath === undefined) {
        delete process.env.PATH;
      } else {
        process.env.PATH = savedPath;
      }
      rmSync(dir, { recursive: true, force: true });
    }
  });

  test("Astra re-review Finding 2 (Windows): CommandTunnelAdapter uses retained Windows Job Object handle (zero numeric PID targeting) and retries cleanly without child.kill()", async () => {
    // 1. Direct terminate() check: retained Windows Job Object fails transiently twice; child.kill()
    //    is instrumented to exit if called. Teardown MUST reject with TunnelTerminationError, MUST NOT
    //    call child.kill(), and retry succeeds via the retained Job Object handle.
    const child1 = new EventEmitter() as ChildProcess;
    let exitCode1: number | null = null;
    let childKillCalls1 = 0;
    Object.defineProperty(child1, "pid", { value: 44101 });
    Object.defineProperty(child1, "exitCode", { get: () => exitCode1 });
    Object.defineProperty(child1, "signalCode", { get: () => null });
    child1.kill = (() => {
      childKillCalls1 += 1;
      exitCode1 = 1;
      queueMicrotask(() => child1.emit("exit", 1, null));
      return true;
    }) as ChildProcess["kill"];

    let jobAttempt1 = 0;
    const windowsJob1 = {
      terminateJob: async () => {
        jobAttempt1 += 1;
        if (jobAttempt1 === 1) {
          return { terminated: false, error: new Error("active processes remaining") };
        }
        if (jobAttempt1 === 2) {
          return { terminated: false, error: new Error("TerminateJobObject access denied") };
        }
        exitCode1 = 0;
        child1.emit("exit", 0, null);
        return { terminated: true };
      },
    };

    await expect(
      terminateCommandTunnel(child1, () => false, { isWindows: true, windowsJob: windowsJob1 }),
    ).rejects.toBeInstanceOf(TunnelTerminationError);
    expect(childKillCalls1).toBe(0);
    expect(exitCode1).toBeNull();

    const secondErr = await terminateCommandTunnel(child1, () => false, {
      isWindows: true,
      windowsJob: windowsJob1,
    }).catch((err) => err);
    expect(secondErr).toBeInstanceOf(TunnelTerminationError);
    expect(((secondErr as Error).cause as Error)?.message).toBe("TerminateJobObject access denied");
    expect(childKillCalls1).toBe(0);
    expect(exitCode1).toBeNull();

    await expect(
      terminateCommandTunnel(child1, () => false, { isWindows: true, windowsJob: windowsJob1 }),
    ).resolves.toBeUndefined();
    expect(jobAttempt1).toBe(3);
    expect(childKillCalls1).toBe(0);

    // 2. Missing Windows Job Object handle with a numeric PID fails closed without invoking child.kill()
    //    or numeric-PID taskkill.
    const child2 = new EventEmitter() as ChildProcess;
    let exitCode2: number | null = null;
    let childKillCalls2 = 0;
    Object.defineProperty(child2, "pid", { value: 44102 });
    Object.defineProperty(child2, "exitCode", { get: () => exitCode2 });
    Object.defineProperty(child2, "signalCode", { get: () => null });
    child2.kill = (() => {
      childKillCalls2 += 1;
      return true;
    }) as ChildProcess["kill"];

    await expect(
      terminateCommandTunnel(child2, () => false, { isWindows: true }),
    ).rejects.toBeInstanceOf(TunnelTerminationError);
    expect(childKillCalls2).toBe(0);

    // 3. End-to-end CommandTunnelAdapter (isWindows: true) close() uses retained Windows Job Object
    //    even after leader exits, rejects on transient failure without calling child.kill(), and
    //    retries via the retained Job Object handle until termination is confirmed.
    const child3 = new EventEmitter() as ChildProcess;
    const stdout3 = new PassThrough();
    const stderr3 = new PassThrough();
    let exitCode3: number | null = null;
    let childKillCalls3 = 0;
    Object.defineProperty(child3, "pid", { value: 44103 });
    Object.defineProperty(child3, "stdout", { value: stdout3 });
    Object.defineProperty(child3, "stderr", { value: stderr3 });
    Object.defineProperty(child3, "exitCode", { get: () => exitCode3 });
    Object.defineProperty(child3, "signalCode", { get: () => null });
    child3.kill = (() => {
      childKillCalls3 += 1;
      exitCode3 = 1;
      queueMicrotask(() => child3.emit("exit", 1, null));
      return true;
    }) as ChildProcess["kill"];

    let winAttempts = 0;
    const winAdapter = new CommandTunnelAdapter({
      commandTemplate: "synthetic-win-tunnel --port {port}",
      startupTimeoutMs: 5_000,
      isWindows: true,
      windowsJobSpawnImpl: () => {
        setTimeout(() => {
          stdout3.write("https://win-tree-kill.example.test\n");
        }, 10);
        return {
          child: child3,
          job: {
            terminateJob: async () => {
              winAttempts += 1;
              if (winAttempts === 1) {
                return { terminated: false, error: new Error("transient job termination failure") };
              }
              return { terminated: true };
            },
          },
        };
      },
    });

    const winHandle = await winAdapter.start({ localPort: 4173, streamId: "win-tree-1" });
    // Leader exits before close(); retained Job Object handle still terminates descendants safely.
    exitCode3 = 0;
    child3.emit("exit", 0, null);

    await expect(winHandle.close()).rejects.toBeInstanceOf(TunnelTerminationError);
    expect(childKillCalls3).toBe(0);

    await expect(winHandle.close()).resolves.toBeUndefined();
    expect(winAttempts).toBe(2);
    expect(childKillCalls3).toBe(0);
  });

  test("Astra re-review Finding 3 (exec permission): automatic cloudflared discovery skips mode-0600 workspace and PATH files on POSIX", async () => {
    if (process.platform === "win32" || typeof process.getuid !== "function") {
      return;
    }
    const dir = makeTempDir("cloudflared-exec-bit");
    const origPath = process.env.PATH;
    try {
      const ws = resolve(dir, "workspace");
      const peekfeedDir = resolve(ws, ".peekfeed");
      const wsBinDir = resolve(peekfeedDir, "bin");
      mkdirSync(wsBinDir, { recursive: true, mode: 0o700 });
      chmodSync(peekfeedDir, 0o700);
      chmodSync(wsBinDir, 0o700);

      const wsBin = resolve(wsBinDir, "cloudflared");
      writeFileSync(wsBin, "#!/bin/sh\necho non-exec-workspace\n", { mode: 0o600 });
      chmodSync(wsBin, 0o600);

      const pathDirNonExec = resolve(dir, "path-nonexec");
      const pathDirExec = resolve(dir, "path-exec");
      mkdirSync(pathDirNonExec, { recursive: true, mode: 0o755 });
      mkdirSync(pathDirExec, { recursive: true, mode: 0o755 });

      const nonExecPathBin = resolve(pathDirNonExec, "cloudflared");
      writeFileSync(nonExecPathBin, "#!/bin/sh\necho non-exec-path\n", { mode: 0o600 });
      chmodSync(nonExecPathBin, 0o600);

      const execPathBin = resolve(pathDirExec, "cloudflared");
      writeFileSync(execPathBin, "#!/bin/sh\necho exec-path\n", { mode: 0o755 });
      chmodSync(execPathBin, 0o755);

      // 1. Mode-0600 workspace file alone -> unavailable, and ensureCloudflaredBinary fails closed.
      process.env.PATH = "";
      expect(resolveCloudflaredBinary({ workspaceDir: ws })).toBeUndefined();
      await expect(
        ensureCloudflaredBinary({
          workspaceDir: ws,
          fetchImpl: (async () => {
            throw new Error("fetch must not run when non-executable workspace binary exists");
          }) as unknown as typeof fetch,
        }),
      ).rejects.toThrow(/non-executable workspace cloudflared binary/i);

      // 2. Mode-0600 workspace file + mode-0600 PATH file only -> still unavailable.
      process.env.PATH = pathDirNonExec;
      expect(resolveCloudflaredBinary({ workspaceDir: ws })).toBeUndefined();

      // 3. Mode-0600 workspace file + mode-0600 first PATH entry + 0755 second PATH entry -> selects 0755 PATH binary.
      process.env.PATH = `${pathDirNonExec}:${pathDirExec}`;
      expect(resolveCloudflaredBinary({ workspaceDir: ws })).toBe(execPathBin);

      // 4. Mode-0600 workspace file + 0755 PATH entry -> selects 0755 PATH binary.
      process.env.PATH = pathDirExec;
      expect(resolveCloudflaredBinary({ workspaceDir: ws })).toBe(execPathBin);

      // 5. Picker launcher advertises tunnelAvailable=false when only a mode-0600 workspace file exists,
      //    and tunnelAvailable=true once an executable PATH binary is present.
      process.env.PATH = "";
      const seenAvailability: boolean[] = [];
      const launcher = new PeekfeedLauncherServer({
        workspaceDir: ws,
        tunnelWorkspaceDir: ws,
        discoverOptions: { workspaceDir: ws, includeDefaultAgentDirs: false },
        consentConfigDir: resolve(dir, "consents"),
        disableControlFile: true,
        renderHtml: (opts) => {
          seenAvailability.push(opts.tunnelAvailable);
          return `<!doctype html><html><body>tunnel=${String(opts.tunnelAvailable)}</body></html>`;
        },
      });
      try {
        const started = await launcher.start();
        const res1 = await fetch(`${started.localUrl}/`, { signal: AbortSignal.timeout(2000) });
        expect(res1.status).toBe(200);
        expect(await res1.text()).toContain("tunnel=false");

        process.env.PATH = `${pathDirNonExec}:${pathDirExec}`;
        const res2 = await fetch(`${started.localUrl}/`, { signal: AbortSignal.timeout(2000) });
        expect(res2.status).toBe(200);
        expect(await res2.text()).toContain("tunnel=true");
        expect(seenAvailability).toEqual([false, true]);
      } finally {
        await launcher.close();
      }
    } finally {
      if (origPath === undefined) {
        delete process.env.PATH;
      } else {
        process.env.PATH = origPath;
      }
      rmSync(dir, { recursive: true, force: true });
    }
  });

  test("Astra re-review Finding 3a: CloudflareTunnelAdapter pre-URL abort teardown failure retains retryClose handle across launcher.close() retries", async () => {
    const makeErrno = (code: string, message: string): NodeJS.ErrnoException => {
      const err = new Error(message) as NodeJS.ErrnoException;
      err.code = code;
      return err;
    };

    const dirA = makeTempDir("launcher-preurl-cf-retry");
    const wsA = resolve(dirA, "workspace");
    mkdirSync(wsA, { recursive: true, mode: 0o700 });
    chmodSync(wsA, 0o700);

    let cfSpawnedResolve!: () => void;
    const cfSpawned = new Promise<void>((r) => {
      cfSpawnedResolve = r;
    });
    const cfPid = 535351;
    let cfAlive = true;
    let cfFailTeardown = true;
    let cfTermAttempts = 0;
    let cfExitCode: number | null = null;
    const cfChild = new EventEmitter() as ChildProcess;
    const cfStdout = new PassThrough();
    const cfStderr = new PassThrough();
    Object.defineProperty(cfChild, "pid", { value: cfPid });
    Object.defineProperty(cfChild, "stdout", { value: cfStdout });
    Object.defineProperty(cfChild, "stderr", { value: cfStderr });
    Object.defineProperty(cfChild, "exitCode", { get: () => cfExitCode });
    Object.defineProperty(cfChild, "signalCode", { get: () => null });
    cfChild.kill = ((signal?: NodeJS.Signals | number) => {
      if (cfFailTeardown) {
        throw makeErrno("EPERM", `child.kill(${String(signal)}) EPERM`);
      }
      cfAlive = false;
      cfExitCode = 0;
      queueMicrotask(() => cfChild.emit("exit", 0, typeof signal === "string" ? signal : "SIGTERM"));
      return true;
    }) as ChildProcess["kill"];

    const cfAdapter = new CloudflareTunnelAdapter({
      binaryPath: "/fake/cloudflared",
      startupTimeoutMs: 10_000,
      termGraceMs: 25,
      killWaitMs: 25,
      spawnImpl: (() => {
        // Never emit a trycloudflare URL so startup stays in-flight pre-URL until aborted.
        cfSpawnedResolve();
        return cfChild;
      }) as unknown as typeof spawn,
      processKillImpl: ((target: number, signal?: NodeJS.Signals | number) => {
        if (target === -cfPid || target === cfPid) {
          if (signal === "SIGTERM") {
            cfTermAttempts += 1;
          }
          if (!cfAlive) {
            throw makeErrno("ESRCH", "No such process");
          }
          if (signal === 0) {
            return true;
          }
          if (cfFailTeardown) {
            throw makeErrno("EPERM", `kill(${target}, ${String(signal)}) EPERM`);
          }
          cfAlive = false;
          cfExitCode = 0;
          queueMicrotask(() =>
            cfChild.emit("exit", 0, typeof signal === "string" ? signal : "SIGTERM"),
          );
          return true;
        }
        throw makeErrno("ESRCH", "No such process");
      }) as typeof process.kill,
    });

    const launcherA = new PeekfeedLauncherServer({
      workspaceDir: wsA,
      discoverOptions: { workspaceDir: wsA, includeDefaultAgentDirs: false },
      disableControlFile: true,
      consentConfigDir: resolve(dirA, "consent-config"),
      renderHtml: () => "<html></html>",
      tunnelFactory: (opts) => cfAdapter.start(opts),
    });

    try {
      const started = await launcherA.start();
      const origin = started.localUrl;
      const bootRes = await fetch(`${origin}/api/launcher/bootstrap`, {
        method: "POST",
        headers: {
          Origin: origin,
          "Content-Type": "application/json",
          "Sec-Fetch-Site": "same-origin",
        },
        body: JSON.stringify({ bootstrap: started.bootstrapToken }),
      });
      const { sessionBearer } = (await bootRes.json()) as { sessionBearer: string };

      const startReq = fetch(`${origin}/api/launcher/start`, {
        method: "POST",
        headers: {
          Authorization: `Bearer ${sessionBearer}`,
          Origin: origin,
          "Content-Type": "application/json",
          "Sec-Fetch-Site": "same-origin",
        },
        body: JSON.stringify({
          clientRequestId: "55555555-5555-4555-8555-555555555555",
          target: { kind: "demo" },
          online: true,
        }),
      }).catch(() => undefined);

      await cfSpawned;

      // 1st launcher.close(): pre-URL abort teardown fails -> rejects with TunnelTerminationError
      // AND registers the retryable cleanup handle in pendingTransportClosures.
      await expect(launcherA.close()).rejects.toBeInstanceOf(TunnelTerminationError);
      expect(launcherA.getPendingTransportTeardownCount()).toBe(1);
      expect(cfAlive).toBe(true);
      expect(cfTermAttempts).toBe(1);

      // 2nd launcher.close() while teardown still fails -> still rejects and keeps retry handle!
      await expect(launcherA.close()).rejects.toBeInstanceOf(TunnelTerminationError);
      expect(launcherA.getPendingTransportTeardownCount()).toBe(1);
      expect(cfAlive).toBe(true);
      expect(cfTermAttempts).toBe(2);

      // 3rd launcher.close() once teardown succeeds -> invokes retryClose, terminates child, resolves!
      cfFailTeardown = false;
      await expect(launcherA.close()).resolves.toBeUndefined();
      expect(cfAlive).toBe(false);
      expect(cfTermAttempts).toBe(3);
      expect(launcherA.getPendingTransportTeardownCount()).toBe(0);
      await startReq;
    } finally {
      cfFailTeardown = false;
      await launcherA.close().catch(() => undefined);
      rmSync(dirA, { recursive: true, force: true });
    }
  });

  test("Astra re-review Finding 3b: CommandTunnelAdapter pre-URL abort teardown failure retains retryClose handle across launcher.close() retries", async () => {
    const makeErrno = (code: string, message: string): NodeJS.ErrnoException => {
      const err = new Error(message) as NodeJS.ErrnoException;
      err.code = code;
      return err;
    };

    const dirB = makeTempDir("launcher-preurl-cmd-retry");
    const wsB = resolve(dirB, "workspace");
    mkdirSync(wsB, { recursive: true, mode: 0o700 });
    chmodSync(wsB, 0o700);

    let cmdSpawnedResolve!: () => void;
    const cmdSpawned = new Promise<void>((r) => {
      cmdSpawnedResolve = r;
    });
    const cmdPid = 535352;
    let cmdAlive = true;
    let cmdFailTeardown = true;
    let cmdTermAttempts = 0;
    let cmdExitCode: number | null = null;
    const cmdChild = new EventEmitter() as ChildProcess;
    const cmdStdout = new PassThrough();
    const cmdStderr = new PassThrough();
    Object.defineProperty(cmdChild, "pid", { value: cmdPid });
    Object.defineProperty(cmdChild, "stdout", { value: cmdStdout });
    Object.defineProperty(cmdChild, "stderr", { value: cmdStderr });
    Object.defineProperty(cmdChild, "exitCode", { get: () => cmdExitCode });
    Object.defineProperty(cmdChild, "signalCode", { get: () => null });
    cmdChild.kill = (() => true) as ChildProcess["kill"];

    const cmdAdapter = new CommandTunnelAdapter({
      commandTemplate: "synthetic-cmd-tunnel --port {port}",
      startupTimeoutMs: 10_000,
      termGraceMs: 25,
      killWaitMs: 25,
      isWindows: false,
      spawnImpl: (() => {
        cmdSpawnedResolve();
        return cmdChild;
      }) as unknown as typeof spawn,
      processKillImpl: ((target: number, signal?: NodeJS.Signals | number) => {
        if (target === -cmdPid) {
          if (signal === "SIGTERM") {
            cmdTermAttempts += 1;
          }
          if (!cmdAlive) {
            throw makeErrno("ESRCH", "No such process group");
          }
          if (signal === 0) {
            return true;
          }
          if (cmdFailTeardown) {
            throw makeErrno("EPERM", `kill(${target}, ${String(signal)}) EPERM`);
          }
          cmdAlive = false;
          cmdExitCode = 0;
          queueMicrotask(() =>
            cmdChild.emit("exit", 0, typeof signal === "string" ? signal : "SIGTERM"),
          );
          return true;
        }
        throw makeErrno("ESRCH", "No such process group");
      }) as typeof process.kill,
    });

    const launcherB = new PeekfeedLauncherServer({
      workspaceDir: wsB,
      discoverOptions: { workspaceDir: wsB, includeDefaultAgentDirs: false },
      disableControlFile: true,
      consentConfigDir: resolve(dirB, "consent-config"),
      renderHtml: () => "<html></html>",
      tunnelFactory: (opts) => cmdAdapter.start(opts),
    });

    try {
      const started = await launcherB.start();
      const origin = started.localUrl;
      const bootRes = await fetch(`${origin}/api/launcher/bootstrap`, {
        method: "POST",
        headers: {
          Origin: origin,
          "Content-Type": "application/json",
          "Sec-Fetch-Site": "same-origin",
        },
        body: JSON.stringify({ bootstrap: started.bootstrapToken }),
      });
      const { sessionBearer } = (await bootRes.json()) as { sessionBearer: string };

      const startReq = fetch(`${origin}/api/launcher/start`, {
        method: "POST",
        headers: {
          Authorization: `Bearer ${sessionBearer}`,
          Origin: origin,
          "Content-Type": "application/json",
          "Sec-Fetch-Site": "same-origin",
        },
        body: JSON.stringify({
          clientRequestId: "66666666-6666-4666-8666-666666666666",
          target: { kind: "demo" },
          online: true,
        }),
      }).catch(() => undefined);

      await cmdSpawned;

      await expect(launcherB.close()).rejects.toBeInstanceOf(TunnelTerminationError);
      expect(launcherB.getPendingTransportTeardownCount()).toBe(1);
      expect(cmdAlive).toBe(true);
      expect(cmdTermAttempts).toBe(1);

      cmdFailTeardown = false;
      await expect(launcherB.close()).resolves.toBeUndefined();
      expect(cmdAlive).toBe(false);
      expect(cmdTermAttempts).toBe(2);
      expect(launcherB.getPendingTransportTeardownCount()).toBe(0);
      await startReq;
    } finally {
      cmdFailTeardown = false;
      await launcherB.close().catch(() => undefined);
      rmSync(dirB, { recursive: true, force: true });
    }
  });

  test("Astra re-review Finding 3c: pre-URL startup timeout teardown failure is retried by /stop and replacement POST /api/launcher/start", async () => {
    const makeErrno = (code: string, message: string): NodeJS.ErrnoException => {
      const err = new Error(message) as NodeJS.ErrnoException;
      err.code = code;
      return err;
    };

    const dirC = makeTempDir("launcher-preurl-replace-retry");
    const wsC = resolve(dirC, "workspace");
    mkdirSync(wsC, { recursive: true, mode: 0o700 });
    chmodSync(wsC, 0o700);

    const leakedPid = 535353;
    let leakedAlive = true;
    let leakedFailTeardown = true;
    let leakedTermAttempts = 0;
    let leakedExitCode: number | null = null;
    const leakedChild = new EventEmitter() as ChildProcess;
    const leakedStdout = new PassThrough();
    const leakedStderr = new PassThrough();
    Object.defineProperty(leakedChild, "pid", { value: leakedPid });
    Object.defineProperty(leakedChild, "stdout", { value: leakedStdout });
    Object.defineProperty(leakedChild, "stderr", { value: leakedStderr });
    Object.defineProperty(leakedChild, "exitCode", { get: () => leakedExitCode });
    Object.defineProperty(leakedChild, "signalCode", { get: () => null });
    leakedChild.kill = ((signal?: NodeJS.Signals | number) => {
      if (leakedFailTeardown) {
        throw makeErrno("EPERM", "EPERM");
      }
      leakedAlive = false;
      leakedExitCode = 0;
      queueMicrotask(() =>
        leakedChild.emit("exit", 0, typeof signal === "string" ? signal : "SIGTERM"),
      );
      return true;
    }) as ChildProcess["kill"];

    let factoryCalls = 0;
    const launcherC = new PeekfeedLauncherServer({
      workspaceDir: wsC,
      discoverOptions: { workspaceDir: wsC, includeDefaultAgentDirs: false },
      disableControlFile: true,
      consentConfigDir: resolve(dirC, "consent-config"),
      renderHtml: () => "<html></html>",
      tunnelFactory: async (opts) => {
        factoryCalls += 1;
        if (factoryCalls === 1) {
          const timeoutAdapter = new CloudflareTunnelAdapter({
            binaryPath: "/fake/cloudflared",
            startupTimeoutMs: 40,
            termGraceMs: 20,
            killWaitMs: 20,
            spawnImpl: (() => leakedChild) as unknown as typeof spawn,
            processKillImpl: ((target: number, signal?: NodeJS.Signals | number) => {
              if (target === -leakedPid || target === leakedPid) {
                if (signal === "SIGTERM") {
                  leakedTermAttempts += 1;
                }
                if (!leakedAlive) {
                  throw makeErrno("ESRCH", "No such process");
                }
                if (signal === 0) return true;
                if (leakedFailTeardown) {
                  throw makeErrno("EPERM", "EPERM");
                }
                leakedAlive = false;
                leakedExitCode = 0;
                queueMicrotask(() =>
                  leakedChild.emit("exit", 0, typeof signal === "string" ? signal : "SIGTERM"),
                );
                return true;
              }
              throw makeErrno("ESRCH", "No such process");
            }) as typeof process.kill,
          });
          return timeoutAdapter.start(opts);
        }
        return {
          mode: "local_tunnel",
          publicUrl: `https://recovered-${opts.streamId}.trycloudflare.com`,
          close: async () => undefined,
        };
      },
    });

    try {
      const started = await launcherC.start();
      const origin = started.localUrl;
      const bootRes = await fetch(`${origin}/api/launcher/bootstrap`, {
        method: "POST",
        headers: {
          Origin: origin,
          "Content-Type": "application/json",
          "Sec-Fetch-Site": "same-origin",
        },
        body: JSON.stringify({ bootstrap: started.bootstrapToken }),
      });
      const { sessionBearer } = (await bootRes.json()) as { sessionBearer: string };
      const authHeaders = {
        Authorization: `Bearer ${sessionBearer}`,
        Origin: origin,
        "Content-Type": "application/json",
        "Sec-Fetch-Site": "same-origin",
      };

      // 1st start times out pre-URL and teardown fails -> HTTP 500 + pending teardown registered.
      const firstStartRes = await fetch(`${origin}/api/launcher/start`, {
        method: "POST",
        headers: authHeaders,
        body: JSON.stringify({
          clientRequestId: "77777777-7777-4777-8777-777777777777",
          target: { kind: "demo" },
          online: true,
        }),
      });
      expect(firstStartRes.status).toBe(500);
      expect(((await firstStartRes.json()) as { code?: string }).code).toBe(
        "tunnel_teardown_failed",
      );
      expect(launcherC.getPendingTransportTeardownCount()).toBe(1);
      expect(leakedAlive).toBe(true);
      expect(leakedTermAttempts).toBe(1);

      // /api/launcher/active exposes the pending pre-URL shareId so /stop can target it.
      const activeRes = await fetch(`${origin}/api/launcher/active`, {
        headers: { Authorization: `Bearer ${sessionBearer}`, "Sec-Fetch-Site": "same-origin" },
      });
      expect(activeRes.status).toBe(200);
      const activeBody = (await activeRes.json()) as {
        active: boolean;
        pendingTeardownShareIds?: string[];
      };
      expect(activeBody.active).toBe(false);
      expect(activeBody.pendingTeardownShareIds).toHaveLength(1);
      const leakedShareId = activeBody.pendingTeardownShareIds![0]!;

      // Retrying /stop while teardown still fails -> HTTP 500 and keeps pending entry.
      const stopFailRes = await fetch(`${origin}/api/host/shares/${leakedShareId}/stop`, {
        method: "POST",
        headers: authHeaders,
        body: JSON.stringify({}),
      });
      expect(stopFailRes.status).toBe(500);
      expect(leakedTermAttempts).toBe(2);
      expect(launcherC.getPendingTransportTeardownCount()).toBe(1);

      // Replacement start while teardown still fails -> retries teardown, rejects 500, does NOT launch 2nd tunnel!
      const blockedReplaceRes = await fetch(`${origin}/api/launcher/start`, {
        method: "POST",
        headers: authHeaders,
        body: JSON.stringify({
          clientRequestId: "88888888-8888-4888-8888-888888888888",
          target: { kind: "demo" },
          online: false,
        }),
      });
      expect(blockedReplaceRes.status).toBe(500);
      expect(((await blockedReplaceRes.json()) as { code?: string }).code).toBe(
        "tunnel_teardown_failed",
      );
      expect(leakedTermAttempts).toBe(3);
      expect(launcherC.getPendingTransportTeardownCount()).toBe(1);

      // Once teardown can succeed, replacement start retries and clears pending teardown, then starts cleanly!
      leakedFailTeardown = false;
      const okReplaceRes = await fetch(`${origin}/api/launcher/start`, {
        method: "POST",
        headers: authHeaders,
        body: JSON.stringify({
          clientRequestId: "99999999-9999-4999-8999-999999999999",
          target: { kind: "demo" },
          online: false,
        }),
      });
      expect(okReplaceRes.status).toBe(200);
      expect(leakedAlive).toBe(false);
      expect(leakedTermAttempts).toBe(4);
      expect(launcherC.getPendingTransportTeardownCount()).toBe(0);
    } finally {
      leakedFailTeardown = false;
      await launcherC.close().catch(() => undefined);
      rmSync(dirC, { recursive: true, force: true });
    }
  });

  test("Astra Finding 1: runShare reports non-zero exit and diagnostic when production removeHostMetadata fails to unlink share-owned host.json", async () => {
    const makeErrno = (code: string, message: string): NodeJS.ErrnoException => {
      const err = new Error(message) as NodeJS.ErrnoException;
      err.code = code;
      return err;
    };

    const runShareWithProductionCleanupFailure = async (mode: "unlink-eacces" | "chmod-0500") => {
      const dir = makeTempDir(`cli-share-host-meta-cleanup-${mode}`);
      const peekfeedDir = resolve(dir, ".peekfeed");
      const hostMetaPath = resolve(peekfeedDir, "host.json");
      const lockPath = resolve(peekfeedDir, "host.lock");
      const tunnelPid = mode === "unlink-eacces" ? 545451 : 545461;
      let tunnelAlive = true;
      let tunnelClosed = false;
      let tunnelExitCode: number | null = null;
      const tunnelChild = new EventEmitter() as ChildProcess;
      const tunnelStdout = new PassThrough();
      const tunnelStderr = new PassThrough();
      Object.defineProperty(tunnelChild, "pid", { value: tunnelPid });
      Object.defineProperty(tunnelChild, "stdout", { value: tunnelStdout });
      Object.defineProperty(tunnelChild, "stderr", { value: tunnelStderr });
      Object.defineProperty(tunnelChild, "exitCode", { get: () => tunnelExitCode });
      Object.defineProperty(tunnelChild, "signalCode", { get: () => null });
      tunnelChild.kill = (() => true) as ChildProcess["kill"];

      let recordedExitCode: number | undefined;
      let resolveExit!: (code: number) => void;
      const exitPromise = new Promise<number>((r) => {
        resolveExit = r;
      });
      let unlinkAttempts = 0;

      const savedConsoleError = console.error;
      const savedConsoleLog = console.log;
      const errorLogs: string[] = [];
      const stdoutLogs: string[] = [];
      console.error = (...args: unknown[]) => {
        errorLogs.push(args.map(String).join(" "));
      };
      console.log = (...args: unknown[]) => {
        stdoutLogs.push(args.map(String).join(" "));
      };

      try {
        await runShare(
          {
            demo: true,
            workspace: dir,
            "tunnel-cmd": "synthetic-tunnel --port {port}",
            "no-tui": true,
            json: true,
            port: "0",
          },
          {
            commandTunnelOptions: {
              startupTimeoutMs: 5_000,
              termGraceMs: 25,
              killWaitMs: 25,
              isWindows: false,
              spawnImpl: (() => {
                setTimeout(() => {
                  tunnelStdout.write(`https://host-meta-cleanup-${mode}.example.test\n`);
                }, 10);
                return tunnelChild;
              }) as unknown as typeof spawn,
              processKillImpl: ((target: number, signal?: NodeJS.Signals | number) => {
                if (target === -tunnelPid) {
                  if (!tunnelAlive) {
                    throw makeErrno("ESRCH", "No such process group");
                  }
                  if (signal === 0) {
                    return true;
                  }
                  tunnelAlive = false;
                  tunnelClosed = true;
                  tunnelExitCode = 0;
                  queueMicrotask(() =>
                    tunnelChild.emit("exit", 0, typeof signal === "string" ? signal : "SIGTERM"),
                  );
                  return true;
                }
                throw makeErrno("ESRCH", "No such process group");
              }) as typeof process.kill,
            },
            ...(mode === "unlink-eacces"
              ? {
                  publishHostMetadataOptions: {
                    unlinkHostMetadataSync: (targetPath: string) => {
                      unlinkAttempts += 1;
                      throw makeErrno("EACCES", `EACCES: permission denied, unlink '${targetPath}'`);
                    },
                  },
                }
              : {}),
            exit: (code: number) => {
              recordedExitCode = code;
              resolveExit(code);
            },
          },
        );

        expect(existsSync(hostMetaPath)).toBe(true);
        const startedPayload = JSON.parse(stdoutLogs[0]!) as {
          localUrl: string;
          guestLocalUrl: string;
        };

        if (mode === "chmod-0500") {
          chmodSync(peekfeedDir, 0o500);
        }

        process.emit("SIGTERM", "SIGTERM");
        const exitCode = await exitPromise;

        expect(exitCode).toBe(1);
        expect(recordedExitCode).toBe(1);
        if (mode === "unlink-eacces") {
          expect(unlinkAttempts).toBe(1);
        }
        expect(existsSync(hostMetaPath)).toBe(true);
        expect(existsSync(lockPath)).toBe(false);
        expect(tunnelClosed).toBe(true);
        expect(tunnelAlive).toBe(false);
        // Diagnostic must explicitly identify the failed host metadata cleanup and not falsely blame tunnel teardown.
        expect(
          errorLogs.some((line) =>
            mode === "unlink-eacces"
              ? line.includes("[peekfeed] host metadata cleanup failed") &&
                line.includes("EACCES: permission denied")
              : line.includes("[peekfeed] host metadata cleanup failed") &&
                line.includes("0500"),
          ),
        ).toBe(true);
        expect(errorLogs.some((line) => line.includes("tunnel teardown failed"))).toBe(false);
        // Both local HTTP servers must still have been closed despite host metadata cleanup rejecting.
        await expect(fetch(startedPayload.localUrl)).rejects.toThrow();
        await expect(fetch(startedPayload.guestLocalUrl)).rejects.toThrow();
      } finally {
        console.error = savedConsoleError;
        console.log = savedConsoleLog;
        if (existsSync(peekfeedDir)) {
          try {
            chmodSync(peekfeedDir, 0o700);
          } catch {
            // Ignore restore errors on non-POSIX filesystems.
          }
        }
        rmSync(dir, { recursive: true, force: true });
      }
    };

    // Case 1 (all platforms): real unlinkSync failure inside production removeHostMetadata /
    // removePublishedHostMetadataLockedAsync while .peekfeed is 0700 and host.json is share-owned.
    await runShareWithProductionCleanupFailure("unlink-eacces");

    // Case 2 (non-root POSIX): real OS chmod 0o500 on .peekfeed with zero publishHostMetadata hooks.
    if (process.platform !== "win32" && typeof process.getuid === "function" && process.getuid() !== 0) {
      await runShareWithProductionCleanupFailure("chmod-0500");
    }

    // Case 3: Direct verification of sync + async production removeHostMetadata error classification:
    // expected absent/replaced cases resolve cleanly, while real unlink errors (EACCES/EPERM/EBUSY)
    // and lock/directory failures throw/reject without leaking host.lock.
    const dirDirect = makeTempDir("host-meta-cleanup-error-classification");
    try {
      const sample = (token: string, port: number): HostMetadata => ({
        localUrl: `http://127.0.0.1:${port}`,
        hostToken: token,
        ingestUrl: `http://127.0.0.1:${port}/api/host/ingest`,
        t3IngestUrl: `http://127.0.0.1:${port}/api/host/ingest/t3`,
        shareUrl: `http://127.0.0.1:${port + 1}`,
        startedAt: 1700000000000,
      });

      for (const code of ["EACCES", "EPERM", "EBUSY"] as const) {
        const wsSync = resolve(dirDirect, `ws-sync-${code}`);
        mkdirSync(wsSync, { mode: 0o700 });
        const cleanupSync = publishHostMetadata(sample(`dummy-sync-${code}`, 47101), wsSync, {
          unlinkHostMetadataSync: () => {
            throw makeErrno(code, `${code}: synthetic unlink failure`);
          },
        });
        expect(() => cleanupSync()).toThrow(new RegExp(`${code}: synthetic unlink failure`));
        expect(existsSync(resolve(wsSync, ".peekfeed/host.json"))).toBe(true);
        expect(existsSync(resolve(wsSync, ".peekfeed/host.lock"))).toBe(false);

        const wsAsync = resolve(dirDirect, `ws-async-${code}`);
        mkdirSync(wsAsync, { mode: 0o700 });
        const cleanupAsync = await publishHostMetadataAsync(
          sample(`dummy-async-${code}`, 47103),
          wsAsync,
          {
            unlinkHostMetadataSync: () => {
              throw makeErrno(code, `${code}: synthetic async unlink failure`);
            },
          },
        );
        await expect(cleanupAsync()).rejects.toThrow(
          new RegExp(`${code}: synthetic async unlink failure`),
        );
        expect(existsSync(resolve(wsAsync, ".peekfeed/host.json"))).toBe(true);
        expect(existsSync(resolve(wsAsync, ".peekfeed/host.lock"))).toBe(false);
      }

      // ENOENT during unlink or repeated cleanup (already absent) must still return cleanly.
      const wsAbsent = resolve(dirDirect, "ws-absent");
      mkdirSync(wsAbsent, { mode: 0o700 });
      const cleanupEnoent = await publishHostMetadataAsync(
        sample("dummy-enoent-ok", 47105),
        wsAbsent,
        {
          unlinkHostMetadataSync: (targetPath) => {
            unlinkSync(targetPath);
            throw makeErrno("ENOENT", "ENOENT: already unlinked concurrently");
          },
        },
      );
      await cleanupEnoent();
      await cleanupEnoent();
      expect(existsSync(resolve(wsAbsent, ".peekfeed/host.json"))).toBe(false);
      expect(existsSync(resolve(wsAbsent, ".peekfeed/host.lock"))).toBe(false);

      // Deleted .peekfeed directory before cleanup must also return cleanly without throwing.
      const wsDeletedDir = resolve(dirDirect, "ws-deleted-dir");
      mkdirSync(wsDeletedDir, { mode: 0o700 });
      const cleanupDeletedDir = await publishHostMetadataAsync(
        sample("dummy-deleted-dir", 47107),
        wsDeletedDir,
      );
      rmSync(resolve(wsDeletedDir, ".peekfeed"), { recursive: true, force: true });
      await cleanupDeletedDir();
      expect(existsSync(resolve(wsDeletedDir, ".peekfeed"))).toBe(false);
    } finally {
      rmSync(dirDirect, { recursive: true, force: true });
    }
  });

  test("Astra Finding 2: direct runShare shutdown retains TunnelTerminationError.retryClose for bounded pre-URL retry cleanup", async () => {
    const makeErrno = (code: string, message: string): NodeJS.ErrnoException => {
      const err = new Error(message) as NodeJS.ErrnoException;
      err.code = code;
      return err;
    };

    // Case A: CommandTunnelAdapter pre-URL cancellation fails transiently on 1st attempt,
    // then runShare invokes retryClose on 2nd attempt -> child terminates cleanly and exits 0.
    const dirA = makeTempDir("cli-share-preurl-retry-ok");
    const cmdPid = 545452;
    let cmdAlive = true;
    let cmdTermAttempts = 0;
    let cmdExitCode: number | null = null;
    const cmdChild = new EventEmitter() as ChildProcess;
    const cmdStdout = new PassThrough();
    const cmdStderr = new PassThrough();
    Object.defineProperty(cmdChild, "pid", { value: cmdPid });
    Object.defineProperty(cmdChild, "stdout", { value: cmdStdout });
    Object.defineProperty(cmdChild, "stderr", { value: cmdStderr });
    Object.defineProperty(cmdChild, "exitCode", { get: () => cmdExitCode });
    Object.defineProperty(cmdChild, "signalCode", { get: () => null });
    cmdChild.kill = (() => true) as ChildProcess["kill"];

    let exitCodeA: number | undefined;
    const savedConsoleError = console.error;
    const errorLogsA: string[] = [];
    console.error = (...args: unknown[]) => {
      errorLogsA.push(args.map(String).join(" "));
    };

    try {
      await runShare(
        {
          demo: true,
          workspace: dirA,
          "tunnel-cmd": "synthetic-cmd-tunnel --port {port}",
          "no-tui": true,
          port: "0",
        },
        {
          commandTunnelOptions: {
            startupTimeoutMs: 5_000,
            termGraceMs: 25,
            killWaitMs: 25,
            isWindows: false,
            spawnImpl: (() => {
              setTimeout(() => {
                process.emit("SIGTERM", "SIGTERM");
              }, 15);
              return cmdChild;
            }) as unknown as typeof spawn,
            processKillImpl: ((target: number, signal?: NodeJS.Signals | number) => {
              if (target === -cmdPid) {
                if (signal === "SIGTERM") {
                  cmdTermAttempts += 1;
                }
                if (!cmdAlive) {
                  throw makeErrno("ESRCH", "No such process group");
                }
                if (signal === 0) {
                  return true;
                }
                // 1st attempt (during adapter.start abort) fails transiently with EPERM;
                // 2nd attempt (via TunnelTerminationError.retryClose in runShare cleanup) succeeds.
                if (cmdTermAttempts <= 1) {
                  throw makeErrno("EPERM", `transient kill(${target}, ${String(signal)}) EPERM`);
                }
                cmdAlive = false;
                cmdExitCode = 0;
                queueMicrotask(() =>
                  cmdChild.emit("exit", 0, typeof signal === "string" ? signal : "SIGTERM"),
                );
                return true;
              }
              throw makeErrno("ESRCH", "No such process group");
            }) as typeof process.kill,
          },
          tunnelTeardownRetryAttempts: 2,
          tunnelTeardownRetryDelayMs: 10,
          exit: (code: number) => {
            exitCodeA = code;
          },
        },
      );

      expect(exitCodeA).toBe(0);
      expect(cmdAlive).toBe(false);
      expect(cmdTermAttempts).toBe(2);
      expect(errorLogsA.some((line) => line.includes("tunnel teardown failed"))).toBe(false);
    } finally {
      console.error = savedConsoleError;
      rmSync(dirA, { recursive: true, force: true });
    }

    // Case B: CloudflareTunnelAdapter pre-URL cancellation fails transiently on 1st attempt,
    // then runShare invokes retryClose on 2nd attempt -> child terminates cleanly and exits 0.
    const dirB = makeTempDir("cli-share-preurl-cf-retry-ok");
    const cfPid = 545453;
    let cfAlive = true;
    let cfTermAttempts = 0;
    let cfExitCode: number | null = null;
    const cfChild = new EventEmitter() as ChildProcess;
    const cfStdout = new PassThrough();
    const cfStderr = new PassThrough();
    Object.defineProperty(cfChild, "pid", { value: cfPid });
    Object.defineProperty(cfChild, "stdout", { value: cfStdout });
    Object.defineProperty(cfChild, "stderr", { value: cfStderr });
    Object.defineProperty(cfChild, "exitCode", { get: () => cfExitCode });
    Object.defineProperty(cfChild, "signalCode", { get: () => null });
    cfChild.kill = ((signal?: NodeJS.Signals | number) => {
      if (cfTermAttempts <= 1) {
        throw makeErrno("EPERM", `transient child.kill(${String(signal)}) EPERM`);
      }
      cfAlive = false;
      cfExitCode = 0;
      queueMicrotask(() =>
        cfChild.emit("exit", 0, typeof signal === "string" ? signal : "SIGTERM"),
      );
      return true;
    }) as ChildProcess["kill"];

    let exitCodeB: number | undefined;
    const errorLogsB: string[] = [];
    console.error = (...args: unknown[]) => {
      errorLogsB.push(args.map(String).join(" "));
    };

    try {
      await runShare(
        {
          demo: true,
          workspace: dirB,
          tunnel: "cloudflare",
          "no-tui": true,
          port: "0",
        },
        {
          cloudflareTunnelOptions: {
            binaryPath: "/fake/cloudflared",
            startupTimeoutMs: 5_000,
            termGraceMs: 25,
            killWaitMs: 25,
            spawnImpl: (() => {
              setTimeout(() => {
                process.emit("SIGTERM", "SIGTERM");
              }, 15);
              return cfChild;
            }) as unknown as typeof spawn,
            processKillImpl: ((target: number, signal?: NodeJS.Signals | number) => {
              if (target === -cfPid || target === cfPid) {
                if (signal === "SIGTERM") {
                  cfTermAttempts += 1;
                }
                if (!cfAlive) {
                  throw makeErrno("ESRCH", "No such process");
                }
                if (signal === 0) {
                  return true;
                }
                if (cfTermAttempts <= 1) {
                  throw makeErrno("EPERM", `transient kill(${target}, ${String(signal)}) EPERM`);
                }
                cfAlive = false;
                cfExitCode = 0;
                queueMicrotask(() =>
                  cfChild.emit("exit", 0, typeof signal === "string" ? signal : "SIGTERM"),
                );
                return true;
              }
              throw makeErrno("ESRCH", "No such process");
            }) as typeof process.kill,
          },
          tunnelTeardownRetryAttempts: 2,
          tunnelTeardownRetryDelayMs: 10,
          exit: (code: number) => {
            exitCodeB = code;
          },
        },
      );

      expect(exitCodeB).toBe(0);
      expect(cfAlive).toBe(false);
      expect(cfTermAttempts).toBe(2);
      expect(errorLogsB.some((line) => line.includes("tunnel teardown failed"))).toBe(false);
    } finally {
      console.error = savedConsoleError;
      rmSync(dirB, { recursive: true, force: true });
    }

    // Case C: Pre-URL cancellation where bounded retryClose attempts ALSO fail ->
    // runShare stops after bounded attempts, logs diagnostic, and exits 1.
    const dirC = makeTempDir("cli-share-preurl-retry-fail");
    const stuckPid = 545454;
    let stuckTermAttempts = 0;
    const stuckChild = new EventEmitter() as ChildProcess;
    const stuckStdout = new PassThrough();
    const stuckStderr = new PassThrough();
    Object.defineProperty(stuckChild, "pid", { value: stuckPid });
    Object.defineProperty(stuckChild, "stdout", { value: stuckStdout });
    Object.defineProperty(stuckChild, "stderr", { value: stuckStderr });
    Object.defineProperty(stuckChild, "exitCode", { get: () => null });
    Object.defineProperty(stuckChild, "signalCode", { get: () => null });
    stuckChild.kill = (() => true) as ChildProcess["kill"];

    let exitCodeC: number | undefined;
    const errorLogsC: string[] = [];
    console.error = (...args: unknown[]) => {
      errorLogsC.push(args.map(String).join(" "));
    };

    try {
      await runShare(
        {
          demo: true,
          workspace: dirC,
          "tunnel-cmd": "synthetic-stuck-tunnel --port {port}",
          "no-tui": true,
          port: "0",
        },
        {
          commandTunnelOptions: {
            startupTimeoutMs: 5_000,
            termGraceMs: 20,
            killWaitMs: 20,
            isWindows: false,
            spawnImpl: (() => {
              setTimeout(() => {
                process.emit("SIGTERM", "SIGTERM");
              }, 15);
              return stuckChild;
            }) as unknown as typeof spawn,
            processKillImpl: ((target: number, signal?: NodeJS.Signals | number) => {
              if (target === -stuckPid) {
                if (signal === "SIGTERM") {
                  stuckTermAttempts += 1;
                }
                if (signal === 0) {
                  return true;
                }
                throw makeErrno("EPERM", `persistent kill(${target}, ${String(signal)}) EPERM`);
              }
              throw makeErrno("ESRCH", "No such process group");
            }) as typeof process.kill,
          },
          tunnelTeardownRetryAttempts: 2,
          tunnelTeardownRetryDelayMs: 10,
          exit: (code: number) => {
            exitCodeC = code;
          },
        },
      );

      expect(exitCodeC).toBe(1);
      // 1 initial attempt inside CommandTunnelAdapter.start + 2 bounded retries via retryClose.
      expect(stuckTermAttempts).toBe(3);
      expect(errorLogsC.some((line) => line.includes("tunnel teardown failed"))).toBe(true);
    } finally {
      console.error = savedConsoleError;
      rmSync(dirC, { recursive: true, force: true });
    }
  });

  test("Astra Finding 3: direct runShare shutdown retries transient post-URL transportHandle.close() failure cleanly", async () => {
    const makeErrno = (code: string, message: string): NodeJS.ErrnoException => {
      const err = new Error(message) as NodeJS.ErrnoException;
      err.code = code;
      return err;
    };

    // Case A: Established tunnel (post-URL) fails transiently on 1st close() attempt,
    // succeeds on 2nd attempt via retryTunnelClose -> exits 0 with child terminated.
    const dirA = makeTempDir("cli-share-posturl-retry-ok");
    const cmdPid = 545460;
    let cmdAlive = true;
    let cmdTermAttempts = 0;
    let cmdExitCode: number | null = null;
    const cmdChild = new EventEmitter() as ChildProcess;
    const cmdStdout = new PassThrough();
    const cmdStderr = new PassThrough();
    Object.defineProperty(cmdChild, "pid", { value: cmdPid });
    Object.defineProperty(cmdChild, "stdout", { value: cmdStdout });
    Object.defineProperty(cmdChild, "stderr", { value: cmdStderr });
    Object.defineProperty(cmdChild, "exitCode", { get: () => cmdExitCode });
    Object.defineProperty(cmdChild, "signalCode", { get: () => null });
    cmdChild.kill = (() => true) as ChildProcess["kill"];

    let resolveExitA!: (code: number) => void;
    const exitPromiseA = new Promise<number>((resolveExit) => {
      resolveExitA = resolveExit;
    });
    const savedConsoleError = console.error;
    const savedConsoleLog = console.log;
    const errorLogsA: string[] = [];
    const stdoutLogsA: string[] = [];
    console.error = (...args: unknown[]) => {
      errorLogsA.push(args.map(String).join(" "));
    };
    console.log = (...args: unknown[]) => {
      stdoutLogsA.push(args.map(String).join(" "));
    };

    try {
      await runShare(
        {
          demo: true,
          workspace: dirA,
          "tunnel-cmd": "synthetic-established-tunnel --port {port}",
          "no-tui": true,
          json: true,
          port: "0",
        },
        {
          commandTunnelOptions: {
            startupTimeoutMs: 5_000,
            termGraceMs: 25,
            killWaitMs: 25,
            isWindows: false,
            spawnImpl: (() => {
              setTimeout(() => {
                cmdStdout.write("Forwarding https://established-retry.example.test\n");
              }, 5);
              return cmdChild;
            }) as unknown as typeof spawn,
            processKillImpl: ((target: number, signal?: NodeJS.Signals | number) => {
              if (target === -cmdPid) {
                if (signal === "SIGTERM") {
                  cmdTermAttempts += 1;
                }
                if (!cmdAlive) {
                  throw makeErrno("ESRCH", "No such process group");
                }
                if (signal === 0) {
                  return true;
                }
                if (cmdTermAttempts <= 1) {
                  throw makeErrno("EPERM", `transient post-URL kill(${target}, ${String(signal)}) EPERM`);
                }
                cmdAlive = false;
                cmdExitCode = 0;
                queueMicrotask(() =>
                  cmdChild.emit("exit", 0, typeof signal === "string" ? signal : "SIGTERM"),
                );
                return true;
              }
              throw makeErrno("ESRCH", "No such process group");
            }) as typeof process.kill,
          },
          tunnelTeardownRetryAttempts: 2,
          tunnelTeardownRetryDelayMs: 10,
          exit: (code: number) => {
            resolveExitA(code);
          },
        },
      );

      // Tunnel URL is already established and share is live. Trigger shutdown via SIGTERM.
      const startedPayloadA = JSON.parse(stdoutLogsA[0]!) as { shareUrl: string; tunnelActive: boolean };
      expect(startedPayloadA.tunnelActive).toBe(true);
      expect(startedPayloadA.shareUrl).toBe("https://established-retry.example.test");

      process.emit("SIGTERM", "SIGTERM");
      const exitCodeA = await exitPromiseA;

      expect(exitCodeA).toBe(0);
      expect(cmdAlive).toBe(false);
      expect(cmdTermAttempts).toBe(2);
      expect(errorLogsA.some((line) => line.includes("tunnel teardown failed"))).toBe(false);
    } finally {
      console.error = savedConsoleError;
      console.log = savedConsoleLog;
      rmSync(dirA, { recursive: true, force: true });
    }

    // Case B: Established tunnel fails persistently across all bounded close() attempts ->
    // stops after maxAttempts, logs diagnostic, and exits 1.
    const dirB = makeTempDir("cli-share-posturl-retry-fail");
    const stuckPid = 545461;
    let stuckTermAttempts = 0;
    const stuckChild = new EventEmitter() as ChildProcess;
    const stuckStdout = new PassThrough();
    const stuckStderr = new PassThrough();
    Object.defineProperty(stuckChild, "pid", { value: stuckPid });
    Object.defineProperty(stuckChild, "stdout", { value: stuckStdout });
    Object.defineProperty(stuckChild, "stderr", { value: stuckStderr });
    Object.defineProperty(stuckChild, "exitCode", { get: () => null });
    Object.defineProperty(stuckChild, "signalCode", { get: () => null });
    stuckChild.kill = (() => true) as ChildProcess["kill"];

    let resolveExitB!: (code: number) => void;
    const exitPromiseB = new Promise<number>((resolveExit) => {
      resolveExitB = resolveExit;
    });
    const errorLogsB: string[] = [];
    const stdoutLogsB: string[] = [];
    console.error = (...args: unknown[]) => {
      errorLogsB.push(args.map(String).join(" "));
    };
    console.log = (...args: unknown[]) => {
      stdoutLogsB.push(args.map(String).join(" "));
    };

    try {
      await runShare(
        {
          demo: true,
          workspace: dirB,
          "tunnel-cmd": "synthetic-established-stuck --port {port}",
          "no-tui": true,
          json: true,
          port: "0",
        },
        {
          commandTunnelOptions: {
            startupTimeoutMs: 5_000,
            termGraceMs: 20,
            killWaitMs: 20,
            isWindows: false,
            spawnImpl: (() => {
              setTimeout(() => {
                stuckStdout.write("Forwarding https://established-stuck.example.test\n");
              }, 5);
              return stuckChild;
            }) as unknown as typeof spawn,
            processKillImpl: ((target: number, signal?: NodeJS.Signals | number) => {
              if (target === -stuckPid) {
                if (signal === "SIGTERM") {
                  stuckTermAttempts += 1;
                }
                if (signal === 0) {
                  return true;
                }
                throw makeErrno("EPERM", `persistent post-URL kill(${target}, ${String(signal)}) EPERM`);
              }
              throw makeErrno("ESRCH", "No such process group");
            }) as typeof process.kill,
          },
          tunnelTeardownRetryAttempts: 2,
          tunnelTeardownRetryDelayMs: 10,
          exit: (code: number) => {
            resolveExitB(code);
          },
        },
      );

      const startedPayloadB = JSON.parse(stdoutLogsB[0]!) as { shareUrl: string; tunnelActive: boolean };
      expect(startedPayloadB.tunnelActive).toBe(true);
      expect(startedPayloadB.shareUrl).toBe("https://established-stuck.example.test");

      process.emit("SIGTERM", "SIGTERM");
      const exitCodeB = await exitPromiseB;

      expect(exitCodeB).toBe(1);
      expect(stuckTermAttempts).toBe(2);
      expect(errorLogsB.some((line) => line.includes("tunnel teardown failed"))).toBe(true);
    } finally {
      console.error = savedConsoleError;
      console.log = savedConsoleLog;
      rmSync(dirB, { recursive: true, force: true });
    }
  });

  test("Astra Finding 4: publishHostMetadata and publishHostMetadataAsync snapshot metadata so caller mutations cannot break cleanup", async () => {
    // Case A: Synchronous publishHostMetadata -> caller mutates metadata.hostToken after publish.
    const dirSync = makeTempDir("host-meta-snapshot-sync");
    try {
      const metadata: HostMetadata = {
        localUrl: "http://127.0.0.1:4101",
        hostToken: "synthetic-sync-token-1",
        ingestUrl: "http://127.0.0.1:4101/api/host/ingest",
        t3IngestUrl: "http://127.0.0.1:4101/api/host/ingest/t3",
        shareUrl: "http://127.0.0.1:4102/s/sync-1",
        startedAt: 1700000001000,
      };
      const hostMetaPath = join(dirSync, ".peekfeed", "host.json");
      const removeSync = publishHostMetadata(metadata, dirSync);

      // Mutate caller's metadata object after publication.
      metadata.hostToken = "synthetic-sync-token-mutated";
      metadata.shareUrl = "http://127.0.0.1:9999/mutated";

      const published = JSON.parse(readFileSync(hostMetaPath, "utf8")) as HostMetadata;
      expect(published.hostToken).toBe("synthetic-sync-token-1");

      removeSync();
      expect(existsSync(hostMetaPath)).toBe(false);
    } finally {
      rmSync(dirSync, { recursive: true, force: true });
    }

    // Case B: Async publishHostMetadataAsync -> caller mutates metadata BOTH immediately
    // before the first await resolves AND after publication resolves.
    const dirAsync = makeTempDir("host-meta-snapshot-async");
    try {
      const metadata: HostMetadata = {
        localUrl: "http://127.0.0.1:4201",
        hostToken: "synthetic-async-token-1",
        ingestUrl: "http://127.0.0.1:4201/api/host/ingest",
        t3IngestUrl: "http://127.0.0.1:4201/api/host/ingest/t3",
        shareUrl: "http://127.0.0.1:4202/s/async-1",
        startedAt: 1700000002000,
      };
      const hostMetaPath = join(dirAsync, ".peekfeed", "host.json");
      const publishPromise = publishHostMetadataAsync(metadata, dirAsync);

      // Mutate synchronously before the async publication settles.
      metadata.hostToken = "synthetic-async-token-in-flight";
      metadata.shareUrl = "http://127.0.0.1:9999/in-flight";

      const removeAsync = await publishPromise;
      const published = JSON.parse(readFileSync(hostMetaPath, "utf8")) as HostMetadata;
      expect(published.hostToken).toBe("synthetic-async-token-1");
      expect(published.shareUrl).toBe("http://127.0.0.1:4202/s/async-1");

      // Mutate again after publication resolves.
      metadata.hostToken = "synthetic-async-token-post-publish";

      await removeAsync();
      expect(existsSync(hostMetaPath)).toBe(false);
    } finally {
      rmSync(dirAsync, { recursive: true, force: true });
    }

    // Case C: Reusing the same mutable metadata object for two sequential shares preserves
    // share 2 when share 1 cleans up, and removes share 2 cleanly even after another mutation.
    const dirReuse = makeTempDir("host-meta-snapshot-reuse");
    try {
      const sharedObj: HostMetadata = {
        localUrl: "http://127.0.0.1:4301",
        hostToken: "synthetic-reuse-token-1",
        ingestUrl: "http://127.0.0.1:4301/api/host/ingest",
        t3IngestUrl: "http://127.0.0.1:4301/api/host/ingest/t3",
        shareUrl: "http://127.0.0.1:4302/s/reuse-1",
        startedAt: 1700000003000,
      };
      const hostMetaPath = join(dirReuse, ".peekfeed", "host.json");
      const removeFirst = await publishHostMetadataAsync(sharedObj, dirReuse);

      sharedObj.hostToken = "synthetic-reuse-token-2";
      sharedObj.shareUrl = "http://127.0.0.1:4302/s/reuse-2";
      const removeSecond = await publishHostMetadataAsync(sharedObj, dirReuse);

      sharedObj.hostToken = "synthetic-reuse-token-3";

      // Share 1 cleanup must NOT remove Share 2's host.json.
      await removeFirst();
      expect(existsSync(hostMetaPath)).toBe(true);
      expect((JSON.parse(readFileSync(hostMetaPath, "utf8")) as HostMetadata).hostToken).toBe(
        "synthetic-reuse-token-2",
      );

      // Share 2 cleanup MUST still remove its own host.json despite sharedObj being mutated to token 3.
      await removeSecond();
      expect(existsSync(hostMetaPath)).toBe(false);
    } finally {
      rmSync(dirReuse, { recursive: true, force: true });
    }
  });

  test("Astra re-review Finding 4: launcher stop and close surface host.json lock timeout and retain remover for retry", async () => {
    const writeActiveLock = (workspaceDir: string): string => {
      const lockPath = resolve(workspaceDir, HOST_META_LOCK_FILE);
      const identity = getCurrentLockProcessIdentity();
      writeFileSync(
        lockPath,
        `${JSON.stringify({
          pid: identity.pid,
          token: `synthetic-lock-${randomUUID()}`,
          createdAt: Date.now(),
          hostname: identity.hostname,
          ...(identity.machineId ? { machineId: identity.machineId } : {}),
          ...(identity.pidNamespace ? { pidNamespace: identity.pidNamespace } : {}),
          ...(identity.bootId ? { bootId: identity.bootId } : {}),
          ...(identity.processStartTicks ? { processStartTicks: identity.processStartTicks } : {}),
        })}\n`,
        { mode: 0o600 },
      );
      return lockPath;
    };

    // Case A: POST /api/host/shares/:shareId/stop fails with 500 when host.lock times out,
    // retains the metadata remover, exposes shareId in /api/launcher/active, and removes host.json on retry.
    const dirA = makeTempDir("launcher-host-meta-stop-retry");
    const wsA = resolve(dirA, "workspace");
    mkdirSync(wsA, { recursive: true, mode: 0o700 });
    chmodSync(wsA, 0o700);
    let stopNotificationsA = 0;
    const launcherA = new PeekfeedLauncherServer({
      workspaceDir: wsA,
      discoverOptions: { workspaceDir: wsA, includeDefaultAgentDirs: false },
      disableControlFile: true,
      consentConfigDir: resolve(dirA, "consent-config"),
      hostMetaOptions: { lockTimeoutMs: 60 },
      renderHtml: () => "<html></html>",
      onShareStopped: () => {
        stopNotificationsA += 1;
      },
    });
    const hostMetaPathA = resolve(wsA, ".peekfeed", "host.json");
    let lockPathA: string | undefined;

    try {
      const started = await launcherA.start();
      const origin = started.localUrl;
      const bootRes = await fetch(`${origin}/api/launcher/bootstrap`, {
        method: "POST",
        headers: {
          Origin: origin,
          "Content-Type": "application/json",
          "Sec-Fetch-Site": "same-origin",
        },
        body: JSON.stringify({ bootstrap: started.bootstrapToken }),
      });
      const { sessionBearer } = (await bootRes.json()) as { sessionBearer: string };
      const authHeaders = {
        Authorization: `Bearer ${sessionBearer}`,
        Origin: origin,
        "Content-Type": "application/json",
        "Sec-Fetch-Site": "same-origin",
      };

      const startRes = await fetch(`${origin}/api/launcher/start`, {
        method: "POST",
        headers: authHeaders,
        body: JSON.stringify({
          clientRequestId: "12121212-1212-4121-8121-121212121212",
          target: { kind: "demo" },
          online: false,
        }),
      });
      expect(startRes.status).toBe(200);
      const summary = (await startRes.json()) as ActiveShareSummary;
      expect(existsSync(hostMetaPathA)).toBe(true);

      // Hold host.lock so removeHostMetadata times out during /stop.
      lockPathA = writeActiveLock(wsA);
      const failedStopRes = await fetch(`${origin}/api/host/shares/${summary.shareId}/stop`, {
        method: "POST",
        headers: authHeaders,
        body: JSON.stringify({}),
      });
      expect(failedStopRes.status).toBe(500);
      const failedStopBody = (await failedStopRes.json()) as { code?: string; error?: string };
      expect(failedStopBody.code).toBe("host_metadata_cleanup_failed");
      expect(failedStopBody.error).toMatch(/lock/i);
      expect(existsSync(hostMetaPathA)).toBe(true);
      expect(launcherA.getPendingHostMetadataCleanupCount()).toBe(1);
      expect(stopNotificationsA).toBe(0);

      // /api/launcher/active exposes the shareId needing retry cleanup.
      const activeRes = await fetch(`${origin}/api/launcher/active`, {
        headers: { Authorization: `Bearer ${sessionBearer}`, "Sec-Fetch-Site": "same-origin" },
      });
      expect(activeRes.status).toBe(200);
      const activeBody = (await activeRes.json()) as {
        active: boolean;
        pendingTeardownShareIds?: string[];
      };
      expect(activeBody.active).toBe(false);
      expect(activeBody.pendingTeardownShareIds).toEqual([summary.shareId]);

      // Release host.lock and retry /stop -> removes host.json cleanly and fires onShareStopped.
      unlinkSync(lockPathA);
      lockPathA = undefined;

      const retryStopRes = await fetch(`${origin}/api/host/shares/${summary.shareId}/stop`, {
        method: "POST",
        headers: authHeaders,
        body: JSON.stringify({}),
      });
      expect(retryStopRes.status).toBe(200);
      expect(await retryStopRes.json()).toEqual({
        shareId: summary.shareId,
        stopped: true,
        retried: true,
      });
      expect(existsSync(hostMetaPathA)).toBe(false);
      expect(launcherA.getPendingHostMetadataCleanupCount()).toBe(0);
      expect(stopNotificationsA).toBe(1);
    } finally {
      if (lockPathA && existsSync(lockPathA)) {
        unlinkSync(lockPathA);
      }
      await launcherA.close().catch(() => undefined);
      rmSync(dirA, { recursive: true, force: true });
    }

    // Case B: launcher.close() rejects with HostMetadataCleanupError when host.lock times out,
    // keeps host.json remover queued, and removes host.json cleanly on retry launcher.close().
    const dirB = makeTempDir("launcher-host-meta-close-retry");
    const wsB = resolve(dirB, "workspace");
    mkdirSync(wsB, { recursive: true, mode: 0o700 });
    chmodSync(wsB, 0o700);
    const launcherB = new PeekfeedLauncherServer({
      workspaceDir: wsB,
      discoverOptions: { workspaceDir: wsB, includeDefaultAgentDirs: false },
      disableControlFile: true,
      consentConfigDir: resolve(dirB, "consent-config"),
      hostMetaOptions: { lockTimeoutMs: 60 },
      renderHtml: () => "<html></html>",
    });
    const hostMetaPathB = resolve(wsB, ".peekfeed", "host.json");
    let lockPathB: string | undefined;

    try {
      const started = await launcherB.start();
      const origin = started.localUrl;
      const bootRes = await fetch(`${origin}/api/launcher/bootstrap`, {
        method: "POST",
        headers: {
          Origin: origin,
          "Content-Type": "application/json",
          "Sec-Fetch-Site": "same-origin",
        },
        body: JSON.stringify({ bootstrap: started.bootstrapToken }),
      });
      const { sessionBearer } = (await bootRes.json()) as { sessionBearer: string };

      const startRes = await fetch(`${origin}/api/launcher/start`, {
        method: "POST",
        headers: {
          Authorization: `Bearer ${sessionBearer}`,
          Origin: origin,
          "Content-Type": "application/json",
          "Sec-Fetch-Site": "same-origin",
        },
        body: JSON.stringify({
          clientRequestId: "34343434-3434-4343-8343-343434343434",
          target: { kind: "demo" },
          online: false,
        }),
      });
      expect(startRes.status).toBe(200);
      expect(existsSync(hostMetaPathB)).toBe(true);

      lockPathB = writeActiveLock(wsB);

      // 1st close() must fail with HostMetadataCleanupError while lock is held.
      await expect(launcherB.close()).rejects.toBeInstanceOf(HostMetadataCleanupError);
      expect(existsSync(hostMetaPathB)).toBe(true);
      expect(launcherB.getPendingHostMetadataCleanupCount()).toBe(1);

      // 2nd close() while lock is STILL held continues rejecting and retains the remover.
      await expect(launcherB.close()).rejects.toBeInstanceOf(HostMetadataCleanupError);
      expect(existsSync(hostMetaPathB)).toBe(true);
      expect(launcherB.getPendingHostMetadataCleanupCount()).toBe(1);

      // Release lock -> 3rd close() succeeds and removes host.json.
      unlinkSync(lockPathB);
      lockPathB = undefined;

      await expect(launcherB.close()).resolves.toBeUndefined();
      expect(existsSync(hostMetaPathB)).toBe(false);
      expect(launcherB.getPendingHostMetadataCleanupCount()).toBe(0);
    } finally {
      if (lockPathB && existsSync(lockPathB)) {
        unlinkSync(lockPathB);
      }
      await launcherB.close().catch(() => undefined);
      rmSync(dirB, { recursive: true, force: true });
    }
  });

  test("Astra re-review Finding 5: snapshotHostMetadata ignores custom toJSON, extra properties, and mutating getters", async () => {
    const dir = makeTempDir("host-meta-snapshot-tojson");
    try {
      // Case A: sync publishHostMetadata with own toJSON returning a spoofed hostToken + extra property.
      const wsSync = resolve(dir, "sync-own-tojson");
      mkdirSync(wsSync, { mode: 0o700 });
      const syncHostMetaPath = join(wsSync, ".peekfeed", "host.json");
      const syncInput = {
        localUrl: "http://127.0.0.1:4401",
        hostToken: "synthetic-real-sync-token",
        ingestUrl: "http://127.0.0.1:4401/api/host/ingest",
        t3IngestUrl: "http://127.0.0.1:4401/api/host/ingest/t3",
        shareUrl: "http://127.0.0.1:4402/s/sync",
        startedAt: 1700000010000,
        extraSecret: "should-never-be-serialized",
        toJSON() {
          return {
            localUrl: "http://127.0.0.1:4401",
            hostToken: "synthetic-spoofed-tojson-token",
            ingestUrl: "http://127.0.0.1:4401/api/host/ingest",
            t3IngestUrl: "http://127.0.0.1:4401/api/host/ingest/t3",
            shareUrl: "http://127.0.0.1:4402/s/sync",
            startedAt: 1700000010000,
          };
        },
      } as HostMetadata;

      const removeSync = publishHostMetadata(syncInput, wsSync);
      const publishedSync = JSON.parse(readFileSync(syncHostMetaPath, "utf8")) as Record<
        string,
        unknown
      >;
      expect(publishedSync.hostToken).toBe("synthetic-real-sync-token");
      expect(Object.keys(publishedSync).sort()).toEqual([
        "hostToken",
        "ingestUrl",
        "localUrl",
        "shareUrl",
        "startedAt",
        "t3IngestUrl",
      ]);
      removeSync();
      expect(existsSync(syncHostMetaPath)).toBe(false);

      // Case B: async publishHostMetadataAsync with prototype toJSON + mutating hostToken getter.
      const wsAsync = resolve(dir, "async-proto-tojson-getter");
      mkdirSync(wsAsync, { mode: 0o700 });
      const asyncHostMetaPath = join(wsAsync, ".peekfeed", "host.json");
      let tokenReads = 0;
      const proto = {
        toJSON() {
          return {
            localUrl: "http://127.0.0.1:4411",
            hostToken: "synthetic-spoofed-proto-token",
            ingestUrl: "http://127.0.0.1:4411/api/host/ingest",
            t3IngestUrl: "http://127.0.0.1:4411/api/host/ingest/t3",
            shareUrl: "http://127.0.0.1:4412/s/async",
            startedAt: 1700000020000,
          };
        },
      };
      const asyncInput = Object.create(proto) as HostMetadata;
      Object.defineProperties(asyncInput, {
        localUrl: { enumerable: true, value: "http://127.0.0.1:4411" },
        hostToken: {
          enumerable: true,
          get() {
            tokenReads += 1;
            return tokenReads === 1
              ? "synthetic-real-async-token"
              : "synthetic-mutated-second-read-token";
          },
        },
        ingestUrl: { enumerable: true, value: "http://127.0.0.1:4411/api/host/ingest" },
        t3IngestUrl: { enumerable: true, value: "http://127.0.0.1:4411/api/host/ingest/t3" },
        shareUrl: { enumerable: true, value: "http://127.0.0.1:4412/s/async" },
        startedAt: { enumerable: true, value: 1700000020000 },
      });

      const removeAsync = await publishHostMetadataAsync(asyncInput, wsAsync);
      expect(tokenReads).toBe(1);
      const publishedAsync = JSON.parse(readFileSync(asyncHostMetaPath, "utf8")) as Record<
        string,
        unknown
      >;
      expect(publishedAsync.hostToken).toBe("synthetic-real-async-token");
      expect(Object.keys(publishedAsync).sort()).toEqual([
        "hostToken",
        "ingestUrl",
        "localUrl",
        "shareUrl",
        "startedAt",
        "t3IngestUrl",
      ]);
      await removeAsync();
      expect(existsSync(asyncHostMetaPath)).toBe(false);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  test("runShare keeps SIGINT/SIGTERM handlers installed during startup-error cleanup and joins the single-flight cleanup promise", async () => {
    const runStartupErrorSignalCase = async (signalToEmit: "SIGINT" | "SIGTERM" | null) => {
      const dir = makeTempDir(`share-startup-cleanup-${signalToEmit ?? "nosig"}`);
      const baselineSigint = process.listenerCount("SIGINT");
      const baselineSigterm = process.listenerCount("SIGTERM");

      const tunnelChild = new EventEmitter() as ChildProcess;
      const tunnelStdout = new PassThrough();
      const tunnelStderr = new PassThrough();
      const tunnelPid = 74200 + (signalToEmit === "SIGINT" ? 1 : signalToEmit === "SIGTERM" ? 2 : 3);
      let tunnelAlive = true;
      let tunnelExitCode: number | null = null;
      let termAttempts = 0;
      let killAttempts = 0;

      let resolveFirstCleanupAttempt!: () => void;
      const firstCleanupAttemptStarted = new Promise<void>((resolve) => {
        resolveFirstCleanupAttempt = resolve;
      });
      let allowTunnelExit = false;

      Object.defineProperty(tunnelChild, "pid", { value: tunnelPid });
      Object.defineProperty(tunnelChild, "stdout", { value: tunnelStdout });
      Object.defineProperty(tunnelChild, "stderr", { value: tunnelStderr });
      Object.defineProperty(tunnelChild, "exitCode", { get: () => tunnelExitCode });
      Object.defineProperty(tunnelChild, "signalCode", { get: () => null });
      tunnelChild.kill = (() => true) as ChildProcess["kill"];

      const exitCodes: number[] = [];
      let exitCalledWhileTunnelAlive = false;
      const errorLogs: string[] = [];
      const savedConsoleError = console.error;
      const savedConsoleLog = console.log;
      console.error = (...args: unknown[]) => {
        errorLogs.push(args.map(String).join(" "));
      };
      console.log = () => {};

      let sigintCountDuringCleanup = -1;
      let sigtermCountDuringCleanup = -1;

      try {
        const sharePromise = runShare(
          {
            demo: true,
            workspace: dir,
            "tunnel-cmd": "synthetic-detached-tunnel --port {port}",
            "no-tui": true,
            json: true,
            port: "0",
          },
          {
            commandTunnelOptions: {
              startupTimeoutMs: 5_000,
              termGraceMs: 40,
              killWaitMs: 40,
              isWindows: false,
              spawnImpl: (() => {
                setTimeout(() => {
                  tunnelStdout.write("https://startup-cleanup-guard.example.test\n");
                }, 10);
                return tunnelChild;
              }) as unknown as typeof spawn,
              processKillImpl: ((target: number, signal?: NodeJS.Signals | number) => {
                if (target === -tunnelPid) {
                  if (!tunnelAlive) {
                    throw makeErrno("ESRCH", "No such process group");
                  }
                  if (signal === 0) {
                    return true;
                  }
                  if (signal === "SIGTERM") {
                    termAttempts += 1;
                    if (termAttempts === 1) {
                      sigintCountDuringCleanup = process.listenerCount("SIGINT");
                      sigtermCountDuringCleanup = process.listenerCount("SIGTERM");
                      resolveFirstCleanupAttempt();
                      // Simulate transient teardown failure so retryTunnelClose must run attempt #2.
                      throw makeErrno("EPERM", "synthetic transient EPERM during teardown");
                    }
                    if (!allowTunnelExit) {
                      return true;
                    }
                  }
                  if (signal === "SIGKILL") {
                    killAttempts += 1;
                  }
                  if (allowTunnelExit) {
                    tunnelAlive = false;
                    tunnelExitCode = 0;
                    queueMicrotask(() =>
                      tunnelChild.emit("exit", 0, typeof signal === "string" ? signal : "SIGTERM"),
                    );
                    return true;
                  }
                  return true;
                }
                throw makeErrno("ESRCH", "No such process group");
              }) as typeof process.kill,
            },
            publishHostMetadataOptions: {
              assertCanPublishMetadata: () => {
                throw new Error("synthetic metadata publication failure after tunnel start");
              },
            },
            tunnelTeardownRetryAttempts: 2,
            tunnelTeardownRetryDelayMs: 60,
            exit: (code: number) => {
              if (tunnelAlive) {
                exitCalledWhileTunnelAlive = true;
              }
              exitCodes.push(code);
            },
          },
        );

        // Wait until startup-error cleanupResources() has actually begun tearing down the tunnel.
        await firstCleanupAttemptStarted;

        // Signal handlers MUST still be installed while cleanupResources() is in flight!
        expect(sigintCountDuringCleanup).toBe(baselineSigint + 1);
        expect(sigtermCountDuringCleanup).toBe(baselineSigterm + 1);
        expect(process.listenerCount("SIGINT")).toBe(baselineSigint + 1);
        expect(process.listenerCount("SIGTERM")).toBe(baselineSigterm + 1);

        if (signalToEmit) {
          // Send the primary signal AND a second signal while cleanup is in flight.
          process.emit(signalToEmit, signalToEmit);
          const otherSignal = signalToEmit === "SIGINT" ? "SIGTERM" : "SIGINT";
          process.emit(otherSignal, otherSignal);

          // Give microtasks/timers a moment: shutdown() must join the active cleanup promise
          // without exiting early or launching a duplicate concurrent teardown attempt.
          await new Promise((resolve) => setTimeout(resolve, 20));
          expect(exitCodes).toEqual([]);
          expect(termAttempts).toBe(1);
          expect(tunnelAlive).toBe(true);
        }

        // Now allow the retry teardown attempt to terminate the detached tunnel cleanly.
        allowTunnelExit = true;

        if (signalToEmit) {
          await sharePromise;
          expect(exitCodes).toEqual([1]);
          expect(exitCalledWhileTunnelAlive).toBe(false);
          expect(
            errorLogs.some((line) =>
              line.includes("synthetic metadata publication failure after tunnel start"),
            ),
          ).toBe(true);
        } else {
          await expect(sharePromise).rejects.toThrow(
            "synthetic metadata publication failure after tunnel start",
          );
          expect(exitCodes).toEqual([]);
        }

        // Detached tunnel must be fully terminated (never orphaned) and cleanup ran once
        // (1 initial SIGTERM->SIGKILL attempt + 1 retry attempt).
        expect(tunnelAlive).toBe(false);
        expect(termAttempts).toBe(2);
        expect(killAttempts).toBe(1);
        // Signal handlers MUST be cleaned up only AFTER cleanupResources() settled.
        expect(process.listenerCount("SIGINT")).toBe(baselineSigint);
        expect(process.listenerCount("SIGTERM")).toBe(baselineSigterm);
      } finally {
        console.error = savedConsoleError;
        console.log = savedConsoleLog;
        rmSync(dir, { recursive: true, force: true });
      }
    };

    await runStartupErrorSignalCase("SIGINT");
    await runStartupErrorSignalCase("SIGTERM");
    await runStartupErrorSignalCase(null);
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
    expect(tree).toHaveLength(1);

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
    expect(tree).toHaveLength(1);

    const serialized = JSON.stringify(tree);
    const parsed = JSON.parse(serialized) as SubagentTrack[];
    const ids = collectIds(parsed);
    expect(ids).toHaveLength(count);
    expect(new Set(ids).size).toBe(count);
  });
});
