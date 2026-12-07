import { describe, expect, jest, test } from "bun:test";
import { randomBytes } from "node:crypto";
import { EventEmitter } from "node:events";
import { PassThrough } from "node:stream";
import {
  appendFileSync,
  chmodSync,
  existsSync,
  fchmodSync,
  fstatSync,
  lstatSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  renameSync,
  rmSync,
  statSync,
  symlinkSync,
  truncateSync,
  unlinkSync,
  utimesSync,
  writeFileSync,
  writeSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { dirname, isAbsolute, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { spawn as realSpawn, spawnSync, type ChildProcess, type spawn } from "node:child_process";
import { createServer } from "node:http";
import { connect as netConnect } from "node:net";
import {
  cleanupShareResources,
  createSafeShutdownTrigger,
  createShareShutdownController,
  createShutdownHandler,
  createTransportStartupTracker,
  knockAndWaitForApproval,
  runMcp,
  runShare,
} from "../src/cli.ts";
import { SharedStreamSession } from "../src/core/stream.ts";
import {
  appendUrlPath,
  buildShellCommands,
  detectHostShell,
  formatCmdCommand,
  formatLabeledShellCommands,
  formatPowerShellStringExpr,
  formatSafeUrlForLog,
  formatShellArg,
  isCrossShellSafeArg,
  normalizeBaseUrl,
  quoteCmdShellArg,
  quotePosixShellArg,
  quotePowerShellArg,
} from "../src/core/url.ts";
import { handleMcpJsonRpcRequest, RemoteHttpStreamClient } from "../src/mcp/server.ts";
import {
  EnvLiteralMasker,
  loadEnvLiteralsFromDirectory,
  parseEnvLiterals,
} from "../src/security/env-masker.ts";
import { handleHostControlRoute, PeekfeedSidecarServer } from "../src/server/http.ts";
import { publishHostMetadata } from "../src/server/host-meta.ts";
import { PeekfeedLauncherServer } from "../src/server/launcher.ts";
import { HostTerminalTui } from "../src/tui/host-tui.ts";
import {
  CloudflareTunnelAdapter,
  CommandTunnelAdapter,
  TunnelDiagnosticLog,
  ensureCloudflaredBinary,
  extractTryCloudflareUrl,
  getLocalCloudflaredPath,
  isAbsolutePathEntry,
  resolveCloudflaredBinary,
  spawnWindowsJobSupervisedCommand,
  terminate,
  terminateChild,
  trimTrailingUrlPunctuation,
  type TransportTeardownError,
  type WindowsJobHandle,
} from "../src/transport/index.ts";
import { formatDiscordShareMessage, shellQuoteCmd } from "../src/web/discord.ts";
import { renderGuestUiHtml } from "../src/web/ui.ts";

interface ControlledFakeChild {
  proc: ChildProcess;
  stdout: PassThrough;
  stderr: PassThrough;
  stdin: PassThrough;
  signals: string[];
  hasExited: () => boolean;
  emitExit: (code: number | null, signal: NodeJS.Signals | null) => void;
}

function createControlledFakeChild(options: {
  pid?: number;
  exitOnTermDelayMs?: number | null;
  exitOnKillDelayMs?: number | null;
  onKill?: (signal: NodeJS.Signals) => boolean;
} = {}): ControlledFakeChild {
  const proc = new EventEmitter() as ChildProcess;
  const stdout = new PassThrough();
  const stderr = new PassThrough();
  const stdin = new PassThrough();
  const signals: string[] = [];
  let killed = false;
  let exitCode: number | null = null;
  let signalCode: NodeJS.Signals | null = null;

  const emitExit = (code: number | null, signal: NodeJS.Signals | null) => {
    if (exitCode !== null || signalCode !== null) return;
    exitCode = code;
    signalCode = signal;
    proc.emit("exit", code, signal);
  };

  Object.defineProperty(proc, "pid", { value: options.pid });
  Object.defineProperty(proc, "stdout", { value: stdout });
  Object.defineProperty(proc, "stderr", { value: stderr });
  Object.defineProperty(proc, "stdin", { value: stdin });
  Object.defineProperty(proc, "exitCode", { get: () => exitCode });
  Object.defineProperty(proc, "signalCode", { get: () => signalCode });
  Object.defineProperty(proc, "killed", { get: () => killed });

  proc.kill = ((signal?: NodeJS.Signals | number) => {
    const sig = (typeof signal === "string" ? signal : "SIGTERM") as NodeJS.Signals;
    signals.push(sig);
    if (options.onKill) {
      const ok = options.onKill(sig);
      if (ok) {
        killed = true;
      }
      return ok;
    }
    killed = true;
    if (sig === "SIGTERM" && options.exitOnTermDelayMs !== null) {
      const delay = options.exitOnTermDelayMs ?? 0;
      setTimeout(() => emitExit(0, null), delay);
    } else if (sig === "SIGKILL" && options.exitOnKillDelayMs !== null) {
      const delay = options.exitOnKillDelayMs ?? 0;
      setTimeout(() => emitExit(null, "SIGKILL"), delay);
    }
    return true;
  }) as ChildProcess["kill"];

  return {
    proc,
    stdout,
    stderr,
    stdin,
    signals,
    hasExited: () => exitCode !== null || signalCode !== null,
    emitExit,
  };
}

function pidAlive(pid: number): boolean {
  try {
    process.kill(pid, 0);
  } catch {
    return false;
  }
  try {
    const stat = readFileSync(`/proc/${pid}/stat`, "utf8");
    if (stat.slice(stat.lastIndexOf(")") + 2, stat.lastIndexOf(")") + 3) === "Z") return false;
  } catch {
    // no /proc
  }
  return true;
}

const posixTest = process.platform === "win32" ? test.skip : test;

function createTestIpcPipePath(tempDir: string, name: string): string {
  if (process.platform === "win32") {
    return `\\\\.\\pipe\\peekfeed-test-${name}-${process.pid}-${randomBytes(6).toString("hex")}`;
  }
  return join(tempDir, `${name}.sock`);
}
const linuxTest = process.platform === "linux" ? test : test.skip;

describe("CloudflareTunnelAdapter & terminateChild hardening", () => {
  test("terminateChild does not return early when child.killed is already true and escalates to SIGKILL", async () => {
    const fake = createControlledFakeChild({
      exitOnTermDelayMs: null, // ignores SIGTERM
      exitOnKillDelayMs: 25,
    });

    // Simulate an earlier SIGTERM that flipped child.killed = true while the process stayed alive.
    fake.proc.kill("SIGTERM");
    expect(fake.proc.killed).toBe(true);
    expect(fake.hasExited()).toBe(false);

    await terminateChild(fake.proc, { termGraceMs: 35, killGraceMs: 250 });

    expect(fake.signals).toContain("SIGKILL");
    expect(fake.hasExited()).toBe(true);
    expect(fake.proc.signalCode).toBe("SIGKILL");
    expect(fake.stdout.destroyed).toBe(true);
    expect(fake.stderr.destroyed).toBe(true);
    expect(fake.stdin.destroyed).toBe(true);
  });

  test("terminateChild rejects when exit never arrives after SIGKILL and clears cache for retry", async () => {
    let allowExitOnKill = false;
    const fake = createControlledFakeChild({
      pid: 4242,
      onKill: (sig) => {
        if (allowExitOnKill && sig === "SIGKILL") {
          setTimeout(() => fake.emitExit(null, "SIGKILL"), 5);
        }
        return true;
      },
    });

    await expect(
      terminateChild(fake.proc, { termGraceMs: 20, killGraceMs: 30 }),
    ).rejects.toThrow(/Failed to confirm cloudflared process termination after SIGKILL/);

    expect(fake.signals).toEqual(["SIGTERM", "SIGKILL"]);
    expect(fake.hasExited()).toBe(false);
    expect(fake.stdout.destroyed).toBe(true);
    expect(fake.stderr.destroyed).toBe(true);
    expect(fake.stdin.destroyed).toBe(true);

    // Failed teardown promise must not stay cached: retrying after the child becomes responsive succeeds.
    allowExitOnKill = true;
    const retryPromise = terminateChild(fake.proc, { termGraceMs: 20, killGraceMs: 100 });
    await retryPromise;
    expect(fake.signals).toEqual(["SIGTERM", "SIGKILL", "SIGTERM", "SIGKILL"]);
    expect(fake.hasExited()).toBe(true);
    expect(fake.proc.signalCode).toBe("SIGKILL");

    // Once succeeded, subsequent calls reuse the cached resolved promise.
    expect(terminateChild(fake.proc)).toBe(retryPromise);
  });

  test("terminateChild and handle.close() reject on signal failure for a live spawned child and allow retry", async () => {
    let attempt = 0;
    const fake = createControlledFakeChild({
      pid: 5151,
      onKill: (sig) => {
        attempt += 1;
        if (attempt === 1) {
          return false;
        }
        if (attempt === 2) {
          throw new Error("EPERM");
        }
        if (sig === "SIGTERM") {
          queueMicrotask(() => fake.emitExit(0, null));
        }
        return true;
      },
    });
    const spawnStub = (() => {
      queueMicrotask(() => {
        fake.stderr.write("https://retry-close-1.trycloudflare.com\n");
      });
      return fake.proc;
    }) as unknown as typeof spawn;

    const adapter = new CloudflareTunnelAdapter({
      binaryPath: process.execPath,
      startupTimeoutMs: 2000,
      spawnImpl: spawnStub,
    });

    const handle = await adapter.start({ localPort: 4173, streamId: "s-cf-retry" });

    // First close(): kill() returns false on live spawned child -> must reject and clear cache.
    await expect(handle.close()).rejects.toThrow(/Failed to send SIGTERM.*kill returned false/);
    expect(fake.hasExited()).toBe(false);

    // Second close(): kill() throws EPERM -> must reject and clear cache again.
    await expect(handle.close()).rejects.toThrow(/Failed to send SIGTERM.*EPERM/);
    expect(fake.hasExited()).toBe(false);

    // Third close(): child now accepts SIGTERM and exits -> resolves cleanly and caches success.
    const okClose = handle.close();
    await okClose;
    expect(fake.hasExited()).toBe(true);
    expect(handle.close()).toBe(okClose);
  });

  test("concurrent terminateChild and handle.close() calls share one teardown promise", async () => {
    const fake = createControlledFakeChild({ exitOnTermDelayMs: 40 });
    const spawnStub = (() => {
      setTimeout(() => {
        fake.stderr.write("https://shared-teardown-1.trycloudflare.com\n");
      }, 5);
      return fake.proc;
    }) as unknown as typeof spawn;

    const adapter = new CloudflareTunnelAdapter({
      binaryPath: process.execPath,
      startupTimeoutMs: 2000,
      spawnImpl: spawnStub,
    });

    const handle = await adapter.start({ localPort: 4173, streamId: "s-cf-1" });
    const c1 = handle.close();
    const c2 = handle.close();
    expect(c2).toBe(c1);

    await c2;
    expect(fake.hasExited()).toBe(true);
    expect(fake.signals).toEqual(["SIGTERM"]);

    // Direct terminateChild calls also return the exact same WeakMap-cached promise.
    const fake2 = createControlledFakeChild({ exitOnTermDelayMs: 35 });
    const t1 = terminateChild(fake2.proc);
    const t2 = terminateChild(fake2.proc);
    expect(t2).toBe(t1);
    await t2;
    expect(fake2.hasExited()).toBe(true);
    expect(fake2.signals).toEqual(["SIGTERM"]);
  });

  test("CloudflareTunnelAdapter.start awaits child termination before rejecting on timeout", async () => {
    const fake = createControlledFakeChild({ exitOnTermDelayMs: 45 });
    const spawnStub = (() => fake.proc) as unknown as typeof spawn;

    const adapter = new CloudflareTunnelAdapter({
      binaryPath: process.execPath,
      startupTimeoutMs: 25,
      spawnImpl: spawnStub,
    });

    await expect(adapter.start({ localPort: 4173, streamId: "s-cf-timeout" })).rejects.toThrow(
      /Timed out/,
    );

    // Must already be exited and cleaned up when start() rejects — no polling needed.
    expect(fake.hasExited()).toBe(true);
    expect(fake.signals).toEqual(["SIGTERM"]);
    expect(fake.stdout.destroyed).toBe(true);
    expect(fake.stderr.destroyed).toBe(true);
    expect(fake.stdout.listenerCount("data")).toBe(0);
    expect(fake.stderr.listenerCount("data")).toBe(0);
    expect(fake.proc.listenerCount("error")).toBe(0);
    expect(fake.proc.listenerCount("exit")).toBe(0);
  });

  posixTest(
    "CloudflareTunnelAdapter.start terminates a real OS process before rejecting on startup timeout",
    async () => {
      const dir = mkdtempSync(join(tmpdir(), "peekfeed-cf-real-"));
      const scriptPath = join(dir, "fake-cloudflared.sh");
      const pidFile = join(dir, "child.pid");
      let childPid = 0;
      try {
        writeFileSync(
          scriptPath,
          `#!/bin/sh\necho $$ > '${pidFile}'\nexec sleep 30\n`,
          "utf8",
        );
        chmodSync(scriptPath, 0o755);

        const adapter = new CloudflareTunnelAdapter({
          binaryPath: scriptPath,
          startupTimeoutMs: 250,
        });

        await expect(adapter.start({ localPort: 4173, streamId: "s-cf-real" })).rejects.toThrow(
          /Timed out/,
        );

        childPid = Number.parseInt(readFileSync(pidFile, "utf8").trim(), 10);
        expect(pidAlive(childPid)).toBe(false);
      } finally {
        if (childPid && pidAlive(childPid)) {
          try {
            process.kill(childPid, "SIGKILL");
          } catch {
            // ignore
          }
        }
        rmSync(dir, { recursive: true, force: true });
      }
    },
  );

  test("CloudflareTunnelAdapter.start and terminateChild settle immediately without waiting on timers for unspawned or exited children", async () => {
    jest.useFakeTimers();
    try {
      // Case A: spawn error on never-spawned child (pid === undefined, kill() returns false).
      const failedSpawn = createControlledFakeChild({
        pid: undefined,
        onKill: () => false,
      });
      const adapter = new CloudflareTunnelAdapter({
        binaryPath: process.execPath,
        startupTimeoutMs: 60_000,
        spawnImpl: (() => {
          queueMicrotask(() => {
            failedSpawn.proc.emit("error", new Error("ENOENT: synthetic spawn failure"));
          });
          return failedSpawn.proc;
        }) as unknown as typeof spawn,
      });

      // With fake timers frozen (never advanced), settlement proves zero timer waits occurred.
      await expect(adapter.start({ localPort: 4173, streamId: "s-cf-enoent" })).rejects.toThrow(
        /Failed to launch cloudflared: ENOENT: synthetic spawn failure/,
      );
      expect(failedSpawn.signals).toEqual(["SIGTERM"]);
      expect(failedSpawn.stdout.destroyed).toBe(true);
      expect(failedSpawn.stderr.destroyed).toBe(true);

      // Case B: direct terminateChild on never-spawned child resolves immediately with huge grace timers frozen.
      const unspawned = createControlledFakeChild({
        pid: undefined,
        onKill: () => false,
      });
      await terminateChild(unspawned.proc, { termGraceMs: 60_000, killGraceMs: 60_000 });
      expect(unspawned.signals).toEqual(["SIGTERM"]);

      // Case C: direct terminateChild on already-exited child resolves immediately without signalling.
      const alreadyExited = createControlledFakeChild({ pid: 6262 });
      alreadyExited.emitExit(0, null);
      await terminateChild(alreadyExited.proc, { termGraceMs: 60_000, killGraceMs: 60_000 });
      expect(alreadyExited.signals).toEqual([]);
    } finally {
      jest.useRealTimers();
    }
  });

  test("CloudflareTunnelAdapter detaches startup listeners and resumes stdio after publishing URL", async () => {
    const fake = createControlledFakeChild({ exitOnTermDelayMs: 5 });
    const spawnStub = (() => {
      setTimeout(() => {
        fake.stderr.write("INF | https://clean-listeners-7.trycloudflare.com |\n");
      }, 5);
      return fake.proc;
    }) as unknown as typeof spawn;

    const adapter = new CloudflareTunnelAdapter({
      binaryPath: process.execPath,
      startupTimeoutMs: 2000,
      spawnImpl: spawnStub,
    });

    const handle = await adapter.start({ localPort: 4173, streamId: "s-cf-listeners" });
    expect(handle.publicUrl).toBe("https://clean-listeners-7.trycloudflare.com");

    expect(fake.stdout.listenerCount("data")).toBe(0);
    expect(fake.stderr.listenerCount("data")).toBe(0);
    expect(fake.proc.listenerCount("error")).toBe(0);
    expect(fake.proc.listenerCount("exit")).toBe(0);
    expect(fake.stdout.isPaused()).toBe(false);
    expect(fake.stderr.isPaused()).toBe(false);

    // Subsequent log output drains without errors.
    fake.stderr.write("INF steady-state heartbeat\n");
    await handle.close();
  });

  test("CloudflareTunnelAdapter rejects invalid localPort values before spawning", async () => {
    let spawnCount = 0;
    const adapter = new CloudflareTunnelAdapter({
      binaryPath: process.execPath,
      spawnImpl: (() => {
        spawnCount += 1;
        throw new Error("spawn must not be called");
      }) as unknown as typeof spawn,
    });

    for (const badPort of [0, -1, 65536, 4173.5, Number.NaN, Number.POSITIVE_INFINITY]) {
      await expect(adapter.start({ localPort: badPort, streamId: "s-bad-port" })).rejects.toThrow(
        /Invalid localPort/,
      );
    }
    expect(spawnCount).toBe(0);
  });

  test("resolveCloudflaredBinary ignores directory, broken-symlink, and non-executable POSIX candidates and picks the executable", () => {
    const dir = mkdtempSync(join(tmpdir(), "peekfeed-cf-resolve-"));
    const prevPath = process.env.PATH;
    try {
      const binName = process.platform === "win32" ? "cloudflared.exe" : "cloudflared";

      // 1. Local .peekfeed/bin/cloudflared as a directory must be skipped.
      const workspaceDir = join(dir, "ws");
      mkdirSync(join(workspaceDir, ".peekfeed", "bin", binName), { recursive: true });

      const pathDir1 = join(dir, "path1");
      const pathDir2 = join(dir, "path2");
      const pathDir3 = join(dir, "path3");
      const pathDir4 = join(dir, "path4");
      mkdirSync(join(pathDir1, binName), { recursive: true });
      mkdirSync(pathDir2, { recursive: true });
      mkdirSync(pathDir3, { recursive: true });
      mkdirSync(pathDir4, { recursive: true });

      if (process.platform !== "win32") {
        // 2. Broken symlink candidate on PATH must be skipped.
        symlinkSync(join(dir, "does-not-exist"), join(pathDir2, binName));
        // 3. Non-executable (0644) regular file earlier on PATH must NOT shadow an executable later on PATH.
        const nonExecFile = join(pathDir3, binName);
        writeFileSync(nonExecFile, "#!/bin/sh\n", { mode: 0o644 });
        chmodSync(nonExecFile, 0o644);
      }

      // 4. Executable (0755) file candidate further on PATH must win.
      const realFile = join(pathDir4, binName);
      writeFileSync(realFile, "#!/bin/sh\n", "utf8");
      if (process.platform !== "win32") {
        chmodSync(realFile, 0o755);
      }

      const sep = process.platform === "win32" ? ";" : ":";
      process.env.PATH = `${pathDir1}${sep}${pathDir2}${sep}${pathDir3}${sep}${pathDir4}`;
      expect(resolveCloudflaredBinary({ workspaceDir })).toBe(realFile);

      // 5. A non-executable local .peekfeed/bin/cloudflared must also be skipped in favor of PATH executable.
      if (process.platform !== "win32") {
        const wsNonExec = join(dir, "ws-non-exec");
        mkdirSync(join(wsNonExec, ".peekfeed", "bin"), { recursive: true });
        const localNonExec = join(wsNonExec, ".peekfeed", "bin", binName);
        writeFileSync(localNonExec, "#!/bin/sh\n", { mode: 0o644 });
        chmodSync(localNonExec, 0o644);
        expect(resolveCloudflaredBinary({ workspaceDir: wsNonExec })).toBe(realFile);
      }

      // 6. When only directory / broken-symlink / non-executable candidates exist, returns undefined.
      process.env.PATH = `${pathDir1}${sep}${pathDir2}${sep}${pathDir3}`;
      expect(resolveCloudflaredBinary({ workspaceDir })).toBeUndefined();

      // 7. Explicit binaryPath must also satisfy isExecutableFile() (reject directory, broken symlink, 0644 file).
      expect(resolveCloudflaredBinary({ binaryPath: join(pathDir1, binName) })).toBeUndefined();
      if (process.platform !== "win32") {
        expect(resolveCloudflaredBinary({ binaryPath: join(pathDir2, binName) })).toBeUndefined();
        expect(resolveCloudflaredBinary({ binaryPath: join(pathDir3, binName) })).toBeUndefined();
      }
      expect(resolveCloudflaredBinary({ binaryPath: realFile })).toBe(realFile);
    } finally {
      process.env.PATH = prevPath;
      rmSync(dir, { recursive: true, force: true });
    }
  });

  linuxTest(
    "ensureCloudflaredBinary downloads atomically with unique temp file and cleans up on failure",
    async () => {
      const dir = mkdtempSync(join(tmpdir(), "peekfeed-cf-dl-"));
      const prevPath = process.env.PATH;
      const prevFetch = globalThis.fetch;
      try {
        process.env.PATH = "";
        const payload = "#!/bin/sh\necho synthetic-cloudflared\n";
        globalThis.fetch = (async () => new Response(payload, { status: 200 })) as unknown as typeof fetch;

        // Success case: creates executable file with no leftover temp files.
        const wsOk = join(dir, "ws-ok");
        const dest = await ensureCloudflaredBinary({ workspaceDir: wsOk });
        expect(dest).toBe(getLocalCloudflaredPath(wsOk));
        expect(readFileSync(dest, "utf8")).toBe(payload);
        expect(statSync(dest).mode & 0o777).toBe(0o755);
        expect(readdirSync(join(wsOk, ".peekfeed", "bin"))).toEqual(["cloudflared"]);

        // Failure case: destination path is a directory so renameSync fails; temp file must be cleaned up.
        const wsFail = join(dir, "ws-fail");
        const blockingDir = getLocalCloudflaredPath(wsFail);
        mkdirSync(blockingDir, { recursive: true, mode: 0o700 });

        await expect(ensureCloudflaredBinary({ workspaceDir: wsFail })).rejects.toThrow();
        expect(readdirSync(join(wsFail, ".peekfeed", "bin"))).toEqual(["cloudflared"]);

        // Symlinked .peekfeed parent: installation must fail closed before fetch and write nothing to symlink target.
        let fetchCalls = 0;
        globalThis.fetch = (async () => {
          fetchCalls += 1;
          return new Response(payload, { status: 200 });
        }) as unknown as typeof fetch;

        const outsidePeekfeedTarget = join(dir, "outside-peekfeed-target");
        mkdirSync(outsidePeekfeedTarget, { recursive: true });
        const wsSymlinkPeekfeed = join(dir, "ws-symlink-peekfeed");
        mkdirSync(wsSymlinkPeekfeed, { recursive: true });
        symlinkSync(outsidePeekfeedTarget, join(wsSymlinkPeekfeed, ".peekfeed"));

        await expect(
          ensureCloudflaredBinary({ workspaceDir: wsSymlinkPeekfeed }),
        ).rejects.toThrow(/symlink|non-directory/i);
        expect(fetchCalls).toBe(0);
        expect(readdirSync(outsidePeekfeedTarget)).toEqual([]);

        // Even if the symlinked .peekfeed target already contains an executable bin/cloudflared,
        // both resolveCloudflaredBinary and ensureCloudflaredBinary must refuse it.
        const outsideExistingBinDir = join(outsidePeekfeedTarget, "bin");
        mkdirSync(outsideExistingBinDir, { recursive: true });
        const outsideExistingBin = join(outsideExistingBinDir, "cloudflared");
        writeFileSync(outsideExistingBin, "#!/bin/sh\necho outside\n", "utf8");
        chmodSync(outsideExistingBin, 0o755);
        expect(resolveCloudflaredBinary({ workspaceDir: wsSymlinkPeekfeed })).toBeUndefined();
        await expect(
          ensureCloudflaredBinary({ workspaceDir: wsSymlinkPeekfeed }),
        ).rejects.toThrow(/symlink|non-directory/i);
        expect(fetchCalls).toBe(0);

        // Symlinked .peekfeed/bin parent: installation must fail closed and write nothing to symlink target.
        const outsideBinTarget = join(dir, "outside-bin-target");
        mkdirSync(outsideBinTarget, { recursive: true });
        const wsSymlinkBin = join(dir, "ws-symlink-bin");
        mkdirSync(join(wsSymlinkBin, ".peekfeed"), { recursive: true, mode: 0o700 });
        symlinkSync(outsideBinTarget, join(wsSymlinkBin, ".peekfeed", "bin"));

        await expect(
          ensureCloudflaredBinary({ workspaceDir: wsSymlinkBin }),
        ).rejects.toThrow(/symlink|non-directory/i);
        expect(fetchCalls).toBe(0);
        expect(readdirSync(outsideBinTarget)).toEqual([]);

        // World-writable .peekfeed/bin parent: installation must fail closed.
        const wsWorldWritable = join(dir, "ws-world-writable");
        const worldWritableBin = join(wsWorldWritable, ".peekfeed", "bin");
        mkdirSync(worldWritableBin, { recursive: true, mode: 0o700 });
        chmodSync(worldWritableBin, 0o777);
        await expect(
          ensureCloudflaredBinary({ workspaceDir: wsWorldWritable }),
        ).rejects.toThrow(/world-writable/i);
        expect(fetchCalls).toBe(0);
        expect(readdirSync(worldWritableBin)).toEqual([]);

        // Group-writable .peekfeed/bin parent (0o775): installation must also fail closed.
        const wsGroupWritable = join(dir, "ws-gw-dir");
        const groupWritableBin = join(wsGroupWritable, ".peekfeed", "bin");
        mkdirSync(groupWritableBin, { recursive: true, mode: 0o700 });
        chmodSync(groupWritableBin, 0o775);
        await expect(
          ensureCloudflaredBinary({ workspaceDir: wsGroupWritable }),
        ).rejects.toThrow(/group-(?: or world-)?writable/i);
        expect(fetchCalls).toBe(0);
        expect(readdirSync(groupWritableBin)).toEqual([]);

        // TOCTOU swap of .peekfeed/bin to a symlink between staging and final rename:
        // pinned (dev, ino) check must abort publication AND cleanup must not follow the symlink.
        const outsideSwapTarget = join(dir, "outside-swap-target");
        mkdirSync(outsideSwapTarget, { recursive: true });
        writeFileSync(join(outsideSwapTarget, "keep.txt"), "do-not-touch\n", "utf8");

        const wsSwap = join(dir, "ws-swap");
        const swapBinDir = join(wsSwap, ".peekfeed", "bin");
        const movedAsideDir = join(dir, "ws-swap-moved-aside");
        mkdirSync(swapBinDir, { recursive: true, mode: 0o700 });

        await expect(
          ensureCloudflaredBinary({
            workspaceDir: wsSwap,
            onBeforeRename: () => {
              renameSync(swapBinDir, movedAsideDir);
              symlinkSync(outsideSwapTarget, swapBinDir);
            },
          }),
        ).rejects.toThrow(/identity changed|symlink/i);
        expect(readdirSync(outsideSwapTarget)).toEqual(["keep.txt"]);
        expect(readFileSync(join(outsideSwapTarget, "keep.txt"), "utf8")).toBe("do-not-touch\n");

        // TOCTOU swap of .peekfeed to a symlink after download and right before staging:
        const outsidePreStageTarget = join(dir, "outside-prestage-target");
        mkdirSync(join(outsidePreStageTarget, "bin"), { recursive: true });
        const wsPreStage = join(dir, "ws-prestage");
        const preStagePeekfeed = join(wsPreStage, ".peekfeed");
        const movedPeekfeedAside = join(dir, "ws-prestage-moved-aside");
        mkdirSync(join(preStagePeekfeed, "bin"), { recursive: true, mode: 0o700 });

        await expect(
          ensureCloudflaredBinary({
            workspaceDir: wsPreStage,
            onBeforeStage: () => {
              renameSync(preStagePeekfeed, movedPeekfeedAside);
              symlinkSync(outsidePreStageTarget, preStagePeekfeed);
            },
          }),
        ).rejects.toThrow(/identity changed|symlink/i);
        expect(readdirSync(join(outsidePreStageTarget, "bin"))).toEqual([]);
      } finally {
        globalThis.fetch = prevFetch;
        process.env.PATH = prevPath;
        rmSync(dir, { recursive: true, force: true });
      }
    },
  );
});

describe("CommandTunnelAdapter URL coalescing, security, and listener hardening", () => {
  test("coalesces URL split mid-hostname across stdout chunks instead of resolving truncated prefix", async () => {
    const fake = createControlledFakeChild({ exitOnTermDelayMs: 5 });
    const spawnStub = (() => {
      setTimeout(() => {
        fake.stdout.write("Forwarding https://demo.ng");
      }, 5);
      setTimeout(() => {
        fake.stdout.write("rok-free.app/live\n");
      }, 20);
      return fake.proc;
    }) as unknown as typeof spawn;

    const adapter = new CommandTunnelAdapter({
      commandTemplate: "synthetic-tunnel --port {port}",
      startupTimeoutMs: 2000,
      spawnImpl: spawnStub,
    });

    const handle = await adapter.start({ localPort: 4173, streamId: "s-split-host" });
    expect(handle.publicUrl).toBe("https://demo.ngrok-free.app/live");
    await handle.close();
  });

  test("coalesces URL split between hostname and path across multiple chunks", async () => {
    const fake = createControlledFakeChild({ exitOnTermDelayMs: 5 });
    const spawnStub = (() => {
      setTimeout(() => {
        fake.stdout.write("https://demo.example.com");
      }, 5);
      setTimeout(() => {
        fake.stdout.write("/live");
      }, 20);
      setTimeout(() => {
        fake.stdout.write("/room-42\n");
      }, 35);
      return fake.proc;
    }) as unknown as typeof spawn;

    const adapter = new CommandTunnelAdapter({
      commandTemplate: "synthetic-tunnel --port {port}",
      startupTimeoutMs: 2000,
      spawnImpl: spawnStub,
    });

    const handle = await adapter.start({ localPort: 4173, streamId: "s-split-path" });
    expect(handle.publicUrl).toBe("https://demo.example.com/live/room-42");
    await handle.close();
  });

  test("does not publish truncated prefix when URL continuation pauses >50ms on an open stream", async () => {
    // Case A: delayed continuation (>50ms) terminated by newline.
    const fakeDelim = createControlledFakeChild({ exitOnTermDelayMs: 5 });
    let resolvedDelim = false;
    let wasResolvedBeforeContinuation = false;
    const adapterDelim = new CommandTunnelAdapter({
      commandTemplate: "synthetic-tunnel --port {port}",
      startupTimeoutMs: 2000,
      spawnImpl: (() => {
        setTimeout(() => fakeDelim.stdout.write("Forwarding https://demo.ng"), 5);
        setTimeout(() => {
          wasResolvedBeforeContinuation = resolvedDelim;
          fakeDelim.stdout.write("rok-free.app/live\n");
        }, 110);
        return fakeDelim.proc;
      }) as unknown as typeof spawn,
    });
    const handleDelimPromise = adapterDelim.start({ localPort: 4173, streamId: "s-delay-delim" });
    void handleDelimPromise.then(() => {
      resolvedDelim = true;
    });
    const handleDelim = await handleDelimPromise;
    expect(wasResolvedBeforeContinuation).toBe(false);
    expect(handleDelim.publicUrl).toBe("https://demo.ngrok-free.app/live");
    await handleDelim.close();

    // Case B: delayed continuation (>50ms) terminated by stream end without newline.
    const fakeEnd = createControlledFakeChild({ exitOnTermDelayMs: 5 });
    let resolvedEnd = false;
    let wasResolvedBeforeEndContinuation = false;
    const adapterEnd = new CommandTunnelAdapter({
      commandTemplate: "synthetic-tunnel --port {port}",
      startupTimeoutMs: 2000,
      spawnImpl: (() => {
        setTimeout(() => fakeEnd.stdout.write("https://delayed.ex"), 5);
        setTimeout(() => {
          wasResolvedBeforeEndContinuation = resolvedEnd;
          fakeEnd.stdout.write("ample.test/room");
          fakeEnd.stdout.end();
        }, 110);
        return fakeEnd.proc;
      }) as unknown as typeof spawn,
    });
    const handleEndPromise = adapterEnd.start({ localPort: 4173, streamId: "s-delay-end" });
    void handleEndPromise.then(() => {
      resolvedEnd = true;
    });
    const handleEnd = await handleEndPromise;
    expect(wasResolvedBeforeEndContinuation).toBe(false);
    expect(handleEnd.publicUrl).toBe("https://delayed.example.test/room");
    await handleEnd.close();
  });

  test("does not publish unterminated URL on open stream without delimiter or stream close", async () => {
    const fakeOpen = createControlledFakeChild({ exitOnTermDelayMs: 5 });
    const adapterOpen = new CommandTunnelAdapter({
      commandTemplate: "synthetic-tunnel --port {port}",
      startupTimeoutMs: 120,
      spawnImpl: (() => {
        setTimeout(() => fakeOpen.stdout.write("https://unterminated.example.test"), 5);
        return fakeOpen.proc;
      }) as unknown as typeof spawn,
    });
    await expect(
      adapterOpen.start({ localPort: 4173, streamId: "s-unterminated" }),
    ).rejects.toThrow(/Timed out/);
    expect(fakeOpen.hasExited()).toBe(true);
  });

  test("resolves URL delimited by closing punctuation or stream end, and waits across hostname-continuation chars", async () => {
    // Case A: closing quote delimits URL immediately without trailing newline.
    const fakeQuoted = createControlledFakeChild({ exitOnTermDelayMs: 5 });
    const adapterQuoted = new CommandTunnelAdapter({
      commandTemplate: "synthetic-tunnel --port {port}",
      startupTimeoutMs: 2000,
      spawnImpl: (() => {
        setTimeout(() => fakeQuoted.stdout.write('{"url":"https://quoted.example.test"}'), 5);
        return fakeQuoted.proc;
      }) as unknown as typeof spawn,
    });
    const handleQuoted = await adapterQuoted.start({ localPort: 4173, streamId: "s-quoted" });
    expect(handleQuoted.publicUrl).toBe("https://quoted.example.test");
    await handleQuoted.close();

    // Case B: stream closes right after writing URL without newline -> end resolves promptly.
    const fakeEnd = createControlledFakeChild({ exitOnTermDelayMs: 5 });
    const adapterEnd = new CommandTunnelAdapter({
      commandTemplate: "synthetic-tunnel --port {port}",
      startupTimeoutMs: 2000,
      spawnImpl: (() => {
        setTimeout(() => {
          fakeEnd.stdout.write("https://stream-end.example.test");
          fakeEnd.stdout.end();
        }, 5);
        return fakeEnd.proc;
      }) as unknown as typeof spawn,
    });
    const handleEnd = await adapterEnd.start({ localPort: 4173, streamId: "s-stream-end" });
    expect(handleEnd.publicUrl).toBe("https://stream-end.example.test");
    await handleEnd.close();

    // Case C: trailing digit or dot that can still continue a hostname does not prematurely publish.
    const fakeHostCont = createControlledFakeChild({ exitOnTermDelayMs: 5 });
    const adapterHostCont = new CommandTunnelAdapter({
      commandTemplate: "synthetic-tunnel --port {port}",
      startupTimeoutMs: 2000,
      spawnImpl: (() => {
        setTimeout(() => fakeHostCont.stdout.write("https://demo.ng1"), 5);
        setTimeout(() => fakeHostCont.stdout.write(".example.co."), 20);
        setTimeout(() => fakeHostCont.stdout.write("uk\n"), 35);
        return fakeHostCont.proc;
      }) as unknown as typeof spawn,
    });
    const handleHostCont = await adapterHostCont.start({
      localPort: 4173,
      streamId: "s-host-cont",
    });
    expect(handleHostCont.publicUrl).toBe("https://demo.ng1.example.co.uk");
    await handleHostCont.close();
  });

  test("extracts complete newline-delimited URL at start of a >5,000-char chunk without truncating it away", async () => {
    const fakeSingle = createControlledFakeChild({ exitOnTermDelayMs: 5 });
    const adapterSingle = new CommandTunnelAdapter({
      commandTemplate: "synthetic-tunnel --port {port}",
      startupTimeoutMs: 2000,
      spawnImpl: (() => {
        setTimeout(() => {
          fakeSingle.stdout.write(
            `https://early-big-chunk.example.test/live\n${"D".repeat(5500)}`,
          );
        }, 5);
        return fakeSingle.proc;
      }) as unknown as typeof spawn,
    });
    const handleSingle = await adapterSingle.start({ localPort: 4173, streamId: "s-big-chunk" });
    expect(handleSingle.publicUrl).toBe("https://early-big-chunk.example.test/live");
    await handleSingle.close();

    // Also works when URL starts at end of chunk 1 and finishes at start of a >5,000-char chunk 2.
    const fakeSplit = createControlledFakeChild({ exitOnTermDelayMs: 5 });
    const adapterSplit = new CommandTunnelAdapter({
      commandTemplate: "synthetic-tunnel --port {port}",
      startupTimeoutMs: 2000,
      spawnImpl: (() => {
        setTimeout(() => fakeSplit.stdout.write("https://split-big"), 5);
        setTimeout(() => {
          fakeSplit.stdout.write(`.example.test/room\n${"E".repeat(5500)}`);
        }, 20);
        return fakeSplit.proc;
      }) as unknown as typeof spawn,
    });
    const handleSplit = await adapterSplit.start({ localPort: 4173, streamId: "s-split-big" });
    expect(handleSplit.publicUrl).toBe("https://split-big.example.test/room");
    await handleSplit.close();
  });

  test("retains a valid 4,050-character URL across chunks when trailing newline arrives in the next chunk", async () => {
    const urlBase = "https://long-candidate.example.test/s/";
    const longUrl = `${urlBase}${"a".repeat(4050 - urlBase.length)}`;
    expect(longUrl.length).toBe(4050);

    // Case A: bare 4,050-char URL in chunk 1 (no trailing newline), followed by "\n" in chunk 2.
    const fakeBare = createControlledFakeChild({ exitOnTermDelayMs: 5 });
    const adapterBare = new CommandTunnelAdapter({
      commandTemplate: "synthetic-tunnel --port {port}",
      startupTimeoutMs: 2000,
      spawnImpl: (() => {
        setTimeout(() => fakeBare.stdout.write(longUrl), 5);
        setTimeout(() => fakeBare.stdout.write("\n"), 20);
        return fakeBare.proc;
      }) as unknown as typeof spawn,
    });
    const handleBare = await adapterBare.start({ localPort: 4173, streamId: "s-long-url-bare" });
    expect(handleBare.publicUrl).toBe(longUrl);
    await handleBare.close();

    // Case B: 4,050-char URL preceded by left-boundary/ANSI prefix in chunk 1, terminated in chunk 2.
    const fakeAnsi = createControlledFakeChild({ exitOnTermDelayMs: 5 });
    const adapterAnsi = new CommandTunnelAdapter({
      commandTemplate: "synthetic-tunnel --port {port}",
      startupTimeoutMs: 2000,
      spawnImpl: (() => {
        setTimeout(() => fakeAnsi.stdout.write(`Ready: \x1b[32m${longUrl}`), 5);
        setTimeout(() => fakeAnsi.stdout.write("\x1b[0m\n"), 20);
        return fakeAnsi.proc;
      }) as unknown as typeof spawn,
    });
    const handleAnsi = await adapterAnsi.start({ localPort: 4173, streamId: "s-long-url-ansi" });
    expect(handleAnsi.publicUrl).toBe(longUrl);
    await handleAnsi.close();
  });

  test("supports custom global /g urlPattern without losing match index metadata", async () => {
    const fake = createControlledFakeChild({ exitOnTermDelayMs: 5 });
    const adapter = new CommandTunnelAdapter({
      commandTemplate: "synthetic-tunnel --port {port}",
      urlPattern: /https:\/\/[a-z0-9.-]+\.example\.dev(?:\/[^\s"'<>]*)?/gi,
      startupTimeoutMs: 2000,
      spawnImpl: (() => {
        setTimeout(() => fake.stdout.write("URL: https://glob.example.dev"), 5);
        setTimeout(() => fake.stdout.write("/session/123\n"), 20);
        return fake.proc;
      }) as unknown as typeof spawn,
    });

    const handle = await adapter.start({ localPort: 4173, streamId: "s-global-re" });
    expect(handle.publicUrl).toBe("https://glob.example.dev/session/123");
    await handle.close();
  });

  test("extracts complete URLs with explicit ports and direct query strings", async () => {
    const cases: Array<{ output: string; expected: string; id: string }> = [
      {
        output: "Forwarding https://demo.example.test:8443/live\n",
        expected: "https://demo.example.test:8443/live",
        id: "s-port-path",
      },
      {
        output: "Forwarding https://demo.example.test:8443\n",
        expected: "https://demo.example.test:8443",
        id: "s-port-only",
      },
      {
        output: "Forwarding https://demo.example.test?mode=live\n",
        expected: "https://demo.example.test/?mode=live",
        id: "s-direct-query",
      },
      {
        output: "Forwarding https://demo.example.test:8443?mode=live&room=42\n",
        expected: "https://demo.example.test:8443/?mode=live&room=42",
        id: "s-port-query",
      },
    ];

    for (const { output, expected, id } of cases) {
      const fake = createControlledFakeChild({ exitOnTermDelayMs: 5 });
      const adapter = new CommandTunnelAdapter({
        commandTemplate: "synthetic-tunnel --port {port}",
        startupTimeoutMs: 2000,
        spawnImpl: (() => {
          setTimeout(() => fake.stdout.write(output), 5);
          return fake.proc;
        }) as unknown as typeof spawn,
      });

      const handle = await adapter.start({ localPort: 4173, streamId: id });
      expect(handle.publicUrl).toBe(expected);
      await handle.close();
    }

    // Coalesces port and direct query split across chunks without publishing truncated prefix.
    const fakeSplitPort = createControlledFakeChild({ exitOnTermDelayMs: 5 });
    const adapterSplitPort = new CommandTunnelAdapter({
      commandTemplate: "synthetic-tunnel --port {port}",
      startupTimeoutMs: 2000,
      spawnImpl: (() => {
        setTimeout(() => fakeSplitPort.stdout.write("https://demo.example.test:"), 5);
        setTimeout(() => fakeSplitPort.stdout.write("8443/live\n"), 20);
        return fakeSplitPort.proc;
      }) as unknown as typeof spawn,
    });
    const handleSplitPort = await adapterSplitPort.start({ localPort: 4173, streamId: "s-split-port" });
    expect(handleSplitPort.publicUrl).toBe("https://demo.example.test:8443/live");
    await handleSplitPort.close();

    const fakeSplitQuery = createControlledFakeChild({ exitOnTermDelayMs: 5 });
    const adapterSplitQuery = new CommandTunnelAdapter({
      commandTemplate: "synthetic-tunnel --port {port}",
      startupTimeoutMs: 2000,
      spawnImpl: (() => {
        setTimeout(() => fakeSplitQuery.stdout.write("https://demo.example.test?"), 5);
        setTimeout(() => fakeSplitQuery.stdout.write("mode=live\n"), 20);
        return fakeSplitQuery.proc;
      }) as unknown as typeof spawn,
    });
    const handleSplitQuery = await adapterSplitQuery.start({ localPort: 4173, streamId: "s-split-query" });
    expect(handleSplitQuery.publicUrl).toBe("https://demo.example.test/?mode=live");
    await handleSplitQuery.close();

    // Skips invalid out-of-range port URLs and resolves the next valid URL.
    const fakeInvalidPort = createControlledFakeChild({ exitOnTermDelayMs: 5 });
    const adapterInvalidPort = new CommandTunnelAdapter({
      commandTemplate: "synthetic-tunnel --port {port}",
      startupTimeoutMs: 2000,
      spawnImpl: (() => {
        setTimeout(() => {
          fakeInvalidPort.stdout.write(
            "Ignoring https://bad.example.test:99999/live\nReady https://good.example.test:8443/live\n",
          );
        }, 5);
        return fakeInvalidPort.proc;
      }) as unknown as typeof spawn,
    });
    const handleInvalidPort = await adapterInvalidPort.start({ localPort: 4173, streamId: "s-invalid-port" });
    expect(handleInvalidPort.publicUrl).toBe("https://good.example.test:8443/live");
    await handleInvalidPort.close();
  });

  test("rejects HTTPS URLs with fragments directly after authority, port, path, or query including split before # and redacts fragments in diagnostics", async () => {
    const cases: Array<{ output: string; id: string }> = [
      { output: "Forwarding https://demo.example.test#viewer\n", id: "s-direct-fragment" },
      { output: "Forwarding https://demo.example.test:8443#viewer\n", id: "s-port-fragment" },
      { output: "Forwarding https://demo.example.test/live#viewer\n", id: "s-path-fragment" },
      { output: "Forwarding https://demo.example.test?mode=live#viewer\n", id: "s-query-fragment" },
      { output: "Forwarding https://demo.example.test/live?mode=live#viewer\n", id: "s-path-query-fragment" },
      { output: "Visit (https://demo.example.test#viewer).\n", id: "s-framed-direct-fragment" },
    ];

    for (const { output, id } of cases) {
      const fake = createControlledFakeChild({ exitOnTermDelayMs: 5 });
      const adapter = new CommandTunnelAdapter({
        commandTemplate: "synthetic-tunnel --port {port}",
        startupTimeoutMs: 120,
        spawnImpl: (() => {
          setTimeout(() => {
            fake.stdout.write(output);
            fake.emitExit(1, null);
          }, 5);
          return fake.proc;
        }) as unknown as typeof spawn,
      });

      let caught: Error | undefined;
      try {
        await adapter.start({ localPort: 4173, streamId: id });
      } catch (err) {
        caught = err as Error;
      }
      expect(caught).toBeInstanceOf(Error);
      expect(caught!.message).toMatch(/\[REDACTED:(?:QUERY|FRAGMENT)\]/);
      expect(caught!.message).not.toContain("#viewer");
    }

    // Coalesces announcement split across chunks immediately before '#' and still rejects it instead of publishing prefix.
    const fakeSplitBeforeHash = createControlledFakeChild({ exitOnTermDelayMs: 5 });
    const adapterSplitBeforeHash = new CommandTunnelAdapter({
      commandTemplate: "synthetic-tunnel --port {port}",
      startupTimeoutMs: 150,
      spawnImpl: (() => {
        setTimeout(() => fakeSplitBeforeHash.stdout.write("Forwarding https://demo.example.test"), 5);
        setTimeout(() => {
          fakeSplitBeforeHash.stdout.write("#viewer\n");
          fakeSplitBeforeHash.emitExit(1, null);
        }, 20);
        return fakeSplitBeforeHash.proc;
      }) as unknown as typeof spawn,
    });
    await expect(
      adapterSplitBeforeHash.start({
        localPort: 4173,
        streamId: "s-split-before-hash",
      }),
    ).rejects.toThrow(/#\[REDACTED:FRAGMENT\]/);
  });

  test("does not consume closing/framing punctuation or trailing sentence periods into URL path or query", async () => {
    const cases: Array<{ output: string; expected: string; id: string }> = [
      {
        output: "(https://demo.example.test/live)\n",
        expected: "https://demo.example.test/live",
        id: "s-parens",
      },
      {
        output: "[https://demo.example.test/live?a=1]\n",
        expected: "https://demo.example.test/live?a=1",
        id: "s-brackets-query",
      },
      {
        output: '"https://demo.example.test:8443/live"\n',
        expected: "https://demo.example.test:8443/live",
        id: "s-quotes-port",
      },
      {
        output: "Visit https://demo.example.test/live.\n",
        expected: "https://demo.example.test/live",
        id: "s-sentence-dot",
      },
      {
        output: "Visit https://demo.example.test/live.html.\n",
        expected: "https://demo.example.test/live.html",
        id: "s-interior-dot",
      },
      {
        output: "<https://demo.example.test/live>, 'https://ignored.example.test/x';\n",
        expected: "https://demo.example.test/live",
        id: "s-angle-comma",
      },
      {
        output: "{https://demo.example.test/live?a=1&b=2};\n",
        expected: "https://demo.example.test/live?a=1&b=2",
        id: "s-braces-semicolon",
      },
      {
        output: "Ready: \x1b[32mhttps://demo.example.test:8443/live?a=1\x1b[0m\n",
        expected: "https://demo.example.test:8443/live?a=1",
        id: "s-ansi-escape",
      },
    ];

    for (const { output, expected, id } of cases) {
      const fake = createControlledFakeChild({ exitOnTermDelayMs: 5 });
      const adapter = new CommandTunnelAdapter({
        commandTemplate: "synthetic-tunnel --port {port}",
        startupTimeoutMs: 2000,
        spawnImpl: (() => {
          setTimeout(() => fake.stdout.write(output), 5);
          return fake.proc;
        }) as unknown as typeof spawn,
      });

      const handle = await adapter.start({ localPort: 4173, streamId: id });
      expect(handle.publicUrl).toBe(expected);
      await handle.close();
    }

    // Trailing period at end of a chunk waits for possible path extension (e.g. ".html") instead of publishing early.
    const fakeChunkDot = createControlledFakeChild({ exitOnTermDelayMs: 5 });
    const adapterChunkDot = new CommandTunnelAdapter({
      commandTemplate: "synthetic-tunnel --port {port}",
      startupTimeoutMs: 2000,
      spawnImpl: (() => {
        setTimeout(() => fakeChunkDot.stdout.write("Visit https://demo.example.test/live."), 5);
        setTimeout(() => fakeChunkDot.stdout.write("html\n"), 20);
        return fakeChunkDot.proc;
      }) as unknown as typeof spawn,
    });
    const handleChunkDot = await adapterChunkDot.start({ localPort: 4173, streamId: "s-chunk-dot" });
    expect(handleChunkDot.publicUrl).toBe("https://demo.example.test/live.html");
    await handleChunkDot.close();
  });

  test("preserves valid interior URL punctuation and balanced brackets while trimming unmatched outer framing", async () => {
    const cases: Array<{ output: string; expected: string; id: string }> = [
      {
        output: "https://demo.example.test/live(group)/session\n",
        expected: "https://demo.example.test/live(group)/session",
        id: "s-interior-parens-path",
      },
      {
        output: "https://demo.example.test/live(group)\n",
        expected: "https://demo.example.test/live(group)",
        id: "s-balanced-trailing-parens",
      },
      {
        output: "(https://demo.example.test/live(group))\n",
        expected: "https://demo.example.test/live(group)",
        id: "s-framed-balanced-parens",
      },
      {
        output: "https://demo.example.test/live?rooms=one,two\n",
        expected: "https://demo.example.test/live?rooms=one,two",
        id: "s-query-comma",
      },
      {
        output: "https://demo.example.test/live?rooms=one;two\n",
        expected: "https://demo.example.test/live?rooms=one;two",
        id: "s-query-semicolon",
      },
      {
        output: "[https://demo.example.test/live?ids[0]=1]\n",
        expected: "https://demo.example.test/live?ids[0]=1",
        id: "s-framed-balanced-brackets",
      },
    ];

    for (const { output, expected, id } of cases) {
      const fake = createControlledFakeChild({ exitOnTermDelayMs: 5 });
      const adapter = new CommandTunnelAdapter({
        commandTemplate: "synthetic-tunnel --port {port}",
        startupTimeoutMs: 2000,
        spawnImpl: (() => {
          setTimeout(() => fake.stdout.write(output), 5);
          return fake.proc;
        }) as unknown as typeof spawn,
      });

      const handle = await adapter.start({ localPort: 4173, streamId: id });
      expect(handle.publicUrl).toBe(expected);
      await handle.close();
    }

    // Chunk ending with trailing comma waits for continuation instead of publishing early.
    const fakeChunkComma = createControlledFakeChild({ exitOnTermDelayMs: 5 });
    const adapterChunkComma = new CommandTunnelAdapter({
      commandTemplate: "synthetic-tunnel --port {port}",
      startupTimeoutMs: 2000,
      spawnImpl: (() => {
        setTimeout(() => fakeChunkComma.stdout.write("https://demo.example.test/live?rooms=one,"), 5);
        setTimeout(() => fakeChunkComma.stdout.write("two\n"), 20);
        return fakeChunkComma.proc;
      }) as unknown as typeof spawn,
    });
    const handleChunkComma = await adapterChunkComma.start({
      localPort: 4173,
      streamId: "s-chunk-comma",
    });
    expect(handleChunkComma.publicUrl).toBe("https://demo.example.test/live?rooms=one,two");
    await handleChunkComma.close();

    // Chunk ending with balanced closing paren waits for path continuation.
    const fakeChunkParen = createControlledFakeChild({ exitOnTermDelayMs: 5 });
    const adapterChunkParen = new CommandTunnelAdapter({
      commandTemplate: "synthetic-tunnel --port {port}",
      startupTimeoutMs: 2000,
      spawnImpl: (() => {
        setTimeout(() => fakeChunkParen.stdout.write("https://demo.example.test/live(group)"), 5);
        setTimeout(() => fakeChunkParen.stdout.write("/session\n"), 20);
        return fakeChunkParen.proc;
      }) as unknown as typeof spawn,
    });
    const handleChunkParen = await adapterChunkParen.start({
      localPort: 4173,
      streamId: "s-chunk-paren",
    });
    expect(handleChunkParen.publicUrl).toBe("https://demo.example.test/live(group)/session");
    await handleChunkParen.close();
  });

  test("stderr noise or early stderr close does not truncate a chunk-split URL on stdout", async () => {
    const fake = createControlledFakeChild({ exitOnTermDelayMs: 5 });
    const adapter = new CommandTunnelAdapter({
      commandTemplate: "synthetic-tunnel --port {port}",
      startupTimeoutMs: 2000,
      spawnImpl: (() => {
        setTimeout(() => fake.stdout.write("https://demo.ng"), 5);
        setTimeout(() => {
          fake.stderr.write("INF initializing tunnel...\n");
          fake.stderr.end();
        }, 12);
        setTimeout(() => fake.stdout.write("rok-free.app/stream\n"), 25);
        return fake.proc;
      }) as unknown as typeof spawn,
    });

    const handle = await adapter.start({ localPort: 4173, streamId: "s-stderr-noise" });
    expect(handle.publicUrl).toBe("https://demo.ngrok-free.app/stream");
    await handle.close();
  });

  test("enforces expectedLocalPort and validates localPort before spawning", async () => {
    let spawnCount = 0;
    const rejectSpawn = (() => {
      spawnCount += 1;
      throw new Error("spawn must not be called");
    }) as unknown as typeof spawn;

    // Constructor expectedLocalPort pins the port and cannot be bypassed by start() param.
    const pinnedAdapter = new CommandTunnelAdapter({
      commandTemplate: "synthetic-tunnel --port {port}",
      expectedLocalPort: 41001,
      spawnImpl: rejectSpawn,
    });
    await expect(
      pinnedAdapter.start({ localPort: 41000, streamId: "s-mismatch" }),
    ).rejects.toThrow(/only the guest-only listener port 41001/);
    await expect(
      pinnedAdapter.start({ localPort: 41000, streamId: "s-mismatch", expectedLocalPort: 41000 }),
    ).rejects.toThrow(/only the guest-only listener port 41001/);

    // start()-level expectedLocalPort also refuses mismatched ports.
    const unpinnedAdapter = new CommandTunnelAdapter({
      commandTemplate: "synthetic-tunnel --port {port}",
      spawnImpl: rejectSpawn,
    });
    await expect(
      unpinnedAdapter.start({ localPort: 41000, streamId: "s-mismatch2", expectedLocalPort: 41002 }),
    ).rejects.toThrow(/only the guest-only listener port 41002/);

    // Invalid ports are rejected.
    for (const badPort of [0, -5, 65536, 4173.1, Number.NaN, Number.POSITIVE_INFINITY]) {
      await expect(
        unpinnedAdapter.start({ localPort: badPort, streamId: "s-bad-port" }),
      ).rejects.toThrow(/Invalid localPort/);
    }

    expect(spawnCount).toBe(0);
  });

  test("rejects shell injection payloads in {streamId} before spawning", async () => {
    let spawnCount = 0;
    const adapter = new CommandTunnelAdapter({
      commandTemplate: "synthetic-tunnel --port {port} --id {streamId}",
      spawnImpl: (() => {
        spawnCount += 1;
        throw new Error("spawn must not be called");
      }) as unknown as typeof spawn,
    });

    const badStreamIds = [
      "",
      "s-1; touch /tmp/pwn",
      "s-1$(whoami)",
      "s-1`id`",
      "s 1",
      "s'1",
      's"1',
      "s-1\necho pwn",
      "s-1|cat",
      "s-1&id",
    ];
    for (const badId of badStreamIds) {
      await expect(adapter.start({ localPort: 4173, streamId: badId })).rejects.toThrow(
        /Invalid streamId/,
      );
    }
    expect(spawnCount).toBe(0);

    // Safe streamId succeeds and is substituted cleanly.
    const fake = createControlledFakeChild({ exitOnTermDelayMs: 5 });
    let seenCommand = "";
    const okAdapter = new CommandTunnelAdapter({
      commandTemplate: "synthetic-tunnel --port {port} --id {streamId}",
      startupTimeoutMs: 2000,
      spawnImpl: ((cmd: string) => {
        seenCommand = cmd;
        setTimeout(() => fake.stdout.write("https://safe-id.example.test\n"), 5);
        return fake.proc;
      }) as unknown as typeof spawn,
    });
    const handle = await okAdapter.start({ localPort: 4173, streamId: "stream_01.alpha-2" });
    expect(seenCommand).toBe("synthetic-tunnel --port 4173 --id stream_01.alpha-2");
    expect(handle.publicUrl).toBe("https://safe-id.example.test");
    await handle.close();
  });

  test("detaches startup listeners while keeping groupGone exit listener and resumes stdio", async () => {
    const fake = createControlledFakeChild({ exitOnTermDelayMs: 5 });
    const adapter = new CommandTunnelAdapter({
      commandTemplate: "synthetic-tunnel --port {port}",
      startupTimeoutMs: 2000,
      spawnImpl: (() => {
        setTimeout(() => fake.stdout.write("Forwarding https://listeners.example.test\n"), 5);
        return fake.proc;
      }) as unknown as typeof spawn,
    });

    const handle = await adapter.start({ localPort: 4173, streamId: "s-cmd-listeners" });
    expect(handle.publicUrl).toBe("https://listeners.example.test");

    expect(fake.stdout.listenerCount("data")).toBe(0);
    expect(fake.stderr.listenerCount("data")).toBe(0);
    expect(fake.stdout.listenerCount("end")).toBe(0);
    expect(fake.stderr.listenerCount("end")).toBe(0);
    expect(fake.stdout.listenerCount("close")).toBe(0);
    expect(fake.stderr.listenerCount("close")).toBe(0);
    expect(fake.proc.listenerCount("error")).toBe(0);
    // Separate groupGone exit listener stays intact.
    expect(fake.proc.listenerCount("exit")).toBe(1);
    expect(fake.stdout.isPaused()).toBe(false);
    expect(fake.stderr.isPaused()).toBe(false);

    // Subsequent output drains cleanly without triggering startup handlers.
    fake.stdout.write("steady-state log line\n");
    fake.stderr.write("steady-state stderr line\n");
    await handle.close();
  });
});

describe("URL-safe derived context and endpoint links for direct-query public URLs", () => {
  test("appendUrlPath updates pathname and preserves query parameters without corrupting direct-query URLs", () => {
    expect(appendUrlPath("https://demo.example.test?mode=live", "/context.md")).toBe(
      "https://demo.example.test/context.md?mode=live",
    );
    expect(appendUrlPath("https://demo.example.test:8443/prefix?mode=live", "/context.md")).toBe(
      "https://demo.example.test:8443/prefix/context.md?mode=live",
    );
    expect(appendUrlPath("https://demo.example.test:8443/prefix/?mode=live", "/context.md")).toBe(
      "https://demo.example.test:8443/prefix/context.md?mode=live",
    );
    expect(
      appendUrlPath("https://demo.example.test?mode=live", "/api/stream/events?afterSeq=5"),
    ).toBe("https://demo.example.test/api/stream/events?mode=live&afterSeq=5");
    expect(appendUrlPath("https://demo.example.test/base?mode=live#frag", "/context.md")).toBe(
      "https://demo.example.test/base/context.md?mode=live",
    );
    expect(appendUrlPath("https://demo.example.test", "/context.md")).toBe(
      "https://demo.example.test/context.md",
    );
  });

  test("server host state and share-control state generate valid context links for direct-query public URLs", async () => {
    const cases = [
      {
        publicUrl: "https://demo.example.test?mode=live",
        expectedShareUrl: "https://demo.example.test/?mode=live",
        expectedContextUrl: "https://demo.example.test/context.md?mode=live",
      },
      {
        publicUrl: "https://demo.example.test:8443/prefix?mode=live",
        expectedShareUrl: "https://demo.example.test:8443/prefix?mode=live",
        expectedContextUrl: "https://demo.example.test:8443/prefix/context.md?mode=live",
      },
    ];

    for (const { publicUrl, expectedShareUrl, expectedContextUrl } of cases) {
      // Direct Discord helper check.
      const discordMsg = formatDiscordShareMessage({
        shareUrl: publicUrl,
        admissionMode: "auto",
        state: "active",
      });
      expect(discordMsg).toContain(expectedContextUrl);
      expect(discordMsg).not.toContain("?mode=live/context.md");

      // Sidecar server (/api/host/state) and share-scoped host control (/api/host/shares/:shareId/state).
      const session = new SharedStreamSession({
        id: "s-query-url",
        title: "Query URL test",
        admissionMode: "auto",
        disclosure: { level: "all" },
      });
      const sidecar = new PeekfeedSidecarServer({
        session,
        port: 0,
        hostToken: "test-host-token-query-url",
      });
      const started = await sidecar.start();
      sidecar.setPublicBaseUrl(publicUrl);

      const controlServer = createServer((req, res) => {
        void handleHostControlRoute(req, res, {
          activeShareId: "share-query-1",
          sidecar,
        }).then((handled) => {
          if (!handled) {
            res.writeHead(404);
            res.end();
          }
        });
      });
      await new Promise<void>((resolveListen) => controlServer.listen(0, "127.0.0.1", resolveListen));
      const controlAddress = controlServer.address();
      const controlPort = typeof controlAddress === "object" && controlAddress ? controlAddress.port : 0;

      try {
        const hostStateRes = await fetch(`${started.localUrl}/api/host/state`, {
          headers: { Authorization: `Bearer ${sidecar.hostToken}` },
        });
        expect(hostStateRes.status).toBe(200);
        const hostState = (await hostStateRes.json()) as {
          shareUrl: string;
          discordShareText: string;
        };
        expect(hostState.shareUrl).toBe(expectedShareUrl);
        expect(hostState.discordShareText).toContain(expectedContextUrl);
        expect(hostState.discordShareText).not.toContain("?mode=live/context.md");

        const shareStateRes = await fetch(
          `http://127.0.0.1:${controlPort}/api/host/shares/share-query-1/state`,
        );
        expect(shareStateRes.status).toBe(200);
        const shareState = (await shareStateRes.json()) as {
          shareUrl: string;
          discordShareText: string | null;
        };
        expect(shareState.shareUrl).toBe(expectedShareUrl);
        expect(shareState.discordShareText).toContain(expectedContextUrl);
        expect(shareState.discordShareText).not.toContain("?mode=live/context.md");
      } finally {
        await new Promise<void>((resolveClose) => controlServer.close(() => resolveClose()));
        await sidecar.close();
      }
    }
  });

  posixTest(
    "CLI share --json generates valid contextUrl and discordShareText for direct-query tunnel URLs",
    async () => {
      const repoRoot = resolve(import.meta.dir, "..");
      const cliPath = resolve(repoRoot, "src", "cli.ts");

      const tempRoot = mkdtempSync(join(tmpdir(), "peekfeed-cli-query-url-"));
      const fakeHome = join(tempRoot, "home");
      const fakeWorkspace = join(tempRoot, "workspace");
      const outsideCwd = join(tempRoot, "outside-cwd");
      const outsideMetaPath = join(outsideCwd, ".peekfeed", "host.json");
      const outsideSentinel = JSON.stringify({ sentinel: "synthetic-outside-workspace-untouched" });
      mkdirSync(fakeHome, { recursive: true });
      mkdirSync(fakeWorkspace, { recursive: true, mode: 0o755 });
      mkdirSync(join(outsideCwd, ".peekfeed"), { recursive: true });
      writeFileSync(outsideMetaPath, outsideSentinel, "utf8");
      writeFileSync(
        join(fakeWorkspace, ".env"),
        "SYNTHETIC_TEST_TOKEN=synthetic-isolated-secret-value-9999\n",
        "utf8",
      );

      const cleanEnv: Record<string, string> = {
        HOME: fakeHome,
        TMPDIR: tmpdir(),
        PATH: process.env.PATH ?? "/usr/local/bin:/usr/bin:/bin",
      };

      try {
        const cases = [
          {
            tunnelUrl: "https://demo.example.test?mode=live",
            expectedShareUrl: "https://demo.example.test/?mode=live",
            expectedContextUrl: "https://demo.example.test/context.md?mode=live",
          },
          {
            tunnelUrl: "https://demo.example.test:8443/prefix?route=blue&region=jp",
            expectedShareUrl: "https://demo.example.test:8443/prefix?route=blue&region=jp",
            expectedContextUrl: "https://demo.example.test:8443/prefix/context.md?route=blue&region=jp",
          },
        ];

        for (const { tunnelUrl, expectedShareUrl, expectedContextUrl } of cases) {
          const proc = realSpawn(
            process.execPath,
            [
              "run",
              cliPath,
              "share",
              "--demo",
              "--no-tui",
              "--json",
              "--auto",
              "--workspace",
              fakeWorkspace,
              "--tunnel-cmd",
              `printf '${tunnelUrl}\\n'; sleep 30`,
            ],
            {
              cwd: outsideCwd,
              env: cleanEnv,
              stdio: ["ignore", "pipe", "pipe"],
            },
          );

          try {
            const firstLine = await new Promise<string>((resolveLine, rejectLine) => {
              let buf = "";
              let errBuf = "";
              const timer = setTimeout(() => {
                rejectLine(new Error(`CLI timed out. stdout=${buf} stderr=${errBuf}`));
              }, 10_000);
              proc.stdout?.on("data", (chunk: Buffer) => {
                buf += chunk.toString("utf8");
                const nl = buf.indexOf("\n");
                if (nl !== -1) {
                  clearTimeout(timer);
                  resolveLine(buf.slice(0, nl));
                }
              });
              proc.stderr?.on("data", (chunk: Buffer) => {
                errBuf += chunk.toString("utf8");
              });
              proc.once("exit", (code) => {
                clearTimeout(timer);
                rejectLine(new Error(`CLI exited early (${code}). stdout=${buf} stderr=${errBuf}`));
              });
            });

            const payload = JSON.parse(firstLine) as {
              shareUrl: string;
              contextUrl: string;
              hostMetaPath: string;
              discordShareText: string;
              guestAgentPrompt: string;
              mcpCommand: string;
              watchCommand: string;
              envLiteralsArmed: number;
            };
            expect(payload.shareUrl).toBe(expectedShareUrl);
            expect(payload.contextUrl).toBe(expectedContextUrl);
            expect(payload.hostMetaPath).toBe(join(fakeWorkspace, ".peekfeed", "host.json"));
            expect(payload.guestAgentPrompt).toContain(expectedContextUrl);
            expect(payload.discordShareText).toContain(expectedContextUrl);
            expect(payload.contextUrl).not.toContain("?mode=live/context.md");
            expect(payload.mcpCommand).toBe(`bun run src/cli.ts mcp ${quotePosixShellArg(expectedShareUrl)}`);
            expect(payload.watchCommand).toBe(`bun run src/cli.ts watch ${quotePosixShellArg(expectedShareUrl)} --json`);
            expect(payload.envLiteralsArmed).toBe(1);
            // Metadata was written in the isolated synthetic workspace, leaving the outside synthetic directory untouched.
            expect(existsSync(join(fakeWorkspace, ".peekfeed", "host.json"))).toBe(true);
            expect(readFileSync(outsideMetaPath, "utf8")).toBe(outsideSentinel);
          } finally {
            proc.kill("SIGTERM");
            await new Promise<void>((resolveExit) => {
              if (proc.exitCode !== null || proc.signalCode !== null) {
                resolveExit();
                return;
              }
              const killTimer = setTimeout(() => {
                try {
                  proc.kill("SIGKILL");
                } catch {
                  // ignore
                }
                resolveExit();
              }, 2000);
              proc.once("exit", () => {
                clearTimeout(killTimer);
                resolveExit();
              });
            });
          }
        }
        expect(readFileSync(outsideMetaPath, "utf8")).toBe(outsideSentinel);
      } finally {
        rmSync(tempRoot, { recursive: true, force: true });
      }
    },
  );
});

describe("Regression tests for review findings (URL merging, Cloudflare framing, O(n) trim, teardown retries)", () => {
  test("appendUrlPath replaces colliding endpoint params (afterSeq, token) while preserving routing params", () => {
    const eventsUrl = new URL(
      appendUrlPath(
        "https://demo.example.test?route=edge1&afterSeq=0&token=stale-tok",
        "/api/stream/events?afterSeq=42&limit=50",
      ),
    );
    expect(eventsUrl.pathname).toBe("/api/stream/events");
    expect(eventsUrl.searchParams.get("route")).toBe("edge1");
    expect(eventsUrl.searchParams.getAll("afterSeq")).toEqual(["42"]);
    expect(eventsUrl.searchParams.get("limit")).toBe("50");

    const contextUrl = new URL(
      appendUrlPath(
        "https://demo.example.test/prefix?route=edge1&token=stale-1&token=stale-2",
        "/context.md?token=fresh-guest-tok",
      ),
    );
    expect(contextUrl.pathname).toBe("/prefix/context.md");
    expect(contextUrl.searchParams.get("route")).toBe("edge1");
    expect(contextUrl.searchParams.getAll("token")).toEqual(["fresh-guest-tok"]);

    // Multi-value endpoint params replace colliding base keys without dropping repeated endpoint values.
    const multiUrl = new URL(
      appendUrlPath(
        "https://demo.example.test?route=edge1&tag=old",
        "/api/stream/events?tag=a&tag=b",
      ),
    );
    expect(multiUrl.searchParams.get("route")).toBe("edge1");
    expect(multiUrl.searchParams.getAll("tag")).toEqual(["a", "b"]);
  });

  test("guest UI inline buildGuestShareEndpointUrl replaces colliding token/afterSeq while preserving routing params", () => {
    const extractHelper = (shareUrl: string) => {
      const html = renderGuestUiHtml({ shareUrl });
      const scriptBody = html.match(/<script>([\s\S]*?)<\/script>/)?.[1] ?? "";
      const startIdx = scriptBody.indexOf("function getAdvertisedMountPath(");
      const endIdx = scriptBody.indexOf("function isCrossShellSafeArg(");
      expect(startIdx).toBeGreaterThan(-1);
      expect(endIdx).toBeGreaterThan(startIdx);
      const block = scriptBody.slice(startIdx, endIdx);
      return new Function(
        "baseUrl",
        "window",
        "location",
        "document",
        `${block}\nreturn buildGuestShareEndpointUrl;`,
      )(
        shareUrl,
        { location: { origin: new URL(shareUrl).origin, href: shareUrl } },
        { origin: new URL(shareUrl).origin, href: shareUrl },
        { body: { dataset: { shareUrl } } },
      ) as (endpointPath: string, extraParams?: Record<string, string | undefined>) => string;
    };

    const ctxUrl = new URL(
      extractHelper("https://demo.example.test?route=edge1&token=stale-tok")("/context.md", {
        token: "fresh-tok",
      }),
    );
    expect(ctxUrl.pathname).toBe("/context.md");
    expect(ctxUrl.searchParams.get("route")).toBe("edge1");
    expect(ctxUrl.searchParams.getAll("token")).toEqual(["fresh-tok"]);

    const eventsUrl = new URL(
      extractHelper("https://demo.example.test?route=edge1&afterSeq=0")(
        "/api/stream/events?afterSeq=99",
      ),
    );
    expect(eventsUrl.pathname).toBe("/api/stream/events");
    expect(eventsUrl.searchParams.get("route")).toBe("edge1");
    expect(eventsUrl.searchParams.getAll("afterSeq")).toEqual(["99"]);
  });

  test("CloudflareTunnelAdapter keeps stdout/stderr independent and requires a complete delimited hostname", async () => {
    // 1. Cross-stream fragments must NEVER be concatenated to fabricate a URL.
    const fakeSplitStream = createControlledFakeChild({ exitOnTermDelayMs: 5 });
    const adapterSplitStream = new CloudflareTunnelAdapter({
      binaryPath: process.execPath,
      startupTimeoutMs: 2000,
      spawnImpl: (() => {
        setTimeout(() => fakeSplitStream.stdout.write("https://cross-stream"), 5);
        setTimeout(() => fakeSplitStream.stderr.write("-fake.trycloudflare.com\n"), 15);
        setTimeout(
          () => fakeSplitStream.stderr.write("INF | https://real-single-1.trycloudflare.com |\n"),
          35,
        );
        return fakeSplitStream.proc;
      }) as unknown as typeof spawn,
    });
    const handleSplit = await adapterSplitStream.start({ localPort: 4173, streamId: "s-cf-split" });
    expect(handleSplit.publicUrl).toBe("https://real-single-1.trycloudflare.com");
    await handleSplit.close();

    // 2. Incomplete hostname chunk followed by adversarial suffix (.attacker.test) must NOT resolve early.
    const fakeAdversarial = createControlledFakeChild({ exitOnTermDelayMs: 5 });
    let resolvedEarly = false;
    const adapterAdversarial = new CloudflareTunnelAdapter({
      binaryPath: process.execPath,
      startupTimeoutMs: 2000,
      spawnImpl: (() => {
        setTimeout(() => fakeAdversarial.stderr.write("https://prefix-1.trycloudflare.com"), 5);
        setTimeout(() => {
          expect(resolvedEarly).toBe(false);
          fakeAdversarial.stderr.write(".attacker.test\n");
        }, 35);
        setTimeout(
          () => fakeAdversarial.stderr.write("https://valid-host-2.trycloudflare.com/path\n"),
          55,
        );
        return fakeAdversarial.proc;
      }) as unknown as typeof spawn,
    });
    const adversarialPromise = adapterAdversarial.start({ localPort: 4173, streamId: "s-cf-adv" });
    void adversarialPromise.then(() => {
      resolvedEarly = true;
    });
    const handleAdv = await adversarialPromise;
    expect(handleAdv.publicUrl).toBe("https://valid-host-2.trycloudflare.com");
    await handleAdv.close();

    // 3. Complete hostname delimited in a subsequent chunk resolves only after the delimiter arrives.
    const fakeDelayedDelim = createControlledFakeChild({ exitOnTermDelayMs: 5 });
    let resolvedBeforeDelim = false;
    const adapterDelayedDelim = new CloudflareTunnelAdapter({
      binaryPath: process.execPath,
      startupTimeoutMs: 2000,
      spawnImpl: (() => {
        setTimeout(() => fakeDelayedDelim.stderr.write("https://delayed-3.trycloudflare.com"), 5);
        setTimeout(() => {
          expect(resolvedBeforeDelim).toBe(false);
          fakeDelayedDelim.stderr.write("  |\n");
        }, 35);
        return fakeDelayedDelim.proc;
      }) as unknown as typeof spawn,
    });
    const delayedPromise = adapterDelayedDelim.start({ localPort: 4173, streamId: "s-cf-delim" });
    void delayedPromise.then(() => {
      resolvedBeforeDelim = true;
    });
    const handleDelim = await delayedPromise;
    expect(handleDelim.publicUrl).toBe("https://delayed-3.trycloudflare.com");
    await handleDelim.close();

    // 4. EOF cleanly terminates an otherwise undelimited hostname at end of stream.
    const fakeEof = createControlledFakeChild({ exitOnTermDelayMs: 5 });
    const adapterEof = new CloudflareTunnelAdapter({
      binaryPath: process.execPath,
      startupTimeoutMs: 2000,
      spawnImpl: (() => {
        setTimeout(() => {
          fakeEof.stderr.write("https://eof-4.trycloudflare.com");
          fakeEof.stderr.end();
        }, 5);
        return fakeEof.proc;
      }) as unknown as typeof spawn,
    });
    const handleEof = await adapterEof.start({ localPort: 4173, streamId: "s-cf-eof" });
    expect(handleEof.publicUrl).toBe("https://eof-4.trycloudflare.com");
    await handleEof.close();

    // 5. extractTryCloudflareUrl rejects extended/fabricated hostnames and accepts delimited ones.
    expect(extractTryCloudflareUrl("https://sub.trycloudflare.com.evil.test")).toBeUndefined();
    expect(extractTryCloudflareUrl("https://sub.trycloudflare.com-evil.test")).toBeUndefined();
    expect(extractTryCloudflareUrl("https://sub.trycloudflare.company.test")).toBeUndefined();
    expect(extractTryCloudflareUrl("https://sub.trycloudflare.com:8443")).toBeUndefined();
    expect(extractTryCloudflareUrl("https://-bad.trycloudflare.com")).toBeUndefined();
    expect(extractTryCloudflareUrl("https://bad-.trycloudflare.com")).toBeUndefined();
    expect(
      extractTryCloudflareUrl("https://sub.trycloudflare.com.evil.test https://good-9.trycloudflare.com/"),
    ).toBe("https://good-9.trycloudflare.com");
  });

  test("trimTrailingUrlPunctuation and CommandTunnelAdapter handle huge trailing closing brackets in O(n) time", async () => {
    const hugeTrailing = `https://demo.example.test/live${")".repeat(50_000)}`;
    const t0 = performance.now();
    expect(trimTrailingUrlPunctuation(hugeTrailing)).toBe("https://demo.example.test/live");
    const elapsedMs = performance.now() - t0;
    expect(elapsedMs).toBeLessThan(250);

    const balancedWithHugeTrailing = `https://demo.example.test/live(a)[0]${")".repeat(20_000)}${"]".repeat(20_000)}`;
    expect(trimTrailingUrlPunctuation(balancedWithHugeTrailing)).toBe(
      "https://demo.example.test/live(a)[0]",
    );

    const fakeHuge = createControlledFakeChild({ exitOnTermDelayMs: 5 });
    const adapterHuge = new CommandTunnelAdapter({
      commandTemplate: "synthetic-tunnel --port {port}",
      startupTimeoutMs: 2000,
      spawnImpl: (() => {
        setTimeout(() => {
          fakeHuge.stdout.write(`https://fast-trim.example.test/live${")".repeat(20_000)}\n`);
        }, 5);
        return fakeHuge.proc;
      }) as unknown as typeof spawn,
    });
    const t1 = performance.now();
    const handleHuge = await adapterHuge.start({ localPort: 4173, streamId: "s-huge-parens" });
    expect(handleHuge.publicUrl).toBe("https://fast-trim.example.test/live");
    expect(performance.now() - t1).toBeLessThan(1000);
    await handleHuge.close();

    // Oversized non-punctuation candidate (>4096 chars) is ignored without truncating it into a bogus URL.
    const fakeOversized = createControlledFakeChild({ exitOnTermDelayMs: 5 });
    const adapterOversized = new CommandTunnelAdapter({
      commandTemplate: "synthetic-tunnel --port {port}",
      startupTimeoutMs: 2000,
      spawnImpl: (() => {
        setTimeout(() => {
          fakeOversized.stdout.write(
            `https://oversized.example.test/${"a".repeat(5000)}\nhttps://good-after.example.test/live\n`,
          );
        }, 5);
        return fakeOversized.proc;
      }) as unknown as typeof spawn,
    });
    const handleOversized = await adapterOversized.start({ localPort: 4173, streamId: "s-oversized" });
    expect(handleOversized.publicUrl).toBe("https://good-after.example.test/live");
    await handleOversized.close();
  });

  test("CommandTunnelAdapter.close() evicts rejected closePromise so retry re-signals and succeeds", async () => {
    // Case A: POSIX / signal failure retry.
    let attempt = 0;
    const fake = createControlledFakeChild({
      onKill: (sig) => {
        attempt += 1;
        if (attempt === 1) {
          throw new Error("EPERM synthetic failure");
        }
        if (sig === "SIGTERM") {
          queueMicrotask(() => fake.emitExit(0, null));
        }
        return true;
      },
    });
    const adapter = new CommandTunnelAdapter({
      commandTemplate: "synthetic-tunnel --port {port}",
      startupTimeoutMs: 2000,
      spawnImpl: (() => {
        queueMicrotask(() => fake.stdout.write("https://cmd-retry.example.test\n"));
        return fake.proc;
      }) as unknown as typeof spawn,
      terminateOptions: { isWindows: false, termGraceMs: 50, killWaitMs: 50 },
    });

    const handle = await adapter.start({ localPort: 4173, streamId: "s-cmd-retry" });
    await expect(handle.close()).rejects.toThrow(/EPERM synthetic failure/);
    expect(fake.signals).toEqual(["SIGTERM"]);
    expect(fake.hasExited()).toBe(false);

    // Retry must NOT return the stale rejected promise; it must re-signal SIGTERM and resolve.
    const retryPromise = handle.close();
    await retryPromise;
    expect(fake.signals).toEqual(["SIGTERM", "SIGTERM"]);
    expect(fake.hasExited()).toBe(true);
    expect(handle.close()).toBe(retryPromise);

    // Case B: Windows transient taskkill failure when leader is alive MUST NOT fall back to
    // leader-only child.kill() (even when child.kill() would immediately exit the shell), so
    // the leader stays alive and a subsequent close() retry can safely re-invoke taskkill /T.
    let liveTaskkillCalls = 0;
    const fakeWinLive = createControlledFakeChild({ pid: 7777, exitOnTermDelayMs: 0 });
    const winLiveAdapter = new CommandTunnelAdapter({
      commandTemplate: "synthetic-tunnel --port {port}",
      startupTimeoutMs: 2000,
      spawnImpl: (() => {
        queueMicrotask(() => fakeWinLive.stdout.write("https://win-retry-live.example.test\n"));
        return fakeWinLive.proc;
      }) as unknown as typeof spawn,
      terminateOptions: {
        isWindows: true,
        termGraceMs: 25,
        taskkill: async () => {
          liveTaskkillCalls += 1;
          if (liveTaskkillCalls === 1) {
            return { code: 1 };
          }
          return { code: 0 };
        },
      },
    });
    const winLiveHandle = await winLiveAdapter.start({ localPort: 4173, streamId: "s-win-retry-live" });
    await expect(winLiveHandle.close()).rejects.toThrow(/leaving shell leader alive/i);
    expect(liveTaskkillCalls).toBe(1);
    expect(fakeWinLive.signals).toEqual([]);
    expect(fakeWinLive.hasExited()).toBe(false);
    expect(fakeWinLive.stdout.destroyed).toBe(false);

    await winLiveHandle.close();
    expect(liveTaskkillCalls).toBe(2);
    expect(fakeWinLive.signals).toEqual([]);
    expect(fakeWinLive.stdout.destroyed).toBe(true);

    // Case C: Windows taskkill failure where the shell leader exits ON ITS OWN during taskkill ->
    // rejects, and subsequent retry MUST NOT invoke taskkill a second time against a potentially reassigned PID.
    let exitedTaskkillCalls = 0;
    const fakeWinExited = createControlledFakeChild({ pid: 7778, exitOnTermDelayMs: 0 });
    const winExitedAdapter = new CommandTunnelAdapter({
      commandTemplate: "synthetic-tunnel --port {port}",
      startupTimeoutMs: 2000,
      spawnImpl: (() => {
        queueMicrotask(() => fakeWinExited.stdout.write("https://win-retry-exited.example.test\n"));
        return fakeWinExited.proc;
      }) as unknown as typeof spawn,
      terminateOptions: {
        isWindows: true,
        termGraceMs: 50,
        taskkill: async () => {
          exitedTaskkillCalls += 1;
          fakeWinExited.emitExit(0, null);
          return { code: 1 };
        },
      },
    });
    const winExitedHandle = await winExitedAdapter.start({ localPort: 4173, streamId: "s-win-retry-exited" });
    await expect(winExitedHandle.close()).rejects.toThrow(/taskkill exit code 1/i);
    expect(exitedTaskkillCalls).toBe(1);
    expect(fakeWinExited.signals).toEqual([]);
    expect(fakeWinExited.hasExited()).toBe(true);

    await expect(winExitedHandle.close()).rejects.toThrow(/already exited on Windows.*recycled PID/i);
    expect(exitedTaskkillCalls).toBe(1);
  });

  test("PeekfeedLauncherServer surfaces transport teardown failures, still closes listeners, and retries cleanly", async () => {
    const tempDir = mkdtempSync(join(tmpdir(), "peekfeed-launcher-teardown-"));
    try {
      // Case A: launcher.close() fails on transport.close(), still closes HTTP listeners, and succeeds on retry.
      let closeAttempts = 0;
      let expectedStreamIdA = "";
      const launcherA = new PeekfeedLauncherServer({
        workspaceDir: tempDir,
        port: 0,
        disableControlFile: true,
        consentConfigDir: join(tempDir, "consent-a"),
        renderHtml: () => "<html></html>",
        tunnelFactory: async ({ streamId }) => {
          expectedStreamIdA = streamId;
          return {
            mode: "local_tunnel",
            publicUrl: "https://teardown-a.example.test",
            close: async () => {
              closeAttempts += 1;
              if (closeAttempts === 1) {
                throw new Error("synthetic tunnel close failure A");
              }
            },
          };
        },
        publicInfoFetcher: async () =>
          new Response(JSON.stringify({ streamId: expectedStreamIdA }), { status: 200 }),
      });

      const startedA = await launcherA.start();
      const originA = startedA.localUrl;
      const bootResA = await fetch(`${originA}/api/launcher/bootstrap`, {
        method: "POST",
        headers: {
          Origin: originA,
          "Content-Type": "application/json",
          "Sec-Fetch-Site": "same-origin",
        },
        body: JSON.stringify({ bootstrap: startedA.bootstrapToken }),
      });
      expect(bootResA.status).toBe(200);
      const { sessionBearer: bearerA } = (await bootResA.json()) as { sessionBearer: string };

      const startResA = await fetch(`${originA}/api/launcher/start`, {
        method: "POST",
        headers: {
          Origin: originA,
          Authorization: `Bearer ${bearerA}`,
          "Content-Type": "application/json",
          "Sec-Fetch-Site": "same-origin",
        },
        body: JSON.stringify({
          clientRequestId: "11111111-1111-4111-8111-111111111111",
          target: { kind: "demo" },
          online: true,
        }),
      });
      expect(startResA.status).toBe(200);
      const shareA = (await startResA.json()) as { shareId: string; localUrl: string };
      expect((await fetch(`${shareA.localUrl}/api/info`)).status).toBe(200);

      // First launcher.close(): must reject with transport error, yet BOTH listeners must already be closed.
      await expect(launcherA.close()).rejects.toThrow(/synthetic tunnel close failure A/);
      expect(closeAttempts).toBe(1);
      await expect(fetch(`${shareA.localUrl}/api/info`)).rejects.toThrow();
      await expect(fetch(`${originA}/`)).rejects.toThrow();

      // Retry launcher.close(): re-invokes transport.close() and resolves cleanly.
      await launcherA.close();
      expect(closeAttempts).toBe(2);

      // Case B: POST /api/host/shares/:shareId/stop surfaces 500 on transport failure, closes L2, and succeeds on retry.
      let stopCloseAttempts = 0;
      let expectedStreamIdB = "";
      const launcherB = new PeekfeedLauncherServer({
        workspaceDir: tempDir,
        port: 0,
        disableControlFile: true,
        consentConfigDir: join(tempDir, "consent-b"),
        renderHtml: () => "<html></html>",
        tunnelFactory: async ({ streamId }) => {
          expectedStreamIdB = streamId;
          return {
            mode: "local_tunnel",
            publicUrl: "https://teardown-b.example.test",
            close: async () => {
              stopCloseAttempts += 1;
              if (stopCloseAttempts === 1) {
                throw new Error("synthetic tunnel close failure B");
              }
            },
          };
        },
        publicInfoFetcher: async () =>
          new Response(JSON.stringify({ streamId: expectedStreamIdB }), { status: 200 }),
      });

      try {
        const startedB = await launcherB.start();
        const originB = startedB.localUrl;
        const bootResB = await fetch(`${originB}/api/launcher/bootstrap`, {
          method: "POST",
          headers: {
            Origin: originB,
            "Content-Type": "application/json",
            "Sec-Fetch-Site": "same-origin",
          },
          body: JSON.stringify({ bootstrap: startedB.bootstrapToken }),
        });
        const { sessionBearer: bearerB } = (await bootResB.json()) as { sessionBearer: string };

        const startResB = await fetch(`${originB}/api/launcher/start`, {
          method: "POST",
          headers: {
            Origin: originB,
            Authorization: `Bearer ${bearerB}`,
            "Content-Type": "application/json",
            "Sec-Fetch-Site": "same-origin",
          },
          body: JSON.stringify({
            clientRequestId: "22222222-2222-4222-8222-222222222222",
            target: { kind: "demo" },
            online: true,
          }),
        });
        expect(startResB.status).toBe(200);
        const shareB = (await startResB.json()) as { shareId: string; localUrl: string };

        const stopFailRes = await fetch(
          `${originB}/api/host/shares/${encodeURIComponent(shareB.shareId)}/stop`,
          {
            method: "POST",
            headers: {
              Origin: originB,
              Authorization: `Bearer ${bearerB}`,
              "Content-Type": "application/json",
              "Sec-Fetch-Site": "same-origin",
            },
            body: "{}",
          },
        );
        expect(stopFailRes.status).toBe(500);
        const failBody = (await stopFailRes.json()) as { error: string };
        expect(failBody.error).toContain("synthetic tunnel close failure B");
        expect(stopCloseAttempts).toBe(1);
        // Guest sidecar listener MUST have been closed despite transport failure.
        await expect(fetch(`${shareB.localUrl}/api/info`)).rejects.toThrow();

        // Retry stop succeeds now that transport.close() resolves on attempt 2.
        const stopOkRes = await fetch(
          `${originB}/api/host/shares/${encodeURIComponent(shareB.shareId)}/stop`,
          {
            method: "POST",
            headers: {
              Origin: originB,
              Authorization: `Bearer ${bearerB}`,
              "Content-Type": "application/json",
              "Sec-Fetch-Site": "same-origin",
            },
            body: "{}",
          },
        );
        expect(stopOkRes.status).toBe(200);
        expect(stopCloseAttempts).toBe(2);
      } finally {
        await launcherB.close();
      }
    } finally {
      rmSync(tempDir, { recursive: true, force: true });
    }
  });

  test("CLI cleanupShareResources and createShutdownHandler close both HTTP listeners on transport failure, propagate error, and allow retry", async () => {
    const session = new SharedStreamSession({
      id: "s-cli-teardown",
      title: "CLI teardown test",
      admissionMode: "auto",
      disclosure: { level: "all" },
    });
    const guestSidecar = new PeekfeedSidecarServer({
      session,
      port: 0,
      hostToken: "test-host-token-cli-teardown",
      listenerMode: "guest_only",
    });
    const hostServer = new PeekfeedSidecarServer({
      session,
      port: 0,
      hostToken: "test-host-token-cli-teardown",
      listenerMode: "combined",
      guestSidecar,
    });
    const guestStarted = await guestSidecar.start();
    const hostStarted = await hostServer.start();

    let metaRemoves = 0;
    let adapterStopCalls = 0;
    let transportCloseCalls = 0;
    let successCalls = 0;
    const failures: string[] = [];

    let removeHostMetadata: (() => void) | undefined = () => {
      metaRemoves += 1;
    };
    let adapterStops: Array<() => Promise<void> | void> = [
      () => {
        adapterStopCalls += 1;
      },
    ];
    let transportHandle: { mode: "local_tunnel"; publicUrl: string; close: () => Promise<void> } | undefined =
      {
        mode: "local_tunnel",
        publicUrl: "https://cli-teardown.example.test",
        close: async () => {
          transportCloseCalls += 1;
          if (transportCloseCalls === 1) {
            throw new Error("synthetic CLI tunnel close failure");
          }
        },
      };

    const shutdown = createShutdownHandler({
      cleanup: () =>
        cleanupShareResources({
          getRemoveHostMetadata: () => removeHostMetadata,
          clearRemoveHostMetadata: () => {
            removeHostMetadata = undefined;
          },
          stopSidecars: () => {
            guestSidecar.stopAndTerminate("stream_stopped");
            hostServer.stopAndTerminate("stream_stopped");
          },
          getAdapterStops: () => adapterStops,
          setAdapterStops: (remaining) => {
            adapterStops = remaining;
          },
          getTransportHandle: () => transportHandle,
          clearTransportHandle: () => {
            transportHandle = undefined;
          },
          closeGuestSidecar: () => guestSidecar.close(),
          closeHostServer: () => hostServer.close(),
        }),
      onSuccess: () => {
        successCalls += 1;
      },
      onFailure: (err) => {
        failures.push(err.message);
      },
    });

    // Attempt 1: transport close fails, yet BOTH HTTP listeners, metadata cleanup, and adapter stops still run!
    await expect(shutdown()).rejects.toThrow(/synthetic CLI tunnel close failure/);
    expect(transportCloseCalls).toBe(1);
    expect(metaRemoves).toBe(1);
    expect(adapterStopCalls).toBe(1);
    expect(successCalls).toBe(0);
    expect(failures).toEqual(["synthetic CLI tunnel close failure"]);
    expect(transportHandle).toBeDefined();
    await expect(fetch(`${guestStarted.localUrl}/api/info`)).rejects.toThrow();
    await expect(fetch(`${hostStarted.localUrl}/api/info`)).rejects.toThrow();

    // Attempt 2 (retry): shutdown guard was reset, transport.close() is re-invoked, and cleanup succeeds.
    await shutdown();
    expect(transportCloseCalls).toBe(2);
    expect(metaRemoves).toBe(1);
    expect(adapterStopCalls).toBe(1);
    expect(transportHandle).toBeUndefined();
    expect(successCalls).toBe(1);
  });
});

describe("Astra re-review regression tests (launcher races, EPERM, TUI stop, CF framing, guest routing, query slash, shell quoting)", () => {
  test("PeekfeedLauncherServer.close() awaits in-flight replacement disposal and in-flight start before resolving, and stays retryable on failure", async () => {
    const tempDir = mkdtempSync(join(tmpdir(), "peekfeed-launcher-inflight-"));
    try {
      const bootstrapLauncher = async (launcher: PeekfeedLauncherServer) => {
        const started = await launcher.start();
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
        return { origin, sessionBearer };
      };

      const startOnlineShare = (origin: string, bearer: string, id: string) =>
        fetch(`${origin}/api/launcher/start`, {
          method: "POST",
          headers: {
            Origin: origin,
            Authorization: `Bearer ${bearer}`,
            "Content-Type": "application/json",
            "Sec-Fetch-Site": "same-origin",
          },
          body: JSON.stringify({
            clientRequestId: id,
            target: { kind: "demo" },
            online: true,
          }),
        });

      // Ordering 1: close() called while background replacement disposal of share A is still in-flight
      // (both delayed success and delayed failure + retry).
      let streamCount1 = 0;
      let latestStreamId1 = "";
      let aCloseStarted = false;
      let aCloseCalls = 0;
      let releaseAClose!: (fail: boolean) => void;
      const aCloseGate = () =>
        new Promise<void>((resolveClose, rejectClose) => {
          releaseAClose = (fail: boolean) => {
            if (fail) rejectClose(new Error("delayed replacement disposal failed"));
            else resolveClose();
          };
        });

      const launcher1 = new PeekfeedLauncherServer({
        workspaceDir: tempDir,
        port: 0,
        disableControlFile: true,
        consentConfigDir: join(tempDir, "consent-1"),
        renderHtml: () => "<html></html>",
        tunnelFactory: async ({ streamId }) => {
          streamCount1 += 1;
          latestStreamId1 = streamId;
          const idx = streamCount1;
          return {
            mode: "local_tunnel",
            publicUrl: `https://replace-${idx}.example.test`,
            close: async () => {
              if (idx === 1) {
                aCloseCalls += 1;
                aCloseStarted = true;
                if (aCloseCalls === 1) {
                  await aCloseGate();
                }
              }
            },
          };
        },
        publicInfoFetcher: async () =>
          new Response(JSON.stringify({ streamId: latestStreamId1 }), { status: 200 }),
      });

      const { origin: origin1, sessionBearer: bearer1 } = await bootstrapLauncher(launcher1);
      expect((await startOnlineShare(origin1, bearer1, "aaaaaaaa-1111-4111-8111-111111111111")).status).toBe(200);
      // Replace share 1 with share 2 -> share 1 disposal starts in background and blocks on aCloseGate.
      expect((await startOnlineShare(origin1, bearer1, "aaaaaaaa-2222-4222-8222-222222222222")).status).toBe(200);
      expect(aCloseStarted).toBe(true);

      let close1Settled = false;
      const close1Promise = launcher1.close().then(
        () => {
          close1Settled = true;
          return "resolved" as const;
        },
        (err) => {
          close1Settled = true;
          return err as Error;
        },
      );
      await new Promise((r) => setTimeout(r, 30));
      // close() MUST NOT resolve while share A's replacement disposal is still in flight!
      expect(close1Settled).toBe(false);

      // Fail share A's first disposal -> close() MUST reject (never cache success) and remain retryable.
      releaseAClose(true);
      const close1Outcome = await close1Promise;
      expect(close1Outcome).toBeInstanceOf(Error);
      expect((close1Outcome as Error).message).toContain("delayed replacement disposal failed");
      expect(aCloseCalls).toBe(1);

      // Retry launcher1.close() -> retries share A's disposal (now succeeds) and resolves cleanly.
      await launcher1.close();
      expect(aCloseCalls).toBe(2);

      // Ordering 2: close() called while inFlightStart is still awaiting tunnelFactory,
      // and newly created tunnel's close() is itself delayed and fails once before succeeding on retry.
      let releaseTunnelFactory!: () => void;
      let tunnelFactoryEntered!: () => void;
      const tunnelFactoryEnteredPromise = new Promise<void>((r) => {
        tunnelFactoryEntered = r;
      });
      let inFlightTransportCloseCalls = 0;
      let inFlightTransportCloseStarted!: () => void;
      const inFlightTransportCloseStartedPromise = new Promise<void>((r) => {
        inFlightTransportCloseStarted = r;
      });
      let releaseInFlightTransportClose!: (fail: boolean) => void;

      const launcher2 = new PeekfeedLauncherServer({
        workspaceDir: tempDir,
        port: 0,
        disableControlFile: true,
        consentConfigDir: join(tempDir, "consent-2"),
        renderHtml: () => "<html></html>",
        tunnelFactory: async () => {
          tunnelFactoryEntered();
          await new Promise<void>((r) => {
            releaseTunnelFactory = r;
          });
          return {
            mode: "local_tunnel",
            publicUrl: "https://inflight-start.example.test",
            close: async () => {
              inFlightTransportCloseCalls += 1;
              if (inFlightTransportCloseCalls === 1) {
                inFlightTransportCloseStarted();
                await new Promise<void>((resolveClose, rejectClose) => {
                  releaseInFlightTransportClose = (fail: boolean) => {
                    if (fail) rejectClose(new Error("aborted start transport close failed"));
                    else resolveClose();
                  };
                });
              }
            },
          };
        },
        publicInfoFetcher: async () => new Response(JSON.stringify({ streamId: "unused" }), { status: 200 }),
      });

      const { origin: origin2, sessionBearer: bearer2 } = await bootstrapLauncher(launcher2);
      const inFlightReq = startOnlineShare(
        origin2,
        bearer2,
        "bbbbbbbb-1111-4111-8111-111111111111",
      ).catch(() => null);
      await tunnelFactoryEnteredPromise;

      let close2Settled = false;
      const close2Promise = launcher2.close().then(
        () => {
          close2Settled = true;
          return "resolved" as const;
        },
        (err) => {
          close2Settled = true;
          return err as Error;
        },
      );
      await new Promise((r) => setTimeout(r, 30));
      // close() MUST NOT resolve while inFlightStart is still awaiting tunnelFactory!
      expect(close2Settled).toBe(false);

      // Now tunnelFactory resolves -> prepareAndCommitStart sees closeRequested and disposes the tunnel.
      releaseTunnelFactory();
      await inFlightTransportCloseStartedPromise;
      await new Promise((r) => setTimeout(r, 20));
      // close() MUST STILL NOT resolve while the aborted start's transport is closing!
      expect(close2Settled).toBe(false);

      // First transport.close() fails -> close() MUST reject (not cache success).
      releaseInFlightTransportClose(true);
      const close2Outcome = await close2Promise;
      await inFlightReq;
      expect(close2Outcome).toBeInstanceOf(Error);
      expect((close2Outcome as Error).message).toContain("aborted start transport close failed");
      expect(inFlightTransportCloseCalls).toBe(1);

      // Retry launcher2.close() -> retries pending disposal of aborted start and succeeds.
      await launcher2.close();
      expect(inFlightTransportCloseCalls).toBe(2);
    } finally {
      rmSync(tempDir, { recursive: true, force: true });
    }
  });

  test("POSIX CommandTunnelAdapter teardown treats EPERM as failure (never as terminated) and allows retry", async () => {
    const makeErrno = (code: string, msg: string) => {
      const err = new Error(msg) as NodeJS.ErrnoException;
      err.code = code;
      return err;
    };

    // Case A: EPERM on SIGTERM -> close() rejects, retry succeeds once group reports ESRCH.
    let termAttempts = 0;
    const fakeA = createControlledFakeChild({ pid: 9011 });
    const adapterA = new CommandTunnelAdapter({
      commandTemplate: "synthetic-tunnel --port {port}",
      startupTimeoutMs: 2000,
      spawnImpl: (() => {
        queueMicrotask(() => fakeA.stdout.write("https://eperm-a.example.test\n"));
        return fakeA.proc;
      }) as unknown as typeof spawn,
      terminateOptions: {
        isWindows: false,
        termGraceMs: 50,
        killWaitMs: 50,
        processKill: (_pgid, sig) => {
          if (sig === "SIGTERM") {
            termAttempts += 1;
            if (termAttempts === 1) {
              throw makeErrno("EPERM", "kill EPERM on SIGTERM");
            }
            throw makeErrno("ESRCH", "No such process");
          }
          throw makeErrno("ESRCH", "No such process");
        },
      },
    });
    const handleA = await adapterA.start({ localPort: 4173, streamId: "s-eperm-a" });
    await expect(handleA.close()).rejects.toThrow(/EPERM/);
    expect(termAttempts).toBe(1);
    await handleA.close();
    expect(termAttempts).toBe(2);

    // Case B: SIGTERM succeeds, signal 0 probe throws EPERM -> waitForGroupGone rejects, retry succeeds on ESRCH.
    let probeCalls = 0;
    const fakeB = createControlledFakeChild({ pid: 9012 });
    const adapterB = new CommandTunnelAdapter({
      commandTemplate: "synthetic-tunnel --port {port}",
      startupTimeoutMs: 2000,
      spawnImpl: (() => {
        queueMicrotask(() => fakeB.stdout.write("https://eperm-b.example.test\n"));
        return fakeB.proc;
      }) as unknown as typeof spawn,
      terminateOptions: {
        isWindows: false,
        termGraceMs: 50,
        killWaitMs: 50,
        processKill: (_pgid, sig) => {
          if (sig === 0) {
            probeCalls += 1;
            if (probeCalls === 1) {
              throw makeErrno("EPERM", "kill EPERM on probe");
            }
            throw makeErrno("ESRCH", "No such process");
          }
        },
      },
    });
    const handleB = await adapterB.start({ localPort: 4173, streamId: "s-eperm-b" });
    await expect(handleB.close()).rejects.toThrow(/EPERM/);
    expect(probeCalls).toBe(1);
    await handleB.close();
    expect(probeCalls).toBe(2);

    // Case C: Early leader exit gets EPERM on exit probe -> must NOT mark groupGone=true;
    // subsequent close() probes only with non-destructive signal 0 and fails closed without
    // sending destructive signals (SIGTERM/SIGKILL) to a potentially reassigned PGID.
    let probeCallsC = 0;
    let destructiveCloseCallsC = 0;
    const fakeC = createControlledFakeChild({ pid: 9013 });
    const adapterC = new CommandTunnelAdapter({
      commandTemplate: "synthetic-tunnel --port {port}",
      startupTimeoutMs: 2000,
      spawnImpl: (() => {
        queueMicrotask(() => fakeC.stdout.write("https://eperm-c.example.test\n"));
        return fakeC.proc;
      }) as unknown as typeof spawn,
      terminateOptions: {
        isWindows: false,
        termGraceMs: 50,
        killWaitMs: 50,
        processKill: (_pgid, sig) => {
          if (sig === 0) {
            probeCallsC += 1;
            throw makeErrno("EPERM", "probe EPERM");
          }
          destructiveCloseCallsC += 1;
          throw makeErrno("EPERM", "unexpected destructive signal after leader exit");
        },
      },
    });
    const handleC = await adapterC.start({ localPort: 4173, streamId: "s-eperm-c" });
    fakeC.emitExit(0, null);
    expect(probeCallsC).toBe(1);
    await expect(handleC.close()).rejects.toThrow(/group leader already exited on POSIX.*reused PGID/i);
    expect(probeCallsC).toBe(2);
    expect(destructiveCloseCallsC).toBe(0);
    await expect(handleC.close()).rejects.toThrow(/group leader already exited on POSIX.*reused PGID/i);
    expect(probeCallsC).toBe(3);
    expect(destructiveCloseCallsC).toBe(0);
  });

  test("TUI stop action via createSafeShutdownTrigger prevents unhandledRejection and preserves retry path", async () => {
    const unhandled: unknown[] = [];
    const onUnhandled = (reason: unknown) => {
      unhandled.push(reason);
    };
    process.on("unhandledRejection", onUnhandled);
    try {
      const session = new SharedStreamSession({
        id: "s-tui-stop",
        title: "TUI stop test",
        admissionMode: "auto",
        disclosure: { level: "all" },
      });
      let cleanupCalls = 0;
      let successCalls = 0;
      const failures: string[] = [];

      const shutdown = createShutdownHandler({
        cleanup: async () => {
          cleanupCalls += 1;
          if (cleanupCalls === 1) {
            throw new Error("synthetic TUI teardown failure");
          }
        },
        onSuccess: () => {
          successCalls += 1;
        },
        onFailure: (err) => {
          failures.push(err.message);
        },
      });
      const triggerShutdown = createSafeShutdownTrigger(shutdown);

      const tui = new HostTerminalTui({
        session,
        shareUrl: "https://tui-stop.example.test",
        hostUiUrl: "http://127.0.0.1:4173/host#token=synthetic",
        onStop: triggerShutdown,
        copyToClipboard: () => true,
      });

      // Simulate pressing 'q' directly through HostTerminalTui.handleKey (same path as stdin 'data').
      await (tui as unknown as { handleKey(chunk: string): Promise<void> }).handleKey("q");
      await new Promise((r) => setTimeout(r, 20));
      expect(cleanupCalls).toBe(1);
      expect(failures).toEqual(["synthetic TUI teardown failure"]);
      expect(successCalls).toBe(0);
      expect(unhandled).toEqual([]);

      // Retry via Ctrl-C ('\x03') succeeds because shutdown guard was reset and no unhandledRejection crashed the loop.
      await (tui as unknown as { handleKey(chunk: string): Promise<void> }).handleKey("\x03");
      await new Promise((r) => setTimeout(r, 20));
      expect(cleanupCalls).toBe(2);
      expect(successCalls).toBe(1);
      expect(unhandled).toEqual([]);
    } finally {
      process.off("unhandledRejection", onUnhandled);
    }
  });

  test("Cloudflare URL detection rejects embedded URLs (=, /) including across chunk truncation boundaries", async () => {
    expect(
      extractTryCloudflareUrl("https://other.test/?next=https://fake-eq.trycloudflare.com"),
    ).toBeUndefined();
    expect(
      extractTryCloudflareUrl("https://other.test/https://fake-slash.trycloudflare.com"),
    ).toBeUndefined();
    expect(
      extractTryCloudflareUrl(
        "ERR redirect=https://fake-diag.trycloudflare.com\nINF | https://real-host-1.trycloudflare.com |",
      ),
    ).toBe("https://real-host-1.trycloudflare.com");
    expect(
      extractTryCloudflareUrl("\x1b[32mhttps://ansi-color-1.trycloudflare.com\x1b[0m\n"),
    ).toBe("https://ansi-color-1.trycloudflare.com");

    // Streaming diagnostic-before-announcement test (embedded after '=' and '/').
    const fakeDiag = createControlledFakeChild({ exitOnTermDelayMs: 5 });
    const adapterDiag = new CloudflareTunnelAdapter({
      binaryPath: process.execPath,
      startupTimeoutMs: 2000,
      spawnImpl: (() => {
        setTimeout(() => {
          fakeDiag.stderr.write("WRN proxy probe https://proxy.test/?next=https://fake-1.trycloudflare.com\n");
          fakeDiag.stderr.write("WRN mirror https://proxy.test/https://fake-2.trycloudflare.com\n");
        }, 5);
        setTimeout(() => {
          fakeDiag.stderr.write("INF |  https://real-after-diag.trycloudflare.com  |\n");
        }, 25);
        return fakeDiag.proc;
      }) as unknown as typeof spawn,
    });
    const diagHandle = await adapterDiag.start({ localPort: 4173, streamId: "s-cf-diag" });
    expect(diagHandle.publicUrl).toBe("https://real-after-diag.trycloudflare.com");
    await diagHandle.close();

    // Chunk truncation boundary test: chunk 1 places '=' immediately before `https://fake-trunc.trycloudflare.com`
    // and fills exactly 4000 chars from `https://` onward with soft-punct dots so MAX_LOG_CHARS truncation cuts
    // right between '=' and 'https://'. Chunk 2 sends '\n' (hard delimiter). Must STILL reject fake-trunc!
    const fakeTrunc = createControlledFakeChild({ exitOnTermDelayMs: 5 });
    const fakeUrl = "https://fake-trunc.trycloudflare.com";
    const padDots = ".".repeat(4000 - fakeUrl.length);
    const adapterTrunc = new CloudflareTunnelAdapter({
      binaryPath: process.execPath,
      startupTimeoutMs: 2000,
      spawnImpl: (() => {
        setTimeout(() => {
          fakeTrunc.stderr.write(`diag https://evil.test/?next=${fakeUrl}${padDots}`);
        }, 5);
        setTimeout(() => {
          fakeTrunc.stderr.write("\n");
        }, 20);
        setTimeout(() => {
          fakeTrunc.stderr.write("INF | https://real-after-trunc.trycloudflare.com |\n");
        }, 40);
        return fakeTrunc.proc;
      }) as unknown as typeof spawn,
    });
    const truncHandle = await adapterTrunc.start({ localPort: 4173, streamId: "s-cf-trunc" });
    expect(truncHandle.publicUrl).toBe("https://real-after-trunc.trycloudflare.com");
    await truncHandle.close();
  });

  test("Guest viewer runtime routes all fetch and EventSource calls under mounted prefix + query (and quotes shell commands)", async () => {
    const runGuestHarness = async (opts: {
      locationHref: string;
      shareUrl: string;
      admissionMode: "auto" | "manual";
      guestToken?: string;
    }) => {
      const html = renderGuestUiHtml({ shareUrl: opts.shareUrl });
      const scriptMatches = [...html.matchAll(/<script>([\s\S]*?)<\/script>/g)];
      const scriptBody = scriptMatches[0]?.[1] ?? "";
      expect(scriptBody.length).toBeGreaterThan(100);

      const makeEl = (id = "") => {
        const set = new Set<string>();
        const listeners = new Map<string, Array<(ev?: unknown) => void>>();
        return {
          id,
          className: "",
          classList: {
            add: (...cls: string[]) => cls.forEach((c) => set.add(c)),
            remove: (...cls: string[]) => cls.forEach((c) => set.delete(c)),
            toggle: (c: string, force?: boolean) => {
              if (force === undefined) set.has(c) ? set.delete(c) : set.add(c);
              else if (force) set.add(c);
              else set.delete(c);
            },
            contains: (c: string) => set.has(c),
          },
          textContent: "",
          innerHTML: "",
          value: "",
          title: "",
          disabled: false,
          dataset: {} as Record<string, string>,
          style: {} as Record<string, string>,
          src: "",
          alt: "",
          addEventListener: (type: string, fn: (ev?: unknown) => void) => {
            const arr = listeners.get(type) ?? [];
            arr.push(fn);
            listeners.set(type, arr);
          },
          querySelectorAll: () => [],
          appendChild: () => {},
          getAttribute: () => null,
        };
      };
      const elements = new Map<string, ReturnType<typeof makeEl>>();
      const getEl = (id: string) => {
        let el = elements.get(id);
        if (!el) {
          el = makeEl(id);
          elements.set(id, el);
        }
        return el;
      };

      const fetchCalls: string[] = [];
      const eventSourceUrls: string[] = [];
      const tokenVal = opts.guestToken ?? "tok-routed-1";
      let pollCount = 0;

      const fakeFetch = async (url: string) => {
        fetchCalls.push(url);
        const parsed = new URL(url, opts.locationHref);
        if (parsed.pathname.endsWith("/api/info")) {
          return {
            ok: true,
            status: 200,
            json: async () => ({
              state: "active",
              admissionMode: opts.admissionMode,
              remainingMs: 600_000,
            }),
          };
        }
        if (parsed.pathname.endsWith("/api/knock")) {
          return {
            ok: true,
            status: 201,
            json: async () => ({
              guestId: "g-route-1",
              guestToken: tokenVal,
              state: opts.admissionMode === "auto" ? "approved" : "pending",
            }),
          };
        }
        if (parsed.pathname.endsWith("/api/knock/g-route-1/status")) {
          pollCount += 1;
          return {
            ok: true,
            status: 200,
            json: async () => ({
              state: "approved",
              streamState: "active",
            }),
          };
        }
        if (parsed.pathname.endsWith("/api/stream/status")) {
          return {
            ok: true,
            status: 200,
            json: async () => ({
              state: "active",
              admissionMode: opts.admissionMode,
              remainingMs: 600_000,
              publisher: { kind: "codex" },
              title: "Routed Share",
              currentGoal: "Verify routed guest viewer",
              disclosure: { level: "activity_plus_chat" },
              allowedGuestViews: ["all", "chat_only", "activity_only"],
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

      class FakeEventSource {
        constructor(url: string) {
          eventSourceUrls.push(url);
        }
        addEventListener() {}
        close() {}
      }

      const locUrl = new URL(opts.locationHref);
      const fakeLocation = {
        href: locUrl.href,
        origin: locUrl.origin,
        pathname: locUrl.pathname,
        search: locUrl.search,
      };
      const fakeWin = {
        location: fakeLocation,
        scrollY: 0,
        innerHeight: 900,
        addEventListener: () => {},
        scrollTo: () => {},
      };
      const fakeDoc = {
        visibilityState: "visible",
        body: { dataset: { shareUrl: opts.shareUrl } },
        documentElement: { scrollHeight: 900 },
        getElementById: (id: string) => getEl(id),
        querySelectorAll: () => [],
        addEventListener: () => {},
        createElement: () => makeEl(),
      };

      const instrumented = `${scriptBody}
      return {
        sendKnock,
        updateAgentSheet,
        buildGuestAgentCopyText,
        setActiveTab: (t) => { activeTab = t; },
        getBaseUrl: () => baseUrl,
      };`;

      const api = new Function(
        "window",
        "document",
        "location",
        "navigator",
        "fetch",
        "EventSource",
        "setTimeout",
        "clearTimeout",
        "setInterval",
        "clearInterval",
        "Element",
        "HTMLDetailsElement",
        instrumented,
      )(
        fakeWin,
        fakeDoc,
        fakeLocation,
        { clipboard: { writeText: async () => {} } },
        fakeFetch,
        FakeEventSource,
        () => 1,
        () => {},
        () => 1,
        () => {},
        class {},
        class {},
      ) as {
        sendKnock: (name: string) => Promise<void>;
        updateAgentSheet: () => void;
        buildGuestAgentCopyText: () => string;
        setActiveTab: (t: string) => void;
        getBaseUrl: () => string;
      };

      await new Promise((r) => setTimeout(r, 20));
      return { api, fetchCalls, eventSourceUrls, getEl, getPollCount: () => pollCount };
    };

    // Case 1: Mounted at https://proxy.example.test/prefix?route=blue (auto admission)
    const autoRun = await runGuestHarness({
      locationHref: "https://proxy.example.test/prefix?route=blue",
      shareUrl: "https://proxy.example.test/prefix?route=blue",
      admissionMode: "auto",
      guestToken: "tok-routed-1",
    });
    expect(autoRun.fetchCalls).toContain("https://proxy.example.test/prefix/api/info?route=blue");
    expect(autoRun.fetchCalls).toContain("https://proxy.example.test/prefix/api/knock?route=blue");
    expect(autoRun.fetchCalls).toContain("https://proxy.example.test/prefix/api/stream/status?route=blue");
    expect(autoRun.fetchCalls).toContain(
      "https://proxy.example.test/prefix/api/stream/events?route=blue&afterSeq=0&limit=500",
    );
    expect(autoRun.eventSourceUrls).toEqual([
      "https://proxy.example.test/prefix/api/stream/sse?route=blue&token=tok-routed-1",
    ]);

    // Case 2: Mounted at /prefix/live?route=blue&token=stale&afterSeq=99 (manual knock -> approval poll -> live)
    // Verifies /live leaf stripping AND endpoint query param precedence over colliding base routing params!
    const manualRun = await runGuestHarness({
      locationHref: "https://proxy.example.test/prefix/live?route=blue&token=stale&afterSeq=99",
      shareUrl: "https://demo.example.test/share?route=blue&region=jp",
      admissionMode: "manual",
      guestToken: "tok'special&1",
    });
    await manualRun.api.sendKnock("Alice");
    await new Promise((r) => setTimeout(r, 20));
    expect(manualRun.fetchCalls).toContain(
      "https://proxy.example.test/prefix/api/knock?route=blue&token=stale&afterSeq=99",
    );
    expect(manualRun.fetchCalls).toContain(
      "https://proxy.example.test/prefix/api/knock/g-route-1/status?route=blue&token=stale&afterSeq=99",
    );
    expect(manualRun.fetchCalls).toContain(
      "https://proxy.example.test/prefix/api/stream/events?route=blue&token=stale&afterSeq=0&limit=500",
    );
    expect(manualRun.eventSourceUrls).toEqual([
      "https://proxy.example.test/prefix/api/stream/sse?route=blue&token=tok%27special%261",
    ]);

    // Case 3: Generated shell commands in Guest UI POSIX single-quote multi-param URLs and tokens.
    expect(manualRun.api.buildGuestAgentCopyText()).toBe(
      "bun run src/cli.ts mcp 'https://demo.example.test/share?route=blue&region=jp'",
    );
    manualRun.api.setActiveTab("claude");
    manualRun.api.updateAgentSheet();
    expect(manualRun.getEl("mcp-cmd-text").textContent).toBe(
      "claude mcp add peekfeed -- bun run src/cli.ts mcp 'https://demo.example.test/share?route=blue&region=jp' --token 'tok'\\''special&1'",
    );
    manualRun.api.setActiveTab("codex");
    manualRun.api.updateAgentSheet();
    expect(manualRun.getEl("mcp-cmd-text").textContent).toBe(
      "codex mcp add peekfeed -- bun run src/cli.ts mcp 'https://demo.example.test/share?route=blue&region=jp' --token 'tok'\\''special&1'",
    );
    manualRun.api.setActiveTab("cli");
    manualRun.api.updateAgentSheet();
    expect(manualRun.getEl("mcp-cmd-text").textContent).toBe(
      "bun run src/cli.ts watch 'https://demo.example.test/share?route=blue&region=jp' --json",
    );
  });

  test("URL normalization preserves trailing slashes in query parameter values across url.ts, command.ts, http.ts, mcp/server.ts, discord.ts, and ui.ts", async () => {
    const querySlashUrl = "https://demo.example.test?route=team/";
    const prefixedQuerySlashUrl = "https://demo.example.test/prefix/?route=team/";

    // 1. normalizeBaseUrl & appendUrlPath
    expect(normalizeBaseUrl(querySlashUrl)).toBe("https://demo.example.test?route=team/");
    expect(normalizeBaseUrl(prefixedQuerySlashUrl)).toBe("https://demo.example.test/prefix/?route=team/");
    expect(normalizeBaseUrl("https://demo.example.test/prefix///")).toBe("https://demo.example.test/prefix///");
    expect(appendUrlPath(querySlashUrl, "/context.md")).toBe("https://demo.example.test/context.md?route=team/");
    expect(appendUrlPath(prefixedQuerySlashUrl, "/context.md")).toBe(
      "https://demo.example.test/prefix/context.md?route=team/",
    );

    // 2. CommandTunnelAdapter
    const fakeCmd = createControlledFakeChild({ exitOnTermDelayMs: 5 });
    const cmdAdapter = new CommandTunnelAdapter({
      commandTemplate: "synthetic-tunnel --port {port}",
      startupTimeoutMs: 2000,
      spawnImpl: (() => {
        setTimeout(() => fakeCmd.stdout.write(`Ready at ${querySlashUrl}\n`), 5);
        return fakeCmd.proc;
      }) as unknown as typeof spawn,
    });
    const cmdHandle = await cmdAdapter.start({ localPort: 4173, streamId: "s-qslash" });
    const canonicalQuerySlashUrl = "https://demo.example.test/?route=team/";
    expect(cmdHandle.publicUrl).toBe(canonicalQuerySlashUrl);
    await cmdHandle.close();

    // 3. PeekfeedSidecarServer (constructor & setPublicBaseUrl)
    const session = new SharedStreamSession({
      id: "s-http-qslash",
      title: "Query slash test",
      admissionMode: "auto",
      disclosure: { level: "all" },
    });
    const sidecar = new PeekfeedSidecarServer({
      session,
      port: 0,
      hostToken: "test-host-token-qslash",
      publicBaseUrl: prefixedQuerySlashUrl,
    });
    expect(sidecar.shareUrl).toBe("https://demo.example.test/prefix/?route=team/");
    sidecar.setPublicBaseUrl(querySlashUrl);
    expect(sidecar.shareUrl).toBe(canonicalQuerySlashUrl);

    // 4. RemoteHttpStreamClient (src/mcp/server.ts)
    const requestedUrls: string[] = [];
    const origFetch = globalThis.fetch;
    globalThis.fetch = (async (input: RequestInfo | URL) => {
      requestedUrls.push(String(input));
      return new Response(
        JSON.stringify({
          streamId: "s-http-qslash",
          publisher: { kind: "custom" },
          state: "active",
          admissionMode: "auto",
          disclosure: {
            level: "activity_plus_chat",
            includeRawStdout: false,
            includeRawFileContent: false,
            includeSubagentLogs: false,
            attachmentPolicy: "summary_only",
            redactPii: true,
          },
          allowedGuestViews: ["all"],
          createdAt: Date.now() - 1000,
          expiresAt: Date.now() + 60_000,
          remainingMs: 60_000,
          viewerCount: 1,
          pendingKnockCount: 0,
          activeFiles: [],
          subagents: [],
          latestSeq: 0,
        }),
        { status: 200, headers: { "Content-Type": "application/json" } },
      );
    }) as typeof fetch;
    try {
      const client = new RemoteHttpStreamClient(querySlashUrl, "tok-qslash");
      await client.getStatus();
      expect(requestedUrls).toEqual(["https://demo.example.test/api/stream/status?route=team/"]);
    } finally {
      globalThis.fetch = origFetch;
    }

    // 5. Discord message & Guest UI baseUrl normalization
    const discordAuto = formatDiscordShareMessage({
      shareUrl: querySlashUrl,
      admissionMode: "auto",
      state: "active",
    });
    expect(discordAuto).toContain("https://demo.example.test/?route=team/");
    expect(discordAuto).toContain("https://demo.example.test/context.md?route=team/");

    const discordManualMulti = formatDiscordShareMessage({
      shareUrl: "https://demo.example.test/share?route=blue&region=jp",
      admissionMode: "manual",
      state: "active",
    });
    expect(discordManualMulti).toContain(
      "`bun run src/cli.ts mcp 'https://demo.example.test/share?route=blue&region=jp'`",
    );

    // 6. quotePosixShellArg
    expect(quotePosixShellArg("https://demo.example.test/share?route=blue&region=jp")).toBe(
      "'https://demo.example.test/share?route=blue&region=jp'",
    );
    expect(quotePosixShellArg("https://demo.example.test/share?team=o'reilly&route=blue")).toBe(
      "'https://demo.example.test/share?team=o'\\''reilly&route=blue'",
    );
  });

  test("buildGuestRuntimeUrl preserves page origin on //-prefixed paths and preserves /team/live and /team/guest mounts", () => {
    const evalGuestApiUrl = (opts: {
      locationHref: string;
      shareUrl: string;
      pagePath?: string;
      endpointPath: string;
      extraQuery?: string;
    }): string => {
      const html = renderGuestUiHtml({ shareUrl: opts.shareUrl, pagePath: opts.pagePath });
      const scriptBody = html.match(/<script>([\s\S]*?)<\/script>/)?.[1] ?? "";
      const startIdx = scriptBody.indexOf("function getAdvertisedMountPath(");
      const endIdx = scriptBody.indexOf("function isCrossShellSafeArg(");
      expect(startIdx).toBeGreaterThan(-1);
      expect(endIdx).toBeGreaterThan(startIdx);
      const helperBlock = scriptBody.slice(startIdx, endIdx);

      const locUrl = new URL(opts.locationHref);
      const fakeLocation = {
        href: locUrl.href,
        origin: locUrl.origin,
        pathname: locUrl.pathname,
        search: locUrl.search,
      };
      const fakeDoc = {
        body: {
          dataset: {
            shareUrl: opts.shareUrl,
            ...(opts.pagePath ? { pagePath: opts.pagePath } : {}),
          },
        },
      };
      const fn = new Function(
        "window",
        "location",
        "document",
        `const baseUrl = "${opts.shareUrl.replace(/\\/g, "\\\\").replace(/"/g, '\\"')}";
        ${helperBlock}
        return buildGuestRuntimeUrl;`,
      )({ location: fakeLocation }, fakeLocation, fakeDoc) as (
        endpointPath: string,
        extraParams?: Record<string, string | undefined>,
      ) => string;
      const extraParams: Record<string, string> | undefined = opts.extraQuery
        ? Object.fromEntries(new URLSearchParams(opts.extraQuery).entries())
        : undefined;
      return fn(opts.endpointPath, extraParams);
    };

    // Finding 1: //-prefixed paths must NEVER become protocol-relative cross-origin URLs.
    const protoRelInfo = evalGuestApiUrl({
      locationHref: "https://proxy.example.test//attacker.test/guest?route=blue",
      shareUrl: "https://proxy.example.test",
      endpointPath: "/api/info",
    });
    expect(protoRelInfo).toBe("https://proxy.example.test//attacker.test/api/info?route=blue");
    expect(new URL(protoRelInfo, "https://proxy.example.test//attacker.test/guest").origin).toBe(
      "https://proxy.example.test",
    );

    const protoRelSse = evalGuestApiUrl({
      locationHref: "https://proxy.example.test//attacker.test",
      shareUrl: "https://proxy.example.test//attacker.test",
      endpointPath: "/api/stream/sse",
      extraQuery: "token=synthetic-guest-tok",
    });
    expect(protoRelSse).toBe(
      "https://proxy.example.test//attacker.test/api/stream/sse?token=synthetic-guest-tok",
    );
    expect(new URL(protoRelSse, "https://proxy.example.test//attacker.test").origin).toBe(
      "https://proxy.example.test",
    );

    // Finding 2: Tunnels mounted at /team/live and /team/guest keep their mount segment,
    // while stripping only an appended viewer leaf (/guest or /live).
    expect(
      evalGuestApiUrl({
        locationHref: "https://proxy.example.test/team/live",
        shareUrl: "https://proxy.example.test/team/live",
        endpointPath: "/api/info",
      }),
    ).toBe("https://proxy.example.test/team/live/api/info");

    expect(
      evalGuestApiUrl({
        locationHref: "https://proxy.example.test/team/live/guest",
        shareUrl: "https://proxy.example.test/team/live",
        endpointPath: "/api/info",
      }),
    ).toBe("https://proxy.example.test/team/live/api/info");

    expect(
      evalGuestApiUrl({
        locationHref: "https://proxy.example.test/team/live/live",
        shareUrl: "https://proxy.example.test/team/live",
        endpointPath: "/api/info",
      }),
    ).toBe("https://proxy.example.test/team/live/api/info");

    expect(
      evalGuestApiUrl({
        locationHref: "https://proxy.example.test/team/guest",
        shareUrl: "https://proxy.example.test/team/guest",
        endpointPath: "/api/info",
      }),
    ).toBe("https://proxy.example.test/team/guest/api/info");

    expect(
      evalGuestApiUrl({
        locationHref: "https://proxy.example.test/team/guest/guest",
        shareUrl: "https://proxy.example.test/team/guest",
        endpointPath: "/api/info",
      }),
    ).toBe("https://proxy.example.test/team/guest/api/info");

    expect(
      evalGuestApiUrl({
        locationHref: "https://proxy.example.test/team/guest/live",
        shareUrl: "https://proxy.example.test/team/guest",
        endpointPath: "/api/info",
      }),
    ).toBe("https://proxy.example.test/team/guest/api/info");

    // Also verify server-injected pagePath (from http.ts) works even when shareUrl is loopback.
    expect(
      evalGuestApiUrl({
        locationHref: "https://proxy.example.test/team/guest",
        shareUrl: "http://127.0.0.1:4173",
        pagePath: "/",
        endpointPath: "/api/info",
      }),
    ).toBe("https://proxy.example.test/team/guest/api/info");

    expect(
      evalGuestApiUrl({
        locationHref: "https://proxy.example.test/team/guest/guest",
        shareUrl: "http://127.0.0.1:4173",
        pagePath: "/guest",
        endpointPath: "/api/info",
      }),
    ).toBe("https://proxy.example.test/team/guest/api/info");
  });

  test("Cloudflare URL detection rejects trycloudflare URLs inside diagnostic URL parens/brackets while accepting standalone framing", async () => {
    // Finding 4: embedded inside outer diagnostic URL path/query with (, [, {, or quotes.
    expect(
      extractTryCloudflareUrl("https://diag.example/check?ref=(https://fake.trycloudflare.com)"),
    ).toBeUndefined();
    expect(
      extractTryCloudflareUrl("https://diag.example/check?ref=[https://fake.trycloudflare.com]"),
    ).toBeUndefined();
    expect(
      extractTryCloudflareUrl("https://diag.example/check?ref={https://fake.trycloudflare.com}"),
    ).toBeUndefined();
    expect(
      extractTryCloudflareUrl("http://diag.example/path/(https://fake.trycloudflare.com)"),
    ).toBeUndefined();
    expect(
      extractTryCloudflareUrl(
        "https://diag.example/check?ref=(https://fake.trycloudflare.com)\nINF | https://real-diag-ok.trycloudflare.com |",
      ),
    ).toBe("https://real-diag-ok.trycloudflare.com");
    expect(
      extractTryCloudflareUrl(
        '{"diag":"https://diag.example/check?ref=(https://fake.trycloudflare.com)","url":"https://real-json-ok.trycloudflare.com"}',
      ),
    ).toBe("https://real-json-ok.trycloudflare.com");
    // Standalone log framing remains accepted.
    expect(extractTryCloudflareUrl("Tunnel ready (https://standalone-paren.trycloudflare.com)")).toBe(
      "https://standalone-paren.trycloudflare.com",
    );

    // Streaming regression: diagnostic URL with embedded (https://fake.trycloudflare.com) followed by real URL,
    // plus a >4000-char diagnostic URL split across chunk truncation boundaries.
    const fakeStream = createControlledFakeChild({ exitOnTermDelayMs: 5 });
    const adapter = new CloudflareTunnelAdapter({
      binaryPath: process.execPath,
      startupTimeoutMs: 2000,
      spawnImpl: (() => {
        setTimeout(() => {
          fakeStream.stderr.write(
            "WRN probe https://diag.example/check?ref=(https://fake.trycloudflare.com)\n",
          );
          fakeStream.stderr.write(`WRN long https://diag.example/${"a".repeat(4100)}?ref=(`);
        }, 5);
        setTimeout(() => {
          fakeStream.stderr.write("https://fake-long.trycloudflare.com)\n");
        }, 20);
        setTimeout(() => {
          fakeStream.stderr.write("INF |  https://real-stream-ok.trycloudflare.com  |\n");
        }, 35);
        return fakeStream.proc;
      }) as unknown as typeof spawn,
    });
    const handle = await adapter.start({ localPort: 4173, streamId: "s-cf-diag-paren" });
    expect(handle.publicUrl).toBe("https://real-stream-ok.trycloudflare.com");
    await handle.close();
  });

  test("CommandTunnelAdapter decodes multi-byte UTF-8 URLs split mid-character across Buffer chunks without U+FFFD", async () => {
    // Finding 5: split a 3-byte UTF-8 Japanese character and 4-byte emoji across Buffer chunks.
    const expectedUrl = new URL("https://utf8.example.test/ライブ/🚀?tag=共有").toString();

    // Case A: newline-delimited split mid-UTF-8 byte sequence.
    const fullLineBuf = Buffer.from("Forwarding https://utf8.example.test/ライブ/🚀?tag=共有\n", "utf8");
    const firstNonAscii = fullLineBuf.indexOf(0xe3); // start of 'ラ' (0xe3 0x83 0xa9)
    expect(firstNonAscii).toBeGreaterThan(0);
    const chunk1 = fullLineBuf.subarray(0, firstNonAscii + 1); // split after 1st byte of 3-byte char
    const chunk2 = fullLineBuf.subarray(firstNonAscii + 1);

    const fakeNl = createControlledFakeChild({ exitOnTermDelayMs: 5 });
    const adapterNl = new CommandTunnelAdapter({
      commandTemplate: "synthetic-tunnel --port {port}",
      startupTimeoutMs: 2000,
      spawnImpl: (() => {
        setTimeout(() => fakeNl.stdout.write(chunk1), 5);
        setTimeout(() => fakeNl.stdout.write(chunk2), 20);
        return fakeNl.proc;
      }) as unknown as typeof spawn,
    });
    const handleNl = await adapterNl.start({ localPort: 4173, streamId: "s-utf8-nl" });
    expect(handleNl.publicUrl).toBe(expectedUrl);
    expect(handleNl.publicUrl).not.toContain("%EF%BF%BD");
    expect(handleNl.publicUrl).not.toContain("\uFFFD");
    await handleNl.close();

    // Case B: EOF-terminated stream split mid-4-byte emoji (🚀 = f0 9f 9a 80).
    const eofBuf = Buffer.from("https://utf8.example.test/ライブ/🚀?tag=共有", "utf8");
    const emojiStart = eofBuf.indexOf(Buffer.from("🚀", "utf8"));
    expect(emojiStart).toBeGreaterThan(0);
    const eofChunk1 = eofBuf.subarray(0, emojiStart + 2); // split halfway through 4-byte emoji
    const eofChunk2 = eofBuf.subarray(emojiStart + 2);

    const fakeEof = createControlledFakeChild({ exitOnTermDelayMs: 5 });
    const adapterEof = new CommandTunnelAdapter({
      commandTemplate: "synthetic-tunnel --port {port}",
      startupTimeoutMs: 2000,
      spawnImpl: (() => {
        setTimeout(() => fakeEof.stdout.write(eofChunk1), 5);
        setTimeout(() => {
          fakeEof.stdout.write(eofChunk2);
          fakeEof.stdout.end();
        }, 20);
        return fakeEof.proc;
      }) as unknown as typeof spawn,
    });
    const handleEof = await adapterEof.start({ localPort: 4173, streamId: "s-utf8-eof" });
    expect(handleEof.publicUrl).toBe(expectedUrl);
    expect(handleEof.publicUrl).not.toContain("%EF%BF%BD");
    expect(handleEof.publicUrl).not.toContain("\uFFFD");
    await handleEof.close();
  });

  test("CloudflareTunnelAdapter decodes multi-byte UTF-8 delimiters split across pipe chunks consistently with single-buffer delivery", async () => {
    const expectedUrl = "https://nbsp-utf8-1.trycloudflare.com";
    const fullPayload = Buffer.from(`INF | ${expectedUrl}\u00a0`, "utf8");
    const nbspIndex = fullPayload.indexOf(Buffer.from([0xc2, 0xa0]));
    expect(nbspIndex).toBeGreaterThan(0);

    // Case A: single Buffer containing URL followed by U+00A0 (0xc2 0xa0) on an open stream.
    const fakeSingle = createControlledFakeChild({ exitOnTermDelayMs: 5 });
    const adapterSingle = new CloudflareTunnelAdapter({
      binaryPath: process.execPath,
      startupTimeoutMs: 500,
      spawnImpl: (() => {
        setTimeout(() => fakeSingle.stderr.write(fullPayload), 5);
        return fakeSingle.proc;
      }) as unknown as typeof spawn,
    });
    const handleSingle = await adapterSingle.start({ localPort: 4173, streamId: "s-cf-utf8-single" });
    expect(handleSingle.publicUrl).toBe(expectedUrl);
    await handleSingle.close();

    // Case B: exact same payload split mid-UTF-8 sequence (0xc2 in chunk 1, 0xa0 in chunk 2)
    // on an open stream (no trailing newline or EOF), while stdout holds an unrelated partial byte.
    const chunk1 = fullPayload.subarray(0, nbspIndex + 1); // ends with 0xc2
    const chunk2 = fullPayload.subarray(nbspIndex + 1); // starts with 0xa0
    expect(chunk1[chunk1.length - 1]).toBe(0xc2);
    expect(chunk2[0]).toBe(0xa0);

    const fakeSplit = createControlledFakeChild({ exitOnTermDelayMs: 5 });
    const adapterSplit = new CloudflareTunnelAdapter({
      binaryPath: process.execPath,
      startupTimeoutMs: 500,
      spawnImpl: (() => {
        setTimeout(() => {
          fakeSplit.stdout.write(Buffer.from([0xe3]));
          fakeSplit.stderr.write(chunk1);
        }, 5);
        setTimeout(() => {
          fakeSplit.stderr.write(chunk2);
        }, 20);
        return fakeSplit.proc;
      }) as unknown as typeof spawn,
    });
    const handleSplit = await adapterSplit.start({ localPort: 4173, streamId: "s-cf-utf8-split" });
    expect(handleSplit.publicUrl).toBe(expectedUrl);
    expect(handleSplit.publicUrl).toBe(handleSingle.publicUrl);
    await handleSplit.close();

    // Case C: U+00A0 split across chunks on the left boundary as well as the right boundary.
    const wrappedPayload = Buffer.from(`prefix\u00a0${expectedUrl}\u00a0`, "utf8");
    const firstNbsp = wrappedPayload.indexOf(Buffer.from([0xc2, 0xa0]));
    const secondNbsp = wrappedPayload.indexOf(Buffer.from([0xc2, 0xa0]), firstNbsp + 2);
    expect(firstNbsp).toBeGreaterThan(0);
    expect(secondNbsp).toBeGreaterThan(firstNbsp);

    const fakeWrapped = createControlledFakeChild({ exitOnTermDelayMs: 5 });
    const adapterWrapped = new CloudflareTunnelAdapter({
      binaryPath: process.execPath,
      startupTimeoutMs: 500,
      spawnImpl: (() => {
        setTimeout(() => fakeWrapped.stderr.write(wrappedPayload.subarray(0, firstNbsp + 1)), 5);
        setTimeout(
          () => fakeWrapped.stderr.write(wrappedPayload.subarray(firstNbsp + 1, secondNbsp + 1)),
          15,
        );
        setTimeout(() => fakeWrapped.stderr.write(wrappedPayload.subarray(secondNbsp + 1)), 25);
        return fakeWrapped.proc;
      }) as unknown as typeof spawn,
    });
    const handleWrapped = await adapterWrapped.start({
      localPort: 4173,
      streamId: "s-cf-utf8-wrapped",
    });
    expect(handleWrapped.publicUrl).toBe(expectedUrl);
    await handleWrapped.close();

    // Case D: truncated/invalid trailing UTF-8 byte at EOF is flushed via decoder.end() before
    // finalizing pendingUrl, so single-buffer and split-buffer reject consistently.
    const malformedPayload = Buffer.concat([
      Buffer.from(`INF | ${expectedUrl}`, "utf8"),
      Buffer.from([0xc2]),
    ]);
    for (const [label, chunks] of [
      ["single-eof-malformed", [malformedPayload]],
      [
        "split-eof-malformed",
        [malformedPayload.subarray(0, malformedPayload.length - 1), malformedPayload.subarray(-1)],
      ],
    ] as const) {
      const fakeMalformed = createControlledFakeChild({ exitOnTermDelayMs: 5 });
      const adapterMalformed = new CloudflareTunnelAdapter({
        binaryPath: process.execPath,
        startupTimeoutMs: 120,
        spawnImpl: (() => {
          let delay = 5;
          for (const part of chunks) {
            setTimeout(() => fakeMalformed.stderr.write(part), delay);
            delay += 10;
          }
          setTimeout(() => fakeMalformed.stderr.end(), delay);
          return fakeMalformed.proc;
        }) as unknown as typeof spawn,
      });
      await expect(
        adapterMalformed.start({ localPort: 4173, streamId: `s-cf-${label}` }),
      ).rejects.toThrow(/Timed out/);
    }
  });

  posixTest(
    "CLI share --workspace <dir> --json reports the exact published hostMetaPath inside <dir>",
    async () => {
      const repoRoot = resolve(import.meta.dir, "..");
      const cliPath = resolve(repoRoot, "src", "cli.ts");
      const tempRoot = mkdtempSync(join(tmpdir(), "peekfeed-cli-hostmeta-"));
      const fakeHome = join(tempRoot, "home");
      const fakeWorkspace = join(tempRoot, "target-workspace");
      const invokeCwd = join(tempRoot, "invoke-cwd");
      mkdirSync(fakeHome, { recursive: true });
      mkdirSync(fakeWorkspace, { recursive: true, mode: 0o755 });
      mkdirSync(invokeCwd, { recursive: true, mode: 0o755 });

      const expectedHostMetaPath = join(fakeWorkspace, ".peekfeed", "host.json");
      const cleanEnv: Record<string, string> = {
        HOME: fakeHome,
        TMPDIR: tmpdir(),
        PATH: process.env.PATH ?? "/usr/local/bin:/usr/bin:/bin",
      };

      const proc = realSpawn(
        process.execPath,
        [
          "run",
          cliPath,
          "share",
          "--demo",
          "--no-tui",
          "--json",
          "--workspace",
          fakeWorkspace,
        ],
        {
          cwd: invokeCwd,
          env: cleanEnv,
          stdio: ["ignore", "pipe", "pipe"],
        },
      );

      try {
        const firstLine = await new Promise<string>((resolveLine, rejectLine) => {
          let buf = "";
          let errBuf = "";
          const timer = setTimeout(() => {
            rejectLine(new Error(`CLI timed out. stdout=${buf} stderr=${errBuf}`));
          }, 10_000);
          proc.stdout?.on("data", (chunk: Buffer) => {
            buf += chunk.toString("utf8");
            const nl = buf.indexOf("\n");
            if (nl !== -1) {
              clearTimeout(timer);
              resolveLine(buf.slice(0, nl));
            }
          });
          proc.stderr?.on("data", (chunk: Buffer) => {
            errBuf += chunk.toString("utf8");
          });
          proc.once("exit", (code) => {
            clearTimeout(timer);
            rejectLine(new Error(`CLI exited early (${code}). stdout=${buf} stderr=${errBuf}`));
          });
        });

        const payload = JSON.parse(firstLine) as {
          hostMetaPath: string;
          localUrl: string;
          shareUrl: string;
        };
        expect(payload.hostMetaPath).toBe(expectedHostMetaPath);
        expect(existsSync(payload.hostMetaPath)).toBe(true);
        expect(existsSync(join(invokeCwd, ".peekfeed", "host.json"))).toBe(false);
        const written = JSON.parse(readFileSync(payload.hostMetaPath, "utf8")) as {
          localUrl: string;
          shareUrl: string;
        };
        expect(written.localUrl).toBe(payload.localUrl);
        expect(written.shareUrl).toBe(payload.shareUrl);
      } finally {
        proc.kill("SIGTERM");
        await new Promise<void>((resolveExit) => {
          if (proc.exitCode !== null || proc.signalCode !== null) {
            resolveExit();
            return;
          }
          const killTimer = setTimeout(() => {
            try {
              proc.kill("SIGKILL");
            } catch {
              // ignore
            }
            resolveExit();
          }, 2000);
          proc.once("exit", () => {
            clearTimeout(killTimer);
            resolveExit();
          });
        });
        rmSync(tempRoot, { recursive: true, force: true });
      }
    },
  );

  test("POSIX CommandTunnelAdapter fails closed without signalling -pgid after leader exit (descendant survival, delayed retry) while clean ESRCH resolves", async () => {
    const makeErrno = (code: string, msg: string) => {
      const err = new Error(msg) as NodeJS.ErrnoException;
      err.code = code;
      return err;
    };

    // Case A: Leader exits while descendant is alive (probe 0 succeeds -> groupGone stays false).
    // Descendant later exits and OS could recycle PGID 9101 before delayed close():
    // close() and any retry MUST fail closed without sending SIGTERM/SIGKILL to -9101.
    const signalsA: Array<{ pgid: number; sig: NodeJS.Signals | 0 }> = [];
    const fakeA = createControlledFakeChild({ pid: 9101 });
    const adapterA = new CommandTunnelAdapter({
      commandTemplate: "synthetic-tunnel --port {port}",
      startupTimeoutMs: 2000,
      spawnImpl: (() => {
        queueMicrotask(() => fakeA.stdout.write("https://pgid-reuse-a.example.test\n"));
        return fakeA.proc;
      }) as unknown as typeof spawn,
      terminateOptions: {
        isWindows: false,
        termGraceMs: 50,
        killWaitMs: 50,
        processKill: (pgid, sig) => {
          signalsA.push({ pgid, sig });
          // Probe at leader exit sees descendant alive (does not throw).
        },
      },
    });
    const handleA = await adapterA.start({ localPort: 4173, streamId: "s-pgid-a" });
    fakeA.emitExit(0, null);
    expect(signalsA).toEqual([{ pgid: -9101, sig: 0 }]);

    await expect(handleA.close()).rejects.toThrow(/group leader already exited on POSIX.*reused PGID/i);
    await expect(handleA.close()).rejects.toThrow(/group leader already exited on POSIX.*reused PGID/i);
    // Only non-destructive signal-0 existence probes may be issued; zero destructive signals!
    expect(signalsA.every((s) => s.pgid === -9101 && s.sig === 0)).toBe(true);
    expect(signalsA.length).toBe(3);

    // Case B: Leader stays alive through SIGTERM (holding PGID), SIGKILL kills leader while
    // a stubborn descendant keeps the group alive until timeout -> first close() sends SIGTERM +
    // SIGKILL and rejects. On delayed retry, leader has already exited and group was NOT confirmed
    // gone -> retry MUST fail closed without re-signalling -9102.
    const signalsB: Array<{ pgid: number; sig: NodeJS.Signals | 0 }> = [];
    const fakeB = createControlledFakeChild({ pid: 9102 });
    const adapterB = new CommandTunnelAdapter({
      commandTemplate: "synthetic-tunnel --port {port}",
      startupTimeoutMs: 2000,
      spawnImpl: (() => {
        queueMicrotask(() => fakeB.stdout.write("https://pgid-reuse-b.example.test\n"));
        return fakeB.proc;
      }) as unknown as typeof spawn,
      terminateOptions: {
        isWindows: false,
        termGraceMs: 30,
        killWaitMs: 30,
        processKill: (pgid, sig) => {
          signalsB.push({ pgid, sig });
          if (sig === "SIGKILL") {
            // Leader dies on SIGKILL while a stubborn descendant keeps the group alive.
            fakeB.emitExit(null, "SIGKILL");
          }
        },
      },
    });
    const handleB = await adapterB.start({ localPort: 4173, streamId: "s-pgid-b" });
    await expect(handleB.close()).rejects.toThrow(/Failed to terminate tunnel process group/);
    const signalCountAfterFirstClose = signalsB.length;
    expect(signalsB.some((s) => s.sig === "SIGTERM")).toBe(true);
    expect(signalsB.some((s) => s.sig === "SIGKILL")).toBe(true);
    expect(fakeB.hasExited()).toBe(true);

    // Delayed retry must fail closed with only a non-destructive signal-0 probe and zero destructive signals.
    await expect(handleB.close()).rejects.toThrow(/group leader already exited on POSIX.*reused PGID/i);
    expect(signalsB.slice(signalCountAfterFirstClose)).toEqual([{ pgid: -9102, sig: 0 }]);

    // Case C: Leader exits and exit probe gets ESRCH (group already completely gone) ->
    // close() resolves cleanly without signalling -9103.
    const signalsC: Array<{ pgid: number; sig: NodeJS.Signals | 0 }> = [];
    const fakeC = createControlledFakeChild({ pid: 9103 });
    const adapterC = new CommandTunnelAdapter({
      commandTemplate: "synthetic-tunnel --port {port}",
      startupTimeoutMs: 2000,
      spawnImpl: (() => {
        queueMicrotask(() => fakeC.stdout.write("https://pgid-gone-c.example.test\n"));
        return fakeC.proc;
      }) as unknown as typeof spawn,
      terminateOptions: {
        isWindows: false,
        termGraceMs: 50,
        killWaitMs: 50,
        processKill: (pgid, sig) => {
          signalsC.push({ pgid, sig });
          throw makeErrno("ESRCH", "No such process");
        },
      },
    });
    const handleC = await adapterC.start({ localPort: 4173, streamId: "s-pgid-c" });
    fakeC.emitExit(0, null);
    expect(signalsC).toEqual([{ pgid: -9103, sig: 0 }]);
    await handleC.close();
    expect(signalsC).toEqual([{ pgid: -9103, sig: 0 }]);

    // Case D (ownership loss DURING the SIGTERM grace period, group NOT confirmed gone):
    // Leader dies on SIGTERM while a descendant survives the exit probe (groupGone stays false).
    // Even though the group still looks alive, PGID ownership is lost: terminate() MUST NOT
    // escalate to SIGKILL on -9104 and MUST fail closed.
    const signalsD: Array<{ pgid: number; sig: NodeJS.Signals | 0 }> = [];
    const fakeD = createControlledFakeChild({ pid: 9104 });
    const adapterD = new CommandTunnelAdapter({
      commandTemplate: "synthetic-tunnel --port {port}",
      startupTimeoutMs: 2000,
      spawnImpl: (() => {
        queueMicrotask(() => fakeD.stdout.write("https://pgid-grace-loss-d.example.test\n"));
        return fakeD.proc;
      }) as unknown as typeof spawn,
      terminateOptions: {
        isWindows: false,
        termGraceMs: 60,
        killWaitMs: 50,
        processKill: (pgid, sig) => {
          signalsD.push({ pgid, sig });
          if (sig === "SIGTERM") {
            // Leader exits mid-grace while exit probe still sees a descendant alive.
            setTimeout(() => fakeD.emitExit(null, "SIGTERM"), 10);
          }
        },
      },
    });
    const handleD = await adapterD.start({ localPort: 4173, streamId: "s-pgid-d" });
    await expect(handleD.close()).rejects.toThrow(/group leader exited during teardown on POSIX.*SIGKILL.*reused PGID/i);
    expect(signalsD.some((s) => s.sig === "SIGTERM")).toBe(true);
    expect(signalsD.some((s) => s.sig === "SIGKILL")).toBe(false);

    // Case E (ownership loss DURING the SIGTERM grace period, group CONFIRMED gone at leader exit):
    // Leader exits during grace and exit probe gets ESRCH (groupGone = true). Even if the OS
    // immediately reassigns PGID 9105 before the next poll, terminate() consults groupKnownGone()
    // and succeeds cleanly without sending SIGKILL.
    const signalsE: Array<{ pgid: number; sig: NodeJS.Signals | 0 }> = [];
    const fakeE = createControlledFakeChild({ pid: 9105 });
    let exitProbeDone = false;
    const adapterE = new CommandTunnelAdapter({
      commandTemplate: "synthetic-tunnel --port {port}",
      startupTimeoutMs: 2000,
      spawnImpl: (() => {
        queueMicrotask(() => fakeE.stdout.write("https://pgid-grace-gone-e.example.test\n"));
        return fakeE.proc;
      }) as unknown as typeof spawn,
      terminateOptions: {
        isWindows: false,
        termGraceMs: 80,
        killWaitMs: 50,
        processKill: (pgid, sig) => {
          signalsE.push({ pgid, sig });
          if (sig === "SIGTERM") {
            setTimeout(() => {
              fakeE.emitExit(null, "SIGTERM");
            }, 10);
            return;
          }
          if (sig === 0 && fakeE.hasExited() && !exitProbeDone) {
            // Exit listener's synchronous probe confirms group is gone (ESRCH).
            exitProbeDone = true;
            throw makeErrno("ESRCH", "No such process");
          }
          // Before exit (or after PGID reassignment): signal 0 does not throw.
        },
      },
    });
    const handleE = await adapterE.start({ localPort: 4173, streamId: "s-pgid-e" });
    await handleE.close();
    expect(signalsE.some((s) => s.sig === "SIGTERM")).toBe(true);
    expect(signalsE.some((s) => s.sig === "SIGKILL")).toBe(false);
  });

  test("POSIX CommandTunnelAdapter teardown retry probes signal 0 and succeeds on ESRCH once descendants exit while refusing destructive signals on EPERM", async () => {
    const makeErrno = (code: string, msg: string) => {
      const err = new Error(msg) as NodeJS.ErrnoException;
      err.code = code;
      return err;
    };

    // Case 1: Leader exits while descendant is still alive at the instant of the exit callback
    // (groupKnownGone stays false). First close() sees group still present and fails closed.
    // Descendant then exits before retry -> retry probes signal 0, gets ESRCH, and resolves cleanly
    // without ever sending SIGTERM or SIGKILL.
    const signals1: Array<{ pgid: number; sig: NodeJS.Signals | 0 }> = [];
    let descendantsAlive1 = true;
    const fake1 = createControlledFakeChild({ pid: 9201 });
    const adapter1 = new CommandTunnelAdapter({
      commandTemplate: "synthetic-tunnel --port {port}",
      startupTimeoutMs: 2000,
      spawnImpl: (() => {
        queueMicrotask(() => fake1.stdout.write("https://pgid-retry-esrch-1.example.test\n"));
        return fake1.proc;
      }) as unknown as typeof spawn,
      terminateOptions: {
        isWindows: false,
        termGraceMs: 40,
        killWaitMs: 40,
        processKill: (pgid, sig) => {
          signals1.push({ pgid, sig });
          if (!descendantsAlive1) {
            throw makeErrno("ESRCH", "No such process");
          }
        },
      },
    });
    const handle1 = await adapter1.start({ localPort: 4173, streamId: "s-retry-esrch-1" });
    fake1.emitExit(0, null);
    expect(signals1).toEqual([{ pgid: -9201, sig: 0 }]);

    await expect(handle1.close()).rejects.toThrow(/group leader already exited on POSIX.*reused PGID/i);
    expect(signals1).toEqual([
      { pgid: -9201, sig: 0 },
      { pgid: -9201, sig: 0 },
    ]);

    // Descendant finishes before the retry.
    descendantsAlive1 = false;
    await handle1.close();
    expect(signals1).toEqual([
      { pgid: -9201, sig: 0 },
      { pgid: -9201, sig: 0 },
      { pgid: -9201, sig: 0 },
    ]);
    // Subsequent idempotent close() resolves from cached promise without probing again.
    await handle1.close();
    expect(signals1.length).toBe(3);

    // Case 2: Leader dies on SIGKILL during first close() while a stubborn descendant survives
    // past killWaitMs -> first close() rejects. Before retry, the descendant finishes -> retry
    // probes signal 0, observes ESRCH, sends ZERO further destructive signals, and resolves.
    const signals2: Array<{ pgid: number; sig: NodeJS.Signals | 0 }> = [];
    let descendantsAlive2 = true;
    const fake2 = createControlledFakeChild({ pid: 9202 });
    const adapter2 = new CommandTunnelAdapter({
      commandTemplate: "synthetic-tunnel --port {port}",
      startupTimeoutMs: 2000,
      spawnImpl: (() => {
        queueMicrotask(() => fake2.stdout.write("https://pgid-retry-esrch-2.example.test\n"));
        return fake2.proc;
      }) as unknown as typeof spawn,
      terminateOptions: {
        isWindows: false,
        termGraceMs: 30,
        killWaitMs: 30,
        processKill: (pgid, sig) => {
          signals2.push({ pgid, sig });
          if (sig === "SIGKILL") {
            fake2.emitExit(null, "SIGKILL");
            return;
          }
          if (!descendantsAlive2) {
            throw makeErrno("ESRCH", "No such process");
          }
        },
      },
    });
    const handle2 = await adapter2.start({ localPort: 4173, streamId: "s-retry-esrch-2" });
    await expect(handle2.close()).rejects.toThrow(/Failed to terminate tunnel process group/);
    const countAfterFirst2 = signals2.length;

    descendantsAlive2 = false;
    await handle2.close();
    expect(signals2.slice(countAfterFirst2)).toEqual([{ pgid: -9202, sig: 0 }]);

    // Case 3: Ownership uncertain on retry (signal-0 probe gets EPERM) -> MUST fail closed
    // without issuing any destructive signal.
    const signals3: Array<{ pgid: number; sig: NodeJS.Signals | 0 }> = [];
    const fake3 = createControlledFakeChild({ pid: 9203 });
    const adapter3 = new CommandTunnelAdapter({
      commandTemplate: "synthetic-tunnel --port {port}",
      startupTimeoutMs: 2000,
      spawnImpl: (() => {
        queueMicrotask(() => fake3.stdout.write("https://pgid-retry-eperm-3.example.test\n"));
        return fake3.proc;
      }) as unknown as typeof spawn,
      terminateOptions: {
        isWindows: false,
        termGraceMs: 30,
        killWaitMs: 30,
        processKill: (pgid, sig) => {
          signals3.push({ pgid, sig });
          throw makeErrno("EPERM", "Operation not permitted");
        },
      },
    });
    const handle3 = await adapter3.start({ localPort: 4173, streamId: "s-retry-eperm-3" });
    fake3.emitExit(0, null);
    await expect(handle3.close()).rejects.toThrow(/group leader already exited on POSIX.*reused PGID/i);
    expect(signals3).toEqual([
      { pgid: -9203, sig: 0 },
      { pgid: -9203, sig: 0 },
    ]);
  });

  posixTest(
    "POSIX CommandTunnelAdapter supervisor traps SIGTERM to pin PGID through SIGKILL for stubborn descendants",
    async () => {
      const dir = mkdtempSync(join(tmpdir(), "peekfeed-sup-stubborn-"));
      const stubbornPidFile = join(dir, "stubborn.pid");
      let stubbornPid = 0;
      try {
        const adapter = new CommandTunnelAdapter({
          commandTemplate: `(trap '' TERM; exec sleep 30) & echo $! > '${stubbornPidFile}'; echo https://supervisor-stubborn.example.test; wait`,
          startupTimeoutMs: 5000,
          terminateOptions: {
            termGraceMs: 120,
            killWaitMs: 1000,
          },
        });
        const handle = await adapter.start({ localPort: 4173, streamId: "s-sup-stubborn" });
        expect(handle.publicUrl).toBe("https://supervisor-stubborn.example.test");

        stubbornPid = Number.parseInt(readFileSync(stubbornPidFile, "utf8").trim(), 10);
        expect(pidAlive(stubbornPid)).toBe(true);

        // Supervisor ignores/traps SIGTERM so PGID stays pinned until SIGKILL kills both atomically.
        await handle.close();
        expect(pidAlive(stubbornPid)).toBe(false);
      } finally {
        if (stubbornPid && pidAlive(stubbornPid)) {
          try {
            process.kill(stubbornPid, "SIGKILL");
          } catch {
            // ignore
          }
        }
        rmSync(dir, { recursive: true, force: true });
      }
    },
  );

  posixTest(
    "POSIX CommandTunnelAdapter supervisor keeps PGID owned even after wrapper and worker exit before close()",
    async () => {
      const dir = mkdtempSync(join(tmpdir(), "peekfeed-sup-"));
      const wrapperPidFile = join(dir, "wrapper.pid");
      const childPidFile = join(dir, "child.pid");
      try {
        const adapter = new CommandTunnelAdapter({
          commandTemplate: `sleep 0.05 & echo $! > '${childPidFile}'; echo $$ > '${wrapperPidFile}'; echo https://supervisor-held.example.test`,
          startupTimeoutMs: 5000,
        });
        const handle = await adapter.start({ localPort: 4173, streamId: "s-sup" });
        expect(handle.publicUrl).toBe("https://supervisor-held.example.test");

        const wrapperPid = Number.parseInt(readFileSync(wrapperPidFile, "utf8").trim(), 10);
        const childPid = Number.parseInt(readFileSync(childPidFile, "utf8").trim(), 10);

        const deadline = Date.now() + 3000;
        while ((pidAlive(wrapperPid) || pidAlive(childPid)) && Date.now() < deadline) {
          await new Promise((r) => setTimeout(r, 20));
        }
        expect(pidAlive(wrapperPid)).toBe(false);
        expect(pidAlive(childPid)).toBe(false);

        // Even after both user wrapper and worker have exited, owned supervisor keeps PGID pinned so close() succeeds cleanly.
        await handle.close();
      } finally {
        rmSync(dir, { recursive: true, force: true });
      }
    },
  );

  posixTest(
    "Aborting CommandTunnelAdapter.start() and CloudflareTunnelAdapter.start() terminates spawned processes before rejecting",
    async () => {
      const dir = mkdtempSync(join(tmpdir(), "peekfeed-abort-start-"));
      const childPidFile = join(dir, "cmd-child.pid");
      const readyFile = join(dir, "cmd-ready");
      const cfScript = join(dir, "fake-cf.sh");
      const cfPidFile = join(dir, "cf.pid");
      const cfReadyFile = join(dir, "cf-ready");
      let cmdChildPid = 0;
      let cfPid = 0;

      try {
        // 1. Pre-aborted signal never spawns.
        let spawnCalls = 0;
        const preAborted = new AbortController();
        preAborted.abort(new Error("pre-aborted"));
        const preCmdAdapter = new CommandTunnelAdapter({
          commandTemplate: "synthetic-tunnel --port {port}",
          spawnImpl: (() => {
            spawnCalls += 1;
            throw new Error("should not spawn");
          }) as unknown as typeof spawn,
        });
        await expect(
          preCmdAdapter.start({ localPort: 4173, streamId: "s-pre", signal: preAborted.signal }),
        ).rejects.toThrow(/pre-aborted/);
        const preCfAdapter = new CloudflareTunnelAdapter({
          binaryPath: process.execPath,
          spawnImpl: (() => {
            spawnCalls += 1;
            throw new Error("should not spawn");
          }) as unknown as typeof spawn,
        });
        await expect(
          preCfAdapter.start({ localPort: 4173, streamId: "s-pre-cf", signal: preAborted.signal }),
        ).rejects.toThrow(/pre-aborted/);
        expect(spawnCalls).toBe(0);

        // 2. Real CommandTunnelAdapter aborted mid-startup before any URL arrives.
        const cmdAbort = new AbortController();
        const cmdAdapter = new CommandTunnelAdapter({
          commandTemplate: `sleep 30 & echo $! > '${childPidFile}'; touch '${readyFile}'; wait`,
          startupTimeoutMs: 10_000,
        });
        const cmdStartPromise = cmdAdapter.start({
          localPort: 4173,
          streamId: "s-abort-cmd",
          signal: cmdAbort.signal,
        });

        const cmdDeadline = Date.now() + 3000;
        while (!existsSync(readyFile) && Date.now() < cmdDeadline) {
          await new Promise((r) => setTimeout(r, 20));
        }
        expect(existsSync(readyFile)).toBe(true);
        cmdChildPid = Number.parseInt(readFileSync(childPidFile, "utf8").trim(), 10);
        expect(pidAlive(cmdChildPid)).toBe(true);

        cmdAbort.abort(new Error("startup cancelled"));
        await expect(cmdStartPromise).rejects.toThrow(/startup cancelled/);
        // Must already be terminated when start() rejects.
        expect(pidAlive(cmdChildPid)).toBe(false);

        // 3. Real CloudflareTunnelAdapter aborted mid-startup before any URL arrives.
        writeFileSync(
          cfScript,
          `#!/bin/sh\necho $$ > '${cfPidFile}'\ntouch '${cfReadyFile}'\nexec sleep 30\n`,
          "utf8",
        );
        chmodSync(cfScript, 0o755);

        const cfAbort = new AbortController();
        const cfAdapter = new CloudflareTunnelAdapter({
          binaryPath: cfScript,
          startupTimeoutMs: 10_000,
        });
        const cfStartPromise = cfAdapter.start({
          localPort: 4173,
          streamId: "s-abort-cf",
          signal: cfAbort.signal,
        });

        const cfDeadline = Date.now() + 3000;
        while (!existsSync(cfReadyFile) && Date.now() < cfDeadline) {
          await new Promise((r) => setTimeout(r, 20));
        }
        expect(existsSync(cfReadyFile)).toBe(true);
        cfPid = Number.parseInt(readFileSync(cfPidFile, "utf8").trim(), 10);
        expect(pidAlive(cfPid)).toBe(true);

        cfAbort.abort(new Error("cf startup cancelled"));
        await expect(cfStartPromise).rejects.toThrow(/cf startup cancelled/);
        expect(pidAlive(cfPid)).toBe(false);
      } finally {
        if (cmdChildPid && pidAlive(cmdChildPid)) {
          try {
            process.kill(cmdChildPid, "SIGKILL");
          } catch {
            // ignore
          }
        }
        if (cfPid && pidAlive(cfPid)) {
          try {
            process.kill(cfPid, "SIGKILL");
          } catch {
            // ignore
          }
        }
        rmSync(dir, { recursive: true, force: true });
      }
    },
  );

  posixTest(
    "CLI share interrupted by SIGINT during command-tunnel startup cleanly terminates detached tunnel process group",
    async () => {
      const repoRoot = resolve(import.meta.dir, "..");
      const cliPath = resolve(repoRoot, "src", "cli.ts");
      const tempRoot = mkdtempSync(join(tmpdir(), "peekfeed-cli-sigint-start-"));
      const fakeHome = join(tempRoot, "home");
      const fakeWorkspace = join(tempRoot, "workspace");
      const wrapperPidFile = join(tempRoot, "wrapper.pid");
      const childPidFile = join(tempRoot, "child.pid");
      const readyFile = join(tempRoot, "ready");
      mkdirSync(fakeHome, { recursive: true });
      mkdirSync(fakeWorkspace, { recursive: true, mode: 0o755 });

      let wrapperPid = 0;
      let childPid = 0;
      const cleanEnv: Record<string, string> = {
        HOME: fakeHome,
        TMPDIR: tmpdir(),
        PATH: process.env.PATH ?? "/usr/local/bin:/usr/bin:/bin",
      };

      const tunnelCmd = `sleep 30 & echo $! > '${childPidFile}'; echo $$ > '${wrapperPidFile}'; touch '${readyFile}'; wait`;
      const proc = realSpawn(
        process.execPath,
        [
          "run",
          cliPath,
          "share",
          "--demo",
          "--no-tui",
          "--workspace",
          fakeWorkspace,
          "--tunnel-cmd",
          tunnelCmd,
        ],
        {
          cwd: fakeWorkspace,
          env: cleanEnv,
          stdio: ["ignore", "pipe", "pipe"],
        },
      );

      let stderr = "";
      proc.stderr?.on("data", (chunk: Buffer) => {
        stderr += chunk.toString("utf8");
      });

      try {
        // Wait until the detached tunnel command is actively running (before any URL is ever printed).
        const readyDeadline = Date.now() + 10_000;
        while (!existsSync(readyFile) && Date.now() < readyDeadline) {
          if (proc.exitCode !== null || proc.signalCode !== null) {
            throw new Error(`CLI exited before tunnel started (code=${proc.exitCode}, stderr=${stderr})`);
          }
          await new Promise((r) => setTimeout(r, 25));
        }
        expect(existsSync(readyFile)).toBe(true);

        wrapperPid = Number.parseInt(readFileSync(wrapperPidFile, "utf8").trim(), 10);
        childPid = Number.parseInt(readFileSync(childPidFile, "utf8").trim(), 10);
        expect(pidAlive(wrapperPid)).toBe(true);
        expect(pidAlive(childPid)).toBe(true);

        // Interrupt CLI with SIGINT while still awaiting the first tunnel URL.
        proc.kill("SIGINT");

        const exitCode = await new Promise<number | null>((resolveExit, rejectExit) => {
          if (proc.exitCode !== null || proc.signalCode !== null) {
            resolveExit(proc.exitCode);
            return;
          }
          const timer = setTimeout(() => {
            rejectExit(new Error(`CLI did not exit after SIGINT. stderr=${stderr}`));
          }, 8000);
          proc.once("exit", (code) => {
            clearTimeout(timer);
            resolveExit(code);
          });
        });

        expect(exitCode).toBe(0);
        // Detached tunnel wrapper AND its grandchild must already be terminated (never orphaned).
        expect(pidAlive(wrapperPid)).toBe(false);
        expect(pidAlive(childPid)).toBe(false);
      } finally {
        if (proc.exitCode === null && proc.signalCode === null) {
          try {
            proc.kill("SIGKILL");
          } catch {
            // ignore
          }
        }
        for (const pid of [wrapperPid, childPid]) {
          if (pid && pidAlive(pid)) {
            try {
              process.kill(pid, "SIGKILL");
            } catch {
              // ignore
            }
          }
        }
        rmSync(tempRoot, { recursive: true, force: true });
      }
    },
  );

  posixTest(
    "publishHostMetadata cleanup propagates real filesystem errors so cleanupShareResources retains and retries it",
    async () => {
      if ((process.getuid?.() ?? 1) === 0) {
        // Root bypasses directory write-bit EACCES checks.
        return;
      }
      const tempRoot = mkdtempSync(join(tmpdir(), "peekfeed-hostmeta-retry-"));
      const peekfeedDir = join(tempRoot, ".peekfeed");
      const session = new SharedStreamSession({
        id: "s-hostmeta-retry",
        title: "Host metadata retry test",
        admissionMode: "auto",
        disclosure: { level: "all" },
      });
      const guestSidecar = new PeekfeedSidecarServer({
        session,
        port: 0,
        hostToken: "synthetic-hostmeta-retry-token",
        listenerMode: "guest_only",
      });
      const hostServer = new PeekfeedSidecarServer({
        session,
        port: 0,
        hostToken: "synthetic-hostmeta-retry-token",
        listenerMode: "combined",
        guestSidecar,
      });

      try {
        const guestStarted = await guestSidecar.start();
        const hostStarted = await hostServer.start();

        const realCleanup = publishHostMetadata(
          {
            localUrl: hostStarted.localUrl,
            hostToken: hostServer.hostToken,
            ingestUrl: `${hostStarted.localUrl}/api/host/ingest`,
            t3IngestUrl: `${hostStarted.localUrl}/api/host/ingest/t3`,
            shareUrl: guestStarted.localUrl,
            startedAt: Date.now(),
          },
          tempRoot,
        );
        expect(existsSync(realCleanup.hostMetaPath)).toBe(true);

        let removeHostMetadata: (() => void) | undefined = realCleanup;
        let successCalls = 0;
        const failures: string[] = [];

        const shutdown = createShutdownHandler({
          cleanup: () =>
            cleanupShareResources({
              getRemoveHostMetadata: () => removeHostMetadata,
              clearRemoveHostMetadata: () => {
                removeHostMetadata = undefined;
              },
              stopSidecars: () => {
                guestSidecar.stopAndTerminate("stream_stopped");
                hostServer.stopAndTerminate("stream_stopped");
              },
              getAdapterStops: () => [],
              setAdapterStops: () => {},
              getTransportHandle: () => undefined,
              clearTransportHandle: () => {},
              closeGuestSidecar: () => guestSidecar.close(),
              closeHostServer: () => hostServer.close(),
            }),
          onSuccess: () => {
            successCalls += 1;
          },
          onFailure: (err) => {
            failures.push(err.message);
          },
        });

        // Remove write permission on `.peekfeed` (0500): lstat/read still verify ownership,
        // while unlinkSync(host.json) fails with a real kernel EACCES.
        chmodSync(peekfeedDir, 0o500);

        await expect(shutdown()).rejects.toThrow(/EACCES|permission denied|without strict 0700 permissions/i);
        expect(successCalls).toBe(0);
        expect(failures).toHaveLength(1);
        // Callback MUST be retained and host.json is still on disk.
        expect(removeHostMetadata).toBe(realCleanup);
        expect(existsSync(realCleanup.hostMetaPath)).toBe(true);
        // Both HTTP listeners MUST still have been closed despite host-meta cleanup error.
        await expect(fetch(`${guestStarted.localUrl}/api/info`)).rejects.toThrow();
        await expect(fetch(`${hostStarted.localUrl}/api/info`)).rejects.toThrow();

        // Restore write permission and retry shutdown -> cleanup succeeds and deletes host.json.
        chmodSync(peekfeedDir, 0o700);
        await shutdown();
        expect(successCalls).toBe(1);
        expect(removeHostMetadata).toBeUndefined();
        expect(existsSync(realCleanup.hostMetaPath)).toBe(false);

        // Verified disappearance (ENOENT) succeeds cleanly without throwing.
        expect(() => realCleanup()).not.toThrow();

        // Verified replacement (different inode / different hostToken) succeeds cleanly and preserves replacement.
        const wsReplace = join(tempRoot, "ws-replace");
        mkdirSync(wsReplace, { recursive: true, mode: 0o755 });
        const firstCleanup = publishHostMetadata(
          {
            localUrl: "http://127.0.0.1:41001",
            hostToken: "synthetic-token-first",
            ingestUrl: "http://127.0.0.1:41001/api/host/ingest",
            t3IngestUrl: "http://127.0.0.1:41001/api/host/ingest/t3",
            shareUrl: "http://127.0.0.1:41002",
            startedAt: Date.now(),
          },
          wsReplace,
        );
        const secondCleanup = publishHostMetadata(
          {
            localUrl: "http://127.0.0.1:41003",
            hostToken: "synthetic-token-second",
            ingestUrl: "http://127.0.0.1:41003/api/host/ingest",
            t3IngestUrl: "http://127.0.0.1:41003/api/host/ingest/t3",
            shareUrl: "http://127.0.0.1:41004",
            startedAt: Date.now(),
          },
          wsReplace,
        );
        expect(() => firstCleanup()).not.toThrow();
        expect(existsSync(secondCleanup.hostMetaPath)).toBe(true);
        expect(JSON.parse(readFileSync(secondCleanup.hostMetaPath, "utf8")).hostToken).toBe(
          "synthetic-token-second",
        );
        secondCleanup();
        expect(existsSync(secondCleanup.hostMetaPath)).toBe(false);
      } finally {
        try {
          chmodSync(peekfeedDir, 0o700);
        } catch {
          // ignore
        }
        await guestSidecar.close().catch(() => {});
        await hostServer.close().catch(() => {});
        rmSync(tempRoot, { recursive: true, force: true });
      }
    },
  );

  test("failed startup teardown retains retry cleanup handle for second shutdown and emits no unhandled rejection", async () => {
    const makeErrno = (code: string, msg: string) => {
      const err = new Error(msg) as NodeJS.ErrnoException;
      err.code = code;
      return err;
    };

    // Part 1: Abort during CommandTunnelAdapter.start() fails first teardown (EPERM),
    // retains retry handle across shutdown attempts, and second shutdown genuinely retries and succeeds.
    const unhandled: unknown[] = [];
    const onUnhandled = (reason: unknown) => {
      unhandled.push(reason);
    };
    process.on("unhandledRejection", onUnhandled);

    const session = new SharedStreamSession({
      id: "s-startup-retry",
      title: "Startup teardown retry test",
      admissionMode: "auto",
      disclosure: { level: "all" },
    });
    const guestSidecar = new PeekfeedSidecarServer({
      session,
      port: 0,
      hostToken: "synthetic-startup-retry-token",
      listenerMode: "guest_only",
    });
    const hostServer = new PeekfeedSidecarServer({
      session,
      port: 0,
      hostToken: "synthetic-startup-retry-token",
      listenerMode: "combined",
      guestSidecar,
    });

    try {
      const guestStarted = await guestSidecar.start();
      await hostServer.start();

      let termAttempts = 0;
      const fake = createControlledFakeChild({ pid: 9401 });
      const adapter = new CommandTunnelAdapter({
        commandTemplate: "synthetic-tunnel --port {port}",
        startupTimeoutMs: 5000,
        spawnImpl: (() => fake.proc) as unknown as typeof spawn,
        terminateOptions: {
          isWindows: false,
          termGraceMs: 40,
          killWaitMs: 40,
          processKill: (_pgid, sig) => {
            if (sig === "SIGTERM") {
              termAttempts += 1;
              if (termAttempts === 1) {
                throw makeErrno("EPERM", "Operation not permitted on first startup abort");
              }
              fake.emitExit(null, "SIGTERM");
              return;
            }
            if (sig === 0 && fake.hasExited()) {
              throw makeErrno("ESRCH", "No such process");
            }
          },
        },
      });

      const tracker = createTransportStartupTracker();
      let successCalls = 0;
      const failures: string[] = [];

      const shutdown = createShutdownHandler({
        beforeCleanup: () => {
          tracker.abortStartup(new Error("Share shutdown requested"));
        },
        cleanup: () =>
          cleanupShareResources({
            abortStartup: () => tracker.abortStartup(new Error("Share startup interrupted")),
            waitForPendingTransport: () => tracker.waitForPendingStart(),
            getPendingTransportCleanup: () => tracker.getPendingTransportCleanup(),
            clearPendingTransportCleanup: () => tracker.clearPendingTransportCleanup(),
            getRemoveHostMetadata: () => undefined,
            clearRemoveHostMetadata: () => {},
            stopSidecars: () => {
              guestSidecar.stopAndTerminate("stream_stopped");
              hostServer.stopAndTerminate("stream_stopped");
            },
            getAdapterStops: () => [],
            setAdapterStops: () => {},
            getTransportHandle: () => tracker.getTransportHandle(),
            clearTransportHandle: () => tracker.clearTransportHandle(),
            closeGuestSidecar: () => guestSidecar.close(),
            closeHostServer: () => hostServer.close(),
          }),
        onSuccess: () => {
          successCalls += 1;
        },
        onFailure: (err) => {
          failures.push(err.message);
        },
      });

      const startOutcome = tracker
        .start((signal, onSpawnedCleanup) =>
          adapter.start({
            localPort: guestStarted.port,
            streamId: session.id,
            expectedLocalPort: guestStarted.port,
            signal,
            onSpawnedCleanup,
          }),
        )
        .then(
          () => null,
          (err) => (err instanceof Error ? err : new Error(String(err))),
        );

      // First shutdown aborts startup; teardown fails with EPERM -> MUST reject, NOT call onSuccess,
      // and MUST retain the callable retry handle!
      await expect(shutdown()).rejects.toThrow(/Operation not permitted on first startup abort/);
      const startErr = await startOutcome;
      expect(startErr).toBeInstanceOf(Error);
      expect(startErr!.message).toMatch(/Operation not permitted on first startup abort/);
      expect(termAttempts).toBe(1);
      expect(successCalls).toBe(0);
      expect(failures).toHaveLength(1);
      expect(fake.hasExited()).toBe(false);
      expect(tracker.getPendingTransportCleanup()).toBeDefined();

      // Second shutdown genuinely retries the retained cleanup handle, terminates the process, and succeeds!
      await shutdown();
      expect(termAttempts).toBe(2);
      expect(fake.hasExited()).toBe(true);
      expect(successCalls).toBe(1);
      expect(tracker.getPendingTransportCleanup()).toBeUndefined();

      // Part 2: Failed startup teardown with NO concurrent shutdown must NOT emit unhandledRejection,
      // and must still retain a working retry handle on the tracker.
      let cfKillAttempts = 0;
      const fakeCf = createControlledFakeChild({
        pid: 9402,
        exitOnTermDelayMs: null,
        exitOnKillDelayMs: null,
        onKill: (sig) => {
          cfKillAttempts += 1;
          if (cfKillAttempts === 1) {
            return false;
          }
          fakeCf.emitExit(null, sig);
          return true;
        },
      });
      const cfAdapter = new CloudflareTunnelAdapter({
        binaryPath: process.execPath,
        startupTimeoutMs: 30,
        spawnImpl: (() => fakeCf.proc) as unknown as typeof spawn,
        terminateOptions: { termGraceMs: 30, killGraceMs: 30 },
      });
      const tracker2 = createTransportStartupTracker();
      await expect(
        tracker2.start((signal, onSpawnedCleanup) =>
          cfAdapter.start({
            localPort: 4173,
            streamId: "s-cf-retry",
            signal,
            onSpawnedCleanup,
          }),
        ),
      ).rejects.toThrow(/Failed to send SIGTERM/);
      // Flush microtasks/timers to surface any unhandled rejection.
      await new Promise((r) => setTimeout(r, 20));
      expect(unhandled).toEqual([]);
      expect(fakeCf.hasExited()).toBe(false);
      expect(tracker2.getPendingTransportCleanup()).toBeDefined();

      // Retrying via cleanupShareResources terminates fakeCf cleanly.
      await cleanupShareResources({
        waitForPendingTransport: () => tracker2.waitForPendingStart(),
        getPendingTransportCleanup: () => tracker2.getPendingTransportCleanup(),
        clearPendingTransportCleanup: () => tracker2.clearPendingTransportCleanup(),
        getRemoveHostMetadata: () => undefined,
        clearRemoveHostMetadata: () => {},
        stopSidecars: () => {},
        getAdapterStops: () => [],
        setAdapterStops: () => {},
        getTransportHandle: () => tracker2.getTransportHandle(),
        clearTransportHandle: () => tracker2.clearTransportHandle(),
        closeGuestSidecar: async () => {},
        closeHostServer: async () => {},
      });
      expect(cfKillAttempts).toBe(2);
      expect(fakeCf.hasExited()).toBe(true);
      expect(tracker2.getPendingTransportCleanup()).toBeUndefined();
      expect(unhandled).toEqual([]);
    } finally {
      process.off("unhandledRejection", onUnhandled);
      await guestSidecar.close().catch(() => {});
      await hostServer.close().catch(() => {});
    }
  });

  test("PeekfeedLauncherServer.close() immediately cuts off active share A guests and aborts pending replacement tunnel B in parallel", async () => {
    const tempDir = mkdtempSync(join(tmpdir(), "peekfeed-launcher-abort-b-"));
    try {
      let startCall = 0;
      let latestStreamId = "";
      let shareATransportClosed = false;
      let shareBSignal: AbortSignal | undefined;
      let shareBEntered!: () => void;
      const shareBEnteredPromise = new Promise<void>((r) => {
        shareBEntered = r;
      });
      let shareBAborted!: () => void;
      const shareBAbortedPromise = new Promise<void>((r) => {
        shareBAborted = r;
      });
      let releaseShareBAbortCleanup!: () => void;

      const launcher = new PeekfeedLauncherServer({
        workspaceDir: tempDir,
        port: 0,
        disableControlFile: true,
        consentConfigDir: join(tempDir, "consent"),
        renderHtml: () => "<html></html>",
        tunnelFactory: async ({ streamId, signal }) => {
          startCall += 1;
          latestStreamId = streamId;
          if (startCall === 1) {
            return {
              mode: "local_tunnel",
              publicUrl: "https://share-a.example.test",
              close: async () => {
                shareATransportClosed = true;
              },
            };
          }
          shareBSignal = signal;
          shareBEntered();
          // Replacement B stays pending until aborted via shutdown signal, then holds cleanup on a gate.
          await new Promise<void>((_resolve, reject) => {
            const onAbort = () => {
              shareBAborted();
              new Promise<void>((r) => {
                releaseShareBAbortCleanup = r;
              }).then(() => reject(new Error("replacement B aborted")));
            };
            if (signal?.aborted) {
              onAbort();
              return;
            }
            signal?.addEventListener("abort", onAbort, { once: true });
          });
          throw new Error("unreachable");
        },
        publicInfoFetcher: async () =>
          new Response(JSON.stringify({ streamId: latestStreamId }), { status: 200 }),
      });

      const started = await launcher.start();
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

      const startOnline = (clientRequestId: string, admissionMode: "auto" | "manual" = "auto") =>
        fetch(`${origin}/api/launcher/start`, {
          method: "POST",
          headers: {
            Origin: origin,
            Authorization: `Bearer ${sessionBearer}`,
            "Content-Type": "application/json",
            "Sec-Fetch-Site": "same-origin",
          },
          body: JSON.stringify({
            clientRequestId,
            target: { kind: "demo" },
            admissionMode,
            online: true,
          }),
        });

      // Start active share A and connect a real guest SSE stream to share A.
      const resA = await startOnline("cccccccc-1111-4111-8111-111111111111", "auto");
      expect(resA.status).toBe(200);
      const shareA = (await resA.json()) as { shareId: string; localUrl: string };
      expect((await fetch(`${shareA.localUrl}/api/info`)).status).toBe(200);

      const joinRes = await fetch(`${shareA.localUrl}/api/knock`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ guestName: "SyntheticGuest" }),
      });
      expect(joinRes.status).toBe(201);
      const { guestToken } = (await joinRes.json()) as { guestToken: string };
      expect(typeof guestToken).toBe("string");

      const sseRes = await fetch(
        `${shareA.localUrl}/api/stream/sse?token=${encodeURIComponent(guestToken)}`,
      );
      expect(sseRes.status).toBe(200);
      const reader = sseRes.body!.getReader();
      let sseEnded = false;
      const drainSse = (async () => {
        try {
          while (true) {
            const { done } = await reader.read();
            if (done) break;
          }
        } catch {
          // Stream closed / aborted by server shutdown.
        } finally {
          sseEnded = true;
        }
      })();

      // Kick off replacement B -> blocks inside tunnelFactory waiting for AbortSignal.
      const reqB = startOnline("cccccccc-2222-4222-8222-222222222222", "auto").catch(() => null);
      await shareBEnteredPromise;
      expect(shareBSignal).toBeDefined();
      expect(shareBSignal?.aborted).toBe(false);

      // Now close the picker while guest is active on A and B is still pending!
      let closeSettled = false;
      const closePromise = launcher.close().then(() => {
        closeSettled = true;
      });

      // Replacement B's AbortSignal must fire immediately.
      await shareBAbortedPromise;
      expect(shareBSignal?.aborted).toBe(true);

      // EVEN BEFORE B's abort cleanup completes, active share A MUST already be cut off!
      const deadline = Date.now() + 2000;
      while ((!sseEnded || !shareATransportClosed) && Date.now() < deadline) {
        await new Promise((r) => setTimeout(r, 15));
      }
      expect(sseEnded).toBe(true);
      expect(shareATransportClosed).toBe(true);
      await expect(fetch(`${shareA.localUrl}/api/info`)).rejects.toThrow();
      // close() still waits for B's abort cleanup to finish.
      expect(closeSettled).toBe(false);

      // Finish B's abort cleanup -> close() resolves cleanly.
      releaseShareBAbortCleanup();
      await closePromise;
      await reqB;
      await drainSse;
      expect(closeSettled).toBe(true);
    } finally {
      rmSync(tempDir, { recursive: true, force: true });
    }
  });

  posixTest(
    "PeekfeedLauncherServer.close() aborts built-in CloudflareTunnelAdapter startup immediately without waiting for timeout",
    async () => {
      const tempDir = mkdtempSync(join(tmpdir(), "peekfeed-launcher-cf-abort-"));
      const fakeCf = join(tempDir, "fake-cloudflared.sh");
      const cfPidFile = join(tempDir, "cf.pid");
      const cfReadyFile = join(tempDir, "cf-ready");
      let cfPid = 0;

      try {
        writeFileSync(
          fakeCf,
          `#!/bin/sh\necho $$ > '${cfPidFile}'\ntouch '${cfReadyFile}'\nexec sleep 30\n`,
          "utf8",
        );
        chmodSync(fakeCf, 0o755);

        const launcher = new PeekfeedLauncherServer({
          workspaceDir: tempDir,
          port: 0,
          disableControlFile: true,
          consentConfigDir: join(tempDir, "consent"),
          tunnelBinaryPath: fakeCf,
          renderHtml: () => "<html></html>",
        });

        const started = await launcher.start();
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

        // Start a local active share A first.
        const resA = await fetch(`${origin}/api/launcher/start`, {
          method: "POST",
          headers: {
            Origin: origin,
            Authorization: `Bearer ${sessionBearer}`,
            "Content-Type": "application/json",
            "Sec-Fetch-Site": "same-origin",
          },
          body: JSON.stringify({
            clientRequestId: "dddddddd-1111-4111-8111-111111111111",
            target: { kind: "demo" },
            online: false,
          }),
        });
        expect(resA.status).toBe(200);
        const shareA = (await resA.json()) as { localUrl: string };

        // Start online replacement B using built-in CloudflareTunnelAdapter (hangs sleeping).
        const reqB = fetch(`${origin}/api/launcher/start`, {
          method: "POST",
          headers: {
            Origin: origin,
            Authorization: `Bearer ${sessionBearer}`,
            "Content-Type": "application/json",
            "Sec-Fetch-Site": "same-origin",
          },
          body: JSON.stringify({
            clientRequestId: "dddddddd-2222-4222-8222-222222222222",
            target: { kind: "demo" },
            online: true,
          }),
        }).catch(() => null);

        const readyDeadline = Date.now() + 5000;
        while (!existsSync(cfReadyFile) && Date.now() < readyDeadline) {
          await new Promise((r) => setTimeout(r, 20));
        }
        expect(existsSync(cfReadyFile)).toBe(true);
        cfPid = Number.parseInt(readFileSync(cfPidFile, "utf8").trim(), 10);
        expect(pidAlive(cfPid)).toBe(true);

        const closeStart = Date.now();
        await launcher.close();
        const elapsed = Date.now() - closeStart;
        await reqB;

        // Must abort and finish well below Cloudflare's 20s startup timeout, terminating both A and fakeCf.
        expect(elapsed).toBeLessThan(5000);
        expect(pidAlive(cfPid)).toBe(false);
        await expect(fetch(`${shareA.localUrl}/api/info`)).rejects.toThrow();
      } finally {
        if (cfPid && pidAlive(cfPid)) {
          try {
            process.kill(cfPid, "SIGKILL");
          } catch {
            // ignore
          }
        }
        rmSync(tempDir, { recursive: true, force: true });
      }
    },
  );

  posixTest(
    "publishHostMetadata serializes concurrent cross-process publication and cleanup so A cannot delete B's host.json",
    async () => {
      const tempRoot = mkdtempSync(join(tmpdir(), "peekfeed-hostmeta-lock-"));
      const repoRoot = resolve(import.meta.dir, "..");
      const hostMetaModulePath = resolve(repoRoot, "src", "server", "host-meta.ts");
      const sleepBuf = new Int32Array(new SharedArrayBuffer(4));
      const contendedMarkerPath = join(tempRoot, "b-observed-lock");
      const errorMarkerPath = join(tempRoot, "b-error");

      try {
        let childB: ReturnType<typeof realSpawn> | undefined;
        let childBStderr = "";
        let hostJsonTokenDuringHook = "";
        let bObservedHeldLock = false;
        let bErroredDuringHook = false;

        const cleanupA = publishHostMetadata(
          {
            localUrl: "http://127.0.0.1:43001",
            hostToken: "synthetic-token-process-A",
            ingestUrl: "http://127.0.0.1:43001/api/host/ingest",
            t3IngestUrl: "http://127.0.0.1:43001/api/host/ingest/t3",
            shareUrl: "http://127.0.0.1:43002",
            startedAt: Date.now(),
          },
          tempRoot,
          {
            onBeforeCleanupUnlink: () => {
              // While process A holds `.peekfeed/host.json.lock` right between token verification
              // and unlinkSync, launch a real child process B that publishes newer host metadata
              // and deterministically signals when it observes A's held lock.
              const script = `
                import { existsSync, writeFileSync } from "node:fs";
                import { publishHostMetadata } from ${JSON.stringify(hostMetaModulePath)};
                try {
                  publishHostMetadata({
                    localUrl: "http://127.0.0.1:43003",
                    hostToken: "synthetic-token-process-B",
                    ingestUrl: "http://127.0.0.1:43003/api/host/ingest",
                    t3IngestUrl: "http://127.0.0.1:43003/api/host/ingest/t3",
                    shareUrl: "http://127.0.0.1:43004",
                    startedAt: Date.now(),
                  }, ${JSON.stringify(tempRoot)}, {
                    onLockContended: () => {
                      if (!existsSync(${JSON.stringify(contendedMarkerPath)})) {
                        writeFileSync(${JSON.stringify(contendedMarkerPath)}, "contended\\n");
                      }
                    },
                  });
                } catch (err) {
                  writeFileSync(${JSON.stringify(errorMarkerPath)}, String(err));
                  throw err;
                }
              `;
              childB = realSpawn(process.execPath, ["-e", script], {
                cwd: repoRoot,
                stdio: ["ignore", "pipe", "pipe"],
              });
              childB.stderr?.on("data", (d: Buffer) => {
                childBStderr += d.toString("utf8");
              });
              // Synchronize deterministically on process B observing A's held lock before A unlinks.
              const waitDeadline = Date.now() + 5000;
              while (
                !existsSync(contendedMarkerPath) &&
                !existsSync(errorMarkerPath) &&
                Date.now() < waitDeadline
              ) {
                Atomics.wait(sleepBuf, 0, 0, 10);
              }
              bObservedHeldLock = existsSync(contendedMarkerPath);
              bErroredDuringHook = existsSync(errorMarkerPath);
              // Because A holds the lock, B must NOT have overwritten host.json before A's unlink!
              hostJsonTokenDuringHook = (
                JSON.parse(readFileSync(cleanupA.hostMetaPath, "utf8")) as { hostToken: string }
              ).hostToken;
            },
          },
        );

        cleanupA();

        expect(childB).toBeDefined();
        expect(bErroredDuringHook).toBe(false);
        expect(bObservedHeldLock).toBe(true);
        expect(hostJsonTokenDuringHook).toBe("synthetic-token-process-A");

        const exitCodeB = await new Promise<number | null>((resolveExit, rejectExit) => {
          if (childB!.exitCode !== null || childB!.signalCode !== null) {
            resolveExit(childB!.exitCode);
            return;
          }
          const timer = setTimeout(() => {
            rejectExit(new Error(`Process B did not finish publishing. stderr=${childBStderr}`));
          }, 5000);
          childB!.once("exit", (code) => {
            clearTimeout(timer);
            resolveExit(code);
          });
        });

        expect(exitCodeB).toBe(0);
        // Process B's host.json MUST survive intact after A's cleanup and B's publication!
        expect(existsSync(cleanupA.hostMetaPath)).toBe(true);
        const finalMeta = JSON.parse(readFileSync(cleanupA.hostMetaPath, "utf8")) as {
          hostToken: string;
          localUrl: string;
        };
        expect(finalMeta.hostToken).toBe("synthetic-token-process-B");
        expect(finalMeta.localUrl).toBe("http://127.0.0.1:43003");
        // Lockfile must be cleanly released with no leftover lock or reclaim files.
        expect(existsSync(join(tempRoot, ".peekfeed", "host.json.lock"))).toBe(false);
        expect(
          readdirSync(join(tempRoot, ".peekfeed")).filter((f) =>
            f.startsWith("host.json.lock.reclaim"),
          ),
        ).toEqual([]);

        // Stale lockfile left by a dead PID must be safely reclaimed automatically.
        const staleLockPath = join(tempRoot, ".peekfeed", "host.json.lock");
        writeFileSync(
          staleLockPath,
          `${JSON.stringify({ pid: 99999999, token: "dead-owner", createdAt: Date.now() })}\n`,
          { mode: 0o600 },
        );
        const cleanupC = publishHostMetadata(
          {
            localUrl: "http://127.0.0.1:43005",
            hostToken: "synthetic-token-process-C",
            ingestUrl: "http://127.0.0.1:43005/api/host/ingest",
            t3IngestUrl: "http://127.0.0.1:43005/api/host/ingest/t3",
            shareUrl: "http://127.0.0.1:43006",
            startedAt: Date.now(),
          },
          tempRoot,
        );
        expect(
          (JSON.parse(readFileSync(cleanupC.hostMetaPath, "utf8")) as { hostToken: string }).hostToken,
        ).toBe("synthetic-token-process-C");
        cleanupC();
        expect(existsSync(cleanupC.hostMetaPath)).toBe(false);
        expect(existsSync(staleLockPath)).toBe(false);
      } finally {
        rmSync(tempRoot, { recursive: true, force: true });
      }
    },
  );

  posixTest(
    "publishHostMetadata never reclaims a live holder's lock by age alone when paused past staleLockMs, and reclaims ownerless/malformed locks by age",
    async () => {
      const tempRoot = mkdtempSync(join(tmpdir(), "peekfeed-hostmeta-live-stale-"));
      const repoRoot = resolve(import.meta.dir, "..");
      const hostMetaModulePath = resolve(repoRoot, "src", "server", "host-meta.ts");
      const sleepBuf = new Int32Array(new SharedArrayBuffer(4));
      const lockPath = join(tempRoot, ".peekfeed", "host.json.lock");
      const staleThresholdMs = 40;
      const pastStaleMarkerPath = join(tempRoot, "b-contended-past-stale");
      const errorMarkerPath = join(tempRoot, "b-error");
      let liveSleeper: ReturnType<typeof realSpawn> | undefined;

      try {
        let childB: ReturnType<typeof realSpawn> | undefined;
        let childBStderr = "";
        let bContendedPastStale = false;
        let bErrored = false;
        let lockInoUnchangedPastStale = false;
        let hostTokenStillAPastStale = "";

        // Part 1: Live holder A pauses during cleanup well beyond staleLockMs (40ms).
        // Publisher B with the same staleLockMs=40 MUST NOT reclaim A's live lock by age,
        // so A cannot resume after B publishes and unlink B's host.json.
        const cleanupA = publishHostMetadata(
          {
            localUrl: "http://127.0.0.1:43101",
            hostToken: "synthetic-token-live-A",
            ingestUrl: "http://127.0.0.1:43101/api/host/ingest",
            t3IngestUrl: "http://127.0.0.1:43101/api/host/ingest/t3",
            shareUrl: "http://127.0.0.1:43102",
            startedAt: Date.now(),
          },
          tempRoot,
          {
            staleLockMs: staleThresholdMs,
            onBeforeCleanupUnlink: () => {
              const lockStatBefore = lstatSync(lockPath);
              const pastStaleTargetMs = lockStatBefore.mtimeMs + staleThresholdMs * 3;
              const script = `
                import { existsSync, writeFileSync } from "node:fs";
                import { publishHostMetadata } from ${JSON.stringify(hostMetaModulePath)};
                try {
                  publishHostMetadata({
                    localUrl: "http://127.0.0.1:43103",
                    hostToken: "synthetic-token-live-B",
                    ingestUrl: "http://127.0.0.1:43103/api/host/ingest",
                    t3IngestUrl: "http://127.0.0.1:43103/api/host/ingest/t3",
                    shareUrl: "http://127.0.0.1:43104",
                    startedAt: Date.now(),
                  }, ${JSON.stringify(tempRoot)}, {
                    staleLockMs: ${staleThresholdMs},
                    lockTimeoutMs: 5000,
                    onLockContended: () => {
                      if (Date.now() >= ${Math.ceil(pastStaleTargetMs)} && !existsSync(${JSON.stringify(pastStaleMarkerPath)})) {
                        writeFileSync(${JSON.stringify(pastStaleMarkerPath)}, "contended-past-stale\\n");
                      }
                    },
                  });
                } catch (err) {
                  writeFileSync(${JSON.stringify(errorMarkerPath)}, String(err));
                  throw err;
                }
              `;
              childB = realSpawn(process.execPath, ["-e", script], {
                cwd: repoRoot,
                stdio: ["ignore", "pipe", "pipe"],
              });
              childB.stderr?.on("data", (d: Buffer) => {
                childBStderr += d.toString("utf8");
              });

              const waitDeadline = Date.now() + 5000;
              while (
                !existsSync(pastStaleMarkerPath) &&
                !existsSync(errorMarkerPath) &&
                Date.now() < waitDeadline
              ) {
                Atomics.wait(sleepBuf, 0, 0, 10);
              }
              bContendedPastStale = existsSync(pastStaleMarkerPath);
              bErrored = existsSync(errorMarkerPath);
              lockInoUnchangedPastStale =
                existsSync(lockPath) && lstatSync(lockPath).ino === lockStatBefore.ino;
              hostTokenStillAPastStale = (
                JSON.parse(readFileSync(cleanupA.hostMetaPath, "utf8")) as { hostToken: string }
              ).hostToken;
            },
          },
        );

        cleanupA();

        expect(childB).toBeDefined();
        expect(bErrored).toBe(false);
        expect(bContendedPastStale).toBe(true);
        expect(lockInoUnchangedPastStale).toBe(true);
        expect(hostTokenStillAPastStale).toBe("synthetic-token-live-A");

        const exitCodeB = await new Promise<number | null>((resolveExit, rejectExit) => {
          if (childB!.exitCode !== null || childB!.signalCode !== null) {
            resolveExit(childB!.exitCode);
            return;
          }
          const timer = setTimeout(() => {
            rejectExit(new Error(`Process B did not finish publishing. stderr=${childBStderr}`));
          }, 5000);
          childB!.once("exit", (code) => {
            clearTimeout(timer);
            resolveExit(code);
          });
        });

        expect(exitCodeB).toBe(0);
        expect(existsSync(cleanupA.hostMetaPath)).toBe(true);
        expect(
          (JSON.parse(readFileSync(cleanupA.hostMetaPath, "utf8")) as { hostToken: string }).hostToken,
        ).toBe("synthetic-token-live-B");

        // Part 2: Backdated lock owned by a distinct live child PID is NEVER reclaimed by age,
        // and IS reclaimed immediately once that PID exits.
        liveSleeper = realSpawn(process.execPath, ["-e", "setTimeout(() => {}, 30000)"], {
          stdio: "ignore",
        });
        expect(liveSleeper.pid).toBeDefined();
        const oldEpochSec = Math.floor((Date.now() - 60_000) / 1000);
        writeFileSync(
          lockPath,
          `${JSON.stringify({ pid: liveSleeper.pid, token: "live-sleeper", createdAt: Date.now() - 60_000 })}\n`,
          { mode: 0o600 },
        );
        utimesSync(lockPath, oldEpochSec, oldEpochSec);
        const sleeperLockIno = lstatSync(lockPath).ino;

        expect(() =>
          publishHostMetadata(
            {
              localUrl: "http://127.0.0.1:43105",
              hostToken: "synthetic-token-timeout",
              ingestUrl: "http://127.0.0.1:43105/api/host/ingest",
              t3IngestUrl: "http://127.0.0.1:43105/api/host/ingest/t3",
              shareUrl: "http://127.0.0.1:43106",
              startedAt: Date.now(),
            },
            tempRoot,
            { staleLockMs: 20, lockTimeoutMs: 120 },
          ),
        ).toThrow(/Timed out waiting for host metadata lock/);
        expect(lstatSync(lockPath).ino).toBe(sleeperLockIno);

        liveSleeper.kill("SIGKILL");
        await new Promise<void>((resolveExit) => {
          if (liveSleeper!.exitCode !== null || liveSleeper!.signalCode !== null) {
            resolveExit();
            return;
          }
          liveSleeper!.once("exit", () => resolveExit());
        });
        liveSleeper = undefined;

        const cleanupAfterExit = publishHostMetadata(
          {
            localUrl: "http://127.0.0.1:43107",
            hostToken: "synthetic-token-after-exit",
            ingestUrl: "http://127.0.0.1:43107/api/host/ingest",
            t3IngestUrl: "http://127.0.0.1:43107/api/host/ingest/t3",
            shareUrl: "http://127.0.0.1:43108",
            startedAt: Date.now(),
          },
          tempRoot,
          { staleLockMs: 60_000, lockTimeoutMs: 2000 },
        );
        expect(
          (JSON.parse(readFileSync(cleanupAfterExit.hostMetaPath, "utf8")) as { hostToken: string })
            .hostToken,
        ).toBe("synthetic-token-after-exit");
        cleanupAfterExit();

        // Part 3: Ownerless (missing valid PID) and malformed locks ARE still reclaimed by age.
        writeFileSync(
          lockPath,
          `${JSON.stringify({ token: "ownerless", createdAt: Date.now() - 60_000 })}\n`,
          { mode: 0o600 },
        );
        utimesSync(lockPath, oldEpochSec, oldEpochSec);
        const cleanupOwnerless = publishHostMetadata(
          {
            localUrl: "http://127.0.0.1:43109",
            hostToken: "synthetic-token-ownerless",
            ingestUrl: "http://127.0.0.1:43109/api/host/ingest",
            t3IngestUrl: "http://127.0.0.1:43109/api/host/ingest/t3",
            shareUrl: "http://127.0.0.1:43110",
            startedAt: Date.now(),
          },
          tempRoot,
          { staleLockMs: 20, lockTimeoutMs: 2000 },
        );
        cleanupOwnerless();

        writeFileSync(lockPath, "{truncated-malformed-lock", { mode: 0o600 });
        utimesSync(lockPath, oldEpochSec, oldEpochSec);
        const cleanupMalformed = publishHostMetadata(
          {
            localUrl: "http://127.0.0.1:43111",
            hostToken: "synthetic-token-malformed",
            ingestUrl: "http://127.0.0.1:43111/api/host/ingest",
            t3IngestUrl: "http://127.0.0.1:43111/api/host/ingest/t3",
            shareUrl: "http://127.0.0.1:43112",
            startedAt: Date.now(),
          },
          tempRoot,
          { staleLockMs: 20, lockTimeoutMs: 2000 },
        );
        cleanupMalformed();
        expect(existsSync(lockPath)).toBe(false);
      } finally {
        if (liveSleeper && liveSleeper.exitCode === null && liveSleeper.signalCode === null) {
          try {
            liveSleeper.kill("SIGKILL");
          } catch {
            // ignore
          }
        }
        rmSync(tempRoot, { recursive: true, force: true });
      }
    },
  );

  posixTest(
    "publishHostMetadata never reclaims an aged (>10s) lock or reclaim lock owned by a live PID, and reclaims cleanly once the owner dies",
    async () => {
      const tempRoot = mkdtempSync(join(tmpdir(), "peekfeed-hostmeta-live-aged-"));
      const peekfeedDir = join(tempRoot, ".peekfeed");
      mkdirSync(peekfeedDir, { recursive: true, mode: 0o700 });
      const lockPath = join(peekfeedDir, "host.json.lock");

      // Spawn a real synthetic live child process whose PID is alive (kill(pid, 0) succeeds).
      const liveHolder = realSpawn(process.execPath, ["-e", "setInterval(() => {}, 1000)"], {
        stdio: "ignore",
      });
      const livePid = liveHolder.pid!;
      expect(livePid).toBeGreaterThan(0);
      expect(pidAlive(livePid)).toBe(true);

      const waitChildExit = (proc: ReturnType<typeof realSpawn>) =>
        new Promise<void>((resolveExit) => {
          if (proc.exitCode !== null || proc.signalCode !== null) {
            resolveExit();
            return;
          }
          proc.once("exit", () => resolveExit());
        });

      try {
        const agedMs = Date.now() - 60_000;
        const agedDate = new Date(agedMs);

        // 1. Aged (>10s) main lock owned by a LIVE PID must NOT be reclaimed based on age alone.
        const liveLockPayload = `${JSON.stringify({
          pid: livePid,
          owner: `${livePid}:live-owner-token`,
          token: "live-owner-token",
          createdAt: agedMs,
        })}\n`;
        writeFileSync(lockPath, liveLockPayload, { mode: 0o600 });
        utimesSync(lockPath, agedDate, agedDate);
        const originalLockIno = statSync(lockPath).ino;

        expect(() =>
          publishHostMetadata(
            {
              localUrl: "http://127.0.0.1:43101",
              hostToken: "synthetic-contender-1",
              ingestUrl: "http://127.0.0.1:43101/api/host/ingest",
              t3IngestUrl: "http://127.0.0.1:43101/api/host/ingest/t3",
              shareUrl: "http://127.0.0.1:43102",
              startedAt: Date.now(),
            },
            tempRoot,
            { lockTimeoutMs: 180, staleLockMs: 50 },
          ),
        ).toThrow(/Timed out waiting for host metadata lock/);

        // Original live-owned lock file must remain untouched!
        expect(existsSync(lockPath)).toBe(true);
        expect(statSync(lockPath).ino).toBe(originalLockIno);
        expect(readFileSync(lockPath, "utf8")).toBe(liveLockPayload);

        // 2. Aged (>10s) target-keyed reclaim lock owned by a LIVE PID must ALSO not be stolen
        // based on age alone, even when the main lock is owned by a dead PID.
        writeFileSync(
          lockPath,
          `${JSON.stringify({
            pid: 99999999,
            owner: "99999999:dead-main-token",
            token: "dead-main-token",
            createdAt: agedMs,
          })}\n`,
          { mode: 0o600 },
        );
        const deadMainStat = statSync(lockPath);
        const reclaimLockPath = join(
          peekfeedDir,
          `host.json.lock.reclaim.${deadMainStat.dev}-${deadMainStat.ino}.g0`,
        );
        const liveReclaimPayload = `${JSON.stringify({
          pid: livePid,
          owner: `${livePid}:live-reclaim-token`,
          token: "live-reclaim-token",
          createdAt: agedMs,
        })}\n`;
        writeFileSync(reclaimLockPath, liveReclaimPayload, { mode: 0o600 });
        utimesSync(reclaimLockPath, agedDate, agedDate);
        const originalReclaimIno = statSync(reclaimLockPath).ino;

        expect(() =>
          publishHostMetadata(
            {
              localUrl: "http://127.0.0.1:43103",
              hostToken: "synthetic-contender-2",
              ingestUrl: "http://127.0.0.1:43103/api/host/ingest",
              t3IngestUrl: "http://127.0.0.1:43103/api/host/ingest/t3",
              shareUrl: "http://127.0.0.1:43104",
              startedAt: Date.now(),
            },
            tempRoot,
            { lockTimeoutMs: 180, staleLockMs: 50 },
          ),
        ).toThrow(/Timed out waiting for host metadata lock/);

        // Live reclaim lock must remain untouched and no higher generation may be created!
        expect(existsSync(reclaimLockPath)).toBe(true);
        expect(statSync(reclaimLockPath).ino).toBe(originalReclaimIno);
        expect(readFileSync(reclaimLockPath, "utf8")).toBe(liveReclaimPayload);
        expect(
          readdirSync(peekfeedDir).filter((f) => f.startsWith("host.json.lock.reclaim.")),
        ).toEqual([`host.json.lock.reclaim.${deadMainStat.dev}-${deadMainStat.ino}.g0`]);

        // 3. Once the owner process actually dies (ESRCH), both locks are cleanly reclaimed.
        liveHolder.kill("SIGKILL");
        await waitChildExit(liveHolder);
        expect(pidAlive(livePid)).toBe(false);

        const cleanup = publishHostMetadata(
          {
            localUrl: "http://127.0.0.1:43105",
            hostToken: "synthetic-reclaimed-ok",
            ingestUrl: "http://127.0.0.1:43105/api/host/ingest",
            t3IngestUrl: "http://127.0.0.1:43105/api/host/ingest/t3",
            shareUrl: "http://127.0.0.1:43106",
            startedAt: Date.now(),
          },
          tempRoot,
          { lockTimeoutMs: 2000, staleLockMs: 10_000 },
        );
        expect(
          (JSON.parse(readFileSync(cleanup.hostMetaPath, "utf8")) as { hostToken: string }).hostToken,
        ).toBe("synthetic-reclaimed-ok");
        cleanup();

        expect(existsSync(cleanup.hostMetaPath)).toBe(false);
        expect(existsSync(lockPath)).toBe(false);
        expect(existsSync(reclaimLockPath)).toBe(false);
        expect(
          readdirSync(peekfeedDir).filter((f) => f.startsWith("host.json.lock.reclaim")),
        ).toEqual([]);
        // No leaked temporary hardlink files left in .peekfeed.
        expect(readdirSync(peekfeedDir).filter((f) => f.startsWith(".host-lock-tmp-"))).toEqual([]);
      } finally {
        if (pidAlive(livePid)) {
          try {
            process.kill(livePid, "SIGKILL");
          } catch {
            // ignore
          }
          await waitChildExit(liveHolder);
        }
        rmSync(tempRoot, { recursive: true, force: true });
      }
    },
  );

  posixTest(
    "publishHostMetadata prevents two-contender crashed-reclaimer unlink races via target-inode-keyed generation-stamped reclaim locks",
    async () => {
      const repoRoot = resolve(import.meta.dir, "..");
      const hostMetaModulePath = resolve(repoRoot, "src", "server", "host-meta.ts");
      const waitForFile = async (filePath: string, timeoutMs: number, label: string) => {
        const deadline = Date.now() + timeoutMs;
        while (!existsSync(filePath)) {
          if (Date.now() >= deadline) {
            throw new Error(`Timed out waiting for ${label} (${filePath})`);
          }
          await new Promise((r) => setTimeout(r, 10));
        }
      };
      const waitChildExit = (proc: ReturnType<typeof realSpawn>, label: string, getStderr: () => string) =>
        new Promise<number | null>((resolveExit, rejectExit) => {
          if (proc.exitCode !== null || proc.signalCode !== null) {
            resolveExit(proc.exitCode);
            return;
          }
          const timer = setTimeout(() => {
            rejectExit(new Error(`${label} did not exit in time. stderr=${getStderr()}`));
          }, 8000);
          proc.once("exit", (code) => {
            clearTimeout(timer);
            resolveExit(code);
          });
        });

      // --- Part A: Contender A pauses literally between lstatSync and unlinkSync of crashed g0
      // while Contender B completes acquisition and holds live primary lock host.json.lock ---
      {
        const tempRoot = mkdtempSync(join(tmpdir(), "peekfeed-reclaim-race-a-"));
        const peekfeedDir = join(tempRoot, ".peekfeed");
        mkdirSync(peekfeedDir, { recursive: true, mode: 0o700 });
        const lockPath = join(peekfeedDir, "host.json.lock");
        const agedMs = Date.now() - 60_000;
        const agedDate = new Date(agedMs);

        writeFileSync(
          lockPath,
          `${JSON.stringify({
            pid: 99999999,
            owner: "99999999:dead-primary-a",
            token: "dead-primary-a",
            createdAt: agedMs,
          })}\n`,
          { mode: 0o600 },
        );
        utimesSync(lockPath, agedDate, agedDate);
        const deadStat = statSync(lockPath);
        const crashedG0Path = join(
          peekfeedDir,
          `host.json.lock.reclaim.${deadStat.dev}-${deadStat.ino}.g0`,
        );
        const g1Path = join(
          peekfeedDir,
          `host.json.lock.reclaim.${deadStat.dev}-${deadStat.ino}.g1`,
        );
        writeFileSync(
          crashedG0Path,
          `${JSON.stringify({
            pid: 99999998,
            owner: "99999998:crashed-reclaimer-g0",
            token: "crashed-reclaimer-g0",
            createdAt: agedMs,
          })}\n`,
          { mode: 0o600 },
        );
        utimesSync(crashedG0Path, agedDate, agedDate);

        const aPausedMarker = join(tempRoot, "a-paused-before-unlink-g0");
        const aResumeMarker = join(tempRoot, "a-resume");
        const aContendedMarker = join(tempRoot, "a-contended-on-b");
        const aDoneMarker = join(tempRoot, "a-done");
        const bHoldingMarker = join(tempRoot, "b-holding-live-lock");
        const bResumeMarker = join(tempRoot, "b-resume");

        let procA: ReturnType<typeof realSpawn> | undefined;
        let procB: ReturnType<typeof realSpawn> | undefined;
        let stderrA = "";
        let stderrB = "";

        try {
          const scriptA = `
            import { existsSync, writeFileSync } from "node:fs";
            import { publishHostMetadata } from ${JSON.stringify(hostMetaModulePath)};
            const sleepBuf = new Int32Array(new SharedArrayBuffer(4));
            let pausedOnce = false;
            const cleanup = publishHostMetadata({
              localUrl: "http://127.0.0.1:43201",
              hostToken: "synthetic-token-race-A",
              ingestUrl: "http://127.0.0.1:43201/api/host/ingest",
              t3IngestUrl: "http://127.0.0.1:43201/api/host/ingest/t3",
              shareUrl: "http://127.0.0.1:43202",
              startedAt: Date.now(),
            }, ${JSON.stringify(tempRoot)}, {
              lockTimeoutMs: 6000,
              staleLockMs: 5000,
              onReclaimPhase: (ev) => {
                if (!pausedOnce && ev.phase === "before-unlink-predecessor" && ev.generation === 1) {
                  pausedOnce = true;
                  writeFileSync(${JSON.stringify(aPausedMarker)}, JSON.stringify(ev));
                  const deadline = Date.now() + 6000;
                  while (!existsSync(${JSON.stringify(aResumeMarker)}) && Date.now() < deadline) {
                    Atomics.wait(sleepBuf, 0, 0, 10);
                  }
                }
              },
              onLockContended: () => {
                if (!existsSync(${JSON.stringify(aContendedMarker)})) {
                  writeFileSync(${JSON.stringify(aContendedMarker)}, "contended\\n");
                }
              },
            });
            writeFileSync(${JSON.stringify(aDoneMarker)}, cleanup.hostMetaPath);
            cleanup();
          `;

          procA = realSpawn(process.execPath, ["-e", scriptA], {
            cwd: repoRoot,
            stdio: ["ignore", "pipe", "pipe"],
          });
          procA.stderr?.on("data", (d: Buffer) => {
            stderrA += d.toString("utf8");
          });

          // Wait until A has won g1, unlinked stale host.json.lock, passed lstatSync(g0),
          // and is paused right before unlinkSync(g0).
          await waitForFile(aPausedMarker, 5000, "A paused before unlinkSync(g0)");
          expect(existsSync(crashedG0Path)).toBe(true);
          expect(existsSync(g1Path)).toBe(true);
          expect(existsSync(lockPath)).toBe(false);

          // Now spawn contender B: B acquires fresh live host.json.lock, publishes B's host.json,
          // and holds live host.json.lock inside cleanupB's onBeforeCleanupUnlink hook.
          const scriptB = `
            import { existsSync, statSync, writeFileSync } from "node:fs";
            import { publishHostMetadata } from ${JSON.stringify(hostMetaModulePath)};
            const sleepBuf = new Int32Array(new SharedArrayBuffer(4));
            const cleanupB = publishHostMetadata({
              localUrl: "http://127.0.0.1:43203",
              hostToken: "synthetic-token-race-B",
              ingestUrl: "http://127.0.0.1:43203/api/host/ingest",
              t3IngestUrl: "http://127.0.0.1:43203/api/host/ingest/t3",
              shareUrl: "http://127.0.0.1:43204",
              startedAt: Date.now(),
            }, ${JSON.stringify(tempRoot)}, {
              lockTimeoutMs: 6000,
              staleLockMs: 5000,
              onBeforeCleanupUnlink: () => {
                const st = statSync(${JSON.stringify(lockPath)});
                writeFileSync(${JSON.stringify(bHoldingMarker)}, JSON.stringify({ dev: st.dev, ino: st.ino }));
                const deadline = Date.now() + 6000;
                while (!existsSync(${JSON.stringify(bResumeMarker)}) && Date.now() < deadline) {
                  Atomics.wait(sleepBuf, 0, 0, 10);
                }
              },
            });
            cleanupB();
          `;

          procB = realSpawn(process.execPath, ["-e", scriptB], {
            cwd: repoRoot,
            stdio: ["ignore", "pipe", "pipe"],
          });
          procB.stderr?.on("data", (d: Buffer) => {
            stderrB += d.toString("utf8");
          });

          await waitForFile(bHoldingMarker, 5000, "B holding live primary lock");
          const bLockIdentity = JSON.parse(readFileSync(bHoldingMarker, "utf8")) as {
            dev: number;
            ino: number;
          };

          // Resume A so A executes its delayed unlinkSync(g0) and unlinkSync(g1)!
          writeFileSync(aResumeMarker, "go\n");

          // Wait until A completes g0/g1 cleanup and observes B's live host.json.lock.
          await waitForFile(aContendedMarker, 5000, "A contending on B's live primary lock");

          // B's live primary lock MUST be untouched (same dev/ino) and A MUST NOT have entered publish!
          expect(existsSync(aDoneMarker)).toBe(false);
          expect(existsSync(lockPath)).toBe(true);
          const currentBLockStat = statSync(lockPath);
          expect(currentBLockStat.dev).toBe(bLockIdentity.dev);
          expect(currentBLockStat.ino).toBe(bLockIdentity.ino);
          expect(
            (JSON.parse(readFileSync(join(peekfeedDir, "host.json"), "utf8")) as { hostToken: string })
              .hostToken,
          ).toBe("synthetic-token-race-B");
          expect(existsSync(crashedG0Path)).toBe(false);
          expect(existsSync(g1Path)).toBe(false);

          // Now release B so both finish cleanly.
          writeFileSync(bResumeMarker, "go\n");
          expect(await waitChildExit(procB, "procB", () => stderrB)).toBe(0);
          expect(await waitChildExit(procA, "procA", () => stderrA)).toBe(0);
          expect(existsSync(aDoneMarker)).toBe(true);
          expect(existsSync(lockPath)).toBe(false);
          expect(
            readdirSync(peekfeedDir).filter(
              (f) => f.startsWith("host.json.lock.reclaim") || f.startsWith(".host-lock-tmp-"),
            ),
          ).toEqual([]);
        } finally {
          for (const proc of [procA, procB]) {
            if (proc && proc.exitCode === null && proc.signalCode === null) {
              try {
                proc.kill("SIGKILL");
              } catch {
                // ignore
              }
            }
          }
          rmSync(tempRoot, { recursive: true, force: true });
        }
      }

      // --- Part B: Both A and B inspect crashed g0; A pauses right before acquiring g1 while
      // B recovers via g1 and acquires live host.json.lock; when A resumes, A cannot disturb B ---
      {
        const tempRoot = mkdtempSync(join(tmpdir(), "peekfeed-reclaim-race-b-"));
        const peekfeedDir = join(tempRoot, ".peekfeed");
        mkdirSync(peekfeedDir, { recursive: true, mode: 0o700 });
        const lockPath = join(peekfeedDir, "host.json.lock");
        const agedMs = Date.now() - 60_000;
        const agedDate = new Date(agedMs);

        writeFileSync(
          lockPath,
          `${JSON.stringify({
            pid: 99999999,
            owner: "99999999:dead-primary-b",
            token: "dead-primary-b",
            createdAt: agedMs,
          })}\n`,
          { mode: 0o600 },
        );
        utimesSync(lockPath, agedDate, agedDate);
        const deadStat = statSync(lockPath);
        const crashedG0Path = join(
          peekfeedDir,
          `host.json.lock.reclaim.${deadStat.dev}-${deadStat.ino}.g0`,
        );
        writeFileSync(
          crashedG0Path,
          `${JSON.stringify({
            pid: 99999998,
            owner: "99999998:crashed-reclaimer-g0-b",
            token: "crashed-reclaimer-g0-b",
            createdAt: agedMs,
          })}\n`,
          { mode: 0o600 },
        );
        utimesSync(crashedG0Path, agedDate, agedDate);

        const aPausedMarker = join(tempRoot, "a-paused-before-acquire-g1");
        const aResumeMarker = join(tempRoot, "a-resume");
        const aContendedMarker = join(tempRoot, "a-contended");
        const aDoneMarker = join(tempRoot, "a-done");
        const bHoldingMarker = join(tempRoot, "b-holding");
        const bResumeMarker = join(tempRoot, "b-resume");

        let procA: ReturnType<typeof realSpawn> | undefined;
        let procB: ReturnType<typeof realSpawn> | undefined;
        let stderrA = "";
        let stderrB = "";

        try {
          const scriptA = `
            import { existsSync, writeFileSync } from "node:fs";
            import { publishHostMetadata } from ${JSON.stringify(hostMetaModulePath)};
            const sleepBuf = new Int32Array(new SharedArrayBuffer(4));
            let pausedOnce = false;
            const cleanup = publishHostMetadata({
              localUrl: "http://127.0.0.1:43211",
              hostToken: "synthetic-token-race-B-A",
              ingestUrl: "http://127.0.0.1:43211/api/host/ingest",
              t3IngestUrl: "http://127.0.0.1:43211/api/host/ingest/t3",
              shareUrl: "http://127.0.0.1:43212",
              startedAt: Date.now(),
            }, ${JSON.stringify(tempRoot)}, {
              lockTimeoutMs: 6000,
              staleLockMs: 5000,
              onReclaimPhase: (ev) => {
                if (!pausedOnce && ev.phase === "before-acquire" && ev.generation === 1) {
                  pausedOnce = true;
                  writeFileSync(${JSON.stringify(aPausedMarker)}, JSON.stringify(ev));
                  const deadline = Date.now() + 6000;
                  while (!existsSync(${JSON.stringify(aResumeMarker)}) && Date.now() < deadline) {
                    Atomics.wait(sleepBuf, 0, 0, 10);
                  }
                }
              },
              onLockContended: () => {
                if (!existsSync(${JSON.stringify(aContendedMarker)})) {
                  writeFileSync(${JSON.stringify(aContendedMarker)}, "contended\\n");
                }
              },
            });
            writeFileSync(${JSON.stringify(aDoneMarker)}, cleanup.hostMetaPath);
            cleanup();
          `;

          procA = realSpawn(process.execPath, ["-e", scriptA], {
            cwd: repoRoot,
            stdio: ["ignore", "pipe", "pipe"],
          });
          procA.stderr?.on("data", (d: Buffer) => {
            stderrA += d.toString("utf8");
          });
          await waitForFile(aPausedMarker, 5000, "A paused before acquire g1");

          const scriptB = `
            import { existsSync, statSync, writeFileSync } from "node:fs";
            import { publishHostMetadata } from ${JSON.stringify(hostMetaModulePath)};
            const sleepBuf = new Int32Array(new SharedArrayBuffer(4));
            const cleanupB = publishHostMetadata({
              localUrl: "http://127.0.0.1:43213",
              hostToken: "synthetic-token-race-B-B",
              ingestUrl: "http://127.0.0.1:43213/api/host/ingest",
              t3IngestUrl: "http://127.0.0.1:43213/api/host/ingest/t3",
              shareUrl: "http://127.0.0.1:43214",
              startedAt: Date.now(),
            }, ${JSON.stringify(tempRoot)}, {
              lockTimeoutMs: 6000,
              staleLockMs: 5000,
              onBeforeCleanupUnlink: () => {
                const st = statSync(${JSON.stringify(lockPath)});
                writeFileSync(${JSON.stringify(bHoldingMarker)}, JSON.stringify({ dev: st.dev, ino: st.ino }));
                const deadline = Date.now() + 6000;
                while (!existsSync(${JSON.stringify(bResumeMarker)}) && Date.now() < deadline) {
                  Atomics.wait(sleepBuf, 0, 0, 10);
                }
              },
            });
            cleanupB();
          `;

          procB = realSpawn(process.execPath, ["-e", scriptB], {
            cwd: repoRoot,
            stdio: ["ignore", "pipe", "pipe"],
          });
          procB.stderr?.on("data", (d: Buffer) => {
            stderrB += d.toString("utf8");
          });
          await waitForFile(bHoldingMarker, 5000, "B recovered and holding live lock");
          const bLockIdentity = JSON.parse(readFileSync(bHoldingMarker, "utf8")) as {
            dev: number;
            ino: number;
          };

          // Resume A: A's stale g1 attempt must observe B's live lock, abort without unlinking it,
          // clean up only A's g1, and wait for B.
          writeFileSync(aResumeMarker, "go\n");
          await waitForFile(aContendedMarker, 5000, "A waiting on B's live lock");

          expect(existsSync(aDoneMarker)).toBe(false);
          expect(existsSync(lockPath)).toBe(true);
          const currentBLockStat = statSync(lockPath);
          expect(currentBLockStat.dev).toBe(bLockIdentity.dev);
          expect(currentBLockStat.ino).toBe(bLockIdentity.ino);

          writeFileSync(bResumeMarker, "go\n");
          expect(await waitChildExit(procB, "procB", () => stderrB)).toBe(0);
          expect(await waitChildExit(procA, "procA", () => stderrA)).toBe(0);
          expect(existsSync(aDoneMarker)).toBe(true);
          expect(existsSync(lockPath)).toBe(false);
          expect(
            readdirSync(peekfeedDir).filter(
              (f) => f.startsWith("host.json.lock.reclaim") || f.startsWith(".host-lock-tmp-"),
            ),
          ).toEqual([]);
        } finally {
          for (const proc of [procA, procB]) {
            if (proc && proc.exitCode === null && proc.signalCode === null) {
              try {
                proc.kill("SIGKILL");
              } catch {
                // ignore
              }
            }
          }
          rmSync(tempRoot, { recursive: true, force: true });
        }
      }

      // --- Part C: Contender A wins g1 over crashed g0 and pauses before unlinking host.json.lock;
      // concurrent Contender B cannot unlink g0, g1, or host.json.lock and cannot create g2 ---
      {
        const tempRoot = mkdtempSync(join(tmpdir(), "peekfeed-reclaim-race-c-"));
        const peekfeedDir = join(tempRoot, ".peekfeed");
        mkdirSync(peekfeedDir, { recursive: true, mode: 0o700 });
        const lockPath = join(peekfeedDir, "host.json.lock");
        const agedMs = Date.now() - 60_000;
        const agedDate = new Date(agedMs);

        writeFileSync(
          lockPath,
          `${JSON.stringify({
            pid: 99999999,
            owner: "99999999:dead-primary-c",
            token: "dead-primary-c",
            createdAt: agedMs,
          })}\n`,
          { mode: 0o600 },
        );
        utimesSync(lockPath, agedDate, agedDate);
        const deadStat = statSync(lockPath);
        const crashedG0Path = join(
          peekfeedDir,
          `host.json.lock.reclaim.${deadStat.dev}-${deadStat.ino}.g0`,
        );
        const g1Path = join(
          peekfeedDir,
          `host.json.lock.reclaim.${deadStat.dev}-${deadStat.ino}.g1`,
        );
        writeFileSync(
          crashedG0Path,
          `${JSON.stringify({
            pid: 99999998,
            owner: "99999998:crashed-reclaimer-g0-c",
            token: "crashed-reclaimer-g0-c",
            createdAt: agedMs,
          })}\n`,
          { mode: 0o600 },
        );
        utimesSync(crashedG0Path, agedDate, agedDate);

        const aPausedMarker = join(tempRoot, "a-paused-before-primary-unlink");
        const aResumeMarker = join(tempRoot, "a-resume");
        let procA: ReturnType<typeof realSpawn> | undefined;
        let stderrA = "";

        try {
          const scriptA = `
            import { existsSync, writeFileSync } from "node:fs";
            import { publishHostMetadata } from ${JSON.stringify(hostMetaModulePath)};
            const sleepBuf = new Int32Array(new SharedArrayBuffer(4));
            let pausedOnce = false;
            const cleanup = publishHostMetadata({
              localUrl: "http://127.0.0.1:43221",
              hostToken: "synthetic-token-race-C-A",
              ingestUrl: "http://127.0.0.1:43221/api/host/ingest",
              t3IngestUrl: "http://127.0.0.1:43221/api/host/ingest/t3",
              shareUrl: "http://127.0.0.1:43222",
              startedAt: Date.now(),
            }, ${JSON.stringify(tempRoot)}, {
              lockTimeoutMs: 6000,
              staleLockMs: 5000,
              onReclaimPhase: (ev) => {
                if (!pausedOnce && ev.phase === "before-unlink-primary" && ev.generation === 1) {
                  pausedOnce = true;
                  writeFileSync(${JSON.stringify(aPausedMarker)}, JSON.stringify(ev));
                  const deadline = Date.now() + 6000;
                  while (!existsSync(${JSON.stringify(aResumeMarker)}) && Date.now() < deadline) {
                    Atomics.wait(sleepBuf, 0, 0, 10);
                  }
                }
              },
            });
            cleanup();
          `;

          procA = realSpawn(process.execPath, ["-e", scriptA], {
            cwd: repoRoot,
            stdio: ["ignore", "pipe", "pipe"],
          });
          procA.stderr?.on("data", (d: Buffer) => {
            stderrA += d.toString("utf8");
          });
          await waitForFile(aPausedMarker, 5000, "A paused before unlinking primary lock");
          const g1Ino = statSync(g1Path).ino;

          // Contender B tries to publish while A holds live g1 -> must time out without touching g0, g1, or host.json.lock.
          expect(() =>
            publishHostMetadata(
              {
                localUrl: "http://127.0.0.1:43223",
                hostToken: "synthetic-token-race-C-B",
                ingestUrl: "http://127.0.0.1:43223/api/host/ingest",
                t3IngestUrl: "http://127.0.0.1:43223/api/host/ingest/t3",
                shareUrl: "http://127.0.0.1:43224",
                startedAt: Date.now(),
              },
              tempRoot,
              { lockTimeoutMs: 180, staleLockMs: 50 },
            ),
          ).toThrow(/Timed out waiting for host metadata lock/);

          expect(existsSync(crashedG0Path)).toBe(true);
          expect(existsSync(g1Path)).toBe(true);
          expect(statSync(g1Path).ino).toBe(g1Ino);
          expect(existsSync(lockPath)).toBe(true);
          expect(statSync(lockPath).ino).toBe(deadStat.ino);
          expect(
            readdirSync(peekfeedDir)
              .filter((f) => f.startsWith("host.json.lock.reclaim."))
              .sort(),
          ).toEqual([
            `host.json.lock.reclaim.${deadStat.dev}-${deadStat.ino}.g0`,
            `host.json.lock.reclaim.${deadStat.dev}-${deadStat.ino}.g1`,
          ]);

          writeFileSync(aResumeMarker, "go\n");
          expect(await waitChildExit(procA, "procA", () => stderrA)).toBe(0);
          expect(existsSync(lockPath)).toBe(false);
          expect(
            readdirSync(peekfeedDir).filter(
              (f) => f.startsWith("host.json.lock.reclaim") || f.startsWith(".host-lock-tmp-"),
            ),
          ).toEqual([]);
        } finally {
          if (procA && procA.exitCode === null && procA.signalCode === null) {
            try {
              procA.kill("SIGKILL");
            } catch {
              // ignore
            }
          }
          rmSync(tempRoot, { recursive: true, force: true });
        }
      }

      // --- Part D: Multi-crash generation chain (g0 + g1 both crashed) recovers via g2,
      // cleans up g0/g1/g2, sweeps orphaned dead reclaim locks, and preserves unrelated live reclaim locks ---
      {
        const tempRoot = mkdtempSync(join(tmpdir(), "peekfeed-reclaim-race-d-"));
        const peekfeedDir = join(tempRoot, ".peekfeed");
        mkdirSync(peekfeedDir, { recursive: true, mode: 0o700 });
        const lockPath = join(peekfeedDir, "host.json.lock");
        const agedMs = Date.now() - 60_000;
        const agedDate = new Date(agedMs);

        const liveOther = realSpawn(process.execPath, ["-e", "setInterval(() => {}, 1000)"], {
          stdio: "ignore",
        });
        const liveOtherPid = liveOther.pid!;

        try {
          writeFileSync(
            lockPath,
            `${JSON.stringify({
              pid: 99999999,
              owner: "99999999:dead-primary-d",
              token: "dead-primary-d",
              createdAt: agedMs,
            })}\n`,
            { mode: 0o600 },
          );
          utimesSync(lockPath, agedDate, agedDate);
          const deadStat = statSync(lockPath);
          const deadG0 = join(
            peekfeedDir,
            `host.json.lock.reclaim.${deadStat.dev}-${deadStat.ino}.g0`,
          );
          const deadG1 = join(
            peekfeedDir,
            `host.json.lock.reclaim.${deadStat.dev}-${deadStat.ino}.g1`,
          );
          const orphanDead = join(peekfeedDir, "host.json.lock.reclaim.1-1.g0");
          const unrelatedLive = join(peekfeedDir, "host.json.lock.reclaim.2-2.g0");

          for (const [p, pid, tag] of [
            [deadG0, 99999998, "dead-g0"],
            [deadG1, 99999997, "dead-g1"],
            [orphanDead, 99999996, "orphan-dead"],
            [unrelatedLive, liveOtherPid, "unrelated-live"],
          ] as const) {
            writeFileSync(
              p,
              `${JSON.stringify({
                pid,
                owner: `${pid}:${tag}`,
                token: tag,
                createdAt: agedMs,
              })}\n`,
              { mode: 0o600 },
            );
            utimesSync(p, agedDate, agedDate);
          }

          const observedGenerations: number[] = [];
          const cleanup = publishHostMetadata(
            {
              localUrl: "http://127.0.0.1:43231",
              hostToken: "synthetic-token-race-D",
              ingestUrl: "http://127.0.0.1:43231/api/host/ingest",
              t3IngestUrl: "http://127.0.0.1:43231/api/host/ingest/t3",
              shareUrl: "http://127.0.0.1:43232",
              startedAt: Date.now(),
            },
            tempRoot,
            {
              lockTimeoutMs: 2000,
              staleLockMs: 5000,
              onReclaimPhase: (ev) => {
                if (ev.phase === "before-unlink-primary") {
                  observedGenerations.push(ev.generation);
                }
              },
            },
          );
          expect(observedGenerations).toEqual([2]);
          expect(existsSync(deadG0)).toBe(false);
          expect(existsSync(deadG1)).toBe(false);
          expect(existsSync(orphanDead)).toBe(false);
          // Unrelated live reclaim lock MUST remain untouched!
          expect(existsSync(unrelatedLive)).toBe(true);
          cleanup();

          // Once the unrelated live PID dies, the next publish cleanly sweeps it.
          liveOther.kill("SIGKILL");
          await waitChildExit(liveOther, "liveOther", () => "");
          const cleanup2 = publishHostMetadata(
            {
              localUrl: "http://127.0.0.1:43233",
              hostToken: "synthetic-token-race-D2",
              ingestUrl: "http://127.0.0.1:43233/api/host/ingest",
              t3IngestUrl: "http://127.0.0.1:43233/api/host/ingest/t3",
              shareUrl: "http://127.0.0.1:43234",
              startedAt: Date.now(),
            },
            tempRoot,
            { lockTimeoutMs: 2000, staleLockMs: 5000 },
          );
          cleanup2();
          expect(existsSync(unrelatedLive)).toBe(false);
          expect(
            readdirSync(peekfeedDir).filter(
              (f) => f.startsWith("host.json.lock.reclaim") || f.startsWith(".host-lock-tmp-"),
            ),
          ).toEqual([]);
        } finally {
          if (pidAlive(liveOtherPid)) {
            try {
              process.kill(liveOtherPid, "SIGKILL");
            } catch {
              // ignore
            }
            await waitChildExit(liveOther, "liveOther", () => "");
          }
          rmSync(tempRoot, { recursive: true, force: true });
        }
      }
    },
  );

  posixTest(
    "POSIX CommandTunnelAdapter teardown retry probes signal-0 after leader ownership loss and succeeds once the group disappears without sending SIGTERM/SIGKILL",
    async () => {
      // Part A: Deterministic synthetic test of leader ownership loss -> descendant alive -> EPERM -> ESRCH.
      const makeTestErrno = (code: string, message: string): NodeJS.ErrnoException => {
        const err = new Error(message) as NodeJS.ErrnoException;
        err.code = code;
        return err;
      };
      let descendantState: "alive" | "eperm" | "gone" = "alive";
      const signals: Array<{ pgid: number; sig: NodeJS.Signals | 0 }> = [];
      const fake = createControlledFakeChild({ pid: 9201 });
      const adapter = new CommandTunnelAdapter({
        commandTemplate: "synthetic-tunnel --port {port}",
        startupTimeoutMs: 2000,
        spawnImpl: (() => {
          queueMicrotask(() => fake.stdout.write("https://retry-esrch.example.test\n"));
          return fake.proc;
        }) as unknown as typeof spawn,
        terminateOptions: {
          isWindows: false,
          termGraceMs: 60,
          killWaitMs: 50,
          processKill: (pgid, sig) => {
            signals.push({ pgid, sig });
            if (sig === "SIGTERM") {
              // Leader dies mid-grace while descendant is still alive.
              setTimeout(() => fake.emitExit(null, "SIGTERM"), 10);
              return;
            }
            if (sig === 0) {
              if (descendantState === "gone") {
                throw makeTestErrno("ESRCH", "No such process");
              }
              if (descendantState === "eperm") {
                throw makeTestErrno("EPERM", "Operation not permitted");
              }
              // "alive": signal-0 succeeds.
            }
          },
        },
      });

      const handle = await adapter.start({ localPort: 4173, streamId: "s-retry-esrch" });

      // 1. First close(): leader exits while descendant is alive -> throws without SIGKILL.
      await expect(handle.close()).rejects.toThrow(
        /group leader exited during teardown on POSIX.*SIGKILL.*reused PGID/i,
      );
      expect(signals.some((s) => s.sig === "SIGTERM")).toBe(true);
      expect(signals.some((s) => s.sig === "SIGKILL")).toBe(false);
      const countAfterFirstClose = signals.length;

      // 2. Retry while descendant is still alive -> throws without SIGTERM/SIGKILL (only sig: 0).
      await expect(handle.close()).rejects.toThrow(
        /group leader already exited on POSIX.*reused PGID/i,
      );
      expect(signals.slice(countAfterFirstClose)).toEqual([{ pgid: -9201, sig: 0 }]);

      // 3. Retry when signal-0 gets EPERM -> throws without SIGTERM/SIGKILL (only sig: 0).
      descendantState = "eperm";
      const countBeforeEperm = signals.length;
      await expect(handle.close()).rejects.toThrow(
        /group leader already exited on POSIX.*reused PGID/i,
      );
      expect(signals.slice(countBeforeEperm)).toEqual([{ pgid: -9201, sig: 0 }]);

      // 4. Descendant exits (kernel reports ESRCH on signal-0) -> retry close() succeeds cleanly!
      descendantState = "gone";
      const countBeforeGone = signals.length;
      await handle.close();
      expect(signals.slice(countBeforeGone)).toEqual([{ pgid: -9201, sig: 0 }]);
      // Subsequent idempotent close() resolves without any extra syscalls.
      const countAfterConfirmed = signals.length;
      await handle.close();
      expect(signals.length).toBe(countAfterConfirmed);

      // Part B: Real POSIX process group test (supervisor killed while real descendant lives,
      // then descendant exits so retry close() observes real kernel ESRCH on kill(-pgid, 0)).
      const dir = mkdtempSync(join(tmpdir(), "peekfeed-retry-esrch-real-"));
      const leaderPidFile = join(dir, "leader.pid");
      const childPidFile = join(dir, "child.pid");
      let childPid = 0;
      let supervisorPid = 0;

      try {
        const realAdapter = new CommandTunnelAdapter({
          commandTemplate: [
            `echo "$$" > '${leaderPidFile}'`,
            `(exec sleep 30 >/dev/null 2>&1) &`,
            `echo "$!" > '${childPidFile}'`,
            `echo 'https://real-retry-esrch.example.test'`,
            `wait`,
          ].join("\n"),
          startupTimeoutMs: 5000,
          spawnImpl: realSpawn,
          terminateOptions: { termGraceMs: 100, killWaitMs: 100 },
        });
        const realHandle = await realAdapter.start({ localPort: 4173, streamId: "s-real-esrch" });

        const deadline = Date.now() + 2000;
        while ((!existsSync(leaderPidFile) || !existsSync(childPidFile)) && Date.now() < deadline) {
          await new Promise((r) => setTimeout(r, 15));
        }
        supervisorPid = Number.parseInt(readFileSync(leaderPidFile, "utf8").trim(), 10);
        childPid = Number.parseInt(readFileSync(childPidFile, "utf8").trim(), 10);
        expect(pidAlive(supervisorPid)).toBe(true);
        expect(pidAlive(childPid)).toBe(true);

        // Simulate abrupt supervisor death (ownership loss) while descendant still runs.
        process.kill(supervisorPid, "SIGKILL");
        const supDeadline = Date.now() + 2000;
        while (pidAlive(supervisorPid) && Date.now() < supDeadline) {
          await new Promise((r) => setTimeout(r, 15));
        }
        // Let Node deliver the child exit event before close().
        await new Promise((r) => setTimeout(r, 50));

        // First close() MUST fail closed and MUST NOT kill the descendant via -pgid.
        await expect(realHandle.close()).rejects.toThrow(
          /group leader already exited on POSIX.*reused PGID/i,
        );
        expect(pidAlive(childPid)).toBe(true);

        // Now terminate the descendant directly so the process group genuinely disappears.
        process.kill(childPid, "SIGKILL");
        const childDeadline = Date.now() + 2000;
        while (pidAlive(childPid) && Date.now() < childDeadline) {
          await new Promise((r) => setTimeout(r, 15));
        }

        // Retry close() observes real ESRCH on kill(-pgid, 0) and resolves cleanly!
        await realHandle.close();
      } finally {
        if (childPid && pidAlive(childPid)) {
          try {
            process.kill(childPid, "SIGKILL");
          } catch {
            // ignore
          }
        }
        if (supervisorPid && pidAlive(supervisorPid)) {
          try {
            process.kill(supervisorPid, "SIGKILL");
          } catch {
            // ignore
          }
        }
        rmSync(dir, { recursive: true, force: true });
      }
    },
  );

  posixTest(
    "resolveCloudflaredBinary pins bare relative binaryPath to cwd absolute path over PATH and CloudflareTunnelAdapter.start rejects invalid explicit binaryPath",
    async () => {
      const tempRoot = mkdtempSync(join(tmpdir(), "peekfeed-cf-pin-"));
      const cwdDir = join(tempRoot, "cwd");
      const pathDir = join(tempRoot, "path-bin");
      const emptyWs = join(tempRoot, "empty-ws");
      mkdirSync(cwdDir, { recursive: true });
      mkdirSync(pathDir, { recursive: true });
      mkdirSync(emptyWs, { recursive: true });

      const cwdBin = join(cwdDir, "cloudflared");
      const pathBin = join(pathDir, "cloudflared");
      const nonExecFile = join(tempRoot, "not-executable");
      const dirAsBin = join(tempRoot, "dir-as-bin");
      const brokenLink = join(tempRoot, "broken-link");
      mkdirSync(dirAsBin, { recursive: true });

      writeFileSync(
        cwdBin,
        `#!/bin/sh\necho "https://cwd-pinned-binary.trycloudflare.com"\nexec sleep 30\n`,
        "utf8",
      );
      chmodSync(cwdBin, 0o755);

      writeFileSync(
        pathBin,
        `#!/bin/sh\necho "https://wrong-path-binary.trycloudflare.com"\nexec sleep 30\n`,
        "utf8",
      );
      chmodSync(pathBin, 0o755);

      writeFileSync(nonExecFile, "#!/bin/sh\necho nope\n", "utf8");
      chmodSync(nonExecFile, 0o644);
      symlinkSync(join(tempRoot, "missing-target"), brokenLink);

      const prevCwd = process.cwd();
      const prevPath = process.env.PATH;

      try {
        process.chdir(cwdDir);
        // Put the DIFFERENT cloudflared binary first on PATH.
        process.env.PATH = `${pathDir}:${prevPath ?? ""}`;

        // (a1) Bare relative filename resolves to the validated ABSOLUTE cwd path, NOT bare "cloudflared" or PATH.
        const resolvedBare = resolveCloudflaredBinary({ binaryPath: "cloudflared" });
        expect(resolvedBare).toBe(resolve(cwdDir, "cloudflared"));
        expect(isAbsolute(resolvedBare!)).toBe(true);

        // (a2) Relative PATH entries (".", "./sub", empty "") are REJECTED during automatic
        // binary lookup so cwd/workspace-supplied binaries cannot hijack lookup; falls through
        // to the absolute PATH entry (pathDir) instead.
        process.env.PATH = `.:./sub::${pathDir}`;
        const resolvedFromRelPath = resolveCloudflaredBinary({ workspaceDir: emptyWs });
        expect(resolvedFromRelPath).toBe(resolve(pathDir, "cloudflared"));
        expect(isAbsolute(resolvedFromRelPath!)).toBe(true);

        // When PATH contains ONLY relative/empty entries, automatic lookup returns undefined.
        process.env.PATH = ".:./sub:";
        expect(resolveCloudflaredBinary({ workspaceDir: emptyWs })).toBeUndefined();

        // (a3) Restore PATH with pathDir ahead of everything: real CloudflareTunnelAdapter.start({ binaryPath: "cloudflared" })
        // MUST launch the absolute cwd binary (cwd-pinned-binary), NOT pathDir/cloudflared (wrong-path-binary)!
        process.env.PATH = `${pathDir}:${prevPath ?? ""}`;
        const realAdapter = new CloudflareTunnelAdapter({
          binaryPath: "cloudflared",
          startupTimeoutMs: 5000,
          terminateOptions: { termGraceMs: 200, killGraceMs: 200 },
        });
        const handle = await realAdapter.start({ localPort: 4173, streamId: "s-cf-pin" });
        try {
          expect(handle.publicUrl).toBe("https://cwd-pinned-binary.trycloudflare.com");
        } finally {
          await handle.close();
        }

        // (b) Direct CloudflareTunnelAdapter.start() with invalid explicit binaryPath MUST reject via resolver before spawning.
        let spawnCalls = 0;
        const countingSpawn = (() => {
          spawnCalls += 1;
          throw new Error("spawn must not be called for invalid binaryPath");
        }) as unknown as typeof spawn;

        for (const badPath of [nonExecFile, dirAsBin, brokenLink, join(tempRoot, "does-not-exist"), "   "]) {
          const badAdapter = new CloudflareTunnelAdapter({
            binaryPath: badPath,
            spawnImpl: countingSpawn,
          });
          await expect(
            badAdapter.start({ localPort: 4173, streamId: "s-cf-bad" }),
          ).rejects.toThrow(/not an executable file/i);
        }
        expect(spawnCalls).toBe(0);
      } finally {
        process.chdir(prevCwd);
        if (prevPath === undefined) {
          delete process.env.PATH;
        } else {
          process.env.PATH = prevPath;
        }
        rmSync(tempRoot, { recursive: true, force: true });
      }
    },
  );

  test("PeekfeedLauncherServer captures custom tunnelFactory TransportTeardownError retryCleanup and retains it across shutdown until it succeeds", async () => {
    const tempDir = mkdtempSync(join(tmpdir(), "peekfeed-launcher-custom-retry-"));
    try {
      let retryCalls = 0;
      const retryCleanup = async () => {
        retryCalls += 1;
        if (retryCalls === 1) {
          throw new Error("synthetic custom factory retryCleanup failed once");
        }
      };

      // Case 1: Custom tunnelFactory fails before shutdown with TransportTeardownError + retryCleanup.
      const launcher1 = new PeekfeedLauncherServer({
        workspaceDir: tempDir,
        port: 0,
        disableControlFile: true,
        consentConfigDir: join(tempDir, "consent-1"),
        renderHtml: () => "<html></html>",
        tunnelFactory: async () => {
          const err = new Error("synthetic custom tunnel startup failed") as TransportTeardownError;
          err.teardownFailed = true;
          err.retryCleanup = retryCleanup;
          throw err;
        },
      });

      const started1 = await launcher1.start();
      const origin1 = started1.localUrl;
      const bootRes1 = await fetch(`${origin1}/api/launcher/bootstrap`, {
        method: "POST",
        headers: {
          Origin: origin1,
          "Content-Type": "application/json",
          "Sec-Fetch-Site": "same-origin",
        },
        body: JSON.stringify({ bootstrap: started1.bootstrapToken }),
      });
      const { sessionBearer: bearer1 } = (await bootRes1.json()) as { sessionBearer: string };

      const startRes1 = await fetch(`${origin1}/api/launcher/start`, {
        method: "POST",
        headers: {
          Origin: origin1,
          Authorization: `Bearer ${bearer1}`,
          "Content-Type": "application/json",
          "Sec-Fetch-Site": "same-origin",
        },
        body: JSON.stringify({
          clientRequestId: "eeeeeeee-1111-4111-8111-111111111111",
          target: { kind: "demo" },
          online: true,
        }),
      });
      await startRes1.text();
      expect(startRes1.status).toBe(500);
      // Startup failure skips immediate duplicate teardown; retryCleanup is queued for shutdown.
      expect(retryCalls).toBe(0);

      // First shutdown invokes retryCleanup, fails, and RETAINS it in pendingDisposals.
      await expect(launcher1.close()).rejects.toThrow(/synthetic custom factory retryCleanup failed once/);
      expect(retryCalls).toBe(1);

      // Second shutdown retries retryCleanup, succeeds, and clears pendingDisposals.
      await launcher1.close();
      expect(retryCalls).toBe(2);

      // Third shutdown is a clean no-op (retryCleanup not invoked again).
      await launcher1.close();
      expect(retryCalls).toBe(2);

      // Case 2: In-flight custom tunnelFactory aborted during launcher.close() rejects with
      // TransportTeardownError + retryCleanup -> retained across retries until it succeeds.
      let abortRetryCalls = 0;
      const abortRetryCleanup = async () => {
        abortRetryCalls += 1;
        if (abortRetryCalls === 1) {
          throw new Error("synthetic in-flight custom retryCleanup failed once");
        }
      };
      let markFactoryEntered!: () => void;
      const factoryEntered = new Promise<void>((r) => {
        markFactoryEntered = r;
      });

      const launcher2 = new PeekfeedLauncherServer({
        workspaceDir: tempDir,
        port: 0,
        disableControlFile: true,
        consentConfigDir: join(tempDir, "consent-2"),
        renderHtml: () => "<html></html>",
        tunnelFactory: ({ signal }) =>
          new Promise((_resolve, reject) => {
            markFactoryEntered();
            const onAbort = () => {
              const err = new Error("synthetic in-flight custom tunnel teardown failed") as TransportTeardownError;
              err.teardownFailed = true;
              err.retryCleanup = abortRetryCleanup;
              reject(err);
            };
            if (signal?.aborted) {
              onAbort();
              return;
            }
            signal?.addEventListener("abort", onAbort, { once: true });
          }),
      });

      const started2 = await launcher2.start();
      const origin2 = started2.localUrl;
      const bootRes2 = await fetch(`${origin2}/api/launcher/bootstrap`, {
        method: "POST",
        headers: {
          Origin: origin2,
          "Content-Type": "application/json",
          "Sec-Fetch-Site": "same-origin",
        },
        body: JSON.stringify({ bootstrap: started2.bootstrapToken }),
      });
      const { sessionBearer: bearer2 } = (await bootRes2.json()) as { sessionBearer: string };

      const req2 = fetch(`${origin2}/api/launcher/start`, {
        method: "POST",
        headers: {
          Origin: origin2,
          Authorization: `Bearer ${bearer2}`,
          "Content-Type": "application/json",
          "Sec-Fetch-Site": "same-origin",
        },
        body: JSON.stringify({
          clientRequestId: "eeeeeeee-2222-4222-8222-222222222222",
          target: { kind: "demo" },
          online: true,
        }),
      }).catch(() => null);

      await factoryEntered;

      // 1st close() aborts factory, surfaces startup teardown failure, retains abortRetryCleanup.
      let firstCloseErr: unknown;
      try {
        await launcher2.close();
      } catch (err) {
        firstCloseErr = err;
      }
      expect(firstCloseErr).toBeInstanceOf(Error);
      expect((firstCloseErr as Error).message).toMatch(/synthetic in-flight custom tunnel teardown failed/);
      await req2;
      expect(abortRetryCalls).toBe(0);

      // 2nd close() invokes abortRetryCleanup, fails once, and retains it.
      await expect(launcher2.close()).rejects.toThrow(/synthetic in-flight custom retryCleanup failed once/);
      expect(abortRetryCalls).toBe(1);

      // 3rd close() invokes abortRetryCleanup again and succeeds cleanly!
      await launcher2.close();
      expect(abortRetryCalls).toBe(2);
    } finally {
      rmSync(tempDir, { recursive: true, force: true });
    }
  });
});

describe("Tunnel startup error diagnostic redaction (synthetic)", () => {
  const SYNTHETIC_SECRETS = {
    bearerPart1: "syn_bearer_partA_",
    bearerPart2: "partB_9876543210",
    apiKeyPart1: "sk-proj-syntheticKey",
    apiKeyPart2: "Tail1234567890abcdef",
    connUser: "synproxyuser",
    connPassPart1: "synPassPart1_",
    connPassPart2: "synPassPart2",
    querySecret: "syn_query_secret_val_42",
    homeUser: "synthetic_alice_dev",
    unterminatedPart1: "syn_unterminated_tok_",
    unterminatedPart2: "tail_fragment_9999",
    pemBodyLine: "MIIEpAIBAAKCAQEA7syntheticPrivateKeyBodyLine1234567890abcd",
    flagTokenPart1: "syn_cli_flag_",
    flagTokenPart2: "secret_token_777",
  };

  function assertNoSecretsLeaked(message: string): void {
    const forbidden = [
      SYNTHETIC_SECRETS.bearerPart1,
      SYNTHETIC_SECRETS.bearerPart2,
      SYNTHETIC_SECRETS.bearerPart1 + SYNTHETIC_SECRETS.bearerPart2,
      SYNTHETIC_SECRETS.apiKeyPart1,
      SYNTHETIC_SECRETS.apiKeyPart2,
      SYNTHETIC_SECRETS.apiKeyPart1 + SYNTHETIC_SECRETS.apiKeyPart2,
      SYNTHETIC_SECRETS.connUser,
      SYNTHETIC_SECRETS.connPassPart1,
      SYNTHETIC_SECRETS.connPassPart2,
      SYNTHETIC_SECRETS.connPassPart1 + SYNTHETIC_SECRETS.connPassPart2,
      SYNTHETIC_SECRETS.querySecret,
      SYNTHETIC_SECRETS.homeUser,
      SYNTHETIC_SECRETS.unterminatedPart1,
      SYNTHETIC_SECRETS.unterminatedPart2,
      SYNTHETIC_SECRETS.unterminatedPart1 + SYNTHETIC_SECRETS.unterminatedPart2,
      SYNTHETIC_SECRETS.pemBodyLine,
      SYNTHETIC_SECRETS.flagTokenPart1,
      SYNTHETIC_SECRETS.flagTokenPart2,
      SYNTHETIC_SECRETS.flagTokenPart1 + SYNTHETIC_SECRETS.flagTokenPart2,
    ];
    for (const secret of forbidden) {
      expect(message).not.toContain(secret);
    }
  }

  function writeSplitSyntheticCredentials(stdout: PassThrough, stderr: PassThrough): void {
    // 1. Bearer token split across writes with ANSI codes embedded inside the line.
    stderr.write(`ERR auth header: Authorization: Bearer \x1b[31m${SYNTHETIC_SECRETS.bearerPart1}`);
    stderr.write(`${SYNTHETIC_SECRETS.bearerPart2}\x1b[0m\n`);
    // 2. API key + personal home path split across writes on stdout.
    stdout.write(`Loading /home/${SYNTHETIC_SECRETS.homeUser}/.config/tunnel with ${SYNTHETIC_SECRETS.apiKeyPart1}`);
    stdout.write(`${SYNTHETIC_SECRETS.apiKeyPart2}\n`);
    // 3. Connection string + query secret split across writes.
    stderr.write(
      `Proxy socks5://${SYNTHETIC_SECRETS.connUser}:${SYNTHETIC_SECRETS.connPassPart1}`,
    );
    stderr.write(
      `${SYNTHETIC_SECRETS.connPassPart2}@proxy.example.test:1080 http://api.example.test/auth?sig=${SYNTHETIC_SECRETS.querySecret}\n`,
    );
    // 4. CLI secret flag split across writes.
    stdout.write(`Running tunnel --authtoken=${SYNTHETIC_SECRETS.flagTokenPart1}`);
    stdout.write(`${SYNTHETIC_SECRETS.flagTokenPart2} --region test\n`);
    // 5. Multi-line PEM private key block.
    stderr.write("-----BEGIN RSA PRIVATE KEY-----\n");
    stderr.write(`${SYNTHETIC_SECRETS.pemBodyLine}\n`);
    stderr.write("-----END RSA PRIVATE KEY-----\n");
    // 6. Unfinished trailing fragment WITHOUT newline containing split credentials.
    stderr.write(`partial token=${SYNTHETIC_SECRETS.unterminatedPart1}`);
    stderr.write(`${SYNTHETIC_SECRETS.unterminatedPart2}`);
  }

  test("CommandTunnelAdapter early exit redacts split credentials and withholds unfinished trailing fragments", async () => {
    const fake = createControlledFakeChild({ exitOnTermDelayMs: 5 });
    const adapter = new CommandTunnelAdapter({
      commandTemplate: "synthetic-tunnel --port {port}",
      startupTimeoutMs: 2000,
      spawnImpl: (() => {
        setTimeout(() => {
          writeSplitSyntheticCredentials(fake.stdout, fake.stderr);
          fake.emitExit(1, null);
        }, 10);
        return fake.proc;
      }) as unknown as typeof spawn,
    });

    let err: unknown;
    try {
      await adapter.start({ localPort: 4173, streamId: "s-cmd-exit-redact" });
    } catch (caught) {
      err = caught;
    }

    expect(err).toBeInstanceOf(Error);
    const message = (err as Error).message;
    expect(message).toMatch(/Tunnel command exited early \(code=1\)/);
    expect(message).toContain("[REDACTED:BEARER]");
    expect(message).toContain("[REDACTED:HOME]");
    expect(message).toContain("[REDACTED:API_KEY]");
    expect(message).toContain("[REDACTED:CREDENTIALS]");
    expect(message).toContain("[REDACTED:QUERY]");
    expect(message).toContain("[REDACTED:PRIVATE_KEY]");
    expect(message).not.toContain("\x1b");
    assertNoSecretsLeaked(message);
  });

  test("CommandTunnelAdapter timeout redacts split credentials and withholds unfinished trailing fragments", async () => {
    const fake = createControlledFakeChild({ exitOnTermDelayMs: 5 });
    const adapter = new CommandTunnelAdapter({
      commandTemplate: "synthetic-tunnel --port {port}",
      startupTimeoutMs: 80,
      spawnImpl: (() => {
        setTimeout(() => {
          writeSplitSyntheticCredentials(fake.stdout, fake.stderr);
        }, 10);
        return fake.proc;
      }) as unknown as typeof spawn,
    });

    let err: unknown;
    try {
      await adapter.start({ localPort: 4173, streamId: "s-cmd-timeout-redact" });
    } catch (caught) {
      err = caught;
    }

    expect(err).toBeInstanceOf(Error);
    const message = (err as Error).message;
    expect(message).toMatch(/Timed out after 80ms waiting for tunnel URL/);
    expect(message).toContain("[REDACTED:BEARER]");
    expect(message).toContain("[REDACTED:HOME]");
    expect(message).toContain("[REDACTED:API_KEY]");
    expect(message).toContain("[REDACTED:CREDENTIALS]");
    expect(message).toContain("[REDACTED:QUERY]");
    expect(message).toContain("[REDACTED:PRIVATE_KEY]");
    expect(message).not.toContain("\x1b");
    assertNoSecretsLeaked(message);
  });

  test("CloudflareTunnelAdapter early exit redacts split credentials and withholds unfinished trailing fragments", async () => {
    const fake = createControlledFakeChild({ exitOnTermDelayMs: 5 });
    const adapter = new CloudflareTunnelAdapter({
      binaryPath: process.execPath,
      startupTimeoutMs: 2000,
      spawnImpl: (() => {
        setTimeout(() => {
          writeSplitSyntheticCredentials(fake.stdout, fake.stderr);
          fake.emitExit(2, null);
        }, 10);
        return fake.proc;
      }) as unknown as typeof spawn,
    });

    let err: unknown;
    try {
      await adapter.start({ localPort: 4173, streamId: "s-cf-exit-redact" });
    } catch (caught) {
      err = caught;
    }

    expect(err).toBeInstanceOf(Error);
    const message = (err as Error).message;
    expect(message).toMatch(/cloudflared exited before publishing a URL \(code=2, signal=null\)/);
    expect(message).toContain("[REDACTED:BEARER]");
    expect(message).toContain("[REDACTED:HOME]");
    expect(message).toContain("[REDACTED:API_KEY]");
    expect(message).toContain("[REDACTED:CREDENTIALS]");
    expect(message).toContain("[REDACTED:QUERY]");
    expect(message).toContain("[REDACTED:PRIVATE_KEY]");
    expect(message).not.toContain("\x1b");
    assertNoSecretsLeaked(message);
  });

  test("CloudflareTunnelAdapter timeout redacts split credentials and withholds unfinished trailing fragments", async () => {
    const fake = createControlledFakeChild({ exitOnTermDelayMs: 5 });
    const adapter = new CloudflareTunnelAdapter({
      binaryPath: process.execPath,
      startupTimeoutMs: 80,
      spawnImpl: (() => {
        setTimeout(() => {
          writeSplitSyntheticCredentials(fake.stdout, fake.stderr);
        }, 10);
        return fake.proc;
      }) as unknown as typeof spawn,
    });

    let err: unknown;
    try {
      await adapter.start({ localPort: 4173, streamId: "s-cf-timeout-redact" });
    } catch (caught) {
      err = caught;
    }

    expect(err).toBeInstanceOf(Error);
    const message = (err as Error).message;
    expect(message).toMatch(/Timed out after 80ms waiting for Cloudflare Quick Tunnel URL/);
    expect(message).toContain("[REDACTED:BEARER]");
    expect(message).toContain("[REDACTED:HOME]");
    expect(message).toContain("[REDACTED:API_KEY]");
    expect(message).toContain("[REDACTED:CREDENTIALS]");
    expect(message).toContain("[REDACTED:QUERY]");
    expect(message).toContain("[REDACTED:PRIVATE_KEY]");
    expect(message).not.toContain("\x1b");
    assertNoSecretsLeaked(message);
  });

  test("TunnelDiagnosticLog bounds size AFTER redaction and suppresses oversized streams fail-closed", () => {
    const boundedLog = new TunnelDiagnosticLog({ maxTotalChars: 200, maxLineChars: 120, maxPendingLineChars: 512 });
    const normalStream = boundedLog.createStreamCollector();

    // Multiple complete lines pushing past maxTotalChars must evict oldest complete lines after redaction.
    for (let i = 0; i < 10; i += 1) {
      normalStream.push(`line-${i}: token=syn_loop_secret_${i}_abcdef123456\n`);
    }

    // Unfinished trailing line with secret is never emitted.
    normalStream.push("unfinished Bearer syn_trailing_unflushed_9999");

    const formatted = boundedLog.format();
    expect(formatted.length).toBeLessThanOrEqual(200);
    expect(formatted).not.toContain("syn_trailing_unflushed_9999");
    for (let i = 0; i < 10; i += 1) {
      expect(formatted).not.toContain(`syn_loop_secret_${i}_abcdef123456`);
    }
    expect(formatted).toContain("line-9: token=[REDACTED:SECRET]");

    // Oversized line carrying a synthetic credential must suppress that line and all subsequent output on the stream.
    const oversizedLog = new TunnelDiagnosticLog({ maxTotalChars: 500, maxLineChars: 120, maxPendingLineChars: 512 });
    const oversizedStream = oversizedLog.createStreamCollector();
    oversizedStream.push("before oversized line\n");
    oversizedStream.push(`${"A".repeat(480)} Bearer syn_oversized_secret_1234567890${"B".repeat(100)}\n`);
    oversizedStream.push("subsequent_after_oversized_should_not_emit\n");

    const oversizedFormatted = oversizedLog.format();
    expect(oversizedFormatted).toContain("before oversized line");
    expect(oversizedFormatted).toContain("[diagnostic output truncated: oversized line omitted]");
    expect(oversizedFormatted).not.toContain("syn_oversized_secret_1234567890");
    expect(oversizedFormatted).not.toContain("subsequent_after_oversized_should_not_emit");
  });

  test("redacts full Authorization/Proxy-Authorization Digest and multi-parameter auth headers in diagnostics and tunnel start() errors", async () => {
    const digestUser = "syn_digest_user_01";
    const digestRealm = "syn-realm-example";
    const digestNonce = "synthetic-nonce-12345";
    const digestCnonce = "synthetic-cnonce-67890";
    const digestOpaque = "synthetic-opaque-abcde";
    const digestResponse = "synthetic-digest-response-45678";
    const proxyNonce = "synthetic-proxy-nonce-98765";
    const proxyResponse = "synthetic-proxy-response-54321";
    const awsCred = "AKIAIOSFODNN7EXAMPLE";
    const awsSig = "synthetic-aws4-signature-hex9999";
    const oauthSig = "synthetic-oauth-sig-7777";
    const negBlob = "YIIFsyntheticNegotiateToken8888";
    const secondCookieVal = "synthetic-session-cookie-after-apikey";
    const extraApiKeyParam = "synthetic-extra-apikey-tail";
    const foldedDigestResp = "synthetic-folded-digest-resp-2468";

    const log = new TunnelDiagnosticLog({ maxTotalChars: 4000, maxLineChars: 512 });
    const collector = log.createStreamCollector();
    collector.push(
      `Authorization: Digest username="${digestUser}", realm="${digestRealm}", nonce="${digestNonce}", uri="/tunnel", cnonce="${digestCnonce}", nc=00000001, qop=auth, opaque="${digestOpaque}", response="${digestResponse}"\n`,
    );
    collector.push(
      `Proxy-Authorization: Digest username="${digestUser}", realm="${digestRealm}", nonce="${proxyNonce}", response="${proxyResponse}"\n`,
    );
    collector.push(
      `Authorization: Digest username="${digestUser}",\n  response="${foldedDigestResp}"\n`,
    );
    collector.push(
      `Authorization: AWS4-HMAC-SHA256 Credential=${awsCred}/20260101/us-east-1/s3/aws4_request, SignedHeaders=host;x-amz-date, Signature=${awsSig}\n`,
    );
    collector.push(
      `Authorization: OAuth oauth_consumer_key="syn_ck", oauth_token="syn_ot", oauth_signature="${oauthSig}"\n`,
    );
    collector.push(`Authorization: Negotiate ${negBlob}\n`);
    collector.push(`Cookie: sk-proj-1234567890abcdef1234567890; sid=${secondCookieVal}\n`);
    collector.push(`X-Api-Key: syn_key_primary extra=${extraApiKeyParam}\n`);

    const formatted = log.format();
    const forbidden = [
      digestUser,
      digestRealm,
      digestNonce,
      digestCnonce,
      digestOpaque,
      digestResponse,
      proxyNonce,
      proxyResponse,
      awsCred,
      awsSig,
      oauthSig,
      negBlob,
      secondCookieVal,
      extraApiKeyParam,
      foldedDigestResp,
    ];
    for (const secret of forbidden) {
      expect(formatted).not.toContain(secret);
    }
    expect(formatted).toContain("Authorization: Digest [REDACTED:AUTH]");
    expect(formatted).toContain("Proxy-Authorization: Digest [REDACTED:AUTH]");
    expect(formatted).toContain("Authorization: AWS4-HMAC-SHA256 [REDACTED:AUTH]");
    expect(formatted).toContain("Authorization: OAuth [REDACTED:AUTH]");
    expect(formatted).toContain("Authorization: Negotiate [REDACTED:AUTH]");
    expect(formatted).toContain("Cookie: [REDACTED:COOKIE]");
    expect(formatted).toContain("X-Api-Key: [REDACTED:SECRET]");

    // Verify end-to-end through CommandTunnelAdapter.start() early exit error.
    const fakeCmd = createControlledFakeChild({ exitOnTermDelayMs: 5 });
    const cmdAdapter = new CommandTunnelAdapter({
      commandTemplate: "synthetic-tunnel --port {port}",
      startupTimeoutMs: 2000,
      spawnImpl: (() => {
        setTimeout(() => {
          fakeCmd.stderr.write(
            `HTTP 407 Proxy-Authorization: Digest username="${digestUser}", realm="${digestRealm}", nonce="${proxyNonce}", cnonce="${digestCnonce}", opaque="${digestOpaque}", response="${proxyResponse}"\n`,
          );
          fakeCmd.stderr.write(
            `HTTP 401 Authorization: Digest username="${digestUser}", realm="${digestRealm}", nonce="${digestNonce}", response="${digestResponse}"\n`,
          );
          fakeCmd.emitExit(1, null);
        }, 10);
        return fakeCmd.proc;
      }) as unknown as typeof spawn,
    });

    let cmdErr: unknown;
    try {
      await cmdAdapter.start({ localPort: 4173, streamId: "s-cmd-digest-redact" });
    } catch (caught) {
      cmdErr = caught;
    }
    expect(cmdErr).toBeInstanceOf(Error);
    const cmdMessage = (cmdErr as Error).message;
    for (const secret of [digestUser, digestRealm, digestNonce, digestCnonce, digestOpaque, digestResponse, proxyNonce, proxyResponse]) {
      expect(cmdMessage).not.toContain(secret);
    }
    expect(cmdMessage).toContain("Proxy-Authorization: Digest [REDACTED:AUTH]");
    expect(cmdMessage).toContain("Authorization: Digest [REDACTED:AUTH]");

    // Verify end-to-end through CloudflareTunnelAdapter.start() early exit error.
    const fakeCf = createControlledFakeChild({ exitOnTermDelayMs: 5 });
    const cfAdapter = new CloudflareTunnelAdapter({
      binaryPath: process.execPath,
      startupTimeoutMs: 2000,
      spawnImpl: (() => {
        setTimeout(() => {
          fakeCf.stderr.write(
            `Authorization: Digest username="${digestUser}", realm="${digestRealm}", nonce="${digestNonce}", cnonce="${digestCnonce}", opaque="${digestOpaque}", response="${digestResponse}"\n`,
          );
          fakeCf.emitExit(1, null);
        }, 10);
        return fakeCf.proc;
      }) as unknown as typeof spawn,
    });

    let cfErr: unknown;
    try {
      await cfAdapter.start({ localPort: 4173, streamId: "s-cf-digest-redact" });
    } catch (caught) {
      cfErr = caught;
    }
    expect(cfErr).toBeInstanceOf(Error);
    const cfMessage = (cfErr as Error).message;
    for (const secret of [digestUser, digestRealm, digestNonce, digestCnonce, digestOpaque, digestResponse]) {
      expect(cfMessage).not.toContain(secret);
    }
    expect(cfMessage).toContain("Authorization: Digest [REDACTED:AUTH]");
  });

  test("oversized PEM opening line suppresses all subsequent key material fail-closed across single and chunked pushes", async () => {
    const keyBodyLine1 = "MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjSYNTHETICKEYBODYLINEONE";
    const keyBodyLine2 = "AgEAAoIBAQC9SYNTHETICKEYBODYLINE2NOTAREALKEYMATERIAL0123456789";

    // Case 1: Single push containing oversized PEM opening line followed by key body and END marker.
    const singleLog = new TunnelDiagnosticLog({ maxTotalChars: 2000, maxLineChars: 256, maxPendingLineChars: 512 });
    const singleStream = singleLog.createStreamCollector();
    singleStream.push("tunnel init failed\n");
    singleStream.push(
      `${"P".repeat(520)} -----BEGIN PRIVATE KEY-----\n${keyBodyLine1}\n${keyBodyLine2}\n-----END PRIVATE KEY-----\nafter_pem_line_on_tainted_stream\n`,
    );
    singleStream.push("later_chunk_key_material_SYNTHETIC_CHUNK_SECRET\n");

    const singleFormatted = singleLog.format();
    expect(singleFormatted).toContain("tunnel init failed");
    expect(singleFormatted).toContain("[diagnostic output truncated: oversized line omitted]");
    expect(singleFormatted).not.toContain(keyBodyLine1);
    expect(singleFormatted).not.toContain(keyBodyLine2);
    expect(singleFormatted).not.toContain("PRIVATE KEY");
    expect(singleFormatted).not.toContain("after_pem_line_on_tainted_stream");
    expect(singleFormatted).not.toContain("SYNTHETIC_CHUNK_SECRET");

    // Case 2: Chunked oversized PEM opening line (first chunk has no newline, exceeds maxPendingLineChars).
    const chunkedLog = new TunnelDiagnosticLog({ maxTotalChars: 2000, maxLineChars: 256, maxPendingLineChars: 512 });
    const chunkedStream = chunkedLog.createStreamCollector();
    chunkedStream.push("Q".repeat(600));
    chunkedStream.push(" -----BEGIN PRIVATE KEY-----\n");
    chunkedStream.push(`${keyBodyLine1}\n`);
    chunkedStream.push(`${keyBodyLine2}\n`);
    chunkedStream.push("-----END PRIVATE KEY-----\n");

    const chunkedFormatted = chunkedLog.format();
    expect(chunkedFormatted).toBe("[diagnostic output truncated: oversized line omitted]");
    expect(chunkedFormatted).not.toContain(keyBodyLine1);
    expect(chunkedFormatted).not.toContain(keyBodyLine2);
    expect(chunkedFormatted).not.toContain("PRIVATE KEY");

    // Case 3: End-to-end via CommandTunnelAdapter with default 16 KiB pending line cap.
    const fake = createControlledFakeChild({ exitOnTermDelayMs: 5 });
    const adapter = new CommandTunnelAdapter({
      commandTemplate: "synthetic-tunnel --port {port}",
      startupTimeoutMs: 2000,
      spawnImpl: (() => {
        setTimeout(() => {
          fake.stderr.write(`${"X".repeat(17_000)} -----BEGIN PRIVATE KEY-----\n`);
          fake.stderr.write(`${keyBodyLine1}\n`);
          fake.stderr.write(`${keyBodyLine2}\n`);
          fake.stderr.write("-----END PRIVATE KEY-----\n");
          fake.emitExit(1, null);
        }, 10);
        return fake.proc;
      }) as unknown as typeof spawn,
    });

    let err: unknown;
    try {
      await adapter.start({ localPort: 4173, streamId: "s-cmd-oversized-pem" });
    } catch (caught) {
      err = caught;
    }
    expect(err).toBeInstanceOf(Error);
    const message = (err as Error).message;
    expect(message).toContain("[diagnostic output truncated: oversized line omitted]");
    expect(message).not.toContain(keyBodyLine1);
    expect(message).not.toContain(keyBodyLine2);
    expect(message).not.toContain("PRIVATE KEY");
  });

  test("preserves multiline secret continuation across blank and whitespace-only lines until an unindented nonempty line arrives", async () => {
    const yamlLine1 = "syn_yaml_secret_part_one_1111";
    const yamlLine2 = "syn_yaml_secret_part_two_2222";
    const yamlLine3 = "syn_yaml_secret_after_tabs_3333";
    const yamlLeadingBlank = "syn_yaml_secret_after_leading_blank_4444";
    const yamlIndentNum1 = "syn_yaml_indent2_part1_5555";
    const yamlIndentNum2 = "syn_yaml_indent2_part2_6666";
    const foldedAuthUser = "syn_folded_user_7777";
    const foldedAuthResp1 = "syn_folded_auth_resp_after_blank_8888";
    const foldedProxyResp = "syn_folded_proxy_resp_after_spaces_9999";

    const log = new TunnelDiagnosticLog({ maxTotalChars: 4000, maxLineChars: 512 });
    const collector = log.createStreamCollector();

    // 1. YAML block scalar with empty blank line, spaces-only line, tab-only line, and ANSI-only blank line.
    collector.push(
      [
        "password: |",
        `  ${yamlLine1}`,
        "",
        `  ${yamlLine2}`,
        "   ",
        "\t  ",
        "\x1b[0m   \x1b[0m",
        `  ${yamlLine3}`,
        "service_host: visible-after-yaml.example.test",
        "",
      ].join("\n"),
    );

    // 2. YAML block scalar with leading blank line immediately after key.
    collector.push(
      [
        "secret: |-",
        "",
        `  ${yamlLeadingBlank}`,
        "region: visible-region-1",
        "",
      ].join("\n"),
    );

    // 3. YAML block scalar with explicit indentation indicator + comment.
    collector.push(
      [
        "api_key: >2- # synthetic block",
        `  ${yamlIndentNum1}`,
        "  ",
        `  ${yamlIndentNum2}`,
        "mode: visible-mode-ok",
        "",
      ].join("\n"),
    );

    // 4. Folded HTTP Authorization and Proxy-Authorization headers with blank and whitespace-only lines.
    collector.push(
      [
        `Authorization: Digest username="${foldedAuthUser}",`,
        "",
        `  response="${foldedAuthResp1}"`,
        "Host: visible-http-host.example.test",
        `Proxy-Authorization: Digest username="${foldedAuthUser}",`,
        "   \t ",
        `  response="${foldedProxyResp}"`,
        "X-Request-Id: visible-req-42",
        "",
      ].join("\n"),
    );

    const formatted = log.format();
    const forbidden = [
      yamlLine1,
      yamlLine2,
      yamlLine3,
      yamlLeadingBlank,
      yamlIndentNum1,
      yamlIndentNum2,
      foldedAuthUser,
      foldedAuthResp1,
      foldedProxyResp,
    ];
    for (const secret of forbidden) {
      expect(formatted).not.toContain(secret);
    }
    expect(formatted).toContain("service_host: visible-after-yaml.example.test");
    expect(formatted).toContain("region: visible-region-1");
    expect(formatted).toContain("mode: visible-mode-ok");
    expect(formatted).toContain("Host: visible-http-host.example.test");
    expect(formatted).toContain("X-Request-Id: visible-req-42");
    expect(formatted).toContain("Authorization: Digest [REDACTED:AUTH]");
    expect(formatted).toContain("Proxy-Authorization: Digest [REDACTED:AUTH]");

    // End-to-end via CommandTunnelAdapter early exit.
    const fake = createControlledFakeChild({ exitOnTermDelayMs: 5 });
    const adapter = new CommandTunnelAdapter({
      commandTemplate: "synthetic-tunnel --port {port}",
      startupTimeoutMs: 2000,
      spawnImpl: (() => {
        setTimeout(() => {
          fake.stderr.write(`password: |\n  ${yamlLine1}\n\n  ${yamlLine2}\nstatus: failed\n`);
          fake.stderr.write(
            `Authorization: Digest username="${foldedAuthUser}",\n   \n  response="${foldedAuthResp1}"\n`,
          );
          fake.emitExit(1, null);
        }, 10);
        return fake.proc;
      }) as unknown as typeof spawn,
    });

    let err: unknown;
    try {
      await adapter.start({ localPort: 4173, streamId: "s-cmd-blank-continuation" });
    } catch (caught) {
      err = caught;
    }
    expect(err).toBeInstanceOf(Error);
    const msg = (err as Error).message;
    expect(msg).not.toContain(yamlLine1);
    expect(msg).not.toContain(yamlLine2);
    expect(msg).not.toContain(foldedAuthUser);
    expect(msg).not.toContain(foldedAuthResp1);
    expect(msg).toContain("status: failed");
  });

  test("redacts complete CLI secret arguments containing commas and other punctuation (quoted, unquoted, and structured)", async () => {
    const log = new TunnelDiagnosticLog({ maxTotalChars: 6000, maxLineChars: 512 });
    const collector = log.createStreamCollector();

    collector.push("Running tunnel --password dummy,tail --region us-east\n");
    collector.push("Running tunnel --token=abc,def:ghi+jkl/mno= --verbose\n");
    collector.push("Running tunnel --secret=s1!b2@c3#d4$e5%f6^g7&h8*i9(j0)k[l]m{n}o;p,q --ok\n");
    collector.push("Running tunnel --api-key key_partA,key_partB:partC+partD/partE= --port 4173 --pid=999\n");
    collector.push("Running tunnel -p short_pw,short_tail --host example.test\n");
    collector.push("Running tunnel -p=short_eq_pw,short_eq_tail --flag\n");
    collector.push('Running tunnel --password "quoted_pw,tail:with+spaces/and=punct" --after-dq\n');
    collector.push('Running tunnel --password "escaped_pw,\\"inner,secret\\",tail_dq" --after-esc\n');
    collector.push("Running tunnel --secret 'single_pw,tail;part+1/2=' --after-sq\n");
    collector.push("Running tunnel --token 'posix_tok'\\''special&1,posix_tail' --after-posix\n");
    collector.push("Running tunnel --password 'concat_sq,head'concat_sq_tail --after-csq\n");
    collector.push('Running tunnel --password "concat_dq,head"concat_dq_tail --after-cdq\n');
    collector.push("Running tunnel --password escaped\\ space_pw,esc_tail --after-bs\n");
    collector.push(
      '{"cmd":"tunnel --password json_pw,json_tail --token=jtok_a,jtok_b:jtok_c+jtok_d/jtok_e=","status":"failed"}\n',
    );
    collector.push('{"args":["--password=arr_pw,arr_tail","--region=eu"]}\n');
    collector.push(
      '{"msg":"failed: --password \\"jesc_pw,jesc_tail with spaces\\" --region ap","code":1}\n',
    );
    collector.push('Running tunnel --password "unterminated_pw,unterm_tail\n');

    const formatted = log.format();
    const forbidden = [
      "dummy",
      "tail",
      "abc,def",
      "def:ghi",
      "ghi+jkl",
      "jkl/mno=",
      "s1!b2",
      "o;p,q",
      "key_partA",
      "key_partB",
      "partC+partD",
      "partE=",
      "short_pw",
      "short_tail",
      "short_eq_pw",
      "short_eq_tail",
      "quoted_pw",
      "with+spaces",
      "escaped_pw",
      "inner,secret",
      "tail_dq",
      "single_pw",
      "part+1/2=",
      "posix_tok",
      "special&1",
      "posix_tail",
      "concat_sq",
      "concat_sq_tail",
      "concat_dq",
      "concat_dq_tail",
      "space_pw",
      "esc_tail",
      "unterminated_pw",
      "unterm_tail",
      "json_pw",
      "json_tail",
      "jtok_a",
      "jtok_b",
      "jtok_c",
      "jtok_d",
      "jtok_e",
      "arr_pw",
      "arr_tail",
      "jesc_pw",
      "jesc_tail",
    ];
    for (const secret of forbidden) {
      expect(formatted).not.toContain(secret);
    }

    expect(formatted).toContain("Running tunnel --password [REDACTED:SECRET] --region us-east");
    expect(formatted).toContain("Running tunnel --token=[REDACTED:SECRET] --verbose");
    expect(formatted).toContain("Running tunnel --secret=[REDACTED:SECRET] --ok");
    expect(formatted).toContain("Running tunnel --api-key [REDACTED:SECRET] --port 4173 --pid=999");
    expect(formatted).toContain("Running tunnel -p [REDACTED:SECRET] --host example.test");
    expect(formatted).toContain("Running tunnel -p=[REDACTED:SECRET] --flag");
    expect(formatted).toContain("Running tunnel --password [REDACTED:SECRET] --after-dq");
    expect(formatted).toContain("Running tunnel --password [REDACTED:SECRET] --after-esc");
    expect(formatted).toContain("Running tunnel --secret [REDACTED:SECRET] --after-sq");
    expect(formatted).toContain("Running tunnel --token [REDACTED:SECRET] --after-posix");
    expect(formatted).toContain("Running tunnel --password [REDACTED:SECRET] --after-csq");
    expect(formatted).toContain("Running tunnel --password [REDACTED:SECRET] --after-cdq");
    expect(formatted).toContain("Running tunnel --password [REDACTED:SECRET] --after-bs");
    expect(formatted).toContain(
      '{"cmd":"tunnel --password [REDACTED:SECRET] --token=[REDACTED:SECRET]","status":"failed"}',
    );
    expect(formatted).toContain('{"args":["--password=[REDACTED:SECRET]","--region=eu"]}');
    expect(formatted).toContain('{"msg":"failed: --password [REDACTED:SECRET] --region ap","code":1}');

    // End-to-end via CloudflareTunnelAdapter early exit.
    const fakeCf = createControlledFakeChild({ exitOnTermDelayMs: 5 });
    const cfAdapter = new CloudflareTunnelAdapter({
      binaryPath: process.execPath,
      startupTimeoutMs: 2000,
      spawnImpl: (() => {
        setTimeout(() => {
          fakeCf.stderr.write("cloudflared --password dummy,tail --token=abc,def:ghi+jkl/mno=\n");
          fakeCf.emitExit(1, null);
        }, 10);
        return fakeCf.proc;
      }) as unknown as typeof spawn,
    });

    let cfErr: unknown;
    try {
      await cfAdapter.start({ localPort: 4173, streamId: "s-cf-cli-comma" });
    } catch (caught) {
      cfErr = caught;
    }
    expect(cfErr).toBeInstanceOf(Error);
    const cfMsg = (cfErr as Error).message;
    expect(cfMsg).toContain("--password [REDACTED:SECRET] --token=[REDACTED:SECRET]");
    expect(cfMsg).not.toContain("dummy");
    expect(cfMsg).not.toContain("tail");
    expect(cfMsg).not.toContain("abc,def");
    expect(cfMsg).not.toContain("jkl/mno=");
  });

  test("redacts mixed shell-quoted CLI secret values without leaking trailing segments or breaking outer JSON delimiters", async () => {
    const log = new TunnelDiagnosticLog({ maxTotalChars: 8000, maxLineChars: 512 });
    const collector = log.createStreamCollector();

    collector.push("Running tool --password dummy' middle 'tail\n");
    collector.push("Running tool --password dummy' middle 'tail --region us-west\n");
    collector.push("Running tool --token=\"a\"'b'c\\ d\n");
    collector.push("Running tool --token=\"a\"'b'c\\ d --next-flag ok\n");
    collector.push('"cmd":"tool --password dummy\' middle \'tail"\n');
    collector.push('{"cmd":"tool --password dummy\' middle \'tail","status":"failed"}\n');
    collector.push('Running tool --password dummy" double_mid "dtail --region eu\n');
    collector.push("Running tool --password \"p1\"'p2'\"p3\"p4\\ p5'p6' --after-mix\n");
    collector.push("WARN: can't connect; tool --password apos_head' apos_mid 'apos_tail --after-apos\n");
    collector.push(
      '{"cmd":"tool --password \\"j1\\\\\\"j2\\"\'j3\'j4\\\\ j5 --region ap","code":1}\n',
    );
    collector.push('{"cmd":"tool --password bs_end_secret\\\\","status":"ok"}\n');

    const formatted = log.format();
    const forbidden = [
      "dummy",
      "middle",
      "tail",
      "double_mid",
      "dtail",
      "\"a\"'b'",
      "p1",
      "p2",
      "p3",
      "p4",
      "p5",
      "p6",
      "apos_head",
      "apos_mid",
      "apos_tail",
      "j1",
      "j2",
      "j3",
      "j4",
      "j5",
      "bs_end_secret",
    ];
    for (const secret of forbidden) {
      expect(formatted).not.toContain(secret);
    }

    expect(formatted).toContain("Running tool --password [REDACTED:SECRET]");
    expect(formatted).toContain("Running tool --password [REDACTED:SECRET] --region us-west");
    expect(formatted).toContain("Running tool --token=[REDACTED:SECRET]");
    expect(formatted).toContain("Running tool --token=[REDACTED:SECRET] --next-flag ok");
    expect(formatted).toContain('"cmd":"tool --password [REDACTED:SECRET]"');
    expect(formatted).toContain('{"cmd":"tool --password [REDACTED:SECRET]","status":"failed"}');
    expect(formatted).toContain("Running tool --password [REDACTED:SECRET] --region eu");
    expect(formatted).toContain("Running tool --password [REDACTED:SECRET] --after-mix");
    expect(formatted).toContain("WARN: can't connect; tool --password [REDACTED:SECRET] --after-apos");
    expect(formatted).toContain('{"cmd":"tool --password [REDACTED:SECRET] --region ap","code":1}');
    expect(formatted).toContain('{"cmd":"tool --password [REDACTED:SECRET]","status":"ok"}');

    // Linear-time (no ReDoS / quadratic backtracking) check on long adversarial inputs.
    const perfLog = new TunnelDiagnosticLog({
      maxTotalChars: 4000,
      maxLineChars: 512,
      maxPendingLineChars: 32_768,
    });
    const perfCollector = perfLog.createStreamCollector();
    const longNonSensitiveFlag = `--${"a-".repeat(4000)}x`;
    const longMixedSecret = `--password ${"a'b\"c\\ ".repeat(1500)}tail_end_marker --region ok`;
    const t0 = performance.now();
    perfCollector.push(`${longNonSensitiveFlag} safe_val\n`);
    perfCollector.push(`${longMixedSecret}\n`);
    const elapsedMs = performance.now() - t0;
    expect(elapsedMs).toBeLessThan(250);
    const perfOut = perfLog.format();
    expect(perfOut).not.toContain("tail_end_marker");
    expect(perfOut).toContain("--password [REDACTED:SECRET] --region ok");
  });

  test("redacts CLI secret flag values stored as separate elements in JSON, single-quoted, and escaped argument arrays", async () => {
    const log = new TunnelDiagnosticLog({ maxTotalChars: 8000, maxLineChars: 512 });
    const collector = log.createStreamCollector();

    collector.push('{"args":["--password","dummy,tail","--region","eu"]}\n');
    collector.push("['--token', 'sec,ret', '--ok', '1']\n");
    collector.push('{"args":["--password","esc_head,\\"quoted_inner\\",esc_tail","--region","eu"]}\n');
    collector.push('{"args":["--password","arr_bs_end\\\\","--region","us"]}\n');
    collector.push("['--password', 'sq_head,\\'sq_quoted\\',sq_tail', '--region', 'ap']\n");
    collector.push('{"msg":"exec [\\"--password\\",\\"jesc_arr_pw,jesc_arr_tail\\",\\"--region\\",\\"eu\\"]"}\n');
    collector.push(
      '{"msg":"exec [\\"--password\\",\\"jesc_q_head,\\\\\\"jesc_q_inner\\\\\\",jesc_q_tail\\",\\"--region\\",\\"eu\\"]"}\n',
    );
    collector.push('args=[\\"--password\\", \\"top_esc_pw,top_esc_tail\\", \\"--region\\", \\"eu\\"]\n');
    collector.push('{"msg":"exec [\'--password\', \'nested_sq_pw,nested_sq_tail\', \'--region\', \'eu\']"}\n');
    collector.push("{'msg': 'exec [\"--password\", \"nested_dq_pw,nested_dq_tail\", \"--region\", \"eu\"]'}\n");
    collector.push('{"args":["-p","short_arr_pw","--api-key","arr_key_val","--port","4173","--pid","999"]}\n');
    collector.push('{"msg":"exec [\\"--password=eq_esc_pw,eq_esc_tail\\",\\"--region=eu\\"]"}\n');

    const formatted = log.format();
    const forbidden = [
      "dummy,tail",
      "dummy",
      "sec,ret",
      "esc_head",
      "quoted_inner",
      "esc_tail",
      "arr_bs_end",
      "sq_head",
      "sq_quoted",
      "sq_tail",
      "jesc_arr_pw",
      "jesc_arr_tail",
      "jesc_q_head",
      "jesc_q_inner",
      "jesc_q_tail",
      "top_esc_pw",
      "top_esc_tail",
      "nested_sq_pw",
      "nested_sq_tail",
      "nested_dq_pw",
      "nested_dq_tail",
      "short_arr_pw",
      "arr_key_val",
      "eq_esc_pw",
      "eq_esc_tail",
    ];
    for (const secret of forbidden) {
      expect(formatted).not.toContain(secret);
    }

    expect(formatted).toContain('{"args":["--password","[REDACTED:SECRET]","--region","eu"]}');
    expect(formatted).toContain("['--token', '[REDACTED:SECRET]', '--ok', '1']");
    expect(formatted).toContain('{"args":["--password","[REDACTED:SECRET]","--region","us"]}');
    expect(formatted).toContain("['--password', '[REDACTED:SECRET]', '--region', 'ap']");
    expect(formatted).toContain('{"msg":"exec [\\"--password\\",\\"[REDACTED:SECRET]\\",\\"--region\\",\\"eu\\"]"}');
    expect(formatted).toContain('args=[\\"--password\\", \\"[REDACTED:SECRET]\\", \\"--region\\", \\"eu\\"]');
    expect(formatted).toContain('{"msg":"exec [\'--password\', \'[REDACTED:SECRET]\', \'--region\', \'eu\']"}');
    expect(formatted).toContain("{'msg': 'exec [\"--password\", \"[REDACTED:SECRET]\", \"--region\", \"eu\"]'}");
    expect(formatted).toContain(
      '{"args":["-p","[REDACTED:SECRET]","--api-key","[REDACTED:SECRET]","--port","4173","--pid","999"]}',
    );
    expect(formatted).toContain('--password=[REDACTED:SECRET]');
    expect(formatted).toContain(',\\"--region=eu\\"]');

    // End-to-end via CommandTunnelAdapter early exit.
    const fake = createControlledFakeChild({ exitOnTermDelayMs: 5 });
    const adapter = new CommandTunnelAdapter({
      commandTemplate: "synthetic-tunnel --port {port}",
      startupTimeoutMs: 2000,
      spawnImpl: (() => {
        setTimeout(() => {
          fake.stderr.write('{"args":["--password","dummy,tail","--region","eu"]}\n');
          fake.stderr.write("['--token', 'sec,ret', '--ok', '1']\n");
          fake.emitExit(1, null);
        }, 10);
        return fake.proc;
      }) as unknown as typeof spawn,
    });

    let err: unknown;
    try {
      await adapter.start({ localPort: 4173, streamId: "s-cmd-json-arg-array" });
    } catch (caught) {
      err = caught;
    }
    expect(err).toBeInstanceOf(Error);
    const msg = (err as Error).message;
    expect(msg).toContain('{"args":["--password","[REDACTED:SECRET]","--region","eu"]}');
    expect(msg).toContain("['--token', '[REDACTED:SECRET]', '--ok', '1']");
    expect(msg).not.toContain("dummy");
    expect(msg).not.toContain("tail");
    expect(msg).not.toContain("sec,ret");
  });

  test("preserves YAML secret continuation across nested indented PEM blocks and tracks PEM mode independently", async () => {
    const beforePemSecret = "syn_yaml_before_pem_1111";
    const indentedPemPrefix = "syn_indented_prefix_before_pem_2222";
    const pemBody1 = "MIIEpAIBAAKCAQEA7syntheticNestedPemBodyLine1_3333";
    const afterPemSecret1 = "syn_yaml_after_pem_line1_4444";
    const afterPemSecret2 = "syn_yaml_after_pem_after_blank_5555";
    const unindentedBodyInIndentedPem = "MIIEpAIBAAKCAQEA7syntheticUnindentedBodyInPem_6666";
    const singleLinePemBody = "MIIEpAIBAAKCAQEA7syntheticSingleLinePemBody_7777";
    const afterSingleLinePemSecret = "syn_yaml_after_single_line_pem_8888";
    const standalonePemBody = "MIIEpAIBAAKCAQEA7syntheticStandalonePemBody_9999";

    const log = new TunnelDiagnosticLog({ maxTotalChars: 6000, maxLineChars: 512 });
    const collector = log.createStreamCollector();

    // 1. Indented PEM block nested inside `password: |` followed by indented secret lines and a blank line.
    collector.push(
      [
        "password: |",
        `  ${beforePemSecret}`,
        `  ${indentedPemPrefix} -----BEGIN PRIVATE KEY-----`,
        `  ${pemBody1}`,
        "  -----END PRIVATE KEY-----",
        `  ${afterPemSecret1}`,
        "",
        `  ${afterPemSecret2}`,
        "service_host: visible-after-nested-pem.example.test",
        "",
      ].join("\n"),
    );

    // 2. Indented PEM BEGIN inside `password: |` followed by UNINDENTED key body and UNINDENTED END.
    collector.push(
      [
        "password: |",
        "  -----BEGIN PRIVATE KEY-----",
        unindentedBodyInIndentedPem,
        "-----END PRIVATE KEY-----",
        "region: visible-after-unindented-pem-body",
        "",
      ].join("\n"),
    );

    // 3. Indented single-line PEM inside `secret: |` followed by more indented secret lines.
    collector.push(
      [
        "secret: |",
        `  -----BEGIN PRIVATE KEY-----${singleLinePemBody}-----END PRIVATE KEY-----`,
        `  ${afterSingleLinePemSecret}`,
        "mode: visible-after-single-line-pem",
        "",
      ].join("\n"),
    );

    // 4. Unindented PEM block immediately after `password: |` (ends continuation, enters normal PEM mode).
    collector.push(
      [
        "password: |",
        `  ${beforePemSecret}`,
        "-----BEGIN RSA PRIVATE KEY-----",
        standalonePemBody,
        "-----END RSA PRIVATE KEY-----",
        "status: visible-after-standalone-pem",
        "",
      ].join("\n"),
    );

    const formatted = log.format();
    const forbidden = [
      beforePemSecret,
      indentedPemPrefix,
      pemBody1,
      afterPemSecret1,
      afterPemSecret2,
      unindentedBodyInIndentedPem,
      singleLinePemBody,
      afterSingleLinePemSecret,
      standalonePemBody,
    ];
    for (const secret of forbidden) {
      expect(formatted).not.toContain(secret);
    }

    expect(formatted).toContain("[REDACTED:PRIVATE_KEY]");
    expect(formatted).toContain("[REDACTED:SECRET]");
    expect(formatted).toContain("service_host: visible-after-nested-pem.example.test");
    expect(formatted).toContain("region: visible-after-unindented-pem-body");
    expect(formatted).toContain("mode: visible-after-single-line-pem");
    expect(formatted).toContain("status: visible-after-standalone-pem");

    // End-to-end via CommandTunnelAdapter early exit.
    const fake = createControlledFakeChild({ exitOnTermDelayMs: 5 });
    const adapter = new CommandTunnelAdapter({
      commandTemplate: "synthetic-tunnel --port {port}",
      startupTimeoutMs: 2000,
      spawnImpl: (() => {
        setTimeout(() => {
          fake.stderr.write(
            [
              "password: |",
              "  -----BEGIN PRIVATE KEY-----",
              `  ${pemBody1}`,
              "  -----END PRIVATE KEY-----",
              `  ${afterPemSecret1}`,
              "service_host: visible-e2e-after-nested-pem.example.test",
              "",
            ].join("\n"),
          );
          fake.emitExit(1, null);
        }, 10);
        return fake.proc;
      }) as unknown as typeof spawn,
    });

    let err: unknown;
    try {
      await adapter.start({ localPort: 4173, streamId: "s-cmd-nested-pem-yaml" });
    } catch (caught) {
      err = caught;
    }
    expect(err).toBeInstanceOf(Error);
    const msg = (err as Error).message;
    expect(msg).not.toContain(pemBody1);
    expect(msg).not.toContain(afterPemSecret1);
    expect(msg).toContain("[REDACTED:PRIVATE_KEY]");
    expect(msg).toContain("[REDACTED:SECRET]");
    expect(msg).toContain("service_host: visible-e2e-after-nested-pem.example.test");
  });
});

describe("CLI startup error shutdown-handler retention across consecutive teardown failures", () => {
  function makeErrno(code: string, message: string): NodeJS.ErrnoException {
    const err = new Error(message) as NodeJS.ErrnoException;
    err.code = code;
    return err;
  }

  test("keeps SIGINT/SIGTERM installed and retains tunnel cleanup across consecutive startup teardown failures until retry succeeds", async () => {
    const session = new SharedStreamSession({
      title: "synthetic-startup-retry",
      publisher: { kind: "custom" },
      scope: { kind: "session", cutoff: { mode: "all" } },
      disclosure: { level: "activity_plus_chat" },
      admissionMode: "manual",
    });
    const guestSidecar = new PeekfeedSidecarServer({
      session,
      port: 0,
      hostToken: "syn-host-tok-1",
      listenerMode: "guest_only",
    });
    const hostServer = new PeekfeedSidecarServer({
      session,
      port: 0,
      hostToken: "syn-host-tok-1",
      listenerMode: "combined",
      guestSidecar,
    });

    try {
      const guestStarted = await guestSidecar.start();
      await hostServer.start();

      // Fail 3 consecutive termination attempts:
      //  1) internal startup timeout teardown inside CommandTunnelAdapter.start()
      //  2) immediate cleanup retry inside handleStartupError()
      //  3) first SIGINT retry
      // Succeed on attempt 4 (SIGTERM retry).
      let termAttempts = 0;
      const fake = createControlledFakeChild({ pid: 9701 });
      const adapter = new CommandTunnelAdapter({
        commandTemplate: "synthetic-tunnel --port {port}",
        startupTimeoutMs: 30,
        spawnImpl: (() => fake.proc) as unknown as typeof spawn,
        terminateOptions: {
          isWindows: false,
          termGraceMs: 25,
          killWaitMs: 25,
          processKill: (_pgid, sig) => {
            if (sig === "SIGTERM") {
              termAttempts += 1;
              if (termAttempts <= 3) {
                throw makeErrno("EPERM", `synthetic EPERM on teardown attempt ${termAttempts}`);
              }
              fake.emitExit(null, "SIGTERM");
              return;
            }
            if (sig === 0 && fake.hasExited()) {
              throw makeErrno("ESRCH", "No such process");
            }
          },
        },
      });

      const tracker = createTransportStartupTracker();
      const signalTarget = new EventEmitter();
      const exits: number[] = [];
      const exitCodes: number[] = [];
      const logs: string[] = [];

      const controller = createShareShutdownController({
        beforeCleanup: () => {
          tracker.abortStartup(new Error("Share shutdown requested"));
        },
        cleanup: () =>
          cleanupShareResources({
            abortStartup: () => tracker.abortStartup(new Error("Share startup interrupted")),
            waitForPendingTransport: () => tracker.waitForPendingStart(),
            getPendingTransportCleanup: () => tracker.getPendingTransportCleanup(),
            clearPendingTransportCleanup: () => tracker.clearPendingTransportCleanup(),
            getRemoveHostMetadata: () => undefined,
            clearRemoveHostMetadata: () => {},
            stopSidecars: () => {
              guestSidecar.stopAndTerminate("stream_stopped");
              hostServer.stopAndTerminate("stream_stopped");
            },
            getAdapterStops: () => [],
            setAdapterStops: () => {},
            getTransportHandle: () => tracker.getTransportHandle(),
            clearTransportHandle: () => tracker.clearTransportHandle(),
            closeGuestSidecar: () => guestSidecar.close(),
            closeHostServer: () => hostServer.close(),
          }),
        isAborted: () => tracker.signal.aborted,
        signalTarget,
        onExit: (code) => {
          exits.push(code);
        },
        onSetExitCode: (code) => {
          exitCodes.push(code);
        },
        onErrorLog: (msg) => {
          logs.push(msg);
        },
        keepaliveIntervalMs: 50,
      });

      controller.installSignals();
      expect(signalTarget.listenerCount("SIGINT")).toBe(1);
      expect(signalTarget.listenerCount("SIGTERM")).toBe(1);

      let startupErr: unknown;
      try {
        await tracker.start((signal, onSpawnedCleanup) =>
          adapter.start({
            localPort: guestStarted.port,
            streamId: session.id,
            expectedLocalPort: guestStarted.port,
            signal,
            onSpawnedCleanup,
          }),
        );
      } catch (err) {
        startupErr = err;
      }

      expect(startupErr).toBeInstanceOf(Error);
      expect(termAttempts).toBe(1);
      expect(fake.hasExited()).toBe(false);
      expect(tracker.getPendingTransportCleanup()).toBeDefined();

      // Startup error cleanup runs attempt #2, which ALSO fails -> must NOT rethrow to main()/process.exit(1),
      // must keep SIGINT/SIGTERM installed, and must retain the pending cleanup handle.
      const outcome = await controller.handleStartupError(startupErr);
      expect(outcome).toEqual({ rethrow: false });
      expect(termAttempts).toBe(2);
      expect(exits).toEqual([]);
      expect(exitCodes).toContain(1);
      expect(controller.hasUnconfirmedTeardown()).toBe(true);
      expect(signalTarget.listenerCount("SIGINT")).toBe(1);
      expect(signalTarget.listenerCount("SIGTERM")).toBe(1);
      expect(tracker.getPendingTransportCleanup()).toBeDefined();
      expect(fake.hasExited()).toBe(false);
      expect(logs.some((m) => m.includes("Cleanup failed:") && m.includes("attempt 2"))).toBe(true);

      // Emit SIGINT -> runs attempt #3, which fails again -> handlers and cleanup handle remain installed.
      signalTarget.emit("SIGINT");
      await new Promise((r) => setTimeout(r, 40));
      expect(termAttempts).toBe(3);
      expect(exits).toEqual([]);
      expect(controller.hasUnconfirmedTeardown()).toBe(true);
      expect(signalTarget.listenerCount("SIGINT")).toBe(1);
      expect(signalTarget.listenerCount("SIGTERM")).toBe(1);
      expect(tracker.getPendingTransportCleanup()).toBeDefined();
      expect(fake.hasExited()).toBe(false);

      // Emit SIGTERM -> runs attempt #4, which succeeds -> tunnel exits, signals detach, exits with code 1.
      signalTarget.emit("SIGTERM");
      await new Promise((r) => setTimeout(r, 40));
      expect(termAttempts).toBe(4);
      expect(fake.hasExited()).toBe(true);
      expect(tracker.getPendingTransportCleanup()).toBeUndefined();
      expect(controller.hasUnconfirmedTeardown()).toBe(false);
      expect(signalTarget.listenerCount("SIGINT")).toBe(0);
      expect(signalTarget.listenerCount("SIGTERM")).toBe(0);
      expect(exits).toEqual([1]);
    } finally {
      await guestSidecar.close().catch(() => {});
      await hostServer.close().catch(() => {});
    }
  });

  test("retains live TransportHandle and signal handlers on post-tunnel startup error until retry succeeds, and detaches immediately when cleanup succeeds", async () => {
    // Case A: Tunnel starts cleanly, later startup step throws, transport.close() fails twice then succeeds on SIGINT.
    let closeAttempts = 0;
    let closed = false;
    const tracker = createTransportStartupTracker();
    await tracker.start(async () => ({
      publicUrl: "https://syn-live-retry.example.test",
      close: async () => {
        closeAttempts += 1;
        if (closeAttempts <= 2) {
          throw new Error(`synthetic close failure #${closeAttempts}`);
        }
        closed = true;
      },
    }));

    const signalTarget = new EventEmitter();
    const exits: number[] = [];
    const logs: string[] = [];

    const controller = createShareShutdownController({
      beforeCleanup: () => tracker.abortStartup(new Error("Share shutdown requested")),
      cleanup: () =>
        cleanupShareResources({
          abortStartup: () => tracker.abortStartup(new Error("Share startup interrupted")),
          waitForPendingTransport: () => tracker.waitForPendingStart(),
          getPendingTransportCleanup: () => tracker.getPendingTransportCleanup(),
          clearPendingTransportCleanup: () => tracker.clearPendingTransportCleanup(),
          getRemoveHostMetadata: () => undefined,
          clearRemoveHostMetadata: () => {},
          stopSidecars: () => {},
          getAdapterStops: () => [],
          setAdapterStops: () => {},
          getTransportHandle: () => tracker.getTransportHandle(),
          clearTransportHandle: () => tracker.clearTransportHandle(),
          closeGuestSidecar: async () => {},
          closeHostServer: async () => {},
        }),
      isAborted: () => tracker.signal.aborted,
      signalTarget,
      onExit: (code) => exits.push(code),
      onSetExitCode: () => {},
      onErrorLog: (msg) => logs.push(msg),
      keepaliveIntervalMs: 50,
    });

    controller.installSignals();

    // Post-tunnel startup step fails -> handleStartupError runs close attempt #1 (fails).
    const firstOutcome = await controller.handleStartupError(new Error("synthetic adapter.watch failure"));
    expect(firstOutcome).toEqual({ rethrow: false });
    expect(closeAttempts).toBe(1);
    expect(closed).toBe(false);
    expect(tracker.getTransportHandle()).toBeDefined();
    expect(signalTarget.listenerCount("SIGINT")).toBe(1);
    expect(signalTarget.listenerCount("SIGTERM")).toBe(1);
    expect(exits).toEqual([]);

    // SIGINT attempt #2 fails -> still installed.
    signalTarget.emit("SIGINT");
    await new Promise((r) => setTimeout(r, 30));
    expect(closeAttempts).toBe(2);
    expect(closed).toBe(false);
    expect(tracker.getTransportHandle()).toBeDefined();
    expect(signalTarget.listenerCount("SIGINT")).toBe(1);
    expect(exits).toEqual([]);

    // SIGINT attempt #3 succeeds -> detached and exits with code 1.
    signalTarget.emit("SIGINT");
    await new Promise((r) => setTimeout(r, 30));
    expect(closeAttempts).toBe(3);
    expect(closed).toBe(true);
    expect(tracker.getTransportHandle()).toBeUndefined();
    expect(signalTarget.listenerCount("SIGINT")).toBe(0);
    expect(signalTarget.listenerCount("SIGTERM")).toBe(0);
    expect(exits).toEqual([1]);

    // Case B: Startup error where cleanup succeeds immediately -> detaches signals and returns { rethrow: true }.
    let cleanCloseCalls = 0;
    const cleanTarget = new EventEmitter();
    const cleanExits: number[] = [];
    const cleanController = createShareShutdownController({
      cleanup: async () => {
        cleanCloseCalls += 1;
      },
      isAborted: () => false,
      signalTarget: cleanTarget,
      onExit: (code) => cleanExits.push(code),
      onSetExitCode: () => {},
      onErrorLog: () => {},
    });
    cleanController.installSignals();
    expect(cleanTarget.listenerCount("SIGINT")).toBe(1);
    const cleanOutcome = await cleanController.handleStartupError(new Error("synthetic startup error"));
    expect(cleanOutcome).toEqual({ rethrow: true });
    expect(cleanCloseCalls).toBe(1);
    expect(cleanTarget.listenerCount("SIGINT")).toBe(0);
    expect(cleanTarget.listenerCount("SIGTERM")).toBe(0);
    expect(cleanExits).toEqual([]);
  });
});

describe("Guest HTTP client redirect rejection (307/308 cross-origin protection)", () => {
  async function startLoopbackServer(
    handler: (req: import("node:http").IncomingMessage, res: import("node:http").ServerResponse) => void,
  ): Promise<{ url: string; close: () => Promise<void> }> {
    const server = createServer(handler);
    await new Promise<void>((resolveListen, rejectListen) => {
      server.once("error", rejectListen);
      server.listen(0, "127.0.0.1", () => resolveListen());
    });
    const addr = server.address();
    if (!addr || typeof addr === "string") {
      throw new Error("Expected numeric loopback address");
    }
    return {
      url: `http://127.0.0.1:${addr.port}`,
      close: () =>
        new Promise<void>((resolveClose) => {
          server.close(() => resolveClose());
        }),
    };
  }

  for (const statusCode of [307, 308] as const) {
    test(`knockAndWaitForApproval rejects ${statusCode} redirect on POST /api/knock and never hits redirect target`, async () => {
      let sinkRequests = 0;
      const sink = await startLoopbackServer((_req, res) => {
        sinkRequests += 1;
        res.writeHead(200, { "Content-Type": "application/json" });
        res.end(JSON.stringify({ guestId: "stolen", guestToken: "stolen", state: "approved" }));
      });
      const redirector = await startLoopbackServer((req, res) => {
        res.writeHead(statusCode, { Location: `${sink.url}${req.url ?? "/"}` });
        res.end();
      });

      try {
        await expect(
          knockAndWaitForApproval(redirector.url, "SyntheticGuest", "synthetic-agent", () => {}),
        ).rejects.toThrow();
        expect(sinkRequests).toBe(0);
      } finally {
        await Promise.all([redirector.close(), sink.close()]);
      }
    });

    test(`knockAndWaitForApproval rejects ${statusCode} redirect on GET /api/knock/:id/status poll and never leaks Bearer token`, async () => {
      let sinkRequests = 0;
      const sink = await startLoopbackServer((_req, res) => {
        sinkRequests += 1;
        res.writeHead(200, { "Content-Type": "application/json" });
        res.end(JSON.stringify({ state: "approved", streamState: "active" }));
      });
      const redirector = await startLoopbackServer((req, res) => {
        if (req.method === "POST" && req.url === "/api/knock") {
          res.writeHead(200, { "Content-Type": "application/json" });
          res.end(
            JSON.stringify({
              guestId: "guest-syn-1",
              guestToken: "syn-guest-bearer-token-do-not-forward",
              state: "pending",
            }),
          );
          return;
        }
        res.writeHead(statusCode, { Location: `${sink.url}${req.url ?? "/"}` });
        res.end();
      });

      try {
        await expect(
          knockAndWaitForApproval(redirector.url, "SyntheticGuest", "synthetic-agent", () => {}),
        ).rejects.toThrow();
        expect(sinkRequests).toBe(0);
      } finally {
        await Promise.all([redirector.close(), sink.close()]);
      }
    });

    test(`RemoteHttpStreamClient rejects ${statusCode} redirects on all authenticated endpoints and never leaks Bearer token`, async () => {
      let sinkRequests = 0;
      const sink = await startLoopbackServer((_req, res) => {
        sinkRequests += 1;
        res.writeHead(200, { "Content-Type": "application/json" });
        res.end(JSON.stringify({ events: [], files: [] }));
      });
      const redirector = await startLoopbackServer((req, res) => {
        res.writeHead(statusCode, { Location: `${sink.url}${req.url ?? "/"}` });
        res.end();
      });

      try {
        const client = new RemoteHttpStreamClient(
          redirector.url,
          "syn-mcp-bearer-token-do-not-forward",
        );
        await expect(client.getStatus()).rejects.toThrow();
        await expect(client.getRecentEvents({ afterSeq: 0, limit: 10 })).rejects.toThrow();
        await expect(client.getDiffSummary()).rejects.toThrow();
        await expect(client.searchEvents("test")).rejects.toThrow();
        expect(sinkRequests).toBe(0);
      } finally {
        await Promise.all([redirector.close(), sink.close()]);
      }
    });
  }
});

describe("Astra review regression tests (Windows taskkill retryability, relative PATH rejection, bounded lock read, quoted URL punctuation)", () => {
  test("Windows startup teardown failure on transient taskkill error preserves shell leader and succeeds on retryCleanup", async () => {
    let taskkillCalls = 0;
    const fake = createControlledFakeChild({ pid: 8881, exitOnTermDelayMs: 0 });
    const adapter = new CommandTunnelAdapter({
      commandTemplate: "synthetic-tunnel --port {port}",
      startupTimeoutMs: 40,
      spawnImpl: (() => fake.proc) as unknown as typeof spawn,
      terminateOptions: {
        isWindows: true,
        termGraceMs: 25,
        taskkill: async (pid) => {
          expect(pid).toBe(8881);
          taskkillCalls += 1;
          if (taskkillCalls === 1) {
            return { code: null, error: new Error("EAGAIN: transient taskkill spawn error") };
          }
          return { code: 0 };
        },
      },
    });

    let caught: TransportTeardownError | undefined;
    try {
      await adapter.start({ localPort: 4173, streamId: "s-win-startup-retry" });
    } catch (err) {
      caught = err as TransportTeardownError;
    }

    expect(caught).toBeDefined();
    expect(caught?.teardownFailed).toBe(true);
    expect(typeof caught?.retryCleanup).toBe("function");
    expect(caught?.message).toMatch(/Timed out/i);
    expect(caught?.message).toMatch(/leaving shell leader alive/i);
    // Must NOT have called leader-only child.kill(), keeping PID ownership pinned for retry.
    expect(taskkillCalls).toBe(1);
    expect(fake.signals).toEqual([]);
    expect(fake.hasExited()).toBe(false);
    expect(fake.stdout.destroyed).toBe(false);

    // Retrying cleanup re-invokes taskkill /T on the still-alive leader and succeeds cleanly.
    await caught!.retryCleanup!();
    expect(taskkillCalls).toBe(2);
    expect(fake.signals).toEqual([]);
    expect(fake.stdout.destroyed).toBe(true);
  });

  test("resolveCloudflaredBinary skips relative and empty PATH entries ('.', './bin', '../bin', '') in favor of absolute PATH entries", () => {
    const tempRoot = mkdtempSync(join(tmpdir(), "peekfeed-cf-relpath-"));
    const prevCwd = process.cwd();
    const prevPath = process.env.PATH;

    try {
      const workspaceDir = join(tempRoot, "workspace");
      const relSubBinDir = join(workspaceDir, "bin");
      const siblingBinDir = join(tempRoot, "sibling-bin");
      const trustedRoot = join(tempRoot, "trusted-root");
      const absPathDir = join(tempRoot, "abs-bin");
      mkdirSync(relSubBinDir, { recursive: true });
      mkdirSync(siblingBinDir, { recursive: true });
      mkdirSync(trustedRoot, { recursive: true });
      mkdirSync(absPathDir, { recursive: true });

      const binName = process.platform === "win32" ? "cloudflared.exe" : "cloudflared";
      const makeExec = (dir: string) => {
        const p = join(dir, binName);
        writeFileSync(p, "#!/bin/sh\nexit 0\n", "utf8");
        if (process.platform !== "win32") {
          chmodSync(p, 0o755);
        }
        return p;
      };

      makeExec(workspaceDir);
      makeExec(relSubBinDir);
      makeExec(siblingBinDir);
      const absBin = makeExec(absPathDir);

      process.chdir(workspaceDir);
      const sep = process.platform === "win32" ? ";" : ":";

      // Only relative / empty PATH entries -> MUST NOT select any workspace/cwd binary.
      process.env.PATH = ["", ".", "./bin", "../sibling-bin", "bin", ""].join(sep);
      expect(resolveCloudflaredBinary({ workspaceDir: trustedRoot })).toBeUndefined();

      // Relative entries before an absolute entry -> MUST skip all relative entries and pick absBin.
      process.env.PATH = ["", ".", "./bin", "../sibling-bin", absPathDir].join(sep);
      expect(resolveCloudflaredBinary({ workspaceDir: trustedRoot })).toBe(resolve(absBin));
    } finally {
      process.chdir(prevCwd);
      if (prevPath === undefined) {
        delete process.env.PATH;
      } else {
        process.env.PATH = prevPath;
      }
      rmSync(tempRoot, { recursive: true, force: true });
    }
  });

  test("publishHostMetadata bounds host.json.lock reads and rejects oversized or huge sparse lock files without OOM", () => {
    const tempRoot = mkdtempSync(join(tmpdir(), "peekfeed-lock-bounded-"));
    try {
      const peekfeedDir = join(tempRoot, ".peekfeed");
      mkdirSync(peekfeedDir, { recursive: true, mode: 0o700 });
      const lockPath = join(peekfeedDir, "host.json.lock");

      const sampleMeta = {
        localUrl: "http://127.0.0.1:4173",
        hostToken: "syn-host-token-bounded-lock",
        ingestUrl: "http://127.0.0.1:4173/api/ingest",
        t3IngestUrl: "http://127.0.0.1:4173/api/ingest/t3",
        shareUrl: "https://bounded-lock.example.test",
        startedAt: Date.now(),
      };

      // Case A: Lock file just above the 4 KiB cap (4097 bytes) is rejected immediately without unlinking.
      writeFileSync(lockPath, "x".repeat(4097), "utf8");
      const startSmall = Date.now();
      expect(() =>
        publishHostMetadata(sampleMeta, tempRoot, { lockTimeoutMs: 2000, staleLockMs: 1 }),
      ).toThrow(/oversized host metadata lock/i);
      expect(Date.now() - startSmall).toBeLessThan(1000);
      expect(existsSync(lockPath)).toBe(true);

      // Case B: Huge 2 GiB sparse lock file is rejected immediately via fstatSync size check with zero large allocation.
      writeFileSync(lockPath, "", "utf8");
      truncateSync(lockPath, 2 * 1024 * 1024 * 1024);
      const startHuge = Date.now();
      expect(() =>
        publishHostMetadata(sampleMeta, tempRoot, { lockTimeoutMs: 2000, staleLockMs: 1 }),
      ).toThrow(/oversized host metadata lock/i);
      expect(Date.now() - startHuge).toBeLessThan(1000);
      expect(statSync(lockPath).size).toBe(2 * 1024 * 1024 * 1024);

      // Case C: Normal small stale lock file (well under 4 KiB) is still inspected and reclaimed normally.
      writeFileSync(
        lockPath,
        `${JSON.stringify({ pid: 999_999_991, owner: "dead", token: "tok", createdAt: 1 })}\n`,
        "utf8",
      );
      const cleanup = publishHostMetadata(sampleMeta, tempRoot, {
        lockTimeoutMs: 1000,
        staleLockMs: 50,
      });
      try {
        expect(existsSync(cleanup.hostMetaPath)).toBe(true);
      } finally {
        cleanup();
      }
    } finally {
      rmSync(tempRoot, { recursive: true, force: true });
    }
  });

  test("TunnelDiagnosticLog redacts curl credentials before literal masks obscure the flag", () => {
    for (const literalSecretMasker of [
      EnvLiteralMasker.fromExactLiterals(["curl -u"]),
      (line: string) => line.replace("curl -u", "[REDACTED:ENV]"),
    ]) {
      const log = new TunnelDiagnosticLog({ literalSecretMasker });
      const stream = log.createStreamCollector();
      stream.push("curl -u alice:buttercup https://example.test/inline\n");
      stream.push("curl -u " + "\\\n");
      stream.push("  alice:buttercup https://example.test/continued\n");
      const output = log.format();

      expect(output).not.toContain("alice");
      expect(output).not.toContain("buttercup");
      expect(output).not.toContain("curl -u");
      expect(output).toContain("[REDACTED:ENV] [REDACTED:CREDENTIALS] https://example.test/inline");
      expect(output).toContain("[REDACTED:CREDENTIALS] https://example.test/continued");
    }
  });

  test("TunnelDiagnosticLog rejects opaque mask output that changes curl credentials", () => {
    const log = new TunnelDiagnosticLog({
      literalSecretMasker: (line) => line.replace("curl -u", "alice:buttercup"),
    });
    log.createStreamCollector().push("curl -u alice:buttercup https://example.test/inline\n");

    expect(log.format()).toBe("[REDACTED:ENV]");
  });

  test("TunnelDiagnosticLog suppresses uncertain curl continuations after oversized lines", () => {
    const longText = "x".repeat(300);
    const cases = [
      [`${longText} curl -u \\\n`],
      [longText, " curl --us", "er \\ \t\r", "\n"],
      ['curl -sLu "prefix', longText, '\n'],
      ['curl "-u" ', longText.replaceAll("x", " "), "\n"],
      ['curl --user "start\n', longText, "\n"],
    ];

    for (const chunks of cases) {
      const log = new TunnelDiagnosticLog({
        maxPendingLineChars: 256,
        continueAfterOversizedLine: true,
      });
      const stream = log.createStreamCollector();
      stream.push("Before overflow\n");
      for (const chunk of chunks) stream.push(chunk);
      stream.push("alice:buttercup\n");
      expect(log.format()).toContain("Before overflow");
      expect(log.format()).toContain("oversized line omitted");
      expect(log.format()).not.toContain("alice:buttercup");
    }

    const log = new TunnelDiagnosticLog({
      maxPendingLineChars: 256,
      continueAfterOversizedLine: true,
    });
    log.createStreamCollector().push(`${longText} setup-update\nAfter safe overflow\n`);
    expect(log.format()).toContain("After safe overflow");
  });

  test("TunnelDiagnosticLog projects a multiline literal mask over the original curl continuation", () => {
    const log = new TunnelDiagnosticLog({
      literalSecretMasker: EnvLiteralMasker.fromExactLiterals(["notice\ncurl -u"]),
    });
    const stream = log.createStreamCollector();
    stream.push("notice\ncurl -u " + "\\\n");
    stream.push("  alice:buttercup https://example.test/continued\n");

    expect(log.format()).not.toContain("alice:buttercup");
    expect(log.format()).toContain("[REDACTED:CREDENTIALS] https://example.test/continued");
  });

  test("TunnelDiagnosticLog preserves relative query redaction when a literal masks the path", () => {
    const log = new TunnelDiagnosticLog({
      literalSecretMasker: EnvLiteralMasker.fromExactLiterals(["/share"]),
    });
    log.createStreamCollector().push("Visit /share?route=buttercup.\n");

    expect(log.format()).toContain("[REDACTED:ENV]?[REDACTED:QUERY]");
    expect(log.format()).not.toContain("buttercup");
  });

  test("CommandTunnelAdapter preserves trailing URL punctuation inside wrapped URLs while still trimming unquoted framing", async () => {
    const cases: Array<{
      id: string;
      chunks: string[];
      expected: string;
      urlPattern?: RegExp;
    }> = [
      {
        id: "s-dq-bang",
        chunks: ['"https://demo.example.test/?route=blue!"\n'],
        expected: "https://demo.example.test/?route=blue!",
      },
      {
        id: "s-json-bang",
        chunks: ['{"url":"https://demo.example.test/prefix?route=blue!"}'],
        expected: "https://demo.example.test/prefix?route=blue!",
      },
      {
        id: "s-sq-bang",
        chunks: ["URL='https://demo.example.test/?route=blue!'\n"],
        expected: "https://demo.example.test/?route=blue!",
      },
      {
        id: "s-bt-bang",
        chunks: ["Ready: `https://demo.example.test/?route=blue!`\n"],
        expected: "https://demo.example.test/?route=blue!",
      },
      {
        id: "s-dq-trailing-punct-set",
        chunks: ['{"url":"https://demo.example.test/live?msg=done."}'],
        expected: "https://demo.example.test/live?msg=done.",
      },
      {
        id: "s-dq-trailing-comma",
        chunks: ['{"url":"https://demo.example.test/live?items=a,b,"}'],
        expected: "https://demo.example.test/live?items=a,b,",
      },
      {
        id: "s-dq-chunk-split-before-close-quote",
        chunks: ['{"url":"https://demo.example.test/?route=blue!', '"}'],
        expected: "https://demo.example.test/?route=blue!",
      },
      {
        id: "s-dq-chunk-split-before-bang",
        chunks: ['{"url":"https://demo.example.test/?route=blue', '!"}'],
        expected: "https://demo.example.test/?route=blue!",
      },
      {
        id: "s-dq-custom-pattern-consuming-quote",
        chunks: ['"https://demo.example.test/?route=blue!"\n'],
        expected: "https://demo.example.test/?route=blue!",
        urlPattern: /https:\/\/\S+/,
      },
      {
        id: "s-paren-bang",
        chunks: ["(https://demo.example.test/?route=blue!)\n"],
        expected: "https://demo.example.test/?route=blue!",
      },
      {
        id: "s-bracket-comma-outside-period",
        chunks: ["[https://demo.example.test/?route=blue,].\n"],
        expected: "https://demo.example.test/?route=blue,",
      },
      {
        id: "s-single-quote-bang-outside-bang",
        chunks: ["'https://demo.example.test/?route=blue!'!\n"],
        expected: "https://demo.example.test/?route=blue!",
      },
      {
        id: "s-angle-bang-outside-period",
        chunks: ["<https://demo.example.test/?route=blue!>.\n"],
        expected: "https://demo.example.test/?route=blue!",
      },
      {
        id: "s-nested-bracket-bang",
        chunks: ["([https://demo.example.test/?route=blue!", "])\n"],
        expected: "https://demo.example.test/?route=blue!",
      },
      {
        id: "s-nested-angle-bang",
        chunks: ['("<https://demo.example.test/?route=blue!>")\n'],
        expected: "https://demo.example.test/?route=blue!",
      },
      {
        id: "s-nested-paren-bang",
        chunks: ["((https://demo.example.test/?route=blue!))\n"],
        expected: "https://demo.example.test/?route=blue!",
      },
      {
        id: "s-unquoted-sentence-bang-still-trimmed",
        chunks: ["Visit https://demo.example.test/?route=blue!\n"],
        expected: "https://demo.example.test/?route=blue",
      },
      {
        id: "s-quoted-sentence-not-quoted-url-still-trimmed",
        chunks: ['"Visit https://demo.example.test/live."\n'],
        expected: "https://demo.example.test/live",
      },
    ];

    for (const { id, chunks, expected, urlPattern } of cases) {
      const fake = createControlledFakeChild({ exitOnTermDelayMs: 5 });
      const adapter = new CommandTunnelAdapter({
        commandTemplate: "synthetic-tunnel --port {port}",
        startupTimeoutMs: 2000,
        urlPattern,
        spawnImpl: (() => {
          chunks.forEach((chunk, idx) => {
            setTimeout(() => fake.stdout.write(chunk), 5 + idx * 15);
          });
          return fake.proc;
        }) as unknown as typeof spawn,
      });

      const handle = await adapter.start({ localPort: 4173, streamId: id });
      expect(handle.publicUrl).toBe(expected);
      await handle.close();
    }
  });
});

describe("Astra re-review regression tests (multi-line arg arrays, spaced quoted --flag=value, quoted flag names, POSIX FIFO O_NONBLOCK, Windows forward-slash UNC PATH)", () => {
  test("Finding 1: redacts values in pretty-printed multi-line argument arrays (double-quoted, single-quoted, escaped-quote, comments, and clearing on ])", () => {
    const log = new TunnelDiagnosticLog({ maxTotalChars: 8000, maxLineChars: 512 });
    const collector = log.createStreamCollector();

    // 1. Pretty-printed JSON array: JSON.stringify(["--password", "dummy"], null, 2)
    collector.push(`${JSON.stringify(["--password", "dummy"], null, 2)}\n`);

    // 2. Multi-element pretty-printed JSON array with subsequent non-secret args and chained flags
    collector.push(
      `${JSON.stringify(
        {
          args: ["--password", "ml_secret_alpha phrase", "--region", "eu", "--token", "ml_tok_beta"],
        },
        null,
        2,
      )}\n`,
    );

    // 3. Single-quoted pretty-printed JS/Python array with trailing comments and blank line
    collector.push(
      [
        "[",
        "  '--password', // auth password",
        "",
        "  // value follows",
        "  'ml_sq_secret_gamma',",
        "  '--region',",
        "  'us-east'",
        "]",
        "",
      ].join("\n"),
    );

    // 4. Escaped-quote multi-line array (`\"--password\",\n  \"dummy\"`)
    collector.push(
      [
        "[",
        '  \\"--password\\",',
        '  \\"ml_esc_secret_delta\\",',
        '  \\"--region\\",',
        '  \\"ap\\"',
        "]",
        "",
      ].join("\n"),
    );

    // 5. Chained flag on the same line as the pending secret value
    collector.push(
      [
        '["--password",',
        '  "ml_chain_pw_1", "--token",',
        '  "ml_chain_tok_2"',
        "]",
        "",
      ].join("\n"),
    );

    // 6. Pending state clears on `]` so a subsequent quoted string is NOT falsely redacted
    collector.push(
      [
        "[",
        '  "--password",',
        "]",
        '"visible_after_closing_bracket"',
        "",
      ].join("\n"),
    );

    // 7. JSON object field with `"flag": "--password",` does NOT trigger array value redaction on next line
    collector.push(
      [
        "{",
        '  "flag": "--password",',
        '  "status": "visible_json_sibling"',
        "}",
        "",
      ].join("\n"),
    );

    // 8. Multiline block comment after array flag with secret on the line after `*/`
    collector.push(
      [
        "[",
        '  "--password", /* multiline block comment',
        "  auth comment body",
        "  */",
        '  "ml_bc_secret_after_close",',
        '  "--region",',
        '  "eu-west"',
        "]",
        "",
      ].join("\n"),
    );

    // 9. Multiline block comment with secret on the SAME line right after `*/`, plus inline single-line block comment
    collector.push(
      [
        "[",
        '  "--password", /* multiline',
        '  comment tail */ "ml_bc_secret_same_line",',
        '  "--token", /* inline */ "ml_bc_inline_same_line"',
        "]",
        "",
      ].join("\n"),
    );

    // 10. Multiple consecutive block comments (including blank lines inside), trailing `//` comment, and chained flag after `*/`
    collector.push(
      [
        "[",
        '  "--password", /* first block line 1',
        "",
        "  first block line 3 */ /* second block line 1",
        "  second block line 2 */ // trailing line comment",
        '  "ml_bc_multi_comment_pw", "--token", /* chained open',
        '  chained close */ "ml_bc_chained_tok"',
        "]",
        "",
      ].join("\n"),
    );

    // 11. Escaped-quote array across multiline block comment
    collector.push(
      [
        "[",
        '  \\"--password\\", /* escaped multiline',
        '  block comment */ \\"ml_bc_esc_secret\\"',
        "]",
        "",
      ].join("\n"),
    );

    // 12. Block comment closing before `]` clears pending state so subsequent strings stay visible
    collector.push(
      [
        "[",
        '  "--password", /* closes before bracket',
        "  */ ]",
        '"visible_after_bc_closing_bracket"',
        "",
      ].join("\n"),
    );

    // 13. Non-array JSON object field with multiline block comment does NOT redact next line
    collector.push(
      [
        "{",
        '  "flag": "--password", /* non-array comment',
        "  end */",
        '  "status": "visible_after_non_array_bc"',
        "}",
        "",
      ].join("\n"),
    );

    const formatted = log.format();
    for (const secret of [
      "dummy",
      "ml_secret_alpha",
      "ml_tok_beta",
      "ml_sq_secret_gamma",
      "ml_esc_secret_delta",
      "ml_chain_pw_1",
      "ml_chain_tok_2",
      "ml_bc_secret_after_close",
      "ml_bc_secret_same_line",
      "ml_bc_inline_same_line",
      "ml_bc_multi_comment_pw",
      "ml_bc_chained_tok",
      "ml_bc_esc_secret",
    ]) {
      expect(formatted).not.toContain(secret);
    }

    expect(formatted).toContain('[\n  "--password",\n  "[REDACTED:SECRET]"\n]');
    expect(formatted).toContain('    "--password",\n    "[REDACTED:SECRET]",\n    "--region",\n    "eu",\n    "--token",\n    "[REDACTED:SECRET]"');
    expect(formatted).toContain("  '[REDACTED:SECRET]',\n  '--region',\n  'us-east'");
    expect(formatted).toContain('  \\"--password\\",\n  \\"[REDACTED:SECRET]\\",\n  \\"--region\\",\n  \\"ap\\"');
    expect(formatted).toContain('  "[REDACTED:SECRET]", "--token",\n  "[REDACTED:SECRET]"');
    expect(formatted).toContain('"visible_after_closing_bracket"');
    expect(formatted).toContain('"status": "visible_json_sibling"');
    expect(formatted).toContain('  */\n  "[REDACTED:SECRET]",\n  "--region",\n  "eu-west"');
    expect(formatted).toContain('  comment tail */ "[REDACTED:SECRET]",');
    expect(formatted).toContain('  "--token", /* inline */ "[REDACTED:SECRET]"');
    expect(formatted).toContain('  "[REDACTED:SECRET]", "--token", /* chained open\n  chained close */ "[REDACTED:SECRET]"');
    expect(formatted).toContain('  block comment */ \\"[REDACTED:SECRET]\\"');
    expect(formatted).toContain('"visible_after_bc_closing_bracket"');
    expect(formatted).toContain('"status": "visible_after_non_array_bc"');
  });

  test("Finding 2: redacts complete value with internal spaces inside quoted and escaped-quote --flag=value tokens", () => {
    const log = new TunnelDiagnosticLog({ maxTotalChars: 8000, maxLineChars: 512 });
    const collector = log.createStreamCollector();

    collector.push('["--password=dummy phrase"]\n');
    collector.push('"--password=dummy phrase"\n');
    collector.push("'--password=sq spaced secret'\n");
    collector.push('Running tool "--password=cli spaced secret" --region eu\n');
    collector.push('{"args":["--password=arr_pw_one arr_pw_two","--region=eu"]}\n');
    collector.push('{"args":["--password=arr_esc \\"inner_word\\" arr_end","--region=us"]}\n');
    collector.push('{"msg":"exec [\\"--password=jesc_sp_one jesc_sp_two\\",\\"--region=ap\\"]"}\n');
    collector.push('{"msg":"exec [\'--password=nested_sq_one nested_sq_two\',\'--region=ca\']"}\n');

    const formatted = log.format();
    for (const secret of [
      "dummy",
      "phrase",
      "sq spaced secret",
      "spaced",
      "cli spaced secret",
      "arr_pw_one",
      "arr_pw_two",
      "arr_esc",
      "inner_word",
      "arr_end",
      "jesc_sp_one",
      "jesc_sp_two",
      "nested_sq_one",
      "nested_sq_two",
    ]) {
      expect(formatted).not.toContain(secret);
    }

    expect(formatted).toContain('["--password=[REDACTED:SECRET]"]');
    expect(formatted).toContain('"--password=[REDACTED:SECRET]"');
    expect(formatted).toContain("'--password=[REDACTED:SECRET]'");
    expect(formatted).toContain('Running tool "--password=[REDACTED:SECRET]" --region eu');
    expect(formatted).toContain('{"args":["--password=[REDACTED:SECRET]","--region=eu"]}');
    expect(formatted).toContain('{"args":["--password=[REDACTED:SECRET]","--region=us"]}');
    expect(formatted).toContain('{"msg":"exec [\\"--password=[REDACTED:SECRET]');
    expect(formatted).toContain(',\\"--region=ap\\"]"}');
    expect(formatted).toContain('{"msg":"exec [\'--password=[REDACTED:SECRET]\',\'--region=ca\']"}');
  });

  test("Finding 3: redacts values following quoted flag names (double-quoted, single-quoted, and escaped-quote)", () => {
    const log = new TunnelDiagnosticLog({ maxTotalChars: 8000, maxLineChars: 512 });
    const collector = log.createStreamCollector();

    collector.push('tool "--password" dummy --region eu\n');
    collector.push("tool '--token' secretval --ok\n");
    collector.push('tool "--password" "quoted dummy phrase" --after-qflag\n');
    collector.push("tool '--secret' 'sq secret phrase' --after-sqflag\n");
    collector.push('tool \\"--password\\" esc_dummy --after-escflag\n');
    collector.push('{"cmd":"tool \\"--password\\" json_esc_dummy --region ap"}\n');
    collector.push('{"cmd":"tool \\"--password\\" \\"json_esc_quoted phrase\\" --region us"}\n');
    collector.push('{"cmd":"tool \'--token\' \'json_sq_quoted phrase\' --region ca"}\n');
    collector.push('tool "-p" short_qflag_pw --host example.test\n');
    collector.push('tool "--password"=eq_after_qflag --after-eqq\n');
    collector.push('tool "--password" qfirst "--token" qsecond --tail ok\n');

    const formatted = log.format();
    for (const secret of [
      "dummy",
      "secretval",
      "quoted dummy phrase",
      "sq secret phrase",
      "esc_dummy",
      "json_esc_dummy",
      "json_esc_quoted",
      "json_sq_quoted",
      "short_qflag_pw",
      "eq_after_qflag",
      "qfirst",
      "qsecond",
    ]) {
      expect(formatted).not.toContain(secret);
    }

    expect(formatted).toContain('tool "--password" [REDACTED:SECRET] --region eu');
    expect(formatted).toContain("tool '--token' [REDACTED:SECRET] --ok");
    expect(formatted).toContain('tool "--password" [REDACTED:SECRET] --after-qflag');
    expect(formatted).toContain("tool '--secret' [REDACTED:SECRET] --after-sqflag");
    expect(formatted).toContain('tool \\"--password\\" [REDACTED:SECRET] --after-escflag');
    expect(formatted).toContain('{"cmd":"tool \\"--password\\" [REDACTED:SECRET] --region ap"}');
    expect(formatted).toContain('{"cmd":"tool \\"--password\\" [REDACTED:SECRET] --region us"}');
    expect(formatted).toContain('{"cmd":"tool \'--token\' [REDACTED:SECRET] --region ca"}');
    expect(formatted).toContain('tool "-p" [REDACTED:SECRET] --host example.test');
    expect(formatted).toContain('tool "--password"=[REDACTED:SECRET] --after-eqq');
    expect(formatted).toContain('tool "--password" [REDACTED:SECRET] "--token" [REDACTED:SECRET] --tail ok');
  });

  posixTest(
    "Finding 4: publishHostMetadata lock inspection and cleanup open with O_NONBLOCK and never hang when swapped with a POSIX FIFO",
    () => {
      const tempRoot = mkdtempSync(join(tmpdir(), "peekfeed-fifo-nonblock-"));
      try {
        const peekfeedDir = join(tempRoot, ".peekfeed");
        mkdirSync(peekfeedDir, { recursive: true, mode: 0o700 });
        const lockPath = join(peekfeedDir, "host.json.lock");
        const hostMetaPath = join(peekfeedDir, "host.json");

        const sampleMeta = {
          localUrl: "http://127.0.0.1:4173",
          hostToken: "syn-host-token-fifo-nonblock",
          ingestUrl: "http://127.0.0.1:4173/api/ingest",
          t3IngestUrl: "http://127.0.0.1:4173/api/ingest/t3",
          shareUrl: "https://fifo-nonblock.example.test",
          startedAt: Date.now(),
        };

        const createFifo = (targetPath: string) => {
          const res = spawnSync("mkfifo", [targetPath], { encoding: "utf8" });
          expect(res.status).toBe(0);
        };

        // Case A: Regular host.json.lock is swapped with a POSIX FIFO between lstatSync and openSync.
        // Without O_NONBLOCK, openSync(O_RDONLY | O_NOFOLLOW) on a FIFO with no writer blocks forever.
        writeFileSync(
          lockPath,
          `${JSON.stringify({ pid: process.pid, owner: "synthetic", token: "tok", createdAt: Date.now() })}\n`,
          "utf8",
        );
        let lockSwapped = false;
        const tLockStart = Date.now();
        expect(() =>
          publishHostMetadata(sampleMeta, tempRoot, {
            lockTimeoutMs: 1000,
            staleLockMs: 10_000,
            onBeforeLockOpen: () => {
              if (!lockSwapped) {
                lockSwapped = true;
                unlinkSync(lockPath);
                createFifo(lockPath);
              }
            },
          }),
        ).toThrow(/Refusing to use symlinked or non-file host metadata lock/i);
        expect(lockSwapped).toBe(true);
        expect(Date.now() - tLockStart).toBeLessThan(1000);
        expect(lstatSync(lockPath).isFIFO()).toBe(true);
        unlinkSync(lockPath);

        // Case B: Regular host.json is swapped with a POSIX FIFO between lstatSync and openSync during cleanup.
        // Without O_NONBLOCK, cleanup would block forever; with O_NONBLOCK it returns immediately and leaves the FIFO untouched.
        let metaSwapped = false;
        const cleanup = publishHostMetadata(sampleMeta, tempRoot, {
          lockTimeoutMs: 1000,
          staleLockMs: 10_000,
          onBeforeCleanupOpen: () => {
            if (!metaSwapped) {
              metaSwapped = true;
              unlinkSync(hostMetaPath);
              createFifo(hostMetaPath);
            }
          },
        });
        const tCleanupStart = Date.now();
        cleanup();
        expect(metaSwapped).toBe(true);
        expect(Date.now() - tCleanupStart).toBeLessThan(1000);
        expect(lstatSync(hostMetaPath).isFIFO()).toBe(true);
      } finally {
        rmSync(tempRoot, { recursive: true, force: true });
      }
    },
  );

  test("Finding 5: isAbsolutePathEntry accepts Windows forward-slash UNC entries while still rejecting relative entries", () => {
    // Valid Windows absolute entries: drive-qualified, backslash UNC, and forward-slash UNC.
    expect(isAbsolutePathEntry("//server/share/bin", "win32")).toBe(true);
    expect(isAbsolutePathEntry("//server/share", "win32")).toBe(true);
    expect(isAbsolutePathEntry("\\\\server\\share\\bin", "win32")).toBe(true);
    expect(isAbsolutePathEntry("\\\\server\\share", "win32")).toBe(true);
    expect(isAbsolutePathEntry("C:\\tools\\bin", "win32")).toBe(true);
    expect(isAbsolutePathEntry("C:/tools/bin", "win32")).toBe(true);

    // Invalid / relative / drive-relative / malformed UNC entries on Windows.
    for (const invalid of [
      "",
      ".",
      "./bin",
      "../bin",
      ".\\bin",
      "..\\bin",
      "bin",
      "C:rel",
      "C:relative\\bin",
      "\\relative",
      "/relative",
      "//",
      "///share/bin",
      "//server/",
      "//server",
      "\\\\",
      "\\\\\\share\\bin",
      "\\\\server\\",
      "\\\\server",
    ]) {
      expect(isAbsolutePathEntry(invalid, "win32")).toBe(false);
    }

    // POSIX behavior remains intact.
    expect(isAbsolutePathEntry("/usr/local/bin", "linux")).toBe(true);
    expect(isAbsolutePathEntry(".", "linux")).toBe(false);
    expect(isAbsolutePathEntry("./bin", "linux")).toBe(false);
    expect(isAbsolutePathEntry("", "linux")).toBe(false);
  });
});

describe("Astra PR #26 review hardening (TUI shutdown, verifyPublicInfo, MCP banner)", () => {
  test("Finding 1: beforeCleanup failure still tears down transport, both HTTP listeners, and metadata, and aggregates errors", async () => {
    // Case A: beforeCleanup throws (e.g. terminal raw-mode restore error), while resource cleanup succeeds.
    const sessionA = new SharedStreamSession({
      id: "s-before-cleanup-a",
      title: "BeforeCleanup failure case A",
      admissionMode: "auto",
      disclosure: { level: "all" },
    });
    const guestA = new PeekfeedSidecarServer({
      session: sessionA,
      port: 0,
      hostToken: "synth-host-token-bc-a",
      listenerMode: "guest_only",
    });
    const hostA = new PeekfeedSidecarServer({
      session: sessionA,
      port: 0,
      hostToken: "synth-host-token-bc-a",
      listenerMode: "combined",
      guestSidecar: guestA,
    });
    const guestStartedA = await guestA.start();
    const hostStartedA = await hostA.start();

    let metaRemovesA = 0;
    let transportClosesA = 0;
    let beforeCallsA = 0;
    let successCallsA = 0;
    const failureErrorsA: Error[] = [];
    let removeMetaA: (() => void) | undefined = () => {
      metaRemovesA += 1;
    };
    let transportA: { mode: "local_tunnel"; publicUrl: string; close: () => Promise<void> } | undefined = {
      mode: "local_tunnel",
      publicUrl: "https://before-cleanup-a.example.test",
      close: async () => {
        transportClosesA += 1;
      },
    };
    let stopTuiA: (() => void) | undefined = () => {
      beforeCallsA += 1;
      throw new Error("synthetic setRawMode EIO");
    };

    try {
      const shutdownA = createShutdownHandler({
        beforeCleanup: () => {
          const stop = stopTuiA;
          stopTuiA = undefined;
          stop?.();
        },
        cleanup: () =>
          cleanupShareResources({
            getRemoveHostMetadata: () => removeMetaA,
            clearRemoveHostMetadata: () => {
              removeMetaA = undefined;
            },
            stopSidecars: () => {
              guestA.stopAndTerminate("stream_stopped");
              hostA.stopAndTerminate("stream_stopped");
            },
            getAdapterStops: () => [],
            setAdapterStops: () => {},
            getTransportHandle: () => transportA,
            clearTransportHandle: () => {
              transportA = undefined;
            },
            closeGuestSidecar: () => guestA.close(),
            closeHostServer: () => hostA.close(),
          }),
        onSuccess: () => {
          successCallsA += 1;
        },
        onFailure: (err) => {
          failureErrorsA.push(err);
        },
      });

      await expect(shutdownA()).rejects.toThrow(/synthetic setRawMode EIO/);
      expect(beforeCallsA).toBe(1);
      // Even though beforeCleanup threw, transport, metadata, and BOTH HTTP listeners MUST be torn down!
      expect(transportClosesA).toBe(1);
      expect(transportA).toBeUndefined();
      expect(metaRemovesA).toBe(1);
      expect(removeMetaA).toBeUndefined();
      await expect(fetch(`${guestStartedA.localUrl}/api/info`)).rejects.toThrow();
      await expect(fetch(`${hostStartedA.localUrl}/api/info`)).rejects.toThrow();
      expect(successCallsA).toBe(0);
      expect(failureErrorsA).toHaveLength(1);

      // Next signal does not re-invoke the cleared failing TUI callback and completes cleanly.
      await shutdownA();
      expect(beforeCallsA).toBe(1);
      expect(successCallsA).toBe(1);
    } finally {
      await guestA.close().catch(() => {});
      await hostA.close().catch(() => {});
    }

    // Case B: BOTH beforeCleanup and cleanup fail -> errors are aggregated into AggregateError and retry works.
    let transportClosesB = 0;
    let metaRemovesB = 0;
    let guestClosesB = 0;
    let hostClosesB = 0;
    let beforeFailedOnce = false;
    let removeMetaB: (() => void) | undefined = () => {
      metaRemovesB += 1;
    };
    let transportB: { mode: "local_tunnel"; publicUrl: string; close: () => Promise<void> } | undefined = {
      mode: "local_tunnel",
      publicUrl: "https://before-cleanup-b.example.test",
      close: async () => {
        transportClosesB += 1;
        if (transportClosesB === 1) {
          throw new Error("synthetic tunnel teardown failure");
        }
      },
    };
    const failureErrorsB: Error[] = [];
    let successCallsB = 0;

    const shutdownB = createShutdownHandler({
      beforeCleanup: () => {
        if (!beforeFailedOnce) {
          beforeFailedOnce = true;
          throw new Error("synthetic terminal restore failure");
        }
      },
      cleanup: () =>
        cleanupShareResources({
          getRemoveHostMetadata: () => removeMetaB,
          clearRemoveHostMetadata: () => {
            removeMetaB = undefined;
          },
          stopSidecars: () => {},
          getAdapterStops: () => [],
          setAdapterStops: () => {},
          getTransportHandle: () => transportB,
          clearTransportHandle: () => {
            transportB = undefined;
          },
          closeGuestSidecar: async () => {
            guestClosesB += 1;
          },
          closeHostServer: async () => {
            hostClosesB += 1;
          },
        }),
      onSuccess: () => {
        successCallsB += 1;
      },
      onFailure: (err) => {
        failureErrorsB.push(err);
      },
    });

    let caughtB: unknown;
    try {
      await shutdownB();
    } catch (err) {
      caughtB = err;
    }

    expect(caughtB).toBeInstanceOf(AggregateError);
    const agg = caughtB as AggregateError;
    expect(agg.errors).toHaveLength(2);
    expect(agg.message).toContain("synthetic terminal restore failure");
    expect(agg.message).toContain("synthetic tunnel teardown failure");
    expect(failureErrorsB).toHaveLength(1);
    expect(failureErrorsB[0]).toBe(agg);
    expect(transportClosesB).toBe(1);
    expect(metaRemovesB).toBe(1);
    expect(guestClosesB).toBe(1);
    expect(hostClosesB).toBe(1);
    expect(successCallsB).toBe(0);

    // Retry succeeds cleanly once transport close recovers.
    await shutdownB();
    expect(transportClosesB).toBe(2);
    expect(transportB).toBeUndefined();
    expect(successCallsB).toBe(1);
  });

  test("Finding 1b: HostTerminalTui stop callback is idempotent when setRawMode(false) throws", () => {
    const session = new SharedStreamSession({
      id: "s-tui-idempotent",
      title: "TUI stop idempotency",
      admissionMode: "manual",
    });
    const tui = new HostTerminalTui({
      session,
      shareUrl: "https://tui-stop.example.test",
      hostUiUrl: "http://127.0.0.1:41234",
      onStop: () => {},
      copyToClipboard: () => true,
    });

    const stdinIsTtyDesc = Object.getOwnPropertyDescriptor(process.stdin, "isTTY");
    const stdoutIsTtyDesc = Object.getOwnPropertyDescriptor(process.stdout, "isTTY");
    const stdinSetRawModeDesc = Object.getOwnPropertyDescriptor(process.stdin, "setRawMode");
    const stdinResumeDesc = Object.getOwnPropertyDescriptor(process.stdin, "resume");
    const stdinSetEncodingDesc = Object.getOwnPropertyDescriptor(process.stdin, "setEncoding");
    const originalWrite = process.stdout.write;

    const rawModeCalls: boolean[] = [];
    const beforeListeners = process.stdin.listenerCount("data");

    try {
      Object.defineProperty(process.stdin, "isTTY", { value: true, configurable: true });
      Object.defineProperty(process.stdout, "isTTY", { value: true, configurable: true });
      Object.defineProperty(process.stdin, "setRawMode", {
        value: (mode: boolean) => {
          rawModeCalls.push(mode);
          if (!mode) {
            throw new Error("synthetic tty EIO on restore");
          }
          return process.stdin;
        },
        configurable: true,
      });
      Object.defineProperty(process.stdin, "resume", {
        value: () => process.stdin,
        configurable: true,
      });
      Object.defineProperty(process.stdin, "setEncoding", {
        value: () => process.stdin,
        configurable: true,
      });
      process.stdout.write = (() => true) as typeof process.stdout.write;

      const stop = tui.start();
      expect(rawModeCalls).toEqual([true]);
      expect(process.stdin.listenerCount("data")).toBe(beforeListeners + 1);

      // First stop() detaches the listener and surfaces the setRawMode(false) error.
      expect(() => stop()).toThrow(/synthetic tty EIO on restore/);
      expect(rawModeCalls).toEqual([true, false]);
      expect(process.stdin.listenerCount("data")).toBe(beforeListeners);

      // Subsequent stop() is a safe no-op and does not invoke setRawMode(false) again.
      expect(() => stop()).not.toThrow();
      expect(rawModeCalls).toEqual([true, false]);
    } finally {
      process.stdout.write = originalWrite;
      const restoreProp = (target: object, key: string, desc: PropertyDescriptor | undefined) => {
        if (desc) {
          Object.defineProperty(target, key, desc);
        } else {
          delete (target as Record<string, unknown>)[key];
        }
      };
      restoreProp(process.stdin, "isTTY", stdinIsTtyDesc);
      restoreProp(process.stdout, "isTTY", stdoutIsTtyDesc);
      restoreProp(process.stdin, "setRawMode", stdinSetRawModeDesc);
      restoreProp(process.stdin, "resume", stdinResumeDesc);
      restoreProp(process.stdin, "setEncoding", stdinSetEncodingDesc);
    }
  });

  test("Finding 2a: launcher verifyPublicInfo rejects HTTP 3xx redirects without following to target origin", async () => {
    const tempDir = mkdtempSync(join(tmpdir(), "pf-verify-redir-"));
    let expectedStreamId = "";
    let targetHits = 0;
    let redirectHits = 0;

    const targetServer = createServer((req, res) => {
      targetHits += 1;
      res.writeHead(200, { "Content-Type": "application/json" });
      res.end(JSON.stringify({ streamId: expectedStreamId }));
    });
    await new Promise<void>((r) => targetServer.listen(0, "127.0.0.1", () => r()));
    const targetAddr = targetServer.address();
    if (!targetAddr || typeof targetAddr === "string") throw new Error("Expected numeric port");
    const targetOrigin = `http://127.0.0.1:${targetAddr.port}`;

    let redirectStatus = 302;
    const redirectServer = createServer((req, res) => {
      redirectHits += 1;
      res.writeHead(redirectStatus, { Location: `${targetOrigin}/api/info` });
      res.end();
    });
    await new Promise<void>((r) => redirectServer.listen(0, "127.0.0.1", () => r()));
    const redirAddr = redirectServer.address();
    if (!redirAddr || typeof redirAddr === "string") throw new Error("Expected numeric port");
    const redirectOrigin = `http://127.0.0.1:${redirAddr.port}`;

    let tunnelClosed = 0;
    const launcher = new PeekfeedLauncherServer({
      workspaceDir: tempDir,
      port: 0,
      disableControlFile: true,
      consentConfigDir: join(tempDir, "consent"),
      renderHtml: () => "<html></html>",
      verifyRetryDelayMs: 0,
      tunnelFactory: async ({ streamId }) => {
        expectedStreamId = streamId;
        return {
          mode: "local_tunnel",
          publicUrl: redirectOrigin,
          close: async () => {
            tunnelClosed += 1;
          },
        };
      },
      // Intentionally omit publicInfoFetcher so real fetch() runs with redirect: "error".
    });

    try {
      const started = await launcher.start();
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

      for (const [idx, code] of ([301, 302, 307, 308] as const).entries()) {
        redirectStatus = code;
        const startRes = await fetch(`${origin}/api/launcher/start`, {
          method: "POST",
          headers: {
            Origin: origin,
            Authorization: `Bearer ${sessionBearer}`,
            "Content-Type": "application/json",
            "Sec-Fetch-Site": "same-origin",
          },
          body: JSON.stringify({
            clientRequestId: `33333333-3333-4333-8333-33333333330${idx}`,
            target: { kind: "demo" },
            online: true,
          }),
        });
        expect(startRes.status).toBe(502);
        const errBody = (await startRes.json()) as { error?: string; code?: string };
        expect(errBody.code ?? errBody.error).toBe("tunnel_unverified");
      }

      expect(redirectHits).toBeGreaterThanOrEqual(4);
      expect(targetHits).toBe(0);
      expect(tunnelClosed).toBe(4);
    } finally {
      await launcher.close().catch(() => {});
      await new Promise<void>((r) => redirectServer.close(() => r()));
      await new Promise<void>((r) => targetServer.close(() => r()));
      rmSync(tempDir, { recursive: true, force: true });
    }
  });

  test("Finding 2b: launcher verifyPublicInfo enforces 64 KiB body cap without buffering unbounded streams", async () => {
    const tempDir = mkdtempSync(join(tmpdir(), "pf-verify-cap-"));
    let expectedStreamId = "";
    const observedRedirects: Array<RequestRedirect | undefined> = [];

    // Subcase 1: Chunked/streaming response exceeding 64 KiB (would emit 128 x 4 KiB = 512 KiB).
    let streamChunksPulled = 0;
    let streamCancelledCount = 0;
    let fetchCalls = 0;
    const launcherStream = new PeekfeedLauncherServer({
      workspaceDir: tempDir,
      port: 0,
      disableControlFile: true,
      consentConfigDir: join(tempDir, "consent-stream"),
      renderHtml: () => "<html></html>",
      verifyRetryDelayMs: 0,
      tunnelFactory: async ({ streamId }) => {
        expectedStreamId = streamId;
        return {
          mode: "local_tunnel",
          publicUrl: "https://oversized-stream.example.test",
          close: async () => {},
        };
      },
      publicInfoFetcher: async (_url, init) => {
        fetchCalls += 1;
        observedRedirects.push(init?.redirect);
        let chunkIdx = 0;
        const totalChunks = 128;
        const padChunk = new TextEncoder().encode("a".repeat(4096));
        const body = new ReadableStream<Uint8Array>({
          pull(controller) {
            streamChunksPulled += 1;
            if (chunkIdx === 0) {
              controller.enqueue(new TextEncoder().encode('{"pad":"'));
            } else if (chunkIdx < totalChunks - 1) {
              controller.enqueue(padChunk);
            } else {
              controller.enqueue(
                new TextEncoder().encode(`","streamId":${JSON.stringify(expectedStreamId)}}`),
              );
              controller.close();
            }
            chunkIdx += 1;
          },
          cancel() {
            streamCancelledCount += 1;
          },
        });
        return new Response(body, {
          status: 200,
          headers: { "Content-Type": "application/json" },
        });
      },
    });

    // Subcase 2: Oversized Content-Length header rejected before pulling any chunk.
    let declaredLenChunksPulled = 0;
    let declaredLenCancelled = 0;
    const launcherContentLength = new PeekfeedLauncherServer({
      workspaceDir: tempDir,
      port: 0,
      disableControlFile: true,
      consentConfigDir: join(tempDir, "consent-cl"),
      renderHtml: () => "<html></html>",
      verifyRetryDelayMs: 0,
      tunnelFactory: async ({ streamId }) => {
        expectedStreamId = streamId;
        return {
          mode: "local_tunnel",
          publicUrl: "https://oversized-cl.example.test",
          close: async () => {},
        };
      },
      publicInfoFetcher: async () => {
        const body = new ReadableStream<Uint8Array>(
          {
            pull(controller) {
              declaredLenChunksPulled += 1;
              controller.enqueue(
                new TextEncoder().encode(JSON.stringify({ streamId: expectedStreamId })),
              );
              controller.close();
            },
            cancel() {
              declaredLenCancelled += 1;
            },
          },
          { highWaterMark: 0 },
        );
        return new Response(body, {
          status: 200,
          headers: {
            "Content-Type": "application/json",
            "Content-Length": String(2 * 1024 * 1024),
          },
        });
      },
    });

    try {
      // Run Subcase 1
      const started1 = await launcherStream.start();
      const boot1 = await fetch(`${started1.localUrl}/api/launcher/bootstrap`, {
        method: "POST",
        headers: {
          Origin: started1.localUrl,
          "Content-Type": "application/json",
          "Sec-Fetch-Site": "same-origin",
        },
        body: JSON.stringify({ bootstrap: started1.bootstrapToken }),
      });
      const { sessionBearer: bearer1 } = (await boot1.json()) as { sessionBearer: string };
      const start1 = await fetch(`${started1.localUrl}/api/launcher/start`, {
        method: "POST",
        headers: {
          Origin: started1.localUrl,
          Authorization: `Bearer ${bearer1}`,
          "Content-Type": "application/json",
          "Sec-Fetch-Site": "same-origin",
        },
        body: JSON.stringify({
          clientRequestId: "44444444-4444-4444-8444-444444444441",
          target: { kind: "demo" },
          online: true,
        }),
      });
      expect(start1.status).toBe(502);
      expect(observedRedirects.length).toBeGreaterThan(0);
      expect(observedRedirects.every((r) => r === "error")).toBe(true);
      expect(streamCancelledCount).toBe(fetchCalls);
      // 64 KiB / 4 KiB = 16 chunks (+ header chunk + 1 overflow chunk = <= 18 chunks per attempt),
      // far below the 128 chunks that an unbounded res.json() would buffer.
      expect(streamChunksPulled).toBeLessThanOrEqual(fetchCalls * 20);

      // Run Subcase 2
      const started2 = await launcherContentLength.start();
      const boot2 = await fetch(`${started2.localUrl}/api/launcher/bootstrap`, {
        method: "POST",
        headers: {
          Origin: started2.localUrl,
          "Content-Type": "application/json",
          "Sec-Fetch-Site": "same-origin",
        },
        body: JSON.stringify({ bootstrap: started2.bootstrapToken }),
      });
      const { sessionBearer: bearer2 } = (await boot2.json()) as { sessionBearer: string };
      const start2 = await fetch(`${started2.localUrl}/api/launcher/start`, {
        method: "POST",
        headers: {
          Origin: started2.localUrl,
          Authorization: `Bearer ${bearer2}`,
          "Content-Type": "application/json",
          "Sec-Fetch-Site": "same-origin",
        },
        body: JSON.stringify({
          clientRequestId: "44444444-4444-4444-8444-444444444442",
          target: { kind: "demo" },
          online: true,
        }),
      });
      expect(start2.status).toBe(502);
      expect(declaredLenChunksPulled).toBe(0);
      expect(declaredLenCancelled).toBe(3);
    } finally {
      await launcherStream.close().catch(() => {});
      await launcherContentLength.close().catch(() => {});
      rmSync(tempDir, { recursive: true, force: true });
    }
  });

  test("Finding 3: runMcp omits query, fragment, path, and userinfo credentials from stderr while preserving routing query on HTTP requests", async () => {
    expect(
      formatSafeUrlForLog(
        "https://alice:synth-pass@tunnel.example.test:8443/s/secret-route?token=synth-q&sig=synth-s#frag=synth-f",
      ),
    ).toBe("https://tunnel.example.test:8443");
    expect(formatSafeUrlForLog("http://127.0.0.1:41234/?route=abc#secret")).toBe(
      "http://127.0.0.1:41234",
    );
    expect(formatSafeUrlForLog("not-a-valid-url?token=synth-q#frag=synth-f")).toBe("[redacted-url]");
    expect(formatSafeUrlForLog("file:///tmp/secret?token=synth-q")).toBe("[redacted-url]");

    const receivedRequests: Array<{ url: string; auth: string | undefined }> = [];
    const server = createServer((req, res) => {
      receivedRequests.push({
        url: req.url ?? "",
        auth: req.headers.authorization,
      });
      if (
        req.url ===
          "/prefix/api/stream/status?route=team-alpha&sig=synthetic-query-cred-777" &&
        req.headers.authorization === "Bearer synthetic-guest-tok-999"
      ) {
        res.writeHead(200, { "Content-Type": "application/json" });
        res.end(
          JSON.stringify({
            streamId: "s-mcp-banner-test",
            title: "Synthetic MCP Banner Test",
            publisher: { kind: "custom" },
            state: "active",
            admissionMode: "auto",
            disclosure: {
              level: "activity_plus_chat",
              includeRawStdout: false,
              includeRawFileContent: false,
              includeSubagentLogs: false,
              attachmentPolicy: "summary_only",
              redactPii: true,
            },
            allowedGuestViews: ["all"],
            createdAt: Date.now() - 1000,
            expiresAt: Date.now() + 60_000,
            remainingMs: 60_000,
            viewerCount: 1,
            pendingKnockCount: 0,
            latestSeq: 3,
            activeFiles: [],
            subagents: [],
          }),
        );
        return;
      }
      res.writeHead(403, { "Content-Type": "application/json" });
      res.end(JSON.stringify({ error: "Missing expected routing query or auth" }));
    });
    await new Promise<void>((r) => server.listen(0, "127.0.0.1", () => r()));
    const addr = server.address();
    if (!addr || typeof addr === "string") throw new Error("Expected numeric port");

    const shareUrl = `http://127.0.0.1:${addr.port}/prefix?route=team-alpha&sig=synthetic-query-cred-777#hash=synthetic-frag-cred-888`;
    const input = new PassThrough();
    const output = new PassThrough();
    let stdoutBuf = "";
    output.on("data", (chunk: Buffer | string) => {
      stdoutBuf += typeof chunk === "string" ? chunk : chunk.toString("utf8");
    });

    const stderrLines: string[] = [];
    const originalConsoleError = console.error;
    console.error = (...args: unknown[]) => {
      stderrLines.push(args.map((a) => String(a)).join(" "));
    };

    let mcpHandle: { close: () => void } | undefined;
    try {
      mcpHandle = await runMcp(
        shareUrl,
        { token: "synthetic-guest-tok-999" },
        { input, output },
      );

      input.write(
        `${JSON.stringify({
          jsonrpc: "2.0",
          id: 1,
          method: "tools/call",
          params: { name: "peek_status", arguments: {} },
        })}\n`,
      );

      // Wait for the JSON-RPC response line.
      const deadline = Date.now() + 3000;
      while (!stdoutBuf.includes("\n") && Date.now() < deadline) {
        await new Promise((r) => setTimeout(r, 15));
      }

      const stderrOutput = stderrLines.join("\n");
      expect(stderrOutput).toContain(`http://127.0.0.1:${addr.port}`);
      expect(stderrOutput).not.toContain("synthetic-query-cred-777");
      expect(stderrOutput).not.toContain("synthetic-frag-cred-888");
      expect(stderrOutput).not.toContain("synthetic-guest-tok-999");
      expect(stderrOutput).not.toContain("route=team-alpha");
      expect(stderrOutput).not.toContain("/prefix");

      expect(receivedRequests).toEqual([
        {
          url: "/prefix/api/stream/status?route=team-alpha&sig=synthetic-query-cred-777",
          auth: "Bearer synthetic-guest-tok-999",
        },
      ]);

      const rpcResp = JSON.parse(stdoutBuf.trim()) as {
        id: number;
        result?: { content?: Array<{ text?: string }> };
      };
      expect(rpcResp.id).toBe(1);
      expect(rpcResp.result?.content?.[0]?.text).toContain("s-mcp-banner-test");
    } finally {
      console.error = originalConsoleError;
      mcpHandle?.close();
      input.end();
      output.end();
      await new Promise<void>((r) => server.close(() => r()));
    }
  });
});

describe("Astra re-review regression tests (TUI startup cleanup/rollback and raw routing-query preservation)", () => {
  const restoreProp = (target: object, key: string, desc: PropertyDescriptor | undefined) => {
    if (desc) {
      Object.defineProperty(target, key, desc);
    } else {
      delete (target as Record<string, unknown>)[key];
    }
  };

  test("Finding 1a: HostTerminalTui.start rolls back partial terminal/listener state before rethrowing", () => {
    const session = new SharedStreamSession({
      id: "s-tui-start-rollback",
      title: "TUI start rollback",
      admissionMode: "manual",
    });

    const stdinIsTtyDesc = Object.getOwnPropertyDescriptor(process.stdin, "isTTY");
    const stdoutIsTtyDesc = Object.getOwnPropertyDescriptor(process.stdout, "isTTY");
    const stdinSetRawModeDesc = Object.getOwnPropertyDescriptor(process.stdin, "setRawMode");
    const stdinResumeDesc = Object.getOwnPropertyDescriptor(process.stdin, "resume");
    const stdinPauseDesc = Object.getOwnPropertyDescriptor(process.stdin, "pause");
    const stdinSetEncodingDesc = Object.getOwnPropertyDescriptor(process.stdin, "setEncoding");
    const originalWrite = process.stdout.write;

    const rawModeCalls: boolean[] = [];
    let pauseCalls = 0;
    let failRollbackRawMode = false;
    const beforeDataListeners = process.stdin.listenerCount("data");

    try {
      Object.defineProperty(process.stdin, "isTTY", { value: true, configurable: true });
      Object.defineProperty(process.stdout, "isTTY", { value: true, configurable: true });
      Object.defineProperty(process.stdin, "setRawMode", {
        value: (mode: boolean) => {
          rawModeCalls.push(mode);
          if (!mode && failRollbackRawMode) {
            throw new Error("secondary rollback tty error");
          }
          return process.stdin;
        },
        configurable: true,
      });
      Object.defineProperty(process.stdin, "resume", {
        value: () => process.stdin,
        configurable: true,
      });
      Object.defineProperty(process.stdin, "pause", {
        value: () => {
          pauseCalls += 1;
          return process.stdin;
        },
        configurable: true,
      });
      Object.defineProperty(process.stdin, "setEncoding", {
        value: () => process.stdin,
        configurable: true,
      });
      process.stdout.write = (() => {
        throw new Error("synthetic stdout EPIPE during initial render");
      }) as typeof process.stdout.write;

      const tuiA = new HostTerminalTui({
        session,
        shareUrl: "https://tui-rollback.example.test",
        hostUiUrl: "http://127.0.0.1:41234",
        onStop: () => {},
        copyToClipboard: () => false,
      });

      expect(() => tuiA.start()).toThrow(/synthetic stdout EPIPE during initial render/);
      expect(rawModeCalls).toEqual([true, false]);
      expect(pauseCalls).toBe(1);
      expect(process.stdin.listenerCount("data")).toBe(beforeDataListeners);

      // Even if setRawMode(false) throws during rollback, pause() still runs and the original error propagates.
      failRollbackRawMode = true;
      const tuiB = new HostTerminalTui({
        session,
        shareUrl: "https://tui-rollback.example.test",
        hostUiUrl: "http://127.0.0.1:41234",
        onStop: () => {},
        copyToClipboard: () => false,
      });
      expect(() => tuiB.start()).toThrow(/synthetic stdout EPIPE during initial render/);
      expect(rawModeCalls).toEqual([true, false, true, false]);
      expect(pauseCalls).toBe(2);
      expect(process.stdin.listenerCount("data")).toBe(beforeDataListeners);
    } finally {
      process.stdout.write = originalWrite;
      restoreProp(process.stdin, "isTTY", stdinIsTtyDesc);
      restoreProp(process.stdout, "isTTY", stdoutIsTtyDesc);
      restoreProp(process.stdin, "setRawMode", stdinSetRawModeDesc);
      restoreProp(process.stdin, "resume", stdinResumeDesc);
      restoreProp(process.stdin, "pause", stdinPauseDesc);
      restoreProp(process.stdin, "setEncoding", stdinSetEncodingDesc);
    }
  });

  test("Finding 1b: runShare cleans up detached tunnel, HTTP listeners, and host.json when HostTerminalTui.start throws", async () => {
    const tempDir = mkdtempSync(join(tmpdir(), "pf-tui-startup-fail-"));
    const scriptPath = join(tempDir, "fake-tunnel.mjs");
    writeFileSync(
      scriptPath,
      [
        'import { writeFileSync } from "node:fs";',
        "writeFileSync(process.argv[2], String(process.pid));",
        'console.log("https://tui-startup-fail.example.test");',
        "setInterval(() => {}, 1000);",
        "",
      ].join("\n"),
    );

    const isProcessAlive = (pid: number): boolean => {
      try {
        process.kill(pid, 0);
        return true;
      } catch (err) {
        return (err as NodeJS.ErrnoException)?.code !== "ESRCH";
      }
    };

    const runFailureCase = async (mode: "setRawMode" | "render") => {
      const caseDir = join(tempDir, `case-${mode}`);
      mkdirSync(caseDir, { recursive: true, mode: 0o755 });
      const pidFile = join(caseDir, "tunnel.pid");
      const hostMetaPath = join(caseDir, ".peekfeed", "host.json");

      const stdinIsTtyDesc = Object.getOwnPropertyDescriptor(process.stdin, "isTTY");
      const stdoutIsTtyDesc = Object.getOwnPropertyDescriptor(process.stdout, "isTTY");
      const stdinSetRawModeDesc = Object.getOwnPropertyDescriptor(process.stdin, "setRawMode");
      const stdinResumeDesc = Object.getOwnPropertyDescriptor(process.stdin, "resume");
      const stdinPauseDesc = Object.getOwnPropertyDescriptor(process.stdin, "pause");
      const stdinSetEncodingDesc = Object.getOwnPropertyDescriptor(process.stdin, "setEncoding");
      const originalWrite = process.stdout.write;

      const beforeSigint = process.listenerCount("SIGINT");
      const beforeSigterm = process.listenerCount("SIGTERM");
      const beforeDataListeners = process.stdin.listenerCount("data");
      const rawModeCalls: boolean[] = [];
      let pauseCalls = 0;
      let capturedPid = 0;
      let capturedLocalUrl = "";
      let hostMetaExistedBeforeThrow = false;
      let tunnelAliveBeforeThrow = false;

      const captureBeforeThrow = () => {
        hostMetaExistedBeforeThrow = existsSync(hostMetaPath);
        if (hostMetaExistedBeforeThrow) {
          const parsed = JSON.parse(readFileSync(hostMetaPath, "utf8")) as { localUrl?: string };
          capturedLocalUrl = parsed.localUrl ?? "";
        }
        if (existsSync(pidFile)) {
          capturedPid = Number(readFileSync(pidFile, "utf8").trim());
          tunnelAliveBeforeThrow = Number.isInteger(capturedPid) && capturedPid > 0 && isProcessAlive(capturedPid);
        }
      };

      try {
        Object.defineProperty(process.stdin, "isTTY", { value: true, configurable: true });
        Object.defineProperty(process.stdout, "isTTY", { value: true, configurable: true });
        Object.defineProperty(process.stdin, "setRawMode", {
          value: (raw: boolean) => {
            rawModeCalls.push(raw);
            if (raw && mode === "setRawMode") {
              captureBeforeThrow();
              throw new Error("synthetic tty EIO on setRawMode(true)");
            }
            return process.stdin;
          },
          configurable: true,
        });
        Object.defineProperty(process.stdin, "resume", {
          value: () => process.stdin,
          configurable: true,
        });
        Object.defineProperty(process.stdin, "pause", {
          value: () => {
            pauseCalls += 1;
            return process.stdin;
          },
          configurable: true,
        });
        Object.defineProperty(process.stdin, "setEncoding", {
          value: () => process.stdin,
          configurable: true,
        });
        if (mode === "render") {
          process.stdout.write = (() => {
            captureBeforeThrow();
            throw new Error("synthetic stdout EIO on TUI render");
          }) as typeof process.stdout.write;
        }

        const tunnelCmd = `${quotePosixShellArg(process.execPath)} ${quotePosixShellArg(scriptPath)} ${quotePosixShellArg(pidFile)} --port {port}`;

        let caught: unknown;
        try {
          await runShare(
            {
              demo: true,
              auto: true,
              port: "0",
              workspace: caseDir,
              "tunnel-cmd": tunnelCmd,
            },
            { copyToClipboard: () => false },
          );
        } catch (err) {
          caught = err;
        }

        expect(caught).toBeInstanceOf(Error);
        expect((caught as Error).message).toContain(
          mode === "setRawMode"
            ? "synthetic tty EIO on setRawMode(true)"
            : "synthetic stdout EIO on TUI render",
        );

        // Confirm resources were live right before TUI startup threw.
        expect(hostMetaExistedBeforeThrow).toBe(true);
        expect(capturedLocalUrl).toMatch(/^http:\/\/127\.0\.0\.1:\d+$/);
        expect(capturedPid).toBeGreaterThan(0);
        expect(tunnelAliveBeforeThrow).toBe(true);

        // Confirm handleStartupError cleaned up tunnel, host metadata, HTTP listeners, and signals.
        expect(isProcessAlive(capturedPid)).toBe(false);
        expect(existsSync(hostMetaPath)).toBe(false);
        let listenerReachable = true;
        try {
          await fetch(`${capturedLocalUrl}/api/info`, { redirect: "error" });
        } catch {
          listenerReachable = false;
        }
        expect(listenerReachable).toBe(false);
        expect(process.listenerCount("SIGINT")).toBe(beforeSigint);
        expect(process.listenerCount("SIGTERM")).toBe(beforeSigterm);
        expect(process.stdin.listenerCount("data")).toBe(beforeDataListeners);

        if (mode === "render") {
          expect(rawModeCalls).toEqual([true, false]);
          expect(pauseCalls).toBe(1);
        } else {
          expect(rawModeCalls).toEqual([true]);
          expect(pauseCalls).toBe(0);
        }
      } finally {
        process.stdout.write = originalWrite;
        restoreProp(process.stdin, "isTTY", stdinIsTtyDesc);
        restoreProp(process.stdout, "isTTY", stdoutIsTtyDesc);
        restoreProp(process.stdin, "setRawMode", stdinSetRawModeDesc);
        restoreProp(process.stdin, "resume", stdinResumeDesc);
        restoreProp(process.stdin, "pause", stdinPauseDesc);
        restoreProp(process.stdin, "setEncoding", stdinSetEncodingDesc);
        if (capturedPid > 0 && isProcessAlive(capturedPid)) {
          try {
            process.kill(-capturedPid, "SIGKILL");
          } catch {
            try {
              process.kill(capturedPid, "SIGKILL");
            } catch {
              // ignore
            }
          }
        }
      }
    };

    try {
      await runFailureCase("setRawMode");
      await runFailureCase("render");
    } finally {
      rmSync(tempDir, { recursive: true, force: true });
    }
  });

  test("Finding 3: appendUrlPath, browser appendSharePath, and paginated HTTP requests preserve exact raw routing-query bytes", async () => {
    // 1. appendUrlPath preserves untouched raw query bytes verbatim while appending/replacing new params.
    expect(
      appendUrlPath(
        "https://demo.example.test/prefix?route=a%20b&sig=x%2Fy",
        "/api/stream/events?afterSeq=5&limit=50",
      ),
    ).toBe("https://demo.example.test/prefix/api/stream/events?route=a%20b&sig=x%2Fy&afterSeq=5&limit=50");

    expect(
      appendUrlPath(
        "https://demo.example.test/prefix?route=a%20b&afterSeq=0&sig=x%2Fy&flag&empty=#base-frag",
        "/api/stream/events?afterSeq=42&limit=10#suffix-frag",
      ),
    ).toBe("https://demo.example.test/prefix/api/stream/events?route=a%20b&sig=x%2Fy&flag&empty=&afterSeq=42&limit=10");

    // Colliding percent-encoded base key is replaced without re-encoding untouched routing params.
    expect(
      appendUrlPath(
        "https://demo.example.test?route=a%20b&after%53eq=0&sig=x%2Fy",
        "/api/stream/events?afterSeq=7",
      ),
    ).toBe("https://demo.example.test/api/stream/events?route=a%20b&sig=x%2Fy&afterSeq=7");

    // Empty base query / bare `?` still works cleanly.
    expect(
      appendUrlPath("https://demo.example.test/prefix?", "/api/stream/events?afterSeq=1&limit=20"),
    ).toBe("https://demo.example.test/prefix/api/stream/events?afterSeq=1&limit=20");

    // 2. Browser inline buildGuestShareEndpointUrl and buildGuestRuntimeUrl preserve exact raw query bytes.
    const html = renderGuestUiHtml({
      shareUrl: "https://demo.example.test/prefix?route=a%20b&sig=x%2Fy",
      pagePath: "/",
    });
    const scriptBody = html.match(/<script>([\s\S]*?)<\/script>/)?.[1] ?? "";
    const startIdx = scriptBody.indexOf("function getAdvertisedMountPath(");
    const endIdx = scriptBody.indexOf("function isCrossShellSafeArg(");
    expect(startIdx).toBeGreaterThan(-1);
    expect(endIdx).toBeGreaterThan(startIdx);
    const helperBlock = scriptBody.slice(startIdx, endIdx);

    const makeBrowserHelpers = (shareUrl: string, locHref: string) => {
      const locParsed = new URL(locHref);
      const fakeLoc = {
        href: locParsed.href,
        origin: locParsed.origin,
        pathname: locParsed.pathname,
        search: locParsed.search,
      };
      return new Function(
        "baseUrl",
        "window",
        "location",
        "document",
        `${helperBlock}\nreturn { buildGuestShareEndpointUrl, buildGuestRuntimeUrl };`,
      )(
        shareUrl,
        { location: fakeLoc },
        fakeLoc,
        { body: { dataset: { shareUrl, pagePath: "/" } } },
      ) as {
        buildGuestShareEndpointUrl: (ep: string, extra?: Record<string, string | undefined>) => string;
        buildGuestRuntimeUrl: (ep: string, extra?: Record<string, string | undefined>) => string;
      };
    };

    expect(
      makeBrowserHelpers(
        "https://demo.example.test/prefix?route=a%20b&sig=x%2Fy#frag",
        "https://demo.example.test/prefix?route=a%20b&sig=x%2Fy",
      ).buildGuestShareEndpointUrl("/api/stream/events", { afterSeq: "5", limit: "50" }),
    ).toBe("https://demo.example.test/prefix/api/stream/events?route=a%20b&sig=x%2Fy&afterSeq=5&limit=50");

    expect(
      makeBrowserHelpers(
        "https://demo.example.test/prefix?route=a%20b&afterSeq=0&sig=x%2Fy",
        "https://demo.example.test/prefix?route=a%20b&afterSeq=0&sig=x%2Fy",
      ).buildGuestShareEndpointUrl("/api/stream/events?afterSeq=12#ignored", { limit: "25" }),
    ).toBe("https://demo.example.test/prefix/api/stream/events?route=a%20b&sig=x%2Fy&afterSeq=12&limit=25");

    const locHref = "https://demo.example.test/prefix?route=a%20b&sig=x%2Fy";
    const { buildGuestRuntimeUrl } = makeBrowserHelpers(locHref, locHref);

    expect(buildGuestRuntimeUrl("/api/stream/events", { afterSeq: "9", limit: "30" })).toBe(
      "https://demo.example.test/prefix/api/stream/events?route=a%20b&sig=x%2Fy&afterSeq=9&limit=30",
    );

    // 3. End-to-end HTTP gateway enforcing exact raw routing-query bytes across knock + pagination + search.
    const requiredRawQueryPrefix = "route=a%20b&sig=x%2Fy";
    const receivedRequestTargets: string[] = [];
    const gatewayServer = createServer((req, res) => {
      const rawUrl = req.url ?? "";
      receivedRequestTargets.push(rawUrl);
      const qIdx = rawUrl.indexOf("?");
      const rawQuery = qIdx === -1 ? "" : rawUrl.slice(qIdx + 1);
      if (
        rawQuery !== requiredRawQueryPrefix &&
        !rawQuery.startsWith(`${requiredRawQueryPrefix}&`)
      ) {
        res.writeHead(403, { "Content-Type": "application/json" });
        res.end(JSON.stringify({ error: `Raw routing query mismatch: ${rawQuery}` }));
        return;
      }

      const rawPath = qIdx === -1 ? rawUrl : rawUrl.slice(0, qIdx);
      if (rawPath === "/prefix/api/knock") {
        res.writeHead(200, { "Content-Type": "application/json" });
        res.end(
          JSON.stringify({
            guestId: "g-raw-query",
            guestToken: "tok-raw-query",
            state: "approved",
          }),
        );
        return;
      }
      if (rawPath === "/prefix/api/stream/events") {
        res.writeHead(200, { "Content-Type": "application/json" });
        res.end(JSON.stringify({ events: [] }));
        return;
      }
      if (rawPath === "/prefix/api/stream/search") {
        res.writeHead(200, { "Content-Type": "application/json" });
        res.end(JSON.stringify({ events: [] }));
        return;
      }
      res.writeHead(404, { "Content-Type": "application/json" });
      res.end(JSON.stringify({ error: "Not found" }));
    });

    await new Promise<void>((r) => gatewayServer.listen(0, "127.0.0.1", () => r()));
    const addr = gatewayServer.address();
    if (!addr || typeof addr === "string") throw new Error("Expected numeric port");

    try {
      const shareUrl = `http://127.0.0.1:${addr.port}/prefix?route=a%20b&sig=x%2Fy`;
      const { guestToken } = await knockAndWaitForApproval(shareUrl, "Guest", "agent", () => {});
      const client = new RemoteHttpStreamClient(shareUrl, guestToken);
      await client.getRecentEvents({ afterSeq: 0, limit: 50 });
      await client.getRecentEvents({ afterSeq: 5, limit: 25 });
      await client.searchEvents("alpha beta");

      expect(receivedRequestTargets).toEqual([
        "/prefix/api/knock?route=a%20b&sig=x%2Fy",
        "/prefix/api/stream/events?route=a%20b&sig=x%2Fy&afterSeq=0&limit=50",
        "/prefix/api/stream/events?route=a%20b&sig=x%2Fy&afterSeq=5&limit=25",
        "/prefix/api/stream/search?route=a%20b&sig=x%2Fy&q=alpha+beta&limit=200",
      ]);
    } finally {
      await new Promise<void>((r) => gatewayServer.close(() => r()));
    }
  });
});

describe("Astra PR #26 review regression tests (Windows Job Object teardown and dual expectedLocalPort enforcement)", () => {
  function createMockWindowsJobSupervisorSpawn(options: {
    mode: "exit-no-descendants" | "exit-with-descendants" | "exit-with-descendants-fail-n";
    failTerminateCount?: number;
    exitCode?: number;
    stderrText?: string;
    attemptRogueClient?: boolean;
  }) {
    const events: string[] = [];
    let terminateRequests = 0;
    let descendantsAlive = options.mode !== "exit-no-descendants";
    const fake = createControlledFakeChild({ pid: 9910, exitOnTermDelayMs: 0 });

    const spawnImpl = ((
      _bin: string,
      _args: string[],
      spawnOpts?: { env?: NodeJS.ProcessEnv },
    ) => {
      const pipePath = spawnOpts?.env?.PEEKFEED_JOB_PIPE;
      const token = spawnOpts?.env?.PEEKFEED_JOB_TOKEN;
      if (!pipePath || !token) {
        throw new Error("Missing Windows job supervisor pipe env vars");
      }

      const startSupervisorClient = () => {
        const sock = netConnect(pipePath);
        let buf = "";
        sock.on("connect", () => {
          sock.write(`AUTH ${token}\n`);
        });
        sock.on("data", (chunk) => {
          buf += chunk.toString("utf8");
          while (true) {
            const nl = buf.indexOf("\n");
            if (nl === -1) break;
            const line = buf.slice(0, nl).trim();
            buf = buf.slice(nl + 1);
            events.push(`recv:${line}`);
            if (line === "GO") {
              sock.write("READY 9911\n");
              if (options.stderrText) {
                fake.stderr.write(options.stderrText);
              }
              const code = options.exitCode ?? 1;
              if (options.mode === "exit-no-descendants") {
                fake.stderr.end();
                fake.stdout.end();
                sock.write(`CMD_EXIT ${code} 0\n`, () => {
                  fake.emitExit(code, null);
                  sock.end();
                });
              } else {
                // Surviving descendants keep stdout/stderr open after inner shell exits.
                sock.write(`CMD_EXIT ${code} 2\n`);
              }
            } else if (line === "TERMINATE") {
              terminateRequests += 1;
              if (
                options.mode === "exit-with-descendants-fail-n" &&
                terminateRequests <= (options.failTerminateCount ?? 1)
              ) {
                sock.write("TERMINATE_ERR TerminateJobObject(5)\n");
              } else {
                descendantsAlive = false;
                fake.stderr.end();
                fake.stdout.end();
                sock.write("TERMINATED\n", () => {
                  fake.emitExit(0, null);
                  sock.end();
                });
              }
            } else if (line === "ABORT") {
              descendantsAlive = false;
              fake.emitExit(0, null);
              sock.end();
            }
          }
        });
      };

      if (options.attemptRogueClient) {
        const rogue = netConnect(pipePath);
        rogue.on("connect", () => {
          rogue.write("AUTH wrong-token-attempt\n");
        });
        rogue.once("close", () => {
          events.push("rogue-rejected");
          startSupervisorClient();
        });
      } else {
        queueMicrotask(startSupervisorClient);
      }

      return fake.proc;
    }) as unknown as typeof spawn;

    return {
      spawnImpl,
      fake,
      events,
      getTerminateRequests: () => terminateRequests,
      areDescendantsAlive: () => descendantsAlive,
    };
  }

  test("Finding 1a: failed Windows tunnel command with no surviving descendants confirms teardown via Job Object and lets CLI exit cleanly", async () => {
    const tempDir = mkdtempSync(join(tmpdir(), "pf-winjob-empty-"));
    const sockPath = createTestIpcPipePath(tempDir, "winjob-empty");
    try {
      const mock = createMockWindowsJobSupervisorSpawn({
        mode: "exit-no-descendants",
        exitCode: 1,
        stderrText: "synthetic tunnel failure: bad flag\n",
        attemptRogueClient: true,
      });

      const adapter = new CommandTunnelAdapter({
        commandTemplate: "synthetic-fail-tunnel --port {port}",
        startupTimeoutMs: 3000,
        terminateOptions: { isWindows: true, termGraceMs: 1000 },
        windowsJobSpawner: ({ command, signal, terminateTimeoutMs }) =>
          spawnWindowsJobSupervisedCommand({
            command,
            spawnImpl: mock.spawnImpl,
            signal,
            terminateTimeoutMs,
            pipePath: sockPath,
            powershellPath: "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
            cmdPath: "C:\\Windows\\System32\\cmd.exe",
          }),
      });

      const tracker = createTransportStartupTracker();
      const signalTarget = new EventEmitter();
      const exitCodes: number[] = [];
      const setExitCodes: number[] = [];
      const errorLogs: string[] = [];

      const shutdownController = createShareShutdownController({
        signalTarget,
        onExit: (code) => exitCodes.push(code),
        onSetExitCode: (code) => setExitCodes.push(code),
        onErrorLog: (msg) => errorLogs.push(msg),
        keepaliveIntervalMs: 50,
        isAborted: () => tracker.signal.aborted,
        cleanup: () =>
          cleanupShareResources({
            abortStartup: () => tracker.abortStartup(),
            waitForPendingTransport: () => tracker.waitForPendingStart(),
            getPendingTransportCleanup: () => tracker.getPendingTransportCleanup(),
            clearPendingTransportCleanup: () => tracker.clearPendingTransportCleanup(),
            getRemoveHostMetadata: () => undefined,
            clearRemoveHostMetadata: () => {},
            stopSidecars: () => {},
            getAdapterStops: () => [],
            setAdapterStops: () => {},
            getTransportHandle: () => tracker.getTransportHandle(),
            clearTransportHandle: () => tracker.clearTransportHandle(),
            closeGuestSidecar: async () => {},
            closeHostServer: async () => {},
          }),
      });
      shutdownController.installSignals();

      let startErr: TransportTeardownError | undefined;
      try {
        await tracker.start((signal, onSpawnedCleanup) =>
          adapter.start({
            localPort: 4173,
            streamId: "s-win-empty-fail",
            signal,
            onSpawnedCleanup,
          }),
        );
      } catch (err) {
        startErr = err as TransportTeardownError;
      }

      expect(startErr).toBeDefined();
      expect(startErr?.message).toMatch(/Tunnel command exited early \(code=1\)/);
      expect(startErr?.message).toMatch(/synthetic tunnel failure: bad flag/);
      // Clean teardown: MUST NOT flag teardownFailed or leave pending retry cleanup.
      expect(startErr?.teardownFailed).toBeUndefined();
      expect(tracker.getPendingTransportCleanup()).toBeUndefined();
      expect(mock.events).toContain("rogue-rejected");
      expect(mock.getTerminateRequests()).toBe(0);

      const outcome = await shutdownController.handleStartupError(startErr);
      expect(outcome).toEqual({ rethrow: true });
      expect(shutdownController.hasUnconfirmedTeardown()).toBe(false);
      expect(signalTarget.listenerCount("SIGINT")).toBe(0);
      expect(signalTarget.listenerCount("SIGTERM")).toBe(0);
      expect(exitCodes).toEqual([]);
      expect(setExitCodes).toEqual([]);
      expect(errorLogs).toEqual([]);
    } finally {
      rmSync(tempDir, { recursive: true, force: true });
    }
  });

  test("Finding 1b: failed Windows tunnel command with surviving descendants cleans them up via Job Object and lets CLI exit cleanly", async () => {
    const tempDir = mkdtempSync(join(tmpdir(), "pf-winjob-desc-"));
    const sockPath = createTestIpcPipePath(tempDir, "winjob-desc");
    try {
      const mock = createMockWindowsJobSupervisorSpawn({
        mode: "exit-with-descendants",
        exitCode: 2,
        stderrText: "spawned helper then failed\n",
      });

      const adapter = new CommandTunnelAdapter({
        commandTemplate: "synthetic-fail-with-descendants --port {port}",
        startupTimeoutMs: 3000,
        terminateOptions: { isWindows: true, termGraceMs: 1000 },
        windowsJobSpawner: ({ command, signal, terminateTimeoutMs }) =>
          spawnWindowsJobSupervisedCommand({
            command,
            spawnImpl: mock.spawnImpl,
            signal,
            terminateTimeoutMs,
            pipePath: sockPath,
            powershellPath: "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
            cmdPath: "C:\\Windows\\System32\\cmd.exe",
          }),
      });

      const tracker = createTransportStartupTracker();
      const signalTarget = new EventEmitter();
      const shutdownController = createShareShutdownController({
        signalTarget,
        onExit: () => {},
        onSetExitCode: () => {},
        onErrorLog: () => {},
        keepaliveIntervalMs: 50,
        isAborted: () => tracker.signal.aborted,
        cleanup: () =>
          cleanupShareResources({
            abortStartup: () => tracker.abortStartup(),
            waitForPendingTransport: () => tracker.waitForPendingStart(),
            getPendingTransportCleanup: () => tracker.getPendingTransportCleanup(),
            clearPendingTransportCleanup: () => tracker.clearPendingTransportCleanup(),
            getRemoveHostMetadata: () => undefined,
            clearRemoveHostMetadata: () => {},
            stopSidecars: () => {},
            getAdapterStops: () => [],
            setAdapterStops: () => {},
            getTransportHandle: () => tracker.getTransportHandle(),
            clearTransportHandle: () => tracker.clearTransportHandle(),
            closeGuestSidecar: async () => {},
            closeHostServer: async () => {},
          }),
      });
      shutdownController.installSignals();

      let startErr: TransportTeardownError | undefined;
      try {
        await tracker.start((signal, onSpawnedCleanup) =>
          adapter.start({
            localPort: 4173,
            streamId: "s-win-desc-fail",
            signal,
            onSpawnedCleanup,
          }),
        );
      } catch (err) {
        startErr = err as TransportTeardownError;
      }

      expect(startErr).toBeDefined();
      expect(startErr?.message).toMatch(/Tunnel command exited early \(code=2\)/);
      expect(startErr?.teardownFailed).toBeUndefined();
      expect(mock.getTerminateRequests()).toBe(1);
      expect(mock.areDescendantsAlive()).toBe(false);
      expect(tracker.getPendingTransportCleanup()).toBeUndefined();

      const outcome = await shutdownController.handleStartupError(startErr);
      expect(outcome).toEqual({ rethrow: true });
      expect(shutdownController.hasUnconfirmedTeardown()).toBe(false);
      expect(signalTarget.listenerCount("SIGINT")).toBe(0);
      expect(signalTarget.listenerCount("SIGTERM")).toBe(0);
    } finally {
      rmSync(tempDir, { recursive: true, force: true });
    }
  });

  test("Finding 1c: Windows Job Object termination failure retains retryCleanup until retry succeeds, then lets CLI exit cleanly", async () => {
    const tempDir = mkdtempSync(join(tmpdir(), "pf-winjob-retry-"));
    const sockPath = createTestIpcPipePath(tempDir, "winjob-retry");
    try {
      // Fail the first 2 TERMINATE attempts (1 in adapter.start, 1 in handleStartupError)
      // so createShareShutdownController retains SIGINT/SIGTERM for a user retry, then succeed on the 3rd.
      const mock = createMockWindowsJobSupervisorSpawn({
        mode: "exit-with-descendants-fail-n",
        failTerminateCount: 2,
        exitCode: 3,
      });

      const adapter = new CommandTunnelAdapter({
        commandTemplate: "synthetic-fail-retry-job --port {port}",
        startupTimeoutMs: 3000,
        terminateOptions: { isWindows: true, termGraceMs: 1000 },
        windowsJobSpawner: ({ command, signal, terminateTimeoutMs }) =>
          spawnWindowsJobSupervisedCommand({
            command,
            spawnImpl: mock.spawnImpl,
            signal,
            terminateTimeoutMs,
            pipePath: sockPath,
            powershellPath: "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
            cmdPath: "C:\\Windows\\System32\\cmd.exe",
          }),
      });

      const tracker = createTransportStartupTracker();
      const signalTarget = new EventEmitter();
      const exitCodes: number[] = [];
      const setExitCodes: number[] = [];
      const errorLogs: string[] = [];

      const shutdownController = createShareShutdownController({
        signalTarget,
        onExit: (code) => exitCodes.push(code),
        onSetExitCode: (code) => setExitCodes.push(code),
        onErrorLog: (msg) => errorLogs.push(msg),
        keepaliveIntervalMs: 50,
        isAborted: () => tracker.signal.aborted,
        cleanup: () =>
          cleanupShareResources({
            abortStartup: () => tracker.abortStartup(),
            waitForPendingTransport: () => tracker.waitForPendingStart(),
            getPendingTransportCleanup: () => tracker.getPendingTransportCleanup(),
            clearPendingTransportCleanup: () => tracker.clearPendingTransportCleanup(),
            getRemoveHostMetadata: () => undefined,
            clearRemoveHostMetadata: () => {},
            stopSidecars: () => {},
            getAdapterStops: () => [],
            setAdapterStops: () => {},
            getTransportHandle: () => tracker.getTransportHandle(),
            clearTransportHandle: () => tracker.clearTransportHandle(),
            closeGuestSidecar: async () => {},
            closeHostServer: async () => {},
          }),
      });
      shutdownController.installSignals();

      let startErr: TransportTeardownError | undefined;
      try {
        await tracker.start((signal, onSpawnedCleanup) =>
          adapter.start({
            localPort: 4173,
            streamId: "s-win-job-retry",
            signal,
            onSpawnedCleanup,
          }),
        );
      } catch (err) {
        startErr = err as TransportTeardownError;
      }

      expect(startErr).toBeDefined();
      expect(startErr?.teardownFailed).toBe(true);
      expect(typeof startErr?.retryCleanup).toBe("function");
      expect(startErr?.message).toMatch(/TerminateJobObject\(5\)/);
      expect(mock.getTerminateRequests()).toBe(1);
      expect(mock.areDescendantsAlive()).toBe(true);

      // 2nd attempt inside handleStartupError also fails -> retains signals & unconfirmed state for retry.
      const outcome = await shutdownController.handleStartupError(startErr);
      expect(outcome).toEqual({ rethrow: false });
      expect(mock.getTerminateRequests()).toBe(2);
      expect(mock.areDescendantsAlive()).toBe(true);
      expect(shutdownController.hasUnconfirmedTeardown()).toBe(true);
      expect(signalTarget.listenerCount("SIGINT")).toBe(1);
      expect(signalTarget.listenerCount("SIGTERM")).toBe(1);
      expect(setExitCodes).toContain(1);
      expect(exitCodes).toEqual([]);
      expect(errorLogs.some((m) => /Tunnel cleanup is still pending/.test(m))).toBe(true);

      // SIGINT triggers 3rd attempt -> succeeds, detaches signals, clears keepalive, exits with code 1.
      signalTarget.emit("SIGINT");
      await new Promise<void>((r) => setTimeout(r, 80));
      expect(mock.getTerminateRequests()).toBe(3);
      expect(mock.areDescendantsAlive()).toBe(false);
      expect(shutdownController.hasUnconfirmedTeardown()).toBe(false);
      expect(signalTarget.listenerCount("SIGINT")).toBe(0);
      expect(signalTarget.listenerCount("SIGTERM")).toBe(0);
      expect(exitCodes).toEqual([1]);
    } finally {
      rmSync(tempDir, { recursive: true, force: true });
    }
  });

  test("Finding 1d: terminate() honors WindowsJobHandle for exited shells and rejects/retries cleanly when tree termination fails", async () => {
    const fakeExited = createControlledFakeChild({ pid: 7801 });
    fakeExited.emitExit(1, null);
    let taskkillCalls = 0;

    // 1. Exited shell + empty job -> confirms immediately without taskkill or terminateTree.
    let terminateTreeCalls = 0;
    const emptyJob: WindowsJobHandle = {
      isTreeGone: () => true,
      terminateTree: async () => {
        terminateTreeCalls += 1;
      },
    };
    await terminate(fakeExited.proc, () => false, {
      isWindows: true,
      windowsJob: emptyJob,
      taskkill: async () => {
        taskkillCalls += 1;
        return { code: 0 };
      },
    });
    expect(terminateTreeCalls).toBe(0);
    expect(taskkillCalls).toBe(0);

    // 2. Exited shell + surviving descendants -> invokes terminateTree() (and retries after transient failure).
    let treeGone = false;
    let attempts = 0;
    const retryingJob: WindowsJobHandle = {
      isTreeGone: () => treeGone,
      terminateTree: async () => {
        attempts += 1;
        if (attempts === 1) {
          throw new Error("TerminateJobObject transient failure");
        }
        treeGone = true;
      },
    };
    await expect(
      terminate(fakeExited.proc, () => false, {
        isWindows: true,
        windowsJob: retryingJob,
        taskkill: async () => {
          taskkillCalls += 1;
          return { code: 0 };
        },
      }),
    ).rejects.toThrow(/TerminateJobObject transient failure/);
    expect(attempts).toBe(1);
    expect(taskkillCalls).toBe(0);

    await terminate(fakeExited.proc, () => false, {
      isWindows: true,
      windowsJob: retryingJob,
      taskkill: async () => {
        taskkillCalls += 1;
        return { code: 0 };
      },
    });
    expect(attempts).toBe(2);
    expect(taskkillCalls).toBe(0);
  });

  test("Finding 2a: CommandTunnelAdapter enforces BOTH constructor and call-site expectedLocalPort pins in every conflict direction before spawning", async () => {
    let spawnCount = 0;
    const signaledPids: Array<[number, NodeJS.Signals | 0]> = [];
    const fake = createControlledFakeChild({ pid: 6201, exitOnTermDelayMs: 0 });
    const fakeProcessKill = (pid: number, signal: NodeJS.Signals | 0) => {
      signaledPids.push([pid, signal]);
      if (signal === "SIGTERM" || signal === "SIGKILL") {
        fake.emitExit(0, null);
        return;
      }
      if (fake.hasExited()) {
        const err = new Error("ESRCH") as NodeJS.ErrnoException;
        err.code = "ESRCH";
        throw err;
      }
    };
    const guardedSpawn = (() => {
      spawnCount += 1;
      queueMicrotask(() => fake.stdout.write("https://dual-pin-cmd.example.test\n"));
      return fake.proc;
    }) as unknown as typeof spawn;

    const adapter = new CommandTunnelAdapter({
      commandTemplate: "synthetic-tunnel --port {port}",
      expectedLocalPort: 41001,
      spawnImpl: guardedSpawn,
      terminateOptions: {
        isWindows: false,
        termGraceMs: 50,
        killWaitMs: 50,
        processKill: fakeProcessKill,
      },
    });

    // Conflict direction 1: localPort matches constructor pin (A) but violates caller pin (B).
    await expect(
      adapter.start({ localPort: 41001, expectedLocalPort: 41002, streamId: "s-conflict-a" }),
    ).rejects.toThrow(/Refusing to tunnel port 41001.*only the guest-only listener port 41002/);

    // Conflict direction 2: localPort matches caller pin (B) but violates constructor pin (A).
    await expect(
      adapter.start({ localPort: 41002, expectedLocalPort: 41002, streamId: "s-conflict-b" }),
    ).rejects.toThrow(/Refusing to tunnel port 41002.*only the guest-only listener port 41001/);

    // Conflict direction 3: localPort (C) violates both pins (A and B).
    await expect(
      adapter.start({ localPort: 41003, expectedLocalPort: 41002, streamId: "s-conflict-c" }),
    ).rejects.toThrow(/Refusing to tunnel port 41003.*only the guest-only listener port 41001/);

    // Must not have spawned on any conflicting call.
    expect(spawnCount).toBe(0);

    // Matching BOTH constructor pin (A) and caller pin (A) succeeds.
    const handle = await adapter.start({
      localPort: 41001,
      expectedLocalPort: 41001,
      streamId: "s-match-both",
    });
    expect(spawnCount).toBe(1);
    expect(handle.publicUrl).toBe("https://dual-pin-cmd.example.test");
    await handle.close();
    expect(fake.hasExited()).toBe(true);
    expect(signaledPids).toContainEqual([-6201, "SIGTERM"]);
  });

  test("Finding 2b: CloudflareTunnelAdapter enforces BOTH constructor and call-site expectedLocalPort pins in every conflict direction before spawning", async () => {
    const tempDir = mkdtempSync(join(tmpdir(), "pf-cf-dual-pin-"));
    try {
      const dummyBin = join(tempDir, process.platform === "win32" ? "cloudflared.exe" : "cloudflared");
      writeFileSync(dummyBin, "#!/bin/sh\nexit 0\n");
      chmodSync(dummyBin, 0o755);

      let spawnCount = 0;
      const fake = createControlledFakeChild({ pid: 6202, exitOnTermDelayMs: 0 });
      const guardedSpawn = (() => {
        spawnCount += 1;
        queueMicrotask(() =>
          fake.stderr.write("2026-01-01 INF | https://dual-pin-cf.trycloudflare.com |\n"),
        );
        return fake.proc;
      }) as unknown as typeof spawn;

      const adapter = new CloudflareTunnelAdapter({
        binaryPath: dummyBin,
        expectedLocalPort: 42001,
        spawnImpl: guardedSpawn,
        terminateOptions: { termGraceMs: 50, killGraceMs: 50 },
      });

      // Conflict direction 1: localPort matches constructor pin (A) but violates caller pin (B).
      await expect(
        adapter.start({ localPort: 42001, expectedLocalPort: 42002, streamId: "s-cf-conflict-a" }),
      ).rejects.toThrow(/Refusing to tunnel port 42001.*only the guest-only listener port 42002/);

      // Conflict direction 2: localPort matches caller pin (B) but violates constructor pin (A).
      await expect(
        adapter.start({ localPort: 42002, expectedLocalPort: 42002, streamId: "s-cf-conflict-b" }),
      ).rejects.toThrow(/Refusing to tunnel port 42002.*only the guest-only listener port 42001/);

      // Conflict direction 3: localPort (C) violates both pins (A and B).
      await expect(
        adapter.start({ localPort: 42003, expectedLocalPort: 42002, streamId: "s-cf-conflict-c" }),
      ).rejects.toThrow(/Refusing to tunnel port 42003.*only the guest-only listener port 42001/);

      // Single-pin mismatch when caller omits expectedLocalPort.
      await expect(
        adapter.start({ localPort: 42002, streamId: "s-cf-ctor-only" }),
      ).rejects.toThrow(/Refusing to tunnel port 42002.*only the guest-only listener port 42001/);

      // Single-pin mismatch when constructor omits expectedLocalPort.
      const callerOnlyAdapter = new CloudflareTunnelAdapter({
        binaryPath: dummyBin,
        spawnImpl: guardedSpawn,
      });
      await expect(
        callerOnlyAdapter.start({
          localPort: 42001,
          expectedLocalPort: 42002,
          streamId: "s-cf-call-only",
        }),
      ).rejects.toThrow(/Refusing to tunnel port 42001.*only the guest-only listener port 42002/);

      expect(spawnCount).toBe(0);

      // Matching BOTH constructor pin (A) and caller pin (A) succeeds.
      const handle = await adapter.start({
        localPort: 42001,
        expectedLocalPort: 42001,
        streamId: "s-cf-match-both",
      });
      expect(spawnCount).toBe(1);
      expect(handle.publicUrl).toBe("https://dual-pin-cf.trycloudflare.com");
      await handle.close();
    } finally {
      rmSync(tempDir, { recursive: true, force: true });
    }
  });

  test("Astra re-review Finding 1: Windows terminateTree/close after early control socket disconnect rejects with channel error (not ReferenceError) and does not cache the rejection", async () => {
    const tempDir = mkdtempSync(join(tmpdir(), "pf-winjob-closed-sock-"));
    const sockPath1 = createTestIpcPipePath(tempDir, "job-direct");
    const sockPath2 = createTestIpcPipePath(tempDir, "job-adapter");
    try {
      // 1. Direct spawnWindowsJobSupervisedCommand + job.terminateTree()
      let directSocketClosed!: () => void;
      const directSocketClosedPromise = new Promise<void>((r) => {
        directSocketClosed = r;
      });
      const fakeDirect = createControlledFakeChild({ pid: 9931, exitOnTermDelayMs: 0 });
      const directSpawnImpl = ((
        _bin: string,
        _args: string[],
        spawnOpts?: { env?: NodeJS.ProcessEnv },
      ) => {
        const pipePath = spawnOpts?.env?.PEEKFEED_JOB_PIPE!;
        const token = spawnOpts?.env?.PEEKFEED_JOB_TOKEN!;
        queueMicrotask(() => {
          const sock = netConnect(pipePath);
          let buf = "";
          sock.on("connect", () => {
            sock.write(`AUTH ${token}\n`);
          });
          sock.on("data", (chunk) => {
            buf += chunk.toString("utf8");
            if (buf.includes("GO\n")) {
              sock.write("READY 9932\n", () => {
                // Disconnect control socket BEFORE terminateTree() is ever called.
                sock.destroy();
              });
            }
          });
          sock.once("close", () => {
            directSocketClosed();
          });
        });
        return fakeDirect.proc;
      }) as unknown as typeof spawn;

      const winProc = await spawnWindowsJobSupervisedCommand({
        command: "synthetic-tunnel --port 4173",
        spawnImpl: directSpawnImpl,
        terminateTimeoutMs: 1000,
        pipePath: sockPath1,
        powershellPath: "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
        cmdPath: "C:\\Windows\\System32\\cmd.exe",
      });

      await directSocketClosedPromise;
      // Allow server-side close event to fire before calling terminateTree().
      await new Promise<void>((r) => setTimeout(r, 40));

      const firstPromise = winProc.job.terminateTree();
      let firstErr: unknown;
      try {
        await firstPromise;
      } catch (err) {
        firstErr = err;
      }
      expect(firstErr).toBeInstanceOf(Error);
      expect(firstErr).not.toBeInstanceOf(ReferenceError);
      expect((firstErr as Error).message).toMatch(/job supervisor control channel is closed/i);

      // Second call must make a fresh attempt rather than returning a cached rejected promise.
      const secondPromise = winProc.job.terminateTree();
      expect(secondPromise).not.toBe(firstPromise);
      let secondErr: unknown;
      try {
        await secondPromise;
      } catch (err) {
        secondErr = err;
      }
      expect(secondErr).toBeInstanceOf(Error);
      expect(secondErr).not.toBeInstanceOf(ReferenceError);
      expect(secondErr).not.toBe(firstErr);
      expect((secondErr as Error).message).toMatch(/job supervisor control channel is closed/i);
      winProc.dispose?.();

      // 2. End-to-end CommandTunnelAdapter handle.close() after early supervisor disconnect
      let adapterSocketClosed!: () => void;
      const adapterSocketClosedPromise = new Promise<void>((r) => {
        adapterSocketClosed = r;
      });
      const fakeAdapter = createControlledFakeChild({ pid: 9933, exitOnTermDelayMs: 0 });
      const adapterSpawnImpl = ((
        _bin: string,
        _args: string[],
        spawnOpts?: { env?: NodeJS.ProcessEnv },
      ) => {
        const pipePath = spawnOpts?.env?.PEEKFEED_JOB_PIPE!;
        const token = spawnOpts?.env?.PEEKFEED_JOB_TOKEN!;
        queueMicrotask(() => {
          const sock = netConnect(pipePath);
          let buf = "";
          sock.on("connect", () => {
            sock.write(`AUTH ${token}\n`);
          });
          sock.on("data", (chunk) => {
            buf += chunk.toString("utf8");
            if (buf.includes("GO\n")) {
              sock.write("READY 9934\n", () => {
                fakeAdapter.stdout.write("https://win-disconnect-before-close.example.test\n");
                sock.destroy();
              });
            }
          });
          sock.once("close", () => {
            adapterSocketClosed();
          });
        });
        return fakeAdapter.proc;
      }) as unknown as typeof spawn;

      const adapter = new CommandTunnelAdapter({
        commandTemplate: "synthetic-tunnel --port {port}",
        startupTimeoutMs: 3000,
        terminateOptions: { isWindows: true, termGraceMs: 500 },
        windowsJobSpawner: ({ command, signal, terminateTimeoutMs }) =>
          spawnWindowsJobSupervisedCommand({
            command,
            spawnImpl: adapterSpawnImpl,
            signal,
            terminateTimeoutMs,
            pipePath: sockPath2,
            powershellPath: "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
            cmdPath: "C:\\Windows\\System32\\cmd.exe",
          }),
      });

      const handle = await adapter.start({
        localPort: 4173,
        streamId: "s-win-disconnect-before-close",
      });
      await adapterSocketClosedPromise;
      await new Promise<void>((r) => setTimeout(r, 40));

      const firstClose = handle.close();
      let closeErr1: unknown;
      try {
        await firstClose;
      } catch (err) {
        closeErr1 = err;
      }
      expect(closeErr1).toBeInstanceOf(Error);
      expect(closeErr1).not.toBeInstanceOf(ReferenceError);
      expect((closeErr1 as Error).message).toMatch(/job supervisor control channel is closed/i);

      const secondClose = handle.close();
      expect(secondClose).not.toBe(firstClose);
      let closeErr2: unknown;
      try {
        await secondClose;
      } catch (err) {
        closeErr2 = err;
      }
      expect(closeErr2).toBeInstanceOf(Error);
      expect(closeErr2).not.toBeInstanceOf(ReferenceError);
      expect(closeErr2).not.toBe(closeErr1);
      expect((closeErr2 as Error).message).toMatch(/job supervisor control channel is closed/i);
    } finally {
      rmSync(tempDir, { recursive: true, force: true });
    }
  });

  test("Astra re-review Finding 2: appendUrlPath and browser appendSharePath preserve empty routing-query segments verbatim", async () => {
    // 1. appendUrlPath preserves consecutive, leading, and trailing empty segments.
    expect(
      appendUrlPath(
        "https://demo.example.test/prefix?r=a&&sig=b",
        "/api/stream/events?limit=1",
      ),
    ).toBe("https://demo.example.test/prefix/api/stream/events?r=a&&sig=b&limit=1");

    expect(
      appendUrlPath(
        "https://demo.example.test/prefix?r=a&&afterSeq=0&sig=b",
        "/api/stream/events?afterSeq=5&limit=1",
      ),
    ).toBe("https://demo.example.test/prefix/api/stream/events?r=a&&sig=b&afterSeq=5&limit=1");

    expect(
      appendUrlPath(
        "https://demo.example.test/prefix?&r=a",
        "/api/stream/events?limit=1",
      ),
    ).toBe("https://demo.example.test/prefix/api/stream/events?&r=a&limit=1");

    expect(
      appendUrlPath(
        "https://demo.example.test/prefix?r=a&",
        "/api/stream/events?limit=1",
      ),
    ).toBe("https://demo.example.test/prefix/api/stream/events?r=a&&limit=1");

    expect(
      appendUrlPath(
        "https://demo.example.test/prefix?&r=a&",
        "/api/stream/events?limit=1",
      ),
    ).toBe("https://demo.example.test/prefix/api/stream/events?&r=a&&limit=1");

    // 2. Browser inline buildGuestShareEndpointUrl preserves consecutive, leading, and trailing empty segments.
    const html = renderGuestUiHtml({
      shareUrl: "https://demo.example.test/prefix?r=a&&sig=b",
      pagePath: "/",
    });
    const scriptBody = html.match(/<script>([\s\S]*?)<\/script>/)?.[1] ?? "";
    const startIdx = scriptBody.indexOf("function getAdvertisedMountPath(");
    const endIdx = scriptBody.indexOf("function isCrossShellSafeArg(");
    expect(startIdx).toBeGreaterThan(-1);
    expect(endIdx).toBeGreaterThan(startIdx);
    const helperBlock = scriptBody.slice(startIdx, endIdx);
    const runShareEndpoint = (
      urlStr: string,
      suffixPath: string,
      extraParams?: Record<string, string | undefined>,
    ): string => {
      const origin = new URL(urlStr).origin;
      const fn = new Function(
        "baseUrl",
        "window",
        "location",
        "document",
        `${helperBlock}\nreturn buildGuestShareEndpointUrl;`,
      )(
        urlStr,
        { location: { origin, href: urlStr } },
        { origin, href: urlStr },
        { body: { dataset: { shareUrl: urlStr, pagePath: "/" } } },
      ) as (ep: string, extra?: Record<string, string | undefined>) => string;
      return fn(suffixPath, extraParams);
    };

    expect(
      runShareEndpoint("https://demo.example.test/prefix?r=a&&sig=b", "/api/stream/events", {
        limit: "1",
      }),
    ).toBe("https://demo.example.test/prefix/api/stream/events?r=a&&sig=b&limit=1");

    expect(
      runShareEndpoint(
        "https://demo.example.test/prefix?r=a&&afterSeq=0&sig=b",
        "/api/stream/events?afterSeq=5",
        { limit: "1" },
      ),
    ).toBe("https://demo.example.test/prefix/api/stream/events?r=a&&sig=b&afterSeq=5&limit=1");

    expect(
      runShareEndpoint("https://demo.example.test/prefix?&r=a", "/api/stream/events", { limit: "1" }),
    ).toBe("https://demo.example.test/prefix/api/stream/events?&r=a&limit=1");

    expect(
      runShareEndpoint("https://demo.example.test/prefix?r=a&", "/api/stream/events", { limit: "1" }),
    ).toBe("https://demo.example.test/prefix/api/stream/events?r=a&&limit=1");

    expect(
      runShareEndpoint("https://demo.example.test/prefix?&r=a&", "/api/stream/events", {
        limit: "1",
      }),
    ).toBe("https://demo.example.test/prefix/api/stream/events?&r=a&&limit=1");

    // 3. End-to-end HTTP gateway enforcing exact `r=a&&sig=b` routing bytes across knock + pagination.
    const requiredRawPrefix = "r=a&&sig=b";
    const seenUrls: string[] = [];
    const gatewayServer = createServer((req, res) => {
      const rawUrl = req.url ?? "";
      seenUrls.push(rawUrl);
      const qIdx = rawUrl.indexOf("?");
      const rawQuery = qIdx === -1 ? "" : rawUrl.slice(qIdx + 1);
      if (rawQuery !== requiredRawPrefix && !rawQuery.startsWith(`${requiredRawPrefix}&`)) {
        res.writeHead(403, { "Content-Type": "application/json" });
        res.end(JSON.stringify({ error: `Raw routing query mismatch: ${rawQuery}` }));
        return;
      }
      const rawPath = qIdx === -1 ? rawUrl : rawUrl.slice(0, qIdx);
      if (rawPath === "/prefix/api/knock") {
        res.writeHead(200, { "Content-Type": "application/json" });
        res.end(JSON.stringify({ guestId: "g-empty-seg", guestToken: "tok-empty-seg", state: "approved" }));
        return;
      }
      if (rawPath === "/prefix/api/stream/events") {
        res.writeHead(200, { "Content-Type": "application/json" });
        res.end(JSON.stringify({ events: [] }));
        return;
      }
      res.writeHead(404, { "Content-Type": "application/json" });
      res.end(JSON.stringify({ error: "Not found" }));
    });
    await new Promise<void>((r) => gatewayServer.listen(0, "127.0.0.1", () => r()));
    const addr = gatewayServer.address();
    if (!addr || typeof addr === "string") throw new Error("Expected numeric port");
    try {
      const shareUrl = `http://127.0.0.1:${addr.port}/prefix?r=a&&sig=b`;
      const { guestToken } = await knockAndWaitForApproval(shareUrl, "Guest", "agent", () => {});
      const client = new RemoteHttpStreamClient(shareUrl, guestToken);
      await client.getRecentEvents({ limit: 1 });
      expect(seenUrls).toEqual([
        "/prefix/api/knock?r=a&&sig=b",
        "/prefix/api/stream/events?r=a&&sig=b&limit=1",
      ]);
    } finally {
      await new Promise<void>((r) => gatewayServer.close(() => r()));
    }
  });
});

describe("Astra PR #26 review regression tests (URL userinfo redaction, cross-shell CLI quoting, lock acquisition without hard links)", () => {
  test("Finding 1: TunnelDiagnosticLog and tunnel early-exit errors redact URL userinfo with or without colon while sparing emails and path/query @", async () => {
    const log = new TunnelDiagnosticLog({ maxTotalChars: 8000, maxLineChars: 512 });
    const collector = log.createStreamCollector();

    collector.push("proxy: http://dummy-access@localhost:8080/\n");
    collector.push("comma-user: http://dummy,access@localhost:8080/\n");
    collector.push("subdelims-full: http://u!$&'()*+,;=:p!$&'()*+,;=@localhost:8080/api?token=synth-sd\n");
    collector.push("subdelims-useronly: socks5://tok!$&()*+,;=@127.0.0.1:1080\n");
    collector.push("paren-wrapped-cred: (http://user(1),access@localhost:8080/)\n");
    collector.push("ipv6-comma: http://dummy,ipv6@[::1]:8080/health\n");
    collector.push("upstream: https://dummy-tok-99@proxy.example.test:8443/api?token=synth-q\n");
    collector.push("socks: socks5://dummy-socks-tok@127.0.0.1:1080\n");
    collector.push("ipv6: http://dummy-ipv6-tok@[::1]:8080/health\n");
    collector.push("embedded-at: http://dummy-user:p@ssword99@localhost:8080/v1\n");
    collector.push("empty-pass: http://dummy-empty-pass:@localhost:8080/\n");
    collector.push("empty-user: http://:dummy-empty-user@localhost:8080/\n");
    collector.push("multi: http://dummy-multi-a@host1:8080,socks5://dummy-multi-b@host2:1080\n");
    // Split across writes to verify line buffering still redacts user-only userinfo.
    collector.push("split: http://dummy-spl");
    collector.push("it,access@localhost:8080/\n");
    // Non-userinfo `@` cases that must NOT be falsely rewritten as URL credentials.
    collector.push("path-at: https://example.test/@publicuser/post\n");
    collector.push("query-at: https://example.test/users?email=alice@example.test\n");
    collector.push("hash-at: https://example.test#section@1\n");
    collector.push("bare-email: Contact support@example.test for help\n");
    collector.push("adjacent: (https://example.test)(other@example.test)\n");
    collector.push("brackets-sq: [https://example.test][other@example.test]\n");
    collector.push("brackets-curly: {https://example.test}{other@example.test}\n");
    collector.push("brackets-angle: <https://example.test><other@example.test>\n");
    collector.push("quoted-single: 'https://example.test','other@example.test'\n");
    collector.push('quoted-double: "https://example.test","other@example.test"\n');
    collector.push("already: http://[REDACTED:CREDENTIALS]@localhost:8080/\n");

    const formatted = log.format();
    const forbidden = [
      "dummy-access",
      "dummy,access",
      "u!$&'()*+,;=",
      "p!$&'()*+,;=",
      "synth-sd",
      "tok!$&()*+,;=",
      "user(1),access",
      "dummy,ipv6",
      "dummy-tok-99",
      "dummy-socks-tok",
      "dummy-ipv6-tok",
      "dummy-user",
      "p@ssword99",
      "dummy-empty-pass",
      "dummy-empty-user",
      "dummy-multi-a",
      "dummy-multi-b",
      "dummy-split,access",
      "synth-q",
    ];
    for (const secret of forbidden) {
      expect(formatted).not.toContain(secret);
    }

    expect(formatted).toContain("proxy: http://[REDACTED:CREDENTIALS]@localhost:8080/");
    expect(formatted).toContain("comma-user: http://[REDACTED:CREDENTIALS]@localhost:8080/");
    expect(formatted).toContain(
      "subdelims-full: http://[REDACTED:CREDENTIALS]@localhost:8080/api?[REDACTED:QUERY]",
    );
    expect(formatted).toContain("subdelims-useronly: socks5://[REDACTED:CREDENTIALS]@127.0.0.1:1080");
    expect(formatted).toContain("paren-wrapped-cred: (http://[REDACTED:CREDENTIALS]@localhost:8080/)");
    expect(formatted).toContain("ipv6-comma: http://[REDACTED:CREDENTIALS]@[::1]:8080/health");
    expect(formatted).toContain(
      "upstream: https://[REDACTED:CREDENTIALS]@proxy.example.test:8443/api?[REDACTED:QUERY]",
    );
    expect(formatted).toContain("socks: socks5://[REDACTED:CREDENTIALS]@127.0.0.1:1080");
    expect(formatted).toContain("ipv6: http://[REDACTED:CREDENTIALS]@[::1]:8080/health");
    expect(formatted).toContain("embedded-at: http://[REDACTED:CREDENTIALS]@localhost:8080/v1");
    expect(formatted).toContain("empty-pass: http://[REDACTED:CREDENTIALS]@localhost:8080/");
    expect(formatted).toContain("empty-user: http://[REDACTED:CREDENTIALS]@localhost:8080/");
    expect(formatted).toContain(
      "multi: http://[REDACTED:CREDENTIALS]@host1:8080,socks5://[REDACTED:CREDENTIALS]@host2:1080",
    );
    expect(formatted).toContain("split: http://[REDACTED:CREDENTIALS]@localhost:8080/");
    expect(formatted).toContain("path-at: https://example.test/@publicuser/post");
    expect(formatted).toContain("query-at: https://example.test/users?[REDACTED:QUERY]");
    expect(formatted).toContain("hash-at: https://example.test#[REDACTED:FRAGMENT]");
    expect(formatted).toContain("bare-email: Contact [REDACTED:EMAIL] for help");
    expect(formatted).toContain("adjacent: (https://example.test)([REDACTED:EMAIL])");
    expect(formatted).toContain("brackets-sq: [https://example.test][[REDACTED:EMAIL]]");
    expect(formatted).toContain("brackets-curly: {https://example.test}{[REDACTED:EMAIL]}");
    expect(formatted).toContain("brackets-angle: <https://example.test><[REDACTED:EMAIL]>");
    expect(formatted).toContain("quoted-single: 'https://example.test','[REDACTED:EMAIL]'");
    expect(formatted).toContain('quoted-double: "https://example.test","[REDACTED:EMAIL]"');
    expect(formatted).toContain("already: http://[REDACTED:CREDENTIALS]@localhost:8080/");

    // ReDoS sanity check: adversarial long input with repeated schemes/sub-delims/`@` stays linear.
    const redosLog = new TunnelDiagnosticLog({ maxTotalChars: 4000, maxLineChars: 512 });
    const redosCollector = redosLog.createStreamCollector();
    const tRedosStart = Date.now();
    redosCollector.push(`http://${"a,b;c!d$e&f'g(h)i*j+k=l@".repeat(400)}host.example.test/\n`);
    redosCollector.push(`${"http://a,b,c,".repeat(600)}\n`);
    expect(Date.now() - tRedosStart).toBeLessThan(500);
    expect(redosLog.format()).toContain("http://[REDACTED:CREDENTIALS]@host.example.test/");

    // End-to-end early-exit error test through CommandTunnelAdapter.
    const fakeCmd = createControlledFakeChild({ exitOnTermDelayMs: 5 });
    const cmdAdapter = new CommandTunnelAdapter({
      commandTemplate: "synthetic-tunnel --port {port}",
      startupTimeoutMs: 2000,
      spawnImpl: (() => {
        setTimeout(() => {
          fakeCmd.stderr.write("proxy: http://dummy-access@localhost:8080/\n");
          fakeCmd.stderr.write("proxy-comma: http://dummy,access@localhost:8080/\n");
          fakeCmd.stderr.write("proxy-subdelim: https://u!$&'()*+,;=:p!$&'()*+,;=@proxy.example.test:8443/\n");
          fakeCmd.stderr.write("fallback: socks5://dummy-useronly@127.0.0.1:1080\n");
          fakeCmd.emitExit(1, null);
        }, 10);
        return fakeCmd.proc;
      }) as unknown as typeof spawn,
    });
    let cmdErr: unknown;
    try {
      await cmdAdapter.start({ localPort: 4173, streamId: "s-cmd-userinfo" });
    } catch (caught) {
      cmdErr = caught;
    }
    expect(cmdErr).toBeInstanceOf(Error);
    const cmdMsg = (cmdErr as Error).message;
    expect(cmdMsg).not.toContain("dummy-access");
    expect(cmdMsg).not.toContain("dummy,access");
    expect(cmdMsg).not.toContain("u!$&'()*+,;=");
    expect(cmdMsg).not.toContain("p!$&'()*+,;=");
    expect(cmdMsg).not.toContain("dummy-useronly");
    expect(cmdMsg).toContain("proxy: http://[REDACTED:CREDENTIALS]@localhost:8080/");
    expect(cmdMsg).toContain("proxy-comma: http://[REDACTED:CREDENTIALS]@localhost:8080/");
    expect(cmdMsg).toContain("proxy-subdelim: https://[REDACTED:CREDENTIALS]@proxy.example.test:8443/");
    expect(cmdMsg).toContain("fallback: socks5://[REDACTED:CREDENTIALS]@127.0.0.1:1080");

    // End-to-end early-exit error test through CloudflareTunnelAdapter.
    const fakeCf = createControlledFakeChild({ exitOnTermDelayMs: 5 });
    const cfAdapter = new CloudflareTunnelAdapter({
      binaryPath: process.execPath,
      startupTimeoutMs: 2000,
      spawnImpl: (() => {
        setTimeout(() => {
          fakeCf.stderr.write("ERR failed to dial proxy: http://dummy-access@localhost:8080/\n");
          fakeCf.emitExit(1, null);
        }, 10);
        return fakeCf.proc;
      }) as unknown as typeof spawn,
    });
    let cfErr: unknown;
    try {
      await cfAdapter.start({ localPort: 4173, streamId: "s-cf-userinfo" });
    } catch (caught) {
      cfErr = caught;
    }
    expect(cfErr).toBeInstanceOf(Error);
    const cfMsg = (cfErr as Error).message;
    expect(cfMsg).not.toContain("dummy-access");
    expect(cfMsg).toContain("proxy: http://[REDACTED:CREDENTIALS]@localhost:8080/");
  });

  test("Finding 2: cross-shell CLI command generation works in POSIX sh, PowerShell, and Windows cmd.exe across url.ts, cli.ts, ui.ts, discord.ts, and http.ts", async () => {
    /**
     * Simulates PowerShell argument & expression evaluation for commands with unquoted,
     * single-quoted, double-quoted (with `$var` expansion and backtick escapes), and
     * parenthesized string concatenation expressions (`('a' + [char]33 + 'b')`), including
     * `& <cmd> ...` call operator and `powershell -NoProfile -Command "..."` delegation.
     */
    function simulatePowerShellArgv(
      commandLine: string,
      env: Record<string, string> = {},
    ): string[] {
      const envLower = new Map<string, string>();
      for (const [k, v] of Object.entries(env)) {
        envLower.set(k.toLowerCase(), v);
      }

      const readSingleQuoted = (src: string, start: number): { value: string; next: number } => {
        let i = start + 1;
        let out = "";
        while (i < src.length) {
          if (src[i] === "'") {
            if (i + 1 < src.length && src[i + 1] === "'") {
              out += "'";
              i += 2;
              continue;
            }
            return { value: out, next: i + 1 };
          }
          out += src[i]!;
          i += 1;
        }
        throw new Error(`Unterminated PowerShell single-quoted string in: ${src}`);
      };

      const readDoubleQuoted = (src: string, start: number): { value: string; next: number } => {
        let i = start + 1;
        let out = "";
        while (i < src.length) {
          const ch = src[i]!;
          if (ch === "`" && i + 1 < src.length) {
            out += src[i + 1]!;
            i += 2;
            continue;
          }
          if (ch === '"') {
            return { value: out, next: i + 1 };
          }
          if (ch === "$") {
            const match = /^[A-Za-z_][A-Za-z0-9_]*/.exec(src.slice(i + 1));
            if (match) {
              out += envLower.get(match[0].toLowerCase()) ?? "";
              i += 1 + match[0].length;
              continue;
            }
          }
          out += ch;
          i += 1;
        }
        throw new Error(`Unterminated PowerShell double-quoted string in: ${src}`);
      };

      const evalParenStringExpr = (src: string, start: number): { value: string; next: number } => {
        let i = start + 1;
        let result: string | number | undefined;
        let expectOperand = true;
        while (i < src.length) {
          while (i < src.length && /\s/.test(src[i]!)) i += 1;
          if (src[i] === ")") {
            if (expectOperand || result === undefined) {
              throw new Error(`Malformed PowerShell parenthesized expression in: ${src}`);
            }
            return { value: String(result), next: i + 1 };
          }
          if (!expectOperand) {
            if (src[i] !== "+") {
              throw new Error(`Expected '+' in PowerShell expression in: ${src}`);
            }
            i += 1;
            expectOperand = true;
            continue;
          }
          let operand: { kind: "string"; val: string } | { kind: "char"; code: number };
          if (src[i] === "'") {
            const parsed = readSingleQuoted(src, i);
            operand = { kind: "string", val: parsed.value };
            i = parsed.next;
          } else if (src.slice(i, i + 6).toLowerCase() === "[char]") {
            const numMatch = /^\d+/.exec(src.slice(i + 6));
            if (!numMatch) {
              throw new Error(`Invalid [char] literal in: ${src}`);
            }
            operand = { kind: "char", code: Number(numMatch[0]) };
            i += 6 + numMatch[0].length;
          } else {
            throw new Error(`Unsupported operand in PowerShell expression at ${i}: ${src}`);
          }
          if (result === undefined) {
            result = operand.kind === "string" ? operand.val : operand.code;
          } else if (typeof result === "string") {
            result += operand.kind === "string" ? operand.val : String.fromCharCode(operand.code);
          } else {
            // Replicates real PowerShell: `[char] + [char]` does integer addition and
            // `[char] + 'str'` fails conversion unless LHS is a System.String.
            if (operand.kind === "char") {
              result += operand.code;
            } else {
              throw new Error(`PowerShell cannot add string to [char] LHS without string LHS in: ${src}`);
            }
          }
          expectOperand = false;
        }
        throw new Error(`Unterminated PowerShell '(' expression in: ${src}`);
      };

      const argv: string[] = [];
      let i = 0;
      const len = commandLine.length;
      while (i < len) {
        while (i < len && /\s/.test(commandLine[i]!)) i += 1;
        if (i >= len) break;
        if (argv.length === 0 && commandLine[i] === "&" && (i + 1 >= len || /\s/.test(commandLine[i + 1]!))) {
          i += 1;
          continue;
        }
        if (commandLine[i] === "'") {
          const parsed = readSingleQuoted(commandLine, i);
          argv.push(parsed.value);
          i = parsed.next;
        } else if (commandLine[i] === '"') {
          const parsed = readDoubleQuoted(commandLine, i);
          argv.push(parsed.value);
          i = parsed.next;
        } else if (commandLine[i] === "(") {
          const parsed = evalParenStringExpr(commandLine, i);
          argv.push(parsed.value);
          i = parsed.next;
        } else {
          let arg = "";
          while (i < len && !/\s/.test(commandLine[i]!)) {
            const ch = commandLine[i]!;
            if (ch === "&" || ch === "|" || ch === ";" || ch === "`" || ch === "$") {
              throw new Error(`PowerShell unquoted metacharacter '${ch}' in: ${commandLine}`);
            }
            arg += ch;
            i += 1;
          }
          argv.push(arg);
        }
      }
      if (
        argv.length === 4 &&
        argv[0]!.toLowerCase() === "powershell" &&
        argv[1]!.toLowerCase() === "-noprofile" &&
        argv[2]!.toLowerCase() === "-command"
      ) {
        return simulatePowerShellArgv(argv[3]!, env);
      }
      return argv;
    }

    /**
     * Simulates interactive Windows `cmd.exe` parsing:
     * - Phase 1: `%VAR%` expansion (case-insensitive lookup; unmatched left literal).
     * - Phase 2: quote toggling / unquoted `&|<>` operator splitting / unquoted `^` escapes.
     * - Phase 5 (when `delayedExpansion: true`, i.e. `cmd /V:ON`): delayed `!VAR!` expansion
     *   EVEN INSIDE DOUBLE QUOTES (undefined `!VAR!` and lone `!` are stripped; `^!` emits `!`).
     * - Phase 3: Win32 `CommandLineToArgvW` / MS CRT argv splitting.
     * When the resulting command invokes `powershell -NoProfile -Command <script>`, also
     * evaluates `<script>` through `simulatePowerShellArgv` so the final target argv is verified.
     */
    function simulateCmdExeSingleCommandArgv(
      commandLine: string,
      env: Record<string, string>,
      opts: { delayedExpansion?: boolean } = {},
    ): string[] {
      const envUpper = new Map<string, string>();
      for (const [k, v] of Object.entries(env)) {
        envUpper.set(k.toUpperCase(), v);
      }
      let expanded = "";
      for (let i = 0; i < commandLine.length; ) {
        if (commandLine[i] === "%") {
          const close = commandLine.indexOf("%", i + 1);
          if (close > i + 1) {
            const name = commandLine.slice(i + 1, close);
            const hit = envUpper.get(name.toUpperCase());
            if (hit !== undefined) {
              expanded += hit;
              i = close + 1;
              continue;
            }
          }
        }
        expanded += commandLine[i]!;
        i += 1;
      }

      let passedToCreateProcess = "";
      let inQuotes = false;
      for (let i = 0; i < expanded.length; i += 1) {
        const ch = expanded[i]!;
        if (ch === '"') {
          inQuotes = !inQuotes;
          passedToCreateProcess += ch;
        } else if (!inQuotes && ch === "^" && i + 1 < expanded.length) {
          i += 1;
          passedToCreateProcess += expanded[i]!;
        } else if (!inQuotes && (ch === "&" || ch === "|" || ch === "<" || ch === ">")) {
          throw new Error(`cmd.exe unquoted operator '${ch}' in: ${commandLine}`);
        } else {
          passedToCreateProcess += ch;
        }
      }

      if (opts.delayedExpansion && passedToCreateProcess.includes("!")) {
        let delayed = "";
        for (let i = 0; i < passedToCreateProcess.length; ) {
          const ch = passedToCreateProcess[i]!;
          if (ch === "^" && i + 1 < passedToCreateProcess.length) {
            delayed += passedToCreateProcess[i + 1]!;
            i += 2;
            continue;
          }
          if (ch === "!") {
            const close = passedToCreateProcess.indexOf("!", i + 1);
            if (close !== -1) {
              const name = passedToCreateProcess.slice(i + 1, close);
              delayed += envUpper.get(name.toUpperCase()) ?? "";
              i = close + 1;
              continue;
            }
            // Lone unescaped `!` is stripped under cmd /V:ON delayed expansion.
            i += 1;
            continue;
          }
          delayed += ch;
          i += 1;
        }
        passedToCreateProcess = delayed;
      }

      const argv: string[] = [];
      let i = 0;
      const len = passedToCreateProcess.length;
      while (i < len) {
        while (i < len && (passedToCreateProcess[i] === " " || passedToCreateProcess[i] === "\t")) {
          i += 1;
        }
        if (i >= len) break;
        let arg = "";
        let crtInQuotes = false;
        while (i < len) {
          const ch = passedToCreateProcess[i]!;
          if (!crtInQuotes && (ch === " " || ch === "\t")) {
            break;
          }
          if (ch === "\\") {
            let bsCount = 0;
            while (i < len && passedToCreateProcess[i] === "\\") {
              bsCount += 1;
              i += 1;
            }
            if (i < len && passedToCreateProcess[i] === '"') {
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
            crtInQuotes = !crtInQuotes;
            i += 1;
            continue;
          }
          arg += ch;
          i += 1;
        }
        argv.push(arg);
      }
      if (
        argv.length === 4 &&
        argv[0]!.toLowerCase() === "powershell" &&
        argv[1]!.toLowerCase() === "-noprofile" &&
        argv[2]!.toLowerCase() === "-command"
      ) {
        return simulatePowerShellArgv(argv[3]!, env);
      }
      return argv;
    }

    /**
     * Executes a real POSIX `/bin/sh -c` to parse the argument token and prove exact argv delivery.
     */
    function parseWithRealPosixSh(commandWithBunPrefix: string): string[] {
      const argSection = commandWithBunPrefix.replace(/^bun run src\/cli\.ts /, "");
      const out = spawnSync(
        "/bin/sh",
        ["-c", `set -- ${argSection}; for a in "$@"; do printf '%s\\0' "$a"; done`],
        { encoding: "utf8" },
      );
      expect(out.status).toBe(0);
      const raw = out.stdout;
      return raw.endsWith("\0") ? raw.slice(0, -1).split("\0") : raw ? raw.split("\0") : [];
    }

    const syntheticWinEnv = {
      PATH: "C:\\Windows\\System32",
      TEMP: "C:\\Temp",
      OS: "Windows_NT",
      "2F": "SHOULD_NOT_EXPAND",
      PF_ROUTE: "EXPANDED_DELAYED_WRONG",
      name: "EXPANDED_PS_WRONG",
    };

    const testValues = [
      "https://demo.example.test",
      "https://demo.example.test/prefix/share",
      "https://demo.example.test/share?r=a&sig=b",
      "https://demo.example.test/share?r=a%2Fb&sig=c%20d&env=%PATH%",
      "https://demo.example.test/share?route=!PF_ROUTE!",
      "https://demo.example.test/share?route=!PF_ROUTE!&user=$name&env=%PATH%",
      "https://demo.example.test/share?team=o'reilly&route=!PF_ROUTE!&user=$name&r=a%2Fb",
      "!PF_ROUTE!",
      `tok'special&1%PATH%!PF_ROUTE!$name"x\\`,
    ];

    // 1. Unit tests on url.ts cross-shell helpers across all shells.
    expect(isCrossShellSafeArg("https://demo.example.test")).toBe(true);
    expect(isCrossShellSafeArg("https://demo.example.test/prefix/share")).toBe(true);
    expect(isCrossShellSafeArg("https://demo.example.test/share?r=a&sig=b")).toBe(false);
    expect(isCrossShellSafeArg("https://demo.example.test/share?r=a%2Fb")).toBe(false);
    expect(isCrossShellSafeArg("https://demo.example.test/share?route=!PF_ROUTE!")).toBe(false);

    // Plain URLs stay unquoted across all shells so cmd.exe never receives literal single quotes.
    expect(formatShellArg("https://demo.example.test", "posix")).toBe("https://demo.example.test");
    expect(formatShellArg("https://demo.example.test", "powershell")).toBe("https://demo.example.test");
    expect(formatShellArg("https://demo.example.test", "cmd")).toBe("https://demo.example.test");
    expect(formatLabeledShellCommands("bun run src/cli.ts mcp", "https://demo.example.test")).toEqual([
      "bun run src/cli.ts mcp https://demo.example.test",
    ]);

    expect(detectHostShell("linux", {})).toBe("posix");
    expect(detectHostShell("darwin", {})).toBe("posix");
    expect(detectHostShell("win32", { PROMPT: "$P$G" })).toBe("cmd");
    expect(
      detectHostShell("win32", {
        PROMPT: "$P$G",
        PSModulePath:
          "C:\\Program Files\\WindowsPowerShell\\Modules;C:\\Windows\\system32\\WindowsPowerShell\\v1.0\\Modules",
      }),
    ).toBe("cmd");
    expect(detectHostShell("win32", { POWERSHELL_DISTRIBUTION_CHANNEL: "MSI:Windows 10" })).toBe("powershell");
    // Windows PowerShell 5.1 lacks POWERSHELL_DISTRIBUTION_CHANNEL and PROMPT (or adds user
    // Documents\WindowsPowerShell\Modules when launched from cmd.exe): must select PowerShell,
    // never silently picking cmd double-quoting that expands `$name`!
    expect(detectHostShell("win32", {})).toBe("powershell");
    expect(detectHostShell("win32", { ComSpec: "C:\\Windows\\System32\\cmd.exe" })).toBe("powershell");
    expect(
      detectHostShell("win32", {
        PROMPT: "$P$G",
        PSModulePath:
          "C:\\Users\\demo\\Documents\\WindowsPowerShell\\Modules;C:\\Program Files\\WindowsPowerShell\\Modules",
      }),
    ).toBe("powershell");
    expect(detectHostShell("win32", { MSYSTEM: "MINGW64" })).toBe("posix");

    // Prove PowerShell 5.1 ambiguous-env detection preserves literal `$name` in URLs.
    const ps51Shell = detectHostShell("win32", { ComSpec: "C:\\Windows\\System32\\cmd.exe" });
    expect(ps51Shell).toBe("powershell");
    const dollarUrl = "https://demo.example.test/share?user=$name&route=!PF_ROUTE!";
    const dollarCmds = buildShellCommands("bun run src/cli.ts mcp", dollarUrl);
    expect(simulatePowerShellArgv(dollarCmds[ps51Shell], syntheticWinEnv)).toEqual([
      "bun",
      "run",
      "src/cli.ts",
      "mcp",
      dollarUrl,
    ]);
    // Prove cmd /V:ON simulator genuinely catches raw unescaped `!PF_ROUTE!` in double quotes.
    expect(
      simulateCmdExeSingleCommandArgv(
        'bun run src/cli.ts mcp "https://demo.example.test/share?route=!PF_ROUTE!"',
        syntheticWinEnv,
        { delayedExpansion: true },
      )[4],
    ).toBe("https://demo.example.test/share?route=EXPANDED_DELAYED_WRONG");
    // Prove PowerShell simulator genuinely catches raw double-quoted `$name` expansion.
    expect(
      simulatePowerShellArgv(
        'bun run src/cli.ts mcp "https://demo.example.test/share?user=$name"',
        syntheticWinEnv,
      )[4],
    ).toBe("https://demo.example.test/share?user=EXPANDED_PS_WRONG");

    for (const val of testValues) {
      const cmds = buildShellCommands("bun run src/cli.ts mcp", val);
      // Real POSIX sh execution on POSIX hosts.
      if (process.platform !== "win32") {
        const posixArgs = parseWithRealPosixSh(cmds.posix);
        expect(posixArgs).toEqual(["mcp", val]);
      }
      // PowerShell parsing simulation (with `$name` defined in env).
      const psArgs = simulatePowerShellArgv(cmds.powershell, syntheticWinEnv);
      expect(psArgs).toEqual(["bun", "run", "src/cli.ts", "mcp", val]);
      // Windows cmd.exe /V:OFF simulation.
      const cmdOffArgs = simulateCmdExeSingleCommandArgv(cmds.cmd, syntheticWinEnv, {
        delayedExpansion: false,
      });
      expect(cmdOffArgs).toEqual(["bun", "run", "src/cli.ts", "mcp", val]);
      // Windows cmd.exe /V:ON (delayed expansion) simulation.
      const cmdOnArgs = simulateCmdExeSingleCommandArgv(cmds.cmd, syntheticWinEnv, {
        delayedExpansion: true,
      });
      expect(cmdOnArgs).toEqual(["bun", "run", "src/cli.ts", "mcp", val]);
      // When `cmds.cmd` uses the powershell wrapper (for `!`), pasting it into PowerShell
      // must also preserve `$name`, `!PF_ROUTE!`, and `%PATH%` verbatim.
      if (val.includes("!")) {
        expect(cmds.cmd).not.toContain("!");
        expect(cmds.cmd).not.toContain("%");
        expect(cmds.cmd).not.toContain("$");
        expect(simulatePowerShellArgv(cmds.cmd, syntheticWinEnv)).toEqual([
          "bun",
          "run",
          "src/cli.ts",
          "mcp",
          val,
        ]);
      }
    }

    // Explicit edge-case checks for quoteCmdShellArg, quotePowerShellArg, formatPowerShellStringExpr, formatCmdCommand.
    expect(quoteCmdShellArg("https://demo.example.test/share?r=a&sig=b")).toBe(
      '"https://demo.example.test/share?r=a&sig=b"',
    );
    expect(quoteCmdShellArg("https://demo.example.test/share?r=a%2Fb&env=%PATH%")).toBe(
      '"https://demo.example.test/share?r=a"^%"2Fb&env="^%"PATH"^%',
    );
    expect(quotePowerShellArg("tok'special&1")).toBe("'tok''special&1'");
    expect(formatPowerShellStringExpr("!PF_ROUTE!")).toBe("('' + [char]33 + 'PF_ROUTE' + [char]33)");
    expect(formatCmdCommand("bun run src/cli.ts mcp", "https://demo.example.test/?route=!PF_ROUTE!")).toBe(
      "powershell -NoProfile -Command \"& bun run src/cli.ts mcp ('https://demo.example.test/?route=' + [char]33 + 'PF_ROUTE' + [char]33)\"",
    );

    // 2. CLI integration test (--json AND non-TUI banner) for plain URL + multi-param percent-encoded URL
    //    using POSIX `--tunnel-cmd` and real `/bin/sh` verification (POSIX-only).
    if (process.platform !== "win32") {
      const repoRoot = resolve(import.meta.dir, "..");
      const cliPath = resolve(repoRoot, "src", "cli.ts");
      const fakeHome = mkdtempSync(join(tmpdir(), "peekfeed-cli-shell-home-"));
      const fakeWorkspace = mkdtempSync(join(tmpdir(), "peekfeed-cli-shell-ws-"));
      const cleanEnv: Record<string, string> = {
        HOME: fakeHome,
        TMPDIR: tmpdir(),
        PATH: process.env.PATH ?? "/usr/local/bin:/usr/bin:/bin",
      };

      try {
        const plainUrl = "https://demo.example.test";
        const complexUrl = "https://demo.example.test/share?r=a%2Fb&sig=c&env=%PATH%";

        for (const tunnelUrl of [plainUrl, complexUrl]) {
          const proc = realSpawn(
            process.execPath,
            [
              "run",
              cliPath,
              "share",
              "--demo",
              "--no-tui",
              "--json",
              "--auto",
              "--workspace",
              fakeWorkspace,
              "--tunnel-cmd",
              `printf '%s\\n' ${quotePosixShellArg(tunnelUrl)}; sleep 30`,
            ],
            { cwd: fakeWorkspace, env: cleanEnv, stdio: ["ignore", "pipe", "pipe"] },
          );
          try {
            const firstLine = await new Promise<string>((resolveLine, rejectLine) => {
              let buf = "";
              let errBuf = "";
              const timer = setTimeout(
                () => rejectLine(new Error(`CLI timed out. stdout=${buf} stderr=${errBuf}`)),
                10_000,
              );
              proc.stdout?.on("data", (chunk: Buffer) => {
                buf += chunk.toString("utf8");
                const nl = buf.indexOf("\n");
                if (nl !== -1) {
                  clearTimeout(timer);
                  resolveLine(buf.slice(0, nl));
                }
              });
              proc.stderr?.on("data", (chunk: Buffer) => {
                errBuf += chunk.toString("utf8");
              });
              proc.once("exit", (code) => {
                clearTimeout(timer);
                rejectLine(new Error(`CLI exited early (${code}). stdout=${buf} stderr=${errBuf}`));
              });
            });
            const payload = JSON.parse(firstLine) as {
              commandShell: string;
              mcpCommand: string;
              watchCommand: string;
              commands: {
                posix: { mcpCommand: string; watchCommand: string };
                powershell: { mcpCommand: string; watchCommand: string } | null;
                cmd: { mcpCommand: string; watchCommand: string } | null;
              };
            };
            expect(payload.commandShell).toBe(tunnelUrl === plainUrl ? "any" : detectHostShell());
            expect(payload.mcpCommand).toBe(payload.commands[detectHostShell()]!.mcpCommand);
            expect(payload.watchCommand).toBe(payload.commands[detectHostShell()]!.watchCommand);
            if (tunnelUrl === plainUrl) {
              // Plain URL must NOT be wrapped in single quotes that break cmd.exe.
              expect(payload.mcpCommand).toBe(`bun run src/cli.ts mcp ${plainUrl}`);
              expect(payload.watchCommand).toBe(`bun run src/cli.ts watch ${plainUrl} --json`);
            }
            expect(parseWithRealPosixSh(payload.commands.posix.mcpCommand)).toEqual(["mcp", tunnelUrl]);
            expect(simulatePowerShellArgv(payload.commands.powershell!.mcpCommand)).toEqual([
              "bun",
              "run",
              "src/cli.ts",
              "mcp",
              tunnelUrl,
            ]);
            expect(simulateCmdExeSingleCommandArgv(payload.commands.cmd!.mcpCommand, syntheticWinEnv)).toEqual([
              "bun",
              "run",
              "src/cli.ts",
              "mcp",
              tunnelUrl,
            ]);
            expect(parseWithRealPosixSh(payload.commands.posix.watchCommand)).toEqual(["watch", tunnelUrl, "--json"]);
            expect(simulateCmdExeSingleCommandArgv(payload.commands.cmd!.watchCommand, syntheticWinEnv)).toEqual([
              "bun",
              "run",
              "src/cli.ts",
              "watch",
              tunnelUrl,
              "--json",
            ]);
          } finally {
            proc.kill("SIGTERM");
            await new Promise<void>((r) => {
              if (proc.exitCode !== null || proc.signalCode !== null) return r();
              const t = setTimeout(() => {
                try {
                  proc.kill("SIGKILL");
                } catch {}
                r();
              }, 2000);
              proc.once("exit", () => {
                clearTimeout(t);
                r();
              });
            });
          }
        }

        // Non-TUI banner prints unquoted plain URL and clearly labeled shell variants for complex URL.
        const bannerProc = realSpawn(
          process.execPath,
          [
            "run",
            cliPath,
            "share",
            "--demo",
            "--no-tui",
            "--auto",
            "--workspace",
            fakeWorkspace,
            "--tunnel-cmd",
            `printf '%s\\n' ${quotePosixShellArg(complexUrl)}; sleep 30`,
          ],
          { cwd: fakeWorkspace, env: cleanEnv, stdio: ["ignore", "pipe", "pipe"] },
        );
        try {
          const bannerOut = await new Promise<string>((resolveOut, rejectOut) => {
            let buf = "";
            let errBuf = "";
            const timer = setTimeout(
              () => rejectOut(new Error(`Banner CLI timed out. stdout=${buf} stderr=${errBuf}`)),
              10_000,
            );
            bannerProc.stdout?.on("data", (chunk: Buffer) => {
              buf += chunk.toString("utf8");
              if (buf.includes("cmd.exe")) {
                clearTimeout(timer);
                resolveOut(buf);
              }
            });
            bannerProc.stderr?.on("data", (chunk: Buffer) => {
              errBuf += chunk.toString("utf8");
            });
            bannerProc.once("exit", (code) => {
              clearTimeout(timer);
              rejectOut(new Error(`Banner CLI exited early (${code}). stdout=${buf} stderr=${errBuf}`));
            });
          });
          expect(bannerOut).toContain("  bun run src/cli.ts mcp 'https://demo.example.test/share?r=a%2Fb&sig=c&env=%PATH%'");
          expect(bannerOut).toContain("  PowerShell      : bun run src/cli.ts mcp 'https://demo.example.test/share?r=a%2Fb&sig=c&env=%PATH%'");
          expect(bannerOut).toContain(
            `  cmd.exe         : bun run src/cli.ts mcp ${shellQuoteCmd(complexUrl)}`,
          );
        } finally {
          bannerProc.kill("SIGTERM");
          await new Promise<void>((r) => {
            if (bannerProc.exitCode !== null || bannerProc.signalCode !== null) return r();
            const t = setTimeout(() => {
              try {
                bannerProc.kill("SIGKILL");
              } catch {}
              r();
            }, 2000);
            bannerProc.once("exit", () => {
              clearTimeout(t);
              r();
            });
          });
        }
      } finally {
        rmSync(fakeHome, { recursive: true, force: true });
        rmSync(fakeWorkspace, { recursive: true, force: true });
      }
    }

    // 3. Guest UI (src/web/ui.ts) shell selector & quoting for plain URLs, multi-param URLs, and Windows detection.
    const evalGuestUiCommands = (opts: {
      shareUrl: string;
      guestToken?: string;
      platform?: string;
    }) => {
      const html = renderGuestUiHtml({ shareUrl: opts.shareUrl });
      expect(html).toContain('id="mcp-shell-tabs"');
      expect(html).toContain('data-shell="powershell"');
      expect(html).toContain('data-shell="cmd"');
      const scriptBody = html.match(/<script>([\s\S]*?)<\/script>/)?.[1] ?? "";
      const elements = new Map<string, { textContent: string; disabled?: boolean; classList: { toggle: () => void; add: () => void; remove: () => void }; addEventListener: () => void }>();
      const getEl = (id: string) => {
        let el = elements.get(id);
        if (!el) {
          el = {
            textContent: "",
            disabled: false,
            classList: { toggle: () => {}, add: () => {}, remove: () => {} },
            addEventListener: () => {},
          };
          elements.set(id, el);
        }
        return el;
      };
      const locUrl = new URL(opts.shareUrl);
      const instrumented = `${scriptBody}
      if (${JSON.stringify(opts.guestToken ?? null)}) guestToken = ${JSON.stringify(opts.guestToken ?? null)};
      return {
        getActiveWindowsShell: () => activeWindowsShell,
        setActiveWindowsShell: (s) => { activeWindowsShell = s; },
        setActiveTab: (t) => { activeTab = t; },
        updateAgentSheet,
        buildGuestAgentCopyText,
        getCmdText: () => document.getElementById("mcp-cmd-text").textContent,
      };`;
      return new Function(
        "window",
        "document",
        "location",
        "navigator",
        "fetch",
        "EventSource",
        "setTimeout",
        "clearTimeout",
        "setInterval",
        "clearInterval",
        "Element",
        "HTMLDetailsElement",
        instrumented,
      )(
        { location: locUrl, scrollY: 0, innerHeight: 900, addEventListener: () => {}, scrollTo: () => {} },
        {
          visibilityState: "visible",
          body: { dataset: { shareUrl: opts.shareUrl } },
          documentElement: { scrollHeight: 900 },
          getElementById: getEl,
          querySelectorAll: () => [],
          addEventListener: () => {},
          createElement: () => getEl("tmp"),
        },
        locUrl,
        { platform: opts.platform ?? "Linux x86_64", clipboard: { writeText: async () => {} } },
        async () => ({ ok: false, status: 500, json: async () => ({}) }),
        class {
          addEventListener() {}
          close() {}
        },
        () => 1,
        () => {},
        () => 1,
        () => {},
        class {},
        class {},
      ) as {
        getActiveWindowsShell: () => string;
        setActiveWindowsShell: (s: string) => void;
        setActiveTab: (t: string) => void;
        updateAgentSheet: () => void;
        buildGuestAgentCopyText: (preferredShell?: string) => string;
        getCmdText: () => string;
      };
    };

    // 3a. Plain URL in Guest UI: defaults to PowerShell on Windows (never expanding `$name`),
    //     and emits no single quotes for plain URLs in any shell!
    const plainGuestWin = evalGuestUiCommands({ shareUrl: "https://demo.example.test", platform: "Win32" });
    expect(plainGuestWin.getActiveWindowsShell()).toBe("powershell");
    expect(plainGuestWin.buildGuestAgentCopyText()).toBe("bun run src/cli.ts mcp https://demo.example.test");
    for (const shell of ["powershell", "cmd"]) {
      plainGuestWin.setActiveWindowsShell(shell);
      plainGuestWin.setActiveTab("claude");
      plainGuestWin.updateAgentSheet();
      expect(plainGuestWin.getCmdText()).toBe("claude mcp add peekfeed -- bun run src/cli.ts mcp https://demo.example.test");
      plainGuestWin.setActiveTab("cli");
      plainGuestWin.updateAgentSheet();
      expect(plainGuestWin.getCmdText()).toBe("bun run src/cli.ts watch https://demo.example.test --json");
    }
    const plainGuestPosix = evalGuestUiCommands({ shareUrl: "https://demo.example.test", platform: "Linux x86_64" });
    plainGuestPosix.setActiveTab("claude");
    plainGuestPosix.updateAgentSheet();
    expect(plainGuestPosix.getCmdText()).toBe("claude mcp add peekfeed -- bun run src/cli.ts mcp https://demo.example.test");

    // 3b. Multi-param + percent-encoded URL + special token in Guest UI across all 3 shells.
    const guestUrl = "https://demo.example.test/share?r=a%2Fb&sig=c&env=%PATH%";
    const guestTok = "tok'special&1%2F";
    const complexGuest = evalGuestUiCommands({
      shareUrl: guestUrl,
      guestToken: guestTok,
      platform: "Win32",
    });
    expect(complexGuest.getActiveWindowsShell()).toBe("powershell");
    expect(simulateCmdExeSingleCommandArgv(complexGuest.buildGuestAgentCopyText("cmd"), syntheticWinEnv)).toEqual([
      "bun",
      "run",
      "src/cli.ts",
      "mcp",
      guestUrl,
    ]);
    complexGuest.setActiveWindowsShell("cmd");
    complexGuest.setActiveTab("claude");
    complexGuest.updateAgentSheet();
    expect(simulateCmdExeSingleCommandArgv(complexGuest.getCmdText(), syntheticWinEnv)).toEqual([
      "claude",
      "mcp",
      "add",
      "peekfeed",
      "--",
      "bun",
      "run",
      "src/cli.ts",
      "mcp",
      guestUrl,
      "--token",
      guestTok,
    ]);

    complexGuest.setActiveWindowsShell("powershell");
    complexGuest.updateAgentSheet();
    expect(simulatePowerShellArgv(complexGuest.getCmdText(), syntheticWinEnv)).toEqual([
      "claude",
      "mcp",
      "add",
      "peekfeed",
      "--",
      "bun",
      "run",
      "src/cli.ts",
      "mcp",
      guestUrl,
      "--token",
      guestTok,
    ]);

    const complexGuestPosix = evalGuestUiCommands({
      shareUrl: guestUrl,
      guestToken: guestTok,
      platform: "Linux x86_64",
    });
    complexGuestPosix.setActiveTab("cli");
    complexGuestPosix.updateAgentSheet();
    expect(complexGuestPosix.getCmdText()).toBe(`bun run src/cli.ts watch '${guestUrl}' --json`);
    if (process.platform !== "win32") {
      expect(parseWithRealPosixSh(complexGuestPosix.getCmdText())).toEqual(["watch", guestUrl, "--json"]);
    }

    // 3c. Guest UI with delayed-expansion `!PF_ROUTE!` and PowerShell `$name` in URL + token.
    //     cmd.exe refuses `!` (unsafe under delayed expansion) and falls back to PowerShell.
    const delayedUrl = "https://demo.example.test/share?route=!PF_ROUTE!&user=$name&env=%PATH%";
    const delayedTok = "tok!PF_ROUTE!$name'1";
    const delayedGuest = evalGuestUiCommands({
      shareUrl: delayedUrl,
      guestToken: delayedTok,
      platform: "Win32",
    });
    expect(delayedGuest.getActiveWindowsShell()).toBe("powershell");
    expect(simulatePowerShellArgv(delayedGuest.buildGuestAgentCopyText(), syntheticWinEnv)).toEqual([
      "bun",
      "run",
      "src/cli.ts",
      "mcp",
      delayedUrl,
    ]);
    delayedGuest.setActiveWindowsShell("cmd");
    delayedGuest.setActiveTab("claude");
    delayedGuest.updateAgentSheet();
    expect(delayedGuest.getActiveWindowsShell()).toBe("powershell");
    expect(simulatePowerShellArgv(delayedGuest.getCmdText(), syntheticWinEnv)).toEqual([
      "claude",
      "mcp",
      "add",
      "peekfeed",
      "--",
      "bun",
      "run",
      "src/cli.ts",
      "mcp",
      delayedUrl,
      "--token",
      delayedTok,
    ]);
    delayedGuest.setActiveTab("cli");
    delayedGuest.updateAgentSheet();
    expect(simulatePowerShellArgv(delayedGuest.getCmdText(), syntheticWinEnv)).toEqual([
      "bun",
      "run",
      "src/cli.ts",
      "watch",
      delayedUrl,
      "--json",
    ]);

    // 4. Discord manual message & HTTP /context.md 403 body.
    const discordComplex = formatDiscordShareMessage({
      shareUrl: guestUrl,
      admissionMode: "manual",
      state: "active",
    });
    expect(discordComplex).toContain(`MCP接続: \`bun run src/cli.ts mcp '${guestUrl}'\``);
    expect(discordComplex).toContain(`MCP接続 (PowerShell): \`bun run src/cli.ts mcp '${guestUrl}'\``);
    expect(discordComplex).toContain(
      `MCP接続 (cmd.exe): \`bun run src/cli.ts mcp ${shellQuoteCmd(guestUrl)}\``,
    );

    const plainSession = new SharedStreamSession({
      id: "s-http-plain-403",
      title: "Plain 403",
      admissionMode: "manual",
      disclosure: { level: "all" },
    });
    const plainSidecar = new PeekfeedSidecarServer({
      session: plainSession,
      port: 0,
      hostToken: "tok-plain-403",
      publicBaseUrl: "https://demo.example.test",
    });
    const startedPlain = await plainSidecar.start();
    try {
      const res = await fetch(`${startedPlain.localUrl}/context.md`);
      expect(res.status).toBe(403);
      const body = await res.text();
      expect(body).toContain("peekfeed mcp https://demo.example.test");
      expect(body).not.toContain("'https://demo.example.test'");
    } finally {
      await plainSidecar.close();
    }

    const routedSession = new SharedStreamSession({
      id: "s-http-routed-403",
      title: "Routed 403",
      admissionMode: "manual",
      disclosure: { level: "all" },
    });
    const routedSidecar = new PeekfeedSidecarServer({
      session: routedSession,
      port: 0,
      hostToken: "tok-routed-403",
      publicBaseUrl: guestUrl,
    });
    const startedRouted = await routedSidecar.start();
    try {
      const res = await fetch(`${startedRouted.localUrl}/context.md`);
      expect(res.status).toBe(403);
      const body = await res.text();
      expect(body).toContain(`peekfeed mcp '${guestUrl}'`);
      expect(body).toContain(`Windows (PowerShell): peekfeed mcp '${guestUrl}'`);
      expect(body).toContain(`Windows (cmd.exe): peekfeed mcp ${shellQuoteCmd(guestUrl)}`);
    } finally {
      await routedSidecar.close();
    }
  });

  test("Finding 3: publishHostMetadata succeeds on filesystems without hard links (EOPNOTSUPP/ENOTSUP/ENOSYS/EXDEV/EPERM) while preserving mutual exclusion, symlink safety, stale-lock reclaim, and temp cleanup", () => {
    const makeHardLinkUnsupported = (code: string) => {
      let calls = 0;
      const fn = (() => {
        calls += 1;
        const err = new Error(`synthetic ${code} on linkSync`) as NodeJS.ErrnoException;
        err.code = code;
        throw err;
      }) as unknown as typeof import("node:fs").linkSync;
      return { fn, getCalls: () => calls };
    };

    // 1. Uncontended publish + cleanup succeeds across all hard-link-unsupported errno codes,
    //    and leaves zero leftover `.host-lock-tmp-*` or lock files.
    for (const code of ["EOPNOTSUPP", "ENOTSUP", "ENOSYS", "EXDEV", "EPERM"]) {
      const root = mkdtempSync(join(tmpdir(), `peekfeed-nolink-${code.toLowerCase()}-`));
      try {
        const mockLink = makeHardLinkUnsupported(code);
        const meta = {
          localUrl: "http://127.0.0.1:4173",
          hostToken: `tok-nolink-${code}`,
          ingestUrl: "http://127.0.0.1:4173/api/host/ingest",
          t3IngestUrl: "http://127.0.0.1:4173/api/host/ingest/t3",
          shareUrl: "https://demo.example.test",
          startedAt: Date.now(),
        };
        const cleanup = publishHostMetadata(meta, root, { linkSyncImpl: mockLink.fn });
        expect(mockLink.getCalls()).toBe(1);
        expect(existsSync(cleanup.hostMetaPath)).toBe(true);
        const written = JSON.parse(readFileSync(cleanup.hostMetaPath, "utf8")) as { hostToken: string };
        expect(written.hostToken).toBe(meta.hostToken);
        const peekfeedDir = join(root, ".peekfeed");
        expect(readdirSync(peekfeedDir)).toEqual(["host.json"]);

        cleanup();
        expect(existsSync(cleanup.hostMetaPath)).toBe(false);
        expect(readdirSync(peekfeedDir)).toEqual([]);
        // Cleanup reuses the remembered hardLinksUnsupported state without redundantly invoking linkSync.
        expect(mockLink.getCalls()).toBe(1);
      } finally {
        rmSync(root, { recursive: true, force: true });
      }
    }

    // 2. Mutual exclusion is preserved under EOPNOTSUPP: an active lock held by a live PID
    //    blocks a contender until timeout, never overwrites host.json, and leaves no temp files.
    const contentionRoot = mkdtempSync(join(tmpdir(), "peekfeed-nolink-contention-"));
    try {
      const peekfeedDir = join(contentionRoot, ".peekfeed");
      mkdirSync(peekfeedDir, { recursive: true, mode: 0o700 });
      const lockPath = join(peekfeedDir, "host.json.lock");
      writeFileSync(
        lockPath,
        `${JSON.stringify({ pid: process.pid, owner: `${process.pid}:held`, token: "held", createdAt: Date.now() })}\n`,
        { mode: 0o600 },
      );

      const mockLink = makeHardLinkUnsupported("EOPNOTSUPP");
      let contendedCount = 0;
      expect(() =>
        publishHostMetadata(
          {
            localUrl: "http://127.0.0.1:4173",
            hostToken: "tok-contended",
            ingestUrl: "http://127.0.0.1:4173/api/host/ingest",
            t3IngestUrl: "http://127.0.0.1:4173/api/host/ingest/t3",
            shareUrl: "https://demo.example.test",
            startedAt: Date.now(),
          },
          contentionRoot,
          {
            linkSyncImpl: mockLink.fn,
            lockTimeoutMs: 80,
            staleLockMs: 10_000,
            onLockContended: () => {
              contendedCount += 1;
            },
          },
        ),
      ).toThrow(/Timed out waiting for host metadata lock/);
      expect(contendedCount).toBeGreaterThanOrEqual(1);
      expect(existsSync(join(peekfeedDir, "host.json"))).toBe(false);
      // Only the pre-existing lock remains; temp file was cleaned up immediately.
      expect(readdirSync(peekfeedDir)).toEqual(["host.json.lock"]);
    } finally {
      rmSync(contentionRoot, { recursive: true, force: true });
    }

    // 3. Symlink safety is preserved under EOPNOTSUPP (both existing target and dangling symlink).
    for (const dangling of [false, true]) {
      const symlinkRoot = mkdtempSync(join(tmpdir(), `peekfeed-nolink-sym-${dangling ? "dangling" : "existing"}-`));
      try {
        const peekfeedDir = join(symlinkRoot, ".peekfeed");
        mkdirSync(peekfeedDir, { recursive: true, mode: 0o700 });
        const targetPath = join(symlinkRoot, "decoy-target.txt");
        if (!dangling) {
          writeFileSync(targetPath, "original-sentinel", { mode: 0o600 });
        }
        symlinkSync(targetPath, join(peekfeedDir, "host.json.lock"));

        const mockLink = makeHardLinkUnsupported("EOPNOTSUPP");
        expect(() =>
          publishHostMetadata(
            {
              localUrl: "http://127.0.0.1:4173",
              hostToken: "tok-symlink",
              ingestUrl: "http://127.0.0.1:4173/api/host/ingest",
              t3IngestUrl: "http://127.0.0.1:4173/api/host/ingest/t3",
              shareUrl: "https://demo.example.test",
              startedAt: Date.now(),
            },
            symlinkRoot,
            { linkSyncImpl: mockLink.fn, lockTimeoutMs: 500 },
          ),
        ).toThrow(/Refusing to use symlinked or non-file host metadata lock/);

        if (dangling) {
          expect(existsSync(targetPath)).toBe(false);
        } else {
          expect(readFileSync(targetPath, "utf8")).toBe("original-sentinel");
        }
        expect(readdirSync(peekfeedDir)).toEqual(["host.json.lock"]);
      } finally {
        rmSync(symlinkRoot, { recursive: true, force: true });
      }
    }

    // 4. Stale dead-PID lock reclamation also works end-to-end under ENOTSUP (including reclaim lock acquisition).
    const reclaimRoot = mkdtempSync(join(tmpdir(), "peekfeed-nolink-reclaim-"));
    try {
      const peekfeedDir = join(reclaimRoot, ".peekfeed");
      mkdirSync(peekfeedDir, { recursive: true, mode: 0o700 });
      // Spawn and wait for a short-lived child so we have a guaranteed-dead PID.
      const deadChild = spawnSync(process.execPath, ["-e", "process.exit(0)"]);
      const deadPid = deadChild.pid;
      expect(typeof deadPid).toBe("number");
      writeFileSync(
        join(peekfeedDir, "host.json.lock"),
        `${JSON.stringify({ pid: deadPid, owner: `${deadPid}:dead`, token: "dead", createdAt: Date.now() - 60_000 })}\n`,
        { mode: 0o600 },
      );

      const mockLink = makeHardLinkUnsupported("ENOTSUP");
      const cleanup = publishHostMetadata(
        {
          localUrl: "http://127.0.0.1:4173",
          hostToken: "tok-reclaimed",
          ingestUrl: "http://127.0.0.1:4173/api/host/ingest",
          t3IngestUrl: "http://127.0.0.1:4173/api/host/ingest/t3",
          shareUrl: "https://demo.example.test",
          startedAt: Date.now(),
        },
        reclaimRoot,
        { linkSyncImpl: mockLink.fn, lockTimeoutMs: 2000, staleLockMs: 5000 },
      );
      expect(existsSync(cleanup.hostMetaPath)).toBe(true);
      expect(readdirSync(peekfeedDir)).toEqual(["host.json"]);
      cleanup();
      expect(readdirSync(peekfeedDir)).toEqual([]);
    } finally {
      rmSync(reclaimRoot, { recursive: true, force: true });
    }
  });

  test("Finding 3 (re-review): hard-link fallback preserves strict mutual exclusion when writer pauses before writing PID past staleLockMs and under pending empty-dir reclaim races", async () => {
    const repoRoot = resolve(import.meta.dir, "..");
    const hostMetaModulePath = resolve(repoRoot, "src", "server", "host-meta.ts");
    const waitBuffer = new Int32Array(new SharedArrayBuffer(4));
    const sleepMs = (ms: number) => {
      Atomics.wait(waitBuffer, 0, 0, Math.max(1, ms));
    };
    const waitForFileSync = (filePath: string, timeoutMs = 5000) => {
      const deadline = Date.now() + timeoutMs;
      while (!existsSync(filePath)) {
        if (Date.now() >= deadline) {
          throw new Error(`Timed out waiting for sentinel file: ${filePath}`);
        }
        sleepMs(5);
      }
    };
    const makeHardLinkUnsupported = (code: string) =>
      (() => {
        const err = new Error(`synthetic ${code} on linkSync`) as NodeJS.ErrnoException;
        err.code = code;
        throw err;
      }) as unknown as typeof import("node:fs").linkSync;

    // Interleaving A: Writer A pauses BEFORE writing PID past staleLockMs.
    // Because the fallback publishes a pre-populated directory atomically via renameSync
    // (never creating an empty lock at host.json.lock), Contender B never sees an empty lock,
    // acquires the lock cleanly, holds the critical section, and when Writer A resumes,
    // Writer A's renameSync fails atomically with ENOTEMPTY and waits until B exits!
    const rootA = mkdtempSync(join(tmpdir(), "peekfeed-nolink-race-a-"));
    try {
      const peekfeedDir = join(rootA, ".peekfeed");
      const eventLog = join(rootA, "events.log");
      const bInCsSentinel = join(rootA, "b-in-cs");
      const aContendedSentinel = join(rootA, "a-contended");
      const childScript = join(rootA, "writer-b.ts");
      writeFileSync(
        childScript,
        `
        import { appendFileSync, existsSync, writeFileSync } from "node:fs";
        import { publishHostMetadata } from ${JSON.stringify(hostMetaModulePath)};
        const waitBuf = new Int32Array(new SharedArrayBuffer(4));
        const linkErr = () => {
          const e = new Error("synthetic EOPNOTSUPP") as NodeJS.ErrnoException;
          e.code = "EOPNOTSUPP";
          throw e;
        };
        publishHostMetadata(
          {
            localUrl: "http://127.0.0.1:4173",
            hostToken: "tok-writer-b",
            ingestUrl: "http://127.0.0.1:4173/api/host/ingest",
            t3IngestUrl: "http://127.0.0.1:4173/api/host/ingest/t3",
            shareUrl: "https://writer-b.example.test",
            startedAt: Date.now(),
          },
          ${JSON.stringify(rootA)},
          {
            linkSyncImpl: linkErr as unknown as typeof import("node:fs").linkSync,
            staleLockMs: 30,
            lockTimeoutMs: 5000,
            onInCriticalSection: () => {
              appendFileSync(${JSON.stringify(eventLog)}, "enter:B\\n");
              writeFileSync(${JSON.stringify(bInCsSentinel)}, "1");
              const deadline = Date.now() + 5000;
              while (!existsSync(${JSON.stringify(aContendedSentinel)}) && Date.now() < deadline) {
                Atomics.wait(waitBuf, 0, 0, 5);
              }
              appendFileSync(${JSON.stringify(eventLog)}, "exit:B\\n");
            },
          },
        );
        `,
        "utf8",
      );

      let pausedOnce = false;
      let childB: ReturnType<typeof realSpawn> | undefined;
      let contendedOnce = false;
      const cleanupA = publishHostMetadata(
        {
          localUrl: "http://127.0.0.1:4173",
          hostToken: "tok-writer-a",
          ingestUrl: "http://127.0.0.1:4173/api/host/ingest",
          t3IngestUrl: "http://127.0.0.1:4173/api/host/ingest/t3",
          shareUrl: "https://writer-a.example.test",
          startedAt: Date.now(),
        },
        rootA,
        {
          linkSyncImpl: makeHardLinkUnsupported("EOPNOTSUPP"),
          staleLockMs: 30,
          lockTimeoutMs: 5000,
          onBeforeLockPayloadWrite: () => {
            if (pausedOnce) return;
            pausedOnce = true;
            // Pause past staleLockMs BEFORE writing PID/ownership metadata.
            sleepMs(45);
            // Critical invariant: no empty lock file or dir is exposed at host.json.lock!
            expect(existsSync(join(peekfeedDir, "host.json.lock"))).toBe(false);
            childB = realSpawn(process.execPath, ["run", childScript], {
              stdio: ["ignore", "pipe", "pipe"],
            });
            waitForFileSync(bInCsSentinel);
          },
          onLockContended: () => {
            if (!contendedOnce) {
              contendedOnce = true;
              writeFileSync(aContendedSentinel, "1");
            }
          },
          onInCriticalSection: () => {
            appendFileSync(eventLog, "enter:A\n");
            appendFileSync(eventLog, "exit:A\n");
          },
        },
      );
      if (childB) {
        await new Promise<void>((resolveExit) => {
          if (childB!.exitCode !== null) return resolveExit();
          childB!.once("exit", () => resolveExit());
        });
        expect(childB.exitCode).toBe(0);
      }
      expect(pausedOnce).toBe(true);
      expect(contendedOnce).toBe(true);
      // Strict serial order: B entered and exited completely before A ever entered!
      expect(readFileSync(eventLog, "utf8").trim().split("\n")).toEqual([
        "enter:B",
        "exit:B",
        "enter:A",
        "exit:A",
      ]);
      expect(readdirSync(peekfeedDir)).toEqual(["host.json"]);
      cleanupA();
      expect(readdirSync(peekfeedDir)).toEqual([]);
    } finally {
      rmSync(rootA, { recursive: true, force: true });
    }

    // Interleaving B: Pre-existing stale empty directory at host.json.lock.
    // Contender B inspects empty lock, acquires reclaim g0, and pauses right before its pending
    // rmdirSync. Writer A atomically replaces the empty directory with its populated lock dir and
    // enters the critical section. When Contender B resumes its pending rmdirSync, rmdirSync
    // atomically fails with ENOTEMPTY — Writer A's lock stays intact and mutual exclusion holds!
    const rootB = mkdtempSync(join(tmpdir(), "peekfeed-nolink-race-b-"));
    try {
      const peekfeedDir = join(rootB, ".peekfeed");
      mkdirSync(peekfeedDir, { recursive: true, mode: 0o700 });
      const lockPath = join(peekfeedDir, "host.json.lock");
      mkdirSync(lockPath, { mode: 0o700 });
      const pastDate = new Date(Date.now() - 60_000);
      utimesSync(lockPath, pastDate, pastDate);

      const eventLog = join(rootB, "events.log");
      const aInCsSentinel = join(rootB, "a-in-cs");
      const bContendedSentinel = join(rootB, "b-contended");
      const childScript = join(rootB, "writer-a.ts");
      writeFileSync(
        childScript,
        `
        import { appendFileSync, existsSync, writeFileSync } from "node:fs";
        import { publishHostMetadata } from ${JSON.stringify(hostMetaModulePath)};
        const waitBuf = new Int32Array(new SharedArrayBuffer(4));
        const linkErr = () => {
          const e = new Error("synthetic EOPNOTSUPP") as NodeJS.ErrnoException;
          e.code = "EOPNOTSUPP";
          throw e;
        };
        publishHostMetadata(
          {
            localUrl: "http://127.0.0.1:4173",
            hostToken: "tok-writer-a-empty",
            ingestUrl: "http://127.0.0.1:4173/api/host/ingest",
            t3IngestUrl: "http://127.0.0.1:4173/api/host/ingest/t3",
            shareUrl: "https://writer-a-empty.example.test",
            startedAt: Date.now(),
          },
          ${JSON.stringify(rootB)},
          {
            linkSyncImpl: linkErr as unknown as typeof import("node:fs").linkSync,
            staleLockMs: 30,
            lockTimeoutMs: 5000,
            onInCriticalSection: () => {
              appendFileSync(${JSON.stringify(eventLog)}, "enter:A\\n");
              writeFileSync(${JSON.stringify(aInCsSentinel)}, "1");
              const deadline = Date.now() + 5000;
              while (!existsSync(${JSON.stringify(bContendedSentinel)}) && Date.now() < deadline) {
                Atomics.wait(waitBuf, 0, 0, 5);
              }
              appendFileSync(${JSON.stringify(eventLog)}, "exit:A\\n");
            },
          },
        );
        `,
        "utf8",
      );

      let childA: ReturnType<typeof realSpawn> | undefined;
      let hitBeforeUnlink = false;
      let bContended = false;
      const cleanupB = publishHostMetadata(
        {
          localUrl: "http://127.0.0.1:4173",
          hostToken: "tok-writer-b-empty",
          ingestUrl: "http://127.0.0.1:4173/api/host/ingest",
          t3IngestUrl: "http://127.0.0.1:4173/api/host/ingest/t3",
          shareUrl: "https://writer-b-empty.example.test",
          startedAt: Date.now(),
        },
        rootB,
        {
          // Start with EEXIST on first renameSync (simulate Windows/contender that reached reclaim)
          // by passing a linkSyncImpl that returns EEXIST first? No — on Linux, renameSync replaces
          // empty dir directly on attempt 1, so let's exercise reclaim via normal linkSync on Contender B
          // (where linkSync gets EEXIST on the existing empty dir) while Writer A uses dir-rename fallback!
          staleLockMs: 30,
          lockTimeoutMs: 5000,
          onReclaimPhase: (ev) => {
            if (ev.phase === "before-unlink-primary" && !hitBeforeUnlink) {
              hitBeforeUnlink = true;
              childA = realSpawn(process.execPath, ["run", childScript], {
                stdio: ["ignore", "pipe", "pipe"],
              });
              waitForFileSync(aInCsSentinel);
            }
          },
          onLockContended: () => {
            if (!bContended) {
              bContended = true;
              writeFileSync(bContendedSentinel, "1");
            }
          },
          onInCriticalSection: () => {
            appendFileSync(eventLog, "enter:B\n");
            appendFileSync(eventLog, "exit:B\n");
          },
        },
      );
      if (childA) {
        await new Promise<void>((resolveExit) => {
          if (childA!.exitCode !== null) return resolveExit();
          childA!.once("exit", () => resolveExit());
        });
        expect(childA.exitCode).toBe(0);
      }
      expect(hitBeforeUnlink).toBe(true);
      expect(bContended).toBe(true);
      expect(readFileSync(eventLog, "utf8").trim().split("\n")).toEqual([
        "enter:A",
        "exit:A",
        "enter:B",
        "exit:B",
      ]);
      expect(readdirSync(peekfeedDir)).toEqual(["host.json"]);
      cleanupB();
      expect(readdirSync(peekfeedDir)).toEqual([]);
    } finally {
      rmSync(rootB, { recursive: true, force: true });
    }
  });

  test("Finding 4: publishHostMetadata verifies effective private permissions before writing host token and tolerates EPERM on private temp lock fchmodSync", () => {
    const makeErrno = (code: string, msg: string) => {
      const err = new Error(msg) as NodeJS.ErrnoException;
      err.code = code;
      return err;
    };

    const withFakeMode = <T extends ReturnType<typeof lstatSync>>(stat: T, fakePerm: number): T =>
      new Proxy(stat, {
        get(target, prop, receiver) {
          if (prop === "mode") {
            return (target.mode & ~0o777) | fakePerm;
          }
          const value = Reflect.get(target, prop, receiver);
          return typeof value === "function" ? value.bind(target) : value;
        },
      });

    // Cases 1, 2, and 2b verify POSIX mode-bit enforcement (`0755`/`0644`), which is skipped on Windows.
    if (process.platform !== "win32") {
      // Case 1: Fixed 0755 directory mount (both ignored fchmodSync and unsupported EPERM/ENOTSUP/ENOSYS/EINVAL)
      // must fail cleanly before writing hostToken or publishing host.json.
      for (const modeChangeBehavior of ["ignored", "EPERM", "ENOTSUP", "ENOSYS", "EINVAL"] as const) {
        const root = mkdtempSync(join(tmpdir(), `peekfeed-perm-dir-${modeChangeBehavior.toLowerCase()}-`));
        try {
          const hostToken = `tok-fixed-dir-${modeChangeBehavior}`;
          const writtenChunks: string[] = [];
          const fchmodMock = ((_fd: number, _m: number) => {
            if (modeChangeBehavior !== "ignored") {
              throw makeErrno(modeChangeBehavior, `synthetic ${modeChangeBehavior} fchmodSync`);
            }
          }) as typeof fchmodSync;
          const fstatMock = ((fd: number) => {
            const real = fstatSync(fd);
            if (real.isDirectory()) {
              return withFakeMode(real, 0o755);
            }
            return real;
          }) as typeof fstatSync;
          const writeMock = ((
            fd: number,
            buf: NodeJS.ArrayBufferView,
            offset?: number,
            length?: number,
            position?: number | null,
          ) => {
            const slice = Buffer.from(buf.buffer, buf.byteOffset + (offset ?? 0), length ?? buf.byteLength);
            writtenChunks.push(slice.toString("utf8"));
            return writeSync(fd, buf, offset, length, position);
          }) as unknown as typeof writeSync;

          expect(() =>
            publishHostMetadata(
              {
                localUrl: "http://127.0.0.1:4173",
                hostToken,
                ingestUrl: "http://127.0.0.1:4173/api/host/ingest",
                t3IngestUrl: "http://127.0.0.1:4173/api/host/ingest/t3",
                shareUrl: "https://fixed-dir.example.test",
                startedAt: Date.now(),
              },
              root,
              {
                fchmodSyncImpl: fchmodMock,
                fstatSyncImpl: fstatMock,
                writeSyncImpl: writeMock,
              },
            ),
          ).toThrow(/Refusing to use non-private directory permissions \(mode=0755\)/);

          expect(writtenChunks.join("")).not.toContain(hostToken);
          expect(existsSync(join(root, ".peekfeed", "host.json"))).toBe(false);
        } finally {
          rmSync(root, { recursive: true, force: true });
        }
      }

      // Case 2: Private 0700 directory + fixed 0644 file mount (both ignored fchmodSync and
      // unsupported EPERM/ENOTSUP/ENOSYS/EINVAL) must fail cleanly BEFORE writing a single byte
      // of hostToken and without publishing host.json.
      for (const modeChangeBehavior of ["ignored", "EPERM", "ENOTSUP", "ENOSYS", "EINVAL"] as const) {
        const root = mkdtempSync(join(tmpdir(), `peekfeed-perm-file-${modeChangeBehavior.toLowerCase()}-`));
        try {
          const hostToken = `tok-fixed-file-${modeChangeBehavior}`;
          const writtenChunks: string[] = [];
          let hostMetaTempFdOpened = false;
          const fchmodMock = ((_fd: number, _mode: number) => {
            if (modeChangeBehavior !== "ignored") {
              throw makeErrno(modeChangeBehavior, `synthetic ${modeChangeBehavior} fchmodSync`);
            }
          }) as typeof fchmodSync;
          const fstatMock = ((fd: number) => {
            const real = fstatSync(fd);
            if (real.isFile()) {
              // Simulate a mount where lock files or host.json temp files are exposed as 0644.
              hostMetaTempFdOpened = true;
              return withFakeMode(real, 0o644);
            }
            return real;
          }) as typeof fstatSync;
          const writeMock = ((
            fd: number,
            buf: NodeJS.ArrayBufferView,
            offset?: number,
            length?: number,
            position?: number | null,
          ) => {
            const slice = Buffer.from(buf.buffer, buf.byteOffset + (offset ?? 0), length ?? buf.byteLength);
            writtenChunks.push(slice.toString("utf8"));
            return writeSync(fd, buf, offset, length, position);
          }) as unknown as typeof writeSync;

          expect(() =>
            publishHostMetadata(
              {
                localUrl: "http://127.0.0.1:4173",
                hostToken,
                ingestUrl: "http://127.0.0.1:4173/api/host/ingest",
                t3IngestUrl: "http://127.0.0.1:4173/api/host/ingest/t3",
                shareUrl: "https://fixed-file.example.test",
                startedAt: Date.now(),
              },
              root,
              {
                fchmodSyncImpl: fchmodMock,
                fstatSyncImpl: fstatMock,
                writeSyncImpl: writeMock,
              },
            ),
          ).toThrow(/Refusing to use non-private file permissions \(mode=0644\)/);

          expect(hostMetaTempFdOpened).toBe(true);
          expect(writtenChunks.join("")).not.toContain(hostToken);
          expect(existsSync(join(root, ".peekfeed", "host.json"))).toBe(false);
          expect(readdirSync(join(root, ".peekfeed"))).toEqual([]);
        } finally {
          rmSync(root, { recursive: true, force: true });
        }
      }

      // Case 2b: Even when lock files are private (0600) so lock acquisition succeeds, if the
      // temporary host.json file itself has fixed 0644 permissions, publication MUST fail BEFORE
      // writing hostToken to disk and without renaming host.json into place.
      {
        const root = mkdtempSync(join(tmpdir(), "peekfeed-perm-hostfile-only-"));
        try {
          const hostToken = "tok-never-written-on-0644-hostjson";
          const writtenChunks: string[] = [];
          let stagingHostMetadata = false;
          const fstatMock = ((fd: number) => {
            const real = fstatSync(fd);
            if (stagingHostMetadata && real.isFile()) {
              return withFakeMode(real, 0o644);
            }
            return real;
          }) as typeof fstatSync;
          const fchmodMock = (() => {
            // Silently ignored by fixed-mode mount.
          }) as unknown as typeof fchmodSync;
          const writeMock = ((
            fd: number,
            buf: NodeJS.ArrayBufferView,
            offset?: number,
            length?: number,
            position?: number | null,
          ) => {
            const slice = Buffer.from(buf.buffer, buf.byteOffset + (offset ?? 0), length ?? buf.byteLength);
            writtenChunks.push(slice.toString("utf8"));
            return writeSync(fd, buf, offset, length, position);
          }) as unknown as typeof writeSync;

          expect(() =>
            publishHostMetadata(
              {
                localUrl: "http://127.0.0.1:4173",
                hostToken,
                ingestUrl: "http://127.0.0.1:4173/api/host/ingest",
                t3IngestUrl: "http://127.0.0.1:4173/api/host/ingest/t3",
                shareUrl: "https://fixed-hostfile.example.test",
                startedAt: Date.now(),
              },
              root,
              {
                onBeforeStage: () => {
                  stagingHostMetadata = true;
                },
                fchmodSyncImpl: fchmodMock,
                fstatSyncImpl: fstatMock,
                writeSyncImpl: writeMock,
              },
            ),
          ).toThrow(/Refusing to use non-private file permissions \(mode=0644\)/);

          expect(stagingHostMetadata).toBe(true);
          expect(writtenChunks.join("")).not.toContain(hostToken);
          expect(existsSync(join(root, ".peekfeed", "host.json"))).toBe(false);
          expect(readdirSync(join(root, ".peekfeed"))).toEqual([]);
        } finally {
          rmSync(root, { recursive: true, force: true });
        }
      }
    }

    // Case 3: Private mount (0700 dirs, 0600 files) where fchmodSync returns EPERM
    // (including on directory descriptors and the initial temp lock BEFORE linkSync) and linkSync
    // returns EPERM/EOPNOTSUPP: must tolerate EPERM because effective modes are verified private,
    // reach the directory-rename fallback cleanly, publish host.json, and clean up cleanly!
    for (const linkCode of ["EPERM", "EOPNOTSUPP"] as const) {
      const root = mkdtempSync(join(tmpdir(), `peekfeed-perm-private-eperm-${linkCode.toLowerCase()}-`));
      try {
        let fchmodEpermCount = 0;
        let linkCalls = 0;
        const cleanup = publishHostMetadata(
          {
            localUrl: "http://127.0.0.1:4173",
            hostToken: `tok-private-eperm-${linkCode}`,
            ingestUrl: "http://127.0.0.1:4173/api/host/ingest",
            t3IngestUrl: "http://127.0.0.1:4173/api/host/ingest/t3",
            shareUrl: "https://private-eperm.example.test",
            startedAt: Date.now(),
          },
          root,
          {
            fchmodSyncImpl: (() => {
              fchmodEpermCount += 1;
              throw makeErrno("EPERM", "synthetic EPERM fchmodSync");
            }) as unknown as typeof fchmodSync,
            lstatSyncImpl: ((p: Parameters<typeof lstatSync>[0]) => {
              const real = lstatSync(p);
              if (real.isDirectory()) return withFakeMode(real, 0o700);
              if (real.isFile()) return withFakeMode(real, 0o600);
              return real;
            }) as typeof lstatSync,
            fstatSyncImpl: ((fd: number) => {
              const real = fstatSync(fd);
              if (real.isDirectory()) return withFakeMode(real, 0o700);
              if (real.isFile()) return withFakeMode(real, 0o600);
              return real;
            }) as typeof fstatSync,
            linkSyncImpl: (() => {
              linkCalls += 1;
              throw makeErrno(linkCode, `synthetic ${linkCode} linkSync`);
            }) as unknown as typeof linkSync,
          },
        );

        if (process.platform !== "win32") {
          expect(fchmodEpermCount).toBeGreaterThanOrEqual(5); // dir fds + initial temp lock + fallback owner.json + temp host.json
        }
        expect(linkCalls).toBe(1);
        expect(existsSync(cleanup.hostMetaPath)).toBe(true);
        const published = JSON.parse(readFileSync(cleanup.hostMetaPath, "utf8")) as { hostToken: string };
        expect(published.hostToken).toBe(`tok-private-eperm-${linkCode}`);
        expect(readdirSync(join(root, ".peekfeed"))).toEqual(["host.json"]);

        cleanup();
        expect(existsSync(cleanup.hostMetaPath)).toBe(false);
        expect(readdirSync(join(root, ".peekfeed"))).toEqual([]);
        expect(linkCalls).toBe(1);
      } finally {
        rmSync(root, { recursive: true, force: true });
      }
    }
  });
});

describe("Astra PR #26 review regression tests (throwing onSpawnedCleanup teardown & MCP share URL query stripping)", () => {
  posixTest("Finding 1 (POSIX real shell): CloudflareTunnelAdapter awaits real child termination before rejecting when onSpawnedCleanup throws", async () => {
    const tempDir = mkdtempSync(join(tmpdir(), "peekfeed-cf-reg-throw-real-"));
    try {
      const fakeBin = join(tempDir, "fake-cloudflared");
      writeFileSync(fakeBin, "#!/bin/sh\nexec sleep 30\n");
      chmodSync(fakeBin, 0o755);

      let realChild: ChildProcess | undefined;
      const realAdapter = new CloudflareTunnelAdapter({
        binaryPath: fakeBin,
        startupTimeoutMs: 5_000,
        terminateOptions: { termGraceMs: 300, killGraceMs: 500 },
        spawnImpl: ((cmd: string, args: readonly string[], opts: Parameters<typeof realSpawn>[2]) => {
          realChild = realSpawn(cmd, args, opts);
          return realChild;
        }) as unknown as typeof spawn,
      });

      const syncErr = new Error("synthetic cloudflared sync registration failure");
      let caughtSync: unknown;
      try {
        await realAdapter.start({
          localPort: 4173,
          streamId: "stream-cf-sync-throw",
          onSpawnedCleanup: () => {
            throw syncErr;
          },
        });
      } catch (err) {
        caughtSync = err;
      }

      expect(caughtSync).toBe(syncErr);
      expect(realChild).toBeDefined();
      expect(realChild!.exitCode !== null || realChild!.signalCode !== null).toBe(true);
      if (realChild!.pid !== undefined) {
        expect(pidAlive(realChild!.pid)).toBe(false);
      }
    } finally {
      rmSync(tempDir, { recursive: true, force: true });
    }
  });

  test("Finding 1: CloudflareTunnelAdapter awaits child termination before rejecting when onSpawnedCleanup throws or rejects", async () => {
    const tempDir = mkdtempSync(join(tmpdir(), "peekfeed-cf-reg-throw-"));
    try {
      const fakeBin = join(tempDir, "fake-cloudflared");
      writeFileSync(fakeBin, "synthetic-cloudflared-stub\n");
      if (process.platform !== "win32") {
        chmodSync(fakeBin, 0o755);
      }

      // Case 2: Controlled fake child with delayed exit — start() must wait for exit before rejecting.
      const fakeDelayed = createControlledFakeChild({ pid: 61001, exitOnTermDelayMs: 40 });
      const delayedAdapter = new CloudflareTunnelAdapter({
        binaryPath: fakeBin,
        startupTimeoutMs: 5_000,
        terminateOptions: { termGraceMs: 500, killGraceMs: 500 },
        spawnImpl: (() => fakeDelayed.proc) as unknown as typeof spawn,
      });
      const delayedErr = new Error("synthetic cloudflared delayed sync throw");
      await expect(
        delayedAdapter.start({
          localPort: 4173,
          streamId: "stream-cf-delayed",
          onSpawnedCleanup: () => {
            throw delayedErr;
          },
        }),
      ).rejects.toBe(delayedErr);
      expect(fakeDelayed.signals).toEqual(["SIGTERM"]);
      expect(fakeDelayed.hasExited()).toBe(true);

      // Case 3: Async rejecting onSpawnedCleanup (both before URL and after URL is emitted).
      for (const emitUrlFirst of [false, true]) {
        const fakeAsync = createControlledFakeChild({ pid: emitUrlFirst ? 61003 : 61002, exitOnTermDelayMs: 30 });
        const asyncAdapter = new CloudflareTunnelAdapter({
          binaryPath: fakeBin,
          startupTimeoutMs: 5_000,
          terminateOptions: { termGraceMs: 500, killGraceMs: 500 },
          spawnImpl: (() => fakeAsync.proc) as unknown as typeof spawn,
        });
        const asyncErr = new Error(`synthetic cloudflared async rejection (urlFirst=${emitUrlFirst})`);
        let caughtAsync: unknown;
        try {
          await asyncAdapter.start({
            localPort: 4173,
            streamId: `stream-cf-async-${emitUrlFirst}`,
            onSpawnedCleanup: (() => {
              if (emitUrlFirst) {
                setTimeout(() => {
                  fakeAsync.stderr.write("https://demo-async-reg.trycloudflare.com\n");
                }, 5);
                return new Promise<void>((_, reject) => setTimeout(() => reject(asyncErr), 35));
              }
              return Promise.reject(asyncErr);
            }) as unknown as (cleanup: () => Promise<void>) => void,
          });
        } catch (err) {
          caughtAsync = err;
        }
        expect(caughtAsync).toBe(asyncErr);
        expect(fakeAsync.signals).toEqual(["SIGTERM"]);
        expect(fakeAsync.hasExited()).toBe(true);
      }

      // Case 4: Throwing onSpawnedCleanup + failing teardown surfaces TransportTeardownError cleanly.
      const fakeFailTeardown = createControlledFakeChild({
        pid: 61004,
        onKill: () => false,
      });
      const failTeardownAdapter = new CloudflareTunnelAdapter({
        binaryPath: fakeBin,
        startupTimeoutMs: 5_000,
        terminateOptions: { termGraceMs: 200, killGraceMs: 200 },
        spawnImpl: (() => fakeFailTeardown.proc) as unknown as typeof spawn,
      });
      let teardownErr: TransportTeardownError | undefined;
      try {
        await failTeardownAdapter.start({
          localPort: 4173,
          streamId: "stream-cf-teardown-fail",
          onSpawnedCleanup: () => {
            throw new Error("synthetic cloudflared reg boom");
          },
        });
      } catch (err) {
        teardownErr = err as TransportTeardownError;
      }
      expect(teardownErr).toBeInstanceOf(Error);
      expect(teardownErr!.message).toContain("synthetic cloudflared reg boom");
      expect(teardownErr!.message).toContain("Failed to send SIGTERM");
      expect(teardownErr!.teardownFailed).toBe(true);
      expect(typeof teardownErr!.retryCleanup).toBe("function");
    } finally {
      rmSync(tempDir, { recursive: true, force: true });
    }
  });

  posixTest("Finding 1 (POSIX real shell): CommandTunnelAdapter awaits real child termination before rejecting when onSpawnedCleanup throws", async () => {
    let realChild: ChildProcess | undefined;
    const realAdapter = new CommandTunnelAdapter({
      commandTemplate: "exec sleep 30",
      startupTimeoutMs: 5_000,
      terminateOptions: { termGraceMs: 300, killWaitMs: 500 },
      spawnImpl: ((cmd: string, opts: Parameters<typeof realSpawn>[1]) => {
        realChild = realSpawn(cmd, opts);
        return realChild;
      }) as unknown as typeof spawn,
    });

    const syncErr = new Error("synthetic command sync registration failure");
    let caughtSync: unknown;
    try {
      await realAdapter.start({
        localPort: 4173,
        streamId: "stream-cmd-sync-throw",
        onSpawnedCleanup: () => {
          throw syncErr;
        },
      });
    } catch (err) {
      caughtSync = err;
    }

    expect(caughtSync).toBe(syncErr);
    expect(realChild).toBeDefined();
    expect(realChild!.exitCode !== null || realChild!.signalCode !== null).toBe(true);
    if (realChild!.pid !== undefined) {
      expect(pidAlive(realChild!.pid)).toBe(false);
    }
  });

  test("Finding 1: CommandTunnelAdapter awaits child termination before rejecting when onSpawnedCleanup throws or rejects", async () => {
    // Case 2: Controlled fake child with delayed exit — start() must await exit before rejecting.
    const fakeDelayed = createControlledFakeChild({ exitOnTermDelayMs: 40 });
    const delayedAdapter = new CommandTunnelAdapter({
      commandTemplate: "synthetic-tunnel --port {port}",
      startupTimeoutMs: 5_000,
      terminateOptions: { termGraceMs: 500, killWaitMs: 500 },
      spawnImpl: (() => fakeDelayed.proc) as unknown as typeof spawn,
    });
    const delayedErr = new Error("synthetic command delayed sync throw");
    await expect(
      delayedAdapter.start({
        localPort: 4173,
        streamId: "stream-cmd-delayed",
        onSpawnedCleanup: () => {
          throw delayedErr;
        },
      }),
    ).rejects.toBe(delayedErr);
    expect(fakeDelayed.signals).toEqual(["SIGTERM"]);
    expect(fakeDelayed.hasExited()).toBe(true);

    // Case 3: Async rejecting onSpawnedCleanup (both before URL and after URL is emitted).
    for (const emitUrlFirst of [false, true]) {
      const fakeAsync = createControlledFakeChild({ exitOnTermDelayMs: 30 });
      const asyncAdapter = new CommandTunnelAdapter({
        commandTemplate: "synthetic-tunnel --port {port}",
        startupTimeoutMs: 5_000,
        terminateOptions: { termGraceMs: 500, killWaitMs: 500 },
        spawnImpl: (() => fakeAsync.proc) as unknown as typeof spawn,
      });
      const asyncErr = new Error(`synthetic command async rejection (urlFirst=${emitUrlFirst})`);
      let caughtAsync: unknown;
      try {
        await asyncAdapter.start({
          localPort: 4173,
          streamId: `stream-cmd-async-${emitUrlFirst}`,
          onSpawnedCleanup: (() => {
            if (emitUrlFirst) {
              setTimeout(() => {
                fakeAsync.stdout.write("https://demo-cmd-async.example.test\n");
              }, 5);
              return new Promise<void>((_, reject) => setTimeout(() => reject(asyncErr), 35));
            }
            return Promise.reject(asyncErr);
          }) as unknown as (cleanup: () => Promise<void>) => void,
        });
      } catch (err) {
        caughtAsync = err;
      }
      expect(caughtAsync).toBe(asyncErr);
      expect(fakeAsync.signals).toEqual(["SIGTERM"]);
      expect(fakeAsync.hasExited()).toBe(true);
    }

    // Case 4: Throwing onSpawnedCleanup + failing teardown surfaces TransportTeardownError cleanly.
    const fakeFailTeardown = createControlledFakeChild({
      onKill: () => false,
    });
    const failTeardownAdapter = new CommandTunnelAdapter({
      commandTemplate: "synthetic-tunnel --port {port}",
      startupTimeoutMs: 5_000,
      terminateOptions: { termGraceMs: 200, killWaitMs: 200 },
      spawnImpl: (() => fakeFailTeardown.proc) as unknown as typeof spawn,
    });
    let teardownErr: TransportTeardownError | undefined;
    try {
      await failTeardownAdapter.start({
        localPort: 4173,
        streamId: "stream-cmd-teardown-fail",
        onSpawnedCleanup: () => {
          throw new Error("synthetic command reg boom");
        },
      });
    } catch (err) {
      teardownErr = err as TransportTeardownError;
    }
    expect(teardownErr).toBeInstanceOf(Error);
    expect(teardownErr!.message).toContain("synthetic command reg boom");
    expect(teardownErr!.message).toContain("Failed to send SIGTERM");
    expect(teardownErr!.teardownFailed).toBe(true);
    expect(typeof teardownErr!.retryCleanup).toBe("function");
  });

  test("Finding 2: appendUrlPath stripQueryKeys and MCP peek_recent_events strip inherited pagination/wait params while preserving routing params", async () => {
    // 1. Unit checks for appendUrlPath stripQueryKeys with raw byte and empty-segment preservation.
    expect(
      appendUrlPath("https://example.test/?route=blue&afterSeq=10", "/api/stream/events?limit=50", {
        stripQueryKeys: ["afterSeq", "limit", "waitMs"],
      }),
    ).toBe("https://example.test/api/stream/events?route=blue&limit=50");

    expect(
      appendUrlPath(
        "https://example.test/prefix?route=a%20b&after%53eq=10&waitMs=25000&limit=1&sig=x%2Fy",
        "/api/stream/events",
        { stripQueryKeys: ["afterSeq", "limit", "waitMs"] },
      ),
    ).toBe("https://example.test/prefix/api/stream/events?route=a%20b&sig=x%2Fy");

    expect(
      appendUrlPath(
        "https://example.test/prefix?afterSeq=10&limit=5&waitMs=25000",
        "/api/stream/events",
        { stripQueryKeys: ["afterSeq", "limit", "waitMs"] },
      ),
    ).toBe("https://example.test/prefix/api/stream/events");

    expect(
      appendUrlPath(
        "https://example.test/prefix?r=a&&afterSeq=10&sig=b",
        "/api/stream/events?limit=5",
        { stripQueryKeys: ["afterSeq", "limit", "waitMs"] },
      ),
    ).toBe("https://example.test/prefix/api/stream/events?r=a&&sig=b&limit=5");

    // 2. End-to-end: real PeekfeedSidecarServer behind a synthetic routing gateway with
    //    `?route=blue&afterSeq=10&waitMs=25000&q=stale` in the base share URL.
    const session = new SharedStreamSession({
      title: "MCP Pagination Hardening",
      publisher: { kind: "custom" },
      admissionMode: "auto",
      disclosure: { level: "activity_plus_chat" },
      ttlMs: 60_000,
    });
    for (let i = 1; i <= 20; i += 1) {
      session.ingest({
        id: `evt-${i}`,
        ts: Date.now() + i,
        kind: "goal_update",
        goal: `Milestone #${i}${i === 19 ? " needle-target" : ""}`,
      });
    }

    const sidecar = new PeekfeedSidecarServer({ session });
    const { localUrl } = await sidecar.start();

    const receivedRequestUrls: string[] = [];
    const gatewayServer = createServer(async (req, res) => {
      const rawUrl = req.url ?? "/";
      receivedRequestUrls.push(rawUrl);
      const forwardUrl = new URL(rawUrl, localUrl);
      try {
        const headers: Record<string, string> = {};
        if (typeof req.headers.authorization === "string") {
          headers.authorization = req.headers.authorization;
        }
        if (typeof req.headers.accept === "string") {
          headers.accept = req.headers.accept;
        }
        if (typeof req.headers["content-type"] === "string") {
          headers["content-type"] = req.headers["content-type"];
        }
        const chunks: Buffer[] = [];
        for await (const chunk of req) {
          chunks.push(Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk));
        }
        const upstream = await fetch(forwardUrl.toString(), {
          method: req.method,
          headers,
          body: chunks.length > 0 ? Buffer.concat(chunks) : undefined,
        });
        const bodyBuf = Buffer.from(await upstream.arrayBuffer());
        res.writeHead(upstream.status, {
          "Content-Type": upstream.headers.get("content-type") ?? "application/json",
        });
        res.end(bodyBuf);
      } catch (err) {
        res.writeHead(502, { "Content-Type": "application/json" });
        res.end(JSON.stringify({ error: String(err) }));
      }
    });
    await new Promise<void>((resolveListen) => gatewayServer.listen(0, "127.0.0.1", () => resolveListen()));
    const addr = gatewayServer.address();
    if (!addr || typeof addr === "string") throw new Error("Expected numeric gateway port");

    try {
      const baseWithInjectedParams = `http://127.0.0.1:${addr.port}/?route=blue&afterSeq=10&limit=1&waitMs=25000&q=stale`;
      const { guestToken } = await knockAndWaitForApproval(
        baseWithInjectedParams,
        "Guest",
        "mcp-test",
        () => {},
      );
      receivedRequestUrls.length = 0;

      const client = new RemoteHttpStreamClient(baseWithInjectedParams, guestToken);

      // 2a. peek_recent_events with omitted cursor MUST fetch the latest page (seqs 16..20),
      //     strip afterSeq & waitMs from the base URL, and preserve route=blue.
      const latestResp = await handleMcpJsonRpcRequest(
        {
          jsonrpc: "2.0",
          id: 1,
          method: "tools/call",
          params: {
            name: "peek_recent_events",
            arguments: { limit: 5 },
          },
        },
        client,
      );
      const latestStructured = (latestResp?.result as {
        structuredContent: { events: Array<{ seq: number }>; nextCursor: number };
      }).structuredContent;
      expect(latestStructured.events.map((e) => e.seq)).toEqual([16, 17, 18, 19, 20]);
      expect(latestStructured.nextCursor).toBe(20);
      expect(receivedRequestUrls[0]).toBe("/api/stream/events?route=blue&limit=5&q=stale");

      // 2b. Share URL with afterSeq=999 & waitMs=25000: omitted cursor must STILL return latest page
      //     immediately (not empty [] and not hanging for 25s).
      const highSeqClient = new RemoteHttpStreamClient(
        `http://127.0.0.1:${addr.port}/?route=blue&afterSeq=999&waitMs=25000`,
        guestToken,
      );
      const startedAt = Date.now();
      const highSeqResp = await handleMcpJsonRpcRequest(
        {
          jsonrpc: "2.0",
          id: 2,
          method: "tools/call",
          params: {
            name: "peek_recent_events",
            arguments: { limit: 3 },
          },
        },
        highSeqClient,
      );
      expect(Date.now() - startedAt).toBeLessThan(3_000);
      const highSeqStructured = (highSeqResp?.result as {
        structuredContent: { events: Array<{ seq: number }>; nextCursor: number };
      }).structuredContent;
      expect(highSeqStructured.events.map((e) => e.seq)).toEqual([18, 19, 20]);
      expect(receivedRequestUrls[1]).toBe("/api/stream/events?route=blue&limit=3");

      // 2c. Direct client.getRecentEvents() with no options strips afterSeq, limit, and waitMs.
      const defaultLatest = await client.getRecentEvents();
      expect(defaultLatest.map((e) => e.seq)).toEqual(
        Array.from({ length: 20 }, (_, idx) => idx + 1),
      );
      expect(receivedRequestUrls[2]).toBe("/api/stream/events?route=blue&q=stale");

      // 2d. Explicit afterSeq forward pagination still works while preserving route=blue and stripping waitMs.
      const forwardResp = await handleMcpJsonRpcRequest(
        {
          jsonrpc: "2.0",
          id: 3,
          method: "tools/call",
          params: {
            name: "peek_recent_events",
            arguments: { afterSeq: 10, limit: 3 },
          },
        },
        client,
      );
      const forwardStructured = (forwardResp?.result as {
        structuredContent: { events: Array<{ seq: number }>; nextCursor: number };
      }).structuredContent;
      expect(forwardStructured.events.map((e) => e.seq)).toEqual([11, 12, 13]);
      expect(receivedRequestUrls[3]).toBe("/api/stream/events?route=blue&afterSeq=10&limit=3&q=stale");

      // 2e. peek_search overrides inherited q while preserving route=blue.
      const searchResp = await handleMcpJsonRpcRequest(
        {
          jsonrpc: "2.0",
          id: 4,
          method: "tools/call",
          params: {
            name: "peek_search",
            arguments: { query: "needle-target" },
          },
        },
        client,
      );
      const searchStructured = (searchResp?.result as {
        structuredContent: { count: number; events: Array<{ seq: number }> };
      }).structuredContent;
      expect(searchStructured.count).toBe(1);
      expect(searchStructured.events[0]?.seq).toBe(19);
      expect(receivedRequestUrls[4]).toBe(
        "/api/stream/search?route=blue&afterSeq=10&limit=200&waitMs=25000&q=needle-target",
      );
    } finally {
      await new Promise<void>((resolveClose) => gatewayServer.close(() => resolveClose()));
      await sidecar.close();
    }
  });
});

describe("Astra PR #26 re-review regression tests (startup timeout with pending onSpawnedCleanup & browser backlog waitMs)", () => {
  posixTest("Finding 1a (POSIX real shell): CloudflareTunnelAdapter enforces startupTimeoutMs while onSpawnedCleanup is pending and terminates real child", async () => {
    const tempDir = mkdtempSync(join(tmpdir(), "peekfeed-cf-reg-timeout-real-"));
    const unhandled: unknown[] = [];
    const onUnhandled = (reason: unknown) => {
      unhandled.push(reason);
    };
    process.on("unhandledRejection", onUnhandled);
    try {
      const fakeBin = join(tempDir, "fake-cloudflared");
      writeFileSync(
        fakeBin,
        "#!/bin/sh\necho 'https://demo-pending-reg.trycloudflare.com' >&2\nexec sleep 30\n",
      );
      chmodSync(fakeBin, 0o755);

      let realChild: ChildProcess | undefined;
      const realAdapter = new CloudflareTunnelAdapter({
        binaryPath: fakeBin,
        startupTimeoutMs: 50,
        terminateOptions: { termGraceMs: 300, killGraceMs: 500 },
        spawnImpl: ((cmd: string, args: readonly string[], opts: Parameters<typeof realSpawn>[2]) => {
          realChild = realSpawn(cmd, args, opts);
          return realChild;
        }) as unknown as typeof spawn,
      });

      const startedAt = Date.now();
      let caughtReal: unknown;
      try {
        await realAdapter.start({
          localPort: 4173,
          streamId: "stream-cf-pending-timeout-real",
          onSpawnedCleanup: (() => new Promise<void>(() => {})) as unknown as (
            cleanup: () => Promise<void>,
          ) => void,
        });
      } catch (err) {
        caughtReal = err;
      }
      const elapsedReal = Date.now() - startedAt;
      expect(caughtReal).toBeInstanceOf(Error);
      expect((caughtReal as Error).message).toMatch(/Timed out after 50ms/i);
      expect(elapsedReal).toBeLessThan(1_500);
      expect(realChild).toBeDefined();
      expect(realChild!.exitCode !== null || realChild!.signalCode !== null).toBe(true);
      if (realChild!.pid !== undefined) {
        expect(pidAlive(realChild!.pid)).toBe(false);
      }

      await new Promise((r) => setTimeout(r, 25));
      expect(unhandled).toEqual([]);
    } finally {
      process.off("unhandledRejection", onUnhandled);
      rmSync(tempDir, { recursive: true, force: true });
    }
  });

  test("Finding 1a: CloudflareTunnelAdapter enforces startupTimeoutMs while onSpawnedCleanup is pending, awaits child exit, and ignores late settlement", async () => {
    const tempDir = mkdtempSync(join(tmpdir(), "peekfeed-cf-reg-timeout-"));
    const unhandled: unknown[] = [];
    const onUnhandled = (reason: unknown) => {
      unhandled.push(reason);
    };
    process.on("unhandledRejection", onUnhandled);
    try {
      const fakeBin = join(tempDir, "fake-cloudflared");
      writeFileSync(fakeBin, "synthetic-cloudflared-stub\n");
      if (process.platform !== "win32") {
        chmodSync(fakeBin, 0o755);
      }

      // Case 2: Controlled fake child with delayed exit (30ms) + never-settling, late-resolving, and late-rejecting callbacks.
      for (const mode of ["never", "late-resolve", "late-reject"] as const) {
        const fake = createControlledFakeChild({ pid: 62000 + mode.length, exitOnTermDelayMs: 30 });
        const adapter = new CloudflareTunnelAdapter({
          binaryPath: fakeBin,
          startupTimeoutMs: 50,
          terminateOptions: { termGraceMs: 500, killGraceMs: 500 },
          spawnImpl: (() => fake.proc) as unknown as typeof spawn,
        });

        let lateResolve: (() => void) | undefined;
        let lateReject: ((err: Error) => void) | undefined;

        const t0 = Date.now();
        let caught: unknown;
        try {
          await adapter.start({
            localPort: 4173,
            streamId: `stream-cf-timeout-${mode}`,
            onSpawnedCleanup: (() => {
              setTimeout(() => {
                fake.stderr.write("https://demo-timeout-cb.trycloudflare.com\n");
              }, 5);
              return new Promise<void>((resolve, reject) => {
                lateResolve = resolve;
                lateReject = reject;
              });
            }) as unknown as (cleanup: () => Promise<void>) => void,
          });
        } catch (err) {
          caught = err;
        }
        expect(Date.now() - t0).toBeLessThan(1_000);
        expect(caught).toBeInstanceOf(Error);
        expect((caught as Error).message).toMatch(/Timed out after 50ms/i);
        expect(fake.signals).toEqual(["SIGTERM"]);
        expect(fake.hasExited()).toBe(true);

        if (mode === "late-resolve") {
          lateResolve?.();
        } else if (mode === "late-reject") {
          lateReject?.(new Error("synthetic late cloudflared registration rejection"));
        }
      }

      // Case 3: Slow onSpawnedCleanup that settles BEFORE the startup timeout still succeeds cleanly.
      const fakeOk = createControlledFakeChild({ pid: 62099, exitOnTermDelayMs: 10 });
      const okAdapter = new CloudflareTunnelAdapter({
        binaryPath: fakeBin,
        startupTimeoutMs: 500,
        terminateOptions: { termGraceMs: 500, killGraceMs: 500 },
        spawnImpl: (() => fakeOk.proc) as unknown as typeof spawn,
      });
      let regResolved = false;
      const handle = await okAdapter.start({
        localPort: 4173,
        streamId: "stream-cf-slow-ok",
        onSpawnedCleanup: (() => {
          setTimeout(() => {
            fakeOk.stderr.write("https://demo-slow-ok.trycloudflare.com\n");
          }, 5);
          return new Promise<void>((resolve) => {
            setTimeout(() => {
              regResolved = true;
              resolve();
            }, 30);
          });
        }) as unknown as (cleanup: () => Promise<void>) => void,
      });
      expect(regResolved).toBe(true);
      expect(handle.publicUrl).toBe("https://demo-slow-ok.trycloudflare.com");
      await handle.close();
      expect(fakeOk.hasExited()).toBe(true);

      await new Promise((r) => setTimeout(r, 25));
      expect(unhandled).toEqual([]);
    } finally {
      process.off("unhandledRejection", onUnhandled);
      rmSync(tempDir, { recursive: true, force: true });
    }
  });

  posixTest("Finding 1b (POSIX real shell): CommandTunnelAdapter enforces startupTimeoutMs while onSpawnedCleanup is pending and terminates real child", async () => {
    const unhandled: unknown[] = [];
    const onUnhandled = (reason: unknown) => {
      unhandled.push(reason);
    };
    process.on("unhandledRejection", onUnhandled);
    try {
      let realChild: ChildProcess | undefined;
      const realAdapter = new CommandTunnelAdapter({
        commandTemplate: "echo https://demo-cmd-pending.example.test && exec sleep 30",
        startupTimeoutMs: 50,
        terminateOptions: { termGraceMs: 300, killWaitMs: 500 },
        spawnImpl: ((cmd: string, opts: Parameters<typeof realSpawn>[1]) => {
          realChild = realSpawn(cmd, opts);
          return realChild;
        }) as unknown as typeof spawn,
      });

      const startedAt = Date.now();
      let caughtReal: unknown;
      try {
        await realAdapter.start({
          localPort: 4173,
          streamId: "stream-cmd-pending-timeout-real",
          onSpawnedCleanup: (() => new Promise<void>(() => {})) as unknown as (
            cleanup: () => Promise<void>,
          ) => void,
        });
      } catch (err) {
        caughtReal = err;
      }
      const elapsedReal = Date.now() - startedAt;
      expect(caughtReal).toBeInstanceOf(Error);
      expect((caughtReal as Error).message).toMatch(/Timed out after 50ms/i);
      expect(elapsedReal).toBeLessThan(1_500);
      expect(realChild).toBeDefined();
      expect(realChild!.exitCode !== null || realChild!.signalCode !== null).toBe(true);
      if (realChild!.pid !== undefined) {
        expect(pidAlive(realChild!.pid)).toBe(false);
      }

      await new Promise((r) => setTimeout(r, 25));
      expect(unhandled).toEqual([]);
    } finally {
      process.off("unhandledRejection", onUnhandled);
    }
  });

  test("Finding 1b: CommandTunnelAdapter enforces startupTimeoutMs while onSpawnedCleanup is pending, awaits child exit, and ignores late settlement", async () => {
    const unhandled: unknown[] = [];
    const onUnhandled = (reason: unknown) => {
      unhandled.push(reason);
    };
    process.on("unhandledRejection", onUnhandled);
    try {
      // Case 2: Controlled fake child with delayed exit (30ms) + never-settling, late-resolving, and late-rejecting callbacks.
      for (const mode of ["never", "late-resolve", "late-reject"] as const) {
        const fake = createControlledFakeChild({ exitOnTermDelayMs: 30 });
        const adapter = new CommandTunnelAdapter({
          commandTemplate: "synthetic-tunnel --port {port}",
          startupTimeoutMs: 50,
          terminateOptions: { termGraceMs: 500, killWaitMs: 500 },
          spawnImpl: (() => fake.proc) as unknown as typeof spawn,
        });

        let lateResolve: (() => void) | undefined;
        let lateReject: ((err: Error) => void) | undefined;

        const t0 = Date.now();
        let caught: unknown;
        try {
          await adapter.start({
            localPort: 4173,
            streamId: `stream-cmd-timeout-${mode}`,
            onSpawnedCleanup: (() => {
              setTimeout(() => {
                fake.stdout.write("https://demo-cmd-timeout-cb.example.test\n");
              }, 5);
              return new Promise<void>((resolve, reject) => {
                lateResolve = resolve;
                lateReject = reject;
              });
            }) as unknown as (cleanup: () => Promise<void>) => void,
          });
        } catch (err) {
          caught = err;
        }
        expect(Date.now() - t0).toBeLessThan(1_000);
        expect(caught).toBeInstanceOf(Error);
        expect((caught as Error).message).toMatch(/Timed out after 50ms/i);
        expect(fake.signals).toEqual(["SIGTERM"]);
        expect(fake.hasExited()).toBe(true);

        if (mode === "late-resolve") {
          lateResolve?.();
        } else if (mode === "late-reject") {
          lateReject?.(new Error("synthetic late command registration rejection"));
        }
      }

      // Case 3: Slow onSpawnedCleanup that settles BEFORE the startup timeout still succeeds cleanly.
      const fakeOk = createControlledFakeChild({ exitOnTermDelayMs: 10 });
      const okAdapter = new CommandTunnelAdapter({
        commandTemplate: "synthetic-tunnel --port {port}",
        startupTimeoutMs: 500,
        terminateOptions: { termGraceMs: 500, killWaitMs: 500 },
        spawnImpl: (() => fakeOk.proc) as unknown as typeof spawn,
      });
      let regResolved = false;
      const handle = await okAdapter.start({
        localPort: 4173,
        streamId: "stream-cmd-slow-ok",
        onSpawnedCleanup: (() => {
          setTimeout(() => {
            fakeOk.stdout.write("https://demo-cmd-slow-ok.example.test\n");
          }, 5);
          return new Promise<void>((resolve) => {
            setTimeout(() => {
              regResolved = true;
              resolve();
            }, 30);
          });
        }) as unknown as (cleanup: () => Promise<void>) => void,
      });
      expect(regResolved).toBe(true);
      expect(handle.publicUrl).toBe("https://demo-cmd-slow-ok.example.test");
      await handle.close();
      expect(fakeOk.hasExited()).toBe(true);

      await new Promise((r) => setTimeout(r, 25));
      expect(unhandled).toEqual([]);
    } finally {
      process.off("unhandledRejection", onUnhandled);
    }
  });

  test("Finding 2: Browser backlog requests strip inherited waitMs/afterSeq/limit while preserving routing params", async () => {
    // 1. Unit check on guest UI buildGuestRuntimeUrl with raw/encoded waitMs & empty routing segments.
    const evalGuestApiUrl = (
      locationHref: string,
      endpointPath: string,
      extraParams?: Record<string, string | undefined>,
    ) => {
      const html = renderGuestUiHtml({ shareUrl: locationHref, pagePath: "/" });
      const scriptBody = html.match(/<script>([\s\S]*?)<\/script>/)?.[1] ?? "";
      const startIdx = scriptBody.indexOf("function getAdvertisedMountPath(");
      const endIdx = scriptBody.indexOf("function isCrossShellSafeArg(");
      expect(startIdx).toBeGreaterThan(-1);
      expect(endIdx).toBeGreaterThan(startIdx);
      const helperBlock = scriptBody.slice(startIdx, endIdx);

      const locUrl = new URL(locationHref);
      const fakeLoc = {
        href: locUrl.href,
        origin: locUrl.origin,
        pathname: locUrl.pathname,
        search: locUrl.search,
      };
      const fn = new Function(
        "baseUrl",
        "window",
        "location",
        "document",
        `${helperBlock}\nreturn buildGuestRuntimeUrl;`,
      )(
        locationHref,
        { location: fakeLoc },
        fakeLoc,
        { body: { dataset: { shareUrl: locationHref, pagePath: "/" } } },
      ) as (ep: string, extra?: Record<string, string | undefined>) => string;
      return fn(endpointPath, extraParams);
    };

    expect(
      evalGuestApiUrl("https://demo.example.test/?route=blue&waitMs=25000", "/api/stream/events", {
        afterSeq: "0",
        limit: "500",
        waitMs: undefined,
      }),
    ).toBe("https://demo.example.test/api/stream/events?route=blue&afterSeq=0&limit=500");

    expect(
      evalGuestApiUrl(
        "https://demo.example.test/prefix?route=a%20b&&wait%4ds=25000&afterSeq=99&limit=1&sig=x%2Fy",
        "/api/stream/events?afterSeq=12&limit=200",
      ),
    ).toBe("https://demo.example.test/prefix/api/stream/events?route=a%20b&&sig=x%2Fy&afterSeq=12&limit=200");

    expect(
      evalGuestApiUrl(
        "https://demo.example.test/prefix?route=blue&afterSeq=99&waitMs=25000",
        "/api/stream/sse",
        { token: "synthetic-guest-tok" },
      ),
    ).toBe("https://demo.example.test/prefix/api/stream/sse?route=blue&waitMs=25000&token=synthetic-guest-tok");

    // 2. End-to-end: quiet stream (0 events) behind synthetic routing gateway with `?route=blue&waitMs=25000`.
    //    Execute the real guest viewer script's fetchAuthorizedBacklog() and pollIncrementalEvents().
    const session = new SharedStreamSession({
      title: "Quiet Backlog Hardening",
      publisher: { kind: "custom" },
      admissionMode: "auto",
      disclosure: { level: "activity_plus_chat" },
      ttlMs: 60_000,
    });
    const sidecar = new PeekfeedSidecarServer({ session });
    const { localUrl } = await sidecar.start();

    const receivedRequestUrls: string[] = [];
    const gatewayServer = createServer(async (req, res) => {
      const rawUrl = req.url ?? "/";
      receivedRequestUrls.push(rawUrl);
      const forwardUrl = new URL(rawUrl, localUrl);
      try {
        const headers: Record<string, string> = {};
        if (typeof req.headers.authorization === "string") {
          headers.authorization = req.headers.authorization;
        }
        if (typeof req.headers.accept === "string") {
          headers.accept = req.headers.accept;
        }
        if (typeof req.headers["content-type"] === "string") {
          headers["content-type"] = req.headers["content-type"];
        }
        const chunks: Buffer[] = [];
        for await (const chunk of req) {
          chunks.push(Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk));
        }
        const upstream = await fetch(forwardUrl.toString(), {
          method: req.method,
          headers,
          body: chunks.length > 0 ? Buffer.concat(chunks) : undefined,
        });
        const bodyBuf = Buffer.from(await upstream.arrayBuffer());
        res.writeHead(upstream.status, {
          "Content-Type": upstream.headers.get("content-type") ?? "application/json",
        });
        res.end(bodyBuf);
      } catch (err) {
        res.writeHead(502, { "Content-Type": "application/json" });
        res.end(JSON.stringify({ error: String(err) }));
      }
    });
    await new Promise<void>((resolveListen) => gatewayServer.listen(0, "127.0.0.1", () => resolveListen()));
    const addr = gatewayServer.address();
    if (!addr || typeof addr === "string") throw new Error("Expected numeric gateway port");

    try {
      const shareUrlWithWait = `http://127.0.0.1:${addr.port}/?route=blue&waitMs=25000`;
      const { guestToken } = await knockAndWaitForApproval(
        shareUrlWithWait,
        "Guest",
        "viewer-backlog-test",
        () => {},
      );
      receivedRequestUrls.length = 0;

      const html = renderGuestUiHtml({ shareUrl: shareUrlWithWait, pagePath: "/" });
      const scriptBody = html.match(/<script>([\s\S]*?)<\/script>/)?.[1] ?? "";
      expect(scriptBody.length).toBeGreaterThan(0);

      const makeEl = () => ({
        textContent: "",
        innerHTML: "",
        className: "",
        title: "",
        disabled: false,
        value: "",
        style: {} as Record<string, string>,
        dataset: {} as Record<string, string>,
        classList: { add: () => {}, remove: () => {}, toggle: () => {}, contains: () => false },
        addEventListener: () => {},
        querySelector: () => null,
        querySelectorAll: () => [],
        appendChild: () => {},
        scrollTo: () => {},
        getBoundingClientRect: () => ({ top: 0, bottom: 0, height: 0 }),
      });
      const elements = new Map<string, ReturnType<typeof makeEl>>();
      const getEl = (id: string) => {
        let el = elements.get(id);
        if (!el) {
          el = makeEl();
          elements.set(id, el);
        }
        return el;
      };
      const fakeDoc = {
        visibilityState: "visible",
        title: "",
        body: {
          dataset: { shareUrl: shareUrlWithWait, pagePath: "/" },
          classList: { add: () => {}, remove: () => {}, toggle: () => {} },
        },
        documentElement: { scrollHeight: 800, clientHeight: 800 },
        getElementById: (id: string) => getEl(id),
        querySelector: () => null,
        querySelectorAll: () => [],
        addEventListener: () => {},
        createElement: () => makeEl(),
      };
      const locUrl = new URL(shareUrlWithWait);
      const fakeLoc = {
        href: locUrl.href,
        origin: locUrl.origin,
        pathname: locUrl.pathname,
        search: locUrl.search,
      };
      const fakeWin = {
        location: fakeLoc,
        scrollY: 0,
        innerHeight: 800,
        addEventListener: () => {},
        scrollTo: () => {},
      };
      const createdSseUrls: string[] = [];
      class StubEventSource {
        url: string;
        constructor(url: string) {
          this.url = url;
          createdSseUrls.push(url);
        }
        addEventListener() {}
        close() {}
      }

      const instrumented = `${scriptBody}
      return {
        setGuestAuth: (tok) => {
          guestToken = tok;
          streamState = "active";
          sseErrored = true;
        },
        getSyncEpoch: () => syncEpoch,
        fetchAuthorizedBacklog,
        pollIncrementalEvents,
        connectSse,
        stopLiveBackgroundTasks,
      };`;

      const viewerApi = new Function(
        "window",
        "document",
        "location",
        "navigator",
        "fetch",
        "EventSource",
        "Element",
        "HTMLDetailsElement",
        instrumented,
      )(
        fakeWin,
        fakeDoc,
        fakeLoc,
        { clipboard: { writeText: async () => {} } },
        fetch,
        StubEventSource,
        class {},
        class {},
      ) as {
        setGuestAuth: (tok: string) => void;
        getSyncEpoch: () => number;
        fetchAuthorizedBacklog: (
          activeEpoch: number,
          opts?: { authoritative?: boolean; timeoutMs?: number },
        ) => Promise<{ aborted: boolean; totalAdded: number; timedOut?: boolean }>;
        pollIncrementalEvents: (opts?: { waitMs?: number }) => Promise<void>;
        connectSse: () => void;
        stopLiveBackgroundTasks: () => void;
      };

      try {
        // Let boot()'s initial /api/info settle, then clear recorded URLs and test backlog + poll + SSE.
        await new Promise((r) => setTimeout(r, 50));
        receivedRequestUrls.length = 0;
        viewerApi.setGuestAuth(guestToken);

        const backlogStart = Date.now();
        const backlogRes = await viewerApi.fetchAuthorizedBacklog(viewerApi.getSyncEpoch(), {
          authoritative: true,
          timeoutMs: 2_000,
        });
        const backlogElapsed = Date.now() - backlogStart;

        expect(backlogRes.aborted).toBe(false);
        expect(backlogRes.timedOut).toBeUndefined();
        expect(backlogElapsed).toBeLessThan(2_000);
        expect(receivedRequestUrls).toEqual([
          "/api/stream/events?route=blue&afterSeq=0&limit=500",
        ]);

        // Verify incremental poll with omitted waitMs also does NOT inherit waitMs=25000.
        receivedRequestUrls.length = 0;
        const pollStart = Date.now();
        await viewerApi.pollIncrementalEvents();
        expect(Date.now() - pollStart).toBeLessThan(2_000);
        expect(receivedRequestUrls).toEqual([
          "/api/stream/events?route=blue&afterSeq=0&limit=200",
        ]);

        // Verify SSE connection preserves route=blue and uses our token.
        createdSseUrls.length = 0;
        viewerApi.connectSse();
        expect(createdSseUrls.length).toBe(1);
        expect(createdSseUrls[0]).toContain("route=blue");
        expect(createdSseUrls[0]).toContain(`token=${encodeURIComponent(guestToken)}`);
      } finally {
        viewerApi.stopLiveBackgroundTasks();
      }
    } finally {
      await new Promise<void>((resolveClose) => gatewayServer.close(() => resolveClose()));
      await sidecar.close();
    }
  });
});

describe("Astra PR #26 second re-review regression tests (exit during pending registration, multi-word YAML diagnostics, idle Windows control-pipe peers)", () => {
  test("Finding 1a: CloudflareTunnelAdapter rejects startup if child exits or errors while onSpawnedCleanup is still pending", async () => {
    const tempDir = mkdtempSync(join(tmpdir(), "peekfeed-cf-exit-during-reg-"));
    const unhandled: unknown[] = [];
    const onUnhandled = (reason: unknown) => {
      unhandled.push(reason);
    };
    process.on("unhandledRejection", onUnhandled);
    try {
      const fakeBin = join(tempDir, "fake-cloudflared");
      writeFileSync(fakeBin, "synthetic-cloudflared-stub\n");
      if (process.platform !== "win32") {
        chmodSync(fakeBin, 0o755);
      }

      // Case 1: Controlled fake child emits URL, exits (non-zero, zero, or error) while onSpawnedCleanup is pending,
      // then registration resolves or rejects late -> start() must reject cleanly without unhandled rejections.
      for (const scenario of [
        { name: "exit-1-late-resolve", trigger: "exit-1", lateSettle: "resolve" },
        { name: "exit-0-late-resolve", trigger: "exit-0", lateSettle: "resolve" },
        { name: "exit-1-late-reject", trigger: "exit-1", lateSettle: "reject" },
        { name: "error-late-resolve", trigger: "error", lateSettle: "resolve" },
      ] as const) {
        const fake = createControlledFakeChild({ pid: 63100 + scenario.name.length, exitOnTermDelayMs: 5 });
        const adapter = new CloudflareTunnelAdapter({
          binaryPath: fakeBin,
          startupTimeoutMs: 2_000,
          terminateOptions: { termGraceMs: 300, killGraceMs: 300 },
          spawnImpl: (() => fake.proc) as unknown as typeof spawn,
        });

        let resolveReg!: () => void;
        let rejectReg!: (err: Error) => void;

        const startResult = adapter
          .start({
            localPort: 4173,
            streamId: `stream-cf-${scenario.name}`,
            onSpawnedCleanup: (() =>
              new Promise<void>((resolve, reject) => {
                resolveReg = resolve;
                rejectReg = reject;
              })) as unknown as (cleanup: () => Promise<void>) => void,
          })
          .then(
            (handle) => ({ ok: true as const, handle }),
            (err) => ({ ok: false as const, err }),
          );

        await new Promise((r) => setTimeout(r, 10));
        fake.stderr.write("https://demo-cf-die-during-reg.trycloudflare.com\n");
        await new Promise((r) => setTimeout(r, 10));

        if (scenario.trigger === "exit-1") {
          fake.emitExit(1, null);
        } else if (scenario.trigger === "exit-0") {
          fake.emitExit(0, null);
        } else {
          fake.proc.emit("error", new Error("synthetic cloudflared runtime error"));
        }

        const outcome = await startResult;
        if (scenario.lateSettle === "resolve") {
          resolveReg();
        } else {
          rejectReg(new Error("synthetic late cf registration failure"));
        }

        expect(outcome.ok).toBe(false);
        const caught = outcome.ok ? undefined : outcome.err;
        expect(caught).toBeInstanceOf(Error);
        if (scenario.trigger === "error") {
          expect((caught as Error).message).toMatch(/Failed to launch cloudflared: synthetic cloudflared runtime error/);
        } else {
          expect((caught as Error).message).toMatch(/cloudflared exited during startup cleanup registration/i);
        }
      }

      await new Promise((r) => setTimeout(r, 25));
      expect(unhandled).toEqual([]);
    } finally {
      process.off("unhandledRejection", onUnhandled);
      rmSync(tempDir, { recursive: true, force: true });
    }
  });

  posixTest("Finding 1a (POSIX real shell): CloudflareTunnelAdapter rejects startup when real shell child exits while onSpawnedCleanup is pending", async () => {
    const tempDir = mkdtempSync(join(tmpdir(), "peekfeed-cf-exit-during-reg-real-"));
    const unhandled: unknown[] = [];
    const onUnhandled = (reason: unknown) => {
      unhandled.push(reason);
    };
    process.on("unhandledRejection", onUnhandled);
    try {
      const fakeBin = join(tempDir, "fake-cloudflared");
      writeFileSync(
        fakeBin,
        "#!/bin/sh\necho 'https://demo-cf-real-exit.trycloudflare.com' >&2\nexit 1\n",
      );
      chmodSync(fakeBin, 0o755);

      let realChild: ChildProcess | undefined;
      const realAdapter = new CloudflareTunnelAdapter({
        binaryPath: fakeBin,
        startupTimeoutMs: 2_000,
        terminateOptions: { termGraceMs: 300, killGraceMs: 300 },
        spawnImpl: ((cmd: string, args: readonly string[], opts: Parameters<typeof realSpawn>[2]) => {
          realChild = realSpawn(cmd, args, opts);
          return realChild;
        }) as unknown as typeof spawn,
      });

      let resolveRealReg!: () => void;
      const realStartResult = realAdapter
        .start({
          localPort: 4173,
          streamId: "stream-cf-real-exit-reg",
          onSpawnedCleanup: (() =>
            new Promise<void>((resolve) => {
              resolveRealReg = resolve;
            })) as unknown as (cleanup: () => Promise<void>) => void,
        })
        .then(
          (handle) => ({ ok: true as const, handle }),
          (err) => ({ ok: false as const, err }),
        );

      const realOutcome = await realStartResult;
      expect(realChild).toBeDefined();
      expect(realChild!.exitCode).toBe(1);
      expect(realOutcome.ok).toBe(false);
      const caughtReal = realOutcome.ok ? undefined : realOutcome.err;
      expect(caughtReal).toBeInstanceOf(Error);
      expect((caughtReal as Error).message).toMatch(/cloudflared exited during startup cleanup registration/i);

      // Exercise late settlement only AFTER the exit-specific rejection has been observed.
      resolveRealReg();
      await new Promise((r) => setTimeout(r, 25));
      expect(unhandled).toEqual([]);
    } finally {
      process.off("unhandledRejection", onUnhandled);
      rmSync(tempDir, { recursive: true, force: true });
    }
  });

  test("Finding 1b: CommandTunnelAdapter rejects startup if child or supervisor exits/errors while onSpawnedCleanup is still pending", async () => {
    const tempDir = mkdtempSync(join(tmpdir(), "peekfeed-cmd-exit-during-reg-"));
    const unhandled: unknown[] = [];
    const onUnhandled = (reason: unknown) => {
      unhandled.push(reason);
    };
    process.on("unhandledRejection", onUnhandled);
    try {
      // Case 1: Direct controlled fake child emits URL, then exits/errors while onSpawnedCleanup is pending.
      // Omit `pid` and inject failing OS signal guards so teardown exclusively targets `fake.proc.kill`
      // and can never signal an unrelated process group or PID on the host OS.
      for (const scenario of [
        { name: "exit-1-late-resolve", trigger: "exit-1", lateSettle: "resolve" },
        { name: "exit-0-late-resolve", trigger: "exit-0", lateSettle: "resolve" },
        { name: "exit-1-late-reject", trigger: "exit-1", lateSettle: "reject" },
        { name: "error-late-resolve", trigger: "error", lateSettle: "resolve" },
      ] as const) {
        const osSignalCalls: string[] = [];
        const fake = createControlledFakeChild({ exitOnTermDelayMs: 5 });
        const adapter = new CommandTunnelAdapter({
          commandTemplate: "synthetic-tunnel --port {port}",
          startupTimeoutMs: 2_000,
          terminateOptions: {
            termGraceMs: 300,
            killWaitMs: 300,
            processKill: (pid, sig) => {
              osSignalCalls.push(`processKill(${pid},${String(sig)})`);
              throw new Error(`Unexpected OS processKill(${pid}, ${String(sig)})`);
            },
            taskkill: async (pid) => {
              osSignalCalls.push(`taskkill(${pid})`);
              throw new Error(`Unexpected OS taskkill(${pid})`);
            },
          },
          spawnImpl: (() => fake.proc) as unknown as typeof spawn,
        });

        let resolveReg!: () => void;
        let rejectReg!: (err: Error) => void;
        const startResult = adapter
          .start({
            localPort: 4173,
            streamId: `stream-cmd-${scenario.name}`,
            onSpawnedCleanup: (() =>
              new Promise<void>((resolve, reject) => {
                resolveReg = resolve;
                rejectReg = reject;
              })) as unknown as (cleanup: () => Promise<void>) => void,
          })
          .then(
            (handle) => ({ ok: true as const, handle }),
            (err) => ({ ok: false as const, err }),
          );

        await new Promise((r) => setTimeout(r, 10));
        fake.stdout.write("https://demo-cmd-die-during-reg.example.test\n");
        await new Promise((r) => setTimeout(r, 10));

        if (scenario.trigger === "exit-1") {
          fake.emitExit(1, null);
        } else if (scenario.trigger === "exit-0") {
          fake.emitExit(0, null);
        } else {
          fake.proc.emit("error", new Error("synthetic command runtime error"));
        }

        const outcome = await startResult;
        if (scenario.lateSettle === "resolve") {
          resolveReg();
        } else {
          rejectReg(new Error("synthetic late cmd registration failure"));
        }

        expect(osSignalCalls).toEqual([]);
        expect(fake.hasExited()).toBe(true);
        expect(outcome.ok).toBe(false);
        const caught = outcome.ok ? undefined : outcome.err;
        expect(caught).toBeInstanceOf(Error);
        if (scenario.trigger === "error") {
          expect(fake.signals.length).toBeGreaterThan(0);
          expect((caught as Error).message).toBe("synthetic command runtime error");
        } else {
          expect((caught as Error).message).toMatch(/Tunnel command exited during startup cleanup registration/i);
        }
      }

      // Case 3: Windows job supervisor reports CMD_EXIT with surviving descendants while onSpawnedCleanup is pending.
      const sockPath = createTestIpcPipePath(tempDir, "win-exit-during-reg");
      let terminateSent = false;
      const fakeWin = createControlledFakeChild({ pid: 63290, exitOnTermDelayMs: 5 });
      let triggerCmdExit!: () => void;

      const winSpawnImpl = ((
        _bin: string,
        _args: string[],
        spawnOpts?: { env?: NodeJS.ProcessEnv },
      ) => {
        const pipePath = spawnOpts?.env?.PEEKFEED_JOB_PIPE!;
        const token = spawnOpts?.env?.PEEKFEED_JOB_TOKEN!;
        queueMicrotask(() => {
          const sock = netConnect(pipePath);
          let buf = "";
          sock.on("connect", () => {
            sock.write(`AUTH ${token}\n`);
          });
          sock.on("data", (chunk) => {
            buf += chunk.toString("utf8");
            while (true) {
              const nl = buf.indexOf("\n");
              if (nl === -1) break;
              const line = buf.slice(0, nl).trim();
              buf = buf.slice(nl + 1);
              if (line === "GO") {
                sock.write("READY 63291\n");
                fakeWin.stdout.write("https://demo-win-die-during-reg.example.test\n");
                triggerCmdExit = () => {
                  sock.write("CMD_EXIT 3 2\n");
                };
              } else if (line === "TERMINATE") {
                terminateSent = true;
                sock.write("TERMINATED\n", () => {
                  fakeWin.emitExit(0, null);
                  sock.end();
                });
              }
            }
          });
        });
        return fakeWin.proc;
      }) as unknown as typeof spawn;

      const winAdapter = new CommandTunnelAdapter({
        commandTemplate: "synthetic-tunnel --port {port}",
        startupTimeoutMs: 3_000,
        terminateOptions: { isWindows: true, termGraceMs: 500 },
        windowsJobSpawner: ({ command, signal, terminateTimeoutMs }) =>
          spawnWindowsJobSupervisedCommand({
            command,
            spawnImpl: winSpawnImpl,
            signal,
            terminateTimeoutMs,
            pipePath: sockPath,
            powershellPath: "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
            cmdPath: "C:\\Windows\\System32\\cmd.exe",
          }),
      });

      let resolveWinReg!: () => void;
      const winStartResult = winAdapter
        .start({
          localPort: 4173,
          streamId: "stream-cmd-win-exit-reg",
          onSpawnedCleanup: (() =>
            new Promise<void>((resolve) => {
              resolveWinReg = resolve;
            })) as unknown as (cleanup: () => Promise<void>) => void,
        })
        .then(
          (handle) => ({ ok: true as const, handle }),
          (err) => ({ ok: false as const, err }),
        );

      const readyDeadline = Date.now() + 1_500;
      while (!triggerCmdExit && Date.now() < readyDeadline) {
        await new Promise((r) => setTimeout(r, 10));
      }
      expect(typeof triggerCmdExit).toBe("function");
      await new Promise((r) => setTimeout(r, 15));
      triggerCmdExit();

      const winOutcome = await winStartResult;
      resolveWinReg();
      expect(winOutcome.ok).toBe(false);
      const caughtWin = winOutcome.ok ? undefined : winOutcome.err;
      expect(caughtWin).toBeInstanceOf(Error);
      expect((caughtWin as Error).message).toMatch(/Tunnel command exited during startup cleanup registration \(code=3\)/i);
      expect(terminateSent).toBe(true);
      expect(fakeWin.hasExited()).toBe(true);

      await new Promise((r) => setTimeout(r, 25));
      expect(unhandled).toEqual([]);
    } finally {
      process.off("unhandledRejection", onUnhandled);
      rmSync(tempDir, { recursive: true, force: true });
    }
  });

  posixTest("Finding 1b (POSIX real supervisor): CommandTunnelAdapter rejects on supervised command exit before late registration settles", async () => {
    const unhandled: unknown[] = [];
    const onUnhandled = (reason: unknown) => {
      unhandled.push(reason);
    };
    process.on("unhandledRejection", onUnhandled);
    try {
      const posixAdapter = new CommandTunnelAdapter({
        commandTemplate: "echo https://demo-posix-die-during-reg.example.test && sleep 0.05 && exit 2",
        startupTimeoutMs: 3_000,
        terminateOptions: { termGraceMs: 500, killWaitMs: 500 },
      });

      let resolvePosixReg!: () => void;
      const posixStartResult = posixAdapter
        .start({
          localPort: 4173,
          streamId: "stream-cmd-posix-exit-reg",
          onSpawnedCleanup: (() =>
            new Promise<void>((resolve) => {
              resolvePosixReg = resolve;
            })) as unknown as (cleanup: () => Promise<void>) => void,
        })
        .then(
          (handle) => ({ ok: true as const, handle }),
          (err) => ({ ok: false as const, err }),
        );

      // Keep registration pending until start() rejects from the supervised command exit under startupTimeoutMs.
      const posixOutcome = await posixStartResult;
      expect(posixOutcome.ok).toBe(false);
      const caughtPosix = posixOutcome.ok ? undefined : posixOutcome.err;
      expect(caughtPosix).toBeInstanceOf(Error);
      expect((caughtPosix as Error).message).toMatch(
        /Tunnel command exited during startup cleanup registration \(code=2\)/i,
      );

      // Only resolve registration AFTER observing the exit-specific rejection to exercise late settlement.
      resolvePosixReg();
      await new Promise((r) => setTimeout(r, 25));
      expect(unhandled).toEqual([]);
    } finally {
      process.off("unhandledRejection", onUnhandled);
    }
  });

  test("Finding 2: TunnelDiagnosticLog redacts complete multi-word YAML/KV secret scalars without leaking trailing words", async () => {
    // Exact reproduction from Finding 2: `password: dummy multi word phrase` -> exact `password: [REDACTED:SECRET]`.
    const exactLog = new TunnelDiagnosticLog({ maxTotalChars: 4000, maxLineChars: 512 });
    exactLog.createStreamCollector().push("password: dummy multi word phrase\n");
    expect(exactLog.format()).toBe("password: [REDACTED:SECRET]");

    const log = new TunnelDiagnosticLog({ maxTotalChars: 8000, maxLineChars: 512 });
    const collector = log.createStreamCollector();

    collector.push(
      [
        "password: dummy multi word phrase",
        "  db_password: indented alpha beta gamma",
        "- secret: list delta epsilon zeta",
        "token: tokOne tokTwo tokThree # inline secret note",
        "api_key: keyPartA keyPartB keyPartC",
        "api-key: hyphenKey1 hyphenKey2 hyphenKey3",
        "client_secret: clientSec1 clientSec2 clientSec3",
        "access_token: accTok1 accTok2 accTok3",
        "refresh_token: refTok1 refTok2 refTok3",
        "auth_token: authTok1 authTok2 authTok3",
        "passphrase: horse battery staple correct",
        "db.password: dottedPass1 dottedPass2",
        "PASSWORD=envValOne envValTwo envValThree",
        'password: "quotedValOne quotedValTwo"',
        "password: 'it''s singleQuotedOne singleQuotedTwo'",
        'password: "quotedLead" trailingUnquotedOne trailingUnquotedTwo',
        "2026-01-01T00:00:00Z ERR password: prefixedLogOne prefixedLogTwo prefixedLogThree",
        '{"password": "jsonMultiOne jsonMultiTwo", "status": "visible_json_status"}',
        '  "password": "prettyJsonOne prettyJsonTwo",',
        "password: |",
        "  blockScalarLineOne blockScalarLineTwo",
        "service_host: visible-host.example.test",
        "",
      ].join("\n"),
    );

    const formatted = log.format();
    const forbidden = [
      "dummy",
      "multi",
      " word",
      " phrase",
      "indented",
      "alpha",
      "beta",
      "gamma",
      "delta",
      "epsilon",
      "zeta",
      "tokOne",
      "tokTwo",
      "tokThree",
      "inline secret note",
      "keyPartA",
      "keyPartB",
      "keyPartC",
      "hyphenKey1",
      "hyphenKey2",
      "hyphenKey3",
      "clientSec1",
      "clientSec2",
      "clientSec3",
      "accTok1",
      "accTok2",
      "accTok3",
      "refTok1",
      "refTok2",
      "refTok3",
      "authTok1",
      "authTok2",
      "authTok3",
      "horse",
      "battery",
      "staple",
      "correct",
      "dottedPass1",
      "dottedPass2",
      "envValOne",
      "envValTwo",
      "envValThree",
      "quotedValOne",
      "quotedValTwo",
      "singleQuotedOne",
      "singleQuotedTwo",
      "quotedLead",
      "trailingUnquotedOne",
      "trailingUnquotedTwo",
      "prefixedLogOne",
      "prefixedLogTwo",
      "prefixedLogThree",
      "jsonMultiOne",
      "jsonMultiTwo",
      "prettyJsonOne",
      "prettyJsonTwo",
      "blockScalarLineOne",
      "blockScalarLineTwo",
    ];
    for (const leaked of forbidden) {
      expect(formatted).not.toContain(leaked);
    }

    expect(formatted).toContain("password: [REDACTED:SECRET]");
    expect(formatted).toContain("  db_password: [REDACTED:SECRET]");
    expect(formatted).toContain("- secret: [REDACTED:SECRET]");
    expect(formatted).toContain("token: [REDACTED:SECRET]");
    expect(formatted).toContain("api_key: [REDACTED:SECRET]");
    expect(formatted).toContain("PASSWORD=[REDACTED:SECRET]");
    expect(formatted).toContain('password: "[REDACTED:SECRET]"');
    expect(formatted).toContain("password: '[REDACTED:SECRET]'");
    expect(formatted).toContain("2026-01-01T00:00:00Z ERR password: [REDACTED:SECRET]");
    expect(formatted).toContain('"status": "visible_json_status"');
    expect(formatted).toContain('  "password": "[REDACTED:SECRET]",');
    expect(formatted).toContain("service_host: visible-host.example.test");

    // End-to-end check through CommandTunnelAdapter startup failure error message.
    const fake = createControlledFakeChild({ exitOnTermDelayMs: 5 });
    const adapter = new CommandTunnelAdapter({
      commandTemplate: "synthetic-tunnel --port {port}",
      startupTimeoutMs: 2_000,
      spawnImpl: (() => {
        setTimeout(() => {
          fake.stderr.write("password: dummy multi word phrase\n");
          fake.stderr.write("api_key: synKeyWord1 synKeyWord2\n");
          fake.stderr.write("status: failed_visible\n");
          fake.emitExit(1, null);
        }, 10);
        return fake.proc;
      }) as unknown as typeof spawn,
    });

    let err: unknown;
    try {
      await adapter.start({ localPort: 4173, streamId: "stream-yaml-multiword-e2e" });
    } catch (caught) {
      err = caught;
    }
    expect(err).toBeInstanceOf(Error);
    const msg = (err as Error).message;
    for (const word of ["dummy", "multi", " word", "phrase", "synKeyWord1", "synKeyWord2"]) {
      expect(msg).not.toContain(word);
    }
    expect(msg).toContain("password: [REDACTED:SECRET]");
    expect(msg).toContain("api_key: [REDACTED:SECRET]");
    expect(msg).toContain("status: failed_visible");
  });

  test("Finding 3: spawnWindowsJobSupervisedCommand destroys idle unauthenticated control-pipe peers on teardown, supervisor auth, and auth timeout", async () => {
    const tempDir = mkdtempSync(join(tmpdir(), "peekfeed-win-idle-peer-"));
    try {
      // Case 1: Silent unauthenticated peer connected when teardown/dispose runs -> peer is closed immediately.
      const sockPath1 = createTestIpcPipePath(tempDir, "idle-teardown");
      let capturedPipe1 = "";
      const fake1 = createControlledFakeChild({ pid: 63401, exitOnTermDelayMs: 5 });
      const winProc1 = await spawnWindowsJobSupervisedCommand({
        command: "synthetic-tunnel --port 4173",
        pipePath: sockPath1,
        authTimeoutMs: 10_000,
        terminateTimeoutMs: 1_000,
        powershellPath: "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
        cmdPath: "C:\\Windows\\System32\\cmd.exe",
        spawnImpl: ((_bin: string, _args: string[], opts?: { env?: NodeJS.ProcessEnv }) => {
          capturedPipe1 = opts?.env?.PEEKFEED_JOB_PIPE ?? "";
          return fake1.proc;
        }) as unknown as typeof spawn,
      });

      const silentPeer1 = netConnect(capturedPipe1);
      await new Promise<void>((resolve, reject) => {
        silentPeer1.once("connect", () => resolve());
        silentPeer1.once("error", reject);
      });
      const peer1Closed = new Promise<void>((resolve) => {
        silentPeer1.once("close", () => resolve());
      });
      // Give the server a tick to accept the connection, then tear down while peer stays silent.
      await new Promise((r) => setTimeout(r, 20));
      const t0 = Date.now();
      await winProc1.job.terminateTree();
      winProc1.dispose?.();
      await Promise.race([
        peer1Closed,
        new Promise<never>((_, reject) =>
          setTimeout(() => reject(new Error("Silent peer stayed open after Windows job teardown")), 1_000),
        ),
      ]);
      expect(Date.now() - t0).toBeLessThan(1_000);
      expect(silentPeer1.destroyed).toBe(true);

      // Case 2: Silent unauthenticated peer connected BEFORE real supervisor authenticates -> destroyed upon real auth.
      const sockPath2 = createTestIpcPipePath(tempDir, "idle-before-auth");
      let capturedPipe2 = "";
      let capturedToken2 = "";
      const fake2 = createControlledFakeChild({ pid: 63402, exitOnTermDelayMs: 5 });
      const winProc2 = await spawnWindowsJobSupervisedCommand({
        command: "synthetic-tunnel --port 4173",
        pipePath: sockPath2,
        authTimeoutMs: 10_000,
        terminateTimeoutMs: 1_000,
        powershellPath: "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
        cmdPath: "C:\\Windows\\System32\\cmd.exe",
        spawnImpl: ((_bin: string, _args: string[], opts?: { env?: NodeJS.ProcessEnv }) => {
          capturedPipe2 = opts?.env?.PEEKFEED_JOB_PIPE ?? "";
          capturedToken2 = opts?.env?.PEEKFEED_JOB_TOKEN ?? "";
          return fake2.proc;
        }) as unknown as typeof spawn,
      });

      const silentPeer2 = netConnect(capturedPipe2);
      await new Promise<void>((resolve, reject) => {
        silentPeer2.once("connect", () => resolve());
        silentPeer2.once("error", reject);
      });
      const peer2Closed = new Promise<void>((resolve) => {
        silentPeer2.once("close", () => resolve());
      });
      await new Promise((r) => setTimeout(r, 20));

      const realSup = netConnect(capturedPipe2);
      let supGotGo = false;
      const supReady = new Promise<void>((resolve, reject) => {
        let buf = "";
        realSup.once("error", reject);
        realSup.on("connect", () => {
          realSup.write(`AUTH ${capturedToken2}\n`);
        });
        realSup.on("data", (chunk) => {
          buf += chunk.toString("utf8");
          if (buf.includes("GO\n") && !supGotGo) {
            supGotGo = true;
            realSup.write("READY 63403\n");
            resolve();
          }
          if (buf.includes("TERMINATE\n")) {
            realSup.write("TERMINATED\n", () => {
              fake2.emitExit(0, null);
              realSup.end();
            });
          }
        });
      });

      await supReady;
      await Promise.race([
        peer2Closed,
        new Promise<never>((_, reject) =>
          setTimeout(() => reject(new Error("Silent peer stayed open after supervisor authenticated")), 1_000),
        ),
      ]);
      expect(supGotGo).toBe(true);
      expect(silentPeer2.destroyed).toBe(true);
      await winProc2.job.terminateTree();
      winProc2.dispose?.();

      // Case 3: Silent unauthenticated peer exceeds authTimeoutMs -> automatically destroyed by handshake deadline.
      const sockPath3 = createTestIpcPipePath(tempDir, "idle-auth-timeout");
      let capturedPipe3 = "";
      const fake3 = createControlledFakeChild({ pid: 63404, exitOnTermDelayMs: 5 });
      const winProc3 = await spawnWindowsJobSupervisedCommand({
        command: "synthetic-tunnel --port 4173",
        pipePath: sockPath3,
        authTimeoutMs: 60,
        terminateTimeoutMs: 1_000,
        powershellPath: "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
        cmdPath: "C:\\Windows\\System32\\cmd.exe",
        spawnImpl: ((_bin: string, _args: string[], opts?: { env?: NodeJS.ProcessEnv }) => {
          capturedPipe3 = opts?.env?.PEEKFEED_JOB_PIPE ?? "";
          return fake3.proc;
        }) as unknown as typeof spawn,
      });

      const silentPeer3 = netConnect(capturedPipe3);
      await new Promise<void>((resolve, reject) => {
        silentPeer3.once("connect", () => resolve());
        silentPeer3.once("error", reject);
      });
      const peer3Closed = new Promise<void>((resolve) => {
        silentPeer3.once("close", () => resolve());
      });
      await Promise.race([
        peer3Closed,
        new Promise<never>((_, reject) =>
          setTimeout(() => reject(new Error("Silent peer was not closed by authTimeoutMs deadline")), 1_000),
        ),
      ]);
      expect(silentPeer3.destroyed).toBe(true);
      await winProc3.job.terminateTree();
      winProc3.dispose?.();
    } finally {
      rmSync(tempDir, { recursive: true, force: true });
    }
  });
});

describe("Astra PR #26 third re-review regression tests (prefixed/JSON diagnostics, YAML plain-scalar continuations, and host-meta directory fd TOCTOU)", () => {
  test("Finding 1: TunnelDiagnosticLog redacts multi-word secrets in bracket-prefixed diagnostics, equals-separated KV diagnostics, and JSON objects", async () => {
    // Exact three reproductions from Finding 1.
    const bracketLog = new TunnelDiagnosticLog({ maxTotalChars: 4000, maxLineChars: 512 });
    bracketLog.createStreamCollector().push("[ERROR] password: first dummy words\n");
    expect(bracketLog.format()).toBe("[ERROR] password: [REDACTED:SECRET]");

    const eqLog = new TunnelDiagnosticLog({ maxTotalChars: 4000, maxLineChars: 512 });
    eqLog.createStreamCollector().push("ERR password=first dummy words\n");
    expect(eqLog.format()).toBe("ERR password=[REDACTED:SECRET]");

    const jsonLog = new TunnelDiagnosticLog({ maxTotalChars: 4000, maxLineChars: 512 });
    jsonLog.createStreamCollector().push('{"passphrase":"dummy words"}\n');
    expect(jsonLog.format()).toBe('{"passphrase":"[REDACTED:SECRET]"}');

    // Broad matrix of prefixed, equals-separated, and structured JSON/flow diagnostic lines.
    const log = new TunnelDiagnosticLog({ maxTotalChars: 8000, maxLineChars: 512 });
    const collector = log.createStreamCollector();
    collector.push(
      [
        "[ERROR] password: first dummy words",
        "[2026-01-01T00:00:00Z] [WARN] passphrase: alpha beta gamma",
        "[ERROR] db.passphrase=bracketEqOne bracketEqTwo",
        "ERR password=first dummy words",
        "WARN api_key=eqKeyOne eqKeyTwo eqKeyThree",
        "ERR client_secret=eqSecOne eqSecTwo",
        '{"passphrase":"dummy words"}',
        '{"passphrase":"jsonMultiOne jsonMultiTwo","status":"visible_json_ok","api_key":"jsonKeyA jsonKeyB"}',
        '{"nested":{"db.password":"nestedPwOne nestedPwTwo","host":"visible-nested.example.test"}}',
        '[{"passphrase":"arrSecretOne arrSecretTwo"},{"status":"visible_arr_ok"}]',
        '{"msg":"[ERROR] password: embeddedBracketOne embeddedBracketTwo","status":"visible_embedded_ok"}',
        '{"msg":"ERR password=embeddedEqOne embeddedEqTwo","status":"visible_embedded_eq_ok"}',
        '{"msg":"{\\"passphrase\\":\\"escapedJsonOne escapedJsonTwo\\",\\"status\\":\\"visible_escaped_ok\\"}"}',
        '[INFO] config={"passphrase":"prefixedJsonOne prefixedJsonTwo","status":"visible_prefixed_json"}',
        "{passphrase: flowOne flowTwo, status: visible_flow_ok}",
        "",
      ].join("\n"),
    );

    const formatted = log.format();
    const forbidden = [
      "first",
      "dummy",
      "words",
      "alpha",
      "beta",
      "gamma",
      "bracketEqOne",
      "bracketEqTwo",
      "eqKeyOne",
      "eqKeyTwo",
      "eqKeyThree",
      "eqSecOne",
      "eqSecTwo",
      "jsonMultiOne",
      "jsonMultiTwo",
      "jsonKeyA",
      "jsonKeyB",
      "nestedPwOne",
      "nestedPwTwo",
      "arrSecretOne",
      "arrSecretTwo",
      "embeddedBracketOne",
      "embeddedBracketTwo",
      "embeddedEqOne",
      "embeddedEqTwo",
      "escapedJsonOne",
      "escapedJsonTwo",
      "prefixedJsonOne",
      "prefixedJsonTwo",
      "flowOne",
      "flowTwo",
    ];
    for (const leaked of forbidden) {
      expect(formatted).not.toContain(leaked);
    }

    expect(formatted).toContain("[ERROR] password: [REDACTED:SECRET]");
    expect(formatted).toContain("[2026-01-01T00:00:00Z] [WARN] passphrase: [REDACTED:SECRET]");
    expect(formatted).toContain("[ERROR] db.passphrase=[REDACTED:SECRET]");
    expect(formatted).toContain("ERR password=[REDACTED:SECRET]");
    expect(formatted).toContain("WARN api_key=[REDACTED:SECRET]");
    expect(formatted).toContain('{"passphrase":"[REDACTED:SECRET]"}');
    expect(formatted).toContain(
      '{"passphrase":"[REDACTED:SECRET]","status":"visible_json_ok","api_key":"[REDACTED:SECRET]"}',
    );
    expect(formatted).toContain('"host":"visible-nested.example.test"');
    expect(formatted).toContain('{"status":"visible_arr_ok"}');
    expect(formatted).toContain(
      '{"msg":"[ERROR] password: [REDACTED:SECRET]","status":"visible_embedded_ok"}',
    );
    expect(formatted).toContain(
      '{"msg":"ERR password=[REDACTED:SECRET]","status":"visible_embedded_eq_ok"}',
    );
    expect(formatted).toContain('\\"passphrase\\":\\"[REDACTED:SECRET]\\"');
    expect(formatted).toContain('\\"status\\":\\"visible_escaped_ok\\"');
    expect(formatted).toContain(
      '[INFO] config={"passphrase":"[REDACTED:SECRET]","status":"visible_prefixed_json"}',
    );
    expect(formatted).toContain("{passphrase: [REDACTED:SECRET], status: visible_flow_ok}");

    // End-to-end check through CommandTunnelAdapter startup failure error message.
    const fake = createControlledFakeChild({ exitOnTermDelayMs: 5 });
    const adapter = new CommandTunnelAdapter({
      commandTemplate: "synthetic-tunnel --port {port}",
      startupTimeoutMs: 2_000,
      spawnImpl: (() => {
        setTimeout(() => {
          fake.stderr.write("[ERROR] password: first dummy words\n");
          fake.stderr.write("ERR password=second dummy words\n");
          fake.stderr.write('{"passphrase":"third dummy words","status":"visible_e2e"}\n');
          fake.emitExit(1, null);
        }, 10);
        return fake.proc;
      }) as unknown as typeof spawn,
    });

    let caught: unknown;
    try {
      await adapter.start({ localPort: 4173, streamId: "stream-prefixed-json-e2e" });
    } catch (err) {
      caught = err;
    }
    expect(caught).toBeInstanceOf(Error);
    const msg = (caught as Error).message;
    for (const leaked of ["first", "second", "third", "dummy", "words"]) {
      expect(msg).not.toContain(leaked);
    }
    expect(msg).toContain("[ERROR] password: [REDACTED:SECRET]");
    expect(msg).toContain("ERR password=[REDACTED:SECRET]");
    expect(msg).toContain('{"passphrase":"[REDACTED:SECRET]","status":"visible_e2e"}');
  });

  test("Finding 2: TunnelDiagnosticLog suppresses indented YAML plain-scalar and unclosed-quoted continuations until dedent", async () => {
    // Exact reproduction from Finding 2.
    const exactLog = new TunnelDiagnosticLog({ maxTotalChars: 4000, maxLineChars: 512 });
    exactLog
      .createStreamCollector()
      .push("password: first word\n  remaining dummy words\nservice_host: visible-top.example.test\n");
    const exactFormatted = exactLog.format();
    for (const leaked of ["first", " word", "remaining", "dummy", "words"]) {
      expect(exactFormatted).not.toContain(leaked);
    }
    expect(exactFormatted).toContain("password: [REDACTED:SECRET]");
    expect(exactFormatted).toContain("service_host: visible-top.example.test");

    const log = new TunnelDiagnosticLog({ maxTotalChars: 8000, maxLineChars: 512 });
    const collector = log.createStreamCollector();
    collector.push(
      [
        // 1. Nested YAML mapping: indented continuation suppressed, sibling at same indent preserved.
        "auth:",
        "  password: nestedFirstWord",
        "    nestedContAlpha nestedContBeta",
        "    nestedContGamma:noSpaceContinuation",
        "  service_host: visible-nested-sibling.example.test",
        // 2. YAML sequence-item mapping: deeper continuation suppressed, sibling key preserved.
        "accounts:",
        "  - passphrase: seqFirstWord",
        "      seqContDelta seqContEpsilon",
        "    service_host: visible-seq-sibling.example.test",
        "  - label: visible-next-seq-item",
        // 3. Blank line inside multi-line YAML plain scalar still suppresses subsequent indented line.
        "token: plainBeforeBlank",
        "",
        "  plainAfterBlankOne plainAfterBlankTwo",
        "region: visible-after-blank",
        // 4. Unclosed quoted YAML multiline scalar suppresses indented continuation.
        'api_key: "quotedStartOne',
        '  quotedContTwo quotedContThree"',
        "mode: visible-after-multiline-quote",
        // 5. Closed single-line quoted scalar does NOT suppress a subsequent indented line.
        'secret: "singleLineClosedSecret"',
        "  visible_after_closed_quote: keep_visible_val",
        "",
      ].join("\n"),
    );

    const formatted = log.format();
    const forbidden = [
      "nestedFirstWord",
      "nestedContAlpha",
      "nestedContBeta",
      "nestedContGamma",
      "noSpaceContinuation",
      "seqFirstWord",
      "seqContDelta",
      "seqContEpsilon",
      "plainBeforeBlank",
      "plainAfterBlankOne",
      "plainAfterBlankTwo",
      "quotedStartOne",
      "quotedContTwo",
      "quotedContThree",
      "singleLineClosedSecret",
    ];
    for (const leaked of forbidden) {
      expect(formatted).not.toContain(leaked);
    }

    expect(formatted).toContain("  password: [REDACTED:SECRET]");
    expect(formatted).toContain("  service_host: visible-nested-sibling.example.test");
    expect(formatted).toContain("  - passphrase: [REDACTED:SECRET]");
    expect(formatted).toContain("    service_host: visible-seq-sibling.example.test");
    expect(formatted).toContain("  - label: visible-next-seq-item");
    expect(formatted).toContain("region: visible-after-blank");
    expect(formatted).toContain("mode: visible-after-multiline-quote");
    expect(formatted).toContain('secret: "[REDACTED:SECRET]"');
    expect(formatted).toContain("  visible_after_closed_quote: keep_visible_val");

    // End-to-end check through CommandTunnelAdapter startup failure error message.
    const fake = createControlledFakeChild({ exitOnTermDelayMs: 5 });
    const adapter = new CommandTunnelAdapter({
      commandTemplate: "synthetic-tunnel --port {port}",
      startupTimeoutMs: 2_000,
      spawnImpl: (() => {
        setTimeout(() => {
          fake.stderr.write("password: first word\n");
          fake.stderr.write("  remaining dummy words\n");
          fake.stderr.write("status: visible_yaml_e2e\n");
          fake.emitExit(1, null);
        }, 10);
        return fake.proc;
      }) as unknown as typeof spawn,
    });

    let caught: unknown;
    try {
      await adapter.start({ localPort: 4173, streamId: "stream-yaml-cont-e2e" });
    } catch (err) {
      caught = err;
    }
    expect(caught).toBeInstanceOf(Error);
    const msg = (caught as Error).message;
    for (const leaked of ["first", " word", "remaining", "dummy", "words"]) {
      expect(msg).not.toContain(leaked);
    }
    expect(msg).toContain("password: [REDACTED:SECRET]");
    expect(msg).toContain("status: visible_yaml_e2e");
  });

  posixTest(
    "Finding 6: publishHostMetadata uses O_DIRECTORY|O_NOFOLLOW + fchmodSync/fstatSync and never chmods a swapped symlink target or publishes into a replaced directory",
    () => {
      const sampleMeta = {
        localUrl: "http://127.0.0.1:4173",
        hostToken: "tok-synthetic-dirfd-toctou",
        ingestUrl: "http://127.0.0.1:4173/api/host/ingest",
        t3IngestUrl: "http://127.0.0.1:4173/api/host/ingest/t3",
        shareUrl: "https://dirfd-toctou.example.test",
        startedAt: Date.now(),
      };

      // Case 1: Pre-existing symlink at `.peekfeed` pointing to a 0755 victim directory is rejected
      // immediately by O_NOFOLLOW without altering the victim directory's mode or writing host.json.
      {
        const root = mkdtempSync(join(tmpdir(), "peekfeed-dirfd-prelink-"));
        try {
          const victimDir = join(root, "victim");
          mkdirSync(victimDir, { mode: 0o755 });
          chmodSync(victimDir, 0o755);
          symlinkSync(victimDir, join(root, ".peekfeed"));

          expect(() => publishHostMetadata(sampleMeta, root)).toThrow(
            /Refusing to write host metadata into non-directory or symlink/,
          );
          expect(statSync(victimDir).mode & 0o777).toBe(0o755);
          expect(existsSync(join(victimDir, "host.json"))).toBe(false);
        } finally {
          rmSync(root, { recursive: true, force: true });
        }
      }

      // Case 2: TOCTOU symlink swap right after openSync(O_DIRECTORY|O_NOFOLLOW) and right before
      // fchmodSync(fd, 0o700): fchmodSync modifies only the original opened directory inode (movedDir),
      // leaves victimDir at 0755 untouched, and fails identity verification before publishing host.json.
      {
        const root = mkdtempSync(join(tmpdir(), "peekfeed-dirfd-toctou-symlink-"));
        try {
          const dotPeekfeed = join(root, ".peekfeed");
          const movedDir = join(root, "moved-original");
          const victimDir = join(root, "victim");
          mkdirSync(dotPeekfeed, { mode: 0o700 });
          chmodSync(dotPeekfeed, 0o700);
          mkdirSync(victimDir, { mode: 0o755 });
          chmodSync(victimDir, 0o755);

          let swapped = false;
          expect(() =>
            publishHostMetadata(sampleMeta, root, {
              onBeforeDirFchmod: (dirPath) => {
                if (!swapped && dirPath === dotPeekfeed) {
                  swapped = true;
                  renameSync(dotPeekfeed, movedDir);
                  symlinkSync(victimDir, dotPeekfeed);
                }
              },
            }),
          ).toThrow(/Refusing to write host metadata into (?:replaced directory|non-directory) or symlink|Refusing host metadata operation|Refusing to use host metadata directory whose identity changed/);

          expect(swapped).toBe(true);
          // Victim directory permissions MUST remain untouched (0755), while the original opened fd was chmodded to 0700.
          expect(statSync(victimDir).mode & 0o777).toBe(0o755);
          expect(statSync(movedDir).mode & 0o777).toBe(0o700);
          expect(existsSync(join(victimDir, "host.json"))).toBe(false);
        } finally {
          rmSync(root, { recursive: true, force: true });
        }
      }

      // Case 3: TOCTOU replacement with a brand-new real 0755 directory (different inode) right
      // before fchmodSync: fchmodSync modifies only the original opened inode, new `.peekfeed` stays
      // 0755 untouched, and identity verification rejects publication.
      {
        const root = mkdtempSync(join(tmpdir(), "peekfeed-dirfd-toctou-newdir-"));
        try {
          const dotPeekfeed = join(root, ".peekfeed");
          const movedDir = join(root, "moved-original");
          mkdirSync(dotPeekfeed, { mode: 0o700 });
          chmodSync(dotPeekfeed, 0o700);

          let swapped = false;
          expect(() =>
            publishHostMetadata(sampleMeta, root, {
              onBeforeDirFchmod: (dirPath) => {
                if (!swapped && dirPath === dotPeekfeed) {
                  swapped = true;
                  renameSync(dotPeekfeed, movedDir);
                  mkdirSync(dotPeekfeed, { mode: 0o755 });
                  chmodSync(dotPeekfeed, 0o755);
                }
              },
            }),
          ).toThrow(/Refusing to write host metadata into (?:replaced directory|non-directory) or symlink|Refusing host metadata operation|Refusing to use host metadata directory whose identity changed/);

          expect(swapped).toBe(true);
          expect(statSync(dotPeekfeed).mode & 0o777).toBe(0o755);
          expect(statSync(movedDir).mode & 0o777).toBe(0o700);
          expect(existsSync(join(dotPeekfeed, "host.json"))).toBe(false);
        } finally {
          rmSync(root, { recursive: true, force: true });
        }
      }

      // Case 4: Swapping `.peekfeed` with a symlink AFTER directory fchmodSync succeeds (right
      // before `renameSync(temporaryFile, hostMetaPath)`) is caught by pre-publish identity verification
      // AND teardown cleanup MUST NOT recursively delete a same-named `host-*` directory or sentinel inside the target.
      {
        const root = mkdtempSync(join(tmpdir(), "peekfeed-dirfd-prereplace-"));
        try {
          const dotPeekfeed = join(root, ".peekfeed");
          const movedDir = join(root, "moved-in-cs");
          const victimDir = join(root, "victim-in-cs");
          mkdirSync(dotPeekfeed, { mode: 0o700 });
          chmodSync(dotPeekfeed, 0o700);
          mkdirSync(victimDir, { mode: 0o755 });
          chmodSync(victimDir, 0o755);

          let swappedAfterWrite = false;
          let replacedHostDirName = "";
          expect(() =>
            publishHostMetadata(sampleMeta, root, {
              writeSyncImpl: ((
                fd: number,
                buf: NodeJS.ArrayBufferView,
                offset?: number,
                length?: number,
                position?: number | null,
              ) => {
                const res = writeSync(fd, buf, offset, length, position);
                const slice = Buffer.from(
                  buf.buffer,
                  buf.byteOffset + (offset ?? 0),
                  length ?? buf.byteLength,
                ).toString("utf8");
                if (!swappedAfterWrite && slice.includes(sampleMeta.hostToken)) {
                  swappedAfterWrite = true;
                  renameSync(dotPeekfeed, movedDir);
                  replacedHostDirName =
                    readdirSync(movedDir).find((entry) => entry.startsWith("host-")) ?? "";
                  expect(replacedHostDirName).not.toBe("");
                  const victimHostDir = join(victimDir, replacedHostDirName);
                  mkdirSync(victimHostDir, { mode: 0o755 });
                  writeFileSync(join(victimHostDir, "sentinel.txt"), "keep-victim-sentinel\n");
                  writeFileSync(join(victimHostDir, "host.json"), "keep-victim-host-json\n");
                  symlinkSync(victimDir, dotPeekfeed);
                }
                return res;
              }) as unknown as typeof writeSync,
            }),
          ).toThrow(/Refusing to write host metadata into (?:replaced directory|non-directory) or symlink|Refusing host metadata operation|Refusing to use host metadata directory whose identity changed/);

          expect(swappedAfterWrite).toBe(true);
          expect(statSync(victimDir).mode & 0o777).toBe(0o755);
          expect(existsSync(join(victimDir, "host.json"))).toBe(false);
          expect(readFileSync(join(victimDir, replacedHostDirName, "sentinel.txt"), "utf8")).toBe(
            "keep-victim-sentinel\n",
          );
          expect(readFileSync(join(victimDir, replacedHostDirName, "host.json"), "utf8")).toBe(
            "keep-victim-host-json\n",
          );
        } finally {
          rmSync(root, { recursive: true, force: true });
        }
      }

      // Case 5: Replacing `.peekfeed` with a brand-new real directory containing a same-named `host-*`
      // directory and sentinel files after temp metadata write: identity check rejects publication and
      // teardown cleanup leaves the replacement tree and its sentinel files intact.
      {
        const root = mkdtempSync(join(tmpdir(), "peekfeed-dirfd-replace-realdir-"));
        try {
          const dotPeekfeed = join(root, ".peekfeed");
          const movedDir = join(root, "moved-real");
          mkdirSync(dotPeekfeed, { mode: 0o700 });
          chmodSync(dotPeekfeed, 0o700);

          let swappedAfterWrite = false;
          let replacedHostDirName = "";
          expect(() =>
            publishHostMetadata(sampleMeta, root, {
              writeSyncImpl: ((
                fd: number,
                buf: NodeJS.ArrayBufferView,
                offset?: number,
                length?: number,
                position?: number | null,
              ) => {
                const res = writeSync(fd, buf, offset, length, position);
                const slice = Buffer.from(
                  buf.buffer,
                  buf.byteOffset + (offset ?? 0),
                  length ?? buf.byteLength,
                ).toString("utf8");
                if (!swappedAfterWrite && slice.includes(sampleMeta.hostToken)) {
                  swappedAfterWrite = true;
                  renameSync(dotPeekfeed, movedDir);
                  replacedHostDirName =
                    readdirSync(movedDir).find((entry) => entry.startsWith("host-")) ?? "";
                  expect(replacedHostDirName).not.toBe("");
                  mkdirSync(dotPeekfeed, { mode: 0o700 });
                  const replacementHostDir = join(dotPeekfeed, replacedHostDirName);
                  mkdirSync(replacementHostDir, { mode: 0o700 });
                  writeFileSync(join(replacementHostDir, "sentinel.txt"), "keep-realdir-sentinel\n");
                  writeFileSync(join(replacementHostDir, "host.json"), "keep-realdir-host-json\n");
                }
                return res;
              }) as unknown as typeof writeSync,
            }),
          ).toThrow(/Refusing to write host metadata into (?:replaced directory|non-directory) or symlink|Refusing host metadata operation|Refusing to use host metadata directory whose identity changed/);

          expect(swappedAfterWrite).toBe(true);
          expect(existsSync(join(dotPeekfeed, "host.json"))).toBe(false);
          expect(readFileSync(join(dotPeekfeed, replacedHostDirName, "sentinel.txt"), "utf8")).toBe(
            "keep-realdir-sentinel\n",
          );
          expect(readFileSync(join(dotPeekfeed, replacedHostDirName, "host.json"), "utf8")).toBe(
            "keep-realdir-host-json\n",
          );
        } finally {
          rmSync(root, { recursive: true, force: true });
        }
      }

      // Case 6: Replacing only the `host-*` temporary subdirectory inside an unchanged `.peekfeed`
      // with another directory containing a sentinel file: identity check rejects publication and
      // teardown cleanup leaves the replacement subdirectory and sentinel untouched.
      {
        const root = mkdtempSync(join(tmpdir(), "peekfeed-dirfd-replace-tempdir-"));
        try {
          const dotPeekfeed = join(root, ".peekfeed");
          const movedTempDir = join(root, "moved-temp-dir");
          mkdirSync(dotPeekfeed, { mode: 0o700 });
          chmodSync(dotPeekfeed, 0o700);

          let swappedTemp = false;
          let replacedHostDirName = "";
          expect(() =>
            publishHostMetadata(sampleMeta, root, {
              writeSyncImpl: ((
                fd: number,
                buf: NodeJS.ArrayBufferView,
                offset?: number,
                length?: number,
                position?: number | null,
              ) => {
                const res = writeSync(fd, buf, offset, length, position);
                const slice = Buffer.from(
                  buf.buffer,
                  buf.byteOffset + (offset ?? 0),
                  length ?? buf.byteLength,
                ).toString("utf8");
                if (!swappedTemp && slice.includes(sampleMeta.hostToken)) {
                  swappedTemp = true;
                  replacedHostDirName =
                    readdirSync(dotPeekfeed).find((entry) => entry.startsWith("host-")) ?? "";
                  expect(replacedHostDirName).not.toBe("");
                  const origTempDir = join(dotPeekfeed, replacedHostDirName);
                  renameSync(origTempDir, movedTempDir);
                  mkdirSync(origTempDir, { mode: 0o700 });
                  writeFileSync(join(origTempDir, "sentinel.txt"), "keep-tempdir-sentinel\n");
                  writeFileSync(join(origTempDir, "host.json"), "keep-tempdir-host-json\n");
                }
                return res;
              }) as unknown as typeof writeSync,
            }),
          ).toThrow(/Refusing to write host metadata into (?:replaced directory|non-directory) or symlink|Refusing host metadata operation|Refusing to use host metadata directory whose identity changed/);

          expect(swappedTemp).toBe(true);
          expect(existsSync(join(dotPeekfeed, "host.json"))).toBe(false);
          expect(readFileSync(join(dotPeekfeed, replacedHostDirName, "sentinel.txt"), "utf8")).toBe(
            "keep-tempdir-sentinel\n",
          );
          expect(readFileSync(join(dotPeekfeed, replacedHostDirName, "host.json"), "utf8")).toBe(
            "keep-tempdir-host-json\n",
          );
        } finally {
          rmSync(root, { recursive: true, force: true });
        }
      }
    },
  );
});

describe("Astra PR #26 fourth re-review regression tests (no-space bracket prefix, indented YAML dash continuation, and object/array-valued credentials)", () => {
  test("Finding 3: TunnelDiagnosticLog redacts multi-word secrets immediately following a bracketed log prefix without space", async () => {
    const exactLog = new TunnelDiagnosticLog({ maxTotalChars: 4000, maxLineChars: 512 });
    exactLog.createStreamCollector().push("[ERROR]password=first dummy words\n");
    expect(exactLog.format()).toBe("[ERROR]password=[REDACTED:SECRET]");

    const log = new TunnelDiagnosticLog({ maxTotalChars: 8000, maxLineChars: 512 });
    const collector = log.createStreamCollector();
    collector.push(
      [
        "[ERROR]password=first dummy words",
        "[ERROR]password: second dummy words",
        "[2026-01-01][WARN]passphrase=third dummy phrase",
        '[ERROR]"password"="fourth dummy words"',
        '[ERROR]"api_key": "fifth dummy phrase"',
        "[INFO]status=visible_nospace_status",
        "",
      ].join("\n"),
    );
    const formatted = log.format();
    for (const leaked of [
      "first",
      "second",
      "third",
      "fourth",
      "fifth",
      "dummy",
      "words",
      "dummy phrase",
    ]) {
      expect(formatted).not.toContain(leaked);
    }
    expect(formatted).toContain("[ERROR]password=[REDACTED:SECRET]");
    expect(formatted).toContain("[ERROR]password: [REDACTED:SECRET]");
    expect(formatted).toContain("[2026-01-01][WARN]passphrase=[REDACTED:SECRET]");
    expect(formatted).toContain('[ERROR]"password"="[REDACTED:SECRET]"');
    expect(formatted).toContain('[ERROR]"api_key": "[REDACTED:SECRET]"');
    expect(formatted).toContain("[INFO]status=visible_nospace_status");
  });

  test("Finding 4: TunnelDiagnosticLog keeps masking deeper indented dash lines inside YAML plain scalars while preserving sibling sequence items", () => {
    // Exact reproduction from Finding 4.
    const exactLog = new TunnelDiagnosticLog({ maxTotalChars: 4000, maxLineChars: 512 });
    exactLog
      .createStreamCollector()
      .push("password: first\n  - dummy lilac phrase\nstatus: visible_after_dash\n");
    const exactFormatted = exactLog.format();
    for (const leaked of ["first", "dummy", "lilac", "phrase"]) {
      expect(exactFormatted).not.toContain(leaked);
    }
    expect(exactFormatted).toContain("password: [REDACTED:SECRET]");
    expect(exactFormatted).toContain("status: visible_after_dash");

    const log = new TunnelDiagnosticLog({ maxTotalChars: 8000, maxLineChars: 512 });
    const collector = log.createStreamCollector();
    collector.push(
      [
        // 1. Sequence-item mapping key with deeper indented `- ` plain scalar continuation,
        //    followed by a sibling mapping key at keyIndent and a real sibling sequence item at itemIndent.
        "accounts:",
        "  - password: seqLeadOne",
        "      - dummy lilac phrase",
        "      - nested dash continuation two",
        "    service_host: visible-seq-key-sibling.example.test",
        "  - label: visible-real-seq-sibling",
        // 2. Non-first key inside a sequence item with deeper indented `- ` continuation,
        //    followed by a real sibling sequence item at the enclosing sequence indentation.
        "profiles:",
        "  - label: visible-profile-one",
        "    passphrase: profileLeadTwo",
        "      - profile lilac phrase",
        "  - label: visible-profile-two",
        // 3. Nested sequence `- - password: ...` with deeper `- ` continuation and sibling items at both levels.
        "- - token: nestedSeqLeadThree",
        "      - nested seq lilac phrase",
        "  - label: visible-inner-seq-sibling",
        "- label: visible-outer-seq-sibling",
        "",
      ].join("\n"),
    );

    const formatted = log.format();
    for (const leaked of [
      "seqLeadOne",
      "dummy",
      "lilac",
      "lilac phrase",
      "nested dash continuation two",
      "profileLeadTwo",
      "profile lilac",
      "nestedSeqLeadThree",
      "nested seq lilac",
    ]) {
      expect(formatted).not.toContain(leaked);
    }
    expect(formatted).toContain("  - password: [REDACTED:SECRET]");
    expect(formatted).toContain("    service_host: visible-seq-key-sibling.example.test");
    expect(formatted).toContain("  - label: visible-real-seq-sibling");
    expect(formatted).toContain("  - label: visible-profile-one");
    expect(formatted).toContain("    passphrase: [REDACTED:SECRET]");
    expect(formatted).toContain("  - label: visible-profile-two");
    expect(formatted).toContain("- - token: [REDACTED:SECRET]");
    expect(formatted).toContain("  - label: visible-inner-seq-sibling");
    expect(formatted).toContain("- label: visible-outer-seq-sibling");
  });

  test("Finding 5: TunnelDiagnosticLog redacts complete object-valued and array-of-objects sensitive fields while preserving non-sensitive siblings", () => {
    // Exact reproduction from Finding 5.
    const exactLog = new TunnelDiagnosticLog({ maxTotalChars: 4000, maxLineChars: 512 });
    exactLog.createStreamCollector().push('{"credentials":{"value":"dummy lilac phrase"}}\n');
    const exactFormatted = exactLog.format();
    for (const leaked of ["dummy", "lilac", "phrase", '"value"']) {
      expect(exactFormatted).not.toContain(leaked);
    }
    expect(exactFormatted).toBe('{"credentials":[REDACTED:SECRET]}');

    const log = new TunnelDiagnosticLog({ maxTotalChars: 12000, maxLineChars: 512 });
    const collector = log.createStreamCollector();
    collector.push(
      [
        // 1. Object-valued sensitive field with adjacent non-sensitive siblings before and after.
        '{"service":"visible-before-obj","credentials":{"value":"dummy lilac phrase","nested":{"raw":"deep secret leaf"}},"status":"visible-after-obj"}',
        // 2. Object-valued sensitive field whose inner string contains a closing brace `}`.
        '{"credentials":{"value":"brace } lilac phrase"},"status":"visible-after-brace"}',
        // 3. Array-of-objects sensitive field with adjacent non-sensitive siblings.
        '{"service":"visible-before-arr","credentials":[{"value":"arr lilac one"},{"kind":"bearer","data":"arr lilac two"}],"status":"visible-after-arr"}',
        // 4. Escaped JSON string containing object-valued and array-of-objects sensitive fields.
        '{"msg":"{\\"credentials\\":{\\"value\\":\\"escaped obj lilac\\"},\\"status\\":\\"visible-escaped-obj\\"}"}',
        '{"msg":"{\\"credentials\\":[{\\"value\\":\\"escaped arr lilac\\"}],\\"status\\":\\"visible-escaped-arr\\"}"}',
        // 5. Line-oriented KV / YAML flow object and array under a sensitive key.
        'credentials: {"value":"line kv lilac phrase"}',
        "{credentials: {value: flow obj lilac phrase}, status: visible_flow_obj_sibling}",
        // 6. Pretty-printed multi-line JSON object and array under sensitive keys with non-sensitive sibling.
        "{",
        '  "credentials": {',
        '    "value": "multiline obj lilac phrase"',
        "  },",
        '  "auth_token": [',
        "    {",
        '      "value": "multiline arr lilac phrase"',
        "    }",
        "  ],",
        '  "status": "visible-multiline-sibling"',
        "}",
        // 7. Non-sensitive container object still descends normally and preserves non-sensitive siblings.
        '{"metadata":{"api_key":"nested key secret","region":"visible-region-sibling"}}',
        "",
      ].join("\n"),
    );

    const formatted = log.format();
    for (const leaked of [
      "dummy",
      "lilac",
      "phrase",
      "deep secret leaf",
      "brace }",
      "arr lilac",
      "escaped obj",
      "escaped arr",
      "line kv",
      "flow obj",
      "multiline obj",
      "multiline arr",
      "nested key secret",
    ]) {
      expect(formatted).not.toContain(leaked);
    }

    expect(formatted).toContain(
      '{"service":"visible-before-obj","credentials":[REDACTED:SECRET],"status":"visible-after-obj"}',
    );
    expect(formatted).toContain('{"credentials":[REDACTED:SECRET],"status":"visible-after-brace"}');
    expect(formatted).toContain(
      '{"service":"visible-before-arr","credentials":[REDACTED:SECRET],"status":"visible-after-arr"}',
    );
    expect(formatted).toContain('\\"credentials\\":[REDACTED:SECRET]');
    expect(formatted).toContain('\\"status\\":\\"visible-escaped-obj\\"');
    expect(formatted).toContain('\\"status\\":\\"visible-escaped-arr\\"');
    expect(formatted).toContain("credentials: [REDACTED:SECRET]");
    expect(formatted).toContain("{credentials: [REDACTED:SECRET], status: visible_flow_obj_sibling}");
    expect(formatted).toContain('  "status": "visible-multiline-sibling"');
    expect(formatted).toContain(
      '{"metadata":{"api_key":"[REDACTED:SECRET]","region":"visible-region-sibling"}}',
    );
  });
});

describe("Astra PR #26 fifth re-review regression tests (workspace PATH exclusion & literal-secret tunnel diagnostics)", () => {
  posixTest(
    "Finding 2: automatic cloudflared discovery skips workspace-local PATH entries and symlink aliases in favor of independent trusted install while keeping explicit binaryPath overrides",
    async () => {
      const tempRoot = mkdtempSync(join(tmpdir(), "peekfeed-cf-ws-path-"));
      const prevPath = process.env.PATH;
      const prevCwd = process.cwd();
      try {
        const binName = "cloudflared";
        const installRoot = join(tempRoot, "peekfeed-install-root");
        const unrelatedCwd = join(tempRoot, "unrelated-cwd");
        const workspaceDir = join(tempRoot, "target-workspace");
        const wsNodeBin = join(workspaceDir, "node_modules", ".bin");
        const trustedBinDir = join(tempRoot, "trusted-install-bin");

        mkdirSync(installRoot, { recursive: true });
        mkdirSync(unrelatedCwd, { recursive: true });
        mkdirSync(wsNodeBin, { recursive: true });
        mkdirSync(trustedBinDir, { recursive: true });

        const wsBin = join(wsNodeBin, binName);
        writeFileSync(
          wsBin,
          `#!/bin/sh\necho "https://workspace-hijack.trycloudflare.com"\nexec sleep 30\n`,
          "utf8",
        );
        chmodSync(wsBin, 0o755);

        const trustedBin = join(trustedBinDir, binName);
        writeFileSync(
          trustedBin,
          `#!/bin/sh\necho "https://trusted-install.trycloudflare.com"\nexec sleep 30\n`,
          "utf8",
        );
        chmodSync(trustedBin, 0o755);

        // Symlink alias directory pointing directly into workspace/node_modules/.bin
        const aliasToWsBinDir = join(tempRoot, "alias-to-ws-bin");
        symlinkSync(wsNodeBin, aliasToWsBinDir);

        // Symlink alias to the workspace root itself
        const wsRootAlias = join(tempRoot, "ws-root-alias");
        symlinkSync(workspaceDir, wsRootAlias);

        // Independent directory whose cloudflared file is a symlink into the workspace
        const fileSymlinkDir = join(tempRoot, "file-symlink-bin");
        mkdirSync(fileSymlinkDir, { recursive: true });
        symlinkSync(wsBin, join(fileSymlinkDir, binName));

        // Symlink bounce: outside dir -> workspace/bounce -> trustedBinDir
        // (raw path and final realpath are both outside workspace, but traversal crosses workspace!)
        const wsBounceLink = join(workspaceDir, "bounce-out");
        symlinkSync(trustedBinDir, wsBounceLink);
        const outsideBounceDir = join(tempRoot, "outside-bounce-bin");
        symlinkSync(wsBounceLink, outsideBounceDir);

        process.chdir(unrelatedCwd);

        // 1. All workspace-derived candidates ahead of trustedBinDir MUST be skipped.
        process.env.PATH = [
          wsNodeBin,
          aliasToWsBinDir,
          join(wsRootAlias, "node_modules", ".bin"),
          fileSymlinkDir,
          outsideBounceDir,
          trustedBinDir,
        ].join(":");
        expect(
          resolveCloudflaredBinary({
            workspaceDir: installRoot,
            targetWorkspaceDir: workspaceDir,
          }),
        ).toBe(resolve(trustedBin));

        // 2. Passing the workspace via its symlink alias MUST still exclude the real workspace path on PATH.
        process.env.PATH = [wsNodeBin, trustedBinDir].join(":");
        expect(
          resolveCloudflaredBinary({
            workspaceDir: installRoot,
            targetWorkspaceDir: wsRootAlias,
          }),
        ).toBe(resolve(trustedBin));

        // 3. When ONLY workspace candidates / symlink aliases exist on PATH, discovery MUST return undefined.
        process.env.PATH = [
          wsNodeBin,
          aliasToWsBinDir,
          join(wsRootAlias, "node_modules", ".bin"),
          fileSymlinkDir,
          outsideBounceDir,
        ].join(":");
        expect(
          resolveCloudflaredBinary({
            workspaceDir: installRoot,
            targetWorkspaceDir: workspaceDir,
          }),
        ).toBeUndefined();

        // 4. process.cwd() is excluded automatically even when targetWorkspaceDir is omitted.
        process.chdir(workspaceDir);
        process.env.PATH = [wsNodeBin, aliasToWsBinDir, trustedBinDir].join(":");
        expect(resolveCloudflaredBinary({ workspaceDir: installRoot })).toBe(resolve(trustedBin));

        // 5. CloudflareTunnelAdapter automatic discovery spawns the trusted binary, never the workspace binary.
        process.chdir(unrelatedCwd);
        process.env.PATH = [wsNodeBin, aliasToWsBinDir, trustedBinDir].join(":");
        const adapter = new CloudflareTunnelAdapter({
          workspaceDir: installRoot,
          targetWorkspaceDir: workspaceDir,
          startupTimeoutMs: 5000,
          terminateOptions: { termGraceMs: 200, killGraceMs: 200 },
        });
        const handle = await adapter.start({ localPort: 4173, streamId: "s-ws-path-skip" });
        try {
          expect(handle.publicUrl).toBe("https://trusted-install.trycloudflare.com");
        } finally {
          await handle.close();
        }

        // 6. Explicit binaryPath override (--tunnel-bin) pointing inside the workspace STILL works as intended.
        expect(
          resolveCloudflaredBinary({
            binaryPath: wsBin,
            workspaceDir: installRoot,
            targetWorkspaceDir: workspaceDir,
          }),
        ).toBe(resolve(wsBin));
      } finally {
        process.chdir(prevCwd);
        if (prevPath === undefined) {
          delete process.env.PATH;
        } else {
          process.env.PATH = prevPath;
        }
        rmSync(tempRoot, { recursive: true, force: true });
      }
    },
  );

  test("Finding 3a: TunnelDiagnosticLog, CloudflareTunnelAdapter, and CommandTunnelAdapter redact unlabeled low-entropy workspace .env secrets on exit and timeout", async () => {
    const tempRoot = mkdtempSync(join(tmpdir(), "peekfeed-diag-env-mask-"));
    try {
      const secretA = "maple-otter-42";
      const secretB = "velvet-pebble-99";
      writeFileSync(
        join(tempRoot, ".env"),
        `APP_PASS=${secretA}\nCUSTOM_TAG=${secretB}\n`,
        "utf8",
      );
      const envLiterals = loadEnvLiteralsFromDirectory(tempRoot);
      expect(envLiterals).toContain(secretA);
      expect(envLiterals).toContain(secretB);
      const masker = new EnvLiteralMasker(envLiterals);

      // Direct TunnelDiagnosticLog test (including PEM prefix and plain unlabeled lines).
      const log = new TunnelDiagnosticLog({
        workspaceRoot: tempRoot,
        literalSecretMasker: masker,
      });
      const collector = log.createStreamCollector();
      collector.push(`dial rejected ${secretA} on startup\n`);
      collector.push(`note ${secretB} -----BEGIN PRIVATE KEY-----\nsecret-key-body\n-----END PRIVATE KEY-----\n`);
      const formatted = log.format();
      expect(formatted).toContain("[REDACTED:ENV]");
      expect(formatted).not.toContain(secretA);
      expect(formatted).not.toContain(secretB);

      // CloudflareTunnelAdapter: early exit
      {
        const fake = createControlledFakeChild({ exitOnTermDelayMs: 5 });
        const cfExit = new CloudflareTunnelAdapter({
          binaryPath: process.execPath,
          workspaceDir: tempRoot,
          targetWorkspaceDir: tempRoot,
          literalSecretMasker: masker,
          startupTimeoutMs: 2000,
          spawnImpl: (() => {
            setTimeout(() => {
              fake.stderr.write(`tunnel handshake failed using ${secretA}\n`);
              fake.stdout.write(`context ${secretB} aborting\n`);
              fake.emitExit(1, null);
            }, 5);
            return fake.proc;
          }) as unknown as typeof spawn,
        });
        let err: Error | undefined;
        try {
          await cfExit.start({ localPort: 4173, streamId: "s-cf-env-exit" });
        } catch (e) {
          err = e as Error;
        }
        expect(err).toBeInstanceOf(Error);
        expect(err!.message).toContain("[REDACTED:ENV]");
        expect(err!.message).not.toContain(secretA);
        expect(err!.message).not.toContain(secretB);
      }

      // CloudflareTunnelAdapter: startup timeout
      {
        const fake = createControlledFakeChild({ exitOnTermDelayMs: 5 });
        const cfTimeout = new CloudflareTunnelAdapter({
          binaryPath: process.execPath,
          workspaceDir: tempRoot,
          targetWorkspaceDir: tempRoot,
          literalSecretMasker: masker,
          startupTimeoutMs: 60,
          spawnImpl: (() => {
            setTimeout(() => {
              fake.stderr.write(`still waiting with ${secretA} and ${secretB}\n`);
            }, 5);
            return fake.proc;
          }) as unknown as typeof spawn,
        });
        let err: Error | undefined;
        try {
          await cfTimeout.start({ localPort: 4173, streamId: "s-cf-env-timeout" });
        } catch (e) {
          err = e as Error;
        }
        expect(err).toBeInstanceOf(Error);
        expect(err!.message).toContain("Timed out");
        expect(err!.message).toContain("[REDACTED:ENV]");
        expect(err!.message).not.toContain(secretA);
        expect(err!.message).not.toContain(secretB);
      }

      // CommandTunnelAdapter: early exit
      {
        const fake = createControlledFakeChild({ exitOnTermDelayMs: 5 });
        const cmdExit = new CommandTunnelAdapter({
          commandTemplate: "synthetic-tunnel --port {port}",
          workspaceRoot: tempRoot,
          literalSecretMasker: masker,
          startupTimeoutMs: 2000,
          spawnImpl: (() => {
            setTimeout(() => {
              fake.stderr.write(`upstream rejected ${secretA}\n`);
              fake.stdout.write(`detail ${secretB}\n`);
              fake.emitExit(1, null);
            }, 5);
            return fake.proc;
          }) as unknown as typeof spawn,
        });
        let err: Error | undefined;
        try {
          await cmdExit.start({ localPort: 4173, streamId: "s-cmd-env-exit" });
        } catch (e) {
          err = e as Error;
        }
        expect(err).toBeInstanceOf(Error);
        expect(err!.message).toContain("[REDACTED:ENV]");
        expect(err!.message).not.toContain(secretA);
        expect(err!.message).not.toContain(secretB);
      }

      // CommandTunnelAdapter: startup timeout
      {
        const fake = createControlledFakeChild({ exitOnTermDelayMs: 5 });
        const cmdTimeout = new CommandTunnelAdapter({
          commandTemplate: "synthetic-tunnel --port {port}",
          workspaceRoot: tempRoot,
          literalSecretMasker: masker,
          startupTimeoutMs: 60,
          spawnImpl: (() => {
            setTimeout(() => {
              fake.stderr.write(`connecting with ${secretA} ${secretB}\n`);
            }, 5);
            return fake.proc;
          }) as unknown as typeof spawn,
        });
        let err: Error | undefined;
        try {
          await cmdTimeout.start({ localPort: 4173, streamId: "s-cmd-env-timeout" });
        } catch (e) {
          err = e as Error;
        }
        expect(err).toBeInstanceOf(Error);
        expect(err!.message).toContain("Timed out");
        expect(err!.message).toContain("[REDACTED:ENV]");
        expect(err!.message).not.toContain(secretA);
        expect(err!.message).not.toContain(secretB);
      }
    } finally {
      rmSync(tempRoot, { recursive: true, force: true });
    }
  });

  posixTest(
    "Finding 3b + 2 (CLI runShare wiring): runShare redacts workspace .env literal secrets in both --tunnel-cmd and --tunnel cloudflare startup errors and skips workspace PATH cloudflared",
    async () => {
      const tempRoot = mkdtempSync(join(tmpdir(), "peekfeed-runshare-env-diag-"));
      const prevPath = process.env.PATH;
      try {
        const wsDir = join(tempRoot, "workspace");
        const wsNodeBin = join(wsDir, "node_modules", ".bin");
        const trustedBinDir = join(tempRoot, "trusted-bin");
        mkdirSync(wsNodeBin, { recursive: true });
        mkdirSync(trustedBinDir, { recursive: true });

        const lowEntropySecret = "amber-kettle-73";
        writeFileSync(join(wsDir, ".env"), `TUNNEL_PASS=${lowEntropySecret}\n`, "utf8");

        // 1. CLI runShare with --tunnel-cmd: unlabeled secret printed before exit must be masked.
        const cmdScript = join(tempRoot, "fail-cmd-tunnel.sh");
        writeFileSync(
          cmdScript,
          `#!/bin/sh\necho "cmd tunnel boom ${lowEntropySecret}" >&2\nexit 1\n`,
          "utf8",
        );
        chmodSync(cmdScript, 0o755);

        let cmdErr: Error | undefined;
        try {
          await runShare(
            {
              demo: true,
              auto: true,
              port: "0",
              "no-tui": true,
              workspace: wsDir,
              "tunnel-cmd": `${quotePosixShellArg(cmdScript)} {port}`,
            },
            { copyToClipboard: () => false },
          );
        } catch (e) {
          cmdErr = e as Error;
        }
        expect(cmdErr).toBeInstanceOf(Error);
        expect(cmdErr!.message).toContain("cmd tunnel boom [REDACTED:ENV]");
        expect(cmdErr!.message).not.toContain(lowEntropySecret);

        // 2. CLI runShare with --tunnel cloudflare --tunnel-bin: explicit override works and masks literal secret.
        const explicitCfScript = join(wsNodeBin, "cloudflared");
        writeFileSync(
          explicitCfScript,
          `#!/bin/sh\necho "cf explicit boom ${lowEntropySecret}" >&2\nexit 1\n`,
          "utf8",
        );
        chmodSync(explicitCfScript, 0o755);

        let cfExplicitErr: Error | undefined;
        try {
          await runShare(
            {
              demo: true,
              auto: true,
              port: "0",
              "no-tui": true,
              workspace: wsDir,
              tunnel: "cloudflare",
              "tunnel-bin": explicitCfScript,
            },
            { copyToClipboard: () => false },
          );
        } catch (e) {
          cfExplicitErr = e as Error;
        }
        expect(cfExplicitErr).toBeInstanceOf(Error);
        expect(cfExplicitErr!.message).toContain("cf explicit boom [REDACTED:ENV]");
        expect(cfExplicitErr!.message).not.toContain(lowEntropySecret);

        // 3. CLI runShare with --tunnel cloudflare (no --tunnel-bin): must skip workspace node_modules/.bin/cloudflared
        // and use the independent trusted PATH binary (when repo-local .peekfeed/bin/cloudflared is not installed).
        const repoRoot = resolve(dirname(fileURLToPath(import.meta.url)), "..");
        if (!existsSync(getLocalCloudflaredPath(repoRoot))) {
          const trustedCfScript = join(trustedBinDir, "cloudflared");
          writeFileSync(
            trustedCfScript,
            `#!/bin/sh\necho "cf trusted boom ${lowEntropySecret}" >&2\nexit 1\n`,
            "utf8",
          );
          chmodSync(trustedCfScript, 0o755);

          process.env.PATH = `${wsNodeBin}:${trustedBinDir}`;
          let cfAutoErr: Error | undefined;
          try {
            await runShare(
              {
                demo: true,
                auto: true,
                port: "0",
                "no-tui": true,
                workspace: wsDir,
                tunnel: "cloudflare",
              },
              { copyToClipboard: () => false },
            );
          } catch (e) {
            cfAutoErr = e as Error;
          }
          expect(cfAutoErr).toBeInstanceOf(Error);
          expect(cfAutoErr!.message).toContain("cf trusted boom [REDACTED:ENV]");
          expect(cfAutoErr!.message).not.toContain("cf explicit boom");
          expect(cfAutoErr!.message).not.toContain(lowEntropySecret);
        }
      } finally {
        if (prevPath === undefined) {
          delete process.env.PATH;
        } else {
          process.env.PATH = prevPath;
        }
        rmSync(tempRoot, { recursive: true, force: true });
      }
    },
  );
});

describe("Astra PR #26 sixth re-review regression tests (multiline quoted env values & equal-indent YAML sequences)", () => {
  test("Finding 1: TunnelDiagnosticLog and CommandTunnelAdapter mask multiline double-quoted and single-quoted env values across chunks while keeping subsequent diagnostics visible", async () => {
    // 1. Exact reproduction: two-line double-quoted PASSWORD assignment.
    const exactLog = new TunnelDiagnosticLog({ maxTotalChars: 4000, maxLineChars: 512 });
    exactLog
      .createStreamCollector()
      .push('PASSWORD="dummyLineOne\ndummyLineTwo"\nstatus: visible_after_exact_dq\n');
    const exactFormatted = exactLog.format();
    expect(exactFormatted).not.toContain("dummyLineOne");
    expect(exactFormatted).not.toContain("dummyLineTwo");
    expect(exactFormatted).toContain("PASSWORD=[REDACTED:SECRET]");
    expect(exactFormatted).toContain("status: visible_after_exact_dq");

    // 2. Comprehensive double-quoted and single-quoted multiline env/prefixed cases.
    const log = new TunnelDiagnosticLog({ maxTotalChars: 12000, maxLineChars: 512 });
    const collector = log.createStreamCollector();
    collector.push(
      [
        // Double-quoted multiline with blank line inside quotes
        'API_TOKEN="dqFirstSecret',
        "",
        "dqMiddleSecret",
        'dqFinalSecret"',
        "service_host: visible-after-dq.example.test",
        // Double-quoted multiline with escaped quotes and escaped backslash before closing quote
        'SECRET_KEY="escOpenSecret',
        'still \\"escapedInnerSecret\\" hidden',
        'endsWithBackslashSecret \\\\"',
        "mode: visible-after-esc-dq",
        // Opening quote alone on line 1
        'PASSPHRASE="',
        "onlyOnLineTwoSecret",
        '"',
        "region: visible-after-open-only",
        // Prefixed export and bracketed multiline double-quoted assignments
        'export PASSWORD="exportFirstSecret',
        'exportSecondSecret"',
        "[INFO] ready_after_export",
        '[ERROR] API_KEY="prefixedFirstSecret',
        'prefixedSecondSecret"',
        "[INFO] ready_after_prefix",
        // Multiline PEM inside double quotes
        'PRIVATE_KEY="-----BEGIN PRIVATE KEY-----',
        "syntheticQuotedPemBodyLine",
        '-----END PRIVATE KEY-----"',
        "check: visible-after-quoted-pem",
        // Single-quoted multiline assignment
        "PASSWORD='sqFirstSecret",
        "sqSecondSecret'",
        "status: visible-after-sq",
        // Single-quoted multiline containing double quotes, YAML '' and POSIX '\''
        "AUTH_TOKEN='sqEmbedFirst",
        'contains "doubleQuotedSecret" inside',
        "it''s yamlDoubledSecret",
        "it'\\''s posixEscapedSecret",
        "sqEmbedLast'",
        "node: visible-after-sq-complex",
        // Single-line POSIX single-quoted value ending with literal backslash MUST close on line 1
        "TOKEN='trailingBackslashLiteral\\'",
        "visible_after_trail_bs: keep_visible",
        "",
      ].join("\n"),
    );

    const formatted = log.format();
    const forbidden = [
      "dqFirstSecret",
      "dqMiddleSecret",
      "dqFinalSecret",
      "escOpenSecret",
      "escapedInnerSecret",
      "endsWithBackslashSecret",
      "onlyOnLineTwoSecret",
      "exportFirstSecret",
      "exportSecondSecret",
      "prefixedFirstSecret",
      "prefixedSecondSecret",
      "syntheticQuotedPemBodyLine",
      "sqFirstSecret",
      "sqSecondSecret",
      "sqEmbedFirst",
      "doubleQuotedSecret",
      "yamlDoubledSecret",
      "posixEscapedSecret",
      "sqEmbedLast",
      "trailingBackslashLiteral",
    ];
    for (const leaked of forbidden) {
      expect(formatted).not.toContain(leaked);
    }

    expect(formatted).toContain("API_TOKEN=[REDACTED:SECRET]");
    expect(formatted).toContain("service_host: visible-after-dq.example.test");
    expect(formatted).toContain("mode: visible-after-esc-dq");
    expect(formatted).toContain("region: visible-after-open-only");
    expect(formatted).toContain("export PASSWORD=[REDACTED:SECRET]");
    expect(formatted).toContain("[INFO] ready_after_export");
    expect(formatted).toContain("[ERROR] API_KEY=[REDACTED:SECRET]");
    expect(formatted).toContain("[INFO] ready_after_prefix");
    expect(formatted).toContain("check: visible-after-quoted-pem");
    expect(formatted).toContain("status: visible-after-sq");
    expect(formatted).toContain("node: visible-after-sq-complex");
    expect(formatted).toContain("TOKEN='[REDACTED:SECRET]'");
    expect(formatted).toContain("visible_after_trail_bs: keep_visible");

    // 3. Stream chunks split mid-value across push() calls (both double-quoted and single-quoted).
    const chunkedLog = new TunnelDiagnosticLog({ maxTotalChars: 4000, maxLineChars: 512 });
    const chunked = chunkedLog.createStreamCollector();
    chunked.push('PASS');
    chunked.push('WORD="chunkDqPart');
    chunked.push('One\nchunkDq');
    // Mid-value before closing quote and newline: nothing from line 2 should be visible yet.
    expect(chunkedLog.format()).not.toContain("chunkDq");
    expect(chunkedLog.format()).toContain("PASSWORD=[REDACTED:SECRET]");
    chunked.push('PartTwo"\nordinary_after_chunk_dq: ok\n');
    chunked.push("CLIENT_SECRET='chunkSq");
    chunked.push("One\nchunkSqTwo");
    expect(chunkedLog.format()).not.toContain("chunkSq");
    chunked.push("'\nordinary_after_chunk_sq: ok\n");

    const chunkedFormatted = chunkedLog.format();
    for (const leaked of ["chunkDqPartOne", "chunkDqPartTwo", "chunkSqOne", "chunkSqTwo"]) {
      expect(chunkedFormatted).not.toContain(leaked);
    }
    expect(chunkedFormatted).toContain("ordinary_after_chunk_dq: ok");
    expect(chunkedFormatted).toContain("ordinary_after_chunk_sq: ok");

    // 4. End-to-end CommandTunnelAdapter startup error with chunk-split multiline quoted env values.
    const fake = createControlledFakeChild({ exitOnTermDelayMs: 5 });
    const adapter = new CommandTunnelAdapter({
      commandTemplate: "synthetic-tunnel --port {port}",
      startupTimeoutMs: 2_000,
      spawnImpl: (() => {
        setTimeout(() => {
          fake.stderr.write('PASSWORD="cmdEnvLineOne\ncmdEnv');
          fake.stderr.write('LineTwo"\n');
          fake.stderr.write("API_SECRET='cmdSqLineOne\ncmdSq");
          fake.stderr.write("LineTwo'\n");
          fake.stderr.write("diagnostic_reason: visible_after_multiline_env\n");
          fake.emitExit(1, null);
        }, 10);
        return fake.proc;
      }) as unknown as typeof spawn,
    });

    let caught: unknown;
    try {
      await adapter.start({ localPort: 4173, streamId: "stream-multiline-env-e2e" });
    } catch (err) {
      caught = err;
    }
    expect(caught).toBeInstanceOf(Error);
    const msg = (caught as Error).message;
    for (const leaked of [
      "cmdEnvLineOne",
      "cmdEnvLineTwo",
      "cmdSqLineOne",
      "cmdSqLineTwo",
    ]) {
      expect(msg).not.toContain(leaked);
    }
    expect(msg).toContain("PASSWORD=[REDACTED:SECRET]");
    expect(msg).toContain("API_SECRET=[REDACTED:SECRET]");
    expect(msg).toContain("diagnostic_reason: visible_after_multiline_env");
  });

  test("Finding 2: TunnelDiagnosticLog and CommandTunnelAdapter mask equal-indent YAML sequences under sensitive mapping keys while preserving sibling fields and indented sequences", async () => {
    // 1. Exact reproduction: top-level credentials: with equal-indent sequence entries + sibling.
    const exactLog = new TunnelDiagnosticLog({ maxTotalChars: 4000, maxLineChars: 512 });
    exactLog
      .createStreamCollector()
      .push("credentials:\n- secretOneVal\n- secretTwoVal\nsibling: visible_after_eq_seq\n");
    const exactFormatted = exactLog.format();
    expect(exactFormatted).not.toContain("secretOneVal");
    expect(exactFormatted).not.toContain("secretTwoVal");
    expect(exactFormatted).toContain("credentials:");
    expect(exactFormatted).toContain("sibling: visible_after_eq_seq");

    // 2. Comprehensive equal-indent, nested object/multiline, indented, and parent-sequence cases.
    const log = new TunnelDiagnosticLog({ maxTotalChars: 12000, maxLineChars: 512 });
    const collector = log.createStreamCollector();
    collector.push(
      [
        // Equal-indent sequence at indent 0 with scalars, blank line, nested object, bare dash, and block scalar
        "credentials: # synthetic credential entries",
        "- topScalarCredOne",
        "",
        "- user: svcAccountHidden",
        "  value: nestedObjectSecretOne",
        "  nested:",
        "    leaf: deepLeafSecretTwo",
        "-",
        "  bareDashMultilineSecret",
        "- |",
        "  seqBlockSecretLineOne",
        "  seqBlockSecretLineTwo",
        "sibling: visible-after-top-eq-seq",
        // Consecutive plural sensitive mapping keys (tokens:, secrets:) with equal-indent sequences
        "tokens:",
        "- tokSeqAlpha",
        "- tokSeqBeta",
        "secrets:",
        "- secSeqGamma",
        "- secSeqDelta",
        "host: visible-after-tokens-and-secrets",
        // Indented mapping key with equal-indent sequence followed by same-indent sibling
        "auth:",
        "  credentials:",
        "  - nestedEqCredOne",
        "  - key: nestedEqObjKey",
        "    val: nestedEqObjVal",
        "  region: visible-auth-sibling",
        // Normal indented YAML sequence (indent > N) still works identically
        "api_keys:",
        "  - indentedKeyOne",
        "  - indentedKeyTwo",
        "status: visible-after-indented-seq",
        // Sensitive mapping key inside a parent YAML sequence item:
        // masks equal-indent entries at keyIndent, preserves sibling key at keyIndent AND parent seq item at itemIndent
        "accounts:",
        "  - credentials:",
        "    - acctCredOne",
        "    - name: acctNested",
        "      val: acctCredTwo",
        "    service_host: visible-acct-key-sibling",
        "  - label: visible-next-acct-item",
        // Non-first sensitive key inside a parent YAML sequence item followed directly by next parent item
        "profiles:",
        "  - name: visible-profile-one",
        "    tokens:",
        "    - profileTokOne",
        "    - profileTokTwo",
        "  - name: visible-profile-two",
        // YAML document separator `---` after an equal-indent sequence ends continuation
        "passwords:",
        "- docOnePassSecret",
        "---",
        "next_doc_service: visible-after-doc-sep",
        "",
      ].join("\n"),
    );

    const formatted = log.format();
    const forbidden = [
      "topScalarCredOne",
      "svcAccountHidden",
      "nestedObjectSecretOne",
      "deepLeafSecretTwo",
      "bareDashMultilineSecret",
      "seqBlockSecretLineOne",
      "seqBlockSecretLineTwo",
      "tokSeqAlpha",
      "tokSeqBeta",
      "secSeqGamma",
      "secSeqDelta",
      "nestedEqCredOne",
      "nestedEqObjKey",
      "nestedEqObjVal",
      "indentedKeyOne",
      "indentedKeyTwo",
      "acctCredOne",
      "acctNested",
      "acctCredTwo",
      "profileTokOne",
      "profileTokTwo",
      "docOnePassSecret",
    ];
    for (const leaked of forbidden) {
      expect(formatted).not.toContain(leaked);
    }

    expect(formatted).toContain("sibling: visible-after-top-eq-seq");
    expect(formatted).toContain("host: visible-after-tokens-and-secrets");
    expect(formatted).toContain("  region: visible-auth-sibling");
    expect(formatted).toContain("status: visible-after-indented-seq");
    expect(formatted).toContain("    service_host: visible-acct-key-sibling");
    expect(formatted).toContain("  - label: visible-next-acct-item");
    expect(formatted).toContain("  - name: visible-profile-one");
    expect(formatted).toContain("  - name: visible-profile-two");
    expect(formatted).toContain("next_doc_service: visible-after-doc-sep");

    // 3. End-to-end CommandTunnelAdapter startup error with equal-indent YAML sequence.
    const fake = createControlledFakeChild({ exitOnTermDelayMs: 5 });
    const adapter = new CommandTunnelAdapter({
      commandTemplate: "synthetic-tunnel --port {port}",
      startupTimeoutMs: 2_000,
      spawnImpl: (() => {
        setTimeout(() => {
          fake.stderr.write("credentials:\n");
          fake.stderr.write("- cmdYamlSecretAlpha\n");
          fake.stderr.write("- user: cmdYamlObjHidden\n");
          fake.stderr.write("  value: cmdYamlSecretBeta\n");
          fake.stderr.write("sibling: visible_yaml_eq_seq_e2e\n");
          fake.emitExit(1, null);
        }, 10);
        return fake.proc;
      }) as unknown as typeof spawn,
    });

    let caught: unknown;
    try {
      await adapter.start({ localPort: 4173, streamId: "stream-yaml-eq-seq-e2e" });
    } catch (err) {
      caught = err;
    }
    expect(caught).toBeInstanceOf(Error);
    const msg = (caught as Error).message;
    for (const leaked of ["cmdYamlSecretAlpha", "cmdYamlObjHidden", "cmdYamlSecretBeta"]) {
      expect(msg).not.toContain(leaked);
    }
    expect(msg).toContain("credentials:");
    expect(msg).toContain("sibling: visible_yaml_eq_seq_e2e");
  });
});

describe("Astra PR #26 seventh re-review regression tests (cached cloudflared trust, multiline/URL literals, YAML comments/anchors, multiline CLI flags, backtick dotenv)", () => {
  posixTest(
    "Finding 1: resolveCloudflaredBinary and ensureCloudflaredBinary reject leaf-symlink and world-writable cached .peekfeed/bin/cloudflared",
    async () => {
      const tempRoot = mkdtempSync(join(tmpdir(), "peekfeed-cf-cache-trust-"));
      const prevPath = process.env.PATH;
      const prevFetch = globalThis.fetch;
      try {
        const binName = "cloudflared";
        const excludedWs = join(tempRoot, "untrusted-workspace");
        const excludedBinDir = join(excludedWs, "bin");
        const trustedPathDir = join(tempRoot, "trusted-path-bin");
        mkdirSync(excludedBinDir, { recursive: true });
        mkdirSync(trustedPathDir, { recursive: true });

        const untrustedBin = join(excludedBinDir, binName);
        writeFileSync(untrustedBin, "#!/bin/sh\necho untrusted\n", "utf8");
        chmodSync(untrustedBin, 0o755);

        const trustedPathBin = join(trustedPathDir, binName);
        writeFileSync(trustedPathBin, "#!/bin/sh\necho trusted-path\n", "utf8");
        chmodSync(trustedPathBin, 0o755);

        process.env.PATH = trustedPathDir;

        // 1. Cached executable is a leaf symlink into the excluded workspace: MUST be rejected.
        const wsLeafSymlink = join(tempRoot, "ws-leaf-symlink");
        const leafBinDir = join(wsLeafSymlink, ".peekfeed", "bin");
        mkdirSync(leafBinDir, { recursive: true, mode: 0o700 });
        symlinkSync(untrustedBin, join(leafBinDir, binName));
        expect(
          resolveCloudflaredBinary({
            workspaceDir: wsLeafSymlink,
            targetWorkspaceDir: excludedWs,
          }),
        ).toBe(resolve(trustedPathBin));

        process.env.PATH = "";
        expect(
          resolveCloudflaredBinary({
            workspaceDir: wsLeafSymlink,
            targetWorkspaceDir: excludedWs,
          }),
        ).toBeUndefined();

        // 2. Cached regular executable inside a world-writable `.peekfeed/bin` (0o777): MUST be rejected
        // by both resolveCloudflaredBinary and ensureCloudflaredBinary (without fetching).
        const wsWorldWritableBin = join(tempRoot, "ws-ww-bin");
        const wwBinDir = join(wsWorldWritableBin, ".peekfeed", "bin");
        mkdirSync(wwBinDir, { recursive: true, mode: 0o700 });
        const wwCachedBin = join(wwBinDir, binName);
        writeFileSync(wwCachedBin, "#!/bin/sh\necho ww-cached\n", "utf8");
        chmodSync(wwCachedBin, 0o755);
        chmodSync(wwBinDir, 0o777);

        process.env.PATH = trustedPathDir;
        expect(resolveCloudflaredBinary({ workspaceDir: wsWorldWritableBin })).toBe(
          resolve(trustedPathBin),
        );

        process.env.PATH = "";
        expect(resolveCloudflaredBinary({ workspaceDir: wsWorldWritableBin })).toBeUndefined();
        let fetchCalls = 0;
        globalThis.fetch = (async () => {
          fetchCalls += 1;
          return new Response("#!/bin/sh\n", { status: 200 });
        }) as unknown as typeof fetch;
        if (process.platform === "linux") {
          await expect(
            ensureCloudflaredBinary({ workspaceDir: wsWorldWritableBin }),
          ).rejects.toThrow(/world-writable/i);
          expect(fetchCalls).toBe(0);
        }

        // 3. Cached regular executable that is itself world-writable (0o777): MUST be rejected.
        const wsWorldWritableFile = join(tempRoot, "ws-ww-file");
        const wwFileBinDir = join(wsWorldWritableFile, ".peekfeed", "bin");
        mkdirSync(wwFileBinDir, { recursive: true, mode: 0o700 });
        const wwFileBin = join(wwFileBinDir, binName);
        writeFileSync(wwFileBin, "#!/bin/sh\necho ww-file\n", "utf8");
        chmodSync(wwFileBin, 0o777);
        expect(resolveCloudflaredBinary({ workspaceDir: wsWorldWritableFile })).toBeUndefined();

        // 4. World-writable `.peekfeed` parent (0o777): MUST be rejected.
        const wsWorldWritableParent = join(tempRoot, "ws-ww-parent");
        const wwParentPeekfeed = join(wsWorldWritableParent, ".peekfeed");
        const wwParentBinDir = join(wwParentPeekfeed, "bin");
        mkdirSync(wwParentBinDir, { recursive: true, mode: 0o700 });
        const wwParentBin = join(wwParentBinDir, binName);
        writeFileSync(wwParentBin, "#!/bin/sh\necho ww-parent\n", "utf8");
        chmodSync(wwParentBin, 0o755);
        chmodSync(wwParentPeekfeed, 0o777);
        expect(resolveCloudflaredBinary({ workspaceDir: wsWorldWritableParent })).toBeUndefined();

        // 4b. Group-writable `.peekfeed/bin` (0o775): MUST be rejected by both resolve and ensure.
        const wsGroupWritableBin = join(tempRoot, "ws-gw-bin");
        const gwBinDir = join(wsGroupWritableBin, ".peekfeed", "bin");
        mkdirSync(gwBinDir, { recursive: true, mode: 0o700 });
        const gwCachedBin = join(gwBinDir, binName);
        writeFileSync(gwCachedBin, "#!/bin/sh\necho gw-cached\n", "utf8");
        chmodSync(gwCachedBin, 0o755);
        chmodSync(gwBinDir, 0o775);

        process.env.PATH = trustedPathDir;
        expect(resolveCloudflaredBinary({ workspaceDir: wsGroupWritableBin })).toBe(
          resolve(trustedPathBin),
        );
        process.env.PATH = "";
        expect(resolveCloudflaredBinary({ workspaceDir: wsGroupWritableBin })).toBeUndefined();
        if (process.platform === "linux") {
          await expect(
            ensureCloudflaredBinary({ workspaceDir: wsGroupWritableBin }),
          ).rejects.toThrow(/group-(?: or world-)?writable/i);
          expect(fetchCalls).toBe(0);
        }

        // 4c. Group-writable cached executable (0o775): MUST be rejected.
        const wsGroupWritableFile = join(tempRoot, "ws-gw-file");
        const gwFileBinDir = join(wsGroupWritableFile, ".peekfeed", "bin");
        mkdirSync(gwFileBinDir, { recursive: true, mode: 0o700 });
        const gwFileBin = join(gwFileBinDir, binName);
        writeFileSync(gwFileBin, "#!/bin/sh\necho gw-file\n", "utf8");
        chmodSync(gwFileBin, 0o775);
        process.env.PATH = trustedPathDir;
        expect(resolveCloudflaredBinary({ workspaceDir: wsGroupWritableFile })).toBe(
          resolve(trustedPathBin),
        );
        process.env.PATH = "";
        expect(resolveCloudflaredBinary({ workspaceDir: wsGroupWritableFile })).toBeUndefined();

        // 4d. Group-writable `.peekfeed` parent (0o775): MUST be rejected.
        const wsGroupWritableParent = join(tempRoot, "ws-gw-parent");
        const gwParentPeekfeed = join(wsGroupWritableParent, ".peekfeed");
        const gwParentBinDir = join(gwParentPeekfeed, "bin");
        mkdirSync(gwParentBinDir, { recursive: true, mode: 0o700 });
        const gwParentBin = join(gwParentBinDir, binName);
        writeFileSync(gwParentBin, "#!/bin/sh\necho gw-parent\n", "utf8");
        chmodSync(gwParentBin, 0o755);
        chmodSync(gwParentPeekfeed, 0o775);
        expect(resolveCloudflaredBinary({ workspaceDir: wsGroupWritableParent })).toBeUndefined();
        if (process.platform === "linux") {
          await expect(
            ensureCloudflaredBinary({ workspaceDir: wsGroupWritableParent }),
          ).rejects.toThrow(/group-(?: or world-)?writable/i);
          expect(fetchCalls).toBe(0);
        }

        // 5. Trusted regular executable (0o755) in private owned `.peekfeed/bin` MUST still be reused
        // (including when the enclosing workspace root itself has standard UPG 0o775 mode).
        const wsTrustedCache = join(tempRoot, "ws-trusted-cache");
        const trustedCacheBinDir = join(wsTrustedCache, ".peekfeed", "bin");
        mkdirSync(trustedCacheBinDir, { recursive: true, mode: 0o700 });
        chmodSync(wsTrustedCache, 0o775);
        const trustedCacheBin = join(trustedCacheBinDir, binName);
        writeFileSync(trustedCacheBin, "#!/bin/sh\necho trusted-cache\n", "utf8");
        chmodSync(trustedCacheBin, 0o755);
        process.env.PATH = trustedPathDir;
        expect(resolveCloudflaredBinary({ workspaceDir: wsTrustedCache })).toBe(
          resolve(trustedCacheBin),
        );
      } finally {
        globalThis.fetch = prevFetch;
        if (prevPath === undefined) {
          delete process.env.PATH;
        } else {
          process.env.PATH = prevPath;
        }
        rmSync(tempRoot, { recursive: true, force: true });
      }
    },
  );

  test("Finding 2: TunnelDiagnosticLog and CommandTunnelAdapter mask multiline workspace .env secrets across line and chunk boundaries without leaking partial prefixes", async () => {
    const envContent = [
      'MULTILINE_CRED="dummy orchard first',
      'dummy orchard second"',
      'THREE_LINE_CRED="dummy cedar one',
      "",
      'dummy cedar three"',
    ].join("\n");
    const literals = parseEnvLiterals(envContent);
    expect(literals).toContain("dummy orchard first\ndummy orchard second");
    expect(literals).toContain("dummy cedar one\n\ndummy cedar three");
    const masker = new EnvLiteralMasker(literals);

    // 1. Exact reproduction: two-line .env value printed unlabeled in one push.
    const exactLog = new TunnelDiagnosticLog({ literalSecretMasker: masker });
    exactLog.createStreamCollector().push("dummy orchard first\ndummy orchard second\n");
    const exactFormatted = exactLog.format();
    expect(exactFormatted).toBe("[REDACTED:ENV]");
    expect(exactFormatted).not.toContain("dummy orchard first");
    expect(exactFormatted).not.toContain("dummy orchard second");

    // 2. Chunked streaming: partial first-line prefix MUST be withheld until matched or disproved.
    const chunkedLog = new TunnelDiagnosticLog({ literalSecretMasker: masker });
    const chunked = chunkedLog.createStreamCollector();
    chunked.push("ordinary_before: visible\n");
    expect(chunkedLog.format()).toBe("ordinary_before: visible");

    chunked.push("prefix dummy orchard first\n");
    // Mid-stream before line 2 arrives: prefix MUST NOT leak in format().
    expect(chunkedLog.format()).not.toContain("dummy orchard first");
    expect(chunkedLog.format()).toBe("ordinary_before: visible");

    chunked.push("dummy orchard");
    expect(chunkedLog.format()).not.toContain("dummy orchard");

    chunked.push(" second suffix\n");
    expect(chunkedLog.format()).toBe("ordinary_before: visible\nprefix [REDACTED:ENV] suffix");

    // 3. Three-line secret with empty middle line and CRLF output.
    chunked.push("start dummy cedar one\r\n");
    expect(chunkedLog.format()).not.toContain("dummy cedar one");
    chunked.push("\r\n");
    expect(chunkedLog.format()).not.toContain("dummy cedar one");
    chunked.push("dummy cedar three end\r\n");
    expect(chunkedLog.format()).toContain("start [REDACTED:ENV] end");
    expect(chunkedLog.format()).not.toContain("dummy cedar");

    // 4. False-alarm prefix followed by unrelated line flushes both lines safely.
    const falseAlarmLog = new TunnelDiagnosticLog({ literalSecretMasker: masker });
    const fa = falseAlarmLog.createStreamCollector();
    fa.push("maybe dummy orchard first\n");
    expect(falseAlarmLog.format()).toBe("");
    fa.push("unrelated_next_line: ok\n");
    expect(falseAlarmLog.format()).toBe("maybe dummy orchard first\nunrelated_next_line: ok");

    // 5. Multiline literal inside 3-line quoted assignment preserves structural quote continuation for line 3.
    const quotedContLog = new TunnelDiagnosticLog({ literalSecretMasker: masker });
    quotedContLog
      .createStreamCollector()
      .push('PASSWORD="dummy orchard first\ndummy orchard second\nthird_line_hidden"\nstatus: ok\n');
    const qcFormatted = quotedContLog.format();
    expect(qcFormatted).not.toContain("dummy orchard");
    expect(qcFormatted).not.toContain("third_line_hidden");
    expect(qcFormatted).toContain("status: ok");

    // 6. End-to-end CommandTunnelAdapter startup error with chunk-split unlabeled multiline secret.
    const fake = createControlledFakeChild({ exitOnTermDelayMs: 5 });
    const adapter = new CommandTunnelAdapter({
      commandTemplate: "synthetic-tunnel --port {port}",
      literalSecretMasker: masker,
      startupTimeoutMs: 2_000,
      spawnImpl: (() => {
        setTimeout(() => {
          fake.stderr.write("unlabeled dummy orchard first\n");
          fake.stderr.write("dummy orchard second tail\n");
          fake.stderr.write("reason: visible_after_multiline_env\n");
          fake.emitExit(1, null);
        }, 10);
        return fake.proc;
      }) as unknown as typeof spawn,
    });
    let caught: unknown;
    try {
      await adapter.start({ localPort: 4173, streamId: "stream-multiline-literal-e2e" });
    } catch (err) {
      caught = err;
    }
    expect(caught).toBeInstanceOf(Error);
    const msg = (caught as Error).message;
    expect(msg).not.toContain("dummy orchard first");
    expect(msg).not.toContain("dummy orchard second");
    expect(msg).toContain("unlabeled [REDACTED:ENV] tail");
    expect(msg).toContain("reason: visible_after_multiline_env");
  });

  test("Finding 3: URL/URI scrubbing does not defeat exact masking of known single-line secrets while preserving structural continuation", () => {
    const urlLiteral = "dummy apricot https://example.test?route=demo";
    const fragLiteral = "dummy melon https://example.test/view#frag-demo";
    const credLiteral = "dummy plum https://alice:secretpass@example.test/api?k=v";
    const partialUserLiteral = "alice";
    const hostOnlyLiteral = "https://hostonly.example.test";
    const anchorLiteral = "&defaults";
    const masker = new EnvLiteralMasker([
      urlLiteral,
      fragLiteral,
      credLiteral,
      partialUserLiteral,
      hostOnlyLiteral,
      anchorLiteral,
    ]);

    // 1. Exact reproduction: literal containing a URL with query params.
    const exactLog = new TunnelDiagnosticLog({ literalSecretMasker: masker });
    exactLog.createStreamCollector().push(`${urlLiteral}\n`);
    const exactFormatted = exactLog.format();
    expect(exactFormatted).toBe("[REDACTED:ENV]");
    expect(exactFormatted).not.toContain("dummy apricot");
    expect(exactFormatted).not.toContain("example.test");
    expect(exactFormatted).not.toContain("route=demo");

    // 2. Embedded in log text alongside another URL, fragment URL, URI creds, partial URI creds, and host-only literal.
    const log = new TunnelDiagnosticLog({ maxTotalChars: 8000, literalSecretMasker: masker });
    const c = log.createStreamCollector();
    c.push(`err: ${urlLiteral} while calling https://other.example.test?tok=xyz\n`);
    c.push(`note: ${fragLiteral}\n`);
    c.push(`conn: ${credLiteral}\n`);
    // Partial literal inside URI credentials MUST NOT break redaction of the rest of userinfo.
    c.push("uri: https://alice:othersecret@creds.example.test/path\n");
    // Host-only literal MUST NOT break query redaction.
    c.push(`req: ${hostOnlyLiteral}?sensitive_param=keephidden\n`);
    // Literal inside unclosed quoted assignment MUST preserve quote continuation for line 2.
    c.push(`PASSWORD="${urlLiteral}\nsecond_line_after_url_literal"\nstatus: visible_after_url_quote\n`);
    // Literal matching a YAML anchor MUST mask the anchor AND preserve equal-indent sequence continuation.
    c.push("credentials: &defaults\n- seq_secret_after_masked_anchor\nsibling: visible_after_anchor_lit\n");

    const formatted = log.format();
    for (const leaked of [
      "dummy apricot",
      "route=demo",
      "tok=xyz",
      "dummy melon",
      "frag-demo",
      "dummy plum",
      "secretpass",
      "alice",
      "othersecret",
      "hostonly.example.test",
      "sensitive_param",
      "keephidden",
      "second_line_after_url_literal",
      "&defaults",
      "seq_secret_after_masked_anchor",
    ]) {
      expect(formatted).not.toContain(leaked);
    }
    expect(formatted).toContain("err: [REDACTED:ENV] while calling https://other.example.test?[REDACTED:QUERY]");
    expect(formatted).toContain("note: [REDACTED:ENV]");
    expect(formatted).toContain("conn: [REDACTED:ENV]");
    expect(formatted).toContain("uri: https://[REDACTED:CREDENTIALS]@creds.example.test/path");
    expect(formatted).toContain("req: [REDACTED:ENV]?[REDACTED:QUERY]");
    expect(formatted).toContain("status: visible_after_url_quote");
    expect(formatted).toContain("sibling: visible_after_anchor_lit");

    // 3. Custom opaque function literalSecretMasker (without getLiterals()) also masks URL literals.
    const fnLog = new TunnelDiagnosticLog({
      literalSecretMasker: (s) => s.split(urlLiteral).join("[REDACTED:ENV]"),
    });
    fnLog.createStreamCollector().push(`prefix ${urlLiteral} suffix\n`);
    expect(fnLog.format()).toBe("prefix [REDACTED:ENV] suffix");

    // 4. EnvLiteralMasker.getLiterals() exposes both trie-indexed and direct-scanned literals,
    // and TunnelDiagnosticLog falls back to opaque pre-masking if a custom getLiterals() returns non-array.
    const longLiteral = "dummy_long_" + "x".repeat(5_000);
    const mixedMasker = new EnvLiteralMasker([urlLiteral, longLiteral]);
    const exposedLiterals = mixedMasker.getLiterals();
    expect(Object.isFrozen(exposedLiterals)).toBe(true);
    expect(exposedLiterals.length).toBe(mixedMasker.size);
    expect(exposedLiterals[0]).toBe(longLiteral);
    expect(exposedLiterals[1]).toBe(urlLiteral);

    const brokenGetLiteralsLog = new TunnelDiagnosticLog({
      literalSecretMasker: {
        mask: (s) => s.split(urlLiteral).join("[REDACTED:ENV]"),
        getLiterals: () => undefined as unknown as readonly string[],
      },
    });
    brokenGetLiteralsLog.createStreamCollector().push(`prefix ${urlLiteral} suffix\n`);
    expect(brokenGetLiteralsLog.format()).toBe("prefix [REDACTED:ENV] suffix");
  });

  test("Finding 4: YAML comments at any indentation preserve equal-indent and nested sensitive sequence masking", () => {
    // 1. Exact reproduction: credentials:, column-zero comment, then equal-indent list item.
    const exactLog = new TunnelDiagnosticLog({ maxTotalChars: 4000, maxLineChars: 512 });
    exactLog
      .createStreamCollector()
      .push("credentials:\n# column-zero comment before sequence\n- dummy apricot\nsibling: visible\n");
    const exactFormatted = exactLog.format();
    expect(exactFormatted).not.toContain("dummy apricot");
    expect(exactFormatted).toContain("credentials:");
    expect(exactFormatted).toContain("sibling: visible");

    // 2. Comments both before and between sequence items, at column 0 and indented, plus nested mapping.
    const log = new TunnelDiagnosticLog({ maxTotalChars: 8000, maxLineChars: 512 });
    log.createStreamCollector().push(
      [
        "credentials:",
        "# comment before first item",
        "- seqSecretBeforeAfterOne",
        "# column-zero comment between items",
        "- seqSecretBeforeAfterTwo",
        "  # indented comment between items",
        "- seqSecretBeforeAfterThree",
        "top_sibling: visible_top_after_comments",
        "auth:",
        "  tokens:",
        "# column-zero comment inside indented mapping",
        "  - nestedTokOne",
        " # single-space comment between nested items",
        "  - nestedTokTwo",
        "  region: visible_nested_after_comments",
        "password: |",
        "  # leadingHashBlockSecret",
        "after_block: visible_after_hash_block",
        "",
      ].join("\n"),
    );

    const formatted = log.format();
    for (const leaked of [
      "seqSecretBeforeAfterOne",
      "seqSecretBeforeAfterTwo",
      "seqSecretBeforeAfterThree",
      "nestedTokOne",
      "nestedTokTwo",
      "leadingHashBlockSecret",
    ]) {
      expect(formatted).not.toContain(leaked);
    }
    expect(formatted).toContain("top_sibling: visible_top_after_comments");
    expect(formatted).toContain("  region: visible_nested_after_comments");
    expect(formatted).toContain("after_block: visible_after_hash_block");
  });

  test("Finding 5: YAML anchors, tags, and combinations on sensitive keys preserve equal-indent sequence and nested block masking", () => {
    // 1. Exact reproduction: credentials: &defaults followed by - dummy apricot.
    const exactLog = new TunnelDiagnosticLog({ maxTotalChars: 4000, maxLineChars: 512 });
    exactLog
      .createStreamCollector()
      .push("credentials: &defaults\n- dummy apricot\nsibling: visible_after_anchor\n");
    const exactFormatted = exactLog.format();
    expect(exactFormatted).not.toContain("dummy apricot");
    expect(exactFormatted).toContain("credentials: &defaults");
    expect(exactFormatted).toContain("sibling: visible_after_anchor");

    // 2. Comprehensive anchors, tags, combinations, trailing comments, block scalars, parent sequences, and dotenv `=`.
    const log = new TunnelDiagnosticLog({ maxTotalChars: 12000, maxLineChars: 512 });
    log.createStreamCollector().push(
      [
        "credentials: !!seq",
        "- tagOnlySeqSecret",
        "tokens: !custom-tag # trailing comment",
        "- customTagSeqSecret",
        "secrets: !<tag:yaml.org,2002:seq> &sec_anchor",
        "- verbatimTagAnchorSecret",
        "api_keys: &key_anchor !!seq # anchor then tag",
        "- anchorThenTagSecret",
        "auth:",
        "  credentials: &nested_map_anchor",
        "    user: nestedAnchorUserHidden",
        "    pass: nestedAnchorPassHidden",
        "  region: visible_after_nested_anchor",
        "password: &pw_block |",
        "  anchorBlockLineOne",
        "  key: anchorBlockKeyLineTwo",
        "status: visible_after_anchor_block",
        "accounts:",
        "  - credentials: &acct_seq_anchor",
        "    - acctAnchorItemSecret",
        "    service_host: visible_acct_anchor_sibling",
        "  - label: visible_next_acct_after_anchor",
        // Dotenv `=` assignments whose value starts with `&` or `!` MUST be redacted as secrets.
        "PASSWORD=&dotenvAmpersandSecret",
        "TOKEN=!dotenvBangSecret",
        "ordinary_env: visible_after_dotenv_symbols",
        "",
      ].join("\n"),
    );

    const formatted = log.format();
    for (const leaked of [
      "tagOnlySeqSecret",
      "customTagSeqSecret",
      "verbatimTagAnchorSecret",
      "anchorThenTagSecret",
      "nestedAnchorUserHidden",
      "nestedAnchorPassHidden",
      "anchorBlockLineOne",
      "anchorBlockKeyLineTwo",
      "acctAnchorItemSecret",
      "dotenvAmpersandSecret",
      "dotenvBangSecret",
    ]) {
      expect(formatted).not.toContain(leaked);
    }
    expect(formatted).toContain("  region: visible_after_nested_anchor");
    expect(formatted).toContain("status: visible_after_anchor_block");
    expect(formatted).toContain("    service_host: visible_acct_anchor_sibling");
    expect(formatted).toContain("  - label: visible_next_acct_after_anchor");
    expect(formatted).toContain("PASSWORD=[REDACTED:SECRET]");
    expect(formatted).toContain("TOKEN=[REDACTED:SECRET]");
    expect(formatted).toContain("ordinary_env: visible_after_dotenv_symbols");
  });

  test("Finding 6: multiline quoted CLI flags mask continuation lines across whitespace and = forms (single and double quotes)", async () => {
    // 1. Exact reproduction: tool --password "first\ndummy apricot"
    const exactLog = new TunnelDiagnosticLog({ maxTotalChars: 4000, maxLineChars: 512 });
    exactLog
      .createStreamCollector()
      .push('tool --password "first\ndummy apricot"\nstatus: visible_after_cli_dq\n');
    const exactFormatted = exactLog.format();
    expect(exactFormatted).not.toContain("first");
    expect(exactFormatted).not.toContain("dummy apricot");
    expect(exactFormatted).toContain("tool --password [REDACTED:SECRET]");
    expect(exactFormatted).toContain("status: visible_after_cli_dq");

    // 2. Comprehensive whitespace-separated, `=`, quoted-flag, short-flag, chained, and array forms.
    const log = new TunnelDiagnosticLog({ maxTotalChars: 12000, maxLineChars: 512 });
    log.createStreamCollector().push(
      [
        // Whitespace-separated single-quoted
        "tool --password 'cliSqFirst",
        "cliSqSecond'",
        "after_cli_sq: visible",
        // Equals form double-quoted
        'tool --password="cliEqDqFirst',
        'cliEqDqSecond"',
        "after_cli_eq_dq: visible",
        // Equals form single-quoted
        "tool --token='cliEqSqFirst",
        "cliEqSqSecond'",
        "after_cli_eq_sq: visible",
        // Outer-quoted `--flag=value` double and single quoted
        'tool "--password=cliOuterDqFirst',
        'cliOuterDqSecond"',
        "after_cli_outer_dq: visible",
        "tool '--secret=cliOuterSqFirst",
        "cliOuterSqSecond'",
        "after_cli_outer_sq: visible",
        // Short `-p` flag whitespace and `=` forms
        'tool -p "cliShortDqFirst',
        'cliShortDqSecond"',
        "tool -p='cliShortSqFirst",
        "cliShortSqSecond'",
        "after_cli_short: visible",
        // Multiline double-quoted with blank line and escaped quote on middle line
        'tool --api-key "cliEscOne',
        "",
        'still \\"cliEscInner\\" hidden',
        'cliEscLast"',
        "after_cli_esc: visible",
        // Closing line immediately starts another multiline sensitive CLI flag
        'tool --password "cliChainA1',
        'cliChainA2" --token "cliChainB1',
        'cliChainB2"',
        "after_cli_chain: visible",
        // Quoted array element split across lines
        '["--password", "cliArrLineOne',
        'cliArrLineTwo"]',
        "after_cli_arr: visible",
        "",
      ].join("\n"),
    );

    const formatted = log.format();
    for (const leaked of [
      "cliSqFirst",
      "cliSqSecond",
      "cliEqDqFirst",
      "cliEqDqSecond",
      "cliEqSqFirst",
      "cliEqSqSecond",
      "cliOuterDqFirst",
      "cliOuterDqSecond",
      "cliOuterSqFirst",
      "cliOuterSqSecond",
      "cliShortDqFirst",
      "cliShortDqSecond",
      "cliShortSqFirst",
      "cliShortSqSecond",
      "cliEscOne",
      "cliEscInner",
      "cliEscLast",
      "cliChainA1",
      "cliChainA2",
      "cliChainB1",
      "cliChainB2",
      "cliArrLineOne",
      "cliArrLineTwo",
    ]) {
      expect(formatted).not.toContain(leaked);
    }
    expect(formatted).toContain("after_cli_sq: visible");
    expect(formatted).toContain("after_cli_eq_dq: visible");
    expect(formatted).toContain("after_cli_eq_sq: visible");
    expect(formatted).toContain("after_cli_outer_dq: visible");
    expect(formatted).toContain("after_cli_outer_sq: visible");
    expect(formatted).toContain("after_cli_short: visible");
    expect(formatted).toContain("after_cli_esc: visible");
    expect(formatted).toContain("after_cli_chain: visible");
    expect(formatted).toContain("after_cli_arr: visible");

    // 3. End-to-end CommandTunnelAdapter startup error with chunk-split multiline CLI flag.
    const fake = createControlledFakeChild({ exitOnTermDelayMs: 5 });
    const adapter = new CommandTunnelAdapter({
      commandTemplate: "synthetic-tunnel --port {port}",
      startupTimeoutMs: 2_000,
      spawnImpl: (() => {
        setTimeout(() => {
          fake.stderr.write('tool --password "cmdCliPart1\ncmdCli');
          fake.stderr.write('Part2"\n');
          fake.stderr.write("tool --token='cmdCliEq1\ncmdCliEq2'\n");
          fake.stderr.write("diag: visible_after_cli_e2e\n");
          fake.emitExit(1, null);
        }, 10);
        return fake.proc;
      }) as unknown as typeof spawn,
    });
    let caught: unknown;
    try {
      await adapter.start({ localPort: 4173, streamId: "stream-multiline-cli-e2e" });
    } catch (err) {
      caught = err;
    }
    expect(caught).toBeInstanceOf(Error);
    const msg = (caught as Error).message;
    for (const leaked of ["cmdCliPart1", "cmdCliPart2", "cmdCliEq1", "cmdCliEq2"]) {
      expect(msg).not.toContain(leaked);
    }
    expect(msg).toContain("tool --password [REDACTED:SECRET]");
    expect(msg).toContain("tool --token=[REDACTED:SECRET]");
    expect(msg).toContain("diag: visible_after_cli_e2e");
  });

  test("Finding 7: backtick-quoted multiline dotenv assignments mask continuation lines and preserve subsequent diagnostics", async () => {
    // 1. Exact reproduction: backtick-quoted multiline PASSWORD assignment.
    const exactLog = new TunnelDiagnosticLog({ maxTotalChars: 4000, maxLineChars: 512 });
    exactLog
      .createStreamCollector()
      .push("PASSWORD=`dummyBtLineOne\ndummyBtLineTwo`\nstatus: visible_after_exact_bt\n");
    const exactFormatted = exactLog.format();
    expect(exactFormatted).not.toContain("dummyBtLineOne");
    expect(exactFormatted).not.toContain("dummyBtLineTwo");
    expect(exactFormatted).not.toContain("`");
    expect(exactFormatted).toContain("PASSWORD=[REDACTED:SECRET]");
    expect(exactFormatted).toContain("status: visible_after_exact_bt");

    // 2. Comprehensive backtick-quoted dotenv cases (blank lines, embedded quotes, open-only, export/prefix, PEM, single-line trailing backslash).
    const log = new TunnelDiagnosticLog({ maxTotalChars: 12000, maxLineChars: 512 });
    log.createStreamCollector().push(
      [
        "API_TOKEN=`btFirstSecret",
        "",
        'contains "btInnerDq" and \'btInnerSq\'',
        "btFinalSecret`",
        "service_host: visible-after-bt-multi",
        "PASSPHRASE=`",
        "btOnlyOnLineTwo",
        "`",
        "region: visible-after-bt-open-only",
        "export PASSWORD=`btExportFirst",
        "btExportSecond`",
        "[INFO] visible_after_bt_export",
        "[ERROR] API_KEY=`btPrefixedFirst",
        "btPrefixedSecond`",
        "[INFO] visible_after_bt_prefix",
        "PRIVATE_KEY=`-----BEGIN PRIVATE KEY-----",
        "btQuotedPemBodyLine",
        "-----END PRIVATE KEY-----`",
        "check: visible-after-bt-pem",
        // Single-line backtick dotenv value ending with literal backslash MUST close on line 1.
        "TOKEN=`btTrailingBackslashLiteral\\`",
        "visible_after_bt_bs: keep_visible",
        "",
      ].join("\n"),
    );

    const formatted = log.format();
    for (const leaked of [
      "btFirstSecret",
      "btInnerDq",
      "btInnerSq",
      "btFinalSecret",
      "btOnlyOnLineTwo",
      "btExportFirst",
      "btExportSecond",
      "btPrefixedFirst",
      "btPrefixedSecond",
      "btQuotedPemBodyLine",
      "btTrailingBackslashLiteral",
    ]) {
      expect(formatted).not.toContain(leaked);
    }
    expect(formatted).toContain("API_TOKEN=[REDACTED:SECRET]");
    expect(formatted).toContain("service_host: visible-after-bt-multi");
    expect(formatted).toContain("region: visible-after-bt-open-only");
    expect(formatted).toContain("export PASSWORD=[REDACTED:SECRET]");
    expect(formatted).toContain("[INFO] visible_after_bt_export");
    expect(formatted).toContain("[ERROR] API_KEY=[REDACTED:SECRET]");
    expect(formatted).toContain("[INFO] visible_after_bt_prefix");
    expect(formatted).toContain("check: visible-after-bt-pem");
    expect(formatted).toContain("TOKEN=`[REDACTED:SECRET]`");
    expect(formatted).toContain("visible_after_bt_bs: keep_visible");

    // 3. End-to-end CommandTunnelAdapter startup error with chunk-split backtick dotenv assignment.
    const fake = createControlledFakeChild({ exitOnTermDelayMs: 5 });
    const adapter = new CommandTunnelAdapter({
      commandTemplate: "synthetic-tunnel --port {port}",
      startupTimeoutMs: 2_000,
      spawnImpl: (() => {
        setTimeout(() => {
          fake.stderr.write("PASSWORD=`cmdBtOne\ncmdBt");
          fake.stderr.write("Two`\n");
          fake.stderr.write("diagnostic_reason: visible_after_bt_e2e\n");
          fake.emitExit(1, null);
        }, 10);
        return fake.proc;
      }) as unknown as typeof spawn,
    });
    let caught: unknown;
    try {
      await adapter.start({ localPort: 4173, streamId: "stream-multiline-bt-e2e" });
    } catch (err) {
      caught = err;
    }
    expect(caught).toBeInstanceOf(Error);
    const msg = (caught as Error).message;
    expect(msg).not.toContain("cmdBtOne");
    expect(msg).not.toContain("cmdBtTwo");
    expect(msg).toContain("PASSWORD=[REDACTED:SECRET]");
    expect(msg).toContain("diagnostic_reason: visible_after_bt_e2e");
  });

  test("PR26 Astra Finding 1: published URL preserves non-root trailing slash (with or without query) while sub-endpoint joins normalize slash boundaries", async () => {
    const signedRoomUrl = "https://demo.example/room/?sig=fixture";
    const plainRoomSlashUrl = "https://demo.example/room/";

    // 1. normalizeBaseUrl preserves non-root pathnames while collapsing root-only slashes.
    expect(normalizeBaseUrl(signedRoomUrl)).toBe(signedRoomUrl);
    expect(normalizeBaseUrl(plainRoomSlashUrl)).toBe(plainRoomSlashUrl);
    expect(normalizeBaseUrl("https://demo.example/")).toBe("https://demo.example");
    expect(normalizeBaseUrl("https://demo.example///")).toBe("https://demo.example");

    // 2. appendUrlPath normalizes the slash boundary without producing double slashes.
    expect(appendUrlPath(signedRoomUrl, "/context.md")).toBe(
      "https://demo.example/room/context.md?sig=fixture",
    );
    expect(appendUrlPath(signedRoomUrl, "/api/stream/status")).toBe(
      "https://demo.example/room/api/stream/status?sig=fixture",
    );
    expect(appendUrlPath(plainRoomSlashUrl, "/context.md")).toBe(
      "https://demo.example/room/context.md",
    );

    // 3. CommandTunnelAdapter advertises the exact published URL pathname + query.
    const fake = createControlledFakeChild({ exitOnTermDelayMs: 5 });
    const adapter = new CommandTunnelAdapter({
      commandTemplate: "synthetic-tunnel --port {port}",
      startupTimeoutMs: 2_000,
      spawnImpl: (() => {
        setTimeout(() => fake.stdout.write(`Ready: ${signedRoomUrl}\n`), 5);
        return fake.proc;
      }) as unknown as typeof spawn,
    });
    const handle = await adapter.start({ localPort: 4173, streamId: "stream-room-slash" });
    expect(handle.publicUrl).toBe(signedRoomUrl);
    await handle.close();

    // 4. PeekfeedSidecarServer constructor and setPublicBaseUrl preserve /room/?sig=fixture.
    const session = new SharedStreamSession({
      id: "stream-room-slash-http",
      title: "Room slash test",
      admissionMode: "auto",
      disclosure: { level: "all" },
    });
    const sidecar = new PeekfeedSidecarServer({
      session,
      port: 0,
      hostToken: "test-host-token-room-slash",
      publicBaseUrl: signedRoomUrl,
    });
    expect(sidecar.shareUrl).toBe(signedRoomUrl);
    sidecar.setPublicBaseUrl(plainRoomSlashUrl);
    expect(sidecar.shareUrl).toBe(plainRoomSlashUrl);
    sidecar.setPublicBaseUrl(signedRoomUrl);
    expect(sidecar.shareUrl).toBe(signedRoomUrl);

    // 5. Discord share message & OGP tags preserve /room/?sig=fixture and join /context.md cleanly.
    const discordMsg = formatDiscordShareMessage({
      shareUrl: signedRoomUrl,
      admissionMode: "auto",
      state: "active",
    });
    expect(discordMsg).toContain(`閲覧: <${signedRoomUrl}>`);
    expect(discordMsg).toContain("https://demo.example/room/context.md?sig=fixture");
    expect(discordMsg).not.toContain("/room//context.md");

    // 6. RemoteHttpStreamClient joins API sub-endpoints without double slashes.
    const requestedUrls: string[] = [];
    const origFetch = globalThis.fetch;
    globalThis.fetch = (async (input: RequestInfo | URL) => {
      requestedUrls.push(String(input));
      return new Response(
        JSON.stringify({
          streamId: "stream-room-slash-http",
          publisher: { kind: "custom" },
          state: "active",
          admissionMode: "auto",
          disclosure: {
            level: "activity_plus_chat",
            includeRawStdout: false,
            includeRawFileContent: false,
            includeSubagentLogs: false,
            attachmentPolicy: "summary_only",
            redactPii: true,
          },
          allowedGuestViews: ["all"],
          createdAt: Date.now() - 1000,
          expiresAt: Date.now() + 60_000,
          remainingMs: 60_000,
          viewerCount: 1,
          pendingKnockCount: 0,
          activeFiles: [],
          subagents: [],
          latestSeq: 0,
        }),
        { status: 200, headers: { "Content-Type": "application/json" } },
      );
    }) as typeof fetch;
    try {
      const client = new RemoteHttpStreamClient(signedRoomUrl, "tok-room-slash");
      await client.getStatus();
      expect(requestedUrls).toEqual(["https://demo.example/room/api/stream/status?sig=fixture"]);
    } finally {
      globalThis.fetch = origFetch;
    }

    // 7. Browser Guest UI inline buildGuestShareEndpointUrl joins /context.md cleanly without double slashes.
    const html = renderGuestUiHtml({ shareUrl: signedRoomUrl });
    const scriptBody = html.match(/<script>([\s\S]*?)<\/script>/)?.[1] ?? "";
    const startIdx = scriptBody.indexOf("function getAdvertisedMountPath(");
    const endIdx = scriptBody.indexOf("function isCrossShellSafeArg(");
    expect(startIdx).toBeGreaterThan(-1);
    expect(endIdx).toBeGreaterThan(startIdx);
    const helperBlock = scriptBody.slice(startIdx, endIdx);
    const buildShareEndpoint = new Function(
      "baseUrl",
      "window",
      "location",
      "document",
      `${helperBlock}\nreturn buildGuestShareEndpointUrl;`,
    )(
      signedRoomUrl,
      { location: { origin: "https://demo.example", href: signedRoomUrl } },
      { origin: "https://demo.example", href: signedRoomUrl },
      { body: { dataset: { shareUrl: signedRoomUrl } } },
    ) as (ep: string, extra?: Record<string, string | undefined>) => string;
    expect(buildShareEndpoint("/context.md")).toBe(
      "https://demo.example/room/context.md?sig=fixture",
    );
  });

  test("PR26 Astra Finding 2: CommandTunnelAdapter preserves legal URL apostrophes in unquoted and double-quoted output while closing single-quoted URLs", async () => {
    const cases: Array<{
      id: string;
      chunks: string[];
      expected: string;
    }> = [
      {
        id: "s-apostrophe-unquoted",
        chunks: ["Forwarding https://demo.example/team/o'brien\n"],
        expected: "https://demo.example/team/o'brien",
      },
      {
        id: "s-apostrophe-unquoted-trailing-period",
        chunks: ["URL: https://demo.example/team/o'brien.\n"],
        expected: "https://demo.example/team/o'brien",
      },
      {
        id: "s-apostrophe-unquoted-slash-query",
        chunks: ["URL: https://demo.example/team/o'brien/?sig=fixture\n"],
        expected: "https://demo.example/team/o'brien/?sig=fixture",
      },
      {
        id: "s-apostrophe-double-quoted",
        chunks: ['"https://demo.example/team/o\'brien"\n'],
        expected: "https://demo.example/team/o'brien",
      },
      {
        id: "s-apostrophe-json-double-quoted",
        chunks: ['{"url":"https://demo.example/team/o\'brien"}'],
        expected: "https://demo.example/team/o'brien",
      },
      {
        id: "s-apostrophe-backtick-quoted",
        chunks: ["Ready: `https://demo.example/team/o'brien`\n"],
        expected: "https://demo.example/team/o'brien",
      },
      {
        id: "s-single-quoted-closes-cleanly",
        chunks: ["'https://demo.example/room'\n"],
        expected: "https://demo.example/room",
      },
      {
        id: "s-single-quoted-followed-by-comma",
        chunks: ["URL='https://demo.example/room', ready\n"],
        expected: "https://demo.example/room",
      },
      {
        id: "s-apostrophe-chunk-split-unquoted",
        chunks: ["URL: https://demo.example/team/o'", "brien\n"],
        expected: "https://demo.example/team/o'brien",
      },
      {
        id: "s-apostrophe-chunk-split-double-quoted",
        chunks: ['{"url":"https://demo.example/team/o\'', 'brien"}'],
        expected: "https://demo.example/team/o'brien",
      },
      {
        id: "s-single-quoted-chunk-split-before-close",
        chunks: ["URL='https://demo.example/room", "'\n"],
        expected: "https://demo.example/room",
      },
    ];

    for (const { id, chunks, expected } of cases) {
      const fake = createControlledFakeChild({ exitOnTermDelayMs: 5 });
      const adapter = new CommandTunnelAdapter({
        commandTemplate: "synthetic-tunnel --port {port}",
        startupTimeoutMs: 2_000,
        spawnImpl: (() => {
          chunks.forEach((chunk, idx) => {
            setTimeout(() => fake.stdout.write(chunk), 5 + idx * 15);
          });
          return fake.proc;
        }) as unknown as typeof spawn,
      });
      const handle = await adapter.start({ localPort: 4173, streamId: id });
      expect(handle.publicUrl).toBe(expected);
      await handle.close();
    }
  });

  test("PR26 Astra Finding 3: CommandTunnelAdapter rejects leading-hyphen streamId before spawning", async () => {
    let spawnCount = 0;
    const adapter = new CommandTunnelAdapter({
      commandTemplate: "synthetic-tunnel --port {port} {streamId}",
      spawnImpl: (() => {
        spawnCount += 1;
        throw new Error("spawn must not be called for option-like streamId");
      }) as unknown as typeof spawn,
    });

    const optionLikeStreamIds = [
      "-",
      "--",
      "-f",
      "-remote",
      "--config=/tmp/fixture.conf",
      "--subdomain=evil",
    ];
    for (const badId of optionLikeStreamIds) {
      await expect(adapter.start({ localPort: 4173, streamId: badId })).rejects.toThrow(
        /Invalid streamId/,
      );
    }
    expect(spawnCount).toBe(0);

    // Interior hyphens remain valid.
    const fake = createControlledFakeChild({ exitOnTermDelayMs: 5 });
    let seenCommand = "";
    const okAdapter = new CommandTunnelAdapter({
      commandTemplate: "synthetic-tunnel --port {port} {streamId}",
      startupTimeoutMs: 2_000,
      spawnImpl: ((cmd: string) => {
        seenCommand = cmd;
        setTimeout(() => fake.stdout.write("https://demo.example/room\n"), 5);
        return fake.proc;
      }) as unknown as typeof spawn,
    });
    const handle = await okAdapter.start({ localPort: 4173, streamId: "room-01.alpha_2" });
    expect(seenCommand).toBe("synthetic-tunnel --port 4173 room-01.alpha_2");
    expect(handle.publicUrl).toBe("https://demo.example/room");
    await handle.close();
  });

  test("PR26 Astra Re-review Finding 2: TunnelDiagnosticLog and CommandTunnelAdapter redact queries/fragments on URLs with legal interior apostrophes while closing single-quoted URLs", async () => {
    const log = new TunnelDiagnosticLog({ maxTotalChars: 4000, maxLineChars: 512 });
    const collector = log.createStreamCollector();
    collector.push("unquoted-query-frag: https://demo.example/it's-live?room=amber#frag\n");
    collector.push("unquoted-frag: https://demo.example/it's-live#secret-frag\n");
    collector.push('double-quoted: "https://demo.example/it\'s-live?room=amber"\n');
    collector.push('json-url: {"url":"https://demo.example/it\'s-live?room=amber#frag","ok":true}\n');
    collector.push("backtick-quoted: `https://demo.example/it's-live?room=amber`\n");
    collector.push("query-apostrophe: https://demo.example/live?note=it's-secret-tail\n");
    collector.push("single-quoted: 'https://demo.example/path?secret=1', next='visible_after_sq'\n");
    collector.push("single-quoted-frag: 'https://demo.example/path#frag-secret' status=ok\n");

    const formatted = log.format();
    for (const leaked of [
      "room=amber",
      "#frag",
      "secret-frag",
      "secret-tail",
      "secret=1",
      "frag-secret",
    ]) {
      expect(formatted).not.toContain(leaked);
    }

    expect(formatted).toContain("unquoted-query-frag: https://demo.example/it's-live?[REDACTED:QUERY]");
    expect(formatted).toContain("unquoted-frag: https://demo.example/it's-live#[REDACTED:FRAGMENT]");
    expect(formatted).toContain('double-quoted: "https://demo.example/it\'s-live?[REDACTED:QUERY]"');
    expect(formatted).toContain(
      'json-url: {"url":"https://demo.example/it\'s-live?[REDACTED:QUERY]","ok":true}',
    );
    expect(formatted).toContain(
      "backtick-quoted: `https://demo.example/it's-live?[REDACTED:QUERY]`",
    );
    expect(formatted).toContain("query-apostrophe: https://demo.example/live?[REDACTED:QUERY]");
    expect(formatted).toContain(
      "single-quoted: 'https://demo.example/path?[REDACTED:QUERY]', next='visible_after_sq'",
    );
    expect(formatted).toContain(
      "single-quoted-frag: 'https://demo.example/path#[REDACTED:FRAGMENT]' status=ok",
    );

    // End-to-end CommandTunnelAdapter startup failure output MUST also redact both forms.
    const fake = createControlledFakeChild({ exitOnTermDelayMs: 5 });
    const adapter = new CommandTunnelAdapter({
      commandTemplate: "synthetic-tunnel --port {port}",
      urlPattern: /https:\/\/published\.example\.test\/[a-z0-9-]+/i,
      startupTimeoutMs: 2_000,
      spawnImpl: (() => {
        setTimeout(() => {
          fake.stderr.write(
            "Upstream error for https://demo.example/it's-live?room=amber#frag and 'https://demo.example/path?secret=1' next=visible_after_fail\n",
          );
          fake.emitExit(1, null);
        }, 10);
        return fake.proc;
      }) as unknown as typeof spawn,
    });

    let caught: unknown;
    try {
      await adapter.start({ localPort: 4173, streamId: "stream-apostrophe-diag-fail" });
    } catch (err) {
      caught = err;
    }
    expect(caught).toBeInstanceOf(Error);
    const msg = (caught as Error).message;
    expect(msg).not.toContain("room=amber");
    expect(msg).not.toContain("#frag");
    expect(msg).not.toContain("secret=1");
    expect(msg).toContain("https://demo.example/it's-live?[REDACTED:QUERY]");
    expect(msg).toContain("'https://demo.example/path?[REDACTED:QUERY]'");
    expect(msg).toContain("next=visible_after_fail");
  });

  test("PR26 Astra Re-review Finding 3: TunnelDiagnosticLog literal span matching stays bounded on 16 KiB repeated-char input with 1,000 overlapping prefix literals", () => {
    // 1. 1,000 overlapping prefix literals spanning both Aho-Corasick trie (<= 512) and direct (> 512).
    const prefixLiterals: string[] = [];
    for (let len = 4; len < 1004; len += 1) {
      prefixLiterals.push("a".repeat(len));
    }
    const masker = new EnvLiteralMasker(prefixLiterals);

    const repeated16k = "a".repeat(16_384);
    const t0 = Date.now();
    const spans = masker.findSpans(repeated16k, { mergeAdjacent: true });
    expect(spans).toEqual([{ start: 0, end: 16_384 }]);

    const fullLog = new TunnelDiagnosticLog({ literalSecretMasker: masker });
    fullLog.createStreamCollector().push(`${repeated16k}\n`);
    expect(fullLog.format()).toBe("[REDACTED:ENV]");

    // Partially covered 16 KiB line so full-coverage early exit does not short-circuit.
    const partialLog = new TunnelDiagnosticLog({ literalSecretMasker: masker });
    partialLog.createStreamCollector().push(`prefix:${"a".repeat(16_370)}:suffix\n`);
    const partialFormatted = partialLog.format();
    expect(partialFormatted).toBe("prefix:[REDACTED:ENV]:suffix");
    expect(partialFormatted).not.toContain("aaaa");

    // 2. Pure direct-scanned overlapping literals (all > 512 chars) on a partially covered 16 KiB line.
    const directOnlyLiterals: string[] = [];
    for (let len = 520; len < 1020; len += 1) {
      directOnlyLiterals.push("b".repeat(len));
    }
    const directMasker = new EnvLiteralMasker(directOnlyLiterals);
    const directLog = new TunnelDiagnosticLog({ literalSecretMasker: directMasker });
    directLog.createStreamCollector().push(`head:${"b".repeat(16_370)}:tail\n`);
    const directFormatted = directLog.format();
    expect(directFormatted).toBe("head:[REDACTED:ENV]:tail");
    expect(directFormatted).not.toContain("bbbb");

    // 3. Overlapping multiline prefix literals across held lines stay bounded and redact cleanly.
    const multilineLiterals: string[] = [];
    for (let len = 4; len < 260; len += 1) {
      multilineLiterals.push(`ml-hdr\n${"c".repeat(len)}`);
    }
    const multiMasker = new EnvLiteralMasker(multilineLiterals);
    const multiLog = new TunnelDiagnosticLog({ literalSecretMasker: multiMasker });
    multiLog.createStreamCollector().push(`ml-hdr\n${"c".repeat(259)}\n`);
    const multiFormatted = multiLog.format();
    expect(multiFormatted).toBe("[REDACTED:ENV]");
    expect(multiFormatted).not.toContain("ml-hdr");
    expect(multiFormatted).not.toContain("cccc");

    // All three overlapping pathological cases combined should complete well under 2 seconds.
    expect(Date.now() - t0).toBeLessThan(2_000);
  });

  test("PR26 Astra Re-review Finding 4: TunnelDiagnosticLog preserves unredacted multiline prefix window for nested and overlapping multiline secrets", () => {
    // 1. Exact reproduction: nested 2-line and 3-line multiline prefix literals.
    const nestedMasker = new EnvLiteralMasker(["alpha\nbravo", "alpha\nbravo\ncharlie"]);

    // 1a. Full 3-line literal in a single push MUST redact completely (never `[REDACTED:ENV]\ncharlie`).
    const fullSingleLog = new TunnelDiagnosticLog({ literalSecretMasker: nestedMasker });
    fullSingleLog.createStreamCollector().push("alpha\nbravo\ncharlie\n");
    expect(fullSingleLog.format()).toBe("[REDACTED:ENV]");

    // 1b. Line-by-line pushes with prefix/suffix text, including mid-stream format() preview check.
    const fullChunkedLog = new TunnelDiagnosticLog({ literalSecretMasker: nestedMasker });
    const fullChunked = fullChunkedLog.createStreamCollector();
    fullChunked.push("prefix alpha\n");
    expect(fullChunkedLog.format()).toBe("");
    fullChunked.push("bravo\n");
    // Mid-stream: shorter match is already complete so format() previews it safely without mutating held lines.
    expect(fullChunkedLog.format()).toBe("prefix [REDACTED:ENV]");
    expect(fullChunkedLog.format()).not.toContain("alpha");
    expect(fullChunkedLog.format()).not.toContain("bravo");
    fullChunked.push("charlie suffix\n");
    expect(fullChunkedLog.format()).toBe("prefix [REDACTED:ENV] suffix");
    expect(fullChunkedLog.format()).not.toContain("charlie");

    // 2. Non-extending 3rd line: shorter 2-line secret still redacts cleanly and 3rd line is preserved.
    const nonExtendingLog = new TunnelDiagnosticLog({ literalSecretMasker: nestedMasker });
    const nonExtending = nonExtendingLog.createStreamCollector();
    nonExtending.push("alpha\n");
    nonExtending.push("bravo\n");
    nonExtending.push("other\n");
    expect(nonExtendingLog.format()).toBe("[REDACTED:ENV]\nother");

    const nonExtendingAffixLog = new TunnelDiagnosticLog({ literalSecretMasker: nestedMasker });
    nonExtendingAffixLog.createStreamCollector().push("lead alpha\nbravo\nother_tail\n");
    expect(nonExtendingAffixLog.format()).toBe("lead [REDACTED:ENV]\nother_tail");

    // 3. Flush / end-of-stream right after the shorter 2-line secret (no 3rd line arrives).
    const eofShortLog = new TunnelDiagnosticLog({ literalSecretMasker: nestedMasker });
    const eofShort = eofShortLog.createStreamCollector();
    eofShort.push("lead alpha\nbravo\n");
    expect(eofShortLog.format()).toBe("lead [REDACTED:ENV]");
    eofShort.flush();
    expect(eofShortLog.format()).toBe("lead [REDACTED:ENV]");
    expect(eofShortLog.format()).not.toContain("alpha");
    expect(eofShortLog.format()).not.toContain("bravo");

    // 3b. Unmatched partial prefix MUST remain withheld even on flush() (never leak line 1 of a truncated secret).
    const eofPartialLog = new TunnelDiagnosticLog({ literalSecretMasker: nestedMasker });
    const eofPartial = eofPartialLog.createStreamCollector();
    eofPartial.push("lead alpha\n");
    eofPartial.flush();
    expect(eofPartialLog.format()).toBe("");
    expect(eofPartialLog.format()).not.toContain("alpha");

    // 4. 4-line nested prefix with uncovered 3rd line (`alpha\nbravo` + `alpha\nbravo\ncharlie\ndelta`).
    const fourLineMasker = new EnvLiteralMasker([
      "alpha\nbravo",
      "alpha\nbravo\ncharlie\ndelta",
    ]);
    const fourLineEofLog = new TunnelDiagnosticLog({ literalSecretMasker: fourLineMasker });
    const fourLineEof = fourLineEofLog.createStreamCollector();
    fourLineEof.push("alpha\nbravo\ncharlie\n");
    // Uncovered 3rd line `charlie` MUST NOT leak on format() or flush().
    expect(fourLineEofLog.format()).not.toContain("charlie");
    fourLineEof.flush();
    expect(fourLineEofLog.format()).not.toContain("charlie");
    // Completing the 4th line still masks the entire 4-line secret.
    fourLineEof.push("delta\n");
    expect(fourLineEofLog.format()).toBe("[REDACTED:ENV]");

    const fourLineDivergeLog = new TunnelDiagnosticLog({ literalSecretMasker: fourLineMasker });
    fourLineDivergeLog.createStreamCollector().push("alpha\nbravo\ncharlie\nother\n");
    expect(fourLineDivergeLog.format()).toBe("[REDACTED:ENV]\ncharlie\nother");

    // 5. Staggered (non-nested) overlapping multiline secrets (`alpha\nbravo` + `bravo\ncharlie`) + quote continuation.
    const staggeredMasker = new EnvLiteralMasker(["alpha\nbravo", "bravo\ncharlie"]);
    const staggeredFullLog = new TunnelDiagnosticLog({ literalSecretMasker: staggeredMasker });
    staggeredFullLog.createStreamCollector().push("alpha\nbravo\ncharlie\n");
    expect(staggeredFullLog.format()).toBe("[REDACTED:ENV]");

    const staggeredOtherLog = new TunnelDiagnosticLog({ literalSecretMasker: staggeredMasker });
    staggeredOtherLog.createStreamCollector().push("alpha\nbravo\nother\n");
    expect(staggeredOtherLog.format()).toBe("[REDACTED:ENV]\nother");

    const staggeredEofLog = new TunnelDiagnosticLog({ literalSecretMasker: staggeredMasker });
    const staggeredEof = staggeredEofLog.createStreamCollector();
    staggeredEof.push("alpha\nbravo\n");
    expect(staggeredEofLog.format()).toBe("[REDACTED:ENV]");
    staggeredEof.flush();
    expect(staggeredEofLog.format()).toBe("[REDACTED:ENV]");

    const staggeredQuoteLog = new TunnelDiagnosticLog({ literalSecretMasker: staggeredMasker });
    staggeredQuoteLog
      .createStreamCollector()
      .push('PASSWORD="alpha\nbravo\ncharlie\nstill_in_quote"\nstatus: ok\n');
    const staggeredQuoteOut = staggeredQuoteLog.format();
    expect(staggeredQuoteOut).not.toContain("alpha");
    expect(staggeredQuoteOut).not.toContain("bravo");
    expect(staggeredQuoteOut).not.toContain("charlie");
    expect(staggeredQuoteOut).not.toContain("still_in_quote");
    expect(staggeredQuoteOut).toContain("status: ok");

    // 6. Long chained overlapping multiline secrets stay strictly O(N) bounded without suppressing subsequent lines.
    const chainMasker = new EnvLiteralMasker(["alpha\nbravo", "bravo\nalpha"]);
    const chainLog = new TunnelDiagnosticLog({ literalSecretMasker: chainMasker });
    const chainCollector = chainLog.createStreamCollector();
    const chainStart = Date.now();
    chainCollector.push(`${"alpha\nbravo\n".repeat(2_000)}status: ok\n`);
    expect(Date.now() - chainStart).toBeLessThan(2_000);
    expect(chainLog.format()).toBe("[REDACTED:ENV]\nstatus: ok");

    // 7. Long (>512 char) direct-fallback hold prefixes still match 3-line nested secrets cleanly.
    const longLine = "x".repeat(600);
    const longNestedMasker = new EnvLiteralMasker([
      `${longLine}\nbravo`,
      `${longLine}\nbravo\ncharlie`,
    ]);
    const longNestedLog = new TunnelDiagnosticLog({ literalSecretMasker: longNestedMasker });
    longNestedLog.createStreamCollector().push(`${longLine}\nbravo\ncharlie\n`);
    expect(longNestedLog.format()).toBe("[REDACTED:ENV]");
  });

  test("PR26 Astra Re-review Finding 5: TunnelDiagnosticLog merges overlapping multiline and single-line secrets without leaking prefix or suffix", () => {
    // 1. Exact reproduction: multiline secret overlapped by a single-line suffix secret.
    const suffixMasker = new EnvLiteralMasker(["alpha\nbravo", "bravotail"]);
    const suffixSingleLog = new TunnelDiagnosticLog({ literalSecretMasker: suffixMasker });
    suffixSingleLog.createStreamCollector().push("alpha\nbravotail\n");
    expect(suffixSingleLog.format()).toBe("[REDACTED:ENV]");
    expect(suffixSingleLog.format()).not.toContain("tail");

    // 1b. Chunk-split delivery (including mid-word, mid-CRLF, and per-character splits).
    const suffixChunkedLog = new TunnelDiagnosticLog({ literalSecretMasker: suffixMasker });
    const suffixChunked = suffixChunkedLog.createStreamCollector();
    for (const chunk of ["lead al", "pha\r", "\nbra", "vo", "tail end\r\n"]) {
      suffixChunked.push(chunk);
    }
    suffixChunked.flush();
    expect(suffixChunkedLog.format()).toBe("lead [REDACTED:ENV] end");
    expect(suffixChunkedLog.format()).not.toContain("alpha");
    expect(suffixChunkedLog.format()).not.toContain("bravo");
    expect(suffixChunkedLog.format()).not.toContain("tail");

    // 2. Single-line secret overlapping a multiline prefix (`headalpha` + `alpha\nbravo`).
    const prefixMasker = new EnvLiteralMasker(["headalpha", "alpha\nbravo"]);
    const prefixLog = new TunnelDiagnosticLog({ literalSecretMasker: prefixMasker });
    const prefixCollector = prefixLog.createStreamCollector();
    for (const chunk of ["lead head", "alpha\n", "bra", "vo end\n"]) {
      prefixCollector.push(chunk);
    }
    prefixCollector.flush();
    expect(prefixLog.format()).toBe("lead [REDACTED:ENV] end");
    expect(prefixLog.format()).not.toContain("head");
    expect(prefixLog.format()).not.toContain("alpha");
    expect(prefixLog.format()).not.toContain("bravo");

    // 3. Chained overlaps: single-line -> multiline -> single-line, including multi-hop chains.
    const chainMasker = new EnvLiteralMasker([
      "seg111",
      "111headalpha",
      "alpha\nbravo",
      "bravotail",
      "tail222",
    ]);
    const chainLog = new TunnelDiagnosticLog({ literalSecretMasker: chainMasker });
    const chainCollector = chainLog.createStreamCollector();
    for (const chunk of ["x seg", "111head", "alpha\nbra", "votail", "222 y\n"]) {
      chainCollector.push(chunk);
    }
    chainCollector.flush();
    expect(chainLog.format()).toBe("x [REDACTED:ENV] y");

    // 4. Chained overlaps across activeMatch crossing split boundaries.
    const crossingMasker = new EnvLiteralMasker([
      "headalpha",
      "alpha\nbravo",
      "bravo\ncharlie",
      "charlietail",
    ]);
    const crossingLog = new TunnelDiagnosticLog({ literalSecretMasker: crossingMasker });
    const crossingCollector = crossingLog.createStreamCollector();
    crossingCollector.push("lead headalpha\n");
    crossingCollector.push("bravo\n");
    crossingCollector.push("charlietail end\n");
    crossingCollector.flush();
    expect(crossingLog.format()).toBe("lead [REDACTED:ENV] end");

    // 4b. Single-line overlap bridging crossing span into the next hold prefix (`tail\nnext`).
    const bridgeMasker = new EnvLiteralMasker([
      "alpha\nbravo",
      "bravotail",
      "tail\nnext",
      "next_extra",
    ]);
    const bridgeFullLog = new TunnelDiagnosticLog({ literalSecretMasker: bridgeMasker });
    const bridgeFull = bridgeFullLog.createStreamCollector();
    bridgeFull.push("alpha\n");
    bridgeFull.push("bravotail\n");
    // Mid-stream preview: both `alpha\nbravo` and `bravotail` cover the held window cleanly.
    expect(bridgeFullLog.format()).toBe("[REDACTED:ENV]");
    bridgeFull.push("next_extra\n");
    bridgeFull.flush();
    expect(bridgeFullLog.format()).toBe("[REDACTED:ENV]");

    const bridgeDivergeLog = new TunnelDiagnosticLog({ literalSecretMasker: bridgeMasker });
    bridgeDivergeLog.createStreamCollector().push("alpha\nbravotail\nother\n");
    expect(bridgeDivergeLog.format()).toBe("[REDACTED:ENV]\nother");

    // 5. Held longer prefix fully covered by overlapping multiline + single-line secrets at EOF.
    const nestedOverlapMasker = new EnvLiteralMasker([
      "alpha\nbravo",
      "bravotail",
      "alpha\nbravotail\ncharlie",
    ]);
    const nestedEofLog = new TunnelDiagnosticLog({ literalSecretMasker: nestedOverlapMasker });
    const nestedEof = nestedEofLog.createStreamCollector();
    nestedEof.push("alpha\nbravotail\n");
    expect(nestedEofLog.format()).toBe("[REDACTED:ENV]");
    nestedEof.flush();
    expect(nestedEofLog.format()).toBe("[REDACTED:ENV]");

    const nestedExtendLog = new TunnelDiagnosticLog({ literalSecretMasker: nestedOverlapMasker });
    const nestedExtend = nestedExtendLog.createStreamCollector();
    nestedExtend.push("alpha\nbravotail\n");
    expect(nestedExtendLog.format()).toBe("[REDACTED:ENV]");
    nestedExtend.push("charlie\n");
    expect(nestedExtendLog.format()).toBe("[REDACTED:ENV]");

    // 6. Single-line secret overlapping a trailing-newline literal (`headsecret` + `secret\n`).
    const trailingNlMasker = new EnvLiteralMasker(["headsecret", "secret\n"]);
    const trailingNlLog = new TunnelDiagnosticLog({ literalSecretMasker: trailingNlMasker });
    trailingNlLog.createStreamCollector().push("lead headsecret\nnext\n");
    expect(trailingNlLog.format()).toBe("lead [REDACTED:ENV]\nnext");

    // 7. Non-overlapping / adjacent single-line literals remain deferred to per-line structural
    // scrubbing so URI credentials and query params are never exposed.
    const adjacentUriMasker = new EnvLiteralMasker(["alpha\nbravo ", "http"]);
    const adjacentUriLog = new TunnelDiagnosticLog({ literalSecretMasker: adjacentUriMasker });
    adjacentUriLog
      .createStreamCollector()
      .push("alpha\nbravo https://user_lit:pass_secret@example.com/path?tok=val\n");
    const adjacentUriOut = adjacentUriLog.format();
    expect(adjacentUriOut).not.toContain("alpha");
    expect(adjacentUriOut).not.toContain("bravo");
    expect(adjacentUriOut).not.toContain("http");
    expect(adjacentUriOut).not.toContain("user_lit");
    expect(adjacentUriOut).not.toContain("pass_secret");
    expect(adjacentUriOut).not.toContain("tok=val");
    expect(adjacentUriOut).toContain("[REDACTED:CREDENTIALS]");
    expect(adjacentUriOut).toContain("[REDACTED:QUERY]");

    const heldUriMasker = new EnvLiteralMasker(["alpha\nbravo", "user_lit"]);
    const heldUriLog = new TunnelDiagnosticLog({ literalSecretMasker: heldUriMasker });
    heldUriLog
      .createStreamCollector()
      .push("https://user_lit:other_pass@example.com alpha\nfoo alpha\nother\n");
    const heldUriOut = heldUriLog.format();
    expect(heldUriOut).not.toContain("user_lit");
    expect(heldUriOut).not.toContain("other_pass");
    expect(heldUriOut).toContain("[REDACTED:CREDENTIALS]");

    // 8. Long (>512 char direct-scanned) multiline literal overlapping short single-line secrets.
    const longBody = "y".repeat(600);
    const directOverlapMasker = new EnvLiteralMasker([
      "headprefix",
      `prefix${longBody}\nbravo`,
      "bravotail",
    ]);
    const directOverlapLog = new TunnelDiagnosticLog({ literalSecretMasker: directOverlapMasker });
    directOverlapLog.createStreamCollector().push(`lead headprefix${longBody}\nbravotail end\n`);
    expect(directOverlapLog.format()).toBe("lead [REDACTED:ENV] end");
  });

  test("PR26 Astra Re-review Finding 6: merged literal spans never unmask structural passwords, URL credentials/queries, CLI flags, or headers", () => {
    // 1. Reproduction 1: merged literal span consuming `password` key prefix MUST NOT expose `dummy_value`.
    const pwdMasker = new EnvLiteralMasker(["alpha\nbravo", "bravo password"]);
    const pwdSingleLog = new TunnelDiagnosticLog({ literalSecretMasker: pwdMasker });
    pwdSingleLog.createStreamCollector().push("alpha\nbravo password=dummy_value\n");
    const pwdSingleOut = pwdSingleLog.format();
    expect(pwdSingleOut).not.toContain("alpha");
    expect(pwdSingleOut).not.toContain("bravo");
    expect(pwdSingleOut).not.toContain("password");
    expect(pwdSingleOut).not.toContain("dummy_value");
    expect(pwdSingleOut).toContain("[REDACTED:ENV]");
    expect(pwdSingleOut).toContain("[REDACTED:SECRET]");

    // 1b. Chunked delivery for Reproduction 1.
    const pwdChunkedLog = new TunnelDiagnosticLog({ literalSecretMasker: pwdMasker });
    const pwdChunked = pwdChunkedLog.createStreamCollector();
    for (const chunk of ["al", "pha\n", "bra", "vo pass", "word=dummy_value\n"]) {
      pwdChunked.push(chunk);
    }
    pwdChunked.flush();
    const pwdChunkedOut = pwdChunkedLog.format();
    expect(pwdChunkedOut).not.toContain("alpha");
    expect(pwdChunkedOut).not.toContain("bravo");
    expect(pwdChunkedOut).not.toContain("password");
    expect(pwdChunkedOut).not.toContain("dummy_value");

    // 2. Reproduction 2: merged literal span consuming `https` scheme prefix MUST NOT expose
    // URI userinfo credentials or URL query values.
    const urlMasker = new EnvLiteralMasker(["alpha\nbravo", "bravo https"]);
    const urlSingleLog = new TunnelDiagnosticLog({ literalSecretMasker: urlMasker });
    urlSingleLog
      .createStreamCollector()
      .push("alpha\nbravo https://alice:dummy_pass@example.invalid/p?token=dummy_query_secret\n");
    const urlSingleOut = urlSingleLog.format();
    expect(urlSingleOut).not.toContain("alpha");
    expect(urlSingleOut).not.toContain("bravo");
    expect(urlSingleOut).not.toContain("https");
    expect(urlSingleOut).not.toContain("alice");
    expect(urlSingleOut).not.toContain("dummy_pass");
    expect(urlSingleOut).not.toContain("dummy_query_secret");
    expect(urlSingleOut).toContain("[REDACTED:ENV]");
    expect(urlSingleOut).toContain("[REDACTED:CREDENTIALS]");
    expect(urlSingleOut).toContain("[REDACTED:QUERY]");

    // 2b. Chunked delivery for Reproduction 2.
    const urlChunkedLog = new TunnelDiagnosticLog({ literalSecretMasker: urlMasker });
    const urlChunked = urlChunkedLog.createStreamCollector();
    for (const chunk of [
      "alpha\n",
      "bravo htt",
      "ps://alice:dummy_pass@example.invalid/p?",
      "token=dummy_query_secret\n",
    ]) {
      urlChunked.push(chunk);
    }
    urlChunked.flush();
    const urlChunkedOut = urlChunkedLog.format();
    expect(urlChunkedOut).not.toContain("alice");
    expect(urlChunkedOut).not.toContain("dummy_pass");
    expect(urlChunkedOut).not.toContain("dummy_query_secret");

    // 3. Overlapping literal consuming CLI flag, Authorization/Cookie/Bearer header prefixes.
    const cliAndHeaderMasker = new EnvLiteralMasker([
      "alpha\nbravo",
      "bravo --token",
      "bravo Authorization",
      "bravo Cookie",
      "bravo Bearer",
    ]);
    const cliHeaderLog = new TunnelDiagnosticLog({ literalSecretMasker: cliAndHeaderMasker });
    const cliHeader = cliHeaderLog.createStreamCollector();
    cliHeader.push("alpha\nbravo --token dummy_cli_secret\n");
    cliHeader.push('alpha\nbravo Authorization: Digest username="u", response="dummy_digest_secret"\n');
    cliHeader.push("alpha\nbravo Cookie: session=dummy_cookie_secret\n");
    cliHeader.push("alpha\nbravo Bearer dummy_bearer_secret_1234\n");
    cliHeader.flush();
    const cliHeaderOut = cliHeaderLog.format();
    expect(cliHeaderOut).not.toContain("dummy_cli_secret");
    expect(cliHeaderOut).not.toContain("dummy_digest_secret");
    expect(cliHeaderOut).not.toContain("dummy_cookie_secret");
    expect(cliHeaderOut).not.toContain("dummy_bearer_secret_1234");

    // 4. Crossing activeMatch split boundary: URI delimiter eaten on line 0 AND password key eaten on line 2.
    const crossingMasker = new EnvLiteralMasker([
      "@example.invalid\nbravo",
      "bravo\ncharlie",
      "charlie password",
    ]);
    const crossingLog = new TunnelDiagnosticLog({ literalSecretMasker: crossingMasker });
    const crossing = crossingLog.createStreamCollector();
    crossing.push("https://alice:dummy_pass@example.invalid\n");
    crossing.push("bravo\n");
    crossing.push("charlie password=dummy_crossing_val\n");
    crossing.flush();
    const crossingOut = crossingLog.format();
    expect(crossingOut).not.toContain("alice");
    expect(crossingOut).not.toContain("dummy_pass");
    expect(crossingOut).not.toContain("dummy_crossing_val");
    expect(crossingOut).not.toContain("bravo");
    expect(crossingOut).not.toContain("charlie");

    // 5. Cross-line literal overlapping YAML secret continuation header and a disjoint URL literal on the same line.
    const contAndUrlMasker = new EnvLiteralMasker([
      "secret_key:\n  alpha",
      "alpha\nbravo",
      "https://u:p@secret.invalid/p?k=v",
    ]);
    const contAndUrlLog = new TunnelDiagnosticLog({ literalSecretMasker: contAndUrlMasker });
    const contAndUrl = contAndUrlLog.createStreamCollector();
    contAndUrl.push("secret_key:\n  alpha  dummy_cont_tail\nother: ok\n");
    contAndUrl.push("alpha\nbravo https://u:p@secret.invalid/p?k=v\n");
    contAndUrl.flush();
    const contAndUrlOut = contAndUrlLog.format();
    expect(contAndUrlOut).not.toContain("dummy_cont_tail");
    expect(contAndUrlOut).not.toContain("secret.invalid");
    expect(contAndUrlOut).toContain("other: ok");
  });

  test("callback literalSecretMasker mutating syntax tokens fails closed without leaking passwords, URL credentials, headers, or multiline continuations", () => {
    // 1. Exact password reproduction: callback masker replaces "bravo password", breaking KV key recognition.
    const pwMasker = (text: string) => text.replaceAll("bravo password", "[REDACTED:ENV]");
    for (const input of [
      "alpha\nbravo password=dummy_value\n",
      "bravo password=dummy_value\n",
    ]) {
      const pwLog = new TunnelDiagnosticLog({ literalSecretMasker: pwMasker });
      const collector = pwLog.createStreamCollector();
      collector.push(input);
      collector.flush();
      const out = pwLog.format();
      expect(out).not.toContain("dummy_value");
      expect(out).not.toContain("bravo password");
      expect(out).toContain("[REDACTED:ENV]");
      if (input.startsWith("alpha\n")) {
        expect(out).toContain("alpha");
      }
    }

    // 2. Exact URL reproduction: callback masker replaces "bravo https", breaking URL scheme/userinfo/query parsing.
    const urlMasker = (text: string) => text.replaceAll("bravo https", "[REDACTED:ENV]");
    const urlLog = new TunnelDiagnosticLog({ literalSecretMasker: urlMasker });
    const urlCollector = urlLog.createStreamCollector();
    urlCollector.push(
      "alpha\nbravo https://alice:dummy_pass@example.invalid/?token=dummy_secret\n",
    );
    urlCollector.flush();
    const urlOut = urlLog.format();
    expect(urlOut).toContain("alpha");
    expect(urlOut).toContain("[REDACTED:ENV]");
    expect(urlOut).not.toContain("alice");
    expect(urlOut).not.toContain("dummy_pass");
    expect(urlOut).not.toContain("dummy_secret");
    expect(urlOut).not.toContain("bravo https");

    // 3. Multiple callback replacements on one line cannot mask an unredacted secret in the middle.
    const multiMatchMasker = (text: string) =>
      text
        .replaceAll("bravo password", "[REDACTED:ENV]")
        .replaceAll("tail_lit", "[REDACTED:ENV]");
    const multiLog = new TunnelDiagnosticLog({ literalSecretMasker: multiMatchMasker });
    const multiCollector = multiLog.createStreamCollector();
    multiCollector.push("bravo password=dummy_mid_secret tail_lit\n");
    multiCollector.flush();
    const multiOut = multiLog.format();
    expect(multiOut).toBe("[REDACTED:ENV]");
    expect(multiOut).not.toContain("dummy_mid_secret");

    // 4. Post-literal redactors (Authorization, Cookie, Bearer) and CLI flags also fail closed.
    const headerAndCliMasker = (text: string) =>
      text
        .replaceAll("bravo Authorization", "[REDACTED:ENV]")
        .replaceAll("bravo Cookie", "[REDACTED:ENV]")
        .replaceAll("bravo Bearer", "[REDACTED:ENV]")
        .replaceAll("bravo --token", "[REDACTED:ENV]");
    const headerLog = new TunnelDiagnosticLog({ literalSecretMasker: headerAndCliMasker });
    const headerCollector = headerLog.createStreamCollector();
    headerCollector.push('bravo Authorization: Digest username="u", response="dummy_digest_secret"\n');
    headerCollector.push("bravo Cookie: session=dummy_cookie_secret\n");
    headerCollector.push("bravo Bearer dummy_bearer_secret_1234\n");
    headerCollector.push("bravo --token dummy_cli_secret\n");
    headerCollector.flush();
    const headerOut = headerLog.format();
    expect(headerOut).not.toContain("dummy_digest_secret");
    expect(headerOut).not.toContain("dummy_cookie_secret");
    expect(headerOut).not.toContain("dummy_bearer_secret_1234");
    expect(headerOut).not.toContain("dummy_cli_secret");

    // 5. Continuation state (unclosed quotes and indented blocks) derived from original line still holds.
    const contLog = new TunnelDiagnosticLog({ literalSecretMasker: pwMasker });
    const contCollector = contLog.createStreamCollector();
    contCollector.push('bravo password="dummy_line1\ndummy_line2"\nstatus: visible_after_callback_quote\n');
    contCollector.push("bravo password:\n  dummy_block_secret\nstatus: visible_after_callback_block\n");
    contCollector.flush();
    const contOut = contLog.format();
    expect(contOut).not.toContain("dummy_line1");
    expect(contOut).not.toContain("dummy_line2");
    expect(contOut).not.toContain("dummy_block_secret");
    expect(contOut).toContain("status: visible_after_callback_quote");
    expect(contOut).toContain("status: visible_after_callback_block");
  });
});
