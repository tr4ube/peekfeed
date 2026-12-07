import { describe, expect, jest, test } from "bun:test";
import { EventEmitter } from "node:events";
import { PassThrough } from "node:stream";
import {
  chmodSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  rmSync,
  statSync,
  symlinkSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { spawn as realSpawn, type ChildProcess, type spawn } from "node:child_process";
import { createServer } from "node:http";
import { cleanupShareResources, createShutdownHandler } from "../src/cli.ts";
import { SharedStreamSession } from "../src/core/stream.ts";
import { appendUrlPath } from "../src/core/url.ts";
import { handleHostControlRoute, PeekfeedSidecarServer } from "../src/server/http.ts";
import { PeekfeedLauncherServer } from "../src/server/launcher.ts";
import {
  CloudflareTunnelAdapter,
  CommandTunnelAdapter,
  ensureCloudflaredBinary,
  extractTryCloudflareUrl,
  getLocalCloudflaredPath,
  resolveCloudflaredBinary,
  terminateChild,
  trimTrailingUrlPunctuation,
} from "../src/transport/index.ts";
import { formatDiscordShareMessage } from "../src/web/discord.ts";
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
      binaryPath: "/synthetic/cloudflared",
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
      binaryPath: "/synthetic/cloudflared",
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
      binaryPath: "/synthetic/cloudflared",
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
        binaryPath: "/synthetic/missing-cloudflared",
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
      binaryPath: "/synthetic/cloudflared",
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
      binaryPath: "/synthetic/cloudflared",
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

  test("resolveCloudflaredBinary ignores directory and broken-symlink candidates and accepts regular files", () => {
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
      mkdirSync(join(pathDir1, binName), { recursive: true });
      mkdirSync(pathDir2, { recursive: true });
      mkdirSync(pathDir3, { recursive: true });

      if (process.platform !== "win32") {
        // 2. Broken symlink candidate on PATH must be skipped.
        symlinkSync(join(dir, "does-not-exist"), join(pathDir2, binName));
      }

      // 3. Regular file candidate further on PATH must be returned.
      const realFile = join(pathDir3, binName);
      writeFileSync(realFile, "#!/bin/sh\n", "utf8");

      const sep = process.platform === "win32" ? ";" : ":";
      process.env.PATH = `${pathDir1}${sep}${pathDir2}${sep}${pathDir3}`;
      expect(resolveCloudflaredBinary({ workspaceDir })).toBe(realFile);

      // 4. When only directory / broken-symlink candidates exist, returns undefined.
      process.env.PATH = `${pathDir1}${sep}${pathDir2}`;
      expect(resolveCloudflaredBinary({ workspaceDir })).toBeUndefined();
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
        mkdirSync(blockingDir, { recursive: true });

        await expect(ensureCloudflaredBinary({ workspaceDir: wsFail })).rejects.toThrow();
        expect(readdirSync(join(wsFail, ".peekfeed", "bin"))).toEqual(["cloudflared"]);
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
        expected: "https://demo.example.test?mode=live",
        id: "s-direct-query",
      },
      {
        output: "Forwarding https://demo.example.test:8443?mode=live&room=42\n",
        expected: "https://demo.example.test:8443?mode=live&room=42",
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
    expect(handleSplitQuery.publicUrl).toBe("https://demo.example.test?mode=live");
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
        expectedContextUrl: "https://demo.example.test/context.md?mode=live",
      },
      {
        publicUrl: "https://demo.example.test:8443/prefix?mode=live",
        expectedContextUrl: "https://demo.example.test:8443/prefix/context.md?mode=live",
      },
    ];

    for (const { publicUrl, expectedContextUrl } of cases) {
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
        expect(hostState.shareUrl).toBe(publicUrl);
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
        expect(shareState.shareUrl).toBe(publicUrl);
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
      const realHostMetaPath = join(repoRoot, ".peekfeed", "host.json");
      const realHostMetaBefore = existsSync(realHostMetaPath)
        ? readFileSync(realHostMetaPath, "utf8")
        : null;

      const tempRoot = mkdtempSync(join(tmpdir(), "peekfeed-cli-query-url-"));
      const fakeHome = join(tempRoot, "home");
      const fakeWorkspace = join(tempRoot, "workspace");
      mkdirSync(fakeHome, { recursive: true });
      mkdirSync(fakeWorkspace, { recursive: true });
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
            expectedContextUrl: "https://demo.example.test/context.md?mode=live",
          },
          {
            tunnelUrl: "https://demo.example.test:8443/prefix?mode=live",
            expectedContextUrl: "https://demo.example.test:8443/prefix/context.md?mode=live",
          },
        ];

        for (const { tunnelUrl, expectedContextUrl } of cases) {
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
              cwd: fakeWorkspace,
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
              discordShareText: string;
              guestAgentPrompt: string;
              envLiteralsArmed: number;
            };
            expect(payload.shareUrl).toBe(tunnelUrl);
            expect(payload.contextUrl).toBe(expectedContextUrl);
            expect(payload.guestAgentPrompt).toContain(expectedContextUrl);
            expect(payload.discordShareText).toContain(expectedContextUrl);
            expect(payload.contextUrl).not.toContain("?mode=live/context.md");
            expect(payload.envLiteralsArmed).toBe(1);
            // Metadata was written in the isolated synthetic workspace, never in the real repo root.
            expect(existsSync(join(fakeWorkspace, ".peekfeed", "host.json"))).toBe(true);
            const realHostMetaDuring = existsSync(realHostMetaPath)
              ? readFileSync(realHostMetaPath, "utf8")
              : null;
            expect(realHostMetaDuring).toBe(realHostMetaBefore);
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
      } finally {
        rmSync(tempRoot, { recursive: true, force: true });
      }
      const realHostMetaAfter = existsSync(realHostMetaPath)
        ? readFileSync(realHostMetaPath, "utf8")
        : null;
      expect(realHostMetaAfter).toBe(realHostMetaBefore);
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

  test("guest UI inline appendSharePath replaces colliding token/afterSeq while preserving routing params", () => {
    const html = renderGuestUiHtml({ shareUrl: "https://demo.example.test?route=edge1&token=stale" });
    const match = html.match(/function appendSharePath\(urlStr, suffixPath, extraQuery\) \{[\s\S]*?\n    \}/);
    expect(match).not.toBeNull();
    const appendSharePath = new Function(`${match![0]}; return appendSharePath;`)() as (
      urlStr: string,
      suffixPath: string,
      extraQuery?: string,
    ) => string;

    const ctxUrl = new URL(
      appendSharePath(
        "https://demo.example.test?route=edge1&token=stale-tok",
        "/context.md",
        "token=fresh-tok",
      ),
    );
    expect(ctxUrl.pathname).toBe("/context.md");
    expect(ctxUrl.searchParams.get("route")).toBe("edge1");
    expect(ctxUrl.searchParams.getAll("token")).toEqual(["fresh-tok"]);

    const eventsUrl = new URL(
      appendSharePath(
        "https://demo.example.test?route=edge1&afterSeq=0",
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
      binaryPath: "/synthetic/cloudflared",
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
      binaryPath: "/synthetic/cloudflared",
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
      binaryPath: "/synthetic/cloudflared",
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
      binaryPath: "/synthetic/cloudflared",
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

    // Case B: Windows taskkill failure -> rejects (even after leader fallback) and evicts cache for retry.
    let taskkillCalls = 0;
    const fakeWin = createControlledFakeChild({ pid: 7777, exitOnTermDelayMs: 0 });
    const winAdapter = new CommandTunnelAdapter({
      commandTemplate: "synthetic-tunnel --port {port}",
      startupTimeoutMs: 2000,
      spawnImpl: (() => {
        queueMicrotask(() => fakeWin.stdout.write("https://win-retry.example.test\n"));
        return fakeWin.proc;
      }) as unknown as typeof spawn,
      terminateOptions: {
        isWindows: true,
        termGraceMs: 50,
        taskkill: async () => {
          taskkillCalls += 1;
          if (taskkillCalls === 1) {
            return { code: 1 };
          }
          return { code: 0 };
        },
      },
    });
    const winHandle = await winAdapter.start({ localPort: 4173, streamId: "s-win-retry" });
    await expect(winHandle.close()).rejects.toThrow(/process tree.*descendants may still be running/i);
    expect(taskkillCalls).toBe(1);
    expect(fakeWin.signals).toEqual(["SIGTERM"]);

    await winHandle.close();
    expect(taskkillCalls).toBe(2);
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
