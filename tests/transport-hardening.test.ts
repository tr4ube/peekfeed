import { describe, expect, jest, test } from "bun:test";
import { EventEmitter } from "node:events";
import { PassThrough } from "node:stream";
import {
  chmodSync,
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
import { join } from "node:path";
import { spawn as realSpawn, type ChildProcess, type spawn } from "node:child_process";
import { createServer } from "node:http";
import { SharedStreamSession } from "../src/core/stream.ts";
import { appendUrlPath } from "../src/core/url.ts";
import { handleHostControlRoute, PeekfeedSidecarServer } from "../src/server/http.ts";
import {
  CloudflareTunnelAdapter,
  CommandTunnelAdapter,
  ensureCloudflaredBinary,
  getLocalCloudflaredPath,
  resolveCloudflaredBinary,
  terminateChild,
} from "../src/transport/index.ts";
import { formatDiscordShareMessage } from "../src/web/discord.ts";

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
      const tempHome = mkdtempSync(join(tmpdir(), "peekfeed-cli-query-url-"));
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
              "src/cli.ts",
              "share",
              "--demo",
              "--no-tui",
              "--json",
              "--auto",
              "--tunnel-cmd",
              `printf '${tunnelUrl}\\n'; sleep 30`,
            ],
            {
              cwd: process.cwd(),
              env: { ...process.env, HOME: tempHome },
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
            };
            expect(payload.shareUrl).toBe(tunnelUrl);
            expect(payload.contextUrl).toBe(expectedContextUrl);
            expect(payload.guestAgentPrompt).toContain(expectedContextUrl);
            expect(payload.discordShareText).toContain(expectedContextUrl);
            expect(payload.contextUrl).not.toContain("?mode=live/context.md");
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
        rmSync(tempHome, { recursive: true, force: true });
      }
    },
  );
});
