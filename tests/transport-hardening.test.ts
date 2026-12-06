import { describe, expect, test } from "bun:test";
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
import type { ChildProcess, spawn } from "node:child_process";
import {
  CloudflareTunnelAdapter,
  CommandTunnelAdapter,
  ensureCloudflaredBinary,
  getLocalCloudflaredPath,
  resolveCloudflaredBinary,
  terminateChild,
} from "../src/transport/index.ts";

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
  exitOnTermDelayMs?: number | null;
  exitOnKillDelayMs?: number | null;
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

  Object.defineProperty(proc, "stdout", { value: stdout });
  Object.defineProperty(proc, "stderr", { value: stderr });
  Object.defineProperty(proc, "stdin", { value: stdin });
  Object.defineProperty(proc, "exitCode", { get: () => exitCode });
  Object.defineProperty(proc, "signalCode", { get: () => signalCode });
  Object.defineProperty(proc, "killed", { get: () => killed });

  proc.kill = ((signal?: NodeJS.Signals | number) => {
    const sig = (typeof signal === "string" ? signal : "SIGTERM") as NodeJS.Signals;
    signals.push(sig);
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

  test("terminateChild waits bounded grace after SIGKILL when exit never arrives and still destroys stdio", async () => {
    const fake = createControlledFakeChild({
      exitOnTermDelayMs: null,
      exitOnKillDelayMs: null,
    });

    const start = Date.now();
    await terminateChild(fake.proc, { termGraceMs: 25, killGraceMs: 50 });
    const elapsed = Date.now() - start;

    expect(fake.signals).toEqual(["SIGTERM", "SIGKILL"]);
    expect(elapsed).toBeGreaterThanOrEqual(60);
    expect(fake.stdout.destroyed).toBe(true);
    expect(fake.stderr.destroyed).toBe(true);
    expect(fake.stdin.destroyed).toBe(true);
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

  test("CloudflareTunnelAdapter.start settles promptly on spawn error when kill returns false", async () => {
    const dir = mkdtempSync(join(tmpdir(), "peekfeed-cf-spawn-err-"));
    try {
      const adapter = new CloudflareTunnelAdapter({
        binaryPath: join(dir, "does-not-exist-cloudflared"),
        startupTimeoutMs: 5000,
      });
      const started = Date.now();
      await expect(adapter.start({ localPort: 4173, streamId: "s-cf-enoent" })).rejects.toThrow(
        /Failed to launch cloudflared/,
      );
      expect(Date.now() - started).toBeLessThan(500);
    } finally {
      rmSync(dir, { recursive: true, force: true });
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

  test("resolves single-chunk URL without trailing newline via settle timer or stream end", async () => {
    // Case A: stream remains open with no trailing newline -> settle timer resolves.
    const fakeOpen = createControlledFakeChild({ exitOnTermDelayMs: 5 });
    const adapterOpen = new CommandTunnelAdapter({
      commandTemplate: "synthetic-tunnel --port {port}",
      startupTimeoutMs: 2000,
      spawnImpl: (() => {
        setTimeout(() => fakeOpen.stdout.write("https://no-newline.example.test"), 5);
        return fakeOpen.proc;
      }) as unknown as typeof spawn,
    });
    const handleOpen = await adapterOpen.start({ localPort: 4173, streamId: "s-no-nl" });
    expect(handleOpen.publicUrl).toBe("https://no-newline.example.test");
    await handleOpen.close();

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
