import { describe, expect, test } from "bun:test";
import { EventEmitter } from "node:events";
import { PassThrough } from "node:stream";
import { existsSync, mkdtempSync, readdirSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { execFileSync, spawn as nodeSpawn, type ChildProcess, type spawn } from "node:child_process";
import { createShareCleanup, createShareShutdown, handleShareStartupFailure } from "../src/cli.ts";
import { SharedStreamSession } from "../src/core/stream.ts";
import {
  resolveWindowsPowerShellPath,
  resolveWindowsSystemExecutable,
  runTaskkill,
  signalGroup,
  terminate,
  WINDOWS_JOB_SUPERVISOR_SCRIPT,
  type ProcessKillFn,
  type WindowsProcessTreeHandle,
} from "../src/transport/command.ts";
import { PeekfeedSidecarServer } from "../src/server/http.ts";
import {
  CloudflareTunnelAdapter,
  CommandTunnelAdapter,
  extractTryCloudflareUrl,
  type TransportErrorWithPendingHandle,
} from "../src/transport/index.ts";

function createFakeChild() {
  const proc = new EventEmitter() as ChildProcess;
  const stdout = new PassThrough();
  const stderr = new PassThrough();
  let killedSignal: string | undefined;
  let exitCode: number | null = null;

  Object.defineProperty(proc, "stdout", { value: stdout });
  Object.defineProperty(proc, "stderr", { value: stderr });
  Object.defineProperty(proc, "exitCode", { get: () => exitCode });
  Object.defineProperty(proc, "killed", { get: () => killedSignal !== undefined });
  proc.kill = ((signal?: NodeJS.Signals | number) => {
    killedSignal = String(signal ?? "SIGTERM");
    exitCode = 0;
    queueMicrotask(() => proc.emit("exit", 0, killedSignal));
    return true;
  }) as ChildProcess["kill"];

  return { proc, stdout, stderr, getKilledSignal: () => killedSignal };
}

describe("Pluggable online tunnel transports & remote host-admin lockdown", () => {
  test("CloudflareTunnelAdapter extracts trycloudflare URL from stderr and cleanly terminates process on close", async () => {
    const fake = createFakeChild();
    const spawnStub = (() => {
      setTimeout(() => {
        fake.stderr.write("INF +---------------------------------------------------+\n");
        fake.stderr.write("INF |  https://gentle-breeze-42.trycloudflare.com       |\n");
        fake.stderr.write("INF +---------------------------------------------------+\n");
      }, 15);
      return fake.proc;
    }) as unknown as typeof spawn;

    const adapter = new CloudflareTunnelAdapter({
      binaryPath: process.execPath,
      startupTimeoutMs: 2000,
      spawnImpl: spawnStub,
    });

    const handle = await adapter.start({ localPort: 4173, streamId: "s-1" });
    expect(handle.mode).toBe("local_tunnel");
    expect(handle.publicUrl).toBe("https://gentle-breeze-42.trycloudflare.com");

    await handle.close();
    expect(fake.getKilledSignal()).toBe("SIGTERM");
  });

  test("extractTryCloudflareUrl parses Cloudflare Quick Tunnel URLs reliably", () => {
    expect(
      extractTryCloudflareUrl("Your quick tunnel is at https://hello-world-123.trycloudflare.com !"),
    ).toBe("https://hello-world-123.trycloudflare.com");
    expect(extractTryCloudflareUrl("no url here")).toBeUndefined();
  });

  test("CommandTunnelAdapter launches custom tunnel command with {port} substitution", async () => {
    const fake = createFakeChild();
    let seenCommand = "";
    const spawnStub = ((cmd: string) => {
      seenCommand = cmd;
      setTimeout(() => {
        fake.stdout.write("Forwarding https://demo-custom.example.dev -> http://127.0.0.1:4173\n");
      }, 10);
      return fake.proc;
    }) as unknown as typeof spawn;

    const adapter = new CommandTunnelAdapter({
      commandTemplate: "my-tunnel --port {port}",
      startupTimeoutMs: 2000,
      spawnImpl: spawnStub,
    });

    const handle = await adapter.start({ localPort: 4173, streamId: "s-2" });
    expect(seenCommand).toBe("my-tunnel --port 4173");
    expect(handle.publicUrl).toBe("https://demo-custom.example.dev");
    await handle.close();
    expect(fake.getKilledSignal()).toBe("SIGTERM");
  });

  test("CommandTunnelAdapter validates streamId and localPort before invoking spawn", async () => {
    let spawnCalls = 0;
    let seenCommand = "";
    const spawnStub = ((cmd: string) => {
      spawnCalls += 1;
      seenCommand = cmd;
      const fake = createFakeChild();
      setTimeout(() => {
        fake.stdout.write("Forwarding https://demo-valid.example.dev\n");
      }, 10);
      return fake.proc;
    }) as unknown as typeof spawn;

    const adapter = new CommandTunnelAdapter({
      commandTemplate: "my-tunnel --port {port} --stream {streamId}",
      startupTimeoutMs: 2000,
      spawnImpl: spawnStub,
    });

    const invalidStreamIds: unknown[] = [
      "",
      "-",
      "--",
      "-v",
      "--option",
      "--config=/tmp/evil",
      "foo; echo pwn",
      "$(id)",
      "a`whoami`b",
      "bad space",
      "line1\nline2",
      "a|b",
      "a&b",
      "x".repeat(129),
      123,
      null,
      undefined,
    ];
    for (const badId of invalidStreamIds) {
      await expect(
        adapter.start({ localPort: 4173, streamId: badId as string }),
      ).rejects.toThrow(/Invalid streamId/i);
    }

    const invalidPorts: unknown[] = [
      0,
      -1,
      65536,
      70000,
      Number.NaN,
      Number.POSITIVE_INFINITY,
      4173.5,
      "8080; id",
      null,
      undefined,
    ];
    for (const badPort of invalidPorts) {
      await expect(
        adapter.start({ localPort: badPort as number, streamId: "valid-stream_1.0" }),
      ).rejects.toThrow(/Invalid localPort/i);
    }

    expect(spawnCalls).toBe(0);

    // Valid values pass validation and invoke spawn once.
    const handle = await adapter.start({ localPort: 4173, streamId: "valid-stream_1.0" });
    expect(spawnCalls).toBe(1);
    expect(seenCommand).toBe("my-tunnel --port 4173 --stream valid-stream_1.0");
    expect(handle.publicUrl).toBe("https://demo-valid.example.dev");
    await handle.close();
  });

  test("CommandTunnelAdapter rejects leading-hyphen streamIds before spawning positional command templates", async () => {
    let spawnCalls = 0;
    const spawnStub = (() => {
      spawnCalls += 1;
      throw new Error("spawn must not be invoked for option-like streamId");
    }) as unknown as typeof spawn;

    const adapter = new CommandTunnelAdapter({
      commandTemplate: "my-tunnel {port} {streamId}",
      startupTimeoutMs: 2000,
      spawnImpl: spawnStub,
    });

    for (const optionLikeId of ["-", "--", "-p", "--exec", "--config=synthetic"]) {
      await expect(
        adapter.start({ localPort: 4173, streamId: optionLikeId }),
      ).rejects.toThrow(/Invalid streamId/i);
    }
    expect(spawnCalls).toBe(0);
  });

  test("CommandTunnelAdapter shares an in-flight failed close() attempt and retries cleanly on a subsequent close()", async () => {
    const fake = createFakeChild();
    const spawnStub = (() => {
      setTimeout(() => {
        fake.stdout.write("https://retry-demo.example.dev\n");
      }, 10);
      return fake.proc;
    }) as unknown as typeof spawn;

    let attempts = 0;
    let releaseFirstAttempt!: () => void;
    const firstGate = new Promise<void>((resolve) => {
      releaseFirstAttempt = resolve;
    });

    const adapter = new CommandTunnelAdapter({
      commandTemplate: "my-tunnel --port {port}",
      startupTimeoutMs: 2000,
      spawnImpl: spawnStub,
      terminateImpl: async () => {
        attempts += 1;
        if (attempts === 1) {
          await firstGate;
          throw new Error("transient teardown failure");
        }
      },
    });

    const handle = await adapter.start({ localPort: 4173, streamId: "s-retry" });

    // Two concurrent close() calls share the exact same in-flight attempt.
    const first = handle.close();
    const second = handle.close();
    expect(second).toBe(first);
    expect(attempts).toBe(1);

    releaseFirstAttempt();
    await expect(first).rejects.toThrow(/transient teardown failure/);
    await expect(second).rejects.toThrow(/transient teardown failure/);

    // Subsequent close() retries teardown and succeeds.
    const third = handle.close();
    expect(third).not.toBe(first);
    await third;
    expect(attempts).toBe(2);

    // Once teardown succeeds, subsequent close() calls reuse the resolved promise.
    const fourth = handle.close();
    expect(fourth).toBe(third);
    await fourth;
    expect(attempts).toBe(2);
  });

  test("Sidecar blocks /host and /api/host/* when request comes through external tunnel proxy headers even with valid hostToken", async () => {
    const session = new SharedStreamSession({
      publisher: { kind: "claude" },
      admissionMode: "auto",
    });
    const sidecar = new PeekfeedSidecarServer({ session, port: 0 });
    const { localUrl } = await sidecar.start();

    try {
      // Local direct access with hostToken succeeds
      const localOk = await fetch(`${localUrl}/api/host/state`, {
        headers: { Authorization: `Bearer ${sidecar.hostToken}` },
      });
      expect(localOk.status).toBe(200);

      // Tunnel-forwarded request (Cloudflare headers) with the exact same valid hostToken MUST be rejected (403)
      const cfBlocked = await fetch(`${localUrl}/api/host/state`, {
        headers: {
          Authorization: `Bearer ${sidecar.hostToken}`,
          "CF-Connecting-IP": "203.0.113.10",
          "X-Forwarded-For": "203.0.113.10",
        },
      });
      expect(cfBlocked.status).toBe(403);

      const cfHostUiBlocked = await fetch(
        `${localUrl}/host?token=${encodeURIComponent(sidecar.hostToken)}`,
        {
          headers: { "CF-Connecting-IP": "203.0.113.10" },
        },
      );
      expect(cfHostUiBlocked.status).toBe(403);

      // Guest endpoints still work cleanly through the tunnel headers
      const guestInfoOk = await fetch(`${localUrl}/api/info`, {
        headers: { "CF-Connecting-IP": "203.0.113.10" },
      });
      expect(guestInfoOk.status).toBe(200);
    } finally {
      await sidecar.close();
    }
  });
});

function pidAlive(pid: number): boolean {
  try {
    process.kill(pid, 0);
  } catch {
    return false;
  }
  try {
    // A zombie that nobody reaped (e.g. container without an init) counts as dead.
    const stat = readFileSync(`/proc/${pid}/stat`, "utf8");
    if (stat.slice(stat.lastIndexOf(")") + 2, stat.lastIndexOf(")") + 3) === "Z") return false;
  } catch {
    // no /proc: trust kill(0)
  }
  return true;
}

async function waitFor(cond: () => boolean, timeoutMs: number): Promise<boolean> {
  const deadline = Date.now() + timeoutMs;
  while (!cond()) {
    if (Date.now() >= deadline) return false;
    await new Promise((r) => setTimeout(r, 20));
  }
  return true;
}

function readPid(file: string): number {
  return Number.parseInt(readFileSync(file, "utf8").trim(), 10);
}

const posixTest = process.platform === "win32" ? test.skip : test;

describe("CommandTunnelAdapter process-group cleanup (synthetic)", () => {
  posixTest("close() terminates the shell wrapper AND its long-running grandchild", async () => {
    const dir = mkdtempSync(join(tmpdir(), "peekfeed-pg-"));
    const wrapperPidFile = join(dir, "wrapper.pid");
    const childPidFile = join(dir, "child.pid");
    let childPid = 0;
    try {
      const adapter = new CommandTunnelAdapter({
        commandTemplate: `sleep 30 & echo $! > '${childPidFile}'; echo $$ > '${wrapperPidFile}'; echo https://synthetic.example.test; wait`,
        startupTimeoutMs: 5000,
      });
      const handle = await adapter.start({ localPort: 4173, streamId: "s-pg" });
      expect(handle.publicUrl).toBe("https://synthetic.example.test");

      const wrapperPid = readPid(wrapperPidFile);
      childPid = readPid(childPidFile);
      expect(pidAlive(wrapperPid)).toBe(true);
      expect(pidAlive(childPid)).toBe(true);

      await handle.close();
      // close() resolving means teardown was verified: both processes must already be dead.
      expect(pidAlive(wrapperPid)).toBe(false);
      expect(pidAlive(childPid)).toBe(false);

      // idempotent, never throws
      await handle.close();
    } finally {
      if (childPid && pidAlive(childPid)) process.kill(childPid, "SIGKILL");
      rmSync(dir, { recursive: true, force: true });
    }
  });

  posixTest("startup timeout terminates the whole process group", async () => {
    const dir = mkdtempSync(join(tmpdir(), "peekfeed-pg-"));
    const childPidFile = join(dir, "child.pid");
    let childPid = 0;
    try {
      const adapter = new CommandTunnelAdapter({
        commandTemplate: `sleep 30 & echo $! > '${childPidFile}'; wait`,
        startupTimeoutMs: 400,
      });
      await expect(adapter.start({ localPort: 4173, streamId: "s-pg2" })).rejects.toThrow(/Timed out/);
      childPid = readPid(childPidFile);
      expect(await waitFor(() => !pidAlive(childPid), 3000)).toBe(true);
    } finally {
      if (childPid && pidAlive(childPid)) process.kill(childPid, "SIGKILL");
      rmSync(dir, { recursive: true, force: true });
    }
  });

  posixTest("early wrapper exit leaves no orphaned grandchild", async () => {
    const dir = mkdtempSync(join(tmpdir(), "peekfeed-pg-"));
    const childPidFile = join(dir, "child.pid");
    let childPid = 0;
    try {
      const adapter = new CommandTunnelAdapter({
        commandTemplate: `sleep 30 & echo $! > '${childPidFile}'; exit 3`,
        startupTimeoutMs: 5000,
      });
      await expect(adapter.start({ localPort: 4173, streamId: "s-pg3" })).rejects.toThrow(/exited early/);
      childPid = readPid(childPidFile);
      expect(await waitFor(() => !pidAlive(childPid), 3000)).toBe(true);
    } finally {
      if (childPid && pidAlive(childPid)) process.kill(childPid, "SIGKILL");
      rmSync(dir, { recursive: true, force: true });
    }
  });

  posixTest("close() kills a surviving worker after startup succeeded and the wrapper exited", async () => {
    const dir = mkdtempSync(join(tmpdir(), "peekfeed-pg-"));
    const wrapperPidFile = join(dir, "wrapper.pid");
    const childPidFile = join(dir, "child.pid");
    let childPid = 0;
    try {
      const adapter = new CommandTunnelAdapter({
        commandTemplate: `sleep 30 & echo $! > '${childPidFile}'; echo $$ > '${wrapperPidFile}'; echo https://synthetic.example.test`,
        startupTimeoutMs: 5000,
      });
      const handle = await adapter.start({ localPort: 4173, streamId: "s-pg4" });
      expect(handle.publicUrl).toBe("https://synthetic.example.test");

      const wrapperPid = readPid(wrapperPidFile);
      childPid = readPid(childPidFile);
      expect(await waitFor(() => !pidAlive(wrapperPid), 3000)).toBe(true);
      expect(pidAlive(childPid)).toBe(true);

      await handle.close();
      expect(await waitFor(() => !pidAlive(childPid), 3000)).toBe(true);
    } finally {
      if (childPid && pidAlive(childPid)) process.kill(childPid, "SIGKILL");
      rmSync(dir, { recursive: true, force: true });
    }
  });

  posixTest("concurrent close() calls share one teardown promise and none resolves early", async () => {
    const dir = mkdtempSync(join(tmpdir(), "peekfeed-pg-"));
    const childPidFile = join(dir, "child.pid");
    let childPid = 0;
    try {
      const adapter = new CommandTunnelAdapter({
        commandTemplate: `sleep 30 & echo $! > '${childPidFile}'; echo https://synthetic.example.test; wait`,
        startupTimeoutMs: 5000,
      });
      const handle = await adapter.start({ localPort: 4173, streamId: "s-pg5" });
      childPid = readPid(childPidFile);
      expect(pidAlive(childPid)).toBe(true);

      const first = handle.close();
      const second = handle.close();
      expect(second).toBe(first);
      // Whichever caller resolves, the worker must already be gone.
      await second;
      expect(pidAlive(childPid)).toBe(false);
      await first;
      expect(handle.close()).toBe(first);
    } finally {
      if (childPid && pidAlive(childPid)) process.kill(childPid, "SIGKILL");
      rmSync(dir, { recursive: true, force: true });
    }
  });

  posixTest("startup timeout rejection happens only after the group is already gone", async () => {
    const dir = mkdtempSync(join(tmpdir(), "peekfeed-pg-"));
    const childPidFile = join(dir, "child.pid");
    let childPid = 0;
    try {
      const adapter = new CommandTunnelAdapter({
        commandTemplate: `sleep 30 & echo $! > '${childPidFile}'; wait`,
        startupTimeoutMs: 400,
      });
      await expect(adapter.start({ localPort: 4173, streamId: "s-pg6" })).rejects.toThrow(/Timed out/);
      childPid = readPid(childPidFile);
      // No polling: cleanup must have completed before start() rejected.
      expect(pidAlive(childPid)).toBe(false);
    } finally {
      if (childPid && pidAlive(childPid)) process.kill(childPid, "SIGKILL");
      rmSync(dir, { recursive: true, force: true });
    }
  });
});

describe("terminate() Windows branch (injected taskkill)", () => {
  const fakeChild = (exited: boolean) => {
    const killed: string[] = [];
    const child = {
      pid: 4242,
      exitCode: exited ? 0 : null,
      signalCode: null,
      stdout: null,
      stderr: null,
      stdin: null,
      kill: () => {
        killed.push("kill");
        (child as any).exitCode = 1;
        return true;
      },
      once: (_e: string, cb: () => void) => queueMicrotask(cb),
    } as any;
    return { child, killed };
  };
  const win = (taskkill: any) => ({ isWindows: true, taskkill });

  test("shell-wrapped leader already gone at start rejects without calling taskkill (avoids recycled PID)", async () => {
    const { child, killed } = fakeChild(true);
    let taskkillCalls = 0;
    const taskkill = async () => {
      taskkillCalls += 1;
      return { code: 0 };
    };
    await expect(terminate(child, () => false, win(taskkill))).rejects.toThrow(
      /Failed to confirm tunnel process tree termination.*already exited/i,
    );
    expect(taskkillCalls).toBe(0);
    expect(killed).toEqual([]);
  });

  test("leader already exited with non-zero code or signalCode fails closed without invoking taskkill", async () => {
    const { child: nonZeroChild } = fakeChild(true);
    (nonZeroChild as any).exitCode = 3;
    let taskkillCalls = 0;
    await expect(
      terminate(
        nonZeroChild,
        () => false,
        win(async () => {
          taskkillCalls += 1;
          return { code: 0 };
        }),
      ),
    ).rejects.toThrow(/Failed to confirm tunnel process tree termination.*already exited/i);
    expect(taskkillCalls).toBe(0);

    const { child: signaledChild } = fakeChild(false);
    (signaledChild as any).signalCode = "SIGTERM";
    await expect(
      terminate(
        signaledChild,
        () => false,
        win(async () => {
          taskkillCalls += 1;
          return { code: 0 };
        }),
      ),
    ).rejects.toThrow(/Failed to confirm tunnel process tree termination.*already exited/i);
    expect(taskkillCalls).toBe(0);
  });

  test("non-shell direct child already gone at start resolves cleanly without calling taskkill", async () => {
    const { child, killed } = fakeChild(true);
    let taskkillCalls = 0;
    await terminate(child, () => false, {
      isWindows: true,
      shellWrapped: false,
      taskkill: async () => {
        taskkillCalls += 1;
        return { code: 0 };
      },
    });
    expect(taskkillCalls).toBe(0);
    expect(killed).toEqual([]);
  });

  test("shell-wrapped leader exits while taskkill is starting (exit code 128): rejects because descendants may still be alive", async () => {
    const { child, killed } = fakeChild(false);
    let taskkillCalls = 0;
    const taskkill = async () => {
      taskkillCalls += 1;
      // Simulate the shell wrapper exiting right as `taskkill /T /F` starts, so taskkill reports PID not found (128).
      (child as any).exitCode = 0;
      return { code: 128 };
    };
    await expect(terminate(child, () => false, win(taskkill))).rejects.toThrow(
      /Failed to confirm tunnel process tree termination.*taskkill exit code 128/i,
    );
    expect(taskkillCalls).toBe(1);
    expect(killed).toEqual([]);
  });

  test("non-shell direct child exits while taskkill is starting (exit code 128): resolves cleanly", async () => {
    const { child, killed } = fakeChild(false);
    let taskkillCalls = 0;
    await terminate(child, () => false, {
      isWindows: true,
      shellWrapped: false,
      taskkill: async () => {
        taskkillCalls += 1;
        (child as any).exitCode = 0;
        return { code: 128 };
      },
    });
    expect(taskkillCalls).toBe(1);
    expect(killed).toEqual([]);
  });

  test("leader exits DURING a failing taskkill: tree-kill failure still rejects", async () => {
    const { child, killed } = fakeChild(false);
    const taskkill = async () => {
      (child as any).exitCode = 0;
      return { code: 1 };
    };
    await expect(terminate(child, () => false, win(taskkill))).rejects.toThrow(/taskkill/);
    expect(killed).toEqual([]);
  });

  test("leader alive + taskkill error preserves live leader without calling child.kill() so retry can succeed", async () => {
    const { child, killed } = fakeChild(false);
    let attempts = 0;
    const taskkill = async () => {
      attempts += 1;
      if (attempts === 1) {
        return { code: null, error: new Error("boom") };
      }
      (child as any).exitCode = 0;
      return { code: 0 };
    };
    await expect(terminate(child, () => false, win(taskkill))).rejects.toThrow(/taskkill error: boom/i);
    expect(killed).toEqual([]);
    expect(child.exitCode).toBeNull();

    // Retry while leader is still alive succeeds cleanly.
    await terminate(child, () => false, win(taskkill));
    expect(attempts).toBe(2);
    expect(killed).toEqual([]);
  });

  test("leader alive + taskkill non-zero exit preserves live leader without calling child.kill() so retry can succeed", async () => {
    const { child, killed } = fakeChild(false);
    let attempts = 0;
    const taskkill = async () => {
      attempts += 1;
      if (attempts === 1) {
        return { code: 1 };
      }
      (child as any).exitCode = 0;
      return { code: 0 };
    };
    await expect(terminate(child, () => false, win(taskkill))).rejects.toThrow(/taskkill exit code 1/i);
    expect(killed).toEqual([]);
    expect(child.exitCode).toBeNull();

    await terminate(child, () => false, win(taskkill));
    expect(attempts).toBe(2);
    expect(killed).toEqual([]);
  });

  posixTest("Windows taskkill failure preserves live shell leader instead of orphaning surviving descendants", async () => {
    const dir = mkdtempSync(join(tmpdir(), "peekfeed-win-fallback-"));
    const childPidFile = join(dir, "descendant.pid");
    let descendantPid = 0;
    const shellProc = nodeSpawn(
      `sleep 30 & echo $! > '${childPidFile}'; wait`,
      {
        shell: true,
        stdio: "ignore",
      },
    );
    try {
      expect(await waitFor(() => {
        try {
          descendantPid = readPid(childPidFile);
          return Number.isFinite(descendantPid) && descendantPid > 0;
        } catch {
          return false;
        }
      }, 3000)).toBe(true);
      expect(pidAlive(descendantPid)).toBe(true);

      let taskkillCalls = 0;
      await expect(
        terminate(
          shellProc,
          () => false,
          win(async () => {
            taskkillCalls += 1;
            return { code: 1 };
          }),
        ),
      ).rejects.toThrow(/Failed to terminate tunnel process tree.*taskkill exit code 1/i);

      // The live shell leader MUST stay alive (not killed via child.kill()) so retries remain possible.
      expect(taskkillCalls).toBe(1);
      expect(shellProc.exitCode).toBeNull();
      expect(shellProc.signalCode).toBeNull();
      expect(pidAlive(descendantPid)).toBe(true);

      // Retry succeeds once taskkill terminates the tree.
      await terminate(
        shellProc,
        () => false,
        win(async () => {
          taskkillCalls += 1;
          try {
            process.kill(descendantPid, "SIGKILL");
          } catch {
            // ignore
          }
          shellProc.kill("SIGKILL");
          return { code: 0 };
        }),
      );
      expect(taskkillCalls).toBe(2);
    } finally {
      if (shellProc.exitCode === null && !shellProc.signalCode) {
        try {
          shellProc.kill("SIGKILL");
        } catch {
          // ignore
        }
      }
      if (descendantPid && pidAlive(descendantPid)) {
        try {
          process.kill(descendantPid, "SIGKILL");
        } catch {
          // ignore
        }
      }
      rmSync(dir, { recursive: true, force: true });
    }
  });

  test("Windows process-tree handle: failed command with NO descendants resolves teardown and lets runShare() exit cleanly without retry keep-alive", async () => {
    let pendingTransportHandle: { close: () => Promise<void> } | undefined;
    let emptyChecks = 0;
    let terminateTreeCalls = 0;

    const createWinProc = () => {
      const proc = new EventEmitter() as ChildProcess;
      const stdout = new PassThrough();
      const stderr = new PassThrough();
      let exitCode: number | null = null;
      let killCalls = 0;
      Object.defineProperty(proc, "pid", { value: 41001 });
      Object.defineProperty(proc, "stdout", { value: stdout });
      Object.defineProperty(proc, "stderr", { value: stderr });
      Object.defineProperty(proc, "exitCode", { get: () => exitCode });
      Object.defineProperty(proc, "signalCode", { get: () => null });
      proc.kill = (() => {
        killCalls += 1;
        return true;
      }) as ChildProcess["kill"];
      setTimeout(() => {
        stderr.write("command not found: nonexistent-tunnel\n");
        stderr.end();
        stdout.end();
        exitCode = 1;
        proc.emit("exit", 1, null);
      }, 5);
      return { proc, getKillCalls: () => killCalls };
    };

    const { proc, getKillCalls } = createWinProc();
    const adapter = new CommandTunnelAdapter({
      commandTemplate: "nonexistent-tunnel --port {port}",
      isWindows: true,
      spawnImpl: (() => proc) as unknown as typeof spawn,
      createWindowsTreeHandle: (): WindowsProcessTreeHandle => ({
        isTreeEmpty: () => {
          emptyChecks += 1;
          return true; // No descendants left after shell exit.
        },
        terminateTree: async () => {
          terminateTreeCalls += 1;
        },
      }),
    });

    let startupErr: Error | undefined;
    try {
      await adapter.start({
        localPort: 4173,
        streamId: "win-no-descendants",
        onPendingHandle: (handle) => {
          pendingTransportHandle = handle;
        },
      });
    } catch (err) {
      startupErr = err as Error;
    }

    expect(startupErr).toBeDefined();
    expect(startupErr!.message).toContain("Tunnel command exited early (code=1)");
    expect(startupErr!.message).not.toMatch(/recycled PID|Failed to confirm/i);
    expect(emptyChecks).toBeGreaterThanOrEqual(1);
    expect(terminateTreeCalls).toBe(0);
    expect(getKillCalls()).toBe(0);

    // Wire through runShare()'s exact cleanup/shutdown/startup-failure state machine.
    let retainedCount = 0;
    let completedExitCode: number | undefined;
    let exitedCode: number | undefined;
    let recordedStartupError: Error | undefined;
    const errors: string[] = [];

    const cleanup = createShareCleanup(() => ({
      guestSidecar: { stopAndTerminate: () => {}, close: async () => {} },
      hostServer: { stopAndTerminate: () => {}, close: async () => {} },
      adapterStops: [],
      transportHandle: pendingTransportHandle,
    }));
    const shutdown = createShareShutdown({
      cleanup,
      successExitCode: () => (recordedStartupError ? 1 : 0),
      onComplete: (code) => {
        completedExitCode = code;
      },
      onFailureRetained: () => {
        retainedCount += 1;
      },
      onError: (msg) => errors.push(msg),
      exit: (code) => {
        exitedCode = code;
      },
    });

    await handleShareStartupFailure({
      error: startupErr,
      shutdownTriggeredBySignal: false,
      startupAborted: false,
      markStartupError: (e) => {
        recordedStartupError = e;
      },
      shutdown,
      onError: (msg) => errors.push(msg),
    });

    expect(retainedCount).toBe(0);
    expect(completedExitCode).toBe(1);
    expect(exitedCode).toBe(1);
  });

  test("Windows process-tree handle: failed command with surviving descendants retries teardown cleanly after transient failure", async () => {
    let pendingTransportHandle: { close: () => Promise<void> } | undefined;
    let descendantAlive = true;
    let terminateAttempts = 0;
    let killCalls = 0;

    const proc = new EventEmitter() as ChildProcess;
    const stdout = new PassThrough();
    const stderr = new PassThrough();
    let exitCode: number | null = null;
    Object.defineProperty(proc, "pid", { value: 41002 });
    Object.defineProperty(proc, "stdout", { value: stdout });
    Object.defineProperty(proc, "stderr", { value: stderr });
    Object.defineProperty(proc, "exitCode", { get: () => exitCode });
    Object.defineProperty(proc, "signalCode", { get: () => null });
    proc.kill = (() => {
      killCalls += 1;
      return true;
    }) as ChildProcess["kill"];
    setTimeout(() => {
      stderr.write("spawned detached child before failing\n");
      stderr.end();
      stdout.end();
      exitCode = 1;
      proc.emit("exit", 1, null);
    }, 5);

    const adapter = new CommandTunnelAdapter({
      commandTemplate: "detached-child-tunnel --port {port}",
      isWindows: true,
      spawnImpl: (() => proc) as unknown as typeof spawn,
      createWindowsTreeHandle: (): WindowsProcessTreeHandle => ({
        isTreeEmpty: () => !descendantAlive,
        terminateTree: async () => {
          terminateAttempts += 1;
          if (terminateAttempts <= 2) {
            throw new Error(`transient job terminate failure #${terminateAttempts}`);
          }
          descendantAlive = false;
        },
      }),
    });

    let startupErr: Error | undefined;
    try {
      await adapter.start({
        localPort: 4173,
        streamId: "win-surviving-descendant",
        onPendingHandle: (handle) => {
          pendingTransportHandle = handle;
        },
      });
    } catch (err) {
      startupErr = err as Error;
    }

    // Attempt 1 ran inside adapter.start()'s early-exit finish() and failed transiently.
    expect(startupErr).toBeDefined();
    expect(startupErr!.message).toContain("transient job terminate failure #1");
    expect(terminateAttempts).toBe(1);
    expect(descendantAlive).toBe(true);
    expect(killCalls).toBe(0);

    let retainedCount = 0;
    let completedExitCode: number | undefined;
    let exitedCode: number | undefined;
    let recordedStartupError: Error | undefined;
    const errors: string[] = [];

    const cleanup = createShareCleanup(() => ({
      guestSidecar: { stopAndTerminate: () => {}, close: async () => {} },
      hostServer: { stopAndTerminate: () => {}, close: async () => {} },
      adapterStops: [],
      transportHandle: pendingTransportHandle,
    }));
    const shutdown = createShareShutdown({
      cleanup,
      successExitCode: () => (recordedStartupError ? 1 : 0),
      onComplete: (code) => {
        completedExitCode = code;
      },
      onFailureRetained: () => {
        retainedCount += 1;
      },
      onError: (msg) => errors.push(msg),
      exit: (code) => {
        exitedCode = code;
      },
    });

    // Attempt 2 inside handleShareStartupFailure() fails transiently -> retains handle for retry.
    await handleShareStartupFailure({
      error: startupErr,
      shutdownTriggeredBySignal: false,
      startupAborted: false,
      markStartupError: (e) => {
        recordedStartupError = e;
      },
      shutdown,
      onError: (msg) => errors.push(msg),
    });

    expect(terminateAttempts).toBe(2);
    expect(descendantAlive).toBe(true);
    expect(retainedCount).toBe(1);
    expect(exitedCode).toBeUndefined();

    // Attempt 3 (simulated second SIGINT retry) terminates the surviving descendant via Job handle and exits cleanly!
    await shutdown();
    expect(terminateAttempts).toBe(3);
    expect(descendantAlive).toBe(false);
    expect(completedExitCode).toBe(1);
    expect(exitedCode).toBe(1);
    expect(killCalls).toBe(0);
  });
});

function errnoError(code: string, message = code): NodeJS.ErrnoException {
  const err = new Error(message) as NodeJS.ErrnoException;
  err.code = code;
  return err;
}

function createFakePosixChild(pid: number, exited = false) {
  const proc = new EventEmitter() as ChildProcess;
  const stdout = new PassThrough();
  const stderr = new PassThrough();
  let exitCode: number | null = exited ? 0 : null;
  let signalCode: NodeJS.Signals | null = null;

  Object.defineProperty(proc, "pid", { value: pid });
  Object.defineProperty(proc, "stdout", { value: stdout });
  Object.defineProperty(proc, "stderr", { value: stderr });
  Object.defineProperty(proc, "stdin", { value: null });
  Object.defineProperty(proc, "exitCode", {
    get: () => exitCode,
    set: (v: number | null) => {
      exitCode = v;
    },
  });
  Object.defineProperty(proc, "signalCode", {
    get: () => signalCode,
    set: (v: NodeJS.Signals | null) => {
      signalCode = v;
    },
  });
  Object.defineProperty(proc, "killed", { get: () => exitCode !== null || signalCode !== null });
  proc.kill = (() => true) as ChildProcess["kill"];

  const markExited = (code: number | null, signal: NodeJS.Signals | null = null) => {
    exitCode = code;
    signalCode = signal;
    proc.emit("exit", code, signal);
  };

  return { proc, stdout, stderr, markExited };
}

describe("POSIX PGID pinning, signalGroup EPERM/ESRCH handling, and CLI shutdown lifecycle", () => {
  posixTest(
    "PGID stays pinned across shell wrapper exit AND descendant exit until a delayed close() cleanly reaps the supervisor",
    async () => {
      const dir = mkdtempSync(join(tmpdir(), "peekfeed-pg-pin-"));
      const wrapperPidFile = join(dir, "wrapper.pid");
      const childPidFile = join(dir, "child.pid");
      const pgidFile = join(dir, "pgid.txt");
      let childPid = 0;
      let pgid = 0;
      try {
        // Inner shell spawns a short-lived descendant (0.1s), records its PID, wrapper PID,
        // and the shared PGID, prints the URL, and exits immediately.
        const adapter = new CommandTunnelAdapter({
          commandTemplate: `sleep 0.1 & echo $! > '${childPidFile}'; echo $$ > '${wrapperPidFile}'; ps -o pgid= -p $$ > '${pgidFile}'; echo https://pinned.example.test`,
          startupTimeoutMs: 5000,
        });
        const handle = await adapter.start({ localPort: 4173, streamId: "s-pg-pin" });
        expect(handle.publicUrl).toBe("https://pinned.example.test");

        const wrapperPid = readPid(wrapperPidFile);
        childPid = readPid(childPidFile);
        pgid = readPid(pgidFile);
        expect(pgid).toBeGreaterThan(0);
        expect(pgid).not.toBe(wrapperPid);

        // Wait for BOTH the inner shell wrapper AND the short-lived descendant to exit.
        expect(await waitFor(() => !pidAlive(wrapperPid), 3000)).toBe(true);
        expect(await waitFor(() => !pidAlive(childPid), 3000)).toBe(true);

        // Simulate a delayed close(): the pinning supervisor (PID === PGID) MUST still be alive
        // so the kernel cannot reuse the PGID for an unrelated process group before close().
        await new Promise((r) => setTimeout(r, 120));
        expect(pidAlive(pgid)).toBe(true);

        await handle.close();

        // After close() resolves, the supervisor must be terminated and cleanly reaped (no zombie).
        expect(pidAlive(pgid)).toBe(false);
        if (process.platform === "linux") {
          expect(existsSync(`/proc/${pgid}`)).toBe(false);
        }
      } finally {
        if (childPid && pidAlive(childPid)) {
          try {
            process.kill(childPid, "SIGKILL");
          } catch {
            // ignore
          }
        }
        if (pgid && pidAlive(pgid)) {
          try {
            process.kill(-pgid, "SIGKILL");
          } catch {
            // ignore
          }
        }
        rmSync(dir, { recursive: true, force: true });
      }
    },
  );

  posixTest(
    "POSIX supervisor monitors parent-control pipe concurrently and terminates long-running tunnel promptly when parent dies via SIGKILL",
    async () => {
      const dir = mkdtempSync(join(tmpdir(), "peekfeed-parent-sigkill-"));
      const wrapperPidFile = join(dir, "wrapper.pid");
      const childPidFile = join(dir, "child.pid");
      const pgidFile = join(dir, "pgid.txt");
      const commandModulePath = resolve(import.meta.dir, "../src/transport/command.ts");
      let parentProc: ChildProcess | undefined;
      let wrapperPid = 0;
      let childPid = 0;
      let pgid = 0;

      const groupHasLiveMembers = (targetPgid: number): boolean => {
        try {
          process.kill(-targetPgid, 0);
        } catch (err) {
          return (err as NodeJS.ErrnoException)?.code !== "ESRCH";
        }
        if (process.platform !== "linux") {
          return true;
        }
        try {
          for (const entry of readdirSync("/proc")) {
            if (!/^\d+$/.test(entry)) continue;
            try {
              const stat = readFileSync(`/proc/${entry}/stat`, "utf8");
              const closeParen = stat.lastIndexOf(")");
              if (closeParen === -1) continue;
              const fields = stat.slice(closeParen + 2).split(" ");
              const state = fields[0];
              const pgrp = Number.parseInt(fields[2] ?? "", 10);
              if (pgrp === targetPgid && state !== "Z" && state !== "X") {
                return true;
              }
            } catch {
              // Process exited while scanning /proc.
            }
          }
          return false;
        } catch {
          return true;
        }
      };

      try {
        // Spawn a separate parent process that starts a long-running tunnel (including a
        // SIGTERM-ignoring grandchild) and then gets SIGKILL'd abruptly without calling close().
        const parentScript = `
          const { CommandTunnelAdapter } = await import(process.argv[1]);
          const wrapperPidFile = process.argv[2];
          const childPidFile = process.argv[3];
          const pgidFile = process.argv[4];
          const adapter = new CommandTunnelAdapter({
            commandTemplate: \`trap '' TERM; sleep 30 & echo $! > '\${childPidFile}'; echo $$ > '\${wrapperPidFile}'; ps -o pgid= -p $$ > '\${pgidFile}'; echo https://parent-kill.example.test; wait\`,
            startupTimeoutMs: 5000,
          });
          const handle = await adapter.start({ localPort: 4173, streamId: "s-parent-sigkill" });
          process.stdout.write("READY:" + handle.publicUrl + "\\n");
          setInterval(() => {}, 10_000);
        `;

        parentProc = nodeSpawn(
          process.execPath,
          ["--no-env-file", "-e", parentScript, commandModulePath, wrapperPidFile, childPidFile, pgidFile],
          {
            stdio: ["ignore", "pipe", "pipe"],
          },
        );

        let parentOut = "";
        let parentErr = "";
        parentProc.stdout?.on("data", (chunk: Buffer | string) => {
          parentOut += typeof chunk === "string" ? chunk : chunk.toString("utf8");
        });
        parentProc.stderr?.on("data", (chunk: Buffer | string) => {
          parentErr += typeof chunk === "string" ? chunk : chunk.toString("utf8");
        });

        const ready = await waitFor(
          () =>
            parentOut.includes("READY:https://parent-kill.example.test") ||
            parentProc!.exitCode !== null ||
            parentProc!.signalCode !== null,
          5000,
        );
        expect(ready).toBe(true);
        expect(parentOut).toContain("READY:https://parent-kill.example.test");
        expect(parentErr).toBe("");

        wrapperPid = readPid(wrapperPidFile);
        childPid = readPid(childPidFile);
        pgid = readPid(pgidFile);
        expect(parentProc.pid).toBeGreaterThan(0);
        expect(wrapperPid).toBeGreaterThan(0);
        expect(childPid).toBeGreaterThan(0);
        expect(pgid).toBeGreaterThan(0);
        expect(pgid).not.toBe(wrapperPid);

        // Confirm the parent, detached supervisor PGID, wrapper, and long-running child are all alive.
        expect(pidAlive(parentProc.pid!)).toBe(true);
        expect(pidAlive(wrapperPid)).toBe(true);
        expect(pidAlive(childPid)).toBe(true);
        expect(groupHasLiveMembers(pgid)).toBe(true);

        // Abruptly kill the parent process with SIGKILL (no JS cleanup or close() can run).
        const parentExited = new Promise<void>((resolveExit) => {
          if (parentProc!.exitCode !== null || parentProc!.signalCode !== null) {
            resolveExit();
            return;
          }
          parentProc!.once("exit", () => resolveExit());
        });
        process.kill(parentProc.pid!, "SIGKILL");
        await parentExited;

        // The supervisor must observe parent-control pipe EOF concurrently while the tunnel is
        // still running and terminate the entire owned process group promptly (no live members
        // remain; zombies left by a non-reaping container PID 1 do not count as live).
        expect(await waitFor(() => !pidAlive(childPid), 3000)).toBe(true);
        expect(await waitFor(() => !pidAlive(wrapperPid), 3000)).toBe(true);
        expect(await waitFor(() => !groupHasLiveMembers(pgid), 3000)).toBe(true);
        expect(pidAlive(pgid)).toBe(false);
      } finally {
        if (parentProc?.pid && pidAlive(parentProc.pid)) {
          try {
            process.kill(parentProc.pid, "SIGKILL");
          } catch {
            // ignore
          }
        }
        if (childPid && pidAlive(childPid)) {
          try {
            process.kill(childPid, "SIGKILL");
          } catch {
            // ignore
          }
        }
        if (wrapperPid && pidAlive(wrapperPid)) {
          try {
            process.kill(wrapperPid, "SIGKILL");
          } catch {
            // ignore
          }
        }
        if (pgid && groupHasLiveMembers(pgid)) {
          try {
            process.kill(-pgid, "SIGKILL");
          } catch {
            // ignore
          }
        }
        rmSync(dir, { recursive: true, force: true });
      }
    },
  );

  posixTest(
    "POSIX orderly close() reaps EOF watcher and inner command cleanly with no orphan zombie in PGID even under a non-reaping subreaper",
    async () => {
      const commandModulePath = resolve(import.meta.dir, "../src/transport/command.ts");

      if (process.platform === "linux") {
        // Run inside a dedicated Linux child with PR_SET_CHILD_SUBREAPER enabled (acting as a
        // non-reaping PID 1) so any un-reaped orphan watcher/command zombie would remain in the
        // PGID and cause process.kill(-pgid, 0) to keep succeeding and close() to fail.
        const workerScript = `
          const { CommandTunnelAdapter } = await import(process.argv[1]);
          const { readFileSync, mkdtempSync, rmSync } = await import("node:fs");
          const { tmpdir } = await import("node:os");
          const { join } = await import("node:path");
          const dir = mkdtempSync(join(tmpdir(), "peekfeed-subreaper-orderly-"));
          try {
            const scenarios = [
              {
                name: "cooperative",
                cmd: (pgidFile) => "ps -o pgid= -p $$ > '" + pgidFile + "'; echo https://orderly-coop.example.test; exec sleep 30",
                delayBeforeCloseMs: 0,
              },
              {
                name: "stubborn-sigterm",
                cmd: (pgidFile) => "trap '' TERM; ps -o pgid= -p $$ > '" + pgidFile + "'; echo https://orderly-stubborn.example.test; exec sleep 30",
                delayBeforeCloseMs: 0,
              },
              {
                name: "early-exit",
                cmd: (pgidFile) => "ps -o pgid= -p $$ > '" + pgidFile + "'; echo https://orderly-early.example.test",
                delayBeforeCloseMs: 100,
              },
            ];
            for (const s of scenarios) {
              const pgidFile = join(dir, s.name + ".pgid");
              const adapter = new CommandTunnelAdapter({
                commandTemplate: s.cmd(pgidFile),
                startupTimeoutMs: 5000,
                termGraceMs: 150,
                killWaitMs: 300,
              });
              const handle = await adapter.start({ localPort: 4173, streamId: "s-" + s.name });
              const pgid = Number.parseInt(readFileSync(pgidFile, "utf8").trim(), 10);
              if (!Number.isInteger(pgid) || pgid <= 0) {
                throw new Error("Invalid pgid for " + s.name);
              }
              if (s.delayBeforeCloseMs > 0) {
                await new Promise((r) => setTimeout(r, s.delayBeforeCloseMs));
              }
              await handle.close();
              let esrch = false;
              try {
                process.kill(-pgid, 0);
              } catch (err) {
                esrch = err?.code === "ESRCH";
              }
              if (!esrch) {
                throw new Error("PGID " + pgid + " still present (orphan zombie) after close() for " + s.name);
              }
              process.stdout.write("OK:" + s.name + "\\n");
            }
          } finally {
            rmSync(dir, { recursive: true, force: true });
          }
        `;

        const subreaperScript = `
          const { dlopen, FFIType } = await import("bun:ffi");
          const { spawn } = await import("node:child_process");
          const PR_SET_CHILD_SUBREAPER = 36;
          let prctlOk = false;
          for (const lib of ["libc.so.6", "libc.musl-x86_64.so.1", "libc.musl-aarch64.so.1"]) {
            try {
              const libc = dlopen(lib, {
                prctl: { args: [FFIType.i32, FFIType.u64, FFIType.u64, FFIType.u64, FFIType.u64], returns: FFIType.i32 },
              });
              if (libc.symbols.prctl(PR_SET_CHILD_SUBREAPER, 1n, 0n, 0n, 0n) === 0) {
                prctlOk = true;
                break;
              }
            } catch {}
          }
          if (!prctlOk) {
            process.stderr.write("PR_SET_CHILD_SUBREAPER unavailable\\n");
            process.exit(2);
          }
          // Deliberately do NOT reap reparented orphans while the child worker runs!
          const child = spawn(process.execPath, ["--no-env-file", "-e", process.argv[1], process.argv[2]], {
            stdio: ["ignore", "inherit", "inherit"],
          });
          const code = await new Promise((resolveCode) => {
            child.once("exit", (c, sig) => resolveCode(c ?? (sig ? 1 : 0)));
          });
          process.exit(code);
        `;

        const subreaper = nodeSpawn(
          process.execPath,
          ["--no-env-file", "-e", subreaperScript, workerScript, commandModulePath],
          { stdio: ["ignore", "pipe", "pipe"] },
        );
        let out = "";
        let err = "";
        subreaper.stdout?.on("data", (c: Buffer | string) => {
          out += typeof c === "string" ? c : c.toString("utf8");
        });
        subreaper.stderr?.on("data", (c: Buffer | string) => {
          err += typeof c === "string" ? c : c.toString("utf8");
        });
        const exitCode = await new Promise<number | null>((resolveExit) => {
          subreaper.once("exit", (code) => resolveExit(code));
        });
        expect(err).toBe("");
        expect(exitCode).toBe(0);
        expect(out).toContain("OK:cooperative");
        expect(out).toContain("OK:stubborn-sigterm");
        expect(out).toContain("OK:early-exit");
      } else {
        // Non-Linux POSIX fallback: verify cooperative orderly close() leaves ESRCH on PGID.
        const dir = mkdtempSync(join(tmpdir(), "peekfeed-orderly-posix-"));
        const pgidFile = join(dir, "pgid.txt");
        try {
          const adapter = new CommandTunnelAdapter({
            commandTemplate: `ps -o pgid= -p $$ > '${pgidFile}'; echo https://orderly-posix.example.test; exec sleep 30`,
            startupTimeoutMs: 5000,
            termGraceMs: 200,
            killWaitMs: 300,
          });
          const handle = await adapter.start({ localPort: 4173, streamId: "s-orderly-posix" });
          const pgid = readPid(pgidFile);
          expect(pgid).toBeGreaterThan(0);
          await handle.close();
          expect(signalGroup(pgid, 0)).toBe(false);
        } finally {
          rmSync(dir, { recursive: true, force: true });
        }
      }
    },
  );

  posixTest(
    "POSIX supervisor has zero remaining watcher or inner-command children in PGID right before final group SIGKILL",
    async () => {
      const dir = mkdtempSync(join(tmpdir(), "peekfeed-watcher-pre-sigkill-"));
      const pgidFile = join(dir, "pgid.txt");
      const cmdPidFile = join(dir, "cmd.pid");
      let pgid = 0;

      const listPgidMembers = (targetPgid: number): Array<{ pid: number; ppid: number; stat: string }> => {
        const out = execFileSync("ps", ["-ax", "-o", "pid=,ppid=,pgid=,stat="], {
          encoding: "utf8",
        });
        const members: Array<{ pid: number; ppid: number; stat: string }> = [];
        for (const rawLine of out.split("\n")) {
          const parts = rawLine.trim().split(/\s+/);
          if (parts.length < 4) continue;
          const p = Number.parseInt(parts[0]!, 10);
          const pp = Number.parseInt(parts[1]!, 10);
          const g = Number.parseInt(parts[2]!, 10);
          const stat = parts[3]!;
          if (g === targetPgid && Number.isFinite(p)) {
            members.push({ pid: p, ppid: pp, stat });
          }
        }
        return members;
      };

      try {
        let membersBeforeSigkill: Array<{ pid: number; ppid: number; stat: string }> | undefined;
        const adapter = new CommandTunnelAdapter({
          commandTemplate: `echo $$ > '${cmdPidFile}'; ps -o pgid= -p $$ > '${pgidFile}'; echo https://reap-pre-sigkill.example.test; sleep 30`,
          startupTimeoutMs: 5000,
          termGraceMs: 1000,
          killWaitMs: 1000,
          killImpl: (pid, sig) => {
            if (sig === "SIGKILL" && pgid > 0 && pid === -pgid && membersBeforeSigkill === undefined) {
              membersBeforeSigkill = listPgidMembers(pgid);
            }
            return process.kill(pid, sig);
          },
        });

        const handle = await adapter.start({ localPort: 4173, streamId: "s-pre-sigkill-reap" });
        pgid = readPid(pgidFile);
        const cmdPid = readPid(cmdPidFile);
        const runningMembers = listPgidMembers(pgid);
        expect(runningMembers.some((m) => m.pid === pgid)).toBe(true);
        expect(runningMembers.some((m) => m.ppid === pgid && m.pid !== cmdPid)).toBe(true);

        await handle.close();

        expect(membersBeforeSigkill).toBeDefined();
        expect(membersBeforeSigkill!.map((m) => m.pid)).toEqual([pgid]);
        expect(membersBeforeSigkill!.some((m) => m.stat.startsWith("Z"))).toBe(false);
        expect(signalGroup(pgid, 0)).toBe(false);
        await expect(handle.close()).resolves.toBeUndefined();
      } finally {
        if (pgid) {
          try {
            process.kill(-pgid, "SIGKILL");
          } catch {
            // ignore
          }
        }
        rmSync(dir, { recursive: true, force: true });
      }
    },
  );

  test("POSIX terminate() fails closed without destructive signals when group leader already exited before teardown", async () => {
    const { proc } = createFakePosixChild(4242, true);
    const signals: Array<{ pid: number; signal: NodeJS.Signals | number | undefined }> = [];
    const killImpl: ProcessKillFn = (pid, sig) => {
      signals.push({ pid, signal: sig });
    };

    await expect(
      terminate(proc, () => false, { isWindows: false, killImpl, termGraceMs: 30, killWaitMs: 30 }),
    ).rejects.toThrow(/leader already exited before teardown.*refusing to signal a potentially reused PGID/i);
    // Only a non-destructive signal-0 existence probe is permitted; never SIGTERM/SIGKILL.
    expect(signals).toEqual([{ pid: -4242, signal: 0 }]);
  });

  test("POSIX terminate() fails closed without SIGKILL if leader exits during SIGTERM grace window", async () => {
    const { proc, markExited } = createFakePosixChild(4243, false);
    const signals: Array<{ pid: number; signal: NodeJS.Signals | number | undefined }> = [];
    const killImpl: ProcessKillFn = (pid, sig) => {
      signals.push({ pid, signal: sig });
      if (sig === "SIGTERM") {
        // Simulate an unpinned leader dying on SIGTERM while another process (or recycled PGID) stays alive.
        markExited(null, "SIGTERM");
      }
      // Probe `0` keeps succeeding (not ESRCH).
      return true;
    };

    await expect(
      terminate(proc, () => false, { isWindows: false, killImpl, termGraceMs: 40, killWaitMs: 30 }),
    ).rejects.toThrow(/leader exited during teardown.*refusing to send SIGKILL to a potentially reused PGID/i);
    expect(signals.some((s) => s.signal === "SIGTERM")).toBe(true);
    expect(signals.some((s) => s.signal === "SIGKILL")).toBe(false);
  });

  test("signalGroup() returns false only on ESRCH and propagates EPERM and unexpected errors", () => {
    expect(
      signalGroup(4244, "SIGTERM", () => {
        throw errnoError("ESRCH", "No such process");
      }),
    ).toBe(false);

    expect(() =>
      signalGroup(4244, "SIGTERM", () => {
        throw errnoError("EPERM", "Operation not permitted");
      }),
    ).toThrow(/Operation not permitted/);

    expect(() =>
      signalGroup(4244, 0, () => {
        throw errnoError("EPERM", "Operation not permitted");
      }),
    ).toThrow(/Operation not permitted/);

    expect(() =>
      signalGroup(4244, 0, () => {
        throw new Error("unexpected failure");
      }),
    ).toThrow(/unexpected failure/);
  });

  test("POSIX terminate() rejects on EPERM during signaling or probing and resolves only on confirmed ESRCH", async () => {
    // 1. EPERM on SIGTERM rejects immediately.
    {
      const { proc } = createFakePosixChild(4245, false);
      const killImpl: ProcessKillFn = () => {
        throw errnoError("EPERM", "kill EPERM");
      };
      await expect(
        terminate(proc, () => false, { isWindows: false, killImpl, termGraceMs: 30, killWaitMs: 30 }),
      ).rejects.toThrow(/kill EPERM/);
    }

    // 2. SIGTERM succeeds, probe (signal 0) throws EPERM -> MUST reject (never treat EPERM as gone!).
    {
      const { proc } = createFakePosixChild(4246, false);
      const killImpl: ProcessKillFn = (_pid, sig) => {
        if (sig === 0) {
          throw errnoError("EPERM", "probe EPERM");
        }
        return true;
      };
      await expect(
        terminate(proc, () => false, { isWindows: false, killImpl, termGraceMs: 30, killWaitMs: 30 }),
      ).rejects.toThrow(/probe EPERM/);
    }

    // 3. SIGTERM and probe succeed, SIGKILL throws EPERM -> MUST reject.
    {
      const { proc } = createFakePosixChild(4250, false);
      const killImpl: ProcessKillFn = (_pid, sig) => {
        if (sig === "SIGKILL") {
          throw errnoError("EPERM", "sigkill EPERM");
        }
        return true;
      };
      await expect(
        terminate(proc, () => false, { isWindows: false, killImpl, termGraceMs: 30, killWaitMs: 30 }),
      ).rejects.toThrow(/sigkill EPERM/);
    }

    // 4. SIGTERM succeeds, probe returns ESRCH -> confirmed gone and resolves cleanly.
    {
      const { proc, markExited } = createFakePosixChild(4247, false);
      const killImpl: ProcessKillFn = (_pid, sig) => {
        if (sig === "SIGTERM") {
          markExited(null, "SIGTERM");
          return true;
        }
        throw errnoError("ESRCH", "No such process");
      };
      await terminate(proc, () => false, { isWindows: false, killImpl, termGraceMs: 30, killWaitMs: 30 });
    }
  });

  posixTest("CommandTunnelAdapter close() rejects on EPERM without caching success, then retries and caches on ESRCH", async () => {
    const fake = createFakePosixChild(4248, false);
    const spawnStub = (() => {
      setTimeout(() => {
        fake.stdout.write("https://eperm-retry.example.test\n");
      }, 10);
      return fake.proc;
    }) as unknown as typeof spawn;

    let attempt = 0;
    const seenSignals: Array<{ pid: number; signal: NodeJS.Signals | number | undefined }> = [];
    const killImpl: ProcessKillFn = (pid, sig) => {
      seenSignals.push({ pid, signal: sig });
      if (sig === "SIGTERM") {
        attempt += 1;
      }
      if (attempt === 1) {
        throw errnoError("EPERM", "Operation not permitted");
      }
      if (sig === "SIGTERM") {
        fake.markExited(null, "SIGTERM");
      }
      throw errnoError("ESRCH", "No such process");
    };

    const adapter = new CommandTunnelAdapter({
      commandTemplate: "fake-tunnel --port {port}",
      startupTimeoutMs: 2000,
      spawnImpl: spawnStub,
      killImpl,
    });

    const handle = await adapter.start({ localPort: 4173, streamId: "s-eperm-retry" });

    // First close() fails with EPERM and MUST NOT cache success.
    await expect(handle.close()).rejects.toThrow(/Operation not permitted/);
    expect(attempt).toBe(1);

    // Second close() retries, receives ESRCH (confirmed gone), and resolves.
    const secondClose = handle.close();
    await secondClose;
    expect(attempt).toBe(2);

    // Third close() reuses the cached resolved promise without re-signaling.
    const signalCountAfterSuccess = seenSignals.length;
    const thirdClose = handle.close();
    expect(thirdClose).toBe(secondClose);
    await thirdClose;
    expect(seenSignals.length).toBe(signalCountAfterSuccess);
  });

  posixTest(
    "CommandTunnelAdapter.start() aborts cleanly on AbortSignal mid-startup and kills detached grandchildren",
    async () => {
      const dir = mkdtempSync(join(tmpdir(), "peekfeed-abort-start-"));
      const childPidFile = join(dir, "child.pid");
      let childPid = 0;
      let pendingClose: (() => Promise<void>) | undefined;
      try {
        const ac = new AbortController();
        const adapter = new CommandTunnelAdapter({
          commandTemplate: `sleep 30 & echo $! > '${childPidFile}'; wait`,
          startupTimeoutMs: 10_000,
        });

        const startPromise = adapter.start({
          localPort: 4173,
          streamId: "s-abort",
          signal: ac.signal,
          onPendingHandle: (h) => {
            pendingClose = h.close;
          },
        });
        expect(typeof pendingClose).toBe("function");

        expect(
          await waitFor(() => {
            try {
              childPid = readPid(childPidFile);
              return Number.isFinite(childPid) && childPid > 0 && pidAlive(childPid);
            } catch {
              return false;
            }
          }, 3000),
        ).toBe(true);

        // Abort mid-startup while waiting for the tunnel URL.
        ac.abort();
        await expect(startPromise).rejects.toThrow(/aborted/i);
        // Teardown must already be complete when start() rejects.
        expect(pidAlive(childPid)).toBe(false);
        // Calling the pending handle afterwards is an idempotent no-op.
        await pendingClose!();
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

  posixTest(
    "CLI runShare catches SIGINT during tunnel startup and terminates the detached tunnel process group cleanly",
    async () => {
      const dir = mkdtempSync(join(tmpdir(), "peekfeed-cli-sigint-"));
      const childPidFile = join(dir, "tunnel-child.pid");
      const cliEntry = resolve(import.meta.dir, "..", "src", "cli.ts");
      let tunnelChildPid = 0;
      const cliProc = nodeSpawn(
        process.execPath,
        [
          "run",
          "--no-env-file",
          cliEntry,
          "share",
          "--demo",
          "--no-tui",
          "--port",
          "0",
          "--workspace",
          dir,
          "--tunnel-cmd",
          `sleep 30 & echo $! > '${childPidFile}'; wait`,
        ],
        {
          cwd: dir,
          env: {
            PATH: process.env.PATH ?? "/usr/bin:/bin",
            HOME: dir,
            TMPDIR: dir,
          },
          stdio: ["ignore", "pipe", "pipe"],
        },
      );
      try {
        // Wait until the detached tunnel command is live while runShare is still waiting for a URL.
        expect(
          await waitFor(() => {
            try {
              tunnelChildPid = readPid(childPidFile);
              return Number.isFinite(tunnelChildPid) && tunnelChildPid > 0 && pidAlive(tunnelChildPid);
            } catch {
              return false;
            }
          }, 5000),
        ).toBe(true);

        const exitPromise = new Promise<{ code: number | null; signal: NodeJS.Signals | null }>(
          (resolveExit) => {
            cliProc.once("exit", (code, signal) => resolveExit({ code, signal }));
          },
        );

        cliProc.kill("SIGINT");
        const exitInfo = await Promise.race([
          exitPromise,
          new Promise<never>((_, reject) =>
            setTimeout(() => reject(new Error("CLI did not exit after startup SIGINT")), 5000),
          ),
        ]);

        expect(exitInfo.code).toBe(0);
        expect(exitInfo.signal).toBeNull();
        expect(pidAlive(tunnelChildPid)).toBe(false);
      } finally {
        if (cliProc.exitCode === null && !cliProc.signalCode) {
          try {
            cliProc.kill("SIGKILL");
          } catch {
            // ignore
          }
        }
        if (tunnelChildPid && pidAlive(tunnelChildPid)) {
          try {
            process.kill(tunnelChildPid, "SIGKILL");
          } catch {
            // ignore
          }
        }
        rmSync(dir, { recursive: true, force: true });
      }
    },
  );

  posixTest("createShareShutdown retains CommandTunnelAdapter cleanup handle across failed close() and succeeds on retry", async () => {
    const fake = createFakePosixChild(4249, false);
    const spawnStub = (() => {
      setTimeout(() => {
        fake.stdout.write("https://cli-retry.example.test\n");
      }, 10);
      return fake.proc;
    }) as unknown as typeof spawn;

    let killAttempts = 0;
    const adapter = new CommandTunnelAdapter({
      commandTemplate: "fake-tunnel --port {port}",
      startupTimeoutMs: 2000,
      spawnImpl: spawnStub,
      killImpl: (_pid, sig) => {
        if (sig === "SIGTERM") {
          killAttempts += 1;
        }
        if (killAttempts === 1) {
          throw errnoError("EPERM", "transient EPERM");
        }
        if (sig === "SIGTERM") {
          fake.markExited(null, "SIGTERM");
        }
        throw errnoError("ESRCH", "No such process");
      },
    });

    const transportHandle = await adapter.start({ localPort: 4173, streamId: "s-cli-retry" });
    let sidecarCloseCalls = 0;
    let metadataRemoveCalls = 0;
    const errors: string[] = [];
    const exitCodes: number[] = [];
    let retainedCount = 0;
    let completeCount = 0;

    const cleanup = createShareCleanup(() => ({
      removeHostMetadata: () => {
        metadataRemoveCalls += 1;
      },
      guestSidecar: {
        stopAndTerminate: () => {},
        close: async () => {
          sidecarCloseCalls += 1;
        },
      },
      hostServer: {
        stopAndTerminate: () => {},
        close: async () => {},
      },
      adapterStops: [],
      transportHandle,
    }));

    const shutdown = createShareShutdown({
      cleanup,
      onError: (msg) => errors.push(msg),
      onFailureRetained: () => {
        retainedCount += 1;
      },
      onComplete: () => {
        completeCount += 1;
      },
      exit: (code) => exitCodes.push(code),
    });

    // Attempt 1: transportHandle.close() rejects with EPERM -> handle is retained, no exit(1).
    await shutdown();
    expect(killAttempts).toBe(1);
    expect(sidecarCloseCalls).toBe(1);
    expect(metadataRemoveCalls).toBe(1);
    expect(retainedCount).toBe(1);
    expect(completeCount).toBe(0);
    expect(exitCodes).toEqual([]);
    expect(errors.some((e) => e.includes("transient EPERM"))).toBe(true);

    // Attempt 2: retry succeeds -> already-closed resources are not closed twice, and CLI exits 0.
    await shutdown();
    expect(killAttempts).toBe(2);
    expect(sidecarCloseCalls).toBe(1);
    expect(metadataRemoveCalls).toBe(1);
    expect(completeCount).toBe(1);
    expect(exitCodes).toEqual([0]);
  });

  posixTest(
    "real POSIX supervisor preserves stdin pin across transient SIGKILL EPERM so retry close() cleanly terminates and reaps it",
    async () => {
      const dir = mkdtempSync(join(tmpdir(), "peekfeed-sup-retry-"));
      const childPidFile = join(dir, "child.pid");
      const pgidFile = join(dir, "pgid.txt");
      let childPid = 0;
      let pgid = 0;
      let failedSigkillOnce = false;
      try {
        const adapter = new CommandTunnelAdapter({
          commandTemplate: `sleep 30 & echo $! > '${childPidFile}'; ps -o pgid= -p $$ > '${pgidFile}'; echo https://real-sup-retry.example.test; wait`,
          startupTimeoutMs: 5000,
          killImpl: (pid, sig) => {
            if (sig === "SIGKILL" && !failedSigkillOnce) {
              failedSigkillOnce = true;
              throw errnoError("EPERM", "transient SIGKILL EPERM");
            }
            return process.kill(pid, sig);
          },
        });

        const handle = await adapter.start({ localPort: 4173, streamId: "s-sup-retry" });
        expect(handle.publicUrl).toBe("https://real-sup-retry.example.test");
        childPid = readPid(childPidFile);
        pgid = readPid(pgidFile);
        expect(pgid).toBeGreaterThan(0);
        expect(pidAlive(pgid)).toBe(true);
        expect(pidAlive(childPid)).toBe(true);

        // Attempt 1: SIGTERM stops the inner command, then SIGKILL throws transient EPERM.
        // The supervisor control pipe (stdin) MUST stay open so the supervisor does NOT exit.
        await expect(handle.close()).rejects.toThrow(/transient SIGKILL EPERM/);
        expect(failedSigkillOnce).toBe(true);

        // Wait briefly to prove the supervisor stayed blocked on stdin and kept PGID pinned.
        await new Promise((r) => setTimeout(r, 120));
        expect(pidAlive(pgid)).toBe(true);

        // Attempt 2: retry succeeds cleanly, terminating and reaping the supervisor.
        const secondClose = handle.close();
        await secondClose;
        expect(pidAlive(childPid)).toBe(false);
        expect(pidAlive(pgid)).toBe(false);
        if (process.platform === "linux") {
          expect(existsSync(`/proc/${pgid}`)).toBe(false);
        }

        // Subsequent close() reuses the cached resolved promise.
        expect(handle.close()).toBe(secondClose);
      } finally {
        if (childPid && pidAlive(childPid)) {
          try {
            process.kill(childPid, "SIGKILL");
          } catch {
            // ignore
          }
        }
        if (pgid && pidAlive(pgid)) {
          try {
            process.kill(-pgid, "SIGKILL");
          } catch {
            // ignore
          }
        }
        rmSync(dir, { recursive: true, force: true });
      }
    },
  );

  test("POSIX terminate() retry recognizes group disappearance after killWaitMs via non-destructive signal-0 ESRCH probe while refusing destructive signals otherwise", async () => {
    // 1. Group disappears just after killWaitMs: retry sees reaped leader, probes signal 0 -> ESRCH -> resolves cleanly without SIGTERM/SIGKILL.
    {
      const { proc, markExited } = createFakePosixChild(4251, false);
      let groupDisappeared = false;
      const retrySignals: Array<{ pid: number; signal: NodeJS.Signals | number | undefined }> = [];
      let inRetry = false;
      const killImpl: ProcessKillFn = (pid, sig) => {
        if (inRetry) {
          retrySignals.push({ pid, signal: sig });
        }
        if (sig === "SIGKILL") {
          markExited(null, "SIGKILL");
          return true;
        }
        if (sig === 0 && groupDisappeared) {
          throw errnoError("ESRCH", "No such process");
        }
        return true;
      };

      await expect(
        terminate(proc, () => false, {
          isWindows: false,
          killImpl,
          pinnedPosixSupervisor: true,
          waitForDescendantsGone: async () => {},
          termGraceMs: 20,
          killWaitMs: 30,
        }),
      ).rejects.toThrow(/Failed to terminate tunnel process group/);

      // Last group member finishes exiting after killWaitMs elapsed.
      groupDisappeared = true;
      inRetry = true;
      await terminate(proc, () => false, {
        isWindows: false,
        killImpl,
        pinnedPosixSupervisor: true,
        termGraceMs: 20,
        killWaitMs: 30,
      });
      expect(retrySignals).toEqual([{ pid: -4251, signal: 0 }]);
    }

    // 2. Reaped leader whose PGID still responds to signal 0 (alive or reused) -> rejects without SIGTERM/SIGKILL.
    {
      const { proc } = createFakePosixChild(4252, true);
      const signals: Array<{ pid: number; signal: NodeJS.Signals | number | undefined }> = [];
      await expect(
        terminate(proc, () => false, {
          isWindows: false,
          pinnedPosixSupervisor: true,
          killImpl: (pid, sig) => {
            signals.push({ pid, signal: sig });
            return true;
          },
          termGraceMs: 20,
          killWaitMs: 20,
        }),
      ).rejects.toThrow(/leader already exited before teardown.*refusing to signal/i);
      expect(signals).toEqual([{ pid: -4252, signal: 0 }]);
    }

    // 3. Reaped leader whose PGID probe throws EPERM -> rejects with EPERM without SIGTERM/SIGKILL.
    {
      const { proc } = createFakePosixChild(4253, true);
      const signals: Array<{ pid: number; signal: NodeJS.Signals | number | undefined }> = [];
      await expect(
        terminate(proc, () => false, {
          isWindows: false,
          pinnedPosixSupervisor: true,
          killImpl: (pid, sig) => {
            signals.push({ pid, signal: sig });
            throw errnoError("EPERM", "probe EPERM on unpinned PGID");
          },
          termGraceMs: 20,
          killWaitMs: 20,
        }),
      ).rejects.toThrow(/probe EPERM on unpinned PGID/);
      expect(signals).toEqual([{ pid: -4253, signal: 0 }]);
    }
  });

  posixTest(
    "CommandTunnelAdapter retry resolves via ESRCH probe after real supervised group disappears past killWaitMs",
    async () => {
      const dir = mkdtempSync(join(tmpdir(), "peekfeed-sup-late-reap-"));
      const pgidFile = join(dir, "pgid.txt");
      let pgid = 0;
      let suppressEsrchDuringFirstWait = true;
      let sigkillCalls = 0;
      let sigtermCalls = 0;
      try {
        const adapter = new CommandTunnelAdapter({
          commandTemplate: `ps -o pgid= -p $$ > '${pgidFile}'; echo https://late-reap.example.test; sleep 30`,
          startupTimeoutMs: 5000,
          termGraceMs: 100,
          killWaitMs: 40,
          killImpl: (pid, sig) => {
            if (sig === "SIGTERM") sigtermCalls += 1;
            if (sig === "SIGKILL") sigkillCalls += 1;
            if (sig === 0 && suppressEsrchDuringFirstWait) {
              // Simulate a lingering group member not yet reaped during attempt 1's killWaitMs.
              return true;
            }
            return process.kill(pid, sig);
          },
        });

        const handle = await adapter.start({ localPort: 4173, streamId: "s-late-reap" });
        pgid = readPid(pgidFile);
        expect(pidAlive(pgid)).toBe(true);

        // Attempt 1 sends real SIGKILL (killing the supervisor) but signal-0 probe reports alive past killWaitMs.
        await expect(handle.close()).rejects.toThrow(/Failed to terminate tunnel process group/);
        expect(sigkillCalls).toBe(1);

        // Wait until the real kernel has finished reaping the killed supervisor group.
        expect(await waitFor(() => !pidAlive(pgid), 3000)).toBe(true);

        // Attempt 2: supervisor is already reaped, real signal-0 probe returns ESRCH -> resolves without re-sending SIGTERM/SIGKILL.
        suppressEsrchDuringFirstWait = false;
        const retryPromise = handle.close();
        await retryPromise;
        expect(sigtermCalls).toBe(1);
        expect(sigkillCalls).toBe(1);
        expect(handle.close()).toBe(retryPromise);
      } finally {
        if (pgid && pidAlive(pgid)) {
          try {
            process.kill(-pgid, "SIGKILL");
          } catch {
            // ignore
          }
        }
        rmSync(dir, { recursive: true, force: true });
      }
    },
  );

  test("handleShareStartupFailure retains cleanup handle across failed teardown and exits non-zero (1) once retry succeeds", async () => {
    let transportCloseAttempts = 0;
    let sidecarCloseCalls = 0;
    let hostCloseCalls = 0;
    let retainedCount = 0;
    let signalsDetached = false;
    const errors: string[] = [];
    const completedExitCodes: number[] = [];
    const exitCodes: number[] = [];
    let startupError: Error | undefined;

    const cleanup = createShareCleanup(() => ({
      guestSidecar: {
        stopAndTerminate: () => {},
        close: async () => {
          sidecarCloseCalls += 1;
        },
      },
      hostServer: {
        stopAndTerminate: () => {},
        close: async () => {
          hostCloseCalls += 1;
        },
      },
      adapterStops: [],
      transportHandle: {
        close: async () => {
          transportCloseAttempts += 1;
          if (transportCloseAttempts === 1) {
            throw errnoError("EPERM", "startup cleanup EPERM");
          }
        },
      },
    }));

    const shutdown = createShareShutdown({
      cleanup,
      onError: (msg) => errors.push(msg),
      successExitCode: () => (startupError ? 1 : 0),
      onComplete: (code) => {
        signalsDetached = true;
        completedExitCodes.push(code);
      },
      onFailureRetained: () => {
        retainedCount += 1;
      },
      exit: (code) => exitCodes.push(code),
    });

    // Ordinary startup error (NOT triggered by SIGINT/SIGTERM) while cleanup fails on attempt 1.
    await handleShareStartupFailure({
      error: new Error("Timed out waiting for tunnel URL"),
      shutdownTriggeredBySignal: false,
      startupAborted: false,
      markStartupError: (err) => {
        startupError = err;
      },
      shutdown,
      onError: (msg) => errors.push(msg),
    });

    // Handle and signal listeners MUST be retained (no immediate exit), and both errors are reported.
    expect(transportCloseAttempts).toBe(1);
    expect(sidecarCloseCalls).toBe(1);
    expect(hostCloseCalls).toBe(1);
    expect(retainedCount).toBe(1);
    expect(signalsDetached).toBe(false);
    expect(exitCodes).toEqual([]);
    expect(errors.some((e) => e.includes("Timed out waiting for tunnel URL"))).toBe(true);
    expect(errors.some((e) => e.includes("startup cleanup EPERM"))).toBe(true);

    // User retries via SIGINT/SIGTERM -> failed transport close retries cleanly and exits with status 1.
    await shutdown();
    expect(transportCloseAttempts).toBe(2);
    expect(sidecarCloseCalls).toBe(1);
    expect(hostCloseCalls).toBe(1);
    expect(signalsDetached).toBe(true);
    expect(completedExitCodes).toEqual([1]);
    expect(exitCodes).toEqual([1]);

    // Immediate-clean startup failure also exits with status 1 right away.
    const immediateExits: number[] = [];
    let immediateStartupErr: Error | undefined;
    const immediateShutdown = createShareShutdown({
      cleanup: async () => [],
      successExitCode: () => (immediateStartupErr ? 1 : 0),
      exit: (code) => immediateExits.push(code),
      onError: () => {},
    });
    await handleShareStartupFailure({
      error: new Error("Unknown --tunnel mode"),
      shutdownTriggeredBySignal: false,
      startupAborted: false,
      markStartupError: (err) => {
        immediateStartupErr = err;
      },
      shutdown: immediateShutdown,
      onError: () => {},
    });
    expect(immediateExits).toEqual([1]);
  });

  test("CloudflareTunnelAdapter close() rejects on EPERM or surviving child after SIGKILL timeout without caching, and recovers on retry", async () => {
    // 1. EPERM on SIGTERM rejects without caching; retry exits cleanly and caches the resolved promise.
    {
      const fake = createFakePosixChild(5101, false);
      let killCalls = 0;
      fake.proc.kill = ((signal?: NodeJS.Signals | number) => {
        killCalls += 1;
        if (killCalls === 1) {
          throw errnoError("EPERM", "cloudflared EPERM");
        }
        fake.markExited(null, (signal as NodeJS.Signals) ?? "SIGTERM");
        return true;
      }) as ChildProcess["kill"];

      const adapter = new CloudflareTunnelAdapter({
        binaryPath: process.execPath,
        startupTimeoutMs: 2000,
        termGraceMs: 30,
        killWaitMs: 30,
        killImpl: () => true,
        spawnImpl: (() => {
          setTimeout(() => {
            fake.stderr.write("https://cf-eperm-retry.trycloudflare.com\n");
          }, 10);
          return fake.proc;
        }) as unknown as typeof spawn,
      });

      const handle = await adapter.start({ localPort: 4173, streamId: "s-cf-eperm" });
      await expect(handle.close()).rejects.toThrow(/cloudflared EPERM/);
      expect(killCalls).toBe(1);

      const second = handle.close();
      await second;
      expect(killCalls).toBe(2);

      // Cached after success.
      const third = handle.close();
      expect(third).toBe(second);
      await third;
      expect(killCalls).toBe(2);
    }

    // 2. Child ignores SIGTERM and remains alive past post-SIGKILL timeout -> rejects without caching; retry confirms exit/ESRCH.
    {
      const fake = createFakePosixChild(5102, false);
      const seenSignals: string[] = [];
      let allowExitOnRetry = false;
      let processGone = false;
      fake.proc.kill = ((signal?: NodeJS.Signals | number) => {
        const sig = String(signal ?? "SIGTERM");
        seenSignals.push(sig);
        if (allowExitOnRetry && sig === "SIGTERM") {
          processGone = true;
          fake.proc.emit("close", null, "SIGKILL");
          return true;
        }
        return true;
      }) as ChildProcess["kill"];

      const adapter = new CloudflareTunnelAdapter({
        binaryPath: process.execPath,
        startupTimeoutMs: 2000,
        termGraceMs: 25,
        killWaitMs: 35,
        killImpl: () => {
          if (processGone) {
            throw errnoError("ESRCH", "No such process");
          }
          return true;
        },
        spawnImpl: (() => {
          setTimeout(() => {
            fake.stderr.write("https://cf-survive-retry.trycloudflare.com\n");
          }, 10);
          return fake.proc;
        }) as unknown as typeof spawn,
      });

      const handle = await adapter.start({ localPort: 4173, streamId: "s-cf-survive" });
      await expect(handle.close()).rejects.toThrow(/remained alive after SIGKILL/i);
      expect(seenSignals).toEqual(["SIGTERM", "SIGKILL"]);

      // Retry succeeds once the child closes / disappears, and caches the resolved promise.
      allowExitOnRetry = true;
      const retry = handle.close();
      await retry;
      expect(seenSignals).toEqual(["SIGTERM", "SIGKILL", "SIGTERM"]);
      expect(handle.close()).toBe(retry);
    }

    // 3. SIGTERM returns false while child is still alive -> rejects; retry with ESRCH resolves cleanly.
    {
      const fake = createFakePosixChild(5103, false);
      let absent = false;
      fake.proc.kill = (() => false) as ChildProcess["kill"];

      const adapter = new CloudflareTunnelAdapter({
        binaryPath: process.execPath,
        startupTimeoutMs: 2000,
        termGraceMs: 25,
        killWaitMs: 25,
        killImpl: () => {
          if (absent) {
            throw errnoError("ESRCH", "No such process");
          }
          return true;
        },
        spawnImpl: (() => {
          setTimeout(() => {
            fake.stderr.write("https://cf-false-retry.trycloudflare.com\n");
          }, 10);
          return fake.proc;
        }) as unknown as typeof spawn,
      });

      const handle = await adapter.start({ localPort: 4173, streamId: "s-cf-false" });
      await expect(handle.close()).rejects.toThrow(/SIGTERM did not succeed and child is still alive/i);

      absent = true;
      await handle.close();
    }

    // 4. Startup timeout + EPERM on teardown still leaves onPendingHandle retryable.
    {
      const fake = createFakePosixChild(5104, false);
      let killAttempts = 0;
      let pendingClose: (() => Promise<void>) | undefined;
      fake.proc.kill = ((signal?: NodeJS.Signals | number) => {
        killAttempts += 1;
        if (killAttempts === 1) {
          throw errnoError("EPERM", "startup cf EPERM");
        }
        fake.markExited(null, (signal as NodeJS.Signals) ?? "SIGTERM");
        return true;
      }) as ChildProcess["kill"];

      const adapter = new CloudflareTunnelAdapter({
        binaryPath: process.execPath,
        startupTimeoutMs: 40,
        termGraceMs: 25,
        killWaitMs: 25,
        killImpl: () => true,
        spawnImpl: (() => fake.proc) as unknown as typeof spawn,
      });

      await expect(
        adapter.start({
          localPort: 4173,
          streamId: "s-cf-start-eperm",
          onPendingHandle: (h) => {
            pendingClose = h.close;
          },
        }),
      ).rejects.toThrow(/startup cf EPERM/);
      expect(typeof pendingClose).toBe("function");
      expect(killAttempts).toBe(1);

      // Retained pending handle retries cleanly.
      await pendingClose!();
      expect(killAttempts).toBe(2);
    }
  });

  test("Windows tunnel startup resolves PowerShell supervisor and taskkill to absolute SystemRoot paths instead of bare executable names", async () => {
    expect(resolveWindowsPowerShellPath({ SystemRoot: "D:\\WinSys" })).toBe(
      "D:\\WinSys\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
    );
    expect(resolveWindowsPowerShellPath({ WINDIR: "E:/Windows/" })).toBe(
      "E:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
    );
    expect(resolveWindowsPowerShellPath({})).toBe(
      "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
    );
    expect(resolveWindowsPowerShellPath({ SystemRoot: "..\\evil" })).toBe(
      "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
    );
    expect(resolveWindowsPowerShellPath({ SystemRoot: "C:\\Windows\\..\\Temp" })).toBe(
      "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
    );
    expect(resolveWindowsSystemExecutable("System32\\taskkill.exe", { SystemRoot: "D:\\WinSys" })).toBe(
      "D:\\WinSys\\System32\\taskkill.exe",
    );

    const savedWindowsEnvEntries = Object.entries(process.env).filter(([key]) =>
      /^(?:systemroot|windir)$/i.test(key),
    );
    // Clear all case variants BEFORE setting SystemRoot (Windows process.env is case-insensitive).
    for (const [key] of savedWindowsEnvEntries) {
      delete process.env[key];
    }
    delete process.env.SystemRoot;
    delete process.env.SYSTEMROOT;
    delete process.env.WINDIR;
    delete process.env.windir;
    process.env.SystemRoot = "D:\\WinTest";

    try {
      const spawnedCommands: Array<{ command: string; args: readonly string[] }> = [];
      const fake = createFakeChild();
      const stdin = new PassThrough();
      Object.defineProperty(fake.proc, "stdin", { value: stdin });

      const spawnSpy = ((command: string, args?: readonly string[]) => {
        spawnedCommands.push({ command, args: args ?? [] });
        queueMicrotask(() => {
          fake.stderr.write("https://win-supervisor.example.test/share\n");
        });
        return fake.proc;
      }) as unknown as typeof spawn;

      const adapter = new CommandTunnelAdapter({
        commandTemplate: "fake-tunnel --port {port}",
        isWindows: true,
        useWindowsJobSupervisor: true,
        spawnImpl: spawnSpy,
      });

      const handle = await adapter.start({ localPort: 4173, streamId: "s-win-ps-path" });
      expect(handle.publicUrl).toBe("https://win-supervisor.example.test/share");
      expect(spawnedCommands).toHaveLength(1);
      expect(spawnedCommands[0]!.command).toBe(
        "D:\\WinTest\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
      );
      expect(spawnedCommands[0]!.command).not.toBe("powershell.exe");
      expect(spawnedCommands[0]!.args.slice(0, 5)).toEqual([
        "-NoProfile",
        "-NonInteractive",
        "-ExecutionPolicy",
        "Bypass",
        "-Command",
      ]);

      // Close cleanly by simulating supervisor exiting on TERMINATE stdin write.
      stdin.on("data", () => {
        fake.proc.kill("SIGTERM");
      });
      await handle.close();

      // Verify runTaskkill also spawns absolute System32\taskkill.exe, never bare "taskkill".
      const taskkillCalls: string[] = [];
      const tkRes = await runTaskkill(4242, ((cmd: string) => {
        taskkillCalls.push(cmd);
        const proc = new EventEmitter() as ChildProcess;
        queueMicrotask(() => proc.emit("exit", 0));
        return proc;
      }) as unknown as typeof spawn);
      expect(tkRes.code).toBe(0);
      expect(taskkillCalls).toEqual(["D:\\WinTest\\System32\\taskkill.exe"]);
    } finally {
      delete process.env.SystemRoot;
      delete process.env.SYSTEMROOT;
      delete process.env.WINDIR;
      delete process.env.windir;
      for (const [key, value] of savedWindowsEnvEntries) {
        if (value !== undefined) {
          process.env[key] = value;
        }
      }
    }
  });

  test("CommandTunnelAdapter cleans up spawned child when onPendingHandle throws synchronously or rejects asynchronously, and preserves retry handle on teardown failure", async () => {
    // 1. Synchronous throw in onPendingHandle tears down child before rejecting.
    {
      const fake = createFakePosixChild(6101, false);
      let terminated = false;
      const adapter = new CommandTunnelAdapter({
        commandTemplate: "fake-tunnel --port {port}",
        isWindows: false,
        termGraceMs: 25,
        killWaitMs: 25,
        spawnImpl: (() => fake.proc) as unknown as typeof spawn,
        terminateImpl: async () => {
          terminated = true;
          fake.markExited(0, "SIGTERM");
        },
      });

      await expect(
        adapter.start({
          localPort: 4173,
          streamId: "s-cmd-reg-sync-throw",
          onPendingHandle: () => {
            throw new Error("sync registration boom");
          },
        }),
      ).rejects.toThrow(/sync registration boom/);
      expect(terminated).toBe(true);
      expect(fake.proc.exitCode).toBe(0);
    }

    // 2. Async rejection in onPendingHandle tears down child even if URL arrives before rejection.
    {
      const fake = createFakePosixChild(6102, false);
      let terminated = false;
      const adapter = new CommandTunnelAdapter({
        commandTemplate: "fake-tunnel --port {port}",
        isWindows: false,
        termGraceMs: 25,
        killWaitMs: 25,
        spawnImpl: (() => {
          queueMicrotask(() => {
            fake.stdout.write("https://cmd-async-reg-fail.example.test/share\n");
          });
          return fake.proc;
        }) as unknown as typeof spawn,
        terminateImpl: async () => {
          terminated = true;
          fake.markExited(0, "SIGTERM");
        },
      });

      await expect(
        adapter.start({
          localPort: 4173,
          streamId: "s-cmd-reg-async-reject",
          onPendingHandle: async () => {
            await new Promise((r) => setTimeout(r, 15));
            throw new Error("async registration boom");
          },
        }),
      ).rejects.toThrow(/async registration boom/);
      expect(terminated).toBe(true);
      expect(fake.proc.exitCode).toBe(0);
    }

    // 3. Throwing onPendingHandle + failing teardown preserves a retryable pendingHandle on the error.
    {
      const fake = createFakePosixChild(6103, false);
      let terminateAttempts = 0;
      const adapter = new CommandTunnelAdapter({
        commandTemplate: "fake-tunnel --port {port}",
        isWindows: false,
        termGraceMs: 25,
        killWaitMs: 25,
        spawnImpl: (() => fake.proc) as unknown as typeof spawn,
        terminateImpl: async () => {
          terminateAttempts += 1;
          if (terminateAttempts === 1) {
            throw new Error("EPERM during command teardown");
          }
          fake.markExited(0, "SIGTERM");
        },
      });

      let caught: TransportErrorWithPendingHandle | undefined;
      try {
        await adapter.start({
          localPort: 4173,
          streamId: "s-cmd-reg-retry",
          onPendingHandle: () => {
            throw new Error("registration threw before saving handle");
          },
        });
      } catch (err) {
        caught = err as TransportErrorWithPendingHandle;
      }

      expect(caught).toBeInstanceOf(Error);
      expect(caught!.message).toContain("registration threw before saving handle");
      expect(caught!.message).toContain("EPERM during command teardown");
      expect(typeof caught!.pendingHandle?.close).toBe("function");
      expect(terminateAttempts).toBe(1);

      await caught!.pendingHandle!.close();
      expect(terminateAttempts).toBe(2);
      expect(fake.proc.exitCode).toBe(0);
    }
  });

  test("CloudflareTunnelAdapter cleans up spawned child when onPendingHandle throws synchronously or rejects asynchronously, and preserves retry handle on teardown failure", async () => {
    // 1. Synchronous throw in onPendingHandle tears down child before rejecting.
    {
      const fake = createFakePosixChild(6201, false);
      let killed = false;
      fake.proc.kill = ((signal?: NodeJS.Signals | number) => {
        killed = true;
        fake.markExited(null, (signal as NodeJS.Signals) ?? "SIGTERM");
        return true;
      }) as ChildProcess["kill"];

      const adapter = new CloudflareTunnelAdapter({
        binaryPath: process.execPath,
        termGraceMs: 25,
        killWaitMs: 25,
        spawnImpl: (() => fake.proc) as unknown as typeof spawn,
      });

      await expect(
        adapter.start({
          localPort: 4173,
          streamId: "s-cf-reg-sync-throw",
          onPendingHandle: () => {
            throw new Error("cf sync registration boom");
          },
        }),
      ).rejects.toThrow(/cf sync registration boom/);
      expect(killed).toBe(true);
    }

    // 2. Async rejection in onPendingHandle tears down child even if trycloudflare URL arrives first.
    {
      const fake = createFakePosixChild(6202, false);
      let killed = false;
      fake.proc.kill = ((signal?: NodeJS.Signals | number) => {
        killed = true;
        fake.markExited(null, (signal as NodeJS.Signals) ?? "SIGTERM");
        return true;
      }) as ChildProcess["kill"];

      const adapter = new CloudflareTunnelAdapter({
        binaryPath: process.execPath,
        termGraceMs: 25,
        killWaitMs: 25,
        spawnImpl: (() => {
          queueMicrotask(() => {
            fake.stderr.write("https://cf-async-reg-fail.trycloudflare.com\n");
          });
          return fake.proc;
        }) as unknown as typeof spawn,
      });

      await expect(
        adapter.start({
          localPort: 4173,
          streamId: "s-cf-reg-async-reject",
          onPendingHandle: async () => {
            await new Promise((r) => setTimeout(r, 15));
            throw new Error("cf async registration boom");
          },
        }),
      ).rejects.toThrow(/cf async registration boom/);
      expect(killed).toBe(true);
    }

    // 3. Throwing onPendingHandle + failing teardown preserves a retryable pendingHandle on the error.
    {
      const fake = createFakePosixChild(6203, false);
      let killAttempts = 0;
      fake.proc.kill = ((signal?: NodeJS.Signals | number) => {
        killAttempts += 1;
        if (killAttempts === 1) {
          throw errnoError("EPERM", "cf EPERM during teardown");
        }
        fake.markExited(null, (signal as NodeJS.Signals) ?? "SIGTERM");
        return true;
      }) as ChildProcess["kill"];

      const adapter = new CloudflareTunnelAdapter({
        binaryPath: process.execPath,
        termGraceMs: 25,
        killWaitMs: 25,
        killImpl: () => true,
        spawnImpl: (() => fake.proc) as unknown as typeof spawn,
      });

      let caught: TransportErrorWithPendingHandle | undefined;
      try {
        await adapter.start({
          localPort: 4173,
          streamId: "s-cf-reg-retry",
          onPendingHandle: () => {
            throw new Error("cf registration threw before saving handle");
          },
        });
      } catch (err) {
        caught = err as TransportErrorWithPendingHandle;
      }

      expect(caught).toBeInstanceOf(Error);
      expect(caught!.message).toContain("cf registration threw before saving handle");
      expect(caught!.message).toContain("cf EPERM during teardown");
      expect(typeof caught!.pendingHandle?.close).toBe("function");
      expect(killAttempts).toBe(1);

      await caught!.pendingHandle!.close();
      expect(killAttempts).toBe(2);
    }
  });

  test("Windows Job Object supervisor sets JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE in C# (no PowerShell nested struct copy) and terminates + waits on pi.hProcess on AssignProcessToJobObject failure", async () => {
    const script = WINDOWS_JOB_SUPERVISOR_SCRIPT;

    // Split out the PowerShell section outside Add-Type C# block.
    const csharpStart = script.indexOf('Add-Type -TypeDefinition @"');
    const csharpEnd = script.indexOf('"@', csharpStart + 27);
    expect(csharpStart).toBeGreaterThan(-1);
    expect(csharpEnd).toBeGreaterThan(csharpStart);
    const csharpBlock = script.slice(csharpStart, csharpEnd);
    const psTail = script.slice(csharpEnd + 2);

    // 1. PowerShell code must NEVER mutate a nested struct field copy like `$ext.BasicLimitInformation.LimitFlags = ...`.
    expect(psTail).not.toMatch(/\$[A-Za-z_]\w*\.[A-Za-z_]\w*\.[A-Za-z_]\w*\s*=/);
    expect(psTail).toContain("[PeekfeedWinJob]::ConfigureKillOnClose($hJob)");

    // 2. C# helper configures JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE directly on the struct and calls SetInformationJobObject.
    expect(csharpBlock).toContain("public static bool ConfigureKillOnClose(IntPtr hJob)");
    expect(csharpBlock).toContain("ext.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;");
    expect(csharpBlock).toContain(
      "SetInformationJobObject(hJob, JobObjectExtendedLimitInformation, ptr, (uint)size)",
    );

    // 3. C# helper imports TerminateProcess and confirms exit via WaitForSingleObject (including when TerminateProcess returns false).
    expect(csharpBlock).toContain("public static extern bool TerminateProcess(IntPtr hProcess, uint uExitCode);");
    expect(csharpBlock).toContain("public static bool TerminateAndWaitProcess(IntPtr hProcess, uint exitCode, uint waitMs)");
    expect(csharpBlock).toContain("TerminateProcess(hProcess, exitCode)");
    expect(csharpBlock).toContain("WaitForSingleObject(hProcess, effectiveWait) == WAIT_OBJECT_0");

    // 4. AssignProcessToJobObject failure branch calls TerminateAndWaitProcess($pi.hProcess, ...) BEFORE closing pi.hThread / pi.hProcess,
    //    and exits with code 3 when termination cannot be confirmed.
    const assignMatch = psTail.match(
      /if\s*\(-not\s*\[PeekfeedWinJob\]::AssignProcessToJobObject\(\$hJob,\s*\$pi\.hProcess\)\)\s*\{([\s\S]*?)\n\}/,
    );
    expect(assignMatch).not.toBeNull();
    const assignFailureBranch = assignMatch![1]!;
    const termIdx = assignFailureBranch.indexOf(
      "[PeekfeedWinJob]::TerminateAndWaitProcess($pi.hProcess, 1,",
    );
    const closeThreadIdx = assignFailureBranch.indexOf("[PeekfeedWinJob]::CloseHandle($pi.hThread)");
    const closeProcIdx = assignFailureBranch.indexOf("[PeekfeedWinJob]::CloseHandle($pi.hProcess)");
    expect(termIdx).toBeGreaterThan(-1);
    expect(closeThreadIdx).toBeGreaterThan(termIdx);
    expect(closeProcIdx).toBeGreaterThan(termIdx);
    expect(assignFailureBranch).toContain("if (-not $terminated)");
    expect(assignFailureBranch).toContain("exit 3");

    // 5. CommandTunnelAdapter does NOT count supervisor exit code 3 (unconfirmed unassigned child termination) as successful cleanup.
    const fake = createFakePosixChild(6301, false);

    const adapter = new CommandTunnelAdapter({
      commandTemplate: "fake-tunnel --port {port}",
      isWindows: true,
      useWindowsJobSupervisor: true,
      killWaitMs: 25,
      spawnImpl: (() => {
        queueMicrotask(() => {
          fake.stderr.write(
            "Failed to confirm termination of suspended child process after AssignProcessToJobObject failure\n",
          );
          fake.markExited(3, null);
        });
        return fake.proc;
      }) as unknown as typeof spawn,
    });

    let caught: TransportErrorWithPendingHandle | undefined;
    try {
      await adapter.start({ localPort: 4173, streamId: "s-win-assign-unconfirmed" });
    } catch (err) {
      caught = err as TransportErrorWithPendingHandle;
    }
    expect(caught).toBeInstanceOf(Error);
    expect(caught!.message).toContain("Tunnel command exited early (code=3)");
    expect(caught!.message).toContain(
      "Windows tunnel supervisor failed to confirm termination of unassigned child process",
    );
  });

  test("Finding 3: CommandTunnelAdapter and CloudflareTunnelAdapter keep abort, timeout, and child-exit cancellation active while async onPendingHandle is pending after URL arrival", async () => {
    const createDeferred = () => {
      let resolve!: () => void;
      const promise = new Promise<void>((r) => {
        resolve = r;
      });
      return { promise, resolve };
    };

    // --- CommandTunnelAdapter: URL arrival followed independently by abort, timeout, and child exit ---
    for (const scenario of ["abort", "timeout", "exit"] as const) {
      const fake = createFakePosixChild(6400 + (scenario === "abort" ? 1 : scenario === "timeout" ? 2 : 3), false);
      const regDeferred = createDeferred();
      const abortController = new AbortController();
      let terminateCalls = 0;

      const adapter = new CommandTunnelAdapter({
        commandTemplate: "fake-tunnel --port {port}",
        isWindows: false,
        startupTimeoutMs: scenario === "timeout" ? 60 : 2_000,
        termGraceMs: 25,
        killWaitMs: 25,
        spawnImpl: (() => {
          queueMicrotask(() => {
            fake.stderr.write("https://cmd-pending-reg.example.test/share\n");
            setTimeout(() => {
              if (scenario === "abort") {
                abortController.abort();
              } else if (scenario === "exit") {
                fake.stderr.write("fatal: child died during registration\n");
                fake.markExited(1, null);
              }
            }, 15);
          });
          return fake.proc;
        }) as unknown as typeof spawn,
        terminateImpl: async () => {
          terminateCalls += 1;
          fake.markExited(0, "SIGTERM");
        },
      });

      let caught: Error | undefined;
      try {
        await adapter.start({
          localPort: 4173,
          streamId: `s-cmd-pending-${scenario}`,
          signal: abortController.signal,
          onPendingHandle: () => regDeferred.promise,
        });
      } catch (err) {
        caught = err as Error;
      }

      // Resolving registration after cancellation must never turn a failed start into success.
      regDeferred.resolve();
      await Promise.resolve();

      expect(caught, `CommandTunnelAdapter ${scenario}`).toBeInstanceOf(Error);
      if (scenario === "abort") {
        expect(caught!.message).toContain("aborted");
      } else if (scenario === "timeout") {
        expect(caught!.message).toMatch(/Timed out/i);
      } else {
        expect(caught!.message).toMatch(/exited early/i);
      }
      expect(terminateCalls).toBe(1);
    }

    // --- CloudflareTunnelAdapter: URL arrival followed independently by abort, timeout, and child exit ---
    for (const scenario of ["abort", "timeout", "exit"] as const) {
      const fake = createFakePosixChild(6410 + (scenario === "abort" ? 1 : scenario === "timeout" ? 2 : 3), false);
      const regDeferred = createDeferred();
      const abortController = new AbortController();
      let killCalls = 0;
      const origProcKill = fake.proc.kill.bind(fake.proc);
      fake.proc.kill = ((sig?: NodeJS.Signals | number) => {
        killCalls += 1;
        return origProcKill(sig);
      }) as ChildProcess["kill"];

      const adapter = new CloudflareTunnelAdapter({
        binaryPath: "/usr/bin/true",
        startupTimeoutMs: scenario === "timeout" ? 60 : 2_000,
        termGraceMs: 25,
        killWaitMs: 25,
        spawnImpl: (() => {
          queueMicrotask(() => {
            fake.stderr.write("INF |  https://pending-reg-cf.trycloudflare.com  |\n");
            setTimeout(() => {
              if (scenario === "abort") {
                abortController.abort();
              } else if (scenario === "exit") {
                fake.stderr.write("ERR cloudflared died during registration\n");
                fake.markExited(1, null);
              }
            }, 15);
          });
          return fake.proc;
        }) as unknown as typeof spawn,
        killImpl: ((_pid: number, sig?: NodeJS.Signals | number) => {
          if (sig === 0) {
            if (fake.proc.exitCode !== null || fake.proc.signalCode !== null) {
              const e = new Error("ESRCH") as NodeJS.ErrnoException;
              e.code = "ESRCH";
              throw e;
            }
            return true;
          }
          killCalls += 1;
          fake.markExited(0, "SIGTERM");
          return true;
        }) as unknown as typeof process.kill,
      });

      let caught: Error | undefined;
      try {
        await adapter.start({
          localPort: 4173,
          streamId: `s-cf-pending-${scenario}`,
          signal: abortController.signal,
          onPendingHandle: () => regDeferred.promise,
        });
      } catch (err) {
        caught = err as Error;
      }

      regDeferred.resolve();
      await Promise.resolve();

      expect(caught, `CloudflareTunnelAdapter ${scenario}`).toBeInstanceOf(Error);
      if (scenario === "abort") {
        expect(caught!.message).toContain("aborted");
      } else if (scenario === "timeout") {
        expect(caught!.message).toMatch(/Timed out/i);
      } else {
        expect(caught!.message).toMatch(/exited before publishing/i);
      }
      if (scenario !== "exit") {
        expect(killCalls).toBeGreaterThanOrEqual(1);
      }
    }
  });

  test("Finding 6: Windows Job Object supervisor distinguishes confirmed-empty child exit code 3 from unconfirmed orphan cleanup", async () => {
    // 1. Static script check: normal child exit emits CHILD_EXITED status and exits 0 (never `exit $childCode`),
    //    while unconfirmed orphan branch emits UNCONFIRMED_ORPHAN and exits 3.
    expect(WINDOWS_JOB_SUPERVISOR_SCRIPT).toContain("Write-SupervisorStatus ('CHILD_EXITED:' + $childCode)");
    expect(WINDOWS_JOB_SUPERVISOR_SCRIPT).not.toContain("exit $childCode");
    expect(WINDOWS_JOB_SUPERVISOR_SCRIPT).toContain("Write-SupervisorStatus 'UNCONFIRMED_ORPHAN'");

    // 2. Confirmed-empty startup exit where the wrapped tunnel command legitimately exited with code 3:
    //    reports original child exit code 3, strips supervisor token from diagnostics, and closes cleanly.
    {
      const fake = createFakePosixChild(6501, false);
      let capturedToken = "";
      const adapter = new CommandTunnelAdapter({
        commandTemplate: "fake-tunnel --port {port}",
        isWindows: true,
        useWindowsJobSupervisor: true,
        killWaitMs: 25,
        spawnImpl: ((_cmd: string, _args?: readonly string[], opts?: { env?: NodeJS.ProcessEnv }) => {
          capturedToken = opts?.env?.PEEKFEED_SUPERVISOR_TOKEN ?? "";
          queueMicrotask(() => {
            fake.stderr.write("normal child failure before URL\n");
            fake.stderr.write(`__PEEKFEED_WIN_SUPERVISOR__:${capturedToken}:CHILD_EXITED:3\n`);
            fake.stderr.end();
            fake.markExited(0, null);
          });
          return fake.proc;
        }) as unknown as typeof spawn,
      });

      let caught: TransportErrorWithPendingHandle | undefined;
      try {
        await adapter.start({ localPort: 4173, streamId: "s-win-child-exit-3-startup" });
      } catch (err) {
        caught = err as TransportErrorWithPendingHandle;
      }

      expect(capturedToken.length).toBeGreaterThanOrEqual(16);
      expect(caught).toBeInstanceOf(Error);
      expect(caught!.message).toContain("Tunnel command exited early (code=3)");
      expect(caught!.message).not.toContain("unassigned child process");
      expect(caught!.message).not.toContain(capturedToken);
      expect(caught!.pendingHandle).toBeUndefined();
    }

    // 3. Confirmed-empty post-startup exit with child exit code 3: handle.close() resolves cleanly.
    {
      const fake = createFakePosixChild(6502, false);
      let capturedToken = "";
      const adapter = new CommandTunnelAdapter({
        commandTemplate: "fake-tunnel --port {port}",
        isWindows: true,
        useWindowsJobSupervisor: true,
        killWaitMs: 25,
        spawnImpl: ((_cmd: string, _args?: readonly string[], opts?: { env?: NodeJS.ProcessEnv }) => {
          capturedToken = opts?.env?.PEEKFEED_SUPERVISOR_TOKEN ?? "";
          queueMicrotask(() => {
            fake.stderr.write("https://win-exit3.example.test/share\n");
          });
          return fake.proc;
        }) as unknown as typeof spawn,
      });

      const handle = await adapter.start({ localPort: 4173, streamId: "s-win-child-exit-3-running" });
      expect(handle.publicUrl).toBe("https://win-exit3.example.test/share");
      fake.stderr.write(`__PEEKFEED_WIN_SUPERVISOR__:${capturedToken}:CHILD_EXITED:3\n`);
      fake.stderr.end();
      fake.markExited(0, null);
      await expect(handle.close()).resolves.toBeUndefined();
    }

    // 4. Unconfirmed orphan cleanup (supervisor emits UNCONFIRMED_ORPHAN and exits 3):
    //    close fails and preserves pendingHandle.
    {
      const fake = createFakePosixChild(6503, false);
      let capturedToken = "";
      const adapter = new CommandTunnelAdapter({
        commandTemplate: "fake-tunnel --port {port}",
        isWindows: true,
        useWindowsJobSupervisor: true,
        killWaitMs: 25,
        spawnImpl: ((_cmd: string, _args?: readonly string[], opts?: { env?: NodeJS.ProcessEnv }) => {
          capturedToken = opts?.env?.PEEKFEED_SUPERVISOR_TOKEN ?? "";
          queueMicrotask(() => {
            fake.stderr.write(`__PEEKFEED_WIN_SUPERVISOR__:${capturedToken}:UNCONFIRMED_ORPHAN\n`);
            fake.stderr.write("Failed to confirm termination of suspended child process\n");
            fake.stderr.end();
            fake.markExited(3, null);
          });
          return fake.proc;
        }) as unknown as typeof spawn,
      });

      let caught: TransportErrorWithPendingHandle | undefined;
      try {
        await adapter.start({ localPort: 4173, streamId: "s-win-unconfirmed-orphan-3" });
      } catch (err) {
        caught = err as TransportErrorWithPendingHandle;
      }

      expect(caught).toBeInstanceOf(Error);
      expect(caught!.message).toContain("Tunnel command exited early (code=3)");
      expect(caught!.message).toContain(
        "Windows tunnel supervisor failed to confirm termination of unassigned child process",
      );
      expect(caught!.message).not.toContain(capturedToken);
      expect(typeof caught!.pendingHandle?.close).toBe("function");
      await expect(caught!.pendingHandle!.close()).rejects.toThrow(/unassigned child process/i);
    }
  });

  test("PR #28 Astra Finding 3: Windows Job Object supervisor reads stdin on a dedicated background thread instead of synchronous ReadLineAsync", () => {
    // [Console]::In.ReadLineAsync() executes synchronously on Console.In's SyncTextReader and blocks
    // the monitoring loop before it can observe an immediately exiting child while stdin stays open.
    expect(WINDOWS_JOB_SUPERVISOR_SCRIPT).not.toContain("ReadLineAsync()");
    expect(WINDOWS_JOB_SUPERVISOR_SCRIPT).toContain("new Thread(");
    expect(WINDOWS_JOB_SUPERVISOR_SCRIPT).toContain("thread.IsBackground = true;");
    expect(WINDOWS_JOB_SUPERVISOR_SCRIPT).toContain("Console.OpenStandardInput()");
    expect(WINDOWS_JOB_SUPERVISOR_SCRIPT).toContain("[PeekfeedWinJob]::StartStdinReader()");
    expect(WINDOWS_JOB_SUPERVISOR_SCRIPT).toContain("[PeekfeedWinJob]::TryDequeueControlLine(");
    expect(WINDOWS_JOB_SUPERVISOR_SCRIPT).toContain("[PeekfeedWinJob]::IsStdinClosed()");

    const startReaderIdx = WINDOWS_JOB_SUPERVISOR_SCRIPT.indexOf("[PeekfeedWinJob]::StartStdinReader()");
    const loopIdx = WINDOWS_JOB_SUPERVISOR_SCRIPT.indexOf("while ($true)");
    expect(startReaderIdx).toBeGreaterThan(-1);
    expect(loopIdx).toBeGreaterThan(startReaderIdx);
  });

  test("PR #28 Astra Finding 3: Windows Job Object supervisor preserves unsigned uint32 high-bit exit codes (e.g. 0xC0000005) without signed [int] overflow", async () => {
    // 1. Static script checks: $childCode stays [uint32] throughout and never narrows to signed [int].
    expect(WINDOWS_JOB_SUPERVISOR_SCRIPT).not.toMatch(/\$childCode\s*=\s*\[int\]/);
    expect(WINDOWS_JOB_SUPERVISOR_SCRIPT).toContain("$childCode = [uint32]0");
    expect(WINDOWS_JOB_SUPERVISOR_SCRIPT).toContain("$childCode = [uint32]$code");
    expect(WINDOWS_JOB_SUPERVISOR_SCRIPT).toContain("Write-SupervisorStatus ('CHILD_EXITED:' + $childCode)");

    const highBitExitCode = 0xc0000005; // 3221225477 (STATUS_ACCESS_VIOLATION)

    // 2. Synthetic startup exit with unsigned high-bit exit code 0xC0000005 (3221225477):
    //    reports exact unsigned code without misclassifying as unconfirmed_active/orphan.
    {
      const fake = createFakePosixChild(6510, false);
      let capturedToken = "";
      const adapter = new CommandTunnelAdapter({
        commandTemplate: "fake-tunnel --port {port}",
        isWindows: true,
        useWindowsJobSupervisor: true,
        killWaitMs: 25,
        spawnImpl: ((_cmd: string, _args?: readonly string[], opts?: { env?: NodeJS.ProcessEnv }) => {
          capturedToken = opts?.env?.PEEKFEED_SUPERVISOR_TOKEN ?? "";
          queueMicrotask(() => {
            fake.stderr.write("synthetic access violation\n");
            fake.stderr.write(`__PEEKFEED_WIN_SUPERVISOR__:${capturedToken}:CHILD_EXITED:${highBitExitCode}\n`);
            fake.stderr.end();
            fake.markExited(0, null);
          });
          return fake.proc;
        }) as unknown as typeof spawn,
      });

      let caught: TransportErrorWithPendingHandle | undefined;
      try {
        await adapter.start({ localPort: 4173, streamId: "s-win-highbit-startup" });
      } catch (err) {
        caught = err as TransportErrorWithPendingHandle;
      }

      expect(caught).toBeInstanceOf(Error);
      expect(caught!.message).toContain(`Tunnel command exited early (code=${highBitExitCode})`);
      expect(caught!.message).not.toMatch(/active tunnel processes|unassigned child process/i);
      expect(caught!.message).not.toContain(capturedToken);
      expect(caught!.pendingHandle).toBeUndefined();
    }

    // 3. Synthetic post-startup exit with unsigned high-bit exit code 0xC0000005 (3221225477):
    //    handle.close() resolves cleanly without misclassifying cleanup failure.
    {
      const fake = createFakePosixChild(6511, false);
      let capturedToken = "";
      const adapter = new CommandTunnelAdapter({
        commandTemplate: "fake-tunnel --port {port}",
        isWindows: true,
        useWindowsJobSupervisor: true,
        killWaitMs: 25,
        spawnImpl: ((_cmd: string, _args?: readonly string[], opts?: { env?: NodeJS.ProcessEnv }) => {
          capturedToken = opts?.env?.PEEKFEED_SUPERVISOR_TOKEN ?? "";
          queueMicrotask(() => {
            fake.stderr.write("https://win-highbit.example.test/share\n");
          });
          return fake.proc;
        }) as unknown as typeof spawn,
      });

      const handle = await adapter.start({ localPort: 4173, streamId: "s-win-highbit-running" });
      expect(handle.publicUrl).toBe("https://win-highbit.example.test/share");
      fake.stderr.write(`__PEEKFEED_WIN_SUPERVISOR__:${capturedToken}:CHILD_EXITED:${highBitExitCode}\n`);
      fake.stderr.end();
      fake.markExited(0, null);
      await expect(handle.close()).resolves.toBeUndefined();
    }
  });

  test.skipIf(process.platform !== "win32")(
    "PR #28 Astra Finding 3 (win32): Windows Job Object supervisor reports an immediately exiting child (including high-bit 0xC0000005) without timing out or overflowing while stdin remains open",
    async () => {
      // 1. Standard low exit code (7)
      {
        const adapter = new CommandTunnelAdapter({
          commandTemplate: "exit /b 7",
          startupTimeoutMs: 12_000,
          killWaitMs: 500,
        });

        const startedAt = Date.now();
        let caught: Error | undefined;
        try {
          await adapter.start({ localPort: 4173, streamId: "s-win-early-exit-open-stdin" });
        } catch (err) {
          caught = err as Error;
        }
        const elapsedMs = Date.now() - startedAt;

        expect(caught).toBeInstanceOf(Error);
        expect(caught!.message).toContain("Tunnel command exited early (code=7)");
        expect(caught!.message).not.toMatch(/timed out/i);
        expect(elapsedMs).toBeLessThan(10_000);
      }

      // 2. High-bit unsigned exit code 0xC0000005 (3221225477, signed -1073741819 in cmd.exe)
      {
        const adapter = new CommandTunnelAdapter({
          commandTemplate: "exit /b -1073741819",
          startupTimeoutMs: 12_000,
          killWaitMs: 500,
        });

        const startedAt = Date.now();
        let caught: TransportErrorWithPendingHandle | undefined;
        try {
          await adapter.start({ localPort: 4173, streamId: "s-win-highbit-exit-open-stdin" });
        } catch (err) {
          caught = err as TransportErrorWithPendingHandle;
        }
        const elapsedMs = Date.now() - startedAt;

        expect(caught).toBeInstanceOf(Error);
        expect(caught!.message).toContain("Tunnel command exited early (code=3221225477)");
        expect(caught!.message).not.toMatch(/timed out|active tunnel processes|unassigned child process/i);
        expect(caught!.pendingHandle).toBeUndefined();
        expect(elapsedMs).toBeLessThan(10_000);
      }
    },
  );
});
