import { describe, expect, test } from "bun:test";
import { EventEmitter } from "node:events";
import { PassThrough } from "node:stream";
import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import type { ChildProcess, spawn } from "node:child_process";
import { SharedStreamSession } from "../src/core/stream.ts";
import { terminate, TunnelTerminationError } from "../src/transport/command.ts";
import { PeekfeedSidecarServer } from "../src/server/http.ts";
import {
  CloudflareTunnelAdapter,
  CommandTunnelAdapter,
  extractTryCloudflareUrl,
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
      binaryPath: "/fake/cloudflared",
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

  posixTest("early wrapper exit with surviving grandchild fails closed instead of signaling unverified PGID", async () => {
    const dir = mkdtempSync(join(tmpdir(), "peekfeed-pg-"));
    const childPidFile = join(dir, "child.pid");
    let childPid = 0;
    try {
      const adapter = new CommandTunnelAdapter({
        commandTemplate: `sleep 30 & echo $! > '${childPidFile}'; exit 3`,
        startupTimeoutMs: 5000,
      });
      let caught: unknown;
      try {
        await adapter.start({ localPort: 4173, streamId: "s-pg3" });
      } catch (err) {
        caught = err;
      }
      expect(caught).toBeInstanceOf(TunnelTerminationError);
      expect((caught as Error).message).toMatch(/exited early/);
      expect((caught as Error).message).toMatch(/ownership can no longer be verified/i);
      childPid = readPid(childPidFile);
      // Leader already exited while grandchild kept the PGID alive, so the adapter refused
      // to send SIGTERM/SIGKILL to a potentially recycled PGID.
      expect(pidAlive(childPid)).toBe(true);
    } finally {
      if (childPid && pidAlive(childPid)) process.kill(childPid, "SIGKILL");
      rmSync(dir, { recursive: true, force: true });
    }
  });

  posixTest("close() fails closed after wrapper exits with surviving worker without signaling unverified PGID", async () => {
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
      // Wait until the shell leader is actually reaped (ESRCH, not merely an unreaped zombie)
      // so the child exit callback has run and PGID ownership is no longer pinned by the leader.
      expect(
        await waitFor(() => {
          try {
            process.kill(wrapperPid, 0);
            return false;
          } catch (err) {
            return (err as NodeJS.ErrnoException)?.code === "ESRCH";
          }
        }, 3000),
      ).toBe(true);
      await new Promise((r) => setTimeout(r, 25));
      expect(pidAlive(childPid)).toBe(true);

      // Wrapper leader exited while worker survived: close() must refuse to signal an unverified PGID.
      // (Successful post-exit retry once kill(-pid, 0) returns ESRCH is covered deterministically in
      // the injected-probe suite below so it does not depend on container PID 1 reaping orphans.)
      await expect(handle.close()).rejects.toBeInstanceOf(TunnelTerminationError);
      expect(pidAlive(childPid)).toBe(true);

      // Retrying while the worker is still alive continues to fail closed without signaling the PGID.
      await expect(handle.close()).rejects.toBeInstanceOf(TunnelTerminationError);
      expect(pidAlive(childPid)).toBe(true);
    } finally {
      if (childPid && pidAlive(childPid)) {
        try {
          process.kill(childPid, "SIGKILL");
        } catch {
          // ignore already-exited worker
        }
        await waitFor(() => !pidAlive(childPid), 3000);
      }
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

  test("leader gone + tree already confirmed gone resolves without invoking taskkill", async () => {
    const { child, killed } = fakeChild(true);
    let taskkillCalls = 0;
    await terminate(
      child,
      () => true,
      win(async () => {
        taskkillCalls += 1;
        return { code: 0 };
      }),
    );
    expect(taskkillCalls).toBe(0);
    expect(killed).toEqual([]);
  });

  test("leader already exited without confirmed tree termination rejects with TunnelTerminationError and never invokes taskkill", async () => {
    const { child, killed } = fakeChild(true);
    let taskkillCalls = 0;
    const taskkill = async () => {
      taskkillCalls += 1;
      return { code: 128 };
    };
    await expect(terminate(child, () => false, win(taskkill))).rejects.toBeInstanceOf(
      TunnelTerminationError,
    );
    await expect(terminate(child, () => false, win(taskkill))).rejects.toBeInstanceOf(
      TunnelTerminationError,
    );
    expect(taskkillCalls).toBe(0);
    expect(killed).toEqual([]);
  });

  test("leader alive + taskkill exit 0 confirms tree termination and subsequent terminate() never re-invokes taskkill", async () => {
    const { child } = fakeChild(false);
    let taskkillCalls = 0;
    let groupGone = false;
    const taskkill = async () => {
      taskkillCalls += 1;
      (child as any).exitCode = 0;
      return { code: 0 };
    };
    await terminate(child, () => groupGone, {
      isWindows: true,
      taskkill,
      markGroupGone: () => {
        groupGone = true;
      },
    });
    expect(taskkillCalls).toBe(1);
    expect(groupGone).toBe(true);
    await terminate(child, () => groupGone, { isWindows: true, taskkill });
    expect(taskkillCalls).toBe(1);
  });

  test("leader exits DURING a failing taskkill (exit 1): tree-kill failure rejects with TunnelTerminationError and retry never re-invokes taskkill", async () => {
    const { child, killed } = fakeChild(false);
    let taskkillCalls = 0;
    const taskkill = async () => {
      taskkillCalls += 1;
      (child as any).exitCode = 0;
      return { code: 1 };
    };
    await expect(terminate(child, () => false, win(taskkill))).rejects.toThrow(/taskkill/);
    expect(killed).toEqual([]);
    expect(taskkillCalls).toBe(1);

    await expect(terminate(child, () => false, win(taskkill))).rejects.toBeInstanceOf(
      TunnelTerminationError,
    );
    expect(taskkillCalls).toBe(1);
  });

  test("leader exits DURING taskkill returning not-found (128): rejects with TunnelTerminationError and retry never re-invokes taskkill", async () => {
    const { child, killed } = fakeChild(false);
    let taskkillCalls = 0;
    const taskkill = async () => {
      taskkillCalls += 1;
      (child as any).exitCode = 0;
      return { code: 128 };
    };
    await expect(terminate(child, () => false, win(taskkill))).rejects.toBeInstanceOf(
      TunnelTerminationError,
    );
    expect(killed).toEqual([]);
    expect(taskkillCalls).toBe(1);

    await expect(terminate(child, () => false, win(taskkill))).rejects.toBeInstanceOf(
      TunnelTerminationError,
    );
    expect(taskkillCalls).toBe(1);
  });

  test("leader alive + taskkill failure falls back to child.kill() and preserves TunnelTerminationError without retrying taskkill", async () => {
    const { child, killed } = fakeChild(false);
    const boom = new Error("boom");
    let taskkillCalls = 0;
    const taskkill = async () => {
      taskkillCalls += 1;
      return { code: null, error: boom };
    };
    let caught: unknown;
    try {
      await terminate(child, () => false, win(taskkill));
    } catch (err) {
      caught = err;
    }
    expect(killed).toEqual(["kill"]);
    expect(taskkillCalls).toBe(1);
    expect(caught).toBeInstanceOf(TunnelTerminationError);
    expect((caught as Error).message).toMatch(/taskkill/);
    expect((caught as Error).cause).toBe(boom);

    // Retry after leader exited must preserve the unconfirmed error and never call taskkill again.
    let retryErr: unknown;
    try {
      await terminate(child, () => false, win(async () => {
        taskkillCalls += 1;
        return { code: 128 };
      }));
    } catch (err) {
      retryErr = err;
    }
    expect(retryErr).toBeInstanceOf(TunnelTerminationError);
    expect((retryErr as Error).cause).toBe(boom);
    expect(taskkillCalls).toBe(1);
    expect(killed).toEqual(["kill"]);
  });

  test("CommandTunnelAdapter Windows close() preserves unconfirmed TunnelTerminationError across retries when worker survives after fallback child.kill()", async () => {
    const pid = 54321;
    const child = new EventEmitter() as ChildProcess;
    const stdout = new PassThrough();
    const stderr = new PassThrough();
    let exitCode: number | null = null;
    let killCalls = 0;
    // Model a descendant tunnel worker that survives when fallback child.kill() only kills the shell.
    const workerAlive = true;
    Object.defineProperty(child, "pid", { value: pid });
    Object.defineProperty(child, "stdout", { value: stdout });
    Object.defineProperty(child, "stderr", { value: stderr });
    Object.defineProperty(child, "exitCode", { get: () => exitCode });
    Object.defineProperty(child, "signalCode", { get: () => null });
    child.kill = (() => {
      killCalls += 1;
      exitCode = 1;
      queueMicrotask(() => child.emit("exit", 1, null));
      return true;
    }) as ChildProcess["kill"];

    const taskkillError = new Error("taskkill access denied");
    let taskkillAttempt = 0;
    const adapter = new CommandTunnelAdapter({
      commandTemplate: "synthetic-tunnel --port {port}",
      startupTimeoutMs: 5_000,
      termGraceMs: 40,
      killWaitMs: 40,
      isWindows: true,
      taskkillImpl: async (targetPid) => {
        expect(targetPid).toBe(pid);
        taskkillAttempt += 1;
        if (taskkillAttempt === 1) {
          return { code: null, error: taskkillError };
        }
        // If erroneously retried after the shell exited, taskkill would report 128 even though
        // the descendant worker is still running.
        return { code: 128 };
      },
      spawnImpl: (() => {
        setTimeout(() => {
          stdout.write("Forwarding https://win-taskkill-fail.example.test\n");
        }, 10);
        return child;
      }) as unknown as typeof spawn,
    });

    const handle = await adapter.start({ localPort: 4173, streamId: "win-taskkill-1" });
    let closeErr: unknown;
    try {
      await handle.close();
    } catch (err) {
      closeErr = err;
    }
    expect(killCalls).toBe(1);
    expect(taskkillAttempt).toBe(1);
    expect(workerAlive).toBe(true);
    expect(closeErr).toBeInstanceOf(TunnelTerminationError);
    expect((closeErr as Error).message).toMatch(/taskkill/);
    expect((closeErr as Error).cause).toBe(taskkillError);

    // Subsequent close() retries must NOT call taskkill on the retired PID or treat 128 as success:
    // they must continue rejecting with the unconfirmed TunnelTerminationError while the worker may survive.
    let retryErr: unknown;
    try {
      await handle.close();
    } catch (err) {
      retryErr = err;
    }
    expect(retryErr).toBeInstanceOf(TunnelTerminationError);
    expect((retryErr as Error).message).toMatch(/taskkill/);
    expect((retryErr as Error).cause).toBe(taskkillError);
    expect(taskkillAttempt).toBe(1);
    expect(killCalls).toBe(1);
    expect(workerAlive).toBe(true);
  });

  test("CommandTunnelAdapter Windows close() rejects with TunnelTerminationError on non-zero taskkill exit code even when child.kill() succeeds", async () => {
    const pid = 54322;
    const child = new EventEmitter() as ChildProcess;
    const stdout = new PassThrough();
    const stderr = new PassThrough();
    let exitCode: number | null = null;
    let killCalls = 0;
    let taskkillCalls = 0;
    Object.defineProperty(child, "pid", { value: pid });
    Object.defineProperty(child, "stdout", { value: stdout });
    Object.defineProperty(child, "stderr", { value: stderr });
    Object.defineProperty(child, "exitCode", { get: () => exitCode });
    Object.defineProperty(child, "signalCode", { get: () => null });
    child.kill = (() => {
      killCalls += 1;
      exitCode = 1;
      queueMicrotask(() => child.emit("exit", 1, null));
      return true;
    }) as ChildProcess["kill"];

    const adapter = new CommandTunnelAdapter({
      commandTemplate: "synthetic-tunnel --port {port}",
      startupTimeoutMs: 5_000,
      termGraceMs: 40,
      killWaitMs: 40,
      isWindows: true,
      taskkillImpl: async () => {
        taskkillCalls += 1;
        return { code: 1 };
      },
      spawnImpl: (() => {
        setTimeout(() => {
          stdout.write("Forwarding https://win-taskkill-exit1.example.test\n");
        }, 10);
        return child;
      }) as unknown as typeof spawn,
    });

    const handle = await adapter.start({ localPort: 4173, streamId: "win-taskkill-2" });
    await expect(handle.close()).rejects.toBeInstanceOf(TunnelTerminationError);
    expect(killCalls).toBe(1);
    expect(taskkillCalls).toBe(1);

    // Retry must also fail closed without invoking taskkill on the retired PID.
    await expect(handle.close()).rejects.toBeInstanceOf(TunnelTerminationError);
    expect(killCalls).toBe(1);
    expect(taskkillCalls).toBe(1);
  });

  test("CommandTunnelAdapter Windows delayed close() after natural leader exit never invokes taskkill on a retired/reused PID and rejects with TunnelTerminationError", async () => {
    const pid = 54323;
    const child = new EventEmitter() as ChildProcess;
    const stdout = new PassThrough();
    const stderr = new PassThrough();
    let exitCode: number | null = null;
    let killCalls = 0;
    let taskkillCalls = 0;
    Object.defineProperty(child, "pid", { value: pid });
    Object.defineProperty(child, "stdout", { value: stdout });
    Object.defineProperty(child, "stderr", { value: stderr });
    Object.defineProperty(child, "exitCode", { get: () => exitCode });
    Object.defineProperty(child, "signalCode", { get: () => null });
    child.kill = (() => {
      killCalls += 1;
      return true;
    }) as ChildProcess["kill"];

    const adapter = new CommandTunnelAdapter({
      commandTemplate: "synthetic-tunnel --port {port}",
      startupTimeoutMs: 5_000,
      termGraceMs: 40,
      killWaitMs: 40,
      isWindows: true,
      taskkillImpl: async () => {
        taskkillCalls += 1;
        return { code: 0 };
      },
      spawnImpl: (() => {
        setTimeout(() => {
          stdout.write("Forwarding https://win-delayed-close.example.test\n");
        }, 10);
        return child;
      }) as unknown as typeof spawn,
    });

    const handle = await adapter.start({ localPort: 4173, streamId: "win-delayed-close" });
    // Shell leader exits before close() is called; Windows may now reassign `pid` to an unrelated process.
    exitCode = 0;
    child.emit("exit", 0, null);

    await expect(handle.close()).rejects.toBeInstanceOf(TunnelTerminationError);
    await expect(handle.close()).rejects.toBeInstanceOf(TunnelTerminationError);
    expect(taskkillCalls).toBe(0);
    expect(killCalls).toBe(0);
  });

  test("CommandTunnelAdapter Windows close() retries taskkill while leader stays alive and resolves once taskkill succeeds", async () => {
    const pid = 54324;
    const child = new EventEmitter() as ChildProcess;
    const stdout = new PassThrough();
    const stderr = new PassThrough();
    let exitCode: number | null = null;
    let killCalls = 0;
    let taskkillAttempt = 0;
    Object.defineProperty(child, "pid", { value: pid });
    Object.defineProperty(child, "stdout", { value: stdout });
    Object.defineProperty(child, "stderr", { value: stderr });
    Object.defineProperty(child, "exitCode", { get: () => exitCode });
    Object.defineProperty(child, "signalCode", { get: () => null });
    child.kill = (() => {
      // Fallback kill fails to terminate the live leader, so PID remains pinned by the leader.
      killCalls += 1;
      return false;
    }) as ChildProcess["kill"];

    const adapter = new CommandTunnelAdapter({
      commandTemplate: "synthetic-tunnel --port {port}",
      startupTimeoutMs: 5_000,
      termGraceMs: 40,
      killWaitMs: 40,
      isWindows: true,
      taskkillImpl: async (targetPid) => {
        expect(targetPid).toBe(pid);
        taskkillAttempt += 1;
        if (taskkillAttempt === 1) {
          return { code: 1 };
        }
        exitCode = 0;
        queueMicrotask(() => child.emit("exit", 0, null));
        return { code: 0 };
      },
      spawnImpl: (() => {
        setTimeout(() => {
          stdout.write("Forwarding https://win-retry-alive.example.test\n");
        }, 10);
        return child;
      }) as unknown as typeof spawn,
    });

    const handle = await adapter.start({ localPort: 4173, streamId: "win-retry-alive" });
    await expect(handle.close()).rejects.toBeInstanceOf(TunnelTerminationError);
    expect(taskkillAttempt).toBe(1);
    expect(killCalls).toBe(1);

    // Leader is still alive, so retrying close() safely re-runs taskkill and resolves on exit 0.
    await expect(handle.close()).resolves.toBeUndefined();
    expect(taskkillAttempt).toBe(2);

    // Subsequent close() after confirmed tree termination resolves without invoking taskkill again.
    await expect(handle.close()).resolves.toBeUndefined();
    expect(taskkillAttempt).toBe(2);
  });
});

describe("CommandTunnelAdapter POSIX PGID ownership & reuse safety (injected probe)", () => {
  const makeErrno = (code: string, message: string): NodeJS.ErrnoException => {
    const err = new Error(message) as NodeJS.ErrnoException;
    err.code = code;
    return err;
  };

  test("retires PGID confirmed gone at exit and never signals or probes a recycled PGID", async () => {
    const pid = 615151;
    let groupPresent = true;
    const killLog: Array<{ target: number; signal: string | number | undefined }> = [];
    let childKillCalls = 0;

    const child = new EventEmitter() as ChildProcess;
    const stdout = new PassThrough();
    const stderr = new PassThrough();
    let exitCode: number | null = null;
    Object.defineProperty(child, "pid", { value: pid });
    Object.defineProperty(child, "stdout", { value: stdout });
    Object.defineProperty(child, "stderr", { value: stderr });
    Object.defineProperty(child, "exitCode", { get: () => exitCode });
    Object.defineProperty(child, "signalCode", { get: () => null });
    child.kill = (() => {
      childKillCalls += 1;
      return true;
    }) as ChildProcess["kill"];

    const adapter = new CommandTunnelAdapter({
      commandTemplate: "synthetic-tunnel --port {port}",
      startupTimeoutMs: 5_000,
      termGraceMs: 40,
      killWaitMs: 40,
      isWindows: false,
      processKillImpl: ((target: number, signal?: NodeJS.Signals | number) => {
        killLog.push({ target, signal });
        if (target === -pid && groupPresent) {
          return true;
        }
        throw makeErrno("ESRCH", "No such process group");
      }) as typeof process.kill,
      spawnImpl: (() => {
        setTimeout(() => {
          stdout.write("Forwarding https://cmd-pgid-clean.example.test\n");
        }, 10);
        return child;
      }) as unknown as typeof spawn,
    });

    const handle = await adapter.start({ localPort: 4173, streamId: "cmd-pgid-clean" });
    groupPresent = false;
    exitCode = 0;
    child.emit("exit", 0, null);
    expect(killLog).toEqual([{ target: -pid, signal: 0 }]);

    // OS recycles the numeric PGID before close().
    groupPresent = true;
    killLog.length = 0;

    await expect(handle.close()).resolves.toBeUndefined();
    await expect(handle.close()).resolves.toBeUndefined();
    expect(killLog).toEqual([]);
    expect(childKillCalls).toBe(0);
  });

  test("never sends SIGTERM/SIGKILL to a recycled PGID on delayed close() after shell exits with surviving descendant", async () => {
    const pid = 615152;
    let groupPresent = true;
    const killLog: Array<{ target: number; signal: string | number | undefined }> = [];
    let childKillCalls = 0;

    const child = new EventEmitter() as ChildProcess;
    const stdout = new PassThrough();
    const stderr = new PassThrough();
    let exitCode: number | null = null;
    Object.defineProperty(child, "pid", { value: pid });
    Object.defineProperty(child, "stdout", { value: stdout });
    Object.defineProperty(child, "stderr", { value: stderr });
    Object.defineProperty(child, "exitCode", { get: () => exitCode });
    Object.defineProperty(child, "signalCode", { get: () => null });
    child.kill = (() => {
      childKillCalls += 1;
      return true;
    }) as ChildProcess["kill"];

    const adapter = new CommandTunnelAdapter({
      commandTemplate: "synthetic-tunnel --port {port}",
      startupTimeoutMs: 5_000,
      termGraceMs: 40,
      killWaitMs: 40,
      isWindows: false,
      processKillImpl: ((target: number, signal?: NodeJS.Signals | number) => {
        killLog.push({ target, signal });
        if (target === -pid && groupPresent) {
          return true;
        }
        throw makeErrno("ESRCH", "No such process group");
      }) as typeof process.kill,
      spawnImpl: (() => {
        setTimeout(() => {
          stdout.write("Forwarding https://cmd-pgid-recycled.example.test\n");
        }, 10);
        return child;
      }) as unknown as typeof spawn,
    });

    const handle = await adapter.start({ localPort: 4173, streamId: "cmd-pgid-recycled" });
    // Shell exits while descendant keeps PGID alive -> exit probe sees alive, groupGone stays false.
    exitCode = 0;
    child.emit("exit", 0, null);
    expect(killLog).toEqual([{ target: -pid, signal: 0 }]);

    // Descendant later exits and OS recycles the numeric PGID for an unrelated process group.
    killLog.length = 0;
    await expect(handle.close()).rejects.toBeInstanceOf(TunnelTerminationError);
    expect(killLog.every((entry) => entry.signal === 0)).toBe(true);
    expect(
      killLog.some(
        (entry) => entry.target === -pid && (entry.signal === "SIGTERM" || entry.signal === "SIGKILL"),
      ),
    ).toBe(false);
    expect(childKillCalls).toBe(0);

    // Once the non-destructive process-group probe returns ESRCH, retrying close() resolves cleanly
    // and retires the PGID (deterministic even in containers whose PID 1 does not reap orphans).
    groupPresent = false;
    killLog.length = 0;
    await expect(handle.close()).resolves.toBeUndefined();
    expect(killLog).toEqual([{ target: -pid, signal: 0 }]);

    // Subsequent OS reuse after retirement triggers zero probes or signals.
    groupPresent = true;
    killLog.length = 0;
    await expect(handle.close()).resolves.toBeUndefined();
    expect(killLog).toEqual([]);
  });

  test("never escalates to SIGKILL on a potentially recycled PGID when shell leader exits during termGraceMs", async () => {
    const pid = 615153;
    const killLog: Array<{ target: number; signal: string | number | undefined }> = [];

    const child = new EventEmitter() as ChildProcess;
    const stdout = new PassThrough();
    const stderr = new PassThrough();
    let exitCode: number | null = null;
    Object.defineProperty(child, "pid", { value: pid });
    Object.defineProperty(child, "stdout", { value: stdout });
    Object.defineProperty(child, "stderr", { value: stderr });
    Object.defineProperty(child, "exitCode", { get: () => exitCode });
    Object.defineProperty(child, "signalCode", { get: () => null });
    child.kill = (() => true) as ChildProcess["kill"];

    const adapter = new CommandTunnelAdapter({
      commandTemplate: "synthetic-tunnel --port {port}",
      startupTimeoutMs: 5_000,
      termGraceMs: 40,
      killWaitMs: 40,
      isWindows: false,
      processKillImpl: ((target: number, signal?: NodeJS.Signals | number) => {
        killLog.push({ target, signal });
        if (target === -pid && signal === "SIGTERM") {
          // Shell leader exits upon SIGTERM while a descendant (or later recycled group) keeps -pid alive.
          exitCode = 0;
          queueMicrotask(() => child.emit("exit", 0, null));
        }
        if (target === -pid) {
          return true;
        }
        throw makeErrno("ESRCH", "No such process");
      }) as typeof process.kill,
      spawnImpl: (() => {
        setTimeout(() => {
          stdout.write("Forwarding https://cmd-pgid-escalate.example.test\n");
        }, 10);
        return child;
      }) as unknown as typeof spawn,
    });

    const handle = await adapter.start({ localPort: 4173, streamId: "cmd-pgid-escalate" });
    await expect(handle.close()).rejects.toBeInstanceOf(TunnelTerminationError);
    expect(killLog.some((entry) => entry.target === -pid && entry.signal === "SIGTERM")).toBe(true);
    expect(killLog.some((entry) => entry.target === -pid && entry.signal === "SIGKILL")).toBe(false);
  });
});
