import { describe, expect, test } from "bun:test";
import { EventEmitter } from "node:events";
import { PassThrough } from "node:stream";
import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import type { ChildProcess, spawn } from "node:child_process";
import { SharedStreamSession } from "../src/core/stream.ts";
import { terminate } from "../src/transport/command.ts";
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

  test("leader already exited (exit 0) fails closed without invoking taskkill on potentially reassigned PID", async () => {
    const { child } = fakeChild(true);
    let taskkillCalls = 0;
    await expect(
      terminate(
        child,
        () => false,
        win(async () => {
          taskkillCalls += 1;
          return { code: 0 };
        }),
      ),
    ).rejects.toThrow(/already exited on Windows.*reassigned PID/i);
    expect(taskkillCalls).toBe(0);
  });

  test("leader already exited with non-zero code fails closed without invoking taskkill", async () => {
    const { child } = fakeChild(true);
    (child as any).exitCode = 3;
    let taskkillCalls = 0;
    await expect(
      terminate(
        child,
        () => false,
        win(async () => {
          taskkillCalls += 1;
          return { code: 0 };
        }),
      ),
    ).rejects.toThrow(/already exited on Windows.*reassigned PID/i);
    expect(taskkillCalls).toBe(0);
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

  test("leader alive + taskkill failure keeps shell leader alive (no child.kill()) so retry can re-invoke taskkill", async () => {
    const { child, killed } = fakeChild(false);
    await expect(
      terminate(child, () => false, win(async () => ({ code: null, error: new Error("boom") }))),
    ).rejects.toThrow(/process tree.*leaving shell leader alive/i);
    expect(killed).toEqual([]);
    expect(child.exitCode).toBeNull();
    // Subsequent retry succeeds once taskkill recovers because the leader still owns the PID.
    await terminate(child, () => false, win(async () => ({ code: 0 })));
    expect(killed).toEqual([]);
  });

  test("leader alive + taskkill non-zero exit keeps shell leader alive and rejects", async () => {
    const { child, killed } = fakeChild(false);
    await expect(
      terminate(child, () => false, win(async () => ({ code: 1 }))),
    ).rejects.toThrow(/taskkill exit code 1.*leaving shell leader alive/i);
    expect(killed).toEqual([]);
    expect(child.exitCode).toBeNull();
  });

  test("leader alive + exits before taskkill runs (code 128) still rejects because descendants are unconfirmed", async () => {
    const { child, killed } = fakeChild(false);
    const taskkill = async () => {
      (child as any).exitCode = 0;
      return { code: 128 };
    };
    await expect(terminate(child, () => false, win(taskkill))).rejects.toThrow(/taskkill exit code 128/);
    expect(killed).toEqual([]);
  });

  test("leader already exited with signalCode fails closed without invoking taskkill", async () => {
    const { child } = fakeChild(false);
    (child as any).signalCode = "SIGTERM";
    let taskkillCalls = 0;
    await expect(
      terminate(
        child,
        () => false,
        win(async () => {
          taskkillCalls += 1;
          return { code: 0 };
        }),
      ),
    ).rejects.toThrow(/already exited on Windows.*reassigned PID/i);
    expect(taskkillCalls).toBe(0);
  });

  test("taskkill exit code 0 confirms tree termination and resolves without leader fallback", async () => {
    const { child, killed } = fakeChild(false);
    await terminate(child, () => false, win(async () => ({ code: 0 })));
    expect(killed).toEqual([]);
  });
});
