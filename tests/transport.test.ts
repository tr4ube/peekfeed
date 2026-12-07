import { describe, expect, test } from "bun:test";
import { EventEmitter } from "node:events";
import { PassThrough } from "node:stream";
import { existsSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { constants as osConstants, tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { execFileSync, spawn as nodeSpawn, spawnSync, type ChildProcess, type spawn } from "node:child_process";
import { createShareCleanup, createShareShutdown, handleShareStartupFailure } from "../src/cli.ts";
import { SharedStreamSession } from "../src/core/stream.ts";
import {
  createWindowsJobStderrFramer,
  extractGenericHttpsUrl,
  inspectPosixProcessGroup,
  parseLinuxProcStat,
  parsePsOutputForGroup,
  resolveWindowsPowerShellPath,
  resolveWindowsSystemExecutable,
  runTaskkill,
  signalGroup,
  spawnPosixSupervisedCommand,
  spawnWindowsJobCommand,
  terminate,
  TunnelTerminationError,
  WINDOWS_JOB_SUPERVISOR_SCRIPT,
  type ProcessKillFn,
  type WindowsJobController,
  type WindowsProcessTreeHandle,
} from "../src/transport/command.ts";
import { PeekfeedSidecarServer } from "../src/server/http.ts";
import {
  CloudflareTunnelAdapter,
  CommandTunnelAdapter,
  createTunnelDiagnosticBuffer,
  extractTryCloudflareUrl,
  redactTunnelDiagnosticOutput,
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
const winTest = process.platform === "win32" ? test : test.skip;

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

  posixTest("early wrapper exit with surviving grandchild keeps PGID owned and terminates grandchild on failure", async () => {
    const dir = mkdtempSync(join(tmpdir(), "peekfeed-pg-"));
    const childPidFile = join(dir, "child.pid");
    let childPid = 0;
    try {
      const adapter = new CommandTunnelAdapter({
        commandTemplate: `sleep 30 & echo $! > '${childPidFile}'; exit 3`,
        startupTimeoutMs: 400,
      });
      await expect(adapter.start({ localPort: 4173, streamId: "s-pg3" })).rejects.toThrow(
        /exited early/,
      );
      childPid = readPid(childPidFile);
      // POSIX supervisor pinned PGID ownership after wrapper exit so teardown terminated the grandchild.
      expect(pidAlive(childPid)).toBe(false);
    } finally {
      if (childPid && pidAlive(childPid)) process.kill(childPid, "SIGKILL");
      rmSync(dir, { recursive: true, force: true });
    }
  });

  posixTest("close() terminates surviving background worker after wrapper shell exits", async () => {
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
      // Wait until the wrapper shell has actually exited and been reaped (ESRCH)
      // while its background worker remains alive in the supervised process group.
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

      // POSIX supervisor keeps the process group owned after wrapper exit, so close() terminates the worker cleanly.
      await expect(handle.close()).resolves.toBeUndefined();
      expect(pidAlive(childPid)).toBe(false);

      // Subsequent idempotent close() resolves without touching a retired PGID.
      await expect(handle.close()).resolves.toBeUndefined();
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

  posixTest("close() escalates SIGTERM to SIGKILL for a SIGTERM-ignoring worker after wrapper exits (before or during teardown)", async () => {
    const runStubbornWorkerCase = async (
      commandTemplate: (wrapperPidFile: string, childPidFile: string) => string,
      waitWrapperExitBeforeClose: boolean,
      streamId: string,
    ) => {
      const dir = mkdtempSync(join(tmpdir(), "peekfeed-pg-stubborn-"));
      const wrapperPidFile = join(dir, "wrapper.pid");
      const childPidFile = join(dir, "child.pid");
      let childPid = 0;
      try {
        const adapter = new CommandTunnelAdapter({
          commandTemplate: commandTemplate(wrapperPidFile, childPidFile),
          startupTimeoutMs: 5000,
          termGraceMs: 120,
          killWaitMs: 1000,
        });
        const handle = await adapter.start({ localPort: 4173, streamId });
        expect(handle.publicUrl).toBe("https://synthetic-stubborn.example.test");

        const wrapperPid = readPid(wrapperPidFile);
        childPid = readPid(childPidFile);
        if (waitWrapperExitBeforeClose) {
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
        }
        expect(pidAlive(childPid)).toBe(true);

        // Even though the wrapper exits and the worker ignores SIGTERM, the POSIX supervisor stays
        // alive in the PGID so close() safely escalates SIGTERM -> SIGKILL without PGID reuse risk.
        await expect(handle.close()).resolves.toBeUndefined();
        expect(pidAlive(wrapperPid)).toBe(false);
        expect(pidAlive(childPid)).toBe(false);
      } finally {
        if (childPid && pidAlive(childPid)) {
          try {
            process.kill(childPid, "SIGKILL");
          } catch {
            // ignore
          }
          await waitFor(() => !pidAlive(childPid), 3000);
        }
        rmSync(dir, { recursive: true, force: true });
      }
    };

    // Case A: wrapper exits immediately before close() while worker ignores SIGTERM.
    await runStubbornWorkerCase(
      (wrapperPidFile, childPidFile) =>
        `(trap '' TERM; exec sleep 30) & echo $! > '${childPidFile}'; echo $$ > '${wrapperPidFile}'; echo https://synthetic-stubborn.example.test`,
      true,
      "s-pg-stubborn-preexit",
    );

    // Case B: wrapper exits upon SIGTERM while worker ignores SIGTERM and survives termGraceMs.
    await runStubbornWorkerCase(
      (wrapperPidFile, childPidFile) =>
        `trap 'exit 0' TERM; (trap '' TERM; exec sleep 30) & echo $! > '${childPidFile}'; echo $$ > '${wrapperPidFile}'; echo https://synthetic-stubborn.example.test; wait`,
      false,
      "s-pg-stubborn-sigterm-exit",
    );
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

describe("terminate() & CommandTunnelAdapter Windows Job Object teardown (zero numeric-PID targeting)", () => {
  const fakeChild = (exited: boolean, pid = 4242) => {
    const killed: string[] = [];
    const child = new EventEmitter() as ChildProcess;
    let exitCode: number | null = exited ? 0 : null;
    Object.defineProperty(child, "pid", { value: pid });
    Object.defineProperty(child, "stdout", { value: new PassThrough() });
    Object.defineProperty(child, "stderr", { value: new PassThrough() });
    Object.defineProperty(child, "stdin", { value: new PassThrough() });
    Object.defineProperty(child, "exitCode", {
      get: () => exitCode,
      set: (v: number | null) => {
        exitCode = v;
      },
    });
    Object.defineProperty(child, "signalCode", { get: () => null });
    child.kill = (() => {
      killed.push("kill");
      exitCode = 1;
      queueMicrotask(() => child.emit("exit", 1, null));
      return true;
    }) as ChildProcess["kill"];
    return { child, killed, setExited: (code: number) => { exitCode = code; } };
  };

  test("tree already confirmed gone resolves without invoking terminateJob", async () => {
    const { child, killed } = fakeChild(true);
    let terminateCalls = 0;
    const windowsJob: WindowsJobController = {
      isJobGone: () => false,
      terminateJob: async () => {
        terminateCalls += 1;
        return { terminated: true };
      },
    };
    await terminate(child, () => true, { isWindows: true, windowsJob });
    expect(terminateCalls).toBe(0);
    expect(killed).toEqual([]);
  });

  test("job already reported empty by retained Job Object resolves without invoking terminateJob", async () => {
    const { child, killed } = fakeChild(true);
    let terminateCalls = 0;
    const windowsJob: WindowsJobController = {
      isJobGone: () => true,
      terminateJob: async () => {
        terminateCalls += 1;
        return { terminated: true };
      },
    };
    let groupGone = false;
    await terminate(child, () => groupGone, {
      isWindows: true,
      windowsJob,
      markGroupGone: () => {
        groupGone = true;
      },
    });
    expect(groupGone).toBe(true);
    expect(terminateCalls).toBe(0);
    expect(killed).toEqual([]);
  });

  test("missing Windows Job Object handle with a live or exited PID fails closed without invoking child.kill or numeric taskkill", async () => {
    const { child: aliveChild, killed: aliveKilled } = fakeChild(false, 4243);
    await expect(terminate(aliveChild, () => false, { isWindows: true })).rejects.toBeInstanceOf(
      TunnelTerminationError,
    );
    expect(aliveKilled).toEqual([]);

    const { child: exitedChild, killed: exitedKilled } = fakeChild(true, 4244);
    await expect(terminate(exitedChild, () => false, { isWindows: true })).rejects.toBeInstanceOf(
      TunnelTerminationError,
    );
    expect(exitedKilled).toEqual([]);
  });

  test("retained Job Object terminates tree even if shell leader already exited and its numeric PID was reused", async () => {
    const { child, killed } = fakeChild(true, 54323);
    let terminateJobCalls = 0;
    let groupGone = false;
    const windowsJob: WindowsJobController = {
      isJobGone: () => false,
      terminateJob: async () => {
        terminateJobCalls += 1;
        return { terminated: true };
      },
    };

    await terminate(child, () => groupGone, {
      isWindows: true,
      windowsJob,
      markGroupGone: () => {
        groupGone = true;
      },
    });
    expect(terminateJobCalls).toBe(1);
    expect(groupGone).toBe(true);
    expect(killed).toEqual([]);

    // Subsequent terminate() is idempotent and never calls terminateJob again.
    await terminate(child, () => groupGone, { isWindows: true, windowsJob });
    expect(terminateJobCalls).toBe(1);
  });

  test("transient Job Object termination failure rejects with TunnelTerminationError and preserves control pipe for safe retry", async () => {
    const { child, killed } = fakeChild(false, 54324);
    const transientErr = new Error("TerminateJobObject returned ERROR_ACCESS_DENIED");
    let attempts = 0;
    let groupGone = false;
    const windowsJob: WindowsJobController = {
      isJobGone: () => false,
      terminateJob: async () => {
        attempts += 1;
        if (attempts === 1) {
          return { terminated: false, error: transientErr };
        }
        return { terminated: true };
      },
    };

    let caught: unknown;
    try {
      await terminate(child, () => groupGone, {
        isWindows: true,
        windowsJob,
        markGroupGone: () => {
          groupGone = true;
        },
      });
    } catch (err) {
      caught = err;
    }
    expect(caught).toBeInstanceOf(TunnelTerminationError);
    expect((caught as Error).cause).toBe(transientErr);
    expect(attempts).toBe(1);
    expect(groupGone).toBe(false);
    expect(killed).toEqual([]);
    // Control pipes stay intact across transient failures so retry can signal the same supervisor.
    expect(child.stdin?.destroyed).toBe(false);
    expect(child.stderr?.destroyed).toBe(false);

    await expect(
      terminate(child, () => groupGone, {
        isWindows: true,
        windowsJob,
        markGroupGone: () => {
          groupGone = true;
        },
      }),
    ).resolves.toBeUndefined();
    expect(attempts).toBe(2);
    expect(groupGone).toBe(true);
  });

  test("CommandTunnelAdapter Windows close() uses retained Job Object handle safely even after leader exits and retries transient failures", async () => {
    const pid = 54325;
    const child = new EventEmitter() as ChildProcess;
    const stdout = new PassThrough();
    const stderr = new PassThrough();
    let exitCode: number | null = null;
    let killCalls = 0;
    let jobTerminateCalls = 0;
    let workerAlive = true;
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
      isWindows: true,
      windowsJobSpawnImpl: () => {
        setTimeout(() => {
          stdout.write("Forwarding https://win-job-object.example.test\n");
        }, 10);
        return {
          child,
          job: {
            terminateJob: async () => {
              jobTerminateCalls += 1;
              if (jobTerminateCalls === 1) {
                return { terminated: false, error: new Error("transient job error") };
              }
              workerAlive = false;
              return { terminated: true };
            },
          },
        };
      },
    });

    const handle = await adapter.start({ localPort: 4173, streamId: "win-job-1" });
    expect(handle.publicUrl).toBe("https://win-job-object.example.test");

    // Simulate shell leader exiting while descendant tunnel worker stays alive and PID could be reused.
    exitCode = 0;
    child.emit("exit", 0, null);

    // First close() fails transiently on Job Object teardown.
    await expect(handle.close()).rejects.toBeInstanceOf(TunnelTerminationError);
    expect(jobTerminateCalls).toBe(1);
    expect(workerAlive).toBe(true);
    expect(killCalls).toBe(0);

    // Second close() retries on the same retained Job Object handle and confirms worker termination.
    await expect(handle.close()).resolves.toBeUndefined();
    expect(jobTerminateCalls).toBe(2);
    expect(workerAlive).toBe(false);
    expect(killCalls).toBe(0);

    // Subsequent close() is idempotent.
    await expect(handle.close()).resolves.toBeUndefined();
    expect(jobTerminateCalls).toBe(2);
  });

  test("spawnWindowsJobCommand supervisor protocol strips unforgeable JOB_GONE token, ignores forged stderr lines, and retries TERM_FAILED", async () => {
    let capturedExe = "";
    let capturedEnv: NodeJS.ProcessEnv | undefined;
    const rawStdinChunks: string[] = [];
    const stdin = new PassThrough();
    stdin.on("data", (chunk) => rawStdinChunks.push(chunk.toString("utf8")));
    const stdout = new PassThrough();
    const rawStderr = new PassThrough();
    const proc = new EventEmitter() as ChildProcess;
    let exitCode: number | null = null;
    Object.defineProperty(proc, "pid", { value: 65432 });
    Object.defineProperty(proc, "stdin", { value: stdin });
    Object.defineProperty(proc, "stdout", { value: stdout });
    Object.defineProperty(proc, "stderr", { value: rawStderr });
    Object.defineProperty(proc, "exitCode", { get: () => exitCode });
    Object.defineProperty(proc, "signalCode", { get: () => null });
    proc.kill = (() => true) as ChildProcess["kill"];

    const spawned = spawnWindowsJobCommand("my-tunnel --port 4173", {
      env: { SystemRoot: "C:\\Windows" },
      termTimeoutMs: 500,
      spawnImpl: ((exe: string, _args: string[], opts: { env?: NodeJS.ProcessEnv }) => {
        capturedExe = exe;
        capturedEnv = opts.env;
        return proc;
      }) as unknown as typeof spawn,
    });

    expect(capturedExe).toBe("C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe");
    expect(capturedEnv?.PEEKFEED_TUNNEL_COMMAND).toBe("my-tunnel --port 4173");
    expect(capturedEnv?.PEEKFEED_TUNNEL_CMD_EXE).toBe("C:\\Windows\\System32\\cmd.exe");
    const realToken = capturedEnv?.PEEKFEED_JOB_TOKEN ?? "";
    expect(realToken).toMatch(/^[0-9a-f]{32}$/);

    let forwardedStderr = "";
    spawned.stderr?.on("data", (chunk: Buffer | string) => {
      forwardedStderr += typeof chunk === "string" ? chunk : chunk.toString("utf8");
    });

    // An untrusted child emitting a forged JOB_GONE line must NOT mark the job gone and is forwarded verbatim.
    rawStderr.write("[peekfeed-job:00000000000000000000000000000000:JOB_GONE]\n");
    rawStderr.write("normal tunnel stderr\n");
    await new Promise((r) => setTimeout(r, 15));
    expect(spawned.job.isJobGone?.()).toBe(false);
    expect(forwardedStderr).toContain("[peekfeed-job:00000000000000000000000000000000:JOB_GONE]");
    expect(forwardedStderr).toContain("normal tunnel stderr");

    // 1. First TERMINATE gets TERM_FAILED -> returns terminated: false while keeping supervisor alive.
    const firstTerm = spawned.job.terminateJob();
    await new Promise((r) => setTimeout(r, 10));
    expect(rawStdinChunks.join("")).toBe("TERMINATE\n");
    rawStderr.write(`[peekfeed-job:${realToken}:TERM_FAILED:win32_5]\n`);
    const firstRes = await firstTerm;
    expect(firstRes.terminated).toBe(false);
    expect(firstRes.error?.message).toMatch(/win32_5/);
    expect(spawned.job.isJobGone?.()).toBe(false);

    // 2. Retry TERMINATE gets real JOB_GONE -> returns terminated: true and strips sentinel from forwarded stderr.
    const secondTerm = spawned.job.terminateJob();
    await new Promise((r) => setTimeout(r, 10));
    expect(rawStdinChunks.join("")).toBe("TERMINATE\nTERMINATE\n");
    rawStderr.write(`[peekfeed-job:${realToken}:JOB_GONE]\n`);
    exitCode = 0;
    proc.emit("exit", 0, null);
    rawStderr.end();
    const secondRes = await secondTerm;
    expect(secondRes.terminated).toBe(true);
    expect(spawned.job.isJobGone?.()).toBe(true);
    expect(forwardedStderr).not.toContain(realToken);
  });

  test("spawnWindowsJobCommand fails closed when supervisor exits without emitting JOB_GONE", async () => {
    const stdin = new PassThrough();
    const stdout = new PassThrough();
    const rawStderr = new PassThrough();
    const proc = new EventEmitter() as ChildProcess;
    let exitCode: number | null = null;
    Object.defineProperty(proc, "pid", { value: 65433 });
    Object.defineProperty(proc, "stdin", { value: stdin });
    Object.defineProperty(proc, "stdout", { value: stdout });
    Object.defineProperty(proc, "stderr", { value: rawStderr });
    Object.defineProperty(proc, "exitCode", { get: () => exitCode });
    Object.defineProperty(proc, "signalCode", { get: () => null });
    proc.kill = (() => true) as ChildProcess["kill"];

    const spawned = spawnWindowsJobCommand("my-tunnel --port 4173", {
      env: { SystemRoot: "C:\\Windows" },
      termTimeoutMs: 200,
      spawnImpl: (() => proc) as unknown as typeof spawn,
    });

    exitCode = 1;
    proc.emit("exit", 1, null);
    rawStderr.end();

    const res = await spawned.job.terminateJob();
    expect(res.terminated).toBe(false);
    expect(res.error?.message).toMatch(/without confirming job termination/i);
  });

  test("CommandTunnelAdapter startup timeout + transient teardown failure attaches retryClose on TunnelTerminationError", async () => {
    const child = new EventEmitter() as ChildProcess;
    const stdout = new PassThrough();
    const stderr = new PassThrough();
    Object.defineProperty(child, "pid", { value: 65434 });
    Object.defineProperty(child, "stdout", { value: stdout });
    Object.defineProperty(child, "stderr", { value: stderr });
    Object.defineProperty(child, "exitCode", { get: () => null });
    Object.defineProperty(child, "signalCode", { get: () => null });
    child.kill = (() => true) as ChildProcess["kill"];

    let terminateCalls = 0;
    const adapter = new CommandTunnelAdapter({
      commandTemplate: "synthetic-tunnel --port {port}",
      startupTimeoutMs: 30,
      isWindows: true,
      windowsJobSpawnImpl: () => ({
        child,
        job: {
          terminateJob: async () => {
            terminateCalls += 1;
            if (terminateCalls === 1) {
              return { terminated: false, error: new Error("transient startup teardown failure") };
            }
            return { terminated: true };
          },
        },
      }),
    });

    let caught: unknown;
    try {
      await adapter.start({ localPort: 4173, streamId: "win-startup-retry" });
    } catch (err) {
      caught = err;
    }
    expect(caught).toBeInstanceOf(TunnelTerminationError);
    expect(terminateCalls).toBe(1);
    const retryClose = (caught as TunnelTerminationError).retryClose;
    expect(typeof retryClose).toBe("function");
    await expect(retryClose!()).resolves.toBeUndefined();
    expect(terminateCalls).toBe(2);
  });

  test(
    "Windows Job Object supervisor builder emits valid Win32 Job Object C# monitor contract",
    () => {
    let capturedExe = "";
    let capturedArgs: string[] = [];
    let capturedEnv: NodeJS.ProcessEnv = {};
    const stdin = new PassThrough();
    const stdout = new PassThrough();
    const stderr = new PassThrough();
    const proc = new EventEmitter() as ChildProcess;
    Object.defineProperty(proc, "pid", { value: 65435 });
    Object.defineProperty(proc, "stdin", { value: stdin });
    Object.defineProperty(proc, "stdout", { value: stdout });
    Object.defineProperty(proc, "stderr", { value: stderr });
    Object.defineProperty(proc, "exitCode", { get: () => null });
    Object.defineProperty(proc, "signalCode", { get: () => null });
    proc.kill = (() => true) as ChildProcess["kill"];

    spawnWindowsJobCommand("my-tunnel --port 4173", {
      env: { SystemRoot: "C:\\Windows" },
      spawnImpl: ((exe: string, args: string[], opts: { env?: NodeJS.ProcessEnv }) => {
        capturedExe = exe;
        capturedArgs = args;
        capturedEnv = opts.env ?? {};
        return proc;
      }) as unknown as typeof spawn,
    });

    expect(capturedExe).toBe("C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe");
    expect(capturedArgs.slice(0, 3)).toEqual(["-NoProfile", "-NonInteractive", "-Command"]);
    expect(capturedEnv.PEEKFEED_TUNNEL_COMMAND).toBe("my-tunnel --port 4173");
    expect(capturedEnv.PEEKFEED_TUNNEL_CMD_EXE).toBe("C:\\Windows\\System32\\cmd.exe");
    expect(capturedEnv.PEEKFEED_JOB_TOKEN).toMatch(/^[0-9a-f]{32}$/);

    const capturedScript = capturedArgs[capturedArgs.length - 1] ?? "";
    const csMatch = /\$code = @'\n([\s\S]*?)\n'@;/.exec(capturedScript);
    expect(csMatch).not.toBeNull();
    const csSource = csMatch![1]!;

    // Verify Win32 Job Object lifecycle contract in the generated C# monitor source:
    // 1. Creates Job Object with JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE (0x00002000u).
    expect(csSource).toContain("CreateJobObjectW(IntPtr.Zero, null)");
    expect(csSource).toContain("ext.BasicLimitInformation.LimitFlags = 0x00002000u;");
    expect(csSource).toContain("SetInformationJobObject(hJob, 9, ref ext,");
    // 2. Spawns child suspended (CREATE_SUSPENDED | CREATE_NO_WINDOW = 0x08000004u) and binds it
    //    to the Job Object before calling ResumeThread.
    expect(csSource).toContain("0x08000004u");
    const assignIdx = csSource.indexOf("AssignProcessToJobObject(hJob, pi.hProcess)");
    const resumeIdx = csSource.indexOf("ResumeThread(pi.hThread)");
    expect(assignIdx).toBeGreaterThan(-1);
    expect(resumeIdx).toBeGreaterThan(assignIdx);
    // 3. Terminates via retained job handle (TerminateJobObject) and confirms ActiveProcesses == 0.
    expect(csSource).toContain("TerminateJobObject(hJob, 1u)");
    expect(csSource).toContain("QueryInformationJobObject(hJob, 1, out acct,");
    expect(csSource).toContain("return acct.ActiveProcesses == 0;");
    // 4. Two-phase monitor loop after ctrlThread.Start(): waits on shell handle once until signaled,
    //    then sleeps between IsJobEmpty polls without busy-spinning on the signaled shell handle.
    const marker = "ctrlThread.Start();";
    const markerIdx = csSource.indexOf(marker);
    expect(markerIdx).toBeGreaterThan(-1);
    const monitorSection = csSource.slice(markerIdx + marker.length);
    expect(monitorSection).toContain("bool shellExited = false;");
    expect(monitorSection).toMatch(
      /if\s*\(\s*!shellExited\s*\)\s*\{[\s\S]*?WaitForSingleObject\(pi\.hProcess,\s*50u\)[\s\S]*?shellExited\s*=\s*true;/,
    );
    expect(monitorSection).toContain("if (waitRes != 0x00000102u) Thread.Sleep(50);");
    expect(monitorSection).toMatch(/if\s*\(IsJobEmpty\(hJob\)\)\s*\{[\s\S]*?\}\s*Thread\.Sleep\(50\);/);
    expect(monitorSection).not.toContain("waitRes == 0u && IsJobEmpty(hJob)");

    // Optional real C# compilation check when a C# compiler (mcs, csc, or dotnet SDK) is installed.
    const resolveCSharpCompiler = ():
      | ((source: string) => { ok: boolean; output: string })
      | null => {
      const formatSpawnOutput = (res: ReturnType<typeof spawnSync>): string =>
        [res.stdout, res.stderr, res.error?.message]
          .filter((part): part is string => typeof part === "string" && part.trim().length > 0)
          .join("\n")
          .trim();
      const compareDotnetVersions = (a: string, b: string): number => {
        const parse = (v: string) => {
          const [core = "", pre = ""] = v.split("-", 2);
          return { nums: core.split(".").map((n) => Number(n) || 0), pre };
        };
        const pa = parse(a);
        const pb = parse(b);
        const len = Math.max(pa.nums.length, pb.nums.length);
        for (let i = 0; i < len; i++) {
          const diff = (pa.nums[i] ?? 0) - (pb.nums[i] ?? 0);
          if (diff !== 0) return diff;
        }
        if (pa.pre === pb.pre) return 0;
        if (!pa.pre) return 1;
        if (!pb.pre) return -1;
        return pa.pre.localeCompare(pb.pre);
      };
      const quoteRspArg = (arg: string): string => `"${arg.replace(/(\\*)"/g, '$1$1\\"')}"`;

      const mcsCheck = spawnSync("mcs", ["--version"], { encoding: "utf8", timeout: 10_000 });
      if (!mcsCheck.error && mcsCheck.status === 0) {
        return (source: string) => {
          const dir = mkdtempSync(join(tmpdir(), "peekfeed-winjob-cs-"));
          try {
            const csPath = join(dir, "PeekfeedWinJob.cs");
            const dllPath = join(dir, "PeekfeedWinJob.dll");
            writeFileSync(csPath, source, "utf8");
            const res = spawnSync("mcs", ["-target:library", `-out:${dllPath}`, csPath], {
              encoding: "utf8",
              timeout: 20_000,
            });
            return {
              ok: !res.error && res.status === 0 && existsSync(dllPath),
              output: formatSpawnOutput(res),
            };
          } finally {
            rmSync(dir, { recursive: true, force: true });
          }
        };
      }

      const cscCheck = spawnSync("csc", ["-version"], { encoding: "utf8", timeout: 10_000 });
      if (!cscCheck.error && cscCheck.status === 0) {
        return (source: string) => {
          const dir = mkdtempSync(join(tmpdir(), "peekfeed-winjob-cs-"));
          try {
            const csPath = join(dir, "PeekfeedWinJob.cs");
            const dllPath = join(dir, "PeekfeedWinJob.dll");
            writeFileSync(csPath, source, "utf8");
            const res = spawnSync("csc", ["-nologo", "-target:library", `-out:${dllPath}`, csPath], {
              encoding: "utf8",
              timeout: 20_000,
            });
            return {
              ok: !res.error && res.status === 0 && existsSync(dllPath),
              output: formatSpawnOutput(res),
            };
          } finally {
            rmSync(dir, { recursive: true, force: true });
          }
        };
      }

      const probeHome = mkdtempSync(join(tmpdir(), "peekfeed-dotnet-probe-"));
      let sdks: Array<{ version: string; sdkBaseDir: string }> = [];
      let cscTarget: { cscDll: string; refDlls: string[] } | null = null;
      try {
        const probeEnv: NodeJS.ProcessEnv = {
          ...process.env,
          DOTNET_CLI_TELEMETRY_OPTOUT: "1",
          DOTNET_SKIP_FIRST_TIME_EXPERIENCE: "1",
          DOTNET_NOLOGO: "1",
          DOTNET_CLI_HOME: probeHome,
        };
        const sdkCheck = spawnSync("dotnet", ["--list-sdks"], {
          encoding: "utf8",
          env: probeEnv,
          timeout: 15_000,
        });
        sdks =
          !sdkCheck.error && sdkCheck.status === 0 && typeof sdkCheck.stdout === "string"
            ? sdkCheck.stdout
                .split(/\r?\n/)
                .map((line) => line.trim())
                .map((line) => /^(\S+)\s+\[(.+)\]$/.exec(line))
                .filter((m): m is RegExpExecArray => m !== null)
                .map((m) => ({ version: m[1]!, sdkBaseDir: m[2]! }))
                .sort((a, b) => compareDotnetVersions(b.version, a.version))
            : [];

        const findRefDllsForSdk = (sdkVersion: string, sdkBaseDir: string): string[] => {
          const majorMinor = sdkVersion.match(/^(\d+\.\d+)/)?.[1] ?? "";
          const dotnetRoot = dirname(sdkBaseDir);
          const refPackRoot = join(dotnetRoot, "packs", "Microsoft.NETCore.App.Ref");
          if (existsSync(refPackRoot)) {
            let refVersions: string[] = [];
            try {
              refVersions = readdirSync(refPackRoot, { withFileTypes: true })
                .filter((d) => d.isDirectory() || d.isSymbolicLink())
                .map((d) => d.name)
                .sort((a, b) => compareDotnetVersions(b, a));
            } catch {
              refVersions = [];
            }
            const orderedRefVersions = majorMinor
              ? [
                  ...refVersions.filter((v) => v.startsWith(`${majorMinor}.`)),
                  ...refVersions.filter((v) => !v.startsWith(`${majorMinor}.`)),
                ]
              : refVersions;
            for (const refVer of orderedRefVersions) {
              const refParent = join(refPackRoot, refVer, "ref");
              if (!existsSync(refParent)) continue;
              let tfms: string[] = [];
              try {
                tfms = readdirSync(refParent, { withFileTypes: true })
                  .filter((d) => d.isDirectory() || d.isSymbolicLink())
                  .map((d) => d.name)
                  .sort((a, b) => b.localeCompare(a));
              } catch {
                continue;
              }
              const preferredTfm = majorMinor ? `net${majorMinor}` : "";
              const orderedTfms = preferredTfm
                ? [
                    ...tfms.filter((t) => t === preferredTfm),
                    ...tfms.filter((t) => t !== preferredTfm),
                  ]
                : tfms;
              for (const tfm of orderedTfms) {
                const tfmDir = join(refParent, tfm);
                let dlls: string[] = [];
                try {
                  dlls = readdirSync(tfmDir, { withFileTypes: true })
                    .filter(
                      (f) => (f.isFile() || f.isSymbolicLink()) && f.name.toLowerCase().endsWith(".dll"),
                    )
                    .map((f) => join(tfmDir, f.name));
                } catch {
                  continue;
                }
                if (dlls.some((p) => p.toLowerCase().endsWith("system.runtime.dll"))) {
                  return dlls;
                }
              }
            }
          }

          // Fallback to installed Microsoft.NETCore.App runtime assemblies if targeting pack is absent.
          const runtimeCheck = spawnSync("dotnet", ["--list-runtimes"], {
            encoding: "utf8",
            env: probeEnv,
            timeout: 10_000,
          });
          const runtimes =
            !runtimeCheck.error &&
            runtimeCheck.status === 0 &&
            typeof runtimeCheck.stdout === "string"
              ? runtimeCheck.stdout
                  .split(/\r?\n/)
                  .map((line) => line.trim())
                  .map((line) => /^Microsoft\.NETCore\.App\s+(\S+)\s+\[(.+)\]$/.exec(line))
                  .filter((m): m is RegExpExecArray => m !== null)
                  .map((m) => ({ version: m[1]!, baseDir: m[2]! }))
                  .sort((a, b) => compareDotnetVersions(b.version, a.version))
              : [];
          const orderedRuntimes = majorMinor
            ? [
                ...runtimes.filter((r) => r.version.startsWith(`${majorMinor}.`)),
                ...runtimes.filter((r) => !r.version.startsWith(`${majorMinor}.`)),
              ]
            : runtimes;
          const runtimeDllNames = [
            "System.Private.CoreLib.dll",
            "System.Runtime.dll",
            "System.Console.dll",
            "System.Runtime.InteropServices.dll",
            "System.Threading.Thread.dll",
            "System.Threading.dll",
          ];
          for (const rt of orderedRuntimes) {
            const rtDir = join(rt.baseDir, rt.version);
            const dlls = runtimeDllNames
              .map((name) => join(rtDir, name))
              .filter((p) => existsSync(p));
            if (
              dlls.some((p) => p.endsWith("System.Private.CoreLib.dll")) &&
              dlls.some((p) => p.endsWith("System.Console.dll"))
            ) {
              return dlls;
            }
          }
          return [];
        };

        for (const sdk of sdks) {
          const cscDll = join(sdk.sdkBaseDir, sdk.version, "Roslyn", "bincore", "csc.dll");
          if (!existsSync(cscDll)) continue;
          const refDlls = findRefDllsForSdk(sdk.version, sdk.sdkBaseDir);
          if (refDlls.length > 0) {
            cscTarget = { cscDll, refDlls };
            break;
          }
        }
      } finally {
        rmSync(probeHome, { recursive: true, force: true });
      }

      if (cscTarget) {
        const { cscDll, refDlls } = cscTarget;
        // Fast, completely offline Roslyn compilation via `dotnet exec csc.dll` (zero MSBuild/NuGet restore).
        return (source: string) => {
          const dir = mkdtempSync(join(tmpdir(), "peekfeed-winjob-cs-"));
          try {
            const csPath = join(dir, "PeekfeedWinJob.cs");
            const dllPath = join(dir, "PeekfeedWinJob.dll");
            const rspPath = join(dir, "compile.rsp");
            writeFileSync(csPath, source, "utf8");
            const rspLines = [
              "-nologo",
              "-noconfig",
              "-nostdlib+",
              "-target:library",
              `-out:${quoteRspArg(dllPath)}`,
              ...refDlls.map((refDll) => `-r:${quoteRspArg(refDll)}`),
              quoteRspArg(csPath),
            ];
            writeFileSync(rspPath, `${rspLines.join("\n")}\n`, "utf8");
            const res = spawnSync("dotnet", ["exec", cscDll, `@${rspPath}`], {
              cwd: dir,
              env: {
                ...process.env,
                DOTNET_CLI_TELEMETRY_OPTOUT: "1",
                DOTNET_SKIP_FIRST_TIME_EXPERIENCE: "1",
                DOTNET_NOLOGO: "1",
                DOTNET_CLI_HOME: dir,
              },
              encoding: "utf8",
              timeout: 20_000,
            });
            return {
              ok: !res.error && res.status === 0 && existsSync(dllPath),
              output: formatSpawnOutput(res),
            };
          } finally {
            rmSync(dir, { recursive: true, force: true });
          }
        };
      }

      if (sdks.length > 0) {
        const latestSdk = sdks[0]!;
        const tfmMatch = latestSdk.version.match(/^(\d+)\.(\d+)/);
        const tfm = tfmMatch ? `net${tfmMatch[1]}.${tfmMatch[2]}` : "net8.0";
        return (source: string) => {
          const dir = mkdtempSync(join(tmpdir(), "peekfeed-winjob-cs-"));
          try {
            const csPath = join(dir, "PeekfeedWinJob.cs");
            const csprojPath = join(dir, "PeekfeedWinJob.csproj");
            writeFileSync(csPath, source, "utf8");
            writeFileSync(
              join(dir, "NuGet.Config"),
              [
                '<?xml version="1.0" encoding="utf-8"?>',
                "<configuration>",
                "  <packageSources>",
                "    <clear />",
                "  </packageSources>",
                "</configuration>",
              ].join("\n"),
              "utf8",
            );
            writeFileSync(
              csprojPath,
              [
                '<Project Sdk="Microsoft.NET.Sdk">',
                "  <PropertyGroup>",
                `    <TargetFramework>${tfm}</TargetFramework>`,
                "    <OutputType>Library</OutputType>",
                "    <EnableDefaultCompileItems>false</EnableDefaultCompileItems>",
                "    <NuGetAudit>false</NuGetAudit>",
                "  </PropertyGroup>",
                "  <ItemGroup>",
                '    <Compile Include="PeekfeedWinJob.cs" />',
                "  </ItemGroup>",
                "</Project>",
              ].join("\n"),
              "utf8",
            );
            const res = spawnSync(
              "dotnet",
              [
                "build",
                "--nologo",
                "--disable-build-servers",
                "-v:q",
                "-m:1",
                `/p:BaseIntermediateOutputPath=${join(dir, "obj")}/`,
                `/p:BaseOutputPath=${join(dir, "bin")}/`,
                "/p:RestoreIgnoreFailedSources=true",
                csprojPath,
              ],
              {
                cwd: dir,
                env: {
                  ...process.env,
                  DOTNET_CLI_TELEMETRY_OPTOUT: "1",
                  DOTNET_SKIP_FIRST_TIME_EXPERIENCE: "1",
                  DOTNET_NOLOGO: "1",
                  DOTNET_CLI_HOME: dir,
                  NUGET_PACKAGES: join(dir, "nuget-packages"),
                },
                encoding: "utf8",
                timeout: 25_000,
              },
            );
            return {
              ok: !res.error && res.status === 0,
              output: formatSpawnOutput(res),
            };
          } finally {
            rmSync(dir, { recursive: true, force: true });
          }
        };
      }

      return null;
    };

    const compileCSharp = resolveCSharpCompiler();
    if (compileCSharp) {
      const compileResult = compileCSharp(csSource);
      if (!compileResult.ok) {
        throw new Error(`Windows Job Object C# monitor failed to compile:\n${compileResult.output}`);
      }
      expect(compileResult.ok).toBe(true);

      // Verify genuine C# syntax/type errors still fail compilation.
      const invalidResult = compileCSharp("public static class PeekfeedBroken { int x = ; }");
      expect(invalidResult.ok).toBe(false);
    }
  }, 30_000);

  winTest("Windows Job Object supervisor executes real shell/child lifecycle, preserves shell exit code, and terminates lingering children", async () => {
    const dir = mkdtempSync(join(tmpdir(), "peekfeed-winjob-live-"));
    const childDoneFile = join(dir, "child-done.txt");
    const longChildPidFile = join(dir, "long-child.pid");
    let longChildPid = 0;

    try {
      // 1. Short-lived shell (exits with code 7) spawns a longer-lived child (~250ms).
      //    Supervisor must stay alive until the child finishes, mark JOB_GONE, and exit with code 7.
      const naturalSpawn = spawnWindowsJobCommand(
        'start /b "" "%PEEKFEED_TEST_EXEC%" -e "eval(process.env.PEEKFEED_TEST_SCRIPT)" & exit /b 7',
        {
          env: {
            ...process.env,
            PEEKFEED_TEST_EXEC: process.execPath,
            PEEKFEED_TEST_DONE_FILE: childDoneFile,
            PEEKFEED_TEST_SCRIPT:
              "setTimeout(() => { require('node:fs').writeFileSync(process.env.PEEKFEED_TEST_DONE_FILE, 'done'); }, 250);",
          },
          termTimeoutMs: 5000,
        },
      );
      naturalSpawn.stdout?.resume();
      naturalSpawn.stderr?.resume();

      const naturalExitCode = await new Promise<number | null>((resolve, reject) => {
        const timer = setTimeout(
          () => reject(new Error("Timed out waiting for Windows Job Object natural exit")),
          15_000,
        );
        naturalSpawn.child.once("error", (err) => {
          clearTimeout(timer);
          reject(err);
        });
        naturalSpawn.child.once("exit", (code) => {
          clearTimeout(timer);
          resolve(code);
        });
      });

      expect(naturalExitCode).toBe(7);
      expect(readFileSync(childDoneFile, "utf8")).toBe("done");
      expect(await waitFor(() => Boolean(naturalSpawn.job.isJobGone?.()), 2000)).toBe(true);

      // 2. Short-lived shell (exits with code 7) spawns a long-lived child (30s).
      //    Explicit terminateJob() must terminate the surviving child cleanly via TerminateJobObject.
      const termSpawn = spawnWindowsJobCommand(
        'start /b "" "%PEEKFEED_TEST_EXEC%" -e "eval(process.env.PEEKFEED_TEST_SCRIPT)" & exit /b 7',
        {
          env: {
            ...process.env,
            PEEKFEED_TEST_EXEC: process.execPath,
            PEEKFEED_TEST_PID_FILE: longChildPidFile,
            PEEKFEED_TEST_SCRIPT:
              "require('node:fs').writeFileSync(process.env.PEEKFEED_TEST_PID_FILE, String(process.pid)); setTimeout(() => {}, 30000);",
          },
          termTimeoutMs: 5000,
        },
      );
      termSpawn.stdout?.resume();
      termSpawn.stderr?.resume();

      expect(
        await waitFor(() => {
          try {
            longChildPid = readPid(longChildPidFile);
            return longChildPid > 0;
          } catch {
            return false;
          }
        }, 10_000),
      ).toBe(true);
      expect(pidAlive(longChildPid)).toBe(true);

      // Give the short-lived cmd.exe shell time to exit while the background child stays alive in the job.
      await new Promise((r) => setTimeout(r, 150));
      expect(pidAlive(longChildPid)).toBe(true);

      const termRes = await termSpawn.job.terminateJob();
      expect(termRes.terminated).toBe(true);
      expect(termSpawn.job.isJobGone?.()).toBe(true);
      expect(await waitFor(() => !pidAlive(longChildPid), 5000)).toBe(true);
    } finally {
      if (longChildPid && pidAlive(longChildPid)) {
        try {
          process.kill(longChildPid, "SIGKILL");
        } catch {
          // ignore
        }
      }
      rmSync(dir, { recursive: true, force: true });
    }
  });

  test("Windows stderr framing forwards unterminated URLs immediately without stalling startup and strips subsequent JOB_GONE", async () => {
    let realToken = "";
    const stdin = new PassThrough();
    const stdout = new PassThrough();
    const rawStderr = new PassThrough();
    const proc = new EventEmitter() as ChildProcess;
    let exitCode: number | null = null;
    Object.defineProperty(proc, "pid", { value: 65436 });
    Object.defineProperty(proc, "stdin", { value: stdin });
    Object.defineProperty(proc, "stdout", { value: stdout });
    Object.defineProperty(proc, "stderr", { value: rawStderr });
    Object.defineProperty(proc, "exitCode", { get: () => exitCode });
    Object.defineProperty(proc, "signalCode", { get: () => null });
    proc.kill = (() => true) as ChildProcess["kill"];

    stdin.on("data", (chunk) => {
      if (chunk.toString("utf8").includes("TERMINATE")) {
        // Supervisor's EmitControl always prepends `\n` before the control frame.
        rawStderr.write(`\n[peekfeed-job:${realToken}:JOB_GONE]\n`);
        exitCode = 0;
        proc.emit("exit", 0, null);
        rawStderr.end();
      }
    });

    const adapter = new CommandTunnelAdapter({
      commandTemplate: "synthetic-no-newline-tunnel --port {port}",
      startupTimeoutMs: 500,
      isWindows: true,
      windowsJobSpawnImpl: (command) =>
        spawnWindowsJobCommand(command, {
          env: { SystemRoot: "C:\\Windows" },
          termTimeoutMs: 500,
          spawnImpl: ((_exe: string, _args: string[], opts: { env?: NodeJS.ProcessEnv }) => {
            realToken = opts.env?.PEEKFEED_JOB_TOKEN ?? "";
            setTimeout(() => {
              // Emit a delimited URL on stderr WITHOUT any trailing newline and keep running!
              // The Windows stderr framer must forward the unterminated line immediately (no \n wait).
              rawStderr.write("Forwarding https://unterminated-stderr.example.test (ready)");
            }, 10);
            return proc;
          }) as unknown as typeof spawn,
        }),
    });

    const handle = await adapter.start({ localPort: 4173, streamId: "win-unterminated-url" });
    expect(handle.publicUrl).toBe("https://unterminated-stderr.example.test");
    expect(realToken).toMatch(/^[0-9a-f]{32}$/);

    await expect(handle.close()).resolves.toBeUndefined();
  });

  test("Windows stderr framing handles control frames split arbitrarily across chunks and bounds unterminated stderr memory", async () => {
    let realToken = "";
    const stdin = new PassThrough();
    const stdout = new PassThrough();
    const rawStderr = new PassThrough();
    const proc = new EventEmitter() as ChildProcess;
    let exitCode: number | null = null;
    Object.defineProperty(proc, "pid", { value: 65437 });
    Object.defineProperty(proc, "stdin", { value: stdin });
    Object.defineProperty(proc, "stdout", { value: stdout });
    Object.defineProperty(proc, "stderr", { value: rawStderr });
    Object.defineProperty(proc, "exitCode", { get: () => exitCode });
    Object.defineProperty(proc, "signalCode", { get: () => null });
    proc.kill = (() => true) as ChildProcess["kill"];

    const spawned = spawnWindowsJobCommand("my-tunnel --port 4173", {
      env: { SystemRoot: "C:\\Windows" },
      termTimeoutMs: 500,
      spawnImpl: ((_exe: string, _args: string[], opts: { env?: NodeJS.ProcessEnv }) => {
        realToken = opts.env?.PEEKFEED_JOB_TOKEN ?? "";
        return proc;
      }) as unknown as typeof spawn,
    });

    let forwarded = "";
    spawned.stderr?.on("data", (chunk: Buffer | string) => {
      forwarded += typeof chunk === "string" ? chunk : chunk.toString("utf8");
    });

    // (a) Forged control frame split across chunks WITHOUT newline flushes immediately once token diverges.
    const forgedPrefix = "[peekfeed-job:00000000000000000000000000000000:JOB_GONE]";
    for (let i = 0; i < forgedPrefix.length; i += 3) {
      rawStderr.write(forgedPrefix.slice(i, i + 3));
    }
    await new Promise((r) => setTimeout(r, 10));
    expect(spawned.job.isJobGone?.()).toBe(false);
    expect(forwarded).toBe(forgedPrefix);

    // (b) Authentic TERM_FAILED and JOB_GONE frames split 1 byte at a time (with \r\n and \n).
    const term1 = spawned.job.terminateJob();
    await new Promise((r) => setTimeout(r, 5));
    const termFailedFrame = `\n[peekfeed-job:${realToken}:TERM_FAILED:win32_5]\r\n`;
    for (const ch of termFailedFrame) {
      rawStderr.write(Buffer.from(ch, "utf8"));
    }
    const res1 = await term1;
    expect(res1.terminated).toBe(false);
    expect(res1.error?.message).toMatch(/win32_5/);
    expect(forwarded).not.toContain(realToken);

    // Interleaved ordinary unterminated bracket text (starts with `[` like a frame, then diverges).
    rawStderr.write("[");
    rawStderr.write("INFO] still running");
    await new Promise((r) => setTimeout(r, 5));
    expect(forwarded).toContain("[INFO] still running");

    // Authentic JOB_GONE split across arbitrary 2-byte chunks.
    const term2 = spawned.job.terminateJob();
    await new Promise((r) => setTimeout(r, 5));
    const jobGoneFrame = `\n[peekfeed-job:${realToken}:JOB_GONE]\n`;
    for (let i = 0; i < jobGoneFrame.length; i += 2) {
      rawStderr.write(Buffer.from(jobGoneFrame.slice(i, i + 2), "utf8"));
    }
    exitCode = 0;
    proc.emit("exit", 0, null);
    rawStderr.end();
    const res2 = await term2;
    expect(res2.terminated).toBe(true);
    expect(spawned.job.isJobGone?.()).toBe(true);
    expect(forwarded).not.toContain(realToken);

    // (c) Direct framer test verifying a large unterminated stderr stream stays strictly bounded.
    const testPrefix = `[peekfeed-job:${"ab".repeat(16)}:`;
    let emittedBytes = 0;
    let maxObservedCandidate = 0;
    const controlLines: string[] = [];
    const framer = createWindowsJobStderrFramer({
      controlPrefix: testPrefix,
      onControlLine: (line) => {
        if (line === `${testPrefix}JOB_GONE]`) {
          controlLines.push(line);
          return true;
        }
        return false;
      },
      onOutput: (text) => {
        emittedBytes += text.length;
      },
    });

    // Stream 256 KB of unterminated progress output with zero newlines, starting with `[`
    // and later testing an overlong pseudo-control prefix.
    framer.push("[");
    maxObservedCandidate = Math.max(maxObservedCandidate, framer.getBufferedCandidateLength());
    const progressChunk = ".".repeat(1024);
    for (let i = 0; i < 256; i += 1) {
      framer.push(progressChunk);
      maxObservedCandidate = Math.max(maxObservedCandidate, framer.getBufferedCandidateLength());
    }
    expect(emittedBytes).toBe(1 + 256 * 1024);
    expect(framer.getBufferedCandidateLength()).toBe(0);
    expect(maxObservedCandidate).toBeLessThanOrEqual(framer.maxBufferedCandidateLength);

    // Even a line beginning with the exact controlPrefix + valid tag prefix without newline
    // flushes as soon as it exceeds maxBufferedCandidateLength and never grows unbounded.
    framer.push("\n");
    const overlongPrefix = `${testPrefix}TERM_FAILED:`;
    framer.push(overlongPrefix);
    maxObservedCandidate = Math.max(maxObservedCandidate, framer.getBufferedCandidateLength());
    for (let i = 0; i < 64; i += 1) {
      framer.push("z".repeat(512));
      maxObservedCandidate = Math.max(maxObservedCandidate, framer.getBufferedCandidateLength());
      expect(framer.getBufferedCandidateLength()).toBeLessThanOrEqual(
        framer.maxBufferedCandidateLength,
      );
    }
    expect(framer.getBufferedCandidateLength()).toBe(0);
    expect(maxObservedCandidate).toBeLessThanOrEqual(framer.maxBufferedCandidateLength);

    // Control frame after the huge unterminated line still parses cleanly once `\n` resets line start.
    framer.push(`\n${testPrefix}JOB_GONE]\n`);
    framer.finish();
    expect(controlLines).toEqual([`${testPrefix}JOB_GONE]`]);
  });

  test("Windows Job Object supervisor gives single-thread finalization ownership so JOB_GONE flush always completes before Run returns", () => {
    let capturedScript = "";
    const stdin = new PassThrough();
    const stdout = new PassThrough();
    const stderr = new PassThrough();
    const proc = new EventEmitter() as ChildProcess;
    Object.defineProperty(proc, "pid", { value: 65438 });
    Object.defineProperty(proc, "stdin", { value: stdin });
    Object.defineProperty(proc, "stdout", { value: stdout });
    Object.defineProperty(proc, "stderr", { value: stderr });
    Object.defineProperty(proc, "exitCode", { get: () => null });
    Object.defineProperty(proc, "signalCode", { get: () => null });
    proc.kill = (() => true) as ChildProcess["kill"];

    spawnWindowsJobCommand("my-tunnel --port 4173", {
      env: { SystemRoot: "C:\\Windows" },
      spawnImpl: ((_exe: string, args: string[]) => {
        capturedScript = args[args.length - 1] ?? "";
        return proc;
      }) as unknown as typeof spawn,
    });

    const ctrlStart = capturedScript.indexOf("var ctrlThread = new Thread(");
    const monitorStart = capturedScript.indexOf("ctrlThread.Start();");
    expect(ctrlStart).toBeGreaterThan(-1);
    expect(monitorStart).toBeGreaterThan(ctrlStart);

    const ctrlSection = capturedScript.slice(ctrlStart, monitorStart);
    const monitorSection = capturedScript.slice(monitorStart);

    // Control thread must ONLY enqueue requests; it must never close handles, emit control frames,
    // set done=true, or call Environment.Exit (preventing Run from returning before JOB_GONE flushes).
    expect(ctrlSection).not.toContain("CloseHandle");
    expect(ctrlSection).not.toContain("EmitControl");
    expect(ctrlSection).not.toContain("Environment.Exit");
    expect(ctrlSection).not.toContain("done = true");
    expect(capturedScript).not.toContain("Environment.Exit");

    // EmitControl must write AND flush stderr synchronously.
    expect(capturedScript).toMatch(
      /static void EmitControl\(string tok, string tag\)\s*\{[\s\S]*?Console\.Error\.Write\([\s\S]*?Console\.Error\.Flush\(\);/,
    );

    // Monitor thread checks terminateRequests before eofRequested so TERMINATE + immediate stdin EOF
    // still emits JOB_GONE instead of silently exiting on EOF.
    expect(monitorSection).toMatch(
      /if\s*\(terminateRequests > 0\)\s*\{\s*terminateRequests--;\s*doTerminate = true;\s*\}\s*else if\s*\(eofRequested\)/,
    );

    // Every JOB_GONE emission closes handles, emits+flushes JOB_GONE, and only then returns.
    const jobGoneBlocks = monitorSection.match(
      /CloseHandle\(pi\.hProcess\);\s*CloseHandle\(hJob\);\s*EmitControl\(tok,\s*"JOB_GONE"\);\s*return\s+(?:0|\(int\)exitCode);/g,
    );
    expect(jobGoneBlocks?.length).toBe(3);

    // Direct interleaving simulation: control thread posts TERMINATE + immediate stdin EOF
    // while monitor loop is running; verify CloseHandle -> EmitControl(JOB_GONE) + Flush -> Run return order.
    const events: string[] = [];
    let terminateRequests = 0;
    let eofRequested = false;
    let done = false;
    let activeProcesses = 2;

    const runInterleaving = () => {
      // Tick 1: monitor checks state before TERMINATE arrives
      events.push("monitor:tick1");
      // Control thread receives TERMINATE and immediate EOF before monitor tick 2
      if (!done) terminateRequests += 1;
      events.push("ctrl:enqueued_terminate");
      if (!done) eofRequested = true;
      events.push("ctrl:enqueued_eof");

      // Tick 2: monitor drains terminateRequests first and owns full finalization
      let doTerminate = false;
      let doEof = false;
      if (terminateRequests > 0) {
        terminateRequests -= 1;
        doTerminate = true;
      } else if (eofRequested) {
        doEof = true;
        done = true;
      }
      expect(doTerminate).toBe(true);
      expect(doEof).toBe(false);
      events.push("monitor:terminate_job");
      activeProcesses = 0;
      if (activeProcesses === 0) {
        done = true;
        events.push("monitor:close_handles");
        events.push("monitor:emit_job_gone");
        events.push("monitor:flush_stderr");
        events.push("monitor:return_0");
        return 0;
      }
      return 1;
    };

    expect(runInterleaving()).toBe(0);
    expect(events.indexOf("monitor:close_handles")).toBeLessThan(
      events.indexOf("monitor:emit_job_gone"),
    );
    expect(events.indexOf("monitor:emit_job_gone")).toBeLessThan(
      events.indexOf("monitor:flush_stderr"),
    );
    expect(events.indexOf("monitor:flush_stderr")).toBeLessThan(
      events.indexOf("monitor:return_0"),
    );
  });

  test("spawnWindowsJobCommand handles stdin EPIPE without crashing and still drains in-flight JOB_GONE", async () => {
    const makeEpipe = () => {
      const err = new Error("write EPIPE") as NodeJS.ErrnoException;
      err.code = "EPIPE";
      return err;
    };

    // Case A: stdin emits EPIPE during terminateJob() write while JOB_GONE is still in flight on stderr.
    {
      let realToken = "";
      const stdin = new PassThrough();
      const stdout = new PassThrough();
      const rawStderr = new PassThrough();
      const proc = new EventEmitter() as ChildProcess;
      let exitCode: number | null = null;
      Object.defineProperty(proc, "pid", { value: 65439 });
      Object.defineProperty(proc, "stdin", { value: stdin });
      Object.defineProperty(proc, "stdout", { value: stdout });
      Object.defineProperty(proc, "stderr", { value: rawStderr });
      Object.defineProperty(proc, "exitCode", { get: () => exitCode });
      Object.defineProperty(proc, "signalCode", { get: () => null });
      proc.kill = (() => true) as ChildProcess["kill"];

      // Simulate supervisor exiting just before parent writes TERMINATE: write emits EPIPE on stdin
      // and passes EPIPE to callback, while JOB_GONE arrives on stderr 15ms later.
      stdin.write = ((
        _chunk: unknown,
        cb?: (error: Error | null | undefined) => void,
      ): boolean => {
        const epipe = makeEpipe();
        queueMicrotask(() => {
          stdin.emit("error", epipe);
          if (typeof cb === "function") cb(epipe);
        });
        setTimeout(() => {
          rawStderr.write(`\n[peekfeed-job:${realToken}:JOB_GONE]\n`);
          exitCode = 0;
          proc.emit("exit", 0, null);
          rawStderr.end();
        }, 15);
        return false;
      }) as typeof stdin.write;

      const spawned = spawnWindowsJobCommand("my-tunnel --port 4173", {
        env: { SystemRoot: "C:\\Windows" },
        termTimeoutMs: 500,
        spawnImpl: ((_exe: string, _args: string[], opts: { env?: NodeJS.ProcessEnv }) => {
          realToken = opts.env?.PEEKFEED_JOB_TOKEN ?? "";
          return proc;
        }) as unknown as typeof spawn,
      });

      const res = await spawned.job.terminateJob();
      expect(res.terminated).toBe(true);
      expect(res.error).toBeUndefined();
      expect(spawned.job.isJobGone?.()).toBe(true);
    }

    // Case B: stdin emits EPIPE during terminateJob() and stderr ends WITHOUT JOB_GONE ->
    // no unhandled stream error, settles cleanly with terminated: false and EPIPE error.
    {
      const stdin = new PassThrough();
      const stdout = new PassThrough();
      const rawStderr = new PassThrough();
      const proc = new EventEmitter() as ChildProcess;
      let exitCode: number | null = null;
      Object.defineProperty(proc, "pid", { value: 65440 });
      Object.defineProperty(proc, "stdin", { value: stdin });
      Object.defineProperty(proc, "stdout", { value: stdout });
      Object.defineProperty(proc, "stderr", { value: rawStderr });
      Object.defineProperty(proc, "exitCode", { get: () => exitCode });
      Object.defineProperty(proc, "signalCode", { get: () => null });
      proc.kill = (() => true) as ChildProcess["kill"];

      stdin.write = ((
        _chunk: unknown,
        cb?: (error: Error | null | undefined) => void,
      ): boolean => {
        const epipe = makeEpipe();
        queueMicrotask(() => {
          stdin.emit("error", epipe);
          if (typeof cb === "function") cb(epipe);
        });
        setTimeout(() => {
          exitCode = 1;
          proc.emit("exit", 1, null);
          rawStderr.end();
        }, 15);
        return false;
      }) as typeof stdin.write;

      const spawned = spawnWindowsJobCommand("my-tunnel --port 4173", {
        env: { SystemRoot: "C:\\Windows" },
        termTimeoutMs: 500,
        spawnImpl: (() => proc) as unknown as typeof spawn,
      });

      const res = await spawned.job.terminateJob();
      expect(res.terminated).toBe(false);
      expect(res.error?.message).toMatch(/EPIPE/);
      expect(spawned.job.isJobGone?.()).toBe(false);
    }

    // Case C: stdin emits asynchronous EPIPE BEFORE terminateJob() is called, while JOB_GONE is in flight.
    {
      let realToken = "";
      const stdin = new PassThrough();
      const stdout = new PassThrough();
      const rawStderr = new PassThrough();
      const proc = new EventEmitter() as ChildProcess;
      let exitCode: number | null = null;
      Object.defineProperty(proc, "pid", { value: 65441 });
      Object.defineProperty(proc, "stdin", { value: stdin });
      Object.defineProperty(proc, "stdout", { value: stdout });
      Object.defineProperty(proc, "stderr", { value: rawStderr });
      Object.defineProperty(proc, "exitCode", { get: () => exitCode });
      Object.defineProperty(proc, "signalCode", { get: () => null });
      proc.kill = (() => true) as ChildProcess["kill"];

      const spawned = spawnWindowsJobCommand("my-tunnel --port 4173", {
        env: { SystemRoot: "C:\\Windows" },
        termTimeoutMs: 500,
        spawnImpl: ((_exe: string, _args: string[], opts: { env?: NodeJS.ProcessEnv }) => {
          realToken = opts.env?.PEEKFEED_JOB_TOKEN ?? "";
          return proc;
        }) as unknown as typeof spawn,
      });

      // Must not throw unhandled error event.
      expect(() => stdin.emit("error", makeEpipe())).not.toThrow();

      setTimeout(() => {
        rawStderr.write(`\n[peekfeed-job:${realToken}:JOB_GONE]\n`);
        exitCode = 0;
        proc.emit("exit", 0, null);
        rawStderr.end();
      }, 15);

      const res = await spawned.job.terminateJob();
      expect(res.terminated).toBe(true);
      expect(spawned.job.isJobGone?.()).toBe(true);
    }
  });

  test("CommandTunnelAdapter URL scanner waits for explicit delimiter or EOF across delayed chunks and handles large writes", async () => {
    const runChunkedUrlCase = async (
      chunks: Array<{ delayMs: number; text?: string; target?: "stdout" | "stderr"; end?: boolean }>,
      expectedUrl: string,
      streamId: string,
      extraOptions?: { urlPattern?: RegExp; startupTimeoutMs?: number },
    ) => {
      let realToken = "";
      const stdin = new PassThrough();
      const stdout = new PassThrough();
      const rawStderr = new PassThrough();
      const proc = new EventEmitter() as ChildProcess;
      let exitCode: number | null = null;
      Object.defineProperty(proc, "pid", { value: 65442 });
      Object.defineProperty(proc, "stdin", { value: stdin });
      Object.defineProperty(proc, "stdout", { value: stdout });
      Object.defineProperty(proc, "stderr", { value: rawStderr });
      Object.defineProperty(proc, "exitCode", { get: () => exitCode });
      Object.defineProperty(proc, "signalCode", { get: () => null });
      proc.kill = (() => true) as ChildProcess["kill"];

      stdin.on("data", (chunk) => {
        if (chunk.toString("utf8").includes("TERMINATE")) {
          rawStderr.write(`\n[peekfeed-job:${realToken}:JOB_GONE]\n`);
          exitCode = 0;
          proc.emit("exit", 0, null);
          rawStderr.end();
        }
      });

      const adapter = new CommandTunnelAdapter({
        commandTemplate: "synthetic-chunked-tunnel --port {port}",
        startupTimeoutMs: extraOptions?.startupTimeoutMs ?? 1_500,
        urlPattern: extraOptions?.urlPattern,
        isWindows: true,
        windowsJobSpawnImpl: (command) =>
          spawnWindowsJobCommand(command, {
            env: { SystemRoot: "C:\\Windows" },
            termTimeoutMs: 500,
            spawnImpl: ((_exe: string, _args: string[], opts: { env?: NodeJS.ProcessEnv }) => {
              realToken = opts.env?.PEEKFEED_JOB_TOKEN ?? "";
              for (const entry of chunks) {
                setTimeout(() => {
                  const stream = entry.target === "stdout" ? stdout : rawStderr;
                  if (entry.text !== undefined) {
                    stream.write(entry.text);
                  }
                  if (entry.end) {
                    stream.end();
                  }
                }, entry.delayMs);
              }
              return proc;
            }) as unknown as typeof spawn,
          }),
      });

      const handle = await adapter.start({ localPort: 4173, streamId });
      expect(handle.publicUrl).toBe(expectedUrl);
      await expect(handle.close()).resolves.toBeUndefined();
    };

    // 1. Finding 1 regression: delayed split inside a valid-looking hostname (.co + 180ms + m/demo\n)
    // must NOT prematurely commit https://relay.example.co on silence; it must resolve https://relay.example.com/demo.
    await runChunkedUrlCase(
      [
        { delayMs: 5, text: "Tunnel ready: https://relay.example.co" },
        { delayMs: 185, text: "m/demo\n" },
      ],
      "https://relay.example.com/demo",
      "win-delayed-split-hostname",
    );

    // 2. Split inside a path (/tok + en-123\n) must resolve the FULL URL.
    await runChunkedUrlCase(
      [
        { delayMs: 5, text: "Tunnel ready: https://relay.example.com/tok" },
        { delayMs: 20, text: "en-123\n" },
      ],
      "https://relay.example.com/token-123",
      "win-split-path",
    );

    // 3. Split across trailing dot in hostname (.co. + uk/live\n) must resolve the FULL URL.
    await runChunkedUrlCase(
      [
        { delayMs: 5, text: "Tunnel ready: https://relay.example.co." },
        { delayMs: 20, text: "uk/live\n" },
      ],
      "https://relay.example.co.uk/live",
      "win-split-dot-tld",
    );

    // 4. Explicit closing punctuation delimiter `)` / `]` without trailing newline resolves immediately.
    await runChunkedUrlCase(
      [{ delayMs: 5, text: "Tunnel ready: (https://delimited.example.test/demo)" }],
      "https://delimited.example.test/demo",
      "win-delimited-paren",
    );

    // 5. Unterminated URL with NO trailing delimiter resolves cleanly on stream EOF/close.
    await runChunkedUrlCase(
      [
        {
          delayMs: 5,
          target: "stdout",
          text: "Tunnel ready: https://unterminated-eof.example.test/live",
          end: true,
        },
      ],
      "https://unterminated-eof.example.test/live",
      "win-unterminated-eof",
    );

    // 6. Configured complete urlPattern resolves without requiring a trailing delimiter or EOF.
    await runChunkedUrlCase(
      [{ delayMs: 5, text: "Tunnel ready: https://fixed-pattern.example.test/ready" }],
      "https://fixed-pattern.example.test/ready",
      "win-configured-pattern",
      { urlPattern: /https:\/\/[a-z0-9-]+\.example\.test\/ready/i },
    );

    // 7. Finding 2 regression: complete delimited URL at the start of a large (>4000 char) write
    // must be matched before trimming the retained tail buffer.
    await runChunkedUrlCase(
      [
        {
          delayMs: 5,
          text: `https://relay.example.com/large-chunk ${"x".repeat(4250)}`,
        },
      ],
      "https://relay.example.com/large-chunk",
      "win-large-single-chunk",
    );

    // 8. Split URL across chunk boundary followed by space and >4000 padding chars in chunk 2.
    await runChunkedUrlCase(
      [
        { delayMs: 5, text: "Forwarding https://relay.example.co" },
        { delayMs: 20, text: `m/boundary-large ${"y".repeat(4250)}` },
      ],
      "https://relay.example.com/boundary-large",
      "win-boundary-large-chunk",
    );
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

describe("Astra PR #21 re-review regressions (URL scanner, POSIX EOF, zombie cleanup, worker handoff, signal preservation)", () => {
  const makeErrno = (code: string, message: string): NodeJS.ErrnoException => {
    const err = new Error(message) as NodeJS.ErrnoException;
    err.code = code;
    return err;
  };

  test("Finding 2: URL scanner parses complete delimited tokens preserving explicit ports, IPv6, paths, and host-only queries", async () => {
    // Unit-level scanner verification
    expect(extractGenericHttpsUrl("https://relay.example.test:8443/path\n", false)).toBe(
      "https://relay.example.test:8443/path",
    );
    expect(extractGenericHttpsUrl("https://relay.example.test?room=abc\n", false)).toBe(
      "https://relay.example.test?room=abc",
    );
    expect(extractGenericHttpsUrl("https://[2001:db8::1]:8443/path?room=abc\n", false)).toBe(
      "https://[2001:db8::1]:8443/path?room=abc",
    );
    // Delimiter must immediately follow the token; invalid port/host must NOT commit a truncated prefix.
    expect(extractGenericHttpsUrl("https://relay.example.test:notaport/path\n", false)).toBeUndefined();
    expect(extractGenericHttpsUrl("https://relay.example.test:\n", false)).toBeUndefined();
    expect(extractGenericHttpsUrl("https://relay.example.", true)).toBeUndefined();
    expect(extractGenericHttpsUrl("https://relay.example.test:8443/path", false)).toBeUndefined();
    expect(extractGenericHttpsUrl("https://relay.example.test:8443/path", true)).toBe(
      "https://relay.example.test:8443/path",
    );
    // Skips malformed earlier URL token and selects valid following URL token.
    expect(
      extractGenericHttpsUrl(
        "bad https://relay.example.test:99999/bad ok https://relay.example.test:8443/good?k=1\n",
        false,
      ),
    ).toBe("https://relay.example.test:8443/good?k=1");

    // End-to-end CommandTunnelAdapter verification across chunk splits
    const runUrlCase = async (chunks: Array<{ delayMs: number; text: string }>, expected: string) => {
      const fake = createFakeChild();
      const adapter = new CommandTunnelAdapter({
        commandTemplate: "synthetic-url-tunnel --port {port}",
        startupTimeoutMs: 1_500,
        spawnImpl: (() => {
          for (const chunk of chunks) {
            setTimeout(() => {
              fake.stdout.write(chunk.text);
            }, chunk.delayMs);
          }
          return fake.proc;
        }) as unknown as typeof spawn,
      });
      const handle = await adapter.start({ localPort: 4173, streamId: "url-case" });
      expect(handle.publicUrl).toBe(expected);
      await handle.close();
    };

    await runUrlCase(
      [{ delayMs: 5, text: "Tunnel ready: https://relay.example.test:8443/path\n" }],
      "https://relay.example.test:8443/path",
    );
    await runUrlCase(
      [{ delayMs: 5, text: "Tunnel ready: https://relay.example.test?room=abc\n" }],
      "https://relay.example.test/?room=abc",
    );
    await runUrlCase(
      [
        { delayMs: 5, text: "Forwarding https://relay.example.test" },
        { delayMs: 40, text: ":8443/path?room=abc\n" },
      ],
      "https://relay.example.test:8443/path?room=abc",
    );
    await runUrlCase(
      [
        { delayMs: 5, text: "Forwarding https://relay.example.test" },
        { delayMs: 40, text: "?room=abc\n" },
      ],
      "https://relay.example.test/?room=abc",
    );
    await runUrlCase(
      [{ delayMs: 5, text: "Tunnel ready: https://demo.example.test:8443/live\n" }],
      "https://demo.example.test:8443/live",
    );
    await runUrlCase(
      [{ delayMs: 5, text: "Tunnel ready: https://demo.example.test?route=abc\n" }],
      "https://demo.example.test/?route=abc",
    );
    await runUrlCase(
      [{ delayMs: 5, text: "IPv6 ready: [https://[2001:db8::1]:8443/live?v=2]" }],
      "https://[2001:db8::1]:8443/live?v=2",
    );
  });

  posixTest("Finding 3: POSIX supervisor does not mask genuine stdout EOF when command closes fd 1 and keeps running", async () => {
    const startedAt = Date.now();
    const adapter = new CommandTunnelAdapter({
      commandTemplate: "printf 'https://relay.example.test'; exec 1>&-; exec sleep 1",
      // Must resolve on immediate stdout EOF, well before the 1s sleep ends or 600ms timeout hits.
      startupTimeoutMs: 600,
    });
    const handle = await adapter.start({ localPort: 4173, streamId: "posix-stdout-eof" });
    try {
      expect(handle.publicUrl).toBe("https://relay.example.test");
      expect(Date.now() - startedAt).toBeLessThan(550);
    } finally {
      await expect(handle.close()).resolves.toBeUndefined();
    }
  });

  posixTest("Finding 5: POSIX supervisor stays pinned across worker-to-successor handoff and close() terminates final worker", async () => {
    const dir = mkdtempSync(join(tmpdir(), "peekfeed-pg-handoff-"));
    const wrapperPidFile = join(dir, "wrapper.pid");
    const workerAPidFile = join(dir, "worker-a.pid");
    const workerBPidFile = join(dir, "worker-b.pid");
    let workerAPid = 0;
    let workerBPid = 0;
    try {
      // Wrapper prints URL, spawns worker A, and exits immediately.
      // Worker A waits briefly (letting wrapper exit and be reaped), spawns successor worker B
      // (which sleeps 30s), writes worker B's PID, and exits so only worker B survives.
      const cmd = [
        `echo $$ > '${wrapperPidFile}';`,
        `sh -c "echo \\$\\$ > '${workerAPidFile}'; sleep 0.05; sleep 30 & echo \\$! > '${workerBPidFile}'; exit 0" &`,
        `echo https://handoff.example.test`,
      ].join(" ");

      const adapter = new CommandTunnelAdapter({
        commandTemplate: cmd,
        startupTimeoutMs: 5000,
        termGraceMs: 150,
        killWaitMs: 1000,
      });
      const handle = await adapter.start({ localPort: 4173, streamId: "posix-handoff" });
      expect(handle.publicUrl).toBe("https://handoff.example.test");

      const wrapperPid = readPid(wrapperPidFile);
      expect(
        await waitFor(() => {
          try {
            workerAPid = readPid(workerAPidFile);
            workerBPid = readPid(workerBPidFile);
            return workerAPid > 0 && workerBPid > 0;
          } catch {
            return false;
          }
        }, 3000),
      ).toBe(true);

      // Wait until both wrapper and worker A have exited completely, leaving ONLY successor worker B.
      expect(await waitFor(() => !pidAlive(wrapperPid) && !pidAlive(workerAPid), 3000)).toBe(true);
      // Pause beyond legacy /proc poll intervals to confirm the supervisor does NOT retire early.
      await new Promise((r) => setTimeout(r, 180));
      expect(pidAlive(workerBPid)).toBe(true);

      // Explicit close() must terminate the surviving successor worker cleanly.
      await expect(handle.close()).resolves.toBeUndefined();
      expect(pidAlive(workerBPid)).toBe(false);
    } finally {
      for (const p of [workerAPid, workerBPid]) {
        if (p && pidAlive(p)) {
          try {
            process.kill(p, "SIGKILL");
          } catch {
            // ignore
          }
        }
      }
      rmSync(dir, { recursive: true, force: true });
    }
  });

  posixTest("Finding 4: zombie-only process groups (Linux /proc Z state and BSD/macOS ps Z state) do not block tunnel cleanup", async () => {
    // 1. Unit checks for Linux `/proc/<pid>/stat` and BSD/macOS `ps` parsers (including comm with spaces/parens)
    expect(parseLinuxProcStat("50001 (defunct ) worker) Z 1 50000 50000 0 -1")).toEqual({
      state: "Z",
      pgrp: 50000,
    });
    expect(parseLinuxProcStat("50002 (live worker) S 1 50000 50000 0 -1")).toEqual({
      state: "S",
      pgrp: 50000,
    });
    expect(
      parsePsOutputForGroup(
        ["  50000 50000 S+", "  50001 50000 Z", "  50002 50000 Z+", "  50003 50000 X"].join("\n"),
        50000,
        new Set([50000]),
      ),
    ).toEqual({
      livePids: [],
      zombiePids: [50001, 50002, 50003],
      inspected: true,
    });
    expect(
      parsePsOutputForGroup(
        ["  50000 50000 S+", "  50001 50000 Z", "  50004 50000 S"].join("\n"),
        50000,
        new Set([50000]),
      ),
    ).toEqual({
      livePids: [50004],
      zombiePids: [50001],
      inspected: true,
    });

    const fakeProc = mkdtempSync(join(tmpdir(), "peekfeed-fake-proc-"));
    let supervisedPgid = 0;
    try {
      // 2. Real production POSIX supervisor with synthetic `/proc` fixture + isolated signal hook:
      //    - Signal delivery is isolated via `processKillImpl` so synthetic PIDs can NEVER receive real OS signals.
      //    - A live `S` entry in the group causes shutdown to fail closed (only signaling `-pgid`).
      //    - Once that entry transitions to `Z` (unreaped zombie under PID 1), retry succeeds cleanly!
      const killCalls: Array<{ target: number; signal: string | number | undefined }> = [];
      let spawnedRef: ReturnType<typeof spawnPosixSupervisedCommand> | undefined;
      const isolatedKill = ((target: number, signal?: NodeJS.Signals | number) => {
        killCalls.push({ target, signal });
        if (supervisedPgid > 1 && target === -supervisedPgid) {
          if (signal === "SIGTERM") {
            // Forward SIGTERM only to our own test-spawned process group so its real `sleep 30`
            // child exits while the supervisor catches SIGTERM and stays pinned.
            return process.kill(-supervisedPgid, "SIGTERM");
          }
          // Intercept SIGKILL and signal-0 probes so `isGroupAlive` consults `fakeProc` and the
          // supervisor remains alive for the zombie-transition retry check.
          return true;
        }
        throw makeErrno("ESRCH", "No such process");
      }) as typeof process.kill;

      const spawned = spawnPosixSupervisedCommand("echo https://zombie-sup.example.test; exec sleep 30", {
        procRoot: fakeProc,
        processKillImpl: isolatedKill,
      });
      spawnedRef = spawned;
      supervisedPgid = spawned.child.pid!;
      const pgid = supervisedPgid;
      expect(pgid).toBeGreaterThan(1);

      const fakeWorkerPid = 999_991;
      const fakeWorkerDir = join(fakeProc, String(fakeWorkerPid));
      mkdirSync(fakeWorkerDir, { recursive: true });
      writeFileSync(
        join(fakeWorkerDir, "stat"),
        `${fakeWorkerPid} (stubborn worker) S 1 ${pgid} ${pgid} 0 -1\n`,
      );

      // While a live `S` entry remains in the process group, shutdown fails closed.
      const failedRes = await spawned.supervisor.shutdown({ termGraceMs: 40, killWaitMs: 60 });
      expect(failedRes.terminated).toBe(false);
      expect(failedRes.error?.message).toMatch(/survived SIGKILL/i);
      expect(killCalls.length).toBeGreaterThan(0);
      expect(killCalls.every((entry) => entry.target === -pgid)).toBe(true);
      expect(killCalls.some((entry) => entry.target === -pgid && entry.signal === "SIGTERM")).toBe(true);
      expect(killCalls.some((entry) => entry.target === -pgid && entry.signal === "SIGKILL")).toBe(true);

      // Transition the fake entry to zombie `Z` state (simulating an unreaped orphan under PID 1).
      writeFileSync(
        join(fakeWorkerDir, "stat"),
        `${fakeWorkerPid} (defunct worker) Z 1 ${pgid} ${pgid} 0 -1\n`,
      );
      expect(inspectPosixProcessGroup(pgid, { procRoot: fakeProc, excludePids: new Set([pgid]) })).toEqual({
        livePids: [],
        zombiePids: [fakeWorkerPid],
        inspected: true,
      });

      // Retrying shutdown now confirms zero live members (ignoring `Z` zombie) and exits cleanly!
      const okRes = await spawned.supervisor.shutdown({ termGraceMs: 40, killWaitMs: 60 });
      expect(okRes.terminated).toBe(true);
      expect(spawned.supervisor.isGroupGone()).toBe(true);
      expect(killCalls.every((entry) => entry.target === -pgid)).toBe(true);
      expect(spawnedRef.child.exitCode === 0 || (await waitFor(() => spawnedRef!.child.exitCode !== null, 1000))).toBe(true);

      // 3. Parent completion check (`terminate()`) with mocked `process.kill(-pgid, 0)` succeeding
      //    only because of a zombie-only group in `posixProcRoot` resolves cleanly, while a live
      //    member alongside the zombie still fails closed.
      const mockPgid = 615_200;
      const zombieDir = join(fakeProc, "615201");
      mkdirSync(zombieDir, { recursive: true });
      writeFileSync(join(zombieDir, "stat"), `615201 (zombie) Z 1 ${mockPgid} ${mockPgid} 0 -1\n`);

      const makeMockChild = (exited: boolean) => {
        const proc = new EventEmitter() as ChildProcess;
        Object.defineProperty(proc, "pid", { value: mockPgid });
        Object.defineProperty(proc, "exitCode", { value: exited ? 0 : null });
        Object.defineProperty(proc, "signalCode", { value: null });
        proc.kill = (() => true) as ChildProcess["kill"];
        return proc;
      };
      const alwaysAliveKill = ((target: number) => {
        if (target === -mockPgid) return true;
        throw makeErrno("ESRCH", "No such process");
      }) as typeof process.kill;

      // Zombie-only group -> terminate() recognizes zero live members and resolves cleanly.
      await expect(
        terminate(makeMockChild(true), () => false, {
          isWindows: false,
          processKillImpl: alwaysAliveKill,
          posixProcRoot: fakeProc,
          termGraceMs: 30,
          killWaitMs: 30,
        }),
      ).resolves.toBeUndefined();

      // Add a live `S` member alongside the zombie -> terminate() MUST still fail closed!
      const liveDir = join(fakeProc, "615202");
      mkdirSync(liveDir, { recursive: true });
      writeFileSync(join(liveDir, "stat"), `615202 (live) S 1 ${mockPgid} ${mockPgid} 0 -1\n`);
      await expect(
        terminate(makeMockChild(true), () => false, {
          isWindows: false,
          processKillImpl: alwaysAliveKill,
          posixProcRoot: fakeProc,
          termGraceMs: 30,
          killWaitMs: 30,
        }),
      ).rejects.toBeInstanceOf(TunnelTerminationError);
    } finally {
      if (supervisedPgid > 1) {
        try {
          process.kill(-supervisedPgid, "SIGKILL");
        } catch {
          // already exited
        }
      }
      rmSync(fakeProc, { recursive: true, force: true });
    }
  });

  posixTest("POSIX supervisor teardown uses group-directed signaling while PGID is pinned and never signals a potentially recycled worker PID", async () => {
    const fakeProc = mkdtempSync(join(tmpdir(), "peekfeed-recycle-worker-"));
    const fakeWorkerPid = 999_992;
    const fakeWorkerDir = join(fakeProc, String(fakeWorkerPid));
    const fakeWorkerStatPath = join(fakeWorkerDir, "stat");
    mkdirSync(fakeWorkerDir, { recursive: true });

    let pgid = 0;
    let supervisorAliveAtSigkill = false;
    let recycledToOtherGroup = false;
    let spawnedRef: ReturnType<typeof spawnPosixSupervisedCommand> | undefined;
    const killCalls: Array<{ target: number; signal: string | number | undefined }> = [];

    try {
      const recordingKill = ((target: number, signal?: NodeJS.Signals | number) => {
        killCalls.push({ target, signal });
        if (pgid > 1 && target === -pgid) {
          if (signal === "SIGTERM") {
            // Forward SIGTERM only to our test-owned PGID so the real `sleep 30` child exits
            // while the supervisor stays alive and observes `fakeWorkerPid` in `fakeProc`.
            return process.kill(-pgid, "SIGTERM");
          }
          if (signal === "SIGKILL") {
            // Verify PGID is still pinned by the live supervisor at SIGKILL delivery time.
            supervisorAliveAtSigkill =
              Boolean(spawnedRef) &&
              spawnedRef!.child.exitCode === null &&
              !spawnedRef!.child.signalCode;
            // Model the worker exiting between observation and SIGKILL delivery, with the OS
            // immediately recycling its numeric PID to an unrelated process in another PGID.
            const unrelatedPgid = pgid + 7777;
            writeFileSync(
              fakeWorkerStatPath,
              `${fakeWorkerPid} (unrelated daemon) S 1 ${unrelatedPgid} ${unrelatedPgid} 0 -1\n`,
            );
            recycledToOtherGroup = true;
            // Forward SIGKILL strictly to our test-owned `-pgid` (never to `fakeWorkerPid`).
            return process.kill(-pgid, "SIGKILL");
          }
          return process.kill(-pgid, signal ?? 0);
        }
        throw makeErrno("ESRCH", "No such process");
      }) as typeof process.kill;

      const spawned = spawnPosixSupervisedCommand("echo https://recycle-race.example.test; exec sleep 30", {
        procRoot: fakeProc,
        processKillImpl: recordingKill,
      });
      spawnedRef = spawned;
      pgid = spawned.child.pid!;
      expect(pgid).toBeGreaterThan(1);

      // Initially, `fakeWorkerPid` is observed as a live member in `pgid`.
      writeFileSync(
        fakeWorkerStatPath,
        `${fakeWorkerPid} (tunnel worker) S 1 ${pgid} ${pgid} 0 -1\n`,
      );

      const res = await spawned.supervisor.shutdown({ termGraceMs: 40, killWaitMs: 1000 });
      expect(res.terminated).toBe(true);
      expect(spawned.supervisor.isGroupGone()).toBe(true);
      expect(supervisorAliveAtSigkill).toBe(true);
      expect(recycledToOtherGroup).toBe(true);

      // Every signal must target strictly `-pgid` — NEVER `fakeWorkerPid` or any positive PID.
      expect(killCalls.some((entry) => entry.target === -pgid && entry.signal === "SIGTERM")).toBe(true);
      expect(killCalls.some((entry) => entry.target === -pgid && entry.signal === "SIGKILL")).toBe(true);
      expect(killCalls.every((entry) => entry.target === -pgid)).toBe(true);
      expect(killCalls.some((entry) => entry.target === fakeWorkerPid || entry.target > 0)).toBe(false);

      // The recycled PID now belongs to an unrelated process group and is not in `pgid`.
      expect(inspectPosixProcessGroup(pgid, { procRoot: fakeProc })).toEqual({
        livePids: [],
        zombiePids: [],
        inspected: true,
      });
    } finally {
      if (pgid > 1) {
        try {
          process.kill(-pgid, "SIGKILL");
        } catch {
          // already exited
        }
      }
      rmSync(fakeProc, { recursive: true, force: true });
    }
  });

  posixTest("Finding 6: signaled commands before URL publication preserve distinct signal names and 128+signum exit codes", async () => {
    const runSignaledCommand = async (cmd: string, streamId: string): Promise<string> => {
      const adapter = new CommandTunnelAdapter({
        commandTemplate: cmd,
        startupTimeoutMs: 5000,
      });
      try {
        await adapter.start({ localPort: 4173, streamId });
        throw new Error("expected signaled command to fail startup");
      } catch (err) {
        return err instanceof Error ? err.message : String(err);
      }
    };

    const termCode = 128 + osConstants.signals.SIGTERM;
    const killCode = 128 + osConstants.signals.SIGKILL;
    const usr1Code = 128 + osConstants.signals.SIGUSR1;

    const termMsg = await runSignaledCommand("kill -TERM $$", "posix-sig-term");
    const killMsg = await runSignaledCommand("kill -KILL $$", "posix-sig-kill");
    const usr1Msg = await runSignaledCommand("kill -USR1 $$", "posix-sig-usr1");

    expect(termMsg).toContain(`signal=SIGTERM`);
    expect(termMsg).toContain(`code=${termCode}`);
    expect(termMsg).not.toContain("code=128");

    expect(killMsg).toContain(`signal=SIGKILL`);
    expect(killMsg).toContain(`code=${killCode}`);
    expect(killMsg).not.toContain("code=128");

    expect(usr1Msg).toContain(`signal=SIGUSR1`);
    expect(usr1Msg).toContain(`code=${usr1Code}`);
    expect(usr1Msg).not.toContain("code=128");

    expect(termMsg).not.toBe(killMsg);
    expect(termMsg).not.toBe(usr1Msg);
    expect(killMsg).not.toBe(usr1Msg);
  });

  test("tunnel startup failures scrub auth headers, bearer tokens, and signed URL query secrets from thrown errors", async () => {
    const syntheticBearer = "syn_bearer_tok_9876543210abcdef";
    const syntheticBasic = "c3luX3VzZXI6c3luX3Bhc3N3b3Jk";
    const syntheticCookie = "sid=syn_cookie_secret_778899";
    const syntheticQueryToken = "syn_signed_url_token_abc123xyz";
    const syntheticAmzSig = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
    const syntheticAmzCred = "AKIASYNTHETICTEST0001/20261207/us-east-1/s3/aws4_request";
    const syntheticApiKey = "sk-test-syntheticKeyValue1234567890";
    const syntheticAnsiBearer = "syn_ansi_bearer_4455667788";
    const syntheticUserPass = "synUser:synPass999";

    const sensitiveValues = [
      syntheticBearer,
      syntheticBasic,
      "syn_cookie_secret_778899",
      syntheticQueryToken,
      syntheticAmzSig,
      "AKIASYNTHETICTEST0001",
      syntheticApiKey,
      syntheticAnsiBearer,
      "synPass999",
    ];

    const stdoutLeakPayload = [
      "provider diagnostic: origin dial refused",
      `> Authorization: Bearer ${syntheticBearer}`,
      `> Proxy-Authorization: Basic ${syntheticBasic}`,
      `> Cookie: ${syntheticCookie}`,
      `signed download: https://storage.example.test/bundle.tgz?token=${syntheticQueryToken}&X-Amz-Signature=${syntheticAmzSig}&X-Amz-Credential=${syntheticAmzCred}`,
    ].join("\n") + "\n";

    const stderrLeakPayload = [
      `\x1b[31mAuthorization:\x1b[0m Bearer ${syntheticAnsiBearer}`,
      `proxy: https://${syntheticUserPass}@proxy.example.test:8443/connect?token=${syntheticQueryToken}#fragSecret123`,
      `provider_key=${syntheticApiKey}`,
    ].join("\n") + "\n";

    const assertRedacted = (message: string) => {
      for (const secret of sensitiveValues) {
        expect(message).not.toContain(secret);
      }
      expect(message).not.toContain("fragSecret123");
      expect(message).toContain("provider diagnostic: origin dial refused");
      expect(message).toContain("[REDACTED:");
    };

    // 1a. CommandTunnelAdapter (custom urlPattern, so diagnostic signed https:// URLs do not resolve startup): non-zero early exit
    {
      const proc = new EventEmitter() as ChildProcess;
      const stdout = new PassThrough();
      const stderr = new PassThrough();
      let exitCode: number | null = null;
      Object.defineProperty(proc, "stdout", { value: stdout });
      Object.defineProperty(proc, "stderr", { value: stderr });
      Object.defineProperty(proc, "exitCode", { get: () => exitCode });
      Object.defineProperty(proc, "signalCode", { get: () => null });
      proc.kill = (() => true) as ChildProcess["kill"];

      const adapter = new CommandTunnelAdapter({
        commandTemplate: "synthetic-tunnel --port {port}",
        urlPattern: /https:\/\/[a-z0-9-]+\.live\.example\.test/,
        startupTimeoutMs: 2_000,
        isWindows: false,
        spawnImpl: (() => {
          setTimeout(() => {
            stdout.write(stdoutLeakPayload);
            stderr.write(stderrLeakPayload);
            exitCode = 1;
            proc.emit("exit", 1, null);
          }, 10);
          return proc;
        }) as unknown as typeof spawn,
      });

      let err: unknown;
      try {
        await adapter.start({ localPort: 4173, streamId: "redact-cmd-exit" });
      } catch (e) {
        err = e;
      }
      expect(err).toBeInstanceOf(Error);
      const msg = (err as Error).message;
      expect(msg).toContain("Tunnel command exited early (code=1)");
      assertRedacted(msg);
    }

    // 1b. CommandTunnelAdapter (default generic URL scanner, no urlPattern): non-zero early exit
    {
      const proc = new EventEmitter() as ChildProcess;
      const stdout = new PassThrough();
      const stderr = new PassThrough();
      let exitCode: number | null = null;
      Object.defineProperty(proc, "stdout", { value: stdout });
      Object.defineProperty(proc, "stderr", { value: stderr });
      Object.defineProperty(proc, "exitCode", { get: () => exitCode });
      Object.defineProperty(proc, "signalCode", { get: () => null });
      proc.kill = (() => true) as ChildProcess["kill"];

      const genericStdout = [
        "provider diagnostic: origin dial refused",
        `> Authorization: Bearer ${syntheticBearer}`,
        `> Proxy-Authorization: Basic ${syntheticBasic}`,
        `> Cookie: ${syntheticCookie}`,
        `signed http: http://storage.example.test/bundle.tgz?token=${syntheticQueryToken}&X-Amz-Signature=${syntheticAmzSig}&X-Amz-Credential=${syntheticAmzCred}`,
      ].join("\n") + "\n";
      const genericStderr = [
        `\x1b[31mAuthorization:\x1b[0m Bearer ${syntheticAnsiBearer}`,
        `proxy: http://${syntheticUserPass}@proxy.example.test:8443/connect?token=${syntheticQueryToken}#fragSecret123`,
        `provider_key=${syntheticApiKey}`,
      ].join("\n") + "\n";

      const adapter = new CommandTunnelAdapter({
        commandTemplate: "synthetic-tunnel --port {port}",
        startupTimeoutMs: 2_000,
        isWindows: false,
        spawnImpl: (() => {
          setTimeout(() => {
            stdout.write(genericStdout);
            stderr.write(genericStderr);
            exitCode = 1;
            proc.emit("exit", 1, null);
          }, 10);
          return proc;
        }) as unknown as typeof spawn,
      });

      let err: unknown;
      try {
        await adapter.start({ localPort: 4173, streamId: "redact-cmd-generic-exit" });
      } catch (e) {
        err = e;
      }
      expect(err).toBeInstanceOf(Error);
      const msg = (err as Error).message;
      expect(msg).toContain("Tunnel command exited early (code=1)");
      assertRedacted(msg);
    }

    // 2. CommandTunnelAdapter: startup timeout
    {
      const fake = createFakeChild();
      const adapter = new CommandTunnelAdapter({
        commandTemplate: "synthetic-tunnel --port {port}",
        urlPattern: /https:\/\/[a-z0-9-]+\.live\.example\.test/,
        startupTimeoutMs: 80,
        termGraceMs: 20,
        killWaitMs: 20,
        isWindows: false,
        spawnImpl: (() => {
          setTimeout(() => {
            fake.stdout.write(stdoutLeakPayload);
            fake.stderr.write(stderrLeakPayload);
          }, 10);
          return fake.proc;
        }) as unknown as typeof spawn,
      });

      let err: unknown;
      try {
        await adapter.start({ localPort: 4173, streamId: "redact-cmd-timeout" });
      } catch (e) {
        err = e;
      }
      expect(err).toBeInstanceOf(Error);
      const msg = (err as Error).message;
      expect(msg).toContain("Timed out after 80ms waiting for tunnel URL");
      assertRedacted(msg);
    }

    // 3. CloudflareTunnelAdapter: non-zero early exit
    {
      const proc = new EventEmitter() as ChildProcess;
      const stdout = new PassThrough();
      const stderr = new PassThrough();
      let exitCode: number | null = null;
      Object.defineProperty(proc, "stdout", { value: stdout });
      Object.defineProperty(proc, "stderr", { value: stderr });
      Object.defineProperty(proc, "exitCode", { get: () => exitCode });
      Object.defineProperty(proc, "signalCode", { get: () => null });
      proc.kill = (() => true) as ChildProcess["kill"];

      const adapter = new CloudflareTunnelAdapter({
        binaryPath: process.execPath,
        startupTimeoutMs: 2_000,
        spawnImpl: (() => {
          setTimeout(() => {
            stdout.write(stdoutLeakPayload);
            stderr.write(stderrLeakPayload);
            exitCode = 1;
            proc.emit("exit", 1, null);
          }, 10);
          return proc;
        }) as unknown as typeof spawn,
      });

      let err: unknown;
      try {
        await adapter.start({ localPort: 4173, streamId: "redact-cf-exit" });
      } catch (e) {
        err = e;
      }
      expect(err).toBeInstanceOf(Error);
      const msg = (err as Error).message;
      expect(msg).toContain("cloudflared exited before publishing a URL (code=1");
      assertRedacted(msg);
    }

    // 4. CloudflareTunnelAdapter: startup timeout
    {
      const fake = createFakeChild();
      const adapter = new CloudflareTunnelAdapter({
        binaryPath: process.execPath,
        startupTimeoutMs: 80,
        termGraceMs: 20,
        killWaitMs: 20,
        spawnImpl: (() => {
          setTimeout(() => {
            fake.stdout.write(stdoutLeakPayload);
            fake.stderr.write(stderrLeakPayload);
          }, 10);
          return fake.proc;
        }) as unknown as typeof spawn,
      });

      let err: unknown;
      try {
        await adapter.start({ localPort: 4173, streamId: "redact-cf-timeout" });
      } catch (e) {
        err = e;
      }
      expect(err).toBeInstanceOf(Error);
      const msg = (err as Error).message;
      expect(msg).toContain("Timed out after 80ms waiting for Cloudflare Quick Tunnel URL");
      assertRedacted(msg);
    }

    // 5. Direct unit assertions for stateless truncated buffers (fail-closed), JSON headers, and relative query strings
    const truncatedPartial = redactTunnelDiagnosticOutput(
      'cut_off_secret_tail_only\ndummy_tail"\nERR retry later\n',
      { truncated: true },
    );
    expect(truncatedPartial).not.toContain("cut_off_secret_tail_only");
    expect(truncatedPartial).not.toContain("dummy_tail");
    expect(truncatedPartial).toBe("[REDACTED:TRUNCATED_OUTPUT]");

    const truncatedSingleLine = redactTunnelDiagnosticOutput("only_a_cut_off_secret_tail", {
      truncated: true,
    });
    expect(truncatedSingleLine).not.toContain("only_a_cut_off_secret_tail");
    expect(truncatedSingleLine).toBe("[REDACTED:TRUNCATED_OUTPUT]");

    const statefulBuf = createTunnelDiagnosticBuffer(4000);
    statefulBuf.append(`cut_off_secret_tail_only_${"x".repeat(4200)}\nERR retry later\n`);
    const statefulRedacted = statefulBuf.toRedactedString();
    expect(statefulRedacted).not.toContain("cut_off_secret_tail_only");
    expect(statefulRedacted).toBe("ERR retry later");

    const jsonAndRel = redactTunnelDiagnosticOutput(
      '{"Authorization":"Bearer syn_json_tok","X-Api-Key":"syn_xkey"}\nGET /upload?X-Amz-Signature=deadbeefcafebabe&token=shorttok HTTP/1.1',
    );
    expect(jsonAndRel).not.toContain("syn_json_tok");
    expect(jsonAndRel).not.toContain("syn_xkey");
    expect(jsonAndRel).not.toContain("deadbeefcafebabe");
    expect(jsonAndRel).not.toContain("shorttok");
    expect(jsonAndRel).toContain("GET /upload?[REDACTED:QUERY] HTTP/1.1");
  });

  test("extractGenericHttpsUrl and CommandTunnelAdapter reject credentialed proxy URLs and keep scanning for real tunnel URL", async () => {
    // 1. Direct unit checks: reject user:pass@, user@, :pass@, @, and :@ in authority, keep scanning
    expect(
      extractGenericHttpsUrl(
        "proxy: https://build:dummy-pass@proxy.example.test:8443/connect\nready: https://tunnel-live.example.test:8443/view\n",
        false,
      ),
    ).toBe("https://tunnel-live.example.test:8443/view");

    expect(
      extractGenericHttpsUrl(
        [
          "https://tokenonly@proxy.example.test",
          "https://:dummy-pass@proxy.example.test",
          "https://@proxy.example.test",
          "https://:@proxy.example.test",
          "https://real-share.example.test/@room",
        ].join("\n") + "\n",
        false,
      ),
    ).toBe("https://real-share.example.test/@room");

    expect(
      extractGenericHttpsUrl("https://build:dummy-pass@proxy.example.test:8443", true),
    ).toBeUndefined();

    // 2. End-to-end CommandTunnelAdapter: credentialed proxy line precedes valid tunnel URL
    const fake = createFakeChild();
    const adapter = new CommandTunnelAdapter({
      commandTemplate: "synthetic-tunnel --port {port}",
      startupTimeoutMs: 2_000,
      termGraceMs: 20,
      killWaitMs: 20,
      isWindows: false,
      spawnImpl: (() => {
        setTimeout(() => {
          fake.stderr.write(
            "dialing via https://build:dummy-pass@proxy.example.test:8443/connect\n",
          );
          fake.stdout.write("public url: https://share-ok.example.test\n");
        }, 10);
        return fake.proc;
      }) as unknown as typeof spawn,
    });

    const handle = await adapter.start({ localPort: 4173, streamId: "reject-proxy-creds" });
    try {
      expect(handle.publicUrl).toBe("https://share-ok.example.test");
      expect(handle.publicUrl).not.toContain("dummy-pass");
      expect(handle.publicUrl).not.toContain("proxy.example.test");
    } finally {
      await handle.close();
    }
  });

  test("interleaved stdout and stderr never bypass credential redaction or splice URLs across streams", async () => {
    const dummyCookie = "sid=dummy-cookie-9988";

    // 1. CommandTunnelAdapter early exit with interleaved stderr/stdout chunks
    {
      const proc = new EventEmitter() as ChildProcess;
      const stdout = new PassThrough();
      const stderr = new PassThrough();
      let exitCode: number | null = null;
      Object.defineProperty(proc, "stdout", { value: stdout });
      Object.defineProperty(proc, "stderr", { value: stderr });
      Object.defineProperty(proc, "exitCode", { get: () => exitCode });
      Object.defineProperty(proc, "signalCode", { get: () => null });
      proc.kill = (() => true) as ChildProcess["kill"];

      const adapter = new CommandTunnelAdapter({
        commandTemplate: "synthetic-tunnel --port {port}",
        startupTimeoutMs: 2_000,
        isWindows: false,
        spawnImpl: (() => {
          setTimeout(() => {
            stderr.write("Cookie: ");
            stdout.write("waiting\n");
            stderr.write(`${dummyCookie}\n`);
            exitCode = 1;
            proc.emit("exit", 1, null);
          }, 10);
          return proc;
        }) as unknown as typeof spawn,
      });

      let err: unknown;
      try {
        await adapter.start({ localPort: 4173, streamId: "interleaved-cmd-exit" });
      } catch (e) {
        err = e;
      }
      expect(err).toBeInstanceOf(Error);
      const msg = (err as Error).message;
      expect(msg).not.toContain(dummyCookie);
      expect(msg).toContain("waiting");
      expect(msg).toContain("Cookie: [REDACTED:COOKIE]");
    }

    // 2. CloudflareTunnelAdapter early exit with interleaved stderr/stdout chunks
    {
      const proc = new EventEmitter() as ChildProcess;
      const stdout = new PassThrough();
      const stderr = new PassThrough();
      let exitCode: number | null = null;
      Object.defineProperty(proc, "stdout", { value: stdout });
      Object.defineProperty(proc, "stderr", { value: stderr });
      Object.defineProperty(proc, "exitCode", { get: () => exitCode });
      Object.defineProperty(proc, "signalCode", { get: () => null });
      proc.kill = (() => true) as ChildProcess["kill"];

      const adapter = new CloudflareTunnelAdapter({
        binaryPath: process.execPath,
        startupTimeoutMs: 2_000,
        spawnImpl: (() => {
          setTimeout(() => {
            stderr.write("Cookie: ");
            stdout.write("waiting\n");
            stderr.write(`${dummyCookie}\n`);
            exitCode = 1;
            proc.emit("exit", 1, null);
          }, 10);
          return proc;
        }) as unknown as typeof spawn,
      });

      let err: unknown;
      try {
        await adapter.start({ localPort: 4173, streamId: "interleaved-cf-exit" });
      } catch (e) {
        err = e;
      }
      expect(err).toBeInstanceOf(Error);
      const msg = (err as Error).message;
      expect(msg).not.toContain(dummyCookie);
      expect(msg).toContain("waiting");
      expect(msg).toContain("Cookie: [REDACTED:COOKIE]");
    }

    // 3. CloudflareTunnelAdapter detects split URL on one stream despite interleaved output on the other
    {
      const fake = createFakeChild();
      const adapter = new CloudflareTunnelAdapter({
        binaryPath: process.execPath,
        startupTimeoutMs: 2_000,
        termGraceMs: 20,
        killWaitMs: 20,
        spawnImpl: (() => {
          setTimeout(() => {
            fake.stderr.write("https://interleaved-");
            fake.stdout.write("waiting\n");
            fake.stderr.write("ok.trycloudflare.com\n");
          }, 10);
          return fake.proc;
        }) as unknown as typeof spawn,
      });

      const handle = await adapter.start({ localPort: 4173, streamId: "interleaved-cf-url-ok" });
      try {
        expect(handle.publicUrl).toBe("https://interleaved-ok.trycloudflare.com");
      } finally {
        await handle.close();
      }
    }

    // 4. CloudflareTunnelAdapter never splices a URL split across stdout and stderr
    {
      const fake = createFakeChild();
      const adapter = new CloudflareTunnelAdapter({
        binaryPath: process.execPath,
        startupTimeoutMs: 80,
        termGraceMs: 20,
        killWaitMs: 20,
        spawnImpl: (() => {
          setTimeout(() => {
            fake.stdout.write("https://cross-stream-");
            fake.stderr.write("splice.trycloudflare.com\n");
          }, 10);
          return fake.proc;
        }) as unknown as typeof spawn,
      });

      let err: unknown;
      try {
        await adapter.start({ localPort: 4173, streamId: "interleaved-cf-no-splice" });
      } catch (e) {
        err = e;
      }
      expect(err).toBeInstanceOf(Error);
      expect((err as Error).message).toContain(
        "Timed out after 80ms waiting for Cloudflare Quick Tunnel URL",
      );
    }

    // 5. Independent per-stream truncation: flooding stdout does not lose intact single-line stderr redaction
    {
      const proc = new EventEmitter() as ChildProcess;
      const stdout = new PassThrough();
      const stderr = new PassThrough();
      let exitCode: number | null = null;
      Object.defineProperty(proc, "stdout", { value: stdout });
      Object.defineProperty(proc, "stderr", { value: stderr });
      Object.defineProperty(proc, "exitCode", { get: () => exitCode });
      Object.defineProperty(proc, "signalCode", { get: () => null });
      proc.kill = (() => true) as ChildProcess["kill"];

      const adapter = new CommandTunnelAdapter({
        commandTemplate: "synthetic-tunnel --port {port}",
        startupTimeoutMs: 2_000,
        isWindows: false,
        spawnImpl: (() => {
          setTimeout(() => {
            stdout.write(`partial_secret_prefix_${"x".repeat(4200)}\nstdout_alive\n`);
            stderr.write(`stderr_notice Cookie: ${dummyCookie}\n`);
            exitCode = 1;
            proc.emit("exit", 1, null);
          }, 10);
          return proc;
        }) as unknown as typeof spawn,
      });

      let err: unknown;
      try {
        await adapter.start({ localPort: 4173, streamId: "per-stream-truncation" });
      } catch (e) {
        err = e;
      }
      expect(err).toBeInstanceOf(Error);
      const msg = (err as Error).message;
      expect(msg).not.toContain("partial_secret_prefix");
      expect(msg).not.toContain(dummyCookie);
      expect(msg).toContain("stdout_alive");
      expect(msg).toContain("stderr_notice Cookie: [REDACTED:COOKIE]");
    }
  });

  test("redactTunnelDiagnosticOutput scrubs IPv6 URL queries, fragments, and userinfo", () => {
    const ipv6Input = [
      "GET http://[::1]/api?code=dummycode#dummyfragment HTTP/1.1",
      "upstream https://[2001:db8::1]:8443/path?view=abc#frag",
      "proxy https://build:dummy-pass@[2001:db8::1]:8443/connect?code=xyz#secfrag",
      "wrapped [http://[::1]/api?code=dummycode#dummyfragment]",
    ].join("\n");

    const redacted = redactTunnelDiagnosticOutput(ipv6Input);
    expect(redacted).not.toContain("dummycode");
    expect(redacted).not.toContain("dummyfragment");
    expect(redacted).not.toContain("view=abc");
    expect(redacted).not.toContain("#frag");
    expect(redacted).not.toContain("dummy-pass");
    expect(redacted).not.toContain("code=xyz");
    expect(redacted).not.toContain("secfrag");

    expect(redacted).toContain("GET http://[::1]/api?[REDACTED:QUERY]#[REDACTED:FRAGMENT] HTTP/1.1");
    expect(redacted).toContain(
      "upstream https://[2001:db8::1]:8443/path?[REDACTED:QUERY]#[REDACTED:FRAGMENT]",
    );
    expect(redacted).toContain(
      "proxy https://[REDACTED:CREDENTIALS]@[2001:db8::1]:8443/connect?[REDACTED:QUERY]#[REDACTED:FRAGMENT]",
    );
    expect(redacted).toContain(
      "wrapped [http://[::1]/api?[REDACTED:QUERY]#[REDACTED:FRAGMENT]]",
    );
  });

  test("redactTunnelDiagnosticOutput scrubs single-quoted, double-quoted, and = forms of -u/--user", () => {
    const cliInput = [
      "curl --user 'build:dummy-pass-sq' https://example.test/a",
      'curl --user "build:dummy-pass-dq" https://example.test/b',
      'curl --user "build:dummy \\"escaped\\" pass" https://example.test/c',
      "curl --user='build:dummy-eq-sq' https://example.test/d",
      'curl --user="build:dummy-eq-dq" https://example.test/e',
      "curl --user=build:dummy-eq-plain https://example.test/f",
      "curl -u 'build:short-sq' https://example.test/g",
      'curl -u "build:short-dq" https://example.test/h',
      "curl -u='build:short-eq-sq' https://example.test/i",
      'curl -u="build:short-eq-dq" https://example.test/j',
      "curl -u=build:short-eq-plain https://example.test/k",
      'curl "--user=build:outer dq pass" https://example.test/l',
      "curl '--user=build:outer sq pass' https://example.test/m",
    ].join("\n");

    const redacted = redactTunnelDiagnosticOutput(cliInput);
    for (const secret of [
      "dummy-pass-sq",
      "dummy-pass-dq",
      "escaped",
      "dummy-eq-sq",
      "dummy-eq-dq",
      "dummy-eq-plain",
      "short-sq",
      "short-dq",
      "short-eq-sq",
      "short-eq-dq",
      "short-eq-plain",
      "outer dq pass",
      "outer sq pass",
    ]) {
      expect(redacted).not.toContain(secret);
    }

    expect(redacted).toContain("curl --user [REDACTED:CREDENTIALS] https://example.test/a");
    expect(redacted).toContain("curl --user [REDACTED:CREDENTIALS] https://example.test/b");
    expect(redacted).toContain("curl --user [REDACTED:CREDENTIALS] https://example.test/c");
    expect(redacted).toContain("curl --user=[REDACTED:CREDENTIALS] https://example.test/d");
    expect(redacted).toContain("curl --user=[REDACTED:CREDENTIALS] https://example.test/e");
    expect(redacted).toContain("curl --user=[REDACTED:CREDENTIALS] https://example.test/f");
    expect(redacted).toContain("curl -u [REDACTED:CREDENTIALS] https://example.test/g");
    expect(redacted).toContain("curl -u [REDACTED:CREDENTIALS] https://example.test/h");
    expect(redacted).toContain("curl -u=[REDACTED:CREDENTIALS] https://example.test/i");
    expect(redacted).toContain("curl -u=[REDACTED:CREDENTIALS] https://example.test/j");
    expect(redacted).toContain("curl -u=[REDACTED:CREDENTIALS] https://example.test/k");
    expect(redacted).toContain('curl "--user=[REDACTED:CREDENTIALS]" https://example.test/l');
    expect(redacted).toContain("curl '--user=[REDACTED:CREDENTIALS]' https://example.test/m");
  });

  test("redactTunnelDiagnosticOutput scrubs bracketed URL queries/paths while preserving outer brackets", () => {
    const bracketedUrlInput = [
      "GET https://[::1]/?item[]=dummycode#dummyfrag HTTP/1.1",
      "plain https://example.test/?item[]=dummycode2#dummyfrag2",
      "filter https://example.test/api?filters[token]=dummycode3#dummyfrag3",
      "wrapped [https://[::1]/?item[]=dummycode4#dummyfrag4]",
      "nested [url=https://build:dummy-pass@[::1]:8443/items[0]?filters[token]=dummycode5#frag[1]]: timeout",
      "paren (https://example.test/wiki/Foo_(bar)?item[]=dummycode6#dummyfrag6): ok",
      "relative GET /api?item[]=dummycode7#dummyfrag7 HTTP/1.1",
      "relwrap [/api?filters[token]=dummycode8]",
      "midbracket https://example.test/?pass=abc]defdummy#fragdummy",
      "(request https://[::1]/?code=prefix)dummy)",
      "(request https://[::1]/?code=prefix)dummy2): ok",
      "[request https://[::1]/?code=prefix]dummy3]",
      "{request https://[::1]/?code=prefix}dummy4}",
      "(GET /api?code=prefix)dummy5)",
    ].join("\n");

    const redacted = redactTunnelDiagnosticOutput(bracketedUrlInput);
    for (const secret of [
      "dummycode",
      "dummyfrag",
      "dummycode2",
      "dummyfrag2",
      "dummycode3",
      "dummyfrag3",
      "dummycode4",
      "dummyfrag4",
      "dummy-pass",
      "dummycode5",
      "frag[1]",
      "dummycode6",
      "dummyfrag6",
      "dummycode7",
      "dummyfrag7",
      "dummycode8",
      "defdummy",
      "fragdummy",
      "prefix)dummy",
      "dummy2",
      "dummy3",
      "dummy4",
      "dummy5",
    ]) {
      expect(redacted).not.toContain(secret);
    }

    expect(redacted).toContain("GET https://[::1]/?[REDACTED:QUERY]#[REDACTED:FRAGMENT] HTTP/1.1");
    expect(redacted).toContain("plain https://example.test/?[REDACTED:QUERY]#[REDACTED:FRAGMENT]");
    expect(redacted).toContain(
      "filter https://example.test/api?[REDACTED:QUERY]#[REDACTED:FRAGMENT]",
    );
    expect(redacted).toContain("wrapped [https://[::1]/?[REDACTED:QUERY]#[REDACTED:FRAGMENT]]");
    expect(redacted).toContain(
      "nested [url=https://[REDACTED:CREDENTIALS]@[::1]:8443/items[0]?[REDACTED:QUERY]#[REDACTED:FRAGMENT]]: timeout",
    );
    expect(redacted).toContain(
      "paren (https://example.test/wiki/Foo_(bar)?[REDACTED:QUERY]#[REDACTED:FRAGMENT]): ok",
    );
    expect(redacted).toContain(
      "relative GET /api?[REDACTED:QUERY]#[REDACTED:FRAGMENT] HTTP/1.1",
    );
    expect(redacted).toContain("relwrap [/api?[REDACTED:QUERY]]");
    expect(redacted).toContain(
      "midbracket https://example.test/?[REDACTED:QUERY]#[REDACTED:FRAGMENT]",
    );
    expect(redacted).toContain("(request https://[::1]/?[REDACTED:QUERY])");
    expect(redacted).toContain("(request https://[::1]/?[REDACTED:QUERY]): ok");
    expect(redacted).toContain("[request https://[::1]/?[REDACTED:QUERY]]");
    expect(redacted).toContain("{request https://[::1]/?[REDACTED:QUERY]}");
    expect(redacted).toContain("(GET /api?[REDACTED:QUERY])");

    // Idempotent on second pass
    expect(redactTunnelDiagnosticOutput(redacted)).toBe(redacted);
  });

  test("redactTunnelDiagnosticOutput scrubs mixed-quoted and unterminated -u/--user shell arguments in linear time", () => {
    const mixedInput = [
      'curl --user build:"dummy phrase one" https://example.test/a',
      "curl -u build:'dummy phrase two' https://example.test/b",
      'curl --user=build:"dummy phrase three" https://example.test/c',
      'curl --user "build":"dummy phrase four" https://example.test/d',
      'curl --user \'user\':"dummy phrase five" https://example.test/e',
      'curl --user build:"a \\"nested\\" secret" https://example.test/f',
      "curl --user build:$'ansi \\'quoted\\' secret' https://example.test/g",
      "curl -u=build:'eq single phrase' https://example.test/h",
      'curl -u"build":"attached mixed phrase" https://example.test/i',
      'curl "--user=build:"\'outer concat phrase\' https://example.test/j',
      '{"cmd":"curl --user build:\\"json escaped phrase\\" https://example.test/k"}',
      "curl --user build:`backtick secret phrase` https://example.test/m",
      "curl --user build:escaped\\ space\\ secret https://example.test/n",
      "curl --user build:'posix '\\''inner'\\'' secret' https://example.test/o",
      'curl --user "build:trailing\\\\" https://example.test/p',
      'curl --user-agent "KeepAgent/1.0" https://example.test/q',
    ].join("\n");

    const redacted = redactTunnelDiagnosticOutput(mixedInput);
    for (const secret of [
      "dummy phrase one",
      "dummy phrase two",
      "dummy phrase three",
      "dummy phrase four",
      "dummy phrase five",
      "nested",
      "ansi",
      "quoted",
      "eq single phrase",
      "attached mixed phrase",
      "outer concat phrase",
      "json escaped phrase",
      "backtick secret phrase",
      "escaped\\ space\\ secret",
      "posix",
      "inner",
      "trailing",
    ]) {
      expect(redacted).not.toContain(secret);
    }

    expect(redacted).toContain("curl --user [REDACTED:CREDENTIALS] https://example.test/a");
    expect(redacted).toContain("curl -u [REDACTED:CREDENTIALS] https://example.test/b");
    expect(redacted).toContain("curl --user=[REDACTED:CREDENTIALS] https://example.test/c");
    expect(redacted).toContain("curl --user [REDACTED:CREDENTIALS] https://example.test/d");
    expect(redacted).toContain("curl --user [REDACTED:CREDENTIALS] https://example.test/e");
    expect(redacted).toContain("curl --user [REDACTED:CREDENTIALS] https://example.test/f");
    expect(redacted).toContain("curl --user [REDACTED:CREDENTIALS] https://example.test/g");
    expect(redacted).toContain("curl -u=[REDACTED:CREDENTIALS] https://example.test/h");
    expect(redacted).toContain("curl -u[REDACTED:CREDENTIALS] https://example.test/i");
    expect(redacted).toContain('curl "--user=[REDACTED:CREDENTIALS]" https://example.test/j');
    expect(redacted).toContain(
      '{"cmd":"curl --user [REDACTED:CREDENTIALS] https://example.test/k"}',
    );
    expect(redacted).toContain("curl --user [REDACTED:CREDENTIALS] https://example.test/m");
    expect(redacted).toContain("curl --user [REDACTED:CREDENTIALS] https://example.test/n");
    expect(redacted).toContain("curl --user [REDACTED:CREDENTIALS] https://example.test/o");
    expect(redacted).toContain("curl --user [REDACTED:CREDENTIALS] https://example.test/p");
    expect(redacted).toContain('curl --user-agent "KeepAgent/1.0" https://example.test/q');

    // Unterminated quotes consume safely to EOF across line breaks
    const unterminatedOne = redactTunnelDiagnosticOutput(
      'curl --user build:"unterminated mixed secret tail https://example.test/l\nsecond_line_unterminated_secret',
    );
    expect(unterminatedOne).toBe("curl --user [REDACTED:CREDENTIALS]");
    expect(unterminatedOne).not.toContain("unterminated mixed secret tail");
    expect(unterminatedOne).not.toContain("second_line_unterminated_secret");

    const unterminatedTwo = redactTunnelDiagnosticOutput(
      "curl -u 'user':\"unterminated second secret tail\nmore_secret_after_newline",
    );
    expect(unterminatedTwo).toBe("curl -u [REDACTED:CREDENTIALS]");
    expect(unterminatedTwo).not.toContain("unterminated second secret tail");
    expect(unterminatedTwo).not.toContain("more_secret_after_newline");

    // Idempotent on second pass
    expect(redactTunnelDiagnosticOutput(redacted)).toBe(redacted);

    // Linear-time smoke check on adversarial long unterminated quotes & bracketed URLs (no ReDoS)
    const start = Date.now();
    const adversarial = [
      `curl --user build:"${'\\"'.repeat(10_000)}unterminated_secret_end`,
      `curl --user ${"a".repeat(5_000)}:'${"x".repeat(5_000)}unterminated_sq_end`,
      `https://[::1]/?${"item[]=".repeat(5_000)}secret_end`,
    ].join("\n");
    const advRedacted = redactTunnelDiagnosticOutput(adversarial);
    const elapsedMs = Date.now() - start;
    expect(elapsedMs).toBeLessThan(1_000);
    expect(advRedacted).not.toContain("unterminated_secret_end");
    expect(advRedacted).not.toContain("unterminated_sq_end");
    expect(advRedacted).not.toContain("secret_end");
  });

  test("Finding 1: redactTunnelDiagnosticOutput and CommandTunnelAdapter early exit scrub attached unquoted and mixed -u credentials", async () => {
    const directInput = [
      "curl -udemo:dummy https://example.test/a",
      'curl -u"demo:dummy-quoted" https://example.test/b',
      'curl -uuser:"p a s s" https://example.test/c',
      'curl --user-agent "KeepAgent/1.0" https://example.test/d',
      "curl --url https://example.test/e",
    ].join("\n");

    const redacted = redactTunnelDiagnosticOutput(directInput);
    expect(redacted).not.toContain("demo:dummy");
    expect(redacted).not.toContain("dummy-quoted");
    expect(redacted).not.toContain("p a s s");
    expect(redacted).toContain("curl -u[REDACTED:CREDENTIALS] https://example.test/a");
    expect(redacted).toContain("curl -u[REDACTED:CREDENTIALS] https://example.test/b");
    expect(redacted).toContain("curl -u[REDACTED:CREDENTIALS] https://example.test/c");
    expect(redacted).toContain('curl --user-agent "KeepAgent/1.0" https://example.test/d');
    expect(redacted).toContain("curl --url https://example.test/e");
    expect(redactTunnelDiagnosticOutput(redacted)).toBe(redacted);

    // End-to-end CommandTunnelAdapter early exit (exercises formatEarlyExitMessage)
    const proc = new EventEmitter() as ChildProcess;
    const stdout = new PassThrough();
    const stderr = new PassThrough();
    let exitCode: number | null = null;
    Object.defineProperty(proc, "stdout", { value: stdout });
    Object.defineProperty(proc, "stderr", { value: stderr });
    Object.defineProperty(proc, "exitCode", { get: () => exitCode });
    Object.defineProperty(proc, "signalCode", { get: () => null });
    proc.kill = (() => true) as ChildProcess["kill"];

    const adapter = new CommandTunnelAdapter({
      commandTemplate: "synthetic-tunnel --port {port}",
      startupTimeoutMs: 2_000,
      isWindows: false,
      spawnImpl: (() => {
        setTimeout(() => {
          stderr.write(
            'failed running: curl -udemo:dummy -uuser:"p a s s" --user-agent "KeepAgent/1.0" http://127.0.0.1:4173/fail\n',
          );
          exitCode = 22;
          proc.emit("exit", 22, null);
        }, 10);
        return proc;
      }) as unknown as typeof spawn,
    });

    let err: unknown;
    try {
      await adapter.start({ localPort: 4173, streamId: "attached-u-early-exit" });
    } catch (e) {
      err = e;
    }
    expect(err).toBeInstanceOf(Error);
    const msg = (err as Error).message;
    expect(msg).toContain("Tunnel command exited early (code=22)");
    expect(msg).not.toContain("demo:dummy");
    expect(msg).not.toContain("p a s s");
    expect(msg).toContain("curl -u[REDACTED:CREDENTIALS] -u[REDACTED:CREDENTIALS]");
    expect(msg).toContain('--user-agent "KeepAgent/1.0"');
  });

  test("Finding 2: redactTunnelDiagnosticOutput scrubs quoted -u/--user option names in shell and JSON argv forms", () => {
    const input = [
      'curl "--user" demo:dummy1 https://example.test/a',
      'curl "-u" demo:dummy2 https://example.test/b',
      "curl '-u' demo:dummy3 https://example.test/c",
      'curl \'--user\' "demo:dummy phrase 4" https://example.test/d',
      '{"cmd":"curl \\"--user\\" \\"demo:dummy5\\" https://example.test/e"}',
      '{"cmd":"curl \\"-u\\" \\"demo:dummy6\\""}',
      '{"cmd":"curl \\"-u\\" demo:dummy6b"}',
      '["curl","--user","demo:dummy7","https://example.test/f"]',
      '["curl", "-u", "demo:dummy8"]',
      '["curl", "--user" , "demo:dummy9", "https://example.test/g"]',
      '[\n  "curl",\n  "--user",\n  "demo:dummy10"\n]',
      '{"argv":"[\\"--user\\",\\"demo:dummy11\\"]"}',
      '["curl","-udemo:dummy12","https://example.test/h"]',
      '["curl","--url","https://example.test/keep"]',
    ].join("\n");

    const redacted = redactTunnelDiagnosticOutput(input);
    for (const secret of [
      "dummy1",
      "dummy2",
      "dummy3",
      "dummy phrase 4",
      "dummy5",
      "dummy6",
      "dummy6b",
      "dummy7",
      "dummy8",
      "dummy9",
      "dummy10",
      "dummy11",
      "dummy12",
    ]) {
      expect(redacted).not.toContain(secret);
    }

    expect(redacted).toContain('curl "--user" [REDACTED:CREDENTIALS] https://example.test/a');
    expect(redacted).toContain('curl "-u" [REDACTED:CREDENTIALS] https://example.test/b');
    expect(redacted).toContain("curl '-u' [REDACTED:CREDENTIALS] https://example.test/c");
    expect(redacted).toContain("curl '--user' [REDACTED:CREDENTIALS] https://example.test/d");
    expect(redacted).toContain(
      '{"cmd":"curl \\"--user\\" [REDACTED:CREDENTIALS] https://example.test/e"}',
    );
    expect(redacted).toContain('{"cmd":"curl \\"-u\\" [REDACTED:CREDENTIALS]"}');
    expect(redacted).toContain(
      '{"cmd":"curl \\"-u\\" [REDACTED:CREDENTIALS]"}\n{"cmd":"curl \\"-u\\" [REDACTED:CREDENTIALS]"}',
    );
    expect(redacted).toContain(
      '["curl","--user","[REDACTED:CREDENTIALS]","https://example.test/f"]',
    );
    expect(redacted).toContain('["curl", "-u", "[REDACTED:CREDENTIALS]"]');
    expect(redacted).toContain(
      '["curl", "--user" , "[REDACTED:CREDENTIALS]", "https://example.test/g"]',
    );
    expect(redacted).toContain('[\n  "curl",\n  "--user",\n  "[REDACTED:CREDENTIALS]"\n]');
    expect(redacted).toContain('{"argv":"[\\"--user\\",\\"[REDACTED:CREDENTIALS]\\"]"}');
    expect(redacted).toContain('["curl","-u[REDACTED:CREDENTIALS]","https://example.test/h"]');
    expect(redacted).toContain('["curl","--url","https://example.test/keep"]');
    expect(redactTunnelDiagnosticOutput(redacted)).toBe(redacted);
  });

  test("Finding 3: redactTunnelDiagnosticOutput tracks open quotes across line breaks in multiline credentials", () => {
    const multilineInput = [
      'curl --user "demo:first1\ndummy_line2_dq" https://example.test/a',
      "curl --user demo:'first2\ndummy_line2_sq' https://example.test/b",
      "curl -u demo:$'first3\ndummy_line2_ansi' https://example.test/c",
      "curl -u demo:`first4\ndummy_line2_bt` https://example.test/d",
      'curl "--user=demo:first5\ndummy_line2_outer" https://example.test/e',
      '["--user","demo:first6\ndummy_line2_json"]',
      '{"cmd":"curl --user \\"demo:first7\ndummy_line2_jsonesc\\" https://example.test/f"}',
    ].join("\n");

    const redacted = redactTunnelDiagnosticOutput(multilineInput);
    for (const secret of [
      "first1",
      "dummy_line2_dq",
      "first2",
      "dummy_line2_sq",
      "first3",
      "dummy_line2_ansi",
      "first4",
      "dummy_line2_bt",
      "first5",
      "dummy_line2_outer",
      "first6",
      "dummy_line2_json",
      "first7",
      "dummy_line2_jsonesc",
    ]) {
      expect(redacted).not.toContain(secret);
    }

    expect(redacted).toContain("curl --user [REDACTED:CREDENTIALS] https://example.test/a");
    expect(redacted).toContain("curl --user [REDACTED:CREDENTIALS] https://example.test/b");
    expect(redacted).toContain("curl -u [REDACTED:CREDENTIALS] https://example.test/c");
    expect(redacted).toContain("curl -u [REDACTED:CREDENTIALS] https://example.test/d");
    expect(redacted).toContain('curl "--user=[REDACTED:CREDENTIALS]" https://example.test/e');
    expect(redacted).toContain('["--user","[REDACTED:CREDENTIALS]"]');
    expect(redacted).toContain(
      '{"cmd":"curl --user [REDACTED:CREDENTIALS] https://example.test/f"}',
    );
    expect(redactTunnelDiagnosticOutput(redacted)).toBe(redacted);
  });

  test("Finding 5: extractGenericHttpsUrl and CommandTunnelAdapter preserve balanced bracketed query params across chunk boundaries", async () => {
    // Complete delimited output
    expect(
      extractGenericHttpsUrl("ready: https://[::1]:8443/join?item[]=dummy\n", false),
    ).toBe("https://[::1]:8443/join?item[]=dummy");
    // Wrapped in outer square brackets (no trailing newline)
    expect(
      extractGenericHttpsUrl("ready: [https://[::1]:8443/join?item[]=dummy]", false),
    ).toBe("https://[::1]:8443/join?item[]=dummy");
    // Multiple bracketed query params and balanced parens
    expect(
      extractGenericHttpsUrl(
        "ready: (https://[::1]:8443/join?item[0]=a&item[1]=b&fn=(x))",
        false,
      ),
    ).toBe("https://[::1]:8443/join?item[0]=a&item[1]=b&fn=(x)");
    // Chunk ending right at '[' or ']' must NOT commit a truncated URL before stream end
    expect(
      extractGenericHttpsUrl("ready: https://[::1]:8443/join?item[", false),
    ).toBeUndefined();
    expect(
      extractGenericHttpsUrl("ready: https://[::1]:8443/join?item[]", false),
    ).toBeUndefined();
    expect(
      extractGenericHttpsUrl("ready: [https://[::1]:8443/join?item[]", false),
    ).toBeUndefined();

    // End-to-end CommandTunnelAdapter with stream splits right at '[' and ']'
    const runSplitCase = async (
      chunks: Array<{ delayMs: number; text: string }>,
      expected: string,
    ) => {
      const fake = createFakeChild();
      const adapter = new CommandTunnelAdapter({
        commandTemplate: "synthetic-bracket-tunnel --port {port}",
        startupTimeoutMs: 1_500,
        isWindows: false,
        spawnImpl: (() => {
          for (const chunk of chunks) {
            setTimeout(() => {
              fake.stdout.write(chunk.text);
            }, chunk.delayMs);
          }
          return fake.proc;
        }) as unknown as typeof spawn,
      });
      const handle = await adapter.start({ localPort: 4173, streamId: "bracket-split-case" });
      try {
        expect(handle.publicUrl).toBe(expected);
      } finally {
        await handle.close();
      }
    };

    await runSplitCase(
      [
        { delayMs: 5, text: "Tunnel ready: https://[::1]:8443/join?item[" },
        { delayMs: 35, text: "]=dummy\n" },
      ],
      "https://[::1]:8443/join?item[]=dummy",
    );

    await runSplitCase(
      [
        { delayMs: 5, text: "Tunnel ready: https://[::1]:8443/join?item[]" },
        { delayMs: 35, text: "=dummy\n" },
      ],
      "https://[::1]:8443/join?item[]=dummy",
    );

    await runSplitCase(
      [
        { delayMs: 5, text: "Tunnel ready: [https://[::1]:8443/join?item[]" },
        { delayMs: 35, text: "=dummy]" },
      ],
      "https://[::1]:8443/join?item[]=dummy",
    );
  });

  test("Astra PR #21 Finding 1: 4,000-char buffer truncation preserves redaction state for multiline credentials", async () => {
    // 1. Stateless truncated output fails closed so an open multiline quote tail can never leak
    const statelessTruncated = redactTunnelDiagnosticOutput(
      `${"a".repeat(3980)}\ndummy_tail"\nERR after\n`,
      { truncated: true },
    );
    expect(statelessTruncated).toBe("[REDACTED:TRUNCATED_OUTPUT]");
    expect(statelessTruncated).not.toContain("dummy_tail");

    // 2. Stateful streaming buffer across >4,000 chars: multiline quoted -u, continuation, PEM, JSON header
    {
      const buf = createTunnelDiagnosticBuffer(4000);
      buf.append(`curl -u "demo:${"a".repeat(4200)}\n`);
      buf.append('dummy_tail"\nERR after_quote\n');
      const out = buf.toRedactedString();
      expect(out).not.toContain("demo:");
      expect(out).not.toContain("dummy_tail");
      expect(out).toContain("ERR after_quote");
    }

    {
      const buf = createTunnelDiagnosticBuffer(4000);
      buf.append(`curl -u \\\n${" ".repeat(4200)}`);
      buf.append("demo:dummy_cont_tail\nERR after_cont\n");
      const out = buf.toRedactedString();
      expect(out).not.toContain("dummy_cont_tail");
      expect(out).toContain("ERR after_cont");
    }

    {
      const buf = createTunnelDiagnosticBuffer(4000);
      buf.append(`-----BEGIN RSA PRIVATE KEY-----\n${"A".repeat(4200)}\n`);
      buf.append("DUMMY_PEM_BODY_TAIL\n-----END RSA PRIVATE KEY-----\nERR after_pem\n");
      const out = buf.toRedactedString();
      expect(out).not.toContain("DUMMY_PEM_BODY_TAIL");
      expect(out).toContain("[REDACTED:PRIVATE_KEY]");
      expect(out).toContain("ERR after_pem");
    }

    {
      const buf = createTunnelDiagnosticBuffer(4000);
      buf.append(`{"Authorization":"${"b".repeat(4200)}\n`);
      buf.append('dummy_json_tail"}\nERR after_json\n');
      const out = buf.toRedactedString();
      expect(out).not.toContain("dummy_json_tail");
      expect(out).toContain("ERR after_json");
    }

    // 3. Adapter-level regression crossing the actual 4,000-char buffer limit (CommandTunnelAdapter early exit, single & multi-chunk)
    const runCommandEarlyExit = async (chunks: string[]) => {
      const proc = new EventEmitter() as ChildProcess;
      const stdout = new PassThrough();
      const stderr = new PassThrough();
      let exitCode: number | null = null;
      Object.defineProperty(proc, "stdout", { value: stdout });
      Object.defineProperty(proc, "stderr", { value: stderr });
      Object.defineProperty(proc, "exitCode", { get: () => exitCode });
      Object.defineProperty(proc, "signalCode", { get: () => null });
      proc.kill = (() => true) as ChildProcess["kill"];

      const adapter = new CommandTunnelAdapter({
        commandTemplate: "synthetic-tunnel --port {port}",
        startupTimeoutMs: 2_000,
        isWindows: false,
        spawnImpl: (() => {
          setTimeout(() => {
            for (const c of chunks) {
              stderr.write(c);
            }
            exitCode = 1;
            proc.emit("exit", 1, null);
          }, 10);
          return proc;
        }) as unknown as typeof spawn,
      });

      let err: unknown;
      try {
        await adapter.start({ localPort: 4173, streamId: "multiline-truncation-cmd" });
      } catch (e) {
        err = e;
      }
      expect(err).toBeInstanceOf(Error);
      return (err as Error).message;
    };

    // Single write > 4,000 chars
    const singleWriteMsg = await runCommandEarlyExit([
      `curl -u "demo:${"a".repeat(4200)}\ndummy_tail"\nERR adapter_single\n`,
    ]);
    expect(singleWriteMsg).not.toContain("dummy_tail");
    expect(singleWriteMsg).not.toContain("demo:");
    expect(singleWriteMsg).toContain("curl -u [REDACTED:CREDENTIALS]");
    expect(singleWriteMsg).toContain("ERR adapter_single");

    // Multi-chunk write split across the 4,000-char boundary
    const multiChunkMsg = await runCommandEarlyExit([
      `curl -u "demo:${"a".repeat(4200)}`,
      '\ndummy_tail"\nERR adapter_multi\n',
    ]);
    expect(multiChunkMsg).not.toContain("dummy_tail");
    expect(multiChunkMsg).not.toContain("demo:");
    expect(multiChunkMsg).toContain("ERR adapter_multi");

    // Unterminated multiline credential crossing 4,000 chars at exit
    const unterminatedMsg = await runCommandEarlyExit([
      `curl -u "demo:${"a".repeat(4200)}`,
      "\ndummy_unterminated_tail\nstill_secret",
    ]);
    expect(unterminatedMsg).not.toContain("dummy_unterminated_tail");
    expect(unterminatedMsg).not.toContain("still_secret");

    // 4. Adapter-level regression on CloudflareTunnelAdapter crossing 4,000 chars
    {
      const proc = new EventEmitter() as ChildProcess;
      const stdout = new PassThrough();
      const stderr = new PassThrough();
      let exitCode: number | null = null;
      Object.defineProperty(proc, "stdout", { value: stdout });
      Object.defineProperty(proc, "stderr", { value: stderr });
      Object.defineProperty(proc, "exitCode", { get: () => exitCode });
      Object.defineProperty(proc, "signalCode", { get: () => null });
      proc.kill = (() => true) as ChildProcess["kill"];

      const adapter = new CloudflareTunnelAdapter({
        binaryPath: process.execPath,
        startupTimeoutMs: 2_000,
        spawnImpl: (() => {
          setTimeout(() => {
            stderr.write(`curl -u "demo:${"a".repeat(4200)}`);
            stderr.write('\ndummy_cf_tail"\nERR cf_after\n');
            exitCode = 1;
            proc.emit("exit", 1, null);
          }, 10);
          return proc;
        }) as unknown as typeof spawn,
      });

      let err: unknown;
      try {
        await adapter.start({ localPort: 4173, streamId: "multiline-truncation-cf" });
      } catch (e) {
        err = e;
      }
      expect(err).toBeInstanceOf(Error);
      const cfMsg = (err as Error).message;
      expect(cfMsg).not.toContain("dummy_cf_tail");
      expect(cfMsg).not.toContain("demo:");
      expect(cfMsg).toContain("ERR cf_after");
    }
  });

  test("Astra PR #21 Finding 2: shell line continuations before and inside -u/--user credentials are redacted", () => {
    const input = [
      "curl -u \\\n  demo:dummy_sep1 https://example.test/a",
      "curl --user \\\r\n  demo:dummy_sep2 https://example.test/b",
      "curl -u \\\n\\\n  demo:dummy_sep3 https://example.test/c",
      "curl -u\\\n  demo:dummy_sep4 https://example.test/d",
      "curl -u\\\ndemo:dummy_attached https://example.test/e",
      'curl "-u" \\\n  demo:dummy_qopt1 https://example.test/f',
      'curl "--user" \\\n  demo:dummy_qopt2 https://example.test/g',
      "curl -su \\\n  demo:dummy_grouped https://example.test/h",
      "curl -u demo:\\\ndummy_mid1 https://example.test/i",
      "curl --user=demo:\\\ndummy_mid2 https://example.test/j",
      "curl -u demo:\\\n\\\ndummy_mid3 https://example.test/k",
      "curl -u demo:\\\n  https://example.test/keep_after_cont",
    ].join("\n");

    const redacted = redactTunnelDiagnosticOutput(input);
    for (const secret of [
      "dummy_sep1",
      "dummy_sep2",
      "dummy_sep3",
      "dummy_sep4",
      "dummy_attached",
      "dummy_qopt1",
      "dummy_qopt2",
      "dummy_grouped",
      "dummy_mid1",
      "dummy_mid2",
      "dummy_mid3",
    ]) {
      expect(redacted).not.toContain(secret);
    }

    expect(redacted).toContain("curl -u \\\n  [REDACTED:CREDENTIALS] https://example.test/a");
    expect(redacted).toContain("curl --user \\\n  [REDACTED:CREDENTIALS] https://example.test/b");
    expect(redacted).toContain("curl -u \\\n\\\n  [REDACTED:CREDENTIALS] https://example.test/c");
    expect(redacted).toContain("curl -u\\\n  [REDACTED:CREDENTIALS] https://example.test/d");
    expect(redacted).toContain("curl -u\\\n[REDACTED:CREDENTIALS] https://example.test/e");
    expect(redacted).toContain('curl "-u" \\\n  [REDACTED:CREDENTIALS] https://example.test/f');
    expect(redacted).toContain('curl "--user" \\\n  [REDACTED:CREDENTIALS] https://example.test/g');
    expect(redacted).toContain("curl -su \\\n  [REDACTED:CREDENTIALS] https://example.test/h");
    expect(redacted).toContain("curl -u [REDACTED:CREDENTIALS] https://example.test/i");
    expect(redacted).toContain("curl --user=[REDACTED:CREDENTIALS] https://example.test/j");
    expect(redacted).toContain("curl -u [REDACTED:CREDENTIALS] https://example.test/k");
    expect(redacted).toContain("curl -u [REDACTED:CREDENTIALS]  https://example.test/keep_after_cont");
    expect(redactTunnelDiagnosticOutput(redacted)).toBe(redacted);
  });

  test("Astra PR #21 Finding 3: grouped curl short flags (-su, -sLu, -sSu) redact separate and attached credentials without mis-triggering on arg-taking flags", () => {
    const input = [
      "curl -su demo:dummy_su https://example.test/a",
      "curl -sudemo:dummy_su_att https://example.test/b",
      "curl -sLu demo:dummy_slu https://example.test/c",
      "curl -sLudemo:dummy_slu_att https://example.test/d",
      "curl -sSu demo:dummy_ssu https://example.test/e",
      "curl -sSudemo:dummy_ssu_att https://example.test/f",
      'curl -fsSLku "demo:dummy_phrase" https://example.test/g',
      'curl "-su" demo:dummy_qsu https://example.test/h',
      'curl "-sudemo:dummy_qsu_att" https://example.test/i',
      '["curl","-su","demo:dummy_arr_su","https://example.test/j"]',
      '["curl","-sLu","demo:dummy_arr_slu"]',
      '["curl","-sudemo:dummy_arr_att"]',
      // Preceding options that take arguments must NOT trigger -u redaction
      "curl -o u https://example.test/keep1",
      "curl -ou https://example.test/keep2",
      "curl -sou https://example.test/keep3",
      "curl -H u https://example.test/keep4",
      "curl -Hu https://example.test/keep5",
      "curl -sHu https://example.test/keep6",
      "curl -Xu https://example.test/keep7",
      "curl -du https://example.test/keep8",
    ].join("\n");

    const redacted = redactTunnelDiagnosticOutput(input);
    for (const secret of [
      "dummy_su",
      "dummy_su_att",
      "dummy_slu",
      "dummy_slu_att",
      "dummy_ssu",
      "dummy_ssu_att",
      "dummy_phrase",
      "dummy_qsu",
      "dummy_qsu_att",
      "dummy_arr_su",
      "dummy_arr_slu",
      "dummy_arr_att",
    ]) {
      expect(redacted).not.toContain(secret);
    }

    expect(redacted).toContain("curl -su [REDACTED:CREDENTIALS] https://example.test/a");
    expect(redacted).toContain("curl -su[REDACTED:CREDENTIALS] https://example.test/b");
    expect(redacted).toContain("curl -sLu [REDACTED:CREDENTIALS] https://example.test/c");
    expect(redacted).toContain("curl -sLu[REDACTED:CREDENTIALS] https://example.test/d");
    expect(redacted).toContain("curl -sSu [REDACTED:CREDENTIALS] https://example.test/e");
    expect(redacted).toContain("curl -sSu[REDACTED:CREDENTIALS] https://example.test/f");
    expect(redacted).toContain("curl -fsSLku [REDACTED:CREDENTIALS] https://example.test/g");
    expect(redacted).toContain('curl "-su" [REDACTED:CREDENTIALS] https://example.test/h');
    expect(redacted).toContain('curl "-su[REDACTED:CREDENTIALS]" https://example.test/i');
    expect(redacted).toContain('["curl","-su","[REDACTED:CREDENTIALS]","https://example.test/j"]');
    expect(redacted).toContain('["curl","-sLu","[REDACTED:CREDENTIALS]"]');
    expect(redacted).toContain('["curl","-su[REDACTED:CREDENTIALS]"]');
    expect(redacted).toContain("curl -o u https://example.test/keep1");
    expect(redacted).toContain("curl -ou https://example.test/keep2");
    expect(redacted).toContain("curl -sou https://example.test/keep3");
    expect(redacted).toContain("curl -H u https://example.test/keep4");
    expect(redacted).toContain("curl -Hu https://example.test/keep5");
    expect(redacted).toContain("curl -sHu https://example.test/keep6");
    expect(redacted).toContain("curl -Xu https://example.test/keep7");
    expect(redacted).toContain("curl -du https://example.test/keep8");
    expect(redactTunnelDiagnosticOutput(redacted)).toBe(redacted);
  });

  test("Astra PR #21 Finding 4: shell punctuation after closing quotes is redacted while JSON/array contexts stop cleanly", () => {
    const input = [
      // Plain shell punctuation after closing quotes (single argument in shell)
      'curl "--user=demo:",dummy_comma https://example.test/a',
      'curl "--user=demo:"]dummy_rbrack https://example.test/b',
      'curl "--user=demo:"}dummy_rbrace https://example.test/c',
      "curl '--user=demo:',dummy_sq_comma https://example.test/d",
      'curl "-udemo:",dummy_short_comma https://example.test/e',
      'curl "-u",dummy_opt_comma https://example.test/f',
      '{"cmd":"curl \\"--user=demo:\\",dummy_json_shell https://example.test/g"}',
      'args: "--user=demo:",dummy_colon_shell https://example.test/h',
      // Structured JSON/array/object contexts must still stop cleanly at ',', ']', '}'
      '["curl","--user=demo:dummy_arr1","https://example.test/keep1"]',
      '["curl","--user=demo:dummy_arr2"]',
      '["curl","-udemo:dummy_arr3","https://example.test/keep2"]',
      '["curl","-u","demo:dummy_arr4","https://example.test/keep3"]',
      '["curl","-u"]',
      '{"arg":"--user=demo:dummy_obj1","keep":"ok"}',
      '{"arg":"--user=demo:dummy_obj2"}',
      '{"argv":"[\\"--user=demo:dummy_nested\\",\\"https://example.test/keep4\\"]"}',
    ].join("\n");

    const redacted = redactTunnelDiagnosticOutput(input);
    for (const secret of [
      "dummy_comma",
      "dummy_rbrack",
      "dummy_rbrace",
      "dummy_sq_comma",
      "dummy_short_comma",
      "dummy_opt_comma",
      "dummy_json_shell",
      "dummy_colon_shell",
      "dummy_arr1",
      "dummy_arr2",
      "dummy_arr3",
      "dummy_arr4",
      "dummy_obj1",
      "dummy_obj2",
      "dummy_nested",
    ]) {
      expect(redacted).not.toContain(secret);
    }

    expect(redacted).toContain('curl "--user=[REDACTED:CREDENTIALS]" https://example.test/a');
    expect(redacted).toContain('curl "--user=[REDACTED:CREDENTIALS]" https://example.test/b');
    expect(redacted).toContain('curl "--user=[REDACTED:CREDENTIALS]" https://example.test/c');
    expect(redacted).toContain("curl '--user=[REDACTED:CREDENTIALS]' https://example.test/d");
    expect(redacted).toContain('curl "-u[REDACTED:CREDENTIALS]" https://example.test/e');
    expect(redacted).toContain('curl "-u"[REDACTED:CREDENTIALS] https://example.test/f');
    expect(redacted).toContain(
      '{"cmd":"curl \\"--user=[REDACTED:CREDENTIALS]\\" https://example.test/g"}',
    );
    expect(redacted).toContain('args: "--user=[REDACTED:CREDENTIALS]" https://example.test/h');
    expect(redacted).toContain(
      '["curl","--user=[REDACTED:CREDENTIALS]","https://example.test/keep1"]',
    );
    expect(redacted).toContain('["curl","--user=[REDACTED:CREDENTIALS]"]');
    expect(redacted).toContain('["curl","-u[REDACTED:CREDENTIALS]","https://example.test/keep2"]');
    expect(redacted).toContain(
      '["curl","-u","[REDACTED:CREDENTIALS]","https://example.test/keep3"]',
    );
    expect(redacted).toContain('["curl","-u"]');
    expect(redacted).toContain('{"arg":"--user=[REDACTED:CREDENTIALS]","keep":"ok"}');
    expect(redacted).toContain('{"arg":"--user=[REDACTED:CREDENTIALS]"}');
    expect(redacted).toContain(
      '{"argv":"[\\"--user=[REDACTED:CREDENTIALS]\\",\\"https://example.test/keep4\\"]"}',
    );
    expect(redactTunnelDiagnosticOutput(redacted)).toBe(redacted);
  });

  test("Astra PR #21 Finding 5: unquoted URL apostrophes and brace-wrapped relative paths are redacted", () => {
    const input = [
      "GET https://tunnel.example/join?code=one'two HTTP/1.1",
      "ready https://tunnel.example/join?code=alpha'beta#frag'gamma",
      "don't use https://tunnel.example/join?code=one'two",
      '{"url":"https://tunnel.example/join?code=one\'two"}',
      "curl 'https://tunnel.example/join?code=dummy_sq' https://other.example/join?code=three'four",
      "GET {/join?code=dummy_brace}",
      "GET {/join?code=dummy_brace2#frag_brace}",
      "GET {/join?code=one'two}",
      "GET {/join?code=prefix}dummy_brace3}",
      "GET /join?code=one'two HTTP/1.1",
      "GET '/join?code=dummy_rel_sq' HTTP/1.1",
    ].join("\n");

    const redacted = redactTunnelDiagnosticOutput(input);
    for (const secret of [
      "one'two",
      "'two",
      "alpha'beta",
      "frag'gamma",
      "dummy_sq",
      "three'four",
      "'four",
      "dummy_brace",
      "dummy_brace2",
      "frag_brace",
      "dummy_brace3",
      "dummy_rel_sq",
    ]) {
      expect(redacted).not.toContain(secret);
    }

    expect(redacted).toContain("GET https://tunnel.example/join?[REDACTED:QUERY] HTTP/1.1");
    expect(redacted).toContain(
      "ready https://tunnel.example/join?[REDACTED:QUERY]#[REDACTED:FRAGMENT]",
    );
    expect(redacted).toContain("don't use https://tunnel.example/join?[REDACTED:QUERY]");
    expect(redacted).toContain('{"url":"https://tunnel.example/join?[REDACTED:QUERY]"}');
    expect(redacted).toContain(
      "curl 'https://tunnel.example/join?[REDACTED:QUERY]' https://other.example/join?[REDACTED:QUERY]",
    );
    expect(redacted).toContain("GET {/join?[REDACTED:QUERY]}");
    expect(redacted).toContain("GET {/join?[REDACTED:QUERY]#[REDACTED:FRAGMENT]}");
    expect(redacted).toContain("GET /join?[REDACTED:QUERY] HTTP/1.1");
    expect(redacted).toContain("GET '/join?[REDACTED:QUERY]' HTTP/1.1");
    expect(redactTunnelDiagnosticOutput(redacted)).toBe(redacted);
  });

  test("Astra PR #21 Finding 6: extractGenericHttpsUrl and CommandTunnelAdapter only treat closing wrappers as delimiters when opened", async () => {
    // Complete lines with unbalanced closing chars in query and NO opening wrapper
    expect(
      extractGenericHttpsUrl("ready https://tunnel.example/join?code=a)b\n", false),
    ).toBe("https://tunnel.example/join?code=a)b");
    expect(
      extractGenericHttpsUrl("ready https://tunnel.example/join?code=a)b", true),
    ).toBe("https://tunnel.example/join?code=a)b");
    expect(
      extractGenericHttpsUrl("(info) ready https://tunnel.example/join?code=a)b\n", false),
    ).toBe("https://tunnel.example/join?code=a)b");
    expect(
      extractGenericHttpsUrl("ready https://tunnel.example/join?code=a]b\n", false),
    ).toBe("https://tunnel.example/join?code=a]b");
    expect(
      extractGenericHttpsUrl("ready https://tunnel.example/join?code=a}b\n", false),
    ).toBe("https://tunnel.example/join?code=a}b");
    expect(
      extractGenericHttpsUrl("ready https://tunnel.example/join?code=a'b\n", false),
    ).toBe("https://tunnel.example/join?code=a'b");

    // Chunks ending right at ')' or ']' with no opening wrapper must NOT commit early
    expect(
      extractGenericHttpsUrl("ready https://tunnel.example/join?code=a)", false),
    ).toBeUndefined();
    expect(
      extractGenericHttpsUrl("ready https://tunnel.example/join?code=a)", true),
    ).toBe("https://tunnel.example/join?code=a)");
    expect(
      extractGenericHttpsUrl("ready https://tunnel.example/join?code=a]", false),
    ).toBeUndefined();

    // Explicit opening wrappers still delimit cleanly
    expect(
      extractGenericHttpsUrl("ready (https://tunnel.example/join?code=a)", false),
    ).toBe("https://tunnel.example/join?code=a");
    expect(
      extractGenericHttpsUrl("ready [https://tunnel.example/join?code=a]", false),
    ).toBe("https://tunnel.example/join?code=a");
    expect(
      extractGenericHttpsUrl("ready {https://tunnel.example/join?code=a}", false),
    ).toBe("https://tunnel.example/join?code=a");
    expect(
      extractGenericHttpsUrl("ready 'https://tunnel.example/join?code=a'", false),
    ).toBe("https://tunnel.example/join?code=a");

    // End-to-end CommandTunnelAdapter split right at ')'
    const fake = createFakeChild();
    const adapter = new CommandTunnelAdapter({
      commandTemplate: "synthetic-paren-tunnel --port {port}",
      startupTimeoutMs: 1_500,
      isWindows: false,
      spawnImpl: (() => {
        setTimeout(() => {
          fake.stdout.write("ready https://tunnel.example/join?code=a)");
        }, 5);
        setTimeout(() => {
          fake.stdout.write("b\n");
        }, 35);
        return fake.proc;
      }) as unknown as typeof spawn,
    });
    const handle = await adapter.start({ localPort: 4173, streamId: "paren-split-case" });
    try {
      expect(handle.publicUrl).toBe("https://tunnel.example/join?code=a)b");
    } finally {
      await handle.close();
    }
  });

  test("Astra PR #21 discard-line preserves PEM/PGP/SSH, JSON, YAML, and CLI multiline redaction across truncation and chunk splits", () => {
    // 1. Exact Astra reproduction: discard-line followed by PEM opener on the same oversized line
    {
      const buf = createTunnelDiagnosticBuffer(4000);
      buf.append(".".repeat(4001));
      buf.append(" -----BEGIN PRIVATE KEY-----\n");
      buf.append("synthetic-body\n-----END PRIVATE KEY-----\nready");
      const out = buf.toRedactedString();
      expect(out).not.toContain("synthetic-body");
      expect(out).not.toContain("BEGIN PRIVATE KEY");
      expect(out).toContain("ready");
    }

    // 2. PEM opener split across chunk boundaries inside discard-line
    {
      const buf = createTunnelDiagnosticBuffer(4000);
      buf.append(".".repeat(4001));
      buf.append(" -----BEGIN ");
      buf.append("PRIVATE KEY-----\n");
      buf.append("synthetic-split-opener-body\n-----END PRIVATE KEY-----\nready_split_opener");
      const out = buf.toRedactedString();
      expect(out).not.toContain("synthetic-split-opener-body");
      expect(out).toContain("ready_split_opener");
    }

    // 3. PEM opener split right across the compactPending -> discard-line transition
    {
      const buf = createTunnelDiagnosticBuffer(4000);
      buf.append(`${".".repeat(3995)} -----BEGIN `);
      buf.append("RSA PRIVATE KEY-----\nsynthetic-boundary-body\n-----END RSA PRIVATE KEY-----\nready_boundary");
      const out = buf.toRedactedString();
      expect(out).not.toContain("synthetic-boundary-body");
      expect(out).toContain("ready_boundary");
    }

    // 4. Byte-by-byte streaming inside discard-line for PEM opener and closer
    {
      const buf = createTunnelDiagnosticBuffer(4000);
      buf.append(".".repeat(4001));
      const payload =
        " -----BEGIN EC PRIVATE KEY-----\nsynthetic-byte-body\n-----END EC PRIVATE KEY-----\nready_bytes";
      for (const ch of payload) {
        buf.append(ch);
      }
      const out = buf.toRedactedString();
      expect(out).not.toContain("synthetic-byte-body");
      expect(out).toContain("ready_bytes");
    }

    // 5. PEM closer split across chunks on the SAME discarded line returns to discard-line until newline
    {
      const buf = createTunnelDiagnosticBuffer(4000);
      buf.append(`Authorization: ${"a".repeat(4001)}`);
      buf.append(" -----BEGIN PRIVATE KEY----- synthetic-inline-key -----END ");
      buf.append("PRIVATE KEY----- synthetic-same-line-auth-tail\nready_same_line_close");
      const out = buf.toRedactedString();
      expect(out).not.toContain("synthetic-inline-key");
      expect(out).not.toContain("synthetic-same-line-auth-tail");
      expect(out).toContain("ready_same_line_close");
    }

    // 6. Closed PEM block followed by a split second PEM opener on the same discarded line
    {
      const buf = createTunnelDiagnosticBuffer(4000);
      buf.append(".".repeat(4001));
      buf.append(" -----BEGIN PRIVATE KEY----- synthetic-first -----END PRIVATE KEY----- -----BEGIN ");
      buf.append("OPENSSH PRIVATE KEY-----\nsynthetic-second-key\n-----END OPENSSH ");
      buf.append("PRIVATE KEY-----\nready_second_pem");
      const out = buf.toRedactedString();
      expect(out).not.toContain("synthetic-first");
      expect(out).not.toContain("synthetic-second-key");
      expect(out).toContain("ready_second_pem");
    }

    // 7. Unterminated PEM block opened inside discard-line fails closed at EOF
    {
      const buf = createTunnelDiagnosticBuffer(4000);
      buf.append(".".repeat(4001));
      buf.append(" -----BEGIN PRIVATE KEY-----\n");
      buf.append("synthetic-unterminated-pem-body");
      const out = buf.toRedactedString();
      expect(out).not.toContain("synthetic-unterminated-pem-body");
      expect(out).toBe("[REDACTED:TRUNCATED_OUTPUT]");
    }

    // 8. PGP private key block and 4-dash SSH2 encrypted private key block with split openers/closers in discard-line
    {
      const buf = createTunnelDiagnosticBuffer(4000);
      buf.append(".".repeat(4001));
      buf.append(" -----BEGIN PGP ");
      buf.append("PRIVATE KEY BLOCK-----\n");
      buf.append("synthetic-pgp-secret-body\n-----END PGP ");
      buf.append("PRIVATE KEY BLOCK-----\nready_pgp");
      const out = buf.toRedactedString();
      expect(out).not.toContain("synthetic-pgp-secret-body");
      expect(out).toContain("ready_pgp");
    }

    {
      const buf = createTunnelDiagnosticBuffer(4000);
      buf.append(".".repeat(4001));
      buf.append(" ---- BEGIN SSH2 ENCRYPTED ");
      buf.append("PRIVATE KEY ----\n");
      buf.append("synthetic-ssh2-secret-body\n---- END SSH2 ENCRYPTED ");
      buf.append("PRIVATE KEY ----\nready_ssh2");
      const out = buf.toRedactedString();
      expect(out).not.toContain("synthetic-ssh2-secret-body");
      expect(out).toContain("ready_ssh2");
    }

    // 9. Unclosed JSON secret string opened inside discard-line (including split key, escape at chunk boundary, and same-line close)
    {
      const buf = createTunnelDiagnosticBuffer(4000);
      buf.append(".".repeat(4001));
      buf.append(' {"Authoriz');
      buf.append('ation": "synthetic-json-line1\n');
      buf.append('synthetic-json-line2"}\nready_json');
      const out = buf.toRedactedString();
      expect(out).not.toContain("synthetic-json-line1");
      expect(out).not.toContain("synthetic-json-line2");
      expect(out).toContain("ready_json");
    }

    {
      const buf = createTunnelDiagnosticBuffer(4000);
      buf.append(".".repeat(4001));
      buf.append(' {"password": "synthetic-esc\\');
      buf.append('"synthetic-after-escaped-quote\nsynthetic-esc-line2"}\nready_json_esc');
      const out = buf.toRedactedString();
      expect(out).not.toContain("synthetic-esc");
      expect(out).not.toContain("synthetic-after-escaped-quote");
      expect(out).not.toContain("synthetic-esc-line2");
      expect(out).toContain("ready_json_esc");
    }

    {
      const buf = createTunnelDiagnosticBuffer(4000);
      buf.append(`Authorization: ${"a".repeat(4001)}`);
      buf.append(' {"password": "synthetic-inline-json');
      buf.append('"} synthetic-same-line-after-json\nready_json_same_line');
      const out = buf.toRedactedString();
      expect(out).not.toContain("synthetic-inline-json");
      expect(out).not.toContain("synthetic-same-line-after-json");
      expect(out).toContain("ready_json_same_line");
    }

    {
      const buf = createTunnelDiagnosticBuffer(4000);
      buf.append(".".repeat(4001));
      buf.append(' {"password":\n');
      buf.append('  "synthetic-nextline-json-1\nsynthetic-nextline-json-2"}\nready_json_nextline');
      const out = buf.toRedactedString();
      expect(out).not.toContain("synthetic-nextline-json-1");
      expect(out).not.toContain("synthetic-nextline-json-2");
      expect(out).toContain("ready_json_nextline");
    }

    // 10. CLI -u/--user split openers, shell line continuation inside value, and JSON array argv in discard-line
    {
      const buf = createTunnelDiagnosticBuffer(4000);
      buf.append(".".repeat(4001));
      buf.append(" curl --us");
      buf.append('er "synthetic-cli-1\n');
      buf.append('synthetic-cli-2"\nready_cli_split');
      const out = buf.toRedactedString();
      expect(out).not.toContain("synthetic-cli-1");
      expect(out).not.toContain("synthetic-cli-2");
      expect(out).toContain("ready_cli_split");
    }

    {
      const buf = createTunnelDiagnosticBuffer(4000);
      buf.append(".".repeat(4001));
      buf.append(" curl -u demo:\\\n");
      buf.append("synthetic-cli-cont-secret\nready_cli_cont");
      const out = buf.toRedactedString();
      expect(out).not.toContain("synthetic-cli-cont-secret");
      expect(out).toContain("ready_cli_cont");
    }

    {
      const buf = createTunnelDiagnosticBuffer(4000);
      buf.append(`["${".".repeat(4001)}`);
      buf.append('", "--user", "synthetic-arr-1\n');
      buf.append('synthetic-arr-2"]\nready_cli_arr');
      const out = buf.toRedactedString();
      expect(out).not.toContain("synthetic-arr-1");
      expect(out).not.toContain("synthetic-arr-2");
      expect(out).toContain("ready_cli_arr");
    }

    // 11. YAML indented secret header at end of discarded line (and non-indented next line preserved)
    {
      const buf = createTunnelDiagnosticBuffer(4000);
      buf.append(".".repeat(4001));
      buf.append(" password:\n");
      buf.append("  synthetic-yaml-secret\nready_yaml");
      const out = buf.toRedactedString();
      expect(out).not.toContain("synthetic-yaml-secret");
      expect(out).toContain("ready_yaml");
    }

    {
      const buf = createTunnelDiagnosticBuffer(4000);
      buf.append(".".repeat(4001));
      buf.append(" password:\n");
      buf.append("normal_key: ready_yaml_unindented");
      const out = buf.toRedactedString();
      expect(out).toContain("normal_key: ready_yaml_unindented");
    }

    // 12. Unquoted Authorization header on line 1 cannot erase a PEM opener and expose line 2+
    {
      const raw =
        "Authorization: synthetic-auth -----BEGIN PRIVATE KEY-----\nsynthetic-pem-under-auth\n-----END PRIVATE KEY-----\nready_auth_pem";
      const stateless = redactTunnelDiagnosticOutput(raw);
      expect(stateless).not.toContain("synthetic-auth");
      expect(stateless).not.toContain("synthetic-pem-under-auth");
      expect(stateless).toContain("ready_auth_pem");

      const buf = createTunnelDiagnosticBuffer(4000);
      buf.append(`${"ok\n".repeat(1350)}Authorization: synthetic-auth -----BEGIN PRIVATE KEY-----\n`);
      buf.append("synthetic-pem-under-auth-stream\n-----END PRIVATE KEY-----\nready_auth_pem_stream");
      const streamed = buf.toRedactedString();
      expect(streamed).not.toContain("synthetic-auth");
      expect(streamed).not.toContain("synthetic-pem-under-auth-stream");
      expect(streamed).toContain("ready_auth_pem_stream");
    }

    // 13. Bounded-memory / linear-time streaming inside discard-line with large chunked PEM block
    {
      const buf = createTunnelDiagnosticBuffer(4000);
      buf.append(".".repeat(4001));
      for (let i = 0; i < 200; i += 1) {
        buf.append("x".repeat(500));
      }
      buf.append(" -----BEGIN PRIVATE KEY-----\n");
      for (let i = 0; i < 200; i += 1) {
        buf.append(`synthetic-bulk-line-${i}\n`);
      }
      buf.append("-----END PRIVATE KEY-----\nready_bulk");
      const out = buf.toRedactedString();
      expect(out).not.toContain("synthetic-bulk-line-");
      expect(out).toContain("ready_bulk");
      expect(out.length).toBeLessThanOrEqual(4000);
    }
  });

  test("Astra PR #21 YAML password and block-scalar headers survive buffer compaction and discard-line transitions", () => {
    // Case 1a: Exact Astra reproduction — `  password:` + 4000 spaces triggers discard-line before `\n`,
    // then next indented line carries the secret (single-chunk, two-chunk, and small-chunk streaming).
    {
      const payload = `  password:${" ".repeat(4000)}\n    SyntheticYamlSecret_Case1\n  safe_sibling: ok\n`;

      const single = createTunnelDiagnosticBuffer(4000);
      single.append(payload);
      const singleOut = single.toRedactedString();
      expect(singleOut).not.toContain("SyntheticYamlSecret_Case1");
      expect(singleOut).toContain("safe_sibling: ok");

      const twoChunk = createTunnelDiagnosticBuffer(4000);
      twoChunk.append(`  password:${" ".repeat(4000)}`);
      twoChunk.append("\n    SyntheticYamlSecret_Case1\n  safe_sibling: ok\n");
      const twoChunkOut = twoChunk.toRedactedString();
      expect(twoChunkOut).not.toContain("SyntheticYamlSecret_Case1");
      expect(twoChunkOut).toContain("safe_sibling: ok");

      const noTrailingSafe = createTunnelDiagnosticBuffer(4000);
      noTrailingSafe.append(`  password:${" ".repeat(4000)}`);
      noTrailingSafe.append("\n    SyntheticYamlSecret_Case1\n");
      const noTrailingOut = noTrailingSafe.toRedactedString();
      expect(noTrailingOut).not.toContain("SyntheticYamlSecret_Case1");
      expect(noTrailingOut).toBe("[REDACTED:TRUNCATED_OUTPUT]");

      const chunked = createTunnelDiagnosticBuffer(4000);
      for (let i = 0; i < payload.length; i += 17) {
        chunked.append(payload.slice(i, i + 17));
      }
      const chunkedOut = chunked.toRedactedString();
      expect(chunkedOut).not.toContain("SyntheticYamlSecret_Case1");
      expect(chunkedOut).toContain("safe_sibling: ok");
    }

    // Case 2a: Full buffer ending with `  password: |` compacted before `\n`, followed by indented secret lines.
    {
      const buf = createTunnelDiagnosticBuffer(4000);
      buf.append(`${"a".repeat(3995)}\n  password: |`);
      buf.append("\n    SyntheticYamlSecret_Case2\n    SyntheticYamlSecret_Case2_Line2\n  safe_sibling: ok\n");
      const out = buf.toRedactedString();
      expect(out).not.toContain("SyntheticYamlSecret_Case2");
      expect(out).not.toContain("SyntheticYamlSecret_Case2_Line2");
      expect(out).toContain("safe_sibling: ok");
    }

    // Case 2b: Full buffer ending with `  password: |\n` (newline included at compaction boundary).
    {
      const buf = createTunnelDiagnosticBuffer(4000);
      buf.append(`${"a".repeat(3990)}\n  password: |\n`);
      buf.append("    SyntheticYamlSecret_Case2\n    SyntheticYamlSecret_Case2_Line2\n  safe_sibling: ok\n");
      const out = buf.toRedactedString();
      expect(out).not.toContain("SyntheticYamlSecret_Case2");
      expect(out).not.toContain("SyntheticYamlSecret_Case2_Line2");
      expect(out).toContain("safe_sibling: ok");
    }

    // Case 2c: Oversized single line ending with `  password: |` (no prior newline) compacted before `\n`.
    {
      const buf = createTunnelDiagnosticBuffer(4000);
      buf.append(`${".".repeat(3995)}  password: |`);
      buf.append("\n    SyntheticYamlSecret_Case2\nready_case2c\n");
      const out = buf.toRedactedString();
      expect(out).not.toContain("SyntheticYamlSecret_Case2");
      expect(out).toContain("ready_case2c");
    }

    // Case 2d: `  password: |` + 4000 trailing spaces (or long `# comment`) compacted before `\n`.
    {
      const bufSpaces = createTunnelDiagnosticBuffer(4000);
      bufSpaces.append(`  password: |${" ".repeat(4000)}`);
      bufSpaces.append("\n    SyntheticYamlSecret_Case2\n  safe_sibling: ok\n");
      const outSpaces = bufSpaces.toRedactedString();
      expect(outSpaces).not.toContain("SyntheticYamlSecret_Case2");
      expect(outSpaces).toContain("safe_sibling: ok");

      const bufComment = createTunnelDiagnosticBuffer(4000);
      bufComment.append(`  password: |2 # ${"c".repeat(4000)}`);
      bufComment.append("\n    SyntheticYamlSecret_Case2\n  safe_sibling: ok\n");
      const outComment = bufComment.toRedactedString();
      expect(outComment).not.toContain("SyntheticYamlSecret_Case2");
      expect(outComment).toContain("safe_sibling: ok");
    }

    // Case 2e: Chunk-split `>-`, `|-`, `|+`, and `>2` block-scalar variants with blank lines inside the block.
    for (const [lead, tail] of [
      ["  password: >", "-"],
      ["  password: |", "-"],
      ["  password: |", "+"],
      ["  password: >", "2"],
      [`  password:${" ".repeat(4000)}|`, "-"],
    ] as const) {
      const buf = createTunnelDiagnosticBuffer(4000);
      buf.append(`${"ok\n".repeat(1335)}${lead}`);
      buf.append(`${tail}\n\n    SyntheticYamlSecret_Case2\n    user: SyntheticYamlSecret_NestedColon\n  safe_after_block: ready\n`);
      const out = buf.toRedactedString();
      expect(out).not.toContain("SyntheticYamlSecret_Case2");
      expect(out).not.toContain("SyntheticYamlSecret_NestedColon");
      expect(out).toContain("safe_after_block: ready");
    }

    // Case 2f: Mid-block-scalar compaction (secret body exceeds 4000 chars) and chained block scalar at EOF before `\n`.
    {
      const buf = createTunnelDiagnosticBuffer(4000);
      buf.append(`  first_secret: |\n${"    synthetic_body_line\n".repeat(250)}  password: |`);
      buf.append("\n    SyntheticYamlSecret_Case2\n  safe_after_chain: ready\n");
      const out = buf.toRedactedString();
      expect(out).not.toContain("synthetic_body_line");
      expect(out).not.toContain("SyntheticYamlSecret_Case2");
      expect(out).toContain("safe_after_chain: ready");
    }

    // Case 2g: Auth header names (`authorization: |`, `cookie: >-`) and stacked empty secret keys never expose block bodies.
    {
      const stateless = redactTunnelDiagnosticOutput(
        "  other_secret:\n  authorization: |\n    SyntheticAuthBlockSecret\n  safe_after_header: ready\n",
      );
      expect(stateless).not.toContain("SyntheticAuthBlockSecret");
      expect(stateless).toContain("safe_after_header: ready");
    }
  });

  test("Astra PR #21 YAML comments and >64 blank lines preserve yaml-secret state across discard-line and compaction", () => {
    // Finding 1: Unindented/same-indent YAML comment before indented password value must NOT terminate yaml-secret.
    {
      const buf = createTunnelDiagnosticBuffer(4000);
      buf.append(`  password:${" ".repeat(4000)}`);
      buf.append("\n# comment\n    DummyValue\n  sibling: ok\n");
      const out = buf.toRedactedString();
      expect(out).not.toContain("DummyValue");
      expect(out).toContain("sibling: ok");

      // Chunk split inside a long comment line after discard-line -> yaml-secret transition.
      const splitComment = createTunnelDiagnosticBuffer(4000);
      splitComment.append(`  password:${" ".repeat(4000)}`);
      splitComment.append(`\n# ${"c".repeat(4500)}`);
      splitComment.append("\n  # second comment at baseIndent\n    DummyValue\n  sibling: ok\n");
      const splitOut = splitComment.toRedactedString();
      expect(splitOut).not.toContain("DummyValue");
      expect(splitOut).toContain("sibling: ok");

      // Stateless block-scalar redactor also treats comment-only lines at <= baseIndent as non-terminating.
      const statelessBlock = redactTunnelDiagnosticOutput(
        "  password: |\n# comment\n    DummyValue\n  sibling: ok\n",
      );
      expect(statelessBlock).not.toContain("DummyValue");
      expect(statelessBlock).toContain("sibling: ok");

      // Compaction right after `# comment\n` following a YAML secret header preserves yaml-secret state.
      const afterCommentCompaction = createTunnelDiagnosticBuffer(4000);
      afterCommentCompaction.append(`${"a".repeat(3995)}\n  password: |\n# comment\n`);
      afterCommentCompaction.append("    DummyValue\n  sibling: ok\n");
      const afterCommentOut = afterCommentCompaction.toRedactedString();
      expect(afterCommentOut).not.toContain("DummyValue");
      expect(afterCommentOut).toContain("sibling: ok");
    }

    // Finding 2: >64 blank lines (and mixed blank/comment lines) after a YAML secret header must preserve state across compaction.
    {
      const buf = createTunnelDiagnosticBuffer(4000);
      buf.append(`${"a".repeat(3995)}\n  password: |\n${"\n".repeat(70)}`);
      buf.append("    DummyValue\n  sibling: ok\n");
      const out = buf.toRedactedString();
      expect(out).not.toContain("DummyValue");
      expect(out).toContain("sibling: ok");

      // Combined: >64 blank lines + unindented comment before value + streaming chunk splits.
      const combinedPayload = `${"a".repeat(3995)}\n  password: |\n${"\n".repeat(70)}# comment\n    DummyValue\n  sibling: ok\n`;
      const chunked = createTunnelDiagnosticBuffer(4000);
      for (let i = 0; i < combinedPayload.length; i += 17) {
        chunked.append(combinedPayload.slice(i, i + 17));
      }
      const chunkedOut = chunked.toRedactedString();
      expect(chunkedOut).not.toContain("DummyValue");
      expect(chunkedOut).toContain("sibling: ok");

      // >64 blank lines following an already-redacted first body line keep the block open for subsequent body lines.
      const midBlockBlanks = createTunnelDiagnosticBuffer(4000);
      midBlockBlanks.append(`${"a".repeat(3950)}\n  password: |\n    DummyPart1\n${"\n".repeat(70)}`);
      midBlockBlanks.append("    DummyPart2\n  sibling: ok\n");
      const midBlockOut = midBlockBlanks.toRedactedString();
      expect(midBlockOut).not.toContain("DummyPart1");
      expect(midBlockOut).not.toContain("DummyPart2");
      expect(midBlockOut).toContain("sibling: ok");

      // Exceeding the entire buffer with blank lines after `  password: |\n` still preserves block-scalar state.
      const allBlanks = createTunnelDiagnosticBuffer(4000);
      allBlanks.append(`  password: |\n${"\n".repeat(4005)}`);
      allBlanks.append("    DummyValue\n  sibling: ok\n");
      const allBlanksOut = allBlanks.toRedactedString();
      expect(allBlanksOut).not.toContain("DummyValue");
      expect(allBlanksOut).toContain("sibling: ok");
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
