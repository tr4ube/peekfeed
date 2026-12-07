import { spawn, type ChildProcess } from "node:child_process";
import {
  TunnelTerminationError,
  type StreamTransportAdapter,
  type TransportHandle,
} from "./types.ts";

export { TunnelTerminationError };

const GENERIC_HTTPS_URL_RE = /https:\/\/[a-z0-9.-]+\.[a-z]{2,}(?:\/[^\s"'<>]*)?/i;

export interface CommandTunnelOptions {
  /**
   * Shell command template containing `{port}`, e.g.:
   * `ngrok http {port}` or `ssh -R 80:127.0.0.1:{port} nokey@localhost.run`
   */
  commandTemplate: string;
  /** Optional custom regex to extract the public HTTPS URL from stdout/stderr. */
  urlPattern?: RegExp;
  /** Timeout in ms waiting for public URL. Defaults to 20000ms. */
  startupTimeoutMs?: number;
  spawnImpl?: typeof spawn;
  /** @internal Optional custom `process.kill` implementation (for deterministic unit tests). */
  processKillImpl?: typeof process.kill;
  /** Optional SIGTERM grace window (ms) before escalating to SIGKILL during teardown. */
  termGraceMs?: number;
  /** Optional post-SIGKILL wait window (ms) before failing teardown. */
  killWaitMs?: number;
}

const IS_WINDOWS = process.platform === "win32";
const TERM_GRACE_MS = 2000;
const KILL_WAIT_MS = 1000;
const POLL_MS = 25;

const sleep = (ms: number) => new Promise<void>((r) => setTimeout(r, ms));

function isErrnoCode(err: unknown, code: string): boolean {
  return (err as NodeJS.ErrnoException | null | undefined)?.code === code;
}

/** Probe whether the POSIX process group led by `pid` still has at least one member. */
function isGroupAlive(pid: number, killProcess: typeof process.kill = process.kill): boolean {
  try {
    killProcess(-pid, 0);
    return true;
  } catch (err) {
    return !isErrnoCode(err, "ESRCH");
  }
}

/** Signal the whole POSIX process group led by `pid`. Returns `esrch` when already gone or `error` on failure (e.g. EPERM). */
function sendGroupSignal(
  pid: number,
  signal: NodeJS.Signals,
  killProcess: typeof process.kill = process.kill,
): { esrch: boolean; error?: unknown } {
  try {
    killProcess(-pid, signal);
    return { esrch: false };
  } catch (err) {
    if (isErrnoCode(err, "ESRCH")) {
      return { esrch: true };
    }
    return { esrch: false, error: err };
  }
}

async function waitForGroupGone(
  pid: number,
  timeoutMs: number,
  killProcess: typeof process.kill = process.kill,
): Promise<boolean> {
  const deadline = Date.now() + timeoutMs;
  while (isGroupAlive(pid, killProcess)) {
    if (Date.now() >= deadline) return false;
    await sleep(POLL_MS);
  }
  return true;
}

function waitForExit(child: ChildProcess, timeoutMs: number): Promise<void> {
  return new Promise((resolveDone) => {
    if (child.exitCode !== null || child.signalCode) {
      resolveDone();
      return;
    }
    const timer = setTimeout(resolveDone, timeoutMs);
    child.once("exit", () => {
      clearTimeout(timer);
      resolveDone();
    });
  });
}

/** taskkill exit code when the target PID does not exist (already gone). */
const TASKKILL_NOT_FOUND = 128;

export interface TaskkillResult {
  code: number | null;
  error?: Error;
}

/** Run `taskkill /PID <pid> /T /F`. Never throws; reports exit code or spawn error. */
export function runTaskkill(pid: number, spawnImpl: typeof spawn = spawn): Promise<TaskkillResult> {
  return new Promise((resolveDone) => {
    try {
      const killer = spawnImpl("taskkill", ["/PID", String(pid), "/T", "/F"], {
        stdio: "ignore",
        windowsHide: true,
      });
      killer.once("error", (error) => resolveDone({ code: null, error }));
      killer.once("exit", (code) => resolveDone({ code }));
    } catch (error) {
      resolveDone({ code: null, error: error instanceof Error ? error : new Error(String(error)) });
    }
  });
}

function destroyStdio(child: ChildProcess): void {
  for (const stream of [child.stdout, child.stderr, child.stdin]) {
    try {
      stream?.destroy();
    } catch {
      // ignore
    }
  }
}

export interface TerminateOptions {
  isWindows?: boolean;
  taskkill?: (pid: number) => Promise<TaskkillResult>;
  processKillImpl?: typeof process.kill;
  termGraceMs?: number;
  killWaitMs?: number;
  markGroupGone?: () => void;
}

/** Tears down the tunnel process tree. Rejects with TunnelTerminationError if teardown could not be confirmed. */
export async function terminate(
  child: ChildProcess,
  groupKnownGone: () => boolean,
  opts: TerminateOptions = {},
): Promise<void> {
  const isWindows = opts.isWindows ?? IS_WINDOWS;
  const taskkill = opts.taskkill ?? ((p: number) => runTaskkill(p));
  const killProcess = opts.processKillImpl ?? process.kill;
  const termGraceMs = opts.termGraceMs ?? TERM_GRACE_MS;
  const killWaitMs = opts.killWaitMs ?? KILL_WAIT_MS;
  const pid = child.pid;
  const leaderGoneAtStart = child.exitCode !== null || !!child.signalCode;

  try {
    if (isWindows) {
      // Always attempt the tree kill: the leader may have exited while descendants survive.
      const res = pid !== undefined ? await taskkill(pid) : { code: null as number | null };
      if (res.code !== 0) {
        // Re-read leader state: it may have exited while taskkill was running.
        const leaderGone = child.exitCode !== null || !!child.signalCode;
        if (!leaderGone) {
          // Tree kill failed with a live leader: fall back to killing it and wait for exit.
          try {
            child.kill();
          } catch {
            // ignore
          }
          await waitForExit(child, termGraceMs);
          if (child.exitCode === null && !child.signalCode) {
            throw new TunnelTerminationError(
              "Failed to terminate tunnel process: leader did not exit",
              res.error ? { cause: res.error } : undefined,
            );
          }
        } else if (res.code !== TASKKILL_NOT_FOUND) {
          // Leader already exited; "not found" (128) means the tree is gone, anything else is real.
          throw new TunnelTerminationError(
            `Failed to terminate tunnel process tree (taskkill ${res.error ? `error: ${res.error.message}` : `exit code ${res.code}`})`,
            res.error ? { cause: res.error } : undefined,
          );
        }
      }
    } else if (pid !== undefined) {
      // Spawned detached: pid is the owned pgid, so signal the whole group even if the
      // shell leader already exited (descendants may outlive it). The only skip is when the
      // group was observed fully gone at leader exit, which avoids signalling a recycled pgid.
      if (!groupKnownGone()) {
        const termRes = sendGroupSignal(pid, "SIGTERM", killProcess);
        if (termRes.esrch) {
          opts.markGroupGone?.();
        } else if (
          termRes.error ||
          !(await waitForGroupGone(pid, termGraceMs, killProcess))
        ) {
          const killRes = sendGroupSignal(pid, "SIGKILL", killProcess);
          if (killRes.esrch) {
            opts.markGroupGone?.();
          } else {
            const signalError = killRes.error ?? termRes.error;
            if (signalError) {
              throw new TunnelTerminationError(
                `Failed to terminate tunnel process group (pid=${pid}): ${
                  signalError instanceof Error ? signalError.message : String(signalError)
                }`,
                { cause: signalError },
              );
            }
            if (!(await waitForGroupGone(pid, killWaitMs, killProcess))) {
              throw new TunnelTerminationError(
                `Failed to terminate tunnel process group (pid=${pid}): process group survived SIGKILL`,
              );
            }
            opts.markGroupGone?.();
          }
        } else {
          opts.markGroupGone?.();
        }
      }
    } else if (!leaderGoneAtStart) {
      // No pid (e.g. injected spawn stub): fall back to signalling the child directly.
      const exited = waitForExit(child, termGraceMs);
      let signalError: unknown;
      try {
        child.kill("SIGTERM");
      } catch (err) {
        if (!isErrnoCode(err, "ESRCH")) {
          signalError = err;
        }
      }
      await exited;
      if (child.exitCode === null && !child.signalCode) {
        try {
          child.kill("SIGKILL");
        } catch (err) {
          if (!isErrnoCode(err, "ESRCH")) {
            signalError ??= err;
          }
        }
        await waitForExit(child, killWaitMs);
        if (child.exitCode === null && !child.signalCode) {
          throw new TunnelTerminationError(
            signalError
              ? `Failed to terminate tunnel process: ${signalError instanceof Error ? signalError.message : String(signalError)}`
              : "Failed to terminate tunnel process: child did not exit after SIGKILL",
            signalError ? { cause: signalError } : undefined,
          );
        }
      }
    }
  } finally {
    destroyStdio(child);
  }
}

const stopping = new WeakMap<ChildProcess, Promise<void>>();

/** Idempotent teardown; concurrent callers share the exact same promise, while rejections clear so retries can run. */
function stopProcess(
  child: ChildProcess,
  groupKnownGone: () => boolean,
  opts?: TerminateOptions,
): Promise<void> {
  let p = stopping.get(child);
  if (!p) {
    const promise = terminate(child, groupKnownGone, opts).catch((err) => {
      if (stopping.get(child) === promise) {
        stopping.delete(child);
      }
      throw err;
    });
    stopping.set(child, promise);
    p = promise;
  }
  return p;
}

/**
 * Generic pluggable command tunnel adapter so any CLI tunnel tool (ngrok, bore,
 * localhost.run, tailscale funnel, corporate tunnel) works without modifying peekfeed.
 */
export class CommandTunnelAdapter implements StreamTransportAdapter {
  readonly mode = "local_tunnel" as const;
  private readonly options: CommandTunnelOptions;

  constructor(options: CommandTunnelOptions) {
    if (!options.commandTemplate.trim()) {
      throw new Error("commandTemplate is required");
    }
    this.options = options;
  }

  async start(params: {
    localPort: number;
    streamId: string;
    signal?: AbortSignal;
  }): Promise<TransportHandle> {
    if (params.signal?.aborted) {
      throw new Error("Tunnel command startup aborted");
    }
    const command = this.options.commandTemplate
      .replaceAll("{port}", String(params.localPort))
      .replaceAll("{streamId}", params.streamId);
    const urlPattern = this.options.urlPattern ?? GENERIC_HTTPS_URL_RE;
    const timeoutMs = this.options.startupTimeoutMs ?? 20_000;
    const spawnFn = this.options.spawnImpl ?? spawn;
    const killProcess = this.options.processKillImpl ?? process.kill;

    const child = spawnFn(command, {
      shell: true,
      // POSIX: own process group so close()/failure can signal the shell AND its children.
      detached: !IS_WINDOWS,
      windowsHide: true,
      stdio: ["ignore", "pipe", "pipe"],
    });

    // POSIX: the group is owned from spawn time (pgid === child.pid). Record whether it was
    // already fully gone when the leader exited, so a much later close() never signals a
    // recycled pgid; otherwise close() keeps signalling the group until it is verified gone.
    let groupGone = false;
    const groupKnownGone = () => groupGone;
    const markGroupGone = () => {
      groupGone = true;
    };
    const terminateOpts: TerminateOptions = {
      processKillImpl: this.options.processKillImpl,
      termGraceMs: this.options.termGraceMs,
      killWaitMs: this.options.killWaitMs,
      markGroupGone,
    };
    if (
      !IS_WINDOWS &&
      (child.exitCode !== null || Boolean(child.signalCode)) &&
      child.pid !== undefined &&
      !isGroupAlive(child.pid, killProcess)
    ) {
      groupGone = true;
    }
    child.once("exit", () => {
      if (!IS_WINDOWS && child.pid !== undefined && !isGroupAlive(child.pid, killProcess)) {
        groupGone = true;
      }
    });

    const publicUrl = await new Promise<string>((resolveUrl, rejectUrl) => {
      let settled = false;
      let logs = "";

      const onAbort = () => {
        finish(new Error("Tunnel command startup aborted"));
      };

      const finish = (err: Error | null, url?: string) => {
        if (settled) return;
        settled = true;
        clearTimeout(timer);
        params.signal?.removeEventListener("abort", onAbort);
        child.stdout?.off("data", onData);
        child.stderr?.off("data", onData);
        if (err) {
          // Finish teardown BEFORE rejecting so callers never observe failure while the tunnel lives.
          void stopProcess(child, groupKnownGone, terminateOpts).then(
            () => rejectUrl(err),
            (teardownErr) =>
              rejectUrl(
                new TunnelTerminationError(
                  `${err.message}; ${teardownErr instanceof Error ? teardownErr.message : String(teardownErr)}`,
                  { cause: teardownErr },
                ),
              ),
          );
        } else if (params.signal?.aborted) {
          const abortErr = new Error("Tunnel command startup aborted");
          void stopProcess(child, groupKnownGone, terminateOpts).then(
            () => rejectUrl(abortErr),
            (teardownErr) =>
              rejectUrl(
                new TunnelTerminationError(
                  `${abortErr.message}; ${teardownErr instanceof Error ? teardownErr.message : String(teardownErr)}`,
                  { cause: teardownErr },
                ),
              ),
          );
        } else {
          resolveUrl(url!);
        }
      };

      const onData = (chunk: Buffer | string) => {
        const text = typeof chunk === "string" ? chunk : chunk.toString("utf8");
        logs = (logs + text).slice(-4000);
        const m = text.match(urlPattern) ?? logs.match(urlPattern);
        if (m?.[0]) {
          finish(null, m[0].replace(/\/+$/, ""));
        }
      };

      const timer = setTimeout(() => {
        finish(new Error(`Timed out after ${timeoutMs}ms waiting for tunnel URL. Output:\n${logs}`));
      }, timeoutMs);

      child.stdout?.on("data", onData);
      child.stderr?.on("data", onData);
      child.once("error", (err) => finish(err));
      child.once("exit", (code) => {
        finish(new Error(`Tunnel command exited early (code=${code ?? "null"}). Output:\n${logs}`));
      });

      if (params.signal) {
        if (params.signal.aborted) {
          onAbort();
        } else {
          params.signal.addEventListener("abort", onAbort, { once: true });
        }
      }
    });

    let closePromise: Promise<void> | undefined;
    return {
      mode: "local_tunnel",
      publicUrl,
      // Not `async`: concurrent callers share the exact same promise; rejections clear so retries can run.
      close: () => {
        if (closePromise) {
          return closePromise;
        }
        const promise = stopProcess(child, groupKnownGone, terminateOpts).catch((err) => {
          if (closePromise === promise) {
            closePromise = undefined;
          }
          throw err;
        });
        closePromise = promise;
        return promise;
      },
    };
  }
}
