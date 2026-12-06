import { spawn, type ChildProcess } from "node:child_process";
import type { StreamTransportAdapter, TransportHandle } from "./types.ts";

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
}

const IS_WINDOWS = process.platform === "win32";
const TERM_GRACE_MS = 2000;
const KILL_WAIT_MS = 1000;
const POLL_MS = 25;

const sleep = (ms: number) => new Promise<void>((r) => setTimeout(r, ms));

/** Signal the whole POSIX process group led by `pid`. Never throws (ESRCH = already gone). */
function signalGroup(pid: number, signal: NodeJS.Signals | 0): boolean {
  try {
    process.kill(-pid, signal);
    return true;
  } catch {
    return false;
  }
}

async function waitForGroupGone(pid: number, timeoutMs: number): Promise<boolean> {
  const deadline = Date.now() + timeoutMs;
  while (signalGroup(pid, 0)) {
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

function taskkillTree(pid: number): Promise<boolean> {
  return new Promise((resolveDone) => {
    try {
      const killer = spawn("taskkill", ["/PID", String(pid), "/T", "/F"], {
        stdio: "ignore",
        windowsHide: true,
      });
      killer.once("error", () => resolveDone(false));
      killer.once("exit", (code) => resolveDone(code === 0));
    } catch {
      resolveDone(false);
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

async function terminate(child: ChildProcess, sweepIfExited: boolean): Promise<void> {
  const pid = child.pid;
  const leaderGone = child.exitCode !== null || !!child.signalCode;

  if (IS_WINDOWS) {
    if (!leaderGone) {
      const ok = pid !== undefined && (await taskkillTree(pid));
      if (!ok) {
        try {
          child.kill();
        } catch {
          // ignore
        }
      }
      await waitForExit(child, TERM_GRACE_MS);
    }
  } else if (pid !== undefined) {
    // Spawned detached: pid is the process group leader, so signal the whole group.
    // If the leader already exited, only sweep stragglers right after a startup failure
    // (avoids signalling a recycled pgid on a much later close()).
    if (!leaderGone || sweepIfExited) {
      signalGroup(pid, "SIGTERM");
      if (!(await waitForGroupGone(pid, TERM_GRACE_MS))) {
        signalGroup(pid, "SIGKILL");
        await waitForGroupGone(pid, KILL_WAIT_MS);
      }
    }
  } else if (!leaderGone) {
    // No pid (e.g. injected spawn stub): fall back to signalling the child directly.
    const exited = waitForExit(child, TERM_GRACE_MS);
    try {
      child.kill("SIGTERM");
    } catch {
      // ignore
    }
    await exited;
    if (child.exitCode === null && !child.signalCode) {
      try {
        child.kill("SIGKILL");
      } catch {
        // ignore
      }
    }
  }
  destroyStdio(child);
}

const stopping = new WeakMap<ChildProcess, Promise<void>>();

/** Idempotent, never-throwing teardown of the tunnel subprocess and everything it spawned. */
function stopProcess(child: ChildProcess, sweepIfExited = false): Promise<void> {
  let p = stopping.get(child);
  if (!p) {
    p = terminate(child, sweepIfExited).catch(() => {});
    stopping.set(child, p);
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

  async start(params: { localPort: number; streamId: string }): Promise<TransportHandle> {
    const command = this.options.commandTemplate
      .replaceAll("{port}", String(params.localPort))
      .replaceAll("{streamId}", params.streamId);
    const urlPattern = this.options.urlPattern ?? GENERIC_HTTPS_URL_RE;
    const timeoutMs = this.options.startupTimeoutMs ?? 20_000;
    const spawnFn = this.options.spawnImpl ?? spawn;

    const child = spawnFn(command, {
      shell: true,
      // POSIX: own process group so close()/failure can signal the shell AND its children.
      detached: !IS_WINDOWS,
      stdio: ["ignore", "pipe", "pipe"],
    });

    const publicUrl = await new Promise<string>((resolveUrl, rejectUrl) => {
      let settled = false;
      let logs = "";

      const finish = (err: Error | null, url?: string) => {
        if (settled) return;
        settled = true;
        clearTimeout(timer);
        if (err) {
          void stopProcess(child, true);
          rejectUrl(err);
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
    });

    let closed = false;
    return {
      mode: "local_tunnel",
      publicUrl,
      close: async () => {
        if (closed) return;
        closed = true;
        await stopProcess(child);
      },
    };
  }
}
