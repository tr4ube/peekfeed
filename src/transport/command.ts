import { spawn, type ChildProcess } from "node:child_process";
import type { StreamTransportAdapter, TransportHandle } from "./types.ts";

const GENERIC_HTTPS_URL_RE =
  /https:\/\/[a-z0-9.-]+\.[a-z]{2,}(?::\d{1,5})?(?:\/[^\s"'`<>\{\}|?\x00-\x1f\x7f]*)?(?:\?[^\s"'`<>\{\}|\x00-\x1f\x7f]+)?/i;
const SAFE_STREAM_ID_RE = /^[A-Za-z0-9._-]+$/;
const MAX_LOG_CHARS = 4000;
/**
 * Characters that cleanly delimit the end of a URL match in CLI output:
 * hard token boundaries (whitespace/newline, quotes/backtick, angle/curly brackets, pipe,
 * ANSI ESC or control chars), or trailing sentence/closing-bracket punctuation
 * (`.`, `!`, `?`, `:`, `,`, `;`, `)`, `]`) followed by one of those hard boundaries.
 */
const URL_DELIMITER_RE =
  /^(?:[\s"'`<>\{\}|\x00-\x1f\x7f]|[.!?:,;)\]]+(?=[\s"'`<>\{\}|\x00-\x1f\x7f]))/;
const TRAILING_SOFT_PUNCT_RE = /^[.!?:,;)\]]+$/;

/**
 * Strips trailing sentence/framing punctuation that may be consumed by URL patterns
 * (e.g. a trailing period in "Visit https://example.test/live." or unmatched closing
 * brackets/quotes from a custom urlPattern) without removing balanced brackets or
 * interior dots like "/live.html".
 */
function trimTrailingUrlPunctuation(raw: string): string {
  let trimmed = raw;
  for (;;) {
    const prev = trimmed;
    trimmed = trimmed.replace(/["'`<>|,;.!?:]+$/, "");
    for (const [open, close] of [
      ["(", ")"],
      ["[", "]"],
      ["{", "}"],
    ] as const) {
      while (trimmed.endsWith(close)) {
        let balance = 0;
        for (const ch of trimmed) {
          if (ch === open) balance += 1;
          else if (ch === close) balance -= 1;
        }
        if (balance < 0) {
          trimmed = trimmed.slice(0, -1);
        } else {
          break;
        }
      }
    }
    if (trimmed === prev) break;
  }
  return trimmed;
}

function isValidCandidateUrl(candidate: string): boolean {
  try {
    const parsed = new URL(candidate);
    if (parsed.protocol !== "https:" && parsed.protocol !== "http:") {
      return false;
    }
    if (!parsed.hostname) {
      return false;
    }
    if (parsed.port !== "") {
      const portNum = Number(parsed.port);
      if (!Number.isInteger(portNum) || portNum < 1 || portNum > 65535) {
        return false;
      }
    }
    return true;
  } catch {
    return false;
  }
}

function assertValidLocalPort(port: number): void {
  if (!Number.isInteger(port) || port < 1 || port > 65535) {
    throw new Error(`Invalid localPort ${String(port)}: must be an integer between 1 and 65535.`);
  }
}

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
  /**
   * When set, `start()` refuses any `localPort` other than this one. Pin it to the guest-only
   * (L2) listener port so the never-tunneled host-control listener (L1) can't be exposed.
   */
  expectedLocalPort?: number;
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
}

/** Tears down the tunnel process tree. Rejects if teardown could not be confirmed. */
export async function terminate(
  child: ChildProcess,
  groupKnownGone: () => boolean,
  opts: TerminateOptions = {},
): Promise<void> {
  const isWindows = opts.isWindows ?? IS_WINDOWS;
  const taskkill = opts.taskkill ?? ((p: number) => runTaskkill(p));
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
          await waitForExit(child, TERM_GRACE_MS);
          if (child.exitCode === null && !child.signalCode) {
            throw new Error("Failed to terminate tunnel process: leader did not exit");
          }
        } else if (res.code !== TASKKILL_NOT_FOUND) {
          // Leader already exited; "not found" (128) means the tree is gone, anything else is real.
          throw new Error(
            `Failed to terminate tunnel process tree (taskkill ${res.error ? `error: ${res.error.message}` : `exit code ${res.code}`})`,
          );
        }
      }
    } else if (pid !== undefined) {
      // Spawned detached: pid is the owned pgid, so signal the whole group even if the
      // shell leader already exited (descendants may outlive it). The only skip is when the
      // group was observed fully gone at leader exit, which avoids signalling a recycled pgid.
      if (!groupKnownGone()) {
        signalGroup(pid, "SIGTERM");
        if (!(await waitForGroupGone(pid, TERM_GRACE_MS))) {
          signalGroup(pid, "SIGKILL");
          if (!(await waitForGroupGone(pid, KILL_WAIT_MS))) {
            throw new Error("Failed to terminate tunnel process group");
          }
        }
      }
    } else if (!leaderGoneAtStart) {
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
  } finally {
    destroyStdio(child);
  }
}

const stopping = new WeakMap<ChildProcess, Promise<void>>();

/** Idempotent teardown; every caller gets the exact same promise (rejects if teardown fails). */
function stopProcess(child: ChildProcess, groupKnownGone: () => boolean): Promise<void> {
  let p = stopping.get(child);
  if (!p) {
    p = terminate(child, groupKnownGone);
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

  async start(params: {
    localPort: number;
    streamId: string;
    expectedLocalPort?: number;
  }): Promise<TransportHandle> {
    assertValidLocalPort(params.localPort);
    const expectedPort = this.options.expectedLocalPort ?? params.expectedLocalPort;
    if (expectedPort !== undefined && params.localPort !== expectedPort) {
      throw new Error(
        `Refusing to tunnel port ${params.localPort}: only the guest-only listener port ${expectedPort} may be exposed.`,
      );
    }
    if (
      this.options.commandTemplate.includes("{streamId}") &&
      !SAFE_STREAM_ID_RE.test(params.streamId)
    ) {
      throw new Error(
        `Invalid streamId for command template substitution: must match ${SAFE_STREAM_ID_RE.source}.`,
      );
    }

    const command = this.options.commandTemplate
      .replaceAll("{port}", String(params.localPort))
      .replaceAll("{streamId}", params.streamId);
    const rawPattern = this.options.urlPattern ?? GENERIC_HTTPS_URL_RE;
    const baseFlags = rawPattern.flags.replace(/[gy]/g, "");
    const searchPattern = new RegExp(rawPattern.source, `${baseFlags}g`);
    const timeoutMs = this.options.startupTimeoutMs ?? 20_000;
    const spawnFn = this.options.spawnImpl ?? spawn;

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
    child.once("exit", () => {
      if (!IS_WINDOWS && child.pid !== undefined && !signalGroup(child.pid, 0)) groupGone = true;
    });

    const publicUrl = await new Promise<string>((resolveUrl, rejectUrl) => {
      let settled = false;
      let logs = "";
      const streamCleanups: Array<() => void> = [];
      const pendingReaders: Array<() => string | undefined> = [];

      const detachListeners = () => {
        for (const cleanup of streamCleanups) {
          cleanup();
        }
        child.off("error", onError);
        child.off("exit", onExit);
      };

      const finish = (err: Error | null, url?: string) => {
        if (settled) return;
        settled = true;
        clearTimeout(timer);
        detachListeners();
        if (err) {
          // Finish teardown BEFORE rejecting so callers never observe failure while the tunnel lives.
          void stopProcess(child, groupKnownGone).then(
            () => rejectUrl(err),
            (teardownErr) => rejectUrl(new Error(`${err.message}\n${(teardownErr as Error).message}`)),
          );
        } else {
          child.stdout?.resume();
          child.stderr?.resume();
          resolveUrl(url!);
        }
      };

      const attachStream = (stream: NodeJS.ReadableStream | null | undefined) => {
        if (!stream) return;
        let streamLogs = "";
        let pendingUrl: string | undefined;

        const onData = (chunk: Buffer | string) => {
          if (settled) return;
          const text = typeof chunk === "string" ? chunk : chunk.toString("utf8");
          logs = (logs + text).slice(-MAX_LOG_CHARS);
          // Search the retained tail plus the full incoming chunk before truncating so a
          // complete URL followed by >MAX_LOG_CHARS of diagnostics in one chunk is not lost.
          const searchText = streamLogs + text;
          streamLogs = searchText.slice(-MAX_LOG_CHARS);

          searchPattern.lastIndex = 0;
          let endOfStreamCandidate: string | undefined;
          for (const m of searchText.matchAll(searchPattern)) {
            if (!m[0] || m.index === undefined) continue;
            const trimmed = trimTrailingUrlPunctuation(m[0]);
            const candidate = trimmed.replace(/\/+$/, "");
            if (!isValidCandidateUrl(candidate)) continue;
            const matchEnd = m.index + trimmed.length;
            const trailing = searchText.slice(matchEnd);
            if (URL_DELIMITER_RE.test(trailing)) {
              finish(null, candidate);
              return;
            }
            if (matchEnd === searchText.length || TRAILING_SOFT_PUNCT_RE.test(trailing)) {
              endOfStreamCandidate = candidate;
            }
          }
          pendingUrl = endOfStreamCandidate;
        };

        const onStreamEnd = () => {
          if (settled) return;
          if (pendingUrl) {
            finish(null, pendingUrl);
          }
        };

        pendingReaders.push(() => pendingUrl);
        stream.on("data", onData);
        stream.once("end", onStreamEnd);
        stream.once("close", onStreamEnd);

        streamCleanups.push(() => {
          stream.off("data", onData);
          stream.off("end", onStreamEnd);
          stream.off("close", onStreamEnd);
        });
      };

      const onError = (err: Error) => {
        finish(err);
      };

      const onExit = (code: number | null) => {
        if (code === 0 && pendingReaders.some((read) => read() !== undefined)) {
          return;
        }
        finish(new Error(`Tunnel command exited early (code=${code ?? "null"}). Output:\n${logs}`));
      };

      const timer = setTimeout(() => {
        finish(new Error(`Timed out after ${timeoutMs}ms waiting for tunnel URL. Output:\n${logs}`));
      }, timeoutMs);

      attachStream(child.stdout);
      attachStream(child.stderr);
      child.once("error", onError);
      child.once("exit", onExit);
    });

    let closePromise: Promise<void> | undefined;
    return {
      mode: "local_tunnel",
      publicUrl,
      // Not `async`: every caller must receive the exact same promise.
      close: () => (closePromise ??= stopProcess(child, groupKnownGone)),
    };
  }
}
