import { spawn, type ChildProcess } from "node:child_process";
import { StringDecoder } from "node:string_decoder";
import { normalizeBaseUrl } from "../core/url.ts";
import type { StreamTransportAdapter, TransportHandle } from "./types.ts";

const GENERIC_HTTPS_URL_RE =
  /https:\/\/[a-z0-9.-]+\.[a-z]{2,}(?::\d{1,5})?(?:\/[^\s"'`<>\{\}|?\x00-\x1f\x7f]*)?(?:\?[^\s"'`<>\{\}|\x00-\x1f\x7f]+)?/i;
const SAFE_STREAM_ID_RE = /^[A-Za-z0-9._-]+$/;
const MAX_LOG_CHARS = 4000;
const MAX_URL_CANDIDATE_CHARS = 4096;
const MAX_STREAM_CARRY_CHARS = MAX_URL_CANDIDATE_CHARS + 256;
const TRAILING_ALWAYS_TRIM = new Set(['"', "'", "`", "<", ">", "|", ",", ";", ".", "!", "?", ":"]);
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
 * interior dots like "/live.html". Runs in linear O(n) time.
 */
export function trimTrailingUrlPunctuation(raw: string): string {
  let parenBalance = 0;
  let squareBalance = 0;
  let curlyBalance = 0;
  for (let i = 0; i < raw.length; i += 1) {
    const ch = raw.charCodeAt(i);
    if (ch === 40 /* ( */) parenBalance += 1;
    else if (ch === 41 /* ) */) parenBalance -= 1;
    else if (ch === 91 /* [ */) squareBalance += 1;
    else if (ch === 93 /* ] */) squareBalance -= 1;
    else if (ch === 123 /* { */) curlyBalance += 1;
    else if (ch === 125 /* } */) curlyBalance -= 1;
  }

  let end = raw.length;
  while (end > 0) {
    const ch = raw[end - 1]!;
    if (TRAILING_ALWAYS_TRIM.has(ch)) {
      end -= 1;
    } else if (ch === ")" && parenBalance < 0) {
      parenBalance += 1;
      end -= 1;
    } else if (ch === "]" && squareBalance < 0) {
      squareBalance += 1;
      end -= 1;
    } else if (ch === "}" && curlyBalance < 0) {
      curlyBalance += 1;
      end -= 1;
    } else {
      break;
    }
  }
  return end === raw.length ? raw : raw.slice(0, end);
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
  /** Optional teardown overrides for deterministic unit tests. */
  terminateOptions?: TerminateOptions;
}

const IS_WINDOWS = process.platform === "win32";
const TERM_GRACE_MS = 2000;
const KILL_WAIT_MS = 1000;
const POLL_MS = 25;

const sleep = (ms: number) => new Promise<void>((r) => setTimeout(r, ms));

function isErrnoWithCode(err: unknown, code: string): boolean {
  return typeof err === "object" && err !== null && (err as { code?: unknown }).code === code;
}

/**
 * Signal the whole POSIX process group led by `pid`.
 * Returns `false` ONLY when the kernel reports `ESRCH` (group absent);
 * rethrows `EPERM` and any other error so teardown never treats unkillable processes as gone.
 */
function signalGroup(
  pid: number,
  signal: NodeJS.Signals | 0,
  killFn: (pid: number, signal: NodeJS.Signals | 0) => void = process.kill,
): boolean {
  try {
    killFn(-pid, signal);
    return true;
  } catch (err) {
    if (isErrnoWithCode(err, "ESRCH")) {
      return false;
    }
    throw err;
  }
}

async function waitForGroupGone(
  pid: number,
  timeoutMs: number,
  killFn: (pid: number, signal: NodeJS.Signals | 0) => void = process.kill,
): Promise<boolean> {
  const deadline = Date.now() + timeoutMs;
  while (signalGroup(pid, 0, killFn)) {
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
  processKill?: (pid: number, signal: NodeJS.Signals | 0) => void;
  termGraceMs?: number;
  killWaitMs?: number;
}

/** Tears down the tunnel process tree. Rejects if teardown could not be confirmed. */
export async function terminate(
  child: ChildProcess,
  groupKnownGone: () => boolean,
  opts: TerminateOptions = {},
): Promise<void> {
  const isWindows = opts.isWindows ?? IS_WINDOWS;
  const taskkill = opts.taskkill ?? ((p: number) => runTaskkill(p));
  const processKill = opts.processKill ?? process.kill;
  const termGraceMs = opts.termGraceMs ?? TERM_GRACE_MS;
  const killWaitMs = opts.killWaitMs ?? KILL_WAIT_MS;
  const pid = child.pid;
  const leaderGoneAtStart = child.exitCode !== null || !!child.signalCode;

  try {
    if (isWindows) {
      if (pid === undefined) {
        if (!leaderGoneAtStart) {
          try {
            child.kill();
          } catch {
            // ignore
          }
          await waitForExit(child, termGraceMs);
          if (child.exitCode === null && !child.signalCode) {
            throw new Error("Failed to terminate tunnel process: leader did not exit");
          }
        }
      } else if (leaderGoneAtStart) {
        // Once the shell child has exited on Windows, its numeric PID can be reassigned to an
        // unrelated process, so calling taskkill /T /F against that PID is unsafe. Fail closed
        // without invoking taskkill because descendant termination cannot be confirmed.
        throw new Error(
          "Failed to confirm tunnel process tree termination: shell leader already exited on Windows, refusing to signal potentially reassigned PID via taskkill",
        );
      } else {
        // Leader is still alive and owns `pid`: attempt the tree kill.
        // Only taskkill exit code 0 confirms the entire process tree was terminated;
        // code 128 ("not found") only proves the shell PID is gone, not any spawned descendants.
        const res = await taskkill(pid);
        if (res.code !== 0) {
          const detail = res.error ? `error: ${res.error.message}` : `exit code ${res.code}`;
          // Re-read leader state: it may have exited while taskkill was running.
          const leaderGone = child.exitCode !== null || !!child.signalCode;
          if (!leaderGone) {
            // Best-effort fallback to stop the leader itself, but still reject because
            // leader-only termination cannot confirm descendants were terminated.
            try {
              child.kill();
            } catch {
              // ignore
            }
            await waitForExit(child, termGraceMs);
            if (child.exitCode === null && !child.signalCode) {
              throw new Error(
                `Failed to confirm tunnel process tree termination (taskkill ${detail}); fallback leader kill did not confirm exit`,
              );
            }
            throw new Error(
              `Failed to confirm tunnel process tree termination (taskkill ${detail}); fallback only killed leader so descendants may still be running`,
            );
          }
          throw new Error(
            `Failed to confirm tunnel process tree termination (taskkill ${detail})`,
          );
        }
      }
    } else if (pid !== undefined) {
      // Spawned detached: pid is the owned pgid, so signal the whole group even if the
      // shell leader already exited (descendants may outlive it). The only skip is when the
      // group was observed fully gone at leader exit, which avoids signalling a recycled pgid.
      if (!groupKnownGone()) {
        signalGroup(pid, "SIGTERM", processKill);
        if (!(await waitForGroupGone(pid, termGraceMs, processKill))) {
          signalGroup(pid, "SIGKILL", processKill);
          if (!(await waitForGroupGone(pid, killWaitMs, processKill))) {
            throw new Error("Failed to terminate tunnel process group");
          }
        }
      }
    } else if (!leaderGoneAtStart) {
      // No pid (e.g. injected spawn stub): fall back to signalling the child directly.
      const exited = waitForExit(child, termGraceMs);
      let termFailed: unknown;
      let termSignaled: boolean | undefined;
      try {
        termSignaled = child.kill("SIGTERM");
      } catch (err) {
        termFailed = err;
      }
      if (child.exitCode === null && !child.signalCode) {
        if (termFailed !== undefined || termSignaled === false) {
          const detail =
            termFailed instanceof Error
              ? termFailed.message
              : termFailed !== undefined
                ? String(termFailed)
                : "kill returned false";
          throw new Error(`Failed to send SIGTERM to tunnel process: ${detail}`);
        }
        await exited;
      }
      if (child.exitCode === null && !child.signalCode) {
        const killExited = waitForExit(child, killWaitMs);
        let killFailed: unknown;
        let killSignaled: boolean | undefined;
        try {
          killSignaled = child.kill("SIGKILL");
        } catch (err) {
          killFailed = err;
        }
        if (child.exitCode === null && !child.signalCode) {
          if (killFailed !== undefined || killSignaled === false) {
            const detail =
              killFailed instanceof Error
                ? killFailed.message
                : killFailed !== undefined
                  ? String(killFailed)
                  : "kill returned false";
            throw new Error(`Failed to send SIGKILL to tunnel process: ${detail}`);
          }
          await killExited;
        }
        if (child.exitCode === null && !child.signalCode) {
          throw new Error("Failed to confirm tunnel process termination after SIGKILL");
        }
      }
    }
  } finally {
    destroyStdio(child);
  }
}

const stopping = new WeakMap<ChildProcess, Promise<void>>();

/**
 * Idempotent teardown: concurrent callers receive the same in-flight promise,
 * and failed attempts are evicted so subsequent retries re-signal and re-attempt teardown.
 */
function stopProcess(
  child: ChildProcess,
  groupKnownGone: () => boolean,
  opts?: TerminateOptions,
): Promise<void> {
  const existing = stopping.get(child);
  if (existing) {
    return existing;
  }
  const wrapped = terminate(child, groupKnownGone, opts).catch((err) => {
    if (stopping.get(child) === wrapped) {
      stopping.delete(child);
    }
    throw err;
  });
  stopping.set(child, wrapped);
  return wrapped;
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
    const probeKill = this.options.terminateOptions?.processKill ?? process.kill;
    const isWin = this.options.terminateOptions?.isWindows ?? IS_WINDOWS;
    child.once("exit", () => {
      if (!isWin && child.pid !== undefined) {
        try {
          if (!signalGroup(child.pid, 0, probeKill)) groupGone = true;
        } catch {
          // EPERM or other probe error: do not mark groupGone so close() still attempts teardown and surfaces errors.
        }
      }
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
          void stopProcess(child, groupKnownGone, this.options.terminateOptions).then(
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
        const decoder = new StringDecoder("utf8");
        let streamLogs = "";
        let pendingUrl: string | undefined;

        const processText = (text: string) => {
          if (settled || text.length === 0) return;
          logs = (logs + text).slice(-MAX_LOG_CHARS);
          // Search the retained tail plus the full incoming chunk before truncating so a
          // complete URL followed by >MAX_STREAM_CARRY_CHARS of diagnostics in one chunk is not lost,
          // and retain enough carry-over context for a full MAX_URL_CANDIDATE_CHARS URL plus prefix.
          const searchText = streamLogs + text;
          streamLogs = searchText.slice(-MAX_STREAM_CARRY_CHARS);

          searchPattern.lastIndex = 0;
          let endOfStreamCandidate: string | undefined;
          for (const m of searchText.matchAll(searchPattern)) {
            if (!m[0] || m.index === undefined) continue;
            const oversized = m[0].length > MAX_URL_CANDIDATE_CHARS;
            const boundedRaw = oversized ? m[0].slice(0, MAX_URL_CANDIDATE_CHARS) : m[0];
            const trimmed = trimTrailingUrlPunctuation(boundedRaw);
            if (oversized && trimmed.length === MAX_URL_CANDIDATE_CHARS) continue;
            if (!isValidCandidateUrl(trimmed)) continue;
            const candidate = normalizeBaseUrl(trimmed);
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

        const onData = (chunk: Buffer | Uint8Array | string) => {
          if (settled) return;
          const text =
            typeof chunk === "string"
              ? chunk
              : decoder.write(Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk));
          processText(text);
        };

        const onStreamEnd = () => {
          if (settled) return;
          const flushed = decoder.end();
          if (flushed.length > 0) {
            processText(flushed);
            if (settled) return;
          }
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
      // Not `async`: concurrent callers receive the exact same promise; evict on rejection so retries re-signal.
      close: () => {
        if (closePromise) {
          return closePromise;
        }
        const attempt = stopProcess(child, groupKnownGone, this.options.terminateOptions).catch((err) => {
          if (closePromise === attempt) {
            closePromise = undefined;
          }
          throw err;
        });
        closePromise = attempt;
        return attempt;
      },
    };
  }
}
