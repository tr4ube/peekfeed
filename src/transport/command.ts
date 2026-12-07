import { spawn, type ChildProcess } from "node:child_process";
import { StringDecoder } from "node:string_decoder";
import { normalizeBaseUrl } from "../core/url.ts";
import { TunnelDiagnosticLog } from "./diagnostics.ts";
import type {
  StreamTransportAdapter,
  TransportHandle,
  TransportTeardownError,
} from "./types.ts";

const GENERIC_HTTPS_URL_RE =
  /https:\/\/[a-z0-9.-]+\.[a-z]{2,}(?::\d{1,5})?(?:\/[^\s"'`<>\{\}|?#\x00-\x1f\x7f]*)?(?:\?[^\s"'`<>\{\}|#\x00-\x1f\x7f]*)?(?:#[^\s"'`<>\{\}|\x00-\x1f\x7f]*)?/i;
const SAFE_STREAM_ID_RE = /^[A-Za-z0-9._-]+$/;
const MAX_URL_CANDIDATE_CHARS = 4096;
const MAX_STREAM_CARRY_CHARS = MAX_URL_CANDIDATE_CHARS + 256;
const TRAILING_ALWAYS_TRIM = new Set(['"', "'", "`", "<", ">", "|", ",", ";", ".", "!", "?", ":"]);
const QUOTE_DELIMITERS = new Set(['"', "'", "`"]);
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
const SUPERVISOR_EXIT_DRAIN_MS = 50;

/**
 * POSIX group-leader supervisor script: runs the user's tunnel shell command in our owned
 * detached process group, closes its own stdout/stderr/fd 4 so stream EOF and descendant-pipe
 * semantics stay intact, traps SIGTERM so it keeps PGID ownership pinned through the graceful
 * SIGTERM window and through the final atomic SIGKILL, reports the command's exit status over
 * fd 3, and stays alive reading stdin until teardown terminates the group.
 */
const POSIX_GROUP_SUPERVISOR_SCRIPT = [
  "trap 'pf_term=1' TERM",
  '/bin/sh -c "$1" </dev/null 3>&- &',
  "pf_cmd=$!",
  "exec >/dev/null 2>&1 4>&-",
  "pf_rc=0",
  "while :; do",
  '  wait "$pf_cmd"',
  "  pf_rc=$?",
  '  kill -0 "$pf_cmd" 2>/dev/null || break',
  "done",
  'printf "%s\\n" "$pf_rc" >&3',
  "exec 3>&-",
  "pf_term=0",
  "while :; do",
  "  if ! IFS= read -r _pf_hold; then",
  '    [ "${pf_term:-0}" = "1" ] && { pf_term=0; continue; }',
  "    break",
  "  fi",
  "done",
  'exit "$pf_rc"',
].join("\n");

function createAbortError(reason?: unknown): Error {
  const message =
    reason instanceof Error
      ? reason.message
      : typeof reason === "string" && reason.length > 0
        ? reason
        : "Tunnel startup aborted";
  const err = new Error(message);
  err.name = "AbortError";
  return err;
}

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

/**
 * Non-destructive existence probe (`kill(-pid, 0)`) used when leader ownership is lost.
 * Returns `true` ONLY when the kernel reports `ESRCH` (no process group with PGID `pid` exists).
 * Returns `false` when the group still exists or when `EPERM`/other errors leave ownership uncertain.
 */
function isGroupProbeGone(
  pid: number,
  killFn: (pid: number, signal: NodeJS.Signals | 0) => void = process.kill,
): boolean {
  try {
    return !signalGroup(pid, 0, killFn);
  } catch {
    return false;
  }
}

async function waitForGroupGone(
  pid: number,
  timeoutMs: number,
  killFn: (pid: number, signal: NodeJS.Signals | 0) => void = process.kill,
  shouldStop?: () => boolean,
): Promise<boolean> {
  const deadline = Date.now() + timeoutMs;
  while (true) {
    if (shouldStop?.()) return false;
    if (!signalGroup(pid, 0, killFn)) return true;
    if (Date.now() >= deadline) return false;
    await sleep(POLL_MS);
  }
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
  const streams = Array.isArray(child.stdio)
    ? child.stdio
    : [child.stdin, child.stdout, child.stderr];
  for (const stream of streams) {
    if (!stream || typeof (stream as { destroy?: unknown }).destroy !== "function") continue;
    try {
      (stream as { destroy: () => void }).destroy();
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
  /** Internal supervisor coordination hook used when POSIX group-leader supervisor holds PGID. */
  supervisorHold?: {
    waitForGraceExit: (timeoutMs: number) => Promise<void>;
  };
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
  const isLeaderGone = () => child.exitCode !== null || !!child.signalCode;
  const leaderGoneAtStart = isLeaderGone();
  let teardownConfirmed = false;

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
        teardownConfirmed = true;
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
          if (!isLeaderGone()) {
            // Do NOT fall back to leader-only child.kill(): killing only the shell child
            // orphans surviving tunnel descendants and releases `pid` so subsequent retries
            // would refuse to re-invoke taskkill against a potentially reassigned PID.
            // Keep the shell leader alive and fail closed so callers can safely retry taskkill.
            throw new Error(
              `Failed to confirm tunnel process tree termination (taskkill ${detail}); leaving shell leader alive so cleanup can be retried safely`,
            );
          }
          throw new Error(
            `Failed to confirm tunnel process tree termination (taskkill ${detail})`,
          );
        }
        teardownConfirmed = true;
      }
    } else if (pid !== undefined) {
      // Spawned detached: pid is the owned pgid ONLY while the group leader has not exited.
      // If the group was already verified gone at leader exit, teardown is complete with no signal.
      // Otherwise, if the leader already exited (before or during teardown) without confirming
      // group absence, perform only a non-destructive signal-0 existence probe: treat ESRCH as
      // confirmed teardown, and fail closed WITHOUT sending SIGTERM/SIGKILL to `-pid` if the
      // group still exists or ownership is uncertain (e.g. EPERM / potentially reassigned PGID).
      if (groupKnownGone()) {
        // Group already observed absent at leader exit; nothing to signal.
        teardownConfirmed = true;
      } else if (leaderGoneAtStart) {
        if (isGroupProbeGone(pid, processKill)) {
          teardownConfirmed = true;
        } else {
          throw new Error(
            "Failed to confirm tunnel process group termination: group leader already exited on POSIX, refusing to signal potentially reassigned PGID",
          );
        }
      } else if (opts.supervisorHold) {
        // Supervised POSIX process group: supervisor traps SIGTERM so it keeps PGID pinned
        // throughout the graceful SIGTERM window and through the final atomic SIGKILL.
        signalGroup(pid, "SIGTERM", processKill);
        await opts.supervisorHold.waitForGraceExit(termGraceMs);
        if (groupKnownGone()) {
          teardownConfirmed = true;
        } else if (isLeaderGone()) {
          if (isGroupProbeGone(pid, processKill)) {
            teardownConfirmed = true;
          } else {
            throw new Error(
              "Failed to confirm tunnel process group termination: group leader exited during teardown on POSIX, refusing to send SIGKILL to potentially reassigned PGID",
            );
          }
        } else {
          signalGroup(pid, "SIGKILL", processKill);
          const goneAfterKill = await waitForGroupGone(
            pid,
            killWaitMs,
            processKill,
            () => groupKnownGone(),
          );
          if (!goneAfterKill && !groupKnownGone()) {
            throw new Error("Failed to terminate tunnel process group");
          }
          teardownConfirmed = true;
        }
      } else {
        signalGroup(pid, "SIGTERM", processKill);
        const goneAfterTerm = await waitForGroupGone(
          pid,
          termGraceMs,
          processKill,
          () => groupKnownGone() || isLeaderGone(),
        );
        if (goneAfterTerm || groupKnownGone()) {
          teardownConfirmed = true;
        } else if (isLeaderGone()) {
          if (isGroupProbeGone(pid, processKill)) {
            teardownConfirmed = true;
          } else {
            throw new Error(
              "Failed to confirm tunnel process group termination: group leader exited during teardown on POSIX, refusing to send SIGKILL to potentially reassigned PGID",
            );
          }
        } else {
          signalGroup(pid, "SIGKILL", processKill);
          const goneAfterKill = await waitForGroupGone(
            pid,
            killWaitMs,
            processKill,
            () => groupKnownGone(),
          );
          if (!goneAfterKill && !groupKnownGone()) {
            throw new Error("Failed to terminate tunnel process group");
          }
          teardownConfirmed = true;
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
      teardownConfirmed = true;
    } else {
      teardownConfirmed = true;
    }
  } finally {
    // Keep supervisor / Windows shell leader stdio intact on failed teardown while the
    // leader is still alive so PGID/PID ownership stays pinned for a subsequent retry.
    if (teardownConfirmed || (!opts.supervisorHold && !isWindows) || isLeaderGone()) {
      destroyStdio(child);
    }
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
    signal?: AbortSignal;
    onSpawnedCleanup?: (cleanup: () => Promise<void>) => void;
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
    if (params.signal?.aborted) {
      throw createAbortError(params.signal.reason);
    }

    const command = this.options.commandTemplate
      .replaceAll("{port}", String(params.localPort))
      .replaceAll("{streamId}", params.streamId);
    const rawPattern = this.options.urlPattern ?? GENERIC_HTTPS_URL_RE;
    const baseFlags = rawPattern.flags.replace(/[gy]/g, "");
    const searchPattern = new RegExp(rawPattern.source, `${baseFlags}g`);
    const timeoutMs = this.options.startupTimeoutMs ?? 20_000;
    const spawnFn = this.options.spawnImpl ?? spawn;
    const isWin = this.options.terminateOptions?.isWindows ?? IS_WINDOWS;
    const usePosixSupervisor = !isWin && !this.options.spawnImpl;

    const child = usePosixSupervisor
      ? spawnFn(
          "/bin/sh",
          ["-c", POSIX_GROUP_SUPERVISOR_SCRIPT, "peekfeed-tunnel-supervisor", command],
          {
            detached: true,
            windowsHide: true,
            stdio: ["pipe", "pipe", "pipe", "pipe", "pipe"],
          },
        )
      : spawnFn(command, {
          shell: true,
          // POSIX: own process group so close()/failure can signal the shell AND its children.
          detached: !IS_WINDOWS,
          windowsHide: true,
          stdio: ["ignore", "pipe", "pipe"],
        });

    child.stdin?.on("error", () => {
      // Ignore EPIPE if supervisor exits before stdin is closed.
    });
    const statusStream = usePosixSupervisor
      ? ((child.stdio?.[3] as NodeJS.ReadableStream | null | undefined) ?? undefined)
      : undefined;
    statusStream?.on("error", () => {
      // Ignore pipe teardown errors.
    });
    const descendantsStream = usePosixSupervisor
      ? ((child.stdio?.[4] as NodeJS.ReadableStream | null | undefined) ?? undefined)
      : undefined;
    descendantsStream?.on("error", () => {
      // Ignore pipe teardown errors.
    });

    // POSIX: the group is owned from spawn time (pgid === child.pid) while the leader stays alive.
    // Record whether the group was already fully gone at leader exit so a later close() resolves
    // cleanly without signalling; if descendants survived past leader exit, terminate() fails closed
    // rather than signalling a potentially reassigned PGID.
    let groupGone = false;
    const groupKnownGone = () => groupGone;
    const probeKill = this.options.terminateOptions?.processKill ?? process.kill;
    const graceWaiters = new Set<() => void>();
    const notifyGraceWaiters = () => {
      for (const notify of graceWaiters) {
        notify();
      }
    };

    let statusClosed = !statusStream;
    let descendantsClosed = !descendantsStream;
    if (statusStream) {
      const markStatusClosed = () => {
        if (statusClosed) return;
        statusClosed = true;
        notifyGraceWaiters();
      };
      statusStream.once("end", markStatusClosed);
      statusStream.once("close", markStatusClosed);
    }
    if (descendantsStream) {
      const markDescendantsClosed = () => {
        if (descendantsClosed) return;
        descendantsClosed = true;
        notifyGraceWaiters();
      };
      descendantsStream.once("end", markDescendantsClosed);
      descendantsStream.once("close", markDescendantsClosed);
      descendantsStream.resume();
    }

    child.once("exit", () => {
      if (!isWin && child.pid !== undefined) {
        try {
          if (!signalGroup(child.pid, 0, probeKill)) groupGone = true;
        } catch {
          // EPERM or other probe error: do not mark groupGone so close() fails closed rather than assuming gone.
        }
      }
      notifyGraceWaiters();
    });

    const supervisorHold = usePosixSupervisor
      ? {
          waitForGraceExit: (graceMs: number) =>
            new Promise<void>((resolveWait) => {
              const isDone = () =>
                groupGone ||
                child.exitCode !== null ||
                !!child.signalCode ||
                (statusClosed && descendantsClosed);
              if (isDone()) {
                resolveWait();
                return;
              }
              const onUpdate = () => {
                if (!isDone()) return;
                clearTimeout(waitTimer);
                graceWaiters.delete(onUpdate);
                resolveWait();
              };
              const waitTimer = setTimeout(() => {
                graceWaiters.delete(onUpdate);
                resolveWait();
              }, graceMs);
              graceWaiters.add(onUpdate);
            }),
        }
      : undefined;

    const effectiveTerminateOptions: TerminateOptions | undefined = supervisorHold
      ? { ...this.options.terminateOptions, supervisorHold }
      : this.options.terminateOptions;

    const cleanupChild = () => {
      statusStream?.resume();
      return stopProcess(child, groupKnownGone, effectiveTerminateOptions);
    };
    params.onSpawnedCleanup?.(cleanupChild);

    const publicUrl = await new Promise<string>((resolveUrl, rejectUrl) => {
      let settled = false;
      const diagnostics = new TunnelDiagnosticLog();
      let openOutputStreams = 0;
      let pendingCommandExitCode: number | null | undefined;
      let commandExitTimer: ReturnType<typeof setTimeout> | undefined;
      let commandExitBuf = "";
      let commandExitReported = false;
      const streamCleanups: Array<() => void> = [];
      const pendingReaders: Array<() => string | undefined> = [];

      const clearCommandExitTimer = () => {
        if (commandExitTimer !== undefined) {
          clearTimeout(commandExitTimer);
          commandExitTimer = undefined;
        }
      };

      const detachListeners = () => {
        clearCommandExitTimer();
        for (const cleanup of streamCleanups) {
          cleanup();
        }
        if (statusStream) {
          statusStream.off("data", onStatusData);
          statusStream.off("end", onStatusEnd);
          statusStream.off("close", onStatusEnd);
        }
        params.signal?.removeEventListener("abort", onAbort);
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
          void cleanupChild().then(
            () => rejectUrl(err),
            (teardownErr) => {
              const combined = new Error(
                `${err.message}\n${teardownErr instanceof Error ? teardownErr.message : String(teardownErr)}`,
              ) as TransportTeardownError;
              combined.teardownFailed = true;
              combined.retryCleanup = cleanupChild;
              rejectUrl(combined);
            },
          );
        } else {
          child.stdout?.resume();
          child.stderr?.resume();
          statusStream?.resume();
          resolveUrl(url!);
        }
      };

      const formatDiagnosticSuffix = () => {
        const output = diagnostics.format();
        return output ? ` Output (redacted):\n${output}` : "";
      };

      const onError = (err: Error) => {
        finish(err);
      };

      const onExit = (code: number | null) => {
        if (code === 0 && pendingReaders.some((read) => read() !== undefined)) {
          return;
        }
        finish(
          new Error(`Tunnel command exited early (code=${code ?? "null"}).${formatDiagnosticSuffix()}`),
        );
      };

      const scheduleCommandExit = (code: number | null) => {
        if (settled || commandExitReported) return;
        commandExitReported = true;
        pendingCommandExitCode = code;
        if (openOutputStreams === 0) {
          onExit(code);
          return;
        }
        commandExitTimer = setTimeout(() => {
          commandExitTimer = undefined;
          onExit(code);
        }, SUPERVISOR_EXIT_DRAIN_MS);
      };

      const onStatusData = (chunk: Buffer | Uint8Array | string) => {
        if (settled || commandExitReported) return;
        commandExitBuf += typeof chunk === "string" ? chunk : Buffer.from(chunk).toString("utf8");
        const nl = commandExitBuf.indexOf("\n");
        if (nl !== -1) {
          const parsed = Number.parseInt(commandExitBuf.slice(0, nl).trim(), 10);
          scheduleCommandExit(Number.isFinite(parsed) ? parsed : null);
        }
      };

      const onStatusEnd = () => {
        if (settled || commandExitReported) return;
        const trimmed = commandExitBuf.trim();
        if (trimmed.length > 0) {
          const parsed = Number.parseInt(trimmed, 10);
          scheduleCommandExit(Number.isFinite(parsed) ? parsed : null);
        }
      };

      const onAbort = () => {
        finish(createAbortError(params.signal?.reason));
      };

      const attachStream = (stream: NodeJS.ReadableStream | null | undefined) => {
        if (!stream) return;
        openOutputStreams += 1;
        let streamClosed = false;
        const decoder = new StringDecoder("utf8");
        const streamDiagnostics = diagnostics.createStreamCollector();
        let streamLogs = "";
        let pendingUrl: string | undefined;

        const processText = (text: string) => {
          if (settled || text.length === 0) return;
          streamDiagnostics.push(text);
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
            const leadingQuote =
              m.index > 0 && QUOTE_DELIMITERS.has(searchText[m.index - 1]!)
                ? searchText[m.index - 1]!
                : undefined;

            let trimmed: string;
            if (leadingQuote !== undefined) {
              const innerQuoteIdx = boundedRaw.indexOf(leadingQuote);
              if (innerQuoteIdx !== -1) {
                // Custom urlPattern consumed the closing quote; stop at the quote boundary
                // without stripping valid trailing URL punctuation from inside the quotes.
                trimmed = boundedRaw.slice(0, innerQuoteIdx);
              } else if (!oversized && searchText[m.index + boundedRaw.length] === leadingQuote) {
                // Explicitly quote-delimited URL ("...", '...', `...`): respect the quote
                // boundary and preserve trailing URL characters inside the quotes.
                trimmed = boundedRaw;
              } else {
                trimmed = trimTrailingUrlPunctuation(boundedRaw);
              }
            } else {
              trimmed = trimTrailingUrlPunctuation(boundedRaw);
            }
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
          if (streamClosed) return;
          streamClosed = true;
          openOutputStreams = Math.max(0, openOutputStreams - 1);
          if (settled) return;
          const flushed = decoder.end();
          if (flushed.length > 0) {
            processText(flushed);
            if (settled) return;
          }
          if (pendingUrl) {
            finish(null, pendingUrl);
            return;
          }
          if (openOutputStreams === 0 && pendingCommandExitCode !== undefined) {
            clearCommandExitTimer();
            onExit(pendingCommandExitCode);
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

      const timer = setTimeout(() => {
        finish(
          new Error(
            `Timed out after ${timeoutMs}ms waiting for tunnel URL.${formatDiagnosticSuffix()}`,
          ),
        );
      }, timeoutMs);

      attachStream(child.stdout);
      attachStream(child.stderr);
      if (statusStream) {
        statusStream.on("data", onStatusData);
        statusStream.once("end", onStatusEnd);
        statusStream.once("close", onStatusEnd);
      }
      child.once("error", onError);
      child.once("exit", onExit);
      if (params.signal) {
        if (params.signal.aborted) {
          onAbort();
          return;
        }
        params.signal.addEventListener("abort", onAbort, { once: true });
      }
    });

    if (params.signal?.aborted) {
      const abortErr = createAbortError(params.signal.reason);
      try {
        await cleanupChild();
      } catch (teardownErr) {
        const combined = new Error(
          `${abortErr.message}\n${teardownErr instanceof Error ? teardownErr.message : String(teardownErr)}`,
        ) as TransportTeardownError;
        combined.teardownFailed = true;
        combined.retryCleanup = cleanupChild;
        throw combined;
      }
      throw abortErr;
    }

    let closePromise: Promise<void> | undefined;
    return {
      mode: "local_tunnel",
      publicUrl,
      // Not `async`: concurrent callers receive the exact same promise; evict on rejection so retries re-signal.
      close: () => {
        if (closePromise) {
          return closePromise;
        }
        const attempt = cleanupChild().catch((err) => {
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
