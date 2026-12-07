import { spawn, type ChildProcess } from "node:child_process";
import { StringDecoder } from "node:string_decoder";
import { scrubSecretsAndPii } from "../security/scrubber.ts";
import type { StreamTransportAdapter, TransportHandle } from "./types.ts";

const GENERIC_HTTPS_URL_RE = /https:\/\/[a-z0-9.-]+\.[a-z]{2,}(?::\d+)?(?:[/?][^\s"<>`\x00-\x1f\x7f#]*)?/i;
const URL_AUTHORITY_CREDENTIALS_RE = /([a-z][a-z0-9+.-]*:\/\/)[^\s"<>`\x00-\x1f\x7f/?#]*@/gi;
const SINGLE_QUOTE_PREFIX_BOUNDARY_RE = /[=:(\[{,]$/;
const MAX_PENDING_TOKEN_CHARS = 8_192;
const MAX_DIAGNOSTIC_LOG_CHARS = 4_000;
const WRAPPING_PAIRS: ReadonlyArray<readonly [string, string]> = [
  ["(", ")"],
  ["[", "]"],
  ["{", "}"],
];

function isHardDelimiterChar(ch: string): boolean {
  const code = ch.charCodeAt(0);
  if (code <= 0x20 || code === 0x7f) return true;
  if (ch === '"' || ch === "<" || ch === ">" || ch === "`") return true;
  return /\s/.test(ch);
}

function sanitizeDiagnosticLogs(raw: string, truncated: boolean): string {
  let sanitized = raw;
  if (truncated) {
    // Drop any leading partial token/line so a slice boundary cannot split a URL scheme or secret prefix.
    const boundaryIdx = sanitized.search(/[\s\r\n]/);
    sanitized = boundaryIdx === -1 ? "" : sanitized.slice(boundaryIdx);
  }
  sanitized = sanitized.replace(URL_AUTHORITY_CREDENTIALS_RE, "$1[REDACTED:CREDENTIALS]@");
  return scrubSecretsAndPii(sanitized, {
    redactPii: true,
    redactHighEntropy: true,
    redactLocalPaths: true,
  }).text;
}

function stripMatchedWrappers(prefix: string, candidate: string): string {
  let p = prefix;
  let c = candidate;
  while (p.length > 0 && c.length > 0) {
    const open = p[p.length - 1];
    const close = c[c.length - 1];
    const matched = WRAPPING_PAIRS.some(([o, cl]) => o === open && cl === close);
    if (!matched) break;
    p = p.slice(0, -1);
    c = c.slice(0, -1);
  }
  return c;
}

function extractValidatedTunnelUrl(token: string, urlPattern: RegExp): string | undefined {
  const schemeMatch = /https?:\/\//i.exec(token);
  if (!schemeMatch) {
    return undefined;
  }
  const prefix = token.slice(0, schemeMatch.index);
  const candidate = stripMatchedWrappers(prefix, token.slice(schemeMatch.index));

  const schemeIdx = candidate.indexOf("://");
  if (schemeIdx === -1) {
    return undefined;
  }
  const afterScheme = candidate.slice(schemeIdx + 3);
  const authorityEnd = afterScheme.search(/[/?#]/);
  const rawAuthority = authorityEnd === -1 ? afterScheme : afterScheme.slice(0, authorityEnd);
  if (!rawAuthority || rawAuthority.includes("@") || rawAuthority.includes("\\")) {
    return undefined;
  }

  let parsed: URL;
  try {
    parsed = new URL(candidate);
  } catch {
    return undefined;
  }
  if (parsed.protocol !== "https:" && parsed.protocol !== "http:") {
    return undefined;
  }
  if (parsed.username || parsed.password) {
    return undefined;
  }
  if (parsed.hash || candidate.includes("#")) {
    return undefined;
  }
  if (!parsed.hostname) {
    return undefined;
  }

  const nonGlobalPattern = new RegExp(urlPattern.source, urlPattern.flags.replace(/[gy]/g, ""));
  const match = nonGlobalPattern.exec(candidate);
  if (!match || match.index !== 0 || match[0] !== candidate) {
    return undefined;
  }

  const strippedPath = parsed.pathname.replace(/\/+$/, "");
  const pathPart = strippedPath || (parsed.search ? "/" : "");
  return `${parsed.origin}${pathPart}${parsed.search}`;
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

      const createStreamScanner = () => {
        const decoder = new StringDecoder("utf8");
        let streamLogs = "";
        let streamLogsTruncated = false;
        let pending = "";
        let activeQuote: "'" | null = null;
        let discardUntilDelimiter = false;

        const emitPendingToken = (): boolean => {
          if (!pending) return false;
          const token = pending;
          pending = "";
          const validUrl = extractValidatedTunnelUrl(token, urlPattern);
          if (validUrl) {
            finish(null, validUrl);
            return true;
          }
          return false;
        };

        const consumeText = (text: string, flushRemaining: boolean) => {
          if (settled) return;
          if (text) {
            const combinedLogs = streamLogs + text;
            if (combinedLogs.length > MAX_DIAGNOSTIC_LOG_CHARS) {
              streamLogs = combinedLogs.slice(-MAX_DIAGNOSTIC_LOG_CHARS);
              streamLogsTruncated = true;
            } else {
              streamLogs = combinedLogs;
            }
          }

          for (let i = 0; i < text.length; i += 1) {
            if (settled) return;
            const ch = text[i]!;

            if (isHardDelimiterChar(ch)) {
              activeQuote = null;
              if (discardUntilDelimiter) {
                discardUntilDelimiter = false;
                pending = "";
              } else if (emitPendingToken()) {
                return;
              }
              continue;
            }

            if (ch === "'") {
              if (activeQuote === "'") {
                activeQuote = null;
                if (discardUntilDelimiter) {
                  discardUntilDelimiter = false;
                  pending = "";
                } else if (emitPendingToken()) {
                  return;
                }
                continue;
              }
              if (discardUntilDelimiter) {
                continue;
              }
              if (
                pending.length === 0 ||
                (!/https?:\/\//i.test(pending) && SINGLE_QUOTE_PREFIX_BOUNDARY_RE.test(pending))
              ) {
                pending = "";
                activeQuote = "'";
                continue;
              }
            }

            if (discardUntilDelimiter) {
              continue;
            }

            pending += ch;
            if (pending.length > MAX_PENDING_TOKEN_CHARS) {
              const schemeMatch = /https?:\/\//i.exec(pending);
              if (schemeMatch) {
                const keepFrom = schemeMatch.index > 0 ? schemeMatch.index - 1 : 0;
                const urlTail = pending.slice(keepFrom);
                if (urlTail.length > MAX_PENDING_TOKEN_CHARS) {
                  discardUntilDelimiter = true;
                  pending = "";
                } else {
                  pending = urlTail;
                }
              } else {
                // Keep enough tail to preserve any partial scheme prefix like "https:/".
                pending = pending.slice(-16);
              }
            }
          }

          if (flushRemaining && !settled) {
            activeQuote = null;
            if (discardUntilDelimiter) {
              discardUntilDelimiter = false;
              pending = "";
            } else {
              emitPendingToken();
            }
          }
        };

        return {
          onData: (chunk: Buffer | string) => {
            const text = typeof chunk === "string" ? chunk : decoder.write(chunk);
            if (text) consumeText(text, false);
          },
          onEnd: () => {
            const remaining = decoder.end();
            consumeText(remaining, true);
          },
          getSanitizedLogs: () => sanitizeDiagnosticLogs(streamLogs, streamLogsTruncated),
        };
      };

      const stdoutScanner = createStreamScanner();
      const stderrScanner = createStreamScanner();
      const getDiagnosticOutput = () =>
        [stdoutScanner.getSanitizedLogs(), stderrScanner.getSanitizedLogs()]
          .filter((part) => part.length > 0)
          .join("\n");

      const finish = (err: Error | null, url?: string) => {
        if (settled) return;
        settled = true;
        clearTimeout(timer);
        child.stdout?.off("data", stdoutScanner.onData);
        child.stdout?.off("end", stdoutScanner.onEnd);
        child.stderr?.off("data", stderrScanner.onData);
        child.stderr?.off("end", stderrScanner.onEnd);
        if (err) {
          // Finish teardown BEFORE rejecting so callers never observe failure while the tunnel lives.
          void stopProcess(child, groupKnownGone).then(
            () => rejectUrl(err),
            (teardownErr) => rejectUrl(new Error(`${err.message}\n${(teardownErr as Error).message}`)),
          );
        } else {
          // Keep stdio draining so long-lived tunnel processes cannot block on full pipe buffers.
          child.stdout?.resume();
          child.stderr?.resume();
          resolveUrl(url!);
        }
      };

      const timer = setTimeout(() => {
        finish(
          new Error(
            `Timed out after ${timeoutMs}ms waiting for tunnel URL. Output:\n${getDiagnosticOutput()}`,
          ),
        );
      }, timeoutMs);

      child.stdout?.on("data", stdoutScanner.onData);
      child.stdout?.once("end", stdoutScanner.onEnd);
      child.stderr?.on("data", stderrScanner.onData);
      child.stderr?.once("end", stderrScanner.onEnd);
      child.once("error", (err) => finish(err));
      child.once("exit", (code) => {
        finish(
          new Error(
            `Tunnel command exited early (code=${code ?? "null"}). Output:\n${getDiagnosticOutput()}`,
          ),
        );
      });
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
