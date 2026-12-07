import { spawn, type ChildProcess } from "node:child_process";
import { StringDecoder } from "node:string_decoder";
import { scrubSecretsAndPii } from "../security/scrubber.ts";
import type { StreamTransportAdapter, TransportHandle } from "./types.ts";

const GENERIC_HTTPS_URL_RE = /https:\/\/[a-z0-9.-]+\.[a-z]{2,}(?::\d+)?(?:[/?][^\s"<>`\x00-\x1f\x7f#]*)?/i;
const URL_AUTHORITY_CREDENTIALS_RE = /([a-z][a-z0-9+.-]*:\/\/)[^\s"<>`\x00-\x1f\x7f/?#]*@/gi;
// Redact incomplete/unterminated URL authorities containing userinfo (e.g. "https://user:pass" paused before "@host")
// while leaving normal host:port and IPv6 literals intact.
const INCOMPLETE_URL_CREDENTIALS_RE =
  /([a-z][a-z0-9+.-]*:\/\/)(?!\[REDACTED:CREDENTIALS\])(?!\[[0-9a-f:.]+\](?::\d+)?(?:[/?#\s"<>'`)\]},;\x00-\x1f\x7f]|$))[^\s"<>`\x00-\x1f\x7f/?#@:]*:(?!\d+(?:[/?#\s"<>'`)\]},;\x00-\x1f\x7f]|$))[^\s"<>`\x00-\x1f\x7f/?#]*/gi;
const SECRET_KEY_ONLY_LINE_RE =
  /(?<![A-Za-z0-9_-])(?:[A-Za-z0-9_-]*[_-])?(?:password|passwd|pwd|secret|token|api[_-]?key|access[_-]?token|refresh[_-]?token|client[_-]?secret|private[_-]?key|auth[_-]?token)[ \t]*[:=][ \t]*$/i;
const PRIVATE_KEY_BEGIN_RE = /-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----/;
const PRIVATE_KEY_END_RE = /-----END [A-Z0-9 ]*PRIVATE KEY-----/;
const SINGLE_QUOTE_PREFIX_BOUNDARY_RE = /[=:(\[{,]$/;
const MAX_PENDING_TOKEN_CHARS = 8_192;
const MAX_DIAGNOSTIC_LOG_CHARS = 4_000;
const MAX_PENDING_LOG_LINE_CHARS = 16_384;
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

function sanitizeDiagnosticLine(line: string): string {
  const withoutFullCreds = line.replace(URL_AUTHORITY_CREDENTIALS_RE, "$1[REDACTED:CREDENTIALS]@");
  const withoutIncompleteCreds = withoutFullCreds.replace(
    INCOMPLETE_URL_CREDENTIALS_RE,
    "$1[REDACTED:CREDENTIALS]",
  );
  return scrubSecretsAndPii(withoutIncompleteCreds, {
    redactPii: true,
    redactHighEntropy: true,
    redactLocalPaths: true,
  }).text;
}

function createDiagnosticLogBuffer() {
  const sanitizedLines: string[] = [];
  let sanitizedChars = 0;
  let pendingLine = "";
  let discardLineUntilNewline = false;
  let pendingCr = false;
  let inPrivateKeyBlock = false;
  let pendingSecretKeyLine: string | null = null;

  const pushSanitizedLine = (cleanLine: string) => {
    let entry = cleanLine;
    if (entry.length > MAX_DIAGNOSTIC_LOG_CHARS) {
      // Entry is already fully redacted; drop leading excess to stay within budget.
      entry = entry.slice(-MAX_DIAGNOSTIC_LOG_CHARS);
      sanitizedLines.length = 0;
      sanitizedChars = 0;
    }
    sanitizedLines.push(entry);
    sanitizedChars += entry.length + (sanitizedLines.length > 1 ? 1 : 0);
    while (sanitizedChars > MAX_DIAGNOSTIC_LOG_CHARS && sanitizedLines.length > 1) {
      const removed = sanitizedLines.shift()!;
      sanitizedChars -= removed.length + 1;
    }
  };

  const processLine = (rawLine: string, mutateState: boolean): string | null => {
    let line = rawLine;
    let privKey = inPrivateKeyBlock;
    let prevSecretKey = pendingSecretKeyLine;

    if (privKey) {
      const endMatch = PRIVATE_KEY_END_RE.exec(line);
      if (!endMatch) {
        return null;
      }
      privKey = false;
      line = line.slice(endMatch.index + endMatch[0].length);
      if (!line) {
        if (mutateState) {
          inPrivateKeyBlock = false;
          pendingSecretKeyLine = null;
        }
        return null;
      }
    }

    const beginMatch = PRIVATE_KEY_BEGIN_RE.exec(line);
    if (beginMatch) {
      const afterBegin = line.slice(beginMatch.index + beginMatch[0].length);
      if (!PRIVATE_KEY_END_RE.test(afterBegin)) {
        const prefix = line.slice(0, beginMatch.index);
        const sanitizedPrefix = prefix ? sanitizeDiagnosticLine(prefix) : "";
        if (mutateState) {
          inPrivateKeyBlock = true;
          pendingSecretKeyLine = null;
        }
        return `${sanitizedPrefix}[REDACTED:PRIVATE_KEY]`;
      }
    }

    let sanitized: string;
    if (prevSecretKey !== null && /^[ \t]+\S/.test(line)) {
      // Redact YAML-style multiline `password:\n  value` records intact before truncation.
      const combined = sanitizeDiagnosticLine(`${prevSecretKey}\n${line}`);
      const nlIdx = combined.indexOf("\n");
      sanitized = nlIdx === -1 ? combined : combined.slice(nlIdx + 1);
      prevSecretKey = null;
    } else {
      sanitized = sanitizeDiagnosticLine(line);
      prevSecretKey = SECRET_KEY_ONLY_LINE_RE.test(line) ? line : null;
    }

    if (mutateState) {
      inPrivateKeyBlock = privKey;
      pendingSecretKeyLine = prevSecretKey;
    }
    return sanitized;
  };

  const commitPendingLine = () => {
    if (discardLineUntilNewline) {
      discardLineUntilNewline = false;
      pendingLine = "";
      pendingSecretKeyLine = null;
      return;
    }
    const line = pendingLine;
    pendingLine = "";
    const sanitized = processLine(line, true);
    if (sanitized !== null) {
      pushSanitizedLine(sanitized);
    }
  };

  return {
    append(text: string) {
      for (let i = 0; i < text.length; i += 1) {
        const ch = text[i]!;
        if (pendingCr) {
          pendingCr = false;
          if (ch === "\n") {
            continue;
          }
        }
        if (ch === "\r" || ch === "\n") {
          if (ch === "\r") {
            pendingCr = true;
          }
          commitPendingLine();
          continue;
        }
        if (discardLineUntilNewline) {
          continue;
        }
        pendingLine += ch;
        if (pendingLine.length > MAX_PENDING_LOG_LINE_CHARS) {
          // Drop the entire oversized unredacted line rather than slicing into a secret key or URL.
          discardLineUntilNewline = true;
          pendingLine = "";
        }
      }
    },
    flushEnd() {
      if (pendingLine.length > 0 || discardLineUntilNewline) {
        commitPendingLine();
      }
    },
    getSanitized(includeUnfinishedLine: boolean): string {
      if (!includeUnfinishedLine || discardLineUntilNewline || pendingLine.length === 0) {
        return sanitizedLines.join("\n");
      }
      const sanitizedTail = processLine(pendingLine, false);
      if (sanitizedTail === null) {
        return sanitizedLines.join("\n");
      }
      const combined = sanitizedLines.length > 0 ? [...sanitizedLines, sanitizedTail] : [sanitizedTail];
      let total =
        combined.reduce((sum, l) => sum + l.length, 0) + Math.max(0, combined.length - 1);
      while (total > MAX_DIAGNOSTIC_LOG_CHARS && combined.length > 1) {
        const removed = combined.shift()!;
        total -= removed.length + 1;
      }
      if (combined.length === 1 && combined[0]!.length > MAX_DIAGNOSTIC_LOG_CHARS) {
        return combined[0]!.slice(-MAX_DIAGNOSTIC_LOG_CHARS);
      }
      return combined.join("\n");
    },
  };
}

function isSingleQuoteBoundaryPrefix(beforeQuote: string): boolean {
  return beforeQuote.length === 0 || SINGLE_QUOTE_PREFIX_BOUNDARY_RE.test(beforeQuote);
}

function stripMatchedWrappers(prefix: string, candidate: string): string {
  let c = candidate;
  const openers: string[] = [];
  for (let i = prefix.length - 1; i >= 0; i -= 1) {
    const ch = prefix[i]!;
    if (ch === "'") {
      if (isSingleQuoteBoundaryPrefix(prefix.slice(0, i))) {
        openers.unshift(ch);
        continue;
      }
      break;
    }
    if (WRAPPING_PAIRS.some(([o]) => o === ch)) {
      openers.unshift(ch);
      continue;
    }
    break;
  }
  for (const open of openers) {
    if (c.length === 0) break;
    const close = c[c.length - 1];
    const matched =
      (open === "'" && close === "'") ||
      WRAPPING_PAIRS.some(([o, cl]) => o === open && cl === close);
    if (!matched) break;
    c = c.slice(0, -1);
  }
  return c;
}

function stripSurroundingDelimiters(prefix: string, candidate: string): string {
  if (prefix.endsWith("'") && isSingleQuoteBoundaryPrefix(prefix.slice(0, -1))) {
    const structuredFieldEnd = /'(?=[,;]+(?:[A-Za-z0-9_-]+=|'[A-Za-z0-9_-]+':))/.exec(candidate);
    if (structuredFieldEnd) {
      return candidate.slice(0, structuredFieldEnd.index);
    }
    const closingQuoteMatch = /^([\s\S]*)'[,;.)\]}]*$/.exec(candidate);
    if (closingQuoteMatch) {
      return closingQuoteMatch[1]!;
    }
  }
  return stripMatchedWrappers(prefix, candidate);
}

function extractValidatedTunnelUrl(token: string, urlPattern: RegExp): string | undefined {
  const schemeMatch = /https?:\/\//i.exec(token);
  if (!schemeMatch) {
    return undefined;
  }
  const prefix = token.slice(0, schemeMatch.index);
  const candidate = stripSurroundingDelimiters(prefix, token.slice(schemeMatch.index));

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
    if (isWindows && pid !== undefined) {
      // Always attempt the tree kill: the leader may have exited while descendants survive.
      const res = await taskkill(pid);
      if (res.code !== 0) {
        const taskkillDetail = res.error ? `error: ${res.error.message}` : `exit code ${res.code}`;
        // Re-read leader state: it may have exited while taskkill was running.
        const leaderGone = child.exitCode !== null || !!child.signalCode;
        if (!leaderGone) {
          // Tree kill failed with a live leader: fall back to killing the shell for best-effort
          // cleanup, but reject because descendant termination could not be confirmed.
          try {
            child.kill();
          } catch {
            // ignore
          }
          await waitForExit(child, TERM_GRACE_MS);
          if (child.exitCode === null && !child.signalCode) {
            throw new Error(
              `Failed to terminate tunnel process tree (taskkill ${taskkillDetail}); leader did not exit`,
            );
          }
          throw new Error(
            `Failed to terminate tunnel process tree (taskkill ${taskkillDetail}); fallback only terminated shell leader`,
          );
        } else if (res.code !== TASKKILL_NOT_FOUND) {
          // Leader already exited; "not found" (128) means the tree is gone, anything else is real.
          throw new Error(
            `Failed to terminate tunnel process tree (taskkill ${taskkillDetail})`,
          );
        }
      }
    } else if (!isWindows && pid !== undefined) {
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
        const diagnosticLogs = createDiagnosticLogBuffer();
        let pending = "";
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
            diagnosticLogs.append(text);
          }

          for (let i = 0; i < text.length; i += 1) {
            if (settled) return;
            const ch = text[i]!;

            if (isHardDelimiterChar(ch)) {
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

            pending += ch;
            if (pending.length > MAX_PENDING_TOKEN_CHARS) {
              const schemeMatch = /https?:\/\//i.exec(pending);
              if (schemeMatch) {
                const keepFrom = Math.max(0, schemeMatch.index - 8);
                const urlTail = pending.slice(keepFrom);
                if (urlTail.length > MAX_PENDING_TOKEN_CHARS) {
                  discardUntilDelimiter = true;
                  pending = "";
                } else {
                  pending = urlTail;
                }
              } else {
                // Keep enough tail to preserve any partial scheme prefix and quote/wrapper prefix.
                pending = pending.slice(-16);
              }
            }
          }

          if (flushRemaining && !settled) {
            diagnosticLogs.flushEnd();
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
          getSanitizedLogs: (includeUnfinishedLine: boolean) =>
            diagnosticLogs.getSanitized(includeUnfinishedLine),
        };
      };

      const stdoutScanner = createStreamScanner();
      const stderrScanner = createStreamScanner();
      const getDiagnosticOutput = (includeUnfinishedLine: boolean) =>
        [
          stdoutScanner.getSanitizedLogs(includeUnfinishedLine),
          stderrScanner.getSanitizedLogs(includeUnfinishedLine),
        ]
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
            `Timed out after ${timeoutMs}ms waiting for tunnel URL. Output:\n${getDiagnosticOutput(false)}`,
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
            `Tunnel command exited early (code=${code ?? "null"}). Output:\n${getDiagnosticOutput(true)}`,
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
