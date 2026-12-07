import { spawn, type ChildProcess } from "node:child_process";
import {
  accessSync,
  closeSync,
  constants,
  fchmodSync,
  mkdirSync,
  mkdtempSync,
  openSync,
  renameSync,
  rmSync,
  statSync,
  writeSync,
} from "node:fs";
import { dirname, isAbsolute, join, resolve } from "node:path";
import { StringDecoder } from "node:string_decoder";
import { TunnelDiagnosticLog } from "./diagnostics.ts";
import type {
  StreamTransportAdapter,
  TransportHandle,
  TransportTeardownError,
} from "./types.ts";

const TRY_CLOUDFLARE_URL_RE = /https:\/\/[a-z0-9](?:[a-z0-9-]*[a-z0-9])?\.trycloudflare\.com/gi;
/**
 * Explicit allowlist of left-boundary characters that may precede a standalone Quick Tunnel URL:
 * whitespace, quotes/backtick, pipe, opening brackets/braces/parens/angle, or control chars.
 * Explicitly excludes `=`, `/`, `&`, `?`, `:`, `@`, and URL-unreserved chars so embedded URLs
 * like `?next=https://fake.trycloudflare.com` or `https://proxy.test/https://fake.trycloudflare.com`
 * can never match.
 */
const CF_LEFT_DELIMITER_RE = /[\s"'`|<(\[{\x00-\x1f\x7f]/;
const CF_ANSI_CSI_RE = /\x1b\[[0-9;?]*[ -/]*[@-~]/g;
const CF_ANSI_CSI_SUFFIX_RE = /\x1b\[[0-9;?]*[ -/]*[@-~]$/;
const CF_HARD_LEFT_BREAK_RE = /[\s\x00-\x1f\x7f]/;
const CF_TOKEN_BREAK_RE = /[\s"'`\x00-\x1f\x7f]/;
const CF_OUTER_URL_SCHEME_RE = /https?:\/\//i;
const CF_PRIOR_PREFIX_CHARS = 64;
const CF_HARD_DELIMITER_RE =
  /^(?:[\s"'`<>\{\}|\/?#\x00-\x1f\x7f]|[.!?:,;)\]]+(?=[\s"'`<>\{\}|\/?#\x00-\x1f\x7f]))/;
const CF_TRAILING_SOFT_PUNCT_RE = /^[.!?:,;)\]]+$/;
const MAX_LOG_CHARS = 4000;
const TERM_GRACE_MS = 2500;
const KILL_GRACE_MS = 1000;

function isExecutableFile(filePath: string): boolean {
  try {
    if (!statSync(filePath).isFile()) {
      return false;
    }
    if (process.platform !== "win32") {
      accessSync(filePath, constants.X_OK);
    }
    return true;
  } catch {
    return false;
  }
}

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

function assertValidLocalPort(port: number): void {
  if (!Number.isInteger(port) || port < 1 || port > 65535) {
    throw new Error(`Invalid localPort ${String(port)}: must be an integer between 1 and 65535.`);
  }
}

function assertAllowedLocalPort(
  localPort: number,
  constructorExpectedPort: number | undefined,
  callExpectedPort: number | undefined,
): void {
  assertValidLocalPort(localPort);
  if (constructorExpectedPort !== undefined && localPort !== constructorExpectedPort) {
    throw new Error(
      `Refusing to tunnel port ${localPort}: only the guest-only listener port ${constructorExpectedPort} may be exposed.`,
    );
  }
  if (callExpectedPort !== undefined && localPort !== callExpectedPort) {
    throw new Error(
      `Refusing to tunnel port ${localPort}: only the guest-only listener port ${callExpectedPort} may be exposed.`,
    );
  }
}

export interface CloudflareTunnelOptions {
  /** Explicit path to cloudflared binary. Falls back to `.peekfeed/bin/cloudflared` and `PATH`. */
  binaryPath?: string;
  /** Working directory used to locate `.peekfeed/bin/cloudflared`. Defaults to `process.cwd()`. */
  workspaceDir?: string;
  /** Startup timeout in ms waiting for trycloudflare URL. Defaults to 20000ms. */
  startupTimeoutMs?: number;
  /** Optional protocol override (`http2` or `quic`). */
  protocol?: "http2" | "quic";
  /** Optional custom spawn implementation (for deterministic unit tests). */
  spawnImpl?: typeof spawn;
  /**
   * When set, `start()` refuses any `localPort` other than this one. Pin it to the guest-only
   * (L2) listener port so the never-tunneled host-control listener (L1) can't be exposed.
   */
  expectedLocalPort?: number;
  /** Optional teardown timing overrides for deterministic unit tests. */
  terminateOptions?: { termGraceMs?: number; killGraceMs?: number };
}

export function getLocalCloudflaredPath(workspaceDir = process.cwd()): string {
  const ext = process.platform === "win32" ? ".exe" : "";
  return resolve(workspaceDir, ".peekfeed", "bin", `cloudflared${ext}`);
}

export function isAbsolutePathEntry(
  dir: string,
  platform: NodeJS.Platform = process.platform,
): boolean {
  if (!dir) {
    return false;
  }
  if (platform === "win32") {
    // Require a drive-qualified path (e.g. C:\..., C:/...) or UNC path (\\server\share
    // or //server/share); reject relative entries (., ./bin, ..\bin, C:bin) and
    // drive-relative roots (\bin, /bin).
    return (
      /^[A-Za-z]:[\\/]/.test(dir) ||
      /^\\\\[^/\\]+[\\/][^/\\]+/.test(dir) ||
      /^\/\/[^/\\]+\/[^/\\]+/.test(dir)
    );
  }
  return isAbsolute(dir);
}

export function resolveCloudflaredBinary(options: {
  binaryPath?: string;
  workspaceDir?: string;
} = {}): string | undefined {
  if (options.binaryPath !== undefined) {
    if (options.binaryPath.trim().length === 0) {
      return undefined;
    }
    const resolved = resolve(options.binaryPath);
    return isExecutableFile(resolved) ? resolved : undefined;
  }

  const localBin = getLocalCloudflaredPath(options.workspaceDir);
  if (isExecutableFile(localBin)) {
    return localBin;
  }

  const pathEnv = process.env.PATH ?? "";
  const sep = process.platform === "win32" ? ";" : ":";
  const binName = process.platform === "win32" ? "cloudflared.exe" : "cloudflared";
  for (const dir of pathEnv.split(sep)) {
    // Reject empty and relative PATH entries (e.g. ".", "./bin") so automatic lookup
    // cannot select a cwd/workspace-supplied binary.
    if (!isAbsolutePathEntry(dir)) continue;
    const candidate = resolve(dir, binName);
    if (isExecutableFile(candidate)) {
      return candidate;
    }
  }
  return undefined;
}

export function getCloudflaredDownloadUrl(
  platform: NodeJS.Platform = process.platform,
  arch: string = process.arch,
): string {
  const base = "https://github.com/cloudflare/cloudflared/releases/latest/download";
  if (platform === "linux" && arch === "x64") {
    return `${base}/cloudflared-linux-amd64`;
  }
  if (platform === "linux" && arch === "arm64") {
    return `${base}/cloudflared-linux-arm64`;
  }
  if (platform === "darwin" && arch === "arm64") {
    return `${base}/cloudflared-darwin-arm64.tgz`;
  }
  if (platform === "darwin" && arch === "x64") {
    return `${base}/cloudflared-darwin-amd64.tgz`;
  }
  throw new Error(
    `Automatic cloudflared download is not configured for ${platform}/${arch}. Install cloudflared manually and put it on PATH.`,
  );
}

/**
 * Downloads the official cloudflared binary into `<workspaceDir>/.peekfeed/bin/cloudflared`
 * (gitignored, repo-local) without touching global system directories.
 */
export async function ensureCloudflaredBinary(options: {
  workspaceDir?: string;
  onLog?: (msg: string) => void;
  signal?: AbortSignal;
} = {}): Promise<string> {
  if (options.signal?.aborted) {
    throw createAbortError(options.signal.reason);
  }
  const existing = resolveCloudflaredBinary({ workspaceDir: options.workspaceDir });
  if (existing) {
    return existing;
  }

  const url = getCloudflaredDownloadUrl();
  if (url.endsWith(".tgz")) {
    throw new Error(
      `Please install cloudflared via Homebrew (brew install cloudflared) on macOS, or place the binary at ${getLocalCloudflaredPath(options.workspaceDir)}.`,
    );
  }

  const dest = getLocalCloudflaredPath(options.workspaceDir);
  const destDir = dirname(dest);
  mkdirSync(destDir, { recursive: true });

  options.onLog?.(`[peekfeed] Downloading cloudflared to ${dest}...`);
  const res = await fetch(url, { redirect: "follow", signal: options.signal });
  if (!res.ok) {
    throw new Error(`Failed to download cloudflared (${res.status} ${res.statusText})`);
  }

  const bytes = new Uint8Array(await res.arrayBuffer());
  // Stage inside a private 0o700 directory under destDir and chmod via fd before closing
  // to avoid pathname/symlink replacement races before atomic renameSync.
  const stageDir = mkdtempSync(join(destDir, ".cloudflared-stage-"));
  const tmpDest = join(stageDir, "cloudflared");
  const flags =
    constants.O_WRONLY |
    constants.O_CREAT |
    constants.O_EXCL |
    (constants.O_NOFOLLOW ?? 0);
  let fd: number | undefined;
  try {
    fd = openSync(tmpDest, flags, 0o700);
    let offset = 0;
    while (offset < bytes.byteLength) {
      const written = writeSync(fd, bytes, offset, bytes.byteLength - offset);
      if (written <= 0) {
        throw new Error("Short write while saving cloudflared binary");
      }
      offset += written;
    }
    fchmodSync(fd, 0o755);
    closeSync(fd);
    fd = undefined;
    renameSync(tmpDest, dest);
  } finally {
    if (fd !== undefined) {
      try {
        closeSync(fd);
      } catch {
        // ignore close error
      }
    }
    try {
      rmSync(stageDir, { recursive: true, force: true });
    } catch {
      // ignore cleanup error
    }
  }
  options.onLog?.(`[peekfeed] cloudflared ready at ${dest}`);
  return dest;
}

function findLastTokenBreak(text: string): number {
  for (let i = text.length - 1; i >= 0; i -= 1) {
    if (CF_TOKEN_BREAK_RE.test(text[i]!)) {
      return i;
    }
  }
  return -1;
}

function computeTrailingActiveOuterUrl(
  droppedSegment: string,
  priorPrefix: string,
  priorActiveOuterUrl: boolean,
): boolean {
  const cleanSegment = droppedSegment.replace(CF_ANSI_CSI_RE, "");
  const lastBreak = findLastTokenBreak(cleanSegment);
  if (lastBreak !== -1) {
    return CF_OUTER_URL_SCHEME_RE.test(cleanSegment.slice(lastBreak + 1));
  }
  if (priorActiveOuterUrl) {
    return true;
  }
  const cleanPrior = priorPrefix.replace(CF_ANSI_CSI_RE, "");
  const priorBreak = findLastTokenBreak(cleanPrior);
  const combined =
    (priorBreak === -1 ? cleanPrior : cleanPrior.slice(priorBreak + 1)) + cleanSegment;
  return CF_OUTER_URL_SCHEME_RE.test(combined);
}

function hasValidTryCloudflareLeftBoundary(
  text: string,
  matchIndex: number,
  priorPrefix: string,
  priorActiveOuterUrl = false,
): boolean {
  if (matchIndex === 0 && priorPrefix.length === 0) {
    return !priorActiveOuterUrl;
  }
  const rawBefore = priorPrefix + text.slice(0, matchIndex);
  if (rawBefore.length === 0) {
    return !priorActiveOuterUrl;
  }
  const endsWithAnsi = CF_ANSI_CSI_SUFFIX_RE.test(rawBefore);
  if (!CF_LEFT_DELIMITER_RE.test(rawBefore[rawBefore.length - 1]!) && !endsWithAnsi) {
    return false;
  }
  const cleanBefore = rawBefore.replace(CF_ANSI_CSI_RE, "");
  if (cleanBefore.length === 0) {
    return !priorActiveOuterUrl;
  }
  // Immediately preceded by whitespace or a control character: always a standalone token.
  if (CF_HARD_LEFT_BREAK_RE.test(cleanBefore[cleanBefore.length - 1]!)) {
    return true;
  }
  // Preceded by non-whitespace framing (e.g. `(`, `[`, `{`, `"`, `|`, `<`, or ANSI):
  // reject if embedded inside an active outer http(s):// URL token without an intervening break.
  const checkPrefix = endsWithAnsi ? cleanBefore : cleanBefore.slice(0, -1);
  const lastBreak = findLastTokenBreak(checkPrefix);
  const tokenHead = lastBreak === -1 ? checkPrefix : checkPrefix.slice(lastBreak + 1);
  if (CF_OUTER_URL_SCHEME_RE.test(tokenHead)) {
    return false;
  }
  if (lastBreak === -1 && priorActiveOuterUrl) {
    return false;
  }
  return true;
}

function scanTryCloudflareUrl(
  text: string,
  priorPrefix = "",
  priorActiveOuterUrl = false,
): {
  delimited?: string;
  pendingAtEnd?: string;
} {
  TRY_CLOUDFLARE_URL_RE.lastIndex = 0;
  let pendingAtEnd: string | undefined;
  for (const m of text.matchAll(TRY_CLOUDFLARE_URL_RE)) {
    if (!m[0] || m.index === undefined) continue;
    if (!hasValidTryCloudflareLeftBoundary(text, m.index, priorPrefix, priorActiveOuterUrl)) continue;
    const candidate = m[0];
    const trailing = text.slice(m.index + candidate.length);
    if (CF_HARD_DELIMITER_RE.test(trailing)) {
      return { delimited: candidate };
    }
    if (trailing.length === 0 || CF_TRAILING_SOFT_PUNCT_RE.test(trailing)) {
      pendingAtEnd = candidate;
    }
  }
  return { pendingAtEnd };
}

export function extractTryCloudflareUrl(output: string): string | undefined {
  const { delimited, pendingAtEnd } = scanTryCloudflareUrl(output);
  return delimited ?? pendingAtEnd;
}

function hasChildExited(child: ChildProcess): boolean {
  return child.exitCode != null || Boolean(child.signalCode);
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

const terminatingChildren = new WeakMap<ChildProcess, Promise<void>>();

export function terminateChild(
  child: ChildProcess,
  options: { termGraceMs?: number; killGraceMs?: number } = {},
): Promise<void> {
  const existing = terminatingChildren.get(child);
  if (existing) {
    return existing;
  }

  const termGraceMs = options.termGraceMs ?? TERM_GRACE_MS;
  const killGraceMs = options.killGraceMs ?? KILL_GRACE_MS;
  const spawned = child.pid !== undefined;

  const promise = new Promise<void>((resolveDone, rejectDone) => {
    if (hasChildExited(child)) {
      resolveDone();
      return;
    }

    let settled = false;
    let forceTimer: ReturnType<typeof setTimeout> | undefined;
    let killTimer: ReturnType<typeof setTimeout> | undefined;

    const cleanup = () => {
      if (forceTimer !== undefined) {
        clearTimeout(forceTimer);
        forceTimer = undefined;
      }
      if (killTimer !== undefined) {
        clearTimeout(killTimer);
        killTimer = undefined;
      }
      child.removeListener?.("exit", onExit);
    };

    const resolveClean = () => {
      if (settled) return;
      settled = true;
      cleanup();
      resolveDone();
    };

    const rejectFailure = (err: Error) => {
      if (settled) return;
      settled = true;
      cleanup();
      rejectDone(err);
    };

    const onExit = () => {
      resolveClean();
    };

    const handleSignalFailure = (signal: NodeJS.Signals, err?: unknown) => {
      if (hasChildExited(child)) {
        resolveClean();
        return;
      }
      if (!spawned) {
        // Child never spawned (pid === undefined, e.g. ENOENT spawn error): no OS process to kill.
        resolveClean();
        return;
      }
      const detail =
        err instanceof Error
          ? err.message
          : err !== undefined
            ? String(err)
            : "kill returned false";
      rejectFailure(
        new Error(`Failed to send ${signal} to cloudflared process (pid=${child.pid}): ${detail}`),
      );
    };

    child.once("exit", onExit);

    forceTimer = setTimeout(() => {
      forceTimer = undefined;
      if (hasChildExited(child)) {
        resolveClean();
        return;
      }
      let killSignaled: boolean | undefined;
      try {
        killSignaled = child.kill("SIGKILL");
      } catch (err) {
        handleSignalFailure("SIGKILL", err);
        return;
      }
      if (hasChildExited(child)) {
        resolveClean();
        return;
      }
      if (killSignaled === false) {
        handleSignalFailure("SIGKILL");
        return;
      }
      killTimer = setTimeout(() => {
        killTimer = undefined;
        if (hasChildExited(child)) {
          resolveClean();
          return;
        }
        rejectFailure(
          new Error(
            `Failed to confirm cloudflared process termination after SIGKILL${child.pid !== undefined ? ` (pid=${child.pid})` : ""}`,
          ),
        );
      }, killGraceMs);
    }, termGraceMs);

    let termSignaled: boolean | undefined;
    try {
      termSignaled = child.kill("SIGTERM");
    } catch (err) {
      handleSignalFailure("SIGTERM", err);
      return;
    }

    if (hasChildExited(child)) {
      resolveClean();
      return;
    }
    if (termSignaled === false) {
      handleSignalFailure("SIGTERM");
    }
  });

  const wrapped = promise.then(
    () => {
      destroyStdio(child);
    },
    (err) => {
      destroyStdio(child);
      // Clear cached promise on failure so callers can retry close()/terminateChild().
      if (terminatingChildren.get(child) === wrapped) {
        terminatingChildren.delete(child);
      }
      throw err;
    },
  );

  terminatingChildren.set(child, wrapped);
  return wrapped;
}

function isPromiseLike(value: unknown): value is PromiseLike<unknown> {
  return (
    value !== null &&
    (typeof value === "object" || typeof value === "function") &&
    typeof (value as PromiseLike<unknown>).then === "function"
  );
}

function buildCombinedTeardownError(
  primaryErr: unknown,
  teardownErr: unknown,
  retryCleanup: () => Promise<void>,
): TransportTeardownError {
  const primaryMsg = primaryErr instanceof Error ? primaryErr.message : String(primaryErr);
  const teardownMsg = teardownErr instanceof Error ? teardownErr.message : String(teardownErr);
  const combined = new Error(`${primaryMsg}\n${teardownMsg}`) as TransportTeardownError;
  combined.teardownFailed = true;
  combined.retryCleanup = retryCleanup;
  return combined;
}

async function failWithChildTeardown(
  err: unknown,
  cleanupChild: () => Promise<void>,
): Promise<never> {
  try {
    await cleanupChild();
  } catch (teardownErr) {
    throw buildCombinedTeardownError(err, teardownErr, cleanupChild);
  }
  throw err;
}

/**
 * Ephemeral Cloudflare Quick Tunnel adapter (`cloudflared tunnel --url ...`).
 * No account required, HTTPS/WSS out of the box, zero central persistence.
 */
export class CloudflareTunnelAdapter implements StreamTransportAdapter {
  readonly mode = "local_tunnel" as const;
  private readonly options: CloudflareTunnelOptions;

  constructor(options: CloudflareTunnelOptions = {}) {
    this.options = options;
  }

  async start(params: {
    localPort: number;
    streamId: string;
    expectedLocalPort?: number;
    signal?: AbortSignal;
    onSpawnedCleanup?: (cleanup: () => Promise<void>) => void;
  }): Promise<TransportHandle> {
    assertAllowedLocalPort(
      params.localPort,
      this.options.expectedLocalPort,
      params.expectedLocalPort,
    );
    if (params.signal?.aborted) {
      throw createAbortError(params.signal.reason);
    }
    const bin = resolveCloudflaredBinary({
      binaryPath: this.options.binaryPath,
      workspaceDir: this.options.workspaceDir,
    });

    if (!bin) {
      if (this.options.binaryPath !== undefined) {
        throw new Error(
          `Explicit cloudflared binaryPath is not an executable file: ${this.options.binaryPath}`,
        );
      }
      throw new Error(
        `cloudflared not found on PATH or at ${getLocalCloudflaredPath(this.options.workspaceDir)}. Run with --install-tunnel or install cloudflared.`,
      );
    }

    const args = [
      "tunnel",
      "--no-autoupdate",
      "--url",
      `http://127.0.0.1:${params.localPort}`,
    ];
    if (this.options.protocol) {
      args.push("--protocol", this.options.protocol);
    }

    const spawnFn = this.options.spawnImpl ?? spawn;
    const child = spawnFn(bin, args, {
      stdio: ["ignore", "pipe", "pipe"],
    });
    const cleanupChild = () => terminateChild(child, this.options.terminateOptions);

    let registrationPromise: Promise<unknown> | undefined;
    try {
      const registrationResult: unknown = params.onSpawnedCleanup?.(cleanupChild);
      if (isPromiseLike(registrationResult)) {
        registrationPromise = Promise.resolve(registrationResult);
      }
    } catch (err) {
      child.once?.("error", () => {});
      return await failWithChildTeardown(err, cleanupChild);
    }

    const timeoutMs = this.options.startupTimeoutMs ?? 20_000;

    const publicUrl = await new Promise<string>((resolveUrl, rejectUrl) => {
      let settled = false;
      let discoveredUrl: string | undefined;
      let registrationComplete = !registrationPromise;
      let timer: ReturnType<typeof setTimeout> | undefined;
      let diagnostics: TunnelDiagnosticLog | undefined;
      const streamCleanups: Array<() => void> = [];

      const detachStreamListeners = () => {
        for (const cleanup of streamCleanups.splice(0)) {
          cleanup();
        }
      };

      const detachProcessListeners = () => {
        detachStreamListeners();
        child.off("error", onError);
        child.off("exit", onExit);
      };

      const detachSignalListener = () => {
        try {
          params.signal?.removeEventListener("abort", onAbort);
        } catch {
          // ignore
        }
      };

      const clearStartupTimer = () => {
        if (timer !== undefined) {
          clearTimeout(timer);
          timer = undefined;
        }
      };

      const finishError = (err: unknown) => {
        if (settled) return;
        settled = true;
        clearStartupTimer();
        detachProcessListeners();
        detachSignalListener();
        void cleanupChild().then(
          () => rejectUrl(err),
          (teardownErr) => rejectUrl(buildCombinedTeardownError(err, teardownErr, cleanupChild)),
        );
      };

      const completeStartupIfReady = () => {
        if (settled || discoveredUrl === undefined || !registrationComplete) return;
        if (params.signal?.aborted) {
          finishError(createAbortError(params.signal.reason));
          return;
        }
        if (hasChildExited(child)) {
          finishError(
            new Error(
              `cloudflared exited during startup cleanup registration (code=${child.exitCode ?? "null"}, signal=${child.signalCode ?? "null"}).${formatDiagnosticSuffix()}`,
            ),
          );
          return;
        }
        settled = true;
        clearStartupTimer();
        detachProcessListeners();
        detachSignalListener();
        resolveUrl(discoveredUrl);
      };

      const finishSuccess = (url: string) => {
        if (settled || discoveredUrl !== undefined) return;
        discoveredUrl = url;
        detachStreamListeners();
        child.stdout?.resume();
        child.stderr?.resume();
        completeStartupIfReady();
      };

      const onAbort = () => {
        finishError(createAbortError(params.signal?.reason));
      };

      const formatDiagnosticSuffix = () => {
        const output = diagnostics?.format() ?? "";
        return output ? ` Output (redacted):\n${output}` : "";
      };

      const onError = (err: Error) => {
        finishError(new Error(`Failed to launch cloudflared: ${err.message}`));
      };

      const onExit = (code: number | null, signal: NodeJS.Signals | null) => {
        const message =
          discoveredUrl !== undefined
            ? `cloudflared exited during startup cleanup registration (code=${code ?? "null"}, signal=${signal ?? "null"}).${formatDiagnosticSuffix()}`
            : `cloudflared exited before publishing a URL (code=${code ?? "null"}, signal=${signal ?? "null"}).${formatDiagnosticSuffix()}`;
        finishError(new Error(message));
      };

      if (registrationPromise) {
        registrationPromise.then(
          () => {
            if (settled) return;
            registrationComplete = true;
            completeStartupIfReady();
          },
          (regErr) => {
            finishError(regErr);
          },
        );
      }

      try {
        diagnostics = new TunnelDiagnosticLog({ workspaceRoot: this.options.workspaceDir });

        const attachStream = (stream: NodeJS.ReadableStream | null | undefined) => {
          if (!stream) return;
          let streamClosed = false;
          const decoder = new StringDecoder("utf8");
          const streamDiagnostics = diagnostics!.createStreamCollector();
          let streamLogs = "";
          let priorPrefix = "";
          let priorActiveOuterUrl = false;
          let pendingUrl: string | undefined;

          const processText = (text: string) => {
            if (settled || discoveredUrl !== undefined || text.length === 0) return;
            streamDiagnostics.push(text);
            // Search each stream independently (never concatenate stdout with stderr) and require
            // a standalone, delimited hostname before resolving.
            const searchText = streamLogs + text;
            const activePriorPrefix = priorPrefix;
            const activePriorOuterUrl = priorActiveOuterUrl;
            if (searchText.length > MAX_LOG_CHARS) {
              const cutIndex = searchText.length - MAX_LOG_CHARS;
              const dropped = searchText.slice(0, cutIndex);
              priorActiveOuterUrl = computeTrailingActiveOuterUrl(
                dropped,
                priorPrefix,
                priorActiveOuterUrl,
              );
              priorPrefix = (priorPrefix + dropped).slice(-CF_PRIOR_PREFIX_CHARS);
              streamLogs = searchText.slice(cutIndex);
            } else {
              streamLogs = searchText;
            }
            const { delimited, pendingAtEnd } = scanTryCloudflareUrl(
              searchText,
              activePriorPrefix,
              activePriorOuterUrl,
            );
            if (delimited) {
              finishSuccess(delimited);
              return;
            }
            pendingUrl = pendingAtEnd;
          };

          const onChunk = (chunk: Buffer | Uint8Array | string) => {
            if (settled || discoveredUrl !== undefined) return;
            const text =
              typeof chunk === "string"
                ? decoder.end() + chunk
                : decoder.write(Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk));
            processText(text);
          };

          const onStreamEnd = () => {
            if (streamClosed) return;
            streamClosed = true;
            if (settled || discoveredUrl !== undefined) return;
            const flushed = decoder.end();
            if (flushed.length > 0) {
              processText(flushed);
              if (settled || discoveredUrl !== undefined) return;
            }
            if (pendingUrl) {
              finishSuccess(pendingUrl);
            }
          };

          stream.on("data", onChunk);
          stream.once("end", onStreamEnd);
          stream.once("close", onStreamEnd);

          streamCleanups.push(() => {
            stream.off("data", onChunk);
            stream.off("end", onStreamEnd);
            stream.off("close", onStreamEnd);
          });
        };

        timer = setTimeout(() => {
          finishError(
            new Error(
              discoveredUrl !== undefined
                ? `Timed out after ${timeoutMs}ms waiting for Cloudflare Quick Tunnel startup cleanup registration.`
                : `Timed out after ${timeoutMs}ms waiting for Cloudflare Quick Tunnel URL.${formatDiagnosticSuffix()}`,
            ),
          );
        }, timeoutMs);

        attachStream(child.stdout);
        attachStream(child.stderr);
        child.once("error", onError);
        child.once("exit", onExit);
        if (params.signal) {
          if (params.signal.aborted) {
            onAbort();
            return;
          }
          params.signal.addEventListener("abort", onAbort, { once: true });
        }
      } catch (setupErr) {
        child.once?.("error", () => {});
        finishError(setupErr);
      }
    });

    if (params.signal?.aborted) {
      return await failWithChildTeardown(createAbortError(params.signal.reason), cleanupChild);
    }

    return {
      mode: "local_tunnel",
      publicUrl,
      close: () => cleanupChild(),
    };
  }
}
