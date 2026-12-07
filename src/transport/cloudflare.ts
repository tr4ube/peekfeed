import { spawn, type ChildProcess } from "node:child_process";
import { chmodSync, existsSync, mkdirSync, renameSync, unlinkSync, writeFileSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { createDiagnosticLogBuffer } from "./command.ts";
import type {
  PendingTransportHandle,
  StreamTransportAdapter,
  TransportErrorWithPendingHandle,
  TransportHandle,
} from "./types.ts";

const TRY_CLOUDFLARE_URL_RE = /https:\/\/[a-z0-9-]+\.trycloudflare\.com/i;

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
  /** Optional custom process probe/signal implementation (for deterministic unit tests). */
  killImpl?: (pid: number, signal?: NodeJS.Signals | number) => unknown;
  /** Override SIGTERM grace window in ms for teardown (defaults to 2500ms). */
  termGraceMs?: number;
  /** Override post-SIGKILL exit confirmation window in ms for teardown (defaults to 1000ms). */
  killWaitMs?: number;
  /**
   * When set, `start()` refuses any `localPort` other than this one. Pin it to the guest-only
   * (L2) listener port so the never-tunneled host-control listener (L1) can't be exposed.
   */
  expectedLocalPort?: number;
}

export function getLocalCloudflaredPath(workspaceDir = process.cwd()): string {
  const ext = process.platform === "win32" ? ".exe" : "";
  return resolve(workspaceDir, ".peekfeed", "bin", `cloudflared${ext}`);
}

export function resolveCloudflaredBinary(options: {
  binaryPath?: string;
  workspaceDir?: string;
} = {}): string | undefined {
  if (options.binaryPath) {
    return existsSync(options.binaryPath) ? options.binaryPath : undefined;
  }

  const localBin = getLocalCloudflaredPath(options.workspaceDir);
  if (existsSync(localBin)) {
    return localBin;
  }

  const pathEnv = process.env.PATH ?? "";
  const sep = process.platform === "win32" ? ";" : ":";
  const binName = process.platform === "win32" ? "cloudflared.exe" : "cloudflared";
  for (const dir of pathEnv.split(sep)) {
    if (!dir) continue;
    const candidate = join(dir, binName);
    if (existsSync(candidate)) {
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
} = {}): Promise<string> {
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
  mkdirSync(dirname(dest), { recursive: true });
  const tmpDest = `${dest}.tmp-${process.pid}`;

  options.onLog?.(`[peekfeed] Downloading cloudflared to ${dest}...`);
  const res = await fetch(url, { redirect: "follow" });
  if (!res.ok) {
    throw new Error(`Failed to download cloudflared (${res.status} ${res.statusText})`);
  }

  const bytes = new Uint8Array(await res.arrayBuffer());
  writeFileSync(tmpDest, bytes);
  chmodSync(tmpDest, 0o755);
  try {
    renameSync(tmpDest, dest);
  } catch (err) {
    try {
      unlinkSync(tmpDest);
    } catch {
      // ignore cleanup error
    }
    throw err;
  }
  options.onLog?.(`[peekfeed] cloudflared ready at ${dest}`);
  return dest;
}

export function extractTryCloudflareUrl(output: string): string | undefined {
  const match = output.match(TRY_CLOUDFLARE_URL_RE);
  return match?.[0];
}

const CF_TERM_GRACE_MS = 2500;
const CF_KILL_WAIT_MS = 1000;
const CF_POLL_MS = 25;

export interface TerminateCloudflaredOptions {
  termGraceMs?: number;
  killWaitMs?: number;
  killImpl?: (pid: number, signal?: NodeJS.Signals | number) => unknown;
}

function isEsrchError(err: unknown): boolean {
  return (
    typeof err === "object" &&
    err !== null &&
    "code" in err &&
    (err as { code?: unknown }).code === "ESRCH"
  );
}

function isChildExited(child: ChildProcess): boolean {
  return child.exitCode !== null || !!child.signalCode;
}

function probeChildAbsent(
  pid: number,
  killFn: (pid: number, signal?: NodeJS.Signals | number) => unknown,
): boolean {
  try {
    killFn(pid, 0);
    return false;
  } catch (err) {
    if (isEsrchError(err)) {
      return true;
    }
    throw err;
  }
}

function destroyChildStdio(child: ChildProcess): void {
  const streams = new Set<unknown>([
    child.stdout,
    child.stderr,
    child.stdin,
    ...(Array.isArray(child.stdio) ? child.stdio : []),
  ]);
  for (const stream of streams) {
    try {
      if (stream && typeof (stream as { destroy?: () => void }).destroy === "function") {
        (stream as { destroy: () => void }).destroy();
      }
    } catch {
      // ignore
    }
  }
}

export function terminateCloudflaredChild(
  child: ChildProcess,
  opts: TerminateCloudflaredOptions = {},
): Promise<void> {
  const termGraceMs = opts.termGraceMs ?? CF_TERM_GRACE_MS;
  const killWaitMs = opts.killWaitMs ?? CF_KILL_WAIT_MS;
  const killFn = opts.killImpl ?? process.kill;

  return new Promise<void>((resolveDone, rejectDone) => {
    if (isChildExited(child)) {
      destroyChildStdio(child);
      resolveDone();
      return;
    }

    let settled = false;
    let forceTimer: ReturnType<typeof setTimeout> | undefined;
    let killWaitTimer: ReturnType<typeof setTimeout> | undefined;
    let pollInterval: ReturnType<typeof setInterval> | undefined;

    const cleanup = () => {
      if (forceTimer) {
        clearTimeout(forceTimer);
        forceTimer = undefined;
      }
      if (killWaitTimer) {
        clearTimeout(killWaitTimer);
        killWaitTimer = undefined;
      }
      if (pollInterval) {
        clearInterval(pollInterval);
        pollInterval = undefined;
      }
      child.off?.("exit", onTerminated);
      child.off?.("close", onTerminated);
    };

    const finishSuccess = () => {
      if (settled) return;
      settled = true;
      cleanup();
      destroyChildStdio(child);
      resolveDone();
    };

    const finishError = (err: Error) => {
      if (settled) return;
      settled = true;
      cleanup();
      rejectDone(err);
    };

    const onTerminated = () => {
      finishSuccess();
    };

    const confirmAbsentOrReject = (signalName: "SIGTERM" | "SIGKILL") => {
      if (isChildExited(child)) {
        finishSuccess();
        return;
      }
      if (child.pid !== undefined) {
        try {
          if (probeChildAbsent(child.pid, killFn)) {
            finishSuccess();
            return;
          }
        } catch (err) {
          const detail = err instanceof Error ? err.message : String(err);
          finishError(new Error(`Failed to terminate cloudflared process (${signalName}): ${detail}`));
          return;
        }
      }
      finishError(
        new Error(
          `Failed to terminate cloudflared process (${signalName} did not succeed and child is still alive)`,
        ),
      );
    };

    const sendSignal = (signalName: "SIGTERM" | "SIGKILL"): boolean => {
      try {
        const signaled = child.kill(signalName);
        if (!signaled) {
          confirmAbsentOrReject(signalName);
          return false;
        }
        if (isChildExited(child)) {
          finishSuccess();
          return false;
        }
        return true;
      } catch (err) {
        if (isEsrchError(err)) {
          finishSuccess();
          return false;
        }
        const detail = err instanceof Error ? err.message : String(err);
        finishError(new Error(`Failed to terminate cloudflared process (${signalName}): ${detail}`));
        return false;
      }
    };

    const startPostKillWait = () => {
      if (settled) return;
      if (isChildExited(child)) {
        finishSuccess();
        return;
      }
      if (child.pid !== undefined) {
        const checkAbsence = () => {
          if (settled) return;
          if (isChildExited(child)) {
            finishSuccess();
            return;
          }
          try {
            if (probeChildAbsent(child.pid!, killFn)) {
              finishSuccess();
            }
          } catch (err) {
            const detail = err instanceof Error ? err.message : String(err);
            finishError(new Error(`Failed to confirm cloudflared termination: ${detail}`));
          }
        };
        checkAbsence();
        if (settled) return;
        pollInterval = setInterval(checkAbsence, CF_POLL_MS);
      }
      killWaitTimer = setTimeout(() => {
        if (isChildExited(child)) {
          finishSuccess();
          return;
        }
        if (child.pid !== undefined) {
          try {
            if (probeChildAbsent(child.pid, killFn)) {
              finishSuccess();
              return;
            }
          } catch (err) {
            const detail = err instanceof Error ? err.message : String(err);
            finishError(new Error(`Failed to confirm cloudflared termination: ${detail}`));
            return;
          }
        }
        finishError(
          new Error("Failed to terminate cloudflared process: child remained alive after SIGKILL"),
        );
      }, killWaitMs);
    };

    child.once("exit", onTerminated);
    child.once("close", onTerminated);

    if (!sendSignal("SIGTERM")) {
      return;
    }

    forceTimer = setTimeout(() => {
      if (settled) return;
      if (isChildExited(child)) {
        finishSuccess();
        return;
      }
      if (!sendSignal("SIGKILL")) {
        return;
      }
      startPostKillWait();
    }, termGraceMs);
  });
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
    onPendingHandle?: (handle: PendingTransportHandle) => void | Promise<void>;
  }): Promise<TransportHandle> {
    const expectedPort = this.options.expectedLocalPort ?? params.expectedLocalPort;
    if (expectedPort !== undefined && params.localPort !== expectedPort) {
      throw new Error(
        `Refusing to tunnel port ${params.localPort}: only the guest-only listener port ${expectedPort} may be exposed.`,
      );
    }
    if (params.signal?.aborted) {
      throw new Error("Cloudflare Quick Tunnel startup aborted");
    }
    const bin =
      this.options.binaryPath ??
      resolveCloudflaredBinary({ workspaceDir: this.options.workspaceDir });

    if (!bin) {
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

    let spawnFailed = false;
    let childExited = false;
    child.once("exit", () => {
      childExited = true;
    });
    child.once("close", () => {
      childExited = true;
    });
    let closePromise: Promise<void> | undefined;
    const closeChild = () => {
      if (!closePromise) {
        if (childExited || (spawnFailed && child.pid === undefined)) {
          destroyChildStdio(child);
          closePromise = Promise.resolve();
        } else {
          const attempt = terminateCloudflaredChild(child, {
            termGraceMs: this.options.termGraceMs,
            killWaitMs: this.options.killWaitMs,
            killImpl: this.options.killImpl,
          }).catch((err) => {
            if (closePromise === attempt) {
              closePromise = undefined;
            }
            throw err;
          });
          closePromise = attempt;
        }
      }
      return closePromise;
    };
    const pendingHandle: PendingTransportHandle = { close: closeChild };
    const timeoutMs = this.options.startupTimeoutMs ?? 20_000;

    const toError = (err: unknown): Error =>
      err instanceof Error ? err : new Error(String(err));

    const buildTeardownFailureError = (
      causeErr: Error,
      teardownErr: unknown,
    ): TransportErrorWithPendingHandle => {
      const teardownMessage =
        teardownErr instanceof Error ? teardownErr.message : String(teardownErr);
      const combined = new Error(`${causeErr.message}\n${teardownMessage}`, {
        cause: causeErr,
      }) as TransportErrorWithPendingHandle;
      combined.pendingHandle = pendingHandle;
      combined.teardownError = teardownErr;
      return combined;
    };

    const publicUrl = await new Promise<string>((resolveUrl, rejectUrl) => {
      let settled = false;
      let startupDetached = false;
      let registrationPending = false;
      let pendingResolvedUrl: string | undefined;
      let capturedLogs = "";
      const stdoutDiag = createDiagnosticLogBuffer();
      const stderrDiag = createDiagnosticLogBuffer();
      const getDiagnosticOutput = () =>
        [stdoutDiag.getSanitized(), stderrDiag.getSanitized()]
          .filter((part) => part.length > 0)
          .join("\n");

      const ignoreLateChildError = () => {
        // Prevent late spawn errors emitted during teardown from crashing as unhandled events.
      };

      const onAbort = () => {
        finish(new Error("Cloudflare Quick Tunnel startup aborted"));
      };

      const onChildError = (err: Error) => {
        if (child.pid === undefined) {
          spawnFailed = true;
        }
        finish(new Error(`Failed to launch cloudflared: ${err.message}`));
      };

      const onChildExit = (code: number | null, signal: NodeJS.Signals | null) => {
        finish(
          new Error(
            `cloudflared exited before publishing a URL (code=${code ?? "null"}, signal=${signal ?? "null"}). Output:\n${getDiagnosticOutput()}`,
          ),
        );
      };

      const detachStartupListeners = () => {
        if (startupDetached) return;
        startupDetached = true;
        clearTimeout(timer);
        params.signal?.removeEventListener("abort", onAbort);
        child.stdout?.off("data", onStdoutChunk);
        child.stderr?.off("data", onStderrChunk);
        child.off("exit", onChildExit);
        // Keep a no-op error listener attached before removing onChildError so any late
        // error emitted during teardown cannot become an unhandled EventEmitter error.
        child.on("error", ignoreLateChildError);
        child.off("error", onChildError);
      };

      const completeSuccess = (url: string) => {
        if (settled) return;
        settled = true;
        detachStartupListeners();
        child.off("error", ignoreLateChildError);
        child.stdout?.resume();
        child.stderr?.resume();
        resolveUrl(url);
      };

      const finish = (err: Error | null, url?: string) => {
        if (settled) return;
        if (err) {
          settled = true;
          detachStartupListeners();
          void closeChild().then(
            () => rejectUrl(err),
            (teardownErr) => rejectUrl(buildTeardownFailureError(err, teardownErr)),
          );
        } else if (registrationPending) {
          if (pendingResolvedUrl === undefined) {
            pendingResolvedUrl = url!;
          }
        } else {
          completeSuccess(url!);
        }
      };

      const handleChunk = (
        diag: ReturnType<typeof createDiagnosticLogBuffer>,
        chunk: Buffer | string,
      ) => {
        if (settled || startupDetached) return;
        const text = typeof chunk === "string" ? chunk : chunk.toString("utf8");
        diag.append(text);
        if (pendingResolvedUrl !== undefined) {
          return;
        }
        capturedLogs = (capturedLogs + text).slice(-4000);
        const found = extractTryCloudflareUrl(text) ?? extractTryCloudflareUrl(capturedLogs);
        if (found) {
          finish(null, found);
        }
      };
      const onStdoutChunk = (chunk: Buffer | string) => handleChunk(stdoutDiag, chunk);
      const onStderrChunk = (chunk: Buffer | string) => handleChunk(stderrDiag, chunk);

      const timer = setTimeout(() => {
        const waitingFor =
          pendingResolvedUrl !== undefined
            ? "Cloudflare Quick Tunnel handle registration"
            : "Cloudflare Quick Tunnel URL";
        finish(
          new Error(
            `Timed out after ${timeoutMs}ms waiting for ${waitingFor}. Output:\n${getDiagnosticOutput()}`,
          ),
        );
      }, timeoutMs);

      child.once("error", onChildError);
      child.once("exit", onChildExit);

      if (params.onPendingHandle) {
        let regResult: unknown;
        try {
          regResult = params.onPendingHandle(pendingHandle);
        } catch (regErr) {
          finish(toError(regErr));
          return;
        }
        if (
          regResult !== null &&
          (typeof regResult === "object" || typeof regResult === "function") &&
          typeof (regResult as PromiseLike<unknown>).then === "function"
        ) {
          registrationPending = true;
          Promise.resolve(regResult).then(
            () => {
              registrationPending = false;
              if (settled) return;
              if (params.signal?.aborted) {
                onAbort();
                return;
              }
              if (child.exitCode !== null || child.signalCode !== null) {
                onChildExit(child.exitCode, child.signalCode);
                return;
              }
              if (pendingResolvedUrl !== undefined) {
                completeSuccess(pendingResolvedUrl);
              }
            },
            (regErr) => {
              registrationPending = false;
              finish(toError(regErr));
            },
          );
        }
      }

      if (params.signal) {
        if (params.signal.aborted) {
          onAbort();
          return;
        }
        params.signal.addEventListener("abort", onAbort, { once: true });
      }

      child.stdout?.on("data", onStdoutChunk);
      child.stderr?.on("data", onStderrChunk);
    });

    return {
      mode: "local_tunnel",
      publicUrl,
      close: closeChild,
    };
  }
}
