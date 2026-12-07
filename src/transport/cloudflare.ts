import { spawn, type ChildProcess } from "node:child_process";
import {
  chmodSync,
  existsSync,
  lstatSync,
  mkdirSync,
  renameSync,
  unlinkSync,
  writeFileSync,
} from "node:fs";
import { join, resolve } from "node:path";
import { normalizeNewlyCreatedPrivateDirectory } from "../server/host-meta.ts";
import type { StreamTransportAdapter, TransportHandle } from "./types.ts";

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
 * Ensures `<workspaceDir>/.peekfeed/bin` exists while creating `<workspaceDir>/.peekfeed`
 * with strict private `0700` permissions (and stripping any inherited setgid/special bits
 * when newly created under a setgid parent) so subsequent `host.json` publication in the
 * same workspace remains compatible with strict `0700` validation.
 */
export function ensureCloudflaredBinDirectory(workspaceDir = process.cwd()): string {
  const wsDir = resolve(workspaceDir);
  if (!existsSync(wsDir)) {
    mkdirSync(wsDir, { recursive: true });
  }

  const currentUid =
    process.platform !== "win32" && typeof process.getuid === "function"
      ? process.getuid()
      : undefined;

  const peekfeedDir = resolve(wsDir, ".peekfeed");
  let createdPeekfeedDir = false;
  try {
    mkdirSync(peekfeedDir, { mode: 0o700 });
    createdPeekfeedDir = true;
  } catch (err) {
    if ((err as NodeJS.ErrnoException)?.code !== "EEXIST") {
      throw err;
    }
  }

  let peekfeedStat = lstatSync(peekfeedDir);
  if (peekfeedStat.isSymbolicLink() || !peekfeedStat.isDirectory()) {
    throw new Error(`Refusing to install cloudflared into non-directory or symlink: ${peekfeedDir}`);
  }
  if (createdPeekfeedDir && currentUid !== undefined && (peekfeedStat.mode & 0o7777) !== 0o700) {
    peekfeedStat = normalizeNewlyCreatedPrivateDirectory(peekfeedDir, peekfeedStat, currentUid);
  }

  const binDir = resolve(peekfeedDir, "bin");
  let createdBinDir = false;
  try {
    mkdirSync(binDir, { mode: 0o700 });
    createdBinDir = true;
  } catch (err) {
    if ((err as NodeJS.ErrnoException)?.code !== "EEXIST") {
      throw err;
    }
  }

  let binStat = lstatSync(binDir);
  if (binStat.isSymbolicLink() || !binStat.isDirectory()) {
    throw new Error(`Refusing to install cloudflared into non-directory or symlink: ${binDir}`);
  }
  if (createdBinDir && currentUid !== undefined && (binStat.mode & 0o7777) !== 0o700) {
    binStat = normalizeNewlyCreatedPrivateDirectory(binDir, binStat, currentUid);
  }

  return binDir;
}

/**
 * Downloads the official cloudflared binary into `<workspaceDir>/.peekfeed/bin/cloudflared`
 * (gitignored, repo-local) without touching global system directories.
 */
export async function ensureCloudflaredBinary(options: {
  workspaceDir?: string;
  onLog?: (msg: string) => void;
  /** Optional custom fetch implementation (for deterministic synthetic tests). */
  fetchImpl?: typeof fetch;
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

  ensureCloudflaredBinDirectory(options.workspaceDir);
  const dest = getLocalCloudflaredPath(options.workspaceDir);
  const tmpDest = `${dest}.tmp-${process.pid}`;

  options.onLog?.(`[peekfeed] Downloading cloudflared to ${dest}...`);
  const fetchFn = options.fetchImpl ?? fetch;
  const res = await fetchFn(url, { redirect: "follow" });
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

function terminateChild(child: ChildProcess): Promise<void> {
  return new Promise((resolveDone) => {
    if (child.exitCode !== null || child.killed) {
      resolveDone();
      return;
    }

    const forceTimer = setTimeout(() => {
      try {
        child.kill("SIGKILL");
      } catch {
        // ignore
      }
      resolveDone();
    }, 2500);

    child.once("exit", () => {
      clearTimeout(forceTimer);
      resolveDone();
    });

    try {
      child.kill("SIGTERM");
    } catch {
      clearTimeout(forceTimer);
      resolveDone();
    }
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

  async start(params: { localPort: number; streamId: string; expectedLocalPort?: number }): Promise<TransportHandle> {
    const expectedPort = this.options.expectedLocalPort ?? params.expectedLocalPort;
    if (expectedPort !== undefined && params.localPort !== expectedPort) {
      throw new Error(
        `Refusing to tunnel port ${params.localPort}: only the guest-only listener port ${expectedPort} may be exposed.`,
      );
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

    const timeoutMs = this.options.startupTimeoutMs ?? 20_000;

    const publicUrl = await new Promise<string>((resolveUrl, rejectUrl) => {
      let settled = false;
      let capturedLogs = "";

      const finish = (err: Error | null, url?: string) => {
        if (settled) return;
        settled = true;
        clearTimeout(timer);
        if (err) {
          void terminateChild(child);
          rejectUrl(err);
        } else {
          resolveUrl(url!);
        }
      };

      const onChunk = (chunk: Buffer | string) => {
        const text = typeof chunk === "string" ? chunk : chunk.toString("utf8");
        capturedLogs = (capturedLogs + text).slice(-4000);
        const found = extractTryCloudflareUrl(text) ?? extractTryCloudflareUrl(capturedLogs);
        if (found) {
          finish(null, found);
        }
      };

      const timer = setTimeout(() => {
        finish(
          new Error(
            `Timed out after ${timeoutMs}ms waiting for Cloudflare Quick Tunnel URL. Output:\n${capturedLogs.trim()}`,
          ),
        );
      }, timeoutMs);

      child.stdout?.on("data", onChunk);
      child.stderr?.on("data", onChunk);
      child.once("error", (err) => {
        finish(new Error(`Failed to launch cloudflared: ${err.message}`));
      });
      child.once("exit", (code, signal) => {
        finish(
          new Error(
            `cloudflared exited before publishing a URL (code=${code ?? "null"}, signal=${signal ?? "null"}). Output:\n${capturedLogs.trim()}`,
          ),
        );
      });
    });

    let closed = false;
    return {
      mode: "local_tunnel",
      publicUrl,
      close: async () => {
        if (closed) return;
        closed = true;
        await terminateChild(child);
      },
    };
  }
}
