import { spawn, type ChildProcess } from "node:child_process";
import {
  accessSync,
  closeSync,
  constants,
  fchmodSync,
  fstatSync,
  lstatSync,
  mkdirSync,
  mkdtempSync,
  openSync,
  readlinkSync,
  realpathSync,
  renameSync,
  rmdirSync,
  statSync,
  unlinkSync,
  writeSync,
} from "node:fs";
import { dirname, isAbsolute, join, parse, resolve, sep as pathSep } from "node:path";
import { StringDecoder } from "node:string_decoder";
import { TunnelDiagnosticLog, type TunnelLiteralSecretMasker } from "./diagnostics.ts";
import type {
  PendingTransportHandle,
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
  /**
   * Untrusted target workspace directory being shared. Excluded from automatic `PATH` discovery
   * and used as the `workspaceRoot` for tunnel diagnostic path redaction.
   */
  targetWorkspaceDir?: string;
  /** Additional untrusted directories to exclude from automatic `PATH` discovery. */
  excludeDirs?: readonly string[];
  /** Optional literal-secret masker (e.g. workspace `.env` values) applied to tunnel diagnostics. */
  literalSecretMasker?: TunnelLiteralSecretMasker;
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
  /** Optional teardown timing overrides for deterministic unit tests. */
  terminateOptions?: {
    termGraceMs?: number;
    killGraceMs?: number;
    killWaitMs?: number;
    killImpl?: (pid: number, signal?: NodeJS.Signals | number) => unknown;
  };
}

export interface ResolveCloudflaredBinaryOptions {
  binaryPath?: string;
  workspaceDir?: string;
  targetWorkspaceDir?: string;
  excludeDirs?: readonly string[];
}

export interface EnsureCloudflaredBinaryOptions {
  workspaceDir?: string;
  targetWorkspaceDir?: string;
  excludeDirs?: readonly string[];
  onLog?: (msg: string) => void;
  signal?: AbortSignal;
  /** Optional test hook invoked after directory validation/fetch and right before staging. */
  onBeforeStage?: () => void;
  /** Optional test hook invoked after staging the downloaded binary and right before final rename. */
  onBeforeRename?: () => void;
}

const MAX_SYMLINK_EXPANSIONS = 40;

interface PinnedEntryIdentity {
  path: string;
  dev: number;
  ino: number;
}

function normalizePathForContainment(
  filePath: string,
  platform: NodeJS.Platform = process.platform,
): string {
  const resolved = resolve(filePath);
  return platform === "win32" ? resolved.toLowerCase() : resolved;
}

function isPathWithinRoot(
  candidate: string,
  root: string,
  platform: NodeJS.Platform = process.platform,
): boolean {
  const normCandidate = normalizePathForContainment(candidate, platform);
  const normRoot = normalizePathForContainment(root, platform);
  if (normCandidate === normRoot) {
    return true;
  }
  const rootWithSep = normRoot.endsWith(pathSep) ? normRoot : `${normRoot}${pathSep}`;
  return normCandidate.startsWith(rootWithSep);
}

function isWithinAnyRoot(
  candidate: string,
  roots: readonly string[],
  platform: NodeJS.Platform = process.platform,
): boolean {
  for (const root of roots) {
    if (isPathWithinRoot(candidate, root, platform)) {
      return true;
    }
  }
  return false;
}

function safeRealpath(filePath: string): string | undefined {
  try {
    return realpathSync(filePath);
  } catch {
    return undefined;
  }
}

function resolveWithExistingAncestorRealpath(filePath: string): string | undefined {
  const abs = resolve(filePath);
  const direct = safeRealpath(abs);
  if (direct) {
    return direct;
  }
  const tail: string[] = [];
  let cursor = abs;
  while (true) {
    const parent = dirname(cursor);
    if (parent === cursor) {
      return undefined;
    }
    const baseLen = parent.endsWith(pathSep) ? parent.length : parent.length + 1;
    tail.unshift(cursor.slice(baseLen));
    cursor = parent;
    const real = safeRealpath(cursor);
    if (real) {
      return resolve(real, ...tail);
    }
  }
}

function stripWin32ExtendedPrefix(linkTarget: string): string {
  if (process.platform !== "win32") {
    return linkTarget;
  }
  if (/^\\\\\?\\UNC\\/i.test(linkTarget)) {
    return `\\\\${linkTarget.slice(8)}`;
  }
  if (/^\\\\\?\\[A-Za-z]:[\\/]/.test(linkTarget)) {
    return linkTarget.slice(4);
  }
  return linkTarget;
}

function splitAbsolutePathSegments(absPath: string): { root: string; segments: string[] } {
  const parsed = parse(absPath);
  const rest = absPath.slice(parsed.root.length);
  const segments = rest
    .split(process.platform === "win32" ? /[\\/]+/ : /\/+/)
    .filter((seg) => seg.length > 0);
  return { root: parsed.root, segments };
}

function collectExcludedPathRoots(options: {
  workspaceDir?: string;
  targetWorkspaceDir?: string;
  excludeDirs?: readonly string[];
}): string[] {
  const rawDirs: string[] = [];
  try {
    rawDirs.push(process.cwd());
  } catch {
    // Ignore if cwd is unavailable.
  }
  if (options.workspaceDir && options.workspaceDir.trim().length > 0) {
    rawDirs.push(options.workspaceDir);
  }
  if (options.targetWorkspaceDir && options.targetWorkspaceDir.trim().length > 0) {
    rawDirs.push(options.targetWorkspaceDir);
  }
  if (options.excludeDirs) {
    for (const dir of options.excludeDirs) {
      if (dir && dir.trim().length > 0) {
        rawDirs.push(dir);
      }
    }
  }

  const roots = new Set<string>();
  for (const rawDir of rawDirs) {
    const resolved = resolve(rawDir);
    roots.add(resolved);
    const real = resolveWithExistingAncestorRealpath(resolved);
    if (real) {
      roots.add(real);
    }
  }
  return Array.from(roots);
}

/**
 * Returns `true` if `candidatePath` (its raw path, any traversed symlink segment along the path,
 * or its final resolved `realpath`) falls inside any excluded workspace root, or if symlink
 * traversal cannot be verified safely (fail closed).
 */
function pathTouchesAnyExcludedRoot(
  candidatePath: string,
  excludedRoots: readonly string[],
): boolean {
  if (excludedRoots.length === 0) {
    return false;
  }
  const resolvedCandidate = resolve(candidatePath);
  if (isWithinAnyRoot(resolvedCandidate, excludedRoots)) {
    return true;
  }

  const initial = splitAbsolutePathSegments(resolvedCandidate);
  let current = initial.root;
  const remaining = [...initial.segments];
  let symlinkExpansions = 0;

  while (remaining.length > 0) {
    const seg = remaining.shift()!;
    if (seg === "" || seg === ".") {
      continue;
    }
    if (seg === "..") {
      current = dirname(current);
      if (isWithinAnyRoot(current, excludedRoots)) {
        return true;
      }
      continue;
    }
    const next = join(current, seg);
    if (isWithinAnyRoot(next, excludedRoots)) {
      return true;
    }
    let stat: ReturnType<typeof lstatSync>;
    try {
      stat = lstatSync(next);
    } catch {
      return true;
    }
    if (stat.isSymbolicLink()) {
      symlinkExpansions += 1;
      if (symlinkExpansions > MAX_SYMLINK_EXPANSIONS) {
        return true;
      }
      let rawLinkTarget: string;
      try {
        rawLinkTarget = readlinkSync(next);
      } catch {
        return true;
      }
      const linkTarget = stripWin32ExtendedPrefix(rawLinkTarget);
      const isAbsLink = isAbsolutePathEntry(linkTarget);
      const resolvedTarget = isAbsLink ? resolve(linkTarget) : resolve(current, linkTarget);
      if (isWithinAnyRoot(resolvedTarget, excludedRoots)) {
        return true;
      }
      if (isAbsLink) {
        const targetParts = splitAbsolutePathSegments(linkTarget);
        current = targetParts.root;
        remaining.unshift(...targetParts.segments);
      } else {
        const relParts = linkTarget
          .split(process.platform === "win32" ? /[\\/]+/ : /\/+/)
          .filter((part) => part.length > 0);
        remaining.unshift(...relParts);
      }
    } else {
      current = next;
    }
  }

  if (isWithinAnyRoot(current, excludedRoots)) {
    return true;
  }
  const real = safeRealpath(resolvedCandidate);
  if (!real || isWithinAnyRoot(real, excludedRoots)) {
    return true;
  }
  return false;
}

function isTrustedLocalCloudflaredBinary(installRoot: string, localBin: string): boolean {
  const peekfeedDir = join(installRoot, ".peekfeed");
  const binDir = join(peekfeedDir, "bin");
  let pinnedChain: PinnedEntryIdentity[];
  try {
    pinnedChain = [
      verifyInstallDirectoryNoFollow(installRoot, {
        allowStickyWorldWritable: false,
      }),
      verifyInstallDirectoryNoFollow(peekfeedDir, {
        requireOwnedByCurrentUser: true,
        rejectGroupWritable: true,
      }),
      verifyInstallDirectoryNoFollow(binDir, {
        requireOwnedByCurrentUser: true,
        rejectGroupWritable: true,
      }),
    ];
  } catch {
    return false;
  }

  if (process.platform === "win32") {
    try {
      const stat = lstatSync(localBin);
      if (stat.isSymbolicLink() || !stat.isFile()) {
        return false;
      }
      return hasMatchingPinnedChain(pinnedChain) && hasMatchingPinnedIdentity(localBin, stat, "file");
    } catch {
      return false;
    }
  }

  const currentUid = typeof process.getuid === "function" ? process.getuid() : undefined;
  let fd: number | undefined;
  let binStat: ReturnType<typeof lstatSync>;
  try {
    try {
      fd = openSync(
        localBin,
        constants.O_RDONLY | (constants.O_NOFOLLOW ?? 0) | (constants.O_NONBLOCK ?? 0),
      );
      binStat = fstatSync(fd);
    } catch (err) {
      const code = (err as NodeJS.ErrnoException)?.code;
      if (code === "EACCES") {
        // Support execute-only (e.g. 0o111) regular binaries owned by current user without
        // following symlinks.
        binStat = lstatSync(localBin);
        if (binStat.isSymbolicLink()) {
          return false;
        }
      } else {
        return false;
      }
    } finally {
      if (fd !== undefined) {
        try {
          closeSync(fd);
        } catch {
          // ignore close error
        }
        fd = undefined;
      }
    }

    if (binStat.isSymbolicLink() || !binStat.isFile()) {
      return false;
    }
    if (currentUid !== undefined && binStat.uid !== currentUid) {
      return false;
    }
    // Reject group- or world-writable executables (matches installer permission policy).
    if ((binStat.mode & 0o022) !== 0) {
      return false;
    }

    accessSync(localBin, constants.X_OK);

    if (!hasMatchingPinnedChain(pinnedChain)) {
      return false;
    }
    const pathStat = lstatSync(localBin);
    if (
      pathStat.isSymbolicLink() ||
      !pathStat.isFile() ||
      pathStat.dev !== binStat.dev ||
      pathStat.ino !== binStat.ino ||
      (currentUid !== undefined && pathStat.uid !== currentUid) ||
      (pathStat.mode & 0o022) !== 0
    ) {
      return false;
    }
    return true;
  } catch {
    return false;
  }
}

function verifyInstallDirectoryNoFollow(
  dirPath: string,
  options: {
    requirePrivateMode?: boolean;
    requireOwnedByCurrentUser?: boolean;
    allowStickyWorldWritable?: boolean;
    rejectGroupWritable?: boolean;
  } = {},
): PinnedEntryIdentity {
  if (process.platform === "win32") {
    const stat = lstatSync(dirPath);
    if (stat.isSymbolicLink() || !stat.isDirectory()) {
      throw new Error(`Refusing to install cloudflared through non-directory or symlink: ${dirPath}`);
    }
    return { path: dirPath, dev: stat.dev, ino: stat.ino };
  }

  let fd: number | undefined;
  let fdStat: ReturnType<typeof fstatSync>;
  try {
    try {
      fd = openSync(
        dirPath,
        constants.O_RDONLY |
          (constants.O_DIRECTORY ?? 0) |
          (constants.O_NOFOLLOW ?? 0) |
          (constants.O_NONBLOCK ?? 0),
      );
    } catch (err) {
      const code = (err as NodeJS.ErrnoException)?.code;
      if (code === "ELOOP" || code === "ENOTDIR" || code === "EMLINK") {
        throw new Error(
          `Refusing to install cloudflared through non-directory or symlink: ${dirPath}`,
        );
      }
      throw err;
    }
    fdStat = fstatSync(fd);
    if (!fdStat.isDirectory()) {
      throw new Error(`Refusing to install cloudflared through non-directory or symlink: ${dirPath}`);
    }
    if (
      options.requireOwnedByCurrentUser &&
      typeof process.getuid === "function" &&
      fdStat.uid !== process.getuid()
    ) {
      throw new Error(
        `Refusing to install cloudflared in directory not owned by current user: ${dirPath}`,
      );
    }
    if (options.requirePrivateMode) {
      if ((fdStat.mode & 0o077) !== 0) {
        throw new Error(`Refusing to stage cloudflared in non-private directory: ${dirPath}`);
      }
    } else {
      const rejectGroupWritable =
        options.rejectGroupWritable ?? Boolean(options.requireOwnedByCurrentUser);
      const isWorldWritable = (fdStat.mode & 0o002) !== 0;
      const isGroupWritable = (fdStat.mode & 0o020) !== 0;
      const hasStickyBit = (fdStat.mode & 0o1000) !== 0;
      if (isWorldWritable && !(options.allowStickyWorldWritable && hasStickyBit)) {
        throw new Error(`Refusing to install cloudflared in world-writable directory: ${dirPath}`);
      }
      if (rejectGroupWritable && (isGroupWritable || isWorldWritable)) {
        throw new Error(`Refusing to install cloudflared in group-writable directory: ${dirPath}`);
      }
    }
  } finally {
    if (fd !== undefined) {
      try {
        closeSync(fd);
      } catch {
        // ignore close error
      }
    }
  }

  const pathStat = lstatSync(dirPath);
  if (
    pathStat.isSymbolicLink() ||
    !pathStat.isDirectory() ||
    pathStat.dev !== fdStat.dev ||
    pathStat.ino !== fdStat.ino
  ) {
    throw new Error(`Refusing to install cloudflared: directory identity changed at ${dirPath}`);
  }
  return { path: dirPath, dev: fdStat.dev, ino: fdStat.ino };
}

function hasMatchingPinnedIdentity(
  entryPath: string,
  expected: { dev: number; ino: number },
  kind: "directory" | "file",
): boolean {
  try {
    const stat = lstatSync(entryPath);
    if (stat.isSymbolicLink()) {
      return false;
    }
    if (kind === "directory" && !stat.isDirectory()) {
      return false;
    }
    if (kind === "file" && !stat.isFile()) {
      return false;
    }
    return stat.dev === expected.dev && stat.ino === expected.ino;
  } catch {
    return false;
  }
}

function assertPinnedIdentityUnchanged(
  expected: PinnedEntryIdentity,
  kind: "directory" | "file",
): void {
  if (!hasMatchingPinnedIdentity(expected.path, expected, kind)) {
    throw new Error(
      `Refusing to publish cloudflared: ${kind} identity changed or became symlink at ${expected.path}`,
    );
  }
}

function assertPinnedChainUnchanged(chain: readonly PinnedEntryIdentity[]): void {
  for (const entry of chain) {
    assertPinnedIdentityUnchanged(entry, "directory");
  }
}

function ensureInstallDirectorySegment(
  dirPath: string,
  verifyOptions: {
    requireOwnedByCurrentUser?: boolean;
    allowStickyWorldWritable?: boolean;
    rejectGroupWritable?: boolean;
  },
): PinnedEntryIdentity {
  try {
    return verifyInstallDirectoryNoFollow(dirPath, verifyOptions);
  } catch (err) {
    if ((err as NodeJS.ErrnoException)?.code !== "ENOENT") {
      throw err;
    }
    try {
      mkdirSync(dirPath, { mode: 0o700 });
    } catch (mkdirErr) {
      if ((mkdirErr as NodeJS.ErrnoException)?.code !== "EEXIST") {
        throw mkdirErr;
      }
    }
    return verifyInstallDirectoryNoFollow(dirPath, verifyOptions);
  }
}

function ensureInstallDirectoryChain(installRoot: string): PinnedEntryIdentity[] {
  const missingSegments: string[] = [];
  let cursor = installRoot;
  while (true) {
    try {
      lstatSync(cursor);
      break;
    } catch (err) {
      if ((err as NodeJS.ErrnoException)?.code !== "ENOENT") {
        throw err;
      }
      const parent = dirname(cursor);
      if (parent === cursor) {
        throw err;
      }
      missingSegments.unshift(cursor);
      cursor = parent;
    }
  }

  const pinnedChain: PinnedEntryIdentity[] = [];
  if (missingSegments.length === 0) {
    pinnedChain.push(
      verifyInstallDirectoryNoFollow(installRoot, {
        allowStickyWorldWritable: false,
      }),
    );
  } else {
    pinnedChain.push(
      verifyInstallDirectoryNoFollow(cursor, {
        allowStickyWorldWritable: true,
      }),
    );
    for (const segPath of missingSegments) {
      assertPinnedChainUnchanged(pinnedChain);
      pinnedChain.push(
        ensureInstallDirectorySegment(segPath, {
          requireOwnedByCurrentUser: true,
          rejectGroupWritable: true,
        }),
      );
    }
  }

  assertPinnedChainUnchanged(pinnedChain);
  const peekfeedDir = join(installRoot, ".peekfeed");
  pinnedChain.push(
    ensureInstallDirectorySegment(peekfeedDir, {
      requireOwnedByCurrentUser: true,
      rejectGroupWritable: true,
    }),
  );

  assertPinnedChainUnchanged(pinnedChain);
  const binDir = join(peekfeedDir, "bin");
  pinnedChain.push(
    ensureInstallDirectorySegment(binDir, {
      requireOwnedByCurrentUser: true,
      rejectGroupWritable: true,
    }),
  );

  return pinnedChain;
}

function hasMatchingPinnedChain(chain: readonly PinnedEntryIdentity[]): boolean {
  return chain.every((entry) => hasMatchingPinnedIdentity(entry.path, entry, "directory"));
}

function safeCleanupVerifiedStageDir(
  chain: readonly PinnedEntryIdentity[],
  stageDir: PinnedEntryIdentity | undefined,
  tmpFile: PinnedEntryIdentity | undefined,
): void {
  if (!stageDir || !hasMatchingPinnedChain(chain)) {
    return;
  }
  if (!hasMatchingPinnedIdentity(stageDir.path, stageDir, "directory")) {
    return;
  }
  if (tmpFile && hasMatchingPinnedIdentity(tmpFile.path, tmpFile, "file")) {
    if (
      hasMatchingPinnedChain(chain) &&
      hasMatchingPinnedIdentity(stageDir.path, stageDir, "directory")
    ) {
      try {
        unlinkSync(tmpFile.path);
      } catch {
        // ignore ENOENT or cleanup races
      }
    }
  }
  if (
    hasMatchingPinnedChain(chain) &&
    hasMatchingPinnedIdentity(stageDir.path, stageDir, "directory")
  ) {
    try {
      rmdirSync(stageDir.path);
    } catch {
      // ignore ENOENT / ENOTEMPTY / cleanup races
    }
  }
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

export function resolveCloudflaredBinary(
  options: ResolveCloudflaredBinaryOptions = {},
): string | undefined {
  if (options.binaryPath !== undefined) {
    if (options.binaryPath.trim().length === 0) {
      return undefined;
    }
    const resolved = resolve(options.binaryPath);
    return isExecutableFile(resolved) ? resolved : undefined;
  }

  const installRoot = resolve(options.workspaceDir ?? process.cwd());
  const localBin = getLocalCloudflaredPath(installRoot);
  if (isTrustedLocalCloudflaredBinary(installRoot, localBin)) {
    return localBin;
  }

  const excludedRoots = collectExcludedPathRoots(options);
  const pathEnv = process.env.PATH ?? "";
  const sep = process.platform === "win32" ? ";" : ":";
  const binName = process.platform === "win32" ? "cloudflared.exe" : "cloudflared";
  for (const dir of pathEnv.split(sep)) {
    // Reject empty and relative PATH entries (e.g. ".", "./bin") so automatic lookup
    // cannot select a cwd/workspace-supplied binary.
    if (!isAbsolutePathEntry(dir)) continue;
    const candidate = resolve(dir, binName);
    if (isWithinAnyRoot(candidate, excludedRoots)) continue;
    if (!isExecutableFile(candidate)) continue;
    if (pathTouchesAnyExcludedRoot(candidate, excludedRoots)) continue;
    return candidate;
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
export async function ensureCloudflaredBinary(
  options: EnsureCloudflaredBinaryOptions = {},
): Promise<string> {
  if (options.signal?.aborted) {
    throw createAbortError(options.signal.reason);
  }
  const existing = resolveCloudflaredBinary({
    workspaceDir: options.workspaceDir,
    targetWorkspaceDir: options.targetWorkspaceDir,
    excludeDirs: options.excludeDirs,
  });
  if (existing) {
    return existing;
  }

  const url = getCloudflaredDownloadUrl();
  if (url.endsWith(".tgz")) {
    throw new Error(
      `Please install cloudflared via Homebrew (brew install cloudflared) on macOS, or place the binary at ${getLocalCloudflaredPath(options.workspaceDir)}.`,
    );
  }

  const installRoot = resolve(options.workspaceDir ?? process.cwd());
  const dest = getLocalCloudflaredPath(installRoot);
  const destDir = dirname(dest);
  // Validate/create each segment without following symlinks and pin (dev, ino) before downloading.
  const pinnedChain = ensureInstallDirectoryChain(installRoot);

  options.onLog?.(`[peekfeed] Downloading cloudflared to ${dest}...`);
  const res = await fetch(url, { redirect: "follow", signal: options.signal });
  if (!res.ok) {
    throw new Error(`Failed to download cloudflared (${res.status} ${res.statusText})`);
  }

  const bytes = new Uint8Array(await res.arrayBuffer());
  options.onBeforeStage?.();
  // Re-verify the pinned install directory chain after async download before creating stageDir.
  assertPinnedChainUnchanged(pinnedChain);

  // Stage inside a private 0o700 directory under destDir and chmod via fd before closing
  // to avoid pathname/symlink replacement races before atomic renameSync.
  const stageDir = mkdtempSync(join(destDir, ".cloudflared-stage-"));
  let pinnedStageDir: PinnedEntryIdentity | undefined;
  let pinnedTmpFile: PinnedEntryIdentity | undefined;
  let renamed = false;
  let fd: number | undefined;
  try {
    assertPinnedChainUnchanged(pinnedChain);
    pinnedStageDir = verifyInstallDirectoryNoFollow(stageDir, {
      requirePrivateMode: true,
      requireOwnedByCurrentUser: true,
    });
    const tmpDest = join(stageDir, "cloudflared");
    const flags =
      constants.O_WRONLY |
      constants.O_CREAT |
      constants.O_EXCL |
      (constants.O_NOFOLLOW ?? 0);
    fd = openSync(tmpDest, flags, 0o700);
    const tmpStat = fstatSync(fd);
    if (!tmpStat.isFile()) {
      throw new Error(`Refusing to stage cloudflared into non-file: ${tmpDest}`);
    }
    pinnedTmpFile = { path: tmpDest, dev: tmpStat.dev, ino: tmpStat.ino };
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

    options.onBeforeRename?.();
    assertPinnedChainUnchanged(pinnedChain);
    assertPinnedIdentityUnchanged(pinnedStageDir, "directory");
    assertPinnedIdentityUnchanged(pinnedTmpFile, "file");
    try {
      const existingDest = lstatSync(dest);
      if (existingDest.isSymbolicLink()) {
        throw new Error(`Refusing to overwrite symlink destination: ${dest}`);
      }
    } catch (err) {
      if ((err as NodeJS.ErrnoException)?.code !== "ENOENT") {
        throw err;
      }
    }

    renameSync(tmpDest, dest);
    renamed = true;
  } finally {
    if (fd !== undefined) {
      try {
        closeSync(fd);
      } catch {
        // ignore close error
      }
    }
    safeCleanupVerifiedStageDir(
      pinnedChain,
      pinnedStageDir,
      renamed ? undefined : pinnedTmpFile,
    );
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

function isEsrchError(err: unknown): boolean {
  return (
    typeof err === "object" &&
    err !== null &&
    "code" in err &&
    (err as { code?: unknown }).code === "ESRCH"
  );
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

function destroyStdio(child: ChildProcess): void {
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

const CF_POLL_MS = 25;

export interface TerminateCloudflaredOptions {
  termGraceMs?: number;
  killGraceMs?: number;
  killWaitMs?: number;
  killImpl?: (pid: number, signal?: NodeJS.Signals | number) => unknown;
  /** When true, allows process.kill(pid, 0) liveness probes if no custom killImpl was supplied. */
  probeProcess?: boolean;
  /** Optional external exited-state predicate (e.g. when a fake child emitted close without exitCode). */
  isExited?: () => boolean;
}

const terminatingChildren = new WeakMap<ChildProcess, Promise<void>>();

export function terminateChild(
  child: ChildProcess,
  options: TerminateCloudflaredOptions = {},
): Promise<void> {
  const existing = terminatingChildren.get(child);
  if (existing) {
    return existing;
  }

  const termGraceMs = options.termGraceMs ?? TERM_GRACE_MS;
  const killGraceMs = options.killGraceMs ?? options.killWaitMs ?? KILL_GRACE_MS;
  const probeFn = options.killImpl ?? (options.probeProcess ? process.kill : undefined);
  const spawned = child.pid !== undefined;
  const checkExited = () => hasChildExited(child) || Boolean(options.isExited?.());

  const promise = new Promise<void>((resolveDone, rejectDone) => {
    if (checkExited()) {
      resolveDone();
      return;
    }

    let settled = false;
    let forceTimer: ReturnType<typeof setTimeout> | undefined;
    let killTimer: ReturnType<typeof setTimeout> | undefined;
    let pollInterval: ReturnType<typeof setInterval> | undefined;

    const cleanup = () => {
      if (forceTimer !== undefined) {
        clearTimeout(forceTimer);
        forceTimer = undefined;
      }
      if (killTimer !== undefined) {
        clearTimeout(killTimer);
        killTimer = undefined;
      }
      if (pollInterval !== undefined) {
        clearInterval(pollInterval);
        pollInterval = undefined;
      }
      child.removeListener?.("exit", onExit);
      child.removeListener?.("close", onExit);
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
      if (checkExited()) {
        resolveClean();
        return;
      }
      if (!spawned) {
        // Child never spawned (pid === undefined, e.g. ENOENT spawn error): no OS process to kill.
        resolveClean();
        return;
      }
      if (err !== undefined && isEsrchError(err)) {
        resolveClean();
        return;
      }
      if (err === undefined && probeFn && child.pid !== undefined) {
        try {
          if (probeChildAbsent(child.pid, probeFn)) {
            resolveClean();
            return;
          }
        } catch (probeErr) {
          const detail = probeErr instanceof Error ? probeErr.message : String(probeErr);
          rejectFailure(
            new Error(`Failed to send ${signal} to cloudflared process (pid=${child.pid}): ${detail}`),
          );
          return;
        }
      }
      const detail =
        err instanceof Error
          ? err.message
          : err !== undefined
            ? String(err)
            : `kill returned false (${signal} did not succeed and child is still alive)`;
      rejectFailure(
        new Error(`Failed to send ${signal} to cloudflared process (pid=${child.pid}): ${detail}`),
      );
    };

    child.once("exit", onExit);
    child.once("close", onExit);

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
      if (probeFn && child.pid !== undefined) {
        const checkAbsence = () => {
          if (settled) return;
          if (hasChildExited(child)) {
            resolveClean();
            return;
          }
          try {
            if (probeChildAbsent(child.pid!, probeFn)) {
              resolveClean();
            }
          } catch (probeErr) {
            const detail = probeErr instanceof Error ? probeErr.message : String(probeErr);
            rejectFailure(new Error(`Failed to confirm cloudflared termination: ${detail}`));
          }
        };
        checkAbsence();
        if (settled) return;
        pollInterval = setInterval(checkAbsence, CF_POLL_MS);
      }
      killTimer = setTimeout(() => {
        killTimer = undefined;
        if (hasChildExited(child)) {
          resolveClean();
          return;
        }
        if (probeFn && child.pid !== undefined) {
          try {
            if (probeChildAbsent(child.pid, probeFn)) {
              resolveClean();
              return;
            }
          } catch (probeErr) {
            const detail = probeErr instanceof Error ? probeErr.message : String(probeErr);
            rejectFailure(new Error(`Failed to confirm cloudflared termination: ${detail}`));
            return;
          }
        }
        rejectFailure(
          new Error(
            `Failed to confirm cloudflared process termination after SIGKILL: child remained alive after SIGKILL${child.pid !== undefined ? ` (pid=${child.pid})` : ""}`,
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

export function terminateCloudflaredChild(
  child: ChildProcess,
  opts: TerminateCloudflaredOptions = {},
): Promise<void> {
  return terminateChild(child, {
    ...opts,
    probeProcess: opts.probeProcess ?? true,
  });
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
  const combined = new Error(`${primaryMsg}\n${teardownMsg}`, {
    cause: primaryErr instanceof Error ? primaryErr : undefined,
  }) as TransportTeardownError;
  combined.teardownFailed = true;
  combined.retryCleanup = retryCleanup;
  combined.pendingHandle = { close: retryCleanup };
  combined.teardownError = teardownErr;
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
    onSpawnedCleanup?: (cleanup: () => Promise<void>) => void | Promise<void>;
    onPendingHandle?: (handle: PendingTransportHandle) => void | Promise<void>;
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
      targetWorkspaceDir: this.options.targetWorkspaceDir,
      excludeDirs: this.options.excludeDirs,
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
    let childExitedEarly = false;
    const terminateOpts: TerminateCloudflaredOptions = {
      termGraceMs: this.options.terminateOptions?.termGraceMs ?? this.options.termGraceMs,
      killGraceMs:
        this.options.terminateOptions?.killGraceMs ??
        this.options.terminateOptions?.killWaitMs ??
        this.options.killWaitMs,
      killImpl: this.options.terminateOptions?.killImpl ?? this.options.killImpl,
      probeProcess: !this.options.spawnImpl,
      isExited: () => childExitedEarly,
    };
    const cleanupChild = () => terminateChild(child, terminateOpts);
    const pendingHandle: PendingTransportHandle = { close: cleanupChild };

    const registrationPromises: Array<Promise<unknown>> = [];
    try {
      const spawnedRes: unknown = params.onSpawnedCleanup?.(cleanupChild);
      if (isPromiseLike(spawnedRes)) {
        registrationPromises.push(Promise.resolve(spawnedRes));
      }
      const pendingRes: unknown = params.onPendingHandle?.(pendingHandle);
      if (isPromiseLike(pendingRes)) {
        registrationPromises.push(Promise.resolve(pendingRes));
      }
    } catch (err) {
      child.once?.("error", () => {});
      return await failWithChildTeardown(err, cleanupChild);
    }
    const registrationPromise =
      registrationPromises.length > 0 ? Promise.all(registrationPromises) : undefined;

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

      const ignoreLateChildError = () => {
        // Prevent late spawn errors emitted during teardown from crashing as unhandled events.
      };

      const detachProcessListeners = () => {
        detachStreamListeners();
        child.on("error", ignoreLateChildError);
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
          () => {
            child.off("error", ignoreLateChildError);
            rejectUrl(err);
          },
          (teardownErr) => {
            child.off("error", ignoreLateChildError);
            rejectUrl(buildCombinedTeardownError(err, teardownErr, cleanupChild));
          },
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
              `cloudflared exited during startup cleanup registration (exited before publishing) (code=${child.exitCode ?? "null"}, signal=${child.signalCode ?? "null"}).${formatDiagnosticSuffix()}`,
            ),
          );
          return;
        }
        settled = true;
        clearStartupTimer();
        detachProcessListeners();
        child.off("error", ignoreLateChildError);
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
        childExitedEarly = true;
        const message =
          discoveredUrl !== undefined
            ? `cloudflared exited during startup cleanup registration (exited before publishing) (code=${code ?? "null"}, signal=${signal ?? "null"}).${formatDiagnosticSuffix()}`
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
        diagnostics = new TunnelDiagnosticLog({
          workspaceRoot: this.options.targetWorkspaceDir ?? this.options.workspaceDir,
          literalSecretMasker: this.options.literalSecretMasker,
          continueAfterOversizedLine: true,
        });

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
            streamDiagnostics.flush();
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
