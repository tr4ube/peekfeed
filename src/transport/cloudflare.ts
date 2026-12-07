import { spawn, type ChildProcess } from "node:child_process";
import { randomBytes } from "node:crypto";
import {
  closeSync,
  constants,
  existsSync,
  fchmodSync,
  fstatSync,
  lstatSync,
  mkdirSync,
  openSync,
  readlinkSync,
  realpathSync,
  renameSync,
  statSync,
  unlinkSync,
  writeSync,
  type Stats,
} from "node:fs";
import { basename, dirname, resolve } from "node:path";
import { normalizeNewlyCreatedPrivateDirectory } from "../server/host-meta.ts";
import type { StreamTransportAdapter, TransportHandle } from "./types.ts";

const TRY_CLOUDFLARE_URL_RE = /https:\/\/[a-z0-9-]+\.trycloudflare\.com/i;
const ALLOWED_LEGACY_INSTALL_DIR_MODES = new Set([0o755, 0o750]);
const MAX_SYMLINK_HOPS = 40;
const DEFAULT_TERM_GRACE_MS = 1000;
const DEFAULT_KILL_WAIT_MS = 1000;
const TERMINATE_POLL_MS = 25;

export class TunnelTerminationError extends Error {
  readonly code = "TUNNEL_TERMINATION_FAILED" as const;
  constructor(message: string, options?: { cause?: unknown }) {
    super(message, options);
    this.name = "TunnelTerminationError";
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
  /** Optional SIGTERM grace window (ms) before escalating to SIGKILL during teardown. */
  termGraceMs?: number;
  /** Optional post-SIGKILL wait window (ms) before failing teardown. */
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

interface RejectedWorkspaceBinMatcher {
  matches(candidatePath: string): boolean;
}

function normalizePathKey(filePath: string): string {
  return process.platform === "win32" ? filePath.toLowerCase() : filePath;
}

function tryRealpath(filePath: string): string | undefined {
  try {
    return realpathSync.native(filePath);
  } catch {
    return undefined;
  }
}

function tryLstat(filePath: string): Stats | undefined {
  try {
    return lstatSync(filePath);
  } catch {
    return undefined;
  }
}

function tryStat(filePath: string): Stats | undefined {
  try {
    return statSync(filePath);
  } catch {
    return undefined;
  }
}

function tryReadlink(filePath: string): string | undefined {
  try {
    return readlinkSync(filePath);
  } catch {
    return undefined;
  }
}

function sameFileId(a: Stats, b: Stats): boolean {
  return a.dev === b.dev && a.ino === b.ino;
}

function matchesRejectedDirChain(
  startDir: string,
  expectedPaths: Set<string>,
  expectedLstat: Stats | undefined,
  expectedRealKey: string | undefined,
): boolean {
  let curDir = resolve(startDir);
  const visited = new Set<string>();
  let hops = 0;

  while (true) {
    if (expectedPaths.has(normalizePathKey(curDir))) {
      return true;
    }

    const curLstat = tryLstat(curDir);
    if (curLstat && expectedLstat && sameFileId(curLstat, expectedLstat)) {
      return true;
    }

    if (expectedRealKey) {
      const curReal = tryRealpath(curDir);
      if (curReal && normalizePathKey(curReal) === expectedRealKey) {
        return true;
      }
    }

    if (!curLstat?.isSymbolicLink()) {
      return false;
    }

    const visitKey = `${curLstat.dev}:${curLstat.ino}`;
    if (visited.has(visitKey) || hops >= MAX_SYMLINK_HOPS) {
      return true;
    }
    visited.add(visitKey);
    hops += 1;

    const linkTarget = tryReadlink(curDir);
    if (linkTarget === undefined) {
      return false;
    }
    curDir = resolve(dirname(curDir), linkTarget);
  }
}

/**
 * Builds a matcher identifying any `PATH` candidate that refers to (or traverses/resolves into)
 * a workspace `.peekfeed/bin/cloudflared` location that failed safety validation, while
 * still allowing independent legitimate `cloudflared` installations elsewhere on `PATH`.
 */
function buildRejectedWorkspaceBinMatcher(
  workspaceDir: string | undefined,
  localBin: string,
): RejectedWorkspaceBinMatcher {
  const wsDir = resolve(workspaceDir ?? process.cwd());
  const peekfeedDir = resolve(wsDir, ".peekfeed");
  const binDir = resolve(peekfeedDir, "bin");
  const resolvedLocalBin = resolve(localBin);
  const binName = basename(resolvedLocalBin);

  const rejectedPaths = new Set<string>([normalizePathKey(resolvedLocalBin)]);
  const rejectedBinDirPaths = new Set<string>([normalizePathKey(binDir)]);
  const rejectedPeekfeedDirPaths = new Set<string>([normalizePathKey(peekfeedDir)]);
  const canonicalWsDir = tryRealpath(wsDir);
  if (canonicalWsDir) {
    const canonicalPeekfeedDir = resolve(canonicalWsDir, ".peekfeed");
    const canonicalBinDir = resolve(canonicalPeekfeedDir, "bin");
    rejectedPeekfeedDirPaths.add(normalizePathKey(canonicalPeekfeedDir));
    rejectedBinDirPaths.add(normalizePathKey(canonicalBinDir));
    rejectedPaths.add(normalizePathKey(resolve(canonicalBinDir, binName)));
  }

  const peekfeedLstat = tryLstat(peekfeedDir);
  const peekfeedIsSymlink = peekfeedLstat?.isSymbolicLink() === true;
  const binDirLstat = !peekfeedIsSymlink ? tryLstat(binDir) : undefined;
  const binDirIsSymlink = binDirLstat?.isSymbolicLink() === true;
  const localBinLstat = !peekfeedIsSymlink && !binDirIsSymlink ? tryLstat(resolvedLocalBin) : undefined;
  const localBinIsSymlink = localBinLstat?.isSymbolicLink() === true;

  // Only match by canonical realpath when `.peekfeed` and `.peekfeed/bin` are real directories
  // (not symlinks pointing at an independent system bin dir such as `/usr/local/bin`).
  const rejectedBinDirReal =
    !peekfeedIsSymlink && !binDirIsSymlink ? tryRealpath(binDir) : undefined;
  const rejectedBinDirRealKey = rejectedBinDirReal ? normalizePathKey(rejectedBinDirReal) : undefined;
  const rejectedLocalBinReal =
    !peekfeedIsSymlink && !binDirIsSymlink && !localBinIsSymlink
      ? tryRealpath(resolvedLocalBin)
      : undefined;
  const rejectedLocalBinRealKey = rejectedLocalBinReal
    ? normalizePathKey(rejectedLocalBinReal)
    : undefined;
  const rejectedLocalBinFile =
    localBinLstat !== undefined
      ? { stat: localBinLstat, isSymlink: localBinIsSymlink }
      : undefined;

  return {
    matches(candidatePath: string): boolean {
      let curPath = resolve(candidatePath);
      const visited = new Set<string>();
      let hops = 0;

      while (true) {
        if (rejectedPaths.has(normalizePathKey(curPath))) {
          return true;
        }

        const curDir = dirname(curPath);
        if (
          matchesRejectedDirChain(curDir, rejectedBinDirPaths, binDirLstat, rejectedBinDirRealKey)
        ) {
          return true;
        }

        const curParentDir = dirname(curDir);
        if (
          matchesRejectedDirChain(curParentDir, rejectedPeekfeedDirPaths, peekfeedLstat, undefined)
        ) {
          return true;
        }

        const curLstat = tryLstat(curPath);
        if (rejectedLocalBinFile && curLstat && sameFileId(curLstat, rejectedLocalBinFile.stat)) {
          return true;
        }

        if (rejectedLocalBinRealKey) {
          const curReal = tryRealpath(curPath);
          if (curReal && normalizePathKey(curReal) === rejectedLocalBinRealKey) {
            return true;
          }
        }

        if (rejectedLocalBinFile && !rejectedLocalBinFile.isSymlink) {
          const curStat = tryStat(curPath);
          if (curStat && sameFileId(curStat, rejectedLocalBinFile.stat)) {
            return true;
          }
        }

        if (!curLstat?.isSymbolicLink()) {
          return false;
        }

        const visitKey = `${curLstat.dev}:${curLstat.ino}`;
        if (visited.has(visitKey) || hops >= MAX_SYMLINK_HOPS) {
          return true;
        }
        visited.add(visitKey);
        hops += 1;

        const linkTarget = tryReadlink(curPath);
        if (linkTarget === undefined) {
          return false;
        }
        curPath = resolve(curDir, linkTarget);
      }
    },
  };
}

function resolveCloudflaredBinaryOnPath(
  rejectedWorkspaceBin?: RejectedWorkspaceBinMatcher,
): string | undefined {
  const pathEnv = process.env.PATH ?? "";
  const sep = process.platform === "win32" ? ";" : ":";
  const binName = process.platform === "win32" ? "cloudflared.exe" : "cloudflared";
  for (const dir of pathEnv.split(sep)) {
    if (!dir) continue;
    const candidate = resolve(dir, binName);
    if (!existsSync(candidate)) {
      continue;
    }
    if (rejectedWorkspaceBin?.matches(candidate)) {
      continue;
    }
    return candidate;
  }
  return undefined;
}

export function resolveCloudflaredBinary(options: {
  binaryPath?: string;
  workspaceDir?: string;
} = {}): string | undefined {
  if (options.binaryPath) {
    return existsSync(options.binaryPath) ? options.binaryPath : undefined;
  }

  const localBin = getLocalCloudflaredPath(options.workspaceDir);
  let rejectedWorkspaceBin: RejectedWorkspaceBinMatcher | undefined;
  if (hasExistingPathEntryQuiet(localBin)) {
    try {
      validateExistingWorkspaceCloudflaredBinary(options.workspaceDir, localBin);
      return localBin;
    } catch {
      // Never return an unsafe or symlinked workspace binary, even if `.peekfeed/bin`
      // is also on PATH; fall back only to an independent installation on PATH.
      rejectedWorkspaceBin = buildRejectedWorkspaceBinMatcher(options.workspaceDir, localBin);
    }
  }

  return resolveCloudflaredBinaryOnPath(rejectedWorkspaceBin);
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

interface ValidatedCloudflaredDirectories {
  peekfeedDir: string;
  peekfeedDev: number;
  peekfeedIno: number;
  binDir: string;
  binDev: number;
  binIno: number;
}

function getCurrentUid(posixIdentityOverride?: { uid?: number }): number | undefined {
  if (process.platform === "win32") {
    return undefined;
  }
  if (posixIdentityOverride?.uid !== undefined) {
    return posixIdentityOverride.uid;
  }
  return typeof process.getuid === "function" ? process.getuid() : undefined;
}

function assertSafePrivateInstallDirectory(
  dirPath: string,
  st: Stats,
  currentUid: number | undefined,
): void {
  if (st.isSymbolicLink() || !st.isDirectory()) {
    throw new Error(`Refusing to install cloudflared into non-directory or symlink: ${dirPath}`);
  }
  if (currentUid === undefined) {
    return;
  }
  if (st.uid !== currentUid) {
    throw new Error(
      `Refusing to install cloudflared into directory not owned by current user (uid ${currentUid}): ${dirPath}`,
    );
  }
  const mode = st.mode & 0o7777;
  if (mode !== 0o700) {
    if ((mode & 0o022) !== 0) {
      throw new Error(
        `Refusing to install cloudflared into group- or world-writable directory without strict 0700 permissions (got 0${mode.toString(8)}): ${dirPath}. Restrict permissions manually with chmod 0700.`,
      );
    }
    throw new Error(
      `Refusing to install cloudflared into directory without strict 0700 permissions (got 0${mode.toString(8)}): ${dirPath}`,
    );
  }
}

/**
 * Safely tightens a pre-existing legacy `.peekfeed` / `.peekfeed/bin` directory (strictly exact
 * `0755` or `0750` created by an earlier installer under default umask `022`/`027`) to strict
 * `0700` in place via `O_DIRECTORY | O_NOFOLLOW` + `fchmod(fd, 0o700)`. Fails closed without
 * modifying permissions on symlinks, non-directories, foreign ownership, group/world-writable
 * (`0o022`) directories, read-only directories (e.g. `0555`/`0500`), or special mode bits.
 */
function migrateLegacyPrivateInstallDirectory(
  dirPath: string,
  initialStat: Stats,
  currentUid: number,
): Stats {
  if (initialStat.isSymbolicLink() || !initialStat.isDirectory()) {
    throw new Error(`Refusing to install cloudflared into non-directory or symlink: ${dirPath}`);
  }
  if (initialStat.uid !== currentUid) {
    throw new Error(
      `Refusing to install cloudflared into directory not owned by current user (uid ${currentUid}): ${dirPath}`,
    );
  }
  const initialMode = initialStat.mode & 0o7777;
  if (initialMode === 0o700) {
    return initialStat;
  }
  if ((initialMode & 0o022) !== 0) {
    throw new Error(
      `Refusing to install cloudflared into group- or world-writable directory without strict 0700 permissions (got 0${initialMode.toString(8)}): ${dirPath}. Restrict permissions manually with chmod 0700.`,
    );
  }
  if (!ALLOWED_LEGACY_INSTALL_DIR_MODES.has(initialMode)) {
    throw new Error(
      `Refusing to install cloudflared into directory without strict 0700 or legacy 0755/0750 permissions (got 0${initialMode.toString(8)}): ${dirPath}`,
    );
  }

  let fd: number | undefined;
  try {
    try {
      fd = openSync(
        dirPath,
        constants.O_RDONLY |
          (constants.O_DIRECTORY ?? 0) |
          (constants.O_NONBLOCK ?? 0) |
          (constants.O_NOFOLLOW ?? 0),
      );
    } catch (err) {
      const code = (err as NodeJS.ErrnoException)?.code;
      if (code === "ELOOP" || code === "ENOTDIR" || code === "EMLINK") {
        throw new Error(`Refusing to install cloudflared into non-directory or symlink: ${dirPath}`);
      }
      throw err;
    }

    const fdStat = fstatSync(fd);
    if (
      !fdStat.isDirectory() ||
      fdStat.dev !== initialStat.dev ||
      fdStat.ino !== initialStat.ino ||
      fdStat.uid !== currentUid
    ) {
      throw new Error(
        `Refusing to install cloudflared: directory identity changed before fchmod: ${dirPath}`,
      );
    }
    const fdMode = fdStat.mode & 0o7777;
    if ((fdMode & 0o022) !== 0) {
      throw new Error(
        `Refusing to install cloudflared into group- or world-writable directory without strict 0700 permissions (got 0${fdMode.toString(8)}): ${dirPath}. Restrict permissions manually with chmod 0700.`,
      );
    }
    if (fdMode !== 0o700 && !ALLOWED_LEGACY_INSTALL_DIR_MODES.has(fdMode)) {
      throw new Error(
        `Refusing to install cloudflared into directory without strict 0700 or legacy 0755/0750 permissions (got 0${fdMode.toString(8)}): ${dirPath}`,
      );
    }

    if (fdMode !== 0o700) {
      fchmodSync(fd, 0o700);
    }

    const postFdStat = fstatSync(fd);
    if (
      !postFdStat.isDirectory() ||
      postFdStat.dev !== initialStat.dev ||
      postFdStat.ino !== initialStat.ino ||
      postFdStat.uid !== currentUid ||
      (postFdStat.mode & 0o7777) !== 0o700
    ) {
      throw new Error(
        `Failed to tighten legacy cloudflared directory to strict 0700 permissions (got 0${(postFdStat.mode & 0o7777).toString(8)}): ${dirPath}`,
      );
    }

    // Re-verify path identity while fd stays open so the inode cannot be recycled.
    const postPathStat = lstatSync(dirPath);
    if (
      postPathStat.isSymbolicLink() ||
      !postPathStat.isDirectory() ||
      postPathStat.dev !== initialStat.dev ||
      postPathStat.ino !== initialStat.ino ||
      postPathStat.uid !== currentUid ||
      (postPathStat.mode & 0o7777) !== 0o700
    ) {
      throw new Error(
        `Refusing to install cloudflared: directory identity or mode changed after fchmod: ${dirPath}`,
      );
    }
    return postPathStat;
  } finally {
    if (fd !== undefined) {
      try {
        closeSync(fd);
      } catch {
        // Ignore close errors.
      }
    }
  }
}

function assertSafeExistingWorkspaceBinary(
  binPath: string,
  st: Stats,
  currentUid: number | undefined,
): void {
  if (st.isSymbolicLink() || !st.isFile()) {
    throw new Error(
      `Refusing to use non-regular or symlinked workspace cloudflared binary: ${binPath}`,
    );
  }
  if (currentUid === undefined) {
    return;
  }
  if (st.uid !== currentUid) {
    throw new Error(
      `Refusing to use workspace cloudflared binary not owned by current user (uid ${currentUid}): ${binPath}`,
    );
  }
  const mode = st.mode & 0o7777;
  if ((mode & 0o022) !== 0) {
    throw new Error(
      `Refusing to use group- or world-writable workspace cloudflared binary (mode 0${mode.toString(8)}): ${binPath}`,
    );
  }
  if ((mode & 0o7000) !== 0) {
    throw new Error(
      `Refusing to use workspace cloudflared binary with special mode bits (mode 0${mode.toString(8)}): ${binPath}`,
    );
  }
}

function hasExistingPathEntry(targetPath: string): boolean {
  try {
    lstatSync(targetPath);
    return true;
  } catch (err) {
    const code = (err as NodeJS.ErrnoException)?.code;
    if (code === "ENOENT" || code === "ENOTDIR") {
      return false;
    }
    throw err;
  }
}

function hasExistingPathEntryQuiet(targetPath: string): boolean {
  try {
    lstatSync(targetPath);
    return true;
  } catch {
    return false;
  }
}

function validateExistingWorkspaceCloudflaredBinary(
  workspaceDir = process.cwd(),
  expectedBinPath?: string,
  posixIdentityOverride?: { uid?: number },
  options?: { migrateLegacyDirectories?: boolean },
): string {
  const wsDir = resolve(workspaceDir);
  const peekfeedDir = resolve(wsDir, ".peekfeed");
  const binDir = resolve(peekfeedDir, "bin");
  const binPath = expectedBinPath ?? getLocalCloudflaredPath(wsDir);
  const currentUid = getCurrentUid(posixIdentityOverride);
  const migrateLegacy = options?.migrateLegacyDirectories === true;

  let peekfeedStat: Stats;
  try {
    peekfeedStat = lstatSync(peekfeedDir);
  } catch (err) {
    throw new Error(
      `Refusing to use workspace cloudflared binary: parent directory unavailable (${(err as NodeJS.ErrnoException)?.code ?? "error"}): ${peekfeedDir}`,
    );
  }
  if (
    migrateLegacy &&
    currentUid !== undefined &&
    !peekfeedStat.isSymbolicLink() &&
    peekfeedStat.isDirectory() &&
    (peekfeedStat.mode & 0o7777) !== 0o700
  ) {
    peekfeedStat = migrateLegacyPrivateInstallDirectory(peekfeedDir, peekfeedStat, currentUid);
  }
  assertSafePrivateInstallDirectory(peekfeedDir, peekfeedStat, currentUid);

  let binDirStat: Stats;
  try {
    binDirStat = lstatSync(binDir);
  } catch (err) {
    throw new Error(
      `Refusing to use workspace cloudflared binary: bin directory unavailable (${(err as NodeJS.ErrnoException)?.code ?? "error"}): ${binDir}`,
    );
  }
  if (
    migrateLegacy &&
    currentUid !== undefined &&
    !binDirStat.isSymbolicLink() &&
    binDirStat.isDirectory() &&
    (binDirStat.mode & 0o7777) !== 0o700
  ) {
    binDirStat = migrateLegacyPrivateInstallDirectory(binDir, binDirStat, currentUid);
  }
  assertSafePrivateInstallDirectory(binDir, binDirStat, currentUid);

  let binFileStat: Stats;
  try {
    binFileStat = lstatSync(binPath);
  } catch (err) {
    throw new Error(
      `Refusing to use workspace cloudflared binary: file unavailable (${(err as NodeJS.ErrnoException)?.code ?? "error"}): ${binPath}`,
    );
  }
  assertSafeExistingWorkspaceBinary(binPath, binFileStat, currentUid);

  // Re-verify ancestor directories and binary identity did not swap during validation.
  const recheckPeekfeedStat = lstatSync(peekfeedDir);
  assertSafePrivateInstallDirectory(peekfeedDir, recheckPeekfeedStat, currentUid);
  if (recheckPeekfeedStat.dev !== peekfeedStat.dev || recheckPeekfeedStat.ino !== peekfeedStat.ino) {
    throw new Error(
      `Refusing to use workspace cloudflared binary: validated directory was replaced: ${peekfeedDir}`,
    );
  }

  const recheckBinDirStat = lstatSync(binDir);
  assertSafePrivateInstallDirectory(binDir, recheckBinDirStat, currentUid);
  if (recheckBinDirStat.dev !== binDirStat.dev || recheckBinDirStat.ino !== binDirStat.ino) {
    throw new Error(
      `Refusing to use workspace cloudflared binary: validated bin directory was replaced: ${binDir}`,
    );
  }

  const recheckBinFileStat = lstatSync(binPath);
  assertSafeExistingWorkspaceBinary(binPath, recheckBinFileStat, currentUid);
  if (recheckBinFileStat.dev !== binFileStat.dev || recheckBinFileStat.ino !== binFileStat.ino) {
    throw new Error(
      `Refusing to use workspace cloudflared binary: binary was replaced during validation: ${binPath}`,
    );
  }

  return binPath;
}

function revalidateCloudflaredInstallDirectories(validated: ValidatedCloudflaredDirectories): void {
  const currentUid = getCurrentUid();

  let peekfeedStat: Stats;
  try {
    peekfeedStat = lstatSync(validated.peekfeedDir);
  } catch (err) {
    throw new Error(
      `Refusing to install cloudflared: validated directory unavailable (${(err as NodeJS.ErrnoException)?.code ?? "error"}): ${validated.peekfeedDir}`,
    );
  }
  assertSafePrivateInstallDirectory(validated.peekfeedDir, peekfeedStat, currentUid);
  if (peekfeedStat.dev !== validated.peekfeedDev || peekfeedStat.ino !== validated.peekfeedIno) {
    throw new Error(
      `Refusing to install cloudflared: validated directory was replaced: ${validated.peekfeedDir}`,
    );
  }

  let binStat: Stats;
  try {
    binStat = lstatSync(validated.binDir);
  } catch (err) {
    throw new Error(
      `Refusing to install cloudflared: validated bin directory unavailable (${(err as NodeJS.ErrnoException)?.code ?? "error"}): ${validated.binDir}`,
    );
  }
  assertSafePrivateInstallDirectory(validated.binDir, binStat, currentUid);
  if (binStat.dev !== validated.binDev || binStat.ino !== validated.binIno) {
    throw new Error(
      `Refusing to install cloudflared: validated bin directory was replaced: ${validated.binDir}`,
    );
  }
}

function writeAllSync(fd: number, payload: Buffer, context: string): void {
  let offset = 0;
  while (offset < payload.length) {
    const written = writeSync(fd, payload, offset, payload.length - offset);
    if (written <= 0) {
      throw new Error(`Short write while writing ${context}`);
    }
    offset += written;
  }
}

function cleanupTemporaryCloudflaredFile(
  validated: ValidatedCloudflaredDirectories,
  tmpDest: string,
  expectedDev: number | undefined,
  expectedIno: number | undefined,
): void {
  try {
    revalidateCloudflaredInstallDirectories(validated);
    const st = lstatSync(tmpDest);
    if (st.isSymbolicLink() || !st.isFile()) {
      return;
    }
    if (expectedDev !== undefined && expectedIno !== undefined) {
      if (st.dev !== expectedDev || st.ino !== expectedIno) {
        return;
      }
    }
    const currentUid = getCurrentUid();
    if (currentUid !== undefined && st.uid !== currentUid) {
      return;
    }
    unlinkSync(tmpDest);
  } catch {
    // Ignore cleanup errors (e.g. ENOENT or replaced directory/file).
  }
}

function ensureValidatedCloudflaredBinDirectories(
  workspaceDir = process.cwd(),
): ValidatedCloudflaredDirectories {
  const wsDir = resolve(workspaceDir);
  if (!existsSync(wsDir)) {
    mkdirSync(wsDir, { recursive: true });
  }

  const currentUid = getCurrentUid();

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
  if (currentUid !== undefined && (peekfeedStat.mode & 0o7777) !== 0o700) {
    peekfeedStat = createdPeekfeedDir
      ? normalizeNewlyCreatedPrivateDirectory(peekfeedDir, peekfeedStat, currentUid)
      : migrateLegacyPrivateInstallDirectory(peekfeedDir, peekfeedStat, currentUid);
  }
  assertSafePrivateInstallDirectory(peekfeedDir, peekfeedStat, currentUid);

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
  if (currentUid !== undefined && (binStat.mode & 0o7777) !== 0o700) {
    binStat = createdBinDir
      ? normalizeNewlyCreatedPrivateDirectory(binDir, binStat, currentUid)
      : migrateLegacyPrivateInstallDirectory(binDir, binStat, currentUid);
  }
  assertSafePrivateInstallDirectory(binDir, binStat, currentUid);

  // Re-verify `.peekfeed` did not change while creating/validating `bin`.
  const recheckPeekfeedStat = lstatSync(peekfeedDir);
  assertSafePrivateInstallDirectory(peekfeedDir, recheckPeekfeedStat, currentUid);
  if (recheckPeekfeedStat.dev !== peekfeedStat.dev || recheckPeekfeedStat.ino !== peekfeedStat.ino) {
    throw new Error(
      `Refusing to install cloudflared: validated directory was replaced: ${peekfeedDir}`,
    );
  }

  return {
    peekfeedDir,
    peekfeedDev: peekfeedStat.dev,
    peekfeedIno: peekfeedStat.ino,
    binDir,
    binDev: binStat.dev,
    binIno: binStat.ino,
  };
}

/**
 * Ensures `<workspaceDir>/.peekfeed/bin` exists while creating `<workspaceDir>/.peekfeed`
 * with strict private `0700` permissions (and stripping any inherited setgid/special bits
 * when newly created under a setgid parent) so subsequent `host.json` publication in the
 * same workspace remains compatible with strict `0700` validation.
 */
export function ensureCloudflaredBinDirectory(workspaceDir = process.cwd()): string {
  return ensureValidatedCloudflaredBinDirectories(workspaceDir).binDir;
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
  /** @internal Optional override for the temporary filename inside `.peekfeed/bin` (for deterministic tests). */
  tempFileName?: string;
  /** @internal Optional hook invoked after closing the staged temp file and before final revalidation + `renameSync`. */
  onBeforeRename?: (stage: { tmpDest: string; dest: string; binDir: string }) => void;
  /** @internal Optional override for POSIX uid checks (for deterministic synthetic tests). */
  posixIdentityOverride?: { uid?: number };
} = {}): Promise<string> {
  const localBin = getLocalCloudflaredPath(options.workspaceDir);
  if (hasExistingPathEntry(localBin)) {
    return validateExistingWorkspaceCloudflaredBinary(
      options.workspaceDir,
      localBin,
      options.posixIdentityOverride,
      { migrateLegacyDirectories: true },
    );
  }

  const existingOnPath = resolveCloudflaredBinaryOnPath();
  if (existingOnPath) {
    return existingOnPath;
  }

  const url = getCloudflaredDownloadUrl();
  if (url.endsWith(".tgz")) {
    throw new Error(
      `Please install cloudflared via Homebrew (brew install cloudflared) on macOS, or place the binary at ${getLocalCloudflaredPath(options.workspaceDir)}.`,
    );
  }

  const validatedDirs = ensureValidatedCloudflaredBinDirectories(options.workspaceDir);
  const binName = process.platform === "win32" ? "cloudflared.exe" : "cloudflared";
  const dest = resolve(validatedDirs.binDir, binName);

  options.onLog?.(`[peekfeed] Downloading cloudflared to ${dest}...`);
  const fetchFn = options.fetchImpl ?? fetch;
  const res = await fetchFn(url, { redirect: "follow" });
  if (!res.ok) {
    throw new Error(`Failed to download cloudflared (${res.status} ${res.statusText})`);
  }

  const bytes = new Uint8Array(await res.arrayBuffer());

  // Revalidate `.peekfeed` and `.peekfeed/bin` after the async download completes (zero awaits below).
  revalidateCloudflaredInstallDirectories(validatedDirs);

  const tmpName =
    options.tempFileName ?? `.cloudflared.tmp.${process.pid}.${randomBytes(16).toString("hex")}`;
  if (
    !tmpName ||
    tmpName.includes("/") ||
    tmpName.includes("\\") ||
    tmpName === "." ||
    tmpName === ".."
  ) {
    throw new Error(`Invalid temporary cloudflared filename: ${tmpName}`);
  }
  const tmpDest = resolve(validatedDirs.binDir, tmpName);
  const currentUid = getCurrentUid();

  let fd: number | undefined;
  let tmpCreated = false;
  let tmpDev: number | undefined;
  let tmpIno: number | undefined;
  let renamed = false;

  try {
    try {
      fd = openSync(
        tmpDest,
        constants.O_WRONLY | constants.O_CREAT | constants.O_EXCL | (constants.O_NOFOLLOW ?? 0),
        0o700,
      );
      tmpCreated = true;

      const fdStat = fstatSync(fd);
      if (!fdStat.isFile() || (currentUid !== undefined && fdStat.uid !== currentUid)) {
        throw new Error(`Refusing to use non-regular temporary cloudflared file: ${tmpDest}`);
      }
      tmpDev = fdStat.dev;
      tmpIno = fdStat.ino;

      const payload = Buffer.from(bytes.buffer, bytes.byteOffset, bytes.byteLength);
      writeAllSync(fd, payload, "cloudflared binary");

      if (process.platform !== "win32") {
        fchmodSync(fd, 0o755);
        const chmodStat = fstatSync(fd);
        if (
          !chmodStat.isFile() ||
          chmodStat.dev !== tmpDev ||
          chmodStat.ino !== tmpIno ||
          (currentUid !== undefined && chmodStat.uid !== currentUid) ||
          (chmodStat.mode & 0o7777) !== 0o755
        ) {
          throw new Error(
            `Failed to set executable permissions on temporary cloudflared binary: ${tmpDest}`,
          );
        }
      }
    } finally {
      if (fd !== undefined) {
        try {
          closeSync(fd);
        } catch {
          // Ignore close errors.
        }
        fd = undefined;
      }
    }

    if (tmpDev === undefined || tmpIno === undefined) {
      throw new Error(`Failed to stat temporary cloudflared binary: ${tmpDest}`);
    }

    if (options.onBeforeRename) {
      options.onBeforeRename({ tmpDest, dest, binDir: validatedDirs.binDir });
    }

    // Re-check `.peekfeed`, `.peekfeed/bin`, and staged temp file identity right before renameSync.
    revalidateCloudflaredInstallDirectories(validatedDirs);
    const tmpPathStat = lstatSync(tmpDest);
    if (
      tmpPathStat.isSymbolicLink() ||
      !tmpPathStat.isFile() ||
      tmpPathStat.dev !== tmpDev ||
      tmpPathStat.ino !== tmpIno ||
      (currentUid !== undefined && tmpPathStat.uid !== currentUid)
    ) {
      throw new Error(
        `Refusing to publish temporary cloudflared binary whose identity changed: ${tmpDest}`,
      );
    }
    if (process.platform !== "win32" && (tmpPathStat.mode & 0o7777) !== 0o755) {
      throw new Error(
        `Refusing to publish temporary cloudflared binary whose permissions changed: ${tmpDest}`,
      );
    }

    renameSync(tmpDest, dest);
    renamed = true;
  } finally {
    if (tmpCreated && !renamed) {
      cleanupTemporaryCloudflaredFile(validatedDirs, tmpDest, tmpDev, tmpIno);
    }
  }

  options.onLog?.(`[peekfeed] cloudflared ready at ${dest}`);
  return dest;
}

export function extractTryCloudflareUrl(output: string): string | undefined {
  const match = output.match(TRY_CLOUDFLARE_URL_RE);
  return match?.[0];
}

function destroyChildStdio(child: ChildProcess): void {
  for (const stream of [child.stdout, child.stderr, child.stdin]) {
    try {
      stream?.destroy();
    } catch {
      // ignore
    }
  }
}

function isPidGone(pid: number): boolean {
  try {
    process.kill(pid, 0);
    return false;
  } catch (err) {
    return (err as NodeJS.ErrnoException)?.code === "ESRCH";
  }
}

function isProcessGroupGone(pid: number): boolean {
  try {
    process.kill(-pid, 0);
    return false;
  } catch (err) {
    return (err as NodeJS.ErrnoException)?.code === "ESRCH";
  }
}

async function terminateChild(
  child: ChildProcess,
  options: {
    detached: boolean;
    termGraceMs?: number;
    killWaitMs?: number;
  },
): Promise<void> {
  const termGraceMs = options.termGraceMs ?? DEFAULT_TERM_GRACE_MS;
  const killWaitMs = options.killWaitMs ?? DEFAULT_KILL_WAIT_MS;
  const pid = child.pid;
  const canSignalPid = pid !== undefined && Number.isInteger(pid) && pid > 0 && pid !== process.pid;
  let sawExitOrClose = child.exitCode !== null || Boolean(child.signalCode);

  const onExitOrClose = () => {
    sawExitOrClose = true;
  };
  child.on("exit", onExitOrClose);
  child.on("close", onExitOrClose);

  const isTerminated = (): boolean => {
    const exited = sawExitOrClose || child.exitCode !== null || Boolean(child.signalCode);
    if (canSignalPid) {
      if (options.detached) {
        return isProcessGroupGone(pid) && (exited || isPidGone(pid));
      }
      return exited || isPidGone(pid);
    }
    return exited;
  };

  const sendSignal = (signal: NodeJS.Signals): void => {
    let groupSignalled = false;
    if (options.detached && canSignalPid) {
      try {
        process.kill(-pid, signal);
        groupSignalled = true;
      } catch {
        // Process group may already be gone or running under a test stub; fall through to child.kill.
      }
    }
    if (!groupSignalled || signal === "SIGKILL") {
      try {
        child.kill(signal);
      } catch {
        // Ignore ESRCH/already-exited errors; termination is explicitly verified below.
      }
    }
  };

  const waitUntilTerminated = (timeoutMs: number): Promise<boolean> => {
    if (isTerminated()) {
      return Promise.resolve(true);
    }
    return new Promise((resolveWait) => {
      let settled = false;
      const deadline = Date.now() + timeoutMs;
      let pollTimer: ReturnType<typeof setInterval> | undefined;
      let timeoutTimer: ReturnType<typeof setTimeout> | undefined;

      const finish = (ok: boolean) => {
        if (settled) return;
        settled = true;
        if (pollTimer !== undefined) clearInterval(pollTimer);
        if (timeoutTimer !== undefined) clearTimeout(timeoutTimer);
        child.off("exit", check);
        child.off("close", check);
        resolveWait(ok);
      };

      const check = () => {
        if (isTerminated()) {
          finish(true);
        } else if (Date.now() >= deadline) {
          finish(false);
        }
      };

      child.on("exit", check);
      child.on("close", check);
      pollTimer = setInterval(check, TERMINATE_POLL_MS);
      timeoutTimer = setTimeout(() => finish(isTerminated()), timeoutMs);
    });
  };

  try {
    if (isTerminated()) {
      return;
    }

    sendSignal("SIGTERM");
    if (await waitUntilTerminated(termGraceMs)) {
      return;
    }

    sendSignal("SIGKILL");
    if (await waitUntilTerminated(killWaitMs)) {
      return;
    }

    throw new TunnelTerminationError(
      `Failed to terminate cloudflared process${canSignalPid ? ` (pid=${pid})` : ""}: process did not exit after SIGKILL`,
    );
  } finally {
    child.off("exit", onExitOrClose);
    child.off("close", onExitOrClose);
    destroyChildStdio(child);
  }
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
  }): Promise<TransportHandle> {
    if (params.signal?.aborted) {
      throw new Error("Cloudflare tunnel startup aborted");
    }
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

    const detached = process.platform !== "win32";
    const spawnFn = this.options.spawnImpl ?? spawn;
    const child = spawnFn(bin, args, {
      stdio: ["ignore", "pipe", "pipe"],
      detached,
    });

    let stopPromise: Promise<void> | undefined;
    const stopChild = () =>
      (stopPromise ??= terminateChild(child, {
        detached,
        termGraceMs: this.options.termGraceMs,
        killWaitMs: this.options.killWaitMs,
      }));
    const timeoutMs = this.options.startupTimeoutMs ?? 20_000;

    const publicUrl = await new Promise<string>((resolveUrl, rejectUrl) => {
      let settled = false;
      let capturedLogs = "";

      const onAbort = () => {
        finish(new Error("Cloudflare tunnel startup aborted"));
      };

      const finish = (err: Error | null, url?: string) => {
        if (settled) return;
        settled = true;
        clearTimeout(timer);
        params.signal?.removeEventListener("abort", onAbort);
        child.stdout?.off("data", onChunk);
        child.stderr?.off("data", onChunk);
        if (err) {
          // Await child termination BEFORE rejecting so callers (e.g. SIGTERM shutdown)
          // never exit while the spawned tunnel process is still running.
          void stopChild().then(
            () => rejectUrl(err),
            (teardownErr) =>
              rejectUrl(
                new TunnelTerminationError(
                  `${err.message}; ${teardownErr instanceof Error ? teardownErr.message : String(teardownErr)}`,
                  { cause: teardownErr },
                ),
              ),
          );
        } else if (params.signal?.aborted) {
          const abortErr = new Error("Cloudflare tunnel startup aborted");
          void stopChild().then(
            () => rejectUrl(abortErr),
            (teardownErr) =>
              rejectUrl(
                new TunnelTerminationError(
                  `${abortErr.message}; ${teardownErr instanceof Error ? teardownErr.message : String(teardownErr)}`,
                  { cause: teardownErr },
                ),
              ),
          );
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

      if (params.signal) {
        if (params.signal.aborted) {
          onAbort();
        } else {
          params.signal.addEventListener("abort", onAbort, { once: true });
        }
      }
    });

    return {
      mode: "local_tunnel",
      publicUrl,
      close: () => stopChild(),
    };
  }
}
