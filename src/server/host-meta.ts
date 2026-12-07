import { randomBytes } from "node:crypto";
import {
  closeSync,
  constants,
  fchmodSync,
  fstatSync,
  fsyncSync,
  linkSync,
  lstatSync,
  mkdirSync,
  mkdtempSync,
  openSync,
  readdirSync,
  readSync,
  renameSync,
  rmdirSync,
  rmSync,
  unlinkSync,
  writeSync,
} from "node:fs";
import { resolve } from "node:path";

export const DEFAULT_HOST_FILE = ".peekfeed/host.json";

const HOST_META_LOCK_NAME = "host.json.lock";
const LOCK_DIR_OWNER_NAME = "owner.json";
const HOST_META_RECLAIM_LOCK_PREFIX = "host.json.lock.reclaim";
const RECLAIM_LOCK_NAME_PATTERN =
  /^host\.json\.lock\.reclaim\.(0|[1-9]\d*)-(0|[1-9]\d*)\.g(0|[1-9]\d*)$/;
const MAX_RECLAIM_GENERATION = 1024;
const DEFAULT_LOCK_TIMEOUT_MS = 5000;
const DEFAULT_STALE_LOCK_MS = 10_000;
const LOCK_RETRY_MS = 10;
const RECLAIM_STALE_MS = 5000;
const MAX_LOCK_FILE_BYTES = 4096;
const MAX_HOST_META_BYTES = 64 * 1024;
const SLEEP_BUFFER = new Int32Array(new SharedArrayBuffer(4));

function readBoundedFdUtf8(
  fd: number,
  maxBytes: number,
  statSize?: number,
): { content: string; oversized: boolean } {
  if (statSize !== undefined && statSize > maxBytes) {
    return { content: "", oversized: true };
  }
  const buf = Buffer.allocUnsafe(maxBytes + 1);
  let total = 0;
  while (total < buf.length) {
    const bytesRead = readSync(fd, buf, total, buf.length - total, null);
    if (bytesRead <= 0) {
      break;
    }
    total += bytesRead;
  }
  if (total > maxBytes) {
    return { content: "", oversized: true };
  }
  return { content: buf.subarray(0, total).toString("utf8"), oversized: false };
}

function sleepSync(ms: number): void {
  Atomics.wait(SLEEP_BUFFER, 0, 0, Math.max(1, ms));
}

const MAX_OWNER_PID = 0x7fffffff;

function isValidOwnerPid(pid: unknown): pid is number {
  return typeof pid === "number" && Number.isInteger(pid) && pid > 0 && pid <= MAX_OWNER_PID;
}

function isPidDefinitelyDead(pid: unknown): boolean {
  if (!isValidOwnerPid(pid)) {
    return false;
  }
  if (pid === process.pid) {
    return false;
  }
  try {
    process.kill(pid, 0);
    return false;
  } catch (err) {
    return (err as NodeJS.ErrnoException)?.code === "ESRCH";
  }
}

interface LockPayload {
  pid: number;
  owner: string;
  token: string;
  createdAt: number;
}

interface AcquiredLock {
  dev: number;
  ino: number;
  kind: "file" | "dir";
  ownerDev?: number;
  ownerIno?: number;
}

interface HostMetaFsOps {
  fchmodSync: typeof fchmodSync;
  lstatSync: typeof lstatSync;
  fstatSync: typeof fstatSync;
  linkSync: typeof linkSync;
  writeSync: typeof writeSync;
  onBeforeDirFchmod?: (dirPath: string) => void;
}

interface LockAcquisitionContext {
  fsOps: HostMetaFsOps;
  hardLinksUnsupported: boolean;
  onBeforeLockPayloadWrite?: () => void;
}

function resolveFsOps(options?: {
  fchmodSyncImpl?: typeof fchmodSync;
  lstatSyncImpl?: typeof lstatSync;
  fstatSyncImpl?: typeof fstatSync;
  linkSyncImpl?: typeof linkSync;
  writeSyncImpl?: typeof writeSync;
  onBeforeDirFchmod?: (dirPath: string) => void;
}): HostMetaFsOps {
  return {
    fchmodSync: options?.fchmodSyncImpl ?? fchmodSync,
    lstatSync: options?.lstatSyncImpl ?? lstatSync,
    fstatSync: options?.fstatSyncImpl ?? fstatSync,
    linkSync: options?.linkSyncImpl ?? linkSync,
    writeSync: options?.writeSyncImpl ?? writeSync,
    onBeforeDirFchmod: options?.onBeforeDirFchmod,
  };
}

const HARD_LINK_UNSUPPORTED_CODES = new Set([
  "EOPNOTSUPP",
  "ENOTSUP",
  "ENOSYS",
  "EXDEV",
  "EPERM",
]);

const CHMOD_UNSUPPORTED_CODES = new Set([
  "EOPNOTSUPP",
  "ENOTSUP",
  "ENOSYS",
  "EPERM",
  "EINVAL",
]);

function isHardLinkUnsupportedError(err: unknown): boolean {
  const code = (err as NodeJS.ErrnoException | undefined)?.code;
  return typeof code === "string" && HARD_LINK_UNSUPPORTED_CODES.has(code);
}

function isChmodUnsupportedError(err: unknown): boolean {
  const code = (err as NodeJS.ErrnoException | undefined)?.code;
  return typeof code === "string" && CHMOD_UNSUPPORTED_CODES.has(code);
}

function formatOctalMode(mode: number): string {
  return `0${(mode & 0o777).toString(8)}`;
}

function assertPrivatePosixMode(
  mode: number,
  targetPath: string,
  kind: "file" | "directory",
): void {
  if (process.platform === "win32") {
    return;
  }
  if ((mode & 0o077) !== 0) {
    throw new Error(
      `Refusing to use non-private ${kind} permissions (mode=${formatOctalMode(mode)}) for host metadata: ${targetPath}`,
    );
  }
}

/**
 * Ensures an open regular-file descriptor has private effective permissions (`(mode & 0o077) === 0`)
 * on POSIX platforms.
 *
 * Unsupported `fchmodSync` errors (`EOPNOTSUPP`, `ENOTSUP`, `ENOSYS`, `EPERM`, `EINVAL`) are
 * tolerated ONLY when `fstatSync(fd)` proves the effective mode is already private. Mounts with
 * fixed group/world-readable permissions (e.g. `0644`) fail explicitly even when `fchmodSync` is
 * silently ignored.
 */
function ensurePrivateFdMode(
  fd: number,
  targetPath: string,
  fsOps: HostMetaFsOps,
): ReturnType<typeof fstatSync> {
  if (process.platform !== "win32") {
    try {
      fsOps.fchmodSync(fd, 0o600);
    } catch (err) {
      if (!isChmodUnsupportedError(err)) {
        throw err;
      }
    }
  }
  const stat = fsOps.fstatSync(fd);
  if (!stat.isFile()) {
    throw new Error(`Refusing to use non-file host metadata target: ${targetPath}`);
  }
  assertPrivatePosixMode(stat.mode, targetPath, "file");
  return stat;
}

function hasMatchingEntryIdentity(
  targetPath: string,
  expected: { dev: number; ino: number },
  kind: "directory" | "file",
  fsOps: HostMetaFsOps,
): boolean {
  let stat;
  try {
    stat = fsOps.lstatSync(targetPath);
  } catch {
    return false;
  }
  if (stat.isSymbolicLink()) {
    return false;
  }
  if (kind === "directory" ? !stat.isDirectory() : !stat.isFile()) {
    return false;
  }
  return stat.dev === expected.dev && stat.ino === expected.ino;
}

/**
 * Safely cleans up a temporary directory created inside a verified parent directory:
 * refuses to touch anything if either the parent directory or the temporary directory
 * was replaced or turned into a symlink, unlinks ONLY the known temporary file matching
 * its verified `(dev, ino)` identity, and removes the directory strictly non-recursively
 * via `rmdirSync`.
 */
function safeCleanupVerifiedTempDir(
  parentDir: string,
  expectedParent: { dev: number; ino: number } | undefined,
  tempDir: string,
  expectedTempDir: { dev: number; ino: number } | undefined,
  tempFile: { path: string; dev: number; ino: number } | undefined,
  fsOps: HostMetaFsOps,
): void {
  if (!expectedParent || !expectedTempDir) {
    return;
  }
  if (
    !hasMatchingEntryIdentity(parentDir, expectedParent, "directory", fsOps) ||
    !hasMatchingEntryIdentity(tempDir, expectedTempDir, "directory", fsOps)
  ) {
    return;
  }
  if (tempFile && hasMatchingEntryIdentity(tempFile.path, tempFile, "file", fsOps)) {
    if (
      hasMatchingEntryIdentity(parentDir, expectedParent, "directory", fsOps) &&
      hasMatchingEntryIdentity(tempDir, expectedTempDir, "directory", fsOps)
    ) {
      try {
        unlinkSync(tempFile.path);
      } catch {
        // ignore ENOENT or cleanup races
      }
    }
  }
  if (
    hasMatchingEntryIdentity(parentDir, expectedParent, "directory", fsOps) &&
    hasMatchingEntryIdentity(tempDir, expectedTempDir, "directory", fsOps)
  ) {
    try {
      rmdirSync(tempDir);
    } catch {
      // ignore ENOENT / ENOTEMPTY / cleanup races
    }
  }
}

/**
 * Verifies that `dirPath` still refers to the same non-symlink directory inode (`dev`/`ino`)
 * that was previously opened and validated.
 */
function assertDirectoryIdentityUnchanged(
  dirPath: string,
  expected: { dev: number; ino: number },
  fsOps: HostMetaFsOps,
): ReturnType<typeof lstatSync> {
  const pathStat = fsOps.lstatSync(dirPath);
  if (
    pathStat.isSymbolicLink() ||
    !pathStat.isDirectory() ||
    pathStat.dev !== expected.dev ||
    pathStat.ino !== expected.ino
  ) {
    throw new Error(
      `Refusing to write host metadata into replaced directory or symlink: ${dirPath}`,
    );
  }
  return pathStat;
}

/**
 * Ensures `dirPath` is a non-symlink directory with private effective permissions
 * (`(mode & 0o077) === 0`) on POSIX platforms without TOCTOU pathname `chmodSync`.
 *
 * On POSIX, opens the directory with `O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_NONBLOCK`,
 * applies `fchmodSync` on that descriptor, verifies directory type and effective private
 * mode via `fstatSync(fd)`, and verifies via `lstatSync(dirPath)` that the path still
 * points to the same `(dev, ino)` directory before returning.
 *
 * Unsupported `fchmodSync` errors (`EOPNOTSUPP`, `ENOTSUP`, `ENOSYS`, `EPERM`, `EINVAL`)
 * are tolerated ONLY when `fstatSync(fd)` proves the effective mode is already private.
 */
function ensurePrivateDirectoryMode(
  dirPath: string,
  fsOps: HostMetaFsOps,
): ReturnType<typeof fstatSync> {
  if (process.platform === "win32") {
    const stat = fsOps.lstatSync(dirPath);
    if (stat.isSymbolicLink() || !stat.isDirectory()) {
      throw new Error(`Refusing to write host metadata into non-directory or symlink: ${dirPath}`);
    }
    return stat;
  }

  let fd: number | undefined;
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
          `Refusing to write host metadata into non-directory or symlink: ${dirPath}`,
        );
      }
      throw err;
    }

    const openStat = fsOps.fstatSync(fd);
    if (!openStat.isDirectory()) {
      throw new Error(`Refusing to write host metadata into non-directory or symlink: ${dirPath}`);
    }

    fsOps.onBeforeDirFchmod?.(dirPath);

    try {
      fsOps.fchmodSync(fd, 0o700);
    } catch (err) {
      if (!isChmodUnsupportedError(err)) {
        throw err;
      }
    }

    const verifiedFdStat = fsOps.fstatSync(fd);
    if (!verifiedFdStat.isDirectory()) {
      throw new Error(`Refusing to write host metadata into non-directory or symlink: ${dirPath}`);
    }
    assertPrivatePosixMode(verifiedFdStat.mode, dirPath, "directory");

    const pathStat = assertDirectoryIdentityUnchanged(dirPath, verifiedFdStat, fsOps);
    assertPrivatePosixMode(pathStat.mode, dirPath, "directory");
    return verifiedFdStat;
  } finally {
    if (fd !== undefined) {
      try {
        closeSync(fd);
      } catch {
        // ignore close errors during teardown
      }
    }
  }
}

function writeFullBufferToFd(
  fd: number,
  payload: Buffer,
  targetPath: string,
  fsOps: HostMetaFsOps,
): void {
  let offset = 0;
  while (offset < payload.byteLength) {
    const written = fsOps.writeSync(fd, payload, offset, payload.byteLength - offset);
    if (written <= 0) {
      throw new Error(`Short write while writing host metadata file: ${targetPath}`);
    }
    offset += written;
  }
}

function writeAndFinalizeLockFd(
  fd: number,
  lockPath: string,
  payload: Buffer,
  fsOps: HostMetaFsOps,
): { dev: number; ino: number } {
  ensurePrivateFdMode(fd, lockPath, fsOps);
  writeFullBufferToFd(fd, payload, lockPath, fsOps);
  fsyncSync(fd);
  const stat = fsOps.fstatSync(fd);
  assertPrivatePosixMode(stat.mode, lockPath, "file");
  if (stat.size !== payload.byteLength) {
    throw new Error(`Incomplete write while creating host metadata lock: ${lockPath}`);
  }
  return { dev: stat.dev, ino: stat.ino };
}

function verifyPublishedLockFileIdentity(
  lockPath: string,
  expectedDev: number,
  expectedIno: number,
  expectedSize: number,
  fsOps: HostMetaFsOps,
): boolean {
  let publishedStat;
  try {
    publishedStat = fsOps.lstatSync(lockPath);
  } catch (err) {
    const code = (err as NodeJS.ErrnoException)?.code;
    if (code === "ENOENT" || code === "ENOTDIR") {
      return false;
    }
    throw err;
  }
  return (
    !publishedStat.isSymbolicLink() &&
    publishedStat.isFile() &&
    publishedStat.dev === expectedDev &&
    publishedStat.ino === expectedIno &&
    publishedStat.size === expectedSize
  );
}

function verifyPublishedLockDirIdentity(
  lockPath: string,
  expectedDirDev: number,
  expectedDirIno: number,
  expectedOwnerDev: number,
  expectedOwnerIno: number,
  expectedOwnerSize: number,
  fsOps: HostMetaFsOps,
): boolean {
  let dirStat;
  let ownerStat;
  try {
    dirStat = fsOps.lstatSync(lockPath);
    ownerStat = fsOps.lstatSync(resolve(lockPath, LOCK_DIR_OWNER_NAME));
  } catch (err) {
    const code = (err as NodeJS.ErrnoException)?.code;
    if (code === "ENOENT" || code === "ENOTDIR") {
      return false;
    }
    throw err;
  }
  return (
    !dirStat.isSymbolicLink() &&
    dirStat.isDirectory() &&
    dirStat.dev === expectedDirDev &&
    dirStat.ino === expectedDirIno &&
    !ownerStat.isSymbolicLink() &&
    ownerStat.isFile() &&
    ownerStat.dev === expectedOwnerDev &&
    ownerStat.ino === expectedOwnerIno &&
    ownerStat.size === expectedOwnerSize
  );
}

/**
 * Atomic populated-directory fallback for filesystems without hard links (e.g. exFAT/FAT32):
 * creates a private temporary directory, writes and fsyncs the complete `owner.json` payload
 * inside it, and atomically publishes it at `lockPath` via `renameSync(tmpDir, lockPath)`.
 *
 * Because `tmpDir` is already populated before `renameSync` (never exposing an empty lock at
 * `lockPath`), and `rename(nonEmptyDir, existingNonEmptyDir | file | symlink)` fails atomically
 * with `ENOTEMPTY` / `EEXIST` / `ENOTDIR` without overwriting an existing lock or following
 * symlinks, mutual exclusion cannot be broken by a paused writer racing stale reclamation.
 */
function tryAcquireLockFileViaDirRename(
  directory: string,
  lockPath: string,
  payload: Buffer,
  openFlags: number,
  ctx: LockAcquisitionContext,
): AcquiredLock | undefined {
  let parentDirIdentity: { dev: number; ino: number } | undefined;
  try {
    const parentStat = ctx.fsOps.lstatSync(directory);
    if (!parentStat.isSymbolicLink() && parentStat.isDirectory()) {
      parentDirIdentity = { dev: parentStat.dev, ino: parentStat.ino };
    }
  } catch {
    // ignore; mkdirSync below will report any failure
  }
  const tmpDir = resolve(
    directory,
    `.host-lock-dir-tmp-${process.pid}-${randomBytes(12).toString("hex")}`,
  );
  let fd: number | undefined;
  let tmpDirCreated = false;
  let tmpDirIdentity: { dev: number; ino: number } | undefined;
  let tmpOwnerIdentity: { path: string; dev: number; ino: number } | undefined;
  try {
    mkdirSync(tmpDir, { mode: 0o700 });
    tmpDirCreated = true;
    try {
      const initialDirStat = ctx.fsOps.lstatSync(tmpDir);
      if (!initialDirStat.isSymbolicLink() && initialDirStat.isDirectory()) {
        tmpDirIdentity = { dev: initialDirStat.dev, ino: initialDirStat.ino };
      }
    } catch {
      // ignore; ensurePrivateDirectoryMode below will report any failure
    }
    const ensuredDirStat = ensurePrivateDirectoryMode(tmpDir, ctx.fsOps);
    tmpDirIdentity = { dev: ensuredDirStat.dev, ino: ensuredDirStat.ino };

    const tmpOwnerPath = resolve(tmpDir, LOCK_DIR_OWNER_NAME);
    fd = openSync(tmpOwnerPath, openFlags, 0o600);
    const initialOwnerStat = ctx.fsOps.fstatSync(fd);
    tmpOwnerIdentity = {
      path: tmpOwnerPath,
      dev: initialOwnerStat.dev,
      ino: initialOwnerStat.ino,
    };
    ctx.onBeforeLockPayloadWrite?.();
    const ownerStat = writeAndFinalizeLockFd(fd, tmpOwnerPath, payload, ctx.fsOps);
    tmpOwnerIdentity = {
      path: tmpOwnerPath,
      dev: ownerStat.dev,
      ino: ownerStat.ino,
    };
    closeSync(fd);
    fd = undefined;

    const dirStat = assertDirectoryIdentityUnchanged(tmpDir, ensuredDirStat, ctx.fsOps);

    try {
      renameSync(tmpDir, lockPath);
      tmpDirCreated = false;
    } catch (err) {
      const code = (err as NodeJS.ErrnoException)?.code;
      if (code === "ENOTEMPTY" || code === "EEXIST" || code === "ENOTDIR") {
        return undefined;
      }
      if ((code === "EACCES" || code === "EPERM") && process.platform === "win32") {
        try {
          ctx.fsOps.lstatSync(lockPath);
          return undefined;
        } catch {
          // Target does not exist; fall through to rethrow the real permission error.
        }
      }
      throw err;
    }

    if (
      !verifyPublishedLockDirIdentity(
        lockPath,
        dirStat.dev,
        dirStat.ino,
        ownerStat.dev,
        ownerStat.ino,
        payload.byteLength,
        ctx.fsOps,
      )
    ) {
      return undefined;
    }

    return {
      dev: dirStat.dev,
      ino: dirStat.ino,
      kind: "dir",
      ownerDev: ownerStat.dev,
      ownerIno: ownerStat.ino,
    };
  } finally {
    if (fd !== undefined) {
      try {
        closeSync(fd);
      } catch {
        // ignore close errors during teardown
      }
    }
    if (tmpDirCreated) {
      safeCleanupVerifiedTempDir(
        directory,
        parentDirIdentity,
        tmpDir,
        tmpDirIdentity,
        tmpOwnerIdentity,
        ctx.fsOps,
      );
    }
  }
}

/**
 * Atomically publishes a complete lock ownership entry at `lockPath` without replacing an
 * existing lock: writes the full JSON payload to a unique `0o600` temp file in `directory`,
 * verifies effective private permissions, fsyncs and closes it, links it into `lockPath` with
 * `linkSync` (fails with `EEXIST` if already present), and unlinks the temp path.
 *
 * When the underlying filesystem does not support hard links (`EOPNOTSUPP`, `ENOTSUP`,
 * `ENOSYS`, `EXDEV`, or `EPERM`, such as exFAT/FAT32), cleanly unlinks the temp file and
 * falls back to atomic populated-directory publication via `renameSync(tmpDir, lockPath)`,
 * preserving atomic ownership visibility, mutual exclusion, and symlink safety.
 */
function tryAcquireLockFile(
  directory: string,
  lockPath: string,
  payloadObj: LockPayload,
  ctx: LockAcquisitionContext,
): AcquiredLock | undefined {
  const openFlags =
    constants.O_CREAT |
    constants.O_EXCL |
    constants.O_WRONLY |
    (constants.O_NOFOLLOW ?? 0);
  const payload = Buffer.from(`${JSON.stringify(payloadObj)}\n`, "utf8");

  if (ctx.hardLinksUnsupported) {
    return tryAcquireLockFileViaDirRename(directory, lockPath, payload, openFlags, ctx);
  }

  const tmpPath = resolve(
    directory,
    `.host-lock-tmp-${process.pid}-${randomBytes(12).toString("hex")}`,
  );

  let fd: number | undefined;
  let tmpCreated = false;
  try {
    fd = openSync(tmpPath, openFlags, 0o600);
    tmpCreated = true;
    const stat = writeAndFinalizeLockFd(fd, lockPath, payload, ctx.fsOps);
    closeSync(fd);
    fd = undefined;

    try {
      ctx.fsOps.linkSync(tmpPath, lockPath);
    } catch (err) {
      const code = (err as NodeJS.ErrnoException)?.code;
      if (code === "EEXIST") {
        return undefined;
      }
      if (isHardLinkUnsupportedError(err)) {
        try {
          unlinkSync(tmpPath);
        } catch {
          // ignore ENOENT or cleanup races
        }
        tmpCreated = false;
        ctx.hardLinksUnsupported = true;
        return tryAcquireLockFileViaDirRename(directory, lockPath, payload, openFlags, ctx);
      }
      throw err;
    }

    // Verify that `lockPath` points to our exact published (dev, ino) regular file
    // before entering any critical section.
    if (!verifyPublishedLockFileIdentity(lockPath, stat.dev, stat.ino, payload.byteLength, ctx.fsOps)) {
      return undefined;
    }

    return { dev: stat.dev, ino: stat.ino, kind: "file" };
  } finally {
    if (fd !== undefined) {
      try {
        closeSync(fd);
      } catch {
        // ignore close errors during teardown
      }
    }
    if (tmpCreated) {
      try {
        unlinkSync(tmpPath);
      } catch {
        // ignore ENOENT or cleanup races
      }
    }
  }
}

interface LockInspection {
  exists: boolean;
  kind?: "file" | "dir";
  isEmptyDir?: boolean;
  dev?: number;
  ino?: number;
  pid?: number;
  owner?: string;
  token?: string;
  stale: boolean;
}

function parseLockRecordInspection(
  raw: string,
  mtimeMs: number,
  staleLockMs: number,
): {
  pid?: number;
  owner?: string;
  token?: string;
  stale: boolean;
} {
  let parsed: unknown = null;
  if (raw.trim().length > 0) {
    try {
      parsed = JSON.parse(raw);
    } catch {
      parsed = null;
    }
  }
  const lockRecord =
    parsed !== null && typeof parsed === "object" && !Array.isArray(parsed)
      ? (parsed as { pid?: unknown; owner?: unknown; token?: unknown; createdAt?: unknown })
      : null;

  const now = Date.now();
  const hasValidOwnerPid = lockRecord !== null && isValidOwnerPid(lockRecord.pid);
  const staleByPid = hasValidOwnerPid && isPidDefinitelyDead(lockRecord.pid);
  const staleByMtime = now - mtimeMs >= staleLockMs;
  const staleByCreatedAt =
    lockRecord !== null &&
    typeof lockRecord.createdAt === "number" &&
    Number.isFinite(lockRecord.createdAt) &&
    now - lockRecord.createdAt >= staleLockMs;

  // Age-based recovery applies ONLY to ownerless or malformed locks (missing/invalid PID or
  // unparseable/empty lockfile). When a valid owner PID is recorded, require affirmative
  // confirmation that the PID has exited (ESRCH) before reclaiming so a paused live holder
  // cannot lose its lock based on age alone.
  const stale = hasValidOwnerPid ? staleByPid : staleByMtime || staleByCreatedAt;

  return {
    pid: hasValidOwnerPid ? (lockRecord!.pid as number) : undefined,
    owner: typeof lockRecord?.owner === "string" ? lockRecord.owner : undefined,
    token: typeof lockRecord?.token === "string" ? lockRecord.token : undefined,
    stale,
  };
}

function readRegularLockFileBounded(
  filePath: string,
  lockPathForError: string,
  fsOps: HostMetaFsOps,
): { exists: true; stat: ReturnType<typeof fstatSync>; raw: string } | { exists: false } {
  let fd: number | undefined;
  try {
    fd = openSync(
      filePath,
      constants.O_RDONLY | (constants.O_NOFOLLOW ?? 0) | (constants.O_NONBLOCK ?? 0),
    );
    const stat = fsOps.fstatSync(fd);
    if (!stat.isFile()) {
      throw new Error(`Refusing to use symlinked or non-file host metadata lock: ${lockPathForError}`);
    }
    const { content, oversized } = readBoundedFdUtf8(fd, MAX_LOCK_FILE_BYTES, stat.size);
    if (oversized) {
      throw new Error(
        `Refusing to use oversized host metadata lock (exceeds ${MAX_LOCK_FILE_BYTES} bytes): ${lockPathForError}`,
      );
    }
    return { exists: true, stat, raw: content };
  } catch (err) {
    const code = (err as NodeJS.ErrnoException)?.code;
    if (code === "ENOENT" || code === "ENOTDIR") {
      return { exists: false };
    }
    if (code === "ELOOP") {
      throw new Error(`Refusing to use symlinked or non-file host metadata lock: ${lockPathForError}`);
    }
    throw err;
  } finally {
    if (fd !== undefined) {
      try {
        closeSync(fd);
      } catch {
        // ignore close errors
      }
    }
  }
}

function inspectLockFile(
  lockPath: string,
  staleLockMs: number,
  fsOps: HostMetaFsOps,
  onBeforeOpen?: () => void,
): LockInspection {
  let lstat;
  try {
    lstat = fsOps.lstatSync(lockPath);
  } catch (err) {
    const code = (err as NodeJS.ErrnoException)?.code;
    if (code === "ENOENT" || code === "ENOTDIR") {
      return { exists: false, stale: false };
    }
    throw err;
  }
  if (lstat.isSymbolicLink()) {
    throw new Error(`Refusing to use symlinked or non-file host metadata lock: ${lockPath}`);
  }

  if (lstat.isDirectory()) {
    let entries: string[];
    try {
      entries = readdirSync(lockPath);
    } catch (err) {
      const code = (err as NodeJS.ErrnoException)?.code;
      if (code === "ENOENT" || code === "ENOTDIR") {
        return { exists: false, stale: false };
      }
      throw err;
    }
    if (entries.length === 0) {
      return {
        exists: true,
        kind: "dir",
        isEmptyDir: true,
        dev: lstat.dev,
        ino: lstat.ino,
        stale: Date.now() - lstat.mtimeMs >= staleLockMs,
      };
    }
    if (entries.length !== 1 || entries[0] !== LOCK_DIR_OWNER_NAME) {
      throw new Error(`Refusing to use symlinked or non-file host metadata lock: ${lockPath}`);
    }
    const ownerPath = resolve(lockPath, LOCK_DIR_OWNER_NAME);
    let ownerLstat;
    try {
      ownerLstat = fsOps.lstatSync(ownerPath);
    } catch (err) {
      const code = (err as NodeJS.ErrnoException)?.code;
      if (code === "ENOENT" || code === "ENOTDIR") {
        return { exists: false, stale: false };
      }
      throw err;
    }
    if (ownerLstat.isSymbolicLink() || !ownerLstat.isFile()) {
      throw new Error(`Refusing to use symlinked or non-file host metadata lock: ${lockPath}`);
    }
    onBeforeOpen?.();
    const readRes = readRegularLockFileBounded(ownerPath, lockPath, fsOps);
    if (!readRes.exists) {
      return { exists: false, stale: false };
    }
    const parsed = parseLockRecordInspection(readRes.raw, readRes.stat.mtimeMs, staleLockMs);
    return {
      exists: true,
      kind: "dir",
      isEmptyDir: false,
      dev: lstat.dev,
      ino: lstat.ino,
      ...parsed,
    };
  }

  if (!lstat.isFile()) {
    throw new Error(`Refusing to use symlinked or non-file host metadata lock: ${lockPath}`);
  }

  onBeforeOpen?.();

  const readRes = readRegularLockFileBounded(lockPath, lockPath, fsOps);
  if (!readRes.exists) {
    return { exists: false, stale: false };
  }
  const parsed = parseLockRecordInspection(readRes.raw, readRes.stat.mtimeMs, staleLockMs);
  return {
    exists: true,
    kind: "file",
    isEmptyDir: false,
    dev: readRes.stat.dev,
    ino: readRes.stat.ino,
    ...parsed,
  };
}

function safeUnlinkOwnedLock(
  lockPath: string,
  expectedDev: number,
  expectedIno: number,
  fsOps: HostMetaFsOps,
  onBeforeUnlink?: () => void,
): void {
  let stat;
  try {
    stat = fsOps.lstatSync(lockPath);
  } catch (err) {
    const code = (err as NodeJS.ErrnoException)?.code;
    if (code === "ENOENT" || code === "ENOTDIR") {
      return;
    }
    return;
  }
  if (stat.isSymbolicLink() || !stat.isFile()) {
    return;
  }
  if (stat.dev !== expectedDev || stat.ino !== expectedIno) {
    return;
  }
  onBeforeUnlink?.();
  try {
    unlinkSync(lockPath);
  } catch {
    // ignore ENOENT or teardown races
  }
}

function safeReleaseOwnedLock(
  directory: string,
  lockPath: string,
  acquired: AcquiredLock,
  fsOps: HostMetaFsOps,
  onBeforeUnlink?: () => void,
): void {
  if (acquired.kind === "file") {
    safeUnlinkOwnedLock(lockPath, acquired.dev, acquired.ino, fsOps, onBeforeUnlink);
    return;
  }
  let stat;
  try {
    stat = fsOps.lstatSync(lockPath);
  } catch {
    return;
  }
  if (stat.isSymbolicLink() || !stat.isDirectory()) {
    return;
  }
  if (stat.dev !== acquired.dev || stat.ino !== acquired.ino) {
    return;
  }
  onBeforeUnlink?.();
  const trashPath = resolve(
    directory,
    `.host-lock-release-${process.pid}-${randomBytes(8).toString("hex")}`,
  );
  try {
    renameSync(lockPath, trashPath);
  } catch {
    try {
      if (acquired.ownerDev !== undefined && acquired.ownerIno !== undefined) {
        safeUnlinkOwnedLock(
          resolve(lockPath, LOCK_DIR_OWNER_NAME),
          acquired.ownerDev,
          acquired.ownerIno,
          fsOps,
        );
      }
      rmdirSync(lockPath);
    } catch {
      // ignore ENOENT / ENOTEMPTY teardown races
    }
    return;
  }
  try {
    rmSync(trashPath, { recursive: true, force: true });
  } catch {
    // ignore cleanup races
  }
}

interface ParsedReclaimLockName {
  dev: number;
  ino: number;
  gen: number;
}

function formatReclaimLockName(targetDev: number, targetIno: number, generation: number): string {
  return `${HOST_META_RECLAIM_LOCK_PREFIX}.${targetDev}-${targetIno}.g${generation}`;
}

function parseReclaimLockName(name: string): ParsedReclaimLockName | undefined {
  const match = RECLAIM_LOCK_NAME_PATTERN.exec(name);
  if (!match) {
    return undefined;
  }
  const dev = Number(match[1]);
  const ino = Number(match[2]);
  const gen = Number(match[3]);
  if (!Number.isSafeInteger(dev) || !Number.isSafeInteger(ino) || !Number.isSafeInteger(gen)) {
    return undefined;
  }
  return { dev, ino, gen };
}

function listTargetReclaimLocks(
  directory: string,
  targetDev: number,
  targetIno: number,
): Array<{ gen: number; path: string }> {
  let entries: string[];
  try {
    entries = readdirSync(directory);
  } catch (err) {
    const code = (err as NodeJS.ErrnoException)?.code;
    if (code === "ENOENT" || code === "ENOTDIR") {
      return [];
    }
    throw err;
  }

  const matches: Array<{ gen: number; path: string }> = [];
  for (const name of entries) {
    const parsed = parseReclaimLockName(name);
    if (!parsed || parsed.dev !== targetDev || parsed.ino !== targetIno) {
      continue;
    }
    matches.push({ gen: parsed.gen, path: resolve(directory, name) });
  }
  matches.sort((a, b) => a.gen - b.gen);
  return matches;
}

function sweepOrphanedReclaimLocks(
  directory: string,
  reclaimStaleMs: number,
  fsOps: HostMetaFsOps,
): void {
  let entries: string[];
  try {
    entries = readdirSync(directory);
  } catch {
    return;
  }

  const groups = new Map<string, Array<{ gen: number; path: string }>>();
  for (const name of entries) {
    const parsed = parseReclaimLockName(name);
    if (!parsed) {
      continue;
    }
    const key = `${parsed.dev}-${parsed.ino}`;
    let group = groups.get(key);
    if (!group) {
      group = [];
      groups.set(key, group);
    }
    group.push({ gen: parsed.gen, path: resolve(directory, name) });
  }

  for (const group of groups.values()) {
    group.sort((a, b) => a.gen - b.gen);
    const verifiedStale: Array<{ path: string; lock: AcquiredLock }> = [];
    let allStale = true;
    for (const entry of group) {
      let info: LockInspection;
      try {
        info = inspectLockFile(entry.path, reclaimStaleMs, fsOps);
      } catch {
        // Refuse to unlink symlinks, non-files, or unreadable entries during orphan sweep.
        allStale = false;
        break;
      }
      if (
        !info.exists ||
        !info.stale ||
        info.dev === undefined ||
        info.ino === undefined ||
        info.kind === undefined
      ) {
        allStale = false;
        break;
      }
      verifiedStale.push({
        path: entry.path,
        lock: { dev: info.dev, ino: info.ino, kind: info.kind },
      });
    }
    if (!allStale) {
      continue;
    }
    for (const staleEntry of verifiedStale) {
      safeReleaseOwnedLock(directory, staleEntry.path, staleEntry.lock, fsOps);
    }
  }
}

export interface ReclaimPhaseEvent {
  phase:
    | "before-acquire"
    | "before-unlink-primary"
    | "before-unlink-predecessor"
    | "before-unlink-self";
  targetPath: string;
  reclaimPath: string;
  generation: number;
}

/**
 * Serializes stale primary-lock reclamation via target-inode-keyed, monotonically
 * generation-stamped reclaim locks (`host.json.lock.reclaim.<dev>-<ino>.g<N>`).
 *
 * Contenders NEVER unlink a stale reclaim lock before holding a strictly higher
 * generation lock:
 * - If a reclaimer crashes leaving `g<K>` stale, contenders compete atomically via
 *   `linkSync` for `g<K+1>` (never mutating `g<K>`'s pathname).
 * - Only the sole winner of `g<K+1>` — after verifying no higher generation exists
 *   and every lower generation is still stale — may unlink `host.json.lock`, and only
 *   after `host.json.lock` is removed (while still holding `g<K+1>`) may it unlink the
 *   stale lower generations and finally its own `g<K+1>`.
 */
function tryReclaimStaleLock(
  directory: string,
  lockPath: string,
  target: LockInspection,
  staleLockMs: number,
  lockCtx: LockAcquisitionContext,
  onReclaimPhase?: (event: ReclaimPhaseEvent) => void,
): boolean {
  if (target.dev === undefined || target.ino === undefined || target.kind === undefined) {
    return false;
  }
  const targetDev = target.dev;
  const targetIno = target.ino;
  const reclaimStaleMs = Math.min(staleLockMs, RECLAIM_STALE_MS);

  // 1. Inspect existing reclaim generations for this exact stale primary inode.
  const existing = listTargetReclaimLocks(directory, targetDev, targetIno);
  let nextGen = 0;
  for (const entry of existing) {
    const reclaimInfo = inspectLockFile(entry.path, reclaimStaleMs, lockCtx.fsOps);
    if (!reclaimInfo.exists) {
      // Another reclaimer cleaned up concurrently; re-check primary lock on next iteration.
      return false;
    }
    if (!reclaimInfo.stale) {
      // A live reclaimer owns this generation; never unlink or preempt it.
      return false;
    }
    nextGen = Math.max(nextGen, entry.gen + 1);
  }
  if (nextGen > MAX_RECLAIM_GENERATION) {
    throw new Error(
      `Exceeded maximum host metadata reclaim generations (${MAX_RECLAIM_GENERATION}) for ${lockPath}`,
    );
  }

  // 2. Atomically acquire the next monotonic generation lock (never unlinking older ones first).
  const reclaimPath = resolve(directory, formatReclaimLockName(targetDev, targetIno, nextGen));
  onReclaimPhase?.({
    phase: "before-acquire",
    targetPath: lockPath,
    reclaimPath,
    generation: nextGen,
  });
  const reclaimToken = randomBytes(16).toString("hex");
  const acquiredReclaim = tryAcquireLockFile(
    directory,
    reclaimPath,
    {
      pid: process.pid,
      owner: `${process.pid}:${reclaimToken}`,
      token: reclaimToken,
      createdAt: Date.now(),
    },
    lockCtx,
  );
  if (!acquiredReclaim) {
    // Another contender won `nextGen` atomically. Never unlink `reclaimPath` here.
    return false;
  }

  let reclaimedOrTargetGone = false;
  const stalePredecessors: Array<{ path: string; lock: AcquiredLock }> = [];
  try {
    // 3. Post-acquire fencing: ensure no higher generation appeared and all lower
    //    generations are still present and stale.
    const afterAcquire = listTargetReclaimLocks(directory, targetDev, targetIno);
    if (afterAcquire.some((entry) => entry.gen > nextGen)) {
      return false;
    }
    for (const entry of afterAcquire) {
      if (entry.gen >= nextGen) {
        continue;
      }
      const predInfo = inspectLockFile(entry.path, reclaimStaleMs, lockCtx.fsOps);
      if (
        !predInfo.exists ||
        !predInfo.stale ||
        predInfo.dev === undefined ||
        predInfo.ino === undefined ||
        predInfo.kind === undefined
      ) {
        return false;
      }
      stalePredecessors.push({
        path: entry.path,
        lock: { dev: predInfo.dev, ino: predInfo.ino, kind: predInfo.kind },
      });
    }

    // 4. Re-verify `host.json.lock` still holds the exact stale target identity.
    const current = inspectLockFile(lockPath, staleLockMs, lockCtx.fsOps);
    if (!current.exists) {
      reclaimedOrTargetGone = true;
      return true;
    }
    if (
      current.stale &&
      current.kind === target.kind &&
      current.isEmptyDir === target.isEmptyDir &&
      current.dev === target.dev &&
      current.ino === target.ino &&
      current.pid === target.pid &&
      current.owner === target.owner &&
      current.token === target.token
    ) {
      onReclaimPhase?.({
        phase: "before-unlink-primary",
        targetPath: lockPath,
        reclaimPath,
        generation: nextGen,
      });
      try {
        if (current.kind === "dir") {
          if (current.isEmptyDir) {
            // Remove empty directories ONLY with rmdirSync so if a concurrent writer
            // atomically replaced the empty directory with a populated lock directory via
            // renameSync, rmdirSync fails with ENOTEMPTY and preserves mutual exclusion.
            rmdirSync(lockPath);
          } else {
            const trashPath = resolve(
              directory,
              `.host-lock-reclaim-trash-${process.pid}-${randomBytes(8).toString("hex")}`,
            );
            renameSync(lockPath, trashPath);
            try {
              rmSync(trashPath, { recursive: true, force: true });
            } catch {
              // ignore cleanup errors
            }
          }
        } else {
          unlinkSync(lockPath);
        }
        reclaimedOrTargetGone = true;
        return true;
      } catch (err) {
        const code = (err as NodeJS.ErrnoException)?.code;
        if (code === "ENOENT") {
          reclaimedOrTargetGone = true;
          return true;
        }
        if (code === "ENOTEMPTY" || code === "EEXIST") {
          return false;
        }
        throw err;
      }
    }
    return false;
  } finally {
    // 5. Only after `host.json.lock` is removed (and while still holding `nextGen`),
    //    remove verified-stale predecessor generations, then release our own generation.
    if (reclaimedOrTargetGone) {
      for (const pred of stalePredecessors) {
        safeReleaseOwnedLock(directory, pred.path, pred.lock, lockCtx.fsOps, () => {
          onReclaimPhase?.({
            phase: "before-unlink-predecessor",
            targetPath: pred.path,
            reclaimPath,
            generation: nextGen,
          });
        });
      }
    }
    safeReleaseOwnedLock(directory, reclaimPath, acquiredReclaim, lockCtx.fsOps, () => {
      onReclaimPhase?.({
        phase: "before-unlink-self",
        targetPath: reclaimPath,
        reclaimPath,
        generation: nextGen,
      });
    });
  }
}

function withHostMetadataLock<T>(
  directory: string,
  fn: () => T,
  options?: PublishHostMetadataOptions,
  sharedCtx?: LockAcquisitionContext,
): T {
  const lockPath = resolve(directory, HOST_META_LOCK_NAME);
  const lockTimeoutMs = options?.lockTimeoutMs ?? DEFAULT_LOCK_TIMEOUT_MS;
  const staleLockMs = options?.staleLockMs ?? DEFAULT_STALE_LOCK_MS;
  const lockToken = randomBytes(16).toString("hex");
  const lockOwner = `${process.pid}:${lockToken}`;
  const deadline = Date.now() + lockTimeoutMs;
  const lockCtx: LockAcquisitionContext = sharedCtx ?? {
    fsOps: resolveFsOps(options),
    hardLinksUnsupported: false,
    onBeforeLockPayloadWrite: options?.onBeforeLockPayloadWrite,
  };

  while (true) {
    const acquired = tryAcquireLockFile(
      directory,
      lockPath,
      {
        pid: process.pid,
        owner: lockOwner,
        token: lockToken,
        createdAt: Date.now(),
      },
      lockCtx,
    );
    if (acquired) {
      try {
        sweepOrphanedReclaimLocks(
          directory,
          Math.min(staleLockMs, RECLAIM_STALE_MS),
          lockCtx.fsOps,
        );
        return fn();
      } finally {
        safeReleaseOwnedLock(directory, lockPath, acquired, lockCtx.fsOps);
      }
    }

    const info = inspectLockFile(lockPath, staleLockMs, lockCtx.fsOps, options?.onBeforeLockOpen);
    if (!info.exists) {
      continue;
    }
    if (info.stale) {
      if (
        tryReclaimStaleLock(
          directory,
          lockPath,
          info,
          staleLockMs,
          lockCtx,
          options?.onReclaimPhase,
        )
      ) {
        continue;
      }
    } else {
      options?.onLockContended?.();
    }
    if (Date.now() >= deadline) {
      throw new Error(`Timed out waiting for host metadata lock: ${lockPath}`);
    }
    sleepSync(LOCK_RETRY_MS);
  }
}

export function resolveHostMetadataPath(baseDir: string = process.cwd()): string {
  return resolve(baseDir, DEFAULT_HOST_FILE);
}

export type HostMetadataCleanup = (() => void) & {
  readonly hostMetaPath: string;
};

export interface HostMetadata {
  localUrl: string;
  hostToken: string;
  ingestUrl: string;
  t3IngestUrl: string;
  shareUrl: string;
  startedAt: number;
}

export interface PublishHostMetadataOptions {
  /** Max time in ms to wait for `.peekfeed/host.json.lock`. Defaults to 5000ms. */
  lockTimeoutMs?: number;
  /** Age in ms after which a corrupt lockfile without a valid PID is considered stale. Valid locks are only reclaimed once their owner PID is proven dead (ESRCH). Defaults to 10000ms. */
  staleLockMs?: number;
  /** Optional test hook invoked after cleanup verifies token ownership and right before unlink. */
  onBeforeCleanupUnlink?: () => void;
  /** Optional test hook invoked between `lstatSync` and `openSync` when inspecting a contended lockfile. */
  onBeforeLockOpen?: () => void;
  /** Optional test hook invoked between `lstatSync` and `openSync` during cleanup verification. */
  onBeforeCleanupOpen?: () => void;
  /** Optional test hook invoked when acquiring `.peekfeed/host.json.lock` observes an active held lock. */
  onLockContended?: () => void;
  /** Optional test hook invoked at deterministic stages during stale-lock reclamation. */
  onReclaimPhase?: (event: ReclaimPhaseEvent) => void;
  /** Optional test hook invoked in the hard-link fallback right before writing lock PID/ownership payload. */
  onBeforeLockPayloadWrite?: () => void;
  /** Optional test hook invoked inside the lock critical section right before writing and publishing `host.json`. */
  onInCriticalSection?: () => void;
  /** Optional test hook overriding `linkSync` (e.g. to simulate filesystems without hard links such as exFAT/FAT32). */
  linkSyncImpl?: typeof linkSync;
  /** Optional test hook invoked after opening a directory with `O_DIRECTORY | O_NOFOLLOW` and right before `fchmodSync`. */
  onBeforeDirFchmod?: (dirPath: string) => void;
  /** Optional test hook overriding `fchmodSync` (e.g. to simulate `EPERM`/`ENOTSUP` or ignored mode changes). */
  fchmodSyncImpl?: typeof fchmodSync;
  /** Optional test hook overriding `lstatSync` (e.g. to simulate fixed `0644`/`0755` mount modes). */
  lstatSyncImpl?: typeof lstatSync;
  /** Optional test hook overriding `fstatSync` (e.g. to simulate fixed `0644` file modes). */
  fstatSyncImpl?: typeof fstatSync;
  /** Optional test hook overriding `writeSync` (e.g. to assert host tokens are never written before privacy verification). */
  writeSyncImpl?: typeof writeSync;
}

/**
 * Atomically publishes local host connection metadata to `<baseDir>/.peekfeed/host.json`
 * with verified private (`0600`) permissions, serialized across processes via
 * `.peekfeed/host.json.lock`, refusing symlinked `.peekfeed` directories or non-private
 * mounts, and cleaning up only if both the inode and `hostToken` still belong to this share.
 */
export function publishHostMetadata(
  metadata: HostMetadata,
  baseDir: string = process.cwd(),
  options?: PublishHostMetadataOptions,
): HostMetadataCleanup {
  const directory = resolve(baseDir, ".peekfeed");
  const hostMetaPath = resolveHostMetadataPath(baseDir);
  const fsOps = resolveFsOps(options);

  const ensureValidDirectory = () => {
    try {
      return ensurePrivateDirectoryMode(directory, fsOps);
    } catch (err) {
      if ((err as NodeJS.ErrnoException)?.code !== "ENOENT") {
        throw err;
      }
      mkdirSync(directory, { recursive: true, mode: 0o700 });
      return ensurePrivateDirectoryMode(directory, fsOps);
    }
  };

  const serializedMetadata = `${JSON.stringify(metadata)}\n`;
  const serializedMetadataBuf = Buffer.from(serializedMetadata, "utf8");
  const maxCleanupMetaBytes = Math.max(
    MAX_HOST_META_BYTES,
    serializedMetadataBuf.byteLength,
  );

  const lockCtx: LockAcquisitionContext = {
    fsOps,
    hardLinksUnsupported: false,
    onBeforeLockPayloadWrite: options?.onBeforeLockPayloadWrite,
  };

  ensureValidDirectory();
  const publishedIno = withHostMetadataLock(
    directory,
    () => {
      const verifiedDirStat = ensureValidDirectory();
      options?.onInCriticalSection?.();
      assertDirectoryIdentityUnchanged(directory, verifiedDirStat, fsOps);
      const temporaryDirectory = mkdtempSync(resolve(directory, "host-"));
      let verifiedTempDirStat: { dev: number; ino: number } | undefined;
      let tempFileIdentity: { path: string; dev: number; ino: number } | undefined;
      let tempFileRenamed = false;
      let fd: number | undefined;
      try {
        try {
          const initialTempDirStat = fsOps.lstatSync(temporaryDirectory);
          if (!initialTempDirStat.isSymbolicLink() && initialTempDirStat.isDirectory()) {
            verifiedTempDirStat = { dev: initialTempDirStat.dev, ino: initialTempDirStat.ino };
          }
        } catch {
          // ignore; ensurePrivateDirectoryMode below will report any failure
        }
        const ensuredTempDirStat = ensurePrivateDirectoryMode(temporaryDirectory, fsOps);
        verifiedTempDirStat = { dev: ensuredTempDirStat.dev, ino: ensuredTempDirStat.ino };
        const temporaryFile = resolve(temporaryDirectory, "host.json");
        fd = openSync(
          temporaryFile,
          constants.O_CREAT |
            constants.O_EXCL |
            constants.O_WRONLY |
            (constants.O_NOFOLLOW ?? 0),
          0o600,
        );
        const initialFileStat = fsOps.fstatSync(fd);
        tempFileIdentity = {
          path: temporaryFile,
          dev: initialFileStat.dev,
          ino: initialFileStat.ino,
        };
        // Verify effective file privacy BEFORE writing a single byte of hostToken to disk.
        ensurePrivateFdMode(fd, temporaryFile, fsOps);
        writeFullBufferToFd(fd, serializedMetadataBuf, temporaryFile, fsOps);
        fsyncSync(fd);
        const finalStat = fsOps.fstatSync(fd);
        tempFileIdentity = {
          path: temporaryFile,
          dev: finalStat.dev,
          ino: finalStat.ino,
        };
        assertPrivatePosixMode(finalStat.mode, temporaryFile, "file");
        if (finalStat.size !== serializedMetadataBuf.byteLength) {
          throw new Error(`Incomplete write while publishing host metadata: ${temporaryFile}`);
        }
        closeSync(fd);
        fd = undefined;
        assertDirectoryIdentityUnchanged(directory, verifiedDirStat, fsOps);
        assertDirectoryIdentityUnchanged(temporaryDirectory, verifiedTempDirStat, fsOps);
        renameSync(temporaryFile, hostMetaPath);
        tempFileRenamed = true;
        return finalStat.ino;
      } finally {
        if (fd !== undefined) {
          try {
            closeSync(fd);
          } catch {
            // ignore close errors during teardown
          }
        }
        safeCleanupVerifiedTempDir(
          directory,
          verifiedDirStat,
          temporaryDirectory,
          verifiedTempDirStat,
          tempFileRenamed ? undefined : tempFileIdentity,
          fsOps,
        );
      }
    },
    options,
    lockCtx,
  );

  const cleanup = () => {
    let dirStat;
    try {
      dirStat = fsOps.lstatSync(directory);
    } catch (err) {
      const code = (err as NodeJS.ErrnoException)?.code;
      if (code === "ENOENT" || code === "ENOTDIR") {
        return;
      }
      throw err;
    }
    if (dirStat.isSymbolicLink() || !dirStat.isDirectory()) {
      return;
    }

    withHostMetadataLock(
      directory,
      () => {
        let stat;
        try {
          stat = fsOps.lstatSync(hostMetaPath);
        } catch (err) {
          const code = (err as NodeJS.ErrnoException)?.code;
          if (code === "ENOENT" || code === "ENOTDIR") {
            return;
          }
          throw err;
        }
        if (stat.isSymbolicLink() || !stat.isFile()) {
          return;
        }
        if (publishedIno !== undefined && stat.ino !== publishedIno) {
          return;
        }

        options?.onBeforeCleanupOpen?.();

        let raw: string;
        let fd: number | undefined;
        try {
          fd = openSync(
            hostMetaPath,
            constants.O_RDONLY | (constants.O_NOFOLLOW ?? 0) | (constants.O_NONBLOCK ?? 0),
          );
          const fdStat = fsOps.fstatSync(fd);
          if (!fdStat.isFile()) {
            return;
          }
          if (publishedIno !== undefined && fdStat.ino !== publishedIno) {
            return;
          }
          const { content, oversized } = readBoundedFdUtf8(fd, maxCleanupMetaBytes, fdStat.size);
          if (oversized) {
            return;
          }
          raw = content;
        } catch (err) {
          const code = (err as NodeJS.ErrnoException)?.code;
          if (code === "ENOENT" || code === "ENOTDIR" || code === "ELOOP") {
            return;
          }
          throw err;
        } finally {
          if (fd !== undefined) {
            try {
              closeSync(fd);
            } catch {
              // ignore close errors
            }
          }
        }

        let current: { hostToken?: unknown } | null;
        try {
          current = JSON.parse(raw) as { hostToken?: unknown } | null;
        } catch {
          // Unparseable content cannot carry our verified hostToken (e.g. replaced in place).
          return;
        }
        if (current?.hostToken !== metadata.hostToken) {
          return;
        }

        options?.onBeforeCleanupUnlink?.();

        try {
          unlinkSync(hostMetaPath);
        } catch (err) {
          const code = (err as NodeJS.ErrnoException)?.code;
          if (code === "ENOENT" || code === "ENOTDIR" || code === "EISDIR") {
            return;
          }
          throw err;
        }
      },
      options,
      lockCtx,
    );
  };
  return Object.assign(cleanup, { hostMetaPath });
}
