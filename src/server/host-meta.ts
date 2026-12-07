import { randomBytes, timingSafeEqual } from "node:crypto";
import {
  closeSync,
  constants,
  fchmodSync,
  fstatSync,
  linkSync,
  lstatSync,
  mkdirSync,
  mkdtempSync,
  openSync,
  readFileSync,
  readSync,
  renameSync,
  rmSync,
  unlinkSync,
  writeSync,
} from "node:fs";
import { resolve } from "node:path";

export const DEFAULT_HOST_FILE = ".peekfeed/host.json";
export const HOST_META_LOCK_FILE = ".peekfeed/host.lock";

const DEFAULT_LOCK_TIMEOUT_MS = 5_000;
const DEFAULT_STALE_LOCK_MS = 2_000;
const MAX_LOCK_BACKOFF_MS = 50;
const MAX_IMMEDIATE_STALE_RECOVERIES = 8;
const MAX_RECLAIM_DEPTH = 4;
const HARD_LINK_UNSUPPORTED_CODES = new Set(["EXDEV", "EPERM", "ENOSYS", "EOPNOTSUPP", "ENOTSUP"]);
const SLEEP_BUFFER = new Int32Array(new SharedArrayBuffer(4));

export interface HostMetadata {
  localUrl: string;
  hostToken: string;
  ingestUrl: string;
  t3IngestUrl: string;
  shareUrl: string;
  startedAt: number;
}

export interface PublishHostMetadataOptions {
  lockTimeoutMs?: number;
  staleLockMs?: number;
  /** @internal Test hook invoked after detecting a stale lockfile and before per-inode reclamation. */
  onBeforeStaleReclaim?: (staleLock: { dev: number; ino: number }) => void;
  /** @internal Test hook invoked after populating a private staging lockfile and before atomic hard-link publication. */
  onBeforeLockPublish?: (stagedLock: {
    lockPath: string;
    stagingPath: string;
    dev: number;
    ino: number;
  }) => void;
  /** @internal Test hook invoked after creating a lockfile in the direct-create fallback path and before writing its payload. */
  onAfterLockFileCreate?: (createdLock: {
    lockPath: string;
    dev: number;
    ino: number;
  }) => void;
  /** @internal Test hook invoked after publishing a lockfile and before final live-link verification. */
  onBeforeLockVerify?: (publishedLock: {
    lockPath: string;
    dev: number;
    ino: number;
  }) => void;
  /** @internal Test hook to simulate filesystems without hard-link support (EXDEV/EPERM/ENOSYS). */
  simulateLinkErrorCode?: "EXDEV" | "EPERM" | "ENOSYS";
}

type LockCreationHooks = Pick<
  PublishHostMetadataOptions,
  "onBeforeLockPublish" | "onAfterLockFileCreate" | "onBeforeLockVerify" | "simulateLinkErrorCode"
>;

interface LockFilePayload {
  pid?: unknown;
  token?: unknown;
  createdAt?: unknown;
}

function tokensMatch(actual: unknown, expected: string): boolean {
  if (typeof actual !== "string") {
    return false;
  }
  const a = Buffer.from(actual, "utf8");
  const b = Buffer.from(expected, "utf8");
  return a.length === b.length && timingSafeEqual(a, b);
}

function sleepSync(ms: number): void {
  const duration = Math.max(1, Math.trunc(ms));
  try {
    Atomics.wait(SLEEP_BUFFER, 0, 0, duration);
  } catch {
    const end = Date.now() + duration;
    while (Date.now() < end) {
      // Fallback if Atomics.wait is unavailable on this runtime.
    }
  }
}

function isPidAlive(pid: number): boolean {
  if (!Number.isInteger(pid) || pid <= 0) {
    return false;
  }
  try {
    process.kill(pid, 0);
    return true;
  } catch (err) {
    return (err as NodeJS.ErrnoException)?.code === "EPERM";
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

function readLockPayloadSync(fd: number): LockFilePayload | null {
  const buf = Buffer.alloc(1024);
  const bytesRead = readSync(fd, buf, 0, buf.length, 0);
  if (bytesRead <= 0) {
    return null;
  }
  try {
    const parsed = JSON.parse(buf.subarray(0, bytesRead).toString("utf8")) as unknown;
    return parsed && typeof parsed === "object" ? (parsed as LockFilePayload) : null;
  } catch {
    return null;
  }
}

function assertRealDirectory(directory: string): void {
  const existingDir = lstatSync(directory);
  if (existingDir.isSymbolicLink() || !existingDir.isDirectory()) {
    throw new Error(`Refusing to write host metadata into non-directory or symlink: ${directory}`);
  }
}

function releaseOwnedLockFile(
  directory: string,
  lockPath: string,
  lockDev: number,
  lockIno: number,
  lockToken: string,
): void {
  let releaseFd: number | undefined;
  try {
    const dirStat = lstatSync(directory);
    if (dirStat.isSymbolicLink() || !dirStat.isDirectory()) {
      return;
    }
    const openedFd = openSync(
      lockPath,
      constants.O_RDONLY | constants.O_NONBLOCK | (constants.O_NOFOLLOW ?? 0),
    );
    releaseFd = openedFd;
    const fdStat = fstatSync(openedFd);
    if (!fdStat.isFile() || fdStat.dev !== lockDev || fdStat.ino !== lockIno) {
      return;
    }
    const current = readLockPayloadSync(openedFd);
    if (!current || current.pid !== process.pid || !tokensMatch(current.token, lockToken)) {
      return;
    }
    const pathStat = lstatSync(lockPath);
    if (
      pathStat.isSymbolicLink() ||
      !pathStat.isFile() ||
      pathStat.dev !== lockDev ||
      pathStat.ino !== lockIno
    ) {
      return;
    }
    unlinkSync(lockPath);
  } catch {
    // A removed, replaced, or symlinked lockfile is no longer owned by this caller.
  } finally {
    if (releaseFd !== undefined) {
      try {
        closeSync(releaseFd);
      } catch {
        // Ignore close errors.
      }
    }
  }
}

interface InspectedLockFile {
  dev: number;
  ino: number;
  pid: number | undefined;
  token: string | undefined;
  isStale: boolean;
}

interface OwnedLockHandle {
  dev: number;
  ino: number;
  token: string;
  release: () => void;
}

function inspectLockFile(
  lockPath: string,
  staleLockMs: number,
  expectedStat?: { dev: number; ino: number },
): InspectedLockFile | null {
  let pathStat;
  try {
    pathStat = lstatSync(lockPath);
  } catch (err) {
    if ((err as NodeJS.ErrnoException)?.code === "ENOENT") {
      return null;
    }
    throw err;
  }
  if (pathStat.isSymbolicLink() || !pathStat.isFile()) {
    throw new Error(`Refusing to use non-regular host metadata lockfile: ${lockPath}`);
  }
  if (expectedStat && (pathStat.dev !== expectedStat.dev || pathStat.ino !== expectedStat.ino)) {
    return null;
  }

  let fd: number | undefined;
  try {
    fd = openSync(
      lockPath,
      constants.O_RDONLY | constants.O_NONBLOCK | (constants.O_NOFOLLOW ?? 0),
    );
    const fdStat = fstatSync(fd);
    if (!fdStat.isFile() || fdStat.dev !== pathStat.dev || fdStat.ino !== pathStat.ino) {
      return null;
    }
    const parsed = readLockPayloadSync(fd);
    const rawPid = parsed?.pid;
    const pid =
      typeof rawPid === "number" && Number.isInteger(rawPid) && rawPid > 0 ? rawPid : undefined;
    const token = typeof parsed?.token === "string" ? parsed.token : undefined;
    const ageMs = Date.now() - fdStat.mtimeMs;
    const isStale =
      (pid !== undefined && !isPidAlive(pid)) || (pid === undefined && ageMs >= staleLockMs);
    return {
      dev: fdStat.dev,
      ino: fdStat.ino,
      pid,
      token,
      isStale,
    };
  } catch (err) {
    const code = (err as NodeJS.ErrnoException)?.code;
    if (code === "ELOOP" || code === "EISDIR") {
      throw new Error(`Refusing to use non-regular host metadata lockfile: ${lockPath}`);
    }
    if (code === "ENOENT") {
      return null;
    }
    throw err;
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

function unlinkRegularFileIfMatching(
  directory: string,
  filePath: string,
  expectedStat?: { dev: number; ino: number },
): void {
  try {
    const dirStat = lstatSync(directory);
    if (dirStat.isSymbolicLink() || !dirStat.isDirectory()) {
      return;
    }
    const st = lstatSync(filePath);
    if (st.isSymbolicLink() || !st.isFile()) {
      return;
    }
    if (expectedStat && (st.dev !== expectedStat.dev || st.ino !== expectedStat.ino)) {
      return;
    }
    unlinkSync(filePath);
  } catch {
    // Ignore cleanup errors (e.g. ENOENT if already removed).
  }
}

function verifyOwnedLockPathMatchesInode(
  directory: string,
  lockPath: string,
  expectedDev: number,
  expectedIno: number,
): boolean {
  assertRealDirectory(directory);
  let pathStat;
  try {
    pathStat = lstatSync(lockPath);
  } catch (err) {
    if ((err as NodeJS.ErrnoException)?.code === "ENOENT") {
      return false;
    }
    throw err;
  }
  if (pathStat.isSymbolicLink() || !pathStat.isFile()) {
    throw new Error(`Refusing to use non-regular host metadata lockfile: ${lockPath}`);
  }
  return pathStat.dev === expectedDev && pathStat.ino === expectedIno;
}

function verifyOwnedLockFileLive(
  directory: string,
  lockPath: string,
  expectedDev: number,
  expectedIno: number,
  expectedToken: string,
): boolean {
  if (!verifyOwnedLockPathMatchesInode(directory, lockPath, expectedDev, expectedIno)) {
    return false;
  }
  let fd: number | undefined;
  try {
    fd = openSync(
      lockPath,
      constants.O_RDONLY | constants.O_NONBLOCK | (constants.O_NOFOLLOW ?? 0),
    );
    const fdStat = fstatSync(fd);
    if (!fdStat.isFile() || fdStat.dev !== expectedDev || fdStat.ino !== expectedIno) {
      return false;
    }
    const payload = readLockPayloadSync(fd);
    if (!payload || payload.pid !== process.pid || !tokensMatch(payload.token, expectedToken)) {
      return false;
    }
    // Re-check lstat while fd is still open so the inode cannot have been recycled.
    return verifyOwnedLockPathMatchesInode(directory, lockPath, expectedDev, expectedIno);
  } catch (err) {
    const code = (err as NodeJS.ErrnoException)?.code;
    if (code === "ELOOP" || code === "EISDIR") {
      throw new Error(`Refusing to use non-regular host metadata lockfile: ${lockPath}`);
    }
    if (code === "ENOENT") {
      return false;
    }
    throw err;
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

function tryCreateOwnedLockFileDirect(
  directory: string,
  lockPath: string,
  hooks?: LockCreationHooks,
): OwnedLockHandle | null {
  assertRealDirectory(directory);
  const lockToken = randomBytes(16).toString("hex");
  let fd: number | undefined;
  try {
    fd = openSync(
      lockPath,
      constants.O_WRONLY | constants.O_CREAT | constants.O_EXCL | (constants.O_NOFOLLOW ?? 0),
      0o600,
    );
  } catch (err) {
    const code = (err as NodeJS.ErrnoException)?.code;
    if (code === "EEXIST") {
      return null;
    }
    if (code === "ELOOP") {
      throw new Error(`Refusing to use non-regular host metadata lockfile: ${lockPath}`);
    }
    throw err;
  }

  let lockDev: number | undefined;
  let lockIno: number | undefined;
  let written = false;
  let verifiedWhileOpen = false;
  try {
    const st = fstatSync(fd);
    if (!st.isFile()) {
      throw new Error(`Refusing to use non-regular host metadata lockfile: ${lockPath}`);
    }
    lockDev = st.dev;
    lockIno = st.ino;
    hooks?.onAfterLockFileCreate?.({ lockPath, dev: lockDev, ino: lockIno });
    const payload = Buffer.from(
      `${JSON.stringify({ pid: process.pid, token: lockToken, createdAt: Date.now() })}\n`,
      "utf8",
    );
    writeAllSync(fd, payload, "host metadata lockfile");
    fchmodSync(fd, 0o600);
    written = true;
    // Verify while fd is still open so an unlinked inode cannot be recycled before we notice.
    verifiedWhileOpen = verifyOwnedLockPathMatchesInode(directory, lockPath, lockDev, lockIno);
  } finally {
    try {
      closeSync(fd);
    } catch {
      // Ignore close errors.
    }
    if (!written && lockDev !== undefined && lockIno !== undefined) {
      unlinkRegularFileIfMatching(directory, lockPath, { dev: lockDev, ino: lockIno });
    }
  }

  if (!verifiedWhileOpen || lockDev === undefined || lockIno === undefined) {
    return null;
  }
  hooks?.onBeforeLockVerify?.({ lockPath, dev: lockDev, ino: lockIno });
  if (!verifyOwnedLockFileLive(directory, lockPath, lockDev, lockIno, lockToken)) {
    return null;
  }

  const ownedDev = lockDev;
  const ownedIno = lockIno;
  return {
    dev: ownedDev,
    ino: ownedIno,
    token: lockToken,
    release: () => {
      releaseOwnedLockFile(directory, lockPath, ownedDev, ownedIno, lockToken);
    },
  };
}

function tryCreateOwnedLockFile(
  directory: string,
  lockPath: string,
  hooks?: LockCreationHooks,
): OwnedLockHandle | null {
  assertRealDirectory(directory);
  const lockToken = randomBytes(16).toString("hex");
  const stagingPath = `${lockPath}.tmp.${process.pid}.${lockToken}`;
  let fd: number | undefined;
  let stagingCreated = false;
  let stagingCleaned = false;
  let lockDev: number | undefined;
  let lockIno: number | undefined;
  let fallbackToDirectCreate = false;

  try {
    try {
      fd = openSync(
        stagingPath,
        constants.O_WRONLY | constants.O_CREAT | constants.O_EXCL | (constants.O_NOFOLLOW ?? 0),
        0o600,
      );
      stagingCreated = true;
    } catch (err) {
      const code = (err as NodeJS.ErrnoException)?.code;
      if (code === "EEXIST") {
        return null;
      }
      if (code === "ELOOP") {
        throw new Error(`Refusing to use non-regular host metadata lockfile: ${lockPath}`);
      }
      throw err;
    }

    try {
      const st = fstatSync(fd);
      if (!st.isFile()) {
        throw new Error(`Refusing to use non-regular host metadata lockfile: ${lockPath}`);
      }
      lockDev = st.dev;
      lockIno = st.ino;
      const payload = Buffer.from(
        `${JSON.stringify({ pid: process.pid, token: lockToken, createdAt: Date.now() })}\n`,
        "utf8",
      );
      writeAllSync(fd, payload, "host metadata lockfile");
      fchmodSync(fd, 0o600);
    } finally {
      try {
        closeSync(fd);
      } catch {
        // Ignore close errors.
      }
      fd = undefined;
    }

    if (lockDev === undefined || lockIno === undefined) {
      throw new Error(`Failed to stat staged host metadata lockfile: ${lockPath}`);
    }
    const stagedDev = lockDev;
    const stagedIno = lockIno;

    hooks?.onBeforeLockPublish?.({ lockPath, stagingPath, dev: stagedDev, ino: stagedIno });

    if (!verifyOwnedLockPathMatchesInode(directory, stagingPath, stagedDev, stagedIno)) {
      return null;
    }
    try {
      if (hooks?.simulateLinkErrorCode) {
        const simulated = new Error(
          `Simulated hard-link failure (${hooks.simulateLinkErrorCode})`,
        ) as NodeJS.ErrnoException;
        simulated.code = hooks.simulateLinkErrorCode;
        throw simulated;
      }
      linkSync(stagingPath, lockPath);
    } catch (err) {
      const code = (err as NodeJS.ErrnoException)?.code;
      if (code === "EEXIST") {
        return null;
      }
      if (code === "ELOOP") {
        throw new Error(`Refusing to use non-regular host metadata lockfile: ${lockPath}`);
      }
      if (code === "ENOENT") {
        assertRealDirectory(directory);
        return null;
      }
      if (code !== undefined && HARD_LINK_UNSUPPORTED_CODES.has(code)) {
        fallbackToDirectCreate = true;
      } else {
        throw err;
      }
    }

    if (!fallbackToDirectCreate) {
      unlinkRegularFileIfMatching(directory, stagingPath, { dev: stagedDev, ino: stagedIno });
      stagingCleaned = true;

      hooks?.onBeforeLockVerify?.({ lockPath, dev: stagedDev, ino: stagedIno });
      if (!verifyOwnedLockFileLive(directory, lockPath, stagedDev, stagedIno, lockToken)) {
        return null;
      }

      return {
        dev: stagedDev,
        ino: stagedIno,
        token: lockToken,
        release: () => {
          releaseOwnedLockFile(directory, lockPath, stagedDev, stagedIno, lockToken);
        },
      };
    }
  } finally {
    if (stagingCreated && !stagingCleaned) {
      unlinkRegularFileIfMatching(
        directory,
        stagingPath,
        lockDev !== undefined && lockIno !== undefined
          ? { dev: lockDev, ino: lockIno }
          : undefined,
      );
    }
  }

  return tryCreateOwnedLockFileDirect(directory, lockPath, hooks);
}

function tryReclaimStaleLockFile(
  directory: string,
  baseLockPath: string,
  targetLockPath: string,
  stale: InspectedLockFile,
  staleLockMs: number,
  hooks?: Pick<LockCreationHooks, "simulateLinkErrorCode">,
  depth = 0,
): boolean {
  const reclaimLockPath = `${baseLockPath}.reclaim.${stale.dev}.${stale.ino}`;
  if (reclaimLockPath === targetLockPath) {
    return false;
  }
  const reclaimHandle = tryCreateOwnedLockFile(directory, reclaimLockPath, hooks);
  if (!reclaimHandle) {
    // Another reclaimer already holds the per-inode reclaim lock for (stale.dev, stale.ino).
    // Never unlink targetLockPath; only recover the reclaim lock itself if it is stale.
    const existingReclaim = inspectLockFile(reclaimLockPath, staleLockMs);
    if (existingReclaim?.isStale && depth < MAX_RECLAIM_DEPTH) {
      return tryReclaimStaleLockFile(
        directory,
        baseLockPath,
        reclaimLockPath,
        existingReclaim,
        staleLockMs,
        hooks,
        depth + 1,
      );
    }
    return false;
  }

  try {
    assertRealDirectory(directory);
    const current = inspectLockFile(targetLockPath, staleLockMs, {
      dev: stale.dev,
      ino: stale.ino,
    });
    if (!current || !current.isStale) {
      return false;
    }
    if (stale.pid !== undefined && current.pid !== stale.pid) {
      return false;
    }
    if (stale.token !== undefined && !tokensMatch(current.token, stale.token)) {
      return false;
    }
    const reStat = lstatSync(targetLockPath);
    if (
      reStat.isSymbolicLink() ||
      !reStat.isFile() ||
      reStat.dev !== stale.dev ||
      reStat.ino !== stale.ino
    ) {
      return false;
    }
    unlinkSync(targetLockPath);
    return true;
  } catch (err) {
    if ((err as NodeJS.ErrnoException)?.code === "ENOENT") {
      return true;
    }
    throw err;
  } finally {
    reclaimHandle.release();
  }
}

function acquireHostMetadataLock(
  directory: string,
  options?: PublishHostMetadataOptions,
): () => void {
  const lockPath = resolve(directory, "host.lock");
  const timeoutMs = Math.max(1, options?.lockTimeoutMs ?? DEFAULT_LOCK_TIMEOUT_MS);
  const staleLockMs = Math.max(1, options?.staleLockMs ?? DEFAULT_STALE_LOCK_MS);
  const deadline = Date.now() + timeoutMs;
  let backoffMs = 5;
  let staleRecoveries = 0;

  const reclaimHooks = options?.simulateLinkErrorCode
    ? { simulateLinkErrorCode: options.simulateLinkErrorCode }
    : undefined;

  while (true) {
    const ownedLock = tryCreateOwnedLockFile(directory, lockPath, options);
    if (ownedLock) {
      return ownedLock.release;
    }

    const existing = inspectLockFile(lockPath, staleLockMs);
    let recoveredStale = existing === null;
    if (existing?.isStale) {
      options?.onBeforeStaleReclaim?.({ dev: existing.dev, ino: existing.ino });
      recoveredStale = tryReclaimStaleLockFile(
        directory,
        lockPath,
        lockPath,
        existing,
        staleLockMs,
        reclaimHooks,
      );
    }

    if (recoveredStale && staleRecoveries < MAX_IMMEDIATE_STALE_RECOVERIES) {
      staleRecoveries += 1;
      continue;
    }

    const remainingMs = deadline - Date.now();
    if (remainingMs <= 0) {
      throw new Error(`Timed out waiting for host metadata lock: ${lockPath}`);
    }
    sleepSync(Math.min(backoffMs, remainingMs));
    backoffMs = Math.min(MAX_LOCK_BACKOFF_MS, backoffMs * 2);
  }
}

function withHostMetadataLock<T>(
  directory: string,
  fn: () => T,
  options?: PublishHostMetadataOptions,
): T {
  const release = acquireHostMetadataLock(directory, options);
  try {
    return fn();
  } finally {
    release();
  }
}

/**
 * Atomically publishes local host connection metadata to `<baseDir>/.peekfeed/host.json`
 * with mode `0600`, serializing publication and cleanup under `<baseDir>/.peekfeed/host.lock`,
 * refusing symlinked `.peekfeed` directories, and cleaning up only if device, inode,
 * regular-file status, and `hostToken` still belong to this share.
 */
export function publishHostMetadata(
  metadata: HostMetadata,
  baseDir: string = process.cwd(),
  options?: PublishHostMetadataOptions,
): () => void {
  const directory = resolve(baseDir, ".peekfeed");
  const hostMetaPath = resolve(baseDir, DEFAULT_HOST_FILE);
  try {
    assertRealDirectory(directory);
  } catch (err) {
    if ((err as NodeJS.ErrnoException)?.code !== "ENOENT") {
      throw err;
    }
    mkdirSync(directory, { recursive: true, mode: 0o700 });
  }
  const temporaryDirectory = mkdtempSync(resolve(directory, "host-"));
  let publishedDev: number | undefined;
  let publishedIno: number | undefined;
  try {
    const temporaryFile = resolve(temporaryDirectory, "host.json");
    const payload = Buffer.from(`${JSON.stringify(metadata)}\n`, "utf8");
    const fd = openSync(
      temporaryFile,
      constants.O_WRONLY | constants.O_CREAT | constants.O_EXCL | (constants.O_NOFOLLOW ?? 0),
      0o600,
    );
    try {
      writeAllSync(fd, payload, "staged host metadata");
      fchmodSync(fd, 0o600);
      const st = fstatSync(fd);
      publishedDev = st.dev;
      publishedIno = st.ino;
    } finally {
      closeSync(fd);
    }
    withHostMetadataLock(
      directory,
      () => {
        assertRealDirectory(directory);
        renameSync(temporaryFile, hostMetaPath);
      },
      options,
    );
  } finally {
    rmSync(temporaryDirectory, { recursive: true, force: true });
  }
  return () => {
    if (publishedDev === undefined || publishedIno === undefined) {
      return;
    }
    try {
      const preDirStat = lstatSync(directory);
      if (preDirStat.isSymbolicLink() || !preDirStat.isDirectory()) {
        return;
      }
      withHostMetadataLock(
        directory,
        () => {
          let fd: number | undefined;
          try {
            const dirStat = lstatSync(directory);
            if (dirStat.isSymbolicLink() || !dirStat.isDirectory()) {
              return;
            }
            fd = openSync(
              hostMetaPath,
              constants.O_RDONLY | constants.O_NONBLOCK | (constants.O_NOFOLLOW ?? 0),
            );
            const fdStat = fstatSync(fd);
            if (!fdStat.isFile() || fdStat.dev !== publishedDev || fdStat.ino !== publishedIno) {
              return;
            }
            const current = JSON.parse(readFileSync(fd, "utf8")) as { hostToken?: unknown } | null;
            if (!current || !tokensMatch(current.hostToken, metadata.hostToken)) {
              return;
            }
            const pathStat = lstatSync(hostMetaPath);
            if (
              pathStat.isSymbolicLink() ||
              !pathStat.isFile() ||
              pathStat.dev !== publishedDev ||
              pathStat.ino !== publishedIno
            ) {
              return;
            }
            unlinkSync(hostMetaPath);
          } finally {
            if (fd !== undefined) {
              try {
                closeSync(fd);
              } catch {
                // Ignore close errors.
              }
            }
          }
        },
        options,
      );
    } catch {
      // A removed, replaced, symlinked, locked, or unreadable file is no longer managed by this share.
    }
  };
}
