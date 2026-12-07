import { randomBytes } from "node:crypto";
import {
  chmodSync,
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
  readFileSync,
  renameSync,
  rmSync,
  unlinkSync,
  writeFileSync,
  writeSync,
} from "node:fs";
import { resolve } from "node:path";

export const DEFAULT_HOST_FILE = ".peekfeed/host.json";

const HOST_META_LOCK_NAME = "host.json.lock";
const HOST_META_RECLAIM_LOCK_NAME = "host.json.lock.reclaim";
const DEFAULT_LOCK_TIMEOUT_MS = 5000;
const DEFAULT_STALE_LOCK_MS = 10_000;
const LOCK_RETRY_MS = 10;
const RECLAIM_STALE_MS = 5000;
const SLEEP_BUFFER = new Int32Array(new SharedArrayBuffer(4));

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
}

/**
 * Atomically publishes a complete lock ownership file at `lockPath` without replacing an
 * existing file: writes the full JSON payload to a unique `0o600` temp file in `directory`,
 * fsyncs and closes it, links it into `lockPath` with `linkSync` (fails with `EEXIST` if
 * already present), and unlinks the temp path. Readers therefore never observe a partial
 * or empty lockfile.
 */
function tryAcquireLockFile(
  directory: string,
  lockPath: string,
  payloadObj: LockPayload,
): AcquiredLock | undefined {
  const tmpPath = resolve(
    directory,
    `.host-lock-tmp-${process.pid}-${randomBytes(12).toString("hex")}`,
  );
  const openFlags =
    constants.O_CREAT |
    constants.O_EXCL |
    constants.O_WRONLY |
    (constants.O_NOFOLLOW ?? 0);
  const payload = Buffer.from(`${JSON.stringify(payloadObj)}\n`, "utf8");

  let fd: number | undefined;
  let tmpCreated = false;
  try {
    fd = openSync(tmpPath, openFlags, 0o600);
    tmpCreated = true;
    let offset = 0;
    while (offset < payload.byteLength) {
      const written = writeSync(fd, payload, offset, payload.byteLength - offset);
      if (written <= 0) {
        throw new Error(`Short write while creating host metadata lock: ${lockPath}`);
      }
      offset += written;
    }
    if (process.platform !== "win32") {
      fchmodSync(fd, 0o600);
    }
    fsyncSync(fd);
    const stat = fstatSync(fd);
    closeSync(fd);
    fd = undefined;

    try {
      linkSync(tmpPath, lockPath);
    } catch (err) {
      if ((err as NodeJS.ErrnoException)?.code === "EEXIST") {
        return undefined;
      }
      throw err;
    }

    return { dev: stat.dev, ino: stat.ino };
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
  dev?: number;
  ino?: number;
  pid?: number;
  owner?: string;
  token?: string;
  stale: boolean;
}

function inspectLockFile(lockPath: string, staleLockMs: number): LockInspection {
  let stat;
  try {
    stat = lstatSync(lockPath);
  } catch (err) {
    const code = (err as NodeJS.ErrnoException)?.code;
    if (code === "ENOENT" || code === "ENOTDIR") {
      return { exists: false, stale: false };
    }
    throw err;
  }
  if (stat.isSymbolicLink() || !stat.isFile()) {
    throw new Error(`Refusing to use symlinked or non-file host metadata lock: ${lockPath}`);
  }

  let raw = "";
  try {
    raw = readFileSync(lockPath, "utf8");
  } catch (err) {
    const code = (err as NodeJS.ErrnoException)?.code;
    if (code === "ENOENT" || code === "ENOTDIR") {
      return { exists: false, stale: false };
    }
    throw err;
  }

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
  const staleByMtime = now - stat.mtimeMs >= staleLockMs;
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
    exists: true,
    dev: stat.dev,
    ino: stat.ino,
    pid: hasValidOwnerPid ? (lockRecord!.pid as number) : undefined,
    owner: typeof lockRecord?.owner === "string" ? lockRecord.owner : undefined,
    token: typeof lockRecord?.token === "string" ? lockRecord.token : undefined,
    stale,
  };
}

function safeUnlinkOwnedLock(
  lockPath: string,
  expectedDev: number,
  expectedIno: number,
): void {
  let stat;
  try {
    stat = lstatSync(lockPath);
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
  try {
    unlinkSync(lockPath);
  } catch {
    // ignore ENOENT or teardown races
  }
}

function tryReclaimStaleLock(
  directory: string,
  lockPath: string,
  reclaimLockPath: string,
  target: LockInspection,
  staleLockMs: number,
): boolean {
  const reclaimToken = randomBytes(16).toString("hex");
  const acquiredReclaim = tryAcquireLockFile(directory, reclaimLockPath, {
    pid: process.pid,
    owner: `${process.pid}:${reclaimToken}`,
    token: reclaimToken,
    createdAt: Date.now(),
  });

  if (!acquiredReclaim) {
    // Apply the exact same proven-dead-owner rule to the reclaim lock: never steal a
    // live reclaimer's lock based on age alone.
    const reclaimInfo = inspectLockFile(reclaimLockPath, Math.min(staleLockMs, RECLAIM_STALE_MS));
    if (
      reclaimInfo.exists &&
      reclaimInfo.stale &&
      reclaimInfo.dev !== undefined &&
      reclaimInfo.ino !== undefined
    ) {
      safeUnlinkOwnedLock(reclaimLockPath, reclaimInfo.dev, reclaimInfo.ino);
    }
    return false;
  }

  try {
    const current = inspectLockFile(lockPath, staleLockMs);
    if (!current.exists) {
      return true;
    }
    if (
      current.stale &&
      current.dev === target.dev &&
      current.ino === target.ino &&
      current.pid === target.pid &&
      current.owner === target.owner &&
      current.token === target.token
    ) {
      try {
        unlinkSync(lockPath);
        return true;
      } catch (err) {
        if ((err as NodeJS.ErrnoException)?.code === "ENOENT") {
          return true;
        }
        throw err;
      }
    }
    return false;
  } finally {
    safeUnlinkOwnedLock(reclaimLockPath, acquiredReclaim.dev, acquiredReclaim.ino);
  }
}

function withHostMetadataLock<T>(
  directory: string,
  fn: () => T,
  options?: { lockTimeoutMs?: number; staleLockMs?: number; onLockContended?: () => void },
): T {
  const lockPath = resolve(directory, HOST_META_LOCK_NAME);
  const reclaimLockPath = resolve(directory, HOST_META_RECLAIM_LOCK_NAME);
  const lockTimeoutMs = options?.lockTimeoutMs ?? DEFAULT_LOCK_TIMEOUT_MS;
  const staleLockMs = options?.staleLockMs ?? DEFAULT_STALE_LOCK_MS;
  const lockToken = randomBytes(16).toString("hex");
  const lockOwner = `${process.pid}:${lockToken}`;
  const deadline = Date.now() + lockTimeoutMs;

  while (true) {
    const acquired = tryAcquireLockFile(directory, lockPath, {
      pid: process.pid,
      owner: lockOwner,
      token: lockToken,
      createdAt: Date.now(),
    });
    if (acquired) {
      try {
        return fn();
      } finally {
        safeUnlinkOwnedLock(lockPath, acquired.dev, acquired.ino);
      }
    }

    const info = inspectLockFile(lockPath, staleLockMs);
    if (!info.exists) {
      continue;
    }
    if (info.stale) {
      if (tryReclaimStaleLock(directory, lockPath, reclaimLockPath, info, staleLockMs)) {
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
  /** Optional test hook invoked when acquiring `.peekfeed/host.json.lock` observes an active held lock. */
  onLockContended?: () => void;
}

/**
 * Atomically publishes local host connection metadata to `<baseDir>/.peekfeed/host.json`
 * with mode `0600`, serialized across processes via `.peekfeed/host.json.lock`, refusing
 * symlinked `.peekfeed` directories and cleaning up only if both the inode and `hostToken`
 * still belong to this share.
 */
export function publishHostMetadata(
  metadata: HostMetadata,
  baseDir: string = process.cwd(),
  options?: PublishHostMetadataOptions,
): HostMetadataCleanup {
  const directory = resolve(baseDir, ".peekfeed");
  const hostMetaPath = resolveHostMetadataPath(baseDir);

  const ensureValidDirectory = () => {
    try {
      const existingDir = lstatSync(directory);
      if (existingDir.isSymbolicLink() || !existingDir.isDirectory()) {
        throw new Error(`Refusing to write host metadata into non-directory or symlink: ${directory}`);
      }
    } catch (err) {
      if ((err as NodeJS.ErrnoException)?.code !== "ENOENT") {
        throw err;
      }
      mkdirSync(directory, { recursive: true, mode: 0o700 });
    }
  };

  ensureValidDirectory();
  const publishedIno = withHostMetadataLock(
    directory,
    () => {
      ensureValidDirectory();
      const temporaryDirectory = mkdtempSync(resolve(directory, "host-"));
      try {
        const temporaryFile = resolve(temporaryDirectory, "host.json");
        writeFileSync(temporaryFile, `${JSON.stringify(metadata)}\n`, { mode: 0o600 });
        chmodSync(temporaryFile, 0o600);
        const ino = lstatSync(temporaryFile).ino;
        renameSync(temporaryFile, hostMetaPath);
        return ino;
      } finally {
        rmSync(temporaryDirectory, { recursive: true, force: true });
      }
    },
    options,
  );

  const cleanup = () => {
    let dirStat;
    try {
      dirStat = lstatSync(directory);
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
          stat = lstatSync(hostMetaPath);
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

        let raw: string;
        try {
          raw = readFileSync(hostMetaPath, "utf8");
        } catch (err) {
          const code = (err as NodeJS.ErrnoException)?.code;
          if (code === "ENOENT" || code === "ENOTDIR") {
            return;
          }
          throw err;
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
    );
  };
  return Object.assign(cleanup, { hostMetaPath });
}
