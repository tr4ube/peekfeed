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
  readdirSync,
  readSync,
  renameSync,
  rmSync,
  unlinkSync,
  writeFileSync,
  writeSync,
} from "node:fs";
import { resolve } from "node:path";

export const DEFAULT_HOST_FILE = ".peekfeed/host.json";

const HOST_META_LOCK_NAME = "host.json.lock";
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
}

interface LockAcquisitionContext {
  linkSyncImpl?: typeof linkSync;
  hardLinksUnsupported: boolean;
}

const HARD_LINK_UNSUPPORTED_CODES = new Set([
  "EOPNOTSUPP",
  "ENOTSUP",
  "ENOSYS",
  "EXDEV",
  "EPERM",
]);

const CHMOD_UNSUPPORTED_CODES = new Set(["EOPNOTSUPP", "ENOTSUP", "ENOSYS"]);

function isHardLinkUnsupportedError(err: unknown): boolean {
  const code = (err as NodeJS.ErrnoException | undefined)?.code;
  return typeof code === "string" && HARD_LINK_UNSUPPORTED_CODES.has(code);
}

function isChmodUnsupportedError(err: unknown, tolerateEperm: boolean): boolean {
  const code = (err as NodeJS.ErrnoException | undefined)?.code;
  if (typeof code !== "string") {
    return false;
  }
  return CHMOD_UNSUPPORTED_CODES.has(code) || (tolerateEperm && code === "EPERM");
}

function writeAndFinalizeLockFd(
  fd: number,
  lockPath: string,
  payload: Buffer,
  tolerateChmodEperm: boolean,
): { dev: number; ino: number } {
  let offset = 0;
  while (offset < payload.byteLength) {
    const written = writeSync(fd, payload, offset, payload.byteLength - offset);
    if (written <= 0) {
      throw new Error(`Short write while creating host metadata lock: ${lockPath}`);
    }
    offset += written;
  }
  if (process.platform !== "win32") {
    try {
      fchmodSync(fd, 0o600);
    } catch (err) {
      if (!isChmodUnsupportedError(err, tolerateChmodEperm)) {
        throw err;
      }
    }
  }
  fsyncSync(fd);
  const stat = fstatSync(fd);
  if (stat.size !== payload.byteLength) {
    throw new Error(`Incomplete write while creating host metadata lock: ${lockPath}`);
  }
  return { dev: stat.dev, ino: stat.ino };
}

function verifyPublishedLockIdentity(
  lockPath: string,
  expectedDev: number,
  expectedIno: number,
  expectedSize: number,
): boolean {
  let publishedStat;
  try {
    publishedStat = lstatSync(lockPath);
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

/**
 * Fallback atomic lock acquisition for filesystems without hard links (e.g. exFAT/FAT32):
 * atomically creates `lockPath` exclusively via `O_CREAT | O_EXCL | O_WRONLY | O_NOFOLLOW`,
 * writes the full JSON payload, fsyncs, and verifies the published regular-file identity.
 */
function tryAcquireLockFileDirect(
  lockPath: string,
  payload: Buffer,
  openFlags: number,
): AcquiredLock | undefined {
  let fd: number | undefined;
  let createdIdentity: { dev: number; ino: number } | undefined;
  let acquired = false;
  try {
    try {
      fd = openSync(lockPath, openFlags, 0o600);
    } catch (err) {
      const code = (err as NodeJS.ErrnoException)?.code;
      if (code === "EEXIST" || code === "ELOOP") {
        return undefined;
      }
      throw err;
    }

    const initialStat = fstatSync(fd);
    createdIdentity = { dev: initialStat.dev, ino: initialStat.ino };

    const stat = writeAndFinalizeLockFd(fd, lockPath, payload, true);
    closeSync(fd);
    fd = undefined;

    if (!verifyPublishedLockIdentity(lockPath, stat.dev, stat.ino, payload.byteLength)) {
      return undefined;
    }

    acquired = true;
    return { dev: stat.dev, ino: stat.ino };
  } finally {
    if (fd !== undefined) {
      try {
        closeSync(fd);
      } catch {
        // ignore close errors during teardown
      }
    }
    if (!acquired && createdIdentity) {
      safeUnlinkOwnedLock(lockPath, createdIdentity.dev, createdIdentity.ino);
    }
  }
}

/**
 * Atomically publishes a complete lock ownership file at `lockPath` without replacing an
 * existing file: writes the full JSON payload to a unique `0o600` temp file in `directory`,
 * fsyncs and closes it, links it into `lockPath` with `linkSync` (fails with `EEXIST` if
 * already present), and unlinks the temp path. Readers therefore never observe a partial
 * or empty lockfile on POSIX/NTFS filesystems.
 *
 * When the underlying filesystem does not support hard links (`EOPNOTSUPP`, `ENOTSUP`,
 * `ENOSYS`, `EXDEV`, or `EPERM`, such as exFAT/FAT32), cleanly unlinks the temp file and
 * falls back to atomic `O_CREAT | O_EXCL | O_WRONLY | O_NOFOLLOW` creation at `lockPath`,
 * preserving mutual exclusion and symlink safety.
 */
function tryAcquireLockFile(
  directory: string,
  lockPath: string,
  payloadObj: LockPayload,
  ctx?: LockAcquisitionContext,
): AcquiredLock | undefined {
  const openFlags =
    constants.O_CREAT |
    constants.O_EXCL |
    constants.O_WRONLY |
    (constants.O_NOFOLLOW ?? 0);
  const payload = Buffer.from(`${JSON.stringify(payloadObj)}\n`, "utf8");

  if (ctx?.hardLinksUnsupported) {
    return tryAcquireLockFileDirect(lockPath, payload, openFlags);
  }

  const tmpPath = resolve(
    directory,
    `.host-lock-tmp-${process.pid}-${randomBytes(12).toString("hex")}`,
  );
  const linkImpl = ctx?.linkSyncImpl ?? linkSync;

  let fd: number | undefined;
  let tmpCreated = false;
  try {
    fd = openSync(tmpPath, openFlags, 0o600);
    tmpCreated = true;
    const stat = writeAndFinalizeLockFd(fd, lockPath, payload, false);
    closeSync(fd);
    fd = undefined;

    try {
      linkImpl(tmpPath, lockPath);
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
        if (ctx) {
          ctx.hardLinksUnsupported = true;
        }
        return tryAcquireLockFileDirect(lockPath, payload, openFlags);
      }
      throw err;
    }

    // Verify that `lockPath` points to our exact published (dev, ino) regular file
    // before entering any critical section.
    if (!verifyPublishedLockIdentity(lockPath, stat.dev, stat.ino, payload.byteLength)) {
      return undefined;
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

function inspectLockFile(
  lockPath: string,
  staleLockMs: number,
  onBeforeOpen?: () => void,
): LockInspection {
  let lstat;
  try {
    lstat = lstatSync(lockPath);
  } catch (err) {
    const code = (err as NodeJS.ErrnoException)?.code;
    if (code === "ENOENT" || code === "ENOTDIR") {
      return { exists: false, stale: false };
    }
    throw err;
  }
  if (lstat.isSymbolicLink() || !lstat.isFile()) {
    throw new Error(`Refusing to use symlinked or non-file host metadata lock: ${lockPath}`);
  }

  onBeforeOpen?.();

  let fd: number | undefined;
  let stat;
  let raw = "";
  try {
    fd = openSync(
      lockPath,
      constants.O_RDONLY | (constants.O_NOFOLLOW ?? 0) | (constants.O_NONBLOCK ?? 0),
    );
    stat = fstatSync(fd);
    if (!stat.isFile()) {
      throw new Error(`Refusing to use symlinked or non-file host metadata lock: ${lockPath}`);
    }
    const { content, oversized } = readBoundedFdUtf8(fd, MAX_LOCK_FILE_BYTES, stat.size);
    if (oversized) {
      throw new Error(
        `Refusing to use oversized host metadata lock (exceeds ${MAX_LOCK_FILE_BYTES} bytes): ${lockPath}`,
      );
    }
    raw = content;
  } catch (err) {
    const code = (err as NodeJS.ErrnoException)?.code;
    if (code === "ENOENT" || code === "ENOTDIR") {
      return { exists: false, stale: false };
    }
    if (code === "ELOOP") {
      throw new Error(`Refusing to use symlinked or non-file host metadata lock: ${lockPath}`);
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
  onBeforeUnlink?: () => void,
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
  onBeforeUnlink?.();
  try {
    unlinkSync(lockPath);
  } catch {
    // ignore ENOENT or teardown races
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

function sweepOrphanedReclaimLocks(directory: string, reclaimStaleMs: number): void {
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
    const verifiedStale: Array<{ path: string; dev: number; ino: number }> = [];
    let allStale = true;
    for (const entry of group) {
      let info: LockInspection;
      try {
        info = inspectLockFile(entry.path, reclaimStaleMs);
      } catch {
        // Refuse to unlink symlinks, non-files, or unreadable entries during orphan sweep.
        allStale = false;
        break;
      }
      if (!info.exists || !info.stale || info.dev === undefined || info.ino === undefined) {
        allStale = false;
        break;
      }
      verifiedStale.push({ path: entry.path, dev: info.dev, ino: info.ino });
    }
    if (!allStale) {
      continue;
    }
    for (const staleEntry of verifiedStale) {
      safeUnlinkOwnedLock(staleEntry.path, staleEntry.dev, staleEntry.ino);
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
  onReclaimPhase?: (event: ReclaimPhaseEvent) => void,
  lockCtx?: LockAcquisitionContext,
): boolean {
  if (target.dev === undefined || target.ino === undefined) {
    return false;
  }
  const targetDev = target.dev;
  const targetIno = target.ino;
  const reclaimStaleMs = Math.min(staleLockMs, RECLAIM_STALE_MS);

  // 1. Inspect existing reclaim generations for this exact stale primary inode.
  const existing = listTargetReclaimLocks(directory, targetDev, targetIno);
  let nextGen = 0;
  for (const entry of existing) {
    const reclaimInfo = inspectLockFile(entry.path, reclaimStaleMs);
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
  const stalePredecessors: Array<{ path: string; dev: number; ino: number }> = [];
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
      const predInfo = inspectLockFile(entry.path, reclaimStaleMs);
      if (
        !predInfo.exists ||
        !predInfo.stale ||
        predInfo.dev === undefined ||
        predInfo.ino === undefined
      ) {
        return false;
      }
      stalePredecessors.push({ path: entry.path, dev: predInfo.dev, ino: predInfo.ino });
    }

    // 4. Re-verify `host.json.lock` still holds the exact stale target identity.
    const current = inspectLockFile(lockPath, staleLockMs);
    if (!current.exists) {
      reclaimedOrTargetGone = true;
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
      onReclaimPhase?.({
        phase: "before-unlink-primary",
        targetPath: lockPath,
        reclaimPath,
        generation: nextGen,
      });
      try {
        unlinkSync(lockPath);
        reclaimedOrTargetGone = true;
        return true;
      } catch (err) {
        if ((err as NodeJS.ErrnoException)?.code === "ENOENT") {
          reclaimedOrTargetGone = true;
          return true;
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
        safeUnlinkOwnedLock(pred.path, pred.dev, pred.ino, () => {
          onReclaimPhase?.({
            phase: "before-unlink-predecessor",
            targetPath: pred.path,
            reclaimPath,
            generation: nextGen,
          });
        });
      }
    }
    safeUnlinkOwnedLock(reclaimPath, acquiredReclaim.dev, acquiredReclaim.ino, () => {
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
  options?: {
    lockTimeoutMs?: number;
    staleLockMs?: number;
    onLockContended?: () => void;
    onReclaimPhase?: (event: ReclaimPhaseEvent) => void;
    onBeforeLockOpen?: () => void;
    linkSyncImpl?: typeof linkSync;
  },
  sharedCtx?: LockAcquisitionContext,
): T {
  const lockPath = resolve(directory, HOST_META_LOCK_NAME);
  const lockTimeoutMs = options?.lockTimeoutMs ?? DEFAULT_LOCK_TIMEOUT_MS;
  const staleLockMs = options?.staleLockMs ?? DEFAULT_STALE_LOCK_MS;
  const lockToken = randomBytes(16).toString("hex");
  const lockOwner = `${process.pid}:${lockToken}`;
  const deadline = Date.now() + lockTimeoutMs;
  const lockCtx: LockAcquisitionContext = sharedCtx ?? {
    linkSyncImpl: options?.linkSyncImpl,
    hardLinksUnsupported: false,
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
        sweepOrphanedReclaimLocks(directory, Math.min(staleLockMs, RECLAIM_STALE_MS));
        return fn();
      } finally {
        safeUnlinkOwnedLock(lockPath, acquired.dev, acquired.ino);
      }
    }

    const info = inspectLockFile(lockPath, staleLockMs, options?.onBeforeLockOpen);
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
          options?.onReclaimPhase,
          lockCtx,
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
  /** Optional test hook overriding `linkSync` (e.g. to simulate filesystems without hard links such as exFAT/FAT32). */
  linkSyncImpl?: typeof linkSync;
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

  const serializedMetadata = `${JSON.stringify(metadata)}\n`;
  const maxCleanupMetaBytes = Math.max(
    MAX_HOST_META_BYTES,
    Buffer.byteLength(serializedMetadata, "utf8"),
  );

  const lockCtx: LockAcquisitionContext = {
    linkSyncImpl: options?.linkSyncImpl,
    hardLinksUnsupported: false,
  };

  ensureValidDirectory();
  const publishedIno = withHostMetadataLock(
    directory,
    () => {
      ensureValidDirectory();
      const temporaryDirectory = mkdtempSync(resolve(directory, "host-"));
      try {
        const temporaryFile = resolve(temporaryDirectory, "host.json");
        writeFileSync(temporaryFile, serializedMetadata, { mode: 0o600 });
        try {
          chmodSync(temporaryFile, 0o600);
        } catch (err) {
          if (!isChmodUnsupportedError(err, lockCtx.hardLinksUnsupported)) {
            throw err;
          }
        }
        const ino = lstatSync(temporaryFile).ino;
        renameSync(temporaryFile, hostMetaPath);
        return ino;
      } finally {
        rmSync(temporaryDirectory, { recursive: true, force: true });
      }
    },
    options,
    lockCtx,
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

        options?.onBeforeCleanupOpen?.();

        let raw: string;
        let fd: number | undefined;
        try {
          fd = openSync(
            hostMetaPath,
            constants.O_RDONLY | (constants.O_NOFOLLOW ?? 0) | (constants.O_NONBLOCK ?? 0),
          );
          const fdStat = fstatSync(fd);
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
