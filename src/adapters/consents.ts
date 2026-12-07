import { createHash, randomBytes, randomUUID } from "node:crypto";
import {
  closeSync,
  constants,
  existsSync,
  fchmodSync,
  fstatSync,
  fsyncSync,
  linkSync,
  lstatSync,
  mkdirSync,
  mkdtempSync,
  openSync,
  readFileSync,
  realpathSync,
  renameSync,
  rmSync,
  unlinkSync,
  writeFileSync,
  type BigIntStats,
} from "node:fs";
import { homedir } from "node:os";
import { dirname, isAbsolute, join, parse, relative, resolve, sep } from "node:path";
import {
  isValidFsIdentity,
  parseFsIdentity,
  statDevBigInt,
  statInoBigInt,
  toSerializableFsIdentityValue,
  type SerializableFsIdentityValue,
} from "./fs-identity.ts";

export interface DirectoryConsent {
  id: string;
  agent: "antigravity";
  realpath: string;
  dev: SerializableFsIdentityValue;
  ino: SerializableFsIdentityValue;
  grantedAt: number;
}

export interface LockIncarnationReader {
  getBootId(): string | undefined;
  /**
   * Returns:
   * - `string`: decimal process start time ticks for `pid`
   * - `null`: incarnation lookup is supported on this host, and `pid` does not exist (`ENOENT`/`ESRCH`)
   * - `undefined`: incarnation lookup is unavailable or inaccessible (`EACCES`/`EPERM`, unsupported platform, procfs unavailable)
   */
  getProcessStartTicks(pid: number): string | null | undefined;
  isProcessAlive?(pid: number): boolean;
  now?(): number;
}

export interface ConsentStoreOptions {
  configDir?: string;
  lockTimeoutMs?: number;
  staleLockMs?: number;
  /** @deprecated Retained for API compatibility; live-PID locks are never reclaimed by age. */
  maxLockAgeMs?: number;
  incarnationReader?: LockIncarnationReader;
  /** Optional seam for testing atomic hardlink failures (EPERM/EXDEV/ENOTSUP/ENOSYS). */
  linkLockFile?: (existingPath: string, newPath: string) => void;
  /** Optional seam invoked right after pre-write lock verification and before atomic renameSync. */
  beforeCommit?: () => void;
}

const DEFAULT_LOCK_TIMEOUT_MS = 5_000;
const DEFAULT_STALE_LOCK_MS = 30_000;
const MAX_LOCK_BYTES = 4096;
const MAX_RECLAIM_GENERATIONS = 16;
const LOCK_RETRY_MIN_MS = 5;
const LOCK_RETRY_MAX_MS = 25;
const SLEEP_ARRAY = new Int32Array(new SharedArrayBuffer(4));

interface ConsentLockMetadata {
  pid: number;
  bootId?: string;
  processStartTicks?: string;
  acquiredAtMs: number;
  token: string;
}

interface VerifiedLockHandle {
  dev: bigint;
  ino: bigint;
  token: string;
  rawDigest: string;
}

type StaleLockReason =
  | "dead_pid"
  | "boot_mismatch"
  | "pid_reused"
  | "corrupt_expired";

type InspectedLock =
  | { status: "missing" }
  | { status: "alive"; dev: bigint; ino: bigint; token?: string; rawDigest: string }
  | {
      status: "stale";
      dev: bigint;
      ino: bigint;
      token?: string;
      rawDigest: string;
      reason: StaleLockReason;
    };

let cachedLinuxBootId: string | null | undefined;

function sha256Text(raw: string): string {
  return createHash("sha256").update(raw, "utf8").digest("hex");
}

function readLinuxBootId(): string | undefined {
  if (process.platform !== "linux") return undefined;
  if (cachedLinuxBootId !== undefined) {
    return cachedLinuxBootId ?? undefined;
  }
  try {
    const value = readFileSync("/proc/sys/kernel/random/boot_id", "utf8").trim();
    cachedLinuxBootId = value.length > 0 ? value : null;
  } catch {
    cachedLinuxBootId = null;
  }
  return cachedLinuxBootId ?? undefined;
}

export function parseLinuxProcStatStartTicks(raw: string): string | undefined {
  const rparen = raw.lastIndexOf(")");
  if (rparen === -1) return undefined;
  const fields = raw.slice(rparen + 1).trim().split(/\s+/);
  // Field 1 is pid, field 2 is (comm), field 3 is state (fields[0]), so field 22 (starttime) is fields[19].
  const startTicks = fields[19];
  return startTicks && /^\d+$/.test(startTicks) ? startTicks : undefined;
}

export function readLinuxProcessStartTicks(
  pid: number,
  options?: {
    platform?: NodeJS.Platform;
    readFile?: (path: string, encoding: BufferEncoding) => string;
    pathExists?: (path: string) => boolean;
  },
): string | null | undefined {
  const platform = options?.platform ?? process.platform;
  if (platform !== "linux") return undefined;
  if (!Number.isSafeInteger(pid) || pid <= 0) return null;
  const read = options?.readFile ?? readFileSync;
  const checkExists = options?.pathExists ?? existsSync;
  try {
    const raw = read(`/proc/${pid}/stat`, "utf8");
    return parseLinuxProcStatStartTicks(raw);
  } catch (error) {
    const code = (error as NodeJS.ErrnoException)?.code;
    if (code === "ENOENT" || code === "ESRCH") {
      // Distinguish "process exited" from "procfs not mounted".
      return checkExists("/proc/self/stat") ? null : undefined;
    }
    if (code === "EACCES" || code === "EPERM") {
      // Permission denial establishes only that this reader lacks access to /proc/<pid>/stat,
      // not that the process exited or its PID was reused.
      return undefined;
    }
    return undefined;
  }
}

const DEFAULT_INCARNATION_READER: LockIncarnationReader = {
  getBootId: readLinuxBootId,
  getProcessStartTicks: (pid) => readLinuxProcessStartTicks(pid),
  isProcessAlive,
  now: () => Date.now(),
};

function missing(error: unknown): boolean {
  return (error as NodeJS.ErrnoException).code === "ENOENT";
}

function sleepSync(ms: number): void {
  if (ms <= 0) return;
  Atomics.wait(SLEEP_ARRAY, 0, 0, Math.ceil(ms));
}

function isProcessAlive(pid: number): boolean {
  if (!Number.isSafeInteger(pid) || pid <= 0) return false;
  try {
    process.kill(pid, 0);
    return true;
  } catch (error) {
    return (error as NodeJS.ErrnoException)?.code === "EPERM";
  }
}

function currentUidBigInt(): bigint | undefined {
  return typeof process.getuid === "function" ? BigInt(process.getuid()) : undefined;
}

function parseConsentLockMetadata(raw: string): ConsentLockMetadata | undefined {
  const trimmed = raw.trim();
  if (!trimmed) return undefined;
  let parsed: unknown;
  try {
    parsed = JSON.parse(trimmed);
  } catch {
    return undefined;
  }
  if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) return undefined;
  const obj = parsed as Record<string, unknown>;
  const pid = obj.pid;
  const token =
    typeof obj.token === "string" && obj.token.length > 0
      ? obj.token
      : typeof obj.owner === "string" && obj.owner.length > 0
        ? obj.owner
        : undefined;
  const acquiredAtMs =
    typeof obj.acquiredAtMs === "number" && Number.isFinite(obj.acquiredAtMs)
      ? obj.acquiredAtMs
      : typeof obj.createdAt === "number" && Number.isFinite(obj.createdAt)
        ? obj.createdAt
        : undefined;
  if (
    typeof pid !== "number" ||
    !Number.isSafeInteger(pid) ||
    pid <= 0 ||
    token === undefined ||
    acquiredAtMs === undefined
  ) {
    return undefined;
  }
  let bootId: string | undefined;
  if (obj.bootId !== undefined) {
    if (typeof obj.bootId !== "string" || obj.bootId.trim().length === 0) {
      return undefined;
    }
    bootId = obj.bootId.trim();
  }
  let processStartTicks: string | undefined;
  if (obj.processStartTicks !== undefined) {
    if (typeof obj.processStartTicks === "string" && /^\d+$/.test(obj.processStartTicks)) {
      processStartTicks = obj.processStartTicks;
    } else if (
      typeof obj.processStartTicks === "number" &&
      Number.isSafeInteger(obj.processStartTicks) &&
      obj.processStartTicks >= 0
    ) {
      processStartTicks = String(obj.processStartTicks);
    } else {
      return undefined;
    }
  }
  return {
    pid,
    ...(bootId !== undefined ? { bootId } : {}),
    ...(processStartTicks !== undefined ? { processStartTicks } : {}),
    acquiredAtMs,
    token,
  };
}

function assertConfigDirUnchanged(configDir: string, expected: BigIntStats, message: string): BigIntStats {
  const current = checkedConfigDir(configDir, false);
  if (
    !current ||
    statDevBigInt(current) !== statDevBigInt(expected) ||
    statInoBigInt(current) !== statInoBigInt(expected)
  ) {
    throw new Error(message);
  }
  if ((current.mode & 0o777n) !== 0o700n) {
    throw new Error("Consent config directory requires mode 0700");
  }
  return current;
}

function safeUnlinkVerifiedFile(
  configDir: string,
  config: BigIntStats,
  targetPath: string,
  expectedDev: bigint,
  expectedIno: bigint,
): void {
  assertConfigDirUnchanged(configDir, config, "Consent config directory changed during lock cleanup");
  const stat = lstatSync(targetPath, { bigint: true, throwIfNoEntry: false });
  if (
    !stat ||
    !stat.isFile() ||
    statDevBigInt(stat) !== expectedDev ||
    statInoBigInt(stat) !== expectedIno
  ) {
    return;
  }
  try {
    unlinkSync(targetPath);
  } catch (error) {
    if (!missing(error)) throw error;
  }
}

function readVerifiedLockFile(
  configDir: string,
  config: BigIntStats,
  targetPath: string,
  expectedDev: bigint,
  expectedIno: bigint,
): { rawDigest: string; meta: ConsentLockMetadata | undefined } | "missing" | "mismatch" {
  assertConfigDirUnchanged(configDir, config, "Consent config directory changed during lock verification");
  let fd: number;
  try {
    fd = openSync(targetPath, constants.O_RDONLY | (constants.O_NOFOLLOW ?? 0) | (constants.O_NONBLOCK ?? 0));
  } catch (error) {
    if (missing(error)) return "missing";
    if ((error as NodeJS.ErrnoException)?.code === "ELOOP") return "mismatch";
    throw error;
  }
  try {
    const opened = fstatSync(fd, { bigint: true });
    assertConfigDirUnchanged(configDir, config, "Consent config directory changed during lock verification");
    if (
      !opened.isFile() ||
      statDevBigInt(opened) !== expectedDev ||
      statInoBigInt(opened) !== expectedIno ||
      opened.size > BigInt(MAX_LOCK_BYTES)
    ) {
      return "mismatch";
    }
    const uid = currentUidBigInt();
    if (uid !== undefined && opened.uid !== uid) {
      return "mismatch";
    }
    if ((opened.mode & 0o777n) !== 0o600n) {
      return "mismatch";
    }
    const raw = readFileSync(fd, "utf8");
    return { rawDigest: sha256Text(raw), meta: parseConsentLockMetadata(raw) };
  } finally {
    closeSync(fd);
  }
}

function safeUnlinkVerifiedLock(
  configDir: string,
  config: BigIntStats,
  targetPath: string,
  expected: { dev: bigint; ino: bigint; expectedRawDigest: string; expectedToken?: string },
): boolean {
  const verified = readVerifiedLockFile(configDir, config, targetPath, expected.dev, expected.ino);
  if (verified === "missing") return true;
  if (verified === "mismatch") return false;
  if (verified.rawDigest !== expected.expectedRawDigest) {
    return false;
  }
  if (expected.expectedToken !== undefined) {
    if (verified.meta?.token !== expected.expectedToken) {
      return false;
    }
  } else if (verified.meta !== undefined) {
    // Expected corrupt/unparseable content, but valid owner metadata is now present: refuse to unlink.
    return false;
  }
  assertConfigDirUnchanged(configDir, config, "Consent config directory changed during lock cleanup");
  const stat = lstatSync(targetPath, { bigint: true, throwIfNoEntry: false });
  if (
    !stat ||
    !stat.isFile() ||
    statDevBigInt(stat) !== expected.dev ||
    statInoBigInt(stat) !== expected.ino
  ) {
    return false;
  }
  try {
    unlinkSync(targetPath);
  } catch (error) {
    if (!missing(error)) throw error;
  }
  return true;
}

function tryCreateLockFile(
  configDir: string,
  config: BigIntStats,
  lockPath: string,
  token: string,
  incarnation: LockIncarnationReader,
  linkLockFile: (existingPath: string, newPath: string) => void,
): { acquired: true; dev: bigint; ino: bigint; token: string; rawDigest: string } | { acquired: false } {
  const stagePath = join(configDir, `.consents-lock-stage-${process.pid}-${token}.tmp`);
  const nowMs = incarnation.now ? incarnation.now() : Date.now();
  const bootId = incarnation.getBootId();
  const startTicks = incarnation.getProcessStartTicks(process.pid);
  const metadata: ConsentLockMetadata = {
    pid: process.pid,
    ...(bootId !== undefined ? { bootId } : {}),
    ...(typeof startTicks === "string" ? { processStartTicks: startTicks } : {}),
    acquiredAtMs: nowMs,
    token,
  };
  const payload = JSON.stringify(metadata) + "\n";
  const rawDigest = sha256Text(payload);
  const createFlags =
    constants.O_WRONLY | constants.O_CREAT | constants.O_EXCL | (constants.O_NOFOLLOW ?? 0);

  assertConfigDirUnchanged(configDir, config, "Consent config directory changed before locking");

  // Stage a fully written, fsynced 0600 file first and publish via atomic no-replace linkSync so
  // contenders never observe an empty or partially-written lock file. Fail closed when atomic
  // hardlink publication is unavailable rather than falling back to non-atomic empty-file creation.
  const fd = openSync(stagePath, createFlags, 0o600);
  let stageDev: bigint | undefined;
  let stageIno: bigint | undefined;
  let closed = false;
  try {
    const initial = fstatSync(fd, { bigint: true });
    if (!initial.isFile()) {
      throw new Error("Consent store lock staging file must be a regular file");
    }
    stageDev = statDevBigInt(initial);
    stageIno = statInoBigInt(initial);
    writeFileSync(fd, payload, "utf8");
    fchmodSync(fd, 0o600);
    fsyncSync(fd);
    const verified = fstatSync(fd, { bigint: true });
    if (!verified.isFile() || (verified.mode & 0o777n) !== 0o600n) {
      throw new Error("Consent store lock requires file mode 0600");
    }
    stageDev = statDevBigInt(verified);
    stageIno = statInoBigInt(verified);
    closeSync(fd);
    closed = true;

    assertConfigDirUnchanged(configDir, config, "Consent config directory changed before locking");
    const stageStat = lstatSync(stagePath, { bigint: true });
    if (
      !stageStat.isFile() ||
      statDevBigInt(stageStat) !== stageDev ||
      statInoBigInt(stageStat) !== stageIno
    ) {
      throw new Error("Consent store lock staging file changed before publish");
    }
    try {
      linkLockFile(stagePath, lockPath);
      return { acquired: true, dev: stageDev, ino: stageIno, token, rawDigest };
    } catch (error) {
      const code = (error as NodeJS.ErrnoException)?.code;
      if (code === "EEXIST") {
        return { acquired: false };
      }
      if (code === "EPERM" || code === "EXDEV" || code === "ENOSYS" || code === "ENOTSUP") {
        throw new Error(
          `Consent store lock requires atomic hardlink support (${code}); refusing non-atomic fallback`,
        );
      }
      throw error;
    }
  } finally {
    if (!closed) {
      try {
        closeSync(fd);
      } catch {
        // ignore
      }
    }
    if (stageDev !== undefined && stageIno !== undefined) {
      let unlinked = false;
      try {
        unlinked = safeUnlinkVerifiedLock(configDir, config, stagePath, {
          dev: stageDev,
          ino: stageIno,
          expectedRawDigest: rawDigest,
          expectedToken: token,
        });
      } catch {
        // ignore
      }
      if (!unlinked) {
        try {
          safeUnlinkVerifiedFile(configDir, config, stagePath, stageDev, stageIno);
        } catch {
          // ignore
        }
      }
    }
  }
}

function inspectLockFile(
  configDir: string,
  config: BigIntStats,
  lockPath: string,
  staleLockMs: number,
  incarnation: LockIncarnationReader,
): InspectedLock {
  assertConfigDirUnchanged(configDir, config, "Consent config directory changed during lock inspection");
  let stat: BigIntStats;
  try {
    stat = lstatSync(lockPath, { bigint: true });
  } catch (error) {
    if (missing(error)) return { status: "missing" };
    throw error;
  }
  if (!stat.isFile()) {
    throw new Error("Consent store lock must be a regular file without a symlink");
  }
  const uid = currentUidBigInt();
  if (uid !== undefined && stat.uid !== uid) {
    throw new Error("Consent store lock owner mismatch");
  }
  let fd: number;
  try {
    fd = openSync(lockPath, constants.O_RDONLY | (constants.O_NOFOLLOW ?? 0) | (constants.O_NONBLOCK ?? 0));
  } catch (error) {
    if (missing(error)) return { status: "missing" };
    if ((error as NodeJS.ErrnoException)?.code === "ELOOP") {
      throw new Error("Consent store lock must be a regular file without a symlink");
    }
    throw error;
  }
  let opened: BigIntStats;
  let raw: string;
  try {
    opened = fstatSync(fd, { bigint: true });
    assertConfigDirUnchanged(configDir, config, "Consent config directory changed during lock inspection");
    if (!opened.isFile()) {
      throw new Error("Consent store lock must be a regular file without a symlink");
    }
    if (
      statDevBigInt(opened) !== statDevBigInt(stat) ||
      statInoBigInt(opened) !== statInoBigInt(stat)
    ) {
      // Normal lock handoff between lstat and open; let caller retry.
      return { status: "missing" };
    }
    if (uid !== undefined && opened.uid !== uid) {
      throw new Error("Consent store lock owner mismatch");
    }
    if ((opened.mode & 0o777n) !== 0o600n) {
      throw new Error("Consent store lock requires file mode 0600");
    }
    if (opened.size > BigInt(MAX_LOCK_BYTES)) {
      throw new Error("Consent store lock file exceeds maximum size");
    }
    raw = readFileSync(fd, "utf8");
  } finally {
    closeSync(fd);
  }

  const dev = statDevBigInt(opened);
  const ino = statInoBigInt(opened);
  const rawDigest = sha256Text(raw);
  const meta = parseConsentLockMetadata(raw);
  const nowMs = incarnation.now ? incarnation.now() : Date.now();
  const checkAlive = incarnation.isProcessAlive ?? isProcessAlive;

  if (meta) {
    if (meta.bootId !== undefined) {
      const currentBootId = incarnation.getBootId();
      if (currentBootId !== undefined && meta.bootId !== currentBootId) {
        return { status: "stale", dev, ino, token: meta.token, rawDigest, reason: "boot_mismatch" };
      }
    }
    if (!checkAlive(meta.pid)) {
      return { status: "stale", dev, ino, token: meta.token, rawDigest, reason: "dead_pid" };
    }
    if (meta.processStartTicks !== undefined) {
      const currentStartTicks = incarnation.getProcessStartTicks(meta.pid);
      if (currentStartTicks === null) {
        return { status: "stale", dev, ino, token: meta.token, rawDigest, reason: "dead_pid" };
      }
      if (currentStartTicks !== undefined && currentStartTicks !== meta.processStartTicks) {
        return { status: "stale", dev, ino, token: meta.token, rawDigest, reason: "pid_reused" };
      }
    }
    // Preserve a live owner's lock until it exits (even when start-tick incarnation lookup is
    // unavailable or inaccessible): reclaiming a lock while its owner PID is still alive allows a
    // paused writer to resume and overwrite a subsequent revocation with a stale snapshot.
    return { status: "alive", dev, ino, token: meta.token, rawDigest };
  }
  const ageMs = nowMs - Number(opened.mtimeMs);
  if (Number.isFinite(ageMs) && ageMs >= staleLockMs) {
    return { status: "stale", dev, ino, rawDigest, reason: "corrupt_expired" };
  }
  return { status: "alive", dev, ino, rawDigest };
}

function tryReclaimStaleLock(
  configDir: string,
  config: BigIntStats,
  lockPath: string,
  stale: Extract<InspectedLock, { status: "stale" }>,
  staleLockMs: number,
  incarnation: LockIncarnationReader,
  linkLockFile: (existingPath: string, newPath: string) => void,
): boolean {
  const superseded: Array<{ path: string; dev: bigint; ino: bigint; rawDigest: string; token?: string }> = [];
  for (let gen = 0; gen < MAX_RECLAIM_GENERATIONS; gen += 1) {
    const reclaimPath =
      gen === 0
        ? join(configDir, `.consents.reclaim-${stale.dev}-${stale.ino}.lock`)
        : join(configDir, `.consents.reclaim-${stale.dev}-${stale.ino}.${gen}.lock`);
    const token = randomBytes(16).toString("hex");
    const attempt = tryCreateLockFile(configDir, config, reclaimPath, token, incarnation, linkLockFile);
    if (attempt.acquired) {
      try {
        // Re-verify the target lock still has the exact same stale identity, contents, and owner before unlinking.
        const rechecked = inspectLockFile(configDir, config, lockPath, staleLockMs, incarnation);
        let reclaimed = rechecked.status === "missing";
        if (
          rechecked.status === "stale" &&
          rechecked.dev === stale.dev &&
          rechecked.ino === stale.ino &&
          rechecked.token === stale.token &&
          rechecked.rawDigest === stale.rawDigest &&
          rechecked.reason === stale.reason
        ) {
          reclaimed = safeUnlinkVerifiedLock(configDir, config, lockPath, {
            dev: stale.dev,
            ino: stale.ino,
            expectedRawDigest: stale.rawDigest,
            expectedToken: stale.token,
          });
        }
        for (let i = superseded.length - 1; i >= 0; i -= 1) {
          const dead = superseded[i]!;
          try {
            safeUnlinkVerifiedLock(configDir, config, dead.path, {
              dev: dead.dev,
              ino: dead.ino,
              expectedRawDigest: dead.rawDigest,
              expectedToken: dead.token,
            });
          } catch {
            // ignore
          }
        }
        return reclaimed;
      } finally {
        try {
          safeUnlinkVerifiedLock(configDir, config, reclaimPath, {
            dev: attempt.dev,
            ino: attempt.ino,
            expectedRawDigest: attempt.rawDigest,
            expectedToken: attempt.token,
          });
        } catch {
          // ignore
        }
      }
    }
    const inspectedReclaim = inspectLockFile(configDir, config, reclaimPath, staleLockMs, incarnation);
    if (inspectedReclaim.status === "missing" || inspectedReclaim.status === "alive") {
      return false;
    }
    superseded.push({
      path: reclaimPath,
      dev: inspectedReclaim.dev,
      ino: inspectedReclaim.ino,
      rawDigest: inspectedReclaim.rawDigest,
      token: inspectedReclaim.token,
    });
  }
  return false;
}

function directoryIdentity(rawDir: string): { path: string; stat: BigIntStats } {
  // A trailing separator would cause lstat to follow a final directory symlink.
  const root = parse(rawDir).root;
  let supplied = rawDir;
  while (supplied.length > root.length && supplied.endsWith(sep)) supplied = supplied.slice(0, -1);
  const stat = lstatSync(supplied, { bigint: true });
  if (!stat.isDirectory()) throw new Error("Consent requires a directory without a symlink");
  const path = realpathSync.native(supplied);
  if (path !== resolve(supplied)) throw new Error("Consent directory must not pass through a symlink");
  const current = lstatSync(path, { bigint: true });
  if (
    !current.isDirectory() ||
    statDevBigInt(current) !== statDevBigInt(stat) ||
    statInoBigInt(current) !== statInoBigInt(stat)
  ) {
    throw new Error("Consent directory changed during verification");
  }
  return { path, stat };
}

function checkedConfigDir(path: string, create: boolean): BigIntStats | undefined {
  const parent = dirname(path);
  if (parent !== path && !checkedConfigDir(parent, create)) return undefined;
  let stat: BigIntStats;
  try {
    stat = lstatSync(path, { bigint: true });
  } catch (error) {
    if (!missing(error)) throw error;
    if (!create) return undefined;
    // A second store instance can create the directory after our lstat.
    try {
      mkdirSync(path, { mode: 0o700 });
    } catch (mkdirError) {
      if ((mkdirError as NodeJS.ErrnoException).code !== "EEXIST") throw mkdirError;
    }
    stat = lstatSync(path, { bigint: true });
  }
  if (!stat.isDirectory()) throw new Error("Consent config path must be a directory without symlinks");
  return stat;
}

function isValidStoredFsIdentity(value: unknown): value is SerializableFsIdentityValue {
  return typeof value !== "bigint" && isValidFsIdentity(value);
}

function isLegacyUnsafeFsIdentity(value: unknown): value is number {
  return (
    typeof value === "number" &&
    Number.isFinite(value) &&
    value >= 0 &&
    Number.isInteger(value) &&
    !Number.isSafeInteger(value)
  );
}

function hasLosslessFsIdentity(grant: DirectoryConsent): boolean {
  return isValidStoredFsIdentity(grant.dev) && isValidStoredFsIdentity(grant.ino);
}

function isStoredDirectoryConsent(value: unknown): value is DirectoryConsent {
  if (!value || typeof value !== "object" || Array.isArray(value)) return false;
  const grant = value as Partial<DirectoryConsent>;
  return (
    typeof grant.id === "string" &&
    grant.agent === "antigravity" &&
    typeof grant.realpath === "string" &&
    isAbsolute(grant.realpath) &&
    (isValidStoredFsIdentity(grant.dev) || isLegacyUnsafeFsIdentity(grant.dev)) &&
    (isValidStoredFsIdentity(grant.ino) || isLegacyUnsafeFsIdentity(grant.ino)) &&
    Number.isFinite(grant.grantedAt)
  );
}

export class DirectoryConsentStore {
  private readonly configDir: string;
  private readonly filePath: string;
  private readonly lockPath: string;
  private readonly lockTimeoutMs: number;
  private readonly staleLockMs: number;
  private readonly incarnationReader: LockIncarnationReader;
  private readonly linkLockFile: (existingPath: string, newPath: string) => void;
  private readonly beforeCommit?: () => void;

  constructor(options: ConsentStoreOptions = {}) {
    const xdg = process.env.XDG_CONFIG_HOME;
    this.configDir = resolve(options.configDir ?? join(xdg && isAbsolute(xdg) ? xdg : join(homedir(), ".config"), "peekfeed"));
    for (const name of [".claude", ".codex", ".gemini", ".antigravity", ".t3"]) {
      const rel = relative(join(homedir(), name), this.configDir);
      if (rel !== ".." && !rel.startsWith(`..${sep}`) && !isAbsolute(rel)) {
        throw new Error("Consent config must be outside agent config directories");
      }
    }
    this.filePath = join(this.configDir, "consents.json");
    this.lockPath = join(this.configDir, ".consents.lock");
    this.lockTimeoutMs =
      typeof options.lockTimeoutMs === "number" && Number.isFinite(options.lockTimeoutMs) && options.lockTimeoutMs >= 0
        ? options.lockTimeoutMs
        : DEFAULT_LOCK_TIMEOUT_MS;
    this.staleLockMs =
      typeof options.staleLockMs === "number" && Number.isFinite(options.staleLockMs) && options.staleLockMs >= 0
        ? options.staleLockMs
        : DEFAULT_STALE_LOCK_MS;
    this.incarnationReader = options.incarnationReader ?? DEFAULT_INCARNATION_READER;
    this.linkLockFile = options.linkLockFile ?? linkSync;
    this.beforeCommit = options.beforeCommit;
  }

  list(): DirectoryConsent[] {
    const config = checkedConfigDir(this.configDir, false);
    if (!config) return [];
    return this.listWithVerifiedConfig(config);
  }

  grant(agent: "antigravity", rawDir: string): DirectoryConsent {
    const initial = directoryIdentity(rawDir);
    const initialDev = statDevBigInt(initial.stat);
    const initialIno = statInoBigInt(initial.stat);
    return this.withLock((config, lock) => {
      const { path, stat } = directoryIdentity(rawDir);
      const statDev = statDevBigInt(stat);
      const statIno = statInoBigInt(stat);
      if (path !== initial.path || statDev !== initialDev || statIno !== initialIno) {
        throw new Error("Consent directory changed during verification");
      }
      const grants = this.readStoredGrantsWithVerifiedConfig(config);
      const existing = grants.find(
        (grant) =>
          grant.agent === agent &&
          grant.realpath === path &&
          hasLosslessFsIdentity(grant) &&
          parseFsIdentity(grant.dev) === statDev &&
          parseFsIdentity(grant.ino) === statIno,
      );
      if (existing) {
        return existing;
      }
      const grant: DirectoryConsent = {
        id: randomUUID(),
        agent,
        realpath: path,
        dev: toSerializableFsIdentityValue(statDev),
        ino: toSerializableFsIdentityValue(statIno),
        grantedAt: Date.now(),
      };
      this.persistWithVerifiedConfig(config, lock, [
        ...grants.filter((entry) => !(entry.agent === agent && entry.realpath === path)),
        grant,
      ]);
      return grant;
    });
  }

  revoke(id: string): DirectoryConsent | undefined {
    const existingConfig = checkedConfigDir(this.configDir, false);
    if (!existingConfig) return undefined;
    return this.withLock((config, lock) => {
      const grants = this.readStoredGrantsWithVerifiedConfig(config);
      const revoked = grants.find((grant) => grant.id === id);
      if (revoked) {
        this.persistWithVerifiedConfig(config, lock, grants.filter((grant) => grant.id !== id));
      }
      return revoked;
    });
  }

  hasValidConsent(agent: "antigravity", dir: string): boolean {
    try {
      const { path, stat } = directoryIdentity(dir);
      const statDev = statDevBigInt(stat);
      const statIno = statInoBigInt(stat);
      return this.list().some((grant) =>
        grant.agent === agent &&
        grant.realpath === path &&
        hasLosslessFsIdentity(grant) &&
        parseFsIdentity(grant.dev) === statDev &&
        parseFsIdentity(grant.ino) === statIno,
      );
    } catch {
      return false;
    }
  }

  private withLock<T>(fn: (config: BigIntStats, lock: VerifiedLockHandle) => T): T {
    const deadline = Date.now() + this.lockTimeoutMs;
    while (true) {
      const config = checkedConfigDir(this.configDir, true)!;
      if ((config.mode & 0o777n) !== 0o700n) {
        throw new Error("Consent config directory requires mode 0700");
      }
      const token = randomBytes(16).toString("hex");
      const attempt = tryCreateLockFile(
        this.configDir,
        config,
        this.lockPath,
        token,
        this.incarnationReader,
        this.linkLockFile,
      );
      if (attempt.acquired) {
        try {
          return fn(config, {
            dev: attempt.dev,
            ino: attempt.ino,
            token: attempt.token,
            rawDigest: attempt.rawDigest,
          });
        } finally {
          try {
            safeUnlinkVerifiedLock(this.configDir, config, this.lockPath, {
              dev: attempt.dev,
              ino: attempt.ino,
              expectedRawDigest: attempt.rawDigest,
              expectedToken: attempt.token,
            });
          } catch {
            // Preserve the caller's result or error without masking it during lock cleanup.
          }
        }
      }
      const inspected = inspectLockFile(
        this.configDir,
        config,
        this.lockPath,
        this.staleLockMs,
        this.incarnationReader,
      );
      if (inspected.status === "missing") {
        if (Date.now() >= deadline) {
          throw new Error("Timed out waiting for consent store lock");
        }
        continue;
      }
      if (inspected.status === "stale") {
        const reclaimed = tryReclaimStaleLock(
          this.configDir,
          config,
          this.lockPath,
          inspected,
          this.staleLockMs,
          this.incarnationReader,
          this.linkLockFile,
        );
        if (reclaimed) {
          if (Date.now() >= deadline) {
            throw new Error("Timed out waiting for consent store lock");
          }
          continue;
        }
      }
      const remaining = deadline - Date.now();
      if (remaining <= 0) {
        throw new Error("Timed out waiting for consent store lock");
      }
      const delay =
        LOCK_RETRY_MIN_MS + Math.floor(Math.random() * (LOCK_RETRY_MAX_MS - LOCK_RETRY_MIN_MS + 1));
      sleepSync(Math.min(delay, remaining));
    }
  }

  private listWithVerifiedConfig(config: BigIntStats): DirectoryConsent[] {
    // Treat legacy entries with lossy/unsafe numeric dev/ino as unauthorized while keeping
    // unrelated valid grants readable and allowing explicit revocation or re-grant.
    return this.readStoredGrantsWithVerifiedConfig(config).filter(hasLosslessFsIdentity);
  }

  private readStoredGrantsWithVerifiedConfig(config: BigIntStats): DirectoryConsent[] {
    let stat: BigIntStats;
    try {
      stat = lstatSync(this.filePath, { bigint: true });
    } catch (error) {
      if (missing(error)) return [];
      throw error;
    }
    if (!stat.isFile()) throw new Error("Consent store must be a regular file without a symlink");
    const fd = openSync(this.filePath, constants.O_RDONLY | (constants.O_NOFOLLOW ?? 0) | (constants.O_NONBLOCK ?? 0));
    try {
      const opened = fstatSync(fd, { bigint: true });
      const current = checkedConfigDir(this.configDir, false);
      if (
        !opened.isFile() ||
        statDevBigInt(opened) !== statDevBigInt(stat) ||
        statInoBigInt(opened) !== statInoBigInt(stat) ||
        !current ||
        statDevBigInt(current) !== statDevBigInt(config) ||
        statInoBigInt(current) !== statInoBigInt(config)
      ) {
        throw new Error("Consent store changed during verification");
      }
      if (
        (config.mode & 0o777n) !== 0o700n ||
        (current.mode & 0o777n) !== 0o700n ||
        (opened.mode & 0o777n) !== 0o600n
      ) {
        throw new Error("Consent store requires directory mode 0700 and file mode 0600");
      }
      const parsed: unknown = JSON.parse(readFileSync(fd, "utf8"));
      if (!Array.isArray(parsed) || !parsed.every(isStoredDirectoryConsent)) {
        throw new Error("Invalid consent store");
      }
      return parsed;
    } finally {
      closeSync(fd);
    }
  }

  private persistWithVerifiedConfig(
    config: BigIntStats,
    lock: VerifiedLockHandle,
    grants: DirectoryConsent[],
  ): void {
    assertConfigDirUnchanged(this.configDir, config, "Consent config directory changed before write");
    const temporaryDir = mkdtempSync(join(this.configDir, ".consents-"));
    try {
      const temporaryFile = join(temporaryDir, "consents.json");
      const fd = openSync(
        temporaryFile,
        constants.O_WRONLY | constants.O_CREAT | constants.O_EXCL | (constants.O_NOFOLLOW ?? 0),
        0o600,
      );
      try {
        writeFileSync(fd, JSON.stringify(grants) + "\n");
        fchmodSync(fd, 0o600);
      } finally {
        closeSync(fd);
      }
      assertConfigDirUnchanged(this.configDir, config, "Consent config directory changed before write");
      const currentLock = readVerifiedLockFile(this.configDir, config, this.lockPath, lock.dev, lock.ino);
      if (
        currentLock === "missing" ||
        currentLock === "mismatch" ||
        currentLock.rawDigest !== lock.rawDigest ||
        currentLock.meta?.token !== lock.token
      ) {
        throw new Error("Consent store lock lost before write");
      }
      // Recheck the destination before replacing it.
      const destination = lstatSync(this.filePath, { bigint: true, throwIfNoEntry: false });
      if (destination && !destination.isFile()) throw new Error("Consent store must be a regular file without a symlink");
      this.beforeCommit?.();
      renameSync(temporaryFile, this.filePath);
    } finally {
      rmSync(temporaryDir, { recursive: true, force: true });
    }
  }
}
