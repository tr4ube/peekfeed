import { randomBytes, randomUUID } from "node:crypto";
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

export interface ConsentStoreOptions {
  configDir?: string;
  lockTimeoutMs?: number;
  staleLockMs?: number;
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
  owner: string;
  createdAt: number;
}

interface VerifiedLockHandle {
  dev: bigint;
  ino: bigint;
}

type InspectedLock =
  | { status: "missing" }
  | { status: "alive"; dev: bigint; ino: bigint; owner?: string }
  | { status: "stale"; dev: bigint; ino: bigint; owner?: string; reason: "dead_pid" | "corrupt_expired" };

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
  const obj = parsed as Partial<ConsentLockMetadata>;
  if (
    typeof obj.pid !== "number" ||
    !Number.isSafeInteger(obj.pid) ||
    obj.pid <= 0 ||
    typeof obj.owner !== "string" ||
    obj.owner.length === 0 ||
    typeof obj.createdAt !== "number" ||
    !Number.isFinite(obj.createdAt)
  ) {
    return undefined;
  }
  return { pid: obj.pid, owner: obj.owner, createdAt: obj.createdAt };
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

function tryCreateLockFile(
  configDir: string,
  config: BigIntStats,
  lockPath: string,
  owner: string,
): { acquired: true; dev: bigint; ino: bigint } | { acquired: false } {
  const stagePath = join(configDir, `.consents-lock-stage-${process.pid}-${owner}.tmp`);
  const payload = JSON.stringify({ pid: process.pid, owner, createdAt: Date.now() }) + "\n";
  const createFlags =
    constants.O_WRONLY | constants.O_CREAT | constants.O_EXCL | (constants.O_NOFOLLOW ?? 0);

  assertConfigDirUnchanged(configDir, config, "Consent config directory changed before locking");

  // Stage a fully written 0600 file first and publish via atomic no-replace linkSync so
  // contenders never observe an empty or partially-permissioned lock file.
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
      linkSync(stagePath, lockPath);
      return { acquired: true, dev: stageDev, ino: stageIno };
    } catch (error) {
      const code = (error as NodeJS.ErrnoException)?.code;
      if (code === "EEXIST") {
        return { acquired: false };
      }
      if (code !== "EPERM" && code !== "EXDEV" && code !== "ENOSYS" && code !== "ENOTSUP") {
        throw error;
      }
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
      try {
        safeUnlinkVerifiedFile(configDir, config, stagePath, stageDev, stageIno);
      } catch {
        // ignore
      }
    }
  }

  // Fallback for filesystems without hardlink support: direct O_CREAT | O_EXCL | O_NOFOLLOW.
  assertConfigDirUnchanged(configDir, config, "Consent config directory changed before locking");
  let directFd: number;
  try {
    directFd = openSync(lockPath, createFlags, 0o600);
  } catch (error) {
    const code = (error as NodeJS.ErrnoException)?.code;
    if (code === "EEXIST" || code === "ELOOP") {
      return { acquired: false };
    }
    throw error;
  }
  let directDev: bigint | undefined;
  let directIno: bigint | undefined;
  let directClosed = false;
  try {
    const initial = fstatSync(directFd, { bigint: true });
    if (!initial.isFile()) {
      throw new Error("Consent store lock must be a regular file without a symlink");
    }
    directDev = statDevBigInt(initial);
    directIno = statInoBigInt(initial);
    writeFileSync(directFd, payload, "utf8");
    fchmodSync(directFd, 0o600);
    const verified = fstatSync(directFd, { bigint: true });
    if (!verified.isFile() || (verified.mode & 0o777n) !== 0o600n) {
      throw new Error("Consent store lock requires file mode 0600");
    }
    directDev = statDevBigInt(verified);
    directIno = statInoBigInt(verified);
    closeSync(directFd);
    directClosed = true;
    return { acquired: true, dev: directDev, ino: directIno };
  } catch (error) {
    if (!directClosed) {
      try {
        closeSync(directFd);
      } catch {
        // ignore
      }
    }
    if (directDev !== undefined && directIno !== undefined) {
      try {
        safeUnlinkVerifiedFile(configDir, config, lockPath, directDev, directIno);
      } catch {
        // ignore
      }
    }
    throw error;
  }
}

function inspectLockFile(
  configDir: string,
  config: BigIntStats,
  lockPath: string,
  staleLockMs: number,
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
  const meta = parseConsentLockMetadata(raw);
  if (meta) {
    if (isProcessAlive(meta.pid)) {
      return { status: "alive", dev, ino, owner: meta.owner };
    }
    return { status: "stale", dev, ino, owner: meta.owner, reason: "dead_pid" };
  }
  // Give a fallback non-hardlink writer a grace period before treating an empty/corrupt lock as stale.
  const ageMs = Date.now() - Number(opened.mtimeMs);
  if (Number.isFinite(ageMs) && ageMs >= staleLockMs) {
    return { status: "stale", dev, ino, reason: "corrupt_expired" };
  }
  return { status: "alive", dev, ino };
}

function tryReclaimStaleLock(
  configDir: string,
  config: BigIntStats,
  lockPath: string,
  stale: Extract<InspectedLock, { status: "stale" }>,
  staleLockMs: number,
): boolean {
  const superseded: Array<{ path: string; dev: bigint; ino: bigint }> = [];
  for (let gen = 0; gen < MAX_RECLAIM_GENERATIONS; gen += 1) {
    const reclaimPath =
      gen === 0
        ? join(configDir, `.consents.reclaim-${stale.dev}-${stale.ino}.lock`)
        : join(configDir, `.consents.reclaim-${stale.dev}-${stale.ino}.${gen}.lock`);
    const owner = randomBytes(8).toString("hex");
    const attempt = tryCreateLockFile(configDir, config, reclaimPath, owner);
    if (attempt.acquired) {
      try {
        // Re-verify the target lock still has the exact same stale identity before unlinking.
        const rechecked = inspectLockFile(configDir, config, lockPath, staleLockMs);
        let reclaimed = rechecked.status === "missing";
        if (
          rechecked.status === "stale" &&
          rechecked.dev === stale.dev &&
          rechecked.ino === stale.ino &&
          rechecked.owner === stale.owner &&
          rechecked.reason === stale.reason
        ) {
          safeUnlinkVerifiedFile(configDir, config, lockPath, stale.dev, stale.ino);
          reclaimed = true;
        }
        for (let i = superseded.length - 1; i >= 0; i -= 1) {
          const dead = superseded[i]!;
          try {
            safeUnlinkVerifiedFile(configDir, config, dead.path, dead.dev, dead.ino);
          } catch {
            // ignore
          }
        }
        return reclaimed;
      } finally {
        try {
          safeUnlinkVerifiedFile(configDir, config, reclaimPath, attempt.dev, attempt.ino);
        } catch {
          // ignore
        }
      }
    }
    const inspectedReclaim = inspectLockFile(configDir, config, reclaimPath, staleLockMs);
    if (inspectedReclaim.status === "missing" || inspectedReclaim.status === "alive") {
      return false;
    }
    superseded.push({ path: reclaimPath, dev: inspectedReclaim.dev, ino: inspectedReclaim.ino });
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

function isDirectoryConsent(value: unknown): value is DirectoryConsent {
  if (!value || typeof value !== "object") return false;
  const grant = value as Partial<DirectoryConsent>;
  return typeof grant.id === "string" && grant.agent === "antigravity" &&
    typeof grant.realpath === "string" && isAbsolute(grant.realpath) &&
    isValidFsIdentity(grant.dev) && isValidFsIdentity(grant.ino) &&
    typeof grant.dev !== "bigint" && typeof grant.ino !== "bigint" &&
    Number.isFinite(grant.grantedAt);
}

export class DirectoryConsentStore {
  private readonly configDir: string;
  private readonly filePath: string;
  private readonly lockPath: string;
  private readonly lockTimeoutMs: number;
  private readonly staleLockMs: number;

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
      const grants = this.listWithVerifiedConfig(config);
      const existing = grants.find((grant) => grant.agent === agent && grant.realpath === path);
      if (
        existing &&
        parseFsIdentity(existing.dev) === statDev &&
        parseFsIdentity(existing.ino) === statIno
      ) {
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
      this.persistWithVerifiedConfig(config, lock, [...grants.filter((entry) => entry !== existing), grant]);
      return grant;
    });
  }

  revoke(id: string): DirectoryConsent | undefined {
    const existingConfig = checkedConfigDir(this.configDir, false);
    if (!existingConfig) return undefined;
    return this.withLock((config, lock) => {
      const grants = this.listWithVerifiedConfig(config);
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
      const owner = randomBytes(8).toString("hex");
      const attempt = tryCreateLockFile(this.configDir, config, this.lockPath, owner);
      if (attempt.acquired) {
        try {
          return fn(config, { dev: attempt.dev, ino: attempt.ino });
        } finally {
          try {
            safeUnlinkVerifiedFile(this.configDir, config, this.lockPath, attempt.dev, attempt.ino);
          } catch {
            // Preserve the caller's result or error without masking it during lock cleanup.
          }
        }
      }
      const inspected = inspectLockFile(this.configDir, config, this.lockPath, this.staleLockMs);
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
      if (!Array.isArray(parsed) || !parsed.every(isDirectoryConsent)) {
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
      const currentLock = lstatSync(this.lockPath, { bigint: true, throwIfNoEntry: false });
      if (
        !currentLock ||
        !currentLock.isFile() ||
        statDevBigInt(currentLock) !== lock.dev ||
        statInoBigInt(currentLock) !== lock.ino
      ) {
        throw new Error("Consent store lock lost before write");
      }
      // Recheck the destination before replacing it.
      const destination = lstatSync(this.filePath, { bigint: true, throwIfNoEntry: false });
      if (destination && !destination.isFile()) throw new Error("Consent store must be a regular file without a symlink");
      renameSync(temporaryFile, this.filePath);
    } finally {
      rmSync(temporaryDir, { recursive: true, force: true });
    }
  }
}
