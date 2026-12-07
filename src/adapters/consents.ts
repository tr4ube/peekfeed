import { randomUUID } from "node:crypto";
import {
  closeSync, constants, fchmodSync, fstatSync, lstatSync, mkdirSync,
  openSync, readlinkSync, readSync, realpathSync, renameSync, unlinkSync, writeFileSync,
  type BigIntStats,
} from "node:fs";
import { homedir } from "node:os";
import { dirname, isAbsolute, join, parse, relative, resolve, sep } from "node:path";

const AGENT_CONFIG_DIRS = [".claude", ".codex", ".gemini", ".antigravity", ".t3"] as const;
const MAX_CONSENT_STORE_BYTES = 1024 * 1024;
const MAX_SYMLINK_DEPTH = 40;
const MAX_SAFE_STAT_ID = BigInt(Number.MAX_SAFE_INTEGER);
const MAX_STAT_ID_DIGITS = 39;
const CANONICAL_UINT_RE = /^(?:0|[1-9][0-9]*)$/;

const LOCK_FILENAME = ".consents.lock";
const RECLAIM_LOCK_FILENAME = ".consents.lock.reclaim";
const LOCK_TIMEOUT_MS = 5_000;
const LOCK_STALE_MS = 30_000;
const LOCK_CORRUPT_GRACE_MS = 2_000;
const MAX_LOCK_FILE_BYTES = 4096;
const SLEEP_ARRAY = new Int32Array(new SharedArrayBuffer(4));

export type ConsentStatId = number | string;

export interface DirectoryConsent {
  id: string;
  agent: "antigravity";
  realpath: string;
  dev: ConsentStatId;
  ino: ConsentStatId;
  grantedAt: number;
}

export interface ConsentStoreOptions {
  configDir?: string;
}

interface LockMetadata {
  pid: number;
  token: string;
  createdAt: number;
}

interface AcquiredLock {
  configStat: BigIntStats;
  lockStat: BigIntStats;
}

function missing(error: unknown): boolean {
  return (error as NodeJS.ErrnoException).code === "ENOENT";
}

function currentUid(): bigint | undefined {
  return typeof process.getuid === "function" ? BigInt(process.getuid()) : undefined;
}

function sleepSync(ms: number): void {
  if (ms > 0) {
    Atomics.wait(SLEEP_ARRAY, 0, 0, ms);
  }
}

function isProcessAlive(pid: number): boolean {
  if (!Number.isSafeInteger(pid) || pid <= 0) return false;
  try {
    process.kill(pid, 0);
    return true;
  } catch (error) {
    return (error as NodeJS.ErrnoException).code === "EPERM";
  }
}

function sameIdentity(a: BigIntStats, b: BigIntStats): boolean {
  return a.dev === b.dev && a.ino === b.ino;
}

function directoryIdentity(rawDir: string): { path: string; stat: BigIntStats } {
  if (typeof rawDir !== "string" || rawDir.length === 0) {
    throw new Error("Consent requires a directory without a symlink");
  }
  let current: string;
  let remainder: string;
  if (isAbsolute(rawDir)) {
    const { root } = parse(rawDir);
    current = root;
    remainder = rawDir.slice(root.length);
  } else {
    const cwd = process.cwd();
    if (realpathSync.native(cwd) !== cwd) {
      throw new Error("Consent directory must not pass through a symlink");
    }
    current = cwd;
    remainder = rawDir;
  }

  let stat = lstatSync(current, { bigint: true });
  if (stat.isSymbolicLink()) throw new Error("Consent directory must not pass through a symlink");
  if (!stat.isDirectory()) throw new Error("Consent requires a directory without a symlink");

  const segments = (sep === "\\" ? remainder.split(/[\\/]/) : remainder.split(sep)).filter(Boolean);
  for (const segment of segments) {
    if (segment === ".") continue;
    current = segment === ".." ? dirname(current) : join(current, segment);
    stat = lstatSync(current, { bigint: true });
    if (stat.isSymbolicLink()) throw new Error("Consent directory must not pass through a symlink");
    if (!stat.isDirectory()) throw new Error("Consent requires a directory without a symlink");
  }

  const resolved = resolve(rawDir);
  const path = realpathSync.native(current);
  if (path !== current || path !== resolved) {
    throw new Error("Consent directory must not pass through a symlink");
  }
  const verified = lstatSync(path, { bigint: true });
  if (!verified.isDirectory() || verified.dev !== stat.dev || verified.ino !== stat.ino) {
    throw new Error("Consent directory changed during verification");
  }
  return { path, stat };
}

function splitPathSegments(pathFragment: string): string[] {
  return (sep === "\\" ? pathFragment.split(/[\\/]/) : pathFragment.split(sep)).filter(Boolean);
}

interface ResolvedPathCandidates {
  paths: string[];
  loopExceeded: boolean;
}

function resolvePathCandidates(target: string): ResolvedPathCandidates {
  const initial = resolve(target);
  const paths = new Set<string>([initial]);
  let current = parse(initial).root;
  const queue = splitPathSegments(initial.slice(current.length));
  let hops = 0;
  let missingDepth = 0;

  while (queue.length > 0) {
    const segment = queue.shift()!;
    if (segment === ".") continue;
    if (segment === "..") {
      const parent = dirname(current);
      if (parent !== current) {
        current = parent;
        if (missingDepth > 0) {
          missingDepth--;
        }
      }
      continue;
    }

    const next = join(current, segment);
    if (missingDepth > 0) {
      current = next;
      missingDepth++;
      continue;
    }

    let stat;
    try {
      stat = lstatSync(next);
    } catch (error) {
      const code = (error as NodeJS.ErrnoException).code;
      if (code === "ENOENT" || code === "ENOTDIR") {
        current = next;
        missingDepth = 1;
        continue;
      }
      if (!queue.includes("..")) {
        paths.add(resolve(next, ...queue));
      }
      return { paths: [...paths], loopExceeded: false };
    }

    if (!stat.isSymbolicLink()) {
      current = next;
      continue;
    }

    if (!queue.includes("..")) {
      paths.add(resolve(next, ...queue));
    }
    if (hops >= MAX_SYMLINK_DEPTH) {
      return { paths: [...paths], loopExceeded: true };
    }

    let linkTarget: string;
    try {
      linkTarget = readlinkSync(next);
    } catch {
      return { paths: [...paths], loopExceeded: false };
    }

    hops++;
    if (isAbsolute(linkTarget)) {
      const targetRoot = parse(linkTarget).root;
      current = targetRoot === "\\" && sep === "\\" ? parse(current).root : targetRoot;
      queue.unshift(...splitPathSegments(linkTarget.slice(targetRoot.length)));
    } else {
      queue.unshift(...splitPathSegments(linkTarget));
    }
  }

  paths.add(current);
  return { paths: [...paths], loopExceeded: false };
}

function protectedAgentDirPaths(agentDir: string): string[] {
  const paths = new Set<string>(resolvePathCandidates(agentDir).paths);
  try {
    paths.add(realpathSync.native(agentDir));
  } catch {
    // Ignore missing, cyclic, or unreadable paths already handled component-by-component.
  }
  return [...paths];
}

function readBoundedUtf8(fd: number, maxBytes: number): string {
  const chunks: Buffer[] = [];
  let total = 0;
  const scratch = Buffer.allocUnsafe(Math.min(64 * 1024, maxBytes + 1));
  while (true) {
    const remaining = maxBytes + 1 - total;
    const bytesRead = readSync(fd, scratch, 0, Math.min(scratch.length, remaining), null);
    if (bytesRead === 0) break;
    total += bytesRead;
    if (total > maxBytes) {
      throw new Error(`Consent store exceeds maximum size of ${maxBytes} bytes`);
    }
    chunks.push(Buffer.from(scratch.subarray(0, bytesRead)));
  }
  return Buffer.concat(chunks, total).toString("utf8");
}

function assertSafeAncestorDir(
  stat: BigIntStats,
  uid: bigint | undefined,
  privateBarrierAbove: boolean,
): boolean {
  if (uid === undefined) return privateBarrierAbove;
  const isOwner = stat.uid === uid;
  const isRoot = stat.uid === 0n;
  if (!isOwner && !isRoot) {
    throw new Error("Consent config ancestor must be owned by the current user or root");
  }
  const mode = stat.mode & 0o7777n;
  const isSticky = (mode & 0o1000n) !== 0n;
  const isWorldWritable = (mode & 0o002n) !== 0n;
  const isGroupWritable = (mode & 0o020n) !== 0n;
  if (isWorldWritable && !(isRoot && isSticky)) {
    throw new Error("Consent config ancestor must not be world-writable");
  }
  if (isGroupWritable && !(isRoot && isSticky) && !(privateBarrierAbove && isOwner)) {
    throw new Error("Consent config ancestor must not be group-writable");
  }
  return privateBarrierAbove || (isOwner && (mode & 0o077n) === 0n);
}

function checkedConfigDir(path: string, create: boolean): BigIntStats | undefined {
  const resolved = resolve(path);
  const { root } = parse(resolved);
  const segments = splitPathSegments(resolved.slice(root.length));
  const prefixes: string[] = [root];
  let cursor = root;
  for (const segment of segments) {
    cursor = join(cursor, segment);
    prefixes.push(cursor);
  }

  const uid = currentUid();
  let privateBarrierAbove = false;
  let leafStat: BigIntStats | undefined;

  for (let i = 0; i < prefixes.length; i++) {
    const current = prefixes[i]!;
    const isLeaf = i === prefixes.length - 1;
    let stat: BigIntStats;
    try {
      stat = lstatSync(current, { bigint: true });
    } catch (error) {
      if (!missing(error)) throw error;
      if (!create) return undefined;
      // A second store instance can create the directory after our lstat.
      try {
        mkdirSync(current, { mode: 0o700 });
      } catch (mkdirError) {
        if ((mkdirError as NodeJS.ErrnoException).code !== "EEXIST") throw mkdirError;
      }
      stat = lstatSync(current, { bigint: true });
    }
    if (!stat.isDirectory()) {
      throw new Error("Consent config path must be a directory without symlinks");
    }
    if (!isLeaf) {
      privateBarrierAbove = assertSafeAncestorDir(stat, uid, privateBarrierAbove);
    } else {
      if (uid !== undefined && stat.uid !== uid) {
        throw new Error("Consent config directory must be owned by the current user");
      }
      leafStat = stat;
    }
  }

  if (!leafStat) return undefined;
  const canonical = realpathSync.native(resolved);
  if (canonical !== resolved) {
    throw new Error("Consent config path must be a directory without symlinks");
  }
  const verified = lstatSync(canonical, { bigint: true });
  if (!verified.isDirectory() || !sameIdentity(verified, leafStat)) {
    throw new Error("Consent config directory changed during verification");
  }
  return leafStat;
}

function safeUnlinkVerifiedRegularFile(
  configDir: string,
  expectedConfig: BigIntStats,
  filePath: string,
  expectedFile: BigIntStats,
): void {
  try {
    const currentDir = checkedConfigDir(configDir, false);
    if (!currentDir || !sameIdentity(currentDir, expectedConfig)) return;
    const currentFile = lstatSync(filePath, { bigint: true, throwIfNoEntry: false });
    if (!currentFile || !currentFile.isFile() || !sameIdentity(currentFile, expectedFile)) return;
    unlinkSync(filePath);
  } catch {
    // Ignore cleanup errors so the original error is never masked and swapped trees stay untouched.
  }
}

function parseLockMetadata(raw: string): LockMetadata | undefined {
  try {
    const parsed = JSON.parse(raw) as Partial<LockMetadata>;
    if (
      parsed &&
      typeof parsed === "object" &&
      typeof parsed.pid === "number" &&
      Number.isSafeInteger(parsed.pid) &&
      parsed.pid > 0 &&
      typeof parsed.token === "string" &&
      parsed.token.length > 0 &&
      typeof parsed.createdAt === "number" &&
      Number.isFinite(parsed.createdAt)
    ) {
      return { pid: parsed.pid, token: parsed.token, createdAt: parsed.createdAt };
    }
  } catch {
    // Incomplete or corrupted lock file.
  }
  return undefined;
}

function isLockFileStale(
  lockPath: string,
  staleMs: number,
  corruptGraceMs: number,
  uid: bigint | undefined,
): { stale: boolean; stat?: BigIntStats } {
  const stat = lstatSync(lockPath, { bigint: true, throwIfNoEntry: false });
  if (!stat) return { stale: false };
  if (!stat.isFile()) {
    throw new Error("Consent lock path must be a regular file without a symlink");
  }
  if (uid !== undefined && stat.uid !== uid) {
    throw new Error("Consent lock file must be owned by the current user");
  }

  let fd: number;
  try {
    fd = openSync(lockPath, constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK);
  } catch (error) {
    if (missing(error)) return { stale: false };
    throw error;
  }

  try {
    const opened = fstatSync(fd, { bigint: true });
    if (!opened.isFile() || !sameIdentity(opened, stat)) {
      return { stale: false };
    }
    if (uid !== undefined && opened.uid !== uid) {
      throw new Error("Consent lock file must be owned by the current user");
    }
    let raw = "";
    try {
      raw = readBoundedUtf8(fd, MAX_LOCK_FILE_BYTES);
    } catch {
      // Oversized lock file is treated as malformed and only reclaimed after grace period.
    }
    const now = Date.now();
    const mtimeAgeMs = now - Number(opened.mtimeMs);
    const meta = parseLockMetadata(raw);
    if (meta) {
      const deadPid = meta.pid !== process.pid && !isProcessAlive(meta.pid);
      const expired = now - meta.createdAt > staleMs || mtimeAgeMs > staleMs;
      return { stale: deadPid || expired, stat: opened };
    }
    return { stale: mtimeAgeMs > corruptGraceMs, stat: opened };
  } finally {
    closeSync(fd);
  }
}

function parseStatId(value: unknown): bigint | undefined {
  if (typeof value === "number") {
    return Number.isSafeInteger(value) && value >= 0 ? BigInt(value) : undefined;
  }
  if (typeof value === "string") {
    if (value.length > MAX_STAT_ID_DIGITS || !CANONICAL_UINT_RE.test(value)) return undefined;
    return BigInt(value);
  }
  return undefined;
}

function serializeStatId(value: bigint): ConsentStatId {
  if (value < 0n) {
    throw new Error("Consent directory identity must be non-negative");
  }
  if (value <= MAX_SAFE_STAT_ID) {
    return Number(value);
  }
  const serialized = value.toString();
  if (serialized.length > MAX_STAT_ID_DIGITS) {
    throw new Error("Consent directory identity exceeds supported range");
  }
  return serialized;
}

function isNormalizedAbsolutePath(path: string): boolean {
  if (!isAbsolute(path) || resolve(path) !== path) return false;
  const { root } = parse(path);
  return path.length === root.length || !path.endsWith(sep);
}

function isDirectoryConsent(value: unknown): value is DirectoryConsent {
  if (!value || typeof value !== "object") return false;
  const grant = value as Partial<DirectoryConsent>;
  return typeof grant.id === "string" && grant.id.trim().length > 0 &&
    grant.agent === "antigravity" &&
    typeof grant.realpath === "string" && isNormalizedAbsolutePath(grant.realpath) &&
    parseStatId(grant.dev) !== undefined && parseStatId(grant.ino) !== undefined &&
    typeof grant.grantedAt === "number" && Number.isFinite(grant.grantedAt);
}

export class DirectoryConsentStore {
  private readonly configDir: string;
  private readonly filePath: string;
  private readonly lockPath: string;
  private readonly reclaimLockPath: string;

  constructor(options: ConsentStoreOptions = {}) {
    if (options.configDir !== undefined && (typeof options.configDir !== "string" || options.configDir.trim().length === 0)) {
      throw new Error("Consent configDir must be a non-empty path");
    }
    const xdg = process.env.XDG_CONFIG_HOME;
    this.configDir = resolve(options.configDir ?? join(xdg && isAbsolute(xdg) ? xdg : join(homedir(), ".config"), "peekfeed"));
    this.filePath = join(this.configDir, "consents.json");
    this.lockPath = join(this.configDir, LOCK_FILENAME);
    this.reclaimLockPath = join(this.configDir, RECLAIM_LOCK_FILENAME);
    this.assertSafeConfigLocation();
  }

  private assertSafeConfigLocation(): void {
    const home = homedir();
    const homeRoots = new Set<string>(resolvePathCandidates(home).paths);
    try {
      homeRoots.add(realpathSync.native(home));
    } catch {
      // Ignore if homedir does not exist or cannot be canonicalized.
    }
    const resolvedConfig = resolvePathCandidates(this.configDir);
    const configCandidates = new Set<string>(resolvedConfig.paths);
    try {
      configCandidates.add(realpathSync.native(this.configDir));
    } catch {
      // Ignore missing or cyclic configDir paths; component-by-component resolution still applies.
    }

    for (const homeRoot of homeRoots) {
      for (const name of AGENT_CONFIG_DIRS) {
        const agentDir = join(homeRoot, name);
        for (const protectedDir of protectedAgentDirPaths(agentDir)) {
          for (const candidate of configCandidates) {
            const rel = relative(protectedDir, candidate);
            if (rel !== ".." && !rel.startsWith(`..${sep}`) && !isAbsolute(rel)) {
              throw new Error("Consent config must be outside agent config directories");
            }
          }
        }
      }
    }
    if (resolvedConfig.loopExceeded) {
      throw new Error("Consent config path must be a directory without symlinks");
    }
  }

  private readStore(expectedConfig?: BigIntStats): DirectoryConsent[] {
    this.assertSafeConfigLocation();
    const config = checkedConfigDir(this.configDir, false);
    if (!config) {
      if (expectedConfig) {
        throw new Error("Consent store changed during verification");
      }
      return [];
    }
    if (expectedConfig && !sameIdentity(config, expectedConfig)) {
      throw new Error("Consent store changed during verification");
    }
    if ((config.mode & 0o777n) !== 0o700n) {
      throw new Error("Consent store requires directory mode 0700 and file mode 0600");
    }
    let stat: BigIntStats;
    try {
      stat = lstatSync(this.filePath, { bigint: true });
    } catch (error) {
      if (missing(error)) return [];
      throw error;
    }
    if (!stat.isFile()) throw new Error("Consent store must be a regular file without a symlink");
    const uid = currentUid();
    if (uid !== undefined && stat.uid !== uid) {
      throw new Error("Consent store must be owned by the current user");
    }
    const fd = openSync(this.filePath, constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK);
    try {
      const opened = fstatSync(fd, { bigint: true });
      this.assertSafeConfigLocation();
      const current = checkedConfigDir(this.configDir, false);
      if (!opened.isFile() || !sameIdentity(opened, stat) || !current || !sameIdentity(current, config)) {
        throw new Error("Consent store changed during verification");
      }
      if (uid !== undefined && opened.uid !== uid) {
        throw new Error("Consent store must be owned by the current user");
      }
      if ((current.mode & 0o777n) !== 0o700n || (opened.mode & 0o777n) !== 0o600n) {
        throw new Error("Consent store requires directory mode 0700 and file mode 0600");
      }
      if (opened.size > BigInt(MAX_CONSENT_STORE_BYTES)) {
        throw new Error(`Consent store exceeds maximum size of ${MAX_CONSENT_STORE_BYTES} bytes`);
      }
      const parsed: unknown = JSON.parse(readBoundedUtf8(fd, MAX_CONSENT_STORE_BYTES));
      if (!Array.isArray(parsed) || !parsed.every(isDirectoryConsent)) {
        throw new Error("Invalid consent store");
      }
      return parsed;
    } finally {
      closeSync(fd);
    }
  }

  list(): DirectoryConsent[] {
    return this.readStore();
  }

  private tryReclaimStaleLock(configStat: BigIntStats): boolean {
    const uid = currentUid();
    this.assertSafeConfigLocation();
    const currentConfig = checkedConfigDir(this.configDir, false);
    if (!currentConfig || !sameIdentity(currentConfig, configStat)) {
      throw new Error("Consent config directory changed while acquiring lock");
    }

    const inspection = isLockFileStale(this.lockPath, LOCK_STALE_MS, LOCK_CORRUPT_GRACE_MS, uid);
    if (!inspection.stat) return true; // Disappeared between EEXIST and inspect; retry immediately.
    if (!inspection.stale) return false;

    let reclaimFd: number;
    try {
      reclaimFd = openSync(
        this.reclaimLockPath,
        constants.O_CREAT | constants.O_EXCL | constants.O_WRONLY | constants.O_NOFOLLOW,
        0o600,
      );
    } catch (error) {
      if ((error as NodeJS.ErrnoException).code === "EEXIST") {
        // Recover an abandoned reclaim lock only when stale and identity-verified.
        const reclaimCheck = isLockFileStale(this.reclaimLockPath, LOCK_STALE_MS, LOCK_CORRUPT_GRACE_MS, uid);
        if (reclaimCheck.stale && reclaimCheck.stat) {
          safeUnlinkVerifiedRegularFile(this.configDir, configStat, this.reclaimLockPath, reclaimCheck.stat);
        }
        return false;
      }
      throw error;
    }

    let reclaimStat: BigIntStats;
    try {
      fchmodSync(reclaimFd, 0o600);
      writeFileSync(
        reclaimFd,
        JSON.stringify({ pid: process.pid, token: randomUUID(), createdAt: Date.now() }) + "\n",
        "utf8",
      );
      reclaimStat = fstatSync(reclaimFd, { bigint: true });
    } finally {
      closeSync(reclaimFd);
    }

    try {
      this.assertSafeConfigLocation();
      const verifiedConfig = checkedConfigDir(this.configDir, false);
      if (!verifiedConfig || !sameIdentity(verifiedConfig, configStat)) {
        throw new Error("Consent config directory changed while reclaiming lock");
      }
      const currentLock = lstatSync(this.lockPath, { bigint: true, throwIfNoEntry: false });
      if (currentLock && currentLock.isFile() && sameIdentity(currentLock, inspection.stat)) {
        try {
          unlinkSync(this.lockPath);
        } catch (unlinkError) {
          if (!missing(unlinkError)) throw unlinkError;
        }
        return true;
      }
      return false;
    } finally {
      safeUnlinkVerifiedRegularFile(this.configDir, configStat, this.reclaimLockPath, reclaimStat);
    }
  }

  private acquireWriteLock(): AcquiredLock {
    const deadline = Date.now() + LOCK_TIMEOUT_MS;
    const uid = currentUid();
    let attempt = 0;

    while (true) {
      this.assertSafeConfigLocation();
      const configStat = checkedConfigDir(this.configDir, true)!;
      if ((configStat.mode & 0o777n) !== 0o700n) {
        throw new Error("Consent config directory requires mode 0700");
      }

      let fd: number;
      try {
        fd = openSync(
          this.lockPath,
          constants.O_CREAT | constants.O_EXCL | constants.O_WRONLY | constants.O_NOFOLLOW,
          0o600,
        );
      } catch (error) {
        if ((error as NodeJS.ErrnoException).code !== "EEXIST") {
          throw error;
        }
        if (this.tryReclaimStaleLock(configStat)) {
          continue;
        }
        if (Date.now() >= deadline) {
          throw new Error("Timed out acquiring consent store lock");
        }
        attempt++;
        const remaining = deadline - Date.now();
        sleepSync(Math.min(remaining, Math.min(25, 2 + attempt * 2)));
        continue;
      }

      let lockStat: BigIntStats;
      try {
        fchmodSync(fd, 0o600);
        writeFileSync(
          fd,
          JSON.stringify({ pid: process.pid, token: randomUUID(), createdAt: Date.now() }) + "\n",
          "utf8",
        );
        lockStat = fstatSync(fd, { bigint: true });
      } catch (writeError) {
        try {
          const failedStat = fstatSync(fd, { bigint: true });
          closeSync(fd);
          safeUnlinkVerifiedRegularFile(this.configDir, configStat, this.lockPath, failedStat);
        } catch {
          try {
            closeSync(fd);
          } catch {
            // ignore
          }
        }
        throw writeError;
      }
      closeSync(fd);

      if (!lockStat.isFile() || (lockStat.mode & 0o777n) !== 0o600n || (uid !== undefined && lockStat.uid !== uid)) {
        safeUnlinkVerifiedRegularFile(this.configDir, configStat, this.lockPath, lockStat);
        throw new Error("Consent lock file failed verification");
      }

      this.assertSafeConfigLocation();
      const verifiedConfig = checkedConfigDir(this.configDir, false);
      const verifiedLock = lstatSync(this.lockPath, { bigint: true, throwIfNoEntry: false });
      if (
        !verifiedConfig ||
        !sameIdentity(verifiedConfig, configStat) ||
        !verifiedLock ||
        !verifiedLock.isFile() ||
        !sameIdentity(verifiedLock, lockStat)
      ) {
        safeUnlinkVerifiedRegularFile(this.configDir, configStat, this.lockPath, lockStat);
        throw new Error("Consent config directory changed while acquiring lock");
      }

      return { configStat, lockStat };
    }
  }

  private withWriteLock<T>(operation: (configStat: BigIntStats) => T): T {
    const lock = this.acquireWriteLock();
    try {
      return operation(lock.configStat);
    } finally {
      safeUnlinkVerifiedRegularFile(this.configDir, lock.configStat, this.lockPath, lock.lockStat);
    }
  }

  grant(agent: "antigravity", rawDir: string): DirectoryConsent {
    if (agent !== "antigravity") {
      throw new Error(`Unsupported consent agent: ${String(agent)}`);
    }
    this.assertSafeConfigLocation();
    const { path, stat } = directoryIdentity(rawDir);
    return this.withWriteLock((configStat) => {
      const grants = this.readStore(configStat);
      const matching = grants.filter((grant) => grant.agent === agent && grant.realpath === path);
      const existing = matching.find((grant) =>
        parseStatId(grant.dev) === stat.dev && parseStatId(grant.ino) === stat.ino,
      );
      if (existing && matching.length === 1) return existing;
      const remaining = grants.filter((entry) => !(entry.agent === agent && entry.realpath === path));
      if (existing) {
        this.persistUnlocked([...remaining, existing], configStat);
        return existing;
      }
      const grant: DirectoryConsent = {
        id: randomUUID(),
        agent,
        realpath: path,
        dev: serializeStatId(stat.dev),
        ino: serializeStatId(stat.ino),
        grantedAt: Date.now(),
      };
      this.persistUnlocked([...remaining, grant], configStat);
      return grant;
    });
  }

  revoke(id: string): DirectoryConsent | undefined {
    this.assertSafeConfigLocation();
    const existingDir = checkedConfigDir(this.configDir, false);
    if (!existingDir) return undefined;
    return this.withWriteLock((configStat) => {
      const grants = this.readStore(configStat);
      const revoked = grants.find((grant) => grant.id === id);
      if (revoked) {
        this.persistUnlocked(grants.filter((grant) => grant.id !== id), configStat);
      }
      return revoked;
    });
  }

  hasValidConsent(agent: "antigravity", dir: string): boolean {
    if (agent !== "antigravity") return false;
    try {
      this.assertSafeConfigLocation();
      const { path, stat } = directoryIdentity(dir);
      return this.list().some((grant) =>
        grant.agent === agent &&
        grant.realpath === path &&
        parseStatId(grant.dev) === stat.dev &&
        parseStatId(grant.ino) === stat.ino,
      );
    } catch {
      return false;
    }
  }

  private persistUnlocked(grants: DirectoryConsent[], expectedConfig: BigIntStats): void {
    const payload = Buffer.from(JSON.stringify(grants) + "\n", "utf8");
    if (payload.byteLength > MAX_CONSENT_STORE_BYTES) {
      throw new Error(`Consent store exceeds maximum size of ${MAX_CONSENT_STORE_BYTES} bytes`);
    }
    this.assertSafeConfigLocation();
    const config = checkedConfigDir(this.configDir, true)!;
    if (!sameIdentity(config, expectedConfig)) {
      throw new Error("Consent config directory changed before write");
    }
    if ((config.mode & 0o777n) !== 0o700n) {
      throw new Error("Consent config directory requires mode 0700");
    }

    const uid = currentUid();
    const temporaryFile = join(this.configDir, `.consents-${process.pid}-${randomUUID()}.tmp`);
    const fd = openSync(
      temporaryFile,
      constants.O_WRONLY | constants.O_CREAT | constants.O_EXCL | constants.O_NOFOLLOW,
      0o600,
    );
    let tempStat: BigIntStats;
    try {
      fchmodSync(fd, 0o600);
      writeFileSync(fd, payload);
      tempStat = fstatSync(fd, { bigint: true });
    } catch (writeError) {
      try {
        const failedStat = fstatSync(fd, { bigint: true });
        closeSync(fd);
        safeUnlinkVerifiedRegularFile(this.configDir, config, temporaryFile, failedStat);
      } catch {
        try {
          closeSync(fd);
        } catch {
          // ignore
        }
      }
      throw writeError;
    }
    closeSync(fd);

    let published = false;
    try {
      if (!tempStat.isFile() || (tempStat.mode & 0o777n) !== 0o600n || (uid !== undefined && tempStat.uid !== uid)) {
        throw new Error("Consent temporary file failed verification");
      }

      // Revalidate protected-directory policy, ancestors, configDir, temp file, and destination right before publish.
      this.assertSafeConfigLocation();
      const current = checkedConfigDir(this.configDir, false);
      if (!current || !sameIdentity(current, config) || (current.mode & 0o777n) !== 0o700n) {
        throw new Error("Consent config directory changed before write");
      }
      const staged = lstatSync(temporaryFile, { bigint: true, throwIfNoEntry: false });
      if (
        !staged ||
        !staged.isFile() ||
        !sameIdentity(staged, tempStat) ||
        (staged.mode & 0o777n) !== 0o600n ||
        (uid !== undefined && staged.uid !== uid)
      ) {
        throw new Error("Consent temporary file changed before write");
      }
      const destination = lstatSync(this.filePath, { bigint: true, throwIfNoEntry: false });
      if (destination && (!destination.isFile() || (uid !== undefined && destination.uid !== uid))) {
        throw new Error("Consent store must be a regular file without a symlink");
      }
      renameSync(temporaryFile, this.filePath);
      published = true;
    } finally {
      if (!published) {
        safeUnlinkVerifiedRegularFile(this.configDir, config, temporaryFile, tempStat);
      }
    }
  }
}
