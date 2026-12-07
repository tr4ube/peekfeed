import { createHash, randomBytes, timingSafeEqual } from "node:crypto";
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
  readlinkSync,
  readSync,
  realpathSync,
  renameSync,
  rmdirSync,
  unlinkSync,
  writeSync,
  type Stats,
} from "node:fs";
import { hostname as osHostname } from "node:os";
import { dirname, relative, resolve } from "node:path";

export const DEFAULT_HOST_FILE = ".peekfeed/host.json";
export const HOST_META_LOCK_FILE = ".peekfeed/host.lock";

const DEFAULT_LOCK_TIMEOUT_MS = 5_000;
const MAX_LOCK_BACKOFF_MS = 50;
const MAX_IMMEDIATE_STALE_RECOVERIES = 8;
const MAX_RECLAIM_DEPTH = 4;
const MAX_ANCESTOR_SYMLINK_HOPS = 8;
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
  /** @deprecated Retained for option compatibility; ownerless/empty lockfiles now fail closed instead of age-based reclamation. */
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
  /** @internal Test hook invoked after initial directory validation and before creating the staging directory. */
  onBeforeStage?: (validated: { directory: string; dev: number; ino: number }) => void;
  /** @internal Test hook invoked inside the host metadata lock after staging and immediately before verifying and renaming metadata into place. */
  onBeforeMetadataPublish?: (publication: {
    directory: string;
    dev: number;
    ino: number;
    stageDir: string;
    stageFile: string;
    hostMetaPath: string;
  }) => void;
  /** @internal Test hook invoked in finally right before verified staging directory cleanup. */
  onBeforeStageCleanup?: (stage: {
    directory: string;
    dev: number;
    ino: number;
    stageDir: string;
    stageFile: string;
  }) => void;
  /** @internal Test hook to override the current lock process identity (e.g. machineId, pidNamespace, bootId). */
  getLockProcessIdentity?: () => LockProcessIdentity;
  /** @internal Test hook to override platform checks (e.g. testing Linux pidNamespace fail-closed behavior). */
  platformOverride?: NodeJS.Platform;
  /** @internal Test hook to override `/etc/passwd` and `/etc/group` lookup for UPG verification. */
  readPosixUserGroupDb?: () => PosixUserGroupDb | null;
  /** @internal Test hook to override POSIX uid/gid identity for directory safety checks. */
  posixIdentityOverride?: { uid?: number; gid?: number };
}

export interface PosixUserGroupDb {
  passwd: string;
  group: string;
}

type DirectoryValidationOptions = Pick<
  PublishHostMetadataOptions,
  "readPosixUserGroupDb" | "posixIdentityOverride"
>;

type LockIdentityOptions = Pick<
  PublishHostMetadataOptions,
  "getLockProcessIdentity" | "platformOverride"
>;

type LockCreationHooks = Pick<
  PublishHostMetadataOptions,
  | "onBeforeLockPublish"
  | "onAfterLockFileCreate"
  | "onBeforeLockVerify"
  | "simulateLinkErrorCode"
  | "getLockProcessIdentity"
  | "platformOverride"
>;

interface LockFilePayload {
  pid?: unknown;
  token?: unknown;
  createdAt?: unknown;
  hostname?: unknown;
  machineId?: unknown;
  pidNamespace?: unknown;
  bootId?: unknown;
  processStartTicks?: unknown;
}

interface ParsedLockFilePayload {
  pid: number;
  token: string;
  createdAt: number;
  hostname: string;
  machineId?: string;
  pidNamespace?: string;
  bootId?: string;
  processStartTicks?: string;
}

export interface LockProcessIdentity {
  pid: number;
  hostname: string;
  machineId?: string;
  pidNamespace?: string;
  bootId?: string;
  processStartTicks?: string;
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

function sleepAsync(ms: number): Promise<void> {
  const duration = Math.max(1, Math.trunc(ms));
  return new Promise((resolvePromise) => {
    setTimeout(resolvePromise, duration);
  });
}

/** @internal Exported for unit testing Linux `/proc/<pid>/stat` field-22 parsing. */
export function parseProcStatStartTicks(statText: string): string | undefined {
  const closeParen = statText.lastIndexOf(")");
  if (closeParen === -1) {
    return undefined;
  }
  const rest = statText.slice(closeParen + 1).trim();
  if (!rest) {
    return undefined;
  }
  const fields = rest.split(/\s+/);
  // Field 3 (state) is index 0, so field 22 (starttime) is index 19.
  const startTicks = fields[19];
  return startTicks && /^\d+$/.test(startTicks) ? startTicks : undefined;
}

function readLinuxProcessStartTicks(pid: number | "self"): string | undefined {
  if (process.platform !== "linux") {
    return undefined;
  }
  if (pid !== "self" && (!Number.isInteger(pid) || pid <= 0)) {
    return undefined;
  }
  try {
    return parseProcStatStartTicks(readFileSync(`/proc/${pid}/stat`, "utf8"));
  } catch {
    return undefined;
  }
}

function readLinuxPidNamespace(): string | undefined {
  if (process.platform !== "linux") {
    return undefined;
  }
  try {
    const ns = readlinkSync("/proc/self/ns/pid").trim();
    return ns.length > 0 ? ns : undefined;
  } catch {
    return undefined;
  }
}

function readLinuxBootId(): string | undefined {
  if (process.platform !== "linux") {
    return undefined;
  }
  try {
    const bootId = readFileSync("/proc/sys/kernel/random/boot_id", "utf8").trim();
    return bootId.length > 0 ? bootId : undefined;
  } catch {
    return undefined;
  }
}

function hashMachineId(rawMachineId: string): string {
  return createHash("sha256")
    .update(`peekfeed-host-meta-machine-id-v1:${rawMachineId}`)
    .digest("hex");
}

function readLinuxMachineIdHash(): string | undefined {
  if (process.platform !== "linux") {
    return undefined;
  }
  for (const candidatePath of ["/etc/machine-id", "/var/lib/dbus/machine-id"]) {
    try {
      const raw = readFileSync(candidatePath, "utf8").trim();
      if (raw.length > 0 && !/^0+$/.test(raw)) {
        return hashMachineId(raw);
      }
    } catch {
      // Try next candidate path or fail closed with undefined.
    }
  }
  return undefined;
}

/** @internal Exported for synthetic lock-identity fixtures in tests. */
export function getCurrentLockProcessIdentity(): LockProcessIdentity {
  const identity: LockProcessIdentity = {
    pid: process.pid,
    hostname: osHostname(),
  };
  const machineId = readLinuxMachineIdHash();
  if (machineId !== undefined) {
    identity.machineId = machineId;
  }
  const pidNamespace = readLinuxPidNamespace();
  if (pidNamespace !== undefined) {
    identity.pidNamespace = pidNamespace;
  }
  const bootId = readLinuxBootId();
  if (bootId !== undefined) {
    identity.bootId = bootId;
  }
  const processStartTicks = readLinuxProcessStartTicks("self");
  if (processStartTicks !== undefined) {
    identity.processStartTicks = processStartTicks;
  }
  return identity;
}

function getEffectiveLockProcessIdentity(options?: LockIdentityOptions): LockProcessIdentity {
  return options?.getLockProcessIdentity
    ? options.getLockProcessIdentity()
    : getCurrentLockProcessIdentity();
}

function buildLockPayloadBuffer(lockToken: string, identity: LockProcessIdentity): Buffer {
  const payload: Record<string, unknown> = {
    pid: identity.pid,
    token: lockToken,
    createdAt: Date.now(),
    hostname: identity.hostname,
  };
  if (identity.machineId !== undefined) {
    payload.machineId = identity.machineId;
  }
  if (identity.pidNamespace !== undefined) {
    payload.pidNamespace = identity.pidNamespace;
  }
  if (identity.bootId !== undefined) {
    payload.bootId = identity.bootId;
  }
  if (identity.processStartTicks !== undefined) {
    payload.processStartTicks = identity.processStartTicks;
  }
  return Buffer.from(`${JSON.stringify(payload)}\n`, "utf8");
}

function parseOptionalNonEmptyString(
  value: unknown,
): { valid: boolean; value: string | undefined } {
  if (value === undefined) {
    return { valid: true, value: undefined };
  }
  if (typeof value !== "string" || value.length === 0) {
    return { valid: false, value: undefined };
  }
  return { valid: true, value };
}

function parseCompleteLockPayload(raw: LockFilePayload | null): ParsedLockFilePayload | null {
  if (!raw) {
    return null;
  }
  const { pid, token, createdAt, hostname } = raw;
  if (typeof pid !== "number" || !Number.isInteger(pid) || pid <= 0) {
    return null;
  }
  if (typeof token !== "string" || token.length === 0) {
    return null;
  }
  if (typeof createdAt !== "number" || !Number.isFinite(createdAt)) {
    return null;
  }
  if (typeof hostname !== "string" || hostname.length === 0) {
    return null;
  }
  const machineId = parseOptionalNonEmptyString(raw.machineId);
  const pidNamespace = parseOptionalNonEmptyString(raw.pidNamespace);
  const bootId = parseOptionalNonEmptyString(raw.bootId);
  const processStartTicks = parseOptionalNonEmptyString(raw.processStartTicks);
  if (!machineId.valid || !pidNamespace.valid || !bootId.valid || !processStartTicks.valid) {
    return null;
  }
  if (processStartTicks.value !== undefined && !/^\d+$/.test(processStartTicks.value)) {
    return null;
  }
  return {
    pid,
    token,
    createdAt,
    hostname,
    machineId: machineId.value,
    pidNamespace: pidNamespace.value,
    bootId: bootId.value,
    processStartTicks: processStartTicks.value,
  };
}

function matchesOwnedLockPayload(
  raw: LockFilePayload | null,
  expectedToken: string,
  identity: LockProcessIdentity,
): boolean {
  const parsed = parseCompleteLockPayload(raw);
  if (!parsed) {
    return false;
  }
  return (
    parsed.pid === identity.pid &&
    tokensMatch(parsed.token, expectedToken) &&
    parsed.hostname === identity.hostname &&
    parsed.machineId === identity.machineId &&
    parsed.pidNamespace === identity.pidNamespace &&
    parsed.bootId === identity.bootId &&
    parsed.processStartTicks === identity.processStartTicks
  );
}

type PidProbeResult = "dead" | "alive" | "unknown";

function probePidLiveness(pid: number): PidProbeResult {
  if (!Number.isInteger(pid) || pid <= 0) {
    return "unknown";
  }
  try {
    process.kill(pid, 0);
    return "alive";
  } catch (err) {
    const code = (err as NodeJS.ErrnoException)?.code;
    if (code === "ESRCH") {
      return "dead";
    }
    if (code === "EPERM") {
      return "alive";
    }
    return "unknown";
  }
}

function isLockOwnerProvenDead(
  lock: ParsedLockFilePayload,
  current: LockProcessIdentity,
  platform: NodeJS.Platform = process.platform,
): boolean {
  // Cannot prove owner death on a different host.
  if (!current.hostname || lock.hostname !== current.hostname) {
    return false;
  }

  // If either side records a persistent machineId, both must record the exact same machineId.
  if (lock.machineId !== current.machineId) {
    return false;
  }

  // If both record a Linux boot ID and they differ, that proves a reboot ONLY when both
  // sides also share a non-empty persistent machineId (so two distinct machines with the
  // same hostname sharing a mounted workspace never treat each other's live lock as stale).
  // If only one has a boot ID, fail closed.
  if (lock.bootId !== undefined && current.bootId !== undefined) {
    if (lock.bootId !== current.bootId) {
      return (
        typeof lock.machineId === "string" &&
        lock.machineId.length > 0 &&
        typeof current.machineId === "string" &&
        current.machineId.length > 0 &&
        lock.machineId === current.machineId
      );
    }
  } else if (lock.bootId !== undefined || current.bootId !== undefined) {
    return false;
  }

  // On Linux, require both recorded and current pidNamespace to be non-empty strings AND equal
  // before allowing PID-based reclamation; two missing pidNamespaces must fail closed so
  // containers sharing a boot/hostname/workspace cannot probe a PID in the wrong namespace.
  if (platform === "linux") {
    if (
      typeof lock.pidNamespace !== "string" ||
      lock.pidNamespace.length === 0 ||
      typeof current.pidNamespace !== "string" ||
      current.pidNamespace.length === 0 ||
      lock.pidNamespace !== current.pidNamespace
    ) {
      return false;
    }
  } else if (lock.pidNamespace !== current.pidNamespace) {
    return false;
  }

  // Host, machineId, bootId, and PID namespace match: check PID liveness and PID reuse.
  const pidState = probePidLiveness(lock.pid);
  if (pidState === "dead") {
    return true;
  }
  if (pidState === "alive") {
    const liveStartTicks = readLinuxProcessStartTicks(lock.pid);
    if (
      lock.processStartTicks !== undefined &&
      liveStartTicks !== undefined &&
      lock.processStartTicks !== liveStartTicks
    ) {
      return true;
    }
  }
  return false;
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
  const buf = Buffer.alloc(4096);
  const bytesRead = readSync(fd, buf, 0, buf.length, 0);
  if (bytesRead <= 0 || bytesRead >= buf.length) {
    return null;
  }
  try {
    const parsed = JSON.parse(buf.subarray(0, bytesRead).toString("utf8")) as unknown;
    return parsed && typeof parsed === "object" && !Array.isArray(parsed)
      ? (parsed as LockFilePayload)
      : null;
  } catch {
    return null;
  }
}

interface ValidatedPathIdentity {
  path: string;
  dev: number;
  ino: number;
}

interface DirectoryIdentity extends ValidatedPathIdentity {
  ancestors: readonly ValidatedPathIdentity[];
  validationOptions?: DirectoryValidationOptions;
}

function getCurrentUid(options?: DirectoryValidationOptions): number | undefined {
  if (process.platform === "win32") {
    return undefined;
  }
  if (options?.posixIdentityOverride?.uid !== undefined) {
    return options.posixIdentityOverride.uid;
  }
  return typeof process.getuid === "function" ? process.getuid() : undefined;
}

function getCurrentGid(options?: DirectoryValidationOptions): number | undefined {
  if (process.platform === "win32") {
    return undefined;
  }
  if (options?.posixIdentityOverride?.gid !== undefined) {
    return options.posixIdentityOverride.gid;
  }
  return typeof process.getgid === "function" ? process.getgid() : undefined;
}

function parseStrictNonNegativeInt(raw: string | undefined): number | undefined {
  if (raw === undefined || !/^\d+$/.test(raw)) {
    return undefined;
  }
  const value = Number(raw);
  return Number.isSafeInteger(value) ? value : undefined;
}

function readSystemPosixUserGroupDb(): PosixUserGroupDb | null {
  if (process.platform === "win32") {
    return null;
  }
  try {
    return {
      passwd: readFileSync("/etc/passwd", "utf8"),
      group: readFileSync("/etc/group", "utf8"),
    };
  } catch {
    return null;
  }
}

/**
 * Verifies from local `/etc/passwd` and `/etc/group` contents that `targetGid` is a
 * single-member User Private Group containing ONLY `currentUid` (no other UID has
 * `targetGid` as primary group, and no other username is listed as a supplementary
 * member of `targetGid`). Fails closed on missing, unreadable, malformed, or NIS/compat
 * (`+`/`-`) entries.
 *
 * @internal Exported for unit testing POSIX User Private Group verification.
 */
export function isSingleMemberUserPrivateGroupFromDb(
  currentUid: number,
  targetGid: number,
  db: PosixUserGroupDb | null,
): boolean {
  if (
    !db ||
    !Number.isInteger(currentUid) ||
    currentUid < 0 ||
    !Number.isInteger(targetGid) ||
    targetGid < 0
  ) {
    return false;
  }

  const ownUsernames = new Set<string>();
  let foundSelfWithPrimaryGid = false;

  for (const rawLine of db.passwd.split(/\r?\n/)) {
    const line = rawLine.trim();
    if (line.length === 0 || line.startsWith("#")) {
      continue;
    }
    // Fail closed on NIS/compat directives (`+...` / `-...`) since external databases may add members.
    if (line.startsWith("+") || line.startsWith("-")) {
      return false;
    }
    const parts = line.split(":");
    if (parts.length < 4) {
      return false;
    }
    const username = parts[0]!;
    const uid = parseStrictNonNegativeInt(parts[2]);
    const gid = parseStrictNonNegativeInt(parts[3]);
    if (!username || uid === undefined || gid === undefined) {
      return false;
    }
    if (uid === currentUid) {
      ownUsernames.add(username);
      if (gid === targetGid) {
        foundSelfWithPrimaryGid = true;
      }
    } else if (gid === targetGid) {
      return false;
    }
  }

  if (!foundSelfWithPrimaryGid || ownUsernames.size === 0) {
    return false;
  }

  let foundGroupEntry = false;
  for (const rawLine of db.group.split(/\r?\n/)) {
    const line = rawLine.trim();
    if (line.length === 0 || line.startsWith("#")) {
      continue;
    }
    if (line.startsWith("+") || line.startsWith("-")) {
      return false;
    }
    const parts = line.split(":");
    if (parts.length < 4) {
      return false;
    }
    const groupName = parts[0]!;
    const gid = parseStrictNonNegativeInt(parts[2]);
    if (!groupName || gid === undefined) {
      return false;
    }
    if (gid !== targetGid) {
      continue;
    }
    foundGroupEntry = true;
    const membersRaw = parts[3] ?? "";
    if (membersRaw.trim().length > 0) {
      for (const member of membersRaw.split(",")) {
        const trimmedMember = member.trim();
        if (trimmedMember.length === 0) {
          continue;
        }
        if (!ownUsernames.has(trimmedMember)) {
          return false;
        }
      }
    }
  }

  return foundGroupEntry;
}

function createSingleMemberUpgChecker(
  options?: DirectoryValidationOptions,
): (uid: number, gid: number) => boolean {
  let cachedDb: PosixUserGroupDb | null | undefined;
  const memo = new Map<string, boolean>();
  return (uid: number, gid: number) => {
    const key = `${uid}:${gid}`;
    const existing = memo.get(key);
    if (existing !== undefined) {
      return existing;
    }
    if (cachedDb === undefined) {
      try {
        cachedDb = options?.readPosixUserGroupDb
          ? options.readPosixUserGroupDb()
          : readSystemPosixUserGroupDb();
      } catch {
        cachedDb = null;
      }
    }
    const result = isSingleMemberUserPrivateGroupFromDb(uid, gid, cachedDb);
    memo.set(key, result);
    return result;
  };
}

function splitPathHierarchy(absPath: string): string[] {
  const parts: string[] = [];
  let current = resolve(absPath);
  while (true) {
    parts.push(current);
    const parent = dirname(current);
    if (parent === current) {
      break;
    }
    current = parent;
  }
  parts.reverse();
  return parts;
}

function assertSafeDirectoryStat(
  dirPath: string,
  st: Stats,
  currentUid: number | undefined,
  currentGid: number | undefined,
  ctx: {
    isTargetDir: boolean;
    isSingleMemberUpg: (uid: number, gid: number) => boolean;
  },
): void {
  if (st.isSymbolicLink() || !st.isDirectory()) {
    throw new Error(`Refusing to write host metadata into non-directory or symlink: ${dirPath}`);
  }
  if (currentUid === undefined) {
    return;
  }

  const isOwnedByCurrentUser = st.uid === currentUid;
  const isOwnedByRoot = st.uid === 0;
  if (ctx.isTargetDir) {
    if (!isOwnedByCurrentUser) {
      throw new Error(
        `Refusing to use host metadata directory not owned by current user (uid ${currentUid}): ${dirPath}`,
      );
    }
  } else if (!isOwnedByCurrentUser && !isOwnedByRoot) {
    throw new Error(
      `Refusing to use host metadata ancestor not owned by current user or root: ${dirPath}`,
    );
  }

  const mode = st.mode & 0o7777;
  const isWorldWritable = (mode & 0o002) !== 0;
  const isGroupWritable = (mode & 0o020) !== 0;
  const hasStickyBit = (mode & 0o1000) !== 0;
  const isRootStickyAncestor = !ctx.isTargetDir && isOwnedByRoot && hasStickyBit;

  if (isWorldWritable && !isRootStickyAncestor) {
    throw new Error(`Refusing to use world-writable host metadata path: ${dirPath}`);
  }

  if (isGroupWritable && !isRootStickyAncestor) {
    const isSafeUserPrivateGroup =
      isOwnedByCurrentUser &&
      currentGid !== undefined &&
      st.gid === currentGid &&
      ctx.isSingleMemberUpg(currentUid, st.gid);
    if (!isSafeUserPrivateGroup) {
      throw new Error(`Refusing to use group-writable host metadata path: ${dirPath}`);
    }
  }
}

function ensureValidatedHostDirectory(
  targetDirectory: string,
  validationOptions?: DirectoryValidationOptions,
): DirectoryIdentity {
  const currentUid = getCurrentUid(validationOptions);
  const currentGid = getCurrentGid(validationOptions);
  const isSingleMemberUpg = createSingleMemberUpgChecker(validationOptions);
  let currentTarget = resolve(targetDirectory);

  for (let hop = 0; hop <= MAX_ANCESTOR_SYMLINK_HOPS; hop += 1) {
    const chain = splitPathHierarchy(currentTarget);
    const ancestors: ValidatedPathIdentity[] = [];
    let parentStat: Stats | undefined;
    let restarted = false;

    for (let i = 0; i < chain.length; i += 1) {
      const entryPath = chain[i]!;
      const isTargetDir = i === chain.length - 1;
      let st: Stats | undefined;
      try {
        st = lstatSync(entryPath);
      } catch (err) {
        if ((err as NodeJS.ErrnoException)?.code !== "ENOENT") {
          throw err;
        }
      }

      if (!st) {
        try {
          mkdirSync(entryPath, { mode: 0o700 });
        } catch (err) {
          if ((err as NodeJS.ErrnoException)?.code !== "EEXIST") {
            throw err;
          }
        }
        st = lstatSync(entryPath);
      } else if (st.isSymbolicLink()) {
        // Allow canonicalizing immutable root-owned system symlinks in root-owned non-writable
        // directories (e.g. macOS /var -> private/var or /tmp -> private/tmp), never user symlinks
        // or the target .peekfeed directory itself.
        const canFollowTrustedSystemSymlink =
          !isTargetDir &&
          currentUid !== undefined &&
          parentStat !== undefined &&
          parentStat.uid === 0 &&
          (parentStat.mode & 0o022) === 0 &&
          st.uid === 0;
        if (!canFollowTrustedSystemSymlink) {
          throw new Error(
            `Refusing to write host metadata into non-directory or symlink: ${entryPath}`,
          );
        }
        if (hop >= MAX_ANCESTOR_SYMLINK_HOPS) {
          throw new Error(
            `Refusing to write host metadata into non-directory or symlink: ${entryPath}`,
          );
        }
        let resolvedPrefix: string;
        try {
          resolvedPrefix = realpathSync.native(entryPath);
        } catch {
          throw new Error(
            `Refusing to write host metadata into non-directory or symlink: ${entryPath}`,
          );
        }
        const remaining = relative(entryPath, currentTarget);
        currentTarget = remaining ? resolve(resolvedPrefix, remaining) : resolvedPrefix;
        restarted = true;
        break;
      }

      assertSafeDirectoryStat(entryPath, st, currentUid, currentGid, {
        isTargetDir,
        isSingleMemberUpg,
      });
      parentStat = st;

      if (isTargetDir) {
        return {
          path: entryPath,
          dev: st.dev,
          ino: st.ino,
          ancestors,
          validationOptions,
        };
      }
      ancestors.push({ path: entryPath, dev: st.dev, ino: st.ino });
    }

    if (!restarted) {
      break;
    }
  }

  throw new Error(`Failed to validate host metadata directory: ${targetDirectory}`);
}

function assertValidatedDirectory(validatedDir: DirectoryIdentity): void {
  const currentUid = getCurrentUid(validatedDir.validationOptions);
  const currentGid = getCurrentGid(validatedDir.validationOptions);
  const isSingleMemberUpg = createSingleMemberUpgChecker(validatedDir.validationOptions);

  for (const ancestor of validatedDir.ancestors) {
    let st: Stats;
    try {
      st = lstatSync(ancestor.path);
    } catch (err) {
      throw new Error(
        `Refusing host metadata operation: validated ancestor unavailable (${(err as NodeJS.ErrnoException)?.code ?? "error"}): ${ancestor.path}`,
      );
    }
    assertSafeDirectoryStat(ancestor.path, st, currentUid, currentGid, {
      isTargetDir: false,
      isSingleMemberUpg,
    });
    if (st.dev !== ancestor.dev || st.ino !== ancestor.ino) {
      throw new Error(
        `Refusing host metadata operation: validated ancestor was replaced: ${ancestor.path}`,
      );
    }
  }

  let dirStat: Stats;
  try {
    dirStat = lstatSync(validatedDir.path);
  } catch (err) {
    throw new Error(
      `Refusing host metadata operation: validated directory unavailable (${(err as NodeJS.ErrnoException)?.code ?? "error"}): ${validatedDir.path}`,
    );
  }
  assertSafeDirectoryStat(validatedDir.path, dirStat, currentUid, currentGid, {
    isTargetDir: true,
    isSingleMemberUpg,
  });
  if (dirStat.dev !== validatedDir.dev || dirStat.ino !== validatedDir.ino) {
    throw new Error(
      `Refusing host metadata operation: validated directory was replaced: ${validatedDir.path}`,
    );
  }
}

function isValidatedDirectoryUnchanged(validatedDir: DirectoryIdentity): boolean {
  try {
    assertValidatedDirectory(validatedDir);
    return true;
  } catch {
    return false;
  }
}

function assertStagingDirectoryMatches(
  stageDir: string,
  expected: { dev: number; ino: number },
): void {
  let st: Stats;
  try {
    st = lstatSync(stageDir);
  } catch (err) {
    throw new Error(
      `Refusing host metadata operation: staging directory unavailable (${(err as NodeJS.ErrnoException)?.code ?? "error"}): ${stageDir}`,
    );
  }
  if (st.isSymbolicLink() || !st.isDirectory()) {
    throw new Error(
      `Refusing host metadata operation: staging directory is not a real directory: ${stageDir}`,
    );
  }
  const currentUid = getCurrentUid();
  if (currentUid !== undefined && (st.uid !== currentUid || (st.mode & 0o077) !== 0)) {
    throw new Error(
      `Refusing host metadata operation: staging directory permissions changed: ${stageDir}`,
    );
  }
  if (st.dev !== expected.dev || st.ino !== expected.ino) {
    throw new Error(
      `Refusing host metadata operation: staging directory was replaced: ${stageDir}`,
    );
  }
}

function assertStagingFileMatches(
  stageFile: string,
  expected: { dev: number; ino: number },
): void {
  let st: Stats;
  try {
    st = lstatSync(stageFile);
  } catch (err) {
    throw new Error(
      `Refusing host metadata operation: staged file unavailable (${(err as NodeJS.ErrnoException)?.code ?? "error"}): ${stageFile}`,
    );
  }
  if (st.isSymbolicLink() || !st.isFile()) {
    throw new Error(
      `Refusing host metadata operation: staged file is not a regular file: ${stageFile}`,
    );
  }
  const currentUid = getCurrentUid();
  if (currentUid !== undefined && (st.uid !== currentUid || (st.mode & 0o077) !== 0)) {
    throw new Error(
      `Refusing host metadata operation: staged file permissions changed: ${stageFile}`,
    );
  }
  if (st.dev !== expected.dev || st.ino !== expected.ino) {
    throw new Error(`Refusing host metadata operation: staged file was replaced: ${stageFile}`);
  }
}

function cleanupStagingDirectory(
  validatedDir: DirectoryIdentity,
  stageDir: string | undefined,
  stageDirIdentity: { dev: number; ino: number } | undefined,
  stageFile: string | undefined,
  stageFileIdentity: { dev: number; ino: number } | undefined,
  renamedToHostMeta: boolean,
): void {
  if (!stageDir || !stageDirIdentity) {
    return;
  }
  try {
    if (!isValidatedDirectoryUnchanged(validatedDir)) {
      return;
    }
    const currentStageDir = lstatSync(stageDir);
    if (
      currentStageDir.isSymbolicLink() ||
      !currentStageDir.isDirectory() ||
      currentStageDir.dev !== stageDirIdentity.dev ||
      currentStageDir.ino !== stageDirIdentity.ino
    ) {
      return;
    }

    if (!renamedToHostMeta && stageFile && stageFileIdentity) {
      try {
        const currentStageFile = lstatSync(stageFile);
        if (
          !currentStageFile.isSymbolicLink() &&
          currentStageFile.isFile() &&
          currentStageFile.dev === stageFileIdentity.dev &&
          currentStageFile.ino === stageFileIdentity.ino &&
          isValidatedDirectoryUnchanged(validatedDir)
        ) {
          const recheckStageDir = lstatSync(stageDir);
          if (
            !recheckStageDir.isSymbolicLink() &&
            recheckStageDir.isDirectory() &&
            recheckStageDir.dev === stageDirIdentity.dev &&
            recheckStageDir.ino === stageDirIdentity.ino
          ) {
            unlinkSync(stageFile);
          }
        }
      } catch {
        // Ignore ENOENT or race errors; rmdirSync below only removes an empty verified directory.
      }
    }

    if (!isValidatedDirectoryUnchanged(validatedDir)) {
      return;
    }
    const finalStageDir = lstatSync(stageDir);
    if (
      finalStageDir.isSymbolicLink() ||
      !finalStageDir.isDirectory() ||
      finalStageDir.dev !== stageDirIdentity.dev ||
      finalStageDir.ino !== stageDirIdentity.ino
    ) {
      return;
    }
    rmdirSync(stageDir);
  } catch {
    // Never force-remove or recurse into an unverified or non-empty directory.
  }
}

function releaseOwnedLockFile(
  validatedDir: DirectoryIdentity,
  lockPath: string,
  lockDev: number,
  lockIno: number,
  lockToken: string,
  identity: LockProcessIdentity,
): void {
  let releaseFd: number | undefined;
  try {
    if (!isValidatedDirectoryUnchanged(validatedDir)) {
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
    if (!matchesOwnedLockPayload(current, lockToken, identity)) {
      return;
    }
    if (!isValidatedDirectoryUnchanged(validatedDir)) {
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
  validatedDir: DirectoryIdentity,
  lockPath: string,
  expectedStat?: { dev: number; ino: number },
  identityOptions?: LockIdentityOptions,
): InspectedLockFile | null {
  assertValidatedDirectory(validatedDir);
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
    assertValidatedDirectory(validatedDir);
    // Fail closed on empty, ownerless, partial, or unparseable lockfiles: only a complete
    // parsed payload whose owner is proven dead may ever be treated as stale.
    const parsed = parseCompleteLockPayload(readLockPayloadSync(fd));
    const isStale =
      parsed !== null &&
      isLockOwnerProvenDead(
        parsed,
        getEffectiveLockProcessIdentity(identityOptions),
        identityOptions?.platformOverride,
      );
    return {
      dev: fdStat.dev,
      ino: fdStat.ino,
      pid: parsed?.pid,
      token: parsed?.token,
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
  validatedDir: DirectoryIdentity,
  filePath: string,
  expectedStat?: { dev: number; ino: number },
): void {
  try {
    if (!isValidatedDirectoryUnchanged(validatedDir)) {
      return;
    }
    const st = lstatSync(filePath);
    if (st.isSymbolicLink() || !st.isFile()) {
      return;
    }
    if (expectedStat && (st.dev !== expectedStat.dev || st.ino !== expectedStat.ino)) {
      return;
    }
    if (!isValidatedDirectoryUnchanged(validatedDir)) {
      return;
    }
    unlinkSync(filePath);
  } catch {
    // Ignore cleanup errors (e.g. ENOENT if already removed).
  }
}

function verifyOwnedLockPathMatchesInode(
  validatedDir: DirectoryIdentity,
  lockPath: string,
  expectedDev: number,
  expectedIno: number,
): boolean {
  assertValidatedDirectory(validatedDir);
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
  validatedDir: DirectoryIdentity,
  lockPath: string,
  expectedDev: number,
  expectedIno: number,
  expectedToken: string,
  identity: LockProcessIdentity,
): boolean {
  if (!verifyOwnedLockPathMatchesInode(validatedDir, lockPath, expectedDev, expectedIno)) {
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
    if (!matchesOwnedLockPayload(payload, expectedToken, identity)) {
      return false;
    }
    // Re-check directory & lstat while fd is still open so the inode cannot have been recycled.
    return verifyOwnedLockPathMatchesInode(validatedDir, lockPath, expectedDev, expectedIno);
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
  validatedDir: DirectoryIdentity,
  lockPath: string,
  hooks?: LockCreationHooks,
): OwnedLockHandle | null {
  assertValidatedDirectory(validatedDir);
  const lockToken = randomBytes(16).toString("hex");
  const identity = getEffectiveLockProcessIdentity(hooks);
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
    const currentUid = getCurrentUid();
    if (!st.isFile() || (currentUid !== undefined && st.uid !== currentUid)) {
      throw new Error(`Refusing to use non-regular host metadata lockfile: ${lockPath}`);
    }
    lockDev = st.dev;
    lockIno = st.ino;
    hooks?.onAfterLockFileCreate?.({ lockPath, dev: lockDev, ino: lockIno });
    const payload = buildLockPayloadBuffer(lockToken, identity);
    writeAllSync(fd, payload, "host metadata lockfile");
    fchmodSync(fd, 0o600);
    written = true;
    // Verify while fd is still open so an unlinked inode cannot be recycled before we notice.
    verifiedWhileOpen = verifyOwnedLockPathMatchesInode(validatedDir, lockPath, lockDev, lockIno);
  } finally {
    try {
      closeSync(fd);
    } catch {
      // Ignore close errors.
    }
    if (!written && lockDev !== undefined && lockIno !== undefined) {
      unlinkRegularFileIfMatching(validatedDir, lockPath, { dev: lockDev, ino: lockIno });
    }
  }

  if (!verifiedWhileOpen || lockDev === undefined || lockIno === undefined) {
    return null;
  }
  hooks?.onBeforeLockVerify?.({ lockPath, dev: lockDev, ino: lockIno });
  if (!verifyOwnedLockFileLive(validatedDir, lockPath, lockDev, lockIno, lockToken, identity)) {
    return null;
  }

  const ownedDev = lockDev;
  const ownedIno = lockIno;
  return {
    dev: ownedDev,
    ino: ownedIno,
    token: lockToken,
    release: () => {
      releaseOwnedLockFile(validatedDir, lockPath, ownedDev, ownedIno, lockToken, identity);
    },
  };
}

function tryCreateOwnedLockFile(
  validatedDir: DirectoryIdentity,
  lockPath: string,
  hooks?: LockCreationHooks,
): OwnedLockHandle | null {
  assertValidatedDirectory(validatedDir);
  const lockToken = randomBytes(16).toString("hex");
  const identity = getEffectiveLockProcessIdentity(hooks);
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
      const currentUid = getCurrentUid();
      if (!st.isFile() || (currentUid !== undefined && st.uid !== currentUid)) {
        throw new Error(`Refusing to use non-regular host metadata lockfile: ${lockPath}`);
      }
      lockDev = st.dev;
      lockIno = st.ino;
      const payload = buildLockPayloadBuffer(lockToken, identity);
      writeAllSync(fd, payload, "host metadata lockfile");
      fchmodSync(fd, 0o600);
      assertValidatedDirectory(validatedDir);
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

    if (!verifyOwnedLockPathMatchesInode(validatedDir, stagingPath, stagedDev, stagedIno)) {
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
        assertValidatedDirectory(validatedDir);
        return null;
      }
      if (code !== undefined && HARD_LINK_UNSUPPORTED_CODES.has(code)) {
        fallbackToDirectCreate = true;
      } else {
        throw err;
      }
    }

    if (!fallbackToDirectCreate) {
      unlinkRegularFileIfMatching(validatedDir, stagingPath, { dev: stagedDev, ino: stagedIno });
      stagingCleaned = true;

      hooks?.onBeforeLockVerify?.({ lockPath, dev: stagedDev, ino: stagedIno });
      if (
        !verifyOwnedLockFileLive(validatedDir, lockPath, stagedDev, stagedIno, lockToken, identity)
      ) {
        return null;
      }

      return {
        dev: stagedDev,
        ino: stagedIno,
        token: lockToken,
        release: () => {
          releaseOwnedLockFile(validatedDir, lockPath, stagedDev, stagedIno, lockToken, identity);
        },
      };
    }
  } finally {
    if (stagingCreated && !stagingCleaned) {
      unlinkRegularFileIfMatching(
        validatedDir,
        stagingPath,
        lockDev !== undefined && lockIno !== undefined
          ? { dev: lockDev, ino: lockIno }
          : undefined,
      );
    }
  }

  return tryCreateOwnedLockFileDirect(validatedDir, lockPath, hooks);
}

type ReclaimLockHooks = Pick<
  LockCreationHooks,
  "simulateLinkErrorCode" | "getLockProcessIdentity" | "platformOverride"
>;

function extractReclaimHooks(options?: PublishHostMetadataOptions): ReclaimLockHooks | undefined {
  if (
    !options?.simulateLinkErrorCode &&
    !options?.getLockProcessIdentity &&
    !options?.platformOverride
  ) {
    return undefined;
  }
  return {
    simulateLinkErrorCode: options.simulateLinkErrorCode,
    getLockProcessIdentity: options.getLockProcessIdentity,
    platformOverride: options.platformOverride,
  };
}

function tryReclaimStaleLockFile(
  validatedDir: DirectoryIdentity,
  baseLockPath: string,
  targetLockPath: string,
  stale: InspectedLockFile,
  hooks?: ReclaimLockHooks,
  depth = 0,
): boolean {
  assertValidatedDirectory(validatedDir);
  // Never reclaim an empty/ownerless/unparseable lockfile: only a complete parsed payload
  // whose owner is proven dead may be unlinked.
  if (!stale.isStale || stale.pid === undefined || stale.token === undefined) {
    return false;
  }
  const reclaimLockPath = `${baseLockPath}.reclaim.${stale.dev}.${stale.ino}`;
  if (reclaimLockPath === targetLockPath) {
    return false;
  }
  const reclaimHandle = tryCreateOwnedLockFile(validatedDir, reclaimLockPath, hooks);
  if (!reclaimHandle) {
    // Another reclaimer already holds the per-inode reclaim lock for (stale.dev, stale.ino).
    // Never unlink targetLockPath; only recover the reclaim lock itself if it is stale.
    const existingReclaim = inspectLockFile(validatedDir, reclaimLockPath, undefined, hooks);
    if (existingReclaim?.isStale && depth < MAX_RECLAIM_DEPTH) {
      return tryReclaimStaleLockFile(
        validatedDir,
        baseLockPath,
        reclaimLockPath,
        existingReclaim,
        hooks,
        depth + 1,
      );
    }
    return false;
  }

  try {
    assertValidatedDirectory(validatedDir);
    const current = inspectLockFile(
      validatedDir,
      targetLockPath,
      {
        dev: stale.dev,
        ino: stale.ino,
      },
      hooks,
    );
    if (
      !current ||
      !current.isStale ||
      current.pid !== stale.pid ||
      !tokensMatch(current.token, stale.token)
    ) {
      return false;
    }
    assertValidatedDirectory(validatedDir);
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

function tryAcquireHostMetadataLockStep(
  validatedDir: DirectoryIdentity,
  lockPath: string,
  reclaimHooks: ReclaimLockHooks | undefined,
  options?: PublishHostMetadataOptions,
): { release: () => void } | { recoveredStale: boolean } {
  const ownedLock = tryCreateOwnedLockFile(validatedDir, lockPath, options);
  if (ownedLock) {
    return { release: ownedLock.release };
  }

  const existing = inspectLockFile(validatedDir, lockPath, undefined, options);
  let recoveredStale = existing === null;
  if (existing?.isStale) {
    options?.onBeforeStaleReclaim?.({ dev: existing.dev, ino: existing.ino });
    recoveredStale = tryReclaimStaleLockFile(
      validatedDir,
      lockPath,
      lockPath,
      existing,
      reclaimHooks,
    );
  }
  return { recoveredStale };
}

function acquireHostMetadataLock(
  validatedDir: DirectoryIdentity,
  options?: PublishHostMetadataOptions,
): () => void {
  const lockPath = resolve(validatedDir.path, "host.lock");
  const timeoutMs = Math.max(1, options?.lockTimeoutMs ?? DEFAULT_LOCK_TIMEOUT_MS);
  const deadline = Date.now() + timeoutMs;
  let backoffMs = 5;
  let staleRecoveries = 0;
  const reclaimHooks = extractReclaimHooks(options);

  while (true) {
    const step = tryAcquireHostMetadataLockStep(validatedDir, lockPath, reclaimHooks, options);
    if ("release" in step) {
      return step.release;
    }

    if (step.recoveredStale && staleRecoveries < MAX_IMMEDIATE_STALE_RECOVERIES) {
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

async function acquireHostMetadataLockAsync(
  validatedDir: DirectoryIdentity,
  options?: PublishHostMetadataOptions,
): Promise<() => void> {
  const lockPath = resolve(validatedDir.path, "host.lock");
  const timeoutMs = Math.max(1, options?.lockTimeoutMs ?? DEFAULT_LOCK_TIMEOUT_MS);
  const deadline = Date.now() + timeoutMs;
  let backoffMs = 5;
  let staleRecoveries = 0;
  const reclaimHooks = extractReclaimHooks(options);

  while (true) {
    const step = tryAcquireHostMetadataLockStep(validatedDir, lockPath, reclaimHooks, options);
    if ("release" in step) {
      return step.release;
    }

    if (step.recoveredStale && staleRecoveries < MAX_IMMEDIATE_STALE_RECOVERIES) {
      staleRecoveries += 1;
      continue;
    }

    const remainingMs = deadline - Date.now();
    if (remainingMs <= 0) {
      throw new Error(`Timed out waiting for host metadata lock: ${lockPath}`);
    }
    await sleepAsync(Math.min(backoffMs, remainingMs));
    backoffMs = Math.min(MAX_LOCK_BACKOFF_MS, backoffMs * 2);
  }
}

function withHostMetadataLock<T>(
  validatedDir: DirectoryIdentity,
  fn: () => T,
  options?: PublishHostMetadataOptions,
): T {
  const release = acquireHostMetadataLock(validatedDir, options);
  try {
    return fn();
  } finally {
    release();
  }
}

async function withHostMetadataLockAsync<T>(
  validatedDir: DirectoryIdentity,
  fn: () => T,
  options?: PublishHostMetadataOptions,
): Promise<T> {
  const release = await acquireHostMetadataLockAsync(validatedDir, options);
  try {
    return fn();
  } finally {
    release();
  }
}

interface StagedHostMetadata {
  validatedDir: DirectoryIdentity;
  directory: string;
  hostMetaPath: string;
  temporaryDirectory: string;
  stageDirIdentity: { dev: number; ino: number };
  temporaryFile: string;
  stageFileIdentity: { dev: number; ino: number };
  publishedDev: number;
  publishedIno: number;
}

function stageHostMetadata(
  validatedDir: DirectoryIdentity,
  metadata: HostMetadata,
  options?: PublishHostMetadataOptions,
): StagedHostMetadata {
  const directory = validatedDir.path;
  const hostMetaPath = resolve(directory, "host.json");

  let temporaryDirectory: string | undefined;
  let stageDirIdentity: { dev: number; ino: number } | undefined;
  let temporaryFile: string | undefined;
  let stageFileIdentity: { dev: number; ino: number } | undefined;

  try {
    options?.onBeforeStage?.({ directory, dev: validatedDir.dev, ino: validatedDir.ino });
    assertValidatedDirectory(validatedDir);

    temporaryDirectory = mkdtempSync(resolve(directory, "host-"));
    const stageDirStat = lstatSync(temporaryDirectory);
    if (stageDirStat.isSymbolicLink() || !stageDirStat.isDirectory()) {
      throw new Error(
        `Refusing host metadata operation: staging directory is not a real directory: ${temporaryDirectory}`,
      );
    }
    const currentUid = getCurrentUid();
    if (currentUid !== undefined && (stageDirStat.uid !== currentUid || (stageDirStat.mode & 0o077) !== 0)) {
      throw new Error(
        `Refusing host metadata operation: unsafe staging directory permissions: ${temporaryDirectory}`,
      );
    }
    stageDirIdentity = { dev: stageDirStat.dev, ino: stageDirStat.ino };
    assertValidatedDirectory(validatedDir);

    temporaryFile = resolve(temporaryDirectory, "host.json");
    const payload = Buffer.from(`${JSON.stringify(metadata)}\n`, "utf8");
    const fd = openSync(
      temporaryFile,
      constants.O_WRONLY | constants.O_CREAT | constants.O_EXCL | (constants.O_NOFOLLOW ?? 0),
      0o600,
    );
    let publishedDev: number;
    let publishedIno: number;
    try {
      const st = fstatSync(fd);
      if (!st.isFile()) {
        throw new Error(
          `Refusing host metadata operation: staged file is not a regular file: ${temporaryFile}`,
        );
      }
      if (currentUid !== undefined && st.uid !== currentUid) {
        throw new Error(
          `Refusing host metadata operation: staged file owner mismatch: ${temporaryFile}`,
        );
      }
      publishedDev = st.dev;
      publishedIno = st.ino;
      stageFileIdentity = { dev: st.dev, ino: st.ino };
      writeAllSync(fd, payload, "staged host metadata");
      fchmodSync(fd, 0o600);
      assertValidatedDirectory(validatedDir);
      assertStagingDirectoryMatches(temporaryDirectory, stageDirIdentity);
      assertStagingFileMatches(temporaryFile, stageFileIdentity);
    } finally {
      closeSync(fd);
    }

    return {
      validatedDir,
      directory,
      hostMetaPath,
      temporaryDirectory,
      stageDirIdentity,
      temporaryFile,
      stageFileIdentity,
      publishedDev,
      publishedIno,
    };
  } catch (err) {
    if (temporaryDirectory) {
      try {
        options?.onBeforeStageCleanup?.({
          directory,
          dev: validatedDir.dev,
          ino: validatedDir.ino,
          stageDir: temporaryDirectory,
          stageFile: temporaryFile ?? resolve(temporaryDirectory, "host.json"),
        });
      } finally {
        cleanupStagingDirectory(
          validatedDir,
          temporaryDirectory,
          stageDirIdentity,
          temporaryFile,
          stageFileIdentity,
          false,
        );
      }
    }
    throw err;
  }
}

function finalizeStagedHostMetadataCleanup(
  staged: StagedHostMetadata,
  renamedToHostMeta: boolean,
  options?: PublishHostMetadataOptions,
): void {
  try {
    options?.onBeforeStageCleanup?.({
      directory: staged.directory,
      dev: staged.validatedDir.dev,
      ino: staged.validatedDir.ino,
      stageDir: staged.temporaryDirectory,
      stageFile: staged.temporaryFile,
    });
  } finally {
    cleanupStagingDirectory(
      staged.validatedDir,
      staged.temporaryDirectory,
      staged.stageDirIdentity,
      staged.temporaryFile,
      staged.stageFileIdentity,
      renamedToHostMeta,
    );
  }
}

function commitStagedHostMetadataLocked(
  staged: StagedHostMetadata,
  options?: PublishHostMetadataOptions,
): void {
  options?.onBeforeMetadataPublish?.({
    directory: staged.directory,
    dev: staged.validatedDir.dev,
    ino: staged.validatedDir.ino,
    stageDir: staged.temporaryDirectory,
    stageFile: staged.temporaryFile,
    hostMetaPath: staged.hostMetaPath,
  });
  assertValidatedDirectory(staged.validatedDir);
  assertStagingDirectoryMatches(staged.temporaryDirectory, staged.stageDirIdentity);
  assertStagingFileMatches(staged.temporaryFile, staged.stageFileIdentity);
  renameSync(staged.temporaryFile, staged.hostMetaPath);
}

function removePublishedHostMetadataLocked(
  validatedDir: DirectoryIdentity,
  hostMetaPath: string,
  publishedDev: number,
  publishedIno: number,
  expectedHostToken: string,
): void {
  let fd: number | undefined;
  try {
    if (!isValidatedDirectoryUnchanged(validatedDir)) {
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
    if (!current || !tokensMatch(current.hostToken, expectedHostToken)) {
      return;
    }
    if (!isValidatedDirectoryUnchanged(validatedDir)) {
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
}

function extractDirectoryValidationOptions(
  options?: PublishHostMetadataOptions,
): DirectoryValidationOptions | undefined {
  if (!options?.readPosixUserGroupDb && !options?.posixIdentityOverride) {
    return undefined;
  }
  return {
    readPosixUserGroupDb: options.readPosixUserGroupDb,
    posixIdentityOverride: options.posixIdentityOverride,
  };
}

/**
 * Atomically publishes local host connection metadata to `<baseDir>/.peekfeed/host.json`
 * with mode `0600`, serializing publication and cleanup under `<baseDir>/.peekfeed/host.lock`,
 * verifying ancestor ownership/permissions and pinned directory `(dev, ino)` identity across
 * staging, publication, and cleanup, and cleaning up only if device, inode, regular-file status,
 * and `hostToken` still belong to this share.
 */
export function publishHostMetadata(
  metadata: HostMetadata,
  baseDir: string = process.cwd(),
  options?: PublishHostMetadataOptions,
): () => void {
  const validatedDir = ensureValidatedHostDirectory(
    resolve(baseDir, ".peekfeed"),
    extractDirectoryValidationOptions(options),
  );
  const staged = stageHostMetadata(validatedDir, metadata, options);
  let renamedToHostMeta = false;

  try {
    withHostMetadataLock(
      validatedDir,
      () => {
        commitStagedHostMetadataLocked(staged, options);
        renamedToHostMeta = true;
      },
      options,
    );
  } finally {
    finalizeStagedHostMetadataCleanup(staged, renamedToHostMeta, options);
  }

  return () => {
    try {
      if (!isValidatedDirectoryUnchanged(validatedDir)) {
        return;
      }
      withHostMetadataLock(
        validatedDir,
        () => {
          removePublishedHostMetadataLocked(
            validatedDir,
            staged.hostMetaPath,
            staged.publishedDev,
            staged.publishedIno,
            metadata.hostToken,
          );
        },
        options,
      );
    } catch {
      // A removed, replaced, symlinked, locked, or unreadable file is no longer managed by this share.
    }
  };
}

/**
 * Async variant of {@link publishHostMetadata} that keeps lock-contention backoff waits off
 * the serving event loop (`setTimeout` instead of synchronous `Atomics.wait`) during both
 * publication and the returned cleanup handler.
 */
export async function publishHostMetadataAsync(
  metadata: HostMetadata,
  baseDir: string = process.cwd(),
  options?: PublishHostMetadataOptions,
): Promise<() => Promise<void>> {
  const validatedDir = ensureValidatedHostDirectory(
    resolve(baseDir, ".peekfeed"),
    extractDirectoryValidationOptions(options),
  );
  const staged = stageHostMetadata(validatedDir, metadata, options);
  let renamedToHostMeta = false;

  try {
    await withHostMetadataLockAsync(
      validatedDir,
      () => {
        commitStagedHostMetadataLocked(staged, options);
        renamedToHostMeta = true;
      },
      options,
    );
  } finally {
    finalizeStagedHostMetadataCleanup(staged, renamedToHostMeta, options);
  }

  return async () => {
    try {
      if (!isValidatedDirectoryUnchanged(validatedDir)) {
        return;
      }
      await withHostMetadataLockAsync(
        validatedDir,
        () => {
          removePublishedHostMetadataLocked(
            validatedDir,
            staged.hostMetaPath,
            staged.publishedDev,
            staged.publishedIno,
            metadata.hostToken,
          );
        },
        options,
      );
    } catch {
      // A removed, replaced, symlinked, locked, or unreadable file is no longer managed by this share.
    }
  };
}
