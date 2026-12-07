import { spawnSync } from "node:child_process";
import { createHash, randomUUID } from "node:crypto";
import {
  closeSync, constants, existsSync, fchmodSync, fstatSync, linkSync, lstatSync, mkdirSync,
  openSync, readFileSync, readlinkSync, readSync, realpathSync, renameSync, unlinkSync, writeFileSync,
  type BigIntStats,
} from "node:fs";
import { homedir, userInfo } from "node:os";
import { dirname, isAbsolute, join, parse, relative, resolve, sep } from "node:path";

const AGENT_CONFIG_DIRS = [".claude", ".codex", ".gemini", ".antigravity", ".t3"] as const;
const MAX_CONSENT_STORE_BYTES = 1024 * 1024;
const MAX_SYMLINK_DEPTH = 40;
const MAX_SAFE_STAT_ID = BigInt(Number.MAX_SAFE_INTEGER);
const MAX_STAT_ID_DIGITS = 39;
const CANONICAL_UINT_RE = /^(?:0|[1-9][0-9]*)$/;

const LOCK_FILENAME = ".consents.lock";
const RECLAIM_LOCK_PREFIX = ".consents.lock.reclaim.";
const MAX_RECLAIM_GENERATIONS = 32;
const LOCK_TIMEOUT_MS = 5_000;
const LOCK_CORRUPT_GRACE_MS = 2_000;
const LOCK_RELEASE_MAX_ATTEMPTS = 5;
const LOCK_RELEASE_BASE_BACKOFF_MS = 10;
const MAX_LOCK_FILE_BYTES = 4096;
const MAX_POSIX_DB_BYTES = 4 * 1024 * 1024;
const SLEEP_ARRAY = new Int32Array(new SharedArrayBuffer(4));
const RETRYABLE_LOCK_RELEASE_ERROR_CODES = new Set([
  "EIO",
  "EINTR",
  "EAGAIN",
  "EBUSY",
  "EMFILE",
  "ENFILE",
  "EACCES",
  "EPERM",
  "ESTALE",
  "ENOMEM",
]);

export type ConsentStatId = number | string;
export type ConsentCheckStatus = "valid" | "invalid" | "io_error";
export type GroupMemberLookup = (gid: bigint) => Iterable<bigint> | null | undefined;
export type ExtendedAclChecker = (dirPath: string) => boolean;

export interface DarwinAclCheckOptions {
  ownerUsername?: string;
  allowRoot?: boolean;
  expectDirectory?: boolean;
}

export type DarwinAclChecker = (targetPath: string, options?: DarwinAclCheckOptions) => boolean;

export interface ProcessNamespaceIdentity {
  bootId: string;
  pidNs: string;
  /** Stable per-host identifier across reboots (e.g. hashed machine-id / hardware UUID). */
  hostId?: string;
}

export type ProcessNamespaceProvider = () => ProcessNamespaceIdentity | undefined;

export interface DirectoryConsent {
  id: string;
  agent: "antigravity";
  realpath: string;
  dev: ConsentStatId;
  ino: ConsentStatId;
  grantedAt: number;
}

export interface DirectoryConsentSnapshot {
  readonly grants: readonly DirectoryConsent[];
  hasValidConsent(agent: "antigravity", dir: string): boolean;
  checkConsentStatus(agent: "antigravity", dir: string): ConsentCheckStatus;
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
  homeDir?: string;
  lockTimeoutMs?: number;
  staleLockMs?: number;
  /** @deprecated Retained for API compatibility; live-PID locks are never reclaimed by age. */
  maxLockAgeMs?: number;
  lookupGroupMembers?: GroupMemberLookup;
  checkNoExtendedAcl?: ExtendedAclChecker;
  platform?: NodeJS.Platform;
  checkDarwinAcl?: DarwinAclChecker;
  getProcessNamespace?: ProcessNamespaceProvider;
  incarnationReader?: LockIncarnationReader;
  /** Optional seam for testing atomic hardlink failures (EPERM/EXDEV/ENOTSUP/ENOSYS). */
  linkLockFile?: (existingPath: string, newPath: string) => void;
  /** Optional seam invoked right after pre-write lock verification and before atomic renameSync. */
  beforeCommit?: () => void;
}

class BoundedReadSizeError extends Error {
  constructor(maxBytes: number) {
    super(`Consent store exceeds maximum size of ${maxBytes} bytes`);
    this.name = "BoundedReadSizeError";
  }
}

interface LockMetadata {
  pid: number;
  token: string;
  createdAt: number;
  acquiredAtMs?: number;
  bootId?: string;
  pidNs?: string;
  hostId?: string;
  processStartTicks?: string;
}

interface AcquiredLock {
  configStat: BigIntStats;
  lockStat: BigIntStats;
  pid: number;
  token: string;
  bootId?: string;
  pidNs?: string;
  hostId?: string;
  processStartTicks?: string;
  fd?: number;
  ownershipLost: boolean;
}

interface StagedLockFile {
  stagingPath: string;
  stagingStat: BigIntStats;
  meta: LockMetadata;
  fd?: number;
}

type LockInspectionStatus = "missing" | "live" | "stale" | "undetermined";

interface LockInspection {
  status: LockInspectionStatus;
  stat?: BigIntStats;
  meta?: LockMetadata;
}

interface ConsentStoreReadMeta {
  grants: DirectoryConsent[];
  configStat?: BigIntStats;
  fileStat?: BigIntStats;
}

interface SnapshotMetadata {
  store: DirectoryConsentStore;
  configStat?: BigIntStats;
  fileStat?: BigIntStats;
}

const SNAPSHOT_META = new WeakMap<DirectoryConsentSnapshot, SnapshotMetadata>();

function missing(error: unknown): boolean {
  return (error as NodeJS.ErrnoException).code === "ENOENT";
}

function isRetryableLockReleaseError(error: unknown): boolean {
  const code = (error as NodeJS.ErrnoException | undefined)?.code;
  return typeof code === "string" && RETRYABLE_LOCK_RELEASE_ERROR_CODES.has(code);
}

function currentUid(): bigint | undefined {
  return typeof process.getuid === "function" ? BigInt(process.getuid()) : undefined;
}

function currentGid(): bigint | undefined {
  return typeof process.getgid === "function" ? BigInt(process.getgid()) : undefined;
}

export function parsePosixGroupMembers(
  targetGid: bigint,
  passwdContent: string,
  groupContent: string,
): Set<bigint> | undefined {
  if (targetGid < 0n) return undefined;
  const uidsByUsername = new Map<string, Set<bigint>>();
  const memberUids = new Set<bigint>();

  for (const rawLine of passwdContent.split(/\r?\n/)) {
    const line = rawLine.trim();
    if (!line || line.startsWith("#")) continue;
    if (line.startsWith("+") || line.startsWith("-")) {
      // Fail closed on NIS/compat directives whose membership cannot be resolved locally.
      return undefined;
    }
    const fields = line.split(":");
    if (fields.length < 7) return undefined;
    const username = fields[0]!;
    const uid = parseStatId(fields[2]);
    const gid = parseStatId(fields[3]);
    if (!username || uid === undefined || gid === undefined) return undefined;
    let uids = uidsByUsername.get(username);
    if (!uids) {
      uids = new Set<bigint>();
      uidsByUsername.set(username, uids);
    }
    uids.add(uid);
    if (gid === targetGid) {
      memberUids.add(uid);
    }
  }

  let matchedGroupLines = 0;
  for (const rawLine of groupContent.split(/\r?\n/)) {
    const line = rawLine.trim();
    if (!line || line.startsWith("#")) continue;
    if (line.startsWith("+") || line.startsWith("-")) {
      return undefined;
    }
    const fields = line.split(":");
    if (fields.length < 4) return undefined;
    const gid = parseStatId(fields[2]);
    if (gid === undefined) return undefined;
    if (gid !== targetGid) continue;
    matchedGroupLines++;
    const memberField = fields[3]!;
    if (memberField.length === 0) continue;
    for (const rawMember of memberField.split(",")) {
      const member = rawMember.trim();
      if (!member) continue;
      const mapped = uidsByUsername.get(member);
      if (!mapped || mapped.size === 0) {
        // Unknown member username (e.g. external NSS/LDAP user) -> fail closed.
        return undefined;
      }
      for (const uid of mapped) {
        memberUids.add(uid);
      }
    }
  }

  if (matchedGroupLines === 0 || memberUids.size === 0) {
    return undefined;
  }
  return memberUids;
}

function readSmallPosixDb(path: string): string | undefined {
  let fd: number | undefined;
  try {
    fd = openSync(path, constants.O_RDONLY);
    const stat = fstatSync(fd, { bigint: true });
    if (!stat.isFile() || stat.size > BigInt(MAX_POSIX_DB_BYTES)) {
      return undefined;
    }
    return readBoundedUtf8(fd, MAX_POSIX_DB_BYTES);
  } catch {
    return undefined;
  } finally {
    closeQuietly(fd);
  }
}

export function parseNsswitchLocalOnly(nsswitchContent: string): boolean {
  const joinedLines: string[] = [];
  let buffer = "";
  for (const rawLine of nsswitchContent.split(/\r?\n/)) {
    const withoutComment = rawLine.replace(/#.*$/, "");
    if (withoutComment.trimEnd().endsWith("\\")) {
      buffer += withoutComment.trimEnd().slice(0, -1) + " ";
      continue;
    }
    joinedLines.push(buffer + withoutComment);
    buffer = "";
  }
  if (buffer.trim().length > 0) {
    return false;
  }

  const seen = new Set<string>();
  for (const rawLine of joinedLines) {
    const line = rawLine.trim();
    if (!line) continue;
    const colon = line.indexOf(":");
    if (colon <= 0) return false;
    const db = line.slice(0, colon).trim().toLowerCase();
    if (db !== "passwd" && db !== "group" && db !== "initgroups") continue;
    if (seen.has(db)) return false;
    seen.add(db);

    const rest = line.slice(colon + 1);
    let depth = 0;
    let stripped = "";
    for (let i = 0; i < rest.length; i++) {
      const ch = rest[i]!;
      if (ch === "[") {
        if (depth > 0) return false;
        depth = 1;
        stripped += " ";
      } else if (ch === "]") {
        if (depth === 0) return false;
        depth = 0;
        stripped += " ";
      } else if (depth === 0) {
        stripped += ch;
      }
    }
    if (depth !== 0) return false;

    const services = stripped.trim().split(/\s+/).filter(Boolean);
    if (services.length === 0) return false;
    if (!services.every((service) => service.toLowerCase() === "files")) {
      return false;
    }
  }

  return seen.has("passwd") && seen.has("group");
}

export function parseGetfaclMinimalOnly(stdout: string): boolean {
  let sawUser = false;
  let sawGroup = false;
  let sawOther = false;
  for (const rawLine of stdout.split(/\r?\n/)) {
    const line = rawLine.replace(/#.*$/, "").trim();
    if (!line) continue;
    if (/^user::[r-][w-][x-]$/.test(line)) {
      if (sawUser) return false;
      sawUser = true;
    } else if (/^group::[r-][w-][x-]$/.test(line)) {
      if (sawGroup) return false;
      sawGroup = true;
    } else if (/^other::[r-][w-][x-]$/.test(line)) {
      if (sawOther) return false;
      sawOther = true;
    } else {
      // Any named user/group entry, mask entry, default ACL entry, or unknown line -> fail closed.
      return false;
    }
  }
  return sawUser && sawGroup && sawOther;
}

const DARWIN_ACL_READ_ONLY_PERMS = new Set([
  "read",
  "list",
  "search",
  "execute",
  "readattr",
  "readextattr",
  "readsecurity",
  "file_inherit",
  "directory_inherit",
  "limit_inherit",
  "only_inherit",
]);

function findTrustedSystemBinary(candidates: readonly string[]): string | undefined {
  for (const candidate of candidates) {
    try {
      const stat = lstatSync(candidate, { bigint: true });
      if (stat.isFile() && stat.uid === 0n && (stat.mode & 0o022n) === 0n) {
        return candidate;
      }
      if (stat.isSymbolicLink()) {
        const real = realpathSync.native(candidate);
        const realStat = lstatSync(real, { bigint: true });
        if (realStat.isFile() && realStat.uid === 0n && (realStat.mode & 0o022n) === 0n) {
          return real;
        }
      }
    } catch {
      // Try next trusted location.
    }
  }
  return undefined;
}

function findTrustedGetfaclBinary(): string | undefined {
  return findTrustedSystemBinary(["/usr/bin/getfacl", "/bin/getfacl"]);
}

/**
 * Validates `ls -l -d -e -q -- <path>` output on macOS (Darwin), failing closed on any
 * non-owner write/append/delete/chmod/chown (or unrecognized) `allow` ACL entry, symlink,
 * truncated ACL output, or malformed line.
 */
export function parseDarwinLsAclSafe(
  stdout: string,
  options: DarwinAclCheckOptions = {},
): boolean {
  const rawLines = stdout.split(/\r?\n/);
  while (rawLines.length > 0 && rawLines[rawLines.length - 1] === "") {
    rawLines.pop();
  }
  if (rawLines.length === 0) return false;
  const header = rawLines[0]!;
  const headerMatch = /^([-d])[r-][w-][xsStT-][r-][w-][xsStT-][r-][w-][xtT-]([@+])?\s+\d+\s+/.exec(header);
  if (!headerMatch) return false;
  const entryType = headerMatch[1]!;
  const extFlag = headerMatch[2];
  if (options.expectDirectory === true && entryType !== "d") return false;
  if (options.expectDirectory === false && entryType !== "-") return false;
  if (extFlag === "+" && rawLines.length === 1) {
    // Mode string indicates extended ACLs exist, but no ACL entries were emitted -> fail closed.
    return false;
  }

  const ownerPrincipal =
    typeof options.ownerUsername === "string" && options.ownerUsername.trim().length > 0
      ? `user:${options.ownerUsername.trim()}`
      : undefined;

  for (let i = 1; i < rawLines.length; i++) {
    const line = rawLines[i]!;
    const aceMatch = /^\s*(\d+):\s+(\S+)\s+(?:(inherited)\s+)?(allow|deny)\s+(\S+)\s*$/.exec(line);
    if (!aceMatch) return false;
    const principal = aceMatch[2]!;
    const verb = aceMatch[4]!;
    const permsRaw = aceMatch[5]!;
    if (verb === "deny") continue;
    const perms = permsRaw.split(",");
    if (perms.length === 0) return false;
    let grantsMutation = false;
    for (const rawPerm of perms) {
      const perm = rawPerm.trim().toLowerCase();
      if (!perm) return false;
      if (!DARWIN_ACL_READ_ONLY_PERMS.has(perm)) {
        grantsMutation = true;
        break;
      }
    }
    if (!grantsMutation) continue;
    if (ownerPrincipal !== undefined && principal === ownerPrincipal) continue;
    if (options.allowRoot && principal === "user:root") continue;
    return false;
  }
  return true;
}

function resolveCurrentUsername(): string | undefined {
  try {
    const name = userInfo().username;
    return typeof name === "string" && name.trim().length > 0 ? name.trim() : undefined;
  } catch {
    return undefined;
  }
}

function checkDarwinAclSafe(
  targetPath: string,
  options: DarwinAclCheckOptions = {},
): boolean {
  if (/[\r\n]/.test(targetPath)) return false;
  const lsPath = findTrustedSystemBinary(["/bin/ls"]);
  if (!lsPath) return false;
  try {
    const result = spawnSync(lsPath, ["-l", "-d", "-e", "-q", "--", targetPath], {
      encoding: "utf8",
      timeout: 2_000,
      maxBuffer: 64 * 1024,
      stdio: ["ignore", "pipe", "pipe"],
      env: { LC_ALL: "C", LANG: "C" },
    });
    if (result.error || result.status !== 0 || typeof result.stdout !== "string") {
      return false;
    }
    const ownerUsername = options.ownerUsername ?? resolveCurrentUsername();
    return parseDarwinLsAclSafe(result.stdout, {
      ownerUsername,
      allowRoot: options.allowRoot,
      expectDirectory: options.expectDirectory,
    });
  } catch {
    return false;
  }
}

function assertSafeDarwinAcl(
  targetPath: string,
  expectedStat: BigIntStats,
  expectDirectory: boolean,
  checkDarwinAcl: DarwinAclChecker,
  label: string,
  allowRoot = false,
): void {
  let aclSafe = false;
  try {
    aclSafe = Boolean(checkDarwinAcl(targetPath, { allowRoot, expectDirectory }));
  } catch {
    aclSafe = false;
  }
  if (!aclSafe) {
    throw new Error(`${label} has unsafe or unverifiable macOS ACL`);
  }
  const afterStat = lstatSync(targetPath, { bigint: true });
  if (
    (expectDirectory ? !afterStat.isDirectory() : !afterStat.isFile()) ||
    !sameIdentity(afterStat, expectedStat) ||
    (afterStat.mode & 0o7777n) !== (expectedStat.mode & 0o7777n) ||
    afterStat.uid !== expectedStat.uid ||
    afterStat.gid !== expectedStat.gid
  ) {
    throw new Error(`${label} changed during verification`);
  }
}

function checkPosixNoExtendedAcl(dirPath: string): boolean {
  if (process.platform === "win32") return false;
  const getfaclPath = findTrustedGetfaclBinary();
  if (!getfaclPath) return false;
  try {
    const result = spawnSync(getfaclPath, ["-p", "-c", "-n", "-P", "--", dirPath], {
      encoding: "utf8",
      timeout: 2_000,
      maxBuffer: 64 * 1024,
      stdio: ["ignore", "pipe", "pipe"],
      env: { LC_ALL: "C", LANG: "C" },
    });
    if (result.error || result.status !== 0 || typeof result.stdout !== "string") {
      return false;
    }
    return parseGetfaclMinimalOnly(result.stdout);
  } catch {
    return false;
  }
}

function lookupPosixGroupMembers(gid: bigint): Set<bigint> | undefined {
  if (process.platform === "win32") return undefined;
  const nsswitchContent = readSmallPosixDb("/etc/nsswitch.conf");
  if (nsswitchContent === undefined || !parseNsswitchLocalOnly(nsswitchContent)) {
    return undefined;
  }
  const passwdContent = readSmallPosixDb("/etc/passwd");
  const groupContent = readSmallPosixDb("/etc/group");
  if (passwdContent === undefined || groupContent === undefined) {
    return undefined;
  }
  return parsePosixGroupMembers(gid, passwdContent, groupContent);
}

function isSingleMemberUserPrivateGroup(
  uid: bigint,
  gid: bigint,
  lookupGroupMembers: GroupMemberLookup,
): boolean {
  let members: Iterable<bigint> | null | undefined;
  try {
    members = lookupGroupMembers(gid);
  } catch {
    return false;
  }
  if (!members) return false;
  let sawUid = false;
  for (const memberUid of members) {
    if (typeof memberUid !== "bigint" || memberUid !== uid) {
      return false;
    }
    sawUid = true;
  }
  return sawUid;
}

function sleepSync(ms: number): void {
  if (ms > 0) {
    Atomics.wait(SLEEP_ARRAY, 0, 0, ms);
  }
}

let cachedProcessNamespace: ProcessNamespaceIdentity | undefined;

function normalizeProcessNamespace(
  ns: ProcessNamespaceIdentity | undefined,
): ProcessNamespaceIdentity | undefined {
  if (!ns || typeof ns !== "object") return undefined;
  const bootId = typeof ns.bootId === "string" ? ns.bootId.trim() : "";
  const pidNs = typeof ns.pidNs === "string" ? ns.pidNs.trim() : "";
  if (!bootId || !pidNs) return undefined;
  const hostId = typeof ns.hostId === "string" ? ns.hostId.trim() : "";
  return hostId ? { bootId, pidNs, hostId } : { bootId, pidNs };
}

export function parseLinuxMachineId(raw: string): string | undefined {
  const normalized = raw.trim().toLowerCase();
  // systemd machine-id(5): 32 lowercase hex chars; reject empty, "uninitialized", or all zeros.
  if (!/^[0-9a-f]{32}$/.test(normalized) || /^0{32}$/.test(normalized)) {
    return undefined;
  }
  const digest = createHash("sha256").update(`peekfeed-linux-host-v1:${normalized}`).digest("hex").slice(0, 32);
  return `linux:${digest}`;
}

export function parseDarwinPlatformUuid(stdout: string): string | undefined {
  const match = /"IOPlatformUUID"\s*=\s*"([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12})"/.exec(
    stdout,
  );
  if (!match) return undefined;
  const uuid = match[1]!.toLowerCase();
  if (uuid === "00000000-0000-0000-0000-000000000000") return undefined;
  const digest = createHash("sha256").update(`peekfeed-darwin-host-v1:${uuid}`).digest("hex").slice(0, 32);
  return `darwin:${digest}`;
}

function readLinuxHostId(): string | undefined {
  for (const candidate of ["/etc/machine-id", "/var/lib/dbus/machine-id"]) {
    let fd: number | undefined;
    try {
      fd = openSync(candidate, constants.O_RDONLY);
      const stat = fstatSync(fd, { bigint: true });
      if (!stat.isFile() || stat.size > 256n) continue;
      const parsed = parseLinuxMachineId(readBoundedUtf8(fd, 256));
      if (parsed) return parsed;
    } catch {
      // Try next location; omitting hostId fails closed.
    } finally {
      closeQuietly(fd);
    }
  }
  return undefined;
}

function readDarwinHostId(): string | undefined {
  try {
    const result = spawnSync("/usr/sbin/ioreg", ["-rd1", "-c", "IOPlatformExpertDevice"], {
      encoding: "utf8",
      timeout: 2_000,
      maxBuffer: 64 * 1024,
      stdio: ["ignore", "pipe", "pipe"],
    });
    if (result.error || result.status !== 0 || typeof result.stdout !== "string") {
      return undefined;
    }
    return parseDarwinPlatformUuid(result.stdout);
  } catch {
    return undefined;
  }
}

export function getCurrentProcessNamespaceIdentity(): ProcessNamespaceIdentity | undefined {
  if (cachedProcessNamespace) return cachedProcessNamespace;
  if (process.platform === "linux") {
    let fd: number | undefined;
    try {
      fd = openSync("/proc/sys/kernel/random/boot_id", constants.O_RDONLY);
      const bootId = readBoundedUtf8(fd, 256).trim();
      closeSync(fd);
      fd = undefined;
      const pidNs = readlinkSync("/proc/self/ns/pid").trim();
      const hostId = readLinuxHostId();
      const normalized = normalizeProcessNamespace({ bootId, pidNs, hostId });
      if (normalized) {
        cachedProcessNamespace = normalized;
      }
      return normalized;
    } catch {
      closeQuietly(fd);
      return undefined;
    }
  }
  if (process.platform === "darwin") {
    try {
      const result = spawnSync("/usr/sbin/sysctl", ["-n", "kern.bootsessionuuid"], {
        encoding: "utf8",
        timeout: 2_000,
        stdio: ["ignore", "pipe", "pipe"],
      });
      if (result.error || result.status !== 0 || typeof result.stdout !== "string") {
        return undefined;
      }
      const hostId = readDarwinHostId();
      const normalized = normalizeProcessNamespace({
        bootId: result.stdout.trim(),
        pidNs: "darwin-host",
        hostId,
      });
      if (normalized) {
        cachedProcessNamespace = normalized;
      }
      return normalized;
    } catch {
      return undefined;
    }
  }
  return undefined;
}

function isSameProcessNamespace(
  localNs: ProcessNamespaceIdentity | undefined,
  meta: LockMetadata,
): boolean {
  if (
    !localNs ||
    localNs.bootId.length === 0 ||
    localNs.pidNs.length === 0 ||
    meta.bootId !== localNs.bootId ||
    meta.pidNs !== localNs.pidNs
  ) {
    return false;
  }
  if (localNs.hostId !== undefined && meta.hostId !== undefined && meta.hostId !== localNs.hostId) {
    return false;
  }
  return true;
}

function isProcessConfirmedDead(pid: number): boolean {
  if (!Number.isSafeInteger(pid) || pid <= 0) return false;
  if (pid === process.pid) return false;
  try {
    process.kill(pid, 0);
    return false;
  } catch (error) {
    return (error as NodeJS.ErrnoException).code === "ESRCH";
  }
}

function sameIdentity(a: BigIntStats, b: BigIntStats): boolean {
  return a.dev === b.dev && a.ino === b.ino;
}

const BENIGN_CONSENT_DIRECTORY_ERROR_CODES = new Set([
  "ENOENT",
  "ENOTDIR",
  "ELOOP",
  "ENAMETOOLONG",
  "EINVAL",
  "ERR_INVALID_ARG_VALUE",
]);

class InvalidConsentDirectoryError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "InvalidConsentDirectoryError";
  }
}

function isBenignConsentDirectoryError(error: unknown): boolean {
  if (error instanceof InvalidConsentDirectoryError) return true;
  const code = (error as NodeJS.ErrnoException | undefined)?.code;
  return typeof code === "string" && BENIGN_CONSENT_DIRECTORY_ERROR_CODES.has(code);
}

function directoryIdentity(rawDir: string): { path: string; stat: BigIntStats } {
  if (typeof rawDir !== "string" || rawDir.length === 0) {
    throw new InvalidConsentDirectoryError("Consent requires a directory without a symlink");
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
      throw new InvalidConsentDirectoryError("Consent directory must not pass through a symlink");
    }
    current = cwd;
    remainder = rawDir;
  }

  let stat = lstatSync(current, { bigint: true });
  if (stat.isSymbolicLink()) throw new InvalidConsentDirectoryError("Consent directory must not pass through a symlink");
  if (!stat.isDirectory()) throw new InvalidConsentDirectoryError("Consent requires a directory without a symlink");

  const segments = (sep === "\\" ? remainder.split(/[\\/]/) : remainder.split(sep)).filter(Boolean);
  for (const segment of segments) {
    if (segment === ".") continue;
    current = segment === ".." ? dirname(current) : join(current, segment);
    stat = lstatSync(current, { bigint: true });
    if (stat.isSymbolicLink()) throw new InvalidConsentDirectoryError("Consent directory must not pass through a symlink");
    if (!stat.isDirectory()) throw new InvalidConsentDirectoryError("Consent requires a directory without a symlink");
  }

  const resolved = resolve(rawDir);
  const path = realpathSync.native(current);
  if (path !== current || path !== resolved) {
    throw new InvalidConsentDirectoryError("Consent directory must not pass through a symlink");
  }
  const verified = lstatSync(path, { bigint: true });
  if (!verified.isDirectory()) {
    throw new InvalidConsentDirectoryError("Consent directory changed during verification");
  }
  if (verified.dev !== stat.dev || verified.ino !== stat.ino) {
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
      throw new BoundedReadSizeError(maxBytes);
    }
    chunks.push(Buffer.from(scratch.subarray(0, bytesRead)));
  }
  return Buffer.concat(chunks, total).toString("utf8");
}

function assertSafeAncestorDir(
  dirPath: string,
  stat: BigIntStats,
  uid: bigint | undefined,
  gid: bigint | undefined,
  lookupGroupMembers: GroupMemberLookup,
  checkNoExtendedAcl: ExtendedAclChecker,
  platform: NodeJS.Platform,
  checkDarwinAcl: DarwinAclChecker,
): void {
  if (uid === undefined) return;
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
  if (isGroupWritable && !(isRoot && isSticky)) {
    const isSingleMemberUpg =
      !isWorldWritable &&
      isOwner &&
      gid !== undefined &&
      stat.gid === gid &&
      isSingleMemberUserPrivateGroup(uid, gid, lookupGroupMembers);
    if (!isSingleMemberUpg) {
      throw new Error("Consent config ancestor must not be group-writable");
    }
    let noExtendedAcl = false;
    try {
      noExtendedAcl = Boolean(checkNoExtendedAcl(dirPath));
    } catch {
      noExtendedAcl = false;
    }
    if (!noExtendedAcl) {
      throw new Error("Consent config ancestor must not be group-writable or have extended ACLs");
    }
    const afterAclStat = lstatSync(dirPath, { bigint: true });
    if (
      !afterAclStat.isDirectory() ||
      !sameIdentity(afterAclStat, stat) ||
      (afterAclStat.mode & 0o7777n) !== mode ||
      afterAclStat.uid !== stat.uid ||
      afterAclStat.gid !== stat.gid
    ) {
      throw new Error("Consent config ancestor changed during verification");
    }
  }
  if (platform === "darwin") {
    assertSafeDarwinAcl(dirPath, stat, true, checkDarwinAcl, "Consent config ancestor", true);
  }
}

function checkedConfigDir(
  path: string,
  create: boolean,
  lookupGroupMembers: GroupMemberLookup = lookupPosixGroupMembers,
  checkNoExtendedAcl: ExtendedAclChecker = checkPosixNoExtendedAcl,
  platform: NodeJS.Platform = process.platform,
  checkDarwinAcl: DarwinAclChecker = checkDarwinAclSafe,
): BigIntStats | undefined {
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
  const gid = currentGid();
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
      assertSafeAncestorDir(
        current,
        stat,
        uid,
        gid,
        lookupGroupMembers,
        checkNoExtendedAcl,
        platform,
        checkDarwinAcl,
      );
    } else {
      if (uid !== undefined && stat.uid !== uid) {
        throw new Error("Consent config directory must be owned by the current user");
      }
      if (platform === "darwin") {
        assertSafeDarwinAcl(current, stat, true, checkDarwinAcl, "Consent config directory", false);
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
  lookupGroupMembers: GroupMemberLookup = lookupPosixGroupMembers,
  checkNoExtendedAcl: ExtendedAclChecker = checkPosixNoExtendedAcl,
  platform: NodeJS.Platform = process.platform,
  checkDarwinAcl: DarwinAclChecker = checkDarwinAclSafe,
): void {
  try {
    const currentDir = checkedConfigDir(
      configDir,
      false,
      lookupGroupMembers,
      checkNoExtendedAcl,
      platform,
      checkDarwinAcl,
    );
    if (!currentDir || !sameIdentity(currentDir, expectedConfig)) return;
    const currentFile = lstatSync(filePath, { bigint: true, throwIfNoEntry: false });
    if (!currentFile || !currentFile.isFile() || !sameIdentity(currentFile, expectedFile)) return;
    unlinkSync(filePath);
  } catch {
    // Ignore cleanup errors so the original error is never masked and swapped trees stay untouched.
  }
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

function isUnsupportedHardlinkError(error: unknown): NodeJS.ErrnoException | undefined {
  const err = error as NodeJS.ErrnoException | undefined;
  if (err && (err.code === "EPERM" || err.code === "EXDEV" || err.code === "ENOTSUP" || err.code === "ENOSYS")) {
    return err;
  }
  return undefined;
}

function parseLockMetadata(raw: string): LockMetadata | undefined {
  try {
    const parsed = JSON.parse(raw) as Partial<LockMetadata>;
    const createdAt =
      typeof parsed?.createdAt === "number" && Number.isFinite(parsed.createdAt)
        ? parsed.createdAt
        : typeof parsed?.acquiredAtMs === "number" && Number.isFinite(parsed.acquiredAtMs)
          ? parsed.acquiredAtMs
          : undefined;
    if (
      parsed &&
      typeof parsed === "object" &&
      typeof parsed.pid === "number" &&
      Number.isSafeInteger(parsed.pid) &&
      parsed.pid > 0 &&
      typeof parsed.token === "string" &&
      parsed.token.length > 0 &&
      createdAt !== undefined
    ) {
      let bootId: string | undefined;
      let pidNs: string | undefined;
      let hostId: string | undefined;
      let processStartTicks: string | undefined;
      if (parsed.bootId !== undefined) {
        if (typeof parsed.bootId !== "string" || parsed.bootId.trim().length === 0) return undefined;
        bootId = parsed.bootId.trim();
      }
      if (parsed.pidNs !== undefined) {
        if (typeof parsed.pidNs !== "string" || parsed.pidNs.trim().length === 0) return undefined;
        pidNs = parsed.pidNs.trim();
      }
      if (parsed.hostId !== undefined) {
        if (typeof parsed.hostId !== "string" || parsed.hostId.trim().length === 0) return undefined;
        hostId = parsed.hostId.trim();
      }
      if (parsed.processStartTicks !== undefined) {
        if (typeof parsed.processStartTicks !== "string" || !/^\d+$/.test(parsed.processStartTicks)) {
          return undefined;
        }
        processStartTicks = parsed.processStartTicks;
      }
      return {
        pid: parsed.pid,
        token: parsed.token,
        createdAt,
        ...(parsed.acquiredAtMs !== undefined ? { acquiredAtMs: parsed.acquiredAtMs } : {}),
        ...(bootId !== undefined ? { bootId } : {}),
        ...(pidNs !== undefined ? { pidNs } : {}),
        ...(hostId !== undefined ? { hostId } : {}),
        ...(processStartTicks !== undefined ? { processStartTicks } : {}),
      };
    }
  } catch {
    // Incomplete or corrupted lock file.
  }
  return undefined;
}

function closeQuietly(fd: number | undefined): void {
  if (fd === undefined) return;
  try {
    closeSync(fd);
  } catch {
    // Ignore close errors during cleanup.
  }
}

function computeStaleLockKey(stat: BigIntStats, meta: LockMetadata | undefined): string {
  const identity = meta
    ? `${stat.dev}:${stat.ino}:${meta.pid}:${meta.token}`
    : `${stat.dev}:${stat.ino}:corrupt`;
  return createHash("sha256").update(identity).digest("hex").slice(0, 24);
}

function sameStaleLockIdentity(expected: LockInspection, current: LockInspection): boolean {
  if (!expected.stat || !current.stat || !sameIdentity(current.stat, expected.stat)) {
    return false;
  }
  if (expected.meta) {
    return (
      current.meta !== undefined &&
      current.meta.pid === expected.meta.pid &&
      current.meta.token === expected.meta.token &&
      current.meta.bootId === expected.meta.bootId &&
      current.meta.pidNs === expected.meta.pidNs &&
      current.meta.hostId === expected.meta.hostId &&
      current.meta.processStartTicks === expected.meta.processStartTicks
    );
  }
  return current.meta === undefined;
}

function safeUnlinkVerifiedStaleTombstone(
  configDir: string,
  expectedConfig: BigIntStats,
  tombstonePath: string,
  expected: LockInspection,
  corruptGraceMs: number,
  uid: bigint | undefined,
  localNs: ProcessNamespaceIdentity | undefined,
  lookupGroupMembers: GroupMemberLookup,
  checkNoExtendedAcl: ExtendedAclChecker,
  platform: NodeJS.Platform,
  checkDarwinAcl: DarwinAclChecker,
  incarnationReader?: LockIncarnationReader,
): void {
  if (expected.status !== "stale" || !expected.stat) return;
  try {
    const currentDir = checkedConfigDir(
      configDir,
      false,
      lookupGroupMembers,
      checkNoExtendedAcl,
      platform,
      checkDarwinAcl,
    );
    if (!currentDir || !sameIdentity(currentDir, expectedConfig)) return;
    const recheck = inspectLockFile(tombstonePath, corruptGraceMs, uid, localNs, incarnationReader);
    if (recheck.status !== "stale" || !sameStaleLockIdentity(expected, recheck)) return;
    unlinkSync(tombstonePath);
  } catch {
    // Ignore cleanup errors so live/swapped files are never touched.
  }
}

function inspectLockFile(
  lockPath: string,
  corruptGraceMs: number,
  uid: bigint | undefined,
  localNs: ProcessNamespaceIdentity | undefined,
  incarnationReader?: LockIncarnationReader,
): LockInspection {
  let stat: BigIntStats | undefined;
  try {
    stat = lstatSync(lockPath, { bigint: true, throwIfNoEntry: false });
  } catch {
    return { status: "undetermined" };
  }
  if (!stat) return { status: "missing" };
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
    if (missing(error)) return { status: "missing" };
    if ((error as NodeJS.ErrnoException).code === "ELOOP") {
      throw new Error("Consent lock path must be a regular file without a symlink");
    }
    // Transient or permission I/O error (EACCES, EIO, EMFILE, etc.) -> fail closed, never reclaim.
    return { status: "undetermined", stat };
  }

  try {
    let opened: BigIntStats;
    try {
      opened = fstatSync(fd, { bigint: true });
    } catch {
      return { status: "undetermined", stat };
    }
    if (!opened.isFile()) {
      throw new Error("Consent lock path must be a regular file without a symlink");
    }
    if (!sameIdentity(opened, stat)) {
      return { status: "undetermined" };
    }
    if (uid !== undefined && opened.uid !== uid) {
      throw new Error("Consent lock file must be owned by the current user");
    }

    let raw = "";
    let oversized = false;
    try {
      raw = readBoundedUtf8(fd, MAX_LOCK_FILE_BYTES);
    } catch (readError) {
      if (readError instanceof BoundedReadSizeError) {
        // Successfully read beyond MAX_LOCK_FILE_BYTES -> confirmed malformed/oversized content.
        oversized = true;
      } else {
        // Any I/O/read error (EACCES, EIO, EMFILE, etc.) MUST fail closed and NEVER become reclaimable.
        return { status: "undetermined", stat: opened };
      }
    }

    const now = incarnationReader?.now ? incarnationReader.now() : Date.now();
    const mtimeAgeMs = now - Number(opened.mtimeMs);
    if (!oversized) {
      const meta = parseLockMetadata(raw);
      if (meta) {
        // Scope PID liveness checks strictly to a verified common host boot and PID namespace.
        // Cross-boot locks (even with equal hostId / machine-id, e.g. cloned VMs sharing storage),
        // different hosts, different container PID namespaces on the same boot, or locks missing
        // verified namespace metadata cannot prove the owner is dead, so treat them as undetermined
        // and fail closed without reclaiming the lock.
        if (isSameProcessNamespace(localNs, meta)) {
          const dead = incarnationReader?.isProcessAlive
            ? !incarnationReader.isProcessAlive(meta.pid)
            : isProcessConfirmedDead(meta.pid);
          if (dead) {
            return {
              status: "stale",
              stat: opened,
              meta,
            };
          }
          if (meta.processStartTicks !== undefined) {
            const currentTicks = incarnationReader
              ? incarnationReader.getProcessStartTicks(meta.pid)
              : readLinuxProcessStartTicks(meta.pid);
            if (currentTicks === null || (typeof currentTicks === "string" && currentTicks !== meta.processStartTicks)) {
              return {
                status: "stale",
                stat: opened,
                meta,
              };
            }
          }
          return {
            status: "live",
            stat: opened,
            meta,
          };
        }
        return {
          status: "undetermined",
          stat: opened,
          meta,
        };
      }
    }
    return {
      status: mtimeAgeMs > corruptGraceMs ? "stale" : "live",
      stat: opened,
      meta: undefined,
    };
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

function isLegacyUnsafeNumericStatId(value: unknown): boolean {
  return typeof value === "number" && Number.isFinite(value) && Number.isInteger(value) && value > Number.MAX_SAFE_INTEGER;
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

/**
 * Legacy pre-BigInt stores could persist numeric dev/ino values above Number.MAX_SAFE_INTEGER
 * (which lost low-bit precision in JSON float64). Such entries are unverifiable and must require
 * fresh consent, but discarding them on read avoids bricking unrelated valid grants on upgrade.
 */
function isLegacyUnsafeNumericConsent(value: unknown): boolean {
  if (!value || typeof value !== "object") return false;
  const grant = value as Partial<DirectoryConsent>;
  if (
    typeof grant.id !== "string" ||
    grant.id.trim().length === 0 ||
    grant.agent !== "antigravity" ||
    typeof grant.realpath !== "string" ||
    !isNormalizedAbsolutePath(grant.realpath) ||
    typeof grant.grantedAt !== "number" ||
    !Number.isFinite(grant.grantedAt)
  ) {
    return false;
  }
  const devValid = parseStatId(grant.dev) !== undefined;
  const inoValid = parseStatId(grant.ino) !== undefined;
  const devLegacy = isLegacyUnsafeNumericStatId(grant.dev);
  const inoLegacy = isLegacyUnsafeNumericStatId(grant.ino);
  return (devValid || devLegacy) && (inoValid || inoLegacy) && (devLegacy || inoLegacy);
}

class IndexedConsentSnapshot implements DirectoryConsentSnapshot {
  readonly grants: readonly DirectoryConsent[];
  private readonly byKey = new Map<string, Set<string>>();

  constructor(grants: readonly DirectoryConsent[]) {
    this.grants = grants;
    for (const grant of grants) {
      const dev = parseStatId(grant.dev);
      const ino = parseStatId(grant.ino);
      if (dev === undefined || ino === undefined) continue;
      const key = `${grant.agent}\0${grant.realpath}`;
      const identity = `${dev}:${ino}`;
      let identities = this.byKey.get(key);
      if (!identities) {
        identities = new Set<string>();
        this.byKey.set(key, identities);
      }
      identities.add(identity);
    }
  }

  checkConsentStatus(agent: "antigravity", dir: string): ConsentCheckStatus {
    if (agent !== "antigravity") return "invalid";
    try {
      const { path, stat } = directoryIdentity(dir);
      const identities = this.byKey.get(`${agent}\0${path}`);
      if (!identities) return "invalid";
      return identities.has(`${stat.dev}:${stat.ino}`) ? "valid" : "invalid";
    } catch (error) {
      return isBenignConsentDirectoryError(error) ? "invalid" : "io_error";
    }
  }

  hasValidConsent(agent: "antigravity", dir: string): boolean {
    return this.checkConsentStatus(agent, dir) === "valid";
  }
}

export class DirectoryConsentStore {
  private readonly configDir: string;
  private readonly homeDir: string | undefined;
  private readonly filePath: string;
  private readonly lockPath: string;
  private readonly lockTimeoutMs: number;
  private readonly corruptGraceMs: number;
  private readonly lookupGroupMembers: GroupMemberLookup;
  private readonly checkNoExtendedAcl: ExtendedAclChecker;
  private readonly platform: NodeJS.Platform;
  private readonly checkDarwinAcl: DarwinAclChecker;
  private readonly getProcessNamespace: ProcessNamespaceProvider;
  private readonly incarnationReader: LockIncarnationReader | undefined;
  private readonly linkLockFile: (existingPath: string, newPath: string) => void;
  private readonly beforeCommit: (() => void) | undefined;
  private lastReadMeta: ConsentStoreReadMeta | undefined;

  constructor(options: ConsentStoreOptions = {}) {
    if (options === null || typeof options !== "object" || Array.isArray(options)) {
      throw new TypeError("DirectoryConsentStore options must be an object");
    }
    if (options.configDir !== undefined && (typeof options.configDir !== "string" || options.configDir.trim().length === 0)) {
      throw new Error("Consent configDir must be a non-empty path");
    }
    if (options.homeDir !== undefined && (typeof options.homeDir !== "string" || options.homeDir.trim().length === 0)) {
      throw new Error("Consent homeDir must be a non-empty path");
    }
    this.homeDir = options.homeDir !== undefined ? resolve(options.homeDir) : undefined;
    if (options.configDir !== undefined) {
      this.configDir = resolve(options.configDir);
    } else {
      const xdg = process.env.XDG_CONFIG_HOME;
      this.configDir = resolve(
        join(xdg && isAbsolute(xdg) ? xdg : join(this.homeDir ?? homedir(), ".config"), "peekfeed"),
      );
    }
    this.filePath = join(this.configDir, "consents.json");
    this.lockPath = join(this.configDir, LOCK_FILENAME);
    this.lockTimeoutMs =
      options.lockTimeoutMs !== undefined &&
      typeof options.lockTimeoutMs === "number" &&
      Number.isFinite(options.lockTimeoutMs) &&
      options.lockTimeoutMs >= 0
        ? Math.floor(options.lockTimeoutMs)
        : LOCK_TIMEOUT_MS;
    this.corruptGraceMs =
      options.staleLockMs !== undefined &&
      typeof options.staleLockMs === "number" &&
      Number.isFinite(options.staleLockMs) &&
      options.staleLockMs >= 0
        ? Math.floor(options.staleLockMs)
        : LOCK_CORRUPT_GRACE_MS;
    this.lookupGroupMembers = options.lookupGroupMembers ?? lookupPosixGroupMembers;
    this.checkNoExtendedAcl = options.checkNoExtendedAcl ?? checkPosixNoExtendedAcl;
    this.platform = options.platform ?? process.platform;
    this.checkDarwinAcl = options.checkDarwinAcl ?? checkDarwinAclSafe;
    this.incarnationReader = options.incarnationReader;
    this.getProcessNamespace = options.getProcessNamespace ?? getCurrentProcessNamespaceIdentity;
    this.linkLockFile = options.linkLockFile ?? linkSync;
    this.beforeCommit = options.beforeCommit;
  }

  private checkedDir(create: boolean): BigIntStats | undefined {
    return checkedConfigDir(
      this.configDir,
      create,
      this.lookupGroupMembers,
      this.checkNoExtendedAcl,
      this.platform,
      this.checkDarwinAcl,
    );
  }

  private safeUnlinkTemp(expectedConfig: BigIntStats, filePath: string, expectedFile: BigIntStats): void {
    safeUnlinkVerifiedRegularFile(
      this.configDir,
      expectedConfig,
      filePath,
      expectedFile,
      this.lookupGroupMembers,
      this.checkNoExtendedAcl,
      this.platform,
      this.checkDarwinAcl,
    );
  }

  private assertSafeConfigLocation(): void {
    const home = this.homeDir ?? homedir();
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

  private readStoreWithRecovery(
    expectedConfig?: BigIntStats,
  ): { grants: DirectoryConsent[]; legacyGrants: DirectoryConsent[]; discardedLegacyCount: number } {
    this.assertSafeConfigLocation();
    const config = this.checkedDir(false);
    if (!config) {
      if (expectedConfig) {
        throw new Error("Consent store changed during verification");
      }
      const empty: DirectoryConsent[] = [];
      this.lastReadMeta = { grants: empty, configStat: undefined, fileStat: undefined };
      return { grants: empty, legacyGrants: [], discardedLegacyCount: 0 };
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
      if (missing(error)) {
        const empty: DirectoryConsent[] = [];
        this.lastReadMeta = { grants: empty, configStat: config, fileStat: undefined };
        return { grants: empty, legacyGrants: [], discardedLegacyCount: 0 };
      }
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
      const current = this.checkedDir(false);
      if (!opened.isFile() || !sameIdentity(opened, stat) || !current || !sameIdentity(current, config)) {
        throw new Error("Consent store changed during verification");
      }
      if (uid !== undefined && opened.uid !== uid) {
        throw new Error("Consent store must be owned by the current user");
      }
      if ((current.mode & 0o777n) !== 0o700n || (opened.mode & 0o777n) !== 0o600n) {
        throw new Error("Consent store requires directory mode 0700 and file mode 0600");
      }
      if (this.platform === "darwin") {
        assertSafeDarwinAcl(this.filePath, opened, false, this.checkDarwinAcl, "Consent store", false);
        const postAclFd = fstatSync(fd, { bigint: true });
        if (
          !postAclFd.isFile() ||
          !sameIdentity(postAclFd, opened) ||
          (postAclFd.mode & 0o7777n) !== (opened.mode & 0o7777n) ||
          postAclFd.uid !== opened.uid ||
          postAclFd.gid !== opened.gid ||
          postAclFd.ctimeNs !== opened.ctimeNs
        ) {
          throw new Error("Consent store changed during verification");
        }
      }
      if (opened.size > BigInt(MAX_CONSENT_STORE_BYTES)) {
        throw new Error(`Consent store exceeds maximum size of ${MAX_CONSENT_STORE_BYTES} bytes`);
      }
      const parsed: unknown = JSON.parse(readBoundedUtf8(fd, MAX_CONSENT_STORE_BYTES));
      if (!Array.isArray(parsed)) {
        throw new Error("Invalid consent store");
      }
      const validGrants: DirectoryConsent[] = [];
      const legacyGrants: DirectoryConsent[] = [];
      let discardedLegacyCount = 0;
      for (const entry of parsed) {
        if (isDirectoryConsent(entry)) {
          validGrants.push(entry);
        } else if (isLegacyUnsafeNumericConsent(entry)) {
          legacyGrants.push(entry as DirectoryConsent);
          discardedLegacyCount++;
        } else {
          throw new Error("Invalid consent store");
        }
      }
      this.lastReadMeta = { grants: validGrants, configStat: current, fileStat: opened };
      return { grants: validGrants, legacyGrants, discardedLegacyCount };
    } finally {
      closeSync(fd);
    }
  }

  private readStore(expectedConfig?: BigIntStats): DirectoryConsent[] {
    return this.readStoreWithRecovery(expectedConfig).grants;
  }

  list(): DirectoryConsent[] {
    return this.readStore();
  }

  snapshot(): DirectoryConsentSnapshot {
    this.lastReadMeta = undefined;
    const grants = this.list();
    const meta = this.lastReadMeta && this.lastReadMeta.grants === grants ? this.lastReadMeta : undefined;
    const snap = new IndexedConsentSnapshot(grants);
    if (meta) {
      SNAPSHOT_META.set(snap, { store: this, configStat: meta.configStat, fileStat: meta.fileStat });
    }
    return snap;
  }

  refreshSnapshot(current?: DirectoryConsentSnapshot): DirectoryConsentSnapshot {
    if (!current) return this.snapshot();
    const meta = SNAPSHOT_META.get(current);
    if (!meta || meta.store !== this) return this.snapshot();

    this.assertSafeConfigLocation();
    const config = this.checkedDir(false);
    if (!config) {
      if (!meta.configStat && !meta.fileStat) return current;
      return this.snapshot();
    }
    if ((config.mode & 0o777n) !== 0o700n) {
      throw new Error("Consent store requires directory mode 0700 and file mode 0600");
    }
    const fileStat = lstatSync(this.filePath, { bigint: true, throwIfNoEntry: false });
    if (!fileStat) {
      if (!meta.fileStat && meta.configStat && sameIdentity(config, meta.configStat)) {
        return current;
      }
      return this.snapshot();
    }
    const uid = currentUid();
    if (!fileStat.isFile()) {
      throw new Error("Consent store must be a regular file without a symlink");
    }
    if (uid !== undefined && fileStat.uid !== uid) {
      throw new Error("Consent store must be owned by the current user");
    }
    if ((fileStat.mode & 0o777n) !== 0o600n) {
      throw new Error("Consent store requires directory mode 0700 and file mode 0600");
    }
    if (this.platform === "darwin") {
      assertSafeDarwinAcl(this.filePath, fileStat, false, this.checkDarwinAcl, "Consent store", false);
    }
    if (
      meta.configStat &&
      meta.fileStat &&
      sameIdentity(config, meta.configStat) &&
      sameIdentity(fileStat, meta.fileStat) &&
      fileStat.size === meta.fileStat.size &&
      fileStat.mtimeNs === meta.fileStat.mtimeNs &&
      fileStat.ctimeNs === meta.fileStat.ctimeNs
    ) {
      return current;
    }
    return this.snapshot();
  }

  private currentNamespace(): ProcessNamespaceIdentity | undefined {
    try {
      const base = normalizeProcessNamespace(this.getProcessNamespace());
      if (this.incarnationReader) {
        const customBootId = this.incarnationReader.getBootId();
        if (customBootId !== undefined && customBootId.trim().length > 0 && base) {
          return { ...base, bootId: customBootId.trim() };
        }
      }
      return base;
    } catch {
      return undefined;
    }
  }

  private stagePopulatedLockFile(
    configStat: BigIntStats,
    uid: bigint | undefined,
  ): StagedLockFile {
    const ns = this.currentNamespace();
    const now = this.incarnationReader?.now ? this.incarnationReader.now() : Date.now();
    const rawTicks = this.incarnationReader
      ? this.incarnationReader.getProcessStartTicks(process.pid)
      : readLinuxProcessStartTicks(process.pid, { platform: this.platform });
    const processStartTicks = typeof rawTicks === "string" && /^\d+$/.test(rawTicks) ? rawTicks : undefined;
    const meta: LockMetadata = {
      pid: process.pid,
      token: randomUUID(),
      createdAt: now,
      acquiredAtMs: now,
      ...(ns ? { bootId: ns.bootId, pidNs: ns.pidNs, ...(ns.hostId !== undefined ? { hostId: ns.hostId } : {}) } : {}),
      ...(processStartTicks !== undefined ? { processStartTicks } : {}),
    };
    const stagingPath = join(this.configDir, `.consents-lock-${process.pid}-${randomUUID()}.tmp`);
    const fd = openSync(
      stagingPath,
      constants.O_CREAT | constants.O_EXCL | constants.O_WRONLY | constants.O_NOFOLLOW,
      0o600,
    );
    let stagingStat: BigIntStats;
    try {
      fchmodSync(fd, 0o600);
      writeFileSync(fd, JSON.stringify(meta) + "\n", "utf8");
      stagingStat = fstatSync(fd, { bigint: true });
    } catch (writeError) {
      try {
        const failedStat = fstatSync(fd, { bigint: true });
        closeQuietly(fd);
        this.safeUnlinkTemp(configStat, stagingPath, failedStat);
      } catch {
        closeQuietly(fd);
      }
      throw writeError;
    }

    if (!stagingStat.isFile() || (stagingStat.mode & 0o777n) !== 0o600n || (uid !== undefined && stagingStat.uid !== uid)) {
      closeQuietly(fd);
      this.safeUnlinkTemp(configStat, stagingPath, stagingStat);
      throw new Error("Consent lock file failed verification");
    }

    // Keep the lock inode pinned open on POSIX so the OS cannot recycle its inode number
    // while this lock is held.
    if (process.platform === "win32") {
      closeSync(fd);
      return { stagingPath, stagingStat, meta, fd: undefined };
    }
    return { stagingPath, stagingStat, meta, fd };
  }

  private failLockOwnership(lock: AcquiredLock): never {
    lock.ownershipLost = true;
    throw new Error("Consent store lock ownership lost before write");
  }

  private verifyHeldLock(lock: AcquiredLock, uid: bigint | undefined, lockPath: string = this.lockPath): void {
    if (lock.ownershipLost) {
      this.failLockOwnership(lock);
    }
    if (lock.fd !== undefined) {
      let pinned: BigIntStats;
      try {
        pinned = fstatSync(lock.fd, { bigint: true });
      } catch {
        this.failLockOwnership(lock);
      }
      if (
        !pinned.isFile() ||
        !sameIdentity(pinned, lock.lockStat) ||
        pinned.nlink === 0n ||
        (pinned.mode & 0o777n) !== 0o600n ||
        (uid !== undefined && pinned.uid !== uid)
      ) {
        this.failLockOwnership(lock);
      }
    }

    const stat = lstatSync(lockPath, { bigint: true, throwIfNoEntry: false });
    if (
      !stat ||
      !stat.isFile() ||
      !sameIdentity(stat, lock.lockStat) ||
      (stat.mode & 0o777n) !== 0o600n ||
      (uid !== undefined && stat.uid !== uid)
    ) {
      this.failLockOwnership(lock);
    }
    let fd: number;
    try {
      fd = openSync(lockPath, constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK);
    } catch {
      this.failLockOwnership(lock);
    }
    try {
      const opened = fstatSync(fd, { bigint: true });
      if (
        !opened.isFile() ||
        !sameIdentity(opened, lock.lockStat) ||
        opened.nlink === 0n ||
        (opened.mode & 0o777n) !== 0o600n ||
        (uid !== undefined && opened.uid !== uid)
      ) {
        this.failLockOwnership(lock);
      }
      let raw = "";
      try {
        raw = readBoundedUtf8(fd, MAX_LOCK_FILE_BYTES);
      } catch {
        this.failLockOwnership(lock);
      }
      const meta = parseLockMetadata(raw);
      if (
        !meta ||
        meta.pid !== lock.pid ||
        meta.token !== lock.token ||
        meta.bootId !== lock.bootId ||
        meta.pidNs !== lock.pidNs ||
        meta.hostId !== lock.hostId ||
        meta.processStartTicks !== lock.processStartTicks
      ) {
        this.failLockOwnership(lock);
      }
    } finally {
      closeSync(fd);
    }
  }

  private releaseLock(lock: AcquiredLock, lockPath: string = this.lockPath): void {
    const uid = currentUid();
    try {
      for (let attempt = 1; attempt <= LOCK_RELEASE_MAX_ATTEMPTS; attempt++) {
        try {
          // Independently reverify configDir, pinned inode, mode, uid, PID, token, and namespace
          // on every attempt (including after transient read/unlink errors) before unlinking.
          this.assertSafeConfigLocation();
          const currentDir = this.checkedDir(false);
          if (!currentDir || !sameIdentity(currentDir, lock.configStat) || (currentDir.mode & 0o777n) !== 0o700n) {
            return;
          }

          if (lock.fd !== undefined) {
            const pinned = fstatSync(lock.fd, { bigint: true });
            if (
              !pinned.isFile() ||
              !sameIdentity(pinned, lock.lockStat) ||
              pinned.nlink === 0n ||
              (pinned.mode & 0o777n) !== 0o600n ||
              (uid !== undefined && pinned.uid !== uid)
            ) {
              return;
            }
          }

          const currentFile = lstatSync(lockPath, { bigint: true, throwIfNoEntry: false });
          if (
            !currentFile ||
            !currentFile.isFile() ||
            !sameIdentity(currentFile, lock.lockStat) ||
            (currentFile.mode & 0o777n) !== 0o600n ||
            (uid !== undefined && currentFile.uid !== uid)
          ) {
            return;
          }

          const readFd = openSync(lockPath, constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK);
          try {
            const opened = fstatSync(readFd, { bigint: true });
            if (
              !opened.isFile() ||
              !sameIdentity(opened, lock.lockStat) ||
              opened.nlink === 0n ||
              (opened.mode & 0o777n) !== 0o600n ||
              (uid !== undefined && opened.uid !== uid)
            ) {
              return;
            }
            const raw = readBoundedUtf8(readFd, MAX_LOCK_FILE_BYTES);
            const meta = parseLockMetadata(raw);
            if (
              !meta ||
              meta.pid !== lock.pid ||
              meta.token !== lock.token ||
              meta.bootId !== lock.bootId ||
              meta.pidNs !== lock.pidNs ||
              meta.hostId !== lock.hostId ||
              meta.processStartTicks !== lock.processStartTicks
            ) {
              return;
            }
          } finally {
            closeSync(readFd);
          }

          if (process.platform === "win32" && lock.fd !== undefined) {
            closeQuietly(lock.fd);
            lock.fd = undefined;
          }
          unlinkSync(lockPath);
          return;
        } catch (error) {
          if (missing(error)) {
            // Confirmed absent (ENOENT); safe to finish cleanup and close lock.fd.
            return;
          }
          if (!isRetryableLockReleaseError(error) || attempt >= LOCK_RELEASE_MAX_ATTEMPTS) {
            // Ignore cleanup errors so the original error is never masked and foreign/swapped locks stay untouched.
            return;
          }
          sleepSync(LOCK_RELEASE_BASE_BACKOFF_MS * attempt);
        }
      }
    } finally {
      if (lock.fd !== undefined) {
        closeQuietly(lock.fd);
        lock.fd = undefined;
      }
    }
  }

  private tryReclaimStaleLock(configStat: BigIntStats): boolean {
    const uid = currentUid();
    const localNs = this.currentNamespace();
    this.assertSafeConfigLocation();
    const currentConfig = this.checkedDir(false);
    if (!currentConfig || !sameIdentity(currentConfig, configStat) || (currentConfig.mode & 0o777n) !== 0o700n) {
      throw new Error("Consent config directory changed while acquiring lock");
    }

    const inspection = inspectLockFile(this.lockPath, this.corruptGraceMs, uid, localNs, this.incarnationReader);
    if (inspection.status === "missing") return true; // Disappeared between EEXIST and inspect; retry immediately.
    if (inspection.status !== "stale" || !inspection.stat) return false;

    const staleKey = computeStaleLockKey(inspection.stat, inspection.meta);
    const reclaimPathFor = (generation: number) =>
      join(this.configDir, `${RECLAIM_LOCK_PREFIX}${staleKey}.${generation}`);

    const staged = this.stagePopulatedLockFile(configStat, uid);
    let reclaimLock: AcquiredLock | undefined;
    let acquiredGen = -1;
    const tombstones: Array<{ path: string; inspection: LockInspection }> = [];

    try {
      for (let gen = 0; gen <= MAX_RECLAIM_GENERATIONS; gen++) {
        this.assertSafeConfigLocation();
        const verifiedBeforeLink = this.checkedDir(false);
        if (
          !verifiedBeforeLink ||
          !sameIdentity(verifiedBeforeLink, configStat) ||
          (verifiedBeforeLink.mode & 0o777n) !== 0o700n
        ) {
          throw new Error("Consent config directory changed while reclaiming lock");
        }
        const candidatePath = reclaimPathFor(gen);
        try {
          this.linkLockFile(staged.stagingPath, candidatePath);
          acquiredGen = gen;
          reclaimLock = {
            configStat,
            lockStat: staged.stagingStat,
            pid: staged.meta.pid,
            token: staged.meta.token,
            bootId: staged.meta.bootId,
            pidNs: staged.meta.pidNs,
            hostId: staged.meta.hostId,
            processStartTicks: staged.meta.processStartTicks,
            fd: staged.fd,
            ownershipLost: false,
          };
          break;
        } catch (error) {
          if ((error as NodeJS.ErrnoException).code !== "EEXIST") {
            const unsupported = isUnsupportedHardlinkError(error);
            if (unsupported) {
              throw new Error(`Consent store lock requires atomic hardlink support (${unsupported.code})`);
            }
            throw error;
          }
          // NEVER unlink a dead generation-g reclaim lock in place; leave it as a tombstone
          // and atomically compete via linkSync for generation g + 1.
          const reclaimCheck = inspectLockFile(candidatePath, this.corruptGraceMs, uid, localNs, this.incarnationReader);
          if (reclaimCheck.status === "missing") {
            const mainCheck = lstatSync(this.lockPath, { bigint: true, throwIfNoEntry: false });
            return !mainCheck;
          }
          if (reclaimCheck.status !== "stale" || !reclaimCheck.stat) {
            return false;
          }
          tombstones.push({ path: candidatePath, inspection: reclaimCheck });
        }
      }
    } finally {
      this.safeUnlinkTemp(configStat, staged.stagingPath, staged.stagingStat);
      if (!reclaimLock) {
        closeQuietly(staged.fd);
      }
    }

    if (!reclaimLock || acquiredGen < 0) {
      return false;
    }

    const reclaimPath = reclaimPathFor(acquiredGen);
    const nextGenPath = reclaimPathFor(acquiredGen + 1);
    let supersededByNextGen = false;
    let targetLockGone = false;

    try {
      this.assertSafeConfigLocation();
      const verifiedConfig = this.checkedDir(false);
      if (!verifiedConfig || !sameIdentity(verifiedConfig, configStat) || (verifiedConfig.mode & 0o777n) !== 0o700n) {
        throw new Error("Consent config directory changed while reclaiming lock");
      }
      try {
        this.verifyHeldLock(reclaimLock, uid, reclaimPath);
      } catch {
        return false;
      }
      if (lstatSync(nextGenPath, { bigint: true, throwIfNoEntry: false })) {
        supersededByNextGen = true;
        return false;
      }
      const recheck = inspectLockFile(this.lockPath, this.corruptGraceMs, uid, localNs, this.incarnationReader);
      if (recheck.status === "missing") {
        targetLockGone = true;
        return true;
      }
      if (recheck.status !== "stale" || !sameStaleLockIdentity(inspection, recheck)) {
        if (recheck.stat && !sameStaleLockIdentity(inspection, recheck)) {
          targetLockGone = true;
        }
        return false;
      }
      if (lstatSync(nextGenPath, { bigint: true, throwIfNoEntry: false })) {
        supersededByNextGen = true;
        return false;
      }
      try {
        this.verifyHeldLock(reclaimLock, uid, reclaimPath);
      } catch {
        return false;
      }
      try {
        unlinkSync(this.lockPath);
      } catch (unlinkError) {
        if (!missing(unlinkError)) throw unlinkError;
      }
      targetLockGone = true;
      return true;
    } finally {
      if (targetLockGone && !supersededByNextGen) {
        for (const tombstone of tombstones) {
          safeUnlinkVerifiedStaleTombstone(
            this.configDir,
            configStat,
            tombstone.path,
            tombstone.inspection,
            this.corruptGraceMs,
            uid,
            localNs,
            this.lookupGroupMembers,
            this.checkNoExtendedAcl,
            this.platform,
            this.checkDarwinAcl,
            this.incarnationReader,
          );
        }
      }
      if (supersededByNextGen) {
        closeQuietly(reclaimLock.fd);
        reclaimLock.fd = undefined;
      } else {
        this.releaseLock(reclaimLock, reclaimPath);
      }
    }
  }

  private acquireWriteLock(): AcquiredLock {
    const deadline = Date.now() + this.lockTimeoutMs;
    const uid = currentUid();
    let attempt = 0;
    let staged: ({ configStat: BigIntStats } & StagedLockFile) | undefined;

    try {
      while (true) {
        this.assertSafeConfigLocation();
        const configStat = this.checkedDir(true)!;
        if ((configStat.mode & 0o777n) !== 0o700n) {
          throw new Error("Consent config directory requires mode 0700");
        }

        if (!staged || !sameIdentity(staged.configStat, configStat)) {
          if (staged) {
            const oldStaged = staged;
            staged = undefined;
            this.safeUnlinkTemp(oldStaged.configStat, oldStaged.stagingPath, oldStaged.stagingStat);
            closeQuietly(oldStaged.fd);
          }
          const created = this.stagePopulatedLockFile(configStat, uid);
          staged = { configStat, ...created };
        }

        this.assertSafeConfigLocation();
        const verifiedBeforeLink = this.checkedDir(false);
        if (!verifiedBeforeLink || !sameIdentity(verifiedBeforeLink, configStat) || (verifiedBeforeLink.mode & 0o777n) !== 0o700n) {
          throw new Error("Consent config directory changed while acquiring lock");
        }

        try {
          this.linkLockFile(staged.stagingPath, this.lockPath);
        } catch (error) {
          if ((error as NodeJS.ErrnoException).code !== "EEXIST") {
            const unsupported = isUnsupportedHardlinkError(error);
            if (unsupported) {
              throw new Error(`Consent store lock requires atomic hardlink support (${unsupported.code})`);
            }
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

        const acquired: AcquiredLock = {
          configStat,
          lockStat: staged.stagingStat,
          pid: staged.meta.pid,
          token: staged.meta.token,
          bootId: staged.meta.bootId,
          pidNs: staged.meta.pidNs,
          hostId: staged.meta.hostId,
          processStartTicks: staged.meta.processStartTicks,
          fd: staged.fd,
          ownershipLost: false,
        };
        const stagingPath = staged.stagingPath;
        const stagingConfigStat = staged.configStat;
        const stagingStat = staged.stagingStat;
        staged = undefined;

        // Remove the staging link so only `.consents.lock` remains bound to the lock inode.
        this.safeUnlinkTemp(stagingConfigStat, stagingPath, stagingStat);

        try {
          this.assertSafeConfigLocation();
          const verifiedConfig = this.checkedDir(false);
          if (!verifiedConfig || !sameIdentity(verifiedConfig, configStat) || (verifiedConfig.mode & 0o777n) !== 0o700n) {
            throw new Error("Consent config directory changed while acquiring lock");
          }
          this.verifyHeldLock(acquired, uid);
        } catch (postLinkError) {
          this.releaseLock(acquired);
          if (postLinkError instanceof Error && /agent config|symlink|world-writable|group-writable|owned by|extended ACL|macOS ACL/i.test(postLinkError.message)) {
            throw postLinkError;
          }
          throw new Error("Consent config directory changed while acquiring lock");
        }

        return acquired;
      }
    } finally {
      if (staged) {
        this.safeUnlinkTemp(staged.configStat, staged.stagingPath, staged.stagingStat);
        closeQuietly(staged.fd);
      }
    }
  }

  private withWriteLock<T>(operation: (lock: AcquiredLock) => T): T {
    const lock = this.acquireWriteLock();
    try {
      return operation(lock);
    } finally {
      this.releaseLock(lock);
    }
  }

  grant(agent: "antigravity", rawDir: string): DirectoryConsent {
    if (agent !== "antigravity") {
      throw new Error(`Unsupported consent agent: ${String(agent)}`);
    }
    this.assertSafeConfigLocation();
    const { path, stat } = directoryIdentity(rawDir);
    return this.withWriteLock((lock) => {
      const { grants, discardedLegacyCount } = this.readStoreWithRecovery(lock.configStat);
      const matching = grants.filter((grant) => grant.agent === agent && grant.realpath === path);
      const existing = matching.find((grant) =>
        parseStatId(grant.dev) === stat.dev && parseStatId(grant.ino) === stat.ino,
      );
      if (existing && matching.length === 1 && discardedLegacyCount === 0) return existing;
      const remaining = grants.filter((entry) => !(entry.agent === agent && entry.realpath === path));
      if (existing) {
        this.persistUnlocked([...remaining, existing], lock);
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
      this.persistUnlocked([...remaining, grant], lock);
      return grant;
    });
  }

  revoke(id: string): DirectoryConsent | undefined {
    this.assertSafeConfigLocation();
    const existingDir = this.checkedDir(false);
    if (!existingDir) return undefined;
    return this.withWriteLock((lock) => {
      const { grants, legacyGrants } = this.readStoreWithRecovery(lock.configStat);
      const revoked = grants.find((grant) => grant.id === id);
      if (revoked) {
        this.persistUnlocked(grants.filter((grant) => grant.id !== id), lock);
        return revoked;
      }
      const revokedLegacy = legacyGrants.find((grant) => grant.id === id);
      if (revokedLegacy) {
        this.persistUnlocked(grants, lock);
        return revokedLegacy;
      }
      return undefined;
    });
  }

  checkConsentStatus(agent: "antigravity", dir: string): ConsentCheckStatus {
    if (agent !== "antigravity") return "invalid";
    let grants: DirectoryConsent[];
    try {
      this.assertSafeConfigLocation();
      grants = this.list();
    } catch {
      return "io_error";
    }
    try {
      const { path, stat } = directoryIdentity(dir);
      return grants.some((grant) =>
        grant.agent === agent &&
        grant.realpath === path &&
        parseStatId(grant.dev) === stat.dev &&
        parseStatId(grant.ino) === stat.ino,
      )
        ? "valid"
        : "invalid";
    } catch (error) {
      return isBenignConsentDirectoryError(error) ? "invalid" : "io_error";
    }
  }

  hasValidConsent(agent: "antigravity", dir: string): boolean {
    return this.checkConsentStatus(agent, dir) === "valid";
  }

  private persistUnlocked(grants: DirectoryConsent[], lock: AcquiredLock): void {
    const payload = Buffer.from(JSON.stringify(grants) + "\n", "utf8");
    if (payload.byteLength > MAX_CONSENT_STORE_BYTES) {
      throw new Error(`Consent store exceeds maximum size of ${MAX_CONSENT_STORE_BYTES} bytes`);
    }
    const uid = currentUid();
    this.assertSafeConfigLocation();
    const config = this.checkedDir(true)!;
    if (!sameIdentity(config, lock.configStat)) {
      throw new Error("Consent config directory changed before write");
    }
    if ((config.mode & 0o777n) !== 0o700n) {
      throw new Error("Consent config directory requires mode 0700");
    }
    this.verifyHeldLock(lock, uid);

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
        this.safeUnlinkTemp(config, temporaryFile, failedStat);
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

      // Revalidate protected-directory policy, ancestors, configDir, lock ownership, temp file, and destination right before publish.
      this.assertSafeConfigLocation();
      const current = this.checkedDir(false);
      if (!current || !sameIdentity(current, config) || (current.mode & 0o777n) !== 0o700n) {
        throw new Error("Consent config directory changed before write");
      }
      this.verifyHeldLock(lock, uid);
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
      if (this.platform === "darwin") {
        assertSafeDarwinAcl(temporaryFile, staged, false, this.checkDarwinAcl, "Consent temporary file", false);
      }
      const destination = lstatSync(this.filePath, { bigint: true, throwIfNoEntry: false });
      if (destination && (!destination.isFile() || (uid !== undefined && destination.uid !== uid))) {
        throw new Error("Consent store must be a regular file without a symlink");
      }
      if (destination && this.platform === "darwin") {
        assertSafeDarwinAcl(this.filePath, destination, false, this.checkDarwinAcl, "Consent store", false);
      }
      this.beforeCommit?.();
      renameSync(temporaryFile, this.filePath);
      published = true;
    } finally {
      if (!published) {
        this.safeUnlinkTemp(config, temporaryFile, tempStat);
      }
    }
  }
}
