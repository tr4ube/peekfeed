import { spawn, spawnSync, type execFileSync } from "node:child_process";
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
  readdirSync,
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
import {
  createWindowsUserSidResolver,
  createWindowsUserSidResolverAsync,
  enforceWindowsPrivateAcl,
  enforceWindowsPrivateAclAsync,
  verifyWindowsPrivateAcl,
  verifyWindowsPrivateAclAsync,
  verifyWindowsTrustedAncestor,
  verifyWindowsTrustedAncestorAsync,
  type WindowsExecFileAsync,
  type WindowsPrivateAclOptions,
  type WindowsTrustedAncestorOptions,
} from "./control-file.ts";

import {
  acquireLegacyHostMetadataLock,
  createLegacyHostMetadataLockContext,
  readBoundedFdUtf8,
  verifyLegacyPrivateDirectory,
  type LegacyHostMetadataLockOptions,
} from "./host-meta-lock.ts";

export type { ReclaimPhaseEvent } from "./host-meta-lock.ts";

export const DEFAULT_HOST_FILE = ".peekfeed/host.json";
export const HOST_META_LOCK_FILE = ".peekfeed/host.lock";

const DEFAULT_LOCK_TIMEOUT_MS = 5_000;
const DEFAULT_ABANDONED_INCOMPLETE_LOCK_MS = 30_000;
const MAX_LOCK_BACKOFF_MS = 50;
const MAX_IMMEDIATE_STALE_RECOVERIES = 8;
const MAX_HOST_META_BYTES = 64 * 1024;
const MAX_RECLAIM_DEPTH = 4;
const MAX_ANCESTOR_SYMLINK_HOPS = 8;
const HARD_LINK_UNSUPPORTED_CODES = new Set(["EXDEV", "EPERM", "ENOSYS", "EOPNOTSUPP", "ENOTSUP"]);
const SLEEP_BUFFER = new Int32Array(new SharedArrayBuffer(4));

export class HostMetadataCleanupError extends Error {
  constructor(message: string, options?: ErrorOptions) {
    super(message, options);
    this.name = "HostMetadataCleanupError";
  }
}

export interface HostMetadata {
  localUrl: string;
  hostToken: string;
  ingestUrl: string;
  t3IngestUrl: string;
  shareUrl: string;
  startedAt: number;
}

export interface PublishHostMetadataOptions extends LegacyHostMetadataLockOptions {
  lockTimeoutMs?: number;
  /**
   * Grace window (in ms) before reclaiming an empty, partial, or unparseable lockfile
   * (e.g. left behind if a writer crashed mid-create on a filesystem without hard-link support).
   * Defaults to 30000ms so active writers are never raced while abandoned locks cannot wedge starts forever.
   */
  abandonedIncompleteLockMs?: number;
  /** @deprecated Retained for option compatibility; use `abandonedIncompleteLockMs` for incomplete-lock recovery. */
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
  /** @internal Test hook invoked immediately after pre-link validation completes and before the final synchronous identity recheck and `linkSync`. */
  onBeforeLockLink?: (stagedLock: {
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
  /** @internal Test hook invoked after populating a private directory reclaim guard and before atomic rename publication. */
  onBeforeReclaimGuardPublish?: (guard: {
    reclaimLockPath: string;
    stageDir: string;
    ownerFile: string;
    dev: number;
    ino: number;
  }) => void;
  /** @internal Test hook invoked immediately after atomically publishing a directory reclaim guard and before live verification. */
  onAfterReclaimGuardPublish?: (guard: {
    reclaimLockPath: string;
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
  /** @internal Test hook to override live Linux process start-ticks lookup for PID-reuse checks. */
  readProcessStartTicks?: (pid: number) => string | undefined;
  /** @internal Test hook to override current timestamp (ms) for abandoned incomplete lock age checks. */
  now?: () => number;
  /** @internal Test hook to override platform checks (e.g. testing Linux pidNamespace fail-closed behavior). */
  platformOverride?: NodeJS.Platform;
  /** @internal Test hook to override POSIX uid identity for directory safety checks. */
  posixIdentityOverride?: { uid?: number };
  /** @internal Test hook to override extended ACL checks (e.g. Darwin ACL inspection). */
  checkDirectoryExtendedAcl?: (
    dirPath: string,
    context?: { isTargetDir: boolean },
  ) => ExtendedAclStatus;
  /** @internal Test hook to override extended ACL checks asynchronously in async publication/cleanup paths. */
  checkDirectoryExtendedAclAsync?: (
    dirPath: string,
    context?: { isTargetDir: boolean },
  ) => Promise<ExtendedAclStatus> | ExtendedAclStatus;
  /** @internal Test hook to override execFileSync used by Windows ACL helpers. */
  windowsExecFileSync?: typeof execFileSync;
  /** @internal Test hook to override async execFile used by Windows ACL helpers in async paths. */
  windowsExecFileAsync?: WindowsExecFileAsync;
  /** @internal Test hook to override Windows trusted-ancestor ACL checks. */
  verifyWindowsTrustedAncestor?: (
    ancestorPath: string,
    options: WindowsTrustedAncestorOptions,
  ) => void;
  /** @internal Test hook to override Windows trusted-ancestor ACL checks asynchronously in async paths. */
  verifyWindowsTrustedAncestorAsync?: (
    ancestorPath: string,
    options: WindowsTrustedAncestorOptions,
  ) => Promise<void> | void;
  /** @internal Test hook to override Windows private ACL enforcement (icacls + verify). */
  enforceWindowsPrivateAcl?: (
    targetPath: string,
    options: WindowsPrivateAclOptions,
  ) => void;
  /** @internal Test hook to override Windows private ACL enforcement asynchronously in async paths. */
  enforceWindowsPrivateAclAsync?: (
    targetPath: string,
    options: WindowsPrivateAclOptions,
  ) => Promise<void> | void;
  /** @internal Test hook to override Windows private ACL verification. */
  verifyWindowsPrivateAcl?: (
    targetPath: string,
    options: WindowsPrivateAclOptions,
  ) => void;
  /** @internal Test hook to override Windows private ACL verification asynchronously in async paths. */
  verifyWindowsPrivateAclAsync?: (
    targetPath: string,
    options: WindowsPrivateAclOptions,
  ) => Promise<void> | void;
  /** @internal Test hook to override `unlinkSync` when removing published `host.json`. */
  unlinkHostMetadataSync?: (hostMetaPath: string) => void;
  /** Optional AbortSignal to cancel host metadata publication cleanly before atomic rename. */
  signal?: AbortSignal;
  /** @internal Side-effect-free guard checked synchronously right before atomic rename in async publication. */
  assertCanPublishMetadata?: () => void;
  /**
   * Synchronous post-rename commit hook invoked in the exact same turn immediately after
   * `renameSync` publishes `host.json` (before any post-rename `await`, lock release, or
   * staging cleanup). Callers such as the launcher use this to switch in-memory active share
   * state atomically with the visible `host.json` token.
   */
  onPublished?: (publication: {
    directory: string;
    dev: number;
    ino: number;
    hostMetaPath: string;
    publishedDev: number;
    publishedIno: number;
    removeHostMetadata: () => Promise<void> | void;
  }) => void;
}

export type ExtendedAclStatus = "none" | "present" | "unknown";

type DirectoryValidationOptions = Pick<
  PublishHostMetadataOptions,
  | "posixIdentityOverride"
  | "checkDirectoryExtendedAcl"
  | "checkDirectoryExtendedAclAsync"
  | "platformOverride"
  | "windowsExecFileSync"
  | "windowsExecFileAsync"
  | "verifyWindowsTrustedAncestor"
  | "verifyWindowsTrustedAncestorAsync"
  | "enforceWindowsPrivateAcl"
  | "enforceWindowsPrivateAclAsync"
  | "verifyWindowsPrivateAcl"
  | "verifyWindowsPrivateAclAsync"
>;

type LockIdentityOptions = Pick<
  PublishHostMetadataOptions,
  | "getLockProcessIdentity"
  | "platformOverride"
  | "readProcessStartTicks"
  | "abandonedIncompleteLockMs"
  | "now"
>;

type LockCreationHooks = Pick<
  PublishHostMetadataOptions,
  | "onBeforeLockPublish"
  | "onBeforeLockLink"
  | "onAfterLockFileCreate"
  | "onBeforeLockVerify"
  | "onBeforeReclaimGuardPublish"
  | "onAfterReclaimGuardPublish"
  | "simulateLinkErrorCode"
  | "getLockProcessIdentity"
  | "platformOverride"
  | "readProcessStartTicks"
  | "abandonedIncompleteLockMs"
  | "now"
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

function resolveLockTimeoutMs(lockTimeoutMs: number | undefined): number {
  if (lockTimeoutMs === undefined) {
    return DEFAULT_LOCK_TIMEOUT_MS;
  }
  if (typeof lockTimeoutMs !== "number" || !Number.isFinite(lockTimeoutMs) || lockTimeoutMs < 0) {
    throw new RangeError(
      `Invalid lockTimeoutMs: expected a finite non-negative number (got ${String(lockTimeoutMs)})`,
    );
  }
  return lockTimeoutMs;
}

function resolveAbandonedIncompleteLockMs(abandonedIncompleteLockMs: number | undefined): number {
  if (abandonedIncompleteLockMs === undefined) {
    return DEFAULT_ABANDONED_INCOMPLETE_LOCK_MS;
  }
  if (
    typeof abandonedIncompleteLockMs !== "number" ||
    !Number.isFinite(abandonedIncompleteLockMs) ||
    abandonedIncompleteLockMs <= 0
  ) {
    throw new RangeError(
      `Invalid abandonedIncompleteLockMs: expected a finite positive number (got ${String(abandonedIncompleteLockMs)})`,
    );
  }
  return abandonedIncompleteLockMs;
}

function sleepSync(ms: number): void {
  if (!Number.isFinite(ms) || ms <= 0) {
    return;
  }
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

function createPublishAbortError(signal?: AbortSignal): Error {
  const reason = signal?.reason;
  if (reason instanceof Error) {
    return reason;
  }
  const err = new Error(
    typeof reason === "string" && reason.trim().length > 0
      ? reason
      : "Host metadata publication aborted",
  );
  err.name = "AbortError";
  return err;
}

function throwIfPublishAborted(signal?: AbortSignal): void {
  if (signal?.aborted) {
    throw createPublishAbortError(signal);
  }
}

function sleepAsync(ms: number, signal?: AbortSignal): Promise<void> {
  if (signal?.aborted) {
    return Promise.reject(createPublishAbortError(signal));
  }
  if (!Number.isFinite(ms) || ms <= 0) {
    return Promise.resolve();
  }
  const duration = Math.max(1, Math.trunc(ms));
  return new Promise((resolvePromise, rejectPromise) => {
    const onAbort = () => {
      clearTimeout(timer);
      rejectPromise(createPublishAbortError(signal));
    };
    const timer = setTimeout(() => {
      signal?.removeEventListener("abort", onAbort);
      resolvePromise();
    }, duration);
    signal?.addEventListener("abort", onAbort, { once: true });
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

/** @internal Exported for unit testing strict non-zero UUID parsing (boot IDs, macOS platform UUIDs). */
export function parseNonZeroUuid(rawText: string): string | undefined {
  const raw = rawText.trim();
  if (
    !/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(raw) ||
    /^0{8}-0{4}-0{4}-0{4}-0{12}$/.test(raw)
  ) {
    return undefined;
  }
  return raw.toLowerCase();
}

function readLinuxBootId(): string | undefined {
  if (process.platform !== "linux") {
    return undefined;
  }
  try {
    return parseNonZeroUuid(readFileSync("/proc/sys/kernel/random/boot_id", "utf8"));
  } catch {
    return undefined;
  }
}

function hashMachineId(rawMachineId: string): string {
  return createHash("sha256")
    .update(`peekfeed-host-meta-machine-id-v1:${rawMachineId}`)
    .digest("hex");
}

/** @internal Exported for unit testing strict 32-hex Linux machine-id validation and hashing. */
export function parseAndHashLinuxMachineId(rawText: string): string | undefined {
  const raw = rawText.trim();
  if (!/^[0-9a-f]{32}$/i.test(raw) || /^0{32}$/.test(raw)) {
    return undefined;
  }
  return hashMachineId(raw.toLowerCase());
}

function readLinuxMachineIdHash(): string | undefined {
  if (process.platform !== "linux") {
    return undefined;
  }
  for (const candidatePath of ["/etc/machine-id", "/var/lib/dbus/machine-id"]) {
    try {
      const content = readFileSync(candidatePath, "utf8");
      if (candidatePath === "/etc/machine-id" && content.trim().toLowerCase() === "uninitialized") {
        // systemd explicitly marks an uninitialized machine-id; fail closed instead of falling back.
        return undefined;
      }
      const hashed = parseAndHashLinuxMachineId(content);
      if (hashed !== undefined) {
        return hashed;
      }
    } catch {
      // Try next candidate path or fail closed with undefined.
    }
  }
  return undefined;
}

/** @internal Exported for unit testing macOS `ioreg` IOPlatformUUID parsing and hashing. */
export function parseAndHashDarwinPlatformUuid(ioregOutput: string): string | undefined {
  const match = /"IOPlatformUUID"\s*=\s*"([^"]+)"/.exec(ioregOutput);
  if (!match?.[1]) {
    return undefined;
  }
  const uuid = parseNonZeroUuid(match[1]);
  return uuid !== undefined ? hashMachineId(uuid) : undefined;
}

/** @internal Exported for unit testing Windows `reg.exe` MachineGuid parsing and hashing. */
export function parseAndHashWindowsMachineGuid(regOutput: string): string | undefined {
  for (const line of regOutput.split(/\r?\n/)) {
    const match = /^\s*MachineGuid\s+REG_SZ\s+(\S+)\s*$/i.exec(line);
    if (!match?.[1]) {
      continue;
    }
    const raw = match[1].trim();
    const unwrapped = raw.startsWith("{") && raw.endsWith("}") ? raw.slice(1, -1) : raw;
    const uuid = parseNonZeroUuid(unwrapped);
    return uuid !== undefined ? hashMachineId(uuid) : undefined;
  }
  return undefined;
}

const DARWIN_LS_TIMEOUT_MS = 2_000;
const DARWIN_LS_MAX_OUTPUT_BYTES = 512 * 1024;
const WINDOWS_MACHINE_GUID_ARGS_64 = [
  "query",
  "HKLM\\SOFTWARE\\Microsoft\\Cryptography",
  "/v",
  "MachineGuid",
  "/reg:64",
] as const;
const WINDOWS_MACHINE_GUID_ARGS_DEFAULT = [
  "query",
  "HKLM\\SOFTWARE\\Microsoft\\Cryptography",
  "/v",
  "MachineGuid",
] as const;
let cachedDarwinIdentity: { bootId?: string; machineId?: string } | undefined;
let cachedWindowsIdentity: { machineId?: string } | undefined;

function getWindowsRegExecutable(): string {
  const systemRoot = (process.env.SystemRoot ?? process.env.WINDIR)?.trim();
  if (
    systemRoot &&
    /^[a-zA-Z]:[\\/]/.test(systemRoot) &&
    !/(?:^|[\\/])\.\.(?:[\\/]|$)/.test(systemRoot)
  ) {
    return `${systemRoot.replace(/[\\/]+$/, "")}\\System32\\reg.exe`;
  }
  return "C:\\Windows\\System32\\reg.exe";
}

function runCommandStdoutAsync(
  command: string,
  args: readonly string[],
  options: { timeoutMs: number; maxOutputBytes?: number; requireEmptyStderr?: boolean },
): Promise<{ ok: boolean; stdout: string }> {
  const maxOutputBytes = options.maxOutputBytes ?? DARWIN_LS_MAX_OUTPUT_BYTES;
  return new Promise((resolvePromise) => {
    let settled = false;
    let stdoutBytes = 0;
    let stderrBytes = 0;
    const stdoutChunks: Buffer[] = [];
    const stderrChunks: Buffer[] = [];
    let child: ReturnType<typeof spawn>;

    const finish = (ok: boolean, stdout = "") => {
      if (settled) {
        return;
      }
      settled = true;
      clearTimeout(timer);
      resolvePromise({ ok, stdout });
    };

    try {
      child = spawn(command, [...args], {
        stdio: ["ignore", "pipe", "pipe"],
        windowsHide: true,
      });
    } catch {
      resolvePromise({ ok: false, stdout: "" });
      return;
    }

    const timer = setTimeout(() => {
      try {
        child.kill("SIGKILL");
      } catch {
        // Ignore kill errors if process already exited.
      }
      finish(false);
    }, options.timeoutMs);
    timer.unref?.();

    child.stdout?.on("data", (chunk: Buffer | string) => {
      const buf = typeof chunk === "string" ? Buffer.from(chunk, "utf8") : chunk;
      stdoutBytes += buf.length;
      if (stdoutBytes > maxOutputBytes) {
        try {
          child.kill("SIGKILL");
        } catch {
          // Ignore kill errors.
        }
        finish(false);
        return;
      }
      stdoutChunks.push(buf);
    });

    child.stderr?.on("data", (chunk: Buffer | string) => {
      const buf = typeof chunk === "string" ? Buffer.from(chunk, "utf8") : chunk;
      stderrBytes += buf.length;
      if (stderrBytes > maxOutputBytes) {
        try {
          child.kill("SIGKILL");
        } catch {
          // Ignore kill errors.
        }
        finish(false);
        return;
      }
      stderrChunks.push(buf);
    });

    child.once("error", () => {
      finish(false);
    });

    child.once("close", (code, signal) => {
      if (code !== 0 || signal !== null) {
        finish(false);
        return;
      }
      if (options.requireEmptyStderr) {
        const stderr = Buffer.concat(stderrChunks).toString("utf8");
        if (stderr.trim().length > 0) {
          finish(false);
          return;
        }
      }
      finish(true, Buffer.concat(stdoutChunks).toString("utf8"));
    });
  });
}

function readDarwinHostIdentity(): { bootId?: string; machineId?: string } {
  if (process.platform !== "darwin") {
    return {};
  }
  if (cachedDarwinIdentity !== undefined) {
    return cachedDarwinIdentity;
  }
  let bootId: string | undefined;
  try {
    const res = spawnSync("/usr/sbin/sysctl", ["-n", "kern.bootsessionuuid"], {
      encoding: "utf8",
      timeout: 1500,
      stdio: ["ignore", "pipe", "pipe"],
    });
    if (!res.error && res.status === 0 && typeof res.stdout === "string") {
      bootId = parseNonZeroUuid(res.stdout);
    }
  } catch {
    // Fail closed with undefined bootId.
  }

  let machineId: string | undefined;
  try {
    const res = spawnSync("/usr/sbin/ioreg", ["-rd1", "-c", "IOPlatformExpertDevice"], {
      encoding: "utf8",
      timeout: 1500,
      stdio: ["ignore", "pipe", "pipe"],
    });
    if (!res.error && res.status === 0 && typeof res.stdout === "string") {
      machineId = parseAndHashDarwinPlatformUuid(res.stdout);
    }
  } catch {
    // Fail closed with undefined machineId.
  }

  cachedDarwinIdentity = { bootId, machineId };
  return cachedDarwinIdentity;
}

async function readDarwinHostIdentityAsync(): Promise<{ bootId?: string; machineId?: string }> {
  if (process.platform !== "darwin") {
    return {};
  }
  if (cachedDarwinIdentity !== undefined) {
    return cachedDarwinIdentity;
  }
  const [bootRes, platformRes] = await Promise.all([
    runCommandStdoutAsync("/usr/sbin/sysctl", ["-n", "kern.bootsessionuuid"], { timeoutMs: 1500 }),
    runCommandStdoutAsync("/usr/sbin/ioreg", ["-rd1", "-c", "IOPlatformExpertDevice"], {
      timeoutMs: 1500,
    }),
  ]);
  const bootId = bootRes.ok ? parseNonZeroUuid(bootRes.stdout) : undefined;
  const machineId = platformRes.ok ? parseAndHashDarwinPlatformUuid(platformRes.stdout) : undefined;
  cachedDarwinIdentity = { bootId, machineId };
  return cachedDarwinIdentity;
}

function readWindowsHostIdentity(): { machineId?: string } {
  if (process.platform !== "win32") {
    return {};
  }
  if (cachedWindowsIdentity !== undefined) {
    return cachedWindowsIdentity;
  }
  const regExe = getWindowsRegExecutable();
  let machineId: string | undefined;
  for (const args of [WINDOWS_MACHINE_GUID_ARGS_64, WINDOWS_MACHINE_GUID_ARGS_DEFAULT]) {
    try {
      const res = spawnSync(regExe, [...args], {
        encoding: "utf8",
        timeout: 1500,
        windowsHide: true,
        stdio: ["ignore", "pipe", "pipe"],
      });
      if (!res.error && res.status === 0 && typeof res.stdout === "string") {
        machineId = parseAndHashWindowsMachineGuid(res.stdout);
        if (machineId !== undefined) {
          break;
        }
      }
    } catch {
      // Try fallback args or fail closed with undefined machineId.
    }
  }
  cachedWindowsIdentity = { machineId };
  return cachedWindowsIdentity;
}

async function readWindowsHostIdentityAsync(): Promise<{ machineId?: string }> {
  if (process.platform !== "win32") {
    return {};
  }
  if (cachedWindowsIdentity !== undefined) {
    return cachedWindowsIdentity;
  }
  const regExe = getWindowsRegExecutable();
  let machineId: string | undefined;
  for (const args of [WINDOWS_MACHINE_GUID_ARGS_64, WINDOWS_MACHINE_GUID_ARGS_DEFAULT]) {
    const res = await runCommandStdoutAsync(regExe, args, { timeoutMs: 1500 });
    if (res.ok) {
      machineId = parseAndHashWindowsMachineGuid(res.stdout);
      if (machineId !== undefined) {
        break;
      }
    }
  }
  cachedWindowsIdentity = { machineId };
  return cachedWindowsIdentity;
}

/** @internal Exported for synthetic lock-identity fixtures in tests. */
export function getCurrentLockProcessIdentity(): LockProcessIdentity {
  const identity: LockProcessIdentity = {
    pid: process.pid,
    hostname: osHostname(),
  };
  if (process.platform === "linux") {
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
  } else if (process.platform === "darwin") {
    const darwin = readDarwinHostIdentity();
    if (darwin.machineId !== undefined) {
      identity.machineId = darwin.machineId;
    }
    if (darwin.bootId !== undefined) {
      identity.bootId = darwin.bootId;
    }
  } else if (process.platform === "win32") {
    const windows = readWindowsHostIdentity();
    if (windows.machineId !== undefined) {
      identity.machineId = windows.machineId;
    }
  }
  return identity;
}

async function getCurrentLockProcessIdentityAsync(): Promise<LockProcessIdentity> {
  if (process.platform === "darwin") {
    const identity: LockProcessIdentity = {
      pid: process.pid,
      hostname: osHostname(),
    };
    const darwin = await readDarwinHostIdentityAsync();
    if (darwin.machineId !== undefined) {
      identity.machineId = darwin.machineId;
    }
    if (darwin.bootId !== undefined) {
      identity.bootId = darwin.bootId;
    }
    return identity;
  }
  if (process.platform === "win32") {
    const identity: LockProcessIdentity = {
      pid: process.pid,
      hostname: osHostname(),
    };
    const windows = await readWindowsHostIdentityAsync();
    if (windows.machineId !== undefined) {
      identity.machineId = windows.machineId;
    }
    return identity;
  }
  return getCurrentLockProcessIdentity();
}

function getEffectiveLockProcessIdentity(options?: LockIdentityOptions): LockProcessIdentity {
  return options?.getLockProcessIdentity
    ? options.getLockProcessIdentity()
    : getCurrentLockProcessIdentity();
}

async function getEffectiveLockProcessIdentityAsync(
  options?: LockIdentityOptions,
): Promise<LockProcessIdentity> {
  return options?.getLockProcessIdentity
    ? options.getLockProcessIdentity()
    : await getCurrentLockProcessIdentityAsync();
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
  let normalizedBootId: string | undefined;
  if (bootId.value !== undefined) {
    normalizedBootId = parseNonZeroUuid(bootId.value);
    if (normalizedBootId === undefined || normalizedBootId !== bootId.value.toLowerCase()) {
      return null;
    }
  }
  return {
    pid,
    token,
    createdAt,
    hostname,
    machineId: machineId.value,
    pidNamespace: pidNamespace.value,
    bootId: normalizedBootId,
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
  const expectedBootId =
    identity.bootId !== undefined ? parseNonZeroUuid(identity.bootId) : undefined;
  if (identity.bootId !== undefined && expectedBootId === undefined) {
    return false;
  }
  return (
    parsed.pid === identity.pid &&
    tokensMatch(parsed.token, expectedToken) &&
    parsed.hostname === identity.hostname &&
    parsed.machineId === identity.machineId &&
    parsed.pidNamespace === identity.pidNamespace &&
    parsed.bootId === expectedBootId &&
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
  readProcessStartTicks?: (pid: number) => string | undefined,
): boolean {
  // Cannot prove owner death on a different host.
  if (!current.hostname || lock.hostname !== current.hostname) {
    return false;
  }

  // If either side records a persistent machineId, both must record the exact same machineId.
  if (lock.machineId !== current.machineId) {
    return false;
  }

  const hasMatchingMachineId =
    typeof lock.machineId === "string" &&
    lock.machineId.length > 0 &&
    lock.machineId === current.machineId;

  const lockBootId = lock.bootId !== undefined ? parseNonZeroUuid(lock.bootId) : undefined;
  const currentBootId =
    current.bootId !== undefined ? parseNonZeroUuid(current.bootId) : undefined;
  // Never treat a malformed bootId as evidence of a reboot; fail closed.
  if (
    (lock.bootId !== undefined && lockBootId === undefined) ||
    (current.bootId !== undefined && currentBootId === undefined)
  ) {
    return false;
  }

  // If both record a valid non-zero UUID boot ID and they differ, that proves a reboot ONLY when
  // both sides also share a non-empty persistent machineId (so two distinct machines with the same
  // hostname sharing a mounted workspace never treat each other's live lock as stale).
  // If only one has a boot ID, fail closed.
  if (lockBootId !== undefined && currentBootId !== undefined) {
    if (lockBootId !== currentBootId) {
      return hasMatchingMachineId;
    }
  } else if (lockBootId !== undefined || currentBootId !== undefined) {
    return false;
  }

  const hasMatchingBootId =
    typeof lockBootId === "string" &&
    lockBootId.length > 0 &&
    lockBootId === currentBootId;

  // Never permit local PID reclamation on a hostname-only match (e.g., two Macs or two hosts
  // with the same hostname sharing a workspace when machineId and bootId are both absent).
  // Require at least one strong non-hostname host or boot identifier match first.
  if (!hasMatchingMachineId && !hasMatchingBootId) {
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

  // Host, strong host/boot identity, and PID namespace match: check PID liveness and PID reuse.
  const pidState = probePidLiveness(lock.pid);
  if (pidState === "dead") {
    return true;
  }
  if (pidState === "alive" && platform === "linux") {
    const liveStartTicks = readProcessStartTicks
      ? readProcessStartTicks(lock.pid)
      : readLinuxProcessStartTicks(lock.pid);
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

function writeAllSync(fd: number, payload: Buffer, context: string, write = writeSync): void {
  let offset = 0;
  while (offset < payload.length) {
    const written = write(fd, payload, offset, payload.length - offset);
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

interface WindowsAclHelpers {
  verifyTrustedAncestor: (ancestorPath: string, options: WindowsTrustedAncestorOptions) => void;
  enforcePrivateAcl: (targetPath: string, options: WindowsPrivateAclOptions) => void;
  verifyPrivateAcl: (targetPath: string, options: WindowsPrivateAclOptions) => void;
}

interface AsyncWindowsAclHelpers {
  verifyTrustedAncestor: (
    ancestorPath: string,
    options: WindowsTrustedAncestorOptions,
  ) => Promise<void>;
  enforcePrivateAcl: (targetPath: string, options: WindowsPrivateAclOptions) => Promise<void>;
  verifyPrivateAcl: (targetPath: string, options: WindowsPrivateAclOptions) => Promise<void>;
}

function createWindowsAclHelpers(options?: DirectoryValidationOptions): WindowsAclHelpers {
  const getWinUserSid = createWindowsUserSidResolver(options?.windowsExecFileSync);
  return {
    verifyTrustedAncestor:
      options?.verifyWindowsTrustedAncestor ??
      ((ancestorPath, aclOpts) =>
        verifyWindowsTrustedAncestor(
          ancestorPath,
          aclOpts,
          options?.windowsExecFileSync,
          getWinUserSid(),
        )),
    enforcePrivateAcl:
      options?.enforceWindowsPrivateAcl ??
      ((targetPath, aclOpts) =>
        enforceWindowsPrivateAcl(
          targetPath,
          aclOpts,
          options?.windowsExecFileSync,
          getWinUserSid(),
        )),
    verifyPrivateAcl:
      options?.verifyWindowsPrivateAcl ??
      ((targetPath, aclOpts) =>
        verifyWindowsPrivateAcl(
          targetPath,
          aclOpts,
          options?.windowsExecFileSync,
          getWinUserSid(),
        )),
  };
}

function createWindowsAclHelpersAsync(
  options?: DirectoryValidationOptions,
): AsyncWindowsAclHelpers {
  const getWinUserSidAsync = createWindowsUserSidResolverAsync(options?.windowsExecFileAsync);
  const getWinUserSidSync = options?.windowsExecFileSync
    ? createWindowsUserSidResolver(options.windowsExecFileSync)
    : undefined;
  return {
    verifyTrustedAncestor: async (ancestorPath, aclOpts) => {
      if (options?.verifyWindowsTrustedAncestorAsync) {
        await options.verifyWindowsTrustedAncestorAsync(ancestorPath, aclOpts);
        return;
      }
      if (options?.verifyWindowsTrustedAncestor) {
        options.verifyWindowsTrustedAncestor(ancestorPath, aclOpts);
        return;
      }
      if (options?.windowsExecFileAsync) {
        await verifyWindowsTrustedAncestorAsync(
          ancestorPath,
          aclOpts,
          options.windowsExecFileAsync,
          await getWinUserSidAsync(),
        );
        return;
      }
      if (options?.windowsExecFileSync) {
        verifyWindowsTrustedAncestor(
          ancestorPath,
          aclOpts,
          options.windowsExecFileSync,
          getWinUserSidSync!(),
        );
        return;
      }
      await verifyWindowsTrustedAncestorAsync(
        ancestorPath,
        aclOpts,
        undefined,
        await getWinUserSidAsync(),
      );
    },
    enforcePrivateAcl: async (targetPath, aclOpts) => {
      if (options?.enforceWindowsPrivateAclAsync) {
        await options.enforceWindowsPrivateAclAsync(targetPath, aclOpts);
        return;
      }
      if (options?.enforceWindowsPrivateAcl) {
        options.enforceWindowsPrivateAcl(targetPath, aclOpts);
        return;
      }
      if (options?.windowsExecFileAsync) {
        await enforceWindowsPrivateAclAsync(
          targetPath,
          aclOpts,
          options.windowsExecFileAsync,
          await getWinUserSidAsync(),
        );
        return;
      }
      if (options?.windowsExecFileSync) {
        enforceWindowsPrivateAcl(
          targetPath,
          aclOpts,
          options.windowsExecFileSync,
          getWinUserSidSync!(),
        );
        return;
      }
      await enforceWindowsPrivateAclAsync(
        targetPath,
        aclOpts,
        undefined,
        await getWinUserSidAsync(),
      );
    },
    verifyPrivateAcl: async (targetPath, aclOpts) => {
      if (options?.verifyWindowsPrivateAclAsync) {
        await options.verifyWindowsPrivateAclAsync(targetPath, aclOpts);
        return;
      }
      if (options?.verifyWindowsPrivateAcl) {
        options.verifyWindowsPrivateAcl(targetPath, aclOpts);
        return;
      }
      if (options?.windowsExecFileAsync) {
        await verifyWindowsPrivateAclAsync(
          targetPath,
          aclOpts,
          options.windowsExecFileAsync,
          await getWinUserSidAsync(),
        );
        return;
      }
      if (options?.windowsExecFileSync) {
        verifyWindowsPrivateAcl(
          targetPath,
          aclOpts,
          options.windowsExecFileSync,
          getWinUserSidSync!(),
        );
        return;
      }
      await verifyWindowsPrivateAclAsync(
        targetPath,
        aclOpts,
        undefined,
        await getWinUserSidAsync(),
      );
    },
  };
}

interface DirectoryIdentity extends ValidatedPathIdentity {
  ancestors: readonly ValidatedPathIdentity[];
  validationOptions?: DirectoryValidationOptions;
  windowsAcl?: WindowsAclHelpers;
  windowsAclAsync?: AsyncWindowsAclHelpers;
}

function getCurrentUid(options?: DirectoryValidationOptions): number | undefined {
  const platform = options?.platformOverride ?? process.platform;
  if (platform === "win32") {
    return undefined;
  }
  if (options?.posixIdentityOverride?.uid !== undefined) {
    return options.posixIdentityOverride.uid;
  }
  return typeof process.getuid === "function" ? process.getuid() : undefined;
}

const DARWIN_ACL_BENIGN_READ_ONLY_PERMS = new Set([
  "list",
  "search",
  "read",
  "execute",
  "readattr",
  "readextattr",
  "readsecurity",
  "file_inherit",
  "directory_inherit",
  "limit_inherit",
  "only_inherit",
]);

/**
 * Parses macOS `/bin/ls -ldeq -- <dirPath>` stdout to detect extended ACL grants that could allow
 * another principal to create, delete, replace, or modify entries (or read private metadata on
 * `.peekfeed` itself).
 *
 * - Returns `"none"` when no extended ACL is present (plain mode or `@` extended-attribute-only
 *   mode with no ACE lines), or when every ACE is a `deny` entry (such as macOS's default
 *   `group:everyone deny delete` on user home directories) or (for ancestor directories only) a
 *   strictly read-only `allow` entry containing only known benign read/traverse permissions.
 * - Returns `"present"` when any `allow` ACE grants write/delete/modify/security/ownership/unknown
 *   permissions (on any directory), or when any `allow` ACE exists on the private `.peekfeed`
 *   target directory itself (`isTargetDir: true`).
 * - Returns `"unknown"` on empty, truncated (`+` without ACE lines), non-directory, or malformed
 *   output (fail closed).
 *
 * @internal Exported for unit testing macOS extended ACL detection.
 */
export function parseDarwinLsExtendedAclStatus(
  output: string,
  options?: { isTargetDir?: boolean },
): ExtendedAclStatus {
  const lines = output
    .split(/\r?\n/)
    .map((line) => line.trimEnd())
    .filter((line) => line.trim().length > 0);
  if (lines.length === 0) {
    return "unknown";
  }

  const headerMatch =
    /^d[r-][w-][xsStT-][r-][w-][xsStT-][r-][w-][xsStT-]([+@])?\s+\d+\s+/.exec(lines[0]!);
  if (!headerMatch) {
    return "unknown";
  }
  const extFlag = headerMatch[1];
  const aceLines = lines.slice(1);

  if (aceLines.length === 0) {
    // `+` promises ACL entries; zero ACE lines indicates truncated or unexpected output.
    return extFlag === "+" ? "unknown" : "none";
  }
  if (extFlag !== "+" && extFlag !== "@") {
    // Unexpected extra lines when neither ACL (`+`) nor xattr (`@`, which masks `+` in BSD ls) is set.
    return "unknown";
  }

  let hasUnsafeGrant = false;
  for (const aceLine of aceLines) {
    const match = /^\s*\d+:\s+(.+?)\s+(?:inherited\s+)?(allow|deny)\s+([a-z0-9_,]+)\s*$/.exec(
      aceLine,
    );
    if (!match) {
      return "unknown";
    }
    const action = match[2]!;
    const perms = match[3]!.split(",");
    if (perms.length === 0 || perms.some((perm) => perm.length === 0)) {
      return "unknown";
    }
    if (action === "deny") {
      continue;
    }
    if (options?.isTargetDir) {
      // `.peekfeed` is strictly 0700 private to the current user; reject any `allow` ACE.
      hasUnsafeGrant = true;
      continue;
    }
    for (const perm of perms) {
      if (!DARWIN_ACL_BENIGN_READ_ONLY_PERMS.has(perm)) {
        hasUnsafeGrant = true;
        break;
      }
    }
  }

  return hasUnsafeGrant ? "present" : "none";
}

interface VerifiedAclStatEntry {
  dev: number;
  ino: number;
  uid: number;
  gid: number;
  mode: number;
  ctimeMs: number;
  isTargetDir: boolean;
}

class DirectoryAclCheckPass {
  private readonly verified = new Map<string, VerifiedAclStatEntry>();

  hasVerified(dirPath: string, st: Stats, isTargetDir: boolean): boolean {
    const prev = this.verified.get(dirPath);
    if (!prev) {
      return false;
    }
    return (
      prev.isTargetDir === isTargetDir &&
      prev.dev === st.dev &&
      prev.ino === st.ino &&
      prev.uid === st.uid &&
      prev.gid === st.gid &&
      prev.mode === (st.mode & 0o7777) &&
      prev.ctimeMs === st.ctimeMs
    );
  }

  markVerified(dirPath: string, st: Stats, isTargetDir: boolean): void {
    this.verified.set(dirPath, {
      dev: st.dev,
      ino: st.ino,
      uid: st.uid,
      gid: st.gid,
      mode: st.mode & 0o7777,
      ctimeMs: st.ctimeMs,
      isTargetDir,
    });
  }

  invalidate(): void {
    this.verified.clear();
  }
}

function verifyPostAclCheckStat(dirPath: string, expectedStat: Stats): boolean {
  let postStat: Stats;
  try {
    postStat = lstatSync(dirPath);
  } catch {
    return false;
  }
  return !(
    postStat.isSymbolicLink() ||
    !postStat.isDirectory() ||
    postStat.dev !== expectedStat.dev ||
    postStat.ino !== expectedStat.ino ||
    postStat.uid !== expectedStat.uid ||
    (postStat.mode & 0o7777) !== (expectedStat.mode & 0o7777)
  );
}

function detectDarwinDirectoryExtendedAcl(
  dirPath: string,
  expectedStat: Stats,
  isTargetDir: boolean,
): ExtendedAclStatus {
  let result;
  try {
    result = spawnSync("/bin/ls", ["-ldeq", "--", dirPath], {
      encoding: "utf8",
      timeout: DARWIN_LS_TIMEOUT_MS,
      stdio: ["ignore", "pipe", "pipe"],
    });
  } catch {
    return "unknown";
  }
  if (
    result.error ||
    result.status !== 0 ||
    typeof result.stdout !== "string" ||
    (typeof result.stderr === "string" && result.stderr.trim().length > 0)
  ) {
    return "unknown";
  }
  if (!verifyPostAclCheckStat(dirPath, expectedStat)) {
    return "unknown";
  }
  return parseDarwinLsExtendedAclStatus(result.stdout, { isTargetDir });
}

async function detectDarwinDirectoryExtendedAclAsync(
  dirPath: string,
  expectedStat: Stats,
  isTargetDir: boolean,
): Promise<ExtendedAclStatus> {
  const result = await runCommandStdoutAsync("/bin/ls", ["-ldeq", "--", dirPath], {
    timeoutMs: DARWIN_LS_TIMEOUT_MS,
    maxOutputBytes: DARWIN_LS_MAX_OUTPUT_BYTES,
    requireEmptyStderr: true,
  });
  if (!result.ok) {
    return "unknown";
  }
  if (!verifyPostAclCheckStat(dirPath, expectedStat)) {
    return "unknown";
  }
  return parseDarwinLsExtendedAclStatus(result.stdout, { isTargetDir });
}

type SyncExtendedAclChecker = (
  dirPath: string,
  expectedStat: Stats,
  isTargetDir: boolean,
) => ExtendedAclStatus;

type AsyncExtendedAclChecker = (
  dirPath: string,
  expectedStat: Stats,
  isTargetDir: boolean,
) => Promise<ExtendedAclStatus>;

function createDirectoryExtendedAclChecker(
  options?: DirectoryValidationOptions,
): SyncExtendedAclChecker {
  return (dirPath, expectedStat, isTargetDir) => {
    if (options?.checkDirectoryExtendedAcl) {
      try {
        return options.checkDirectoryExtendedAcl(dirPath, { isTargetDir });
      } catch {
        return "unknown";
      }
    }
    return detectDarwinDirectoryExtendedAcl(dirPath, expectedStat, isTargetDir);
  };
}

function createDirectoryExtendedAclCheckerAsync(
  options?: DirectoryValidationOptions,
): AsyncExtendedAclChecker {
  return async (dirPath, expectedStat, isTargetDir) => {
    if (options?.checkDirectoryExtendedAclAsync) {
      try {
        return await options.checkDirectoryExtendedAclAsync(dirPath, { isTargetDir });
      } catch {
        return "unknown";
      }
    }
    if (options?.checkDirectoryExtendedAcl) {
      try {
        return options.checkDirectoryExtendedAcl(dirPath, { isTargetDir });
      } catch {
        return "unknown";
      }
    }
    return await detectDarwinDirectoryExtendedAclAsync(dirPath, expectedStat, isTargetDir);
  };
}

/**
 * Strips inherited special bits (such as Linux setgid `02700` inherited from a `02755` parent)
 * from a directory that THIS caller just created via `mkdirSync(..., { mode: 0o700 })`.
 *
 * Opens the directory with `O_NOFOLLOW | O_DIRECTORY | O_NONBLOCK`, verifies that the opened
 * descriptor still matches `(dev, ino)` and is owned by `currentUid`, applies `fchmodSync(fd, 0o700)`
 * directly on the descriptor (never path-based `chmod`), and re-verifies both `fstat` and `lstat`
 * while the descriptor stays open.
 *
 * @internal Exported for shared use when creating private `.peekfeed` directories.
 */
export function normalizeNewlyCreatedPrivateDirectory(
  dirPath: string,
  initialStat: Stats,
  currentUid: number,
): Stats {
  if (initialStat.isSymbolicLink() || !initialStat.isDirectory()) {
    throw new Error(`Refusing to normalize non-directory or symlink: ${dirPath}`);
  }
  if (initialStat.uid !== currentUid) {
    throw new Error(
      `Refusing to normalize directory not owned by current user (uid ${currentUid}): ${dirPath}`,
    );
  }

  let fd: number | undefined;
  try {
    fd = openSync(
      dirPath,
      constants.O_RDONLY |
        (constants.O_DIRECTORY ?? 0) |
        (constants.O_NONBLOCK ?? 0) |
        (constants.O_NOFOLLOW ?? 0),
    );
    const fdStat = fstatSync(fd);
    if (
      !fdStat.isDirectory() ||
      fdStat.dev !== initialStat.dev ||
      fdStat.ino !== initialStat.ino ||
      fdStat.uid !== currentUid
    ) {
      throw new Error(
        `Refusing to normalize directory whose identity changed before fchmod: ${dirPath}`,
      );
    }

    fchmodSync(fd, 0o700);

    const postFdStat = fstatSync(fd);
    if (
      !postFdStat.isDirectory() ||
      postFdStat.dev !== initialStat.dev ||
      postFdStat.ino !== initialStat.ino ||
      postFdStat.uid !== currentUid ||
      (postFdStat.mode & 0o7777) !== 0o700
    ) {
      throw new Error(
        `Failed to normalize newly created directory to strict 0700 permissions (got 0${(postFdStat.mode & 0o7777).toString(8)}): ${dirPath}`,
      );
    }

    // Re-verify path identity while fd remains open so the inode cannot have been recycled.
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
        `Refusing newly created directory whose identity or mode changed after fchmod: ${dirPath}`,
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

function assertSafeDirectoryPosixStat(
  dirPath: string,
  st: Stats,
  currentUid: number | undefined,
  isTargetDir: boolean,
): boolean {
  if (st.isSymbolicLink() || !st.isDirectory()) {
    throw new Error(`Refusing to write host metadata into non-directory or symlink: ${dirPath}`);
  }
  if (currentUid === undefined) {
    return false;
  }

  const isOwnedByCurrentUser = st.uid === currentUid;
  const isOwnedByRoot = st.uid === 0;
  if (isTargetDir) {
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
  const isRootStickyAncestor = !isTargetDir && isOwnedByRoot && hasStickyBit;

  if (isWorldWritable && !isRootStickyAncestor) {
    throw new Error(`Refusing to use world-writable host metadata path: ${dirPath}`);
  }

  // Strictly reject group-writable components on POSIX (fail closed rather than relying on
  // /etc/passwd & /etc/group membership, since running processes can retain removed supplementary
  // GIDs). Only root-owned sticky shared roots like /tmp are exempt from the POSIX write-bit check.
  if (isGroupWritable && !isRootStickyAncestor) {
    throw new Error(`Refusing to use group-writable host metadata path: ${dirPath}`);
  }

  // Enforce strict 0700 permissions on `.peekfeed` itself (OpenSSH StrictModes-style).
  if (isTargetDir && mode !== 0o700) {
    throw new Error(
      `Refusing to use host metadata directory without strict 0700 permissions (got 0${mode.toString(8)}): ${dirPath}`,
    );
  }

  return true;
}

function assertSafeWindowsDirectoryStat(
  dirPath: string,
  st: Stats,
  ctx: {
    isTargetDir: boolean;
    winAcl: WindowsAclHelpers;
    aclPass?: DirectoryAclCheckPass;
  },
): void {
  if (ctx.aclPass?.hasVerified(dirPath, st, ctx.isTargetDir)) {
    return;
  }
  const isFilesystemRoot = dirname(dirPath) === dirPath;
  const isDriveRoot =
    isFilesystemRoot &&
    (/^[A-Za-z]:[\\/]?$/.test(dirPath) || (process.platform !== "win32" && dirPath === "/"));
  if (isFilesystemRoot && (ctx.isTargetDir || !isDriveRoot)) {
    throw new Error(`Refusing untrusted Windows root host metadata path: ${dirPath}`);
  }
  if (ctx.isTargetDir) {
    ctx.winAcl.verifyPrivateAcl(dirPath, { isDirectory: true });
  } else {
    ctx.winAcl.verifyTrustedAncestor(
      dirPath,
      isDriveRoot ? { isTargetDir: false, isDriveRoot: true } : { isTargetDir: false },
    );
  }
  if (!verifyPostAclCheckStat(dirPath, st)) {
    throw new Error(
      `Refusing host metadata directory whose identity changed during Windows ACL verification: ${dirPath}`,
    );
  }
  ctx.aclPass?.markVerified(dirPath, st, ctx.isTargetDir);
}

function assertSafeDirectoryStat(
  dirPath: string,
  st: Stats,
  currentUid: number | undefined,
  ctx: {
    isTargetDir: boolean;
    platform: NodeJS.Platform;
    checkExtendedAcl: SyncExtendedAclChecker;
    winAcl?: WindowsAclHelpers;
    aclPass?: DirectoryAclCheckPass;
  },
): void {
  const checkedPosix = assertSafeDirectoryPosixStat(dirPath, st, currentUid, ctx.isTargetDir);
  if (ctx.platform === "win32") {
    assertSafeWindowsDirectoryStat(dirPath, st, {
      isTargetDir: ctx.isTargetDir,
      winAcl: ctx.winAcl ?? createWindowsAclHelpers(),
      aclPass: ctx.aclPass,
    });
    return;
  }
  if (!checkedPosix) {
    return;
  }

  // On macOS (darwin), extended ACLs can grant write/delete/modify/security/ownership permissions
  // even when the POSIX write bits are cleared (0755/0700) or on root-owned sticky ancestors like
  // `/tmp` (sticky bit does not neutralize ACL grants such as `writesecurity` or `takeownership`).
  if (ctx.platform === "darwin" && !ctx.aclPass?.hasVerified(dirPath, st, ctx.isTargetDir)) {
    const aclStatus = ctx.checkExtendedAcl(dirPath, st, ctx.isTargetDir);
    if (aclStatus !== "none") {
      throw new Error(
        aclStatus === "present"
          ? `Refusing to use host metadata path with unsafe extended ACL: ${dirPath}`
          : `Refusing to use host metadata path without verified absence of unsafe extended ACL: ${dirPath}`,
      );
    }
    ctx.aclPass?.markVerified(dirPath, st, ctx.isTargetDir);
  }
}

async function assertSafeWindowsDirectoryStatAsync(
  dirPath: string,
  st: Stats,
  ctx: {
    isTargetDir: boolean;
    winAcl: AsyncWindowsAclHelpers;
    aclPass?: DirectoryAclCheckPass;
  },
): Promise<void> {
  if (ctx.aclPass?.hasVerified(dirPath, st, ctx.isTargetDir)) {
    return;
  }
  const isFilesystemRoot = dirname(dirPath) === dirPath;
  const isDriveRoot =
    isFilesystemRoot &&
    (/^[A-Za-z]:[\\/]?$/.test(dirPath) || (process.platform !== "win32" && dirPath === "/"));
  if (isFilesystemRoot && (ctx.isTargetDir || !isDriveRoot)) {
    throw new Error(`Refusing untrusted Windows root host metadata path: ${dirPath}`);
  }
  if (ctx.isTargetDir) {
    await ctx.winAcl.verifyPrivateAcl(dirPath, { isDirectory: true });
  } else {
    await ctx.winAcl.verifyTrustedAncestor(
      dirPath,
      isDriveRoot ? { isTargetDir: false, isDriveRoot: true } : { isTargetDir: false },
    );
  }
  if (!verifyPostAclCheckStat(dirPath, st)) {
    throw new Error(
      `Refusing host metadata directory whose identity changed during Windows ACL verification: ${dirPath}`,
    );
  }
  ctx.aclPass?.markVerified(dirPath, st, ctx.isTargetDir);
}

async function assertSafeDirectoryStatAsync(
  dirPath: string,
  st: Stats,
  currentUid: number | undefined,
  ctx: {
    isTargetDir: boolean;
    platform: NodeJS.Platform;
    checkExtendedAcl: AsyncExtendedAclChecker;
    winAcl?: AsyncWindowsAclHelpers;
    aclPass?: DirectoryAclCheckPass;
  },
): Promise<void> {
  const checkedPosix = assertSafeDirectoryPosixStat(dirPath, st, currentUid, ctx.isTargetDir);
  if (ctx.platform === "win32") {
    await assertSafeWindowsDirectoryStatAsync(dirPath, st, {
      isTargetDir: ctx.isTargetDir,
      winAcl: ctx.winAcl ?? createWindowsAclHelpersAsync(),
      aclPass: ctx.aclPass,
    });
    return;
  }
  if (!checkedPosix) {
    return;
  }

  if (ctx.platform === "darwin" && !ctx.aclPass?.hasVerified(dirPath, st, ctx.isTargetDir)) {
    const aclStatus = await ctx.checkExtendedAcl(dirPath, st, ctx.isTargetDir);
    if (aclStatus !== "none") {
      throw new Error(
        aclStatus === "present"
          ? `Refusing to use host metadata path with unsafe extended ACL: ${dirPath}`
          : `Refusing to use host metadata path without verified absence of unsafe extended ACL: ${dirPath}`,
      );
    }
    if (!verifyPostAclCheckStat(dirPath, st)) {
      throw new Error(
        `Refusing to use host metadata path without verified absence of unsafe extended ACL: ${dirPath}`,
      );
    }
    ctx.aclPass?.markVerified(dirPath, st, ctx.isTargetDir);
  }
}

function ensureValidatedHostDirectory(
  targetDirectory: string,
  validationOptions?: DirectoryValidationOptions,
  aclPass?: DirectoryAclCheckPass,
): DirectoryIdentity {
  const currentUid = getCurrentUid(validationOptions);
  const platform = validationOptions?.platformOverride ?? process.platform;
  const checkExtendedAcl = createDirectoryExtendedAclChecker(validationOptions);
  const windowsAcl = platform === "win32" ? createWindowsAclHelpers(validationOptions) : undefined;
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
        let createdByUs = false;
        try {
          mkdirSync(entryPath, { mode: 0o700 });
          createdByUs = true;
        } catch (err) {
          if ((err as NodeJS.ErrnoException)?.code !== "EEXIST") {
            throw err;
          }
        }
        st = lstatSync(entryPath);
        if (createdByUs && currentUid !== undefined && (st.mode & 0o7777) !== 0o700) {
          st = normalizeNewlyCreatedPrivateDirectory(entryPath, st, currentUid);
        }
        if (createdByUs && isTargetDir && platform === "win32") {
          if (st.isSymbolicLink() || !st.isDirectory()) {
            throw new Error(
              `Refusing to write host metadata into non-directory or symlink: ${entryPath}`,
            );
          }
          windowsAcl!.enforcePrivateAcl(entryPath, { isDirectory: true });
          const postAclStat = lstatSync(entryPath);
          if (
            postAclStat.isSymbolicLink() ||
            !postAclStat.isDirectory() ||
            postAclStat.dev !== st.dev ||
            postAclStat.ino !== st.ino
          ) {
            throw new Error(
              `Refusing newly created host metadata directory whose identity changed during Windows ACL enforcement: ${entryPath}`,
            );
          }
          st = postAclStat;
        }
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

      assertSafeDirectoryStat(entryPath, st, currentUid, {
        isTargetDir,
        platform,
        checkExtendedAcl,
        winAcl: windowsAcl,
        aclPass,
      });
      parentStat = st;

      if (isTargetDir) {
        return {
          path: entryPath,
          dev: st.dev,
          ino: st.ino,
          ancestors,
          validationOptions,
          windowsAcl,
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

async function ensureValidatedHostDirectoryAsync(
  targetDirectory: string,
  validationOptions?: DirectoryValidationOptions,
  aclPass?: DirectoryAclCheckPass,
  signal?: AbortSignal,
): Promise<DirectoryIdentity> {
  const currentUid = getCurrentUid(validationOptions);
  const platform = validationOptions?.platformOverride ?? process.platform;
  const checkExtendedAcl = createDirectoryExtendedAclCheckerAsync(validationOptions);
  const windowsAcl = platform === "win32" ? createWindowsAclHelpersAsync(validationOptions) : undefined;
  let currentTarget = resolve(targetDirectory);

  for (let hop = 0; hop <= MAX_ANCESTOR_SYMLINK_HOPS; hop += 1) {
    const chain = splitPathHierarchy(currentTarget);
    const ancestors: ValidatedPathIdentity[] = [];
    let parentStat: Stats | undefined;
    let restarted = false;

    for (let i = 0; i < chain.length; i += 1) {
      throwIfPublishAborted(signal);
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
        let createdByUs = false;
        try {
          mkdirSync(entryPath, { mode: 0o700 });
          createdByUs = true;
        } catch (err) {
          if ((err as NodeJS.ErrnoException)?.code !== "EEXIST") {
            throw err;
          }
        }
        st = lstatSync(entryPath);
        if (createdByUs && currentUid !== undefined && (st.mode & 0o7777) !== 0o700) {
          st = normalizeNewlyCreatedPrivateDirectory(entryPath, st, currentUid);
        }
        if (createdByUs && isTargetDir && platform === "win32") {
          if (st.isSymbolicLink() || !st.isDirectory()) {
            throw new Error(
              `Refusing to write host metadata into non-directory or symlink: ${entryPath}`,
            );
          }
          await windowsAcl!.enforcePrivateAcl(entryPath, { isDirectory: true });
          const postAclStat = lstatSync(entryPath);
          if (
            postAclStat.isSymbolicLink() ||
            !postAclStat.isDirectory() ||
            postAclStat.dev !== st.dev ||
            postAclStat.ino !== st.ino
          ) {
            throw new Error(
              `Refusing newly created host metadata directory whose identity changed during Windows ACL enforcement: ${entryPath}`,
            );
          }
          st = postAclStat;
          throwIfPublishAborted(signal);
        }
      } else if (st.isSymbolicLink()) {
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

      await assertSafeDirectoryStatAsync(entryPath, st, currentUid, {
        isTargetDir,
        platform,
        checkExtendedAcl,
        winAcl: windowsAcl,
        aclPass,
      });
      throwIfPublishAborted(signal);
      parentStat = st;

      if (isTargetDir) {
        return {
          path: entryPath,
          dev: st.dev,
          ino: st.ino,
          ancestors,
          validationOptions,
          windowsAclAsync: windowsAcl,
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

function assertValidatedDirectoryStatOnly(validatedDir: DirectoryIdentity): void {
  const currentUid = getCurrentUid(validatedDir.validationOptions);

  for (const ancestor of validatedDir.ancestors) {
    let st: Stats;
    try {
      st = lstatSync(ancestor.path);
    } catch (err) {
      throw new Error(
        `Refusing host metadata operation: validated ancestor unavailable (${(err as NodeJS.ErrnoException)?.code ?? "error"}): ${ancestor.path}`,
      );
    }
    assertSafeDirectoryPosixStat(ancestor.path, st, currentUid, false);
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
  assertSafeDirectoryPosixStat(validatedDir.path, dirStat, currentUid, true);
  if (dirStat.dev !== validatedDir.dev || dirStat.ino !== validatedDir.ino) {
    throw new Error(
      `Refusing host metadata operation: validated directory was replaced: ${validatedDir.path}`,
    );
  }
}

function assertValidatedDirectory(
  validatedDir: DirectoryIdentity,
  aclPass?: DirectoryAclCheckPass,
): void {
  const currentUid = getCurrentUid(validatedDir.validationOptions);
  const platform = validatedDir.validationOptions?.platformOverride ?? process.platform;
  const checkExtendedAcl = createDirectoryExtendedAclChecker(validatedDir.validationOptions);
  const windowsAcl =
    platform === "win32"
      ? (validatedDir.windowsAcl ?? createWindowsAclHelpers(validatedDir.validationOptions))
      : undefined;

  for (const ancestor of validatedDir.ancestors) {
    let st: Stats;
    try {
      st = lstatSync(ancestor.path);
    } catch (err) {
      throw new Error(
        `Refusing host metadata operation: validated ancestor unavailable (${(err as NodeJS.ErrnoException)?.code ?? "error"}): ${ancestor.path}`,
      );
    }
    assertSafeDirectoryStat(ancestor.path, st, currentUid, {
      isTargetDir: false,
      platform,
      checkExtendedAcl,
      winAcl: windowsAcl,
      aclPass,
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
  assertSafeDirectoryStat(validatedDir.path, dirStat, currentUid, {
    isTargetDir: true,
    platform,
    checkExtendedAcl,
    winAcl: windowsAcl,
    aclPass,
  });
  if (dirStat.dev !== validatedDir.dev || dirStat.ino !== validatedDir.ino) {
    throw new Error(
      `Refusing host metadata operation: validated directory was replaced: ${validatedDir.path}`,
    );
  }
}

async function assertValidatedDirectoryAsync(
  validatedDir: DirectoryIdentity,
  aclPass?: DirectoryAclCheckPass,
): Promise<void> {
  const currentUid = getCurrentUid(validatedDir.validationOptions);
  const platform = validatedDir.validationOptions?.platformOverride ?? process.platform;
  const checkExtendedAcl = createDirectoryExtendedAclCheckerAsync(validatedDir.validationOptions);
  const windowsAcl =
    platform === "win32"
      ? (validatedDir.windowsAclAsync ??
        createWindowsAclHelpersAsync(validatedDir.validationOptions))
      : undefined;

  for (const ancestor of validatedDir.ancestors) {
    let st: Stats;
    try {
      st = lstatSync(ancestor.path);
    } catch (err) {
      throw new Error(
        `Refusing host metadata operation: validated ancestor unavailable (${(err as NodeJS.ErrnoException)?.code ?? "error"}): ${ancestor.path}`,
      );
    }
    await assertSafeDirectoryStatAsync(ancestor.path, st, currentUid, {
      isTargetDir: false,
      platform,
      checkExtendedAcl,
      winAcl: windowsAcl,
      aclPass,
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
  await assertSafeDirectoryStatAsync(validatedDir.path, dirStat, currentUid, {
    isTargetDir: true,
    platform,
    checkExtendedAcl,
    winAcl: windowsAcl,
    aclPass,
  });
  if (dirStat.dev !== validatedDir.dev || dirStat.ino !== validatedDir.ino) {
    throw new Error(
      `Refusing host metadata operation: validated directory was replaced: ${validatedDir.path}`,
    );
  }
}

function isValidatedDirectoryUnchanged(
  validatedDir: DirectoryIdentity,
  aclPass?: DirectoryAclCheckPass,
): boolean {
  try {
    assertValidatedDirectory(validatedDir, aclPass);
    return true;
  } catch {
    return false;
  }
}

async function isValidatedDirectoryUnchangedAsync(
  validatedDir: DirectoryIdentity,
  aclPass?: DirectoryAclCheckPass,
): Promise<boolean> {
  try {
    await assertValidatedDirectoryAsync(validatedDir, aclPass);
    return true;
  } catch {
    return false;
  }
}

function assertStagingDirectoryMatches(
  stageDir: string,
  expected: { dev: number; ino: number },
  validationOptions?: DirectoryValidationOptions,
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
  const currentUid = getCurrentUid(validationOptions);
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
  validationOptions?: DirectoryValidationOptions,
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
  const currentUid = getCurrentUid(validationOptions);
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
  aclPass?: DirectoryAclCheckPass,
): void {
  if (!stageDir || !stageDirIdentity) {
    return;
  }
  try {
    if (!isValidatedDirectoryUnchanged(validatedDir, aclPass)) {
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
          isValidatedDirectoryUnchanged(validatedDir, aclPass)
        ) {
          const recheckStageDir = lstatSync(stageDir);
          if (
            !recheckStageDir.isSymbolicLink() &&
            recheckStageDir.isDirectory() &&
            recheckStageDir.dev === stageDirIdentity.dev &&
            recheckStageDir.ino === stageDirIdentity.ino
          ) {
            const recheckStageFile = lstatSync(stageFile);
            if (
              !recheckStageFile.isSymbolicLink() &&
              recheckStageFile.isFile() &&
              recheckStageFile.dev === stageFileIdentity.dev &&
              recheckStageFile.ino === stageFileIdentity.ino
            ) {
              unlinkSync(stageFile);
            }
          }
        }
      } catch {
        // Ignore ENOENT or race errors; rmdirSync below only removes an empty verified directory.
      }
    }

    if (!isValidatedDirectoryUnchanged(validatedDir, aclPass)) {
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

async function cleanupStagingDirectoryAsync(
  validatedDir: DirectoryIdentity,
  stageDir: string | undefined,
  stageDirIdentity: { dev: number; ino: number } | undefined,
  stageFile: string | undefined,
  stageFileIdentity: { dev: number; ino: number } | undefined,
  renamedToHostMeta: boolean,
  aclPass?: DirectoryAclCheckPass,
): Promise<void> {
  if (!stageDir || !stageDirIdentity) {
    return;
  }
  try {
    if (!(await isValidatedDirectoryUnchangedAsync(validatedDir, aclPass))) {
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
          (await isValidatedDirectoryUnchangedAsync(validatedDir, aclPass))
        ) {
          assertValidatedDirectoryStatOnly(validatedDir);
          const recheckStageDir = lstatSync(stageDir);
          if (
            !recheckStageDir.isSymbolicLink() &&
            recheckStageDir.isDirectory() &&
            recheckStageDir.dev === stageDirIdentity.dev &&
            recheckStageDir.ino === stageDirIdentity.ino
          ) {
            const recheckStageFile = lstatSync(stageFile);
            if (
              !recheckStageFile.isSymbolicLink() &&
              recheckStageFile.isFile() &&
              recheckStageFile.dev === stageFileIdentity.dev &&
              recheckStageFile.ino === stageFileIdentity.ino
            ) {
              unlinkSync(stageFile);
            }
          }
        }
      } catch {
        // Ignore ENOENT or race errors; rmdirSync below only removes an empty verified directory.
      }
    }

    if (!(await isValidatedDirectoryUnchangedAsync(validatedDir, aclPass))) {
      return;
    }
    assertValidatedDirectoryStatOnly(validatedDir);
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
  aclPass?: DirectoryAclCheckPass,
): void {
  let releaseFd: number | undefined;
  try {
    if (!isValidatedDirectoryUnchanged(validatedDir, aclPass)) {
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
    if (!isValidatedDirectoryUnchanged(validatedDir, aclPass)) {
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

async function releaseOwnedLockFileAsync(
  validatedDir: DirectoryIdentity,
  lockPath: string,
  lockDev: number,
  lockIno: number,
  lockToken: string,
  identity: LockProcessIdentity,
  aclPass?: DirectoryAclCheckPass,
): Promise<void> {
  let releaseFd: number | undefined;
  try {
    if (!(await isValidatedDirectoryUnchangedAsync(validatedDir, aclPass))) {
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
    if (!(await isValidatedDirectoryUnchangedAsync(validatedDir, aclPass))) {
      return;
    }
    assertValidatedDirectoryStatOnly(validatedDir);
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
  isDirectoryLock?: boolean;
  isEmptyDirectoryLock?: boolean;
  ownerFileIdentity?: {
    dev: number;
    ino: number;
  };
  abandonedIncomplete?: {
    size: number;
    mtimeMs: number;
  };
}

interface OwnedLockHandle {
  dev: number;
  ino: number;
  token: string;
  release: () => void;
}

interface OwnedLockHandleAsync {
  dev: number;
  ino: number;
  token: string;
  release: () => Promise<void>;
}

const DIRECTORY_LOCK_OWNER_FILE = "owner";

function inspectLockFile(
  validatedDir: DirectoryIdentity,
  lockPath: string,
  expectedStat?: { dev: number; ino: number },
  identityOptions?: LockIdentityOptions,
  aclPass?: DirectoryAclCheckPass,
  allowDirectoryLock = false,
): InspectedLockFile | null {
  assertValidatedDirectory(validatedDir, aclPass);
  let pathStat;
  try {
    pathStat = lstatSync(lockPath);
  } catch (err) {
    if ((err as NodeJS.ErrnoException)?.code === "ENOENT") {
      return null;
    }
    throw err;
  }
  if (pathStat.isSymbolicLink()) {
    throw new Error(`Refusing to use non-regular host metadata lockfile: ${lockPath}`);
  }
  const isDirLock = allowDirectoryLock && pathStat.isDirectory();
  if (!isDirLock && !pathStat.isFile()) {
    throw new Error(`Refusing to use non-regular host metadata lockfile: ${lockPath}`);
  }
  if (expectedStat && (pathStat.dev !== expectedStat.dev || pathStat.ino !== expectedStat.ino)) {
    return null;
  }

  if (isDirLock) {
    const currentUid = getCurrentUid(validatedDir.validationOptions);
    if (currentUid !== undefined && pathStat.uid !== currentUid) {
      throw new Error(`Refusing to use non-regular host metadata lockfile: ${lockPath}`);
    }
    const ownerPath = resolve(lockPath, DIRECTORY_LOCK_OWNER_FILE);
    let fd: number | undefined;
    try {
      try {
        fd = openSync(
          ownerPath,
          constants.O_RDONLY | constants.O_NONBLOCK | (constants.O_NOFOLLOW ?? 0),
        );
      } catch (err) {
        const code = (err as NodeJS.ErrnoException)?.code;
        if (code === "ELOOP" || code === "EISDIR") {
          throw new Error(`Refusing to use non-regular host metadata lockfile: ${lockPath}`);
        }
        if (code === "ENOENT") {
          // A directory lock is only published non-empty via atomic renameSync(stageDir, lockPath),
          // so an empty directory can only be a mid-release remnant whose owner file was unlinked.
          let entries: string[];
          try {
            entries = readdirSync(lockPath);
          } catch (readErr) {
            if ((readErr as NodeJS.ErrnoException)?.code === "ENOENT") {
              return null;
            }
            throw readErr;
          }
          const recheckDir = lstatSync(lockPath);
          if (
            recheckDir.isSymbolicLink() ||
            !recheckDir.isDirectory() ||
            recheckDir.dev !== pathStat.dev ||
            recheckDir.ino !== pathStat.ino
          ) {
            return null;
          }
          if (entries.length === 0) {
            return {
              dev: pathStat.dev,
              ino: pathStat.ino,
              pid: undefined,
              token: undefined,
              isStale: true,
              isDirectoryLock: true,
              isEmptyDirectoryLock: true,
            };
          }
          return {
            dev: pathStat.dev,
            ino: pathStat.ino,
            pid: undefined,
            token: undefined,
            isStale: false,
            isDirectoryLock: true,
          };
        }
        throw err;
      }

      const fdStat = fstatSync(fd);
      if (!fdStat.isFile() || (currentUid !== undefined && fdStat.uid !== currentUid)) {
        throw new Error(`Refusing to use non-regular host metadata lockfile: ${lockPath}`);
      }
      assertValidatedDirectory(validatedDir, aclPass);
      const dirRecheck = lstatSync(lockPath);
      if (
        dirRecheck.isSymbolicLink() ||
        !dirRecheck.isDirectory() ||
        dirRecheck.dev !== pathStat.dev ||
        dirRecheck.ino !== pathStat.ino
      ) {
        return null;
      }
      const parsed = parseCompleteLockPayload(readLockPayloadSync(fd));
      const isStale =
        parsed !== null
          ? isLockOwnerProvenDead(
              parsed,
              getEffectiveLockProcessIdentity(identityOptions),
              identityOptions?.platformOverride,
              identityOptions?.readProcessStartTicks,
            )
          : false;
      return {
        dev: pathStat.dev,
        ino: pathStat.ino,
        pid: parsed?.pid,
        token: parsed?.token,
        isStale,
        isDirectoryLock: true,
        ownerFileIdentity: { dev: fdStat.dev, ino: fdStat.ino },
      };
    } catch (err) {
      if ((err as NodeJS.ErrnoException)?.code === "ENOENT") {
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
    assertValidatedDirectory(validatedDir, aclPass);
    // Complete lockfiles are stale ONLY when their recorded owner is proven dead.
    // Empty, partial, or unparseable lockfiles (e.g. from a crash mid-direct-create on
    // filesystems without hard-link support) stay protected while younger than the grace
    // window so active writers are never raced, and become safely reclaimable once abandoned
    // past `abandonedIncompleteLockMs`.
    const parsed = parseCompleteLockPayload(readLockPayloadSync(fd));
    let isStale = false;
    let abandonedIncomplete: { size: number; mtimeMs: number } | undefined;
    if (parsed !== null) {
      isStale = isLockOwnerProvenDead(
        parsed,
        getEffectiveLockProcessIdentity(identityOptions),
        identityOptions?.platformOverride,
        identityOptions?.readProcessStartTicks,
      );
    } else {
      const currentUid = getCurrentUid(validatedDir.validationOptions);
      const graceMs = resolveAbandonedIncompleteLockMs(identityOptions?.abandonedIncompleteLockMs);
      const nowMs = identityOptions?.now ? identityOptions.now() : Date.now();
      if (
        (currentUid === undefined || fdStat.uid === currentUid) &&
        Number.isFinite(fdStat.mtimeMs) &&
        nowMs - fdStat.mtimeMs >= graceMs
      ) {
        isStale = true;
        abandonedIncomplete = { size: fdStat.size, mtimeMs: fdStat.mtimeMs };
      }
    }
    return {
      dev: fdStat.dev,
      ino: fdStat.ino,
      pid: parsed?.pid,
      token: parsed?.token,
      isStale,
      abandonedIncomplete,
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

async function inspectLockFileAsync(
  validatedDir: DirectoryIdentity,
  lockPath: string,
  expectedStat?: { dev: number; ino: number },
  identityOptions?: LockIdentityOptions,
  aclPass?: DirectoryAclCheckPass,
  allowDirectoryLock = false,
): Promise<InspectedLockFile | null> {
  await assertValidatedDirectoryAsync(validatedDir, aclPass);
  let pathStat;
  try {
    pathStat = lstatSync(lockPath);
  } catch (err) {
    if ((err as NodeJS.ErrnoException)?.code === "ENOENT") {
      return null;
    }
    throw err;
  }
  if (pathStat.isSymbolicLink()) {
    throw new Error(`Refusing to use non-regular host metadata lockfile: ${lockPath}`);
  }
  const isDirLock = allowDirectoryLock && pathStat.isDirectory();
  if (!isDirLock && !pathStat.isFile()) {
    throw new Error(`Refusing to use non-regular host metadata lockfile: ${lockPath}`);
  }
  if (expectedStat && (pathStat.dev !== expectedStat.dev || pathStat.ino !== expectedStat.ino)) {
    return null;
  }

  if (isDirLock) {
    const currentUid = getCurrentUid(validatedDir.validationOptions);
    if (currentUid !== undefined && pathStat.uid !== currentUid) {
      throw new Error(`Refusing to use non-regular host metadata lockfile: ${lockPath}`);
    }
    const ownerPath = resolve(lockPath, DIRECTORY_LOCK_OWNER_FILE);
    let fd: number | undefined;
    try {
      try {
        fd = openSync(
          ownerPath,
          constants.O_RDONLY | constants.O_NONBLOCK | (constants.O_NOFOLLOW ?? 0),
        );
      } catch (err) {
        const code = (err as NodeJS.ErrnoException)?.code;
        if (code === "ELOOP" || code === "EISDIR") {
          throw new Error(`Refusing to use non-regular host metadata lockfile: ${lockPath}`);
        }
        if (code === "ENOENT") {
          let entries: string[];
          try {
            entries = readdirSync(lockPath);
          } catch (readErr) {
            if ((readErr as NodeJS.ErrnoException)?.code === "ENOENT") {
              return null;
            }
            throw readErr;
          }
          const recheckDir = lstatSync(lockPath);
          if (
            recheckDir.isSymbolicLink() ||
            !recheckDir.isDirectory() ||
            recheckDir.dev !== pathStat.dev ||
            recheckDir.ino !== pathStat.ino
          ) {
            return null;
          }
          if (entries.length === 0) {
            return {
              dev: pathStat.dev,
              ino: pathStat.ino,
              pid: undefined,
              token: undefined,
              isStale: true,
              isDirectoryLock: true,
              isEmptyDirectoryLock: true,
            };
          }
          return {
            dev: pathStat.dev,
            ino: pathStat.ino,
            pid: undefined,
            token: undefined,
            isStale: false,
            isDirectoryLock: true,
          };
        }
        throw err;
      }

      const fdStat = fstatSync(fd);
      if (!fdStat.isFile() || (currentUid !== undefined && fdStat.uid !== currentUid)) {
        throw new Error(`Refusing to use non-regular host metadata lockfile: ${lockPath}`);
      }
      await assertValidatedDirectoryAsync(validatedDir, aclPass);
      const dirRecheck = lstatSync(lockPath);
      if (
        dirRecheck.isSymbolicLink() ||
        !dirRecheck.isDirectory() ||
        dirRecheck.dev !== pathStat.dev ||
        dirRecheck.ino !== pathStat.ino
      ) {
        return null;
      }
      const parsed = parseCompleteLockPayload(readLockPayloadSync(fd));
      let isStale = false;
      if (parsed !== null) {
        const currentIdentity = await getEffectiveLockProcessIdentityAsync(identityOptions);
        isStale = isLockOwnerProvenDead(
          parsed,
          currentIdentity,
          identityOptions?.platformOverride,
          identityOptions?.readProcessStartTicks,
        );
      }
      return {
        dev: pathStat.dev,
        ino: pathStat.ino,
        pid: parsed?.pid,
        token: parsed?.token,
        isStale,
        isDirectoryLock: true,
        ownerFileIdentity: { dev: fdStat.dev, ino: fdStat.ino },
      };
    } catch (err) {
      if ((err as NodeJS.ErrnoException)?.code === "ENOENT") {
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
    await assertValidatedDirectoryAsync(validatedDir, aclPass);
    const parsed = parseCompleteLockPayload(readLockPayloadSync(fd));
    let isStale = false;
    let abandonedIncomplete: { size: number; mtimeMs: number } | undefined;
    if (parsed !== null) {
      const currentIdentity = await getEffectiveLockProcessIdentityAsync(identityOptions);
      isStale = isLockOwnerProvenDead(
        parsed,
        currentIdentity,
        identityOptions?.platformOverride,
        identityOptions?.readProcessStartTicks,
      );
    } else {
      const currentUid = getCurrentUid(validatedDir.validationOptions);
      const graceMs = resolveAbandonedIncompleteLockMs(identityOptions?.abandonedIncompleteLockMs);
      const nowMs = identityOptions?.now ? identityOptions.now() : Date.now();
      if (
        (currentUid === undefined || fdStat.uid === currentUid) &&
        Number.isFinite(fdStat.mtimeMs) &&
        nowMs - fdStat.mtimeMs >= graceMs
      ) {
        isStale = true;
        abandonedIncomplete = { size: fdStat.size, mtimeMs: fdStat.mtimeMs };
      }
    }
    return {
      dev: fdStat.dev,
      ino: fdStat.ino,
      pid: parsed?.pid,
      token: parsed?.token,
      isStale,
      abandonedIncomplete,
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
  aclPass?: DirectoryAclCheckPass,
): void {
  try {
    if (!isValidatedDirectoryUnchanged(validatedDir, aclPass)) {
      return;
    }
    const st = lstatSync(filePath);
    if (st.isSymbolicLink() || !st.isFile()) {
      return;
    }
    if (expectedStat && (st.dev !== expectedStat.dev || st.ino !== expectedStat.ino)) {
      return;
    }
    const expectedDev = expectedStat?.dev ?? st.dev;
    const expectedIno = expectedStat?.ino ?? st.ino;
    if (!isValidatedDirectoryUnchanged(validatedDir, aclPass)) {
      return;
    }
    assertValidatedDirectoryStatOnly(validatedDir);
    const recheck = lstatSync(filePath);
    if (
      recheck.isSymbolicLink() ||
      !recheck.isFile() ||
      recheck.dev !== expectedDev ||
      recheck.ino !== expectedIno
    ) {
      return;
    }
    unlinkSync(filePath);
  } catch {
    // Ignore cleanup errors (e.g. ENOENT if already removed).
  }
}

async function unlinkRegularFileIfMatchingAsync(
  validatedDir: DirectoryIdentity,
  filePath: string,
  expectedStat?: { dev: number; ino: number },
  aclPass?: DirectoryAclCheckPass,
): Promise<void> {
  try {
    if (!(await isValidatedDirectoryUnchangedAsync(validatedDir, aclPass))) {
      return;
    }
    const st = lstatSync(filePath);
    if (st.isSymbolicLink() || !st.isFile()) {
      return;
    }
    if (expectedStat && (st.dev !== expectedStat.dev || st.ino !== expectedStat.ino)) {
      return;
    }
    const expectedDev = expectedStat?.dev ?? st.dev;
    const expectedIno = expectedStat?.ino ?? st.ino;
    if (!(await isValidatedDirectoryUnchangedAsync(validatedDir, aclPass))) {
      return;
    }
    assertValidatedDirectoryStatOnly(validatedDir);
    const recheck = lstatSync(filePath);
    if (
      recheck.isSymbolicLink() ||
      !recheck.isFile() ||
      recheck.dev !== expectedDev ||
      recheck.ino !== expectedIno
    ) {
      return;
    }
    unlinkSync(filePath);
  } catch {
    // Ignore cleanup errors (e.g. ENOENT if already removed).
  }
}

function verifyOwnedLockPathMatchesInodeStatOnly(
  lockPath: string,
  expectedDev: number,
  expectedIno: number,
): boolean {
  let pathStat: Stats;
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
  if (pathStat.dev !== expectedDev || pathStat.ino !== expectedIno) {
    return false;
  }
  const currentUid = getCurrentUid();
  if (currentUid !== undefined && pathStat.uid !== currentUid) {
    throw new Error(`Refusing to use non-regular host metadata lockfile: ${lockPath}`);
  }
  return true;
}

function verifyOwnedLockPathMatchesInode(
  validatedDir: DirectoryIdentity,
  lockPath: string,
  expectedDev: number,
  expectedIno: number,
  aclPass?: DirectoryAclCheckPass,
): boolean {
  assertValidatedDirectory(validatedDir, aclPass);
  return verifyOwnedLockPathMatchesInodeStatOnly(lockPath, expectedDev, expectedIno);
}

async function verifyOwnedLockPathMatchesInodeAsync(
  validatedDir: DirectoryIdentity,
  lockPath: string,
  expectedDev: number,
  expectedIno: number,
  aclPass?: DirectoryAclCheckPass,
): Promise<boolean> {
  await assertValidatedDirectoryAsync(validatedDir, aclPass);
  return verifyOwnedLockPathMatchesInodeStatOnly(lockPath, expectedDev, expectedIno);
}

function verifyOwnedLockFileLive(
  validatedDir: DirectoryIdentity,
  lockPath: string,
  expectedDev: number,
  expectedIno: number,
  expectedToken: string,
  identity: LockProcessIdentity,
  aclPass?: DirectoryAclCheckPass,
): boolean {
  if (!verifyOwnedLockPathMatchesInode(validatedDir, lockPath, expectedDev, expectedIno, aclPass)) {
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
    return verifyOwnedLockPathMatchesInode(
      validatedDir,
      lockPath,
      expectedDev,
      expectedIno,
      aclPass,
    );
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

async function verifyOwnedLockFileLiveAsync(
  validatedDir: DirectoryIdentity,
  lockPath: string,
  expectedDev: number,
  expectedIno: number,
  expectedToken: string,
  identity: LockProcessIdentity,
  aclPass?: DirectoryAclCheckPass,
): Promise<boolean> {
  if (
    !(await verifyOwnedLockPathMatchesInodeAsync(
      validatedDir,
      lockPath,
      expectedDev,
      expectedIno,
      aclPass,
    ))
  ) {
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
    return await verifyOwnedLockPathMatchesInodeAsync(
      validatedDir,
      lockPath,
      expectedDev,
      expectedIno,
      aclPass,
    );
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

function verifyOwnedDirectoryLockLive(
  validatedDir: DirectoryIdentity,
  lockPath: string,
  expectedDirDev: number,
  expectedDirIno: number,
  expectedOwnerDev: number,
  expectedOwnerIno: number,
  expectedToken: string,
  identity: LockProcessIdentity,
  aclPass?: DirectoryAclCheckPass,
): boolean {
  assertValidatedDirectory(validatedDir, aclPass);
  const currentUid = getCurrentUid(validatedDir.validationOptions);
  let dirStat: Stats;
  try {
    dirStat = lstatSync(lockPath);
  } catch (err) {
    if ((err as NodeJS.ErrnoException)?.code === "ENOENT") {
      return false;
    }
    throw err;
  }
  if (dirStat.isSymbolicLink() || !dirStat.isDirectory()) {
    throw new Error(`Refusing to use non-regular host metadata lockfile: ${lockPath}`);
  }
  if (dirStat.dev !== expectedDirDev || dirStat.ino !== expectedDirIno) {
    return false;
  }
  if (currentUid !== undefined && dirStat.uid !== currentUid) {
    throw new Error(`Refusing to use non-regular host metadata lockfile: ${lockPath}`);
  }
  const ownerPath = resolve(lockPath, DIRECTORY_LOCK_OWNER_FILE);
  let fd: number | undefined;
  try {
    fd = openSync(
      ownerPath,
      constants.O_RDONLY | constants.O_NONBLOCK | (constants.O_NOFOLLOW ?? 0),
    );
    const fdStat = fstatSync(fd);
    if (!fdStat.isFile() || fdStat.dev !== expectedOwnerDev || fdStat.ino !== expectedOwnerIno) {
      return false;
    }
    const payload = readLockPayloadSync(fd);
    if (!matchesOwnedLockPayload(payload, expectedToken, identity)) {
      return false;
    }
    assertValidatedDirectory(validatedDir, aclPass);
    const recheckDir = lstatSync(lockPath);
    if (
      recheckDir.isSymbolicLink() ||
      !recheckDir.isDirectory() ||
      recheckDir.dev !== expectedDirDev ||
      recheckDir.ino !== expectedDirIno
    ) {
      return false;
    }
    const recheckOwner = lstatSync(ownerPath);
    return (
      !recheckOwner.isSymbolicLink() &&
      recheckOwner.isFile() &&
      recheckOwner.dev === expectedOwnerDev &&
      recheckOwner.ino === expectedOwnerIno
    );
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

async function verifyOwnedDirectoryLockLiveAsync(
  validatedDir: DirectoryIdentity,
  lockPath: string,
  expectedDirDev: number,
  expectedDirIno: number,
  expectedOwnerDev: number,
  expectedOwnerIno: number,
  expectedToken: string,
  identity: LockProcessIdentity,
  aclPass?: DirectoryAclCheckPass,
): Promise<boolean> {
  await assertValidatedDirectoryAsync(validatedDir, aclPass);
  const currentUid = getCurrentUid(validatedDir.validationOptions);
  let dirStat: Stats;
  try {
    dirStat = lstatSync(lockPath);
  } catch (err) {
    if ((err as NodeJS.ErrnoException)?.code === "ENOENT") {
      return false;
    }
    throw err;
  }
  if (dirStat.isSymbolicLink() || !dirStat.isDirectory()) {
    throw new Error(`Refusing to use non-regular host metadata lockfile: ${lockPath}`);
  }
  if (dirStat.dev !== expectedDirDev || dirStat.ino !== expectedDirIno) {
    return false;
  }
  if (currentUid !== undefined && dirStat.uid !== currentUid) {
    throw new Error(`Refusing to use non-regular host metadata lockfile: ${lockPath}`);
  }
  const ownerPath = resolve(lockPath, DIRECTORY_LOCK_OWNER_FILE);
  let fd: number | undefined;
  try {
    fd = openSync(
      ownerPath,
      constants.O_RDONLY | constants.O_NONBLOCK | (constants.O_NOFOLLOW ?? 0),
    );
    const fdStat = fstatSync(fd);
    if (!fdStat.isFile() || fdStat.dev !== expectedOwnerDev || fdStat.ino !== expectedOwnerIno) {
      return false;
    }
    const payload = readLockPayloadSync(fd);
    if (!matchesOwnedLockPayload(payload, expectedToken, identity)) {
      return false;
    }
    await assertValidatedDirectoryAsync(validatedDir, aclPass);
    assertValidatedDirectoryStatOnly(validatedDir);
    const recheckDir = lstatSync(lockPath);
    if (
      recheckDir.isSymbolicLink() ||
      !recheckDir.isDirectory() ||
      recheckDir.dev !== expectedDirDev ||
      recheckDir.ino !== expectedDirIno
    ) {
      return false;
    }
    const recheckOwner = lstatSync(ownerPath);
    return (
      !recheckOwner.isSymbolicLink() &&
      recheckOwner.isFile() &&
      recheckOwner.dev === expectedOwnerDev &&
      recheckOwner.ino === expectedOwnerIno
    );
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

function releaseOwnedDirectoryLock(
  validatedDir: DirectoryIdentity,
  lockPath: string,
  dirDev: number,
  dirIno: number,
  ownerDev: number,
  ownerIno: number,
  lockToken: string,
  identity: LockProcessIdentity,
  aclPass?: DirectoryAclCheckPass,
): void {
  const ownerPath = resolve(lockPath, DIRECTORY_LOCK_OWNER_FILE);
  let releaseFd: number | undefined;
  let ownerUnlinked = false;
  try {
    if (!isValidatedDirectoryUnchanged(validatedDir, aclPass)) {
      return;
    }
    const dirStat = lstatSync(lockPath);
    if (
      dirStat.isSymbolicLink() ||
      !dirStat.isDirectory() ||
      dirStat.dev !== dirDev ||
      dirStat.ino !== dirIno
    ) {
      return;
    }
    const openedFd = openSync(
      ownerPath,
      constants.O_RDONLY | constants.O_NONBLOCK | (constants.O_NOFOLLOW ?? 0),
    );
    releaseFd = openedFd;
    const fdStat = fstatSync(openedFd);
    if (!fdStat.isFile() || fdStat.dev !== ownerDev || fdStat.ino !== ownerIno) {
      return;
    }
    const current = readLockPayloadSync(openedFd);
    if (!matchesOwnedLockPayload(current, lockToken, identity)) {
      return;
    }
    if (!isValidatedDirectoryUnchanged(validatedDir, aclPass)) {
      return;
    }
    const recheckDir = lstatSync(lockPath);
    if (
      recheckDir.isSymbolicLink() ||
      !recheckDir.isDirectory() ||
      recheckDir.dev !== dirDev ||
      recheckDir.ino !== dirIno
    ) {
      return;
    }
    const recheckOwner = lstatSync(ownerPath);
    if (
      recheckOwner.isSymbolicLink() ||
      !recheckOwner.isFile() ||
      recheckOwner.dev !== ownerDev ||
      recheckOwner.ino !== ownerIno
    ) {
      return;
    }
    unlinkSync(ownerPath);
    ownerUnlinked = true;
  } catch {
    // A removed, replaced, or symlinked directory lock is no longer owned by this caller.
  } finally {
    if (releaseFd !== undefined) {
      try {
        closeSync(releaseFd);
      } catch {
        // Ignore close errors.
      }
    }
  }
  if (!ownerUnlinked) {
    return;
  }
  try {
    if (!isValidatedDirectoryUnchanged(validatedDir, aclPass)) {
      return;
    }
    const finalDir = lstatSync(lockPath);
    if (
      finalDir.isSymbolicLink() ||
      !finalDir.isDirectory() ||
      finalDir.dev !== dirDev ||
      finalDir.ino !== dirIno
    ) {
      return;
    }
    // Atomic kernel check: if another process already replaced the empty directory with a
    // populated directory lock via renameSync, rmdirSync fails with ENOTEMPTY and leaves it intact.
    rmdirSync(lockPath);
  } catch {
    // Ignore ENOENT / ENOTEMPTY.
  }
}

async function releaseOwnedDirectoryLockAsync(
  validatedDir: DirectoryIdentity,
  lockPath: string,
  dirDev: number,
  dirIno: number,
  ownerDev: number,
  ownerIno: number,
  lockToken: string,
  identity: LockProcessIdentity,
  aclPass?: DirectoryAclCheckPass,
): Promise<void> {
  const ownerPath = resolve(lockPath, DIRECTORY_LOCK_OWNER_FILE);
  let releaseFd: number | undefined;
  let ownerUnlinked = false;
  try {
    if (!(await isValidatedDirectoryUnchangedAsync(validatedDir, aclPass))) {
      return;
    }
    const dirStat = lstatSync(lockPath);
    if (
      dirStat.isSymbolicLink() ||
      !dirStat.isDirectory() ||
      dirStat.dev !== dirDev ||
      dirStat.ino !== dirIno
    ) {
      return;
    }
    const openedFd = openSync(
      ownerPath,
      constants.O_RDONLY | constants.O_NONBLOCK | (constants.O_NOFOLLOW ?? 0),
    );
    releaseFd = openedFd;
    const fdStat = fstatSync(openedFd);
    if (!fdStat.isFile() || fdStat.dev !== ownerDev || fdStat.ino !== ownerIno) {
      return;
    }
    const current = readLockPayloadSync(openedFd);
    if (!matchesOwnedLockPayload(current, lockToken, identity)) {
      return;
    }
    if (!(await isValidatedDirectoryUnchangedAsync(validatedDir, aclPass))) {
      return;
    }
    assertValidatedDirectoryStatOnly(validatedDir);
    const recheckDir = lstatSync(lockPath);
    if (
      recheckDir.isSymbolicLink() ||
      !recheckDir.isDirectory() ||
      recheckDir.dev !== dirDev ||
      recheckDir.ino !== dirIno
    ) {
      return;
    }
    const recheckOwner = lstatSync(ownerPath);
    if (
      recheckOwner.isSymbolicLink() ||
      !recheckOwner.isFile() ||
      recheckOwner.dev !== ownerDev ||
      recheckOwner.ino !== ownerIno
    ) {
      return;
    }
    unlinkSync(ownerPath);
    ownerUnlinked = true;
  } catch {
    // A removed, replaced, or symlinked directory lock is no longer owned by this caller.
  } finally {
    if (releaseFd !== undefined) {
      try {
        closeSync(releaseFd);
      } catch {
        // Ignore close errors.
      }
    }
  }
  if (!ownerUnlinked) {
    return;
  }
  try {
    if (!(await isValidatedDirectoryUnchangedAsync(validatedDir, aclPass))) {
      return;
    }
    assertValidatedDirectoryStatOnly(validatedDir);
    const finalDir = lstatSync(lockPath);
    if (
      finalDir.isSymbolicLink() ||
      !finalDir.isDirectory() ||
      finalDir.dev !== dirDev ||
      finalDir.ino !== dirIno
    ) {
      return;
    }
    rmdirSync(lockPath);
  } catch {
    // Ignore ENOENT / ENOTEMPTY.
  }
}

function classifyDirectoryRenameContention(lockPath: string, err: unknown): null {
  const code = (err as NodeJS.ErrnoException)?.code;
  if (
    code === "ENOTEMPTY" ||
    code === "EEXIST" ||
    code === "ENOTDIR" ||
    code === "EISDIR" ||
    code === "EPERM" ||
    code === "EACCES"
  ) {
    let existing: Stats;
    try {
      existing = lstatSync(lockPath);
    } catch (statErr) {
      if ((statErr as NodeJS.ErrnoException)?.code === "ENOENT") {
        if (code === "EPERM" || code === "EACCES") {
          throw err;
        }
        return null;
      }
      throw statErr;
    }
    if (existing.isSymbolicLink() || (!existing.isFile() && !existing.isDirectory())) {
      throw new Error(`Refusing to use non-regular host metadata lockfile: ${lockPath}`);
    }
    return null;
  }
  throw err;
}

/**
 * Atomic populated directory-lock publisher for reclaim guards on filesystems without hard-link
 * support. Creates a private staging directory, writes its complete `owner` payload inside, and
 * atomically publishes it via `renameSync(stageDir, lockPath)`.
 *
 * Because `stageDir` is non-empty before publication:
 * - `lockPath` NEVER exists in an empty or partially initialized state (eliminating the
 *   abandoned-incomplete reclaim race on non-hardlink filesystems completely).
 * - Concurrent `renameSync` calls against an existing populated directory or regular file fail
 *   atomically (`ENOTEMPTY` / `EEXIST` / `ENOTDIR`) without overwriting a live guard.
 */
function tryCreateOwnedDirectoryLock(
  validatedDir: DirectoryIdentity,
  lockPath: string,
  hooks?: LockCreationHooks,
  aclPass?: DirectoryAclCheckPass,
): OwnedLockHandle | null {
  assertValidatedDirectory(validatedDir, aclPass);
  const lockToken = randomBytes(16).toString("hex");
  const identity = getEffectiveLockProcessIdentity(hooks);
  const payload = buildLockPayloadBuffer(lockToken, identity);
  const stageDir = `${lockPath}.dir.${process.pid}.${lockToken}`;
  const ownerFile = resolve(stageDir, DIRECTORY_LOCK_OWNER_FILE);
  let stageDirIdentity: { dev: number; ino: number } | undefined;
  let ownerFileIdentity: { dev: number; ino: number } | undefined;
  let renamed = false;
  let fd: number | undefined;

  try {
    assertValidatedDirectoryStatOnly(validatedDir);
    try {
      mkdirSync(stageDir, { mode: 0o700 });
    } catch (err) {
      if ((err as NodeJS.ErrnoException)?.code === "EEXIST") {
        return null;
      }
      throw err;
    }

    let stageStat = lstatSync(stageDir);
    const currentUid = getCurrentUid(validatedDir.validationOptions);
    if (
      stageStat.isSymbolicLink() ||
      !stageStat.isDirectory() ||
      (currentUid !== undefined && stageStat.uid !== currentUid)
    ) {
      throw new Error(`Refusing to use non-regular host metadata lockfile: ${lockPath}`);
    }
    if (currentUid !== undefined && (stageStat.mode & 0o7777) !== 0o700) {
      stageStat = normalizeNewlyCreatedPrivateDirectory(stageDir, stageStat, currentUid);
    }
    stageDirIdentity = { dev: stageStat.dev, ino: stageStat.ino };

    try {
      fd = openSync(
        ownerFile,
        constants.O_WRONLY | constants.O_CREAT | constants.O_EXCL | (constants.O_NOFOLLOW ?? 0),
        0o600,
      );
      const ownerStat = fstatSync(fd);
      if (!ownerStat.isFile() || (currentUid !== undefined && ownerStat.uid !== currentUid)) {
        throw new Error(`Refusing to use non-regular host metadata lockfile: ${lockPath}`);
      }
      ownerFileIdentity = { dev: ownerStat.dev, ino: ownerStat.ino };
      writeAllSync(fd, payload, "host metadata lockfile");
      fchmodSync(fd, 0o600);
      assertValidatedDirectory(validatedDir, aclPass);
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

    if (hooks?.onBeforeReclaimGuardPublish) {
      hooks.onBeforeReclaimGuardPublish({
        reclaimLockPath: lockPath,
        stageDir,
        ownerFile,
        dev: stageDirIdentity.dev,
        ino: stageDirIdentity.ino,
      });
      aclPass?.invalidate();
    }

    assertValidatedDirectory(validatedDir, aclPass);
    assertValidatedDirectoryStatOnly(validatedDir);
    const preRenameDir = lstatSync(stageDir);
    const preRenameOwner = lstatSync(ownerFile);
    if (
      preRenameDir.isSymbolicLink() ||
      !preRenameDir.isDirectory() ||
      preRenameDir.dev !== stageDirIdentity.dev ||
      preRenameDir.ino !== stageDirIdentity.ino ||
      preRenameOwner.isSymbolicLink() ||
      !preRenameOwner.isFile() ||
      preRenameOwner.dev !== ownerFileIdentity.dev ||
      preRenameOwner.ino !== ownerFileIdentity.ino
    ) {
      return null;
    }

    try {
      renameSync(stageDir, lockPath);
      renamed = true;
    } catch (err) {
      const code = (err as NodeJS.ErrnoException)?.code;
      if (code === "ENOENT") {
        assertValidatedDirectory(validatedDir, aclPass);
        return null;
      }
      return classifyDirectoryRenameContention(lockPath, err);
    }

    if (hooks?.onAfterReclaimGuardPublish) {
      hooks.onAfterReclaimGuardPublish({
        reclaimLockPath: lockPath,
        dev: stageDirIdentity.dev,
        ino: stageDirIdentity.ino,
      });
      aclPass?.invalidate();
    }

    if (
      !verifyOwnedDirectoryLockLive(
        validatedDir,
        lockPath,
        stageDirIdentity.dev,
        stageDirIdentity.ino,
        ownerFileIdentity.dev,
        ownerFileIdentity.ino,
        lockToken,
        identity,
        aclPass,
      )
    ) {
      return null;
    }

    const ownedDirDev = stageDirIdentity.dev;
    const ownedDirIno = stageDirIdentity.ino;
    const ownedOwnerDev = ownerFileIdentity.dev;
    const ownedOwnerIno = ownerFileIdentity.ino;
    return {
      dev: ownedDirDev,
      ino: ownedDirIno,
      token: lockToken,
      release: () => {
        releaseOwnedDirectoryLock(
          validatedDir,
          lockPath,
          ownedDirDev,
          ownedDirIno,
          ownedOwnerDev,
          ownedOwnerIno,
          lockToken,
          identity,
          aclPass,
        );
      },
    };
  } finally {
    if (!renamed && stageDirIdentity) {
      cleanupStagingDirectory(
        validatedDir,
        stageDir,
        stageDirIdentity,
        ownerFile,
        ownerFileIdentity,
        false,
        aclPass,
      );
    }
  }
}

async function tryCreateOwnedDirectoryLockAsync(
  validatedDir: DirectoryIdentity,
  lockPath: string,
  hooks?: LockCreationHooks,
  aclPass?: DirectoryAclCheckPass,
): Promise<OwnedLockHandleAsync | null> {
  await assertValidatedDirectoryAsync(validatedDir, aclPass);
  const lockToken = randomBytes(16).toString("hex");
  const identity = await getEffectiveLockProcessIdentityAsync(hooks);
  const payload = buildLockPayloadBuffer(lockToken, identity);
  const stageDir = `${lockPath}.dir.${process.pid}.${lockToken}`;
  const ownerFile = resolve(stageDir, DIRECTORY_LOCK_OWNER_FILE);
  let stageDirIdentity: { dev: number; ino: number } | undefined;
  let ownerFileIdentity: { dev: number; ino: number } | undefined;
  let renamed = false;
  let fd: number | undefined;

  try {
    assertValidatedDirectoryStatOnly(validatedDir);
    try {
      mkdirSync(stageDir, { mode: 0o700 });
    } catch (err) {
      if ((err as NodeJS.ErrnoException)?.code === "EEXIST") {
        return null;
      }
      throw err;
    }

    let stageStat = lstatSync(stageDir);
    const currentUid = getCurrentUid(validatedDir.validationOptions);
    if (
      stageStat.isSymbolicLink() ||
      !stageStat.isDirectory() ||
      (currentUid !== undefined && stageStat.uid !== currentUid)
    ) {
      throw new Error(`Refusing to use non-regular host metadata lockfile: ${lockPath}`);
    }
    if (currentUid !== undefined && (stageStat.mode & 0o7777) !== 0o700) {
      stageStat = normalizeNewlyCreatedPrivateDirectory(stageDir, stageStat, currentUid);
    }
    stageDirIdentity = { dev: stageStat.dev, ino: stageStat.ino };

    try {
      fd = openSync(
        ownerFile,
        constants.O_WRONLY | constants.O_CREAT | constants.O_EXCL | (constants.O_NOFOLLOW ?? 0),
        0o600,
      );
      const ownerStat = fstatSync(fd);
      if (!ownerStat.isFile() || (currentUid !== undefined && ownerStat.uid !== currentUid)) {
        throw new Error(`Refusing to use non-regular host metadata lockfile: ${lockPath}`);
      }
      ownerFileIdentity = { dev: ownerStat.dev, ino: ownerStat.ino };
      writeAllSync(fd, payload, "host metadata lockfile");
      fchmodSync(fd, 0o600);
      await assertValidatedDirectoryAsync(validatedDir, aclPass);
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

    if (hooks?.onBeforeReclaimGuardPublish) {
      hooks.onBeforeReclaimGuardPublish({
        reclaimLockPath: lockPath,
        stageDir,
        ownerFile,
        dev: stageDirIdentity.dev,
        ino: stageDirIdentity.ino,
      });
      aclPass?.invalidate();
    }

    await assertValidatedDirectoryAsync(validatedDir, aclPass);
    assertValidatedDirectoryStatOnly(validatedDir);
    const preRenameDir = lstatSync(stageDir);
    const preRenameOwner = lstatSync(ownerFile);
    if (
      preRenameDir.isSymbolicLink() ||
      !preRenameDir.isDirectory() ||
      preRenameDir.dev !== stageDirIdentity.dev ||
      preRenameDir.ino !== stageDirIdentity.ino ||
      preRenameOwner.isSymbolicLink() ||
      !preRenameOwner.isFile() ||
      preRenameOwner.dev !== ownerFileIdentity.dev ||
      preRenameOwner.ino !== ownerFileIdentity.ino
    ) {
      return null;
    }

    try {
      renameSync(stageDir, lockPath);
      renamed = true;
    } catch (err) {
      const code = (err as NodeJS.ErrnoException)?.code;
      if (code === "ENOENT") {
        await assertValidatedDirectoryAsync(validatedDir, aclPass);
        return null;
      }
      return classifyDirectoryRenameContention(lockPath, err);
    }

    if (hooks?.onAfterReclaimGuardPublish) {
      hooks.onAfterReclaimGuardPublish({
        reclaimLockPath: lockPath,
        dev: stageDirIdentity.dev,
        ino: stageDirIdentity.ino,
      });
      aclPass?.invalidate();
    }

    if (
      !(await verifyOwnedDirectoryLockLiveAsync(
        validatedDir,
        lockPath,
        stageDirIdentity.dev,
        stageDirIdentity.ino,
        ownerFileIdentity.dev,
        ownerFileIdentity.ino,
        lockToken,
        identity,
        aclPass,
      ))
    ) {
      return null;
    }

    const ownedDirDev = stageDirIdentity.dev;
    const ownedDirIno = stageDirIdentity.ino;
    const ownedOwnerDev = ownerFileIdentity.dev;
    const ownedOwnerIno = ownerFileIdentity.ino;
    return {
      dev: ownedDirDev,
      ino: ownedDirIno,
      token: lockToken,
      release: async () => {
        await releaseOwnedDirectoryLockAsync(
          validatedDir,
          lockPath,
          ownedDirDev,
          ownedDirIno,
          ownedOwnerDev,
          ownedOwnerIno,
          lockToken,
          identity,
          aclPass,
        );
      },
    };
  } finally {
    if (!renamed && stageDirIdentity) {
      await cleanupStagingDirectoryAsync(
        validatedDir,
        stageDir,
        stageDirIdentity,
        ownerFile,
        ownerFileIdentity,
        false,
        aclPass,
      );
    }
  }
}

function acquireDirectWriteReclaimGuard(
  validatedDir: DirectoryIdentity,
  baseLockPath: string,
  dev: number,
  ino: number,
  hooks?: LockCreationHooks,
  aclPass?: DirectoryAclCheckPass,
): OwnedLockHandle | null {
  const reclaimLockPath = `${baseLockPath}.reclaim.${dev}.${ino}`;
  const reclaimHooks = extractReclaimHooks(hooks);
  let handle = tryCreateOwnedLockFile(
    validatedDir,
    reclaimLockPath,
    reclaimHooks,
    aclPass,
    undefined,
    true,
  );
  if (handle) {
    return handle;
  }
  const existingReclaim = inspectLockFile(
    validatedDir,
    reclaimLockPath,
    undefined,
    reclaimHooks,
    aclPass,
    true,
  );
  if (existingReclaim?.isStale) {
    const recovered = tryReclaimStaleLockFile(
      validatedDir,
      baseLockPath,
      reclaimLockPath,
      existingReclaim,
      reclaimHooks,
      1,
      aclPass,
    );
    if (recovered) {
      handle = tryCreateOwnedLockFile(
        validatedDir,
        reclaimLockPath,
        reclaimHooks,
        aclPass,
        undefined,
        true,
      );
      if (handle) {
        return handle;
      }
    }
  }
  return null;
}

async function acquireDirectWriteReclaimGuardAsync(
  validatedDir: DirectoryIdentity,
  baseLockPath: string,
  dev: number,
  ino: number,
  hooks?: LockCreationHooks,
  aclPass?: DirectoryAclCheckPass,
): Promise<OwnedLockHandleAsync | null> {
  const reclaimLockPath = `${baseLockPath}.reclaim.${dev}.${ino}`;
  const reclaimHooks = extractReclaimHooks(hooks);
  let handle = await tryCreateOwnedLockFileAsync(
    validatedDir,
    reclaimLockPath,
    reclaimHooks,
    aclPass,
    undefined,
    true,
  );
  if (handle) {
    return handle;
  }
  const existingReclaim = await inspectLockFileAsync(
    validatedDir,
    reclaimLockPath,
    undefined,
    reclaimHooks,
    aclPass,
    true,
  );
  if (existingReclaim?.isStale) {
    const recovered = await tryReclaimStaleLockFileAsync(
      validatedDir,
      baseLockPath,
      reclaimLockPath,
      existingReclaim,
      reclaimHooks,
      1,
      aclPass,
    );
    if (recovered) {
      handle = await tryCreateOwnedLockFileAsync(
        validatedDir,
        reclaimLockPath,
        reclaimHooks,
        aclPass,
        undefined,
        true,
      );
      if (handle) {
        return handle;
      }
    }
  }
  return null;
}

function tryCreateOwnedLockFileDirect(
  validatedDir: DirectoryIdentity,
  lockPath: string,
  hooks?: LockCreationHooks,
  aclPass?: DirectoryAclCheckPass,
  reclaimGuardBaseLockPath?: string,
): OwnedLockHandle | null {
  assertValidatedDirectory(validatedDir, aclPass);
  const lockToken = randomBytes(16).toString("hex");
  const identity = getEffectiveLockProcessIdentity(hooks);
  const payload = buildLockPayloadBuffer(lockToken, identity);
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
  let skipUnlinkOnAbort = false;
  let verifiedWhileOpen = false;
  let reclaimGuard: OwnedLockHandle | null = null;
  try {
    const st = fstatSync(fd);
    const currentUid = getCurrentUid();
    if (!st.isFile() || (currentUid !== undefined && st.uid !== currentUid)) {
      throw new Error(`Refusing to use non-regular host metadata lockfile: ${lockPath}`);
    }
    lockDev = st.dev;
    lockIno = st.ino;
    if (hooks?.onAfterLockFileCreate) {
      hooks.onAfterLockFileCreate({ lockPath, dev: lockDev, ino: lockIno });
      aclPass?.invalidate();
    }
    if (reclaimGuardBaseLockPath !== undefined) {
      // Serialize payload write + inode verification against any abandoned-incomplete-lock
      // reclaimer using the exact same per-inode reclaim lock `${baseLockPath}.reclaim.${dev}.${ino}`.
      reclaimGuard = acquireDirectWriteReclaimGuard(
        validatedDir,
        reclaimGuardBaseLockPath,
        lockDev,
        lockIno,
        hooks,
        aclPass,
      );
      if (!reclaimGuard) {
        // A live reclaimer currently holds the per-inode reclaim lock; abort without writing
        // or entering the critical section so the reclaimer can finish unlinking safely.
        skipUnlinkOnAbort = true;
        return null;
      }
      if (
        !verifyOwnedLockPathMatchesInode(validatedDir, lockPath, lockDev, lockIno, aclPass)
      ) {
        // Reclaimer already unlinked this inode before we acquired the per-inode reclaim lock.
        skipUnlinkOnAbort = true;
        return null;
      }
    }
    writeAllSync(fd, payload, "host metadata lockfile");
    fchmodSync(fd, 0o600);
    written = true;
    // Verify while fd is still open (and while holding the per-inode reclaim lock) so an
    // unlinked inode cannot be recycled or concurrently reclaimed before we notice.
    verifiedWhileOpen = verifyOwnedLockPathMatchesInode(
      validatedDir,
      lockPath,
      lockDev,
      lockIno,
      aclPass,
    );
  } finally {
    try {
      closeSync(fd);
    } catch {
      // Ignore close errors.
    }
    if (!written && !skipUnlinkOnAbort && lockDev !== undefined && lockIno !== undefined) {
      unlinkRegularFileIfMatching(validatedDir, lockPath, { dev: lockDev, ino: lockIno }, aclPass);
    }
    if (reclaimGuard) {
      reclaimGuard.release();
    }
  }

  if (!verifiedWhileOpen || lockDev === undefined || lockIno === undefined) {
    return null;
  }
  if (hooks?.onBeforeLockVerify) {
    hooks.onBeforeLockVerify({ lockPath, dev: lockDev, ino: lockIno });
    aclPass?.invalidate();
  }
  if (
    !verifyOwnedLockFileLive(
      validatedDir,
      lockPath,
      lockDev,
      lockIno,
      lockToken,
      identity,
      aclPass,
    )
  ) {
    return null;
  }

  const ownedDev = lockDev;
  const ownedIno = lockIno;
  return {
    dev: ownedDev,
    ino: ownedIno,
    token: lockToken,
    release: () => {
      releaseOwnedLockFile(
        validatedDir,
        lockPath,
        ownedDev,
        ownedIno,
        lockToken,
        identity,
        aclPass,
      );
    },
  };
}

async function tryCreateOwnedLockFileDirectAsync(
  validatedDir: DirectoryIdentity,
  lockPath: string,
  hooks?: LockCreationHooks,
  aclPass?: DirectoryAclCheckPass,
  reclaimGuardBaseLockPath?: string,
): Promise<OwnedLockHandleAsync | null> {
  await assertValidatedDirectoryAsync(validatedDir, aclPass);
  const lockToken = randomBytes(16).toString("hex");
  const identity = await getEffectiveLockProcessIdentityAsync(hooks);
  const payload = buildLockPayloadBuffer(lockToken, identity);
  assertValidatedDirectoryStatOnly(validatedDir);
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
  let skipUnlinkOnAbort = false;
  let verifiedWhileOpen = false;
  let reclaimGuard: OwnedLockHandleAsync | null = null;
  try {
    const st = fstatSync(fd);
    const currentUid = getCurrentUid();
    if (!st.isFile() || (currentUid !== undefined && st.uid !== currentUid)) {
      throw new Error(`Refusing to use non-regular host metadata lockfile: ${lockPath}`);
    }
    lockDev = st.dev;
    lockIno = st.ino;
    if (hooks?.onAfterLockFileCreate) {
      hooks.onAfterLockFileCreate({ lockPath, dev: lockDev, ino: lockIno });
      aclPass?.invalidate();
    }
    if (reclaimGuardBaseLockPath !== undefined) {
      // Serialize payload write + inode verification against any abandoned-incomplete-lock
      // reclaimer using the exact same per-inode reclaim lock `${baseLockPath}.reclaim.${dev}.${ino}`.
      reclaimGuard = await acquireDirectWriteReclaimGuardAsync(
        validatedDir,
        reclaimGuardBaseLockPath,
        lockDev,
        lockIno,
        hooks,
        aclPass,
      );
      if (!reclaimGuard) {
        // A live reclaimer currently holds the per-inode reclaim lock; abort without writing
        // or entering the critical section so the reclaimer can finish unlinking safely.
        skipUnlinkOnAbort = true;
        return null;
      }
      if (
        !(await verifyOwnedLockPathMatchesInodeAsync(
          validatedDir,
          lockPath,
          lockDev,
          lockIno,
          aclPass,
        ))
      ) {
        // Reclaimer already unlinked this inode before we acquired the per-inode reclaim lock.
        skipUnlinkOnAbort = true;
        return null;
      }
    }
    writeAllSync(fd, payload, "host metadata lockfile");
    fchmodSync(fd, 0o600);
    written = true;
    // Verify while fd is still open (and while holding the per-inode reclaim lock) so an
    // unlinked inode cannot be recycled or concurrently reclaimed before we notice.
    verifiedWhileOpen = await verifyOwnedLockPathMatchesInodeAsync(
      validatedDir,
      lockPath,
      lockDev,
      lockIno,
      aclPass,
    );
  } finally {
    try {
      closeSync(fd);
    } catch {
      // Ignore close errors.
    }
    if (!written && !skipUnlinkOnAbort && lockDev !== undefined && lockIno !== undefined) {
      await unlinkRegularFileIfMatchingAsync(
        validatedDir,
        lockPath,
        { dev: lockDev, ino: lockIno },
        aclPass,
      );
    }
    if (reclaimGuard) {
      await reclaimGuard.release();
    }
  }

  if (!verifiedWhileOpen || lockDev === undefined || lockIno === undefined) {
    return null;
  }
  if (hooks?.onBeforeLockVerify) {
    hooks.onBeforeLockVerify({ lockPath, dev: lockDev, ino: lockIno });
    aclPass?.invalidate();
  }
  if (
    !(await verifyOwnedLockFileLiveAsync(
      validatedDir,
      lockPath,
      lockDev,
      lockIno,
      lockToken,
      identity,
      aclPass,
    ))
  ) {
    return null;
  }

  const ownedDev = lockDev;
  const ownedIno = lockIno;
  return {
    dev: ownedDev,
    ino: ownedIno,
    token: lockToken,
    release: async () => {
      await releaseOwnedLockFileAsync(
        validatedDir,
        lockPath,
        ownedDev,
        ownedIno,
        lockToken,
        identity,
        aclPass,
      );
    },
  };
}

function tryCreateOwnedLockFile(
  validatedDir: DirectoryIdentity,
  lockPath: string,
  hooks?: LockCreationHooks,
  aclPass?: DirectoryAclCheckPass,
  reclaimGuardBaseLockPath?: string,
  allowDirectoryFallback = false,
): OwnedLockHandle | null {
  assertValidatedDirectory(validatedDir, aclPass);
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
    assertValidatedDirectoryStatOnly(validatedDir);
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
      assertValidatedDirectory(validatedDir, aclPass);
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

    if (hooks?.onBeforeLockPublish) {
      hooks.onBeforeLockPublish({ lockPath, stagingPath, dev: stagedDev, ino: stagedIno });
      aclPass?.invalidate();
    }

    if (
      !verifyOwnedLockPathMatchesInode(validatedDir, stagingPath, stagedDev, stagedIno, aclPass)
    ) {
      return null;
    }
    if (hooks?.onBeforeLockLink) {
      hooks.onBeforeLockLink({ lockPath, stagingPath, dev: stagedDev, ino: stagedIno });
    }
    assertValidatedDirectoryStatOnly(validatedDir);
    if (!verifyOwnedLockPathMatchesInodeStatOnly(stagingPath, stagedDev, stagedIno)) {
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
        assertValidatedDirectory(validatedDir, aclPass);
        return null;
      }
      if (code !== undefined && HARD_LINK_UNSUPPORTED_CODES.has(code)) {
        fallbackToDirectCreate = true;
      } else {
        throw err;
      }
    }

    if (!fallbackToDirectCreate) {
      unlinkRegularFileIfMatching(
        validatedDir,
        stagingPath,
        { dev: stagedDev, ino: stagedIno },
        aclPass,
      );
      stagingCleaned = true;

      if (hooks?.onBeforeLockVerify) {
        hooks.onBeforeLockVerify({ lockPath, dev: stagedDev, ino: stagedIno });
        aclPass?.invalidate();
      }
      if (
        !verifyOwnedLockFileLive(
          validatedDir,
          lockPath,
          stagedDev,
          stagedIno,
          lockToken,
          identity,
          aclPass,
        )
      ) {
        return null;
      }

      return {
        dev: stagedDev,
        ino: stagedIno,
        token: lockToken,
        release: () => {
          releaseOwnedLockFile(
            validatedDir,
            lockPath,
            stagedDev,
            stagedIno,
            lockToken,
            identity,
            aclPass,
          );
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
        aclPass,
      );
    }
  }

  if (allowDirectoryFallback) {
    return tryCreateOwnedDirectoryLock(validatedDir, lockPath, hooks, aclPass);
  }

  return tryCreateOwnedLockFileDirect(
    validatedDir,
    lockPath,
    hooks,
    aclPass,
    reclaimGuardBaseLockPath,
  );
}

async function tryCreateOwnedLockFileAsync(
  validatedDir: DirectoryIdentity,
  lockPath: string,
  hooks?: LockCreationHooks,
  aclPass?: DirectoryAclCheckPass,
  reclaimGuardBaseLockPath?: string,
  allowDirectoryFallback = false,
): Promise<OwnedLockHandleAsync | null> {
  await assertValidatedDirectoryAsync(validatedDir, aclPass);
  const lockToken = randomBytes(16).toString("hex");
  const identity = await getEffectiveLockProcessIdentityAsync(hooks);
  const stagingPath = `${lockPath}.tmp.${process.pid}.${lockToken}`;
  let fd: number | undefined;
  let stagingCreated = false;
  let stagingCleaned = false;
  let lockDev: number | undefined;
  let lockIno: number | undefined;
  let fallbackToDirectCreate = false;

  try {
    assertValidatedDirectoryStatOnly(validatedDir);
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
      await assertValidatedDirectoryAsync(validatedDir, aclPass);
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

    if (hooks?.onBeforeLockPublish) {
      hooks.onBeforeLockPublish({ lockPath, stagingPath, dev: stagedDev, ino: stagedIno });
      aclPass?.invalidate();
    }

    if (
      !(await verifyOwnedLockPathMatchesInodeAsync(
        validatedDir,
        stagingPath,
        stagedDev,
        stagedIno,
        aclPass,
      ))
    ) {
      return null;
    }
    if (hooks?.onBeforeLockLink) {
      hooks.onBeforeLockLink({ lockPath, stagingPath, dev: stagedDev, ino: stagedIno });
    }
    // Zero awaits between final synchronous directory + staged-file identity checks and linkSync.
    assertValidatedDirectoryStatOnly(validatedDir);
    if (!verifyOwnedLockPathMatchesInodeStatOnly(stagingPath, stagedDev, stagedIno)) {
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
        await assertValidatedDirectoryAsync(validatedDir, aclPass);
        return null;
      }
      if (code !== undefined && HARD_LINK_UNSUPPORTED_CODES.has(code)) {
        fallbackToDirectCreate = true;
      } else {
        throw err;
      }
    }

    if (!fallbackToDirectCreate) {
      await unlinkRegularFileIfMatchingAsync(
        validatedDir,
        stagingPath,
        { dev: stagedDev, ino: stagedIno },
        aclPass,
      );
      stagingCleaned = true;

      if (hooks?.onBeforeLockVerify) {
        hooks.onBeforeLockVerify({ lockPath, dev: stagedDev, ino: stagedIno });
        aclPass?.invalidate();
      }
      if (
        !(await verifyOwnedLockFileLiveAsync(
          validatedDir,
          lockPath,
          stagedDev,
          stagedIno,
          lockToken,
          identity,
          aclPass,
        ))
      ) {
        return null;
      }

      return {
        dev: stagedDev,
        ino: stagedIno,
        token: lockToken,
        release: async () => {
          await releaseOwnedLockFileAsync(
            validatedDir,
            lockPath,
            stagedDev,
            stagedIno,
            lockToken,
            identity,
            aclPass,
          );
        },
      };
    }
  } finally {
    if (stagingCreated && !stagingCleaned) {
      await unlinkRegularFileIfMatchingAsync(
        validatedDir,
        stagingPath,
        lockDev !== undefined && lockIno !== undefined
          ? { dev: lockDev, ino: lockIno }
          : undefined,
        aclPass,
      );
    }
  }

  if (allowDirectoryFallback) {
    return await tryCreateOwnedDirectoryLockAsync(validatedDir, lockPath, hooks, aclPass);
  }

  return await tryCreateOwnedLockFileDirectAsync(
    validatedDir,
    lockPath,
    hooks,
    aclPass,
    reclaimGuardBaseLockPath,
  );
}

type ReclaimLockHooks = Pick<
  PublishHostMetadataOptions,
  | "simulateLinkErrorCode"
  | "getLockProcessIdentity"
  | "platformOverride"
  | "readProcessStartTicks"
  | "abandonedIncompleteLockMs"
  | "now"
  | "onBeforeReclaimGuardPublish"
  | "onAfterReclaimGuardPublish"
>;

function extractReclaimHooks(options?: ReclaimLockHooks): ReclaimLockHooks | undefined {
  if (
    !options?.simulateLinkErrorCode &&
    !options?.getLockProcessIdentity &&
    !options?.platformOverride &&
    !options?.readProcessStartTicks &&
    options?.abandonedIncompleteLockMs === undefined &&
    !options?.now &&
    !options?.onBeforeReclaimGuardPublish &&
    !options?.onAfterReclaimGuardPublish
  ) {
    return undefined;
  }
  return {
    simulateLinkErrorCode: options.simulateLinkErrorCode,
    getLockProcessIdentity: options.getLockProcessIdentity,
    platformOverride: options.platformOverride,
    readProcessStartTicks: options.readProcessStartTicks,
    abandonedIncompleteLockMs: options.abandonedIncompleteLockMs,
    now: options.now,
    onBeforeReclaimGuardPublish: options.onBeforeReclaimGuardPublish,
    onAfterReclaimGuardPublish: options.onAfterReclaimGuardPublish,
  };
}

function tryReclaimStaleLockFile(
  validatedDir: DirectoryIdentity,
  baseLockPath: string,
  targetLockPath: string,
  stale: InspectedLockFile,
  hooks?: ReclaimLockHooks,
  depth = 0,
  aclPass?: DirectoryAclCheckPass,
): boolean {
  assertValidatedDirectory(validatedDir, aclPass);
  if (stale.isDirectoryLock && stale.isEmptyDirectoryLock) {
    // Empty leftover directory lock (only possible from a crash between unlinking `owner` and
    // `rmdirSync`). Removing via `rmdirSync` is atomic: if another process already replaced it
    // with a populated directory lock, `rmdirSync` fails with ENOTEMPTY without disturbing it.
    const currentUid = getCurrentUid(validatedDir.validationOptions);
    try {
      const reStat = lstatSync(targetLockPath);
      if (
        reStat.isSymbolicLink() ||
        !reStat.isDirectory() ||
        reStat.dev !== stale.dev ||
        reStat.ino !== stale.ino ||
        (currentUid !== undefined && reStat.uid !== currentUid)
      ) {
        return false;
      }
      rmdirSync(targetLockPath);
      return true;
    } catch (err) {
      const code = (err as NodeJS.ErrnoException)?.code;
      if (code === "ENOENT") {
        return true;
      }
      if (code === "ENOTEMPTY" || code === "EEXIST") {
        return false;
      }
      throw err;
    }
  }
  const isCompleteStale =
    stale.isStale && stale.pid !== undefined && stale.token !== undefined;
  const isAbandonedIncompleteStale =
    !stale.isDirectoryLock &&
    stale.isStale &&
    stale.pid === undefined &&
    stale.token === undefined &&
    stale.abandonedIncomplete !== undefined;
  if (!isCompleteStale && !isAbandonedIncompleteStale) {
    return false;
  }
  const reclaimLockPath = `${baseLockPath}.reclaim.${stale.dev}.${stale.ino}`;
  if (reclaimLockPath === targetLockPath) {
    return false;
  }
  const reclaimHandle = tryCreateOwnedLockFile(
    validatedDir,
    reclaimLockPath,
    hooks,
    aclPass,
    undefined,
    true,
  );
  if (!reclaimHandle) {
    // Another reclaimer already holds the per-inode reclaim lock for (stale.dev, stale.ino).
    // Never unlink targetLockPath; only recover the reclaim lock itself if it is stale.
    const existingReclaim = inspectLockFile(
      validatedDir,
      reclaimLockPath,
      undefined,
      hooks,
      aclPass,
      true,
    );
    if (existingReclaim?.isStale && depth < MAX_RECLAIM_DEPTH) {
      return tryReclaimStaleLockFile(
        validatedDir,
        baseLockPath,
        reclaimLockPath,
        existingReclaim,
        hooks,
        depth + 1,
        aclPass,
      );
    }
    return false;
  }

  try {
    assertValidatedDirectory(validatedDir, aclPass);
    const current = inspectLockFile(
      validatedDir,
      targetLockPath,
      {
        dev: stale.dev,
        ino: stale.ino,
      },
      hooks,
      aclPass,
      Boolean(stale.isDirectoryLock),
    );
    if (!current || !current.isStale) {
      return false;
    }
    if (stale.isDirectoryLock) {
      if (
        !current.isDirectoryLock ||
        !current.ownerFileIdentity ||
        !stale.ownerFileIdentity ||
        current.pid !== stale.pid ||
        !tokensMatch(current.token, stale.token) ||
        current.ownerFileIdentity.dev !== stale.ownerFileIdentity.dev ||
        current.ownerFileIdentity.ino !== stale.ownerFileIdentity.ino
      ) {
        return false;
      }
      assertValidatedDirectory(validatedDir, aclPass);
      const reStat = lstatSync(targetLockPath);
      const ownerPath = resolve(targetLockPath, DIRECTORY_LOCK_OWNER_FILE);
      const ownerStat = lstatSync(ownerPath);
      const currentUid = getCurrentUid(validatedDir.validationOptions);
      if (
        reStat.isSymbolicLink() ||
        !reStat.isDirectory() ||
        reStat.dev !== stale.dev ||
        reStat.ino !== stale.ino ||
        (currentUid !== undefined && reStat.uid !== currentUid) ||
        ownerStat.isSymbolicLink() ||
        !ownerStat.isFile() ||
        ownerStat.dev !== stale.ownerFileIdentity.dev ||
        ownerStat.ino !== stale.ownerFileIdentity.ino
      ) {
        return false;
      }
      unlinkSync(ownerPath);
      try {
        const postDir = lstatSync(targetLockPath);
        if (
          !postDir.isSymbolicLink() &&
          postDir.isDirectory() &&
          postDir.dev === stale.dev &&
          postDir.ino === stale.ino
        ) {
          rmdirSync(targetLockPath);
        }
      } catch (rmErr) {
        const rmCode = (rmErr as NodeJS.ErrnoException)?.code;
        if (rmCode !== "ENOENT" && rmCode !== "ENOTEMPTY" && rmCode !== "EEXIST") {
          throw rmErr;
        }
      }
      return true;
    }
    if (isCompleteStale) {
      if (current.pid !== stale.pid || !tokensMatch(current.token, stale.token)) {
        return false;
      }
    } else if (
      current.pid !== undefined ||
      current.token !== undefined ||
      !current.abandonedIncomplete ||
      current.abandonedIncomplete.size !== stale.abandonedIncomplete!.size ||
      current.abandonedIncomplete.mtimeMs !== stale.abandonedIncomplete!.mtimeMs
    ) {
      return false;
    }
    assertValidatedDirectory(validatedDir, aclPass);
    const reStat = lstatSync(targetLockPath);
    const currentUid = getCurrentUid(validatedDir.validationOptions);
    if (
      reStat.isSymbolicLink() ||
      !reStat.isFile() ||
      reStat.dev !== stale.dev ||
      reStat.ino !== stale.ino ||
      (isAbandonedIncompleteStale &&
        ((currentUid !== undefined && reStat.uid !== currentUid) ||
          reStat.size !== stale.abandonedIncomplete!.size ||
          reStat.mtimeMs !== stale.abandonedIncomplete!.mtimeMs))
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

async function tryReclaimStaleLockFileAsync(
  validatedDir: DirectoryIdentity,
  baseLockPath: string,
  targetLockPath: string,
  stale: InspectedLockFile,
  hooks?: ReclaimLockHooks,
  depth = 0,
  aclPass?: DirectoryAclCheckPass,
): Promise<boolean> {
  await assertValidatedDirectoryAsync(validatedDir, aclPass);
  if (stale.isDirectoryLock && stale.isEmptyDirectoryLock) {
    const currentUid = getCurrentUid(validatedDir.validationOptions);
    try {
      assertValidatedDirectoryStatOnly(validatedDir);
      const reStat = lstatSync(targetLockPath);
      if (
        reStat.isSymbolicLink() ||
        !reStat.isDirectory() ||
        reStat.dev !== stale.dev ||
        reStat.ino !== stale.ino ||
        (currentUid !== undefined && reStat.uid !== currentUid)
      ) {
        return false;
      }
      rmdirSync(targetLockPath);
      return true;
    } catch (err) {
      const code = (err as NodeJS.ErrnoException)?.code;
      if (code === "ENOENT") {
        return true;
      }
      if (code === "ENOTEMPTY" || code === "EEXIST") {
        return false;
      }
      throw err;
    }
  }
  const isCompleteStale =
    stale.isStale && stale.pid !== undefined && stale.token !== undefined;
  const isAbandonedIncompleteStale =
    !stale.isDirectoryLock &&
    stale.isStale &&
    stale.pid === undefined &&
    stale.token === undefined &&
    stale.abandonedIncomplete !== undefined;
  if (!isCompleteStale && !isAbandonedIncompleteStale) {
    return false;
  }
  const reclaimLockPath = `${baseLockPath}.reclaim.${stale.dev}.${stale.ino}`;
  if (reclaimLockPath === targetLockPath) {
    return false;
  }
  const reclaimHandle = await tryCreateOwnedLockFileAsync(
    validatedDir,
    reclaimLockPath,
    hooks,
    aclPass,
    undefined,
    true,
  );
  if (!reclaimHandle) {
    const existingReclaim = await inspectLockFileAsync(
      validatedDir,
      reclaimLockPath,
      undefined,
      hooks,
      aclPass,
      true,
    );
    if (existingReclaim?.isStale && depth < MAX_RECLAIM_DEPTH) {
      return await tryReclaimStaleLockFileAsync(
        validatedDir,
        baseLockPath,
        reclaimLockPath,
        existingReclaim,
        hooks,
        depth + 1,
        aclPass,
      );
    }
    return false;
  }

  try {
    await assertValidatedDirectoryAsync(validatedDir, aclPass);
    const current = await inspectLockFileAsync(
      validatedDir,
      targetLockPath,
      {
        dev: stale.dev,
        ino: stale.ino,
      },
      hooks,
      aclPass,
      Boolean(stale.isDirectoryLock),
    );
    if (!current || !current.isStale) {
      return false;
    }
    if (stale.isDirectoryLock) {
      if (
        !current.isDirectoryLock ||
        !current.ownerFileIdentity ||
        !stale.ownerFileIdentity ||
        current.pid !== stale.pid ||
        !tokensMatch(current.token, stale.token) ||
        current.ownerFileIdentity.dev !== stale.ownerFileIdentity.dev ||
        current.ownerFileIdentity.ino !== stale.ownerFileIdentity.ino
      ) {
        return false;
      }
      await assertValidatedDirectoryAsync(validatedDir, aclPass);
      assertValidatedDirectoryStatOnly(validatedDir);
      const reStat = lstatSync(targetLockPath);
      const ownerPath = resolve(targetLockPath, DIRECTORY_LOCK_OWNER_FILE);
      const ownerStat = lstatSync(ownerPath);
      const currentUid = getCurrentUid(validatedDir.validationOptions);
      if (
        reStat.isSymbolicLink() ||
        !reStat.isDirectory() ||
        reStat.dev !== stale.dev ||
        reStat.ino !== stale.ino ||
        (currentUid !== undefined && reStat.uid !== currentUid) ||
        ownerStat.isSymbolicLink() ||
        !ownerStat.isFile() ||
        ownerStat.dev !== stale.ownerFileIdentity.dev ||
        ownerStat.ino !== stale.ownerFileIdentity.ino
      ) {
        return false;
      }
      unlinkSync(ownerPath);
      try {
        const postDir = lstatSync(targetLockPath);
        if (
          !postDir.isSymbolicLink() &&
          postDir.isDirectory() &&
          postDir.dev === stale.dev &&
          postDir.ino === stale.ino
        ) {
          rmdirSync(targetLockPath);
        }
      } catch (rmErr) {
        const rmCode = (rmErr as NodeJS.ErrnoException)?.code;
        if (rmCode !== "ENOENT" && rmCode !== "ENOTEMPTY" && rmCode !== "EEXIST") {
          throw rmErr;
        }
      }
      return true;
    }
    if (isCompleteStale) {
      if (current.pid !== stale.pid || !tokensMatch(current.token, stale.token)) {
        return false;
      }
    } else if (
      current.pid !== undefined ||
      current.token !== undefined ||
      !current.abandonedIncomplete ||
      current.abandonedIncomplete.size !== stale.abandonedIncomplete!.size ||
      current.abandonedIncomplete.mtimeMs !== stale.abandonedIncomplete!.mtimeMs
    ) {
      return false;
    }
    await assertValidatedDirectoryAsync(validatedDir, aclPass);
    assertValidatedDirectoryStatOnly(validatedDir);
    const reStat = lstatSync(targetLockPath);
    const currentUid = getCurrentUid(validatedDir.validationOptions);
    if (
      reStat.isSymbolicLink() ||
      !reStat.isFile() ||
      reStat.dev !== stale.dev ||
      reStat.ino !== stale.ino ||
      (isAbandonedIncompleteStale &&
        ((currentUid !== undefined && reStat.uid !== currentUid) ||
          reStat.size !== stale.abandonedIncomplete!.size ||
          reStat.mtimeMs !== stale.abandonedIncomplete!.mtimeMs))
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
    await reclaimHandle.release();
  }
}

function tryAcquireHostMetadataLockStep(
  validatedDir: DirectoryIdentity,
  lockPath: string,
  reclaimHooks: ReclaimLockHooks | undefined,
  options?: PublishHostMetadataOptions,
  aclPass?: DirectoryAclCheckPass,
): { release: () => void } | { recoveredStale: boolean } {
  const ownedLock = tryCreateOwnedLockFile(validatedDir, lockPath, options, aclPass, lockPath);
  if (ownedLock) {
    return { release: ownedLock.release };
  }

  const existing = inspectLockFile(validatedDir, lockPath, undefined, options, aclPass);
  let recoveredStale = existing === null;
  if (existing?.isStale) {
    if (options?.onBeforeStaleReclaim) {
      options.onBeforeStaleReclaim({ dev: existing.dev, ino: existing.ino });
      aclPass?.invalidate();
    }
    recoveredStale = tryReclaimStaleLockFile(
      validatedDir,
      lockPath,
      lockPath,
      existing,
      reclaimHooks,
      0,
      aclPass,
    );
  }
  return { recoveredStale };
}

async function tryAcquireHostMetadataLockStepAsync(
  validatedDir: DirectoryIdentity,
  lockPath: string,
  reclaimHooks: ReclaimLockHooks | undefined,
  options?: PublishHostMetadataOptions,
  aclPass?: DirectoryAclCheckPass,
): Promise<{ release: () => Promise<void> } | { recoveredStale: boolean }> {
  const ownedLock = await tryCreateOwnedLockFileAsync(
    validatedDir,
    lockPath,
    options,
    aclPass,
    lockPath,
  );
  if (ownedLock) {
    return { release: ownedLock.release };
  }

  const existing = await inspectLockFileAsync(validatedDir, lockPath, undefined, options, aclPass);
  let recoveredStale = existing === null;
  if (existing?.isStale) {
    if (options?.onBeforeStaleReclaim) {
      options.onBeforeStaleReclaim({ dev: existing.dev, ino: existing.ino });
      aclPass?.invalidate();
    }
    recoveredStale = await tryReclaimStaleLockFileAsync(
      validatedDir,
      lockPath,
      lockPath,
      existing,
      reclaimHooks,
      0,
      aclPass,
    );
  }
  return { recoveredStale };
}

function acquireHostMetadataLock(
  validatedDir: DirectoryIdentity,
  options?: PublishHostMetadataOptions,
  aclPass?: DirectoryAclCheckPass,
): () => void {
  const lockPath = resolve(validatedDir.path, "host.lock");
  const timeoutMs = resolveLockTimeoutMs(options?.lockTimeoutMs);
  resolveAbandonedIncompleteLockMs(options?.abandonedIncompleteLockMs);
  const startedAt = Date.now();
  let backoffMs = 5;
  let staleRecoveries = 0;
  const reclaimHooks = extractReclaimHooks(options);

  while (true) {
    throwIfPublishAborted(options?.signal);
    const step = tryAcquireHostMetadataLockStep(
      validatedDir,
      lockPath,
      reclaimHooks,
      options,
      aclPass,
    );
    if ("release" in step) {
      return step.release;
    }

    if (step.recoveredStale && staleRecoveries < MAX_IMMEDIATE_STALE_RECOVERIES) {
      staleRecoveries += 1;
      aclPass?.invalidate();
      continue;
    }

    const remainingMs = timeoutMs - (Date.now() - startedAt);
    if (remainingMs <= 0) {
      throw new Error(`Timed out waiting for host metadata lock: ${lockPath}`);
    }
    throwIfPublishAborted(options?.signal);
    sleepSync(Math.min(backoffMs, remainingMs));
    aclPass?.invalidate();
    backoffMs = Math.min(MAX_LOCK_BACKOFF_MS, backoffMs * 2);
  }
}

async function acquireHostMetadataLockAsync(
  validatedDir: DirectoryIdentity,
  options?: PublishHostMetadataOptions,
  aclPass?: DirectoryAclCheckPass,
): Promise<() => Promise<void>> {
  const lockPath = resolve(validatedDir.path, "host.lock");
  const timeoutMs = resolveLockTimeoutMs(options?.lockTimeoutMs);
  resolveAbandonedIncompleteLockMs(options?.abandonedIncompleteLockMs);
  const startedAt = Date.now();
  let backoffMs = 5;
  let staleRecoveries = 0;
  const reclaimHooks = extractReclaimHooks(options);

  while (true) {
    throwIfPublishAborted(options?.signal);
    const step = await tryAcquireHostMetadataLockStepAsync(
      validatedDir,
      lockPath,
      reclaimHooks,
      options,
      aclPass,
    );
    if ("release" in step) {
      return step.release;
    }

    if (step.recoveredStale && staleRecoveries < MAX_IMMEDIATE_STALE_RECOVERIES) {
      staleRecoveries += 1;
      aclPass?.invalidate();
      continue;
    }

    const remainingMs = timeoutMs - (Date.now() - startedAt);
    if (remainingMs <= 0) {
      throw new Error(`Timed out waiting for host metadata lock: ${lockPath}`);
    }
    await sleepAsync(Math.min(backoffMs, remainingMs), options?.signal);
    aclPass?.invalidate();
    backoffMs = Math.min(MAX_LOCK_BACKOFF_MS, backoffMs * 2);
  }
}

type LegacyLockContext = ReturnType<typeof createLegacyHostMetadataLockContext>;

function withHostMetadataLock<T>(
  validatedDir: DirectoryIdentity,
  fn: () => T,
  options: PublishHostMetadataOptions | undefined,
  aclPass: DirectoryAclCheckPass,
  legacyContext: LegacyLockContext,
): T {
  const acquireLegacy = () => {
    assertValidatedDirectoryStatOnly(validatedDir);
    const legacy = acquireLegacyHostMetadataLock(validatedDir.path, options, legacyContext);
    let step = legacy.next();
    while (!step.done) {
      sleepSync(step.value);
      assertValidatedDirectoryStatOnly(validatedDir);
      step = legacy.next();
    }
    return step.value;
  };

  // Drain an older writer before waiting on host.lock. During the operation,
  // hold both locks in a consistent order so both generations serialize writes.
  acquireLegacy()();
  const release = acquireHostMetadataLock(validatedDir, options, aclPass);
  try {
    const releaseLegacy = acquireLegacy();
    try {
      return fn();
    } finally {
      releaseLegacy();
    }
  } finally {
    release();
  }
}

async function withHostMetadataLockAsync<T>(
  validatedDir: DirectoryIdentity,
  fn: () => Promise<T> | T,
  options: PublishHostMetadataOptions | undefined,
  aclPass: DirectoryAclCheckPass,
  legacyContext: LegacyLockContext,
): Promise<T> {
  const acquireLegacy = async () => {
    assertValidatedDirectoryStatOnly(validatedDir);
    const legacy = acquireLegacyHostMetadataLock(validatedDir.path, options, legacyContext);
    let step = legacy.next();
    while (!step.done) {
      await sleepAsync(step.value, options?.signal);
      assertValidatedDirectoryStatOnly(validatedDir);
      step = legacy.next();
    }
    return step.value;
  };

  (await acquireLegacy())();
  const release = await acquireHostMetadataLockAsync(validatedDir, options, aclPass);
  try {
    const releaseLegacy = await acquireLegacy();
    try {
      return await fn();
    } finally {
      releaseLegacy();
    }
  } finally {
    await release();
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

interface HostMetadataSnapshot {
  readonly hostToken: string;
  readonly serializedPayload: Buffer;
}

function assertMetadataString(value: unknown, field: keyof HostMetadata): string {
  if (typeof value !== "string") {
    throw new TypeError(`Invalid host metadata "${field}": expected a string`);
  }
  return value;
}

function assertMetadataNumber(value: unknown, field: keyof HostMetadata): number {
  if (typeof value !== "number" || !Number.isFinite(value)) {
    throw new TypeError(`Invalid host metadata "${field}": expected a finite number`);
  }
  return value;
}

function snapshotHostMetadata(metadata: HostMetadata): HostMetadataSnapshot {
  if (!metadata || typeof metadata !== "object") {
    throw new TypeError("Invalid host metadata: expected an object");
  }
  const localUrl = assertMetadataString(metadata.localUrl, "localUrl");
  const hostToken = assertMetadataString(metadata.hostToken, "hostToken");
  const ingestUrl = assertMetadataString(metadata.ingestUrl, "ingestUrl");
  const t3IngestUrl = assertMetadataString(metadata.t3IngestUrl, "t3IngestUrl");
  const shareUrl = assertMetadataString(metadata.shareUrl, "shareUrl");
  const startedAt = assertMetadataNumber(metadata.startedAt, "startedAt");

  // Use a null-prototype object populated with ONLY the declared primitive fields so
  // caller-provided `toJSON`, extra enumerable properties, or `Object.prototype.toJSON`
  // can never serialize a different `hostToken` than the snapshotted cleanup token.
  const sanitized = Object.create(null) as HostMetadata;
  sanitized.localUrl = localUrl;
  sanitized.hostToken = hostToken;
  sanitized.ingestUrl = ingestUrl;
  sanitized.t3IngestUrl = t3IngestUrl;
  sanitized.shareUrl = shareUrl;
  sanitized.startedAt = startedAt;

  return {
    hostToken,
    serializedPayload: Buffer.from(`${JSON.stringify(sanitized)}\n`, "utf8"),
  };
}

function ensurePrivateHostMetadataFd(
  fd: number,
  path: string,
  options?: PublishHostMetadataOptions,
): void {
  try {
    (options?.fchmodSyncImpl ?? fchmodSync)(fd, 0o600);
  } catch (err) {
    const code = (err as NodeJS.ErrnoException).code;
    if (!code || !["EOPNOTSUPP", "ENOTSUP", "ENOSYS", "EPERM", "EINVAL"].includes(code)) {
      throw err;
    }
  }
  const stat = (options?.fstatSyncImpl ?? fstatSync)(fd);
  if (!stat.isFile() || (stat.mode & 0o7777) !== 0o600) {
    const mode = (stat.mode & 0o7777).toString(8);
    throw new Error(`Refusing to use non-private file permissions (mode=0${mode}) for host metadata: ${path}`);
  }
}

function stageHostMetadata(
  validatedDir: DirectoryIdentity,
  metadataSnapshot: HostMetadataSnapshot,
  options?: PublishHostMetadataOptions,
  aclPass?: DirectoryAclCheckPass,
): StagedHostMetadata {
  const directory = validatedDir.path;
  const hostMetaPath = resolve(directory, "host.json");
  const platform = validatedDir.validationOptions?.platformOverride ?? process.platform;
  const windowsAcl =
    platform === "win32"
      ? (validatedDir.windowsAcl ?? createWindowsAclHelpers(validatedDir.validationOptions))
      : undefined;

  let temporaryDirectory: string | undefined;
  let stageDirIdentity: { dev: number; ino: number } | undefined;
  let temporaryFile: string | undefined;
  let stageFileIdentity: { dev: number; ino: number } | undefined;

  try {
    throwIfPublishAborted(options?.signal);
    if (options?.onBeforeStage) {
      options.onBeforeStage({ directory, dev: validatedDir.dev, ino: validatedDir.ino });
      aclPass?.invalidate();
    }
    assertValidatedDirectory(validatedDir, aclPass);

    temporaryDirectory = mkdtempSync(resolve(directory, "host-"));
    const stageDirStat = lstatSync(temporaryDirectory);
    if (stageDirStat.isSymbolicLink() || !stageDirStat.isDirectory()) {
      throw new Error(
        `Refusing host metadata operation: staging directory is not a real directory: ${temporaryDirectory}`,
      );
    }
    const currentUid = getCurrentUid(validatedDir.validationOptions);
    if (currentUid !== undefined && (stageDirStat.uid !== currentUid || (stageDirStat.mode & 0o077) !== 0)) {
      throw new Error(
        `Refusing host metadata operation: unsafe staging directory permissions: ${temporaryDirectory}`,
      );
    }
    stageDirIdentity = { dev: stageDirStat.dev, ino: stageDirStat.ino };
    if (platform === "win32") {
      windowsAcl!.enforcePrivateAcl(temporaryDirectory, { isDirectory: true });
      windowsAcl!.verifyPrivateAcl(temporaryDirectory, { isDirectory: true });
      const postStageDirStat = lstatSync(temporaryDirectory);
      if (
        postStageDirStat.isSymbolicLink() ||
        !postStageDirStat.isDirectory() ||
        postStageDirStat.dev !== stageDirStat.dev ||
        postStageDirStat.ino !== stageDirStat.ino
      ) {
        throw new Error(
          `Refusing host metadata operation: staging directory changed during Windows ACL enforcement: ${temporaryDirectory}`,
        );
      }
    }
    temporaryFile = resolve(temporaryDirectory, "host.json");
    const payload = metadataSnapshot.serializedPayload;
    assertValidatedDirectory(validatedDir, aclPass);
    assertValidatedDirectoryStatOnly(validatedDir);
    assertStagingDirectoryMatches(temporaryDirectory, stageDirIdentity, validatedDir.validationOptions);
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
      if (platform === "win32") {
        // Enforce and verify a strict private Windows DACL on the empty staged file
        // BEFORE writing the host bearer token payload.
        assertValidatedDirectory(validatedDir, aclPass);
        windowsAcl!.enforcePrivateAcl(temporaryFile, { isDirectory: false });
        windowsAcl!.verifyPrivateAcl(temporaryFile, { isDirectory: false });
        assertValidatedDirectory(validatedDir, aclPass);
        assertStagingDirectoryMatches(
          temporaryDirectory,
          stageDirIdentity,
          validatedDir.validationOptions,
        );
        assertStagingFileMatches(temporaryFile, stageFileIdentity, validatedDir.validationOptions);
      }
      if (platform !== "win32") {
        ensurePrivateHostMetadataFd(fd, temporaryFile, options);
      }
      writeAllSync(fd, payload, "staged host metadata", options?.writeSyncImpl);
      assertValidatedDirectory(validatedDir, aclPass);
      assertStagingDirectoryMatches(temporaryDirectory, stageDirIdentity, validatedDir.validationOptions);
      assertStagingFileMatches(temporaryFile, stageFileIdentity, validatedDir.validationOptions);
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
        if (options?.onBeforeStageCleanup) {
          options.onBeforeStageCleanup({
            directory,
            dev: validatedDir.dev,
            ino: validatedDir.ino,
            stageDir: temporaryDirectory,
            stageFile: temporaryFile ?? resolve(temporaryDirectory, "host.json"),
          });
          aclPass?.invalidate();
        }
      } finally {
        cleanupStagingDirectory(
          validatedDir,
          temporaryDirectory,
          stageDirIdentity,
          temporaryFile,
          stageFileIdentity,
          false,
          aclPass,
        );
      }
    }
    throw err;
  }
}

async function stageHostMetadataAsync(
  validatedDir: DirectoryIdentity,
  metadataSnapshot: HostMetadataSnapshot,
  options?: PublishHostMetadataOptions,
  aclPass?: DirectoryAclCheckPass,
): Promise<StagedHostMetadata> {
  const directory = validatedDir.path;
  const hostMetaPath = resolve(directory, "host.json");
  const platform = validatedDir.validationOptions?.platformOverride ?? process.platform;
  const windowsAcl =
    platform === "win32"
      ? (validatedDir.windowsAclAsync ??
        createWindowsAclHelpersAsync(validatedDir.validationOptions))
      : undefined;

  let temporaryDirectory: string | undefined;
  let stageDirIdentity: { dev: number; ino: number } | undefined;
  let temporaryFile: string | undefined;
  let stageFileIdentity: { dev: number; ino: number } | undefined;

  try {
    throwIfPublishAborted(options?.signal);
    if (options?.onBeforeStage) {
      options.onBeforeStage({ directory, dev: validatedDir.dev, ino: validatedDir.ino });
      aclPass?.invalidate();
    }
    await assertValidatedDirectoryAsync(validatedDir, aclPass);
    throwIfPublishAborted(options?.signal);
    assertValidatedDirectoryStatOnly(validatedDir);

    temporaryDirectory = mkdtempSync(resolve(directory, "host-"));
    const stageDirStat = lstatSync(temporaryDirectory);
    if (stageDirStat.isSymbolicLink() || !stageDirStat.isDirectory()) {
      throw new Error(
        `Refusing host metadata operation: staging directory is not a real directory: ${temporaryDirectory}`,
      );
    }
    const currentUid = getCurrentUid(validatedDir.validationOptions);
    if (currentUid !== undefined && (stageDirStat.uid !== currentUid || (stageDirStat.mode & 0o077) !== 0)) {
      throw new Error(
        `Refusing host metadata operation: unsafe staging directory permissions: ${temporaryDirectory}`,
      );
    }
    stageDirIdentity = { dev: stageDirStat.dev, ino: stageDirStat.ino };
    if (platform === "win32") {
      const assertStageDirUnchangedDuringWinAcl = () => {
        let postStageDirStat: Stats;
        try {
          postStageDirStat = lstatSync(temporaryDirectory!);
        } catch {
          throw new Error(
            `Refusing host metadata operation: staging directory changed during Windows ACL enforcement: ${temporaryDirectory}`,
          );
        }
        if (
          postStageDirStat.isSymbolicLink() ||
          !postStageDirStat.isDirectory() ||
          postStageDirStat.dev !== stageDirStat.dev ||
          postStageDirStat.ino !== stageDirStat.ino
        ) {
          throw new Error(
            `Refusing host metadata operation: staging directory changed during Windows ACL enforcement: ${temporaryDirectory}`,
          );
        }
      };
      await windowsAcl!.enforcePrivateAcl(temporaryDirectory, { isDirectory: true });
      throwIfPublishAborted(options?.signal);
      assertValidatedDirectoryStatOnly(validatedDir);
      assertStageDirUnchangedDuringWinAcl();
      await windowsAcl!.verifyPrivateAcl(temporaryDirectory, { isDirectory: true });
      throwIfPublishAborted(options?.signal);
      assertValidatedDirectoryStatOnly(validatedDir);
      assertStageDirUnchangedDuringWinAcl();
    }
    temporaryFile = resolve(temporaryDirectory, "host.json");
    const payload = metadataSnapshot.serializedPayload;
    await assertValidatedDirectoryAsync(validatedDir, aclPass);
    throwIfPublishAborted(options?.signal);
    // Zero awaits between final synchronous `.peekfeed` + `stageDir` verification and `openSync`.
    assertValidatedDirectoryStatOnly(validatedDir);
    assertStagingDirectoryMatches(temporaryDirectory, stageDirIdentity, validatedDir.validationOptions);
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
      if (platform === "win32") {
        // Enforce and verify a strict private Windows DACL on the empty staged file
        // BEFORE writing the host bearer token payload.
        await assertValidatedDirectoryAsync(validatedDir, aclPass);
        throwIfPublishAborted(options?.signal);
        assertValidatedDirectoryStatOnly(validatedDir);
        assertStagingDirectoryMatches(
          temporaryDirectory,
          stageDirIdentity,
          validatedDir.validationOptions,
        );
        assertStagingFileMatches(temporaryFile, stageFileIdentity, validatedDir.validationOptions);
        await windowsAcl!.enforcePrivateAcl(temporaryFile, { isDirectory: false });
        throwIfPublishAborted(options?.signal);
        assertValidatedDirectoryStatOnly(validatedDir);
        assertStagingDirectoryMatches(
          temporaryDirectory,
          stageDirIdentity,
          validatedDir.validationOptions,
        );
        assertStagingFileMatches(temporaryFile, stageFileIdentity, validatedDir.validationOptions);
        await windowsAcl!.verifyPrivateAcl(temporaryFile, { isDirectory: false });
        await assertValidatedDirectoryAsync(validatedDir, aclPass);
        throwIfPublishAborted(options?.signal);
        assertValidatedDirectoryStatOnly(validatedDir);
        assertStagingDirectoryMatches(
          temporaryDirectory,
          stageDirIdentity,
          validatedDir.validationOptions,
        );
        assertStagingFileMatches(temporaryFile, stageFileIdentity, validatedDir.validationOptions);
      }
      if (platform !== "win32") {
        ensurePrivateHostMetadataFd(fd, temporaryFile, options);
      }
      writeAllSync(fd, payload, "staged host metadata", options?.writeSyncImpl);
      await assertValidatedDirectoryAsync(validatedDir, aclPass);
      throwIfPublishAborted(options?.signal);
      assertValidatedDirectoryStatOnly(validatedDir);
      assertStagingDirectoryMatches(temporaryDirectory, stageDirIdentity, validatedDir.validationOptions);
      assertStagingFileMatches(temporaryFile, stageFileIdentity, validatedDir.validationOptions);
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
        if (options?.onBeforeStageCleanup) {
          options.onBeforeStageCleanup({
            directory,
            dev: validatedDir.dev,
            ino: validatedDir.ino,
            stageDir: temporaryDirectory,
            stageFile: temporaryFile ?? resolve(temporaryDirectory, "host.json"),
          });
          aclPass?.invalidate();
        }
      } finally {
        await cleanupStagingDirectoryAsync(
          validatedDir,
          temporaryDirectory,
          stageDirIdentity,
          temporaryFile,
          stageFileIdentity,
          false,
          aclPass,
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
  aclPass?: DirectoryAclCheckPass,
): void {
  try {
    if (options?.onBeforeStageCleanup) {
      options.onBeforeStageCleanup({
        directory: staged.directory,
        dev: staged.validatedDir.dev,
        ino: staged.validatedDir.ino,
        stageDir: staged.temporaryDirectory,
        stageFile: staged.temporaryFile,
      });
      aclPass?.invalidate();
    }
  } finally {
    cleanupStagingDirectory(
      staged.validatedDir,
      staged.temporaryDirectory,
      staged.stageDirIdentity,
      staged.temporaryFile,
      staged.stageFileIdentity,
      renamedToHostMeta,
      aclPass,
    );
  }
}

async function finalizeStagedHostMetadataCleanupAsync(
  staged: StagedHostMetadata,
  renamedToHostMeta: boolean,
  options?: PublishHostMetadataOptions,
  aclPass?: DirectoryAclCheckPass,
): Promise<void> {
  try {
    if (options?.onBeforeStageCleanup) {
      options.onBeforeStageCleanup({
        directory: staged.directory,
        dev: staged.validatedDir.dev,
        ino: staged.validatedDir.ino,
        stageDir: staged.temporaryDirectory,
        stageFile: staged.temporaryFile,
      });
      aclPass?.invalidate();
    }
  } finally {
    await cleanupStagingDirectoryAsync(
      staged.validatedDir,
      staged.temporaryDirectory,
      staged.stageDirIdentity,
      staged.temporaryFile,
      staged.stageFileIdentity,
      renamedToHostMeta,
      aclPass,
    );
  }
}

function commitStagedHostMetadataLocked(
  staged: StagedHostMetadata,
  onRenamed: () => void,
  removeHostMetadata: () => void,
  options?: PublishHostMetadataOptions,
  aclPass?: DirectoryAclCheckPass,
): void {
  const platform = staged.validatedDir.validationOptions?.platformOverride ?? process.platform;
  const windowsAcl =
    platform === "win32"
      ? (staged.validatedDir.windowsAcl ??
        createWindowsAclHelpers(staged.validatedDir.validationOptions))
      : undefined;
  options?.onBeforeMetadataPublish?.({
    directory: staged.directory,
    dev: staged.validatedDir.dev,
    ino: staged.validatedDir.ino,
    stageDir: staged.temporaryDirectory,
    stageFile: staged.temporaryFile,
    hostMetaPath: staged.hostMetaPath,
  });
  // Always perform a fresh full directory + ACL check right before atomic rename.
  aclPass?.invalidate();
  assertValidatedDirectory(staged.validatedDir, aclPass);
  if (platform === "win32") {
    windowsAcl!.verifyPrivateAcl(staged.temporaryDirectory, { isDirectory: true });
    windowsAcl!.verifyPrivateAcl(staged.temporaryFile, { isDirectory: false });
  }
  assertStagingDirectoryMatches(
    staged.temporaryDirectory,
    staged.stageDirIdentity,
    staged.validatedDir.validationOptions,
  );
  assertStagingFileMatches(
    staged.temporaryFile,
    staged.stageFileIdentity,
    staged.validatedDir.validationOptions,
  );
  throwIfPublishAborted(options?.signal);
  options?.assertCanPublishMetadata?.();
  renameSync(staged.temporaryFile, staged.hostMetaPath);
  onRenamed();
  options?.onPublished?.({
    directory: staged.directory,
    dev: staged.validatedDir.dev,
    ino: staged.validatedDir.ino,
    hostMetaPath: staged.hostMetaPath,
    publishedDev: staged.publishedDev,
    publishedIno: staged.publishedIno,
    removeHostMetadata,
  });
}

async function commitStagedHostMetadataLockedAsync(
  staged: StagedHostMetadata,
  onRenamed: () => void,
  removeHostMetadata: () => Promise<void>,
  options?: PublishHostMetadataOptions,
  aclPass?: DirectoryAclCheckPass,
): Promise<void> {
  const platform = staged.validatedDir.validationOptions?.platformOverride ?? process.platform;
  const windowsAcl =
    platform === "win32"
      ? (staged.validatedDir.windowsAclAsync ??
        createWindowsAclHelpersAsync(staged.validatedDir.validationOptions))
      : undefined;
  options?.onBeforeMetadataPublish?.({
    directory: staged.directory,
    dev: staged.validatedDir.dev,
    ino: staged.validatedDir.ino,
    stageDir: staged.temporaryDirectory,
    stageFile: staged.temporaryFile,
    hostMetaPath: staged.hostMetaPath,
  });
  // Always perform a fresh full directory + ACL check right before atomic rename.
  aclPass?.invalidate();
  await assertValidatedDirectoryAsync(staged.validatedDir, aclPass);
  if (platform === "win32") {
    throwIfPublishAborted(options?.signal);
    assertValidatedDirectoryStatOnly(staged.validatedDir);
    assertStagingDirectoryMatches(
      staged.temporaryDirectory,
      staged.stageDirIdentity,
      staged.validatedDir.validationOptions,
    );
    await windowsAcl!.verifyPrivateAcl(staged.temporaryDirectory, { isDirectory: true });
    throwIfPublishAborted(options?.signal);
    assertValidatedDirectoryStatOnly(staged.validatedDir);
    assertStagingDirectoryMatches(
      staged.temporaryDirectory,
      staged.stageDirIdentity,
      staged.validatedDir.validationOptions,
    );
    assertStagingFileMatches(
      staged.temporaryFile,
      staged.stageFileIdentity,
      staged.validatedDir.validationOptions,
    );
    await windowsAcl!.verifyPrivateAcl(staged.temporaryFile, { isDirectory: false });
  }
  // Zero awaits between final synchronous identity/guard checks, atomic renameSync, and onPublished.
  assertValidatedDirectoryStatOnly(staged.validatedDir);
  assertStagingDirectoryMatches(
    staged.temporaryDirectory,
    staged.stageDirIdentity,
    staged.validatedDir.validationOptions,
  );
  assertStagingFileMatches(
    staged.temporaryFile,
    staged.stageFileIdentity,
    staged.validatedDir.validationOptions,
  );
  throwIfPublishAborted(options?.signal);
  options?.assertCanPublishMetadata?.();
  renameSync(staged.temporaryFile, staged.hostMetaPath);
  onRenamed();
  options?.onPublished?.({
    directory: staged.directory,
    dev: staged.validatedDir.dev,
    ino: staged.validatedDir.ino,
    hostMetaPath: staged.hostMetaPath,
    publishedDev: staged.publishedDev,
    publishedIno: staged.publishedIno,
    removeHostMetadata,
  });
}

function isValidatedDirectoryAbsentOrReplaced(validatedDir: DirectoryIdentity): boolean {
  for (const ancestor of validatedDir.ancestors) {
    let st: Stats;
    try {
      st = lstatSync(ancestor.path);
    } catch (err) {
      const code = (err as NodeJS.ErrnoException)?.code;
      if (code === "ENOENT" || code === "ENOTDIR") {
        return true;
      }
      return false;
    }
    if (
      st.isSymbolicLink() ||
      !st.isDirectory() ||
      st.dev !== ancestor.dev ||
      st.ino !== ancestor.ino
    ) {
      return true;
    }
  }

  let dirStat: Stats;
  try {
    dirStat = lstatSync(validatedDir.path);
  } catch (err) {
    const code = (err as NodeJS.ErrnoException)?.code;
    if (code === "ENOENT" || code === "ENOTDIR") {
      return true;
    }
    return false;
  }
  return (
    dirStat.isSymbolicLink() ||
    !dirStat.isDirectory() ||
    dirStat.dev !== validatedDir.dev ||
    dirStat.ino !== validatedDir.ino
  );
}

function isAbsentPathError(err: unknown): boolean {
  const code = (err as NodeJS.ErrnoException | undefined)?.code;
  return code === "ENOENT" || code === "ENOTDIR";
}

function isNonRegularOpenError(err: unknown): boolean {
  const code = (err as NodeJS.ErrnoException | undefined)?.code;
  return (
    code === "ENOENT" ||
    code === "ENOTDIR" ||
    code === "ELOOP" ||
    code === "EMLINK" ||
    code === "EFTYPE" ||
    code === "EISDIR" ||
    code === "ENXIO"
  );
}

function removePublishedHostMetadataLocked(
  validatedDir: DirectoryIdentity,
  hostMetaPath: string,
  publishedDev: number,
  publishedIno: number,
  expectedHostToken: string,
  options?: PublishHostMetadataOptions,
  aclPass?: DirectoryAclCheckPass,
): void {
  let fd: number | undefined;
  try {
    if (isValidatedDirectoryAbsentOrReplaced(validatedDir)) {
      return;
    }
    assertValidatedDirectory(validatedDir, aclPass);
    let initialStat: Stats;
    try {
      initialStat = lstatSync(hostMetaPath);
    } catch (err) {
      if (isAbsentPathError(err)) {
        return;
      }
      throw err;
    }
    if (
      initialStat.isSymbolicLink() ||
      !initialStat.isFile() ||
      initialStat.dev !== publishedDev ||
      initialStat.ino !== publishedIno
    ) {
      return;
    }
    options?.onBeforeCleanupOpen?.();
    try {
      fd = openSync(
        hostMetaPath,
        constants.O_RDONLY | constants.O_NONBLOCK | (constants.O_NOFOLLOW ?? 0),
      );
    } catch (err) {
      if (isNonRegularOpenError(err)) {
        return;
      }
      throw err;
    }
    const fdStat = fstatSync(fd);
    if (!fdStat.isFile() || fdStat.dev !== publishedDev || fdStat.ino !== publishedIno) {
      return;
    }
    const { content: raw, oversized } = readBoundedFdUtf8(fd, MAX_HOST_META_BYTES, fdStat.size);
    if (oversized) return;
    let current: { hostToken?: unknown } | null;
    try {
      current = JSON.parse(raw) as { hostToken?: unknown } | null;
    } catch {
      return;
    }
    if (!current || !tokensMatch(current.hostToken, expectedHostToken)) {
      return;
    }
    options?.onBeforeCleanupUnlink?.();
    // Always re-verify directory + ACL freshly immediately before unlinking host.json.
    aclPass?.invalidate();
    if (isValidatedDirectoryAbsentOrReplaced(validatedDir)) {
      return;
    }
    assertValidatedDirectory(validatedDir, aclPass);
    let pathStat: Stats;
    try {
      pathStat = lstatSync(hostMetaPath);
    } catch (err) {
      if (isAbsentPathError(err)) {
        return;
      }
      throw err;
    }
    if (
      pathStat.isSymbolicLink() ||
      !pathStat.isFile() ||
      pathStat.dev !== publishedDev ||
      pathStat.ino !== publishedIno
    ) {
      return;
    }
    const unlinkFn = options?.unlinkHostMetadataSync ?? unlinkSync;
    try {
      unlinkFn(hostMetaPath);
    } catch (err) {
      if (isAbsentPathError(err)) {
        return;
      }
      throw err;
    }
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

async function removePublishedHostMetadataLockedAsync(
  validatedDir: DirectoryIdentity,
  hostMetaPath: string,
  publishedDev: number,
  publishedIno: number,
  expectedHostToken: string,
  options?: PublishHostMetadataOptions,
  aclPass?: DirectoryAclCheckPass,
): Promise<void> {
  let fd: number | undefined;
  try {
    if (isValidatedDirectoryAbsentOrReplaced(validatedDir)) {
      return;
    }
    await assertValidatedDirectoryAsync(validatedDir, aclPass);
    let initialStat: Stats;
    try {
      initialStat = lstatSync(hostMetaPath);
    } catch (err) {
      if (isAbsentPathError(err)) {
        return;
      }
      throw err;
    }
    if (
      initialStat.isSymbolicLink() ||
      !initialStat.isFile() ||
      initialStat.dev !== publishedDev ||
      initialStat.ino !== publishedIno
    ) {
      return;
    }
    options?.onBeforeCleanupOpen?.();
    try {
      fd = openSync(
        hostMetaPath,
        constants.O_RDONLY | constants.O_NONBLOCK | (constants.O_NOFOLLOW ?? 0),
      );
    } catch (err) {
      if (isNonRegularOpenError(err)) {
        return;
      }
      throw err;
    }
    const fdStat = fstatSync(fd);
    if (!fdStat.isFile() || fdStat.dev !== publishedDev || fdStat.ino !== publishedIno) {
      return;
    }
    const { content: raw, oversized } = readBoundedFdUtf8(fd, MAX_HOST_META_BYTES, fdStat.size);
    if (oversized) return;
    let current: { hostToken?: unknown } | null;
    try {
      current = JSON.parse(raw) as { hostToken?: unknown } | null;
    } catch {
      return;
    }
    if (!current || !tokensMatch(current.hostToken, expectedHostToken)) {
      return;
    }
    options?.onBeforeCleanupUnlink?.();
    // Always re-verify directory + ACL freshly immediately before unlinking host.json.
    aclPass?.invalidate();
    if (isValidatedDirectoryAbsentOrReplaced(validatedDir)) {
      return;
    }
    await assertValidatedDirectoryAsync(validatedDir, aclPass);
    assertValidatedDirectoryStatOnly(validatedDir);
    let pathStat: Stats;
    try {
      pathStat = lstatSync(hostMetaPath);
    } catch (err) {
      if (isAbsentPathError(err)) {
        return;
      }
      throw err;
    }
    if (
      pathStat.isSymbolicLink() ||
      !pathStat.isFile() ||
      pathStat.dev !== publishedDev ||
      pathStat.ino !== publishedIno
    ) {
      return;
    }
    const unlinkFn = options?.unlinkHostMetadataSync ?? unlinkSync;
    try {
      unlinkFn(hostMetaPath);
    } catch (err) {
      if (isAbsentPathError(err)) {
        return;
      }
      throw err;
    }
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
  if (
    !options?.posixIdentityOverride &&
    !options?.checkDirectoryExtendedAcl &&
    !options?.checkDirectoryExtendedAclAsync &&
    !options?.platformOverride &&
    !options?.windowsExecFileSync &&
    !options?.windowsExecFileAsync &&
    !options?.verifyWindowsTrustedAncestor &&
    !options?.verifyWindowsTrustedAncestorAsync &&
    !options?.enforceWindowsPrivateAcl &&
    !options?.enforceWindowsPrivateAclAsync &&
    !options?.verifyWindowsPrivateAcl &&
    !options?.verifyWindowsPrivateAclAsync
  ) {
    return undefined;
  }
  return {
    posixIdentityOverride: options.posixIdentityOverride,
    checkDirectoryExtendedAcl: options.checkDirectoryExtendedAcl,
    checkDirectoryExtendedAclAsync: options.checkDirectoryExtendedAclAsync,
    platformOverride: options.platformOverride,
    windowsExecFileSync: options.windowsExecFileSync,
    windowsExecFileAsync: options.windowsExecFileAsync,
    verifyWindowsTrustedAncestor: options.verifyWindowsTrustedAncestor,
    verifyWindowsTrustedAncestorAsync: options.verifyWindowsTrustedAncestorAsync,
    enforceWindowsPrivateAcl: options.enforceWindowsPrivateAcl,
    enforceWindowsPrivateAclAsync: options.enforceWindowsPrivateAclAsync,
    verifyWindowsPrivateAcl: options.verifyWindowsPrivateAcl,
    verifyWindowsPrivateAclAsync: options.verifyWindowsPrivateAclAsync,
  };
}

/**
 * Atomically publishes local host connection metadata to `<baseDir>/.peekfeed/host.json`
 * with mode `0600`, serializing publication and cleanup under `<baseDir>/.peekfeed/host.lock`,
 * verifying ancestor ownership/permissions and pinned directory `(dev, ino)` identity across
 * staging, publication, and cleanup, and cleaning up only if device, inode, regular-file status,
 * and `hostToken` still belong to this share.
 */
export function resolveHostMetadataPath(baseDir = process.cwd()): string {
  return resolve(baseDir, DEFAULT_HOST_FILE);
}

export type HostMetadataCleanup = (() => void) & { readonly hostMetaPath: string };

export function publishHostMetadata(
  metadata: HostMetadata,
  baseDir: string = process.cwd(),
  options?: PublishHostMetadataOptions,
): HostMetadataCleanup {
  resolveLockTimeoutMs(options?.lockTimeoutMs);
  throwIfPublishAborted(options?.signal);
  const metadataSnapshot = snapshotHostMetadata(metadata);
  const legacyContext = createLegacyHostMetadataLockContext(options);
  const publishAclPass = new DirectoryAclCheckPass();
  const validatedDir = ensureValidatedHostDirectory(
    resolve(baseDir, ".peekfeed"),
    extractDirectoryValidationOptions(options),
    publishAclPass,
  );
  if (options?.platformOverride !== "win32" && process.platform !== "win32") {
    verifyLegacyPrivateDirectory(validatedDir.path, options);
    assertValidatedDirectoryStatOnly(validatedDir);
  }
  const staged = stageHostMetadata(validatedDir, metadataSnapshot, options, publishAclPass);
  const cleanupOptions: PublishHostMetadataOptions | undefined = options?.signal
    ? { ...options, signal: undefined }
    : options;
  const removeHostMetadata = () => {
    const cleanupAclPass = new DirectoryAclCheckPass();
    if (isValidatedDirectoryAbsentOrReplaced(validatedDir)) {
      return;
    }
    try {
      assertValidatedDirectory(validatedDir, cleanupAclPass);
      withHostMetadataLock(
        validatedDir,
        () => {
          removePublishedHostMetadataLocked(
            validatedDir,
            staged.hostMetaPath,
            staged.publishedDev,
            staged.publishedIno,
            metadataSnapshot.hostToken,
            cleanupOptions,
            cleanupAclPass,
          );
        },
        cleanupOptions,
        cleanupAclPass,
        legacyContext,
      );
    } catch (err) {
      if (isValidatedDirectoryAbsentOrReplaced(validatedDir)) {
        return;
      }
      throw err;
    }
  };
  let renamedToHostMeta = false;

  try {
    withHostMetadataLock(
      validatedDir,
      () => {
        options?.onInCriticalSection?.();
        commitStagedHostMetadataLocked(
          staged,
          () => {
            renamedToHostMeta = true;
          },
          removeHostMetadata,
          options,
          publishAclPass,
        );
      },
      options,
      publishAclPass,
      legacyContext,
    );
  } finally {
    finalizeStagedHostMetadataCleanup(staged, renamedToHostMeta, cleanupOptions, publishAclPass);
  }

  return Object.assign(removeHostMetadata, { hostMetaPath: staged.hostMetaPath });
}

/**
 * Async variant of {@link publishHostMetadata} that keeps lock-contention backoff waits,
 * macOS extended ACL inspections, and Windows security descriptor / ACL inspections off the
 * serving event loop (`setTimeout`, async `spawn`, and async `execFile` instead of
 * `Atomics.wait`, `spawnSync`, and `execFileSync`) during both publication and the returned
 * cleanup handler.
 */
export async function publishHostMetadataAsync(
  metadata: HostMetadata,
  baseDir: string = process.cwd(),
  options?: PublishHostMetadataOptions,
): Promise<() => Promise<void>> {
  resolveLockTimeoutMs(options?.lockTimeoutMs);
  throwIfPublishAborted(options?.signal);
  const metadataSnapshot = snapshotHostMetadata(metadata);
  const legacyContext = createLegacyHostMetadataLockContext(options);
  const publishAclPass = new DirectoryAclCheckPass();
  const validatedDir = await ensureValidatedHostDirectoryAsync(
    resolve(baseDir, ".peekfeed"),
    extractDirectoryValidationOptions(options),
    publishAclPass,
    options?.signal,
  );
  if (options?.platformOverride !== "win32" && process.platform !== "win32") {
    verifyLegacyPrivateDirectory(validatedDir.path, options);
    assertValidatedDirectoryStatOnly(validatedDir);
  }
  const staged = await stageHostMetadataAsync(
    validatedDir,
    metadataSnapshot,
    options,
    publishAclPass,
  );
  const cleanupOptions: PublishHostMetadataOptions | undefined = options?.signal
    ? { ...options, signal: undefined }
    : options;
  const removeHostMetadata = async () => {
    const cleanupAclPass = new DirectoryAclCheckPass();
    if (isValidatedDirectoryAbsentOrReplaced(validatedDir)) {
      return;
    }
    try {
      await assertValidatedDirectoryAsync(validatedDir, cleanupAclPass);
      await withHostMetadataLockAsync(
        validatedDir,
        async () => {
          await removePublishedHostMetadataLockedAsync(
            validatedDir,
            staged.hostMetaPath,
            staged.publishedDev,
            staged.publishedIno,
            metadataSnapshot.hostToken,
            cleanupOptions,
            cleanupAclPass,
          );
        },
        cleanupOptions,
        cleanupAclPass,
        legacyContext,
      );
    } catch (err) {
      if (isValidatedDirectoryAbsentOrReplaced(validatedDir)) {
        return;
      }
      throw err;
    }
  };
  let renamedToHostMeta = false;

  try {
    await withHostMetadataLockAsync(
      validatedDir,
      async () => {
        options?.onInCriticalSection?.();
        await commitStagedHostMetadataLockedAsync(
          staged,
          () => {
            renamedToHostMeta = true;
          },
          removeHostMetadata,
          options,
          publishAclPass,
        );
      },
      options,
      publishAclPass,
      legacyContext,
    );
  } finally {
    await finalizeStagedHostMetadataCleanupAsync(
      staged,
      renamedToHostMeta,
      cleanupOptions,
      publishAclPass,
    );
  }

  return removeHostMetadata;
}
