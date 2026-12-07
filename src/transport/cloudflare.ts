import { execFileSync, spawn, spawnSync, type ChildProcess } from "node:child_process";
import { randomBytes } from "node:crypto";
import {
  accessSync,
  closeSync,
  constants,
  existsSync,
  fchmodSync,
  fstatSync,
  lstatSync,
  mkdirSync,
  mkdtempSync,
  openSync,
  readlinkSync,
  realpathSync,
  renameSync,
  rmdirSync,
  statSync,
  unlinkSync,
  writeSync,
  type Stats,
} from "node:fs";
import { basename, dirname, isAbsolute, resolve } from "node:path";
import { StringDecoder } from "node:string_decoder";
import {
  createWindowsUserSidResolver,
  enforceWindowsPrivateAcl,
  inspectWindowsSecurityDescriptor,
  type WindowsSecurityDescriptor,
} from "../server/control-file.ts";
import { normalizeNewlyCreatedPrivateDirectory } from "../server/host-meta.ts";
import { TunnelDiagnosticLog, type TunnelLiteralSecretMasker } from "./diagnostics.ts";
import {
  TunnelTerminationError,
  type PendingTransportHandle,
  type StreamTransportAdapter,
  type TransportErrorWithPendingHandle,
  type TransportHandle,
} from "./types.ts";

export { TunnelTerminationError };

const TRY_CLOUDFLARE_URL_RE = /https:\/\/[a-z0-9](?:[a-z0-9-]*[a-z0-9])?\.trycloudflare\.com/gi;
const ALLOWED_LEGACY_INSTALL_DIR_MODES = new Set([0o755, 0o750]);
const MAX_SYMLINK_HOPS = 40;
const DEFAULT_TERM_GRACE_MS = 1000;
const DEFAULT_KILL_WAIT_MS = 1000;
const TERMINATE_POLL_MS = 25;
const DARWIN_LS_TIMEOUT_MS = 5_000;
const DARWIN_BINARY_BENIGN_READ_ONLY_PERMS = new Set([
  "read",
  "execute",
  "readattr",
  "readextattr",
  "readsecurity",
]);

const WINDOWS_SID_RE = /^S-\d+-\d+(?:-\d+)+$/i;
const WINDOWS_SYSTEM_SID = "s-1-5-18";
const WINDOWS_ADMINISTRATORS_SID = "s-1-5-32-544";
const WINDOWS_CREATOR_OWNER_SID = "s-1-3-0";

// Exact Win32 ACCESS_MASK / .NET FileSystemRights read/traverse/execute-only allowlist.
// Any bit outside this mask (WriteData/CreateFiles, AppendData/CreateDirectories, WriteEA,
// DeleteSubdirectoriesAndFiles, WriteAttributes, Delete, ChangePermissions/WRITE_DAC,
// TakeOwnership/WRITE_OWNER, Modify, FullControl, GenericWrite, GenericAll,
// AccessSystemSecurity, MaximumAllowed, or any unknown bit) fails closed.
const WIN_RIGHT_READ_DATA = 0x00000001;
const WIN_RIGHT_READ_EA = 0x00000008;
const WIN_RIGHT_EXECUTE = 0x00000020;
const WIN_RIGHT_READ_ATTRIBUTES = 0x00000080;
const WIN_RIGHT_READ_PERMISSIONS = 0x00020000;
const WIN_RIGHT_SYNCHRONIZE = 0x00100000;
const WIN_RIGHT_GENERIC_EXECUTE = 0x20000000;
const WIN_RIGHT_GENERIC_READ = 0x80000000;
const WIN_SAFE_NON_TRUSTED_RIGHTS =
  (WIN_RIGHT_READ_DATA |
    WIN_RIGHT_READ_EA |
    WIN_RIGHT_EXECUTE |
    WIN_RIGHT_READ_ATTRIBUTES |
    WIN_RIGHT_READ_PERMISSIONS |
    WIN_RIGHT_SYNCHRONIZE |
    WIN_RIGHT_GENERIC_EXECUTE |
    WIN_RIGHT_GENERIC_READ) >>>
  0;
const WIN_PROP_INHERIT_ONLY = 2;

export type DarwinCloudflaredAclStatus = "none" | "present" | "unknown";

export interface WindowsCloudflaredValidationHooks {
  /** @internal Test hook to emulate another OS platform (e.g. `"win32"` or `"darwin"` on Linux CI). */
  platformOverride?: NodeJS.Platform;
  /** @internal Test hook to override `execFileSync` used by Windows ACL helpers (`whoami.exe`, `powershell.exe`, `icacls.exe`). */
  windowsExecFileSync?: typeof execFileSync;
  /** @internal Test hook to override Windows security descriptor inspection directly. */
  inspectWindowsSecurityDescriptor?: (targetPath: string) => WindowsSecurityDescriptor;
  /** @internal Test hook to override current Windows user SID resolution directly. */
  resolveWindowsUserSid?: () => string;
  /** @internal Test hook to override Windows private ACL enforcement on newly created directories. */
  enforceWindowsPrivateAcl?: (targetPath: string, options: { isDirectory: boolean }) => void;
  /** @internal Test hook to override `/bin/ls -ldeq -- <path>` execution on Darwin (for deterministic tests on Linux CI). */
  darwinLsExecFileSync?: typeof execFileSync;
  /** @internal Test hook to override Darwin extended ACL inspection directly. */
  inspectDarwinExtendedAcl?: (
    targetPath: string,
    options: { isDirectory: boolean },
  ) => DarwinCloudflaredAclStatus;
}

export interface CloudflareTunnelOptions extends WindowsCloudflaredValidationHooks {
  /** Explicit path to cloudflared binary. Falls back to `.peekfeed/bin/cloudflared` and `PATH`. */
  binaryPath?: string;
  /** Working directory used to locate `.peekfeed/bin/cloudflared`. Defaults to `process.cwd()`. */
  workspaceDir?: string;
  /**
   * Additional untrusted workspace directories excluded from automatic `PATH` discovery
   * (in addition to `process.cwd()` and `workspaceDir`). Ignored when `binaryPath` is explicit.
   */
  untrustedWorkspaceDirs?: readonly string[];
  targetWorkspaceDir?: string;
  excludeDirs?: readonly string[];
  literalSecretMasker?: TunnelLiteralSecretMasker;
  /** Startup timeout in ms waiting for trycloudflare URL. Defaults to 20000ms. */
  startupTimeoutMs?: number;
  /** Optional protocol override (`http2` or `quic`). */
  protocol?: "http2" | "quic";
  /** Optional custom spawn implementation (for deterministic unit tests). */
  spawnImpl?: typeof spawn;
  /** @internal Optional custom `process.kill` implementation for POSIX PGID teardown tests. */
  processKillImpl?: typeof process.kill;
  /** Optional custom process probe/signal implementation (for deterministic unit tests). */
  killImpl?: (pid: number, signal?: NodeJS.Signals | number) => unknown;
  /** Optional SIGTERM grace window (ms) before escalating to SIGKILL during teardown. */
  termGraceMs?: number;
  /** Optional post-SIGKILL exit confirmation window (ms) before failing teardown. */
  killWaitMs?: number;
  /**
   * When set, `start()` refuses any `localPort` other than this one. Pin it to the guest-only
   * (L2) listener port so the never-tunneled host-control listener (L1) can't be exposed.
   */
  expectedLocalPort?: number;
  /** Optional teardown timing overrides for deterministic unit tests. */
  terminateOptions?: {
    termGraceMs?: number;
    killGraceMs?: number;
    killWaitMs?: number;
    killImpl?: (pid: number, signal?: NodeJS.Signals | number) => unknown;
  };
}

const CF_LEFT_DELIMITER_RE = /[\s"'`|<(\[{\x00-\x1f\x7f]/;
const CF_ANSI_CSI_RE = /\x1b\[[0-9;?]*[ -/]*[@-~]/g;
const CF_ANSI_CSI_SUFFIX_RE = /\x1b\[[0-9;?]*[ -/]*[@-~]$/;
const CF_HARD_LEFT_BREAK_RE = /[\s\x00-\x1f\x7f]/;
const CF_TOKEN_BREAK_RE = /[\s"'`\x00-\x1f\x7f]/;
const CF_OUTER_URL_SCHEME_RE = /https?:\/\//i;
const CF_PRIOR_PREFIX_CHARS = 64;
const CF_HARD_DELIMITER_RE =
  /^(?:[\s"'`<>\{\}|\/?#\x00-\x1f\x7f]|[.!?:,;)\]]+(?=[\s"'`<>\{\}|\/?#\x00-\x1f\x7f]))/;
const CF_TRAILING_SOFT_PUNCT_RE = /^[.!?:,;)\]]+$/;
const MAX_LOG_CHARS = 4000;
const TERM_GRACE_MS = 2500;
const KILL_GRACE_MS = 1000;

function createAbortError(reason?: unknown): Error {
  const message =
    reason instanceof Error
      ? reason.message
      : typeof reason === "string" && reason.length > 0
        ? reason
        : "Tunnel startup aborted";
  const err = new Error(message);
  err.name = "AbortError";
  return err;
}

function assertValidLocalPort(port: number): void {
  if (!Number.isInteger(port) || port < 1 || port > 65535) {
    throw new Error(`Invalid localPort ${String(port)}: must be an integer between 1 and 65535.`);
  }
}

function assertAllowedLocalPort(
  localPort: number,
  constructorExpectedPort: number | undefined,
  callExpectedPort: number | undefined,
): void {
  assertValidLocalPort(localPort);
  if (constructorExpectedPort !== undefined && localPort !== constructorExpectedPort) {
    throw new Error(
      `Refusing to tunnel port ${localPort}: only the guest-only listener port ${constructorExpectedPort} may be exposed.`,
    );
  }
  if (callExpectedPort !== undefined && localPort !== callExpectedPort) {
    throw new Error(
      `Refusing to tunnel port ${localPort}: only the guest-only listener port ${callExpectedPort} may be exposed.`,
    );
  }
}


export interface ResolveCloudflaredBinaryOptions extends WindowsCloudflaredValidationHooks {
  untrustedWorkspaceDirs?: readonly string[];
  binaryPath?: string;
  workspaceDir?: string;
  targetWorkspaceDir?: string;
  excludeDirs?: readonly string[];
}

export function getLocalCloudflaredPath(
  workspaceDir = process.cwd(),
  platform: NodeJS.Platform = process.platform,
): string {
  const ext = platform === "win32" ? ".exe" : "";
  return resolve(workspaceDir, ".peekfeed", "bin", `cloudflared${ext}`);
}

export function isAbsolutePathEntry(
  dir: string,
  platform: NodeJS.Platform = process.platform,
): boolean {
  if (!dir) {
    return false;
  }
  if (platform === "win32") {
    // Require a drive-qualified path (e.g. C:\..., C:/...) or UNC path (\\server\share
    // or //server/share); reject relative entries (., ./bin, ..\bin, C:bin) and
    // drive-relative roots (\bin, /bin).
    return (
      /^[A-Za-z]:[\\/]/.test(dir) ||
      /^\\\\[^/\\]+[\\/][^/\\]+/.test(dir) ||
      /^\/\/[^/\\]+\/[^/\\]+/.test(dir)
    );
  }
  return isAbsolute(dir);
}

interface RejectedWorkspaceBinMatcher {
  matchesRawCandidate?(rawPath: string): boolean;
  matchesVisitedNode(nodePath: string, nodeLstat: Stats | undefined): boolean;
  matchesResolvedTarget(resolvedPath: string, finalStat: Stats): boolean;
}

function normalizePathKey(filePath: string, platform: NodeJS.Platform = process.platform): string {
  return platform === "win32" ? filePath.toLowerCase() : filePath;
}

function normalizeContainmentPath(
  filePath: string,
  platform: NodeJS.Platform = process.platform,
): string {
  let normalized = platform === "win32" ? filePath.replace(/\\/g, "/").toLowerCase() : filePath;
  while (
    normalized.length > 1 &&
    normalized.endsWith("/") &&
    !(platform === "win32" && /^[a-z]:\/$/.test(normalized))
  ) {
    normalized = normalized.slice(0, -1);
  }
  return normalized;
}

function isFilesystemRootContainmentPath(
  normalizedPath: string,
  platform: NodeJS.Platform,
): boolean {
  if (normalizedPath === "/") {
    return true;
  }
  if (platform === "win32") {
    return /^[a-z]:\/$/.test(normalizedPath) || /^\/\/[^/]+\/[^/]+$/.test(normalizedPath);
  }
  return false;
}

function isPathEqualOrInsideDir(
  candidatePath: string,
  excludedDirKey: string,
  platform: NodeJS.Platform,
): boolean {
  const cand = normalizeContainmentPath(candidatePath, platform);
  return cand === excludedDirKey || cand.startsWith(`${excludedDirKey}/`);
}

function tryRealpath(filePath: string): string | undefined {
  try {
    return realpathSync.native(filePath);
  } catch {
    return undefined;
  }
}

function tryLstat(filePath: string): Stats | undefined {
  try {
    return lstatSync(filePath);
  } catch {
    return undefined;
  }
}

function tryStat(filePath: string): Stats | undefined {
  try {
    return statSync(filePath);
  } catch {
    return undefined;
  }
}

function tryReadlink(filePath: string): string | undefined {
  try {
    return readlinkSync(filePath);
  } catch {
    return undefined;
  }
}

function sameFileId(a: Stats, b: Stats): boolean {
  return a.dev === b.dev && a.ino === b.ino;
}

interface ParsedWalkPath {
  root: string;
  sep: "/" | "\\";
  components: string[];
  ambiguous?: boolean;
}

function parseAbsolutePathForWalk(rawPath: string, platform: NodeJS.Platform): ParsedWalkPath {
  if (rawPath.startsWith("/") && !rawPath.startsWith("//")) {
    return {
      root: "/",
      sep: "/",
      components: rawPath.slice(1).split("/").filter(Boolean),
    };
  }
  if (platform === "win32") {
    if (rawPath.startsWith("\\\\?\\") || rawPath.startsWith("\\\\.\\")) {
      return { root: "", sep: "\\", components: [], ambiguous: true };
    }
    const driveMatch = rawPath.match(/^([a-zA-Z]:)[\\/](.*)$/);
    if (driveMatch) {
      return {
        root: `${driveMatch[1]}\\`,
        sep: "\\",
        components: driveMatch[2]!.split(/[\\/]+/).filter(Boolean),
      };
    }
    const uncMatch = rawPath.match(/^(\\\\[^\\/]+\\[^\\/]+)(?:[\\/](.*))?$/);
    if (uncMatch) {
      return {
        root: `${uncMatch[1]}\\`,
        sep: "\\",
        components: (uncMatch[2] ?? "").split(/[\\/]+/).filter(Boolean),
      };
    }
  }
  return { root: "", sep: "/", components: [], ambiguous: true };
}

function expandLinkTargetForWalk(
  parentDir: string,
  parentRoot: string,
  sep: "/" | "\\",
  linkTarget: string,
  platform: NodeJS.Platform,
): { nextCur: string; nextRoot: string; nextSep: "/" | "\\"; components: string[]; ambiguous?: boolean } {
  if (!linkTarget) {
    return { nextCur: parentDir, nextRoot: parentRoot, nextSep: sep, components: [], ambiguous: true };
  }
  if (platform === "win32" && sep === "\\") {
    if (
      linkTarget.startsWith("\\\\?\\") ||
      linkTarget.startsWith("\\\\.\\") ||
      /^[a-zA-Z]:(?![\\/])/.test(linkTarget)
    ) {
      return { nextCur: parentDir, nextRoot: parentRoot, nextSep: sep, components: [], ambiguous: true };
    }
    if (/^[a-zA-Z]:[\\/]/.test(linkTarget) || /^\\\\[^\\/]+\\[^\\/]/.test(linkTarget)) {
      const parsed = parseAbsolutePathForWalk(linkTarget, platform);
      if (parsed.ambiguous) {
        return { nextCur: parentDir, nextRoot: parentRoot, nextSep: sep, components: [], ambiguous: true };
      }
      return {
        nextCur: parsed.root,
        nextRoot: parsed.root,
        nextSep: parsed.sep,
        components: parsed.components,
      };
    }
    if (linkTarget.startsWith("\\") || linkTarget.startsWith("/")) {
      return {
        nextCur: parentRoot,
        nextRoot: parentRoot,
        nextSep: sep,
        components: linkTarget.replace(/^[\\/]+/, "").split(/[\\/]+/).filter(Boolean),
      };
    }
    return {
      nextCur: parentDir,
      nextRoot: parentRoot,
      nextSep: sep,
      components: linkTarget.split(/[\\/]+/).filter(Boolean),
    };
  }

  if (linkTarget.startsWith("/")) {
    return {
      nextCur: "/",
      nextRoot: "/",
      nextSep: "/",
      components: linkTarget.slice(1).split("/").filter(Boolean),
    };
  }
  return {
    nextCur: parentDir,
    nextRoot: parentRoot,
    nextSep: sep,
    components: linkTarget.split("/").filter(Boolean),
  };
}

function appendWalkComponent(curDir: string, comp: string, sep: "/" | "\\"): string {
  return curDir.endsWith(sep) ? `${curDir}${comp}` : `${curDir}${sep}${comp}`;
}

function stepUpWalkDirectory(curDir: string, root: string, sep: "/" | "\\"): string {
  if (curDir === root) {
    return root;
  }
  const idx = curDir.lastIndexOf(sep);
  if (idx < 0 || idx < root.length) {
    return root;
  }
  return curDir.slice(0, idx) || root;
}

function buildRawAbsolutePathCandidate(
  dir: string,
  binName: string,
  platform: NodeJS.Platform,
): string | undefined {
  if (!dir) {
    return undefined;
  }
  if (platform === "win32") {
    if (/^[a-zA-Z]:[\\/]/.test(dir) || /^\\\\[^\\/]+\\[^\\/]/.test(dir)) {
      return dir.endsWith("\\") || dir.endsWith("/") ? `${dir}${binName}` : `${dir}\\${binName}`;
    }
    // Synthetic `platformOverride: "win32"` tests on a POSIX host use POSIX absolute paths.
    // On real Windows hosts, rooted drive-relative paths (`\foo`, `/foo`) depend on cwd's drive
    // and are skipped just like other relative PATH entries.
    if (process.platform !== "win32" && dir.startsWith("/") && !dir.startsWith("//")) {
      return dir.endsWith("/") ? `${dir}${binName}` : `${dir}/${binName}`;
    }
    // Skip relative, drive-relative (`C:foo`, `\foo`), and ambiguous Windows PATH entries so
    // automatic binary discovery never resolves untrusted executables relative to process.cwd().
    return undefined;
  }

  if (dir.startsWith("/") && !dir.startsWith("//")) {
    return dir.endsWith("/") ? `${dir}${binName}` : `${dir}/${binName}`;
  }
  // Skip relative POSIX PATH entries (e.g. `.`, `./node_modules/.bin`, `node_modules/.bin`)
  // during automatic discovery; reserve workspace-relative selection for explicit `--tunnel-bin`.
  return undefined;
}

interface WalkPathResult {
  status: "ok" | "missing" | "rejected" | "ambiguous";
  resolvedPath?: string;
}

/**
 * Walks an absolute path candidate component-by-component in real OS traversal order WITHOUT
 * lexically collapsing `..` before following intermediate symlinks. Returns the resolved real
 * regular-file path on success so both validation and execution target the exact same binary.
 */
function walkAbsolutePathCandidate(
  rawAbsolutePath: string,
  platform: NodeJS.Platform,
  matcher?: RejectedWorkspaceBinMatcher,
): WalkPathResult {
  const parsedStart = parseAbsolutePathForWalk(rawAbsolutePath, platform);
  if (parsedStart.ambiguous) {
    return { status: "ambiguous" };
  }

  let curDir = parsedStart.root;
  let curRoot = parsedStart.root;
  let curSep = parsedStart.sep;
  const queue = [...parsedStart.components];
  let symlinkHops = 0;

  if (matcher?.matchesVisitedNode(curDir, tryLstat(curDir))) {
    return { status: "rejected" };
  }

  while (queue.length > 0) {
    const comp = queue.shift()!;
    if (!comp || comp === ".") {
      continue;
    }
    if (comp === "..") {
      const curLstat = tryLstat(curDir);
      if (!curLstat || !curLstat.isDirectory()) {
        return { status: "missing" };
      }
      curDir = stepUpWalkDirectory(curDir, curRoot, curSep);
      if (matcher?.matchesVisitedNode(curDir, tryLstat(curDir))) {
        return { status: "rejected" };
      }
      continue;
    }

    const nextPath = appendWalkComponent(curDir, comp, curSep);
    const nextLstat = tryLstat(nextPath);
    if (matcher?.matchesVisitedNode(nextPath, nextLstat)) {
      return { status: "rejected" };
    }
    if (!nextLstat) {
      return { status: "missing" };
    }

    if (nextLstat.isSymbolicLink()) {
      symlinkHops += 1;
      if (symlinkHops > MAX_SYMLINK_HOPS) {
        return { status: "ambiguous" };
      }
      const linkTarget = tryReadlink(nextPath);
      if (linkTarget === undefined) {
        return { status: "ambiguous" };
      }
      const expanded = expandLinkTargetForWalk(curDir, curRoot, curSep, linkTarget, platform);
      if (expanded.ambiguous) {
        return { status: "ambiguous" };
      }
      curDir = expanded.nextCur;
      curRoot = expanded.nextRoot;
      curSep = expanded.nextSep;
      if (expanded.components.length > 0) {
        queue.unshift(...expanded.components);
      }
      if (matcher?.matchesVisitedNode(curDir, tryLstat(curDir))) {
        return { status: "rejected" };
      }
      continue;
    }

    if (queue.length > 0 && !nextLstat.isDirectory()) {
      return { status: "missing" };
    }

    curDir = nextPath;
  }

  const finalStat = tryLstat(curDir);
  if (!finalStat || !finalStat.isFile()) {
    return { status: "missing" };
  }

  const resolvedPath = tryRealpath(curDir);
  if (!resolvedPath) {
    return { status: "missing" };
  }
  if (matcher?.matchesResolvedTarget(resolvedPath, finalStat)) {
    return { status: "rejected" };
  }

  return { status: "ok", resolvedPath };
}

/**
 * Builds a matcher identifying any `PATH` candidate that refers to (or traverses/resolves into)
 * a workspace `.peekfeed/bin/cloudflared` location that failed safety validation, while
 * still allowing independent legitimate `cloudflared` installations elsewhere on `PATH`.
 *
 * Walks path components and symlink targets in real OS traversal order without lexically
 * collapsing `..` before following intermediate symlinks (so targets such as
 * `directory-link/../cloudflared` cannot hide traversal through a rejected workspace entry).
 */
function buildRejectedWorkspaceBinMatcher(
  workspaceDir: string | undefined,
  localBin: string,
  platform: NodeJS.Platform = process.platform,
): RejectedWorkspaceBinMatcher {
  const wsDir = resolve(workspaceDir ?? process.cwd());
  const peekfeedDir = resolve(wsDir, ".peekfeed");
  const binDir = resolve(peekfeedDir, "bin");
  const resolvedLocalBin = resolve(localBin);
  const binName = basename(resolvedLocalBin);

  const rejectedPaths = new Set<string>([normalizePathKey(resolvedLocalBin, platform)]);
  const rejectedBinDirPaths = new Set<string>([normalizePathKey(binDir, platform)]);
  const rejectedPeekfeedDirPaths = new Set<string>([normalizePathKey(peekfeedDir, platform)]);
  const canonicalWsDir = tryRealpath(wsDir);
  if (canonicalWsDir) {
    const canonicalPeekfeedDir = resolve(canonicalWsDir, ".peekfeed");
    const canonicalBinDir = resolve(canonicalPeekfeedDir, "bin");
    rejectedPeekfeedDirPaths.add(normalizePathKey(canonicalPeekfeedDir, platform));
    rejectedBinDirPaths.add(normalizePathKey(canonicalBinDir, platform));
    rejectedPaths.add(normalizePathKey(resolve(canonicalBinDir, binName), platform));
  }

  const peekfeedLstat = tryLstat(peekfeedDir);
  const peekfeedIsSymlink = peekfeedLstat?.isSymbolicLink() === true;
  const binDirLstat = !peekfeedIsSymlink ? tryLstat(binDir) : undefined;
  const binDirIsSymlink = binDirLstat?.isSymbolicLink() === true;
  const localBinLstat = !peekfeedIsSymlink && !binDirIsSymlink ? tryLstat(resolvedLocalBin) : undefined;
  const localBinIsSymlink = localBinLstat?.isSymbolicLink() === true;

  // Only match by canonical realpath when `.peekfeed` and `.peekfeed/bin` are real directories
  // (not symlinks pointing at an independent system bin dir such as `/usr/local/bin`).
  const rejectedBinDirReal =
    !peekfeedIsSymlink && !binDirIsSymlink ? tryRealpath(binDir) : undefined;
  const rejectedBinDirRealKey = rejectedBinDirReal
    ? normalizePathKey(rejectedBinDirReal, platform)
    : undefined;
  const rejectedLocalBinReal =
    !peekfeedIsSymlink && !binDirIsSymlink && !localBinIsSymlink
      ? tryRealpath(resolvedLocalBin)
      : undefined;
  const rejectedLocalBinRealKey = rejectedLocalBinReal
    ? normalizePathKey(rejectedLocalBinReal, platform)
    : undefined;
  const rejectedLocalBinFile =
    localBinLstat !== undefined
      ? { stat: localBinLstat, isSymlink: localBinIsSymlink }
      : undefined;

  const matchesRejectedNode = (nodePath: string, nodeLstat: Stats | undefined): boolean => {
    const key = normalizePathKey(nodePath, platform);
    if (
      rejectedPaths.has(key) ||
      rejectedBinDirPaths.has(key) ||
      rejectedPeekfeedDirPaths.has(key)
    ) {
      return true;
    }
    if (nodeLstat) {
      if (peekfeedLstat && sameFileId(nodeLstat, peekfeedLstat)) {
        return true;
      }
      if (binDirLstat && sameFileId(nodeLstat, binDirLstat)) {
        return true;
      }
      if (rejectedLocalBinFile && sameFileId(nodeLstat, rejectedLocalBinFile.stat)) {
        return true;
      }
      if (!nodeLstat.isSymbolicLink()) {
        if (rejectedBinDirRealKey && key === rejectedBinDirRealKey) {
          return true;
        }
        if (rejectedLocalBinRealKey && key === rejectedLocalBinRealKey) {
          return true;
        }
      }
    }
    return false;
  };

  return {
    matchesVisitedNode: matchesRejectedNode,
    matchesResolvedTarget(resolvedPath: string, finalStat: Stats): boolean {
      const finalRealKey = normalizePathKey(resolvedPath, platform);
      if (
        rejectedPaths.has(finalRealKey) ||
        (rejectedLocalBinRealKey !== undefined && finalRealKey === rejectedLocalBinRealKey)
      ) {
        return true;
      }
      const finalRealDirKey = normalizePathKey(dirname(resolvedPath), platform);
      if (
        rejectedBinDirPaths.has(finalRealDirKey) ||
        (rejectedBinDirRealKey !== undefined && finalRealDirKey === rejectedBinDirRealKey)
      ) {
        return true;
      }
      if (rejectedLocalBinFile && !rejectedLocalBinFile.isSymlink) {
        const statToCheck = tryStat(resolvedPath) ?? finalStat;
        if (sameFileId(statToCheck, rejectedLocalBinFile.stat)) {
          return true;
        }
      }
      return false;
    },
  };
}

function isExecutableCandidate(candidatePath: string, platform: NodeJS.Platform): boolean {
  if (platform === "win32" || process.platform === "win32") {
    return true;
  }
  try {
    const st = statSync(candidatePath);
    if (!st.isFile() || (st.mode & 0o111) === 0) {
      return false;
    }
    accessSync(candidatePath, constants.X_OK);
    return true;
  } catch {
    return false;
  }
}

function buildUntrustedDiscoveryMatcher(options: {
  workspaceDir?: string;
  untrustedWorkspaceDirs?: readonly string[];
  rejectedWorkspaceBin?: RejectedWorkspaceBinMatcher;
  platform: NodeJS.Platform;
}): RejectedWorkspaceBinMatcher {
  const { platform, rejectedWorkspaceBin } = options;
  const excludedDirKeys = new Set<string>();
  const excludedDirStats: Stats[] = [];

  const addExcludedDir = (rawDir: string | undefined) => {
    if (!rawDir || !rawDir.trim()) {
      return;
    }
    const resolvedDir = resolve(rawDir);
    const resolvedKey = normalizeContainmentPath(resolvedDir, platform);
    if (!isFilesystemRootContainmentPath(resolvedKey, platform)) {
      excludedDirKeys.add(resolvedKey);
      const lstat = tryLstat(resolvedDir);
      if (lstat) {
        excludedDirStats.push(lstat);
      }
    }
    const realDir = tryRealpath(resolvedDir);
    if (realDir) {
      const realKey = normalizeContainmentPath(realDir, platform);
      if (!isFilesystemRootContainmentPath(realKey, platform)) {
        excludedDirKeys.add(realKey);
        const realStat = tryLstat(realDir);
        if (realStat) {
          excludedDirStats.push(realStat);
        }
      }
    }
  };

  // Always exclude process.cwd() and the workspace root(s) from automatic PATH discovery so
  // absolute or symlink-aliased workspace entries (e.g. `$PWD/node_modules/.bin`) are never
  // auto-executed without explicit `--tunnel-bin`.
  try {
    addExcludedDir(process.cwd());
  } catch {
    // process.cwd() can fail if cwd was unlinked; continue with explicit untrusted dirs.
  }
  addExcludedDir(options.workspaceDir);
  for (const dir of options.untrustedWorkspaceDirs ?? []) {
    addExcludedDir(dir);
  }

  const isInsideExcludedDir = (candidatePath: string): boolean => {
    for (const dirKey of excludedDirKeys) {
      if (isPathEqualOrInsideDir(candidatePath, dirKey, platform)) {
        return true;
      }
    }
    return false;
  };

  return {
    matchesRawCandidate(rawPath: string): boolean {
      return isInsideExcludedDir(rawPath);
    },
    matchesVisitedNode(nodePath: string, nodeLstat: Stats | undefined): boolean {
      if (rejectedWorkspaceBin?.matchesVisitedNode(nodePath, nodeLstat)) {
        return true;
      }
      if (isInsideExcludedDir(nodePath)) {
        return true;
      }
      if (nodeLstat) {
        for (const excludedStat of excludedDirStats) {
          if (sameFileId(nodeLstat, excludedStat)) {
            return true;
          }
        }
      }
      return false;
    },
    matchesResolvedTarget(resolvedPath: string, finalStat: Stats): boolean {
      if (rejectedWorkspaceBin?.matchesResolvedTarget(resolvedPath, finalStat)) {
        return true;
      }
      return isInsideExcludedDir(resolvedPath);
    },
  };
}

function resolveCloudflaredBinaryOnPath(
  matcher?: RejectedWorkspaceBinMatcher,
  platform: NodeJS.Platform = process.platform,
): string | undefined {
  const pathEnv = process.env.PATH ?? "";
  const sep = platform === "win32" ? ";" : ":";
  const binName = platform === "win32" ? "cloudflared.exe" : "cloudflared";
  for (const dir of pathEnv.split(sep)) {
    if (!dir) continue;
    const rawCandidate = buildRawAbsolutePathCandidate(dir, binName, platform);
    if (!rawCandidate) continue;
    if (matcher?.matchesRawCandidate?.(rawCandidate)) continue;
    const walked = walkAbsolutePathCandidate(rawCandidate, platform, matcher);
    if (
      walked.status === "ok" &&
      walked.resolvedPath &&
      isExecutableCandidate(walked.resolvedPath, platform)
    ) {
      return walked.resolvedPath;
    }
  }
  return undefined;
}

export function resolveCloudflaredBinary(
  options: ResolveCloudflaredBinaryOptions = {},
): string | undefined {
  if (options.binaryPath) {
    const candidate = resolve(options.binaryPath);
    try {
      return statSync(candidate).isFile() && isExecutableCandidate(candidate, options.platformOverride ?? process.platform)
        ? candidate
        : undefined;
    } catch {
      return undefined;
    }
  }

  const platform = options.platformOverride ?? process.platform;
  const localBin = getLocalCloudflaredPath(options.workspaceDir, platform);
  let rejectedWorkspaceBin: RejectedWorkspaceBinMatcher | undefined;
  if (hasExistingPathEntryQuiet(localBin)) {
    try {
      validateExistingWorkspaceCloudflaredBinary(options.workspaceDir, localBin, undefined, {
        winCtx: createWindowsValidationContext(options),
      });
      return localBin;
    } catch {
      // Never return an unsafe or symlinked workspace binary, even if `.peekfeed/bin`
      // is also on PATH; fall back only to an independent installation on PATH.
      rejectedWorkspaceBin = buildRejectedWorkspaceBinMatcher(
        options.workspaceDir,
        localBin,
        platform,
      );
    }
  }

  const discoveryMatcher = buildUntrustedDiscoveryMatcher({
    workspaceDir: options.workspaceDir,
    untrustedWorkspaceDirs: [
      ...(options.untrustedWorkspaceDirs ?? []),
      ...(options.excludeDirs ?? []),
      ...(options.targetWorkspaceDir ? [options.targetWorkspaceDir] : []),
    ],
    rejectedWorkspaceBin,
    platform,
  });
  return resolveCloudflaredBinaryOnPath(discoveryMatcher, platform);
}

export function getCloudflaredDownloadUrl(
  platform: NodeJS.Platform = process.platform,
  arch: string = process.arch,
): string {
  const base = "https://github.com/cloudflare/cloudflared/releases/latest/download";
  if (platform === "linux" && arch === "x64") {
    return `${base}/cloudflared-linux-amd64`;
  }
  if (platform === "linux" && arch === "arm64") {
    return `${base}/cloudflared-linux-arm64`;
  }
  if (platform === "darwin" && arch === "arm64") {
    return `${base}/cloudflared-darwin-arm64.tgz`;
  }
  if (platform === "darwin" && arch === "x64") {
    return `${base}/cloudflared-darwin-amd64.tgz`;
  }
  throw new Error(
    `Automatic cloudflared download is not configured for ${platform}/${arch}. Install cloudflared manually and put it on PATH.`,
  );
}

interface WindowsValidationContext {
  platform: NodeJS.Platform;
  getUserSid: () => string;
  inspectSd: (targetPath: string) => WindowsSecurityDescriptor;
  enforcePrivateDirAcl: (targetPath: string) => void;
  inspectDarwinAcl: (
    targetPath: string,
    options: { isDirectory: boolean; mode?: number },
  ) => DarwinCloudflaredAclStatus;
}

/**
 * Parses macOS `/bin/ls -ldeq -- <path>` stdout to detect extended ACL grants on validated
 * `.peekfeed` / `.peekfeed/bin` install directories or the workspace `cloudflared` binary.
 *
 * - For private `0700` install directories (`isDirectory: true`), ANY `allow` ACE is rejected
 *   (`"present"`) because an ACL can grant traversal (`search`), listing (`list`), or write
 *   access despite POSIX `0700`.
 * - For workspace executables (`isDirectory: false`), ANY `allow` ACE granting permissions outside
 *   the benign read/execute-only allowlist (or ANY `allow` ACE when the binary itself has private
 *   `0700` mode bits) is rejected (`"present"`).
 * - Pure `deny` ACEs (e.g. `group:everyone deny delete`) do not grant access and return `"none"`.
 * - Empty, malformed, wrong-type, or truncated (`+` with 0 ACE lines) output returns `"unknown"`
 *   (fail closed).
 *
 * @internal Exported for unit testing macOS extended ACL detection.
 */
export function parseDarwinCloudflaredLsAclStatus(
  output: string,
  options: { isDirectory: boolean; mode?: number },
): DarwinCloudflaredAclStatus {
  const lines = output
    .split(/\r?\n/)
    .map((line) => line.trimEnd())
    .filter((line) => line.trim().length > 0);
  if (lines.length === 0) {
    return "unknown";
  }

  const expectedTypeChar = options.isDirectory ? "d" : "-";
  const headerRe = new RegExp(
    `^${expectedTypeChar}[r-][w-][xsStT-][r-][w-][xsStT-][r-][w-][xsStT-]([+@])?\\s+\\d+\\s+`,
  );
  const headerMatch = headerRe.exec(lines[0]!);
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
      // Never assume a `deny` ACE neutralizes an `allow` ACE; inspect all ACE lines.
      continue;
    }
    if (options.isDirectory) {
      hasUnsafeGrant = true;
      continue;
    }
    const isPrivateFileMode = options.mode !== undefined && (options.mode & 0o077) === 0;
    if (isPrivateFileMode) {
      hasUnsafeGrant = true;
      continue;
    }
    for (const perm of perms) {
      if (!DARWIN_BINARY_BENIGN_READ_ONLY_PERMS.has(perm)) {
        hasUnsafeGrant = true;
        break;
      }
    }
  }

  return hasUnsafeGrant ? "present" : "none";
}

function inspectDarwinCloudflaredPathAclViaLs(
  targetPath: string,
  options: { isDirectory: boolean; mode?: number },
  darwinLsExecFileSync?: typeof execFileSync,
): DarwinCloudflaredAclStatus {
  if (darwinLsExecFileSync) {
    try {
      const raw = darwinLsExecFileSync("/bin/ls", ["-ldeq", "--", targetPath], {
        encoding: "utf8",
        timeout: DARWIN_LS_TIMEOUT_MS,
        stdio: ["ignore", "pipe", "pipe"],
      });
      const text = typeof raw === "string" ? raw : Buffer.isBuffer(raw) ? raw.toString("utf8") : "";
      return parseDarwinCloudflaredLsAclStatus(text, options);
    } catch {
      return "unknown";
    }
  }

  let result;
  try {
    result = spawnSync("/bin/ls", ["-ldeq", "--", targetPath], {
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
  return parseDarwinCloudflaredLsAclStatus(result.stdout, options);
}

function createWindowsValidationContext(
  hooks?: WindowsCloudflaredValidationHooks,
): WindowsValidationContext {
  const platform = hooks?.platformOverride ?? process.platform;
  const execFile = hooks?.windowsExecFileSync;
  const getUserSid = hooks?.resolveWindowsUserSid ?? createWindowsUserSidResolver(execFile);
  const inspectSd =
    hooks?.inspectWindowsSecurityDescriptor ??
    ((targetPath: string) => inspectWindowsSecurityDescriptor(targetPath, execFile));
  const enforcePrivateDirAcl = (targetPath: string) => {
    if (hooks?.enforceWindowsPrivateAcl) {
      hooks.enforceWindowsPrivateAcl(targetPath, { isDirectory: true });
      return;
    }
    enforceWindowsPrivateAcl(targetPath, { isDirectory: true }, execFile, getUserSid());
  };
  const inspectDarwinAcl = (
    targetPath: string,
    options: { isDirectory: boolean; mode?: number },
  ): DarwinCloudflaredAclStatus => {
    if (hooks?.inspectDarwinExtendedAcl) {
      try {
        const status = hooks.inspectDarwinExtendedAcl(targetPath, {
          isDirectory: options.isDirectory,
        });
        return status === "none" || status === "present" || status === "unknown"
          ? status
          : "unknown";
      } catch {
        return "unknown";
      }
    }
    return inspectDarwinCloudflaredPathAclViaLs(targetPath, options, hooks?.darwinLsExecFileSync);
  };
  return {
    platform,
    getUserSid,
    inspectSd,
    enforcePrivateDirAcl,
    inspectDarwinAcl,
  };
}

function verifyDarwinCloudflaredPathAcl(
  targetPath: string,
  st: Stats,
  options: { isDirectory: boolean },
  ctx: WindowsValidationContext,
): void {
  const kindLabel = options.isDirectory ? "directory" : "workspace cloudflared binary";
  const status = ctx.inspectDarwinAcl(targetPath, {
    isDirectory: options.isDirectory,
    mode: st.mode & 0o7777,
  });
  if (status !== "none") {
    throw new Error(
      status === "present"
        ? `Refusing to use ${kindLabel} with unsafe macOS extended ACL: ${targetPath}`
        : `Refusing to use ${kindLabel} without verified absence of unsafe macOS extended ACL: ${targetPath}`,
    );
  }
  const postStat = lstatSync(targetPath);
  const expectedTypeOk = options.isDirectory
    ? !postStat.isSymbolicLink() && postStat.isDirectory()
    : !postStat.isSymbolicLink() && postStat.isFile();
  if (
    !expectedTypeOk ||
    postStat.dev !== st.dev ||
    postStat.ino !== st.ino ||
    postStat.uid !== st.uid ||
    (postStat.mode & 0o7777) !== (st.mode & 0o7777)
  ) {
    throw new Error(
      `Refusing to use ${kindLabel} whose identity or mode changed during macOS extended ACL verification: ${targetPath}`,
    );
  }
}

function verifyWindowsCloudflaredPathAcl(
  targetPath: string,
  st: Stats,
  options: { isDirectory: boolean },
  winCtx: WindowsValidationContext,
): void {
  // Always perform a fresh ACL inspection without caching by (path, dev, ino) so
  // same-inode DACL changes introduced between checks (e.g. during download) are detected.
  const kindLabel = options.isDirectory ? "directory" : "workspace cloudflared binary";
  const userSid = winCtx.getUserSid();
  if (typeof userSid !== "string" || !WINDOWS_SID_RE.test(userSid.trim())) {
    throw new Error(
      `Refusing to use ${kindLabel} without verified current Windows user SID: ${targetPath}`,
    );
  }
  const userSidLower = userSid.trim().toLowerCase();
  const sd = winCtx.inspectSd(targetPath);

  if (!sd || typeof sd.ownerSid !== "string" || !WINDOWS_SID_RE.test(sd.ownerSid.trim())) {
    throw new Error(
      `Refusing to use ${kindLabel} without verified Windows owner SID: ${targetPath}`,
    );
  }
  if (!Array.isArray(sd.aces) || sd.aces.length === 0) {
    throw new Error(
      `Refusing to use ${kindLabel} without verified Windows DACL entries: ${targetPath}`,
    );
  }

  const trustedSids = new Set([userSidLower, WINDOWS_SYSTEM_SID, WINDOWS_ADMINISTRATORS_SID]);
  const ownerSidLower = sd.ownerSid.trim().toLowerCase();
  if (!trustedSids.has(ownerSidLower)) {
    throw new Error(
      `Refusing to use ${kindLabel} owned by untrusted Windows SID "${sd.ownerSid}": ${targetPath}`,
    );
  }

  for (const ace of sd.aces) {
    if (!ace || typeof ace !== "object") {
      throw new Error(`Refusing to use ${kindLabel} with malformed Windows ACE entry: ${targetPath}`);
    }
    if (ace.type === "Deny") {
      // Never assume a Deny ACE neutralizes an Allow ACE; inspect all Allow ACEs fail-closed.
      continue;
    }
    if (ace.type !== "Allow") {
      throw new Error(
        `Refusing to use ${kindLabel} with unexpected Windows ACE type: ${targetPath}`,
      );
    }
    if (
      typeof ace.sid !== "string" ||
      !WINDOWS_SID_RE.test(ace.sid.trim()) ||
      typeof ace.rights !== "number" ||
      !Number.isInteger(ace.rights) ||
      ace.rights < -0x80000000 ||
      ace.rights > 0xffffffff
    ) {
      throw new Error(
        `Refusing to use ${kindLabel} with malformed Windows ACE entry: ${targetPath}`,
      );
    }
    const sidLower = ace.sid.trim().toLowerCase();
    if (trustedSids.has(sidLower)) {
      continue;
    }
    if (
      options.isDirectory &&
      sidLower === WINDOWS_CREATOR_OWNER_SID &&
      (ace.propagationFlags & WIN_PROP_INHERIT_ONLY) !== 0
    ) {
      // Inherit-only CREATOR OWNER template ACE grants no rights on the directory itself.
      continue;
    }
    const rights = ace.rights >>> 0;
    if ((rights & ~WIN_SAFE_NON_TRUSTED_RIGHTS) !== 0) {
      throw new Error(
        `Refusing to use ${kindLabel} granting unsafe Windows rights (0x${rights.toString(16)}) to untrusted SID "${ace.sid}": ${targetPath}`,
      );
    }
  }

  // Re-verify path identity immediately after ACL inspection to detect swaps during inspection.
  const postStat = lstatSync(targetPath);
  const expectedTypeOk = options.isDirectory
    ? !postStat.isSymbolicLink() && postStat.isDirectory()
    : !postStat.isSymbolicLink() && postStat.isFile();
  if (!expectedTypeOk || postStat.dev !== st.dev || postStat.ino !== st.ino) {
    throw new Error(
      `Refusing to use ${kindLabel} whose identity changed during Windows ACL verification: ${targetPath}`,
    );
  }
}

function captureInstallRoot(path: string, platform: NodeJS.Platform): Stats {
  const stat = lstatSync(path);
  if (stat.isSymbolicLink() || !stat.isDirectory()) {
    throw new Error(`Refusing to install cloudflared through non-directory or symlink: ${path}`);
  }
  if (platform !== "win32" && (stat.mode & 0o002) !== 0) {
    throw new Error(`Refusing to install cloudflared in world-writable directory: ${path}`);
  }
  return stat;
}

function assertInstallRootUnchanged(path: string, pinned: Stats, platform: NodeJS.Platform): void {
  if (!sameFileId(pinned, captureInstallRoot(path, platform))) {
    throw new Error(`Refusing to install cloudflared: installation root was replaced: ${path}`);
  }
}

interface ValidatedCloudflaredDirectories {
  workspaceDir: string;
  workspaceIdentity: Stats;
  peekfeedDir: string;
  peekfeedDev: number;
  peekfeedIno: number;
  binDir: string;
  binDev: number;
  binIno: number;
  winCtx: WindowsValidationContext;
}

function getCurrentUid(
  posixIdentityOverride?: { uid?: number },
  platform: NodeJS.Platform = process.platform,
): number | undefined {
  if (platform === "win32") {
    return undefined;
  }
  if (posixIdentityOverride?.uid !== undefined) {
    return posixIdentityOverride.uid;
  }
  return typeof process.getuid === "function" ? process.getuid() : undefined;
}

function assertSafePrivateInstallDirectory(
  dirPath: string,
  st: Stats,
  currentUid: number | undefined,
  winCtx?: WindowsValidationContext,
): void {
  if (st.isSymbolicLink() || !st.isDirectory()) {
    throw new Error(`Refusing to install cloudflared into non-directory or symlink: ${dirPath}`);
  }
  const platform = winCtx?.platform ?? process.platform;
  if (platform === "win32") {
    verifyWindowsCloudflaredPathAcl(
      dirPath,
      st,
      { isDirectory: true },
      winCtx ?? createWindowsValidationContext(),
    );
    return;
  }
  if (currentUid === undefined) {
    throw new Error(
      `Refusing to install cloudflared into directory without verified POSIX ownership: ${dirPath}`,
    );
  }
  if (st.uid !== currentUid) {
    throw new Error(
      `Refusing to install cloudflared into directory not owned by current user (uid ${currentUid}): ${dirPath}`,
    );
  }
  const mode = st.mode & 0o7777;
  if (mode !== 0o700) {
    if ((mode & 0o022) !== 0) {
      throw new Error(
        `Refusing to install cloudflared into group- or world-writable directory without strict 0700 permissions (got 0${mode.toString(8)}): ${dirPath}. Restrict permissions manually with chmod 0700.`,
      );
    }
    throw new Error(
      `Refusing to install cloudflared into directory without strict 0700 permissions (got 0${mode.toString(8)}): ${dirPath}`,
    );
  }
  if (platform === "darwin") {
    verifyDarwinCloudflaredPathAcl(
      dirPath,
      st,
      { isDirectory: true },
      winCtx ?? createWindowsValidationContext(),
    );
  }
}

/**
 * Safely tightens a pre-existing legacy `.peekfeed` / `.peekfeed/bin` directory (strictly exact
 * `0755` or `0750` created by an earlier installer under default umask `022`/`027`) to strict
 * `0700` in place via `O_DIRECTORY | O_NOFOLLOW` + `fchmod(fd, 0o700)`. Fails closed without
 * modifying permissions on symlinks, non-directories, foreign ownership, group/world-writable
 * (`0o022`) directories, read-only directories (e.g. `0555`/`0500`), or special mode bits.
 */
function migrateLegacyPrivateInstallDirectory(
  dirPath: string,
  initialStat: Stats,
  currentUid: number,
): Stats {
  if (initialStat.isSymbolicLink() || !initialStat.isDirectory()) {
    throw new Error(`Refusing to install cloudflared into non-directory or symlink: ${dirPath}`);
  }
  if (initialStat.uid !== currentUid) {
    throw new Error(
      `Refusing to install cloudflared into directory not owned by current user (uid ${currentUid}): ${dirPath}`,
    );
  }
  const initialMode = initialStat.mode & 0o7777;
  if (initialMode === 0o700) {
    return initialStat;
  }
  if ((initialMode & 0o022) !== 0) {
    throw new Error(
      `Refusing to install cloudflared into group- or world-writable directory without strict 0700 permissions (got 0${initialMode.toString(8)}): ${dirPath}. Restrict permissions manually with chmod 0700.`,
    );
  }
  if (!ALLOWED_LEGACY_INSTALL_DIR_MODES.has(initialMode)) {
    throw new Error(
      `Refusing to install cloudflared into directory without strict 0700 or legacy 0755/0750 permissions (got 0${initialMode.toString(8)}): ${dirPath}`,
    );
  }

  let fd: number | undefined;
  try {
    try {
      fd = openSync(
        dirPath,
        constants.O_RDONLY |
          (constants.O_DIRECTORY ?? 0) |
          (constants.O_NONBLOCK ?? 0) |
          (constants.O_NOFOLLOW ?? 0),
      );
    } catch (err) {
      const code = (err as NodeJS.ErrnoException)?.code;
      if (code === "ELOOP" || code === "ENOTDIR" || code === "EMLINK") {
        throw new Error(`Refusing to install cloudflared into non-directory or symlink: ${dirPath}`);
      }
      throw err;
    }

    const fdStat = fstatSync(fd);
    if (
      !fdStat.isDirectory() ||
      fdStat.dev !== initialStat.dev ||
      fdStat.ino !== initialStat.ino ||
      fdStat.uid !== currentUid
    ) {
      throw new Error(
        `Refusing to install cloudflared: directory identity changed before fchmod: ${dirPath}`,
      );
    }
    const fdMode = fdStat.mode & 0o7777;
    if ((fdMode & 0o022) !== 0) {
      throw new Error(
        `Refusing to install cloudflared into group- or world-writable directory without strict 0700 permissions (got 0${fdMode.toString(8)}): ${dirPath}. Restrict permissions manually with chmod 0700.`,
      );
    }
    if (fdMode !== 0o700 && !ALLOWED_LEGACY_INSTALL_DIR_MODES.has(fdMode)) {
      throw new Error(
        `Refusing to install cloudflared into directory without strict 0700 or legacy 0755/0750 permissions (got 0${fdMode.toString(8)}): ${dirPath}`,
      );
    }

    if (fdMode !== 0o700) {
      fchmodSync(fd, 0o700);
    }

    const postFdStat = fstatSync(fd);
    if (
      !postFdStat.isDirectory() ||
      postFdStat.dev !== initialStat.dev ||
      postFdStat.ino !== initialStat.ino ||
      postFdStat.uid !== currentUid ||
      (postFdStat.mode & 0o7777) !== 0o700
    ) {
      throw new Error(
        `Failed to tighten legacy cloudflared directory to strict 0700 permissions (got 0${(postFdStat.mode & 0o7777).toString(8)}): ${dirPath}`,
      );
    }

    // Re-verify path identity while fd stays open so the inode cannot be recycled.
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
        `Refusing to install cloudflared: directory identity or mode changed after fchmod: ${dirPath}`,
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

function assertSafeExistingWorkspaceBinary(
  binPath: string,
  st: Stats,
  currentUid: number | undefined,
  winCtx?: WindowsValidationContext,
): void {
  if (st.isSymbolicLink() || !st.isFile()) {
    throw new Error(
      `Refusing to use non-regular or symlinked workspace cloudflared binary: ${binPath}`,
    );
  }
  const platform = winCtx?.platform ?? process.platform;
  if (platform === "win32") {
    verifyWindowsCloudflaredPathAcl(
      binPath,
      st,
      { isDirectory: false },
      winCtx ?? createWindowsValidationContext(),
    );
    return;
  }
  if (currentUid === undefined) {
    throw new Error(
      `Refusing to use workspace cloudflared binary without verified POSIX ownership: ${binPath}`,
    );
  }
  if (st.uid !== currentUid) {
    throw new Error(
      `Refusing to use workspace cloudflared binary not owned by current user (uid ${currentUid}): ${binPath}`,
    );
  }
  const mode = st.mode & 0o7777;
  if ((mode & 0o022) !== 0) {
    throw new Error(
      `Refusing to use group- or world-writable workspace cloudflared binary (mode 0${mode.toString(8)}): ${binPath}`,
    );
  }
  if ((mode & 0o7000) !== 0) {
    throw new Error(
      `Refusing to use workspace cloudflared binary with special mode bits (mode 0${mode.toString(8)}): ${binPath}`,
    );
  }
  if (process.platform !== "win32") {
    if ((mode & 0o111) === 0) {
      throw new Error(
        `Refusing to use non-executable workspace cloudflared binary (mode 0${mode.toString(8)}): ${binPath}`,
      );
    }
    try {
      accessSync(binPath, constants.X_OK);
    } catch (err) {
      throw new Error(
        `Refusing to use non-executable workspace cloudflared binary (${(err as NodeJS.ErrnoException)?.code ?? "EACCES"}): ${binPath}`,
      );
    }
  }
  if (platform === "darwin") {
    verifyDarwinCloudflaredPathAcl(
      binPath,
      st,
      { isDirectory: false },
      winCtx ?? createWindowsValidationContext(),
    );
  }
}

function hasExistingPathEntry(targetPath: string): boolean {
  try {
    lstatSync(targetPath);
    return true;
  } catch (err) {
    const code = (err as NodeJS.ErrnoException)?.code;
    if (code === "ENOENT" || code === "ENOTDIR") {
      return false;
    }
    throw err;
  }
}

function hasExistingPathEntryQuiet(targetPath: string): boolean {
  try {
    lstatSync(targetPath);
    return true;
  } catch {
    return false;
  }
}

function validateExistingWorkspaceCloudflaredBinary(
  workspaceDir = process.cwd(),
  expectedBinPath?: string,
  posixIdentityOverride?: { uid?: number },
  options?: {
    migrateLegacyDirectories?: boolean;
    winCtx?: WindowsValidationContext;
  },
): string {
  const winCtx = options?.winCtx ?? createWindowsValidationContext();
  const wsDir = resolve(workspaceDir);
  const peekfeedDir = resolve(wsDir, ".peekfeed");
  const binDir = resolve(peekfeedDir, "bin");
  const binPath = expectedBinPath ?? getLocalCloudflaredPath(wsDir, winCtx.platform);
  const currentUid = getCurrentUid(posixIdentityOverride, winCtx.platform);
  const migrateLegacy = options?.migrateLegacyDirectories === true;
  const rootIdentity = captureInstallRoot(wsDir, winCtx.platform);

  let peekfeedStat: Stats;
  try {
    peekfeedStat = lstatSync(peekfeedDir);
  } catch (err) {
    throw new Error(
      `Refusing to use workspace cloudflared binary: parent directory unavailable (${(err as NodeJS.ErrnoException)?.code ?? "error"}): ${peekfeedDir}`,
    );
  }
  if (
    migrateLegacy &&
    currentUid !== undefined &&
    !peekfeedStat.isSymbolicLink() &&
    peekfeedStat.isDirectory() &&
    (peekfeedStat.mode & 0o7777) !== 0o700
  ) {
    peekfeedStat = migrateLegacyPrivateInstallDirectory(peekfeedDir, peekfeedStat, currentUid);
  }
  assertSafePrivateInstallDirectory(peekfeedDir, peekfeedStat, currentUid, winCtx);

  let binDirStat: Stats;
  try {
    binDirStat = lstatSync(binDir);
  } catch (err) {
    throw new Error(
      `Refusing to use workspace cloudflared binary: bin directory unavailable (${(err as NodeJS.ErrnoException)?.code ?? "error"}): ${binDir}`,
    );
  }
  if (
    migrateLegacy &&
    currentUid !== undefined &&
    !binDirStat.isSymbolicLink() &&
    binDirStat.isDirectory() &&
    (binDirStat.mode & 0o7777) !== 0o700
  ) {
    binDirStat = migrateLegacyPrivateInstallDirectory(binDir, binDirStat, currentUid);
  }
  assertSafePrivateInstallDirectory(binDir, binDirStat, currentUid, winCtx);

  let binFileStat: Stats;
  try {
    binFileStat = lstatSync(binPath);
  } catch (err) {
    throw new Error(
      `Refusing to use workspace cloudflared binary: file unavailable (${(err as NodeJS.ErrnoException)?.code ?? "error"}): ${binPath}`,
    );
  }
  assertSafeExistingWorkspaceBinary(binPath, binFileStat, currentUid, winCtx);

  // Re-verify ancestor directories and binary identity did not swap during validation.
  const recheckPeekfeedStat = lstatSync(peekfeedDir);
  assertSafePrivateInstallDirectory(peekfeedDir, recheckPeekfeedStat, currentUid, winCtx);
  if (recheckPeekfeedStat.dev !== peekfeedStat.dev || recheckPeekfeedStat.ino !== peekfeedStat.ino) {
    throw new Error(
      `Refusing to use workspace cloudflared binary: validated directory was replaced: ${peekfeedDir}`,
    );
  }

  const recheckBinDirStat = lstatSync(binDir);
  assertSafePrivateInstallDirectory(binDir, recheckBinDirStat, currentUid, winCtx);
  if (recheckBinDirStat.dev !== binDirStat.dev || recheckBinDirStat.ino !== binDirStat.ino) {
    throw new Error(
      `Refusing to use workspace cloudflared binary: validated bin directory was replaced: ${binDir}`,
    );
  }

  const recheckBinFileStat = lstatSync(binPath);
  assertSafeExistingWorkspaceBinary(binPath, recheckBinFileStat, currentUid, winCtx);
  if (recheckBinFileStat.dev !== binFileStat.dev || recheckBinFileStat.ino !== binFileStat.ino) {
    throw new Error(
      `Refusing to use workspace cloudflared binary: binary was replaced during validation: ${binPath}`,
    );
  }

  assertInstallRootUnchanged(wsDir, rootIdentity, winCtx.platform);
  return binPath;
}

function revalidateCloudflaredInstallDirectories(validated: ValidatedCloudflaredDirectories): void {
  assertInstallRootUnchanged(validated.workspaceDir, validated.workspaceIdentity, validated.winCtx.platform);
  const currentUid = getCurrentUid(undefined, validated.winCtx.platform);

  let peekfeedStat: Stats;
  try {
    peekfeedStat = lstatSync(validated.peekfeedDir);
  } catch (err) {
    throw new Error(
      `Refusing to install cloudflared: validated directory unavailable (${(err as NodeJS.ErrnoException)?.code ?? "error"}): ${validated.peekfeedDir}`,
    );
  }
  assertSafePrivateInstallDirectory(
    validated.peekfeedDir,
    peekfeedStat,
    currentUid,
    validated.winCtx,
  );
  if (peekfeedStat.dev !== validated.peekfeedDev || peekfeedStat.ino !== validated.peekfeedIno) {
    throw new Error(
      `Refusing to install cloudflared: validated directory was replaced: ${validated.peekfeedDir}`,
    );
  }

  let binStat: Stats;
  try {
    binStat = lstatSync(validated.binDir);
  } catch (err) {
    throw new Error(
      `Refusing to install cloudflared: validated bin directory unavailable (${(err as NodeJS.ErrnoException)?.code ?? "error"}): ${validated.binDir}`,
    );
  }
  assertSafePrivateInstallDirectory(validated.binDir, binStat, currentUid, validated.winCtx);
  if (binStat.dev !== validated.binDev || binStat.ino !== validated.binIno) {
    throw new Error(
      `Refusing to install cloudflared: validated bin directory was replaced: ${validated.binDir}`,
    );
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

function cleanupTemporaryCloudflaredFile(
  validated: ValidatedCloudflaredDirectories,
  tmpDest: string,
  expectedDev: number | undefined,
  expectedIno: number | undefined,
): void {
  try {
    revalidateCloudflaredInstallDirectories(validated);
    const st = lstatSync(tmpDest);
    if (st.isSymbolicLink() || !st.isFile()) {
      return;
    }
    if (expectedDev !== undefined && expectedIno !== undefined) {
      if (st.dev !== expectedDev || st.ino !== expectedIno) {
        return;
      }
    }
    const currentUid = getCurrentUid(undefined, validated.winCtx.platform);
    if (currentUid !== undefined && st.uid !== currentUid) {
      return;
    }
    unlinkSync(tmpDest);
  } catch {
    // Ignore cleanup errors (e.g. ENOENT or replaced directory/file).
  }
}

function ensureValidatedCloudflaredBinDirectories(
  workspaceDir = process.cwd(),
  hooks?: WindowsCloudflaredValidationHooks,
): ValidatedCloudflaredDirectories {
  const winCtx = createWindowsValidationContext(hooks);
  const wsDir = resolve(workspaceDir);
  if (!existsSync(wsDir)) {
    mkdirSync(wsDir, { recursive: true });
  }

  const workspaceIdentity = captureInstallRoot(wsDir, winCtx.platform);
  const currentUid = getCurrentUid(undefined, winCtx.platform);

  const peekfeedDir = resolve(wsDir, ".peekfeed");
  let createdPeekfeedDir = false;
  try {
    mkdirSync(peekfeedDir, { mode: 0o700 });
    createdPeekfeedDir = true;
  } catch (err) {
    if ((err as NodeJS.ErrnoException)?.code !== "EEXIST") {
      throw err;
    }
  }

  let peekfeedStat = lstatSync(peekfeedDir);
  if (peekfeedStat.isSymbolicLink() || !peekfeedStat.isDirectory()) {
    throw new Error(`Refusing to install cloudflared into non-directory or symlink: ${peekfeedDir}`);
  }
  if (winCtx.platform === "win32" && createdPeekfeedDir) {
    winCtx.enforcePrivateDirAcl(peekfeedDir);
    const postAclStat = lstatSync(peekfeedDir);
    if (
      postAclStat.isSymbolicLink() ||
      !postAclStat.isDirectory() ||
      postAclStat.dev !== peekfeedStat.dev ||
      postAclStat.ino !== peekfeedStat.ino
    ) {
      throw new Error(
        `Refusing to install cloudflared: directory identity changed during Windows ACL enforcement: ${peekfeedDir}`,
      );
    }
    peekfeedStat = postAclStat;
  } else if (currentUid !== undefined && (peekfeedStat.mode & 0o7777) !== 0o700) {
    peekfeedStat = createdPeekfeedDir
      ? normalizeNewlyCreatedPrivateDirectory(peekfeedDir, peekfeedStat, currentUid)
      : migrateLegacyPrivateInstallDirectory(peekfeedDir, peekfeedStat, currentUid);
  }
  assertSafePrivateInstallDirectory(peekfeedDir, peekfeedStat, currentUid, winCtx);

  const binDir = resolve(peekfeedDir, "bin");
  let createdBinDir = false;
  try {
    mkdirSync(binDir, { mode: 0o700 });
    createdBinDir = true;
  } catch (err) {
    if ((err as NodeJS.ErrnoException)?.code !== "EEXIST") {
      throw err;
    }
  }

  let binStat = lstatSync(binDir);
  if (binStat.isSymbolicLink() || !binStat.isDirectory()) {
    throw new Error(`Refusing to install cloudflared into non-directory or symlink: ${binDir}`);
  }
  if (winCtx.platform === "win32" && createdBinDir) {
    winCtx.enforcePrivateDirAcl(binDir);
    const postAclStat = lstatSync(binDir);
    if (
      postAclStat.isSymbolicLink() ||
      !postAclStat.isDirectory() ||
      postAclStat.dev !== binStat.dev ||
      postAclStat.ino !== binStat.ino
    ) {
      throw new Error(
        `Refusing to install cloudflared: bin directory identity changed during Windows ACL enforcement: ${binDir}`,
      );
    }
    binStat = postAclStat;
  } else if (currentUid !== undefined && (binStat.mode & 0o7777) !== 0o700) {
    binStat = createdBinDir
      ? normalizeNewlyCreatedPrivateDirectory(binDir, binStat, currentUid)
      : migrateLegacyPrivateInstallDirectory(binDir, binStat, currentUid);
  }
  assertSafePrivateInstallDirectory(binDir, binStat, currentUid, winCtx);

  // Re-verify `.peekfeed` did not change while creating/validating `bin`.
  const recheckPeekfeedStat = lstatSync(peekfeedDir);
  assertSafePrivateInstallDirectory(peekfeedDir, recheckPeekfeedStat, currentUid, winCtx);
  if (recheckPeekfeedStat.dev !== peekfeedStat.dev || recheckPeekfeedStat.ino !== peekfeedStat.ino) {
    throw new Error(
      `Refusing to install cloudflared: validated directory was replaced: ${peekfeedDir}`,
    );
  }

  assertInstallRootUnchanged(wsDir, workspaceIdentity, winCtx.platform);
  return {
    workspaceDir: wsDir,
    workspaceIdentity,
    peekfeedDir,
    peekfeedDev: peekfeedStat.dev,
    peekfeedIno: peekfeedStat.ino,
    binDir,
    binDev: binStat.dev,
    binIno: binStat.ino,
    winCtx,
  };
}

/**
 * Ensures `<workspaceDir>/.peekfeed/bin` exists while creating `<workspaceDir>/.peekfeed`
 * with strict private `0700` permissions (and stripping any inherited setgid/special bits
 * when newly created under a setgid parent) so subsequent `host.json` publication in the
 * same workspace remains compatible with strict `0700` validation.
 */
export function ensureCloudflaredBinDirectory(
  workspaceDir = process.cwd(),
  options?: WindowsCloudflaredValidationHooks,
): string {
  return ensureValidatedCloudflaredBinDirectories(workspaceDir, options).binDir;
}

export interface EnsureCloudflaredBinaryOptions extends ResolveCloudflaredBinaryOptions {
  signal?: AbortSignal;
  onBeforeStage?: () => void;
  onLog?: (msg: string) => void;
  /** Optional custom fetch implementation (for deterministic synthetic tests). */
  fetchImpl?: typeof fetch;
  /** @internal Optional override for the temporary filename inside `.peekfeed/bin` (for deterministic tests). */
  tempFileName?: string;
  /** @internal Optional download URL override (for deterministic cross-platform tests). */
  downloadUrlOverride?: string;
  /** @internal Optional hook invoked after closing the staged temp file and before final revalidation + `renameSync`. */
  onBeforeRename?: (stage: { tmpDest: string; dest: string; binDir: string }) => void;
  /** @internal Optional override for POSIX uid checks (for deterministic synthetic tests). */
  posixIdentityOverride?: { uid?: number };
}

/**
 * Downloads the official cloudflared binary into `<workspaceDir>/.peekfeed/bin/cloudflared`
 * (gitignored, repo-local) without touching global system directories.
 */
export async function ensureCloudflaredBinary(
  options: EnsureCloudflaredBinaryOptions = {},
): Promise<string> {
  options.signal?.throwIfAborted();
  const winCtx = createWindowsValidationContext(options);
  const platform = winCtx.platform;
  const localBin = getLocalCloudflaredPath(options.workspaceDir, platform);
  if (hasExistingPathEntry(localBin)) {
    return validateExistingWorkspaceCloudflaredBinary(
      options.workspaceDir,
      localBin,
      options.posixIdentityOverride,
      { migrateLegacyDirectories: true, winCtx },
    );
  }

  const discoveryMatcher = buildUntrustedDiscoveryMatcher({
    workspaceDir: options.workspaceDir,
    untrustedWorkspaceDirs: [
      ...(options.untrustedWorkspaceDirs ?? []),
      ...(options.excludeDirs ?? []),
      ...(options.targetWorkspaceDir ? [options.targetWorkspaceDir] : []),
    ],
    platform,
  });
  const existingOnPath = resolveCloudflaredBinaryOnPath(discoveryMatcher, platform);
  if (existingOnPath) {
    return existingOnPath;
  }

  const url = options.downloadUrlOverride ?? getCloudflaredDownloadUrl(platform);
  if (url.endsWith(".tgz")) {
    throw new Error(
      `Please install cloudflared via Homebrew (brew install cloudflared) on macOS, or place the binary at ${getLocalCloudflaredPath(options.workspaceDir, platform)}.`,
    );
  }

  const validatedDirs = ensureValidatedCloudflaredBinDirectories(options.workspaceDir, options);
  const binName = platform === "win32" ? "cloudflared.exe" : "cloudflared";
  const dest = resolve(validatedDirs.binDir, binName);

  options.onLog?.(`[peekfeed] Downloading cloudflared to ${dest}...`);
  const fetchFn = options.fetchImpl ?? fetch;
  const res = await fetchFn(url, { redirect: "follow", signal: options.signal });
  if (!res.ok) {
    throw new Error(`Failed to download cloudflared (${res.status} ${res.statusText})`);
  }

  const bytes = new Uint8Array(await res.arrayBuffer());
  options.onBeforeStage?.();
  options.signal?.throwIfAborted();

  // Revalidate `.peekfeed` and `.peekfeed/bin` after the async download completes (zero awaits below).
  revalidateCloudflaredInstallDirectories(validatedDirs);

  const tmpName =
    options.tempFileName ?? `.cloudflared.tmp.${process.pid}.${randomBytes(16).toString("hex")}`;
  if (
    !tmpName ||
    tmpName.includes("/") ||
    tmpName.includes("\\") ||
    tmpName === "." ||
    tmpName === ".."
  ) {
    throw new Error(`Invalid temporary cloudflared filename: ${tmpName}`);
  }
  // A private staging directory protects the in-progress executable on POSIX.
  // The explicit test filename still exercises collisions in the install directory.
  const stageDir = platform !== "win32" && options.tempFileName === undefined
    ? mkdtempSync(resolve(validatedDirs.binDir, ".cloudflared-stage-"))
    : undefined;
  const tmpDest = resolve(stageDir ?? validatedDirs.binDir, tmpName);
  const currentUid = getCurrentUid(undefined, platform);
  let stageIdentity: Stats | undefined;
  const verifyStage = () => {
    if (!stageDir || !stageIdentity) return;
    const stat = lstatSync(stageDir);
    if (stat.isSymbolicLink() || !stat.isDirectory() || !sameFileId(stat, stageIdentity) ||
      (stat.mode & 0o7777) !== 0o700 || stat.uid !== currentUid) {
      throw new Error(`Refusing to use temporary cloudflared directory whose identity or permissions changed: ${stageDir}`);
    }
  };

  let fd: number | undefined;
  let tmpCreated = false;
  let tmpDev: number | undefined;
  let tmpIno: number | undefined;
  let renamed = false;

  try {
    if (stageDir) {
      stageIdentity = lstatSync(stageDir);
      verifyStage();
    }
    try {
      fd = openSync(
        tmpDest,
        constants.O_WRONLY | constants.O_CREAT | constants.O_EXCL | (constants.O_NOFOLLOW ?? 0),
        0o700,
      );
      tmpCreated = true;

      const fdStat = fstatSync(fd);
      if (!fdStat.isFile() || (currentUid !== undefined && fdStat.uid !== currentUid)) {
        throw new Error(`Refusing to use non-regular temporary cloudflared file: ${tmpDest}`);
      }
      tmpDev = fdStat.dev;
      tmpIno = fdStat.ino;

      const payload = Buffer.from(bytes.buffer, bytes.byteOffset, bytes.byteLength);
      writeAllSync(fd, payload, "cloudflared binary");

      if (platform !== "win32") {
        fchmodSync(fd, 0o755);
        const chmodStat = fstatSync(fd);
        if (
          !chmodStat.isFile() ||
          chmodStat.dev !== tmpDev ||
          chmodStat.ino !== tmpIno ||
          (currentUid !== undefined && chmodStat.uid !== currentUid) ||
          (chmodStat.mode & 0o7777) !== 0o755
        ) {
          throw new Error(
            `Failed to set executable permissions on temporary cloudflared binary: ${tmpDest}`,
          );
        }
      }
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

    if (tmpDev === undefined || tmpIno === undefined) {
      throw new Error(`Failed to stat temporary cloudflared binary: ${tmpDest}`);
    }

    if (options.onBeforeRename) {
      options.onBeforeRename({ tmpDest, dest, binDir: validatedDirs.binDir });
    }
    options.signal?.throwIfAborted();

    // Re-check `.peekfeed`, `.peekfeed/bin`, and staged temp file identity/ACLs right before renameSync.
    revalidateCloudflaredInstallDirectories(validatedDirs);
    verifyStage();
    const tmpPathStat = lstatSync(tmpDest);
    if (
      tmpPathStat.isSymbolicLink() ||
      !tmpPathStat.isFile() ||
      tmpPathStat.dev !== tmpDev ||
      tmpPathStat.ino !== tmpIno ||
      (currentUid !== undefined && tmpPathStat.uid !== currentUid)
    ) {
      throw new Error(
        `Refusing to publish temporary cloudflared binary whose identity changed: ${tmpDest}`,
      );
    }
    if (platform === "win32") {
      verifyWindowsCloudflaredPathAcl(
        tmpDest,
        tmpPathStat,
        { isDirectory: false },
        validatedDirs.winCtx,
      );
      // Confirm directory identities did not swap while inspecting the staged executable's ACL.
      const finalPeekfeedStat = lstatSync(validatedDirs.peekfeedDir);
      const finalBinStat = lstatSync(validatedDirs.binDir);
      if (
        finalPeekfeedStat.isSymbolicLink() ||
        !finalPeekfeedStat.isDirectory() ||
        finalPeekfeedStat.dev !== validatedDirs.peekfeedDev ||
        finalPeekfeedStat.ino !== validatedDirs.peekfeedIno ||
        finalBinStat.isSymbolicLink() ||
        !finalBinStat.isDirectory() ||
        finalBinStat.dev !== validatedDirs.binDev ||
        finalBinStat.ino !== validatedDirs.binIno
      ) {
        throw new Error(
          `Refusing to publish temporary cloudflared binary: validated install directory changed before rename: ${tmpDest}`,
        );
      }
    } else {
      if ((tmpPathStat.mode & 0o7777) !== 0o755) {
        throw new Error(
          `Refusing to publish temporary cloudflared binary whose permissions changed: ${tmpDest}`,
        );
      }
      if (platform === "darwin") {
        verifyDarwinCloudflaredPathAcl(
          tmpDest,
          tmpPathStat,
          { isDirectory: false },
          validatedDirs.winCtx,
        );
        const finalPeekfeedStat = lstatSync(validatedDirs.peekfeedDir);
        const finalBinStat = lstatSync(validatedDirs.binDir);
        if (
          finalPeekfeedStat.isSymbolicLink() ||
          !finalPeekfeedStat.isDirectory() ||
          finalPeekfeedStat.dev !== validatedDirs.peekfeedDev ||
          finalPeekfeedStat.ino !== validatedDirs.peekfeedIno ||
          (currentUid !== undefined && finalPeekfeedStat.uid !== currentUid) ||
          (finalPeekfeedStat.mode & 0o7777) !== 0o700 ||
          finalBinStat.isSymbolicLink() ||
          !finalBinStat.isDirectory() ||
          finalBinStat.dev !== validatedDirs.binDev ||
          finalBinStat.ino !== validatedDirs.binIno ||
          (currentUid !== undefined && finalBinStat.uid !== currentUid) ||
          (finalBinStat.mode & 0o7777) !== 0o700
        ) {
          throw new Error(
            `Refusing to publish temporary cloudflared binary: validated install directory changed before rename: ${tmpDest}`,
          );
        }
      }
    }

    assertInstallRootUnchanged(validatedDirs.workspaceDir, validatedDirs.workspaceIdentity, platform);
    verifyStage();
    const finalFileStat = lstatSync(tmpDest);
    if (finalFileStat.isSymbolicLink() || !finalFileStat.isFile() || !sameFileId(finalFileStat, tmpPathStat)) {
      throw new Error(`Refusing to publish temporary cloudflared binary whose identity changed: ${tmpDest}`);
    }
    try {
      if (lstatSync(dest).isSymbolicLink()) {
        throw new Error(`Refusing to overwrite symlink destination: ${dest}`);
      }
    } catch (error) {
      if ((error as NodeJS.ErrnoException).code !== "ENOENT") throw error;
    }
    renameSync(tmpDest, dest);
    renamed = true;
  } finally {
    try {
      if (stageDir) {
        revalidateCloudflaredInstallDirectories(validatedDirs);
        verifyStage();
      }
      if (tmpCreated && !renamed) {
        cleanupTemporaryCloudflaredFile(validatedDirs, tmpDest, tmpDev, tmpIno);
      }
      if (stageDir && stageIdentity) rmdirSync(stageDir);
    } catch {
      // Leave replaced or non-empty staging paths untouched.
    }
  }

  options.onLog?.(`[peekfeed] cloudflared ready at ${dest}`);
  return dest;
}

function findLastTokenBreak(text: string): number {
  for (let i = text.length - 1; i >= 0; i -= 1) {
    if (CF_TOKEN_BREAK_RE.test(text[i]!)) {
      return i;
    }
  }
  return -1;
}

function computeTrailingActiveOuterUrl(
  droppedSegment: string,
  priorPrefix: string,
  priorActiveOuterUrl: boolean,
): boolean {
  const cleanSegment = droppedSegment.replace(CF_ANSI_CSI_RE, "");
  const lastBreak = findLastTokenBreak(cleanSegment);
  if (lastBreak !== -1) {
    return CF_OUTER_URL_SCHEME_RE.test(cleanSegment.slice(lastBreak + 1));
  }
  if (priorActiveOuterUrl) {
    return true;
  }
  const cleanPrior = priorPrefix.replace(CF_ANSI_CSI_RE, "");
  const priorBreak = findLastTokenBreak(cleanPrior);
  const combined =
    (priorBreak === -1 ? cleanPrior : cleanPrior.slice(priorBreak + 1)) + cleanSegment;
  return CF_OUTER_URL_SCHEME_RE.test(combined);
}

function hasValidTryCloudflareLeftBoundary(
  text: string,
  matchIndex: number,
  priorPrefix: string,
  priorActiveOuterUrl = false,
): boolean {
  if (matchIndex === 0 && priorPrefix.length === 0) {
    return !priorActiveOuterUrl;
  }
  const rawBefore = priorPrefix + text.slice(0, matchIndex);
  if (rawBefore.length === 0) {
    return !priorActiveOuterUrl;
  }
  const endsWithAnsi = CF_ANSI_CSI_SUFFIX_RE.test(rawBefore);
  if (!CF_LEFT_DELIMITER_RE.test(rawBefore[rawBefore.length - 1]!) && !endsWithAnsi) {
    return false;
  }
  const cleanBefore = rawBefore.replace(CF_ANSI_CSI_RE, "");
  if (cleanBefore.length === 0) {
    return !priorActiveOuterUrl;
  }
  // Immediately preceded by whitespace or a control character: always a standalone token.
  if (CF_HARD_LEFT_BREAK_RE.test(cleanBefore[cleanBefore.length - 1]!)) {
    return true;
  }
  // Preceded by non-whitespace framing (e.g. `(`, `[`, `{`, `"`, `|`, `<`, or ANSI):
  // reject if embedded inside an active outer http(s):// URL token without an intervening break.
  const checkPrefix = endsWithAnsi ? cleanBefore : cleanBefore.slice(0, -1);
  const lastBreak = findLastTokenBreak(checkPrefix);
  const tokenHead = lastBreak === -1 ? checkPrefix : checkPrefix.slice(lastBreak + 1);
  if (CF_OUTER_URL_SCHEME_RE.test(tokenHead)) {
    return false;
  }
  if (lastBreak === -1 && priorActiveOuterUrl) {
    return false;
  }
  return true;
}

function scanTryCloudflareUrl(
  text: string,
  priorPrefix = "",
  priorActiveOuterUrl = false,
): {
  delimited?: string;
  pendingAtEnd?: string;
} {
  TRY_CLOUDFLARE_URL_RE.lastIndex = 0;
  let pendingAtEnd: string | undefined;
  for (const m of text.matchAll(TRY_CLOUDFLARE_URL_RE)) {
    if (!m[0] || m.index === undefined) continue;
    if (!hasValidTryCloudflareLeftBoundary(text, m.index, priorPrefix, priorActiveOuterUrl)) continue;
    const candidate = m[0];
    const trailing = text.slice(m.index + candidate.length);
    if (CF_HARD_DELIMITER_RE.test(trailing)) {
      return { delimited: candidate };
    }
    if (trailing.length === 0 || CF_TRAILING_SOFT_PUNCT_RE.test(trailing)) {
      pendingAtEnd = candidate;
    }
  }
  return { pendingAtEnd };
}

export function extractTryCloudflareUrl(output: string): string | undefined {
  const { delimited, pendingAtEnd } = scanTryCloudflareUrl(output);
  return delimited ?? pendingAtEnd;
}

function hasChildExited(child: ChildProcess): boolean {
  return child.exitCode != null || Boolean(child.signalCode);
}

function isEsrchError(err: unknown): boolean {
  return (
    typeof err === "object" &&
    err !== null &&
    "code" in err &&
    (err as { code?: unknown }).code === "ESRCH"
  );
}

function probeChildAbsent(
  pid: number,
  killFn: (pid: number, signal?: NodeJS.Signals | number) => unknown,
): boolean {
  try {
    killFn(pid, 0);
    return false;
  } catch (err) {
    if (isEsrchError(err)) {
      return true;
    }
    throw err;
  }
}

function destroyStdio(child: ChildProcess): void {
  const streams = new Set<unknown>([
    child.stdout,
    child.stderr,
    child.stdin,
    ...(Array.isArray(child.stdio) ? child.stdio : []),
  ]);
  for (const stream of streams) {
    try {
      if (stream && typeof (stream as { destroy?: () => void }).destroy === "function") {
        (stream as { destroy: () => void }).destroy();
      }
    } catch {
      // ignore
    }
  }
}

const CF_POLL_MS = 25;

export interface TerminateCloudflaredOptions {
  termGraceMs?: number;
  killGraceMs?: number;
  killWaitMs?: number;
  killImpl?: (pid: number, signal?: NodeJS.Signals | number) => unknown;
  /** When true, allows process.kill(pid, 0) liveness probes if no custom killImpl was supplied. */
  probeProcess?: boolean;
  /** Optional external exited-state predicate (e.g. when a fake child emitted close without exitCode). */
  isExited?: () => boolean;
}

const terminatingChildren = new WeakMap<ChildProcess, Promise<void>>();

export function terminateChild(
  child: ChildProcess,
  options: TerminateCloudflaredOptions = {},
): Promise<void> {
  const existing = terminatingChildren.get(child);
  if (existing) {
    return existing;
  }

  const termGraceMs = options.termGraceMs ?? TERM_GRACE_MS;
  const killGraceMs = options.killGraceMs ?? options.killWaitMs ?? KILL_GRACE_MS;
  const probeFn = options.killImpl ?? (options.probeProcess ? process.kill : undefined);
  const spawned = child.pid !== undefined;
  const checkExited = () => hasChildExited(child) || Boolean(options.isExited?.());

  const promise = new Promise<void>((resolveDone, rejectDone) => {
    if (checkExited()) {
      resolveDone();
      return;
    }

    let settled = false;
    let forceTimer: ReturnType<typeof setTimeout> | undefined;
    let killTimer: ReturnType<typeof setTimeout> | undefined;
    let pollInterval: ReturnType<typeof setInterval> | undefined;

    const cleanup = () => {
      if (forceTimer !== undefined) {
        clearTimeout(forceTimer);
        forceTimer = undefined;
      }
      if (killTimer !== undefined) {
        clearTimeout(killTimer);
        killTimer = undefined;
      }
      if (pollInterval !== undefined) {
        clearInterval(pollInterval);
        pollInterval = undefined;
      }
      child.removeListener?.("exit", onExit);
      child.removeListener?.("close", onExit);
    };

    const resolveClean = () => {
      if (settled) return;
      settled = true;
      cleanup();
      resolveDone();
    };

    const rejectFailure = (err: Error) => {
      if (settled) return;
      settled = true;
      cleanup();
      rejectDone(err);
    };

    const onExit = () => {
      resolveClean();
    };

    const handleSignalFailure = (signal: NodeJS.Signals, err?: unknown) => {
      if (checkExited()) {
        resolveClean();
        return;
      }
      if (!spawned) {
        // Child never spawned (pid === undefined, e.g. ENOENT spawn error): no OS process to kill.
        resolveClean();
        return;
      }
      if (err !== undefined && isEsrchError(err)) {
        resolveClean();
        return;
      }
      if (err === undefined && probeFn && child.pid !== undefined) {
        try {
          if (probeChildAbsent(child.pid, probeFn)) {
            resolveClean();
            return;
          }
        } catch (probeErr) {
          const detail = probeErr instanceof Error ? probeErr.message : String(probeErr);
          rejectFailure(
            new Error(`Failed to send ${signal} to cloudflared process (pid=${child.pid}): ${detail}`),
          );
          return;
        }
      }
      const detail =
        err instanceof Error
          ? err.message
          : err !== undefined
            ? String(err)
            : `kill returned false (${signal} did not succeed and child is still alive)`;
      rejectFailure(
        new Error(`Failed to send ${signal} to cloudflared process (pid=${child.pid}): ${detail}`),
      );
    };

    child.once("exit", onExit);
    child.once("close", onExit);

    forceTimer = setTimeout(() => {
      forceTimer = undefined;
      if (hasChildExited(child)) {
        resolveClean();
        return;
      }
      let killSignaled: boolean | undefined;
      try {
        killSignaled = child.kill("SIGKILL");
      } catch (err) {
        handleSignalFailure("SIGKILL", err);
        return;
      }
      if (hasChildExited(child)) {
        resolveClean();
        return;
      }
      if (killSignaled === false) {
        handleSignalFailure("SIGKILL");
        return;
      }
      if (probeFn && child.pid !== undefined) {
        const checkAbsence = () => {
          if (settled) return;
          if (hasChildExited(child)) {
            resolveClean();
            return;
          }
          try {
            if (probeChildAbsent(child.pid!, probeFn)) {
              resolveClean();
            }
          } catch (probeErr) {
            const detail = probeErr instanceof Error ? probeErr.message : String(probeErr);
            rejectFailure(new Error(`Failed to confirm cloudflared termination: ${detail}`));
          }
        };
        checkAbsence();
        if (settled) return;
        pollInterval = setInterval(checkAbsence, CF_POLL_MS);
      }
      killTimer = setTimeout(() => {
        killTimer = undefined;
        if (hasChildExited(child)) {
          resolveClean();
          return;
        }
        if (probeFn && child.pid !== undefined) {
          try {
            if (probeChildAbsent(child.pid, probeFn)) {
              resolveClean();
              return;
            }
          } catch (probeErr) {
            const detail = probeErr instanceof Error ? probeErr.message : String(probeErr);
            rejectFailure(new Error(`Failed to confirm cloudflared termination: ${detail}`));
            return;
          }
        }
        rejectFailure(
          new Error(
            `Failed to confirm cloudflared process termination after SIGKILL: child remained alive after SIGKILL${child.pid !== undefined ? ` (pid=${child.pid})` : ""}`,
          ),
        );
      }, killGraceMs);
    }, termGraceMs);

    let termSignaled: boolean | undefined;
    try {
      termSignaled = child.kill("SIGTERM");
    } catch (err) {
      handleSignalFailure("SIGTERM", err);
      return;
    }

    if (hasChildExited(child)) {
      resolveClean();
      return;
    }
    if (termSignaled === false) {
      handleSignalFailure("SIGTERM");
    }
  });

  const wrapped = promise.then(
    () => {
      destroyStdio(child);
    },
    (err) => {
      destroyStdio(child);
      // Clear cached promise on failure so callers can retry close()/terminateChild().
      if (terminatingChildren.get(child) === wrapped) {
        terminatingChildren.delete(child);
      }
      throw err;
    },
  );

  terminatingChildren.set(child, wrapped);
  return wrapped;
}

export function terminateCloudflaredChild(
  child: ChildProcess,
  opts: TerminateCloudflaredOptions = {},
): Promise<void> {
  return terminateChild(child, {
    ...opts,
    probeProcess: opts.probeProcess ?? true,
  });
}

function isPromiseLike(value: unknown): value is PromiseLike<unknown> {
  return (
    value !== null &&
    (typeof value === "object" || typeof value === "function") &&
    typeof (value as PromiseLike<unknown>).then === "function"
  );
}

function destroyChildStdio(child: ChildProcess): void {
  const streams = new Set<unknown>([
    child.stdout,
    child.stderr,
    child.stdin,
    ...(Array.isArray(child.stdio) ? child.stdio : []),
  ]);
  for (const stream of streams) {
    try {
      if (stream && typeof (stream as { destroy?: () => void }).destroy === "function") {
        (stream as { destroy: () => void }).destroy();
      }
    } catch {
      // ignore
    }
  }
}

function isErrnoCode(err: unknown, code: string): boolean {
  return (err as NodeJS.ErrnoException | null | undefined)?.code === code;
}

function isPidGone(pid: number, killProcess: typeof process.kill = process.kill): boolean {
  try {
    killProcess(pid, 0);
    return false;
  } catch (err) {
    return isErrnoCode(err, "ESRCH");
  }
}

function isProcessGroupGone(pid: number, killProcess: typeof process.kill = process.kill): boolean {
  try {
    killProcess(-pid, 0);
    return false;
  } catch (err) {
    return isErrnoCode(err, "ESRCH");
  }
}

async function terminateCloudflaredGroup(
  child: ChildProcess,
  options: {
    detached: boolean;
    termGraceMs?: number;
    killWaitMs?: number;
    processKillImpl?: typeof process.kill;
    hasExited?: () => boolean;
    isProcessGroupConfirmedGone?: () => boolean;
    markProcessGroupGone?: () => void;
  },
): Promise<void> {
  const termGraceMs = options.termGraceMs ?? DEFAULT_TERM_GRACE_MS;
  const killWaitMs = options.killWaitMs ?? DEFAULT_KILL_WAIT_MS;
  const killProcess = options.processKillImpl ?? process.kill;
  const pid = child.pid;
  // Require pid > 1 so POSIX kill(-pid, ...) can never target -1 (all user processes).
  const canSignalPid = pid !== undefined && Number.isInteger(pid) && pid > 1 && pid !== process.pid;
  let sawExit =
    Boolean(options.hasExited?.()) || child.exitCode !== null || Boolean(child.signalCode);
  let groupConfirmedGone = Boolean(options.isProcessGroupConfirmedGone?.());

  const markGroupGone = () => {
    groupConfirmedGone = true;
    options.markProcessGroupGone?.();
  };

  const hasChildExited = (): boolean =>
    sawExit ||
    Boolean(options.hasExited?.()) ||
    child.exitCode !== null ||
    Boolean(child.signalCode);

  const onExit = () => {
    sawExit = true;
    if (
      options.detached &&
      canSignalPid &&
      !groupConfirmedGone &&
      isProcessGroupGone(pid, killProcess)
    ) {
      markGroupGone();
    }
  };
  const onClose = (code: number | null, signal: NodeJS.Signals | null) => {
    if (code !== null || signal !== null) {
      onExit();
    }
  };
  child.on("exit", onExit);
  child.on("close", onClose);

  const isTerminated = (): boolean => {
    const exited = hasChildExited();
    if (canSignalPid) {
      if (options.detached) {
        if (!groupConfirmedGone && options.isProcessGroupConfirmedGone?.()) {
          groupConfirmedGone = true;
        }
        // Once the child exited and its original process group was confirmed gone, retire the
        // numeric PGID so subsequent close() calls never probe or signal a reused PGID.
        if (exited && groupConfirmedGone) {
          return true;
        }
        if (!groupConfirmedGone && isProcessGroupGone(pid, killProcess)) {
          markGroupGone();
        }
        return groupConfirmedGone && (exited || isPidGone(pid, killProcess));
      }
      if (exited) {
        return true;
      }
      return isPidGone(pid, killProcess);
    }
    return exited;
  };

  const sendSignal = (
    signal: NodeJS.Signals,
  ): { signalError?: unknown; ownershipLost?: boolean } => {
    const exited = hasChildExited();
    let groupSignalled = false;
    let signalError: unknown;
    if (options.detached && canSignalPid && !groupConfirmedGone) {
      if (exited) {
        // Once the detached leader has exited, this numeric PGID is no longer pinned by a
        // live child we own (a surviving descendant could exit and the OS could recycle the
        // PGID). Perform only a non-destructive probe; never send SIGTERM/SIGKILL to `-pid`.
        if (isProcessGroupGone(pid, killProcess)) {
          markGroupGone();
          return {};
        }
        return { ownershipLost: true };
      }
      try {
        killProcess(-pid, signal);
        groupSignalled = true;
      } catch (err) {
        if (isErrnoCode(err, "ESRCH")) {
          markGroupGone();
        } else {
          signalError = err;
        }
      }
    }
    if (!exited && (!groupSignalled || signal === "SIGKILL")) {
      try {
        const signaled = child.kill(signal);
        if (!signaled && !hasChildExited() && (!canSignalPid || !isPidGone(pid, killProcess))) {
          signalError ??= new Error(
            `Failed to terminate cloudflared process (${signal} did not succeed and child is still alive)`,
          );
        }
      } catch (err) {
        if (!isErrnoCode(err, "ESRCH")) {
          signalError ??= err;
        }
      }
    }
    return { signalError };
  };

  const waitUntilTerminated = (timeoutMs: number): Promise<boolean> => {
    if (isTerminated()) {
      return Promise.resolve(true);
    }
    return new Promise((resolveWait) => {
      let settled = false;
      const deadline = Date.now() + timeoutMs;
      let pollTimer: ReturnType<typeof setInterval> | undefined;
      let timeoutTimer: ReturnType<typeof setTimeout> | undefined;

      const finish = (ok: boolean) => {
        if (settled) return;
        settled = true;
        if (pollTimer !== undefined) clearInterval(pollTimer);
        if (timeoutTimer !== undefined) clearTimeout(timeoutTimer);
        child.off("exit", check);
        child.off("close", checkClose);
        resolveWait(ok);
      };

      const check = () => {
        if (isTerminated()) {
          finish(true);
        } else if (Date.now() >= deadline) {
          finish(false);
        }
      };

      const checkClose = (code: number | null, signal: NodeJS.Signals | null) => {
        if (code !== null || signal !== null) {
          sawExit = true;
        }
        check();
      };

      child.on("exit", check);
      child.on("close", checkClose);
      pollTimer = setInterval(check, TERMINATE_POLL_MS);
      timeoutTimer = setTimeout(() => finish(isTerminated()), timeoutMs);
    });
  };

  try {
    if (hasChildExited() && isTerminated()) {
      return;
    }

    const termResult = sendSignal("SIGTERM");
    if (termResult.ownershipLost) {
      throw new TunnelTerminationError(
        `Cannot safely terminate cloudflared process group (pgid=${pid}): leader already exited and process group ownership can no longer be verified`,
      );
    }
    if (!termResult.signalError && (await waitUntilTerminated(termGraceMs))) {
      return;
    }

    const killResult = sendSignal("SIGKILL");
    if (killResult.ownershipLost) {
      throw new TunnelTerminationError(
        `Cannot safely terminate cloudflared process group (pgid=${pid}): leader already exited and process group ownership can no longer be verified`,
        termResult.signalError ? { cause: termResult.signalError } : undefined,
      );
    }
    const signalError = killResult.signalError ?? termResult.signalError;
    if (signalError) {
      throw new TunnelTerminationError(
        `Failed to terminate cloudflared process${canSignalPid ? ` (pid=${pid})` : ""}: ${
          signalError instanceof Error ? signalError.message : String(signalError)
        }`,
        { cause: signalError },
      );
    }
    if (await waitUntilTerminated(killWaitMs)) {
      return;
    }

    throw new TunnelTerminationError(
      `Failed to terminate cloudflared process${canSignalPid ? ` (pid=${pid})` : ""}: child remained alive after SIGKILL`,
    );
  } finally {
    child.off("exit", onExit);
    child.off("close", onClose);
    destroyChildStdio(child);
  }
}

function buildCombinedTeardownError(
  primaryErr: unknown,
  teardownErr: unknown,
  retryCleanup: () => Promise<void>,
): TunnelTerminationError {
  const primaryMsg = primaryErr instanceof Error ? primaryErr.message : String(primaryErr);
  const teardownMsg = teardownErr instanceof Error ? teardownErr.message : String(teardownErr);
  return new TunnelTerminationError(`${primaryMsg}\n${teardownMsg}`, {
    cause: primaryErr,
    retryClose: retryCleanup,
    teardownError: teardownErr,
  });
}

async function failWithChildTeardown(
  err: unknown,
  cleanupChild: () => Promise<void>,
): Promise<never> {
  try {
    await cleanupChild();
  } catch (teardownErr) {
    throw buildCombinedTeardownError(err, teardownErr, cleanupChild);
  }
  throw err;
}

/**
 * Ephemeral Cloudflare Quick Tunnel adapter (`cloudflared tunnel --url ...`).
 * No account required, HTTPS/WSS out of the box, zero central persistence.
 */
export class CloudflareTunnelAdapter implements StreamTransportAdapter {
  readonly mode = "local_tunnel" as const;
  private readonly options: CloudflareTunnelOptions;

  constructor(options: CloudflareTunnelOptions = {}) {
    this.options = options;
  }

  async start(params: {
    localPort: number;
    streamId: string;
    expectedLocalPort?: number;
    signal?: AbortSignal;
    onSpawnedCleanup?: (cleanup: () => Promise<void>) => void | Promise<void>;
    onPendingHandle?: (handle: PendingTransportHandle) => void | Promise<void>;
  }): Promise<TransportHandle> {
    assertAllowedLocalPort(
      params.localPort,
      this.options.expectedLocalPort,
      params.expectedLocalPort,
    );
    if (params.signal?.aborted) {
      throw createAbortError(params.signal.reason);
    }
    const platform = this.options.platformOverride ?? process.platform;
    const discovery = { ...this.options, platformOverride: platform };
    const bin = resolveCloudflaredBinary(discovery);

    if (!bin) {
      if (this.options.binaryPath !== undefined) {
        throw new Error(
          `Explicit cloudflared binaryPath is not an executable file: ${this.options.binaryPath}`,
        );
      }
      throw new Error(
        `cloudflared not found on PATH or at ${getLocalCloudflaredPath(this.options.workspaceDir)}. Run with --install-tunnel or install cloudflared.`,
      );
    }

    const args = [
      "tunnel",
      "--no-autoupdate",
      "--url",
      `http://127.0.0.1:${params.localPort}`,
    ];
    if (this.options.protocol) {
      args.push("--protocol", this.options.protocol);
    }

    const detached = platform !== "win32";
    const spawnFn = this.options.spawnImpl ?? spawn;
    const child = spawnFn(bin, args, {
      stdio: ["ignore", "pipe", "pipe"],
      detached,
    });
    const pid = child.pid;
    const canSignalPid =
      pid !== undefined && Number.isInteger(pid) && pid > 1 && pid !== process.pid;
    const killProcess = this.options.processKillImpl ?? process.kill;
    const terminateOptions = this.options.terminateOptions;
    const simpleKillImpl = terminateOptions?.killImpl ?? this.options.killImpl;
    const useSimpleKillImpl = !this.options.processKillImpl &&
      (Boolean(simpleKillImpl) || Boolean(this.options.spawnImpl && child.pid !== undefined));
    let spawnFailed = false;
    let childExited = child.exitCode !== null || Boolean(child.signalCode);
    let processGroupConfirmedGone =
      !useSimpleKillImpl &&
      detached &&
      childExited &&
      canSignalPid &&
      isProcessGroupGone(pid, killProcess);
    const markExited = () => {
      childExited = true;
      if (
        !useSimpleKillImpl &&
        detached &&
        canSignalPid &&
        !processGroupConfirmedGone &&
        isProcessGroupGone(pid, killProcess)
      ) {
        processGroupConfirmedGone = true;
      }
    };
    if (!useSimpleKillImpl && canSignalPid) {
      child.once("exit", markExited);
      child.once("close", (code: number | null, signal: NodeJS.Signals | null) => {
        if (code !== null || signal !== null) markExited();
      });
    }

    let stopPromise: Promise<void> | undefined;
    const stopChild = () => {
      if (stopPromise) {
        return stopPromise;
      }
      const attempt = (
        useSimpleKillImpl || (spawnFailed && child.pid === undefined)
          ? terminateChild(child, {
              termGraceMs: terminateOptions?.termGraceMs ?? this.options.termGraceMs,
              killGraceMs: terminateOptions?.killGraceMs,
              killWaitMs: terminateOptions?.killWaitMs ?? this.options.killWaitMs,
              killImpl: simpleKillImpl,
              isExited: () => childExited,
            })
          : terminateCloudflaredGroup(child, {
              detached,
              termGraceMs: terminateOptions?.termGraceMs ?? this.options.termGraceMs,
              killWaitMs: terminateOptions?.killWaitMs ?? this.options.killWaitMs,
              processKillImpl: this.options.processKillImpl,
              hasExited: () => childExited,
              isProcessGroupConfirmedGone: () => processGroupConfirmedGone,
              markProcessGroupGone: () => {
                processGroupConfirmedGone = true;
              },
            })
      ).catch((err) => {
        if (stopPromise === attempt) stopPromise = undefined;
        if (err instanceof TunnelTerminationError) throw err;
        throw new TunnelTerminationError(err instanceof Error ? err.message : String(err), { cause: err });
      });
      stopPromise = attempt;
      return attempt;
    };
    const cleanupChild = stopChild;
    const pendingHandle: PendingTransportHandle = { close: cleanupChild };

    const registrationPromises: Array<Promise<unknown>> = [];
    try {
      const spawnedRes: unknown = params.onSpawnedCleanup?.(cleanupChild);
      if (isPromiseLike(spawnedRes)) {
        registrationPromises.push(Promise.resolve(spawnedRes));
      }
      const pendingRes: unknown = params.onPendingHandle?.(pendingHandle);
      if (isPromiseLike(pendingRes)) {
        registrationPromises.push(Promise.resolve(pendingRes));
      }
    } catch (err) {
      child.once?.("error", () => {});
      return await failWithChildTeardown(err, cleanupChild);
    }
    const registrationPromise =
      registrationPromises.length > 0 ? Promise.all(registrationPromises) : undefined;

    const timeoutMs = this.options.startupTimeoutMs ?? 20_000;

    const publicUrl = await new Promise<string>((resolveUrl, rejectUrl) => {
      let settled = false;
      let discoveredUrl: string | undefined;
      let registrationComplete = !registrationPromise;
      let timer: ReturnType<typeof setTimeout> | undefined;
      let diagnostics: TunnelDiagnosticLog | undefined;
      const streamCleanups: Array<() => void> = [];

      const detachStreamListeners = () => {
        for (const cleanup of streamCleanups.splice(0)) {
          cleanup();
        }
      };

      const ignoreLateChildError = () => {
        // Prevent late spawn errors emitted during teardown from crashing as unhandled events.
      };

      const detachProcessListeners = () => {
        detachStreamListeners();
        child.on("error", ignoreLateChildError);
        child.off("error", onError);
        child.off("exit", onExit);
      };

      const detachSignalListener = () => {
        try {
          params.signal?.removeEventListener("abort", onAbort);
        } catch {
          // ignore
        }
      };

      const clearStartupTimer = () => {
        if (timer !== undefined) {
          clearTimeout(timer);
          timer = undefined;
        }
      };

      const finishError = (err: unknown) => {
        if (settled) return;
        settled = true;
        clearStartupTimer();
        detachProcessListeners();
        detachSignalListener();
        void cleanupChild().then(
          () => {
            child.off("error", ignoreLateChildError);
            rejectUrl(err);
          },
          (teardownErr) => {
            child.off("error", ignoreLateChildError);
            rejectUrl(buildCombinedTeardownError(err, teardownErr, cleanupChild));
          },
        );
      };

      const completeStartupIfReady = () => {
        if (settled || discoveredUrl === undefined || !registrationComplete) return;
        if (params.signal?.aborted) {
          finishError(createAbortError(params.signal.reason));
          return;
        }
        if (hasChildExited(child)) {
          finishError(
            new Error(
              `cloudflared exited during startup cleanup registration (exited before publishing) (code=${child.exitCode ?? "null"}, signal=${child.signalCode ?? "null"}).${formatDiagnosticSuffix()}`,
            ),
          );
          return;
        }
        settled = true;
        clearStartupTimer();
        detachProcessListeners();
        child.off("error", ignoreLateChildError);
        detachSignalListener();
        resolveUrl(discoveredUrl);
      };

      const finishSuccess = (url: string) => {
        if (settled || discoveredUrl !== undefined) return;
        discoveredUrl = url;
        detachStreamListeners();
        child.stdout?.resume();
        child.stderr?.resume();
        completeStartupIfReady();
      };

      const onAbort = () => {
        finishError(createAbortError(params.signal?.reason));
      };

      const formatDiagnosticSuffix = () => {
        const output = diagnostics?.format() ?? "";
        return output ? ` Output (redacted):\n${output}` : "";
      };

      const onError = (err: Error) => {
        spawnFailed = child.pid === undefined;
        finishError(new Error(`Failed to launch cloudflared: ${err.message}`));
      };

      const onExit = (code: number | null, signal: NodeJS.Signals | null) => {
        markExited();
        const message =
          discoveredUrl !== undefined
            ? `cloudflared exited during startup cleanup registration (exited before publishing) (code=${code ?? "null"}, signal=${signal ?? "null"}).${formatDiagnosticSuffix()}`
            : `cloudflared exited before publishing a URL (code=${code ?? "null"}, signal=${signal ?? "null"}).${formatDiagnosticSuffix()}`;
        finishError(new Error(message));
      };

      if (registrationPromise) {
        registrationPromise.then(
          () => {
            if (settled) return;
            registrationComplete = true;
            completeStartupIfReady();
          },
          (regErr) => {
            finishError(regErr);
          },
        );
      }

      try {
        diagnostics = new TunnelDiagnosticLog({
          workspaceRoot: this.options.targetWorkspaceDir ?? this.options.workspaceDir,
          literalSecretMasker: this.options.literalSecretMasker,
          continueAfterOversizedLine: true,
        });

        const attachStream = (stream: NodeJS.ReadableStream | null | undefined) => {
          if (!stream) return;
          let streamClosed = false;
          const decoder = new StringDecoder("utf8");
          const streamDiagnostics = diagnostics!.createStreamCollector();
          let streamLogs = "";
          let priorPrefix = "";
          let priorActiveOuterUrl = false;
          let pendingUrl: string | undefined;

          const processText = (text: string) => {
            if (settled || discoveredUrl !== undefined || text.length === 0) return;
            streamDiagnostics.push(text);
            // Search each stream independently (never concatenate stdout with stderr) and require
            // a standalone, delimited hostname before resolving.
            const searchText = streamLogs + text;
            const activePriorPrefix = priorPrefix;
            const activePriorOuterUrl = priorActiveOuterUrl;
            if (searchText.length > MAX_LOG_CHARS) {
              const cutIndex = searchText.length - MAX_LOG_CHARS;
              const dropped = searchText.slice(0, cutIndex);
              priorActiveOuterUrl = computeTrailingActiveOuterUrl(
                dropped,
                priorPrefix,
                priorActiveOuterUrl,
              );
              priorPrefix = (priorPrefix + dropped).slice(-CF_PRIOR_PREFIX_CHARS);
              streamLogs = searchText.slice(cutIndex);
            } else {
              streamLogs = searchText;
            }
            const { delimited, pendingAtEnd } = scanTryCloudflareUrl(
              searchText,
              activePriorPrefix,
              activePriorOuterUrl,
            );
            if (delimited) {
              finishSuccess(delimited);
              return;
            }
            pendingUrl = pendingAtEnd;
          };

          const onChunk = (chunk: Buffer | Uint8Array | string) => {
            if (settled || discoveredUrl !== undefined) return;
            const text =
              typeof chunk === "string"
                ? decoder.end() + chunk
                : decoder.write(Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk));
            processText(text);
          };

          const onStreamEnd = () => {
            if (streamClosed) return;
            streamClosed = true;
            if (settled || discoveredUrl !== undefined) return;
            const flushed = decoder.end();
            if (flushed.length > 0) {
              processText(flushed);
              if (settled || discoveredUrl !== undefined) return;
            }
            streamDiagnostics.flush();
            if (pendingUrl) {
              finishSuccess(pendingUrl);
            }
          };

          stream.on("data", onChunk);
          stream.once("end", onStreamEnd);
          stream.once("close", onStreamEnd);

          streamCleanups.push(() => {
            stream.off("data", onChunk);
            stream.off("end", onStreamEnd);
            stream.off("close", onStreamEnd);
          });
        };

        timer = setTimeout(() => {
          finishError(
            new Error(
              discoveredUrl !== undefined
                ? `Timed out after ${timeoutMs}ms waiting for Cloudflare Quick Tunnel startup cleanup registration.`
                : `Timed out after ${timeoutMs}ms waiting for Cloudflare Quick Tunnel URL.${formatDiagnosticSuffix()}`,
            ),
          );
        }, timeoutMs);

        attachStream(child.stdout);
        attachStream(child.stderr);
        child.once("error", onError);
        child.once("exit", onExit);
        if (params.signal) {
          if (params.signal.aborted) {
            onAbort();
            return;
          }
          params.signal.addEventListener("abort", onAbort, { once: true });
        }
      } catch (setupErr) {
        child.once?.("error", () => {});
        finishError(setupErr);
      }
    });

    if (params.signal?.aborted) {
      return await failWithChildTeardown(createAbortError(params.signal.reason), cleanupChild);
    }

    return {
      mode: "local_tunnel",
      publicUrl,
      close: () => cleanupChild(),
    };
  }
}
