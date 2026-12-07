import { lstatSync, readlinkSync, realpathSync } from "node:fs";
import { posix, win32 } from "node:path";
import { isValidDateTimestamp, type RawAgentEvent, type StreamScope } from "./model.ts";
import { getDefaultWin32HandleOps } from "./win32-handle-ops.ts";

export const MAX_ATTACHMENTS_PER_EVENT = 16;

const MAX_SYMLINK_HOPS = 40;
const MAX_WIN32_WALK_STEPS = 4096;

export interface Win32FileIdentity {
  volumeSerialNumber: number;
  fileIndexHigh: number;
  fileIndexLow: number;
}

export type Win32RootOpenResult =
  | { kind: "dir"; handle: unknown; canonicalPath: string; fileIdentity?: Win32FileIdentity }
  | { kind: "missing" }
  | { kind: "error"; code?: string };

export type Win32HandleStepResult =
  | { kind: "dir"; handle: unknown; canonicalName: string; fileIdentity?: Win32FileIdentity }
  | { kind: "file"; canonicalName: string }
  | { kind: "reparse"; target: string }
  | { kind: "missing" }
  | { kind: "not_dir" }
  | { kind: "error"; code?: string };

/**
 * Handle-relative Win32 filesystem traversal operations that keep parent directories pinned
 * by handle and open each child component with reparse-point following disabled (equivalent
 * to `NtOpenFile` with `RootDirectory` + `FILE_OPEN_REPARSE_POINT`).
 *
 * When `fsOps` is omitted, Win32 uses the runtime default `getDefaultWin32HandleOps()`.
 * When a caller supplies custom `fsOps` without `win32HandleOps`, Win32 local-path walkers fail
 * closed without calling pathname-based `lstatSync`/`readlinkSync`/`realpathSync`.
 */
export interface Win32HandleTraversalOps {
  openRootDir: (driveRoot: string) => Win32RootOpenResult;
  stepComponent: (dirHandle: unknown, segment: string) => Win32HandleStepResult;
  closeHandle: (handle: unknown) => void;
  /**
   * Optional liveness check for a previously opened directory handle (e.g. to detect when
   * a worker/bridge generation holding native OS handles has retired or exited).
   */
  isHandleAlive?: (handle: unknown) => boolean;
}

export interface ScopeLstatResult {
  isSymbolicLink(): boolean;
  isDirectory?: () => boolean;
  dev?: number | bigint;
  ino?: number | bigint;
  nlink?: number | bigint;
}

export interface ScopeFsOps {
  realpathSync: (path: string) => string;
  lstatSync: (path: string) => ScopeLstatResult | undefined;
  readlinkSync: (path: string) => string;
  /** Optional handle-relative no-reparse traversal ops for Win32 (fails closed when absent). */
  win32HandleOps?: Win32HandleTraversalOps;
  /** Optional POSIX directory-fd pinning hooks (default to `node:fs` `openSync`/`fstatSync`/`closeSync`). */
  openDirFdSync?: (path: string) => number;
  fstatSync?: (fd: number) => ScopeLstatResult;
  closeSync?: (fd: number) => void;
}

export interface ScopeRuntimeOptions {
  /** Optional filesystem hooks for deterministic testing (defaults to `node:fs`). */
  fsOps?: Partial<ScopeFsOps>;
  /** Optional platform override for deterministic cross-platform testing (defaults to `process.platform`). */
  platform?: NodeJS.Platform;
}

const DEFAULT_SCOPE_FS_OPS: ScopeFsOps = {
  realpathSync: (path) => realpathSync.native(path),
  lstatSync: (path) => lstatSync(path, { throwIfNoEntry: false }),
  readlinkSync: (path) => readlinkSync(path, "utf8"),
};

function resolveScopeFsOps(
  overrides?: Partial<ScopeFsOps>,
  platform: NodeJS.Platform = process.platform,
): ScopeFsOps {
  if (!overrides) {
    if (platform === "win32") {
      return {
        ...DEFAULT_SCOPE_FS_OPS,
        win32HandleOps: getDefaultWin32HandleOps(),
      };
    }
    return DEFAULT_SCOPE_FS_OPS;
  }
  return {
    realpathSync: overrides.realpathSync ?? DEFAULT_SCOPE_FS_OPS.realpathSync,
    lstatSync: overrides.lstatSync ?? DEFAULT_SCOPE_FS_OPS.lstatSync,
    readlinkSync: overrides.readlinkSync ?? DEFAULT_SCOPE_FS_OPS.readlinkSync,
    win32HandleOps: overrides.win32HandleOps,
  };
}

function getPathApi(platform: NodeJS.Platform) {
  return platform === "win32" ? win32 : posix;
}

/**
 * On Win32, only local drive-letter paths (`C:\...`, `C:/...`, `\\?\C:\...`, `\\.\C:\...`)
 * are safe to pass to filesystem syscalls. UNC paths (`\\server\...`, `//server/...`,
 * `\\?\UNC\...`, `\\.\UNC\...`) and other device namespaces (`\\?\GLOBALROOT\...`,
 * `\\.\pipe\...`, `\??\...`) must never reach `realpathSync`/`lstatSync`/`readlinkSync`
 * because Win32 can initiate outbound SMB/NTLM network connections or device I/O.
 */
export function isWin32LocalDrivePath(rawPath: string): boolean {
  return /^(?:[\\/]{2}[?.][\\/])?[A-Za-z]:[\\/]/.test(rawPath);
}

export function isWin32UncOrDevicePath(rawPath: string): boolean {
  return /^[\\/]{2}/.test(rawPath) && !isWin32LocalDrivePath(rawPath);
}

/**
 * Returns true if `value` contains any unpaired UTF-16 high (`0xD800..0xDBFF`) or low
 * (`0xDC00..0xDFFF`) surrogate code unit. Rejecting malformed UTF-16 fail-closed prevents
 * encoding mismatches between Win32 backends (e.g. native UTF-16 code units vs UTF-8/JSON
 * bridges or .NET `Encoding.Unicode` replacement fallback `U+FFFD`).
 */
export function hasUnpairedUtf16Surrogate(value: string): boolean {
  for (let i = 0; i < value.length; i += 1) {
    const code = value.charCodeAt(i);
    if (code >= 0xd800 && code <= 0xdbff) {
      if (i + 1 >= value.length) {
        return true;
      }
      const next = value.charCodeAt(i + 1);
      if (next < 0xdc00 || next > 0xdfff) {
        return true;
      }
      i += 1;
    } else if (code >= 0xdc00 && code <= 0xdfff) {
      return true;
    }
  }
  return false;
}

export function isValidWin32CanonicalSegment(name: string): boolean {
  return (
    typeof name === "string" &&
    name.length > 0 &&
    name !== "." &&
    name !== ".." &&
    !name.includes("\0") &&
    !name.includes("\\") &&
    !name.includes("/") &&
    !name.includes(":") &&
    !hasUnpairedUtf16Surrogate(name)
  );
}

export function isWin32VerbatimPath(rawPath: string): boolean {
  return rawPath.startsWith("\\\\?\\");
}

/**
 * Returns true when a Win32 path segment (other than `.` or `..`) ends with an ASCII period (`.`)
 * or space (` `), which ordinary Win32 APIs (non-`\\?\`) strip before opening the entry in the
 * NT kernel.
 */
export function hasWin32TrailingDotOrSpace(segment: string): boolean {
  if (segment.length === 0 || segment === "." || segment === "..") {
    return false;
  }
  const last = segment.charCodeAt(segment.length - 1);
  return last === 0x2e || last === 0x20;
}

/**
 * Strips trailing ASCII periods (`.`) and spaces (` `) from a single Win32 path segment
 * (preserving `.` and `..` verbatim), matching ordinary Win32 path normalization.
 */
export function stripWin32TrailingDotsAndSpaces(segment: string): string {
  if (segment === "." || segment === "..") {
    return segment;
  }
  let end = segment.length;
  while (end > 0) {
    const code = segment.charCodeAt(end - 1);
    if (code === 0x2e || code === 0x20) {
      end -= 1;
    } else {
      break;
    }
  }
  return segment.slice(0, end);
}

/**
 * Normalizes a Win32 path segment before handle-relative `NtOpenFile` lookup:
 * - Segments without trailing `.` / ` ` are returned unchanged.
 * - Verbatim `\\?\` paths with trailing `.` / ` ` fail closed (`null`) because canonicalization
 *   strips `\\?\` and ordinary Win32 opens the stripped spelling, making them ambiguous.
 * - Ordinary Win32 paths strip trailing `.` and ` `; if stripping yields `""`, `"."`, or `".."`
 *   (e.g. `"..."`, `"   "`, `". "`, `".. "`), fails closed (`null`).
 */
export function normalizeWin32LookupSegment(segment: string, isVerbatim: boolean): string | null {
  if (hasUnpairedUtf16Surrogate(segment)) {
    return null;
  }
  if (!hasWin32TrailingDotOrSpace(segment)) {
    return segment;
  }
  if (isVerbatim) {
    return null;
  }
  const stripped = stripWin32TrailingDotsAndSpaces(segment);
  if (stripped.length === 0 || stripped === "." || stripped === "..") {
    return null;
  }
  return stripped;
}

function parseWin32LocalDrivePath(
  rawPath: string,
): { root: string; segments: string[]; isVerbatim: boolean } | null {
  if (
    !rawPath ||
    rawPath.includes("\0") ||
    hasUnpairedUtf16Surrogate(rawPath) ||
    !isWin32LocalDrivePath(rawPath)
  ) {
    return null;
  }
  const isVerbatim = isWin32VerbatimPath(rawPath);
  let winPath = rawPath.replaceAll("/", "\\");
  const device = /^\\\\[?.]\\(.*)$/s.exec(winPath);
  if (device) {
    winPath = device[1]!;
  }
  const drive = /^([A-Za-z]:)\\(.*)$/s.exec(winPath);
  if (!drive) {
    return null;
  }
  return {
    root: `${drive[1]!.toUpperCase()}\\`,
    segments: drive[2]!.split("\\"),
    isVerbatim,
  };
}

export function isWithin(
  root: string,
  path: string,
  platform: NodeJS.Platform = process.platform,
): boolean {
  if (platform === "win32") {
    // Compare Win32 canonical path components case-sensitively (normalizing only drive-letter
    // casing and separators) so per-directory case-sensitive NTFS siblings (e.g. `Repo` vs `repo`)
    // are never conflated.
    const parsedRoot = parseAndResolvePath(root, "win32");
    const parsedPath = parseAndResolvePath(path, "win32");
    if (!parsedRoot || !parsedPath) {
      return false;
    }
    return isResolvedWithin(parsedPath, parsedRoot, false);
  }
  const pathApi = getPathApi(platform);
  const remainder = pathApi.relative(root, path);
  return (
    remainder !== ".." &&
    !remainder.startsWith(`..${pathApi.sep}`) &&
    !pathApi.isAbsolute(remainder)
  );
}

export function joinPreservingSegments(
  base: string,
  rel: string,
  platform: NodeJS.Platform = process.platform,
): string {
  const pathSep = platform === "win32" ? "\\" : "/";
  const endsWithSep = base.endsWith(pathSep) || (pathSep !== "/" && base.endsWith("/"));
  return endsWithSep ? `${base}${rel}` : `${base}${pathSep}${rel}`;
}

interface Win32HandleFrame {
  handle: unknown;
  canonical: string;
}

interface Win32WalkState {
  stack: Win32HandleFrame[];
  currentCanonical: string;
  currentIsFile: boolean;
  rootExists: boolean;
  missingParts: string[];
}

function walkWin32CanonicalHandle(
  initial: Win32WalkState,
  segments: readonly string[],
  isVerbatim: boolean,
  handleOps: Win32HandleTraversalOps,
  trackHandle: (handle: unknown) => unknown,
  bounds: { hops: number; steps: number },
  allowMissing: boolean,
  rejectDotDotAfterMissing: boolean,
): Win32WalkState | null {
  let stack = [...initial.stack];
  let currentCanonical = initial.currentCanonical;
  let currentIsFile = initial.currentIsFile;
  const rootExists = initial.rootExists;
  const missingParts = [...initial.missingParts];

  for (const segment of segments) {
    bounds.steps += 1;
    if (bounds.steps > MAX_WIN32_WALK_STEPS) {
      return null;
    }
    if (segment === "") {
      continue;
    }
    if (segment === ".") {
      if (currentIsFile) {
        return null;
      }
      continue;
    }
    if (segment === "..") {
      if (missingParts.length > 0) {
        if (rejectDotDotAfterMissing) {
          return null;
        }
        missingParts.pop();
        continue;
      }
      if (!rootExists || currentIsFile || stack.length <= 1) {
        return null;
      }
      stack.pop();
      const parentCanonical = stack[stack.length - 1]!.canonical;
      if (!isWin32LocalDrivePath(parentCanonical)) {
        return null;
      }
      currentCanonical = parentCanonical;
      continue;
    }

    const lookupSegment = normalizeWin32LookupSegment(segment, isVerbatim);
    if (lookupSegment === null) {
      return null;
    }

    if (!rootExists || missingParts.length > 0) {
      if (!allowMissing) {
        return null;
      }
      missingParts.push(lookupSegment);
      continue;
    }

    if (currentIsFile || stack.length === 0) {
      return null;
    }

    const parentHandle = stack[stack.length - 1]!.handle;
    let step: Win32HandleStepResult;
    try {
      step = handleOps.stepComponent(parentHandle, lookupSegment);
    } catch {
      return null;
    }

    if (step.kind === "missing") {
      if (!allowMissing) {
        return null;
      }
      missingParts.push(lookupSegment);
      continue;
    }

    if (step.kind === "dir") {
      trackHandle(step.handle);
      if (!isValidWin32CanonicalSegment(step.canonicalName)) {
        return null;
      }
      const nextCanonical = win32.join(currentCanonical, step.canonicalName);
      if (!isWin32LocalDrivePath(nextCanonical)) {
        return null;
      }
      stack.push({ handle: step.handle, canonical: nextCanonical });
      currentCanonical = nextCanonical;
      currentIsFile = false;
      continue;
    }

    if (step.kind === "file") {
      if (!isValidWin32CanonicalSegment(step.canonicalName)) {
        return null;
      }
      const nextCanonical = win32.join(currentCanonical, step.canonicalName);
      if (!isWin32LocalDrivePath(nextCanonical)) {
        return null;
      }
      currentCanonical = nextCanonical;
      currentIsFile = true;
      continue;
    }

    if (step.kind === "reparse") {
      bounds.hops += 1;
      if (bounds.hops > MAX_SYMLINK_HOPS) {
        return null;
      }
      const linkTarget = step.target;
      if (typeof linkTarget !== "string" || !linkTarget || linkTarget.includes("\0")) {
        return null;
      }

      const isTargetAbs =
        linkTarget.startsWith("/") ||
        linkTarget.startsWith("\\") ||
        /^[A-Za-z]:/.test(linkTarget) ||
        win32.isAbsolute(linkTarget);

      if (isTargetAbs) {
        const parsedTarget = parseWin32LocalDrivePath(linkTarget);
        if (!parsedTarget) {
          // Reparse point targets a UNC/device/ambiguous path: fail closed with zero further FS calls.
          return null;
        }
        let targetRootRes: Win32RootOpenResult;
        try {
          targetRootRes = handleOps.openRootDir(parsedTarget.root);
        } catch {
          return null;
        }
        if (targetRootRes.kind !== "dir") {
          return null;
        }
        trackHandle(targetRootRes.handle);
        if (!isWin32LocalDrivePath(targetRootRes.canonicalPath)) {
          return null;
        }
        const resolved = walkWin32CanonicalHandle(
          {
            stack: [{ handle: targetRootRes.handle, canonical: targetRootRes.canonicalPath }],
            currentCanonical: targetRootRes.canonicalPath,
            currentIsFile: false,
            rootExists: true,
            missingParts: [],
          },
          parsedTarget.segments,
          // Reparse substitute names are resolved directly by the NT kernel without Win32
          // trailing-dot/space stripping; always enforce verbatim/fail-closed semantics.
          true,
          handleOps,
          trackHandle,
          bounds,
          false,
          true,
        );
        if (!resolved || !resolved.rootExists || resolved.missingParts.length > 0) {
          return null;
        }
        stack = resolved.stack;
        currentCanonical = resolved.currentCanonical;
        currentIsFile = resolved.currentIsFile;
      } else {
        const relSegments = linkTarget.split(/[\\/]+/);
        const resolved = walkWin32CanonicalHandle(
          {
            stack: [...stack],
            currentCanonical,
            currentIsFile: false,
            rootExists: true,
            missingParts: [],
          },
          relSegments,
          // Relative NT symlink targets are also resolved without Win32 trailing-dot/space stripping.
          true,
          handleOps,
          trackHandle,
          bounds,
          false,
          true,
        );
        if (!resolved || !resolved.rootExists || resolved.missingParts.length > 0) {
          return null;
        }
        stack = resolved.stack;
        currentCanonical = resolved.currentCanonical;
        currentIsFile = resolved.currentIsFile;
      }
      continue;
    }

    return null;
  }

  return {
    stack,
    currentCanonical,
    currentIsFile,
    rootExists,
    missingParts,
  };
}

function runWin32CanonicalWalk(
  parsed: { root: string; segments: string[]; isVerbatim: boolean },
  handleOps: Win32HandleTraversalOps | undefined,
  allowMissingRoot: boolean,
  allowMissing: boolean,
  rejectDotDotAfterMissing: boolean,
): CanonicalLocalPathResult {
  if (!handleOps) {
    // Handle-relative no-reparse traversal is unavailable on Win32: fail closed without
    // calling pathname-based `lstatSync`/`readlinkSync`/`realpathSync`.
    return { status: "error" };
  }
  const openedHandles: unknown[] = [];
  const trackHandle = (handle: unknown): unknown => {
    openedHandles.push(handle);
    return handle;
  };
  try {
    let rootRes: Win32RootOpenResult;
    try {
      rootRes = handleOps.openRootDir(parsed.root);
    } catch {
      return { status: "error" };
    }
    let initialState: Win32WalkState;
    if (rootRes.kind === "dir") {
      trackHandle(rootRes.handle);
      if (!isWin32LocalDrivePath(rootRes.canonicalPath)) {
        return { status: "error" };
      }
      initialState = {
        stack: [{ handle: rootRes.handle, canonical: rootRes.canonicalPath }],
        currentCanonical: rootRes.canonicalPath,
        currentIsFile: false,
        rootExists: true,
        missingParts: [],
      };
    } else if (rootRes.kind === "missing" && allowMissingRoot) {
      initialState = {
        stack: [],
        currentCanonical: parsed.root,
        currentIsFile: false,
        rootExists: false,
        missingParts: [],
      };
    } else {
      return { status: "error" };
    }

    const walked = walkWin32CanonicalHandle(
      initialState,
      parsed.segments,
      parsed.isVerbatim,
      handleOps,
      trackHandle,
      { hops: 0, steps: 0 },
      allowMissing,
      rejectDotDotAfterMissing,
    );
    if (!walked) {
      return { status: "error" };
    }
    const canonical =
      walked.missingParts.length === 0
        ? walked.currentCanonical
        : win32.join(walked.currentCanonical, ...walked.missingParts);
    return {
      status: "ok",
      canonical,
      exists: walked.rootExists && walked.missingParts.length === 0,
    };
  } finally {
    for (let i = openedHandles.length - 1; i >= 0; i -= 1) {
      try {
        handleOps.closeHandle(openedHandles[i]);
      } catch {
        // Best-effort cleanup of remaining handles.
      }
    }
  }
}

/** Resolve a prospective or deleted path without hiding dangling symlinks or inaccessible ancestors. */
export function canonicalizePath(path: string, options?: ScopeRuntimeOptions): string {
  const platform = options?.platform ?? process.platform;
  const fsOps = resolveScopeFsOps(options?.fsOps, platform);

  if (platform === "win32") {
    const parsed = parseWin32LocalDrivePath(path);
    if (!parsed) {
      throw new Error(`Unsafe or non-local Win32 path: ${path}`);
    }
    const result = runWin32CanonicalWalk(parsed, fsOps.win32HandleOps, false, true, true);
    if (result.status === "error") {
      throw new Error(`Failed to canonicalize Win32 path: ${path}`);
    }
    return result.canonical;
  }

  const missingParts: string[] = [];
  let ancestor = path;
  while (true) {
    try {
      const canonical = fsOps.realpathSync(ancestor);
      return posix.join(canonical, ...missingParts.reverse());
    } catch (error) {
      if ((error as NodeJS.ErrnoException).code !== "ENOENT") throw error;
      const parent = posix.dirname(ancestor);
      const name = posix.basename(ancestor);
      if (parent === ancestor || name === ".." || fsOps.lstatSync(ancestor)) {
        throw error;
      }
      if (name !== ".") {
        missingParts.push(name);
      }
      ancestor = parent;
    }
  }
}

export interface EvaluateScopeOptions extends ScopeRuntimeOptions {
  /**
   * Optional trusted local workspace root used to anchor relative `filter.repoPath`
   * (and relative event paths) for canonical on-disk symlink containment checks.
   */
  workspaceRoot?: string;
}

export interface ScopeEvaluation {
  allowed: boolean;
  reason?:
    | "before_cutoff"
    | "after_cutoff"
    | "repo_mismatch"
    | "branch_mismatch"
    | "topic_mismatch"
    | "channel_mismatch"
    | "thread_mismatch"
    | "speaker_mismatch";
}

/**
 * Lexical separator normalization only (`\\` -> `/`, collapse repeated slashes, drop a trailing slash).
 * It deliberately leaves `.` / `..` segments intact, so it must not be used on its own for containment
 * checks — use {@link resolvePathForMatch} / {@link isPathWithin} for that.
 */
export function normalizePathForMatch(input: string): string {
  const replaced = input.replaceAll("\\", "/").replace(/\/+/g, "/");
  if (replaced.length > 1 && replaced.endsWith("/")) {
    return replaced.slice(0, -1);
  }
  return replaced;
}

/**
 * How backslashes are treated while resolving a path:
 * - `"win32"`: `\` and `/` are both separators (drive `C:\`, UNC `\\server\share`, `\\?\` / `\\.\`);
 * - `"posix"`: only `/` separates; `\` is a literal filename character and must never be
 *   rewritten into a separator (otherwise `/outside/a\..\..\repo/x` would "resolve" into `/repo`).
 */
type PathFlavor = "posix" | "win32";

interface ResolvedPath {
  /** `"/"` (POSIX), `"C:/"` (Windows drive), `"//server/share/"` (UNC), or `""` (relative). */
  root: string;
  segments: string[];
  /** Separator flavor the path was resolved with (relative paths inherit their anchor's flavor). */
  flavor: PathFlavor;
}

const WIN_DRIVE_RE = /^([A-Za-z]):(.*)$/s;

/**
 * Detect the path flavor from the raw input BEFORE any separator rewriting or dot-segment
 * resolution. Returns `null` for inputs whose meaning depends on unknowable state.
 */
function detectPathFlavor(input: string, relativeFlavor: PathFlavor): PathFlavor | null {
  if (/^[A-Za-z]:/.test(input) || input.startsWith("\\\\") || /^\/\/[^/]/.test(input)) {
    // Drive, UNC (`\\server\share` AND `//server/share`) and `\\?\` / `\\.\` roots are all Windows paths.
    return "win32";
  }
  if (input.startsWith("\\")) {
    // `\foo` is rooted on the *current drive* on Windows but a relative literal name on POSIX:
    // ambiguous either way, so fail closed.
    return null;
  }
  if (input.startsWith("/")) {
    return "posix";
  }
  return relativeFlavor;
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

function parseAndResolvePath(input: unknown, relativeFlavor: PathFlavor = "win32"): ResolvedPath | null {
  if (typeof input !== "string" || !input || input.includes("\0")) {
    return null;
  }

  const flavor = detectPathFlavor(input, relativeFlavor);
  if (!flavor) {
    return null;
  }

  let path = flavor === "win32" ? input.replaceAll("\\", "/") : input;

  if (flavor === "win32") {
    // Win32 namespace prefixes: `\\?\C:\...`, `\\.\C:\...`, `\\?\UNC\server\share\...`.
    const device = /^\/\/[?.]\/(.*)$/s.exec(path);
    if (device) {
      const body = device[1]!;
      if (/^[A-Za-z]:(?:\/|$)/.test(body)) {
        path = body;
      } else if (/^UNC\//i.test(body)) {
        path = `//${body.slice(4)}`;
      } else {
        // Other device namespaces (pipes, volume GUIDs, ...) are never repo paths.
        return null;
      }
    }
  }

  let root: string;
  let rest: string;
  const drive = flavor === "win32" ? WIN_DRIVE_RE.exec(path) : null;
  if (drive) {
    const afterColon = drive[2]!;
    if (!afterColon.startsWith("/")) {
      // `C:` / `C:foo` are relative to the per-drive cwd, which we cannot know: ambiguous.
      return null;
    }
    root = `${drive[1]!.toUpperCase()}:/`;
    rest = afterColon;
  } else if (/^\/\/[^/]/.test(path)) {
    const parts = path.slice(2).split("/");
    const server = parts[0];
    const share = parts[1];
    if (!server || !share || server === "." || server === ".." || share === "." || share === "..") {
      return null;
    }
    root = `//${server}/${share}/`;
    rest = parts.slice(2).join("/");
  } else if (path.startsWith("/")) {
    root = "/";
    rest = path;
  } else {
    root = "";
    rest = path;
  }

  const segments: string[] = [];
  for (const segment of rest.split("/")) {
    if (segment === "" || segment === ".") {
      continue;
    }
    if (segment === "..") {
      if (segments.length === 0) {
        // Escaping a relative path past depth 0 (or climbing above an absolute root) is
        // ambiguous/hostile: fail closed instead of clamping.
        return null;
      }
      segments.pop();
      continue;
    }
    if (flavor === "win32" && normalizeWin32LookupSegment(segment, false) === null) {
      return null;
    }
    segments.push(segment);
  }

  return { root, segments, flavor };
}

function formatResolvedPath(resolved: ResolvedPath): string {
  const joined = resolved.segments.join("/");
  if (resolved.root === "") {
    return joined === "" ? "." : joined;
  }
  return `${resolved.root}${joined}`;
}

function isResolvedWithin(
  target: ResolvedPath,
  base: ResolvedPath,
  caseInsensitive = false,
): boolean {
  return (
    target.root === base.root &&
    target.segments.length >= base.segments.length &&
    base.segments.every((segment, idx) =>
      caseInsensitive
        ? target.segments[idx]!.toLowerCase() === segment.toLowerCase()
        : target.segments[idx] === segment,
    )
  );
}

function computeContainmentFloor(
  anchor: ResolvedPath,
  containmentBases?: readonly (ResolvedPath | undefined)[],
  caseInsensitive = false,
): number {
  if (!containmentBases) {
    return 0;
  }
  let floor = 0;
  for (const base of containmentBases) {
    if (base && isResolvedWithin(anchor, base, caseInsensitive) && base.segments.length > floor) {
      floor = base.segments.length;
    }
  }
  return floor;
}

/**
 * Parse a relative `input` using `anchor.flavor` and resolve its `.` / `..` segments against
 * `anchor.segments`. When `minDepth` is provided, every intermediate step must remain at or
 * above that depth so relative traversal cannot climb out of an enclosing containment root and
 * bounce back in (e.g. `../repo/a.ts` from `/repo`).
 *
 * Returns `null` if `input` is invalid, ambiguous, absolute (carries a root), or climbs past
 * the allowed floor (depth 0 or `minDepth`).
 */
function resolveRelativeAgainstAnchor(
  input: unknown,
  anchor: ResolvedPath,
  minDepth = 0,
): ResolvedPath | null {
  if (typeof input !== "string" || !input || input.includes("\0")) {
    return null;
  }

  const flavor = detectPathFlavor(input, anchor.flavor);
  if (!flavor) {
    return null;
  }

  const path = flavor === "win32" ? input.replaceAll("\\", "/") : input;

  if (
    flavor === "win32" &&
    (/^\/\/[?.]\//.test(path) || WIN_DRIVE_RE.test(path) || /^\/\/[^/]/.test(path))
  ) {
    return null;
  }
  if (path.startsWith("/")) {
    return null;
  }

  const floor = Math.max(0, minDepth);
  if (anchor.segments.length < floor) {
    return null;
  }

  const segments = [...anchor.segments];
  for (const segment of path.split("/")) {
    if (segment === "" || segment === ".") {
      continue;
    }
    if (segment === "..") {
      if (segments.length <= floor) {
        return null;
      }
      segments.pop();
      continue;
    }
    if (flavor === "win32" && normalizeWin32LookupSegment(segment, false) === null) {
      return null;
    }
    segments.push(segment);
  }

  return { root: anchor.root, segments, flavor: anchor.flavor };
}

/**
 * Resolve `input` and, when it is relative, anchor it at the absolute `relativeTo` by resolving
 * its dot segments against the anchor's depth. The relative part is parsed with the anchor's
 * separator flavor, so on a POSIX anchor `\` stays literal. Returns `null` when the input is
 * relative and there is no resolvable absolute anchor, or when traversal climbs past the root
 * (or past any enclosing containment base).
 */
function resolveAnchored(
  input: string,
  relativeTo: string | undefined,
  containmentBases?: readonly (ResolvedPath | undefined)[],
  caseInsensitive = false,
): ResolvedPath | null {
  // Absolute inputs carry their own flavor; the relative-flavor argument only matters otherwise.
  const parsed = parseAndResolvePath(input, "posix");
  if (parsed && parsed.root !== "") {
    return parsed;
  }
  if (relativeTo === undefined) {
    return null;
  }
  const base = parseAndResolvePath(relativeTo);
  if (!base || base.root === "") {
    return null;
  }
  const floor = computeContainmentFloor(base, containmentBases, caseInsensitive);
  return resolveRelativeAgainstAnchor(input, base, floor);
}

/**
 * Lexically resolve `.` / `..` segments and separators into a canonical path string
 * (`/a/b`, `C:/a/b`, `//server/share/a`, or relative `a/b`).
 *
 * The separator flavor is detected before resolving: drive (`C:`), UNC (`\\server`) and
 * Win32 namespace (`\\?\`, `\\.\`) paths treat `\` as a separator, while POSIX paths
 * (leading `/`) keep `\` as a literal filename character.
 *
 * Returns `null` (fail closed) when the path is empty, contains NUL, is drive-relative
 * (`C:foo`) or current-drive-rooted (`\foo`), uses an unknown Win32 device namespace, climbs
 * above its root, or is relative and escapes past depth 0. When `relativeTo` is given, relative
 * inputs are resolved against it, and `null` is returned if that base is not itself a
 * resolvable absolute path.
 */
export function resolvePathForMatch(input: string, relativeTo?: string): string | null {
  if (relativeTo === undefined) {
    const parsed = parseAndResolvePath(input);
    return parsed ? formatResolvedPath(parsed) : null;
  }
  const anchored = resolveAnchored(input, relativeTo);
  return anchored ? formatResolvedPath(anchored) : null;
}

function normalizeLocalFsPath(
  rawPath: string,
  platform: NodeJS.Platform = process.platform,
): string {
  if (platform !== "win32" && rawPath.startsWith("//")) {
    return rawPath.replace(/^\/+/, "/");
  }
  return rawPath;
}

function isLocalAbsolutePath(
  resolved: ResolvedPath,
  rawPath: string,
  platform: NodeJS.Platform = process.platform,
): boolean {
  if (resolved.root === "") {
    return false;
  }
  if (platform !== "win32") {
    // On POSIX, any `/`-prefixed absolute path (including `//...`, which lexical parsing
    // may treat as forward-slash UNC for cross-platform matching) addresses the local
    // filesystem and must undergo canonical on-disk containment checks whenever it exists.
    return resolved.flavor === "posix" || rawPath.startsWith("/");
  }
  return resolved.flavor === "win32" && !resolved.root.startsWith("//");
}

type CanonicalLocalPathResult =
  | { status: "ok"; canonical: string; exists: boolean }
  | { status: "error" };

/**
 * Resolve a local absolute filesystem path to its canonical form by resolving the nearest
 * existing ancestor with `realpathSync.native` and preserving the remaining missing tail.
 * On Win32, uses handle-relative traversal with reparse-point following disabled (or fails
 * closed when unavailable) so a concurrently swapped junction/reparse point can never trigger
 * outbound SMB/device I/O.
 * Fails closed (`"error"`) on dangling symlinks, symlink loops, non-directory prefixes,
 * permission errors, or climbing above the filesystem root.
 */
function canonicalizeLocalPath(
  rawFsPath: string,
  options?: ScopeRuntimeOptions,
): CanonicalLocalPathResult {
  if (!rawFsPath || rawFsPath.includes("\0")) {
    return { status: "error" };
  }

  const platform = options?.platform ?? process.platform;
  const fsOps = resolveScopeFsOps(options?.fsOps, platform);

  if (platform === "win32") {
    const parsed = parseWin32LocalDrivePath(rawFsPath);
    if (!parsed) {
      return { status: "error" };
    }
    return runWin32CanonicalWalk(parsed, fsOps.win32HandleOps, true, true, false);
  }

  const candidate = normalizeLocalFsPath(rawFsPath, platform);
  try {
    return { status: "ok", canonical: fsOps.realpathSync(candidate), exists: true };
  } catch (error) {
    if ((error as NodeJS.ErrnoException)?.code !== "ENOENT") {
      return { status: "error" };
    }
  }

  if (!candidate.startsWith("/")) {
    return { status: "error" };
  }
  const root = "/";
  const segments = candidate.split("/");

  let currentCanonical: string;
  try {
    currentCanonical = fsOps.realpathSync(root);
  } catch {
    return { status: "error" };
  }

  const missingParts: string[] = [];
  for (const segment of segments) {
    if (segment === "" || segment === ".") {
      continue;
    }
    if (segment === "..") {
      if (missingParts.length > 0) {
        missingParts.pop();
        continue;
      }
      if (posix.dirname(currentCanonical) === currentCanonical) {
        return { status: "error" };
      }
      try {
        currentCanonical = fsOps.realpathSync(posix.join(currentCanonical, ".."));
      } catch {
        return { status: "error" };
      }
      continue;
    }

    if (missingParts.length > 0) {
      missingParts.push(segment);
      continue;
    }

    const nextCandidate = posix.join(currentCanonical, segment);
    let stat: { isSymbolicLink(): boolean } | undefined;
    try {
      stat = fsOps.lstatSync(nextCandidate);
    } catch (error) {
      if ((error as NodeJS.ErrnoException)?.code === "ENOENT") {
        stat = undefined;
      } else {
        return { status: "error" };
      }
    }
    if (!stat) {
      missingParts.push(segment);
      continue;
    }

    try {
      currentCanonical = fsOps.realpathSync(nextCandidate);
    } catch {
      return { status: "error" };
    }
  }

  const canonical =
    missingParts.length === 0 ? currentCanonical : posix.join(currentCanonical, ...missingParts);
  return { status: "ok", canonical, exists: missingParts.length === 0 };
}

function checkLocalPosixPath(
  rawPath: string,
  options?: ScopeRuntimeOptions,
):
  | { status: "exists"; canonical: string; normalized: string }
  | { status: "missing"; canonical: string; normalized: string }
  | { status: "error" } {
  const platform = options?.platform ?? process.platform;
  if (
    platform === "win32" ||
    typeof rawPath !== "string" ||
    !rawPath.startsWith("/") ||
    rawPath.includes("\0")
  ) {
    return { status: "error" };
  }
  const normalized = normalizeLocalFsPath(rawPath, platform);
  const check = canonicalizeLocalPath(normalized, options);
  if (check.status === "error") {
    return { status: "error" };
  }
  return check.exists
    ? { status: "exists", canonical: check.canonical, normalized }
    : { status: "missing", canonical: check.canonical, normalized };
}

/**
 * Segment-wise containment check after resolving dot segments on both sides, plus canonical
 * on-disk symlink containment via nearest-existing-ancestor resolution whenever `baseDir` (or
 * `join(workspaceRoot, baseDir)` for a relative `baseDir` with a trusted `workspaceRoot`) is
 * a local filesystem path — including prospective or deleted directories.
 *
 * A relative `targetPath` is only compared against an absolute `baseDir` when `relativeTo`
 * (an absolute base such as the event's own repo root) is supplied; otherwise it fails closed.
 * When `baseDir` is relative and `relativeTo` is also a relative anchor, `targetPath` is
 * resolved against `relativeTo` before checking containment. When `workspaceRoot` is also
 * provided, both the relative `baseDir` and the resolved target are anchored against
 * `workspaceRoot` and verified canonically on disk against both the workspace root and the
 * project filter.
 */
export function isPathWithin(
  targetPath: string,
  baseDir: string,
  relativeTo?: string,
  workspaceRoot?: string,
  options?: ScopeRuntimeOptions,
): boolean {
  const platform = options?.platform ?? process.platform;
  const pathApi = getPathApi(platform);
  const isSingleSlashPosix = (value: unknown): boolean =>
    typeof value === "string" && value.startsWith("/") && !value.startsWith("//");

  let effectiveWorkspaceRoot = workspaceRoot;
  let precomputedWsCanonical: string | null = null;
  if (
    platform !== "win32" &&
    typeof workspaceRoot === "string" &&
    workspaceRoot.startsWith("/")
  ) {
    const wsPosix = checkLocalPosixPath(workspaceRoot, options);
    if (wsPosix.status === "error") {
      return false;
    }
    if (wsPosix.status === "exists" || isSingleSlashPosix(workspaceRoot)) {
      effectiveWorkspaceRoot = wsPosix.normalized;
      precomputedWsCanonical = wsPosix.canonical;
    }
  }

  let effectiveBaseDirInput = baseDir;
  let effectiveTargetPath = targetPath;
  let effectiveRelativeTo = relativeTo;
  let precomputedBaseCheck: { exists: boolean; canonical: string } | null = null;

  if (platform !== "win32" && typeof baseDir === "string" && baseDir.startsWith("/")) {
    const basePosix = checkLocalPosixPath(baseDir, options);
    if (basePosix.status === "error") {
      return false;
    }
    const hasTrustedPosixAnchor =
      basePosix.status === "exists" ||
      precomputedWsCanonical !== null ||
      isSingleSlashPosix(baseDir) ||
      isSingleSlashPosix(effectiveTargetPath) ||
      isSingleSlashPosix(effectiveRelativeTo);
    if (hasTrustedPosixAnchor) {
      // On POSIX, whenever the local base directory exists, a trusted local POSIX workspace
      // anchor is active, or either operand is an unambiguous single-slash POSIX path,
      // normalize leading `//...` consistently on both sides before root/segment comparison
      // so mixed `/` and `//` spellings (including prospective/missing project directories)
      // match while still enforcing on-disk canonical symlink containment.
      effectiveBaseDirInput = basePosix.normalized;
      precomputedBaseCheck = {
        exists: basePosix.status === "exists",
        canonical: basePosix.canonical,
      };
      if (typeof effectiveTargetPath === "string" && effectiveTargetPath.startsWith("//")) {
        effectiveTargetPath = normalizeLocalFsPath(effectiveTargetPath, platform);
      }
      if (typeof effectiveRelativeTo === "string" && effectiveRelativeTo.startsWith("//")) {
        effectiveRelativeTo = normalizeLocalFsPath(effectiveRelativeTo, platform);
      }
    } else {
      precomputedBaseCheck = { exists: false, canonical: basePosix.canonical };
    }
  }

  const base = parseAndResolvePath(effectiveBaseDirInput);
  if (!base) {
    return false;
  }

  let effectiveBase: ResolvedPath = base;
  let effectiveBaseRawFs = effectiveBaseDirInput;
  let target: ResolvedPath | null = null;
  let rawTargetFs: string | null = null;
  let wsCheckCanonical: string | null = precomputedWsCanonical;

  const resolveTargetWithWorkspace = (
    wsRoot: string,
    parsedWs: ResolvedPath,
  ): { target: ResolvedPath | null; rawTargetFs: string | null } | null => {
    const lexicalCaseInsensitive =
      platform === "win32" && isLocalAbsolutePath(effectiveBase, effectiveBaseRawFs, platform);
    const parsedTargetAbs = parseAndResolvePath(effectiveTargetPath, "posix");
    if (parsedTargetAbs && parsedTargetAbs.root !== "") {
      return {
        target: parsedTargetAbs,
        rawTargetFs: pathApi.isAbsolute(effectiveTargetPath) ? effectiveTargetPath : null,
      };
    }
    if (effectiveRelativeTo === undefined) {
      return {
        target: resolveAnchored(
          effectiveTargetPath,
          wsRoot,
          [parsedWs, effectiveBase],
          lexicalCaseInsensitive,
        ),
        rawTargetFs: pathApi.isAbsolute(wsRoot)
          ? joinPreservingSegments(wsRoot, effectiveTargetPath, platform)
          : null,
      };
    }
    const parsedRelAnchorAbs = parseAndResolvePath(effectiveRelativeTo, "posix");
    if (parsedRelAnchorAbs && parsedRelAnchorAbs.root !== "") {
      return {
        target: resolveAnchored(
          effectiveTargetPath,
          effectiveRelativeTo,
          [parsedWs, effectiveBase],
          lexicalCaseInsensitive,
        ),
        rawTargetFs: pathApi.isAbsolute(effectiveRelativeTo)
          ? joinPreservingSegments(effectiveRelativeTo, effectiveTargetPath, platform)
          : null,
      };
    }
    const anchoredRelBase = resolveRelativeAgainstAnchor(
      effectiveRelativeTo,
      parsedWs,
      parsedWs.segments.length,
    );
    if (!anchoredRelBase) {
      return null;
    }
    const floor = computeContainmentFloor(
      anchoredRelBase,
      [parsedWs, effectiveBase],
      lexicalCaseInsensitive,
    );
    const resolvedTarget = resolveRelativeAgainstAnchor(effectiveTargetPath, anchoredRelBase, floor);
    if (!resolvedTarget) {
      return null;
    }
    const anchoredRelativeToRawFs = pathApi.isAbsolute(wsRoot)
      ? joinPreservingSegments(wsRoot, effectiveRelativeTo, platform)
      : null;
    return {
      target: resolvedTarget,
      rawTargetFs:
        anchoredRelativeToRawFs !== null
          ? joinPreservingSegments(anchoredRelativeToRawFs, effectiveTargetPath, platform)
          : null,
    };
  };

  if (base.root === "" && effectiveWorkspaceRoot !== undefined) {
    const parsedWs = parseAndResolvePath(effectiveWorkspaceRoot);
    if (!parsedWs || parsedWs.root === "") {
      return false;
    }
    const relBase = parseAndResolvePath(effectiveBaseDirInput, parsedWs.flavor);
    if (!relBase || relBase.root !== "") {
      return false;
    }
    effectiveBase = {
      root: parsedWs.root,
      segments: [...parsedWs.segments, ...relBase.segments],
      flavor: parsedWs.flavor,
    };
    effectiveBaseRawFs = joinPreservingSegments(
      effectiveWorkspaceRoot,
      effectiveBaseDirInput,
      platform,
    );

    if (platform !== "win32" && precomputedWsCanonical !== null) {
      const relBasePosix = checkLocalPosixPath(effectiveBaseRawFs, options);
      if (relBasePosix.status === "error") {
        return false;
      }
      precomputedBaseCheck = {
        exists: relBasePosix.status === "exists",
        canonical: relBasePosix.canonical,
      };
      if (typeof effectiveTargetPath === "string" && effectiveTargetPath.startsWith("//")) {
        effectiveTargetPath = normalizeLocalFsPath(effectiveTargetPath, platform);
      }
      if (typeof effectiveRelativeTo === "string" && effectiveRelativeTo.startsWith("//")) {
        effectiveRelativeTo = normalizeLocalFsPath(effectiveRelativeTo, platform);
      }
    }

    const resolvedTarget = resolveTargetWithWorkspace(effectiveWorkspaceRoot, parsedWs);
    if (!resolvedTarget) {
      return false;
    }
    target = resolvedTarget.target;
    rawTargetFs = resolvedTarget.rawTargetFs;

    if (wsCheckCanonical === null && isLocalAbsolutePath(parsedWs, effectiveWorkspaceRoot, platform)) {
      const wsCheck = canonicalizeLocalPath(effectiveWorkspaceRoot, options);
      if (wsCheck.status === "error") {
        return false;
      }
      if (wsCheck.exists) {
        wsCheckCanonical = wsCheck.canonical;
      }
    }
  } else if (base.root === "") {
    if (effectiveRelativeTo === undefined) {
      target = parseAndResolvePath(effectiveTargetPath);
    } else {
      const parsedAbs = parseAndResolvePath(effectiveTargetPath, "posix");
      if (parsedAbs && parsedAbs.root !== "") {
        return false;
      }
      const anchor = parseAndResolvePath(effectiveRelativeTo);
      if (!anchor || anchor.root !== "") {
        return false;
      }
      const floor = isResolvedWithin(anchor, effectiveBase)
        ? effectiveBase.segments.length
        : anchor.segments.length;
      target = resolveRelativeAgainstAnchor(effectiveTargetPath, anchor, floor);
    }
  } else if (effectiveWorkspaceRoot !== undefined) {
    const parsedWs = parseAndResolvePath(effectiveWorkspaceRoot);
    if (!parsedWs || parsedWs.root === "") {
      return false;
    }
    const resolvedTarget = resolveTargetWithWorkspace(effectiveWorkspaceRoot, parsedWs);
    if (!resolvedTarget) {
      return false;
    }
    target = resolvedTarget.target;
    rawTargetFs = resolvedTarget.rawTargetFs;

    if (wsCheckCanonical === null && isLocalAbsolutePath(parsedWs, effectiveWorkspaceRoot, platform)) {
      const wsCheck = canonicalizeLocalPath(effectiveWorkspaceRoot, options);
      if (wsCheck.status === "error") {
        return false;
      }
      if (wsCheck.exists) {
        wsCheckCanonical = wsCheck.canonical;
      }
    }
  } else {
    const lexicalCaseInsensitive =
      platform === "win32" && isLocalAbsolutePath(effectiveBase, effectiveBaseRawFs, platform);
    target = resolveAnchored(
      effectiveTargetPath,
      effectiveRelativeTo,
      [effectiveBase],
      lexicalCaseInsensitive,
    );
    rawTargetFs = pathApi.isAbsolute(effectiveTargetPath)
      ? effectiveTargetPath
      : effectiveRelativeTo !== undefined && pathApi.isAbsolute(effectiveRelativeTo)
        ? joinPreservingSegments(effectiveRelativeTo, effectiveTargetPath, platform)
        : null;
  }

  const isLocalBase = isLocalAbsolutePath(effectiveBase, effectiveBaseRawFs, platform);
  if (!target || !isResolvedWithin(target, effectiveBase, platform === "win32" && isLocalBase)) {
    return false;
  }

  // For local absolute paths (including prospective or deleted directories beneath an existing
  // ancestor), resolve the nearest existing ancestor of both the filter base and the target path
  // and enforce case-sensitive canonical containment against both the workspace root and the
  // project filter.
  if (isLocalBase) {
    const baseCanon: CanonicalLocalPathResult =
      precomputedBaseCheck !== null
        ? { status: "ok", canonical: precomputedBaseCheck.canonical, exists: precomputedBaseCheck.exists }
        : canonicalizeLocalPath(effectiveBaseRawFs, options);
    if (baseCanon.status === "error") {
      return false;
    }
    if (wsCheckCanonical !== null && !isWithin(wsCheckCanonical, baseCanon.canonical, platform)) {
      return false;
    }
    if (rawTargetFs !== null) {
      const targetCanon = canonicalizeLocalPath(rawTargetFs, options);
      if (targetCanon.status === "error") {
        return false;
      }
      if (wsCheckCanonical !== null && !isWithin(wsCheckCanonical, targetCanon.canonical, platform)) {
        return false;
      }
      if (!isWithin(baseCanon.canonical, targetCanon.canonical, platform)) {
        return false;
      }
    } else if (
      baseCanon.exists ||
      wsCheckCanonical !== null ||
      effectiveBase.flavor === "posix" ||
      platform === "win32"
    ) {
      return false;
    }
  }

  return true;
}

type ExplicitTargetsResult = { valid: true; targets: string[] } | { valid: false };

/**
 * Paths the event explicitly publishes content for (tool target, changed file, files a
 * subagent touched). When any are present, EVERY one must be inside the scope; malformed
 * path fields fail closed instead of falling back to session context paths.
 */
function collectExplicitTargets(event: RawAgentEvent): ExplicitTargetsResult {
  if (event.kind === "tool_call") {
    const rawFilePath: unknown = event.filePath;
    if (rawFilePath === undefined) {
      return { valid: true, targets: [] };
    }
    if (typeof rawFilePath !== "string" || rawFilePath.length === 0) {
      return { valid: false };
    }
    return { valid: true, targets: [rawFilePath] };
  }
  if (event.kind === "file_change") {
    const rawFilePath: unknown = event.filePath;
    if (typeof rawFilePath !== "string" || rawFilePath.length === 0) {
      return { valid: false };
    }
    return { valid: true, targets: [rawFilePath] };
  }
  if (event.kind === "subagent_event") {
    const rawTouchedFiles: unknown = event.touchedFiles;
    if (rawTouchedFiles === undefined) {
      return { valid: true, targets: [] };
    }
    if (!Array.isArray(rawTouchedFiles)) {
      return { valid: false };
    }
    const targets: string[] = [];
    for (let i = 0; i < rawTouchedFiles.length; i += 1) {
      const entry: unknown = rawTouchedFiles[i];
      if (typeof entry !== "string" || entry.length === 0) {
        return { valid: false };
      }
      targets.push(entry);
    }
    return { valid: true, targets };
  }
  if (event.kind === "message") {
    const rawAttachments: unknown = event.attachments;
    if (rawAttachments === undefined) {
      return { valid: true, targets: [] };
    }
    if (!Array.isArray(rawAttachments)) {
      return { valid: false };
    }
    const targets: string[] = [];
    for (let i = 0; i < rawAttachments.length; i += 1) {
      const entry: unknown = rawAttachments[i];
      if (!entry || typeof entry !== "object" || Array.isArray(entry)) {
        return { valid: false };
      }
      const rec = entry as Record<string, unknown>;
      for (const field of ["sourcePath", "filePath", "path"] as const) {
        if (Object.prototype.hasOwnProperty.call(rec, field) && rec[field] !== undefined) {
          const val = rec[field];
          if (typeof val !== "string" || val.length === 0) {
            return { valid: false };
          }
          targets.push(val);
        }
      }
    }
    return { valid: true, targets };
  }
  return { valid: true, targets: [] };
}

interface ContextPathEntry {
  path: string;
  relativeTo?: string;
}

/**
 * Session-level context paths, used only for events without explicit file targets.
 * Every declared `repoPath` and `sourcePath` (anchored against `repoPath` if relative)
 * must independently pass scope containment so an in-scope `sourcePath` can never admit
 * an out-of-scope `repoPath` (and vice versa).
 * Returns `null` when `context` or any defined `repoPath` / `sourcePath` is malformed (fail closed).
 */
function collectContextPaths(event: RawAgentEvent): ContextPathEntry[] | null {
  const rawContext = event.context as unknown;
  if (rawContext === undefined) {
    return [];
  }
  if (!isRecord(rawContext)) {
    return null;
  }
  const entries: ContextPathEntry[] = [];
  let repoPath: string | undefined;
  if (rawContext.repoPath !== undefined) {
    if (typeof rawContext.repoPath !== "string" || rawContext.repoPath === "") {
      return null;
    }
    repoPath = rawContext.repoPath;
    entries.push({ path: repoPath });
  }
  if (rawContext.sourcePath !== undefined) {
    if (typeof rawContext.sourcePath !== "string" || rawContext.sourcePath === "") {
      return null;
    }
    entries.push({ path: rawContext.sourcePath, relativeTo: repoPath });
  }
  return entries;
}

const MAX_VALID_SCOPE_DATE_MS = 8_640_000_000_000_000;

function isValidEventTimestamp(ts: unknown): ts is number {
  return typeof ts === "number" && Number.isFinite(ts) && Math.abs(ts) <= MAX_VALID_SCOPE_DATE_MS;
}

function isValidCutoffBound(ts: unknown): ts is number {
  return typeof ts === "number" && Number.isFinite(ts) && ts >= 0 && ts <= MAX_VALID_SCOPE_DATE_MS;
}

function isValidLastNCount(count: unknown): count is number {
  return typeof count === "number" && Number.isSafeInteger(count) && count >= 0;
}

function hasUnusableCutoffTimestamp(event: RawAgentEvent): boolean {
  return event.tsOmitted === true || !isValidEventTimestamp(event.ts);
}

export function evaluateScope(
  event: RawAgentEvent,
  scope: StreamScope,
  options?: EvaluateScopeOptions,
): ScopeEvaluation {
  const cutoff = scope?.cutoff;
  if (!cutoff || typeof cutoff !== "object") {
    return { allowed: false, reason: "before_cutoff" };
  }

  if (cutoff.mode === "from_now") {
    if (
      !isValidCutoffBound(cutoff.sinceTs) ||
      hasUnusableCutoffTimestamp(event) ||
      event.ts < cutoff.sinceTs
    ) {
      return { allowed: false, reason: "before_cutoff" };
    }
  } else if (cutoff.mode === "time_window") {
    if (
      !isValidCutoffBound(cutoff.sinceTs) ||
      hasUnusableCutoffTimestamp(event) ||
      event.ts < cutoff.sinceTs
    ) {
      return { allowed: false, reason: "before_cutoff" };
    }
    if (cutoff.untilTs !== undefined) {
      if (!isValidCutoffBound(cutoff.untilTs) || event.ts > cutoff.untilTs) {
        return { allowed: false, reason: "after_cutoff" };
      }
    }
  } else if (cutoff.mode === "last_n") {
    if (!isValidLastNCount(cutoff.count)) {
      return { allowed: false, reason: "before_cutoff" };
    }
  } else if (cutoff.mode === "since_event") {
    if (typeof cutoff.eventId !== "string" || cutoff.eventId.length === 0) {
      return { allowed: false, reason: "before_cutoff" };
    }
  } else if (cutoff.mode !== "all") {
    return { allowed: false, reason: "before_cutoff" };
  }

  // Malformed context or an incomplete observed-path list can never be verified, so fail closed.
  const rawContext: unknown = event.context;
  if (rawContext !== undefined && (rawContext === null || typeof rawContext !== "object" || Array.isArray(rawContext))) {
    return { allowed: false, reason: "repo_mismatch" };
  }
  if (event.context?.observedPathsOverflowed) {
    return { allowed: false, reason: "repo_mismatch" };
  }

  const filter = scope.filter;
  if (!filter) {
    return { allowed: true };
  }

  if (filter.repoPath) {
    const repoFilter = filter.repoPath;
    const rawFilterWorkspaceRoot = isRecord(filter)
      ? (filter as { workspaceRoot?: unknown }).workspaceRoot
      : undefined;
    const rawWorkspaceRoot =
      options?.workspaceRoot !== undefined ? options.workspaceRoot : rawFilterWorkspaceRoot;
    if (rawWorkspaceRoot !== undefined && typeof rawWorkspaceRoot !== "string") {
      return { allowed: false, reason: "repo_mismatch" };
    }
    const workspaceRoot = rawWorkspaceRoot;

    if (event.kind === "message" && event.attachments !== undefined) {
      if (!Array.isArray(event.attachments) || event.attachments.length > MAX_ATTACHMENTS_PER_EVENT) {
        return { allowed: false, reason: "repo_mismatch" };
      }
    }

    const contextPaths = collectContextPaths(event);
    if (contextPaths === null) {
      return { allowed: false, reason: "repo_mismatch" };
    }

    // Explicit file targets decide on their own: an in-scope session must never publish an
    // out-of-scope file, so ALL targets must be contained (relative ones are resolved against
    // the event's own repo root, failing closed without one). Session context paths are only
    // a fallback for events that name no file.
    const explicitResult = collectExplicitTargets(event);
    if (!explicitResult.valid) {
      return { allowed: false, reason: "repo_mismatch" };
    }

    const eventRoot = event.context?.repoPath;
    // Every additional observed path (extra directories/files from a multi-start call) and
    // every message attachment sourcePath must be contained as well (overflow is rejected above).
    if (event.context && event.context.extraPaths !== undefined) {
      const extraPaths = event.context.extraPaths as unknown;
      if (!Array.isArray(extraPaths)) {
        return { allowed: false, reason: "repo_mismatch" };
      }
      for (let i = 0; i < extraPaths.length; i += 1) {
        const p = extraPaths[i];
        if (typeof p !== "string" || !isPathWithin(p, repoFilter, eventRoot, workspaceRoot, options)) {
          return { allowed: false, reason: "repo_mismatch" };
        }
      }
    }
    const within = (path: string, relativeTo?: string) =>
      isPathWithin(path, repoFilter, relativeTo, workspaceRoot, options);
    const targets = explicitResult.targets;
    const workspaceTargets = event.context?.workspacePathTargets;
    if (workspaceTargets !== undefined) {
      if (!Array.isArray(workspaceTargets)) return { allowed: false, reason: "repo_mismatch" };
      for (const path of workspaceTargets) {
        if (typeof path !== "string" || !within(path)) {
          return { allowed: false, reason: "repo_mismatch" };
        }
      }
    }
    const fileTargetBase = event.context?.fileTargetBase;
    if (fileTargetBase != null && (typeof fileTargetBase !== "string" || fileTargetBase.length === 0)) {
      return { allowed: false, reason: "repo_mismatch" };
    }
    const targetBase = event.kind === "message" || fileTargetBase === undefined
      ? eventRoot
      : fileTargetBase ?? undefined;
    if (!targets.every((path) => within(path, targetBase))) {
      return { allowed: false, reason: "repo_mismatch" };
    }
    const requiresSessionContext = event.kind === "message" || targets.length === 0;
    if (
      (eventRoot !== undefined && !within(eventRoot)) ||
      (requiresSessionContext && (
        contextPaths.length === 0 ||
        !contextPaths.every(({ path, relativeTo }) => within(path, relativeTo))
      ))
    ) {
      return { allowed: false, reason: "repo_mismatch" };
    }
  }

  const eventContext = isRecord(event.context) ? event.context : undefined;

  if (filter.branch) {
    if (eventContext?.branch !== filter.branch) {
      return { allowed: false, reason: "branch_mismatch" };
    }
  }

  if (filter.topicTag) {
    if (eventContext?.topicTag !== filter.topicTag) {
      return { allowed: false, reason: "topic_mismatch" };
    }
  }

  if (filter.channelId) {
    if (eventContext?.channelId !== filter.channelId) {
      return { allowed: false, reason: "channel_mismatch" };
    }
  }

  if (filter.threadId) {
    if (eventContext?.threadId !== filter.threadId) {
      return { allowed: false, reason: "thread_mismatch" };
    }
  }

  if (filter.speakers && filter.speakers.length > 0 && event.kind === "message") {
    const allowedSet = new Set(filter.speakers.map((s) => s.toLowerCase()));
    const rawSpeaker = event.speaker as unknown;
    const speakerObj = isRecord(rawSpeaker) ? rawSpeaker : undefined;
    const rawSpeakerName =
      typeof speakerObj?.name === "string"
        ? speakerObj.name
        : typeof event.role === "string"
          ? event.role
          : undefined;
    const speakerName = rawSpeakerName?.toLowerCase();
    const speakerId = typeof speakerObj?.id === "string" ? speakerObj.id.toLowerCase() : undefined;
    if ((!speakerName || !allowedSet.has(speakerName)) && (!speakerId || !allowedSet.has(speakerId))) {
      return { allowed: false, reason: "speaker_mismatch" };
    }
  }

  return { allowed: true };
}

/**
 * Returns true for historical records whose timestamp was genuinely omitted (e.g. generic JSONL
 * history rows without a `ts` field), distinct from explicitly malformed/invalid timestamps.
 */
export function isOmittedTimestampEvent(event: RawAgentEvent): boolean {
  return (
    event.tsOmitted === true &&
    (event.ts === undefined || Number.isNaN(event.ts))
  );
}

function hasEligibleEventTimestamp(event: RawAgentEvent): boolean {
  return isValidDateTimestamp(event.ts) || isOmittedTimestampEvent(event);
}

/**
 * Slices a historical event batch (e.g. from a persistent bot channel or long session)
 * according to `scope.cutoff` (`last_n`, `since_event`, `time_window`, `from_now`, `all`)
 * and `scope.filter` so hosts can share "the work we were just doing" safely.
 */
export function sliceEventsForScope(
  events: readonly RawAgentEvent[],
  scope: StreamScope,
  options?: EvaluateScopeOptions,
): RawAgentEvent[] {
  const cutoff = scope?.cutoff;
  if (!cutoff || typeof cutoff !== "object") {
    return [];
  }

  let candidates: RawAgentEvent[];

  if (cutoff.mode === "since_event") {
    if (typeof cutoff.eventId !== "string" || cutoff.eventId.length === 0) {
      return [];
    }
    const startIdx = events.findIndex((e) => e.id === cutoff.eventId);
    candidates = startIdx === -1 ? [] : events.slice(startIdx);
  } else {
    candidates = [...events];
  }

  const filtered = candidates.filter(
    (ev) => hasEligibleEventTimestamp(ev) && evaluateScope(ev, scope, options).allowed,
  );

  if (cutoff.mode === "last_n") {
    if (!isValidLastNCount(cutoff.count) || cutoff.count === 0) {
      return [];
    }
    return filtered.slice(-cutoff.count);
  }

  return filtered;
}
