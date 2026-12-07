import { lstatSync, readlinkSync, realpathSync } from "node:fs";
import { posix, win32 } from "node:path";
import type { RawAgentEvent } from "../core/model.ts";
import {
  hasWin32TrailingDotOrSpace,
  isValidWin32CanonicalSegment,
  isWin32LocalDrivePath,
  isWin32UncOrDevicePath,
  isWin32VerbatimPath,
  normalizePathForMatch,
  normalizeWin32LookupSegment,
  resolvePathForMatch,
  stripWin32TrailingDotsAndSpaces,
  type Win32HandleStepResult,
  type Win32HandleTraversalOps,
  type Win32RootOpenResult,
} from "../core/scope.ts";
import { getDefaultWin32HandleOps } from "../core/win32-handle-ops.ts";

export interface BlocklistFsOps {
  realpathSync: (path: string) => string;
  lstatSync: (path: string) => { isSymbolicLink(): boolean } | undefined;
  readlinkSync: (path: string) => string;
  /** Optional handle-relative no-reparse traversal ops for Win32 (fails closed when absent). */
  win32HandleOps?: Win32HandleTraversalOps;
}

export interface BlocklistResolveOptions {
  basePath?: string;
  baseDirs?: readonly string[];
  /** Extra anchors for workspace-relative patterns without resolving operands against them. */
  canonicalBaseDirs?: readonly string[];
  /** Compatibility option. The blocklist already fails closed on unverifiable symlinks. */
  failClosedOnUnresolvableSymlink?: boolean;
}

export interface CheckEventOptions {
  workspaceRoot?: string;
}

export interface BlocklistOptions {
  extraDenyPatterns?: string[];
  /**
   * When true, non-secret template files like `.env.example` / `.env.sample` / `.env.template`
   * are exempted from the `.env*` path blocklist. Defaults to false (strictest).
   */
  allowEnvTemplates?: boolean;
  /**
   * Optional workspace root used as a fallback anchor when resolving relative event paths
   * for anchored/canonical blocklist checks.
   */
  workspaceRoot?: string;
  /**
   * Optional filesystem hooks for deterministic testing (defaults to `node:fs`).
   */
  fsOps?: Partial<BlocklistFsOps>;
  /**
   * Optional platform override for deterministic cross-platform testing (defaults to `process.platform`).
   */
  platform?: NodeJS.Platform;
}

const DEFAULT_BLOCKLIST_FS_OPS: BlocklistFsOps = {
  realpathSync: (path) => realpathSync.native(path),
  lstatSync: (path) => lstatSync(path, { throwIfNoEntry: false }),
  readlinkSync: (path) => readlinkSync(path, "utf8"),
};

const MAX_SYMLINK_HOPS = 40;
const MAX_WALK_PATH_LENGTH = 4096;
const MAX_WALK_COMPONENTS = 256;
const MAX_FS_COMPONENT_LENGTH = 255;

function isOverlongNonPathCommandLiteral(candidate: string): boolean {
  if (candidate.length <= MAX_FS_COMPONENT_LENGTH) {
    return false;
  }
  return (
    !candidate.includes("/") &&
    !candidate.includes("\\") &&
    !candidate.includes("..") &&
    !candidate.includes("~") &&
    !candidate.includes("\0") &&
    !/^[A-Za-z]:/.test(candidate)
  );
}

const ENV_TEMPLATE_BASENAMES = new Set([".env.example", ".env.sample", ".env.template"]);

const ENV_DENY_PATTERNS: readonly string[] = [
  "**/.env",
  "**/.env.*",
];

const NON_ENV_DENY_PATTERNS: readonly string[] = [
  "**/.ssh/**",
  "**/*.pem",
  "**/*.key",
  "**/*.p12",
  "**/*.pfx",
  "**/*.jks",
  "**/*.kdbx",
  "**/id_rsa",
  "**/id_ed25519",
  "**/id_ecdsa",
  "**/id_dsa",
  "**/credentials.json",
  "**/.aws/credentials",
  "**/.kube/config",
  "**/.npmrc",
  "**/.netrc",
  "**/.pypirc",
  "**/.git-credentials",
  "**/auth.json",
  "**/secrets.json",
  "**/secrets.yaml",
  "**/secrets.yml",
  "**/.gemini/**",
  "**/.claude/**",
  "**/.codex/**",
  "**/.t3/**",
  "**/.peekfeed/**",
  "**/antigravity-acp/**",
  "**/handoffs/**",
  "**/T3-CONTEXT.md",
  "**/CLAUDE.local.md",
  "**/MEMORY.md",
  "**/memory/**",
];

function globToRegExp(glob: string): RegExp {
  const normalized = normalizePathForMatch(glob);
  let out = "^";
  let i = 0;

  while (i < normalized.length) {
    if (i > 0 && normalized.slice(i) === "/**") {
      out += "(?:/.*)?";
      break;
    }
    const ch = normalized[i]!;
    if (ch === "*") {
      if (normalized[i + 1] === "*") {
        if (normalized[i + 2] === "/") {
          out += "(?:.*/)?";
          i += 3;
        } else {
          out += ".*";
          i += 2;
        }
      } else {
        out += "[^/]*";
        i += 1;
      }
    } else if (ch === "?") {
      out += "[^/]";
      i += 1;
    } else if ("\\^$+?.()|[]{}".includes(ch)) {
      out += `\\${ch}`;
      i += 1;
    } else {
      out += ch;
      i += 1;
    }
  }

  out += "$";
  return new RegExp(out, "is");
}

function collapseSingleDotSegments(path: string): string {
  if (!path.includes(".")) {
    return path;
  }
  const leadingSlash = path.startsWith("/");
  const rawParts = (leadingSlash ? path.slice(1) : path).split("/");
  // Collapse redundant `.` segments while preserving `..` so traversal past denied dirs stays blocked.
  const parts = rawParts.filter((part) => part !== "" && part !== ".");
  if (parts.length === 0) {
    return leadingSlash ? "/" : ".";
  }
  return leadingSlash ? `/${parts.join("/")}` : parts.join("/");
}

function normalizeLiteralCandidate(rawPath: string): string {
  return collapseSingleDotSegments(normalizePathForMatch(rawPath));
}

const POSIX_SHELL_WHITESPACE_TRIM_RE = /^[ \t\n]+|[ \t\n]+$/g;
const WIN32_SHELL_WHITESPACE_TRIM_RE = /^[ \t\r\n]+|[ \t\r\n]+$/g;

function trimAsciiShellWhitespace(
  value: string,
  platform: NodeJS.Platform = process.platform,
): string {
  return value.replace(
    platform === "win32" ? WIN32_SHELL_WHITESPACE_TRIM_RE : POSIX_SHELL_WHITESPACE_TRIM_RE,
    "",
  );
}

function normalizeTrimmedTildeCandidate(
  rawPath: string,
  platform: NodeJS.Platform = process.platform,
): string | null {
  const trimmed = trimAsciiShellWhitespace(rawPath, platform);
  if (!trimmed) {
    return null;
  }
  let normalized = normalizePathForMatch(trimmed);
  if (normalized.startsWith("~/")) {
    normalized = `home/${normalized.slice(2)}`;
  }
  return collapseSingleDotSegments(normalized);
}

function shouldApplyWin32TrailingNormalization(
  rawPath: string,
  platform: NodeJS.Platform,
): boolean {
  if (platform === "win32") {
    return true;
  }
  const trimmed = trimAsciiShellWhitespace(rawPath, platform);
  return /^[A-Za-z]:[\\/]/.test(trimmed) || trimmed.startsWith("\\\\");
}

function normalizeWin32TrailingDotsAndSpaces(normalizedPath: string): string {
  const leadingSlash = normalizedPath.startsWith("/");
  const body = leadingSlash ? normalizedPath.slice(1) : normalizedPath;
  const parts = body.split("/");
  let changed = false;
  const normalizedParts: string[] = [];
  for (const part of parts) {
    if (part === "" || part === "." || part === "..") {
      if (part !== "") {
        normalizedParts.push(part);
      }
      continue;
    }
    if (hasWin32TrailingDotOrSpace(part)) {
      changed = true;
      const stripped = stripWin32TrailingDotsAndSpaces(part);
      if (stripped.length > 0) {
        normalizedParts.push(stripped);
      }
    } else {
      normalizedParts.push(part);
    }
  }
  if (!changed) {
    return normalizedPath;
  }
  if (normalizedParts.length === 0) {
    return leadingSlash ? "/" : ".";
  }
  return leadingSlash ? `/${normalizedParts.join("/")}` : normalizedParts.join("/");
}

function getBasename(normalizedPath: string): string {
  const idx = normalizedPath.lastIndexOf("/");
  return idx === -1 ? normalizedPath : normalizedPath.slice(idx + 1);
}

function staysWithinWorktreeRoot(rest: string): boolean {
  if (!rest) {
    return true;
  }
  let depth = 0;
  for (const part of rest.split("/")) {
    if (part === "" || part === ".") {
      continue;
    }
    depth += part === ".." ? -1 : 1;
    if (depth < 0) {
      return false;
    }
  }
  return true;
}

function expandT3WorktreeCandidates(candidate: string): string[] {
  // User git checkouts created by T3 live under `.t3/worktrees/<project>/<branch>/...`.
  // Strip ONLY the first `.t3/worktrees/` segment while preserving any parent prefix (so denied
  // ancestors like `.ssh/.t3/worktrees/...` or `.t3/userdata/.t3/worktrees/...` remain blocked)
  // and requiring at least `<project>/<branch>` after it.
  // Also retain the worktree-relative `<project>/<branch>/...` form so anchored custom deny
  // patterns (e.g. `project/branch/private/**`) continue matching absolute worktree paths.
  // Refuse to strip whenever `..` appears before the worktree root or escapes past `<project>/<branch>`.
  const match = /^((?:.*?\/)?)\.t3\/worktrees\/([^/]+)\/([^/]+)(\/.*)?$/is.exec(candidate);
  if (!match) {
    return [candidate];
  }
  const prefix = match[1]!;
  const project = match[2]!;
  const branch = match[3]!;
  const rest = match[4] ?? "";
  if (
    /(?:^|\/)\.\.(?:\/|$)/.test(prefix) ||
    project === "." ||
    project === ".." ||
    branch === "." ||
    branch === ".." ||
    !staysWithinWorktreeRoot(rest)
  ) {
    return [candidate];
  }
  const worktreeRelative = `${project}/${branch}${rest}`;
  const ancestorPreserving = `${prefix}${worktreeRelative}`;
  return ancestorPreserving === worktreeRelative
    ? [ancestorPreserving]
    : [ancestorPreserving, worktreeRelative];
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

function getPathApi(platform: NodeJS.Platform) {
  return platform === "win32" ? win32 : posix;
}

function isWithinForPlatform(root: string, target: string, platform: NodeJS.Platform): boolean {
  const pathApi = getPathApi(platform);
  const remainder = pathApi.relative(root, target);
  return (
    remainder !== ".." &&
    !remainder.startsWith(`..${pathApi.sep}`) &&
    !pathApi.isAbsolute(remainder)
  );
}

function joinPreservingSegmentsForPlatform(
  base: string,
  rel: string,
  platform: NodeJS.Platform,
): string {
  const pathSep = platform === "win32" ? "\\" : "/";
  const endsWithSep = base.endsWith(pathSep) || (pathSep !== "/" && base.endsWith("/"));
  return endsWithSep ? `${base}${rel}` : `${base}${pathSep}${rel}`;
}

function isAbsolutePathSpelling(rawPath: string): boolean {
  return rawPath.startsWith("/") || rawPath.startsWith("\\") || /^[A-Za-z]:/.test(rawPath);
}

function isWin32DriveRelativePath(rawPath: string): boolean {
  return /^[A-Za-z]:(?![\\/])/.test(rawPath);
}

function isLocalAbsoluteFsPath(
  rawPath: string,
  platform: NodeJS.Platform = process.platform,
): boolean {
  if (!rawPath || rawPath.includes("\0")) {
    return false;
  }
  if (platform !== "win32") {
    return rawPath.startsWith("/");
  }
  return isWin32LocalDrivePath(rawPath);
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

function joinLexicalForBlocklist(basePath: string, relPath: string): string {
  const endsWithSep = basePath.endsWith("/") || basePath.endsWith("\\");
  return endsWithSep ? `${basePath}${relPath}` : `${basePath}/${relPath}`;
}

function splitRootAndSegments(
  fsPath: string,
  platform: NodeJS.Platform,
): { root: string; segments: string[] } | null {
  if (platform !== "win32") {
    if (!fsPath.startsWith("/")) {
      return null;
    }
    return {
      root: "/",
      segments: fsPath.slice(1).split("/").filter((seg) => seg.length > 0),
    };
  }
  const match = /^(?:[\\/]{2}[?.][\\/])?([A-Za-z]:)[\\/](.*)$/s.exec(fsPath);
  if (!match) {
    return null;
  }
  return {
    root: `${match[1]!.toUpperCase()}\\`,
    segments: match[2]!.split(/[\\/]+/).filter((seg) => seg.length > 0),
  };
}

function splitRelativeSegments(relPath: string, platform: NodeJS.Platform): string[] {
  return (platform === "win32" ? relPath.split(/[\\/]+/) : relPath.split("/")).filter(
    (seg) => seg.length > 0,
  );
}

function isT3WorktreePartialPrefix(candidatePath: string, fullPath: string): boolean {
  const normFull = normalizeLiteralCandidate(fullPath);
  if (/(?:^|\/)\.\.(?:\/|$)/.test(normFull)) {
    return false;
  }
  const match = /^((?:.*?\/)?)\.t3\/worktrees\/([^/]+)\/([^/]+)(?:\/|$)/i.exec(normFull);
  if (!match) {
    return false;
  }
  const prefix = match[1]!.toLowerCase();
  const project = match[2]!.toLowerCase();
  const normCandidate = normalizeLiteralCandidate(candidatePath).toLowerCase();
  return (
    normCandidate === `${prefix}.t3` ||
    normCandidate === `${prefix}.t3/worktrees` ||
    normCandidate === `${prefix}.t3/worktrees/${project}`
  );
}

interface TraversedCandidate {
  path: string;
  fullPath: string;
}

interface BlocklistWalkOptions {
  /**
   * When true (freeform command token resolution), treat `ENAMETOOLONG` on literal non-symlink
   * components as non-existent instead of failing closed so long literal arguments (e.g. a
   * 300-char string passed to `printf`) are not dropped while lexical checks and real symlinks
   * remain fully enforced.
   */
  ignoreNameTooLong?: boolean;
}

interface Win32HandleFrame {
  handle: unknown;
  canonical: string;
}

function walkWin32PathForBlocklist(
  fsPath: string,
  handleOps: Win32HandleTraversalOps | undefined,
  options?: BlocklistWalkOptions,
): { traversed: TraversedCandidate[]; blockedByError: boolean } {
  if (!handleOps) {
    // Handle-relative no-reparse traversal is unavailable on Win32: fail closed without
    // calling pathname-based `lstatSync`/`readlinkSync`/`realpathSync`.
    return { traversed: [], blockedByError: true };
  }
  const parsedRoot = splitRootAndSegments(fsPath, "win32");
  if (!parsedRoot || parsedRoot.segments.length > MAX_WALK_COMPONENTS) {
    return { traversed: [], blockedByError: true };
  }

  const openedHandles: unknown[] = [];
  const trackHandle = (handle: unknown): unknown => {
    openedHandles.push(handle);
    return handle;
  };

  try {
    let rootRes: Win32RootOpenResult;
    try {
      rootRes = handleOps.openRootDir(parsedRoot.root);
    } catch {
      return { traversed: [], blockedByError: true };
    }
    if (rootRes.kind !== "dir") {
      return { traversed: [], blockedByError: true };
    }
    trackHandle(rootRes.handle);
    if (!isWin32LocalDrivePath(rootRes.canonicalPath)) {
      return { traversed: [], blockedByError: true };
    }

    let stack: Win32HandleFrame[] = [{ handle: rootRes.handle, canonical: rootRes.canonicalPath }];
    let current = rootRes.canonicalPath;
    let currentIsFile = false;
    const rootIsVerbatim = isWin32VerbatimPath(fsPath);
    let queue: Array<{ seg: string; fromSymlink: boolean; isVerbatim: boolean }> = parsedRoot.segments
      .filter((seg) => seg !== "" && seg !== ".")
      .map((seg) => ({
        seg,
        fromSymlink: false,
        isVerbatim: rootIsVerbatim,
      }));
    let queueIdx = 0;
    const traversed: TraversedCandidate[] = [];
    const seen = new Set<string>();
    const record = (candidatePath: string, fullPath: string): void => {
      const key = `${candidatePath}\0${fullPath}`;
      if (!seen.has(key)) {
        seen.add(key);
        traversed.push({ path: candidatePath, fullPath });
      }
    };
    const joinRemaining = (
      base: string,
      items: ReadonlyArray<{ seg: string; fromSymlink: boolean; isVerbatim: boolean }>,
      startIdx: number,
    ): string => {
      if (startIdx >= items.length) {
        return base;
      }
      const parts: string[] = [];
      for (let i = startIdx; i < items.length; i += 1) {
        parts.push(items[i]!.seg);
      }
      return joinPreservingSegmentsForPlatform(base, parts.join(win32.sep), "win32");
    };
    const hasUnsafeRemainingWin32Segment = (
      items: ReadonlyArray<{ seg: string; fromSymlink: boolean; isVerbatim: boolean }>,
      startIdx: number,
    ): boolean => {
      for (let i = startIdx; i < items.length; i += 1) {
        const rem = items[i]!;
        if (rem.seg === "" || rem.seg === "." || rem.seg === "..") {
          continue;
        }
        if (normalizeWin32LookupSegment(rem.seg, rem.isVerbatim) === null) {
          return true;
        }
      }
      return false;
    };

    let currentFullPath = joinRemaining(current, queue, queueIdx);
    if (currentFullPath.length > MAX_WALK_PATH_LENGTH) {
      return { traversed: [], blockedByError: true };
    }

    let symlinkHops = 0;
    let walkSteps = 0;
    const ignoreNameTooLong = options?.ignoreNameTooLong === true;

    while (queueIdx < queue.length) {
      walkSteps += 1;
      if (walkSteps > MAX_WALK_COMPONENTS) {
        return { traversed: [], blockedByError: true };
      }
      const item = queue[queueIdx]!;
      queueIdx += 1;
      const seg = item.seg;
      if (seg === "" || seg === ".") {
        if (seg === "." && currentIsFile) {
          return { traversed: [], blockedByError: true };
        }
        continue;
      }
      if (seg === "..") {
        if (currentIsFile) {
          return { traversed: [], blockedByError: true };
        }
        if (stack.length > 1) {
          stack.pop();
          const nextParent = stack[stack.length - 1]!.canonical;
          if (!isWin32LocalDrivePath(nextParent)) {
            return { traversed: [], blockedByError: true };
          }
          current = nextParent;
        }
        if (queueIdx < queue.length && queue[queueIdx]!.seg === "..") {
          record(current, current);
        } else {
          currentFullPath = joinRemaining(current, queue, queueIdx);
          if (currentFullPath.length > MAX_WALK_PATH_LENGTH) {
            return { traversed: [], blockedByError: true };
          }
          record(current, currentFullPath);
        }
        continue;
      }

      const lookupSeg = normalizeWin32LookupSegment(seg, item.isVerbatim);
      if (lookupSeg === null) {
        return { traversed: [], blockedByError: true };
      }

      const next = win32.join(current, lookupSeg);
      if (next.length > MAX_WALK_PATH_LENGTH) {
        return { traversed: [], blockedByError: true };
      }
      const fullNext = currentFullPath;
      if (currentIsFile || stack.length === 0) {
        if (hasUnsafeRemainingWin32Segment(queue, queueIdx)) {
          return { traversed: [], blockedByError: true };
        }
        record(current, current);
        record(fullNext, fullNext);
        break;
      }

      let step: Win32HandleStepResult;
      try {
        step = handleOps.stepComponent(stack[stack.length - 1]!.handle, lookupSeg);
      } catch {
        return { traversed: [], blockedByError: true };
      }

      if (step.kind === "missing") {
        if (hasUnsafeRemainingWin32Segment(queue, queueIdx)) {
          return { traversed: [], blockedByError: true };
        }
        record(fullNext, fullNext);
        if (lookupSeg !== seg) {
          const normalizedFull = joinRemaining(next, queue, queueIdx);
          if (normalizedFull.length > MAX_WALK_PATH_LENGTH) {
            return { traversed: [], blockedByError: true };
          }
          record(next, normalizedFull);
          if (normalizedFull !== next) {
            record(normalizedFull, normalizedFull);
          }
        }
        break;
      }
      if (step.kind === "not_dir") {
        if (hasUnsafeRemainingWin32Segment(queue, queueIdx)) {
          return { traversed: [], blockedByError: true };
        }
        record(current, current);
        record(fullNext, fullNext);
        break;
      }
      if (step.kind === "error") {
        if (step.code === "ENAMETOOLONG" && ignoreNameTooLong && !item.fromSymlink) {
          if (hasUnsafeRemainingWin32Segment(queue, queueIdx)) {
            return { traversed: [], blockedByError: true };
          }
          record(fullNext, fullNext);
          break;
        }
        return { traversed: [], blockedByError: true };
      }

      if (step.kind === "reparse") {
        symlinkHops += 1;
        if (symlinkHops > MAX_SYMLINK_HOPS) {
          return { traversed: [], blockedByError: true };
        }
        record(next, fullNext);
        if (fullNext !== next) {
          record(fullNext, fullNext);
        }

        const linkTarget = step.target;
        if (
          typeof linkTarget !== "string" ||
          !linkTarget ||
          linkTarget.includes("\0") ||
          linkTarget.length > MAX_WALK_PATH_LENGTH
        ) {
          return { traversed: [], blockedByError: true };
        }

        const isTargetAbs = isAbsolutePathSpelling(linkTarget) || win32.isAbsolute(linkTarget);
        const remainingCount = queue.length - queueIdx;
        if (isTargetAbs) {
          if (!isLocalAbsoluteFsPath(linkTarget, "win32")) {
            // Local reparse point targeting a UNC/device path: fail closed with zero further FS calls.
            return { traversed: [], blockedByError: true };
          }
          const fullTarget = joinRemaining(linkTarget, queue, queueIdx);
          if (fullTarget.length > MAX_WALK_PATH_LENGTH) {
            return { traversed: [], blockedByError: true };
          }
          record(linkTarget, fullTarget);
          if (fullTarget !== linkTarget) {
            record(fullTarget, fullTarget);
          }
          const targetParts = splitRootAndSegments(linkTarget, "win32");
          if (
            !targetParts ||
            walkSteps + targetParts.segments.length + remainingCount > MAX_WALK_COMPONENTS
          ) {
            return { traversed: [], blockedByError: true };
          }
          let targetRootRes: Win32RootOpenResult;
          try {
            targetRootRes = handleOps.openRootDir(targetParts.root);
          } catch {
            return { traversed: [], blockedByError: true };
          }
          if (targetRootRes.kind !== "dir") {
            return { traversed: [], blockedByError: true };
          }
          trackHandle(targetRootRes.handle);
          if (!isWin32LocalDrivePath(targetRootRes.canonicalPath)) {
            return { traversed: [], blockedByError: true };
          }
          stack = [{ handle: targetRootRes.handle, canonical: targetRootRes.canonicalPath }];
          current = targetRootRes.canonicalPath;
          currentIsFile = false;
          // Reparse substitute names use NT-native semantics (never strip trailing dots/spaces).
          const filteredTargetSegments = targetParts.segments.filter((s) => s !== "" && s !== ".");
          queue = [
            ...filteredTargetSegments.map((targetSeg) => ({
              seg: targetSeg,
              fromSymlink: true,
              isVerbatim: true,
            })),
            ...queue.slice(queueIdx),
          ];
          queueIdx = 0;
          currentFullPath = joinRemaining(current, queue, 0);
          if (currentFullPath.length > MAX_WALK_PATH_LENGTH) {
            return { traversed: [], blockedByError: true };
          }
        } else {
          const rawTarget = joinPreservingSegmentsForPlatform(current, linkTarget, "win32");
          const fullTarget = joinRemaining(rawTarget, queue, queueIdx);
          if (rawTarget.length > MAX_WALK_PATH_LENGTH || fullTarget.length > MAX_WALK_PATH_LENGTH) {
            return { traversed: [], blockedByError: true };
          }
          record(rawTarget, fullTarget);
          if (fullTarget !== rawTarget) {
            record(fullTarget, fullTarget);
          }
          const rawRelSegments = splitRelativeSegments(linkTarget, "win32");
          if (walkSteps + rawRelSegments.length + remainingCount > MAX_WALK_COMPONENTS) {
            return { traversed: [], blockedByError: true };
          }
          const filteredRelSegments = rawRelSegments.filter((s) => s !== "" && s !== ".");
          queue = [
            ...filteredRelSegments.map((targetSeg) => ({
              seg: targetSeg,
              fromSymlink: true,
              isVerbatim: true,
            })),
            ...queue.slice(queueIdx),
          ];
          queueIdx = 0;
          currentFullPath = joinRemaining(current, queue, 0);
          if (currentFullPath.length > MAX_WALK_PATH_LENGTH) {
            return { traversed: [], blockedByError: true };
          }
        }
        continue;
      }

      if (step.kind === "dir") {
        trackHandle(step.handle);
        if (!isValidWin32CanonicalSegment(step.canonicalName)) {
          return { traversed: [], blockedByError: true };
        }
        const nextCanonical = win32.join(current, step.canonicalName);
        if (nextCanonical.length > MAX_WALK_PATH_LENGTH || !isWin32LocalDrivePath(nextCanonical)) {
          return { traversed: [], blockedByError: true };
        }
        stack.push({ handle: step.handle, canonical: nextCanonical });
        current = nextCanonical;
        currentIsFile = false;
        currentFullPath = joinRemaining(current, queue, queueIdx);
        if (currentFullPath.length > MAX_WALK_PATH_LENGTH) {
          return { traversed: [], blockedByError: true };
        }
        record(current, currentFullPath);
        if (next !== current) {
          record(next, fullNext);
        }
        continue;
      }

      if (step.kind === "file") {
        if (!isValidWin32CanonicalSegment(step.canonicalName)) {
          return { traversed: [], blockedByError: true };
        }
        const nextCanonical = win32.join(current, step.canonicalName);
        if (nextCanonical.length > MAX_WALK_PATH_LENGTH || !isWin32LocalDrivePath(nextCanonical)) {
          return { traversed: [], blockedByError: true };
        }
        current = nextCanonical;
        currentIsFile = true;
        currentFullPath = joinRemaining(current, queue, queueIdx);
        if (currentFullPath.length > MAX_WALK_PATH_LENGTH) {
          return { traversed: [], blockedByError: true };
        }
        record(current, currentFullPath);
        if (next !== current) {
          record(next, fullNext);
        }
        continue;
      }

      return { traversed: [], blockedByError: true };
    }

    return { traversed, blockedByError: false };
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

/**
 * Walks a local absolute filesystem path component-by-component with bounded symlink expansion,
 * recording every intermediate traversed path and resolved symlink target so workspace-relative
 * and global deny rules catch multi-hop symlinks (e.g. `alias -> private`, `private/exit -> public`).
 */
function walkPathForBlocklist(
  fsPath: string,
  fsOps: BlocklistFsOps,
  platform: NodeJS.Platform,
  options?: BlocklistWalkOptions,
): { traversed: TraversedCandidate[]; blockedByError: boolean } {
  if (!isLocalAbsoluteFsPath(fsPath, platform)) {
    return { traversed: [], blockedByError: false };
  }
  if (fsPath.length > MAX_WALK_PATH_LENGTH) {
    return { traversed: [], blockedByError: true };
  }
  if (platform === "win32") {
    return walkWin32PathForBlocklist(fsPath, fsOps.win32HandleOps, options);
  }
  const pathApi = getPathApi(platform);
  const normalized = normalizeLocalFsPath(fsPath, platform);
  const parsedRoot = splitRootAndSegments(normalized, platform);
  if (!parsedRoot || parsedRoot.segments.length > MAX_WALK_COMPONENTS) {
    return { traversed: [], blockedByError: true };
  }

  let current = parsedRoot.root;
  let queue: Array<{ seg: string; fromSymlink: boolean }> = parsedRoot.segments
    .filter((seg) => seg !== "" && seg !== ".")
    .map((seg) => ({
      seg,
      fromSymlink: false,
    }));
  let queueIdx = 0;
  const traversed: TraversedCandidate[] = [];
  const seen = new Set<string>();
  const record = (candidatePath: string, fullPath: string): void => {
    const key = `${candidatePath}\0${fullPath}`;
    if (!seen.has(key)) {
      seen.add(key);
      traversed.push({ path: candidatePath, fullPath });
    }
  };
  const joinRemaining = (
    base: string,
    items: ReadonlyArray<{ seg: string; fromSymlink: boolean }>,
    startIdx: number,
  ): string => {
    if (startIdx >= items.length) {
      return base;
    }
    const parts: string[] = [];
    for (let i = startIdx; i < items.length; i += 1) {
      parts.push(items[i]!.seg);
    }
    return joinPreservingSegmentsForPlatform(base, parts.join(pathApi.sep), platform);
  };

  let currentFullPath = joinRemaining(current, queue, queueIdx);
  if (currentFullPath.length > MAX_WALK_PATH_LENGTH) {
    return { traversed: [], blockedByError: true };
  }

  let symlinkHops = 0;
  let walkSteps = 0;
  const ignoreNameTooLong = options?.ignoreNameTooLong === true;

  while (queueIdx < queue.length) {
    walkSteps += 1;
    if (walkSteps > MAX_WALK_COMPONENTS) {
      return { traversed: [], blockedByError: true };
    }
    const item = queue[queueIdx]!;
    queueIdx += 1;
    const seg = item.seg;
    if (seg === "" || seg === ".") {
      continue;
    }
    if (seg === "..") {
      const nextParent = pathApi.dirname(current);
      if (nextParent !== current) {
        current = nextParent;
      }
      if (queueIdx < queue.length && queue[queueIdx]!.seg === "..") {
        record(current, current);
      } else {
        currentFullPath = joinRemaining(current, queue, queueIdx);
        if (currentFullPath.length > MAX_WALK_PATH_LENGTH) {
          return { traversed: [], blockedByError: true };
        }
        record(current, currentFullPath);
      }
      continue;
    }

    const next = pathApi.join(current, seg);
    if (next.length > MAX_WALK_PATH_LENGTH) {
      return { traversed: [], blockedByError: true };
    }
    const fullNext = currentFullPath;
    let stat: { isSymbolicLink(): boolean } | undefined;
    try {
      stat = fsOps.lstatSync(next);
    } catch (error) {
      const code = (error as NodeJS.ErrnoException)?.code;
      if (code === "ENOENT") {
        stat = undefined;
      } else if (code === "ENOTDIR") {
        record(current, current);
        record(fullNext, fullNext);
        break;
      } else if (code === "ENAMETOOLONG" && ignoreNameTooLong && !item.fromSymlink) {
        record(fullNext, fullNext);
        break;
      } else {
        return { traversed: [], blockedByError: true };
      }
    }

    if (!stat) {
      record(fullNext, fullNext);
      break;
    }

    if (stat.isSymbolicLink()) {
      symlinkHops += 1;
      if (symlinkHops > MAX_SYMLINK_HOPS) {
        return { traversed: [], blockedByError: true };
      }
      record(next, fullNext);
      if (fullNext !== next) {
        record(fullNext, fullNext);
      }

      let linkTarget: string;
      try {
        linkTarget = fsOps.readlinkSync(next);
      } catch {
        return { traversed: [], blockedByError: true };
      }
      if (!linkTarget || linkTarget.includes("\0") || linkTarget.length > MAX_WALK_PATH_LENGTH) {
        return { traversed: [], blockedByError: true };
      }

      const isTargetAbs =
        platform === "win32"
          ? isAbsolutePathSpelling(linkTarget) || pathApi.isAbsolute(linkTarget)
          : linkTarget.startsWith("/");

      const remainingCount = queue.length - queueIdx;
      if (isTargetAbs) {
        if (!isLocalAbsoluteFsPath(linkTarget, platform)) {
          // Local symlink targeting a UNC/device path cannot be safely resolved without
          // network/device I/O: fail closed without issuing further filesystem calls.
          return { traversed: [], blockedByError: true };
        }
        const normTarget = normalizeLocalFsPath(linkTarget, platform);
        const fullTarget = joinRemaining(normTarget, queue, queueIdx);
        if (fullTarget.length > MAX_WALK_PATH_LENGTH) {
          return { traversed: [], blockedByError: true };
        }
        record(normTarget, fullTarget);
        if (fullTarget !== normTarget) {
          record(fullTarget, fullTarget);
        }
        const targetParts = splitRootAndSegments(normTarget, platform);
        if (
          !targetParts ||
          walkSteps + targetParts.segments.length + remainingCount > MAX_WALK_COMPONENTS
        ) {
          return { traversed: [], blockedByError: true };
        }
        current = targetParts.root;
        const filteredTargetSegments = targetParts.segments.filter((s) => s !== "" && s !== ".");
        queue = [
          ...filteredTargetSegments.map((targetSeg) => ({ seg: targetSeg, fromSymlink: true })),
          ...queue.slice(queueIdx),
        ];
        queueIdx = 0;
        currentFullPath = joinRemaining(current, queue, 0);
        if (currentFullPath.length > MAX_WALK_PATH_LENGTH) {
          return { traversed: [], blockedByError: true };
        }
      } else {
        const rawTarget = joinPreservingSegmentsForPlatform(current, linkTarget, platform);
        const fullTarget = joinRemaining(rawTarget, queue, queueIdx);
        if (rawTarget.length > MAX_WALK_PATH_LENGTH || fullTarget.length > MAX_WALK_PATH_LENGTH) {
          return { traversed: [], blockedByError: true };
        }
        record(rawTarget, fullTarget);
        if (fullTarget !== rawTarget) {
          record(fullTarget, fullTarget);
        }
        const rawRelSegments = splitRelativeSegments(linkTarget, platform);
        if (walkSteps + rawRelSegments.length + remainingCount > MAX_WALK_COMPONENTS) {
          return { traversed: [], blockedByError: true };
        }
        const filteredRelSegments = rawRelSegments.filter((s) => s !== "" && s !== ".");
        queue = [
          ...filteredRelSegments.map((targetSeg) => ({
            seg: targetSeg,
            fromSymlink: true,
          })),
          ...queue.slice(queueIdx),
        ];
        queueIdx = 0;
        currentFullPath = joinRemaining(current, queue, 0);
        if (currentFullPath.length > MAX_WALK_PATH_LENGTH) {
          return { traversed: [], blockedByError: true };
        }
      }
      continue;
    }

    current = next;
    record(current, currentFullPath);
  }

  return { traversed, blockedByError: false };
}

interface Win32CanonicalWalkResult {
  stack: Win32HandleFrame[];
  current: string;
  currentIsFile: boolean;
  canonicalPaths: string[];
  blockedByError: boolean;
}

function walkWin32BlocklistCanonicalHandle(
  initialStack: readonly Win32HandleFrame[],
  initialCanonical: string,
  initialIsFile: boolean,
  segments: readonly string[],
  isVerbatim: boolean,
  handleOps: Win32HandleTraversalOps,
  trackHandle: (handle: unknown) => unknown,
  hops: { count: number },
  steps: { count: number },
  allowMissing: boolean,
  ignoreNameTooLong: boolean,
): Win32CanonicalWalkResult {
  if (segments.length > MAX_WALK_COMPONENTS) {
    return { stack: [], current: "", currentIsFile: false, canonicalPaths: [], blockedByError: true };
  }
  let stack = [...initialStack];
  let current = initialCanonical;
  let currentIsFile = initialIsFile;
  const missingParts: string[] = [];
  let sawNotDir = false;

  for (const seg of segments) {
    steps.count += 1;
    if (steps.count > MAX_WALK_COMPONENTS) {
      return { stack: [], current: "", currentIsFile: false, canonicalPaths: [], blockedByError: true };
    }
    if (seg === "") {
      continue;
    }
    if (seg === ".") {
      if (currentIsFile) {
        return { stack: [], current: "", currentIsFile: false, canonicalPaths: [], blockedByError: true };
      }
      continue;
    }
    if (seg === "..") {
      if (missingParts.length > 0) {
        missingParts.pop();
        continue;
      }
      if (currentIsFile) {
        return { stack: [], current: "", currentIsFile: false, canonicalPaths: [], blockedByError: true };
      }
      if (stack.length > 1) {
        stack.pop();
        const parent = stack[stack.length - 1]!.canonical;
        if (!isWin32LocalDrivePath(parent)) {
          return { stack: [], current: "", currentIsFile: false, canonicalPaths: [], blockedByError: true };
        }
        current = parent;
      }
      continue;
    }

    const lookupSeg = normalizeWin32LookupSegment(seg, isVerbatim);
    if (lookupSeg === null) {
      return { stack: [], current: "", currentIsFile: false, canonicalPaths: [], blockedByError: true };
    }

    if (missingParts.length > 0) {
      if (!allowMissing) {
        return { stack: [], current: "", currentIsFile: false, canonicalPaths: [], blockedByError: true };
      }
      missingParts.push(lookupSeg);
      continue;
    }

    if (currentIsFile) {
      if (!allowMissing) {
        return { stack: [], current: "", currentIsFile: false, canonicalPaths: [], blockedByError: true };
      }
      sawNotDir = true;
      missingParts.push(lookupSeg);
      continue;
    }

    if (stack.length === 0) {
      return { stack: [], current: "", currentIsFile: false, canonicalPaths: [], blockedByError: true };
    }

    const next = win32.join(current, lookupSeg);
    if (next.length > MAX_WALK_PATH_LENGTH) {
      return { stack: [], current: "", currentIsFile: false, canonicalPaths: [], blockedByError: true };
    }
    let step: Win32HandleStepResult;
    try {
      step = handleOps.stepComponent(stack[stack.length - 1]!.handle, lookupSeg);
    } catch {
      return { stack: [], current: "", currentIsFile: false, canonicalPaths: [], blockedByError: true };
    }

    if (step.kind === "missing") {
      if (!allowMissing) {
        return { stack: [], current: "", currentIsFile: false, canonicalPaths: [], blockedByError: true };
      }
      missingParts.push(lookupSeg);
      continue;
    }

    if (step.kind === "not_dir") {
      if (!allowMissing) {
        return { stack: [], current: "", currentIsFile: false, canonicalPaths: [], blockedByError: true };
      }
      sawNotDir = true;
      missingParts.push(lookupSeg);
      continue;
    }

    if (step.kind === "error") {
      if (step.code === "ENAMETOOLONG" && ignoreNameTooLong && allowMissing) {
        missingParts.push(lookupSeg);
        continue;
      }
      return { stack: [], current: "", currentIsFile: false, canonicalPaths: [], blockedByError: true };
    }

    if (step.kind === "reparse") {
      hops.count += 1;
      if (hops.count > MAX_SYMLINK_HOPS) {
        return { stack: [], current: "", currentIsFile: false, canonicalPaths: [], blockedByError: true };
      }
      const linkTarget = step.target;
      if (
        typeof linkTarget !== "string" ||
        !linkTarget ||
        linkTarget.includes("\0") ||
        linkTarget.length > MAX_WALK_PATH_LENGTH
      ) {
        return { stack: [], current: "", currentIsFile: false, canonicalPaths: [], blockedByError: true };
      }

      const isTargetAbs = isAbsolutePathSpelling(linkTarget) || win32.isAbsolute(linkTarget);
      if (isTargetAbs) {
        if (!isWin32LocalDrivePath(linkTarget)) {
          // Local reparse point targets a UNC/device/ambiguous path: fail closed with zero further FS calls.
          return { stack: [], current: "", currentIsFile: false, canonicalPaths: [], blockedByError: true };
        }
        const targetParts = splitRootAndSegments(linkTarget, "win32");
        if (!targetParts || targetParts.segments.length > MAX_WALK_COMPONENTS) {
          return { stack: [], current: "", currentIsFile: false, canonicalPaths: [], blockedByError: true };
        }
        let targetRootRes: Win32RootOpenResult;
        try {
          targetRootRes = handleOps.openRootDir(targetParts.root);
        } catch {
          return { stack: [], current: "", currentIsFile: false, canonicalPaths: [], blockedByError: true };
        }
        if (targetRootRes.kind !== "dir") {
          return { stack: [], current: "", currentIsFile: false, canonicalPaths: [], blockedByError: true };
        }
        trackHandle(targetRootRes.handle);
        if (!isWin32LocalDrivePath(targetRootRes.canonicalPath)) {
          return { stack: [], current: "", currentIsFile: false, canonicalPaths: [], blockedByError: true };
        }
        const resolved = walkWin32BlocklistCanonicalHandle(
          [{ handle: targetRootRes.handle, canonical: targetRootRes.canonicalPath }],
          targetRootRes.canonicalPath,
          false,
          targetParts.segments,
          // Reparse substitute names use NT-native semantics (never strip trailing dots/spaces).
          true,
          handleOps,
          trackHandle,
          hops,
          steps,
          false,
          false,
        );
        if (resolved.blockedByError || resolved.canonicalPaths.length === 0) {
          return { stack: [], current: "", currentIsFile: false, canonicalPaths: [], blockedByError: true };
        }
        stack = resolved.stack;
        current = resolved.current;
        currentIsFile = resolved.currentIsFile;
      } else {
        const relSegments = splitRelativeSegments(linkTarget, "win32");
        if (relSegments.length > MAX_WALK_COMPONENTS) {
          return { stack: [], current: "", currentIsFile: false, canonicalPaths: [], blockedByError: true };
        }
        const resolved = walkWin32BlocklistCanonicalHandle(
          stack,
          current,
          false,
          relSegments,
          // Relative NT symlink targets also use NT-native semantics.
          true,
          handleOps,
          trackHandle,
          hops,
          steps,
          false,
          false,
        );
        if (resolved.blockedByError || resolved.canonicalPaths.length === 0) {
          return { stack: [], current: "", currentIsFile: false, canonicalPaths: [], blockedByError: true };
        }
        stack = resolved.stack;
        current = resolved.current;
        currentIsFile = resolved.currentIsFile;
      }
      continue;
    }

    if (step.kind === "dir") {
      trackHandle(step.handle);
      if (!isValidWin32CanonicalSegment(step.canonicalName)) {
        return { stack: [], current: "", currentIsFile: false, canonicalPaths: [], blockedByError: true };
      }
      const nextCanonical = win32.join(current, step.canonicalName);
      if (nextCanonical.length > MAX_WALK_PATH_LENGTH || !isWin32LocalDrivePath(nextCanonical)) {
        return { stack: [], current: "", currentIsFile: false, canonicalPaths: [], blockedByError: true };
      }
      stack.push({ handle: step.handle, canonical: nextCanonical });
      current = nextCanonical;
      currentIsFile = false;
      continue;
    }

    if (step.kind === "file") {
      if (!isValidWin32CanonicalSegment(step.canonicalName)) {
        return { stack: [], current: "", currentIsFile: false, canonicalPaths: [], blockedByError: true };
      }
      const nextCanonical = win32.join(current, step.canonicalName);
      if (nextCanonical.length > MAX_WALK_PATH_LENGTH || !isWin32LocalDrivePath(nextCanonical)) {
        return { stack: [], current: "", currentIsFile: false, canonicalPaths: [], blockedByError: true };
      }
      current = nextCanonical;
      currentIsFile = true;
      continue;
    }

    return { stack: [], current: "", currentIsFile: false, canonicalPaths: [], blockedByError: true };
  }

  const full = missingParts.length === 0 ? current : win32.join(current, ...missingParts);
  const canonicalPaths = sawNotDir && full !== current ? [current, full] : [full];
  return { stack, current, currentIsFile, canonicalPaths, blockedByError: false };
}

function tryCanonicalizeForBlocklist(
  fsPath: string,
  fsOps: BlocklistFsOps,
  platform: NodeJS.Platform,
  options?: BlocklistWalkOptions,
): { canonicalPaths: string[]; blockedByError: boolean } {
  if (!isLocalAbsoluteFsPath(fsPath, platform)) {
    return { canonicalPaths: [], blockedByError: false };
  }
  if (fsPath.length > MAX_WALK_PATH_LENGTH) {
    return { canonicalPaths: [], blockedByError: true };
  }
  const ignoreNameTooLong = options?.ignoreNameTooLong === true;

  if (platform === "win32") {
    const handleOps = fsOps.win32HandleOps;
    if (!handleOps) {
      // Handle-relative no-reparse traversal is unavailable on Win32: fail closed without
      // calling pathname-based `lstatSync`/`readlinkSync`/`realpathSync`.
      return { canonicalPaths: [], blockedByError: true };
    }
    const parsedRoot = splitRootAndSegments(fsPath, "win32");
    if (!parsedRoot || parsedRoot.segments.length > MAX_WALK_COMPONENTS) {
      return { canonicalPaths: [], blockedByError: true };
    }
    const openedHandles: unknown[] = [];
    const trackHandle = (handle: unknown): unknown => {
      openedHandles.push(handle);
      return handle;
    };
    try {
      let rootRes: Win32RootOpenResult;
      try {
        rootRes = handleOps.openRootDir(parsedRoot.root);
      } catch {
        return { canonicalPaths: [], blockedByError: true };
      }
      if (rootRes.kind !== "dir") {
        return { canonicalPaths: [], blockedByError: true };
      }
      trackHandle(rootRes.handle);
      if (!isWin32LocalDrivePath(rootRes.canonicalPath)) {
        return { canonicalPaths: [], blockedByError: true };
      }
      const walked = walkWin32BlocklistCanonicalHandle(
        [{ handle: rootRes.handle, canonical: rootRes.canonicalPath }],
        rootRes.canonicalPath,
        false,
        parsedRoot.segments,
        isWin32VerbatimPath(fsPath),
        handleOps,
        trackHandle,
        { count: 0 },
        { count: 0 },
        true,
        ignoreNameTooLong,
      );
      return { canonicalPaths: walked.canonicalPaths, blockedByError: walked.blockedByError };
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

  const pathApi = getPathApi(platform);
  const missingParts: string[] = [];
  let ancestor = normalizeLocalFsPath(fsPath, platform);
  let sawNotDir = false;
  let steps = 0;
  while (true) {
    steps += 1;
    if (steps > MAX_WALK_COMPONENTS) {
      return { canonicalPaths: [], blockedByError: true };
    }
    try {
      const canonical = fsOps.realpathSync(ancestor);
      const full =
        missingParts.length === 0 ? canonical : pathApi.join(canonical, ...[...missingParts].reverse());
      const canonicalPaths = sawNotDir && full !== canonical ? [canonical, full] : [full];
      return { canonicalPaths, blockedByError: false };
    } catch (error) {
      const code = (error as NodeJS.ErrnoException)?.code;
      if (
        code !== "ENOENT" &&
        code !== "ENOTDIR" &&
        !(ignoreNameTooLong && code === "ENAMETOOLONG")
      ) {
        // EACCES, EPERM, ELOOP, ENAMETOOLONG (for structured paths), EIO, or any other unverifiable fs error: fail closed.
        return { canonicalPaths: [], blockedByError: true };
      }
      if (code === "ENOTDIR") {
        sawNotDir = true;
      }
      const parent = pathApi.dirname(ancestor);
      const name = pathApi.basename(ancestor);
      try {
        if (fsOps.lstatSync(ancestor)) {
          // Dangling symlink or symlink with overlong target (lstat finds entry, realpath fails): fail closed.
          return { canonicalPaths: [], blockedByError: true };
        }
      } catch (lstatError) {
        const lstatCode = (lstatError as NodeJS.ErrnoException)?.code;
        if (
          lstatCode !== "ENOENT" &&
          !(code === "ENOTDIR" && lstatCode === "ENOTDIR") &&
          !(ignoreNameTooLong && code === "ENAMETOOLONG" && lstatCode === "ENAMETOOLONG")
        ) {
          return { canonicalPaths: [], blockedByError: true };
        }
      }
      if (parent === ancestor) {
        return { canonicalPaths: [], blockedByError: true };
      }
      if (name === "..") {
        try {
          if (fsOps.lstatSync(parent)) {
            return { canonicalPaths: [], blockedByError: true };
          }
        } catch (parentError) {
          const parentCode = (parentError as NodeJS.ErrnoException)?.code;
          if (
            parentCode !== "ENOENT" &&
            parentCode !== "ENOTDIR" &&
            !(ignoreNameTooLong && parentCode === "ENAMETOOLONG")
          ) {
            return { canonicalPaths: [], blockedByError: true };
          }
        }
        return { canonicalPaths: [], blockedByError: false };
      }
      if (name !== ".") {
        missingParts.push(name);
      }
      ancestor = parent;
    }
  }
}

const COMMAND_TOKEN_DELIMITERS = new Set(['"', "'", "`", "<", ">", "|", ";", "&", "(", ")"]);
const COMPOSITE_WORD_DELIMITERS = new Set(["`", "<", ">", "|", ";", "&", "(", ")"]);

function isShellWhitespace(ch: string, platform: NodeJS.Platform): boolean {
  if (platform === "win32") {
    return ch === " " || ch === "\t" || ch === "\r" || ch === "\n";
  }
  // POSIX shells only treat ASCII space, tab, and newline as word separators; bare `\r` is literal.
  return ch === " " || ch === "\t" || ch === "\n";
}

function isHorizontalWhitespace(ch: string): boolean {
  return ch === " " || ch === "\t";
}

function isCommandDelimiter(ch: string, platform: NodeJS.Platform): boolean {
  return COMMAND_TOKEN_DELIMITERS.has(ch) || isShellWhitespace(ch, platform);
}

function isCompositeWordDelimiter(ch: string, platform: NodeJS.Platform): boolean {
  return COMPOSITE_WORD_DELIMITERS.has(ch) || isShellWhitespace(ch, platform);
}

function normalizeUnquotedCrlf(text: string, platform: NodeJS.Platform): string {
  let out = "";
  let i = 0;
  const len = text.length;
  let inDoubleQuote = false;
  let noMoreSingleQuote = false;
  let noMoreDoubleQuote = false;
  let atWordStart = true;

  while (i < len) {
    const ch = text[i]!;
    if (ch === "#" && !inDoubleQuote && atWordStart) {
      while (i < len && text[i] !== "\n") {
        if (text[i] === "\r" && i + 1 < len && text[i + 1] === "\n") {
          i += 1;
          break;
        }
        out += text[i]!;
        i += 1;
      }
      continue;
    }
    if (ch === "'" && !inDoubleQuote) {
      if (!noMoreSingleQuote) {
        const closeIdx = text.indexOf("'", i + 1);
        if (closeIdx !== -1) {
          out += text.slice(i, closeIdx + 1);
          i = closeIdx + 1;
          atWordStart = false;
          continue;
        }
        noMoreSingleQuote = true;
      }
      out += ch;
      i += 1;
      atWordStart = false;
      continue;
    }
    if (ch === '"') {
      if (inDoubleQuote) {
        inDoubleQuote = false;
      } else if (!noMoreDoubleQuote) {
        if (findClosingDoubleQuote(text, i, platform) !== -1) {
          inDoubleQuote = true;
        } else {
          noMoreDoubleQuote = true;
        }
      }
      out += ch;
      i += 1;
      atWordStart = false;
      continue;
    }
    if (ch === "\\" && i + 1 < len) {
      const next = text[i + 1]!;
      if (next === "\n") {
        out += "\\\n";
        i += 2;
        continue;
      }
      if (next === "\r" && i + 2 < len && text[i + 2] === "\n") {
        out += "\\\r\n";
        i += 3;
        continue;
      }
      if (inDoubleQuote && (next === '"' || next === "\\")) {
        out += "\\" + next;
        i += 2;
        atWordStart = false;
        continue;
      }
      if (!inDoubleQuote) {
        out += "\\" + next;
        i += 2;
        atWordStart = false;
        continue;
      }
    }
    if (!inDoubleQuote && ch === "\r" && i + 1 < len && text[i + 1] === "\n") {
      out += "\n";
      i += 2;
      atWordStart = true;
      continue;
    }
    out += ch;
    atWordStart = !inDoubleQuote && isCompositeWordDelimiter(ch, platform);
    i += 1;
  }

  return out;
}

interface ShellCommandToken {
  raw: string;
  unescaped: string;
  hasEscape: boolean;
}

function findClosingDoubleQuote(text: string, openIdx: number, platform: NodeJS.Platform): number {
  let j = openIdx + 1;
  const len = text.length;
  while (j < len) {
    const ch = text[j]!;
    if (ch === "\\" && j + 1 < len) {
      const next = text[j + 1]!;
      if (next === "\n") {
        j += 2;
        continue;
      }
      if (next === "\r" && j + 2 < len && text[j + 2] === "\n") {
        j += 3;
        continue;
      }
      if (next === '"' || next === "\\") {
        j += 2;
        continue;
      }
    }
    if (ch === '"') {
      return j;
    }
    j += 1;
  }
  return -1;
}

function extractShellEscapedTokens(text: string, platform: NodeJS.Platform): ShellCommandToken[] {
  const results: ShellCommandToken[] = [];
  let i = 0;
  const len = text.length;
  let inDoubleQuote = false;
  let noMoreSingleQuote = false;
  let noMoreDoubleQuote = false;
  let atWordStart = true;

  while (i < len) {
    while (i < len) {
      const ch = text[i]!;
      if (ch === "#" && !inDoubleQuote && atWordStart) {
        // POSIX shell comment: skip to end-of-line so apostrophes/quotes inside
        // comments cannot pair across lines and hide subsequent commands.
        while (i < len && text[i] !== "\n") {
          i += 1;
        }
        continue;
      }
      if (ch === "'" && !inDoubleQuote) {
        if (!noMoreSingleQuote) {
          const closeIdx = text.indexOf("'", i + 1);
          if (closeIdx !== -1) {
            // Single-quoted spans are literal in POSIX shells (no backslash-newline
            // continuation or backslash unescaping); quotedRe and
            // extractCompositeQuotedTokens inspect their verbatim contents.
            i = closeIdx + 1;
            atWordStart = false;
            continue;
          }
          noMoreSingleQuote = true;
        }
        i += 1;
        atWordStart = false;
        continue;
      }
      if (ch === '"') {
        if (inDoubleQuote) {
          inDoubleQuote = false;
        } else if (!noMoreDoubleQuote) {
          if (findClosingDoubleQuote(text, i, platform) !== -1) {
            inDoubleQuote = true;
          } else {
            noMoreDoubleQuote = true;
          }
        }
        i += 1;
        atWordStart = false;
        continue;
      }
      if (!isCommandDelimiter(ch, platform)) {
        break;
      }
      atWordStart = isCompositeWordDelimiter(ch, platform);
      i += 1;
    }
    if (i >= len) {
      break;
    }

    let raw = "";
    let unescaped = "";
    let hasEscape = false;

    while (i < len) {
      const ch = text[i]!;
      if (ch === "#" && !inDoubleQuote && atWordStart && unescaped.length === 0) {
        while (i < len && text[i] !== "\n") {
          i += 1;
        }
        break;
      }
      if (ch === "\\" && i + 1 < len) {
        const next = text[i + 1]!;
        if (next === "\n") {
          // POSIX line continuation: discard backslash + LF without ending the token.
          raw += "\\\n";
          hasEscape = true;
          i += 2;
          continue;
        }
        if (next === "\r" && i + 2 < len && text[i + 2] === "\n") {
          // CRLF line continuation: discard backslash + CRLF without ending the token.
          raw += "\\\r\n";
          hasEscape = true;
          i += 3;
          continue;
        }
        if (inDoubleQuote) {
          // Per POSIX double-quote rules, `\` only escapes `"`, `\`, `$`, `` ` ``, and `<newline>`
          // (line continuations are handled above); any other character preserves `\` literally.
          if (
            next === '"' ||
            (platform !== "win32" && (next === "\\" || next === "$" || next === "`"))
          ) {
            raw += "\\" + next;
            unescaped += next;
            hasEscape = true;
            atWordStart = false;
            i += 2;
            continue;
          }
          if (!isCommandDelimiter(next, platform)) {
            raw += "\\" + next;
            unescaped += "\\" + next;
            atWordStart = false;
            i += 2;
            continue;
          }
          raw += "\\";
          unescaped += "\\";
          atWordStart = false;
          i += 1;
          continue;
        }
        if (isHorizontalWhitespace(next)) {
          raw += "\\" + next;
          unescaped += next;
          hasEscape = true;
          atWordStart = false;
          i += 2;
          continue;
        }
        if (next === "\\") {
          // Consume `\\` together so whitespace immediately after an escaped backslash
          // still terminates the token (e.g. `cat foo\\ .env` splits before `.env`).
          raw += "\\\\";
          if (platform !== "win32") {
            unescaped += "\\";
            hasEscape = true;
          } else {
            unescaped += "\\\\";
          }
          atWordStart = false;
          i += 2;
          continue;
        }
        if (platform !== "win32" && next !== "\n") {
          raw += "\\" + next;
          unescaped += next;
          hasEscape = true;
          atWordStart = false;
          i += 2;
          continue;
        }
      }
      if (isCommandDelimiter(ch, platform)) {
        break;
      }
      raw += ch;
      unescaped += ch;
      atWordStart = false;
      i += 1;
    }

    if (raw.length > 0) {
      results.push({ raw, unescaped, hasEscape });
    }
  }

  return results;
}

function extractCompositeQuotedTokens(text: string, platform: NodeJS.Platform): string[] {
  const results: string[] = [];
  let i = 0;
  const len = text.length;
  let noMoreSingleQuote = false;
  let noMoreDoubleQuote = false;
  let atWordStart = true;

  while (i < len) {
    while (i < len) {
      const ch = text[i]!;
      if (ch === "#" && atWordStart) {
        while (i < len && text[i] !== "\n") {
          i += 1;
        }
        continue;
      }
      if (!isCompositeWordDelimiter(ch, platform)) {
        break;
      }
      atWordStart = true;
      i += 1;
    }
    if (i >= len) {
      break;
    }

    let word = "";
    let sawQuote = false;

    while (i < len) {
      const ch = text[i]!;
      if (ch === "#" && atWordStart && word.length === 0 && !sawQuote) {
        while (i < len && text[i] !== "\n") {
          i += 1;
        }
        break;
      }
      if (ch === "'" && !noMoreSingleQuote) {
        const closeIdx = text.indexOf("'", i + 1);
        if (closeIdx === -1) {
          noMoreSingleQuote = true;
          atWordStart = false;
          i += 1;
          break;
        }
        word += text.slice(i + 1, closeIdx);
        sawQuote = true;
        atWordStart = false;
        i = closeIdx + 1;
        continue;
      }
      if (ch === '"' && !noMoreDoubleQuote) {
        let j = i + 1;
        let segment = "";
        let closed = false;
        while (j < len) {
          const inner = text[j]!;
          if (inner === "\\") {
            if (j + 1 < len) {
              const escaped = text[j + 1]!;
              if (escaped === "\n") {
                j += 2;
                continue;
              }
              if (escaped === "\r" && j + 2 < len && text[j + 2] === "\n") {
                j += 3;
                continue;
              }
              if (
                escaped === '"' ||
                (platform !== "win32" && (escaped === "\\" || escaped === "$" || escaped === "`"))
              ) {
                segment += escaped;
              } else {
                segment += "\\" + escaped;
              }
              j += 2;
              continue;
            }
          }
          if (inner === '"') {
            closed = true;
            j += 1;
            break;
          }
          segment += inner;
          j += 1;
        }
        if (!closed) {
          noMoreDoubleQuote = true;
          atWordStart = false;
          i += 1;
          break;
        }
        word += segment;
        sawQuote = true;
        atWordStart = false;
        i = j;
        continue;
      }
      if (ch === "\\" && i + 1 < len) {
        const next = text[i + 1]!;
        if (next === "\n") {
          i += 2;
          continue;
        }
        if (next === "\r" && i + 2 < len && text[i + 2] === "\n") {
          i += 3;
          continue;
        }
        if (isHorizontalWhitespace(next)) {
          word += next;
          atWordStart = false;
          i += 2;
          continue;
        }
        if (next === "\\") {
          word += platform !== "win32" ? "\\" : "\\\\";
          atWordStart = false;
          i += 2;
          continue;
        }
        if (platform !== "win32" && next !== "\n") {
          word += next;
          atWordStart = false;
          i += 2;
          continue;
        }
      }
      if (isCompositeWordDelimiter(ch, platform) || ch === "'" || ch === '"') {
        if (ch === "'" || ch === '"') {
          atWordStart = false;
          i += 1;
        }
        break;
      }
      word += ch;
      atWordStart = false;
      i += 1;
    }

    if (sawQuote && word.length > 0) {
      results.push(word);
    }
  }

  return results;
}

export class PathSourceBlocklist {
  private readonly compiledEnvPatterns: RegExp[];
  private readonly compiledStrictPatterns: RegExp[];
  private readonly allowEnvTemplates: boolean;
  private readonly workspaceRoot?: string;
  private readonly fsOps: BlocklistFsOps;
  private readonly platform: NodeJS.Platform;

  constructor(options: BlocklistOptions = {}) {
    this.allowEnvTemplates = options.allowEnvTemplates ?? false;
    this.workspaceRoot =
      typeof options.workspaceRoot === "string" && options.workspaceRoot.length > 0
        ? options.workspaceRoot
        : undefined;
    this.platform = options.platform ?? process.platform;
    this.fsOps = options.fsOps
      ? {
          realpathSync: options.fsOps.realpathSync ?? DEFAULT_BLOCKLIST_FS_OPS.realpathSync,
          lstatSync: options.fsOps.lstatSync ?? DEFAULT_BLOCKLIST_FS_OPS.lstatSync,
          readlinkSync: options.fsOps.readlinkSync ?? DEFAULT_BLOCKLIST_FS_OPS.readlinkSync,
          win32HandleOps: options.fsOps.win32HandleOps,
        }
      : this.platform === "win32"
        ? {
            ...DEFAULT_BLOCKLIST_FS_OPS,
            get win32HandleOps() {
              return getDefaultWin32HandleOps();
            },
          }
        : DEFAULT_BLOCKLIST_FS_OPS;
    this.compiledEnvPatterns = ENV_DENY_PATTERNS.map(globToRegExp);
    this.compiledStrictPatterns = [
      ...NON_ENV_DENY_PATTERNS,
      ...(options.extraDenyPatterns ?? []),
    ].map(globToRegExp);
  }

  private isBlockedNormalizedCandidate(normalized: string): boolean {
    if (!normalized) {
      return false;
    }
    const candidates = expandT3WorktreeCandidates(normalized);
    const base = getBasename(candidates[0]!).toLowerCase();
    const matchForms = candidates.flatMap((candidate) =>
      candidate.startsWith("/") ? [candidate] : [candidate, `/${candidate}`],
    );

    // Denied directories / non-env artifacts always take precedence over env template exemptions.
    if (this.compiledStrictPatterns.some((regex) => matchForms.some((form) => regex.test(form)))) {
      return true;
    }

    if (this.allowEnvTemplates && ENV_TEMPLATE_BASENAMES.has(base)) {
      return false;
    }

    return this.compiledEnvPatterns.some((regex) => matchForms.some((form) => regex.test(form)));
  }

  private isBlockedRawPath(filePath: string): boolean {
    if (filePath.length === 0) {
      return false;
    }
    const literal = normalizeLiteralCandidate(filePath);
    if (this.isBlockedNormalizedCandidate(literal)) {
      return true;
    }
    const trimmedTilde = normalizeTrimmedTildeCandidate(filePath, this.platform);
    if (trimmedTilde !== null && trimmedTilde !== literal && this.isBlockedNormalizedCandidate(trimmedTilde)) {
      return true;
    }
    if (shouldApplyWin32TrailingNormalization(filePath, this.platform)) {
      const win32Literal = normalizeWin32TrailingDotsAndSpaces(literal);
      if (win32Literal !== literal && this.isBlockedNormalizedCandidate(win32Literal)) {
        return true;
      }
      if (trimmedTilde !== null) {
        const win32Trimmed = normalizeWin32TrailingDotsAndSpaces(trimmedTilde);
        if (
          win32Trimmed !== trimmedTilde &&
          win32Trimmed !== win32Literal &&
          this.isBlockedNormalizedCandidate(win32Trimmed)
        ) {
          return true;
        }
      }
    }
    return false;
  }

  private isBlockedRelativeToAnchor(candidatePath: string, anchor: string): boolean {
    // Check raw prefix-stripped relative tail first so dot-segment traversal through a denied
    // workspace-relative directory (e.g. `<ws>/private/../public/ok.txt`) stays blocked.
    const normCandidate = normalizePathForMatch(candidatePath);
    const normAnchor = normalizePathForMatch(anchor);
    const anchorPrefix = normAnchor === "/" ? "/" : `${normAnchor}/`;
    if (normCandidate.startsWith(anchorPrefix)) {
      const rawRel = normCandidate.slice(anchorPrefix.length);
      if (rawRel.length > 0 && this.isBlockedRawPath(rawRel)) {
        return true;
      }
    }
    // Also check the lexically resolved relative path (e.g. `<ws>/sub/../private/link.txt`).
    if (isWithinForPlatform(anchor, candidatePath, this.platform)) {
      const rel = getPathApi(this.platform).relative(anchor, candidatePath);
      if (rel.length > 0 && this.isBlockedRawPath(rel)) {
        return true;
      }
    }
    if (this.platform === "win32") {
      const win32Candidate = normalizeWin32TrailingDotsAndSpaces(normCandidate);
      const win32Anchor = normalizeWin32TrailingDotsAndSpaces(normAnchor);
      if (win32Candidate !== normCandidate || win32Anchor !== normAnchor) {
        const win32AnchorPrefix = win32Anchor === "/" ? "/" : `${win32Anchor}/`;
        if (win32Candidate.startsWith(win32AnchorPrefix)) {
          const rawRel = win32Candidate.slice(win32AnchorPrefix.length);
          if (rawRel.length > 0 && this.isBlockedRawPath(rawRel)) {
            return true;
          }
        }
        const win32CandidateFs = win32Candidate.replaceAll("/", "\\");
        const win32AnchorFs = win32Anchor.replaceAll("/", "\\");
        if (isWithinForPlatform(win32AnchorFs, win32CandidateFs, "win32")) {
          const rel = win32.relative(win32AnchorFs, win32CandidateFs);
          if (rel.length > 0 && this.isBlockedRawPath(rel)) {
            return true;
          }
        }
      }
    }
    return false;
  }

  /**
   * Resolves the effective base path for relative path fields on `event` (combining
   * `event.context.repoPath` with the pipeline's `workspaceRoot` when applicable).
   */
  resolveEventBasePath(event: RawAgentEvent, workspaceRoot = this.workspaceRoot): string | undefined {
    const rawContext = event.context as unknown;
    if (isRecord(rawContext) && typeof rawContext.repoPath === "string" && rawContext.repoPath.length > 0) {
      const repoPath = rawContext.repoPath;
      if (!isAbsolutePathSpelling(repoPath) && workspaceRoot) {
        return isLocalAbsoluteFsPath(workspaceRoot, this.platform)
          ? joinPreservingSegmentsForPlatform(workspaceRoot, repoPath, this.platform)
          : joinLexicalForBlocklist(workspaceRoot, repoPath);
      }
      return repoPath;
    }
    return workspaceRoot;
  }

  resolveFileTargetBasePath(event: RawAgentEvent, workspaceRoot = this.workspaceRoot): string | undefined {
    const base = event.context?.fileTargetBase;
    return base === undefined ? this.resolveEventBasePath(event, workspaceRoot) : base ?? workspaceRoot;
  }

  /**
   * Checks a path against deny rules across three representations:
   * (a) original spelling (both raw literal and trimmed/tilde-expanded, preserving traversal),
   * (b) `basePath`-anchored & lexically resolved path (e.g. `repoPath: "/ws/.aws"` + `"credentials"`,
   *     including literal relative `~/...` and whitespace-only filenames without trimming),
   * (c) canonical destination on disk via realpath/ancestor resolution (catching symlinks to denied
   *     targets and failing closed on unverifiable filesystem errors such as EACCES/ELOOP).
   */
  isBlockedPath(filePath: string, basePath?: string, workspaceRoot = this.workspaceRoot): boolean {
    return this.isBlockedPathInternal(filePath, basePath, false, workspaceRoot);
  }

  isBlockedResolvedPath(path: string, options: BlocklistResolveOptions = {}): boolean {
    const bases = new Set([options.basePath, ...(options.baseDirs ?? [])]);
    for (const base of bases) {
      if (this.isBlockedPathInternal(path, base, false, this.workspaceRoot, options.canonicalBaseDirs)) {
        return true;
      }
    }
    return false;
  }

  private isBlockedPathInternal(
    filePath: string,
    basePath: string | undefined,
    fromCommandToken: boolean,
    workspaceRoot = this.workspaceRoot,
    extraAnchors: readonly string[] = [],
  ): boolean {
    if (typeof filePath !== "string" || filePath.includes("\0")) {
      return true;
    }
    if (filePath.length === 0) {
      return false;
    }

    // (a) Original spelling (both untrimmed literal and trimmed/tilde-expanded forms).
    if (this.isBlockedRawPath(filePath)) {
      return true;
    }

    const trimmed = trimAsciiShellWhitespace(filePath, this.platform);
    if (this.platform === "win32") {
      // Windows drive-relative paths (`C:alias.txt`, `C:`) resolve against Windows' hidden
      // per-drive current working directory (`=C:`). Without a trusted per-drive base directory
      // and handle-verified resolution, fail closed so drive-relative aliases cannot bypass
      // on-disk symlink/junction deny checks.
      if (isWin32DriveRelativePath(filePath) || isWin32DriveRelativePath(trimmed)) {
        return true;
      }
      if (
        typeof basePath === "string" &&
        basePath.length > 0 &&
        (isWin32DriveRelativePath(basePath) ||
          isWin32DriveRelativePath(trimAsciiShellWhitespace(basePath, this.platform)))
      ) {
        return true;
      }
      if (
        !isAbsolutePathSpelling(filePath) &&
        typeof workspaceRoot === "string" &&
        workspaceRoot.length > 0 &&
        (isWin32DriveRelativePath(workspaceRoot) ||
          isWin32DriveRelativePath(trimAsciiShellWhitespace(workspaceRoot, this.platform)))
      ) {
        return true;
      }
    }
    if (trimmed.startsWith("~/") || trimmed.startsWith("~\\")) {
      const tildeExpanded = `home/${normalizePathForMatch(trimmed).slice(2)}`;
      const resolvedTilde = resolvePathForMatch(tildeExpanded);
      if (resolvedTilde && this.isBlockedRawPath(resolvedTilde)) {
        return true;
      }
    }

    // (b) Anchored & lexically resolved path (preserve exact raw spelling; never trim away filenames).
    // When `basePath` is omitted, fall back to `workspaceRoot` so direct calls to
    // `isBlockedPath(relPath)` / `containsBlockedPathReference(...)` still resolve relative symlinks.
    const pathApi = getPathApi(this.platform);
    const effectiveBasePath =
      typeof basePath === "string" && basePath.length > 0
        ? !isAbsolutePathSpelling(basePath) && workspaceRoot
          ? isLocalAbsoluteFsPath(workspaceRoot, this.platform)
            ? joinPreservingSegmentsForPlatform(workspaceRoot, basePath, this.platform)
            : joinLexicalForBlocklist(workspaceRoot, basePath)
          : basePath
        : workspaceRoot;
    const hasBase = typeof effectiveBasePath === "string" && effectiveBasePath.length > 0;
    const localBasePath =
      typeof basePath === "string" && basePath.length > 0
        ? isLocalAbsoluteFsPath(basePath, this.platform)
          ? basePath
          : workspaceRoot &&
              isLocalAbsoluteFsPath(workspaceRoot, this.platform) &&
              (this.platform !== "win32" || !isAbsolutePathSpelling(basePath))
            ? joinPreservingSegmentsForPlatform(workspaceRoot, basePath, this.platform)
            : undefined
        : workspaceRoot && isLocalAbsoluteFsPath(workspaceRoot, this.platform)
          ? workspaceRoot
          : undefined;
    const isAbs = isAbsolutePathSpelling(filePath);
    let lexicalCandidate: string | null = null;
    if (!isAbs && hasBase) {
      const anchored = joinLexicalForBlocklist(effectiveBasePath, filePath);
      lexicalCandidate = resolvePathForMatch(normalizeLocalFsPath(anchored, this.platform)) ?? anchored;
      if (this.isBlockedRawPath(lexicalCandidate)) {
        return true;
      }
    } else {
      const lexicalInput = normalizeLocalFsPath(filePath, this.platform);
      const resolved = resolvePathForMatch(lexicalInput);
      if (resolved && resolved !== filePath) {
        lexicalCandidate = resolved;
        if (this.isBlockedRawPath(resolved)) {
          return true;
        }
      }
      if (trimmed.length > 0 && trimmed !== filePath) {
        const resolvedTrimmed = resolvePathForMatch(normalizeLocalFsPath(trimmed, this.platform));
        if (resolvedTrimmed && this.isBlockedRawPath(resolvedTrimmed)) {
          return true;
        }
      }
    }

    // Check workspace-relative deny rules lexically (zero filesystem syscalls) so non-local
    // anchors such as Win32 UNC workspace roots still enforce workspace-relative deny rules.
    const lexicalAnchors: string[] = [];
    const addLexicalAnchor = (anchor: string | undefined): void => {
      if (!anchor) {
        return;
      }
      if (!lexicalAnchors.includes(anchor)) {
        lexicalAnchors.push(anchor);
      }
      const resolvedAnchor = resolvePathForMatch(normalizeLocalFsPath(anchor, this.platform));
      if (resolvedAnchor && !lexicalAnchors.includes(resolvedAnchor)) {
        lexicalAnchors.push(resolvedAnchor);
      }
    };
    addLexicalAnchor(workspaceRoot);
    addLexicalAnchor(effectiveBasePath);
    for (const anchor of extraAnchors) addLexicalAnchor(anchor);
    if (lexicalAnchors.length > 0) {
      const lexicalTargets = lexicalCandidate ? [filePath, lexicalCandidate] : [filePath];
      for (const candidate of lexicalTargets) {
        for (const anchor of lexicalAnchors) {
          if (this.isBlockedRelativeToAnchor(candidate, anchor)) {
            return true;
          }
        }
      }
    }

    // (c) Lexical workspace-relative & canonical on-disk checks (resolving symlinks and ancestors).
    const fsTargets: string[] = [];
    const addFsTarget = (candidate: string): void => {
      if (!isLocalAbsoluteFsPath(candidate, this.platform)) {
        return;
      }
      const normalized = normalizeLocalFsPath(candidate, this.platform);
      if (!fsTargets.includes(normalized)) {
        fsTargets.push(normalized);
      }
    };
    const addLocalCandidate = (candidate: string): void => {
      if (
        this.platform === "win32" &&
        isWin32UncOrDevicePath(trimAsciiShellWhitespace(candidate, this.platform))
      ) {
        return;
      }
      if (isLocalAbsoluteFsPath(candidate, this.platform)) {
        addFsTarget(candidate);
        return;
      }
      if (localBasePath && (this.platform !== "win32" || !isAbsolutePathSpelling(candidate))) {
        if (fromCommandToken && isOverlongNonPathCommandLiteral(candidate)) {
          // A single >255-char non-path command literal cannot exist as a filesystem entry or
          // symlink on POSIX/Win32; lexical deny checks above have already vetted the token.
          // Still check `localBasePath` itself so symlinked/denied anchors stay blocked without
          // tripping `MAX_WALK_PATH_LENGTH` on benign overlong command arguments.
          addFsTarget(localBasePath);
          return;
        }
        addFsTarget(joinPreservingSegmentsForPlatform(localBasePath, candidate, this.platform));
        if (this.platform !== "win32") {
          addFsTarget(pathApi.resolve(normalizeLocalFsPath(localBasePath, this.platform), candidate));
        }
      }
    };
    const isWin32UncInput = this.platform === "win32" && isWin32UncOrDevicePath(trimmed);
    const isOverlongLiteralInput = fromCommandToken && isOverlongNonPathCommandLiteral(filePath);
    addLocalCandidate(filePath);
    if (trimmed.length > 0 && trimmed !== filePath) {
      addLocalCandidate(trimmed);
    }
    if (
      !isOverlongLiteralInput &&
      !isWin32UncInput &&
      lexicalCandidate &&
      isLocalAbsoluteFsPath(lexicalCandidate, this.platform)
    ) {
      addFsTarget(lexicalCandidate);
    }

    const anchorCandidates: string[] = [];
    if (workspaceRoot && isLocalAbsoluteFsPath(workspaceRoot, this.platform)) {
      anchorCandidates.push(normalizeLocalFsPath(workspaceRoot, this.platform));
    }
    if (localBasePath) {
      const normalizedBase = normalizeLocalFsPath(localBasePath, this.platform);
      if (!anchorCandidates.includes(normalizedBase)) {
        anchorCandidates.push(normalizedBase);
      }
    }
    for (const anchor of extraAnchors) {
      if (!isLocalAbsoluteFsPath(anchor, this.platform)) continue;
      const normalized = normalizeLocalFsPath(anchor, this.platform);
      if (!anchorCandidates.includes(normalized)) anchorCandidates.push(normalized);
    }
    let canonicalAnchors: string[] | null = null;
    const getCanonicalAnchors = (): { anchors: string[]; blockedByError: boolean } => {
      if (canonicalAnchors !== null) {
        return { anchors: canonicalAnchors, blockedByError: false };
      }
      const resolved: string[] = [];
      for (const anchor of anchorCandidates) {
        // Validate every component and symlink target along the anchor BEFORE canonicalization
        // so a local-looking event-derived anchor containing a UNC/device symlink fails closed
        // with zero unsafe filesystem/network lookups.
        const anchorWalk = walkPathForBlocklist(anchor, this.fsOps, this.platform);
        if (anchorWalk.blockedByError) {
          return { anchors: [], blockedByError: true };
        }
        const anchorResult = tryCanonicalizeForBlocklist(anchor, this.fsOps, this.platform);
        if (anchorResult.blockedByError) {
          return { anchors: [], blockedByError: true };
        }
        for (const c of anchorResult.canonicalPaths) {
          if (!resolved.includes(c)) {
            resolved.push(c);
          }
        }
      }
      canonicalAnchors = resolved;
      return { anchors: resolved, blockedByError: false };
    };

    const isBlockedAgainstAnchors = (candidatePath: string, anchors: readonly string[]): boolean => {
      for (const anchor of anchors) {
        if (this.isBlockedRelativeToAnchor(candidatePath, anchor)) {
          return true;
        }
      }
      return false;
    };

    for (const fsTarget of fsTargets) {
      // Check workspace-relative deny patterns BEFORE symlink resolution so an absolute path
      // inside a denied workspace-relative prefix (e.g. `<ws>/private/link-to-benign.txt`)
      // is blocked even if the symlink points to a benign file outside `private/`.
      let allAnchors: string[] = anchorCandidates;
      if (anchorCandidates.length > 0) {
        if (isBlockedAgainstAnchors(fsTarget, anchorCandidates)) {
          return true;
        }
        const anchorInfo = getCanonicalAnchors();
        if (anchorInfo.blockedByError) {
          return true;
        }
        if (isBlockedAgainstAnchors(fsTarget, anchorInfo.anchors)) {
          return true;
        }
        allAnchors = [...anchorCandidates];
        for (const canonicalAnchor of anchorInfo.anchors) {
          if (!allAnchors.includes(canonicalAnchor)) {
            allAnchors.push(canonicalAnchor);
          }
        }
      }

      // Walk component-by-component with bounded symlink expansion so every intermediate
      // traversed path and symlink target (e.g. `alias -> private`, `private/exit -> public`)
      // is checked against both global and workspace-relative deny rules.
      const walkOptions = fromCommandToken ? { ignoreNameTooLong: true } : undefined;
      const walkResult = walkPathForBlocklist(fsTarget, this.fsOps, this.platform, walkOptions);
      if (walkResult.blockedByError) {
        return true;
      }
      for (const { path: stepPath, fullPath } of walkResult.traversed) {
        if (!isT3WorktreePartialPrefix(stepPath, fullPath) && this.isBlockedRawPath(stepPath)) {
          return true;
        }
        if (fullPath !== stepPath && this.isBlockedRawPath(fullPath)) {
          return true;
        }
        if (allAnchors.length > 0) {
          if (
            isBlockedAgainstAnchors(stepPath, allAnchors) ||
            (fullPath !== stepPath && isBlockedAgainstAnchors(fullPath, allAnchors))
          ) {
            return true;
          }
        }
      }

      const { canonicalPaths, blockedByError } = tryCanonicalizeForBlocklist(
        fsTarget,
        this.fsOps,
        this.platform,
        walkOptions,
      );
      if (blockedByError) {
        return true;
      }
      for (const canonical of canonicalPaths) {
        if (this.isBlockedRawPath(canonical)) {
          return true;
        }
        if (allAnchors.length > 0 && isBlockedAgainstAnchors(canonical, allAnchors)) {
          return true;
        }
      }
    }

    return false;
  }

  /**
   * Scans freeform command/tool strings for tokens referencing blocked paths or artifacts.
   * Fails closed on defined non-string commands.
   */
  containsBlockedPathReference(
    text: string,
    basePathOrOptions?: string | BlocklistResolveOptions,
  ): boolean {
    return this.scanBlockedPathReferences(text, basePathOrOptions, this.workspaceRoot);
  }

  private scanBlockedPathReferences(
    text: string,
    basePathOrOptions: string | BlocklistResolveOptions | undefined,
    workspaceRoot: string | undefined,
  ): boolean {
    if (typeof text !== "string") {
      return true;
    }
    if (!trimAsciiShellWhitespace(text, this.platform)) {
      return false;
    }
    const options = typeof basePathOrOptions === "string"
      ? { basePath: basePathOrOptions }
      : basePathOrOptions;
    const bases = new Set([options?.basePath, ...(options?.baseDirs ?? [])]);
    const checked = new Set<string>();
    const checkOne = (value: string): boolean => {
      if (!value || checked.has(value)) {
        return false;
      }
      checked.add(value);
      for (const base of bases) {
        if (this.isBlockedPathInternal(value, base, true, workspaceRoot, options?.canonicalBaseDirs)) {
          return true;
        }
      }
      return false;
    };
    const checkWithKeyValue = (value: string): boolean => {
      if (!value) {
        return false;
      }
      if (checkOne(value)) {
        return true;
      }
      const eqIdx = value.indexOf("=");
      if (eqIdx > 0 && eqIdx < value.length - 1) {
        const rhs = value.slice(eqIdx + 1);
        if (checkOne(rhs)) {
          return true;
        }
        const cleanedRhs = rhs.replace(/^[([{]+|[)\]},:;]+$/g, "");
        if (cleanedRhs && cleanedRhs !== rhs && checkOne(cleanedRhs)) {
          return true;
        }
      }
      return false;
    };
    const checkCandidate = (candidate: string): boolean => {
      if (!candidate) {
        return false;
      }
      // Check both the exact/untrimmed candidate (and its KEY=value RHS before stripping
      // punctuation) and the punctuation-trimmed candidate so denied filenames ending in
      // punctuation (e.g. `private dir/note,`) cannot bypass the command blocklist.
      if (checkWithKeyValue(candidate)) {
        return true;
      }
      const cleaned = candidate.replace(/^[([{]+|[)\]},:;]+$/g, "");
      if (cleaned && cleaned !== candidate && checkWithKeyValue(cleaned)) {
        return true;
      }
      return false;
    };

    const scanCommandText = (input: string): boolean => {
      const tokenRe =
        this.platform === "win32"
          ? /[^ \t\r\n"'`<>|;&()]+/g
          : /[^ \t\n"'`<>|;&()]+/g;
      const tokens = input.match(tokenRe) ?? [];
      for (const rawToken of tokens) {
        if (checkCandidate(rawToken)) {
          return true;
        }
      }
      // Recognize shell-escaped spaces, POSIX backslash escapes, and backslash-newline line
      // continuations within command tokens, checking both raw and unescaped candidates so
      // denied filenames with spaces or continuations cannot bypass deny rules.
      for (const token of extractShellEscapedTokens(input, this.platform)) {
        if (checkCandidate(token.raw)) {
          return true;
        }
        if (token.hasEscape && token.unescaped.length > 0 && checkCandidate(token.unescaped)) {
          return true;
        }
      }
      // Also inspect quoted arguments and adjacent quoted/unquoted shell words so space-bearing
      // or whitespace-only filenames (e.g. `cat " "`, `cat "private dir"/secret.txt`) are
      // canonicalized and checked against deny rules.
      const quotedRe = /"([^"\\]*(?:\\.[^"\\]*)*)"|'([^']*)'/g;
      let match: RegExpExecArray | null;
      while ((match = quotedRe.exec(input)) !== null) {
        const quoted = match[1] ?? match[2] ?? "";
        if (quoted.length > 0 && checkCandidate(quoted)) {
          return true;
        }
      }
      if (input.includes('"') || input.includes("'")) {
        for (const composite of extractCompositeQuotedTokens(input, this.platform)) {
          if (checkCandidate(composite)) {
            return true;
          }
        }
      }
      return false;
    };

    if (scanCommandText(text)) {
      return true;
    }
    // On POSIX, bare `\r` is a literal filename character (handled verbatim above), while
    // CRLF-formatted transcripts/scripts may terminate unquoted lines with `\r\n`.
    if (this.platform !== "win32" && text.includes("\r\n")) {
      const crlfNormalized = normalizeUnquotedCrlf(text, this.platform);
      if (crlfNormalized !== text && scanCommandText(crlfNormalized)) {
        return true;
      }
    }
    return false;
  }

  private isBlockedStructuredPath(value: unknown, basePath: string | undefined, workspaceRoot: string | undefined): boolean {
    if (typeof value !== "string" || value.length === 0) {
      return true;
    }
    return this.isBlockedPathInternal(value, basePath, false, workspaceRoot);
  }

  checkEvent(
    event: RawAgentEvent,
    options: CheckEventOptions = {},
  ): { blocked: boolean; reason?: "blocked_path" | "blocked_source" } {
    const workspaceRoot = options.workspaceRoot ?? this.workspaceRoot;
    const rawContext = event.context as unknown;
    if (
      rawContext !== undefined &&
      (rawContext === null || typeof rawContext !== "object" || Array.isArray(rawContext))
    ) {
      return { blocked: true, reason: "blocked_path" };
    }
    if (event.context?.observedPathsOverflowed) {
      return { blocked: true, reason: "blocked_path" };
    }
    if (
      event.context &&
      event.context.repoPath !== undefined &&
      this.isBlockedStructuredPath(event.context.repoPath, workspaceRoot, workspaceRoot)
    ) {
      return { blocked: true, reason: "blocked_path" };
    }
    const eventBasePath = this.resolveEventBasePath(event, workspaceRoot);
    if (
      event.context &&
      event.context.sourcePath !== undefined &&
      this.isBlockedStructuredPath(event.context.sourcePath, eventBasePath, workspaceRoot)
    ) {
      return { blocked: true, reason: "blocked_path" };
    }
    if (event.context && event.context.extraPaths !== undefined) {
      const extraPaths = event.context.extraPaths as unknown;
      if (!Array.isArray(extraPaths)) {
        return { blocked: true, reason: "blocked_path" };
      }
      for (let i = 0; i < extraPaths.length; i += 1) {
        if (this.isBlockedStructuredPath(extraPaths[i], eventBasePath, workspaceRoot)) {
          return { blocked: true, reason: "blocked_path" };
        }
      }
    }
    const workspaceTargets = event.context?.workspacePathTargets;
    if (workspaceTargets !== undefined) {
      if (!Array.isArray(workspaceTargets)) return { blocked: true, reason: "blocked_path" };
      for (const path of workspaceTargets) {
        if (this.isBlockedStructuredPath(path, workspaceRoot, workspaceRoot)) {
          return { blocked: true, reason: "blocked_path" };
        }
      }
    }
    const fileTargetBase = event.context?.fileTargetBase;
    if (fileTargetBase != null && fileTargetBase !== event.context?.repoPath &&
        this.isBlockedStructuredPath(fileTargetBase, workspaceRoot, workspaceRoot)) {
      return { blocked: true, reason: "blocked_path" };
    }
    const fileBase = this.resolveFileTargetBasePath(event, workspaceRoot);
    const commandBases = new Set<string>();
    for (const extra of event.context?.extraPaths ?? []) {
      commandBases.add(extra);
      if (eventBasePath !== undefined && !isAbsolutePathSpelling(extra)) {
        commandBases.add(joinLexicalForBlocklist(eventBasePath, extra));
      }
    }
    const isCommandBlocked = (command: unknown): boolean =>
      typeof command !== "string" ||
      this.scanBlockedPathReferences(command, { basePath: eventBasePath, baseDirs: [...commandBases] }, workspaceRoot);

    if (event.context && event.context.extraCommands !== undefined) {
      const extraCommands = event.context.extraCommands as unknown;
      if (!Array.isArray(extraCommands)) {
        return { blocked: true, reason: "blocked_path" };
      }
      for (let i = 0; i < extraCommands.length; i += 1) {
        const extraCmd = extraCommands[i];
        if (isCommandBlocked(extraCmd)) {
          return { blocked: true, reason: "blocked_path" };
        }
      }
    }

    if (event.kind === "message") {
      const role = typeof event.role === "string" ? event.role.trim().toLowerCase() : "";
      if (role === "system" || role === "developer" || event.isMemory) {
        return { blocked: true, reason: "blocked_source" };
      }
      return { blocked: false };
    }

    if (event.kind === "file_change") {
      if (this.isBlockedStructuredPath(event.filePath, fileBase, workspaceRoot)) {
        return { blocked: true, reason: "blocked_path" };
      }
      return { blocked: false };
    }

    if (event.kind === "tool_call") {
      if (event.filePath !== undefined && this.isBlockedStructuredPath(event.filePath, fileBase, workspaceRoot)) {
        return { blocked: true, reason: "blocked_path" };
      }
      if (
        event.command !== undefined &&
        isCommandBlocked(event.command)
      ) {
        return { blocked: true, reason: "blocked_path" };
      }
      return { blocked: false };
    }

    if (event.kind === "subagent_event") {
      if (event.touchedFiles !== undefined) {
        const touchedFiles = event.touchedFiles as unknown;
        if (!Array.isArray(touchedFiles)) {
          return { blocked: true, reason: "blocked_path" };
        }
        for (let i = 0; i < touchedFiles.length; i += 1) {
          if (this.isBlockedStructuredPath(touchedFiles[i], fileBase, workspaceRoot)) {
            return { blocked: true, reason: "blocked_path" };
          }
        }
      }
      return { blocked: false };
    }

    return { blocked: false };
  }
}
