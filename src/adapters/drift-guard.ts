import { lstatSync, readlinkSync, realpathSync } from "node:fs";
import { posix, win32 } from "node:path";
import type { RawAgentEvent } from "../core/model.ts";
import {
  canonicalizePath,
  isWin32LocalDrivePath,
  isWithin,
  joinPreservingSegments,
  MAX_ATTACHMENTS_PER_EVENT,
  type ScopeFsOps,
  type ScopeRuntimeOptions,
} from "../core/scope.ts";

export { canonicalizePath, isWithin };

const MAX_SYMLINK_HOPS = 40;
const MAX_WALK_STEPS = 4096;

const DEFAULT_DRIFT_FS_OPS: ScopeFsOps = {
  realpathSync: (path) => realpathSync.native(path),
  lstatSync: (path) => lstatSync(path, { throwIfNoEntry: false }),
  readlinkSync: (path) => readlinkSync(path, "utf8"),
};

function resolveDriftFsOps(overrides?: Partial<ScopeFsOps>): ScopeFsOps {
  if (!overrides) {
    return DEFAULT_DRIFT_FS_OPS;
  }
  return {
    realpathSync: overrides.realpathSync ?? DEFAULT_DRIFT_FS_OPS.realpathSync,
    lstatSync: overrides.lstatSync ?? DEFAULT_DRIFT_FS_OPS.lstatSync,
    readlinkSync: overrides.readlinkSync ?? DEFAULT_DRIFT_FS_OPS.readlinkSync,
  };
}

export type DriftCheckResult =
  | { allowed: true }
  | { allowed: false; reason: "workspace_drift"; offendingPath: string };

/** Placeholder offending path reported when a call's observed-path list overflowed. */
export const OVERFLOW_OFFENDING_PATH = "(observed paths overflow)";

/** Placeholder offending path reported when a message's attachment list exceeds the bound. */
export const ATTACHMENTS_OVERFLOW_OFFENDING_PATH = "(attachments overflow)";

function getRelativeBaseDepth(
  canonicalWorkspaceRoot: string,
  relativeBase: string,
  platform: NodeJS.Platform,
): number | null {
  const pathApi = platform === "win32" ? win32 : posix;
  const rel = pathApi.relative(canonicalWorkspaceRoot, relativeBase);
  if (rel === "" || rel === ".") {
    return 0;
  }
  if (rel === ".." || rel.startsWith(`..${pathApi.sep}`) || pathApi.isAbsolute(rel)) {
    return null;
  }
  let depth = 0;
  for (const part of rel.split(platform === "win32" ? /[/\\]/ : "/")) {
    if (part === "" || part === ".") continue;
    if (part === "..") return null;
    depth += 1;
  }
  return depth;
}

function escapesWorkspaceRelativeRoot(
  path: string,
  initialDepth: number,
  platform: NodeJS.Platform,
): boolean {
  let depth = initialDepth;
  for (const part of path.split(platform === "win32" ? /[/\\]/ : "/")) {
    if (part === "" || part === ".") continue;
    depth += part === ".." ? -1 : 1;
    if (depth < 0) return true;
  }
  return false;
}

function isUnsafeOrCrossPlatformPath(path: string, platform: NodeJS.Platform): boolean {
  if (path === "" || path.includes("\0")) return true;
  if (platform !== "win32") {
    if (/^[A-Za-z]:/.test(path) || path.startsWith("\\") || /^\/\/[^/]/.test(path)) {
      return true;
    }
    return false;
  }
  // On Win32, reject UNC (`\\server\share`, `//server/share`, `/\server\share`, `\/server/share`),
  // non-drive device namespaces (`\\?\UNC\...`, `\\.\pipe\...`, `\\?\GLOBALROOT\...`, ...),
  // current-drive-rooted paths (`\foo`, `/foo`), and drive-relative paths (`C:`, `C:foo`)
  // BEFORE any filesystem syscall.
  if (/^[\\/]{2}/.test(path)) {
    return !isWin32LocalDrivePath(path);
  }
  if (/^[\\/]/.test(path)) {
    return true;
  }
  if (/^[A-Za-z]:/.test(path)) {
    return !/^[A-Za-z]:[\\/]/.test(path);
  }
  return false;
}

function describeInvalidPath(value: unknown): string {
  if (typeof value === "string") return value;
  if (value === null) return "null";
  if (typeof value === "number" || typeof value === "boolean" || typeof value === "bigint") {
    return String(value);
  }
  return `(invalid path: ${typeof value})`;
}

function driftResult(offendingPath: unknown): DriftCheckResult {
  return {
    allowed: false,
    reason: "workspace_drift",
    offendingPath: describeInvalidPath(offendingPath),
  };
}

function parseWin32LocalDrivePath(rawPath: string): { root: string; segments: string[] } | null {
  if (!rawPath || rawPath.includes("\0") || !isWin32LocalDrivePath(rawPath)) {
    return null;
  }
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
  };
}

function parseAbsoluteLocalPath(
  rawPath: string,
  platform: NodeJS.Platform,
): { root: string; segments: string[] } | null {
  if (!rawPath || rawPath.includes("\0")) {
    return null;
  }
  if (platform === "win32") {
    return parseWin32LocalDrivePath(rawPath);
  }
  if (!rawPath.startsWith("/") || /^\/\/[^/]/.test(rawPath)) {
    return null;
  }
  return {
    root: "/",
    segments: rawPath.split("/"),
  };
}

function normalizeWorkspaceRootForCheck(
  canonicalWorkspaceRoot: string,
  platform: NodeJS.Platform,
): string | null {
  if (platform !== "win32") {
    return canonicalWorkspaceRoot;
  }
  const parsed = parseWin32LocalDrivePath(canonicalWorkspaceRoot);
  if (!parsed) {
    return null;
  }
  const parts: string[] = [];
  for (const segment of parsed.segments) {
    if (segment === "" || segment === ".") {
      continue;
    }
    if (segment === "..") {
      return null;
    }
    parts.push(segment);
  }
  return parts.length === 0 ? parsed.root : win32.join(parsed.root, ...parts);
}

interface WalkState {
  currentCanonical: string;
  missingParts: string[];
  enteredWorkspace: boolean;
}

interface WalkBounds {
  hops: number;
  steps: number;
}

function isWithinOrWorkspaceAncestor(
  candidate: string,
  canonicalWorkspaceRoot: string,
  enteredWorkspace: boolean,
  platform: NodeJS.Platform,
): { allowed: boolean; insideWorkspace: boolean } {
  if (isWithin(canonicalWorkspaceRoot, candidate, platform)) {
    return { allowed: true, insideWorkspace: true };
  }
  if (!enteredWorkspace && isWithin(candidate, canonicalWorkspaceRoot, platform)) {
    return { allowed: true, insideWorkspace: false };
  }
  return { allowed: false, insideWorkspace: false };
}

function walkSegmentsContained(
  initial: WalkState,
  segments: readonly string[],
  canonicalWorkspaceRoot: string,
  fsOps: ScopeFsOps,
  platform: NodeJS.Platform,
  bounds: WalkBounds,
  allowMissing: boolean,
): { canonical: string; exists: boolean; state: WalkState } | null {
  const pathApi = platform === "win32" ? win32 : posix;
  let currentCanonical = initial.currentCanonical;
  const missingParts = [...initial.missingParts];
  let enteredWorkspace = initial.enteredWorkspace;

  const checkCurrentPosition = (): boolean => {
    const logical =
      missingParts.length === 0 ? currentCanonical : pathApi.join(currentCanonical, ...missingParts);
    const check = isWithinOrWorkspaceAncestor(
      logical,
      canonicalWorkspaceRoot,
      enteredWorkspace,
      platform,
    );
    if (!check.allowed) {
      return false;
    }
    if (check.insideWorkspace) {
      enteredWorkspace = true;
    }
    return true;
  };

  if (!checkCurrentPosition()) {
    return null;
  }

  for (const segment of segments) {
    bounds.steps += 1;
    if (bounds.steps > MAX_WALK_STEPS) {
      return null;
    }
    if (segment === "" || segment === ".") {
      continue;
    }
    if (segment === "..") {
      if (missingParts.length > 0) {
        return null;
      }
      if (pathApi.dirname(currentCanonical) === currentCanonical) {
        return null;
      }
      if (platform === "win32") {
        const parentCanonical = win32.dirname(currentCanonical);
        if (!isWin32LocalDrivePath(parentCanonical)) {
          return null;
        }
        currentCanonical = parentCanonical;
      } else {
        let parentCanonical: string;
        try {
          parentCanonical = fsOps.realpathSync(joinPreservingSegments(currentCanonical, "..", platform));
        } catch {
          return null;
        }
        currentCanonical = parentCanonical;
      }
      if (!checkCurrentPosition()) {
        return null;
      }
      continue;
    }

    if (missingParts.length > 0) {
      if (!allowMissing) {
        return null;
      }
      missingParts.push(segment);
      if (!checkCurrentPosition()) {
        return null;
      }
      continue;
    }

    const nextCandidate = pathApi.join(currentCanonical, segment);
    const nextCheck = isWithinOrWorkspaceAncestor(
      nextCandidate,
      canonicalWorkspaceRoot,
      enteredWorkspace,
      platform,
    );
    if (!nextCheck.allowed) {
      return null;
    }
    let stat: { isSymbolicLink(): boolean } | undefined;
    try {
      stat = fsOps.lstatSync(nextCandidate);
    } catch (error) {
      if ((error as NodeJS.ErrnoException)?.code === "ENOENT") {
        stat = undefined;
      } else {
        return null;
      }
    }

    if (!stat) {
      if (!allowMissing) {
        return null;
      }
      missingParts.push(segment);
      if (!checkCurrentPosition()) {
        return null;
      }
      continue;
    }

    if (stat.isSymbolicLink()) {
      bounds.hops += 1;
      if (bounds.hops > MAX_SYMLINK_HOPS) {
        return null;
      }
      let linkTarget: string;
      try {
        linkTarget = fsOps.readlinkSync(nextCandidate);
      } catch {
        return null;
      }
      if (!linkTarget || linkTarget.includes("\0")) {
        return null;
      }

      const isTargetAbs =
        platform === "win32"
          ? linkTarget.startsWith("/") ||
            linkTarget.startsWith("\\") ||
            /^[A-Za-z]:/.test(linkTarget) ||
            win32.isAbsolute(linkTarget)
          : linkTarget.startsWith("/");

      let resolvedTarget: { canonical: string; exists: boolean; state: WalkState } | null;
      if (isTargetAbs) {
        const parsedTarget = parseAbsoluteLocalPath(linkTarget, platform);
        if (!parsedTarget) {
          return null;
        }
        let targetRootCanonical: string;
        try {
          targetRootCanonical = fsOps.realpathSync(parsedTarget.root);
        } catch {
          return null;
        }
        if (platform === "win32" && !isWin32LocalDrivePath(targetRootCanonical)) {
          return null;
        }
        resolvedTarget = walkSegmentsContained(
          {
            currentCanonical: targetRootCanonical,
            missingParts: [],
            enteredWorkspace: isWithin(canonicalWorkspaceRoot, targetRootCanonical, platform),
          },
          parsedTarget.segments,
          canonicalWorkspaceRoot,
          fsOps,
          platform,
          bounds,
          false,
        );
      } else {
        const relSegments =
          platform === "win32" ? linkTarget.split(/[\\/]+/) : linkTarget.split("/");
        resolvedTarget = walkSegmentsContained(
          {
            currentCanonical,
            missingParts: [],
            enteredWorkspace,
          },
          relSegments,
          canonicalWorkspaceRoot,
          fsOps,
          platform,
          bounds,
          false,
        );
      }

      if (!resolvedTarget || !resolvedTarget.exists) {
        return null;
      }
      if (nextCheck.insideWorkspace) {
        enteredWorkspace = true;
      }
      currentCanonical = resolvedTarget.canonical;
      if (!checkCurrentPosition()) {
        return null;
      }
      continue;
    }

    let resolvedNext: string;
    try {
      resolvedNext = fsOps.realpathSync(nextCandidate);
    } catch {
      return null;
    }
    if (platform === "win32" && !isWin32LocalDrivePath(resolvedNext)) {
      return null;
    }
    currentCanonical = resolvedNext;
    if (!checkCurrentPosition()) {
      return null;
    }
  }

  const canonical =
    missingParts.length === 0 ? currentCanonical : pathApi.join(currentCanonical, ...missingParts);
  return {
    canonical,
    exists: missingParts.length === 0,
    state: { currentCanonical, missingParts, enteredWorkspace },
  };
}

function resolveContainedPath(
  path: unknown,
  relativeBase: string,
  canonicalWorkspaceRoot: string,
  options?: ScopeRuntimeOptions,
): string | null {
  const platform = options?.platform ?? process.platform;
  if (
    typeof path !== "string" ||
    isUnsafeOrCrossPlatformPath(path, platform) ||
    typeof canonicalWorkspaceRoot !== "string" ||
    isUnsafeOrCrossPlatformPath(canonicalWorkspaceRoot, platform) ||
    typeof relativeBase !== "string" ||
    isUnsafeOrCrossPlatformPath(relativeBase, platform)
  ) {
    return null;
  }
  try {
    const pathApi = platform === "win32" ? win32 : posix;
    const normalizedWorkspaceRoot = normalizeWorkspaceRootForCheck(canonicalWorkspaceRoot, platform);
    if (!normalizedWorkspaceRoot) {
      return null;
    }
    const fsOps = resolveDriftFsOps(options?.fsOps);
    const bounds: WalkBounds = { hops: 0, steps: 0 };
    const absolute = pathApi.isAbsolute(path);

    if (!absolute) {
      const normalizedRelativeBase = normalizeWorkspaceRootForCheck(relativeBase, platform);
      if (!normalizedRelativeBase) {
        return null;
      }
      const baseDepth = getRelativeBaseDepth(normalizedWorkspaceRoot, normalizedRelativeBase, platform);
      if (baseDepth === null || escapesWorkspaceRelativeRoot(path, baseDepth, platform)) {
        return null;
      }
      const target = joinPreservingSegments(normalizedRelativeBase, path, platform);
      if (isUnsafeOrCrossPlatformPath(target, platform)) {
        return null;
      }

      const parsedBase = parseAbsoluteLocalPath(normalizedRelativeBase, platform);
      if (!parsedBase) {
        return null;
      }
      const rootCanonical = fsOps.realpathSync(parsedBase.root);
      if (platform === "win32" && !isWin32LocalDrivePath(rootCanonical)) {
        return null;
      }
      const baseWalk = walkSegmentsContained(
        {
          currentCanonical: rootCanonical,
          missingParts: [],
          enteredWorkspace: isWithin(normalizedWorkspaceRoot, rootCanonical, platform),
        },
        parsedBase.segments,
        normalizedWorkspaceRoot,
        fsOps,
        platform,
        bounds,
        true,
      );
      if (!baseWalk || !isWithin(normalizedWorkspaceRoot, baseWalk.canonical, platform)) {
        return null;
      }

      const relSegments = platform === "win32" ? path.split(/[/\\]/) : path.split("/");
      const walked = walkSegmentsContained(
        { ...baseWalk.state, enteredWorkspace: true },
        relSegments,
        normalizedWorkspaceRoot,
        fsOps,
        platform,
        bounds,
        true,
      );
      if (!walked || !isWithin(normalizedWorkspaceRoot, walked.canonical, platform)) {
        return null;
      }
      return walked.canonical;
    }

    const parsedPath = parseAbsoluteLocalPath(path, platform);
    if (!parsedPath) {
      return null;
    }
    const rootCanonical = fsOps.realpathSync(parsedPath.root);
    if (platform === "win32" && !isWin32LocalDrivePath(rootCanonical)) {
      return null;
    }
    const walked = walkSegmentsContained(
      {
        currentCanonical: rootCanonical,
        missingParts: [],
        enteredWorkspace: isWithin(normalizedWorkspaceRoot, rootCanonical, platform),
      },
      parsedPath.segments,
      normalizedWorkspaceRoot,
      fsOps,
      platform,
      bounds,
      true,
    );
    if (!walked || !isWithin(normalizedWorkspaceRoot, walked.canonical, platform)) {
      return null;
    }
    return walked.canonical;
  } catch {
    // Unverifiable paths fail closed.
    return null;
  }
}

export function verifyEventWorkspaceContainment(
  event: RawAgentEvent,
  canonicalWorkspaceRoot: string,
  options?: ScopeRuntimeOptions,
): DriftCheckResult {
  const rawContext = event.context as unknown;
  if (rawContext !== undefined && (rawContext === null || typeof rawContext !== "object" || Array.isArray(rawContext))) {
    return driftResult(rawContext);
  }
  const eventContext = event.context;
  if (eventContext?.observedPathsOverflowed) {
    // The retained observed-path list is incomplete, so containment cannot be proven.
    return { allowed: false, reason: "workspace_drift", offendingPath: OVERFLOW_OFFENDING_PATH };
  }
  if (event.kind === "message" && event.attachments !== undefined) {
    if (!Array.isArray(event.attachments)) {
      return driftResult(event.attachments);
    }
    if (event.attachments.length > MAX_ATTACHMENTS_PER_EVENT) {
      return {
        allowed: false,
        reason: "workspace_drift",
        offendingPath: ATTACHMENTS_OVERFLOW_OFFENDING_PATH,
      };
    }
  }

  let relativeBase = canonicalWorkspaceRoot;
  if (eventContext && eventContext.repoPath !== undefined) {
    const canonicalRepoPath = resolveContainedPath(
      eventContext.repoPath,
      canonicalWorkspaceRoot,
      canonicalWorkspaceRoot,
      options,
    );
    if (canonicalRepoPath === null) {
      return driftResult(eventContext.repoPath);
    }
    relativeBase = canonicalRepoPath;
  }

  const paths: unknown[] = [];
  if (eventContext && eventContext.sourcePath !== undefined) {
    paths.push(eventContext.sourcePath);
  }
  if (eventContext && eventContext.extraPaths !== undefined) {
    if (!Array.isArray(eventContext.extraPaths)) {
      return driftResult(eventContext.extraPaths);
    }
    for (let i = 0; i < eventContext.extraPaths.length; i += 1) {
      paths.push(eventContext.extraPaths[i]);
    }
  }
  if (event.kind === "file_change") {
    paths.push(event.filePath);
  } else if (event.kind === "tool_call" && event.filePath !== undefined) {
    paths.push(event.filePath);
  }
  if (event.kind === "subagent_event" && event.touchedFiles !== undefined) {
    if (!Array.isArray(event.touchedFiles)) {
      return driftResult(event.touchedFiles);
    }
    for (let i = 0; i < event.touchedFiles.length; i += 1) {
      paths.push(event.touchedFiles[i]);
    }
  }
  if (event.kind === "message" && event.attachments !== undefined) {
    for (let i = 0; i < event.attachments.length; i += 1) {
      const att = event.attachments[i] as unknown;
      if (att === null || typeof att !== "object" || Array.isArray(att)) {
        return driftResult(att);
      }
      const sourcePath = (att as { sourcePath?: unknown }).sourcePath;
      if (sourcePath !== undefined) {
        paths.push(sourcePath);
      }
    }
  }

  for (const path of paths) {
    if (resolveContainedPath(path, relativeBase, canonicalWorkspaceRoot, options) === null) {
      return driftResult(path);
    }
  }

  return { allowed: true };
}
