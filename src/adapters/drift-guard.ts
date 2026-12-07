import { posix, win32 } from "node:path";
import type { RawAgentEvent } from "../core/model.ts";
import {
  canonicalizePath,
  isWin32LocalDrivePath,
  isWithin,
  joinPreservingSegments,
  MAX_ATTACHMENTS_PER_EVENT,
  type ScopeRuntimeOptions,
} from "../core/scope.ts";

export { canonicalizePath, isWithin };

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
    isUnsafeOrCrossPlatformPath(canonicalWorkspaceRoot, platform)
  ) {
    return null;
  }
  try {
    const pathApi = platform === "win32" ? win32 : posix;
    const absolute = pathApi.isAbsolute(path);
    if (!absolute) {
      const baseDepth = getRelativeBaseDepth(canonicalWorkspaceRoot, relativeBase, platform);
      if (baseDepth === null || escapesWorkspaceRelativeRoot(path, baseDepth, platform)) {
        return null;
      }
    }
    // Preserve intermediate symlinks and dot segments for the filesystem lookup.
    const target = absolute ? path : joinPreservingSegments(relativeBase, path, platform);
    if (isUnsafeOrCrossPlatformPath(target, platform)) return null;
    const canonical = canonicalizePath(target, options);
    return isWithin(canonicalWorkspaceRoot, canonical, platform) ? canonical : null;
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
