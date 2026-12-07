import { lstatSync, realpathSync } from "node:fs";
import { basename, dirname, isAbsolute, join, relative, sep } from "node:path";
import type { RawAgentEvent } from "../core/model.ts";
import { MAX_ATTACHMENTS_PER_EVENT } from "../core/scope.ts";

export type DriftCheckResult =
  | { allowed: true }
  | { allowed: false; reason: "workspace_drift"; offendingPath: string };

/** Placeholder offending path reported when a call's observed-path list overflowed. */
export const OVERFLOW_OFFENDING_PATH = "(observed paths overflow)";

/** Placeholder offending path reported when a message's attachment list exceeds the bound. */
export const ATTACHMENTS_OVERFLOW_OFFENDING_PATH = "(attachments overflow)";

export function isWithin(root: string, path: string): boolean {
  const remainder = relative(root, path);
  return remainder !== ".." && !remainder.startsWith(`..${sep}`) && !isAbsolute(remainder);
}

/** Resolve a prospective or deleted path without hiding dangling symlinks or inaccessible ancestors. */
export function canonicalizePath(path: string): string {
  const missingParts: string[] = [];
  let ancestor = path;
  while (true) {
    try {
      const canonical = realpathSync.native(ancestor);
      return join(canonical, ...missingParts.reverse());
    } catch (error) {
      if ((error as NodeJS.ErrnoException).code !== "ENOENT") throw error;
      const parent = dirname(ancestor);
      const name = basename(ancestor);
      if (parent === ancestor || name === ".." || name === "." ||
          lstatSync(ancestor, { throwIfNoEntry: false })) throw error;
      missingParts.push(name);
      ancestor = parent;
    }
  }
}

function escapesRelativeRoot(path: string): boolean {
  let depth = 0;
  for (const part of path.split(sep === "/" ? "/" : /[/\\]/)) {
    if (part === "" || part === ".") continue;
    depth += part === ".." ? -1 : 1;
    if (depth < 0) return true;
  }
  return false;
}

function isUnsafeOrCrossPlatformPath(path: string): boolean {
  if (path === "" || path.includes("\0")) return true;
  if (sep === "/" && (/^[A-Za-z]:/.test(path) || path.startsWith("\\") || /^\/\/[^/]/.test(path))) {
    return true;
  }
  return false;
}

function joinPreservingSegments(base: string, rel: string): string {
  const endsWithSep = base.endsWith(sep) || (sep !== "/" && base.endsWith("/"));
  return endsWithSep ? `${base}${rel}` : `${base}${sep}${rel}`;
}

function isContainedPath(
  path: string,
  relativeBase: string,
  canonicalWorkspaceRoot: string,
): boolean {
  if (isUnsafeOrCrossPlatformPath(path)) return false;
  try {
    const absolute = isAbsolute(path);
    // Preserve intermediate symlinks and dot segments for the filesystem lookup.
    const target = absolute ? path : joinPreservingSegments(relativeBase, path);
    return (
      (absolute || !escapesRelativeRoot(path)) &&
      isWithin(canonicalWorkspaceRoot, canonicalizePath(target))
    );
  } catch {
    // Unverifiable paths fail closed.
    return false;
  }
}

export function verifyEventWorkspaceContainment(
  event: RawAgentEvent,
  canonicalWorkspaceRoot: string,
): DriftCheckResult {
  if (event.context?.observedPathsOverflowed) {
    // The retained observed-path list is incomplete, so containment cannot be proven.
    return { allowed: false, reason: "workspace_drift", offendingPath: OVERFLOW_OFFENDING_PATH };
  }
  if (
    event.kind === "message" &&
    event.attachments &&
    event.attachments.length > MAX_ATTACHMENTS_PER_EVENT
  ) {
    return {
      allowed: false,
      reason: "workspace_drift",
      offendingPath: ATTACHMENTS_OVERFLOW_OFFENDING_PATH,
    };
  }
  let paths = [event.context?.repoPath, event.context?.sourcePath, ...(event.context?.extraPaths ?? [])];
  if (event.kind === "file_change" || event.kind === "tool_call") paths.push(event.filePath);
  if (event.kind === "subagent_event" && event.touchedFiles) paths = paths.concat(event.touchedFiles);

  for (const path of paths) {
    if (path === undefined) continue;
    if (!isContainedPath(path, canonicalWorkspaceRoot, canonicalWorkspaceRoot)) {
      return { allowed: false, reason: "workspace_drift", offendingPath: path };
    }
  }

  if (event.kind === "message" && event.attachments) {
    const repoPath = event.context?.repoPath;
    const attachmentBase =
      repoPath === undefined
        ? canonicalWorkspaceRoot
        : isAbsolute(repoPath)
          ? repoPath
          : joinPreservingSegments(canonicalWorkspaceRoot, repoPath);
    for (const att of event.attachments) {
      const sourcePath = att.sourcePath;
      if (sourcePath === undefined) continue;
      if (!isContainedPath(sourcePath, attachmentBase, canonicalWorkspaceRoot)) {
        return { allowed: false, reason: "workspace_drift", offendingPath: sourcePath };
      }
    }
  }

  return { allowed: true };
}
