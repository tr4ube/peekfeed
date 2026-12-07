import { lstatSync, realpathSync } from "node:fs";
import { basename, dirname, isAbsolute, join, relative, sep } from "node:path";
import type { RawAgentEvent } from "../core/model.ts";

export type DriftCheckResult =
  | { allowed: true }
  | { allowed: false; reason: "workspace_drift"; offendingPath: string };

/** Placeholder offending path reported when a call's observed-path list overflowed. */
export const OVERFLOW_OFFENDING_PATH = "(observed paths overflow)";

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

function formatMalformedPath(value: unknown): string {
  if (typeof value === "string") return value;
  try {
    return String(value);
  } catch {
    return "(malformed path)";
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
  let paths = [event.context?.repoPath, event.context?.sourcePath, ...(event.context?.extraPaths ?? [])];
  if (event.kind === "file_change" || event.kind === "tool_call") paths.push(event.filePath);
  if (event.kind === "subagent_event" && event.touchedFiles) paths = paths.concat(event.touchedFiles);

  for (const path of paths) {
    if (path === undefined) continue;
    if (typeof path !== "string" || path.length === 0) {
      return {
        allowed: false,
        reason: "workspace_drift",
        offendingPath: formatMalformedPath(path),
      };
    }
    try {
      const absolute = isAbsolute(path);
      // Preserve intermediate symlinks and dot segments for the filesystem lookup.
      const target = absolute ? path : `${canonicalWorkspaceRoot}${sep}${path}`;
      if ((absolute || !escapesRelativeRoot(path)) &&
          isWithin(canonicalWorkspaceRoot, canonicalizePath(target))) continue;
    } catch {
      // Unverifiable paths fail closed.
    }
    return { allowed: false, reason: "workspace_drift", offendingPath: path };
  }
  return { allowed: true };
}
