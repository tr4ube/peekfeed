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
  const rawContext: unknown = event.context;
  if (rawContext !== undefined) {
    if (rawContext === null || typeof rawContext !== "object" || Array.isArray(rawContext)) {
      return {
        allowed: false,
        reason: "workspace_drift",
        offendingPath: formatMalformedPath(rawContext),
      };
    }
    if ((rawContext as Record<string, unknown>).observedPathsOverflowed) {
      // The retained observed-path list is incomplete, so containment cannot be proven.
      return { allowed: false, reason: "workspace_drift", offendingPath: OVERFLOW_OFFENDING_PATH };
    }
  }

  let relativeBase = canonicalWorkspaceRoot;
  const rawRepoPath: unknown = event.context?.repoPath;
  if (rawRepoPath !== undefined) {
    if (typeof rawRepoPath !== "string" || rawRepoPath.length === 0) {
      return {
        allowed: false,
        reason: "workspace_drift",
        offendingPath: formatMalformedPath(rawRepoPath),
      };
    }
    try {
      const absolute = isAbsolute(rawRepoPath);
      // Preserve intermediate symlinks and dot segments for the filesystem lookup.
      const target = absolute
        ? rawRepoPath
        : `${canonicalWorkspaceRoot}${canonicalWorkspaceRoot.endsWith(sep) ? "" : sep}${rawRepoPath}`;
      if (absolute || !escapesRelativeRoot(rawRepoPath)) {
        const canonicalRepoPath = canonicalizePath(target);
        if (isWithin(canonicalWorkspaceRoot, canonicalRepoPath)) {
          relativeBase = canonicalRepoPath;
        } else {
          return { allowed: false, reason: "workspace_drift", offendingPath: rawRepoPath };
        }
      } else {
        return { allowed: false, reason: "workspace_drift", offendingPath: rawRepoPath };
      }
    } catch {
      // Unverifiable paths fail closed.
      return { allowed: false, reason: "workspace_drift", offendingPath: rawRepoPath };
    }
  }

  const paths: unknown[] = [event.context?.sourcePath];

  const rawExtraPaths: unknown = event.context?.extraPaths;
  if (rawExtraPaths !== undefined) {
    if (!Array.isArray(rawExtraPaths)) {
      return {
        allowed: false,
        reason: "workspace_drift",
        offendingPath: formatMalformedPath(rawExtraPaths),
      };
    }
    for (let i = 0; i < rawExtraPaths.length; i += 1) {
      const entry: unknown = rawExtraPaths[i];
      if (typeof entry !== "string" || entry.length === 0) {
        return {
          allowed: false,
          reason: "workspace_drift",
          offendingPath: formatMalformedPath(entry),
        };
      }
      paths.push(entry);
    }
  }

  if (event.kind === "file_change" || event.kind === "tool_call") paths.push(event.filePath);

  if (event.kind === "subagent_event") {
    const rawTouchedFiles: unknown = event.touchedFiles;
    if (rawTouchedFiles !== undefined) {
      if (!Array.isArray(rawTouchedFiles)) {
        return {
          allowed: false,
          reason: "workspace_drift",
          offendingPath: formatMalformedPath(rawTouchedFiles),
        };
      }
      for (let i = 0; i < rawTouchedFiles.length; i += 1) {
        const entry: unknown = rawTouchedFiles[i];
        if (typeof entry !== "string" || entry.length === 0) {
          return {
            allowed: false,
            reason: "workspace_drift",
            offendingPath: formatMalformedPath(entry),
          };
        }
        paths.push(entry);
      }
    }
  }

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
      const target = absolute
        ? path
        : `${relativeBase}${relativeBase.endsWith(sep) ? "" : sep}${path}`;
      if ((absolute || !escapesRelativeRoot(path)) &&
          isWithin(canonicalWorkspaceRoot, canonicalizePath(target))) continue;
    } catch {
      // Unverifiable paths fail closed.
    }
    return { allowed: false, reason: "workspace_drift", offendingPath: path };
  }
  return { allowed: true };
}
