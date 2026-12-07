import { lstatSync, realpathSync, statSync } from "node:fs";
import { basename, dirname, isAbsolute, join, relative, resolve, sep } from "node:path";
import type { EventContext, RawAgentEvent } from "../core/model.ts";

export type DriftCheckResult =
  | { allowed: true }
  | { allowed: false; reason: "workspace_drift"; offendingPath: string };

export class WorkspaceDriftError extends Error {
  readonly code = "workspace_drift" as const;
  readonly offendingPath: string;

  constructor(
    offendingPath: string,
    message = "Workspace drift detected: transcript referenced a path outside the verified workspace",
  ) {
    super(message);
    this.name = "WorkspaceDriftError";
    this.offendingPath = offendingPath;
  }
}

/** Placeholder offending path reported when a call's observed-path list overflowed. */
export const OVERFLOW_OFFENDING_PATH = "(observed paths overflow)";

export function canonicalizeWorkspaceRoot(workspaceRoot: string): string {
  const realRoot = realpathSync.native(resolve(workspaceRoot));
  const stat = statSync(realRoot, { bigint: true });
  if (!stat.isDirectory()) {
    throw new Error("Workspace root must be a directory");
  }
  return realRoot;
}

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

export function verifyPathsWorkspaceContainment(
  paths: readonly (string | undefined)[],
  canonicalWorkspaceRoot: string,
): DriftCheckResult {
  for (const path of paths) {
    if (path === undefined) continue;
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

export function verifyContextWorkspaceContainment(
  context: EventContext | undefined,
  canonicalWorkspaceRoot: string,
): DriftCheckResult {
  if (!context) return { allowed: true };
  if (context.observedPathsOverflowed) {
    // The retained observed-path list is incomplete, so containment cannot be proven.
    return { allowed: false, reason: "workspace_drift", offendingPath: OVERFLOW_OFFENDING_PATH };
  }
  return verifyPathsWorkspaceContainment(
    [context.repoPath, context.sourcePath, ...(context.extraPaths ?? [])],
    canonicalWorkspaceRoot,
  );
}

function anchorRelativeToBase(path: string, base: string): string {
  if (isAbsolute(path)) return path;
  return `${base}${base.endsWith(sep) || base.endsWith("/") ? "" : sep}${path}`;
}

export function verifyEventWorkspaceContainment(
  event: RawAgentEvent,
  canonicalWorkspaceRoot: string,
): DriftCheckResult {
  if (event.context?.observedPathsOverflowed) {
    // The retained observed-path list is incomplete, so containment cannot be proven.
    return { allowed: false, reason: "workspace_drift", offendingPath: OVERFLOW_OFFENDING_PATH };
  }
  const contextCheck = verifyPathsWorkspaceContainment(
    [
      event.context?.repoPath,
      event.context?.sourcePath,
      ...(event.context?.extraPaths ?? []),
    ],
    canonicalWorkspaceRoot,
  );
  if (!contextCheck.allowed) {
    return contextCheck;
  }

  const targetPaths: Array<string | undefined> = [];
  if (event.kind === "file_change" || event.kind === "tool_call") {
    targetPaths.push(event.filePath);
  }
  if (event.kind === "subagent_event" && event.touchedFiles) {
    targetPaths.push(...event.touchedFiles);
  }
  if (targetPaths.length === 0) {
    return { allowed: true };
  }

  const repoPath = event.context?.repoPath;
  const hasRepoBase = repoPath !== undefined && repoPath.trim() !== "";
  let canonicalRepoRelBase: string | undefined;
  if (hasRepoBase) {
    try {
      const repoTarget = isAbsolute(repoPath)
        ? repoPath
        : `${canonicalWorkspaceRoot}${sep}${repoPath}`;
      canonicalRepoRelBase = relative(canonicalWorkspaceRoot, canonicalizePath(repoTarget));
    } catch {
      return { allowed: false, reason: "workspace_drift", offendingPath: repoPath };
    }
  }

  for (const path of targetPaths) {
    if (path === undefined) continue;
    try {
      if (isAbsolute(path)) {
        if (isWithin(canonicalWorkspaceRoot, canonicalizePath(path))) continue;
      } else {
        // Anchor relative target paths ONCE against the event's repoPath (when present),
        // preserving intermediate symlinks and dot segments for filesystem lookup.
        const anchored = hasRepoBase ? anchorRelativeToBase(path, repoPath) : path;
        const wsRelative =
          canonicalRepoRelBase !== undefined && canonicalRepoRelBase !== ""
            ? `${canonicalRepoRelBase}${sep}${path}`
            : path;
        const target = isAbsolute(anchored)
          ? anchored
          : `${canonicalWorkspaceRoot}${sep}${anchored}`;
        if (!escapesRelativeRoot(wsRelative) &&
            isWithin(canonicalWorkspaceRoot, canonicalizePath(target))) {
          continue;
        }
      }
    } catch {
      // Unverifiable paths fail closed.
    }
    return { allowed: false, reason: "workspace_drift", offendingPath: path };
  }
  return { allowed: true };
}

export function checkRecordBatchContainment(
  events: readonly RawAgentEvent[],
  canonicalWorkspaceRoot: string,
): DriftCheckResult {
  for (const ev of events) {
    const check = verifyEventWorkspaceContainment(ev, canonicalWorkspaceRoot);
    if (!check.allowed) {
      return check;
    }
  }
  return { allowed: true };
}
