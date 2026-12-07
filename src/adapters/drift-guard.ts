import { lstatSync, realpathSync, statSync } from "node:fs";
import { basename, dirname, isAbsolute, join, relative, resolve, sep } from "node:path";
import type { EventContext, RawAgentEvent } from "../core/model.ts";
import type { PathSourceBlocklist } from "../security/blocklist.ts";

export type DriftCheckResult =
  | { allowed: true }
  | { allowed: false; reason: "workspace_drift"; offendingPath: string };

export type DriftAndBlocklistCheckResult =
  | DriftCheckResult
  | { allowed: false; reason: "blocked_path"; offendingPath: string };

export interface WorkspaceContainmentOptions {
  /**
   * Optional path blocklist checked against BOTH supplied paths and their resolved
   * canonical/symlink paths during containment verification.
   */
  blocklist?: PathSourceBlocklist;
}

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

function relativeDepthWithin(canonicalRoot: string, canonicalBase: string): number {
  const rel = relative(canonicalRoot, canonicalBase);
  if (rel === "" || rel === ".") return 0;
  let depth = 0;
  for (const part of rel.split(sep === "/" ? "/" : /[/\\]/)) {
    if (part === "" || part === ".") continue;
    if (part === "..") return 0;
    depth += 1;
  }
  return depth;
}

function escapesRelativeRoot(path: string, initialDepth = 0): boolean {
  let depth = initialDepth;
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

export function verifyPathsWorkspaceContainment(
  paths: readonly (string | undefined)[],
  canonicalWorkspaceRoot: string,
): DriftCheckResult {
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
        : `${canonicalWorkspaceRoot}${canonicalWorkspaceRoot.endsWith(sep) ? "" : sep}${path}`;
      if (absolute || !escapesRelativeRoot(path)) {
        const canonicalTarget = canonicalizePath(target);
        if (isWithin(canonicalWorkspaceRoot, canonicalTarget)) {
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

export function verifyEventWorkspaceContainment(
  event: RawAgentEvent,
  canonicalWorkspaceRoot: string,
): DriftCheckResult;
export function verifyEventWorkspaceContainment(
  event: RawAgentEvent,
  canonicalWorkspaceRoot: string,
  options: WorkspaceContainmentOptions,
): DriftAndBlocklistCheckResult;
export function verifyEventWorkspaceContainment(
  event: RawAgentEvent,
  canonicalWorkspaceRoot: string,
  options?: WorkspaceContainmentOptions,
): DriftAndBlocklistCheckResult {
  const blocklist = options?.blocklist;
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
          if (
            blocklist &&
            (blocklist.isBlockedPath(rawRepoPath) ||
              blocklist.isBlockedPath(canonicalRepoPath) ||
              blocklist.isBlockedResolvedPath(rawRepoPath, {
                baseDirs: [canonicalWorkspaceRoot],
                failClosedOnUnresolvableSymlink: true,
              }))
          ) {
            return { allowed: false, reason: "blocked_path", offendingPath: rawRepoPath };
          }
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

  const relativeBaseDepth = relativeDepthWithin(canonicalWorkspaceRoot, relativeBase);
  const rootRelativePaths: unknown[] = [event.context?.sourcePath];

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
      rootRelativePaths.push(entry);
    }
  }

  for (const path of rootRelativePaths) {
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
      // Context sourcePath and extraPaths are already workspace-relative or absolute.
      const target = absolute
        ? path
        : `${canonicalWorkspaceRoot}${canonicalWorkspaceRoot.endsWith(sep) ? "" : sep}${path}`;
      if (absolute || !escapesRelativeRoot(path)) {
        const canonicalTarget = canonicalizePath(target);
        if (isWithin(canonicalWorkspaceRoot, canonicalTarget)) {
          if (
            blocklist &&
            (blocklist.isBlockedPath(path) ||
              blocklist.isBlockedPath(canonicalTarget) ||
              blocklist.isBlockedResolvedPath(path, {
                baseDirs: [canonicalWorkspaceRoot, relativeBase],
                failClosedOnUnresolvableSymlink: true,
              }))
          ) {
            return { allowed: false, reason: "blocked_path", offendingPath: path };
          }
          // Defense in depth: if a generic producer supplied a repoPath-relative extraPath
          // (without `..`) that exists as a symlink or file under `relativeBase`, verify that
          // target does not escape the workspace or hit a blocked path either.
          if (
            !absolute &&
            relativeBase !== canonicalWorkspaceRoot &&
            !escapesRelativeRoot(path, relativeBaseDepth)
          ) {
            const repoRelativeTarget = `${relativeBase}${relativeBase.endsWith(sep) ? "" : sep}${path}`;
            let repoRelativeExists = false;
            try {
              repoRelativeExists = lstatSync(repoRelativeTarget, { throwIfNoEntry: false }) !== undefined;
            } catch (err) {
              const code = (err as NodeJS.ErrnoException)?.code;
              if (code !== "ENOENT" && code !== "ENOTDIR") {
                throw err;
              }
            }
            if (repoRelativeExists) {
              const canonicalRepoRelative = canonicalizePath(repoRelativeTarget);
              if (!isWithin(canonicalWorkspaceRoot, canonicalRepoRelative)) {
                return { allowed: false, reason: "workspace_drift", offendingPath: path };
              }
              if (
                blocklist &&
                (blocklist.isBlockedPath(canonicalRepoRelative) ||
                  blocklist.isBlockedResolvedPath(path, {
                    baseDirs: [relativeBase],
                    failClosedOnUnresolvableSymlink: true,
                  }))
              ) {
                return { allowed: false, reason: "blocked_path", offendingPath: path };
              }
            }
          }
          continue;
        }
      }
    } catch {
      // Unverifiable paths fail closed.
    }
    return { allowed: false, reason: "workspace_drift", offendingPath: path };
  }

  const paths: unknown[] = [];

  if (event.kind === "file_change" || event.kind === "tool_call") paths.push(event.filePath);

  if (event.kind === "message") {
    const rawAttachments: unknown = event.attachments;
    if (rawAttachments !== undefined) {
      if (!Array.isArray(rawAttachments)) {
        return {
          allowed: false,
          reason: "workspace_drift",
          offendingPath: formatMalformedPath(rawAttachments),
        };
      }
      for (let i = 0; i < rawAttachments.length; i += 1) {
        const entry: unknown = rawAttachments[i];
        if (!entry || typeof entry !== "object" || Array.isArray(entry)) {
          return {
            allowed: false,
            reason: "workspace_drift",
            offendingPath: formatMalformedPath(entry),
          };
        }
        const rec = entry as Record<string, unknown>;
        for (const field of ["sourcePath", "filePath", "path"] as const) {
          if (Object.prototype.hasOwnProperty.call(rec, field) && rec[field] !== undefined) {
            const rawAttPath = rec[field];
            if (typeof rawAttPath !== "string" || rawAttPath.length === 0) {
              return {
                allowed: false,
                reason: "workspace_drift",
                offendingPath: formatMalformedPath(rawAttPath),
              };
            }
            paths.push(rawAttPath);
          }
        }
      }
    }
  }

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
      if (absolute || !escapesRelativeRoot(path, relativeBaseDepth)) {
        const canonicalTarget = canonicalizePath(target);
        if (isWithin(canonicalWorkspaceRoot, canonicalTarget)) {
          if (
            blocklist &&
            (blocklist.isBlockedPath(path) ||
              blocklist.isBlockedPath(canonicalTarget) ||
              blocklist.isBlockedResolvedPath(path, {
                baseDirs: [relativeBase, canonicalWorkspaceRoot],
                failClosedOnUnresolvableSymlink: true,
              }))
          ) {
            return { allowed: false, reason: "blocked_path", offendingPath: path };
          }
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
