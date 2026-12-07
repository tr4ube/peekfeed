import { isAbsolute, sep } from "node:path";
import type { RawAgentEvent } from "../core/model.ts";
import {
  canonicalizePath,
  isWithin,
  joinPreservingSegments,
  MAX_ATTACHMENTS_PER_EVENT,
} from "../core/scope.ts";

export { canonicalizePath, isWithin };

export type DriftCheckResult =
  | { allowed: true }
  | { allowed: false; reason: "workspace_drift"; offendingPath: string };

/** Placeholder offending path reported when a call's observed-path list overflowed. */
export const OVERFLOW_OFFENDING_PATH = "(observed paths overflow)";

/** Placeholder offending path reported when a message's attachment list exceeds the bound. */
export const ATTACHMENTS_OVERFLOW_OFFENDING_PATH = "(attachments overflow)";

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
): string | null {
  if (typeof path !== "string" || isUnsafeOrCrossPlatformPath(path)) return null;
  try {
    const absolute = isAbsolute(path);
    if (!absolute && escapesRelativeRoot(path)) return null;
    // Preserve intermediate symlinks and dot segments for the filesystem lookup.
    const target = absolute ? path : joinPreservingSegments(relativeBase, path);
    const canonical = canonicalizePath(target);
    return isWithin(canonicalWorkspaceRoot, canonical) ? canonical : null;
  } catch {
    // Unverifiable paths fail closed.
    return null;
  }
}

export function verifyEventWorkspaceContainment(
  event: RawAgentEvent,
  canonicalWorkspaceRoot: string,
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
    if (resolveContainedPath(path, relativeBase, canonicalWorkspaceRoot) === null) {
      return driftResult(path);
    }
  }

  return { allowed: true };
}
