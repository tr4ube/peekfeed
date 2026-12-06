import type { RawAgentEvent, StreamScope } from "./model.ts";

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

interface ResolvedPath {
  /** `"/"` (POSIX), `"C:/"` (Windows drive), `"//server/share/"` (UNC), or `""` (relative). */
  root: string;
  segments: string[];
}

const WIN_DRIVE_RE = /^([A-Za-z]):(.*)$/s;

function parseAndResolvePath(input: string): ResolvedPath | null {
  if (!input || input.includes("\0")) {
    return null;
  }

  let path = input.replaceAll("\\", "/");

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

  let root: string;
  let rest: string;
  const drive = WIN_DRIVE_RE.exec(path);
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
    segments.push(segment);
  }

  return { root, segments };
}

function formatResolvedPath(resolved: ResolvedPath): string {
  const joined = resolved.segments.join("/");
  if (resolved.root === "") {
    return joined === "" ? "." : joined;
  }
  return `${resolved.root}${joined}`;
}

function rebaseRelative(target: ResolvedPath, relativeTo: string | undefined): ResolvedPath | null {
  if (target.root !== "") {
    return target;
  }
  if (relativeTo === undefined) {
    return null;
  }
  const base = parseAndResolvePath(relativeTo);
  if (!base || base.root === "") {
    return null;
  }
  return { root: base.root, segments: [...base.segments, ...target.segments] };
}

/**
 * Lexically resolve `.` / `..` segments and separators into a canonical path string
 * (`/a/b`, `C:/a/b`, `//server/share/a`, or relative `a/b`).
 *
 * Returns `null` (fail closed) when the path is empty, contains NUL, is drive-relative
 * (`C:foo`), uses an unknown Win32 device namespace, climbs above its root, or is relative
 * and escapes past depth 0. When `relativeTo` is given, relative inputs are resolved
 * against it, and `null` is returned if that base is not itself a resolvable absolute path.
 */
export function resolvePathForMatch(input: string, relativeTo?: string): string | null {
  const parsed = parseAndResolvePath(input);
  if (!parsed) {
    return null;
  }
  if (relativeTo === undefined) {
    return formatResolvedPath(parsed);
  }
  const rebased = rebaseRelative(parsed, relativeTo);
  return rebased ? formatResolvedPath(rebased) : null;
}

/**
 * Segment-wise containment check after resolving dot segments on both sides.
 *
 * A relative `targetPath` is only compared against an absolute `baseDir` when `relativeTo`
 * (an absolute base such as the event's own repo root) is supplied; otherwise it fails closed.
 * Two relative paths are compared directly (both already rejected if they escape depth 0).
 */
export function isPathWithin(targetPath: string, baseDir: string, relativeTo?: string): boolean {
  const base = parseAndResolvePath(baseDir);
  let target = parseAndResolvePath(targetPath);
  if (!base || !target) {
    return false;
  }
  if (target.root === "" && base.root !== "") {
    target = rebaseRelative(target, relativeTo);
    if (!target) {
      return false;
    }
  }
  if (target.root !== base.root || target.segments.length < base.segments.length) {
    return false;
  }
  return base.segments.every((segment, idx) => target.segments[idx] === segment);
}

function collectEventPaths(event: RawAgentEvent): string[] {
  const paths: string[] = [];
  if (event.context?.repoPath) {
    paths.push(event.context.repoPath);
  }
  if (event.context?.sourcePath) {
    paths.push(event.context.sourcePath);
  }
  if (event.kind === "tool_call" && event.filePath) {
    paths.push(event.filePath);
  }
  if (event.kind === "file_change") {
    paths.push(event.filePath);
  }
  if (event.kind === "subagent_event" && event.touchedFiles) {
    paths.push(...event.touchedFiles);
  }
  return paths;
}

export function evaluateScope(event: RawAgentEvent, scope: StreamScope): ScopeEvaluation {
  if (scope.cutoff.mode === "from_now" && event.ts < scope.cutoff.sinceTs) {
    return { allowed: false, reason: "before_cutoff" };
  }

  if (scope.cutoff.mode === "time_window") {
    if (event.ts < scope.cutoff.sinceTs) {
      return { allowed: false, reason: "before_cutoff" };
    }
    if (scope.cutoff.untilTs !== undefined && event.ts > scope.cutoff.untilTs) {
      return { allowed: false, reason: "after_cutoff" };
    }
  }

  const filter = scope.filter;
  if (!filter) {
    return { allowed: true };
  }

  if (filter.repoPath) {
    const candidatePaths = collectEventPaths(event);
    // Relative tool/file paths are resolved against the event's own repo root when it is a
    // resolvable absolute path; otherwise they fail closed.
    const eventRoot = event.context?.repoPath;
    const matched = candidatePaths.some((p) => isPathWithin(p, filter.repoPath!, eventRoot));
    if (!matched) {
      return { allowed: false, reason: "repo_mismatch" };
    }
  }

  if (filter.branch) {
    if (event.context?.branch !== filter.branch) {
      return { allowed: false, reason: "branch_mismatch" };
    }
  }

  if (filter.topicTag) {
    if (event.context?.topicTag !== filter.topicTag) {
      return { allowed: false, reason: "topic_mismatch" };
    }
  }

  if (filter.channelId) {
    if (event.context?.channelId !== filter.channelId) {
      return { allowed: false, reason: "channel_mismatch" };
    }
  }

  if (filter.threadId) {
    if (event.context?.threadId !== filter.threadId) {
      return { allowed: false, reason: "thread_mismatch" };
    }
  }

  if (filter.speakers && filter.speakers.length > 0 && event.kind === "message") {
    const allowedSet = new Set(filter.speakers.map((s) => s.toLowerCase()));
    const speakerName = (event.speaker?.name ?? event.role).toLowerCase();
    const speakerId = event.speaker?.id?.toLowerCase();
    if (!allowedSet.has(speakerName) && (!speakerId || !allowedSet.has(speakerId))) {
      return { allowed: false, reason: "speaker_mismatch" };
    }
  }

  return { allowed: true };
}

/**
 * Slices a historical event batch (e.g. from a persistent bot channel or long session)
 * according to `scope.cutoff` (`last_n`, `since_event`, `time_window`, `from_now`, `all`)
 * and `scope.filter` so hosts can share "the work we were just doing" safely.
 */
export function sliceEventsForScope(
  events: readonly RawAgentEvent[],
  scope: StreamScope,
): RawAgentEvent[] {
  const cutoff = scope.cutoff;
  let candidates: RawAgentEvent[];

  if (cutoff.mode === "since_event") {
    const startIdx = events.findIndex((e) => e.id === cutoff.eventId);
    candidates = startIdx === -1 ? [] : events.slice(startIdx);
  } else {
    candidates = [...events];
  }

  const filtered = candidates.filter((ev) => evaluateScope(ev, scope).allowed);

  if (cutoff.mode === "last_n") {
    const count = Math.max(0, Math.floor(cutoff.count));
    return count === 0 ? [] : filtered.slice(-count);
  }

  return filtered;
}
