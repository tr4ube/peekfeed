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

/**
 * How backslashes are treated while resolving a path:
 * - `"win32"`: `\` and `/` are both separators (drive `C:\`, UNC `\\server\share`, `\\?\` / `\\.\`);
 * - `"posix"`: only `/` separates; `\` is a literal filename character and must never be
 *   rewritten into a separator (otherwise `/outside/a\..\..\repo/x` would "resolve" into `/repo`).
 */
type PathFlavor = "posix" | "win32";

interface ResolvedPath {
  /** `"/"` (POSIX), `"C:/"` (Windows drive), `"//server/share/"` (UNC), or `""` (relative). */
  root: string;
  segments: string[];
  /** Separator flavor the path was resolved with (relative paths inherit their anchor's flavor). */
  flavor: PathFlavor;
}

const WIN_DRIVE_RE = /^([A-Za-z]):(.*)$/s;

/**
 * Detect the path flavor from the raw input BEFORE any separator rewriting or dot-segment
 * resolution. Returns `null` for inputs whose meaning depends on unknowable state.
 */
function detectPathFlavor(input: string, relativeFlavor: PathFlavor): PathFlavor | null {
  if (/^[A-Za-z]:/.test(input) || input.startsWith("\\\\") || /^\/\/[^/]/.test(input)) {
    // Drive, UNC (`\\server\share` AND `//server/share`) and `\\?\` / `\\.\` roots are all Windows paths.
    return "win32";
  }
  if (input.startsWith("\\")) {
    // `\foo` is rooted on the *current drive* on Windows but a relative literal name on POSIX:
    // ambiguous either way, so fail closed.
    return null;
  }
  if (input.startsWith("/")) {
    return "posix";
  }
  return relativeFlavor;
}

function parseAndResolvePath(input: string, relativeFlavor: PathFlavor = "win32"): ResolvedPath | null {
  if (!input || input.includes("\0")) {
    return null;
  }

  const flavor = detectPathFlavor(input, relativeFlavor);
  if (!flavor) {
    return null;
  }

  let path = flavor === "win32" ? input.replaceAll("\\", "/") : input;

  if (flavor === "win32") {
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
  }

  let root: string;
  let rest: string;
  const drive = flavor === "win32" ? WIN_DRIVE_RE.exec(path) : null;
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

  return { root, segments, flavor };
}

function formatResolvedPath(resolved: ResolvedPath): string {
  const joined = resolved.segments.join("/");
  if (resolved.root === "") {
    return joined === "" ? "." : joined;
  }
  return `${resolved.root}${joined}`;
}

/**
 * Resolve `input` and, when it is relative, anchor it at `relativeTo`. The relative part is
 * re-parsed with the anchor's separator flavor, so on a POSIX anchor `\` stays literal.
 * When `allowRelativeAnchor` is false (default), `relativeTo` must itself be a resolvable
 * absolute path; when true, a relative `relativeTo` anchors a relative `input` into a combined
 * relative path (and an absolute `relativeTo` anchors it into an absolute path).
 */
function resolveAnchored(
  input: string,
  relativeTo: string | undefined,
  allowRelativeAnchor = false,
): ResolvedPath | null {
  // Absolute inputs carry their own flavor; the relative-flavor argument only matters otherwise.
  const parsed = parseAndResolvePath(input, "posix");
  if (parsed && parsed.root !== "") {
    return parsed;
  }
  if (relativeTo === undefined) {
    return null;
  }
  const base = parseAndResolvePath(relativeTo);
  if (!base || (!allowRelativeAnchor && base.root === "")) {
    return null;
  }
  const target = parseAndResolvePath(input, base.flavor);
  if (!target || target.root !== "") {
    return null;
  }
  return { root: base.root, segments: [...base.segments, ...target.segments], flavor: base.flavor };
}

/**
 * Lexically resolve `.` / `..` segments and separators into a canonical path string
 * (`/a/b`, `C:/a/b`, `//server/share/a`, or relative `a/b`).
 *
 * The separator flavor is detected before resolving: drive (`C:`), UNC (`\\server`) and
 * Win32 namespace (`\\?\`, `\\.\`) paths treat `\` as a separator, while POSIX paths
 * (leading `/`) keep `\` as a literal filename character.
 *
 * Returns `null` (fail closed) when the path is empty, contains NUL, is drive-relative
 * (`C:foo`) or current-drive-rooted (`\foo`), uses an unknown Win32 device namespace, climbs
 * above its root, or is relative and escapes past depth 0. When `relativeTo` is given, relative
 * inputs are resolved against it, and `null` is returned if that base is not itself a
 * resolvable absolute path.
 */
export function resolvePathForMatch(input: string, relativeTo?: string): string | null {
  if (relativeTo === undefined) {
    const parsed = parseAndResolvePath(input);
    return parsed ? formatResolvedPath(parsed) : null;
  }
  const anchored = resolveAnchored(input, relativeTo);
  return anchored ? formatResolvedPath(anchored) : null;
}

/**
 * Segment-wise containment check after resolving dot segments on both sides.
 *
 * A relative `targetPath` is anchored against `relativeTo` (the event's own `context.repoPath`)
 * whenever `relativeTo` is supplied:
 * - Against an absolute `baseDir`, `relativeTo` must be absolute (otherwise fails closed).
 * - Against a relative `baseDir`, a relative `targetPath` is resolved against `relativeTo`
 *   (relative or absolute) when `relativeTo` is provided, or compared directly when omitted.
 * Absolute `targetPath` inputs are never double-prefixed.
 */
export function isPathWithin(targetPath: string, baseDir: string, relativeTo?: string): boolean {
  const base = parseAndResolvePath(baseDir);
  if (!base) {
    return false;
  }
  const target =
    base.root === ""
      ? relativeTo === undefined
        ? parseAndResolvePath(targetPath)
        : resolveAnchored(targetPath, relativeTo, true)
      : resolveAnchored(targetPath, relativeTo);
  if (!target) {
    return false;
  }
  if (target.root !== base.root || target.segments.length < base.segments.length) {
    return false;
  }
  return base.segments.every((segment, idx) => target.segments[idx] === segment);
}

type ExplicitTargetsResult = { valid: true; targets: string[] } | { valid: false };

/**
 * Paths the event explicitly publishes content for (tool target, changed file, files a
 * subagent touched). When any are present, EVERY one must be inside the scope; malformed
 * path fields fail closed instead of falling back to session context paths.
 */
function collectExplicitTargets(event: RawAgentEvent): ExplicitTargetsResult {
  if (event.kind === "tool_call") {
    const rawFilePath: unknown = event.filePath;
    if (rawFilePath === undefined) {
      return { valid: true, targets: [] };
    }
    if (typeof rawFilePath !== "string" || rawFilePath.length === 0) {
      return { valid: false };
    }
    return { valid: true, targets: [rawFilePath] };
  }
  if (event.kind === "file_change") {
    const rawFilePath: unknown = event.filePath;
    if (typeof rawFilePath !== "string" || rawFilePath.length === 0) {
      return { valid: false };
    }
    return { valid: true, targets: [rawFilePath] };
  }
  if (event.kind === "subagent_event") {
    const rawTouchedFiles: unknown = event.touchedFiles;
    if (rawTouchedFiles === undefined) {
      return { valid: true, targets: [] };
    }
    if (!Array.isArray(rawTouchedFiles)) {
      return { valid: false };
    }
    const targets: string[] = [];
    for (let i = 0; i < rawTouchedFiles.length; i += 1) {
      const entry: unknown = rawTouchedFiles[i];
      if (typeof entry !== "string" || entry.length === 0) {
        return { valid: false };
      }
      targets.push(entry);
    }
    return { valid: true, targets };
  }
  if (event.kind === "message") {
    const rawAttachments: unknown = event.attachments;
    if (rawAttachments === undefined) {
      return { valid: true, targets: [] };
    }
    if (!Array.isArray(rawAttachments)) {
      return { valid: false };
    }
    const targets: string[] = [];
    for (let i = 0; i < rawAttachments.length; i += 1) {
      const entry: unknown = rawAttachments[i];
      if (!entry || typeof entry !== "object" || Array.isArray(entry)) {
        return { valid: false };
      }
      const rec = entry as Record<string, unknown>;
      for (const field of ["sourcePath", "filePath", "path"] as const) {
        if (Object.prototype.hasOwnProperty.call(rec, field) && rec[field] !== undefined) {
          const val = rec[field];
          if (typeof val !== "string" || val.length === 0) {
            return { valid: false };
          }
          targets.push(val);
        }
      }
    }
    return { valid: true, targets };
  }
  return { valid: true, targets: [] };
}

const MAX_VALID_SCOPE_DATE_MS = 8_640_000_000_000_000;

function isValidEventTimestamp(ts: unknown): ts is number {
  return typeof ts === "number" && Number.isFinite(ts) && Math.abs(ts) <= MAX_VALID_SCOPE_DATE_MS;
}

function isValidCutoffBound(ts: unknown): ts is number {
  return typeof ts === "number" && Number.isFinite(ts) && ts >= 0 && ts <= MAX_VALID_SCOPE_DATE_MS;
}

function isValidLastNCount(count: unknown): count is number {
  return typeof count === "number" && Number.isSafeInteger(count) && count >= 0;
}

function hasUnusableCutoffTimestamp(event: RawAgentEvent): boolean {
  return event.timestampOmitted === true || !isValidEventTimestamp(event.ts);
}

export function evaluateScope(event: RawAgentEvent, scope: StreamScope): ScopeEvaluation {
  const cutoff = scope?.cutoff;
  if (!cutoff || typeof cutoff !== "object") {
    return { allowed: false, reason: "before_cutoff" };
  }

  if (cutoff.mode === "from_now") {
    if (
      !isValidCutoffBound(cutoff.sinceTs) ||
      hasUnusableCutoffTimestamp(event) ||
      event.ts < cutoff.sinceTs
    ) {
      return { allowed: false, reason: "before_cutoff" };
    }
  } else if (cutoff.mode === "time_window") {
    if (
      !isValidCutoffBound(cutoff.sinceTs) ||
      hasUnusableCutoffTimestamp(event) ||
      event.ts < cutoff.sinceTs
    ) {
      return { allowed: false, reason: "before_cutoff" };
    }
    if (cutoff.untilTs !== undefined) {
      if (!isValidCutoffBound(cutoff.untilTs) || event.ts > cutoff.untilTs) {
        return { allowed: false, reason: "after_cutoff" };
      }
    }
  } else if (cutoff.mode === "last_n") {
    if (!isValidLastNCount(cutoff.count)) {
      return { allowed: false, reason: "before_cutoff" };
    }
  } else if (cutoff.mode === "since_event") {
    if (typeof cutoff.eventId !== "string" || cutoff.eventId.length === 0) {
      return { allowed: false, reason: "before_cutoff" };
    }
  } else if (cutoff.mode !== "all") {
    return { allowed: false, reason: "before_cutoff" };
  }

  // Malformed context or an incomplete observed-path list can never be verified, so fail closed.
  const rawContext: unknown = event.context;
  if (rawContext !== undefined && (rawContext === null || typeof rawContext !== "object" || Array.isArray(rawContext))) {
    return { allowed: false, reason: "repo_mismatch" };
  }
  if (event.context?.observedPathsOverflowed) {
    return { allowed: false, reason: "repo_mismatch" };
  }

  const filter = scope.filter;
  if (!filter) {
    return { allowed: true };
  }

  if (filter.repoPath) {
    const repoFilter = filter.repoPath;
    // Every explicit target (filePath, touchedFiles, or message attachment path) must be valid
    // and contained (relative targets resolve against the event's own repo root, failing closed
    // without one). Malformed explicit targets fail closed immediately.
    const explicitResult = collectExplicitTargets(event);
    if (!explicitResult.valid) {
      return { allowed: false, reason: "repo_mismatch" };
    }
    const rawEventRoot: unknown = event.context?.repoPath;
    if (rawEventRoot !== undefined && (typeof rawEventRoot !== "string" || rawEventRoot.length === 0)) {
      return { allowed: false, reason: "repo_mismatch" };
    }
    const rawSourcePath: unknown = event.context?.sourcePath;
    if (rawSourcePath !== undefined && (typeof rawSourcePath !== "string" || rawSourcePath.length === 0)) {
      return { allowed: false, reason: "repo_mismatch" };
    }
    const eventRoot = rawEventRoot;
    const sourcePath = rawSourcePath;
    // Whenever the event declares a repository context, that repository context MUST itself be
    // within the filter. An in-scope attachment, filePath, touchedFiles entry, or sourcePath must
    // never override an out-of-scope repoPath.
    if (eventRoot !== undefined && !isPathWithin(eventRoot, repoFilter)) {
      return { allowed: false, reason: "repo_mismatch" };
    }
    // Every additional observed path (extra directories/files from a multi-start call) must be
    // contained as well (overflow is rejected above).
    const rawExtraPaths: unknown = event.context?.extraPaths;
    if (rawExtraPaths !== undefined) {
      if (!Array.isArray(rawExtraPaths)) {
        return { allowed: false, reason: "repo_mismatch" };
      }
      for (let i = 0; i < rawExtraPaths.length; i += 1) {
        const entry: unknown = rawExtraPaths[i];
        if (typeof entry !== "string" || entry.length === 0 || !isPathWithin(entry, repoFilter, eventRoot)) {
          return { allowed: false, reason: "repo_mismatch" };
        }
      }
    }
    if (
      explicitResult.targets.length > 0 &&
      !explicitResult.targets.every((p) => isPathWithin(p, repoFilter, eventRoot))
    ) {
      return { allowed: false, reason: "repo_mismatch" };
    }
    // Messages always carry conversation text scoped by their own context: attachments are checked
    // in addition to (never instead of) the message's own repository context. Events without
    // explicit file targets also require their own context to match.
    if (event.kind === "message" || explicitResult.targets.length === 0) {
      const ownContextMatched =
        eventRoot !== undefined
          ? true // Already verified `isPathWithin(eventRoot, repoFilter)` above.
          : sourcePath !== undefined && isPathWithin(sourcePath, repoFilter);
      if (!ownContextMatched) {
        return { allowed: false, reason: "repo_mismatch" };
      }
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
  const cutoff = scope?.cutoff;
  if (!cutoff || typeof cutoff !== "object") {
    return [];
  }

  let candidates: RawAgentEvent[];

  if (cutoff.mode === "since_event") {
    if (typeof cutoff.eventId !== "string" || cutoff.eventId.length === 0) {
      return [];
    }
    const startIdx = events.findIndex((e) => e.id === cutoff.eventId);
    candidates = startIdx === -1 ? [] : events.slice(startIdx);
  } else {
    candidates = [...events];
  }

  const filtered = candidates.filter((ev) => evaluateScope(ev, scope).allowed);

  if (cutoff.mode === "last_n") {
    if (!isValidLastNCount(cutoff.count) || cutoff.count === 0) {
      return [];
    }
    return filtered.slice(-cutoff.count);
  }

  return filtered;
}
