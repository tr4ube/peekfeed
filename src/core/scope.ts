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

export function normalizePathForMatch(input: string): string {
  const replaced = input.replaceAll("\\", "/").replace(/\/+/g, "/");
  if (replaced.length > 1 && replaced.endsWith("/")) {
    return replaced.slice(0, -1);
  }
  return replaced;
}

export function isPathWithin(targetPath: string, baseDir: string): boolean {
  const target = normalizePathForMatch(targetPath);
  const base = normalizePathForMatch(baseDir);
  if (base === "/") {
    return target.startsWith("/");
  }
  return target === base || target.startsWith(`${base}/`);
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
    const matched = candidatePaths.some((p) => isPathWithin(p, filter.repoPath!));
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
