import type { RawAgentEvent } from "../core/model.ts";

const DEFAULT_POLL_INTERVAL_MS = 2000;
const MAX_POLL_INTERVAL_MS = 2_147_483_647;
const DEFAULT_MAX_TRACKED_IDS = 5000;
const DEFAULT_MAX_REVISIONS_PER_ID = 64;

function validatePollIntervalMs(value: number | undefined): number {
  const interval = value === undefined ? DEFAULT_POLL_INTERVAL_MS : value;
  if (
    typeof interval !== "number" ||
    !Number.isFinite(interval) ||
    interval < 0 ||
    interval > MAX_POLL_INTERVAL_MS
  ) {
    throw new RangeError(
      `pollIntervalMs must be a finite number between 0 and ${MAX_POLL_INTERVAL_MS}`,
    );
  }
  return interval === 0 ? 0 : interval;
}

function validateMaxTrackedIds(value: number | undefined): number {
  const limit = value === undefined ? DEFAULT_MAX_TRACKED_IDS : value;
  if (!Number.isInteger(limit) || limit < 0) {
    throw new RangeError("maxTrackedIds must be a finite integer >= 0");
  }
  return limit === 0 ? 0 : limit;
}

function validateMaxRevisionsPerId(value: number | undefined): number {
  const limit = value === undefined ? DEFAULT_MAX_REVISIONS_PER_ID : value;
  if (!Number.isInteger(limit) || limit < 1) {
    throw new RangeError("maxRevisionsPerId must be a finite integer >= 1");
  }
  return limit;
}

export interface PollingSyncOptions<TCursor> {
  pollIntervalMs?: number;
  maxTrackedIds?: number;
  maxRevisionsPerId?: number;
  initialCursor: TCursor;
  fetchDelta: (
    cursor: TCursor,
    signal: AbortSignal,
  ) => Promise<{
    events: RawAgentEvent[];
    nextCursor: TCursor;
    revisionKeys?: Record<string, string>;
  }>;
  onEvent: (event: RawAgentEvent) => void;
  onError?: (error: Error) => void;
}

/** Polls a cursor-based source and delivers each event revision once per subscription. */
export class PollingSyncBridge<TCursor> {
  private readonly options: PollingSyncOptions<TCursor>;
  private readonly pollIntervalMs: number;
  private readonly maxTrackedIds: number;
  private readonly maxRevisionsPerId: number;
  private stopCurrent?: () => void;
  private pollCurrent?: () => Promise<void>;
  private polling = false;

  constructor(options: PollingSyncOptions<TCursor>) {
    this.pollIntervalMs = validatePollIntervalMs(options.pollIntervalMs);
    this.maxTrackedIds = validateMaxTrackedIds(options.maxTrackedIds);
    this.maxRevisionsPerId = validateMaxRevisionsPerId(options.maxRevisionsPerId);
    this.options = options;
  }

  start(): () => void {
    if (this.stopCurrent) return this.stopCurrent;

    const { initialCursor, fetchDelta, onEvent, onError } = this.options;
    const pollIntervalMs = this.pollIntervalMs;
    const maxTrackedIds = this.maxTrackedIds;
    const maxRevisionsPerId = this.maxRevisionsPerId;
    const seen = new Map<string, Set<string | undefined>>();
    let cursor = initialCursor;
    let stopped = false;
    let timer: ReturnType<typeof setTimeout> | undefined;
    const controller = new AbortController();

    const touchSeenId = (id: string, revisions: Set<string | undefined>) => {
      seen.delete(id);
      seen.set(id, revisions);
    };

    const hasSeenRevision = (id: string, revision: string | undefined): boolean => {
      if (maxTrackedIds === 0) return false;
      const revisions = seen.get(id);
      if (!revisions || !revisions.has(revision)) return false;
      revisions.delete(revision);
      revisions.add(revision);
      touchSeenId(id, revisions);
      return true;
    };

    const rememberRevision = (id: string, revision: string | undefined) => {
      if (maxTrackedIds === 0) return;
      let revisions = seen.get(id);
      if (revisions) {
        touchSeenId(id, revisions);
      } else {
        while (seen.size >= maxTrackedIds) {
          const oldest = seen.keys().next();
          if (oldest.done) break;
          seen.delete(oldest.value);
        }
        revisions = new Set<string | undefined>();
        seen.set(id, revisions);
      }
      if (revisions.has(revision)) {
        revisions.delete(revision);
      } else {
        while (revisions.size >= maxRevisionsPerId) {
          const oldest = revisions.values().next();
          if (oldest.done) break;
          revisions.delete(oldest.value);
        }
      }
      revisions.add(revision);
    };

    const stop = () => {
      if (stopped) return;
      stopped = true;
      clearTimeout(timer);
      controller.abort();
      this.stopCurrent = undefined;
      this.pollCurrent = undefined;
    };

    const poll = async () => {
      if (stopped || this.polling) return;
      this.polling = true;
      try {
        const delta = await fetchDelta(cursor, controller.signal);
        if (stopped || controller.signal.aborted) return;
        if (
          !delta ||
          typeof delta !== "object" ||
          !Array.isArray(delta.events) ||
          !Object.prototype.hasOwnProperty.call(delta, "nextCursor")
        ) {
          throw new TypeError(
            "fetchDelta must return an object with an events array and nextCursor",
          );
        }
        const { events, nextCursor, revisionKeys } = delta;
        const validRevisionKeys =
          revisionKeys !== null &&
          typeof revisionKeys === "object" &&
          !Array.isArray(revisionKeys)
            ? revisionKeys
            : undefined;
        for (const event of events) {
          if (stopped || controller.signal.aborted) return;
          const revision =
            validRevisionKeys && Object.hasOwn(validRevisionKeys, event.id)
              ? validRevisionKeys[event.id]
              : undefined;
          if (hasSeenRevision(event.id, revision)) continue;
          onEvent(event);
          if (stopped || controller.signal.aborted) return;
          rememberRevision(event.id, revision);
        }
        cursor = nextCursor;
      } catch (caught) {
        if (!stopped && !controller.signal.aborted) {
          try {
            onError?.(caught instanceof Error ? caught : new Error(String(caught)));
          } catch {
            // An error reporter must not interrupt subsequent polls.
          }
        }
      } finally {
        this.polling = false;
        if (!stopped) timer = setTimeout(() => void poll(), pollIntervalMs);
        // A new subscription may have started while the old fetch was still pending.
        else queueMicrotask(() => void this.pollCurrent?.());
      }
    };

    this.stopCurrent = stop;
    this.pollCurrent = poll;
    void poll();
    return stop;
  }

  stop(): void {
    this.stopCurrent?.();
  }
}
