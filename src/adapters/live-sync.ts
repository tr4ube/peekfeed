import type { RawAgentEvent } from "../core/model.ts";

export interface PollingSyncOptions<TCursor> {
  pollIntervalMs?: number;
  maxTrackedIds?: number;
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
  private stopCurrent?: () => void;
  private pollCurrent?: () => Promise<void>;
  private polling = false;

  constructor(options: PollingSyncOptions<TCursor>) {
    this.options = options;
  }

  start(): () => void {
    if (this.stopCurrent) return this.stopCurrent;

    const {
      initialCursor,
      fetchDelta,
      onEvent,
      onError,
      pollIntervalMs = 2000,
      maxTrackedIds = 5000,
    } = this.options;
    const seen = new Map<string, Set<string | undefined>>();
    let cursor = initialCursor;
    let stopped = false;
    let timer: ReturnType<typeof setTimeout> | undefined;
    const controller = new AbortController();

    const rememberRevision = (id: string, revision: string | undefined) => {
      let revisions = seen.get(id);
      if (!revisions) {
        revisions = new Set<string | undefined>();
        if (seen.size >= maxTrackedIds) {
          const oldestKey = seen.keys().next().value;
          if (oldestKey !== undefined) {
            seen.delete(oldestKey);
          }
        }
        seen.set(id, revisions);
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
        const { events, nextCursor, revisionKeys } = await fetchDelta(cursor, controller.signal);
        if (stopped || controller.signal.aborted) return;
        for (const event of events) {
          if (stopped || controller.signal.aborted) return;
          const revision =
            revisionKeys && Object.hasOwn(revisionKeys, event.id)
              ? revisionKeys[event.id]
              : undefined;
          const revisions = seen.get(event.id);
          if (revisions?.has(revision)) continue;
          onEvent(event);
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
