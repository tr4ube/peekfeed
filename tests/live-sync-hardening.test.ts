import { describe, expect, test } from "bun:test";
import { setTimeout as delay } from "node:timers/promises";
import { PollingSyncBridge, type PollingSyncOptions } from "../src/adapters/live-sync.ts";
import type { RawAgentEvent } from "../src/core/model.ts";

const POLL_MS = 5;

async function until(condition: () => boolean, timeoutMs = 1500): Promise<void> {
  const deadline = Date.now() + timeoutMs;
  while (!condition()) {
    if (Date.now() >= deadline) {
      throw new Error("Timed out waiting for condition");
    }
    await delay(POLL_MS);
  }
}

function makeMessage(id: string, text = id): RawAgentEvent {
  return { id, ts: 1, kind: "message", role: "assistant", text };
}

function baseOptions(
  overrides: Partial<PollingSyncOptions<number>> = {},
): PollingSyncOptions<number> {
  return {
    initialCursor: 0,
    pollIntervalMs: POLL_MS,
    fetchDelta: async (cursor) => ({ events: [], nextCursor: cursor + 1 }),
    onEvent: () => {},
    ...overrides,
  };
}

describe("PollingSyncBridge option validation", () => {
  test("rejects invalid pollIntervalMs values that would trigger a 1ms timer spin-loop", () => {
    const invalidIntervals: unknown[] = [
      Number.NaN,
      Number.POSITIVE_INFINITY,
      Number.NEGATIVE_INFINITY,
      -1,
      -0.01,
      2_147_483_648,
      Number.MAX_SAFE_INTEGER,
      null,
      "100",
    ];
    for (const pollIntervalMs of invalidIntervals) {
      expect(
        () =>
          new PollingSyncBridge(
            baseOptions({ pollIntervalMs: pollIntervalMs as number }),
          ),
      ).toThrow(RangeError);
    }

    // Valid boundary values construct cleanly without throwing
    expect(() => new PollingSyncBridge(baseOptions({ pollIntervalMs: 0 }))).not.toThrow();
    expect(
      () => new PollingSyncBridge(baseOptions({ pollIntervalMs: 2_147_483_647 })),
    ).not.toThrow();
    expect(() => new PollingSyncBridge(baseOptions({ pollIntervalMs: 1.5 }))).not.toThrow();
  });

  test("rejects invalid maxTrackedIds values", () => {
    const invalidLimits: unknown[] = [
      -1,
      -500,
      Number.NaN,
      Number.POSITIVE_INFINITY,
      Number.NEGATIVE_INFINITY,
      1.5,
      null,
      "10",
    ];
    for (const maxTrackedIds of invalidLimits) {
      expect(
        () =>
          new PollingSyncBridge(
            baseOptions({ maxTrackedIds: maxTrackedIds as number }),
          ),
      ).toThrow(RangeError);
    }

    expect(() => new PollingSyncBridge(baseOptions({ maxTrackedIds: 0 }))).not.toThrow();
    expect(() => new PollingSyncBridge(baseOptions({ maxTrackedIds: 1 }))).not.toThrow();
  });

  test("rejects invalid maxRevisionsPerId values", () => {
    const invalidLimits: unknown[] = [
      0,
      -1,
      Number.NaN,
      Number.POSITIVE_INFINITY,
      Number.NEGATIVE_INFINITY,
      2.5,
      null,
      "64",
    ];
    for (const maxRevisionsPerId of invalidLimits) {
      expect(
        () =>
          new PollingSyncBridge(
            baseOptions({ maxRevisionsPerId: maxRevisionsPerId as number }),
          ),
      ).toThrow(RangeError);
    }

    expect(() => new PollingSyncBridge(baseOptions({ maxRevisionsPerId: 1 }))).not.toThrow();
    expect(() => new PollingSyncBridge(baseOptions({ maxRevisionsPerId: 64 }))).not.toThrow();
  });

  test("snapshots validated numeric bounds at construction time", async () => {
    const received: Array<{ id: string; text: string }> = [];
    const steps: Array<{ events: RawAgentEvent[]; revisionKeys: Record<string, string> }> = [
      // Distinct IDs A, A (dup), B, A -> with maxTrackedIds snapshotted at 1 (not mutated 2),
      // A-dup is suppressed, B evicts A, and the second A is delivered.
      {
        events: [
          makeMessage("A", "A-1"),
          makeMessage("A", "A-dup"),
          makeMessage("B", "B-1"),
          makeMessage("A", "A-2"),
        ],
        revisionKeys: { A: "ra", B: "rb" },
      },
      // Revisions r1, r1 (dup), r2, r1 on a single ID -> with maxRevisionsPerId snapshotted at 1
      // (not mutated 2), r1-dup is suppressed, r2 evicts r1, and the replayed r1 is delivered.
      {
        events: [makeMessage("C", "C-r1"), makeMessage("C", "C-r1-dup")],
        revisionKeys: { C: "r1" },
      },
      {
        events: [makeMessage("C", "C-r2")],
        revisionKeys: { C: "r2" },
      },
      {
        events: [makeMessage("C", "C-r1-reemitted")],
        revisionKeys: { C: "r1" },
      },
    ];

    let stepIdx = 0;
    const opts = baseOptions({
      pollIntervalMs: 25,
      maxTrackedIds: 1,
      maxRevisionsPerId: 1,
      fetchDelta: async (cursor) => {
        const step = steps[stepIdx];
        stepIdx++;
        if (!step) return { events: [], nextCursor: cursor };
        return {
          events: step.events,
          nextCursor: cursor + 1,
          revisionKeys: step.revisionKeys,
        };
      },
      onEvent: (event) => {
        if (event.kind === "message") {
          received.push({ id: event.id, text: event.text });
        }
      },
    });
    const bridge = new PollingSyncBridge(opts);

    // Mutate options object after construction: invalid poll interval and larger cache bounds
    opts.pollIntervalMs = Number.NaN;
    opts.maxTrackedIds = 2;
    opts.maxRevisionsPerId = 2;

    const startedAt = Date.now();
    const stop = bridge.start();
    try {
      await until(() => stepIdx > steps.length);
      const elapsedMs = Date.now() - startedAt;
      // 5 polls require 4 intervals of 25ms (~100ms), not a NaN 1ms spin-loop
      expect(elapsedMs).toBeGreaterThanOrEqual(60);
      expect(stepIdx).toBeLessThan(15);
      expect(received).toEqual([
        { id: "A", text: "A-1" },
        { id: "B", text: "B-1" },
        { id: "A", text: "A-2" },
        { id: "C", text: "C-r1" },
        { id: "C", text: "C-r2" },
        { id: "C", text: "C-r1-reemitted" },
      ]);
    } finally {
      stop();
    }
  });
});

describe("PollingSyncBridge LRU eviction and bounded revision tracking", () => {
  test("bounds per-ID revision history to maxRevisionsPerId with LRU eviction on hit", async () => {
    const received: Array<{ id: string; text: string }> = [];
    const steps: Array<{ events: RawAgentEvent[]; revisionKeys: Record<string, string> }> = [
      { events: [makeMessage("stream-1", "r1")], revisionKeys: { "stream-1": "r1" } },
      { events: [makeMessage("stream-1", "r2")], revisionKeys: { "stream-1": "r2" } },
      { events: [makeMessage("stream-1", "r3")], revisionKeys: { "stream-1": "r3" } },
      // Hit r1: refreshes r1 to MRU -> order is now [r2, r3, r1]
      { events: [makeMessage("stream-1", "r1-dup")], revisionKeys: { "stream-1": "r1" } },
      // Insert r4: evicts LRU r2 (not r1) -> set is now [r3, r1, r4]
      { events: [makeMessage("stream-1", "r4")], revisionKeys: { "stream-1": "r4" } },
      // Replay r1, r3, r4 -> all still cached, 0 emissions
      { events: [makeMessage("stream-1", "r1-again")], revisionKeys: { "stream-1": "r1" } },
      { events: [makeMessage("stream-1", "r3-again")], revisionKeys: { "stream-1": "r3" } },
      { events: [makeMessage("stream-1", "r4-again")], revisionKeys: { "stream-1": "r4" } },
      // Replay r2 -> was evicted, so it must be emitted again
      { events: [makeMessage("stream-1", "r2-reemitted")], revisionKeys: { "stream-1": "r2" } },
    ];

    let stepIdx = 0;
    const bridge = new PollingSyncBridge({
      initialCursor: 0,
      pollIntervalMs: POLL_MS,
      maxRevisionsPerId: 3,
      fetchDelta: async (cursor) => {
        const step = steps[stepIdx];
        stepIdx++;
        if (!step) return { events: [], nextCursor: cursor };
        return {
          events: step.events,
          nextCursor: cursor + 1,
          revisionKeys: step.revisionKeys,
        };
      },
      onEvent: (event) => {
        if (event.kind === "message") {
          received.push({ id: event.id, text: event.text });
        }
      },
    });

    const stop = bridge.start();
    try {
      await until(() => stepIdx >= steps.length);
      expect(received).toEqual([
        { id: "stream-1", text: "r1" },
        { id: "stream-1", text: "r2" },
        { id: "stream-1", text: "r3" },
        { id: "stream-1", text: "r4" },
        { id: "stream-1", text: "r2-reemitted" },
      ]);
    } finally {
      stop();
    }
  });

  test("caps default per-ID revisions at 64 during long streaming sessions", async () => {
    const received: string[] = [];
    const totalStreamUpdates = 80;
    let phase = 0;

    const bridge = new PollingSyncBridge({
      initialCursor: 0,
      pollIntervalMs: POLL_MS,
      fetchDelta: async (cursor) => {
        if (phase < totalStreamUpdates) {
          const rev = `sha256-synthetic-${phase}`;
          const text = `chunk-${phase}`;
          phase++;
          return {
            events: [makeMessage("long-stream", text)],
            nextCursor: cursor + 1,
            revisionKeys: { "long-stream": rev },
          };
        }
        if (phase === totalStreamUpdates) {
          // Replay revision 16 (oldest retained out of the last 64: 16..79): should not emit
          phase++;
          return {
            events: [makeMessage("long-stream", "replay-16")],
            nextCursor: cursor + 1,
            revisionKeys: { "long-stream": "sha256-synthetic-16" },
          };
        }
        if (phase === totalStreamUpdates + 1) {
          // Replay revision 79 (still retained): should not emit
          phase++;
          return {
            events: [makeMessage("long-stream", "replay-79")],
            nextCursor: cursor + 1,
            revisionKeys: { "long-stream": "sha256-synthetic-79" },
          };
        }
        if (phase === totalStreamUpdates + 2) {
          // Replay revision 15 (evicted because 80 - 64 = 16): should emit
          phase++;
          return {
            events: [makeMessage("long-stream", "replay-15-evicted")],
            nextCursor: cursor + 1,
            revisionKeys: { "long-stream": "sha256-synthetic-15" },
          };
        }
        return { events: [], nextCursor: cursor };
      },
      onEvent: (event) => {
        if (event.kind === "message") received.push(event.text);
      },
    });

    const stop = bridge.start();
    try {
      await until(() => phase >= totalStreamUpdates + 3);
      expect(received).toHaveLength(totalStreamUpdates + 1);
      expect(received.at(-1)).toBe("replay-15-evicted");
      expect(received).not.toContain("replay-16");
      expect(received).not.toContain("replay-79");
    } finally {
      stop();
    }
  });

  test("evicts undefined revision cleanly when it is the oldest entry in the per-ID set", async () => {
    const received: string[] = [];
    const steps: Array<{ events: RawAgentEvent[]; revisionKeys?: Record<string, string> }> = [
      // undefined revision inserted first
      { events: [makeMessage("undef-id", "v-undef")] },
      // r1 inserted -> set is [undefined, "r1"]
      { events: [makeMessage("undef-id", "v-r1")], revisionKeys: { "undef-id": "r1" } },
      // r2 inserted -> must evict undefined -> set is ["r1", "r2"]
      { events: [makeMessage("undef-id", "v-r2")], revisionKeys: { "undef-id": "r2" } },
      // r1 and r2 are retained
      { events: [makeMessage("undef-id", "v-r1-dup")], revisionKeys: { "undef-id": "r1" } },
      { events: [makeMessage("undef-id", "v-r2-dup")], revisionKeys: { "undef-id": "r2" } },
      // undefined was evicted -> must emit again
      { events: [makeMessage("undef-id", "v-undef-reemitted")] },
    ];

    let stepIdx = 0;
    const bridge = new PollingSyncBridge({
      initialCursor: 0,
      pollIntervalMs: POLL_MS,
      maxRevisionsPerId: 2,
      fetchDelta: async (cursor) => {
        const step = steps[stepIdx];
        stepIdx++;
        if (!step) return { events: [], nextCursor: cursor };
        return {
          events: step.events,
          nextCursor: cursor + 1,
          revisionKeys: step.revisionKeys,
        };
      },
      onEvent: (event) => {
        if (event.kind === "message") received.push(event.text);
      },
    });

    const stop = bridge.start();
    try {
      await until(() => stepIdx >= steps.length);
      expect(received).toEqual(["v-undef", "v-r1", "v-r2", "v-undef-reemitted"]);
    } finally {
      stop();
    }
  });

  test("uses LRU eviction on seen IDs when an active long-lived item is updated", async () => {
    const received: Array<{ id: string; text: string }> = [];
    const steps: Array<{ events: RawAgentEvent[]; revisionKeys: Record<string, string> }> = [
      // Insert active then completed -> seen = [active, completed]
      {
        events: [makeMessage("active", "a1"), makeMessage("completed", "c1")],
        revisionKeys: { active: "a1", completed: "c1" },
      },
      // Update active -> refreshes active to MRU -> seen = [completed, active]
      {
        events: [makeMessage("active", "a2")],
        revisionKeys: { active: "a2" },
      },
      // Insert newer -> evicts LRU completed, keeps active -> seen = [active, newer]
      {
        events: [makeMessage("newer", "n1")],
        revisionKeys: { newer: "n1" },
      },
      // Rewind poll replays active (both a2 and a1) and newer -> 0 duplicates!
      {
        events: [makeMessage("active", "a2-dup"), makeMessage("newer", "n1-dup")],
        revisionKeys: { active: "a2", newer: "n1" },
      },
      {
        events: [makeMessage("active", "a1-stale")],
        revisionKeys: { active: "a1" },
      },
      // Replaying evicted completed re-emits it
      {
        events: [makeMessage("completed", "c1-evicted")],
        revisionKeys: { completed: "c1" },
      },
    ];

    let stepIdx = 0;
    const bridge = new PollingSyncBridge({
      initialCursor: 0,
      pollIntervalMs: POLL_MS,
      maxTrackedIds: 2,
      fetchDelta: async (cursor) => {
        const step = steps[stepIdx];
        stepIdx++;
        if (!step) return { events: [], nextCursor: cursor };
        return {
          events: step.events,
          nextCursor: cursor + 1,
          revisionKeys: step.revisionKeys,
        };
      },
      onEvent: (event) => {
        if (event.kind === "message") {
          received.push({ id: event.id, text: event.text });
        }
      },
    });

    const stop = bridge.start();
    try {
      await until(() => stepIdx >= steps.length);
      expect(received).toEqual([
        { id: "active", text: "a1" },
        { id: "completed", text: "c1" },
        { id: "active", text: "a2" },
        { id: "newer", text: "n1" },
        { id: "completed", text: "c1-evicted" },
      ]);
    } finally {
      stop();
    }
  });

  test("refreshes seen LRU position on duplicate hit so active items are not evicted", async () => {
    const received: Array<{ id: string; text: string }> = [];
    const steps: Array<{ events: RawAgentEvent[]; revisionKeys: Record<string, string> }> = [
      // Insert first then second -> seen = [first, second]
      {
        events: [makeMessage("first", "f1"), makeMessage("second", "s1")],
        revisionKeys: { first: "f1", second: "s1" },
      },
      // Duplicate hit on first -> refreshes first to MRU -> seen = [second, first]
      {
        events: [makeMessage("first", "f1-dup")],
        revisionKeys: { first: "f1" },
      },
      // Insert third -> evicts second (LRU), keeps first -> seen = [first, third]
      {
        events: [makeMessage("third", "t1")],
        revisionKeys: { third: "t1" },
      },
      // Replay first -> still cached (0 emissions); replay second -> evicted (emits!)
      {
        events: [makeMessage("first", "f1-still-cached"), makeMessage("second", "s1-evicted")],
        revisionKeys: { first: "f1", second: "s1" },
      },
    ];

    let stepIdx = 0;
    const bridge = new PollingSyncBridge({
      initialCursor: 0,
      pollIntervalMs: POLL_MS,
      maxTrackedIds: 2,
      fetchDelta: async (cursor) => {
        const step = steps[stepIdx];
        stepIdx++;
        if (!step) return { events: [], nextCursor: cursor };
        return {
          events: step.events,
          nextCursor: cursor + 1,
          revisionKeys: step.revisionKeys,
        };
      },
      onEvent: (event) => {
        if (event.kind === "message") {
          received.push({ id: event.id, text: event.text });
        }
      },
    });

    const stop = bridge.start();
    try {
      await until(() => stepIdx >= steps.length);
      expect(received).toEqual([
        { id: "first", text: "f1" },
        { id: "second", text: "s1" },
        { id: "third", text: "t1" },
        { id: "second", text: "s1-evicted" },
      ]);
    } finally {
      stop();
    }
  });

  test("maxTrackedIds === 0 disables caching completely without inserting into seen", async () => {
    const received: string[] = [];
    let polls = 0;
    const bridge = new PollingSyncBridge({
      initialCursor: 0,
      pollIntervalMs: POLL_MS,
      maxTrackedIds: 0,
      fetchDelta: async (cursor) => {
        polls++;
        if (polls <= 2) {
          return {
            events: [makeMessage("dup", `poll-${polls}-a`), makeMessage("dup", `poll-${polls}-b`)],
            nextCursor: cursor + 1,
            revisionKeys: { dup: "same-rev" },
          };
        }
        return { events: [], nextCursor: cursor };
      },
      onEvent: (event) => {
        if (event.kind === "message") received.push(event.text);
      },
    });

    const stop = bridge.start();
    try {
      await until(() => polls >= 2);
      // Every duplicate in-batch and across polls is delivered because seen stays empty
      expect(received).toEqual(["poll-1-a", "poll-1-b", "poll-2-a", "poll-2-b"]);
    } finally {
      stop();
    }
  });
});

describe("PollingSyncBridge defensive fetchDelta and revisionKeys handling", () => {
  test("reports malformed fetchDelta responses via onError and retries the same cursor", async () => {
    const errors: Error[] = [];
    const cursors: number[] = [];
    const received: string[] = [];
    let attempt = 0;

    const bridge = new PollingSyncBridge({
      initialCursor: 10,
      pollIntervalMs: POLL_MS,
      fetchDelta: async (cursor) => {
        cursors.push(cursor);
        attempt++;
        if (attempt === 1) {
          return null as unknown as { events: RawAgentEvent[]; nextCursor: number };
        }
        if (attempt === 2) {
          return { events: "not-an-array", nextCursor: cursor + 1 } as unknown as {
            events: RawAgentEvent[];
            nextCursor: number;
          };
        }
        if (attempt === 3) {
          return { events: [makeMessage("dropped", "missing-next-cursor")] } as unknown as {
            events: RawAgentEvent[];
            nextCursor: number;
          };
        }
        if (attempt === 4) {
          const protoWithCursor = Object.create({ nextCursor: cursor + 99 }) as {
            events: RawAgentEvent[];
            nextCursor: number;
          };
          protoWithCursor.events = [makeMessage("dropped-proto", "inherited-next-cursor")];
          return protoWithCursor;
        }
        return {
          events: [makeMessage("ok", "recovered")],
          nextCursor: cursor + 1,
        };
      },
      onEvent: (event) => {
        if (event.kind === "message") received.push(event.text);
      },
      onError: (err) => errors.push(err),
    });

    const stop = bridge.start();
    try {
      await until(() => received.length >= 1);
      expect(cursors.slice(0, 5)).toEqual([10, 10, 10, 10, 10]);
      expect(errors).toHaveLength(4);
      for (const err of errors) {
        expect(err).toBeInstanceOf(TypeError);
      }
      expect(received).toEqual(["recovered"]);
    } finally {
      stop();
    }
  });

  test("allows explicit nextCursor: undefined when adapters intentionally reset the cursor", async () => {
    const errors: Error[] = [];
    const cursors: Array<number | undefined> = [];
    const received: string[] = [];
    let attempt = 0;

    const bridge = new PollingSyncBridge<number | undefined>({
      initialCursor: 42,
      pollIntervalMs: POLL_MS,
      fetchDelta: async (cursor) => {
        cursors.push(cursor);
        attempt++;
        if (attempt === 1) {
          return {
            events: [makeMessage("reset-1", "before-reset")],
            nextCursor: undefined,
          };
        }
        if (attempt === 2) {
          return {
            events: [makeMessage("reset-2", "after-reset")],
            nextCursor: 1,
          };
        }
        return { events: [], nextCursor: cursor };
      },
      onEvent: (event) => {
        if (event.kind === "message") received.push(event.text);
      },
      onError: (err) => errors.push(err),
    });

    const stop = bridge.start();
    try {
      await until(() => attempt >= 3);
      expect(errors).toEqual([]);
      expect(cursors.slice(0, 3)).toEqual([42, undefined, 1]);
      expect(received).toEqual(["before-reset", "after-reset"]);
    } finally {
      stop();
    }
  });

  test("handles Object.prototype property names as event IDs and ignores non-object revisionKeys", async () => {
    const received: Array<{ id: string; text: string }> = [];
    let polls = 0;

    const bridge = new PollingSyncBridge({
      initialCursor: 0,
      pollIntervalMs: POLL_MS,
      fetchDelta: async (cursor) => {
        polls++;
        if (polls === 1) {
          return {
            events: [
              makeMessage("toString", "first-toString"),
              makeMessage("constructor", "first-constructor"),
              makeMessage("__proto__", "first-proto"),
              makeMessage("0", "first-zero"),
            ],
            nextCursor: cursor + 1,
            // Non-object / array revisionKeys must not coerce via String/Array indexing
            revisionKeys: ["bad-array-rev"] as unknown as Record<string, string>,
          };
        }
        if (polls === 2) {
          return {
            events: [
              makeMessage("toString", "dup-toString"),
              makeMessage("constructor", "dup-constructor"),
              makeMessage("__proto__", "dup-proto"),
              makeMessage("0", "dup-zero"),
            ],
            nextCursor: cursor + 1,
            revisionKeys: {},
          };
        }
        return { events: [], nextCursor: cursor };
      },
      onEvent: (event) => {
        if (event.kind === "message") {
          received.push({ id: event.id, text: event.text });
        }
      },
    });

    const stop = bridge.start();
    try {
      await until(() => polls >= 2);
      expect(received).toEqual([
        { id: "toString", text: "first-toString" },
        { id: "constructor", text: "first-constructor" },
        { id: "__proto__", text: "first-proto" },
        { id: "0", text: "first-zero" },
      ]);
    } finally {
      stop();
    }
  });
});
