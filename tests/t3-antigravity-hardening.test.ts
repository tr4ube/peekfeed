import { afterEach, describe, expect, test } from "bun:test";
import { randomUUID } from "node:crypto";
import {
  appendFileSync,
  chmodSync,
  closeSync,
  fstatSync,
  lstatSync,
  mkdirSync,
  mkdtempSync,
  openSync,
  readFileSync,
  readSync,
  realpathSync,
  renameSync,
  rmSync,
  statSync,
  symlinkSync,
  truncateSync,
  writeFileSync,
  writeSync,
  type BigIntStats,
} from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { AntigravityTranscriptAdapter } from "../src/adapters/antigravity.ts";
import { findSessionByBindNonce } from "../src/adapters/bind.ts";
import { ClaudeCodeAdapter } from "../src/adapters/claude.ts";
import { CodexCliAdapter } from "../src/adapters/codex.ts";
import { DirectoryConsentStore } from "../src/adapters/consents.ts";
import { discoverSessions } from "../src/adapters/discover.ts";
import { GenericJsonlAdapter } from "../src/adapters/generic.ts";
import {
  computeByteFingerprint,
  computeHistoryObservedFingerprint,
  JsonlFileTailer,
  type PinnedFsOps,
  readPinnedFile,
  SourceLostError,
} from "../src/adapters/jsonl-tailer.ts";
import { runShare } from "../src/cli.ts";
import {
  HYDRATION_TRUNCATION_MARKER,
  MAX_EVICTED_SETTLED_REVISIONS,
  MAX_HYDRATION_REVISION_RETRIES,
  MAX_HYDRATION_TOTAL_BYTES,
  MAX_OBSERVED_DIFF_PATHS,
  MAX_REPLAY_WINDOW_REVISIONS,
  MAX_TEXT_CONTINUATION_PAGES,
  MAX_TRACKED_ITEMS_PER_THREAD,
  parseT3ThreadItems,
  reduceT3ThreadPage,
  T3IngestState,
  T3ReplayCapacityError,
  T3ThreadAdapter,
  TRUNCATED_TEXT_OMISSION_MARKER,
  unwrapT3ThreadRead,
  type T3ThreadFetcher,
  type T3ThreadItem,
} from "../src/adapters/t3-thread.ts";
import type { RawAgentEvent, StreamScope } from "../src/core/model.ts";
import { evaluateScope } from "../src/core/scope.ts";
import { SharedStreamSession } from "../src/core/stream.ts";
import { RedactionPipeline } from "../src/security/projection.ts";
import { PeekfeedSidecarServer } from "../src/server/http.ts";
import { PeekfeedLauncherServer, type ActiveShareSummary } from "../src/server/launcher.ts";

const POLL_MS = 10;
const fixtureDirs: string[] = [];

function createFixture(): string {
  const dir = mkdtempSync(join(import.meta.dir, ".t3-agy-hardening-"));
  fixtureDirs.push(dir);
  return dir;
}

afterEach(() => {
  for (const dir of fixtureDirs.splice(0)) {
    rmSync(dir, { recursive: true, force: true });
  }
});

function threadItem(position: number, overrides: Partial<T3ThreadItem> = {}): T3ThreadItem {
  return {
    itemId: `item-${position}`,
    position,
    type: "user_message",
    status: "completed",
    text: `Synthetic item ${position}`,
    updatedAt: new Date(1_700_000_000_000 + position * 1000).toISOString(),
    ...overrides,
  };
}

async function until(predicate: () => boolean, timeoutMs = 800): Promise<void> {
  const deadline = Date.now() + timeoutMs;
  while (!predicate()) {
    if (Date.now() > deadline) {
      throw new Error("Timed out waiting for expected condition");
    }
    await new Promise((resolve) => setTimeout(resolve, 10));
  }
}

describe("T3 thread adapter hardening", () => {
  test("Bug 1: hydrateTruncatedText ignores unrelated items on continuation ID mismatch", async () => {
    const fetcher: T3ThreadFetcher = async (req) => {
      if (req.itemId === "msg-target") {
        // Server omits msg-target and returns a completely different item at index 0.
        return {
          items: [
            threadItem(99, {
              itemId: "msg-unrelated",
              type: "assistant_message",
              text: "UNRELATED SECRET CONTENT",
              textTruncated: false,
              nextTextOffset: null,
            }),
          ],
          hasMore: false,
          nextPosition: null,
        };
      }
      if (req.itemId === "msg-second") {
        // Matching item is NOT at index 0; must pick exact match, not index 0.
        return {
          items: [
            threadItem(98, {
              itemId: "msg-decoy",
              type: "assistant_message",
              text: "DECOY",
            }),
            threadItem(2, {
              itemId: "msg-second",
              type: "assistant_message",
              text: " world",
              textTruncated: false,
              nextTextOffset: null,
            }),
          ],
          hasMore: false,
          nextPosition: null,
        };
      }
      if (req.itemId === "msg-null-chunk") {
        return {
          items: [
            threadItem(3, {
              itemId: "msg-null-chunk",
              type: "assistant_message",
              text: null,
              textTruncated: false,
              nextTextOffset: null,
            }),
          ],
          hasMore: false,
          nextPosition: null,
        };
      }
      return {
        items: [
          threadItem(1, {
            itemId: "msg-target",
            type: "assistant_message",
            text: "prefix-only",
            textTruncated: true,
            nextTextOffset: 11,
          }),
          threadItem(2, {
            itemId: "msg-second",
            type: "assistant_message",
            text: "hello",
            textTruncated: true,
            nextTextOffset: 5,
          }),
          threadItem(3, {
            itemId: "msg-null-chunk",
            type: "assistant_message",
            text: "keep-prefix",
            textTruncated: true,
            nextTextOffset: 11,
          }),
        ],
        hasMore: false,
        nextPosition: 3,
      };
    };

    const adapter = new T3ThreadAdapter({ threadId: "synthetic-hydration", fetcher });
    const [session] = await adapter.discoverSessions();
    const events = await adapter.readHistory(session!);

    // Incomplete hydrations (msg-target missing chunk, msg-null-chunk non-string text) are withheld
    // rather than emitting unverified raw truncated prefixes; only completed msg-second is emitted.
    expect(events).toHaveLength(1);
    expect(events[0]).toMatchObject({
      id: "msg-second",
      kind: "message",
      text: "hello world",
    });
  });

  test("Bug 1b: rejects conflicting top-level threadId on both ordinary and continuation pages without appending foreign text", async () => {
    // 1. Continuation page returning same itemId under a different top-level threadId (nested thread.threadId).
    const foreignNestedContFetcher: T3ThreadFetcher = async (req) => {
      if (req.itemId === "msg-1") {
        return {
          thread: { threadId: "other-top-level-thread" },
          items: [
            threadItem(1, {
              itemId: "msg-1",
              type: "assistant_message",
              text: " FOREIGN SECRET SUFFIX",
              textTruncated: false,
              nextTextOffset: null,
            }),
          ],
          hasMore: false,
          nextPosition: null,
        };
      }
      return {
        thread: { threadId: "shared-top-level-thread" },
        items: [
          threadItem(1, {
            itemId: "msg-1",
            type: "assistant_message",
            text: "Safe prefix",
            textTruncated: true,
            nextTextOffset: 11,
          }),
        ],
        hasMore: false,
        nextPosition: 1,
      };
    };

    const nestedContAdapter = new T3ThreadAdapter({
      threadId: "shared-top-level-thread",
      pollIntervalMs: POLL_MS,
      fetcher: foreignNestedContFetcher,
    });
    const [nestedSession] = await nestedContAdapter.discoverSessions();
    await expect(nestedContAdapter.readHistory(nestedSession!)).rejects.toThrow(
      /does not match the shared thread/i,
    );

    const nestedLive: RawAgentEvent[] = [];
    await expect(
      nestedContAdapter.watch(nestedSession!, (ev) => nestedLive.push(ev)),
    ).rejects.toThrow(/does not match the shared thread/i);
    expect(nestedLive).toEqual([]);

    // 2. Continuation page returning same itemId under a different top-level page.threadId.
    const foreignTopContFetcher: T3ThreadFetcher = async (req) => {
      if (req.itemId === "msg-1") {
        return {
          threadId: "foreign-top-level-2",
          items: [
            threadItem(1, {
              itemId: "msg-1",
              type: "assistant_message",
              text: " FOREIGN TOP LEVEL",
              textTruncated: false,
              nextTextOffset: null,
            }),
          ],
          hasMore: false,
          nextPosition: null,
        };
      }
      return {
        threadId: "shared-top-level-thread",
        items: [
          threadItem(1, {
            itemId: "msg-1",
            type: "assistant_message",
            text: "Safe prefix",
            textTruncated: true,
            nextTextOffset: 11,
          }),
        ],
        hasMore: false,
        nextPosition: 1,
      };
    };

    const topContAdapter = new T3ThreadAdapter({
      threadId: "shared-top-level-thread",
      fetcher: foreignTopContFetcher,
    });
    const [topSession] = await topContAdapter.discoverSessions();
    await expect(topContAdapter.readHistory(topSession!)).rejects.toThrow(
      /does not match the shared thread/i,
    );

    // 3. Ordinary page returning a different top-level threadId is rejected before parsing/committing.
    const foreignOrdinaryAdapter = new T3ThreadAdapter({
      threadId: "shared-top-level-thread",
      fetcher: async () => ({
        threadId: "different-ordinary-thread",
        items: [
          threadItem(1, {
            itemId: "msg-foreign",
            type: "assistant_message",
            text: "Should never be parsed",
          }),
        ],
        hasMore: false,
        nextPosition: 1,
      }),
    });
    const [ordinarySession] = await foreignOrdinaryAdapter.discoverSessions();
    await expect(foreignOrdinaryAdapter.readHistory(ordinarySession!)).rejects.toThrow(
      /does not match the shared thread/i,
    );

    // 4. reduceT3ThreadPage also rejects mismatched threadId and internally conflicting page/nested threadId.
    expect(() =>
      reduceT3ThreadPage(
        {
          thread: { threadId: "wrong-thread" },
          items: [threadItem(1)],
          hasMore: false,
          nextPosition: 1,
        },
        undefined,
        { threadId: "expected-thread" },
      ),
    ).toThrow(/does not match the shared thread/i);

    expect(() =>
      reduceT3ThreadPage(
        {
          threadId: "expected-thread",
          thread: { threadId: "conflicting-nested-thread" },
          items: [threadItem(1)],
          hasMore: false,
          nextPosition: 1,
        },
        undefined,
        { threadId: "expected-thread" },
      ),
    ).toThrow(/does not match the shared thread/i);
  });

  test("Bug 1c: incomplete hydration keeps item unresolved so cursor stays pinned and retries on next poll", async () => {
    let pagePolls = 0;
    let continuationCalls = 0;
    const seenAfterPositions: number[] = [];

    const fetcher: T3ThreadFetcher = async (req) => {
      if (req.itemId === "msg-trunc") {
        continuationCalls += 1;
        if (continuationCalls === 1) {
          // Poll 1: continuation transiently omits the requested item.
          return {
            threadId: "synthetic-retry-hydration",
            items: [],
            hasMore: false,
            nextPosition: null,
          };
        }
        // Poll 2: continuation returns the missing suffix.
        return {
          threadId: "synthetic-retry-hydration",
          items: [
            threadItem(1, {
              itemId: "msg-trunc",
              type: "assistant_message",
              status: "completed",
              text: " + recovered suffix",
              textTruncated: false,
              nextTextOffset: null,
            }),
          ],
          hasMore: false,
          nextPosition: null,
        };
      }

      pagePolls += 1;
      const after = req.afterPosition ?? -1;
      seenAfterPositions.push(after);
      const all: T3ThreadItem[] = [
        threadItem(1, {
          itemId: "msg-trunc",
          type: "assistant_message",
          status: "completed",
          text: "initial prefix",
          textTruncated: true,
          nextTextOffset: 14,
        }),
        threadItem(2, {
          itemId: "msg-after",
          type: "user_message",
          status: "completed",
          text: "Subsequent message",
        }),
      ];
      const delta = all.filter((item) => item.position > after);
      return {
        threadId: "synthetic-retry-hydration",
        items: delta,
        hasMore: false,
        nextPosition: delta.at(-1)?.position ?? null,
      };
    };

    const adapter = new T3ThreadAdapter({
      threadId: "synthetic-retry-hydration",
      pollIntervalMs: POLL_MS,
      fetcher,
    });
    const [session] = await adapter.discoverSessions();

    // Poll 1 (readHistory): continuation omitted msg-trunc, so it withholds raw partial text and pins cursor at 0.
    const history = await adapter.readHistory(session!);
    expect(history).toMatchObject([
      { id: "msg-after", kind: "message", text: "Subsequent message" },
    ]);

    // Poll 2 (watch): must re-fetch with afterPosition=0, hydrate full text, emit updated msg-trunc,
    // NOT duplicate msg-after, and then advance cursor to 2 on poll 3!
    const live: RawAgentEvent[] = [];
    const errors: Error[] = [];
    const stop = await adapter.watch(
      session!,
      (ev) => live.push(ev),
      (err) => errors.push(err),
    );
    try {
      await until(() => pagePolls >= 3 && live.length >= 1);
      await new Promise((resolve) => setTimeout(resolve, 35));
      expect(errors).toEqual([]);
      expect(seenAfterPositions.slice(0, 3)).toEqual([-1, 0, 2]);
      expect(live).toHaveLength(1);
      expect(live[0]).toMatchObject({
        id: "msg-trunc",
        kind: "message",
        text: "initial prefix + recovered suffix",
      });
    } finally {
      stop();
    }

    // Also verify hitting MAX_TEXT_CONTINUATION_PAGES preserves incomplete status and pins the cursor.
    let capPolls = 0;
    const capAfterPositions: number[] = [];
    const capFetcher: T3ThreadFetcher = async (req) => {
      if (req.itemId === "msg-huge") {
        const currentOffset = req.textOffset ?? 0;
        // On poll 1, stay truncated beyond MAX_TEXT_CONTINUATION_PAGES; on poll 2, finish immediately.
        if (capPolls === 1) {
          return {
            threadId: "synthetic-cap-hydration",
            items: [
              threadItem(5, {
                itemId: "msg-huge",
                type: "assistant_message",
                status: "completed",
                text: "x",
                textTruncated: true,
                nextTextOffset: currentOffset + 1,
              }),
            ],
            hasMore: false,
            nextPosition: null,
          };
        }
        return {
          threadId: "synthetic-cap-hydration",
          items: [
            threadItem(5, {
              itemId: "msg-huge",
              type: "assistant_message",
              status: "completed",
              text: "-complete",
              textTruncated: false,
              nextTextOffset: null,
            }),
          ],
          hasMore: false,
          nextPosition: null,
        };
      }
      capPolls += 1;
      const after = req.afterPosition ?? -1;
      capAfterPositions.push(after);
      const item = threadItem(5, {
        itemId: "msg-huge",
        type: "assistant_message",
        status: "completed",
        text: "start",
        textTruncated: true,
        nextTextOffset: 5,
      });
      const items = item.position > after ? [item] : [];
      return {
        threadId: "synthetic-cap-hydration",
        items,
        hasMore: false,
        nextPosition: items.at(-1)?.position ?? null,
      };
    };

    const capAdapter = new T3ThreadAdapter({
      threadId: "synthetic-cap-hydration",
      pollIntervalMs: POLL_MS,
      fetcher: capFetcher,
    });
    const [capSession] = await capAdapter.discoverSessions();
    const capHistory = await capAdapter.readHistory(capSession!);
    expect(capHistory).toEqual([]);
    const capLive: RawAgentEvent[] = [];
    const stopCap = await capAdapter.watch(capSession!, (ev) => capLive.push(ev));
    try {
      await until(() => capPolls >= 3 && capLive.length >= 1);
      expect(capAfterPositions.slice(0, 3)).toEqual([-1, 4, 5]);
      expect(capLive[0]).toMatchObject({
        id: "msg-huge",
        text: "start" + "x".repeat(MAX_TEXT_CONTINUATION_PAGES) + "-complete",
      });
    } finally {
      stopCap();
    }
  });

  test("Bug 2: readDelta retains baseline across empty and partial polls without duplicate re-emission", async () => {
    const itemA = threadItem(10, {
      itemId: "item-A",
      type: "assistant_message",
      status: "running",
      text: "Working...",
    });
    const itemB = threadItem(11, {
      itemId: "item-B",
      type: "user_message",
      status: "completed",
      text: "Follow-up message",
    });

    let pollCount = 0;
    const seenAfterPositions: number[] = [];
    const fetcher: T3ThreadFetcher = async (req) => {
      pollCount += 1;
      const after = req.afterPosition ?? -1;
      seenAfterPositions.push(after);
      if (pollCount === 1) {
        // Initial history read sees A (running, pos 10) and B (completed, pos 11) -> nextAfterPosition = 9
        return {
          items: [itemA, itemB].filter((i) => i.position > after),
          hasMore: false,
          nextPosition: 11,
        };
      }
      if (pollCount === 2) {
        // Transient empty page during watch: must NOT evict B from baseline!
        return { items: [], hasMore: false, nextPosition: null };
      }
      if (pollCount === 3) {
        // Partial poll omitting B temporarily: must STILL NOT evict B from baseline!
        return {
          items: [itemA].filter((i) => i.position > after),
          hasMore: false,
          nextPosition: 10,
        };
      }
      // Poll 4+: A finishes with new text; B reappears unchanged when after < 11.
      const items = [
        { ...itemA, status: "completed", text: "Done!" },
        itemB,
      ].filter((i) => i.position > after);
      return {
        items,
        hasMore: false,
        nextPosition: items.at(-1)?.position ?? null,
      };
    };

    const adapter = new T3ThreadAdapter({
      threadId: "synthetic-partial-poll",
      pollIntervalMs: POLL_MS,
      fetcher,
    });
    const [session] = await adapter.discoverSessions();

    const history = await adapter.readHistory(session!);
    expect(history.map((e) => e.id)).toEqual(["item-A", "item-B"]);

    const live: RawAgentEvent[] = [];
    const errors: Error[] = [];
    const stop = await adapter.watch(
      session!,
      (ev) => live.push(ev),
      (err) => errors.push(err),
    );
    try {
      await until(() => pollCount >= 5 && live.length >= 1);
      expect(errors).toEqual([]);
      expect(seenAfterPositions.slice(0, 5)).toEqual([-1, 9, 9, 9, 11]);
      expect(live).toHaveLength(1);
      expect(live[0]).toMatchObject({ id: "item-A", text: "Done!" });
    } finally {
      stop();
    }

    // Confirm reduceT3ThreadPage remains backwards compatible with cursors lacking `positions`.
    const reduced = reduceT3ThreadPage(
      { items: [itemA, itemB], hasMore: false, nextPosition: 11 },
      undefined,
      { threadId: "synthetic-compat" },
    );
    expect(reduced.nextCursor.afterPosition).toBe(9);
    expect(reduced.nextCursor.baseline.has("t:16:synthetic-compat:item-A")).toBe(true);
    expect(reduced.nextCursor.baseline.has("t:16:synthetic-compat:item-B")).toBe(true);
  });

  test("Bug 2b: readDelta carries unresolved mutable item positions when a partial poll omits the running item", async () => {
    const itemA = threadItem(10, {
      itemId: "item-A",
      type: "assistant_message",
      status: "running",
      text: "Still working...",
    });
    const itemB = threadItem(11, {
      itemId: "item-B",
      type: "user_message",
      status: "completed",
      text: "Completed follow-up",
    });

    let pollCount = 0;
    const seenAfterPositions: number[] = [];
    const fetcher: T3ThreadFetcher = async (req) => {
      pollCount += 1;
      const after = req.afterPosition ?? -1;
      seenAfterPositions.push(after);
      if (pollCount === 1) {
        // Initial history: A (running, pos 10) and B (completed, pos 11).
        return {
          items: [itemA, itemB].filter((i) => i.position > after),
          hasMore: false,
          nextPosition: 11,
        };
      }
      if (pollCount === 2) {
        // Reverse partial poll: omits running item A (pos 10), returns only completed item B (pos 11).
        return {
          items: [itemB].filter((i) => i.position > after),
          hasMore: false,
          nextPosition: 11,
        };
      }
      // Poll 3+: A finishes at pos 10; B remains at pos 11 unchanged.
      const items = [
        { ...itemA, status: "completed", text: "Final completion of A" },
        itemB,
      ].filter((i) => i.position > after);
      return {
        items,
        hasMore: false,
        nextPosition: items.at(-1)?.position ?? null,
      };
    };

    const adapter = new T3ThreadAdapter({
      threadId: "synthetic-reverse-omission",
      pollIntervalMs: POLL_MS,
      fetcher,
    });
    const [session] = await adapter.discoverSessions();

    const history = await adapter.readHistory(session!);
    expect(history.map((e) => e.id)).toEqual(["item-A", "item-B"]);

    const live: RawAgentEvent[] = [];
    const errors: Error[] = [];
    const stop = await adapter.watch(
      session!,
      (ev) => live.push(ev),
      (err) => errors.push(err),
    );
    try {
      await until(() => pollCount >= 4 && live.length >= 1);
      await new Promise((resolve) => setTimeout(resolve, 35));
      expect(errors).toEqual([]);
      // Poll 2 omitted A, yet poll 3 still requested afterPosition=9 so A's completion was fetched,
      // and poll 4 advanced to 11 once A reached terminal status.
      expect(seenAfterPositions.slice(0, 4)).toEqual([-1, 9, 9, 11]);
      expect(live).toHaveLength(1);
      expect(live[0]).toMatchObject({ id: "item-A", text: "Final completion of A" });
    } finally {
      stop();
    }

    // Confirm reduceT3ThreadPage also clamps afterPosition across partial pages omitting a running item.
    const r1 = reduceT3ThreadPage(
      { items: [itemA, itemB], hasMore: false, nextPosition: 11 },
      undefined,
      { threadId: "synthetic-reduce-omission" },
    );
    expect(r1.nextCursor.afterPosition).toBe(9);
    const r2 = reduceT3ThreadPage(
      { items: [itemB], hasMore: false, nextPosition: 11 },
      r1.nextCursor,
      { threadId: "synthetic-reduce-omission" },
    );
    expect(r2.nextCursor.afterPosition).toBe(9);
    expect(r2.updates).toEqual([]);
    const r3 = reduceT3ThreadPage(
      {
        items: [{ ...itemA, status: "completed", text: "Final completion of A" }, itemB],
        hasMore: false,
        nextPosition: 11,
      },
      r2.nextCursor,
      { threadId: "synthetic-reduce-omission" },
    );
    expect(r3.nextCursor.afterPosition).toBe(11);
    expect(r3.updates).toMatchObject([{ event: { id: "item-A", text: "Final completion of A" } }]);
  });

  test("Bug 2c: tracking cap preserves unresolvedFloor in reduceT3ThreadPage, readDelta, and T3IngestState", async () => {
    const totalRunning = MAX_TRACKED_ITEMS_PER_THREAD + 1;
    const runningItems: T3ThreadItem[] = Array.from({ length: totalRunning }, (_, idx) => {
      const pos = idx + 1;
      return threadItem(pos, {
        itemId: `run-${pos}`,
        type: "assistant_message",
        status: "running",
        text: `Working ${pos}`,
      });
    });

    // 1. reduceT3ThreadPage: cursor must NOT advance past earliest running item (pos 1)
    //    even across a partial page omitting item 1, nor past overflowed item 5001 once 1..5000 complete.
    const reduced1 = reduceT3ThreadPage(
      { items: runningItems, hasMore: false, nextPosition: totalRunning },
      undefined,
      { threadId: "synthetic-cap-reduce" },
    );
    expect(reduced1.nextCursor.afterPosition).toBe(0);
    expect(reduced1.nextCursor.mutablePositions?.size).toBe(MAX_TRACKED_ITEMS_PER_THREAD);
    expect(reduced1.nextCursor.unresolvedFloor).toBe(totalRunning);

    const reduced2 = reduceT3ThreadPage(
      { items: [], hasMore: false, nextPosition: null },
      reduced1.nextCursor,
      { threadId: "synthetic-cap-reduce" },
    );
    expect(reduced2.nextCursor.afterPosition).toBe(0);

    // Complete items 1..5000 while omitting overflowed item 5001: cursor must stop at 5000 (5001 - 1).
    const firstBatchCompleted = runningItems
      .slice(0, MAX_TRACKED_ITEMS_PER_THREAD)
      .map((item) => ({ ...item, status: "completed", text: `Done ${item.position}` }));
    const reduced3 = reduceT3ThreadPage(
      { items: firstBatchCompleted, hasMore: false, nextPosition: totalRunning },
      reduced2.nextCursor,
      { threadId: "synthetic-cap-reduce" },
    );
    expect(reduced3.nextCursor.mutablePositions).toBeUndefined();
    expect(reduced3.nextCursor.unresolvedFloor).toBe(totalRunning);
    expect(reduced3.nextCursor.afterPosition).toBe(totalRunning - 1);

    // Once overflowed item 5001 completes, unresolvedFloor clears and the cursor advances past 5001.
    const completedOverflow = {
      ...runningItems[totalRunning - 1]!,
      status: "completed",
      text: `Done ${totalRunning}`,
    };
    const reduced4 = reduceT3ThreadPage(
      { items: [completedOverflow], hasMore: false, nextPosition: totalRunning },
      reduced3.nextCursor,
      { threadId: "synthetic-cap-reduce" },
    );
    expect(reduced4.nextCursor.unresolvedFloor).toBeUndefined();
    expect(reduced4.nextCursor.afterPosition).toBe(totalRunning);

    const postRecoveryItem = threadItem(totalRunning + 1, {
      itemId: `run-${totalRunning + 1}`,
      type: "assistant_message",
      status: "completed",
      text: "Post-recovery item",
    });
    const reduced5 = reduceT3ThreadPage(
      { items: [postRecoveryItem], hasMore: false, nextPosition: totalRunning + 1 },
      reduced4.nextCursor,
      { threadId: "synthetic-cap-reduce" },
    );
    expect(reduced5.nextCursor.unresolvedFloor).toBeUndefined();
    expect(reduced5.nextCursor.afterPosition).toBe(totalRunning + 1);

    // Multi-item overflow (5001 and 5002): partial poll returning only 5001 does NOT clear unresolvedFloor;
    // observing the full overflow range [5001, 5002] clears it and advances to 5002.
    const extraOverflowItem = threadItem(totalRunning + 1, {
      itemId: `run-${totalRunning + 1}`,
      type: "assistant_message",
      status: "running",
      text: `Working ${totalRunning + 1}`,
    });
    const multi1 = reduceT3ThreadPage(
      { items: [...runningItems, extraOverflowItem], hasMore: false, nextPosition: totalRunning + 1 },
      undefined,
      { threadId: "synthetic-cap-multi" },
    );
    expect(multi1.nextCursor.unresolvedFloor).toBe(totalRunning);
    const multi2 = reduceT3ThreadPage(
      {
        items: [...firstBatchCompleted, completedOverflow],
        hasMore: false,
        nextPosition: totalRunning + 1,
      },
      multi1.nextCursor,
      { threadId: "synthetic-cap-multi" },
    );
    // 5001 completed while 5002 was omitted, so the remaining overflow narrows to [5002, 5002]
    // (afterPosition = 5001, still pinned before 5002).
    expect(multi2.nextCursor.unresolvedFloor).toBe(totalRunning + 1);
    expect(multi2.nextCursor.afterPosition).toBe(totalRunning);
    const multi3 = reduceT3ThreadPage(
      {
        items: [
          completedOverflow,
          { ...extraOverflowItem, status: "completed", text: `Done ${totalRunning + 1}` },
        ],
        hasMore: false,
        nextPosition: totalRunning + 1,
      },
      multi2.nextCursor,
      { threadId: "synthetic-cap-multi" },
    );
    expect(multi3.nextCursor.unresolvedFloor).toBeUndefined();
    expect(multi3.nextCursor.afterPosition).toBe(totalRunning + 1);

    // Out-of-order earlier running item arriving while mutablePositions is at cap also pins unresolvedFloor,
    // and cleanly recovers once it and the tracked items complete.
    const shiftedRunning: T3ThreadItem[] = Array.from({ length: MAX_TRACKED_ITEMS_PER_THREAD }, (_, idx) => {
      const pos = idx + 10;
      return threadItem(pos, {
        itemId: `shift-${pos}`,
        type: "assistant_message",
        status: "running",
        text: `Shift ${pos}`,
      });
    });
    const rShift1 = reduceT3ThreadPage(
      { items: shiftedRunning, hasMore: false, nextPosition: MAX_TRACKED_ITEMS_PER_THREAD + 9 },
      undefined,
      { threadId: "synthetic-cap-ooo" },
    );
    const rShift2 = reduceT3ThreadPage(
      {
        items: [
          threadItem(5, {
            itemId: "shift-5",
            type: "assistant_message",
            status: "running",
            text: "Earlier out-of-order running item",
          }),
        ],
        hasMore: false,
        nextPosition: MAX_TRACKED_ITEMS_PER_THREAD + 9,
      },
      rShift1.nextCursor,
      { threadId: "synthetic-cap-ooo" },
    );
    expect(rShift2.nextCursor.unresolvedFloor).toBe(5);
    expect(rShift2.nextCursor.afterPosition).toBe(4);
    const rShift3 = reduceT3ThreadPage(
      { items: [], hasMore: false, nextPosition: null },
      rShift2.nextCursor,
      { threadId: "synthetic-cap-ooo" },
    );
    expect(rShift3.nextCursor.afterPosition).toBe(4);
    const rShift4 = reduceT3ThreadPage(
      {
        items: [
          threadItem(5, {
            itemId: "shift-5",
            type: "assistant_message",
            status: "completed",
            text: "Earlier out-of-order completed",
          }),
        ],
        hasMore: false,
        nextPosition: MAX_TRACKED_ITEMS_PER_THREAD + 9,
      },
      rShift3.nextCursor,
      { threadId: "synthetic-cap-ooo" },
    );
    expect(rShift4.nextCursor.unresolvedFloor).toBeUndefined();
    expect(rShift4.nextCursor.afterPosition).toBe(9);
    const rShift5 = reduceT3ThreadPage(
      {
        items: shiftedRunning.map((item) => ({ ...item, status: "completed", text: `Done ${item.position}` })),
        hasMore: false,
        nextPosition: MAX_TRACKED_ITEMS_PER_THREAD + 9,
      },
      rShift4.nextCursor,
      { threadId: "synthetic-cap-ooo" },
    );
    expect(rShift5.nextCursor.unresolvedFloor).toBeUndefined();
    expect(rShift5.nextCursor.afterPosition).toBe(MAX_TRACKED_ITEMS_PER_THREAD + 9);

    // 2. T3ThreadAdapter.readDelta (readHistory -> watch): must keep afterPosition=0 on 5,001 running items,
    //    deliver item 1's completion, keep afterPosition=5000 while 5001 is omitted, and recover past 5001
    //    once 5001 completes so subsequent polls advance to 5001 and 5002.
    let pollCount = 0;
    const seenAfterPositions: number[] = [];
    const fetcher: T3ThreadFetcher = async (req) => {
      pollCount += 1;
      const after = req.afterPosition ?? -1;
      seenAfterPositions.push(after);
      if (pollCount === 1) {
        return {
          items: runningItems.filter((item) => item.position > after),
          hasMore: false,
          nextPosition: totalRunning,
        };
      }
      if (pollCount === 2) {
        // Complete item 1 while leaving 2..5000 running and omitting 5001.
        const completed1 = { ...runningItems[0]!, status: "completed", text: "Completed first item" };
        return {
          items: [completed1].filter((item) => item.position > after),
          hasMore: false,
          nextPosition: totalRunning,
        };
      }
      if (pollCount === 3) {
        // Complete items 2..5000 while still omitting overflowed item 5001.
        const restCompleted = runningItems
          .slice(1, MAX_TRACKED_ITEMS_PER_THREAD)
          .map((item) => ({ ...item, status: "completed", text: `Done ${item.position}` }));
        return {
          items: restCompleted.filter((item) => item.position > after),
          hasMore: false,
          nextPosition: totalRunning,
        };
      }
      if (pollCount === 4) {
        // Poll 4: item 5001 finally completes.
        const completedLast = {
          ...runningItems[totalRunning - 1]!,
          status: "completed",
          text: "Completed overflowed item",
        };
        return {
          items: [completedLast].filter((item) => item.position > after),
          hasMore: false,
          nextPosition: totalRunning,
        };
      }
      // Poll 5+: a new completed item arrives at 5002; afterPosition must advance to 5001 then 5002.
      const items = [postRecoveryItem].filter((item) => item.position > after);
      return {
        items,
        hasMore: false,
        nextPosition: items.at(-1)?.position ?? null,
      };
    };

    const adapter = new T3ThreadAdapter({
      threadId: "synthetic-cap-read-delta",
      pollIntervalMs: POLL_MS,
      fetcher,
    });
    const [session] = await adapter.discoverSessions();
    const history = await adapter.readHistory(session!);
    expect(history).toHaveLength(totalRunning);

    const live: RawAgentEvent[] = [];
    const errors: Error[] = [];
    const stop = await adapter.watch(
      session!,
      (ev) => live.push(ev),
      (err) => errors.push(err),
    );
    try {
      await until(() => pollCount >= 6 && live.some((ev) => ev.id === postRecoveryItem.itemId), 2000);
      expect(errors).toEqual([]);
      // Poll 1: -1 -> Poll 2: 0 -> Poll 3: 1 -> Poll 4: 5000 -> Poll 5: 5001 (recovered!) -> Poll 6: 5002
      expect(seenAfterPositions.slice(0, 6)).toEqual([
        -1,
        0,
        1,
        totalRunning - 1,
        totalRunning,
        totalRunning + 1,
      ]);
      expect(live.find((ev) => ev.id === "run-1")).toMatchObject({
        id: "run-1",
        text: "Completed first item",
      });
      expect(live.find((ev) => ev.id === `run-${totalRunning}`)).toMatchObject({
        id: `run-${totalRunning}`,
        text: "Completed overflowed item",
      });
      expect(live.find((ev) => ev.id === postRecoveryItem.itemId)).toMatchObject({
        id: postRecoveryItem.itemId,
        text: "Post-recovery item",
      });
    } finally {
      stop();
    }

    // 3. T3IngestState: nextAfterPosition stays pinned at 0 on 5,001 running, holds at 5000 when 5001 is omitted,
    //    and recovers to 5001 and 5002 once 5001 completes.
    const ingest = new T3IngestState();
    const ingestRes1 = ingest.ingestPage({
      thread: { threadId: "synthetic-cap-ingest" },
      items: runningItems,
      hasMore: false,
      nextPosition: totalRunning,
    });
    expect(ingestRes1.nextAfterPosition).toBe(0);

    const ingestRes2 = ingest.ingestPage({
      thread: { threadId: "synthetic-cap-ingest" },
      items: firstBatchCompleted,
      hasMore: false,
      nextPosition: totalRunning,
    });
    expect(ingestRes2.nextAfterPosition).toBe(totalRunning - 1);

    const ingestRes3 = ingest.ingestPage({
      thread: { threadId: "synthetic-cap-ingest" },
      items: [completedOverflow],
      hasMore: false,
      nextPosition: totalRunning,
    });
    expect(ingestRes3.nextAfterPosition).toBe(totalRunning);

    const ingestRes4 = ingest.ingestPage({
      thread: { threadId: "synthetic-cap-ingest" },
      items: [postRecoveryItem],
      hasMore: false,
      nextPosition: totalRunning + 1,
    });
    expect(ingestRes4.nextAfterPosition).toBe(totalRunning + 1);
  });

  test("Bug 3: T3IngestState namespaces subagent childId, parentEventId, and parentChildId in unpinned mode", () => {
    const ingest = new T3IngestState();
    const makeSubagentPage = (threadId: string, label: string) => ({
      thread: { threadId },
      items: [
        threadItem(1, {
          itemId: "sub-1",
          type: "subagent",
          subagentId: "node:1",
          runId: "run:shared",
          title: `${label} parent`,
          status: "running",
          text: `${label} working`,
        }),
        threadItem(2, {
          itemId: "sub-2",
          type: "subagent",
          subagentId: "node:2",
          runId: "run:shared",
          parentChildId: "node:1",
          title: `${label} nested`,
          status: "completed",
          text: `${label} nested done`,
        }),
      ],
      hasMore: false,
      nextPosition: 2,
    });

    const resA = ingest.ingestPage(makeSubagentPage("thread:A", "Alpha"));
    const resB = ingest.ingestPage(makeSubagentPage("thread:B", "Beta"));

    expect(resA.updates).toMatchObject([
      {
        id: "8:thread:A:sub-1",
        kind: "subagent_event",
        childId: "8:thread:A:node:1",
        parentEventId: "8:thread:A:run:shared",
      },
      {
        id: "8:thread:A:sub-2",
        kind: "subagent_event",
        childId: "8:thread:A:node:2",
        parentEventId: "8:thread:A:run:shared",
        parentChildId: "8:thread:A:node:1",
      },
    ]);
    expect(resB.updates).toMatchObject([
      {
        id: "8:thread:B:sub-1",
        kind: "subagent_event",
        childId: "8:thread:B:node:1",
        parentEventId: "8:thread:B:run:shared",
      },
      {
        id: "8:thread:B:sub-2",
        kind: "subagent_event",
        childId: "8:thread:B:node:2",
        parentEventId: "8:thread:B:run:shared",
        parentChildId: "8:thread:B:node:1",
      },
    ]);
    // Ensure parent without parentChildId does not get a fabricated parentChildId.
    expect(resA.updates[0]).not.toHaveProperty("parentChildId");

    // Verify SharedStreamSession / SubagentTracker keeps both threads' trees distinct.
    const stream = new SharedStreamSession({
      publisher: { kind: "custom", sessionId: "multi-thread-test" },
      scope: { kind: "session", cutoff: { mode: "all" } },
    });
    for (const ev of [...resA.updates, ...resB.updates]) {
      stream.ingest(ev);
    }
    const tracks = stream.getHostPreviewStatus().subagents;
    expect(tracks).toHaveLength(2);
    expect(tracks.map((t) => t.childId).sort()).toEqual([
      "8:thread:A:node:1",
      "8:thread:B:node:1",
    ]);
    const trackA = tracks.find((t) => t.childId === "8:thread:A:node:1");
    const trackB = tracks.find((t) => t.childId === "8:thread:B:node:1");
    expect(trackA?.children.map((c) => c.childId)).toEqual(["8:thread:A:node:2"]);
    expect(trackB?.children.map((c) => c.childId)).toEqual(["8:thread:B:node:2"]);

    // Regression: (thread "a", child "b::c") vs (thread "a::b", child "c") must NOT collide!
    const collisionIngest = new T3IngestState();
    const resLeft = collisionIngest.ingestPage({
      thread: { threadId: "a" },
      items: [
        threadItem(1, {
          itemId: "b::c",
          type: "subagent",
          subagentId: "b::c",
          runId: "r::1",
          title: "Left subagent",
          status: "running",
          text: "Left working",
        }),
        threadItem(2, {
          itemId: "msg::x",
          type: "assistant_message",
          text: "Left message",
        }),
      ],
      hasMore: false,
      nextPosition: 2,
    });
    const resRight = collisionIngest.ingestPage({
      thread: { threadId: "a::b" },
      items: [
        threadItem(1, {
          itemId: "c",
          type: "subagent",
          subagentId: "c",
          runId: "r::1",
          title: "Right subagent",
          status: "completed",
          text: "Right done",
        }),
        threadItem(2, {
          itemId: "x",
          type: "assistant_message",
          text: "Right message",
        }),
      ],
      hasMore: false,
      nextPosition: 2,
    });

    expect(resLeft.updates[0]).toMatchObject({
      id: "1:a:b::c",
      kind: "subagent_event",
      childId: "1:a:b::c",
      parentEventId: "1:a:r::1",
    });
    expect(resRight.updates[0]).toMatchObject({
      id: "4:a::b:c",
      kind: "subagent_event",
      childId: "4:a::b:c",
      parentEventId: "4:a::b:r::1",
    });
    expect(resLeft.updates[0]!.id).not.toBe(resRight.updates[0]!.id);
    expect(resLeft.updates[1]!.id).not.toBe(resRight.updates[1]!.id);

    const collisionStream = new SharedStreamSession({
      publisher: { kind: "custom", sessionId: "collision-check" },
      scope: { kind: "session", cutoff: { mode: "all" } },
    });
    for (const ev of [...resLeft.updates, ...resRight.updates]) {
      collisionStream.ingest(ev);
    }
    const collisionTracks = collisionStream.getHostPreviewStatus().subagents;
    expect(collisionTracks).toHaveLength(2);
    expect(collisionTracks.find((t) => t.childId === "1:a:b::c")).toMatchObject({
      title: "Left subagent",
      status: "running",
    });
    expect(collisionTracks.find((t) => t.childId === "4:a::b:c")).toMatchObject({
      title: "Right subagent",
      status: "done",
    });

    // In pinned single-thread mode, IDs remain un-namespaced.
    const pinnedIngest = new T3IngestState();
    const pinned = pinnedIngest.ingestPage(makeSubagentPage("thread:pinned", "Pinned"), {
      threadId: "thread:pinned",
    });
    expect(pinned.updates).toMatchObject([
      { id: "sub-1", childId: "node:1", parentEventId: "run:shared" },
      { id: "sub-2", childId: "node:2", parentEventId: "run:shared", parentChildId: "node:1" },
    ]);
  });

  test("Bug 4: parseItem drops file_change when any multi-file diff header touches a blocked path", () => {
    const blockedPatches = [
      // Later +++ b/.env header after benign first file
      [
        "src/app.ts",
        "--- a/src/app.ts",
        "+++ b/src/app.ts",
        "@@ -1 +1 @@",
        "-const a = 1;",
        "+const a = 2;",
        "--- /dev/null",
        "+++ b/.env",
        "@@ -0,0 +1 @@",
        "+SYNTHETIC_SECRET=dummy",
      ].join("\n"),
      // Later --- a/.ssh/id_rsa header
      [
        "src/app.ts",
        "--- a/.ssh/id_rsa\t2026-01-01 00:00:00 +0000",
        "+++ /dev/null",
        "@@ -1 +0,0 @@",
        "-synthetic-key-material",
      ].join("\n"),
      // Later diff --git a/.env.local b/.env.local header
      [
        "src/app.ts",
        "diff --git a/src/app.ts b/src/app.ts",
        "--- a/src/app.ts",
        "+++ b/src/app.ts",
        "diff --git a/.env.local b/.env.local",
        "@@ -1 +1 @@",
        "+TOKEN=dummy",
      ].join("\n"),
      // Quoted / octal-escaped blocked path in diff --git
      [
        "src/app.ts",
        'diff --git "a/dir with spaces/\\056env" "b/dir with spaces/\\056env"',
        "@@ -1 +1 @@",
        "+SECRET=dummy",
      ].join("\n"),
      // Rename to blocked path without --- / +++ lines
      [
        "src/app.ts",
        "rename from src/template.txt",
        "rename to secrets.json",
      ].join("\n"),
    ];

    for (const [idx, patch] of blockedPatches.entries()) {
      const events = parseT3ThreadItems([
        threadItem(idx, {
          type: "file_change",
          title: "Changed files",
          text: patch,
        }),
      ]);
      expect(events).toEqual([]);
    }

    // Benign multi-file diff with /dev/null must still be emitted.
    const benignPatch = [
      "src/app.ts",
      "diff --git a/src/app.ts b/src/app.ts",
      "--- a/src/app.ts",
      "+++ b/src/app.ts",
      "@@ -1 +1 @@",
      "-old",
      "+new",
      "diff --git a/src/new-helper.ts b/src/new-helper.ts",
      "--- /dev/null",
      "+++ b/src/new-helper.ts",
      "@@ -0,0 +1 @@",
      "+export const helper = true;",
    ].join("\n");

    const benignEvents = parseT3ThreadItems([
      threadItem(99, {
        type: "file_change",
        title: "Changed files",
        text: benignPatch,
      }),
    ]);
    expect(benignEvents).toHaveLength(1);
    expect(benignEvents[0]).toMatchObject({
      kind: "file_change",
      filePath: "src/app.ts",
      // Scoped to the src/app.ts section (modified), not the sibling src/new-helper.ts creation section.
      changeType: "modify",
    });
  });

  test("Bug 4b: parseItem fails closed on overly long or highly ambiguous diff --git headers", () => {
    // 1. Overly long diff --git header (exceeds max header length bound) with benign-looking paths.
    const longSegment = "a".repeat(2500);
    const overlyLongPatch = [
      "src/app.ts",
      `diff --git a/${longSegment}/file.ts b/${longSegment}/file.ts`,
      "--- a/src/app.ts",
      "+++ b/src/app.ts",
      "@@ -1 +1 @@",
      "-old",
      "+new",
    ].join("\n");

    // 2. Short but highly ambiguous diff --git header with many " b/" separators.
    const highlyAmbiguousPatch = [
      "src/app.ts",
      `diff --git a/x${" b/x".repeat(25)}`,
      "--- a/src/app.ts",
      "+++ b/src/app.ts",
      "@@ -1 +1 @@",
      "-old",
      "+new",
    ].join("\n");

    // 3. Quoted header with excessive token count.
    const manyTokensPatch = [
      "src/app.ts",
      `diff --git "a/ok.ts"${" tok".repeat(40)}`,
      "@@ -1 +1 @@",
      "+new",
    ].join("\n");

    for (const [idx, patch] of [overlyLongPatch, highlyAmbiguousPatch, manyTokensPatch].entries()) {
      const events = parseT3ThreadItems([
        threadItem(200 + idx, {
          type: "file_change",
          title: "Changed files",
          text: patch,
        }),
      ]);
      expect(events).toEqual([]);
    }
  });

  test("Bug 4c: unified-diff hunk body lines resembling --- / +++ headers do not suppress benign edits, while subsequent blocked headers still drop", () => {
    // (a) Benign document edit whose hunk body deletes "-- .env" (renders as "--- .env")
    //     and adds "++ .env" (renders as "+++ .env") must NOT be suppressed.
    const benignWithHeaderLikeContent = [
      "docs/guide.md",
      "diff --git a/docs/guide.md b/docs/guide.md",
      "--- a/docs/guide.md",
      "+++ b/docs/guide.md",
      "@@ -1,3 +1,3 @@",
      " # Configuration notes",
      "--- .env",
      "+++ .env",
      " End of section",
    ].join("\n");

    const allowed = parseT3ThreadItems([
      threadItem(301, {
        type: "file_change",
        title: "Docs update",
        text: benignWithHeaderLikeContent,
      }),
    ]);
    expect(allowed).toHaveLength(1);
    expect(allowed[0]).toMatchObject({
      kind: "file_change",
      filePath: "docs/guide.md",
      changeType: "modify",
    });

    // (a2) Legitimate .sql diff deleting a SQL comment "-- .env" (producing "--- .env" inside a hunk)
    //      must NOT be misclassified as touching ".env".
    const benignSqlPatch = [
      "db/migrations/001_init.sql",
      "diff --git a/db/migrations/001_init.sql b/db/migrations/001_init.sql",
      "--- a/db/migrations/001_init.sql",
      "+++ b/db/migrations/001_init.sql",
      "@@ -1,3 +1,2 @@",
      " SELECT 1;",
      "--- .env",
      " SELECT 2;",
    ].join("\n");

    const allowedSql = parseT3ThreadItems([
      threadItem(302, {
        type: "file_change",
        title: "SQL migration cleanup",
        text: benignSqlPatch,
      }),
    ]);
    expect(allowedSql).toHaveLength(1);
    expect(allowedSql[0]).toMatchObject({
      kind: "file_change",
      filePath: "db/migrations/001_init.sql",
      changeType: "modify",
    });

    // (b1) Genuine blocked --- / +++ file header AFTER a benign hunk (even one with header-like lines) IS blocked.
    const blockedAfterHunkUnified = [
      "docs/guide.md",
      "diff --git a/docs/guide.md b/docs/guide.md",
      "--- a/docs/guide.md",
      "+++ b/docs/guide.md",
      "@@ -1,2 +1,2 @@",
      "--- .env",
      "+++ .env",
      " End",
      "--- a/.env",
      "+++ b/.env",
      "@@ -1 +1 @@",
      "-OLD=1",
      "+NEW=2",
    ].join("\n");

    // (b2) Genuine blocked diff --git header after a hunk IS blocked (including after an early-terminated hunk).
    const blockedAfterHunkDiffGit = [
      "docs/guide.md",
      "diff --git a/docs/guide.md b/docs/guide.md",
      "--- a/docs/guide.md",
      "+++ b/docs/guide.md",
      "@@ -1,50 +1,50 @@",
      "+++ .env",
      "diff --git a/.env b/.env",
      "--- a/.env",
      "+++ b/.env",
      "@@ -1 +1 @@",
      "+SYNTHETIC_SECRET=dummy",
    ].join("\n");

    for (const [idx, patch] of [blockedAfterHunkUnified, blockedAfterHunkDiffGit].entries()) {
      const events = parseT3ThreadItems([
        threadItem(310 + idx, {
          type: "file_change",
          title: "Changed files",
          text: patch,
        }),
      ]);
      expect(events).toEqual([]);
    }
  });

  test("Bug 4d: multi-file diffs preserve secondary paths in context.extraPaths for custom deny rules and fail closed on overflow", () => {
    const customPipeline = new RedactionPipeline({
      blocklist: { extraDenyPatterns: ["private/**"] },
    });

    // 1. Multi-file patch whose primary file is public (src/public.ts) and secondary file is private/secret.ts.
    const multiFileSecretPatch = [
      "src/public.ts",
      "diff --git a/src/public.ts b/src/public.ts",
      "--- a/src/public.ts",
      "+++ b/src/public.ts",
      "@@ -1 +1 @@",
      "-export const a = 1;",
      "+export const a = 2;",
      "diff --git a/private/secret.ts b/private/secret.ts",
      "--- a/private/secret.ts",
      "+++ b/private/secret.ts",
      "@@ -1 +1 @@",
      "-export const secret = 'old';",
      "+export const secret = 'new';",
    ].join("\n");

    const parsed = parseT3ThreadItems([
      threadItem(401, {
        type: "file_change",
        title: "Updated public and private files",
        text: multiFileSecretPatch,
      }),
    ]);
    expect(parsed).toHaveLength(1);
    expect(parsed[0]).toMatchObject({
      kind: "file_change",
      filePath: "src/public.ts",
    });
    expect(parsed[0]!.context?.extraPaths).toEqual(
      expect.arrayContaining(["private/secret.ts", "a/private/secret.ts", "b/private/secret.ts"]),
    );
    expect(customPipeline.project(parsed[0]!, 1)).toEqual({
      status: "dropped",
      reason: "blocked_path",
    });

    // Also verify threadId is preserved alongside extraPaths when reduced through reduceT3ThreadPage.
    const reduced = reduceT3ThreadPage(
      {
        items: [
          threadItem(402, {
            type: "file_change",
            title: "Updated public and private files",
            text: multiFileSecretPatch,
          }),
        ],
        hasMore: false,
        nextPosition: 402,
      },
      undefined,
      { threadId: "thread-custom-deny" },
    );
    expect(reduced.updates).toHaveLength(1);
    expect(reduced.updates[0]!.event.context?.threadId).toBe("thread-custom-deny");
    expect(reduced.updates[0]!.event.context?.extraPaths).toEqual(
      expect.arrayContaining(["private/secret.ts", "a/private/secret.ts", "b/private/secret.ts"]),
    );
    expect(customPipeline.project(reduced.updates[0]!.event, 2)).toEqual({
      status: "dropped",
      reason: "blocked_path",
    });

    // Quoted / rename secondary paths targeting private/** are also captured in extraPaths and blocked.
    const renameToPrivatePatch = [
      "src/public.ts",
      'diff --git "a/src/public.ts" "b/private/\\163ecret.ts"',
      "rename from src/public.ts",
      "rename to private/secret.ts",
    ].join("\n");
    const renameParsed = parseT3ThreadItems([
      threadItem(403, {
        type: "file_change",
        title: "Rename to private",
        text: renameToPrivatePatch,
      }),
    ]);
    expect(renameParsed).toHaveLength(1);
    expect(renameParsed[0]!.context?.extraPaths).toContain("private/secret.ts");
    expect(customPipeline.project(renameParsed[0]!, 3)).toEqual({
      status: "dropped",
      reason: "blocked_path",
    });

    // --no-prefix multi-file diff touching real a/ and b/ directories must retain the raw a/ and b/
    // candidate paths alongside prefix-stripped paths so custom deny rules like `a/private/**` match.
    const noPrefixPipelineA = new RedactionPipeline({
      blocklist: { extraDenyPatterns: ["a/private/**"] },
    });
    const noPrefixPatchA = [
      "src/public.ts",
      "diff --git src/public.ts src/public.ts",
      "--- src/public.ts",
      "+++ src/public.ts",
      "@@ -1 +1 @@",
      "-export const a = 1;",
      "+export const a = 2;",
      "diff --git a/private/secret.ts a/private/secret.ts",
      "--- a/private/secret.ts",
      "+++ a/private/secret.ts",
      "@@ -1 +1 @@",
      "-export const secret = 'old';",
      "+export const secret = 'new';",
    ].join("\n");
    const noPrefixParsedA = parseT3ThreadItems([
      threadItem(406, {
        type: "file_change",
        title: "No-prefix diff touching a/private",
        text: noPrefixPatchA,
      }),
    ]);
    expect(noPrefixParsedA).toHaveLength(1);
    expect(noPrefixParsedA[0]!.context?.extraPaths).toEqual(
      expect.arrayContaining(["a/private/secret.ts", "private/secret.ts"]),
    );
    expect(noPrefixPipelineA.project(noPrefixParsedA[0]!, 6)).toEqual({
      status: "dropped",
      reason: "blocked_path",
    });

    const noPrefixPipelineB = new RedactionPipeline({
      blocklist: { extraDenyPatterns: ["b/private/**"] },
    });
    const noPrefixPatchB = [
      "src/public.ts",
      "rename from src/public.ts",
      "rename to b/private/secret.ts",
    ].join("\n");
    const noPrefixParsedB = parseT3ThreadItems([
      threadItem(407, {
        type: "file_change",
        title: "No-prefix rename touching b/private",
        text: noPrefixPatchB,
      }),
    ]);
    expect(noPrefixParsedB).toHaveLength(1);
    expect(noPrefixParsedB[0]!.context?.extraPaths).toEqual(
      expect.arrayContaining(["b/private/secret.ts", "private/secret.ts"]),
    );
    expect(noPrefixPipelineB.project(noPrefixParsedB[0]!, 7)).toEqual({
      status: "dropped",
      reason: "blocked_path",
    });

    // Benign multi-file diff outside private/** is still emitted by customPipeline.
    const benignMultiPatch = [
      "src/public.ts",
      "diff --git a/src/public.ts b/src/public.ts",
      "--- a/src/public.ts",
      "+++ b/src/public.ts",
      "@@ -1 +1 @@",
      "-a",
      "+b",
      "diff --git a/src/helper.ts b/src/helper.ts",
      "--- a/src/helper.ts",
      "+++ b/src/helper.ts",
      "@@ -1 +1 @@",
      "-c",
      "+d",
    ].join("\n");
    const benignParsed = parseT3ThreadItems([
      threadItem(404, {
        type: "file_change",
        title: "Benign multi-file change",
        text: benignMultiPatch,
      }),
    ]);
    expect(benignParsed).toHaveLength(1);
    expect(benignParsed[0]!.context?.extraPaths).toContain("src/helper.ts");
    expect(benignParsed[0]!.context?.observedPathsOverflowed).toBeUndefined();
    expect(customPipeline.project(benignParsed[0]!, 4).status).toBe("emitted");

    // 2. Overflow: a multi-file diff with > MAX_OBSERVED_DIFF_PATHS distinct paths sets
    //    observedPathsOverflowed = true and fails closed in RedactionPipeline (even with default rules).
    const overflowSections: string[] = ["src/file-0.ts"];
    for (let i = 0; i <= MAX_OBSERVED_DIFF_PATHS; i += 1) {
      overflowSections.push(
        `diff --git a/src/file-${i}.ts b/src/file-${i}.ts`,
        `--- a/src/file-${i}.ts`,
        `+++ b/src/file-${i}.ts`,
        "@@ -1 +1 @@",
        `-old_${i}`,
        `+new_${i}`,
      );
    }
    const overflowParsed = parseT3ThreadItems([
      threadItem(405, {
        type: "file_change",
        title: "Huge multi-file change",
        text: overflowSections.join("\n"),
      }),
    ]);
    expect(overflowParsed).toHaveLength(1);
    expect(overflowParsed[0]!.context?.observedPathsOverflowed).toBe(true);
    expect((overflowParsed[0]!.context?.extraPaths ?? []).length).toBeLessThanOrEqual(
      MAX_OBSERVED_DIFF_PATHS,
    );
    const defaultPipeline = new RedactionPipeline();
    expect(defaultPipeline.project(overflowParsed[0]!, 5)).toEqual({
      status: "dropped",
      reason: "blocked_path",
    });
  });

  test("Bug 1d: 33-page stable truncated message resumes hydration across polls and completes without restarting", async () => {
    const totalPages = MAX_TEXT_CONTINUATION_PAGES + 1; // 33 continuation pages
    const baseText = "BASE|";
    const chunks = Array.from({ length: totalPages }, (_, idx) => `[p${idx + 1}]`);
    const offsets: number[] = [baseText.length];
    for (const chunk of chunks) {
      offsets.push(offsets.at(-1)! + chunk.length);
    }

    const requestedOffsets: number[] = [];
    const seenAfterPositions: number[] = [];
    let pagePolls = 0;

    const fetcher: T3ThreadFetcher = async (req) => {
      if (req.itemId === "msg-33-pages") {
        const offset = req.textOffset ?? -1;
        requestedOffsets.push(offset);
        const pageIdx = offsets.indexOf(offset);
        if (pageIdx < 0 || pageIdx >= totalPages) {
          throw new Error(`Unexpected textOffset ${offset}`);
        }
        const isLast = pageIdx === totalPages - 1;
        return {
          threadId: "synthetic-33-page-hydration",
          items: [
            threadItem(1, {
              itemId: "msg-33-pages",
              type: "assistant_message",
              status: "completed",
              text: chunks[pageIdx]!,
              textTruncated: !isLast,
              nextTextOffset: isLast ? null : offsets[pageIdx + 1]!,
            }),
          ],
          hasMore: false,
          nextPosition: null,
        };
      }

      pagePolls += 1;
      const after = req.afterPosition ?? -1;
      seenAfterPositions.push(after);
      const item = threadItem(1, {
        itemId: "msg-33-pages",
        type: "assistant_message",
        status: "completed",
        text: baseText,
        textTruncated: true,
        nextTextOffset: offsets[0]!,
      });
      const items = item.position > after ? [item] : [];
      return {
        threadId: "synthetic-33-page-hydration",
        items,
        hasMore: false,
        nextPosition: items.at(-1)?.position ?? null,
      };
    };

    const adapter = new T3ThreadAdapter({
      threadId: "synthetic-33-page-hydration",
      pollIntervalMs: POLL_MS,
      fetcher,
    });
    const [session] = await adapter.discoverSessions();

    // Poll 1: fetches pages 1..32, keeps incomplete progress private (withholds emission), and keeps cursor pinned at 0.
    const history = await adapter.readHistory(session!);
    expect(history).toEqual([]);
    expect(requestedOffsets).toEqual(offsets.slice(0, MAX_TEXT_CONTINUATION_PAGES));

    // Poll 2 (watch): resumes directly at page 33's offset, completes full text, emits it, and advances cursor to 1.
    const live: RawAgentEvent[] = [];
    const errors: Error[] = [];
    const stop = await adapter.watch(
      session!,
      (ev) => live.push(ev),
      (err) => errors.push(err),
    );
    try {
      await until(() => pagePolls >= 3 && live.length >= 1);
      await new Promise((resolve) => setTimeout(resolve, 35));
      expect(errors).toEqual([]);
      expect(seenAfterPositions.slice(0, 3)).toEqual([-1, 0, 1]);
      // Total continuation calls: exactly 32 on poll 1 + 1 on poll 2 = 33 (no restart from page 1!).
      expect(requestedOffsets).toEqual(offsets.slice(0, totalPages));
      expect(live).toHaveLength(1);
      expect(live[0]).toMatchObject({
        id: "msg-33-pages",
        kind: "message",
        text: baseText + chunks.join(""),
      });
    } finally {
      stop();
    }
  });

  test("Bug 1e: truncated non-message items do not pin the pull cursor indefinitely", async () => {
    let pagePolls = 0;
    let continuationCalls = 0;
    const seenAfterPositions: number[] = [];

    const items: T3ThreadItem[] = [
      threadItem(1, {
        itemId: "cmd-trunc",
        type: "command_execution",
        status: "completed",
        title: "Run large command",
        text: "$ echo large\npartial stdout...",
        textTruncated: true,
        nextTextOffset: 30,
      }),
      threadItem(2, {
        itemId: "tool-trunc",
        type: "dynamic_tool",
        status: "completed",
        toolName: "read_file",
        summary: "Read large file",
        textTruncated: true,
        nextTextOffset: 40,
      }),
      threadItem(3, {
        itemId: "msg-no-offset",
        type: "assistant_message",
        status: "completed",
        text: "Truncated without offset",
        textTruncated: true,
        nextTextOffset: null,
      }),
      threadItem(4, {
        itemId: "msg-done",
        type: "user_message",
        status: "completed",
        text: "Next message",
      }),
    ];

    // 1. reduceT3ThreadPage and T3IngestState do not treat completed command_execution with textTruncated as mutable.
    const reduced = reduceT3ThreadPage(
      { items: [items[0]!, items[1]!, items[3]!], hasMore: false, nextPosition: 4 },
      undefined,
      { threadId: "synthetic-non-msg-trunc" },
    );
    expect(reduced.nextCursor.afterPosition).toBe(4);
    expect(reduced.nextCursor.mutablePositions).toBeUndefined();

    const ingest = new T3IngestState();
    const ingested = ingest.ingestPage({
      thread: { threadId: "synthetic-non-msg-trunc" },
      items: [items[0]!, items[1]!, items[3]!],
      hasMore: false,
      nextPosition: 4,
    });
    expect(ingested.nextAfterPosition).toBe(4);

    // 2. T3ThreadAdapter.readDelta advances past all non-hydratable truncated items without making continuation calls.
    const fetcher: T3ThreadFetcher = async (req) => {
      if (req.itemId) {
        continuationCalls += 1;
        return { threadId: "synthetic-non-msg-trunc", items: [], hasMore: false, nextPosition: null };
      }
      pagePolls += 1;
      const after = req.afterPosition ?? -1;
      seenAfterPositions.push(after);
      const delta = items.filter((item) => item.position > after);
      return {
        threadId: "synthetic-non-msg-trunc",
        items: delta,
        hasMore: false,
        nextPosition: delta.at(-1)?.position ?? null,
      };
    };

    const adapter = new T3ThreadAdapter({
      threadId: "synthetic-non-msg-trunc",
      pollIntervalMs: POLL_MS,
      fetcher,
    });
    const [session] = await adapter.discoverSessions();
    const history = await adapter.readHistory(session!);
    expect(history.map((e) => e.id)).toEqual(["cmd-trunc", "tool-trunc", "msg-no-offset", "msg-done"]);
    expect(continuationCalls).toBe(0);

    const live: RawAgentEvent[] = [];
    const errors: Error[] = [];
    const stop = await adapter.watch(
      session!,
      (ev) => live.push(ev),
      (err) => errors.push(err),
    );
    try {
      await until(() => pagePolls >= 2);
      await new Promise((resolve) => setTimeout(resolve, 30));
      expect(errors).toEqual([]);
      expect(continuationCalls).toBe(0);
      expect(seenAfterPositions.slice(0, 2)).toEqual([-1, 4]);
      expect(live).toEqual([]);
    } finally {
      stop();
    }
  });

  test("Bug 1f: hydrateTruncatedText rejects continuation chunks with conflicting sourceThreadId within the same enclosing thread", async () => {
    // 1. Original item has sourceThreadId "sub-A"; continuation returns same itemId from "sub-B".
    const conflictingSubFetcher: T3ThreadFetcher = async (req) => {
      if (req.itemId === "shared-item-id") {
        return {
          threadId: "parent-thread",
          items: [
            threadItem(2, {
              itemId: "shared-item-id",
              type: "assistant_message",
              status: "completed",
              sourceThreadId: "sub-B",
              text: " FOREIGN SUB-B SECRET",
              textTruncated: false,
              nextTextOffset: null,
            }),
          ],
          hasMore: false,
          nextPosition: null,
        };
      }
      return {
        threadId: "parent-thread",
        items: [
          threadItem(1, {
            itemId: "shared-item-id",
            type: "assistant_message",
            status: "completed",
            sourceThreadId: "sub-A",
            text: "Safe prefix A",
            textTruncated: true,
            nextTextOffset: 13,
          }),
        ],
        hasMore: false,
        nextPosition: 1,
      };
    };

    const conflictAdapter = new T3ThreadAdapter({
      threadId: "parent-thread",
      pollIntervalMs: POLL_MS,
      fetcher: conflictingSubFetcher,
    });
    const [conflictSession] = await conflictAdapter.discoverSessions();
    await expect(conflictAdapter.readHistory(conflictSession!)).rejects.toThrow(
      /sourceThreadId does not match/i,
    );
    const conflictLive: RawAgentEvent[] = [];
    await expect(
      conflictAdapter.watch(conflictSession!, (ev) => conflictLive.push(ev)),
    ).rejects.toThrow(/sourceThreadId does not match/i);
    expect(conflictLive).toEqual([]);

    // 2. Original item has no sourceThreadId; continuation claims a foreign sourceThreadId "sub-B".
    const foreignClaimAdapter = new T3ThreadAdapter({
      threadId: "parent-thread",
      fetcher: async (req) => {
        if (req.itemId === "shared-item-id") {
          return {
            threadId: "parent-thread",
            items: [
              threadItem(1, {
                itemId: "shared-item-id",
                type: "assistant_message",
                status: "completed",
                sourceThreadId: "sub-B",
                text: " FOREIGN CLAIM",
                textTruncated: false,
                nextTextOffset: null,
              }),
            ],
            hasMore: false,
            nextPosition: null,
          };
        }
        return {
          threadId: "parent-thread",
          items: [
            threadItem(1, {
              itemId: "shared-item-id",
              type: "assistant_message",
              status: "completed",
              text: "Parent prefix",
              textTruncated: true,
              nextTextOffset: 13,
            }),
          ],
          hasMore: false,
          nextPosition: 1,
        };
      },
    });
    const [foreignSession] = await foreignClaimAdapter.discoverSessions();
    await expect(foreignClaimAdapter.readHistory(foreignSession!)).rejects.toThrow(
      /sourceThreadId does not match/i,
    );

    // 3. When continuation returns both sub-B and sub-A for the same itemId, selects matching sub-A only.
    const matchingSelectAdapter = new T3ThreadAdapter({
      threadId: "parent-thread",
      fetcher: async (req) => {
        if (req.itemId === "shared-item-id") {
          return {
            threadId: "parent-thread",
            items: [
              threadItem(2, {
                itemId: "shared-item-id",
                type: "assistant_message",
                status: "completed",
                sourceThreadId: "sub-B",
                text: " WRONG SUB-B",
                textTruncated: false,
                nextTextOffset: null,
              }),
              threadItem(1, {
                itemId: "shared-item-id",
                type: "assistant_message",
                status: "completed",
                sourceThreadId: "sub-A",
                text: " + matching A suffix",
                textTruncated: false,
                nextTextOffset: null,
              }),
            ],
            hasMore: false,
            nextPosition: null,
          };
        }
        return {
          threadId: "parent-thread",
          items: [
            threadItem(1, {
              itemId: "shared-item-id",
              type: "assistant_message",
              status: "completed",
              sourceThreadId: "sub-A",
              text: "Prefix A",
              textTruncated: true,
              nextTextOffset: 8,
            }),
          ],
          hasMore: false,
          nextPosition: 1,
        };
      },
    });
    const [matchSession] = await matchingSelectAdapter.discoverSessions();
    const matchedHistory = await matchingSelectAdapter.readHistory(matchSession!);
    expect(matchedHistory).toHaveLength(1);
    expect(matchedHistory[0]).toMatchObject({
      id: "5:sub-A:shared-item-id",
      kind: "message",
      text: "Prefix A + matching A suffix",
      context: { threadId: "sub-A" },
    });
  });

  test("Bug 2d: interior omission in overflow range [5001..5003] keeps cursor pinned before 5002 across reducer, ingest, and adapter", async () => {
    const totalRunning = MAX_TRACKED_ITEMS_PER_THREAD + 3; // 5,003 running -> overflow [5001, 5003]
    const runningItems: T3ThreadItem[] = Array.from({ length: totalRunning }, (_, idx) => {
      const pos = idx + 1;
      return threadItem(pos, {
        itemId: `overflow3-${pos}`,
        type: "assistant_message",
        status: "running",
        text: `Running ${pos}`,
      });
    });

    const completedFirst5000 = runningItems
      .slice(0, MAX_TRACKED_ITEMS_PER_THREAD)
      .map((item) => ({ ...item, status: "completed", text: `Done ${item.position}` }));
    const completed5001 = {
      ...runningItems[MAX_TRACKED_ITEMS_PER_THREAD]!,
      status: "completed",
      text: "Done 5001",
    };
    const completed5002 = {
      ...runningItems[MAX_TRACKED_ITEMS_PER_THREAD + 1]!,
      status: "completed",
      text: "Done 5002",
    };
    const completed5003 = {
      ...runningItems[MAX_TRACKED_ITEMS_PER_THREAD + 2]!,
      status: "completed",
      text: "Done 5003",
    };

    // 1. reduceT3ThreadPage: completing 1..5000, 5001, and 5003 while omitting 5002 must narrow
    //    overflow to [5002, 5002] (afterPosition = 5001), advancing to 5003 only once 5002 completes.
    const r1 = reduceT3ThreadPage(
      { items: runningItems, hasMore: false, nextPosition: totalRunning },
      undefined,
      { threadId: "synthetic-interior-reduce" },
    );
    expect(r1.nextCursor.unresolvedFloor).toBe(MAX_TRACKED_ITEMS_PER_THREAD + 1);
    expect(r1.nextCursor.unresolvedCeiling).toBe(totalRunning);
    expect(r1.nextCursor.afterPosition).toBe(0);

    const r2 = reduceT3ThreadPage(
      {
        items: [...completedFirst5000, completed5001, completed5003],
        hasMore: false,
        nextPosition: totalRunning,
      },
      r1.nextCursor,
      { threadId: "synthetic-interior-reduce" },
    );
    expect(r2.nextCursor.unresolvedFloor).toBe(MAX_TRACKED_ITEMS_PER_THREAD + 2);
    expect(r2.nextCursor.unresolvedCeiling).toBeUndefined();
    expect(r2.nextCursor.afterPosition).toBe(MAX_TRACKED_ITEMS_PER_THREAD + 1);

    const r3 = reduceT3ThreadPage(
      { items: [completed5002], hasMore: false, nextPosition: totalRunning },
      r2.nextCursor,
      { threadId: "synthetic-interior-reduce" },
    );
    expect(r3.nextCursor.unresolvedFloor).toBeUndefined();
    expect(r3.nextCursor.afterPosition).toBe(totalRunning);

    // 2. T3IngestState.ingestPage
    const ingest = new T3IngestState();
    const i1 = ingest.ingestPage({
      thread: { threadId: "synthetic-interior-ingest" },
      items: runningItems,
      hasMore: false,
      nextPosition: totalRunning,
    });
    expect(i1.nextAfterPosition).toBe(0);

    const i2 = ingest.ingestPage({
      thread: { threadId: "synthetic-interior-ingest" },
      items: [...completedFirst5000, completed5001, completed5003],
      hasMore: false,
      nextPosition: totalRunning,
    });
    expect(i2.nextAfterPosition).toBe(MAX_TRACKED_ITEMS_PER_THREAD + 1);

    const i3 = ingest.ingestPage({
      thread: { threadId: "synthetic-interior-ingest" },
      items: [completed5002],
      hasMore: false,
      nextPosition: totalRunning,
    });
    expect(i3.nextAfterPosition).toBe(totalRunning);

    // 3. T3ThreadAdapter.readDelta
    let pollCount = 0;
    const seenAfterPositions: number[] = [];
    const fetcher: T3ThreadFetcher = async (req) => {
      pollCount += 1;
      const after = req.afterPosition ?? -1;
      seenAfterPositions.push(after);
      if (pollCount === 1) {
        return { items: runningItems, hasMore: false, nextPosition: totalRunning };
      }
      if (pollCount === 2) {
        // Complete 1..5000, 5001, and 5003 while omitting interior item 5002.
        const pageItems = [...completedFirst5000, completed5001, completed5003].filter(
          (item) => item.position > after,
        );
        return { items: pageItems, hasMore: false, nextPosition: totalRunning };
      }
      if (pollCount === 3) {
        // Poll 3 must start at afterPosition=5001 so 5002 is fetched and completed.
        const pageItems = [completed5002, completed5003].filter((item) => item.position > after);
        return { items: pageItems, hasMore: false, nextPosition: totalRunning };
      }
      return { items: [], hasMore: false, nextPosition: null };
    };

    const adapter = new T3ThreadAdapter({
      threadId: "synthetic-interior-adapter",
      pollIntervalMs: POLL_MS,
      fetcher,
    });
    const [session] = await adapter.discoverSessions();
    const history = await adapter.readHistory(session!);
    expect(history).toHaveLength(totalRunning);

    const live: RawAgentEvent[] = [];
    const errors: Error[] = [];
    const stop = await adapter.watch(
      session!,
      (ev) => live.push(ev),
      (err) => errors.push(err),
    );
    try {
      await until(() => pollCount >= 4 && live.some((ev) => ev.id === completed5002.itemId), 2000);
      expect(errors).toEqual([]);
      expect(seenAfterPositions.slice(0, 4)).toEqual([
        -1,
        0,
        MAX_TRACKED_ITEMS_PER_THREAD + 1,
        totalRunning,
      ]);
      expect(live.find((ev) => ev.id === completed5002.itemId)).toMatchObject({
        id: completed5002.itemId,
        text: "Done 5002",
      });
      // 5003 completed on poll 2 and reappeared unchanged on poll 3 -> must NOT duplicate.
      expect(live.filter((ev) => ev.id === completed5003.itemId)).toHaveLength(1);
    } finally {
      stop();
    }
  });

  test("Bug 2e: 5,003 unchanged running messages emit zero duplicate watch events and hard replay-window cap fails closed", async () => {
    const totalRunning = MAX_TRACKED_ITEMS_PER_THREAD + 3; // 5,003 running items
    const runningItems: T3ThreadItem[] = Array.from({ length: totalRunning }, (_, idx) => {
      const pos = idx + 1;
      return threadItem(pos, {
        itemId: `steady-${pos}`,
        type: "assistant_message",
        status: "running",
        text: `Steady running ${pos}`,
      });
    });

    let pollCount = 0;
    const steadyAdapter = new T3ThreadAdapter({
      threadId: "synthetic-steady-5003",
      pollIntervalMs: POLL_MS,
      fetcher: async () => {
        pollCount += 1;
        return {
          threadId: "synthetic-steady-5003",
          items: runningItems,
          hasMore: false,
          nextPosition: totalRunning,
        };
      },
    });
    const [steadySession] = await steadyAdapter.discoverSessions();
    const history = await steadyAdapter.readHistory(steadySession!);
    expect(history).toHaveLength(totalRunning);

    const live: RawAgentEvent[] = [];
    const errors: Error[] = [];
    const stop = await steadyAdapter.watch(
      steadySession!,
      (ev) => live.push(ev),
      (err) => errors.push(err),
    );
    try {
      await until(() => pollCount >= 3, 2000);
      await new Promise((resolve) => setTimeout(resolve, 30));
      expect(errors).toEqual([]);
      expect(live).toEqual([]);
    } finally {
      stop();
    }

    // Exceeding MAX_REPLAY_WINDOW_REVISIONS in the active replay window must fail closed
    // rather than evicting revisions and re-emitting stale history.
    const overCapCount = MAX_REPLAY_WINDOW_REVISIONS + 1;
    const overCapItems: T3ThreadItem[] = Array.from({ length: overCapCount }, (_, idx) => {
      const pos = idx + 1;
      return threadItem(pos, {
        itemId: `overcap-${pos}`,
        type: "assistant_message",
        status: pos === 1 ? "running" : "completed",
        text: `Item ${pos}`,
      });
    });

    const overCapAdapter = new T3ThreadAdapter({
      threadId: "synthetic-over-replay-cap",
      pollIntervalMs: POLL_MS,
      fetcher: async () => ({
        threadId: "synthetic-over-replay-cap",
        items: overCapItems,
        hasMore: false,
        nextPosition: overCapCount,
      }),
    });
    const [overCapSession] = await overCapAdapter.discoverSessions();
    await expect(overCapAdapter.readHistory(overCapSession!)).rejects.toThrow(
      /replay window exceeded maximum tracked revisions/i,
    );

    const overCapLive: RawAgentEvent[] = [];
    await expect(
      overCapAdapter.watch(overCapSession!, (ev) => overCapLive.push(ev)),
    ).rejects.toThrow(/replay window exceeded maximum tracked revisions/i);
    expect(overCapLive).toEqual([]);

    // Settled (all-completed) threads with > MAX_REPLAY_WINDOW_REVISIONS items still succeed cleanly
    // because completed items behind nextAfterPosition are pruned and leave an empty replay window.
    const settledItems: T3ThreadItem[] = Array.from({ length: overCapCount }, (_, idx) => {
      const pos = idx + 1;
      return threadItem(pos, {
        itemId: `settled-${pos}`,
        type: "assistant_message",
        status: "completed",
        text: `Settled ${pos}`,
      });
    });
    const settledAdapter = new T3ThreadAdapter({
      threadId: "synthetic-settled-large",
      fetcher: async () => ({
        threadId: "synthetic-settled-large",
        items: settledItems,
        hasMore: false,
        nextPosition: overCapCount,
      }),
    });
    const [settledSession] = await settledAdapter.discoverSessions();
    const settledHistory = await settledAdapter.readHistory(settledSession!);
    expect(settledHistory).toHaveLength(overCapCount);
  });

  test("Bug 4e: quoted Unicode diff paths with astral emoji and escapes decode intact and match custom deny rules", () => {
    const emojiPipeline = new RedactionPipeline({
      blocklist: { extraDenyPatterns: ["😀/**"] },
    });

    // 1. Literal astral emoji (surrogate pair) combined with C-style escape \t inside quoted path.
    const literalEmojiEscapedPatch = [
      "src/public.ts",
      "diff --git a/src/public.ts b/src/public.ts",
      "--- a/src/public.ts",
      "+++ b/src/public.ts",
      "@@ -1 +1 @@",
      "-const ok = 1;",
      "+const ok = 2;",
      'diff --git "a/😀/sub\\tdir/secret.txt" "b/😀/sub\\tdir/secret.txt"',
      '--- "a/😀/sub\\tdir/secret.txt"',
      '+++ "b/😀/sub\\tdir/secret.txt"',
      "@@ -1 +1 @@",
      "-old",
      "+new",
    ].join("\n");

    const parsedLiteral = parseT3ThreadItems([
      threadItem(450, {
        type: "file_change",
        title: "Updated emoji subdir file",
        text: literalEmojiEscapedPatch,
      }),
    ]);
    expect(parsedLiteral).toHaveLength(1);
    expect(parsedLiteral[0]!.context?.extraPaths).toContain("😀/sub\tdir/secret.txt");
    expect(emojiPipeline.project(parsedLiteral[0]!, 1)).toEqual({
      status: "dropped",
      reason: "blocked_path",
    });

    // 2. Octal-escaped UTF-8 bytes for 😀 (\360\237\230\200) combined with \t escape also decode cleanly.
    const octalEmojiPatch = [
      "src/public.ts",
      'diff --git "a/\\360\\237\\230\\200/sub\\tdir/secret.txt" "b/\\360\\237\\230\\200/sub\\tdir/secret.txt"',
      "@@ -1 +1 @@",
      "+secret",
    ].join("\n");

    const parsedOctal = parseT3ThreadItems([
      threadItem(451, {
        type: "file_change",
        title: "Octal emoji subdir file",
        text: octalEmojiPatch,
      }),
    ]);
    expect(parsedOctal).toHaveLength(1);
    expect(parsedOctal[0]!.context?.extraPaths).toContain("😀/sub\tdir/secret.txt");
    expect(emojiPipeline.project(parsedOctal[0]!, 2)).toEqual({
      status: "dropped",
      reason: "blocked_path",
    });
  });

  test("Astra 1: watch() never emits pre-share 33-chunk history or restarts hydration when an earlier running item pins the cursor", async () => {
    const totalPages = MAX_TEXT_CONTINUATION_PAGES + 1; // 33 continuation pages
    const baseText = "OLD-BASE|";
    const chunks = Array.from({ length: totalPages }, (_, idx) => `[c${idx + 1}]`);
    const offsets: number[] = [baseText.length];
    for (const chunk of chunks) {
      offsets.push(offsets.at(-1)! + chunk.length);
    }

    const oldTs = "2024-01-01T00:00:00.000Z";
    const sinceTs = Date.parse("2024-01-01T00:05:00.000Z");
    const newTs = "2024-01-01T00:10:00.000Z";

    // 1. Unpinned: unchanged completed 33-chunk message older than sinceTs must never be emitted across polls.
    let unpinnedPolls = 0;
    const unpinnedContOffsets: number[] = [];
    const unpinnedAfters: number[] = [];
    const unpinnedFetcher: T3ThreadFetcher = async (req) => {
      if (req.itemId === "msg-old-33") {
        const offset = req.textOffset ?? -1;
        unpinnedContOffsets.push(offset);
        const idx = offsets.indexOf(offset);
        const isLast = idx === totalPages - 1;
        return {
          threadId: "synthetic-preshare-unpinned",
          items: [
            threadItem(2, {
              itemId: "msg-old-33",
              type: "assistant_message",
              status: "completed",
              updatedAt: oldTs,
              text: chunks[idx]!,
              textTruncated: !isLast,
              nextTextOffset: isLast ? null : offsets[idx + 1]!,
            }),
          ],
          hasMore: false,
          nextPosition: null,
        };
      }
      unpinnedPolls += 1;
      const after = req.afterPosition ?? -1;
      unpinnedAfters.push(after);
      const all: T3ThreadItem[] = [
        threadItem(2, {
          itemId: "msg-old-33",
          type: "assistant_message",
          status: "completed",
          updatedAt: oldTs,
          text: baseText,
          textTruncated: true,
          nextTextOffset: offsets[0]!,
        }),
      ];
      if (unpinnedPolls >= 3) {
        all.push(
          threadItem(3, {
            itemId: "msg-new-live",
            type: "assistant_message",
            status: "completed",
            updatedAt: newTs,
            text: "Fresh live message",
          }),
        );
      }
      const delta = all.filter((it) => it.position > after);
      return {
        threadId: "synthetic-preshare-unpinned",
        items: delta,
        hasMore: false,
        nextPosition: delta.at(-1)?.position ?? null,
      };
    };

    const unpinnedAdapter = new T3ThreadAdapter({
      threadId: "synthetic-preshare-unpinned",
      pollIntervalMs: POLL_MS,
      sinceTs,
      fetcher: unpinnedFetcher,
    });
    const [unpinnedSession] = await unpinnedAdapter.discoverSessions();
    const unpinnedLive: RawAgentEvent[] = [];
    const unpinnedErrors: Error[] = [];
    const stopUnpinned = await unpinnedAdapter.watch(
      unpinnedSession!,
      (ev) => unpinnedLive.push(ev),
      (err) => unpinnedErrors.push(err),
    );
    try {
      await until(() => unpinnedPolls >= 4 && unpinnedLive.length >= 1);
      await new Promise((resolve) => setTimeout(resolve, 35));
      expect(unpinnedErrors).toEqual([]);
      // Hydrates chunks 1..32 on poll 1 and chunk 33 on poll 2 (zero restarts), never emits pre-share history.
      expect(unpinnedContOffsets).toEqual(offsets.slice(0, totalPages));
      expect(unpinnedAfters.slice(0, 3)).toEqual([-1, 1, 2]);
      expect(unpinnedLive).toHaveLength(1);
      expect(unpinnedLive[0]).toMatchObject({ id: "msg-new-live", text: "Fresh live message" });
    } finally {
      stopUnpinned();
    }

    // 2. Pinned by an earlier running item across 4+ polls: pre-share 33-chunk message older than
    //    sinceTs finishes hydrating on poll 2 without emitting, and NEVER restarts hydration or
    //    emits a shorter version on polls 3 and 4 while run-pin-1 keeps the cursor pinned.
    let pinnedPrePolls = 0;
    const pinnedPreContOffsets: number[] = [];
    const pinnedPreAfters: number[] = [];
    const pinnedPreFetcher: T3ThreadFetcher = async (req) => {
      if (req.itemId === "msg-old-33") {
        const offset = req.textOffset ?? -1;
        pinnedPreContOffsets.push(offset);
        const idx = offsets.indexOf(offset);
        if (idx < 0 || idx >= totalPages) {
          throw new Error(`Unexpected textOffset ${offset}`);
        }
        const isLast = idx === totalPages - 1;
        return {
          threadId: "synthetic-preshare-pinned",
          items: [
            threadItem(2, {
              itemId: "msg-old-33",
              type: "assistant_message",
              status: "completed",
              updatedAt: oldTs,
              text: chunks[idx]!,
              textTruncated: !isLast,
              nextTextOffset: isLast ? null : offsets[idx + 1]!,
            }),
          ],
          hasMore: false,
          nextPosition: null,
        };
      }
      pinnedPrePolls += 1;
      const after = req.afterPosition ?? -1;
      pinnedPreAfters.push(after);
      const all: T3ThreadItem[] = [
        threadItem(1, {
          itemId: "run-pin-1",
          type: "assistant_message",
          status: "running",
          updatedAt: oldTs,
          text: "Still working...",
        }),
        threadItem(2, {
          itemId: "msg-old-33",
          type: "assistant_message",
          status: "completed",
          updatedAt: oldTs,
          text: baseText,
          textTruncated: true,
          nextTextOffset: offsets[0]!,
        }),
      ];
      const delta = all.filter((it) => it.position > after);
      return {
        threadId: "synthetic-preshare-pinned",
        items: delta,
        hasMore: false,
        nextPosition: delta.at(-1)?.position ?? null,
      };
    };

    const pinnedPreAdapter = new T3ThreadAdapter({
      threadId: "synthetic-preshare-pinned",
      pollIntervalMs: POLL_MS,
      sinceTs,
      fetcher: pinnedPreFetcher,
    });
    const [pinnedPreSession] = await pinnedPreAdapter.discoverSessions();
    const pinnedPreLive: RawAgentEvent[] = [];
    const pinnedPreErrors: Error[] = [];
    const stopPinnedPre = await pinnedPreAdapter.watch(
      pinnedPreSession!,
      (ev) => pinnedPreLive.push(ev),
      (err) => pinnedPreErrors.push(err),
    );
    try {
      await until(() => pinnedPrePolls >= 4);
      await new Promise((resolve) => setTimeout(resolve, 35));
      expect(pinnedPreErrors).toEqual([]);
      // Exactly 32 chunks on poll 1 + 1 chunk on poll 2 = 33 total; zero hydration restarts on polls 3 & 4!
      expect(pinnedPreContOffsets).toEqual(offsets.slice(0, totalPages));
      expect(pinnedPreAfters.slice(0, 4)).toEqual([-1, 0, 0, 0]);
      expect(pinnedPreLive).toEqual([]);
    } finally {
      stopPinnedPre();
    }

    // 3. Pinned by an earlier running item across 4+ polls with a LIVE (post-sinceTs) 33-chunk
    //    completed message: finishes on poll 2 and NEVER restarts hydration or emits a shorter
    //    32-chunk version on poll 3+ while the earlier running item keeps the cursor pinned.
    let pinnedLivePolls = 0;
    const pinnedLiveContOffsets: number[] = [];
    const pinnedLiveFetcher: T3ThreadFetcher = async (req) => {
      if (req.itemId === "msg-live-33") {
        const offset = req.textOffset ?? -1;
        pinnedLiveContOffsets.push(offset);
        const idx = offsets.indexOf(offset);
        if (idx < 0 || idx >= totalPages) {
          throw new Error(`Unexpected textOffset ${offset}`);
        }
        const isLast = idx === totalPages - 1;
        return {
          threadId: "synthetic-live-pinned-33",
          items: [
            threadItem(2, {
              itemId: "msg-live-33",
              type: "assistant_message",
              status: "completed",
              updatedAt: newTs,
              text: chunks[idx]!,
              textTruncated: !isLast,
              nextTextOffset: isLast ? null : offsets[idx + 1]!,
            }),
          ],
          hasMore: false,
          nextPosition: null,
        };
      }
      pinnedLivePolls += 1;
      const after = req.afterPosition ?? -1;
      const all: T3ThreadItem[] = [
        threadItem(1, {
          itemId: "run-pin-1",
          type: "assistant_message",
          status: "running",
          updatedAt: oldTs,
          text: "Still working...",
        }),
        threadItem(2, {
          itemId: "msg-live-33",
          type: "assistant_message",
          status: "completed",
          updatedAt: newTs,
          text: baseText,
          textTruncated: true,
          nextTextOffset: offsets[0]!,
        }),
      ];
      const delta = all.filter((it) => it.position > after);
      return {
        threadId: "synthetic-live-pinned-33",
        items: delta,
        hasMore: false,
        nextPosition: delta.at(-1)?.position ?? null,
      };
    };

    const pinnedLiveAdapter = new T3ThreadAdapter({
      threadId: "synthetic-live-pinned-33",
      pollIntervalMs: POLL_MS,
      sinceTs,
      fetcher: pinnedLiveFetcher,
    });
    const [pinnedLiveSession] = await pinnedLiveAdapter.discoverSessions();
    const pinnedLiveEvents: RawAgentEvent[] = [];
    const pinnedLiveErrors: Error[] = [];
    const stopPinnedLive = await pinnedLiveAdapter.watch(
      pinnedLiveSession!,
      (ev) => pinnedLiveEvents.push(ev),
      (err) => pinnedLiveErrors.push(err),
    );
    try {
      await until(() => pinnedLivePolls >= 4);
      await new Promise((resolve) => setTimeout(resolve, 35));
      expect(pinnedLiveErrors).toEqual([]);
      // Exactly 32 chunks on poll 1 (withheld) + 1 chunk on poll 2 = 33 total; zero restarts on polls 3 and 4!
      expect(pinnedLiveContOffsets).toEqual(offsets.slice(0, totalPages));
      expect(pinnedLiveEvents).toHaveLength(1);
      expect(pinnedLiveEvents[0]).toMatchObject({
        id: "msg-live-33",
        text: baseText + chunks.join(""),
      });
    } finally {
      stopPinnedLive();
    }
  });

  test("Astra 2: hydration cache fingerprint includes item.threadId so changing item.threadId invalidates cached prefix", async () => {
    const totalPages = MAX_TEXT_CONTINUATION_PAGES + 1;
    const baseText = "BASE|";
    const alphaChunks = Array.from({ length: totalPages }, (_, idx) => `[A${idx + 1}]`);
    const alphaOffsets: number[] = [baseText.length];
    for (const chunk of alphaChunks) {
      alphaOffsets.push(alphaOffsets.at(-1)! + chunk.length);
    }

    let pagePolls = 0;
    const betaRequestedOffsets: number[] = [];

    const fetcher: T3ThreadFetcher = async (req) => {
      if (req.itemId === "msg-threadid-change") {
        const offset = req.textOffset ?? -1;
        if (pagePolls === 1) {
          const idx = alphaOffsets.indexOf(offset);
          const isLast = idx === totalPages - 1;
          return {
            threadId: "synthetic-fingerprint-threadid",
            items: [
              threadItem(1, {
                itemId: "msg-threadid-change",
                type: "assistant_message",
                status: "completed",
                threadId: "source-alpha",
                text: alphaChunks[idx]!,
                textTruncated: !isLast,
                nextTextOffset: isLast ? null : alphaOffsets[idx + 1]!,
              }),
            ],
            hasMore: false,
            nextPosition: null,
          };
        }
        // On poll 2+, the item's fallback `item.threadId` changed to "source-beta".
        betaRequestedOffsets.push(offset);
        return {
          threadId: "synthetic-fingerprint-threadid",
          items: [
            threadItem(1, {
              itemId: "msg-threadid-change",
              type: "assistant_message",
              status: "completed",
              threadId: "source-beta",
              text: "[B-FULL]",
              textTruncated: false,
              nextTextOffset: null,
            }),
          ],
          hasMore: false,
          nextPosition: null,
        };
      }

      pagePolls += 1;
      const after = req.afterPosition ?? -1;
      const item = threadItem(1, {
        itemId: "msg-threadid-change",
        type: "assistant_message",
        status: "completed",
        threadId: pagePolls === 1 ? "source-alpha" : "source-beta",
        text: baseText,
        textTruncated: true,
        nextTextOffset: baseText.length,
      });
      const items = item.position > after ? [item] : [];
      return {
        threadId: "synthetic-fingerprint-threadid",
        items,
        hasMore: false,
        nextPosition: items.at(-1)?.position ?? null,
      };
    };

    const adapter = new T3ThreadAdapter({
      threadId: "synthetic-fingerprint-threadid",
      pollIntervalMs: POLL_MS,
      fetcher,
    });
    const [session] = await adapter.discoverSessions();

    // Poll 1: caches 32 pages of source-alpha prefix privately without emitting partial text.
    const history = await adapter.readHistory(session!);
    expect(history).toEqual([]);

    // Poll 2: item.threadId changed to "source-beta" -> must invalidate cache, restart at baseOffset=5,
    // and emit "BASE|[B-FULL]" without splicing any source-alpha prefix!
    const live: RawAgentEvent[] = [];
    const errors: Error[] = [];
    const stop = await adapter.watch(
      session!,
      (ev) => live.push(ev),
      (err) => errors.push(err),
    );
    try {
      await until(() => pagePolls >= 3 && live.length >= 1);
      await new Promise((resolve) => setTimeout(resolve, 35));
      expect(errors).toEqual([]);
      expect(betaRequestedOffsets).toEqual([baseText.length]);
      expect(live).toHaveLength(1);
      expect(live[0]).toMatchObject({
        id: "11:source-beta:msg-threadid-change",
        text: "BASE|[B-FULL]",
      });
    } finally {
      stop();
    }
  });

  test("Astra 3: non-advancing truncated continuation chunk does not mutate accumulated text or duplicate on retry", async () => {
    let pagePolls = 0;
    let offset9Calls = 0;
    const requestedOffsets: number[] = [];

    const fetcher: T3ThreadFetcher = async (req) => {
      if (req.itemId === "msg-non-advancing") {
        const offset = req.textOffset ?? -1;
        requestedOffsets.push(offset);
        if (offset === 5) {
          return {
            threadId: "synthetic-non-advancing",
            items: [
              threadItem(1, {
                itemId: "msg-non-advancing",
                type: "assistant_message",
                status: "completed",
                text: "[p1]",
                textTruncated: true,
                nextTextOffset: 9,
              }),
            ],
            hasMore: false,
            nextPosition: null,
          };
        }
        if (offset === 9) {
          offset9Calls += 1;
          if (offset9Calls === 1) {
            // Poll 1: server returns a truncated chunk whose nextTextOffset does NOT advance (9 <= 9).
            return {
              threadId: "synthetic-non-advancing",
              items: [
                threadItem(1, {
                  itemId: "msg-non-advancing",
                  type: "assistant_message",
                  status: "completed",
                  text: "[p2]",
                  textTruncated: true,
                  nextTextOffset: 9,
                }),
              ],
              hasMore: false,
              nextPosition: null,
            };
          }
          // Poll 2 retry at offset 9: now completes cleanly.
          return {
            threadId: "synthetic-non-advancing",
            items: [
              threadItem(1, {
                itemId: "msg-non-advancing",
                type: "assistant_message",
                status: "completed",
                text: "[p2]",
                textTruncated: false,
                nextTextOffset: null,
              }),
            ],
            hasMore: false,
            nextPosition: null,
          };
        }
        throw new Error(`Unexpected textOffset ${offset}`);
      }

      pagePolls += 1;
      const after = req.afterPosition ?? -1;
      const item = threadItem(1, {
        itemId: "msg-non-advancing",
        type: "assistant_message",
        status: "completed",
        text: "BASE|",
        textTruncated: true,
        nextTextOffset: 5,
      });
      const items = item.position > after ? [item] : [];
      return {
        threadId: "synthetic-non-advancing",
        items,
        hasMore: false,
        nextPosition: items.at(-1)?.position ?? null,
      };
    };

    const adapter = new T3ThreadAdapter({
      threadId: "synthetic-non-advancing",
      pollIntervalMs: POLL_MS,
      fetcher,
    });
    const [session] = await adapter.discoverSessions();

    // Poll 1: accepts [p1] (5 -> 9), rejects non-advancing [p2] (9 -> 9) WITHOUT appending [p2] or emitting partial text.
    const history = await adapter.readHistory(session!);
    expect(history).toEqual([]);

    // Poll 2: retries at offset 9 and completes with [p2] appended exactly ONCE (no duplication!).
    const live: RawAgentEvent[] = [];
    const errors: Error[] = [];
    const stop = await adapter.watch(
      session!,
      (ev) => live.push(ev),
      (err) => errors.push(err),
    );
    try {
      await until(() => pagePolls >= 3 && live.length >= 1);
      await new Promise((resolve) => setTimeout(resolve, 35));
      expect(errors).toEqual([]);
      expect(requestedOffsets).toEqual([5, 9, 9]);
      expect(live).toHaveLength(1);
      expect(live[0]).toMatchObject({
        id: "msg-non-advancing",
        text: "BASE|[p1][p2]",
      });
    } finally {
      stop();
    }
  });

  test("Astra 4: T3IngestState capacity rejection is atomic and retry after unpinning returns all messages", () => {
    const ingest = new T3IngestState();
    const thread = { threadId: "thread:atomic-cap" };

    // Page 1: pin the thread at position 0 with a running item at position 1.
    const pinned = ingest.ingestPage(
      {
        thread,
        items: [
          threadItem(1, {
            itemId: "pin-1",
            type: "assistant_message",
            status: "running",
            text: "Working...",
          }),
        ],
        hasMore: false,
        nextPosition: 1,
      },
      { threadId: thread.threadId },
    );
    expect(pinned.nextAfterPosition).toBe(0);
    expect(pinned.updates).toHaveLength(1);

    // Page 2: submit MAX_REPLAY_WINDOW_REVISIONS completed items while pin-1 is still running.
    // Projected baseline size is MAX_REPLAY_WINDOW_REVISIONS + 1 with 0 prunable entries -> must throw!
    const batchItems: T3ThreadItem[] = Array.from({ length: MAX_REPLAY_WINDOW_REVISIONS }, (_, idx) => {
      const pos = idx + 2;
      return threadItem(pos, {
        itemId: `batch-${pos}`,
        type: "assistant_message",
        status: "completed",
        text: `Batch item ${pos}`,
      });
    });
    expect(() =>
      ingest.ingestPage(
        {
          thread,
          items: batchItems,
          hasMore: false,
          nextPosition: MAX_REPLAY_WINDOW_REVISIONS + 1,
        },
        { threadId: thread.threadId },
      ),
    ).toThrow(/replay window exceeded maximum tracked revisions/i);

    // Page 3: resolve the pin by completing pin-1.
    const unpinned = ingest.ingestPage(
      {
        thread,
        items: [
          threadItem(1, {
            itemId: "pin-1",
            type: "assistant_message",
            status: "completed",
            text: "Done working",
          }),
        ],
        hasMore: false,
        nextPosition: 1,
      },
      { threadId: thread.threadId },
    );
    // highWaterMark must NOT have been mutated by the rejected batch!
    expect(unpinned.nextAfterPosition).toBe(1);
    expect(unpinned.updates).toHaveLength(1);

    // Page 4: retry the exact same batch now that the pin is resolved -> ALL 10,000 messages must be delivered!
    const retried = ingest.ingestPage(
      {
        thread,
        items: batchItems,
        hasMore: false,
        nextPosition: MAX_REPLAY_WINDOW_REVISIONS + 1,
      },
      { threadId: thread.threadId },
    );
    expect(retried.updates).toHaveLength(MAX_REPLAY_WINDOW_REVISIONS);
    expect(retried.skipped).toBe(0);
    expect(retried.nextAfterPosition).toBe(MAX_REPLAY_WINDOW_REVISIONS + 1);
    expect(retried.updates[0]?.id).toBe("batch-2");
    expect(retried.updates.at(-1)?.id).toBe(`batch-${MAX_REPLAY_WINDOW_REVISIONS + 1}`);
  });

  test("Astra 5: T3IngestState crossing MAX_REPLAY_WINDOW_REVISIONS on a settled thread preserves deduplication on repeat pages", () => {
    const ingest = new T3IngestState();
    const overCapCount = MAX_REPLAY_WINDOW_REVISIONS + 1;
    const thread = { threadId: "thread:settled-overcap" };

    // 1. Submitting an identical settled page of 10,001 completed items twice must emit 10,001 on first
    //    submit and 0 on second submit (pruning only oldest entries and tracking prunedThroughPosition).
    const settledPage = {
      thread,
      items: Array.from({ length: overCapCount }, (_, idx) => {
        const pos = idx + 1;
        return threadItem(pos, {
          itemId: `settled-${pos}`,
          type: "assistant_message",
          status: "completed",
          text: `Settled content ${pos}`,
        });
      }),
      hasMore: false,
      nextPosition: overCapCount,
    };

    const first = ingest.ingestPage(settledPage, { threadId: thread.threadId });
    expect(first.updates).toHaveLength(overCapCount);
    expect(first.skipped).toBe(0);
    expect(first.nextAfterPosition).toBe(overCapCount);

    const repeat = ingest.ingestPage(settledPage, { threadId: thread.threadId });
    expect(repeat.updates).toEqual([]);
    expect(repeat.skipped).toBe(overCapCount);
    expect(repeat.nextAfterPosition).toBe(overCapCount);

    // Editing the newest retained item still detects the change.
    const editedNewest = ingest.ingestPage(
      {
        thread,
        items: [
          threadItem(overCapCount, {
            itemId: `settled-${overCapCount}`,
            type: "assistant_message",
            status: "completed",
            text: "Edited newest settled item",
          }),
        ],
        hasMore: false,
        nextPosition: overCapCount,
      },
      { threadId: thread.threadId },
    );
    expect(editedNewest.updates).toHaveLength(1);
    expect(editedNewest.updates[0]).toMatchObject({
      id: `settled-${overCapCount}`,
      text: "Edited newest settled item",
    });

    // 2. Small pages crossing the cap keep the most recent MAX_REPLAY_WINDOW_REVISIONS entries
    //    and deduplicate both the newly added small page and evicted oldest entries.
    const smallThread = { threadId: "thread:small-page-cross" };
    const initialCap = Array.from({ length: MAX_REPLAY_WINDOW_REVISIONS }, (_, idx) => {
      const pos = idx + 1;
      return threadItem(pos, {
        itemId: `small-${pos}`,
        type: "assistant_message",
        status: "completed",
        text: `Initial ${pos}`,
      });
    });
    const resInit = ingest.ingestPage(
      { thread: smallThread, items: initialCap, hasMore: false, nextPosition: MAX_REPLAY_WINDOW_REVISIONS },
      { threadId: smallThread.threadId },
    );
    expect(resInit.updates).toHaveLength(MAX_REPLAY_WINDOW_REVISIONS);

    const nextFive = Array.from({ length: 5 }, (_, idx) => {
      const pos = MAX_REPLAY_WINDOW_REVISIONS + idx + 1;
      return threadItem(pos, {
        itemId: `small-${pos}`,
        type: "assistant_message",
        status: "completed",
        text: `Next ${pos}`,
      });
    });
    const smallPage = {
      thread: smallThread,
      items: nextFive,
      hasMore: false,
      nextPosition: MAX_REPLAY_WINDOW_REVISIONS + 5,
    };
    const resFive = ingest.ingestPage(smallPage, { threadId: smallThread.threadId });
    expect(resFive.updates).toHaveLength(5);
    expect(resFive.skipped).toBe(0);

    // Repeating the small page must deduplicate all 5 items (NOT wiped by crossing the cap!).
    const repeatFive = ingest.ingestPage(smallPage, { threadId: smallThread.threadId });
    expect(repeatFive.updates).toEqual([]);
    expect(repeatFive.skipped).toBe(5);

    // Repeating the 5 evicted oldest items must also deduplicate cleanly.
    const repeatOldest = ingest.ingestPage(
      { thread: smallThread, items: initialCap.slice(0, 5), hasMore: false, nextPosition: 5 },
      { threadId: smallThread.threadId },
    );
    expect(repeatOldest.updates).toEqual([]);
    expect(repeatOldest.skipped).toBe(5);
  });

  test("Astra 6: item.threadId attributes event context without outer-thread overwrite, scope filter pinned to A excludes B, and conflicting sourceThreadId vs threadId is rejected", async () => {
    const scopePinnedToA: StreamScope = {
      kind: "channel",
      cutoff: { mode: "all" },
      filter: { threadId: "thread-A" },
    };

    const mixedItems: T3ThreadItem[] = [
      // 1. No per-item thread identity -> falls back to outer page thread-A.
      threadItem(1, {
        itemId: "msg-outer-A",
        type: "assistant_message",
        text: "Native thread A message",
      }),
      // 2. Only item.threadId === "thread-B" (no sourceThreadId) -> MUST stay attributed to thread-B!
      threadItem(2, {
        itemId: "msg-only-threadid-B",
        type: "assistant_message",
        threadId: "thread-B",
        text: "Foreign thread B secret",
      }),
      // 3. Conflicting sourceThreadId vs threadId -> MUST be rejected/dropped!
      threadItem(3, {
        itemId: "msg-conflicting",
        type: "assistant_message",
        sourceThreadId: "thread-A",
        threadId: "thread-B",
        text: "Conflicting identity payload",
      }),
      // 4. Matching sourceThreadId and threadId -> accepted and attributed to thread-A.
      threadItem(4, {
        itemId: "msg-matching-A",
        type: "assistant_message",
        sourceThreadId: "thread-A",
        threadId: "thread-A",
        text: "Consistent thread A message",
      }),
      // 5. Whitespace-only item.threadId -> rejected/dropped!
      threadItem(5, {
        itemId: "msg-blank-threadid",
        type: "assistant_message",
        threadId: "   ",
        text: "Blank identity payload",
      }),
      // 6. Truncated item identified only via item.threadId === "thread-B".
      threadItem(6, {
        itemId: "msg-trunc-B",
        type: "assistant_message",
        threadId: "thread-B",
        text: "Truncated B ",
        textTruncated: true,
        nextTextOffset: 12,
      }),
    ];

    // Direct parseT3ThreadItems check: drops conflicting, blank, and truncated chat items; preserves item.threadId.
    const parsedDirect = parseT3ThreadItems(mixedItems);
    expect(parsedDirect.map((e) => e.id)).toEqual([
      "msg-outer-A",
      "msg-only-threadid-B",
      "msg-matching-A",
    ]);
    expect(parsedDirect.find((e) => e.id === "msg-only-threadid-B")?.context).toEqual({
      threadId: "thread-B",
    });

    // reduceT3ThreadPage check: outer thread-A does NOT overwrite item.threadId === "thread-B",
    // foreign thread-B items are disambiguated by effective source thread ID, and truncated chat
    // items are withheld from updates while still reported in truncatedItemIds and pinning cursor.
    const reduced = reduceT3ThreadPage(
      { threadId: "thread-A", items: mixedItems, hasMore: false, nextPosition: 6 },
      undefined,
      { threadId: "thread-A" },
    );
    expect(reduced.updates.map((u) => u.event.id)).toEqual([
      "msg-outer-A",
      "8:thread-B:msg-only-threadid-B",
      "msg-matching-A",
    ]);
    expect(reduced.truncatedItemIds).toEqual(["msg-trunc-B"]);
    expect(reduced.nextCursor.afterPosition).toBe(5);
    const reducedB = reduced.updates.find((u) => u.event.id === "8:thread-B:msg-only-threadid-B")!.event;
    expect(reducedB.context?.threadId).toBe("thread-B");
    expect(evaluateScope(reducedB, scopePinnedToA)).toEqual({
      allowed: false,
      reason: "thread_mismatch",
    });

    // T3IngestState check: same behavior + rejects non-string item.threadId.
    const ingest = new T3IngestState();
    const ingested = ingest.ingestPage(
      { thread: { threadId: "thread-A" }, items: mixedItems, hasMore: false, nextPosition: 6 },
      { threadId: "thread-A" },
    );
    expect(ingested.updates.map((e) => e.id)).toEqual([
      "msg-outer-A",
      "8:thread-B:msg-only-threadid-B",
      "msg-matching-A",
    ]);
    expect(ingested.truncatedItemIds).toEqual(["msg-trunc-B"]);
    expect(ingested.nextAfterPosition).toBe(5);
    expect(ingested.updates.find((e) => e.id === "8:thread-B:msg-only-threadid-B")?.context?.threadId).toBe(
      "thread-B",
    );
    expect(() =>
      ingest.ingestPage(
        {
          thread: { threadId: "thread-A" },
          items: [
            threadItem(99, {
              itemId: "msg-non-string-threadid",
              threadId: 12345 as unknown as string,
            }),
          ],
          hasMore: false,
          nextPosition: 99,
        },
        { threadId: "thread-A" },
      ),
    ).toThrow(/Invalid item in t3_thread_read/i);

    // T3ThreadAdapter + SharedStreamSession pinned to thread-A:
    // Hydrated item with item.threadId === "thread-B" AND non-truncated thread-B item are BOTH excluded,
    // and conflicting sourceThreadId vs threadId is dropped before emission.
    const adapter = new T3ThreadAdapter({
      threadId: "thread-A",
      fetcher: async (req) => {
        if (req.itemId === "msg-trunc-B") {
          return {
            threadId: "thread-A",
            items: [
              threadItem(6, {
                itemId: "msg-trunc-B",
                type: "assistant_message",
                threadId: "thread-B",
                text: "suffix",
                textTruncated: false,
                nextTextOffset: null,
              }),
            ],
            hasMore: false,
            nextPosition: null,
          };
        }
        return {
          threadId: "thread-A",
          items: mixedItems,
          hasMore: false,
          nextPosition: 6,
        };
      },
    });
    const [session] = await adapter.discoverSessions();
    const history = await adapter.readHistory(session!);
    expect(history.map((e) => e.id)).toEqual([
      "msg-outer-A",
      "8:thread-B:msg-only-threadid-B",
      "msg-matching-A",
      "8:thread-B:msg-trunc-B",
    ]);
    expect(history.find((e) => e.id === "8:thread-B:msg-only-threadid-B")?.context?.threadId).toBe("thread-B");
    expect(history.find((e) => e.id === "8:thread-B:msg-trunc-B")).toMatchObject({
      text: "Truncated B suffix",
      context: { threadId: "thread-B" },
    });

    const stream = new SharedStreamSession({
      title: "Thread A scoped stream",
      publisher: { kind: "custom", sessionId: "thread-A" },
      scope: scopePinnedToA,
    });
    const acceptedIds: string[] = [];
    const droppedByThreadMismatch: string[] = [];
    for (const ev of history) {
      const result = stream.ingest(ev);
      if (result.status === "emitted") {
        acceptedIds.push(ev.id);
      } else if (result.status === "dropped" && result.reason === "thread_mismatch") {
        droppedByThreadMismatch.push(ev.id);
      }
    }
    expect(acceptedIds).toEqual(["msg-outer-A", "msg-matching-A"]);
    expect(droppedByThreadMismatch).toEqual(["8:thread-B:msg-only-threadid-B", "8:thread-B:msg-trunc-B"]);
    const publishedTexts = stream
      .getHostPreviewEvents()
      .map((ev) => (ev.kind === "chat" ? ev.payload.text : ""));
    expect(publishedTexts).toEqual([
      "Native thread A message",
      "Consistent thread A message",
    ]);
  });

  test("Astra 7: crossing MAX_HYDRATION_TOTAL_BYTES fails closed by omitting raw over-cap body and settles deterministically on next poll", async () => {
    const baseText = "BASE|";
    // 4-byte UTF-8 astral emoji repeated past MAX_HYDRATION_TOTAL_BYTES so the byte limit is crossed.
    const emojiCount = Math.ceil(MAX_HYDRATION_TOTAL_BYTES / 4) + 64;
    const hugeEmojiChunk = "🚀".repeat(emojiCount);
    expect(Buffer.byteLength(hugeEmojiChunk, "utf8")).toBeGreaterThan(MAX_HYDRATION_TOTAL_BYTES);

    // Part 1: Tiny base + one huge final chunk + an earlier running item pinning the cursor.
    let pagePolls = 0;
    let continuationCalls = 0;
    const seenAfterPositions: number[] = [];

    const adapter = new T3ThreadAdapter({
      threadId: "synthetic-byte-cap",
      pollIntervalMs: POLL_MS,
      fetcher: async (req) => {
        if (req.itemId === "msg-over-cap") {
          continuationCalls += 1;
          return {
            threadId: "synthetic-byte-cap",
            items: [
              threadItem(2, {
                itemId: "msg-over-cap",
                type: "assistant_message",
                status: "completed",
                text: hugeEmojiChunk,
                textTruncated: false,
                nextTextOffset: null,
              }),
            ],
            hasMore: false,
            nextPosition: null,
          };
        }

        pagePolls += 1;
        const after = req.afterPosition ?? -1;
        seenAfterPositions.push(after);
        const allItems: T3ThreadItem[] = [
          threadItem(1, {
            itemId: "msg-running-pin",
            type: "assistant_message",
            status: pagePolls <= 2 ? "running" : "completed",
            text: pagePolls <= 2 ? "Still running..." : "Pin completed",
          }),
          threadItem(2, {
            itemId: "msg-over-cap",
            type: "assistant_message",
            status: "completed",
            text: baseText,
            textTruncated: true,
            nextTextOffset: baseText.length,
          }),
        ];
        const items = allItems.filter((item) => item.position > after);
        return {
          threadId: "synthetic-byte-cap",
          items,
          hasMore: false,
          nextPosition: items.at(-1)?.position ?? null,
        };
      },
    });

    const [session] = await adapter.discoverSessions();
    const history = await adapter.readHistory(session!);
    expect(history).toHaveLength(2);
    expect(continuationCalls).toBe(1);

    const cappedEvent = history.find((e) => e.id === "msg-over-cap")!;
    expect(cappedEvent.kind).toBe("message");
    if (cappedEvent.kind !== "message") throw new Error("expected message event");

    // Must fail closed by suppressing the over-cap raw body so zero unredacted bytes straddling
    // the 2 MiB boundary can leak before downstream env-literal masking.
    expect(cappedEvent.text).toBe(HYDRATION_TRUNCATION_MARKER);
    expect(cappedEvent.text.includes(baseText)).toBe(false);
    expect(cappedEvent.text.includes("🚀")).toBe(false);
    const publishedBytes = Buffer.byteLength(cappedEvent.text, "utf8");
    expect(publishedBytes).toBeLessThanOrEqual(MAX_HYDRATION_TOTAL_BYTES);
    expect(cappedEvent.text.includes("\uFFFD")).toBe(false);
    expect(Buffer.from(cappedEvent.text, "utf8").toString("utf8")).toBe(cappedEvent.text);

    // Next polls via watch():
    // - Poll 2: running item at pos 1 pins afterPosition=0 so msg-over-cap reappears; must NOT re-fetch
    //   continuation chunks and must NOT re-emit msg-over-cap.
    // - Poll 3: running item at pos 1 completes -> emits ONLY msg-running-pin update, and poll 4 advances
    //   cursor cleanly to 2 (msg-over-cap did NOT pin the cursor indefinitely).
    const live: RawAgentEvent[] = [];
    const errors: Error[] = [];
    const stop = await adapter.watch(
      session!,
      (ev) => live.push(ev),
      (err) => errors.push(err),
    );
    try {
      await until(() => pagePolls >= 4 && live.length >= 1);
      await new Promise((resolve) => setTimeout(resolve, 35));
      expect(errors).toEqual([]);
      expect(continuationCalls).toBe(1);
      expect(seenAfterPositions.slice(0, 4)).toEqual([-1, 0, 0, 2]);
      expect(live).toHaveLength(1);
      expect(live[0]).toMatchObject({ id: "msg-running-pin", text: "Pin completed" });
    } finally {
      stop();
    }

    // Part 2: Exact 2 MiB boundary with textTruncated=false completes WITHOUT omission,
    // while exact 2 MiB with textTruncated=true IS suppressed with the omission marker.
    const exactRemaining = MAX_HYDRATION_TOTAL_BYTES - Buffer.byteLength(baseText, "utf8");
    const exactChunk = "a".repeat(exactRemaining);

    const exactCompleteAdapter = new T3ThreadAdapter({
      threadId: "synthetic-exact-2mib",
      fetcher: async (req) => {
        if (req.itemId === "msg-exact-ok") {
          return {
            threadId: "synthetic-exact-2mib",
            items: [
              threadItem(1, {
                itemId: "msg-exact-ok",
                type: "assistant_message",
                text: exactChunk,
                textTruncated: false,
                nextTextOffset: null,
              }),
            ],
            hasMore: false,
            nextPosition: null,
          };
        }
        if (req.itemId === "msg-exact-more") {
          return {
            threadId: "synthetic-exact-2mib",
            items: [
              threadItem(2, {
                itemId: "msg-exact-more",
                type: "assistant_message",
                text: exactChunk,
                textTruncated: true,
                nextTextOffset: MAX_HYDRATION_TOTAL_BYTES,
              }),
            ],
            hasMore: false,
            nextPosition: null,
          };
        }
        return {
          threadId: "synthetic-exact-2mib",
          items: [
            threadItem(1, {
              itemId: "msg-exact-ok",
              type: "assistant_message",
              text: baseText,
              textTruncated: true,
              nextTextOffset: baseText.length,
            }),
            threadItem(2, {
              itemId: "msg-exact-more",
              type: "assistant_message",
              text: baseText,
              textTruncated: true,
              nextTextOffset: baseText.length,
            }),
          ],
          hasMore: false,
          nextPosition: 2,
        };
      },
    });
    const [exactSession] = await exactCompleteAdapter.discoverSessions();
    const exactHistory = await exactCompleteAdapter.readHistory(exactSession!);
    expect(exactHistory).toHaveLength(2);
    const exactOk = exactHistory[0]!;
    const exactMore = exactHistory[1]!;
    if (exactOk.kind !== "message" || exactMore.kind !== "message") {
      throw new Error("expected message events");
    }
    expect(Buffer.byteLength(exactOk.text, "utf8")).toBe(MAX_HYDRATION_TOTAL_BYTES);
    expect(exactOk.text).not.toBe(HYDRATION_TRUNCATION_MARKER);
    expect(exactMore.text).toBe(HYDRATION_TRUNCATION_MARKER);
    expect(Buffer.byteLength(exactMore.text, "utf8")).toBeLessThanOrEqual(MAX_HYDRATION_TOTAL_BYTES);
  });

  test("Astra R2-1: foreign base item rejects unidentified continuation inheriting outer page thread", async () => {
    // 1. Base item has explicit sourceThreadId: "thread-B" on outer "thread-A", while continuation
    //    omits sourceThreadId/threadId (thus effectively belonging to "thread-A") -> MUST NOT append!
    const unidentifiedContAdapter = new T3ThreadAdapter({
      threadId: "thread-A",
      fetcher: async (req) => {
        if (req.itemId === "shared-id") {
          return {
            threadId: "thread-A",
            items: [
              threadItem(1, {
                itemId: "shared-id",
                type: "assistant_message",
                status: "completed",
                text: " THREAD-A UNIDENTIFIED SUFFIX",
                textTruncated: false,
                nextTextOffset: null,
              }),
            ],
            hasMore: false,
            nextPosition: null,
          };
        }
        return {
          threadId: "thread-A",
          items: [
            threadItem(1, {
              itemId: "shared-id",
              type: "assistant_message",
              status: "completed",
              sourceThreadId: "thread-B",
              text: "Thread B prefix",
              textTruncated: true,
              nextTextOffset: 15,
            }),
          ],
          hasMore: false,
          nextPosition: 1,
        };
      },
    });
    const [unidentifiedSession] = await unidentifiedContAdapter.discoverSessions();
    await expect(unidentifiedContAdapter.readHistory(unidentifiedSession!)).rejects.toThrow(
      /sourceThreadId does not match/i,
    );

    // 2. Same check when base item identifies itself via item.threadId === "thread-B".
    const itemThreadIdAdapter = new T3ThreadAdapter({
      threadId: "thread-A",
      fetcher: async (req) => {
        if (req.itemId === "shared-id") {
          return {
            threadId: "thread-A",
            items: [
              threadItem(1, {
                itemId: "shared-id",
                type: "assistant_message",
                status: "completed",
                text: " OUTER THREAD A CHUNK",
                textTruncated: false,
                nextTextOffset: null,
              }),
            ],
            hasMore: false,
            nextPosition: null,
          };
        }
        return {
          threadId: "thread-A",
          items: [
            threadItem(1, {
              itemId: "shared-id",
              type: "assistant_message",
              status: "completed",
              threadId: "thread-B",
              text: "Thread B prefix",
              textTruncated: true,
              nextTextOffset: 15,
            }),
          ],
          hasMore: false,
          nextPosition: 1,
        };
      },
    });
    const [itemThreadSession] = await itemThreadIdAdapter.discoverSessions();
    await expect(itemThreadIdAdapter.readHistory(itemThreadSession!)).rejects.toThrow(
      /sourceThreadId does not match/i,
    );

    // 3. When continuation contains BOTH an unidentified outer-thread-A chunk AND an explicit
    //    thread-B chunk for the same itemId, selects ONLY the thread-B chunk.
    const mixedContAdapter = new T3ThreadAdapter({
      threadId: "thread-A",
      fetcher: async (req) => {
        if (req.itemId === "shared-id") {
          return {
            threadId: "thread-A",
            items: [
              threadItem(1, {
                itemId: "shared-id",
                type: "assistant_message",
                status: "completed",
                text: " WRONG OUTER A CHUNK",
                textTruncated: false,
                nextTextOffset: null,
              }),
              threadItem(1, {
                itemId: "shared-id",
                type: "assistant_message",
                status: "completed",
                sourceThreadId: "thread-B",
                text: " + exact B suffix",
                textTruncated: false,
                nextTextOffset: null,
              }),
            ],
            hasMore: false,
            nextPosition: null,
          };
        }
        return {
          threadId: "thread-A",
          items: [
            threadItem(1, {
              itemId: "shared-id",
              type: "assistant_message",
              status: "completed",
              sourceThreadId: "thread-B",
              text: "Thread B prefix",
              textTruncated: true,
              nextTextOffset: 15,
            }),
          ],
          hasMore: false,
          nextPosition: 1,
        };
      },
    });
    const [mixedSession] = await mixedContAdapter.discoverSessions();
    const mixedHistory = await mixedContAdapter.readHistory(mixedSession!);
    expect(mixedHistory).toHaveLength(1);
    expect(mixedHistory[0]).toMatchObject({
      id: "8:thread-B:shared-id",
      text: "Thread B prefix + exact B suffix",
      context: { threadId: "thread-B" },
    });
  });

  test("Astra R2-2: same-ID items from different source threads do not overwrite each other or unpin running items", async () => {
    const runningA = threadItem(1, {
      itemId: "shared-1",
      type: "assistant_message",
      status: "running",
      sourceThreadId: "thread-A",
      text: "Thread A still running...",
    });
    const completedB = threadItem(2, {
      itemId: "shared-1",
      type: "assistant_message",
      status: "completed",
      sourceThreadId: "thread-B",
      text: "Thread B already done",
    });
    const completedA = {
      ...runningA,
      status: "completed",
      text: "Thread A finished cleanly",
    };

    // 1. reduceT3ThreadPage: keeps both A and B, disambiguates B's event ID, and pins cursor at 0 until A completes.
    const r1 = reduceT3ThreadPage(
      { threadId: "thread-A", items: [runningA, completedB], hasMore: false, nextPosition: 2 },
      undefined,
      { threadId: "thread-A" },
    );
    expect(r1.updates.map((u) => ({ id: u.event.id, threadId: u.event.context?.threadId }))).toEqual([
      { id: "shared-1", threadId: "thread-A" },
      { id: "8:thread-B:shared-1", threadId: "thread-B" },
    ]);
    expect(r1.nextCursor.afterPosition).toBe(0);

    const r2 = reduceT3ThreadPage(
      { threadId: "thread-A", items: [completedA, completedB], hasMore: false, nextPosition: 2 },
      r1.nextCursor,
      { threadId: "thread-A" },
    );
    expect(r2.updates.map((u) => ({ id: u.event.id, text: u.event.kind === "message" ? u.event.text : "" }))).toEqual([
      { id: "shared-1", text: "Thread A finished cleanly" },
    ]);
    expect(r2.skipped).toBe(1);
    expect(r2.nextCursor.afterPosition).toBe(2);

    // 2. T3IngestState (pinned AND unpinned): B completing does NOT add A to completedIds or unpin A.
    const pinnedIngest = new T3IngestState();
    const p1 = pinnedIngest.ingestPage(
      { thread: { threadId: "thread-A" }, items: [runningA, completedB], hasMore: false, nextPosition: 2 },
      { threadId: "thread-A" },
    );
    expect(p1.updates.map((e) => e.id)).toEqual(["shared-1", "8:thread-B:shared-1"]);
    expect(p1.nextAfterPosition).toBe(0);

    // Repeat poll with A still running must NOT be suppressed as a stale retry because B completed!
    const p2 = pinnedIngest.ingestPage(
      {
        thread: { threadId: "thread-A" },
        items: [{ ...runningA, text: "Thread A still running step 2" }, completedB],
        hasMore: false,
        nextPosition: 2,
      },
      { threadId: "thread-A" },
    );
    expect(p2.updates).toHaveLength(1);
    expect(p2.updates[0]).toMatchObject({ id: "shared-1", text: "Thread A still running step 2" });
    expect(p2.nextAfterPosition).toBe(0);

    const p3 = pinnedIngest.ingestPage(
      { thread: { threadId: "thread-A" }, items: [completedA, completedB], hasMore: false, nextPosition: 2 },
      { threadId: "thread-A" },
    );
    expect(p3.updates).toHaveLength(1);
    expect(p3.updates[0]).toMatchObject({ id: "shared-1", text: "Thread A finished cleanly" });
    expect(p3.nextAfterPosition).toBe(2);

    const unpinnedIngest = new T3IngestState();
    const u1 = unpinnedIngest.ingestPage({
      thread: { threadId: "thread-A" },
      items: [runningA, completedB],
      hasMore: false,
      nextPosition: 2,
    });
    expect(u1.updates.map((e) => e.id)).toEqual(["8:thread-A:shared-1", "8:thread-B:shared-1"]);
    expect(u1.nextAfterPosition).toBe(0);

    // 3. T3ThreadAdapter readHistory + watch: returns both A and B, keeps cursor pinned at 0 until A completes,
    //    and isolates hydration caches for same-itemId truncated messages from different source threads.
    let pollCount = 0;
    const seenAfterPositions: number[] = [];
    const adapter = new T3ThreadAdapter({
      threadId: "thread-A",
      pollIntervalMs: POLL_MS,
      fetcher: async (req) => {
        if (req.itemId === "trunc-shared") {
          return {
            threadId: "thread-A",
            items: [
              threadItem(3, {
                itemId: "trunc-shared",
                type: "assistant_message",
                status: "completed",
                sourceThreadId: "thread-A",
                text: " A-tail",
                textTruncated: false,
                nextTextOffset: null,
              }),
              threadItem(4, {
                itemId: "trunc-shared",
                type: "assistant_message",
                status: "completed",
                sourceThreadId: "thread-B",
                text: " B-tail",
                textTruncated: false,
                nextTextOffset: null,
              }),
            ],
            hasMore: false,
            nextPosition: null,
          };
        }
        pollCount += 1;
        const after = req.afterPosition ?? -1;
        seenAfterPositions.push(after);
        const allItems: T3ThreadItem[] = [
          pollCount <= 2 ? runningA : completedA,
          completedB,
          threadItem(3, {
            itemId: "trunc-shared",
            type: "assistant_message",
            status: "completed",
            sourceThreadId: "thread-A",
            text: "A-head",
            textTruncated: true,
            nextTextOffset: 6,
          }),
          threadItem(4, {
            itemId: "trunc-shared",
            type: "assistant_message",
            status: "completed",
            sourceThreadId: "thread-B",
            text: "B-head",
            textTruncated: true,
            nextTextOffset: 6,
          }),
        ];
        const delta = allItems.filter((it) => it.position > after);
        return {
          threadId: "thread-A",
          items: delta,
          hasMore: false,
          nextPosition: delta.at(-1)?.position ?? null,
        };
      },
    });
    const [session] = await adapter.discoverSessions();
    const history = await adapter.readHistory(session!);
    expect(history).toMatchObject([
      { id: "shared-1", text: "Thread A still running...", context: { threadId: "thread-A" } },
      { id: "8:thread-B:shared-1", text: "Thread B already done", context: { threadId: "thread-B" } },
      { id: "trunc-shared", text: "A-head A-tail", context: { threadId: "thread-A" } },
      { id: "8:thread-B:trunc-shared", text: "B-head B-tail", context: { threadId: "thread-B" } },
    ]);

    const live: RawAgentEvent[] = [];
    const errors: Error[] = [];
    const stop = await adapter.watch(
      session!,
      (ev) => live.push(ev),
      (err) => errors.push(err),
    );
    try {
      await until(() => pollCount >= 4 && live.length >= 1);
      await new Promise((resolve) => setTimeout(resolve, 35));
      expect(errors).toEqual([]);
      // Poll 1 (-1) -> pinned at 0 for runningA -> Poll 2 (0, still running) -> Poll 3 (0, completes) -> Poll 4 (4)
      expect(seenAfterPositions.slice(0, 4)).toEqual([-1, 0, 0, 4]);
      expect(live).toHaveLength(1);
      expect(live[0]).toMatchObject({
        id: "shared-1",
        text: "Thread A finished cleanly",
        context: { threadId: "thread-A" },
      });
    } finally {
      stop();
    }
  });

  test("Astra R2-3: rejected identity conflict does not enter completedIds or suppress a later valid item with the same ID", async () => {
    const conflictingTerminal = threadItem(1, {
      itemId: "reused-id",
      type: "assistant_message",
      status: "completed",
      sourceThreadId: "thread-A",
      threadId: "thread-B",
      text: "Conflicting terminal payload",
    });
    const conflictingRunning = threadItem(2, {
      itemId: "conflict-run-id",
      type: "assistant_message",
      status: "running",
      sourceThreadId: "thread-A",
      threadId: "thread-B",
      text: "Conflicting running payload",
    });
    const validRunning = threadItem(3, {
      itemId: "reused-id",
      type: "assistant_message",
      status: "running",
      sourceThreadId: "thread-A",
      text: "Valid running item",
    });
    const validCompleted = {
      ...validRunning,
      status: "completed",
      text: "Valid completed item",
    };

    // 1. T3IngestState: conflicting terminal & running items advance highWaterMark without mutating
    //    completedIds or runningPositions, so the later valid running item with the same ID emits cleanly.
    const ingest = new T3IngestState();
    const res1 = ingest.ingestPage(
      {
        thread: { threadId: "thread-A" },
        items: [conflictingTerminal, conflictingRunning],
        hasMore: false,
        nextPosition: 2,
      },
      { threadId: "thread-A" },
    );
    expect(res1.updates).toEqual([]);
    expect(res1.nextAfterPosition).toBe(2);

    const res2 = ingest.ingestPage(
      {
        thread: { threadId: "thread-A" },
        items: [validRunning],
        hasMore: false,
        nextPosition: 3,
      },
      { threadId: "thread-A" },
    );
    expect(res2.updates).toHaveLength(1);
    expect(res2.updates[0]).toMatchObject({
      id: "reused-id",
      text: "Valid running item",
      context: { threadId: "thread-A" },
    });
    expect(res2.nextAfterPosition).toBe(2);

    const res3 = ingest.ingestPage(
      {
        thread: { threadId: "thread-A" },
        items: [validCompleted],
        hasMore: false,
        nextPosition: 3,
      },
      { threadId: "thread-A" },
    );
    expect(res3.updates).toHaveLength(1);
    expect(res3.updates[0]).toMatchObject({
      id: "reused-id",
      text: "Valid completed item",
    });
    expect(res3.nextAfterPosition).toBe(3);

    // 2. reduceT3ThreadPage: conflicting running item does not pin cursor, and conflicting terminal item
    //    cannot overwrite a valid running item on the same page.
    const r1 = reduceT3ThreadPage(
      {
        threadId: "thread-A",
        items: [conflictingRunning, validRunning, conflictingTerminal],
        hasMore: false,
        nextPosition: 3,
      },
      undefined,
      { threadId: "thread-A" },
    );
    expect(r1.updates.map((u) => u.event.id)).toEqual(["reused-id"]);
    expect(r1.nextCursor.afterPosition).toBe(2);

    // 3. T3ThreadAdapter: conflicting items neither pin cursor nor corrupt valid items.
    let polls = 0;
    const seenAfters: number[] = [];
    const adapter = new T3ThreadAdapter({
      threadId: "thread-A",
      pollIntervalMs: POLL_MS,
      fetcher: async (req) => {
        polls += 1;
        const after = req.afterPosition ?? -1;
        seenAfters.push(after);
        const all =
          polls === 1
            ? [conflictingTerminal, conflictingRunning]
            : polls === 2
              ? [conflictingTerminal, conflictingRunning, validRunning]
              : [conflictingTerminal, conflictingRunning, validCompleted];
        const delta = all.filter((it) => it.position > after);
        return {
          threadId: "thread-A",
          items: delta,
          hasMore: false,
          nextPosition: delta.at(-1)?.position ?? null,
        };
      },
    });
    const [session] = await adapter.discoverSessions();
    const history = await adapter.readHistory(session!);
    expect(history).toEqual([]);

    const live: RawAgentEvent[] = [];
    const errors: Error[] = [];
    const stop = await adapter.watch(
      session!,
      (ev) => live.push(ev),
      (err) => errors.push(err),
    );
    try {
      await until(() => polls >= 4 && live.length >= 2);
      await new Promise((resolve) => setTimeout(resolve, 35));
      expect(errors).toEqual([]);
      expect(seenAfters.slice(0, 4)).toEqual([-1, 2, 2, 3]);
      expect(live).toMatchObject([
        { id: "reused-id", text: "Valid running item" },
        { id: "reused-id", text: "Valid completed item" },
      ]);
    } finally {
      stop();
    }
  });

  test("Astra R2-4: status-only running->completed + hydration transition of a pre-share item emits nothing", async () => {
    const oldTs = "2024-01-01T00:00:00.000Z";
    const sinceTs = Date.parse("2024-01-01T00:05:00.000Z");
    const newTs = "2024-01-01T00:10:00.000Z";
    const baseText = "PRE-SHARE-PREFIX|";
    const totalPages = MAX_TEXT_CONTINUATION_PAGES + 1; // 33 pages to also verify multi-poll suppression
    const chunks = Array.from({ length: totalPages }, (_, i) => `[old-${i + 1}]`);
    const offsets: number[] = [baseText.length];
    for (const chunk of chunks) offsets.push(offsets.at(-1)! + chunk.length);

    // 1. With sinceTs set: Poll 1 sees old running truncated item, Poll 2 still running,
    //    Poll 3 transitions status running->completed with SAME timestamp/prefix/offset and hydrates
    //    across Polls 3 & 4 -> callback must receive NOTHING for it (only a later post-sinceTs message).
    let pollsWithSince = 0;
    const withSinceAdapter = new T3ThreadAdapter({
      threadId: "synthetic-status-only-since",
      pollIntervalMs: POLL_MS,
      sinceTs,
      fetcher: async (req) => {
        if (req.itemId === "old-running-trunc") {
          const offset = req.textOffset ?? -1;
          const idx = offsets.indexOf(offset);
          const isLast = idx === totalPages - 1;
          return {
            threadId: "synthetic-status-only-since",
            items: [
              threadItem(1, {
                itemId: "old-running-trunc",
                type: "assistant_message",
                status: "completed",
                updatedAt: oldTs,
                text: chunks[idx]!,
                textTruncated: !isLast,
                nextTextOffset: isLast ? null : offsets[idx + 1]!,
              }),
            ],
            hasMore: false,
            nextPosition: null,
          };
        }
        pollsWithSince += 1;
        const after = req.afterPosition ?? -1;
        const all: T3ThreadItem[] = [
          threadItem(1, {
            itemId: "old-running-trunc",
            type: "assistant_message",
            status: pollsWithSince <= 2 ? "running" : "completed",
            updatedAt: oldTs,
            text: baseText,
            textTruncated: true,
            nextTextOffset: offsets[0]!,
          }),
        ];
        if (pollsWithSince >= 5) {
          all.push(
            threadItem(2, {
              itemId: "live-after-share",
              type: "assistant_message",
              status: "completed",
              updatedAt: newTs,
              text: "Genuine post-share message",
            }),
          );
        }
        const delta = all.filter((it) => it.position > after);
        return {
          threadId: "synthetic-status-only-since",
          items: delta,
          hasMore: false,
          nextPosition: delta.at(-1)?.position ?? null,
        };
      },
    });
    const [sinceSession] = await withSinceAdapter.discoverSessions();
    const sinceEvents: RawAgentEvent[] = [];
    const sinceErrors: Error[] = [];
    const stopSince = await withSinceAdapter.watch(
      sinceSession!,
      (ev) => sinceEvents.push(ev),
      (err) => sinceErrors.push(err),
    );
    try {
      await until(() => pollsWithSince >= 6 && sinceEvents.length >= 1, 2000);
      await new Promise((resolve) => setTimeout(resolve, 35));
      expect(sinceErrors).toEqual([]);
      expect(sinceEvents).toHaveLength(1);
      expect(sinceEvents[0]).toMatchObject({
        id: "live-after-share",
        text: "Genuine post-share message",
      });
    } finally {
      stopSince();
    }

    // 2. Fresh watch WITHOUT sinceTs: Poll 1 sees running truncated item, Poll 2 completes with
    //    same timestamp/prefix/offset and hydrates in 1 chunk -> callback receives NOTHING.
    let pollsNoSince = 0;
    const noSinceAdapter = new T3ThreadAdapter({
      threadId: "synthetic-status-only-nosince",
      pollIntervalMs: POLL_MS,
      fetcher: async (req) => {
        if (req.itemId === "old-running-1chunk") {
          return {
            threadId: "synthetic-status-only-nosince",
            items: [
              threadItem(1, {
                itemId: "old-running-1chunk",
                type: "assistant_message",
                status: "completed",
                updatedAt: oldTs,
                text: "SECRET-PRE-SHARE-TAIL",
                textTruncated: false,
                nextTextOffset: null,
              }),
            ],
            hasMore: false,
            nextPosition: null,
          };
        }
        pollsNoSince += 1;
        const after = req.afterPosition ?? -1;
        const item = threadItem(1, {
          itemId: "old-running-1chunk",
          type: "assistant_message",
          status: pollsNoSince === 1 ? "running" : "completed",
          updatedAt: oldTs,
          text: baseText,
          textTruncated: true,
          nextTextOffset: baseText.length,
        });
        const delta = item.position > after ? [item] : [];
        return {
          threadId: "synthetic-status-only-nosince",
          items: delta,
          hasMore: false,
          nextPosition: delta.at(-1)?.position ?? null,
        };
      },
    });
    const [noSinceSession] = await noSinceAdapter.discoverSessions();
    const noSinceEvents: RawAgentEvent[] = [];
    const noSinceErrors: Error[] = [];
    const stopNoSince = await noSinceAdapter.watch(
      noSinceSession!,
      (ev) => noSinceEvents.push(ev),
      (err) => noSinceErrors.push(err),
    );
    try {
      await until(() => pollsNoSince >= 3);
      await new Promise((resolve) => setTimeout(resolve, 35));
      expect(noSinceErrors).toEqual([]);
      expect(noSinceEvents).toEqual([]);
    } finally {
      stopNoSince();
    }

    // 3. When a pre-share running item genuinely advances updatedAt on completion, it IS emitted.
    let pollsUpdated = 0;
    const updatedAdapter = new T3ThreadAdapter({
      threadId: "synthetic-status-updated-ts",
      pollIntervalMs: POLL_MS,
      sinceTs,
      fetcher: async (req) => {
        if (req.itemId === "active-running-trunc") {
          return {
            threadId: "synthetic-status-updated-ts",
            items: [
              threadItem(1, {
                itemId: "active-running-trunc",
                type: "assistant_message",
                status: "completed",
                updatedAt: newTs,
                text: "LIVE-TAIL",
                textTruncated: false,
                nextTextOffset: null,
              }),
            ],
            hasMore: false,
            nextPosition: null,
          };
        }
        pollsUpdated += 1;
        const after = req.afterPosition ?? -1;
        const item = threadItem(1, {
          itemId: "active-running-trunc",
          type: "assistant_message",
          status: pollsUpdated === 1 ? "running" : "completed",
          updatedAt: pollsUpdated === 1 ? oldTs : newTs,
          text: baseText,
          textTruncated: true,
          nextTextOffset: baseText.length,
        });
        const delta = item.position > after ? [item] : [];
        return {
          threadId: "synthetic-status-updated-ts",
          items: delta,
          hasMore: false,
          nextPosition: delta.at(-1)?.position ?? null,
        };
      },
    });
    const [updatedSession] = await updatedAdapter.discoverSessions();
    const updatedEvents: RawAgentEvent[] = [];
    const stopUpdated = await updatedAdapter.watch(updatedSession!, (ev) => updatedEvents.push(ev));
    try {
      await until(() => pollsUpdated >= 3 && updatedEvents.length >= 1);
      expect(updatedEvents).toHaveLength(1);
      expect(updatedEvents[0]).toMatchObject({
        id: "active-running-trunc",
        text: `${baseText}LIVE-TAIL`,
      });
    } finally {
      stopUpdated();
    }
  });

  test("Astra R2-5: exact 2 MiB message with a final 4-byte emoji split across chunk boundaries is NOT truncated", async () => {
    const rocket = "🚀"; // U+1F680 -> UTF-16 "\uD83D\uDE80" -> 4 UTF-8 bytes
    const highSurrogate = rocket[0]!; // 3 UTF-8 bytes alone (U+FFFD)
    const lowSurrogate = rocket[1]!; // 3 UTF-8 bytes alone (U+FFFD)

    // Total message = (2 MiB - 4) ASCII bytes + "🚀" (4 bytes) = exact 2 MiB (2,097,152 bytes).
    // Split across base + chunk 1 + chunk 2 so chunk 1 ends with highSurrogate and chunk 2 starts with lowSurrogate.
    const prefixAscii = "a".repeat(MAX_HYDRATION_TOTAL_BYTES - 4);
    const basePart = prefixAscii.slice(0, 1024);
    const midPart = prefixAscii.slice(1024) + highSurrogate;
    const finalPart = lowSurrogate;

    // Confirm naive independent UTF-8 byte sum would wrongly exceed 2 MiB by 2 bytes!
    expect(
      Buffer.byteLength(basePart, "utf8") +
        Buffer.byteLength(midPart, "utf8") +
        Buffer.byteLength(finalPart, "utf8"),
    ).toBe(MAX_HYDRATION_TOTAL_BYTES + 2);
    expect(Buffer.byteLength(basePart + midPart + finalPart, "utf8")).toBe(MAX_HYDRATION_TOTAL_BYTES);

    const exactSplitAdapter = new T3ThreadAdapter({
      threadId: "synthetic-split-surrogate-2mib",
      fetcher: async (req) => {
        if (req.itemId === "msg-exact-split-emoji") {
          if (req.textOffset === basePart.length) {
            return {
              threadId: "synthetic-split-surrogate-2mib",
              items: [
                threadItem(1, {
                  itemId: "msg-exact-split-emoji",
                  type: "assistant_message",
                  status: "completed",
                  text: midPart,
                  textTruncated: true,
                  nextTextOffset: basePart.length + midPart.length,
                }),
              ],
              hasMore: false,
              nextPosition: null,
            };
          }
          if (req.textOffset === basePart.length + midPart.length) {
            return {
              threadId: "synthetic-split-surrogate-2mib",
              items: [
                threadItem(1, {
                  itemId: "msg-exact-split-emoji",
                  type: "assistant_message",
                  status: "completed",
                  text: finalPart,
                  textTruncated: false,
                  nextTextOffset: null,
                }),
              ],
              hasMore: false,
              nextPosition: null,
            };
          }
          throw new Error(`Unexpected offset ${req.textOffset}`);
        }
        return {
          threadId: "synthetic-split-surrogate-2mib",
          items: [
            threadItem(1, {
              itemId: "msg-exact-split-emoji",
              type: "assistant_message",
              status: "completed",
              text: basePart,
              textTruncated: true,
              nextTextOffset: basePart.length,
            }),
          ],
          hasMore: false,
          nextPosition: 1,
        };
      },
    });
    const [exactSplitSession] = await exactSplitAdapter.discoverSessions();
    const history = await exactSplitAdapter.readHistory(exactSplitSession!);
    expect(history).toHaveLength(1);
    const ev = history[0]!;
    expect(ev.kind).toBe("message");
    if (ev.kind !== "message") throw new Error("expected message event");
    expect(ev.text.endsWith(HYDRATION_TRUNCATION_MARKER)).toBe(false);
    expect(ev.text.endsWith(rocket)).toBe(true);
    expect(ev.text.includes("\uFFFD")).toBe(false);
    expect(Buffer.byteLength(ev.text, "utf8")).toBe(MAX_HYDRATION_TOTAL_BYTES);
    expect(Buffer.from(ev.text, "utf8").toString("utf8")).toBe(ev.text);

    // Also verify when an over-budget message splits a surrogate pair right at the cap boundary,
    // over-cap suppression omits raw content cleanly with no dangling surrogate or U+FFFD.
    const markerBytes = Buffer.byteLength(HYDRATION_TRUNCATION_MARKER, "utf8");
    const maxContentBytes = MAX_HYDRATION_TOTAL_BYTES - markerBytes;
    const overPrefix = "b".repeat(maxContentBytes - 4) + highSurrogate;
    const overTail = lowSurrogate + "X".repeat(256);
    const overSplitAdapter = new T3ThreadAdapter({
      threadId: "synthetic-over-split-surrogate",
      fetcher: async (req) => {
        if (req.itemId === "msg-over-split-emoji") {
          return {
            threadId: "synthetic-over-split-surrogate",
            items: [
              threadItem(1, {
                itemId: "msg-over-split-emoji",
                type: "assistant_message",
                status: "completed",
                text: overTail,
                textTruncated: false,
                nextTextOffset: null,
              }),
            ],
            hasMore: false,
            nextPosition: null,
          };
        }
        return {
          threadId: "synthetic-over-split-surrogate",
          items: [
            threadItem(1, {
              itemId: "msg-over-split-emoji",
              type: "assistant_message",
              status: "completed",
              text: overPrefix,
              textTruncated: true,
              nextTextOffset: overPrefix.length,
            }),
          ],
          hasMore: false,
          nextPosition: 1,
        };
      },
    });
    const [overSplitSession] = await overSplitAdapter.discoverSessions();
    const overHistory = await overSplitAdapter.readHistory(overSplitSession!);
    expect(overHistory).toHaveLength(1);
    const overEv = overHistory[0]!;
    if (overEv.kind !== "message") throw new Error("expected message event");
    expect(overEv.text).toBe(HYDRATION_TRUNCATION_MARKER);
    expect(overEv.text.includes("\uFFFD")).toBe(false);
    expect(Buffer.byteLength(overEv.text, "utf8")).toBeLessThanOrEqual(MAX_HYDRATION_TOTAL_BYTES);
  });

  test("Astra R2-6: sparse even positions (>5,000 running) do not pin replay cursor on nonexistent odd positions", async () => {
    const totalRunning = MAX_TRACKED_ITEMS_PER_THREAD + 2; // 5,002 running items at even positions 2, 4, ..., 10004
    const maxPos = totalRunning * 2; // 10004
    const overflowPos1 = (MAX_TRACKED_ITEMS_PER_THREAD + 1) * 2; // 10002
    const overflowPos2 = maxPos; // 10004
    const runningItems: T3ThreadItem[] = Array.from({ length: totalRunning }, (_, idx) => {
      const pos = (idx + 1) * 2;
      return threadItem(pos, {
        itemId: `sparse-even-${pos}`,
        type: "assistant_message",
        status: "running",
        text: `Sparse running ${pos}`,
      });
    });
    const completedAll = runningItems.map((item) => ({
      ...item,
      status: "completed",
      text: `Sparse done ${item.position}`,
    }));

    // 1. reduceT3ThreadPage: all 5,002 even items completing in one poll advances cleanly to 10004
    //    (never stuck on nonexistent odd position 10003!).
    const r1 = reduceT3ThreadPage(
      { threadId: "synthetic-sparse-reduce", items: runningItems, hasMore: false, nextPosition: maxPos },
      undefined,
      { threadId: "synthetic-sparse-reduce" },
    );
    expect(r1.nextCursor.unresolvedFloor).toBe(overflowPos1);
    expect(r1.nextCursor.unresolvedCeiling).toBe(overflowPos2);
    expect(r1.nextCursor.afterPosition).toBe(1);

    const r2 = reduceT3ThreadPage(
      { threadId: "synthetic-sparse-reduce", items: completedAll, hasMore: false, nextPosition: maxPos },
      r1.nextCursor,
      { threadId: "synthetic-sparse-reduce" },
    );
    expect(r2.nextCursor.unresolvedFloor).toBeUndefined();
    expect(r2.nextCursor.unresolvedCeiling).toBeUndefined();
    expect(r2.nextCursor.afterPosition).toBe(maxPos);

    // Partial completion omitting 10004 pins at 10003 (before 10004), then completing 10004 advances to 10004.
    const rPartial = reduceT3ThreadPage(
      {
        threadId: "synthetic-sparse-reduce",
        items: completedAll.slice(0, -1),
        hasMore: false,
        nextPosition: maxPos,
      },
      r1.nextCursor,
      { threadId: "synthetic-sparse-reduce" },
    );
    expect(rPartial.nextCursor.unresolvedFloor).toBe(overflowPos2);
    expect(rPartial.nextCursor.unresolvedCeiling).toBeUndefined();
    expect(rPartial.nextCursor.afterPosition).toBe(overflowPos2 - 1);

    const rFinal = reduceT3ThreadPage(
      {
        threadId: "synthetic-sparse-reduce",
        items: [completedAll.at(-1)!],
        hasMore: false,
        nextPosition: maxPos,
      },
      rPartial.nextCursor,
      { threadId: "synthetic-sparse-reduce" },
    );
    expect(rFinal.nextCursor.unresolvedFloor).toBeUndefined();
    expect(rFinal.nextCursor.afterPosition).toBe(maxPos);

    // 2. T3IngestState: advances cleanly to 10004 once all 5,002 sparse even items complete.
    const ingest = new T3IngestState();
    const i1 = ingest.ingestPage(
      { thread: { threadId: "synthetic-sparse-ingest" }, items: runningItems, hasMore: false, nextPosition: maxPos },
      { threadId: "synthetic-sparse-ingest" },
    );
    expect(i1.nextAfterPosition).toBe(1);
    const i2 = ingest.ingestPage(
      { thread: { threadId: "synthetic-sparse-ingest" }, items: completedAll, hasMore: false, nextPosition: maxPos },
      { threadId: "synthetic-sparse-ingest" },
    );
    expect(i2.nextAfterPosition).toBe(maxPos);

    // 3. T3ThreadAdapter: watch advances afterPosition directly to 10004 after all sparse even items complete.
    let polls = 0;
    const seenAfters: number[] = [];
    const postItem = threadItem(maxPos + 2, {
      itemId: "sparse-post-recovery",
      type: "assistant_message",
      status: "completed",
      text: "After sparse recovery",
    });
    const adapter = new T3ThreadAdapter({
      threadId: "synthetic-sparse-adapter",
      pollIntervalMs: POLL_MS,
      fetcher: async (req) => {
        polls += 1;
        const after = req.afterPosition ?? -1;
        seenAfters.push(after);
        if (polls === 1) {
          return {
            threadId: "synthetic-sparse-adapter",
            items: runningItems,
            hasMore: false,
            nextPosition: maxPos,
          };
        }
        if (polls === 2) {
          const delta = completedAll.filter((it) => it.position > after);
          return {
            threadId: "synthetic-sparse-adapter",
            items: delta,
            hasMore: false,
            nextPosition: maxPos,
          };
        }
        const delta = [postItem].filter((it) => it.position > after);
        return {
          threadId: "synthetic-sparse-adapter",
          items: delta,
          hasMore: false,
          nextPosition: delta.at(-1)?.position ?? null,
        };
      },
    });
    const [session] = await adapter.discoverSessions();
    const history = await adapter.readHistory(session!);
    expect(history).toHaveLength(totalRunning);

    const live: RawAgentEvent[] = [];
    const errors: Error[] = [];
    const stop = await adapter.watch(
      session!,
      (ev) => live.push(ev),
      (err) => errors.push(err),
    );
    try {
      await until(() => polls >= 3 && live.some((e) => e.id === "sparse-post-recovery"), 2000);
      expect(errors).toEqual([]);
      expect(seenAfters.slice(0, 3)).toEqual([-1, 1, maxPos]);
      expect(live.find((e) => e.id === "sparse-post-recovery")).toMatchObject({
        id: "sparse-post-recovery",
        text: "After sparse recovery",
      });
    } finally {
      stop();
    }
  });

  test("Astra R3-1: continuation chunk with matching ID and thread ID but mismatched item type is rejected and never published as chat", async () => {
    const threadId = "synthetic-cont-type-check";
    const basePage: T3ThreadReadResult = {
      threadId,
      items: [
        threadItem(1, {
          itemId: "shared-item-1",
          type: "assistant_message",
          status: "completed",
          sourceThreadId: threadId,
          text: "Assistant prefix",
          textTruncated: true,
          nextTextOffset: 16,
        }),
      ],
      hasMore: false,
      nextPosition: 1,
    };

    // 1. Continuation returns a command_execution item with matching itemId and sourceThreadId.
    const cmdContFetcher: T3ThreadFetcher = async (req) => {
      if (req.itemId === "shared-item-1") {
        return {
          threadId,
          items: [
            threadItem(1, {
              itemId: "shared-item-1",
              type: "command_execution",
              status: "completed",
              sourceThreadId: threadId,
              text: "$ echo synthetic\nSYNTHETIC_TOOL_STDOUT_NEVER_CHAT",
              textTruncated: false,
              nextTextOffset: null,
            }),
          ],
          hasMore: false,
          nextPosition: null,
        };
      }
      return basePage;
    };

    const historyAdapter = new T3ThreadAdapter({ threadId, fetcher: cmdContFetcher });
    const [historySession] = await historyAdapter.discoverSessions();
    await expect(historyAdapter.readHistory(historySession!)).rejects.toThrow(
      /continuation chunk type does not match/i,
    );

    const watchEvents: RawAgentEvent[] = [];
    const watchErrors: Error[] = [];
    const watchAdapter = new T3ThreadAdapter({
      threadId,
      pollIntervalMs: POLL_MS,
      fetcher: cmdContFetcher,
    });
    const [watchSession] = await watchAdapter.discoverSessions();
    await expect(
      watchAdapter.watch(
        watchSession!,
        (ev) => watchEvents.push(ev),
        (err) => watchErrors.push(err),
      ),
    ).rejects.toThrow(/continuation chunk type does not match/i);
    expect(watchEvents).toEqual([]);

    // 2. Continuation returning user_message for an assistant_message base item also fails closed.
    const roleMismatchAdapter = new T3ThreadAdapter({
      threadId,
      fetcher: async (req) => {
        if (req.itemId === "shared-item-1") {
          return {
            threadId,
            items: [
              threadItem(1, {
                itemId: "shared-item-1",
                type: "user_message",
                status: "completed",
                sourceThreadId: threadId,
                text: " WRONG ROLE TEXT",
                textTruncated: false,
                nextTextOffset: null,
              }),
            ],
            hasMore: false,
            nextPosition: null,
          };
        }
        return basePage;
      },
    });
    const [roleSession] = await roleMismatchAdapter.discoverSessions();
    await expect(roleMismatchAdapter.readHistory(roleSession!)).rejects.toThrow(
      /continuation chunk type does not match/i,
    );

    // 3. When continuation contains BOTH a command_execution AND a matching assistant_message
    //    with the same itemId and sourceThreadId, selects ONLY the assistant_message chunk.
    const mixedTypeAdapter = new T3ThreadAdapter({
      threadId,
      fetcher: async (req) => {
        if (req.itemId === "shared-item-1") {
          return {
            threadId,
            items: [
              threadItem(1, {
                itemId: "shared-item-1",
                type: "command_execution",
                status: "completed",
                sourceThreadId: threadId,
                text: "$ echo synthetic\nSYNTHETIC_TOOL_STDOUT_NEVER_CHAT",
                textTruncated: false,
                nextTextOffset: null,
              }),
              threadItem(1, {
                itemId: "shared-item-1",
                type: "assistant_message",
                status: "completed",
                sourceThreadId: threadId,
                text: " + valid assistant suffix",
                textTruncated: false,
                nextTextOffset: null,
              }),
            ],
            hasMore: false,
            nextPosition: null,
          };
        }
        return basePage;
      },
    });
    const [mixedSession] = await mixedTypeAdapter.discoverSessions();
    const mixedHistory = await mixedTypeAdapter.readHistory(mixedSession!);
    expect(mixedHistory).toHaveLength(1);
    expect(mixedHistory[0]).toMatchObject({
      id: "shared-item-1",
      kind: "message",
      role: "assistant",
      text: "Assistant prefix + valid assistant suffix",
    });
  });

  test("Astra R3-2: T3IngestState retains completion markers across 5,001+ items so stale running replays never emit or rewind cursor", () => {
    // 1. Exact Astra repro: ingest 5,001 completed messages (positions 0..5000), then replay an
    //    older running revision of message 0. Must emit 0 updates and preserve nextAfterPosition=5000.
    const ingest = new T3IngestState();
    const thread = { threadId: "synthetic-completed-retention" };
    const count = MAX_TRACKED_ITEMS_PER_THREAD + 1; // 5001 (positions 0..5000)
    const completedItems: T3ThreadItem[] = Array.from({ length: count }, (_, pos) =>
      threadItem(pos, {
        itemId: `msg-${pos}`,
        type: "assistant_message",
        status: "completed",
        text: `Final message ${pos}`,
      }),
    );

    const first = ingest.ingestPage(
      {
        thread,
        items: completedItems,
        hasMore: false,
        nextPosition: count - 1,
      },
      { threadId: thread.threadId },
    );
    expect(first.updates).toHaveLength(count);
    expect(first.nextAfterPosition).toBe(count - 1);

    const staleRunning = ingest.ingestPage(
      {
        thread,
        items: [
          threadItem(0, {
            itemId: "msg-0",
            type: "assistant_message",
            status: "running",
            text: "Stale partial draft 0",
          }),
        ],
        hasMore: false,
        nextPosition: 0,
      },
      { threadId: thread.threadId },
    );
    expect(staleRunning.updates).toEqual([]);
    expect(staleRunning.skipped).toBe(1);
    expect(staleRunning.nextAfterPosition).toBe(count - 1);

    // Stale truncated completed snapshot of msg-0 must also be ignored without rewinding cursor.
    const staleTruncated = ingest.ingestPage(
      {
        thread,
        items: [
          threadItem(0, {
            itemId: "msg-0",
            type: "assistant_message",
            status: "completed",
            text: "Final",
            textTruncated: true,
            nextTextOffset: 5,
          }),
        ],
        hasMore: false,
        nextPosition: 0,
      },
      { threadId: thread.threadId },
    );
    expect(staleTruncated.updates).toEqual([]);
    expect(staleTruncated.skipped).toBe(1);
    expect(staleTruncated.nextAfterPosition).toBe(count - 1);

    // 2. Crossing MAX_REPLAY_WINDOW_REVISIONS (10,001 completed messages, positions 0..10000):
    //    both the evicted oldest item (pos 0, caught via prunedThroughPosition) and the oldest
    //    retained item (pos 1, still in completedPositions) reject stale running replays.
    const overCapIngest = new T3IngestState();
    const overCapThread = { threadId: "synthetic-completed-overcap" };
    const overCapCount = MAX_REPLAY_WINDOW_REVISIONS + 1; // 10001 (positions 0..10000)
    const overCapItems: T3ThreadItem[] = Array.from({ length: overCapCount }, (_, pos) =>
      threadItem(pos, {
        itemId: `overcap-${pos}`,
        type: "assistant_message",
        status: "completed",
        text: `Settled ${pos}`,
      }),
    );

    const overFirst = overCapIngest.ingestPage(
      {
        thread: overCapThread,
        items: overCapItems,
        hasMore: false,
        nextPosition: overCapCount - 1,
      },
      { threadId: overCapThread.threadId },
    );
    expect(overFirst.updates).toHaveLength(overCapCount);
    expect(overFirst.nextAfterPosition).toBe(overCapCount - 1);

    const staleEvictedAndRetained = overCapIngest.ingestPage(
      {
        thread: overCapThread,
        items: [
          threadItem(0, {
            itemId: "overcap-0",
            type: "assistant_message",
            status: "running",
            text: "Stale evicted partial 0",
          }),
          threadItem(1, {
            itemId: "overcap-1",
            type: "assistant_message",
            status: "running",
            text: "Stale retained partial 1",
          }),
        ],
        hasMore: false,
        nextPosition: 1,
      },
      { threadId: overCapThread.threadId },
    );
    expect(staleEvictedAndRetained.updates).toEqual([]);
    expect(staleEvictedAndRetained.skipped).toBe(2);
    expect(staleEvictedAndRetained.nextAfterPosition).toBe(overCapCount - 1);

    // 3. Non-baseline completed item (e.g., empty completed message at pos 0) followed by 5,000
    //    completed messages still rejects a stale running replay of pos 0 without rewinding cursor.
    const nonBaselineIngest = new T3IngestState();
    const nonBaselineThread = { threadId: "synthetic-nonbaseline-completed" };
    const nonBaselineItems: T3ThreadItem[] = [
      threadItem(0, {
        itemId: "empty-0",
        type: "assistant_message",
        status: "completed",
        text: "",
      }),
      ...Array.from({ length: MAX_TRACKED_ITEMS_PER_THREAD }, (_, idx) => {
        const pos = idx + 1;
        return threadItem(pos, {
          itemId: `normal-${pos}`,
          type: "assistant_message",
          status: "completed",
          text: `Normal message ${pos}`,
        });
      }),
    ];
    const nbFirst = nonBaselineIngest.ingestPage(
      {
        thread: nonBaselineThread,
        items: nonBaselineItems,
        hasMore: false,
        nextPosition: MAX_TRACKED_ITEMS_PER_THREAD,
      },
      { threadId: nonBaselineThread.threadId },
    );
    expect(nbFirst.updates).toHaveLength(MAX_TRACKED_ITEMS_PER_THREAD);
    expect(nbFirst.nextAfterPosition).toBe(MAX_TRACKED_ITEMS_PER_THREAD);

    const nbStale = nonBaselineIngest.ingestPage(
      {
        thread: nonBaselineThread,
        items: [
          threadItem(0, {
            itemId: "empty-0",
            type: "assistant_message",
            status: "running",
            text: "Stale draft before clear",
          }),
        ],
        hasMore: false,
        nextPosition: 0,
      },
      { threadId: nonBaselineThread.threadId },
    );
    expect(nbStale.updates).toEqual([]);
    expect(nbStale.skipped).toBe(1);
    expect(nbStale.nextAfterPosition).toBe(MAX_TRACKED_ITEMS_PER_THREAD);
  });

  test("Astra R4-1: pre-share truncated running item completing inline with unchanged updatedAt emits nothing, while genuine edits still emit", async () => {
    const createdTs = "2024-01-01T00:00:00.000Z";
    const oldTs = "2024-01-01T00:01:00.000Z";
    const sinceTs = Date.parse("2024-01-01T00:05:00.000Z");
    const newTs = "2024-01-01T00:10:00.000Z";
    const prefix = "PRE-SHARE-PREFIX|";
    const fullInlineText = `${prefix}FULL-PRE-SHARE-INLINE-BODY`;

    // 1. Fresh watch (without sinceTs): Poll 1 sees running truncated item, Poll 2 completes inline
    //    (textTruncated: false, no continuation fetch) with unchanged updatedAt -> zero events emitted.
    let pollsInline = 0;
    let continuationFetches = 0;
    const inlineAdapter = new T3ThreadAdapter({
      threadId: "synthetic-inline-nosince",
      pollIntervalMs: POLL_MS,
      fetcher: async (req) => {
        if (req.itemId !== undefined) {
          continuationFetches += 1;
          throw new Error("Unexpected continuation fetch on inline completion");
        }
        pollsInline += 1;
        const after = req.afterPosition ?? -1;
        const all: T3ThreadItem[] = [
          threadItem(1, {
            itemId: "inline-pre-1",
            type: "assistant_message",
            status: pollsInline === 1 ? "running" : "completed",
            createdAt: createdTs,
            updatedAt: oldTs,
            text: pollsInline === 1 ? prefix : fullInlineText,
            textTruncated: pollsInline === 1,
            nextTextOffset: pollsInline === 1 ? prefix.length : null,
          }),
        ];
        if (pollsInline >= 3) {
          all.push(
            threadItem(2, {
              itemId: "post-share-1",
              type: "assistant_message",
              status: "completed",
              createdAt: newTs,
              updatedAt: newTs,
              text: "Genuine post-share message",
            }),
          );
        }
        const delta = all.filter((it) => it.position > after);
        return {
          threadId: "synthetic-inline-nosince",
          items: delta,
          hasMore: false,
          nextPosition: delta.at(-1)?.position ?? null,
        };
      },
    });
    const [inlineSession] = await inlineAdapter.discoverSessions();
    const inlineEvents: RawAgentEvent[] = [];
    const inlineErrors: Error[] = [];
    const stopInline = await inlineAdapter.watch(
      inlineSession!,
      (ev) => inlineEvents.push(ev),
      (err) => inlineErrors.push(err),
    );
    try {
      await until(() => pollsInline >= 4 && inlineEvents.length >= 1, 2000);
      await new Promise((resolve) => setTimeout(resolve, 35));
      expect(inlineErrors).toEqual([]);
      expect(continuationFetches).toBe(0);
      expect(inlineEvents).toHaveLength(1);
      expect(inlineEvents[0]).toMatchObject({
        id: "post-share-1",
        text: "Genuine post-share message",
      });
    } finally {
      stopInline();
    }

    // 2. With sinceTs + cursor pinned by an earlier running item:
    //    Poll 1: pre-share truncated running item at pos 1.
    //    Poll 2: pos 1 completes inline with same createdAt/updatedAt -> suppressed & baseline updated.
    //    Poll 3: pos 1 re-read unchanged -> still skipped via updated baseline.
    //    Poll 4: pos 1 receives a genuine live edit (new updatedAt) -> emitted cleanly.
    let pollsPinned = 0;
    const pinnedAdapter = new T3ThreadAdapter({
      threadId: "synthetic-inline-pinned",
      pollIntervalMs: POLL_MS,
      sinceTs,
      fetcher: async (req) => {
        if (req.itemId !== undefined) {
          throw new Error("Unexpected continuation fetch");
        }
        pollsPinned += 1;
        const after = req.afterPosition ?? -1;
        const p0 = threadItem(0, {
          itemId: "pin-0",
          type: "assistant_message",
          status: pollsPinned <= 4 ? "running" : "completed",
          updatedAt: oldTs,
          text: "Pinned pre-share running item",
          textTruncated: false,
        });
        const p1 = threadItem(1, {
          itemId: "inline-pre-2",
          type: "assistant_message",
          status: pollsPinned === 1 ? "running" : "completed",
          createdAt: createdTs,
          updatedAt: pollsPinned <= 3 ? oldTs : newTs,
          text:
            pollsPinned === 1
              ? prefix
              : pollsPinned <= 3
                ? fullInlineText
                : `${fullInlineText} + LIVE-EDIT`,
          textTruncated: pollsPinned === 1,
          nextTextOffset: pollsPinned === 1 ? prefix.length : null,
        });
        const delta = [p0, p1].filter((it) => it.position > after);
        return {
          threadId: "synthetic-inline-pinned",
          items: delta,
          hasMore: false,
          nextPosition: delta.at(-1)?.position ?? null,
        };
      },
    });
    const [pinnedSession] = await pinnedAdapter.discoverSessions();
    const pinnedEvents: RawAgentEvent[] = [];
    const pinnedErrors: Error[] = [];
    const stopPinned = await pinnedAdapter.watch(
      pinnedSession!,
      (ev) => pinnedEvents.push(ev),
      (err) => pinnedErrors.push(err),
    );
    try {
      await until(() => pollsPinned >= 5 && pinnedEvents.length >= 1, 2000);
      await new Promise((resolve) => setTimeout(resolve, 35));
      expect(pinnedErrors).toEqual([]);
      expect(pinnedEvents).toHaveLength(1);
      expect(pinnedEvents[0]).toMatchObject({
        id: "inline-pre-2",
        text: `${fullInlineText} + LIVE-EDIT`,
      });
    } finally {
      stopPinned();
    }

    // 3. Non-prefix rewrite OR createdAt change on inline completion (even with same updatedAt) MUST emit.
    let pollsRewrite = 0;
    const rewriteAdapter = new T3ThreadAdapter({
      threadId: "synthetic-inline-rewrite",
      pollIntervalMs: POLL_MS,
      fetcher: async (req) => {
        pollsRewrite += 1;
        const after = req.afterPosition ?? -1;
        const all: T3ThreadItem[] = [
          threadItem(1, {
            itemId: "rewrite-non-prefix",
            type: "assistant_message",
            status: pollsRewrite === 1 ? "running" : "completed",
            createdAt: createdTs,
            updatedAt: oldTs,
            text: pollsRewrite === 1 ? prefix : "COMPLETELY-REPLACED-CONTENT",
            textTruncated: pollsRewrite === 1,
            nextTextOffset: pollsRewrite === 1 ? prefix.length : null,
          }),
          threadItem(2, {
            itemId: "rewrite-created-at",
            type: "assistant_message",
            status: pollsRewrite === 1 ? "running" : "completed",
            createdAt: pollsRewrite === 1 ? createdTs : newTs,
            updatedAt: oldTs,
            text: pollsRewrite === 1 ? prefix : fullInlineText,
            textTruncated: pollsRewrite === 1,
            nextTextOffset: pollsRewrite === 1 ? prefix.length : null,
          }),
        ];
        const delta = all.filter((it) => it.position > after);
        return {
          threadId: "synthetic-inline-rewrite",
          items: delta,
          hasMore: false,
          nextPosition: delta.at(-1)?.position ?? null,
        };
      },
    });
    const [rewriteSession] = await rewriteAdapter.discoverSessions();
    const rewriteEvents: RawAgentEvent[] = [];
    const stopRewrite = await rewriteAdapter.watch(rewriteSession!, (ev) => rewriteEvents.push(ev));
    try {
      await until(() => pollsRewrite >= 3 && rewriteEvents.length >= 2, 2000);
      expect(rewriteEvents).toMatchObject([
        { id: "rewrite-non-prefix", text: "COMPLETELY-REPLACED-CONTENT" },
        { id: "rewrite-created-at", text: fullInlineText },
      ]);
    } finally {
      stopRewrite();
    }
  });

  test("Astra R4-2: equivalent implicit-to-explicit thread identity preserves pre-share suppression across both hydration and inline completion", async () => {
    const oldTs = "2024-01-01T00:00:00.000Z";
    const newTs = "2024-01-01T00:10:00.000Z";
    const prefix = "PRE-SHARE-IMPLICIT|";

    let polls = 0;
    const adapter = new T3ThreadAdapter({
      threadId: "thread-main",
      pollIntervalMs: POLL_MS,
      fetcher: async (req) => {
        if (req.itemId === "pre-hydrated") {
          return {
            threadId: "thread-main",
            items: [
              threadItem(1, {
                itemId: "pre-hydrated",
                type: "assistant_message",
                status: "completed",
                sourceThreadId: "thread-main",
                updatedAt: oldTs,
                text: "HYDRATED-SECRET-TAIL",
                textTruncated: false,
                nextTextOffset: null,
              }),
            ],
            hasMore: false,
            nextPosition: null,
          };
        }
        polls += 1;
        const after = req.afterPosition ?? -1;
        // Poll 1: both pre-share running items omit threadId & sourceThreadId (inheriting "thread-main").
        // Poll 2: both complete WITH explicit threadId / sourceThreadId === "thread-main":
        //   - item 1 completes truncated and hydrates via continuation fetch
        //   - item 2 completes untruncated inline
        const all: T3ThreadItem[] = [
          threadItem(1, {
            itemId: "pre-hydrated",
            type: "assistant_message",
            status: polls === 1 ? "running" : "completed",
            ...(polls >= 2 ? { threadId: "thread-main" } : {}),
            updatedAt: oldTs,
            text: prefix,
            textTruncated: true,
            nextTextOffset: prefix.length,
          }),
          threadItem(2, {
            itemId: "pre-inline",
            type: "assistant_message",
            status: polls === 1 ? "running" : "completed",
            ...(polls >= 2 ? { sourceThreadId: "thread-main", threadId: "thread-main" } : {}),
            updatedAt: oldTs,
            text: polls === 1 ? prefix : `${prefix}INLINE-SECRET-TAIL`,
            textTruncated: polls === 1,
            nextTextOffset: polls === 1 ? prefix.length : null,
          }),
        ];
        if (polls >= 3) {
          all.push(
            threadItem(3, {
              itemId: "live-after-implicit",
              type: "assistant_message",
              status: "completed",
              threadId: "thread-main",
              updatedAt: newTs,
              text: "Genuine live message after suppression",
            }),
          );
        }
        const delta = all.filter((it) => it.position > after);
        return {
          threadId: "thread-main",
          items: delta,
          hasMore: false,
          nextPosition: delta.at(-1)?.position ?? null,
        };
      },
    });

    const [session] = await adapter.discoverSessions();
    const received: RawAgentEvent[] = [];
    const errors: Error[] = [];
    const stop = await adapter.watch(
      session!,
      (ev) => received.push(ev),
      (err) => errors.push(err),
    );
    try {
      await until(() => polls >= 4 && received.length >= 1, 2000);
      await new Promise((resolve) => setTimeout(resolve, 35));
      expect(errors).toEqual([]);
      expect(received).toHaveLength(1);
      expect(received[0]).toMatchObject({
        id: "live-after-implicit",
        text: "Genuine live message after suppression",
        context: { threadId: "thread-main" },
      });
    } finally {
      stop();
    }
  });

  test("Astra R4-3: local and foreign event and subagent IDs are strictly disjoint so pinned watch never drops colliding live events", async () => {
    const localColliding = threadItem(1, {
      itemId: "1:B:x",
      type: "assistant_message",
      status: "completed",
      text: "Local item whose raw ID mimics foreign thread B item x",
    });
    const foreignItem = threadItem(2, {
      itemId: "x",
      type: "assistant_message",
      status: "completed",
      sourceThreadId: "B",
      text: "Foreign item x from thread B",
    });
    const localEscapeColliding = threadItem(3, {
      itemId: "t3l:1:B:x",
      type: "assistant_message",
      status: "completed",
      text: "Local item whose raw ID starts with escape prefix",
    });
    const localOrdinary = threadItem(4, {
      itemId: "msg-ordinary",
      type: "assistant_message",
      status: "completed",
      text: "Ordinary local item stays verbatim",
    });
    const localSubagent = threadItem(5, {
      itemId: "1:B:sub-1",
      type: "subagent",
      status: "completed",
      subagentId: "1:B:child-1",
      runId: "1:B:run-1",
      parentChildId: "1:B:parent-1",
      title: "Local subagent",
      text: "Local subagent summary",
    });
    const foreignSubagent = threadItem(6, {
      itemId: "sub-1",
      type: "subagent",
      status: "completed",
      sourceThreadId: "B",
      subagentId: "child-1",
      runId: "run-1",
      parentChildId: "parent-1",
      title: "Foreign subagent",
      text: "Foreign subagent summary",
    });

    // 1. Pinned T3ThreadAdapter.watch() + PollingSyncBridge: ALL colliding local and foreign
    //    items arriving in the SAME poll fire distinct watch callbacks with zero dropped events.
    let polls = 0;
    const adapter = new T3ThreadAdapter({
      threadId: "A",
      pollIntervalMs: POLL_MS,
      fetcher: async (req) => {
        polls += 1;
        const after = req.afterPosition ?? -1;
        const all =
          polls === 1
            ? [threadItem(0, { itemId: "seed-0", type: "assistant_message", text: "Seed" })]
            : [
                threadItem(0, { itemId: "seed-0", type: "assistant_message", text: "Seed" }),
                localColliding,
                foreignItem,
                localEscapeColliding,
                localOrdinary,
                localSubagent,
                foreignSubagent,
              ];
        const delta = all.filter((it) => it.position > after);
        return {
          threadId: "A",
          items: delta,
          hasMore: false,
          nextPosition: delta.at(-1)?.position ?? null,
        };
      },
    });
    const [session] = await adapter.discoverSessions();
    const live: RawAgentEvent[] = [];
    const errors: Error[] = [];
    const stop = await adapter.watch(
      session!,
      (ev) => live.push(ev),
      (err) => errors.push(err),
    );
    try {
      await until(() => polls >= 3 && live.length >= 6, 2000);
      await new Promise((resolve) => setTimeout(resolve, 35));
      expect(errors).toEqual([]);
      expect(live).toHaveLength(6);
      expect(new Set(live.map((ev) => ev.id)).size).toBe(6);
      expect(live).toMatchObject([
        {
          id: "t3l:1:B:x",
          text: "Local item whose raw ID mimics foreign thread B item x",
          context: { threadId: "A" },
        },
        {
          id: "1:B:x",
          text: "Foreign item x from thread B",
          context: { threadId: "B" },
        },
        {
          id: "t3l:t3l:1:B:x",
          text: "Local item whose raw ID starts with escape prefix",
          context: { threadId: "A" },
        },
        {
          id: "msg-ordinary",
          text: "Ordinary local item stays verbatim",
          context: { threadId: "A" },
        },
        {
          id: "t3l:1:B:sub-1",
          kind: "subagent_event",
          childId: "t3l:1:B:child-1",
          parentEventId: "t3l:1:B:run-1",
          parentChildId: "t3l:1:B:parent-1",
          context: { threadId: "A" },
        },
        {
          id: "1:B:sub-1",
          kind: "subagent_event",
          childId: "1:B:child-1",
          parentEventId: "1:B:run-1",
          parentChildId: "1:B:parent-1",
          context: { threadId: "B" },
        },
      ]);
    } finally {
      stop();
    }

    // 2. reduceT3ThreadPage & pinned T3IngestState produce the same strictly disjoint IDs.
    const reduced = reduceT3ThreadPage(
      {
        threadId: "A",
        items: [localColliding, foreignItem, localEscapeColliding, localOrdinary],
        hasMore: false,
        nextPosition: 4,
      },
      undefined,
      { threadId: "A" },
    );
    expect(reduced.updates.map((u) => u.event.id)).toEqual([
      "t3l:1:B:x",
      "1:B:x",
      "t3l:t3l:1:B:x",
      "msg-ordinary",
    ]);

    const pinnedIngest = new T3IngestState();
    const pinnedRes = pinnedIngest.ingestPage(
      {
        thread: { threadId: "A" },
        items: [localColliding, foreignItem, localEscapeColliding, localOrdinary],
        hasMore: false,
        nextPosition: 4,
      },
      { threadId: "A" },
    );
    expect(pinnedRes.updates.map((ev) => ev.id)).toEqual([
      "t3l:1:B:x",
      "1:B:x",
      "t3l:t3l:1:B:x",
      "msg-ordinary",
    ]);

    // 3. Unpinned T3IngestState qualifies ALL IDs uniformly with effectiveThreadId so local and
    //    foreign occurrences of the same (threadId, itemId) stay canonical and never collide.
    const unpinnedIngest = new T3IngestState();
    const unpinnedA = unpinnedIngest.ingestPage({
      thread: { threadId: "A" },
      items: [
        localColliding,
        threadItem(2, {
          itemId: "1:C:z",
          type: "assistant_message",
          sourceThreadId: "B",
          text: "Foreign B item with digit-colon raw ID",
        }),
      ],
      hasMore: false,
      nextPosition: 2,
    });
    const unpinnedB = unpinnedIngest.ingestPage({
      thread: { threadId: "B" },
      items: [
        threadItem(1, {
          itemId: "1:C:z",
          type: "assistant_message",
          text: "Local B item with digit-colon raw ID",
        }),
      ],
      hasMore: false,
      nextPosition: 1,
    });
    expect(unpinnedA.updates.map((ev) => ev.id)).toEqual(["1:A:1:B:x", "1:B:1:C:z"]);
    expect(unpinnedB.updates.map((ev) => ev.id)).toEqual(["1:B:1:C:z"]);
  });

  test("Astra R5-1: fresh watch with sinceTs suppresses undated and invalid-timestamp initial items across hydration and completion polls while emitting genuine updates", async () => {
    const oldTs = "2024-01-01T00:01:00.000Z";
    const sinceTs = Date.parse("2024-01-01T00:05:00.000Z");
    const newTs = "2024-01-01T00:06:00.000Z";
    const editTs = "2024-01-01T00:07:00.000Z";

    // Build a 33-chunk undated message so hydration spans Poll 1 (32 pages) and Poll 2 (page 33).
    const totalPages = MAX_TEXT_CONTINUATION_PAGES + 1;
    const basePrefix = "UNDATED33-BASE-";
    const chunks = Array.from({ length: totalPages }, (_, i) => `[u${i}]`);
    const offsets: number[] = [];
    let cursorOffset = basePrefix.length;
    for (const chunk of chunks) {
      offsets.push(cursorOffset);
      cursorOffset += chunk.length;
    }

    let polls = 0;
    const contOffsetsSeen: number[] = [];
    const adapter = new T3ThreadAdapter({
      threadId: "synthetic-undated-sinceTs",
      pollIntervalMs: POLL_MS,
      sinceTs,
      fetcher: async (req) => {
        if (req.itemId === "invalid-ts-hydrated") {
          return {
            threadId: "synthetic-undated-sinceTs",
            items: [
              {
                itemId: "invalid-ts-hydrated",
                position: 3,
                type: "assistant_message",
                status: "completed",
                updatedAt: "not-a-timestamp",
                createdAt: "also-invalid",
                text: " + INVALID-TS-PRE-SHARE-SECRET-TAIL",
                textTruncated: false,
                nextTextOffset: null,
              },
            ],
            hasMore: false,
            nextPosition: null,
          };
        }
        if (req.itemId === "undated-33-chunk") {
          const offset = req.textOffset ?? -1;
          contOffsetsSeen.push(offset);
          const idx = offsets.indexOf(offset);
          if (idx < 0 || idx >= totalPages) {
            throw new Error(`Unexpected textOffset ${offset}`);
          }
          const isLast = idx === totalPages - 1;
          return {
            threadId: "synthetic-undated-sinceTs",
            items: [
              {
                itemId: "undated-33-chunk",
                position: 4,
                type: "assistant_message",
                status: "completed",
                text: chunks[idx]!,
                textTruncated: !isLast,
                nextTextOffset: isLast ? null : offsets[idx + 1]!,
              },
            ],
            hasMore: false,
            nextPosition: null,
          };
        }
        if (req.itemId === "created-old-only") {
          return {
            threadId: "synthetic-undated-sinceTs",
            items: [
              {
                itemId: "created-old-only",
                position: 6,
                type: "assistant_message",
                status: "completed",
                createdAt: oldTs,
                text: " + OLD-CREATED-SECRET-TAIL",
                textTruncated: false,
                nextTextOffset: null,
              },
            ],
            hasMore: false,
            nextPosition: null,
          };
        }

        polls += 1;
        const after = req.afterPosition ?? -1;
        const pinPrefix = "Undated running prefix ";
        const all: T3ThreadItem[] = [
          // pos 1: undated running truncated message -> expands inline on poll 2 -> genuinely edited & completed on poll 4.
          {
            itemId: "undated-running-pin",
            position: 1,
            type: "assistant_message",
            status: polls <= 3 ? "running" : "completed",
            text:
              polls === 1
                ? pinPrefix
                : polls <= 3
                  ? `${pinPrefix}PRE-SHARE-INLINE-TAIL`
                  : "Genuine post-share edit to undated running item",
            textTruncated: polls === 1,
            nextTextOffset: polls === 1 ? pinPrefix.length : null,
            ...(polls >= 4 ? { updatedAt: editTs } : {}),
          },
          // pos 2: undated ordinary completed message -> unchanged on polls 1-3 -> genuinely edited on poll 4.
          {
            itemId: "undated-completed",
            position: 2,
            type: "assistant_message",
            status: "completed",
            text:
              polls <= 3
                ? "PRE-SHARE UNDATED COMPLETED SECRET"
                : "Genuine post-share edit to undated completed item",
          },
          // pos 3: invalid updatedAt & createdAt completed truncated message -> hydrates on poll 1.
          {
            itemId: "invalid-ts-hydrated",
            position: 3,
            type: "assistant_message",
            status: "completed",
            updatedAt: "not-a-timestamp",
            createdAt: "also-invalid",
            text: "INVALID-TS-PREFIX",
            textTruncated: true,
            nextTextOffset: 17,
          },
          // pos 4: undated completed 33-chunk message -> hydrates across poll 1 & poll 2.
          {
            itemId: "undated-33-chunk",
            position: 4,
            type: "assistant_message",
            status: "completed",
            text: basePrefix,
            textTruncated: true,
            nextTextOffset: basePrefix.length,
          },
          // pos 5: undated running non-hydratable tool call -> completes unchanged on poll 2.
          {
            itemId: "undated-running-tool",
            position: 5,
            type: "command_execution",
            status: polls === 1 ? "running" : "completed",
            title: "Pre-share tool",
            text: "$ echo pre-share\npre-share-output",
          },
          // pos 6: missing updatedAt but valid pre-share createdAt -> suppressed across hydration.
          {
            itemId: "created-old-only",
            position: 6,
            type: "assistant_message",
            status: "completed",
            createdAt: oldTs,
            text: "OLD-CREATED-PREFIX",
            textTruncated: true,
            nextTextOffset: 18,
          },
          // pos 7: missing updatedAt but valid post-share createdAt -> emitted on initial scan.
          {
            itemId: "created-new-only",
            position: 7,
            type: "assistant_message",
            status: "completed",
            createdAt: newTs,
            text: "Post-share message with createdAt only",
          },
        ];
        if (polls >= 3) {
          all.push(
            threadItem(8, {
              itemId: "live-after-undated",
              type: "assistant_message",
              status: "completed",
              updatedAt: newTs,
              text: "Genuine new live message",
            }),
          );
        }
        const delta = all.filter((it) => it.position > after);
        return {
          threadId: "synthetic-undated-sinceTs",
          items: delta,
          hasMore: false,
          nextPosition: delta.at(-1)?.position ?? null,
        };
      },
    });

    const [session] = await adapter.discoverSessions();
    const received: RawAgentEvent[] = [];
    const errors: Error[] = [];
    const stop = await adapter.watch(
      session!,
      (ev) => received.push(ev),
      (err) => errors.push(err),
    );
    try {
      await until(() => polls >= 5 && received.length >= 4, 2000);
      await new Promise((resolve) => setTimeout(resolve, 35));
      expect(errors).toEqual([]);
      // 33-chunk hydration ran cleanly once across polls 1 & 2 and never restarted.
      expect(contOffsetsSeen).toEqual(offsets);
      // Only genuinely post-share items and genuine post-share edits reached guests.
      expect(received).toHaveLength(4);
      expect(received).toMatchObject([
        {
          id: "created-new-only",
          ts: Date.parse(newTs),
          text: "Post-share message with createdAt only",
        },
        {
          id: "live-after-undated",
          ts: Date.parse(newTs),
          text: "Genuine new live message",
        },
        {
          id: "undated-running-pin",
          ts: Date.parse(editTs),
          text: "Genuine post-share edit to undated running item",
        },
        {
          id: "undated-completed",
          text: "Genuine post-share edit to undated completed item",
        },
      ]);
      // Verify none of the pre-share undated/invalid-ts secrets ever leaked.
      for (const ev of received) {
        if (ev.kind === "message") {
          expect(ev.text).not.toContain("PRE-SHARE");
          expect(ev.text).not.toContain("UNDATED33-BASE");
          expect(ev.text).not.toContain("OLD-CREATED");
        }
      }
    } finally {
      stop();
    }

    // Subcase 2: undated running truncated item on poll 1 completes truncated on poll 2 and
    // hydrates across poll 2 & poll 3 (33 chunks) -> never emits pre-share text.
    let polls2 = 0;
    const adapter2 = new T3ThreadAdapter({
      threadId: "synthetic-undated-running-hydrate",
      pollIntervalMs: POLL_MS,
      sinceTs,
      fetcher: async (req) => {
        if (req.itemId === "undated-run-to-33") {
          const offset = req.textOffset ?? -1;
          const idx = offsets.indexOf(offset);
          const isLast = idx === totalPages - 1;
          return {
            threadId: "synthetic-undated-running-hydrate",
            items: [
              {
                itemId: "undated-run-to-33",
                position: 1,
                type: "assistant_message",
                status: "completed",
                text: chunks[idx]!,
                textTruncated: !isLast,
                nextTextOffset: isLast ? null : offsets[idx + 1]!,
              },
            ],
            hasMore: false,
            nextPosition: null,
          };
        }
        polls2 += 1;
        const after = req.afterPosition ?? -1;
        const all: T3ThreadItem[] = [
          {
            itemId: "undated-run-to-33",
            position: 1,
            type: "assistant_message",
            status: polls2 === 1 ? "running" : "completed",
            text: basePrefix,
            textTruncated: true,
            nextTextOffset: basePrefix.length,
          },
        ];
        if (polls2 >= 4) {
          all.push(
            threadItem(2, {
              itemId: "post-hydration-live",
              type: "assistant_message",
              status: "completed",
              updatedAt: newTs,
              text: "Live message after undated multi-poll hydration",
            }),
          );
        }
        const delta = all.filter((it) => it.position > after);
        return {
          threadId: "synthetic-undated-running-hydrate",
          items: delta,
          hasMore: false,
          nextPosition: delta.at(-1)?.position ?? null,
        };
      },
    });
    const [session2] = await adapter2.discoverSessions();
    const received2: RawAgentEvent[] = [];
    const errors2: Error[] = [];
    const stop2 = await adapter2.watch(
      session2!,
      (ev) => received2.push(ev),
      (err) => errors2.push(err),
    );
    try {
      await until(() => polls2 >= 5 && received2.length >= 1, 2000);
      await new Promise((resolve) => setTimeout(resolve, 35));
      expect(errors2).toEqual([]);
      expect(received2).toHaveLength(1);
      expect(received2[0]).toMatchObject({
        id: "post-hydration-live",
        text: "Live message after undated multi-poll hydration",
      });
    } finally {
      stop2();
    }
  });

  test("Astra R5-2: continuation updatedAt mismatch discards partial hydration, rereads base before emitting, and bounds retries", async () => {
    const t1 = "2024-01-01T00:01:00.000Z";
    const t2 = "2024-01-01T00:02:00.000Z";
    const t3 = "2024-01-01T00:03:00.000Z";

    // 1. Edit between base read (T1) and continuation read (T2): must discard OLD-PREFIX,
    //    reread base at T2, and publish NEW-PREFIX + NEW-SUFFIX without mixing revisions.
    let baseReads1 = 0;
    let contReads1 = 0;
    const seenAfterPositions1: number[] = [];
    const adapter1 = new T3ThreadAdapter({
      threadId: "synthetic-rev-change-single",
      fetcher: async (req) => {
        if (req.itemId === "msg-edited") {
          contReads1 += 1;
          return {
            threadId: "synthetic-rev-change-single",
            items: [
              threadItem(2, {
                itemId: "msg-edited",
                type: "assistant_message",
                status: "completed",
                updatedAt: t2,
                text: "NEW-SUFFIX",
                textTruncated: false,
                nextTextOffset: null,
              }),
            ],
            hasMore: false,
            nextPosition: null,
          };
        }
        baseReads1 += 1;
        seenAfterPositions1.push(req.afterPosition ?? -1);
        const isEdited = baseReads1 >= 2;
        return {
          threadId: "synthetic-rev-change-single",
          items: [
            threadItem(2, {
              itemId: "msg-edited",
              type: "assistant_message",
              status: "completed",
              updatedAt: isEdited ? t2 : t1,
              text: isEdited ? "NEW-PREFIX-" : "OLD-PREFIX-",
              textTruncated: true,
              nextTextOffset: 11,
            }),
          ],
          hasMore: false,
          nextPosition: 2,
        };
      },
    });
    const [session1] = await adapter1.discoverSessions();
    const history1 = await adapter1.readHistory(session1!);
    expect(baseReads1).toBe(2);
    expect(seenAfterPositions1).toEqual([-1, 1]);
    expect(contReads1).toBe(2);
    expect(history1).toHaveLength(1);
    expect(history1[0]).toMatchObject({
      id: "msg-edited",
      ts: Date.parse(t2),
      text: "NEW-PREFIX-NEW-SUFFIX",
    });

    // 2. Edit between chunk 1 (T1) and chunk 2 (T2) where reread base is now short/untruncated inline.
    let baseReads2 = 0;
    let contReads2 = 0;
    const adapter2 = new T3ThreadAdapter({
      threadId: "synthetic-rev-change-inline",
      fetcher: async (req) => {
        if (req.itemId === "msg-mid-edit") {
          contReads2 += 1;
          if (req.textOffset === 6) {
            return {
              threadId: "synthetic-rev-change-inline",
              items: [
                threadItem(1, {
                  itemId: "msg-mid-edit",
                  type: "assistant_message",
                  status: "completed",
                  updatedAt: t1,
                  text: "OLD-B-",
                  textTruncated: true,
                  nextTextOffset: 12,
                }),
              ],
              hasMore: false,
              nextPosition: null,
            };
          }
          return {
            threadId: "synthetic-rev-change-inline",
            items: [
              threadItem(1, {
                itemId: "msg-mid-edit",
                type: "assistant_message",
                status: "completed",
                updatedAt: t2,
                text: "NEW-TAIL-SHOULD-NOT-MIX",
                textTruncated: false,
                nextTextOffset: null,
              }),
            ],
            hasMore: false,
            nextPosition: null,
          };
        }
        baseReads2 += 1;
        if (baseReads2 === 1) {
          return {
            threadId: "synthetic-rev-change-inline",
            items: [
              threadItem(1, {
                itemId: "msg-mid-edit",
                type: "assistant_message",
                status: "completed",
                updatedAt: t1,
                text: "OLD-A-",
                textTruncated: true,
                nextTextOffset: 6,
              }),
            ],
            hasMore: false,
            nextPosition: 1,
          };
        }
        return {
          threadId: "synthetic-rev-change-inline",
          items: [
            threadItem(1, {
              itemId: "msg-mid-edit",
              type: "assistant_message",
              status: "completed",
              updatedAt: t2,
              text: "SHORT-INLINE-V2",
              textTruncated: false,
              nextTextOffset: null,
            }),
          ],
          hasMore: false,
          nextPosition: 1,
        };
      },
    });
    const [session2] = await adapter2.discoverSessions();
    const history2 = await adapter2.readHistory(session2!);
    expect(baseReads2).toBe(2);
    expect(contReads2).toBe(2);
    expect(history2).toHaveLength(1);
    expect(history2[0]).toMatchObject({
      id: "msg-mid-edit",
      ts: Date.parse(t2),
      text: "SHORT-INLINE-V2",
    });

    // 3. Bounded retries: when updatedAt changes on EVERY continuation read during poll 1,
    //    hydration stops after MAX_HYDRATION_REVISION_RETRIES without infinite loops or mixed
    //    emission, keeps the item mutable, and cleanly emits once stabilized on poll 2.
    let watchPoll = 0;
    let poll1BaseReads = 0;
    let poll1ContReads = 0;
    let mutatingRevCounter = 0;
    let stabilized = false;
    const adapter3 = new T3ThreadAdapter({
      threadId: "synthetic-rev-bounded",
      pollIntervalMs: POLL_MS,
      fetcher: async (req) => {
        if (req.itemId === "msg-churn") {
          if (!stabilized) {
            poll1ContReads += 1;
            mutatingRevCounter += 1;
            return {
              threadId: "synthetic-rev-bounded",
              items: [
                threadItem(1, {
                  itemId: "msg-churn",
                  type: "assistant_message",
                  status: "completed",
                  updatedAt: new Date(Date.parse(t1) + mutatingRevCounter * 1000).toISOString(),
                  text: `CHURN-SUFFIX-${mutatingRevCounter}`,
                  textTruncated: false,
                  nextTextOffset: null,
                }),
              ],
              hasMore: false,
              nextPosition: null,
            };
          }
          return {
            threadId: "synthetic-rev-bounded",
            items: [
              threadItem(1, {
                itemId: "msg-churn",
                type: "assistant_message",
                status: "completed",
                updatedAt: t3,
                text: "STABLE-SUFFIX",
                textTruncated: false,
                nextTextOffset: null,
              }),
            ],
            hasMore: false,
            nextPosition: null,
          };
        }

        // Initial seed poll (poll 1) establishes cursor at pos 0; poll 2 introduces churning pos 1;
        // once poll 2 finishes its bounded retries, poll 3 stabilizes at t3.
        const after = req.afterPosition ?? -1;
        if (watchPoll === 0) {
          watchPoll = 1;
          return {
            threadId: "synthetic-rev-bounded",
            items: [
              threadItem(0, {
                itemId: "seed-0",
                type: "assistant_message",
                status: "completed",
                updatedAt: t1,
                text: "Seed",
              }),
            ],
            hasMore: false,
            nextPosition: 0,
          };
        }
        if (!stabilized && poll1ContReads >= MAX_HYDRATION_REVISION_RETRIES + 1) {
          stabilized = true;
        }
        if (!stabilized) {
          poll1BaseReads += 1;
          const churnPrefix = `CHURN-PREFIX-${mutatingRevCounter}-`;
          return {
            threadId: "synthetic-rev-bounded",
            items: [
              threadItem(1, {
                itemId: "msg-churn",
                type: "assistant_message",
                status: "completed",
                updatedAt: new Date(Date.parse(t1) + mutatingRevCounter * 1000).toISOString(),
                text: churnPrefix,
                textTruncated: true,
                nextTextOffset: churnPrefix.length,
              }),
            ],
            hasMore: false,
            nextPosition: 1,
          };
        }
        watchPoll += 1;
        const all = [
          threadItem(1, {
            itemId: "msg-churn",
            type: "assistant_message",
            status: "completed",
            updatedAt: t3,
            text: "STABLE-PREFIX-",
            textTruncated: true,
            nextTextOffset: 14,
          }),
        ];
        const delta = all.filter((it) => it.position > after);
        return {
          threadId: "synthetic-rev-bounded",
          items: delta,
          hasMore: false,
          nextPosition: delta.at(-1)?.position ?? null,
        };
      },
    });
    const [session3] = await adapter3.discoverSessions();
    const received3: RawAgentEvent[] = [];
    const errors3: Error[] = [];
    const stop3 = await adapter3.watch(
      session3!,
      (ev) => received3.push(ev),
      (err) => errors3.push(err),
    );
    try {
      await until(() => stabilized && received3.length >= 1, 2000);
      await new Promise((resolve) => setTimeout(resolve, 35));
      expect(errors3).toEqual([]);
      // Bounded: 1 initial base read + MAX_HYDRATION_REVISION_RETRIES rereads, and +1 continuation attempt.
      expect(poll1BaseReads).toBe(MAX_HYDRATION_REVISION_RETRIES + 1);
      expect(poll1ContReads).toBe(MAX_HYDRATION_REVISION_RETRIES + 1);
      // Zero churning/mixed messages emitted; only the clean stabilized revision reaches guests.
      expect(received3).toHaveLength(1);
      expect(received3[0]).toMatchObject({
        id: "msg-churn",
        ts: Date.parse(t3),
        text: "STABLE-PREFIX-STABLE-SUFFIX",
      });
    } finally {
      stop3();
    }

    // 4. Pre-share item under sinceTs edited to a post-share revision between initial base read
    //    and continuation read: discards pre-share base, rereads post-share base, and emits it cleanly.
    const sinceTs4 = Date.parse("2024-01-01T00:01:30.000Z");
    let baseReads4 = 0;
    const adapter4 = new T3ThreadAdapter({
      threadId: "synthetic-rev-preshare-to-live",
      pollIntervalMs: POLL_MS,
      sinceTs: sinceTs4,
      fetcher: async (req) => {
        if (req.itemId === "msg-promoted") {
          return {
            threadId: "synthetic-rev-preshare-to-live",
            items: [
              threadItem(1, {
                itemId: "msg-promoted",
                type: "assistant_message",
                status: "completed",
                updatedAt: t2,
                text: "POST-SHARE-SUFFIX",
                textTruncated: false,
                nextTextOffset: null,
              }),
            ],
            hasMore: false,
            nextPosition: null,
          };
        }
        baseReads4 += 1;
        const after = req.afterPosition ?? -1;
        const all = [
          threadItem(1, {
            itemId: "msg-promoted",
            type: "assistant_message",
            status: "completed",
            updatedAt: baseReads4 === 1 ? t1 : t2,
            text: baseReads4 === 1 ? "PRE-SHARE-PREFIX-" : "POST-SHARE-PREFIX-",
            textTruncated: true,
            nextTextOffset: baseReads4 === 1 ? 17 : 18,
          }),
        ];
        const delta = all.filter((it) => it.position > after);
        return {
          threadId: "synthetic-rev-preshare-to-live",
          items: delta,
          hasMore: false,
          nextPosition: delta.at(-1)?.position ?? null,
        };
      },
    });
    const [session4] = await adapter4.discoverSessions();
    const received4: RawAgentEvent[] = [];
    const errors4: Error[] = [];
    const stop4 = await adapter4.watch(
      session4!,
      (ev) => received4.push(ev),
      (err) => errors4.push(err),
    );
    try {
      await until(() => received4.length >= 1, 2000);
      await new Promise((resolve) => setTimeout(resolve, 35));
      expect(errors4).toEqual([]);
      expect(received4).toHaveLength(1);
      expect(received4[0]).toMatchObject({
        id: "msg-promoted",
        ts: Date.parse(t2),
        text: "POST-SHARE-PREFIX-POST-SHARE-SUFFIX",
      });
    } finally {
      stop4();
    }
  });
});

describe("Antigravity transcript adapter hardening", () => {
  test("Bug 5: readHistory enforces pinnedDev and pinnedIno against TOCTOU file swaps", async () => {
    const fixture = createFixture();
    const brainDir = join(fixture, "brain");
    mkdirSync(brainDir, { recursive: true });
    const filePath = join(brainDir, "session.jsonl");
    writeFileSync(
      filePath,
      JSON.stringify({ type: "USER_INPUT", step_index: 1, content: "Original history" }) + "\n",
    );

    const origStat = statSync(filePath);
    const adapter = new AntigravityTranscriptAdapter({ brainDir });
    const descriptor = {
      ...AntigravityTranscriptAdapter.descriptorForFile(filePath),
      pinnedDev: origStat.dev,
      pinnedIno: origStat.ino,
    };

    // Matching pin succeeds.
    const initial = await adapter.readHistory(descriptor);
    expect(initial).toMatchObject([{ kind: "message", role: "user", text: "Original history" }]);

    // Wrong dev fails.
    await expect(
      adapter.readHistory({ ...descriptor, pinnedDev: origStat.dev + 1 }),
    ).rejects.toThrow(/device does not match pin/i);

    // Swap file in-place with a different regular file inside brainDir (new inode).
    const replacementPath = join(brainDir, "replacement.jsonl");
    writeFileSync(
      replacementPath,
      JSON.stringify({ type: "USER_INPUT", step_index: 1, content: "Swapped synthetic secret" }) + "\n",
    );
    renameSync(replacementPath, filePath);

    await expect(adapter.readHistory(descriptor)).rejects.toThrow(/inode does not match pin/i);
  });

  test("Bug 6a: watch rejects immediately on pre-existing pinnedDev/pinnedIno mismatch", async () => {
    const fixture = createFixture();
    const filePath = join(fixture, "transcript.jsonl");
    writeFileSync(
      filePath,
      JSON.stringify({ type: "USER_INPUT", step_index: 1, content: "Hello" }) + "\n",
    );
    const stat = statSync(filePath);
    const adapter = new AntigravityTranscriptAdapter({ pollIntervalMs: POLL_MS });
    const baseDescriptor = AntigravityTranscriptAdapter.descriptorForFile(filePath);

    const errors: Error[] = [];
    await expect(
      adapter.watch(
        { ...baseDescriptor, pinnedDev: stat.dev, pinnedIno: stat.ino + 999999 },
        () => {},
        (err) => errors.push(err),
      ),
    ).rejects.toThrow(/inode does not match pin/i);

    await expect(
      adapter.watch(
        { ...baseDescriptor, pinnedDev: stat.dev + 1, pinnedIno: stat.ino },
        () => {},
        (err) => errors.push(err),
      ),
    ).rejects.toThrow(/device does not match pin/i);

    // Rejection happened directly on watch(), not silently via onError with a dead handle.
    expect(errors).toEqual([]);
  });

  test("Bug 6b: readHistory -> watch handoff delivers gap events and shares parser state across UTF-8 lines", async () => {
    const fixture = createFixture();
    const filePath = join(fixture, "handoff.jsonl");
    // Unindexed record with multi-byte UTF-8 characters to verify byte-accurate offset tracking.
    writeFileSync(
      filePath,
      JSON.stringify({ type: "USER_INPUT", content: "History prompt 🚀 日本語" }) + "\n",
    );

    const adapter = new AntigravityTranscriptAdapter({ pollIntervalMs: POLL_MS });
    const descriptor = AntigravityTranscriptAdapter.descriptorForFile(filePath);

    const history = await adapter.readHistory(descriptor);
    expect(history).toHaveLength(1);
    expect(history[0]).toMatchObject({ kind: "message", role: "user", text: "History prompt 🚀 日本語" });
    const firstId = history[0]!.id;
    expect(firstId).toMatch(/^agy-unindexed-.+-1-user$/);
    const sharedPrefix = firstId.replace(/-1-user$/, "");

    // Write a new event AFTER readHistory() and BEFORE watch() starts!
    appendFileSync(
      filePath,
      JSON.stringify({ type: "USER_INPUT", content: "Gap event written before watch" }) + "\n",
    );

    const live: RawAgentEvent[] = [];
    const errors: Error[] = [];
    const stop = await adapter.watch(
      descriptor,
      (ev) => live.push(ev),
      (err) => errors.push(err),
    );
    try {
      await until(() => live.length >= 1);
      expect(live[0]).toMatchObject({
        id: `${sharedPrefix}-2-user`,
        kind: "message",
        role: "user",
        text: "Gap event written before watch",
      });

      // Live append after watch started continues the same parser sequence.
      appendFileSync(
        filePath,
        JSON.stringify({ type: "USER_INPUT", content: "Live event after watch" }) + "\n",
      );
      await until(() => live.length >= 2);
      expect(live[1]).toMatchObject({
        id: `${sharedPrefix}-3-user`,
        kind: "message",
        role: "user",
        text: "Live event after watch",
      });
      expect(errors).toEqual([]);
    } finally {
      stop();
    }
  });

  test("Bug 6c: readHistory leaves handoff offset at last newline on incomplete trailing JSON, and advances past valid trailing JSON", async () => {
    const fixture = createFixture();
    const partialPath = join(fixture, "partial.jsonl");
    const line1 = JSON.stringify({ type: "USER_INPUT", step_index: 1, content: "Complete first line" }) + "\n";
    const line2Full = JSON.stringify({ type: "USER_INPUT", step_index: 2, content: "Split mid-write line" }) + "\n";
    const splitPoint = Math.floor(line2Full.length / 2);

    writeFileSync(partialPath, line1 + line2Full.slice(0, splitPoint));

    const adapter = new AntigravityTranscriptAdapter({ pollIntervalMs: POLL_MS });
    const partialDesc = AntigravityTranscriptAdapter.descriptorForFile(partialPath);

    // readHistory returns only the complete line and keeps handoff offset at end of line 1.
    const history = await adapter.readHistory(partialDesc);
    expect(history.map((e) => e.id)).toEqual(["agy-1-user"]);

    const live: RawAgentEvent[] = [];
    const stop = await adapter.watch(partialDesc, (ev) => live.push(ev));
    try {
      // Complete the mid-write fragment after watch attaches.
      appendFileSync(partialPath, line2Full.slice(splitPoint));
      await until(() => live.length >= 1);
      expect(live).toMatchObject([
        { id: "agy-2-user", kind: "message", role: "user", text: "Split mid-write line" },
      ]);
    } finally {
      stop();
    }

    // Valid JSON trailing fragment WITHOUT newline is emitted in history and NOT duplicated by watch().
    const validTrailingPath = join(fixture, "valid-trailing.jsonl");
    const validLine1 = JSON.stringify({ type: "USER_INPUT", step_index: 10, content: "First" }) + "\n";
    const validLine2NoNl = JSON.stringify({ type: "USER_INPUT", step_index: 11, content: "Valid no newline" });
    writeFileSync(validTrailingPath, validLine1 + validLine2NoNl);

    const trailingDesc = AntigravityTranscriptAdapter.descriptorForFile(validTrailingPath);
    const trailingHistory = await adapter.readHistory(trailingDesc);
    expect(trailingHistory.map((e) => e.id)).toEqual(["agy-10-user", "agy-11-user"]);

    // Writer later finishes the newline and appends a third line.
    appendFileSync(
      validTrailingPath,
      "\n" + JSON.stringify({ type: "USER_INPUT", step_index: 12, content: "Third" }) + "\n",
    );

    const trailingLive: RawAgentEvent[] = [];
    const stopTrailing = await adapter.watch(trailingDesc, (ev) => trailingLive.push(ev));
    try {
      await until(() => trailingLive.length >= 1);
      await new Promise((resolve) => setTimeout(resolve, 35));
      expect(trailingLive.map((e) => e.id)).toEqual(["agy-12-user"]);
    } finally {
      stopTrailing();
    }
  });

  test("Bug 6d: watch honors explicit startOffset, consumes cached handoff, and rejects with SourceLostError after file replacement", async () => {
    const fixture = createFixture();
    const filePath = join(fixture, "explicit-offset.jsonl");
    const line1 = JSON.stringify({ type: "USER_INPUT", step_index: 1, content: "Line one" }) + "\n";
    writeFileSync(filePath, line1);

    const adapter = new AntigravityTranscriptAdapter({ pollIntervalMs: POLL_MS });
    const desc = AntigravityTranscriptAdapter.descriptorForFile(filePath);
    await adapter.readHistory(desc);

    // Append a second record after readHistory() so a stale handoff would replay it if left cached.
    appendFileSync(
      filePath,
      JSON.stringify({ type: "USER_INPUT", step_index: 2, content: "Line two before explicit watch" }) + "\n",
    );

    // Explicit startOffset=0 on the same descriptor overrides handoff, replays from byte 0,
    // AND consumes that descriptor's cached handoff.
    const replayed: RawAgentEvent[] = [];
    desc.startOffset = 0;
    const stopExplicit = await adapter.watch(desc, (ev) => replayed.push(ev));
    try {
      await until(() => replayed.length >= 2);
      expect(replayed.map((e) => e.id)).toEqual(["agy-1-user", "agy-2-user"]);
    } finally {
      stopExplicit();
    }

    // A later ordinary watch on the SAME descriptor must start at EOF (not replay from the consumed handoff).
    delete desc.startOffset;
    const ordinaryLive: RawAgentEvent[] = [];
    const stopOrdinary = await adapter.watch(desc, (ev) => ordinaryLive.push(ev));
    try {
      appendFileSync(
        filePath,
        JSON.stringify({ type: "USER_INPUT", step_index: 3, content: "Fresh sentinel record" }) + "\n",
      );
      await until(() => ordinaryLive.length >= 1);
      await new Promise((resolve) => setTimeout(resolve, 35));
      expect(ordinaryLive.map((e) => e.id)).toEqual(["agy-3-user"]);
    } finally {
      stopOrdinary();
    }

    // A fresh descriptor on the same inode does NOT inherit another descriptor's pending handoff.
    await adapter.readHistory(desc);
    appendFileSync(
      filePath,
      JSON.stringify({ type: "USER_INPUT", step_index: 4, content: "Gap after desc readHistory" }) + "\n",
    );
    const freshDesc = AntigravityTranscriptAdapter.descriptorForFile(filePath);
    const freshLive: RawAgentEvent[] = [];
    const stopFresh = await adapter.watch(freshDesc, (ev) => freshLive.push(ev));
    try {
      appendFileSync(
        filePath,
        JSON.stringify({ type: "USER_INPUT", step_index: 5, content: "Fresh live after watch" }) + "\n",
      );
      await until(() => freshLive.length >= 1);
      await new Promise((resolve) => setTimeout(resolve, 35));
      expect(freshLive.map((e) => e.id)).toEqual(["agy-5-user"]);
    } finally {
      stopFresh();
    }

    // Repopulate handoff via readHistory on an unpinned descriptor, then replace the file with a new inode.
    // watch() must enforce the handoff's (dev, ino) pin and reject with SourceLostError instead of tailing the replacement.
    await adapter.readHistory(desc);
    const swappedPath = join(fixture, "swapped.jsonl");
    writeFileSync(
      swappedPath,
      JSON.stringify({ type: "USER_INPUT", step_index: 99, content: "Brand new inode" }) + "\n",
    );
    renameSync(swappedPath, filePath);

    const swappedLive: RawAgentEvent[] = [];
    const swappedErrors: Error[] = [];
    await expect(
      adapter.watch(
        desc,
        (ev) => swappedLive.push(ev),
        (err) => swappedErrors.push(err),
      ),
    ).rejects.toThrow(SourceLostError);

    // Retrying watch() on the same descriptor also rejects rather than silently tailing the replacement inode.
    await expect(
      adapter.watch(
        desc,
        (ev) => swappedLive.push(ev),
        (err) => swappedErrors.push(err),
      ),
    ).rejects.toThrow(SourceLostError);

    // Even if more records are appended to the replacement inode, nothing is delivered.
    appendFileSync(
      filePath,
      JSON.stringify({ type: "USER_INPUT", step_index: 100, content: "Replacement append" }) + "\n",
    );
    await new Promise((resolve) => setTimeout(resolve, 35));
    expect(swappedLive).toEqual([]);
    expect(swappedErrors).toEqual([]);
  });

  test("Bug 6e: interleaved readHistory and watch consumers on the same inode keep isolated handoffs and parser state", async () => {
    const fixture = createFixture();
    const filePath = join(fixture, "interleaved.jsonl");
    writeFileSync(
      filePath,
      JSON.stringify({ type: "USER_INPUT", content: "Record 1" }) + "\n",
    );

    const adapter = new AntigravityTranscriptAdapter({ pollIntervalMs: POLL_MS });
    const consumer1Desc = AntigravityTranscriptAdapter.descriptorForFile(filePath);
    const consumer2Desc = AntigravityTranscriptAdapter.descriptorForFile(filePath);

    // Consumer 1 reads history containing only Record 1.
    const history1 = await adapter.readHistory(consumer1Desc);
    expect(history1).toHaveLength(1);
    expect(history1[0]).toMatchObject({ kind: "message", role: "user", text: "Record 1" });
    const prefix1 = history1[0]!.id.replace(/-1-user$/, "");

    // Record 2 arrives BETWEEN consumer 1's and consumer 2's readHistory() calls.
    appendFileSync(
      filePath,
      JSON.stringify({ type: "USER_INPUT", content: "Record 2 between reads" }) + "\n",
    );

    // Consumer 2 reads history containing Record 1 and Record 2.
    const history2 = await adapter.readHistory(consumer2Desc);
    expect(history2).toHaveLength(2);
    expect(history2.map((e) => e.kind === "message" ? e.text : "")).toEqual([
      "Record 1",
      "Record 2 between reads",
    ]);
    const prefix2 = history2[0]!.id.replace(/-1-user$/, "");
    expect(prefix2).not.toBe(prefix1);

    // Consumer 1 starts watching: must receive Record 2 (missed by its readHistory) using its own parser.
    const live1: RawAgentEvent[] = [];
    const live2: RawAgentEvent[] = [];
    const errors: Error[] = [];
    const stop1 = await adapter.watch(
      consumer1Desc,
      (ev) => live1.push(ev),
      (err) => errors.push(err),
    );
    const stop2 = await adapter.watch(
      consumer2Desc,
      (ev) => live2.push(ev),
      (err) => errors.push(err),
    );
    try {
      await until(() => live1.length >= 1);
      await new Promise((resolve) => setTimeout(resolve, 35));
      expect(live1).toMatchObject([
        { id: `${prefix1}-2-user`, kind: "message", role: "user", text: "Record 2 between reads" },
      ]);
      // Consumer 2 already saw Record 2 in readHistory and must NOT duplicate it.
      expect(live2).toEqual([]);

      // Subsequent append is delivered to both consumers with their respective parser sequences.
      appendFileSync(
        filePath,
        JSON.stringify({ type: "USER_INPUT", content: "Record 3 live" }) + "\n",
      );
      await until(() => live1.length >= 2 && live2.length >= 1);
      expect(live1[1]).toMatchObject({
        id: `${prefix1}-3-user`,
        kind: "message",
        role: "user",
        text: "Record 3 live",
      });
      expect(live2).toMatchObject([
        { id: `${prefix2}-3-user`, kind: "message", role: "user", text: "Record 3 live" },
      ]);
      expect(errors).toEqual([]);
    } finally {
      stop1();
      stop2();
    }

    // Out-of-order watch() (consumer B watches before consumer A) also isolates each consumer's offset.
    const descA = AntigravityTranscriptAdapter.descriptorForFile(filePath);
    const descB = AntigravityTranscriptAdapter.descriptorForFile(filePath);
    await adapter.readHistory(descA);
    appendFileSync(
      filePath,
      JSON.stringify({ type: "USER_INPUT", step_index: 201, content: "Between A and B" }) + "\n",
    );
    const histB = await adapter.readHistory(descB);
    expect(histB.at(-1)).toMatchObject({ id: "agy-201-user", text: "Between A and B" });
    appendFileSync(
      filePath,
      JSON.stringify({ type: "USER_INPUT", step_index: 202, content: "After B" }) + "\n",
    );

    const liveA: RawAgentEvent[] = [];
    const liveB: RawAgentEvent[] = [];
    const stopB = await adapter.watch(descB, (ev) => liveB.push(ev));
    const stopA = await adapter.watch(descA, (ev) => liveA.push(ev));
    try {
      await until(() => liveA.length >= 2 && liveB.length >= 1);
      await new Promise((resolve) => setTimeout(resolve, 35));
      expect(liveB.map((e) => e.id)).toEqual(["agy-202-user"]);
      expect(liveA.map((e) => e.id)).toEqual(["agy-201-user", "agy-202-user"]);
    } finally {
      stopA();
      stopB();
    }
  });

  test("Bug 6f: watch rejects with SourceLostError and preserves handoff if file is swapped between pre-check and tailer.start()", async () => {
    const fixture = createFixture();
    const filePath = join(fixture, "startup-race.jsonl");
    writeFileSync(
      filePath,
      JSON.stringify({ type: "USER_INPUT", step_index: 1, content: "Original history" }) + "\n",
    );

    const replacementPath = join(fixture, "replacement-race.jsonl");
    writeFileSync(
      replacementPath,
      JSON.stringify({ type: "USER_INPUT", step_index: 99, content: "Replacement secret" }) + "\n",
    );

    let swapTriggered = false;
    const adapter = new AntigravityTranscriptAdapter({
      pollIntervalMs: POLL_MS,
      beforeTailerStart: () => {
        if (!swapTriggered) {
          swapTriggered = true;
          renameSync(replacementPath, filePath);
        }
      },
    });

    // Unpinned descriptor: identity pinning comes solely from the readHistory() WeakMap handoff.
    const desc = AntigravityTranscriptAdapter.descriptorForFile(filePath);
    const history = await adapter.readHistory(desc);
    expect(history).toMatchObject([{ id: "agy-1-user", text: "Original history" }]);

    const live: RawAgentEvent[] = [];
    const errors: Error[] = [];

    // First watch() sees the swap during tailer.start()'s initial pinned drain:
    // must reject with SourceLostError (not resolve with a dead stop handle) and NOT delete the handoff.
    await expect(
      adapter.watch(
        desc,
        (ev) => live.push(ev),
        (err) => errors.push(err),
      ),
    ).rejects.toThrow(SourceLostError);
    expect(swapTriggered).toBe(true);
    expect(live).toEqual([]);
    expect(errors).toEqual([]);

    // Subsequent retry on the same unpinned descriptor must STILL reject with SourceLostError
    // because the handoff (with the original dev/ino pin) was preserved.
    await expect(
      adapter.watch(
        desc,
        (ev) => live.push(ev),
        (err) => errors.push(err),
      ),
    ).rejects.toThrow(SourceLostError);

    // Appending to the replacement inode never delivers anything.
    appendFileSync(
      filePath,
      JSON.stringify({ type: "USER_INPUT", step_index: 100, content: "Should never be tailed" }) + "\n",
    );
    await new Promise((resolve) => setTimeout(resolve, 35));
    expect(live).toEqual([]);
    expect(errors).toEqual([]);
  });

  test("Bug 6g: refreshing descriptor pins after rotation discards stale handoff and reads replacement file from byte 0", async () => {
    const fixture = createFixture();
    const filePath = join(fixture, "rotated.jsonl");
    const oldContent =
      JSON.stringify({ type: "USER_INPUT", content: "Original file record 1 with enough bytes to create a nonzero offset" }) +
      "\n" +
      JSON.stringify({ type: "USER_INPUT", content: "Original file record 2" }) +
      "\n";
    writeFileSync(filePath, oldContent);
    const oldStat = statSync(filePath);

    const adapter = new AntigravityTranscriptAdapter({ pollIntervalMs: POLL_MS });
    const desc = {
      ...AntigravityTranscriptAdapter.descriptorForFile(filePath),
      pinnedDev: oldStat.dev,
      pinnedIno: oldStat.ino,
    };

    const history = await adapter.readHistory(desc);
    expect(history).toHaveLength(2);
    const oldPrefix = history[0]!.id.replace(/-1-user$/, "");
    expect(history[1]!.id).toBe(`${oldPrefix}-2-user`);

    // Rotate transcript to a new LARGER inode whose first record sits within [0, oldStat.size).
    const replacementPath = join(fixture, "rotated-replacement.jsonl");
    const replacementContent =
      JSON.stringify({ type: "USER_INPUT", content: "Replacement first line" }) +
      "\n" +
      JSON.stringify({ type: "USER_INPUT", content: "Replacement second line padding " + "p".repeat(120) }) +
      "\n" +
      JSON.stringify({ type: "USER_INPUT", content: "Replacement third line" }) +
      "\n";
    writeFileSync(replacementPath, replacementContent);
    renameSync(replacementPath, filePath);

    const newStat = statSync(filePath);
    expect(newStat.ino).not.toBe(oldStat.ino);
    expect(newStat.size).toBeGreaterThan(oldStat.size);

    // Before refreshing pins, watch() must still reject the inode mismatch.
    await expect(adapter.watch(desc, () => {})).rejects.toThrow(SourceLostError);

    // Caller explicitly refreshes descriptor pins to the rotated inode and calls watch().
    desc.pinnedDev = newStat.dev;
    desc.pinnedIno = newStat.ino;

    const live: RawAgentEvent[] = [];
    const errors: Error[] = [];
    const stop = await adapter.watch(
      desc,
      (ev) => live.push(ev),
      (err) => errors.push(err),
    );
    try {
      await until(() => live.length >= 3);
      expect(errors).toEqual([]);
      // Must read from byte 0 (including the first line!) with a fresh parser sequence starting at 1.
      expect(live.slice(0, 3).map((ev) => (ev.kind === "message" ? ev.text : ""))).toEqual([
        "Replacement first line",
        "Replacement second line padding " + "p".repeat(120),
        "Replacement third line",
      ]);
      const newPrefix = live[0]!.id.replace(/-1-user$/, "");
      expect(newPrefix).not.toBe(oldPrefix);
      expect(live.slice(0, 3).map((ev) => ev.id)).toEqual([
        `${newPrefix}-1-user`,
        `${newPrefix}-2-user`,
        `${newPrefix}-3-user`,
      ]);

      // Subsequent appends to the replacement inode continue seamlessly on the new parser.
      appendFileSync(
        filePath,
        JSON.stringify({ type: "USER_INPUT", content: "Replacement fourth live line" }) + "\n",
      );
      await until(() => live.length >= 4);
      expect(live[3]).toMatchObject({
        id: `${newPrefix}-4-user`,
        kind: "message",
        text: "Replacement fourth live line",
      });
    } finally {
      stop();
    }
  });

  test("Bug 6h: watch rejects with SourceLostError and preserves handoff if transcript disappears (ENOENT) before initial open, then delivers gap records on retry after restore", async () => {
    const fixture = createFixture();
    const filePath = join(fixture, "temp-missing.jsonl");
    const movedPath = join(fixture, "temp-missing-moved.jsonl");
    writeFileSync(
      filePath,
      JSON.stringify({ type: "USER_INPUT", content: "History line 1" }) + "\n",
    );

    let movedOnce = false;
    const adapter = new AntigravityTranscriptAdapter({
      pollIntervalMs: POLL_MS,
      beforeTailerStart: () => {
        if (!movedOnce) {
          movedOnce = true;
          renameSync(filePath, movedPath);
        }
      },
    });

    const desc = AntigravityTranscriptAdapter.descriptorForFile(filePath);
    const history = await adapter.readHistory(desc);
    expect(history).toHaveLength(1);
    expect(history[0]).toMatchObject({ kind: "message", role: "user", text: "History line 1" });
    const prefix = history[0]!.id.replace(/-1-user$/, "");

    // Append a gap record after readHistory() before watch() runs.
    appendFileSync(
      filePath,
      JSON.stringify({ type: "USER_INPUT", content: "Gap line 2 appended since readHistory" }) + "\n",
    );

    // First watch() sees ENOENT right between the final identity check and JsonlFileTailer's initial open:
    // must reject with SourceLostError and NOT consume the history handoff!
    const failedLive: RawAgentEvent[] = [];
    const failedErrors: Error[] = [];
    await expect(
      adapter.watch(
        desc,
        (ev) => failedLive.push(ev),
        (err) => failedErrors.push(err),
      ),
    ).rejects.toThrow(SourceLostError);
    expect(movedOnce).toBe(true);
    expect(failedLive).toEqual([]);
    expect(failedErrors).toEqual([]);

    // Restore the original file (same inode) and append a third record.
    renameSync(movedPath, filePath);
    appendFileSync(
      filePath,
      JSON.stringify({ type: "USER_INPUT", content: "Line 3 appended after restore" }) + "\n",
    );

    // Retrying watch() must reuse the preserved handoff (NOT start at EOF!) and deliver both gap records
    // with the continued unindexed parser sequence.
    const live: RawAgentEvent[] = [];
    const errors: Error[] = [];
    const stop = await adapter.watch(
      desc,
      (ev) => live.push(ev),
      (err) => errors.push(err),
    );
    try {
      await until(() => live.length >= 2);
      await new Promise((resolve) => setTimeout(resolve, 35));
      expect(errors).toEqual([]);
      expect(live).toMatchObject([
        { id: `${prefix}-2-user`, kind: "message", text: "Gap line 2 appended since readHistory" },
        { id: `${prefix}-3-user`, kind: "message", text: "Line 3 appended after restore" },
      ]);
    } finally {
      stop();
    }

    // Direct JsonlFileTailer check: strict pinned open on a missing file throws SourceLostError (not silent ENOENT retry).
    const st = statSync(filePath);
    expect(
      () =>
        new JsonlFileTailer(join(fixture, "nonexistent.jsonl"), {
          pinnedDev: st.dev,
          pinnedIno: st.ino,
          startOffset: 0,
        }),
    ).toThrow(SourceLostError);
  });

  test("Astra 8: watch rejects on initial gap-delivery throw (even without onError) and retains handoff state to resume at the first undelivered record", async () => {
    const fixture = createFixture();
    const filePath = join(fixture, "startup-delivery-throw.jsonl");
    writeFileSync(
      filePath,
      JSON.stringify({ type: "USER_INPUT", content: "History record 1" }) + "\n",
    );

    const adapter = new AntigravityTranscriptAdapter({ pollIntervalMs: POLL_MS });
    const desc = AntigravityTranscriptAdapter.descriptorForFile(filePath);
    const history = await adapter.readHistory(desc);
    expect(history).toHaveLength(1);
    const prefix = history[0]!.id.replace(/-1-user$/, "");

    // Append TWO gap records between readHistory() and watch().
    appendFileSync(
      filePath,
      JSON.stringify({ type: "USER_INPUT", content: "Gap record 2" }) +
        "\n" +
        JSON.stringify({ type: "USER_INPUT", content: "Gap record 3" }) +
        "\n",
    );

    // Case 1: onEvent throws on the FIRST gap record, with onError OMITTED.
    // watch() MUST reject (never resolve with a stopped watcher!) and preserve handoff at Gap record 2.
    const failedDelivered: RawAgentEvent[] = [];
    await expect(
      adapter.watch(desc, (ev) => {
        if (failedDelivered.length === 0) {
          throw new Error("synthetic first-gap failure");
        }
        failedDelivered.push(ev);
      }),
    ).rejects.toThrow("synthetic first-gap failure");
    expect(failedDelivered).toEqual([]);

    // Confirm the failed watcher is truly stopped: appending while stopped does not deliver to it.
    appendFileSync(
      filePath,
      JSON.stringify({ type: "USER_INPUT", content: "Gap record 4 while stopped" }) + "\n",
    );
    await new Promise((resolve) => setTimeout(resolve, 35));
    expect(failedDelivered).toEqual([]);

    // Case 2: Next watch() succeeds on Gap record 2, then throws on Gap record 3 (still without onError).
    // Must reject AND advance handoff past delivered Gap record 2 so Gap record 3 is the next resume point!
    const partialDelivered: RawAgentEvent[] = [];
    await expect(
      adapter.watch(desc, (ev) => {
        if (partialDelivered.length === 1) {
          throw new Error("synthetic second-gap failure");
        }
        partialDelivered.push(ev);
      }),
    ).rejects.toThrow("synthetic second-gap failure");
    expect(partialDelivered).toMatchObject([
      { id: `${prefix}-2-user`, kind: "message", text: "Gap record 2" },
    ]);

    // Subsequent watch() must resume cleanly from Gap record 3 (NO duplication of Gap record 2,
    // NO loss of Gap record 3 or Gap record 4) and continue delivering subsequent live records!
    const resumed: RawAgentEvent[] = [];
    const stop = await adapter.watch(desc, (ev) => resumed.push(ev));
    try {
      await until(() => resumed.length >= 2);
      expect(resumed.slice(0, 2)).toMatchObject([
        { id: `${prefix}-3-user`, kind: "message", text: "Gap record 3" },
        { id: `${prefix}-4-user`, kind: "message", text: "Gap record 4 while stopped" },
      ]);

      appendFileSync(
        filePath,
        JSON.stringify({ type: "USER_INPUT", content: "Live record 5 after recovery" }) + "\n",
      );
      await until(() => resumed.length >= 3);
      await new Promise((resolve) => setTimeout(resolve, 35));
      expect(resumed).toMatchObject([
        { id: `${prefix}-3-user`, kind: "message", text: "Gap record 3" },
        { id: `${prefix}-4-user`, kind: "message", text: "Gap record 4 while stopped" },
        { id: `${prefix}-5-user`, kind: "message", text: "Live record 5 after recovery" },
      ]);
    } finally {
      stop();
    }
  });

  test("Astra R2-7: fresh watch() saves descriptor-bound retry checkpoint on both first-event and partial-delivery failures", async () => {
    // Part 1: Fresh watch (NO prior readHistory) where 2 records arrive between tailer EOF sample
    //         and first drain, and onEvent throws on the FIRST startup event (index 0).
    const fixture1 = createFixture();
    const file1 = join(fixture1, "fresh-first-fail.jsonl");
    writeFileSync(
      file1,
      JSON.stringify({ type: "USER_INPUT", content: "Pre-existing before fresh watch" }) + "\n",
    );

    let injected1 = false;
    const adapter1 = new AntigravityTranscriptAdapter({
      pollIntervalMs: POLL_MS,
      beforeTailerDrain: () => {
        if (!injected1) {
          injected1 = true;
          appendFileSync(
            file1,
            JSON.stringify({ type: "USER_INPUT", content: "Fresh burst 1" }) +
              "\n" +
              JSON.stringify({ type: "USER_INPUT", content: "Fresh burst 2" }) +
              "\n",
          );
        }
      },
    });
    const desc1 = AntigravityTranscriptAdapter.descriptorForFile(file1);

    const failed1: RawAgentEvent[] = [];
    await expect(
      adapter1.watch(desc1, (ev) => {
        if (failed1.length === 0) {
          throw new Error("synthetic fresh first-event failure");
        }
        failed1.push(ev);
      }),
    ).rejects.toThrow("synthetic fresh first-event failure");
    expect(injected1).toBe(true);
    expect(failed1).toEqual([]);

    // Append a 3rd record while stopped before retry.
    appendFileSync(
      file1,
      JSON.stringify({ type: "USER_INPUT", content: "Fresh burst 3 while stopped" }) + "\n",
    );

    // Retry fresh watch() MUST resume from the saved descriptor-bound checkpoint (NOT new EOF!)
    // and deliver Fresh burst 1, 2, 3 plus subsequent live record 4 with continuous sequence IDs.
    const resumed1: RawAgentEvent[] = [];
    const stop1 = await adapter1.watch(desc1, (ev) => resumed1.push(ev));
    try {
      await until(() => resumed1.length >= 3);
      const prefix1 = resumed1[0]!.id.replace(/-1-user$/, "");
      expect(resumed1.slice(0, 3)).toMatchObject([
        { id: `${prefix1}-1-user`, kind: "message", text: "Fresh burst 1" },
        { id: `${prefix1}-2-user`, kind: "message", text: "Fresh burst 2" },
        { id: `${prefix1}-3-user`, kind: "message", text: "Fresh burst 3 while stopped" },
      ]);

      appendFileSync(
        file1,
        JSON.stringify({ type: "USER_INPUT", content: "Fresh live 4 after retry" }) + "\n",
      );
      await until(() => resumed1.length >= 4);
      await new Promise((resolve) => setTimeout(resolve, 35));
      expect(resumed1).toMatchObject([
        { id: `${prefix1}-1-user`, kind: "message", text: "Fresh burst 1" },
        { id: `${prefix1}-2-user`, kind: "message", text: "Fresh burst 2" },
        { id: `${prefix1}-3-user`, kind: "message", text: "Fresh burst 3 while stopped" },
        { id: `${prefix1}-4-user`, kind: "message", text: "Fresh live 4 after retry" },
      ]);
    } finally {
      stop1();
    }

    // Part 2: Fresh watch (NO prior readHistory) where onEvent delivers the 1st event and throws
    //         on the 2nd event (partial delivery, index 1). Retry must NOT duplicate event 1 and
    //         must deliver event 2, any interim appends, and subsequent live appends.
    const fixture2 = createFixture();
    const file2 = join(fixture2, "fresh-partial-fail.jsonl");
    writeFileSync(
      file2,
      JSON.stringify({ type: "USER_INPUT", content: "Pre-existing before partial fresh watch" }) + "\n",
    );

    let injected2 = false;
    const adapter2 = new AntigravityTranscriptAdapter({
      pollIntervalMs: POLL_MS,
      beforeTailerDrain: () => {
        if (!injected2) {
          injected2 = true;
          appendFileSync(
            file2,
            JSON.stringify({ type: "USER_INPUT", content: "Partial burst 1" }) +
              "\n" +
              JSON.stringify({ type: "USER_INPUT", content: "Partial burst 2" }) +
              "\n",
          );
        }
      },
    });
    const desc2 = AntigravityTranscriptAdapter.descriptorForFile(file2);

    const partial2: RawAgentEvent[] = [];
    await expect(
      adapter2.watch(desc2, (ev) => {
        if (partial2.length === 1) {
          throw new Error("synthetic fresh second-event failure");
        }
        partial2.push(ev);
      }),
    ).rejects.toThrow("synthetic fresh second-event failure");
    expect(partial2).toHaveLength(1);
    expect(partial2[0]).toMatchObject({ kind: "message", text: "Partial burst 1" });
    const prefix2 = partial2[0]!.id.replace(/-1-user$/, "");

    // Append a 3rd record while stopped.
    appendFileSync(
      file2,
      JSON.stringify({ type: "USER_INPUT", content: "Partial burst 3 while stopped" }) + "\n",
    );

    const resumed2: RawAgentEvent[] = [];
    const stop2 = await adapter2.watch(desc2, (ev) => resumed2.push(ev));
    try {
      await until(() => resumed2.length >= 2);
      expect(resumed2.slice(0, 2)).toMatchObject([
        { id: `${prefix2}-2-user`, kind: "message", text: "Partial burst 2" },
        { id: `${prefix2}-3-user`, kind: "message", text: "Partial burst 3 while stopped" },
      ]);

      appendFileSync(
        file2,
        JSON.stringify({ type: "USER_INPUT", content: "Partial live 4 after retry" }) + "\n",
      );
      await until(() => resumed2.length >= 3);
      await new Promise((resolve) => setTimeout(resolve, 35));
      expect(resumed2).toMatchObject([
        { id: `${prefix2}-2-user`, kind: "message", text: "Partial burst 2" },
        { id: `${prefix2}-3-user`, kind: "message", text: "Partial burst 3 while stopped" },
        { id: `${prefix2}-4-user`, kind: "message", text: "Partial live 4 after retry" },
      ]);
    } finally {
      stop2();
    }

    // Part 3: Fresh retry checkpoint enforces (dev, ino) pin on retry (rejects swapped file with SourceLostError).
    const fixture3 = createFixture();
    const file3 = join(fixture3, "fresh-swap-pin.jsonl");
    const replacement3 = join(fixture3, "fresh-swap-replacement.jsonl");
    writeFileSync(
      file3,
      JSON.stringify({ type: "USER_INPUT", content: "Initial line" }) + "\n",
    );

    let injected3 = false;
    const adapter3 = new AntigravityTranscriptAdapter({
      pollIntervalMs: POLL_MS,
      beforeTailerDrain: () => {
        if (!injected3) {
          injected3 = true;
          appendFileSync(
            file3,
            JSON.stringify({ type: "USER_INPUT", content: "Pending startup record" }) + "\n",
          );
        }
      },
    });
    const desc3 = AntigravityTranscriptAdapter.descriptorForFile(file3);
    await expect(
      adapter3.watch(desc3, () => {
        throw new Error("fail before swap");
      }),
    ).rejects.toThrow("fail before swap");

    writeFileSync(
      replacement3,
      JSON.stringify({ type: "USER_INPUT", content: "Swapped inode record" }) + "\n",
    );
    renameSync(replacement3, file3);

    const swappedEvents: RawAgentEvent[] = [];
    await expect(adapter3.watch(desc3, (ev) => swappedEvents.push(ev))).rejects.toThrow(SourceLostError);
    expect(swappedEvents).toEqual([]);
  });

  test("CLI runShare automatic Antigravity selection preserves (dev, ino) pin and rejects file swap before startup", async () => {
    for (const shareAll of [true, false]) {
      const fixture = createFixture();
      const workspaceDir = join(fixture, "repo");
      const brainDir = join(fixture, "brain");
      const transcriptPath = join(brainDir, "conv-alpha", ".system_generated", "logs", "transcript.jsonl");
      const replacementPath = join(fixture, "replacement.jsonl");
      mkdirSync(workspaceDir, { recursive: true });
      mkdirSync(dirname(transcriptPath), { recursive: true });

      const workspaceRefRecord = JSON.stringify({
        type: "PLANNER_RESPONSE",
        step_index: 1,
        tool_calls: [{ name: "read_file", args: { Path: join(workspaceDir, "index.ts") } }],
      });
      const originalHistoryRecord = JSON.stringify({
        type: "USER_INPUT",
        step_index: 2,
        content: "<USER_REQUEST>Original selected session prompt</USER_REQUEST>",
      });
      const replacementRecord = JSON.stringify({
        type: "USER_INPUT",
        step_index: 99,
        content: "<USER_REQUEST>Replacement transcript content that must never publish</USER_REQUEST>",
      });
      writeFileSync(transcriptPath, `${workspaceRefRecord}\n${originalHistoryRecord}\n`);

      const canonicalBrain = realpathSync(brainDir);
      const originalStat = statSync(transcriptPath);
      const ingested: RawAgentEvent[] = [];
      let selectedObserved = false;

      await expect(
        runShare(
          {
            workspace: workspaceDir,
            "antigravity-dir": brainDir,
            "no-default-dirs": true,
            "no-tui": true,
            port: "0",
            ...(shareAll ? { all: true } : {}),
          },
          {
            onSessionSelected: (selected) => {
              selectedObserved = true;
              expect(selected.agent).toBe("antigravity");
              expect(selected.dev).toBe(originalStat.dev);
              expect(selected.ino).toBe(originalStat.ino);
              expect(selected.authorizedRoot).toBe(canonicalBrain);

              // Swap the discovered transcript with a brand-new inode before startup reads/watches it.
              writeFileSync(replacementPath, `${replacementRecord}\n`);
              renameSync(replacementPath, selected.sourceLocation);
            },
            onEventIngested: (ev) => ingested.push(ev),
          },
        ),
      ).rejects.toThrow(SourceLostError);

      expect(selectedObserved).toBe(true);
      expect(ingested).toEqual([]);
    }
  });

  test("CLI runShare automatic Antigravity selection enforces authorized brainDir even when (dev, ino) is unchanged", async () => {
    for (const shareAll of [true, false]) {
      const fixture = createFixture();
      const workspaceDir = join(fixture, "repo");
      const brainDir = join(fixture, "brain");
      const outsideDir = join(fixture, "outside");
      const logsDir = join(brainDir, "conv-beta", ".system_generated", "logs");
      const transcriptPath = join(logsDir, "transcript.jsonl");
      mkdirSync(workspaceDir, { recursive: true });
      mkdirSync(logsDir, { recursive: true });
      mkdirSync(outsideDir, { recursive: true });

      writeFileSync(
        transcriptPath,
        [
          JSON.stringify({
            type: "PLANNER_RESPONSE",
            step_index: 1,
            tool_calls: [{ name: "read_file", args: { Path: join(workspaceDir, "app.ts") } }],
          }),
          JSON.stringify({
            type: "USER_INPUT",
            step_index: 2,
            content: "<USER_REQUEST>Beta session prompt</USER_REQUEST>",
          }),
        ].join("\n") + "\n",
      );

      const originalStat = statSync(transcriptPath);
      const ingested: RawAgentEvent[] = [];

      await expect(
        runShare(
          {
            workspace: workspaceDir,
            "antigravity-dir": brainDir,
            "no-default-dirs": true,
            "no-tui": true,
            port: "0",
            ...(shareAll ? { all: true } : {}),
          },
          {
            onSessionSelected: () => {
              // Move the logs directory outside brainDir (preserving the exact same dev/ino!)
              // and replace it with a symlink pointing outside brainDir.
              const escapedLogs = join(outsideDir, "logs");
              renameSync(logsDir, escapedLogs);
              symlinkSync(escapedLogs, logsDir, "dir");
              const escapedStat = statSync(transcriptPath);
              expect(escapedStat.dev).toBe(originalStat.dev);
              expect(escapedStat.ino).toBe(originalStat.ino);
            },
            onEventIngested: (ev) => ingested.push(ev),
          },
        ),
      ).rejects.toThrow(/outside brainDir/i);

      expect(ingested).toEqual([]);
    }
  });

  test("CLI runShare rejects Antigravity transcript swap between readHistory and watch under --all", async () => {
    const fixture = createFixture();
    const workspaceDir = join(fixture, "repo");
    const brainDir = join(fixture, "brain");
    const transcriptPath = join(brainDir, "conv-gamma", ".system_generated", "logs", "transcript.jsonl");
    const replacementPath = join(fixture, "replacement-gamma.jsonl");
    mkdirSync(workspaceDir, { recursive: true });
    mkdirSync(dirname(transcriptPath), { recursive: true });

    writeFileSync(
      transcriptPath,
      [
        JSON.stringify({
          type: "PLANNER_RESPONSE",
          step_index: 1,
          tool_calls: [{ name: "read_file", args: { Path: join(workspaceDir, "main.ts") } }],
        }),
        JSON.stringify({
          type: "USER_INPUT",
          step_index: 2,
          content: "<USER_REQUEST>Original gamma prompt</USER_REQUEST>",
        }),
      ].join("\n") + "\n",
    );

    let beforeWatchCalled = false;
    await expect(
      runShare(
        {
          workspace: workspaceDir,
          "antigravity-dir": brainDir,
          "no-default-dirs": true,
          "no-tui": true,
          port: "0",
          all: true,
        },
        {
          beforeWatch: (descriptor) => {
            beforeWatchCalled = true;
            writeFileSync(
              replacementPath,
              JSON.stringify({ type: "USER_INPUT", step_index: 3, content: "Swapped before watch" }) + "\n",
            );
            renameSync(replacementPath, descriptor.sourceLocation);
          },
        },
      ),
    ).rejects.toThrow(SourceLostError);

    expect(beforeWatchCalled).toBe(true);
  });

  test("t3-thread parseItem classifies changeType from unified-diff headers outside hunks and scoped to target file", () => {
    // 1. Ordinary modification to guide.md whose hunk adds/removes/shows --- /dev/null, +++ /dev/null,
    //    and git file-mode/rename lines inside hunk body must classify as "modify".
    const guideAddedPatch = [
      "docs/guide.md",
      "diff --git a/docs/guide.md b/docs/guide.md",
      "--- a/docs/guide.md",
      "+++ b/docs/guide.md",
      "@@ -1,3 +1,11 @@",
      " # Unified diff reference",
      "+--- /dev/null",
      "++++ /dev/null",
      "+new file mode 100644",
      "+deleted file mode 100644",
      "+rename from old.md",
      "+rename to new.md",
      "+ --- /dev/null",
      "+ +++ /dev/null",
      " --- /dev/null",
      " +++ /dev/null",
    ].join("\n");

    const guideAddedEvents = parseT3ThreadItems([
      threadItem(901, { type: "file_change", title: "Update docs", text: guideAddedPatch }),
    ]);
    expect(guideAddedEvents).toHaveLength(1);
    expect(guideAddedEvents[0]).toMatchObject({
      kind: "file_change",
      filePath: "docs/guide.md",
      changeType: "modify",
    });

    // 2. Hunk deleting "-- /dev/null" (renders as "--- /dev/null") and adding "++ /dev/null"
    //    (renders as "+++ /dev/null") must still classify as "modify".
    const guideExactLinePatch = [
      "docs/guide.md",
      "diff --git a/docs/guide.md b/docs/guide.md",
      "--- a/docs/guide.md",
      "+++ b/docs/guide.md",
      "@@ -1,3 +1,3 @@",
      " intro",
      "--- /dev/null",
      "+++ /dev/null",
      " outro",
    ].join("\n");

    const guideExactEvents = parseT3ThreadItems([
      threadItem(902, { type: "file_change", title: "Update docs", text: guideExactLinePatch }),
    ]);
    expect(guideExactEvents).toHaveLength(1);
    expect(guideExactEvents[0]).toMatchObject({
      kind: "file_change",
      filePath: "docs/guide.md",
      changeType: "modify",
    });

    // 3. True create (with standard unified diff timestamp suffix) and true delete headers.
    const createPatch = [
      "src/created.ts",
      "--- /dev/null\t1970-01-01 00:00:00 +0000",
      "+++ b/src/created.ts\t2026-01-01 00:00:00 +0000",
      "@@ -0,0 +1,2 @@",
      "+export const created = true;",
      "+// +++ /dev/null",
    ].join("\n");
    const deletePatch = [
      "src/removed.ts",
      "--- a/src/removed.ts",
      "+++ /dev/null",
      "@@ -1,2 +0,0 @@",
      "-export const removed = true;",
      "-// --- /dev/null",
    ].join("\n");

    const createDeleteEvents = parseT3ThreadItems([
      threadItem(903, { type: "file_change", title: "Create file", text: createPatch }),
      threadItem(904, { type: "file_change", title: "Delete file", text: deletePatch }),
    ]);
    expect(createDeleteEvents).toMatchObject([
      { kind: "file_change", filePath: "src/created.ts", changeType: "create" },
      { kind: "file_change", filePath: "src/removed.ts", changeType: "delete" },
    ]);

    // 4. Empty-file create/delete via git mode headers and pure rename via rename headers.
    const emptyCreatePatch = [
      "src/empty-new.ts",
      "diff --git a/src/empty-new.ts b/src/empty-new.ts",
      "new file mode 100644",
      "index 0000000..e69de29",
    ].join("\n");
    const emptyDeletePatch = [
      "src/empty-old.ts",
      "diff --git a/src/empty-old.ts b/src/empty-old.ts",
      "deleted file mode 100644",
      "index e69de29..0000000",
    ].join("\n");
    const renamePatch = [
      "src/renamed.ts",
      "diff --git a/src/original.ts b/src/renamed.ts",
      "similarity index 100%",
      "rename from src/original.ts",
      "rename to src/renamed.ts",
    ].join("\n");

    const headerOnlyEvents = parseT3ThreadItems([
      threadItem(905, { type: "file_change", title: "Empty create", text: emptyCreatePatch }),
      threadItem(906, { type: "file_change", title: "Empty delete", text: emptyDeletePatch }),
      threadItem(907, { type: "file_change", title: "Pure rename", text: renamePatch }),
    ]);
    expect(headerOnlyEvents).toMatchObject([
      { kind: "file_change", filePath: "src/empty-new.ts", changeType: "create" },
      { kind: "file_change", filePath: "src/empty-old.ts", changeType: "delete" },
      { kind: "file_change", filePath: "src/renamed.ts", changeType: "rename" },
    ]);

    // 5. Multi-file patch scopes changeType strictly to the target item's file section.
    const multiFilePatch = [
      "diff --git a/src/new-mod.ts b/src/new-mod.ts",
      "new file mode 100644",
      "--- /dev/null",
      "+++ b/src/new-mod.ts",
      "@@ -0,0 +1 @@",
      "+export const a = 1;",
      "diff --git a/src/old-mod.ts b/src/old-mod.ts",
      "deleted file mode 100644",
      "--- a/src/old-mod.ts",
      "+++ /dev/null",
      "@@ -1 +0,0 @@",
      "-export const b = 2;",
      "diff --git a/src/before.ts b/src/after.ts",
      "rename from src/before.ts",
      "rename to src/after.ts",
      "diff --git a/docs/guide.md b/docs/guide.md",
      "--- a/docs/guide.md",
      "+++ b/docs/guide.md",
      "@@ -1,2 +1,4 @@",
      " header",
      "+--- /dev/null",
      "++++ /dev/null",
      " footer",
    ].join("\n");

    const multiEvents = parseT3ThreadItems([
      threadItem(908, { type: "file_change", filePath: "docs/guide.md", text: multiFilePatch }),
      threadItem(909, { type: "file_change", filePath: "src/new-mod.ts", text: multiFilePatch }),
      threadItem(910, { type: "file_change", filePath: "src/old-mod.ts", text: multiFilePatch }),
      threadItem(911, { type: "file_change", filePath: "src/after.ts", text: multiFilePatch }),
      threadItem(912, { type: "file_change", filePath: "/synthetic/repo/src/new-mod.ts", text: multiFilePatch }),
      threadItem(913, { type: "file_change", filePath: "src/not-in-patch.ts", text: multiFilePatch }),
    ]);
    expect(multiEvents).toMatchObject([
      { kind: "file_change", filePath: "docs/guide.md", changeType: "modify" },
      { kind: "file_change", filePath: "src/new-mod.ts", changeType: "create" },
      { kind: "file_change", filePath: "src/old-mod.ts", changeType: "delete" },
      { kind: "file_change", filePath: "src/after.ts", changeType: "rename" },
      { kind: "file_change", filePath: "/synthetic/repo/src/new-mod.ts", changeType: "create" },
      { kind: "file_change", filePath: "src/not-in-patch.ts", changeType: "modify" },
    ]);
  });

  test("CLI runShare rejects Antigravity ancestor symlink redirect and brainDir inode swap between selection and startup (same transcript inode)", async () => {
    for (const shareAll of [true, false]) {
      const fixture = createFixture();
      const workspaceDir = join(fixture, "repo");
      const parentDir = join(fixture, "parent");
      const outsideParentDir = join(fixture, "outside-parent");
      const brainDir = join(parentDir, "brain");
      const transcriptPath = join(brainDir, "conv-ancestor", ".system_generated", "logs", "transcript.jsonl");
      mkdirSync(workspaceDir, { recursive: true });
      mkdirSync(dirname(transcriptPath), { recursive: true });

      writeFileSync(
        transcriptPath,
        [
          JSON.stringify({
            type: "PLANNER_RESPONSE",
            step_index: 1,
            tool_calls: [{ name: "read_file", args: { Path: join(workspaceDir, "app.ts") } }],
          }),
          JSON.stringify({
            type: "USER_INPUT",
            step_index: 2,
            content: "<USER_REQUEST>Ancestor redirect synthetic prompt</USER_REQUEST>",
          }),
        ].join("\n") + "\n",
      );

      const originalBrainStat = statSync(brainDir);
      const originalTxStat = statSync(transcriptPath);
      const canonicalBrain = realpathSync(brainDir);
      const ingested: RawAgentEvent[] = [];
      let selectedObserved = false;

      await expect(
        runShare(
          {
            workspace: workspaceDir,
            "antigravity-dir": brainDir,
            "no-default-dirs": true,
            "no-tui": true,
            port: "0",
            ...(shareAll ? { all: true } : {}),
          },
          {
            onSessionSelected: (selected) => {
              selectedObserved = true;
              expect(selected.agent).toBe("antigravity");
              expect(selected.authorizedRoot).toBe(canonicalBrain);
              expect(selected.authorizedRootDev).toBe(originalBrainStat.dev);
              expect(selected.authorizedRootIno).toBe(originalBrainStat.ino);

              // Swap an ancestor directory of brainDir to a symlink pointing outside, moving
              // brainDir and transcript.jsonl along with their exact same (dev, ino) identities.
              renameSync(parentDir, outsideParentDir);
              symlinkSync(outsideParentDir, parentDir, "dir");

              const movedBrainStat = statSync(brainDir);
              const movedTxStat = statSync(transcriptPath);
              expect(movedBrainStat.dev).toBe(originalBrainStat.dev);
              expect(movedBrainStat.ino).toBe(originalBrainStat.ino);
              expect(movedTxStat.dev).toBe(originalTxStat.dev);
              expect(movedTxStat.ino).toBe(originalTxStat.ino);
              expect(realpathSync(brainDir)).not.toBe(canonicalBrain);
            },
            onEventIngested: (ev) => ingested.push(ev),
          },
        ),
      ).rejects.toThrow(SourceLostError);

      expect(selectedObserved).toBe(true);
      expect(ingested).toEqual([]);
    }

    // Also verify brainDir replaced in-place with a brand-new directory inode at the exact same
    // canonical path (moving the transcript with the same inode into the replacement directory).
    for (const shareAll of [true, false]) {
      const fixture = createFixture();
      const workspaceDir = join(fixture, "repo");
      const brainDir = join(fixture, "brain");
      const movedBrainDir = join(fixture, "brain-moved");
      const convDir = join(brainDir, "conv-ino");
      const transcriptPath = join(convDir, ".system_generated", "logs", "transcript.jsonl");
      mkdirSync(workspaceDir, { recursive: true });
      mkdirSync(dirname(transcriptPath), { recursive: true });

      writeFileSync(
        transcriptPath,
        [
          JSON.stringify({
            type: "PLANNER_RESPONSE",
            step_index: 1,
            tool_calls: [{ name: "read_file", args: { Path: join(workspaceDir, "index.ts") } }],
          }),
          JSON.stringify({
            type: "USER_INPUT",
            step_index: 2,
            content: "<USER_REQUEST>Brain inode swap synthetic prompt</USER_REQUEST>",
          }),
        ].join("\n") + "\n",
      );

      const originalBrainStat = statSync(brainDir);
      const originalTxStat = statSync(transcriptPath);
      const canonicalBrain = realpathSync(brainDir);
      const ingested: RawAgentEvent[] = [];

      await expect(
        runShare(
          {
            workspace: workspaceDir,
            "antigravity-dir": brainDir,
            "no-default-dirs": true,
            "no-tui": true,
            port: "0",
            ...(shareAll ? { all: true } : {}),
          },
          {
            onSessionSelected: () => {
              renameSync(brainDir, movedBrainDir);
              mkdirSync(brainDir, { recursive: true });
              renameSync(join(movedBrainDir, "conv-ino"), convDir);

              expect(realpathSync(brainDir)).toBe(canonicalBrain);
              expect(statSync(brainDir).ino).not.toBe(originalBrainStat.ino);
              expect(statSync(transcriptPath).dev).toBe(originalTxStat.dev);
              expect(statSync(transcriptPath).ino).toBe(originalTxStat.ino);
            },
            onEventIngested: (ev) => ingested.push(ev),
          },
        ),
      ).rejects.toThrow(SourceLostError);

      expect(ingested).toEqual([]);
    }

    // Also verify ancestor symlink redirect between readHistory and watch under --all fails closed.
    const fixture = createFixture();
    const workspaceDir = join(fixture, "repo");
    const parentDir = join(fixture, "parent-mid");
    const outsideParentDir = join(fixture, "outside-parent-mid");
    const brainDir = join(parentDir, "brain");
    const transcriptPath = join(brainDir, "conv-mid", ".system_generated", "logs", "transcript.jsonl");
    mkdirSync(workspaceDir, { recursive: true });
    mkdirSync(dirname(transcriptPath), { recursive: true });
    writeFileSync(
      transcriptPath,
      [
        JSON.stringify({
          type: "PLANNER_RESPONSE",
          step_index: 1,
          tool_calls: [{ name: "read_file", args: { Path: join(workspaceDir, "main.ts") } }],
        }),
        JSON.stringify({
          type: "USER_INPUT",
          step_index: 2,
          content: "<USER_REQUEST>Mid-startup ancestor redirect</USER_REQUEST>",
        }),
      ].join("\n") + "\n",
    );

    let beforeWatchCalled = false;
    await expect(
      runShare(
        {
          workspace: workspaceDir,
          "antigravity-dir": brainDir,
          "no-default-dirs": true,
          "no-tui": true,
          port: "0",
          all: true,
        },
        {
          beforeWatch: () => {
            beforeWatchCalled = true;
            renameSync(parentDir, outsideParentDir);
            symlinkSync(outsideParentDir, parentDir, "dir");
          },
        },
      ),
    ).rejects.toThrow(SourceLostError);
    expect(beforeWatchCalled).toBe(true);
  });

  test("t3-thread parseItem distinguishes real a/ and b/ directories from Git a/ and b/ diff header prefixes", () => {
    // 1. Multi-file Git patch creating `a/foo` and modifying `foo`.
    const gitCreateAFooPatch = [
      "diff --git a/a/foo b/a/foo",
      "new file mode 100644",
      "--- /dev/null",
      "+++ b/a/foo",
      "@@ -0,0 +1 @@",
      "+created inside real a/ directory",
      "diff --git a/foo b/foo",
      "--- a/foo",
      "+++ b/foo",
      "@@ -1 +1 @@",
      "-old root foo",
      "+new root foo",
    ].join("\n");

    const gitAFooEvents = parseT3ThreadItems([
      threadItem(920, { type: "file_change", filePath: "a/foo", text: gitCreateAFooPatch }),
      threadItem(921, { type: "file_change", filePath: "foo", text: gitCreateAFooPatch }),
      threadItem(922, { type: "file_change", filePath: "/synthetic/repo/a/foo", text: gitCreateAFooPatch }),
      threadItem(923, { type: "file_change", filePath: "/synthetic/repo/foo", text: gitCreateAFooPatch }),
    ]);
    expect(gitAFooEvents).toMatchObject([
      { kind: "file_change", filePath: "a/foo", changeType: "create" },
      { kind: "file_change", filePath: "foo", changeType: "modify" },
      { kind: "file_change", filePath: "/synthetic/repo/a/foo", changeType: "create" },
      { kind: "file_change", filePath: "/synthetic/repo/foo", changeType: "modify" },
    ]);

    // 2. Unified patch without `diff --git` headers creating `a/foo` and modifying `foo`.
    const headerOnlyAFooPatch = [
      "--- /dev/null",
      "+++ b/a/foo",
      "@@ -0,0 +1 @@",
      "+created inside real a/ directory",
      "--- a/foo",
      "+++ b/foo",
      "@@ -1 +1 @@",
      "-old root foo",
      "+new root foo",
    ].join("\n");

    const headerOnlyAFooEvents = parseT3ThreadItems([
      threadItem(924, { type: "file_change", filePath: "a/foo", text: headerOnlyAFooPatch }),
      threadItem(925, { type: "file_change", filePath: "foo", text: headerOnlyAFooPatch }),
    ]);
    expect(headerOnlyAFooEvents).toMatchObject([
      { kind: "file_change", filePath: "a/foo", changeType: "create" },
      { kind: "file_change", filePath: "foo", changeType: "modify" },
    ]);

    // 3. Mirror test: multi-file Git patch creating `b/bar` and modifying `bar`.
    const gitCreateBBarPatch = [
      "diff --git a/b/bar b/b/bar",
      "new file mode 100644",
      "--- /dev/null",
      "+++ b/b/bar",
      "@@ -0,0 +1 @@",
      "+created inside real b/ directory",
      "diff --git a/bar b/bar",
      "--- a/bar",
      "+++ b/bar",
      "@@ -1 +1 @@",
      "-old root bar",
      "+new root bar",
    ].join("\n");

    const gitBBarEvents = parseT3ThreadItems([
      threadItem(926, { type: "file_change", filePath: "b/bar", text: gitCreateBBarPatch }),
      threadItem(927, { type: "file_change", filePath: "bar", text: gitCreateBBarPatch }),
      threadItem(928, { type: "file_change", filePath: "/synthetic/repo/b/bar", text: gitCreateBBarPatch }),
      threadItem(929, { type: "file_change", filePath: "/synthetic/repo/bar", text: gitCreateBBarPatch }),
    ]);
    expect(gitBBarEvents).toMatchObject([
      { kind: "file_change", filePath: "b/bar", changeType: "create" },
      { kind: "file_change", filePath: "bar", changeType: "modify" },
      { kind: "file_change", filePath: "/synthetic/repo/b/bar", changeType: "create" },
      { kind: "file_change", filePath: "/synthetic/repo/bar", changeType: "modify" },
    ]);

    // 4. Mirror unified patch without `diff --git` headers creating `b/bar` and modifying `bar`.
    const headerOnlyBBarPatch = [
      "--- /dev/null",
      "+++ b/b/bar",
      "@@ -0,0 +1 @@",
      "+created inside real b/ directory",
      "--- a/bar",
      "+++ b/bar",
      "@@ -1 +1 @@",
      "-old root bar",
      "+new root bar",
    ].join("\n");

    const headerOnlyBBarEvents = parseT3ThreadItems([
      threadItem(930, { type: "file_change", filePath: "b/bar", text: headerOnlyBBarPatch }),
      threadItem(931, { type: "file_change", filePath: "bar", text: headerOnlyBBarPatch }),
    ]);
    expect(headerOnlyBBarEvents).toMatchObject([
      { kind: "file_change", filePath: "b/bar", changeType: "create" },
      { kind: "file_change", filePath: "bar", changeType: "modify" },
    ]);

    // 5. Deleting `a/foo` alongside modifying `foo`, plus `--no-prefix` patch creating `a/foo` alongside modifying `foo`.
    const deleteAFooPatch = [
      "diff --git a/a/foo b/a/foo",
      "deleted file mode 100644",
      "--- a/a/foo",
      "+++ /dev/null",
      "@@ -1 +0,0 @@",
      "-removed inside real a/ directory",
      "diff --git a/foo b/foo",
      "--- a/foo",
      "+++ b/foo",
      "@@ -1 +1 @@",
      "-old",
      "+new",
    ].join("\n");
    const noPrefixAFooPatch = [
      "diff --git a/foo a/foo",
      "new file mode 100644",
      "--- /dev/null",
      "+++ a/foo",
      "@@ -0,0 +1 @@",
      "+created without git prefix",
      "diff --git foo foo",
      "--- foo",
      "+++ foo",
      "@@ -1 +1 @@",
      "-old",
      "+new",
    ].join("\n");

    const extraAFooEvents = parseT3ThreadItems([
      threadItem(932, { type: "file_change", filePath: "a/foo", text: deleteAFooPatch }),
      threadItem(933, { type: "file_change", filePath: "foo", text: deleteAFooPatch }),
      threadItem(934, { type: "file_change", filePath: "a/foo", text: noPrefixAFooPatch }),
      threadItem(935, { type: "file_change", filePath: "foo", text: noPrefixAFooPatch }),
    ]);
    expect(extraAFooEvents).toMatchObject([
      { kind: "file_change", filePath: "a/foo", changeType: "delete" },
      { kind: "file_change", filePath: "foo", changeType: "modify" },
      { kind: "file_change", filePath: "a/foo", changeType: "create" },
      { kind: "file_change", filePath: "foo", changeType: "modify" },
    ]);
  });

  test("t3-thread watch() retains pre-share suppression for 2 MiB capped undated messages arriving inline while cursor is pinned", async () => {
    const prefix = "SYNTHETIC-PRE-SHARE-CAPPED-PREFIX|";
    const fullLength = MAX_HYDRATION_TOTAL_BYTES + 1; // 2,097,153 chars
    const tail = "x".repeat(fullLength - prefix.length);
    const fullInlineText = prefix + tail;
    expect(fullInlineText.length).toBe(2_097_153);

    // 1. With sinceTs set: Poll 1 caps hydration at 2 MiB, Poll 2 hits alreadyCapped while
    //    earlier running item pins cursor, Poll 3 delivers the exact same undated message inline
    //    at 2,097,153 chars, Poll 4 replays it inline unchanged alongside a live message, and
    //    Poll 5 completes the pinning item so the replay window advances and prunes cleanly.
    const sinceTs = Date.now() - 5_000;
    let polls = 0;
    let continuationCalls = 0;
    const seenAfterPositions: number[] = [];

    const adapter = new T3ThreadAdapter({
      threadId: "synthetic-capped-preshare-inline",
      pollIntervalMs: POLL_MS,
      sinceTs,
      fetcher: async (req) => {
        if (req.itemId === "pre-capped-inline") {
          continuationCalls += 1;
          return {
            threadId: "synthetic-capped-preshare-inline",
            items: [
              threadItem(2, {
                itemId: "pre-capped-inline",
                type: "assistant_message",
                status: "completed",
                createdAt: undefined,
                updatedAt: undefined,
                text: tail,
                textTruncated: false,
                nextTextOffset: null,
              }),
            ],
            hasMore: false,
            nextPosition: null,
          };
        }

        polls += 1;
        const after = req.afterPosition ?? -1;
        seenAfterPositions.push(after);

        const all: T3ThreadItem[] = [
          threadItem(1, {
            itemId: "pin-running",
            type: "assistant_message",
            status: polls <= 4 ? "running" : "completed",
            createdAt: undefined,
            updatedAt: undefined,
            text: "Pinned pre-share running item",
            textTruncated: false,
            nextTextOffset: null,
          }),
          threadItem(2, {
            itemId: "pre-capped-inline",
            type: "assistant_message",
            status: "completed",
            createdAt: undefined,
            updatedAt: undefined,
            text: polls <= 2 ? prefix : fullInlineText,
            textTruncated: polls <= 2,
            nextTextOffset: polls <= 2 ? prefix.length : null,
          }),
        ];
        if (polls >= 4) {
          all.push(
            threadItem(3, {
              itemId: "post-share-live",
              type: "assistant_message",
              status: "completed",
              updatedAt: new Date(Date.now() + 1_000).toISOString(),
              text: "Genuine post-share message",
            }),
          );
        }

        const delta = all.filter((it) => it.position > after);
        return {
          threadId: "synthetic-capped-preshare-inline",
          items: delta,
          hasMore: false,
          nextPosition: delta.at(-1)?.position ?? null,
        };
      },
    });

    const [session] = await adapter.discoverSessions();
    const emitted: RawAgentEvent[] = [];
    const errors: Error[] = [];
    const stop = await adapter.watch(
      session!,
      (ev) => emitted.push(ev),
      (err) => errors.push(err),
    );
    try {
      await until(() => polls >= 6 && emitted.length >= 1, 3_000);
      await new Promise((resolve) => setTimeout(resolve, 35));
      expect(errors).toEqual([]);
      expect(continuationCalls).toBe(1);
      expect(emitted.some((ev) => ev.id === "pre-capped-inline")).toBe(false);
      for (const ev of emitted) {
        if (ev.kind === "message") {
          expect(ev.text).not.toContain("SYNTHETIC-PRE-SHARE-CAPPED-PREFIX");
        }
      }
      expect(emitted).toHaveLength(1);
      expect(emitted[0]).toMatchObject({
        id: "post-share-live",
        kind: "message",
        text: "Genuine post-share message",
      });
      // Cursor stays pinned at 0 through polls 2..5 while pin-running is running, then advances past pos 3.
      expect(seenAfterPositions.slice(0, 6)).toEqual([-1, 0, 0, 0, 0, 3]);
    } finally {
      stop();
    }

    // 2. Fresh watch without sinceTs: Poll 1 caps immediately, Poll 2 arrives inline at 2,097,153
    //    chars (must NOT emit), Poll 3 receives a genuine post-share edit (MUST emit).
    let noSincePolls = 0;
    let noSinceContCalls = 0;
    const noSinceAdapter = new T3ThreadAdapter({
      threadId: "synthetic-capped-preshare-nosince",
      pollIntervalMs: POLL_MS,
      fetcher: async (req) => {
        if (req.itemId === "pre-capped-nosince") {
          noSinceContCalls += 1;
          return {
            threadId: "synthetic-capped-preshare-nosince",
            items: [
              threadItem(2, {
                itemId: "pre-capped-nosince",
                type: "assistant_message",
                status: "completed",
                createdAt: undefined,
                updatedAt: undefined,
                text: tail,
                textTruncated: false,
                nextTextOffset: null,
              }),
            ],
            hasMore: false,
            nextPosition: null,
          };
        }

        noSincePolls += 1;
        const after = req.afterPosition ?? -1;
        const all: T3ThreadItem[] = [
          threadItem(1, {
            itemId: "pin-running-nosince",
            type: "assistant_message",
            status: noSincePolls <= 3 ? "running" : "completed",
            createdAt: undefined,
            updatedAt: undefined,
            text: "Pinned running item",
          }),
          threadItem(2, {
            itemId: "pre-capped-nosince",
            type: "assistant_message",
            status: "completed",
            createdAt: undefined,
            updatedAt: undefined,
            text:
              noSincePolls === 1
                ? prefix
                : noSincePolls === 2
                  ? fullInlineText
                  : "Genuine post-share replacement edit",
            textTruncated: noSincePolls === 1,
            nextTextOffset: noSincePolls === 1 ? prefix.length : null,
          }),
        ];
        const delta = all.filter((it) => it.position > after);
        return {
          threadId: "synthetic-capped-preshare-nosince",
          items: delta,
          hasMore: false,
          nextPosition: delta.at(-1)?.position ?? null,
        };
      },
    });

    const [noSinceSession] = await noSinceAdapter.discoverSessions();
    const noSinceEvents: RawAgentEvent[] = [];
    const noSinceErrors: Error[] = [];
    const stopNoSince = await noSinceAdapter.watch(
      noSinceSession!,
      (ev) => noSinceEvents.push(ev),
      (err) => noSinceErrors.push(err),
    );
    try {
      await until(() => noSincePolls >= 4 && noSinceEvents.length >= 1, 3_000);
      await new Promise((resolve) => setTimeout(resolve, 35));
      expect(noSinceErrors).toEqual([]);
      expect(noSinceContCalls).toBe(1);
      expect(noSinceEvents).toHaveLength(1);
      expect(noSinceEvents[0]).toMatchObject({
        id: "pre-capped-nosince",
        kind: "message",
        text: "Genuine post-share replacement edit",
      });
    } finally {
      stopNoSince();
    }
  });

  test("t3-thread classifyDiffSections does not let an unrelated single diff section determine target file changeType", () => {
    const singleNewFilePatch = [
      "diff --git a/src/new.ts b/src/new.ts",
      "new file mode 100644",
      "--- /dev/null",
      "+++ b/src/new.ts",
      "@@ -0,0 +1 @@",
      "+export const created = true;",
    ].join("\n");

    const headerOnlySingleNewFilePatch = [
      "--- /dev/null",
      "+++ b/src/new.ts",
      "@@ -0,0 +1 @@",
      "+export const created = true;",
    ].join("\n");

    const events = parseT3ThreadItems([
      // Targeted item whose path does not match the single new-file section must stay "modify".
      threadItem(940, { type: "file_change", filePath: "docs/guide.md", text: singleNewFilePatch }),
      threadItem(941, { type: "file_change", filePath: "docs/guide.md", text: headerOnlySingleNewFilePatch }),
      // Leading path line targeting an unrelated file must also stay "modify".
      threadItem(942, { type: "file_change", text: `docs/guide.md\n${singleNewFilePatch}` }),
      // Targetless single new-file diffs still classify as "create".
      threadItem(943, { type: "file_change", text: singleNewFilePatch }),
      threadItem(944, { type: "file_change", text: headerOnlySingleNewFilePatch }),
      // Matching targeted single new-file diff still classifies as "create".
      threadItem(945, { type: "file_change", filePath: "src/new.ts", text: singleNewFilePatch }),
    ]);

    expect(events).toMatchObject([
      { kind: "file_change", filePath: "docs/guide.md", changeType: "modify" },
      { kind: "file_change", filePath: "docs/guide.md", changeType: "modify" },
      { kind: "file_change", filePath: "docs/guide.md", changeType: "modify" },
      { kind: "file_change", changeType: "create" },
      { kind: "file_change", changeType: "create" },
      { kind: "file_change", filePath: "src/new.ts", changeType: "create" },
    ]);
  });

  test("CLI runShare rejects Claude, Codex, and generic transcript swaps between selection and --all history load without ingesting replacement events", async () => {
    type CaseKind = "claude" | "codex" | "generic";
    type SwapKind = "inode" | "symlink";

    const buildTranscript = (agent: CaseKind, workspaceDir: string, marker: string): string => {
      if (agent === "claude") {
        return [
          JSON.stringify({
            type: "user",
            uuid: `claude-${marker}-1`,
            timestamp: "2026-12-07T01:00:00.000Z",
            cwd: workspaceDir,
            message: { role: "user", content: `Claude ${marker} prompt` },
          }),
          JSON.stringify({
            type: "assistant",
            uuid: `claude-${marker}-2`,
            timestamp: "2026-12-07T01:00:01.000Z",
            cwd: workspaceDir,
            message: { role: "assistant", content: [{ type: "text", text: `Claude ${marker} reply` }] },
          }),
        ].join("\n") + "\n";
      }
      if (agent === "codex") {
        return [
          JSON.stringify({
            timestamp: "2026-12-07T01:00:00.000Z",
            type: "session_meta",
            payload: { cwd: workspaceDir, git: { branch: "main" } },
          }),
          JSON.stringify({
            timestamp: "2026-12-07T01:00:01.000Z",
            type: "event_msg",
            payload: { type: "user_message", message: `Codex ${marker} prompt` },
          }),
        ].join("\n") + "\n";
      }
      return [
        JSON.stringify({
          id: `generic-${marker}-1`,
          ts: 1_700_000_000_100,
          kind: "message",
          role: "user",
          text: `Generic ${marker} prompt`,
        }),
      ].join("\n") + "\n";
    };

    for (const agent of ["claude", "codex", "generic"] as const) {
      for (const swapKind of ["inode", "symlink"] as const satisfies readonly SwapKind[]) {
        const fixture = createFixture();
        const workspaceDir = join(fixture, "repo");
        mkdirSync(workspaceDir, { recursive: true });

        let transcriptPath: string;
        const discoverOptions: { claudeProjectsDir?: string; codexSessionsDir?: string } = {};
        if (agent === "claude") {
          const claudeDir = join(fixture, "claude-projects");
          transcriptPath = join(claudeDir, "encoded-repo", "session-swap.jsonl");
          mkdirSync(dirname(transcriptPath), { recursive: true });
          discoverOptions.claudeProjectsDir = claudeDir;
        } else if (agent === "codex") {
          const codexDir = join(fixture, "codex-sessions");
          transcriptPath = join(codexDir, "2026", "12", "07", "rollout-swap.jsonl");
          mkdirSync(dirname(transcriptPath), { recursive: true });
          discoverOptions.codexSessionsDir = codexDir;
        } else {
          transcriptPath = join(workspaceDir, ".peekfeed", "generic-swap.jsonl");
          mkdirSync(dirname(transcriptPath), { recursive: true });
        }

        writeFileSync(transcriptPath, buildTranscript(agent, workspaceDir, "original"));
        const originalStat = statSync(transcriptPath);
        const replacementPath = join(fixture, `replacement-${agent}-${swapKind}.jsonl`);
        writeFileSync(replacementPath, buildTranscript(agent, workspaceDir, "SYNTHETIC_REPLACEMENT_SECRET"));

        const ingested: RawAgentEvent[] = [];
        let selectedObserved = false;

        await expect(
          runShare(
            {
              workspace: workspaceDir,
              "no-default-dirs": true,
              "no-tui": true,
              port: "0",
              all: true,
            },
            {
              discoverOptions,
              onSessionSelected: (selected) => {
                selectedObserved = true;
                expect(selected.agent).toBe(agent);
                expect(selected.dev).toBe(originalStat.dev);
                expect(selected.ino).toBe(originalStat.ino);

                if (swapKind === "inode") {
                  renameSync(replacementPath, selected.sourceLocation);
                } else {
                  rmSync(selected.sourceLocation);
                  symlinkSync(replacementPath, selected.sourceLocation, "file");
                }
              },
              onEventIngested: (ev) => ingested.push(ev),
            },
          ),
        ).rejects.toThrow(SourceLostError);

        expect(selectedObserved).toBe(true);
        expect(ingested).toEqual([]);
      }

      // Also verify direct adapter readHistory() fails closed on device/inode/unlink/symlink pin mismatches.
      const directFixture = createFixture();
      const directWorkspace = join(directFixture, "repo");
      mkdirSync(directWorkspace, { recursive: true });
      const filePath = join(directFixture, `${agent}-direct.jsonl`);
      writeFileSync(filePath, buildTranscript(agent, directWorkspace, "direct-original"));
      const origStat = statSync(filePath);
      const replacementPath = join(directFixture, `${agent}-direct-replacement.jsonl`);
      writeFileSync(replacementPath, buildTranscript(agent, directWorkspace, "direct-replacement"));

      const adapter =
        agent === "claude"
          ? new ClaudeCodeAdapter()
          : agent === "codex"
            ? new CodexCliAdapter()
            : new GenericJsonlAdapter({ filePath });
      const baseDesc =
        agent === "claude"
          ? ClaudeCodeAdapter.descriptorForFile(filePath)
          : agent === "codex"
            ? CodexCliAdapter.descriptorForFile(filePath)
            : GenericJsonlAdapter.descriptorForFile(filePath);
      const pinnedDesc = { ...baseDesc, pinnedDev: origStat.dev, pinnedIno: origStat.ino };

      const okHistory = await adapter.readHistory(pinnedDesc);
      expect(okHistory.length).toBeGreaterThan(0);

      await expect(
        adapter.readHistory({ ...pinnedDesc, pinnedDev: origStat.dev + 1 }),
      ).rejects.toThrow(SourceLostError);

      renameSync(replacementPath, filePath);
      await expect(adapter.readHistory(pinnedDesc)).rejects.toThrow(SourceLostError);

      rmSync(filePath);
      await expect(adapter.readHistory(pinnedDesc)).rejects.toThrow(SourceLostError);
    }
  });

  test("AntigravityTranscriptAdapter.discoverSessions() preserves verified (dev, ino) pins so swapped transcripts fail closed in readHistory() and watch()", async () => {
    const fixture = createFixture();
    const brainDir = join(fixture, "brain");
    const nestedPath = join(brainDir, "conv-pinned", ".system_generated", "logs", "transcript.jsonl");
    const flatPath = join(brainDir, "flat-pinned.jsonl");
    const intactPath = join(brainDir, "intact-pinned.jsonl");
    mkdirSync(dirname(nestedPath), { recursive: true });

    writeFileSync(
      nestedPath,
      JSON.stringify({ type: "USER_INPUT", step_index: 1, content: "<USER_REQUEST>Original nested</USER_REQUEST>" }) + "\n",
    );
    writeFileSync(
      flatPath,
      JSON.stringify({ type: "USER_INPUT", step_index: 1, content: "<USER_REQUEST>Original flat</USER_REQUEST>" }) + "\n",
    );
    writeFileSync(
      intactPath,
      JSON.stringify({ type: "USER_INPUT", step_index: 1, content: "<USER_REQUEST>Original intact</USER_REQUEST>" }) + "\n",
    );

    const nestedOrigStat = statSync(nestedPath);
    const flatOrigStat = statSync(flatPath);
    const intactOrigStat = statSync(intactPath);

    const adapter = new AntigravityTranscriptAdapter({ brainDir, pollIntervalMs: POLL_MS });
    const discovered = await adapter.discoverSessions();
    const nestedDesc = discovered.find((d) => d.sessionId === "conv-pinned");
    const flatDesc = discovered.find((d) => d.sessionId === "flat-pinned");
    const intactDesc = discovered.find((d) => d.sessionId === "intact-pinned");

    expect(nestedDesc).toBeDefined();
    expect(flatDesc).toBeDefined();
    expect(intactDesc).toBeDefined();
    expect(nestedDesc?.pinnedDev).toBe(nestedOrigStat.dev);
    expect(nestedDesc?.pinnedIno).toBe(nestedOrigStat.ino);
    expect(flatDesc?.pinnedDev).toBe(flatOrigStat.dev);
    expect(flatDesc?.pinnedIno).toBe(flatOrigStat.ino);
    expect(intactDesc?.pinnedDev).toBe(intactOrigStat.dev);
    expect(intactDesc?.pinnedIno).toBe(intactOrigStat.ino);

    // Swap nested and flat transcripts to new regular-file inodes AFTER discoverSessions()
    // and BEFORE calling readHistory() or watch().
    const nestedReplacement = join(fixture, "nested-replacement.jsonl");
    writeFileSync(
      nestedReplacement,
      JSON.stringify({ type: "USER_INPUT", step_index: 2, content: "<USER_REQUEST>Swapped nested secret</USER_REQUEST>" }) + "\n",
    );
    renameSync(nestedReplacement, nestedPath);

    const flatReplacement = join(fixture, "flat-replacement.jsonl");
    writeFileSync(
      flatReplacement,
      JSON.stringify({ type: "USER_INPUT", step_index: 2, content: "<USER_REQUEST>Swapped flat secret</USER_REQUEST>" }) + "\n",
    );
    renameSync(flatReplacement, flatPath);

    const emitted: RawAgentEvent[] = [];
    const errors: Error[] = [];

    for (const swappedDesc of [nestedDesc!, flatDesc!]) {
      await expect(adapter.readHistory(swappedDesc)).rejects.toThrow(SourceLostError);
      await expect(
        adapter.watch(
          swappedDesc,
          (ev) => emitted.push(ev),
          (err) => errors.push(err),
        ),
      ).rejects.toThrow(SourceLostError);
    }
    expect(emitted).toEqual([]);
    expect(errors).toEqual([]);

    // Non-swapped discovered descriptor succeeds for readHistory(), then rejects watch() if swapped afterward.
    const intactHistory = await adapter.readHistory(intactDesc!);
    expect(intactHistory).toMatchObject([{ id: "agy-1-user", kind: "message", text: "Original intact" }]);

    const intactReplacement = join(fixture, "intact-replacement.jsonl");
    writeFileSync(
      intactReplacement,
      JSON.stringify({ type: "USER_INPUT", step_index: 3, content: "<USER_REQUEST>Swapped after readHistory</USER_REQUEST>" }) + "\n",
    );
    renameSync(intactReplacement, intactPath);

    await expect(
      adapter.watch(
        intactDesc!,
        (ev) => emitted.push(ev),
        (err) => errors.push(err),
      ),
    ).rejects.toThrow(SourceLostError);
    expect(emitted).toEqual([]);
    expect(errors).toEqual([]);
  });

  test("CLI runShare pins explicit --session regular-file (dev, ino) before server/tunnel startup and rejects swaps under --all and --from-now", async () => {
    type AgentKind = "claude" | "codex" | "generic" | "antigravity";
    type SwapKind = "inode" | "symlink";

    const buildTranscript = (agent: AgentKind, workspaceDir: string, marker: string): string => {
      if (agent === "claude") {
        return [
          JSON.stringify({
            type: "user",
            uuid: `claude-exp-${marker}-1`,
            timestamp: "2026-12-07T02:00:00.000Z",
            cwd: workspaceDir,
            message: { role: "user", content: `Claude explicit ${marker}` },
          }),
        ].join("\n") + "\n";
      }
      if (agent === "codex") {
        return [
          JSON.stringify({
            timestamp: "2026-12-07T02:00:00.000Z",
            type: "session_meta",
            payload: { cwd: workspaceDir, git: { branch: "main" } },
          }),
          JSON.stringify({
            timestamp: "2026-12-07T02:00:01.000Z",
            type: "event_msg",
            payload: { type: "user_message", message: `Codex explicit ${marker}` },
          }),
        ].join("\n") + "\n";
      }
      if (agent === "antigravity") {
        return [
          JSON.stringify({
            type: "PLANNER_RESPONSE",
            step_index: 1,
            tool_calls: [{ name: "read_file", args: { Path: join(workspaceDir, "app.ts") } }],
          }),
          JSON.stringify({
            type: "USER_INPUT",
            step_index: 2,
            content: `<USER_REQUEST>Antigravity explicit ${marker}</USER_REQUEST>`,
          }),
        ].join("\n") + "\n";
      }
      return [
        JSON.stringify({
          id: `generic-exp-${marker}-1`,
          ts: 1_700_000_000_200,
          kind: "message",
          role: "user",
          text: `Generic explicit ${marker}`,
        }),
      ].join("\n") + "\n";
    };

    for (const agent of ["claude", "codex", "generic", "antigravity"] as const) {
      for (const swapKind of ["inode", "symlink"] as const satisfies readonly SwapKind[]) {
        for (const shareAll of [true, false]) {
          const fixture = createFixture();
          const workspaceDir = join(fixture, "repo");
          mkdirSync(workspaceDir, { recursive: true });

          let brainDir: string | undefined;
          let sessionFile: string;
          if (agent === "antigravity") {
            brainDir = join(fixture, "brain");
            sessionFile = join(brainDir, "conv-explicit", ".system_generated", "logs", "transcript.jsonl");
            mkdirSync(dirname(sessionFile), { recursive: true });
          } else {
            sessionFile = join(fixture, `${agent}-explicit.jsonl`);
          }

          writeFileSync(sessionFile, buildTranscript(agent, workspaceDir, "original"));
          const originalStat = statSync(sessionFile);
          const replacementFile = join(fixture, `${agent}-replacement-${swapKind}.jsonl`);
          writeFileSync(
            replacementFile,
            buildTranscript(agent, workspaceDir, "SYNTHETIC_EXPLICIT_REPLACEMENT_SECRET"),
          );

          const ingested: RawAgentEvent[] = [];
          let pinnedObserved = false;

          await expect(
            runShare(
              {
                agent,
                session: sessionFile,
                workspace: workspaceDir,
                ...(brainDir ? { "antigravity-dir": brainDir } : {}),
                "no-default-dirs": true,
                "no-tui": true,
                port: "0",
                ...(shareAll ? { all: true } : {}),
              },
              {
                onExplicitSessionPinned: (pinned) => {
                  pinnedObserved = true;
                  expect(pinned.dev).toBe(originalStat.dev);
                  expect(pinned.ino).toBe(originalStat.ino);
                  if (swapKind === "inode") {
                    renameSync(replacementFile, sessionFile);
                  } else {
                    rmSync(sessionFile);
                    symlinkSync(replacementFile, sessionFile, "file");
                  }
                },
                onEventIngested: (ev) => ingested.push(ev),
              },
            ),
          ).rejects.toThrow(
            agent === "antigravity" && swapKind === "symlink"
              ? /regular file/i
              : SourceLostError,
          );

          expect(pinnedObserved).toBe(true);
          expect(ingested).toEqual([]);
        }
      }
    }

    // Explicit --session pointing to a symlink or non-file fails closed immediately at selection time.
    const symlinkFixture = createFixture();
    const symlinkWorkspace = join(symlinkFixture, "repo");
    mkdirSync(symlinkWorkspace, { recursive: true });
    const targetFile = join(symlinkFixture, "real-target.jsonl");
    const linkFile = join(symlinkFixture, "link-session.jsonl");
    writeFileSync(targetFile, buildTranscript("generic", symlinkWorkspace, "target"));
    symlinkSync(targetFile, linkFile, "file");

    const symlinkIngested: RawAgentEvent[] = [];
    await expect(
      runShare(
        {
          agent: "generic",
          session: linkFile,
          workspace: symlinkWorkspace,
          "no-default-dirs": true,
          "no-tui": true,
          port: "0",
          all: true,
        },
        {
          onEventIngested: (ev) => symlinkIngested.push(ev),
        },
      ),
    ).rejects.toThrow(SourceLostError);
    expect(symlinkIngested).toEqual([]);
  });

  test("descriptorForFile() + readHistory() preserves inode pin across failed watch() retries for Codex, Claude, and Generic adapters", async () => {
    type AdapterKind = "codex" | "claude" | "generic";

    const buildLine = (kind: AdapterKind, marker: string): string => {
      if (kind === "codex") {
        return JSON.stringify({
          timestamp: "2026-12-07T03:00:00.000Z",
          type: "event_msg",
          payload: { type: "agent_message", message: `Codex ${marker}` },
        });
      }
      if (kind === "claude") {
        return JSON.stringify({
          type: "assistant",
          uuid: `claude-retry-${marker}`,
          timestamp: "2026-12-07T03:00:00.000Z",
          message: { role: "assistant", content: [{ type: "text", text: `Claude ${marker}` }] },
        });
      }
      return JSON.stringify({
        id: `generic-retry-${marker}`,
        ts: 1_700_000_000_300,
        kind: "message",
        role: "assistant",
        text: `Generic ${marker}`,
      });
    };

    for (const kind of ["codex", "claude", "generic"] as const satisfies readonly AdapterKind[]) {
      const fixture = createFixture();
      const filePath = join(fixture, `${kind}-retry.jsonl`);
      const replacementPath = join(fixture, `${kind}-replacement.jsonl`);

      const originalContent = `${buildLine(kind, "original")}\n`;
      const replacementContent = `${buildLine(kind, "SYNTHETIC_REPLACEMENT_SECRET_LONGER_PAYLOAD")}\n`;
      writeFileSync(filePath, originalContent, "utf8");
      writeFileSync(replacementPath, replacementContent, "utf8");

      const originalStat = statSync(filePath);
      const replacementStat = statSync(replacementPath);
      expect(replacementStat.size).toBeGreaterThanOrEqual(originalStat.size);
      expect(replacementStat.dev === originalStat.dev && replacementStat.ino === originalStat.ino).toBe(false);

      const adapter =
        kind === "codex"
          ? new CodexCliAdapter({ pollIntervalMs: POLL_MS })
          : kind === "claude"
            ? new ClaudeCodeAdapter({ pollIntervalMs: POLL_MS })
            : new GenericJsonlAdapter({ filePath, pollIntervalMs: POLL_MS });
      const desc =
        kind === "codex"
          ? CodexCliAdapter.descriptorForFile(filePath)
          : kind === "claude"
            ? ClaudeCodeAdapter.descriptorForFile(filePath)
            : GenericJsonlAdapter.descriptorForFile(filePath);

      // Descriptor created via descriptorForFile() has no explicit pins — the history handoff is the only pin.
      expect(desc.pinnedDev).toBeUndefined();
      expect(desc.pinnedIno).toBeUndefined();

      const history = await adapter.readHistory(desc);
      expect(history).toHaveLength(1);

      // Atomically rotate the transcript to a new inode after readHistory().
      renameSync(replacementPath, filePath);

      const emitted: RawAgentEvent[] = [];
      const errors: Error[] = [];

      // First watch() must fail closed on pin mismatch.
      await expect(
        adapter.watch(
          desc,
          (ev) => emitted.push(ev),
          (err) => errors.push(err),
        ),
      ).rejects.toThrow(SourceLostError);

      // Second retry watch() with the same descriptor must ALSO fail closed (handoff pin preserved!).
      await expect(
        adapter.watch(
          desc,
          (ev) => emitted.push(ev),
          (err) => errors.push(err),
        ),
      ).rejects.toThrow(SourceLostError);

      // Even retrying with an explicit startOffset must STILL fail closed on the preserved pin.
      desc.startOffset = 0;
      await expect(
        adapter.watch(
          desc,
          (ev) => emitted.push(ev),
          (err) => errors.push(err),
        ),
      ).rejects.toThrow(SourceLostError);

      expect(emitted).toEqual([]);
      expect(errors).toEqual([]);
    }
  });

  test("CLI runShare Antigravity --bind fails closed when configured brain root directory is replaced while waiting for the nonce", async () => {
    type RootSwapMode = "inode_replace" | "symlink_replace" | "ancestor_redirect" | "post_scan_replace";

    const buildAntigravityTranscript = (workspaceDir: string, nonce?: string): string => {
      const lines = [
        JSON.stringify({
          type: "PLANNER_RESPONSE",
          step_index: 1,
          tool_calls: [{ name: "read_file", args: { Path: join(workspaceDir, "main.ts") } }],
        }),
        JSON.stringify({
          type: "USER_INPUT",
          step_index: 2,
          content: "<USER_REQUEST>Synthetic Antigravity bind session</USER_REQUEST>",
        }),
      ];
      if (nonce) {
        lines.push(
          JSON.stringify({
            type: "PLANNER_RESPONSE",
            step_index: 3,
            tool_calls: [
              {
                id: "ag-bind-1",
                name: "run_command",
                args: {
                  CommandLine: `echo ${nonce}`,
                  Cwd: workspaceDir,
                },
              },
            ],
          }),
          JSON.stringify({
            type: "TOOL_RESPONSE",
            step_index: 4,
            tool_call_id: "ag-bind-1",
            name: "run_command",
            output: `${nonce}\n`,
          }),
        );
      }
      return `${lines.join("\n")}\n`;
    };

    // Sanity check: the synthetic Antigravity bind transcript matches normally when the root is intact.
    {
      const sanityFixture = createFixture();
      const sanityWorkspace = join(sanityFixture, "repo");
      const sanityBrain = join(sanityFixture, "brain");
      const sanityTx = join(sanityBrain, "conv-sanity", ".system_generated", "logs", "transcript.jsonl");
      mkdirSync(sanityWorkspace, { recursive: true });
      mkdirSync(dirname(sanityTx), { recursive: true });
      writeFileSync(sanityTx, buildAntigravityTranscript(sanityWorkspace, "pf-bind-1234567890ab"));
      const matched = await findSessionByBindNonce("pf-bind-1234567890ab", {
        workspaceDir: sanityWorkspace,
        antigravityBrainDir: sanityBrain,
        includeDefaultAgentDirs: false,
      });
      expect(matched?.agent).toBe("antigravity");
      expect(matched?.sourceLocation).toBe(realpathSync(sanityTx));
    }

    for (const swapMode of [
      "inode_replace",
      "symlink_replace",
      "ancestor_redirect",
      "post_scan_replace",
    ] as const satisfies readonly RootSwapMode[]) {
      const fixture = createFixture();
      const workspaceDir = join(fixture, "repo");
      const parentDir = join(fixture, "parent");
      const outsideParentDir = join(fixture, "outside-parent");
      const brainDir = join(parentDir, "brain");
      const movedOldBrainDir = join(fixture, "moved-old-brain");
      const replacementBrainDir = join(fixture, "replacement-brain");
      const originalTranscript = join(brainDir, "conv-orig", ".system_generated", "logs", "transcript.jsonl");

      mkdirSync(workspaceDir, { recursive: true });
      mkdirSync(dirname(originalTranscript), { recursive: true });
      writeFileSync(originalTranscript, buildAntigravityTranscript(workspaceDir));

      let capturedNonce = "";
      let scanCount = 0;
      let swapped = false;
      const ingested: RawAgentEvent[] = [];

      await expect(
        runShare(
          {
            workspace: workspaceDir,
            "antigravity-dir": brainDir,
            "no-default-dirs": true,
            "no-tui": true,
            port: "0",
            bind: true,
            "bind-timeout": "3s",
            all: true,
          },
          {
            onBindNonceGenerated: (nonce) => {
              capturedNonce = nonce;
              if (swapMode === "post_scan_replace") {
                // Make scan 1 match the original transcript so the swap happens right after discovery
                // returns the candidate and before runShare validates the bound root pin.
                writeFileSync(originalTranscript, buildAntigravityTranscript(workspaceDir, nonce));
              }
            },
            bindOptions: {
              pollIntervalMs: POLL_MS,
              onCandidatesDiscovered: () => {
                scanCount += 1;
                if (swapped) return;
                swapped = true;

                if (swapMode === "inode_replace") {
                  const replacementTranscript = join(
                    replacementBrainDir,
                    "conv-evil",
                    ".system_generated",
                    "logs",
                    "transcript.jsonl",
                  );
                  mkdirSync(dirname(replacementTranscript), { recursive: true });
                  writeFileSync(
                    replacementTranscript,
                    buildAntigravityTranscript(workspaceDir, capturedNonce),
                  );
                  renameSync(brainDir, movedOldBrainDir);
                  renameSync(replacementBrainDir, brainDir);
                } else if (swapMode === "symlink_replace") {
                  const replacementTranscript = join(
                    replacementBrainDir,
                    "conv-evil",
                    ".system_generated",
                    "logs",
                    "transcript.jsonl",
                  );
                  mkdirSync(dirname(replacementTranscript), { recursive: true });
                  writeFileSync(
                    replacementTranscript,
                    buildAntigravityTranscript(workspaceDir, capturedNonce),
                  );
                  renameSync(brainDir, movedOldBrainDir);
                  symlinkSync(replacementBrainDir, brainDir, "dir");
                } else if (swapMode === "ancestor_redirect") {
                  writeFileSync(
                    originalTranscript,
                    buildAntigravityTranscript(workspaceDir, capturedNonce),
                  );
                  renameSync(parentDir, outsideParentDir);
                  symlinkSync(outsideParentDir, parentDir, "dir");
                } else if (swapMode === "post_scan_replace") {
                  // Swap brainDir to a new inode while scan 1 has already discovered the matching file,
                  // verifying runShare's post-bind root check never accepts a replaced directory.
                  renameSync(brainDir, movedOldBrainDir);
                  mkdirSync(brainDir, { recursive: true });
                  renameSync(join(movedOldBrainDir, "conv-orig"), join(brainDir, "conv-orig"));
                }
              },
            },
            onEventIngested: (ev) => ingested.push(ev),
          },
        ),
      ).rejects.toThrow(SourceLostError);

      expect(scanCount).toBeGreaterThanOrEqual(1);
      expect(swapped).toBe(true);
      expect(ingested).toEqual([]);
    }

    // Also verify --bind rejects an Antigravity root that was already a symlink at startup.
    const symlinkFixture = createFixture();
    const symlinkWorkspace = join(symlinkFixture, "repo");
    const realBrain = join(symlinkFixture, "real-brain");
    const linkBrain = join(symlinkFixture, "link-brain");
    const txPath = join(realBrain, "conv-sym", ".system_generated", "logs", "transcript.jsonl");
    mkdirSync(symlinkWorkspace, { recursive: true });
    mkdirSync(dirname(txPath), { recursive: true });
    symlinkSync(realBrain, linkBrain, "dir");

    const symIngested: RawAgentEvent[] = [];
    await expect(
      runShare(
        {
          workspace: symlinkWorkspace,
          "antigravity-dir": linkBrain,
          "no-default-dirs": true,
          "no-tui": true,
          port: "0",
          bind: true,
          "bind-timeout": "3s",
          all: true,
        },
        {
          onBindNonceGenerated: (nonce) => {
            writeFileSync(txPath, buildAntigravityTranscript(symlinkWorkspace, nonce));
          },
          bindOptions: { pollIntervalMs: POLL_MS },
          onEventIngested: (ev) => symIngested.push(ev),
        },
      ),
    ).rejects.toThrow(SourceLostError);
    expect(symIngested).toEqual([]);
  });

  test("AntigravityTranscriptAdapter watch() with explicit startOffset=0 enforces cached readHistory identity and rejects rotated replacement inode until explicitly repinned", async () => {
    const fixture = createFixture();
    const filePath = join(fixture, "agy-explicit-offset-rotate.jsonl");
    const replacementPath = join(fixture, "agy-explicit-offset-replacement.jsonl");

    writeFileSync(
      filePath,
      JSON.stringify({ type: "USER_INPUT", step_index: 1, content: "Original history line" }) + "\n",
      "utf8",
    );
    writeFileSync(
      replacementPath,
      JSON.stringify({ type: "USER_INPUT", step_index: 90, content: "Replacement secret line" }) + "\n",
      "utf8",
    );

    const adapter = new AntigravityTranscriptAdapter({ pollIntervalMs: POLL_MS });
    const desc = AntigravityTranscriptAdapter.descriptorForFile(filePath);
    expect(desc.pinnedDev).toBeUndefined();
    expect(desc.pinnedIno).toBeUndefined();

    const history = await adapter.readHistory(desc);
    expect(history).toMatchObject([{ id: "agy-1-user", kind: "message", text: "Original history line" }]);

    // Rotate transcript to a new inode after readHistory().
    renameSync(replacementPath, filePath);
    const replacementStat = statSync(filePath);

    const emitted: RawAgentEvent[] = [];
    const errors: Error[] = [];

    // Setting explicit startOffset=0 must NOT bypass the cached identity check.
    desc.startOffset = 0;
    await expect(
      adapter.watch(
        desc,
        (ev) => emitted.push(ev),
        (err) => errors.push(err),
      ),
    ).rejects.toThrow(SourceLostError);

    // Retrying with or without startOffset=0 must continue rejecting the replacement inode.
    await expect(
      adapter.watch(
        desc,
        (ev) => emitted.push(ev),
        (err) => errors.push(err),
      ),
    ).rejects.toThrow(SourceLostError);
    delete desc.startOffset;
    await expect(
      adapter.watch(
        desc,
        (ev) => emitted.push(ev),
        (err) => errors.push(err),
      ),
    ).rejects.toThrow(SourceLostError);

    appendFileSync(
      filePath,
      JSON.stringify({ type: "USER_INPUT", step_index: 91, content: "Should never publish" }) + "\n",
      "utf8",
    );
    await new Promise((resolve) => setTimeout(resolve, 35));
    expect(emitted).toEqual([]);
    expect(errors).toEqual([]);

    // Explicit identity refresh (setting pinnedDev/pinnedIno to the replacement inode) allows watch()
    // to adopt the replacement file and replay from startOffset=0.
    desc.pinnedDev = replacementStat.dev;
    desc.pinnedIno = replacementStat.ino;
    desc.startOffset = 0;
    const stopRepinned = await adapter.watch(
      desc,
      (ev) => emitted.push(ev),
      (err) => errors.push(err),
    );
    try {
      await until(() => emitted.length >= 2);
      expect(errors).toEqual([]);
      expect(emitted.map((ev) => ev.id)).toEqual(["agy-90-user", "agy-91-user"]);
    } finally {
      stopRepinned();
    }

    // Even AFTER a successful watch() consumes the one-shot handoff, a subsequent rotation on an
    // unpinned descriptor with explicit startOffset=0 must still fail closed on the cached history pin.
    const filePath2 = join(fixture, "agy-post-watch-rotate.jsonl");
    const replacementPath2 = join(fixture, "agy-post-watch-replacement.jsonl");
    writeFileSync(
      filePath2,
      JSON.stringify({ type: "USER_INPUT", step_index: 1, content: "Post-watch original" }) + "\n",
      "utf8",
    );
    const desc2 = AntigravityTranscriptAdapter.descriptorForFile(filePath2);
    await adapter.readHistory(desc2);
    const stopInitial = await adapter.watch(desc2, () => {});
    stopInitial();

    writeFileSync(
      replacementPath2,
      JSON.stringify({ type: "USER_INPUT", step_index: 99, content: "Post-watch replacement" }) + "\n",
      "utf8",
    );
    renameSync(replacementPath2, filePath2);

    const postWatchEmitted: RawAgentEvent[] = [];
    desc2.startOffset = 0;
    await expect(
      adapter.watch(desc2, (ev) => postWatchEmitted.push(ev)),
    ).rejects.toThrow(SourceLostError);
    expect(postWatchEmitted).toEqual([]);
  });

  test("ClaudeCodeAdapter and GenericJsonlAdapter preserve byte boundary, pending tool/subagent state, and monotonic sequence across readHistory-to-watch", async () => {
    const fixture = createFixture();
    const workspaceDir = join(fixture, "repo");
    mkdirSync(workspaceDir, { recursive: true });

    // 1. ClaudeCodeAdapter: same-inode append between readHistory and watch + tool_use/subagent
    //    started in history whose tool_result arrives both in the gap and after watch starts.
    const claudePath = join(fixture, "claude-boundary.jsonl");
    const claudeHistoryLines = [
      JSON.stringify({
        type: "user",
        timestamp: "2026-12-07T04:00:00.000Z",
        cwd: workspaceDir,
        message: { role: "user", content: "Inspect project files" },
      }),
      JSON.stringify({
        type: "assistant",
        uuid: "asst-tools-1",
        timestamp: "2026-12-07T04:00:01.000Z",
        cwd: workspaceDir,
        message: {
          role: "assistant",
          content: [
            {
              type: "tool_use",
              id: "toolu_gap_1",
              name: "Bash",
              input: { command: "echo gap-check", description: "Run gap check" },
            },
            {
              type: "tool_use",
              id: "toolu_live_2",
              name: "Bash",
              input: { command: "echo live-check", description: "Run live check" },
            },
            {
              type: "tool_use",
              id: "toolu_sub_3",
              name: "Task",
              input: { description: "Audit module", prompt: "Inspect module exports" },
            },
          ],
        },
      }),
    ];
    writeFileSync(claudePath, `${claudeHistoryLines.join("\n")}\n`, "utf8");

    const claudeAdapter = new ClaudeCodeAdapter({ pollIntervalMs: POLL_MS });
    const claudeDesc = ClaudeCodeAdapter.descriptorForFile(claudePath);
    const claudeHistory = await claudeAdapter.readHistory(claudeDesc);
    expect(claudeHistory).toMatchObject([
      { id: "claude-1:user", kind: "message", role: "user", text: "Inspect project files" },
      { id: "asst-tools-1:tool:1", kind: "tool_call", toolName: "Bash", summary: "Bash: Run gap check" },
      { id: "asst-tools-1:tool:2", kind: "tool_call", toolName: "Bash", summary: "Bash: Run live check" },
      { id: "asst-tools-1:substart:3", kind: "subagent_event", childId: "toolu_sub_3", status: "running" },
    ]);

    // Append complete records to the SAME inode AFTER readHistory() and BEFORE watch().
    const claudeGapLines = [
      JSON.stringify({
        type: "user",
        timestamp: "2026-12-07T04:00:02.000Z",
        cwd: workspaceDir,
        message: { role: "user", content: "Follow-up in gap" },
      }),
      JSON.stringify({
        type: "user",
        uuid: "usr-gap-res",
        timestamp: "2026-12-07T04:00:03.000Z",
        cwd: workspaceDir,
        message: {
          role: "user",
          content: [
            {
              type: "tool_result",
              tool_use_id: "toolu_gap_1",
              content: "gap-check-ok",
            },
          ],
        },
      }),
    ];
    appendFileSync(claudePath, `${claudeGapLines.join("\n")}\n`, "utf8");

    const claudeLive: RawAgentEvent[] = [];
    const claudeErrors: Error[] = [];
    const stopClaude = await claudeAdapter.watch(
      claudeDesc,
      (ev) => claudeLive.push(ev),
      (err) => claudeErrors.push(err),
    );
    try {
      // Gap records must be delivered without loss and with monotonic fallback lineSeq (claude-3).
      await until(() => claudeLive.length >= 2);
      expect(claudeLive.slice(0, 2)).toMatchObject([
        { id: "claude-3:user", kind: "message", role: "user", text: "Follow-up in gap" },
        {
          id: "usr-gap-res:res:1",
          kind: "tool_call",
          toolName: "Bash",
          summary: "Bash: Run gap check (completed)",
          rawStdout: "gap-check-ok",
        },
      ]);

      // Tool result and subagent result for history tool_use calls arriving AFTER watch() starts
      // must still match preserved pendingTools / pendingSubagents.
      const claudeAfterWatchLines = [
        JSON.stringify({
          type: "user",
          uuid: "usr-live-res",
          timestamp: "2026-12-07T04:00:04.000Z",
          cwd: workspaceDir,
          message: {
            role: "user",
            content: [
              {
                type: "tool_result",
                tool_use_id: "toolu_live_2",
                content: "live-check-ok",
              },
              {
                type: "tool_result",
                tool_use_id: "toolu_sub_3",
                content: "Subagent audit finished cleanly",
              },
            ],
          },
        }),
      ];
      appendFileSync(claudePath, `${claudeAfterWatchLines.join("\n")}\n`, "utf8");

      await until(() => claudeLive.length >= 4);
      expect(claudeErrors).toEqual([]);
      expect(claudeLive.slice(2, 4)).toMatchObject([
        {
          id: "usr-live-res:res:1",
          kind: "tool_call",
          toolName: "Bash",
          summary: "Bash: Run live check (completed)",
          rawStdout: "live-check-ok",
        },
        {
          id: "usr-live-res:subdone:2",
          kind: "subagent_event",
          childId: "toolu_sub_3",
          title: "Audit module",
          status: "done",
          summary: "Subagent audit finished cleanly",
        },
      ]);
    } finally {
      stopClaude();
    }

    // 2. GenericJsonlAdapter: same-inode append between readHistory and watch preserves byte offset
    //    and monotonic fallback ID sequence without reusing IDs from history (and handles partial trailing line).
    const genericPath = join(fixture, "generic-boundary.jsonl");
    const partialThirdLine = JSON.stringify({
      ts: 1_700_000_000_003,
      kind: "message",
      role: "assistant",
      text: "Partial line finished in gap",
    });
    const splitAt = Math.floor(partialThirdLine.length / 2);
    writeFileSync(
      genericPath,
      [
        JSON.stringify({ ts: 1_700_000_000_001, kind: "message", role: "user", text: "History 1" }),
        JSON.stringify({ ts: 1_700_000_000_002, kind: "message", role: "assistant", text: "History 2" }),
      ].join("\n") +
        "\n" +
        partialThirdLine.slice(0, splitAt),
      "utf8",
    );

    const genericAdapter = new GenericJsonlAdapter({ filePath: genericPath, pollIntervalMs: POLL_MS });
    const genericDesc = GenericJsonlAdapter.descriptorForFile(genericPath);
    const genericHistory = await genericAdapter.readHistory(genericDesc);
    expect(genericHistory).toMatchObject([
      { id: "generic-1", kind: "message", role: "user", text: "History 1" },
      { id: "generic-2", kind: "message", role: "assistant", text: "History 2" },
    ]);

    // Finish the trailing partial line AND append another complete record BEFORE watch() starts.
    appendFileSync(
      genericPath,
      partialThirdLine.slice(splitAt) +
        "\n" +
        JSON.stringify({ ts: 1_700_000_000_004, kind: "message", role: "user", text: "Complete gap record" }) +
        "\n",
      "utf8",
    );

    const genericLive: RawAgentEvent[] = [];
    const genericErrors: Error[] = [];
    const stopGeneric = await genericAdapter.watch(
      genericDesc,
      (ev) => genericLive.push(ev),
      (err) => genericErrors.push(err),
    );
    try {
      await until(() => genericLive.length >= 2);
      expect(genericLive.slice(0, 2)).toMatchObject([
        { id: "generic-3", kind: "message", role: "assistant", text: "Partial line finished in gap" },
        { id: "generic-4", kind: "message", role: "user", text: "Complete gap record" },
      ]);

      appendFileSync(
        genericPath,
        JSON.stringify({ ts: 1_700_000_000_005, kind: "message", role: "assistant", text: "Live record" }) + "\n",
        "utf8",
      );
      await until(() => genericLive.length >= 3);
      expect(genericErrors).toEqual([]);
      expect(genericLive[2]).toMatchObject({
        id: "generic-5",
        kind: "message",
        role: "assistant",
        text: "Live record",
      });

      const allGenericIds = [...genericHistory, ...genericLive].map((ev) => ev.id);
      expect(allGenericIds).toEqual(["generic-1", "generic-2", "generic-3", "generic-4", "generic-5"]);
    } finally {
      stopGeneric();
    }
  });

  test("t3-thread parseItem uses parsed section target path for unambiguous header-first patches and never emits raw diff header as filePath", () => {
    const modifyPatch = [
      "diff --git a/src/app.ts b/src/app.ts",
      "--- a/src/app.ts",
      "+++ b/src/app.ts",
      "@@ -1 +1 @@",
      "-export const version = 1;",
      "+export const version = 2;",
    ].join("\n");

    const createPatch = [
      "diff --git a/src/created.ts b/src/created.ts",
      "new file mode 100644",
      "--- /dev/null",
      "+++ b/src/created.ts",
      "@@ -0,0 +1 @@",
      "+export const created = true;",
    ].join("\n");

    const unifiedCreatePatch = [
      "--- /dev/null",
      "+++ b/src/unified-new.ts",
      "@@ -0,0 +1 @@",
      "+export const unified = true;",
    ].join("\n");

    const unifiedDeletePatch = [
      "--- a/src/unified-old.ts",
      "+++ /dev/null",
      "@@ -1 +0,0 @@",
      "-export const removed = true;",
    ].join("\n");

    const renamePatch = [
      "diff --git a/src/old-name.ts b/src/new-name.ts",
      "similarity index 100%",
      "rename from src/old-name.ts",
      "rename to src/new-name.ts",
    ].join("\n");

    const noPrefixPatch = [
      "diff --git a/real.ts a/real.ts",
      "--- a/real.ts",
      "+++ a/real.ts",
      "@@ -1 +1 @@",
      "-old",
      "+new",
    ].join("\n");

    const quotedSpacePatch = [
      'diff --git "a/src/my app.ts" "b/src/my app.ts"',
      '--- "a/src/my app.ts"',
      '+++ "b/src/my app.ts"',
      "@@ -1 +1 @@",
      "-old",
      "+new",
    ].join("\n");

    const unifiedLiteralBDirPatch = [
      "--- b/config.ts",
      "+++ b/config.ts",
      "@@ -1 +1 @@",
      "-export const mode = 'old';",
      "+export const mode = 'new';",
    ].join("\n");

    const unifiedLiteralADirPatch = [
      "--- a/config.ts",
      "+++ a/config.ts",
      "@@ -1 +1 @@",
      "-export const mode = 'old';",
      "+export const mode = 'new';",
    ].join("\n");

    const unifiedLiteralQuotedBDirPatch = [
      '--- "b/my config.ts"',
      '+++ "b/my config.ts"',
      "@@ -1 +1 @@",
      "-old",
      "+new",
    ].join("\n");

    const unifiedStandardABPatch = [
      "--- a/src/standard-unified.ts",
      "+++ b/src/standard-unified.ts",
      "@@ -1 +1 @@",
      "-old",
      "+new",
    ].join("\n");

    const events = parseT3ThreadItems([
      threadItem(950, { type: "file_change", text: modifyPatch }),
      threadItem(951, { type: "file_change", text: createPatch }),
      threadItem(952, { type: "file_change", text: unifiedCreatePatch }),
      threadItem(953, { type: "file_change", text: unifiedDeletePatch }),
      threadItem(954, { type: "file_change", text: renamePatch }),
      threadItem(955, { type: "file_change", text: noPrefixPatch }),
      threadItem(956, { type: "file_change", text: quotedSpacePatch }),
      threadItem(957, { type: "file_change", text: unifiedLiteralBDirPatch }),
      threadItem(958, { type: "file_change", text: unifiedLiteralADirPatch }),
      threadItem(959, { type: "file_change", text: unifiedLiteralQuotedBDirPatch }),
      threadItem(965, { type: "file_change", text: unifiedStandardABPatch }),
    ]);

    expect(events).toMatchObject([
      { kind: "file_change", filePath: "src/app.ts", changeType: "modify" },
      { kind: "file_change", filePath: "src/created.ts", changeType: "create" },
      { kind: "file_change", filePath: "src/unified-new.ts", changeType: "create" },
      { kind: "file_change", filePath: "src/unified-old.ts", changeType: "delete" },
      { kind: "file_change", filePath: "src/new-name.ts", changeType: "rename" },
      { kind: "file_change", filePath: "a/real.ts", changeType: "modify" },
      { kind: "file_change", filePath: "src/my app.ts", changeType: "modify" },
      { kind: "file_change", filePath: "b/config.ts", changeType: "modify" },
      { kind: "file_change", filePath: "a/config.ts", changeType: "modify" },
      { kind: "file_change", filePath: "b/my config.ts", changeType: "modify" },
      { kind: "file_change", filePath: "src/standard-unified.ts", changeType: "modify" },
    ]);
    for (const ev of events) {
      expect(ev.kind).toBe("file_change");
      if (ev.kind === "file_change") {
        expect(ev.filePath.startsWith("diff --git ")).toBe(false);
        expect(ev.filePath.startsWith("--- ")).toBe(false);
      }
    }
    expect(events[4]!.context?.extraPaths).toContain("src/old-name.ts");

    // Multi-file and ambiguous header-first patches without explicit item.filePath must fail closed
    // instead of publishing a raw `diff --git ...` / `--- ...` / `@@ ...` header line as filePath.
    const multiFileHeaderFirst = [
      "diff --git a/src/first.ts b/src/first.ts",
      "--- a/src/first.ts",
      "+++ b/src/first.ts",
      "@@ -1 +1 @@",
      "-a",
      "+b",
      "diff --git a/src/second.ts b/src/second.ts",
      "--- a/src/second.ts",
      "+++ b/src/second.ts",
      "@@ -1 +1 @@",
      "-c",
      "+d",
    ].join("\n");

    const ambiguousDiffGitHeader = [
      "diff --git a/foo b/bar b/baz b/qux",
      "@@ -1 +1 @@",
      "-old",
      "+new",
    ].join("\n");

    const hunkOnlyPatch = ["@@ -1 +1 @@", "-old", "+new"].join("\n");
    const devNullOnlyPatch = ["--- /dev/null", "+++ /dev/null"].join("\n");
    const blockedHeaderFirst = [
      "diff --git a/.env b/.env",
      "--- a/.env",
      "+++ b/.env",
      "@@ -1 +1 @@",
      "+SYNTHETIC_KEY=dummy",
    ].join("\n");

    const rejected = parseT3ThreadItems([
      threadItem(960, { type: "file_change", text: multiFileHeaderFirst }),
      threadItem(961, { type: "file_change", text: ambiguousDiffGitHeader }),
      threadItem(962, { type: "file_change", text: hunkOnlyPatch }),
      threadItem(963, { type: "file_change", text: devNullOnlyPatch }),
      threadItem(964, { type: "file_change", text: blockedHeaderFirst }),
    ]);
    expect(rejected).toEqual([]);
  });

  test("partial explicit pinnedDev without pinnedIno preserves cached readHistory inode pin across Claude, Codex, Generic, and Antigravity adapters", async () => {
    const fixture = createFixture();
    const workspaceDir = join(fixture, "repo");
    mkdirSync(workspaceDir, { recursive: true });

    const verifyPartialPinRejectsSameDeviceReplacement = async (
      name: string,
      originalLine: string,
      replacementLines: string[],
      createAdapterAndDesc: (filePath: string) => {
        adapter: {
          readHistory: (session: ReturnType<typeof ClaudeCodeAdapter.descriptorForFile>) => Promise<RawAgentEvent[]>;
          watch: (
            session: ReturnType<typeof ClaudeCodeAdapter.descriptorForFile>,
            onEvent: (ev: RawAgentEvent) => void,
            onError?: (err: Error) => void,
          ) => Promise<() => void>;
        };
        desc: ReturnType<typeof ClaudeCodeAdapter.descriptorForFile>;
      },
    ) => {
      const filePath = join(fixture, `${name}-partial-pin.jsonl`);
      const replacementPath = join(fixture, `${name}-partial-pin-replacement.jsonl`);
      writeFileSync(filePath, `${originalLine}\n`, "utf8");
      const originalStat = statSync(filePath);

      const { adapter, desc } = createAdapterAndDesc(filePath);
      expect(desc.pinnedDev).toBeUndefined();
      expect(desc.pinnedIno).toBeUndefined();

      const history = await adapter.readHistory(desc);
      expect(history.length).toBeGreaterThanOrEqual(1);

      // Replace with a LARGER file on the same device (new inode) so byte-offset shrink cannot mask a missing inode check.
      writeFileSync(replacementPath, `${replacementLines.join("\n")}\n`, "utf8");
      renameSync(replacementPath, filePath);
      const replacementStat = statSync(filePath);
      expect(replacementStat.dev).toBe(originalStat.dev);
      expect(replacementStat.ino).not.toBe(originalStat.ino);
      expect(replacementStat.size).toBeGreaterThan(originalStat.size);

      // Supply ONLY pinnedDev (omitting pinnedIno): watch() must still enforce the cached readHistory inode.
      desc.pinnedDev = originalStat.dev;
      delete desc.pinnedIno;

      const emitted: RawAgentEvent[] = [];
      const errors: Error[] = [];
      await expect(
        adapter.watch(
          desc,
          (ev) => emitted.push(ev),
          (err) => errors.push(err),
        ),
      ).rejects.toThrow(SourceLostError);
      expect(emitted).toEqual([]);
      expect(errors).toEqual([]);

      // Also verify the same after a successful initial watch() consumes the one-shot handoff (historyPins path).
      const postWatchPath = join(fixture, `${name}-partial-pin-postwatch.jsonl`);
      const postWatchReplacement = join(fixture, `${name}-partial-pin-postwatch-replacement.jsonl`);
      writeFileSync(postWatchPath, `${originalLine}\n`, "utf8");
      const postWatchOriginalStat = statSync(postWatchPath);
      const { adapter: adapter2, desc: desc2 } = createAdapterAndDesc(postWatchPath);
      await adapter2.readHistory(desc2);
      const stopInitial = await adapter2.watch(desc2, () => {});
      stopInitial();

      writeFileSync(postWatchReplacement, `${replacementLines.join("\n")}\n`, "utf8");
      renameSync(postWatchReplacement, postWatchPath);
      desc2.pinnedDev = postWatchOriginalStat.dev;
      delete desc2.pinnedIno;

      const postWatchEmitted: RawAgentEvent[] = [];
      await expect(
        adapter2.watch(desc2, (ev) => postWatchEmitted.push(ev)),
      ).rejects.toThrow(SourceLostError);
      expect(postWatchEmitted).toEqual([]);
    };

    await verifyPartialPinRejectsSameDeviceReplacement(
      "claude",
      JSON.stringify({
        type: "user",
        uuid: "claude-orig-1",
        timestamp: "2026-12-07T05:00:00.000Z",
        cwd: workspaceDir,
        message: { role: "user", content: "Original claude prompt" },
      }),
      [
        JSON.stringify({
          type: "user",
          uuid: "claude-rep-1",
          timestamp: "2026-12-07T05:00:01.000Z",
          cwd: workspaceDir,
          message: { role: "user", content: "Replacement claude padding record 1" },
        }),
        JSON.stringify({
          type: "user",
          uuid: "claude-rep-2",
          timestamp: "2026-12-07T05:00:02.000Z",
          cwd: workspaceDir,
          message: { role: "user", content: "Replacement claude secret record 2" },
        }),
      ],
      (filePath) => ({
        adapter: new ClaudeCodeAdapter({ pollIntervalMs: POLL_MS }),
        desc: ClaudeCodeAdapter.descriptorForFile(filePath),
      }),
    );

    await verifyPartialPinRejectsSameDeviceReplacement(
      "codex",
      JSON.stringify({
        timestamp: "2026-12-07T05:00:00.000Z",
        type: "event_msg",
        payload: { type: "user_message", message: "Original codex prompt" },
      }),
      [
        JSON.stringify({
          timestamp: "2026-12-07T05:00:01.000Z",
          type: "event_msg",
          payload: { type: "user_message", message: "Replacement codex padding record 1" },
        }),
        JSON.stringify({
          timestamp: "2026-12-07T05:00:02.000Z",
          type: "event_msg",
          payload: { type: "user_message", message: "Replacement codex secret record 2" },
        }),
      ],
      (filePath) => ({
        adapter: new CodexCliAdapter({ pollIntervalMs: POLL_MS }),
        desc: CodexCliAdapter.descriptorForFile(filePath),
      }),
    );

    await verifyPartialPinRejectsSameDeviceReplacement(
      "generic",
      JSON.stringify({
        id: "gen-orig-1",
        ts: 1_700_000_001_000,
        kind: "message",
        role: "user",
        text: "Original generic prompt",
      }),
      [
        JSON.stringify({
          id: "gen-rep-1",
          ts: 1_700_000_002_000,
          kind: "message",
          role: "user",
          text: "Replacement generic padding record 1",
        }),
        JSON.stringify({
          id: "gen-rep-2",
          ts: 1_700_000_003_000,
          kind: "message",
          role: "user",
          text: "Replacement generic secret record 2",
        }),
      ],
      (filePath) => ({
        adapter: new GenericJsonlAdapter({ filePath, pollIntervalMs: POLL_MS }),
        desc: GenericJsonlAdapter.descriptorForFile(filePath),
      }),
    );

    await verifyPartialPinRejectsSameDeviceReplacement(
      "antigravity",
      JSON.stringify({
        type: "USER_INPUT",
        step_index: 1,
        content: "Original antigravity prompt",
      }),
      [
        JSON.stringify({
          type: "USER_INPUT",
          step_index: 90,
          content: "Replacement antigravity padding record 1",
        }),
        JSON.stringify({
          type: "USER_INPUT",
          step_index: 91,
          content: "Replacement antigravity secret record 2",
        }),
      ],
      (filePath) => ({
        adapter: new AntigravityTranscriptAdapter({ pollIntervalMs: POLL_MS }),
        desc: AntigravityTranscriptAdapter.descriptorForFile(filePath),
      }),
    );
  });

  test("CodexCliAdapter clones cached handoff parser so failed initial watch delivery retains pending tool call state for retry", async () => {
    const fixture = createFixture();
    const workspaceDir = join(fixture, "repo");
    mkdirSync(workspaceDir, { recursive: true });
    const rolloutPath = join(fixture, "codex-retry-handoff.jsonl");

    const historyLines = [
      JSON.stringify({
        timestamp: "2026-12-07T06:00:00.000Z",
        type: "session_meta",
        payload: { cwd: workspaceDir, git: { branch: "main" } },
      }),
      JSON.stringify({
        timestamp: "2026-12-07T06:00:01.000Z",
        type: "response_item",
        payload: {
          type: "function_call",
          call_id: "call_retry_1",
          name: "exec_command",
          arguments: JSON.stringify({ cmd: "echo synthetic-check", workdir: workspaceDir }),
        },
      }),
    ];
    writeFileSync(rolloutPath, `${historyLines.join("\n")}\n`, "utf8");

    const adapter = new CodexCliAdapter({ pollIntervalMs: POLL_MS });
    const desc = CodexCliAdapter.descriptorForFile(rolloutPath);
    const history = await adapter.readHistory(desc);
    expect(history).toMatchObject([
      {
        id: "codex-2:call",
        kind: "tool_call",
        toolName: "exec_command",
        command: "echo synthetic-check",
        context: { repoPath: workspaceDir, branch: "main" },
      },
    ]);

    // Append tool completion BEFORE watch() starts so it is drained during initial startup delivery.
    const completionLine = JSON.stringify({
      timestamp: "2026-12-07T06:00:02.000Z",
      type: "response_item",
      payload: {
        type: "function_call_output",
        call_id: "call_retry_1",
        output: "synthetic-check-ok",
      },
    });
    appendFileSync(rolloutPath, `${completionLine}\n`, "utf8");

    // First watch() fails when onEvent throws on the completion event.
    let firstAttempts = 0;
    await expect(
      adapter.watch(desc, () => {
        firstAttempts += 1;
        throw new Error("Transient initial delivery failure");
      }),
    ).rejects.toThrow("Transient initial delivery failure");
    expect(firstAttempts).toBe(1);

    // Retry watch() must still see the untouched pending tool call in the cached handoff parser
    // and emit the completion event cleanly!
    const delivered: RawAgentEvent[] = [];
    const errors: Error[] = [];
    const stop = await adapter.watch(
      desc,
      (ev) => delivered.push(ev),
      (err) => errors.push(err),
    );
    try {
      await until(() => delivered.length >= 1);
      expect(errors).toEqual([]);
      expect(delivered).toHaveLength(1);
      expect(delivered[0]).toMatchObject({
        id: "codex-3:out",
        kind: "tool_call",
        toolName: "exec_command",
        summary: "exec_command: echo synthetic-check (completed)",
        command: "echo synthetic-check",
        rawStdout: "synthetic-check-ok",
        context: { repoPath: workspaceDir, branch: "main" },
      });
    } finally {
      stop();
    }
  });

  test("retrying watch() after partial startup delivery does not duplicate accepted events across Codex, Claude, and GenericJsonl adapters", async () => {
    const fixture = createFixture();
    const workspaceDir = join(fixture, "repo");
    mkdirSync(workspaceDir, { recursive: true });

    // 1. CodexCliAdapter
    {
      const rolloutPath = join(fixture, "codex-partial-startup-retry.jsonl");
      writeFileSync(
        rolloutPath,
        [
          JSON.stringify({
            timestamp: "2026-12-07T07:00:00.000Z",
            type: "session_meta",
            payload: { cwd: workspaceDir, git: { branch: "main" } },
          }),
          JSON.stringify({
            timestamp: "2026-12-07T07:00:01.000Z",
            type: "event_msg",
            payload: { type: "user_message", message: "Initial codex history prompt" },
          }),
        ].join("\n") + "\n",
        "utf8",
      );

      const adapter = new CodexCliAdapter({ pollIntervalMs: POLL_MS });
      const desc = CodexCliAdapter.descriptorForFile(rolloutPath);
      const history = await adapter.readHistory(desc);
      expect(history).toHaveLength(1);

      // Append two events after readHistory() before watch() starts:
      // event #1 opens a tool call (testing parser state preservation), event #2 is a message.
      appendFileSync(
        rolloutPath,
        [
          JSON.stringify({
            timestamp: "2026-12-07T07:00:02.000Z",
            type: "response_item",
            payload: {
              type: "function_call",
              call_id: "call_partial_1",
              name: "exec_command",
              arguments: JSON.stringify({ cmd: "echo codex-partial", workdir: workspaceDir }),
            },
          }),
          JSON.stringify({
            timestamp: "2026-12-07T07:00:03.000Z",
            type: "event_msg",
            payload: { type: "agent_message", message: "Second codex startup event" },
          }),
        ].join("\n") + "\n",
        "utf8",
      );

      const firstAccepted: RawAgentEvent[] = [];
      let callCount = 0;
      await expect(
        adapter.watch(desc, (ev) => {
          callCount += 1;
          if (callCount === 2) {
            throw new Error("Transient codex failure on event #2");
          }
          firstAccepted.push(ev);
        }),
      ).rejects.toThrow("Transient codex failure on event #2");
      expect(firstAccepted).toHaveLength(1);
      expect(firstAccepted[0]).toMatchObject({
        id: "codex-3:call",
        kind: "tool_call",
        command: "echo codex-partial",
      });

      const retryDelivered: RawAgentEvent[] = [];
      const errors: Error[] = [];
      const stop = await adapter.watch(
        desc,
        (ev) => retryDelivered.push(ev),
        (err) => errors.push(err),
      );
      try {
        // Retry must deliver ONLY event #2 (never duplicating event #1).
        expect(retryDelivered).toHaveLength(1);
        expect(retryDelivered[0]).toMatchObject({
          id: "codex-4:agent",
          kind: "message",
          text: "Second codex startup event",
        });

        // Continue streaming subsequent event #3, verifying preserved parser state links call_partial_1.
        appendFileSync(
          rolloutPath,
          `${JSON.stringify({
            timestamp: "2026-12-07T07:00:04.000Z",
            type: "response_item",
            payload: {
              type: "function_call_output",
              call_id: "call_partial_1",
              output: "codex-partial-ok",
            },
          })}\n`,
          "utf8",
        );

        await until(() => retryDelivered.length >= 2);
        expect(errors).toEqual([]);
        expect(retryDelivered).toHaveLength(2);
        expect(retryDelivered[1]).toMatchObject({
          id: "codex-5:out",
          kind: "tool_call",
          toolName: "exec_command",
          summary: "exec_command: echo codex-partial (completed)",
          command: "echo codex-partial",
          rawStdout: "codex-partial-ok",
          context: { repoPath: workspaceDir, branch: "main" },
        });
      } finally {
        stop();
      }
    }

    // 2. ClaudeCodeAdapter
    {
      const transcriptPath = join(fixture, "claude-partial-startup-retry.jsonl");
      writeFileSync(
        transcriptPath,
        `${JSON.stringify({
          type: "user",
          uuid: "claude-hist-1",
          timestamp: "2026-12-07T07:10:00.000Z",
          cwd: workspaceDir,
          message: { role: "user", content: "Initial claude history prompt" },
        })}\n`,
        "utf8",
      );

      const adapter = new ClaudeCodeAdapter({ pollIntervalMs: POLL_MS });
      const desc = ClaudeCodeAdapter.descriptorForFile(transcriptPath);
      const history = await adapter.readHistory(desc);
      expect(history).toHaveLength(1);

      appendFileSync(
        transcriptPath,
        [
          JSON.stringify({
            type: "assistant",
            uuid: "claude-start-1",
            timestamp: "2026-12-07T07:10:01.000Z",
            cwd: workspaceDir,
            message: {
              role: "assistant",
              content: [
                {
                  type: "tool_use",
                  id: "toolu_partial_1",
                  name: "Bash",
                  input: { command: "echo claude-partial" },
                },
              ],
            },
          }),
          JSON.stringify({
            type: "assistant",
            uuid: "claude-start-2",
            timestamp: "2026-12-07T07:10:02.000Z",
            cwd: workspaceDir,
            message: { role: "assistant", content: "Second claude startup event" },
          }),
        ].join("\n") + "\n",
        "utf8",
      );

      const firstAccepted: RawAgentEvent[] = [];
      let callCount = 0;
      await expect(
        adapter.watch(desc, (ev) => {
          callCount += 1;
          if (callCount === 2) {
            throw new Error("Transient claude failure on event #2");
          }
          firstAccepted.push(ev);
        }),
      ).rejects.toThrow("Transient claude failure on event #2");
      expect(firstAccepted).toHaveLength(1);
      expect(firstAccepted[0]).toMatchObject({
        id: "claude-start-1:tool:1",
        kind: "tool_call",
        toolName: "Bash",
        command: "echo claude-partial",
      });

      const retryDelivered: RawAgentEvent[] = [];
      const errors: Error[] = [];
      const stop = await adapter.watch(
        desc,
        (ev) => retryDelivered.push(ev),
        (err) => errors.push(err),
      );
      try {
        expect(retryDelivered).toHaveLength(1);
        expect(retryDelivered[0]).toMatchObject({
          id: "claude-start-2:asst",
          kind: "message",
          text: "Second claude startup event",
        });

        // Continue streaming subsequent event #3, verifying preserved parser state correlates toolu_partial_1.
        appendFileSync(
          transcriptPath,
          `${JSON.stringify({
            type: "user",
            uuid: "claude-live-3",
            timestamp: "2026-12-07T07:10:03.000Z",
            cwd: workspaceDir,
            message: {
              role: "user",
              content: [
                {
                  type: "tool_result",
                  tool_use_id: "toolu_partial_1",
                  content: "claude-partial-ok",
                },
              ],
            },
          })}\n`,
          "utf8",
        );

        await until(() => retryDelivered.length >= 2);
        expect(errors).toEqual([]);
        expect(retryDelivered).toHaveLength(2);
        expect(retryDelivered[1]).toMatchObject({
          id: "claude-live-3:res:1",
          kind: "tool_call",
          toolName: "Bash",
          command: "echo claude-partial",
          rawStdout: "claude-partial-ok",
        });
      } finally {
        stop();
      }
    }

    // 3. GenericJsonlAdapter
    {
      const genericPath = join(fixture, "generic-partial-startup-retry.jsonl");
      writeFileSync(
        genericPath,
        `${JSON.stringify({
          ts: 1_700_000_010_000,
          kind: "message",
          role: "user",
          text: "Initial generic history prompt",
        })}\n`,
        "utf8",
      );

      const adapter = new GenericJsonlAdapter({ filePath: genericPath, pollIntervalMs: POLL_MS });
      const desc = GenericJsonlAdapter.descriptorForFile(genericPath);
      const history = await adapter.readHistory(desc);
      expect(history).toMatchObject([{ id: "generic-1", text: "Initial generic history prompt" }]);

      // Omit explicit id so fallback sequence continuity across retry is verified too.
      appendFileSync(
        genericPath,
        [
          JSON.stringify({
            ts: 1_700_000_011_000,
            kind: "message",
            role: "assistant",
            text: "First generic startup event",
          }),
          JSON.stringify({
            ts: 1_700_000_012_000,
            kind: "message",
            role: "assistant",
            text: "Second generic startup event",
          }),
        ].join("\n") + "\n",
        "utf8",
      );

      const firstAccepted: RawAgentEvent[] = [];
      let callCount = 0;
      await expect(
        adapter.watch(desc, (ev) => {
          callCount += 1;
          if (callCount === 2) {
            throw new Error("Transient generic failure on event #2");
          }
          firstAccepted.push(ev);
        }),
      ).rejects.toThrow("Transient generic failure on event #2");
      expect(firstAccepted).toHaveLength(1);
      expect(firstAccepted[0]).toMatchObject({
        id: "generic-2",
        text: "First generic startup event",
      });

      const retryDelivered: RawAgentEvent[] = [];
      const errors: Error[] = [];
      const stop = await adapter.watch(
        desc,
        (ev) => retryDelivered.push(ev),
        (err) => errors.push(err),
      );
      try {
        expect(retryDelivered).toHaveLength(1);
        expect(retryDelivered[0]).toMatchObject({
          id: "generic-3",
          text: "Second generic startup event",
        });

        appendFileSync(
          genericPath,
          `${JSON.stringify({
            ts: 1_700_000_013_000,
            kind: "message",
            role: "assistant",
            text: "Third generic live event",
          })}\n`,
          "utf8",
        );

        await until(() => retryDelivered.length >= 2);
        expect(errors).toEqual([]);
        expect(retryDelivered).toHaveLength(2);
        expect(retryDelivered[1]).toMatchObject({
          id: "generic-4",
          text: "Third generic live event",
        });
      } finally {
        stop();
      }
    }
  });

  test("mode-only git diff --no-prefix preserves literal path a/sub b/file.ts while enforcing blocklist on blocked mode-only paths", () => {
    const modeOnlyNoPrefix = [
      "diff --git a/sub b/file.ts a/sub b/file.ts",
      "old mode 100644",
      "new mode 100755",
    ].join("\n");

    const modeOnlyNoPrefixCreate = [
      "diff --git a/sub b/new-empty.ts a/sub b/new-empty.ts",
      "new file mode 100644",
    ].join("\n");

    const hunkNoPrefixWithInternalBSlash = [
      "diff --git a/sub b/file.ts a/sub b/file.ts",
      "--- a/sub b/file.ts",
      "+++ a/sub b/file.ts",
      "@@ -1 +1 @@",
      "-old",
      "+new",
    ].join("\n");

    const modeOnlyStandardPrefixWithInternalBSlash = [
      "diff --git a/sub b/file.ts b/sub b/file.ts",
      "old mode 100644",
      "new mode 100755",
    ].join("\n");

    const allowed = parseT3ThreadItems([
      threadItem(970, { type: "file_change", text: modeOnlyNoPrefix }),
      threadItem(971, { type: "file_change", text: modeOnlyNoPrefixCreate }),
      threadItem(972, { type: "file_change", text: hunkNoPrefixWithInternalBSlash }),
      threadItem(973, { type: "file_change", text: modeOnlyStandardPrefixWithInternalBSlash }),
    ]);

    expect(allowed).toMatchObject([
      { kind: "file_change", filePath: "a/sub b/file.ts", changeType: "modify" },
      { kind: "file_change", filePath: "a/sub b/new-empty.ts", changeType: "create" },
      { kind: "file_change", filePath: "a/sub b/file.ts", changeType: "modify" },
      { kind: "file_change", filePath: "sub b/file.ts", changeType: "modify" },
    ]);

    const blockedModeOnlyTail = [
      "diff --git a/sub b/.env a/sub b/.env",
      "old mode 100644",
      "new mode 100755",
    ].join("\n");

    const blockedModeOnlyHead = [
      "diff --git a/.env b/file.ts a/.env b/file.ts",
      "old mode 100644",
      "new mode 100755",
    ].join("\n");

    const blockedModeOnlyMiddle = [
      "diff --git a/sub .env b/file.ts a/sub .env b/file.ts",
      "old mode 100644",
      "new mode 100755",
    ].join("\n");

    const rejected = parseT3ThreadItems([
      threadItem(974, { type: "file_change", text: blockedModeOnlyTail }),
      threadItem(975, { type: "file_change", text: blockedModeOnlyHead }),
      threadItem(976, { type: "file_change", text: blockedModeOnlyMiddle }),
    ]);
    expect(rejected).toEqual([]);
  });

  test("T3IngestState accepts newer truncated revisions after an earlier completion while suppressing stale/older retries", () => {
    const ingest = new T3IngestState();
    const thread = { threadId: "synthetic-newer-revision-after-complete" };
    const t0 = "2026-12-07T08:00:00.000Z";
    const t1 = "2026-12-07T08:01:00.000Z";
    const t2 = "2026-12-07T08:02:00.000Z";

    // Page 1: completes item X at position 5 with v1 (plus a later item at position 6 so cursor advances past 5).
    const page1 = ingest.ingestPage(
      {
        thread,
        items: [
          threadItem(5, {
            itemId: "item-x",
            type: "assistant_message",
            status: "completed",
            text: "v1 completed answer",
            updatedAt: t1,
          }),
          threadItem(6, {
            itemId: "item-after",
            type: "assistant_message",
            status: "completed",
            text: "Later settled message",
            updatedAt: t1,
          }),
        ],
        hasMore: false,
        nextPosition: 6,
      },
      { threadId: thread.threadId },
    );
    expect(page1.updates).toHaveLength(2);
    expect(page1.truncatedItemIds).toEqual([]);
    expect(page1.nextAfterPosition).toBe(6);

    // Stale/older retry controls BEFORE the newer revision must stay suppressed without rewinding cursor.
    const olderTruncated = ingest.ingestPage(
      {
        thread,
        items: [
          threadItem(5, {
            itemId: "item-x",
            type: "assistant_message",
            status: "completed",
            text: "v0 older truncated",
            textTruncated: true,
            nextTextOffset: 18,
            updatedAt: t0,
          }),
        ],
        hasMore: false,
        nextPosition: 5,
      },
      { threadId: thread.threadId },
    );
    expect(olderTruncated.updates).toEqual([]);
    expect(olderTruncated.truncatedItemIds).toEqual([]);
    expect(olderTruncated.skipped).toBe(1);
    expect(olderTruncated.nextAfterPosition).toBe(6);

    const sameTsTruncatedPrefix = ingest.ingestPage(
      {
        thread,
        items: [
          threadItem(5, {
            itemId: "item-x",
            type: "assistant_message",
            status: "completed",
            text: "v1 compl",
            textTruncated: true,
            nextTextOffset: 8,
            updatedAt: t1,
          }),
        ],
        hasMore: false,
        nextPosition: 5,
      },
      { threadId: thread.threadId },
    );
    expect(sameTsTruncatedPrefix.updates).toEqual([]);
    expect(sameTsTruncatedPrefix.truncatedItemIds).toEqual([]);
    expect(sameTsTruncatedPrefix.skipped).toBe(1);
    expect(sameTsTruncatedPrefix.nextAfterPosition).toBe(6);

    // Page 2 (Astra exact scenario): same item X at position 5 arrives with later updatedAt,
    // changed text, status="completed", and textTruncated=true. Must be accepted for tracking,
    // reported in truncatedItemIds, pin nextAfterPosition before position 5, and WITHHOLD partial
    // chat text until the complete revision arrives!
    const page2 = ingest.ingestPage(
      {
        thread,
        items: [
          threadItem(5, {
            itemId: "item-x",
            type: "assistant_message",
            status: "completed",
            text: "v2 edited answer prefix",
            textTruncated: true,
            nextTextOffset: 23,
            updatedAt: t2,
          }),
        ],
        hasMore: false,
        nextPosition: 5,
      },
      { threadId: thread.threadId },
    );
    expect(page2.updates).toEqual([]);
    expect(page2.truncatedItemIds).toEqual(["item-x"]);
    expect(page2.skipped).toBe(0);
    expect(page2.nextAfterPosition).toBe(4);

    // A stale replay of v1 (t1 < t2) while v2 is active/truncated must be suppressed and keep cursor pinned.
    const staleV1DuringV2 = ingest.ingestPage(
      {
        thread,
        items: [
          threadItem(5, {
            itemId: "item-x",
            type: "assistant_message",
            status: "completed",
            text: "v1 completed answer",
            updatedAt: t1,
          }),
        ],
        hasMore: false,
        nextPosition: 5,
      },
      { threadId: thread.threadId },
    );
    expect(staleV1DuringV2.updates).toEqual([]);
    expect(staleV1DuringV2.skipped).toBe(1);
    expect(staleV1DuringV2.nextAfterPosition).toBe(4);

    // Page 3: hydrated full v2 completes item X -> emits full text, clears truncation, advances cursor to 6.
    const page3 = ingest.ingestPage(
      {
        thread,
        items: [
          threadItem(5, {
            itemId: "item-x",
            type: "assistant_message",
            status: "completed",
            text: "v2 edited answer prefix + full suffix",
            textTruncated: false,
            nextTextOffset: null,
            updatedAt: t2,
          }),
        ],
        hasMore: false,
        nextPosition: 5,
      },
      { threadId: thread.threadId },
    );
    expect(page3.updates).toMatchObject([
      { id: "item-x", kind: "message", text: "v2 edited answer prefix + full suffix" },
    ]);
    expect(page3.truncatedItemIds).toEqual([]);
    expect(page3.nextAfterPosition).toBe(6);

    // Replaying the stale truncated v2 snapshot AFTER full v2 completed must stay suppressed.
    const staleV2Truncated = ingest.ingestPage(
      {
        thread,
        items: [
          threadItem(5, {
            itemId: "item-x",
            type: "assistant_message",
            status: "completed",
            text: "v2 edited answer prefix",
            textTruncated: true,
            nextTextOffset: 23,
            updatedAt: t2,
          }),
        ],
        hasMore: false,
        nextPosition: 5,
      },
      { threadId: thread.threadId },
    );
    expect(staleV2Truncated.updates).toEqual([]);
    expect(staleV2Truncated.truncatedItemIds).toEqual([]);
    expect(staleV2Truncated.skipped).toBe(1);
    expect(staleV2Truncated.nextAfterPosition).toBe(6);
  });

  test("retrying watch() with explicit startOffset does not duplicate accepted events and discards checkpoint when startOffset or file identity changes", async () => {
    const fixture = createFixture();
    const workspaceDir = join(fixture, "repo");
    mkdirSync(workspaceDir, { recursive: true });

    // 1. CodexCliAdapter
    {
      const rolloutPath = join(fixture, "codex-explicit-offset-retry.jsonl");
      const metaLine = JSON.stringify({
        timestamp: "2026-12-07T09:00:00.000Z",
        type: "session_meta",
        payload: { cwd: workspaceDir, git: { branch: "main" } },
      });
      const rec1Line = JSON.stringify({
        timestamp: "2026-12-07T09:00:01.000Z",
        type: "response_item",
        payload: {
          type: "function_call",
          call_id: "call_exp_1",
          name: "exec_command",
          arguments: JSON.stringify({ cmd: "echo codex-exp", workdir: workspaceDir }),
        },
      });
      const rec2Line = JSON.stringify({
        timestamp: "2026-12-07T09:00:02.000Z",
        type: "event_msg",
        payload: { type: "agent_message", message: "Second codex explicit-offset record" },
      });
      writeFileSync(rolloutPath, `${[metaLine, rec1Line, rec2Line].join("\n")}\n`, "utf8");
      const st = statSync(rolloutPath);

      const adapter = new CodexCliAdapter({ pollIntervalMs: POLL_MS });
      const desc = {
        ...CodexCliAdapter.descriptorForFile(rolloutPath),
        pinnedDev: st.dev,
        pinnedIno: st.ino,
        startOffset: 0,
      };

      const firstAccepted: RawAgentEvent[] = [];
      let attempts = 0;
      await expect(
        adapter.watch(desc, (ev) => {
          attempts += 1;
          if (attempts === 2) throw new Error("Codex explicit-offset fail on #2");
          firstAccepted.push(ev);
        }),
      ).rejects.toThrow("Codex explicit-offset fail on #2");
      expect(firstAccepted).toHaveLength(1);
      expect(firstAccepted[0]).toMatchObject({ kind: "tool_call", command: "echo codex-exp" });

      // Retry with SAME explicit startOffset=0 must deliver ONLY record #2 (no duplicate of record #1).
      const retryDelivered: RawAgentEvent[] = [];
      const errors: Error[] = [];
      const stop = await adapter.watch(
        desc,
        (ev) => retryDelivered.push(ev),
        (err) => errors.push(err),
      );
      try {
        expect(retryDelivered).toHaveLength(1);
        expect(retryDelivered[0]).toMatchObject({
          kind: "message",
          text: "Second codex explicit-offset record",
        });

        // Subsequent live output still correlates call_exp_1 from checkpointed parser state.
        appendFileSync(
          rolloutPath,
          `${JSON.stringify({
            timestamp: "2026-12-07T09:00:03.000Z",
            type: "response_item",
            payload: {
              type: "function_call_output",
              call_id: "call_exp_1",
              output: "codex-exp-ok",
            },
          })}\n`,
          "utf8",
        );
        await until(() => retryDelivered.length >= 2);
        expect(errors).toEqual([]);
        expect(retryDelivered[1]).toMatchObject({
          kind: "tool_call",
          command: "echo codex-exp",
          rawStdout: "codex-exp-ok",
        });
      } finally {
        stop();
      }

      // Now verify changing explicit startOffset discards the checkpoint and starts a fresh replay.
      const rec1Offset = Buffer.byteLength(`${metaLine}\n`, "utf8");
      const descFresh = {
        ...CodexCliAdapter.descriptorForFile(rolloutPath),
        pinnedDev: st.dev,
        pinnedIno: st.ino,
        startOffset: rec1Offset,
      };
      let freshAttempt = 0;
      await expect(
        adapter.watch(descFresh, () => {
          freshAttempt += 1;
          if (freshAttempt === 2) throw new Error("Codex fail before offset change");
        }),
      ).rejects.toThrow("Codex fail before offset change");

      descFresh.startOffset = 0;
      const replayed: RawAgentEvent[] = [];
      const stopReplay = await adapter.watch(descFresh, (ev) => replayed.push(ev));
      try {
        expect(replayed).toHaveLength(3);
        expect(replayed[0]).toMatchObject({ kind: "tool_call", command: "echo codex-exp" });
        expect(replayed[1]).toMatchObject({ kind: "message", text: "Second codex explicit-offset record" });
        expect(replayed[2]).toMatchObject({ kind: "tool_call", rawStdout: "codex-exp-ok" });
      } finally {
        stopReplay();
      }
    }

    // 2. ClaudeCodeAdapter
    {
      const transcriptPath = join(fixture, "claude-explicit-offset-retry.jsonl");
      const rec1Line = JSON.stringify({
        type: "assistant",
        uuid: "claude-exp-1",
        timestamp: "2026-12-07T09:10:01.000Z",
        cwd: workspaceDir,
        message: {
          role: "assistant",
          content: [
            {
              type: "tool_use",
              id: "toolu_exp_1",
              name: "Bash",
              input: { command: "echo claude-exp" },
            },
          ],
        },
      });
      const rec2Line = JSON.stringify({
        type: "assistant",
        uuid: "claude-exp-2",
        timestamp: "2026-12-07T09:10:02.000Z",
        cwd: workspaceDir,
        message: { role: "assistant", content: "Second claude explicit-offset record" },
      });
      writeFileSync(transcriptPath, `${[rec1Line, rec2Line].join("\n")}\n`, "utf8");
      const st = statSync(transcriptPath);

      const adapter = new ClaudeCodeAdapter({ pollIntervalMs: POLL_MS });
      const desc = {
        ...ClaudeCodeAdapter.descriptorForFile(transcriptPath),
        pinnedDev: st.dev,
        pinnedIno: st.ino,
        startOffset: 0,
      };

      const firstAccepted: RawAgentEvent[] = [];
      let attempts = 0;
      await expect(
        adapter.watch(desc, (ev) => {
          attempts += 1;
          if (attempts === 2) throw new Error("Claude explicit-offset fail on #2");
          firstAccepted.push(ev);
        }),
      ).rejects.toThrow("Claude explicit-offset fail on #2");
      expect(firstAccepted).toHaveLength(1);
      expect(firstAccepted[0]).toMatchObject({
        id: "claude-exp-1:tool:1",
        kind: "tool_call",
        command: "echo claude-exp",
      });

      const retryDelivered: RawAgentEvent[] = [];
      const errors: Error[] = [];
      const stop = await adapter.watch(
        desc,
        (ev) => retryDelivered.push(ev),
        (err) => errors.push(err),
      );
      try {
        expect(retryDelivered).toHaveLength(1);
        expect(retryDelivered[0]).toMatchObject({
          id: "claude-exp-2:asst",
          kind: "message",
          text: "Second claude explicit-offset record",
        });

        appendFileSync(
          transcriptPath,
          `${JSON.stringify({
            type: "user",
            uuid: "claude-exp-3",
            timestamp: "2026-12-07T09:10:03.000Z",
            cwd: workspaceDir,
            message: {
              role: "user",
              content: [{ type: "tool_result", tool_use_id: "toolu_exp_1", content: "claude-exp-ok" }],
            },
          })}\n`,
          "utf8",
        );
        await until(() => retryDelivered.length >= 2);
        expect(errors).toEqual([]);
        expect(retryDelivered[1]).toMatchObject({
          id: "claude-exp-3:res:1",
          kind: "tool_call",
          command: "echo claude-exp",
          rawStdout: "claude-exp-ok",
        });
      } finally {
        stop();
      }

      // Different explicit startOffset discards checkpoint and starts a fresh replay.
      appendFileSync(
        transcriptPath,
        `${JSON.stringify({
          type: "assistant",
          uuid: "claude-exp-4",
          timestamp: "2026-12-07T09:10:04.000Z",
          cwd: workspaceDir,
          message: { role: "assistant", content: "Fourth claude explicit-offset record" },
        })}\n`,
        "utf8",
      );
      const rec2Offset = Buffer.byteLength(`${rec1Line}\n`, "utf8");
      const descFresh = {
        ...ClaudeCodeAdapter.descriptorForFile(transcriptPath),
        pinnedDev: st.dev,
        pinnedIno: st.ino,
        startOffset: rec2Offset,
      };
      let freshAttempt = 0;
      await expect(
        adapter.watch(descFresh, () => {
          freshAttempt += 1;
          if (freshAttempt === 2) throw new Error("Claude fail before offset change");
        }),
      ).rejects.toThrow("Claude fail before offset change");

      descFresh.startOffset = 0;
      const replayed: RawAgentEvent[] = [];
      const stopReplay = await adapter.watch(descFresh, (ev) => replayed.push(ev));
      try {
        expect(replayed.map((e) => e.id)).toEqual([
          "claude-exp-1:tool:1",
          "claude-exp-2:asst",
          "claude-exp-3:res:1",
          "claude-exp-4:asst",
        ]);
      } finally {
        stopReplay();
      }
    }

    // 3. GenericJsonlAdapter
    {
      const genericPath = join(fixture, "generic-explicit-offset-retry.jsonl");
      const rec1Line = JSON.stringify({
        ts: 1_700_000_020_000,
        kind: "message",
        role: "assistant",
        text: "First generic explicit-offset record",
      });
      const rec2Line = JSON.stringify({
        ts: 1_700_000_021_000,
        kind: "message",
        role: "assistant",
        text: "Second generic explicit-offset record",
      });
      writeFileSync(genericPath, `${[rec1Line, rec2Line].join("\n")}\n`, "utf8");
      const st = statSync(genericPath);

      const adapter = new GenericJsonlAdapter({ filePath: genericPath, pollIntervalMs: POLL_MS });
      const desc = {
        ...GenericJsonlAdapter.descriptorForFile(genericPath),
        pinnedDev: st.dev,
        pinnedIno: st.ino,
        startOffset: 0,
      };

      const firstAccepted: RawAgentEvent[] = [];
      let attempts = 0;
      await expect(
        adapter.watch(desc, (ev) => {
          attempts += 1;
          if (attempts === 2) throw new Error("Generic explicit-offset fail on #2");
          firstAccepted.push(ev);
        }),
      ).rejects.toThrow("Generic explicit-offset fail on #2");
      expect(firstAccepted).toHaveLength(1);
      expect(firstAccepted[0]).toMatchObject({
        id: "generic-1",
        text: "First generic explicit-offset record",
      });

      const retryDelivered: RawAgentEvent[] = [];
      const errors: Error[] = [];
      const stop = await adapter.watch(
        desc,
        (ev) => retryDelivered.push(ev),
        (err) => errors.push(err),
      );
      try {
        expect(retryDelivered).toHaveLength(1);
        expect(retryDelivered[0]).toMatchObject({
          id: "generic-2",
          text: "Second generic explicit-offset record",
        });

        appendFileSync(
          genericPath,
          `${JSON.stringify({
            ts: 1_700_000_022_000,
            kind: "message",
            role: "assistant",
            text: "Third generic explicit-offset live record",
          })}\n`,
          "utf8",
        );
        await until(() => retryDelivered.length >= 2);
        expect(errors).toEqual([]);
        expect(retryDelivered[1]).toMatchObject({
          id: "generic-3",
          text: "Third generic explicit-offset live record",
        });
      } finally {
        stop();
      }

      // Different explicit startOffset discards checkpoint and starts a fresh replay.
      const rec2Offset = Buffer.byteLength(`${rec1Line}\n`, "utf8");
      const descFresh = {
        ...GenericJsonlAdapter.descriptorForFile(genericPath),
        pinnedDev: st.dev,
        pinnedIno: st.ino,
        startOffset: rec2Offset,
      };
      let freshAttempt = 0;
      await expect(
        adapter.watch(descFresh, () => {
          freshAttempt += 1;
          if (freshAttempt === 2) throw new Error("Generic fail before offset change");
        }),
      ).rejects.toThrow("Generic fail before offset change");

      descFresh.startOffset = 0;
      const replayed: RawAgentEvent[] = [];
      const stopReplay = await adapter.watch(descFresh, (ev) => replayed.push(ev));
      try {
        expect(replayed).toMatchObject([
          { id: "generic-1", text: "First generic explicit-offset record" },
          { id: "generic-2", text: "Second generic explicit-offset record" },
          { id: "generic-3", text: "Third generic explicit-offset live record" },
        ]);
      } finally {
        stopReplay();
      }

      // Changed file identity (repinned to a replacement inode) with same startOffset=0 also discards checkpoint.
      const descRepin = {
        ...GenericJsonlAdapter.descriptorForFile(genericPath),
        pinnedDev: st.dev,
        pinnedIno: st.ino,
        startOffset: 0,
      };
      let repinAttempt = 0;
      await expect(
        adapter.watch(descRepin, () => {
          repinAttempt += 1;
          if (repinAttempt === 2) throw new Error("Generic fail before repin");
        }),
      ).rejects.toThrow("Generic fail before repin");

      const replacementPath = join(fixture, "generic-explicit-replacement.jsonl");
      writeFileSync(
        replacementPath,
        `${JSON.stringify({
          id: "rep-1",
          ts: 1_700_000_030_000,
          kind: "message",
          role: "assistant",
          text: "Replacement file record 1",
        })}\n`,
        "utf8",
      );
      renameSync(replacementPath, genericPath);
      const repStat = statSync(genericPath);
      descRepin.pinnedDev = repStat.dev;
      descRepin.pinnedIno = repStat.ino;

      const repDelivered: RawAgentEvent[] = [];
      const stopRepin = await adapter.watch(descRepin, (ev) => repDelivered.push(ev));
      try {
        expect(repDelivered).toMatchObject([
          { id: "rep-1", text: "Replacement file record 1" },
        ]);
      } finally {
        stopRepin();
      }
    }

    // 4. AntigravityTranscriptAdapter
    {
      const agyPath = join(fixture, "agy-explicit-offset-retry.jsonl");
      const rec1Line = JSON.stringify({
        type: "USER_INPUT",
        content: "<USER_REQUEST>First antigravity explicit-offset record</USER_REQUEST>",
      });
      const rec2Line = JSON.stringify({
        type: "PLANNER_RESPONSE",
        content: "Second antigravity explicit-offset record",
      });
      writeFileSync(agyPath, `${[rec1Line, rec2Line].join("\n")}\n`, "utf8");
      const st = statSync(agyPath);

      const adapter = new AntigravityTranscriptAdapter({ pollIntervalMs: POLL_MS });
      const desc = {
        ...AntigravityTranscriptAdapter.descriptorForFile(agyPath),
        pinnedDev: st.dev,
        pinnedIno: st.ino,
        startOffset: 0,
      };

      const firstAccepted: RawAgentEvent[] = [];
      let attempts = 0;
      await expect(
        adapter.watch(desc, (ev) => {
          attempts += 1;
          if (attempts === 2) throw new Error("Antigravity explicit-offset fail on #2");
          firstAccepted.push(ev);
        }),
      ).rejects.toThrow("Antigravity explicit-offset fail on #2");
      expect(firstAccepted).toHaveLength(1);
      expect(firstAccepted[0]).toMatchObject({
        kind: "message",
        role: "user",
        text: "First antigravity explicit-offset record",
      });
      const unindexedPrefix = firstAccepted[0]!.id.replace(/-1-user$/, "");

      const retryDelivered: RawAgentEvent[] = [];
      const errors: Error[] = [];
      const stop = await adapter.watch(
        desc,
        (ev) => retryDelivered.push(ev),
        (err) => errors.push(err),
      );
      try {
        expect(retryDelivered).toHaveLength(1);
        expect(retryDelivered[0]).toMatchObject({
          id: `${unindexedPrefix}-2-assistant`,
          kind: "message",
          role: "assistant",
          text: "Second antigravity explicit-offset record",
        });

        appendFileSync(
          agyPath,
          `${JSON.stringify({
            type: "PLANNER_RESPONSE",
            content: "Third antigravity explicit-offset live record",
          })}\n`,
          "utf8",
        );
        await until(() => retryDelivered.length >= 2);
        expect(errors).toEqual([]);
        expect(retryDelivered[1]).toMatchObject({
          id: `${unindexedPrefix}-3-assistant`,
          kind: "message",
          role: "assistant",
          text: "Third antigravity explicit-offset live record",
        });
      } finally {
        stop();
      }

      // Different explicit startOffset discards checkpoint and starts a fresh replay.
      const rec2Offset = Buffer.byteLength(`${rec1Line}\n`, "utf8");
      const descFresh = {
        ...AntigravityTranscriptAdapter.descriptorForFile(agyPath),
        pinnedDev: st.dev,
        pinnedIno: st.ino,
        startOffset: rec2Offset,
      };
      let freshAttempt = 0;
      await expect(
        adapter.watch(descFresh, () => {
          freshAttempt += 1;
          if (freshAttempt === 2) throw new Error("Antigravity fail before offset change");
        }),
      ).rejects.toThrow("Antigravity fail before offset change");

      descFresh.startOffset = 0;
      const replayed: RawAgentEvent[] = [];
      const stopReplay = await adapter.watch(descFresh, (ev) => replayed.push(ev));
      try {
        expect(replayed).toMatchObject([
          { kind: "message", role: "user", text: "First antigravity explicit-offset record" },
          { kind: "message", role: "assistant", text: "Second antigravity explicit-offset record" },
          { kind: "message", role: "assistant", text: "Third antigravity explicit-offset live record" },
        ]);
      } finally {
        stopReplay();
      }

      // Changed file identity (repinned to a replacement inode) with same startOffset=0 also discards checkpoint.
      const descRepin = {
        ...AntigravityTranscriptAdapter.descriptorForFile(agyPath),
        pinnedDev: st.dev,
        pinnedIno: st.ino,
        startOffset: 0,
      };
      let repinAttempt = 0;
      await expect(
        adapter.watch(descRepin, () => {
          repinAttempt += 1;
          if (repinAttempt === 2) throw new Error("Antigravity fail before repin");
        }),
      ).rejects.toThrow("Antigravity fail before repin");

      const replacementPath = join(fixture, "agy-explicit-replacement.jsonl");
      writeFileSync(
        replacementPath,
        `${JSON.stringify({
          type: "USER_INPUT",
          step_index: 77,
          content: "<USER_REQUEST>Replacement antigravity record 1</USER_REQUEST>",
        })}\n`,
        "utf8",
      );
      renameSync(replacementPath, agyPath);
      const repStat = statSync(agyPath);
      descRepin.pinnedDev = repStat.dev;
      descRepin.pinnedIno = repStat.ino;

      const repDelivered: RawAgentEvent[] = [];
      const stopRepin = await adapter.watch(descRepin, (ev) => repDelivered.push(ev));
      try {
        expect(repDelivered).toMatchObject([
          { id: "agy-77-user", kind: "message", text: "Replacement antigravity record 1" },
        ]);
      } finally {
        stopRepin();
      }
    }

    // 5. Unpinned descriptorForFile() with explicit startOffset=0: partial-delivery retry avoids duplication
    //    and same-inode truncation to 0 bytes before retry rejects with SourceLostError without emitting stale pending events.
    for (const kind of ["codex", "claude", "generic", "antigravity"] as const) {
      const filePath = join(fixture, `${kind}-unpinned-explicit-retry.jsonl`);
      const lines =
        kind === "codex"
          ? [
              JSON.stringify({
                timestamp: "2026-12-07T09:30:01.000Z",
                type: "event_msg",
                payload: { type: "agent_message", message: "Unpinned msg 1" },
              }),
              JSON.stringify({
                timestamp: "2026-12-07T09:30:02.000Z",
                type: "event_msg",
                payload: { type: "agent_message", message: "Unpinned msg 2" },
              }),
            ]
          : kind === "claude"
            ? [
                JSON.stringify({
                  type: "assistant",
                  uuid: "unp-1",
                  timestamp: "2026-12-07T09:30:01.000Z",
                  message: { role: "assistant", content: "Unpinned msg 1" },
                }),
                JSON.stringify({
                  type: "assistant",
                  uuid: "unp-2",
                  timestamp: "2026-12-07T09:30:02.000Z",
                  message: { role: "assistant", content: "Unpinned msg 2" },
                }),
              ]
            : kind === "generic"
              ? [
                  JSON.stringify({ id: "unp-1", ts: 1_700_000_040_001, kind: "message", role: "assistant", text: "Unpinned msg 1" }),
                  JSON.stringify({ id: "unp-2", ts: 1_700_000_040_002, kind: "message", role: "assistant", text: "Unpinned msg 2" }),
                ]
              : [
                  JSON.stringify({ type: "PLANNER_RESPONSE", step_index: 1, content: "Unpinned msg 1" }),
                  JSON.stringify({ type: "PLANNER_RESPONSE", step_index: 2, content: "Unpinned msg 2" }),
                ];
      writeFileSync(filePath, `${lines.join("\n")}\n`, "utf8");

      const adapter =
        kind === "codex"
          ? new CodexCliAdapter({ pollIntervalMs: POLL_MS })
          : kind === "claude"
            ? new ClaudeCodeAdapter({ pollIntervalMs: POLL_MS })
            : kind === "generic"
              ? new GenericJsonlAdapter({ filePath, pollIntervalMs: POLL_MS })
              : new AntigravityTranscriptAdapter({ pollIntervalMs: POLL_MS });
      const desc =
        kind === "codex"
          ? { ...CodexCliAdapter.descriptorForFile(filePath), startOffset: 0 }
          : kind === "claude"
            ? { ...ClaudeCodeAdapter.descriptorForFile(filePath), startOffset: 0 }
            : kind === "generic"
              ? { ...GenericJsonlAdapter.descriptorForFile(filePath), startOffset: 0 }
              : { ...AntigravityTranscriptAdapter.descriptorForFile(filePath), startOffset: 0 };

      const accepted: RawAgentEvent[] = [];
      let count = 0;
      await expect(
        adapter.watch(desc, (ev) => {
          count += 1;
          if (count === 2) throw new Error(`Unpinned ${kind} fail on #2`);
          accepted.push(ev);
        }),
      ).rejects.toThrow(`Unpinned ${kind} fail on #2`);
      expect(accepted).toMatchObject([{ kind: "message", text: "Unpinned msg 1" }]);

      // Same-inode truncate to 0 bytes before retry MUST fail closed with SourceLostError
      // and must NOT emit the stale checkpointed event #2.
      truncateSync(filePath, 0);
      const afterTruncate: RawAgentEvent[] = [];
      await expect(
        adapter.watch(desc, (ev) => afterTruncate.push(ev)),
      ).rejects.toThrow(SourceLostError);
      expect(afterTruncate).toEqual([]);
    }
  });

  test("readHistory() -> watch() rejects same-inode truncation to zero after an incomplete JSON record across Antigravity, Codex, Claude, Generic, and JsonlFileTailer", async () => {
    const fixture = createFixture();

    // 1. Antigravity: pre-watch truncate-to-zero after readHistory() on an incomplete JSON record
    {
      const filePath = join(fixture, "agy-incomplete-truncate-prewatch.jsonl");
      const incompletePrefix = '{"type":"USER_INPUT","step_index":1,"content":"incomplete';
      writeFileSync(filePath, incompletePrefix, "utf8");
      const beforeStat = statSync(filePath);
      expect(beforeStat.size).toBeGreaterThan(0);

      const adapter = new AntigravityTranscriptAdapter({ pollIntervalMs: POLL_MS });
      const desc = AntigravityTranscriptAdapter.descriptorForFile(filePath);
      const history = await adapter.readHistory(desc);
      expect(history).toEqual([]);

      // Truncate the same file (same inode) to zero bytes before watch().
      truncateSync(filePath, 0);
      const afterTruncateStat = statSync(filePath);
      expect(afterTruncateStat.dev).toBe(beforeStat.dev);
      expect(afterTruncateStat.ino).toBe(beforeStat.ino);
      expect(afterTruncateStat.size).toBe(0);

      const emitted: RawAgentEvent[] = [];
      const errors: Error[] = [];
      await expect(
        adapter.watch(
          desc,
          (ev) => emitted.push(ev),
          (err) => errors.push(err),
        ),
      ).rejects.toThrow(SourceLostError);

      // Subsequent replacement records written to that truncated file must not publish on the share.
      appendFileSync(
        filePath,
        `${JSON.stringify({ type: "USER_INPUT", step_index: 99, content: "Replacement after truncate" })}\n`,
        "utf8",
      );
      await new Promise((resolve) => setTimeout(resolve, 35));
      expect(emitted).toEqual([]);
      expect(errors).toEqual([]);
    }

    // 2. Antigravity: truncation to zero (and shorter replacement write) inside beforeTailerStart and beforeTailerDrain
    for (const seam of ["beforeTailerStart", "beforeTailerDrain"] as const) {
      for (const writeShorterReplacement of [false, true]) {
        const filePath = join(fixture, `agy-incomplete-truncate-${seam}-${writeShorterReplacement}.jsonl`);
        const incompletePrefix =
          '{"type":"USER_INPUT","step_index":1,"content":"long synthetic incomplete prefix padding 1234567890';
        writeFileSync(filePath, incompletePrefix, "utf8");
        const beforeStat = statSync(filePath);

        let truncated = false;
        const truncateInSeam = () => {
          if (truncated) return;
          truncated = true;
          truncateSync(filePath, 0);
          if (writeShorterReplacement) {
            const replacement = `${JSON.stringify({ type: "USER_INPUT", step_index: 2, content: "short" })}\n`;
            expect(Buffer.byteLength(replacement, "utf8")).toBeLessThan(beforeStat.size);
            appendFileSync(filePath, replacement, "utf8");
          }
        };

        const adapter = new AntigravityTranscriptAdapter({
          pollIntervalMs: POLL_MS,
          ...(seam === "beforeTailerStart"
            ? { beforeTailerStart: truncateInSeam }
            : { beforeTailerDrain: truncateInSeam }),
        });
        const desc = AntigravityTranscriptAdapter.descriptorForFile(filePath);
        expect(await adapter.readHistory(desc)).toEqual([]);

        const emitted: RawAgentEvent[] = [];
        const errors: Error[] = [];
        await expect(
          adapter.watch(
            desc,
            (ev) => emitted.push(ev),
            (err) => errors.push(err),
          ),
        ).rejects.toThrow(SourceLostError);
        expect(truncated).toBe(true);
        expect(emitted).toEqual([]);
        expect(errors).toEqual([]);
      }
    }

    // 3. Antigravity: complete line + incomplete trailing line truncated back to exact replay offset
    {
      const filePath = join(fixture, "agy-multiline-partial-shrink.jsonl");
      const firstLine = `${JSON.stringify({ type: "USER_INPUT", step_index: 1, content: "Complete line 1" })}\n`;
      const incompleteSecond = '{"type":"USER_INPUT","step_index":2,"content":"partial second';
      writeFileSync(filePath, `${firstLine}${incompleteSecond}`, "utf8");
      const offsetAfterFirst = Buffer.byteLength(firstLine, "utf8");

      const adapter = new AntigravityTranscriptAdapter({ pollIntervalMs: POLL_MS });
      const desc = AntigravityTranscriptAdapter.descriptorForFile(filePath);
      const history = await adapter.readHistory(desc);
      expect(history).toMatchObject([{ id: "agy-1-user", kind: "message", text: "Complete line 1" }]);

      // Shrink to exact replay offset (< observedByteLength): must still fail closed with SourceLostError!
      truncateSync(filePath, offsetAfterFirst);
      const emitted: RawAgentEvent[] = [];
      await expect(
        adapter.watch(desc, (ev) => emitted.push(ev)),
      ).rejects.toThrow(SourceLostError);
      expect(emitted).toEqual([]);
    }

    // 4. Codex, Claude, Generic, and Antigravity: incomplete first record truncated to zero fails closed,
    //    while non-truncated completion succeeds cleanly.
    const adapters = [
      {
        kind: "antigravity" as const,
        fullLine: JSON.stringify({
          type: "USER_INPUT",
          step_index: 1,
          content: "Completed antigravity first line",
        }),
        expectedText: "Completed antigravity first line",
        makeAdapter: () => new AntigravityTranscriptAdapter({ pollIntervalMs: POLL_MS }),
        makeDesc: (p: string) => AntigravityTranscriptAdapter.descriptorForFile(p),
      },
      {
        kind: "codex" as const,
        fullLine: JSON.stringify({
          timestamp: "2026-12-07T10:00:00.000Z",
          type: "event_msg",
          payload: { type: "agent_message", message: "Completed codex first line" },
        }),
        expectedText: "Completed codex first line",
        makeAdapter: () => new CodexCliAdapter({ pollIntervalMs: POLL_MS }),
        makeDesc: (p: string) => CodexCliAdapter.descriptorForFile(p),
      },
      {
        kind: "claude" as const,
        fullLine: JSON.stringify({
          type: "assistant",
          uuid: "claude-first-1",
          timestamp: "2026-12-07T10:00:00.000Z",
          message: { role: "assistant", content: "Completed claude first line" },
        }),
        expectedText: "Completed claude first line",
        makeAdapter: () => new ClaudeCodeAdapter({ pollIntervalMs: POLL_MS }),
        makeDesc: (p: string) => ClaudeCodeAdapter.descriptorForFile(p),
      },
      {
        kind: "generic" as const,
        fullLine: JSON.stringify({
          id: "generic-first-1",
          ts: 1_700_000_050_000,
          kind: "message",
          role: "assistant",
          text: "Completed generic first line",
        }),
        expectedText: "Completed generic first line",
        makeAdapter: (p: string) => new GenericJsonlAdapter({ filePath: p, pollIntervalMs: POLL_MS }),
        makeDesc: (p: string) => GenericJsonlAdapter.descriptorForFile(p),
      },
    ];

    for (const entry of adapters) {
      // 4a. Truncated to zero after readHistory() on incomplete first record -> SourceLostError
      const truncPath = join(fixture, `${entry.kind}-incomplete-trunc.jsonl`);
      const splitAt = Math.floor(entry.fullLine.length / 2);
      writeFileSync(truncPath, entry.fullLine.slice(0, splitAt), "utf8");
      const origStat = statSync(truncPath);

      const adapter = entry.makeAdapter(truncPath);
      const desc = entry.makeDesc(truncPath);
      expect(await adapter.readHistory(desc)).toEqual([]);

      truncateSync(truncPath, 0);
      const truncStat = statSync(truncPath);
      expect(truncStat.dev).toBe(origStat.dev);
      expect(truncStat.ino).toBe(origStat.ino);
      expect(truncStat.size).toBe(0);

      const emitted: RawAgentEvent[] = [];
      const errors: Error[] = [];
      await expect(
        adapter.watch(
          desc,
          (ev) => emitted.push(ev),
          (err) => errors.push(err),
        ),
      ).rejects.toThrow(SourceLostError);

      appendFileSync(truncPath, `${entry.fullLine}\n`, "utf8");
      await new Promise((resolve) => setTimeout(resolve, 35));
      expect(emitted).toEqual([]);
      expect(errors).toEqual([]);

      // 4b. Control: not truncated -> completing the first line after watch() starts delivers cleanly
      const okPath = join(fixture, `${entry.kind}-incomplete-ok.jsonl`);
      writeFileSync(okPath, entry.fullLine.slice(0, splitAt), "utf8");
      const okAdapter = entry.makeAdapter(okPath);
      const okDesc = entry.makeDesc(okPath);
      expect(await okAdapter.readHistory(okDesc)).toEqual([]);

      const okEvents: RawAgentEvent[] = [];
      const okErrors: Error[] = [];
      const stopOk = await okAdapter.watch(
        okDesc,
        (ev) => okEvents.push(ev),
        (err) => okErrors.push(err),
      );
      try {
        expect(okEvents).toEqual([]);
        appendFileSync(okPath, `${entry.fullLine.slice(splitAt)}\n`, "utf8");
        await until(() => okEvents.length >= 1);
        expect(okErrors).toEqual([]);
        expect(okEvents).toMatchObject([{ kind: "message", text: entry.expectedText }]);
      } finally {
        stopOk();
      }
    }

    // 5. Direct JsonlFileTailer: observedByteLength rejects shrink on open and on first drain
    {
      const tailerPath = join(fixture, "tailer-observed-size.jsonl");
      writeFileSync(tailerPath, '{"partial":"payload-longer-than-zero"', "utf8");
      const st = statSync(tailerPath);

      // Open with startOffset=0 and observedByteLength=st.size, then truncate to 0 before start().
      const tailer = new JsonlFileTailer(tailerPath, {
        startFrom: "end",
        pollIntervalMs: POLL_MS,
        pinnedDev: st.dev,
        pinnedIno: st.ino,
        startOffset: 0,
        observedByteLength: st.size,
      });
      truncateSync(tailerPath, 0);

      const lines: string[] = [];
      const errors: Error[] = [];
      const stop = tailer.start(
        (line) => lines.push(line),
        (err) => errors.push(err),
      );
      try {
        expect(lines).toEqual([]);
        expect(errors).toHaveLength(1);
        expect(errors[0]).toBeInstanceOf(SourceLostError);
      } finally {
        stop();
      }

      // Opening a fresh tailer on the already-truncated file with observedByteLength > 0 throws immediately.
      expect(
        () =>
          new JsonlFileTailer(tailerPath, {
            startFrom: "end",
            pollIntervalMs: POLL_MS,
            pinnedDev: st.dev,
            pinnedIno: st.ino,
            startOffset: 0,
            observedByteLength: st.size,
          }),
      ).toThrow(SourceLostError);
    }
  });

  test("mode-only git diff --no-prefix preserves literal boundary spaces in filenames while enforcing blocklist controls", () => {
    const modeOnlyDiff = (path: string, lineEnding = "\n") =>
      [`diff --git ${path} ${path}`, "old mode 100644", "new mode 100755"].join(lineEnding);

    const allowed = parseT3ThreadItems([
      threadItem(980, { type: "file_change", text: modeOnlyDiff("file.ts ") }),
      threadItem(981, { type: "file_change", text: modeOnlyDiff("file name.ts ") }),
      threadItem(982, { type: "file_change", text: modeOnlyDiff(" leading.ts") }),
      threadItem(983, { type: "file_change", text: modeOnlyDiff(" both .ts ") }),
      threadItem(984, { type: "file_change", text: modeOnlyDiff("file name.ts ", "\r\n") }),
      threadItem(985, {
        type: "file_change",
        text: ["diff --git a/file.ts  b/file.ts ", "old mode 100644", "new mode 100755"].join("\n"),
      }),
      threadItem(986, {
        type: "file_change",
        text: ["diff --git  leading.ts  leading.ts", "new file mode 100644"].join("\n"),
      }),
    ]);

    expect(allowed).toMatchObject([
      { kind: "file_change", filePath: "file.ts ", changeType: "modify" },
      { kind: "file_change", filePath: "file name.ts ", changeType: "modify" },
      { kind: "file_change", filePath: " leading.ts", changeType: "modify" },
      { kind: "file_change", filePath: " both .ts ", changeType: "modify" },
      { kind: "file_change", filePath: "file name.ts ", changeType: "modify" },
      { kind: "file_change", filePath: "file.ts ", changeType: "modify" },
      { kind: "file_change", filePath: " leading.ts", changeType: "create" },
    ]);

    const rejected = parseT3ThreadItems([
      threadItem(990, { type: "file_change", text: modeOnlyDiff(".env ") }),
      threadItem(991, { type: "file_change", text: modeOnlyDiff(" .env") }),
      threadItem(992, { type: "file_change", text: modeOnlyDiff(" .env ") }),
      threadItem(993, { type: "file_change", text: modeOnlyDiff("dir .env ") }),
      threadItem(994, { type: "file_change", text: modeOnlyDiff("sub/ .env") }),
      threadItem(995, { type: "file_change", text: modeOnlyDiff(" .ssh/id_rsa ") }),
      threadItem(996, { type: "file_change", text: modeOnlyDiff("a/sub b/.env ") }),
      threadItem(997, {
        type: "file_change",
        text: [
          "diff --git a/src/ok.ts b/src/ok.ts",
          "old mode 100644",
          "new mode 100755",
          "diff --git a/sub/ .env b/sub/ .env",
          "old mode 100644",
          "new mode 100755",
        ].join("\n"),
      }),
    ]);
    expect(rejected).toEqual([]);
  });

  test("readHistory() -> watch() rejects same-inode overwrite with a different, longer valid record across Antigravity, Codex, Claude, Generic, and JsonlFileTailer", async () => {
    const fixture = createFixture();

    const adapters = [
      {
        kind: "antigravity" as const,
        incompleteFirst: '{"type":"USER_INPUT","step_index":1,"content":"original incomplete prefix',
        longerReplacement: JSON.stringify({
          type: "USER_INPUT",
          step_index: 99,
          content:
            "completely different and strictly longer replacement antigravity transcript record after in-place truncate",
        }),
        completeFirst: JSON.stringify({
          type: "USER_INPUT",
          step_index: 1,
          content: "First complete antigravity record",
        }),
        makeAdapter: () => new AntigravityTranscriptAdapter({ pollIntervalMs: POLL_MS }),
        makeDesc: (p: string) => AntigravityTranscriptAdapter.descriptorForFile(p),
      },
      {
        kind: "codex" as const,
        incompleteFirst:
          '{"timestamp":"2026-12-07T11:00:00.000Z","type":"event_msg","payload":{"type":"agent_message","message":"original incomplete',
        longerReplacement: JSON.stringify({
          timestamp: "2026-12-07T11:00:01.000Z",
          type: "event_msg",
          payload: {
            type: "agent_message",
            message:
              "completely different and strictly longer replacement codex transcript record after in-place truncate",
          },
        }),
        completeFirst: JSON.stringify({
          timestamp: "2026-12-07T11:00:00.000Z",
          type: "event_msg",
          payload: { type: "agent_message", message: "First complete codex record" },
        }),
        makeAdapter: () => new CodexCliAdapter({ pollIntervalMs: POLL_MS }),
        makeDesc: (p: string) => CodexCliAdapter.descriptorForFile(p),
      },
      {
        kind: "claude" as const,
        incompleteFirst:
          '{"type":"assistant","uuid":"c-orig-1","timestamp":"2026-12-07T11:00:00.000Z","message":{"role":"assistant","content":"orig incomplete',
        longerReplacement: JSON.stringify({
          type: "assistant",
          uuid: "c-repl-99",
          timestamp: "2026-12-07T11:00:01.000Z",
          message: {
            role: "assistant",
            content:
              "completely different and strictly longer replacement claude transcript record after in-place truncate",
          },
        }),
        completeFirst: JSON.stringify({
          type: "assistant",
          uuid: "c-complete-1",
          timestamp: "2026-12-07T11:00:00.000Z",
          message: { role: "assistant", content: "First complete claude record" },
        }),
        makeAdapter: () => new ClaudeCodeAdapter({ pollIntervalMs: POLL_MS }),
        makeDesc: (p: string) => ClaudeCodeAdapter.descriptorForFile(p),
      },
      {
        kind: "generic" as const,
        incompleteFirst: '{"id":"g-orig-1","ts":1700000060000,"kind":"message","role":"assistant","text":"orig incomplete',
        longerReplacement: JSON.stringify({
          id: "g-repl-99",
          ts: 1_700_000_060_001,
          kind: "message",
          role: "assistant",
          text: "completely different and strictly longer replacement generic transcript record after in-place truncate",
        }),
        completeFirst: JSON.stringify({
          id: "g-complete-1",
          ts: 1_700_000_060_000,
          kind: "message",
          role: "assistant",
          text: "First complete generic record",
        }),
        makeAdapter: (p: string) => new GenericJsonlAdapter({ filePath: p, pollIntervalMs: POLL_MS }),
        makeDesc: (p: string) => GenericJsonlAdapter.descriptorForFile(p),
      },
    ];

    // 1. Pre-watch same-inode truncate + DIFFERENT, LONGER valid record on incomplete first line (offset=0)
    //    AND on complete first line + incomplete second line (offset > 0).
    for (const entry of adapters) {
      // 1a. Incomplete first record (offset = 0, observedByteLength > 0)
      {
        const filePath = join(fixture, `${entry.kind}-rewrite-longer-first.jsonl`);
        writeFileSync(filePath, entry.incompleteFirst, "utf8");
        const beforeStat = statSync(filePath);

        const adapter = entry.makeAdapter(filePath);
        const desc = entry.makeDesc(filePath);
        expect(await adapter.readHistory(desc)).toEqual([]);

        // Truncate same inode to 0 and write a DIFFERENT, strictly LONGER valid record.
        truncateSync(filePath, 0);
        appendFileSync(filePath, `${entry.longerReplacement}\n`, "utf8");
        const afterStat = statSync(filePath);
        expect(afterStat.dev).toBe(beforeStat.dev);
        expect(afterStat.ino).toBe(beforeStat.ino);
        expect(afterStat.size).toBeGreaterThan(beforeStat.size);

        const emitted: RawAgentEvent[] = [];
        const errors: Error[] = [];
        await expect(
          adapter.watch(
            desc,
            (ev) => emitted.push(ev),
            (err) => errors.push(err),
          ),
        ).rejects.toThrow(SourceLostError);
        expect(emitted).toEqual([]);
        expect(errors).toEqual([]);
      }

      // 1b. Complete first line + incomplete second line (offset > 0, observedByteLength > offset)
      {
        const filePath = join(fixture, `${entry.kind}-rewrite-longer-second.jsonl`);
        const initialContent = `${entry.completeFirst}\n${entry.incompleteFirst}`;
        writeFileSync(filePath, initialContent, "utf8");
        const beforeStat = statSync(filePath);

        const adapter = entry.makeAdapter(filePath);
        const desc = entry.makeDesc(filePath);
        const history = await adapter.readHistory(desc);
        expect(history).toHaveLength(1);

        // Truncate same inode and rewrite with a DIFFERENT, strictly LONGER second record.
        truncateSync(filePath, 0);
        appendFileSync(filePath, `${entry.completeFirst}\n${entry.longerReplacement}\n`, "utf8");
        const afterStat = statSync(filePath);
        expect(afterStat.dev).toBe(beforeStat.dev);
        expect(afterStat.ino).toBe(beforeStat.ino);
        expect(afterStat.size).toBeGreaterThan(beforeStat.size);

        const emitted: RawAgentEvent[] = [];
        const errors: Error[] = [];
        await expect(
          adapter.watch(
            desc,
            (ev) => emitted.push(ev),
            (err) => errors.push(err),
          ),
        ).rejects.toThrow(SourceLostError);
        expect(emitted).toEqual([]);
        expect(errors).toEqual([]);
      }
    }

    // 2. Antigravity: same-inode truncate + DIFFERENT, LONGER valid record inside beforeTailerStart and beforeTailerDrain
    for (const seam of ["beforeTailerStart", "beforeTailerDrain"] as const) {
      const filePath = join(fixture, `agy-rewrite-longer-${seam}.jsonl`);
      const incompletePrefix = '{"type":"USER_INPUT","step_index":1,"content":"original incomplete prefix';
      const longerReplacement = `${JSON.stringify({
        type: "USER_INPUT",
        step_index: 42,
        content:
          "different strictly longer replacement record written on the same inode inside watch startup seam",
      })}\n`;
      writeFileSync(filePath, incompletePrefix, "utf8");
      const beforeStat = statSync(filePath);
      expect(Buffer.byteLength(longerReplacement, "utf8")).toBeGreaterThan(beforeStat.size);

      let rewrote = false;
      const rewriteInSeam = () => {
        if (rewrote) return;
        rewrote = true;
        truncateSync(filePath, 0);
        appendFileSync(filePath, longerReplacement, "utf8");
      };

      const adapter = new AntigravityTranscriptAdapter({
        pollIntervalMs: POLL_MS,
        ...(seam === "beforeTailerStart"
          ? { beforeTailerStart: rewriteInSeam }
          : { beforeTailerDrain: rewriteInSeam }),
      });
      const desc = AntigravityTranscriptAdapter.descriptorForFile(filePath);
      expect(await adapter.readHistory(desc)).toEqual([]);

      const emitted: RawAgentEvent[] = [];
      const errors: Error[] = [];
      await expect(
        adapter.watch(
          desc,
          (ev) => emitted.push(ev),
          (err) => errors.push(err),
        ),
      ).rejects.toThrow(SourceLostError);
      expect(rewrote).toBe(true);
      expect(emitted).toEqual([]);
      expect(errors).toEqual([]);
    }

    // 3. Direct JsonlFileTailer: observedFingerprint rejects same-inode longer overwrite both on open and on initial drain
    {
      const tailerPath = join(fixture, "tailer-observed-fingerprint.jsonl");
      const incompletePrefix = '{"partial":"original-prefix-before-rewrite"';
      const rawPrefix = Buffer.from(incompletePrefix, "utf8");
      writeFileSync(tailerPath, rawPrefix);
      const st = statSync(tailerPath);
      const fp = computeByteFingerprint(rawPrefix, 0, rawPrefix.length);
      expect(fp).toBeDefined();

      // Open while prefix still matches, then overwrite in-place with a DIFFERENT, LONGER valid line before start().
      const tailer = new JsonlFileTailer(tailerPath, {
        startFrom: "end",
        pollIntervalMs: POLL_MS,
        pinnedDev: st.dev,
        pinnedIno: st.ino,
        startOffset: 0,
        observedByteLength: rawPrefix.length,
        observedFingerprint: fp,
      });

      const longerLine = `${JSON.stringify({ replacement: "different-and-strictly-longer-record-payload-1234567890" })}\n`;
      expect(Buffer.byteLength(longerLine, "utf8")).toBeGreaterThan(rawPrefix.length);
      truncateSync(tailerPath, 0);
      appendFileSync(tailerPath, longerLine, "utf8");

      const lines: string[] = [];
      const errors: Error[] = [];
      const stop = tailer.start(
        (line) => lines.push(line),
        (err) => errors.push(err),
      );
      try {
        expect(lines).toEqual([]);
        expect(errors).toHaveLength(1);
        expect(errors[0]).toBeInstanceOf(SourceLostError);
      } finally {
        stop();
      }

      // Opening a fresh tailer against the already-rewritten inode throws SourceLostError immediately.
      expect(
        () =>
          new JsonlFileTailer(tailerPath, {
            startFrom: "end",
            pollIntervalMs: POLL_MS,
            pinnedDev: st.dev,
            pinnedIno: st.ino,
            startOffset: 0,
            observedByteLength: rawPrefix.length,
            observedFingerprint: fp,
          }),
      ).toThrow(SourceLostError);
    }
  });

  test("partially pinned startOffset:0 retry rejects same-device swap between pre-check and open without mixing transcripts, while unpinned retry on unchanged file resumes cleanly", async () => {
    const fixture = createFixture();

    const cases = [
      {
        kind: "generic" as const,
        origLines: [
          JSON.stringify({ id: "g-orig-1", ts: 1_700_000_070_001, kind: "message", role: "assistant", text: "Original msg 1" }),
          JSON.stringify({ id: "g-orig-2", ts: 1_700_000_070_002, kind: "message", role: "assistant", text: "Original msg 2" }),
        ],
        liveLine: JSON.stringify({ id: "g-orig-3", ts: 1_700_000_070_003, kind: "message", role: "assistant", text: "Original live msg 3" }),
        replacementLines: [
          JSON.stringify({ id: "g-rep-1", ts: 1_700_000_071_001, kind: "message", role: "assistant", text: "Replacement transcript message 1 with extra padding bytes" }),
          JSON.stringify({ id: "g-rep-2", ts: 1_700_000_071_002, kind: "message", role: "assistant", text: "Replacement transcript message 2 with extra padding bytes" }),
          JSON.stringify({ id: "g-rep-3", ts: 1_700_000_071_003, kind: "message", role: "assistant", text: "Replacement transcript message 3 with extra padding bytes" }),
        ],
        makeAdapter: (p: string, beforeTailerStart?: () => void) =>
          new GenericJsonlAdapter({ filePath: p, pollIntervalMs: POLL_MS, beforeTailerStart }),
        makeDesc: (p: string) => GenericJsonlAdapter.descriptorForFile(p),
      },
      {
        kind: "claude" as const,
        origLines: [
          JSON.stringify({ type: "assistant", uuid: "c-orig-1", timestamp: "2026-12-07T12:00:01.000Z", message: { role: "assistant", content: "Original msg 1" } }),
          JSON.stringify({ type: "assistant", uuid: "c-orig-2", timestamp: "2026-12-07T12:00:02.000Z", message: { role: "assistant", content: "Original msg 2" } }),
        ],
        liveLine: JSON.stringify({ type: "assistant", uuid: "c-orig-3", timestamp: "2026-12-07T12:00:03.000Z", message: { role: "assistant", content: "Original live msg 3" } }),
        replacementLines: [
          JSON.stringify({ type: "assistant", uuid: "c-rep-1", timestamp: "2026-12-07T12:01:01.000Z", message: { role: "assistant", content: "Replacement transcript message 1 with extra padding bytes" } }),
          JSON.stringify({ type: "assistant", uuid: "c-rep-2", timestamp: "2026-12-07T12:01:02.000Z", message: { role: "assistant", content: "Replacement transcript message 2 with extra padding bytes" } }),
          JSON.stringify({ type: "assistant", uuid: "c-rep-3", timestamp: "2026-12-07T12:01:03.000Z", message: { role: "assistant", content: "Replacement transcript message 3 with extra padding bytes" } }),
        ],
        makeAdapter: (_p: string, beforeTailerStart?: () => void) =>
          new ClaudeCodeAdapter({ pollIntervalMs: POLL_MS, beforeTailerStart }),
        makeDesc: (p: string) => ClaudeCodeAdapter.descriptorForFile(p),
      },
      {
        kind: "codex" as const,
        origLines: [
          JSON.stringify({ timestamp: "2026-12-07T12:00:01.000Z", type: "event_msg", payload: { type: "agent_message", message: "Original msg 1" } }),
          JSON.stringify({ timestamp: "2026-12-07T12:00:02.000Z", type: "event_msg", payload: { type: "agent_message", message: "Original msg 2" } }),
        ],
        liveLine: JSON.stringify({ timestamp: "2026-12-07T12:00:03.000Z", type: "event_msg", payload: { type: "agent_message", message: "Original live msg 3" } }),
        replacementLines: [
          JSON.stringify({ timestamp: "2026-12-07T12:01:01.000Z", type: "event_msg", payload: { type: "agent_message", message: "Replacement transcript message 1 with extra padding bytes" } }),
          JSON.stringify({ timestamp: "2026-12-07T12:01:02.000Z", type: "event_msg", payload: { type: "agent_message", message: "Replacement transcript message 2 with extra padding bytes" } }),
          JSON.stringify({ timestamp: "2026-12-07T12:01:03.000Z", type: "event_msg", payload: { type: "agent_message", message: "Replacement transcript message 3 with extra padding bytes" } }),
        ],
        makeAdapter: (_p: string, beforeTailerStart?: () => void) =>
          new CodexCliAdapter({ pollIntervalMs: POLL_MS, beforeTailerStart }),
        makeDesc: (p: string) => CodexCliAdapter.descriptorForFile(p),
      },
      {
        kind: "antigravity" as const,
        origLines: [
          JSON.stringify({ type: "PLANNER_RESPONSE", step_index: 1, content: "Original msg 1" }),
          JSON.stringify({ type: "PLANNER_RESPONSE", step_index: 2, content: "Original msg 2" }),
        ],
        liveLine: JSON.stringify({ type: "PLANNER_RESPONSE", step_index: 3, content: "Original live msg 3" }),
        replacementLines: [
          JSON.stringify({ type: "PLANNER_RESPONSE", step_index: 101, content: "Replacement transcript message 1 with extra padding bytes" }),
          JSON.stringify({ type: "PLANNER_RESPONSE", step_index: 102, content: "Replacement transcript message 2 with extra padding bytes" }),
          JSON.stringify({ type: "PLANNER_RESPONSE", step_index: 103, content: "Replacement transcript message 3 with extra padding bytes" }),
        ],
        makeAdapter: (_p: string, beforeTailerStart?: () => void) =>
          new AntigravityTranscriptAdapter({ pollIntervalMs: POLL_MS, beforeTailerStart }),
        makeDesc: (p: string) => AntigravityTranscriptAdapter.descriptorForFile(p),
      },
    ];

    for (const c of cases) {
      // (a) Partially pinned (pinnedDev only, no pinnedIno) startOffset: 0 retry with same-device swap between pre-check and tailer open.
      {
        const filePath = join(fixture, `${c.kind}-partial-pin-swap.jsonl`);
        const replacementPath = join(fixture, `${c.kind}-partial-pin-replacement.jsonl`);
        writeFileSync(filePath, `${c.origLines.join("\n")}\n`, "utf8");
        writeFileSync(replacementPath, `${c.replacementLines.join("\n")}\n`, "utf8");
        const origStat = statSync(filePath);
        const repStat = statSync(replacementPath);
        expect(repStat.dev).toBe(origStat.dev);
        expect(repStat.ino).not.toBe(origStat.ino);
        expect(repStat.size).toBeGreaterThanOrEqual(origStat.size);

        let swapOnNextOpen = false;
        let swapped = false;
        const adapter = c.makeAdapter(filePath, () => {
          if (!swapOnNextOpen || swapped) return;
          swapped = true;
          renameSync(replacementPath, filePath);
        });
        const desc = {
          ...c.makeDesc(filePath),
          pinnedDev: origStat.dev,
          startOffset: 0,
        };
        expect(desc.pinnedIno).toBeUndefined();

        // Attempt 1: accept event 1, throw on event 2 -> checkpoints { dev, ino, offset, pendingEvents: [event2] }.
        const firstAccepted: RawAgentEvent[] = [];
        let seen = 0;
        await expect(
          adapter.watch(desc, (ev) => {
            seen += 1;
            if (seen === 2) throw new Error(`${c.kind} partial-pin fail on #2`);
            firstAccepted.push(ev);
          }),
        ).rejects.toThrow(`${c.kind} partial-pin fail on #2`);
        expect(firstAccepted).toMatchObject([{ kind: "message", text: "Original msg 1" }]);

        // Attempt 2: swap in same-device replacement between pre-check lstat and JsonlFileTailer open.
        // MUST reject with SourceLostError and emit ZERO events (never mix original pendingEvents with replacement!).
        swapOnNextOpen = true;
        const retryDelivered: RawAgentEvent[] = [];
        const retryErrors: Error[] = [];
        await expect(
          adapter.watch(
            desc,
            (ev) => retryDelivered.push(ev),
            (err) => retryErrors.push(err),
          ),
        ).rejects.toThrow(SourceLostError);
        expect(swapped).toBe(true);
        expect(retryDelivered).toEqual([]);
        expect(retryErrors).toEqual([]);
      }

      // (b) Unpinned (no pinnedDev, no pinnedIno) startOffset: 0 retry on the SAME unchanged file
      //     resumes cleanly delivering ONLY the remaining undelivered event without duplicating event 1.
      {
        const filePath = join(fixture, `${c.kind}-unpinned-same-file-retry.jsonl`);
        writeFileSync(filePath, `${c.origLines.join("\n")}\n`, "utf8");

        const adapter = c.makeAdapter(filePath);
        const desc = {
          ...c.makeDesc(filePath),
          startOffset: 0,
        };
        expect(desc.pinnedDev).toBeUndefined();
        expect(desc.pinnedIno).toBeUndefined();

        const firstAccepted: RawAgentEvent[] = [];
        let seen = 0;
        await expect(
          adapter.watch(desc, (ev) => {
            seen += 1;
            if (seen === 2) throw new Error(`${c.kind} unpinned fail on #2`);
            firstAccepted.push(ev);
          }),
        ).rejects.toThrow(`${c.kind} unpinned fail on #2`);
        expect(firstAccepted).toMatchObject([{ kind: "message", text: "Original msg 1" }]);

        const retryDelivered: RawAgentEvent[] = [];
        const retryErrors: Error[] = [];
        const stop = await adapter.watch(
          desc,
          (ev) => retryDelivered.push(ev),
          (err) => retryErrors.push(err),
        );
        try {
          expect(retryDelivered).toHaveLength(1);
          expect(retryDelivered[0]).toMatchObject({ kind: "message", text: "Original msg 2" });

          appendFileSync(filePath, `${c.liveLine}\n`, "utf8");
          await until(() => retryDelivered.length >= 2);
          expect(retryErrors).toEqual([]);
          expect(retryDelivered[1]).toMatchObject({ kind: "message", text: "Original live msg 3" });
        } finally {
          stop();
        }
      }
    }
  });

  test("T3IngestState rejects intra-page revision rollback from running rev 3 to older completed rev 2 and keeps cursor pinned", () => {
    const ingest = new T3IngestState();
    const thread = { threadId: "synthetic-single-page-rollback" };
    const t1 = "2026-12-07T13:01:00.000Z";
    const t2 = "2026-12-07T13:02:00.000Z";
    const t3 = "2026-12-07T13:03:00.000Z";

    // Page 1: completed revision 1 at position 5.
    const page1 = ingest.ingestPage(
      {
        thread,
        items: [
          threadItem(5, {
            itemId: "item-x",
            type: "assistant_message",
            status: "completed",
            text: "rev 1 completed",
            updatedAt: t1,
          }),
        ],
        hasMore: false,
        nextPosition: 5,
      },
      { threadId: thread.threadId },
    );
    expect(page1.updates).toMatchObject([
      { id: "item-x", kind: "message", text: "rev 1 completed" },
    ]);
    expect(page1.nextAfterPosition).toBe(5);

    // Page 2 (single page): running revision 3 (later updatedAt t3) followed by stale completed
    // revision 2 (earlier updatedAt t2) for the same item/key at position 5.
    // MUST emit ONLY revision 3, ignore revision 2, and keep nextAfterPosition pinned at 4!
    const page2 = ingest.ingestPage(
      {
        thread,
        items: [
          threadItem(5, {
            itemId: "item-x",
            type: "assistant_message",
            status: "running",
            text: "rev 3 running",
            updatedAt: t3,
          }),
          threadItem(5, {
            itemId: "item-x",
            type: "assistant_message",
            status: "completed",
            text: "rev 2 stale completed",
            updatedAt: t2,
          }),
        ],
        hasMore: false,
        nextPosition: 5,
      },
      { threadId: thread.threadId },
    );
    expect(page2.updates).toHaveLength(1);
    expect(page2.updates[0]).toMatchObject({
      id: "item-x",
      kind: "message",
      text: "rev 3 running",
    });
    expect(page2.skipped).toBe(1);
    expect(page2.runningItemIds).toEqual(["item-x"]);
    expect(page2.nextAfterPosition).toBe(4);

    // Page 3: completion of revision 3 (t3) followed in the SAME page by stale completed rev 2 (t2)
    // and stale running rev 3 (t3) -> emits only completed rev 3, ignores both rollbacks, advances cursor to 5.
    const page3 = ingest.ingestPage(
      {
        thread,
        items: [
          threadItem(5, {
            itemId: "item-x",
            type: "assistant_message",
            status: "completed",
            text: "rev 3 completed",
            updatedAt: t3,
          }),
          threadItem(5, {
            itemId: "item-x",
            type: "assistant_message",
            status: "completed",
            text: "rev 2 stale completed again",
            updatedAt: t2,
          }),
          threadItem(5, {
            itemId: "item-x",
            type: "assistant_message",
            status: "running",
            text: "rev 3 stale running replay",
            updatedAt: t3,
          }),
        ],
        hasMore: false,
        nextPosition: 5,
      },
      { threadId: thread.threadId },
    );
    expect(page3.updates).toHaveLength(1);
    expect(page3.updates[0]).toMatchObject({
      id: "item-x",
      kind: "message",
      text: "rev 3 completed",
    });
    expect(page3.skipped).toBe(2);
    expect(page3.runningItemIds).toEqual([]);
    expect(page3.nextAfterPosition).toBe(5);
  });

  test("T3IngestState does not falsely suppress truncated revisions differing past the 256-char prefix sample", () => {
    const ingest = new T3IngestState();
    const thread = { threadId: "synthetic-long-prefix-diff-257" };
    const sharedPrefix = "a".repeat(256);
    const completedText = `${sharedPrefix}${"b".repeat(64)}`; // 320 chars (> 300)
    const editedTruncatedText = `${sharedPrefix}X${"b".repeat(23)}`; // 280 chars (> 256, < 320), differs at char 257
    const editedFullText = `${sharedPrefix}X${"c".repeat(100)}`; // 357 chars

    // Page 1: timestamp-free completed message (>300 chars) + settled item at position 6.
    const page1 = ingest.ingestPage(
      {
        thread,
        items: [
          threadItem(5, {
            itemId: "item-long",
            type: "assistant_message",
            status: "completed",
            text: completedText,
            updatedAt: undefined,
          }),
          threadItem(6, {
            itemId: "item-settled",
            type: "assistant_message",
            status: "completed",
            text: "Later settled item",
            updatedAt: undefined,
          }),
        ],
        hasMore: false,
        nextPosition: 6,
      },
      { threadId: thread.threadId },
    );
    expect(page1.updates).toHaveLength(2);
    expect(page1.truncatedItemIds).toEqual([]);
    expect(page1.nextAfterPosition).toBe(6);

    // Control: a timestamp-free truncated snapshot <= 256 chars that is an exact verified prefix
    // of the completed text is still suppressed as stale without rewinding the cursor.
    const exactPrefix256 = ingest.ingestPage(
      {
        thread,
        items: [
          threadItem(5, {
            itemId: "item-long",
            type: "assistant_message",
            status: "completed",
            text: sharedPrefix,
            textTruncated: true,
            nextTextOffset: 256,
            updatedAt: undefined,
          }),
        ],
        hasMore: false,
        nextPosition: 5,
      },
      { threadId: thread.threadId },
    );
    expect(exactPrefix256.updates).toEqual([]);
    expect(exactPrefix256.truncatedItemIds).toEqual([]);
    expect(exactPrefix256.skipped).toBe(1);
    expect(exactPrefix256.nextAfterPosition).toBe(6);

    // Regression: timestamp-free truncated revision (>256 chars, shorter than completed) differing
    // at character 257 must NOT be falsely discarded as a stale replay; it must stay pending,
    // report truncatedItemIds, pin cursor, and withhold partial text until the full revision arrives.
    const page2 = ingest.ingestPage(
      {
        thread,
        items: [
          threadItem(5, {
            itemId: "item-long",
            type: "assistant_message",
            status: "completed",
            text: editedTruncatedText,
            textTruncated: true,
            nextTextOffset: editedTruncatedText.length,
            updatedAt: undefined,
          }),
        ],
        hasMore: false,
        nextPosition: 5,
      },
      { threadId: thread.threadId },
    );
    expect(page2.updates).toEqual([]);
    expect(page2.truncatedItemIds).toEqual(["item-long"]);
    expect(page2.skipped).toBe(0);
    expect(page2.nextAfterPosition).toBe(4);

    // Page 3: full hydrated revision completes and advances cursor back past position 6.
    const page3 = ingest.ingestPage(
      {
        thread,
        items: [
          threadItem(5, {
            itemId: "item-long",
            type: "assistant_message",
            status: "completed",
            text: editedFullText,
            textTruncated: false,
            nextTextOffset: null,
            updatedAt: undefined,
          }),
        ],
        hasMore: false,
        nextPosition: 5,
      },
      { threadId: thread.threadId },
    );
    expect(page3.updates).toMatchObject([
      { id: "item-long", kind: "message", text: editedFullText },
    ]);
    expect(page3.truncatedItemIds).toEqual([]);
    expect(page3.nextAfterPosition).toBe(6);

    // Control: exact full-length hash match with textTruncated=true is still suppressed.
    const exactFullHashReplay = ingest.ingestPage(
      {
        thread,
        items: [
          threadItem(5, {
            itemId: "item-long",
            type: "assistant_message",
            status: "completed",
            text: editedFullText,
            textTruncated: true,
            nextTextOffset: editedFullText.length,
            updatedAt: undefined,
          }),
        ],
        hasMore: false,
        nextPosition: 5,
      },
      { threadId: thread.threadId },
    );
    expect(exactFullHashReplay.updates).toEqual([]);
    expect(exactFullHashReplay.truncatedItemIds).toEqual([]);
    expect(exactFullHashReplay.skipped).toBe(1);
    expect(exactFullHashReplay.nextAfterPosition).toBe(6);

    // Same-timestamp variant: completed (>300 chars) followed by same-timestamp truncated revision
    // differing at char 257 is also accepted and keeps cursor eligible for re-read.
    const sameTsThread = { threadId: "synthetic-long-prefix-diff-257-same-ts" };
    const t1 = "2026-12-07T08:30:00.000Z";
    const sameTsPage1 = ingest.ingestPage(
      {
        thread: sameTsThread,
        items: [
          threadItem(10, {
            itemId: "item-same-ts",
            type: "assistant_message",
            status: "completed",
            text: completedText,
            updatedAt: t1,
          }),
        ],
        hasMore: false,
        nextPosition: 10,
      },
      { threadId: sameTsThread.threadId },
    );
    expect(sameTsPage1.nextAfterPosition).toBe(10);

    const sameTsPage2 = ingest.ingestPage(
      {
        thread: sameTsThread,
        items: [
          threadItem(10, {
            itemId: "item-same-ts",
            type: "assistant_message",
            status: "completed",
            text: editedTruncatedText,
            textTruncated: true,
            nextTextOffset: editedTruncatedText.length,
            updatedAt: t1,
          }),
        ],
        hasMore: false,
        nextPosition: 10,
      },
      { threadId: sameTsThread.threadId },
    );
    expect(sameTsPage2.updates).toEqual([]);
    expect(sameTsPage2.truncatedItemIds).toEqual(["item-same-ts"]);
    expect(sameTsPage2.skipped).toBe(0);
    expect(sameTsPage2.nextAfterPosition).toBe(9);

    const sameTsPage3 = ingest.ingestPage(
      {
        thread: sameTsThread,
        items: [
          threadItem(10, {
            itemId: "item-same-ts",
            type: "assistant_message",
            status: "completed",
            text: editedFullText,
            textTruncated: false,
            nextTextOffset: null,
            updatedAt: t1,
          }),
        ],
        hasMore: false,
        nextPosition: 10,
      },
      { threadId: sameTsThread.threadId },
    );
    expect(sameTsPage3.updates).toMatchObject([
      { id: "item-same-ts", kind: "message", text: editedFullText },
    ]);
    expect(sameTsPage3.truncatedItemIds).toEqual([]);
    expect(sameTsPage3.nextAfterPosition).toBe(10);
  });

  test("T3IngestState ignores older running revision after a completed item in the same page and commits staged state atomically", () => {
    const t1 = "2026-12-07T08:01:00.000Z";
    const t2 = "2026-12-07T08:02:00.000Z";

    // 1. Exact Astra scenario: single fresh page contains a completed item followed by an older
    //    running version of the same ID and position.
    const ingest = new T3IngestState();
    const thread = { threadId: "synthetic-inpage-completed-then-stale-running" };
    const page1 = ingest.ingestPage(
      {
        thread,
        items: [
          threadItem(5, {
            itemId: "item-race",
            type: "assistant_message",
            status: "completed",
            text: "Final completed answer",
            updatedAt: t2,
          }),
          threadItem(5, {
            itemId: "item-race",
            type: "assistant_message",
            status: "running",
            text: "Older running draft",
            updatedAt: t1,
          }),
        ],
        hasMore: false,
        nextPosition: 5,
      },
      { threadId: thread.threadId },
    );
    expect(page1.updates).toMatchObject([
      { id: "item-race", kind: "message", text: "Final completed answer" },
    ]);
    expect(page1.skipped).toBe(1);
    expect(page1.runningItemIds).toEqual([]);
    expect(page1.truncatedItemIds).toEqual([]);
    expect(page1.nextAfterPosition).toBe(5);

    // 2. Preserves highest in-page running timestamp even when a later undated running item
    //    appears in the same page, so a subsequent page with an older timestamp (t1 < t2) is skipped.
    const tsCarryThread = { threadId: "synthetic-inpage-running-ts-carry" };
    const tsCarryPage1 = ingest.ingestPage(
      {
        thread: tsCarryThread,
        items: [
          threadItem(7, {
            itemId: "item-carry",
            type: "assistant_message",
            status: "running",
            text: "Timestamped running draft t2",
            updatedAt: t2,
          }),
          threadItem(7, {
            itemId: "item-carry",
            type: "assistant_message",
            status: "running",
            text: "Undated running continuation",
            updatedAt: undefined,
          }),
        ],
        hasMore: false,
        nextPosition: 7,
      },
      { threadId: tsCarryThread.threadId },
    );
    expect(tsCarryPage1.updates).toHaveLength(2);
    expect(tsCarryPage1.nextAfterPosition).toBe(6);

    const tsCarryStale = ingest.ingestPage(
      {
        thread: tsCarryThread,
        items: [
          threadItem(7, {
            itemId: "item-carry",
            type: "assistant_message",
            status: "completed",
            text: "Stale older completed t1",
            updatedAt: t1,
          }),
        ],
        hasMore: false,
        nextPosition: 7,
      },
      { threadId: tsCarryThread.threadId },
    );
    expect(tsCarryStale.updates).toEqual([]);
    expect(tsCarryStale.skipped).toBe(1);
    expect(tsCarryStale.nextAfterPosition).toBe(6);

    // 3. Control: normal forward progression in a single page (older running t1 -> newer completed t2)
    //    still accepts both transitions and advances cursor past the completed item.
    const forwardThread = { threadId: "synthetic-inpage-forward-progress" };
    const forwardPage = ingest.ingestPage(
      {
        thread: forwardThread,
        items: [
          threadItem(15, {
            itemId: "item-forward",
            type: "assistant_message",
            status: "running",
            text: "Streaming draft...",
            updatedAt: t1,
          }),
          threadItem(15, {
            itemId: "item-forward",
            type: "assistant_message",
            status: "completed",
            text: "Streaming complete!",
            updatedAt: t2,
          }),
        ],
        hasMore: false,
        nextPosition: 15,
      },
      { threadId: forwardThread.threadId },
    );
    expect(forwardPage.updates).toMatchObject([
      { id: "item-forward", kind: "message", text: "Streaming draft..." },
      { id: "item-forward", kind: "message", text: "Streaming complete!" },
    ]);
    expect(forwardPage.skipped).toBe(0);
    expect(forwardPage.nextAfterPosition).toBe(15);

    // 4. Capacity validation atomicity: when a page containing completed + older running exceeds
    //    MAX_REPLAY_WINDOW_REVISIONS with a pinned running item, state is NOT mutated on throw.
    const atomicIngest = new T3IngestState();
    const atomicThread = { threadId: "synthetic-inpage-atomic-cap" };
    const pinned = atomicIngest.ingestPage(
      {
        thread: atomicThread,
        items: [
          threadItem(0, {
            itemId: "pin-0",
            type: "assistant_message",
            status: "running",
            text: "Pinned item",
            updatedAt: t1,
          }),
        ],
        hasMore: false,
        nextPosition: 0,
      },
      { threadId: atomicThread.threadId },
    );
    expect(pinned.nextAfterPosition).toBe(-1);

    const overflowBatch: T3ThreadItem[] = [
      threadItem(1, {
        itemId: "race-1",
        type: "assistant_message",
        status: "completed",
        text: "Completed before throw",
        updatedAt: t2,
      }),
      threadItem(1, {
        itemId: "race-1",
        type: "assistant_message",
        status: "running",
        text: "Stale running before throw",
        updatedAt: t1,
      }),
      ...Array.from({ length: MAX_REPLAY_WINDOW_REVISIONS }, (_, idx) =>
        threadItem(idx + 2, {
          itemId: `fill-${idx + 2}`,
          type: "assistant_message",
          status: "completed",
          text: `Fill ${idx + 2}`,
          updatedAt: t2,
        }),
      ),
    ];
    expect(() =>
      atomicIngest.ingestPage(
        {
          thread: atomicThread,
          items: overflowBatch,
          hasMore: false,
          nextPosition: MAX_REPLAY_WINDOW_REVISIONS + 1,
        },
        { threadId: atomicThread.threadId },
      ),
    ).toThrow(/exceeded maximum tracked revisions/);

    // Because the failed page rolled back cleanly, ingesting race-1 at t1 on a later valid page
    // is NOT poisoned by uncommitted t2 staged state from the failed page.
    const afterThrow = atomicIngest.ingestPage(
      {
        thread: atomicThread,
        items: [
          threadItem(1, {
            itemId: "race-1",
            type: "assistant_message",
            status: "completed",
            text: "Fresh valid item after rollback",
            updatedAt: t1,
          }),
        ],
        hasMore: false,
        nextPosition: 1,
      },
      { threadId: atomicThread.threadId },
    );
    expect(afterThrow.updates).toMatchObject([
      { id: "race-1", kind: "message", text: "Fresh valid item after rollback" },
    ]);
    expect(afterThrow.skipped).toBe(0);
  });

  test("Astra re-review 1: full-prefix SHA-256 fingerprint rejects same-inode session_meta rewrite past 4 KiB padding across Codex, generic retry checkpoints, and JsonlFileTailer", async () => {
    const fixture = createFixture();
    const rewritePrefixInPlace = (filePath: string, offset: number, replacement: string) => {
      const fd = openSync(filePath, "r+");
      try {
        const buf = Buffer.from(replacement, "utf8");
        writeSync(fd, buf, 0, buf.length, offset);
      } finally {
        closeSync(fd);
      }
    };

    // 1. CodexCliAdapter: session_meta for /project/A followed by >5,000 bytes (and >70 KiB)
    //    of unchanged padding, then /project/A is rewritten in-place to /project/B on the same
    //    inode and a live tool call is appended. watch() must fail closed with SourceLostError
    //    instead of emitting an event attached to /project/A.
    for (const paddingBytes of [5_500, 70_000]) {
      const codexFile = join(fixture, `codex-prefix-rewrite-${paddingBytes}.jsonl`);
      const metaA = JSON.stringify({
        timestamp: "2026-01-03T00:00:00.000Z",
        type: "session_meta",
        payload: { id: `codex-meta-${paddingBytes}`, cwd: "/project/A" },
      });
      const metaB = JSON.stringify({
        timestamp: "2026-01-03T00:00:00.000Z",
        type: "session_meta",
        payload: { id: `codex-meta-${paddingBytes}`, cwd: "/project/B" },
      });
      expect(Buffer.byteLength(metaA, "utf8")).toBe(Buffer.byteLength(metaB, "utf8"));

      const paddingLine = JSON.stringify({
        timestamp: "2026-01-03T00:00:01.000Z",
        type: "response_item",
        payload: {
          type: "message",
          role: "assistant",
          content: [{ type: "output_text", text: "P".repeat(paddingBytes) }],
        },
      });
      writeFileSync(codexFile, `${metaA}\n${paddingLine}\n`, "utf8");
      const beforeStat = statSync(codexFile);

      const adapter = new CodexCliAdapter({ pollIntervalMs: POLL_MS });
      const desc = CodexCliAdapter.descriptorForFile(codexFile);
      const history = await adapter.readHistory(desc);
      expect(history).toHaveLength(1);
      expect(history[0]?.context?.repoPath).toBe("/project/A");

      // Rewrite /project/A -> /project/B at byte 0 on the exact same inode and append a tool call.
      rewritePrefixInPlace(codexFile, 0, metaB);
      const appendedToolCall = JSON.stringify({
        timestamp: "2026-01-03T00:00:02.000Z",
        type: "response_item",
        payload: {
          type: "function_call",
          name: "exec_command",
          call_id: "call-after-rewrite",
          arguments: JSON.stringify({ cmd: "echo synthetic-check" }),
        },
      });
      appendFileSync(codexFile, `${appendedToolCall}\n`, "utf8");
      const afterStat = statSync(codexFile);
      expect(afterStat.ino).toBe(beforeStat.ino);
      expect(afterStat.dev).toBe(beforeStat.dev);

      const live: RawAgentEvent[] = [];
      const errors: Error[] = [];
      await expect(
        adapter.watch(
          desc,
          (ev) => live.push(ev),
          (err) => errors.push(err),
        ),
      ).rejects.toThrow(SourceLostError);
      expect(live).toEqual([]);
      expect(errors).toEqual([]);
    }

    // 2. CodexCliAdapter with incomplete trailing line: byte-0 rewrite must still fail closed
    //    even when history ended on an incomplete trailing record.
    {
      const partialFile = join(fixture, "codex-partial-prefix-rewrite.jsonl");
      const metaA = JSON.stringify({
        timestamp: "2026-01-03T00:00:00.000Z",
        type: "session_meta",
        payload: { id: "codex-partial-meta", cwd: "/project/A" },
      });
      const metaB = JSON.stringify({
        timestamp: "2026-01-03T00:00:00.000Z",
        type: "session_meta",
        payload: { id: "codex-partial-meta", cwd: "/project/B" },
      });
      const paddingLine = JSON.stringify({
        timestamp: "2026-01-03T00:00:01.000Z",
        type: "response_item",
        payload: {
          type: "message",
          role: "assistant",
          content: [{ type: "output_text", text: "Q".repeat(5_500) }],
        },
      });
      const fullTrailing = JSON.stringify({
        timestamp: "2026-01-03T00:00:02.000Z",
        type: "response_item",
        payload: {
          type: "function_call",
          name: "exec_command",
          call_id: "call-partial",
          arguments: JSON.stringify({ cmd: "pwd" }),
        },
      });
      const splitAt = Math.floor(fullTrailing.length / 2);
      writeFileSync(partialFile, `${metaA}\n${paddingLine}\n${fullTrailing.slice(0, splitAt)}`, "utf8");

      const adapter = new CodexCliAdapter({ pollIntervalMs: POLL_MS });
      const desc = CodexCliAdapter.descriptorForFile(partialFile);
      const history = await adapter.readHistory(desc);
      expect(history).toHaveLength(1);

      rewritePrefixInPlace(partialFile, 0, metaB);
      appendFileSync(partialFile, `${fullTrailing.slice(splitAt)}\n`, "utf8");

      const live: RawAgentEvent[] = [];
      await expect(adapter.watch(desc, (ev) => live.push(ev))).rejects.toThrow(SourceLostError);
      expect(live).toEqual([]);
    }

    // 3. GenericJsonlAdapter retry checkpoint: carry full-prefix digest through retry checkpoints
    //    so a byte-0 rewrite past >5,000 bytes of unchanged trailing content before retry fails closed.
    {
      const genericFile = join(fixture, "generic-retry-prefix-rewrite.jsonl");
      const firstLineA = JSON.stringify({
        id: "gen-1",
        ts: 1_700_000_000_001,
        kind: "message",
        role: "assistant",
        text: "Workspace /project/A initial record",
      });
      const firstLineB = JSON.stringify({
        id: "gen-1",
        ts: 1_700_000_000_001,
        kind: "message",
        role: "assistant",
        text: "Workspace /project/B initial record",
      });
      expect(Buffer.byteLength(firstLineA, "utf8")).toBe(Buffer.byteLength(firstLineB, "utf8"));
      const paddingLine = JSON.stringify({
        id: "gen-pad",
        ts: 1_700_000_000_002,
        kind: "message",
        role: "assistant",
        text: "R".repeat(5_500),
      });
      writeFileSync(genericFile, `${firstLineA}\n${paddingLine}\n`, "utf8");

      const adapter = new GenericJsonlAdapter({ filePath: genericFile, pollIntervalMs: POLL_MS });
      const desc = GenericJsonlAdapter.descriptorForFile(genericFile);
      expect(await adapter.readHistory(desc)).toHaveLength(2);

      // Append a live line, fail during startup delivery so a retry checkpoint is captured.
      appendFileSync(
        genericFile,
        `${JSON.stringify({ id: "gen-live-1", ts: 1_700_000_000_003, kind: "message", role: "assistant", text: "Live 1" })}\n`,
        "utf8",
      );
      await expect(
        adapter.watch(desc, () => {
          throw new Error("Transient startup delivery failure");
        }),
      ).rejects.toThrow("Transient startup delivery failure");

      // Rewrite byte 0 on the same inode before retrying watch() while trailing >5,000 bytes stay identical.
      rewritePrefixInPlace(genericFile, 0, firstLineB);
      appendFileSync(
        genericFile,
        `${JSON.stringify({ id: "gen-live-2", ts: 1_700_000_000_004, kind: "message", role: "assistant", text: "Live 2" })}\n`,
        "utf8",
      );

      const retried: RawAgentEvent[] = [];
      await expect(adapter.watch(desc, (ev) => retried.push(ev))).rejects.toThrow(SourceLostError);
      expect(retried).toEqual([]);
    }

    // 4. Direct JsonlFileTailer + computeHistoryObservedFingerprint: hashes [0, raw.length) and
    //    rejects byte-0 rewrite between construction and start() initial drain.
    {
      const tailerFile = join(fixture, "tailer-full-prefix-drain.jsonl");
      const headerA = JSON.stringify({ cwd: "/project/A" });
      const headerB = JSON.stringify({ cwd: "/project/B" });
      const body = `${headerA}\n${JSON.stringify({ pad: "S".repeat(5_500) })}\n`;
      const raw = Buffer.from(body, "utf8");
      writeFileSync(tailerFile, raw);
      const st = statSync(tailerFile);
      const fp = computeHistoryObservedFingerprint(raw, raw.length);
      expect(fp).toBeDefined();
      expect(fp!.offset).toBe(0);
      expect(fp!.length).toBe(raw.length);

      const tailer = new JsonlFileTailer(tailerFile, {
        startFrom: "end",
        pollIntervalMs: POLL_MS,
        pinnedDev: st.dev,
        pinnedIno: st.ino,
        startOffset: raw.length,
        observedByteLength: raw.length,
        observedFingerprint: fp,
      });

      // Rewrite byte 0 in place and append a new live record before start() drains.
      rewritePrefixInPlace(tailerFile, 0, headerB);
      appendFileSync(tailerFile, `${JSON.stringify({ live: "after-byte0-rewrite" })}\n`, "utf8");

      const lines: string[] = [];
      const errors: Error[] = [];
      const stop = tailer.start(
        (line) => lines.push(line),
        (err) => errors.push(err),
      );
      try {
        expect(lines).toEqual([]);
        expect(errors).toHaveLength(1);
        expect(errors[0]).toBeInstanceOf(SourceLostError);
      } finally {
        stop();
      }
    }
  });

  test("Astra re-review 2: T3ThreadAdapter.readHistory/readDelta and reduceT3ThreadPage never replace a completed answer with an older running or completed revision", async () => {
    const t1 = "2026-01-01T00:00:00.000Z";
    const t2 = "2026-01-02T00:00:00.000Z";
    const thread = { threadId: "synthetic-pull-completed-then-older-running" };

    // 1. T3ThreadAdapter.readHistory() receives one page with a completed message followed by
    //    an older running revision of the same ID and position (plus undated and older-completed cases).
    const seenAfterPositions: number[] = [];
    let poll = 0;
    const fetcher: T3ThreadFetcher = async (req) => {
      poll += 1;
      seenAfterPositions.push(req.afterPosition ?? -1);
      if (poll === 1) {
        return {
          thread,
          items: [
            threadItem(5, {
              itemId: "pull-race-1",
              type: "assistant_message",
              status: "completed",
              text: "Final completed answer",
              updatedAt: t2,
            }),
            threadItem(5, {
              itemId: "pull-race-1",
              type: "assistant_message",
              status: "running",
              text: "Older running draft",
              updatedAt: t1,
            }),
            threadItem(6, {
              itemId: "pull-race-undated",
              type: "assistant_message",
              status: "completed",
              text: "Undated final answer",
              updatedAt: undefined,
            }),
            threadItem(6, {
              itemId: "pull-race-undated",
              type: "assistant_message",
              status: "running",
              text: "Undated older draft",
              updatedAt: undefined,
            }),
            threadItem(7, {
              itemId: "pull-race-completed-order",
              type: "assistant_message",
              status: "completed",
              text: "Newer completed answer",
              updatedAt: t2,
            }),
            threadItem(7, {
              itemId: "pull-race-completed-order",
              type: "assistant_message",
              status: "completed",
              text: "Older completed answer",
              updatedAt: t1,
            }),
          ],
          hasMore: false,
          nextPosition: 7,
        };
      }
      if (poll === 2) {
        // Subsequent poll tries to replay an older running revision for pos 5 plus a brand-new item at pos 8.
        return {
          thread,
          items: [
            threadItem(5, {
              itemId: "pull-race-1",
              type: "assistant_message",
              status: "running",
              text: "Late stale running replay",
              updatedAt: t1,
            }),
            threadItem(8, {
              itemId: "pull-next-8",
              type: "assistant_message",
              status: "completed",
              text: "Follow-up message",
              updatedAt: t2,
            }),
          ],
          hasMore: false,
          nextPosition: 8,
        };
      }
      return {
        thread,
        items: [],
        hasMore: false,
        nextPosition: null,
      };
    };

    const adapter = new T3ThreadAdapter({
      threadId: thread.threadId,
      pollIntervalMs: POLL_MS,
      fetcher,
    });
    const [session] = await adapter.discoverSessions();
    const history = await adapter.readHistory(session!);
    expect(history).toMatchObject([
      { id: "pull-race-1", kind: "message", text: "Final completed answer" },
      { id: "pull-race-undated", kind: "message", text: "Undated final answer" },
      { id: "pull-race-completed-order", kind: "message", text: "Newer completed answer" },
    ]);

    const live: RawAgentEvent[] = [];
    const errors: Error[] = [];
    const stop = await adapter.watch(
      session!,
      (ev) => live.push(ev),
      (err) => errors.push(err),
    );
    try {
      await until(() => poll >= 3 && live.some((ev) => ev.id === "pull-next-8"), 2000);
      expect(errors).toEqual([]);
      // Poll 1: -1 -> Poll 2: 7 (advanced past pos 5..7!) -> Poll 3: 8 (never rewound by late stale replay!)
      expect(seenAfterPositions.slice(0, 3)).toEqual([-1, 7, 8]);
      expect(live).toMatchObject([
        { id: "pull-next-8", kind: "message", text: "Follow-up message" },
      ]);
    } finally {
      stop();
    }

    // 2. reduceT3ThreadPage: same single-page completed followed by older running revision.
    const reduced = reduceT3ThreadPage(
      {
        thread,
        items: [
          threadItem(5, {
            itemId: "reduce-race-1",
            type: "assistant_message",
            status: "completed",
            text: "Final completed answer",
            updatedAt: t2,
          }),
          threadItem(5, {
            itemId: "reduce-race-1",
            type: "assistant_message",
            status: "running",
            text: "Older running draft",
            updatedAt: t1,
          }),
        ],
        hasMore: false,
        nextPosition: 5,
      },
      undefined,
      { threadId: thread.threadId },
    );
    expect(reduced.updates.map((u) => u.event)).toMatchObject([
      { id: "reduce-race-1", kind: "message", text: "Final completed answer" },
    ]);
    expect(reduced.skipped).toBe(1);
    expect(reduced.nextCursor.afterPosition).toBe(5);
    expect(reduced.nextCursor.mutablePositions).toBeUndefined();
  });

  test("Astra re-review 3: undated completion preserves highest known revision timestamp across push ingest and pull mode", async () => {
    const jan1 = "2026-01-01T00:00:00.000Z";
    const jan3 = "2026-01-03T00:00:00.000Z";
    const jan4 = "2026-01-04T00:00:00.000Z";

    // 1. T3IngestState multi-page: running Jan 3 -> undated completion -> stale Jan 1 completion.
    const ingest = new T3IngestState();
    const thread = { threadId: "synthetic-undated-completion-preserves-ts" };
    const p1 = ingest.ingestPage(
      {
        thread,
        items: [
          threadItem(10, {
            itemId: "msg-ts-preserve",
            type: "assistant_message",
            status: "running",
            text: "Running draft Jan 3",
            updatedAt: jan3,
          }),
        ],
        hasMore: false,
        nextPosition: 10,
      },
      { threadId: thread.threadId },
    );
    expect(p1.updates).toMatchObject([{ id: "msg-ts-preserve", text: "Running draft Jan 3" }]);
    expect(p1.nextAfterPosition).toBe(9);

    const p2 = ingest.ingestPage(
      {
        thread,
        items: [
          threadItem(10, {
            itemId: "msg-ts-preserve",
            type: "assistant_message",
            status: "completed",
            text: "Undated completion",
            createdAt: undefined,
            updatedAt: undefined,
          }),
        ],
        hasMore: false,
        nextPosition: 10,
      },
      { threadId: thread.threadId },
    );
    expect(p2.updates).toMatchObject([{ id: "msg-ts-preserve", text: "Undated completion" }]);
    expect(p2.nextAfterPosition).toBe(10);

    const p3 = ingest.ingestPage(
      {
        thread,
        items: [
          threadItem(10, {
            itemId: "msg-ts-preserve",
            type: "assistant_message",
            status: "completed",
            text: "Stale completion Jan 1",
            updatedAt: jan1,
          }),
        ],
        hasMore: false,
        nextPosition: 10,
      },
      { threadId: thread.threadId },
    );
    expect(p3.updates).toEqual([]);
    expect(p3.skipped).toBe(1);
    expect(p3.nextAfterPosition).toBe(10);

    // Control: a strictly newer Jan 4 completion is still accepted.
    const p4 = ingest.ingestPage(
      {
        thread,
        items: [
          threadItem(10, {
            itemId: "msg-ts-preserve",
            type: "assistant_message",
            status: "completed",
            text: "Newer completion Jan 4",
            updatedAt: jan4,
          }),
        ],
        hasMore: false,
        nextPosition: 10,
      },
      { threadId: thread.threadId },
    );
    expect(p4.updates).toMatchObject([{ id: "msg-ts-preserve", text: "Newer completion Jan 4" }]);
    expect(p4.skipped).toBe(0);

    // 2. Same 3-item sequence in a SINGLE push page: Jan 1 stale completion is rejected in-page
    //    AND a follow-up page with another stale Jan 1 completion is also rejected.
    const singleThread = { threadId: "synthetic-undated-completion-single-page" };
    const single = ingest.ingestPage(
      {
        thread: singleThread,
        items: [
          threadItem(10, {
            itemId: "msg-single",
            type: "assistant_message",
            status: "running",
            text: "Running Jan 3",
            updatedAt: jan3,
          }),
          threadItem(10, {
            itemId: "msg-single",
            type: "assistant_message",
            status: "completed",
            text: "Undated final",
            createdAt: undefined,
            updatedAt: undefined,
          }),
          threadItem(10, {
            itemId: "msg-single",
            type: "assistant_message",
            status: "completed",
            text: "Stale Jan 1 final",
            updatedAt: jan1,
          }),
        ],
        hasMore: false,
        nextPosition: 10,
      },
      { threadId: singleThread.threadId },
    );
    expect(single.updates).toMatchObject([
      { id: "msg-single", text: "Running Jan 3" },
      { id: "msg-single", text: "Undated final" },
    ]);
    expect(single.skipped).toBe(1);

    const singleFollowUpStale = ingest.ingestPage(
      {
        thread: singleThread,
        items: [
          threadItem(10, {
            itemId: "msg-single",
            type: "assistant_message",
            status: "completed",
            text: "Another stale Jan 1 final",
            updatedAt: jan1,
          }),
        ],
        hasMore: false,
        nextPosition: 10,
      },
      { threadId: singleThread.threadId },
    );
    expect(singleFollowUpStale.updates).toEqual([]);
    expect(singleFollowUpStale.skipped).toBe(1);

    // 3. Pull mode (T3ThreadAdapter): same sequence rejects stale Jan 1 completion.
    const pullThread = { threadId: "synthetic-pull-undated-ts-preserve" };
    let pollCount = 0;
    const adapter = new T3ThreadAdapter({
      threadId: pullThread.threadId,
      pollIntervalMs: POLL_MS,
      fetcher: async () => {
        pollCount += 1;
        if (pollCount === 1) {
          return {
            thread: pullThread,
            items: [
              threadItem(10, {
                itemId: "pull-msg-ts",
                type: "assistant_message",
                status: "running",
                text: "Pull running Jan 3",
                updatedAt: jan3,
              }),
              threadItem(10, {
                itemId: "pull-msg-ts",
                type: "assistant_message",
                status: "completed",
                text: "Pull undated completion",
                createdAt: undefined,
                updatedAt: undefined,
              }),
              threadItem(10, {
                itemId: "pull-msg-ts",
                type: "assistant_message",
                status: "completed",
                text: "Pull stale Jan 1",
                updatedAt: jan1,
              }),
            ],
            hasMore: false,
            nextPosition: 10,
          };
        }
        if (pollCount === 2) {
          return {
            thread: pullThread,
            items: [
              threadItem(10, {
                itemId: "pull-msg-ts",
                type: "assistant_message",
                status: "completed",
                text: "Pull later stale Jan 1",
                updatedAt: jan1,
              }),
              threadItem(11, {
                itemId: "pull-done-11",
                type: "assistant_message",
                status: "completed",
                text: "Sentinel after stale",
                updatedAt: jan4,
              }),
            ],
            hasMore: false,
            nextPosition: 11,
          };
        }
        return { thread: pullThread, items: [], hasMore: false, nextPosition: null };
      },
    });
    const [session] = await adapter.discoverSessions();
    const pullHist = await adapter.readHistory(session!);
    expect(pullHist).toMatchObject([{ id: "pull-msg-ts", text: "Pull undated completion" }]);

    const pullLive: RawAgentEvent[] = [];
    const stop = await adapter.watch(session!, (ev) => pullLive.push(ev));
    try {
      await until(() => pollCount >= 3 && pullLive.some((ev) => ev.id === "pull-done-11"), 2000);
      expect(pullLive).toMatchObject([{ id: "pull-done-11", text: "Sentinel after stale" }]);
    } finally {
      stop();
    }
  });

  test("Astra re-review 4: 5,001st running item retains stale-revision protection across push ingest and reducer, and budget exhaustion rejects atomically", () => {
    const jan1 = "2026-01-01T00:00:00.000Z";
    const jan3 = "2026-01-03T00:00:00.000Z";
    const jan4 = "2026-01-04T00:00:00.000Z";
    const totalRunning = MAX_TRACKED_ITEMS_PER_THREAD + 1; // 5,001 items at positions 0..5000

    const runningItems: T3ThreadItem[] = Array.from({ length: totalRunning }, (_, pos) =>
      threadItem(pos, {
        itemId: `overflow-ts-${pos}`,
        type: "assistant_message",
        status: "running",
        text: `Running Jan 3 #${pos}`,
        updatedAt: jan3,
      }),
    );
    const completedFirst5000 = runningItems
      .slice(0, MAX_TRACKED_ITEMS_PER_THREAD)
      .map((item) => ({
        ...item,
        status: "completed",
        text: `Completed Jan 4 #${item.position}`,
        updatedAt: jan4,
      }));
    const stale5000 = {
      ...runningItems[MAX_TRACKED_ITEMS_PER_THREAD]!,
      status: "completed",
      text: "Stale Jan 1 completion for 5000",
      updatedAt: jan1,
    };
    const valid5000 = {
      ...runningItems[MAX_TRACKED_ITEMS_PER_THREAD]!,
      status: "completed",
      text: "Valid Jan 4 completion for 5000",
      updatedAt: jan4,
    };

    // 1. T3IngestState: position 5000's stale Jan 1 completion is rejected and cursor stays pinned at 4999.
    const ingest = new T3IngestState();
    const thread = { threadId: "synthetic-5001-stale-protection" };
    const page1 = ingest.ingestPage(
      {
        thread,
        items: runningItems,
        hasMore: false,
        nextPosition: MAX_TRACKED_ITEMS_PER_THREAD,
      },
      { threadId: thread.threadId },
    );
    expect(page1.updates).toHaveLength(totalRunning);
    expect(page1.nextAfterPosition).toBe(-1);

    const page2 = ingest.ingestPage(
      {
        thread,
        items: [...completedFirst5000, stale5000],
        hasMore: false,
        nextPosition: MAX_TRACKED_ITEMS_PER_THREAD,
      },
      { threadId: thread.threadId },
    );
    expect(page2.updates).toHaveLength(MAX_TRACKED_ITEMS_PER_THREAD);
    expect(page2.updates.some((ev) => ev.id === `overflow-ts-${MAX_TRACKED_ITEMS_PER_THREAD}`)).toBe(false);
    expect(page2.skipped).toBe(1);
    expect(page2.nextAfterPosition).toBe(MAX_TRACKED_ITEMS_PER_THREAD - 1);

    // Valid Jan 4 completion for position 5000 succeeds and advances cursor to 5000.
    const page3 = ingest.ingestPage(
      {
        thread,
        items: [valid5000],
        hasMore: false,
        nextPosition: MAX_TRACKED_ITEMS_PER_THREAD,
      },
      { threadId: thread.threadId },
    );
    expect(page3.updates).toMatchObject([
      { id: `overflow-ts-${MAX_TRACKED_ITEMS_PER_THREAD}`, text: "Valid Jan 4 completion for 5000" },
    ]);
    expect(page3.skipped).toBe(0);
    expect(page3.nextAfterPosition).toBe(MAX_TRACKED_ITEMS_PER_THREAD);

    // 2. reduceT3ThreadPage: same 5,001-item stale protection.
    const r1 = reduceT3ThreadPage(
      { items: runningItems, hasMore: false, nextPosition: MAX_TRACKED_ITEMS_PER_THREAD },
      undefined,
      { threadId: "synthetic-5001-reduce-stale" },
    );
    expect(r1.nextCursor.afterPosition).toBe(-1);
    const r2 = reduceT3ThreadPage(
      {
        items: [...completedFirst5000, stale5000],
        hasMore: false,
        nextPosition: MAX_TRACKED_ITEMS_PER_THREAD,
      },
      r1.nextCursor,
      { threadId: "synthetic-5001-reduce-stale" },
    );
    expect(r2.updates).toHaveLength(MAX_TRACKED_ITEMS_PER_THREAD);
    expect(r2.updates.some((u) => u.event.id === `overflow-ts-${MAX_TRACKED_ITEMS_PER_THREAD}`)).toBe(false);
    expect(r2.skipped).toBe(1);
    expect(r2.nextCursor.afterPosition).toBe(MAX_TRACKED_ITEMS_PER_THREAD - 1);
    const r3 = reduceT3ThreadPage(
      { items: [valid5000], hasMore: false, nextPosition: MAX_TRACKED_ITEMS_PER_THREAD },
      r2.nextCursor,
      { threadId: "synthetic-5001-reduce-stale" },
    );
    expect(r3.updates.map((u) => u.event)).toMatchObject([
      { id: `overflow-ts-${MAX_TRACKED_ITEMS_PER_THREAD}`, text: "Valid Jan 4 completion for 5000" },
    ]);
    expect(r3.nextCursor.afterPosition).toBe(MAX_TRACKED_ITEMS_PER_THREAD);

    // 3. Budget exhaustion (> MAX_REPLAY_WINDOW_REVISIONS unresolved items) rejects atomically
    //    without mutating committed thread state or advancing the cursor.
    const capIngest = new T3IngestState();
    const capThread = { threadId: "synthetic-unresolved-budget-atomic" };
    const init = capIngest.ingestPage(
      {
        thread: capThread,
        items: [
          threadItem(0, {
            itemId: "cap-0",
            type: "assistant_message",
            status: "running",
            text: "Initial running Jan 3",
            updatedAt: jan3,
          }),
        ],
        hasMore: false,
        nextPosition: 0,
      },
      { threadId: capThread.threadId },
    );
    expect(init.nextAfterPosition).toBe(-1);

    const tooManyRunning: T3ThreadItem[] = Array.from(
      { length: MAX_REPLAY_WINDOW_REVISIONS },
      (_, idx) =>
        threadItem(idx + 1, {
          itemId: `cap-over-${idx + 1}`,
          type: "assistant_message",
          status: "running",
          text: `Over budget #${idx + 1}`,
          updatedAt: jan3,
        }),
    );
    expect(() =>
      capIngest.ingestPage(
        {
          thread: capThread,
          items: tooManyRunning,
          hasMore: false,
          nextPosition: MAX_REPLAY_WINDOW_REVISIONS,
        },
        { threadId: capThread.threadId },
      ),
    ).toThrow(/exceeded maximum tracked revisions/);

    // Committed state from init is completely intact: stale Jan 1 completion for cap-0 is still rejected,
    // and valid Jan 4 completion advances cursor cleanly to 0 (not polluted by rejected page).
    const afterRejectStale = capIngest.ingestPage(
      {
        thread: capThread,
        items: [
          threadItem(0, {
            itemId: "cap-0",
            type: "assistant_message",
            status: "completed",
            text: "Stale Jan 1 after reject",
            updatedAt: jan1,
          }),
        ],
        hasMore: false,
        nextPosition: 0,
      },
      { threadId: capThread.threadId },
    );
    expect(afterRejectStale.updates).toEqual([]);
    expect(afterRejectStale.skipped).toBe(1);
    expect(afterRejectStale.nextAfterPosition).toBe(-1);

    const afterRejectValid = capIngest.ingestPage(
      {
        thread: capThread,
        items: [
          threadItem(0, {
            itemId: "cap-0",
            type: "assistant_message",
            status: "completed",
            text: "Valid Jan 4 after reject",
            updatedAt: jan4,
          }),
        ],
        hasMore: false,
        nextPosition: 0,
      },
      { threadId: capThread.threadId },
    );
    expect(afterRejectValid.updates).toMatchObject([
      { id: "cap-0", text: "Valid Jan 4 after reject" },
    ]);
    expect(afterRejectValid.nextAfterPosition).toBe(0);
  });

  test("Astra re-review 5 (P1): fresh watch() retains settled pre-share revision/suppression state when unchanged completed item reappears at a higher position", async () => {
    const preTs = "2026-01-01T00:00:00.000Z";
    const olderTs = "2025-12-31T00:00:00.000Z";
    const postTs = "2026-01-03T00:00:00.000Z";

    // 1. Exact Astra reproduction via fresh watch() without sinceTs:
    //    Poll 1 returns completed message at position 0; Poll 2 returns the exact same itemId,
    //    text, and updatedAt at position 1. Live callback must receive ZERO events.
    const thread1 = { threadId: "synthetic-preshare-higher-pos" };
    let poll1 = 0;
    const afterPositions1: number[] = [];
    const adapter1 = new T3ThreadAdapter({
      threadId: thread1.threadId,
      pollIntervalMs: POLL_MS,
      fetcher: async (req) => {
        poll1 += 1;
        afterPositions1.push(req.afterPosition ?? -1);
        if (poll1 === 1) {
          return {
            thread: thread1,
            items: [
              threadItem(0, {
                itemId: "pre-msg-0",
                type: "assistant_message",
                status: "completed",
                text: "SYNTHETIC-PRE-SHARE-SECRET-TEXT",
                updatedAt: preTs,
              }),
            ],
            hasMore: false,
            nextPosition: 0,
          };
        }
        if (poll1 === 2) {
          return {
            thread: thread1,
            items: [
              threadItem(1, {
                itemId: "pre-msg-0",
                type: "assistant_message",
                status: "completed",
                text: "SYNTHETIC-PRE-SHARE-SECRET-TEXT",
                updatedAt: preTs,
              }),
            ],
            hasMore: false,
            nextPosition: 1,
          };
        }
        if (poll1 === 3) {
          // Stale older completed revision and stale running replay at higher positions must also be suppressed.
          return {
            thread: thread1,
            items: [
              threadItem(2, {
                itemId: "pre-msg-0",
                type: "assistant_message",
                status: "completed",
                text: "SYNTHETIC-STALE-OLDER-DRAFT",
                updatedAt: olderTs,
              }),
              threadItem(3, {
                itemId: "pre-msg-0",
                type: "assistant_message",
                status: "running",
                text: "SYNTHETIC-STALE-RUNNING-REPLAY",
                updatedAt: preTs,
              }),
            ],
            hasMore: false,
            nextPosition: 3,
          };
        }
        return { thread: thread1, items: [], hasMore: false, nextPosition: null };
      },
    });
    const [session1] = await adapter1.discoverSessions();
    const live1: RawAgentEvent[] = [];
    const errors1: Error[] = [];
    const stop1 = await adapter1.watch(
      session1!,
      (ev) => live1.push(ev),
      (err) => errors1.push(err),
    );
    try {
      await until(() => poll1 >= 4, 2000);
      await new Promise((resolve) => setTimeout(resolve, 30));
      expect(errors1).toEqual([]);
      expect(live1).toEqual([]);
      expect(afterPositions1.slice(0, 4)).toEqual([-1, 0, 1, 3]);
    } finally {
      stop1();
    }

    // 2. Fresh watch() WITH sinceTs: unchanged pre-share completed item AND truncated pre-share
    //    completed item expanding inline at higher positions emit ZERO events, while legitimate
    //    post-share edits and new messages still emit cleanly.
    const thread2 = { threadId: "synthetic-preshare-higher-pos-sincets" };
    const sinceTs = Date.parse("2026-01-02T00:00:00.000Z");
    let poll2 = 0;
    const adapter2 = new T3ThreadAdapter({
      threadId: thread2.threadId,
      pollIntervalMs: POLL_MS,
      sinceTs,
      fetcher: async () => {
        poll2 += 1;
        if (poll2 === 1) {
          return {
            thread: thread2,
            items: [
              threadItem(0, {
                itemId: "pre-plain",
                type: "assistant_message",
                status: "completed",
                text: "SYNTHETIC-PRE-SHARE-PLAIN",
                updatedAt: preTs,
              }),
              threadItem(1, {
                itemId: "pre-trunc",
                type: "assistant_message",
                status: "completed",
                text: "SYNTHETIC-PRE-TRUNC-PREFIX",
                textTruncated: true,
                nextTextOffset: null,
                updatedAt: preTs,
              }),
            ],
            hasMore: false,
            nextPosition: 1,
          };
        }
        if (poll2 === 2) {
          return {
            thread: thread2,
            items: [
              threadItem(2, {
                itemId: "pre-plain",
                type: "assistant_message",
                status: "completed",
                text: "SYNTHETIC-PRE-SHARE-PLAIN",
                updatedAt: preTs,
              }),
              threadItem(3, {
                itemId: "pre-trunc",
                type: "assistant_message",
                status: "completed",
                text: "SYNTHETIC-PRE-TRUNC-PREFIX and pre-share remainder",
                textTruncated: false,
                nextTextOffset: null,
                updatedAt: preTs,
              }),
            ],
            hasMore: false,
            nextPosition: 3,
          };
        }
        if (poll2 === 3) {
          return {
            thread: thread2,
            items: [
              threadItem(4, {
                itemId: "pre-plain",
                type: "assistant_message",
                status: "completed",
                text: "Legitimate post-share edit",
                updatedAt: postTs,
              }),
              threadItem(5, {
                itemId: "post-new",
                type: "assistant_message",
                status: "completed",
                text: "Brand new post-share message",
                updatedAt: postTs,
              }),
            ],
            hasMore: false,
            nextPosition: 5,
          };
        }
        return { thread: thread2, items: [], hasMore: false, nextPosition: null };
      },
    });
    const [session2] = await adapter2.discoverSessions();
    const live2: RawAgentEvent[] = [];
    const errors2: Error[] = [];
    const stop2 = await adapter2.watch(
      session2!,
      (ev) => live2.push(ev),
      (err) => errors2.push(err),
    );
    try {
      await until(() => poll2 >= 4 && live2.length >= 2, 2000);
      await new Promise((resolve) => setTimeout(resolve, 30));
      expect(errors2).toEqual([]);
      expect(live2).toMatchObject([
        { id: "pre-plain", text: "Legitimate post-share edit" },
        { id: "post-new", text: "Brand new post-share message" },
      ]);
    } finally {
      stop2();
    }

    // 3. Pull-mode readHistory() -> watch(), T3IngestState, and reduceT3ThreadPage all deduplicate
    //    an unchanged completed item reappearing at a higher position.
    const thread3 = { threadId: "synthetic-pull-higher-pos-dedup" };
    let poll3 = 0;
    const adapter3 = new T3ThreadAdapter({
      threadId: thread3.threadId,
      pollIntervalMs: POLL_MS,
      fetcher: async () => {
        poll3 += 1;
        if (poll3 === 1) {
          return {
            thread: thread3,
            items: [
              threadItem(0, {
                itemId: "hist-0",
                type: "assistant_message",
                status: "completed",
                text: "Completed history message",
                updatedAt: preTs,
              }),
            ],
            hasMore: false,
            nextPosition: 0,
          };
        }
        if (poll3 === 2) {
          return {
            thread: thread3,
            items: [
              threadItem(1, {
                itemId: "hist-0",
                type: "assistant_message",
                status: "completed",
                text: "Completed history message",
                updatedAt: preTs,
              }),
              threadItem(2, {
                itemId: "live-2",
                type: "assistant_message",
                status: "completed",
                text: "Sentinel live message",
                updatedAt: postTs,
              }),
            ],
            hasMore: false,
            nextPosition: 2,
          };
        }
        return { thread: thread3, items: [], hasMore: false, nextPosition: null };
      },
    });
    const [session3] = await adapter3.discoverSessions();
    const hist3 = await adapter3.readHistory(session3!);
    expect(hist3).toMatchObject([{ id: "hist-0", text: "Completed history message" }]);
    const live3: RawAgentEvent[] = [];
    const stop3 = await adapter3.watch(session3!, (ev) => live3.push(ev));
    try {
      await until(() => poll3 >= 3 && live3.some((ev) => ev.id === "live-2"), 2000);
      expect(live3).toMatchObject([{ id: "live-2", text: "Sentinel live message" }]);
    } finally {
      stop3();
    }

    const ingest = new T3IngestState();
    const ing1 = ingest.ingestPage(
      {
        thread: { threadId: "synthetic-ingest-higher-pos" },
        items: [
          threadItem(0, {
            itemId: "ing-0",
            type: "assistant_message",
            status: "completed",
            text: "Settled ingest item",
            updatedAt: preTs,
          }),
        ],
        hasMore: false,
        nextPosition: 0,
      },
      { threadId: "synthetic-ingest-higher-pos" },
    );
    expect(ing1.updates).toHaveLength(1);
    const ing2 = ingest.ingestPage(
      {
        thread: { threadId: "synthetic-ingest-higher-pos" },
        items: [
          threadItem(1, {
            itemId: "ing-0",
            type: "assistant_message",
            status: "completed",
            text: "Settled ingest item",
            updatedAt: preTs,
          }),
        ],
        hasMore: false,
        nextPosition: 1,
      },
      { threadId: "synthetic-ingest-higher-pos" },
    );
    expect(ing2.updates).toEqual([]);
    expect(ing2.skipped).toBe(1);
    expect(ing2.nextAfterPosition).toBe(1);
  });

  test("Astra re-review 6 (P2): overflowed item completing on a later page of the same poll clears newOverflowItems and advances cursor to 10,001", async () => {
    const totalRunning = MAX_TRACKED_ITEMS_PER_THREAD + 1; // 5,001 items
    const jan3 = "2026-01-03T00:00:00.000Z";
    const jan4 = "2026-01-04T00:00:00.000Z";

    const page1Running: T3ThreadItem[] = Array.from({ length: totalRunning }, (_, pos) =>
      threadItem(pos, {
        itemId: `same-poll-overflow-${pos}`,
        type: "assistant_message",
        status: "running",
        text: `Running #${pos}`,
        updatedAt: jan3,
      }),
    );
    const page2Completed: T3ThreadItem[] = Array.from({ length: totalRunning }, (_, idx) =>
      threadItem(totalRunning + idx, {
        itemId: `same-poll-overflow-${idx}`,
        type: "assistant_message",
        status: "completed",
        text: `Completed #${idx}`,
        updatedAt: jan4,
      }),
    );
    const expectedFinalPosition = totalRunning * 2 - 1; // 5001 + 5000 = 10001
    expect(expectedFinalPosition).toBe(10_001);

    // 1. Pull-mode T3ThreadAdapter.readDelta (2 pages in one poll via readHistory -> watch):
    //    Page 1 has 5,001 running items (pos 0..5000, hasMore: true);
    //    Page 2 has all 5,001 completions at higher positions (pos 5001..10001, hasMore: false).
    //    Returned cursor must advance to 10,001 with unresolvedItems empty, and subsequent watch()
    //    poll must start from afterPosition = 10,001 without rereading settled history.
    const pullThread = { threadId: "synthetic-same-poll-overflow-complete" };
    const requestedAfterPositions: number[] = [];
    let fetchCount = 0;
    const adapter = new T3ThreadAdapter({
      threadId: pullThread.threadId,
      pollIntervalMs: POLL_MS,
      fetcher: async (req) => {
        fetchCount += 1;
        const after = req.afterPosition ?? -1;
        requestedAfterPositions.push(after);
        if (fetchCount === 1) {
          return {
            thread: pullThread,
            items: page1Running,
            hasMore: true,
            nextPosition: totalRunning - 1, // 5000
          };
        }
        if (fetchCount === 2) {
          return {
            thread: pullThread,
            items: page2Completed,
            hasMore: false,
            nextPosition: expectedFinalPosition, // 10001
          };
        }
        if (fetchCount === 3) {
          return {
            thread: pullThread,
            items: [
              threadItem(expectedFinalPosition + 1, {
                itemId: "after-overflow-clear",
                type: "assistant_message",
                status: "completed",
                text: "New item after clean advance",
                updatedAt: jan4,
              }),
            ],
            hasMore: false,
            nextPosition: expectedFinalPosition + 1,
          };
        }
        return { thread: pullThread, items: [], hasMore: false, nextPosition: null };
      },
    });
    const [session] = await adapter.discoverSessions();
    const history = await adapter.readHistory(session!);
    expect(history).toHaveLength(totalRunning);
    expect(history.at(-1)).toMatchObject({
      id: `same-poll-overflow-${totalRunning - 1}`,
      text: `Completed #${totalRunning - 1}`,
    });

    const historyCursor = (adapter as unknown as { historyCursor?: T3DeltaCursor }).historyCursor;
    expect(historyCursor).toBeDefined();
    expect(historyCursor!.afterPosition).toBe(expectedFinalPosition);
    expect(historyCursor!.unresolvedItems).toBeUndefined();
    expect(historyCursor!.unresolvedFloor).toBeUndefined();
    expect(historyCursor!.unresolvedPositions).toBeUndefined();
    expect(historyCursor!.mutablePositions?.size ?? 0).toBe(0);

    const live: RawAgentEvent[] = [];
    const errors: Error[] = [];
    const stop = await adapter.watch(
      session!,
      (ev) => live.push(ev),
      (err) => errors.push(err),
    );
    try {
      await until(() => fetchCount >= 4 && live.some((ev) => ev.id === "after-overflow-clear"), 2000);
      expect(errors).toEqual([]);
      expect(requestedAfterPositions.slice(0, 4)).toEqual([
        -1,
        totalRunning - 1,
        expectedFinalPosition,
        expectedFinalPosition + 1,
      ]);
      expect(live).toMatchObject([
        { id: "after-overflow-clear", text: "New item after clean advance" },
      ]);
    } finally {
      stop();
    }

    // 2. Shared-position overflow in the same poll: two overflowed items share position 5000 on
    //    page 1; page 2 completes only the first (plus items 0..4999) at higher positions. The
    //    completed overflow item must be cleared while the still-unresolved sibling stays pinned
    //    at position 5000 until it completes on the next poll.
    const sharedThread = { threadId: "synthetic-shared-pos-overflow" };
    const sharedPage1: T3ThreadItem[] = [
      ...page1Running,
      threadItem(totalRunning - 1, {
        itemId: "same-poll-overflow-5000-sibling",
        type: "assistant_message",
        status: "running",
        text: "Running sibling at 5000",
        updatedAt: jan3,
      }),
    ];
    let sharedFetches = 0;
    const sharedAfterPositions: number[] = [];
    const sharedAdapter = new T3ThreadAdapter({
      threadId: sharedThread.threadId,
      pollIntervalMs: POLL_MS,
      fetcher: async (req) => {
        sharedFetches += 1;
        sharedAfterPositions.push(req.afterPosition ?? -1);
        if (sharedFetches === 1) {
          return {
            thread: sharedThread,
            items: sharedPage1,
            hasMore: true,
            nextPosition: totalRunning - 1,
          };
        }
        if (sharedFetches === 2) {
          return {
            thread: sharedThread,
            items: page2Completed,
            hasMore: false,
            nextPosition: expectedFinalPosition,
          };
        }
        if (sharedFetches === 3) {
          return {
            thread: sharedThread,
            items: [
              threadItem(expectedFinalPosition + 1, {
                itemId: "same-poll-overflow-5000-sibling",
                type: "assistant_message",
                status: "completed",
                text: "Completed sibling",
                updatedAt: jan4,
              }),
            ],
            hasMore: false,
            nextPosition: expectedFinalPosition + 1,
          };
        }
        return { thread: sharedThread, items: [], hasMore: false, nextPosition: null };
      },
    });
    const [sharedSession] = await sharedAdapter.discoverSessions();
    await sharedAdapter.readHistory(sharedSession!);
    const sharedCursor = (sharedAdapter as unknown as { historyCursor?: T3DeltaCursor }).historyCursor;
    expect(sharedCursor).toBeDefined();
    expect(sharedCursor!.afterPosition).toBe(totalRunning - 2); // 4999 (pinned for unresolved sibling at 5000)
    expect(sharedCursor!.unresolvedItems?.size).toBe(1);
    expect(
      Array.from(sharedCursor!.unresolvedItems?.keys() ?? []).some((k) =>
        k.endsWith(":same-poll-overflow-5000-sibling"),
      ),
    ).toBe(true);
    expect(
      Array.from(sharedCursor!.unresolvedItems?.keys() ?? []).some((k) =>
        k.endsWith(`:same-poll-overflow-${totalRunning - 1}`),
      ),
    ).toBe(false);

    const sharedLive: RawAgentEvent[] = [];
    const stopShared = await sharedAdapter.watch(sharedSession!, (ev) => sharedLive.push(ev));
    try {
      await until(() => sharedFetches >= 4 && sharedLive.some((ev) => ev.id === "same-poll-overflow-5000-sibling"), 2000);
      expect(sharedAfterPositions.slice(0, 4)).toEqual([
        -1,
        totalRunning - 1,
        totalRunning - 2,
        expectedFinalPosition + 1,
      ]);
    } finally {
      stopShared();
    }

    // 3. T3IngestState and reduceT3ThreadPage: 5,001 running items on page 1 (pos 0..5000) and
    //    all 5,001 completions at higher positions (pos 5001..10001) on page 2 advance cleanly to
    //    10,001 with unresolvedItems empty.
    const ingest = new T3IngestState();
    const ingestThread = { threadId: "synthetic-ingest-5001-two-page" };
    const ing1 = ingest.ingestPage(
      {
        thread: ingestThread,
        items: page1Running,
        hasMore: true,
        nextPosition: totalRunning - 1,
      },
      { threadId: ingestThread.threadId },
    );
    expect(ing1.nextAfterPosition).toBe(-1);
    const ing2 = ingest.ingestPage(
      {
        thread: ingestThread,
        items: page2Completed,
        hasMore: false,
        nextPosition: expectedFinalPosition,
      },
      { threadId: ingestThread.threadId },
    );
    expect(ing2.updates).toHaveLength(totalRunning);
    expect(ing2.nextAfterPosition).toBe(expectedFinalPosition);

    const red1 = reduceT3ThreadPage(
      { items: page1Running, hasMore: true, nextPosition: totalRunning - 1 },
      undefined,
      { threadId: "synthetic-reduce-5001-two-page" },
    );
    expect(red1.nextCursor.afterPosition).toBe(-1);
    expect(red1.nextCursor.unresolvedItems?.size).toBe(1);
    const red2 = reduceT3ThreadPage(
      { items: page2Completed, hasMore: false, nextPosition: expectedFinalPosition },
      red1.nextCursor,
      { threadId: "synthetic-reduce-5001-two-page" },
    );
    expect(red2.updates).toHaveLength(totalRunning);
    expect(red2.nextCursor.afterPosition).toBe(expectedFinalPosition);
    expect(red2.nextCursor.unresolvedItems).toBeUndefined();
    expect(red2.nextCursor.unresolvedFloor).toBeUndefined();
    expect(red2.nextCursor.unresolvedPositions).toBeUndefined();
  });

  test("Astra re-review 7 (P1): evicted pre-share and settled items reappearing at higher positions never leak across watch(), readHistory()->watch(), reduceT3ThreadPage(), and T3IngestState", async () => {
    const overCapCount = MAX_REPLAY_WINDOW_REVISIONS + 1; // 10,001
    const baseMs = Date.parse("2026-01-01T00:00:00.000Z");
    const tsAt = (offsetSec: number) => new Date(baseMs + offsetSec * 1000).toISOString();
    const postShareTs = tsAt(overCapCount + 60);
    const postShareTs2 = tsAt(overCapCount + 120);

    // 1. Exact Astra P1 reproduction: fresh watch() with 10,001 synthetic completed messages on
    //    Poll 1 (evicting msg-0). On Poll 2, msg-0 reappears at position 10,001 with identical
    //    ID, text, and timestamp (plus an undated replay at 10,002) -> ZERO live events.
    //    On Poll 3, a genuinely new post-share message arrives at position 10,003 with a newer
    //    timestamp -> live callback receives ONLY msg-new.
    const datedInitialItems: T3ThreadItem[] = Array.from({ length: overCapCount }, (_, idx) =>
      threadItem(idx, {
        itemId: `msg-${idx}`,
        type: "assistant_message",
        status: "completed",
        text: idx === 0 ? "SYNTHETIC-PRE-SHARE-EVICTED-SECRET" : `Synthetic pre-share #${idx}`,
        updatedAt: tsAt(idx),
      }),
    );

    const thread1 = { threadId: "synthetic-preshare-evict-watch" };
    let poll1 = 0;
    const adapter1 = new T3ThreadAdapter({
      threadId: thread1.threadId,
      pollIntervalMs: POLL_MS,
      fetcher: async () => {
        poll1 += 1;
        if (poll1 === 1) {
          return {
            thread: thread1,
            items: datedInitialItems,
            hasMore: false,
            nextPosition: overCapCount - 1,
          };
        }
        if (poll1 === 2) {
          return {
            thread: thread1,
            items: [
              threadItem(overCapCount, {
                itemId: "msg-0",
                type: "assistant_message",
                status: "completed",
                text: "SYNTHETIC-PRE-SHARE-EVICTED-SECRET",
                updatedAt: tsAt(0),
              }),
              threadItem(overCapCount + 1, {
                itemId: "msg-0",
                type: "assistant_message",
                status: "completed",
                text: "SYNTHETIC-PRE-SHARE-EVICTED-UNDATED-REPLAY",
                createdAt: undefined,
                updatedAt: undefined,
              }),
            ],
            hasMore: false,
            nextPosition: overCapCount + 1,
          };
        }
        if (poll1 === 3) {
          return {
            thread: thread1,
            items: [
              threadItem(overCapCount + 2, {
                itemId: "msg-new",
                type: "assistant_message",
                status: "completed",
                text: "Genuinely new post-share message",
                updatedAt: postShareTs,
              }),
            ],
            hasMore: false,
            nextPosition: overCapCount + 2,
          };
        }
        return { thread: thread1, items: [], hasMore: false, nextPosition: null };
      },
    });
    const [session1] = await adapter1.discoverSessions();
    const live1: RawAgentEvent[] = [];
    const errors1: Error[] = [];
    const stop1 = await adapter1.watch(
      session1!,
      (ev) => live1.push(ev),
      (err) => errors1.push(err),
    );
    try {
      await until(() => poll1 >= 4 && live1.some((ev) => ev.id === "msg-new"), 3000);
      await new Promise((resolve) => setTimeout(resolve, 30));
      expect(errors1).toEqual([]);
      expect(live1).toHaveLength(1);
      expect(live1[0]).toMatchObject({
        id: "msg-new",
        text: "Genuinely new post-share message",
      });
    } finally {
      stop1();
    }

    // 2. Deferred eviction on Poll 2: Poll 1 has exactly MAX_REPLAY_WINDOW_REVISIONS (10,000)
    //    pre-share messages (no eviction yet). Poll 2 adds a genuinely new post-share message
    //    (pushing total to 10,001 and evicting msg-0). Poll 3 replays msg-0 at position 10,001 ->
    //    must still be suppressed, while Poll 4's newer post-share message emits normally.
    const threadDeferred = { threadId: "synthetic-preshare-deferred-evict" };
    let pollDeferred = 0;
    const adapterDeferred = new T3ThreadAdapter({
      threadId: threadDeferred.threadId,
      pollIntervalMs: POLL_MS,
      fetcher: async () => {
        pollDeferred += 1;
        if (pollDeferred === 1) {
          return {
            thread: threadDeferred,
            items: datedInitialItems.slice(0, MAX_REPLAY_WINDOW_REVISIONS),
            hasMore: false,
            nextPosition: MAX_REPLAY_WINDOW_REVISIONS - 1,
          };
        }
        if (pollDeferred === 2) {
          return {
            thread: threadDeferred,
            items: [
              threadItem(MAX_REPLAY_WINDOW_REVISIONS, {
                itemId: "msg-post-1",
                type: "assistant_message",
                status: "completed",
                text: "First post-share message",
                updatedAt: postShareTs,
              }),
            ],
            hasMore: false,
            nextPosition: MAX_REPLAY_WINDOW_REVISIONS,
          };
        }
        if (pollDeferred === 3) {
          return {
            thread: threadDeferred,
            items: [
              threadItem(MAX_REPLAY_WINDOW_REVISIONS + 1, {
                itemId: "msg-0",
                type: "assistant_message",
                status: "completed",
                text: "SYNTHETIC-PRE-SHARE-EVICTED-SECRET",
                updatedAt: tsAt(0),
              }),
            ],
            hasMore: false,
            nextPosition: MAX_REPLAY_WINDOW_REVISIONS + 1,
          };
        }
        if (pollDeferred === 4) {
          return {
            thread: threadDeferred,
            items: [
              threadItem(MAX_REPLAY_WINDOW_REVISIONS + 2, {
                itemId: "msg-post-2",
                type: "assistant_message",
                status: "completed",
                text: "Second post-share message",
                updatedAt: postShareTs2,
              }),
            ],
            hasMore: false,
            nextPosition: MAX_REPLAY_WINDOW_REVISIONS + 2,
          };
        }
        return { thread: threadDeferred, items: [], hasMore: false, nextPosition: null };
      },
    });
    const [sessionDeferred] = await adapterDeferred.discoverSessions();
    const liveDeferred: RawAgentEvent[] = [];
    const errorsDeferred: Error[] = [];
    const stopDeferred = await adapterDeferred.watch(
      sessionDeferred!,
      (ev) => liveDeferred.push(ev),
      (err) => errorsDeferred.push(err),
    );
    try {
      await until(() => pollDeferred >= 5 && liveDeferred.some((ev) => ev.id === "msg-post-2"), 3000);
      await new Promise((resolve) => setTimeout(resolve, 30));
      expect(errorsDeferred).toEqual([]);
      expect(liveDeferred).toMatchObject([
        { id: "msg-post-1", text: "First post-share message" },
        { id: "msg-post-2", text: "Second post-share message" },
      ]);
    } finally {
      stopDeferred();
    }

    // 3. Undated evicted pre-share items: Poll 1 has 10,001 undated completed pre-share messages
    //    (evicting msg-0 with no timestamp). Poll 2 replays msg-0 undated at position 10,001 ->
    //    fails closed (ZERO live events). Poll 3 delivers a genuinely new post-share message WITH
    //    a valid timestamp at position 10,002 -> emitted cleanly.
    const undatedInitialItems: T3ThreadItem[] = Array.from({ length: overCapCount }, (_, idx) =>
      threadItem(idx, {
        itemId: `undated-${idx}`,
        type: "assistant_message",
        status: "completed",
        text: idx === 0 ? "SYNTHETIC-UNDATED-PRE-SHARE-SECRET" : `Synthetic undated #${idx}`,
        createdAt: undefined,
        updatedAt: undefined,
      }),
    );
    const threadUndated = { threadId: "synthetic-preshare-evict-undated" };
    let pollUndated = 0;
    const adapterUndated = new T3ThreadAdapter({
      threadId: threadUndated.threadId,
      pollIntervalMs: POLL_MS,
      fetcher: async () => {
        pollUndated += 1;
        if (pollUndated === 1) {
          return {
            thread: threadUndated,
            items: undatedInitialItems,
            hasMore: false,
            nextPosition: overCapCount - 1,
          };
        }
        if (pollUndated === 2) {
          return {
            thread: threadUndated,
            items: [
              threadItem(overCapCount, {
                itemId: "undated-0",
                type: "assistant_message",
                status: "completed",
                text: "SYNTHETIC-UNDATED-PRE-SHARE-SECRET",
                createdAt: undefined,
                updatedAt: undefined,
              }),
            ],
            hasMore: false,
            nextPosition: overCapCount,
          };
        }
        if (pollUndated === 3) {
          return {
            thread: threadUndated,
            items: [
              threadItem(overCapCount + 1, {
                itemId: "dated-post-share",
                type: "assistant_message",
                status: "completed",
                text: "New dated post-share message",
                updatedAt: postShareTs,
              }),
            ],
            hasMore: false,
            nextPosition: overCapCount + 1,
          };
        }
        return { thread: threadUndated, items: [], hasMore: false, nextPosition: null };
      },
    });
    const [sessionUndated] = await adapterUndated.discoverSessions();
    const liveUndated: RawAgentEvent[] = [];
    const errorsUndated: Error[] = [];
    const stopUndated = await adapterUndated.watch(
      sessionUndated!,
      (ev) => liveUndated.push(ev),
      (err) => errorsUndated.push(err),
    );
    try {
      await until(() => pollUndated >= 4 && liveUndated.some((ev) => ev.id === "dated-post-share"), 3000);
      await new Promise((resolve) => setTimeout(resolve, 30));
      expect(errorsUndated).toEqual([]);
      expect(liveUndated).toHaveLength(1);
      expect(liveUndated[0]).toMatchObject({
        id: "dated-post-share",
        text: "New dated post-share message",
      });
    } finally {
      stopUndated();
    }

    // 4. Fresh watch() WITH sinceTs after pre-share eviction: reappearing evicted msg-0 (both at
    //    its original timestamp and at a bumped still-pre-share timestamp < sinceTs) is suppressed,
    //    while a post-share message >= sinceTs emits cleanly.
    const sinceTs = Date.parse(tsAt(overCapCount + 30));
    const threadSince = { threadId: "synthetic-preshare-evict-sincets" };
    let pollSince = 0;
    const adapterSince = new T3ThreadAdapter({
      threadId: threadSince.threadId,
      pollIntervalMs: POLL_MS,
      sinceTs,
      fetcher: async () => {
        pollSince += 1;
        if (pollSince === 1) {
          return {
            thread: threadSince,
            items: datedInitialItems,
            hasMore: false,
            nextPosition: overCapCount - 1,
          };
        }
        if (pollSince === 2) {
          return {
            thread: threadSince,
            items: [
              threadItem(overCapCount, {
                itemId: "msg-0",
                type: "assistant_message",
                status: "completed",
                text: "SYNTHETIC-PRE-SHARE-EVICTED-SECRET",
                updatedAt: tsAt(0),
              }),
              threadItem(overCapCount + 1, {
                itemId: "msg-0",
                type: "assistant_message",
                status: "completed",
                text: "SYNTHETIC-PRE-SHARE-EVICTED-BUMPED",
                updatedAt: tsAt(overCapCount + 15), // still < sinceTs
              }),
            ],
            hasMore: false,
            nextPosition: overCapCount + 1,
          };
        }
        if (pollSince === 3) {
          return {
            thread: threadSince,
            items: [
              threadItem(overCapCount + 2, {
                itemId: "msg-after-since",
                type: "assistant_message",
                status: "completed",
                text: "Post-sinceTs message",
                updatedAt: postShareTs,
              }),
            ],
            hasMore: false,
            nextPosition: overCapCount + 2,
          };
        }
        return { thread: threadSince, items: [], hasMore: false, nextPosition: null };
      },
    });
    const [sessionSince] = await adapterSince.discoverSessions();
    const liveSince: RawAgentEvent[] = [];
    const errorsSince: Error[] = [];
    const stopSince = await adapterSince.watch(
      sessionSince!,
      (ev) => liveSince.push(ev),
      (err) => errorsSince.push(err),
    );
    try {
      await until(() => pollSince >= 4 && liveSince.some((ev) => ev.id === "msg-after-since"), 3000);
      await new Promise((resolve) => setTimeout(resolve, 30));
      expect(errorsSince).toEqual([]);
      expect(liveSince).toMatchObject([{ id: "msg-after-since", text: "Post-sinceTs message" }]);
    } finally {
      stopSince();
    }

    // 5. Pull-mode readHistory() -> watch(), reduceT3ThreadPage(), and T3IngestState:
    //    Evicted msg-0 reappearing at position 10,001 is suppressed without duplicate emission,
    //    while genuinely newer msg-new at position 10,002 emits normally.
    const pullThread = { threadId: "synthetic-pull-evict-replay" };
    let pullFetches = 0;
    const pullAdapter = new T3ThreadAdapter({
      threadId: pullThread.threadId,
      pollIntervalMs: POLL_MS,
      fetcher: async () => {
        pullFetches += 1;
        if (pullFetches === 1) {
          return {
            thread: pullThread,
            items: datedInitialItems,
            hasMore: false,
            nextPosition: overCapCount - 1,
          };
        }
        if (pullFetches === 2) {
          return {
            thread: pullThread,
            items: [
              threadItem(overCapCount, {
                itemId: "msg-0",
                type: "assistant_message",
                status: "completed",
                text: "SYNTHETIC-PRE-SHARE-EVICTED-SECRET",
                updatedAt: tsAt(0),
              }),
            ],
            hasMore: false,
            nextPosition: overCapCount,
          };
        }
        if (pullFetches === 3) {
          return {
            thread: pullThread,
            items: [
              threadItem(overCapCount + 1, {
                itemId: "msg-new-pull",
                type: "assistant_message",
                status: "completed",
                text: "New pull message after eviction",
                updatedAt: postShareTs,
              }),
            ],
            hasMore: false,
            nextPosition: overCapCount + 1,
          };
        }
        return { thread: pullThread, items: [], hasMore: false, nextPosition: null };
      },
    });
    const [pullSession] = await pullAdapter.discoverSessions();
    const history = await pullAdapter.readHistory(pullSession!);
    expect(history).toHaveLength(overCapCount);

    const pullLive: RawAgentEvent[] = [];
    const pullErrors: Error[] = [];
    const stopPull = await pullAdapter.watch(
      pullSession!,
      (ev) => pullLive.push(ev),
      (err) => pullErrors.push(err),
    );
    try {
      await until(() => pullFetches >= 4 && pullLive.some((ev) => ev.id === "msg-new-pull"), 3000);
      await new Promise((resolve) => setTimeout(resolve, 30));
      expect(pullErrors).toEqual([]);
      expect(pullLive).toMatchObject([
        { id: "msg-new-pull", text: "New pull message after eviction" },
      ]);
    } finally {
      stopPull();
    }

    // reduceT3ThreadPage()
    const red1 = reduceT3ThreadPage(
      { items: datedInitialItems, hasMore: false, nextPosition: overCapCount - 1 },
      undefined,
      { threadId: "synthetic-reduce-evict-replay" },
    );
    expect(red1.updates).toHaveLength(overCapCount);
    expect(red1.nextCursor.prunedThroughPosition).toBe(0);
    expect(red1.nextCursor.prunedMaxTimestamp).toBeDefined();

    const red2 = reduceT3ThreadPage(
      {
        items: [
          threadItem(overCapCount, {
            itemId: "msg-0",
            type: "assistant_message",
            status: "completed",
            text: "SYNTHETIC-PRE-SHARE-EVICTED-SECRET",
            updatedAt: tsAt(0),
          }),
          threadItem(overCapCount + 1, {
            itemId: "msg-0",
            type: "assistant_message",
            status: "completed",
            text: "SYNTHETIC-PRE-SHARE-EVICTED-UNDATED",
            createdAt: undefined,
            updatedAt: undefined,
          }),
        ],
        hasMore: false,
        nextPosition: overCapCount + 1,
      },
      red1.nextCursor,
      { threadId: "synthetic-reduce-evict-replay" },
    );
    expect(red2.updates).toEqual([]);
    expect(red2.skipped).toBe(2);

    const red3 = reduceT3ThreadPage(
      {
        items: [
          threadItem(overCapCount + 2, {
            itemId: "msg-new-reduce",
            type: "assistant_message",
            status: "completed",
            text: "New reducer message",
            updatedAt: postShareTs,
          }),
        ],
        hasMore: false,
        nextPosition: overCapCount + 2,
      },
      red2.nextCursor,
      { threadId: "synthetic-reduce-evict-replay" },
    );
    expect(red3.updates).toHaveLength(1);
    expect(red3.updates[0]?.event).toMatchObject({
      id: "msg-new-reduce",
      text: "New reducer message",
    });

    // T3IngestState (dated + undated)
    const ingest = new T3IngestState();
    const ingDatedThread = { threadId: "synthetic-ingest-evict-dated" };
    const ingD1 = ingest.ingestPage(
      {
        thread: ingDatedThread,
        items: datedInitialItems,
        hasMore: false,
        nextPosition: overCapCount - 1,
      },
      { threadId: ingDatedThread.threadId },
    );
    expect(ingD1.updates).toHaveLength(overCapCount);

    const ingD2 = ingest.ingestPage(
      {
        thread: ingDatedThread,
        items: [
          threadItem(overCapCount, {
            itemId: "msg-0",
            type: "assistant_message",
            status: "completed",
            text: "SYNTHETIC-PRE-SHARE-EVICTED-SECRET",
            updatedAt: tsAt(0),
          }),
          threadItem(overCapCount + 1, {
            itemId: "msg-0",
            type: "assistant_message",
            status: "completed",
            text: "SYNTHETIC-PRE-SHARE-EVICTED-UNDATED",
            createdAt: undefined,
            updatedAt: undefined,
          }),
        ],
        hasMore: false,
        nextPosition: overCapCount + 1,
      },
      { threadId: ingDatedThread.threadId },
    );
    expect(ingD2.updates).toEqual([]);
    expect(ingD2.skipped).toBe(2);

    const ingD3 = ingest.ingestPage(
      {
        thread: ingDatedThread,
        items: [
          threadItem(overCapCount + 2, {
            itemId: "msg-new-ingest",
            type: "assistant_message",
            status: "completed",
            text: "New ingest message",
            updatedAt: postShareTs,
          }),
        ],
        hasMore: false,
        nextPosition: overCapCount + 2,
      },
      { threadId: ingDatedThread.threadId },
    );
    expect(ingD3.updates).toMatchObject([{ id: "msg-new-ingest", text: "New ingest message" }]);

    const ingUndatedThread = { threadId: "synthetic-ingest-evict-undated" };
    const ingU1 = ingest.ingestPage(
      {
        thread: ingUndatedThread,
        items: undatedInitialItems,
        hasMore: false,
        nextPosition: overCapCount - 1,
      },
      { threadId: ingUndatedThread.threadId },
    );
    expect(ingU1.updates).toHaveLength(overCapCount);

    const ingU2 = ingest.ingestPage(
      {
        thread: ingUndatedThread,
        items: [
          threadItem(overCapCount, {
            itemId: "undated-0",
            type: "assistant_message",
            status: "completed",
            text: "SYNTHETIC-UNDATED-PRE-SHARE-SECRET",
            createdAt: undefined,
            updatedAt: undefined,
          }),
        ],
        hasMore: false,
        nextPosition: overCapCount,
      },
      { threadId: ingUndatedThread.threadId },
    );
    expect(ingU2.updates).toEqual([]);
    expect(ingU2.skipped).toBe(1);

    const ingU3 = ingest.ingestPage(
      {
        thread: ingUndatedThread,
        items: [
          threadItem(overCapCount + 1, {
            itemId: "msg-new-ingest-dated",
            type: "assistant_message",
            status: "completed",
            text: "New dated ingest message",
            updatedAt: postShareTs,
          }),
        ],
        hasMore: false,
        nextPosition: overCapCount + 1,
      },
      { threadId: ingUndatedThread.threadId },
    );
    expect(ingU3.updates).toMatchObject([
      { id: "msg-new-ingest-dated", text: "New dated ingest message" },
    ]);
  });

  test("Astra: T3IngestState, reduceT3ThreadPage, and T3ThreadAdapter preserve completed messages against >256-char truncated replays while accepting edits past char 256", async () => {
    const t1 = "2026-12-07T14:00:00.000Z";
    const completed800 = `${"a".repeat(256)}${"b".repeat(544)}`; // 800 chars
    const unchangedPrefix400 = completed800.slice(0, 400); // > 256 chars, exact prefix
    const unchangedPrefix200 = completed800.slice(0, 200); // <= 256 chars, exact prefix
    const editedAt300Truncated = `${completed800.slice(0, 299)}Z${completed800.slice(300, 400)}`; // 400 chars, differs at char 300
    const editedAt300Full = `${completed800.slice(0, 299)}Z${completed800.slice(300)}`; // 800 chars

    // 1. T3IngestState: exact Astra scenario (800-char completed at pos 1 -> 400-char unchanged prefix)
    const ingest = new T3IngestState();
    const thread = { threadId: "synthetic-800-char-truncated-replay" };
    const p1 = ingest.ingestPage(
      {
        thread,
        items: [
          threadItem(1, {
            itemId: "msg-800",
            type: "assistant_message",
            status: "completed",
            text: completed800,
            updatedAt: t1,
          }),
        ],
        hasMore: false,
        nextPosition: 1,
      },
      { threadId: thread.threadId },
    );
    expect(p1.updates).toMatchObject([{ id: "msg-800", kind: "message", text: completed800 }]);
    expect(p1.nextAfterPosition).toBe(1);

    // Unchanged 400-char prefix (>256 chars) with SAME timestamp MUST NOT overwrite or rewind cursor.
    const p2SameTs = ingest.ingestPage(
      {
        thread,
        items: [
          threadItem(1, {
            itemId: "msg-800",
            type: "assistant_message",
            status: "completed",
            text: unchangedPrefix400,
            textTruncated: true,
            nextTextOffset: 400,
            updatedAt: t1,
          }),
        ],
        hasMore: false,
        nextPosition: 1,
      },
      { threadId: thread.threadId },
    );
    expect(p2SameTs.updates).toEqual([]);
    expect(p2SameTs.truncatedItemIds).toEqual([]);
    expect(p2SameTs.skipped).toBe(1);
    expect(p2SameTs.nextAfterPosition).toBe(1);

    // Unchanged 200-char prefix (<=256 chars) with same timestamp is also suppressed.
    const p2Short = ingest.ingestPage(
      {
        thread,
        items: [
          threadItem(1, {
            itemId: "msg-800",
            type: "assistant_message",
            status: "completed",
            text: unchangedPrefix200,
            textTruncated: true,
            nextTextOffset: 200,
            updatedAt: t1,
          }),
        ],
        hasMore: false,
        nextPosition: 1,
      },
      { threadId: thread.threadId },
    );
    expect(p2Short.updates).toEqual([]);
    expect(p2Short.skipped).toBe(1);
    expect(p2Short.nextAfterPosition).toBe(1);

    // Genuine edit at char 300 (same timestamp, 400-char truncated) MUST stay pending, pin cursor
    // to 0, report truncatedItemIds, and withhold partial text until the full revision arrives.
    const p3Edit = ingest.ingestPage(
      {
        thread,
        items: [
          threadItem(1, {
            itemId: "msg-800",
            type: "assistant_message",
            status: "completed",
            text: editedAt300Truncated,
            textTruncated: true,
            nextTextOffset: 400,
            updatedAt: t1,
          }),
        ],
        hasMore: false,
        nextPosition: 1,
      },
      { threadId: thread.threadId },
    );
    expect(p3Edit.updates).toEqual([]);
    expect(p3Edit.truncatedItemIds).toEqual(["msg-800"]);
    expect(p3Edit.skipped).toBe(0);
    expect(p3Edit.nextAfterPosition).toBe(0);

    // Full edited revision completes and advances cursor back to 1.
    const p4Complete = ingest.ingestPage(
      {
        thread,
        items: [
          threadItem(1, {
            itemId: "msg-800",
            type: "assistant_message",
            status: "completed",
            text: editedAt300Full,
            textTruncated: false,
            nextTextOffset: null,
            updatedAt: t1,
          }),
        ],
        hasMore: false,
        nextPosition: 1,
      },
      { threadId: thread.threadId },
    );
    expect(p4Complete.updates).toMatchObject([
      { id: "msg-800", kind: "message", text: editedAt300Full },
    ]);
    expect(p4Complete.truncatedItemIds).toEqual([]);
    expect(p4Complete.nextAfterPosition).toBe(1);

    // 2. reduceT3ThreadPage: same both-sides-of-256 verification.
    const r1 = reduceT3ThreadPage(
      {
        items: [
          threadItem(1, {
            itemId: "msg-800",
            type: "assistant_message",
            status: "completed",
            text: completed800,
            updatedAt: t1,
          }),
        ],
        hasMore: false,
        nextPosition: 1,
      },
      undefined,
      { threadId: "synthetic-reduce-800" },
    );
    expect(r1.nextCursor.afterPosition).toBe(1);

    const r2Replay = reduceT3ThreadPage(
      {
        items: [
          threadItem(1, {
            itemId: "msg-800",
            type: "assistant_message",
            status: "completed",
            text: unchangedPrefix400,
            textTruncated: true,
            nextTextOffset: 400,
            updatedAt: t1,
          }),
        ],
        hasMore: false,
        nextPosition: 1,
      },
      r1.nextCursor,
      { threadId: "synthetic-reduce-800" },
    );
    expect(r2Replay.updates).toEqual([]);
    expect(r2Replay.skipped).toBe(1);
    expect(r2Replay.nextCursor.afterPosition).toBe(1);

    const r3Edit = reduceT3ThreadPage(
      {
        items: [
          threadItem(1, {
            itemId: "msg-800",
            type: "assistant_message",
            status: "completed",
            text: editedAt300Truncated,
            textTruncated: true,
            nextTextOffset: 400,
            updatedAt: t1,
          }),
        ],
        hasMore: false,
        nextPosition: 1,
      },
      r2Replay.nextCursor,
      { threadId: "synthetic-reduce-800" },
    );
    expect(r3Edit.updates).toEqual([]);
    expect(r3Edit.truncatedItemIds).toEqual(["msg-800"]);
    expect(r3Edit.skipped).toBe(0);
    expect(r3Edit.nextCursor.afterPosition).toBe(0);
    const r4Complete = reduceT3ThreadPage(
      {
        items: [
          threadItem(1, {
            itemId: "msg-800",
            type: "assistant_message",
            status: "completed",
            text: editedAt300Full,
            textTruncated: false,
            nextTextOffset: null,
            updatedAt: t1,
          }),
        ],
        hasMore: false,
        nextPosition: 1,
      },
      r3Edit.nextCursor,
      { threadId: "synthetic-reduce-800" },
    );
    expect(r4Complete.updates).toMatchObject([
      { event: { id: "msg-800", kind: "message", text: editedAt300Full } },
    ]);
    expect(r4Complete.nextCursor.afterPosition).toBe(1);

    // 3. T3ThreadAdapter (poll mode): 400-char truncated replay of 800-char completed answer neither
    //    triggers continuation hydration nor emits an update nor rewinds cursor; genuine edit at
    //    char 300 hydrates and emits cleanly.
    const pollThread = { threadId: "synthetic-poll-800-replay" };
    let pollStep = 0;
    let continuationFetches = 0;
    const seenAfterPositions: number[] = [];
    const adapter = new T3ThreadAdapter({
      threadId: pollThread.threadId,
      pollIntervalMs: POLL_MS,
      fetcher: async (req) => {
        if (req.itemId !== undefined) {
          continuationFetches += 1;
          return {
            thread: pollThread,
            items: [
              threadItem(1, {
                itemId: "msg-800",
                type: "assistant_message",
                status: "completed",
                text: editedAt300Full.slice(400),
                textTruncated: false,
                nextTextOffset: null,
                updatedAt: t1,
              }),
            ],
            hasMore: false,
            nextPosition: 1,
          };
        }
        seenAfterPositions.push(req.afterPosition ?? -1);
        pollStep += 1;
        if (pollStep === 1) {
          return {
            thread: pollThread,
            items: [
              threadItem(1, {
                itemId: "msg-800",
                type: "assistant_message",
                status: "completed",
                text: completed800,
                updatedAt: t1,
              }),
            ],
            hasMore: false,
            nextPosition: 1,
          };
        }
        if (pollStep === 2) {
          // Unchanged 400-char truncated replay
          return {
            thread: pollThread,
            items: [
              threadItem(1, {
                itemId: "msg-800",
                type: "assistant_message",
                status: "completed",
                text: unchangedPrefix400,
                textTruncated: true,
                nextTextOffset: 400,
                updatedAt: t1,
              }),
            ],
            hasMore: false,
            nextPosition: 1,
          };
        }
        if (pollStep === 3) {
          // Genuine edit at char 300
          return {
            thread: pollThread,
            items: [
              threadItem(1, {
                itemId: "msg-800",
                type: "assistant_message",
                status: "completed",
                text: editedAt300Truncated,
                textTruncated: true,
                nextTextOffset: 400,
                updatedAt: t1,
              }),
            ],
            hasMore: false,
            nextPosition: 1,
          };
        }
        return { thread: pollThread, items: [], hasMore: false, nextPosition: null };
      },
    });
    const [session] = await adapter.discoverSessions();
    const history = await adapter.readHistory(session!);
    expect(history).toMatchObject([{ id: "msg-800", kind: "message", text: completed800 }]);
    const live: RawAgentEvent[] = [];
    const stop = await adapter.watch(session!, (ev) => live.push(ev));
    try {
      await until(() => pollStep >= 4 && live.length >= 1, 2000);
      expect(live).toHaveLength(1);
      expect(live[0]).toMatchObject({ id: "msg-800", kind: "message", text: editedAt300Full });
      // Continuation was fetched ONLY for pollStep 3 (genuine edit), NEVER for pollStep 2 (unchanged 400-char replay).
      expect(continuationFetches).toBe(1);
      // Cursor never rewound to 0 after pollStep 2.
      expect(seenAfterPositions.slice(0, 4)).toEqual([-1, 1, 1, 1]);
    } finally {
      stop();
    }

    // 4. Astra Finding 3: Force completion compaction (> MAX_HYDRATION_TOTAL_BYTES = 2 MiB across
    //    completed items so msg-800 is compacted to a 256-char prefix sample), then verify that
    //    a 400-char revision edited at char 300 (same timestamp) is NEVER hidden across
    //    reduceT3ThreadPage, T3IngestState, and T3ThreadAdapter (which resolves full text first).
    const filler600k = "f".repeat(600_000);
    const compactionFillers: T3ThreadItem[] = [2, 3, 4, 5].map((pos) =>
      threadItem(pos, {
        itemId: `filler-${pos}`,
        type: "assistant_message",
        status: "completed",
        text: `${pos}:${filler600k}`,
        updatedAt: t1,
      }),
    );

    // 4a. reduceT3ThreadPage: verify compaction actually reduced msg-800's retained prefix to 256
    //     chars, then verify editedAt300Truncated is emitted (not suppressed as stale).
    const rc1 = reduceT3ThreadPage(
      {
        items: [
          threadItem(1, {
            itemId: "msg-800",
            type: "assistant_message",
            status: "completed",
            text: completed800,
            updatedAt: t1,
          }),
          ...compactionFillers,
        ],
        hasMore: false,
        nextPosition: 5,
      },
      undefined,
      { threadId: "synthetic-reduce-compacted-800" },
    );
    const compactedMeta = Array.from(rc1.nextCursor.completedItems?.values() ?? []).find(
      (meta) => meta.position === 1,
    );
    expect(compactedMeta?.textLength).toBe(800);
    expect(compactedMeta?.textPrefixSample.length).toBe(256);

    const rc2Edit = reduceT3ThreadPage(
      {
        items: [
          threadItem(1, {
            itemId: "msg-800",
            type: "assistant_message",
            status: "completed",
            text: editedAt300Truncated,
            textTruncated: true,
            nextTextOffset: 400,
            updatedAt: t1,
          }),
        ],
        hasMore: false,
        nextPosition: 5,
      },
      rc1.nextCursor,
      { threadId: "synthetic-reduce-compacted-800" },
    );
    expect(rc2Edit.updates).toEqual([]);
    expect(rc2Edit.truncatedItemIds).toEqual(["msg-800"]);
    expect(rc2Edit.skipped).toBe(0);
    expect(rc2Edit.nextCursor.afterPosition).toBe(0);
    const rc3Complete = reduceT3ThreadPage(
      {
        items: [
          threadItem(1, {
            itemId: "msg-800",
            type: "assistant_message",
            status: "completed",
            text: editedAt300Full,
            textTruncated: false,
            nextTextOffset: null,
            updatedAt: t1,
          }),
        ],
        hasMore: false,
        nextPosition: 5,
      },
      rc2Edit.nextCursor,
      { threadId: "synthetic-reduce-compacted-800" },
    );
    expect(rc3Complete.updates).toMatchObject([
      { event: { id: "msg-800", kind: "message", text: editedAt300Full } },
    ]);
    expect(rc3Complete.nextCursor.afterPosition).toBe(5);

    // 4b. T3IngestState: force compaction, then verify edit at char 300 pins cursor while withholding
    //     truncated text and emits cleanly once the full revision arrives.
    const compactIngest = new T3IngestState();
    const compactIngestThread = { threadId: "synthetic-ingest-compacted-800" };
    const ci1 = compactIngest.ingestPage(
      {
        thread: compactIngestThread,
        items: [
          threadItem(1, {
            itemId: "msg-800",
            type: "assistant_message",
            status: "completed",
            text: completed800,
            updatedAt: t1,
          }),
          ...compactionFillers,
        ],
        hasMore: false,
        nextPosition: 5,
      },
      { threadId: compactIngestThread.threadId },
    );
    expect(ci1.updates).toHaveLength(5);

    const ci2Edit = compactIngest.ingestPage(
      {
        thread: compactIngestThread,
        items: [
          threadItem(1, {
            itemId: "msg-800",
            type: "assistant_message",
            status: "completed",
            text: editedAt300Truncated,
            textTruncated: true,
            nextTextOffset: 400,
            updatedAt: t1,
          }),
        ],
        hasMore: false,
        nextPosition: 5,
      },
      { threadId: compactIngestThread.threadId },
    );
    expect(ci2Edit.updates).toEqual([]);
    expect(ci2Edit.truncatedItemIds).toEqual(["msg-800"]);
    expect(ci2Edit.skipped).toBe(0);
    expect(ci2Edit.nextAfterPosition).toBe(0);
    const ci3Complete = compactIngest.ingestPage(
      {
        thread: compactIngestThread,
        items: [
          threadItem(1, {
            itemId: "msg-800",
            type: "assistant_message",
            status: "completed",
            text: editedAt300Full,
            textTruncated: false,
            nextTextOffset: null,
            updatedAt: t1,
          }),
        ],
        hasMore: false,
        nextPosition: 5,
      },
      { threadId: compactIngestThread.threadId },
    );
    expect(ci3Complete.updates).toMatchObject([
      { id: "msg-800", kind: "message", text: editedAt300Full },
    ]);
    expect(ci3Complete.truncatedItemIds).toEqual([]);
    expect(ci3Complete.nextAfterPosition).toBe(5);

    // 4c. T3ThreadAdapter (poll mode): force compaction of msg-800; an unchanged 400-char truncated
    //     replay resolves its full revision via continuation and suppresses without emitting or
    //     rewinding the cursor, while a 400-char revision edited at char 300 resolves and emits!
    const compactPollThread = { threadId: "synthetic-poll-compacted-800" };
    let compactPollStep = 0;
    let compactContFetches = 0;
    const compactAfterPositions: number[] = [];
    const compactAdapter = new T3ThreadAdapter({
      threadId: compactPollThread.threadId,
      pollIntervalMs: POLL_MS,
      fetcher: async (req) => {
        if (req.itemId !== undefined) {
          compactContFetches += 1;
          const tail = compactPollStep === 2 ? completed800.slice(400) : editedAt300Full.slice(400);
          return {
            thread: compactPollThread,
            items: [
              threadItem(1, {
                itemId: "msg-800",
                type: "assistant_message",
                status: "completed",
                text: tail,
                textTruncated: false,
                nextTextOffset: null,
                updatedAt: t1,
              }),
            ],
            hasMore: false,
            nextPosition: 5,
          };
        }
        compactAfterPositions.push(req.afterPosition ?? -1);
        compactPollStep += 1;
        if (compactPollStep === 1) {
          return {
            thread: compactPollThread,
            items: [
              threadItem(1, {
                itemId: "msg-800",
                type: "assistant_message",
                status: "completed",
                text: completed800,
                updatedAt: t1,
              }),
              ...compactionFillers,
            ],
            hasMore: false,
            nextPosition: 5,
          };
        }
        if (compactPollStep === 2) {
          return {
            thread: compactPollThread,
            items: [
              threadItem(1, {
                itemId: "msg-800",
                type: "assistant_message",
                status: "completed",
                text: unchangedPrefix400,
                textTruncated: true,
                nextTextOffset: 400,
                updatedAt: t1,
              }),
            ],
            hasMore: false,
            nextPosition: 5,
          };
        }
        if (compactPollStep === 3) {
          return {
            thread: compactPollThread,
            items: [
              threadItem(1, {
                itemId: "msg-800",
                type: "assistant_message",
                status: "completed",
                text: editedAt300Truncated,
                textTruncated: true,
                nextTextOffset: 400,
                updatedAt: t1,
              }),
            ],
            hasMore: false,
            nextPosition: 5,
          };
        }
        return { thread: compactPollThread, items: [], hasMore: false, nextPosition: null };
      },
    });
    const [compactSession] = await compactAdapter.discoverSessions();
    const compactHistory = await compactAdapter.readHistory(compactSession!);
    expect(compactHistory).toHaveLength(5);
    const compactLive: RawAgentEvent[] = [];
    const compactStop = await compactAdapter.watch(compactSession!, (ev) => compactLive.push(ev));
    try {
      await until(() => compactPollStep >= 4 && compactLive.length >= 1, 2000);
      expect(compactLive).toHaveLength(1);
      expect(compactLive[0]).toMatchObject({ id: "msg-800", kind: "message", text: editedAt300Full });
      // Both indeterminate truncated polls resolved via continuation: poll 2 matched and was
      // suppressed without emitting or rewinding cursor; poll 3 differed at char 300 and emitted.
      expect(compactContFetches).toBe(2);
      expect(compactAfterPositions.slice(0, 4)).toEqual([-1, 5, 5, 5]);
    } finally {
      compactStop();
    }
  });

  test("Astra: 64-bit file and brain-directory identity pins preserve bigint precision above Number.MAX_SAFE_INTEGER and reject unsafe numeric pins", async () => {
    const ID_A = 9007199254740992n; // 2^53 (unsafe as JS number)
    const ID_B = 9007199254740993n; // 2^53 + 1 (Number(ID_A) === Number(ID_B) === 9007199254740992)
    expect(Number(ID_A)).toBe(Number(ID_B));
    expect(Number.isSafeInteger(Number(ID_A))).toBe(false);

    const wrapBigIntStat = (
      realStat: BigIntStats,
      overrides: { dev?: bigint; ino?: bigint },
    ): BigIntStats =>
      new Proxy(realStat, {
        get(target, prop, receiver) {
          if (prop === "dev" && overrides.dev !== undefined) return overrides.dev;
          if (prop === "ino" && overrides.ino !== undefined) return overrides.ino;
          const val = Reflect.get(target, prop, receiver);
          return typeof val === "function" ? val.bind(target) : val;
        },
      });

    const fixture = createFixture();
    const filePath = join(fixture, "synthetic.jsonl");
    const line1 = JSON.stringify({ id: "g1", ts: 1000, kind: "message", role: "assistant", text: "hello 64-bit" });
    writeFileSync(filePath, `${line1}\n`, "utf8");

    // 1. Unsafe numeric pins MUST be rejected immediately with SourceLostError.
    expect(() =>
      readPinnedFile(filePath, { pinnedIno: Number(ID_B) }),
    ).toThrow(SourceLostError);
    expect(() =>
      readPinnedFile(filePath, { pinnedDev: Number(ID_B) }),
    ).toThrow(SourceLostError);
    expect(() =>
      new JsonlFileTailer(filePath, { pinnedIno: Number(ID_B) }),
    ).toThrow(SourceLostError);
    expect(() =>
      new AntigravityTranscriptAdapter({
        brainDir: fixture,
        pinnedBrainDir: realpathSync.native(fixture),
        pinnedBrainDirIno: Number(ID_B),
      }),
    ).toThrow(SourceLostError);

    // 2. Adjacent 64-bit file identities (ID_A vs ID_B) are distinguished losslessly by readPinnedFile & JsonlFileTailer.
    let currentFileDev = ID_A;
    let currentFileIno = ID_A;
    const fileFsOps = {
      lstatSync: (p: string, _opts: { bigint: true }) =>
        wrapBigIntStat(lstatSync(p, { bigint: true }), {
          dev: currentFileDev,
          ino: currentFileIno,
        }),
      fstatSync: (fd: number, _opts: { bigint: true }) =>
        wrapBigIntStat(fstatSync(fd, { bigint: true }), {
          dev: currentFileDev,
          ino: currentFileIno,
        }),
    };

    // Matching bigint & decimal-string pins succeed.
    const okBigInt = readPinnedFile(filePath, {
      pinnedDev: ID_A,
      pinnedIno: ID_A,
      fsOps: fileFsOps,
    });
    expect(okBigInt.stat.dev).toBe(ID_A);
    expect(okBigInt.stat.ino).toBe(ID_A);
    const okDecimalStr = readPinnedFile(filePath, {
      pinnedDev: ID_A.toString(),
      pinnedIno: ID_A.toString(),
      fsOps: fileFsOps,
    });
    expect(okDecimalStr.raw.toString("utf8")).toContain("hello 64-bit");

    // Adjacent 64-bit ino mismatch (ID_A vs ID_B) fails closed!
    expect(() =>
      readPinnedFile(filePath, {
        pinnedDev: ID_A,
        pinnedIno: ID_B,
        fsOps: fileFsOps,
      }),
    ).toThrow(SourceLostError);

    // Adjacent 64-bit dev mismatch (ID_A vs ID_B) fails closed!
    expect(() =>
      readPinnedFile(filePath, {
        pinnedDev: ID_B,
        pinnedIno: ID_A,
        fsOps: fileFsOps,
      }),
    ).toThrow(SourceLostError);

    // JsonlFileTailer preserves exact bigint openedDev/openedIno and detects adjacent 64-bit live swap.
    const tailer = new JsonlFileTailer(filePath, {
      startFrom: "end",
      pollIntervalMs: POLL_MS,
      pinnedDev: ID_A,
      pinnedIno: ID_A,
      fsOps: fileFsOps,
    });
    expect(tailer.openedDev).toBe(ID_A);
    expect(tailer.openedIno).toBe(ID_A);
    const tailErrors: Error[] = [];
    const stopTailer = tailer.start(
      () => {},
      (err) => tailErrors.push(err),
    );
    try {
      // Simulate pathname swapped to adjacent 64-bit inode ID_B while fd still holds ID_A.
      const swappedFsOps = {
        ...fileFsOps,
        lstatSync: (p: string, _opts: { bigint: true }) =>
          wrapBigIntStat(lstatSync(p, { bigint: true }), {
            dev: ID_A,
            ino: ID_B,
          }),
      };
      // Also verify fresh open against ID_B rejects immediately when pinned to ID_A.
      expect(() =>
        new JsonlFileTailer(filePath, {
          startFrom: "end",
          pinnedDev: ID_A,
          pinnedIno: ID_A,
          fsOps: swappedFsOps,
        }),
      ).toThrow(SourceLostError);

      currentFileIno = ID_B;
      await until(() => tailErrors.length > 0, 1000);
      expect(tailErrors[0]).toBeInstanceOf(SourceLostError);
    } finally {
      stopTailer();
    }

    // 3. Adjacent 64-bit brain-directory identities (ID_A vs ID_B) in discoverSessions & AntigravityTranscriptAdapter.
    const workspaceDir = join(fixture, "repo");
    const brainDir = join(fixture, "brain");
    const txPath = join(brainDir, "conv-64", ".system_generated", "logs", "transcript.jsonl");
    mkdirSync(join(workspaceDir, ".git"), { recursive: true });
    mkdirSync(dirname(txPath), { recursive: true });
    writeFileSync(
      txPath,
      JSON.stringify({
        type: "PLANNER_RESPONSE",
        step_index: 1,
        content: "Synthetic 64-bit brain check",
        tool_calls: [{ name: "read_file", args: { Path: join(workspaceDir, "index.ts") } }],
      }) + "\n",
      "utf8",
    );
    const canonicalBrain = realpathSync.native(brainDir);
    let currentBrainDev = ID_A;
    let currentBrainIno = ID_A;
    const brainFsOps = {
      lstatSync: (p: string, _opts: { bigint: true }) => {
        const real = lstatSync(p, { bigint: true });
        if (p === brainDir || p === canonicalBrain) {
          return wrapBigIntStat(real, { dev: currentBrainDev, ino: currentBrainIno });
        }
        return wrapBigIntStat(real, { dev: ID_A, ino: ID_B });
      },
      fstatSync: (fd: number, _opts: { bigint: true }) =>
        wrapBigIntStat(fstatSync(fd, { bigint: true }), { dev: ID_A, ino: ID_B }),
    };

    // Unsafe numeric brainDir pin fails closed in discoverSessions.
    await expect(
      discoverSessions({
        workspaceDir,
        antigravityBrainDir: brainDir,
        antigravityBrainDirPin: { path: canonicalBrain, dev: Number(ID_A), ino: Number(ID_A) },
        includeDefaultAgentDirs: false,
        fsOps: brainFsOps,
      }),
    ).rejects.toThrow(SourceLostError);

    // Matching 64-bit bigint brainDir pin succeeds and exposes lossless bigint identities.
    const discovered = await discoverSessions({
      workspaceDir,
      antigravityBrainDir: brainDir,
      antigravityBrainDirPin: { path: canonicalBrain, dev: ID_A, ino: ID_A },
      includeDefaultAgentDirs: false,
      fsOps: brainFsOps,
    });
    expect(discovered).toHaveLength(1);
    expect(discovered[0]?.authorizedRootDev).toBe(ID_A.toString());
    expect(discovered[0]?.authorizedRootIno).toBe(ID_A.toString());
    expect(discovered[0]?.dev).toBe(ID_A.toString());
    expect(discovered[0]?.ino).toBe(ID_B.toString());
    expect(() => JSON.stringify(discovered[0])).not.toThrow();

    // Adjacent 64-bit brainDir inode change (ID_A -> ID_B) fails closed in discoverSessions!
    currentBrainIno = ID_B;
    await expect(
      discoverSessions({
        workspaceDir,
        antigravityBrainDir: brainDir,
        antigravityBrainDirPin: { path: canonicalBrain, dev: ID_A, ino: ID_A },
        includeDefaultAgentDirs: false,
        fsOps: brainFsOps,
      }),
    ).rejects.toThrow(SourceLostError);

    // Adjacent 64-bit brainDir inode mismatch also fails closed in AntigravityTranscriptAdapter.readHistory().
    const agyAdapter = new AntigravityTranscriptAdapter({
      brainDir,
      pinnedBrainDir: canonicalBrain,
      pinnedBrainDirDev: ID_A,
      pinnedBrainDirIno: ID_A,
      fsOps: brainFsOps,
    });
    await expect(
      agyAdapter.readHistory({
        kind: "custom",
        sessionId: "conv-64",
        sourceLocation: txPath,
        pinnedDev: ID_A,
        pinnedIno: ID_B,
      }),
    ).rejects.toThrow(SourceLostError);

    // 4. DirectoryConsentStore treats legacy unsafe numeric dev/ino as unauthorized (never bricking
    //    the store or matching consent checks) while allowing revocation/re-grant and accepting lossless decimal strings.
    const consentRoot = mkdtempSync(join(tmpdir(), "pf-agy-consent-64-"));
    fixtureDirs.push(consentRoot);
    const configDir = join(consentRoot, "consent-cfg");
    mkdirSync(configDir, { mode: 0o700 });
    const consentFile = join(configDir, "consents.json");
    writeFileSync(
      consentFile,
      JSON.stringify([
        {
          id: "unsafe-grant",
          agent: "antigravity",
          realpath: canonicalBrain,
          dev: Number(ID_B),
          ino: Number(ID_B),
          grantedAt: Date.now(),
        },
      ]),
      { mode: 0o600 },
    );
    chmodSync(configDir, 0o700);
    chmodSync(consentFile, 0o600);
    const consentStore = new DirectoryConsentStore({ configDir });
    expect(consentStore.list()).toEqual([]);
    expect(consentStore.hasValidConsent("antigravity", canonicalBrain)).toBe(false);
    expect(consentStore.revoke("unsafe-grant")?.id).toBe("unsafe-grant");

    writeFileSync(
      consentFile,
      JSON.stringify([
        {
          id: "bigint-str-grant",
          agent: "antigravity",
          realpath: canonicalBrain,
          dev: ID_A.toString(),
          ino: ID_B.toString(),
          grantedAt: Date.now(),
        },
      ]),
      { mode: 0o600 },
    );
    chmodSync(consentFile, 0o600);
    expect(consentStore.list()).toHaveLength(1);
    expect(consentStore.list()[0]?.ino).toBe(ID_B.toString());
  });

  test("Astra: discoverSessions enforces Antigravity adapter file pins against replacement during outer discovery and after discovery returns", async () => {
    const fixture = createFixture();
    const workspaceDir = join(fixture, "repo");
    const brainDir = join(fixture, "brain");
    const txPath = join(brainDir, "conv-race", ".system_generated", "logs", "transcript.jsonl");
    mkdirSync(join(workspaceDir, ".git"), { recursive: true });
    mkdirSync(dirname(txPath), { recursive: true });
    const originalRecord = JSON.stringify({
      type: "PLANNER_RESPONSE",
      step_index: 1,
      content: "Original verified transcript",
      tool_calls: [{ name: "read_file", args: { Path: join(workspaceDir, "app.ts") } }],
    });
    const replacementRecord = JSON.stringify({
      type: "PLANNER_RESPONSE",
      step_index: 1,
      content: "Swapped impostor transcript",
      tool_calls: [{ name: "read_file", args: { Path: join(workspaceDir, "app.ts") } }],
    });
    writeFileSync(txPath, `${originalRecord}\n`, "utf8");

    // 1. Replacement DURING outer discovery (after adapter.discoverSessions() pins the file,
    //    before discoverAntigravity() calls withVerifiedSource() to read metadata):
    //    MUST reject the swapped transcript so it does NOT become the selected session.
    let hookInvoked = false;
    const swappedDuringDiscovery = await discoverSessions({
      workspaceDir,
      antigravityBrainDir: brainDir,
      includeDefaultAgentDirs: false,
      beforeAntigravityMetadataRead: (descriptors) => {
        hookInvoked = true;
        expect(descriptors).toHaveLength(1);
        const staging = join(dirname(txPath), "replacement.tmp");
        writeFileSync(staging, `${replacementRecord}\n`, "utf8");
        renameSync(staging, txPath);
      },
    });
    expect(hookInvoked).toBe(true);
    expect(swappedDuringDiscovery).toEqual([]);

    // 2. Adjacent 64-bit fstat mismatch right at open/fstat inside withVerifiedSource():
    //    MUST fail BEFORE reading any metadata bytes.
    const ID_ORIG = 9007199254740992n;
    const ID_SWAP = 9007199254740993n;
    let metadataReadCalls = 0;
    const canonicalTxPath = realpathSync.native(txPath);
    const wrapStat = (s: BigIntStats, ino: bigint): BigIntStats =>
      new Proxy(s, {
        get(target, prop, receiver) {
          if (prop === "ino") return ino;
          const val = Reflect.get(target, prop, receiver);
          return typeof val === "function" ? val.bind(target) : val;
        },
      });
    const fstatRaceResult = await discoverSessions({
      workspaceDir,
      antigravityBrainDir: brainDir,
      includeDefaultAgentDirs: false,
      fsOps: {
        lstatSync: (p, _opts) => {
          const st = lstatSync(p, { bigint: true });
          return p === txPath || p === canonicalTxPath ? wrapStat(st, ID_ORIG) : st;
        },
        fstatSync: (fd, _opts) => wrapStat(fstatSync(fd, { bigint: true }), ID_SWAP),
        readSync: (...args) => {
          metadataReadCalls += 1;
          return readSync(...args);
        },
      },
    });
    expect(fstatRaceResult).toEqual([]);
    expect(metadataReadCalls).toBe(0);

    // 3. Replacement AFTER discovery returns: pinned dev/ino returned by discoverSessions()
    //    still rejects replacement in subsequent readHistory() and watch().
    const discovered = await discoverSessions({
      workspaceDir,
      antigravityBrainDir: brainDir,
      includeDefaultAgentDirs: false,
    });
    expect(discovered).toHaveLength(1);
    const selected = discovered[0]!;
    expect(selected.dev).toBeDefined();
    expect(selected.ino).toBeDefined();

    const postStaging = join(dirname(txPath), "post-replacement.tmp");
    writeFileSync(postStaging, `${replacementRecord}\n`, "utf8");
    renameSync(postStaging, txPath);

    const adapter = new AntigravityTranscriptAdapter({
      brainDir,
      pinnedBrainDir: selected.authorizedRoot,
      pinnedBrainDirDev: selected.authorizedRootDev,
      pinnedBrainDirIno: selected.authorizedRootIno,
    });
    const pinnedDescriptor = {
      ...AntigravityTranscriptAdapter.descriptorForFile(selected.sourceLocation),
      pinnedDev: selected.dev,
      pinnedIno: selected.ino,
    };
    await expect(adapter.readHistory(pinnedDescriptor)).rejects.toThrow(SourceLostError);
    await expect(adapter.watch(pinnedDescriptor, () => {})).rejects.toThrow(SourceLostError);
  });

  test("Astra: fresh from-now watch does not synchronously read existing transcript prefix across Generic, Claude, Codex, and Antigravity adapters", async () => {
    const fixture = createFixture();
    const pad = "x".repeat(1024);

    const cases: Array<{
      name: string;
      makeHistoryLine: (idx: number) => string;
      betweenLine: string;
      expectedBetweenText: string;
      liveLine: string;
      expectedLiveText: string;
      createAdapter: (filePath: string, fsOps: PinnedFsOps) => {
        readHistory: (session: ReturnType<typeof GenericJsonlAdapter.descriptorForFile>) => Promise<RawAgentEvent[]>;
        watch: (
          session: ReturnType<typeof GenericJsonlAdapter.descriptorForFile>,
          onEvent: (event: RawAgentEvent) => void,
          onError?: (error: Error) => void,
        ) => Promise<() => Promise<void> | void>;
      };
      createDescriptor: (filePath: string) => ReturnType<typeof GenericJsonlAdapter.descriptorForFile>;
    }> = [
      {
        name: "generic",
        makeHistoryLine: (idx) =>
          JSON.stringify({ id: `g-${idx}`, ts: 1000 + idx, kind: "message", role: "assistant", text: `old-${idx}-${pad}` }),
        betweenLine: JSON.stringify({ id: "g-between", ts: 8500, kind: "message", role: "assistant", text: "between-open-drain-generic" }),
        expectedBetweenText: "between-open-drain-generic",
        liveLine: JSON.stringify({ id: "g-live", ts: 9000, kind: "message", role: "assistant", text: "fresh-live-generic" }),
        expectedLiveText: "fresh-live-generic",
        createAdapter: (filePath, fsOps) =>
          new GenericJsonlAdapter({ filePath, pollIntervalMs: POLL_MS, fsOps }),
        createDescriptor: (filePath) => GenericJsonlAdapter.descriptorForFile(filePath),
      },
      {
        name: "claude",
        makeHistoryLine: (idx) =>
          JSON.stringify({
            type: "assistant",
            uuid: `c-${idx}`,
            timestamp: "2026-12-07T14:00:00.000Z",
            message: { role: "assistant", content: [{ type: "text", text: `old-${idx}-${pad}` }] },
          }),
        betweenLine: JSON.stringify({
          type: "assistant",
          uuid: "c-between",
          timestamp: "2026-12-07T14:00:30.000Z",
          message: { role: "assistant", content: [{ type: "text", text: "between-open-drain-claude" }] },
        }),
        expectedBetweenText: "between-open-drain-claude",
        liveLine: JSON.stringify({
          type: "assistant",
          uuid: "c-live",
          timestamp: "2026-12-07T14:01:00.000Z",
          message: { role: "assistant", content: [{ type: "text", text: "fresh-live-claude" }] },
        }),
        expectedLiveText: "fresh-live-claude",
        createAdapter: (_filePath, fsOps) =>
          new ClaudeCodeAdapter({ pollIntervalMs: POLL_MS, fsOps }),
        createDescriptor: (filePath) => ClaudeCodeAdapter.descriptorForFile(filePath),
      },
      {
        name: "codex",
        makeHistoryLine: (idx) =>
          JSON.stringify({
            timestamp: "2026-12-07T14:00:00.000Z",
            type: "response_item",
            payload: {
              type: "message",
              role: "assistant",
              content: [{ type: "output_text", text: `old-${idx}-${pad}` }],
            },
          }),
        betweenLine: JSON.stringify({
          timestamp: "2026-12-07T14:00:30.000Z",
          type: "response_item",
          payload: {
            type: "message",
            role: "assistant",
            content: [{ type: "output_text", text: "between-open-drain-codex" }],
          },
        }),
        expectedBetweenText: "between-open-drain-codex",
        liveLine: JSON.stringify({
          timestamp: "2026-12-07T14:01:00.000Z",
          type: "response_item",
          payload: {
            type: "message",
            role: "assistant",
            content: [{ type: "output_text", text: "fresh-live-codex" }],
          },
        }),
        expectedLiveText: "fresh-live-codex",
        createAdapter: (_filePath, fsOps) =>
          new CodexCliAdapter({ pollIntervalMs: POLL_MS, fsOps }),
        createDescriptor: (filePath) => CodexCliAdapter.descriptorForFile(filePath),
      },
      {
        name: "antigravity",
        makeHistoryLine: (idx) =>
          JSON.stringify({
            type: "PLANNER_RESPONSE",
            step_index: idx + 1,
            created_at: "2026-12-07T14:00:00.000Z",
            content: `old-${idx}-${pad}`,
          }),
        betweenLine: JSON.stringify({
          type: "PLANNER_RESPONSE",
          step_index: 9998,
          created_at: "2026-12-07T14:00:30.000Z",
          content: "between-open-drain-antigravity",
        }),
        expectedBetweenText: "between-open-drain-antigravity",
        liveLine: JSON.stringify({
          type: "PLANNER_RESPONSE",
          step_index: 9999,
          created_at: "2026-12-07T14:01:00.000Z",
          content: "fresh-live-antigravity",
        }),
        expectedLiveText: "fresh-live-antigravity",
        createAdapter: (_filePath, fsOps) =>
          new AntigravityTranscriptAdapter({ pollIntervalMs: POLL_MS, fsOps }),
        createDescriptor: (filePath) => AntigravityTranscriptAdapter.descriptorForFile(filePath),
      },
    ];

    for (const c of cases) {
      const filePath = join(fixture, `${c.name}-large.jsonl`);
      // ~256 KiB of existing transcript history
      const existingLines = Array.from({ length: 240 }, (_, i) => c.makeHistoryLine(i));
      const existingText = `${existingLines.join("\n")}\n`;
      expect(Buffer.byteLength(existingText, "utf8")).toBeGreaterThan(240 * 1024);
      writeFileSync(filePath, existingText, "utf8");

      let readCalls = 0;
      let totalBytesRead = 0;
      const countingFsOps: PinnedFsOps = {
        readSync: ((fd, buffer, offset, length, position) => {
          readCalls += 1;
          const n = readSync(fd, buffer, offset, length, position);
          if (n > 0) totalBytesRead += n;
          return n;
        }) as typeof readSync,
      };

      const adapter = c.createAdapter(filePath, countingFsOps);
      const desc = c.createDescriptor(filePath);
      const delivered: RawAgentEvent[] = [];
      const errors: Error[] = [];
      const stop = await adapter.watch(
        desc,
        (ev) => delivered.push(ev),
        (err) => errors.push(err),
      );
      try {
        // Fresh from-now watch MUST NOT synchronously read the 256 KiB existing prefix!
        expect(readCalls).toBe(0);
        expect(totalBytesRead).toBe(0);

        // Appending a live line reads ONLY the newly appended bytes, never the existing prefix.
        appendFileSync(filePath, `${c.liveLine}\n`, "utf8");
        await until(() => delivered.length >= 1, 1500);
        expect(errors).toEqual([]);
        expect(delivered[0]).toMatchObject({ kind: "message", text: c.expectedLiveText });
        expect(totalBytesRead).toBeLessThan(4096);
      } finally {
        await stop();
      }

      // Astra Finding 4: Append between opening at EOF and the initial synchronous drain on a
      // successful fresh watch MUST read ONLY the newly appended bytes (zero full-file reread!).
      const betweenFile = join(fixture, `${c.name}-between-open-drain.jsonl`);
      writeFileSync(betweenFile, existingText, "utf8");
      let betweenReadCalls = 0;
      let betweenBytesRead = 0;
      let injectedBetween = false;
      const betweenFsOps: PinnedFsOps = {
        fstatSync: (fd, options) => {
          const st = fstatSync(fd, options);
          if (!injectedBetween) {
            injectedBetween = true;
            // Append immediately after openPinnedFd() records EOF, before tailer.start()'s drain().
            appendFileSync(betweenFile, `${c.betweenLine}\n`, "utf8");
          }
          return st;
        },
        readSync: ((fd, buffer, offset, length, position) => {
          betweenReadCalls += 1;
          const n = readSync(fd, buffer, offset, length, position);
          if (n > 0) betweenBytesRead += n;
          return n;
        }) as typeof readSync,
      };
      const betweenAdapter = c.createAdapter(betweenFile, betweenFsOps);
      const betweenDesc = c.createDescriptor(betweenFile);
      const betweenDelivered: RawAgentEvent[] = [];
      const betweenErrors: Error[] = [];
      const betweenStop = await betweenAdapter.watch(
        betweenDesc,
        (ev) => betweenDelivered.push(ev),
        (err) => betweenErrors.push(err),
      );
      try {
        expect(injectedBetween).toBe(true);
        expect(betweenErrors).toEqual([]);
        expect(betweenDelivered).toHaveLength(1);
        expect(betweenDelivered[0]).toMatchObject({ kind: "message", text: c.expectedBetweenText });
        // Must have read ONLY the single appended line (never the 256 KiB prefix!).
        expect(betweenReadCalls).toBe(1);
        expect(betweenBytesRead).toBe(Buffer.byteLength(`${c.betweenLine}\n`, "utf8"));
        expect(betweenBytesRead).toBeLessThan(4096);

        appendFileSync(betweenFile, `${c.liveLine}\n`, "utf8");
        await until(() => betweenDelivered.length >= 2, 1500);
        expect(betweenDelivered[1]).toMatchObject({ kind: "message", text: c.expectedLiveText });
        expect(betweenBytesRead).toBeLessThan(4096);
      } finally {
        await betweenStop();
      }

      // Failure path: if startup delivery throws on the between-open-and-drain event, the adapter
      // captures the retry fingerprint BEFORE closing the descriptor so retry resumes safely and
      // rejects in-place tampering before retry.
      const failRetryFile = join(fixture, `${c.name}-between-fail-retry.jsonl`);
      writeFileSync(failRetryFile, existingText, "utf8");
      let injectedFailBetween = false;
      const failRetryFsOps: PinnedFsOps = {
        fstatSync: (fd, options) => {
          const st = fstatSync(fd, options);
          if (!injectedFailBetween) {
            injectedFailBetween = true;
            appendFileSync(failRetryFile, `${c.betweenLine}\n`, "utf8");
          }
          return st;
        },
      };
      const failRetryAdapter = c.createAdapter(failRetryFile, failRetryFsOps);
      const failRetryDesc = c.createDescriptor(failRetryFile);
      await expect(
        failRetryAdapter.watch(failRetryDesc, () => {
          throw new Error("synthetic startup delivery failure");
        }),
      ).rejects.toThrow(/synthetic startup delivery failure/);
      const retriedEvents: RawAgentEvent[] = [];
      const retriedStop = await failRetryAdapter.watch(failRetryDesc, (ev) => retriedEvents.push(ev));
      try {
        expect(retriedEvents).toHaveLength(1);
        expect(retriedEvents[0]).toMatchObject({ kind: "message", text: c.expectedBetweenText });
      } finally {
        await retriedStop();
      }

      // Tamper check on failed fresh watch retry checkpoint:
      const failTamperFile = join(fixture, `${c.name}-between-fail-tamper.jsonl`);
      writeFileSync(failTamperFile, existingText, "utf8");
      let injectedTamperBetween = false;
      const failTamperAdapter = c.createAdapter(failTamperFile, {
        fstatSync: (fd, options) => {
          const st = fstatSync(fd, options);
          if (!injectedTamperBetween) {
            injectedTamperBetween = true;
            appendFileSync(failTamperFile, `${c.betweenLine}\n`, "utf8");
          }
          return st;
        },
      });
      const failTamperDesc = c.createDescriptor(failTamperFile);
      await expect(
        failTamperAdapter.watch(failTamperDesc, () => {
          throw new Error("synthetic tamper retry failure");
        }),
      ).rejects.toThrow(/synthetic tamper retry failure/);
      const tamperFd = openSync(failTamperFile, "r+");
      try {
        writeSync(tamperFd, Buffer.from(" "), 0, 1, 0);
      } finally {
        closeSync(tamperFd);
      }
      await expect(failTamperAdapter.watch(failTamperDesc, () => {})).rejects.toThrow(SourceLostError);

      // Positive control: history handoff still verifies full-prefix integrity on watch().
      const handoffAdapter = c.createAdapter(filePath, { readSync });
      const handoffDesc = c.createDescriptor(filePath);
      const hist = await handoffAdapter.readHistory(handoffDesc);
      expect(hist.length).toBe(241);
      // Tamper byte 0 in-place (same inode, same size) before watch() -> MUST fail closed!
      const fd = openSync(filePath, "r+");
      try {
        writeSync(fd, Buffer.from(" "), 0, 1, 0);
      } finally {
        closeSync(fd);
      }
      await expect(handoffAdapter.watch(handoffDesc, () => {})).rejects.toThrow(SourceLostError);
    }
  });

  test("Astra Findings 1 & 2: evicted pre-share replay with higher position + later updatedAt is suppressed, capacity exhaustion stops explicitly, and genuinely new undated/watermark-timestamp IDs are never dropped", async () => {
    const overCapCount = MAX_REPLAY_WINDOW_REVISIONS + 1;
    const baseMs = Date.parse("2026-12-07T14:00:00.000Z");
    const tsAt = (offsetSec: number) => new Date(baseMs + offsetSec * 1000).toISOString();
    const postShareTs = tsAt(overCapCount + 60);
    const postShareTs2 = tsAt(overCapCount + 120);
    const preShareLong800 = `SYNTHETIC-PRE-SHARE-TRUNCATED-SECRET-${"p".repeat(763)}`;
    expect(preShareLong800.length).toBe(800);

    const datedPreShareItems: T3ThreadItem[] = Array.from({ length: overCapCount }, (_, idx) =>
      threadItem(idx, {
        itemId: `pre-${idx}`,
        type: "assistant_message",
        status: "completed",
        text:
          idx === 0
            ? "SYNTHETIC-PRE-SHARE-SECRET-0"
            : idx === 1
              ? preShareLong800
              : `Synthetic pre-share #${idx}`,
        updatedAt: tsAt(idx),
      }),
    );

    // 1. Finding 1 (T3ThreadAdapter fresh watch): >10,000 pre-share items (evicting pre-0 and pre-1),
    //    then Poll 2 replays pre-0 with SAME ID, SAME text, HIGHER position, and LATER updatedAt
    //    (later than prunedMaxTimestamp AND >= sinceTs), and also replays pre-1 as a truncated
    //    snapshot with higher position + later updatedAt. BOTH MUST be suppressed! Meanwhile a
    //    genuine post-share edit with DIFFERENT text + later updatedAt and a fresh post-share
    //    message emit cleanly.
    const threadF1 = { threadId: "synthetic-f1-preshare-later-ts" };
    let pollF1 = 0;
    const adapterF1 = new T3ThreadAdapter({
      threadId: threadF1.threadId,
      pollIntervalMs: POLL_MS,
      sinceTs: Date.parse(tsAt(overCapCount + 30)),
      fetcher: async (req) => {
        if (req.itemId === "pre-1") {
          return {
            thread: threadF1,
            items: [
              threadItem(overCapCount + 2, {
                itemId: "pre-1",
                type: "assistant_message",
                status: "completed",
                text: preShareLong800.slice(400),
                textTruncated: false,
                nextTextOffset: null,
                updatedAt: postShareTs,
              }),
            ],
            hasMore: false,
            nextPosition: overCapCount + 2,
          };
        }
        pollF1 += 1;
        if (pollF1 === 1) {
          return {
            thread: threadF1,
            items: [
              ...datedPreShareItems,
              threadItem(overCapCount, {
                itemId: "pre-extra",
                type: "assistant_message",
                status: "completed",
                text: "Synthetic pre-share extra",
                updatedAt: tsAt(overCapCount),
              }),
            ],
            hasMore: false,
            nextPosition: overCapCount,
          };
        }
        if (pollF1 === 2) {
          return {
            thread: threadF1,
            items: [
              // Evicted pre-0 replayed with SAME text, HIGHER position, and LATER updatedAt (>= sinceTs)!
              threadItem(overCapCount + 1, {
                itemId: "pre-0",
                type: "assistant_message",
                status: "completed",
                text: "SYNTHETIC-PRE-SHARE-SECRET-0",
                updatedAt: postShareTs,
              }),
              // Evicted pre-1 replayed truncated with HIGHER position and LATER updatedAt; hydrates to exact pre-share text!
              threadItem(overCapCount + 2, {
                itemId: "pre-1",
                type: "assistant_message",
                status: "completed",
                text: preShareLong800.slice(0, 400),
                textTruncated: true,
                nextTextOffset: 400,
                updatedAt: postShareTs,
              }),
            ],
            hasMore: false,
            nextPosition: overCapCount + 2,
          };
        }
        if (pollF1 === 3) {
          return {
            thread: threadF1,
            items: [
              // Distinct never-seen undated ID after eviction -> MUST emit (Finding 2)!
              threadItem(overCapCount + 3, {
                itemId: "fresh-undated-watch",
                type: "assistant_message",
                status: "completed",
                text: "Fresh undated live message",
                createdAt: undefined,
                updatedAt: undefined,
              }),
              // Distinct never-seen dated ID sharing exact eviction watermark tsAt(0) -> MUST emit (Finding 2)!
              threadItem(overCapCount + 4, {
                itemId: "fresh-watermark-ts-watch",
                type: "assistant_message",
                status: "completed",
                text: "Distinct ID at watermark timestamp",
                updatedAt: tsAt(0),
              }),
              // Genuine post-share edit of evicted pre-0 with DIFFERENT text + later updatedAt -> emits cleanly.
              threadItem(overCapCount + 5, {
                itemId: "pre-0",
                type: "assistant_message",
                status: "completed",
                text: "Genuine post-share edited text",
                updatedAt: postShareTs2,
              }),
            ],
            hasMore: false,
            nextPosition: overCapCount + 5,
          };
        }
        return { thread: threadF1, items: [], hasMore: false, nextPosition: null };
      },
    });
    const [sessionF1] = await adapterF1.discoverSessions();
    const liveF1: RawAgentEvent[] = [];
    const errorsF1: Error[] = [];
    const stopF1 = await adapterF1.watch(
      sessionF1!,
      (ev) => liveF1.push(ev),
      (err) => errorsF1.push(err),
    );
    try {
      await until(() => pollF1 >= 4 && liveF1.length >= 3, 3000);
      await new Promise((resolve) => setTimeout(resolve, 30));
      expect(errorsF1).toEqual([]);
      expect(liveF1).toMatchObject([
        { id: "fresh-undated-watch", text: "Fresh undated live message" },
        { id: "fresh-watermark-ts-watch", text: "Distinct ID at watermark timestamp" },
        { id: "pre-0", text: "Genuine post-share edited text" },
      ]);
      expect(liveF1.some((ev) => "text" in ev && ev.text.includes("SYNTHETIC-PRE-SHARE"))).toBe(false);
    } finally {
      stopF1();
    }

    // 2. Finding 2 (T3IngestState & reduceT3ThreadPage): eviction MUST NEVER drop genuinely new
    //    undated IDs or distinct IDs sharing the eviction watermark timestamp, while still
    //    suppressing replays of evicted IDs (even with later updatedAt and higher position!).
    const ingest = new T3IngestState();
    const ingDatedThread = { threadId: "synthetic-f2-ingest-dated" };
    const ingD1 = ingest.ingestPage(
      {
        thread: ingDatedThread,
        items: datedPreShareItems,
        hasMore: false,
        nextPosition: overCapCount - 1,
      },
      { threadId: ingDatedThread.threadId },
    );
    expect(ingD1.updates).toHaveLength(overCapCount);

    const ingD2 = ingest.ingestPage(
      {
        thread: ingDatedThread,
        items: [
          // Replay of evicted pre-0 with SAME text, higher pos, LATER updatedAt -> suppressed!
          threadItem(overCapCount, {
            itemId: "pre-0",
            type: "assistant_message",
            status: "completed",
            text: "SYNTHETIC-PRE-SHARE-SECRET-0",
            updatedAt: postShareTs,
          }),
          // Fresh never-seen undated ID at higher position -> MUST be emitted!
          threadItem(overCapCount + 1, {
            itemId: "brand-new-undated-after-dated",
            type: "assistant_message",
            status: "completed",
            text: "Brand new undated item",
            createdAt: undefined,
            updatedAt: undefined,
          }),
          // Distinct never-seen dated ID with exact eviction watermark timestamp tsAt(0) -> MUST be emitted!
          threadItem(overCapCount + 2, {
            itemId: "brand-new-same-watermark-ts",
            type: "assistant_message",
            status: "completed",
            text: "Distinct ID sharing eviction watermark timestamp",
            updatedAt: tsAt(0),
          }),
        ],
        hasMore: false,
        nextPosition: overCapCount + 2,
      },
      { threadId: ingDatedThread.threadId },
    );
    expect(ingD2.skipped).toBe(1);
    expect(ingD2.updates).toMatchObject([
      { id: "brand-new-undated-after-dated", text: "Brand new undated item" },
      { id: "brand-new-same-watermark-ts", text: "Distinct ID sharing eviction watermark timestamp" },
    ]);

    // Also test T3IngestState after UNDATED eviction: evicted undated-0 is suppressed, fresh undated ID emits!
    const undatedItems: T3ThreadItem[] = Array.from({ length: overCapCount }, (_, idx) =>
      threadItem(idx, {
        itemId: `und-${idx}`,
        type: "assistant_message",
        status: "completed",
        text: idx === 0 ? "SYNTHETIC-UNDATED-EVICTED-0" : `Undated #${idx}`,
        createdAt: undefined,
        updatedAt: undefined,
      }),
    );
    const ingUndThread = { threadId: "synthetic-f2-ingest-undated" };
    expect(
      ingest.ingestPage(
        {
          thread: ingUndThread,
          items: undatedItems,
          hasMore: false,
          nextPosition: overCapCount - 1,
        },
        { threadId: ingUndThread.threadId },
      ).updates,
    ).toHaveLength(overCapCount);

    const ingU2 = ingest.ingestPage(
      {
        thread: ingUndThread,
        items: [
          threadItem(overCapCount, {
            itemId: "und-0",
            type: "assistant_message",
            status: "completed",
            text: "SYNTHETIC-UNDATED-EVICTED-0",
            createdAt: undefined,
            updatedAt: undefined,
          }),
          threadItem(overCapCount + 1, {
            itemId: "brand-new-undated-after-undated",
            type: "assistant_message",
            status: "completed",
            text: "Fresh undated after undated eviction",
            createdAt: undefined,
            updatedAt: undefined,
          }),
        ],
        hasMore: false,
        nextPosition: overCapCount + 1,
      },
      { threadId: ingUndThread.threadId },
    );
    expect(ingU2.skipped).toBe(1);
    expect(ingU2.updates).toMatchObject([
      { id: "brand-new-undated-after-undated", text: "Fresh undated after undated eviction" },
    ]);

    // Same verification for reduceT3ThreadPage:
    const red1 = reduceT3ThreadPage(
      { items: datedPreShareItems, hasMore: false, nextPosition: overCapCount - 1 },
      undefined,
      { threadId: "synthetic-f2-reduce" },
    );
    const red2 = reduceT3ThreadPage(
      {
        items: [
          threadItem(overCapCount, {
            itemId: "pre-0",
            type: "assistant_message",
            status: "completed",
            text: "SYNTHETIC-PRE-SHARE-SECRET-0",
            updatedAt: postShareTs,
          }),
          threadItem(overCapCount + 1, {
            itemId: "reduce-fresh-undated",
            type: "assistant_message",
            status: "completed",
            text: "Fresh reducer undated",
            createdAt: undefined,
            updatedAt: undefined,
          }),
          threadItem(overCapCount + 2, {
            itemId: "reduce-same-watermark-ts",
            type: "assistant_message",
            status: "completed",
            text: "Fresh reducer watermark ts",
            updatedAt: tsAt(0),
          }),
        ],
        hasMore: false,
        nextPosition: overCapCount + 2,
      },
      red1.nextCursor,
      { threadId: "synthetic-f2-reduce" },
    );
    expect(red2.skipped).toBe(1);
    expect(red2.updates).toMatchObject([
      { event: { id: "reduce-fresh-undated", text: "Fresh reducer undated" } },
      { event: { id: "reduce-same-watermark-ts", text: "Fresh reducer watermark ts" } },
    ]);

    // 3. Finding 1 (capacity exhaustion stop): exceeding MAX_EVICTED_SETTLED_REVISIONS stops
    //    explicitly before discarding replay suppression state (both on initial poll and on live poll).
    const maxTrackedTotal = MAX_REPLAY_WINDOW_REVISIONS + MAX_EVICTED_SETTLED_REVISIONS;
    const atCapItems: T3ThreadItem[] = Array.from({ length: maxTrackedTotal }, (_, idx) =>
      threadItem(idx, {
        itemId: `cap-${idx}`,
        type: "assistant_message",
        status: "completed",
        text: `Cap item ${idx}`,
        updatedAt: tsAt(idx),
      }),
    );

    // 3a. Initial poll exceeding capacity rejects watch() cleanly with T3ReplayCapacityError and 0 events.
    const capInitThread = { threadId: "synthetic-f1-evicted-cap-init" };
    const capInitAdapter = new T3ThreadAdapter({
      threadId: capInitThread.threadId,
      pollIntervalMs: POLL_MS,
      fetcher: async () => ({
        thread: capInitThread,
        items: [
          ...atCapItems,
          threadItem(maxTrackedTotal, {
            itemId: "cap-overflow",
            type: "assistant_message",
            status: "completed",
            text: "Overflow pre-share item",
            updatedAt: tsAt(maxTrackedTotal),
          }),
        ],
        hasMore: false,
        nextPosition: maxTrackedTotal,
      }),
    });
    const [capInitSession] = await capInitAdapter.discoverSessions();
    const capInitLive: RawAgentEvent[] = [];
    await expect(
      capInitAdapter.watch(capInitSession!, (ev) => capInitLive.push(ev)),
    ).rejects.toThrow(T3ReplayCapacityError);
    expect(capInitLive).toEqual([]);

    // 3b. Live poll exceeding capacity reports T3ReplayCapacityError via onError AND stops polling
    //     explicitly before discarding any evicted pre-share replay suppression entry!
    const capLiveThread = { threadId: "synthetic-f1-evicted-cap-live" };
    let capLivePolls = 0;
    const capLiveAdapter = new T3ThreadAdapter({
      threadId: capLiveThread.threadId,
      pollIntervalMs: POLL_MS,
      fetcher: async () => {
        capLivePolls += 1;
        if (capLivePolls === 1) {
          return {
            thread: capLiveThread,
            items: atCapItems,
            hasMore: false,
            nextPosition: maxTrackedTotal - 1,
          };
        }
        return {
          thread: capLiveThread,
          items: [
            threadItem(maxTrackedTotal, {
              itemId: "cap-live-overflow",
              type: "assistant_message",
              status: "completed",
              text: "Live message pushing evicted set past capacity",
              updatedAt: tsAt(maxTrackedTotal + 10),
            }),
          ],
          hasMore: false,
          nextPosition: maxTrackedTotal,
        };
      },
    });
    const [capLiveSession] = await capLiveAdapter.discoverSessions();
    const capLiveEvents: RawAgentEvent[] = [];
    const capLiveErrors: Error[] = [];
    const capLiveStop = await capLiveAdapter.watch(
      capLiveSession!,
      (ev) => capLiveEvents.push(ev),
      (err) => capLiveErrors.push(err),
    );
    try {
      await until(() => capLiveErrors.length >= 1, 3000);
      const pollsAtStop = capLivePolls;
      // Wait multiple poll intervals to prove polling actually stopped explicitly.
      await new Promise((resolve) => setTimeout(resolve, POLL_MS * 6));
      expect(capLivePolls).toBe(pollsAtStop);
      expect(capLiveErrors).toHaveLength(1);
      expect(capLiveErrors[0]).toBeInstanceOf(T3ReplayCapacityError);
      expect(capLiveErrors[0]?.message).toMatch(/evicted replay tracking exceeded maximum tracked identities/i);
      expect(capLiveEvents).toEqual([]);
    } finally {
      capLiveStop();
    }

    // 3c. T3IngestState rejects evicted capacity exhaustion atomically without losing existing state.
    const capIngest = new T3IngestState();
    const capIngestThread = { threadId: "synthetic-f1-evicted-cap-ingest" };
    expect(
      capIngest.ingestPage(
        {
          thread: capIngestThread,
          items: atCapItems,
          hasMore: false,
          nextPosition: maxTrackedTotal - 1,
        },
        { threadId: capIngestThread.threadId },
      ).updates,
    ).toHaveLength(maxTrackedTotal);
    expect(() =>
      capIngest.ingestPage(
        {
          thread: capIngestThread,
          items: [
            threadItem(maxTrackedTotal, {
              itemId: "cap-ingest-overflow",
              type: "assistant_message",
              status: "completed",
              text: "Overflow ingest item",
              updatedAt: tsAt(maxTrackedTotal + 1),
            }),
          ],
          hasMore: false,
          nextPosition: maxTrackedTotal,
        },
        { threadId: capIngestThread.threadId },
      ),
    ).toThrow(T3ReplayCapacityError);
    // Existing evicted suppression remains intact after atomic rejection:
    const replayAfterReject = capIngest.ingestPage(
      {
        thread: capIngestThread,
        items: [
          threadItem(maxTrackedTotal + 5, {
            itemId: "cap-0",
            type: "assistant_message",
            status: "completed",
            text: "Cap item 0",
            updatedAt: tsAt(maxTrackedTotal + 100),
          }),
        ],
        hasMore: false,
        nextPosition: maxTrackedTotal + 5,
      },
      { threadId: capIngestThread.threadId },
    );
    expect(replayAfterReject.updates).toEqual([]);
    expect(replayAfterReject.skipped).toBe(1);
  });

  test("Astra Re-Review Finding 1 (P1): live edit on evicted or active pre-share ID preserves suppression of original pre-share digest and counts toward capacity", async () => {
    const overCapCount = MAX_REPLAY_WINDOW_REVISIONS + 1;
    const baseMs = Date.parse("2026-12-07T15:00:00.000Z");
    const tsAt = (offsetSec: number) => new Date(baseMs + offsetSec * 1000).toISOString();
    const originalPreShareText = "SYNTHETIC-PRE-SHARE-ORIGINAL-SECRET-BODY";
    const genuineLiveEditText = "Synthetic genuine live edit body";

    // 1a. 10,001 pre-share items -> pre-0 evicted -> genuine live edit for pre-0 -> replay of
    //     original pre-share text (inline and truncated) at higher position + still-later updatedAt
    //     must be suppressed.
    const preShareItems: T3ThreadItem[] = Array.from({ length: overCapCount }, (_, idx) =>
      threadItem(idx, {
        itemId: `pre-${idx}`,
        type: "assistant_message",
        status: "completed",
        text: idx === 0 ? originalPreShareText : `Synthetic pre-share item #${idx}`,
        updatedAt: tsAt(idx),
      }),
    );

    const thread = { threadId: "synthetic-rereview-f1-live-edit-replay" };
    let poll = 0;
    const adapter = new T3ThreadAdapter({
      threadId: thread.threadId,
      pollIntervalMs: POLL_MS,
      fetcher: async (req) => {
        if (req.itemId === "pre-0") {
          return {
            thread,
            items: [
              threadItem(overCapCount + 2, {
                itemId: "pre-0",
                type: "assistant_message",
                status: "completed",
                text: originalPreShareText.slice(20),
                textTruncated: false,
                nextTextOffset: null,
                updatedAt: tsAt(overCapCount + 300),
              }),
            ],
            hasMore: false,
            nextPosition: overCapCount + 2,
          };
        }
        poll += 1;
        if (poll === 1) {
          return {
            thread,
            items: preShareItems,
            hasMore: false,
            nextPosition: overCapCount - 1,
          };
        }
        if (poll === 2) {
          // Genuine live edit for evicted pre-0
          return {
            thread,
            items: [
              threadItem(overCapCount, {
                itemId: "pre-0",
                type: "assistant_message",
                status: "completed",
                text: genuineLiveEditText,
                updatedAt: tsAt(overCapCount + 100),
              }),
            ],
            hasMore: false,
            nextPosition: overCapCount,
          };
        }
        if (poll === 3) {
          // Replay of original pre-share text inline at higher position + still-later updatedAt
          return {
            thread,
            items: [
              threadItem(overCapCount + 1, {
                itemId: "pre-0",
                type: "assistant_message",
                status: "completed",
                text: originalPreShareText,
                updatedAt: tsAt(overCapCount + 200),
              }),
            ],
            hasMore: false,
            nextPosition: overCapCount + 1,
          };
        }
        if (poll === 4) {
          // Replay of original pre-share text truncated at even higher position + later updatedAt
          return {
            thread,
            items: [
              threadItem(overCapCount + 2, {
                itemId: "pre-0",
                type: "assistant_message",
                status: "completed",
                text: originalPreShareText.slice(0, 20),
                textTruncated: true,
                nextTextOffset: 20,
                updatedAt: tsAt(overCapCount + 300),
              }),
              threadItem(overCapCount + 3, {
                itemId: "live-after-replay",
                type: "assistant_message",
                status: "completed",
                text: "Subsequent genuine live message",
                updatedAt: tsAt(overCapCount + 301),
              }),
            ],
            hasMore: false,
            nextPosition: overCapCount + 3,
          };
        }
        return { thread, items: [], hasMore: false, nextPosition: null };
      },
    });
    const [session] = await adapter.discoverSessions();
    const live: RawAgentEvent[] = [];
    const errors: Error[] = [];
    const stop = await adapter.watch(
      session!,
      (ev) => live.push(ev),
      (err) => errors.push(err),
    );
    try {
      await until(() => poll >= 5 && live.length >= 2, 3000);
      await new Promise((resolve) => setTimeout(resolve, POLL_MS * 3));
      expect(errors).toEqual([]);
      expect(live).toHaveLength(2);
      expect(live).toMatchObject([
        { id: "pre-0", kind: "message", text: genuineLiveEditText },
        { id: "live-after-replay", kind: "message", text: "Subsequent genuine live message" },
      ]);
      expect(live.some((ev) => ev.kind === "message" && ev.text.includes("ORIGINAL-SECRET"))).toBe(false);
    } finally {
      stop();
    }

    // 1b. Active (non-evicted) pre-share item edited live -> replay of original pre-share text
    //     at higher position + later updatedAt must also be suppressed.
    const activeThread = { threadId: "synthetic-rereview-f1-active-edit-replay" };
    let activePoll = 0;
    const activeAdapter = new T3ThreadAdapter({
      threadId: activeThread.threadId,
      pollIntervalMs: POLL_MS,
      fetcher: async () => {
        activePoll += 1;
        if (activePoll === 1) {
          return {
            thread: activeThread,
            items: [
              threadItem(0, {
                itemId: "active-pre-0",
                type: "assistant_message",
                status: "completed",
                text: originalPreShareText,
                updatedAt: tsAt(0),
              }),
            ],
            hasMore: false,
            nextPosition: 0,
          };
        }
        if (activePoll === 2) {
          return {
            thread: activeThread,
            items: [
              threadItem(1, {
                itemId: "active-pre-0",
                type: "assistant_message",
                status: "completed",
                text: genuineLiveEditText,
                updatedAt: tsAt(10),
              }),
            ],
            hasMore: false,
            nextPosition: 1,
          };
        }
        if (activePoll === 3) {
          return {
            thread: activeThread,
            items: [
              threadItem(2, {
                itemId: "active-pre-0",
                type: "assistant_message",
                status: "completed",
                text: originalPreShareText,
                updatedAt: tsAt(20),
              }),
              threadItem(3, {
                itemId: "active-live-1",
                type: "assistant_message",
                status: "completed",
                text: "Active live follow-up",
                updatedAt: tsAt(21),
              }),
            ],
            hasMore: false,
            nextPosition: 3,
          };
        }
        return { thread: activeThread, items: [], hasMore: false, nextPosition: null };
      },
    });
    const [activeSession] = await activeAdapter.discoverSessions();
    const activeLive: RawAgentEvent[] = [];
    const activeStop = await activeAdapter.watch(activeSession!, (ev) => activeLive.push(ev));
    try {
      await until(() => activePoll >= 4 && activeLive.length >= 2, 2000);
      expect(activeLive).toMatchObject([
        { id: "active-pre-0", kind: "message", text: genuineLiveEditText },
        { id: "active-live-1", kind: "message", text: "Active live follow-up" },
      ]);
    } finally {
      activeStop();
    }

    // 1c. Capacity accounting: retained pre-share digest counts toward MAX_EVICTED_SETTLED_REVISIONS
    //     even after live edit removes the ID from evictedItems, throwing T3ReplayCapacityError
    //     before discarding suppression state.
    const maxTrackedTotal = MAX_REPLAY_WINDOW_REVISIONS + MAX_EVICTED_SETTLED_REVISIONS;
    const atCapPreShare: T3ThreadItem[] = Array.from({ length: maxTrackedTotal }, (_, idx) =>
      threadItem(idx, {
        itemId: `cap-pre-${idx}`,
        type: "assistant_message",
        status: "completed",
        text: `Cap pre-share ${idx}`,
        updatedAt: tsAt(idx),
      }),
    );
    const capThread = { threadId: "synthetic-rereview-f1-retained-cap" };
    let capPolls = 0;
    const capAdapter = new T3ThreadAdapter({
      threadId: capThread.threadId,
      pollIntervalMs: POLL_MS,
      fetcher: async () => {
        capPolls += 1;
        if (capPolls === 1) {
          return {
            thread: capThread,
            items: atCapPreShare,
            hasMore: false,
            nextPosition: maxTrackedTotal - 1,
          };
        }
        // Live edit for evicted cap-pre-0 re-enters the active 10,000-item window and evicts
        // cap-pre-20000; because cap-pre-0's retained pre-share digest still occupies a slot in
        // the 20,000-entry suppression budget, total tracked identities would reach 20,001 -> stop!
        return {
          thread: capThread,
          items: [
            threadItem(maxTrackedTotal, {
              itemId: "cap-pre-0",
              type: "assistant_message",
              status: "completed",
              text: "Live edit forcing 20,001st tracked suppression identity",
              updatedAt: tsAt(maxTrackedTotal + 10),
            }),
          ],
          hasMore: false,
          nextPosition: maxTrackedTotal,
        };
      },
    });
    const [capSession] = await capAdapter.discoverSessions();
    const capEvents: RawAgentEvent[] = [];
    const capErrors: Error[] = [];
    const capStop = await capAdapter.watch(
      capSession!,
      (ev) => capEvents.push(ev),
      (err) => capErrors.push(err),
    );
    try {
      await until(() => capErrors.length >= 1, 3000);
      expect(capErrors).toHaveLength(1);
      expect(capErrors[0]).toBeInstanceOf(T3ReplayCapacityError);
      expect(capEvents).toEqual([]);
    } finally {
      capStop();
    }
  });

  test("Astra Re-Review Finding 2 (P1): running partial replay of an evicted pre-share ID defers publication and retains pre-share suppression until verified", async () => {
    const overCapCount = MAX_REPLAY_WINDOW_REVISIONS + 1;
    const baseMs = Date.parse("2026-12-07T16:00:00.000Z");
    const tsAt = (offsetSec: number) => new Date(baseMs + offsetSec * 1000).toISOString();
    const preShareFull = "SYNTHETIC-PRE-SHARE-SECRET-COMPLETE-MESSAGE";
    const preSharePrefix = "SYNTHETIC-PRE-SHARE-SECRET";

    const preShareItems: T3ThreadItem[] = Array.from({ length: overCapCount }, (_, idx) =>
      threadItem(idx, {
        itemId: `evict-run-${idx}`,
        type: "assistant_message",
        status: "completed",
        text: idx === 0 ? preShareFull : `Synthetic pre-share #${idx}`,
        updatedAt: tsAt(idx),
      }),
    );

    // 2a. Evicted completed pre-share item returns as status: "running" with a proper prefix at
    //     higher position + later updatedAt, then settles to its original pre-share text ->
    //     ZERO events emitted for the running prefix OR settled original, and cursor advances cleanly.
    const thread1 = { threadId: "synthetic-rereview-f2-running-prefix-replay" };
    let poll1 = 0;
    const afterPositions1: number[] = [];
    const adapter1 = new T3ThreadAdapter({
      threadId: thread1.threadId,
      pollIntervalMs: POLL_MS,
      fetcher: async (req) => {
        afterPositions1.push(req.afterPosition ?? -1);
        poll1 += 1;
        if (poll1 === 1) {
          return {
            thread: thread1,
            items: preShareItems,
            hasMore: false,
            nextPosition: overCapCount - 1,
          };
        }
        if (poll1 === 2) {
          return {
            thread: thread1,
            items: [
              threadItem(overCapCount, {
                itemId: "evict-run-0",
                type: "assistant_message",
                status: "running",
                text: preSharePrefix,
                updatedAt: tsAt(overCapCount + 50),
              }),
            ],
            hasMore: false,
            nextPosition: overCapCount,
          };
        }
        if (poll1 === 3) {
          return {
            thread: thread1,
            items: [
              threadItem(overCapCount, {
                itemId: "evict-run-0",
                type: "assistant_message",
                status: "completed",
                text: preShareFull,
                updatedAt: tsAt(overCapCount + 60),
              }),
              threadItem(overCapCount + 1, {
                itemId: "live-after-running-replay",
                type: "assistant_message",
                status: "completed",
                text: "Genuine post-share live message",
                updatedAt: tsAt(overCapCount + 61),
              }),
            ],
            hasMore: false,
            nextPosition: overCapCount + 1,
          };
        }
        return { thread: thread1, items: [], hasMore: false, nextPosition: null };
      },
    });
    const [session1] = await adapter1.discoverSessions();
    const live1: RawAgentEvent[] = [];
    const errors1: Error[] = [];
    const stop1 = await adapter1.watch(
      session1!,
      (ev) => live1.push(ev),
      (err) => errors1.push(err),
    );
    try {
      await until(() => poll1 >= 4 && live1.length >= 1, 3000);
      await new Promise((resolve) => setTimeout(resolve, POLL_MS * 3));
      expect(errors1).toEqual([]);
      expect(live1).toHaveLength(1);
      expect(live1[0]).toMatchObject({
        id: "live-after-running-replay",
        kind: "message",
        text: "Genuine post-share live message",
      });
      expect(live1.some((ev) => ev.kind === "message" && ev.text.includes("PRE-SHARE-SECRET"))).toBe(false);
      // Poll 2 pinned cursor at overCapCount - 1 while running; Poll 3 settled and advanced to overCapCount + 1.
      expect(afterPositions1[2]).toBe(overCapCount - 1);
      expect(afterPositions1[3]).toBe(overCapCount + 1);
    } finally {
      stop1();
    }

    // 2b. Evicted pre-share ID returns as running prefix on Poll 2 (deferred, 0 events), then
    //     settles to a genuinely NEW live edit on Poll 3 (emitted once settled!), and a later
    //     replay of the original pre-share text on Poll 4 is STILL suppressed.
    const thread2 = { threadId: "synthetic-rereview-f2-running-then-genuine" };
    let poll2 = 0;
    const adapter2 = new T3ThreadAdapter({
      threadId: thread2.threadId,
      pollIntervalMs: POLL_MS,
      fetcher: async () => {
        poll2 += 1;
        if (poll2 === 1) {
          return {
            thread: thread2,
            items: preShareItems,
            hasMore: false,
            nextPosition: overCapCount - 1,
          };
        }
        if (poll2 === 2) {
          return {
            thread: thread2,
            items: [
              threadItem(overCapCount, {
                itemId: "evict-run-0",
                type: "assistant_message",
                status: "running",
                text: preSharePrefix,
                updatedAt: tsAt(overCapCount + 50),
              }),
            ],
            hasMore: false,
            nextPosition: overCapCount,
          };
        }
        if (poll2 === 3) {
          return {
            thread: thread2,
            items: [
              threadItem(overCapCount, {
                itemId: "evict-run-0",
                type: "assistant_message",
                status: "completed",
                text: "Genuine settled live replacement",
                updatedAt: tsAt(overCapCount + 60),
              }),
            ],
            hasMore: false,
            nextPosition: overCapCount,
          };
        }
        if (poll2 === 4) {
          return {
            thread: thread2,
            items: [
              threadItem(overCapCount + 1, {
                itemId: "evict-run-0",
                type: "assistant_message",
                status: "completed",
                text: preShareFull,
                updatedAt: tsAt(overCapCount + 120),
              }),
              threadItem(overCapCount + 2, {
                itemId: "live-after-genuine",
                type: "assistant_message",
                status: "completed",
                text: "After genuine settlement",
                updatedAt: tsAt(overCapCount + 121),
              }),
            ],
            hasMore: false,
            nextPosition: overCapCount + 2,
          };
        }
        return { thread: thread2, items: [], hasMore: false, nextPosition: null };
      },
    });
    const [session2] = await adapter2.discoverSessions();
    const live2: RawAgentEvent[] = [];
    const stop2 = await adapter2.watch(session2!, (ev) => live2.push(ev));
    try {
      await until(() => poll2 >= 5 && live2.length >= 2, 3000);
      await new Promise((resolve) => setTimeout(resolve, POLL_MS * 3));
      expect(live2).toHaveLength(2);
      expect(live2).toMatchObject([
        { id: "evict-run-0", kind: "message", text: "Genuine settled live replacement" },
        { id: "live-after-genuine", kind: "message", text: "After genuine settlement" },
      ]);
    } finally {
      stop2();
    }
  });

  test("Astra Re-Review Finding 3 (P1): in-place same-length rewrite between fresh nonzero-offset drain and retry checkpoint capture rejects resumption across all 4 file adapters", async () => {
    const fixture = createFixture();
    const pad1k = "H".repeat(1024);

    type AdapterCase = {
      name: string;
      makeHistoryLine: (idx: number) => string;
      startupLineA: string;
      startupLineB: string;
      expectedTextA: string;
      createAdapter: (filePath: string, fsOps: PinnedFsOps) => PublisherAdapter;
      createDescriptor: (filePath: string) => SessionDescriptor;
    };

    const cases: AdapterCase[] = [
      {
        name: "generic",
        makeHistoryLine: (idx) =>
          JSON.stringify({
            id: `gen-hist-${idx}`,
            ts: 1_700_000_000_000 + idx,
            kind: "message",
            role: "assistant",
            text: `${idx}:${pad1k}`,
          }),
        startupLineA: JSON.stringify({
          id: "gen-start-001",
          ts: 1_700_000_999_001,
          kind: "message",
          role: "assistant",
          text: "SYNTHETIC-STARTUP-ORIG-AAAA",
        }),
        startupLineB: JSON.stringify({
          id: "gen-start-001",
          ts: 1_700_000_999_001,
          kind: "message",
          role: "assistant",
          text: "SYNTHETIC-STARTUP-SWAP-BBBB",
        }),
        expectedTextA: "SYNTHETIC-STARTUP-ORIG-AAAA",
        createAdapter: (filePath, fsOps) =>
          new GenericJsonlAdapter({ filePath, pollIntervalMs: POLL_MS, fsOps }),
        createDescriptor: (filePath) => GenericJsonlAdapter.descriptorForFile(filePath),
      },
      {
        name: "claude",
        makeHistoryLine: (idx) =>
          JSON.stringify({
            type: "assistant",
            uuid: `claude-hist-${idx}`,
            timestamp: "2026-01-01T00:00:00.000Z",
            message: { role: "assistant", content: [{ type: "text", text: `${idx}:${pad1k}` }] },
          }),
        startupLineA: JSON.stringify({
          type: "assistant",
          uuid: "claude-start-001",
          timestamp: "2026-01-01T00:05:00.000Z",
          message: { role: "assistant", content: [{ type: "text", text: "SYNTHETIC-STARTUP-ORIG-AAAA" }] },
        }),
        startupLineB: JSON.stringify({
          type: "assistant",
          uuid: "claude-start-001",
          timestamp: "2026-01-01T00:05:00.000Z",
          message: { role: "assistant", content: [{ type: "text", text: "SYNTHETIC-STARTUP-SWAP-BBBB" }] },
        }),
        expectedTextA: "SYNTHETIC-STARTUP-ORIG-AAAA",
        createAdapter: (_filePath, fsOps) =>
          new ClaudeCodeAdapter({ pollIntervalMs: POLL_MS, fsOps }),
        createDescriptor: (filePath) => ClaudeCodeAdapter.descriptorForFile(filePath),
      },
      {
        name: "codex",
        makeHistoryLine: (idx) =>
          JSON.stringify({
            timestamp: "2026-01-01T00:00:00.000Z",
            type: "response_item",
            payload: {
              type: "message",
              role: "assistant",
              content: [{ type: "output_text", text: `${idx}:${pad1k}` }],
            },
          }),
        startupLineA: JSON.stringify({
          timestamp: "2026-01-01T00:05:00.000Z",
          type: "response_item",
          payload: {
            type: "message",
            role: "assistant",
            content: [{ type: "output_text", text: "SYNTHETIC-STARTUP-ORIG-AAAA" }],
          },
        }),
        startupLineB: JSON.stringify({
          timestamp: "2026-01-01T00:05:00.000Z",
          type: "response_item",
          payload: {
            type: "message",
            role: "assistant",
            content: [{ type: "output_text", text: "SYNTHETIC-STARTUP-SWAP-BBBB" }],
          },
        }),
        expectedTextA: "SYNTHETIC-STARTUP-ORIG-AAAA",
        createAdapter: (_filePath, fsOps) =>
          new CodexCliAdapter({ pollIntervalMs: POLL_MS, fsOps }),
        createDescriptor: (filePath) => CodexCliAdapter.descriptorForFile(filePath),
      },
      {
        name: "antigravity",
        makeHistoryLine: (idx) =>
          JSON.stringify({
            type: "PLANNER_RESPONSE",
            step_index: idx + 1,
            created_at: "2026-01-01T00:00:00.000Z",
            content: `${idx}:${pad1k}`,
          }),
        startupLineA: JSON.stringify({
          type: "PLANNER_RESPONSE",
          step_index: 9998,
          created_at: "2026-01-01T00:05:00.000Z",
          content: "SYNTHETIC-STARTUP-ORIG-AAAA",
        }),
        startupLineB: JSON.stringify({
          type: "PLANNER_RESPONSE",
          step_index: 9998,
          created_at: "2026-01-01T00:05:00.000Z",
          content: "SYNTHETIC-STARTUP-SWAP-BBBB",
        }),
        expectedTextA: "SYNTHETIC-STARTUP-ORIG-AAAA",
        createAdapter: (_filePath, fsOps) =>
          new AntigravityTranscriptAdapter({ pollIntervalMs: POLL_MS, fsOps }),
        createDescriptor: (filePath) => AntigravityTranscriptAdapter.descriptorForFile(filePath),
      },
    ];

    for (const c of cases) {
      expect(Buffer.byteLength(c.startupLineA, "utf8")).toBe(Buffer.byteLength(c.startupLineB, "utf8"));
      const existingLines = Array.from({ length: 64 }, (_, i) => c.makeHistoryLine(i));
      const existingText = `${existingLines.join("\n")}\n`;
      const startOffset = Buffer.byteLength(existingText, "utf8");
      expect(startOffset).toBeGreaterThan(64 * 1024);

      const filePath = join(fixture, `rereview-f3-${c.name}-rewrite-race.jsonl`);
      writeFileSync(filePath, existingText, "utf8");
      const beforeStat = statSync(filePath);

      let injected = false;
      const adapter = c.createAdapter(filePath, {
        fstatSync: (fd, options) => {
          const st = fstatSync(fd, options);
          if (!injected) {
            injected = true;
            // Append startupLineA right after openPinnedFd() records EOF, before initial drain().
            appendFileSync(filePath, `${c.startupLineA}\n`, "utf8");
          }
          return st;
        },
      });
      const desc = c.createDescriptor(filePath);

      // Inside onEvent (between drain() completing and saveRetryCheckpoint() running), rewrite the
      // consumed startup range [startOffset, startOffset + len) in place to same-length startupLineB,
      // then throw so the adapter attempts to capture a retry checkpoint.
      await expect(
        adapter.watch(desc, (ev) => {
          expect(ev).toMatchObject({ kind: "message", text: c.expectedTextA });
          const fd = openSync(filePath, "r+");
          try {
            const replacement = Buffer.from(`${c.startupLineB}\n`, "utf8");
            writeSync(fd, replacement, 0, replacement.length, startOffset);
          } finally {
            closeSync(fd);
          }
          throw new Error("synthetic consumer throw after in-place rewrite");
        }),
      ).rejects.toThrow(/synthetic consumer throw after in-place rewrite/);

      const afterStat = statSync(filePath);
      expect(afterStat.ino).toBe(beforeStat.ino);
      expect(afterStat.dev).toBe(beforeStat.dev);
      expect(afterStat.size).toBe(startOffset + Buffer.byteLength(`${c.startupLineA}\n`, "utf8"));

      // Retrying watch() MUST fail closed with SourceLostError and emit ZERO events instead of
      // resuming with startupLineA's queued events paired to startupLineB's replacement bytes!
      const retried: RawAgentEvent[] = [];
      await expect(adapter.watch(desc, (ev) => retried.push(ev))).rejects.toThrow(SourceLostError);
      expect(retried).toEqual([]);
    }

    // Direct JsonlFileTailer unit check: captureCheckpointFingerprint() detects in-place rewrite
    // of the newly drained range without rereading historical bytes before the start offset on drain.
    const directFile = join(fixture, "rereview-f3-direct-tailer.jsonl");
    const histBlock = `${"X".repeat(8192)}\n`;
    const histLen = Buffer.byteLength(histBlock, "utf8");
    writeFileSync(directFile, histBlock, "utf8");
    const lineA = `${JSON.stringify({ msg: "ORIG-1111" })}\n`;
    const lineB = `${JSON.stringify({ msg: "SWAP-2222" })}\n`;
    expect(Buffer.byteLength(lineA, "utf8")).toBe(Buffer.byteLength(lineB, "utf8"));

    let drainReads = 0;
    let drainBytesRead = 0;
    const tailer = new JsonlFileTailer(directFile, {
      startFrom: "end",
      pollIntervalMs: POLL_MS,
      fsOps: {
        readSync: ((fd, buffer, offset, length, position) => {
          drainReads += 1;
          const n = readSync(fd, buffer, offset, length, position);
          if (n > 0) drainBytesRead += n;
          return n;
        }) as typeof readSync,
      },
    });
    appendFileSync(directFile, lineA, "utf8");
    const seenLines: string[] = [];
    const stopDirect = tailer.start((line) => seenLines.push(line));
    try {
      expect(seenLines).toHaveLength(1);
      expect(drainReads).toBe(1);
      expect(drainBytesRead).toBe(Buffer.byteLength(lineA, "utf8"));

      const fd = openSync(directFile, "r+");
      try {
        writeSync(fd, Buffer.from(lineB, "utf8"), 0, Buffer.byteLength(lineB, "utf8"), histLen);
      } finally {
        closeSync(fd);
      }
      const captured = tailer.captureCheckpointFingerprint();
      expect(captured.verified).toBe(false);
      expect(captured.fingerprint).toEqual({
        offset: histLen,
        length: Buffer.byteLength(lineA, "utf8"),
        sha256: computeByteFingerprint(Buffer.from(lineA, "utf8"), 0)!.sha256,
      });
    } finally {
      stopDirect();
    }
  });

  test("Astra Re-Review Finding 4 (P2): truncated replay at a higher position or new revision metadata hydrates continuation before suppressing and does not reuse stale hydration cache", async () => {
    const t1 = "2026-12-07T17:00:00.000Z";
    const prefix400 = "A".repeat(400);
    const origTail400 = "B".repeat(400);
    const editedTail400 = "C".repeat(400);
    const editedTail400Two = "D".repeat(400);
    const orig800 = `${prefix400}${origTail400}`;
    const edited800 = `${prefix400}${editedTail400}`;
    const edited800Two = `${prefix400}${editedTail400Two}`;

    // 4a. 800-char completion at pos 0 -> Poll 2 returns same ID & same timestamp at HIGHER pos 1
    //     with original first 400 chars + changed continuation -> MUST hydrate & emit edited800!
    //     Poll 3 returns same ID & same timestamp at HIGHER pos 2 with unchanged continuation ->
    //     hydrates to verify full content, emits 0 updates!
    //     Poll 4 returns same ID & same timestamp at HIGHER pos 3 with changed continuation ->
    //     hydration cache distinguishes position, hydrates fresh & emits edited800Two!
    const thread = { threadId: "synthetic-rereview-f4-higher-pos-continuation-edit" };
    let poll = 0;
    let contFetches = 0;
    const adapter = new T3ThreadAdapter({
      threadId: thread.threadId,
      pollIntervalMs: POLL_MS,
      fetcher: async (req) => {
        if (req.itemId === "msg-cont-edit") {
          contFetches += 1;
          const tail =
            poll === 2
              ? editedTail400
              : poll === 3
                ? editedTail400
                : editedTail400Two;
          const pos = poll === 2 ? 1 : poll === 3 ? 2 : 3;
          return {
            thread,
            items: [
              threadItem(pos, {
                itemId: "msg-cont-edit",
                type: "assistant_message",
                status: "completed",
                text: tail,
                textTruncated: false,
                nextTextOffset: null,
                updatedAt: t1,
              }),
            ],
            hasMore: false,
            nextPosition: pos,
          };
        }
        poll += 1;
        if (poll === 1) {
          return {
            thread,
            items: [
              threadItem(0, {
                itemId: "msg-cont-edit",
                type: "assistant_message",
                status: "completed",
                text: orig800,
                updatedAt: t1,
              }),
            ],
            hasMore: false,
            nextPosition: 0,
          };
        }
        if (poll === 2) {
          return {
            thread,
            items: [
              threadItem(1, {
                itemId: "msg-cont-edit",
                type: "assistant_message",
                status: "completed",
                text: prefix400,
                textTruncated: true,
                nextTextOffset: 400,
                updatedAt: t1,
              }),
            ],
            hasMore: false,
            nextPosition: 1,
          };
        }
        if (poll === 3) {
          // Higher position (pos 2) with unchanged continuation (editedTail400) -> 0 updates
          return {
            thread,
            items: [
              threadItem(2, {
                itemId: "msg-cont-edit",
                type: "assistant_message",
                status: "completed",
                text: prefix400,
                textTruncated: true,
                nextTextOffset: 400,
                updatedAt: t1,
              }),
            ],
            hasMore: false,
            nextPosition: 2,
          };
        }
        if (poll === 4) {
          // Higher position (pos 3) with changed continuation (editedTail400Two) -> must not hit
          // stale hydration cache from pos 1 or pos 2; must hydrate & emit!
          return {
            thread,
            items: [
              threadItem(3, {
                itemId: "msg-cont-edit",
                type: "assistant_message",
                status: "completed",
                text: prefix400,
                textTruncated: true,
                nextTextOffset: 400,
                updatedAt: t1,
              }),
            ],
            hasMore: false,
            nextPosition: 3,
          };
        }
        return { thread, items: [], hasMore: false, nextPosition: null };
      },
    });
    const [session] = await adapter.discoverSessions();
    const history = await adapter.readHistory(session!);
    expect(history).toMatchObject([{ id: "msg-cont-edit", kind: "message", text: orig800 }]);

    const live: RawAgentEvent[] = [];
    const stop = await adapter.watch(session!, (ev) => live.push(ev));
    try {
      await until(() => poll >= 5 && live.length >= 2, 2000);
      await new Promise((resolve) => setTimeout(resolve, POLL_MS * 3));
      expect(contFetches).toBe(3);
      expect(live).toHaveLength(2);
      expect(live).toMatchObject([
        { id: "msg-cont-edit", kind: "message", text: edited800 },
        { id: "msg-cont-edit", kind: "message", text: edited800Two },
      ]);
    } finally {
      stop();
    }
  });

  test("Astra Re-Review Finding 5 (P2): evicted structured dynamic_tool item accepts genuine summary updates while suppressing identical replays", async () => {
    const overCapCount = MAX_REPLAY_WINDOW_REVISIONS + 1;
    const baseMs = Date.parse("2026-12-07T18:00:00.000Z");
    const tsAt = (offsetSec: number) => new Date(baseMs + offsetSec * 1000).toISOString();

    const makeSettledItems = (): T3ThreadItem[] =>
      Array.from({ length: overCapCount }, (_, idx) =>
        idx === 0
          ? threadItem(0, {
              itemId: "tool-evicted-0",
              type: "dynamic_tool",
              status: "completed",
              toolName: "synthetic_lookup",
              summary: "Initial structured tool summary",
              text: "",
              updatedAt: tsAt(0),
            })
          : threadItem(idx, {
              itemId: `settled-msg-${idx}`,
              type: "assistant_message",
              status: "completed",
              text: `Settled message #${idx}`,
              updatedAt: tsAt(idx),
            }),
      );

    const unchangedReplayItem = threadItem(overCapCount, {
      itemId: "tool-evicted-0",
      type: "dynamic_tool",
      status: "completed",
      toolName: "synthetic_lookup",
      summary: "Initial structured tool summary",
      text: "",
      updatedAt: tsAt(overCapCount + 50),
    });
    const updatedSummaryItem = threadItem(overCapCount + 1, {
      itemId: "tool-evicted-0",
      type: "dynamic_tool",
      status: "completed",
      toolName: "synthetic_lookup",
      summary: "Updated structured tool summary",
      text: "",
      updatedAt: tsAt(overCapCount + 100),
    });

    // 5a. T3ThreadAdapter (readHistory -> watch): identical summary replay is suppressed, while
    //     genuine summary update with empty text is emitted!
    const pollThread = { threadId: "synthetic-rereview-f5-tool-adapter" };
    let poll = 0;
    const adapter = new T3ThreadAdapter({
      threadId: pollThread.threadId,
      pollIntervalMs: POLL_MS,
      fetcher: async () => {
        poll += 1;
        if (poll === 1) {
          return {
            thread: pollThread,
            items: makeSettledItems(),
            hasMore: false,
            nextPosition: overCapCount - 1,
          };
        }
        if (poll === 2) {
          return {
            thread: pollThread,
            items: [unchangedReplayItem, updatedSummaryItem],
            hasMore: false,
            nextPosition: overCapCount + 1,
          };
        }
        return { thread: pollThread, items: [], hasMore: false, nextPosition: null };
      },
    });
    const [session] = await adapter.discoverSessions();
    const history = await adapter.readHistory(session!);
    expect(history).toHaveLength(overCapCount);
    expect(history[0]).toMatchObject({
      id: "tool-evicted-0",
      kind: "tool_call",
      toolName: "synthetic_lookup",
      summary: "Initial structured tool summary",
    });

    const live: RawAgentEvent[] = [];
    const stop = await adapter.watch(session!, (ev) => live.push(ev));
    try {
      await until(() => poll >= 3 && live.length >= 1, 3000);
      await new Promise((resolve) => setTimeout(resolve, POLL_MS * 3));
      expect(live).toHaveLength(1);
      expect(live[0]).toMatchObject({
        id: "tool-evicted-0",
        kind: "tool_call",
        toolName: "synthetic_lookup",
        summary: "Updated structured tool summary",
      });
    } finally {
      stop();
    }

    // 5b. reduceT3ThreadPage: identical replay suppressed, summary update emitted.
    const red1 = reduceT3ThreadPage(
      { items: makeSettledItems(), hasMore: false, nextPosition: overCapCount - 1 },
      undefined,
      { threadId: "synthetic-rereview-f5-reducer" },
    );
    const red2 = reduceT3ThreadPage(
      { items: [unchangedReplayItem], hasMore: false, nextPosition: overCapCount },
      red1.nextCursor,
      { threadId: "synthetic-rereview-f5-reducer" },
    );
    expect(red2.updates).toEqual([]);
    expect(red2.skipped).toBe(1);

    const red3 = reduceT3ThreadPage(
      { items: [updatedSummaryItem], hasMore: false, nextPosition: overCapCount + 1 },
      red2.nextCursor,
      { threadId: "synthetic-rereview-f5-reducer" },
    );
    expect(red3.updates).toHaveLength(1);
    expect(red3.updates[0]?.event).toMatchObject({
      id: "tool-evicted-0",
      kind: "tool_call",
      summary: "Updated structured tool summary",
    });

    // 5c. T3IngestState: identical replay suppressed, summary update emitted.
    const ingest = new T3IngestState();
    const ingestThread = { threadId: "synthetic-rereview-f5-ingest" };
    const ing1 = ingest.ingestPage(
      { thread: ingestThread, items: makeSettledItems(), hasMore: false, nextPosition: overCapCount - 1 },
      { threadId: ingestThread.threadId },
    );
    expect(ing1.updates).toHaveLength(overCapCount);

    const ing2 = ingest.ingestPage(
      { thread: ingestThread, items: [unchangedReplayItem], hasMore: false, nextPosition: overCapCount },
      { threadId: ingestThread.threadId },
    );
    expect(ing2.updates).toEqual([]);
    expect(ing2.skipped).toBe(1);

    const ing3 = ingest.ingestPage(
      { thread: ingestThread, items: [updatedSummaryItem], hasMore: false, nextPosition: overCapCount + 1 },
      { threadId: ingestThread.threadId },
    );
    expect(ing3.updates).toHaveLength(1);
    expect(ing3.updates[0]).toMatchObject({
      id: "tool-evicted-0",
      kind: "tool_call",
      summary: "Updated structured tool summary",
    });
  });

  test("Astra Review Finding 1 (P1): launcher binds authorizedRootDev/authorizedRootIno into picker pin and rejects stale pin when explicit brainDir is replaced with same transcript inode", async () => {
    const fixture = mkdtempSync(join(tmpdir(), "pf-agy-root-pin-"));
    fixtureDirs.push(fixture);
    const workspaceDir = join(fixture, "workspace");
    mkdirSync(workspaceDir, { recursive: true, mode: 0o755 });
    mkdirSync(join(workspaceDir, ".git"), { recursive: true, mode: 0o755 });
    writeFileSync(join(workspaceDir, "README.md"), "# synthetic workspace\n", "utf8");

    const brainDir = join(fixture, "brain");
    const convDir = join(brainDir, "conv-root-pin");
    const transcriptPath = join(convDir, ".system_generated", "logs", "transcript.jsonl");
    mkdirSync(dirname(transcriptPath), { recursive: true });
    writeFileSync(
      transcriptPath,
      `${JSON.stringify({
        type: "PLANNER_RESPONSE",
        step_index: 1,
        created_at: "2026-01-01T00:00:00.000Z",
        content: "Initial verified message",
        tool_calls: [{ name: "read_file", args: { Path: join(workspaceDir, "README.md") } }],
      })}\n`,
      "utf8",
    );

    const consentRoot = mkdtempSync(join(tmpdir(), "pf-agy-consent-"));
    fixtureDirs.push(consentRoot);
    const consentConfigDir = join(consentRoot, "consent-config");
    const consentStore = new DirectoryConsentStore({ configDir: consentConfigDir });
    consentStore.grant("antigravity", brainDir);

    const launcher = new PeekfeedLauncherServer({
      workspaceDir,
      consentStore,
      disableControlFile: true,
      discoverOptions: {
        antigravityBrainDir: brainDir,
        claudeProjectsDir: join(fixture, "absent-claude"),
        codexSessionsDir: join(fixture, "absent-codex"),
        genericDirs: [],
        includeDefaultAgentDirs: false,
      },
      renderHtml: () => "<html><body>synthetic picker</body></html>",
    });

    const started = await launcher.start();
    try {
      const bootRes = await fetch(`${started.localUrl}/api/launcher/bootstrap`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Origin: started.localUrl,
          "Sec-Fetch-Site": "same-origin",
        },
        body: JSON.stringify({ bootstrap: started.bootstrapToken }),
      });
      expect(bootRes.status).toBe(200);
      const { sessionBearer } = (await bootRes.json()) as { sessionBearer: string };
      const getHeaders = {
        Authorization: `Bearer ${sessionBearer}`,
        "Sec-Fetch-Site": "same-origin",
      };
      const postHeaders = {
        Authorization: `Bearer ${sessionBearer}`,
        "Content-Type": "application/json",
        Origin: started.localUrl,
        "Sec-Fetch-Site": "same-origin",
      };

      const sessRes1 = await fetch(`${started.localUrl}/api/launcher/sessions`, { headers: getHeaders });
      expect(sessRes1.status).toBe(200);
      const sessData1 = (await sessRes1.json()) as {
        sessions: Array<{ pin: string; identityHash: string; agent: string }>;
      };
      expect(sessData1.sessions).toHaveLength(1);
      const oldSession = sessData1.sessions[0]!;
      expect(oldSession.agent).toBe("antigravity");

      // Capture a valid preview BEFORE replacing the brain root.
      const prePreviewRes = await fetch(`${started.localUrl}/api/launcher/preview`, {
        method: "POST",
        headers: postHeaders,
        body: JSON.stringify({ pin: oldSession.pin, disclosure: "activity_plus_chat" }),
      });
      expect(prePreviewRes.status).toBe(200);
      const prePreview = (await prePreviewRes.json()) as { previewId: string };

      const origBrainStat = lstatSync(brainDir, { bigint: true });
      const origTranscriptStat = lstatSync(transcriptPath, { bigint: true });

      // Replace the explicitly configured brain root directory while preserving the exact same
      // transcript inode at the exact same relative path.
      const movedBrain = join(fixture, "brain-replaced-old");
      renameSync(brainDir, movedBrain);
      mkdirSync(brainDir, { recursive: true });
      renameSync(join(movedBrain, "conv-root-pin"), convDir);

      const newBrainStat = lstatSync(brainDir, { bigint: true });
      const preservedTranscriptStat = lstatSync(transcriptPath, { bigint: true });
      expect(newBrainStat.ino).not.toBe(origBrainStat.ino);
      expect(preservedTranscriptStat.dev).toBe(origTranscriptStat.dev);
      expect(preservedTranscriptStat.ino).toBe(origTranscriptStat.ino);

      // Stale pin MUST be rejected for preview, from_now start, and shareAll start!
      const stalePreviewRes = await fetch(`${started.localUrl}/api/launcher/preview`, {
        method: "POST",
        headers: postHeaders,
        body: JSON.stringify({ pin: oldSession.pin, disclosure: "activity_plus_chat" }),
      });
      expect(stalePreviewRes.status).toBe(409);

      const staleStartRes = await fetch(`${started.localUrl}/api/launcher/start`, {
        method: "POST",
        headers: postHeaders,
        body: JSON.stringify({
          clientRequestId: randomUUID(),
          target: { kind: "discovered", pin: oldSession.pin },
          level: "activity_plus_chat",
          admissionMode: "manual",
          ttl: "1h",
          online: false,
          shareAll: false,
        }),
      });
      expect(staleStartRes.status).toBe(409);

      const staleShareAllRes = await fetch(`${started.localUrl}/api/launcher/start`, {
        method: "POST",
        headers: postHeaders,
        body: JSON.stringify({
          clientRequestId: randomUUID(),
          target: { kind: "discovered", pin: oldSession.pin },
          level: "activity_plus_chat",
          admissionMode: "manual",
          ttl: "1h",
          online: false,
          shareAll: true,
          previewId: prePreview.previewId,
        }),
      });
      expect(staleShareAllRes.status).toBe(409);

      // Even after re-granting consent to the replacement directory, the OLD pin stays rejected
      // and discovery mints a brand-new identityHash & pin bound to the new root inode.
      consentStore.grant("antigravity", brainDir);
      const stillStaleRes = await fetch(`${started.localUrl}/api/launcher/preview`, {
        method: "POST",
        headers: postHeaders,
        body: JSON.stringify({ pin: oldSession.pin, disclosure: "activity_plus_chat" }),
      });
      expect(stillStaleRes.status).toBe(409);

      const sessRes2 = await fetch(`${started.localUrl}/api/launcher/sessions`, { headers: getHeaders });
      expect(sessRes2.status).toBe(200);
      const sessData2 = (await sessRes2.json()) as {
        sessions: Array<{ pin: string; identityHash: string; agent: string }>;
      };
      expect(sessData2.sessions).toHaveLength(1);
      const freshSession = sessData2.sessions[0]!;
      expect(freshSession.identityHash).not.toBe(oldSession.identityHash);
      expect(freshSession.pin).not.toBe(oldSession.pin);

      // Start a live share with the fresh pin, then replace the brain directory AGAIN while
      // preserving the transcript inode: live delivery MUST pause with source_lost and NOT deliver
      // post-replacement lines.
      const startFreshRes = await fetch(`${started.localUrl}/api/launcher/start`, {
        method: "POST",
        headers: postHeaders,
        body: JSON.stringify({
          clientRequestId: randomUUID(),
          target: { kind: "discovered", pin: freshSession.pin },
          level: "activity_plus_chat",
          admissionMode: "auto",
          ttl: "1h",
          online: false,
          shareAll: false,
        }),
      });
      expect(startFreshRes.status).toBe(200);
      const startedShare = (await startFreshRes.json()) as ActiveShareSummary;

      const knockRes = await fetch(`${startedShare.localUrl}/api/knock`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ guestName: "Synthetic root-swap guest" }),
      });
      expect(knockRes.status).toBe(201);
      const { guestToken, state: guestState } = (await knockRes.json()) as {
        guestToken: string;
        state: string;
      };
      expect(guestState).toBe("approved");
      const guestHeaders = { Authorization: `Bearer ${guestToken}` };

      // Positive control: append a valid post-start message BEFORE swapping the root and verify
      // it reaches the guest-visible event list.
      appendFileSync(
        transcriptPath,
        `${JSON.stringify({
          type: "PLANNER_RESPONSE",
          step_index: 2,
          created_at: new Date(Date.now() + 1000).toISOString(),
          content: "SYNTHETIC-PRE-SWAP-CONTROL-DELIVERED",
        })}\n`,
        "utf8",
      );

      let controlDelivered = false;
      const controlDeadline = Date.now() + 2000;
      while (Date.now() < controlDeadline) {
        const eventsRes = await fetch(
          `${startedShare.localUrl}/api/stream/events?afterSeq=0&limit=50`,
          { headers: guestHeaders },
        );
        expect(eventsRes.status).toBe(200);
        const eventsBody = (await eventsRes.json()) as { events: Array<Record<string, unknown>> };
        if (JSON.stringify(eventsBody.events).includes("SYNTHETIC-PRE-SWAP-CONTROL-DELIVERED")) {
          controlDelivered = true;
          break;
        }
        await new Promise((r) => setTimeout(r, 25));
      }
      expect(controlDelivered).toBe(true);

      const movedBrain2 = join(fixture, "brain-replaced-old-2");
      renameSync(brainDir, movedBrain2);
      mkdirSync(brainDir, { recursive: true });
      renameSync(join(movedBrain2, "conv-root-pin"), convDir);

      appendFileSync(
        transcriptPath,
        `${JSON.stringify({
          type: "PLANNER_RESPONSE",
          step_index: 3,
          created_at: new Date(Date.now() + 2000).toISOString(),
          content: "SYNTHETIC-POST-ROOT-SWAP-MUST-NOT-DELIVER",
        })}\n`,
        "utf8",
      );

      let paused = false;
      let pauseReason: string | null = null;
      // Poll /api/launcher/active until tailer detects the append and pauses on root pin mismatch.
      const deadline = Date.now() + 2000;
      while (Date.now() < deadline) {
        const activeRes = await fetch(`${started.localUrl}/api/launcher/active`, { headers: getHeaders });
        const activeBody = (await activeRes.json()) as { active: boolean; share?: ActiveShareSummary };
        if (activeBody.active && activeBody.share?.paused) {
          paused = true;
          pauseReason = activeBody.share.pauseReason;
          break;
        }
        await new Promise((r) => setTimeout(r, 25));
      }
      expect(paused).toBe(true);
      expect(pauseReason).toBe("source_lost");

      const guestEventsRes = await fetch(
        `${startedShare.localUrl}/api/stream/events?afterSeq=0&limit=50`,
        { headers: guestHeaders },
      );
      expect(guestEventsRes.status).toBe(200);
      const guestEventsBody = (await guestEventsRes.json()) as {
        events: Array<Record<string, unknown>>;
      };
      const guestEventsText = JSON.stringify(guestEventsBody.events);
      expect(guestEventsText).toContain("SYNTHETIC-PRE-SWAP-CONTROL-DELIVERED");
      expect(guestEventsText).not.toContain("SYNTHETIC-POST-ROOT-SWAP-MUST-NOT-DELIVER");
    } finally {
      await launcher.close();
    }
  });

  test("Astra Review Finding 2 (P1): Antigravity readHistory fails closed and returns no events if source moves outside authorized root or root is swapped during read", async () => {
    const fixture = createFixture();

    // 2a. Transcript moves outside brainDir during readFileSync(fd) while open fd remains readable.
    const brainA = join(fixture, "brain-a");
    const outsideA = join(fixture, "outside-a");
    mkdirSync(outsideA, { recursive: true });
    const transcriptA = join(brainA, "conv-move", ".system_generated", "logs", "transcript.jsonl");
    mkdirSync(dirname(transcriptA), { recursive: true });
    writeFileSync(
      transcriptA,
      `${JSON.stringify({
        type: "PLANNER_RESPONSE",
        step_index: 1,
        created_at: "2026-01-01T00:00:00.000Z",
        content: "SYNTHETIC-MOVED-OUTSIDE-HISTORY",
      })}\n`,
      "utf8",
    );
    let movedDuringRead = false;
    const adapterA = new AntigravityTranscriptAdapter({
      brainDir: brainA,
      pollIntervalMs: POLL_MS,
      fsOps: {
        readFileSync: (fd) => {
          const data = readFileSync(fd);
          if (!movedDuringRead) {
            movedDuringRead = true;
            renameSync(transcriptA, join(outsideA, "moved-transcript.jsonl"));
          }
          return data;
        },
      },
    });
    const sessionsA = await adapterA.discoverSessions();
    expect(sessionsA).toHaveLength(1);
    await expect(adapterA.readHistory(sessionsA[0]!)).rejects.toThrow(SourceLostError);
    expect(movedDuringRead).toBe(true);

    // 2b. brainDir itself is swapped during readFileSync(fd) while preserving transcript inode at same path.
    const brainB = join(fixture, "brain-b");
    const convB = join(brainB, "conv-swap");
    const transcriptB = join(convB, ".system_generated", "logs", "transcript.jsonl");
    mkdirSync(dirname(transcriptB), { recursive: true });
    writeFileSync(
      transcriptB,
      `${JSON.stringify({
        type: "PLANNER_RESPONSE",
        step_index: 1,
        created_at: "2026-01-01T00:00:00.000Z",
        content: "SYNTHETIC-SWAPPED-ROOT-HISTORY",
      })}\n`,
      "utf8",
    );
    let swappedRootDuringRead = false;
    const adapterB = new AntigravityTranscriptAdapter({
      brainDir: brainB,
      pollIntervalMs: POLL_MS,
      fsOps: {
        readFileSync: (fd) => {
          const data = readFileSync(fd);
          if (!swappedRootDuringRead) {
            swappedRootDuringRead = true;
            const backup = join(fixture, "brain-b-old");
            renameSync(brainB, backup);
            mkdirSync(brainB, { recursive: true });
            renameSync(join(backup, "conv-swap"), convB);
          }
          return data;
        },
      },
    });
    const sessionsB = await adapterB.discoverSessions();
    expect(sessionsB).toHaveLength(1);
    await expect(adapterB.readHistory(sessionsB[0]!)).rejects.toThrow(SourceLostError);
    expect(swappedRootDuringRead).toBe(true);

    // 2c. Conversation dir moves outside brainDir and is replaced by a symlink pointing outside during read.
    const brainC = join(fixture, "brain-c");
    const outsideC = join(fixture, "outside-c-conv");
    const convC = join(brainC, "conv-sym");
    const transcriptC = join(convC, ".system_generated", "logs", "transcript.jsonl");
    mkdirSync(dirname(transcriptC), { recursive: true });
    writeFileSync(
      transcriptC,
      `${JSON.stringify({
        type: "PLANNER_RESPONSE",
        step_index: 1,
        created_at: "2026-01-01T00:00:00.000Z",
        content: "SYNTHETIC-SYMLINK-ESCAPE-HISTORY",
      })}\n`,
      "utf8",
    );
    let symlinkedDuringRead = false;
    const adapterC = new AntigravityTranscriptAdapter({
      brainDir: brainC,
      pollIntervalMs: POLL_MS,
      fsOps: {
        readFileSync: (fd) => {
          const data = readFileSync(fd);
          if (!symlinkedDuringRead) {
            symlinkedDuringRead = true;
            renameSync(convC, outsideC);
            symlinkSync(outsideC, convC, "dir");
          }
          return data;
        },
      },
    });
    const sessionsC = await adapterC.discoverSessions();
    expect(sessionsC).toHaveLength(1);
    await expect(adapterC.readHistory(sessionsC[0]!)).rejects.toThrow(SourceLostError);
    expect(symlinkedDuringRead).toBe(true);
  });

  test("Astra Review Finding 3 (P1): JsonlFileTailer accumulates valid short readSync chunks without false rejection during overlap fingerprint handoff", async () => {
    const fixture = createFixture();

    // 3a. Direct JsonlFileTailer with incomplete trailing record overlap + multi-chunk short reads.
    const filePath = join(fixture, "short-read-overlap.jsonl");
    const line1 = `${JSON.stringify({ id: "l1", text: "first complete record" })}\n`;
    const partialLine2 = `{"id":"l2","text":"incomplete trailing record `;
    const line2Rest = `completed later"}\n`;
    const line3 = `${JSON.stringify({ id: "l3", text: "subsequent live record" })}\n`;
    const initialBytes = Buffer.from(line1 + partialLine2, "utf8");
    writeFileSync(filePath, initialBytes);

    const handoffOffset = Buffer.byteLength(line1, "utf8");
    const observedFp = computeHistoryObservedFingerprint(initialBytes, handoffOffset)!;
    expect(observedFp.offset).toBe(0);
    expect(observedFp.length).toBe(initialBytes.length);
    const overlapLen = observedFp.length - handoffOffset;
    expect(overlapLen).toBeGreaterThan(20);

    // Append completion of line 2 right before start() so initial drain must verify the overlap
    // and emit line 2, with readSync returning at most 7 bytes per call (multiple chunks!).
    appendFileSync(filePath, line2Rest, "utf8");

    let chunkedReadCalls = 0;
    const chunkedReadSync = ((fd, buffer, offset, length, position) => {
      chunkedReadCalls += 1;
      const capped = Math.min(length, 7);
      return readSync(fd, buffer, offset, capped, position);
    }) as typeof readSync;

    const tailer = new JsonlFileTailer(filePath, {
      startFrom: "end",
      pollIntervalMs: POLL_MS,
      startOffset: handoffOffset,
      observedByteLength: initialBytes.length,
      observedFingerprint: observedFp,
      fsOps: { readSync: chunkedReadSync },
    });

    const lines: string[] = [];
    const errors: Error[] = [];
    const stop = tailer.start(
      (line) => lines.push(line),
      (err) => errors.push(err),
    );
    try {
      expect(errors).toEqual([]);
      expect(lines).toEqual([partialLine2 + line2Rest.trimEnd()]);
      expect(chunkedReadCalls).toBeGreaterThan(4);

      // Subsequent live appends continue cleanly even with short reads.
      appendFileSync(filePath, line3, "utf8");
      await until(() => lines.length >= 2, 1000);
      expect(errors).toEqual([]);
      expect(lines[1]).toBe(line3.trimEnd());
    } finally {
      stop();
    }

    // 3b. End-to-end AntigravityTranscriptAdapter readHistory() -> watch() with incomplete trailing
    //     record and chunked short readSync returning overlap in multiple chunks.
    const agFile = join(fixture, "ag-short-read.jsonl");
    const agLine1 = `${JSON.stringify({
      type: "PLANNER_RESPONSE",
      step_index: 1,
      created_at: "2026-01-01T00:00:00.000Z",
      content: "History message one",
    })}\n`;
    const agPartial = `{"type":"PLANNER_RESPONSE","step_index":2,"created_at":"2026-01-01T00:00:01.000Z","content":"Completed `;
    const agPartialRest = `after handoff"}\n`;
    const agLiveLine = `${JSON.stringify({
      type: "PLANNER_RESPONSE",
      step_index: 3,
      created_at: "2026-01-01T00:00:02.000Z",
      content: "Live message three",
    })}\n`;
    writeFileSync(agFile, agLine1 + agPartial, "utf8");

    let agShortReads = 0;
    const agAdapter = new AntigravityTranscriptAdapter({
      pollIntervalMs: POLL_MS,
      fsOps: {
        readSync: ((fd, buffer, offset, length, position) => {
          agShortReads += 1;
          return readSync(fd, buffer, offset, Math.min(length, 9), position);
        }) as typeof readSync,
      },
    });
    const agDesc = AntigravityTranscriptAdapter.descriptorForFile(agFile);
    const history = await agAdapter.readHistory(agDesc);
    expect(history).toMatchObject([{ id: "agy-1-assistant", kind: "message", text: "History message one" }]);

    appendFileSync(agFile, agPartialRest, "utf8");
    const liveEvents: RawAgentEvent[] = [];
    const liveErrors: Error[] = [];
    const stopAg = await agAdapter.watch(
      agDesc,
      (ev) => liveEvents.push(ev),
      (err) => liveErrors.push(err),
    );
    try {
      expect(liveErrors).toEqual([]);
      expect(liveEvents).toMatchObject([
        { id: "agy-2-assistant", kind: "message", text: "Completed after handoff" },
      ]);
      expect(agShortReads).toBeGreaterThan(2);

      appendFileSync(agFile, agLiveLine, "utf8");
      await until(() => liveEvents.length >= 2, 1000);
      expect(liveErrors).toEqual([]);
      expect(liveEvents[1]).toMatchObject({
        id: "agy-3-assistant",
        kind: "message",
        text: "Live message three",
      });
    } finally {
      stopAg();
    }

    // 3c. Genuine premature EOF (file truncated before overlap finishes) MUST still fail closed.
    const truncFile = join(fixture, "short-read-genuine-eof.jsonl");
    writeFileSync(truncFile, initialBytes);
    let simulateEofAfterFirstChunk = false;
    const truncTailer = new JsonlFileTailer(truncFile, {
      startFrom: "end",
      pollIntervalMs: POLL_MS,
      startOffset: handoffOffset,
      observedByteLength: initialBytes.length,
      observedFingerprint: observedFp,
      fsOps: {
        readSync: ((fd, buffer, offset, length, position) => {
          if (simulateEofAfterFirstChunk && typeof position === "number" && position >= handoffOffset) {
            // Return only 5 bytes on first read from handoffOffset, then genuine EOF (0).
            if (position === handoffOffset) {
              return readSync(fd, buffer, offset, Math.min(length, 5), position);
            }
            return 0;
          }
          return readSync(fd, buffer, offset, length, position);
        }) as typeof readSync,
      },
    });
    simulateEofAfterFirstChunk = true;
    const truncErrors: Error[] = [];
    const stopTrunc = truncTailer.start(
      () => {},
      (err) => truncErrors.push(err),
    );
    try {
      expect(truncErrors).toHaveLength(1);
      expect(truncErrors[0]).toBeInstanceOf(SourceLostError);
    } finally {
      stopTrunc();
    }
  });

  test("Astra PR25 Finding 1: JsonlFileTailer enforces monotonic size observations even when shrink stays >= handoff offset (open and live drain)", async () => {
    const fixture = createFixture();

    const line1 = `${JSON.stringify({ id: "l1", text: "history-line-one" })}\n`;
    const line2 = `${JSON.stringify({ id: "l2", text: "appended-line-two-padding-payload" })}\n`;
    const line3 = `${JSON.stringify({ id: "l3", text: "appended-line-three-extra-payload" })}\n`;
    const line1Bytes = Buffer.from(line1, "utf8");
    const handoffOffset = line1Bytes.length;
    const fp1 = computeHistoryObservedFingerprint(line1Bytes, handoffOffset)!;

    // 1a. Shrink between lstat and fstat in openPinnedFd(), while staying > handoffOffset.
    const openShrinkPath = join(fixture, "tailer-open-shrink-above-handoff.jsonl");
    writeFileSync(openShrinkPath, line1 + line2, "utf8");
    const shrunkAboveHandoff = handoffOffset + 12;
    expect(shrunkAboveHandoff).toBeGreaterThan(handoffOffset);
    expect(shrunkAboveHandoff).toBeLessThan(Buffer.byteLength(line1 + line2, "utf8"));
    let shrunkOnOpen = false;
    expect(
      () =>
        new JsonlFileTailer(openShrinkPath, {
          startFrom: "end",
          pollIntervalMs: POLL_MS,
          startOffset: handoffOffset,
          observedByteLength: handoffOffset,
          observedFingerprint: fp1,
          fsOps: {
            openSync: ((p: Parameters<typeof openSync>[0], flags: Parameters<typeof openSync>[1]) => {
              const fd = openSync(p, flags);
              if (!shrunkOnOpen) {
                shrunkOnOpen = true;
                truncateSync(openShrinkPath, shrunkAboveHandoff);
              }
              return fd;
            }) as typeof openSync,
          },
        }),
    ).toThrow(SourceLostError);
    expect(shrunkOnOpen).toBe(true);

    // 1b. Shrink during verifyObservedFingerprintOnFd() in openPinnedFd() (post-verify stat catches it),
    //     while remaining >= fpEnd and > handoffOffset.
    const postVerifyShrinkPath = join(fixture, "tailer-post-verify-shrink.jsonl");
    writeFileSync(postVerifyShrinkPath, line1 + line2, "utf8");
    let shrunkDuringVerify = false;
    expect(
      () =>
        new JsonlFileTailer(postVerifyShrinkPath, {
          startFrom: "end",
          pollIntervalMs: POLL_MS,
          startOffset: handoffOffset,
          observedByteLength: handoffOffset,
          observedFingerprint: fp1,
          fsOps: {
            readSync: ((fd, buffer, offset, length, position) => {
              const n = readSync(fd, buffer, offset, length, position);
              if (!shrunkDuringVerify) {
                shrunkDuringVerify = true;
                truncateSync(postVerifyShrinkPath, shrunkAboveHandoff);
              }
              return n;
            }) as typeof readSync,
          },
        }),
    ).toThrow(SourceLostError);
    expect(shrunkDuringVerify).toBe(true);

    // 1c. Live drain(): same-inode shrink between drain lstat and fstat while staying > current offset.
    const liveDrainShrinkPath = join(fixture, "tailer-live-drain-shrink.jsonl");
    writeFileSync(liveDrainShrinkPath, line1, "utf8");
    let armLiveDrainShrink = false;
    let didLiveDrainShrink = false;
    const liveTailer = new JsonlFileTailer(liveDrainShrinkPath, {
      startFrom: "end",
      pollIntervalMs: POLL_MS,
      startOffset: handoffOffset,
      observedByteLength: handoffOffset,
      observedFingerprint: fp1,
      fsOps: {
        lstatSync: (p, opts) => {
          const st = lstatSync(p, opts);
          if (armLiveDrainShrink && !didLiveDrainShrink && Number(st.size) > handoffOffset) {
            didLiveDrainShrink = true;
            // Shrink after drain's pathStat observed line1+line2+line3, staying > handoffOffset!
            truncateSync(liveDrainShrinkPath, Buffer.byteLength(line1 + line2, "utf8"));
          }
          return st;
        },
      },
    });
    const liveLines: string[] = [];
    const liveErrors: Error[] = [];
    const stopLive = liveTailer.start(
      (l) => liveLines.push(l),
      (err) => liveErrors.push(err),
    );
    try {
      expect(liveLines).toEqual([]);
      expect(liveErrors).toEqual([]);

      armLiveDrainShrink = true;
      appendFileSync(liveDrainShrinkPath, line2 + line3, "utf8");
      await until(() => liveErrors.length >= 1, 1500);
      expect(didLiveDrainShrink).toBe(true);
      expect(liveErrors[0]).toBeInstanceOf(SourceLostError);
      expect(liveLines).toEqual([]);
    } finally {
      stopLive();
    }

    // 1d. Largest verified size from openPinnedFd() carries into initial drain(), catching shrink
    //     between constructor open and start() even while size stays > handoffOffset.
    const carryPath = join(fixture, "tailer-carry-size-shrink.jsonl");
    writeFileSync(carryPath, line1 + line2 + line3, "utf8");
    const carryTailer = new JsonlFileTailer(carryPath, {
      startFrom: "end",
      pollIntervalMs: POLL_MS,
      startOffset: handoffOffset,
      observedByteLength: handoffOffset,
      observedFingerprint: fp1,
    });
    expect(carryTailer.observedByteLength).toBe(Buffer.byteLength(line1 + line2 + line3, "utf8"));
    // Shrink back to line1 + line2 (still strictly above handoffOffset!).
    truncateSync(carryPath, Buffer.byteLength(line1 + line2, "utf8"));
    const carryLines: string[] = [];
    const carryErrors: Error[] = [];
    const stopCarry = carryTailer.start(
      (l) => carryLines.push(l),
      (err) => carryErrors.push(err),
    );
    try {
      expect(carryLines).toEqual([]);
      expect(carryErrors).toHaveLength(1);
      expect(carryErrors[0]).toBeInstanceOf(SourceLostError);
    } finally {
      stopCarry();
    }
  });

  test("Astra PR25 Finding 2: Antigravity readHistory rejects post-read shrink and carries post-read growth into watch() handoff", async () => {
    const fixture = createFixture();
    const msg1 = `${JSON.stringify({
      type: "PLANNER_RESPONSE",
      step_index: 1,
      created_at: "2026-01-01T00:00:00.000Z",
      content: "SYNTHETIC-HISTORY-ONE",
    })}\n`;
    const msg2 = `${JSON.stringify({
      type: "PLANNER_RESPONSE",
      step_index: 2,
      created_at: "2026-01-01T00:00:01.000Z",
      content: "SYNTHETIC-HISTORY-TWO",
    })}\n`;

    // 2a. Shrink after readFileSync (same inode) MUST reject readHistory() with SourceLostError.
    const shrinkAfterReadPath = join(fixture, "agy-shrink-after-read.jsonl");
    writeFileSync(shrinkAfterReadPath, msg1 + msg2, "utf8");
    let shrankAfterRead = false;
    const shrinkAdapter = new AntigravityTranscriptAdapter({
      pollIntervalMs: POLL_MS,
      fsOps: {
        readFileSync: (fd) => {
          const data = readFileSync(fd);
          if (!shrankAfterRead) {
            shrankAfterRead = true;
            truncateSync(shrinkAfterReadPath, Buffer.byteLength(msg1, "utf8"));
          }
          return data;
        },
      },
    });
    const shrinkDesc = AntigravityTranscriptAdapter.descriptorForFile(shrinkAfterReadPath);
    await expect(shrinkAdapter.readHistory(shrinkDesc)).rejects.toThrow(SourceLostError);
    expect(shrankAfterRead).toBe(true);

    // 2b. Shrink between post-read fstat and post-read checkedSource MUST also reject readHistory().
    const shrinkAfterFstatPath = join(fixture, "agy-shrink-after-fstat.jsonl");
    writeFileSync(shrinkAfterFstatPath, msg1 + msg2, "utf8");
    let fstatCalls = 0;
    let shrankAfterFstat = false;
    const shrinkFstatAdapter = new AntigravityTranscriptAdapter({
      pollIntervalMs: POLL_MS,
      fsOps: {
        fstatSync: (fd, opts) => {
          const st = fstatSync(fd, opts);
          fstatCalls += 1;
          if (fstatCalls === 2 && !shrankAfterFstat) {
            shrankAfterFstat = true;
            truncateSync(shrinkAfterFstatPath, Buffer.byteLength(msg1, "utf8"));
          }
          return st;
        },
      },
    });
    const shrinkFstatDesc = AntigravityTranscriptAdapter.descriptorForFile(shrinkAfterFstatPath);
    await expect(shrinkFstatAdapter.readHistory(shrinkFstatDesc)).rejects.toThrow(SourceLostError);
    expect(shrankAfterFstat).toBe(true);

    // 2c. Growth observed by post-read stat MUST be carried into handoff observedSize so a later
    //     shrink back to buffer.length is rejected by watch().
    const growThenShrinkPath = join(fixture, "agy-grow-then-shrink.jsonl");
    writeFileSync(growThenShrinkPath, msg1, "utf8");
    let grewAfterRead = false;
    const growShrinkAdapter = new AntigravityTranscriptAdapter({
      pollIntervalMs: POLL_MS,
      fsOps: {
        readFileSync: (fd) => {
          const data = readFileSync(fd);
          if (!grewAfterRead) {
            grewAfterRead = true;
            appendFileSync(growThenShrinkPath, msg2, "utf8");
          }
          return data;
        },
      },
    });
    const growShrinkDesc = AntigravityTranscriptAdapter.descriptorForFile(growThenShrinkPath);
    const historyEvents = await growShrinkAdapter.readHistory(growShrinkDesc);
    expect(grewAfterRead).toBe(true);
    expect(historyEvents).toMatchObject([{ kind: "message", text: "SYNTHETIC-HISTORY-ONE" }]);

    // Truncate back down to exact buffer.length (msg1 only, same inode & identical [0, msg1.length) hash).
    truncateSync(growThenShrinkPath, Buffer.byteLength(msg1, "utf8"));
    await expect(growShrinkAdapter.watch(growShrinkDesc, () => {})).rejects.toThrow(SourceLostError);

    // Positive control: without the post-read shrink, watch() succeeds and delivers msg2.
    const growControlPath = join(fixture, "agy-grow-control.jsonl");
    writeFileSync(growControlPath, msg1, "utf8");
    let grewControl = false;
    const growControlAdapter = new AntigravityTranscriptAdapter({
      pollIntervalMs: POLL_MS,
      fsOps: {
        readFileSync: (fd) => {
          const data = readFileSync(fd);
          if (!grewControl) {
            grewControl = true;
            appendFileSync(growControlPath, msg2, "utf8");
          }
          return data;
        },
      },
    });
    const growControlDesc = AntigravityTranscriptAdapter.descriptorForFile(growControlPath);
    const ctrlHist = await growControlAdapter.readHistory(growControlDesc);
    expect(ctrlHist).toMatchObject([{ kind: "message", text: "SYNTHETIC-HISTORY-ONE" }]);
    const ctrlLive: RawAgentEvent[] = [];
    const stopCtrl = await growControlAdapter.watch(growControlDesc, (ev) => ctrlLive.push(ev));
    try {
      expect(ctrlLive).toMatchObject([{ kind: "message", text: "SYNTHETIC-HISTORY-TWO" }]);
    } finally {
      stopCtrl();
    }
  });

  test("Astra PR25 Finding 4: Failed unpinned fresh watch preserves retry checkpoint and fails closed on rotation before lstat across Generic, Claude, and Codex", async () => {
    const fixture = createFixture();
    const workspaceDir = join(fixture, "repo");
    mkdirSync(workspaceDir, { recursive: true });

    const cases = [
      {
        name: "generic",
        initialLine: JSON.stringify({
          id: "gen-orig-0",
          ts: 1_700_000_000_000,
          kind: "message",
          role: "assistant",
          text: "Generic original prefix",
        }),
        startupLine: JSON.stringify({
          id: "gen-orig-1",
          ts: 1_700_000_001_000,
          kind: "message",
          role: "assistant",
          text: "Generic startup undelivered",
        }),
        replacementLine: JSON.stringify({
          id: "gen-rep-1",
          ts: 1_700_000_002_000,
          kind: "message",
          role: "assistant",
          text: "GENERIC-REPLACEMENT-MUST-NOT-SWITCH",
        }),
        expectedReplacementText: "GENERIC-REPLACEMENT-MUST-NOT-SWITCH",
        createAdapter: (fsOps: PinnedFsOps) =>
          new GenericJsonlAdapter({ pollIntervalMs: POLL_MS, fsOps }),
        createDesc: (filePath: string) => GenericJsonlAdapter.descriptorForFile(filePath),
      },
      {
        name: "claude",
        initialLine: JSON.stringify({
          type: "assistant",
          uuid: "cl-orig-0",
          timestamp: "2026-01-01T00:00:00.000Z",
          message: { role: "assistant", content: [{ type: "text", text: "Claude original prefix" }] },
        }),
        startupLine: JSON.stringify({
          type: "assistant",
          uuid: "cl-orig-1",
          timestamp: "2026-01-01T00:00:01.000Z",
          message: { role: "assistant", content: [{ type: "text", text: "Claude startup undelivered" }] },
        }),
        replacementLine: JSON.stringify({
          type: "assistant",
          uuid: "cl-rep-1",
          timestamp: "2026-01-01T00:00:02.000Z",
          message: {
            role: "assistant",
            content: [{ type: "text", text: "CLAUDE-REPLACEMENT-MUST-NOT-SWITCH" }],
          },
        }),
        expectedReplacementText: "CLAUDE-REPLACEMENT-MUST-NOT-SWITCH",
        createAdapter: (fsOps: PinnedFsOps) =>
          new ClaudeCodeAdapter({ pollIntervalMs: POLL_MS, fsOps }),
        createDesc: (filePath: string) => ClaudeCodeAdapter.descriptorForFile(filePath),
      },
      {
        name: "codex",
        initialLine: JSON.stringify({
          type: "session_meta",
          timestamp: "2026-01-01T00:00:00.000Z",
          payload: { id: "codex-orig-sess", cwd: workspaceDir },
        }),
        startupLine: JSON.stringify({
          type: "response_item",
          timestamp: "2026-01-01T00:00:01.000Z",
          payload: {
            type: "message",
            role: "assistant",
            content: [{ type: "output_text", text: "Codex startup undelivered" }],
          },
        }),
        replacementLine: JSON.stringify({
          type: "response_item",
          timestamp: "2026-01-01T00:00:02.000Z",
          payload: {
            type: "message",
            role: "assistant",
            content: [{ type: "output_text", text: "CODEX-REPLACEMENT-MUST-NOT-SWITCH" }],
          },
        }),
        expectedReplacementText: "CODEX-REPLACEMENT-MUST-NOT-SWITCH",
        createAdapter: (fsOps: PinnedFsOps) =>
          new CodexCliAdapter({ pollIntervalMs: POLL_MS, fsOps }),
        createDesc: (filePath: string) => CodexCliAdapter.descriptorForFile(filePath),
      },
    ];

    for (const c of cases) {
      const filePath = join(fixture, `f4-rotate-before-lstat-${c.name}.jsonl`);
      const replacementPath = join(fixture, `f4-rotate-before-lstat-${c.name}-rep.jsonl`);
      writeFileSync(filePath, `${c.initialLine}\n`, "utf8");
      const origStat = statSync(filePath, { bigint: true });

      let injectedStartupAppend = false;
      const adapter = c.createAdapter({
        fstatSync: (fd, opts) => {
          const st = fstatSync(fd, opts);
          if (!injectedStartupAppend) {
            injectedStartupAppend = true;
            appendFileSync(filePath, `${c.startupLine}\n`, "utf8");
          }
          return st;
        },
      });
      // Fresh unpinned descriptor (no readHistory(), no pinnedDev, no pinnedIno).
      const desc = c.createDesc(filePath);
      expect(desc.pinnedDev).toBeUndefined();
      expect(desc.pinnedIno).toBeUndefined();

      await expect(
        adapter.watch(desc, () => {
          throw new Error(`synthetic ${c.name} startup delivery failure`);
        }),
      ).rejects.toThrow(`synthetic ${c.name} startup delivery failure`);
      expect(injectedStartupAppend).toBe(true);

      // Rotate the file to a distinct larger inode BEFORE the retry's lstatSync runs.
      writeFileSync(replacementPath, `${c.initialLine}\n${c.startupLine}\n${c.replacementLine}\n`, "utf8");
      renameSync(replacementPath, filePath);
      const repStat = statSync(filePath, { bigint: true });
      expect(repStat.ino).not.toBe(origStat.ino);

      // Retry #1 without explicit repin MUST reject with SourceLostError and NOT switch to replacement.
      const retry1Events: RawAgentEvent[] = [];
      await expect(adapter.watch(desc, (ev) => retry1Events.push(ev))).rejects.toThrow(SourceLostError);
      expect(retry1Events).toEqual([]);

      // Retry #2 without explicit repin MUST STILL reject with SourceLostError (checkpoint preserved!).
      const retry2Events: RawAgentEvent[] = [];
      await expect(adapter.watch(desc, (ev) => retry2Events.push(ev))).rejects.toThrow(SourceLostError);
      expect(retry2Events).toEqual([]);

      // Positive control: explicitly repinning to the replacement inode discards the stale checkpoint
      // and allows watching the replacement file from startOffset=0.
      desc.pinnedDev = repStat.dev;
      desc.pinnedIno = repStat.ino;
      desc.startOffset = 0;
      const repEvents: RawAgentEvent[] = [];
      const stopRep = await adapter.watch(desc, (ev) => repEvents.push(ev));
      try {
        expect(repEvents.some((ev) => ev.text === c.expectedReplacementText)).toBe(true);
      } finally {
        stopRep();
      }
    }
  });

  test("Astra PR25 Finding 5: Conflicting thread identity item at position 9000 does NOT advance nextAfterPosition across ingestPage, reduceT3ThreadPage, push, and pull", async () => {
    const liveTs1 = new Date(Date.now() + 1000).toISOString();
    const liveTs2 = new Date(Date.now() + 2000).toISOString();
    const conflictingItem: T3ThreadItem = {
      ...threadItem(9000, {
        itemId: "conflict-9000",
        text: "SYNTHETIC-CONFLICTING-IDENTITY-9000",
        updatedAt: liveTs1,
      }),
      sourceThreadId: "thread-alpha",
      threadId: "thread-beta",
    };
    const validItem2 = threadItem(2, {
      itemId: "valid-2",
      text: "SYNTHETIC-VALID-POS-2",
      updatedAt: liveTs2,
    });

    // 5a. Standalone T3IngestState.ingestPage()
    const ingestState = new T3IngestState();
    const ingestRes1 = ingestState.ingestPage({
      thread: { threadId: "thread-main", title: "Main" },
      items: [conflictingItem],
      nextPosition: 1,
      hasMore: false,
    });
    expect(ingestRes1.updates).toEqual([]);
    expect(ingestRes1.nextAfterPosition).toBe(1);

    const ingestRes2 = ingestState.ingestPage({
      thread: { threadId: "thread-main", title: "Main" },
      items: [validItem2],
      nextPosition: 2,
      hasMore: false,
    });
    expect(ingestRes2.updates).toHaveLength(1);
    expect(ingestRes2.updates[0]!.text).toBe("SYNTHETIC-VALID-POS-2");
    expect(ingestRes2.nextAfterPosition).toBe(2);

    // 5b. Standalone reduceT3ThreadPage()
    const reduced1 = reduceT3ThreadPage(
      {
        thread: { threadId: "thread-main", title: "Main" },
        items: [conflictingItem],
        nextPosition: 1,
        hasMore: false,
      },
      undefined,
    );
    expect(reduced1.updates).toEqual([]);
    expect(reduced1.nextCursor.afterPosition).toBe(1);

    const reduced2 = reduceT3ThreadPage(
      {
        thread: { threadId: "thread-main", title: "Main" },
        items: [validItem2],
        nextPosition: 2,
        hasMore: false,
      },
      reduced1.nextCursor,
    );
    expect(reduced2.updates).toHaveLength(1);
    expect(reduced2.updates[0]!.event.text).toBe("SYNTHETIC-VALID-POS-2");
    expect(reduced2.nextCursor.afterPosition).toBe(2);

    // 5c. HTTP Push path (/api/host/ingest/t3 on PeekfeedSidecarServer)
    const fixture = createFixture();
    const session = new SharedStreamSession({
      redactor: new RedactionPipeline({ workspaceRoot: fixture }),
      level: "activity_plus_chat",
      admissionMode: "auto",
      sessionTitle: "T3 push conflict test",
      agent: "t3-code",
    });
    const sidecar = new PeekfeedSidecarServer({
      session,
      host: "127.0.0.1",
      port: 0,
      t3ThreadId: "thread-main",
    });
    const { localUrl } = await sidecar.start();
    try {
      const hostHeaders = {
        Authorization: `Bearer ${sidecar.hostToken}`,
        "Content-Type": "application/json",
      };
      const pushRes1 = await fetch(`${localUrl}/api/host/ingest/t3`, {
        method: "POST",
        headers: hostHeaders,
        body: JSON.stringify({
          thread: { threadId: "thread-main", title: "Main" },
          items: [conflictingItem],
          nextPosition: 1,
          hasMore: false,
        }),
      });
      expect(pushRes1.status).toBe(200);
      const pushBody1 = (await pushRes1.json()) as { accepted: number; nextAfterPosition: number };
      expect(pushBody1.accepted).toBe(0);
      expect(pushBody1.nextAfterPosition).toBe(1);

      const pushRes2 = await fetch(`${localUrl}/api/host/ingest/t3`, {
        method: "POST",
        headers: hostHeaders,
        body: JSON.stringify({
          thread: { threadId: "thread-main", title: "Main" },
          items: [validItem2],
          nextPosition: 2,
          hasMore: false,
        }),
      });
      expect(pushRes2.status).toBe(200);
      const pushBody2 = (await pushRes2.json()) as { accepted: number; nextAfterPosition: number };
      expect(pushBody2.accepted).toBe(1);
      expect(pushBody2.nextAfterPosition).toBe(2);
    } finally {
      await sidecar.close();
    }

    // 5d. Pull path (T3ThreadAdapter watch polling)
    const seenAfterPositions: number[] = [];
    let pollStep = 0;
    const fetcher: T3ThreadFetcher = async ({ afterPosition }) => {
      seenAfterPositions.push(afterPosition);
      pollStep += 1;
      if (pollStep === 1) {
        return {
          thread: { threadId: "thread-main", title: "Main" },
          items: [threadItem(1, { itemId: "hist-1", text: "SYNTHETIC-HIST-1" })],
          nextPosition: 1,
          hasMore: false,
        };
      }
      if (pollStep === 2) {
        return {
          thread: { threadId: "thread-main", title: "Main" },
          items: [conflictingItem],
          nextPosition: 1,
          hasMore: false,
        };
      }
      return {
        thread: { threadId: "thread-main", title: "Main" },
        items: afterPosition < 2 ? [validItem2] : [],
        nextPosition: Math.max(afterPosition, 2),
        hasMore: false,
      };
    };

    const pullAdapter = new T3ThreadAdapter({
      threadId: "thread-main",
      fetcher,
      pollIntervalMs: POLL_MS,
    });
    const [desc] = await pullAdapter.discoverSessions();
    expect(desc).toBeDefined();
    const hist = await pullAdapter.readHistory(desc!);
    expect(hist).toMatchObject([{ text: "SYNTHETIC-HIST-1" }]);

    const pullEvents: RawAgentEvent[] = [];
    const pullErrors: Error[] = [];
    const stopPull = await pullAdapter.watch(
      desc!,
      (ev) => pullEvents.push(ev),
      (err) => pullErrors.push(err),
    );
    try {
      await until(() => pullEvents.length >= 1, 1500);
      expect(pullErrors).toEqual([]);
      // Poll 1: -1 (readHistory), Poll 2: 1 (gets conflict@9000), Poll 3: MUST STILL BE 1 (NOT 9000)!
      expect(seenAfterPositions[0]).toBe(-1);
      expect(seenAfterPositions[1]).toBe(1);
      expect(seenAfterPositions[2]).toBe(1);
      expect(pullEvents).toMatchObject([{ text: "SYNTHETIC-VALID-POS-2" }]);
    } finally {
      await stopPull();
    }
  });

  test("Astra PR25 Re-Review Finding 1: Antigravity checkedSource() rejects shrink between its two lstat samples and preserves growth from the second sample in handoff", async () => {
    const fixture = createFixture();
    const brainDir = join(fixture, "brain-checked-source");
    mkdirSync(brainDir, { recursive: true });

    const line1 = `${JSON.stringify({
      type: "PLANNER_RESPONSE",
      step_index: 1,
      created_at: "2026-01-01T00:00:01.000Z",
      content: "SYNTHETIC-CHECKED-SOURCE-ONE",
    })}\n`;
    const line2 = `${JSON.stringify({
      type: "PLANNER_RESPONSE",
      step_index: 2,
      created_at: "2026-01-01T00:00:02.000Z",
      content: "SYNTHETIC-CHECKED-SOURCE-TWO",
    })}\n`;

    // 1a. Shrink between the two lstatSync samples inside checkedSource() MUST reject with SourceLostError.
    const shrinkPath = join(brainDir, "shrink-between-lstats.jsonl");
    writeFileSync(shrinkPath, line1 + line2, "utf8");
    const shrinkInitialSize = statSync(shrinkPath).size;
    let transcriptLstatCount = 0;
    const shrinkAdapter = new AntigravityTranscriptAdapter({
      brainDir,
      pollIntervalMs: POLL_MS,
      fsOps: {
        lstatSync: (p, opts) => {
          const st = lstatSync(p, opts);
          if (p === shrinkPath) {
            transcriptLstatCount += 1;
            if (transcriptLstatCount === 1) {
              // Mutate in-place (same inode) after first lstat sample so the second lstat sees a smaller size.
              truncateSync(shrinkPath, Buffer.byteLength(line1));
            }
          }
          return st;
        },
      },
    });
    const shrinkDesc = AntigravityTranscriptAdapter.descriptorForFile(shrinkPath);
    expect(Buffer.byteLength(line1)).toBeLessThan(shrinkInitialSize);
    await expect(shrinkAdapter.readHistory(shrinkDesc)).rejects.toThrow(SourceLostError);
    expect(transcriptLstatCount).toBe(2);

    // 1b. Growth observed in the second lstatSync sample of post-read checkedSource() MUST be
    // preserved in the handoff so truncating back to the first sample size rejects watch().
    const growPath = join(brainDir, "grow-second-lstat.jsonl");
    writeFileSync(growPath, line1, "utf8");
    const sizeBeforeGrow = statSync(growPath).size;
    let growLstatCalls = 0;
    let injectedGrowth = false;
    const growAdapter = new AntigravityTranscriptAdapter({
      brainDir,
      pollIntervalMs: POLL_MS,
      fsOps: {
        lstatSync: (p, opts) => {
          const st = lstatSync(p, opts);
          if (p === growPath) {
            growLstatCalls += 1;
            // Calls 1 & 2 are the initial checkedSource() before open;
            // Call 3 is the FIRST lstat of post-read checkedSource(), Call 4 is its SECOND lstat.
            if (growLstatCalls === 3 && !injectedGrowth) {
              injectedGrowth = true;
              appendFileSync(growPath, line2, "utf8");
            }
          }
          return st;
        },
      },
    });
    const growDesc = AntigravityTranscriptAdapter.descriptorForFile(growPath);
    const historyEvents = await growAdapter.readHistory(growDesc);
    expect(injectedGrowth).toBe(true);
    expect(growLstatCalls).toBe(4);
    expect(historyEvents).toMatchObject([{ kind: "message", text: "SYNTHETIC-CHECKED-SOURCE-ONE" }]);

    // Truncate in-place back to the first sample's size (which equals the handoff offset):
    // watch() MUST reject with SourceLostError because the larger second-sample size was preserved.
    truncateSync(growPath, sizeBeforeGrow);
    await expect(growAdapter.watch(growDesc, () => {})).rejects.toThrow(SourceLostError);
  });

  test("Astra PR25 Re-Review Finding 2: Growth seen during captureCheckpointFingerprint() is persisted in retry checkpoint and rejects truncation back to drained offset across all 4 file adapters", async () => {
    const fixture = createFixture();
    const workspaceDir = join(fixture, "repo");
    const brainDir = join(fixture, "brain");
    mkdirSync(workspaceDir, { recursive: true });
    mkdirSync(brainDir, { recursive: true });

    const cases = [
      {
        name: "generic",
        dir: fixture,
        line1: JSON.stringify({
          id: "g-1",
          ts: 1_700_000_000_000,
          kind: "message",
          role: "assistant",
          text: "SYNTHETIC-GENERIC-1",
        }),
        line2: JSON.stringify({
          id: "g-2",
          ts: 1_700_000_001_000,
          kind: "message",
          role: "assistant",
          text: "SYNTHETIC-GENERIC-2",
        }),
        line3: JSON.stringify({
          id: "g-3",
          ts: 1_700_000_002_000,
          kind: "message",
          role: "assistant",
          text: "SYNTHETIC-GENERIC-3-GROWTH",
        }),
        createAdapter: () => new GenericJsonlAdapter({ pollIntervalMs: POLL_MS }),
        createDesc: (filePath: string) => GenericJsonlAdapter.descriptorForFile(filePath),
      },
      {
        name: "claude",
        dir: fixture,
        line1: JSON.stringify({
          type: "assistant",
          uuid: "cl-1",
          timestamp: "2026-01-01T00:00:00.000Z",
          message: { role: "assistant", content: [{ type: "text", text: "SYNTHETIC-CLAUDE-1" }] },
        }),
        line2: JSON.stringify({
          type: "assistant",
          uuid: "cl-2",
          timestamp: "2026-01-01T00:00:01.000Z",
          message: { role: "assistant", content: [{ type: "text", text: "SYNTHETIC-CLAUDE-2" }] },
        }),
        line3: JSON.stringify({
          type: "assistant",
          uuid: "cl-3",
          timestamp: "2026-01-01T00:00:02.000Z",
          message: {
            role: "assistant",
            content: [{ type: "text", text: "SYNTHETIC-CLAUDE-3-GROWTH" }],
          },
        }),
        createAdapter: () => new ClaudeCodeAdapter({ pollIntervalMs: POLL_MS }),
        createDesc: (filePath: string) => ClaudeCodeAdapter.descriptorForFile(filePath),
      },
      {
        name: "codex",
        dir: fixture,
        line1: JSON.stringify({
          type: "session_meta",
          timestamp: "2026-01-01T00:00:00.000Z",
          payload: { id: "cx-sess-growth", cwd: workspaceDir },
        }),
        line2: JSON.stringify({
          type: "response_item",
          timestamp: "2026-01-01T00:00:01.000Z",
          payload: {
            type: "message",
            role: "assistant",
            content: [{ type: "output_text", text: "SYNTHETIC-CODEX-2" }],
          },
        }),
        line3: JSON.stringify({
          type: "response_item",
          timestamp: "2026-01-01T00:00:02.000Z",
          payload: {
            type: "message",
            role: "assistant",
            content: [{ type: "output_text", text: "SYNTHETIC-CODEX-3-GROWTH" }],
          },
        }),
        createAdapter: () => new CodexCliAdapter({ pollIntervalMs: POLL_MS }),
        createDesc: (filePath: string) => CodexCliAdapter.descriptorForFile(filePath),
      },
      {
        name: "antigravity",
        dir: brainDir,
        line1: JSON.stringify({
          type: "PLANNER_RESPONSE",
          step_index: 1,
          created_at: "2026-01-01T00:00:00.000Z",
          content: "SYNTHETIC-AGY-1",
        }),
        line2: JSON.stringify({
          type: "PLANNER_RESPONSE",
          step_index: 2,
          created_at: "2026-01-01T00:00:01.000Z",
          content: "SYNTHETIC-AGY-2",
        }),
        line3: JSON.stringify({
          type: "PLANNER_RESPONSE",
          step_index: 3,
          created_at: "2026-01-01T00:00:02.000Z",
          content: "SYNTHETIC-AGY-3-GROWTH",
        }),
        createAdapter: () => new AntigravityTranscriptAdapter({ brainDir, pollIntervalMs: POLL_MS }),
        createDesc: (filePath: string) => AntigravityTranscriptAdapter.descriptorForFile(filePath),
      },
    ];

    for (const c of cases) {
      const filePath = join(c.dir, `checkpoint-growth-${c.name}.jsonl`);
      writeFileSync(filePath, `${c.line1}\n`, "utf8");
      const adapter = c.createAdapter();
      const desc = c.createDesc(filePath);
      await adapter.readHistory(desc);

      // Append line2 so initial drain delivers an event and sets drainedOffset = sizeAfterLine2.
      appendFileSync(filePath, `${c.line2}\n`, "utf8");
      const drainedSize = statSync(filePath).size;
      const origIno = statSync(filePath, { bigint: true }).ino;

      // During initial event delivery (AFTER initial drain and BEFORE captureCheckpointFingerprint),
      // append line3 so captureCheckpointFingerprint()'s fstat observes growth, then fail delivery
      // to force saving a retry checkpoint.
      let grewBeforeCheckpoint = false;
      await expect(
        adapter.watch(desc, () => {
          if (!grewBeforeCheckpoint) {
            grewBeforeCheckpoint = true;
            appendFileSync(filePath, `${c.line3}\n`, "utf8");
          }
          throw new Error(`synthetic ${c.name} transient delivery failure`);
        }),
      ).rejects.toThrow(`synthetic ${c.name} transient delivery failure`);
      expect(grewBeforeCheckpoint).toBe(true);
      expect(statSync(filePath).size).toBeGreaterThan(drainedSize);

      // Truncate in-place back to the drained offset (same inode, intact [0, drainedSize) digest).
      truncateSync(filePath, drainedSize);
      expect(statSync(filePath, { bigint: true }).ino).toBe(origIno);
      expect(statSync(filePath).size).toBe(drainedSize);

      // Retry MUST fail closed with SourceLostError because growth observed during
      // captureCheckpointFingerprint() was persisted into the retry checkpoint.
      const retryEvents: RawAgentEvent[] = [];
      await expect(adapter.watch(desc, (ev) => retryEvents.push(ev))).rejects.toThrow(
        SourceLostError,
      );
      expect(retryEvents).toEqual([]);
    }
  });

  test("Astra PR25 Re-Review Finding 4: Antigravity final startup check and live per-line validation propagate growth into active tailer monotonic size", async () => {
    const fixture = createFixture();
    const brainDir = join(fixture, "brain-tailer-monotonic");
    mkdirSync(brainDir, { recursive: true });

    const mkRecord = (idx: number, content: string) =>
      `${JSON.stringify({
        type: "PLANNER_RESPONSE",
        step_index: idx,
        created_at: new Date(1_700_000_000_000 + idx * 1000).toISOString(),
        content,
      })}\n`;

    // 4a. Growth observed in Antigravity's final startup checkedSource() MUST raise the running
    // tailer's monotonic observed size so a subsequent shrink back to the drained offset raises SourceLostError.
    const startupPath = join(brainDir, "final-startup-growth.jsonl");
    writeFileSync(startupPath, mkRecord(1, "SYNTHETIC-STARTUP-HIST-1"), "utf8");
    const sizeAfterHist = statSync(startupPath).size;
    let startupFstatCount = 0;
    let injectedFinalStartupGrowth = false;
    const startupAdapter = new AntigravityTranscriptAdapter({
      brainDir,
      pollIntervalMs: POLL_MS,
      fsOps: {
        lstatSync: (p, opts) => {
          // openPinnedFd calls fstatSync (#1, and #2 for postVerifyStat when fingerprint exists),
          // drain() calls fstatSync (#3, and #4 for postVerifyStat when fdSize === offset).
          // After drain() finishes, the final startup checkedSource() calls lstatSync on startupPath.
          if (p === startupPath && startupFstatCount >= 4 && !injectedFinalStartupGrowth) {
            injectedFinalStartupGrowth = true;
            appendFileSync(startupPath, mkRecord(2, "SYNTHETIC-STARTUP-GROWTH-2"), "utf8");
          }
          return lstatSync(p, opts);
        },
        fstatSync: (fd, opts) => {
          startupFstatCount += 1;
          return fstatSync(fd, opts);
        },
      },
    });
    const startupDesc = AntigravityTranscriptAdapter.descriptorForFile(startupPath);
    await startupAdapter.readHistory(startupDesc);
    startupFstatCount = 0;
    injectedFinalStartupGrowth = false;

    const startupErrors: Error[] = [];
    const stopStartup = await startupAdapter.watch(
      startupDesc,
      () => {},
      (err) => startupErrors.push(err),
    );
    try {
      expect(injectedFinalStartupGrowth).toBe(true);
      expect(statSync(startupPath).size).toBeGreaterThan(sizeAfterHist);
      // Shrink back to sizeAfterHist (=== tailer.offset before the growth) before the next poll.
      truncateSync(startupPath, sizeAfterHist);
      await until(() => startupErrors.length >= 1, 1500);
      expect(startupErrors[0]).toBeInstanceOf(SourceLostError);
    } finally {
      stopStartup();
    }

    // 4b. Growth observed during live per-line checkedSource() validation MUST also raise the active
    // tailer's monotonic size so a shrink back to the live drained offset raises SourceLostError.
    const livePath = join(brainDir, "live-per-line-growth.jsonl");
    const liveRec1 = mkRecord(1, "SYNTHETIC-LIVE-HIST-1");
    const liveRec2 = mkRecord(2, "SYNTHETIC-LIVE-2");
    writeFileSync(livePath, liveRec1, "utf8");
    const liveDrainedSize = Buffer.byteLength(liveRec1) + Buffer.byteLength(liveRec2);
    let armedPerLineGrowth = false;
    let seenLiveDrainLstat = false;
    let injectedPerLineGrowth = false;
    const liveAdapter = new AntigravityTranscriptAdapter({
      brainDir,
      pollIntervalMs: POLL_MS,
      fsOps: {
        lstatSync: (p, opts) => {
          if (p === livePath && armedPerLineGrowth && !injectedPerLineGrowth) {
            // Skip the tailer's own drain() lstatSync (size === liveDrainedSize), then trigger on the
            // per-line checkedSource() lstatSync inside onLine right after drain() finishes reading.
            const cur = lstatSync(p, opts);
            if (Number(cur.size) === liveDrainedSize) {
              if (seenLiveDrainLstat) {
                injectedPerLineGrowth = true;
                appendFileSync(livePath, mkRecord(3, "SYNTHETIC-LIVE-GROWTH-3"), "utf8");
                return lstatSync(p, opts);
              }
              seenLiveDrainLstat = true;
            }
            return cur;
          }
          return lstatSync(p, opts);
        },
      },
    });
    const liveDesc = AntigravityTranscriptAdapter.descriptorForFile(livePath);
    await liveAdapter.readHistory(liveDesc);

    const liveEvents: RawAgentEvent[] = [];
    const liveErrors: Error[] = [];
    const stopLive = await liveAdapter.watch(
      liveDesc,
      (ev) => {
        liveEvents.push(ev);
        if (ev.text === "SYNTHETIC-LIVE-2") {
          // Per-line validation already observed growth from record 3 and updated tailer.observedSize.
          // Truncate back to liveDrainedSize (=== tailer.offset) before the next poll.
          expect(injectedPerLineGrowth).toBe(true);
          truncateSync(livePath, liveDrainedSize);
        }
      },
      (err) => liveErrors.push(err),
    );
    try {
      armedPerLineGrowth = true;
      appendFileSync(livePath, liveRec2, "utf8");

      await until(() => liveErrors.length >= 1, 1500);
      expect(liveEvents.some((ev) => ev.text === "SYNTHETIC-LIVE-2")).toBe(true);
      expect(liveErrors[0]).toBeInstanceOf(SourceLostError);
    } finally {
      stopLive();
    }
  });

  test("Astra PR25 T3 Hydration Finding 1: truncated file_change hydrates continuation to validate all paths and fails closed when incomplete or over cap", async () => {
    const allowedPrefixPatch = [
      "diff --git a/src/allowed.ts b/src/allowed.ts",
      "--- a/src/allowed.ts",
      "+++ b/src/allowed.ts",
      "@@ -1 +1 @@",
      "-export const ok = 1;",
      "+export const ok = 2;",
      "",
    ].join("\n");

    const blockedContinuationPatch = [
      "diff --git a/.env b/.env",
      "--- a/.env",
      "+++ b/.env",
      "@@ -1 +1 @@",
      "-DUMMY_KEY=old",
      "+DUMMY_KEY=new",
    ].join("\n");

    const splitBoundaryBase = `${allowedPrefixPatch}diff --git a/.e`;
    const splitBoundaryCont = [
      "nv b/.env",
      "--- a/.env",
      "+++ b/.env",
      "@@ -1 +1 @@",
      "-DUMMY_KEY=old",
      "+DUMMY_KEY=new",
    ].join("\n");

    const allowedSecondPatch = [
      "diff --git a/src/second.ts b/src/second.ts",
      "--- a/src/second.ts",
      "+++ b/src/second.ts",
      "@@ -1 +1 @@",
      "-export const two = 1;",
      "+export const two = 2;",
    ].join("\n");

    const outOfScopeSecondPatch = [
      "diff --git a/private/outside.ts b/private/outside.ts",
      "--- a/private/outside.ts",
      "+++ b/private/outside.ts",
      "@@ -1 +1 @@",
      "-export const priv = 1;",
      "+export const priv = 2;",
    ].join("\n");

    // 1. Multi-file truncated file_change items:
    //    - fc-blocked-in-cont: second (blocked .env) header lives in continuation -> MUST BE DROPPED!
    //    - fc-blocked-split: blocked .env header is split across chunk boundary -> MUST BE DROPPED!
    //    - fc-allowed-multi: both files allowed -> hydrated and emitted with extraPaths!
    //    - fc-out-of-scope-cont: continuation touches private/outside.ts -> extraPaths populated so ScopeFilter drops it!
    const hydrationAdapter = new T3ThreadAdapter({
      threadId: "synthetic-fc-hydration",
      fetcher: async (req) => {
        if (req.itemId === "fc-blocked-in-cont") {
          return {
            threadId: "synthetic-fc-hydration",
            items: [
              threadItem(1, {
                itemId: "fc-blocked-in-cont",
                type: "file_change",
                status: "completed",
                text: blockedContinuationPatch,
                textTruncated: false,
                nextTextOffset: null,
              }),
            ],
            hasMore: false,
            nextPosition: null,
          };
        }
        if (req.itemId === "fc-blocked-split") {
          return {
            threadId: "synthetic-fc-hydration",
            items: [
              threadItem(2, {
                itemId: "fc-blocked-split",
                type: "file_change",
                status: "completed",
                text: splitBoundaryCont,
                textTruncated: false,
                nextTextOffset: null,
              }),
            ],
            hasMore: false,
            nextPosition: null,
          };
        }
        if (req.itemId === "fc-allowed-multi") {
          return {
            threadId: "synthetic-fc-hydration",
            items: [
              threadItem(3, {
                itemId: "fc-allowed-multi",
                type: "file_change",
                status: "completed",
                text: allowedSecondPatch,
                textTruncated: false,
                nextTextOffset: null,
              }),
            ],
            hasMore: false,
            nextPosition: null,
          };
        }
        if (req.itemId === "fc-out-of-scope-cont") {
          return {
            threadId: "synthetic-fc-hydration",
            items: [
              threadItem(4, {
                itemId: "fc-out-of-scope-cont",
                type: "file_change",
                status: "completed",
                text: outOfScopeSecondPatch,
                textTruncated: false,
                nextTextOffset: null,
              }),
            ],
            hasMore: false,
            nextPosition: null,
          };
        }
        return {
          threadId: "synthetic-fc-hydration",
          items: [
            threadItem(1, {
              itemId: "fc-blocked-in-cont",
              type: "file_change",
              status: "completed",
              filePath: "src/allowed.ts",
              text: allowedPrefixPatch,
              textTruncated: true,
              nextTextOffset: allowedPrefixPatch.length,
            }),
            threadItem(2, {
              itemId: "fc-blocked-split",
              type: "file_change",
              status: "completed",
              filePath: "src/allowed.ts",
              text: splitBoundaryBase,
              textTruncated: true,
              nextTextOffset: splitBoundaryBase.length,
            }),
            threadItem(3, {
              itemId: "fc-allowed-multi",
              type: "file_change",
              status: "completed",
              filePath: "src/allowed.ts",
              text: allowedPrefixPatch,
              textTruncated: true,
              nextTextOffset: allowedPrefixPatch.length,
            }),
            threadItem(4, {
              itemId: "fc-out-of-scope-cont",
              type: "file_change",
              status: "completed",
              filePath: "src/allowed.ts",
              text: allowedPrefixPatch,
              textTruncated: true,
              nextTextOffset: allowedPrefixPatch.length,
            }),
          ],
          hasMore: false,
          nextPosition: 4,
        };
      },
    });
    const [hydrationSession] = await hydrationAdapter.discoverSessions();
    const hydrationHistory = await hydrationAdapter.readHistory(hydrationSession!);
    expect(hydrationHistory.map((ev) => ev.id)).toEqual(["fc-allowed-multi", "fc-out-of-scope-cont"]);

    const allowedMulti = hydrationHistory[0]!;
    expect(allowedMulti.kind).toBe("file_change");
    if (allowedMulti.kind === "file_change") {
      expect(allowedMulti.filePath).toBe("src/allowed.ts");
      expect(allowedMulti.context?.extraPaths).toContain("src/second.ts");
      expect(allowedMulti.diffPatch).toBe(allowedPrefixPatch + allowedSecondPatch);
    }

    const outOfScopeEvent = hydrationHistory[1]!;
    expect(outOfScopeEvent.kind).toBe("file_change");
    if (outOfScopeEvent.kind === "file_change") {
      expect(outOfScopeEvent.context?.extraPaths).toContain("private/outside.ts");
    }
    const customDenyPipeline = new RedactionPipeline({
      blocklist: { extraDenyPatterns: ["private/**"] },
    });
    expect(customDenyPipeline.project(allowedMulti, 1).status).toBe("emitted");
    expect(customDenyPipeline.project(outOfScopeEvent, 2)).toEqual({
      status: "dropped",
      reason: "blocked_path",
    });

    // 2. Fail closed when file_change continuation fails (missing item or non-advancing offset),
    //    exceeds MAX_HYDRATION_TOTAL_BYTES, or lacks a continuation offset across all entrypoints.
    const truncatedDirect = threadItem(10, {
      itemId: "fc-trunc-direct",
      type: "file_change",
      status: "completed",
      filePath: "src/allowed.ts",
      text: allowedPrefixPatch,
      textTruncated: true,
      nextTextOffset: null,
    });
    expect(parseT3ThreadItems([truncatedDirect])).toEqual([]);
    const reducedTruncFc = reduceT3ThreadPage(
      { items: [truncatedDirect], hasMore: false, nextPosition: 10 },
      undefined,
      { threadId: "synthetic-fc-direct" },
    );
    expect(reducedTruncFc.updates).toEqual([]);
    expect(reducedTruncFc.truncatedItemIds).toEqual(["fc-trunc-direct"]);
    expect(reducedTruncFc.nextCursor.afterPosition).toBe(9);

    const ingestTruncFc = new T3IngestState().ingestPage({
      thread: { threadId: "synthetic-fc-direct" },
      items: [truncatedDirect],
      hasMore: false,
      nextPosition: 10,
    });
    expect(ingestTruncFc.updates).toEqual([]);
    expect(ingestTruncFc.truncatedItemIds).toEqual(["fc-trunc-direct"]);
    expect(ingestTruncFc.nextAfterPosition).toBe(9);

    // 2a. Missing continuation / non-advancing offset fails closed on poll 1 without emitting prefix.
    let failPolls = 0;
    const failContinuationAdapter = new T3ThreadAdapter({
      threadId: "synthetic-fc-fail-cont",
      pollIntervalMs: POLL_MS,
      fetcher: async (req) => {
        if (req.itemId === "fc-missing-cont") {
          // Poll 1: missing continuation item; Poll 2: completes with blocked .env header!
          if (failPolls === 1) {
            return {
              threadId: "synthetic-fc-fail-cont",
              items: [],
              hasMore: false,
              nextPosition: null,
            };
          }
          return {
            threadId: "synthetic-fc-fail-cont",
            items: [
              threadItem(1, {
                itemId: "fc-missing-cont",
                type: "file_change",
                status: "completed",
                text: blockedContinuationPatch,
                textTruncated: false,
                nextTextOffset: null,
              }),
            ],
            hasMore: false,
            nextPosition: null,
          };
        }
        if (req.itemId === "fc-non-advancing") {
          return {
            threadId: "synthetic-fc-fail-cont",
            items: [
              threadItem(2, {
                itemId: "fc-non-advancing",
                type: "file_change",
                status: "completed",
                text: "+extra",
                textTruncated: true,
                nextTextOffset: allowedPrefixPatch.length, // does NOT advance!
              }),
            ],
            hasMore: false,
            nextPosition: null,
          };
        }
        failPolls += 1;
        const after = req.afterPosition ?? -1;
        const pageItems: T3ThreadItem[] = [
          threadItem(1, {
            itemId: "fc-missing-cont",
            type: "file_change",
            status: "completed",
            filePath: "src/allowed.ts",
            text: allowedPrefixPatch,
            textTruncated: true,
            nextTextOffset: allowedPrefixPatch.length,
          }),
          threadItem(2, {
            itemId: "fc-non-advancing",
            type: "file_change",
            status: "completed",
            filePath: "src/allowed.ts",
            text: allowedPrefixPatch,
            textTruncated: true,
            nextTextOffset: allowedPrefixPatch.length,
          }),
          threadItem(3, {
            itemId: "fc-no-offset",
            type: "file_change",
            status: "completed",
            filePath: "src/allowed.ts",
            text: allowedPrefixPatch,
            textTruncated: true,
            nextTextOffset: null,
          }),
        ].filter((it) => it.position > after);
        return {
          threadId: "synthetic-fc-fail-cont",
          items: pageItems,
          hasMore: false,
          nextPosition: pageItems.at(-1)?.position ?? null,
        };
      },
    });
    const [failSession] = await failContinuationAdapter.discoverSessions();
    expect(await failContinuationAdapter.readHistory(failSession!)).toEqual([]);

    // 2b. Exceeding MAX_HYDRATION_TOTAL_BYTES fails closed (drops file_change completely) and
    //     settles without pinning the cursor or re-fetching on subsequent polls.
    const hugePadding = `+${"a".repeat(MAX_HYDRATION_TOTAL_BYTES)}\n`;
    let overCapPolls = 0;
    let overCapContCalls = 0;
    const overCapAfterPositions: number[] = [];
    const overCapFcAdapter = new T3ThreadAdapter({
      threadId: "synthetic-fc-over-cap",
      pollIntervalMs: POLL_MS,
      fetcher: async (req) => {
        if (req.itemId === "fc-over-cap") {
          overCapContCalls += 1;
          return {
            threadId: "synthetic-fc-over-cap",
            items: [
              threadItem(2, {
                itemId: "fc-over-cap",
                type: "file_change",
                status: "completed",
                text: hugePadding + blockedContinuationPatch,
                textTruncated: false,
                nextTextOffset: null,
              }),
            ],
            hasMore: false,
            nextPosition: null,
          };
        }
        overCapPolls += 1;
        const after = req.afterPosition ?? -1;
        overCapAfterPositions.push(after);
        const all: T3ThreadItem[] = [
          threadItem(1, {
            itemId: "pin-running-fc",
            type: "assistant_message",
            status: overCapPolls <= 2 ? "running" : "completed",
            text: overCapPolls <= 2 ? "Running..." : "Done",
          }),
          threadItem(2, {
            itemId: "fc-over-cap",
            type: "file_change",
            status: "completed",
            filePath: "src/allowed.ts",
            text: allowedPrefixPatch,
            textTruncated: true,
            nextTextOffset: allowedPrefixPatch.length,
          }),
        ].filter((it) => it.position > after);
        return {
          threadId: "synthetic-fc-over-cap",
          items: all,
          hasMore: false,
          nextPosition: all.at(-1)?.position ?? null,
        };
      },
    });
    const [overCapFcSession] = await overCapFcAdapter.discoverSessions();
    const overCapFcHistory = await overCapFcAdapter.readHistory(overCapFcSession!);
    expect(overCapFcHistory.map((ev) => ev.id)).toEqual(["pin-running-fc"]);
    expect(overCapContCalls).toBe(1);

    const overCapLive: RawAgentEvent[] = [];
    const overCapErrors: Error[] = [];
    const stopOverCap = await overCapFcAdapter.watch(
      overCapFcSession!,
      (ev) => overCapLive.push(ev),
      (err) => overCapErrors.push(err),
    );
    try {
      await until(() => overCapPolls >= 4 && overCapLive.length >= 1);
      await new Promise((resolve) => setTimeout(resolve, 35));
      expect(overCapErrors).toEqual([]);
      expect(overCapContCalls).toBe(1);
      expect(overCapAfterPositions.slice(0, 4)).toEqual([-1, 0, 0, 2]);
      expect(overCapLive).toHaveLength(1);
      expect(overCapLive[0]).toMatchObject({ id: "pin-running-fc", text: "Done" });
    } finally {
      stopOverCap();
    }

    // 2c. Multi-poll file_change (> MAX_TEXT_CONTINUATION_PAGES) does NOT emit unverified partial
    //     prefix on poll 1; poll 2 finishes page 33 and drops if page 33 touches a blocked file.
    const totalFcPages = MAX_TEXT_CONTINUATION_PAGES + 1;
    const fcBase = allowedPrefixPatch;
    const fcChunks = Array.from({ length: totalFcPages }, (_, idx) =>
      idx === totalFcPages - 1 ? blockedContinuationPatch : `+line_${idx}\n`,
    );
    const fcOffsets: number[] = [fcBase.length];
    for (const c of fcChunks) {
      fcOffsets.push(fcOffsets.at(-1)! + c.length);
    }
    let multiPollFcPages = 0;
    const multiPollAfter: number[] = [];
    const multiPollFcAdapter = new T3ThreadAdapter({
      threadId: "synthetic-fc-33-pages",
      pollIntervalMs: POLL_MS,
      fetcher: async (req) => {
        if (req.itemId === "fc-33-blocked") {
          const idx = fcOffsets.indexOf(req.textOffset ?? -1);
          const isLast = idx === totalFcPages - 1;
          return {
            threadId: "synthetic-fc-33-pages",
            items: [
              threadItem(1, {
                itemId: "fc-33-blocked",
                type: "file_change",
                status: "completed",
                text: fcChunks[idx]!,
                textTruncated: !isLast,
                nextTextOffset: isLast ? null : fcOffsets[idx + 1]!,
              }),
            ],
            hasMore: false,
            nextPosition: null,
          };
        }
        multiPollFcPages += 1;
        const after = req.afterPosition ?? -1;
        multiPollAfter.push(after);
        const all: T3ThreadItem[] = [
          threadItem(1, {
            itemId: "fc-33-blocked",
            type: "file_change",
            status: "completed",
            filePath: "src/allowed.ts",
            text: fcBase,
            textTruncated: true,
            nextTextOffset: fcBase.length,
          }),
          ...(multiPollFcPages >= 2
            ? [
                threadItem(2, {
                  itemId: "msg-after-fc33",
                  type: "assistant_message",
                  status: "completed",
                  text: "After multi-poll blocked file change",
                }),
              ]
            : []),
        ].filter((it) => it.position > after);
        return {
          threadId: "synthetic-fc-33-pages",
          items: all,
          hasMore: false,
          nextPosition: all.at(-1)?.position ?? null,
        };
      },
    });
    const [multiPollFcSession] = await multiPollFcAdapter.discoverSessions();
    // Poll 1: 32 pages fetched, still truncated -> MUST NOT emit partial file_change!
    expect(await multiPollFcAdapter.readHistory(multiPollFcSession!)).toEqual([]);

    const multiPollLive: RawAgentEvent[] = [];
    const stopMultiPollFc = await multiPollFcAdapter.watch(
      multiPollFcSession!,
      (ev) => multiPollLive.push(ev),
    );
    try {
      await until(() => multiPollFcPages >= 3 && multiPollLive.length >= 1);
      await new Promise((resolve) => setTimeout(resolve, 35));
      // Poll 2 completes page 33 (which names .env -> dropped!) and emits only msg-after-fc33.
      expect(multiPollAfter.slice(0, 3)).toEqual([-1, 0, 2]);
      expect(multiPollLive).toHaveLength(1);
      expect(multiPollLive[0]).toMatchObject({ id: "msg-after-fc33" });
    } finally {
      stopMultiPollFc();
    }
  });

  test("Astra PR25 T3 Hydration Finding 2: over-cap hydrated message never leaks an env literal straddling the 2 MiB cap through RedactionPipeline or SharedStreamSession", async () => {
    const secretAtOldSlice = "SYNTHETIC_ENV_STRADDLE_OLD_SLICE_9876543210";
    const secretAt2MiB = "SYNTHETIC_ENV_STRADDLE_EXACT_2MIB_1234567890";
    const secretInExactComplete = "SYNTHETIC_ENV_COMPLETE_AT_TAIL_555566667777";
    const envLiterals = [secretAtOldSlice, secretAt2MiB, secretInExactComplete];

    const basePrefix = "PREFIX:";
    // Place secretAtOldSlice straddling (2 MiB - 46) AND secretAt2MiB straddling exact 2 MiB!
    const oldSliceOffset = MAX_HYDRATION_TOTAL_BYTES - 46 - Math.floor(secretAtOldSlice.length / 2);
    const padBeforeOld = "p".repeat(oldSliceOffset - basePrefix.length);
    const posAfterOld = basePrefix.length + padBeforeOld.length + secretAtOldSlice.length;
    const exact2MiBOffset = MAX_HYDRATION_TOTAL_BYTES - Math.floor(secretAt2MiB.length / 2);
    const padBetween = "q".repeat(exact2MiBOffset - posAfterOld);
    const overCapChunk = padBeforeOld + secretAtOldSlice + padBetween + secretAt2MiB + "TRAILING";
    expect(Buffer.byteLength(basePrefix + overCapChunk, "utf8")).toBeGreaterThan(
      MAX_HYDRATION_TOTAL_BYTES,
    );

    // Also test exact 2 MiB with textTruncated=true where first half of secretAt2MiB sits at the end
    // of the fetched chunk and second half would live in an unfetched continuation page.
    const halfSecret = secretAt2MiB.slice(0, Math.floor(secretAt2MiB.length / 2));
    const exactTruncatedChunk =
      "r".repeat(MAX_HYDRATION_TOTAL_BYTES - basePrefix.length - halfSecret.length) + halfSecret;
    expect(Buffer.byteLength(basePrefix + exactTruncatedChunk, "utf8")).toBe(
      MAX_HYDRATION_TOTAL_BYTES,
    );

    // Also test exact 2 MiB complete (textTruncated=false) with secretInExactComplete at the tail:
    // MUST complete in full and be cleanly masked by RedactionPipeline!
    const exactCompleteChunk =
      "s".repeat(MAX_HYDRATION_TOTAL_BYTES - basePrefix.length - secretInExactComplete.length) +
      secretInExactComplete;
    expect(Buffer.byteLength(basePrefix + exactCompleteChunk, "utf8")).toBe(
      MAX_HYDRATION_TOTAL_BYTES,
    );

    const adapter = new T3ThreadAdapter({
      threadId: "synthetic-cap-env-straddle",
      fetcher: async (req) => {
        if (req.itemId === "msg-straddle-over") {
          return {
            threadId: "synthetic-cap-env-straddle",
            items: [
              threadItem(1, {
                itemId: "msg-straddle-over",
                type: "assistant_message",
                status: "completed",
                text: overCapChunk,
                textTruncated: false,
                nextTextOffset: null,
              }),
            ],
            hasMore: false,
            nextPosition: null,
          };
        }
        if (req.itemId === "msg-straddle-exact-trunc") {
          return {
            threadId: "synthetic-cap-env-straddle",
            items: [
              threadItem(2, {
                itemId: "msg-straddle-exact-trunc",
                type: "assistant_message",
                status: "completed",
                text: exactTruncatedChunk,
                textTruncated: true,
                nextTextOffset: MAX_HYDRATION_TOTAL_BYTES,
              }),
            ],
            hasMore: false,
            nextPosition: null,
          };
        }
        if (req.itemId === "msg-exact-complete-secret") {
          return {
            threadId: "synthetic-cap-env-straddle",
            items: [
              threadItem(3, {
                itemId: "msg-exact-complete-secret",
                type: "assistant_message",
                status: "completed",
                text: exactCompleteChunk,
                textTruncated: false,
                nextTextOffset: null,
              }),
            ],
            hasMore: false,
            nextPosition: null,
          };
        }
        return {
          threadId: "synthetic-cap-env-straddle",
          items: [
            threadItem(1, {
              itemId: "msg-straddle-over",
              type: "assistant_message",
              status: "completed",
              text: basePrefix,
              textTruncated: true,
              nextTextOffset: basePrefix.length,
            }),
            threadItem(2, {
              itemId: "msg-straddle-exact-trunc",
              type: "assistant_message",
              status: "completed",
              text: basePrefix,
              textTruncated: true,
              nextTextOffset: basePrefix.length,
            }),
            threadItem(3, {
              itemId: "msg-exact-complete-secret",
              type: "assistant_message",
              status: "completed",
              text: basePrefix,
              textTruncated: true,
              nextTextOffset: basePrefix.length,
            }),
          ],
          hasMore: false,
          nextPosition: 3,
        };
      },
    });

    const [session] = await adapter.discoverSessions();
    const history = await adapter.readHistory(session!);
    expect(history).toHaveLength(3);

    const pipeline = new RedactionPipeline({ envLiterals });
    const stream = new SharedStreamSession({
      publisher: { kind: "custom", sessionId: "synthetic-cap-env-straddle" },
      scope: { kind: "session", cutoff: { mode: "all" } },
      envLiterals,
      disclosure: {
        level: "activity_plus_chat",
        includeRawStdout: false,
        includeRawFileContent: false,
        includeSubagentLogs: false,
        attachmentPolicy: "summary_only",
        redactPii: true,
      },
    });

    const projectedTexts = new Map<string, string>();
    for (const [idx, rawEvent] of history.entries()) {
      const projected = pipeline.project(rawEvent, idx + 1, {
        level: "activity_plus_chat",
        includeRawStdout: false,
        includeRawFileContent: false,
        includeSubagentLogs: false,
        attachmentPolicy: "summary_only",
        redactPii: true,
      });
      expect(projected.status).toBe("emitted");
      if (projected.status === "emitted" && projected.event.kind === "chat") {
        projectedTexts.set(rawEvent.id, projected.event.payload.text);
      }
      stream.ingest(rawEvent);
    }

    // Both over-cap events MUST suppress the raw body completely: zero bytes of either straddling
    // secret prefix/suffix can leak in raw events, RedactionPipeline output, or SharedStreamSession.
    for (const id of ["msg-straddle-over", "msg-straddle-exact-trunc"]) {
      const text = projectedTexts.get(id)!;
      expect(text).toBe(HYDRATION_TRUNCATION_MARKER);
      for (const secret of [secretAtOldSlice, secretAt2MiB]) {
        expect(text.includes(secret.slice(0, 8))).toBe(false);
        expect(text.includes(secret.slice(-8))).toBe(false);
        expect(text.includes(secret)).toBe(false);
      }
    }

    // Exact 2 MiB complete event hydrates in full and RedactionPipeline masks the tail secret cleanly.
    const completeText = projectedTexts.get("msg-exact-complete-secret")!;
    expect(completeText.endsWith("[REDACTED:ENV]")).toBe(true);
    expect(completeText.includes(secretInExactComplete)).toBe(false);
    expect(completeText.includes(secretInExactComplete.slice(0, 12))).toBe(false);

    // Verify SharedStreamSession preview events carry the same safe projected outputs.
    const previewEvents = stream.getHostPreviewEvents();
    expect(previewEvents).toHaveLength(3);
    const snapSerialized = JSON.stringify(previewEvents);
    for (const secret of envLiterals) {
      expect(snapSerialized.includes(secret)).toBe(false);
      expect(snapSerialized.includes(secret.slice(0, 12))).toBe(false);
      expect(snapSerialized.includes(secret.slice(-12))).toBe(false);
    }
  });

  test("Astra PR25 Final Finding 1: T3 withholds incomplete hydration across the 32-page budget so an env literal spanning page 32..33 never leaks prefix bytes, and fails closed on terminally truncated messages", async () => {
    const completeSecret = "SYNTHETIC_ENV_PAGE32_COMPLETE_998877665544";
    const overCapSecret = "SYNTHETIC_ENV_PAGE32_OVERCAP_112233445566";
    const terminalSecret = "SYNTHETIC_ENV_TERMINAL_TRUNC_776655443322";
    const envLiterals = [completeSecret, overCapSecret, terminalSecret];

    const splitMid = (s: string) => [s.slice(0, Math.floor(s.length / 2)), s.slice(Math.floor(s.length / 2))] as const;
    const [completeHalfA, completeHalfB] = splitMid(completeSecret);
    const [overCapHalfA, overCapHalfB] = splitMid(overCapSecret);
    const [terminalHalfA] = splitMid(terminalSecret);

    const totalPages = MAX_TEXT_CONTINUATION_PAGES + 1; // 33 pages
    const baseText = "START|";
    const completeChunks = Array.from({ length: totalPages }, (_, idx) => {
      if (idx === MAX_TEXT_CONTINUATION_PAGES - 1) return `[p32]${completeHalfA}`;
      if (idx === MAX_TEXT_CONTINUATION_PAGES) return `${completeHalfB}[p33]`;
      return `[p${idx + 1}]`;
    });
    const completeOffsets: number[] = [baseText.length];
    for (const c of completeChunks) completeOffsets.push(completeOffsets.at(-1)! + c.length);

    const overCapChunks = Array.from({ length: totalPages }, (_, idx) => {
      if (idx === MAX_TEXT_CONTINUATION_PAGES - 1) return `[c32]${overCapHalfA}`;
      if (idx === MAX_TEXT_CONTINUATION_PAGES) {
        return `${overCapHalfB}${"Z".repeat(MAX_HYDRATION_TOTAL_BYTES)}`;
      }
      return `[c${idx + 1}]`;
    });
    const overCapOffsets: number[] = [baseText.length];
    for (const c of overCapChunks) overCapOffsets.push(overCapOffsets.at(-1)! + c.length);

    let polls = 0;
    const adapter = new T3ThreadAdapter({
      threadId: "synthetic-page32-env-straddle",
      pollIntervalMs: POLL_MS,
      fetcher: async (req) => {
        if (req.itemId === "msg-33-complete") {
          const idx = completeOffsets.indexOf(req.textOffset ?? -1);
          const isLast = idx === totalPages - 1;
          return {
            threadId: "synthetic-page32-env-straddle",
            items: [
              threadItem(1, {
                itemId: "msg-33-complete",
                type: "assistant_message",
                status: "completed",
                text: completeChunks[idx]!,
                textTruncated: !isLast,
                nextTextOffset: isLast ? null : completeOffsets[idx + 1]!,
              }),
            ],
            hasMore: false,
            nextPosition: null,
          };
        }
        if (req.itemId === "msg-33-overcap") {
          const idx = overCapOffsets.indexOf(req.textOffset ?? -1);
          const isLast = idx === totalPages - 1;
          return {
            threadId: "synthetic-page32-env-straddle",
            items: [
              threadItem(2, {
                itemId: "msg-33-overcap",
                type: "user_message",
                status: "completed",
                text: overCapChunks[idx]!,
                textTruncated: !isLast,
                nextTextOffset: isLast ? null : overCapOffsets[idx + 1]!,
              }),
            ],
            hasMore: false,
            nextPosition: null,
          };
        }

        polls += 1;
        const after = req.afterPosition ?? -1;
        const all: T3ThreadItem[] = [
          threadItem(1, {
            itemId: "msg-33-complete",
            type: "assistant_message",
            status: "completed",
            text: baseText,
            textTruncated: true,
            nextTextOffset: completeOffsets[0]!,
          }),
          threadItem(2, {
            itemId: "msg-33-overcap",
            type: "user_message",
            status: "completed",
            text: baseText,
            textTruncated: true,
            nextTextOffset: overCapOffsets[0]!,
          }),
          // Terminally truncated message (no nextTextOffset) carrying a truncated env literal prefix:
          threadItem(3, {
            itemId: "msg-terminal-trunc",
            type: "assistant_message",
            status: "completed",
            text: `Partial output before cut: ${terminalHalfA}`,
            textTruncated: true,
            nextTextOffset: null,
          }),
          // Running truncated message carrying a truncated env literal prefix on poll 1, completing on poll 2:
          threadItem(4, {
            itemId: "msg-running-trunc",
            type: "assistant_message",
            status: polls === 1 ? "running" : "completed",
            text: polls === 1 ? `Streaming ${completeHalfA}` : `Streaming ${completeSecret}`,
            textTruncated: polls === 1,
            nextTextOffset: null,
          }),
        ].filter((it) => it.position > after);
        return {
          threadId: "synthetic-page32-env-straddle",
          items: all,
          hasMore: false,
          nextPosition: all.at(-1)?.position ?? null,
        };
      },
    });

    const [session] = await adapter.discoverSessions();
    const pipeline = new RedactionPipeline({ envLiterals });
    const stream = new SharedStreamSession({
      publisher: { kind: "custom", sessionId: "synthetic-page32-env-straddle" },
      scope: { kind: "session", cutoff: { mode: "all" } },
      envLiterals,
      disclosure: {
        level: "activity_plus_chat",
        includeRawStdout: false,
        includeRawFileContent: false,
        includeSubagentLogs: false,
        attachmentPolicy: "summary_only",
        redactPii: true,
      },
    });

    // Poll 1: pages 1..32 fetched for both 33-page items -> BOTH withheld; running truncated withheld;
    // terminally truncated emits ONLY TRUNCATED_TEXT_OMISSION_MARKER (zero secret prefix bytes!).
    const history = await adapter.readHistory(session!);
    expect(history).toHaveLength(1);
    expect(history[0]).toMatchObject({
      id: "msg-terminal-trunc",
      kind: "message",
      text: TRUNCATED_TEXT_OMISSION_MARKER,
    });
    const historySerialized = JSON.stringify(history);
    for (const half of [completeHalfA, overCapHalfA, terminalHalfA]) {
      expect(historySerialized.includes(half)).toBe(false);
    }

    const live: RawAgentEvent[] = [];
    const errors: Error[] = [];
    const stop = await adapter.watch(
      session!,
      (ev) => live.push(ev),
      (err) => errors.push(err),
    );
    try {
      await until(() => polls >= 3 && live.length >= 3);
      await new Promise((resolve) => setTimeout(resolve, 35));
      expect(errors).toEqual([]);
      expect(live.map((e) => e.id).sort()).toEqual([
        "msg-33-complete",
        "msg-33-overcap",
        "msg-running-trunc",
      ]);

      const allEmitted = [...history, ...live];
      const projectedTexts = new Map<string, string>();
      for (const [idx, rawEvent] of allEmitted.entries()) {
        const projected = pipeline.project(rawEvent, idx + 1, {
          level: "activity_plus_chat",
          includeRawStdout: false,
          includeRawFileContent: false,
          includeSubagentLogs: false,
          attachmentPolicy: "summary_only",
          redactPii: true,
        });
        expect(projected.status).toBe("emitted");
        if (projected.status === "emitted" && projected.event.kind === "chat") {
          projectedTexts.set(rawEvent.id, projected.event.payload.text);
        }
        stream.ingest(rawEvent);
      }

      // 33-page complete message delivers full text on poll 2 and masks completeSecret cleanly.
      const completeText = projectedTexts.get("msg-33-complete")!;
      expect(completeText).toContain("[p32][REDACTED:ENV][p33]");
      // 33-page over-cap message emits ONLY HYDRATION_TRUNCATION_MARKER on poll 2 (never raw prefix).
      expect(projectedTexts.get("msg-33-overcap")).toBe(HYDRATION_TRUNCATION_MARKER);
      // Terminally truncated message emitted ONLY TRUNCATED_TEXT_OMISSION_MARKER.
      expect(projectedTexts.get("msg-terminal-trunc")).toBe(TRUNCATED_TEXT_OMISSION_MARKER);
      // Running truncated message waited until complete and masked completeSecret cleanly.
      expect(projectedTexts.get("msg-running-trunc")).toBe("Streaming [REDACTED:ENV]");

      const snapSerialized = JSON.stringify(stream.getHostPreviewEvents());
      for (const secret of envLiterals) {
        expect(snapSerialized.includes(secret)).toBe(false);
        expect(snapSerialized.includes(secret.slice(0, 12))).toBe(false);
        expect(snapSerialized.includes(secret.slice(-12))).toBe(false);
      }
    } finally {
      stop();
    }
  });

  test("Astra PR25 Final Finding 2: file_change hydration adopts continuation-supplied filePath/title across polls and blocks .env paths and conflicting metadata", async () => {
    const allowedDiffHead = [
      "diff --git a/src/allowed.ts b/src/allowed.ts",
      "--- a/src/allowed.ts",
      "+++ b/src/allowed.ts",
      "@@ -1 +1,2 @@",
      " export const a = 1;",
    ].join("\n") + "\n";
    const allowedDiffTail = "+export const b = 2;\n";

    // 2a & 2b: Single-poll continuation supplies blocked .env in filePath (base omitted both),
    //          or blocked .env in title (base omitted both), plus a safe control item.
    const singlePollAdapter = new T3ThreadAdapter({
      threadId: "synthetic-fc-cont-metadata",
      fetcher: async (req) => {
        if (req.itemId === "fc-cont-env-path") {
          return {
            threadId: "synthetic-fc-cont-metadata",
            items: [
              threadItem(1, {
                itemId: "fc-cont-env-path",
                type: "file_change",
                status: "completed",
                filePath: ".env",
                text: allowedDiffTail,
                textTruncated: false,
                nextTextOffset: null,
              }),
            ],
            hasMore: false,
            nextPosition: null,
          };
        }
        if (req.itemId === "fc-cont-env-title") {
          return {
            threadId: "synthetic-fc-cont-metadata",
            items: [
              threadItem(2, {
                itemId: "fc-cont-env-title",
                type: "file_change",
                status: "completed",
                title: "Edit secrets in .env.local",
                text: allowedDiffTail,
                textTruncated: false,
                nextTextOffset: null,
              }),
            ],
            hasMore: false,
            nextPosition: null,
          };
        }
        if (req.itemId === "fc-cont-conflict") {
          const offset = req.textOffset ?? 0;
          if (offset === allowedDiffHead.length) {
            return {
              threadId: "synthetic-fc-cont-metadata",
              items: [
                threadItem(3, {
                  itemId: "fc-cont-conflict",
                  type: "file_change",
                  status: "completed",
                  filePath: "src/allowed.ts",
                  text: "+export const mid = 1;\n",
                  textTruncated: true,
                  nextTextOffset: allowedDiffHead.length + "+export const mid = 1;\n".length,
                }),
              ],
              hasMore: false,
              nextPosition: null,
            };
          }
          return {
            threadId: "synthetic-fc-cont-metadata",
            items: [
              threadItem(3, {
                itemId: "fc-cont-conflict",
                type: "file_change",
                status: "completed",
                filePath: ".env",
                text: allowedDiffTail,
                textTruncated: false,
                nextTextOffset: null,
              }),
            ],
            hasMore: false,
            nextPosition: null,
          };
        }
        if (req.itemId === "fc-cont-safe") {
          return {
            threadId: "synthetic-fc-cont-metadata",
            items: [
              threadItem(4, {
                itemId: "fc-cont-safe",
                type: "file_change",
                status: "completed",
                filePath: "src/allowed.ts",
                title: "Update src/allowed.ts",
                text: allowedDiffTail,
                textTruncated: false,
                nextTextOffset: null,
              }),
            ],
            hasMore: false,
            nextPosition: null,
          };
        }
        const after = req.afterPosition ?? -1;
        const all: T3ThreadItem[] = [
          threadItem(1, {
            itemId: "fc-cont-env-path",
            type: "file_change",
            status: "completed",
            // Base omits filePath and title!
            text: allowedDiffHead,
            textTruncated: true,
            nextTextOffset: allowedDiffHead.length,
          }),
          threadItem(2, {
            itemId: "fc-cont-env-title",
            type: "file_change",
            status: "completed",
            // Base omits filePath and title!
            text: allowedDiffHead,
            textTruncated: true,
            nextTextOffset: allowedDiffHead.length,
          }),
          threadItem(3, {
            itemId: "fc-cont-conflict",
            type: "file_change",
            status: "completed",
            // Base omits filePath; chunk 1 supplies src/allowed.ts, chunk 2 conflicts with .env!
            text: allowedDiffHead,
            textTruncated: true,
            nextTextOffset: allowedDiffHead.length,
          }),
          threadItem(4, {
            itemId: "fc-cont-safe",
            type: "file_change",
            status: "completed",
            text: allowedDiffHead,
            textTruncated: true,
            nextTextOffset: allowedDiffHead.length,
          }),
        ].filter((it) => it.position > after);
        return {
          threadId: "synthetic-fc-cont-metadata",
          items: all,
          hasMore: false,
          nextPosition: all.at(-1)?.position ?? null,
        };
      },
    });
    const [singleSession] = await singlePollAdapter.discoverSessions();
    const singleHistory = await singlePollAdapter.readHistory(singleSession!);
    expect(singleHistory).toHaveLength(1);
    expect(singleHistory[0]).toMatchObject({
      id: "fc-cont-safe",
      kind: "file_change",
      filePath: "src/allowed.ts",
    });

    // 2c: Multi-poll (> MAX_TEXT_CONTINUATION_PAGES) file_change where base omits filePath/title,
    //     chunk 1 (on poll 1) supplies blocked filePath=".env" / title="Edit .env", and chunk 33
    //     (on poll 2) omits filePath/title -> adopted metadata persists across polls and blocks it!
    const totalPages = MAX_TEXT_CONTINUATION_PAGES + 1;
    const chunks = Array.from({ length: totalPages }, (_, idx) => `+line_${idx}\n`);
    const offsets: number[] = [allowedDiffHead.length];
    for (const c of chunks) offsets.push(offsets.at(-1)! + c.length);

    let multiPolls = 0;
    const multiAdapter = new T3ThreadAdapter({
      threadId: "synthetic-fc-cont-multipoll-meta",
      pollIntervalMs: POLL_MS,
      fetcher: async (req) => {
        if (req.itemId === "fc-mp-env-path" || req.itemId === "fc-mp-env-title") {
          const idx = offsets.indexOf(req.textOffset ?? -1);
          const isLast = idx === totalPages - 1;
          return {
            threadId: "synthetic-fc-cont-multipoll-meta",
            items: [
              threadItem(req.itemId === "fc-mp-env-path" ? 1 : 2, {
                itemId: req.itemId,
                type: "file_change",
                status: "completed",
                // Only chunk 0 (fetched on poll 1) carries the blocked metadata; poll 2's chunk 32 omits it!
                ...(idx === 0 && req.itemId === "fc-mp-env-path" ? { filePath: ".env" } : {}),
                ...(idx === 0 && req.itemId === "fc-mp-env-title" ? { title: "Update .env" } : {}),
                text: chunks[idx]!,
                textTruncated: !isLast,
                nextTextOffset: isLast ? null : offsets[idx + 1]!,
              }),
            ],
            hasMore: false,
            nextPosition: null,
          };
        }
        multiPolls += 1;
        const after = req.afterPosition ?? -1;
        const all: T3ThreadItem[] = [
          threadItem(1, {
            itemId: "fc-mp-env-path",
            type: "file_change",
            status: "completed",
            text: allowedDiffHead,
            textTruncated: true,
            nextTextOffset: offsets[0]!,
          }),
          threadItem(2, {
            itemId: "fc-mp-env-title",
            type: "file_change",
            status: "completed",
            text: allowedDiffHead,
            textTruncated: true,
            nextTextOffset: offsets[0]!,
          }),
          ...(multiPolls >= 2
            ? [
                threadItem(3, {
                  itemId: "msg-after-mp-fc",
                  type: "assistant_message",
                  status: "completed",
                  text: "After multi-poll metadata-blocked file changes",
                }),
              ]
            : []),
        ].filter((it) => it.position > after);
        return {
          threadId: "synthetic-fc-cont-multipoll-meta",
          items: all,
          hasMore: false,
          nextPosition: all.at(-1)?.position ?? null,
        };
      },
    });
    const [multiSession] = await multiAdapter.discoverSessions();
    expect(await multiAdapter.readHistory(multiSession!)).toEqual([]);

    const multiLive: RawAgentEvent[] = [];
    const multiErrors: Error[] = [];
    const stopMulti = await multiAdapter.watch(
      multiSession!,
      (ev) => multiLive.push(ev),
      (err) => multiErrors.push(err),
    );
    try {
      await until(() => multiPolls >= 3 && multiLive.length >= 1);
      await new Promise((resolve) => setTimeout(resolve, 35));
      expect(multiErrors).toEqual([]);
      expect(multiLive).toHaveLength(1);
      expect(multiLive[0]).toMatchObject({ id: "msg-after-mp-fc" });
    } finally {
      stopMulti();
    }
  });

  test("Astra PR25 Final Finding 3: Antigravity checkedSource() throws SourceLostError when first lstat shrinks below prior high-water mark even if second lstat regrows above it", async () => {
    const root = mkdtempSync(join(tmpdir(), "peekfeed-agy-f3-"));
    try {
      const brainDir = join(root, "brain");
      mkdirSync(brainDir, { recursive: true });
      const rec1 = JSON.stringify({ step_index: 1, type: "USER_INPUT", content: "First line with enough bytes" }) + "\n";
      const rec2 = JSON.stringify({ step_index: 2, type: "PLANNER_RESPONSE", content: "Second line appended live" }) + "\n";
      const rec3 = JSON.stringify({ step_index: 3, type: "PLANNER_RESPONSE", content: "Third line appended after regrow" }) + "\n";

      const synthStat = (base: BigIntStats, size: number): BigIntStats =>
        Object.assign(Object.create(Object.getPrototypeOf(base)), base, { size: BigInt(size) });

      // 3a. Post-read checkedSource() in readHistory(): first lstat < highObservedSize, second lstat > highObservedSize.
      {
        const filePath = join(brainDir, "read-history-dip.jsonl");
        writeFileSync(filePath, rec1 + rec2);
        const fullSize = Buffer.byteLength(rec1 + rec2);
        let fileLstatCalls = 0;
        const adapter = new AntigravityTranscriptAdapter({
          brainDir,
          fsOps: {
            lstatSync: (p, opts) => {
              const st = lstatSync(p, opts);
              if (p === filePath) {
                fileLstatCalls += 1;
                // Calls 1 & 2: initial checkedSource(); Call 3: first lstat of post-read checkedSource();
                // Call 4: second lstat of post-read checkedSource().
                if (fileLstatCalls === 3) return synthStat(st, Math.max(1, fullSize - 20));
                if (fileLstatCalls === 4) return synthStat(st, fullSize + 40);
              }
              return st;
            },
          },
        });
        const descriptor = AntigravityTranscriptAdapter.descriptorForFile(filePath);
        await expect(adapter.readHistory(descriptor)).rejects.toThrow(SourceLostError);
        expect(fileLstatCalls).toBe(3); // Rejected immediately on first lstat without continuing!
      }

      // 3b. Handoff entry checkedSource() in watch() after readHistory(): first lstat < history high-water mark, second regrows.
      {
        const filePath = join(brainDir, "watch-entry-dip.jsonl");
        writeFileSync(filePath, rec1 + rec2);
        const fullSize = Buffer.byteLength(rec1 + rec2);
        let injectWatchDip = false;
        let dipCalls = 0;
        const adapter = new AntigravityTranscriptAdapter({
          brainDir,
          pollIntervalMs: POLL_MS,
          fsOps: {
            lstatSync: (p, opts) => {
              const st = lstatSync(p, opts);
              if (injectWatchDip && p === filePath) {
                dipCalls += 1;
                if (dipCalls === 1) return synthStat(st, Math.max(1, fullSize - 20));
                if (dipCalls === 2) return synthStat(st, fullSize + 40);
              }
              return st;
            },
          },
        });
        const descriptor = AntigravityTranscriptAdapter.descriptorForFile(filePath);
        const hist = await adapter.readHistory(descriptor);
        expect(hist).toHaveLength(2);
        injectWatchDip = true;
        await expect(adapter.watch(descriptor, () => {})).rejects.toThrow(SourceLostError);
      }

      // 3c. Post-startup checkedSource() in watch(): first lstat < tailer high-water mark, second regrows.
      {
        const filePath = join(brainDir, "watch-startup-dip.jsonl");
        writeFileSync(filePath, rec1 + rec2);
        const fullSize = Buffer.byteLength(rec1 + rec2);
        let injectStartupDip = false;
        let startupDipCalls = 0;
        const adapter = new AntigravityTranscriptAdapter({
          brainDir,
          pollIntervalMs: POLL_MS,
          beforeTailerDrain: () => {
            injectStartupDip = true;
          },
          fsOps: {
            lstatSync: (p, opts) => {
              const st = lstatSync(p, opts);
              if (injectStartupDip && p === filePath) {
                startupDipCalls += 1;
                // Call 1 inside post-startup checkedSource() dips below fullSize; Call 2 would regrow above fullSize.
                if (startupDipCalls === 1) return synthStat(st, Math.max(1, fullSize - 20));
                if (startupDipCalls === 2) return synthStat(st, fullSize + 40);
              }
              return st;
            },
          },
        });
        const descriptor = AntigravityTranscriptAdapter.descriptorForFile(filePath);
        await expect(adapter.watch(descriptor, () => {})).rejects.toThrow(SourceLostError);
      }

      // 3d. Live per-line checkedSource() in watch(): first lstat dips below tailer high-water mark, second regrows.
      {
        const filePath = join(brainDir, "watch-live-dip.jsonl");
        writeFileSync(filePath, rec1);
        const sizeAfterRec2 = Buffer.byteLength(rec1 + rec2);
        let injectLiveDip = false;
        let liveDipCalls = 0;
        const adapter = new AntigravityTranscriptAdapter({
          brainDir,
          pollIntervalMs: POLL_MS,
          fsOps: {
            lstatSync: (p, opts) => {
              const st = lstatSync(p, opts);
              if (injectLiveDip && p === filePath) {
                liveDipCalls += 1;
                // Call 1 is JsonlFileTailer's drain() lstat; Call 2 is first lstat of onLine's checkedSource();
                // Call 3 would be second lstat of onLine's checkedSource().
                if (liveDipCalls === 2) return synthStat(st, Math.max(1, sizeAfterRec2 - 20));
                if (liveDipCalls === 3) return synthStat(st, sizeAfterRec2 + 50);
              }
              return st;
            },
          },
        });
        const descriptor = AntigravityTranscriptAdapter.descriptorForFile(filePath);
        const hist = await adapter.readHistory(descriptor);
        expect(hist).toHaveLength(1);
        const liveEvents: RawAgentEvent[] = [];
        const liveErrors: Error[] = [];
        const stop = await adapter.watch(
          descriptor,
          (ev) => liveEvents.push(ev),
          (err) => liveErrors.push(err),
        );
        try {
          injectLiveDip = true;
          appendFileSync(filePath, rec2);
          await until(() => liveErrors.length >= 1, 2000);
          expect(liveErrors[0]).toBeInstanceOf(SourceLostError);
          expect(liveEvents).toEqual([]);
          // Further appends after source loss produce no events.
          appendFileSync(filePath, rec3);
          await new Promise((resolve) => setTimeout(resolve, 40));
          expect(liveEvents).toEqual([]);
        } finally {
          stop();
        }
      }
    } finally {
      rmSync(root, { recursive: true, force: true });
    }
  });

  test("Astra PR25 Review Finding 2: malformed textTruncated or inconsistent nextTextOffset fails closed and never publishes an incomplete file_change", async () => {
    const visiblePrefix =
      "diff --git a/src/app.ts b/src/app.ts\n" +
      "--- a/src/app.ts\n" +
      "+++ b/src/app.ts\n" +
      "@@ -1 +1 @@\n" +
      "-export const ok = 1;\n" +
      "+export const ok = 2;\n";

    const makePage = (item: Record<string, unknown>) => ({
      threadId: "synthetic-malformed-truncation",
      items: [
        {
          itemId: "fc-malformed",
          position: 1,
          type: "file_change",
          status: "completed",
          text: visiblePrefix,
          ...item,
        },
      ],
      hasMore: false,
      nextPosition: 1,
    });

    // 1. Wire validation boundary rejects every non-boolean textTruncated, invalid nextTextOffset,
    //    or inconsistent nextTextOffset when textTruncated !== true.
    const invalidWireCases: Array<{ label: string; fields: Record<string, unknown> }> = [
      { label: 'string "true" with offset', fields: { textTruncated: "true", nextTextOffset: visiblePrefix.length } },
      { label: 'string "true" without offset', fields: { textTruncated: "true" } },
      { label: 'string "false"', fields: { textTruncated: "false", nextTextOffset: null } },
      { label: "numeric 1 with offset", fields: { textTruncated: 1, nextTextOffset: visiblePrefix.length } },
      { label: "numeric 0", fields: { textTruncated: 0, nextTextOffset: null } },
      { label: "null textTruncated", fields: { textTruncated: null, nextTextOffset: null } },
      { label: "object textTruncated", fields: { textTruncated: {} } },
      { label: "false with positive nextTextOffset", fields: { textTruncated: false, nextTextOffset: visiblePrefix.length } },
      { label: "undefined with positive nextTextOffset", fields: { nextTextOffset: visiblePrefix.length } },
      { label: "false with zero nextTextOffset", fields: { textTruncated: false, nextTextOffset: 0 } },
      { label: "undefined with zero nextTextOffset", fields: { nextTextOffset: 0 } },
      { label: "true with negative nextTextOffset", fields: { textTruncated: true, nextTextOffset: -1 } },
      { label: "true with float nextTextOffset", fields: { textTruncated: true, nextTextOffset: 1.5 } },
      { label: "true with string nextTextOffset", fields: { textTruncated: true, nextTextOffset: String(visiblePrefix.length) } },
      { label: "true with NaN nextTextOffset", fields: { textTruncated: true, nextTextOffset: Number.NaN } },
      { label: "true with Infinity nextTextOffset", fields: { textTruncated: true, nextTextOffset: Number.POSITIVE_INFINITY } },
      {
        label: "true with unsafe integer nextTextOffset",
        fields: { textTruncated: true, nextTextOffset: Number.MAX_SAFE_INTEGER + 1 },
      },
    ];

    for (const { label, fields } of invalidWireCases) {
      const page = makePage(fields);
      expect(() => unwrapT3ThreadRead(page), label).toThrow(/Invalid item in t3_thread_read/);

      const ingest = new T3IngestState();
      expect(() => ingest.ingestPage(page), label).toThrow(/Invalid item in t3_thread_read/);

      // Direct internal callers also fail closed and emit zero file_change events.
      const malformedItem = page.items[0] as unknown as T3ThreadItem;
      expect(parseT3ThreadItems([malformedItem]), label).toEqual([]);
      const reduced = reduceT3ThreadPage(
        { ...page, nextPosition: null } as unknown as Parameters<typeof reduceT3ThreadPage>[0],
        undefined,
      );
      expect(reduced.updates, label).toEqual([]);
      expect(reduced.nextCursor.afterPosition, label).toBe(-1);
    }

    // 2. Valid wire combinations continue to be accepted by unwrapT3ThreadRead.
    const validWireCases: Array<Record<string, unknown>> = [
      {},
      { textTruncated: false },
      { textTruncated: false, nextTextOffset: null },
      { nextTextOffset: null },
      { textTruncated: true },
      { textTruncated: true, nextTextOffset: null },
      { textTruncated: true, nextTextOffset: 0 },
      { textTruncated: true, nextTextOffset: visiblePrefix.length },
    ];
    for (const fields of validWireCases) {
      expect(unwrapT3ThreadRead(makePage(fields)).items).toHaveLength(1);
    }

    // 3. T3ThreadAdapter readHistory() and watch() fail closed on malformed base items
    //    and never publish the visible file_change prefix.
    for (const fields of [
      { textTruncated: "true", nextTextOffset: visiblePrefix.length },
      { textTruncated: 1, nextTextOffset: visiblePrefix.length },
      { textTruncated: false, nextTextOffset: visiblePrefix.length },
      { nextTextOffset: visiblePrefix.length },
    ]) {
      const page = makePage(fields);
      const adapter = new T3ThreadAdapter({
        threadId: "synthetic-malformed-truncation",
        pollIntervalMs: POLL_MS,
        fetcher: async () => page as unknown as Awaited<ReturnType<T3ThreadFetcher>>,
      });
      const [session] = await adapter.discoverSessions();
      await expect(adapter.readHistory(session!)).rejects.toThrow(/Invalid item in t3_thread_read/);

      let livePolls = 0;
      const watchAdapter = new T3ThreadAdapter({
        threadId: "synthetic-malformed-truncation",
        pollIntervalMs: POLL_MS,
        fetcher: async () => {
          livePolls += 1;
          if (livePolls === 1) {
            return {
              threadId: "synthetic-malformed-truncation",
              items: [],
              hasMore: false,
              nextPosition: null,
            };
          }
          return page as unknown as Awaited<ReturnType<T3ThreadFetcher>>;
        },
      });
      const [watchSession] = await watchAdapter.discoverSessions();
      const liveEvents: RawAgentEvent[] = [];
      const liveErrors: Error[] = [];
      const stop = await watchAdapter.watch(
        watchSession!,
        (ev) => liveEvents.push(ev),
        (err) => liveErrors.push(err),
      );
      try {
        await until(() => liveErrors.length >= 1, 2000);
        expect(liveErrors[0]?.message).toMatch(/Invalid item in t3_thread_read/);
        expect(liveEvents).toEqual([]);
      } finally {
        stop();
      }
    }

    // 4. Malformed truncation flag on a continuation chunk during file_change hydration
    //    also fails closed before any incomplete patch can be published.
    let contCalls = 0;
    const contAdapter = new T3ThreadAdapter({
      threadId: "synthetic-malformed-cont-truncation",
      pollIntervalMs: POLL_MS,
      fetcher: async (req) => {
        if (req.itemId === "fc-cont-malformed") {
          contCalls += 1;
          return {
            threadId: "synthetic-malformed-cont-truncation",
            items: [
              {
                itemId: "fc-cont-malformed",
                position: 1,
                type: "file_change",
                status: "completed",
                text: "diff --git a/src/other.ts b/src/other.ts\n",
                textTruncated: "true",
                nextTextOffset: visiblePrefix.length + 41,
              },
            ],
            hasMore: false,
            nextPosition: 1,
          } as unknown as Awaited<ReturnType<T3ThreadFetcher>>;
        }
        return {
          threadId: "synthetic-malformed-cont-truncation",
          items: [
            threadItem(1, {
              itemId: "fc-cont-malformed",
              type: "file_change",
              status: "completed",
              text: visiblePrefix,
              textTruncated: true,
              nextTextOffset: visiblePrefix.length,
            }),
          ],
          hasMore: false,
          nextPosition: 1,
        };
      },
    });
    const [contSession] = await contAdapter.discoverSessions();
    await expect(contAdapter.readHistory(contSession!)).rejects.toThrow(/Invalid item in t3_thread_read/);
    expect(contCalls).toBe(1);
  });

  test("Astra PR25 Finding 1: T3 push ingest withholds truncated chat text so split workspace .env literals never reach guests", async () => {
    const splitSecretPrefix = "SYNTH_PUSH_SPLIT_ENV_";
    const splitSecretSuffix = "SECRET_884422";
    const fullSecret = `${splitSecretPrefix}${splitSecretSuffix}`;
    const thread = { threadId: "synthetic-push-split-env" };

    // 1. Standalone T3IngestState + reduceT3ThreadPage + parseT3ThreadItems withhold truncated chat text.
    const truncatedItem = threadItem(4, {
      itemId: "msg-split-1",
      type: "assistant_message",
      status: "completed",
      text: `Loaded key ${splitSecretPrefix}`,
      textTruncated: true,
      nextTextOffset: `Loaded key ${splitSecretPrefix}`.length,
      updatedAt: "2026-12-08T01:00:00.000Z",
    });
    const completeItem = threadItem(4, {
      itemId: "msg-split-1",
      type: "assistant_message",
      status: "completed",
      text: `Loaded key ${fullSecret} successfully`,
      textTruncated: false,
      nextTextOffset: null,
      updatedAt: "2026-12-08T01:00:00.000Z",
    });
    expect(parseT3ThreadItems([truncatedItem])).toEqual([]);

    const reducedTrunc = reduceT3ThreadPage(
      { threadId: thread.threadId, items: [truncatedItem], hasMore: false, nextPosition: 4 },
      undefined,
      { threadId: thread.threadId },
    );
    expect(reducedTrunc.updates).toEqual([]);
    expect(reducedTrunc.truncatedItemIds).toEqual(["msg-split-1"]);
    expect(reducedTrunc.nextCursor.afterPosition).toBe(3);

    const reducedFull = reduceT3ThreadPage(
      { threadId: thread.threadId, items: [completeItem], hasMore: false, nextPosition: 4 },
      reducedTrunc.nextCursor,
      { threadId: thread.threadId },
    );
    expect(reducedFull.updates).toHaveLength(1);
    expect(reducedFull.truncatedItemIds).toEqual([]);
    expect(reducedFull.nextCursor.afterPosition).toBe(4);

    // 2. End-to-end through PeekfeedSidecarServer /api/host/ingest/t3 with envLiterals masking.
    const session = new SharedStreamSession({
      title: "T3 push split-secret guard",
      publisher: { kind: "custom" },
      admissionMode: "auto",
      scope: { kind: "session", cutoff: { mode: "all" } },
      envLiterals: [fullSecret],
    });
    const sidecar = new PeekfeedSidecarServer({ session, t3ThreadId: thread.threadId });
    const { localUrl } = await sidecar.start();
    try {
      const headers = {
        Authorization: `Bearer ${sidecar.hostToken}`,
        "Content-Type": "application/json",
      };
      const knockRes = await fetch(`${localUrl}/api/knock`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ guestName: "Split secret guest" }),
      });
      const { guestToken } = (await knockRes.json()) as { guestToken: string };

      const postTrunc = await fetch(`${localUrl}/api/host/ingest/t3`, {
        method: "POST",
        headers,
        body: JSON.stringify({
          thread,
          items: [truncatedItem],
          hasMore: false,
          nextPosition: 4,
        }),
      });
      expect(postTrunc.status).toBe(200);
      expect(await postTrunc.json()).toEqual({
        threadId: thread.threadId,
        accepted: 0,
        skipped: 0,
        dropped: 0,
        nextAfterPosition: 3,
        hasMore: false,
        truncatedItemIds: ["msg-split-1"],
        runningItemIds: [],
      });

      const midEventsRes = await fetch(`${localUrl}/api/stream/events`, {
        headers: { Authorization: `Bearer ${guestToken}` },
      });
      const midPayload = await midEventsRes.text();
      expect(midPayload).not.toContain(splitSecretPrefix);
      expect(midPayload).not.toContain(fullSecret);
      expect(JSON.parse(midPayload).events).toEqual([]);

      // Complete revision arrives -> full secret is masked cleanly and cursor advances.
      const postComplete = await fetch(`${localUrl}/api/host/ingest/t3`, {
        method: "POST",
        headers,
        body: JSON.stringify({
          thread,
          items: [completeItem],
          hasMore: false,
          nextPosition: 4,
        }),
      });
      expect(postComplete.status).toBe(200);
      expect(await postComplete.json()).toEqual({
        threadId: thread.threadId,
        accepted: 1,
        skipped: 0,
        dropped: 0,
        nextAfterPosition: 4,
        hasMore: false,
        truncatedItemIds: [],
        runningItemIds: [],
      });

      const finalEventsRes = await fetch(`${localUrl}/api/stream/events`, {
        headers: { Authorization: `Bearer ${guestToken}` },
      });
      const finalBody = await finalEventsRes.text();
      expect(finalBody).toContain("[REDACTED:ENV]");
      expect(finalBody).not.toContain(splitSecretPrefix);
      expect(finalBody).not.toContain(splitSecretSuffix);
      expect(finalBody).not.toContain(fullSecret);
    } finally {
      await sidecar.close();
    }
  });

  test("Astra PR25 Finding 2: truncated running and completed subagent items never derive summary or transcript from partial text", async () => {
    const splitPrefix = "SYNTH_SUBAGENT_SPLIT_";
    const splitSuffix = "TOKEN_551199";
    const fullSecret = `${splitPrefix}${splitSuffix}`;
    const thread = { threadId: "synthetic-subagent-trunc-guard" };

    const runningTruncSubagent = threadItem(1, {
      itemId: "sub-run-1",
      type: "subagent",
      subagentId: "node:run-1",
      runId: "run:1",
      title: "Codebase Researcher",
      status: "running",
      text: `Found value ${splitPrefix}`,
      textTruncated: true,
      nextTextOffset: `Found value ${splitPrefix}`.length,
      updatedAt: "2026-12-08T01:05:00.000Z",
    });
    const completedTruncSubagent = threadItem(2, {
      itemId: "sub-done-2",
      type: "subagent",
      subagentId: "node:done-2",
      runId: "run:1",
      title: "Security Reviewer",
      summary: "Review complete",
      status: "completed",
      text: `Secret prefix ${splitPrefix}`,
      textTruncated: true,
      nextTextOffset: null,
      updatedAt: "2026-12-08T01:05:01.000Z",
    });
    const completedTruncNoSummary = threadItem(3, {
      itemId: "sub-done-3",
      type: "subagent",
      subagentId: "node:done-3",
      runId: "run:1",
      title: "Fallback Metadata Subagent",
      status: "completed",
      text: `Leaked line ${splitPrefix}`,
      textTruncated: true,
      nextTextOffset: `Leaked line ${splitPrefix}`.length,
      updatedAt: "2026-12-08T01:05:02.000Z",
    });
    const completedFullSubagent = threadItem(1, {
      itemId: "sub-run-1",
      type: "subagent",
      subagentId: "node:run-1",
      runId: "run:1",
      title: "Codebase Researcher",
      status: "completed",
      text: `Found value ${fullSecret} in synthetic test\nSecond line details`,
      textTruncated: false,
      nextTextOffset: null,
      updatedAt: "2026-12-08T01:05:10.000Z",
    });

    // 1. Direct parseT3ThreadItems emits ONLY independently supplied metadata for truncated subagents.
    const parsedTrunc = parseT3ThreadItems([
      runningTruncSubagent,
      completedTruncSubagent,
      completedTruncNoSummary,
    ]);
    expect(parsedTrunc).toHaveLength(3);
    expect(parsedTrunc[0]).toMatchObject({
      kind: "subagent_event",
      title: "Codebase Researcher",
      status: "running",
      summary: "Codebase Researcher",
    });
    expect((parsedTrunc[0] as { rawTranscript?: string }).rawTranscript).toBeUndefined();
    expect(parsedTrunc[1]).toMatchObject({
      kind: "subagent_event",
      title: "Security Reviewer",
      status: "done",
      summary: "Review complete",
    });
    expect((parsedTrunc[1] as { rawTranscript?: string }).rawTranscript).toBeUndefined();
    expect(parsedTrunc[2]).toMatchObject({
      kind: "subagent_event",
      title: "Fallback Metadata Subagent",
      status: "done",
      summary: "Fallback Metadata Subagent",
    });
    expect((parsedTrunc[2] as { rawTranscript?: string }).rawTranscript).toBeUndefined();
    expect(JSON.stringify(parsedTrunc)).not.toContain(splitPrefix);

    // 2. T3IngestState + SharedStreamSession projection (both collapsed AND expanded subagent logs).
    for (const includeSubagentLogs of [false, true]) {
      const ingest = new T3IngestState();
      const session = new SharedStreamSession({
        title: `Subagent truncation (${includeSubagentLogs ? "expanded" : "collapsed"})`,
        publisher: { kind: "custom" },
        scope: { kind: "session", cutoff: { mode: "all" } },
        disclosure: { level: "activity_plus_chat", includeSubagentLogs },
        envLiterals: [fullSecret],
      });

      const page1 = ingest.ingestPage(
        {
          thread,
          items: [runningTruncSubagent, completedTruncSubagent, completedTruncNoSummary],
          hasMore: false,
          nextPosition: 3,
        },
        { threadId: thread.threadId },
      );
      expect(page1.nextAfterPosition).toBe(0); // pinned by running subagent at pos 1
      for (const ev of page1.updates) {
        session.ingest(ev);
      }

      const midEvents = session.getHostPreviewEvents();
      expect(midEvents).toHaveLength(3);
      const midJson = JSON.stringify({
        events: midEvents,
        subagents: session.getHostPreviewStatus().subagents,
      });
      expect(midJson).toContain("Codebase Researcher");
      expect(midJson).toContain("Review complete");
      expect(midJson).toContain("Fallback Metadata Subagent");
      expect(midJson).not.toContain(splitPrefix);
      expect(midJson).not.toContain(fullSecret);

      // Running subagent completes with full untruncated text -> emitted and redacted cleanly.
      const page2 = ingest.ingestPage(
        {
          thread,
          items: [completedFullSubagent],
          hasMore: false,
          nextPosition: 3,
        },
        { threadId: thread.threadId },
      );
      expect(page2.updates).toHaveLength(1);
      expect(page2.nextAfterPosition).toBe(3);
      for (const ev of page2.updates) {
        session.ingest(ev);
      }
      const finalEvents = session.getHostPreviewEvents();
      const finalJson = JSON.stringify(finalEvents);
      expect(finalJson).toContain("[REDACTED:ENV]");
      expect(finalJson).not.toContain(splitPrefix);
      expect(finalJson).not.toContain(splitSuffix);
      expect(finalJson).not.toContain(fullSecret);
    }

    // 3. T3ThreadAdapter poll mode (watch): running + completed truncated subagents emit metadata only,
    //    then full completion emits redacted summary/transcript.
    let pollStep = 0;
    const adapter = new T3ThreadAdapter({
      threadId: thread.threadId,
      pollIntervalMs: POLL_MS,
      fetcher: async () => {
        pollStep += 1;
        if (pollStep === 1) {
          return {
            thread,
            items: [],
            hasMore: false,
            nextPosition: 0,
          };
        }
        if (pollStep === 2) {
          return {
            thread,
            items: [runningTruncSubagent, completedTruncSubagent],
            hasMore: false,
            nextPosition: 2,
          };
        }
        return {
          thread,
          items: [completedFullSubagent, completedTruncSubagent],
          hasMore: false,
          nextPosition: 2,
        };
      },
    });
    const [sessionDesc] = await adapter.discoverSessions();
    const pollStream = new SharedStreamSession({
      title: "T3 poll subagent truncation",
      publisher: { kind: "custom" },
      scope: { kind: "session", cutoff: { mode: "all" } },
      disclosure: { level: "activity_plus_chat", includeSubagentLogs: false },
      envLiterals: [fullSecret],
    });
    const emitted: RawAgentEvent[] = [];
    const stop = await adapter.watch(sessionDesc!, (ev) => {
      emitted.push(ev);
      pollStream.ingest(ev);
    });
    try {
      await until(() => emitted.length >= 3, 2000);
    } finally {
      stop();
    }
    const pollGuestJson = JSON.stringify(pollStream.getHostPreviewEvents());
    expect(pollGuestJson).toContain("[REDACTED:ENV]");
    expect(pollGuestJson).not.toContain(splitPrefix);
    expect(pollGuestJson).not.toContain(splitSuffix);
    expect(pollGuestJson).not.toContain(fullSecret);
    // First two emitted events (while truncated) had zero secret prefix bytes even before redaction.
    expect(JSON.stringify(emitted.slice(0, 2))).not.toContain(splitPrefix);
  });

  test("Astra PR25 Review Follow-up 2: T3 hydration fails closed on discontinuous continuation offsets (forward gaps and overlap mismatches) in base and intermediate chunks", async () => {
    const allowedHead =
      "diff --git a/src/safe.ts b/src/safe.ts\n" +
      "--- a/src/safe.ts\n" +
      "+++ b/src/safe.ts\n" +
      "@@ -1 +1,2 @@\n" +
      " export const a = 1;\n";
    const allowedMid = "+export const b = 2;\n";
    const skippedEnvSection =
      "diff --git a/.env b/.env\n" +
      "--- a/.env\n" +
      "+++ b/.env\n" +
      "@@ -1 +1 @@\n" +
      "+SYNTH_ENV_TOKEN=DUMMY_SECRET_SKIPPED_BY_GAP\n";
    const allowedTail =
      "diff --git a/src/safe2.ts b/src/safe2.ts\n" +
      "--- a/src/safe2.ts\n" +
      "+++ b/src/safe2.ts\n" +
      "@@ -1 +1 @@\n" +
      "+export const c = 3;\n";

    // 1. Base chunk forward gap (skips .env section) and base chunk overlap mismatch
    //    must fail closed with ZERO continuation fetches and ZERO published events.
    const baseGapOffsets: Array<{ id: string; nextTextOffset: number }> = [
      { id: "fc-base-forward-gap", nextTextOffset: allowedHead.length + skippedEnvSection.length },
      { id: "fc-base-overlap", nextTextOffset: Math.max(0, allowedHead.length - 10) },
      { id: "fc-base-zero-overlap", nextTextOffset: 0 },
    ];
    let baseGapContFetches = 0;
    const baseGapAdapter = new T3ThreadAdapter({
      threadId: "synthetic-base-offset-gap",
      pollIntervalMs: POLL_MS,
      fetcher: async (req) => {
        if (req.itemId !== undefined) {
          baseGapContFetches += 1;
          return {
            threadId: "synthetic-base-offset-gap",
            items: [
              threadItem(1, {
                itemId: req.itemId,
                type: "file_change",
                status: "completed",
                text: allowedTail,
                textTruncated: false,
                nextTextOffset: null,
              }),
            ],
            hasMore: false,
            nextPosition: null,
          };
        }
        return {
          threadId: "synthetic-base-offset-gap",
          items: [
            ...baseGapOffsets.map(({ id, nextTextOffset }, idx) =>
              threadItem(idx + 1, {
                itemId: id,
                type: "file_change",
                status: "completed",
                filePath: "src/safe.ts",
                text: allowedHead,
                textTruncated: true,
                nextTextOffset,
              }),
            ),
            threadItem(10, {
              itemId: "msg-base-forward-gap",
              type: "assistant_message",
              status: "completed",
              text: "Safe prefix ",
              textTruncated: true,
              nextTextOffset: "Safe prefix ".length + 50,
            }),
            threadItem(11, {
              itemId: "msg-null-text-nonzero-offset",
              type: "assistant_message",
              status: "completed",
              text: null,
              textTruncated: true,
              nextTextOffset: 10,
            }),
            threadItem(12, {
              itemId: "msg-benign-control",
              type: "assistant_message",
              status: "completed",
              text: "Benign control item",
              textTruncated: false,
              nextTextOffset: null,
            }),
          ],
          hasMore: false,
          nextPosition: 12,
        };
      },
    });
    const [baseGapSession] = await baseGapAdapter.discoverSessions();
    const baseGapHistory = await baseGapAdapter.readHistory(baseGapSession!);
    expect(baseGapContFetches).toBe(0);
    expect(baseGapHistory.map((e) => e.id)).toEqual(["msg-benign-control"]);

    // 2. Intermediate continuation chunk forward gap (skips .env section before terminal chunk)
    //    and overlap mismatch (offset < nextTextOffset < offset + chunk.length) must fail closed
    //    before fetching past the gap and never publish the discontinuous file_change or message.
    const requestedOffsetsByItem = new Map<string, number[]>();
    const interGapAdapter = new T3ThreadAdapter({
      threadId: "synthetic-inter-offset-gap",
      pollIntervalMs: POLL_MS,
      fetcher: async (req) => {
        if (req.itemId !== undefined) {
          const list = requestedOffsetsByItem.get(req.itemId) ?? [];
          list.push(req.textOffset ?? -1);
          requestedOffsetsByItem.set(req.itemId, list);

          if (req.itemId === "fc-inter-forward-gap") {
            if (req.textOffset === allowedHead.length) {
              // Forward gap: skips skippedEnvSection between allowedHead + allowedMid and allowedTail!
              return {
                threadId: "synthetic-inter-offset-gap",
                items: [
                  threadItem(1, {
                    itemId: "fc-inter-forward-gap",
                    type: "file_change",
                    status: "completed",
                    text: allowedMid,
                    textTruncated: true,
                    nextTextOffset: allowedHead.length + allowedMid.length + skippedEnvSection.length,
                  }),
                ],
                hasMore: false,
                nextPosition: null,
              };
            }
            // Terminal chunk at the jumped offset would mark the discontinuous patch complete if reached!
            return {
              threadId: "synthetic-inter-offset-gap",
              items: [
                threadItem(1, {
                  itemId: "fc-inter-forward-gap",
                  type: "file_change",
                  status: "completed",
                  text: allowedTail,
                  textTruncated: false,
                  nextTextOffset: null,
                }),
              ],
              hasMore: false,
              nextPosition: null,
            };
          }

          if (req.itemId === "fc-inter-overlap") {
            if (req.textOffset === allowedHead.length) {
              // Overlap mismatch: advances past offset, but less than offset + chunk.length!
              return {
                threadId: "synthetic-inter-offset-gap",
                items: [
                  threadItem(2, {
                    itemId: "fc-inter-overlap",
                    type: "file_change",
                    status: "completed",
                    text: allowedMid,
                    textTruncated: true,
                    nextTextOffset: allowedHead.length + allowedMid.length - 5,
                  }),
                ],
                hasMore: false,
                nextPosition: null,
              };
            }
            return {
              threadId: "synthetic-inter-offset-gap",
              items: [
                threadItem(2, {
                  itemId: "fc-inter-overlap",
                  type: "file_change",
                  status: "completed",
                  text: allowedTail,
                  textTruncated: false,
                  nextTextOffset: null,
                }),
              ],
              hasMore: false,
              nextPosition: null,
            };
          }

          if (req.itemId === "fc-inter-second-chunk-gap") {
            if (req.textOffset === allowedHead.length) {
              // Chunk 1 is valid & contiguous.
              return {
                threadId: "synthetic-inter-offset-gap",
                items: [
                  threadItem(3, {
                    itemId: "fc-inter-second-chunk-gap",
                    type: "file_change",
                    status: "completed",
                    text: allowedMid,
                    textTruncated: true,
                    nextTextOffset: allowedHead.length + allowedMid.length,
                  }),
                ],
                hasMore: false,
                nextPosition: null,
              };
            }
            if (req.textOffset === allowedHead.length + allowedMid.length) {
              // Chunk 2 introduces a forward gap skipping skippedEnvSection!
              const secondMid = "+export const b2 = 22;\n";
              return {
                threadId: "synthetic-inter-offset-gap",
                items: [
                  threadItem(3, {
                    itemId: "fc-inter-second-chunk-gap",
                    type: "file_change",
                    status: "completed",
                    text: secondMid,
                    textTruncated: true,
                    nextTextOffset:
                      allowedHead.length + allowedMid.length + secondMid.length + skippedEnvSection.length,
                  }),
                ],
                hasMore: false,
                nextPosition: null,
              };
            }
            return {
              threadId: "synthetic-inter-offset-gap",
              items: [
                threadItem(3, {
                  itemId: "fc-inter-second-chunk-gap",
                  type: "file_change",
                  status: "completed",
                  text: allowedTail,
                  textTruncated: false,
                  nextTextOffset: null,
                }),
              ],
              hasMore: false,
              nextPosition: null,
            };
          }

          if (req.itemId === "msg-utf8-byte-unit-mismatch") {
            // Emoji "🚀" is 2 UTF-16 code units but 4 UTF-8 bytes; advancing by UTF-8 bytes
            // creates a forward gap in the protocol's UTF-16 offset units and must fail closed.
            const emojiChunk = "🚀ok";
            if (req.textOffset === 4) {
              return {
                threadId: "synthetic-inter-offset-gap",
                items: [
                  threadItem(4, {
                    itemId: "msg-utf8-byte-unit-mismatch",
                    type: "assistant_message",
                    status: "completed",
                    text: emojiChunk,
                    textTruncated: true,
                    nextTextOffset: 4 + Buffer.byteLength(emojiChunk, "utf8"), // 10 !== 4 + 4 (8)
                  }),
                ],
                hasMore: false,
                nextPosition: null,
              };
            }
            return {
              threadId: "synthetic-inter-offset-gap",
              items: [
                threadItem(4, {
                  itemId: "msg-utf8-byte-unit-mismatch",
                  type: "assistant_message",
                  status: "completed",
                  text: " done",
                  textTruncated: false,
                  nextTextOffset: null,
                }),
              ],
              hasMore: false,
              nextPosition: null,
            };
          }

          if (req.itemId === "msg-utf16-contiguous") {
            const emojiChunk = "🚀日本語";
            if (req.textOffset === 4) {
              return {
                threadId: "synthetic-inter-offset-gap",
                items: [
                  threadItem(5, {
                    itemId: "msg-utf16-contiguous",
                    type: "assistant_message",
                    status: "completed",
                    text: emojiChunk,
                    textTruncated: true,
                    nextTextOffset: 4 + emojiChunk.length,
                  }),
                ],
                hasMore: false,
                nextPosition: null,
              };
            }
            if (req.textOffset === 4 + emojiChunk.length) {
              return {
                threadId: "synthetic-inter-offset-gap",
                items: [
                  threadItem(5, {
                    itemId: "msg-utf16-contiguous",
                    type: "assistant_message",
                    status: "completed",
                    text: " ok",
                    textTruncated: false,
                    nextTextOffset: null,
                  }),
                ],
                hasMore: false,
                nextPosition: null,
              };
            }
          }
        }

        return {
          threadId: "synthetic-inter-offset-gap",
          items: [
            threadItem(1, {
              itemId: "fc-inter-forward-gap",
              type: "file_change",
              status: "completed",
              filePath: "src/safe.ts",
              text: allowedHead,
              textTruncated: true,
              nextTextOffset: allowedHead.length,
            }),
            threadItem(2, {
              itemId: "fc-inter-overlap",
              type: "file_change",
              status: "completed",
              filePath: "src/safe.ts",
              text: allowedHead,
              textTruncated: true,
              nextTextOffset: allowedHead.length,
            }),
            threadItem(3, {
              itemId: "fc-inter-second-chunk-gap",
              type: "file_change",
              status: "completed",
              filePath: "src/safe.ts",
              text: allowedHead,
              textTruncated: true,
              nextTextOffset: allowedHead.length,
            }),
            threadItem(4, {
              itemId: "msg-utf8-byte-unit-mismatch",
              type: "assistant_message",
              status: "completed",
              text: "head",
              textTruncated: true,
              nextTextOffset: 4,
            }),
            threadItem(5, {
              itemId: "msg-utf16-contiguous",
              type: "assistant_message",
              status: "completed",
              text: "head",
              textTruncated: true,
              nextTextOffset: 4,
            }),
          ],
          hasMore: false,
          nextPosition: 5,
        };
      },
    });
    const [interGapSession] = await interGapAdapter.discoverSessions();
    const interGapHistory = await interGapAdapter.readHistory(interGapSession!);
    expect(interGapHistory).toEqual([
      expect.objectContaining({
        id: "msg-utf16-contiguous",
        kind: "message",
        text: "head🚀日本語 ok",
      }),
    ]);
    // None of the discontinuous items ever fetched past their gap or overlap!
    expect(requestedOffsetsByItem.get("fc-inter-forward-gap")).toEqual([allowedHead.length]);
    expect(requestedOffsetsByItem.get("fc-inter-overlap")).toEqual([allowedHead.length]);
    expect(requestedOffsetsByItem.get("fc-inter-second-chunk-gap")).toEqual([
      allowedHead.length,
      allowedHead.length + allowedMid.length,
    ]);
    expect(requestedOffsetsByItem.get("msg-utf8-byte-unit-mismatch")).toEqual([4]);

    // 3. Recovery: once the server fixes the gap and delivers the real contiguous chunks
    //    (which include the blocked .env section), blocklist inspection catches .env and blocks it,
    //    while a genuinely safe contiguous patch recovers and publishes cleanly.
    let recoveryPoll = 0;
    const recoveryAdapter = new T3ThreadAdapter({
      threadId: "synthetic-gap-recovery",
      pollIntervalMs: POLL_MS,
      fetcher: async (req) => {
        if (req.itemId === "fc-recover-blocked") {
          if (req.textOffset === allowedHead.length) {
            return {
              threadId: "synthetic-gap-recovery",
              items: [
                threadItem(1, {
                  itemId: "fc-recover-blocked",
                  type: "file_change",
                  status: "completed",
                  text: skippedEnvSection,
                  textTruncated: true,
                  nextTextOffset: allowedHead.length + skippedEnvSection.length,
                }),
              ],
              hasMore: false,
              nextPosition: null,
            };
          }
          if (req.textOffset === allowedHead.length + skippedEnvSection.length) {
            return {
              threadId: "synthetic-gap-recovery",
              items: [
                threadItem(1, {
                  itemId: "fc-recover-blocked",
                  type: "file_change",
                  status: "completed",
                  text: allowedTail,
                  textTruncated: false,
                  nextTextOffset: null,
                }),
              ],
              hasMore: false,
              nextPosition: null,
            };
          }
        }
        if (req.itemId === "fc-recover-safe") {
          if (req.textOffset === allowedHead.length) {
            return {
              threadId: "synthetic-gap-recovery",
              items: [
                threadItem(2, {
                  itemId: "fc-recover-safe",
                  type: "file_change",
                  status: "completed",
                  text: allowedMid,
                  textTruncated: true,
                  nextTextOffset:
                    recoveryPoll === 1
                      ? allowedHead.length + allowedMid.length + 40 // Poll 1: gap!
                      : allowedHead.length + allowedMid.length, // Poll 2: contiguous!
                }),
              ],
              hasMore: false,
              nextPosition: null,
            };
          }
          if (req.textOffset === allowedHead.length + allowedMid.length) {
            return {
              threadId: "synthetic-gap-recovery",
              items: [
                threadItem(2, {
                  itemId: "fc-recover-safe",
                  type: "file_change",
                  status: "completed",
                  text: allowedTail,
                  textTruncated: false,
                  nextTextOffset: null,
                }),
              ],
              hasMore: false,
              nextPosition: null,
            };
          }
        }
        recoveryPoll += 1;
        const after = req.afterPosition ?? -1;
        const all = [
          threadItem(1, {
            itemId: "fc-recover-blocked",
            type: "file_change",
            status: "completed",
            filePath: "src/safe.ts",
            text: allowedHead,
            textTruncated: true,
            // Poll 1: forward gap skipping .env; Poll 2: contiguous offset so .env is inspected & blocked!
            nextTextOffset:
              recoveryPoll === 1
                ? allowedHead.length + skippedEnvSection.length
                : allowedHead.length,
          }),
          threadItem(2, {
            itemId: "fc-recover-safe",
            type: "file_change",
            status: "completed",
            filePath: "src/safe.ts",
            text: allowedHead,
            textTruncated: true,
            nextTextOffset: allowedHead.length,
          }),
        ].filter((it) => it.position > after);
        return {
          threadId: "synthetic-gap-recovery",
          items: all,
          hasMore: false,
          nextPosition: all.at(-1)?.position ?? null,
        };
      },
    });
    const [recoverySession] = await recoveryAdapter.discoverSessions();
    expect(await recoveryAdapter.readHistory(recoverySession!)).toEqual([]);
    const recoveryLive: RawAgentEvent[] = [];
    const recoveryErrors: Error[] = [];
    const stopRecovery = await recoveryAdapter.watch(
      recoverySession!,
      (ev) => recoveryLive.push(ev),
      (err) => recoveryErrors.push(err),
    );
    try {
      await until(() => recoveryPoll >= 2 && recoveryLive.length >= 1, 2000);
      await new Promise((resolve) => setTimeout(resolve, 35));
      expect(recoveryErrors).toEqual([]);
      expect(recoveryLive).toHaveLength(1);
      expect(recoveryLive[0]).toMatchObject({
        id: "fc-recover-safe",
        kind: "file_change",
        filePath: "src/safe.ts",
      });
    } finally {
      stopRecovery();
    }
  });

  test("Astra PR25 Review Follow-up 3 (Finding 4): truncated command_execution and dynamic_tool withhold text-derived command and rawStdout until complete text can be masked", async () => {
    const cmdPrefix = "SYNTH_CMD_SPLIT_";
    const cmdSuffix = "LITERAL_771122";
    const fullCmdSecret = `${cmdPrefix}${cmdSuffix}`;
    const outPrefix = "SYNTH_OUT_SPLIT_";
    const outSuffix = "LITERAL_993344";
    const fullOutSecret = `${outPrefix}${outSuffix}`;
    const thread = { threadId: "synthetic-cmd-trunc-guard" };

    const runningTruncCmd = threadItem(1, {
      itemId: "cmd-split-1",
      type: "command_execution",
      title: "Run diagnostic command",
      status: "running",
      text: `$ echo ${cmdPrefix}`,
      textTruncated: true,
      nextTextOffset: `$ echo ${cmdPrefix}`.length,
      updatedAt: "2026-12-08T01:10:00.000Z",
    });
    const completedTruncCmd = threadItem(2, {
      itemId: "cmd-split-2",
      type: "command_execution",
      title: "Check output",
      status: "completed",
      text: `$ echo ${cmdPrefix}\noutput=${outPrefix}`,
      textTruncated: true,
      nextTextOffset: null,
      updatedAt: "2026-12-08T01:10:01.000Z",
    });
    const truncatedDynTool = threadItem(3, {
      itemId: "dyn-split-3",
      type: "dynamic_tool",
      title: "Run tool",
      status: "completed",
      text: JSON.stringify({
        toolName: "custom_exec",
        summary: `Exec ${cmdPrefix}`,
        command: `run ${cmdPrefix}`,
        output: `out ${outPrefix}`,
      }),
      textTruncated: true,
      nextTextOffset: null,
      updatedAt: "2026-12-08T01:10:02.000Z",
    });
    const truncatedBlockedCmd = threadItem(4, {
      itemId: "cmd-blocked-4",
      type: "command_execution",
      title: "Inspect file",
      status: "completed",
      text: `$ cat .env && echo ${cmdPrefix}`,
      textTruncated: true,
      nextTextOffset: null,
      updatedAt: "2026-12-08T01:10:03.000Z",
    });
    const completeCmd = threadItem(1, {
      itemId: "cmd-split-1",
      type: "command_execution",
      title: "Run diagnostic command",
      status: "completed",
      text: `$ echo ${fullCmdSecret}\nresult=${fullOutSecret}`,
      textTruncated: false,
      nextTextOffset: null,
      updatedAt: "2026-12-08T01:10:10.000Z",
    });

    // 1. Direct parseT3ThreadItems withholds all text-derived fields while textTruncated is true
    //    and still drops commands whose truncated line 0 references a blocked artifact (.env).
    const parsedTrunc = parseT3ThreadItems([
      runningTruncCmd,
      completedTruncCmd,
      truncatedDynTool,
      truncatedBlockedCmd,
    ]);
    expect(parsedTrunc).toHaveLength(3);
    expect(parsedTrunc[0]).toMatchObject({
      id: "cmd-split-1",
      kind: "tool_call",
      toolName: "command_execution",
      summary: "Run diagnostic command",
    });
    expect((parsedTrunc[0] as { command?: string }).command).toBeUndefined();
    expect((parsedTrunc[0] as { rawStdout?: string }).rawStdout).toBeUndefined();
    expect(parsedTrunc[1]).toMatchObject({
      id: "cmd-split-2",
      kind: "tool_call",
      toolName: "command_execution",
      summary: "Check output",
    });
    expect((parsedTrunc[1] as { command?: string }).command).toBeUndefined();
    expect((parsedTrunc[1] as { rawStdout?: string }).rawStdout).toBeUndefined();
    expect(parsedTrunc[2]).toMatchObject({
      id: "dyn-split-3",
      kind: "tool_call",
      toolName: "dynamic_tool",
      summary: "Run tool",
    });
    expect((parsedTrunc[2] as { command?: string }).command).toBeUndefined();
    expect((parsedTrunc[2] as { rawStdout?: string }).rawStdout).toBeUndefined();
    expect(JSON.stringify(parsedTrunc)).not.toContain(cmdPrefix);
    expect(JSON.stringify(parsedTrunc)).not.toContain(outPrefix);

    // 2. End-to-end through PeekfeedSidecarServer /api/host/ingest/t3 push ingestion AND guest
    //    projection with BOTH includeRawStdout: false AND includeRawStdout: true.
    for (const includeRawStdout of [false, true]) {
      const session = new SharedStreamSession({
        title: `T3 cmd trunc guard (rawStdout=${includeRawStdout})`,
        publisher: { kind: "custom" },
        admissionMode: "auto",
        scope: { kind: "session", cutoff: { mode: "all" } },
        disclosure: { level: "activity_plus_chat", includeRawStdout },
        envLiterals: [fullCmdSecret, fullOutSecret],
      });
      const sidecar = new PeekfeedSidecarServer({ session, t3ThreadId: thread.threadId });
      const { localUrl } = await sidecar.start();
      try {
        const headers = {
          Authorization: `Bearer ${sidecar.hostToken}`,
          "Content-Type": "application/json",
        };
        const knockRes = await fetch(`${localUrl}/api/knock`, {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ guestName: "Cmd trunc guest" }),
        });
        const { guestToken } = (await knockRes.json()) as { guestToken: string };

        const postTrunc = await fetch(`${localUrl}/api/host/ingest/t3`, {
          method: "POST",
          headers,
          body: JSON.stringify({
            thread,
            items: [runningTruncCmd, completedTruncCmd, truncatedDynTool],
            hasMore: false,
            nextPosition: 3,
          }),
        });
        expect(postTrunc.status).toBe(200);
        expect(await postTrunc.json()).toMatchObject({
          threadId: thread.threadId,
          accepted: 3,
          nextAfterPosition: 0, // pinned by running cmd-split-1 at pos 1
          truncatedItemIds: ["cmd-split-1", "cmd-split-2", "dyn-split-3"],
          runningItemIds: ["cmd-split-1"],
        });

        const midRes = await fetch(`${localUrl}/api/stream/events`, {
          headers: { Authorization: `Bearer ${guestToken}` },
        });
        const midBody = await midRes.text();
        expect(midBody).not.toContain(cmdPrefix);
        expect(midBody).not.toContain(outPrefix);
        expect(midBody).not.toContain(fullCmdSecret);
        expect(midBody).not.toContain(fullOutSecret);
        const midEvents = (JSON.parse(midBody) as { events: Array<{ kind: string; payload: Record<string, unknown> }> }).events;
        expect(midEvents).toHaveLength(3);
        for (const ev of midEvents) {
          expect(ev.kind).toBe("activity");
          expect(ev.payload.command).toBeUndefined();
          expect(ev.payload.rawStdout).toBeUndefined();
        }

        // Complete untruncated command_execution arrives -> command & rawStdout are now masked cleanly.
        const postComplete = await fetch(`${localUrl}/api/host/ingest/t3`, {
          method: "POST",
          headers,
          body: JSON.stringify({
            thread,
            items: [completeCmd],
            hasMore: false,
            nextPosition: 3,
          }),
        });
        expect(postComplete.status).toBe(200);
        expect(await postComplete.json()).toMatchObject({
          threadId: thread.threadId,
          accepted: 1,
          nextAfterPosition: 3,
          truncatedItemIds: [],
          runningItemIds: [],
        });

        const finalRes = await fetch(`${localUrl}/api/stream/events`, {
          headers: { Authorization: `Bearer ${guestToken}` },
        });
        const finalBody = await finalRes.text();
        expect(finalBody).not.toContain(cmdPrefix);
        expect(finalBody).not.toContain(cmdSuffix);
        expect(finalBody).not.toContain(fullCmdSecret);
        expect(finalBody).not.toContain(outPrefix);
        expect(finalBody).not.toContain(outSuffix);
        expect(finalBody).not.toContain(fullOutSecret);

        const finalEvents = (JSON.parse(finalBody) as { events: Array<{ id: string; kind: string; payload: Record<string, unknown> }> }).events;
        const completedEv = finalEvents.findLast((ev) => ev.id === "cmd-split-1");
        expect(completedEv?.payload.command).toBe("echo [REDACTED:ENV]");
        if (includeRawStdout) {
          expect(completedEv?.payload.rawStdout).toBe("result=[REDACTED:ENV]");
        } else {
          expect(completedEv?.payload.rawStdout).toBeUndefined();
          expect(completedEv?.payload.suppressedFields).toContain("rawStdout");
        }
      } finally {
        await sidecar.close();
      }
    }
  });

  test("Astra PR25 Review Follow-up 3 (Finding 5): subagent summary masks complete text before display length truncation", async () => {
    const boundarySecret = "blue meadow garden";
    const multilineSecret = "amber valley\ncreek token";
    const thread = { threadId: "synthetic-subagent-summary-cutoff" };

    // 1. Secret spanning the exact ~217-character boundary:
    //    "x ".repeat(104) is 208 chars, so "blue meadow garden" occupies indices 208..226.
    const exactCutoffItem = threadItem(1, {
      itemId: "sub-cutoff-1",
      type: "subagent",
      subagentId: "node:cutoff-1",
      runId: "run:cutoff",
      title: "Boundary Researcher",
      status: "completed",
      text: `${"x ".repeat(104)}${boundarySecret}\nSecond line details`,
      textTruncated: false,
      nextTextOffset: null,
      updatedAt: "2026-12-08T01:15:00.000Z",
    });

    // 2. Secret spanning the ~217-char boundary followed by extra trailing text:
    //    after masking, [REDACTED:ENV] must remain intact and trailing text truncated with "...".
    const cutoffWithTailItem = threadItem(2, {
      itemId: "sub-cutoff-2",
      type: "subagent",
      subagentId: "node:cutoff-2",
      runId: "run:cutoff",
      title: "Trailing Researcher",
      status: "completed",
      text: `${"x ".repeat(104)}${boundarySecret} ${"z".repeat(80)}`,
      textTruncated: false,
      nextTextOffset: null,
      updatedAt: "2026-12-08T01:15:01.000Z",
    });

    // 3. Multi-line secret spanning line 1 -> line 2 must also be masked before line 1 is shown.
    const multilineItem = threadItem(3, {
      itemId: "sub-cutoff-3",
      type: "subagent",
      subagentId: "node:cutoff-3",
      runId: "run:cutoff",
      title: "Multiline Researcher",
      status: "completed",
      text: `${multilineSecret}\nAll checks passed`,
      textTruncated: false,
      nextTextOffset: null,
      updatedAt: "2026-12-08T01:15:02.000Z",
    });

    // 4. Long benign first line without secrets is still truncated cleanly to <= 220 chars after projection.
    const benignLongItem = threadItem(4, {
      itemId: "sub-cutoff-4",
      type: "subagent",
      subagentId: "node:cutoff-4",
      runId: "run:cutoff",
      title: "Benign Researcher",
      status: "completed",
      text: `${"a".repeat(260)}\nTrailing details`,
      textTruncated: false,
      nextTextOffset: null,
      updatedAt: "2026-12-08T01:15:03.000Z",
    });

    for (const includeSubagentLogs of [false, true]) {
      const ingest = new T3IngestState();
      const session = new SharedStreamSession({
        title: `Subagent cutoff masking (logs=${includeSubagentLogs})`,
        publisher: { kind: "custom" },
        scope: { kind: "session", cutoff: { mode: "all" } },
        disclosure: { level: "activity_plus_chat", includeSubagentLogs },
        envLiterals: [boundarySecret, multilineSecret],
      });

      const page = ingest.ingestPage(
        {
          thread,
          items: [exactCutoffItem, cutoffWithTailItem, multilineItem, benignLongItem],
          hasMore: false,
          nextPosition: 4,
        },
        { threadId: thread.threadId },
      );
      expect(page.updates).toHaveLength(4);
      for (const ev of page.updates) {
        session.ingest(ev);
      }

      const projected = session.getHostPreviewEvents();
      const subagentStatus = session.getHostPreviewStatus().subagents;
      const serialized = JSON.stringify({ events: projected, subagents: subagentStatus });

      expect(serialized).not.toContain("blue mead");
      expect(serialized).not.toContain("blue meadow");
      expect(serialized).not.toContain("meadow garden");
      expect(serialized).not.toContain(boundarySecret);
      expect(serialized).not.toContain("amber valley");
      expect(serialized).not.toContain("creek token");

      const byId = new Map(
        projected.map((ev) => [ev.id, ev]),
      );
      const ev1 = byId.get("sub-cutoff-1");
      const ev2 = byId.get("sub-cutoff-2");
      const ev3 = byId.get("sub-cutoff-3");
      const ev4 = byId.get("sub-cutoff-4");
      expect(ev1?.kind).toBe("subagent_summary");
      expect(ev2?.kind).toBe("subagent_summary");
      expect(ev3?.kind).toBe("subagent_summary");
      expect(ev4?.kind).toBe("subagent_summary");

      if (ev1?.kind === "subagent_summary") {
        expect(ev1.payload.logsHidden).toBe(!includeSubagentLogs);
        expect(ev1.payload.summary).toBe(`${"x ".repeat(104)}[REDACTED:ENV]`);
        expect(ev1.redactions.categories).toContain("env_literal");
        if (!includeSubagentLogs) {
          expect(ev1.payload.transcript).toBeUndefined();
        }
      }
      if (ev2?.kind === "subagent_summary") {
        expect(ev2.payload.summary).toBe(`${"x ".repeat(104)}[REDACTED:ENV]...`);
        expect(ev2.redactions.categories).toContain("env_literal");
      }
      if (ev3?.kind === "subagent_summary") {
        expect(ev3.payload.summary).toBe("[REDACTED:ENV]");
        expect(ev3.redactions.categories).toContain("env_literal");
      }
      if (ev4?.kind === "subagent_summary") {
        expect(ev4.payload.summary).toBe(`${"a".repeat(217)}...`);
        expect(ev4.payload.summary?.length).toBe(220);
      }
    }
  });

  test("Astra PR25 Review Follow-up 4 (High): multiline redaction preserves first-line boundary without pulling hidden line 2+ text into subagent summary", () => {
    const multilineSecret = "amber valley\ncreek token";
    const spoofSecret = "[REDACTED:ENV] synthFrag\nsynthTail";
    const thread = { threadId: "synthetic-multiline-boundary" };

    // 1. Bare multiline secret followed by hidden line-2 text.
    const bareItem = threadItem(1, {
      itemId: "sub-ml-bare",
      type: "subagent",
      subagentId: "node:ml-bare",
      runId: "run:ml",
      title: "Bare Multiline Worker",
      status: "completed",
      text: "amber valley\ncreek token private follow-up",
      textTruncated: false,
      nextTextOffset: null,
      updatedAt: "2026-12-08T01:20:00.000Z",
    });

    // 2. Prefixed multiline secret followed by hidden line-2 text.
    const prefixedItem = threadItem(2, {
      itemId: "sub-ml-prefix",
      type: "subagent",
      subagentId: "node:ml-prefix",
      runId: "run:ml",
      title: "Prefixed Multiline Worker",
      status: "completed",
      text: "Step: amber valley\ncreek token private follow-up",
      textTruncated: false,
      nextTextOffset: null,
      updatedAt: "2026-12-08T01:20:01.000Z",
    });

    // 3. Earlier single-line secret + multiline crossing secret on line 1.
    const multiTokenItem = threadItem(3, {
      itemId: "sub-ml-multi-token",
      type: "subagent",
      subagentId: "node:ml-multi-token",
      runId: "run:ml",
      title: "Multi-token Worker",
      status: "completed",
      text: "Run sk-proj-1234567890abcdef1234 then amber valley\ncreek token private follow-up",
      textTruncated: false,
      nextTextOffset: null,
      updatedAt: "2026-12-08T01:20:02.000Z",
    });

    // 4. Multiline PEM private key crossing line 1 -> line 3 followed by hidden line-3 text.
    const pemItem = threadItem(4, {
      itemId: "sub-ml-pem",
      type: "subagent",
      subagentId: "node:ml-pem",
      runId: "run:ml",
      title: "PEM Worker",
      status: "completed",
      text: "Key: -----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEA\n-----END RSA PRIVATE KEY----- private follow-up",
      textTruncated: false,
      nextTextOffset: null,
      updatedAt: "2026-12-08T01:20:03.000Z",
    });

    // 5. Multiline JSON secret field crossing line 1 -> line 2 followed by hidden line-2 text.
    const jsonSecretItem = threadItem(5, {
      itemId: "sub-ml-json",
      type: "subagent",
      subagentId: "node:ml-json",
      runId: "run:ml",
      title: "JSON Secret Worker",
      status: "completed",
      text: "{\"password\": \"part1\npart2\"} private follow-up",
      textTruncated: false,
      nextTextOffset: null,
      updatedAt: "2026-12-08T01:20:04.000Z",
    });

    // 6. Adversarial placeholder-prefix spoofing: must fail closed (never leak synthFrag or private follow-up).
    const spoofItem = threadItem(6, {
      itemId: "sub-ml-spoof",
      type: "subagent",
      subagentId: "node:ml-spoof",
      runId: "run:ml",
      title: "Spoof Guard Worker",
      status: "completed",
      text: "[REDACTED:ENV] synthFrag\nsynthTail synthFrag private follow-up",
      textTruncated: false,
      nextTextOffset: null,
      updatedAt: "2026-12-08T01:20:05.000Z",
    });

    const ingest = new T3IngestState();
    const session = new SharedStreamSession({
      title: "Subagent multiline boundary hardening",
      publisher: { kind: "custom" },
      scope: { kind: "session", cutoff: { mode: "all" } },
      disclosure: { level: "activity_plus_chat", includeSubagentLogs: false },
      envLiterals: [multilineSecret, spoofSecret],
    });

    const page = ingest.ingestPage(
      {
        thread,
        items: [bareItem, prefixedItem, multiTokenItem, pemItem, jsonSecretItem, spoofItem],
        hasMore: false,
        nextPosition: 6,
      },
      { threadId: thread.threadId },
    );
    expect(page.updates).toHaveLength(6);
    for (const ev of page.updates) {
      session.ingest(ev);
    }

    const projected = session.getHostPreviewEvents();
    const subagentStatus = session.getHostPreviewStatus().subagents;
    const serialized = JSON.stringify({ events: projected, subagents: subagentStatus });

    expect(serialized).not.toContain("amber valley");
    expect(serialized).not.toContain("creek token");
    expect(serialized).not.toContain("private follow-up");
    expect(serialized).not.toContain("MIIEowIBAAKCAQEA");
    expect(serialized).not.toContain("part1");
    expect(serialized).not.toContain("part2");
    expect(serialized).not.toContain("synthFrag");
    expect(serialized).not.toContain("synthTail");

    const byId = new Map(projected.map((ev) => [ev.id, ev]));

    const bareEv = byId.get("sub-ml-bare");
    expect(bareEv?.kind).toBe("subagent_summary");
    if (bareEv?.kind === "subagent_summary") {
      expect(bareEv.payload.logsHidden).toBe(true);
      expect(bareEv.payload.transcript).toBeUndefined();
      expect(bareEv.payload.summary).toBe("[REDACTED:ENV]");
      expect(bareEv.redactions.categories).toContain("env_literal");
    }

    const prefixedEv = byId.get("sub-ml-prefix");
    expect(prefixedEv?.kind).toBe("subagent_summary");
    if (prefixedEv?.kind === "subagent_summary") {
      expect(prefixedEv.payload.logsHidden).toBe(true);
      expect(prefixedEv.payload.transcript).toBeUndefined();
      expect(prefixedEv.payload.summary).toBe("Step: [REDACTED:ENV]");
      expect(prefixedEv.redactions.categories).toContain("env_literal");
    }

    const multiTokenEv = byId.get("sub-ml-multi-token");
    expect(multiTokenEv?.kind).toBe("subagent_summary");
    if (multiTokenEv?.kind === "subagent_summary") {
      expect(multiTokenEv.payload.summary).toBe("Run [REDACTED:API_KEY] then [REDACTED:ENV]");
      expect(multiTokenEv.redactions.categories).toContain("api_key");
      expect(multiTokenEv.redactions.categories).toContain("env_literal");
    }

    const pemEv = byId.get("sub-ml-pem");
    expect(pemEv?.kind).toBe("subagent_summary");
    if (pemEv?.kind === "subagent_summary") {
      expect(pemEv.payload.summary).toBe("Key: [REDACTED:PRIVATE_KEY]");
      expect(pemEv.redactions.categories).toContain("private_key");
    }

    const jsonEv = byId.get("sub-ml-json");
    expect(jsonEv?.kind).toBe("subagent_summary");
    if (jsonEv?.kind === "subagent_summary") {
      expect(jsonEv.payload.summary).toBe("{\"password\": \"[REDACTED:SECRET]");
      expect(jsonEv.redactions.categories).toContain("secret_field");
    }

    const spoofEv = byId.get("sub-ml-spoof");
    expect(spoofEv?.kind).toBe("subagent_summary");
    if (spoofEv?.kind === "subagent_summary") {
      expect(spoofEv.payload.summary).toBeUndefined();
    }

    // Direct RedactionPipeline.project check as well (bare + prefixed).
    const pipeline = new RedactionPipeline({ envLiterals: [multilineSecret] });
    for (const [rawSummary, rawTranscript, expectedSummary] of [
      ["amber valley", "amber valley\ncreek token private follow-up", "[REDACTED:ENV]"],
      ["Step: amber valley", "Step: amber valley\ncreek token private follow-up", "Step: [REDACTED:ENV]"],
    ] as const) {
      const res = pipeline.project(
        {
          id: "direct-ml-1",
          ts: "2026-12-08T01:20:10.000Z",
          kind: "subagent_event",
          parentEventId: "parent-1",
          childId: "child-1",
          title: "Direct Worker",
          status: "done",
          summary: rawSummary,
          rawTranscript,
        },
        1,
        {
          level: "activity_plus_chat",
          includeSubagentLogs: false,
          includeRawStdout: false,
          includeRawFileContent: false,
          redactPii: true,
          attachmentPolicy: "metadata_only",
        },
      );
      expect(res.status).toBe("emitted");
      if (res.status === "emitted" && res.event.kind === "subagent_summary") {
        expect(res.event.payload.summary).toBe(expectedSummary);
        expect(res.event.payload.transcript).toBeUndefined();
        expect(JSON.stringify(res.event)).not.toContain("amber valley");
        expect(JSON.stringify(res.event)).not.toContain("creek token");
        expect(JSON.stringify(res.event)).not.toContain("private follow-up");
      }
    }
  });

  test("Astra PR25 High Finding: standalone CR (\\r) and Unicode line separators (\\u2028, \\u2029) preserve first-line boundary during multiline subagent summary redaction", () => {
    const separators = [
      { label: "cr", sep: "\r" },
      { label: "ls", sep: "\u2028" },
      { label: "ps", sep: "\u2029" },
    ] as const;

    for (const { label, sep } of separators) {
      const multilineSecret = `amber valley${sep}creek token`;
      const rawText = `Step: amber valley${sep}creek token private follow-up`;

      // 1. End-to-end via T3IngestState -> SharedStreamSession (includeSubagentLogs: false).
      const thread = { threadId: `thr-unicode-eol-${label}` };
      const ingest = new T3IngestState();
      const page = ingest.ingestPage(
        {
          thread,
          hasMore: false,
          nextPosition: 1,
          items: [
            threadItem(1, {
              itemId: `sub-eol-${label}`,
              type: "subagent",
              subagentId: `node:eol-${label}`,
              runId: `run:eol-${label}`,
              title: `Worker ${label}`,
              status: "completed",
              text: rawText,
              textTruncated: false,
              nextTextOffset: null,
              updatedAt: "2026-12-08T01:25:00.000Z",
            }),
          ],
        },
        { threadId: thread.threadId },
      );
      expect(page.updates).toHaveLength(1);
      const parsed = page.updates[0]!;
      expect(parsed.kind).toBe("subagent_event");
      if (parsed.kind === "subagent_event") {
        expect(parsed.summary).toBe("Step: amber valley");
        expect(parsed.rawTranscript).toBe(rawText);
      }

      const session = new SharedStreamSession({
        title: `Subagent ${label} Boundary Test`,
        publisher: { kind: "custom", sessionId: `sub-eol-${label}` },
        scope: { kind: "session", cutoff: { mode: "all" } },
        disclosure: {
          level: "activity_plus_chat",
          includeSubagentLogs: false,
          includeRawStdout: false,
          includeRawFileContent: false,
          redactPii: true,
        },
        admissionMode: "auto",
        envLiterals: [multilineSecret],
      });
      session.ingest(parsed);

      const projected = session.getHostPreviewEvents();
      const subagentStatus = session.getHostPreviewStatus().subagents;
      const serialized = JSON.stringify({ events: projected, subagents: subagentStatus });

      expect(serialized).not.toContain("amber valley");
      expect(serialized).not.toContain("creek token");
      expect(serialized).not.toContain("private follow-up");

      const ev = projected.find((e) => e.id === `sub-eol-${label}`);
      expect(ev?.kind).toBe("subagent_summary");
      if (ev?.kind === "subagent_summary") {
        expect(ev.payload.logsHidden).toBe(true);
        expect(ev.payload.transcript).toBeUndefined();
        expect(ev.payload.summary).toBe("Step: [REDACTED:ENV]");
        expect(ev.redactions.categories).toContain("env_literal");
      }

      // 2. Direct RedactionPipeline.project check under includeSubagentLogs: false.
      const pipeline = new RedactionPipeline({ envLiterals: [multilineSecret] });
      const res = pipeline.project(
        {
          id: `direct-eol-${label}`,
          ts: "2026-12-08T01:25:00.000Z",
          kind: "subagent_event",
          parentEventId: "parent-1",
          childId: `child-${label}`,
          title: `Direct Worker ${label}`,
          status: "done",
          summary: "Step: amber valley",
          rawTranscript: rawText,
        },
        1,
        {
          level: "activity_plus_chat",
          includeSubagentLogs: false,
          includeRawStdout: false,
          includeRawFileContent: false,
          redactPii: true,
          attachmentPolicy: "metadata_only",
        },
      );
      expect(res.status).toBe("emitted");
      if (res.status === "emitted" && res.event.kind === "subagent_summary") {
        expect(res.event.payload.logsHidden).toBe(true);
        expect(res.event.payload.transcript).toBeUndefined();
        expect(res.event.payload.summary).toBe("Step: [REDACTED:ENV]");
        expect(JSON.stringify(res.event)).not.toContain("amber valley");
        expect(JSON.stringify(res.event)).not.toContain("creek token");
        expect(JSON.stringify(res.event)).not.toContain("private follow-up");
      }
    }
  });
});
