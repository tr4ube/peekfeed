import { describe, expect, test } from "bun:test";
import { setTimeout as delay } from "node:timers/promises";
import { PollingSyncBridge } from "../src/adapters/live-sync.ts";
import {
  parseT3ThreadItems,
  reduceT3ThreadPage,
  T3IngestState,
  T3ThreadAdapter,
  unwrapT3ThreadRead,
  type T3ThreadFetcher,
  type T3ThreadItem,
} from "../src/adapters/t3-thread.ts";
import type { RawAgentEvent } from "../src/core/model.ts";
import { RedactionPipeline } from "../src/security/projection.ts";

const POLL_MS = 5;

async function until(condition: () => boolean): Promise<void> {
  const deadline = Date.now() + 1000;
  while (!condition()) {
    if (Date.now() >= deadline) throw new Error("Timed out waiting for a poll");
    await delay(POLL_MS);
  }
}

function message(id: string, text = id): RawAgentEvent {
  return { id, ts: 1, kind: "message", role: "assistant", text };
}

function threadItem(position: number, item: Partial<T3ThreadItem> = {}): T3ThreadItem {
  return {
    itemId: `item-${position}`,
    position,
    type: "user_message",
    status: "completed",
    text: "Synthetic message",
    updatedAt: "2026-01-01T00:00:00Z",
    ...item,
  };
}

describe("PollingSyncBridge", () => {
  test("polls immediately, advances its cursor and emits each ID and revision pair once", async () => {
    const plain = message("plain");
    const running = message("reply", "Starting");
    const completed = message("reply", "Finished");
    const cursors: number[] = [];
    const received: RawAgentEvent[] = [];
    const bridge = new PollingSyncBridge({
      initialCursor: 0,
      pollIntervalMs: POLL_MS,
      fetchDelta: async (cursor) => {
        cursors.push(cursor);
        const isComplete = cursor >= 2 && cursor !== 4;
        const revisionKeys = { reply: isComplete ? "complete" : "running" };
        return {
          events: [plain, isComplete ? completed : running, plain],
          nextCursor: cursor + 1,
          revisionKeys,
        };
      },
      onEvent: (event) => received.push(event),
    });
    const stop = bridge.start();
    try {
      expect(cursors).toEqual([0]);
      await until(() => cursors.length >= 6);
      expect(cursors.slice(0, 6)).toEqual([0, 1, 2, 3, 4, 5]);
      expect(received).toEqual([plain, running, completed]);
    } finally {
      stop();
    }
  });

  test("serializes slow polls and repeated start calls", async () => {
    let releaseFirst!: () => void;
    const waiting = new Promise<void>((resolve) => { releaseFirst = resolve; });
    const cursors: number[] = [];
    const bridge = new PollingSyncBridge({
      initialCursor: 7,
      pollIntervalMs: POLL_MS,
      fetchDelta: async (cursor) => {
        cursors.push(cursor);
        if (cursor === 7) await waiting;
        return { events: [], nextCursor: cursor + 1 };
      },
      onEvent: () => {},
    });
    const stop = bridge.start();
    try {
      expect(bridge.start()).toBe(stop);
      await delay(4 * POLL_MS);
      expect(cursors).toEqual([7]);
      releaseFirst();
      await until(() => cursors.length >= 2);
      expect(cursors.slice(0, 2)).toEqual([7, 8]);
    } finally {
      stop();
      releaseFirst();
    }
  });

  test("reports transient errors and retries the same cursor", async () => {
    const received: RawAgentEvent[] = [];
    const errors: Error[] = [];
    const cursors: number[] = [];
    const recovered = message("recovered");
    const failure = new Error("Synthetic fetch failure");
    const bridge = new PollingSyncBridge({
      initialCursor: 3,
      pollIntervalMs: POLL_MS,
      fetchDelta: async (cursor) => {
        cursors.push(cursor);
        if (cursors.length === 1) throw failure;
        return { events: [recovered], nextCursor: cursor + 1 };
      },
      onEvent: (event) => received.push(event),
      onError: (error) => errors.push(error),
    });
    const stop = bridge.start();
    try {
      await until(() => received.length > 0);
      expect(cursors.slice(0, 2)).toEqual([3, 3]);
      expect(errors).toEqual([failure]);
      expect(received).toEqual([recovered]);
    } finally {
      stop();
    }
  });

  test("stopping an in-flight poll suppresses its emissions and subsequent polls", async () => {
    let release!: () => void;
    const waiting = new Promise<void>((resolve) => { release = resolve; });
    let polls = 0;
    const received: RawAgentEvent[] = [];
    const bridge = new PollingSyncBridge({
      initialCursor: 0,
      pollIntervalMs: POLL_MS,
      fetchDelta: async () => {
        polls++;
        await waiting;
        return { events: [message("late")], nextCursor: 1 };
      },
      onEvent: (event) => received.push(event),
    });
    const stop = bridge.start();
    stop();
    stop();
    release();
    await delay(4 * POLL_MS);
    expect(received).toEqual([]);
    expect(polls).toBe(1);
  });

  test("stopping inside the event callback stops delivery of the rest of the batch", async () => {
    const received: RawAgentEvent[] = [];
    const first = message("first");
    const bridge = new PollingSyncBridge({
      initialCursor: 0,
      pollIntervalMs: POLL_MS,
      fetchDelta: async () => ({ events: [first, message("second")], nextCursor: 1 }),
      onEvent: (event) => {
        received.push(event);
        bridge.stop();
      },
    });
    const stop = bridge.start();
    try {
      await until(() => received.length > 0);
      expect(received).toEqual([first]);
    } finally {
      stop();
    }
  });
});

describe("T3 thread items", () => {
  test("drops reasoning, empty workspace notices and internal path reads", () => {
    const events = parseT3ThreadItems([
      threadItem(0, { type: "reasoning", text: "Synthetic hidden reasoning" }),
      threadItem(1, { type: "assistant_message", title: "Workspace ready", text: "  " }),
      threadItem(2, { type: "dynamic_tool", input: '{"filePath":"T3-CONTEXT.md"}' }),
      threadItem(3, { type: "command_execution", command: "cat /example/handoffs/next.md" }),
      threadItem(4, { type: "dynamic_tool", input: { path: ".t3/context.md" } }),
      threadItem(5, {
        type: "dynamic_tool",
        input: JSON.stringify({ path: "X:\\example\\antigravity-acp\\context.md" }),
      }),
      threadItem(6, { text: "Please review the reports." }),
      threadItem(7, { type: "assistant_message", text: "  Found two reports.\n" }),
    ]);
    expect(events).toMatchObject([
      { id: "item-6", kind: "message", role: "user", speaker: { name: "user", kind: "human" },
        text: "Please review the reports." },
      { id: "item-7", kind: "message", role: "assistant", speaker: { name: "assistant", kind: "agent" },
        text: "  Found two reports.\n" },
    ]);
    expect(events.map(({ id }) => id)).toEqual(["item-6", "item-7"]);
  });

  test("keeps tool outputs in rawStdout and suppresses them in the default projection", () => {
    const dummyOutput = "DUMMY_TOOL_OUTPUT_480";
    const events = parseT3ThreadItems([
      threadItem(0, {
        type: "dynamic_tool",
        toolName: "read_file",
        input: '{"file_path":"src/example.ts","description":"Read source"}',
        output: dummyOutput,
      }),
      threadItem(1, {
        type: "command_execution",
        title: "Run tests",
        aggregatedOutput: "Synthetic test summary",
      }),
    ]);
    expect(events).toMatchObject([
      { kind: "tool_call", toolName: "read_file", summary: "Read source",
        filePath: "src/example.ts", rawStdout: dummyOutput },
      { kind: "tool_call", toolName: "command_execution", summary: "Run tests",
        rawStdout: "Synthetic test summary" },
    ]);
    const result = new RedactionPipeline().project(events[0]!, 1);
    expect(result).toMatchObject({
      status: "emitted",
      event: { kind: "activity", payload: { suppressedFields: ["rawStdout"] } },
    });
    expect(JSON.stringify(result)).not.toContain(dummyOutput);
  });
});

describe("T3 page reduction", () => {
  test("unwraps direct, structured, and text MCP results and validates the page", () => {
    const page = {
      thread: { threadId: "thread:synthetic" },
      items: [threadItem(1)],
      hasMore: false,
      nextPosition: 1,
    };
    const textResult = { content: [{ type: "text", text: JSON.stringify(page) }] };
    expect(unwrapT3ThreadRead(page)).toEqual(page);
    expect(unwrapT3ThreadRead({ result: { structuredContent: page } })).toEqual(page);
    expect(unwrapT3ThreadRead(JSON.stringify({ result: textResult }))).toEqual(page);
    expect(() => unwrapT3ThreadRead({ ...textResult, isError: true })).toThrow("Invalid response");
    expect(() => unwrapT3ThreadRead({ ...page, items: {} })).toThrow("Invalid response");
    expect(() => unwrapT3ThreadRead({ ...page, items: [null] })).toThrow("Invalid item");
    expect(() => unwrapT3ThreadRead({ ...page, hasMore: "false" })).toThrow("Invalid response");
    expect(() => unwrapT3ThreadRead({ ...page, nextPosition: 1.5 })).toThrow("Invalid response");
  });

  test("rewinds to the earliest mutable item and hashes only event content", () => {
    const items = [
      threadItem(8, { status: "running", textTruncated: true }),
      threadItem(4, { status: "pending", updatedAt: undefined }),
      threadItem(11),
    ];
    const page = { items, hasMore: false, nextPosition: 12 };
    const cursor = { afterPosition: 3, baseline: new Map<string, string>() };
    const initial = reduceT3ThreadPage(page, cursor);
    expect(initial).toEqual(reduceT3ThreadPage(page, cursor));
    expect(cursor.baseline.size).toBe(0);
    expect(initial.nextCursor.afterPosition).toBe(3);
    expect(initial.truncatedItemIds).toEqual(["item-8"]);
    expect(initial.runningItemIds).toEqual(["item-8", "item-4"]);
    const stillTruncated = reduceT3ThreadPage({
      ...page,
      items: items.map((item) => ({
        ...item,
        status: "completed",
        updatedAt: "2026-01-02T00:00:00Z",
        text: item.position === 8 ? "Partial output" : item.text,
      })),
    }, initial.nextCursor);
    expect(stillTruncated.nextCursor.afterPosition).toBe(7);

    const complete = reduceT3ThreadPage({
      ...page,
      items: items.map((item) => ({
        ...item,
        status: "completed",
        textTruncated: false,
        updatedAt: "2026-01-02T00:00:00Z",
        text: item.position === 8 ? "Final output" : item.text,
      })),
    }, initial.nextCursor);
    expect(complete.nextCursor.afterPosition).toBe(12);
    expect(complete.skipped).toBe(2);
    expect(complete.updates).toMatchObject([{ event: { id: "item-8", text: "Final output" } }]);
    expect(complete.updates[0]?.revision).toMatch(/^[a-f0-9]{64}$/);
  });

  test("keeps a mutable item pinned across pages and isolates thread revisions", () => {
    const ingest = new T3IngestState();
    const thread = { threadId: "thread:synthetic" };
    const running = {
      thread,
      items: [threadItem(4, { status: "waiting" })],
      hasMore: true,
      nextPosition: 4,
    };
    expect(ingest.ingestPage(running)).toMatchObject({ nextAfterPosition: 3, hasMore: true });
    const later = { thread, items: [threadItem(9)], hasMore: false, nextPosition: 9 };
    expect(ingest.ingestPage(later)).toMatchObject({ nextAfterPosition: 3, skipped: 0 });
    expect(ingest.ingestPage(later)).toMatchObject({ nextAfterPosition: 3, skipped: 1, updates: [] });
    expect(ingest.ingestPage({ ...later, thread: { threadId: "thread:other" } }).updates).toHaveLength(1);

    const done = { ...running, hasMore: false, items: [threadItem(4)] };
    expect(ingest.ingestPage(done)).toMatchObject({ nextAfterPosition: 9, skipped: 1, updates: [] });
    expect(ingest.ingestPage(running)).toMatchObject({ nextAfterPosition: 9, skipped: 1, updates: [] });
    const child = { ...later, thread: { ...thread, parentThreadId: "" } };
    expect(() => ingest.ingestPage(child)).toThrow(/delegated child thread/);
    expect(ingest.ingestPage(child, { allowChildThread: true }).threadId).toBe(thread.threadId);

    // Late stale running version of an already-completed item must NOT overwrite or rewind cursor
    const completedFirst = {
      thread: { threadId: "thread:order" },
      items: [threadItem(1, { itemId: "done-item", status: "completed", text: "Final answer" })],
      hasMore: false,
      nextPosition: 1,
    };
    expect(ingest.ingestPage(completedFirst)).toMatchObject({ nextAfterPosition: 1, skipped: 0 });
    const staleRunning = {
      thread: { threadId: "thread:order" },
      items: [threadItem(1, { itemId: "done-item", status: "running", text: "Old partial" })],
      hasMore: false,
      nextPosition: 1,
    };
    expect(ingest.ingestPage(staleRunning)).toMatchObject({ nextAfterPosition: 1, skipped: 1, updates: [] });

    // Distinct threads in unpinned mode emit namespaced IDs so viewers never overwrite each other
    const tA = ingest.ingestPage({
      thread: { threadId: "thread:A" },
      items: [threadItem(1, { itemId: "shared-id", text: "Thread A" })],
      hasMore: false,
      nextPosition: 1,
    });
    const tB = ingest.ingestPage({
      thread: { threadId: "thread:B" },
      items: [threadItem(1, { itemId: "shared-id", text: "Thread B" })],
      hasMore: false,
      nextPosition: 1,
    });
    expect(tA.updates[0]?.id).toBe("8:thread:A:shared-id");
    expect(tB.updates[0]?.id).toBe("8:thread:B:shared-id");
  });

  test("reconsiders an item when it transitions from missing or invalid timestamp to a valid timestamp while deduplicating identical retries", () => {
    const ingest = new T3IngestState();
    const thread = { threadId: "thread:ts-upgrade" };

    // 1. Undated item arrives first -> emitted with ts: NaN (tsOmitted: true); identical undated retry is skipped.
    const undatedPage = {
      thread,
      items: [threadItem(1, { itemId: "m-undated", updatedAt: undefined, text: "Acquires timestamp later" })],
      hasMore: false,
      nextPosition: 1,
    };
    const first = ingest.ingestPage(undatedPage);
    expect(first.updates).toHaveLength(1);
    expect(Number.isNaN(first.updates[0]!.ts)).toBe(true);
    expect(first.updates[0]!.tsOmitted).toBe(true);

    const undatedRetry = ingest.ingestPage(undatedPage);
    expect(undatedRetry.updates).toHaveLength(0);
    expect(undatedRetry.skipped).toBe(1);

    // 2. Same item acquires a valid updatedAt -> reconsidered and emitted with concrete timestamp.
    const datedPage = {
      thread,
      items: [
        threadItem(1, {
          itemId: "m-undated",
          updatedAt: "2026-12-08T00:05:00.000Z",
          text: "Acquires timestamp later",
        }),
      ],
      hasMore: false,
      nextPosition: 1,
    };
    const upgraded = ingest.ingestPage(datedPage);
    expect(upgraded.updates).toHaveLength(1);
    expect(upgraded.updates[0]!.ts).toBe(Date.parse("2026-12-08T00:05:00.000Z"));
    expect(upgraded.updates[0]!.tsOmitted).toBeUndefined();

    // 3. Subsequent identical retry and status-only valid timestamp bump are deduplicated.
    expect(ingest.ingestPage(datedPage)).toMatchObject({ updates: [], skipped: 1 });
    expect(
      ingest.ingestPage({
        thread,
        items: [
          threadItem(1, {
            itemId: "m-undated",
            updatedAt: "2026-12-08T00:06:00.000Z",
            text: "Acquires timestamp later",
          }),
        ],
        hasMore: false,
        nextPosition: 1,
      }),
    ).toMatchObject({ updates: [], skipped: 1 });

    // 4. Malformed timestamp -> valid timestamp transition is also reconsidered once.
    const malformedPage = {
      thread,
      items: [threadItem(2, { itemId: "m-malformed", updatedAt: "not-a-timestamp", text: "Fixed timestamp" })],
      hasMore: false,
      nextPosition: 2,
    };
    expect(ingest.ingestPage(malformedPage).updates).toHaveLength(1);
    expect(ingest.ingestPage(malformedPage)).toMatchObject({ updates: [], skipped: 1 });
    const fixed = ingest.ingestPage({
      thread,
      items: [
        threadItem(2, {
          itemId: "m-malformed",
          updatedAt: "2026-12-08T00:07:00.000Z",
          text: "Fixed timestamp",
        }),
      ],
      hasMore: false,
      nextPosition: 2,
    });
    expect(fixed.updates).toHaveLength(1);
    expect(fixed.updates[0]!.ts).toBe(Date.parse("2026-12-08T00:07:00.000Z"));
  });
});

describe("T3ThreadAdapter", () => {
  test("watches new messages and tools and revisits an earlier running item until it completes", async () => {
    const existing = threadItem(0);
    const user = threadItem(1, { text: "Run the tests" });
    const running = threadItem(2, { type: "assistant_message", status: "running", text: "Running tests" });
    const tool = threadItem(3, { type: "dynamic_tool", toolName: "test", output: "Synthetic passing output" });
    const cursors: number[] = [];
    let items = [existing];
    const fetcher: T3ThreadFetcher = async ({ afterPosition }) => {
      cursors.push(afterPosition);
      const delta = items.filter((item) => item.position > afterPosition);
      return { items: delta, hasMore: false, nextPosition: delta.at(-1)?.position ?? null };
    };
    const adapter = new T3ThreadAdapter({ threadId: "synthetic", pollIntervalMs: POLL_MS, fetcher });
    const [session] = await adapter.discoverSessions();
    const received: RawAgentEvent[] = [];
    const errors: Error[] = [];
    const stop = await adapter.watch(session!, (event) => received.push(event), (error) => errors.push(error));
    try {
      items = [existing, user, running, tool];
      await until(() => received.length >= 3);
      expect(received).toMatchObject([
        { id: user.itemId, kind: "message", role: "user" },
        { id: running.itemId, kind: "message", role: "assistant", text: "Running tests" },
        { id: tool.itemId, kind: "tool_call", rawStdout: "Synthetic passing output" },
      ]);
      items = [existing, user, { ...running, status: "completed", text: "Running tests — all passed" }, tool];
      await until(() => received.length >= 4 && cursors.includes(3));
      expect(cursors.slice(0, 2)).toEqual([-1, 0]);
      expect(cursors).toContain(1);
      expect(received.map(({ id }) => id)).toEqual([user.itemId, running.itemId, tool.itemId, running.itemId]);
      expect(errors).toEqual([]);
    } finally {
      stop();
    }
  });

  test("rejects delegated child threads by default to avoid marking child results delivered", async () => {
    expect(
      () =>
        new T3ThreadAdapter({
          threadId: "thread:delegated-task:sample-child",
          fetcher: async () => ({ items: [], hasMore: false, nextPosition: null }),
        }),
    ).toThrow(/delegated child thread/i);

    const adapter = new T3ThreadAdapter({
      threadId: "parent-id-misreported-as-child",
      fetcher: async () => ({
        thread: { threadId: "parent-id-misreported-as-child", parentThreadId: "real-parent" },
        items: [],
        hasMore: false,
        nextPosition: null,
      }),
    });
    const [session] = await adapter.discoverSessions();
    await expect(adapter.readHistory(session!)).rejects.toThrow(/delegated child thread/i);
  });

  test("hydrates truncated message text, skips status-only duplicates, blocks CLAUDE.local.md commands, and aborts on stop", async () => {
    let aborted = false;
    let status: "pending" | "completed" = "pending";
    const fetcher: T3ThreadFetcher = async (req, signal) => {
      signal?.addEventListener("abort", () => {
        aborted = true;
      });
      if (req.itemId === "msg-trunc") {
        return {
          items: [
            {
              itemId: "msg-trunc",
              position: 1,
              type: "assistant_message",
              status: "completed",
              text: " part-2",
              textTruncated: false,
              nextTextOffset: null,
            },
          ],
          hasMore: false,
          nextPosition: null,
        };
      }
      const all: T3ThreadItem[] = [
        threadItem(0, { type: "command_execution", command: "cat CLAUDE.local.md", summary: "Read local instructions" }),
        threadItem(1, {
          itemId: "msg-trunc",
          type: "assistant_message",
          status: "completed",
          text: "part-1",
          textTruncated: true,
          nextTextOffset: 6,
        }),
        threadItem(2, {
          itemId: "msg-pending",
          type: "assistant_message",
          status,
          text: "Same text",
        }),
      ];
      const delta = all.filter((i) => i.position > (req.afterPosition ?? -1));
      return { items: delta, hasMore: false, nextPosition: delta.at(-1)?.position ?? null };
    };

    const adapter = new T3ThreadAdapter({ threadId: "top-level", pollIntervalMs: POLL_MS, fetcher });
    const [session] = await adapter.discoverSessions();
    const history = await adapter.readHistory(session!);
    expect(history.map((e) => e.id)).toEqual(["msg-trunc", "msg-pending"]);
    expect(history[0]?.kind === "message" ? history[0].text : "").toBe("part-1 part-2");

    // Watching with status-only transition (pending -> completed, identical text) emits 0 duplicates
    const live: RawAgentEvent[] = [];
    const stop = await adapter.watch(session!, (ev) => live.push(ev));
    status = "completed";
    await new Promise((r) => setTimeout(r, 35));
    stop();
    expect(live).toEqual([]);
    expect(aborted).toBe(true);
  });

  test("propagates initial watch fetch failure instead of succeeding silently", async () => {
    const adapter = new T3ThreadAdapter({
      threadId: "broken-thread",
      pollIntervalMs: POLL_MS,
      fetcher: async () => {
        throw new Error("T3 ACP unavailable");
      },
    });
    const [session] = await adapter.discoverSessions();
    await expect(adapter.watch(session!, () => {})).rejects.toThrow("T3 ACP unavailable");
  });

  test("pages history, then delivers changes between the history read and watch", async () => {
    const running = threadItem(0, { type: "assistant_message", status: "running", text: "Draft" });
    const user = threadItem(1);
    const cursors: number[] = [];
    let items = [running, user];
    const fetcher: T3ThreadFetcher = async ({ threadId, environmentId, afterPosition }) => {
      expect(threadId).toBe("synthetic");
      expect(environmentId).toBe("synthetic-env");
      cursors.push(afterPosition);
      const pending = items.filter((item) => item.position > afterPosition);
      const next = pending[0];
      return { items: next ? [next] : [], hasMore: pending.length > 1, nextPosition: next?.position ?? null };
    };
    const adapter = new T3ThreadAdapter({
      threadId: "synthetic",
      environmentId: "synthetic-env",
      pollIntervalMs: POLL_MS,
      fetcher,
    });
    const [session] = await adapter.discoverSessions();
    expect(session).toMatchObject({ kind: "custom", sessionId: "synthetic" });
    const history = await adapter.readHistory(session!);
    expect(history.map(({ id }) => id)).toEqual([running.itemId, user.itemId]);
    expect(cursors).toEqual([-1, 0]);
    const newUser = threadItem(2);
    items = [running, user, newUser];
    const received: RawAgentEvent[] = [];
    const stop = await adapter.watch(session!, (event) => received.push(event));
    try {
      await until(() => received.length >= 1);
      expect(received.map(({ id }) => id)).toEqual([newUser.itemId]);
      items = [{ ...running, status: "completed", text: "Complete" }, user, newUser];
      await until(() => received.length >= 2);
      expect(received).toMatchObject([
        { id: newUser.itemId },
        { id: running.itemId, kind: "message", text: "Complete" },
      ]);
    } finally {
      stop();
    }
  });

  test("parses real-world T3 file_change, subagent, and text-formatted command_execution items while skipping Workspace ready", () => {
    const events = parseT3ThreadItems([
      threadItem(0, { type: "command_execution", title: "Workspace ready", text: "$ Preparing workspace" }),
      threadItem(1, {
        type: "command_execution",
        title: "Ran command",
        text: "$ bun test src/app.test.ts\nCommand exited with code 0.\n\nCommand output:\n2 pass",
      }),
      threadItem(2, {
        type: "file_change",
        title: "Changed files",
        text: "/home/alice/.t3/worktrees/repo/feat/src/widget.ts\n--- /dev/null\n+++ /home/alice/.t3/worktrees/repo/feat/src/widget.ts\n@@ -0,0 +1 @@\n+export const x = 1;",
      }),
      threadItem(3, {
        type: "subagent",
        subagentId: "node:child-1",
        title: "Implement widget (Sol)",
        status: "completed",
        text: "Widget implemented and verified.\nMore details...",
      }),
      threadItem(4, {
        type: "dynamic_tool",
        title: "Read /home/alice/.t3/userdata/providers/antigravity/antigravity-acp/brain/step/media_0.png",
        text: '{"toolName":"Read","input":{"Path":"/home/alice/.t3/userdata/providers/antigravity/antigravity-acp/brain/step/media_0.png"}}',
      }),
    ]);

    expect(events).toMatchObject([
      {
        kind: "tool_call",
        command: "bun test src/app.test.ts",
        rawStdout: expect.stringContaining("Command exited with code 0"),
      },
      {
        kind: "file_change",
        filePath: "/home/alice/.t3/worktrees/repo/feat/src/widget.ts",
        changeType: "create",
      },
      {
        kind: "subagent_event",
        childId: "node:child-1",
        title: "Implement widget (Sol)",
        status: "done",
        summary: "Widget implemented and verified.",
      },
    ]);
  });
});
