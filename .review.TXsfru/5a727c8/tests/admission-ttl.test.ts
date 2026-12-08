import { describe, expect, test } from "bun:test";
import { DEFAULT_TTL_MS, type ProjectedStreamEvent } from "../src/core/model.ts";
import { AccessDeniedError, SharedStreamSession } from "../src/core/stream.ts";

describe("Knock admission & TTL lifecycle", () => {
  test("blocks events until host explicitly approves knock, and stops immediately on revoke/deny", () => {
    let now = 1_000_000;
    const session = new SharedStreamSession({
      publisher: { kind: "claude", sessionId: "sess-1" },
      clock: () => now,
    });

    const alice = session.knock({ guestName: "Alice", agentName: "Codex" });
    const bob = session.knock({ guestName: "Bob", agentName: "Claude" });

    expect(session.listPendingKnocks().map((g) => g.guestName)).toEqual(["Alice", "Bob"]);

    // Pending guest cannot subscribe or query
    expect(() => session.subscribeGuest(alice.guestId, () => {})).toThrow(AccessDeniedError);
    expect(() => session.getRecentEventsForGuest(alice.guestId)).toThrow(AccessDeniedError);

    // Host approves Alice, denies Bob
    session.approveGuest(alice.guestId);
    session.denyGuest(bob.guestId, "Not on this task");

    const receivedByAlice: ProjectedStreamEvent[] = [];
    session.subscribeGuest(alice.guestId, (ev) => receivedByAlice.push(ev));

    expect(() => session.subscribeGuest(bob.guestId, () => {})).toThrow(AccessDeniedError);

    const ingest1 = session.ingest({
      id: "e1",
      ts: now + 10,
      kind: "goal_update",
      goal: "Build read-only MCP tools",
    });
    expect(ingest1.status).toBe("emitted");
    if (ingest1.status === "emitted") {
      expect(ingest1.deliveredTo).toEqual([alice.guestId]);
    }
    expect(receivedByAlice).toHaveLength(1);

    // Revoke Alice mid-session -> immediate cutoff
    session.revokeGuest(alice.guestId, "Done pairing");
    const ingest2 = session.ingest({
      id: "e2",
      ts: now + 20,
      kind: "goal_update",
      goal: "Post-revoke private work",
    });
    expect(ingest2.status).toBe("emitted");
    if (ingest2.status === "emitted") {
      expect(ingest2.deliveredTo).toEqual([]);
    }
    expect(receivedByAlice).toHaveLength(1);
    expect(() => session.getStatusForGuest(alice.guestId)).toThrow(AccessDeniedError);
  });

  test("enforces 4-hour default TTL auto-expiry and supports extendTtl & immediate stop", () => {
    let now = 5_000_000;
    const session = new SharedStreamSession({
      publisher: { kind: "codex", sessionId: "sess-ttl" },
      clock: () => now,
    });

    const guest = session.knock({ guestName: "Teammate" });
    session.approveGuest(guest.guestId);
    const received: ProjectedStreamEvent[] = [];
    session.subscribeGuest(guest.guestId, (ev) => received.push(ev));

    // 1ms before 4h expiry -> still active
    now += DEFAULT_TTL_MS - 1;
    expect(session.getState()).toBe("active");
    expect(
      session.ingest({ id: "before-exp", ts: now, kind: "goal_update", goal: "Still active" })
        .status,
    ).toBe("emitted");
    expect(received).toHaveLength(1);

    // Extend by 1 hour before expiry
    const newExpiry = session.extendTtl(60 * 60 * 1000);
    expect(newExpiry).toBe(5_000_000 + DEFAULT_TTL_MS + 60 * 60 * 1000);

    // Pass original 4h -> still active thanks to extension
    now += 10_000;
    expect(session.getState()).toBe("active");

    // Pass extended expiry -> auto-expired
    now = newExpiry;
    expect(session.getState()).toBe("expired");
    expect(
      session.ingest({ id: "after-exp", ts: now, kind: "goal_update", goal: "Should drop" }),
    ).toEqual({
      status: "dropped",
      reason: "stream_expired",
    });
    expect(() => session.getStatusForGuest(guest.guestId)).toThrow(AccessDeniedError);
    expect(() => session.knock({ guestName: "Latecomer" })).toThrow(AccessDeniedError);
    expect(() => session.extendTtl(1000)).toThrow();
  });

  test("stop() immediately terminates stream and cuts off active guests", () => {
    let now = 10_000;
    const session = new SharedStreamSession({
      publisher: { kind: "claude" },
      clock: () => now,
    });

    const guest = session.knock({ guestName: "Teammate" });
    session.approveGuest(guest.guestId);
    const received: ProjectedStreamEvent[] = [];
    session.subscribeGuest(guest.guestId, (ev) => received.push(ev));

    session.stop();
    expect(session.getState()).toBe("stopped");

    const res = session.ingest({
      id: "after-stop",
      ts: now + 5,
      kind: "goal_update",
      goal: "Never streamed",
    });
    expect(res).toEqual({ status: "dropped", reason: "stream_stopped" });
    expect(received).toHaveLength(0);
    expect(() => session.getRecentEventsForGuest(guest.guestId)).toThrow(AccessDeniedError);
  });
});
