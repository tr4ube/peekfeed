import { describe, expect, test } from "bun:test";
import type { RawAgentEvent } from "../src/core/model.ts";
import { SharedStreamSession } from "../src/core/stream.ts";

describe("SharedStreamSession end-to-end vertical slice", () => {
  test("approved guest agent queries status, incremental events, diff summary, and search with zero secret leaks", () => {
    let now = 100_000;
    const dummyEnvSecret = "DUMMY_STRIPE_SECRET_TEST_000111";

    const session = new SharedStreamSession({
      title: "API Contract Refactor",
      publisher: { kind: "claude", sessionId: "claude-sess-42", agentVersion: "2.1.322" },
      scope: {
        kind: "session",
        cutoff: { mode: "from_now", sinceTs: now },
      },
      envLiterals: [dummyEnvSecret],
      clock: () => now,
    });

    const guest = session.knock({ guestName: "Partner", agentName: "Codex CLI" });
    session.approveGuest(guest.guestId);

    const rawEvents: RawAgentEvent[] = [
      // Before cutoff -> must be dropped
      {
        id: "pre-1",
        ts: now - 500,
        kind: "message",
        role: "user",
        text: "Earlier private discussion before sharing",
      },
      // System prompt -> must be dropped
      {
        id: "sys-1",
        ts: now + 1,
        kind: "message",
        role: "system",
        text: "Top secret system instructions",
      },
      // Blocked .env edit -> must be dropped
      {
        id: "env-edit",
        ts: now + 2,
        kind: "file_change",
        filePath: "/repo/.env.local",
        changeType: "modify",
        diffPatch: `+STRIPE_KEY=${dummyEnvSecret}`,
      },
      // Legitimate goal update
      {
        id: "goal-1",
        ts: now + 10,
        kind: "goal_update",
        goal: "Update /api/v1/sessions response payload to include stream cursor",
      },
      // Tool call with rawStdout & secrets
      {
        id: "tool-1",
        ts: now + 20,
        kind: "tool_call",
        toolName: "Bash",
        summary: "Tested auth header with Bearer DummyBearer987654321",
        filePath: "src/routes/sessions.ts",
        rawStdout: `RAW STDOUT LEAK ${dummyEnvSecret}`,
        diffSummary: "+24 -5 in src/routes/sessions.ts",
      },
      // File change
      {
        id: "file-1",
        ts: now + 30,
        kind: "file_change",
        filePath: "src/routes/sessions.ts",
        changeType: "modify",
        diffSummary: "Added nextSeq field to SessionsResponse",
        rawFileContent: "full file contents hidden by default",
      },
      // Subagent work (collapsed by default)
      {
        id: "sub-1",
        ts: now + 40,
        kind: "subagent_event",
        parentEventId: "tool-1",
        childId: "sub-typecheck",
        title: "Verify TypeScript API types",
        status: "done",
        touchedFiles: ["src/types/api.ts", ".env"],
        summary: "All consumer types match nextSeq cursor",
        rawTranscript: "PRIVATE SUBAGENT TRANSCRIPT",
      },
      // Assistant message with JSON password field
      {
        id: "msg-1",
        ts: now + 50,
        kind: "message",
        role: "assistant",
        text: `Updated SessionsResponse; sample payload {"user": "demo", "password": "DummyPassword123"} uses ${dummyEnvSecret}`,
      },
    ];

    for (const ev of rawEvents) {
      session.ingest(ev);
    }

    // 1. peek_status equivalent
    const status = session.getStatusForGuest(guest.guestId);
    expect(status.currentGoal).toBe(
      "Update /api/v1/sessions response payload to include stream cursor",
    );
    expect(status.activeFiles).toEqual(["src/routes/sessions.ts", "src/types/api.ts"]);
    expect(status.subagents).toHaveLength(1);
    expect(status.subagents[0]!.childId).toBe("sub-typecheck");
    expect(status.subagents[0]!.touchedFiles).toEqual(["src/types/api.ts"]);
    expect(status.latestSeq).toBe(5);

    // 2. peek_recent_events equivalent with incremental cursor
    const firstBatch = session.getRecentEventsForGuest(guest.guestId, { afterSeq: 0 });
    expect(firstBatch).toHaveLength(5);
    const incremental = session.getRecentEventsForGuest(guest.guestId, { afterSeq: 3 });
    expect(incremental.map((e) => e.seq)).toEqual([4, 5]);

    // 3. peek_diff_summary equivalent
    const diffs = session.getDiffSummaryForGuest(guest.guestId);
    expect(diffs.map((d) => d.filePath)).toContain("src/routes/sessions.ts");
    expect(diffs.map((d) => d.filePath)).not.toContain("/repo/.env.local");
    expect(diffs.map((d) => d.filePath)).not.toContain(".env");

    // 4. peek_search equivalent
    const hits = session.searchEventsForGuest(guest.guestId, "nextSeq");
    expect(hits.length).toBeGreaterThanOrEqual(2);

    // 5. Global zero-secret-leak assertion across the entire guest-visible payload
    const serialized = JSON.stringify({ status, firstBatch, diffs, hits });
    expect(serialized).not.toContain(dummyEnvSecret);
    expect(serialized).not.toContain("DummyBearer987654321");
    expect(serialized).not.toContain("DummyPassword123");
    expect(serialized).not.toContain("RAW STDOUT LEAK");
    expect(serialized).not.toContain("full file contents hidden by default");
    expect(serialized).not.toContain("PRIVATE SUBAGENT TRANSCRIPT");
    expect(serialized).not.toContain("Earlier private discussion");
    expect(serialized).not.toContain("Top secret system instructions");
  });

  test("host live preview compares activity_only vs activity_plus_chat without mutating stream state", () => {
    const now = 200_000;
    const session = new SharedStreamSession({
      publisher: { kind: "codex" },
      scope: { kind: "session", cutoff: { mode: "all" } },
      clock: () => now,
    });

    const sampleHistory: RawAgentEvent[] = [
      { id: "h1", ts: now - 20, kind: "goal_update", goal: "Fix WebSocket reconnect" },
      { id: "h2", ts: now - 10, kind: "message", role: "assistant", text: "Trying backoff retry" },
    ];

    const previewChat = session.previewAllEvents(sampleHistory, { level: "activity_plus_chat" });
    const previewActivity = session.previewAllEvents(sampleHistory, { level: "activity_only" });

    expect(previewChat).toHaveLength(2);
    expect(previewActivity).toHaveLength(1);
    expect(previewActivity[0]!.kind).toBe("goal_update");

    // Preview must not have mutated buffered events
    expect(session.getHostPreviewStatus().latestSeq).toBe(0);

    // Live toggle changes subsequent ingestion
    session.setDisclosure({ level: "activity_only" });
    const dropped = session.ingest(sampleHistory[1]!);
    expect(dropped).toEqual({ status: "dropped", reason: "disclosure_activity_only" });
  });
});
