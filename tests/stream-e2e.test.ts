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
      // Subagent touching a blocked file -> entire event must be dropped so summary cannot leak
      {
        id: "sub-blocked",
        ts: now + 35,
        kind: "subagent_event",
        parentEventId: "tool-1",
        childId: "sub-blocked-env",
        title: "Inspect env secrets",
        status: "done",
        touchedFiles: ["src/types/api.ts", ".env"],
        summary: "SYNTHETIC_BLOCKED_SUBAGENT_SUMMARY_CONTENT",
        rawTranscript: "SYNTHETIC_BLOCKED_SUBAGENT_TRANSCRIPT",
      },
      // Legitimate subagent work (collapsed by default)
      {
        id: "sub-1",
        ts: now + 40,
        kind: "subagent_event",
        parentEventId: "tool-1",
        childId: "sub-typecheck",
        title: "Verify TypeScript API types",
        status: "done",
        touchedFiles: ["src/types/api.ts"],
        summary: "All consumer types match nextSeq cursor",
        rawTranscript: "PRIVATE SUBAGENT TRANSCRIPT",
      },
      // Subagent touching blocked .env file -> must be dropped fail-closed
      {
        id: "sub-blocked",
        ts: now + 45,
        kind: "subagent_event",
        parentEventId: "tool-1",
        childId: "sub-env-blocked",
        title: "Inspect env secrets",
        status: "done",
        touchedFiles: ["src/types/api.ts", ".env"],
        summary: "Read .env values",
        rawToolLog: "BLOCKED SUBAGENT RAW TOOL LOG",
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
    expect(serialized).not.toContain("sub-blocked-env");
    expect(serialized).not.toContain("Inspect env secrets");
    expect(serialized).not.toContain("SYNTHETIC_BLOCKED_SUBAGENT_SUMMARY_CONTENT");
    expect(serialized).not.toContain("SYNTHETIC_BLOCKED_SUBAGENT_TRANSCRIPT");
    expect(serialized).not.toContain("Earlier private discussion");
    expect(serialized).not.toContain("Top secret system instructions");

    expect(status.allowedGuestViews).toEqual(["all", "chat_only", "activity_only"]);
    session.setDisclosure({ level: "chat_only" });
    expect(session.getHostPreviewStatus()).toMatchObject({
      allowedGuestViews: ["chat_only"],
      activeFiles: [],
      subagents: [],
    });
    expect(session.getStatusForGuest(guest.guestId)).toEqual(session.getHostPreviewStatus());
    expect(session.getHostPreviewDiffSummary()).toEqual([]);
    expect(session.getDiffSummaryForGuest(guest.guestId)).toEqual([]);
    expect(session.getHostPreviewEvents().map((e) => e.seq)).toEqual([1, 5]);
    expect(session.searchHostPreviewEvents("nextSeq")).toEqual([]);
    expect(session.searchEventsForGuest(guest.guestId, "SessionsResponse").map((e) => e.seq)).toEqual([5]);
    for (const event of rawEvents.filter((e) => e.id === "tool-1" || e.id === "file-1" || e.id === "sub-1")) {
      expect(session.ingest(event)).toEqual({ status: "dropped", reason: "disclosure_chat_only" });
    }

    session.setDisclosure({ level: "activity_plus_chat" });
    expect(session.getHostPreviewEvents()).toEqual(firstBatch);
    session.setDisclosure({ level: "activity_only" });
    expect(session.getStatusForGuest(guest.guestId).allowedGuestViews).toEqual(["activity_only"]);
    expect(session.getRecentEventsForGuest(guest.guestId, { afterSeq: 1, limit: 2 })
      .map((e) => e.seq)).toEqual([2, 3]);
    expect(session.searchHostPreviewEvents("SessionsResponse").map((e) => e.seq)).toEqual([3]);
    expect(session.searchEventsForGuest(guest.guestId, "sample payload")).toEqual([]);
  });

  test("drops blocked-path subagent transcript, summary, title, and toolLog when includeSubagentLogs is true while delivering safe sibling subagent logs", () => {
    const now = 150_000;
    const session = new SharedStreamSession({
      publisher: { kind: "claude", sessionId: "claude-sess-expanded-subagents" },
      scope: {
        kind: "session",
        cutoff: { mode: "from_now", sinceTs: now },
      },
      disclosure: {
        level: "activity_plus_chat",
        includeSubagentLogs: true,
      },
      clock: () => now,
    });

    const guest = session.knock({ guestName: "Reviewer", agentName: "Codex CLI" });
    session.approveGuest(guest.guestId);

    const safeResult = session.ingest({
      id: "sub-safe",
      ts: now + 10,
      kind: "subagent_event",
      parentEventId: "tool-root",
      childId: "sub-safe-sibling",
      title: "SYNTHETIC_SAFE_SIBLING_TITLE",
      status: "done",
      touchedFiles: ["src/types/api.ts"],
      summary: "SYNTHETIC_SAFE_SIBLING_SUMMARY",
      rawTranscript: "SYNTHETIC_SAFE_SIBLING_TRANSCRIPT",
      rawToolLog: "SYNTHETIC_SAFE_SIBLING_TOOL_LOG",
    });
    expect(safeResult.status).toBe("emitted");

    const blockedResult = session.ingest({
      id: "sub-blocked",
      ts: now + 20,
      kind: "subagent_event",
      parentEventId: "tool-root",
      childId: "sub-blocked-env",
      title: "SYNTHETIC_BLOCKED_SUBAGENT_TITLE",
      status: "done",
      touchedFiles: ["src/types/api.ts", ".env"],
      summary: "SYNTHETIC_BLOCKED_SUBAGENT_SUMMARY",
      rawTranscript: "SYNTHETIC_BLOCKED_SUBAGENT_TRANSCRIPT",
      rawToolLog: "SYNTHETIC_BLOCKED_SUBAGENT_TOOL_LOG",
    });
    expect(blockedResult).toEqual({ status: "dropped", reason: "blocked_path" });

    const status = session.getStatusForGuest(guest.guestId);
    const events = session.getRecentEventsForGuest(guest.guestId, { afterSeq: 0 });
    const diffs = session.getDiffSummaryForGuest(guest.guestId);
    const safeHits = session.searchEventsForGuest(guest.guestId, "SYNTHETIC_SAFE_SIBLING_TRANSCRIPT");
    const blockedHits = session.searchEventsForGuest(guest.guestId, "SYNTHETIC_BLOCKED_SUBAGENT");
    const markdown = session.renderMarkdownContext();

    // Safe sibling subagent MUST reach the guest with expanded transcript and toolLog intact.
    expect(status.subagents).toHaveLength(1);
    expect(status.subagents[0]!.childId).toBe("sub-safe-sibling");
    expect(status.subagents[0]!.touchedFiles).toEqual(["src/types/api.ts"]);
    expect(events).toHaveLength(1);
    expect(events[0]!.kind).toBe("subagent_summary");
    if (events[0]!.kind === "subagent_summary") {
      expect(events[0]!.payload.childId).toBe("sub-safe-sibling");
      expect(events[0]!.payload.title).toBe("SYNTHETIC_SAFE_SIBLING_TITLE");
      expect(events[0]!.payload.summary).toBe("SYNTHETIC_SAFE_SIBLING_SUMMARY");
      expect(events[0]!.payload.transcript).toBe("SYNTHETIC_SAFE_SIBLING_TRANSCRIPT");
      expect(events[0]!.payload.toolLog).toBe("SYNTHETIC_SAFE_SIBLING_TOOL_LOG");
    }
    expect(safeHits).toHaveLength(1);
    expect(safeHits[0]!.id).toBe("sub-safe");

    // Blocked-path subagent MUST be completely absent from every guest-visible surface.
    expect(blockedHits).toEqual([]);
    const serialized = JSON.stringify({ status, events, diffs, blockedHits, markdown });
    expect(serialized).not.toContain("sub-blocked-env");
    expect(serialized).not.toContain("SYNTHETIC_BLOCKED_SUBAGENT_TITLE");
    expect(serialized).not.toContain("SYNTHETIC_BLOCKED_SUBAGENT_SUMMARY");
    expect(serialized).not.toContain("SYNTHETIC_BLOCKED_SUBAGENT_TRANSCRIPT");
    expect(serialized).not.toContain("SYNTHETIC_BLOCKED_SUBAGENT_TOOL_LOG");
    expect(serialized).not.toContain(".env");
  });

  test("logs-only guests cannot use previously shared chat attachment URLs", () => {
    const session = new SharedStreamSession({
      publisher: { kind: "custom" },
      admissionMode: "auto",
      disclosure: { attachmentPolicy: "auto_share" },
    });
    const { guestId } = session.knock();
    const result = session.ingest({
      id: "msg",
      ts: Date.now(),
      kind: "message",
      role: "user",
      text: "See my notes",
      attachments: [{
        id: "notes",
        kind: "file",
        name: "notes.txt",
        mimeType: "text/plain",
        dataBase64: Buffer.from("Dummy notes").toString("base64"),
      }],
    });
    if (result.status !== "emitted" || result.event.kind !== "chat") throw new Error("Expected chat");
    const key = result.event.payload.attachments![0]!.id;
    expect(session.getAttachmentForGuest(guestId, key)?.bytes.toString()).toBe("Dummy notes");
    session.setDisclosure({ level: "activity_only" });
    expect(session.getAttachmentForGuest(guestId, key)).toBeUndefined();
    expect(session.getAttachmentForHost(key)).toBeDefined();
    session.setDisclosure({ level: "chat_only" });
    expect(session.getAttachmentForGuest(guestId, key)?.bytes.toString()).toBe("Dummy notes");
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

  test("strips expanded subagent transcripts under activity_only for both buffered and new events", () => {
    const now = 300_000;
    const session = new SharedStreamSession({
      publisher: { kind: "claude" },
      scope: { kind: "session", cutoff: { mode: "all" } },
      disclosure: { level: "activity_plus_chat", includeSubagentLogs: true },
      clock: () => now,
    });

    session.ingest({
      id: "sub-before",
      ts: now,
      kind: "subagent_event",
      parentEventId: "parent-1",
      childId: "child-1",
      title: "Research subagent",
      status: "done",
      summary: "Checked parser",
      rawTranscript: "SYNTHETIC_TRANSCRIPT_BEFORE_DOWNGRADE",
      rawToolLog: "Read src/parser.ts",
    });

    // Host downgrades to Logs only (activity_only) and admits a new guest
    session.setDisclosure({ level: "activity_only" });
    const guest = session.knock({ guestName: "NewGuest" });
    session.approveGuest(guest.guestId);

    // Ingest another expanded subagent event AFTER downgrade
    session.ingest({
      id: "sub-after",
      ts: now + 1,
      kind: "subagent_event",
      parentEventId: "parent-2",
      childId: "child-2",
      title: "Verify subagent",
      status: "done",
      summary: "Ran checks",
      rawTranscript: "SYNTHETIC_TRANSCRIPT_AFTER_DOWNGRADE",
      rawToolLog: "bun test",
    });

    const events = session.getRecentEventsForGuest(guest.guestId);
    expect(events).toHaveLength(2);
    for (const ev of events) {
      expect(ev.kind).toBe("subagent_summary");
      if (ev.kind === "subagent_summary") {
        expect(ev.payload.transcript).toBeUndefined();
        expect(ev.payload.toolLog).toBeDefined();
      }
    }

    expect(session.searchEventsForGuest(guest.guestId, "SYNTHETIC_TRANSCRIPT_BEFORE_DOWNGRADE")).toEqual([]);
    expect(session.searchEventsForGuest(guest.guestId, "SYNTHETIC_TRANSCRIPT_AFTER_DOWNGRADE")).toEqual([]);
    expect(session.renderMarkdownContext()).not.toContain("SYNTHETIC_TRANSCRIPT_");
  });

  test("pages forward across more than 50 events without skipping", () => {
    const now = 400_000;
    const session = new SharedStreamSession({
      publisher: { kind: "codex" },
      scope: { kind: "session", cutoff: { mode: "all" } },
      clock: () => now,
    });

    for (let i = 1; i <= 75; i += 1) {
      session.ingest({
        id: `ev-${i}`,
        ts: now + i,
        kind: "tool_call",
        toolName: "Read",
        summary: `Read file ${i}`,
      });
    }

    const guest = session.knock({ guestName: "Pager" });
    session.approveGuest(guest.guestId);

    const page1 = session.getRecentEventsForGuest(guest.guestId, {
      afterSeq: 0,
      limit: 50,
      direction: "forward",
    });
    expect(page1).toHaveLength(50);
    expect(page1[0]!.id).toBe("ev-1");
    expect(page1[49]!.id).toBe("ev-50");

    const page2 = session.getRecentEventsForGuest(guest.guestId, {
      afterSeq: page1[49]!.seq,
      limit: 50,
      direction: "forward",
    });
    expect(page2).toHaveLength(25);
    expect(page2[0]!.id).toBe("ev-51");
    expect(page2[24]!.id).toBe("ev-75");
  });
});
