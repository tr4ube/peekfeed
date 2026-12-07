import { describe, expect, test } from "bun:test";
import { DEFAULT_DISCLOSURE_CONFIG, type RawAgentEvent } from "../src/core/model.ts";
import { SubagentTracker } from "../src/core/subagent.ts";
import { RedactionPipeline } from "../src/security/projection.ts";

describe("Stage 4: Projection Gate & Subagent Collapse", () => {
  const pipeline = new RedactionPipeline({
    envLiterals: ["DUMMY_ENV_SECRET_42"],
  });

  test("suppresses rawStdout and rawFileContent by default", () => {
    const toolEvent: RawAgentEvent = {
      id: "t1",
      ts: 100,
      kind: "tool_call",
      toolName: "Bash",
      summary: "Ran unit tests for auth middleware",
      filePath: "src/auth.ts",
      command: "bun test",
      rawStdout: "FULL VERBOSE STDOUT WITH DUMMY_ENV_SECRET_42 AND SENSITIVE LOGS",
      rawFileContent: "const secret = 'Bearer DummyToken99999999';",
      diffSummary: "+12 -3 in src/auth.ts",
    };

    const result = pipeline.project(toolEvent, 1, DEFAULT_DISCLOSURE_CONFIG);
    expect(result.status).toBe("emitted");
    if (result.status !== "emitted" || result.event.kind !== "activity") {
      throw new Error("Expected activity event");
    }

    expect(result.event.payload.rawStdout).toBeUndefined();
    expect(result.event.payload.rawFileContent).toBeUndefined();
    expect(result.event.payload.suppressedFields).toEqual(["rawStdout", "rawFileContent"]);
    expect(result.event.payload.diffSummary).toBe("+12 -3 in src/auth.ts");
  });

  test("still redacts rawStdout when host explicitly opts in", () => {
    const toolEvent: RawAgentEvent = {
      id: "t2",
      ts: 101,
      kind: "tool_call",
      toolName: "Bash",
      summary: "Checked output",
      rawStdout: "Token is DUMMY_ENV_SECRET_42",
    };

    const result = pipeline.project(toolEvent, 2, {
      ...DEFAULT_DISCLOSURE_CONFIG,
      includeRawStdout: true,
    });
    expect(result.status).toBe("emitted");
    if (result.status !== "emitted" || result.event.kind !== "activity") {
      throw new Error("Expected activity event");
    }

    expect(result.event.payload.rawStdout).toBe("Token is [REDACTED:ENV]");
    expect(result.event.payload.suppressedFields).toEqual([]);
  });

  test("switches cleanly between activity_only and activity_plus_chat", () => {
    const msg: RawAgentEvent = {
      id: "m1",
      ts: 200,
      kind: "message",
      role: "assistant",
      text: "Refactored login handler (token DUMMY_ENV_SECRET_42 removed)",
    };

    const activityOnly = pipeline.project(msg, 1, {
      ...DEFAULT_DISCLOSURE_CONFIG,
      level: "activity_only",
    });
    expect(activityOnly).toEqual({
      status: "dropped",
      reason: "disclosure_activity_only",
    });

    const withChat = pipeline.project(msg, 2, {
      ...DEFAULT_DISCLOSURE_CONFIG,
      level: "activity_plus_chat",
    });
    expect(withChat.status).toBe("emitted");
    if (withChat.status !== "emitted" || withChat.event.kind !== "chat") {
      throw new Error("Expected chat event");
    }
    expect(withChat.event.payload.text).toBe(
      "Refactored login handler (token [REDACTED:ENV] removed)",
    );
  });

  test("chat_only drops activity even with raw disclosure and subagent expansion enabled", () => {
    const activity: RawAgentEvent[] = [
      { id: "tool", ts: 1, kind: "tool_call", toolName: "Read", summary: "Read a source file" },
      { id: "file", ts: 2, kind: "file_change", filePath: "src/app.ts", changeType: "modify" },
      {
        id: "subagent",
        ts: 3,
        kind: "subagent_event",
        parentEventId: "tool",
        childId: "child",
        title: "Inspect the app",
        status: "running",
      },
    ];
    for (const event of activity) {
      expect(pipeline.project(event, 1, {
        ...DEFAULT_DISCLOSURE_CONFIG,
        level: "chat_only",
        includeRawStdout: true,
        includeRawFileContent: true,
        includeSubagentLogs: true,
      }, { expandedSubagentIds: new Set(["child"]) })).toEqual({
        status: "dropped",
        reason: "disclosure_chat_only",
      });
    }
  });

  test("chat_only retains redacted chat and goals while blocking private messages", () => {
    const disclosure = { ...DEFAULT_DISCLOSURE_CONFIG, level: "chat_only" } as const;
    const message = {
      id: "msg",
      ts: 1,
      kind: "message",
      role: "user",
      text: "Review using DUMMY_ENV_SECRET_42",
    } as const;
    expect(pipeline.project(message, 1, disclosure)).toMatchObject({
      status: "emitted",
      event: { kind: "chat", payload: { text: "Review using [REDACTED:ENV]" } },
    });
    expect(pipeline.project({
      id: "goal",
      ts: 2,
      kind: "goal_update",
      goal: "Replace DUMMY_ENV_SECRET_42",
    }, 2, disclosure)).toMatchObject({
      status: "emitted",
      event: { kind: "goal_update", payload: { goal: "Replace [REDACTED:ENV]" } },
    });
    for (const privateMessage of [
      { ...message, role: "system" },
      { ...message, role: "developer" },
      { ...message, isMemory: true },
    ] as const) {
      expect(pipeline.project(privateMessage, 3, disclosure)).toEqual({
        status: "dropped",
        reason: "blocked_source",
      });
    }
  });

  test("collapses subagent events to summary only by default and drops subagent events touching blocked files", () => {
    const safeSubEvent: RawAgentEvent = {
      id: "s1",
      ts: 300,
      kind: "subagent_event",
      parentEventId: "t1",
      childId: "child-research-1",
      title: "Inspect API schema",
      status: "done",
      touchedFiles: ["src/api/schema.ts"],
      summary: "Found response mismatch using DUMMY_ENV_SECRET_42",
      rawTranscript: "Full internal subagent transcript that must stay hidden",
      rawToolLog: "Read /etc/secret and printed raw dump",
    };

    const collapsed = pipeline.project(safeSubEvent, 3, DEFAULT_DISCLOSURE_CONFIG);
    expect(collapsed.status).toBe("emitted");
    if (collapsed.status !== "emitted" || collapsed.event.kind !== "subagent_summary") {
      throw new Error("Expected subagent_summary event");
    }

    expect(collapsed.event.payload.logsHidden).toBe(true);
    expect(collapsed.event.payload.transcript).toBeUndefined();
    expect(collapsed.event.payload.toolLog).toBeUndefined();
    expect(collapsed.event.payload.touchedFiles).toEqual(["src/api/schema.ts"]);
    expect(collapsed.event.payload.summary).toBe(
      "Found response mismatch using [REDACTED:ENV]",
    );
    expect(collapsed.event.redactions.categories).toContain("env_literal");

    // Opt-in subagent logs still get scrubbed
    const expanded = pipeline.project(safeSubEvent, 4, {
      ...DEFAULT_DISCLOSURE_CONFIG,
      includeSubagentLogs: true,
    });
    expect(expanded.status).toBe("emitted");
    if (expanded.status !== "emitted" || expanded.event.kind !== "subagent_summary") {
      throw new Error("Expected subagent_summary event");
    }
    expect(expanded.event.payload.logsHidden).toBe(false);
    expect(expanded.event.payload.transcript).toBe(
      "Full internal subagent transcript that must stay hidden",
    );

    // Any blocked path in touchedFiles drops the entire subagent event (both collapsed and expanded)
    // so summary/transcript/toolLog cannot disclose blocked file contents.
    const blockedSubEvent: RawAgentEvent = {
      ...safeSubEvent,
      id: "s1-blocked",
      touchedFiles: ["src/api/schema.ts", ".env.local", "~/.ssh/id_rsa"],
      summary: "SYNTHETIC_BLOCKED_FILE_SUMMARY_DISCLOSURE",
      rawTranscript: "SYNTHETIC_BLOCKED_FILE_TRANSCRIPT_DISCLOSURE",
      rawToolLog: "SYNTHETIC_BLOCKED_FILE_TOOLLOG_DISCLOSURE",
    };
    expect(pipeline.project(blockedSubEvent, 5, DEFAULT_DISCLOSURE_CONFIG)).toEqual({
      status: "dropped",
      reason: "blocked_path",
    });
    expect(
      pipeline.project(blockedSubEvent, 6, {
        ...DEFAULT_DISCLOSURE_CONFIG,
        includeSubagentLogs: true,
      }),
    ).toEqual({
      status: "dropped",
      reason: "blocked_path",
    });
    expect(
      pipeline.project(blockedSubEvent, 7, DEFAULT_DISCLOSURE_CONFIG, {
        expandedSubagentIds: new Set(["child-research-1"]),
      }),
    ).toEqual({
      status: "dropped",
      reason: "blocked_path",
    });
  });

  test("SubagentTracker maintains nested tree and lifecycle updates", () => {
    const tracker = new SubagentTracker();

    const p1 = pipeline.project(
      {
        id: "s1",
        ts: 10,
        kind: "subagent_event",
        parentEventId: "root-1",
        childId: "sub-1",
        title: "Investigate auth flow",
        status: "running",
        touchedFiles: ["src/auth.ts"],
      },
      1,
    );
    const p2 = pipeline.project(
      {
        id: "s2",
        ts: 20,
        kind: "subagent_event",
        parentEventId: "s1",
        parentChildId: "sub-1",
        childId: "sub-1a",
        title: "Check JWT verifier",
        status: "done",
        touchedFiles: ["src/jwt.ts"],
        summary: "Verified expiry handling",
      },
      2,
    );
    const p3 = pipeline.project(
      {
        id: "s3",
        ts: 30,
        kind: "subagent_event",
        parentEventId: "root-1",
        childId: "sub-1",
        title: "Investigate auth flow",
        status: "done",
        touchedFiles: ["src/session.ts"],
        summary: "Auth flow checks out",
      },
      3,
    );

    if (p1.status === "emitted") tracker.applyProjectedEvent(p1.event);
    if (p2.status === "emitted") tracker.applyProjectedEvent(p2.event);
    if (p3.status === "emitted") tracker.applyProjectedEvent(p3.event);

    const tree = tracker.getTree();
    expect(tree).toHaveLength(1);
    expect(tree[0]!.childId).toBe("sub-1");
    expect(tree[0]!.status).toBe("done");
    expect(tree[0]!.touchedFiles).toEqual(["src/auth.ts", "src/session.ts"]);
    expect(tree[0]!.children).toHaveLength(1);
    expect(tree[0]!.children[0]!.childId).toBe("sub-1a");
    expect(tree[0]!.children[0]!.finalSummary).toBe("Verified expiry handling");
  });
});
