import { describe, expect, test } from "bun:test";
import {
  DEFAULT_DISCLOSURE_CONFIG,
  type ProjectedStreamEvent,
  type RawAgentEvent,
  type SubagentTrack,
} from "../src/core/model.ts";
import { MAX_SUBAGENT_TREE_DEPTH, SubagentTracker } from "../src/core/subagent.ts";
import { SharedStreamSession } from "../src/core/stream.ts";
import { PeekfeedSidecarServer } from "../src/server/http.ts";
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

  test("Astra R6-2: SubagentTracker.getTree() builds deep linear chains in O(n) time with bounded nesting depth and JSON serializability", () => {
    const tracker = new SubagentTracker();
    const depth = 4000;

    for (let i = 0; i < depth; i += 1) {
      const ev: ProjectedStreamEvent = {
        id: `ev-chain-${i}`,
        seq: i + 1,
        ts: 1000 + i,
        kind: "subagent_summary",
        payload: {
          childId: `chain-${i}`,
          parentEventId: i === 0 ? "root-ev" : `ev-chain-${i - 1}`,
          parentChildId: i === 0 ? undefined : `chain-${i - 1}`,
          title: `Chain step ${i}`,
          status: "done",
          touchedFiles: [],
          logsHidden: true,
        },
        redactions: { count: 0, categories: [] },
      };
      tracker.applyProjectedEvent(ev);
    }

    const startedMs = performance.now();
    const tree = tracker.getTree();
    const elapsedMs = performance.now() - startedMs;

    expect(tree).toHaveLength(1);
    expect(elapsedMs).toBeLessThan(1000);

    const serialized = JSON.stringify({ subagents: tree });
    expect(serialized.length).toBeGreaterThan(0);

    let maxObservedDepth = 0;
    const flat: SubagentTrack[] = [];
    const stack: Array<{ node: SubagentTrack; level: number }> = [{ node: tree[0]!, level: 1 }];
    while (stack.length > 0) {
      const { node, level } = stack.pop()!;
      if (level > maxObservedDepth) maxObservedDepth = level;
      flat.push(node);
      for (let i = node.children.length - 1; i >= 0; i -= 1) {
        stack.push({ node: node.children[i]!, level: level + 1 });
      }
    }

    expect(maxObservedDepth).toBeLessThanOrEqual(MAX_SUBAGENT_TREE_DEPTH);
    expect(flat).toHaveLength(depth);
    for (let i = 0; i < depth; i += 1) {
      expect(flat[i]!.childId).toBe(`chain-${i}`);
      expect(flat[i]!.parentChildId).toBe(i === 0 ? undefined : `chain-${i - 1}`);
    }
  });

  test("Astra R13-2: 40,000-node subagent parent chain stays depth-bounded, JSON-serializable, and serves HTTP 200 on /api/stream/status", async () => {
    const chainLength = 40_000;
    const measureAndFlatten = (tracks: SubagentTrack[]) => {
      let maxObservedDepth = 0;
      const flat: SubagentTrack[] = [];
      const stack: Array<{ node: SubagentTrack; level: number }> = [];
      for (let i = tracks.length - 1; i >= 0; i -= 1) {
        stack.push({ node: tracks[i]!, level: 1 });
      }
      while (stack.length > 0) {
        const { node, level } = stack.pop()!;
        if (level > maxObservedDepth) maxObservedDepth = level;
        flat.push(node);
        for (let i = node.children.length - 1; i >= 0; i -= 1) {
          stack.push({ node: node.children[i]!, level: level + 1 });
        }
      }
      return { maxObservedDepth, flat };
    };

    // Part A: Direct SubagentTracker.getTree() + JSON.stringify on 40,000-node parent chain
    const tracker = new SubagentTracker();
    for (let i = 0; i < chainLength; i += 1) {
      const ev: ProjectedStreamEvent = {
        id: `ev-deep-${i}`,
        seq: i + 1,
        ts: 10_000 + i,
        kind: "subagent_summary",
        payload: {
          childId: `deep-${i}`,
          parentEventId: i === 0 ? "root-ev" : `ev-deep-${i - 1}`,
          parentChildId: i === 0 ? undefined : `deep-${i - 1}`,
          title: `Deep step ${i}`,
          status: "done",
          touchedFiles: [],
          logsHidden: true,
        },
        redactions: { count: 0, categories: [] },
      };
      tracker.applyProjectedEvent(ev);
    }

    const tree = tracker.getTree();
    expect(tree).toHaveLength(1);
    const jsonText = JSON.stringify({ subagents: tree });
    const parsedDirect = JSON.parse(jsonText) as { subagents: SubagentTrack[] };
    const directStats = measureAndFlatten(parsedDirect.subagents);
    expect(directStats.maxObservedDepth).toBeLessThanOrEqual(MAX_SUBAGENT_TREE_DEPTH);
    expect(directStats.flat).toHaveLength(chainLength);
    let directMismatch = -1;
    for (let i = 0; i < chainLength; i += 1) {
      const track = directStats.flat[i]!;
      const expectedParent = i === 0 ? undefined : `deep-${i - 1}`;
      if (track.childId !== `deep-${i}` || track.parentChildId !== expectedParent) {
        directMismatch = i;
        break;
      }
    }
    expect(directMismatch).toBe(-1);

    // Part B: Real HTTP /api/stream/status endpoint with 40,000-node parent chain returns HTTP 200 + valid JSON
    const baseTs = 1_700_000_000_000;
    const session = new SharedStreamSession({
      publisher: { kind: "codex", sessionId: "synthetic-deep-subagent-session" },
      scope: { kind: "session", cutoff: { mode: "all" } },
      admissionMode: "auto",
      clock: () => baseTs,
    });
    for (let i = 0; i < chainLength; i += 1) {
      session.ingest({
        id: `raw-deep-${i}`,
        ts: baseTs + i,
        kind: "subagent_event",
        parentEventId: i === 0 ? "root-ev" : `raw-deep-${i - 1}`,
        parentChildId: i === 0 ? undefined : `deep-${i - 1}`,
        childId: `deep-${i}`,
        title: `Deep task ${i}`,
        status: "done",
      });
    }

    const sidecar = new PeekfeedSidecarServer({ session, hostToken: "synthetic-host-token" });
    const { localUrl } = await sidecar.start();
    try {
      const knockRes = await fetch(`${localUrl}/api/knock`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ guestName: "Guest", agentName: "Test" }),
      });
      expect(knockRes.status).toBe(201);
      const knockData = (await knockRes.json()) as { guestToken: string; state: string };
      expect(knockData.state).toBe("approved");

      const res = await fetch(`${localUrl}/api/stream/status`, {
        headers: { Authorization: `Bearer ${knockData.guestToken}` },
      });
      expect(res.status).toBe(200);
      const body = (await res.json()) as { subagents: SubagentTrack[] };
      expect(Array.isArray(body.subagents)).toBe(true);
      expect(body.subagents).toHaveLength(1);

      const httpStats = measureAndFlatten(body.subagents);
      expect(httpStats.maxObservedDepth).toBeLessThanOrEqual(MAX_SUBAGENT_TREE_DEPTH);
      expect(httpStats.flat).toHaveLength(chainLength);
      let httpMismatch = -1;
      for (let i = 0; i < chainLength; i += 1) {
        const track = httpStats.flat[i]!;
        const expectedParent = i === 0 ? undefined : `deep-${i - 1}`;
        if (track.childId !== `deep-${i}` || track.parentChildId !== expectedParent) {
          httpMismatch = i;
          break;
        }
      }
      expect(httpMismatch).toBe(-1);
    } finally {
      await sidecar.close();
    }
  });

  test("Astra R6-3: SubagentTracker.getTree() preserves disconnected 2-node and 3-node parent cycles and their descendants deterministically", () => {
    const makeSubagentEvent = (opts: {
      seq: number;
      ts: number;
      childId: string;
      parentChildId?: string;
      title?: string;
    }): ProjectedStreamEvent => ({
      id: `ev-${opts.childId}`,
      seq: opts.seq,
      ts: opts.ts,
      kind: "subagent_summary",
      payload: {
        childId: opts.childId,
        parentEventId: opts.parentChildId ? `ev-${opts.parentChildId}` : "root-ev",
        parentChildId: opts.parentChildId,
        title: opts.title ?? `Task ${opts.childId}`,
        status: "running",
        touchedFiles: [],
        logsHidden: true,
      },
      redactions: { count: 0, categories: [] },
    });

    const flattenIds = (tracks: SubagentTrack[]): string[] => {
      const out: string[] = [];
      const stack = [...tracks].reverse();
      while (stack.length > 0) {
        const cur = stack.pop()!;
        out.push(cur.childId);
        for (let i = cur.children.length - 1; i >= 0; i -= 1) {
          stack.push(cur.children[i]!);
        }
      }
      return out;
    };

    // Case A: 2-node cycle A <-> B with descendant C under B (even when C.startedAt < A.startedAt),
    // alongside a normal rooted tree R -> R1.
    {
      const tracker = new SubagentTracker();
      tracker.applyProjectedEvent(makeSubagentEvent({ seq: 1, ts: 50, childId: "R" }));
      tracker.applyProjectedEvent(makeSubagentEvent({ seq: 2, ts: 60, childId: "R1", parentChildId: "R" }));
      tracker.applyProjectedEvent(makeSubagentEvent({ seq: 3, ts: 200, childId: "A", parentChildId: "B" }));
      tracker.applyProjectedEvent(makeSubagentEvent({ seq: 4, ts: 300, childId: "B", parentChildId: "A" }));
      // C has earlier timestamp than cycle members A/B, yet MUST remain nested under its real parent B
      tracker.applyProjectedEvent(makeSubagentEvent({ seq: 5, ts: 100, childId: "C", parentChildId: "B" }));

      const tree = tracker.getTree();
      expect(tree.map((t) => t.childId)).toEqual(["R", "A"]);
      expect(tree[0]!.children.map((t) => t.childId)).toEqual(["R1"]);
      expect(tree[1]!.children.map((t) => t.childId)).toEqual(["B"]);
      expect(tree[1]!.children[0]!.children.map((t) => t.childId)).toEqual(["C"]);
      expect(tree[1]!.children[0]!.children[0]!.children).toEqual([]);
      expect(flattenIds(tree)).toEqual(["R", "R1", "A", "B", "C"]);
    }

    // Case B: 3-node cycle X -> Y -> Z -> X with descendants D (under Y) and E (under Z),
    // plus a second disconnected 2-node cycle P <-> Q.
    {
      const tracker = new SubagentTracker();
      // Cycle 1: X (ts=200, parent=Z) -> Y (ts=210, parent=X) -> Z (ts=220, parent=Y) -> X
      tracker.applyProjectedEvent(makeSubagentEvent({ seq: 1, ts: 220, childId: "Z", parentChildId: "Y" }));
      tracker.applyProjectedEvent(makeSubagentEvent({ seq: 2, ts: 200, childId: "X", parentChildId: "Z" }));
      tracker.applyProjectedEvent(makeSubagentEvent({ seq: 3, ts: 210, childId: "Y", parentChildId: "X" }));
      tracker.applyProjectedEvent(makeSubagentEvent({ seq: 4, ts: 230, childId: "D", parentChildId: "Y" }));
      tracker.applyProjectedEvent(makeSubagentEvent({ seq: 5, ts: 240, childId: "E", parentChildId: "Z" }));
      // Cycle 2: P (ts=100, parent=Q) <-> Q (ts=100, parent=P) (tie-broken deterministically by childId)
      tracker.applyProjectedEvent(makeSubagentEvent({ seq: 6, ts: 100, childId: "Q", parentChildId: "P" }));
      tracker.applyProjectedEvent(makeSubagentEvent({ seq: 7, ts: 100, childId: "P", parentChildId: "Q" }));

      const tree = tracker.getTree();
      expect(tree.map((t) => t.childId)).toEqual(["P", "X"]);
      // Cycle 2: P -> Q
      expect(tree[0]!.children.map((t) => t.childId)).toEqual(["Q"]);
      expect(tree[0]!.children[0]!.children).toEqual([]);
      // Cycle 1: X -> Y -> [Z -> [E], D]
      expect(tree[1]!.children.map((t) => t.childId)).toEqual(["Y"]);
      const nodeY = tree[1]!.children[0]!;
      expect(nodeY.children.map((t) => t.childId)).toEqual(["Z", "D"]);
      expect(nodeY.children[0]!.children.map((t) => t.childId)).toEqual(["E"]);
      expect(nodeY.children[1]!.children).toEqual([]);
      // Every node appears exactly once
      const allIds = flattenIds(tree);
      expect(allIds).toHaveLength(7);
      expect(new Set(allIds).size).toBe(7);
    }
  });
});
