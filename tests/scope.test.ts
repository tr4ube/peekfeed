import { describe, expect, test } from "bun:test";
import { evaluateScope, isPathWithin } from "../src/core/scope.ts";
import type { RawAgentEvent, StreamScope } from "../src/core/model.ts";

describe("scope & cutoff evaluation", () => {
  test("from_now cutoff drops events strictly older than sinceTs and allows >= sinceTs", () => {
    const scope: StreamScope = {
      kind: "session",
      cutoff: { mode: "from_now", sinceTs: 1_000 },
    };

    const older: RawAgentEvent = {
      id: "e-old",
      ts: 999,
      kind: "goal_update",
      goal: "Earlier work before sharing started",
    };
    const exact: RawAgentEvent = {
      id: "e-exact",
      ts: 1_000,
      kind: "goal_update",
      goal: "Work right at cutoff",
    };
    const newer: RawAgentEvent = {
      id: "e-new",
      ts: 1_001,
      kind: "goal_update",
      goal: "Work after cutoff",
    };

    expect(evaluateScope(older, scope)).toEqual({
      allowed: false,
      reason: "before_cutoff",
    });
    expect(evaluateScope(exact, scope)).toEqual({ allowed: true });
    expect(evaluateScope(newer, scope)).toEqual({ allowed: true });
  });

  test("all cutoff allows historical events", () => {
    const scope: StreamScope = {
      kind: "session",
      cutoff: { mode: "all" },
    };

    const historical: RawAgentEvent = {
      id: "e-hist",
      ts: 100,
      kind: "message",
      role: "assistant",
      text: "Started refactoring auth router",
    };

    expect(evaluateScope(historical, scope)).toEqual({ allowed: true });
  });

  test("repoPath filter enforces strict directory boundary", () => {
    expect(isPathWithin("/work/app/src/index.ts", "/work/app")).toBe(true);
    expect(isPathWithin("/work/app", "/work/app/")).toBe(true);
    expect(isPathWithin("/work/app-other/src/index.ts", "/work/app")).toBe(false);

    const scope: StreamScope = {
      kind: "project",
      cutoff: { mode: "all" },
      filter: { repoPath: "/work/app" },
    };

    const inRepo: RawAgentEvent = {
      id: "e1",
      ts: 10,
      kind: "file_change",
      filePath: "/work/app/src/api.ts",
      changeType: "modify",
    };
    const siblingRepo: RawAgentEvent = {
      id: "e2",
      ts: 11,
      kind: "file_change",
      filePath: "/work/app-secret/src/api.ts",
      changeType: "modify",
    };
    const unrelatedChat: RawAgentEvent = {
      id: "e3",
      ts: 12,
      kind: "message",
      role: "user",
      text: "Unrelated chat with no repo context",
    };

    expect(evaluateScope(inRepo, scope)).toEqual({ allowed: true });
    expect(evaluateScope(siblingRepo, scope)).toEqual({
      allowed: false,
      reason: "repo_mismatch",
    });
    expect(evaluateScope(unrelatedChat, scope)).toEqual({
      allowed: false,
      reason: "repo_mismatch",
    });
  });

  test("branch and topicTag filters slice persistent bot-style streams", () => {
    const scope: StreamScope = {
      kind: "topic",
      cutoff: { mode: "all" },
      filter: {
        repoPath: "/work/app",
        branch: "feat/live-share",
        topicTag: "hackathon",
      },
    };

    const matching: RawAgentEvent = {
      id: "e1",
      ts: 10,
      kind: "message",
      role: "assistant",
      text: "Updating share endpoint",
      context: {
        repoPath: "/work/app",
        branch: "feat/live-share",
        topicTag: "hackathon",
      },
    };
    const wrongBranch: RawAgentEvent = {
      ...matching,
      id: "e2",
      context: { ...matching.context, branch: "main" },
    };
    const wrongTopic: RawAgentEvent = {
      ...matching,
      id: "e3",
      context: { ...matching.context, topicTag: "personal" },
    };

    expect(evaluateScope(matching, scope)).toEqual({ allowed: true });
    expect(evaluateScope(wrongBranch, scope)).toEqual({
      allowed: false,
      reason: "branch_mismatch",
    });
    expect(evaluateScope(wrongTopic, scope)).toEqual({
      allowed: false,
      reason: "topic_mismatch",
    });
  });
});
