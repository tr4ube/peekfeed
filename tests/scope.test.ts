import { describe, expect, test } from "bun:test";
import { evaluateScope, isPathWithin, resolvePathForMatch } from "../src/core/scope.ts";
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

  describe("dot-segment traversal in repoPath containment", () => {
    test("resolvePathForMatch resolves POSIX dot segments and preserves root", () => {
      expect(resolvePathForMatch("/repo/./sub/../file.ts")).toBe("/repo/file.ts");
      expect(resolvePathForMatch("/repo/sub/../../sibling/secret.ts")).toBe("/sibling/secret.ts");
      expect(resolvePathForMatch("/repo///a//")).toBe("/repo/a");
      expect(resolvePathForMatch("//server/share//a//")).toBe("//server/share/a");
      // A leading `//` is UNC; without a share component it is ambiguous.
      expect(resolvePathForMatch("//repo///a//")).toBeNull();
      expect(resolvePathForMatch("/")).toBe("/");
      expect(resolvePathForMatch("/repo/.")).toBe("/repo");
      expect(resolvePathForMatch("./a/./b/..")).toBe("a");
      expect(resolvePathForMatch(".")).toBe(".");
    });

    test("resolvePathForMatch handles Windows drive, UNC and namespace prefixes", () => {
      expect(resolvePathForMatch("C:\\work\\app\\..\\other\\x.ts")).toBe("C:/work/other/x.ts");
      expect(resolvePathForMatch("c:/work/./app")).toBe("C:/work/app");
      expect(resolvePathForMatch("\\\\server\\share\\repo\\..\\x")).toBe("//server/share/x");
      expect(resolvePathForMatch("\\\\?\\C:\\work\\app")).toBe("C:/work/app");
      expect(resolvePathForMatch("\\\\?\\UNC\\server\\share\\repo")).toBe("//server/share/repo");
    });

    test("resolvePathForMatch fails closed on escaping or ambiguous paths", () => {
      expect(resolvePathForMatch("../sibling/secret.ts")).toBeNull();
      expect(resolvePathForMatch("a/../../secret.ts")).toBeNull();
      expect(resolvePathForMatch("/..")).toBeNull();
      expect(resolvePathForMatch("/../etc/passwd")).toBeNull();
      expect(resolvePathForMatch("C:/..")).toBeNull();
      expect(resolvePathForMatch("//server/share/..")).toBeNull();
      expect(resolvePathForMatch("//server")).toBeNull();
      expect(resolvePathForMatch("//server/..")).toBeNull();
      expect(resolvePathForMatch("C:relative\\file.ts")).toBeNull();
      expect(resolvePathForMatch("C:")).toBeNull();
      expect(resolvePathForMatch("\\\\.\\pipe\\dummy")).toBeNull();
      expect(resolvePathForMatch("")).toBeNull();
      expect(resolvePathForMatch("/repo/a\0b")).toBeNull();
      // Relative input with an unusable base.
      expect(resolvePathForMatch("src/a.ts", "relative/base")).toBeNull();
      expect(resolvePathForMatch("src/a.ts", "/repo/../..")).toBeNull();
      expect(resolvePathForMatch("src/a.ts", "/repo")).toBe("/repo/src/a.ts");
      expect(resolvePathForMatch("/abs/a.ts", "/repo")).toBe("/abs/a.ts");
    });

    test("isPathWithin rejects POSIX traversal out of the repo", () => {
      expect(isPathWithin("/repo/sub/../../sibling/secret.ts", "/repo")).toBe(false);
      expect(isPathWithin("/repo/../sibling/secret.ts", "/repo")).toBe(false);
      expect(isPathWithin("/repo/./../repo-secret/x.ts", "/repo")).toBe(false);
      expect(isPathWithin("/repo/sub/../file.ts", "/repo")).toBe(true);
      expect(isPathWithin("/repo/./src/./a.ts", "/repo")).toBe(true);
      expect(isPathWithin("/repo/src/..", "/repo")).toBe(true);
      expect(isPathWithin("/repo/..", "/repo")).toBe(false);
      // Scope repoPath itself carrying dot segments is resolved too.
      expect(isPathWithin("/repo/src/a.ts", "/work/../repo/.")).toBe(true);
      expect(isPathWithin("/work/x.ts", "/work/repo/..")).toBe(true);
      expect(isPathWithin("/sibling/x.ts", "/repo/sub/..")).toBe(false);
      // Root base keeps POSIX semantics but not across path flavours.
      expect(isPathWithin("/anything/x.ts", "/")).toBe(true);
      expect(isPathWithin("C:/anything", "/")).toBe(false);
      expect(isPathWithin("/../etc/passwd", "/")).toBe(false);
    });

    test("isPathWithin rejects Windows traversal and mismatched roots", () => {
      expect(isPathWithin("C:\\repo\\sub\\..\\..\\sibling\\secret.ts", "C:\\repo")).toBe(false);
      expect(isPathWithin("C:/repo/../sibling/secret.ts", "C:/repo")).toBe(false);
      expect(isPathWithin("C:\\repo\\sub\\..\\a.ts", "c:/repo/")).toBe(true);
      expect(isPathWithin("D:/repo/a.ts", "C:/repo")).toBe(false);
      expect(isPathWithin("C:repo/a.ts", "C:/repo")).toBe(false);
      expect(isPathWithin("/repo/a.ts", "C:/repo")).toBe(false);
      expect(isPathWithin("\\\\server\\share\\repo\\a.ts", "//server/share/repo")).toBe(true);
      expect(isPathWithin("\\\\server\\share\\repo\\..\\other\\a.ts", "//server/share/repo")).toBe(false);
      expect(isPathWithin("//server/other/repo/a.ts", "//server/share/repo")).toBe(false);
      expect(isPathWithin("\\\\?\\C:\\repo\\a.ts", "C:/repo")).toBe(true);
    });

    test("isPathWithin fails closed for escaping relative paths and unresolvable bases", () => {
      expect(isPathWithin("../sibling/secret.ts", "/repo")).toBe(false);
      expect(isPathWithin("../sibling/secret.ts", "/repo", "/repo")).toBe(false);
      expect(isPathWithin("../repo/a.ts", "/repo", "/repo")).toBe(false);
      expect(isPathWithin("src/a.ts", "/repo")).toBe(false);
      expect(isPathWithin("src/a.ts", "/repo", "relative/base")).toBe(false);
      expect(isPathWithin("src/../a.ts", "/repo", "/repo")).toBe(true);
      expect(isPathWithin("src/a.ts", "/repo", "/elsewhere")).toBe(false);
      // Relative-vs-relative compares resolved segments.
      expect(isPathWithin("pkg/./a/../b.ts", "pkg")).toBe(true);
      expect(isPathWithin("pkg/../other/b.ts", "pkg")).toBe(false);
      expect(isPathWithin("../pkg/b.ts", "pkg")).toBe(false);
    });

    test("evaluateScope drops events whose paths traverse out of repoPath", () => {
      const scope: StreamScope = {
        kind: "project",
        cutoff: { mode: "all" },
        filter: { repoPath: "/repo" },
      };

      const traversalChange: RawAgentEvent = {
        id: "t1",
        ts: 1,
        kind: "file_change",
        filePath: "/repo/sub/../../sibling/secret.ts",
        changeType: "modify",
      };
      const relativeEscape: RawAgentEvent = {
        id: "t2",
        ts: 2,
        kind: "file_change",
        filePath: "../sibling/secret.ts",
        changeType: "modify",
        context: { sourcePath: "/repo/../sibling" },
      };
      const windowsEscape: RawAgentEvent = {
        id: "t3",
        ts: 3,
        kind: "file_change",
        filePath: "C:\\repo\\..\\sibling\\secret.ts",
        changeType: "modify",
      };
      const relativeInside: RawAgentEvent = {
        id: "t4",
        ts: 4,
        kind: "file_change",
        filePath: "src/./a.ts",
        changeType: "modify",
        context: { sourcePath: "/elsewhere/session.jsonl", repoPath: "/repo/../repo" },
      };
      const relativeNoBase: RawAgentEvent = {
        id: "t5",
        ts: 5,
        kind: "file_change",
        filePath: "src/a.ts",
        changeType: "modify",
      };

      for (const ev of [traversalChange, relativeEscape, windowsEscape, relativeNoBase]) {
        expect(evaluateScope(ev, scope)).toEqual({ allowed: false, reason: "repo_mismatch" });
      }
      expect(evaluateScope(relativeInside, scope)).toEqual({ allowed: true });

      const winScope: StreamScope = {
        kind: "project",
        cutoff: { mode: "all" },
        filter: { repoPath: "C:\\repo" },
      };
      expect(evaluateScope(windowsEscape, winScope)).toEqual({ allowed: false, reason: "repo_mismatch" });
      expect(
        evaluateScope({ ...windowsEscape, id: "t6", filePath: "c:/repo/./src/a.ts" }, winScope),
      ).toEqual({ allowed: true });
    });
  });
});
