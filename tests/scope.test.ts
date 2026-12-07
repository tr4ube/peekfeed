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

    test("an in-scope session context cannot carry an out-of-scope explicit file target", () => {
      const scope: StreamScope = {
        kind: "project",
        cutoff: { mode: "all" },
        filter: { repoPath: "/repo" },
      };
      const ctx = { repoPath: "/repo", sourcePath: "/repo/.agent/session.jsonl" };
      const deny = { allowed: false, reason: "repo_mismatch" };

      // Relative escape resolved against the (in-scope) event repo root.
      const relativeOutside: RawAgentEvent = {
        id: "x1",
        ts: 1,
        kind: "file_change",
        filePath: "../outside/file.ts",
        changeType: "modify",
        context: ctx,
      };
      // Absolute out-of-scope target in an in-scope session.
      const absoluteOutside: RawAgentEvent = {
        id: "x2",
        ts: 2,
        kind: "tool_call",
        toolName: "Edit",
        filePath: "/outside/file.ts",
        context: ctx,
      };
      // One bad touched file is enough to drop the whole subagent event.
      const mixedSubagent = {
        id: "x3",
        ts: 3,
        kind: "subagent_event",
        touchedFiles: ["/repo/src/a.ts", "src/b.ts", "/outside/c.ts"],
        context: ctx,
      } as unknown as RawAgentEvent;
      const relativeSubagentEscape = {
        id: "x4",
        ts: 4,
        kind: "subagent_event",
        touchedFiles: ["src/a.ts", "../outside/c.ts"],
        context: ctx,
      } as unknown as RawAgentEvent;
      for (const ev of [relativeOutside, absoluteOutside, mixedSubagent, relativeSubagentEscape]) {
        expect(evaluateScope(ev, scope)).toEqual(deny);
      }

      // All explicit targets inside -> allowed, even if the session context lives elsewhere.
      const allInside = {
        id: "x5",
        ts: 5,
        kind: "subagent_event",
        touchedFiles: ["/repo/src/a.ts", "src/b.ts"],
        context: { repoPath: "/repo", sourcePath: "/home/dummy/.agent/session.jsonl" },
      } as unknown as RawAgentEvent;
      expect(evaluateScope(allInside, scope)).toEqual({ allowed: true });

      // Events without explicit file targets fall back to the session context paths.
      const contextOnly: RawAgentEvent = {
        id: "x6",
        ts: 6,
        kind: "message",
        role: "assistant",
        text: "done",
        context: ctx,
      };
      expect(evaluateScope(contextOnly, scope)).toEqual({ allowed: true });
      const emptyTouched = {
        id: "x7",
        ts: 7,
        kind: "subagent_event",
        touchedFiles: [],
        context: { repoPath: "/elsewhere" },
      } as unknown as RawAgentEvent;
      expect(evaluateScope(emptyTouched, scope)).toEqual(deny);
    });

    test("POSIX paths keep backslashes literal; only Windows-flavored paths treat them as separators", () => {
      // `\` is a filename character on POSIX: this path never leaves /outside.
      expect(resolvePathForMatch("/outside/a\\..\\..\\repo/x")).toBe("/outside/a\\..\\..\\repo/x");
      expect(isPathWithin("/outside/a\\..\\..\\repo/x", "/repo")).toBe(false);
      expect(isPathWithin("/repo/a\\..\\..\\outside", "/repo")).toBe(true);
      expect(isPathWithin("/repo\\x", "/repo")).toBe(false);

      // Relative targets inherit the anchor's flavor.
      expect(isPathWithin("a\\..\\..\\x", "/repo", "/repo")).toBe(true);
      expect(resolvePathForMatch("a\\..\\..\\x", "/repo")).toBe("/repo/a\\..\\..\\x");
      expect(isPathWithin("src\\..\\..\\x", "C:/repo", "C:\\repo")).toBe(false);
      expect(isPathWithin("src\\a.ts", "C:/repo", "C:\\repo")).toBe(true);

      // Windows flavors still normalize backslashes.
      expect(resolvePathForMatch("C:\\repo\\..\\x")).toBe("C:/x");
      expect(resolvePathForMatch("\\\\server\\share\\a")).toBe("//server/share/a");
      expect(resolvePathForMatch("\\\\?\\C:\\repo")).toBe("C:/repo");

      // `\foo` is current-drive-rooted on Windows but relative on POSIX: ambiguous -> fail closed.
      expect(resolvePathForMatch("\\repo\\x")).toBeNull();
      expect(isPathWithin("\\repo\\x", "/repo", "/repo")).toBe(false);

      const scope: StreamScope = {
        kind: "project",
        cutoff: { mode: "all" },
        filter: { repoPath: "/repo" },
      };
      const sneaky: RawAgentEvent = {
        id: "b1",
        ts: 1,
        kind: "file_change",
        filePath: "/outside/a\\..\\..\\repo/x",
        changeType: "modify",
      };
      expect(evaluateScope(sneaky, scope)).toEqual({ allowed: false, reason: "repo_mismatch" });
    });

    test("forward-slash UNC roots use Windows separator rules for relative targets", () => {
      const scope: StreamScope = {
        kind: "project",
        cutoff: { mode: "all" },
        filter: { repoPath: "//server/share/repo" },
      };
      const mk = (filePath: string): RawAgentEvent => ({
        id: "u1",
        ts: 1,
        kind: "file_change",
        filePath,
        changeType: "modify",
        context: { repoPath: "//server/share/repo" },
      });
      expect(evaluateScope(mk("sub\\..\\..\\outside\\x"), scope).allowed).toBe(false);
      expect(evaluateScope(mk("sub\\inside\\ok.ts"), scope)).toEqual({ allowed: true });
    });

    test("in-scope repoPath cannot override an out-of-scope context.sourcePath", () => {
      const relScope: StreamScope = {
        kind: "project",
        cutoff: { mode: "all" },
        filter: { repoPath: "app" },
      };
      const absScope: StreamScope = {
        kind: "project",
        cutoff: { mode: "all" },
        filter: { repoPath: "/work/app" },
      };
      const deny = { allowed: false, reason: "repo_mismatch" };

      // Out-of-scope relative sourcePath anchored to in-scope relative repoPath MUST be rejected.
      expect(
        evaluateScope(
          {
            id: "ctx-escape-rel",
            ts: 1,
            kind: "message",
            role: "assistant",
            text: "From sibling notes",
            context: { repoPath: "app", sourcePath: "../other/notes.txt" },
          },
          relScope,
        ),
      ).toEqual(deny);

      // Nested dot-segment escape in sourcePath also fails closed even when repoPath is in-scope.
      expect(
        evaluateScope(
          {
            id: "ctx-escape-nested",
            ts: 2,
            kind: "goal_update",
            goal: "Read sibling notes",
            context: { repoPath: "app", sourcePath: "sub/../../other/notes.txt" },
          },
          relScope,
        ),
      ).toEqual(deny);

      // Out-of-scope absolute or relative sourcePath with in-scope absolute repoPath MUST be rejected.
      expect(
        evaluateScope(
          {
            id: "ctx-escape-abs",
            ts: 3,
            kind: "message",
            role: "assistant",
            text: "Absolute outside sourcePath",
            context: { repoPath: "/work/app", sourcePath: "/work/other/notes.txt" },
          },
          absScope,
        ),
      ).toEqual(deny);
      expect(
        evaluateScope(
          {
            id: "ctx-escape-abs-rel",
            ts: 4,
            kind: "message",
            role: "assistant",
            text: "Relative escape from absolute repoPath",
            context: { repoPath: "/work/app", sourcePath: "../other/notes.txt" },
          },
          absScope,
        ),
      ).toEqual(deny);

      // Out-of-scope extraPaths cannot be bypassed by in-scope repoPath + in-scope sourcePath.
      expect(
        evaluateScope(
          {
            id: "ctx-escape-extra",
            ts: 5,
            kind: "message",
            role: "assistant",
            text: "Extra path outside scope",
            context: {
              repoPath: "app",
              sourcePath: "notes.txt",
              extraPaths: ["src/ok.ts", "../other/leak.txt"],
            },
          },
          relScope,
        ),
      ).toEqual(deny);

      // Positive controls: in-scope sourcePath (with or without repoPath) and repoPath-only fallback pass.
      expect(
        evaluateScope(
          {
            id: "ctx-ok-both",
            ts: 6,
            kind: "message",
            role: "assistant",
            text: "In-scope sourcePath inside app",
            context: { repoPath: "app", sourcePath: "sub/../notes.txt" },
          },
          relScope,
        ),
      ).toEqual({ allowed: true });
      expect(
        evaluateScope(
          {
            id: "ctx-ok-repo-only",
            ts: 7,
            kind: "message",
            role: "assistant",
            text: "No sourcePath; falls back to repoPath",
            context: { repoPath: "app" },
          },
          relScope,
        ),
      ).toEqual({ allowed: true });
      expect(
        evaluateScope(
          {
            id: "ctx-ok-source-only",
            ts: 8,
            kind: "message",
            role: "assistant",
            text: "SourcePath only inside app",
            context: { sourcePath: "app/notes.txt" },
          },
          relScope,
        ),
      ).toEqual({ allowed: true });
    });

    test("in-scope context.sourcePath cannot admit an out-of-scope context.repoPath", () => {
      const absScope: StreamScope = {
        kind: "project",
        cutoff: { mode: "all" },
        filter: { repoPath: "/work/app" },
      };
      const relScope: StreamScope = {
        kind: "project",
        cutoff: { mode: "all" },
        filter: { repoPath: "app" },
      };
      const deny = { allowed: false, reason: "repo_mismatch" };

      // Absolute in-scope sourcePath MUST NOT override an explicitly out-of-scope repoPath.
      expect(
        evaluateScope(
          {
            id: "ctx-out-repo-abs-source",
            ts: 1,
            kind: "message",
            role: "assistant",
            text: "Chat from out-of-scope repo with in-scope transcript path",
            context: {
              repoPath: "/work/other-repo",
              sourcePath: "/work/app/transcript.jsonl",
            },
          },
          absScope,
        ),
      ).toEqual(deny);

      // Relative sourcePath climbing from an out-of-scope repoPath into the allowed dir MUST be rejected.
      expect(
        evaluateScope(
          {
            id: "ctx-out-repo-rel-climb-source",
            ts: 2,
            kind: "goal_update",
            goal: "Goal from out-of-scope repo",
            context: {
              repoPath: "/work/other-repo",
              sourcePath: "../app/transcript.jsonl",
            },
          },
          absScope,
        ),
      ).toEqual(deny);

      // Same mismatch direction with relative scope and relative repoPath.
      expect(
        evaluateScope(
          {
            id: "ctx-out-rel-repo-in-rel-source",
            ts: 3,
            kind: "message",
            role: "user",
            text: "Relative out-of-scope repoPath with relative sourcePath climbing into app",
            context: {
              repoPath: "other",
              sourcePath: "../app/notes.txt",
            },
          },
          relScope,
        ),
      ).toEqual(deny);

      // Positive controls: both paths in-scope or sourcePath-only in-scope remain allowed.
      expect(
        evaluateScope(
          {
            id: "ctx-both-in-scope",
            ts: 4,
            kind: "message",
            role: "assistant",
            text: "Both repoPath and sourcePath inside /work/app",
            context: {
              repoPath: "/work/app",
              sourcePath: "/work/app/transcript.jsonl",
            },
          },
          absScope,
        ),
      ).toEqual({ allowed: true });
      expect(
        evaluateScope(
          {
            id: "ctx-abs-source-only",
            ts: 5,
            kind: "message",
            role: "assistant",
            text: "Only in-scope absolute sourcePath",
            context: {
              sourcePath: "/work/app/transcript.jsonl",
            },
          },
          absScope,
        ),
      ).toEqual({ allowed: true });
    });
  });
});
