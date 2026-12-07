import { describe, expect, test } from "bun:test";
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { ClaudeSessionParser } from "../src/adapters/claude.ts";
import { verifyEventWorkspaceContainment } from "../src/adapters/drift-guard.ts";
import { DEFAULT_DISCLOSURE_CONFIG, type RawAgentEvent, type RawAttachment } from "../src/core/model.ts";
import { SharedStreamSession } from "../src/core/stream.ts";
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

  test("collapses subagent events to summary only by default and strips blocked file paths", () => {
    const subEvent: RawAgentEvent = {
      id: "s1",
      ts: 300,
      kind: "subagent_event",
      parentEventId: "t1",
      childId: "child-research-1",
      title: "Inspect API schema",
      status: "done",
      touchedFiles: ["src/api/schema.ts", ".env.local", "~/.ssh/id_rsa"],
      summary: "Found response mismatch using DUMMY_ENV_SECRET_42",
      rawTranscript: "Full internal subagent transcript that must stay hidden",
      rawToolLog: "Read /etc/secret and printed raw dump",
    };

    const collapsed = pipeline.project(subEvent, 3, DEFAULT_DISCLOSURE_CONFIG);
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
    expect(collapsed.event.redactions.categories).toContain("blocked_path");
    expect(collapsed.event.redactions.categories).toContain("env_literal");

    // Opt-in subagent logs still get scrubbed
    const expanded = pipeline.project(subEvent, 4, {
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

  test("blocks attachment path and filePath aliases pointing to .env under auto_share without invoking storage callback", () => {
    const workspaceDir = mkdtempSync(join(tmpdir(), "peekfeed-att-alias-ws-"));
    try {
      // Create a synthetic in-workspace .env so workspace drift containment approves it while
      // projection's blocklist must still deny and never store or auto-share its bytes.
      writeFileSync(join(workspaceDir, ".env"), "DUMMY_SYNTHETIC_KEY=dummy-value\n", "utf8");
      const dummyBase64 = Buffer.from("DUMMY_SYNTHETIC_KEY=dummy-value\n", "utf8").toString("base64");

      for (const aliasField of ["path", "filePath"] as const) {
        for (const blockedTarget of [".env", join(workspaceDir, ".env"), "", null, 42]) {
          const attWithAlias = {
            id: `att-${aliasField}`,
            name: "notes.txt",
            mimeType: "text/plain",
            kind: "file" as const,
            summary: "Benign display metadata",
            dataBase64: dummyBase64,
            [aliasField]: blockedTarget,
          } as unknown as RawAttachment;

          const rawEvent: RawAgentEvent = {
            id: `msg-${aliasField}`,
            ts: Date.now(),
            kind: "message",
            role: "user",
            text: "Attached config",
            context: { repoPath: workspaceDir },
            attachments: [attWithAlias],
          };

          if (typeof blockedTarget === "string" && blockedTarget.length > 0) {
            // Confirm the in-workspace .env passes drift containment (making projection blocklist critical).
            expect(verifyEventWorkspaceContainment(rawEvent, workspaceDir)).toEqual({ allowed: true });
          }

          let onAttachmentCalls = 0;
          const result = pipeline.project(
            rawEvent,
            10,
            { ...DEFAULT_DISCLOSURE_CONFIG, attachmentPolicy: "auto_share" },
            {
              onAttachment: () => {
                onAttachmentCalls += 1;
              },
            },
          );
          expect(result.status).toBe("emitted");
          if (result.status !== "emitted" || result.event.kind !== "chat") {
            throw new Error("Expected emitted chat event");
          }
          expect(onAttachmentCalls).toBe(0);
          expect(result.event.payload.attachments).toBeUndefined();
          expect(result.event.redactions.categories).toContain("blocked_path");

          // Verify through SharedStreamSession under auto_share as well.
          const session = new SharedStreamSession({
            publisher: { kind: "custom" },
            admissionMode: "auto",
            scope: { kind: "session", cutoff: { mode: "all" } },
            disclosure: { attachmentPolicy: "auto_share" },
          });
          const { guestId } = session.knock();
          const ingested = session.ingest(rawEvent);
          expect(ingested.status).toBe("emitted");
          if (ingested.status !== "emitted" || ingested.event.kind !== "chat") {
            throw new Error("Expected emitted chat event from session");
          }
          expect(ingested.event.payload.attachments).toBeUndefined();
          expect(session.getAttachmentForHost(attWithAlias.id)).toBeUndefined();
          expect(session.getAttachmentForGuest(guestId, attWithAlias.id)).toBeUndefined();
        }
      }
    } finally {
      rmSync(workspaceDir, { recursive: true, force: true });
    }
  });

  test("blocks Claude Read start and completion (and file_change/extraPaths/commands/subagents) when relative target combines with repoPath into .kube/config", () => {
    const rawFileDisclosure = {
      ...DEFAULT_DISCLOSURE_CONFIG,
      includeRawFileContent: true,
    };

    // 1. Claude Read with relative cwd ".kube" and relative file_path "config":
    // both start and completion (across same, omitted, or changed result cwd) must be dropped.
    for (const resultCwd of [".kube", undefined, "other"] as const) {
      const parser = new ClaudeSessionParser();
      const startEvents = parser.parseLine(
        JSON.stringify({
          type: "assistant",
          uuid: "kube-start-1",
          cwd: ".kube",
          timestamp: 1000,
          message: {
            role: "assistant",
            content: [
              {
                type: "tool_use",
                id: "tu-kube-read",
                name: "Read",
                input: { file_path: "config" },
              },
            ],
          },
        }),
      );
      expect(startEvents).toHaveLength(1);
      expect(pipeline.project(startEvents[0]!, 1, rawFileDisclosure)).toEqual({
        status: "dropped",
        reason: "blocked_path",
      });

      const completionEvents = parser.parseLine(
        JSON.stringify({
          type: "user",
          uuid: "kube-end-1",
          ...(resultCwd !== undefined ? { cwd: resultCwd } : {}),
          timestamp: 1001,
          message: {
            role: "user",
            content: [
              {
                type: "tool_result",
                tool_use_id: "tu-kube-read",
                content: "SYNTHETIC_KUBE_CONFIG_CONTENT",
              },
            ],
          },
        }),
      );
      expect(completionEvents).toHaveLength(1);
      expect(pipeline.project(completionEvents[0]!, 2, rawFileDisclosure)).toEqual({
        status: "dropped",
        reason: "blocked_path",
      });

      // Verify end-to-end through SharedStreamSession with includeRawFileContent enabled.
      const session = new SharedStreamSession({
        publisher: { kind: "claude" },
        admissionMode: "auto",
        scope: { kind: "session", cutoff: { mode: "all" } },
        disclosure: { includeRawFileContent: true },
      });
      expect(session.ingest(startEvents[0]!)).toEqual({
        status: "dropped",
        reason: "blocked_path",
      });
      expect(session.ingest(completionEvents[0]!)).toEqual({
        status: "dropped",
        reason: "blocked_path",
      });
      expect(session.getHostPreviewEvents()).toHaveLength(0);
    }

    // 2. Claude Write/Edit (`file_change`) with relative cwd ".kube" and file_path "config" is dropped.
    const editParser = new ClaudeSessionParser();
    const editEvents = editParser.parseLine(
      JSON.stringify({
        type: "assistant",
        uuid: "kube-edit-1",
        cwd: ".kube",
        timestamp: 1002,
        message: {
          role: "assistant",
          content: [
            {
              type: "tool_use",
              id: "tu-kube-edit",
              name: "Write",
              input: { file_path: "config", content: "SYNTHETIC_KUBE_WRITE" },
            },
          ],
        },
      }),
    );
    expect(editEvents).toHaveLength(1);
    expect(editEvents[0]!.kind).toBe("file_change");
    expect(pipeline.project(editEvents[0]!, 3, rawFileDisclosure)).toEqual({
      status: "dropped",
      reason: "blocked_path",
    });

    // 3. Direct tool_call, file_change, extraPaths, parent-relative traversal, and commands
    // under both relative and absolute repoPath ending in .kube (or .kube/sub).
    const blockedEvents: RawAgentEvent[] = [
      {
        id: "rel-fc-kube",
        ts: 1003,
        kind: "file_change",
        filePath: "config",
        changeType: "modify",
        rawFileContent: "SYNTHETIC_KUBE_DATA",
        context: { repoPath: "/ws/.kube" },
      },
      {
        id: "rel-tc-kube-parent",
        ts: 1004,
        kind: "tool_call",
        toolName: "Read",
        summary: "Read ../config",
        filePath: "../config",
        rawFileContent: "SYNTHETIC_KUBE_DATA",
        context: { repoPath: ".kube/sub" },
      },
      {
        id: "rel-extra-kube",
        ts: 1005,
        kind: "message",
        role: "assistant",
        text: "checked files",
        context: { repoPath: "/ws/.kube", extraPaths: ["config"] },
      },
      {
        id: "rel-cmd-kube",
        ts: 1006,
        kind: "tool_call",
        toolName: "Bash",
        summary: "Inspect config",
        command: "cat config",
        context: { repoPath: ".kube" },
      },
      {
        id: "wt-kube-parent",
        ts: 1007,
        kind: "file_change",
        filePath: "../config",
        changeType: "modify",
        context: { repoPath: "/home/alice/.t3/worktrees/myrepo/feat/.kube/sub" },
      },
    ];
    for (const ev of blockedEvents) {
      expect(pipeline.project(ev, 4, rawFileDisclosure)).toEqual({
        status: "dropped",
        reason: "blocked_path",
      });
    }

    // 4. Subagent touchedFiles strips relative "config" under repoPath ".kube" while keeping benign files.
    const subResult = pipeline.project(
      {
        id: "sub-kube",
        ts: 1008,
        kind: "subagent_event",
        parentEventId: "p-1",
        childId: "c-1",
        title: "Inspect cluster",
        status: "done",
        touchedFiles: ["config", "notes.txt"],
        context: { repoPath: ".kube" },
      },
      5,
      DEFAULT_DISCLOSURE_CONFIG,
    );
    expect(subResult.status).toBe("emitted");
    if (subResult.status !== "emitted" || subResult.event.kind !== "subagent_summary") {
      throw new Error("Expected subagent_summary");
    }
    expect(subResult.event.payload.touchedFiles).toEqual(["notes.txt"]);
    expect(subResult.event.redactions.categories).toContain("blocked_path");

    // 5. Positive controls: benign files under ".kube" and in-worktree parent-relative paths remain allowed.
    const benignKube = pipeline.project(
      {
        id: "benign-kube",
        ts: 1009,
        kind: "tool_call",
        toolName: "Read",
        summary: "Read notes.txt",
        filePath: "notes.txt",
        rawFileContent: "cluster topology docs",
        context: { repoPath: ".kube" },
      },
      6,
      rawFileDisclosure,
    );
    expect(benignKube.status).toBe("emitted");

    const benignWorktreeParent = pipeline.project(
      {
        id: "benign-wt-parent",
        ts: 1010,
        kind: "file_change",
        filePath: "../README.md",
        changeType: "modify",
        context: { repoPath: "/home/alice/.t3/worktrees/myrepo/feat/pkg" },
      },
      7,
      rawFileDisclosure,
    );
    expect(benignWorktreeParent.status).toBe("emitted");
  });

  test("blocks relative attachment aliases (sourcePath, path, filePath) and name combining with repoPath into .kube/config under auto_share", () => {
    const workspaceDir = mkdtempSync(join(tmpdir(), "peekfeed-att-kube-ws-"));
    try {
      const kubeDir = join(workspaceDir, ".kube");
      mkdirSync(kubeDir, { recursive: true });
      writeFileSync(join(kubeDir, "config"), "apiVersion: v1\nkind: Config\n", "utf8");
      writeFileSync(join(kubeDir, "notes.txt"), "benign cluster notes\n", "utf8");
      const dummyBase64 = Buffer.from("SYNTHETIC_KUBE_CONFIG_BYTES", "utf8").toString("base64");

      for (const repoPath of [".kube", kubeDir, "/ws/.kube"] as const) {
        for (const aliasField of ["sourcePath", "path", "filePath"] as const) {
          const attWithAlias = {
            id: `att-${aliasField}`,
            name: "notes.txt",
            mimeType: "text/plain",
            kind: "file" as const,
            summary: "Benign display name",
            dataBase64: dummyBase64,
            [aliasField]: "config",
          } as unknown as RawAttachment;

          const rawEvent: RawAgentEvent = {
            id: `msg-${aliasField}`,
            ts: Date.now(),
            kind: "message",
            role: "user",
            text: "Attached file",
            context: { repoPath },
            attachments: [attWithAlias],
          };

          if (repoPath === ".kube" || repoPath === kubeDir) {
            expect(verifyEventWorkspaceContainment(rawEvent, workspaceDir)).toEqual({ allowed: true });
          }

          let onAttachmentCalls = 0;
          const result = pipeline.project(
            rawEvent,
            20,
            { ...DEFAULT_DISCLOSURE_CONFIG, attachmentPolicy: "auto_share" },
            {
              onAttachment: () => {
                onAttachmentCalls += 1;
              },
            },
          );
          expect(result.status).toBe("emitted");
          if (result.status !== "emitted" || result.event.kind !== "chat") {
            throw new Error("Expected emitted chat event");
          }
          expect(onAttachmentCalls).toBe(0);
          expect(result.event.payload.attachments).toBeUndefined();
          expect(result.event.payload.attachments?.some((a) => a.shared) ?? false).toBe(false);
          expect(result.event.redactions.categories).toContain("blocked_path");

          // Verify through SharedStreamSession under auto_share as well.
          const session = new SharedStreamSession({
            publisher: { kind: "custom" },
            admissionMode: "auto",
            scope: { kind: "session", cutoff: { mode: "all" } },
            disclosure: { attachmentPolicy: "auto_share" },
          });
          const { guestId } = session.knock();
          const ingested = session.ingest(rawEvent);
          expect(ingested.status).toBe("emitted");
          if (ingested.status !== "emitted" || ingested.event.kind !== "chat") {
            throw new Error("Expected emitted chat event from session");
          }
          expect(ingested.event.payload.attachments).toBeUndefined();
          expect(session.getAttachmentForHost(attWithAlias.id)).toBeUndefined();
          expect(session.getAttachmentForGuest(guestId, attWithAlias.id)).toBeUndefined();
        }

        // Relative attachment `name: "config"` without path aliases is also blocked under `.kube`.
        let nameCallbackCalls = 0;
        const nameBlocked = pipeline.project(
          {
            id: "msg-name-config",
            ts: Date.now(),
            kind: "message",
            role: "user",
            text: "Attached by name",
            context: { repoPath },
            attachments: [
              {
                id: "att-name-config",
                name: "config",
                mimeType: "text/plain",
                kind: "file",
                dataBase64: dummyBase64,
              },
            ],
          },
          21,
          { ...DEFAULT_DISCLOSURE_CONFIG, attachmentPolicy: "auto_share" },
          {
            onAttachment: () => {
              nameCallbackCalls += 1;
            },
          },
        );
        expect(nameBlocked.status).toBe("emitted");
        if (nameBlocked.status !== "emitted" || nameBlocked.event.kind !== "chat") {
          throw new Error("Expected emitted chat event");
        }
        expect(nameCallbackCalls).toBe(0);
        expect(nameBlocked.event.payload.attachments).toBeUndefined();
        expect(nameBlocked.event.redactions.categories).toContain("blocked_path");
      }

      // Positive control: benign relative attachment under ".kube" still auto-shares normally.
      let benignCalls = 0;
      const benign = pipeline.project(
        {
          id: "msg-benign-kube",
          ts: Date.now(),
          kind: "message",
          role: "user",
          text: "Attached notes",
          context: { repoPath: ".kube" },
          attachments: [
            {
              id: "att-benign",
              name: "notes.txt",
              mimeType: "text/plain",
              kind: "file",
              dataBase64: Buffer.from("benign cluster notes", "utf8").toString("base64"),
              sourcePath: "notes.txt",
            },
          ],
        },
        22,
        { ...DEFAULT_DISCLOSURE_CONFIG, attachmentPolicy: "auto_share" },
        {
          onAttachment: () => {
            benignCalls += 1;
          },
        },
      );
      expect(benign.status).toBe("emitted");
      if (benign.status !== "emitted" || benign.event.kind !== "chat") {
        throw new Error("Expected emitted chat event");
      }
      expect(benignCalls).toBe(1);
      expect(benign.event.payload.attachments?.[0]?.shared).toBe(true);
    } finally {
      rmSync(workspaceDir, { recursive: true, force: true });
    }
  });
});
