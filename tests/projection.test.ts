import { describe, expect, test } from "bun:test";
import { mkdirSync, mkdtempSync, realpathSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { ClaudeSessionParser } from "../src/adapters/claude.ts";
import { verifyEventWorkspaceContainment } from "../src/adapters/drift-guard.ts";
import { parseGenericEventLine } from "../src/adapters/generic.ts";
import {
  DEFAULT_DISCLOSURE_CONFIG,
  type ProjectedStreamEvent,
  type RawAgentEvent,
  type RawAttachment,
  type SubagentTrack,
} from "../src/core/model.ts";
import { SharedStreamSession } from "../src/core/stream.ts";
import { MAX_SUBAGENT_TREE_DEPTH, SubagentTracker } from "../src/core/subagent.ts";
import { PathSourceBlocklist } from "../src/security/blocklist.ts";
import { RedactionPipeline } from "../src/security/projection.ts";
import { PeekfeedSidecarServer } from "../src/server/http.ts";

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

  test("collapses clean subagent events to summary only by default and drops subagent events touching blocked files", () => {
    const cleanSubEvent: RawAgentEvent = {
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
      rawToolLog: "Read src/api/schema.ts with DUMMY_ENV_SECRET_42",
    };

    const collapsed = pipeline.project(cleanSubEvent, 3, DEFAULT_DISCLOSURE_CONFIG);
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

    // Opt-in subagent logs on clean events still get scrubbed
    const expanded = pipeline.project(cleanSubEvent, 4, {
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
    expect(expanded.event.payload.toolLog).toBe(
      "Read src/api/schema.ts with [REDACTED:ENV]",
    );

    // Any blocked touchedFile fails closed and drops the entire subagent_event so rawToolLog /
    // rawTranscript / summary can never expose blocked-file contents (collapsed OR expanded).
    const blockedSubEvents: RawAgentEvent[] = [
      {
        id: "s-blocked-key",
        ts: 301,
        kind: "subagent_event",
        parentEventId: "t1",
        childId: "child-blocked-key",
        title: "Inspect key file",
        status: "done",
        touchedFiles: ["dummy.key"],
        summary: "Reviewed key file",
        rawTranscript: "synthetic transcript contents",
        rawToolLog: "synthetic file contents",
      },
      {
        ...cleanSubEvent,
        id: "s-blocked-mixed",
        childId: "child-blocked-mixed",
        touchedFiles: ["src/api/schema.ts", ".env.local", "~/.ssh/id_rsa"],
        rawToolLog: "synthetic secret file dump",
      },
    ];
    for (const blockedSubEvent of blockedSubEvents) {
      expect(pipeline.checkBlocklist(blockedSubEvent)).toEqual({
        blocked: true,
        reason: "blocked_path",
      });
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
          expandedSubagentIds: new Set([blockedSubEvent.childId]),
        }),
      ).toEqual({
        status: "dropped",
        reason: "blocked_path",
      });
    }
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
    const workspaceDir = realpathSync(mkdtempSync(join(tmpdir(), "peekfeed-att-alias-ws-")));
    try {
      // Create a synthetic in-workspace .env and a benign allowed file for positive control.
      writeFileSync(join(workspaceDir, ".env"), "DUMMY_SYNTHETIC_KEY=dummy-value\n", "utf8");
      writeFileSync(join(workspaceDir, "allowed.txt"), "SYNTHETIC_ALLOWED_BODY\n", "utf8");
      const blockedBase64 = Buffer.from("DUMMY_SYNTHETIC_KEY=dummy-value\n", "utf8").toString("base64");
      const allowedBase64 = Buffer.from("SYNTHETIC_ALLOWED_BODY\n", "utf8").toString("base64");

      for (const aliasField of ["path", "filePath"] as const) {
        for (const blockedTarget of [".env", join(workspaceDir, ".env"), "", null, 42]) {
          const attWithAlias = {
            id: `att-${aliasField}`,
            name: "notes.txt",
            mimeType: "text/plain",
            kind: "file" as const,
            summary: "Benign display metadata",
            dataBase64: blockedBase64,
            [aliasField]: blockedTarget,
          } as unknown as RawAttachment;

          const allowedAtt: RawAttachment = {
            id: `att-allowed-${aliasField}`,
            name: "allowed.txt",
            mimeType: "text/plain",
            kind: "file",
            summary: "Allowed positive control",
            sourcePath: join(workspaceDir, "allowed.txt"),
            dataBase64: allowedBase64,
          };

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

          // Verify through SharedStreamSession under auto_share by observing actual stored IDs/count
          // (not just raw input ID, because projection allocates fresh UUIDs), PLUS a positive-control
          // allowed attachment proving storage captures accepted attachments while rejecting blocked aliases.
          const session = new SharedStreamSession({
            publisher: { kind: "custom" },
            admissionMode: "auto",
            scope: { kind: "session", cutoff: { mode: "all" } },
            disclosure: { attachmentPolicy: "auto_share" },
            workspaceRoot: workspaceDir,
          });
          const { guestId } = session.knock();
          const ingested = session.ingest(rawEvent);
          expect(ingested.status).toBe("emitted");
          if (ingested.status !== "emitted" || ingested.event.kind !== "chat") {
            throw new Error("Expected emitted chat event from session");
          }
          expect(ingested.event.payload.attachments).toBeUndefined();
          expect(session.listStoredAttachmentIdsForHost()).toEqual([]);

          // Positive control + mixed blocked alias in the same message: ONLY the allowed attachment is stored.
          const mixedEvent: RawAgentEvent = {
            ...rawEvent,
            id: `msg-mixed-${aliasField}`,
            attachments: [attWithAlias, allowedAtt],
          };
          const storedByCallback: string[] = [];
          const mixedProjected = pipeline.project(
            mixedEvent,
            11,
            { ...DEFAULT_DISCLOSURE_CONFIG, attachmentPolicy: "auto_share" },
            {
              onAttachment: (att) => {
                storedByCallback.push(att.id);
              },
            },
          );
          expect(mixedProjected.status).toBe("emitted");
          if (mixedProjected.status !== "emitted" || mixedProjected.event.kind !== "chat") {
            throw new Error("Expected emitted mixed chat event");
          }
          expect(mixedProjected.event.payload.attachments).toHaveLength(1);
          expect(storedByCallback).toEqual([mixedProjected.event.payload.attachments![0]!.id]);
          expect(mixedProjected.event.payload.attachments![0]!.id).not.toBe(allowedAtt.id);
          expect(mixedProjected.event.payload.attachments![0]!.name).toBe("allowed.txt");

          const mixedIngested = session.ingest(mixedEvent);
          expect(mixedIngested.status).toBe("emitted");
          if (mixedIngested.status !== "emitted" || mixedIngested.event.kind !== "chat") {
            throw new Error("Expected emitted mixed chat event from session");
          }
          expect(mixedIngested.event.payload.attachments).toHaveLength(1);
          const storedId = mixedIngested.event.payload.attachments![0]!.id;
          expect(storedId).not.toBe(allowedAtt.id);
          expect(storedId).not.toBe(attWithAlias.id);
          expect(session.listStoredAttachmentIdsForHost()).toEqual([storedId]);
          expect(session.getAttachmentForHost(storedId)?.bytes.toString("utf8")).toBe(
            "SYNTHETIC_ALLOWED_BODY\n",
          );
          expect(session.getAttachmentForGuest(guestId, storedId)?.bytes.toString("utf8")).toBe(
            "SYNTHETIC_ALLOWED_BODY\n",
          );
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

    // 4. Subagent touching relative "config" under repoPath ".kube" fails closed and drops the event.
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
        rawToolLog: "synthetic kube config contents",
        context: { repoPath: ".kube" },
      },
      5,
      { ...DEFAULT_DISCLOSURE_CONFIG, includeSubagentLogs: true },
    );
    expect(subResult).toEqual({
      status: "dropped",
      reason: "blocked_path",
    });

    const benignSubKube = pipeline.project(
      {
        id: "sub-kube-benign",
        ts: 1008,
        kind: "subagent_event",
        parentEventId: "p-1",
        childId: "c-2",
        title: "Inspect cluster notes",
        status: "done",
        touchedFiles: ["notes.txt"],
        context: { repoPath: ".kube" },
      },
      5,
      DEFAULT_DISCLOSURE_CONFIG,
    );
    expect(benignSubKube.status).toBe("emitted");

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
    const workspaceDir = realpathSync(mkdtempSync(join(tmpdir(), "peekfeed-att-kube-ws-")));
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

          // Verify through SharedStreamSession under auto_share by observing stored IDs/count.
          const session = new SharedStreamSession({
            publisher: { kind: "custom" },
            admissionMode: "auto",
            scope: { kind: "session", cutoff: { mode: "all" } },
            disclosure: { attachmentPolicy: "auto_share" },
            workspaceRoot: workspaceDir,
          });
          session.knock();
          const ingested = session.ingest(rawEvent);
          expect(ingested.status).toBe("emitted");
          if (ingested.status !== "emitted" || ingested.event.kind !== "chat") {
            throw new Error("Expected emitted chat event from session");
          }
          expect(ingested.event.payload.attachments).toBeUndefined();
          expect(session.listStoredAttachmentIdsForHost()).toEqual([]);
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

  test("blocks in-workspace symlinks pointing to blocked files (.env, credentials.json, .ssh) under auto_share", () => {
    const workspaceDir = realpathSync(mkdtempSync(join(tmpdir(), "peekfeed-symlink-block-ws-")));
    try {
      const docsDir = join(workspaceDir, "docs");
      const sshDir = join(workspaceDir, ".ssh");
      mkdirSync(docsDir, { recursive: true });
      mkdirSync(sshDir, { recursive: true });

      writeFileSync(join(workspaceDir, ".env"), "DUMMY_SYMLINK_SECRET=synthetic-env-val\n", "utf8");
      writeFileSync(join(workspaceDir, "credentials.json"), '{"dummy":"synthetic-cred"}\n', "utf8");
      writeFileSync(join(sshDir, "config"), "Host synthetic-example\n", "utf8");
      writeFileSync(join(workspaceDir, "README.md"), "# Synthetic Project\n", "utf8");

      // In-workspace symlinks hiding blocked targets
      symlinkSync("../.env", join(docsDir, "safe-note.txt"));
      symlinkSync("../credentials.json", join(docsDir, "safe-creds.txt"));
      symlinkSync("safe-note.txt", join(docsDir, "chained-note.txt"));
      symlinkSync("../.env.local", join(docsDir, "dangling-env.txt"));
      symlinkSync("../nonexistent-target.txt", join(docsDir, "dangling-unknown.txt"));
      symlinkSync("../.ssh", join(docsDir, "safe-dir"));
      // Benign in-workspace symlink positive control
      symlinkSync("../README.md", join(docsDir, "safe-readme.txt"));

      const blockedBytesB64 = Buffer.from("DUMMY_SYMLINK_SECRET=synthetic-env-val\n", "utf8").toString("base64");
      const safeBytesB64 = Buffer.from("# Synthetic Project\n", "utf8").toString("base64");

      const blockedSymlinkPaths = [
        "docs/safe-note.txt",
        join(workspaceDir, "docs/safe-note.txt"),
        "docs/safe-creds.txt",
        "docs/chained-note.txt",
        "docs/dangling-env.txt",
        "docs/dangling-unknown.txt",
        "docs/safe-dir/config",
      ];

      const blocklist = new PathSourceBlocklist();
      const wsPipeline = new RedactionPipeline({
        workspaceRoot: workspaceDir,
        envLiterals: ["DUMMY_SYMLINK_SECRET"],
      });

      // Confirm pure workspace containment allows in-workspace symlink to .env, while blocklist-aware
      // containment and projection/session MUST block it.
      const envSymlinkEvent: RawAgentEvent = {
        id: "msg-env-symlink",
        ts: Date.now(),
        kind: "message",
        role: "user",
        text: "Note attached",
        context: { repoPath: workspaceDir },
        attachments: [
          {
            id: "att-env-link",
            name: "safe-note.txt",
            mimeType: "text/plain",
            kind: "file",
            sourcePath: "docs/safe-note.txt",
            dataBase64: blockedBytesB64,
          },
        ],
      };
      expect(verifyEventWorkspaceContainment(envSymlinkEvent, workspaceDir)).toEqual({ allowed: true });
      expect(verifyEventWorkspaceContainment(envSymlinkEvent, workspaceDir, { blocklist })).toEqual({
        allowed: false,
        reason: "blocked_path",
        offendingPath: "docs/safe-note.txt",
      });

      for (const aliasField of ["sourcePath", "filePath", "path"] as const) {
        for (const symPath of blockedSymlinkPaths) {
          const rawEvent: RawAgentEvent = {
            id: `msg-sym-${aliasField}`,
            ts: Date.now(),
            kind: "message",
            role: "user",
            text: "Attached benign-looking note",
            context: { repoPath: workspaceDir },
            attachments: [
              {
                id: "att-sym",
                name: "safe-note.txt",
                mimeType: "text/plain",
                kind: "file",
                dataBase64: blockedBytesB64,
                [aliasField]: symPath,
              } as unknown as RawAttachment,
            ],
          };

          // Both workspace-configured pipeline AND no-workspaceRoot pipeline (relying on context.repoPath
          // or absolute path) must reject the symlinked blocked attachment without calling onAttachment.
          for (const activePipeline of [wsPipeline, pipeline]) {
            let calls = 0;
            const projected = activePipeline.project(
              rawEvent,
              20,
              { ...DEFAULT_DISCLOSURE_CONFIG, attachmentPolicy: "auto_share" },
              { onAttachment: () => { calls += 1; } },
            );
            expect(projected.status).toBe("emitted");
            if (projected.status !== "emitted" || projected.event.kind !== "chat") {
              throw new Error("Expected emitted chat event");
            }
            expect(calls).toBe(0);
            expect(projected.event.payload.attachments).toBeUndefined();
            expect(projected.event.redactions.categories).toContain("blocked_path");
          }

          // SharedStreamSession under auto_share must NEVER store or serve the blocked symlink attachment.
          const session = new SharedStreamSession({
            publisher: { kind: "custom" },
            admissionMode: "auto",
            scope: { kind: "session", cutoff: { mode: "all" } },
            disclosure: { attachmentPolicy: "auto_share" },
            workspaceRoot: workspaceDir,
          });
          const { guestId } = session.knock();
          const ingested = session.ingest(rawEvent);
          expect(ingested.status).toBe("emitted");
          if (ingested.status !== "emitted" || ingested.event.kind !== "chat") {
            throw new Error("Expected emitted chat event");
          }
          expect(ingested.event.payload.attachments).toBeUndefined();
          expect(session.listStoredAttachmentIdsForHost()).toEqual([]);

          // Positive control: benign symlink to README.md IS stored and served under auto_share.
          const okIngested = session.ingest({
            id: `msg-ok-sym-${aliasField}`,
            ts: Date.now(),
            kind: "message",
            role: "user",
            text: "Attached README link",
            context: { repoPath: workspaceDir },
            attachments: [
              {
                id: "att-readme-link",
                name: "safe-readme.txt",
                mimeType: "text/plain",
                kind: "file",
                dataBase64: safeBytesB64,
                [aliasField]: "docs/safe-readme.txt",
              } as unknown as RawAttachment,
            ],
          });
          expect(okIngested.status).toBe("emitted");
          if (okIngested.status !== "emitted" || okIngested.event.kind !== "chat") {
            throw new Error("Expected emitted chat event for benign symlink");
          }
          expect(okIngested.event.payload.attachments).toHaveLength(1);
          const storedId = okIngested.event.payload.attachments![0]!.id;
          expect(session.listStoredAttachmentIdsForHost()).toEqual([storedId]);
          expect(session.getAttachmentForHost(storedId)?.bytes.toString("utf8")).toBe(
            "# Synthetic Project\n",
          );
          expect(session.getAttachmentForGuest(guestId, storedId)?.bytes.toString("utf8")).toBe(
            "# Synthetic Project\n",
          );
        }
      }

      // Also verify non-attachment events pointing to docs/safe-note.txt -> ../.env are blocked.
      expect(
        wsPipeline.project(
          {
            id: "fc-sym",
            ts: Date.now(),
            kind: "file_change",
            filePath: "docs/safe-note.txt",
            changeType: "modify",
          },
          30,
        ),
      ).toEqual({ status: "dropped", reason: "blocked_path" });

      expect(
        wsPipeline.project(
          {
            id: "tc-sym",
            ts: Date.now(),
            kind: "tool_call",
            toolName: "Read",
            summary: "Read safe note",
            filePath: "docs/safe-note.txt",
          },
          31,
        ),
      ).toEqual({ status: "dropped", reason: "blocked_path" });

      const subProjected = wsPipeline.project(
        {
          id: "sub-sym",
          ts: Date.now(),
          kind: "subagent_event",
          parentEventId: "p1",
          childId: "c1",
          title: "Inspect docs",
          status: "done",
          touchedFiles: ["README.md", "docs/safe-note.txt"],
          rawToolLog: "synthetic symlinked secret contents",
        },
        32,
        { ...DEFAULT_DISCLOSURE_CONFIG, includeSubagentLogs: true },
      );
      expect(subProjected).toEqual({ status: "dropped", reason: "blocked_path" });
    } finally {
      rmSync(workspaceDir, { recursive: true, force: true });
    }
  });

  test("normalizes unchecked enum fields and prevents registered secret literals from leaking during initial projection and retained-event redaction", () => {
    const SECRET = "DUMMY_ENUM_SECRET_LITERAL_999";
    const secretPipeline = new RedactionPipeline({
      envLiterals: [SECRET],
    });
    const secretValues: unknown[] = [SECRET, { leaked: SECRET, nested: [SECRET] }];

    for (const badValue of secretValues) {
      // 1. parseGenericEventLine + RedactionPipeline.project + SharedStreamSession.ingest
      const rawLines = [
        JSON.stringify({
          id: "ev-msg",
          ts: 1000,
          kind: "message",
          role: badValue,
          text: "Hello guest",
          speaker: { name: "Helper", kind: badValue },
          attachments: [
            {
              id: "att-1",
              name: "report.txt",
              mimeType: "text/plain",
              kind: badValue,
              summary: "Summary",
            },
          ],
        }),
        JSON.stringify({
          id: "ev-fc",
          ts: 1001,
          kind: "file_change",
          filePath: "src/app.ts",
          changeType: badValue,
        }),
        JSON.stringify({
          id: "ev-sub",
          ts: 1002,
          kind: "subagent_event",
          parentEventId: "p1",
          childId: "c1",
          title: "Check module",
          status: badValue,
        }),
      ];

      for (const line of rawLines) {
        const parsed = parseGenericEventLine(line, 1);
        expect(parsed).not.toBeNull();
        expect(JSON.stringify(parsed)).not.toContain(SECRET);

        const projected = secretPipeline.project(parsed!, 1, DEFAULT_DISCLOSURE_CONFIG);
        expect(projected.status).toBe("emitted");
        if (projected.status !== "emitted") throw new Error("Expected emitted event");
        expect(JSON.stringify(projected.event)).not.toContain(SECRET);
      }

      // 2. Direct RedactionPipeline.project & SharedStreamSession.ingest (bypassing parseGenericEventLine)
      const directEvents: RawAgentEvent[] = [
        {
          id: "direct-msg",
          ts: 2000,
          kind: "message",
          role: badValue as unknown as "assistant",
          text: "Direct message",
          speaker: { name: "Worker", kind: badValue as unknown as "agent" },
          attachments: [
            {
              id: "att-direct",
              name: "notes.txt",
              mimeType: "text/plain",
              kind: badValue as unknown as "file",
            },
          ],
        },
        {
          id: "direct-fc",
          ts: 2001,
          kind: "file_change",
          filePath: "src/index.ts",
          changeType: badValue as unknown as "modify",
        },
        {
          id: "direct-sub",
          ts: 2002,
          kind: "subagent_event",
          parentEventId: "p1",
          childId: "child-direct",
          title: "Run checks",
          status: badValue as unknown as "running",
        },
      ];

      const session = new SharedStreamSession({
        publisher: { kind: "custom" },
        admissionMode: "auto",
        scope: { kind: "session", cutoff: { mode: "all" } },
        disclosure: { redactPii: false },
        envLiterals: [SECRET],
      });
      const { guestId } = session.knock();

      for (let i = 0; i < directEvents.length; i += 1) {
        const raw = directEvents[i]!;
        const projected = secretPipeline.project(raw, i + 1, DEFAULT_DISCLOSURE_CONFIG);
        expect(projected.status).toBe("emitted");
        if (projected.status !== "emitted") throw new Error("Expected emitted event");
        expect(JSON.stringify(projected.event)).not.toContain(SECRET);

        if (projected.event.kind === "chat") {
          expect(projected.event.payload.role).toBe("assistant");
          expect(projected.event.payload.speaker.kind).toBe("agent");
          expect(projected.event.payload.attachments?.[0]?.kind).toBe("file");
        } else if (projected.event.kind === "file_change") {
          expect(projected.event.payload.changeType).toBe("modify");
        } else if (projected.event.kind === "subagent_summary") {
          expect(projected.event.payload.status).toBe("running");
        }

        const ingested = session.ingest(raw);
        expect(ingested.status).toBe("emitted");
        expect(JSON.stringify(ingested)).not.toContain(SECRET);
      }

      // Toggle redactPii on to trigger retained-state rescrub and verify guest outputs stay clean.
      session.setDisclosure({ redactPii: true });
      const guestEvents = session.getRecentEventsForGuest(guestId);
      const guestStatus = session.getStatusForGuest(guestId);
      const markdown = session.renderMarkdownContext();
      expect(JSON.stringify(guestEvents)).not.toContain(SECRET);
      expect(JSON.stringify(guestStatus)).not.toContain(SECRET);
      expect(markdown).not.toContain(SECRET);

      // 3. Direct RedactionPipeline.redactProjectedEvent (retained-event redaction path)
      //    with crafted projected events containing secret strings/objects in enum fields.
      const craftedProjectedEvents: ProjectedStreamEvent[] = [
        {
          seq: 1,
          id: "ret-chat",
          ts: 3000,
          kind: "chat",
          payload: {
            role: badValue as unknown as "assistant",
            speaker: {
              name: "Bot",
              kind: badValue as unknown as "agent",
            },
            text: "Retained chat",
            attachments: [
              {
                id: "ret-att-1",
                name: "diagram.png",
                mimeType: "image/png",
                kind: badValue as unknown as "file",
                shared: false,
              },
            ],
          },
          redactions: { count: 0, categories: [badValue as unknown as "env_literal"] },
        },
        {
          seq: 2,
          id: "ret-fc",
          ts: 3001,
          kind: "file_change",
          payload: {
            filePath: "src/a.ts",
            changeType: badValue as unknown as "modify",
            suppressedFields: [badValue as unknown as "rawFileContent"],
          },
          redactions: { count: 0, categories: [] },
        },
        {
          seq: 3,
          id: "ret-sub",
          ts: 3002,
          kind: "subagent_summary",
          payload: {
            parentEventId: "p1",
            childId: "c1",
            title: "Retained worker",
            status: badValue as unknown as "running",
            touchedFiles: ["src/a.ts"],
            logsHidden: true,
          },
          redactions: { count: 0, categories: [] },
        },
      ];

      for (const retained of craftedProjectedEvents) {
        const rescrubbed = secretPipeline.redactProjectedEvent(retained, DEFAULT_DISCLOSURE_CONFIG);
        expect(JSON.stringify(rescrubbed)).not.toContain(SECRET);
        if (rescrubbed.kind === "chat") {
          expect(rescrubbed.payload.role).toBe("assistant");
          expect(rescrubbed.payload.speaker.kind).toBe("agent");
          expect(rescrubbed.payload.attachments?.[0]?.kind).toBe("file");
          expect(rescrubbed.redactions.categories).toEqual([]);
        } else if (rescrubbed.kind === "file_change") {
          expect(rescrubbed.payload.changeType).toBe("modify");
          expect(rescrubbed.payload.suppressedFields).toEqual([]);
        } else if (rescrubbed.kind === "subagent_summary") {
          expect(rescrubbed.payload.status).toBe("running");
        }
      }
    }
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
