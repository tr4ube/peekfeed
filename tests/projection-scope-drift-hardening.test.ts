import { afterEach, describe, expect, test } from "bun:test";
import { mkdirSync, mkdtempSync, realpathSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { join, sep } from "node:path";
import {
  ATTACHMENTS_OVERFLOW_OFFENDING_PATH,
  verifyEventWorkspaceContainment,
} from "../src/adapters/drift-guard.ts";
import { parseGenericEventLine } from "../src/adapters/generic.ts";
import {
  DEFAULT_DISCLOSURE_CONFIG,
  type RawAgentEvent,
  type RawAttachment,
  type RawMessageEvent,
  type StreamScope,
} from "../src/core/model.ts";
import {
  evaluateScope,
  MAX_ATTACHMENTS_PER_EVENT,
  sliceEventsForScope,
} from "../src/core/scope.ts";
import { SharedStreamSession } from "../src/core/stream.ts";
import { RedactionPipeline } from "../src/security/projection.ts";

const tempDirs: string[] = [];

function createFixtureDir(): string {
  const dir = mkdtempSync(join(realpathSync(import.meta.dir), ".proj-scope-drift-"));
  tempDirs.push(dir);
  return dir;
}

afterEach(() => {
  for (const dir of tempDirs.splice(0)) {
    rmSync(dir, { recursive: true, force: true });
  }
});

describe("RedactionPipeline speaker.id and toolName redaction", () => {
  const envLiteral = "SYNTHETIC_ENV_LITERAL_999";
  const apiKey = "sk-proj-syntheticDummyKey1234567890";
  const pipeline = new RedactionPipeline({
    envLiterals: [envLiteral],
    workspaceRoot: "/work/demo-repo",
  });

  test("preserves normal non-secret and undefined speaker.id values unchanged", () => {
    for (const id of ["user-1", "bot_42", undefined]) {
      const msg: RawMessageEvent = {
        id: `m-${id ?? "none"}`,
        ts: 100,
        kind: "message",
        role: "user",
        speaker: { name: "alice", kind: "human", id },
        text: "Hello team",
      };
      const result = pipeline.project(msg, 1, DEFAULT_DISCLOSURE_CONFIG);
      expect(result.status).toBe("emitted");
      if (result.status !== "emitted" || result.event.kind !== "chat") {
        throw new Error("Expected chat event");
      }
      expect(result.event.payload.speaker.id).toBe(id);
      expect(result.event.redactions.count).toBe(0);
    }
  });

  test("redacts PII, env literals, secrets, and local paths in speaker.id and counts redactions", () => {
    const cases: Array<{
      label: string;
      id: string;
      expected: string;
      category: string;
    }> = [
      {
        label: "email",
        id: "alice.example@example.test",
        expected: "[REDACTED:EMAIL]",
        category: "pii_email",
      },
      {
        label: "phone",
        id: "+1-555-234-5678",
        expected: "[REDACTED:PHONE]",
        category: "pii_phone",
      },
      {
        label: "env literal",
        id: `bot-${envLiteral}`,
        expected: "bot-[REDACTED:ENV]",
        category: "env_literal",
      },
      {
        label: "api key",
        id: apiKey,
        expected: "[REDACTED:API_KEY]",
        category: "api_key",
      },
      {
        label: "bearer token",
        id: "Bearer SyntheticToken987654321",
        expected: "Bearer [REDACTED:BEARER]",
        category: "bearer_token",
      },
      {
        label: "local home path",
        id: "/home/alice/sessions/bot-1",
        expected: "[REDACTED:HOME]/sessions/bot-1",
        category: "local_path",
      },
    ];

    for (const tc of cases) {
      const msg: RawMessageEvent = {
        id: `m-${tc.label}`,
        ts: 200,
        kind: "message",
        role: "assistant",
        speaker: { name: "helper", kind: "bot", id: tc.id },
        text: "Status ok",
      };
      const result = pipeline.project(msg, 1, DEFAULT_DISCLOSURE_CONFIG);
      expect(result.status).toBe("emitted");
      if (result.status !== "emitted" || result.event.kind !== "chat") {
        throw new Error("Expected chat event");
      }
      expect(result.event.payload.speaker.id).toBe(tc.expected);
      expect(result.event.redactions.count).toBeGreaterThanOrEqual(1);
      expect(result.event.redactions.categories).toContain(tc.category);
    }
  });

  test("respects disclosure.redactPii for speaker.id while still redacting secrets", () => {
    const msg: RawMessageEvent = {
      id: "m-pii-off",
      ts: 201,
      kind: "message",
      role: "user",
      speaker: { name: "alice", kind: "human", id: `alice@example.test:${apiKey}` },
      text: "Check status",
    };
    const result = pipeline.project(msg, 1, {
      ...DEFAULT_DISCLOSURE_CONFIG,
      redactPii: false,
    });
    expect(result.status).toBe("emitted");
    if (result.status !== "emitted" || result.event.kind !== "chat") {
      throw new Error("Expected chat event");
    }
    expect(result.event.payload.speaker.id).toBe("alice@example.test:[REDACTED:API_KEY]");
    expect(result.event.redactions.categories).toEqual(["api_key"]);
  });

  test("redacts local paths, env literals, secrets, and PII in toolName while leaving clean names intact", () => {
    const cleanTool: RawAgentEvent = {
      id: "t-clean",
      ts: 300,
      kind: "tool_call",
      toolName: "mcp__docs__search",
      summary: "Searched docs",
    };
    const cleanRes = pipeline.project(cleanTool, 1, DEFAULT_DISCLOSURE_CONFIG);
    expect(cleanRes.status).toBe("emitted");
    if (cleanRes.status !== "emitted" || cleanRes.event.kind !== "activity") {
      throw new Error("Expected activity event");
    }
    expect(cleanRes.event.payload.toolName).toBe("mcp__docs__search");
    expect(cleanRes.event.redactions.count).toBe(0);

    const dirtyCases: Array<{
      toolName: string;
      expected: string;
      category: string;
    }> = [
      {
        toolName: "/Users/alice/bin/custom-tool",
        expected: "[REDACTED:HOME]/bin/custom-tool",
        category: "local_path",
      },
      {
        toolName: "/work/demo-repo/scripts/check.sh",
        expected: "scripts/check.sh",
        category: "local_path",
      },
      {
        toolName: `mcp_${envLiteral}`,
        expected: "mcp_[REDACTED:ENV]",
        category: "env_literal",
      },
      {
        toolName: `tool:${apiKey}`,
        expected: "tool:[REDACTED:API_KEY]",
        category: "api_key",
      },
      {
        toolName: "notify:bob@example.test",
        expected: "notify:[REDACTED:EMAIL]",
        category: "pii_email",
      },
    ];

    for (const tc of dirtyCases) {
      const ev: RawAgentEvent = {
        id: `t-${tc.category}`,
        ts: 301,
        kind: "tool_call",
        toolName: tc.toolName,
        summary: "Ran tool",
      };
      const res = pipeline.project(ev, 2, DEFAULT_DISCLOSURE_CONFIG);
      expect(res.status).toBe("emitted");
      if (res.status !== "emitted" || res.event.kind !== "activity") {
        throw new Error("Expected activity event");
      }
      expect(res.event.payload.toolName).toBe(tc.expected);
      expect(res.event.redactions.count).toBeGreaterThanOrEqual(1);
      expect(res.event.redactions.categories).toContain(tc.category);
    }
  });

  test("handles malformed non-string toolName, speaker.id, and text fields from parseGenericEventLine without throwing", () => {
    const rawLines = [
      JSON.stringify({
        id: "bad-tool",
        ts: 400,
        kind: "tool_call",
        toolName: 123,
        summary: 456,
        command: 789,
        diffSummary: false,
        diffPatch: { bad: true },
        rawStdout: 101,
        rawFileContent: 202,
      }),
      JSON.stringify({
        id: "bad-speaker-id",
        ts: 401,
        kind: "message",
        role: "assistant",
        speaker: { name: "helper", kind: "bot", id: 987654 },
        text: "Still readable",
      }),
      JSON.stringify({
        id: "bad-speaker-fields",
        ts: 402,
        kind: "message",
        role: "user",
        speaker: { name: 42, kind: 99, id: { nested: true } },
        text: 12345,
        attachments: [
          null,
          { id: "a1", name: 123, mimeType: "image/png", kind: "image" },
          { id: "a2", name: "ok.png", mimeType: "image/png", kind: "image", sourcePath: 123 },
          { id: "a3", name: "good.png", mimeType: 42, kind: "bad", summary: 99, altText: "clean alt" },
        ],
      }),
      JSON.stringify({
        id: "bad-goal",
        ts: 403,
        kind: "goal_update",
        goal: 123,
      }),
      JSON.stringify({
        id: "bad-subagent",
        ts: 404,
        kind: "subagent_event",
        parentEventId: 1,
        childId: 2,
        title: 3,
        status: 4,
        touchedFiles: [7, "src/ok.ts"],
        summary: 5,
        rawTranscript: 6,
        rawToolLog: 8,
      }),
      JSON.stringify({
        id: "valid-after-bad",
        ts: 405,
        kind: "message",
        role: "assistant",
        speaker: { name: "helper", kind: "bot", id: "bot-1" },
        text: "Subsequent valid record",
      }),
    ];

    const parsedEvents = rawLines.map((line, idx) => {
      const ev = parseGenericEventLine(line, idx + 1);
      expect(ev).not.toBeNull();
      return ev!;
    });

    // Direct RedactionPipeline projection must never throw on malformed fields.
    const rawDisclosure = {
      ...DEFAULT_DISCLOSURE_CONFIG,
      includeRawStdout: true,
      includeRawFileContent: true,
      includeSubagentLogs: true,
    };
    const projectedTool = pipeline.project(parsedEvents[0]!, 1, rawDisclosure);
    expect(projectedTool.status).toBe("emitted");
    if (projectedTool.status !== "emitted" || projectedTool.event.kind !== "activity") {
      throw new Error("Expected activity event");
    }
    expect(projectedTool.event.payload.toolName).toBe("tool");
    expect(projectedTool.event.payload.summary).toBe("");
    expect(projectedTool.event.payload.command).toBeUndefined();
    expect(projectedTool.event.payload.rawStdout).toBeUndefined();
    expect(projectedTool.event.payload.rawFileContent).toBeUndefined();

    const projectedSpeakerId = pipeline.project(parsedEvents[1]!, 2, rawDisclosure);
    expect(projectedSpeakerId.status).toBe("emitted");
    if (projectedSpeakerId.status !== "emitted" || projectedSpeakerId.event.kind !== "chat") {
      throw new Error("Expected chat event");
    }
    expect(projectedSpeakerId.event.payload.speaker).toEqual({
      name: "helper",
      kind: "bot",
      id: undefined,
    });
    expect(projectedSpeakerId.event.payload.text).toBe("Still readable");

    const projectedBadSpeaker = pipeline.project(parsedEvents[2]!, 3, rawDisclosure);
    expect(projectedBadSpeaker.status).toBe("emitted");
    if (projectedBadSpeaker.status !== "emitted" || projectedBadSpeaker.event.kind !== "chat") {
      throw new Error("Expected chat event");
    }
    expect(projectedBadSpeaker.event.payload.speaker).toEqual({
      name: "user",
      kind: "human",
      id: undefined,
    });
    expect(projectedBadSpeaker.event.payload.text).toBe("");
    expect(projectedBadSpeaker.event.payload.attachments).toHaveLength(1);
    expect(projectedBadSpeaker.event.payload.attachments![0]!.name).toBe("good.png");
    expect(projectedBadSpeaker.event.payload.attachments![0]!.summary).toBe("clean alt");

    // SharedStreamSession ingestion must process the whole batch without aborting before valid records.
    const session = new SharedStreamSession({
      publisher: { kind: "custom", sessionId: "generic-history" },
      scope: { kind: "session", cutoff: { mode: "all" } },
      disclosure: rawDisclosure,
    });
    const results = parsedEvents.map((ev) => session.ingest(ev));
    expect(results.every((r) => r.status === "emitted")).toBe(true);

    const emitted = session.getHostPreviewEvents();
    expect(emitted.map((e) => e.id)).toEqual([
      "bad-tool",
      "bad-speaker-id",
      "bad-speaker-fields",
      "bad-goal",
      "bad-subagent",
      "valid-after-bad",
    ]);
    const finalEvent = emitted.at(-1)!;
    expect(finalEvent.kind).toBe("chat");
    if (finalEvent.kind !== "chat") throw new Error("Expected chat");
    expect(finalEvent.payload.text).toBe("Subsequent valid record");
    expect(finalEvent.payload.speaker.id).toBe("bot-1");
  });
});

describe("scope evaluation attachment sourcePath and non-finite cutoff hardening", () => {
  test("repoPath filter checks every defined message attachment sourcePath", () => {
    const scope: StreamScope = {
      kind: "project",
      cutoff: { mode: "all" },
      filter: { repoPath: "/work/app" },
    };

    const makeMessage = (
      attachments: RawMessageEvent["attachments"],
      context: RawMessageEvent["context"] = { repoPath: "/work/app" },
    ): RawMessageEvent => ({
      id: "m1",
      ts: 100,
      kind: "message",
      role: "assistant",
      text: "Attached file",
      attachments,
      context,
    });

    // Out-of-repo attachment must fail closed even when message context is in-repo.
    expect(
      evaluateScope(
        makeMessage([
          {
            id: "a1",
            name: "secret.png",
            mimeType: "image/png",
            kind: "image",
            sourcePath: "/work/other-repo/secret.png",
          },
        ]),
        scope,
      ),
    ).toEqual({ allowed: false, reason: "repo_mismatch" });

    // One bad attachment alongside a valid one must fail closed.
    expect(
      evaluateScope(
        makeMessage([
          {
            id: "a1",
            name: "ok.png",
            mimeType: "image/png",
            kind: "image",
            sourcePath: "/work/app/assets/ok.png",
          },
          {
            id: "a2",
            name: "leak.png",
            mimeType: "image/png",
            kind: "image",
            sourcePath: "../other-repo/leak.png",
          },
        ]),
        scope,
      ),
    ).toEqual({ allowed: false, reason: "repo_mismatch" });

    // Unresolvable / empty / NUL attachment sourcePaths must fail closed.
    for (const badPath of ["", "/work/app/a\0b.png", "\\Windows\\System32\\x", "C:\\other\\x.png"]) {
      expect(
        evaluateScope(
          makeMessage([
            {
              id: "a-bad",
              name: "file.png",
              mimeType: "image/png",
              kind: "image",
              sourcePath: badPath,
            },
          ]),
          scope,
        ),
      ).toEqual({ allowed: false, reason: "repo_mismatch" });
    }

    // Relative attachment sourcePath without event.context.repoPath fails closed.
    expect(
      evaluateScope(
        makeMessage(
          [
            {
              id: "a-rel-no-root",
              name: "shot.png",
              mimeType: "image/png",
              kind: "image",
              sourcePath: "assets/shot.png",
            },
          ],
          { sourcePath: "/work/app/session.jsonl" },
        ),
        scope,
      ),
    ).toEqual({ allowed: false, reason: "repo_mismatch" });

    // Out-of-scope message context cannot be rescued by an in-scope attachment.
    expect(
      evaluateScope(
        makeMessage(
          [
            {
              id: "a-in",
              name: "shot.png",
              mimeType: "image/png",
              kind: "image",
              sourcePath: "/work/app/assets/shot.png",
            },
          ],
          { repoPath: "/work/other-repo" },
        ),
        scope,
      ),
    ).toEqual({ allowed: false, reason: "repo_mismatch" });

    // Valid absolute, relative (against in-scope repoPath), and inline (no sourcePath) attachments pass.
    expect(
      evaluateScope(
        makeMessage([
          {
            id: "a-abs",
            name: "abs.png",
            mimeType: "image/png",
            kind: "image",
            sourcePath: "/work/app/docs/abs.png",
          },
          {
            id: "a-rel",
            name: "rel.png",
            mimeType: "image/png",
            kind: "image",
            sourcePath: "docs/./rel.png",
          },
          {
            id: "a-inline",
            name: "inline.png",
            mimeType: "image/png",
            kind: "image",
          },
        ]),
        scope,
      ),
    ).toEqual({ allowed: true });
  });

  test("evaluateScope rejects oversized attachment lists before accessing any element or path", () => {
    const scope: StreamScope = {
      kind: "project",
      cutoff: { mode: "all" },
      filter: { repoPath: "/work/app" },
    };

    // Exactly MAX_ATTACHMENTS_PER_EVENT valid attachments pass.
    const atLimit: RawAttachment[] = Array.from({ length: MAX_ATTACHMENTS_PER_EVENT }, (_, idx) => ({
      id: `a-${idx}`,
      name: `img-${idx}.png`,
      mimeType: "image/png",
      kind: "image",
      sourcePath: `assets/img-${idx}.png`,
    }));
    expect(
      evaluateScope(
        {
          id: "m-limit",
          ts: 100,
          kind: "message",
          role: "assistant",
          text: "At limit",
          context: { repoPath: "/work/app" },
          attachments: atLimit,
        },
        scope,
      ),
    ).toEqual({ allowed: true });

    // One over MAX_ATTACHMENTS_PER_EVENT fails closed before iterating or reading any element.
    let elementAccesses = 0;
    const trapTarget: RawAttachment[] = Array.from({ length: MAX_ATTACHMENTS_PER_EVENT + 1 }, (_, idx) => {
      const att = {
        id: `a-${idx}`,
        name: `img-${idx}.png`,
        mimeType: "image/png",
        kind: "image" as const,
      };
      Object.defineProperty(att, "sourcePath", {
        enumerable: true,
        get() {
          elementAccesses += 1;
          throw new Error("sourcePath getter must not be accessed for oversized attachments");
        },
      });
      return att;
    });
    const guardedAttachments = new Proxy(trapTarget, {
      get(target, prop, receiver) {
        if (prop === "length") {
          return target.length;
        }
        elementAccesses += 1;
        throw new Error(`Unexpected attachment array access: ${String(prop)}`);
      },
    });

    expect(
      evaluateScope(
        {
          id: "m-over",
          ts: 100,
          kind: "message",
          role: "assistant",
          text: "Too many",
          context: { repoPath: "/work/app" },
          attachments: guardedAttachments,
        },
        scope,
      ),
    ).toEqual({ allowed: false, reason: "repo_mismatch" });
    expect(elementAccesses).toBe(0);
  });

  test("evaluateScope, SharedStreamSession.ingest, and previewEvent fail closed without throwing on malformed attachments and paths", () => {
    const scope: StreamScope = {
      kind: "project",
      cutoff: { mode: "all" },
      filter: { repoPath: "/work/app" },
    };

    const malformedEvents: RawAgentEvent[] = [
      JSON.stringify({
        id: "att-null",
        ts: 100,
        kind: "message",
        role: "assistant",
        text: "null attachment",
        context: { repoPath: "/work/app" },
        attachments: [null],
      }),
      JSON.stringify({
        id: "att-numeric-source",
        ts: 101,
        kind: "message",
        role: "assistant",
        text: "numeric attachment sourcePath",
        context: { repoPath: "/work/app" },
        attachments: [{ id: "a1", name: "img.png", mimeType: "image/png", kind: "image", sourcePath: 123 }],
      }),
      JSON.stringify({
        id: "att-non-array",
        ts: 102,
        kind: "message",
        role: "assistant",
        text: "non-array attachments",
        context: { repoPath: "/work/app" },
        attachments: "not-an-array",
      }),
      JSON.stringify({
        id: "fc-numeric-path",
        ts: 103,
        kind: "file_change",
        filePath: 123,
        changeType: "modify",
        context: { repoPath: "/work/app" },
      }),
      JSON.stringify({
        id: "tc-numeric-path",
        ts: 104,
        kind: "tool_call",
        toolName: "Read",
        summary: "Read",
        filePath: 456,
        context: { repoPath: "/work/app" },
      }),
      JSON.stringify({
        id: "tc-null-path",
        ts: 105,
        kind: "tool_call",
        toolName: "Read",
        summary: "Read",
        filePath: null,
        context: { repoPath: "/work/app" },
      }),
      JSON.stringify({
        id: "ctx-numeric-repo",
        ts: 106,
        kind: "message",
        role: "assistant",
        text: "numeric repoPath",
        context: { repoPath: 42 },
      }),
      JSON.stringify({
        id: "ctx-numeric-source",
        ts: 107,
        kind: "file_change",
        filePath: "/work/app/src/ok.ts",
        changeType: "modify",
        context: { repoPath: "/work/app", sourcePath: 99 },
      }),
      JSON.stringify({
        id: "ctx-extra-non-string",
        ts: 108,
        kind: "tool_call",
        toolName: "Read",
        summary: "Read",
        filePath: "/work/app/src/ok.ts",
        context: { repoPath: "/work/app", extraPaths: ["/work/app/src/ok.ts", 7] },
      }),
      JSON.stringify({
        id: "ctx-extra-non-array",
        ts: 109,
        kind: "tool_call",
        toolName: "Read",
        summary: "Read",
        filePath: "/work/app/src/ok.ts",
        context: { repoPath: "/work/app", extraPaths: "/work/app/src/ok.ts" },
      }),
      JSON.stringify({
        id: "sub-touched-non-string",
        ts: 110,
        kind: "subagent_event",
        parentEventId: "p1",
        childId: "c1",
        title: "Sub",
        status: "done",
        touchedFiles: ["/work/app/src/ok.ts", 7],
        context: { repoPath: "/work/app" },
      }),
      JSON.stringify({
        id: "sub-touched-non-array",
        ts: 111,
        kind: "subagent_event",
        parentEventId: "p1",
        childId: "c1",
        title: "Sub",
        status: "done",
        touchedFiles: 7,
        context: { repoPath: "/work/app" },
      }),
      JSON.stringify({
        id: "ctx-non-object",
        ts: 112,
        kind: "file_change",
        filePath: "/work/app/src/ok.ts",
        changeType: "modify",
        context: "not-an-object",
      }),
    ].map((line, idx) => {
      const ev = parseGenericEventLine(line, idx + 1);
      expect(ev).not.toBeNull();
      return ev!;
    });

    const session = new SharedStreamSession({
      publisher: { kind: "custom", sessionId: "scope-malformed" },
      scope,
    });

    for (const ev of malformedEvents) {
      expect(evaluateScope(ev, scope)).toEqual({ allowed: false, reason: "repo_mismatch" });
      expect(session.previewEvent(ev)).toEqual({ status: "dropped", reason: "repo_mismatch" });
      expect(session.ingest(ev)).toEqual({ status: "dropped", reason: "repo_mismatch" });
    }

    // Speaker filter also handles numeric speaker.id / speaker.name without throwing.
    const speakerScope: StreamScope = {
      kind: "channel",
      cutoff: { mode: "all" },
      filter: { speakers: ["alice"] },
    };
    const numericSpeakerMsg = parseGenericEventLine(
      JSON.stringify({
        id: "m-num-speaker",
        ts: 113,
        kind: "message",
        role: "assistant",
        speaker: { name: 123, kind: "bot", id: 456 },
        text: "hello",
      }),
      99,
    )!;
    expect(evaluateScope(numericSpeakerMsg, speakerScope)).toEqual({
      allowed: false,
      reason: "speaker_mismatch",
    });

    // Valid event after malformed ones is ingested cleanly.
    const validEvent: RawAgentEvent = {
      id: "m-valid-after-malformed",
      ts: 120,
      kind: "message",
      role: "assistant",
      text: "Valid message",
      context: { repoPath: "/work/app" },
    };
    expect(session.previewEvent(validEvent).status).toBe("emitted");
    expect(session.ingest(validEvent).status).toBe("emitted");
    expect(session.getHostPreviewEvents().map((e) => e.id)).toEqual(["m-valid-after-malformed"]);
  });

  test("from_now and time_window cutoffs fail closed on NaN and non-finite timestamps or bounds", () => {
    const goal = (ts: number): RawAgentEvent => ({
      id: "g1",
      ts,
      kind: "goal_update",
      goal: "Ship feature",
    });

    const fromNowValid: StreamScope = {
      kind: "session",
      cutoff: { mode: "from_now", sinceTs: 1_000 },
    };
    for (const badTs of [Number.NaN, Number.POSITIVE_INFINITY, Number.NEGATIVE_INFINITY]) {
      expect(evaluateScope(goal(badTs), fromNowValid)).toEqual({
        allowed: false,
        reason: "before_cutoff",
      });
    }
    for (const badSince of [Number.NaN, Number.POSITIVE_INFINITY, Number.NEGATIVE_INFINITY]) {
      expect(
        evaluateScope(goal(2_000), {
          kind: "session",
          cutoff: { mode: "from_now", sinceTs: badSince },
        }),
      ).toEqual({ allowed: false, reason: "before_cutoff" });
    }

    const windowValid: StreamScope = {
      kind: "session",
      cutoff: { mode: "time_window", sinceTs: 1_000, untilTs: 2_000 },
    };
    expect(evaluateScope(goal(1_500), windowValid)).toEqual({ allowed: true });
    for (const badTs of [Number.NaN, Number.POSITIVE_INFINITY, Number.NEGATIVE_INFINITY]) {
      expect(evaluateScope(goal(badTs), windowValid)).toEqual({
        allowed: false,
        reason: "before_cutoff",
      });
    }
    for (const badSince of [Number.NaN, Number.POSITIVE_INFINITY, Number.NEGATIVE_INFINITY]) {
      expect(
        evaluateScope(goal(1_500), {
          kind: "session",
          cutoff: { mode: "time_window", sinceTs: badSince, untilTs: 2_000 },
        }),
      ).toEqual({ allowed: false, reason: "before_cutoff" });
    }
    for (const badUntil of [Number.NaN, Number.POSITIVE_INFINITY, Number.NEGATIVE_INFINITY]) {
      expect(
        evaluateScope(goal(1_500), {
          kind: "session",
          cutoff: { mode: "time_window", sinceTs: 1_000, untilTs: badUntil },
        }),
      ).toEqual({ allowed: false, reason: "after_cutoff" });
    }
  });

  test("sliceEventsForScope fails closed for non-finite and non-positive last_n counts", () => {
    const events: RawAgentEvent[] = [
      { id: "e1", ts: 1, kind: "goal_update", goal: "One" },
      { id: "e2", ts: 2, kind: "goal_update", goal: "Two" },
      { id: "e3", ts: 3, kind: "goal_update", goal: "Three" },
    ];

    for (const badCount of [
      Number.NaN,
      Number.POSITIVE_INFINITY,
      Number.NEGATIVE_INFINITY,
      -5,
      0,
      0.5,
    ]) {
      expect(
        sliceEventsForScope(events, {
          kind: "session",
          cutoff: { mode: "last_n", count: badCount },
        }),
      ).toEqual([]);
    }

    expect(
      sliceEventsForScope(events, {
        kind: "session",
        cutoff: { mode: "last_n", count: 2 },
      }).map((e) => e.id),
    ).toEqual(["e2", "e3"]);

    expect(
      sliceEventsForScope(events, {
        kind: "session",
        cutoff: { mode: "last_n", count: 2.9 },
      }).map((e) => e.id),
    ).toEqual(["e2", "e3"]);
  });
});

describe("verifyEventWorkspaceContainment hardening", () => {
  test("checks message attachment sourcePaths including symlink escapes", () => {
    const root = createFixtureDir();
    const workspace = join(root, "repo");
    const outside = join(root, "outside");
    mkdirSync(join(workspace, "assets"), { recursive: true });
    mkdirSync(outside, { recursive: true });

    const insideFile = join(workspace, "assets", "diagram.png");
    const outsideFile = join(outside, "secret.png");
    writeFileSync(insideFile, "");
    writeFileSync(outsideFile, "");
    symlinkSync(outside, join(workspace, "escape"), "dir");
    symlinkSync(join(outside, "missing"), join(workspace, "dangling"), "dir");

    const msgWithAttachments = (attachments: RawMessageEvent["attachments"]): RawMessageEvent => ({
      id: "m1",
      ts: 1,
      kind: "message",
      role: "assistant",
      text: "Look at this",
      attachments,
      context: { repoPath: workspace },
    });

    // Inside absolute, inside relative, and undefined sourcePath are allowed.
    expect(
      verifyEventWorkspaceContainment(
        msgWithAttachments([
          { id: "a1", name: "diagram.png", mimeType: "image/png", kind: "image", sourcePath: insideFile },
          { id: "a2", name: "rel.png", mimeType: "image/png", kind: "image", sourcePath: "assets/diagram.png" },
          { id: "a3", name: "inline.png", mimeType: "image/png", kind: "image" },
        ]),
        workspace,
      ),
    ).toEqual({ allowed: true });

    // Out-of-workspace attachments fail closed with the offending sourcePath.
    for (const badPath of [
      outsideFile,
      "../outside/secret.png",
      "escape/secret.png",
      join(workspace, "escape", "secret.png"),
      "dangling/new.png",
    ]) {
      expect(
        verifyEventWorkspaceContainment(
          msgWithAttachments([
            { id: "a-ok", name: "ok.png", mimeType: "image/png", kind: "image", sourcePath: "assets/diagram.png" },
            { id: "a-bad", name: "bad.png", mimeType: "image/png", kind: "image", sourcePath: badPath },
          ]),
          workspace,
        ),
      ).toEqual({
        allowed: false,
        reason: "workspace_drift",
        offendingPath: badPath,
      });
    }
  });

  test("rejects empty strings and NUL bytes across event path fields", () => {
    const root = createFixtureDir();
    const workspace = join(root, "repo");
    mkdirSync(workspace, { recursive: true });

    const fileChangeEvents: RawAgentEvent[] = [
      { id: "e1", ts: 1, kind: "file_change", filePath: "", changeType: "modify" },
      { id: "e2", ts: 1, kind: "file_change", filePath: "index.ts\0.txt", changeType: "modify" },
      { id: "e3", ts: 1, kind: "file_change", filePath: join(workspace, "a\0b.ts"), changeType: "modify" },
      { id: "e4", ts: 1, kind: "tool_call", toolName: "Read", summary: "Read", filePath: "" },
      { id: "e5", ts: 1, kind: "tool_call", toolName: "Read", summary: "Read", context: { repoPath: "" } },
      { id: "e6", ts: 1, kind: "tool_call", toolName: "Read", summary: "Read", context: { sourcePath: "" } },
      { id: "e7", ts: 1, kind: "tool_call", toolName: "Read", summary: "Read", context: { extraPaths: [""] } },
      {
        id: "e8",
        ts: 1,
        kind: "subagent_event",
        parentEventId: "p1",
        childId: "c1",
        title: "Check",
        status: "done",
        touchedFiles: [""],
      },
      {
        id: "e9",
        ts: 1,
        kind: "message",
        role: "user",
        text: "hi",
        attachments: [{ id: "a1", name: "x", mimeType: "image/png", kind: "image", sourcePath: "" }],
      },
      {
        id: "e10",
        ts: 1,
        kind: "message",
        role: "user",
        text: "hi",
        attachments: [{ id: "a2", name: "x", mimeType: "image/png", kind: "image", sourcePath: "ok\0bad.png" }],
      },
    ];

    for (const ev of fileChangeEvents) {
      const res = verifyEventWorkspaceContainment(ev, workspace);
      expect(res.allowed).toBe(false);
      if (res.allowed) throw new Error("Expected workspace_drift");
      expect(res.reason).toBe("workspace_drift");
    }
  });

  test("rejects Windows drive, UNC, and leading-backslash paths on POSIX", () => {
    if (sep !== "/") {
      return;
    }

    const root = createFixtureDir();
    const workspace = join(root, "repo");
    mkdirSync(workspace, { recursive: true });

    const crossPlatformPaths = [
      "C:\\secret\\a.txt",
      "C:/secret/a.txt",
      "c:relative.txt",
      "\\\\server\\share\\a.txt",
      "//server/share/a.txt",
      "\\\\?\\C:\\secret\\a.txt",
      "\\Windows\\System32",
    ];

    for (const badPath of crossPlatformPaths) {
      expect(
        verifyEventWorkspaceContainment(
          { id: "fc", ts: 1, kind: "file_change", filePath: badPath, changeType: "modify" },
          workspace,
        ),
      ).toEqual({
        allowed: false,
        reason: "workspace_drift",
        offendingPath: badPath,
      });

      expect(
        verifyEventWorkspaceContainment(
          {
            id: "msg",
            ts: 1,
            kind: "message",
            role: "assistant",
            text: "file",
            context: { repoPath: workspace },
            attachments: [{ id: "a1", name: "f.txt", mimeType: "text/plain", kind: "file", sourcePath: badPath }],
          },
          workspace,
        ),
      ).toEqual({
        allowed: false,
        reason: "workspace_drift",
        offendingPath: badPath,
      });
    }
  });

  test("resolves relative attachment sourcePaths against nested event repoPath and catches repo-local symlink escapes", () => {
    const root = createFixtureDir();
    const workspace = join(root, "repo");
    const outside = join(root, "outside");
    const subRepo = join(workspace, "packages", "sub");
    const realSub = join(workspace, "packages", "real-sub");
    const nestedDir = join(workspace, "packages", "nested");
    mkdirSync(join(workspace, "escape"), { recursive: true });
    mkdirSync(join(subRepo, "assets"), { recursive: true });
    mkdirSync(realSub, { recursive: true });
    mkdirSync(nestedDir, { recursive: true });
    mkdirSync(outside, { recursive: true });

    // A harmless file exists at workspace/escape/secret.png so resolving "escape/secret.png"
    // against canonicalWorkspaceRoot would miss the outward symlink inside the nested repo.
    writeFileSync(join(workspace, "escape", "secret.png"), "");
    writeFileSync(join(subRepo, "assets", "ok.png"), "");
    writeFileSync(join(outside, "secret.png"), "");
    symlinkSync(outside, join(subRepo, "escape"), "dir");
    symlinkSync(outside, join(realSub, "escape"), "dir");
    symlinkSync(outside, join(workspace, "packages", "escape"), "dir");
    symlinkSync(realSub, join(workspace, "packages", "link-sub"), "dir");

    const makeSubMsg = (
      sourcePath: string,
      repoPath?: string,
    ): RawMessageEvent => ({
      id: "m-sub",
      ts: 1,
      kind: "message",
      role: "assistant",
      text: "Nested attachment",
      context: repoPath === undefined ? undefined : { repoPath },
      attachments: [{ id: "a1", name: "att.png", mimeType: "image/png", kind: "image", sourcePath }],
    });

    // Lexical scope check alone allows "escape/secret.png" under the nested repo...
    expect(
      evaluateScope(makeSubMsg("escape/secret.png", subRepo), {
        kind: "project",
        cutoff: { mode: "all" },
        filter: { repoPath: workspace },
      }),
    ).toEqual({ allowed: true });

    // ...so drift-guard MUST resolve against event.context.repoPath and catch the outward symlink.
    expect(verifyEventWorkspaceContainment(makeSubMsg("escape/secret.png", subRepo), workspace)).toEqual({
      allowed: false,
      reason: "workspace_drift",
      offendingPath: "escape/secret.png",
    });

    // Legitimate relative attachment inside the nested repo passes.
    expect(verifyEventWorkspaceContainment(makeSubMsg("assets/ok.png", subRepo), workspace)).toEqual({
      allowed: true,
    });

    // Relative event.context.repoPath (including symlinks and dot segments) resolves relative to workspace.
    for (const relRepoPath of [
      join("packages", "sub"),
      join("packages", "link-sub"),
      join("packages", "nested", ".."),
    ]) {
      expect(verifyEventWorkspaceContainment(makeSubMsg("escape/secret.png", relRepoPath), workspace)).toEqual({
        allowed: false,
        reason: "workspace_drift",
        offendingPath: "escape/secret.png",
      });
    }

    // Relative attachment paths escaping past the base or canonicalWorkspaceRoot fail closed.
    for (const escapingPath of [
      "../escape/secret.png",
      "../../outside/secret.png",
      "../../../repo/escape/secret.png",
    ]) {
      expect(verifyEventWorkspaceContainment(makeSubMsg(escapingPath, subRepo), workspace)).toEqual({
        allowed: false,
        reason: "workspace_drift",
        offendingPath: escapingPath,
      });
    }

    // Without event.context.repoPath, relative attachments fall back to canonicalWorkspaceRoot.
    expect(verifyEventWorkspaceContainment(makeSubMsg("escape/secret.png", undefined), workspace)).toEqual({
      allowed: true,
    });
    expect(verifyEventWorkspaceContainment(makeSubMsg("../repo/escape/secret.png", undefined), workspace)).toEqual({
      allowed: false,
      reason: "workspace_drift",
      offendingPath: "../repo/escape/secret.png",
    });
  });

  test("verifyEventWorkspaceContainment rejects oversized attachment lists before any element or path lookup", () => {
    const root = createFixtureDir();
    const workspace = join(root, "repo");
    mkdirSync(join(workspace, "assets"), { recursive: true });
    writeFileSync(join(workspace, "assets", "ok.png"), "");

    // Exactly MAX_ATTACHMENTS_PER_EVENT valid attachments pass.
    const atLimit: RawAttachment[] = Array.from({ length: MAX_ATTACHMENTS_PER_EVENT }, (_, idx) => ({
      id: `a-${idx}`,
      name: `ok-${idx}.png`,
      mimeType: "image/png",
      kind: "image",
      sourcePath: "assets/ok.png",
    }));
    expect(
      verifyEventWorkspaceContainment(
        {
          id: "m-limit",
          ts: 1,
          kind: "message",
          role: "assistant",
          text: "At limit",
          context: { repoPath: workspace },
          attachments: atLimit,
        },
        workspace,
      ),
    ).toEqual({ allowed: true });

    // One over MAX_ATTACHMENTS_PER_EVENT fails closed before reading any attachment or context path.
    let elementAccesses = 0;
    const trapTarget: RawAttachment[] = Array.from({ length: MAX_ATTACHMENTS_PER_EVENT + 1 }, (_, idx) => {
      const att = {
        id: `a-${idx}`,
        name: `img-${idx}.png`,
        mimeType: "image/png",
        kind: "image" as const,
      };
      Object.defineProperty(att, "sourcePath", {
        enumerable: true,
        get() {
          elementAccesses += 1;
          throw new Error("sourcePath getter must not be accessed for oversized attachments");
        },
      });
      return att;
    });
    const guardedAttachments = new Proxy(trapTarget, {
      get(target, prop, receiver) {
        if (prop === "length") {
          return target.length;
        }
        elementAccesses += 1;
        throw new Error(`Unexpected attachment array access: ${String(prop)}`);
      },
    });

    let repoPathAccesses = 0;
    const context = {};
    Object.defineProperty(context, "repoPath", {
      enumerable: true,
      get() {
        repoPathAccesses += 1;
        throw new Error("repoPath must not be looked up when attachment list overflows");
      },
    });

    expect(
      verifyEventWorkspaceContainment(
        {
          id: "m-over",
          ts: 1,
          kind: "message",
          role: "assistant",
          text: "Too many",
          context,
          attachments: guardedAttachments,
        },
        workspace,
      ),
    ).toEqual({
      allowed: false,
      reason: "workspace_drift",
      offendingPath: ATTACHMENTS_OVERFLOW_OFFENDING_PATH,
    });
    expect(elementAccesses).toBe(0);
    expect(repoPathAccesses).toBe(0);
  });

  test("anchors relative filePath, touchedFiles, extraPaths, and sourcePath against nested event.context.repoPath", () => {
    const root = createFixtureDir();
    const workspace = join(root, "workspace");
    const subRepo = join(workspace, "packages", "app");
    const outside = join(root, "outside");
    mkdirSync(join(workspace, "escape"), { recursive: true });
    mkdirSync(join(subRepo, "assets"), { recursive: true });
    mkdirSync(join(outside, "nested"), { recursive: true });

    // Harmless workspace-root file so anchoring at workspace instead of subRepo would miss the symlink.
    writeFileSync(join(workspace, "escape", "secret.png"), "safe");
    writeFileSync(join(subRepo, "assets", "ok.png"), "ok");
    writeFileSync(join(outside, "secret.png"), "outside");
    writeFileSync(join(outside, "nested", "secret.png"), "outside-nested");
    symlinkSync(join(outside, "nested"), join(subRepo, "escape"), "dir");

    const escapingEvents: { event: RawAgentEvent; offendingPath: string }[] = [
      {
        event: {
          id: "fc-sub",
          ts: 1,
          kind: "file_change",
          filePath: "escape/secret.png",
          changeType: "modify",
          context: { repoPath: subRepo },
        },
        offendingPath: "escape/secret.png",
      },
      {
        event: {
          id: "fc-sub-dotdot",
          ts: 1,
          kind: "file_change",
          filePath: "escape/../secret.png",
          changeType: "modify",
          context: { repoPath: subRepo },
        },
        offendingPath: "escape/../secret.png",
      },
      {
        event: {
          id: "tc-sub",
          ts: 1,
          kind: "tool_call",
          toolName: "Read",
          summary: "Read",
          filePath: "escape/secret.png",
          context: { repoPath: subRepo },
        },
        offendingPath: "escape/secret.png",
      },
      {
        event: {
          id: "sub-sub",
          ts: 1,
          kind: "subagent_event",
          parentEventId: "p1",
          childId: "c1",
          title: "Child",
          status: "done",
          touchedFiles: ["assets/ok.png", "escape/secret.png"],
          context: { repoPath: subRepo },
        },
        offendingPath: "escape/secret.png",
      },
      {
        event: {
          id: "extra-sub",
          ts: 1,
          kind: "tool_call",
          toolName: "Read",
          summary: "Read",
          context: { repoPath: subRepo, extraPaths: ["assets/ok.png", "escape/secret.png"] },
        },
        offendingPath: "escape/secret.png",
      },
      {
        event: {
          id: "src-sub",
          ts: 1,
          kind: "tool_call",
          toolName: "Read",
          summary: "Read",
          context: { repoPath: subRepo, sourcePath: "escape/secret.png" },
        },
        offendingPath: "escape/secret.png",
      },
      {
        event: {
          id: "msg-sub-dotdot",
          ts: 1,
          kind: "message",
          role: "assistant",
          text: "dotdot through symlink",
          context: { repoPath: subRepo },
          attachments: [
            { id: "a1", name: "x.png", mimeType: "image/png", kind: "image", sourcePath: "escape/../secret.png" },
          ],
        },
        offendingPath: "escape/../secret.png",
      },
    ];

    for (const { event, offendingPath } of escapingEvents) {
      expect(verifyEventWorkspaceContainment(event, workspace)).toEqual({
        allowed: false,
        reason: "workspace_drift",
        offendingPath,
      });
    }

    expect(
      verifyEventWorkspaceContainment(
        {
          id: "fc-ok",
          ts: 1,
          kind: "file_change",
          filePath: "assets/ok.png",
          changeType: "modify",
          context: { repoPath: subRepo },
        },
        workspace,
      ),
    ).toEqual({ allowed: true });
  });

  test("fails closed as workspace_drift on non-string and malformed paths from parseGenericEventLine", () => {
    const root = createFixtureDir();
    const workspace = join(root, "repo");
    mkdirSync(workspace, { recursive: true });

    const malformedLines = [
      JSON.stringify({ kind: "file_change", filePath: 12345, changeType: "modify" }),
      JSON.stringify({ kind: "file_change", changeType: "modify" }),
      JSON.stringify({ kind: "tool_call", toolName: "Read", summary: "Read", filePath: null }),
      JSON.stringify({ kind: "tool_call", toolName: "Read", summary: "Read", filePath: { nested: true } }),
      JSON.stringify({ kind: "tool_call", toolName: "Read", summary: "Read", context: { repoPath: 42 } }),
      JSON.stringify({ kind: "tool_call", toolName: "Read", summary: "Read", context: { sourcePath: true } }),
      JSON.stringify({ kind: "tool_call", toolName: "Read", summary: "Read", context: { extraPaths: ["ok.ts", 99] } }),
      JSON.stringify({ kind: "tool_call", toolName: "Read", summary: "Read", context: { extraPaths: "not-an-array" } }),
      JSON.stringify({ kind: "tool_call", toolName: "Read", summary: "Read", context: "not-an-object" }),
      JSON.stringify({
        kind: "subagent_event",
        parentEventId: "p1",
        childId: "c1",
        title: "Check",
        status: "done",
        touchedFiles: ["ok.ts", 7],
      }),
      JSON.stringify({
        kind: "subagent_event",
        parentEventId: "p1",
        childId: "c1",
        title: "Check",
        status: "done",
        touchedFiles: 7,
      }),
      JSON.stringify({
        kind: "message",
        role: "assistant",
        text: "hi",
        attachments: [{ id: "a1", name: "img.png", mimeType: "image/png", kind: "image", sourcePath: 123 }],
      }),
      JSON.stringify({ kind: "message", role: "assistant", text: "hi", attachments: [null] }),
      JSON.stringify({ kind: "message", role: "assistant", text: "hi", attachments: "not-an-array" }),
    ];

    for (const [idx, line] of malformedLines.entries()) {
      const parsed = parseGenericEventLine(line, idx + 1);
      expect(parsed).not.toBeNull();
      const result = verifyEventWorkspaceContainment(parsed!, workspace);
      expect(result.allowed).toBe(false);
      if (result.allowed) throw new Error(`Expected workspace_drift for line: ${line}`);
      expect(result.reason).toBe("workspace_drift");
      expect(typeof result.offendingPath).toBe("string");
    }

    const validParsed = parseGenericEventLine(
      JSON.stringify({ kind: "file_change", filePath: "index.ts", changeType: "modify" }),
      99,
    );
    expect(validParsed).not.toBeNull();
    expect(verifyEventWorkspaceContainment(validParsed!, workspace)).toEqual({ allowed: true });
  });
});
