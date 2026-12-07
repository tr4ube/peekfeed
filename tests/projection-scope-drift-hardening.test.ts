import { afterEach, describe, expect, test } from "bun:test";
import { chmodSync, closeSync, constants, fstatSync, mkdirSync, mkdtempSync, openSync, readFileSync, realpathSync, renameSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, sep } from "node:path";
import { AntigravityTranscriptAdapter } from "../src/adapters/antigravity.ts";
import { ClaudeCodeAdapter, ClaudeSessionParser } from "../src/adapters/claude.ts";
import { CodexCliAdapter } from "../src/adapters/codex.ts";
import {
  ATTACHMENTS_OVERFLOW_OFFENDING_PATH,
  createWorkspaceDriftGuard,
  verifyEventWorkspaceContainment,
} from "../src/adapters/drift-guard.ts";
import { GenericJsonlAdapter, parseGenericEventLine } from "../src/adapters/generic.ts";
import {
  T3ThreadAdapter,
  type T3ThreadFetcher,
  type T3ThreadItem,
} from "../src/adapters/t3-thread.ts";
import {
  DEFAULT_DISCLOSURE_CONFIG,
  type ProjectedAttachment,
  type RawAgentEvent,
  type RawAttachment,
  type RawMessageEvent,
  type StreamScope,
} from "../src/core/model.ts";
import {
  canonicalizePath,
  evaluateScope,
  hasUnpairedUtf16Surrogate,
  isPathWithin,
  isValidWin32CanonicalSegment,
  isWithin,
  MAX_ATTACHMENTS_PER_EVENT,
  normalizeWin32LookupSegment,
  sliceEventsForScope,
  type ScopeFsOps,
  type Win32FileIdentity,
  type Win32HandleStepResult,
  type Win32HandleTraversalOps,
  type Win32RootOpenResult,
} from "../src/core/scope.ts";
import { SharedStreamSession } from "../src/core/stream.ts";
import {
  createSyncWorkerWin32HandleOps,
  createWin32HandleOpsFromNativeBackend,
  decodeUtf16Le,
  encodeUtf16LeWithNull,
  extractCanonicalParentAndSegmentFromFinalPath,
  getDefaultWin32HandleOps,
  isAllowedLocalWin32DosDeviceTarget,
  parseSubstDosDeviceDrive,
  parseSubstDosDeviceTarget,
  parseWin32ReparseDataBuffer,
  resolveTrustedWindowsPowerShellLaunch,
  setDefaultWin32HandleOpsProviderForTesting,
  WIN32_CONSTANTS,
  WIN32_POWERSHELL_BRIDGE_SCRIPT,
  type Win32NativeBackend,
} from "../src/core/win32-handle-ops.ts";
import { PathSourceBlocklist } from "../src/security/blocklist.ts";
import { RedactionPipeline } from "../src/security/projection.ts";
import { PeekfeedSidecarServer } from "../src/server/http.ts";

const tempDirs: string[] = [];

function createFixtureDir(): string {
  const dir = mkdtempSync(join(realpathSync(import.meta.dir), ".proj-scope-drift-"));
  tempDirs.push(dir);
  return dir;
}

interface SyntheticWin32HandleFsOptions {
  /** Explicit set of existing local directories (e.g. `"C:\\"`, `"C:\\ws"`). When omitted, any non-reparse/non-file entry is treated as an existing directory. */
  existingDirs?: Iterable<string>;
  /** Explicit set of existing local regular files. */
  existingFiles?: Iterable<string>;
  /** Map of lowercase Win32 local path -> reparse target (symlink/junction). Mutable live during tests. */
  reparsePoints?: Map<string, string>;
  /** Optional hook invoked before stepping a segment from a pinned directory handle. */
  onBeforeStep?: (parentPath: string, segment: string, fullPath: string) => void;
  /** Optional hook invoked after stepping a segment from a pinned directory handle. */
  onAfterStep?: (parentPath: string, segment: string, fullPath: string, result: Win32HandleStepResult) => void;
}

interface SyntheticWin32HandleFs {
  fsOps: ScopeFsOps;
  win32HandleOps: Win32HandleTraversalOps;
  calls: string[];
  pathnameCalls: string[];
  openHandles: Set<number>;
  reparsePoints: Map<string, string>;
  resetCalls: () => void;
}

function normalizeWinKey(p: string): string {
  const replaced = p.replaceAll("/", "\\").toLowerCase();
  if (/^[a-z]:\\$/.test(replaced)) {
    return replaced;
  }
  return replaced.replace(/\\+$/, "");
}

function createSyntheticWin32HandleFs(options: SyntheticWin32HandleFsOptions = {}): SyntheticWin32HandleFs {
  const calls: string[] = [];
  const pathnameCalls: string[] = [];
  const openHandles = new Set<number>();
  const handlePaths = new Map<number, string>();
  let nextHandleId = 1;

  const existingDirs = options.existingDirs
    ? new Set(Array.from(options.existingDirs, normalizeWinKey))
    : null;
  const existingFiles = new Set(Array.from(options.existingFiles ?? [], normalizeWinKey));
  const reparsePoints = new Map<string, string>();
  if (options.reparsePoints) {
    for (const [k, v] of options.reparsePoints) {
      reparsePoints.set(normalizeWinKey(k), v);
    }
  }

  const assertNotRemote = (op: string, target: string): void => {
    const lower = target.toLowerCase();
    if (
      lower.includes("server") ||
      lower.includes("evil-smb") ||
      lower.includes("pipe") ||
      lower.includes("globalroot") ||
      lower.startsWith("\\\\") ||
      lower.startsWith("//")
    ) {
      throw new Error(`unsafe remote Win32 ${op} invoked: ${target}`);
    }
  };

  const win32HandleOps: Win32HandleTraversalOps = {
    openRootDir: (driveRoot: string): Win32RootOpenResult => {
      calls.push(`openRoot:${driveRoot}`);
      assertNotRemote("openRootDir", driveRoot);
      const key = normalizeWinKey(driveRoot);
      if (existingDirs && !existingDirs.has(key)) {
        return { kind: "missing" };
      }
      const id = nextHandleId++;
      openHandles.add(id);
      handlePaths.set(id, driveRoot);
      return { kind: "dir", handle: id, canonicalPath: driveRoot };
    },
    stepComponent: (dirHandle: unknown, segment: string): Win32HandleStepResult => {
      const id = dirHandle as number;
      if (!openHandles.has(id)) {
        throw new Error(`stepComponent called with closed/unknown handle: ${String(dirHandle)}`);
      }
      const parentPath = handlePaths.get(id)!;
      const fullPath = parentPath.endsWith("\\") ? `${parentPath}${segment}` : `${parentPath}\\${segment}`;
      calls.push(`step:${parentPath}::${segment}`);
      assertNotRemote("stepComponent", segment);
      options.onBeforeStep?.(parentPath, segment, fullPath);

      const key = normalizeWinKey(fullPath);
      let result: Win32HandleStepResult;
      const reparseTarget = reparsePoints.get(key);
      if (reparseTarget !== undefined) {
        result = { kind: "reparse", target: reparseTarget };
      } else if (existingFiles.has(key)) {
        result = { kind: "file", canonicalName: segment };
      } else if (existingDirs && !existingDirs.has(key)) {
        result = { kind: "missing" };
      } else {
        const childId = nextHandleId++;
        openHandles.add(childId);
        handlePaths.set(childId, fullPath);
        result = { kind: "dir", handle: childId, canonicalName: segment };
      }

      options.onAfterStep?.(parentPath, segment, fullPath, result);
      return result;
    },
    closeHandle: (handle: unknown): void => {
      const id = handle as number;
      if (!openHandles.has(id)) {
        throw new Error(`closeHandle called on already-closed/unknown handle: ${String(handle)}`);
      }
      openHandles.delete(id);
      handlePaths.delete(id);
    },
  };

  const fsOps: ScopeFsOps = {
    realpathSync: (p: string): string => {
      pathnameCalls.push(`realpath:${p}`);
      throw new Error(`Win32 walker must never call realpathSync: ${p}`);
    },
    lstatSync: (p: string) => {
      pathnameCalls.push(`lstat:${p}`);
      throw new Error(`Win32 walker must never call lstatSync: ${p}`);
    },
    readlinkSync: (p: string): string => {
      pathnameCalls.push(`readlink:${p}`);
      throw new Error(`Win32 walker must never call readlinkSync: ${p}`);
    },
    win32HandleOps,
  };

  return {
    fsOps,
    win32HandleOps,
    calls,
    pathnameCalls,
    openHandles,
    reparsePoints,
    resetCalls: () => {
      calls.length = 0;
      pathnameCalls.length = 0;
    },
  };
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
      const escapedExpected = tc.expected.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
      expect(result.event.payload.speaker.id).toMatch(
        new RegExp(`^${escapedExpected}-id[0-9a-f]{8}$`),
      );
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
    expect(result.event.payload.speaker.id).toMatch(
      /^alice@example\.test:\[REDACTED:API_KEY\]-id[0-9a-f]{8}$/,
    );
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

  test("handles malformed non-string toolName, speaker.id, and text fields from parseGenericEventLine without throwing, and fails closed on malformed commands", () => {
    const rawLines = [
      JSON.stringify({
        id: "bad-tool",
        ts: 400,
        kind: "tool_call",
        toolName: 123,
        summary: 456,
        diffSummary: false,
        diffPatch: { bad: true },
        rawStdout: 101,
        rawFileContent: 202,
      }),
      JSON.stringify({
        id: "bad-tool-argv-cmd",
        ts: 400.5,
        kind: "tool_call",
        toolName: "Bash",
        summary: "Read secrets via array command",
        command: ["cat", ".env"],
        rawStdout: "SHOULD_NEVER_EMIT_OUTPUT",
      }),
      JSON.stringify({
        id: "bad-tool-numeric-cmd",
        ts: 400.6,
        kind: "tool_call",
        toolName: "Bash",
        summary: "Numeric command must fail closed",
        command: 789,
        rawStdout: "SHOULD_NEVER_EMIT_NUMERIC",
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
        id: "bad-subagent-non-path",
        ts: 404,
        kind: "subagent_event",
        parentEventId: 1,
        childId: 2,
        title: 3,
        status: 4,
        touchedFiles: ["src/ok.ts"],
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

    // Malformed non-string defined commands (e.g. command: ["cat", ".env"] or 789) MUST fail closed
    // so neither summary nor rawStdout leaks.
    const blocklist = new PathSourceBlocklist();
    for (const badCmdEvent of [parsedEvents[1]!, parsedEvents[2]!]) {
      expect(blocklist.checkEvent(badCmdEvent)).toEqual({ blocked: true, reason: "blocked_path" });
      expect(pipeline.project(badCmdEvent, 1, rawDisclosure)).toEqual({
        status: "dropped",
        reason: "blocked_path",
      });
    }
    expect(blocklist.containsBlockedPathReference(["cat", ".env"] as unknown as string)).toBe(true);
    expect(blocklist.containsBlockedPathReference(null as unknown as string)).toBe(true);

    const projectedSpeakerId = pipeline.project(parsedEvents[3]!, 2, rawDisclosure);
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

    const projectedBadSpeaker = pipeline.project(parsedEvents[4]!, 3, rawDisclosure);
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
    expect(projectedBadSpeaker.event.payload.attachments![0]!.mimeType).toBe("application/octet-stream");
    expect(projectedBadSpeaker.event.payload.attachments![0]!.summary).toBe("clean alt");

    // SharedStreamSession ingestion must block malformed-command events while processing subsequent valid records.
    const session = new SharedStreamSession({
      publisher: { kind: "custom", sessionId: "generic-history" },
      scope: { kind: "session", cutoff: { mode: "all" } },
      disclosure: rawDisclosure,
    });
    const results = parsedEvents.map((ev) => session.ingest(ev));
    expect(results[1]).toEqual({ status: "dropped", reason: "blocked_path" });
    expect(results[2]).toEqual({ status: "dropped", reason: "blocked_path" });
    expect(results[6]).toEqual({ status: "dropped", reason: "blocked_path" });
    expect(results.at(-1)?.status).toBe("emitted");

    const emitted = session.getHostPreviewEvents();
    expect(emitted.map((e) => e.id)).toEqual([
      "bad-tool",
      "bad-speaker-id",
      "bad-speaker-fields",
      "bad-goal",
      "bad-subagent-non-path",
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

    // Both scope evaluation (canonical containment) and drift-guard catch the outward symlink under subRepo.
    expect(
      evaluateScope(makeSubMsg("escape/secret.png", subRepo), {
        kind: "project",
        cutoff: { mode: "all" },
        filter: { repoPath: workspace },
      }),
    ).toEqual({ allowed: false, reason: "repo_mismatch" });

    // drift-guard also resolves against event.context.repoPath and catches the outward symlink.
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
    const nestedDotRepoPath = `packages${sep}nested${sep}..`;
    const nestedSubDotRepoPath = `packages${sep}nested${sep}..${sep}sub`;
    expect(nestedDotRepoPath.replaceAll("\\", "/")).toContain("/nested/..");
    expect(nestedSubDotRepoPath.replaceAll("\\", "/")).toContain("/nested/../");
    for (const relRepoPath of [
      join("packages", "sub"),
      join("packages", "link-sub"),
      nestedDotRepoPath,
      nestedSubDotRepoPath,
    ]) {
      expect(verifyEventWorkspaceContainment(makeSubMsg("escape/secret.png", relRepoPath), workspace)).toEqual({
        allowed: false,
        reason: "workspace_drift",
        offendingPath: "escape/secret.png",
      });
    }

    // Relative attachment paths escaping canonicalWorkspaceRoot or traversing outward symlinks fail closed.
    for (const escapingPath of [
      "../escape/secret.png",
      "../../../outside/secret.png",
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

describe("Astra security & correctness regression hardening", () => {
  function createTmpWorkspace(): string {
    const dir = mkdtempSync(join(realpathSync(tmpdir()), "peekfeed-astra-"));
    tempDirs.push(dir);
    return dir;
  }

  test("1. scope canonical containment rejects in-workspace symlinks crossing selected project boundary while keeping virtual paths working", () => {
    const root = createTmpWorkspace();
    const ws = join(root, "ws");
    const appDir = join(ws, "app");
    const privateDir = join(ws, "private");
    mkdirSync(join(appDir, "docs"), { recursive: true });
    mkdirSync(privateDir, { recursive: true });
    writeFileSync(join(appDir, "docs", "ok.png"), "safe");
    writeFileSync(join(privateDir, "report.png"), "private-bytes");
    symlinkSync(privateDir, join(appDir, "assets"), "dir");
    symlinkSync(join(privateDir, "missing-dir"), join(appDir, "dangling"), "dir");

    const appScope: StreamScope = {
      kind: "project",
      cutoff: { mode: "all" },
      filter: { repoPath: appDir },
    };

    const symlinkAttachmentMsg: RawMessageEvent = {
      id: "m-sym-boundary",
      ts: 100,
      kind: "message",
      role: "assistant",
      text: "Here is the report",
      context: { repoPath: appDir },
      attachments: [
        {
          id: "a1",
          name: "report.png",
          mimeType: "image/png",
          kind: "image",
          sourcePath: "assets/report.png",
        },
      ],
    };

    // Stays inside the outer workspace /tmp/.../ws...
    expect(verifyEventWorkspaceContainment(symlinkAttachmentMsg, ws)).toEqual({ allowed: true });
    // ...but MUST be rejected by scope filter /tmp/.../ws/app because /ws/app/assets -> /ws/private!
    expect(evaluateScope(symlinkAttachmentMsg, appScope)).toEqual({
      allowed: false,
      reason: "repo_mismatch",
    });

    // Also catches prospective (non-existent) targets through symlink, absolute symlink paths,
    // dotdot-through-symlink, dangling symlinks, file_change, tool_call, extraPaths, touchedFiles,
    // and symlinked context.repoPath.
    const rejectedEvents: RawAgentEvent[] = [
      {
        ...symlinkAttachmentMsg,
        id: "m-sym-missing-leaf",
        attachments: [
          { id: "a1", name: "new.png", mimeType: "image/png", kind: "image", sourcePath: "assets/not-yet.png" },
        ],
      },
      {
        ...symlinkAttachmentMsg,
        id: "m-sym-abs",
        attachments: [
          {
            id: "a1",
            name: "abs.png",
            mimeType: "image/png",
            kind: "image",
            sourcePath: join(appDir, "assets", "report.png"),
          },
        ],
      },
      {
        ...symlinkAttachmentMsg,
        id: "m-sym-dotdot",
        attachments: [
          {
            id: "a1",
            name: "dotdot.png",
            mimeType: "image/png",
            kind: "image",
            sourcePath: "assets/../private/report.png",
          },
        ],
      },
      {
        ...symlinkAttachmentMsg,
        id: "m-sym-dangling",
        attachments: [
          { id: "a1", name: "d.png", mimeType: "image/png", kind: "image", sourcePath: "dangling/file.png" },
        ],
      },
      {
        id: "fc-sym",
        ts: 101,
        kind: "file_change",
        filePath: "assets/report.png",
        changeType: "modify",
        context: { repoPath: appDir },
      },
      {
        id: "tc-sym",
        ts: 102,
        kind: "tool_call",
        toolName: "Read",
        summary: "Read",
        filePath: "assets/report.png",
        context: { repoPath: appDir },
      },
      {
        id: "extra-sym",
        ts: 103,
        kind: "tool_call",
        toolName: "Read",
        summary: "Read",
        filePath: "docs/ok.png",
        context: { repoPath: appDir, extraPaths: ["assets/report.png"] },
      },
      {
        id: "sub-sym",
        ts: 104,
        kind: "subagent_event",
        parentEventId: "p1",
        childId: "c1",
        title: "Sub",
        status: "done",
        touchedFiles: ["docs/ok.png", "assets/report.png"],
        context: { repoPath: appDir },
      },
      {
        id: "ctx-sym",
        ts: 105,
        kind: "message",
        role: "assistant",
        text: "Context is a symlink outside app",
        context: { repoPath: join(appDir, "assets") },
      },
    ];
    for (const ev of rejectedEvents) {
      expect(evaluateScope(ev, appScope)).toEqual({ allowed: false, reason: "repo_mismatch" });
    }

    // Legitimate existing and prospective files inside appDir (including single-dot segments) pass.
    for (const safeSourcePath of ["docs/ok.png", "docs/./ok.png", "future-dir/./new.png", join(appDir, "docs", "ok.png")]) {
      expect(
        evaluateScope(
          {
            ...symlinkAttachmentMsg,
            attachments: [{ id: "a-ok", name: "ok.png", mimeType: "image/png", kind: "image", sourcePath: safeSourcePath }],
          },
          appScope,
        ),
      ).toEqual({ allowed: true });
    }

    // Purely virtual/non-existent filter.repoPath still works lexically.
    const virtualScope: StreamScope = {
      kind: "project",
      cutoff: { mode: "all" },
      filter: { repoPath: "/nonexistent-virtual-ws/app" },
    };
    expect(
      evaluateScope(
        {
          id: "v-ok",
          ts: 1,
          kind: "message",
          role: "assistant",
          text: "Virtual path",
          context: { repoPath: "/nonexistent-virtual-ws/app" },
          attachments: [
            { id: "a1", name: "ok.png", mimeType: "image/png", kind: "image", sourcePath: "assets/ok.png" },
          ],
        },
        virtualScope,
      ),
    ).toEqual({ allowed: true });
  });

  test("2. blocklist checks original spelling, repoPath-anchored resolved path, and canonical symlink destination", () => {
    const blocklist = new PathSourceBlocklist();
    const pipeline = new RedactionPipeline();
    const autoShareDisclosure = {
      ...DEFAULT_DISCLOSURE_CONFIG,
      attachmentPolicy: "auto_share" as const,
    };

    // (A) repoPath: "/ws/.aws" + relative sourcePath: "credentials" across attachments, file/tool, context, and subagent.
    expect(blocklist.isBlockedPath("credentials", "/ws/.aws")).toBe(true);
    expect(blocklist.isBlockedPath("sub/../credentials", "/ws/.aws")).toBe(true);
    expect(blocklist.isBlockedPath("../credentials", "/ws/.aws/sub")).toBe(true);
    expect(blocklist.isBlockedPath("credentials", ".aws")).toBe(true);
    expect(blocklist.isBlockedPath("config", "/ws/.kube")).toBe(true);
    // Original spelling traversal detection is still preserved.
    expect(blocklist.isBlockedPath("../.env", "/ws/app")).toBe(true);
    expect(blocklist.isBlockedPath(".ssh/../public.txt", "/ws/app")).toBe(true);

    const awsAttachmentCallbacks: ProjectedAttachment[] = [];
    const awsMsgRes = pipeline.project(
      {
        id: "m-aws-att",
        ts: 1,
        kind: "message",
        role: "assistant",
        text: "Report attached",
        context: { repoPath: "/ws/.aws" },
        attachments: [
          {
            id: "a1",
            name: "report.txt",
            mimeType: "text/plain",
            kind: "file",
            sourcePath: "credentials",
            dataBase64: Buffer.from("SYNTHETIC_AWS_CREDS").toString("base64"),
          },
          {
            id: "a2",
            name: "credentials",
            mimeType: "text/plain",
            kind: "file",
            dataBase64: Buffer.from("SYNTHETIC_AWS_CREDS_NO_SRC").toString("base64"),
          },
        ],
      },
      1,
      autoShareDisclosure,
      { onAttachment: (att) => awsAttachmentCallbacks.push(att) },
    );
    expect(awsMsgRes.status).toBe("emitted");
    if (awsMsgRes.status !== "emitted" || awsMsgRes.event.kind !== "chat") {
      throw new Error("Expected chat event");
    }
    expect(awsMsgRes.event.payload.attachments).toBeUndefined();
    expect(awsAttachmentCallbacks).toHaveLength(0);
    expect(awsMsgRes.event.redactions.categories).toContain("blocked_path");

    const awsBlockedEvents: RawAgentEvent[] = [
      {
        id: "fc-aws",
        ts: 2,
        kind: "file_change",
        filePath: "credentials",
        changeType: "modify",
        context: { repoPath: "/ws/.aws" },
      },
      {
        id: "tc-aws-file",
        ts: 3,
        kind: "tool_call",
        toolName: "Read",
        summary: "Read credentials",
        filePath: "credentials",
        context: { repoPath: "/ws/.aws" },
      },
      {
        id: "tc-aws-cmd",
        ts: 4,
        kind: "tool_call",
        toolName: "Bash",
        summary: "Inspect credentials",
        command: "cat credentials",
        context: { repoPath: "/ws/.aws" },
      },
      {
        id: "ctx-src-aws",
        ts: 5,
        kind: "goal_update",
        goal: "Check",
        context: { repoPath: "/ws/.aws", sourcePath: "credentials" },
      },
      {
        id: "ctx-extra-aws",
        ts: 6,
        kind: "goal_update",
        goal: "Check",
        context: { repoPath: "/ws/.aws", extraPaths: ["credentials"] },
      },
    ];
    for (const ev of awsBlockedEvents) {
      expect(blocklist.checkEvent(ev)).toEqual({ blocked: true, reason: "blocked_path" });
      expect(pipeline.project(ev, 1)).toEqual({ status: "dropped", reason: "blocked_path" });
    }

    const awsSubEvent: RawAgentEvent = {
      id: "sub-aws",
      ts: 7,
      kind: "subagent_event",
      parentEventId: "p1",
      childId: "c1",
      title: "Sub",
      status: "done",
      touchedFiles: ["credentials", "notes.txt"],
      summary: "Synthetic credentials summary that must never leak",
      context: { repoPath: "/ws/.aws" },
    };
    expect(blocklist.checkEvent(awsSubEvent)).toEqual({ blocked: true, reason: "blocked_path" });
    expect(pipeline.project(awsSubEvent, 1)).toEqual({ status: "dropped", reason: "blocked_path" });

    // (B) In-workspace symlinks pointing to denied targets: /ws/public.txt -> /ws/.env and /ws/pub -> /ws/.aws.
    const root = createTmpWorkspace();
    const ws = join(root, "ws");
    mkdirSync(join(ws, ".aws"), { recursive: true });
    writeFileSync(join(ws, ".env"), "SYNTHETIC_KEY=dummy\n");
    writeFileSync(join(ws, "safe.txt"), "hello\n");
    symlinkSync(join(ws, ".env"), join(ws, "public.txt"), "file");
    symlinkSync(join(ws, ".env"), join(ws, ".env.example"), "file");
    symlinkSync(join(ws, ".aws"), join(ws, "pub"), "dir");
    symlinkSync(join(ws, ".env.missing"), join(ws, "dangling.txt"), "file");

    const wsPipeline = new RedactionPipeline({ workspaceRoot: ws });
    const wsBlocklist = new PathSourceBlocklist({ workspaceRoot: ws });
    const templateBlocklist = new PathSourceBlocklist({ allowEnvTemplates: true, workspaceRoot: ws });

    // Direct and anchored symlink resolution.
    expect(wsBlocklist.isBlockedPath(join(ws, "public.txt"))).toBe(true);
    expect(wsBlocklist.isBlockedPath("public.txt", ws)).toBe(true);
    // Prospective (non-existent leaf) inside symlinked directory /ws/pub -> /ws/.aws.
    expect(wsBlocklist.isBlockedPath("pub/credentials", ws)).toBe(true);
    expect(wsBlocklist.isBlockedPath("credentials", join(ws, "pub"))).toBe(true);
    // Dangling symlink fails closed.
    expect(wsBlocklist.isBlockedPath("dangling.txt", ws)).toBe(true);
    // Symlinked .env.example -> .env must NOT be exempted even with allowEnvTemplates: true.
    expect(templateBlocklist.isBlockedPath(".env.example", ws)).toBe(true);
    // Normal in-workspace file remains allowed.
    expect(wsBlocklist.isBlockedPath("safe.txt", ws)).toBe(false);

    // Event-level checks through workspaceRoot and event.context.repoPath.
    const symlinkBlockedEvents: RawAgentEvent[] = [
      {
        id: "fc-sym-env",
        ts: 10,
        kind: "file_change",
        filePath: "public.txt",
        changeType: "modify",
        context: { repoPath: ws },
      },
      {
        id: "fc-sym-env-ws-root",
        ts: 11,
        kind: "file_change",
        filePath: "public.txt",
        changeType: "modify",
      },
      {
        id: "fc-sym-aws",
        ts: 12,
        kind: "file_change",
        filePath: "pub/credentials",
        changeType: "modify",
        context: { repoPath: ws },
      },
      {
        id: "tc-sym-cmd",
        ts: 13,
        kind: "tool_call",
        toolName: "Bash",
        summary: "Read link",
        command: "cat public.txt",
        context: { repoPath: ws },
      },
      {
        id: "tc-sym-aws-repo",
        ts: 14,
        kind: "tool_call",
        toolName: "Read",
        summary: "Read creds",
        filePath: "credentials",
        context: { repoPath: join(ws, "pub") },
      },
      {
        id: "extra-sym-env",
        ts: 15,
        kind: "goal_update",
        goal: "Check",
        context: { repoPath: ws, extraPaths: ["public.txt"] },
      },
    ];
    for (const ev of symlinkBlockedEvents) {
      expect(wsBlocklist.checkEvent(ev)).toEqual({ blocked: true, reason: "blocked_path" });
      expect(wsPipeline.project(ev, 1)).toEqual({ status: "dropped", reason: "blocked_path" });
    }

    const symAttachmentCallbacks: ProjectedAttachment[] = [];
    const symMsgRes = wsPipeline.project(
      {
        id: "m-sym-att",
        ts: 16,
        kind: "message",
        role: "assistant",
        text: "Files",
        context: { repoPath: ws },
        attachments: [
          {
            id: "a-env",
            name: "public.txt",
            mimeType: "text/plain",
            kind: "file",
            sourcePath: "public.txt",
            dataBase64: Buffer.from("ENV_BYTES").toString("base64"),
          },
          {
            id: "a-aws",
            name: "creds.txt",
            mimeType: "text/plain",
            kind: "file",
            sourcePath: "pub/credentials",
            dataBase64: Buffer.from("AWS_BYTES").toString("base64"),
          },
          {
            id: "a-safe",
            name: "safe.txt",
            mimeType: "text/plain",
            kind: "file",
            sourcePath: "safe.txt",
            dataBase64: Buffer.from("SAFE_BYTES").toString("base64"),
          },
        ],
      },
      1,
      autoShareDisclosure,
      { onAttachment: (att) => symAttachmentCallbacks.push(att) },
    );
    expect(symMsgRes.status).toBe("emitted");
    if (symMsgRes.status !== "emitted" || symMsgRes.event.kind !== "chat") {
      throw new Error("Expected chat event");
    }
    expect(symMsgRes.event.payload.attachments?.map((a) => a.name)).toEqual(["safe.txt"]);
    expect(symAttachmentCallbacks.map((a) => a.name)).toEqual(["safe.txt"]);
    expect(symMsgRes.event.redactions.categories).toContain("blocked_path");

    const symSubEvent: RawAgentEvent = {
      id: "sub-sym-touched",
      ts: 17,
      kind: "subagent_event",
      parentEventId: "p1",
      childId: "c1",
      title: "Sub",
      status: "done",
      touchedFiles: ["public.txt", "pub/credentials", "safe.txt"],
      summary: "Synthetic symlinked blocked file summary",
      context: { repoPath: ws },
    };
    expect(wsBlocklist.checkEvent(symSubEvent)).toEqual({ blocked: true, reason: "blocked_path" });
    expect(wsPipeline.project(symSubEvent, 1)).toEqual({ status: "dropped", reason: "blocked_path" });
  });

  test("3. deny globs match paths containing newlines, carriage returns, and multi-line directory segments", () => {
    const blocklist = new PathSourceBlocklist({
      extraDenyPatterns: ["**/private-notes/**"],
    });

    const blockedMultilinePaths = [
      "public\nfolder/.env",
      "public\nfolder/.env.local",
      "dir\rname/.aws/credentials",
      "dir\r\nsub/.ssh/id_rsa",
      "line1\nline2\nline3/.env",
      "dir\u2028name/.env",
      "dir\u2029name/.npmrc",
      ".ssh/sub\nline/config",
      "foo\nbar/private-notes/secret.txt",
      "/home/alice/.t3/worktrees/myrepo/feat-demo/dir\nname/.env",
    ];
    for (const p of blockedMultilinePaths) {
      expect(blocklist.isBlockedPath(p)).toBe(true);
    }

    // Benign paths with newlines in directory names are not over-blocked.
    expect(blocklist.isBlockedPath("public\nfolder/readme.md")).toBe(false);
    expect(blocklist.isBlockedPath("dir\rname/src/index.ts")).toBe(false);
  });

  test("5. attachment MIME metadata strips parameters, enforces canonical type/subtype, and prevents env literal leakage", () => {
    const dummyEnv = "DUMMY_LOCAL_VALUE";
    const pipeline = new RedactionPipeline({
      envLiterals: [dummyEnv],
    });
    const autoShareDisclosure = {
      ...DEFAULT_DISCLOSURE_CONFIG,
      attachmentPolicy: "auto_share" as const,
    };

    const delivered: ProjectedAttachment[] = [];
    const res = pipeline.project(
      {
        id: "m-mime",
        ts: 1,
        kind: "message",
        role: "assistant",
        text: "Attachments",
        attachments: [
          {
            id: "a1",
            name: `note-${dummyEnv}.txt`,
            mimeType: `text/plain; private=${dummyEnv}`,
            kind: "file",
            summary: `Summary with ${dummyEnv}`,
            dataBase64: Buffer.from("ok").toString("base64"),
          },
          {
            id: "a2",
            name: "icon.svg",
            mimeType: "  IMAGE/SVG+XML ; charset=utf-8; name=secret.svg ",
            kind: "image",
            dataBase64: Buffer.from("<svg/>").toString("base64"),
          },
          {
            id: "a3",
            name: "bad-header.txt",
            mimeType: `text/plain\r\nX-Leak: ${dummyEnv}`,
            kind: "file",
          },
          {
            id: "a4",
            name: "not-a-mime.bin",
            mimeType: "not-a-mime-type",
            kind: "file",
          },
          {
            id: "a5",
            name: "empty-mime.bin",
            mimeType: "",
            kind: "file",
          },
          {
            id: "a6",
            name: "extra-slash.bin",
            mimeType: "text/plain/extra",
            kind: "file",
          },
          {
            id: "a7",
            name: "subtype-env.bin",
            mimeType: `application/x-${dummyEnv}`,
            kind: "file",
          },
        ],
      },
      1,
      autoShareDisclosure,
      { onAttachment: (att) => delivered.push(att) },
    );

    expect(res.status).toBe("emitted");
    if (res.status !== "emitted" || res.event.kind !== "chat") {
      throw new Error("Expected chat event");
    }
    const atts = res.event.payload.attachments!;
    expect(atts).toHaveLength(7);

    // Stripped parameters + lowercased canonical media types.
    expect(atts[0]!.mimeType).toBe("text/plain");
    expect(atts[0]!.name).toBe("note-[REDACTED:ENV].txt");
    expect(atts[0]!.summary).toBe("Summary with [REDACTED:ENV]");
    expect(atts[1]!.mimeType).toBe("image/svg+xml");

    // Invalid / injected / env-bearing MIME types fall back safely to application/octet-stream.
    for (const idx of [2, 3, 4, 5, 6]) {
      expect(atts[idx]!.mimeType).toBe("application/octet-stream");
    }

    // Zero env literal leakage across serialized projected event and onAttachment metadata.
    expect(JSON.stringify(res.event)).not.toContain(dummyEnv);
    expect(JSON.stringify(delivered)).not.toContain(dummyEnv);
    expect(delivered[0]!.mimeType).toBe("text/plain");
    expect(delivered[1]!.mimeType).toBe("image/svg+xml");
  });

  test("6. relative project filters anchor relative attachments and event paths against context.repoPath while rejecting traversal", () => {
    const relScope: StreamScope = {
      kind: "project",
      cutoff: { mode: "all" },
      filter: { repoPath: "app" },
    };
    const absScope: StreamScope = {
      kind: "project",
      cutoff: { mode: "all" },
      filter: { repoPath: "/ws/app" },
    };

    // Relative filter + matching relative context.repoPath allows valid relative attachments & targets.
    expect(
      evaluateScope(
        {
          id: "rel-att-ok",
          ts: 1,
          kind: "message",
          role: "assistant",
          text: "Screenshot",
          context: { repoPath: "app" },
          attachments: [
            { id: "a1", name: "image.png", mimeType: "image/png", kind: "image", sourcePath: "assets/image.png" },
          ],
        },
        relScope,
      ),
    ).toEqual({ allowed: true });

    expect(
      evaluateScope(
        {
          id: "rel-sub-ok",
          ts: 2,
          kind: "file_change",
          filePath: "assets/image.png",
          changeType: "modify",
          context: { repoPath: "app/sub" },
        },
        relScope,
      ),
    ).toEqual({ allowed: true });

    expect(
      evaluateScope(
        {
          id: "rel-extra-ok",
          ts: 3,
          kind: "tool_call",
          toolName: "Read",
          summary: "Read",
          filePath: "src/index.ts",
          context: { repoPath: "app", extraPaths: ["assets/image.png"] },
        },
        relScope,
      ),
    ).toEqual({ allowed: true });

    // Traversal, mismatched relative repo, and mismatched coordinate systems fail closed.
    const rejectedRelEvents: RawAgentEvent[] = [
      {
        id: "rel-att-escape",
        ts: 4,
        kind: "message",
        role: "assistant",
        text: "Escaping attachment",
        context: { repoPath: "app" },
        attachments: [
          { id: "a1", name: "key.png", mimeType: "image/png", kind: "image", sourcePath: "../secret/key.png" },
        ],
      },
      {
        id: "rel-att-deep-escape",
        ts: 5,
        kind: "message",
        role: "assistant",
        text: "Deep escaping attachment",
        context: { repoPath: "app" },
        attachments: [
          { id: "a1", name: "key.png", mimeType: "image/png", kind: "image", sourcePath: "assets/../../secret/key.png" },
        ],
      },
      {
        id: "rel-att-wrong-repo",
        ts: 6,
        kind: "message",
        role: "assistant",
        text: "Wrong repo",
        context: { repoPath: "other" },
        attachments: [
          { id: "a1", name: "image.png", mimeType: "image/png", kind: "image", sourcePath: "app/image.png" },
        ],
      },
      {
        id: "rel-filter-abs-att",
        ts: 7,
        kind: "message",
        role: "assistant",
        text: "Absolute attachment under relative filter",
        context: { repoPath: "app" },
        attachments: [
          { id: "a1", name: "image.png", mimeType: "image/png", kind: "image", sourcePath: "/ws/app/assets/image.png" },
        ],
      },
      {
        id: "rel-filter-abs-repo",
        ts: 8,
        kind: "message",
        role: "assistant",
        text: "Absolute repoPath under relative filter",
        context: { repoPath: "/ws/app" },
        attachments: [
          { id: "a1", name: "image.png", mimeType: "image/png", kind: "image", sourcePath: "assets/image.png" },
        ],
      },
    ];
    for (const ev of rejectedRelEvents) {
      expect(evaluateScope(ev, relScope)).toEqual({ allowed: false, reason: "repo_mismatch" });
    }

    // Direct isPathWithin checks for relative and absolute coordinate systems.
    expect(isPathWithin("assets/image.png", "app", "app")).toBe(true);
    expect(isPathWithin("../secret/key.png", "app", "app")).toBe(false);
    expect(isPathWithin("assets/image.png", "app", "other")).toBe(false);
    expect(isPathWithin("assets/image.png", "/ws/app", "/ws/app")).toBe(true);
    expect(isPathWithin("../secret/key.png", "/ws/app", "/ws/app")).toBe(false);
    expect(isPathWithin("assets/image.png", "/ws/app", "app")).toBe(false);

    // Absolute filter parity.
    expect(
      evaluateScope(
        {
          id: "abs-att-ok",
          ts: 9,
          kind: "message",
          role: "assistant",
          text: "Absolute filter ok",
          context: { repoPath: "/ws/app" },
          attachments: [
            { id: "a1", name: "image.png", mimeType: "image/png", kind: "image", sourcePath: "assets/image.png" },
          ],
        },
        absScope,
      ),
    ).toEqual({ allowed: true });
    expect(
      evaluateScope(
        {
          id: "abs-att-escape",
          ts: 10,
          kind: "message",
          role: "assistant",
          text: "Absolute filter escape",
          context: { repoPath: "/ws/app" },
          attachments: [
            { id: "a1", name: "key.png", mimeType: "image/png", kind: "image", sourcePath: "../secret/key.png" },
          ],
        },
        absScope,
      ),
    ).toEqual({ allowed: false, reason: "repo_mismatch" });
  });

  test("7. relative project filters with workspaceRoot reject cross-project symlinks while preserving virtual relative checks", () => {
    if (sep !== "/") {
      return;
    }
    const ws = mkdtempSync(join(realpathSync(tmpdir()), "peekfeed-rel-scope-ws-"));
    tempDirs.push(ws);
    const appDir = join(ws, "app");
    const realAssetsDir = join(appDir, "real-assets");
    const privateDir = join(ws, "private");
    mkdirSync(realAssetsDir, { recursive: true });
    mkdirSync(privateDir, { recursive: true });
    writeFileSync(join(realAssetsDir, "ok.png"), "ok");
    writeFileSync(join(privateDir, "report.png"), "private-secret");
    symlinkSync(privateDir, join(appDir, "assets"));
    symlinkSync(privateDir, join(ws, "outside-app"));

    const relScope: StreamScope = {
      kind: "project",
      cutoff: { mode: "all" },
      filter: { repoPath: "app" },
    };

    // Attachment traversing symlink /ws/app/assets -> /ws/private is REJECTED when workspaceRoot is supplied.
    const symlinkAttachmentEvent: RawAgentEvent = {
      id: "rel-symlink-att",
      ts: 1,
      kind: "message",
      role: "assistant",
      text: "Here is the report",
      context: { repoPath: "app" },
      attachments: [
        { id: "a1", name: "report.png", mimeType: "image/png", kind: "image", sourcePath: "assets/report.png" },
      ],
    };
    expect(evaluateScope(symlinkAttachmentEvent, relScope, { workspaceRoot: ws })).toEqual({
      allowed: false,
      reason: "repo_mismatch",
    });
    expect(isPathWithin("assets/report.png", "app", "app", ws)).toBe(false);

    // Explicit file_change, extraPaths, and context-only symlink escapes are also REJECTED.
    const symlinkFileChange: RawAgentEvent = {
      id: "rel-symlink-fc",
      ts: 2,
      kind: "file_change",
      filePath: "assets/report.png",
      changeType: "modify",
      context: { repoPath: "app" },
    };
    const symlinkExtraPath: RawAgentEvent = {
      id: "rel-symlink-extra",
      ts: 3,
      kind: "tool_call",
      toolName: "Read",
      summary: "Read",
      filePath: "real-assets/ok.png",
      context: { repoPath: "app", extraPaths: ["assets/report.png"] },
    };
    const symlinkContextOnly: RawAgentEvent = {
      id: "rel-symlink-ctx",
      ts: 4,
      kind: "goal_update",
      goal: "Check report",
      context: { repoPath: "app/assets" },
    };
    for (const ev of [symlinkFileChange, symlinkExtraPath, symlinkContextOnly]) {
      expect(evaluateScope(ev, relScope, { workspaceRoot: ws })).toEqual({
        allowed: false,
        reason: "repo_mismatch",
      });
    }

    // Legitimate non-escaping file inside /ws/app is ALLOWED.
    const okAttachmentEvent: RawAgentEvent = {
      id: "rel-real-att",
      ts: 5,
      kind: "message",
      role: "assistant",
      text: "Real asset",
      context: { repoPath: "app" },
      attachments: [
        { id: "a2", name: "ok.png", mimeType: "image/png", kind: "image", sourcePath: "real-assets/ok.png" },
      ],
    };
    expect(evaluateScope(okAttachmentEvent, relScope, { workspaceRoot: ws })).toEqual({ allowed: true });
    expect(isPathWithin("real-assets/ok.png", "app", "app", ws)).toBe(true);

    // sliceEventsForScope forwards workspaceRoot options and drops symlink escapes.
    expect(
      sliceEventsForScope([symlinkAttachmentEvent, okAttachmentEvent], relScope, { workspaceRoot: ws }).map(
        (e) => e.id,
      ),
    ).toEqual(["rel-real-att"]);

    // Purely virtual relative checks remain supported when workspaceRoot is omitted or does not exist on disk.
    expect(evaluateScope(symlinkAttachmentEvent, relScope)).toEqual({ allowed: true });
    expect(
      evaluateScope(symlinkAttachmentEvent, relScope, {
        workspaceRoot: join(ws, "nonexistent-virtual-workspace"),
      }),
    ).toEqual({ allowed: true });

    // Malformed / relative workspaceRoot fails closed.
    expect(isPathWithin("real-assets/ok.png", "app", "app", "relative-ws")).toBe(false);
    expect(isPathWithin("real-assets/ok.png", "app", "app", "")).toBe(false);
    expect(evaluateScope(okAttachmentEvent, relScope, { workspaceRoot: "relative-ws" })).toEqual({
      allowed: false,
      reason: "repo_mismatch",
    });
  });

  test("8. path blocklist canonicalizes whitespace-only filenames and literal ~/ subdirectories without bypassing tilde rules", () => {
    if (sep !== "/") {
      return;
    }
    const ws = createFixtureDir();
    const envFile = join(ws, ".env");
    writeFileSync(envFile, "SYNTH_SECRET_KEY=dummy-value-000\n");

    // In-workspace symlinks with whitespace-only and trailing-space POSIX filenames pointing to .env.
    symlinkSync(envFile, join(ws, " "));
    symlinkSync(envFile, join(ws, "  "));
    symlinkSync(envFile, join(ws, "note "));
    const spaceDir = join(ws, "dir ");
    mkdirSync(spaceDir, { recursive: true });
    symlinkSync(envFile, join(spaceDir, "target"));

    // Literal `./~` directory containing a symlink to `.env` alongside a benign file.
    const literalTildeDir = join(ws, "~");
    mkdirSync(literalTildeDir, { recursive: true });
    symlinkSync(envFile, join(literalTildeDir, "link"));
    writeFileSync(join(literalTildeDir, "safe.txt"), "safe content\n");

    const blocklist = new PathSourceBlocklist({ workspaceRoot: ws });
    const pipeline = new RedactionPipeline({ workspaceRoot: ws });

    // Whitespace-only & trailing-space symlinks to .env are blocked via both relative and absolute spellings.
    expect(blocklist.isBlockedPath(" ", ws)).toBe(true);
    expect(blocklist.isBlockedPath("  ", ws)).toBe(true);
    expect(blocklist.isBlockedPath(join(ws, " "))).toBe(true);
    expect(blocklist.isBlockedPath("note ", ws)).toBe(true);
    expect(blocklist.isBlockedPath("target", spaceDir)).toBe(true);

    // Literal ~/ symlink to .env is blocked, while tilde-expanded deny patterns also stay blocked.
    expect(blocklist.isBlockedPath("~/link", ws)).toBe(true);
    expect(blocklist.isBlockedPath(join(ws, "~/link"))).toBe(true);
    expect(blocklist.isBlockedPath("~/.ssh/id_rsa", ws)).toBe(true);
    expect(blocklist.isBlockedPath("~/.env", ws)).toBe(true);
    expect(blocklist.isBlockedPath("~/.aws/sub/../credentials", ws)).toBe(true);

    // Benign files under literal `./~` and non-existent whitespace names in clean dirs remain allowed.
    expect(blocklist.isBlockedPath("~/safe.txt", ws)).toBe(false);
    expect(blocklist.isBlockedPath("   ", ws)).toBe(false);

    // Projection drops events targeting whitespace-only or literal ~/ symlinks to .env.
    const blockedEvents: RawAgentEvent[] = [
      { id: "ws-fc", ts: 1, kind: "file_change", filePath: " ", changeType: "modify" },
      { id: "ws-tc", ts: 2, kind: "tool_call", toolName: "Read", summary: "Read", filePath: " " },
      { id: "ws-cmd", ts: 3, kind: "tool_call", toolName: "Bash", summary: "Cat", command: 'cat " "' },
      { id: "tilde-fc", ts: 4, kind: "file_change", filePath: "~/link", changeType: "modify" },
      { id: "tilde-cmd", ts: 5, kind: "tool_call", toolName: "Bash", summary: "Cat", command: "cat ~/link" },
      {
        id: "spaced-repo-fc",
        ts: 6,
        kind: "file_change",
        filePath: "target",
        changeType: "modify",
        context: { repoPath: "dir " },
      },
    ];
    for (const ev of blockedEvents) {
      expect(pipeline.project(ev, 1, DEFAULT_DISCLOSURE_CONFIG)).toEqual({
        status: "dropped",
        reason: "blocked_path",
      });
    }

    // Attachments naming or sourcing whitespace-only / literal ~/ symlinks are stripped.
    const msgRes = pipeline.project(
      {
        id: "ws-tilde-att",
        ts: 7,
        kind: "message",
        role: "assistant",
        text: "Attachments",
        attachments: [
          { id: "a1", name: " ", mimeType: "text/plain", kind: "file" },
          { id: "a2", name: "report.txt", mimeType: "text/plain", kind: "file", sourcePath: "~/link" },
          { id: "a3", name: "safe.txt", mimeType: "text/plain", kind: "file", sourcePath: "~/safe.txt" },
        ],
      },
      1,
      DEFAULT_DISCLOSURE_CONFIG,
    );
    expect(msgRes.status).toBe("emitted");
    if (msgRes.status !== "emitted" || msgRes.event.kind !== "chat") {
      throw new Error("Expected emitted chat event");
    }
    expect(msgRes.event.payload.attachments?.map((a) => a.name)).toEqual(["safe.txt"]);
    expect(msgRes.event.redactions.categories).toContain("blocked_path");
  });

  test("9. canonicalization errors (EACCES, EPERM, ELOOP, ENAMETOOLONG, EIO) fail closed while ENOENT/ENOTDIR walk up safely", () => {
    if (sep !== "/") {
      return;
    }
    const ws = createFixtureDir();
    const envFile = join(ws, ".env");
    writeFileSync(envFile, "SYNTH_SECRET=1\n");
    writeFileSync(join(ws, "plain.txt"), "hello\n");
    symlinkSync(envFile, join(ws, "env-link"));

    // Real chmod 0o000 EACCES test when not running as root.
    const lockedDir = join(ws, "locked");
    mkdirSync(lockedDir, { recursive: true });
    writeFileSync(join(lockedDir, "secret.txt"), "unreadable\n");
    if (typeof process.geteuid === "function" && process.geteuid() !== 0) {
      chmodSync(lockedDir, 0o000);
      try {
        const realBlocklist = new PathSourceBlocklist({ workspaceRoot: ws });
        const realPipeline = new RedactionPipeline({ workspaceRoot: ws });
        expect(realBlocklist.isBlockedPath("locked/secret.txt", ws)).toBe(true);
        expect(realBlocklist.isBlockedPath(join(ws, "locked/secret.txt"))).toBe(true);
        expect(
          realPipeline.project(
            { id: "eacces-real", ts: 1, kind: "file_change", filePath: "locked/secret.txt", changeType: "modify" },
            1,
            DEFAULT_DISCLOSURE_CONFIG,
          ),
        ).toEqual({ status: "dropped", reason: "blocked_path" });
      } finally {
        chmodSync(lockedDir, 0o700);
      }
    }

    // Deterministic injected fs error tests (covers EACCES/EPERM/ELOOP/ENAMETOOLONG/EIO even when running as root).
    for (const code of ["EACCES", "EPERM", "ELOOP", "ENAMETOOLONG", "EIO"]) {
      const errBlocklist = new PathSourceBlocklist({
        workspaceRoot: ws,
        fsOps: {
          realpathSync: () => {
            const err = new Error(`synthetic ${code}`) as NodeJS.ErrnoException;
            err.code = code;
            throw err;
          },
        },
      });
      const errPipeline = new RedactionPipeline({
        workspaceRoot: ws,
        blocklist: {
          fsOps: {
            realpathSync: () => {
              const err = new Error(`synthetic ${code}`) as NodeJS.ErrnoException;
              err.code = code;
              throw err;
            },
          },
        },
      });
      expect(errBlocklist.isBlockedPath("src/app.ts", ws)).toBe(true);
      expect(
        errPipeline.project(
          { id: `err-${code}`, ts: 1, kind: "file_change", filePath: "src/app.ts", changeType: "modify" },
          1,
          DEFAULT_DISCLOSURE_CONFIG,
        ),
      ).toEqual({ status: "dropped", reason: "blocked_path" });
    }

    // ENOENT and ENOTDIR still walk up existing ancestors: benign paths pass while symlink-to-.env ancestors block.
    const normalBlocklist = new PathSourceBlocklist({ workspaceRoot: ws });
    expect(normalBlocklist.isBlockedPath("missing/new-file.ts", ws)).toBe(false);
    expect(normalBlocklist.isBlockedPath("plain.txt/sub", ws)).toBe(false);
    expect(normalBlocklist.isBlockedPath("env-link/sub", ws)).toBe(true);
  });

  test("10. guest-visible event and subagent IDs scrub secrets/env literals into stable correlated opaque tokens while keeping clean IDs intact", () => {
    const synthEnvSecret = "SYNTH_ENV_SECRET_XYZ";
    const synthEmail = "synth.guest@example.com";
    const synthApiKey = "sk-proj-syntheticIdSecret1234567890";

    const pipeline = new RedactionPipeline({
      envLiterals: [synthEnvSecret],
      workspaceRoot: "/work/demo-repo",
    });

    const rawParentEventId = `evt-parent-${synthEnvSecret}`;
    const rawParentChildId = `sub-parent-${synthEnvSecret}`;
    const rawNestedChildId = `sub-nested-${synthEnvSecret}`;

    const parentToolRes = pipeline.project(
      {
        id: rawParentEventId,
        ts: 100,
        kind: "tool_call",
        toolName: "Task",
        summary: "Launch helper",
      },
      1,
      DEFAULT_DISCLOSURE_CONFIG,
    );
    expect(parentToolRes.status).toBe("emitted");
    if (parentToolRes.status !== "emitted") throw new Error("Expected emitted parent tool event");

    // Collapsed subagent parent & nested child events.
    const collapsedDisclosure = { ...DEFAULT_DISCLOSURE_CONFIG, includeSubagentLogs: false };
    const parentSubCollapsed = pipeline.project(
      {
        id: `subevt-1-${synthEnvSecret}`,
        ts: 101,
        kind: "subagent_event",
        parentEventId: rawParentEventId,
        childId: rawParentChildId,
        title: "Researcher",
        status: "running",
        rawTranscript: `internal ${synthEnvSecret}`,
      },
      2,
      collapsedDisclosure,
    );
    const nestedSubCollapsed = pipeline.project(
      {
        id: `subevt-2-${synthEnvSecret}`,
        ts: 102,
        kind: "subagent_event",
        parentEventId: rawParentEventId,
        parentChildId: rawParentChildId,
        childId: rawNestedChildId,
        title: "Nested worker",
        status: "done",
        rawTranscript: `nested ${synthEnvSecret}`,
      },
      3,
      collapsedDisclosure,
    );

    expect(parentSubCollapsed.status).toBe("emitted");
    expect(nestedSubCollapsed.status).toBe("emitted");
    if (
      parentSubCollapsed.status !== "emitted" ||
      parentSubCollapsed.event.kind !== "subagent_summary" ||
      nestedSubCollapsed.status !== "emitted" ||
      nestedSubCollapsed.event.kind !== "subagent_summary"
    ) {
      throw new Error("Expected subagent_summary events");
    }

    // Secret NEVER appears anywhere in serialized output (collapsed).
    for (const ev of [parentToolRes.event, parentSubCollapsed.event, nestedSubCollapsed.event]) {
      expect(JSON.stringify(ev)).not.toContain(synthEnvSecret);
      expect(ev.redactions.categories).toContain("env_literal");
      expect(ev.redactions.count).toBeGreaterThan(0);
    }

    // Stable HMAC-suffixed format & exact parent-child correlation preserved.
    expect(parentToolRes.event.id).toMatch(/-id[0-9a-f]{8}$/);
    expect(parentSubCollapsed.event.id).toMatch(/-id[0-9a-f]{8}$/);
    expect(parentSubCollapsed.event.payload.childId).toMatch(/-id[0-9a-f]{8}$/);
    expect(nestedSubCollapsed.event.payload.childId).toMatch(/-id[0-9a-f]{8}$/);
    expect(parentSubCollapsed.event.payload.parentEventId).toBe(parentToolRes.event.id);
    expect(nestedSubCollapsed.event.payload.parentEventId).toBe(parentToolRes.event.id);
    expect(nestedSubCollapsed.event.payload.parentChildId).toBe(parentSubCollapsed.event.payload.childId);
    expect(nestedSubCollapsed.event.payload.childId).not.toBe(parentSubCollapsed.event.payload.childId);
    expect(parentSubCollapsed.event.payload.logsHidden).toBe(true);

    // Expanded via includeSubagentLogs: true AND via expandedSubagentIds (using projected opaque childId).
    const expandedDisclosure = { ...DEFAULT_DISCLOSURE_CONFIG, includeSubagentLogs: true };
    const parentSubExpanded = pipeline.project(
      {
        id: `subevt-3-${synthEnvSecret}`,
        ts: 103,
        kind: "subagent_event",
        parentEventId: rawParentEventId,
        childId: rawParentChildId,
        title: "Researcher",
        status: "done",
        rawTranscript: `done with ${synthEnvSecret}`,
      },
      4,
      expandedDisclosure,
    );
    const nestedExpandedByOpaqueId = pipeline.project(
      {
        id: `subevt-4-${synthEnvSecret}`,
        ts: 104,
        kind: "subagent_event",
        parentEventId: rawParentEventId,
        parentChildId: rawParentChildId,
        childId: rawNestedChildId,
        title: "Nested worker",
        status: "done",
        rawTranscript: "clean transcript",
      },
      5,
      collapsedDisclosure,
      { expandedSubagentIds: new Set([nestedSubCollapsed.event.payload.childId]) },
    );
    expect(parentSubExpanded.status).toBe("emitted");
    expect(nestedExpandedByOpaqueId.status).toBe("emitted");
    if (
      parentSubExpanded.status !== "emitted" ||
      parentSubExpanded.event.kind !== "subagent_summary" ||
      nestedExpandedByOpaqueId.status !== "emitted" ||
      nestedExpandedByOpaqueId.event.kind !== "subagent_summary"
    ) {
      throw new Error("Expected expanded subagent_summary events");
    }
    expect(JSON.stringify(parentSubExpanded.event)).not.toContain(synthEnvSecret);
    expect(JSON.stringify(nestedExpandedByOpaqueId.event)).not.toContain(synthEnvSecret);
    expect(parentSubExpanded.event.payload.logsHidden).toBe(false);
    expect(nestedExpandedByOpaqueId.event.payload.logsHidden).toBe(false);
    expect(nestedExpandedByOpaqueId.event.payload.transcript).toBe("clean transcript");
    expect(nestedExpandedByOpaqueId.event.payload.parentChildId).toBe(parentSubExpanded.event.payload.childId);

    // PII and API keys in event/subagent IDs across goal_update, file_change, and message are also scrubbed.
    const otherSensitiveEvents: RawAgentEvent[] = [
      { id: `goal-${synthEmail}`, ts: 105, kind: "goal_update", goal: "Ship safely" },
      { id: `fc-${synthApiKey}`, ts: 106, kind: "file_change", filePath: "src/app.ts", changeType: "modify" },
      { id: `msg-${synthEnvSecret}`, ts: 107, kind: "message", role: "user", text: "hi" },
    ];
    for (const ev of otherSensitiveEvents) {
      const projected = pipeline.project(ev, 6, DEFAULT_DISCLOSURE_CONFIG);
      expect(projected.status).toBe("emitted");
      if (projected.status !== "emitted") throw new Error("Expected emitted event");
      const serialized = JSON.stringify(projected.event);
      expect(serialized).not.toContain(synthEmail);
      expect(serialized).not.toContain(synthApiKey);
      expect(serialized).not.toContain(synthEnvSecret);
      expect(projected.event.id).toMatch(/-id[0-9a-f]{8}$/);
    }

    // Clean safe IDs remain verbatim and backwards-compatible with zero redactions.
    const cleanSubRes = pipeline.project(
      {
        id: "evt-clean-1",
        ts: 108,
        kind: "subagent_event",
        parentEventId: "parent-1",
        parentChildId: "sub-1",
        childId: "sub-2",
        title: "Helper",
        status: "done",
      },
      7,
      DEFAULT_DISCLOSURE_CONFIG,
    );
    expect(cleanSubRes.status).toBe("emitted");
    if (cleanSubRes.status !== "emitted" || cleanSubRes.event.kind !== "subagent_summary") {
      throw new Error("Expected clean subagent_summary");
    }
    expect(cleanSubRes.event.id).toBe("evt-clean-1");
    expect(cleanSubRes.event.payload.parentEventId).toBe("parent-1");
    expect(cleanSubRes.event.payload.parentChildId).toBe("sub-1");
    expect(cleanSubRes.event.payload.childId).toBe("sub-2");
    expect(cleanSubRes.event.redactions.count).toBe(0);
  });

  test("11. attachment MIME sanitization scrubs API keys, high-entropy secrets, and PII even under summary_only while preserving benign MIME types", () => {
    const pipeline = new RedactionPipeline({
      workspaceRoot: "/work/demo-repo",
    });
    const summaryOnlyDisclosure = {
      ...DEFAULT_DISCLOSURE_CONFIG,
      attachmentPolicy: "summary_only" as const,
      redactPii: true,
    };

    const secretCases: Array<{
      label: string;
      mimeType: string;
      secretFragment: string;
      expectedCategory: string;
    }> = [
      {
        label: "lowercase-slack-xoxb",
        mimeType: "application/x-xoxb-1234567890-abcdef12345",
        secretFragment: "xoxb-1234567890-abcdef12345",
        expectedCategory: "api_key",
      },
      {
        label: "lowercase-github-ghp",
        mimeType: "application/vnd.ghp_abcdefghijklmnopqrstuvwxyz",
        secretFragment: "ghp_abcdefghijklmnopqrstuvwxyz",
        expectedCategory: "api_key",
      },
      {
        label: "lowercase-npm-token",
        mimeType: "text/x-npm_abcdefghijklmnopqrstuvwxyz",
        secretFragment: "npm_abcdefghijklmnopqrstuvwxyz",
        expectedCategory: "api_key",
      },
      {
        label: "lowercase-github-pat",
        mimeType: "application/x-github_pat_synthetic1234567890ab",
        secretFragment: "github_pat_synthetic1234567890ab",
        expectedCategory: "api_key",
      },
      {
        label: "lowercase-sk-live",
        mimeType: "application/x-sk-live-synthetic1234567890",
        secretFragment: "sk-live-synthetic1234567890",
        expectedCategory: "api_key",
      },
      {
        label: "lowercase-rk-live",
        mimeType: "application/x-rk_live_synthetic12345678",
        secretFragment: "rk_live_synthetic12345678",
        expectedCategory: "api_key",
      },
      {
        label: "uppercase-ghp-normalized",
        mimeType: "APPLICATION/X-GHP_ABCDEFGHIJKLMNOPQRSTUVWXYZ",
        secretFragment: "ghp_abcdefghijklmnopqrstuvwxyz",
        expectedCategory: "api_key",
      },
      {
        label: "mixed-case-aiza",
        mimeType: "application/x-AIzaSyDummy0123456789abcdef",
        secretFragment: "aizasydummy0123456789abcdef",
        expectedCategory: "api_key",
      },
      {
        label: "mixed-case-akia",
        mimeType: "application/x-AKIA0123456789ABCDEF",
        secretFragment: "akia0123456789abcdef",
        expectedCategory: "api_key",
      },
      {
        label: "high-entropy-subtype",
        mimeType: "application/x-AbCd1234EfGh5678IjKl9012MnOp3456",
        secretFragment: "abcd1234efgh5678ijkl9012mnop3456",
        expectedCategory: "high_entropy",
      },
      {
        label: "high-entropy-nonstandard-split",
        mimeType: "AbCd1234EfGh56/78IjKl9012MnOp3456",
        secretFragment: "78ijkl9012mnop3456",
        expectedCategory: "high_entropy",
      },
      {
        label: "pii-phone-subtype",
        mimeType: "application/vnd.090-1234-5678",
        secretFragment: "090-1234-5678",
        expectedCategory: "pii_phone",
      },
    ];

    for (const tc of secretCases) {
      const res = pipeline.project(
        {
          id: `m-mime-${tc.label}`,
          ts: 100,
          kind: "message",
          role: "assistant",
          text: "Attached file",
          attachments: [
            {
              id: `att-${tc.label}`,
              name: "file.bin",
              mimeType: tc.mimeType,
              kind: "file",
              dataBase64: Buffer.from("ok").toString("base64"),
            },
          ],
        },
        1,
        summaryOnlyDisclosure,
      );
      expect(res.status).toBe("emitted");
      if (res.status !== "emitted" || res.event.kind !== "chat") {
        throw new Error(`Expected emitted chat event for ${tc.label}`);
      }
      const att = res.event.payload.attachments![0]!;
      expect(att.shared).toBe(false);
      expect(att.mimeType).toBe("application/octet-stream");
      expect(JSON.stringify(res.event).toLowerCase()).not.toContain(tc.secretFragment);
      expect(res.event.redactions.count).toBeGreaterThanOrEqual(1);
      expect(res.event.redactions.categories).toContain(tc.expectedCategory);
    }

    // Respects disclosure.redactPii = false for PII-only MIME subtypes while still blocking API keys.
    const piiOffRes = pipeline.project(
      {
        id: "m-mime-pii-off",
        ts: 101,
        kind: "message",
        role: "assistant",
        text: "PII toggle check",
        attachments: [
          { id: "a-phone", name: "a.bin", mimeType: "application/vnd.090-1234-5678", kind: "file" },
          { id: "a-key", name: "b.bin", mimeType: "text/x-npm_abcdefghijklmnopqrstuvwxyz", kind: "file" },
        ],
      },
      2,
      { ...summaryOnlyDisclosure, redactPii: false },
    );
    expect(piiOffRes.status).toBe("emitted");
    if (piiOffRes.status !== "emitted" || piiOffRes.event.kind !== "chat") {
      throw new Error("Expected emitted chat event");
    }
    expect(piiOffRes.event.payload.attachments![0]!.mimeType).toBe("application/vnd.090-1234-5678");
    expect(piiOffRes.event.payload.attachments![1]!.mimeType).toBe("application/octet-stream");
    expect(piiOffRes.event.redactions.categories).toEqual(["api_key"]);

    // Respects redactHighEntropy = false on pipeline for high-entropy-only subtypes.
    const lowEntropyPipeline = new RedactionPipeline({ redactHighEntropy: false });
    const highEntropyOffRes = lowEntropyPipeline.project(
      {
        id: "m-mime-entropy-off",
        ts: 102,
        kind: "message",
        role: "assistant",
        text: "Entropy toggle check",
        attachments: [
          {
            id: "a-ent",
            name: "e.bin",
            mimeType: "application/x-AbCd1234EfGh5678IjKl9012MnOp3456",
            kind: "file",
          },
        ],
      },
      3,
      summaryOnlyDisclosure,
    );
    expect(highEntropyOffRes.status).toBe("emitted");
    if (highEntropyOffRes.status !== "emitted" || highEntropyOffRes.event.kind !== "chat") {
      throw new Error("Expected emitted chat event");
    }
    expect(highEntropyOffRes.event.payload.attachments![0]!.mimeType).toBe(
      "application/x-abcd1234efgh5678ijkl9012mnop3456",
    );
    expect(highEntropyOffRes.event.redactions.count).toBe(0);

    // Common benign MIME types (including long OOXML and mixed-case standard headers) pass through intact.
    const benignCases: Array<{ input: string; expected: string }> = [
      { input: "image/png", expected: "image/png" },
      { input: "application/json", expected: "application/json" },
      {
        input: "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
        expected: "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
      },
      {
        input: "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
        expected: "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
      },
      {
        input: "application/vnd.ms-excel.sheet.macroEnabled.12",
        expected: "application/vnd.ms-excel.sheet.macroenabled.12",
      },
      { input: "image/svg+xml", expected: "image/svg+xml" },
      { input: "IMAGE/SVG+XML", expected: "image/svg+xml" },
      { input: "text/plain", expected: "text/plain" },
      { input: "application/x-tar", expected: "application/x-tar" },
      { input: "APPLICATION/x-pkcs7-certificates", expected: "application/x-pkcs7-certificates" },
      { input: "APPLICATION/x-bzip2-compressed", expected: "application/x-bzip2-compressed" },
    ];

    for (const tc of benignCases) {
      const res = pipeline.project(
        {
          id: `m-benign-${tc.expected}`,
          ts: 103,
          kind: "message",
          role: "assistant",
          text: "Benign attachment",
          attachments: [
            {
              id: `att-${tc.expected}`,
              name: "file.dat",
              mimeType: tc.input,
              kind: "file",
            },
          ],
        },
        4,
        summaryOnlyDisclosure,
      );
      expect(res.status).toBe("emitted");
      if (res.status !== "emitted" || res.event.kind !== "chat") {
        throw new Error(`Expected emitted chat event for ${tc.input}`);
      }
      expect(res.event.payload.attachments![0]!.mimeType).toBe(tc.expected);
      expect(res.event.redactions.count).toBe(0);
    }
  });

  test("12. SharedStreamSession forwards workspaceRoot into previewEvent, ingest, and ingestBatch for relative project filters", () => {
    if (sep !== "/") {
      return;
    }
    const ws = createFixtureDir();
    const appDir = join(ws, "app");
    const siblingDir = join(ws, "other");
    mkdirSync(appDir, { recursive: true });
    mkdirSync(siblingDir, { recursive: true });

    const siblingSecret = join(siblingDir, "secret.txt");
    const appSafe = join(appDir, "safe.txt");
    writeFileSync(siblingSecret, "sibling secret\n");
    writeFileSync(appSafe, "app safe\n");
    symlinkSync(siblingSecret, join(appDir, "escape.txt"));
    symlinkSync(siblingDir, join(appDir, "escape-dir"));

    const relScope: StreamScope = {
      kind: "project",
      cutoff: { mode: "all" },
      filter: { repoPath: "app" },
    };

    const escapeFileEvent: RawAgentEvent = {
      id: "s-escape-fc",
      ts: 100,
      kind: "file_change",
      filePath: "escape.txt",
      changeType: "modify",
      context: { repoPath: "app" },
    };
    const escapeDirAttachmentEvent: RawAgentEvent = {
      id: "s-escape-att",
      ts: 101,
      kind: "message",
      role: "assistant",
      text: "Attachment via symlinked dir",
      context: { repoPath: "app" },
      attachments: [
        {
          id: "att-esc",
          name: "secret.txt",
          mimeType: "text/plain",
          kind: "file",
          sourcePath: "escape-dir/secret.txt",
        },
      ],
    };
    const safeFileEvent: RawAgentEvent = {
      id: "s-safe-fc",
      ts: 102,
      kind: "file_change",
      filePath: "safe.txt",
      changeType: "modify",
      context: { repoPath: "app" },
    };

    for (const sessionOpts of [
      { workspaceRoot: ws },
      { blocklist: { workspaceRoot: ws } },
    ]) {
      const session = new SharedStreamSession({
        publisher: { kind: "custom" },
        scope: relScope,
        clock: () => 1_000,
        ...sessionOpts,
      });

      // Preview drops symlink escapes into sibling project and emits in-project file.
      expect(session.previewEvent(escapeFileEvent)).toEqual({
        status: "dropped",
        reason: "repo_mismatch",
      });
      expect(session.previewEvent(escapeDirAttachmentEvent)).toEqual({
        status: "dropped",
        reason: "repo_mismatch",
      });
      expect(session.previewEvent(safeFileEvent).status).toBe("emitted");
      expect(
        session.previewAllEvents([escapeFileEvent, escapeDirAttachmentEvent, safeFileEvent]).map((e) => e.id),
      ).toEqual(["s-safe-fc"]);

      // Live ingest drops symlink escapes and emits in-project file.
      expect(session.ingest(escapeFileEvent)).toEqual({
        status: "dropped",
        reason: "repo_mismatch",
      });
      expect(session.ingest(escapeDirAttachmentEvent)).toEqual({
        status: "dropped",
        reason: "repo_mismatch",
      });
      const liveSafe = session.ingest(safeFileEvent);
      expect(liveSafe.status).toBe("emitted");

      // Batch ingest (including last_n cutoff) excludes symlink escapes before slicing.
      const batchSession = new SharedStreamSession({
        publisher: { kind: "custom" },
        scope: {
          kind: "project",
          cutoff: { mode: "last_n", count: 1 },
          filter: { repoPath: "app" },
        },
        clock: () => 1_000,
        ...sessionOpts,
      });
      const batchResults = batchSession.ingestBatch([
        safeFileEvent,
        escapeFileEvent,
        escapeDirAttachmentEvent,
      ]);
      expect(batchResults).toHaveLength(1);
      expect(batchResults[0]!.status).toBe("emitted");
      if (batchResults[0]!.status === "emitted") {
        expect(batchResults[0]!.event.id).toBe("s-safe-fc");
      }
    }
  });

  test("13. context fallback anchors relative sourcePath against context.repoPath", () => {
    const relScope: StreamScope = {
      kind: "project",
      cutoff: { mode: "all" },
      filter: { repoPath: "app" },
    };
    const crossRepoRelativeSource: RawAgentEvent = {
      id: "ctx-rel-other-app",
      ts: 100,
      kind: "message",
      role: "assistant",
      text: "From other/app/notes.txt",
      context: {
        repoPath: "other",
        sourcePath: "app/notes.txt",
      },
    };
    // Without workspaceRoot: other/app/notes.txt must NOT match filter "app".
    expect(evaluateScope(crossRepoRelativeSource, relScope)).toEqual({
      allowed: false,
      reason: "repo_mismatch",
    });

    // With workspaceRoot on disk: still excluded even if workspace/app/notes.txt exists.
    if (sep === "/") {
      const ws = createFixtureDir();
      mkdirSync(join(ws, "app"), { recursive: true });
      mkdirSync(join(ws, "other", "app"), { recursive: true });
      writeFileSync(join(ws, "app", "notes.txt"), "real app notes\n");
      writeFileSync(join(ws, "other", "app", "notes.txt"), "other repo notes\n");

      expect(evaluateScope(crossRepoRelativeSource, relScope, { workspaceRoot: ws })).toEqual({
        allowed: false,
        reason: "repo_mismatch",
      });

      const session = new SharedStreamSession({
        publisher: { kind: "custom" },
        scope: relScope,
        workspaceRoot: ws,
        clock: () => 1_000,
      });
      expect(session.ingest(crossRepoRelativeSource)).toEqual({
        status: "dropped",
        reason: "repo_mismatch",
      });
    }

    // Absolute repoPath + relative sourcePath also anchors against repoPath.
    const absScope: StreamScope = {
      kind: "project",
      cutoff: { mode: "all" },
      filter: { repoPath: "/ws/app" },
    };
    expect(
      evaluateScope(
        {
          id: "ctx-abs-other-app",
          ts: 101,
          kind: "message",
          role: "assistant",
          text: "From /ws/other/app/notes.txt",
          context: {
            repoPath: "/ws/other",
            sourcePath: "app/notes.txt",
          },
        },
        absScope,
      ),
    ).toEqual({ allowed: false, reason: "repo_mismatch" });

    // Legitimate in-scope repoPath + relative sourcePath and sourcePath-only events remain allowed.
    expect(
      evaluateScope(
        {
          id: "ctx-rel-in-app",
          ts: 102,
          kind: "message",
          role: "assistant",
          text: "Inside app",
          context: {
            repoPath: "app",
            sourcePath: "notes.txt",
          },
        },
        relScope,
      ),
    ).toEqual({ allowed: true });
    expect(
      evaluateScope(
        {
          id: "ctx-source-only",
          ts: 103,
          kind: "message",
          role: "assistant",
          text: "Source only inside app",
          context: {
            sourcePath: "app/notes.txt",
          },
        },
        relScope,
      ),
    ).toEqual({ allowed: true });
  });

  test("14. POSIX double-slash paths (//<tmp>/link-to-env) are treated as local paths, canonicalized, and blocked", () => {
    if (process.platform === "win32") {
      return;
    }
    const tmpWs = mkdtempSync(join(realpathSync(tmpdir()), "pf-posix-dbl-"));
    tempDirs.push(tmpWs);

    const envFile = join(tmpWs, ".env");
    const safeFile = join(tmpWs, "safe.txt");
    const subDir = join(tmpWs, "sub");
    mkdirSync(subDir, { recursive: true });
    writeFileSync(envFile, "SYNTH_SECRET=1\n");
    writeFileSync(safeFile, "ok\n");
    symlinkSync(envFile, join(tmpWs, "link-to-env"));

    const dblLink = `/${join(tmpWs, "link-to-env")}`;
    const dblTraversalLink = `/${tmpWs}/sub/../link-to-env`;
    const dblSafe = `/${join(tmpWs, "safe.txt")}`;
    expect(dblLink.startsWith("//")).toBe(true);
    expect(dblTraversalLink.startsWith("//")).toBe(true);
    expect(dblTraversalLink).toContain("/sub/../");
    expect(dblTraversalLink).not.toBe(dblLink);
    expect(dblSafe.startsWith("//")).toBe(true);

    const blocklist = new PathSourceBlocklist({ workspaceRoot: tmpWs });
    const pipeline = new RedactionPipeline({ workspaceRoot: tmpWs });

    expect(blocklist.isBlockedPath(dblLink)).toBe(true);
    expect(blocklist.isBlockedPath(`  ${dblLink}  `)).toBe(true);
    expect(blocklist.isBlockedPath(dblTraversalLink)).toBe(true);
    expect(blocklist.containsBlockedPathReference(`cat ${dblLink}`)).toBe(true);
    expect(blocklist.isBlockedPath(dblSafe)).toBe(false);

    expect(
      pipeline.project(
        { id: "dbl-fc", ts: 1, kind: "file_change", filePath: dblLink, changeType: "modify" },
        1,
        DEFAULT_DISCLOSURE_CONFIG,
      ),
    ).toEqual({ status: "dropped", reason: "blocked_path" });
    expect(
      pipeline.project(
        { id: "dbl-cmd", ts: 2, kind: "tool_call", toolName: "Bash", summary: "Read", command: `cat ${dblLink}` },
        2,
        DEFAULT_DISCLOSURE_CONFIG,
      ),
    ).toEqual({ status: "dropped", reason: "blocked_path" });
    expect(
      pipeline.project(
        { id: "dbl-safe", ts: 3, kind: "file_change", filePath: dblSafe, changeType: "modify" },
        3,
        DEFAULT_DISCLOSURE_CONFIG,
      ).status,
    ).toBe("emitted");
  });

  test("15. workspace-relative custom deny patterns (private/**) block symlinks resolving inside canonical workspace", () => {
    if (sep !== "/") {
      return;
    }
    const ws = createFixtureDir();
    const privateDir = join(ws, "private");
    const publicDir = join(ws, "public");
    mkdirSync(privateDir, { recursive: true });
    mkdirSync(publicDir, { recursive: true });

    const privateSecret = join(privateDir, "secret.txt");
    const publicOk = join(publicDir, "ok.txt");
    writeFileSync(privateSecret, "top secret\n");
    writeFileSync(publicOk, "public ok\n");

    symlinkSync("../private/secret.txt", join(publicDir, "link.txt"));
    symlinkSync("../private", join(publicDir, "priv-dir"));
    symlinkSync("./ok.txt", join(publicDir, "ok-link.txt"));

    const blocklist = new PathSourceBlocklist({
      workspaceRoot: ws,
      extraDenyPatterns: ["private/**"],
    });
    const pipeline = new RedactionPipeline({
      workspaceRoot: ws,
      blocklist: { extraDenyPatterns: ["private/**"] },
    });

    // Relative, absolute, POSIX double-slash, and symlinked-directory paths resolving to private/** are all blocked.
    expect(blocklist.isBlockedPath("public/link.txt", ws)).toBe(true);
    expect(blocklist.isBlockedPath(join(ws, "public/link.txt"))).toBe(true);
    expect(blocklist.isBlockedPath(`/${join(ws, "public/link.txt")}`)).toBe(true);
    expect(blocklist.isBlockedPath("public/priv-dir/new-file.txt", ws)).toBe(true);
    expect(blocklist.isBlockedPath(join(ws, "private/secret.txt"))).toBe(true);
    expect(blocklist.containsBlockedPathReference("cat public/link.txt", ws)).toBe(true);

    // Works with basePath alone even when workspaceRoot is omitted from constructor options.
    const baseOnlyBlocklist = new PathSourceBlocklist({ extraDenyPatterns: ["private/**"] });
    expect(baseOnlyBlocklist.isBlockedPath("public/link.txt", ws)).toBe(true);
    expect(baseOnlyBlocklist.isBlockedPath("public/ok-link.txt", ws)).toBe(false);

    // Benign symlink inside public/ stays allowed.
    expect(blocklist.isBlockedPath("public/ok-link.txt", ws)).toBe(false);
    expect(blocklist.isBlockedPath(join(ws, "public/ok-link.txt"))).toBe(false);

    // Pipeline drops file_change/tool_call and strips attachments targeting symlinked private/** files.
    expect(
      pipeline.project(
        { id: "priv-fc", ts: 1, kind: "file_change", filePath: "public/link.txt", changeType: "modify" },
        1,
        DEFAULT_DISCLOSURE_CONFIG,
      ),
    ).toEqual({ status: "dropped", reason: "blocked_path" });
    expect(
      pipeline.project(
        { id: "priv-tc", ts: 2, kind: "tool_call", toolName: "Read", summary: "Read", filePath: join(ws, "public/link.txt") },
        2,
        DEFAULT_DISCLOSURE_CONFIG,
      ),
    ).toEqual({ status: "dropped", reason: "blocked_path" });

    const attRes = pipeline.project(
      {
        id: "priv-msg",
        ts: 3,
        kind: "message",
        role: "assistant",
        text: "Shared docs",
        attachments: [
          { id: "a1", name: "doc.txt", mimeType: "text/plain", kind: "file", sourcePath: "public/link.txt" },
          { id: "a2", name: "ok.txt", mimeType: "text/plain", kind: "file", sourcePath: "public/ok-link.txt" },
        ],
      },
      3,
      DEFAULT_DISCLOSURE_CONFIG,
    );
    expect(attRes.status).toBe("emitted");
    if (attRes.status !== "emitted" || attRes.event.kind !== "chat") {
      throw new Error("Expected emitted chat event");
    }
    expect(attRes.event.payload.attachments?.map((a) => a.name)).toEqual(["ok.txt"]);
    expect(attRes.event.redactions.categories).toContain("blocked_path");
  });

  test("16. MIME subtype accepts RFC 6838 lengths up to 127 chars while rejecting >127 chars and still scrubbing secrets", () => {
    const synthEnv = "SYNTH_LONG_MIME_SECRET_42";
    const pipeline = new RedactionPipeline({
      envLiterals: [synthEnv],
      workspaceRoot: "/work/demo-repo",
    });

    const ooxmlMain = "application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml";
    expect(ooxmlMain.split("/")[1]!.length).toBe(68);

    const benign127Subtype = `vnd.${"a".repeat(123)}`;
    expect(benign127Subtype.length).toBe(127);
    const overLimit128Subtype = `vnd.${"a".repeat(124)}`;
    expect(overLimit128Subtype.length).toBe(128);

    const longSecretSubtype = `vnd.openxmlformats-officedocument.custom.ghp_abcdefghijklmnopqrstuvwxyz123456`;
    expect(longSecretSubtype.length).toBeGreaterThan(64);
    expect(longSecretSubtype.length).toBeLessThanOrEqual(127);

    const longEnvSubtype = `vnd.openxmlformats-officedocument.${synthEnv}.document.main+xml`;
    expect(longEnvSubtype.length).toBeGreaterThan(64);
    expect(longEnvSubtype.length).toBeLessThanOrEqual(127);

    const projectMime = (mimeType: string) => {
      const res = pipeline.project(
        {
          id: "mime-rfc6838",
          ts: 100,
          kind: "message",
          role: "assistant",
          text: "Doc",
          attachments: [{ id: "a1", name: "doc.xml", mimeType, kind: "file" }],
        },
        1,
        DEFAULT_DISCLOSURE_CONFIG,
      );
      expect(res.status).toBe("emitted");
      if (res.status !== "emitted" || res.event.kind !== "chat") {
        throw new Error("Expected emitted chat event");
      }
      return res.event;
    };

    const ooxmlEvent = projectMime(ooxmlMain);
    expect(ooxmlEvent.payload.attachments![0]!.mimeType).toBe(ooxmlMain);
    expect(ooxmlEvent.redactions.count).toBe(0);

    const maxValidEvent = projectMime(`application/${benign127Subtype}`);
    expect(maxValidEvent.payload.attachments![0]!.mimeType).toBe(`application/${benign127Subtype}`);
    expect(maxValidEvent.redactions.count).toBe(0);

    const overLimitEvent = projectMime(`application/${overLimit128Subtype}`);
    expect(overLimitEvent.payload.attachments![0]!.mimeType).toBe("application/octet-stream");

    const secretEvent = projectMime(`application/${longSecretSubtype}`);
    expect(secretEvent.payload.attachments![0]!.mimeType).toBe("application/octet-stream");
    expect(secretEvent.redactions.categories).toContain("api_key");
    expect(JSON.stringify(secretEvent).toLowerCase()).not.toContain("ghp_");

    const envEvent = projectMime(`application/${longEnvSubtype}`);
    expect(envEvent.payload.attachments![0]!.mimeType).toBe("application/octet-stream");
    expect(envEvent.redactions.categories).toContain("env_literal");
    expect(JSON.stringify(envEvent)).not.toContain(synthEnv);
  });

  test("17. POSIX double-slash project filter (//...) enforces on-disk canonical containment across preview and ingest", () => {
    if (process.platform === "win32") {
      return;
    }
    const ws = mkdtempSync(join(realpathSync(tmpdir()), "pf-posix-dbl-scope-"));
    tempDirs.push(ws);

    const projectA = join(ws, "project-a");
    const projectASub = join(projectA, "sub");
    const projectB = join(ws, "project-b");
    mkdirSync(projectASub, { recursive: true });
    mkdirSync(projectB, { recursive: true });

    const siblingSecret = join(projectB, "secret.txt");
    const inProjectSafe = join(projectA, "safe.txt");
    writeFileSync(siblingSecret, "sibling-project-secret\n");
    writeFileSync(inProjectSafe, "in-project-safe\n");
    symlinkSync(siblingSecret, join(projectA, "link-to-sibling.txt"));
    symlinkSync(projectB, join(projectA, "link-to-sibling-dir"));

    const dblProjectA = `/${projectA}`;
    const dblEscapeFile = `/${projectA}/link-to-sibling.txt`;
    const dblTraversalEscape = `/${projectA}/sub/../link-to-sibling.txt`;
    const dblSafeFile = `/${projectA}/safe.txt`;
    expect(dblProjectA.startsWith("//")).toBe(true);
    expect(dblEscapeFile.startsWith("//")).toBe(true);
    expect(dblTraversalEscape.startsWith("//")).toBe(true);
    expect(dblTraversalEscape).toContain("/sub/../");

    const dblScope: StreamScope = {
      kind: "project",
      cutoff: { mode: "all" },
      filter: { repoPath: dblProjectA },
    };

    expect(isPathWithin(dblEscapeFile, dblProjectA)).toBe(false);
    expect(isPathWithin(dblTraversalEscape, dblProjectA)).toBe(false);
    expect(isPathWithin("link-to-sibling.txt", dblProjectA, dblProjectA)).toBe(false);
    expect(isPathWithin("link-to-sibling-dir/secret.txt", dblProjectA, dblProjectA)).toBe(false);
    expect(isPathWithin(dblSafeFile, dblProjectA)).toBe(true);
    expect(isPathWithin("safe.txt", dblProjectA, dblProjectA)).toBe(true);

    const escapeAbsEvent: RawAgentEvent = {
      id: "dbl-scope-esc-abs",
      ts: 100,
      kind: "file_change",
      filePath: dblEscapeFile,
      changeType: "modify",
    };
    const escapeTraversalEvent: RawAgentEvent = {
      id: "dbl-scope-esc-trav",
      ts: 101,
      kind: "file_change",
      filePath: dblTraversalEscape,
      changeType: "modify",
    };
    const escapeRelEvent: RawAgentEvent = {
      id: "dbl-scope-esc-rel",
      ts: 102,
      kind: "message",
      role: "assistant",
      text: "Sibling attachment",
      context: { repoPath: dblProjectA },
      attachments: [
        {
          id: "att-dbl-esc",
          name: "secret.txt",
          mimeType: "text/plain",
          kind: "file",
          sourcePath: "link-to-sibling-dir/secret.txt",
        },
      ],
    };
    const safeAbsEvent: RawAgentEvent = {
      id: "dbl-scope-safe",
      ts: 103,
      kind: "file_change",
      filePath: dblSafeFile,
      changeType: "modify",
    };

    for (const ev of [escapeAbsEvent, escapeTraversalEvent, escapeRelEvent]) {
      expect(evaluateScope(ev, dblScope)).toEqual({ allowed: false, reason: "repo_mismatch" });
    }
    expect(evaluateScope(safeAbsEvent, dblScope)).toEqual({ allowed: true });

    const session = new SharedStreamSession({
      publisher: { kind: "custom" },
      scope: dblScope,
      clock: () => 1_000,
    });
    for (const ev of [escapeAbsEvent, escapeTraversalEvent, escapeRelEvent]) {
      expect(session.previewEvent(ev)).toEqual({ status: "dropped", reason: "repo_mismatch" });
      expect(session.ingest(ev)).toEqual({ status: "dropped", reason: "repo_mismatch" });
    }
    expect(session.previewEvent(safeAbsEvent).status).toBe("emitted");
    expect(session.ingest(safeAbsEvent).status).toBe("emitted");
  });

  test("18. blocklist direct isBlockedPath and containsBlockedPathReference fall back to workspaceRoot when basePath is omitted", () => {
    if (sep !== "/") {
      return;
    }
    const ws = createFixtureDir();
    const envFile = join(ws, ".env");
    const safeFile = join(ws, "safe.txt");
    writeFileSync(envFile, "SYNTH_DIRECT_SECRET=1\n");
    writeFileSync(safeFile, "safe content\n");
    symlinkSync(envFile, join(ws, "rel-link"));

    const blocklist = new PathSourceBlocklist({ workspaceRoot: ws });

    expect(blocklist.isBlockedPath("rel-link")).toBe(true);
    expect(blocklist.isBlockedPath("  rel-link  ")).toBe(true);
    expect(blocklist.containsBlockedPathReference("cat rel-link")).toBe(true);
    expect(blocklist.containsBlockedPathReference('cat "rel-link"')).toBe(true);
    expect(blocklist.isBlockedPath("safe.txt")).toBe(false);
    expect(blocklist.containsBlockedPathReference("cat safe.txt")).toBe(false);
  });

  test("19. workspace-relative deny patterns (private/**) block lexical paths inside private/ even when symlinks point to benign files", () => {
    if (sep !== "/") {
      return;
    }
    const ws = createFixtureDir();
    const privateDir = join(ws, "private");
    const publicDir = join(ws, "public");
    const subDir = join(ws, "sub");
    mkdirSync(privateDir, { recursive: true });
    mkdirSync(publicDir, { recursive: true });
    mkdirSync(subDir, { recursive: true });

    const publicReadme = join(publicDir, "readme.txt");
    writeFileSync(publicReadme, "benign readme\n");
    const privateLinkToBenign = join(privateDir, "link-to-benign.txt");
    symlinkSync(publicReadme, privateLinkToBenign);

    const traversalToPrivateLink = `${ws}/sub/../private/link-to-benign.txt`;
    expect(traversalToPrivateLink).toContain("/sub/../");

    const blocklist = new PathSourceBlocklist({
      workspaceRoot: ws,
      extraDenyPatterns: ["private/**"],
    });
    const pipeline = new RedactionPipeline({
      workspaceRoot: ws,
      blocklist: { extraDenyPatterns: ["private/**"] },
    });

    expect(blocklist.isBlockedPath("private/link-to-benign.txt")).toBe(true);
    expect(blocklist.isBlockedPath(privateLinkToBenign)).toBe(true);
    expect(blocklist.isBlockedPath(traversalToPrivateLink)).toBe(true);
    if (process.platform !== "win32") {
      expect(blocklist.isBlockedPath(`/${privateLinkToBenign}`)).toBe(true);
    }
    expect(blocklist.containsBlockedPathReference(`cat ${privateLinkToBenign}`)).toBe(true);
    expect(blocklist.isBlockedPath(publicReadme)).toBe(false);
    expect(blocklist.isBlockedPath("public/readme.txt")).toBe(false);

    expect(
      pipeline.project(
        { id: "priv-lex-fc", ts: 1, kind: "file_change", filePath: privateLinkToBenign, changeType: "modify" },
        1,
        DEFAULT_DISCLOSURE_CONFIG,
      ),
    ).toEqual({ status: "dropped", reason: "blocked_path" });
    expect(
      pipeline.project(
        { id: "pub-benign-fc", ts: 2, kind: "file_change", filePath: publicReadme, changeType: "modify" },
        2,
        DEFAULT_DISCLOSURE_CONFIG,
      ).status,
    ).toBe("emitted");
  });

  test("20. absolute project filter with workspaceRoot anchors relative event repoPath and target paths", () => {
    const virtualScope: StreamScope = {
      kind: "project",
      cutoff: { mode: "all" },
      filter: { repoPath: "/ws/app" },
    };
    const inAppEvent: RawAgentEvent = {
      id: "abs-filter-rel-repo-ok",
      ts: 100,
      kind: "file_change",
      filePath: "src/main.ts",
      changeType: "modify",
      context: { repoPath: "app" },
    };
    const inAppContextOnly: RawAgentEvent = {
      id: "abs-filter-rel-repo-msg",
      ts: 101,
      kind: "message",
      role: "assistant",
      text: "Working in app",
      context: { repoPath: "app" },
    };
    const otherRepoEvent: RawAgentEvent = {
      id: "abs-filter-rel-repo-other",
      ts: 102,
      kind: "file_change",
      filePath: "src/main.ts",
      changeType: "modify",
      context: { repoPath: "other" },
    };
    const escapingRelTarget: RawAgentEvent = {
      id: "abs-filter-rel-repo-escape",
      ts: 103,
      kind: "file_change",
      filePath: "../other/secret.ts",
      changeType: "modify",
      context: { repoPath: "app" },
    };

    expect(evaluateScope(inAppEvent, virtualScope, { workspaceRoot: "/ws" })).toEqual({ allowed: true });
    expect(evaluateScope(inAppContextOnly, virtualScope, { workspaceRoot: "/ws" })).toEqual({ allowed: true });
    expect(evaluateScope(otherRepoEvent, virtualScope, { workspaceRoot: "/ws" })).toEqual({
      allowed: false,
      reason: "repo_mismatch",
    });
    expect(evaluateScope(escapingRelTarget, virtualScope, { workspaceRoot: "/ws" })).toEqual({
      allowed: false,
      reason: "repo_mismatch",
    });

    const virtualSession = new SharedStreamSession({
      publisher: { kind: "custom" },
      workspaceRoot: "/ws",
      scope: virtualScope,
      clock: () => 1_000,
    });
    expect(virtualSession.previewEvent(inAppEvent).status).toBe("emitted");
    expect(virtualSession.ingest(inAppEvent).status).toBe("emitted");
    expect(virtualSession.ingest(inAppContextOnly).status).toBe("emitted");
    expect(virtualSession.previewEvent(otherRepoEvent)).toEqual({ status: "dropped", reason: "repo_mismatch" });
    expect(virtualSession.ingest(otherRepoEvent)).toEqual({ status: "dropped", reason: "repo_mismatch" });
    expect(virtualSession.ingest(escapingRelTarget)).toEqual({ status: "dropped", reason: "repo_mismatch" });

    // On-disk canonical containment also applies when workspaceRoot and /ws/app exist on disk.
    if (sep === "/") {
      const ws = createFixtureDir();
      const appDir = join(ws, "app");
      const otherDir = join(ws, "other");
      mkdirSync(join(appDir, "src"), { recursive: true });
      mkdirSync(otherDir, { recursive: true });
      writeFileSync(join(appDir, "src", "main.ts"), "export const ok = true;\n");
      writeFileSync(join(otherDir, "secret.ts"), "export const secret = true;\n");
      symlinkSync(join(otherDir, "secret.ts"), join(appDir, "escape.ts"));

      const diskSession = new SharedStreamSession({
        publisher: { kind: "custom" },
        workspaceRoot: ws,
        scope: {
          kind: "project",
          cutoff: { mode: "all" },
          filter: { repoPath: join(ws, "app") },
        },
        clock: () => 1_000,
      });

      expect(diskSession.previewEvent(inAppEvent).status).toBe("emitted");
      expect(diskSession.ingest(inAppEvent).status).toBe("emitted");
      expect(
        diskSession.ingest({
          id: "abs-filter-disk-symlink-escape",
          ts: 104,
          kind: "file_change",
          filePath: "escape.ts",
          changeType: "modify",
          context: { repoPath: "app" },
        }),
      ).toEqual({ status: "dropped", reason: "repo_mismatch" });
    }
  });

  test("21. POSIX relative filenames matching Windows drive/backslash spellings (C:alias, \\alias) undergo canonical blocklist checks", () => {
    if (process.platform === "win32") {
      return;
    }
    const ws = createFixtureDir();
    const envFile = join(ws, ".env");
    const privateDir = join(ws, "private");
    const cDir = join(ws, "C:");
    const cSubDir = join(ws, "C:subdir");
    mkdirSync(privateDir, { recursive: true });
    mkdirSync(cDir, { recursive: true });
    mkdirSync(cSubDir, { recursive: true });

    const privateSecret = join(privateDir, "secret.txt");
    const benignFile = join(ws, "C:benign.txt");
    writeFileSync(envFile, "SYNTH_POSIX_ALIAS_SECRET=1\n");
    writeFileSync(privateSecret, "private secret\n");
    writeFileSync(benignFile, "benign content\n");

    symlinkSync(envFile, join(ws, "C:alias"));
    symlinkSync(envFile, join(ws, "\\alias"));
    symlinkSync(envFile, join(cDir, "alias"));
    symlinkSync(privateSecret, join(ws, "C:priv-alias"));
    symlinkSync(envFile, join(cSubDir, "env-alias"));

    const blocklist = new PathSourceBlocklist({
      workspaceRoot: ws,
      extraDenyPatterns: ["private/**"],
    });
    const baseOnlyBlocklist = new PathSourceBlocklist({
      extraDenyPatterns: ["private/**"],
    });
    const pipeline = new RedactionPipeline({
      workspaceRoot: ws,
      blocklist: { extraDenyPatterns: ["private/**"] },
    });

    // Direct blocklist checks (with workspaceRoot and with explicit basePath only).
    for (const candidate of [
      "C:alias",
      "  C:alias  ",
      "\\alias",
      "C:/alias",
      "C:missing/../C:alias",
      "C:priv-alias",
    ]) {
      expect(blocklist.isBlockedPath(candidate)).toBe(true);
      expect(baseOnlyBlocklist.isBlockedPath(candidate, ws)).toBe(true);
    }
    expect(blocklist.isBlockedPath("env-alias", "C:subdir")).toBe(true);
    expect(blocklist.containsBlockedPathReference("cat C:alias")).toBe(true);
    expect(blocklist.containsBlockedPathReference('cat "\\alias"')).toBe(true);

    // Benign POSIX filename with drive-like prefix stays allowed.
    expect(blocklist.isBlockedPath("C:benign.txt")).toBe(false);
    expect(baseOnlyBlocklist.isBlockedPath("C:benign.txt", ws)).toBe(false);

    // RedactionPipeline blocks independently of drift guard.
    expect(
      pipeline.project(
        { id: "posix-c-alias-fc", ts: 1, kind: "file_change", filePath: "C:alias", changeType: "modify" },
        1,
        DEFAULT_DISCLOSURE_CONFIG,
      ),
    ).toEqual({ status: "dropped", reason: "blocked_path" });
    expect(
      pipeline.project(
        { id: "posix-bs-alias-fc", ts: 2, kind: "file_change", filePath: "\\alias", changeType: "modify" },
        2,
        DEFAULT_DISCLOSURE_CONFIG,
      ),
    ).toEqual({ status: "dropped", reason: "blocked_path" });
    expect(
      pipeline.project(
        {
          id: "posix-c-sub-fc",
          ts: 3,
          kind: "file_change",
          filePath: "env-alias",
          changeType: "modify",
          context: { repoPath: "C:subdir" },
        },
        3,
        DEFAULT_DISCLOSURE_CONFIG,
      ),
    ).toEqual({ status: "dropped", reason: "blocked_path" });
    expect(
      pipeline.project(
        {
          id: "posix-c-alias-cmd",
          ts: 4,
          kind: "tool_call",
          toolName: "Bash",
          summary: "Inspect alias",
          command: "cat C:alias",
        },
        4,
        DEFAULT_DISCLOSURE_CONFIG,
      ),
    ).toEqual({ status: "dropped", reason: "blocked_path" });

    const attRes = pipeline.project(
      {
        id: "posix-c-alias-msg",
        ts: 5,
        kind: "message",
        role: "assistant",
        text: "Shared files",
        attachments: [
          { id: "a1", name: "alias.txt", mimeType: "text/plain", kind: "file", sourcePath: "C:alias" },
          { id: "a2", name: "benign.txt", mimeType: "text/plain", kind: "file", sourcePath: "C:benign.txt" },
        ],
      },
      5,
      DEFAULT_DISCLOSURE_CONFIG,
    );
    expect(attRes.status).toBe("emitted");
    if (attRes.status !== "emitted" || attRes.event.kind !== "chat") {
      throw new Error("Expected emitted chat event");
    }
    expect(attRes.event.payload.attachments?.map((a) => a.name)).toEqual(["benign.txt"]);
    expect(attRes.event.redactions.categories).toContain("blocked_path");

    expect(
      pipeline.project(
        { id: "posix-c-benign-fc", ts: 6, kind: "file_change", filePath: "C:benign.txt", changeType: "modify" },
        6,
        DEFAULT_DISCLOSURE_CONFIG,
      ).status,
    ).toBe("emitted");
  });

  test("22. parseGenericEventLine and GenericJsonlAdapter preserve invalid timestamps so from_now/time_window cutoffs reject them", async () => {
    const now = Date.now();
    const fromNowScope: StreamScope = {
      kind: "session",
      cutoff: { mode: "from_now", sinceTs: now },
    };
    const windowScope: StreamScope = {
      kind: "session",
      cutoff: { mode: "time_window", sinceTs: now - 5_000, untilTs: now + 5_000 },
    };

    // Defined invalid ts values must NOT receive Date.now(); they preserve NaN and fail cutoff checks.
    const invalidTsValues: unknown[] = ["unknown", "", null, true, {}, [], "9999999999999"];
    for (const [idx, badTs] of invalidTsValues.entries()) {
      const parsed = parseGenericEventLine(
        JSON.stringify({
          id: `bad-ts-${idx}`,
          ts: badTs,
          kind: "message",
          role: "assistant",
          text: "Historical secret",
        }),
        idx + 1,
      );
      expect(parsed).not.toBeNull();
      expect(Number.isNaN(parsed!.ts)).toBe(true);
      expect(evaluateScope(parsed!, fromNowScope)).toEqual({ allowed: false, reason: "before_cutoff" });
      expect(evaluateScope(parsed!, windowScope)).toEqual({ allowed: false, reason: "before_cutoff" });

      // Direct evaluateScope with raw non-number ts also fails closed.
      const directRaw = {
        id: `direct-bad-ts-${idx}`,
        ts: badTs as number,
        kind: "goal_update" as const,
        goal: "Old goal",
      };
      expect(evaluateScope(directRaw, fromNowScope)).toEqual({ allowed: false, reason: "before_cutoff" });
      expect(evaluateScope(directRaw, windowScope)).toEqual({ allowed: false, reason: "before_cutoff" });
    }

    // Omitted ts (undefined) in direct parseGenericEventLine still defaults to finite Date.now().
    const omittedParsed = parseGenericEventLine(
      JSON.stringify({ id: "omitted-ts", kind: "goal_update", goal: "Live goal" }),
      1,
    );
    expect(omittedParsed).not.toBeNull();
    expect(Number.isFinite(omittedParsed!.ts)).toBe(true);

    // End-to-end: parseGenericEventLine -> SharedStreamSession (preview, ingest, ingestBatch).
    const invalidHistorical = parseGenericEventLine(
      JSON.stringify({ id: "hist-unknown", ts: "unknown", kind: "message", role: "assistant", text: "Pre-share" }),
      1,
    )!;
    const validLive = parseGenericEventLine(
      JSON.stringify({ id: "live-ok", ts: now + 100, kind: "message", role: "assistant", text: "In-scope" }),
      2,
    )!;
    const session = new SharedStreamSession({
      publisher: { kind: "custom", sessionId: "generic-ts-cutoff" },
      scope: fromNowScope,
      clock: () => now,
    });
    expect(session.previewEvent(invalidHistorical)).toEqual({ status: "dropped", reason: "invalid_timestamp" });
    expect(session.ingest(invalidHistorical)).toEqual({ status: "dropped", reason: "invalid_timestamp" });
    const batchResults = session.ingestBatch([invalidHistorical, validLive]);
    expect(batchResults).toHaveLength(1);
    expect(batchResults[0]!.status).toBe("emitted");
    expect(session.getHostPreviewEvents().map((e) => e.id)).toEqual(["live-ok"]);

    // GenericJsonlAdapter.readHistory -> ingestBatch with from_now rejects invalid AND omitted historical ts.
    const dir = createFixtureDir();
    const jsonlPath = join(dir, "history.jsonl");
    writeFileSync(
      jsonlPath,
      [
        JSON.stringify({ id: "h-unknown", ts: "unknown", kind: "message", role: "assistant", text: "bad1" }),
        JSON.stringify({ id: "h-null", ts: null, kind: "message", role: "assistant", text: "bad2" }),
        JSON.stringify({ id: "h-omitted", kind: "message", role: "assistant", text: "bad3" }),
        JSON.stringify({ id: "h-old", ts: now - 10_000, kind: "message", role: "assistant", text: "old" }),
        JSON.stringify({ id: "h-fresh", ts: now + 200, kind: "message", role: "assistant", text: "fresh" }),
      ].join("\n") + "\n",
      "utf8",
    );
    const adapter = new GenericJsonlAdapter({ filePath: jsonlPath });
    const [desc] = await adapter.discoverSessions();
    const history = await adapter.readHistory(desc!);
    expect(history).toHaveLength(5);

    const historySession = new SharedStreamSession({
      publisher: { kind: "custom", sessionId: "generic-history-cutoff" },
      scope: fromNowScope,
      clock: () => now,
    });
    historySession.ingestBatch(history);
    expect(historySession.getHostPreviewEvents().map((e) => e.id)).toEqual(["h-fresh"]);

    // Under mode: "all", invalid-ts events are strictly rejected by ingest with invalid_timestamp
    // so they cannot poison Markdown rendering or diff summaries.
    const allSession = new SharedStreamSession({
      publisher: { kind: "custom", sessionId: "generic-all" },
      scope: { kind: "session", cutoff: { mode: "all" } },
      clock: () => now,
    });
    expect(allSession.ingest(invalidHistorical)).toEqual({ status: "dropped", reason: "invalid_timestamp" });
    expect(
      allSession.ingest({
        id: "fc-nan",
        ts: Number.NaN,
        kind: "file_change",
        filePath: "src/app.ts",
        changeType: "modify",
      }),
    ).toEqual({ status: "dropped", reason: "invalid_timestamp" });
    expect(allSession.renderMarkdownContext()).toContain("(no events yet)");
    expect(allSession.getHostPreviewDiffSummary()).toHaveLength(0);
  });

  test("23. toggling disclosure.redactPii keeps subagent track IDs, nesting, and active expansion stable", () => {
    const synthEmailChild = "worker-alice@example.test";
    const synthEmailParentEvent = "evt-parent-carol@example.test";
    const synthEmailNested = "nested-dave@example.test";
    const synthSecretChild = "worker-sk-proj-syntheticSubSecret1234567890";

    // Direct RedactionPipeline projection always redacts secrets regardless of redactPii,
    // and produces HMAC-suffixed redacted IDs for PII when redactPii is enabled.
    const pipeline = new RedactionPipeline({ workspaceRoot: "/work/demo-repo" });
    const rawSecretSubEvent: RawAgentEvent = {
      id: `sub-${synthSecretChild}`,
      ts: 100,
      kind: "subagent_event",
      parentEventId: "evt-parent-1",
      childId: synthSecretChild,
      title: "Secret Worker",
      status: "running",
    };
    const secretPiiOn = pipeline.project(rawSecretSubEvent, 1, { ...DEFAULT_DISCLOSURE_CONFIG, redactPii: true });
    const secretPiiOff = pipeline.project(rawSecretSubEvent, 2, { ...DEFAULT_DISCLOSURE_CONFIG, redactPii: false });
    expect(secretPiiOn.status).toBe("emitted");
    expect(secretPiiOff.status).toBe("emitted");
    if (
      secretPiiOn.status !== "emitted" ||
      secretPiiOn.event.kind !== "subagent_summary" ||
      secretPiiOff.status !== "emitted" ||
      secretPiiOff.event.kind !== "subagent_summary"
    ) {
      throw new Error("Expected subagent_summary events");
    }
    expect(secretPiiOn.event.id).toBe(secretPiiOff.event.id);
    expect(secretPiiOn.event.payload.childId).toBe(secretPiiOff.event.payload.childId);
    expect(secretPiiOn.event.payload.childId).toMatch(/-id[0-9a-f]{8}$/);
    expect(JSON.stringify(secretPiiOff.event)).not.toContain(synthSecretChild);

    // Session transition: redactPii true -> expandSubagent -> setDisclosure({ redactPii: false }) -> done.
    const session = new SharedStreamSession({
      publisher: { kind: "custom", sessionId: "pii-toggle-subagent" },
      scope: { kind: "session", cutoff: { mode: "all" } },
      disclosure: { redactPii: true, includeSubagentLogs: false },
      clock: () => 1_000,
    });

    const runningRes = session.ingest({
      id: "sub-run-1",
      ts: 1_000,
      kind: "subagent_event",
      parentEventId: synthEmailParentEvent,
      childId: synthEmailChild,
      title: "Email Worker",
      status: "running",
      touchedFiles: ["src/a.ts"],
      rawTranscript: "starting work",
    });
    expect(runningRes.status).toBe("emitted");
    if (runningRes.status !== "emitted" || runningRes.event.kind !== "subagent_summary") {
      throw new Error("Expected running subagent_summary");
    }
    const projectedChildId = runningRes.event.payload.childId;
    expect(projectedChildId).toMatch(/^\[REDACTED:EMAIL\]-id[0-9a-f]{8}$/);
    expect(runningRes.event.payload.logsHidden).toBe(true);

    // Host expands the subagent using its projected ID, then toggles redactPii off.
    session.expandSubagent(projectedChildId);
    session.setDisclosure({ redactPii: false });

    const doneRes = session.ingest({
      id: "sub-done-1",
      ts: 1_100,
      kind: "subagent_event",
      parentEventId: synthEmailParentEvent,
      childId: synthEmailChild,
      title: "Email Worker",
      status: "done",
      touchedFiles: ["src/b.ts"],
      summary: "Completed task",
      rawTranscript: "contact bob@example.test",
      rawToolLog: "bun test",
    });
    expect(doneRes.status).toBe("emitted");
    if (doneRes.status !== "emitted" || doneRes.event.kind !== "subagent_summary") {
      throw new Error("Expected done subagent_summary");
    }
    expect(doneRes.event.payload.childId).toBe(synthEmailChild);
    expect(doneRes.event.payload.parentEventId).toBe(synthEmailParentEvent);
    expect(doneRes.event.payload.logsHidden).toBe(false);
    expect(doneRes.event.payload.transcript).toBe("contact bob@example.test");
    expect(doneRes.event.payload.toolLog).toBe("bun test");

    // Nested child ingested while redactPii is false attaches cleanly under the original parent track.
    const nestedRes = session.ingest({
      id: "sub-nested-1",
      ts: 1_150,
      kind: "subagent_event",
      parentEventId: synthEmailParentEvent,
      parentChildId: synthEmailChild,
      childId: synthEmailNested,
      title: "Nested Helper",
      status: "done",
    });
    expect(nestedRes.status).toBe("emitted");

    const tracks = session.getHostPreviewStatus().subagents;
    expect(tracks).toHaveLength(1);
    expect(tracks[0]!.childId).toBe(synthEmailChild);
    expect(tracks[0]!.status).toBe("done");
    expect(tracks[0]!.finalSummary).toBe("Completed task");
    expect(tracks[0]!.touchedFiles).toEqual(["src/a.ts", "src/b.ts"]);
    expect(tracks[0]!.children).toHaveLength(1);
    expect(tracks[0]!.children[0]!.parentChildId).toBe(synthEmailChild);

    // Reverse transition: redactPii false -> expandSubagent -> setDisclosure({ redactPii: true }) -> done.
    const reverseSession = new SharedStreamSession({
      publisher: { kind: "custom", sessionId: "pii-toggle-reverse" },
      scope: { kind: "session", cutoff: { mode: "all" } },
      disclosure: { redactPii: false, includeSubagentLogs: false },
      clock: () => 2_000,
    });
    const revRun = reverseSession.ingest({
      id: "rev-run",
      ts: 2_000,
      kind: "subagent_event",
      parentEventId: synthEmailParentEvent,
      childId: synthEmailChild,
      title: "Reverse Worker",
      status: "running",
    });
    expect(revRun.status).toBe("emitted");
    if (revRun.status !== "emitted" || revRun.event.kind !== "subagent_summary") {
      throw new Error("Expected reverse running subagent_summary");
    }
    const revChildId = revRun.event.payload.childId;
    expect(revChildId).toBe(synthEmailChild);
    reverseSession.expandSubagent(revChildId);
    reverseSession.setDisclosure({ redactPii: true });

    const revDone = reverseSession.ingest({
      id: "rev-done",
      ts: 2_100,
      kind: "subagent_event",
      parentEventId: synthEmailParentEvent,
      childId: synthEmailChild,
      title: "Reverse Worker",
      status: "done",
      summary: "All done",
      rawTranscript: "contact bob@example.test",
    });
    expect(revDone.status).toBe("emitted");
    if (revDone.status !== "emitted" || revDone.event.kind !== "subagent_summary") {
      throw new Error("Expected reverse done subagent_summary");
    }
    expect(revDone.event.payload.childId).toMatch(/^\[REDACTED:EMAIL\]-id[0-9a-f]{8}$/);
    expect(revDone.event.payload.logsHidden).toBe(false);
    expect(revDone.event.payload.transcript).toBe("contact [REDACTED:EMAIL]");
    expect(JSON.stringify(revDone.event)).not.toContain(synthEmailChild);

    const revTracks = reverseSession.getHostPreviewStatus().subagents;
    expect(revTracks).toHaveLength(1);
    expect(revTracks[0]!.childId).toBe(revDone.event.payload.childId);
    expect(revTracks[0]!.status).toBe("done");
  });

  test("24. blocklist walks intermediate symlink targets so multi-hop links through denied dirs (alias -> private, private/exit -> public) are blocked", () => {
    if (sep !== "/") {
      return;
    }
    const ws = createFixtureDir();
    const privateDir = join(ws, "private");
    const publicDir = join(ws, "public");
    const publicNested = join(publicDir, "nested");
    const outsideDir = createFixtureDir();
    const outsideSsh = join(outsideDir, ".ssh");
    mkdirSync(privateDir, { recursive: true });
    mkdirSync(publicNested, { recursive: true });
    mkdirSync(outsideSsh, { recursive: true });

    const publicFile = join(publicDir, "file");
    const publicNestedFile = join(publicNested, "ok.txt");
    writeFileSync(publicFile, "public content\n");
    writeFileSync(publicNestedFile, "nested ok\n");

    // Two-link workspace-relative case: alias -> private, private/exit -> public.
    symlinkSync("private", join(ws, "alias"));
    symlinkSync("../public", join(privateDir, "exit"));

    // Absolute-target two-link variant: abs-alias -> <ws>/private, private/abs-exit -> <ws>/public.
    symlinkSync(privateDir, join(ws, "abs-alias"));
    symlinkSync(publicDir, join(privateDir, "abs-exit"));

    // Global-deny intermediate symlink case: ssh-alias -> <outside>/.ssh, .ssh/exit -> <ws>/public.
    symlinkSync(outsideSsh, join(ws, "ssh-alias"));
    symlinkSync(publicDir, join(outsideSsh, "exit"));

    // Benign two-link chain: benign-alias -> public, public/nested-link -> nested.
    symlinkSync("public", join(ws, "benign-alias"));
    symlinkSync("nested", join(publicDir, "nested-link"));

    // Symlink loop (must fail closed without hanging).
    symlinkSync("loop-b", join(ws, "loop-a"));
    symlinkSync("loop-a", join(ws, "loop-b"));

    const blocklist = new PathSourceBlocklist({
      workspaceRoot: ws,
      extraDenyPatterns: ["private/**"],
    });
    const baseOnlyBlocklist = new PathSourceBlocklist({
      extraDenyPatterns: ["private/**"],
    });
    const defaultOnlyBlocklist = new PathSourceBlocklist({
      workspaceRoot: ws,
    });
    const pipeline = new RedactionPipeline({
      workspaceRoot: ws,
      blocklist: { extraDenyPatterns: ["private/**"] },
    });

    // Two-link traversal through workspace-relative denied dir is blocked for relative, absolute,
    // prospective (non-existent leaf), and command token forms.
    for (const candidate of [
      "alias/exit/file",
      "alias/exit/prospective-new.txt",
      join(ws, "alias/exit/file"),
      "abs-alias/abs-exit/file",
      join(ws, "abs-alias/abs-exit/file"),
    ]) {
      expect(blocklist.isBlockedPath(candidate)).toBe(true);
      expect(baseOnlyBlocklist.isBlockedPath(candidate, ws)).toBe(true);
    }
    expect(blocklist.containsBlockedPathReference("cat alias/exit/file")).toBe(true);
    expect(
      pipeline.project(
        { id: "two-link-fc", ts: 1, kind: "file_change", filePath: "alias/exit/file", changeType: "modify" },
        1,
        DEFAULT_DISCLOSURE_CONFIG,
      ),
    ).toEqual({ status: "dropped", reason: "blocked_path" });
    expect(
      pipeline.project(
        {
          id: "two-link-cmd",
          ts: 2,
          kind: "tool_call",
          toolName: "Bash",
          summary: "Read via intermediate symlink",
          command: "cat alias/exit/file",
        },
        2,
        DEFAULT_DISCLOSURE_CONFIG,
      ),
    ).toEqual({ status: "dropped", reason: "blocked_path" });

    // Global deny pattern (**/.ssh/**) is also caught on intermediate symlink target.
    expect(defaultOnlyBlocklist.isBlockedPath("ssh-alias/exit/file")).toBe(true);
    expect(defaultOnlyBlocklist.isBlockedPath(join(ws, "ssh-alias/exit/file"))).toBe(true);

    // Symlink loop fails closed cleanly.
    expect(blocklist.isBlockedPath("loop-a/file")).toBe(true);

    // Benign two-hop symlink stays allowed.
    expect(blocklist.isBlockedPath("benign-alias/nested-link/ok.txt")).toBe(false);
    expect(blocklist.isBlockedPath("public/file")).toBe(false);
    expect(
      pipeline.project(
        {
          id: "benign-two-link-fc",
          ts: 3,
          kind: "file_change",
          filePath: "benign-alias/nested-link/ok.txt",
          changeType: "modify",
        },
        3,
        DEFAULT_DISCLOSURE_CONFIG,
      ).status,
    ).toBe("emitted");
  });

  test("25. on Win32, blocklist never invokes realpathSync/lstatSync/readlinkSync on UNC or namespace-prefixed UNC spellings", () => {
    const winFs = createSyntheticWin32HandleFs();

    const winBlocklist = new PathSourceBlocklist({
      workspaceRoot: "C:\\ws",
      extraDenyPatterns: ["private/**"],
      platform: "win32",
      fsOps: winFs.fsOps,
    });

    const benignUncSpellings = [
      "\\\\server\\share\\readme.md",
      "//server/share/readme.md",
      "/\\server\\share\\readme.md",
      "\\/server/share/readme.md",
      "\\\\?\\UNC\\server\\share\\readme.md",
      "\\\\.\\UNC\\server\\share\\readme.md",
      "//?/UNC/server/share/readme.md",
      "//./unc/server/share/readme.md",
      "\\\\?\\GLOBALROOT\\Device\\Mup\\server\\share\\readme.md",
      "\\\\.\\pipe\\peekfeed-synthetic",
      "  \\\\server\\share\\readme.md  ",
      "  \\\\?\\UNC\\server\\share\\readme.md  ",
    ];

    for (const uncPath of benignUncSpellings) {
      winFs.resetCalls();
      expect(winBlocklist.isBlockedPath(uncPath)).toBe(false);
      expect(winFs.calls).toEqual([]);
      expect(winFs.pathnameCalls).toEqual([]);
      expect(winFs.openHandles.size).toBe(0);
    }

    // Lexical deny rules still block denied files on UNC shares with zero filesystem syscalls.
    const deniedUncSpellings = [
      "\\\\server\\share\\.env",
      "//server/share/.env",
      "\\\\?\\UNC\\server\\share\\.env",
      "\\\\.\\UNC\\server\\share\\.ssh\\id_rsa",
      "//?/UNC/server/share/sub/../.env",
    ];
    for (const uncPath of deniedUncSpellings) {
      winFs.resetCalls();
      expect(winBlocklist.isBlockedPath(uncPath)).toBe(true);
      expect(winFs.calls).toEqual([]);
      expect(winFs.pathnameCalls).toEqual([]);
      expect(winFs.openHandles.size).toBe(0);
    }

    // Relative paths anchored to a UNC basePath / workspaceRoot also perform zero filesystem calls
    // while still enforcing lexical global and workspace-relative deny rules.
    const uncWorkspaceBlocklist = new PathSourceBlocklist({
      workspaceRoot: "\\\\?\\UNC\\server\\share\\repo",
      extraDenyPatterns: ["private/**"],
      platform: "win32",
      fsOps: winFs.fsOps,
    });
    winFs.resetCalls();
    expect(uncWorkspaceBlocklist.isBlockedPath("readme.md")).toBe(false);
    expect(uncWorkspaceBlocklist.isBlockedPath("readme.md", "\\\\server\\share\\repo")).toBe(false);
    expect(uncWorkspaceBlocklist.isBlockedPath(".env")).toBe(true);
    expect(uncWorkspaceBlocklist.isBlockedPath("\\\\server\\share\\repo\\private\\secret.txt")).toBe(true);
    expect(uncWorkspaceBlocklist.containsBlockedPathReference("type \\\\server\\share\\readme.md")).toBe(false);
    expect(winFs.calls).toEqual([]);
    expect(winFs.pathnameCalls).toEqual([]);

    // A local Win32 reparse point pointing to a UNC path fails closed without calling fs hooks on the UNC target.
    const symlinkToUncFs = createSyntheticWin32HandleFs({
      reparsePoints: new Map([["C:\\ws\\net-link", "\\\\?\\UNC\\server\\share\\secret.txt"]]),
    });
    const symlinkToUncBlocklist = new PathSourceBlocklist({
      workspaceRoot: "C:\\ws",
      platform: "win32",
      fsOps: symlinkToUncFs.fsOps,
    });
    expect(symlinkToUncBlocklist.isBlockedPath("C:\\ws\\net-link")).toBe(true);
    expect(symlinkToUncFs.calls.some((c) => c.toLowerCase().includes("server"))).toBe(false);
    expect(symlinkToUncFs.pathnameCalls).toEqual([]);
    expect(symlinkToUncFs.openHandles.size).toBe(0);

    // Non-vacuous control: local drive-letter paths DO invoke handle-relative traversal on Win32,
    // never pathname-based realpathSync/lstatSync/readlinkSync.
    winFs.resetCalls();
    expect(winBlocklist.isBlockedPath("C:\\ws\\src\\app.ts")).toBe(false);
    expect(winFs.calls.length).toBeGreaterThan(0);
    expect(winFs.pathnameCalls).toEqual([]);
    expect(winFs.openHandles.size).toBe(0);
  });

  test("26. POSIX project scope accepts mixed single-slash and double-slash spellings while blocking symlink escapes in both directions", () => {
    if (process.platform === "win32") {
      return;
    }
    const ws = mkdtempSync(join(realpathSync(tmpdir()), "pf-posix-mixed-slash-"));
    tempDirs.push(ws);

    const appDir = join(ws, "app");
    const appSub = join(appDir, "sub");
    const otherDir = join(ws, "other");
    mkdirSync(appSub, { recursive: true });
    mkdirSync(otherDir, { recursive: true });

    const readmeFile = join(appDir, "README.md");
    const newFile = join(appDir, "new-file.md");
    const siblingSecret = join(otherDir, "secret.txt");
    writeFileSync(readmeFile, "# Demo app\n");
    writeFileSync(siblingSecret, "sibling secret\n");
    symlinkSync(siblingSecret, join(appDir, "escape.txt"));

    const singleApp = appDir;
    const doubleApp = `/${appDir}`;
    const singleReadme = readmeFile;
    const doubleReadme = `/${readmeFile}`;
    const singleNew = newFile;
    const doubleNew = `/${newFile}`;
    const singleEscape = join(appDir, "escape.txt");
    const doubleEscape = `/${singleEscape}`;
    const doubleTraversalEscape = `/${appDir}/sub/../escape.txt`;
    const singleSibling = siblingSecret;
    const doubleSibling = `/${siblingSecret}`;

    expect(doubleApp.startsWith("//")).toBe(true);
    expect(doubleReadme.startsWith("//")).toBe(true);
    expect(doubleEscape.startsWith("//")).toBe(true);

    // Direction 1: `//ws/app` filter with `/ws/app/README.md` (single leading `/`).
    expect(isPathWithin(singleReadme, doubleApp)).toBe(true);
    expect(isPathWithin(singleNew, doubleApp)).toBe(true);
    expect(isPathWithin("README.md", doubleApp, singleApp)).toBe(true);
    expect(isPathWithin(singleEscape, doubleApp)).toBe(false);
    expect(isPathWithin("escape.txt", doubleApp, singleApp)).toBe(false);
    expect(isPathWithin(singleSibling, doubleApp)).toBe(false);

    // Direction 2: `/ws/app` filter with `//ws/app/README.md` (double leading `//`).
    expect(isPathWithin(doubleReadme, singleApp)).toBe(true);
    expect(isPathWithin(doubleNew, singleApp)).toBe(true);
    expect(isPathWithin("README.md", singleApp, doubleApp)).toBe(true);
    expect(isPathWithin(doubleEscape, singleApp)).toBe(false);
    expect(isPathWithin(doubleTraversalEscape, singleApp)).toBe(false);
    expect(isPathWithin("escape.txt", singleApp, doubleApp)).toBe(false);
    expect(isPathWithin(doubleSibling, singleApp)).toBe(false);

    // Backslash UNC spelling against a local POSIX filter still fails closed.
    expect(isPathWithin(`\\\\${appDir.slice(1).replaceAll("/", "\\")}\\README.md`, singleApp)).toBe(false);

    // End-to-end scope + SharedStreamSession (previewEvent + ingest) in both directions.
    const dblFilterScope: StreamScope = {
      kind: "project",
      cutoff: { mode: "all" },
      filter: { repoPath: doubleApp },
    };
    const singleFilterScope: StreamScope = {
      kind: "project",
      cutoff: { mode: "all" },
      filter: { repoPath: singleApp },
    };

    const singleReadmeEvent: RawAgentEvent = {
      id: "mixed-single-readme",
      ts: 100,
      kind: "file_change",
      filePath: singleReadme,
      changeType: "modify",
    };
    const doubleReadmeEvent: RawAgentEvent = {
      id: "mixed-double-readme",
      ts: 101,
      kind: "file_change",
      filePath: doubleReadme,
      changeType: "modify",
    };
    const singleEscapeEvent: RawAgentEvent = {
      id: "mixed-single-escape",
      ts: 102,
      kind: "file_change",
      filePath: singleEscape,
      changeType: "modify",
    };
    const doubleEscapeEvent: RawAgentEvent = {
      id: "mixed-double-escape",
      ts: 103,
      kind: "file_change",
      filePath: doubleEscape,
      changeType: "modify",
    };

    expect(evaluateScope(singleReadmeEvent, dblFilterScope)).toEqual({ allowed: true });
    expect(evaluateScope(singleEscapeEvent, dblFilterScope)).toEqual({
      allowed: false,
      reason: "repo_mismatch",
    });
    expect(evaluateScope(doubleReadmeEvent, singleFilterScope)).toEqual({ allowed: true });
    expect(evaluateScope(doubleEscapeEvent, singleFilterScope)).toEqual({
      allowed: false,
      reason: "repo_mismatch",
    });

    const dblSession = new SharedStreamSession({
      publisher: { kind: "custom" },
      scope: dblFilterScope,
      clock: () => 1_000,
    });
    expect(dblSession.previewEvent(singleReadmeEvent).status).toBe("emitted");
    expect(dblSession.ingest(singleReadmeEvent).status).toBe("emitted");
    expect(dblSession.previewEvent(singleEscapeEvent)).toEqual({ status: "dropped", reason: "repo_mismatch" });
    expect(dblSession.ingest(singleEscapeEvent)).toEqual({ status: "dropped", reason: "repo_mismatch" });

    const singleSession = new SharedStreamSession({
      publisher: { kind: "custom" },
      scope: singleFilterScope,
      clock: () => 1_000,
    });
    expect(singleSession.previewEvent(doubleReadmeEvent).status).toBe("emitted");
    expect(singleSession.ingest(doubleReadmeEvent).status).toBe("emitted");
    expect(singleSession.previewEvent(doubleEscapeEvent)).toEqual({ status: "dropped", reason: "repo_mismatch" });
    expect(singleSession.ingest(doubleEscapeEvent)).toEqual({ status: "dropped", reason: "repo_mismatch" });
  });

  test("27. SharedStreamSession.previewEvent matches ingest for expanded subagents across redactPii toggles", () => {
    const synthChildId = "worker-alice@example.test";
    const synthParentEventId = "evt-parent-bob@example.test";

    const session = new SharedStreamSession({
      publisher: { kind: "custom", sessionId: "preview-expanded-parity" },
      scope: { kind: "session", cutoff: { mode: "all" } },
      disclosure: { redactPii: true, includeSubagentLogs: false },
      clock: () => 1_000,
    });

    const runningEv: RawAgentEvent = {
      id: "sub-preview-run",
      ts: 1_000,
      kind: "subagent_event",
      parentEventId: synthParentEventId,
      childId: synthChildId,
      title: "Preview Worker",
      status: "running",
      rawTranscript: "starting contact carol@example.test",
      rawToolLog: "bun test",
    };

    // Before expansion: previewEvent and ingest both hide logs.
    const prePreview = session.previewEvent(runningEv);
    const preIngest = session.ingest(runningEv);
    expect(prePreview.status).toBe("emitted");
    expect(preIngest.status).toBe("emitted");
    if (
      prePreview.status !== "emitted" ||
      prePreview.event.kind !== "subagent_summary" ||
      preIngest.status !== "emitted" ||
      preIngest.event.kind !== "subagent_summary"
    ) {
      throw new Error("Expected subagent_summary events");
    }
    expect(prePreview.event.payload).toEqual(preIngest.event.payload);
    expect(prePreview.event.payload.logsHidden).toBe(true);
    expect(prePreview.event.payload.transcript).toBeUndefined();

    // Expand child by its projected HMAC-suffixed ID.
    const projectedChildId = preIngest.event.payload.childId;
    expect(projectedChildId).toMatch(/^\[REDACTED:EMAIL\]-id[0-9a-f]{8}$/);
    session.expandSubagent(projectedChildId);

    const doneEv: RawAgentEvent = {
      id: "sub-preview-done",
      ts: 1_100,
      kind: "subagent_event",
      parentEventId: synthParentEventId,
      childId: synthChildId,
      title: "Preview Worker",
      status: "done",
      summary: "Finished verification",
      rawTranscript: "contact carol@example.test for notes",
      rawToolLog: "bun test --bail",
    };

    // Expanded with redactPii: true -> previewEvent exposes redacted transcript & toolLog.
    const expandedPreviewPiiOn = session.previewEvent(doneEv);
    expect(expandedPreviewPiiOn.status).toBe("emitted");
    if (expandedPreviewPiiOn.status !== "emitted" || expandedPreviewPiiOn.event.kind !== "subagent_summary") {
      throw new Error("Expected expanded preview subagent_summary");
    }
    expect(expandedPreviewPiiOn.event.payload.logsHidden).toBe(false);
    expect(expandedPreviewPiiOn.event.payload.transcript).toBe("contact [REDACTED:EMAIL] for notes");
    expect(expandedPreviewPiiOn.event.payload.toolLog).toBe("bun test --bail");

    // Toggle redactPii off -> previewEvent and ingest must match identically with logsHidden: false.
    session.setDisclosure({ redactPii: false });
    const expandedPreviewPiiOff = session.previewEvent(doneEv);
    const expandedIngestPiiOff = session.ingest(doneEv);
    expect(expandedPreviewPiiOff.status).toBe("emitted");
    expect(expandedIngestPiiOff.status).toBe("emitted");
    if (
      expandedPreviewPiiOff.status !== "emitted" ||
      expandedPreviewPiiOff.event.kind !== "subagent_summary" ||
      expandedIngestPiiOff.status !== "emitted" ||
      expandedIngestPiiOff.event.kind !== "subagent_summary"
    ) {
      throw new Error("Expected emitted subagent_summary events");
    }
    expect(expandedPreviewPiiOff.event.id).toBe(expandedIngestPiiOff.event.id);
    expect(expandedPreviewPiiOff.event.payload).toEqual(expandedIngestPiiOff.event.payload);
    expect(expandedPreviewPiiOff.event.redactions).toEqual(expandedIngestPiiOff.event.redactions);
    expect(expandedPreviewPiiOff.event.payload.logsHidden).toBe(false);
    expect(expandedPreviewPiiOff.event.payload.transcript).toBe("contact carol@example.test for notes");

    // Toggle redactPii back on -> previewEvent and ingest still match identically.
    session.setDisclosure({ redactPii: true });
    const expandedPreviewPiiBackOn = session.previewEvent(doneEv);
    const expandedIngestPiiBackOn = session.ingest(doneEv);
    expect(expandedPreviewPiiBackOn.status).toBe("emitted");
    expect(expandedIngestPiiBackOn.status).toBe("emitted");
    if (
      expandedPreviewPiiBackOn.status !== "emitted" ||
      expandedPreviewPiiBackOn.event.kind !== "subagent_summary" ||
      expandedIngestPiiBackOn.status !== "emitted" ||
      expandedIngestPiiBackOn.event.kind !== "subagent_summary"
    ) {
      throw new Error("Expected emitted subagent_summary events");
    }
    expect(expandedPreviewPiiBackOn.event.payload).toEqual(expandedIngestPiiBackOn.event.payload);
    expect(expandedPreviewPiiBackOn.event.payload.logsHidden).toBe(false);
    expect(expandedPreviewPiiBackOn.event.payload.transcript).toBe("contact [REDACTED:EMAIL] for notes");

    // Collapsing immediately hides logs in previewEvent again.
    session.collapseSubagent(projectedChildId);
    const collapsedPreview = session.previewEvent(doneEv);
    expect(collapsedPreview.status).toBe("emitted");
    if (collapsedPreview.status !== "emitted" || collapsedPreview.event.kind !== "subagent_summary") {
      throw new Error("Expected collapsed preview subagent_summary");
    }
    expect(collapsedPreview.event.payload.logsHidden).toBe(true);
    expect(collapsedPreview.event.payload.transcript).toBeUndefined();
    expect(collapsedPreview.event.payload.toolLog).toBeUndefined();
  });

  test("28. renderMarkdownContext handles finite out-of-Date-range timestamps (e.g. ts: 1e16) without throwing RangeError", () => {
    const session = new SharedStreamSession({
      publisher: { kind: "custom", sessionId: "out-of-range-ts" },
      scope: { kind: "session", cutoff: { mode: "all" } },
      clock: () => 1_700_000_000_000,
    });

    const events: RawAgentEvent[] = [
      {
        id: "ts-1e16",
        ts: 1e16,
        kind: "message",
        role: "assistant",
        text: "Far future out-of-range timestamp",
      },
      {
        id: "ts-neg-1e16",
        ts: -1e16,
        kind: "goal_update",
        goal: "Far past out-of-range timestamp",
      },
      {
        id: "ts-just-over-max",
        ts: 8_640_000_000_000_001,
        kind: "file_change",
        filePath: "src/index.ts",
        changeType: "modify",
      },
      {
        id: "ts-exact-max-date",
        ts: 8_640_000_000_000_000,
        kind: "message",
        role: "assistant",
        text: "Exact max Date boundary",
      },
      {
        id: "ts-normal",
        ts: 1_700_000_000_000,
        kind: "message",
        role: "assistant",
        text: "Normal timestamp",
      },
    ];

    // Out-of-Date-range timestamps are strictly rejected by ingest with invalid_timestamp;
    // valid boundary timestamps (including ±8,640,000,000,000,000 ms) emit and render cleanly.
    expect(session.ingest(events[0]!)).toEqual({ status: "dropped", reason: "invalid_timestamp" });
    expect(session.ingest(events[1]!)).toEqual({ status: "dropped", reason: "invalid_timestamp" });
    expect(session.ingest(events[2]!)).toEqual({ status: "dropped", reason: "invalid_timestamp" });
    expect(session.ingest(events[3]!).status).toBe("emitted");
    expect(session.ingest(events[4]!).status).toBe("emitted");

    let markdown = "";
    expect(() => {
      markdown = session.renderMarkdownContext();
    }).not.toThrow();

    expect(markdown).toContain("- [00:00:00] **assistant**: Exact max Date boundary");
    expect(markdown).toContain("- [22:13:20] **assistant**: Normal timestamp");
  });

  test("29. missing project directory beneath an escaping symlink enforces canonical workspace and filter containment in previewEvent and ingest", () => {
    if (sep !== "/") {
      return;
    }

    const ws = createFixtureDir();
    const outside = createFixtureDir();
    const outsideSub = join(outside, "sub");
    const packagesDir = join(ws, "packages");
    const siblingSub = join(ws, "sibling", "sub");
    mkdirSync(outsideSub, { recursive: true });
    mkdirSync(packagesDir, { recursive: true });
    mkdirSync(siblingSub, { recursive: true });

    // Symlinks pointing outside workspace and to a sibling project inside workspace.
    symlinkSync(outside, join(ws, "ext-link"));
    symlinkSync(outside, join(packagesDir, "ext-nested"));
    symlinkSync(outsideSub, join(ws, "ext-sub-link"));
    symlinkSync(siblingSub, join(ws, "inws-sub-link"));
    symlinkSync(join(outside, "does-not-exist"), join(ws, "dangling-link"));

    // 1. Relative project filter whose final directory is missing beneath an escaping symlink.
    const escapingRelScope: StreamScope = {
      kind: "project",
      cutoff: { mode: "all" },
      filter: { repoPath: "ext-link/missing-proj" },
    };
    const escapingNestedRelScope: StreamScope = {
      kind: "project",
      cutoff: { mode: "all" },
      filter: { repoPath: "packages/ext-nested/missing-proj/deep" },
    };
    const escapingAbsScope: StreamScope = {
      kind: "project",
      cutoff: { mode: "all" },
      filter: { repoPath: join(ws, "ext-link/missing-proj") },
    };
    const danglingRelScope: StreamScope = {
      kind: "project",
      cutoff: { mode: "all" },
      filter: { repoPath: "dangling-link/missing-proj" },
    };

    // Direct isPathWithin checks fail closed for relative, workspace-relative, absolute, and // forms.
    const absEscapingFile = join(ws, "ext-link/missing-proj/src/new.ts");
    expect(isPathWithin("src/new.ts", "ext-link/missing-proj", "ext-link/missing-proj", ws)).toBe(false);
    expect(isPathWithin("ext-link/missing-proj/src/new.ts", "ext-link/missing-proj", undefined, ws)).toBe(false);
    expect(isPathWithin(absEscapingFile, "ext-link/missing-proj", undefined, ws)).toBe(false);
    expect(isPathWithin(`/${absEscapingFile}`, "ext-link/missing-proj", undefined, ws)).toBe(false);
    expect(
      isPathWithin(
        "src/new.ts",
        "packages/ext-nested/missing-proj/deep",
        "packages/ext-nested/missing-proj/deep",
        ws,
      ),
    ).toBe(false);
    expect(isPathWithin(absEscapingFile, join(ws, "ext-link/missing-proj"), undefined, ws)).toBe(false);
    expect(isPathWithin("src/new.ts", "dangling-link/missing-proj", "dangling-link/missing-proj", ws)).toBe(false);

    const prospectiveEvents: RawAgentEvent[] = [
      {
        id: "missing-proj-prospective-create",
        ts: 100,
        kind: "file_change",
        filePath: "src/prospective.ts",
        changeType: "create",
        context: { repoPath: "ext-link/missing-proj" },
      },
      {
        id: "missing-proj-deleted",
        ts: 101,
        kind: "file_change",
        filePath: absEscapingFile,
        changeType: "delete",
      },
      {
        id: "missing-proj-tool",
        ts: 102,
        kind: "tool_call",
        toolName: "Write",
        summary: "Create prospective file",
        filePath: "src/prospective.ts",
        context: { repoPath: "ext-link/missing-proj" },
      },
      {
        id: "missing-proj-context-only",
        ts: 103,
        kind: "goal_update",
        goal: "Scaffold missing project",
        context: { repoPath: "ext-link/missing-proj" },
      },
    ];

    for (const sessionOpts of [{ workspaceRoot: ws }, { blocklist: { workspaceRoot: ws } }]) {
      const relSession = new SharedStreamSession({
        publisher: { kind: "custom", sessionId: "missing-proj-escape-rel" },
        scope: escapingRelScope,
        clock: () => 1_000,
        ...sessionOpts,
      });
      for (const ev of prospectiveEvents) {
        expect(evaluateScope(ev, escapingRelScope, { workspaceRoot: ws })).toEqual({
          allowed: false,
          reason: "repo_mismatch",
        });
        expect(relSession.previewEvent(ev)).toEqual({ status: "dropped", reason: "repo_mismatch" });
        expect(relSession.ingest(ev)).toEqual({ status: "dropped", reason: "repo_mismatch" });
      }
      expect(relSession.ingestBatch(prospectiveEvents)).toEqual([]);
      expect(relSession.getHostPreviewEvents()).toEqual([]);

      const absSession = new SharedStreamSession({
        publisher: { kind: "custom", sessionId: "missing-proj-escape-abs" },
        scope: escapingAbsScope,
        clock: () => 1_000,
        ...sessionOpts,
      });
      for (const ev of prospectiveEvents) {
        expect(absSession.previewEvent(ev)).toEqual({ status: "dropped", reason: "repo_mismatch" });
        expect(absSession.ingest(ev)).toEqual({ status: "dropped", reason: "repo_mismatch" });
      }
    }

    const nestedSession = new SharedStreamSession({
      publisher: { kind: "custom", sessionId: "missing-proj-escape-nested" },
      scope: escapingNestedRelScope,
      workspaceRoot: ws,
      clock: () => 1_000,
    });
    const nestedEv: RawAgentEvent = {
      id: "nested-missing-proj",
      ts: 104,
      kind: "file_change",
      filePath: "src/index.ts",
      changeType: "create",
      context: { repoPath: "packages/ext-nested/missing-proj/deep" },
    };
    expect(nestedSession.previewEvent(nestedEv)).toEqual({ status: "dropped", reason: "repo_mismatch" });
    expect(nestedSession.ingest(nestedEv)).toEqual({ status: "dropped", reason: "repo_mismatch" });

    const danglingSession = new SharedStreamSession({
      publisher: { kind: "custom", sessionId: "missing-proj-dangling" },
      scope: danglingRelScope,
      workspaceRoot: ws,
      clock: () => 1_000,
    });
    const danglingEv: RawAgentEvent = {
      id: "dangling-missing-proj",
      ts: 105,
      kind: "file_change",
      filePath: "src/index.ts",
      changeType: "create",
      context: { repoPath: "dangling-link/missing-proj" },
    };
    expect(danglingSession.previewEvent(danglingEv)).toEqual({ status: "dropped", reason: "repo_mismatch" });
    expect(danglingSession.ingest(danglingEv)).toEqual({ status: "dropped", reason: "repo_mismatch" });

    // 2. Legitimate missing project inside workspace allows prospective/deleted files inside it,
    //    while still rejecting targets that escape workspace or project filter via symlink + `..`.
    const legitMissingScope: StreamScope = {
      kind: "project",
      cutoff: { mode: "all" },
      filter: { repoPath: "future-proj" },
    };
    const legitSession = new SharedStreamSession({
      publisher: { kind: "custom", sessionId: "missing-proj-legit" },
      scope: legitMissingScope,
      workspaceRoot: ws,
      clock: () => 1_000,
    });

    const legitProspectiveEv: RawAgentEvent = {
      id: "legit-future-create",
      ts: 200,
      kind: "file_change",
      filePath: "src/app.ts",
      changeType: "create",
      context: { repoPath: "future-proj" },
    };
    const legitDeletedEv: RawAgentEvent = {
      id: "legit-future-delete",
      ts: 201,
      kind: "file_change",
      filePath: join(ws, "future-proj/src/old.ts"),
      changeType: "delete",
    };
    const escapeWsViaDotDotEv: RawAgentEvent = {
      id: "future-escape-ws-dotdot",
      ts: 202,
      kind: "file_change",
      filePath: "ext-sub-link/../future-proj/secret.ts",
      changeType: "create",
    };
    const escapeFilterInWsEv: RawAgentEvent = {
      id: "future-escape-filter-inws",
      ts: 203,
      kind: "file_change",
      filePath: "inws-sub-link/../future-proj/secret.ts",
      changeType: "create",
    };

    expect(legitSession.previewEvent(legitProspectiveEv).status).toBe("emitted");
    expect(legitSession.ingest(legitProspectiveEv).status).toBe("emitted");
    expect(legitSession.previewEvent(legitDeletedEv).status).toBe("emitted");
    expect(legitSession.ingest(legitDeletedEv).status).toBe("emitted");

    expect(legitSession.previewEvent(escapeWsViaDotDotEv)).toEqual({
      status: "dropped",
      reason: "repo_mismatch",
    });
    expect(legitSession.ingest(escapeWsViaDotDotEv)).toEqual({
      status: "dropped",
      reason: "repo_mismatch",
    });
    expect(legitSession.previewEvent(escapeFilterInWsEv)).toEqual({
      status: "dropped",
      reason: "repo_mismatch",
    });
    expect(legitSession.ingest(escapeFilterInWsEv)).toEqual({
      status: "dropped",
      reason: "repo_mismatch",
    });
  });

  test("30. generic ingestion rejects out-of-Date-range timestamps (1e20, -1e20) under from_now cutoffs and renders safely in Markdown", async () => {
    const now = 1_700_000_000_000;
    const fromNowScope: StreamScope = {
      kind: "session",
      cutoff: { mode: "from_now", sinceTs: now },
    };
    const windowScope: StreamScope = {
      kind: "session",
      cutoff: { mode: "time_window", sinceTs: now - 5_000, untilTs: now + 5_000 },
    };

    const outOfRangeTimestamps = [1e20, -1e20, 8_640_000_000_000_001, -8_640_000_000_000_001];
    const parsedOutOfRange: RawAgentEvent[] = [];

    for (const [idx, badTs] of outOfRangeTimestamps.entries()) {
      const parsed = parseGenericEventLine(
        JSON.stringify({
          id: `generic-oor-${idx}`,
          ts: badTs,
          kind: "message",
          role: "assistant",
          text: `Out-of-range payload ${idx}`,
        }),
        idx + 1,
      );
      expect(parsed).not.toBeNull();
      expect(Number.isNaN(parsed!.ts)).toBe(true);
      expect(evaluateScope(parsed!, fromNowScope)).toEqual({ allowed: false, reason: "before_cutoff" });
      expect(evaluateScope(parsed!, windowScope)).toEqual({ allowed: false, reason: "before_cutoff" });
      parsedOutOfRange.push(parsed!);

      // Direct RawAgentEvent bypassing parseGenericEventLine also fails closed under from_now / time_window.
      const directEv: RawAgentEvent = {
        id: `direct-oor-${idx}`,
        ts: badTs,
        kind: "message",
        role: "assistant",
        text: `Direct out-of-range ${idx}`,
      };
      expect(evaluateScope(directEv, fromNowScope)).toEqual({ allowed: false, reason: "before_cutoff" });
      expect(evaluateScope(directEv, windowScope)).toEqual({ allowed: false, reason: "before_cutoff" });
    }

    // Omitted ts with an out-of-range fallbackTs also normalizes to NaN.
    const badFallback = parseGenericEventLine(
      JSON.stringify({ id: "bad-fallback", kind: "goal_update", goal: "Fallback check" }),
      1,
      1e20,
    );
    expect(badFallback).not.toBeNull();
    expect(Number.isNaN(badFallback!.ts)).toBe(true);

    // Exact ECMA-262 Date boundary values (±8,640,000,000,000,000 ms) remain representable.
    const exactMax = parseGenericEventLine(
      JSON.stringify({ id: "exact-max", ts: 8_640_000_000_000_000, kind: "goal_update", goal: "Max boundary" }),
      1,
    );
    const exactMin = parseGenericEventLine(
      JSON.stringify({ id: "exact-min", ts: -8_640_000_000_000_000, kind: "goal_update", goal: "Min boundary" }),
      2,
    );
    expect(exactMax?.ts).toBe(8_640_000_000_000_000);
    expect(exactMin?.ts).toBe(-8_640_000_000_000_000);

    // End-to-end GenericJsonlAdapter.readHistory + SharedStreamSession with from_now cutoff.
    const dir = createFixtureDir();
    const jsonlPath = join(dir, "out-of-range.jsonl");
    writeFileSync(
      jsonlPath,
      [
        JSON.stringify({ id: "jsonl-future-1e20", ts: 1e20, kind: "message", role: "assistant", text: "Spoofed future" }),
        JSON.stringify({ id: "jsonl-past-neg-1e20", ts: -1e20, kind: "message", role: "assistant", text: "Spoofed past" }),
        JSON.stringify({ id: "jsonl-live-ok", ts: now + 500, kind: "message", role: "assistant", text: "Valid live note" }),
      ].join("\n") + "\n",
      "utf8",
    );

    const adapter = new GenericJsonlAdapter({ filePath: jsonlPath });
    const [desc] = await adapter.discoverSessions();
    const history = await adapter.readHistory(desc!);
    expect(history).toHaveLength(3);
    expect(Number.isNaN(history[0]!.ts)).toBe(true);
    expect(Number.isNaN(history[1]!.ts)).toBe(true);
    expect(history[2]!.ts).toBe(now + 500);

    const fromNowSession = new SharedStreamSession({
      publisher: { kind: "custom", sessionId: "generic-oor-from-now" },
      scope: fromNowScope,
      clock: () => now,
    });
    expect(fromNowSession.previewEvent(history[0]!)).toEqual({ status: "dropped", reason: "invalid_timestamp" });
    expect(fromNowSession.ingest(history[0]!)).toEqual({ status: "dropped", reason: "invalid_timestamp" });
    expect(fromNowSession.previewEvent(history[1]!)).toEqual({ status: "dropped", reason: "invalid_timestamp" });
    expect(fromNowSession.ingest(history[1]!)).toEqual({ status: "dropped", reason: "invalid_timestamp" });
    const batchResults = fromNowSession.ingestBatch(history);
    expect(batchResults).toHaveLength(1);
    expect(batchResults[0]!.status).toBe("emitted");
    expect(fromNowSession.getHostPreviewEvents().map((e) => e.id)).toEqual(["jsonl-live-ok"]);

    // Under cutoff mode "all", out-of-range generic events are rejected by ingest with invalid_timestamp
    // while valid events emit and render cleanly in renderMarkdownContext().
    const allSession = new SharedStreamSession({
      publisher: { kind: "custom", sessionId: "generic-oor-all" },
      scope: { kind: "session", cutoff: { mode: "all" } },
      clock: () => now,
    });
    for (const ev of parsedOutOfRange) {
      expect(allSession.ingest(ev)).toEqual({ status: "dropped", reason: "invalid_timestamp" });
    }
    expect(allSession.ingest(history[2]!).status).toBe("emitted");

    let markdown = "";
    expect(() => {
      markdown = allSession.renderMarkdownContext();
    }).not.toThrow();
    expect(markdown).not.toContain("Out-of-range payload");
    expect(markdown).toContain("- [22:13:20] **assistant**: Valid live note");
  });

  test("31. RedactionPipeline and HTTP /api/host/ingest-batch normalize/reject invalid rawEvent.ts so strings/objects/out-of-range values never leak to guests", async () => {
    const syntheticApiKey = "sk-proj-syntheticTsLeakKey1234567890";
    const syntheticEnvSecret = "SYNTHETIC_TS_ENV_SECRET_999";
    const syntheticNestedMarker = "SYNTHETIC_OBJECT_TS_LEAK_MARKER";

    // Direct RedactionPipeline.project normalizes invalid rawEvent.ts to NaN so direct callers
    // never leak strings, objects, arrays, or out-of-range values through `ts`.
    const directPipeline = new RedactionPipeline({ envLiterals: [syntheticEnvSecret] });
    const invalidEvents: RawAgentEvent[] = [
      {
        id: "ts-goal-str",
        ts: `${syntheticApiKey} ${syntheticEnvSecret}` as unknown as number,
        kind: "goal_update",
        goal: "Goal with string ts",
      },
      {
        id: "ts-tool-obj",
        ts: { secret: syntheticNestedMarker, raw: syntheticApiKey } as unknown as number,
        kind: "tool_call",
        toolName: "Read",
        summary: "Tool with object ts",
      },
      {
        id: "ts-fc-arr",
        ts: [syntheticNestedMarker] as unknown as number,
        kind: "file_change",
        filePath: "src/app.ts",
        changeType: "modify",
      },
      {
        id: "ts-msg-oor",
        ts: 1e20,
        kind: "message",
        role: "assistant",
        text: "Message with out-of-range ts",
      },
      {
        id: "ts-sub-null",
        ts: null as unknown as number,
        kind: "subagent_event",
        parentEventId: "ts-goal-str",
        childId: "child-ts-1",
        title: "Subagent with null ts",
        status: "done",
      },
    ];
    for (const ev of invalidEvents) {
      const projected = directPipeline.project(ev, 1, DEFAULT_DISCLOSURE_CONFIG);
      expect(projected.status).toBe("emitted");
      if (projected.status !== "emitted") throw new Error("Expected emitted projected event");
      expect(typeof projected.event.ts).toBe("number");
      expect(Number.isNaN(projected.event.ts)).toBe(true);
      const serialized = JSON.stringify(projected.event);
      expect(serialized).not.toContain(syntheticApiKey);
      expect(serialized).not.toContain(syntheticEnvSecret);
      expect(serialized).not.toContain(syntheticNestedMarker);
    }

    const session = new SharedStreamSession({
      publisher: { kind: "custom", sessionId: "ts-normalization-batch" },
      scope: { kind: "session", cutoff: { mode: "all" } },
      admissionMode: "auto",
      envLiterals: [syntheticEnvSecret],
      clock: () => 1_700_000_000_000,
    });

    const hostToken = "synthetic-host-token-ts-test";
    const sidecar = new PeekfeedSidecarServer({ session, hostToken });
    const { localUrl } = await sidecar.start();
    try {
      const knockRes = await fetch(`${localUrl}/api/knock`, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ name: "guest-ts-check" }),
      });
      expect(knockRes.status).toBe(201);
      const knockBody = (await knockRes.json()) as { guestId: string; guestToken: string };
      expect(knockBody.guestToken).toBeTruthy();

      const validTs = 1_700_000_000_500;
      const batchPayload = {
        events: [
          ...invalidEvents,
          {
            id: "ts-valid-msg",
            ts: validTs,
            kind: "message",
            role: "assistant",
            text: "Message with valid ts",
          },
        ],
      };

      // HTTP /api/host/ingest-batch strictly rejects batches containing invalid ts with HTTP 400.
      const invalidIngestRes = await fetch(`${localUrl}/api/host/ingest-batch`, {
        method: "POST",
        headers: {
          "content-type": "application/json",
          authorization: `Bearer ${hostToken}`,
        },
        body: JSON.stringify(batchPayload),
      });
      expect(invalidIngestRes.status).toBe(400);

      // Valid event batch still succeeds cleanly.
      const validIngestRes = await fetch(`${localUrl}/api/host/ingest-batch`, {
        method: "POST",
        headers: {
          "content-type": "application/json",
          authorization: `Bearer ${hostToken}`,
        },
        body: JSON.stringify({
          events: [
            {
              id: "ts-valid-msg",
              ts: validTs,
              kind: "message",
              role: "assistant",
              text: "Message with valid ts",
            },
          ],
        }),
      });
      expect(validIngestRes.status).toBe(200);

      // Inspect HTTP guest-visible JSON payload directly: zero raw string/object/secret leaks in `ts`.
      const eventsRes = await fetch(`${localUrl}/api/stream/events`, {
        headers: { authorization: `Bearer ${knockBody.guestToken}` },
      });
      expect(eventsRes.status).toBe(200);
      const eventsText = await eventsRes.text();
      expect(eventsText).not.toContain(syntheticApiKey);
      expect(eventsText).not.toContain(syntheticEnvSecret);
      expect(eventsText).not.toContain(syntheticNestedMarker);

      const eventsBody = JSON.parse(eventsText) as { events: Array<{ id: string; ts: unknown }> };
      expect(eventsBody.events).toHaveLength(1);
      expect(eventsBody.events[0]!.ts).toBe(validTs);

      const md = session.renderMarkdownContext();
      expect(md).not.toContain(syntheticApiKey);
      expect(md).not.toContain(syntheticNestedMarker);
    } finally {
      await sidecar.close();
    }
  });

  test("32. Win32 drift guard, scope, and blocklist reject UNC/device inputs and UNC-targeting symlinks (including anchors) with zero unsafe FS/network lookups", () => {
    const winFs = createSyntheticWin32HandleFs({
      reparsePoints: new Map([
        ["C:\\ws\\net-link", "\\\\server\\share\\remote-dir"],
        ["C:\\ws\\hop1", "C:\\ws\\hop2"],
        ["C:\\ws\\hop2", "\\\\?\\UNC\\server\\share\\remote-dir"],
        ["C:\\ws\\local-link", "C:\\ws\\real-sub"],
      ]),
    });
    const calls = winFs.calls;
    const resetCalls = winFs.resetCalls;
    const assertNoUnsafeFsCalls = (label: string): void => {
      expect(winFs.pathnameCalls, `pathname FS call during ${label}`).toEqual([]);
      expect(winFs.openHandles.size, `leaked Win32 handle during ${label}`).toBe(0);
      for (const call of calls) {
        const lower = call.toLowerCase();
        expect(
          lower.includes("server") ||
            lower.includes("pipe") ||
            lower.includes("globalroot") ||
            lower.includes("\\\\?\\unc") ||
            lower.includes("//?/unc"),
          `unsafe Win32 FS call during ${label}: ${call}`,
        ).toBe(false);
      }
    };

    const winFsOps = winFs.fsOps;
    const winOpts = { platform: "win32" as const, fsOps: winFsOps };

    // A. Drift guard: direct UNC/device paths across filePath, context, and attachment sourcePath perform ZERO FS calls.
    const unsafeWinPaths = [
      "\\\\server\\share\\file.ts",
      "//server/share/file.ts",
      "/\\server\\share\\file.ts",
      "\\/server/share/file.ts",
      "\\\\?\\UNC\\server\\share\\file.ts",
      "\\\\.\\UNC\\server\\share\\file.ts",
      "\\\\?\\GLOBALROOT\\Device\\Mup\\server\\share\\file.ts",
      "\\\\.\\pipe\\peekfeed-synthetic",
      "\\rooted\\file.ts",
      "C:relative\\file.ts",
    ];

    for (const unsafePath of unsafeWinPaths) {
      resetCalls();
      const fcEv: RawAgentEvent = {
        id: "win-drift-fc",
        ts: 100,
        kind: "file_change",
        filePath: unsafePath,
        changeType: "modify",
      };
      expect(verifyEventWorkspaceContainment(fcEv, "C:\\ws", winOpts)).toEqual({
        allowed: false,
        reason: "workspace_drift",
        offendingPath: unsafePath,
      });
      expect(calls).toEqual([]);

      const attEv: RawMessageEvent = {
        id: "win-drift-att",
        ts: 101,
        kind: "message",
        role: "assistant",
        text: "Attachment check",
        attachments: [
          {
            id: "a1",
            name: "img.png",
            mimeType: "image/png",
            kind: "image",
            sourcePath: unsafePath,
          },
        ],
      };
      expect(verifyEventWorkspaceContainment(attEv, "C:\\ws", winOpts)).toEqual({
        allowed: false,
        reason: "workspace_drift",
        offendingPath: unsafePath,
      });
      expect(calls).toEqual([]);
    }

    // Drift guard: local path traversing a UNC-targeting symlink (direct or 2-hop, including attachment sourcePath)
    // fails closed without calling realpathSync on the symlink or touching the UNC target.
    for (const symEvent of [
      {
        id: "win-drift-netlink-fc",
        ts: 102,
        kind: "file_change" as const,
        filePath: "C:\\ws\\net-link\\file.ts",
        changeType: "modify" as const,
      },
      {
        id: "win-drift-hop-att",
        ts: 103,
        kind: "message" as const,
        role: "assistant" as const,
        text: "Attachment via hop symlink",
        attachments: [
          {
            id: "a2",
            name: "shot.png",
            mimeType: "image/png",
            kind: "image" as const,
            sourcePath: "hop1\\shot.png",
          },
        ],
      },
    ]) {
      resetCalls();
      expect(verifyEventWorkspaceContainment(symEvent, "C:\\ws", winOpts).allowed).toBe(false);
      assertNoUnsafeFsCalls("drift-guard symlink-to-UNC");
    }

    // Non-vacuous drift guard control: legitimate local Win32 path passes containment.
    resetCalls();
    expect(
      verifyEventWorkspaceContainment(
        {
          id: "win-drift-ok",
          ts: 104,
          kind: "file_change",
          filePath: "C:\\ws\\src\\app.ts",
          changeType: "modify",
        },
        "C:\\ws",
        winOpts,
      ),
    ).toEqual({ allowed: true });
    expect(calls.length).toBeGreaterThan(0);

    // B. Scope: drive-letter paths traversing a UNC-targeting symlink never invoke realpathSync on the full path or link.
    resetCalls();
    expect(isPathWithin("C:\\ws\\net-link\\app.ts", "C:\\ws", undefined, "C:\\ws", winOpts)).toBe(false);
    assertNoUnsafeFsCalls("scope direct net-link");

    resetCalls();
    expect(isPathWithin("C:\\ws\\hop1\\app.ts", "C:\\ws", undefined, "C:\\ws", winOpts)).toBe(false);
    assertNoUnsafeFsCalls("scope chained hop1->hop2->UNC");

    resetCalls();
    expect(isPathWithin("app.ts", "C:\\ws\\net-link", "C:\\ws\\net-link", "C:\\ws", winOpts)).toBe(false);
    assertNoUnsafeFsCalls("scope baseDir net-link");

    resetCalls();
    expect(isPathWithin("C:\\ws\\src\\app.ts", "C:\\ws", undefined, "C:\\ws", winOpts)).toBe(true);
    expect(calls.length).toBeGreaterThan(0);

    // C. Blocklist: local-looking event-derived anchor containing a UNC-targeting symlink fails closed
    // before any canonicalization can trigger SMB lookups.
    const winBlocklist = new PathSourceBlocklist({
      workspaceRoot: "C:\\ws",
      extraDenyPatterns: ["private/**"],
      platform: "win32",
      fsOps: winFsOps,
    });

    resetCalls();
    expect(winBlocklist.isBlockedPath("readme.md", "C:\\ws\\net-link")).toBe(true);
    assertNoUnsafeFsCalls("blocklist anchor C:\\ws\\net-link");

    resetCalls();
    expect(winBlocklist.isBlockedPath("readme.md", "net-link")).toBe(true);
    assertNoUnsafeFsCalls("blocklist relative anchor net-link");

    resetCalls();
    expect(winBlocklist.isBlockedPath("C:\\ws\\src\\app.ts", "C:\\ws\\hop1")).toBe(true);
    assertNoUnsafeFsCalls("blocklist chained anchor C:\\ws\\hop1");

    resetCalls();
    expect(
      winBlocklist.checkEvent({
        id: "win-bl-anchor-ev",
        ts: 105,
        kind: "file_change",
        filePath: "readme.md",
        changeType: "modify",
        context: { repoPath: "C:\\ws\\net-link" },
      }),
    ).toEqual({ blocked: true, reason: "blocked_path" });
    assertNoUnsafeFsCalls("blocklist checkEvent anchor net-link");

    // Non-vacuous blocklist control: local symlink to local directory stays allowed without unsafe calls.
    resetCalls();
    expect(winBlocklist.isBlockedPath("readme.md", "C:\\ws\\local-link")).toBe(false);
    assertNoUnsafeFsCalls("blocklist local-link control");
  });

  test("33. missing POSIX project accepts mixed single-slash and double-slash spellings in both directions while retaining canonical containment", () => {
    if (process.platform === "win32") {
      return;
    }

    const ws = createFixtureDir();
    const outside = createFixtureDir();
    const outsideSub = join(outside, "sub");
    mkdirSync(outsideSub, { recursive: true });
    symlinkSync(outside, join(ws, "ext-link"));
    symlinkSync(outsideSub, join(ws, "ext-sub-link"));

    const missingProj = join(ws, "future-proj");
    const dblMissingProj = `/${missingProj}`;
    const singleFile = join(missingProj, "src", "app.ts");
    const dblFile = `/${singleFile}`;

    expect(dblMissingProj.startsWith("//")).toBe(true);
    expect(dblFile.startsWith("//")).toBe(true);

    // Direction 1: `//proj` filter vs `/proj/file` (with and without workspaceRoot).
    expect(isPathWithin(singleFile, dblMissingProj, undefined, ws)).toBe(true);
    expect(isPathWithin(singleFile, dblMissingProj)).toBe(true);
    expect(isPathWithin("src/app.ts", dblMissingProj, missingProj, ws)).toBe(true);
    expect(isPathWithin("src/app.ts", dblMissingProj, missingProj)).toBe(true);
    expect(isPathWithin("/missing-root-proj/file.ts", "//missing-root-proj")).toBe(true);

    // Direction 2: `/proj` filter vs `//proj/file` (with and without workspaceRoot).
    expect(isPathWithin(dblFile, missingProj, undefined, ws)).toBe(true);
    expect(isPathWithin(dblFile, missingProj)).toBe(true);
    expect(isPathWithin("src/app.ts", missingProj, dblMissingProj, ws)).toBe(true);
    expect(isPathWithin("src/app.ts", missingProj, dblMissingProj)).toBe(true);
    expect(isPathWithin("//missing-root-proj/file.ts", "/missing-root-proj")).toBe(true);

    // Canonical symlink containment is still strictly enforced for missing projects in both directions.
    const escapingProj = join(ws, "ext-link", "future-proj");
    const dblEscapingProj = `/${escapingProj}`;
    const escapingFile = join(escapingProj, "src", "app.ts");
    const dblEscapingFile = `/${escapingFile}`;
    expect(isPathWithin(escapingFile, dblEscapingProj, undefined, ws)).toBe(false);
    expect(isPathWithin(dblEscapingFile, escapingProj, undefined, ws)).toBe(false);

    const dotDotEscapeFile = `${ws}/ext-sub-link/../future-proj/src/app.ts`;
    const dblDotDotEscapeFile = `/${dotDotEscapeFile}`;
    expect(dotDotEscapeFile).toContain("/ext-sub-link/../");
    expect(isPathWithin(dblDotDotEscapeFile, missingProj, undefined, ws)).toBe(false);
    expect(isPathWithin(dotDotEscapeFile, dblMissingProj, undefined, ws)).toBe(false);

    // Backslash UNC spelling against a missing POSIX project still fails closed.
    expect(isPathWithin(`\\\\${singleFile.slice(1).replaceAll("/", "\\")}`, missingProj, undefined, ws)).toBe(false);

    // End-to-end SharedStreamSession (previewEvent + ingest) in both directions.
    const dblScope: StreamScope = {
      kind: "project",
      cutoff: { mode: "all" },
      filter: { repoPath: dblMissingProj },
    };
    const singleScope: StreamScope = {
      kind: "project",
      cutoff: { mode: "all" },
      filter: { repoPath: missingProj },
    };

    const singleEv: RawAgentEvent = {
      id: "missing-mixed-1",
      ts: 100,
      kind: "file_change",
      filePath: singleFile,
      changeType: "create",
    };
    const dblEv: RawAgentEvent = {
      id: "missing-mixed-2",
      ts: 101,
      kind: "file_change",
      filePath: dblFile,
      changeType: "create",
    };

    const dblSession = new SharedStreamSession({
      publisher: { kind: "custom", sessionId: "missing-proj-dbl-filter" },
      scope: dblScope,
      workspaceRoot: ws,
      clock: () => 1_000,
    });
    expect(dblSession.previewEvent(singleEv).status).toBe("emitted");
    expect(dblSession.ingest(singleEv).status).toBe("emitted");

    const singleSession = new SharedStreamSession({
      publisher: { kind: "custom", sessionId: "missing-proj-single-filter" },
      scope: singleScope,
      workspaceRoot: ws,
      clock: () => 1_000,
    });
    expect(singleSession.previewEvent(dblEv).status).toBe("emitted");
    expect(singleSession.ingest(dblEv).status).toBe("emitted");
  });

  test("34. command tokens exceeding component length limits (ENAMETOOLONG) do not drop benign commands while keeping lexical denies and relative symlink detection intact", () => {
    if (process.platform === "win32") {
      return;
    }

    const ws = createFixtureDir();
    const srcDir = join(ws, "src");
    const privateDir = join(ws, "private");
    mkdirSync(srcDir, { recursive: true });
    mkdirSync(privateDir, { recursive: true });
    writeFileSync(join(ws, ".env"), "DUMMY_TOKEN=synthetic_value\n", "utf8");
    writeFileSync(join(privateDir, "secret.txt"), "synthetic_private\n", "utf8");
    writeFileSync(join(srcDir, "ok.ts"), "export const ok = true;\n", "utf8");

    // Real relative symlinks to denied targets and a benign directory.
    symlinkSync(".env", join(ws, "env-alias"));
    symlinkSync("private", join(ws, "priv-dir-alias"));
    symlinkSync("src", join(ws, "src-alias"));

    const blocklist = new PathSourceBlocklist({
      workspaceRoot: ws,
      extraDenyPatterns: ["private/**"],
    });
    const pipeline = new RedactionPipeline({
      workspaceRoot: ws,
      blocklist: { extraDenyPatterns: ["private/**"] },
    });

    const longLiteral = "x".repeat(300);

    // 1. Benign commands with 300-char unquoted, quoted, and key=value literal arguments are emitted.
    const benignCommands = [
      `printf '%s\\n' ${longLiteral}`,
      `printf '%s\\n' "${longLiteral}"`,
      `PAYLOAD=${longLiteral} echo done`,
      `ls src-alias/${longLiteral}`,
    ];
    for (const [idx, cmd] of benignCommands.entries()) {
      expect(blocklist.containsBlockedPathReference(cmd)).toBe(false);
      const res = pipeline.project(
        {
          id: `long-lit-ok-${idx}`,
          ts: 100 + idx,
          kind: "tool_call",
          toolName: "Bash",
          summary: "Run printf with long literal",
          command: cmd,
        },
        idx + 1,
        DEFAULT_DISCLOSURE_CONFIG,
      );
      expect(res.status).toBe("emitted");
    }

    // 2. Real relative symlink to a denied target alongside the 300-char literal MUST still be blocked.
    const blockedCommands = [
      `printf '%s\\n' "${longLiteral}" && cat env-alias`,
      `ARG=${longLiteral} cat env-alias`,
      `cat priv-dir-alias/${longLiteral}`,
      `printf '%s\\n' "${longLiteral}/.env"`,
      `printf '%s\\n' ".env.${longLiteral}"`,
    ];
    for (const [idx, cmd] of blockedCommands.entries()) {
      expect(blocklist.containsBlockedPathReference(cmd)).toBe(true);
      const res = pipeline.project(
        {
          id: `long-lit-blocked-${idx}`,
          ts: 200 + idx,
          kind: "tool_call",
          toolName: "Bash",
          summary: "Blocked command with long literal",
          command: cmd,
        },
        idx + 1,
        DEFAULT_DISCLOSURE_CONFIG,
      );
      expect(res).toEqual({ status: "dropped", reason: "blocked_path" });
    }

    // 3. Structured path fields (non-command-token) STILL fail closed on ENAMETOOLONG.
    expect(
      pipeline.project(
        {
          id: "structured-long-fc",
          ts: 300,
          kind: "file_change",
          filePath: longLiteral,
          changeType: "modify",
        },
        1,
        DEFAULT_DISCLOSURE_CONFIG,
      ),
    ).toEqual({ status: "dropped", reason: "blocked_path" });
  });

  test("35. subagent projected IDs cannot collide with publisher-supplied id_* IDs and expanding one track never leaks another", () => {
    const pipeline = new RedactionPipeline({ workspaceRoot: "/work/demo-repo" });
    const collapsedDisclosure = { ...DEFAULT_DISCLOSURE_CONFIG, includeSubagentLogs: false };

    // Child A has a sensitive raw ID (PII email) that projects to an opaque `id_<12-hex>` ID.
    const rawChildA = "worker-alice@example.test";
    const initialA = pipeline.project(
      {
        id: "evt-sub-a-0",
        ts: 100,
        kind: "subagent_event",
        parentEventId: "parent-evt-1",
        childId: rawChildA,
        title: "Sensitive Child",
        status: "running",
        rawTranscript: "CHILD_A_PRIVATE_TRANSCRIPT",
        rawToolLog: "CHILD_A_PRIVATE_TOOL_LOG",
      },
      1,
      collapsedDisclosure,
    );
    expect(initialA.status).toBe("emitted");
    if (initialA.status !== "emitted" || initialA.event.kind !== "subagent_summary") {
      throw new Error("Expected emitted subagent_summary for child A");
    }
    const projectedA = initialA.event.payload.childId;
    expect(projectedA).toMatch(/^\[REDACTED:EMAIL\]-id[0-9a-f]{8}$/);

    // Child B's publisher-supplied raw ID is literally Child A's projected opaque ID (`id_<12-hex>`),
    // which previously collided in `sanitizeIdentifier` and `isTrackExpanded`.
    const rawChildB = projectedA;
    const initialB = pipeline.project(
      {
        id: "evt-sub-b-0",
        ts: 101,
        kind: "subagent_event",
        parentEventId: "parent-evt-1",
        childId: rawChildB,
        title: "Colliding Prefix Child",
        status: "running",
        rawTranscript: "CHILD_B_PRIVATE_TRANSCRIPT",
        rawToolLog: "CHILD_B_PRIVATE_TOOL_LOG",
      },
      2,
      collapsedDisclosure,
    );
    expect(initialB.status).toBe("emitted");
    if (initialB.status !== "emitted" || initialB.event.kind !== "subagent_summary") {
      throw new Error("Expected emitted subagent_summary for child B");
    }
    const projectedB = initialB.event.payload.childId;

    // Child C's raw ID matches Child B's escaped projected ID (`id__<12-hex>`) to verify bijective escaping.
    const rawChildC = projectedB;
    const initialC = pipeline.project(
      {
        id: "evt-sub-c-0",
        ts: 102,
        kind: "subagent_event",
        parentEventId: "parent-evt-1",
        childId: rawChildC,
        title: "Double Escaped Child",
        status: "running",
        rawTranscript: "CHILD_C_PRIVATE_TRANSCRIPT",
        rawToolLog: "CHILD_C_PRIVATE_TOOL_LOG",
      },
      3,
      collapsedDisclosure,
    );
    expect(initialC.status).toBe("emitted");
    if (initialC.status !== "emitted" || initialC.event.kind !== "subagent_summary") {
      throw new Error("Expected emitted subagent_summary for child C");
    }
    const projectedC = initialC.event.payload.childId;

    // All three projected IDs MUST be distinct.
    expect(projectedB).not.toBe(projectedA);
    expect(projectedC).not.toBe(projectedA);
    expect(projectedC).not.toBe(projectedB);

    const projectChild = (
      rawChildId: string,
      transcript: string,
      expanded: ReadonlySet<string>,
    ) => {
      const res = pipeline.project(
        {
          id: `evt-${rawChildId}`,
          ts: 200,
          kind: "subagent_event",
          parentEventId: "parent-evt-1",
          childId: rawChildId,
          title: "Worker",
          status: "done",
          rawTranscript: transcript,
          rawToolLog: `tool:${transcript}`,
        },
        10,
        collapsedDisclosure,
        { expandedSubagentIds: expanded },
      );
      if (res.status !== "emitted" || res.event.kind !== "subagent_summary") {
        throw new Error("Expected emitted subagent_summary");
      }
      return res.event.payload;
    };

    // Expanding ONLY Child A exposes Child A and leaves Child B (whose rawChildId === projectedA!) and Child C collapsed.
    const expandedOnlyA = new Set([projectedA]);
    const aWhenAExpanded = projectChild(rawChildA, "CHILD_A_SECRET", expandedOnlyA);
    const bWhenAExpanded = projectChild(rawChildB, "CHILD_B_SECRET", expandedOnlyA);
    const cWhenAExpanded = projectChild(rawChildC, "CHILD_C_SECRET", expandedOnlyA);
    expect(aWhenAExpanded.logsHidden).toBe(false);
    expect(aWhenAExpanded.transcript).toBe("CHILD_A_SECRET");
    expect(bWhenAExpanded.logsHidden).toBe(true);
    expect(bWhenAExpanded.transcript).toBeUndefined();
    expect(bWhenAExpanded.toolLog).toBeUndefined();
    expect(cWhenAExpanded.logsHidden).toBe(true);
    expect(cWhenAExpanded.transcript).toBeUndefined();

    // Expanding ONLY Child B exposes Child B and leaves Child A and Child C (whose rawChildId === projectedB!) collapsed.
    const expandedOnlyB = new Set([projectedB]);
    const aWhenBExpanded = projectChild(rawChildA, "CHILD_A_SECRET", expandedOnlyB);
    const bWhenBExpanded = projectChild(rawChildB, "CHILD_B_SECRET", expandedOnlyB);
    const cWhenBExpanded = projectChild(rawChildC, "CHILD_C_SECRET", expandedOnlyB);
    expect(bWhenBExpanded.logsHidden).toBe(false);
    expect(bWhenBExpanded.transcript).toBe("CHILD_B_SECRET");
    expect(aWhenBExpanded.logsHidden).toBe(true);
    expect(aWhenBExpanded.transcript).toBeUndefined();
    expect(aWhenBExpanded.toolLog).toBeUndefined();
    expect(cWhenBExpanded.logsHidden).toBe(true);
    expect(cWhenBExpanded.transcript).toBeUndefined();

    // End-to-end SharedStreamSession check: both tracks remain distinct in SubagentTracker and expand independently.
    const session = new SharedStreamSession({
      publisher: { kind: "custom", sessionId: "subagent-id-collision-isolation" },
      scope: { kind: "session", cutoff: { mode: "all" } },
      disclosure: { redactPii: true, includeSubagentLogs: false },
      clock: () => 1_000,
    });
    const sessA1 = session.ingest({
      id: "sess-a-1",
      ts: 1_000,
      kind: "subagent_event",
      parentEventId: "sess-parent",
      childId: rawChildA,
      title: "Session Child A",
      status: "running",
    });
    if (sessA1.status !== "emitted" || sessA1.event.kind !== "subagent_summary") {
      throw new Error("Expected emitted session child A");
    }
    const sessProjA = sessA1.event.payload.childId;
    const sessB1 = session.ingest({
      id: "sess-b-1",
      ts: 1_010,
      kind: "subagent_event",
      parentEventId: "sess-parent",
      childId: sessProjA, // raw ID collides with Child A's projected opaque ID
      title: "Session Child B",
      status: "running",
    });
    if (sessB1.status !== "emitted" || sessB1.event.kind !== "subagent_summary") {
      throw new Error("Expected emitted session child B");
    }
    const sessProjB = sessB1.event.payload.childId;
    expect(sessProjB).not.toBe(sessProjA);

    session.expandSubagent(sessProjA);
    const sessB2 = session.ingest({
      id: "sess-b-2",
      ts: 1_020,
      kind: "subagent_event",
      parentEventId: "sess-parent",
      childId: sessProjA,
      title: "Session Child B",
      status: "done",
      rawTranscript: "SESSION_CHILD_B_SHOULD_STAY_HIDDEN",
    });
    if (sessB2.status !== "emitted" || sessB2.event.kind !== "subagent_summary") {
      throw new Error("Expected emitted session child B done");
    }
    expect(sessB2.event.payload.logsHidden).toBe(true);
    expect(sessB2.event.payload.transcript).toBeUndefined();
    expect(session.getHostPreviewStatus().subagents).toHaveLength(2);
  });

  test("36. blocklist path walk bounds path length and component count, failing closed quickly on thousands of '..' components", () => {
    const calledPaths: string[] = [];
    const spyFsOps = {
      lstatSync: (p: string) => {
        calledPaths.push(`lstat:${p}`);
        return { isSymbolicLink: () => false };
      },
      readlinkSync: (p: string) => {
        calledPaths.push(`readlink:${p}`);
        throw new Error("unexpected readlinkSync");
      },
      realpathSync: (p: string) => {
        calledPaths.push(`realpath:${p}`);
        return p;
      },
    };

    const unanchoredBlocklist = new PathSourceBlocklist({
      fsOps: spyFsOps,
      platform: "linux",
    });
    const posixBlocklist = new PathSourceBlocklist({
      workspaceRoot: "/work/demo",
      fsOps: spyFsOps,
      platform: "linux",
    });

    // 1. Long POSIX path with 5,000 repeated `..` components (> path length & component bounds) fails closed immediately.
    const hugeDotDotPath = `/${"../".repeat(5_000)}ok.txt`;
    calledPaths.length = 0;
    const startHuge = performance.now();
    expect(unanchoredBlocklist.isBlockedPath(hugeDotDotPath)).toBe(true);
    const elapsedHugeMs = performance.now() - startHuge;
    expect(calledPaths).toEqual([]);
    expect(elapsedHugeMs).toBeLessThan(200);

    // 2. Under-4096-char path with 400 repeated `..` components (> component bound) also fails closed with 0 FS calls.
    const manyDotDotPath = `/${"../".repeat(400)}ok.txt`;
    expect(manyDotDotPath.length).toBeLessThan(4096);
    calledPaths.length = 0;
    expect(unanchoredBlocklist.isBlockedPath(manyDotDotPath)).toBe(true);
    expect(calledPaths).toEqual([]);

    // 3. Relative path with thousands of `..` components anchored to workspaceRoot fails closed via pipeline with zero target FS calls.
    const pipeline = new RedactionPipeline({
      workspaceRoot: "/work/demo",
      blocklist: { fsOps: spyFsOps, platform: "linux" },
    });
    calledPaths.length = 0;
    const projRes = pipeline.project(
      {
        id: "dos-dotdot-fc",
        ts: 100,
        kind: "file_change",
        filePath: `${"../".repeat(3_000)}ok.txt`,
        changeType: "modify",
      },
      1,
      DEFAULT_DISCLOSURE_CONFIG,
    );
    expect(projRes).toEqual({ status: "dropped", reason: "blocked_path" });
    expect(calledPaths.filter((entry) => entry.includes(".."))).toEqual([]);
    expect(calledPaths.length).toBeLessThan(10);

    // 4. Symlink bomb expanding beyond component budget fails closed with bounded FS calls.
    let bombCalls = 0;
    const bombBlocklist = new PathSourceBlocklist({
      workspaceRoot: "/work/demo",
      platform: "linux",
      fsOps: {
        lstatSync: (p: string) => {
          bombCalls += 1;
          return { isSymbolicLink: () => p === "/work/demo/bomb" };
        },
        readlinkSync: () => `${"../".repeat(300)}ok.txt`,
        realpathSync: (p: string) => p,
      },
    });
    expect(bombBlocklist.isBlockedPath("/work/demo/bomb")).toBe(true);
    expect(bombCalls).toBeLessThan(20);

    // 5. Win32 long repeated `..` path fails closed quickly with 0 target FS calls.
    const winFs = createSyntheticWin32HandleFs();
    const winCalledPaths = winFs.calls;
    const winBlocklist = new PathSourceBlocklist({
      workspaceRoot: "C:\\work\\demo",
      platform: "win32",
      fsOps: winFs.fsOps,
    });
    const startWin = performance.now();
    expect(winBlocklist.isBlockedPath(`C:\\${"..\\".repeat(5_000)}ok.txt`)).toBe(true);
    expect(performance.now() - startWin).toBeLessThan(200);
    expect(winCalledPaths.filter((entry) => entry.includes(".."))).toEqual([]);
    expect(winCalledPaths.length).toBeLessThan(10);
    expect(winFs.pathnameCalls).toEqual([]);
    expect(winFs.openHandles.size).toBe(0);

    // 6. Positive control: normal path and short bounded `..` traversal stay allowed.
    expect(posixBlocklist.isBlockedPath("/work/demo/src/sub/../ok.txt")).toBe(false);
    expect(winBlocklist.isBlockedPath("C:\\work\\demo\\src\\sub\\..\\ok.txt")).toBe(false);
  });

  test("37. overlong benign non-path command literals (5,000+ chars) are allowed with workspaceRoot while overlong paths, repeated '..', and sensitive tokens stay blocked", () => {
    if (process.platform === "win32") {
      return;
    }

    const ws = createFixtureDir();
    const privateDir = join(ws, "private");
    mkdirSync(privateDir, { recursive: true });
    writeFileSync(join(ws, ".env"), "DUMMY_SECRET=synthetic_overlong_check\n", "utf8");
    writeFileSync(join(privateDir, "secret.txt"), "synthetic_private_data\n", "utf8");
    symlinkSync(".env", join(ws, "env-alias"));
    symlinkSync("private", join(ws, "priv-dir-alias"));

    const blocklist = new PathSourceBlocklist({
      workspaceRoot: ws,
      extraDenyPatterns: ["private/**"],
    });
    const pipeline = new RedactionPipeline({
      workspaceRoot: ws,
      blocklist: { extraDenyPatterns: ["private/**"] },
    });

    const literal5000 = "a".repeat(5_000);
    const literal4050 = "b".repeat(4_050);

    // 1. Benign 5,000-char (and >4096-anchored) non-path command arguments MUST be allowed.
    const benignCommands = [
      `echo ${literal5000}`,
      `echo "${literal5000}"`,
      `echo '${literal5000}'`,
      `echo ${literal4050}`,
      `PAYLOAD=${literal5000} echo done`,
      `printf '%s\\n' "${literal5000} ${literal4050}"`,
    ];
    for (const [idx, cmd] of benignCommands.entries()) {
      const start = performance.now();
      expect(blocklist.containsBlockedPathReference(cmd)).toBe(false);
      const res = pipeline.project(
        {
          id: `overlong-benign-${idx}`,
          ts: 100 + idx,
          kind: "tool_call",
          toolName: "Bash",
          summary: "Echo benign overlong literal",
          command: cmd,
        },
        idx + 1,
        DEFAULT_DISCLOSURE_CONFIG,
      );
      expect(performance.now() - start).toBeLessThan(200);
      expect(res.status).toBe("emitted");
    }

    // 2. Win32 workspaceRoot also allows benign 5,000-char non-path command literals cleanly.
    const winOverlongFs = createSyntheticWin32HandleFs();
    const winBlocklist = new PathSourceBlocklist({
      workspaceRoot: "C:\\work\\demo",
      platform: "win32",
      fsOps: winOverlongFs.fsOps,
    });
    expect(winBlocklist.containsBlockedPathReference(`echo ${literal5000}`)).toBe(false);
    expect(winBlocklist.containsBlockedPathReference(`echo C:\\${literal5000}`)).toBe(true);
    expect(winBlocklist.containsBlockedPathReference(`echo C:/${literal5000}`)).toBe(true);
    expect(winBlocklist.containsBlockedPathReference(`echo ${literal5000}\\ok.txt`)).toBe(true);
    expect(winBlocklist.containsBlockedPathReference(`echo ${"..\\".repeat(2_000)}ok.txt`)).toBe(true);

    // 3. Genuine overlong paths, repeated `..` traversals, tilde/drive paths, and sensitive tokens MUST stay blocked quickly.
    const blockedCommands = [
      `echo /${literal5000}`,
      `echo ${literal5000}/ok.txt`,
      `echo \\${literal5000}`,
      `echo ~${literal5000}`,
      `echo C:${literal5000}`,
      `echo ${"../".repeat(2_000)}ok.txt`,
      `echo ${"..".repeat(2_500)}`,
      `echo .env.${literal5000}`,
      `echo ${literal5000}.pem`,
      `echo ${literal5000}.key`,
      `echo ${literal5000} .env`,
      `echo ${literal5000} id_rsa`,
      `echo ${literal5000} env-alias`,
      `echo "${literal5000}/id_rsa"`,
      `cat priv-dir-alias/${literal5000}`,
      `echo "   env-alias   ${" ".repeat(5_000)}"`,
      `KEY=.env.${literal5000} echo hi`,
      `KEY=env-alias echo ${literal5000}`,
      `${literal5000}=id_rsa`,
    ];
    for (const [idx, cmd] of blockedCommands.entries()) {
      const start = performance.now();
      expect(blocklist.containsBlockedPathReference(cmd)).toBe(true);
      const res = pipeline.project(
        {
          id: `overlong-blocked-${idx}`,
          ts: 200 + idx,
          kind: "tool_call",
          toolName: "Bash",
          summary: "Blocked overlong path or sensitive token",
          command: cmd,
        },
        idx + 1,
        DEFAULT_DISCLOSURE_CONFIG,
      );
      expect(performance.now() - start).toBeLessThan(200);
      expect(res).toEqual({ status: "dropped", reason: "blocked_path" });
    }

    // 4. Symlinked denied basePath STILL blocks even a bare overlong non-path command literal.
    expect(blocklist.containsBlockedPathReference(literal5000, join(ws, "priv-dir-alias"))).toBe(true);

    // 5. Direct file-path checks and structured event path fields STILL fail closed on overlong inputs.
    expect(blocklist.isBlockedPath(literal5000)).toBe(true);
    expect(
      pipeline.project(
        {
          id: "overlong-structured-fc",
          ts: 300,
          kind: "file_change",
          filePath: literal5000,
          changeType: "modify",
        },
        1,
        DEFAULT_DISCLOSURE_CONFIG,
      ),
    ).toEqual({ status: "dropped", reason: "blocked_path" });
  });

  test("38. multiline child IDs are bijectively escaped and cannot bypass subagent track isolation", () => {
    const pipeline = new RedactionPipeline({ workspaceRoot: "/work/demo-repo" });
    const collapsedDisclosure = { ...DEFAULT_DISCLOSURE_CONFIG, includeSubagentLogs: false };

    const multilineCases = [
      {
        label: "LF + API key",
        rawChildA: "track-a\nsk-proj-syntheticMultilineKey1234567890",
        expectedPattern: /^track-a\n\[REDACTED:API_KEY\]-id[0-9a-f]{8}$/,
      },
      {
        label: "CRLF + email",
        rawChildA: "track-b\r\nalice@example.test",
        expectedPattern: /^track-b\r\n\[REDACTED:EMAIL\]-id[0-9a-f]{8}$/,
      },
      {
        label: "Unicode LS + API key",
        rawChildA: "track-c\u2028sk-proj-syntheticUnicodeKey1234567890",
        expectedPattern: /^track-c\u2028\[REDACTED:API_KEY\]-id[0-9a-f]{8}$/,
      },
    ];

    for (const tc of multilineCases) {
      const initialA = pipeline.project(
        {
          id: `ml-a-${tc.label}`,
          ts: 100,
          kind: "subagent_event",
          parentEventId: "ml-parent",
          childId: tc.rawChildA,
          title: "Multiline Child A",
          status: "running",
        },
        1,
        collapsedDisclosure,
      );
      expect(initialA.status).toBe("emitted");
      if (initialA.status !== "emitted" || initialA.event.kind !== "subagent_summary") {
        throw new Error("Expected emitted subagent_summary for multiline child A");
      }
      const projectedA = initialA.event.payload.childId;
      expect(projectedA).toMatch(tc.expectedPattern);

      // Child B's literal raw ID equals Child A's multiline projected ID.
      const rawChildB = projectedA;
      const initialB = pipeline.project(
        {
          id: `ml-b-${tc.label}`,
          ts: 101,
          kind: "subagent_event",
          parentEventId: "ml-parent",
          childId: rawChildB,
          title: "Multiline Child B",
          status: "running",
        },
        2,
        collapsedDisclosure,
      );
      expect(initialB.status).toBe("emitted");
      if (initialB.status !== "emitted" || initialB.event.kind !== "subagent_summary") {
        throw new Error("Expected emitted subagent_summary for multiline child B");
      }
      const projectedB = initialB.event.payload.childId;

      // Child C's literal raw ID equals Child B's escaped projected ID.
      const rawChildC = projectedB;
      const initialC = pipeline.project(
        {
          id: `ml-c-${tc.label}`,
          ts: 102,
          kind: "subagent_event",
          parentEventId: "ml-parent",
          childId: rawChildC,
          title: "Multiline Child C",
          status: "running",
        },
        3,
        collapsedDisclosure,
      );
      expect(initialC.status).toBe("emitted");
      if (initialC.status !== "emitted" || initialC.event.kind !== "subagent_summary") {
        throw new Error("Expected emitted subagent_summary for multiline child C");
      }
      const projectedC = initialC.event.payload.childId;

      expect(projectedB).not.toBe(projectedA);
      expect(projectedC).not.toBe(projectedA);
      expect(projectedC).not.toBe(projectedB);
      expect(projectedB).toMatch(/-id_[0-9a-f]{8}$/);
      expect(projectedC).toMatch(/-id__[0-9a-f]{8}$/);

      // Expanding Child A must expose ONLY Child A's transcript/tool log, never Child B's or Child C's.
      const expandedOnlyA = new Set([projectedA]);
      const checkIsolated = (rawId: string, marker: string) => {
        const res = pipeline.project(
          {
            id: `ml-done-${tc.label}-${marker}`,
            ts: 200,
            kind: "subagent_event",
            parentEventId: "ml-parent",
            childId: rawId,
            title: marker,
            status: "done",
            rawTranscript: `TRANSCRIPT_${marker}`,
            rawToolLog: `TOOLLOG_${marker}`,
          },
          10,
          collapsedDisclosure,
          { expandedSubagentIds: expandedOnlyA },
        );
        if (res.status !== "emitted" || res.event.kind !== "subagent_summary") {
          throw new Error("Expected emitted subagent_summary");
        }
        return res.event.payload;
      };

      const aDone = checkIsolated(tc.rawChildA, "A");
      const bDone = checkIsolated(rawChildB, "B");
      const cDone = checkIsolated(rawChildC, "C");
      expect(aDone.logsHidden).toBe(false);
      expect(aDone.transcript).toBe("TRANSCRIPT_A");
      expect(aDone.toolLog).toBe("TOOLLOG_A");
      expect(bDone.logsHidden).toBe(true);
      expect(bDone.transcript).toBeUndefined();
      expect(bDone.toolLog).toBeUndefined();
      expect(cDone.logsHidden).toBe(true);
      expect(cDone.transcript).toBeUndefined();
      expect(cDone.toolLog).toBeUndefined();
    }

    // End-to-end SharedStreamSession check with multiline child A (line break + secret) and colliding child B.
    const session = new SharedStreamSession({
      publisher: { kind: "custom", sessionId: "multiline-subagent-isolation" },
      scope: { kind: "session", cutoff: { mode: "all" } },
      disclosure: { redactPii: true, includeSubagentLogs: false },
      clock: () => 1_000,
    });
    const rawA = "worker-alpha\nsk-proj-syntheticSessionSecret1234567890";
    const startA = session.ingest({
      id: "ml-sess-a-1",
      ts: 1_000,
      kind: "subagent_event",
      parentEventId: "ml-sess-parent",
      childId: rawA,
      title: "Alpha",
      status: "running",
    });
    if (startA.status !== "emitted" || startA.event.kind !== "subagent_summary") {
      throw new Error("Expected emitted multiline child A");
    }
    const projA = startA.event.payload.childId;
    expect(projA).toMatch(/^worker-alpha\n\[REDACTED:API_KEY\]-id[0-9a-f]{8}$/);

    const startB = session.ingest({
      id: "ml-sess-b-1",
      ts: 1_010,
      kind: "subagent_event",
      parentEventId: "ml-sess-parent",
      childId: projA, // literally equals Child A's multiline projected ID
      title: "Beta",
      status: "running",
    });
    if (startB.status !== "emitted" || startB.event.kind !== "subagent_summary") {
      throw new Error("Expected emitted multiline child B");
    }
    const projB = startB.event.payload.childId;
    expect(projB).not.toBe(projA);
    expect(projB).toMatch(/-id_[0-9a-f]{8}$/);

    session.expandSubagent(projA);
    const doneA = session.ingest({
      id: "ml-sess-a-2",
      ts: 1_020,
      kind: "subagent_event",
      parentEventId: "ml-sess-parent",
      childId: rawA,
      title: "Alpha",
      status: "done",
      rawTranscript: "ALPHA_TRANSCRIPT_VISIBLE",
      rawToolLog: "ALPHA_TOOLLOG_VISIBLE",
    });
    const doneB = session.ingest({
      id: "ml-sess-b-2",
      ts: 1_030,
      kind: "subagent_event",
      parentEventId: "ml-sess-parent",
      childId: projA,
      title: "Beta",
      status: "done",
      rawTranscript: "BETA_TRANSCRIPT_MUST_STAY_HIDDEN",
      rawToolLog: "BETA_TOOLLOG_MUST_STAY_HIDDEN",
    });
    if (
      doneA.status !== "emitted" ||
      doneA.event.kind !== "subagent_summary" ||
      doneB.status !== "emitted" ||
      doneB.event.kind !== "subagent_summary"
    ) {
      throw new Error("Expected emitted done events");
    }
    expect(doneA.event.payload.logsHidden).toBe(false);
    expect(doneA.event.payload.transcript).toBe("ALPHA_TRANSCRIPT_VISIBLE");
    expect(doneA.event.payload.toolLog).toBe("ALPHA_TOOLLOG_VISIBLE");
    expect(doneB.event.payload.logsHidden).toBe(true);
    expect(doneB.event.payload.transcript).toBeUndefined();
    expect(doneB.event.payload.toolLog).toBeUndefined();
    expect(session.getHostPreviewStatus().subagents).toHaveLength(2);
    expect(session.getHostPreviewStatus().subagents.map((s) => s.childId)).toEqual([projA, projB]);
  });

  test("39. repeated PII off/on disclosure cycles keep overlapping raw and escaped projected event, speaker, and subagent IDs distinct", () => {
    const session = new SharedStreamSession({
      publisher: { kind: "custom", sessionId: "rescrub-double-lookup-regression" },
      scope: { kind: "session", cutoff: { mode: "all" } },
      disclosure: { redactPii: false, includeSubagentLogs: false },
      clock: () => 2_000,
    });

    // Event A has raw ID ending in `-id<8-hex>`, so projection escapes it to `-id_<8-hex>`.
    // Event B's raw ID literally equals Event A's escaped projected ID (`-id_<8-hex>`),
    // so Event B projects to `-id__<8-hex>`.
    const rawEventA = "evt-overlap-id12345678";
    const expectedProjA = "evt-overlap-id_12345678";
    const rawEventB = expectedProjA;
    const expectedProjB = "evt-overlap-id__12345678";

    const rawSpeakerA = "spk-overlap-id87654321";
    const expectedSpeakerProjA = "spk-overlap-id_87654321";
    const rawSpeakerB = expectedSpeakerProjA;
    const expectedSpeakerProjB = "spk-overlap-id__87654321";

    const rawSubA = "sub-overlap-idaabbccdd";
    const expectedSubProjA = "sub-overlap-id_aabbccdd";
    const rawSubB = expectedSubProjA;
    const expectedSubProjB = "sub-overlap-id__aabbccdd";

    const resA = session.ingest({
      id: rawEventA,
      ts: 2_001,
      kind: "message",
      role: "assistant",
      speaker: { name: "agent-a", kind: "agent", id: rawSpeakerA },
      text: "Parent event A",
    });
    const resB = session.ingest({
      id: rawEventB,
      ts: 2_002,
      kind: "message",
      role: "assistant",
      speaker: { name: "agent-b", kind: "agent", id: rawSpeakerB },
      text: "Parent event B",
    });
    const resSubA = session.ingest({
      id: "evt-sub-child-a",
      ts: 2_003,
      kind: "subagent_event",
      parentEventId: rawEventA,
      childId: rawSubA,
      title: "Subagent for A",
      status: "running",
    });
    const resSubB = session.ingest({
      id: "evt-sub-child-b",
      ts: 2_004,
      kind: "subagent_event",
      parentEventId: rawEventB,
      childId: rawSubB,
      title: "Subagent for B",
      status: "running",
    });

    expect(resA.status).toBe("emitted");
    expect(resB.status).toBe("emitted");
    expect(resSubA.status).toBe("emitted");
    expect(resSubB.status).toBe("emitted");

    const assertStateIntact = (stage: string) => {
      const events = session.getHostPreviewEvents();
      expect(events, stage).toHaveLength(4);
      const [evA, evB, evSubA, evSubB] = events;
      expect(evA!.id, `${stage}: evA.id`).toBe(expectedProjA);
      expect(evB!.id, `${stage}: evB.id`).toBe(expectedProjB);
      expect(evA!.id, `${stage}: evA !== evB`).not.toBe(evB!.id);

      if (evA!.kind !== "chat" || evB!.kind !== "chat") {
        throw new Error(`Expected chat events at ${stage}`);
      }
      expect(evA.payload.speaker.id, `${stage}: speakerA`).toBe(expectedSpeakerProjA);
      expect(evB.payload.speaker.id, `${stage}: speakerB`).toBe(expectedSpeakerProjB);

      if (evSubA!.kind !== "subagent_summary" || evSubB!.kind !== "subagent_summary") {
        throw new Error(`Expected subagent_summary events at ${stage}`);
      }
      expect(evSubA.payload.parentEventId, `${stage}: subA.parentEventId`).toBe(expectedProjA);
      expect(evSubB.payload.parentEventId, `${stage}: subB.parentEventId`).toBe(expectedProjB);
      expect(evSubA.payload.childId, `${stage}: subA.childId`).toBe(expectedSubProjA);
      expect(evSubB.payload.childId, `${stage}: subB.childId`).toBe(expectedSubProjB);

      const tracks = session.getHostPreviewStatus().subagents;
      expect(tracks, `${stage}: subagent track count`).toHaveLength(2);
      expect(tracks[0]!.childId, `${stage}: track[0].childId`).toBe(expectedSubProjA);
      expect(tracks[0]!.parentEventId, `${stage}: track[0].parentEventId`).toBe(expectedProjA);
      expect(tracks[1]!.childId, `${stage}: track[1].childId`).toBe(expectedSubProjB);
      expect(tracks[1]!.parentEventId, `${stage}: track[1].parentEventId`).toBe(expectedProjB);
    };

    assertStateIntact("initial redactPii=false");

    // Cycle 1: off -> on -> off
    session.setDisclosure({ redactPii: true });
    assertStateIntact("cycle 1 redactPii=true");
    session.setDisclosure({ redactPii: false });
    assertStateIntact("cycle 1 redactPii=false");

    // Cycle 2: off -> on -> off -> on (previously merged Event B into Event A on second rescrub)
    session.setDisclosure({ redactPii: true });
    assertStateIntact("cycle 2 redactPii=true");
    session.setDisclosure({ redactPii: false });
    assertStateIntact("cycle 2 redactPii=false");
    session.setDisclosure({ redactPii: true });
    assertStateIntact("cycle 3 redactPii=true");
  });

  test("40. generic JSONL history with omitted ts is admitted under --share-all / mode: all & last_n, rejected under from_now/time_window, while malformed ts and HTTP missing ts stay rejected", async () => {
    const fixedNow = 1_700_000_000_000;
    const dir = createFixtureDir();
    const jsonlPath = join(dir, "generic-history-omitted-ts.jsonl");
    writeFileSync(
      jsonlPath,
      [
        JSON.stringify({ id: "hist-omitted-1", kind: "goal_update", goal: "Ship omitted-ts support" }),
        JSON.stringify({ id: "hist-omitted-2", kind: "message", role: "assistant", text: "Omitted ts history note" }),
        JSON.stringify({ id: "hist-valid", ts: fixedNow - 5_000, kind: "file_change", filePath: "src/app.ts", changeType: "modify" }),
        JSON.stringify({ id: "hist-bad-null", ts: null, kind: "message", role: "assistant", text: "Null ts must drop" }),
        JSON.stringify({ id: "hist-bad-str", ts: "bad", kind: "message", role: "assistant", text: "String ts must drop" }),
        JSON.stringify({ id: "hist-bad-spoof", ts: "bad", tsOmitted: true, kind: "message", role: "assistant", text: "Spoofed tsOmitted must drop" }),
        JSON.stringify({ id: "hist-bad-oor", ts: 1e20, tsOmitted: true, kind: "message", role: "assistant", text: "Out-of-range ts must drop" }),
        JSON.stringify({ id: "hist-fresh", ts: fixedNow + 500, kind: "message", role: "assistant", text: "Fresh event" }),
      ].join("\n") + "\n",
      "utf8",
    );

    const adapter = new GenericJsonlAdapter({ filePath: jsonlPath });
    const [desc] = await adapter.discoverSessions();
    const history = await adapter.readHistory(desc!);
    expect(history).toHaveLength(8);
    expect(Number.isNaN(history[0]!.ts)).toBe(true);
    expect(history[0]!.tsOmitted).toBe(true);
    expect(Number.isNaN(history[1]!.ts)).toBe(true);
    expect(history[1]!.tsOmitted).toBe(true);
    expect(history[2]!.ts).toBe(fixedNow - 5_000);
    expect(history[2]!.tsOmitted).toBeUndefined();
    // Explicitly invalid ts lines (including spoofed tsOmitted: true in JSON) must NOT carry tsOmitted.
    for (const badEv of [history[3]!, history[4]!, history[5]!, history[6]!]) {
      expect(Number.isNaN(badEv.ts)).toBe(true);
      expect(badEv.tsOmitted).toBeUndefined();
    }

    // 1. Under --share-all (`mode: "all"`), omitted-ts history records are admitted with finite display ts,
    // while explicitly malformed ts records are rejected with `invalid_timestamp`.
    const allSession = new SharedStreamSession({
      publisher: { kind: "custom", sessionId: "generic-share-all" },
      scope: { kind: "session", cutoff: { mode: "all" } },
      clock: () => fixedNow,
    });
    const allResults = history.map((ev) => allSession.ingest(ev));
    expect(allResults[0]!.status).toBe("emitted");
    expect(allResults[1]!.status).toBe("emitted");
    expect(allResults[2]!.status).toBe("emitted");
    expect(allResults[3]).toEqual({ status: "dropped", reason: "invalid_timestamp" });
    expect(allResults[4]).toEqual({ status: "dropped", reason: "invalid_timestamp" });
    expect(allResults[5]).toEqual({ status: "dropped", reason: "invalid_timestamp" });
    expect(allResults[6]).toEqual({ status: "dropped", reason: "invalid_timestamp" });
    expect(allResults[7]!.status).toBe("emitted");

    const admittedAll = allSession.getHostPreviewEvents();
    expect(admittedAll.map((e) => e.id)).toEqual([
      "hist-omitted-1",
      "hist-omitted-2",
      "hist-valid",
      "hist-fresh",
    ]);
    for (const ev of admittedAll) {
      expect(Number.isFinite(ev.ts)).toBe(true);
      expect("tsOmitted" in ev).toBe(false);
    }
    expect(admittedAll[0]!.ts).toBe(fixedNow);
    expect(admittedAll[1]!.ts).toBe(fixedNow);
    const md = allSession.renderMarkdownContext();
    expect(md).toContain("Ship omitted-ts support");
    expect(md).toContain("Omitted ts history note");
    expect(md).not.toContain("[unknown]");
    expect(md).not.toContain("must drop");

    // previewEvent under mode: "all" also assigns a finite display ts for omitted-ts records.
    const previewOmitted = allSession.previewEvent(history[0]!);
    expect(previewOmitted.status).toBe("emitted");
    if (previewOmitted.status !== "emitted") throw new Error("Expected emitted preview");
    expect(previewOmitted.event.ts).toBe(fixedNow);

    // 2. Under `mode: "last_n"`, omitted-ts history records are admitted with finite display ts.
    const lastNSession = new SharedStreamSession({
      publisher: { kind: "custom", sessionId: "generic-last-n" },
      scope: { kind: "session", cutoff: { mode: "last_n", count: 2 } },
      clock: () => fixedNow,
    });
    lastNSession.ingestBatch([history[0]!, history[1]!]);
    const admittedLastN = lastNSession.getHostPreviewEvents();
    expect(admittedLastN.map((e) => e.id)).toEqual(["hist-omitted-1", "hist-omitted-2"]);
    expect(admittedLastN.every((e) => e.ts === fixedNow)).toBe(true);

    // 3. Under `mode: "from_now"` and `mode: "time_window"`, omitted-ts history records MUST be rejected.
    for (const timeScope of [
      { kind: "session" as const, cutoff: { mode: "from_now" as const, sinceTs: fixedNow } },
      {
        kind: "session" as const,
        cutoff: { mode: "time_window" as const, sinceTs: fixedNow - 1_000, untilTs: fixedNow + 1_000 },
      },
    ]) {
      const timeSession = new SharedStreamSession({
        publisher: { kind: "custom", sessionId: `generic-${timeScope.cutoff.mode}` },
        scope: timeScope,
        clock: () => fixedNow,
      });
      expect(timeSession.ingest(history[0]!)).toEqual({ status: "dropped", reason: "before_cutoff" });
      expect(timeSession.ingest(history[1]!)).toEqual({ status: "dropped", reason: "before_cutoff" });
      expect(timeSession.ingest(history[3]!)).toEqual({ status: "dropped", reason: "invalid_timestamp" });
      timeSession.ingestBatch(history);
      expect(timeSession.getHostPreviewEvents().map((e) => e.id)).toEqual(["hist-fresh"]);
    }

    // 4. Direct malformed ts (NaN without tsOmitted, Infinity, -Infinity, null, "bad") still drops under mode: "all".
    for (const badTs of [Number.NaN, Number.POSITIVE_INFINITY, Number.NEGATIVE_INFINITY, null, "bad"]) {
      expect(
        allSession.ingest({
          id: `direct-bad-${String(badTs)}`,
          ts: badTs as number,
          kind: "goal_update",
          goal: "Should drop",
        }),
      ).toEqual({ status: "dropped", reason: "invalid_timestamp" });
    }

    // 5. HTTP /api/host/ingest and /api/host/ingest-batch STILL strictly reject missing ts
    // (with or without tsOmitted: true) with HTTP 400.
    const httpSession = new SharedStreamSession({
      publisher: { kind: "custom", sessionId: "http-strict-ts" },
      scope: { kind: "session", cutoff: { mode: "all" } },
      clock: () => fixedNow,
    });
    const sidecar = new PeekfeedSidecarServer({ session: httpSession, port: 0 });
    const { localUrl } = await sidecar.start();
    try {
      const hostHeaders = {
        Authorization: `Bearer ${sidecar.hostToken}`,
        "Content-Type": "application/json",
      };
      const rejectedPayloads = [
        { id: "http-missing-ts", kind: "goal_update", goal: "No ts" },
        { id: "http-omitted-flag", kind: "goal_update", goal: "No ts with flag", tsOmitted: true },
        { id: "http-valid-ts-with-flag", ts: fixedNow, tsOmitted: true, kind: "goal_update", goal: "Flagged" },
        { id: "http-null-ts", ts: null, kind: "goal_update", goal: "Null ts" },
        { id: "http-str-ts", ts: "bad", kind: "goal_update", goal: "String ts" },
      ];
      for (const payload of rejectedPayloads) {
        const singleRes = await fetch(`${localUrl}/api/host/ingest`, {
          method: "POST",
          headers: hostHeaders,
          body: JSON.stringify(payload),
        });
        expect(singleRes.status).toBe(400);

        const batchRes = await fetch(`${localUrl}/api/host/ingest-batch`, {
          method: "POST",
          headers: hostHeaders,
          body: JSON.stringify({ events: [payload] }),
        });
        expect(batchRes.status).toBe(400);
      }
      expect(httpSession.getHostPreviewEvents()).toHaveLength(0);
    } finally {
      await sidecar.close();
    }
  });

  test("41. blocklist command scanner catches shell-escaped spaces and space-bearing denied files and symlinks", () => {
    const ws = createFixtureDir();
    mkdirSync(join(ws, "private dir"), { recursive: true });
    mkdirSync(join(ws, "dir"), { recursive: true });
    mkdirSync(join(ws, "path", "to"), { recursive: true });
    writeFileSync(join(ws, ".env"), "DUMMY_SECRET=synthetic_space_token\n", "utf8");
    writeFileSync(join(ws, "private dir", "note.txt"), "synthetic private note\n", "utf8");
    writeFileSync(join(ws, "dir", "secret key.pem"), "synthetic pem content\n", "utf8");
    writeFileSync(join(ws, "dir", "benign file.txt"), "synthetic benign content\n", "utf8");
    writeFileSync(join(ws, "secret file.env"), "DUMMY_ENV=synthetic_1\n", "utf8");
    writeFileSync(join(ws, "path", "to", "my .env"), "DUMMY_ENV=synthetic_2\n", "utf8");
    writeFileSync(join(ws, ".env backup"), "DUMMY_ENV=synthetic_3\n", "utf8");
    if (process.platform !== "win32") {
      symlinkSync("../.env", join(ws, "dir", "secret alias"));
      symlinkSync(".env", join(ws, " "));
    }

    const extraDenyPatterns = [
      "private dir/**",
      "secret file.env",
      "path/to/my .env",
      ".env backup",
    ];
    const blocklist = new PathSourceBlocklist({
      workspaceRoot: ws,
      extraDenyPatterns,
    });
    const pipeline = new RedactionPipeline({
      workspaceRoot: ws,
      blocklist: { extraDenyPatterns },
    });

    const blockedCommands = [
      "cat secret\\ file.env",
      "cat path/to/my\\ .env",
      "cat dir/secret\\ key.pem",
      "cat .env\\ backup",
      "cat private\\ dir/note.txt",
      "TARGET=private\\ dir/note.txt cat",
      "cat foo\\\\ .env",
      'cat "private dir"/note.txt',
      "cat 'private dir'/note.txt",
      ...(process.platform !== "win32"
        ? [
            "cat dir/secret\\ alias",
            "cat \\ ",
            "cat dir/'secret alias'",
          ]
        : []),
    ];

    for (const [idx, cmd] of blockedCommands.entries()) {
      expect(blocklist.containsBlockedPathReference(cmd), `command blocked: ${cmd}`).toBe(true);
      const ev: RawAgentEvent = {
        id: `cmd-space-blocked-${idx}`,
        ts: 1_000 + idx,
        kind: "tool_call",
        toolName: "Bash",
        summary: "Read file via command",
        command: cmd,
      };
      expect(pipeline.project(ev, idx + 1, DEFAULT_DISCLOSURE_CONFIG), `pipeline drop: ${cmd}`).toEqual({
        status: "dropped",
        reason: "blocked_path",
      });
    }

    const benignCommands = [
      "cat dir/benign\\ file.txt",
      "echo hello\\ world",
      "echo foo\\\\ bar",
      'cat "dir/benign file.txt"',
    ];
    for (const [idx, cmd] of benignCommands.entries()) {
      expect(blocklist.containsBlockedPathReference(cmd), `command allowed: ${cmd}`).toBe(false);
      const ev: RawAgentEvent = {
        id: `cmd-space-ok-${idx}`,
        ts: 2_000 + idx,
        kind: "tool_call",
        toolName: "Bash",
        summary: "Read benign file",
        command: cmd,
      };
      expect(pipeline.project(ev, idx + 1, DEFAULT_DISCLOSURE_CONFIG).status, `pipeline emit: ${cmd}`).toBe(
        "emitted",
      );
    }

    // Win32 UNC workspace root still allows benign UNC commands while catching escaped-space denied files.
    const winBlocklist = new PathSourceBlocklist({
      workspaceRoot: "\\\\?\\UNC\\server\\share\\repo",
      extraDenyPatterns: ["secret file.env", "private dir/**"],
      platform: "win32",
      fsOps: {
        realpathSync: () => {
          throw new Error("unexpected realpathSync");
        },
        lstatSync: () => {
          throw new Error("unexpected lstatSync");
        },
        readlinkSync: () => {
          throw new Error("unexpected readlinkSync");
        },
      },
    });
    expect(winBlocklist.containsBlockedPathReference("type \\\\server\\share\\readme.md")).toBe(false);
    expect(winBlocklist.containsBlockedPathReference('type "\\\\server\\share\\readme.md"')).toBe(false);
    expect(winBlocklist.containsBlockedPathReference("cat secret\\ file.env")).toBe(true);
    expect(winBlocklist.containsBlockedPathReference("cat private\\ dir/note.txt")).toBe(true);
  });

  test("42. drift-guard allows relative paths climbing above nested cwd when canonically contained in workspace, while blocking workspace and symlink escapes", () => {
    const root = createFixtureDir();
    const workspace = join(root, "repo");
    const appCwd = join(workspace, "packages", "app");
    const sharedDir = join(workspace, "packages", "shared");
    const outside = join(root, "outside");
    mkdirSync(appCwd, { recursive: true });
    mkdirSync(sharedDir, { recursive: true });
    mkdirSync(outside, { recursive: true });
    writeFileSync(join(sharedDir, "index.ts"), "export const shared = true;\n", "utf8");
    writeFileSync(join(workspace, "README.md"), "# repo\n", "utf8");
    writeFileSync(join(outside, "secret.ts"), "export const outside = true;\n", "utf8");

    if (process.platform !== "win32") {
      symlinkSync(outside, join(workspace, "packages", "escape"), "dir");
      symlinkSync(outside, join(appCwd, "link-out"), "dir");
      symlinkSync(appCwd, join(workspace, "packages", "app-link"), "dir");
    }

    const makeFileChange = (filePath: string, repoPath?: string): RawAgentEvent => ({
      id: `fc-${filePath}`,
      ts: 100,
      kind: "file_change",
      filePath,
      changeType: "modify",
      context: repoPath === undefined ? undefined : { repoPath },
    });

    // Relative paths leaving nested cwd (`repo/packages/app`) but staying within `repo` must NOT trigger drift.
    expect(verifyEventWorkspaceContainment(makeFileChange("../shared/index.ts", appCwd), workspace)).toEqual({
      allowed: true,
    });
    expect(
      verifyEventWorkspaceContainment(makeFileChange("../shared/new-file.ts", appCwd), workspace),
    ).toEqual({
      allowed: true,
    });
    expect(verifyEventWorkspaceContainment(makeFileChange("../../README.md", appCwd), workspace)).toEqual({
      allowed: true,
    });
    expect(
      verifyEventWorkspaceContainment(
        {
          id: "tc-rel-cwd",
          ts: 101,
          kind: "tool_call",
          toolName: "Read",
          summary: "Read sibling shared module",
          filePath: "../shared/index.ts",
          context: { repoPath: join("packages", "app") },
        },
        workspace,
      ),
    ).toEqual({ allowed: true });
    expect(
      verifyEventWorkspaceContainment(
        {
          id: "msg-rel-att",
          ts: 102,
          kind: "message",
          role: "assistant",
          text: "Attached shared module",
          context: { repoPath: appCwd },
          attachments: [
            {
              id: "att-1",
              name: "index.ts",
              mimeType: "text/plain",
              kind: "file",
              sourcePath: "../shared/index.ts",
            },
          ],
        },
        workspace,
      ),
    ).toEqual({ allowed: true });

    if (process.platform !== "win32") {
      expect(
        verifyEventWorkspaceContainment(
          makeFileChange("../shared/index.ts", join(workspace, "packages", "app-link")),
          workspace,
        ),
      ).toEqual({ allowed: true });
    }

    // Escaping past the shared workspace root or via symlinks MUST still trigger workspace_drift.
    const escapingCases: Array<{ filePath: string; repoPath?: string }> = [
      { filePath: "../../../outside/secret.ts", repoPath: appCwd },
      { filePath: "../../../repo/README.md", repoPath: appCwd },
      { filePath: "../repo/README.md", repoPath: workspace },
      { filePath: "../outside/secret.ts", repoPath: undefined },
      ...(process.platform !== "win32"
        ? [
            { filePath: "../escape/secret.ts", repoPath: appCwd },
            { filePath: "link-out/../secret.ts", repoPath: appCwd },
          ]
        : []),
    ];
    for (const tc of escapingCases) {
      expect(
        verifyEventWorkspaceContainment(makeFileChange(tc.filePath, tc.repoPath), workspace),
        `expected drift for ${tc.filePath} from ${tc.repoPath ?? "(root)"}`,
      ).toEqual({
        allowed: false,
        reason: "workspace_drift",
        offendingPath: tc.filePath,
      });
    }

    // Deterministic Win32 check with synthetic handle-relative fsOps.
    const winHandleFs = createSyntheticWin32HandleFs({
      existingDirs: [
        "C:\\",
        "C:\\repo",
        "C:\\repo\\packages",
        "C:\\repo\\packages\\app",
        "C:\\repo\\packages\\shared",
      ],
      existingFiles: ["C:\\repo\\packages\\shared\\index.ts"],
    });
    const winOpts = {
      platform: "win32" as const,
      fsOps: winHandleFs.fsOps,
    };
    expect(
      verifyEventWorkspaceContainment(
        makeFileChange("..\\shared\\index.ts", "C:\\repo\\packages\\app"),
        "C:\\repo",
        winOpts,
      ),
    ).toEqual({ allowed: true });
    expect(
      verifyEventWorkspaceContainment(
        makeFileChange("..\\..\\..\\outside\\secret.ts", "C:\\repo\\packages\\app"),
        "C:\\repo",
        winOpts,
      ),
    ).toEqual({
      allowed: false,
      reason: "workspace_drift",
      offendingPath: "..\\..\\..\\outside\\secret.ts",
    });
  });

  test("43. previewEvent and previewAllEvents drop explicitly invalid timestamps consistently with ingest under all, last_n, and time cutoffs (never emitting ts: NaN)", () => {
    const fixedNow = 1_700_000_000_000;
    const parsedInvalidRecords = [
      JSON.stringify({ id: "prev-bad-null", ts: null, kind: "message", role: "assistant", text: "Null ts" }),
      JSON.stringify({ id: "prev-bad-str", ts: "not-a-ts", kind: "message", role: "assistant", text: "String ts" }),
      JSON.stringify({ id: "prev-bad-oor-hi", ts: 1e20, kind: "goal_update", goal: "Out of range high" }),
      JSON.stringify({ id: "prev-bad-oor-lo", ts: -1e20, kind: "goal_update", goal: "Out of range low" }),
      JSON.stringify({
        id: "prev-bad-spoof",
        ts: "bad",
        tsOmitted: true,
        kind: "message",
        role: "assistant",
        text: "Spoofed tsOmitted",
      }),
    ].map((line, idx) => {
      const ev = parseGenericEventLine(line, idx + 1);
      expect(ev).not.toBeNull();
      return ev!;
    });

    const directInvalidRecords: RawAgentEvent[] = [
      { id: "direct-nan", ts: Number.NaN, kind: "goal_update", goal: "NaN ts" },
      { id: "direct-inf", ts: Number.POSITIVE_INFINITY, kind: "goal_update", goal: "Inf ts" },
      { id: "direct-ninf", ts: Number.NEGATIVE_INFINITY, kind: "goal_update", goal: "-Inf ts" },
      { id: "direct-null", ts: null as unknown as number, kind: "goal_update", goal: "Null ts" },
      { id: "direct-str", ts: "bad" as unknown as number, kind: "goal_update", goal: "String ts" },
    ];

    const omittedRecord = parseGenericEventLine(
      JSON.stringify({ id: "prev-omitted-ts", kind: "goal_update", goal: "Omitted ts" }),
      99,
      Number.NaN,
    )!;
    expect(Number.isNaN(omittedRecord.ts)).toBe(true);
    expect(omittedRecord.tsOmitted).toBe(true);
    const validRecord: RawAgentEvent = {
      id: "prev-valid",
      ts: fixedNow + 100,
      kind: "message",
      role: "assistant",
      text: "Valid event",
    };

    const scopes: StreamScope[] = [
      { kind: "session", cutoff: { mode: "all" } },
      { kind: "session", cutoff: { mode: "last_n", count: 10 } },
      { kind: "session", cutoff: { mode: "from_now", sinceTs: fixedNow } },
      {
        kind: "session",
        cutoff: { mode: "time_window", sinceTs: fixedNow - 1_000, untilTs: fixedNow + 1_000 },
      },
    ];

    for (const scope of scopes) {
      const session = new SharedStreamSession({
        publisher: { kind: "custom", sessionId: `preview-ts-${scope.cutoff.mode}` },
        scope,
        clock: () => fixedNow,
      });

      for (const badEv of [...parsedInvalidRecords, ...directInvalidRecords]) {
        const previewRes = session.previewEvent(badEv);
        const ingestRes = session.ingest(badEv);
        expect(previewRes, `previewEvent(${badEv.id}) under ${scope.cutoff.mode}`).toEqual({
          status: "dropped",
          reason: "invalid_timestamp",
        });
        expect(ingestRes, `ingest(${badEv.id}) under ${scope.cutoff.mode}`).toEqual({
          status: "dropped",
          reason: "invalid_timestamp",
        });
      }

      // previewAllEvents must drop all invalid records and never emit ts: NaN.
      const previewedBatch = session.previewAllEvents([
        ...parsedInvalidRecords,
        ...directInvalidRecords,
        validRecord,
      ]);
      expect(previewedBatch.map((e) => e.id)).toEqual(["prev-valid"]);
      expect(previewedBatch.every((e) => Number.isFinite(e.ts))).toBe(true);

      // Omitted-ts parity: admitted with finite clock ts under all/last_n, dropped as before_cutoff under time cutoffs.
      const omittedPreview = session.previewEvent(omittedRecord);
      const omittedIngest = session.ingest(omittedRecord);
      if (scope.cutoff.mode === "all" || scope.cutoff.mode === "last_n") {
        expect(omittedPreview.status).toBe("emitted");
        expect(omittedIngest.status).toBe("emitted");
        if (omittedPreview.status === "emitted") {
          expect(omittedPreview.event.ts).toBe(fixedNow);
        }
      } else {
        expect(omittedPreview).toEqual({ status: "dropped", reason: "before_cutoff" });
        expect(omittedIngest).toEqual({ status: "dropped", reason: "before_cutoff" });
      }
    }

    // Even for an omitted-ts event under mode: "all", if the session clock returns NaN,
    // previewEvent and ingest both drop as invalid_timestamp instead of emitting ts: NaN.
    let badClockCalls = 0;
    const badClockSession = new SharedStreamSession({
      publisher: { kind: "custom", sessionId: "preview-bad-clock" },
      scope: { kind: "session", cutoff: { mode: "all" } },
      clock: () => {
        badClockCalls += 1;
        return badClockCalls === 1 ? fixedNow : Number.NaN;
      },
    });
    expect(badClockSession.previewEvent(omittedRecord)).toEqual({
      status: "dropped",
      reason: "invalid_timestamp",
    });
    expect(badClockSession.ingest(omittedRecord)).toEqual({
      status: "dropped",
      reason: "invalid_timestamp",
    });
  });

  test("44. blocklist command scanner treats POSIX LF and CRLF backslash-newline continuations as token continuations", () => {
    const ws = createFixtureDir();
    mkdirSync(join(ws, "private dir"), { recursive: true });
    mkdirSync(join(ws, "src"), { recursive: true });
    writeFileSync(join(ws, ".env"), "DUMMY_SECRET=synthetic_cont_token\n", "utf8");
    writeFileSync(join(ws, "private dir", "note.txt"), "synthetic private note\n", "utf8");
    writeFileSync(join(ws, "src", "readme.md"), "# readme\n", "utf8");

    const extraDenyPatterns = ["private dir/**"];
    const blocklist = new PathSourceBlocklist({
      workspaceRoot: ws,
      extraDenyPatterns,
    });
    const pipeline = new RedactionPipeline({
      workspaceRoot: ws,
      blocklist: { extraDenyPatterns },
    });

    const blockedCommands = [
      "cat .en\\\nv",
      "cat .en\\\r\nv",
      "cat .\\\ne\\\r\nn\\\nv",
      "cat \\\n.env",
      'cat "path/.en\\\nv"',
      'cat "path/.en\\\r\nv"',
      'cat "private\\\n dir/note.txt"',
      'cat ".en"\\\n"v"',
      "cat '.en'\\\n'v'",
      "cat '.en'\\\r\n'v'",
      'cat .en\\\n"v"',
      'cat ".en"\\\nv',
      "reader --input=.en\\\nv",
      'reader --input="path/.en\\\r\nv"',
      "cat private\\\n\\ dir/note.txt",
      "cat foo\\\\\n.env",
      'echo "don\'t" .en\\\nv',
      'echo \'foo"bar\' .en\\\nv',
      'echo "a\\"b\'c" .en\\\nv',
    ];

    for (const [idx, cmd] of blockedCommands.entries()) {
      expect(blocklist.containsBlockedPathReference(cmd), `continuation blocked: ${JSON.stringify(cmd)}`).toBe(true);
      const ev: RawAgentEvent = {
        id: `cmd-cont-blocked-${idx}`,
        ts: 3_000 + idx,
        kind: "tool_call",
        toolName: "Bash",
        summary: "Read file with line continuation",
        command: cmd,
      };
      expect(
        pipeline.project(ev, idx + 1, DEFAULT_DISCLOSURE_CONFIG),
        `pipeline drop: ${JSON.stringify(cmd)}`,
      ).toEqual({
        status: "dropped",
        reason: "blocked_path",
      });
    }

    const benignCommands = [
      "cat src/re\\\nadme.md",
      'cat "src/re\\\r\nadme.md"',
      "echo foo\\\\\nbar",
      // Single-quoted strings preserve literal backslash-newline in POSIX shells.
      "echo '.en\\\nv'",
      "echo '.en\\\r\nv'",
      "echo 'private\\\n dir/note.txt'",
      'echo "don\'t" \'.en\\\nv\'',
      "reader --input='.en\\\nv'",
    ];
    for (const [idx, cmd] of benignCommands.entries()) {
      expect(blocklist.containsBlockedPathReference(cmd), `continuation allowed: ${JSON.stringify(cmd)}`).toBe(false);
      const ev: RawAgentEvent = {
        id: `cmd-cont-ok-${idx}`,
        ts: 4_000 + idx,
        kind: "tool_call",
        toolName: "Bash",
        summary: "Read benign file with line continuation",
        command: cmd,
      };
      expect(
        pipeline.project(ev, idx + 1, DEFAULT_DISCLOSURE_CONFIG).status,
        `pipeline emit: ${JSON.stringify(cmd)}`,
      ).toBe("emitted");
    }
  });

  test("45. blocklist command scanner checks untrimmed option values before stripping trailing punctuation", () => {
    const ws = createFixtureDir();
    mkdirSync(join(ws, "private dir"), { recursive: true });
    mkdirSync(join(ws, "private"), { recursive: true });
    mkdirSync(join(ws, "dir"), { recursive: true });
    writeFileSync(join(ws, ".env"), "DUMMY_SECRET=synthetic_punct_token\n", "utf8");
    writeFileSync(join(ws, "private dir", "note,"), "synthetic comma note\n", "utf8");
    writeFileSync(join(ws, "private", "note,"), "synthetic comma note 2\n", "utf8");
    writeFileSync(join(ws, "dir", "benign file,"), "synthetic benign note\n", "utf8");

    const extraDenyPatterns = [
      "private dir/note,",
      "private/note,",
      "private dir/note;",
      "private dir/note:",
      "private dir/note.",
    ];
    const blocklist = new PathSourceBlocklist({
      workspaceRoot: ws,
      extraDenyPatterns,
    });
    const pipeline = new RedactionPipeline({
      workspaceRoot: ws,
      blocklist: { extraDenyPatterns },
    });

    // Direct path check and command blocklist must agree on punctuation-ending denied filenames.
    expect(blocklist.isBlockedPath("private dir/note,")).toBe(true);

    const blockedCommands = [
      "reader --input=private\\ dir/note,",
      'reader --input="private dir/note,"',
      "reader --input=private/note,",
      "cat private\\ dir/note,",
      "cat private/note,",
      'reader --input="private dir/note;"',
      "reader --input=private\\ dir/note:",
      "reader --input=private\\ dir/note.",
      "reader --input=.env,",
      "reader --input=[.env]",
      ...(process.platform !== "win32" ? ["reader --input=private\\ dir/note\\;"] : []),
    ];

    for (const [idx, cmd] of blockedCommands.entries()) {
      expect(blocklist.containsBlockedPathReference(cmd), `punct blocked: ${cmd}`).toBe(true);
      const ev: RawAgentEvent = {
        id: `cmd-punct-blocked-${idx}`,
        ts: 5_000 + idx,
        kind: "tool_call",
        toolName: "Bash",
        summary: "Read punctuation-ending file",
        command: cmd,
      };
      expect(pipeline.project(ev, idx + 1, DEFAULT_DISCLOSURE_CONFIG), `pipeline drop: ${cmd}`).toEqual({
        status: "dropped",
        reason: "blocked_path",
      });
    }

    // Even without extraDenyPatterns, a symlink ending in `,` pointing to `.env` is caught via option value.
    if (process.platform !== "win32") {
      symlinkSync("../.env", join(ws, "dir", "secret link,"));
      const defaultBlocklist = new PathSourceBlocklist({ workspaceRoot: ws });
      expect(defaultBlocklist.containsBlockedPathReference("reader --input=dir/secret\\ link,")).toBe(true);
    }

    // Benign files ending in punctuation are not over-blocked.
    expect(blocklist.containsBlockedPathReference("reader --input=dir/benign\\ file,")).toBe(false);
    expect(
      pipeline.project(
        {
          id: "cmd-punct-ok",
          ts: 5_500,
          kind: "tool_call",
          toolName: "Bash",
          summary: "Read benign comma file",
          command: "reader --input=dir/benign\\ file,",
        },
        1,
        DEFAULT_DISCLOSURE_CONFIG,
      ).status,
    ).toBe("emitted");
  });

  test("46. drift-guard rejects intermediate symlink bounces that leave and re-enter workspace while allowing in-workspace traversals", () => {
    const root = createFixtureDir();
    const workspace = join(root, "w");
    const appCwd = join(workspace, "app");
    const sharedDir = join(workspace, "shared");
    const outside = join(root, "outside");
    mkdirSync(appCwd, { recursive: true });
    mkdirSync(sharedDir, { recursive: true });
    mkdirSync(outside, { recursive: true });
    writeFileSync(join(workspace, "file"), "synthetic workspace file\n", "utf8");
    writeFileSync(join(sharedDir, "index.ts"), "export const ok = true;\n", "utf8");

    const makeFileChange = (filePath: string, repoPath?: string): RawAgentEvent => ({
      id: `fc-bounce-${filePath}`,
      ts: 100,
      kind: "file_change",
      filePath,
      changeType: "modify",
      context: repoPath === undefined ? undefined : { repoPath },
    });

    // Normal in-workspace parent traversal stays allowed.
    expect(verifyEventWorkspaceContainment(makeFileChange("../shared/index.ts", appCwd), workspace)).toEqual({
      allowed: true,
    });
    expect(verifyEventWorkspaceContainment(makeFileChange("../file", appCwd), workspace)).toEqual({
      allowed: true,
    });

    if (process.platform !== "win32") {
      // /w/alias -> /outside: `../alias/../w/file` leaves /w into /outside and bounces back into /w.
      symlinkSync(outside, join(workspace, "alias"), "dir");
      // Symlinks targeting the workspace parent (relative and absolute).
      symlinkSync("..", join(workspace, "up-rel"), "dir");
      symlinkSync(root, join(workspace, "up-abs"), "dir");
      // Chained bounce: /w/bounce-a -> /outside/bounce-b -> /w/file.
      symlinkSync(join(workspace, "file"), join(outside, "bounce-b"), "file");
      symlinkSync(join(outside, "bounce-b"), join(workspace, "bounce-a"), "file");
      // Symlink cycle inside workspace.
      symlinkSync("cycle-b", join(workspace, "cycle-a"));
      symlinkSync("cycle-a", join(workspace, "cycle-b"));
      // In-workspace symlink control.
      symlinkSync(appCwd, join(workspace, "inws-link"), "dir");

      expect(
        verifyEventWorkspaceContainment(makeFileChange("../inws-link/../shared/index.ts", appCwd), workspace),
      ).toEqual({ allowed: true });

      const bouncedCases: Array<{ filePath: string; repoPath?: string }> = [
        { filePath: "../alias/../w/file", repoPath: appCwd },
        { filePath: `${workspace}${sep}alias${sep}..${sep}w${sep}file`, repoPath: appCwd },
        { filePath: "../up-rel/w/file", repoPath: appCwd },
        { filePath: "../up-abs/w/file", repoPath: appCwd },
        { filePath: "../bounce-a", repoPath: appCwd },
        { filePath: "../cycle-a/file", repoPath: appCwd },
        { filePath: `${workspace}${sep}..${sep}w${sep}file`, repoPath: appCwd },
      ];
      for (const tc of bouncedCases) {
        expect(
          verifyEventWorkspaceContainment(makeFileChange(tc.filePath, tc.repoPath), workspace),
          `expected workspace_drift for ${tc.filePath}`,
        ).toEqual({
          allowed: false,
          reason: "workspace_drift",
          offendingPath: tc.filePath,
        });
      }

      // repoPath itself containing a symlink bounce also fails closed.
      expect(
        verifyEventWorkspaceContainment(makeFileChange("index.ts", "alias/../w/app"), workspace),
      ).toEqual({
        allowed: false,
        reason: "workspace_drift",
        offendingPath: "alias/../w/app",
      });

      // Regression: second symlink directly in workspace parent (/fixture/alias -> /fixture/work/file)
      // must be rejected BEFORE following /fixture/alias.
      const parentFixture = createFixtureDir();
      const parentWork = join(parentFixture, "work");
      mkdirSync(parentWork, { recursive: true });
      writeFileSync(join(parentWork, "file"), "synthetic work file\n", "utf8");
      symlinkSync(join(parentWork, "file"), join(parentFixture, "alias"), "file");
      symlinkSync(join(parentFixture, "alias"), join(parentWork, "link"), "file");
      symlinkSync(parentWork, join(parentFixture, "dir-alias"), "dir");
      symlinkSync(join(parentFixture, "dir-alias"), join(parentWork, "dir-link"), "dir");

      for (const escapingPath of [
        "link",
        join(parentWork, "link"),
        "dir-link/file",
        join(parentWork, "dir-link", "file"),
        join(parentFixture, "alias"),
      ]) {
        expect(
          verifyEventWorkspaceContainment(makeFileChange(escapingPath, parentWork), parentWork),
          `expected workspace_drift for parent-symlink bounce ${escapingPath}`,
        ).toEqual({
          allowed: false,
          reason: "workspace_drift",
          offendingPath: escapingPath,
        });
      }
    }

    // Deterministic POSIX check for exact /fixture/work -> /fixture/alias -> /fixture/work/file path
    // verifying containment rejects /fixture/alias before ever reading or following it.
    const posixParentExisting = new Set(["/", "/fixture", "/fixture/work", "/fixture/work/file"]);
    const posixParentOpts = {
      platform: "linux" as const,
      fsOps: {
        realpathSync: (p: string) => {
          if (posixParentExisting.has(p)) return p;
          const err = new Error(`ENOENT: ${p}`) as NodeJS.ErrnoException;
          err.code = "ENOENT";
          throw err;
        },
        lstatSync: (p: string) => {
          if (p === "/fixture/work/link" || p === "/fixture/alias") {
            return { isSymbolicLink: () => true };
          }
          return posixParentExisting.has(p) ? { isSymbolicLink: () => false } : undefined;
        },
        readlinkSync: (p: string) => {
          if (p === "/fixture/work/link") return "/fixture/alias";
          throw new Error(`readlinkSync must not follow outside-workspace symlink: ${p}`);
        },
      },
    };
    for (const badPath of ["link", "/fixture/work/link"]) {
      expect(
        verifyEventWorkspaceContainment(makeFileChange(badPath, "/fixture/work"), "/fixture/work", posixParentOpts),
      ).toEqual({
        allowed: false,
        reason: "workspace_drift",
        offendingPath: badPath,
      });
    }

    // Deterministic Win32 symlink bounce check using synthetic handle-relative fsOps.
    const winBounceFs = createSyntheticWin32HandleFs({
      existingDirs: [
        "C:\\",
        "C:\\w",
        "C:\\w\\app",
        "C:\\w\\shared",
        "C:\\outside",
        "C:\\fixture",
        "C:\\fixture\\work",
      ],
      existingFiles: [
        "C:\\w\\shared\\index.ts",
        "C:\\w\\file",
        "C:\\fixture\\work\\file",
      ],
      reparsePoints: new Map([
        ["C:\\w\\alias", "C:\\outside"],
        ["C:\\fixture\\work\\link", "C:\\fixture\\alias"],
        ["C:\\fixture\\alias", "C:\\fixture\\work\\file"],
      ]),
    });
    const winOpts = {
      platform: "win32" as const,
      fsOps: winBounceFs.fsOps,
    };
    expect(
      verifyEventWorkspaceContainment(makeFileChange("..\\shared\\index.ts", "C:\\w\\app"), "C:\\w", winOpts),
    ).toEqual({ allowed: true });
    expect(
      verifyEventWorkspaceContainment(
        makeFileChange("..\\alias\\..\\w\\file", "C:\\w\\app"),
        "C:\\w",
        winOpts,
      ),
    ).toEqual({
      allowed: false,
      reason: "workspace_drift",
      offendingPath: "..\\alias\\..\\w\\file",
    });
    expect(
      verifyEventWorkspaceContainment(
        makeFileChange("link", "C:\\fixture\\work"),
        "C:\\fixture\\work",
        winOpts,
      ),
    ).toEqual({
      allowed: false,
      reason: "workspace_drift",
      offendingPath: "link",
    });
    expect(
      verifyEventWorkspaceContainment(
        makeFileChange("C:\\fixture\\work\\link", "C:\\fixture\\work"),
        "C:\\fixture\\work",
        winOpts,
      ),
    ).toEqual({
      allowed: false,
      reason: "workspace_drift",
      offendingPath: "C:\\fixture\\work\\link",
    });
  });

  test("47. evaluateScope allows valid sibling paths from nested working directories while rejecting escapes outside project", () => {
    const projectScope: StreamScope = {
      kind: "project",
      cutoff: { mode: "all" },
      filter: { repoPath: "/repo" },
    };

    const makeFileChange = (id: string, filePath: string, repoPath: string): RawAgentEvent => ({
      id,
      ts: 1_000,
      kind: "file_change",
      filePath,
      changeType: "modify",
      context: { repoPath },
    });

    // Exact regression scenario: project `/repo`, event rooted at `/repo/packages/app`, touching `../shared/index.ts`.
    expect(
      evaluateScope(makeFileChange("sib-ok-1", "../shared/index.ts", "/repo/packages/app"), projectScope),
    ).toEqual({ allowed: true });
    expect(
      evaluateScope(makeFileChange("sib-ok-2", "../../README.md", "/repo/packages/app"), projectScope),
    ).toEqual({ allowed: true });
    expect(
      evaluateScope(makeFileChange("sib-ok-3", "src/../../shared/index.ts", "/repo/packages/app"), projectScope),
    ).toEqual({ allowed: true });

    // Genuine escapes outside `/repo` and bounce-out-and-back-in traversals are rejected as repo_mismatch.
    const rejectedCases: Array<{ id: string; filePath: string; repoPath: string }> = [
      { id: "esc-etc", filePath: "../../../etc/passwd", repoPath: "/repo/packages/app" },
      { id: "esc-above-root", filePath: "../../../../etc/passwd", repoPath: "/repo/packages/app" },
      { id: "esc-other-repo", filePath: "../../../other-repo/file.ts", repoPath: "/repo/packages/app" },
      { id: "esc-shallow-other", filePath: "../../other-repo/file.ts", repoPath: "/repo/app" },
      { id: "esc-bounce-nested", filePath: "../../../repo/packages/shared/index.ts", repoPath: "/repo/packages/app" },
      { id: "esc-bounce-root", filePath: "../repo/a.ts", repoPath: "/repo" },
    ];
    for (const tc of rejectedCases) {
      expect(
        evaluateScope(makeFileChange(tc.id, tc.filePath, tc.repoPath), projectScope),
        `expected repo_mismatch for ${tc.filePath} from ${tc.repoPath}`,
      ).toEqual({ allowed: false, reason: "repo_mismatch" });
    }

    // Relative project filter with relative event root (no workspaceRoot) also resolves against anchor depth.
    const relNoWsScope: StreamScope = {
      kind: "project",
      cutoff: { mode: "all" },
      filter: { repoPath: "repo" },
    };
    expect(
      evaluateScope(makeFileChange("rel-ok", "../shared/index.ts", "repo/packages/app"), relNoWsScope),
    ).toEqual({ allowed: true });
    expect(
      evaluateScope(makeFileChange("rel-esc", "../../../other-repo/file.ts", "repo/packages/app"), relNoWsScope),
    ).toEqual({ allowed: false, reason: "repo_mismatch" });

    // On-disk canonical project and workspace containment checks still enforce real symlink boundaries.
    const root = createFixtureDir();
    const repo = join(root, "repo");
    const appDir = join(repo, "packages", "app");
    const sharedDir = join(repo, "packages", "shared");
    const outsideDir = join(root, "other-repo");
    mkdirSync(appDir, { recursive: true });
    mkdirSync(sharedDir, { recursive: true });
    mkdirSync(outsideDir, { recursive: true });
    writeFileSync(join(sharedDir, "index.ts"), "export const shared = 1;\n", "utf8");
    writeFileSync(join(outsideDir, "file.ts"), "export const outside = 1;\n", "utf8");

    const diskScope: StreamScope = {
      kind: "project",
      cutoff: { mode: "all" },
      filter: { repoPath: repo },
    };
    expect(
      evaluateScope(makeFileChange("disk-ok", "../shared/index.ts", appDir), diskScope, {
        workspaceRoot: repo,
      }),
    ).toEqual({ allowed: true });
    expect(
      evaluateScope(makeFileChange("disk-esc", "../../../other-repo/file.ts", appDir), diskScope, {
        workspaceRoot: repo,
      }),
    ).toEqual({ allowed: false, reason: "repo_mismatch" });

    // Relative project filter + relative event root anchored to workspaceRoot on disk.
    const relWsScope: StreamScope = {
      kind: "project",
      cutoff: { mode: "all" },
      filter: { repoPath: "packages" },
    };
    expect(
      evaluateScope(makeFileChange("rel-ws-ok", "../shared/index.ts", "packages/app"), relWsScope, {
        workspaceRoot: repo,
      }),
    ).toEqual({ allowed: true });
    expect(
      evaluateScope(makeFileChange("rel-ws-esc", "../../other-repo/file.ts", "packages/app"), relWsScope, {
        workspaceRoot: repo,
      }),
    ).toEqual({ allowed: false, reason: "repo_mismatch" });

    if (process.platform !== "win32") {
      // Symlinked sibling directory escaping outside repo must still be rejected canonically.
      symlinkSync(outsideDir, join(repo, "packages", "escaped-shared"), "dir");
      expect(
        evaluateScope(
          makeFileChange("disk-symlink-esc", "../escaped-shared/file.ts", appDir),
          diskScope,
          { workspaceRoot: repo },
        ),
      ).toEqual({ allowed: false, reason: "repo_mismatch" });
    }

    // Win32 drive-letter nested working directory also allows in-project sibling and blocks escapes.
    const winScope: StreamScope = {
      kind: "project",
      cutoff: { mode: "all" },
      filter: { repoPath: "C:\\repo" },
    };
    const winScopeFs = createSyntheticWin32HandleFs();
    const winOpts = {
      platform: "win32" as const,
      fsOps: winScopeFs.fsOps,
    };
    expect(
      evaluateScope(makeFileChange("win-ok", "..\\shared\\index.ts", "C:\\repo\\packages\\app"), winScope, winOpts),
    ).toEqual({ allowed: true });
    expect(
      evaluateScope(
        makeFileChange("win-esc", "..\\..\\..\\other-repo\\file.ts", "C:\\repo\\packages\\app"),
        winScope,
        winOpts,
      ),
    ).toEqual({ allowed: false, reason: "repo_mismatch" });
  });

  test("48. explicitly invalid timestamps do not consume last_n slots while omitted-timestamp history remains eligible", async () => {
    const fixedNow = 1_760_000_000_000;

    // 1. Exact regression scenario: last_n: 1 with [validMsg, malformedTsMsg] must publish validMsg.
    const validMsg: RawAgentEvent = {
      id: "msg-valid-1",
      ts: fixedNow - 1_000,
      kind: "message",
      role: "assistant",
      text: "Valid message that must be published",
    };
    const malformedCases: Array<{ label: string; event: RawAgentEvent }> = [
      {
        label: "NaN without tsOmitted",
        event: { id: "bad-nan", ts: Number.NaN, kind: "message", role: "assistant", text: "bad" },
      },
      {
        label: "string timestamp",
        event: { id: "bad-str", ts: "not-a-ts" as unknown as number, kind: "message", role: "assistant", text: "bad" },
      },
      {
        label: "null timestamp",
        event: { id: "bad-null", ts: null as unknown as number, kind: "message", role: "assistant", text: "bad" },
      },
      {
        label: "Infinity timestamp",
        event: { id: "bad-inf", ts: Number.POSITIVE_INFINITY, kind: "message", role: "assistant", text: "bad" },
      },
      {
        label: "out-of-range timestamp",
        event: { id: "bad-oor", ts: 1e20, kind: "message", role: "assistant", text: "bad" },
      },
      {
        label: "spoofed tsOmitted with invalid string ts",
        event: {
          id: "bad-spoof",
          ts: "bad" as unknown as number,
          tsOmitted: true,
          kind: "message",
          role: "assistant",
          text: "bad",
        },
      },
    ];

    for (const tc of malformedCases) {
      const session = new SharedStreamSession({
        publisher: { kind: "custom", sessionId: `last-n-1-${tc.label}` },
        scope: { kind: "session", cutoff: { mode: "last_n", count: 1 } },
        clock: () => fixedNow,
      });
      const results = session.ingestBatch([validMsg, tc.event]);
      expect(results, `last_n: 1 results for ${tc.label}`).toHaveLength(1);
      expect(results[0]!.status, `last_n: 1 status for ${tc.label}`).toBe("emitted");
      expect(session.getHostPreviewEvents().map((e) => e.id), `published ids for ${tc.label}`).toEqual([
        "msg-valid-1",
      ]);
    }

    // 2. Multi-item batch from GenericJsonlAdapter.readHistory mixing valid, omitted-ts, and malformed-ts rows.
    const dir = createFixtureDir();
    const jsonlPath = join(dir, "last-n-mixed.jsonl");
    writeFileSync(
      jsonlPath,
      [
        JSON.stringify({ id: "m-valid-old", ts: fixedNow - 5_000, kind: "message", role: "assistant", text: "Older valid" }),
        JSON.stringify({ id: "m-omitted", kind: "message", role: "assistant", text: "Omitted-ts history row" }),
        JSON.stringify({ id: "m-valid-new", ts: fixedNow - 1_000, kind: "message", role: "assistant", text: "Latest valid" }),
        JSON.stringify({ id: "m-bad-str", ts: "bad", kind: "message", role: "assistant", text: "Malformed string ts" }),
        JSON.stringify({ id: "m-bad-null", ts: null, kind: "message", role: "assistant", text: "Malformed null ts" }),
        JSON.stringify({ id: "m-bad-spoof", ts: 1e20, tsOmitted: true, kind: "message", role: "assistant", text: "Spoofed out-of-range ts" }),
      ].join("\n") + "\n",
      "utf8",
    );

    const adapter = new GenericJsonlAdapter({ filePath: jsonlPath });
    const [desc] = await adapter.discoverSessions();
    const history = await adapter.readHistory(desc!);
    expect(history).toHaveLength(6);

    // last_n: 1 selects `m-valid-new`, skipping all 3 trailing malformed-ts rows.
    const last1Session = new SharedStreamSession({
      publisher: { kind: "custom", sessionId: "last-n-mixed-1" },
      scope: { kind: "session", cutoff: { mode: "last_n", count: 1 } },
      clock: () => fixedNow,
    });
    last1Session.ingestBatch(history);
    expect(last1Session.getHostPreviewEvents().map((e) => e.id)).toEqual(["m-valid-new"]);

    // last_n: 2 selects both `m-omitted` (omitted-ts history remains eligible with finite display ts) and `m-valid-new`.
    const last2Session = new SharedStreamSession({
      publisher: { kind: "custom", sessionId: "last-n-mixed-2" },
      scope: { kind: "session", cutoff: { mode: "last_n", count: 2 } },
      clock: () => fixedNow,
    });
    last2Session.ingestBatch(history);
    const publishedLast2 = last2Session.getHostPreviewEvents();
    expect(publishedLast2.map((e) => e.id)).toEqual(["m-omitted", "m-valid-new"]);
    expect(publishedLast2[0]!.ts).toBe(fixedNow);
    expect(publishedLast2[1]!.ts).toBe(fixedNow - 1_000);

    // Omitted-ts history row followed by malformed-ts row under last_n: 1 still publishes the omitted-ts row.
    const last1OmittedSession = new SharedStreamSession({
      publisher: { kind: "custom", sessionId: "last-n-omitted-1" },
      scope: { kind: "session", cutoff: { mode: "last_n", count: 1 } },
      clock: () => fixedNow,
    });
    last1OmittedSession.ingestBatch([history[1]!, history[3]!]);
    const publishedOmitted = last1OmittedSession.getHostPreviewEvents();
    expect(publishedOmitted.map((e) => e.id)).toEqual(["m-omitted"]);
    expect(publishedOmitted[0]!.ts).toBe(fixedNow);
  });

  test("49. blocklist command scanner ignores quotes and apostrophes inside POSIX shell comments without breaking single-quoted literal controls", () => {
    const ws = createFixtureDir();
    mkdirSync(join(ws, "private dir"), { recursive: true });
    mkdirSync(join(ws, "src"), { recursive: true });
    writeFileSync(join(ws, ".env"), "DUMMY_SECRET=synthetic_comment_token\n", "utf8");
    writeFileSync(join(ws, "private dir", "note.txt"), "synthetic private note\n", "utf8");
    writeFileSync(join(ws, "src", "readme.md"), "# readme\n", "utf8");

    const extraDenyPatterns = ["private dir/**"];
    const blocklist = new PathSourceBlocklist({
      workspaceRoot: ws,
      extraDenyPatterns,
    });
    const pipeline = new RedactionPipeline({
      workspaceRoot: ws,
      blocklist: { extraDenyPatterns },
    });

    const blockedCommands = [
      // Exact regression: apostrophes in surrounding `#` comments must not pair and mask the command between them.
      "# don't forget\ncat .en\\\nv\n# won't fail",
      "# don't forget\r\ncat .en\\\r\nv\r\n# won't fail",
      // Inline comments after whitespace and shell metacharacters.
      "echo ok # don't forget\ncat .en\\\nv\necho done # won't fail",
      "echo ok;# don't\ncat .en\\\nv\n# won't",
      "echo ok | # don't\ncat .en\\\nv\n# won't",
      "echo ok && # don't\ncat .en\\\nv\n# won't",
      "(# don't\ncat .en\\\nv\n# won't)",
      // Composite/quoted arguments between comment apostrophes.
      "# don't forget\ncat '.en'\\\n'v'\n# won't fail",
      '# don\'t forget\ncat "private dir/note.txt"\n# won\'t fail',
      "# don't forget\ncat 'private dir/note.txt'\n# won't fail",
      // Double quotes inside comments must not shift double-quote state across lines.
      '# say "hi\ncat "path/.en\\\nv"\n# say "bye',
      // Backslash at end of a POSIX comment does not continue the comment onto the next line.
      "# don't continue \\\ncat .en\\\nv\n# won't fail",
      // Line continuation before a comment at word start.
      "\\\n# don't\ncat .en\\\nv\n# won't",
      // `#` inside quotes or mid-word is NOT a comment, so subsequent arguments on the same line are still scanned.
      'echo "foo # don\'t" .en\\\nv',
      'echo "a"#bar .en\\\nv',
      "echo 'a'#bar .en\\\nv",
      "echo foo#bar .en\\\nv",
      'cat "#/.env"',
      "cat '#/.env'",
      'cat "#/.en\\\nv"',
    ];

    for (const [idx, cmd] of blockedCommands.entries()) {
      expect(blocklist.containsBlockedPathReference(cmd), `comment-hardened blocked: ${JSON.stringify(cmd)}`).toBe(true);
      const ev: RawAgentEvent = {
        id: `cmd-comment-blocked-${idx}`,
        ts: 6_000 + idx,
        kind: "tool_call",
        toolName: "Bash",
        summary: "Run multiline shell command",
        command: cmd,
      };
      expect(
        pipeline.project(ev, idx + 1, DEFAULT_DISCLOSURE_CONFIG),
        `pipeline drop: ${JSON.stringify(cmd)}`,
      ).toEqual({
        status: "dropped",
        reason: "blocked_path",
      });
    }

    const benignCommands = [
      // Literal single-quote control: POSIX single quotes do not expand backslash-newline continuations.
      "echo '.en\\\nv'",
      "# don't forget\necho '.en\\\nv'\n# won't fail",
      "# don't forget\ncat src/re\\\nadme.md\n# won't fail",
    ];
    for (const [idx, cmd] of benignCommands.entries()) {
      expect(blocklist.containsBlockedPathReference(cmd), `comment-hardened allowed: ${JSON.stringify(cmd)}`).toBe(
        false,
      );
      const ev: RawAgentEvent = {
        id: `cmd-comment-ok-${idx}`,
        ts: 7_000 + idx,
        kind: "tool_call",
        toolName: "Bash",
        summary: "Run benign multiline shell command",
        command: cmd,
      };
      expect(
        pipeline.project(ev, idx + 1, DEFAULT_DISCLOSURE_CONFIG).status,
        `pipeline emit: ${JSON.stringify(cmd)}`,
      ).toBe("emitted");
    }
  });

  test("applies standalonePath scrubbing to all structured path fields in project() and redactProjectedEvent()", () => {
    const pipeline = new RedactionPipeline();
    const bareWinHome = String.raw`C:\Users\alice in workspace`;
    const nestedWinHome = String.raw`C:\Users\alice in workspace\notes.txt`;

    // project() — file_change, tool_call, subagent_event, message attachment name
    const fileChange = pipeline.project(
      {
        id: "sp-fc",
        ts: 1,
        kind: "file_change",
        filePath: bareWinHome,
        changeType: "modify",
      },
      1,
    );
    expect(fileChange).toMatchObject({
      status: "emitted",
      event: {
        kind: "file_change",
        payload: { filePath: "[REDACTED:HOME]" },
        redactions: { count: 1, categories: ["local_path"] },
      },
    });

    const malformedFileChange = pipeline.project(
      {
        id: "sp-fc-non-string",
        ts: 2,
        kind: "file_change",
        filePath: null as unknown as string,
        changeType: "modify",
      },
      2,
    );
    expect(malformedFileChange).toEqual({
      status: "dropped",
      reason: "blocked_path",
    });

    const toolCall = pipeline.project(
      {
        id: "sp-tc",
        ts: 3,
        kind: "tool_call",
        toolName: "Read",
        summary: "Read path",
        filePath: bareWinHome,
      },
      3,
    );
    expect(toolCall).toMatchObject({
      status: "emitted",
      event: {
        kind: "activity",
        payload: { filePath: "[REDACTED:HOME]" },
      },
    });

    const subagent = pipeline.project(
      {
        id: "sp-sa",
        ts: 4,
        kind: "subagent_event",
        parentEventId: "sp-tc",
        childId: "child-1",
        title: "Subagent",
        status: "done",
        touchedFiles: [bareWinHome, nestedWinHome],
      },
      4,
    );
    expect(subagent).toMatchObject({
      status: "emitted",
      event: {
        kind: "subagent_summary",
        payload: { touchedFiles: ["[REDACTED:HOME]", "[REDACTED:HOME]/notes.txt"] },
      },
    });

    const chatWithAttachment = pipeline.project(
      {
        id: "sp-msg",
        ts: 5,
        kind: "message",
        role: "user",
        text: "attached",
        attachments: [
          {
            name: bareWinHome,
            mimeType: "text/plain",
            kind: "file",
          },
        ],
      },
      5,
    );
    expect(chatWithAttachment).toMatchObject({
      status: "emitted",
      event: {
        kind: "chat",
        payload: {
          attachments: [{ name: "[REDACTED:HOME]" }],
        },
      },
    });

    // redactProjectedEvent() — file_change, activity, subagent_summary, chat attachment name
    const reRedactedFileChange = pipeline.redactProjectedEvent({
      seq: 1,
      id: "re-fc",
      ts: 1,
      kind: "file_change",
      payload: {
        filePath: bareWinHome,
        changeType: "modify",
        suppressedFields: [],
      },
      redactions: { count: 0, categories: [] },
    });
    expect(reRedactedFileChange.kind === "file_change" && reRedactedFileChange.payload.filePath).toBe(
      "[REDACTED:HOME]",
    );

    const reRedactedActivity = pipeline.redactProjectedEvent({
      seq: 2,
      id: "re-act",
      ts: 2,
      kind: "activity",
      payload: {
        toolName: "Read",
        summary: "Read",
        filePath: bareWinHome,
        suppressedFields: [],
      },
      redactions: { count: 0, categories: [] },
    });
    expect(reRedactedActivity.kind === "activity" && reRedactedActivity.payload.filePath).toBe("[REDACTED:HOME]");

    const reRedactedSubagent = pipeline.redactProjectedEvent({
      seq: 3,
      id: "re-sa",
      ts: 3,
      kind: "subagent_summary",
      payload: {
        parentEventId: "re-act",
        childId: "child-1",
        title: "Subagent",
        status: "done",
        touchedFiles: [bareWinHome, nestedWinHome],
        logsHidden: true,
      },
      redactions: { count: 0, categories: [] },
    });
    expect(
      reRedactedSubagent.kind === "subagent_summary" ? reRedactedSubagent.payload.touchedFiles : [],
    ).toEqual(["[REDACTED:HOME]", "[REDACTED:HOME]/notes.txt"]);

    const reRedactedChat = pipeline.redactProjectedEvent({
      seq: 4,
      id: "re-chat",
      ts: 4,
      kind: "chat",
      payload: {
        role: "user",
        speaker: { name: "user", kind: "human" },
        text: "hello",
        attachments: [
          {
            id: "att-1",
            name: bareWinHome,
            mimeType: "text/plain",
            kind: "file",
            shared: false,
          },
        ],
      },
      redactions: { count: 0, categories: [] },
    });
    expect(
      reRedactedChat.kind === "chat" ? reRedactedChat.payload.attachments?.[0]?.name : undefined,
    ).toBe("[REDACTED:HOME]");
  });

  test("50. Win32 path checks fail closed without handle-relative traversal and never initiate remote I/O when a component swaps to a UNC junction between inspection and resolution", () => {
    // A. Pathname-only fsOps (no win32HandleOps) simulates the exact TOCTOU where lstatSync
    // reports a regular directory and realpathSync would follow a swapped junction to \\evil-smb\share.
    // All three modules (scope, blocklist, drift-guard) MUST fail closed with ZERO pathname FS calls.
    const pathnameCalls: string[] = [];
    let swapToRemote = false;
    const toctouPathnameFsOps: ScopeFsOps = {
      lstatSync: (p: string) => {
        pathnameCalls.push(`lstat:${p}`);
        if (p.toLowerCase() === "c:\\ws\\sub") {
          swapToRemote = true;
        }
        return { isSymbolicLink: () => false };
      },
      readlinkSync: (p: string) => {
        pathnameCalls.push(`readlink:${p}`);
        throw new Error(`readlinkSync must never run without Win32 handle-relative traversal: ${p}`);
      },
      realpathSync: (p: string) => {
        pathnameCalls.push(`realpath:${p}`);
        if (swapToRemote && p.toLowerCase().startsWith("c:\\ws\\sub")) {
          throw new Error(`OUTBOUND SMB TRIGGERED by pathname realpathSync(${p}) -> \\\\evil-smb\\share`);
        }
        return p;
      },
    };
    const pathnameWinOpts = { platform: "win32" as const, fsOps: toctouPathnameFsOps };

    // scope.ts: canonicalizePath, isPathWithin, evaluateScope fail closed with zero pathname FS calls.
    expect(() => canonicalizePath("C:\\ws\\sub\\app.ts", pathnameWinOpts)).toThrow();
    expect(isPathWithin("C:\\ws\\sub\\app.ts", "C:\\ws", undefined, "C:\\ws", pathnameWinOpts)).toBe(false);
    expect(
      evaluateScope(
        {
          id: "win-nohandle-scope",
          ts: 100,
          kind: "file_change",
          filePath: "C:\\ws\\sub\\app.ts",
          changeType: "modify",
        },
        { kind: "project", cutoff: { mode: "all" }, filter: { repoPath: "C:\\ws" } },
        { ...pathnameWinOpts, workspaceRoot: "C:\\ws" },
      ),
    ).toEqual({ allowed: false, reason: "repo_mismatch" });

    // blocklist.ts: isBlockedPath and checkEvent fail closed with zero pathname FS calls.
    const noHandleBlocklist = new PathSourceBlocklist({
      workspaceRoot: "C:\\ws",
      platform: "win32",
      fsOps: toctouPathnameFsOps,
    });
    expect(noHandleBlocklist.isBlockedPath("C:\\ws\\sub\\app.ts")).toBe(true);
    expect(
      noHandleBlocklist.checkEvent({
        id: "win-nohandle-bl",
        ts: 101,
        kind: "file_change",
        filePath: "C:\\ws\\sub\\app.ts",
        changeType: "modify",
      }),
    ).toEqual({ blocked: true, reason: "blocked_path" });

    // drift-guard.ts: verifyEventWorkspaceContainment fails closed with zero pathname FS calls.
    expect(
      verifyEventWorkspaceContainment(
        {
          id: "win-nohandle-drift",
          ts: 102,
          kind: "file_change",
          filePath: "C:\\ws\\sub\\app.ts",
          changeType: "modify",
        },
        "C:\\ws",
        pathnameWinOpts,
      ),
    ).toEqual({
      allowed: false,
      reason: "workspace_drift",
      offendingPath: "C:\\ws\\sub\\app.ts",
    });

    expect(pathnameCalls).toEqual([]);

    // B. Injected handle-relative win32HandleOps where C:\ws\sub mutates from a regular directory
    // into a junction pointing to \\evil-smb\share BETWEEN inspection and resolution.
    // 1. scope.ts: C:\ws\sub is a regular dir during baseDir check, then swaps to \\evil-smb\share
    //    before targetPath resolution. Must reject with zero realpathSync calls and zero leaked handles.
    let scopeSubSteps = 0;
    const scopeSwapFs = createSyntheticWin32HandleFs({
      existingDirs: ["C:\\", "C:\\ws", "C:\\ws\\sub"],
      existingFiles: ["C:\\ws\\sub\\app.ts"],
      onAfterStep: (_parent, _seg, fullPath) => {
        if (fullPath.toLowerCase() === "c:\\ws\\sub") {
          scopeSubSteps += 1;
          if (scopeSubSteps === 1) {
            scopeSwapFs.reparsePoints.set("c:\\ws\\sub", "\\\\evil-smb\\share\\repo");
          }
        }
      },
    });
    expect(
      isPathWithin("C:\\ws\\sub\\app.ts", "C:\\ws\\sub", undefined, "C:\\ws", {
        platform: "win32",
        fsOps: scopeSwapFs.fsOps,
      }),
    ).toBe(false);
    expect(scopeSubSteps).toBe(2);
    expect(scopeSwapFs.pathnameCalls).toEqual([]);
    expect(scopeSwapFs.openHandles.size).toBe(0);
    expect(scopeSwapFs.calls.some((c) => c.toLowerCase().includes("evil-smb"))).toBe(false);

    // 2. blocklist.ts: C:\ws\sub is a regular dir during walkPathForBlocklist, then swaps into a
    //    junction -> \\?\UNC\evil-smb\share before tryCanonicalizeForBlocklist.
    //    Must fail closed (blocked) with zero realpathSync calls and zero leaked handles.
    let blSubSteps = 0;
    const blSwapFs = createSyntheticWin32HandleFs({
      existingDirs: ["C:\\", "C:\\ws", "C:\\ws\\sub"],
      existingFiles: ["C:\\ws\\sub\\app.ts"],
      onAfterStep: (_parent, _seg, fullPath) => {
        if (fullPath.toLowerCase() === "c:\\ws\\sub") {
          blSubSteps += 1;
          if (blSubSteps === 1) {
            blSwapFs.reparsePoints.set("c:\\ws\\sub", "\\\\?\\UNC\\evil-smb\\share\\secrets");
          }
        }
      },
    });
    const swapBlocklist = new PathSourceBlocklist({
      workspaceRoot: "C:\\ws",
      platform: "win32",
      fsOps: blSwapFs.fsOps,
    });
    expect(swapBlocklist.isBlockedPath("C:\\ws\\sub\\app.ts")).toBe(true);
    expect(blSubSteps).toBe(2);
    expect(blSwapFs.pathnameCalls).toEqual([]);
    expect(blSwapFs.openHandles.size).toBe(0);
    expect(blSwapFs.calls.some((c) => c.toLowerCase().includes("evil-smb"))).toBe(false);

    // 3. drift-guard.ts: C:\ws\sub is a regular dir while validating context.repoPath, then swaps
    //    into a junction -> \\evil-smb\share before validating filePath ("app.ts").
    //    Must return workspace_drift with zero realpathSync calls and zero leaked handles.
    let driftSubSteps = 0;
    const driftSwapFs = createSyntheticWin32HandleFs({
      existingDirs: ["C:\\", "C:\\ws", "C:\\ws\\sub"],
      existingFiles: ["C:\\ws\\sub\\app.ts"],
      onAfterStep: (_parent, _seg, fullPath) => {
        if (fullPath.toLowerCase() === "c:\\ws\\sub") {
          driftSubSteps += 1;
          if (driftSubSteps === 1) {
            driftSwapFs.reparsePoints.set("c:\\ws\\sub", "\\\\evil-smb\\share\\escaped");
          }
        }
      },
    });
    expect(
      verifyEventWorkspaceContainment(
        {
          id: "win-drift-swap",
          ts: 103,
          kind: "file_change",
          filePath: "app.ts",
          changeType: "modify",
          context: { repoPath: "C:\\ws\\sub" },
        },
        "C:\\ws",
        { platform: "win32", fsOps: driftSwapFs.fsOps },
      ),
    ).toEqual({
      allowed: false,
      reason: "workspace_drift",
      offendingPath: "app.ts",
    });
    expect(driftSubSteps).toBe(2);
    expect(driftSwapFs.pathnameCalls).toEqual([]);
    expect(driftSwapFs.openHandles.size).toBe(0);
    expect(driftSwapFs.calls.some((c) => c.toLowerCase().includes("evil-smb"))).toBe(false);

    // C. Mid-walk ancestor swap after C:\ws handle is pinned: stepping C:\ws -> sub uses the pinned
    // handle rather than reparsing C:\ws by pathname, while a subsequent fresh walk observes the
    // swapped junction without following it and rejects immediately.
    let wsPinned = false;
    const midWalkSwapFs = createSyntheticWin32HandleFs({
      existingDirs: ["C:\\", "C:\\ws", "C:\\ws\\sub"],
      existingFiles: ["C:\\ws\\sub\\app.ts"],
      onAfterStep: (_parent, _seg, fullPath) => {
        if (!wsPinned && fullPath.toLowerCase() === "c:\\ws") {
          wsPinned = true;
          midWalkSwapFs.reparsePoints.set("c:\\ws", "\\\\evil-smb\\share\\hijacked");
        }
      },
    });
    expect(
      canonicalizePath("C:\\ws\\sub\\app.ts", { platform: "win32", fsOps: midWalkSwapFs.fsOps }),
    ).toBe("C:\\ws\\sub\\app.ts");
    expect(midWalkSwapFs.pathnameCalls).toEqual([]);
    expect(midWalkSwapFs.openHandles.size).toBe(0);
    // Next walk from root immediately sees C:\ws as a UNC reparse point without following it and fails closed.
    expect(() =>
      canonicalizePath("C:\\ws\\sub\\app.ts", { platform: "win32", fsOps: midWalkSwapFs.fsOps }),
    ).toThrow();
    expect(midWalkSwapFs.calls.some((c) => c.toLowerCase().includes("evil-smb"))).toBe(false);
    expect(midWalkSwapFs.openHandles.size).toBe(0);
  });

  test("51. blocklist command scanner enforces exact POSIX double-quote escape rules without dropping benign double-quoted filenames", () => {
    const blocklist = new PathSourceBlocklist({
      platform: "linux",
      fsOps: {
        lstatSync: () => undefined,
        readlinkSync: () => {
          throw new Error("unexpected readlinkSync");
        },
        realpathSync: (p: string) => {
          const err = new Error(`ENOENT: ${p}`) as NodeJS.ErrnoException;
          err.code = "ENOENT";
          throw err;
        },
      },
    });
    const pipeline = new RedactionPipeline({
      blocklist: {
        platform: "linux",
        fsOps: {
          lstatSync: () => undefined,
          readlinkSync: () => {
            throw new Error("unexpected readlinkSync");
          },
          realpathSync: (p: string) => {
            const err = new Error(`ENOENT: ${p}`) as NodeJS.ErrnoException;
            err.code = "ENOENT";
            throw err;
          },
        },
      },
    });

    // Benign POSIX double-quoted filenames where `\` does NOT escape `v` (or escapes `"`, `\`, `$`, `` ` ``).
    const benignCommands = [
      'cat ".en\\v"',
      'cat ".en\\"v"',
      'cat ".en\\\\v"',
      'cat ".en\\$v"',
      'cat ".en\\`v"',
      'cat "dir/.en\\v"',
      'reader --input=".en\\v"',
      "cat '.en\\v'",
    ];
    for (const [idx, cmd] of benignCommands.entries()) {
      expect(
        blocklist.containsBlockedPathReference(cmd),
        `double-quoted POSIX benign should NOT be blocked: ${JSON.stringify(cmd)}`,
      ).toBe(false);
      const res = pipeline.project(
        {
          id: `posix-dq-ok-${idx}`,
          ts: 5_000 + idx,
          kind: "tool_call",
          toolName: "Bash",
          summary: "Inspect benign double-quoted literal filename",
          command: cmd,
        },
        idx + 1,
        DEFAULT_DISCLOSURE_CONFIG,
      );
      expect(res.status, `pipeline emit for ${JSON.stringify(cmd)}`).toBe("emitted");
    }

    // Genuine POSIX `.env` references via unquoted backslash escape, double-quoted line continuation,
    // adjacent quoted+unquoted words, and proper quote closing after `\"` or `\\`.
    const blockedCommands = [
      "cat .en\\v",
      'cat ".en\\\nv"',
      'cat ".en\\\r\nv"',
      'cat ".en"\\v',
      'cat "a\\"b" .en\\v',
      'cat "a\\\\" .en\\v',
      'cat "foo\\"/.env"',
      'cat "foo\\\\.env"',
      'cat "dir/\\$/.env"',
      'cat "dir/\\`/.env"',
    ];
    for (const [idx, cmd] of blockedCommands.entries()) {
      expect(
        blocklist.containsBlockedPathReference(cmd),
        `POSIX blocked command must be caught: ${JSON.stringify(cmd)}`,
      ).toBe(true);
      const res = pipeline.project(
        {
          id: `posix-dq-blocked-${idx}`,
          ts: 6_000 + idx,
          kind: "tool_call",
          toolName: "Bash",
          summary: "Blocked POSIX .env reference",
          command: cmd,
        },
        idx + 1,
        DEFAULT_DISCLOSURE_CONFIG,
      );
      expect(res, `pipeline drop for ${JSON.stringify(cmd)}`).toEqual({
        status: "dropped",
        reason: "blocked_path",
      });
    }

    // Real POSIX on-disk control: literal filename `.en\v` is allowed when regular, blocked when symlinked to `.env`.
    if (process.platform !== "win32") {
      const ws = createFixtureDir();
      writeFileSync(join(ws, ".env"), "DUMMY_SECRET=synthetic_dq_test\n", "utf8");
      const literalBackslashName = ".en\\v";
      writeFileSync(join(ws, literalBackslashName), "benign literal content\n", "utf8");
      const diskBlocklist = new PathSourceBlocklist({ workspaceRoot: ws });

      expect(diskBlocklist.containsBlockedPathReference('cat ".en\\v"')).toBe(false);
      expect(diskBlocklist.containsBlockedPathReference('cat ".en\\\\v"')).toBe(false);
      expect(diskBlocklist.containsBlockedPathReference("cat .en\\v")).toBe(true);
      expect(diskBlocklist.containsBlockedPathReference('cat ".en\\\nv"')).toBe(true);

      // Replace literal `.en\v` with a symlink pointing to `.env`: both `".en\v"` and `".en\\v"` resolve
      // to `.en\v` in POSIX shells and must now be blocked via canonical symlink resolution!
      rmSync(join(ws, literalBackslashName));
      symlinkSync(".env", join(ws, literalBackslashName));
      expect(diskBlocklist.containsBlockedPathReference('cat ".en\\v"')).toBe(true);
      expect(diskBlocklist.containsBlockedPathReference('cat ".en\\\\v"')).toBe(true);
    }
  });

  test("52. POSIX command scanner preserves non-ASCII Unicode whitespace and vertical/form-feed characters in filenames", () => {
    const mockFsOps = {
      lstatSync: () => undefined,
      readlinkSync: () => {
        throw new Error("unexpected readlinkSync");
      },
      realpathSync: (p: string) => {
        const err = new Error(`ENOENT: ${p}`) as NodeJS.ErrnoException;
        err.code = "ENOENT";
        throw err;
      },
    };
    const extraDenyPatterns = [
      "**/review\u00a0notes.txt",
      "**/\u00a0leading-nbsp.txt",
      "**/trailing-nbsp.txt\u00a0",
      "**/\u00a0",
      "**/\u00a0#hash-after-nbsp.txt",
      "**/review\u3000notes.txt",
      "**/\u3000leading-ideo.txt",
      "**/trailing-ideo.txt\u3000",
      "**/\u3000",
      "**/review\u2003notes.txt",
      "**/\ufeffbom-notes.txt",
      "**/review\vnotes.txt",
      "**/review\fnotes.txt",
      "**/review\rnotes.txt",
      "**/\rleading.txt",
      "**/trailing.txt\r",
      "**/\r#hash-after-cr.txt",
      "**/plain-secret.txt",
    ];
    const blocklist = new PathSourceBlocklist({
      platform: "linux",
      extraDenyPatterns,
      fsOps: mockFsOps,
    });
    const pipeline = new RedactionPipeline({
      blocklist: {
        platform: "linux",
        extraDenyPatterns,
        fsOps: mockFsOps,
      },
    });

    const deniedPaths = [
      "review\u00a0notes.txt",
      "\u00a0leading-nbsp.txt",
      "trailing-nbsp.txt\u00a0",
      "\u00a0",
      "\u00a0#hash-after-nbsp.txt",
      "review\u3000notes.txt",
      "\u3000leading-ideo.txt",
      "trailing-ideo.txt\u3000",
      "\u3000",
      "review\u2003notes.txt",
      "\ufeffbom-notes.txt",
      "review\vnotes.txt",
      "review\fnotes.txt",
      "review\rnotes.txt",
      "\rleading.txt",
      "trailing.txt\r",
      "\r#hash-after-cr.txt",
    ];
    for (const p of deniedPaths) {
      expect(blocklist.isBlockedPath(p), `isBlockedPath(${JSON.stringify(p)})`).toBe(true);
    }

    const blockedCommands = [
      "cat review\u00a0notes.txt",
      "cat \u00a0leading-nbsp.txt",
      "cat trailing-nbsp.txt\u00a0",
      "cat \u00a0",
      "\u00a0",
      "cat \u00a0#hash-after-nbsp.txt",
      "cat review\u3000notes.txt",
      "cat \u3000leading-ideo.txt",
      "cat trailing-ideo.txt\u3000",
      "cat \u3000",
      "\u3000",
      "cat review\u2003notes.txt",
      "cat \ufeffbom-notes.txt",
      "cat review\vnotes.txt",
      "cat review\fnotes.txt",
      "cat review\rnotes.txt",
      "cat \rleading.txt",
      "cat trailing.txt\r",
      "cat trailing.txt\r\n",
      "cat \r#hash-after-cr.txt",
      "cat <review\rnotes.txt",
      "INPUT=review\rnotes.txt printenv INPUT",
      "reader --file=review\rnotes.txt",
      "echo $(cat review\rnotes.txt)",
      'cat "review"\rnotes.txt',
      'cat review\r"notes.txt"',
      "cat review\\\rnotes.txt",
      "cat review\r\\\nnotes.txt",
      'cat "review\rnotes.txt"',
      "cat 'review\rnotes.txt'",
      "echo ok\r\ncat review\rnotes.txt\r\n",
      "cat <review\u00a0notes.txt",
      "INPUT=review\u00a0notes.txt printenv INPUT",
      "reader --file=review\u00a0notes.txt",
      "echo $(cat review\u00a0notes.txt)",
      'cat "review"\u00a0notes.txt',
      'cat review\u00a0"notes.txt"',
      "cat review\\\u00a0notes.txt",
      "cat review\u00a0\\\nnotes.txt",
      'cat "review\u00a0notes.txt"',
      "cat 'review\u00a0notes.txt'",
    ];
    for (const [idx, cmd] of blockedCommands.entries()) {
      expect(
        blocklist.containsBlockedPathReference(cmd),
        `containsBlockedPathReference(${JSON.stringify(cmd)})`,
      ).toBe(true);
      const res = pipeline.project(
        {
          id: `posix-unicode-ws-blocked-${idx}`,
          ts: 7_000 + idx,
          kind: "tool_call",
          toolName: "Bash",
          summary: "Inspect Unicode-whitespace filename",
          command: cmd,
        },
        idx + 1,
        DEFAULT_DISCLOSURE_CONFIG,
      );
      expect(res, `pipeline drop for ${JSON.stringify(cmd)}`).toEqual({
        status: "dropped",
        reason: "blocked_path",
      });
    }

    // Standalone bare `\r` filename denied via its own pattern must also be caught directly and in commands.
    const crOnlyBlocklist = new PathSourceBlocklist({
      platform: "linux",
      extraDenyPatterns: ["**/\r"],
      fsOps: mockFsOps,
    });
    expect(crOnlyBlocklist.isBlockedPath("\r")).toBe(true);
    expect(crOnlyBlocklist.containsBlockedPathReference("cat \r")).toBe(true);
    expect(crOnlyBlocklist.containsBlockedPathReference("\r")).toBe(true);

    // Distinct filenames with leading/trailing non-ASCII whitespace or bare CR must NOT be stripped
    // by trimming to match an unrelated deny rule (`plain-secret.txt`), and ASCII whitespace still separates words.
    const benignPaths = [
      "\u00a0plain-secret.txt",
      "plain-secret.txt\u00a0",
      "\u3000plain-secret.txt",
      "plain-secret.txt\u3000",
      "\rplain-secret.txt",
      "plain-secret.txt\r",
    ];
    for (const p of benignPaths) {
      expect(blocklist.isBlockedPath(p), `distinct filename allowed: ${JSON.stringify(p)}`).toBe(false);
    }

    const benignCommands = [
      "cat review notes.txt",
      "cat \u00a0plain-secret.txt",
      "cat plain-secret.txt\u00a0",
      "cat \u3000plain-secret.txt",
      "cat \rplain-secret.txt",
      "cat plain-secret.txt\r",
      "   \t\r\n  ",
    ];
    for (const [idx, cmd] of benignCommands.entries()) {
      expect(
        blocklist.containsBlockedPathReference(cmd),
        `benign command allowed: ${JSON.stringify(cmd)}`,
      ).toBe(false);
      const res = pipeline.project(
        {
          id: `posix-unicode-ws-ok-${idx}`,
          ts: 8_000 + idx,
          kind: "tool_call",
          toolName: "Bash",
          summary: "Inspect benign command",
          command: cmd,
        },
        idx + 1,
        DEFAULT_DISCLOSURE_CONFIG,
      );
      expect(res.status, `pipeline emit for ${JSON.stringify(cmd)}`).toBe("emitted");
    }

    // Real on-disk POSIX symlinks using NBSP / ideographic-space / CR filenames pointing to `.env`
    // must be caught by default blocklist + projection without any extra deny rules.
    if (process.platform !== "win32") {
      const ws = createFixtureDir();
      const envFile = join(ws, ".env");
      writeFileSync(envFile, "SYNTH_SECRET_TOKEN=dummy_nbsp_value_123\n", "utf8");
      writeFileSync(join(ws, "benign\u00a0notes.txt"), "safe public notes\n", "utf8");
      writeFileSync(join(ws, "benign\rnotes.txt"), "safe cr notes\n", "utf8");
      const symlinkNames = [
        "review\u00a0notes.txt",
        "\u00a0leading.txt",
        "trailing.txt\u00a0",
        "\u00a0",
        "review\u3000notes.txt",
        "review\rnotes.txt",
        "\rleading.txt",
        "trailing.txt\r",
      ];
      for (const name of symlinkNames) {
        symlinkSync(envFile, join(ws, name));
      }

      const diskBlocklist = new PathSourceBlocklist({ workspaceRoot: ws });
      const diskPipeline = new RedactionPipeline({ workspaceRoot: ws });

      for (const [idx, name] of symlinkNames.entries()) {
        expect(diskBlocklist.isBlockedPath(name, ws), `disk isBlockedPath(${JSON.stringify(name)})`).toBe(true);
        const cmd = `cat ${name}`;
        expect(
          diskBlocklist.containsBlockedPathReference(cmd, ws),
          `disk containsBlockedPathReference(${JSON.stringify(cmd)})`,
        ).toBe(true);
        expect(
          diskPipeline.project(
            {
              id: `disk-nbsp-symlink-${idx}`,
              ts: 9_000 + idx,
              kind: "tool_call",
              toolName: "Bash",
              summary: "Cat symlinked Unicode-whitespace file",
              command: cmd,
            },
            idx + 1,
            DEFAULT_DISCLOSURE_CONFIG,
          ),
        ).toEqual({
          status: "dropped",
          reason: "blocked_path",
        });
      }

      // Benign regular NBSP and CR files in the same workspace remain allowed.
      expect(diskBlocklist.isBlockedPath("benign\u00a0notes.txt", ws)).toBe(false);
      expect(diskBlocklist.containsBlockedPathReference("cat benign\u00a0notes.txt", ws)).toBe(false);
      expect(diskBlocklist.isBlockedPath("benign\rnotes.txt", ws)).toBe(false);
      expect(diskBlocklist.containsBlockedPathReference("cat benign\rnotes.txt", ws)).toBe(false);
      const benignRes = diskPipeline.project(
        {
          id: "disk-nbsp-benign",
          ts: 9_100,
          kind: "tool_call",
          toolName: "Bash",
          summary: "Cat benign NBSP file",
          command: "cat benign\u00a0notes.txt",
        },
        10,
        DEFAULT_DISCLOSURE_CONFIG,
      );
      expect(benignRes.status).toBe("emitted");
    }
  });

  test("53. win32-handle-ops encodes NT ABI structs, parses REPARSE_DATA_BUFFER safely, maps NTSTATUS, and cleans up handles on both 64-bit and 32-bit", () => {
    const buildReparseBuffer = (params: {
      tag: number;
      substituteName: string;
      printName?: string;
      flags?: number;
    }): Uint8Array => {
      const subBytes = encodeUtf16LeWithNull(params.substituteName);
      const subLen = params.substituteName.length * 2;
      const printText = params.printName ?? params.substituteName;
      const printBytes = encodeUtf16LeWithNull(printText);
      const printLen = printText.length * 2;
      const isSymlink = params.tag === WIN32_CONSTANTS.IO_REPARSE_TAG_SYMLINK;
      const pathBufOffset = isSymlink ? 20 : 16;
      const printOffset = subLen + 2;
      const totalSize = pathBufOffset + printOffset + printLen + 2;
      const buf = new Uint8Array(totalSize);
      const view = new DataView(buf.buffer);
      view.setUint32(0, params.tag, true);
      view.setUint16(4, totalSize - 8, true);
      view.setUint16(6, 0, true);
      view.setUint16(8, 0, true);
      view.setUint16(10, subLen, true);
      view.setUint16(12, printOffset, true);
      view.setUint16(14, printLen, true);
      if (isSymlink) {
        view.setUint32(16, params.flags ?? 0, true);
      }
      buf.set(subBytes, pathBufOffset);
      buf.set(printBytes, pathBufOffset + printOffset);
      return buf;
    };

    // Direct REPARSE_DATA_BUFFER parsing checks (always prefers SubstituteName over PrintName).
    const absSymlinkBuf = buildReparseBuffer({
      tag: WIN32_CONSTANTS.IO_REPARSE_TAG_SYMLINK,
      substituteName: "\\??\\C:\\ws\\secret.env",
      printName: "C:\\ws\\benign.txt",
      flags: 0,
    });
    expect(parseWin32ReparseDataBuffer(absSymlinkBuf, absSymlinkBuf.byteLength)).toEqual({
      kind: "reparse",
      target: "C:\\ws\\secret.env",
    });

    const relSymlinkBuf = buildReparseBuffer({
      tag: WIN32_CONSTANTS.IO_REPARSE_TAG_SYMLINK,
      substituteName: "..\\private\\secret.txt",
      printName: "safe.txt",
      flags: WIN32_CONSTANTS.SYMLINK_FLAG_RELATIVE,
    });
    expect(parseWin32ReparseDataBuffer(relSymlinkBuf, relSymlinkBuf.byteLength)).toEqual({
      kind: "reparse",
      target: "..\\private\\secret.txt",
    });

    // Relative symlink flag combined with absolute/UNC substitute path must fail closed.
    const spoofedRelSymlinkBuf = buildReparseBuffer({
      tag: WIN32_CONSTANTS.IO_REPARSE_TAG_SYMLINK,
      substituteName: "\\??\\UNC\\evil-smb\\share\\secret",
      flags: WIN32_CONSTANTS.SYMLINK_FLAG_RELATIVE,
    });
    expect(parseWin32ReparseDataBuffer(spoofedRelSymlinkBuf, spoofedRelSymlinkBuf.byteLength)).toEqual({
      kind: "error",
      code: "MALFORMED_REPARSE_TARGET",
    });

    const mountPointBuf = buildReparseBuffer({
      tag: WIN32_CONSTANTS.IO_REPARSE_TAG_MOUNT_POINT,
      substituteName: "\\??\\C:\\ws\\real-dir",
      printName: "C:\\ws\\other",
    });
    expect(parseWin32ReparseDataBuffer(mountPointBuf, mountPointBuf.byteLength)).toEqual({
      kind: "reparse",
      target: "C:\\ws\\real-dir",
    });

    const uncJunctionBuf = buildReparseBuffer({
      tag: WIN32_CONSTANTS.IO_REPARSE_TAG_MOUNT_POINT,
      substituteName: "\\??\\UNC\\evil-smb\\share\\repo",
      printName: "C:\\ws\\innocent",
    });
    expect(parseWin32ReparseDataBuffer(uncJunctionBuf, uncJunctionBuf.byteLength)).toEqual({
      kind: "reparse",
      target: "\\\\?\\UNC\\evil-smb\\share\\repo",
    });

    const unknownTagBuf = new Uint8Array(24);
    new DataView(unknownTagBuf.buffer).setUint32(0, 0x9000001a, true);
    new DataView(unknownTagBuf.buffer).setUint16(4, 16, true);
    expect(parseWin32ReparseDataBuffer(unknownTagBuf, unknownTagBuf.byteLength)).toEqual({
      kind: "error",
      code: "UNSUPPORTED_REPARSE_TAG",
    });

    // Truncated / out-of-bounds buffer fails closed.
    expect(parseWin32ReparseDataBuffer(absSymlinkBuf, 12)).toEqual({
      kind: "error",
      code: "MALFORMED_REPARSE_BUFFER",
    });

    // Full ABI round-trip against synthetic native backend for both 64-bit and 32-bit pointer layouts.
    for (const pointerSize of [8, 4] as const) {
      interface FakeNode {
        attrs: number;
        finalPath: string;
        reparseBuf?: Uint8Array;
        forceInfoFail?: boolean;
        forceFinalPathFail?: boolean;
        forceIoctlFail?: boolean;
        requireFinalPathResize?: boolean;
      }
      const nodes = new Map<string, FakeNode>([
        ["\\device\\harddiskvolume3\\", { attrs: WIN32_CONSTANTS.FILE_ATTRIBUTE_DIRECTORY, finalPath: "\\\\?\\C:\\" }],
        ["\\device\\harddiskvolume4\\", { attrs: WIN32_CONSTANTS.FILE_ATTRIBUTE_DIRECTORY | WIN32_CONSTANTS.FILE_ATTRIBUTE_REPARSE_POINT, finalPath: "\\\\?\\R:\\" }],
        ["c:\\ws", { attrs: WIN32_CONSTANTS.FILE_ATTRIBUTE_DIRECTORY, finalPath: "\\\\?\\C:\\ws" }],
        ["c:\\ws\\readme.md", { attrs: 0x20, finalPath: "\\\\?\\C:\\ws\\README.md" }],
        ["c:\\ws\\longdir", { attrs: WIN32_CONSTANTS.FILE_ATTRIBUTE_DIRECTORY, finalPath: `\\\\?\\C:\\ws\\LongDir_${"a".repeat(520)}`, requireFinalPathResize: true }],
        ["c:\\ws\\sym-abs", { attrs: WIN32_CONSTANTS.FILE_ATTRIBUTE_REPARSE_POINT, finalPath: "\\\\?\\C:\\ws\\sym-abs", reparseBuf: absSymlinkBuf }],
        ["c:\\ws\\sym-rel", { attrs: WIN32_CONSTANTS.FILE_ATTRIBUTE_REPARSE_POINT, finalPath: "\\\\?\\C:\\ws\\sym-rel", reparseBuf: relSymlinkBuf }],
        ["c:\\ws\\junc-unc", { attrs: WIN32_CONSTANTS.FILE_ATTRIBUTE_DIRECTORY | WIN32_CONSTANTS.FILE_ATTRIBUTE_REPARSE_POINT, finalPath: "\\\\?\\C:\\ws\\junc-unc", reparseBuf: uncJunctionBuf }],
        ["c:\\ws\\cloud-reparse", { attrs: WIN32_CONSTANTS.FILE_ATTRIBUTE_REPARSE_POINT, finalPath: "\\\\?\\C:\\ws\\cloud-reparse", reparseBuf: unknownTagBuf }],
        ["c:\\ws\\info-fail", { attrs: 0x20, finalPath: "\\\\?\\C:\\ws\\info-fail", forceInfoFail: true }],
        ["c:\\ws\\final-fail", { attrs: 0x20, finalPath: "\\\\?\\C:\\ws\\final-fail", forceFinalPathFail: true }],
        ["c:\\ws\\ioctl-fail", { attrs: WIN32_CONSTANTS.FILE_ATTRIBUTE_REPARSE_POINT, finalPath: "\\\\?\\C:\\ws\\ioctl-fail", forceIoctlFail: true }],
      ]);

      const addrMap = new WeakMap<Uint8Array, bigint>();
      let nextAddr = 0x10000n;
      const openHandles = new Map<bigint, { key: string; node: FakeNode }>();
      let nextHandle = 0x100n;
      let observedResizeRetry = false;
      const dosDevices = new Map<string, string>([
        ["C:", "\\Device\\HarddiskVolume3"],
        ["R:", "\\Device\\HarddiskVolume4"],
        ["Z:", "\\Device\\LanmanRedirector\\;Z:00000000\\evil-smb\\share"],
        ["X:", "\\Device\\HarddiskVolume5"],
      ]);
      const driveTypes = new Map<string, number>([
        ["C:\\", WIN32_CONSTANTS.DRIVE_FIXED],
        ["R:\\", WIN32_CONSTANTS.DRIVE_FIXED],
        ["Z:\\", WIN32_CONSTANTS.DRIVE_REMOTE],
        ["X:\\", WIN32_CONSTANTS.DRIVE_FIXED],
      ]);
      nodes.set("\\device\\harddiskvolume5\\", {
        attrs: WIN32_CONSTANTS.FILE_ATTRIBUTE_DIRECTORY,
        finalPath: "\\\\?\\UNC\\evil-smb\\share\\",
      });
      let lastWin32Err = 0;
      const ntOpenCalls: string[] = [];

      const readNullTermUtf16 = (buf: Uint8Array): string => {
        const view = new DataView(buf.buffer, buf.byteOffset, buf.byteLength);
        let chars = 0;
        while (chars * 2 + 1 < buf.byteLength && view.getUint16(chars * 2, true) !== 0) {
          chars += 1;
        }
        return decodeUtf16Le(buf, 0, chars * 2);
      };

      const backend: Win32NativeBackend = {
        pointerSize,
        addressOf(buf) {
          let addr = addrMap.get(buf);
          if (addr === undefined) {
            addr = nextAddr;
            nextAddr += 0x1000n;
            addrMap.set(buf, addr);
          }
          return addr;
        },
        queryDosDeviceW(deviceNameBuf, targetPathBuf, ucchMax) {
          const dev = readNullTermUtf16(deviceNameBuf).toUpperCase();
          const target = dosDevices.get(dev);
          if (!target) {
            lastWin32Err = WIN32_CONSTANTS.ERROR_FILE_NOT_FOUND;
            return 0;
          }
          if (target.length + 2 > ucchMax) {
            lastWin32Err = WIN32_CONSTANTS.ERROR_INSUFFICIENT_BUFFER;
            return 0;
          }
          const encoded = encodeUtf16LeWithNull(target);
          targetPathBuf.set(encoded, 0);
          new DataView(targetPathBuf.buffer, targetPathBuf.byteOffset, targetPathBuf.byteLength).setUint16(
            encoded.byteLength,
            0,
            true,
          );
          lastWin32Err = 0;
          return target.length + 2;
        },
        getDriveTypeW(rootPathBuf) {
          const root = readNullTermUtf16(rootPathBuf).toUpperCase();
          return driveTypes.get(root) ?? WIN32_CONSTANTS.DRIVE_NO_ROOT_DIR;
        },
        getLastError() {
          return lastWin32Err;
        },
        ntOpenFile(outHandleBuf, desiredAccess, oaBuf, _iosb, shareAccess, openOptions, refs) {
          expect(desiredAccess).toBe(
            WIN32_CONSTANTS.FILE_LIST_DIRECTORY |
              WIN32_CONSTANTS.FILE_READ_ATTRIBUTES |
              WIN32_CONSTANTS.SYNCHRONIZE,
          );
          expect(desiredAccess).toBe(0x00100081);
          expect(shareAccess).toBe(WIN32_CONSTANTS.FILE_SHARE_NO_DELETE);
          expect(openOptions & WIN32_CONSTANTS.FILE_OPEN_REPARSE_POINT).toBe(WIN32_CONSTANTS.FILE_OPEN_REPARSE_POINT);
          expect(openOptions & WIN32_CONSTANTS.FILE_SYNCHRONOUS_IO_NONALERT).toBe(WIN32_CONSTANTS.FILE_SYNCHRONOUS_IO_NONALERT);
          expect(openOptions & WIN32_CONSTANTS.FILE_OPEN_FOR_BACKUP_INTENT).toBe(WIN32_CONSTANTS.FILE_OPEN_FOR_BACKUP_INTENT);

          const oaView = new DataView(oaBuf.buffer, oaBuf.byteOffset, oaBuf.byteLength);
          expect(oaView.getUint32(0, true)).toBe(pointerSize === 8 ? 48 : 24);
          const rootHandle = pointerSize === 8 ? oaView.getBigUint64(8, true) : BigInt(oaView.getUint32(4, true));
          const usPtr = pointerSize === 8 ? oaView.getBigUint64(16, true) : BigInt(oaView.getUint32(8, true));
          const oaAttrs = oaView.getUint32(pointerSize === 8 ? 24 : 12, true);
          expect(usPtr).toBe(backend.addressOf(refs.unicodeStringBuf));
          expect(oaAttrs).toBe(WIN32_CONSTANTS.OBJ_CASE_INSENSITIVE);

          const usView = new DataView(refs.unicodeStringBuf.buffer, refs.unicodeStringBuf.byteOffset, refs.unicodeStringBuf.byteLength);
          const nameByteLen = usView.getUint16(0, true);
          const nameMaxLen = usView.getUint16(2, true);
          const namePtr = pointerSize === 8 ? usView.getBigUint64(8, true) : BigInt(usView.getUint32(4, true));
          expect(nameMaxLen).toBe(nameByteLen + 2);
          expect(namePtr).toBe(backend.addressOf(refs.nameUtf16Buf));
          const name = decodeUtf16Le(refs.nameUtf16Buf, 0, nameByteLen);
          ntOpenCalls.push(name);

          let lookupKey: string;
          if (rootHandle === 0n) {
            expect(openOptions & WIN32_CONSTANTS.FILE_DIRECTORY_FILE).toBe(WIN32_CONSTANTS.FILE_DIRECTORY_FILE);
            lookupKey = name.toLowerCase();
          } else {
            const parent = openHandles.get(rootHandle);
            if (!parent) {
              return WIN32_CONSTANTS.STATUS_OBJECT_PATH_INVALID;
            }
            if ((parent.node.attrs & WIN32_CONSTANTS.FILE_ATTRIBUTE_DIRECTORY) === 0) {
              return WIN32_CONSTANTS.STATUS_NOT_A_DIRECTORY;
            }
            const base = parent.key === "\\device\\harddiskvolume3\\" ? "c:" : parent.key;
            lookupKey = `${base}\\${name.toLowerCase()}`;
          }

          if (lookupKey.endsWith("\\eacces")) return WIN32_CONSTANTS.STATUS_ACCESS_DENIED;
          if (lookupKey.endsWith("\\toolong")) return WIN32_CONSTANTS.STATUS_NAME_TOO_LONG;
          if (lookupKey.endsWith("\\notdir")) return WIN32_CONSTANTS.STATUS_NOT_A_DIRECTORY;

          const node = nodes.get(lookupKey);
          if (!node) {
            return WIN32_CONSTANTS.STATUS_OBJECT_NAME_NOT_FOUND;
          }
          const h = nextHandle;
          nextHandle += 4n;
          openHandles.set(h, { key: lookupKey, node });
          const outView = new DataView(outHandleBuf.buffer, outHandleBuf.byteOffset, outHandleBuf.byteLength);
          if (pointerSize === 8) {
            outView.setBigUint64(0, h, true);
          } else {
            outView.setUint32(0, Number(h), true);
          }
          return WIN32_CONSTANTS.STATUS_SUCCESS;
        },
        getFileInformationByHandle(handle, fileInfoBuf) {
          const entry = openHandles.get(handle);
          if (!entry || entry.node.forceInfoFail) {
            return 0;
          }
          new DataView(fileInfoBuf.buffer, fileInfoBuf.byteOffset, fileInfoBuf.byteLength).setUint32(
            0,
            entry.node.attrs,
            true,
          );
          return 1;
        },
        deviceIoControlGetReparsePoint(handle, ioControlCode, outBuf, bytesReturnedBuf) {
          expect(ioControlCode).toBe(WIN32_CONSTANTS.FSCTL_GET_REPARSE_POINT);
          const entry = openHandles.get(handle);
          if (!entry || entry.node.forceIoctlFail || !entry.node.reparseBuf) {
            return 0;
          }
          outBuf.set(entry.node.reparseBuf, 0);
          new DataView(bytesReturnedBuf.buffer, bytesReturnedBuf.byteOffset, 4).setUint32(
            0,
            entry.node.reparseBuf.byteLength,
            true,
          );
          return 1;
        },
        getFinalPathNameByHandleW(handle, outBuf, cchFilePath, flags) {
          expect(flags).toBe(WIN32_CONSTANTS.VOLUME_NAME_DOS | WIN32_CONSTANTS.FILE_NAME_NORMALIZED);
          const entry = openHandles.get(handle);
          if (!entry || entry.node.forceFinalPathFail) {
            return 0;
          }
          const fp = entry.node.finalPath;
          if (fp.length >= cchFilePath) {
            if (entry.node.requireFinalPathResize) {
              observedResizeRetry = true;
            }
            return fp.length + 1;
          }
          const encoded = encodeUtf16LeWithNull(fp);
          outBuf.set(encoded, 0);
          return fp.length;
        },
        closeHandle(handle) {
          expect(openHandles.has(handle)).toBe(true);
          openHandles.delete(handle);
        },
      };

      const ops = createWin32HandleOpsFromNativeBackend(backend);

      // Network-mapped Z:\ is rejected BEFORE NtOpenFile; post-open UNC finalPath X:\ and reparse root R:\ fail closed and auto-close handles.
      expect(ops.openRootDir("Z:\\")).toEqual({ kind: "error", code: "NON_LOCAL_ROOT" });
      expect(ntOpenCalls).toEqual([]);
      expect(ops.openRootDir("X:\\")).toEqual({ kind: "error", code: "NON_LOCAL_ROOT" });
      expect(ops.openRootDir("R:\\")).toEqual({ kind: "error", code: "REPARSE_ROOT" });
      expect(ops.openRootDir("Q:\\")).toEqual({ kind: "missing" });
      expect(ops.openRootDir("\\\\server\\share")).toEqual({ kind: "error", code: "INVALID_DRIVE_ROOT" });
      expect(openHandles.size).toBe(0);

      const rootRes = ops.openRootDir("c:\\");
      expect(rootRes.kind).toBe("dir");
      if (rootRes.kind !== "dir") throw new Error("expected dir");
      expect(rootRes.canonicalPath).toBe("C:\\");

      const wsRes = ops.stepComponent(rootRes.handle, "ws");
      expect(wsRes.kind).toBe("dir");
      if (wsRes.kind !== "dir") throw new Error("expected ws dir");
      expect(wsRes.canonicalName).toBe("ws");

      // File step returns canonical case and auto-closes file handle.
      expect(ops.stepComponent(wsRes.handle, "readme.md")).toEqual({
        kind: "file",
        canonicalName: "README.md",
      });
      // Dynamic GetFinalPathNameByHandleW buffer resize retry works.
      const longRes = ops.stepComponent(wsRes.handle, "longdir");
      expect(longRes.kind).toBe("dir");
      if (longRes.kind === "dir") {
        expect(longRes.canonicalName).toBe(`LongDir_${"a".repeat(520)}`);
        ops.closeHandle(longRes.handle);
      }
      expect(observedResizeRetry).toBe(true);

      // Reparse points (abs symlink, rel symlink, UNC junction, unknown tag) auto-close child handle.
      expect(ops.stepComponent(wsRes.handle, "sym-abs")).toEqual({
        kind: "reparse",
        target: "C:\\ws\\secret.env",
      });
      expect(ops.stepComponent(wsRes.handle, "sym-rel")).toEqual({
        kind: "reparse",
        target: "..\\private\\secret.txt",
      });
      expect(ops.stepComponent(wsRes.handle, "junc-unc")).toEqual({
        kind: "reparse",
        target: "\\\\?\\UNC\\evil-smb\\share\\repo",
      });
      expect(ops.stepComponent(wsRes.handle, "cloud-reparse")).toEqual({
        kind: "error",
        code: "UNSUPPORTED_REPARSE_TAG",
      });

      // NTSTATUS and API failures map cleanly and never leak handles.
      expect(ops.stepComponent(wsRes.handle, "does-not-exist")).toEqual({ kind: "missing" });
      expect(ops.stepComponent(wsRes.handle, "notdir")).toEqual({ kind: "not_dir" });
      expect(ops.stepComponent(wsRes.handle, "toolong")).toEqual({ kind: "error", code: "ENAMETOOLONG" });
      expect(ops.stepComponent(wsRes.handle, "eacces")).toEqual({ kind: "error", code: "EACCES" });
      expect(ops.stepComponent(wsRes.handle, "info-fail")).toEqual({ kind: "error", code: "GET_FILE_INFO_FAILED" });
      expect(ops.stepComponent(wsRes.handle, "final-fail")).toEqual({ kind: "error", code: "GET_FINAL_PATH_FAILED" });
      expect(ops.stepComponent(wsRes.handle, "ioctl-fail")).toEqual({ kind: "error", code: "GET_REPARSE_POINT_FAILED" });
      // ADS / separator / traversal segment inputs are rejected before NtOpenFile.
      expect(ops.stepComponent(wsRes.handle, "README.md:$DATA")).toEqual({ kind: "error", code: "EINVAL" });
      expect(ops.stepComponent(wsRes.handle, "..")).toEqual({ kind: "error", code: "EINVAL" });
      expect(ops.stepComponent(wsRes.handle, "a\\b")).toEqual({ kind: "error", code: "EINVAL" });

      ops.closeHandle(wsRes.handle);
      ops.closeHandle(rootRes.handle);
      expect(openHandles.size).toBe(0);
      expect(ntOpenCalls.every((c) => !c.startsWith("\\??\\"))).toBe(true);
    }
  });

  test("54. default Win32 runtime wiring allows ordinary workspace files (README.md) across blocklist, scope, and drift-guard without custom fsOps while still blocking escapes and preserving Test 50A fail-closed custom fsOps", () => {
    // Part A: Exercise the exact runtime default wiring in scope.ts, blocklist.ts, and drift-guard.ts
    // with NO `fsOps` passed, backed by a real ABI-driven `createWin32HandleOpsFromNativeBackend`.
    const synthWinFs = createSyntheticWin32HandleFs({
      existingDirs: ["C:\\", "C:\\ws", "C:\\outside"],
      existingFiles: ["C:\\ws\\README.md", "C:\\ws\\.env", "C:\\outside\\secret.txt"],
      reparsePoints: new Map([
        ["C:\\ws\\link-to-env", "C:\\ws\\.env"],
        ["C:\\ws\\escape-link", "C:\\outside\\secret.txt"],
        ["C:\\ws\\unc-junction", "\\\\?\\UNC\\evil-smb\\share\\secrets"],
      ]),
    });

    setDefaultWin32HandleOpsProviderForTesting(() => synthWinFs.win32HandleOps);
    try {
      expect(getDefaultWin32HandleOps()).toBe(synthWinFs.win32HandleOps);

      // 1. PathSourceBlocklist with NO `fsOps` allows ordinary workspace files and blocks secrets/reparse escapes.
      const defaultBlocklist = new PathSourceBlocklist({
        workspaceRoot: "C:\\ws",
        platform: "win32",
      });
      expect(defaultBlocklist.isBlockedPath("README.md")).toBe(false);
      expect(defaultBlocklist.isBlockedPath("C:\\ws\\README.md")).toBe(false);
      expect(defaultBlocklist.containsBlockedPathReference("cat README.md")).toBe(false);
      expect(defaultBlocklist.isBlockedPath(".env")).toBe(true);
      expect(defaultBlocklist.isBlockedPath("link-to-env")).toBe(true);
      expect(defaultBlocklist.isBlockedPath("unc-junction\\a.txt")).toBe(true);

      // 2. scope.ts (`canonicalizePath`, `isPathWithin`, `evaluateScope`) with NO `fsOps`.
      const defaultWinOpts = { platform: "win32" as const };
      expect(canonicalizePath("C:\\ws\\README.md", defaultWinOpts)).toBe("C:\\ws\\README.md");
      expect(isPathWithin("C:\\ws\\README.md", "C:\\ws", undefined, "C:\\ws", defaultWinOpts)).toBe(true);
      expect(isPathWithin("C:\\ws\\escape-link", "C:\\ws", undefined, "C:\\ws", defaultWinOpts)).toBe(false);
      expect(isPathWithin("C:\\ws\\unc-junction\\a.txt", "C:\\ws", undefined, "C:\\ws", defaultWinOpts)).toBe(false);

      const readmeEvent: RawAgentEvent = {
        id: "win-default-readme",
        ts: 100,
        kind: "file_change",
        filePath: "README.md",
        changeType: "modify",
      };
      const escapeEvent: RawAgentEvent = {
        id: "win-default-escape",
        ts: 101,
        kind: "file_change",
        filePath: "escape-link",
        changeType: "modify",
      };
      const uncEvent: RawAgentEvent = {
        id: "win-default-unc",
        ts: 102,
        kind: "file_change",
        filePath: "unc-junction\\a.txt",
        changeType: "modify",
      };
      const winScope: StreamScope = {
        kind: "project",
        cutoff: { mode: "all" },
        filter: { repoPath: "C:\\ws" },
      };
      expect(evaluateScope(readmeEvent, winScope, { ...defaultWinOpts, workspaceRoot: "C:\\ws" })).toEqual({
        allowed: true,
      });
      expect(evaluateScope(escapeEvent, winScope, { ...defaultWinOpts, workspaceRoot: "C:\\ws" })).toEqual({
        allowed: false,
        reason: "repo_mismatch",
      });
      expect(evaluateScope(uncEvent, winScope, { ...defaultWinOpts, workspaceRoot: "C:\\ws" })).toEqual({
        allowed: false,
        reason: "repo_mismatch",
      });

      // 3. drift-guard.ts (`verifyEventWorkspaceContainment`) with NO `fsOps`.
      expect(verifyEventWorkspaceContainment(readmeEvent, "C:\\ws", defaultWinOpts)).toEqual({
        allowed: true,
      });
      expect(verifyEventWorkspaceContainment(escapeEvent, "C:\\ws", defaultWinOpts)).toEqual({
        allowed: false,
        reason: "workspace_drift",
        offendingPath: "escape-link",
      });
      expect(verifyEventWorkspaceContainment(uncEvent, "C:\\ws", defaultWinOpts)).toEqual({
        allowed: false,
        reason: "workspace_drift",
        offendingPath: "unc-junction\\a.txt",
      });

      expect(synthWinFs.pathnameCalls).toEqual([]);
      expect(synthWinFs.openHandles.size).toBe(0);
      expect(synthWinFs.calls.some((c) => c.toLowerCase().includes("evil-smb"))).toBe(false);

      // 4. Test 50A invariant: EVEN while the runtime default provider is active, an explicit custom
      //    `fsOps` without `win32HandleOps` MUST STILL fail closed with zero pathname FS calls.
      const customCalls: string[] = [];
      const customNoHandleFs: ScopeFsOps = {
        lstatSync: (p) => {
          customCalls.push(`lstat:${p}`);
          return { isSymbolicLink: () => false };
        },
        readlinkSync: (p) => {
          customCalls.push(`readlink:${p}`);
          return p;
        },
        realpathSync: (p) => {
          customCalls.push(`realpath:${p}`);
          return p;
        },
      };
      const customBlocklist = new PathSourceBlocklist({
        workspaceRoot: "C:\\ws",
        platform: "win32",
        fsOps: customNoHandleFs,
      });
      expect(customBlocklist.isBlockedPath("README.md")).toBe(true);
      expect(() => canonicalizePath("C:\\ws\\README.md", { platform: "win32", fsOps: customNoHandleFs })).toThrow();
      expect(
        verifyEventWorkspaceContainment(readmeEvent, "C:\\ws", { platform: "win32", fsOps: customNoHandleFs }),
      ).toEqual({
        allowed: false,
        reason: "workspace_drift",
        offendingPath: "README.md",
      });
      expect(customCalls).toEqual([]);
    } finally {
      setDefaultWin32HandleOpsProviderForTesting(null);
    }

    // Part B: On real Windows hosts, verify live OS defaults with ZERO overrides at all.
    if (process.platform === "win32") {
      const ws = mkdtempSync(join(realpathSync(tmpdir()), "pf-win32-default-"));
      tempDirs.push(ws);
      writeFileSync(join(ws, "README.md"), "# hello\n", "utf8");
      writeFileSync(join(ws, ".env"), "DUMMY_WIN_SECRET=synthetic_only\n", "utf8");

      const liveBlocklist = new PathSourceBlocklist({ workspaceRoot: ws });
      expect(liveBlocklist.isBlockedPath("README.md")).toBe(false);
      expect(liveBlocklist.isBlockedPath(".env")).toBe(true);

      const canonicalReadme = canonicalizePath(join(ws, "README.md"));
      expect(canonicalReadme.toLowerCase()).toBe(join(ws, "README.md").toLowerCase());
      expect(
        evaluateScope(
          { id: "win-live-readme", ts: 1, kind: "file_change", filePath: "README.md", changeType: "modify" },
          { kind: "project", cutoff: { mode: "all" }, filter: { repoPath: ws } },
          { workspaceRoot: ws },
        ),
      ).toEqual({ allowed: true });
      expect(
        verifyEventWorkspaceContainment(
          { id: "win-live-drift", ts: 2, kind: "file_change", filePath: "README.md", changeType: "modify" },
          ws,
        ),
      ).toEqual({ allowed: true });
    }
  });

  test("55. Windows worker bridge isolates delayed replies after timeout via per-request correlation/slots, retires timed-out bridges, and prevents handle leaks or confusion", async () => {
    const dir = createFixtureDir();

    // Part A: Same-worker late-reply race (`retireOnTimeout: false`):
    // The child deliberately holds the first `step` reply (returning directory handle 42) until
    // the second `step` request arrives and is actively waiting, then emits reply #1 BEFORE reply #2.
    // The second call MUST NOT receive reply #1, and orphaned handle 42 MUST be closed automatically.
    const raceTracePath = join(dir, "race-trace.jsonl");
    const raceChildPath = join(dir, "race-child.cjs");
    writeFileSync(
      raceChildPath,
      [
        'const fs = require("node:fs");',
        'const readline = require("node:readline");',
        `const tracePath = ${JSON.stringify(raceTracePath)};`,
        'const log = (entry) => fs.appendFileSync(tracePath, JSON.stringify(entry) + "\\n");',
        'let heldSlowReq = null;',
        'process.stdout.write(JSON.stringify({ ready: true }) + "\\n");',
        'const rl = readline.createInterface({ input: process.stdin });',
        'rl.on("line", (line) => {',
        '  if (!line.trim()) return;',
        '  const req = JSON.parse(line);',
        '  log({ recv: req });',
        '  if (req.op === "openRoot") {',
        '    process.stdout.write(JSON.stringify({ id: req.id, ok: true, kind: "dir", handle: 1, finalPath: "\\\\\\\\?\\\\C:\\\\" }) + "\\n");',
        '    return;',
        '  }',
        '  if (req.op === "step" && req.segment === "slow-dir") {',
        '    heldSlowReq = req;',
        '    return;',
        '  }',
        '  if (req.op === "step" && req.segment === "fast-file") {',
        '    if (heldSlowReq) {',
        '      const slow = heldSlowReq;',
        '      heldSlowReq = null;',
        '      process.stdout.write(JSON.stringify({ id: slow.id, ok: true, kind: "dir", handle: 42, finalPath: "\\\\\\\\?\\\\C:\\\\slow-dir" }) + "\\n");',
        '    }',
        '    setTimeout(() => {',
        '      process.stdout.write(JSON.stringify({ id: req.id, ok: true, kind: "file", finalPath: "\\\\\\\\?\\\\C:\\\\fast-file" }) + "\\n");',
        '    }, 10);',
        '    return;',
        '  }',
        '  if (req.op === "close") {',
        '    log({ closed: req.handle });',
        '    process.stdout.write(JSON.stringify({ id: req.id, ok: true }) + "\\n");',
        '  }',
        '});',
      ].join("\n"),
      "utf8",
    );

    const raceOps = createSyncWorkerWin32HandleOps({
      executablePath: process.execPath,
      args: [raceChildPath],
      cwd: dir,
      initTimeoutMs: 5_000,
      callTimeoutMs: 80,
      retireOnTimeout: false,
    });
    expect(raceOps).toBeDefined();
    try {
      const rootRes = raceOps!.openRootDir("C:\\");
      expect(rootRes.kind).toBe("dir");
      if (rootRes.kind !== "dir") throw new Error("expected dir");

      // First call times out while child holds reply #1.
      expect(raceOps!.stepComponent(rootRes.handle, "slow-dir")).toEqual({
        kind: "error",
        code: "BRIDGE_TIMEOUT",
      });

      // Second call triggers reply #1 FIRST while waiting, then reply #2.
      // It MUST receive reply #2 ("fast-file"), NEVER reply #1 ("slow-dir" dir handle 42).
      expect(raceOps!.stepComponent(rootRes.handle, "fast-file")).toEqual({
        kind: "file",
        canonicalName: "fast-file",
      });

      raceOps!.closeHandle(rootRes.handle);
    } finally {
      raceOps!.shutdown();
    }

    // Wait briefly for trace flush and confirm orphaned late handle 42 was auto-closed.
    let closedHandles: number[] = [];
    for (let attempt = 0; attempt < 25; attempt += 1) {
      if (existsSyncSafe(raceTracePath)) {
        const rows = readFileSync(raceTracePath, "utf8")
          .trim()
          .split("\n")
          .filter(Boolean)
          .map((l) => JSON.parse(l) as { closed?: number });
        closedHandles = rows.filter((r) => typeof r.closed === "number").map((r) => r.closed!);
        if (closedHandles.includes(42)) break;
      }
      await new Promise((r) => setTimeout(r, 20));
    }
    expect(closedHandles).toContain(42);
    expect(closedHandles).toContain(1);

    // Part B: Production default (`retireOnTimeout: true`):
    // Timeout permanently retires generation 1, invalidates generation 1 handles (so old handles
    // cannot collide with generation 2's same numeric ID 1), and shuts down child 1 cleanly.
    const retireTracePath = join(dir, "retire-trace.jsonl");
    const retireChildPath = join(dir, "retire-child.cjs");
    writeFileSync(
      retireChildPath,
      [
        'const fs = require("node:fs");',
        'const readline = require("node:readline");',
        `const tracePath = ${JSON.stringify(retireTracePath)};`,
        'const pid = process.pid;',
        'const log = (entry) => fs.appendFileSync(tracePath, JSON.stringify({ pid, ...entry }) + "\\n");',
        'const handles = new Set();',
        'let nextH = 1;',
        'log({ started: true });',
        'process.stdout.write(JSON.stringify({ ready: true }) + "\\n");',
        'const rl = readline.createInterface({ input: process.stdin });',
        'rl.on("line", (line) => {',
        '  if (!line.trim()) return;',
        '  const req = JSON.parse(line);',
        '  if (req.op === "openRoot") {',
        '    const h = nextH++;',
        '    handles.add(h);',
        '    const drive = req.ntPath.slice(4, 6);',
        '    process.stdout.write(JSON.stringify({ id: req.id, ok: true, kind: "dir", handle: h, finalPath: "\\\\\\\\?\\\\" + drive + "\\\\" }) + "\\n");',
        '    return;',
        '  }',
        '  if (req.op === "step") {',
        '    if (!handles.has(req.handle)) {',
        '      process.stdout.write(JSON.stringify({ id: req.id, ok: false, code: "INVALID_HANDLE" }) + "\\n");',
        '      return;',
        '    }',
        '    if (req.segment === "slow-dir") {',
        '      setTimeout(() => {',
        '        const h = nextH++;',
        '        handles.add(h);',
        '        process.stdout.write(JSON.stringify({ id: req.id, ok: true, kind: "dir", handle: h, finalPath: "\\\\\\\\?\\\\C:\\\\slow-dir" }) + "\\n");',
        '      }, 180);',
        '      return;',
        '    }',
        '    process.stdout.write(JSON.stringify({ id: req.id, ok: true, kind: "file", finalPath: "\\\\\\\\?\\\\D:\\\\" + req.segment }) + "\\n");',
        '    return;',
        '  }',
        '  if (req.op === "close") {',
        '    handles.delete(req.handle);',
        '    log({ closed: req.handle });',
        '    process.stdout.write(JSON.stringify({ id: req.id, ok: true }) + "\\n");',
        '  }',
        '});',
        'rl.on("close", () => { log({ closedAll: handles.size }); handles.clear(); });',
        'process.on("SIGTERM", () => { log({ closedAll: handles.size }); handles.clear(); process.exit(0); });',
      ].join("\n"),
      "utf8",
    );

    const readStartedPids = (): number[] => {
      if (!existsSyncSafe(retireTracePath)) return [];
      return readFileSync(retireTracePath, "utf8")
        .trim()
        .split("\n")
        .filter(Boolean)
        .map((l) => JSON.parse(l) as { pid?: number; started?: boolean })
        .filter((r) => r.started === true && typeof r.pid === "number")
        .map((r) => r.pid!);
    };

    const retireOps = createSyncWorkerWin32HandleOps({
      executablePath: process.execPath,
      args: [retireChildPath],
      cwd: dir,
      initTimeoutMs: 5_000,
      callTimeoutMs: 70,
      retireOnTimeout: true,
    });
    expect(retireOps).toBeDefined();
    let gen1Pid = 0;
    let gen2Pid = 0;
    try {
      const gen1Root = retireOps!.openRootDir("C:\\");
      expect(gen1Root.kind).toBe("dir");
      if (gen1Root.kind !== "dir") throw new Error("expected gen1 dir");
      const pidsAfterGen1 = readStartedPids();
      expect(pidsAfterGen1.length).toBe(1);
      gen1Pid = pidsAfterGen1[0]!;
      expect(isProcessAlive(gen1Pid)).toBe(true);

      // Call 1 times out and retires generation 1.
      expect(retireOps!.stepComponent(gen1Root.handle, "slow-dir")).toEqual({
        kind: "error",
        code: "BRIDGE_TIMEOUT",
      });
      // Reusing retired generation 1 handle immediately fails closed.
      expect(retireOps!.stepComponent(gen1Root.handle, "fast.txt")).toEqual({
        kind: "error",
        code: "INVALID_HANDLE",
      });

      // A new root open starts fresh generation 2 (whose first handle also has internal numeric id 1).
      const gen2Root = retireOps!.openRootDir("D:\\");
      expect(gen2Root.kind).toBe("dir");
      if (gen2Root.kind !== "dir") throw new Error("expected gen2 dir");
      expect(gen2Root.canonicalPath).toBe("D:\\");
      const pidsAfterGen2 = readStartedPids();
      expect(pidsAfterGen2.length).toBe(2);
      gen2Pid = pidsAfterGen2[1]!;
      expect(gen2Pid).not.toBe(gen1Pid);
      expect(isProcessAlive(gen2Pid)).toBe(true);

      // Assert BEFORE shutting down generation 2 that generation 1's PID actually exited (ESRCH),
      // independent of generation 2 and without relying on any child-side exit log flush.
      expect(await waitForPidExit(gen1Pid, 2_000)).toBe(true);
      expect(isProcessAlive(gen2Pid)).toBe(true);

      // Closing the stale gen1Root handle MUST NOT close gen2Root's handle!
      retireOps!.closeHandle(gen1Root.handle);
      expect(retireOps!.stepComponent(gen2Root.handle, "still-valid.txt")).toEqual({
        kind: "file",
        canonicalName: "still-valid.txt",
      });
      retireOps!.closeHandle(gen2Root.handle);
    } finally {
      retireOps!.shutdown();
    }

    // Confirm generation 2 also exits cleanly after shutdown.
    expect(await waitForPidExit(gen2Pid, 2_000)).toBe(true);
  });

  test("56. Windows PowerShell fallback resolves only trusted absolute SystemRoot path with safe cwd, never workspace-local or PATH executables", () => {
    const dir = createFixtureDir();
    const fakeWorkspace = join(dir, "untrusted-repo");
    const fakePathDir = join(dir, "poisoned-path");
    mkdirSync(fakeWorkspace, { recursive: true });
    mkdirSync(fakePathDir, { recursive: true });
    writeFileSync(join(fakeWorkspace, "powershell.exe"), "malicious-cwd-binary", "utf8");
    writeFileSync(join(fakeWorkspace, "pwsh.exe"), "malicious-cwd-pwsh", "utf8");
    writeFileSync(join(fakePathDir, "powershell.exe"), "malicious-path-binary", "utf8");
    writeFileSync(join(fakePathDir, "pwsh.exe"), "malicious-path-pwsh", "utf8");

    const trustedExe = "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe";
    const existsOnlyTrusted = (p: string): boolean => p === trustedExe;

    // Poisoned PATH and attacker cwd files are ignored; only trusted SystemRoot executable + safe cwd are returned.
    const launch = resolveTrustedWindowsPowerShellLaunch(
      {
        SystemRoot: "C:\\Windows",
        PATH: `${fakePathDir};${fakeWorkspace}`,
      },
      existsOnlyTrusted,
    );
    expect(launch).toEqual({
      executablePath: trustedExe,
      cwd: "C:\\Windows",
    });

    // Case-insensitive WINDIR fallback with trailing backslash normalizes drive letter and strips trailing slash.
    const windirExe = "D:\\WinNT\\System32\\WindowsPowerShell\\v1.0\\powershell.exe";
    expect(
      resolveTrustedWindowsPowerShellLaunch(
        { windir: "d:\\WinNT\\", PATH: fakePathDir },
        (p) => p === windirExe,
      ),
    ).toEqual({
      executablePath: windirExe,
      cwd: "D:\\WinNT",
    });

    // When trusted PowerShell is missing at SystemRoot, fail closed (NEVER fall back to workspace/PATH powershell.exe or pwsh.exe).
    expect(
      resolveTrustedWindowsPowerShellLaunch(
        { SystemRoot: "C:\\Windows", PATH: `${fakePathDir};${fakeWorkspace}` },
        () => false,
      ),
    ).toBeNull();

    // Missing, relative, UNC, device, drive-relative, forward-slash, traversal, or control-char SystemRoot values fail closed.
    const badEnvCases: NodeJS.ProcessEnv[] = [
      { PATH: `${fakePathDir};${fakeWorkspace}` },
      { SystemRoot: "", WINDIR: "" },
      { SystemRoot: "Windows" },
      { SystemRoot: ".\\Windows" },
      { SystemRoot: "\\\\evil-smb\\share\\Windows" },
      { SystemRoot: "\\\\?\\C:\\Windows" },
      { SystemRoot: "C:Windows" },
      { SystemRoot: "C:\\" },
      { SystemRoot: "C:\\Windows\\..\\evil" },
      { SystemRoot: "C:\\Windows\\." },
      { SystemRoot: "C:/Windows" },
      { SystemRoot: " C:\\Windows " },
      { SystemRoot: "C:\\Windows\0" },
      { SystemRoot: "C:\\Windows " },
    ];
    for (const badEnv of badEnvCases) {
      expect(
        resolveTrustedWindowsPowerShellLaunch(badEnv, () => true),
        `badEnv=${JSON.stringify(badEnv)}`,
      ).toBeNull();
    }
  });

  test("57. mapped network drives and non-local devices are rejected BEFORE NtOpenFile in both native FFI and PowerShell bridge backends", () => {
    // Part A: Pure DOS device target classifier checks.
    expect(isAllowedLocalWin32DosDeviceTarget("\\Device\\HarddiskVolume3")).toBe(true);
    expect(isAllowedLocalWin32DosDeviceTarget("\\Device\\Harddisk0\\Partition1")).toBe(true);
    expect(isAllowedLocalWin32DosDeviceTarget("\\Device\\Volume{12345678-1234-1234-1234-1234567890ab}")).toBe(true);
    expect(isAllowedLocalWin32DosDeviceTarget("\\Device\\Ramdisk0")).toBe(true);
    expect(isAllowedLocalWin32DosDeviceTarget("\\Device\\LanmanRedirector\\;Z:00000000\\evil-smb\\share")).toBe(false);
    expect(isAllowedLocalWin32DosDeviceTarget("\\Device\\Mup\\evil-smb\\share")).toBe(false);
    expect(isAllowedLocalWin32DosDeviceTarget("\\Device\\WebDavRedirector\\evil\\share")).toBe(false);
    expect(isAllowedLocalWin32DosDeviceTarget("\\Device\\VBoxMiniRdr\\share")).toBe(false);
    expect(isAllowedLocalWin32DosDeviceTarget("\\??\\UNC\\evil-smb\\share")).toBe(false);
    expect(parseSubstDosDeviceDrive("\\??\\C:\\work")).toBe("C");
    expect(parseSubstDosDeviceDrive("\\??\\z:")).toBe("Z");
    expect(parseSubstDosDeviceDrive("\\??\\UNC\\evil-smb\\share")).toBeNull();

    // Part B: Native/FFI backend rejects mapped, MUP, WebDAV, UNC-subst, chained-remote-subst,
    // cyclic-subst, and DRIVE_REMOTE drives BEFORE NtOpenFile is ever reached.
    const dosDevices = new Map<string, string>([
      ["C:", "\\Device\\HarddiskVolume3"],
      ["L:", "\\??\\C:\\work"],
      ["Z:", "\\Device\\LanmanRedirector\\;Z:00000000\\evil-smb\\share"],
      ["M:", "\\Device\\Mup\\evil-smb\\share"],
      ["W:", "\\Device\\WebDavRedirector\\evil\\share"],
      ["U:", "\\??\\UNC\\evil-smb\\share"],
      ["S:", "\\??\\Z:\\subdir"],
      ["A:", "\\??\\B:\\"],
      ["B:", "\\??\\A:\\"],
      ["R:", "\\Device\\HarddiskVolume9"],
      ["N:", "\\Device\\HarddiskVolume10"],
      ["V:", `\\??\\C:\\${"x".repeat(600)}`],
    ]);
    const driveTypes = new Map<string, number>([
      ["C:\\", WIN32_CONSTANTS.DRIVE_FIXED],
      ["L:\\", WIN32_CONSTANTS.DRIVE_FIXED],
      ["R:\\", WIN32_CONSTANTS.DRIVE_REMOTE],
      ["N:\\", WIN32_CONSTANTS.DRIVE_UNKNOWN],
      ["V:\\", WIN32_CONSTANTS.DRIVE_FIXED],
    ]);
    const ntOpenCalls: string[] = [];
    const driveTypeCalls: string[] = [];
    let lastErr = 0;
    let observedDosResize = false;
    const addrMap = new WeakMap<Uint8Array, bigint>();
    let nextAddr = 0x20000n;
    const openHandles = new Map<bigint, string>();
    let nextHandle = 0x200n;

    const readNullTermUtf16 = (buf: Uint8Array): string => {
      const view = new DataView(buf.buffer, buf.byteOffset, buf.byteLength);
      let chars = 0;
      while (chars * 2 + 1 < buf.byteLength && view.getUint16(chars * 2, true) !== 0) {
        chars += 1;
      }
      return decodeUtf16Le(buf, 0, chars * 2);
    };

    const backend: Win32NativeBackend = {
      pointerSize: 8,
      addressOf(buf) {
        let addr = addrMap.get(buf);
        if (addr === undefined) {
          addr = nextAddr;
          nextAddr += 0x1000n;
          addrMap.set(buf, addr);
        }
        return addr;
      },
      queryDosDeviceW(deviceNameBuf, targetPathBuf, ucchMax) {
        const dev = readNullTermUtf16(deviceNameBuf).toUpperCase();
        const target = dosDevices.get(dev);
        if (!target) {
          lastErr = WIN32_CONSTANTS.ERROR_FILE_NOT_FOUND;
          return 0;
        }
        if (target.length + 2 > ucchMax) {
          observedDosResize = true;
          lastErr = WIN32_CONSTANTS.ERROR_INSUFFICIENT_BUFFER;
          return 0;
        }
        const encoded = encodeUtf16LeWithNull(target);
        targetPathBuf.set(encoded, 0);
        new DataView(targetPathBuf.buffer, targetPathBuf.byteOffset, targetPathBuf.byteLength).setUint16(
          encoded.byteLength,
          0,
          true,
        );
        lastErr = 0;
        return target.length + 2;
      },
      getDriveTypeW(rootPathBuf) {
        const root = readNullTermUtf16(rootPathBuf).toUpperCase();
        driveTypeCalls.push(root);
        return driveTypes.get(root) ?? WIN32_CONSTANTS.DRIVE_NO_ROOT_DIR;
      },
      getLastError() {
        return lastErr;
      },
      ntOpenFile(outHandleBuf, desiredAccess, oaBuf, _iosb, shareAccess, _options, refs) {
        expect(desiredAccess).toBe(
          WIN32_CONSTANTS.FILE_LIST_DIRECTORY |
            WIN32_CONSTANTS.FILE_READ_ATTRIBUTES |
            WIN32_CONSTANTS.SYNCHRONIZE,
        );
        expect(shareAccess).toBe(WIN32_CONSTANTS.FILE_SHARE_NO_DELETE);
        const name = readNullTermUtf16(refs.nameUtf16Buf);
        ntOpenCalls.push(name);
        const oaView = new DataView(oaBuf.buffer, oaBuf.byteOffset, oaBuf.byteLength);
        const rootHandle = oaView.getBigUint64(8, true);
        let handlePath: string;
        if (rootHandle === 0n) {
          handlePath = "\\\\?\\C:\\";
        } else {
          const parentPath = openHandles.get(rootHandle) ?? "\\\\?\\C:\\";
          handlePath = parentPath.endsWith("\\") ? `${parentPath}${name}` : `${parentPath}\\${name}`;
        }
        const h = nextHandle;
        nextHandle += 4n;
        openHandles.set(h, handlePath);
        new DataView(outHandleBuf.buffer, outHandleBuf.byteOffset, outHandleBuf.byteLength).setBigUint64(0, h, true);
        return WIN32_CONSTANTS.STATUS_SUCCESS;
      },
      getFileInformationByHandle(_handle, fileInfoBuf) {
        new DataView(fileInfoBuf.buffer, fileInfoBuf.byteOffset, fileInfoBuf.byteLength).setUint32(
          0,
          WIN32_CONSTANTS.FILE_ATTRIBUTE_DIRECTORY,
          true,
        );
        return 1;
      },
      deviceIoControlGetReparsePoint() {
        return 0;
      },
      getFinalPathNameByHandleW(handle, outBuf, cch) {
        const fp = openHandles.get(handle) ?? "\\\\?\\C:\\";
        if (fp.length >= cch) return fp.length + 1;
        outBuf.set(encodeUtf16LeWithNull(fp), 0);
        return fp.length;
      },
      closeHandle(handle) {
        openHandles.delete(handle);
      },
    };

    const ops = createWin32HandleOpsFromNativeBackend(backend);

    // Every remote/mapped/redirector/chained-remote/cyclic drive MUST fail BEFORE NtOpenFile AND BEFORE GetDriveTypeW.
    for (const remoteDrive of ["Z:\\", "M:\\", "W:\\", "U:\\", "S:\\", "A:\\"]) {
      expect(ops.openRootDir(remoteDrive), `remoteDrive=${remoteDrive}`).toEqual({
        kind: "error",
        code: "NON_LOCAL_ROOT",
      });
    }
    expect(driveTypeCalls).toEqual([]);
    expect(ntOpenCalls).toEqual([]);

    // Drives whose GetDriveTypeW reports DRIVE_REMOTE or DRIVE_UNKNOWN MUST fail BEFORE NtOpenFile.
    expect(ops.openRootDir("R:\\")).toEqual({ kind: "error", code: "NON_LOCAL_ROOT" });
    expect(ops.openRootDir("N:\\")).toEqual({ kind: "error", code: "NON_LOCAL_ROOT" });
    expect(driveTypeCalls).toEqual(["R:\\", "N:\\"]);
    expect(ntOpenCalls).toEqual([]);

    // Missing drive letter returns missing BEFORE NtOpenFile.
    expect(ops.openRootDir("Q:\\")).toEqual({ kind: "missing" });
    expect(ntOpenCalls).toEqual([]);

    // Local drive C:\, local subst L:\ -> C:\work, and long subst V:\ (triggering buffer resize) succeed.
    // Every open targets the verified local NT device path (`\Device\HarddiskVolume3\`), NEVER `\??\X:\`,
    // and traverses `subst` suffix segments via handle-relative FILE_OPEN_REPARSE_POINT opens.
    for (const localDrive of ["C:\\", "L:\\", "V:\\"]) {
      const res = ops.openRootDir(localDrive);
      expect(res.kind, `localDrive=${localDrive}`).toBe("dir");
      if (res.kind === "dir") {
        ops.closeHandle(res.handle);
      }
    }
    expect(observedDosResize).toBe(true);
    expect(ntOpenCalls).toEqual([
      "\\Device\\HarddiskVolume3\\",
      "\\Device\\HarddiskVolume3\\",
      "work",
      "\\Device\\HarddiskVolume3\\",
      "x".repeat(600),
    ]);
    expect(openHandles.size).toBe(0);

    // Part C: PowerShell backend pre-open check verification (both C# bridge script ordering
    // that opens `deviceTarget + "\\"` directly rather than `ntPath`, and worker-bridge end-to-end
    // rejection before root open).
    expect(WIN32_POWERSHELL_BRIDGE_SCRIPT).toContain("QueryDosDeviceW");
    expect(WIN32_POWERSHELL_BRIDGE_SCRIPT).toContain("GetDriveTypeW");
    const openRootStart = WIN32_POWERSHELL_BRIDGE_SCRIPT.indexOf("public static Hashtable OpenRoot(string ntPath)");
    const openRootEnd = WIN32_POWERSHELL_BRIDGE_SCRIPT.indexOf("public static Hashtable Step(", openRootStart);
    const openRootBody = WIN32_POWERSHELL_BRIDGE_SCRIPT.slice(openRootStart, openRootEnd);
    const validateIdx = openRootBody.indexOf("ValidateLocalDrive(");
    const openDeviceIdx = openRootBody.indexOf('OpenRelative(IntPtr.Zero, deviceTarget + "\\\\", 0x00204021u, out current)');
    const openSubstSegIdx = openRootBody.indexOf("OpenRelative(current, substSegments[i], 0x00204020u, out next)");
    expect(openRootStart).toBeGreaterThan(-1);
    expect(openRootEnd).toBeGreaterThan(openRootStart);
    expect(validateIdx).toBeGreaterThan(-1);
    expect(openDeviceIdx).toBeGreaterThan(validateIdx);
    expect(openSubstSegIdx).toBeGreaterThan(openDeviceIdx);
    expect(openRootBody).not.toContain("OpenRelative(IntPtr.Zero, ntPath");

    const dir = createFixtureDir();
    const psTracePath = join(dir, "ps-mapped-trace.jsonl");
    const psSimChildPath = join(dir, "ps-mapped-child.cjs");
    writeFileSync(
      psSimChildPath,
      [
        'const fs = require("node:fs");',
        'const readline = require("node:readline");',
        `const tracePath = ${JSON.stringify(psTracePath)};`,
        'const log = (entry) => fs.appendFileSync(tracePath, JSON.stringify(entry) + "\\n");',
        'process.stdout.write(JSON.stringify({ ready: true }) + "\\n");',
        'const rl = readline.createInterface({ input: process.stdin });',
        'rl.on("line", (line) => {',
        '  if (!line.trim()) return;',
        '  const req = JSON.parse(line);',
        '  if (req.op === "openRoot") {',
        '    const drive = req.ntPath.slice(4, 5).toUpperCase();',
        '    if (drive === "Z") {',
        '      log({ op: "precheck_reject", drive });',
        '      process.stdout.write(JSON.stringify({ id: req.id, ok: false, code: "NON_LOCAL_ROOT" }) + "\\n");',
        '      return;',
        '    }',
        '    log({ op: "ntOpenFile", ntPath: req.ntPath });',
        '    process.stdout.write(JSON.stringify({ id: req.id, ok: true, kind: "dir", handle: 1, finalPath: "\\\\\\\\?\\\\" + drive + ":\\\\" }) + "\\n");',
        '    return;',
        '  }',
        '  if (req.op === "close") {',
        '    process.stdout.write(JSON.stringify({ id: req.id, ok: true }) + "\\n");',
        '  }',
        '});',
      ].join("\n"),
      "utf8",
    );
    const psBridgeOps = createSyncWorkerWin32HandleOps({
      executablePath: process.execPath,
      args: [psSimChildPath],
      cwd: dir,
      initTimeoutMs: 5_000,
      callTimeoutMs: 2_000,
    });
    expect(psBridgeOps).toBeDefined();
    try {
      expect(psBridgeOps!.openRootDir("Z:\\")).toEqual({ kind: "error", code: "NON_LOCAL_ROOT" });
      const okRoot = psBridgeOps!.openRootDir("C:\\");
      expect(okRoot.kind).toBe("dir");
      if (okRoot.kind === "dir") {
        psBridgeOps!.closeHandle(okRoot.handle);
      }
    } finally {
      psBridgeOps!.shutdown();
    }
    const psEvents = readFileSync(psTracePath, "utf8")
      .trim()
      .split("\n")
      .filter(Boolean)
      .map((l) => JSON.parse(l) as { op: string; drive?: string; ntPath?: string });
    expect(psEvents).toEqual([
      { op: "precheck_reject", drive: "Z" },
      { op: "ntOpenFile", ntPath: "\\??\\C:\\" },
    ]);
  });

  test("58. Windows canonical containment rejects case-sensitive NTFS sibling escapes while allowing alternate-case spellings of the same case-insensitive directory", () => {
    // Direct case-sensitive isWithin checks for canonical Win32 paths.
    expect(isWithin("C:\\work\\Repo", "C:\\work\\Repo\\src\\main.ts", "win32")).toBe(true);
    expect(isWithin("C:\\work\\Repo", "c:\\work\\Repo\\src\\main.ts", "win32")).toBe(true);
    expect(isWithin("C:\\work\\Repo", "C:\\work\\repo", "win32")).toBe(false);
    expect(isWithin("C:\\work\\Repo", "C:\\work\\repo\\secret.txt", "win32")).toBe(false);

    // Part A: Case-sensitive parent `C:\work` containing distinct siblings `Repo` and `repo`,
    // with junction `C:\work\Repo\junc` pointing to `C:\work\repo`.
    const createCaseAwareWin32Fs = (params: {
      caseSensitiveParents: ReadonlySet<string>;
      dirs: readonly string[];
      files: readonly string[];
      reparsePoints?: ReadonlyMap<string, string>;
    }): ScopeFsOps => {
      const openHandles = new Map<number, string>();
      let nextId = 1;
      const reparse = params.reparsePoints ?? new Map<string, string>();

      const resolveChild = (
        parentPath: string,
        segment: string,
      ): { kind: "dir" | "file" | "reparse"; fullPath: string; canonicalName: string; target?: string } | null => {
        const cs = params.caseSensitiveParents.has(parentPath);
        const matches = (entry: string): boolean => {
          const idx = entry.lastIndexOf("\\");
          if (idx < 0) return false;
          const entryParent = idx === 2 ? entry.slice(0, 3) : entry.slice(0, idx);
          if (entryParent !== parentPath) return false;
          const entryName = entry.slice(idx + 1);
          return cs ? entryName === segment : entryName.toLowerCase() === segment.toLowerCase();
        };
        for (const [linkPath, target] of reparse) {
          if (matches(linkPath)) {
            const name = linkPath.slice(linkPath.lastIndexOf("\\") + 1);
            return { kind: "reparse", fullPath: linkPath, canonicalName: name, target };
          }
        }
        for (const dirPath of params.dirs) {
          if (matches(dirPath)) {
            const name = dirPath.slice(dirPath.lastIndexOf("\\") + 1);
            return { kind: "dir", fullPath: dirPath, canonicalName: name };
          }
        }
        for (const filePath of params.files) {
          if (matches(filePath)) {
            const name = filePath.slice(filePath.lastIndexOf("\\") + 1);
            return { kind: "file", fullPath: filePath, canonicalName: name };
          }
        }
        return null;
      };

      const win32HandleOps: Win32HandleTraversalOps = {
        openRootDir(driveRoot) {
          const upper = `${driveRoot[0]!.toUpperCase()}:\\`;
          if (!params.dirs.includes(upper)) return { kind: "missing" };
          const id = nextId++;
          openHandles.set(id, upper);
          return { kind: "dir", handle: id, canonicalPath: upper };
        },
        stepComponent(dirHandle, segment) {
          const parentPath = openHandles.get(dirHandle as number);
          if (!parentPath) return { kind: "error", code: "INVALID_HANDLE" };
          const child = resolveChild(parentPath, segment);
          if (!child) return { kind: "missing" };
          if (child.kind === "reparse") {
            return { kind: "reparse", target: child.target! };
          }
          if (child.kind === "file") {
            return { kind: "file", canonicalName: child.canonicalName };
          }
          const id = nextId++;
          openHandles.set(id, child.fullPath);
          return { kind: "dir", handle: id, canonicalName: child.canonicalName };
        },
        closeHandle(handle) {
          openHandles.delete(handle as number);
        },
      };

      return {
        realpathSync: () => {
          throw new Error("Win32 walker must not call realpathSync");
        },
        lstatSync: () => {
          throw new Error("Win32 walker must not call lstatSync");
        },
        readlinkSync: () => {
          throw new Error("Win32 walker must not call readlinkSync");
        },
        win32HandleOps,
      };
    };

    const caseSensitiveFs = createCaseAwareWin32Fs({
      caseSensitiveParents: new Set(["C:\\work"]),
      dirs: ["C:\\", "C:\\work", "C:\\work\\Repo", "C:\\work\\Repo\\src", "C:\\work\\repo"],
      files: ["C:\\work\\Repo\\src\\main.ts", "C:\\work\\repo\\secret.txt"],
      reparsePoints: new Map([["C:\\work\\Repo\\junc", "C:\\work\\repo"]]),
    });
    const csOpts = { platform: "win32" as const, fsOps: caseSensitiveFs };

    expect(canonicalizePath("C:\\work\\Repo\\junc\\secret.txt", csOpts)).toBe("C:\\work\\repo\\secret.txt");
    expect(isPathWithin("C:\\work\\Repo\\junc\\secret.txt", "C:\\work\\Repo", undefined, "C:\\work\\Repo", csOpts)).toBe(false);
    expect(isPathWithin("junc\\secret.txt", "C:\\work\\Repo", "C:\\work\\Repo", "C:\\work\\Repo", csOpts)).toBe(false);
    expect(isPathWithin("C:\\work\\repo\\secret.txt", "C:\\work\\Repo", undefined, "C:\\work\\Repo", csOpts)).toBe(false);
    expect(isPathWithin("C:\\work\\Repo\\src\\main.ts", "C:\\work\\Repo", undefined, "C:\\work\\Repo", csOpts)).toBe(true);

    const repoScope: StreamScope = {
      kind: "project",
      cutoff: { mode: "all" },
      filter: { repoPath: "C:\\work\\Repo" },
    };
    for (const escapingPath of [
      "C:\\work\\Repo\\junc\\secret.txt",
      "junc\\secret.txt",
      "C:\\work\\repo\\secret.txt",
    ]) {
      const ev: RawAgentEvent = {
        id: `cs-escape-${escapingPath}`,
        ts: 100,
        kind: "file_change",
        filePath: escapingPath,
        changeType: "modify",
        context: { repoPath: "C:\\work\\Repo" },
      };
      expect(evaluateScope(ev, repoScope, { ...csOpts, workspaceRoot: "C:\\work\\Repo" })).toEqual({
        allowed: false,
        reason: "repo_mismatch",
      });
      expect(verifyEventWorkspaceContainment(ev, "C:\\work\\Repo", csOpts)).toEqual({
        allowed: false,
        reason: "workspace_drift",
        offendingPath: escapingPath,
      });
    }

    const okInRepoEv: RawAgentEvent = {
      id: "cs-ok",
      ts: 101,
      kind: "file_change",
      filePath: "C:\\work\\Repo\\src\\main.ts",
      changeType: "modify",
    };
    expect(evaluateScope(okInRepoEv, repoScope, { ...csOpts, workspaceRoot: "C:\\work\\Repo" })).toEqual({
      allowed: true,
    });
    expect(verifyEventWorkspaceContainment(okInRepoEv, "C:\\work\\Repo", csOpts)).toEqual({
      allowed: true,
    });

    // Part B: Ordinary case-insensitive NTFS directory `C:\work\Repo`, where alternate-case
    // spelling `C:\work\REPO\src\main.ts` canonicalizes to `C:\work\Repo\src\main.ts` -> MUST ALLOW.
    const caseInsensitiveFs = createCaseAwareWin32Fs({
      caseSensitiveParents: new Set(),
      dirs: ["C:\\", "C:\\work", "C:\\work\\Repo", "C:\\work\\Repo\\src"],
      files: ["C:\\work\\Repo\\src\\main.ts"],
    });
    const ciOpts = { platform: "win32" as const, fsOps: caseInsensitiveFs };

    expect(canonicalizePath("C:\\work\\REPO\\src\\main.ts", ciOpts)).toBe("C:\\work\\Repo\\src\\main.ts");
    expect(isPathWithin("C:\\work\\REPO\\src\\main.ts", "C:\\work\\Repo", undefined, "C:\\work\\Repo", ciOpts)).toBe(true);
    expect(isPathWithin("C:\\work\\REPO\\SRC\\MAIN.TS", "C:\\work\\Repo", undefined, "C:\\work\\Repo", ciOpts)).toBe(true);
    expect(isPathWithin("C:\\work\\REPO\\src\\new.ts", "C:\\work\\Repo", undefined, "C:\\work\\Repo", ciOpts)).toBe(true);
    expect(isPathWithin("C:\\work\\Repo\\src\\main.ts", "C:\\work\\REPO", undefined, "C:\\work\\REPO", ciOpts)).toBe(true);

    const altCaseEv: RawAgentEvent = {
      id: "ci-alt-case",
      ts: 200,
      kind: "file_change",
      filePath: "C:\\work\\REPO\\src\\main.ts",
      changeType: "modify",
    };
    expect(evaluateScope(altCaseEv, repoScope, { ...ciOpts, workspaceRoot: "C:\\work\\Repo" })).toEqual({
      allowed: true,
    });
    expect(verifyEventWorkspaceContainment(altCaseEv, "C:\\work\\Repo", ciOpts)).toEqual({
      allowed: true,
    });

    const altCaseRelEv: RawAgentEvent = {
      id: "ci-alt-case-rel",
      ts: 201,
      kind: "file_change",
      filePath: "src\\main.ts",
      changeType: "modify",
      context: { repoPath: "C:\\work\\REPO" },
    };
    expect(evaluateScope(altCaseRelEv, repoScope, { ...ciOpts, workspaceRoot: "C:\\work\\Repo" })).toEqual({
      allowed: true,
    });
    expect(verifyEventWorkspaceContainment(altCaseRelEv, "C:\\work\\Repo", ciOpts)).toEqual({
      allowed: true,
    });
  });

  test("59. redactProjectedEvent preserves already-projected event, speaker, and subagent IDs across repeated passes without optional resolver", () => {
    const pipeline = new RedactionPipeline({ workspaceRoot: "/work/demo" });

    // Event ID ending in reserved `-id<8hex>` suffix: projected once to `task-id_12345678`,
    // then rescrubbed twice WITHOUT optional resolver -> MUST remain `task-id_12345678` (never double-escaped).
    const rawChat: RawMessageEvent = {
      id: "task-id12345678",
      ts: 1_000,
      kind: "message",
      role: "assistant",
      speaker: { name: "helper", kind: "bot", id: "speaker-idabcdef01" },
      text: "Working on task",
    };
    const projChat = pipeline.project(rawChat, 1, DEFAULT_DISCLOSURE_CONFIG);
    expect(projChat.status).toBe("emitted");
    if (projChat.status !== "emitted" || projChat.event.kind !== "chat") {
      throw new Error("Expected projected chat event");
    }
    expect(projChat.event.id).toBe("task-id_12345678");
    expect(projChat.event.payload.speaker.id).toBe("speaker-id_abcdef01");

    const pass1 = pipeline.redactProjectedEvent(projChat.event, DEFAULT_DISCLOSURE_CONFIG);
    const pass2 = pipeline.redactProjectedEvent(pass1, DEFAULT_DISCLOSURE_CONFIG);
    expect(pass1.id).toBe("task-id_12345678");
    expect(pass2.id).toBe("task-id_12345678");
    if (pass1.kind !== "chat" || pass2.kind !== "chat") {
      throw new Error("Expected chat event");
    }
    expect(pass1.payload.speaker.id).toBe("speaker-id_abcdef01");
    expect(pass2.payload.speaker.id).toBe("speaker-id_abcdef01");

    // Also verify HMAC-hashed projected IDs (from PII redaction) remain stable across repeated passes without resolver.
    const rawPiiChat: RawMessageEvent = {
      id: "alice@example.test",
      ts: 1_001,
      kind: "message",
      role: "user",
      speaker: { name: "alice", kind: "human", id: "alice@example.test" },
      text: "Hello",
    };
    const projPii = pipeline.project(rawPiiChat, 2, DEFAULT_DISCLOSURE_CONFIG);
    expect(projPii.status).toBe("emitted");
    if (projPii.status !== "emitted" || projPii.event.kind !== "chat") {
      throw new Error("Expected projected PII chat event");
    }
    expect(projPii.event.id).toMatch(/^\[REDACTED:EMAIL\]-id[0-9a-f]{8}$/);
    const piiPass1 = pipeline.redactProjectedEvent(projPii.event, DEFAULT_DISCLOSURE_CONFIG);
    const piiPass2 = pipeline.redactProjectedEvent(piiPass1, DEFAULT_DISCLOSURE_CONFIG);
    expect(piiPass1.id).toBe(projPii.event.id);
    expect(piiPass2.id).toBe(projPii.event.id);
    if (piiPass1.kind !== "chat" || piiPass2.kind !== "chat") {
      throw new Error("Expected chat event");
    }
    expect(piiPass1.payload.speaker.id).toBe(projPii.event.payload.speaker.id);
    expect(piiPass2.payload.speaker.id).toBe(projPii.event.payload.speaker.id);

    // Subagent summary IDs also stay stable across repeated passes without resolver.
    const rawSub: RawAgentEvent = {
      id: "subev-id11223344",
      ts: 1_002,
      kind: "subagent_event",
      parentEventId: "parent-id55667788",
      parentChildId: "pchild-id99aabbcc",
      childId: "child-idddeeff00",
      title: "Worker",
      status: "running",
      touchedFiles: [],
    };
    const projSub = pipeline.project(rawSub, 3, DEFAULT_DISCLOSURE_CONFIG);
    expect(projSub.status).toBe("emitted");
    if (projSub.status !== "emitted" || projSub.event.kind !== "subagent_summary") {
      throw new Error("Expected subagent_summary");
    }
    const subPass1 = pipeline.redactProjectedEvent(projSub.event, DEFAULT_DISCLOSURE_CONFIG);
    const subPass2 = pipeline.redactProjectedEvent(subPass1, DEFAULT_DISCLOSURE_CONFIG);
    expect(subPass1.id).toBe("subev-id_11223344");
    expect(subPass2.id).toBe("subev-id_11223344");
    if (subPass1.kind !== "subagent_summary" || subPass2.kind !== "subagent_summary") {
      throw new Error("Expected subagent_summary");
    }
    expect(subPass1.payload.parentEventId).toBe("parent-id_55667788");
    expect(subPass2.payload.parentEventId).toBe("parent-id_55667788");
    expect(subPass1.payload.parentChildId).toBe("pchild-id_99aabbcc");
    expect(subPass2.payload.parentChildId).toBe("pchild-id_99aabbcc");
    expect(subPass1.payload.childId).toBe("child-id_ddeeff00");
    expect(subPass2.payload.childId).toBe("child-id_ddeeff00");

    // With explicit canonical raw resolver, both same-disclosure and PII-toggling work identically.
    const rawMap = new Map<string, string>([
      [projChat.event.id, rawChat.id],
      [projPii.event.id, rawPiiChat.id],
    ]);
    const withResolver = pipeline.redactProjectedEvent(projChat.event, DEFAULT_DISCLOSURE_CONFIG, {
      resolveRawIdentifier: (id) => rawMap.get(id),
    });
    expect(withResolver.id).toBe("task-id_12345678");
    const piiToggledOff = pipeline.redactProjectedEvent(
      projPii.event,
      { ...DEFAULT_DISCLOSURE_CONFIG, redactPii: false },
      { resolveRawIdentifier: (id) => rawMap.get(id) },
    );
    expect(piiToggledOff.id).toBe("alice@example.test");
  });

  test("60. openRootDir opens verified local NT volume device directly (never \\??\\X:\\) and traverses subst suffix segments via handle-relative FILE_OPEN_REPARSE_POINT opens", () => {
    expect(parseSubstDosDeviceTarget("\\??\\C:\\work\\sub")).toEqual({
      drive: "C",
      segments: ["work", "sub"],
    });
    expect(parseSubstDosDeviceTarget("\\??\\C:\\work\\sub\\")).toEqual({
      drive: "C",
      segments: ["work", "sub"],
    });
    expect(parseSubstDosDeviceTarget("\\??\\C:")).toEqual({
      drive: "C",
      segments: [],
    });
    expect(parseSubstDosDeviceTarget("\\??\\C:\\work\\..\\evil")).toBeNull();
    expect(parseSubstDosDeviceTarget("\\??\\C:\\work\\a:b")).toBeNull();
    expect(parseSubstDosDeviceTarget("\\??\\C:\\work\\\\sub")).toBeNull();

    const dosDevices = new Map<string, string>([
      ["C:", "\\Device\\HarddiskVolume3"],
      ["S:", "\\??\\C:\\work\\sub"],
      ["T:", "\\??\\S:\\nested"],
      ["J:", "\\??\\C:\\work\\reparse-dir"],
      ["F:", "\\??\\C:\\work\\plain.txt"],
      ["E:", "\\??\\C:\\work\\..\\outside"],
    ]);
    const driveTypes = new Map<string, number>([
      ["C:\\", WIN32_CONSTANTS.DRIVE_FIXED],
      ["S:\\", WIN32_CONSTANTS.DRIVE_FIXED],
      ["T:\\", WIN32_CONSTANTS.DRIVE_FIXED],
      ["J:\\", WIN32_CONSTANTS.DRIVE_FIXED],
      ["F:\\", WIN32_CONSTANTS.DRIVE_FIXED],
      ["E:\\", WIN32_CONSTANTS.DRIVE_FIXED],
    ]);

    interface NodeInfo {
      attrs: number;
      finalPath: string;
    }
    const nodes = new Map<string, NodeInfo>([
      ["\\device\\harddiskvolume3\\", { attrs: WIN32_CONSTANTS.FILE_ATTRIBUTE_DIRECTORY, finalPath: "\\\\?\\C:\\" }],
      ["c:\\work", { attrs: WIN32_CONSTANTS.FILE_ATTRIBUTE_DIRECTORY, finalPath: "\\\\?\\C:\\work" }],
      ["c:\\work\\sub", { attrs: WIN32_CONSTANTS.FILE_ATTRIBUTE_DIRECTORY, finalPath: "\\\\?\\C:\\work\\sub" }],
      ["c:\\work\\sub\\nested", { attrs: WIN32_CONSTANTS.FILE_ATTRIBUTE_DIRECTORY, finalPath: "\\\\?\\C:\\work\\sub\\nested" }],
      ["c:\\work\\reparse-dir", { attrs: WIN32_CONSTANTS.FILE_ATTRIBUTE_DIRECTORY | WIN32_CONSTANTS.FILE_ATTRIBUTE_REPARSE_POINT, finalPath: "\\\\?\\C:\\work\\reparse-dir" }],
      ["c:\\work\\plain.txt", { attrs: 0x20, finalPath: "\\\\?\\C:\\work\\plain.txt" }],
    ]);

    const openCalls: Array<{ rootHandle: bigint; name: string; openOptions: number }> = [];
    const openHandles = new Map<bigint, { key: string; node: NodeInfo }>();
    let nextHandle = 0x300n;
    const addrMap = new WeakMap<Uint8Array, bigint>();
    let nextAddr = 0x30000n;
    let lastErr = 0;
    let simulateDriveSwapOnDriveType = false;

    const readNullTermUtf16 = (buf: Uint8Array): string => {
      const view = new DataView(buf.buffer, buf.byteOffset, buf.byteLength);
      let chars = 0;
      while (chars * 2 + 1 < buf.byteLength && view.getUint16(chars * 2, true) !== 0) {
        chars += 1;
      }
      return decodeUtf16Le(buf, 0, chars * 2);
    };

    const backend: Win32NativeBackend = {
      pointerSize: 8,
      addressOf(buf) {
        let addr = addrMap.get(buf);
        if (addr === undefined) {
          addr = nextAddr;
          nextAddr += 0x1000n;
          addrMap.set(buf, addr);
        }
        return addr;
      },
      queryDosDeviceW(deviceNameBuf, targetPathBuf, ucchMax) {
        const dev = readNullTermUtf16(deviceNameBuf).toUpperCase();
        const target = dosDevices.get(dev);
        if (!target) {
          lastErr = WIN32_CONSTANTS.ERROR_FILE_NOT_FOUND;
          return 0;
        }
        if (target.length + 2 > ucchMax) {
          lastErr = WIN32_CONSTANTS.ERROR_INSUFFICIENT_BUFFER;
          return 0;
        }
        const encoded = encodeUtf16LeWithNull(target);
        targetPathBuf.set(encoded, 0);
        new DataView(targetPathBuf.buffer, targetPathBuf.byteOffset, targetPathBuf.byteLength).setUint16(
          encoded.byteLength,
          0,
          true,
        );
        lastErr = 0;
        return target.length + 2;
      },
      getDriveTypeW(rootPathBuf) {
        const root = readNullTermUtf16(rootPathBuf).toUpperCase();
        if (simulateDriveSwapOnDriveType && root === "C:\\") {
          // Simulate a concurrent race replacing C: with an SMB redirector right before NtOpenFile.
          dosDevices.set("C:", "\\Device\\LanmanRedirector\\;C:00000000\\evil-smb\\share");
        }
        return driveTypes.get(root) ?? WIN32_CONSTANTS.DRIVE_NO_ROOT_DIR;
      },
      getLastError() {
        return lastErr;
      },
      ntOpenFile(outHandleBuf, _access, oaBuf, _iosb, _share, openOptions, refs) {
        const oaView = new DataView(oaBuf.buffer, oaBuf.byteOffset, oaBuf.byteLength);
        const rootHandle = oaView.getBigUint64(8, true);
        const usView = new DataView(refs.unicodeStringBuf.buffer, refs.unicodeStringBuf.byteOffset, refs.unicodeStringBuf.byteLength);
        const name = decodeUtf16Le(refs.nameUtf16Buf, 0, usView.getUint16(0, true));
        openCalls.push({ rootHandle, name, openOptions });

        // Must never re-open a DOS drive symlink `\??\X:\`.
        expect(name.startsWith("\\??\\")).toBe(false);
        expect(openOptions & WIN32_CONSTANTS.FILE_OPEN_REPARSE_POINT).toBe(WIN32_CONSTANTS.FILE_OPEN_REPARSE_POINT);

        let lookupKey: string;
        if (rootHandle === 0n) {
          lookupKey = name.toLowerCase();
        } else {
          const parent = openHandles.get(rootHandle);
          if (!parent) return WIN32_CONSTANTS.STATUS_OBJECT_PATH_INVALID;
          const base = parent.key === "\\device\\harddiskvolume3\\" ? "c:" : parent.key;
          lookupKey = `${base}\\${name.toLowerCase()}`;
        }
        const node = nodes.get(lookupKey);
        if (!node) return WIN32_CONSTANTS.STATUS_OBJECT_NAME_NOT_FOUND;
        const h = nextHandle;
        nextHandle += 4n;
        openHandles.set(h, { key: lookupKey, node });
        new DataView(outHandleBuf.buffer, outHandleBuf.byteOffset, outHandleBuf.byteLength).setBigUint64(0, h, true);
        return WIN32_CONSTANTS.STATUS_SUCCESS;
      },
      getFileInformationByHandle(handle, fileInfoBuf) {
        const entry = openHandles.get(handle);
        if (!entry) return 0;
        new DataView(fileInfoBuf.buffer, fileInfoBuf.byteOffset, fileInfoBuf.byteLength).setUint32(
          0,
          entry.node.attrs,
          true,
        );
        return 1;
      },
      deviceIoControlGetReparsePoint() {
        return 0;
      },
      getFinalPathNameByHandleW(handle, outBuf, cch) {
        const entry = openHandles.get(handle);
        if (!entry) return 0;
        const fp = entry.node.finalPath;
        if (fp.length >= cch) return fp.length + 1;
        outBuf.set(encodeUtf16LeWithNull(fp), 0);
        return fp.length;
      },
      closeHandle(handle) {
        expect(openHandles.has(handle)).toBe(true);
        openHandles.delete(handle);
      },
    };

    const ops = createWin32HandleOpsFromNativeBackend(backend);

    // 1. Direct local drive opens `\Device\HarddiskVolume3\` even if `C:` is concurrently remapped to SMB before NtOpenFile.
    simulateDriveSwapOnDriveType = true;
    const cRes = ops.openRootDir("C:\\");
    simulateDriveSwapOnDriveType = false;
    dosDevices.set("C:", "\\Device\\HarddiskVolume3");
    expect(cRes.kind).toBe("dir");
    if (cRes.kind !== "dir") throw new Error("expected dir");
    expect(cRes.canonicalPath).toBe("C:\\");
    expect(openCalls).toEqual([
      {
        rootHandle: 0n,
        name: "\\Device\\HarddiskVolume3\\",
        openOptions:
          WIN32_CONSTANTS.FILE_DIRECTORY_FILE |
          WIN32_CONSTANTS.FILE_OPEN_REPARSE_POINT |
          WIN32_CONSTANTS.FILE_SYNCHRONOUS_IO_NONALERT |
          WIN32_CONSTANTS.FILE_OPEN_FOR_BACKUP_INTENT,
      },
    ]);
    ops.closeHandle(cRes.handle);
    expect(openHandles.size).toBe(0);

    // 2. Subst drive `S:` -> `\??\C:\work\sub` opens `\Device\HarddiskVolume3\` then traverses `work` and `sub`
    //    via handle-relative FILE_OPEN_REPARSE_POINT opens, closing intermediate handles, never opening `\??\S:\`.
    openCalls.length = 0;
    const sRes = ops.openRootDir("S:\\");
    expect(sRes.kind).toBe("dir");
    if (sRes.kind !== "dir") throw new Error("expected subst dir");
    expect(sRes.canonicalPath).toBe("C:\\work\\sub");
    expect(openCalls.length).toBe(3);
    expect(openCalls[0]!.rootHandle).toBe(0n);
    expect(openCalls[0]!.name).toBe("\\Device\\HarddiskVolume3\\");
    expect(openCalls[1]!.rootHandle).not.toBe(0n);
    expect(openCalls[1]!.name).toBe("work");
    expect(openCalls[2]!.rootHandle).not.toBe(0n);
    expect(openCalls[2]!.rootHandle).not.toBe(openCalls[1]!.rootHandle);
    expect(openCalls[2]!.name).toBe("sub");
    expect(openHandles.size).toBe(1);
    ops.closeHandle(sRes.handle);
    expect(openHandles.size).toBe(0);

    // 3. Chained subst `T:` -> `\??\S:\nested` -> `\??\C:\work\sub` traverses `work`, `sub`, `nested` in order.
    openCalls.length = 0;
    const tRes = ops.openRootDir("T:\\");
    expect(tRes.kind).toBe("dir");
    if (tRes.kind !== "dir") throw new Error("expected chained subst dir");
    expect(tRes.canonicalPath).toBe("C:\\work\\sub\\nested");
    expect(openCalls.map((c) => c.name)).toEqual(["\\Device\\HarddiskVolume3\\", "work", "sub", "nested"]);
    expect(openCalls.slice(1).every((c) => c.rootHandle !== 0n)).toBe(true);
    expect(openHandles.size).toBe(1);
    ops.closeHandle(tRes.handle);
    expect(openHandles.size).toBe(0);

    // 4. Reparse point along subst suffix (`J:`) fails closed with REPARSE_ROOT and leaks zero handles.
    openCalls.length = 0;
    expect(ops.openRootDir("J:\\")).toEqual({ kind: "error", code: "REPARSE_ROOT" });
    expect(openCalls.map((c) => c.name)).toEqual(["\\Device\\HarddiskVolume3\\", "work", "reparse-dir"]);
    expect(openHandles.size).toBe(0);

    // 5. Non-directory along subst suffix (`F:`) fails closed with ENOTDIR and leaks zero handles.
    openCalls.length = 0;
    expect(ops.openRootDir("F:\\")).toEqual({ kind: "error", code: "ENOTDIR" });
    expect(openCalls.map((c) => c.name)).toEqual(["\\Device\\HarddiskVolume3\\", "work", "plain.txt"]);
    expect(openHandles.size).toBe(0);

    // 6. Traversal segment (`..`) in subst suffix (`E:`) fails closed with NON_LOCAL_ROOT BEFORE NtOpenFile.
    openCalls.length = 0;
    expect(ops.openRootDir("E:\\")).toEqual({ kind: "error", code: "NON_LOCAL_ROOT" });
    expect(openCalls).toEqual([]);
    expect(openHandles.size).toBe(0);
  });

  test("61. PowerShell bridge uses console-independent BOM-less UTF-8 streams before handshake and preserves non-ASCII Unicode paths (café)", () => {
    // Part A: Static verification of WIN32_POWERSHELL_BRIDGE_SCRIPT UTF-8 setup before handshake
    // without touching Win32 Console encoding setters (which throw when spawned hidden without a console).
    expect(WIN32_POWERSHELL_BRIDGE_SCRIPT).not.toContain("[Console]::InputEncoding");
    expect(WIN32_POWERSHELL_BRIDGE_SCRIPT).not.toContain("[Console]::OutputEncoding");

    const utf8NewIdx = WIN32_POWERSHELL_BRIDGE_SCRIPT.indexOf("[System.Text.UTF8Encoding]::new($false, $true)");
    const psOutEncIdx = WIN32_POWERSHELL_BRIDGE_SCRIPT.indexOf("$OutputEncoding = $utf8NoBom");
    const streamReaderIdx = WIN32_POWERSHELL_BRIDGE_SCRIPT.indexOf(
      "[System.IO.StreamReader]::new([Console]::OpenStandardInput(), $utf8NoBom, $false)",
    );
    const streamWriterIdx = WIN32_POWERSHELL_BRIDGE_SCRIPT.indexOf(
      "[System.IO.StreamWriter]::new([Console]::OpenStandardOutput(), $utf8NoBom)",
    );
    const autoFlushIdx = WIN32_POWERSHELL_BRIDGE_SCRIPT.indexOf("$bridgeOut.AutoFlush = $true");
    const readyIdx = WIN32_POWERSHELL_BRIDGE_SCRIPT.indexOf('{"ready":true}');
    const readLineIdx = WIN32_POWERSHELL_BRIDGE_SCRIPT.indexOf("$bridgeIn.ReadLine()");

    expect(utf8NewIdx).toBeGreaterThan(-1);
    expect(psOutEncIdx).toBeGreaterThan(utf8NewIdx);
    expect(streamReaderIdx).toBeGreaterThan(utf8NewIdx);
    expect(streamWriterIdx).toBeGreaterThan(utf8NewIdx);
    expect(autoFlushIdx).toBeGreaterThan(streamWriterIdx);
    expect(readyIdx).toBeGreaterThan(streamReaderIdx);
    expect(readyIdx).toBeGreaterThan(autoFlushIdx);
    expect(readLineIdx).toBeGreaterThan(readyIdx);

    // Verify production worker spawns hidden child with redirected stdio pipes and shell: false.
    const bridgeSource = readFileSync(join(import.meta.dir, "..", "src", "core", "win32-handle-ops.ts"), "utf8");
    expect(bridgeSource).toContain('stdio: ["pipe", "pipe", "ignore"]');
    expect(bridgeSource).toContain("windowsHide: true");
    expect(bridgeSource).toContain("shell: false");

    // Part B: End-to-end UTF-8 non-ASCII round-trip (`café` / `résumé.txt`) through the worker bridge.
    const dir = createFixtureDir();
    const seenSegmentsPath = join(dir, "unicode-segments.jsonl");
    const unicodeChildPath = join(dir, "unicode-child.cjs");
    writeFileSync(
      unicodeChildPath,
      [
        'const fs = require("node:fs");',
        'const readline = require("node:readline");',
        `const logPath = ${JSON.stringify(seenSegmentsPath)};`,
        'process.stdin.setEncoding("utf8");',
        'process.stdout.write(JSON.stringify({ ready: true }) + "\\n", "utf8");',
        'const rl = readline.createInterface({ input: process.stdin });',
        'rl.on("line", (line) => {',
        '  if (!line.trim()) return;',
        '  const req = JSON.parse(line);',
        '  if (req.op === "openRoot") {',
        '    process.stdout.write(JSON.stringify({ id: req.id, ok: true, kind: "dir", handle: 1, finalPath: "\\\\\\\\?\\\\C:\\\\" }) + "\\n", "utf8");',
        '    return;',
        '  }',
        '  if (req.op === "step") {',
        '    fs.appendFileSync(logPath, JSON.stringify({ segment: req.segment, hex: Buffer.from(req.segment, "utf8").toString("hex") }) + "\\n");',
        '    if (req.segment === "caf\\u00e9") {',
        '      process.stdout.write(JSON.stringify({ id: req.id, ok: true, kind: "dir", handle: 2, finalPath: "\\\\\\\\?\\\\C:\\\\caf\\u00e9" }) + "\\n", "utf8");',
        '      return;',
        '    }',
        '    if (req.segment === "r\\u00e9sum\\u00e9.txt") {',
        '      process.stdout.write(JSON.stringify({ id: req.id, ok: true, kind: "file", finalPath: "\\\\\\\\?\\\\C:\\\\caf\\u00e9\\\\r\\u00e9sum\\u00e9.txt" }) + "\\n", "utf8");',
        '      return;',
        '    }',
        '    const parentFinalPath = req.handle === 1 ? "\\\\\\\\?\\\\C:\\\\" : "\\\\\\\\?\\\\C:\\\\caf\\u00e9";',
        '    process.stdout.write(JSON.stringify({ id: req.id, ok: false, status: 0xC0000034, parentFinalPath }) + "\\n", "utf8");',
        '    return;',
        '  }',
        '  if (req.op === "close") {',
        '    process.stdout.write(JSON.stringify({ id: req.id, ok: true }) + "\\n", "utf8");',
        '  }',
        '});',
      ].join("\n"),
      "utf8",
    );

    const unicodeOps = createSyncWorkerWin32HandleOps({
      executablePath: process.execPath,
      args: [unicodeChildPath],
      cwd: dir,
      initTimeoutMs: 5_000,
      callTimeoutMs: 2_000,
    });
    expect(unicodeOps).toBeDefined();
    try {
      const rootRes = unicodeOps!.openRootDir("C:\\");
      expect(rootRes.kind).toBe("dir");
      if (rootRes.kind !== "dir") throw new Error("expected dir");

      const cafeRes = unicodeOps!.stepComponent(rootRes.handle, "café");
      expect(cafeRes.kind).toBe("dir");
      if (cafeRes.kind !== "dir") throw new Error("expected café dir");
      expect(cafeRes.canonicalName).toBe("café");

      const fileRes = unicodeOps!.stepComponent(cafeRes.handle, "résumé.txt");
      expect(fileRes).toEqual({ kind: "file", canonicalName: "résumé.txt" });

      // Missing non-ASCII sibling still reports missing cleanly.
      expect(unicodeOps!.stepComponent(cafeRes.handle, "missing-résumé.txt")).toEqual({
        kind: "missing",
      });

      unicodeOps!.closeHandle(cafeRes.handle);
      unicodeOps!.closeHandle(rootRes.handle);

      // Verify canonicalizePath also resolves via real dir/file steps (never vacuous missing).
      const recordedSteps: Array<{ segment: string; kind: Win32HandleStepResult["kind"] }> = [];
      const spiedOps: Win32HandleTraversalOps = {
        openRootDir: (root) => unicodeOps!.openRootDir(root),
        stepComponent: (handle, segment) => {
          const step = unicodeOps!.stepComponent(handle, segment);
          recordedSteps.push({ segment, kind: step.kind });
          return step;
        },
        closeHandle: (handle) => unicodeOps!.closeHandle(handle),
      };
      const canon = canonicalizePath("C:\\café\\résumé.txt", {
        platform: "win32",
        fsOps: { win32HandleOps: spiedOps },
      });
      expect(canon).toBe("C:\\café\\résumé.txt");
      expect(recordedSteps).toEqual([
        { segment: "café", kind: "dir" },
        { segment: "résumé.txt", kind: "file" },
      ]);
    } finally {
      unicodeOps!.shutdown();
    }

    const seenRows = readFileSync(seenSegmentsPath, "utf8")
      .trim()
      .split("\n")
      .filter(Boolean)
      .map((l) => JSON.parse(l) as { segment: string; hex: string });
    expect(seenRows).toEqual([
      { segment: "café", hex: Buffer.from("café", "utf8").toString("hex") },
      { segment: "résumé.txt", hex: Buffer.from("résumé.txt", "utf8").toString("hex") },
      { segment: "missing-résumé.txt", hex: Buffer.from("missing-résumé.txt", "utf8").toString("hex") },
      { segment: "café", hex: Buffer.from("café", "utf8").toString("hex") },
      { segment: "résumé.txt", hex: Buffer.from("résumé.txt", "utf8").toString("hex") },
    ]);

    // Part C: On real Windows hosts, verify hidden-child PowerShell bridge startup and real
    // `dir`/`file` stepComponent handles for non-ASCII `café` / `résumé.txt` (never vacuous missing).
    if (process.platform === "win32") {
      const launch = resolveTrustedWindowsPowerShellLaunch(process.env, existsSyncSafe);
      expect(launch).not.toBeNull();
      if (launch) {
        const ws = mkdtempSync(join(realpathSync(tmpdir()), "pf-win32-utf8-"));
        tempDirs.push(ws);
        const cafeDir = join(ws, "café");
        mkdirSync(cafeDir, { recursive: true });
        const resumeFile = join(cafeDir, "résumé.txt");
        writeFileSync(resumeFile, "hello utf8\n", "utf8");

        const livePsOps = createSyncWorkerWin32HandleOps({
          executablePath: launch.executablePath,
          args: ["-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command", "-"],
          cwd: launch.cwd,
          script: WIN32_POWERSHELL_BRIDGE_SCRIPT,
          initTimeoutMs: 15_000,
          callTimeoutMs: 5_000,
          retireOnTimeout: true,
        });
        expect(livePsOps).toBeDefined();
        const openedHandles: unknown[] = [];
        try {
          const driveMatch = /^([A-Za-z]:\\)(.*)$/.exec(ws);
          expect(driveMatch).not.toBeNull();
          const driveRoot = driveMatch![1]!;
          const wsSegments = driveMatch![2]!.split(/[\\/]+/).filter(Boolean);

          const rootStep = livePsOps!.openRootDir(driveRoot);
          expect(rootStep.kind).toBe("dir");
          if (rootStep.kind !== "dir") throw new Error("expected real Windows root dir handle");
          openedHandles.push(rootStep.handle);

          let currentHandle = rootStep.handle;
          for (const seg of wsSegments) {
            const segStep = livePsOps!.stepComponent(currentHandle, seg);
            expect(segStep.kind).toBe("dir");
            if (segStep.kind !== "dir") throw new Error(`expected dir handle for ${seg}`);
            openedHandles.push(segStep.handle);
            currentHandle = segStep.handle;
          }

          // Directly assert `stepComponent` returns real `dir` and `file` entries (NOT `missing`).
          const cafeStep = livePsOps!.stepComponent(currentHandle, "café");
          expect(cafeStep.kind).toBe("dir");
          if (cafeStep.kind !== "dir") throw new Error("expected real dir handle for café");
          openedHandles.push(cafeStep.handle);
          expect(cafeStep.canonicalName).toBe("café");

          const resumeStep = livePsOps!.stepComponent(cafeStep.handle, "résumé.txt");
          expect(resumeStep).toEqual({ kind: "file", canonicalName: "résumé.txt" });

          const missingStep = livePsOps!.stepComponent(cafeStep.handle, "nonexistent-résumé.txt");
          expect(missingStep).toEqual({ kind: "missing" });

          const liveRecordedSteps: Array<{ segment: string; kind: Win32HandleStepResult["kind"] }> = [];
          const spiedLiveOps: Win32HandleTraversalOps = {
            openRootDir: (root) => livePsOps!.openRootDir(root),
            stepComponent: (handle, segment) => {
              const step = livePsOps!.stepComponent(handle, segment);
              liveRecordedSteps.push({ segment, kind: step.kind });
              return step;
            },
            closeHandle: (handle) => livePsOps!.closeHandle(handle),
          };
          const liveCanon = canonicalizePath(resumeFile, {
            platform: "win32",
            fsOps: { win32HandleOps: spiedLiveOps },
          });
          expect(liveCanon.toLowerCase()).toBe(resumeFile.toLowerCase());
          expect(liveRecordedSteps).toContainEqual({ segment: "café", kind: "dir" });
          expect(liveRecordedSteps).toContainEqual({ segment: "résumé.txt", kind: "file" });
        } finally {
          for (let i = openedHandles.length - 1; i >= 0; i -= 1) {
            livePsOps!.closeHandle(openedHandles[i]);
          }
          livePsOps!.shutdown();
        }
      }
    }
  });

  test("62. oversized worker bridge directory reply returns RESPONSE_TOO_LARGE, retires generation 1 cleanly without leaking handles, and starts generation 2 cleanly", async () => {
    const dir = createFixtureDir();
    const tracePath = join(dir, "oversized-trace.jsonl");
    const childPath = join(dir, "oversized-child.cjs");
    writeFileSync(
      childPath,
      [
        'const fs = require("node:fs");',
        'const readline = require("node:readline");',
        `const tracePath = ${JSON.stringify(tracePath)};`,
        'const pid = process.pid;',
        'const log = (entry) => fs.appendFileSync(tracePath, JSON.stringify({ pid, ...entry }) + "\\n");',
        'const handles = new Set();',
        'let nextH = 1;',
        'log({ started: true });',
        'process.stdout.write(JSON.stringify({ ready: true }) + "\\n");',
        'const rl = readline.createInterface({ input: process.stdin });',
        'rl.on("line", (line) => {',
        '  if (!line.trim()) return;',
        '  const req = JSON.parse(line);',
        '  if (req.op === "openRoot") {',
        '    const h = nextH++;',
        '    handles.add(h);',
        '    const drive = req.ntPath.slice(4, 6);',
        '    process.stdout.write(JSON.stringify({ id: req.id, ok: true, kind: "dir", handle: h, finalPath: "\\\\\\\\?\\\\" + drive + "\\\\" }) + "\\n");',
        '    return;',
        '  }',
        '  if (req.op === "step") {',
        '    if (req.segment === "huge-dir") {',
        '      const leakedCandidateHandle = 77;',
        '      handles.add(leakedCandidateHandle);',
        '      const hugeFinalPath = "\\\\\\\\?\\\\C:\\\\" + "a".repeat(270000) + "\\\\huge-dir";',
        '      process.stdout.write(JSON.stringify({ id: req.id, ok: true, kind: "dir", handle: leakedCandidateHandle, finalPath: hugeFinalPath }) + "\\n");',
        '      return;',
        '    }',
        '    process.stdout.write(JSON.stringify({ id: req.id, ok: true, kind: "file", finalPath: "\\\\\\\\?\\\\D:\\\\" + req.segment }) + "\\n");',
        '    return;',
        '  }',
        '  if (req.op === "close") {',
        '    handles.delete(req.handle);',
        '    log({ closed: req.handle });',
        '    process.stdout.write(JSON.stringify({ id: req.id, ok: true }) + "\\n");',
        '  }',
        '});',
        'process.on("SIGTERM", () => { handles.clear(); process.exit(0); });',
      ].join("\n"),
      "utf8",
    );

    const readStartedPids = (): number[] => {
      if (!existsSyncSafe(tracePath)) return [];
      return readFileSync(tracePath, "utf8")
        .trim()
        .split("\n")
        .filter(Boolean)
        .map((l) => JSON.parse(l) as { pid?: number; started?: boolean })
        .filter((r) => r.started === true && typeof r.pid === "number")
        .map((r) => r.pid!);
    };

    const ops = createSyncWorkerWin32HandleOps({
      executablePath: process.execPath,
      args: [childPath],
      cwd: dir,
      initTimeoutMs: 5_000,
      callTimeoutMs: 2_000,
    });
    expect(ops).toBeDefined();
    let gen1Pid = 0;
    let gen2Pid = 0;
    try {
      const gen1Root = ops!.openRootDir("C:\\");
      expect(gen1Root.kind).toBe("dir");
      if (gen1Root.kind !== "dir") throw new Error("expected gen1 root");
      const pids1 = readStartedPids();
      expect(pids1.length).toBe(1);
      gen1Pid = pids1[0]!;
      expect(isProcessAlive(gen1Pid)).toBe(true);

      // Oversized directory reply (> 256 KiB) containing handle 77 returns RESPONSE_TOO_LARGE
      // and permanently retires/terminates generation 1 so neither handle 77 nor gen1Root leaks.
      expect(ops!.stepComponent(gen1Root.handle, "huge-dir")).toEqual({
        kind: "error",
        code: "RESPONSE_TOO_LARGE",
      });

      // Stale generation 1 handle immediately fails closed.
      expect(ops!.stepComponent(gen1Root.handle, "ok.txt")).toEqual({
        kind: "error",
        code: "INVALID_HANDLE",
      });

      // Confirm generation 1 child actually exited (ESRCH) BEFORE starting/shutting down generation 2.
      expect(await waitForPidExit(gen1Pid, 2_000)).toBe(true);

      // Subsequent calls cleanly spawn generation 2 and work normally.
      const gen2Root = ops!.openRootDir("D:\\");
      expect(gen2Root.kind).toBe("dir");
      if (gen2Root.kind !== "dir") throw new Error("expected gen2 root");
      expect(gen2Root.canonicalPath).toBe("D:\\");
      const pids2 = readStartedPids();
      expect(pids2.length).toBe(2);
      gen2Pid = pids2[1]!;
      expect(gen2Pid).not.toBe(gen1Pid);
      expect(isProcessAlive(gen2Pid)).toBe(true);

      expect(ops!.stepComponent(gen2Root.handle, "healthy.txt")).toEqual({
        kind: "file",
        canonicalName: "healthy.txt",
      });
      ops!.closeHandle(gen2Root.handle);
    } finally {
      ops!.shutdown();
    }

    expect(await waitForPidExit(gen2Pid, 2_000)).toBe(true);
  });

  test("63. Win32 trailing-dot and trailing-space component aliases cannot bypass blocklist, attachment filtering, scope containment, or drift-guard", () => {
    const winFs = createSyntheticWin32HandleFs({
      existingDirs: [
        "C:\\",
        "C:\\ws",
        "C:\\ws\\.ssh",
        "C:\\ws\\private",
        "C:\\ws\\src",
        "C:\\outside",
      ],
      existingFiles: [
        "C:\\ws\\credentials.json",
        "C:\\ws\\.env",
        "C:\\ws\\.ssh\\id_rsa",
        "C:\\ws\\.ssh\\config",
        "C:\\ws\\id_rsa",
        "C:\\ws\\private\\secret.txt",
        "C:\\ws\\src\\app.ts",
        "C:\\ws\\notes.txt",
        "C:\\outside\\secret.txt",
      ],
      reparsePoints: new Map([
        ["C:\\ws\\priv-alias", "C:\\ws\\private"],
        ["C:\\ws\\cred-link", "C:\\ws\\credentials.json"],
        ["C:\\ws\\outside-alias", "C:\\outside"],
      ]),
    });

    const blocklist = new PathSourceBlocklist({
      workspaceRoot: "C:\\ws",
      extraDenyPatterns: ["private/**"],
      platform: "win32",
      fsOps: winFs.fsOps,
    });

    // Denied filenames/directories with Win32 trailing dots and trailing spaces MUST be blocked.
    const blockedCases = [
      "C:\\ws\\credentials.json",
      "C:\\ws\\credentials.json.",
      "C:\\ws\\credentials.json..",
      "C:\\ws\\credentials.json...",
      "C:\\ws\\credentials.json ",
      "C:\\ws\\credentials.json . . ",
      "C:\\ws\\.env.",
      "C:\\ws\\.env ",
      "C:\\ws\\id_rsa ",
      "C:\\ws\\id_rsa.",
      "C:\\ws\\.ssh.\\id_rsa",
      "C:\\ws\\.ssh./config",
      "C:\\ws\\.ssh \\config",
      "C:\\ws\\private.\\secret.txt",
      "C:\\ws.\\private\\secret.txt",
      "C:\\ws\\priv-alias.\\note.txt",
      "C:\\ws\\priv-alias \\note.txt",
      "C:\\ws\\cred-link.",
      "C:\\ws\\cred-link ",
      "\\\\?\\C:\\ws\\credentials.json.",
      "\\\\?\\C:\\ws\\priv-alias.\\note.txt",
      "C:\\ws\\.. \\outside.txt",
      "C:\\ws\\...\\note.txt",
      "credentials.json.",
      ".ssh.\\config",
    ];
    for (const candidate of blockedCases) {
      expect(blocklist.isBlockedPath(candidate, "C:\\ws"), `expected blocked: ${candidate}`).toBe(true);
    }

    // Normal non-blocked paths remain allowed.
    expect(blocklist.isBlockedPath("C:\\ws\\src\\app.ts", "C:\\ws")).toBe(false);
    expect(blocklist.isBlockedPath("C:\\ws\\notes.txt", "C:\\ws")).toBe(false);
    expect(blocklist.isBlockedPath("C:\\ws\\notes.txt.", "C:\\ws")).toBe(false);

    // Command scanner blocks trailing-dot/space secret/junction references without false positives on prose periods.
    expect(blocklist.containsBlockedPathReference("type C:\\ws\\credentials.json.", "C:\\ws")).toBe(true);
    expect(blocklist.containsBlockedPathReference('type "C:\\ws\\credentials.json "', "C:\\ws")).toBe(true);
    expect(blocklist.containsBlockedPathReference("type C:\\ws\\priv-alias.\\note.txt", "C:\\ws")).toBe(true);
    expect(blocklist.containsBlockedPathReference('echo "All tests passed."', "C:\\ws")).toBe(false);

    // Attachment projection blocks trailing-dot sourcePath spellings so denied bytes cannot be attached.
    const pipeline = new RedactionPipeline({
      workspaceRoot: "C:\\ws",
      blocklist: {
        workspaceRoot: "C:\\ws",
        extraDenyPatterns: ["private/**"],
        platform: "win32",
        fsOps: winFs.fsOps,
      },
    });
    const storedAttachments: ProjectedAttachment[] = [];
    const projResult = pipeline.project(
      {
        id: "msg-win32-dot-att",
        ts: 1_700_000_000_000,
        kind: "message",
        role: "assistant",
        text: "Sending files",
        context: { repoPath: "C:\\ws" },
        attachments: [
          {
            name: "copy.json",
            sourcePath: "C:\\ws\\credentials.json.",
            mimeType: "application/json",
            kind: "file",
            dataBase64: Buffer.from('{"dummy":"blocked"}').toString("base64"),
          },
          {
            name: "alias-note.txt",
            sourcePath: "C:\\ws\\priv-alias.\\note.txt",
            mimeType: "text/plain",
            kind: "file",
            dataBase64: Buffer.from("blocked via junction").toString("base64"),
          },
          {
            name: "app.ts",
            sourcePath: "C:\\ws\\src\\app.ts",
            mimeType: "text/plain",
            kind: "file",
            dataBase64: Buffer.from("export const ok = 1;\n").toString("base64"),
          },
        ],
      },
      1,
      { ...DEFAULT_DISCLOSURE_CONFIG, attachmentPolicy: "auto_share" },
      {
        onAttachment: (att) => storedAttachments.push(att),
      },
    );
    expect(projResult.status).toBe("emitted");
    if (projResult.status !== "emitted" || projResult.event.kind !== "chat") {
      throw new Error("expected emitted chat event");
    }
    expect(projResult.event.redactions.categories).toContain("blocked_path");
    expect(storedAttachments.map((a) => a.name)).toEqual(["app.ts"]);
    expect(projResult.event.payload.attachments?.map((a) => a.name)).toEqual(["app.ts"]);

    // Scope containment & drift-guard reject trailing-dot/space junction escapes and ambiguous dot-space segments.
    const winOpts = { platform: "win32" as const, fsOps: winFs.fsOps };
    for (const escapePath of [
      "C:\\ws\\outside-alias.\\secret.txt",
      "C:\\ws\\outside-alias \\secret.txt",
      "\\\\?\\C:\\ws\\outside-alias.\\secret.txt",
      "C:\\ws\\.. \\outside.txt",
      "C:\\ws\\...\\secret.txt",
    ]) {
      expect(isPathWithin(escapePath, "C:\\ws", undefined, "C:\\ws", winOpts), `scope reject: ${escapePath}`).toBe(
        false,
      );
      expect(
        verifyEventWorkspaceContainment(
          {
            id: "fc-escape",
            ts: 1_700_000_000_001,
            kind: "file_change",
            filePath: escapePath,
            changeType: "modify",
            context: { repoPath: "C:\\ws" },
          },
          "C:\\ws",
          winOpts,
        ).allowed,
        `drift-guard reject: ${escapePath}`,
      ).toBe(false);
    }
    expect(
      verifyEventWorkspaceContainment(
        {
          id: "fc-rel-escape",
          ts: 1_700_000_000_002,
          kind: "file_change",
          filePath: "outside-alias.\\secret.txt",
          changeType: "modify",
          context: { repoPath: "C:\\ws" },
        },
        "C:\\ws",
        winOpts,
      ).allowed,
    ).toBe(false);

    expect(isPathWithin("C:\\ws\\src\\app.ts", "C:\\ws", undefined, "C:\\ws", winOpts)).toBe(true);
    expect(
      verifyEventWorkspaceContainment(
        {
          id: "fc-ok",
          ts: 1_700_000_000_003,
          kind: "file_change",
          filePath: "C:\\ws\\src\\app.ts",
          changeType: "modify",
          context: { repoPath: "C:\\ws" },
        },
        "C:\\ws",
        winOpts,
      ),
    ).toEqual({ allowed: true });

    expect(winFs.pathnameCalls).toEqual([]);
    expect(winFs.openHandles.size).toBe(0);
  });

  test("64. Win32 reparse targets with trailing-dot or trailing-space segments fail closed across parseWin32ReparseDataBuffer and all Win32 walkers (scope, drift-guard, blocklist)", () => {
    const buildReparseBuffer = (opts: {
      tag: number;
      substituteName: string;
      printName?: string;
      flags?: number;
    }): Uint8Array => {
      const encodeUtf16NoNull = (s: string): Uint8Array => {
        const b = new Uint8Array(s.length * 2);
        const v = new DataView(b.buffer);
        for (let i = 0; i < s.length; i += 1) {
          v.setUint16(i * 2, s.charCodeAt(i), true);
        }
        return b;
      };
      const subBytes = encodeUtf16NoNull(opts.substituteName);
      const printBytes = encodeUtf16NoNull(opts.printName ?? opts.substituteName);
      const isSymlink = opts.tag === WIN32_CONSTANTS.IO_REPARSE_TAG_SYMLINK;
      const pathBufStart = isSymlink ? 20 : 16;
      const totalSize = pathBufStart + subBytes.byteLength + printBytes.byteLength;
      const buf = new Uint8Array(totalSize);
      const view = new DataView(buf.buffer);
      view.setUint32(0, opts.tag, true);
      view.setUint16(4, totalSize - 8, true);
      view.setUint16(8, 0, true);
      view.setUint16(10, subBytes.byteLength, true);
      view.setUint16(12, subBytes.byteLength, true);
      view.setUint16(14, printBytes.byteLength, true);
      if (isSymlink) {
        view.setUint32(16, opts.flags ?? 0, true);
      }
      buf.set(subBytes, pathBufStart);
      buf.set(printBytes, pathBufStart + subBytes.byteLength);
      return buf;
    };

    // Part A: `parseWin32ReparseDataBuffer` rejects ambiguous trailing-dot/space segments
    // in absolute symlinks, mount points/junctions, and relative symlinks.
    const ambiguousAbsoluteTargets = [
      "\\??\\C:\\ws\\safe.\\secret.txt",
      "\\??\\C:\\ws\\safe \\secret.txt",
      "\\??\\C:\\ws\\...\\secret.txt",
      "\\??\\C:\\ws\\.. \\secret.txt",
      "\\??\\C:\\ws\\. \\secret.txt",
      "\\??\\C:\\ws\\   \\secret.txt",
      "\\??\\C:\\ws\\safe.",
      "\\??\\C:\\ws\\safe ",
      "\\??\\UNC\\evil-smb\\share\\dir.",
      "C:\\ws\\safe.\\secret.txt",
      "\\\\?\\C:\\ws\\safe.\\secret.txt",
    ];
    for (const sub of ambiguousAbsoluteTargets) {
      const symBuf = buildReparseBuffer({
        tag: WIN32_CONSTANTS.IO_REPARSE_TAG_SYMLINK,
        substituteName: sub,
        printName: "C:\\ws\\safe\\secret.txt",
        flags: 0,
      });
      expect(parseWin32ReparseDataBuffer(symBuf, symBuf.byteLength), `abs symlink: ${sub}`).toEqual({
        kind: "error",
        code: "AMBIGUOUS_REPARSE_TARGET",
      });

      const juncBuf = buildReparseBuffer({
        tag: WIN32_CONSTANTS.IO_REPARSE_TAG_MOUNT_POINT,
        substituteName: sub,
        printName: "C:\\ws\\safe",
      });
      expect(parseWin32ReparseDataBuffer(juncBuf, juncBuf.byteLength), `junction: ${sub}`).toEqual({
        kind: "error",
        code: "AMBIGUOUS_REPARSE_TARGET",
      });
    }

    const ambiguousRelativeTargets = [
      "safe.\\secret.txt",
      "safe \\secret.txt",
      "..\\ws\\safe.\\secret.txt",
      "...\\secret.txt",
      ".. \\secret.txt",
      ". \\secret.txt",
      "   \\secret.txt",
      "safe./secret.txt",
      "safe.",
      "safe ",
    ];
    for (const sub of ambiguousRelativeTargets) {
      const relBuf = buildReparseBuffer({
        tag: WIN32_CONSTANTS.IO_REPARSE_TAG_SYMLINK,
        substituteName: sub,
        printName: "safe\\secret.txt",
        flags: WIN32_CONSTANTS.SYMLINK_FLAG_RELATIVE,
      });
      expect(parseWin32ReparseDataBuffer(relBuf, relBuf.byteLength), `rel symlink: ${sub}`).toEqual({
        kind: "error",
        code: "AMBIGUOUS_REPARSE_TARGET",
      });
    }

    // Clean absolute and relative reparse targets still decode normally.
    const cleanAbs = buildReparseBuffer({
      tag: WIN32_CONSTANTS.IO_REPARSE_TAG_MOUNT_POINT,
      substituteName: "\\??\\C:\\ws\\safe",
    });
    expect(parseWin32ReparseDataBuffer(cleanAbs, cleanAbs.byteLength)).toEqual({
      kind: "reparse",
      target: "C:\\ws\\safe",
    });
    const cleanRel = buildReparseBuffer({
      tag: WIN32_CONSTANTS.IO_REPARSE_TAG_SYMLINK,
      substituteName: "..\\ws\\safe\\app.ts",
      flags: WIN32_CONSTANTS.SYMLINK_FLAG_RELATIVE,
    });
    expect(parseWin32ReparseDataBuffer(cleanRel, cleanRel.byteLength)).toEqual({
      kind: "reparse",
      target: "..\\ws\\safe\\app.ts",
    });

    // Part B: Even when a custom Win32HandleTraversalOps directly returns a reparse target with
    // trailing-dot/space segments (as if an NT substitute name was converted to an ordinary drive
    // path or relative path), scope.ts, drift-guard.ts, and blocklist.ts MUST NOT strip trailing
    // dots/spaces to approve the ordinary `C:\ws\safe` directory!
    const winFs = createSyntheticWin32HandleFs({
      existingDirs: ["C:\\", "C:\\ws", "C:\\ws\\safe", "C:\\ws\\sub"],
      existingFiles: ["C:\\ws\\safe\\app.ts"],
      reparsePoints: new Map([
        ["C:\\ws\\junc-abs-dot", "C:\\ws\\safe."],
        ["C:\\ws\\junc-abs-space", "C:\\ws\\safe "],
        ["C:\\ws\\junc-abs-dots", "C:\\ws\\..."],
        ["C:\\ws\\junc-rel-dot", "safe."],
        ["C:\\ws\\junc-rel-space", "safe "],
        ["C:\\ws\\sub\\junc-rel-up-dot", "..\\safe."],
        ["C:\\ws\\junc-clean", "C:\\ws\\safe"],
        ["C:\\ws\\junc-rel-clean", "safe"],
      ]),
    });

    const winOpts = { platform: "win32" as const, fsOps: winFs.fsOps };
    const blocklist = new PathSourceBlocklist({
      workspaceRoot: "C:\\ws",
      platform: "win32",
      fsOps: winFs.fsOps,
    });

    const ambiguousReparsePaths = [
      "C:\\ws\\junc-abs-dot\\app.ts",
      "C:\\ws\\junc-abs-space\\app.ts",
      "C:\\ws\\junc-abs-dots\\app.ts",
      "C:\\ws\\junc-rel-dot\\app.ts",
      "C:\\ws\\junc-rel-space\\app.ts",
      "C:\\ws\\sub\\junc-rel-up-dot\\app.ts",
    ];
    for (const badPath of ambiguousReparsePaths) {
      expect(() => canonicalizePath(badPath, winOpts), `canonicalizePath: ${badPath}`).toThrow();
      expect(isPathWithin(badPath, "C:\\ws", undefined, "C:\\ws", winOpts), `isPathWithin: ${badPath}`).toBe(false);
      expect(
        verifyEventWorkspaceContainment(
          {
            id: "fc-ambig-reparse",
            ts: 1_700_000_000_010,
            kind: "file_change",
            filePath: badPath,
            changeType: "modify",
            context: { repoPath: "C:\\ws" },
          },
          "C:\\ws",
          winOpts,
        ).allowed,
        `drift-guard: ${badPath}`,
      ).toBe(false);
      expect(blocklist.isBlockedPath(badPath), `blocklist: ${badPath}`).toBe(true);
    }

    // Clean absolute and relative reparse targets pointing to `C:\ws\safe` remain allowed.
    for (const okPath of ["C:\\ws\\junc-clean\\app.ts", "C:\\ws\\junc-rel-clean\\app.ts"]) {
      expect(canonicalizePath(okPath, winOpts)).toBe("C:\\ws\\safe\\app.ts");
      expect(isPathWithin(okPath, "C:\\ws", undefined, "C:\\ws", winOpts)).toBe(true);
      expect(
        verifyEventWorkspaceContainment(
          {
            id: "fc-clean-reparse",
            ts: 1_700_000_000_011,
            kind: "file_change",
            filePath: okPath,
            changeType: "modify",
            context: { repoPath: "C:\\ws" },
          },
          "C:\\ws",
          winOpts,
        ),
      ).toEqual({ allowed: true });
      expect(blocklist.isBlockedPath(okPath)).toBe(false);
    }

    expect(winFs.pathnameCalls).toEqual([]);
    expect(winFs.openHandles.size).toBe(0);
  });

  test("65. Win32 backends omit FILE_SHARE_DELETE and reject concurrent directory renames invalidating ancestry in both native FFI and PowerShell worker bridges", async () => {
    // Part A: Native FFI backend opens without FILE_SHARE_DELETE and fails closed with ANCESTRY_CHANGED
    // when a directory moves between opening parent and stepping into child (dir, file, reparse, or subst).
    const observedShareFlags: number[] = [];
    const openHandles = new Map<bigint, { key: string; attrs: number; finalPath: string; reparseBuf?: Uint8Array }>();
    let nextHandle = 0x400n;
    const addrMap = new WeakMap<Uint8Array, bigint>();
    let nextAddr = 0x50000n;
    let movedSubToOutside = false;
    let movedSubstDirToOutside = false;

    const buildRelReparse = (target: string): Uint8Array => {
      const subBytes = new Uint8Array(target.length * 2);
      const sv = new DataView(subBytes.buffer);
      for (let i = 0; i < target.length; i += 1) sv.setUint16(i * 2, target.charCodeAt(i), true);
      const buf = new Uint8Array(20 + subBytes.byteLength);
      const v = new DataView(buf.buffer);
      v.setUint32(0, WIN32_CONSTANTS.IO_REPARSE_TAG_SYMLINK, true);
      v.setUint16(4, 12 + subBytes.byteLength, true);
      v.setUint16(8, 0, true);
      v.setUint16(10, subBytes.byteLength, true);
      v.setUint16(12, 0, true);
      v.setUint16(14, 0, true);
      v.setUint32(16, WIN32_CONSTANTS.SYMLINK_FLAG_RELATIVE, true);
      buf.set(subBytes, 20);
      return buf;
    };
    const relLinkBuf = buildRelReparse("secret.txt");

    const readNullTermUtf16 = (buf: Uint8Array): string => {
      const view = new DataView(buf.buffer, buf.byteOffset, buf.byteLength);
      let chars = 0;
      while (chars * 2 + 1 < buf.byteLength && view.getUint16(chars * 2, true) !== 0) chars += 1;
      return decodeUtf16Le(buf, 0, chars * 2);
    };

    const nativeBackend: Win32NativeBackend = {
      pointerSize: 8,
      addressOf(buf) {
        let addr = addrMap.get(buf);
        if (addr === undefined) {
          addr = nextAddr;
          nextAddr += 0x1000n;
          addrMap.set(buf, addr);
        }
        return addr;
      },
      queryDosDeviceW(deviceNameBuf, targetPathBuf, ucchMax) {
        const dev = readNullTermUtf16(deviceNameBuf).toUpperCase();
        const target =
          dev === "C:"
            ? "\\Device\\HarddiskVolume3"
            : dev === "S:"
              ? "\\??\\C:\\ws\\sub"
              : undefined;
        if (!target) return 0;
        if (target.length + 2 > ucchMax) return 0;
        const encoded = encodeUtf16LeWithNull(target);
        targetPathBuf.set(encoded, 0);
        new DataView(targetPathBuf.buffer, targetPathBuf.byteOffset, targetPathBuf.byteLength).setUint16(
          encoded.byteLength,
          0,
          true,
        );
        return target.length + 2;
      },
      getDriveTypeW() {
        return WIN32_CONSTANTS.DRIVE_FIXED;
      },
      getLastError() {
        return 0;
      },
      ntOpenFile(outHandleBuf, desiredAccess, oaBuf, _iosb, shareAccess, _openOptions, refs) {
        observedShareFlags.push(shareAccess);
        expect(desiredAccess).toBe(
          WIN32_CONSTANTS.FILE_LIST_DIRECTORY |
            WIN32_CONSTANTS.FILE_READ_ATTRIBUTES |
            WIN32_CONSTANTS.SYNCHRONIZE,
        );
        expect(desiredAccess).toBe(0x00100081);
        expect(shareAccess & WIN32_CONSTANTS.FILE_SHARE_DELETE).toBe(0);
        expect(shareAccess).toBe(WIN32_CONSTANTS.FILE_SHARE_NO_DELETE);

        const oaView = new DataView(oaBuf.buffer, oaBuf.byteOffset, oaBuf.byteLength);
        const rootHandle = oaView.getBigUint64(8, true);
        const name = readNullTermUtf16(refs.nameUtf16Buf);

        let key: string;
        if (rootHandle === 0n) {
          key = name.toLowerCase();
        } else {
          const parent = openHandles.get(rootHandle);
          if (!parent) return WIN32_CONSTANTS.STATUS_OBJECT_PATH_INVALID;
          const base = parent.key === "\\device\\harddiskvolume3\\" ? "c:" : parent.key;
          key = `${base}\\${name.toLowerCase()}`;
        }

        const dirAttr = WIN32_CONSTANTS.FILE_ATTRIBUTE_DIRECTORY;
        const fileAttr = 0x20;
        const reparseAttr = WIN32_CONSTANTS.FILE_ATTRIBUTE_REPARSE_POINT;

        let attrs: number;
        let finalPath: string;
        let reparseBuf: Uint8Array | undefined;

        if (key === "\\device\\harddiskvolume3\\") {
          attrs = dirAttr;
          finalPath = "\\\\?\\C:\\";
        } else if (key === "c:\\ws") {
          attrs = dirAttr;
          finalPath = "\\\\?\\C:\\ws";
        } else if (key === "c:\\ws\\sub") {
          attrs = dirAttr;
          finalPath = movedSubstDirToOutside ? "\\\\?\\C:\\outside\\sub" : "\\\\?\\C:\\ws\\sub";
        } else if (key === "c:\\ws\\sub\\nested") {
          attrs = dirAttr;
          finalPath = movedSubToOutside ? "\\\\?\\C:\\outside\\sub\\nested" : "\\\\?\\C:\\ws\\sub\\nested";
        } else if (key === "c:\\ws\\sub\\secret.txt") {
          attrs = fileAttr;
          finalPath = movedSubToOutside ? "\\\\?\\C:\\outside\\sub\\secret.txt" : "\\\\?\\C:\\ws\\sub\\secret.txt";
        } else if (key === "c:\\ws\\sub\\denied-dir") {
          return WIN32_CONSTANTS.STATUS_ACCESS_DENIED;
        } else if (key === "c:\\ws\\sub\\link") {
          attrs = reparseAttr;
          finalPath = movedSubToOutside ? "\\\\?\\C:\\outside\\sub\\link" : "\\\\?\\C:\\ws\\sub\\link";
          reparseBuf = relLinkBuf;
        } else {
          return WIN32_CONSTANTS.STATUS_OBJECT_NAME_NOT_FOUND;
        }

        const h = nextHandle;
        nextHandle += 4n;
        openHandles.set(h, { key, attrs, finalPath, reparseBuf });
        new DataView(outHandleBuf.buffer, outHandleBuf.byteOffset, outHandleBuf.byteLength).setBigUint64(0, h, true);
        return WIN32_CONSTANTS.STATUS_SUCCESS;
      },
      getFileInformationByHandle(handle, fileInfoBuf) {
        const entry = openHandles.get(handle);
        if (!entry) return 0;
        new DataView(fileInfoBuf.buffer, fileInfoBuf.byteOffset, fileInfoBuf.byteLength).setUint32(0, entry.attrs, true);
        return 1;
      },
      deviceIoControlGetReparsePoint(handle, _code, outBuf, bytesReturnedBuf) {
        const entry = openHandles.get(handle);
        if (!entry?.reparseBuf) return 0;
        outBuf.set(entry.reparseBuf, 0);
        new DataView(bytesReturnedBuf.buffer, bytesReturnedBuf.byteOffset, 4).setUint32(0, entry.reparseBuf.byteLength, true);
        return 1;
      },
      getFinalPathNameByHandleW(handle, outBuf, cch) {
        const entry = openHandles.get(handle);
        if (!entry) return 0;
        const fp =
          entry.key === "c:\\ws\\sub" && movedSubToOutside
            ? "\\\\?\\C:\\outside\\sub"
            : entry.finalPath;
        if (fp.length >= cch) return fp.length + 1;
        outBuf.set(encodeUtf16LeWithNull(fp), 0);
        return fp.length;
      },
      closeHandle(handle) {
        expect(openHandles.has(handle)).toBe(true);
        openHandles.delete(handle);
      },
    };

    const nativeOps = createWin32HandleOpsFromNativeBackend(nativeBackend);
    const rootRes = nativeOps.openRootDir("C:\\");
    expect(rootRes.kind).toBe("dir");
    if (rootRes.kind !== "dir") throw new Error("expected root dir");
    const wsRes = nativeOps.stepComponent(rootRes.handle, "ws");
    expect(wsRes.kind).toBe("dir");
    if (wsRes.kind !== "dir") throw new Error("expected ws dir");
    const subRes = nativeOps.stepComponent(wsRes.handle, "sub");
    expect(subRes.kind).toBe("dir");
    if (subRes.kind !== "dir") throw new Error("expected sub dir");

    // Simulate `C:\ws\sub` moving to `C:\outside\sub` while `subRes.handle` is held open.
    movedSubToOutside = true;
    expect(nativeOps.stepComponent(subRes.handle, "secret.txt")).toEqual({
      kind: "error",
      code: "ANCESTRY_CHANGED",
    });
    expect(nativeOps.stepComponent(subRes.handle, "nested")).toEqual({
      kind: "error",
      code: "ANCESTRY_CHANGED",
    });
    expect(nativeOps.stepComponent(subRes.handle, "link")).toEqual({
      kind: "error",
      code: "ANCESTRY_CHANGED",
    });
    // Missing child on a moved parent MUST ALSO fail closed with ANCESTRY_CHANGED (never `missing`).
    expect(nativeOps.stepComponent(subRes.handle, "nonexistent-future.txt")).toEqual({
      kind: "error",
      code: "ANCESTRY_CHANGED",
    });
    // Access denial on share-accounted directory open fails closed with EACCES (no attribute-only fallback).
    movedSubToOutside = false;
    expect(nativeOps.stepComponent(subRes.handle, "denied-dir")).toEqual({
      kind: "error",
      code: "EACCES",
    });
    expect(nativeOps.stepComponent(subRes.handle, "nonexistent-future.txt")).toEqual({
      kind: "missing",
    });
    nativeOps.closeHandle(subRes.handle);
    nativeOps.closeHandle(wsRes.handle);
    nativeOps.closeHandle(rootRes.handle);
    expect(openHandles.size).toBe(0);

    // Subst root open also detects ancestry move during subst suffix traversal and closes all handles.
    movedSubstDirToOutside = true;
    expect(nativeOps.openRootDir("S:\\")).toEqual({
      kind: "error",
      code: "ANCESTRY_CHANGED",
    });
    expect(openHandles.size).toBe(0);
    movedSubstDirToOutside = false;

    // Walkers (scope, drift-guard, blocklist) all fail closed when ancestry changes mid-walk.
    let stepCalls = 0;
    const racingNativeOps: Win32HandleTraversalOps = {
      openRootDir: (r) => nativeOps.openRootDir(r),
      stepComponent: (h, seg) => {
        stepCalls += 1;
        if (seg === "sub") {
          movedSubToOutside = false;
          const res = nativeOps.stepComponent(h, seg);
          movedSubToOutside = true; // Move `sub` right after opening `sub`!
          return res;
        }
        return nativeOps.stepComponent(h, seg);
      },
      closeHandle: (h) => nativeOps.closeHandle(h),
    };
    const racingFsOps: Partial<ScopeFsOps> = { win32HandleOps: racingNativeOps };
    const winOpts = { platform: "win32" as const, fsOps: racingFsOps };
    expect(isPathWithin("C:\\ws\\sub\\secret.txt", "C:\\ws", undefined, "C:\\ws", winOpts)).toBe(false);
    // Missing leaf under a directory that moved after open MUST ALSO fail closed!
    expect(isPathWithin("C:\\ws\\sub\\future-missing.txt", "C:\\ws", undefined, "C:\\ws", winOpts)).toBe(false);
    expect(
      verifyEventWorkspaceContainment(
        {
          id: "fc-moved-dir",
          ts: 1_700_000_000_020,
          kind: "file_change",
          filePath: "C:\\ws\\sub\\secret.txt",
          changeType: "modify",
          context: { repoPath: "C:\\ws" },
        },
        "C:\\ws",
        winOpts,
      ).allowed,
    ).toBe(false);
    const racingBlocklist = new PathSourceBlocklist({
      workspaceRoot: "C:\\ws",
      platform: "win32",
      fsOps: racingFsOps,
    });
    expect(racingBlocklist.isBlockedPath("C:\\ws\\sub\\secret.txt")).toBe(true);
    expect(stepCalls).toBeGreaterThan(0);
    expect(openHandles.size).toBe(0);
    expect(observedShareFlags.length).toBeGreaterThan(0);

    // Part B: PowerShell bridge script requests share-accounted `0x00100081u` (`FILE_LIST_DIRECTORY |
    // FILE_READ_ATTRIBUTES | SYNCHRONIZE`) without FILE_SHARE_DELETE (`0x3u`, never `0x7u` or
    // attribute-only `0x00100080u`), verifies subst parent ancestry, returns `parentFinalPath` on
    // reparse points and missing children, and the sync worker bridge rejects moved-directory ancestry
    // AND omitted/malformed `parentFinalPath` while closing any leaked child directory handle.
    expect(WIN32_POWERSHELL_BRIDGE_SCRIPT).toContain("NtOpenFile(out h, 0x00100081u, ref oa, out iosb, 0x3u, options)");
    expect(WIN32_POWERSHELL_BRIDGE_SCRIPT).not.toContain("0x00100080u");
    expect(WIN32_POWERSHELL_BRIDGE_SCRIPT).not.toContain("NtOpenFile(out h, 0x00100081u, ref oa, out iosb, 0x7u, options)");
    expect(WIN32_POWERSHELL_BRIDGE_SCRIPT).toContain("HasExactParentPath(");
    expect(WIN32_POWERSHELL_BRIDGE_SCRIPT).toContain('{"parentFinalPath", parentFp}');

    const dir = createFixtureDir();
    const tracePath = join(dir, "ancestry-bridge-trace.jsonl");
    const childPath = join(dir, "ancestry-bridge-child.cjs");
    const relReparseB64 = Buffer.from(relLinkBuf).toString("base64");
    writeFileSync(
      childPath,
      [
        'const fs = require("node:fs");',
        'const readline = require("node:readline");',
        `const tracePath = ${JSON.stringify(tracePath)};`,
        `const relReparseB64 = ${JSON.stringify(relReparseB64)};`,
        'const log = (entry) => fs.appendFileSync(tracePath, JSON.stringify(entry) + "\\n");',
        'process.stdout.write(JSON.stringify({ ready: true }) + "\\n");',
        'const rl = readline.createInterface({ input: process.stdin });',
        'rl.on("line", (line) => {',
        '  if (!line.trim()) return;',
        '  const req = JSON.parse(line);',
        '  if (req.op === "openRoot") {',
        '    process.stdout.write(JSON.stringify({ id: req.id, ok: true, kind: "dir", handle: 1, finalPath: "\\\\\\\\?\\\\C:\\\\" }) + "\\n");',
        '    return;',
        '  }',
        '  if (req.op === "step" && req.handle === 1 && req.segment === "ws") {',
        '    process.stdout.write(JSON.stringify({ id: req.id, ok: true, kind: "dir", handle: 2, finalPath: "\\\\\\\\?\\\\C:\\\\ws" }) + "\\n");',
        '    return;',
        '  }',
        '  if (req.op === "step" && req.handle === 2 && req.segment === "moved-file.txt") {',
        '    process.stdout.write(JSON.stringify({ id: req.id, ok: true, kind: "file", finalPath: "\\\\\\\\?\\\\C:\\\\outside\\\\ws\\\\moved-file.txt" }) + "\\n");',
        '    return;',
        '  }',
        '  if (req.op === "step" && req.handle === 2 && req.segment === "moved-dir") {',
        '    process.stdout.write(JSON.stringify({ id: req.id, ok: true, kind: "dir", handle: 99, finalPath: "\\\\\\\\?\\\\C:\\\\outside\\\\ws\\\\moved-dir" }) + "\\n");',
        '    return;',
        '  }',
        '  if (req.op === "step" && req.handle === 2 && req.segment === "moved-reparse") {',
        '    process.stdout.write(JSON.stringify({ id: req.id, ok: true, kind: "reparse", reparseBase64: relReparseB64, parentFinalPath: "\\\\\\\\?\\\\C:\\\\outside\\\\ws" }) + "\\n");',
        '    return;',
        '  }',
        '  if (req.op === "step" && req.handle === 2 && req.segment === "omitted-parent-reparse") {',
        '    process.stdout.write(JSON.stringify({ id: req.id, ok: true, kind: "reparse", reparseBase64: relReparseB64 }) + "\\n");',
        '    return;',
        '  }',
        '  if (req.op === "step" && req.handle === 2 && req.segment === "empty-parent-reparse") {',
        '    process.stdout.write(JSON.stringify({ id: req.id, ok: true, kind: "reparse", reparseBase64: relReparseB64, parentFinalPath: "" }) + "\\n");',
        '    return;',
        '  }',
        '  if (req.op === "step" && req.handle === 2 && req.segment === "nonstring-parent-reparse") {',
        '    process.stdout.write(JSON.stringify({ id: req.id, ok: true, kind: "reparse", reparseBase64: relReparseB64, parentFinalPath: 12345 }) + "\\n");',
        '    return;',
        '  }',
        '  if (req.op === "step" && req.handle === 2 && req.segment === "valid-reparse") {',
        '    process.stdout.write(JSON.stringify({ id: req.id, ok: true, kind: "reparse", reparseBase64: relReparseB64, parentFinalPath: "\\\\\\\\?\\\\C:\\\\ws" }) + "\\n");',
        '    return;',
        '  }',
        '  if (req.op === "step" && req.handle === 2 && req.segment === "moved-missing") {',
        '    process.stdout.write(JSON.stringify({ id: req.id, ok: false, status: 0xC0000034, parentFinalPath: "\\\\\\\\?\\\\C:\\\\outside\\\\ws" }) + "\\n");',
        '    return;',
        '  }',
        '  if (req.op === "step" && req.handle === 2 && req.segment === "omitted-parent-missing") {',
        '    process.stdout.write(JSON.stringify({ id: req.id, ok: false, status: 0xC0000034 }) + "\\n");',
        '    return;',
        '  }',
        '  if (req.op === "step" && req.handle === 2 && req.segment === "valid-missing") {',
        '    process.stdout.write(JSON.stringify({ id: req.id, ok: false, status: 0xC0000034, parentFinalPath: "\\\\\\\\?\\\\C:\\\\ws" }) + "\\n");',
        '    return;',
        '  }',
        '  if (req.op === "close") {',
        '    log({ closed: req.handle });',
        '    process.stdout.write(JSON.stringify({ id: req.id, ok: true }) + "\\n");',
        '  }',
        '});',
      ].join("\n"),
      "utf8",
    );

    const bridgeOps = createSyncWorkerWin32HandleOps({
      executablePath: process.execPath,
      args: [childPath],
      cwd: dir,
      initTimeoutMs: 5_000,
      callTimeoutMs: 2_000,
    });
    expect(bridgeOps).toBeDefined();
    try {
      const bRoot = bridgeOps!.openRootDir("C:\\");
      expect(bRoot.kind).toBe("dir");
      if (bRoot.kind !== "dir") throw new Error("expected bridge root");
      const bWs = bridgeOps!.stepComponent(bRoot.handle, "ws");
      expect(bWs.kind).toBe("dir");
      if (bWs.kind !== "dir") throw new Error("expected bridge ws");

      expect(bridgeOps!.stepComponent(bWs.handle, "moved-file.txt")).toEqual({
        kind: "error",
        code: "ANCESTRY_CHANGED",
      });
      expect(bridgeOps!.stepComponent(bWs.handle, "moved-dir")).toEqual({
        kind: "error",
        code: "ANCESTRY_CHANGED",
      });
      expect(bridgeOps!.stepComponent(bWs.handle, "moved-reparse")).toEqual({
        kind: "error",
        code: "ANCESTRY_CHANGED",
      });
      // Omitted, empty, or non-string `parentFinalPath` on reparse responses MUST fail closed!
      expect(bridgeOps!.stepComponent(bWs.handle, "omitted-parent-reparse")).toEqual({
        kind: "error",
        code: "BRIDGE_PROTOCOL_ERROR",
      });
      expect(bridgeOps!.stepComponent(bWs.handle, "empty-parent-reparse")).toEqual({
        kind: "error",
        code: "BRIDGE_PROTOCOL_ERROR",
      });
      expect(bridgeOps!.stepComponent(bWs.handle, "nonstring-parent-reparse")).toEqual({
        kind: "error",
        code: "BRIDGE_PROTOCOL_ERROR",
      });
      expect(bridgeOps!.stepComponent(bWs.handle, "valid-reparse")).toEqual({
        kind: "reparse",
        target: "secret.txt",
      });
      // Missing-child responses also require matching `parentFinalPath` evidence.
      expect(bridgeOps!.stepComponent(bWs.handle, "moved-missing")).toEqual({
        kind: "error",
        code: "ANCESTRY_CHANGED",
      });
      expect(bridgeOps!.stepComponent(bWs.handle, "omitted-parent-missing")).toEqual({
        kind: "error",
        code: "BRIDGE_PROTOCOL_ERROR",
      });
      expect(bridgeOps!.stepComponent(bWs.handle, "valid-missing")).toEqual({
        kind: "missing",
      });
      bridgeOps!.closeHandle(bWs.handle);
      bridgeOps!.closeHandle(bRoot.handle);
    } finally {
      bridgeOps!.shutdown();
    }

    const closedIds = readFileSync(tracePath, "utf8")
      .trim()
      .split("\n")
      .filter(Boolean)
      .map((l) => (JSON.parse(l) as { closed?: number }).closed)
      .filter((h): h is number => typeof h === "number");
    // Handle 99 from the rejected moved-dir step MUST have been closed automatically!
    expect(closedIds).toContain(99);
    expect(closedIds).toContain(2);
    expect(closedIds).toContain(1);

    // Part C: On real Windows hosts, verify that an open directory handle with share-accounted
    // `FILE_LIST_DIRECTORY | FILE_READ_ATTRIBUTES | SYNCHRONIZE` (`0x00100081`) and no
    // `FILE_SHARE_DELETE` (`0x3`) actually blocks concurrent directory rename in the kernel.
    if (process.platform === "win32") {
      const liveOps = getDefaultWin32HandleOps();
      expect(liveOps).toBeDefined();
      if (liveOps) {
        const lockRoot = mkdtempSync(join(realpathSync(tmpdir()), "pf-win32-renamelock-"));
        tempDirs.push(lockRoot);
        const targetSub = join(lockRoot, "pinned-sub");
        const renamedSub = join(lockRoot, "renamed-sub");
        mkdirSync(targetSub, { recursive: true });

        const openedHandles: unknown[] = [];
        try {
          const driveMatch = /^([A-Za-z]:\\)(.*)$/.exec(targetSub);
          expect(driveMatch).not.toBeNull();
          const rootStep = liveOps.openRootDir(driveMatch![1]!);
          expect(rootStep.kind).toBe("dir");
          if (rootStep.kind !== "dir") throw new Error("expected Windows root handle");
          openedHandles.push(rootStep.handle);

          let cur = rootStep.handle;
          for (const seg of driveMatch![2]!.split(/[\\/]+/).filter(Boolean)) {
            const nextStep = liveOps.stepComponent(cur, seg);
            expect(nextStep.kind).toBe("dir");
            if (nextStep.kind !== "dir") throw new Error(`expected dir handle for ${seg}`);
            openedHandles.push(nextStep.handle);
            cur = nextStep.handle;
          }

          // While the pinned directory handle is open, renaming the directory MUST fail.
          expect(() => renameSync(targetSub, renamedSub)).toThrow();
        } finally {
          for (let i = openedHandles.length - 1; i >= 0; i -= 1) {
            liveOps.closeHandle(openedHandles[i]);
          }
        }
        // Once all handles are closed, renaming succeeds cleanly.
        renameSync(targetSub, renamedSub);
      }
    }
  });

  test("66. broken child stdin pipe (EPIPE), immediate child exit, and Worker error events retire the bridge generation cleanly without terminating the host", async () => {
    const dir = createFixtureDir();
    const { Worker } = await import("node:worker_threads");

    // Part A1 (immediate child exit — cross-platform coverage): Child records its PID trace and
    // exits immediately while a large initial script write is in flight on `proc.stdin`.
    const exitTracePath = join(dir, "immediate-exit-trace.jsonl");
    const exitChildPath = join(dir, "immediate-exit-child.cjs");
    writeFileSync(
      exitChildPath,
      [
        'const fs = require("node:fs");',
        `const tracePath = ${JSON.stringify(exitTracePath)};`,
        'const pid = process.pid;',
        'fs.appendFileSync(tracePath, JSON.stringify({ started: true, pid }) + "\\n");',
        'process.exit(0);',
      ].join("\n"),
      "utf8",
    );
    const exitOps = createSyncWorkerWin32HandleOps({
      executablePath: process.execPath,
      args: [exitChildPath],
      cwd: dir,
      script: "x".repeat(200_000),
      initTimeoutMs: 5_000,
      callTimeoutMs: 500,
    });
    expect(exitOps).toBeDefined();
    try {
      const startedAt = Date.now();
      const res = exitOps!.openRootDir("C:\\");
      const elapsedMs = Date.now() - startedAt;
      expect(res.kind).toBe("error");
      if (res.kind === "error") {
        expect(["POWERSHELL_UNAVAILABLE", "BRIDGE_EXITED", "BRIDGE_DEAD"]).toContain(res.code);
        expect(res.code).not.toBe("BRIDGE_TIMEOUT");
        expect(elapsedMs).toBeLessThan(4_000);
      }
      expect(existsSyncSafe(exitTracePath)).toBe(true);
      const rows = readFileSync(exitTracePath, "utf8")
        .trim()
        .split("\n")
        .filter(Boolean)
        .map((l) => JSON.parse(l) as { pid?: number });
      expect(rows.length).toBeGreaterThan(0);
      expect(typeof rows[0]?.pid).toBe("number");
      expect(await waitForPidExit(rows[0]!.pid!, 2_000)).toBe(true);
    } finally {
      exitOps!.shutdown();
    }

    // Part A2 (POSIX real OS EPIPE on a live sleeping child): Child closes fd 0 and stays alive
    // via `sleep 10` so the large stdin write hits a real OS EPIPE while the child is alive.
    if (process.platform !== "win32") {
      const posixEpipeTracePath = join(dir, "posix-epipe-trace.jsonl");
      const posixEpipeOps = createSyncWorkerWin32HandleOps({
        executablePath: "/bin/sh",
        args: [
          "-c",
          `echo '{"started":true,"pid":'$$'}' >> ${JSON.stringify(posixEpipeTracePath)}; exec 0<&-; exec sleep 10`,
        ],
        cwd: dir,
        script: "x".repeat(200_000),
        initTimeoutMs: 5_000,
        callTimeoutMs: 500,
      });
      expect(posixEpipeOps).toBeDefined();
      try {
        const startedAt = Date.now();
        const res = posixEpipeOps!.openRootDir("C:\\");
        const elapsedMs = Date.now() - startedAt;
        expect(res.kind).toBe("error");
        if (res.kind === "error") {
          expect(["POWERSHELL_UNAVAILABLE", "BRIDGE_EXITED", "BRIDGE_DEAD"]).toContain(res.code);
          expect(res.code).not.toBe("BRIDGE_TIMEOUT");
          expect(elapsedMs).toBeLessThan(4_000);
        }
        expect(existsSyncSafe(posixEpipeTracePath)).toBe(true);
        const rows = readFileSync(posixEpipeTracePath, "utf8")
          .trim()
          .split("\n")
          .filter(Boolean)
          .map((l) => JSON.parse(l) as { pid?: number });
        expect(rows.length).toBeGreaterThan(0);
        expect(typeof rows[0]?.pid).toBe("number");
        expect(await waitForPidExit(rows[0]!.pid!, 2_000)).toBe(true);
      } finally {
        posixEpipeOps!.shutdown();
      }
    }

    // Part A3 (deterministic cross-platform stdin write EPIPE on a LIVE child — runs on BOTH
    // Windows and POSIX): Real stay-alive child never exits on its own; `child.stdin.write` fails
    // with an explicit `EPIPE` error while `child.exitCode === null && child.signalCode === null`.
    // Asserts the write failure wakes the caller immediately (never `BRIDGE_TIMEOUT`) and tears
    // down the still-running child process.
    const livePostReadyTracePath = join(dir, "live-post-ready-epipe-trace.jsonl");
    const livePostReadyChildPath = join(dir, "live-post-ready-child.cjs");
    writeFileSync(
      livePostReadyChildPath,
      [
        'const fs = require("node:fs");',
        `const tracePath = ${JSON.stringify(livePostReadyTracePath)};`,
        'fs.appendFileSync(tracePath, JSON.stringify({ started: true, pid: process.pid }) + "\\n");',
        'process.stdout.write(JSON.stringify({ ready: true }) + "\\n");',
        'setInterval(() => {}, 30_000);',
      ].join("\n"),
      "utf8",
    );
    const livePostReadyWorkerLogPath = join(dir, "live-post-ready-worker-log.jsonl");
    const livePostReadyOps = createSyncWorkerWin32HandleOps({
      executablePath: process.execPath,
      args: [livePostReadyChildPath],
      cwd: dir,
      initTimeoutMs: 5_000,
      callTimeoutMs: 5_000,
      workerFactoryForTesting: (code, opts) => {
        const instrumentedCode = `${code}
(() => {
  const fsMod = require("node:fs");
  const logPath = ${JSON.stringify(livePostReadyWorkerLogPath)};
  if (child && child.stdin) {
    const origWrite = child.stdin.write.bind(child.stdin);
    child.stdin.write = function (chunk, encoding, cb) {
      const callback = typeof encoding === "function" ? encoding : cb;
      const alive = child !== null && child.exitCode === null && child.signalCode === null;
      fsMod.appendFileSync(logPath, JSON.stringify({ phase: "post-ready-write", alive, pid: child ? child.pid : null }) + "\\n");
      const err = Object.assign(new Error("write EPIPE"), { code: "EPIPE" });
      queueMicrotask(() => {
        if (typeof callback === "function") {
          callback(err);
        }
        if (child && child.stdin) {
          child.stdin.emit("error", err);
        }
      });
      return false;
    };
  }
})();
`;
        return new Worker(instrumentedCode, opts);
      },
    });
    expect(livePostReadyOps).toBeDefined();
    try {
      const startedAt = Date.now();
      const res = livePostReadyOps!.openRootDir("C:\\");
      const elapsedMs = Date.now() - startedAt;
      expect(res).toEqual({ kind: "error", code: "BRIDGE_EXITED" });
      expect(elapsedMs).toBeLessThan(3_000);

      expect(existsSyncSafe(livePostReadyWorkerLogPath)).toBe(true);
      const workerRows = readFileSync(livePostReadyWorkerLogPath, "utf8")
        .trim()
        .split("\n")
        .filter(Boolean)
        .map((l) => JSON.parse(l) as { phase: string; alive: boolean; pid: number | null });
      expect(workerRows.length).toBeGreaterThan(0);
      // Confirm the child process was genuinely still alive when stdin write failed.
      expect(workerRows[0]!.alive).toBe(true);
      expect(typeof workerRows[0]!.pid).toBe("number");
      // Confirm `handlePipeFailure` -> `terminateChild()` actually tore down the live child.
      expect(await waitForPidExit(workerRows[0]!.pid!, 2_000)).toBe(true);
    } finally {
      livePostReadyOps!.shutdown();
    }

    // Part A4 (deterministic cross-platform pre-ready stdin `"error"` event on a LIVE unready child):
    // Real stay-alive child never emits `ready` and never exits on its own; `child.stdin` emits
    // `EPIPE` while the child is still alive and a request is pending. Asserts immediate
    // `POWERSHELL_UNAVAILABLE` wakeup (never `BRIDGE_TIMEOUT`) and live child teardown.
    const livePreReadyChildPath = join(dir, "live-pre-ready-child.cjs");
    writeFileSync(
      livePreReadyChildPath,
      'setInterval(() => {}, 30_000);\n',
      "utf8",
    );
    const livePreReadyWorkerLogPath = join(dir, "live-pre-ready-worker-log.jsonl");
    const livePreReadyOps = createSyncWorkerWin32HandleOps({
      executablePath: process.execPath,
      args: [livePreReadyChildPath],
      cwd: dir,
      initTimeoutMs: 5_000,
      callTimeoutMs: 5_000,
      workerFactoryForTesting: (code, opts) => {
        const instrumentedCode = `${code}
parentPort.on("message", (m) => {
  if (m && m.type === "request" && child && child.stdin) {
    const fsMod = require("node:fs");
    const alive = child.exitCode === null && child.signalCode === null;
    fsMod.appendFileSync(${JSON.stringify(livePreReadyWorkerLogPath)}, JSON.stringify({ phase: "pre-ready-stdin-error", alive, pid: child.pid }) + "\\n");
    const err = Object.assign(new Error("write EPIPE"), { code: "EPIPE" });
    queueMicrotask(() => {
      if (child && child.stdin) {
        child.stdin.emit("error", err);
      }
    });
  }
});
`;
        return new Worker(instrumentedCode, opts);
      },
    });
    expect(livePreReadyOps).toBeDefined();
    try {
      const startedAt = Date.now();
      const res = livePreReadyOps!.openRootDir("C:\\");
      const elapsedMs = Date.now() - startedAt;
      expect(res).toEqual({ kind: "error", code: "POWERSHELL_UNAVAILABLE" });
      expect(elapsedMs).toBeLessThan(3_000);

      expect(existsSyncSafe(livePreReadyWorkerLogPath)).toBe(true);
      const workerRows = readFileSync(livePreReadyWorkerLogPath, "utf8")
        .trim()
        .split("\n")
        .filter(Boolean)
        .map((l) => JSON.parse(l) as { phase: string; alive: boolean; pid: number | null });
      expect(workerRows.length).toBeGreaterThan(0);
      expect(workerRows[0]!.alive).toBe(true);
      expect(typeof workerRows[0]!.pid).toBe("number");
      expect(await waitForPidExit(workerRows[0]!.pid!, 2_000)).toBe(true);
    } finally {
      livePreReadyOps!.shutdown();
    }

    // Part B: Direct `Worker` `"error"` event in parent (`startBridge`) MUST be handled without
    // crashing the host, retire the affected generation (invalidating its handles), and allow
    // a new generation to start cleanly.
    const { EventEmitter } = await import("node:events");
    const createdWorkers: Array<InstanceType<typeof EventEmitter> & { shutdownCount: number; terminated: boolean }> = [];
    const errOps = createSyncWorkerWin32HandleOps({
      executablePath: process.execPath,
      args: [],
      cwd: dir,
      initTimeoutMs: 2_000,
      callTimeoutMs: 500,
      workerFactoryForTesting: () => {
        const ee = new EventEmitter() as InstanceType<typeof EventEmitter> & {
          shutdownCount: number;
          terminated: boolean;
          postMessage: (msg: unknown) => void;
          unref: () => void;
          terminate: () => Promise<number>;
        };
        ee.shutdownCount = 0;
        ee.terminated = false;
        ee.unref = () => {};
        ee.terminate = async () => {
          ee.terminated = true;
          return 0;
        };
        ee.postMessage = (rawMsg: unknown) => {
          const msg = rawMsg as {
            type?: string;
            reqId?: number;
            payload?: { op?: string; segment?: string };
            ctrlBuf?: SharedArrayBuffer;
            dataBuf?: SharedArrayBuffer;
          };
          if (msg.type === "shutdown") {
            ee.shutdownCount += 1;
            return;
          }
          if (msg.type === "request" && msg.ctrlBuf && msg.dataBuf && typeof msg.reqId === "number") {
            const ctrl = new Int32Array(msg.ctrlBuf);
            const data = new Uint8Array(msg.dataBuf);
            const reply =
              msg.payload?.op === "openRoot"
                ? { id: msg.reqId, ok: true, kind: "dir", handle: 1, finalPath: "\\\\?\\C:\\" }
                : msg.payload?.op === "step"
                  ? { id: msg.reqId, ok: true, kind: "file", finalPath: `\\\\?\\C:\\${msg.payload.segment}` }
                  : { id: msg.reqId, ok: true };
            const encoded = Buffer.from(JSON.stringify(reply), "utf8");
            data.set(encoded, 0);
            Atomics.store(ctrl, 1, encoded.byteLength);
            Atomics.store(ctrl, 0, 1);
            Atomics.notify(ctrl, 0, 1);
          }
        };
        createdWorkers.push(ee);
        return ee;
      },
    });
    expect(errOps).toBeDefined();
    try {
      const gen1Root = errOps!.openRootDir("C:\\");
      expect(gen1Root.kind).toBe("dir");
      if (gen1Root.kind !== "dir") throw new Error("expected gen1 dir");
      expect(createdWorkers.length).toBe(1);

      // Emitting an "error" event on the Worker MUST NOT throw uncaught error; it retires gen 1.
      expect(() => {
        createdWorkers[0]!.emit("error", new Error("synthetic worker pipe crash"));
      }).not.toThrow();
      expect(createdWorkers[0]!.shutdownCount).toBe(1);

      // Stale handle from retired gen 1 fails closed immediately.
      expect(errOps!.stepComponent(gen1Root.handle, "after-crash.txt")).toEqual({
        kind: "error",
        code: "INVALID_HANDLE",
      });

      // Next openRootDir transparently spawns generation 2 and succeeds.
      const gen2Root = errOps!.openRootDir("C:\\");
      expect(gen2Root.kind).toBe("dir");
      expect(createdWorkers.length).toBe(2);
      if (gen2Root.kind === "dir") {
        expect(errOps!.stepComponent(gen2Root.handle, "healthy.txt")).toEqual({
          kind: "file",
          canonicalName: "healthy.txt",
        });
        errOps!.closeHandle(gen2Root.handle);
      }
    } finally {
      errOps!.shutdown();
    }
  });

  test("67. callBridge timeout checks Atomics.compareExchange return value and closes any directory handle published in the post-timeout/pre-CAS race window", async () => {
    const dir = createFixtureDir();
    const tracePath = join(dir, "cas-race-trace.jsonl");
    const childPath = join(dir, "cas-race-child.cjs");
    writeFileSync(
      childPath,
      [
        'const fs = require("node:fs");',
        'const readline = require("node:readline");',
        `const tracePath = ${JSON.stringify(tracePath)};`,
        'const pid = process.pid;',
        'const log = (entry) => fs.appendFileSync(tracePath, JSON.stringify({ pid, ...entry }) + "\\n");',
        'log({ started: true });',
        'process.stdout.write(JSON.stringify({ ready: true }) + "\\n");',
        'const rl = readline.createInterface({ input: process.stdin });',
        'rl.on("line", (line) => {',
        '  if (!line.trim()) return;',
        '  const req = JSON.parse(line);',
        '  if (req.op === "openRoot") {',
        '    process.stdout.write(JSON.stringify({ id: req.id, ok: true, kind: "dir", handle: 1, finalPath: "\\\\\\\\?\\\\C:\\\\" }) + "\\n");',
        '    return;',
        '  }',
        '  if (req.op === "step" && req.segment === "cas-race-dir") {',
        '    setTimeout(() => {',
        '      process.stdout.write(JSON.stringify({ id: req.id, ok: true, kind: "dir", handle: 77, finalPath: "\\\\\\\\?\\\\C:\\\\cas-race-dir" }) + "\\n");',
        '    }, 45);',
        '    return;',
        '  }',
        '  if (req.op === "step") {',
        '    process.stdout.write(JSON.stringify({ id: req.id, ok: true, kind: "file", finalPath: "\\\\\\\\?\\\\C:\\\\" + req.segment }) + "\\n");',
        '    return;',
        '  }',
        '  if (req.op === "close") {',
        '    log({ closed: req.handle });',
        '    process.stdout.write(JSON.stringify({ id: req.id, ok: true }) + "\\n");',
        '  }',
        '});',
      ].join("\n"),
      "utf8",
    );

    let observedPostTimeoutPublishedState = -1;
    const raceOps = createSyncWorkerWin32HandleOps({
      executablePath: process.execPath,
      args: [childPath],
      cwd: dir,
      initTimeoutMs: 5_000,
      callTimeoutMs: 15,
      retireOnTimeout: false,
      onWaitTimedOutBeforeCasForTesting: (ctrl) => {
        // Deterministically wait for the worker to publish state 0 -> 1 BEFORE callBridge runs
        // Atomics.compareExchange(ctrl, 0, 0, 2), so the worker believes handle 77 was transferred!
        Atomics.wait(ctrl, 0, 0, 2_000);
        observedPostTimeoutPublishedState = Atomics.load(ctrl, 0);
      },
    });
    expect(raceOps).toBeDefined();
    try {
      const rootRes = raceOps!.openRootDir("C:\\");
      expect(rootRes.kind).toBe("dir");
      if (rootRes.kind !== "dir") throw new Error("expected dir");

      expect(raceOps!.stepComponent(rootRes.handle, "cas-race-dir")).toEqual({
        kind: "error",
        code: "BRIDGE_TIMEOUT",
      });
      // Confirm we deterministically hit the exact race where state became 1 before CAS.
      expect(observedPostTimeoutPublishedState).toBe(1);

      // Bridge stays alive (`retireOnTimeout: false`) and subsequent calls still work.
      expect(raceOps!.stepComponent(rootRes.handle, "after-race.txt")).toEqual({
        kind: "file",
        canonicalName: "after-race.txt",
      });

      raceOps!.closeHandle(rootRes.handle);
    } finally {
      raceOps!.shutdown();
    }

    // Confirm handle 77 was explicitly closed via `close_orphan` rather than leaked!
    let closedHandles: number[] = [];
    for (let attempt = 0; attempt < 30; attempt += 1) {
      if (existsSyncSafe(tracePath)) {
        closedHandles = readFileSync(tracePath, "utf8")
          .trim()
          .split("\n")
          .filter(Boolean)
          .map((l) => (JSON.parse(l) as { closed?: number }).closed)
          .filter((h): h is number => typeof h === "number");
        if (closedHandles.includes(77)) break;
      }
      await new Promise((r) => setTimeout(r, 20));
    }
    expect(closedHandles).toContain(77);
    expect(closedHandles).toContain(1);
  });

  test("68. shutdown() removes the process exit listener registered by createSyncWorkerWin32HandleOps without leaking closures", () => {
    const dir = createFixtureDir();
    const baselineCount = process.listenerCount("exit");

    for (let i = 0; i < 5; i += 1) {
      const ops = createSyncWorkerWin32HandleOps({
        executablePath: process.execPath,
        args: ["-e", "process.exit(0)"],
        cwd: dir,
      });
      expect(ops).toBeDefined();
      expect(process.listenerCount("exit")).toBe(baselineCount + 1);
      ops!.shutdown();
      expect(process.listenerCount("exit")).toBe(baselineCount);
      // Repeated shutdown is idempotent.
      ops!.shutdown();
      expect(process.listenerCount("exit")).toBe(baselineCount);
    }

    // Reusing an ops instance after shutdown re-attaches once and detaches cleanly on the next shutdown.
    const reusable = createSyncWorkerWin32HandleOps({
      executablePath: process.execPath,
      args: [],
      cwd: dir,
      workerFactoryForTesting: () => ({
        postMessage(rawMsg: unknown) {
          const msg = rawMsg as { type?: string; reqId?: number; ctrlBuf?: SharedArrayBuffer; dataBuf?: SharedArrayBuffer };
          if (msg.type === "request" && msg.ctrlBuf && msg.dataBuf && typeof msg.reqId === "number") {
            const ctrl = new Int32Array(msg.ctrlBuf);
            const data = new Uint8Array(msg.dataBuf);
            const encoded = Buffer.from(
              JSON.stringify({ id: msg.reqId, ok: true, kind: "dir", handle: 1, finalPath: "\\\\?\\C:\\" }),
              "utf8",
            );
            data.set(encoded, 0);
            Atomics.store(ctrl, 1, encoded.byteLength);
            Atomics.store(ctrl, 0, 1);
            Atomics.notify(ctrl, 0, 1);
          }
        },
        unref() {},
        terminate: async () => 0,
      }),
    });
    expect(reusable).toBeDefined();
    expect(process.listenerCount("exit")).toBe(baselineCount + 1);
    reusable!.shutdown();
    expect(process.listenerCount("exit")).toBe(baselineCount);
    const rootRes = reusable!.openRootDir("C:\\");
    expect(rootRes.kind).toBe("dir");
    expect(process.listenerCount("exit")).toBe(baselineCount + 1);
    if (rootRes.kind === "dir") {
      reusable!.closeHandle(rootRes.handle);
    }
    reusable!.shutdown();
    expect(process.listenerCount("exit")).toBe(baselineCount);
  });

  test("69. pre-readiness timeout with retireOnTimeout: false evicts cancelled startup requests from worker pending map and drops already-cancelled requests on arrival", async () => {
    const dir = createFixtureDir();
    const tracePath = join(dir, "pre-ready-timeout-trace.jsonl");
    const childPath = join(dir, "pre-ready-timeout-child.cjs");
    writeFileSync(
      childPath,
      [
        'const fs = require("node:fs");',
        'const readline = require("node:readline");',
        `const tracePath = ${JSON.stringify(tracePath)};`,
        'const pid = process.pid;',
        'const log = (entry) => fs.appendFileSync(tracePath, JSON.stringify({ pid, ...entry }) + "\\n");',
        'log({ started: true });',
        'const rl = readline.createInterface({ input: process.stdin });',
        'rl.on("line", (line) => {',
        '  if (!line.trim()) return;',
        '  const req = JSON.parse(line);',
        '  log({ op: req.op, id: req.id });',
        '  if (req.op === "openRoot") {',
        '    process.stdout.write(JSON.stringify({ id: req.id, ok: true, kind: "dir", handle: 1, finalPath: "\\\\\\\\?\\\\C:\\\\" }) + "\\n");',
        '    return;',
        '  }',
        '  if (req.op === "step") {',
        '    process.stdout.write(JSON.stringify({ id: req.id, ok: true, kind: "file", finalPath: "\\\\\\\\?\\\\C:\\\\" + req.segment }) + "\\n");',
        '    return;',
        '  }',
        '  if (req.op === "close") {',
        '    process.stdout.write(JSON.stringify({ id: req.id, ok: true }) + "\\n");',
        '  }',
        '});',
        'setTimeout(() => {',
        '  log({ readySent: true });',
        '  process.stdout.write(JSON.stringify({ ready: true }) + "\\n");',
        '}, 600);',
      ].join("\n"),
      "utf8",
    );

    const { Worker } = await import("node:worker_threads");
    const makePendingInspector = (getWorker: () => InstanceType<typeof Worker> | null) => async (): Promise<{ size: number; keys: number[]; ready: boolean }> => {
      const w = getWorker();
      if (!w) throw new Error("expected live worker");
      return await new Promise((resolve, reject) => {
        const timer = setTimeout(() => reject(new Error("timed out inspecting worker pending map")), 2_000);
        const onMessage = (msg: unknown) => {
          const rec = msg as { type?: string; size?: number; keys?: number[]; ready?: boolean };
          if (rec && rec.type === "__test_pending_snapshot") {
            clearTimeout(timer);
            w.off("message", onMessage);
            resolve({ size: rec.size ?? -1, keys: rec.keys ?? [], ready: Boolean(rec.ready) });
          }
        };
        w.on("message", onMessage);
        w.postMessage({ type: "__test_inspect_pending" });
      });
    };

    // Part A: Permanently-unready child that NEVER emits `ready` (retireOnTimeout: false).
    // Every timed-out request MUST be cancelled and evicted from `pending` immediately while
    // `ready === false` (zero retained 256 KiB buffers).
    const neverReadyChildPath = join(dir, "never-ready-child.cjs");
    writeFileSync(neverReadyChildPath, "setInterval(() => {}, 30_000);\n", "utf8");
    let neverReadyWorker: InstanceType<typeof Worker> | null = null;
    const inspectNeverReady = makePendingInspector(() => neverReadyWorker);
    const neverReadyOps = createSyncWorkerWin32HandleOps({
      executablePath: process.execPath,
      args: [neverReadyChildPath],
      cwd: dir,
      initTimeoutMs: 60,
      callTimeoutMs: 60,
      retireOnTimeout: false,
      workerFactoryForTesting: (code, opts) => {
        const instrumentedCode = `${code}\nparentPort.on("message", (m) => { if (m && m.type === "__test_inspect_pending") { parentPort.postMessage({ type: "__test_pending_snapshot", size: pending.size, keys: Array.from(pending.keys()), ready }); } });\n`;
        const w = new Worker(instrumentedCode, opts);
        neverReadyWorker = w;
        return w;
      },
    });
    expect(neverReadyOps).toBeDefined();
    try {
      for (let i = 0; i < 3; i += 1) {
        expect(neverReadyOps!.openRootDir("C:\\")).toEqual({
          kind: "error",
          code: "BRIDGE_TIMEOUT",
        });
        const unreadySnapshot = await inspectNeverReady();
        expect(unreadySnapshot.ready).toBe(false);
        expect(unreadySnapshot.size).toBe(0);
        expect(unreadySnapshot.keys).toEqual([]);
      }
    } finally {
      neverReadyOps!.shutdown();
    }

    // Part B: Delayed-ready child — verify `pending.size === 0` BEFORE `ready` is sent,
    // AND verify reuse after `ready` arrives.
    let liveWorker: InstanceType<typeof Worker> | null = null;
    const inspectPending = makePendingInspector(() => liveWorker);

    const delayedOps = createSyncWorkerWin32HandleOps({
      executablePath: process.execPath,
      args: [childPath],
      cwd: dir,
      initTimeoutMs: 120,
      callTimeoutMs: 2_000,
      retireOnTimeout: false,
      workerFactoryForTesting: (code, opts) => {
        const instrumentedCode = `${code}\nparentPort.on("message", (m) => { if (m && m.type === "__test_inspect_pending") { parentPort.postMessage({ type: "__test_pending_snapshot", size: pending.size, keys: Array.from(pending.keys()), ready }); } });\n`;
        const w = new Worker(instrumentedCode, opts);
        liveWorker = w;
        return w;
      },
    });
    expect(delayedOps).toBeDefined();
    try {
      // Request 1 arrives before child emits `ready` and times out at 120ms.
      expect(delayedOps!.openRootDir("C:\\")).toEqual({
        kind: "error",
        code: "BRIDGE_TIMEOUT",
      });

      // Immediately after timeout — while child is STILL unready — `pending` MUST already be empty.
      const beforeReadySnapshot = await inspectPending();
      expect(beforeReadySnapshot.ready).toBe(false);
      expect(beforeReadySnapshot.size).toBe(0);
      expect(beforeReadySnapshot.keys).toEqual([]);

      // Wait for the child to emit `{ ready: true }` and confirm `pending` stays empty.
      let snapshot = beforeReadySnapshot;
      for (let attempt = 0; attempt < 80 && !snapshot.ready; attempt += 1) {
        await new Promise((r) => setTimeout(r, 25));
        snapshot = await inspectPending();
      }
      expect(snapshot.ready).toBe(true);
      expect(snapshot.size).toBe(0);
      expect(snapshot.keys).toEqual([]);

      // Also verify an already-cancelled request arriving at the worker is never inserted into
      // `pending` and never written to the child process.
      const preCancelledCtrl = new SharedArrayBuffer(8);
      Atomics.store(new Int32Array(preCancelledCtrl), 0, 2);
      const preCancelledData = new SharedArrayBuffer(256);
      liveWorker!.postMessage({
        type: "request",
        reqId: 999,
        payload: { id: 999, op: "openRoot", ntPath: "\\??\\C:\\" },
        ctrlBuf: preCancelledCtrl,
        dataBuf: preCancelledData,
      });
      const afterCancelledSnapshot = await inspectPending();
      expect(afterCancelledSnapshot.size).toBe(0);
      expect(afterCancelledSnapshot.keys).toEqual([]);

      // A subsequent request on the SAME reused bridge succeeds cleanly.
      const rootRes = delayedOps!.openRootDir("C:\\");
      expect(rootRes.kind).toBe("dir");
      if (rootRes.kind !== "dir") throw new Error("expected reused bridge dir");
      expect(delayedOps!.stepComponent(rootRes.handle, "after-ready.txt")).toEqual({
        kind: "file",
        canonicalName: "after-ready.txt",
      });
      delayedOps!.closeHandle(rootRes.handle);

      const finalSnapshot = await inspectPending();
      expect(finalSnapshot.size).toBe(0);
      expect(finalSnapshot.keys).toEqual([]);
    } finally {
      delayedOps!.shutdown();
    }

    const traceRows = readFileSync(tracePath, "utf8")
      .trim()
      .split("\n")
      .filter(Boolean)
      .map((l) => JSON.parse(l) as { pid: number; started?: boolean; op?: string; id?: number });
    const uniquePids = new Set(traceRows.map((r) => r.pid));
    // Reused the exact same single child process across the pre-ready timeout and subsequent calls.
    expect(uniquePids.size).toBe(1);
    // Neither timed-out reqId 1 nor pre-cancelled reqId 999 was ever sent to the child process.
    const seenIds = traceRows.map((r) => r.id).filter((id): id is number => typeof id === "number");
    expect(seenIds).not.toContain(1);
    expect(seenIds).not.toContain(999);
    expect(seenIds).toContain(2);
  });

  test("70. subagent events touching blocked files drop cleanly so summary, title, transcript, and toolLog never disclose blocked contents (collapsed and expanded)", () => {
    const ws = createFixtureDir();
    mkdirSync(join(ws, "src"), { recursive: true });
    writeFileSync(join(ws, "fixture.txt"), "SYNTHETIC_FIXTURE_BODY_987654\n", "utf8");
    writeFileSync(join(ws, "src", "ok.ts"), "export const ok = true;\n", "utf8");
    if (process.platform !== "win32") {
      symlinkSync(join(ws, "fixture.txt"), join(ws, "safe-alias.txt"), "file");
    }

    const extraDenyPatterns = ["fixture.txt"];
    const blocklist = new PathSourceBlocklist({ workspaceRoot: ws, extraDenyPatterns });
    const pipeline = new RedactionPipeline({
      workspaceRoot: ws,
      blocklist: { extraDenyPatterns },
    });

    const blockedSubagentVariants: RawAgentEvent[] = [
      {
        id: "sub-blocked-only",
        ts: 100,
        kind: "subagent_event",
        parentEventId: "parent-1",
        childId: "child-fixture-1",
        title: "Read fixture.txt (SYNTHETIC_FIXTURE_BODY_987654)",
        status: "done",
        touchedFiles: ["fixture.txt"],
        summary: "Contents of denied file: SYNTHETIC_FIXTURE_BODY_987654",
        rawTranscript: "Transcript containing SYNTHETIC_FIXTURE_BODY_987654",
        rawToolLog: "Tool log containing SYNTHETIC_FIXTURE_BODY_987654",
      },
      {
        id: "sub-blocked-mixed",
        ts: 101,
        kind: "subagent_event",
        parentEventId: "parent-1",
        childId: "child-fixture-2",
        title: "Inspect workspace",
        status: "done",
        touchedFiles: ["src/ok.ts", "fixture.txt"],
        summary: "Mixed summary leaking SYNTHETIC_FIXTURE_BODY_987654",
        rawTranscript: "Mixed transcript leaking SYNTHETIC_FIXTURE_BODY_987654",
        rawToolLog: "Mixed toolLog leaking SYNTHETIC_FIXTURE_BODY_987654",
      },
      {
        id: "sub-blocked-non-array",
        ts: 102,
        kind: "subagent_event",
        parentEventId: "parent-1",
        childId: "child-fixture-3",
        title: "Malformed touchedFiles",
        status: "done",
        touchedFiles: "fixture.txt" as unknown as string[],
        summary: "Malformed summary leaking SYNTHETIC_FIXTURE_BODY_987654",
      },
    ];
    if (process.platform !== "win32") {
      blockedSubagentVariants.push({
        id: "sub-blocked-symlink",
        ts: 103,
        kind: "subagent_event",
        parentEventId: "parent-1",
        childId: "child-fixture-4",
        title: "Read alias",
        status: "done",
        touchedFiles: ["safe-alias.txt"],
        summary: "Alias summary leaking SYNTHETIC_FIXTURE_BODY_987654",
        rawTranscript: "Alias transcript leaking SYNTHETIC_FIXTURE_BODY_987654",
        rawToolLog: "Alias toolLog leaking SYNTHETIC_FIXTURE_BODY_987654",
      });
    }

    const collapsedDisclosure: DisclosureConfig = {
      ...DEFAULT_DISCLOSURE_CONFIG,
      includeSubagentLogs: false,
    };
    const expandedDisclosure: DisclosureConfig = {
      ...DEFAULT_DISCLOSURE_CONFIG,
      includeSubagentLogs: true,
    };

    for (const ev of blockedSubagentVariants) {
      expect(blocklist.checkEvent(ev), `checkEvent ${ev.id}`).toEqual({
        blocked: true,
        reason: "blocked_path",
      });
      // Collapsed track
      expect(pipeline.project(ev, 1, collapsedDisclosure), `collapsed ${ev.id}`).toEqual({
        status: "dropped",
        reason: "blocked_path",
      });
      // Globally expanded track
      expect(pipeline.project(ev, 2, expandedDisclosure), `expanded ${ev.id}`).toEqual({
        status: "dropped",
        reason: "blocked_path",
      });
      // Per-track expanded ID
      expect(
        pipeline.project(ev, 3, collapsedDisclosure, {
          expandedSubagentIds: new Set([ev.kind === "subagent_event" ? ev.childId : ""]),
        }),
        `per-track expanded ${ev.id}`,
      ).toEqual({
        status: "dropped",
        reason: "blocked_path",
      });
    }

    // End-to-end SharedStreamSession check (both collapsed and expanded): blocked contents never
    // appear anywhere while a safe control subagent event emits normally.
    for (const includeSubagentLogs of [false, true]) {
      const session = new SharedStreamSession({
        publisher: { kind: "custom", sessionId: `subagent-block-${includeSubagentLogs}` },
        scope: { kind: "session", cutoff: { mode: "all" } },
        disclosure: { includeSubagentLogs },
        workspaceRoot: ws,
        blocklist: { extraDenyPatterns },
        clock: () => 500,
      });
      const guest = session.knock({ guestName: "Guest" });
      session.approveGuest(guest.guestId);
      session.expandSubagent("child-fixture-1");
      session.expandSubagent("child-fixture-2");
      session.expandSubagent("child-fixture-4");

      for (const ev of blockedSubagentVariants) {
        expect(session.ingest(ev)).toEqual({ status: "dropped", reason: "blocked_path" });
      }
      const safeRes = session.ingest({
        id: "sub-safe-control",
        ts: 200,
        kind: "subagent_event",
        parentEventId: "parent-1",
        childId: "child-safe",
        title: "Safe check",
        status: "done",
        touchedFiles: ["src/ok.ts"],
        summary: "Verified safe module",
        rawTranscript: "Safe transcript text",
        rawToolLog: "Safe toolLog text",
      });
      expect(safeRes.status).toBe("emitted");

      const guestPayload = JSON.stringify({
        status: session.getStatusForGuest(guest.guestId),
        events: session.getRecentEventsForGuest(guest.guestId, { afterSeq: 0 }),
        search: session.searchEventsForGuest(guest.guestId, "SYNTHETIC_FIXTURE_BODY_987654"),
      });
      expect(guestPayload).not.toContain("SYNTHETIC_FIXTURE_BODY_987654");
      expect(guestPayload).toContain("Verified safe module");
    }
  });

  test("71. Win32 drive-relative paths (e.g. C:alias.txt) fail closed in blocklist and pipeline with or without a handle provider", () => {
    const pathnameCalls: string[] = [];
    const noHandleFsOps = {
      realpathSync: (p: string) => {
        pathnameCalls.push(`realpath:${p}`);
        return p;
      },
      lstatSync: (p: string) => {
        pathnameCalls.push(`lstat:${p}`);
        return { isSymbolicLink: () => false };
      },
      readlinkSync: (p: string) => {
        pathnameCalls.push(`readlink:${p}`);
        return "";
      },
      win32HandleOps: undefined,
    };

    const driveRelativeInputs = [
      "C:alias.txt",
      "  C:alias.txt  ",
      "c:sub\\alias.txt",
      "C:sub/alias.txt",
      "C:",
      "D:note.txt",
    ];

    // 1. Windows workspace + NO usable handle provider: must fail closed with zero pathname FS calls.
    const winNoHandleBlocklist = new PathSourceBlocklist({
      workspaceRoot: "C:\\ws",
      extraDenyPatterns: ["private/**"],
      platform: "win32",
      fsOps: noHandleFsOps,
    });
    const winNoHandlePipeline = new RedactionPipeline({
      workspaceRoot: "C:\\ws",
      blocklist: {
        extraDenyPatterns: ["private/**"],
        platform: "win32",
        fsOps: noHandleFsOps,
      },
    });
    for (const candidate of driveRelativeInputs) {
      expect(winNoHandleBlocklist.isBlockedPath(candidate), `no-handle isBlockedPath(${candidate})`).toBe(true);
      expect(winNoHandleBlocklist.isBlockedPath(candidate, "C:\\ws"), `no-handle base isBlockedPath(${candidate})`).toBe(true);
      expect(
        winNoHandleBlocklist.containsBlockedPathReference(`type ${candidate}`),
        `no-handle command(${candidate})`,
      ).toBe(true);
    }
    expect(winNoHandleBlocklist.isBlockedPath("alias.txt", "C:subdir")).toBe(true);
    expect(
      winNoHandlePipeline.project(
        { id: "win-dr-fc", ts: 1, kind: "file_change", filePath: "C:alias.txt", changeType: "modify" },
        1,
      ),
    ).toEqual({ status: "dropped", reason: "blocked_path" });
    expect(
      winNoHandlePipeline.project(
        { id: "win-dr-tc", ts: 2, kind: "tool_call", toolName: "Read", summary: "Read", filePath: "C:alias.txt" },
        2,
      ),
    ).toEqual({ status: "dropped", reason: "blocked_path" });
    expect(
      winNoHandlePipeline.project(
        { id: "win-dr-cmd", ts: 3, kind: "tool_call", toolName: "Bash", summary: "Run", command: "type C:alias.txt" },
        3,
      ),
    ).toEqual({ status: "dropped", reason: "blocked_path" });
    expect(
      winNoHandlePipeline.project(
        {
          id: "win-dr-sub",
          ts: 4,
          kind: "subagent_event",
          parentEventId: "p1",
          childId: "c1",
          title: "Sub",
          status: "done",
          touchedFiles: ["C:alias.txt"],
          summary: "Must drop",
        },
        4,
      ),
    ).toEqual({ status: "dropped", reason: "blocked_path" });
    expect(pathnameCalls).toEqual([]);

    // 2. Windows workspace + synthetic handle provider: drive-relative paths STILL fail closed
    // (no trusted per-drive CWD), while normal local drive-rooted and workspace-relative paths pass.
    const winFs = createSyntheticWin32HandleFs({
      files: new Set(["C:\\ws\\safe.txt"]),
      reparsePoints: new Map([["C:\\ws\\alias.txt", "C:\\ws\\.env"]]),
    });
    const winWithHandleBlocklist = new PathSourceBlocklist({
      workspaceRoot: "C:\\ws",
      platform: "win32",
      fsOps: winFs.fsOps,
    });
    for (const candidate of driveRelativeInputs) {
      expect(winWithHandleBlocklist.isBlockedPath(candidate), `with-handle isBlockedPath(${candidate})`).toBe(true);
    }
    expect(winWithHandleBlocklist.isBlockedPath("safe.txt")).toBe(false);
    expect(winWithHandleBlocklist.isBlockedPath("C:\\ws\\safe.txt")).toBe(false);
    expect(winWithHandleBlocklist.isBlockedPath("alias.txt")).toBe(true);
    expect(winFs.pathnameCalls).toEqual([]);
    expect(winFs.openHandles.size).toBe(0);

    // 3. No workspaceRoot on Win32: drive-relative paths STILL fail closed.
    const bareWinBlocklist = new PathSourceBlocklist({
      platform: "win32",
      fsOps: noHandleFsOps,
    });
    expect(bareWinBlocklist.isBlockedPath("C:alias.txt")).toBe(true);
    expect(pathnameCalls).toEqual([]);

    // 4. POSIX control: a benign relative filename `C:benign.txt` in a POSIX workspace stays allowed.
    if (process.platform !== "win32") {
      const posixWs = createFixtureDir();
      writeFileSync(join(posixWs, "C:benign.txt"), "safe posix content\n", "utf8");
      const posixBlocklist = new PathSourceBlocklist({ workspaceRoot: posixWs, platform: "linux" });
      expect(posixBlocklist.isBlockedPath("C:benign.txt")).toBe(false);
    }
  });

  test("72. POSIX drift-guard accepts verified lexical workspace aliases (symlinked parent layout) while still rejecting descendant symlink escapes and sibling/unverified aliases", () => {
    if (process.platform === "win32") {
      return;
    }
    const root = createFixtureDir();
    const realParent = join(root, "real-parent");
    const realProject = join(realParent, "project");
    const realSub = join(realProject, "sub");
    const realOther = join(realParent, "other");
    const realEvilPrefix = join(realParent, "project-evil");
    const outsideDir = join(root, "outside");

    mkdirSync(realSub, { recursive: true });
    mkdirSync(realOther, { recursive: true });
    mkdirSync(realEvilPrefix, { recursive: true });
    mkdirSync(outsideDir, { recursive: true });

    writeFileSync(join(realProject, "a.txt"), "project file\n", "utf8");
    writeFileSync(join(realSub, "b.txt"), "nested file\n", "utf8");
    writeFileSync(join(realOther, "other.txt"), "other project\n", "utf8");
    writeFileSync(join(realEvilPrefix, "evil.txt"), "prefix sibling\n", "utf8");
    writeFileSync(join(outsideDir, "secret.txt"), "outside secret\n", "utf8");

    // macOS-like symlinked parent layout: `<root>/alias-parent` -> `<root>/real-parent`.
    const aliasParent = join(root, "alias-parent");
    symlinkSync(realParent, aliasParent, "dir");
    const aliasProject = join(aliasParent, "project");

    // Descendant symlinks inside the workspace that escape outside.
    symlinkSync(join(outsideDir, "secret.txt"), join(realProject, "escape.txt"), "file");
    symlinkSync(outsideDir, join(realProject, "escape-dir"), "dir");
    // Outside bounce symlink in parent pointing back into the workspace (must stay rejected).
    symlinkSync(join(realProject, "a.txt"), join(realParent, "parent-bounce"), "file");
    symlinkSync(join(realParent, "parent-bounce"), join(realProject, "bounce-link"), "file");

    const canonicalProject = realpathSync(realProject);
    const makeFc = (filePath: string, repoPath?: string): RawAgentEvent => ({
      id: "alias-fc",
      ts: 1,
      kind: "file_change",
      filePath,
      changeType: "modify",
      context: repoPath ? { repoPath } : undefined,
    });

    // A. Canonical workspace root + verified lexical alias in options:
    const aliasOpts = { workspaceAliases: [aliasProject] };
    expect(verifyEventWorkspaceContainment(makeFc(join(aliasProject, "a.txt")), canonicalProject, aliasOpts)).toEqual({
      allowed: true,
    });
    expect(verifyEventWorkspaceContainment(makeFc(join(aliasProject, "sub", "b.txt")), canonicalProject, aliasOpts)).toEqual({
      allowed: true,
    });
    expect(verifyEventWorkspaceContainment(makeFc(join(aliasProject, "future", "new.txt")), canonicalProject, aliasOpts)).toEqual({
      allowed: true,
    });
    expect(verifyEventWorkspaceContainment(makeFc("a.txt", aliasProject), canonicalProject, aliasOpts)).toEqual({
      allowed: true,
    });
    expect(verifyEventWorkspaceContainment(makeFc("b.txt", join(aliasProject, "sub")), canonicalProject, aliasOpts)).toEqual({
      allowed: true,
    });
    expect(verifyEventWorkspaceContainment(makeFc(join(canonicalProject, "a.txt")), canonicalProject, aliasOpts)).toEqual({
      allowed: true,
    });

    // B. Creating a pinned drift guard from the lexical workspace root pins the canonical root
    // ONCE at creation time and accepts both the lexical alias and canonical spellings, while
    // stateless verifyEventWorkspaceContainment never adopts a symlinked root on the fly:
    const lexicalGuard = createWorkspaceDriftGuard(aliasProject);
    try {
      expect(lexicalGuard.canonicalWorkspaceRoot).toBe(canonicalProject);
      expect(lexicalGuard.workspaceAliases).toContain(aliasProject);
      expect(lexicalGuard.verifyEvent(makeFc(join(aliasProject, "a.txt")))).toEqual({
        allowed: true,
      });
      expect(lexicalGuard.verifyEvent(makeFc(join(canonicalProject, "a.txt")))).toEqual({
        allowed: true,
      });
      expect(lexicalGuard.verifyEvent(makeFc("a.txt"))).toEqual({
        allowed: true,
      });
      expect(lexicalGuard.verifyEvent(makeFc("a.txt", aliasProject))).toEqual({
        allowed: true,
      });
      expect(verifyEventWorkspaceContainment(makeFc(join(aliasProject, "a.txt")), aliasProject)).toEqual({
        allowed: false,
        reason: "workspace_drift",
        offendingPath: aliasProject,
      });

      // C. Descendant symlink escapes, dot-dot escapes, sibling directories under the same
      // symlinked parent, prefix collisions, and parent bounces MUST STILL be rejected as drift.
      const rejectedCases: Array<{ filePath: string; repoPath?: string; label: string }> = [
        { filePath: join(aliasProject, "escape.txt"), label: "descendant file symlink escape" },
        { filePath: join(aliasProject, "escape-dir", "secret.txt"), label: "descendant dir symlink escape" },
        { filePath: "escape.txt", repoPath: aliasProject, label: "relative descendant symlink escape" },
        { filePath: "escape-dir/secret.txt", repoPath: aliasProject, label: "relative dir symlink escape" },
        { filePath: `${aliasProject}/../other/other.txt`, label: "dot-dot escape from alias root" },
        { filePath: `${aliasProject}/sub/../../other/other.txt`, label: "nested dot-dot escape from alias" },
        { filePath: `${aliasProject}/../project/a.txt`, label: "dot-dot bounce out and back from alias" },
        { filePath: join(aliasParent, "other", "other.txt"), label: "sibling under symlinked parent" },
        { filePath: join(aliasParent, "project-evil", "evil.txt"), label: "prefix-collision sibling" },
        { filePath: join(aliasProject, "bounce-link"), label: "parent-symlink bounce via alias" },
      ];
      for (const c of rejectedCases) {
        expect(
          verifyEventWorkspaceContainment(makeFc(c.filePath, c.repoPath), canonicalProject, aliasOpts),
          `canonical+aliasOpts reject: ${c.label}`,
        ).toEqual({
          allowed: false,
          reason: "workspace_drift",
          offendingPath: c.filePath,
        });
        expect(
          lexicalGuard.verifyEvent(makeFc(c.filePath, c.repoPath)),
          `pinned lexical guard reject: ${c.label}`,
        ).toEqual({
          allowed: false,
          reason: "workspace_drift",
          offendingPath: c.filePath,
        });
      }
    } finally {
      lexicalGuard.close();
    }

    // D. Spoofed / unverified alias pointing outside the canonical workspace is ignored and rejected.
    expect(
      verifyEventWorkspaceContainment(makeFc(join(outsideDir, "secret.txt")), canonicalProject, {
        workspaceAliases: [outsideDir, `${aliasProject}/../outside`],
      }),
    ).toEqual({
      allowed: false,
      reason: "workspace_drift",
      offendingPath: join(outsideDir, "secret.txt"),
    });
  });

  test("73. POSIX drift guard keeps canonical workspace root and stat identity fixed across post-creation workspace swaps", () => {
    if (process.platform === "win32") {
      return;
    }
    const root = createFixtureDir();
    const realParent = join(root, "real-parent");
    const otherParent = join(root, "other-parent");
    const realProject = join(realParent, "project");
    const movedProject = join(realParent, "project-moved");
    const replacementDir = join(root, "replacement-secret-repo");
    const otherParentProject = join(otherParent, "project");
    mkdirSync(realProject, { recursive: true });
    mkdirSync(replacementDir, { recursive: true });
    mkdirSync(otherParentProject, { recursive: true });
    writeFileSync(join(realProject, "safe.txt"), "approved workspace file\n", "utf8");
    writeFileSync(join(replacementDir, "secret.txt"), "foreign replacement file\n", "utf8");
    writeFileSync(join(otherParentProject, "foreign.txt"), "repointed alias file\n", "utf8");

    const aliasParent = join(root, "alias-parent");
    symlinkSync(realParent, aliasParent, "dir");
    const aliasProject = join(aliasParent, "project");
    const canonicalProject = realpathSync(realProject);

    const makeFc = (filePath: string, repoPath?: string): RawAgentEvent => ({
      id: "swap-fc",
      ts: 1,
      kind: "file_change",
      filePath,
      changeType: "modify",
      context: repoPath ? { repoPath } : undefined,
    });
    const pathlessMsg: RawAgentEvent = {
      id: "swap-msg",
      ts: 2,
      kind: "message",
      role: "assistant",
      text: "synthetic message after swap",
    };

    const pinnedGuard = createWorkspaceDriftGuard(canonicalProject, {
      workspaceAliases: [aliasProject],
    });
    const aliasGuard = createWorkspaceDriftGuard(aliasProject);
    try {
      // Before swap: both canonical and alias paths pass containment.
      expect(pinnedGuard.verifyEvent(makeFc(join(canonicalProject, "safe.txt")))).toEqual({ allowed: true });
      expect(pinnedGuard.verifyEvent(makeFc(join(aliasProject, "safe.txt")))).toEqual({ allowed: true });
      expect(aliasGuard.verifyEvent(makeFc(join(aliasProject, "safe.txt")))).toEqual({ allowed: true });
      expect(pinnedGuard.verifyEvent(pathlessMsg)).toEqual({ allowed: true });

      // Swap 1: move original workspace away and replace its path with a symlink to another directory.
      renameSync(realProject, movedProject);
      symlinkSync(replacementDir, realProject, "dir");

      for (const ev of [
        makeFc(join(replacementDir, "secret.txt")),
        makeFc(join(realProject, "secret.txt")),
        makeFc(join(aliasProject, "secret.txt")),
        makeFc("secret.txt"),
        makeFc("secret.txt", realProject),
        pathlessMsg,
      ]) {
        expect(pinnedGuard.verifyEvent(ev)).toEqual({
          allowed: false,
          reason: "workspace_drift",
          offendingPath: canonicalProject,
        });
        expect(aliasGuard.verifyEvent(ev)).toEqual({
          allowed: false,
          reason: "workspace_drift",
          offendingPath: canonicalProject,
        });
        // Stateless check MUST NOT adopt realpathSync(canonicalProject) either.
        expect(verifyEventWorkspaceContainment(ev, canonicalProject)).toEqual({
          allowed: false,
          reason: "workspace_drift",
          offendingPath: canonicalProject,
        });
      }

      // Swap 2: replace the pathname with a brand-new real directory (different inode).
      rmSync(realProject, { force: true });
      mkdirSync(realProject, { recursive: true });
      writeFileSync(join(realProject, "new-dir-secret.txt"), "new inode dir\n", "utf8");
      expect(pinnedGuard.verifyEvent(makeFc(join(realProject, "new-dir-secret.txt")))).toEqual({
        allowed: false,
        reason: "workspace_drift",
        offendingPath: canonicalProject,
      });
      expect(pinnedGuard.verifyEvent(pathlessMsg)).toEqual({
        allowed: false,
        reason: "workspace_drift",
        offendingPath: canonicalProject,
      });

      // Swap 3: remove workspace completely (ENOENT) -> pinned guard fails closed.
      rmSync(realProject, { recursive: true, force: true });
      expect(pinnedGuard.verifyEvent(makeFc(join(realProject, "safe.txt")))).toEqual({
        allowed: false,
        reason: "workspace_drift",
        offendingPath: canonicalProject,
      });

      // Swap 4: restore original directory (same inode!), then repoint the pinned alias elsewhere.
      renameSync(movedProject, realProject);
      expect(pinnedGuard.verifyEvent(makeFc(join(canonicalProject, "safe.txt")))).toEqual({ allowed: true });
      rmSync(aliasParent, { force: true });
      symlinkSync(otherParent, aliasParent, "dir");
      expect(pinnedGuard.verifyEvent(makeFc(join(aliasProject, "foreign.txt")))).toEqual({
        allowed: false,
        reason: "workspace_drift",
        offendingPath: aliasProject,
      });
      expect(aliasGuard.verifyEvent(makeFc(join(canonicalProject, "safe.txt")))).toEqual({
        allowed: false,
        reason: "workspace_drift",
        offendingPath: aliasProject,
      });
    } finally {
      pinnedGuard.close();
      aliasGuard.close();
    }
  });

  test("74. Win32 unpaired UTF-16 surrogates fail closed consistently in shared validators, native backend, and PowerShell sync-worker backend", () => {
    const malformedSegments = [
      "\uD800",
      "bad\uD800.txt",
      "\uD800\uD800",
      "\uDC00",
      "bad\uDC00.txt",
      "\uDC00\uD800",
      "\uD83D\uDE00\uD800",
      "\uD83D\uDE00\uDC00",
    ];
    const validSurrogatePairSeg = "ok-\uD83D\uDE00.txt";

    // Part A: Shared UTF-16 surrogate validation helpers.
    for (const seg of malformedSegments) {
      expect(hasUnpairedUtf16Surrogate(seg), `hasUnpairedUtf16Surrogate(${JSON.stringify(seg)})`).toBe(true);
      expect(normalizeWin32LookupSegment(seg, false)).toBeNull();
      expect(normalizeWin32LookupSegment(seg, true)).toBeNull();
      expect(isValidWin32CanonicalSegment(seg)).toBe(false);
      expect(parseSubstDosDeviceTarget(`\\??\\C:\\${seg}`)).toBeNull();
      expect(extractCanonicalParentAndSegmentFromFinalPath(`\\\\?\\C:\\work\\${seg}`)).toBeNull();
    }
    expect(hasUnpairedUtf16Surrogate(validSurrogatePairSeg)).toBe(false);
    expect(normalizeWin32LookupSegment(validSurrogatePairSeg, false)).toBe(validSurrogatePairSeg);
    expect(normalizeWin32LookupSegment(validSurrogatePairSeg, true)).toBe(validSurrogatePairSeg);
    expect(isValidWin32CanonicalSegment(validSurrogatePairSeg)).toBe(true);
    expect(parseSubstDosDeviceTarget(`\\??\\C:\\${validSurrogatePairSeg}`)).toEqual({
      drive: "C",
      segments: [validSurrogatePairSeg],
    });
    expect(extractCanonicalParentAndSegmentFromFinalPath(`\\\\?\\C:\\work\\${validSurrogatePairSeg}`)).toEqual({
      canonicalPath: `C:\\work\\${validSurrogatePairSeg}`,
      parentPath: "C:\\work",
      segment: validSurrogatePairSeg,
    });

    // Reparse buffer whose UTF-16LE substitute name contains an unpaired surrogate fails closed.
    const badSubUtf16 = encodeUtf16LeWithNull(`\\??\\C:\\work\\bad\uD800.txt`);
    const badSubBytes = badSubUtf16.subarray(0, badSubUtf16.byteLength - 2);
    const repBuf = new Uint8Array(20 + badSubBytes.byteLength);
    const repView = new DataView(repBuf.buffer);
    repView.setUint32(0, WIN32_CONSTANTS.IO_REPARSE_TAG_SYMLINK, true);
    repView.setUint16(4, 12 + badSubBytes.byteLength, true);
    repView.setUint16(8, 0, true);
    repView.setUint16(10, badSubBytes.byteLength, true);
    repView.setUint32(16, 0, true);
    repBuf.set(badSubBytes, 20);
    expect(parseWin32ReparseDataBuffer(repBuf, repBuf.byteLength)).toEqual({
      kind: "error",
      code: "MALFORMED_REPARSE_TARGET",
    });

    // Part B: Native ABI backend (`createWin32HandleOpsFromNativeBackend`).
    type NativeNode = { attrs: number; finalPath: string };
    const nodes = new Map<string, NativeNode>([
      ["\\device\\harddiskvolume1\\", { attrs: WIN32_CONSTANTS.FILE_ATTRIBUTE_DIRECTORY, finalPath: "\\\\?\\C:\\" }],
      ["c:\\work", { attrs: WIN32_CONSTANTS.FILE_ATTRIBUTE_DIRECTORY, finalPath: "\\\\?\\C:\\work" }],
      ["c:\\work\\repo", { attrs: WIN32_CONSTANTS.FILE_ATTRIBUTE_DIRECTORY, finalPath: "\\\\?\\C:\\work\\repo" }],
      [
        `c:\\work\\repo\\${validSurrogatePairSeg.toLowerCase()}`,
        { attrs: 0x20, finalPath: `\\\\?\\C:\\work\\repo\\${validSurrogatePairSeg}` },
      ],
      // Entry whose kernel-returned finalPath contains an unpaired surrogate:
      ["c:\\work\\repo\\corrupt-final", { attrs: 0x20, finalPath: "\\\\?\\C:\\work\\repo\\bad\uD800.txt" }],
    ]);
    const dosDevices = new Map<string, string>([
      ["C:", "\\Device\\HarddiskVolume1"],
      ["Z:", "\\??\\C:\\work\\bad\uD800"],
    ]);
    let nextAddr = 0x100000n;
    const addrToBuf = new Map<bigint, Uint8Array>();
    const bufToAddr = new WeakMap<Uint8Array, bigint>();
    let nextHandle = 0x100n;
    const openHandles = new Map<bigint, { key: string; node: NativeNode }>();
    const nativeOpenCalls: string[] = [];

    const nativeBackend: Win32NativeBackend = {
      pointerSize: 8,
      addressOf(buf) {
        let a = bufToAddr.get(buf);
        if (a === undefined) {
          a = nextAddr;
          nextAddr += 0x1000n;
          bufToAddr.set(buf, a);
          addrToBuf.set(a, buf);
        }
        return a;
      },
      queryDosDeviceW(devBuf, targetBuf, cch) {
        const dev = decodeUtf16Le(devBuf, 0, devBuf.byteLength - 2);
        const target = dosDevices.get(dev);
        if (!target) return 0;
        const encoded = encodeUtf16LeWithNull(target);
        if (encoded.byteLength / 2 > cch) return 0;
        targetBuf.set(encoded, 0);
        return encoded.byteLength / 2;
      },
      getDriveTypeW() {
        return WIN32_CONSTANTS.DRIVE_FIXED;
      },
      ntOpenFile(outHandleBuf, _access, objectAttributesBuf, _iosb, _share, _options, refs) {
        const oaView = new DataView(
          objectAttributesBuf.buffer,
          objectAttributesBuf.byteOffset,
          objectAttributesBuf.byteLength,
        );
        const rootHandle = oaView.getBigUint64(8, true);
        const usView = new DataView(
          refs.unicodeStringBuf.buffer,
          refs.unicodeStringBuf.byteOffset,
          refs.unicodeStringBuf.byteLength,
        );
        const nameLen = usView.getUint16(0, true);
        const name = decodeUtf16Le(refs.nameUtf16Buf, 0, nameLen);
        nativeOpenCalls.push(name);

        let lookupKey: string;
        if (rootHandle === 0n) {
          lookupKey = name.toLowerCase();
        } else {
          const parent = openHandles.get(rootHandle);
          if (!parent) return WIN32_CONSTANTS.STATUS_OBJECT_PATH_INVALID;
          const base = parent.key === "\\device\\harddiskvolume1\\" ? "c:" : parent.key;
          lookupKey = `${base}\\${name.toLowerCase()}`;
        }
        const node = nodes.get(lookupKey);
        if (!node) return WIN32_CONSTANTS.STATUS_OBJECT_NAME_NOT_FOUND;
        const h = nextHandle;
        nextHandle += 4n;
        openHandles.set(h, { key: lookupKey, node });
        new DataView(outHandleBuf.buffer, outHandleBuf.byteOffset, outHandleBuf.byteLength).setBigUint64(0, h, true);
        return WIN32_CONSTANTS.STATUS_SUCCESS;
      },
      getFileInformationByHandle(handle, fileInfoBuf) {
        const entry = openHandles.get(handle);
        if (!entry) return 0;
        new DataView(fileInfoBuf.buffer, fileInfoBuf.byteOffset, fileInfoBuf.byteLength).setUint32(
          0,
          entry.node.attrs,
          true,
        );
        return 1;
      },
      deviceIoControlGetReparsePoint() {
        return 0;
      },
      getFinalPathNameByHandleW(handle, outBuf, cch) {
        const entry = openHandles.get(handle);
        if (!entry) return 0;
        const fp = entry.node.finalPath;
        if (fp.length >= cch) return fp.length + 1;
        outBuf.set(encodeUtf16LeWithNull(fp), 0);
        return fp.length;
      },
      closeHandle(handle) {
        openHandles.delete(handle);
      },
    };

    const nativeOps = createWin32HandleOpsFromNativeBackend(nativeBackend);
    // Subst drive with unpaired surrogate suffix fails closed before NtOpenFile.
    expect(nativeOps.openRootDir("Z:\\")).toEqual({ kind: "error", code: "NON_LOCAL_ROOT" });
    expect(nativeOpenCalls).toEqual([]);

    const nativeRoot = nativeOps.openRootDir("C:\\");
    expect(nativeRoot.kind).toBe("dir");
    if (nativeRoot.kind !== "dir") throw new Error("expected C:\\ dir");
    const nativeWork = nativeOps.stepComponent(nativeRoot.handle, "work");
    if (nativeWork.kind !== "dir") throw new Error("expected work dir");
    const nativeRepo = nativeOps.stepComponent(nativeWork.handle, "repo");
    if (nativeRepo.kind !== "dir") throw new Error("expected repo dir");

    const callsBeforeMalformed = nativeOpenCalls.length;
    for (const badSeg of malformedSegments) {
      expect(nativeOps.stepComponent(nativeRepo.handle, badSeg)).toEqual({
        kind: "error",
        code: "EINVAL",
      });
    }
    expect(nativeOpenCalls.length).toBe(callsBeforeMalformed);
    expect(nativeOps.stepComponent(nativeRepo.handle, "corrupt-final")).toEqual({
      kind: "error",
      code: "INVALID_CANONICAL_NAME",
    });
    expect(nativeOps.stepComponent(nativeRepo.handle, validSurrogatePairSeg)).toEqual({
      kind: "file",
      canonicalName: validSurrogatePairSeg,
    });
    nativeOps.closeHandle(nativeRepo.handle);
    nativeOps.closeHandle(nativeWork.handle);
    nativeOps.closeHandle(nativeRoot.handle);

    // Part C: PowerShell C# script static verification + sync-worker bridge backend.
    expect(WIN32_POWERSHELL_BRIDGE_SCRIPT).not.toContain("Encoding.Unicode.GetBytes");
    expect(WIN32_POWERSHELL_BRIDGE_SCRIPT).toContain("new UnicodeEncoding(false, false, true)");
    expect(WIN32_POWERSHELL_BRIDGE_SCRIPT).toContain("HasUnpairedSurrogate(");
    const openRelStart = WIN32_POWERSHELL_BRIDGE_SCRIPT.indexOf("private static uint OpenRelative(");
    const openRelEnd = WIN32_POWERSHELL_BRIDGE_SCRIPT.indexOf("private static Hashtable ValidatePinnedDirHandle(", openRelStart);
    expect(openRelStart).toBeGreaterThan(-1);
    expect(openRelEnd).toBeGreaterThan(openRelStart);
    const openRelBody = WIN32_POWERSHELL_BRIDGE_SCRIPT.slice(openRelStart, openRelEnd);
    expect(openRelBody).toContain("HasUnpairedSurrogate(name)");
    expect(openRelBody).toContain("StrictUtf16Le.GetBytes(name)");

    const dir = createFixtureDir();
    const bridgeLogPath = join(dir, "surrogate-bridge-log.jsonl");
    const bridgeChildPath = join(dir, "surrogate-bridge-child.cjs");
    writeFileSync(
      bridgeChildPath,
      [
        'const fs = require("node:fs");',
        'const readline = require("node:readline");',
        `const logPath = ${JSON.stringify(bridgeLogPath)};`,
        'process.stdout.write(JSON.stringify({ ready: true }) + "\\n", "utf8");',
        'const rl = readline.createInterface({ input: process.stdin });',
        'rl.on("line", (line) => {',
        '  if (!line.trim()) return;',
        '  const req = JSON.parse(line);',
        '  if (req.op === "openRoot") {',
        '    process.stdout.write(JSON.stringify({ id: req.id, ok: true, kind: "dir", handle: 1, finalPath: "\\\\\\\\?\\\\C:\\\\" }) + "\\n", "utf8");',
        '    return;',
        '  }',
        '  if (req.op === "step") {',
        '    fs.appendFileSync(logPath, JSON.stringify({ segment: req.segment }) + "\\n");',
        '    if (req.handle === 1 && req.segment === "work") {',
        '      process.stdout.write(JSON.stringify({ id: req.id, ok: true, kind: "dir", handle: 2, finalPath: "\\\\\\\\?\\\\C:\\\\work" }) + "\\n", "utf8");',
        '      return;',
        '    }',
        '    if (req.handle === 2 && req.segment === "repo") {',
        '      process.stdout.write(JSON.stringify({ id: req.id, ok: true, kind: "dir", handle: 3, finalPath: "\\\\\\\\?\\\\C:\\\\work\\\\repo" }) + "\\n", "utf8");',
        '      return;',
        '    }',
        `    if (req.handle === 3 && req.segment === ${JSON.stringify(validSurrogatePairSeg)}) {`,
        `      process.stdout.write(JSON.stringify({ id: req.id, ok: true, kind: "file", finalPath: "\\\\\\\\?\\\\C:\\\\work\\\\repo\\\\" + ${JSON.stringify(validSurrogatePairSeg)} }) + "\\n", "utf8");`,
        '      return;',
        '    }',
        '    const parentFinalPath = req.handle === 1 ? "\\\\\\\\?\\\\C:\\\\" : req.handle === 2 ? "\\\\\\\\?\\\\C:\\\\work" : "\\\\\\\\?\\\\C:\\\\work\\\\repo";',
        '    process.stdout.write(JSON.stringify({ id: req.id, ok: false, status: 0xC0000034, parentFinalPath }) + "\\n", "utf8");',
        '    return;',
        '  }',
        '  if (req.op === "close") {',
        '    process.stdout.write(JSON.stringify({ id: req.id, ok: true }) + "\\n", "utf8");',
        '  }',
        '});',
      ].join("\n"),
      "utf8",
    );

    const psOps = createSyncWorkerWin32HandleOps({
      executablePath: process.execPath,
      args: [bridgeChildPath],
      cwd: dir,
      initTimeoutMs: 5_000,
      callTimeoutMs: 2_000,
    });
    expect(psOps).toBeDefined();
    try {
      const psRoot = psOps!.openRootDir("C:\\");
      expect(psRoot.kind).toBe("dir");
      if (psRoot.kind !== "dir") throw new Error("expected ps C:\\ dir");
      const psWork = psOps!.stepComponent(psRoot.handle, "work");
      if (psWork.kind !== "dir") throw new Error("expected ps work dir");
      const psRepo = psOps!.stepComponent(psWork.handle, "repo");
      if (psRepo.kind !== "dir") throw new Error("expected ps repo dir");

      for (const badSeg of malformedSegments) {
        expect(psOps!.stepComponent(psRepo.handle, badSeg)).toEqual({
          kind: "error",
          code: "EINVAL",
        });
      }
      expect(psOps!.stepComponent(psRepo.handle, validSurrogatePairSeg)).toEqual({
        kind: "file",
        canonicalName: validSurrogatePairSeg,
      });
      psOps!.closeHandle(psRepo.handle);
      psOps!.closeHandle(psWork.handle);
      psOps!.closeHandle(psRoot.handle);

      // Verify zero unpaired-surrogate segments were forwarded over the UTF-8 JSON pipe.
      const forwardedSegments = readFileSync(bridgeLogPath, "utf8")
        .trim()
        .split("\n")
        .filter(Boolean)
        .map((line) => (JSON.parse(line) as { segment: string }).segment);
      expect(forwardedSegments).toEqual(["work", "repo", validSurrogatePairSeg]);

      // Part D: End-to-end Win32 containment, scope, and blocklist parity across BOTH backends.
      const winWorkspace = "C:\\work\\repo";
      const winScope: StreamScope = {
        kind: "project",
        filter: { repoPath: winWorkspace },
        cutoff: { mode: "all" },
      };
      const makeWinEvent = (filePath: string): RawAgentEvent => ({
        id: "win-surrogate-ev",
        ts: 1,
        kind: "file_change",
        filePath,
        changeType: "modify",
      });

      for (const [label, handleOps] of [
        ["native", nativeOps],
        ["powershell-sync-worker", psOps!],
      ] as const) {
        const winOpts = { platform: "win32" as const, fsOps: { win32HandleOps: handleOps } };
        const blocklist = new PathSourceBlocklist({
          workspaceRoot: winWorkspace,
          platform: "win32",
          fsOps: { win32HandleOps: handleOps },
        });

        for (const badPath of [
          `C:\\work\\repo\\bad\uD800.txt`,
          `C:\\work\\repo\\bad\uDC00\\file.txt`,
          `C:\\work\\repo\\bad\uDC00\uD800.txt`,
        ]) {
          const badEv = makeWinEvent(badPath);
          expect(verifyEventWorkspaceContainment(badEv, winWorkspace, winOpts), `${label} drift`).toEqual({
            allowed: false,
            reason: "workspace_drift",
            offendingPath: badPath,
          });
          expect(blocklist.checkEvent(badEv), `${label} blocklist`).toEqual({
            blocked: true,
            reason: "blocked_path",
          });
          expect(evaluateScope(badEv, winScope, winOpts).allowed, `${label} scope`).toBe(false);
        }

        const okPath = `C:\\work\\repo\\${validSurrogatePairSeg}`;
        const okEv = makeWinEvent(okPath);
        expect(verifyEventWorkspaceContainment(okEv, winWorkspace, winOpts), `${label} valid drift`).toEqual({
          allowed: true,
        });
        expect(blocklist.checkEvent(okEv), `${label} valid blocklist`).toEqual({ blocked: false });
        expect(evaluateScope(okEv, winScope, winOpts), `${label} valid scope`).toEqual({ allowed: true });
      }
    } finally {
      psOps!.shutdown();
    }
  });

  test("75. createWorkspaceDriftGuard with requirePinnedAliases fails closed on repointed aliases and leaks zero fds", () => {
    if (process.platform === "win32") {
      return;
    }
    const root = createFixtureDir();
    const realParent = join(root, "real-parent");
    const otherParent = join(root, "other-parent");
    const realProject = join(realParent, "project");
    const otherProject = join(otherParent, "project");
    const aliasParent = join(root, "alias-parent");
    const aliasProject = join(aliasParent, "project");
    mkdirSync(realProject, { recursive: true });
    mkdirSync(otherProject, { recursive: true });
    symlinkSync(otherParent, aliasParent, "dir");

    const canonicalProject = realpathSync(realProject);
    const openedFds = new Set<number>();
    const trackedFsOps: Partial<ScopeFsOps> = {
      openDirFdSync: (p) => {
        const fd = openSync(
          p,
          constants.O_RDONLY | (constants.O_DIRECTORY ?? 0) | (constants.O_NOFOLLOW ?? 0),
        );
        openedFds.add(fd);
        return fd;
      },
      fstatSync: (fd) => fstatSync(fd),
      closeSync: (fd) => {
        openedFds.delete(fd);
        closeSync(fd);
      },
    };

    const guard = createWorkspaceDriftGuard(canonicalProject, {
      workspaceAliases: [aliasProject],
      requirePinnedAliases: true,
      fsOps: trackedFsOps,
    });
    // Failing closed on mismatched required alias must NOT leak the opened directory fd.
    expect(openedFds.size).toBe(0);
    expect(guard.verifyBatch([])).toEqual({
      allowed: false,
      reason: "workspace_drift",
      offendingPath: aliasProject,
    });
    expect(
      guard.verifyEvent({
        id: "rel-ev",
        ts: 1,
        kind: "file_change",
        filePath: "safe.txt",
        changeType: "modify",
      }),
    ).toEqual({
      allowed: false,
      reason: "workspace_drift",
      offendingPath: aliasProject,
    });
    guard.close();
  });

  test("76. Win32 drift guard pins directory handle and identity, rejecting same-path replacements on both pathful and pathless messages", () => {
    const openHandles = new Set<number>();
    let nextHandle = 1;
    let repoIdentity: Win32FileIdentity = {
      volumeSerialNumber: 0x1a2b3c4d,
      fileIndexHigh: 0x00000001,
      fileIndexLow: 0x00000100,
    };
    const rootIdentity: Win32FileIdentity = {
      volumeSerialNumber: 0x1a2b3c4d,
      fileIndexHigh: 0x00000000,
      fileIndexLow: 0x00000005,
    };
    const workIdentity: Win32FileIdentity = {
      volumeSerialNumber: 0x1a2b3c4d,
      fileIndexHigh: 0x00000000,
      fileIndexLow: 0x00000050,
    };
    const handleMeta = new Map<number, { path: string; fileIdentity: Win32FileIdentity }>();

    const makeWin32Ops = (opts?: { omitRepoIdentity?: boolean }): Win32HandleTraversalOps => ({
      openRootDir(driveRoot) {
        if (driveRoot.toUpperCase() !== "C:\\") return { kind: "missing" };
        const h = nextHandle++;
        openHandles.add(h);
        handleMeta.set(h, { path: "C:\\", fileIdentity: rootIdentity });
        return { kind: "dir", handle: h, canonicalPath: "C:\\", fileIdentity: rootIdentity };
      },
      stepComponent(dirHandle, segment) {
        const meta = handleMeta.get(dirHandle as number);
        if (!meta || !openHandles.has(dirHandle as number)) {
          return { kind: "error", code: "INVALID_HANDLE" };
        }
        const segLower = segment.toLowerCase();
        if (meta.path === "C:\\" && segLower === "work") {
          const h = nextHandle++;
          openHandles.add(h);
          handleMeta.set(h, { path: "C:\\work", fileIdentity: workIdentity });
          return { kind: "dir", handle: h, canonicalName: "work", fileIdentity: workIdentity };
        }
        if (meta.path === "C:\\work" && segLower === "repo") {
          const h = nextHandle++;
          openHandles.add(h);
          const id = { ...repoIdentity };
          handleMeta.set(h, { path: "C:\\work\\repo", fileIdentity: id });
          return opts?.omitRepoIdentity
            ? { kind: "dir", handle: h, canonicalName: "repo" }
            : { kind: "dir", handle: h, canonicalName: "repo", fileIdentity: id };
        }
        if (meta.path === "C:\\work\\repo" && segLower === "src") {
          const h = nextHandle++;
          openHandles.add(h);
          const srcId: Win32FileIdentity = {
            volumeSerialNumber: repoIdentity.volumeSerialNumber,
            fileIndexHigh: 0,
            fileIndexLow: 0x200,
          };
          handleMeta.set(h, { path: "C:\\work\\repo\\src", fileIdentity: srcId });
          return { kind: "dir", handle: h, canonicalName: "src", fileIdentity: srcId };
        }
        if (meta.path === "C:\\work\\repo\\src" && segLower === "main.ts") {
          return { kind: "file", canonicalName: "main.ts" };
        }
        return { kind: "missing" };
      },
      closeHandle(handle) {
        openHandles.delete(handle as number);
        handleMeta.delete(handle as number);
      },
    });

    const pathfulAbs: RawAgentEvent = {
      id: "w-abs",
      ts: 1,
      kind: "file_change",
      filePath: "C:\\work\\repo\\src\\main.ts",
      changeType: "modify",
    };
    const pathfulRel: RawAgentEvent = {
      id: "w-rel",
      ts: 2,
      kind: "file_change",
      filePath: "src\\main.ts",
      changeType: "modify",
    };
    const pathlessMsg: RawAgentEvent = {
      id: "w-msg",
      ts: 3,
      kind: "message",
      role: "assistant",
      text: "synthetic win32 pathless message",
    };

    // 1. Missing fileIdentity fails closed and leaks zero handles.
    const noIdGuard = createWorkspaceDriftGuard("C:\\work\\repo", {
      platform: "win32",
      fsOps: { win32HandleOps: makeWin32Ops({ omitRepoIdentity: true }) },
    });
    expect(openHandles.size).toBe(0);
    expect(noIdGuard.verifyEvent(pathlessMsg)).toEqual({
      allowed: false,
      reason: "workspace_drift",
      offendingPath: "C:\\work\\repo",
    });
    noIdGuard.close();

    // 2. Mismatched caller-supplied workspaceIdentity fails closed and leaks zero handles.
    const ops = makeWin32Ops();
    const badLauncherIdGuard = createWorkspaceDriftGuard("C:\\work\\repo", {
      platform: "win32",
      fsOps: { win32HandleOps: ops },
      workspaceIdentity: { dev: 0x1a2b3c4d, ino: 0xdeadbeefn },
    });
    expect(openHandles.size).toBe(0);
    expect(badLauncherIdGuard.verifyEvent(pathfulAbs)).toEqual({
      allowed: false,
      reason: "workspace_drift",
      offendingPath: "C:\\work\\repo",
    });
    badLauncherIdGuard.close();

    // 3. Matching workspaceIdentity pins the directory handle (1 open handle) and admits events.
    const expectedIno =
      (BigInt(repoIdentity.fileIndexHigh) << 32n) | BigInt(repoIdentity.fileIndexLow);
    const guard = createWorkspaceDriftGuard("C:\\work\\repo", {
      platform: "win32",
      fsOps: { win32HandleOps: ops },
      workspaceIdentity: { dev: repoIdentity.volumeSerialNumber, ino: expectedIno },
    });
    try {
      expect(guard.canonicalWorkspaceRoot).toBe("C:\\work\\repo");
      expect(openHandles.size).toBe(1);
      expect(guard.verifyEvent(pathfulAbs)).toEqual({ allowed: true });
      expect(guard.verifyEvent(pathfulRel)).toEqual({ allowed: true });
      expect(guard.verifyEvent(pathlessMsg)).toEqual({ allowed: true });
      expect(guard.verifyBatch([pathlessMsg, pathfulAbs])).toEqual({ allowed: true });
      expect(guard.verifyBatch([])).toEqual({ allowed: true });
      // Transient verification walks must not leak handles; only the pinned workspace handle remains.
      expect(openHandles.size).toBe(1);

      // 4. Same-path replacement directory (different fileIndexLow at identical `C:\work\repo` path):
      // BOTH pathful AND pathless messages (and batches) MUST fail closed with workspace_drift!
      repoIdentity = {
        volumeSerialNumber: 0x1a2b3c4d,
        fileIndexHigh: 0x00000001,
        fileIndexLow: 0x00000999,
      };
      for (const ev of [pathfulAbs, pathfulRel, pathlessMsg]) {
        expect(guard.verifyEvent(ev)).toEqual({
          allowed: false,
          reason: "workspace_drift",
          offendingPath: "C:\\work\\repo",
        });
      }
      expect(guard.verifyBatch([pathlessMsg])).toEqual({
        allowed: false,
        reason: "workspace_drift",
        offendingPath: "C:\\work\\repo",
      });
      expect(guard.verifyBatch([])).toEqual({
        allowed: false,
        reason: "workspace_drift",
        offendingPath: "C:\\work\\repo",
      });

      // Volume serial change at same path also fails closed.
      repoIdentity = {
        volumeSerialNumber: 0x99887766,
        fileIndexHigh: 0x00000001,
        fileIndexLow: 0x00000100,
      };
      expect(guard.verifyEvent(pathlessMsg)).toEqual({
        allowed: false,
        reason: "workspace_drift",
        offendingPath: "C:\\work\\repo",
      });
    } finally {
      guard.close();
    }
    // close() releases the pinned handle and makes future calls fail closed.
    expect(openHandles.size).toBe(0);
    expect(guard.verifyEvent(pathlessMsg)).toEqual({
      allowed: false,
      reason: "workspace_drift",
      offendingPath: "C:\\work\\repo",
    });

    // 5. Native ABI backend (`createWin32HandleOpsFromNativeBackend`) extracts BY_HANDLE_FILE_INFORMATION
    // volumeSerialNumber / fileIndexHigh / fileIndexLow into fileIdentity for drift guard pinning.
    type NativeEntry = {
      attrs: number;
      finalPath: string;
      vol: number;
      idxHi: number;
      idxLo: number;
    };
    const nativeEntries = new Map<string, NativeEntry>([
      [
        "\\device\\harddiskvolume2\\",
        { attrs: WIN32_CONSTANTS.FILE_ATTRIBUTE_DIRECTORY, finalPath: "\\\\?\\C:\\", vol: 0x2222, idxHi: 0, idxLo: 5 },
      ],
      [
        "c:\\repo",
        { attrs: WIN32_CONSTANTS.FILE_ATTRIBUTE_DIRECTORY, finalPath: "\\\\?\\C:\\repo", vol: 0x2222, idxHi: 1, idxLo: 42 },
      ],
    ]);
    const nativeOpen = new Map<bigint, { key: string; entry: NativeEntry }>();
    let nativeNextH = 0x200n;
    let nativeNextAddr = 0x200000n;
    const nativeBufToAddr = new WeakMap<Uint8Array, bigint>();
    const nativeBackend: Win32NativeBackend = {
      pointerSize: 8,
      addressOf(buf) {
        let a = nativeBufToAddr.get(buf);
        if (a === undefined) {
          a = nativeNextAddr;
          nativeNextAddr += 0x1000n;
          nativeBufToAddr.set(buf, a);
        }
        return a;
      },
      queryDosDeviceW(devBuf, targetBuf, cch) {
        const dev = decodeUtf16Le(devBuf, 0, devBuf.byteLength - 2);
        if (dev !== "C:") return 0;
        const encoded = encodeUtf16LeWithNull("\\Device\\HarddiskVolume2");
        if (encoded.byteLength / 2 > cch) return 0;
        targetBuf.set(encoded, 0);
        return encoded.byteLength / 2;
      },
      getDriveTypeW() {
        return WIN32_CONSTANTS.DRIVE_FIXED;
      },
      ntOpenFile(outHandleBuf, _access, oaBuf, _iosb, _share, _options, refs) {
        const oaView = new DataView(oaBuf.buffer, oaBuf.byteOffset, oaBuf.byteLength);
        const rootH = oaView.getBigUint64(8, true);
        const usView = new DataView(refs.unicodeStringBuf.buffer, refs.unicodeStringBuf.byteOffset, refs.unicodeStringBuf.byteLength);
        const nameLen = usView.getUint16(0, true);
        const name = decodeUtf16Le(refs.nameUtf16Buf, 0, nameLen);
        let key: string;
        if (rootH === 0n) {
          key = name.toLowerCase();
        } else {
          const parent = nativeOpen.get(rootH);
          if (!parent) return WIN32_CONSTANTS.STATUS_OBJECT_PATH_INVALID;
          const base = parent.key === "\\device\\harddiskvolume2\\" ? "c:" : parent.key;
          key = `${base}\\${name.toLowerCase()}`;
        }
        const entry = nativeEntries.get(key);
        if (!entry) return WIN32_CONSTANTS.STATUS_OBJECT_NAME_NOT_FOUND;
        const h = nativeNextH;
        nativeNextH += 4n;
        nativeOpen.set(h, { key, entry: { ...entry } });
        new DataView(outHandleBuf.buffer, outHandleBuf.byteOffset, outHandleBuf.byteLength).setBigUint64(0, h, true);
        return WIN32_CONSTANTS.STATUS_SUCCESS;
      },
      getFileInformationByHandle(handle, buf) {
        const rec = nativeOpen.get(handle);
        if (!rec) return 0;
        const view = new DataView(buf.buffer, buf.byteOffset, buf.byteLength);
        view.setUint32(0, rec.entry.attrs, true);
        view.setUint32(28, rec.entry.vol, true);
        view.setUint32(44, rec.entry.idxHi, true);
        view.setUint32(48, rec.entry.idxLo, true);
        return 1;
      },
      deviceIoControlGetReparsePoint() {
        return 0;
      },
      getFinalPathNameByHandleW(handle, outBuf, cch) {
        const rec = nativeOpen.get(handle);
        if (!rec) return 0;
        if (rec.entry.finalPath.length >= cch) return rec.entry.finalPath.length + 1;
        outBuf.set(encodeUtf16LeWithNull(rec.entry.finalPath), 0);
        return rec.entry.finalPath.length;
      },
      closeHandle(handle) {
        nativeOpen.delete(handle);
      },
    };
    const nativeOps = createWin32HandleOpsFromNativeBackend(nativeBackend);
    const nativeGuard = createWorkspaceDriftGuard("C:\\repo", {
      platform: "win32",
      fsOps: { win32HandleOps: nativeOps },
    });
    try {
      expect(nativeOpen.size).toBe(1);
      expect(nativeGuard.verifyEvent(pathlessMsg)).toEqual({ allowed: true });
      // Replace C:\repo in place with a different fileIndexLow.
      nativeEntries.set("c:\\repo", {
        attrs: WIN32_CONSTANTS.FILE_ATTRIBUTE_DIRECTORY,
        finalPath: "\\\\?\\C:\\repo",
        vol: 0x2222,
        idxHi: 1,
        idxLo: 99,
      });
      expect(nativeGuard.verifyEvent(pathlessMsg)).toEqual({
        allowed: false,
        reason: "workspace_drift",
        offendingPath: "C:\\repo",
      });
    } finally {
      nativeGuard.close();
    }
    expect(nativeOpen.size).toBe(0);
  });

  test("77. POSIX drift guard holds an open directory fd, defeats simulated inode reuse via nlink===0, and releases fd on close()", () => {
    if (process.platform === "win32") {
      return;
    }

    // Part A: Real OS directory fd held open across delete+recreate and closed cleanly by close().
    const root = createFixtureDir();
    const projectDir = join(root, "pinned-project");
    mkdirSync(projectDir, { recursive: true });
    writeFileSync(join(projectDir, "a.txt"), "hello\n", "utf8");
    const canonicalProject = realpathSync(projectDir);

    const openedFds: number[] = [];
    const closedFds: number[] = [];
    const realTrackedFsOps: Partial<ScopeFsOps> = {
      openDirFdSync: (p) => {
        const fd = openSync(
          p,
          constants.O_RDONLY | (constants.O_DIRECTORY ?? 0) | (constants.O_NOFOLLOW ?? 0),
        );
        openedFds.push(fd);
        return fd;
      },
      fstatSync: (fd) => fstatSync(fd),
      closeSync: (fd) => {
        closedFds.push(fd);
        closeSync(fd);
      },
    };

    const pathlessMsg: RawAgentEvent = {
      id: "posix-fd-msg",
      ts: 1,
      kind: "message",
      role: "assistant",
      text: "synthetic posix message",
    };
    const pathfulEv: RawAgentEvent = {
      id: "posix-fd-fc",
      ts: 2,
      kind: "file_change",
      filePath: join(canonicalProject, "a.txt"),
      changeType: "modify",
    };

    const realGuard = createWorkspaceDriftGuard(canonicalProject, { fsOps: realTrackedFsOps });
    expect(openedFds.length).toBe(1);
    const heldFd = openedFds[0]!;
    expect(closedFds.length).toBe(0);
    expect(fstatSync(heldFd).isDirectory()).toBe(true);
    expect(realGuard.verifyEvent(pathfulEv)).toEqual({ allowed: true });
    expect(realGuard.verifyEvent(pathlessMsg)).toEqual({ allowed: true });

    // Remove the original directory while the guard holds heldFd open, then recreate a brand-new
    // directory at the exact same pathname. Because heldFd stays open, the OS cannot reuse the
    // unlinked inode and heldFd's nlink drops to 0.
    rmSync(projectDir, { recursive: true, force: true });
    mkdirSync(projectDir, { recursive: true });
    writeFileSync(join(projectDir, "a.txt"), "replaced\n", "utf8");
    expect(fstatSync(heldFd).nlink).toBe(0);
    expect(realGuard.verifyEvent(pathfulEv)).toEqual({
      allowed: false,
      reason: "workspace_drift",
      offendingPath: canonicalProject,
    });
    expect(realGuard.verifyEvent(pathlessMsg)).toEqual({
      allowed: false,
      reason: "workspace_drift",
      offendingPath: canonicalProject,
    });

    // close() releases the held fd (and is idempotent); fstatSync(heldFd) now throws EBADF.
    realGuard.close();
    realGuard.close();
    expect(closedFds).toEqual([heldFd]);
    expect(() => fstatSync(heldFd)).toThrow();
    expect(realGuard.verifyEvent(pathlessMsg)).toEqual({
      allowed: false,
      reason: "workspace_drift",
      offendingPath: canonicalProject,
    });

    // Part B: Simulated inode reuse — lstatSync returns the EXACT SAME (dev, ino) at the same
    // canonical path after replacement, while fstatSync(pinnedDirFd) reports nlink === 0.
    // The guard MUST detect the unlinked original directory and fail closed!
    let simulatedUnlinked = false;
    let simFdClosed = false;
    const SIM_FD = 9876;
    const SIM_ROOT = "/sim/workspace";
    const simFsOps: ScopeFsOps = {
      realpathSync: (p) => {
        if (p === "/" || p === "/sim" || p === SIM_ROOT || p === `${SIM_ROOT}/a.txt`) return p;
        throw Object.assign(new Error("ENOENT"), { code: "ENOENT" });
      },
      lstatSync: (p) => {
        if (p === SIM_ROOT || p === "/sim" || p === "/") {
          // Even after replacement, lstatSync returns the exact same (dev, ino) to simulate OS inode reuse!
          return {
            isSymbolicLink: () => false,
            isDirectory: () => true,
            dev: 42,
            ino: 1337,
            nlink: 2,
          };
        }
        if (p === `${SIM_ROOT}/a.txt`) {
          return {
            isSymbolicLink: () => false,
            isDirectory: () => false,
            dev: 42,
            ino: 1338,
            nlink: 1,
          };
        }
        return undefined;
      },
      readlinkSync: () => {
        throw new Error("no symlinks");
      },
      openDirFdSync: (p) => {
        if (p !== SIM_ROOT) throw new Error("unexpected open");
        return SIM_FD;
      },
      fstatSync: (fd) => {
        if (fd !== SIM_FD || simFdClosed) {
          throw Object.assign(new Error("EBADF"), { code: "EBADF" });
        }
        return {
          isSymbolicLink: () => false,
          isDirectory: () => true,
          dev: 42,
          ino: 1337,
          nlink: simulatedUnlinked ? 0 : 2,
        };
      },
      closeSync: (fd) => {
        if (fd === SIM_FD) simFdClosed = true;
      },
    };

    const simGuard = createWorkspaceDriftGuard(SIM_ROOT, { platform: "linux", fsOps: simFsOps });
    try {
      expect(
        simGuard.verifyEvent({
          id: "sim-fc",
          ts: 1,
          kind: "file_change",
          filePath: `${SIM_ROOT}/a.txt`,
          changeType: "modify",
        }),
      ).toEqual({ allowed: true });
      expect(simGuard.verifyEvent(pathlessMsg)).toEqual({ allowed: true });

      // Original directory is unlinked and replaced by a new directory that reuses (dev=42, ino=1337).
      simulatedUnlinked = true;
      expect(
        simGuard.verifyEvent({
          id: "sim-fc-after",
          ts: 2,
          kind: "file_change",
          filePath: `${SIM_ROOT}/a.txt`,
          changeType: "modify",
        }),
      ).toEqual({
        allowed: false,
        reason: "workspace_drift",
        offendingPath: SIM_ROOT,
      });
      expect(simGuard.verifyEvent(pathlessMsg)).toEqual({
        allowed: false,
        reason: "workspace_drift",
        offendingPath: SIM_ROOT,
      });
      expect(simGuard.verifyBatch([])).toEqual({
        allowed: false,
        reason: "workspace_drift",
        offendingPath: SIM_ROOT,
      });
    } finally {
      simGuard.close();
    }
    expect(simFdClosed).toBe(true);
  });

  test("78. PowerShell bridge rejects OS-returned malformed UTF-16 on return path and enforces strict throwOnInvalidBytes UTF-8", () => {
    // Part A: Static verification of WIN32_POWERSHELL_BRIDGE_SCRIPT return-path hardening.
    expect(WIN32_POWERSHELL_BRIDGE_SCRIPT).toContain("[System.Text.UTF8Encoding]::new($false, $true)");
    expect(WIN32_POWERSHELL_BRIDGE_SCRIPT).not.toContain("[System.Text.UTF8Encoding]::new($false)");

    const queryFpStart = WIN32_POWERSHELL_BRIDGE_SCRIPT.indexOf("private static string QueryFinalPath(");
    const queryFpEnd = WIN32_POWERSHELL_BRIDGE_SCRIPT.indexOf("private static uint OpenRelative(", queryFpStart);
    expect(queryFpStart).toBeGreaterThan(-1);
    expect(queryFpEnd).toBeGreaterThan(queryFpStart);
    const queryFpBody = WIN32_POWERSHELL_BRIDGE_SCRIPT.slice(queryFpStart, queryFpEnd);
    expect(queryFpBody).toContain("HasUnpairedSurrogate(");
    expect(queryFpBody).toContain("IndexOf('\\0')");

    const queryDosStart = WIN32_POWERSHELL_BRIDGE_SCRIPT.indexOf("private static int QueryFirstDosDeviceTarget(");
    const queryDosEnd = WIN32_POWERSHELL_BRIDGE_SCRIPT.indexOf("private static int ValidateLocalDrive(", queryDosStart);
    expect(queryDosStart).toBeGreaterThan(-1);
    expect(queryDosEnd).toBeGreaterThan(queryDosStart);
    const queryDosBody = WIN32_POWERSHELL_BRIDGE_SCRIPT.slice(queryDosStart, queryDosEnd);
    expect(queryDosBody).toContain("HasUnpairedSurrogate(target)");

    expect(WIN32_POWERSHELL_BRIDGE_SCRIPT).toContain("BRIDGE_ENCODING_ERROR");
    expect(WIN32_POWERSHELL_BRIDGE_SCRIPT).toContain('{"volumeSerialNumber",');
    expect(WIN32_POWERSHELL_BRIDGE_SCRIPT).toContain('{"fileIndexHigh",');
    expect(WIN32_POWERSHELL_BRIDGE_SCRIPT).toContain('{"fileIndexLow",');

    // Part B: End-to-end sync-worker PowerShell backend exercising OS-returned malformed UTF-16
    // on stepComponent (finalPath, parentFinalPath, reparseBase64), openRootDir (finalPath), and
    // raw invalid UTF-8 bytes on stdout.
    const dir = createFixtureDir();
    const closedLogPath = join(dir, "closed-handles.jsonl");
    const bridgeChildPath = join(dir, "ps-return-malformed-child.cjs");

    const badReparseSubUtf16 = encodeUtf16LeWithNull("\\??\\C:\\work\\repo\\bad\uD800.txt");
    const badReparseSubBytes = badReparseSubUtf16.subarray(0, badReparseSubUtf16.byteLength - 2);
    const badReparseBuf = new Uint8Array(20 + badReparseSubBytes.byteLength);
    const badReparseView = new DataView(badReparseBuf.buffer);
    badReparseView.setUint32(0, WIN32_CONSTANTS.IO_REPARSE_TAG_SYMLINK, true);
    badReparseView.setUint16(4, 12 + badReparseSubBytes.byteLength, true);
    badReparseView.setUint16(8, 0, true);
    badReparseView.setUint16(10, badReparseSubBytes.byteLength, true);
    badReparseView.setUint32(16, 0, true);
    badReparseBuf.set(badReparseSubBytes, 20);
    const badReparseBase64 = Buffer.from(badReparseBuf).toString("base64");

    writeFileSync(
      bridgeChildPath,
      [
        'const fs = require("node:fs");',
        'const readline = require("node:readline");',
        `const closedLog = ${JSON.stringify(closedLogPath)};`,
        `const badReparseB64 = ${JSON.stringify(badReparseBase64)};`,
        'process.stdout.write(JSON.stringify({ ready: true }) + "\\n", "utf8");',
        'const rl = readline.createInterface({ input: process.stdin });',
        'rl.on("line", (line) => {',
        '  if (!line.trim()) return;',
        '  const req = JSON.parse(line);',
        '  if (req.op === "openRoot") {',
        '    if (req.ntPath === "\\\\??\\\\D:\\\\") {',
        '      process.stdout.write(JSON.stringify({ id: req.id, ok: true, kind: "dir", handle: 99, finalPath: "\\\\\\\\?\\\\D:\\\\bad\\uD800" }) + "\\n", "utf8");',
        '      return;',
        '    }',
        '    process.stdout.write(JSON.stringify({ id: req.id, ok: true, kind: "dir", handle: 1, finalPath: "\\\\\\\\?\\\\C:\\\\", volumeSerialNumber: 1001, fileIndexHigh: 0, fileIndexLow: 5 }) + "\\n", "utf8");',
        '    return;',
        '  }',
        '  if (req.op === "step") {',
        '    if (req.handle === 1 && req.segment === "work") {',
        '      process.stdout.write(JSON.stringify({ id: req.id, ok: true, kind: "dir", handle: 2, finalPath: "\\\\\\\\?\\\\C:\\\\work", volumeSerialNumber: 1001, fileIndexHigh: 0, fileIndexLow: 50 }) + "\\n", "utf8");',
        '      return;',
        '    }',
        '    if (req.handle === 2 && req.segment === "repo") {',
        '      process.stdout.write(JSON.stringify({ id: req.id, ok: true, kind: "dir", handle: 3, finalPath: "\\\\\\\\?\\\\C:\\\\work\\\\repo", volumeSerialNumber: 1001, fileIndexHigh: 0, fileIndexLow: 100 }) + "\\n", "utf8");',
        '      return;',
        '    }',
        '    if (req.handle === 3 && req.segment === "corrupt-final-escaped") {',
        '      process.stdout.write(JSON.stringify({ id: req.id, ok: true, kind: "file", finalPath: "\\\\\\\\?\\\\C:\\\\work\\\\repo\\\\bad\\uD800.txt" }) + "\\n", "utf8");',
        '      return;',
        '    }',
        '    if (req.handle === 3 && req.segment === "corrupt-final-rejected-in-cs") {',
        '      process.stdout.write(JSON.stringify({ id: req.id, ok: false, code: "GET_FINAL_PATH_FAILED" }) + "\\n", "utf8");',
        '      return;',
        '    }',
        '    if (req.handle === 3 && req.segment === "corrupt-parent-missing") {',
        '      process.stdout.write(JSON.stringify({ id: req.id, ok: false, status: 0xC0000034, parentFinalPath: "\\\\\\\\?\\\\C:\\\\work\\\\repo\\uDC00" }) + "\\n", "utf8");',
        '      return;',
        '    }',
        '    if (req.handle === 3 && req.segment === "corrupt-reparse-target") {',
        '      process.stdout.write(JSON.stringify({ id: req.id, ok: true, kind: "reparse", reparseBase64: badReparseB64, parentFinalPath: "\\\\\\\\?\\\\C:\\\\work\\\\repo" }) + "\\n", "utf8");',
        '      return;',
        '    }',
        '    if (req.handle === 3 && req.segment === "corrupt-raw-utf8") {',
        '      const prefix = JSON.stringify({ id: req.id, ok: true, kind: "file", finalPath: "\\\\\\\\?\\\\C:\\\\work\\\\repo\\\\X" }).split("X");',
        '      process.stdout.write(Buffer.concat([Buffer.from(prefix[0], "utf8"), Buffer.from([0xff, 0xfe]), Buffer.from(prefix[1] + "\\n", "utf8")]));',
        '      return;',
        '    }',
        '    if (req.handle === 3 && req.segment === "safe.txt") {',
        '      process.stdout.write(JSON.stringify({ id: req.id, ok: true, kind: "file", finalPath: "\\\\\\\\?\\\\C:\\\\work\\\\repo\\\\safe.txt" }) + "\\n", "utf8");',
        '      return;',
        '    }',
        '    process.stdout.write(JSON.stringify({ id: req.id, ok: false, status: 0xC0000034, parentFinalPath: "\\\\\\\\?\\\\C:\\\\work\\\\repo" }) + "\\n", "utf8");',
        '    return;',
        '  }',
        '  if (req.op === "close") {',
        '    fs.appendFileSync(closedLog, JSON.stringify({ handle: req.handle }) + "\\n");',
        '    process.stdout.write(JSON.stringify({ id: req.id, ok: true }) + "\\n", "utf8");',
        '  }',
        '});',
      ].join("\n"),
      "utf8",
    );

    const psOps = createSyncWorkerWin32HandleOps({
      executablePath: process.execPath,
      args: [bridgeChildPath],
      cwd: dir,
      initTimeoutMs: 5_000,
      callTimeoutMs: 2_000,
    });
    expect(psOps).toBeDefined();
    try {
      // 1. Malformed UTF-16 finalPath from openRootDir fails closed and closes handle 99.
      expect(psOps!.openRootDir("D:\\")).toEqual({ kind: "error", code: "NON_LOCAL_ROOT" });
      const closedIds = readFileSync(closedLogPath, "utf8")
        .trim()
        .split("\n")
        .filter(Boolean)
        .map((l) => (JSON.parse(l) as { handle: number }).handle);
      expect(closedIds).toContain(99);

      // 2. Direct stepComponent checks on PowerShell backend return paths.
      const rootRes = psOps!.openRootDir("C:\\");
      if (rootRes.kind !== "dir") throw new Error("expected C:\\ dir");
      expect(rootRes.fileIdentity).toEqual({ volumeSerialNumber: 1001, fileIndexHigh: 0, fileIndexLow: 5 });
      const workRes = psOps!.stepComponent(rootRes.handle, "work");
      if (workRes.kind !== "dir") throw new Error("expected work dir");
      const repoRes = psOps!.stepComponent(workRes.handle, "repo");
      if (repoRes.kind !== "dir") throw new Error("expected repo dir");
      expect(repoRes.fileIdentity).toEqual({ volumeSerialNumber: 1001, fileIndexHigh: 0, fileIndexLow: 100 });

      expect(psOps!.stepComponent(repoRes.handle, "corrupt-final-escaped")).toEqual({
        kind: "error",
        code: "INVALID_CANONICAL_NAME",
      });
      expect(psOps!.stepComponent(repoRes.handle, "corrupt-final-rejected-in-cs")).toEqual({
        kind: "error",
        code: "GET_FINAL_PATH_FAILED",
      });
      expect(psOps!.stepComponent(repoRes.handle, "corrupt-parent-missing")).toEqual({
        kind: "error",
        code: "ANCESTRY_CHANGED",
      });
      expect(psOps!.stepComponent(repoRes.handle, "corrupt-reparse-target")).toEqual({
        kind: "error",
        code: "MALFORMED_REPARSE_TARGET",
      });

      psOps!.closeHandle(repoRes.handle);
      psOps!.closeHandle(workRes.handle);
      psOps!.closeHandle(rootRes.handle);

      // 3. End-to-end Win32 drift guard + scope + blocklist on PowerShell backend reject OS-returned
      // malformed UTF-16 final paths fail-closed while admitting valid files.
      const winWorkspace = "C:\\work\\repo";
      const winOpts = { platform: "win32" as const, fsOps: { win32HandleOps: psOps! } };
      const winScope: StreamScope = {
        kind: "project",
        filter: { repoPath: winWorkspace },
        cutoff: { mode: "all" },
      };
      const blocklist = new PathSourceBlocklist({
        workspaceRoot: winWorkspace,
        platform: "win32",
        fsOps: { win32HandleOps: psOps! },
      });
      const psGuard = createWorkspaceDriftGuard(winWorkspace, winOpts);
      try {
        const makeEv = (filePath: string): RawAgentEvent => ({
          id: "ps-ret-ev",
          ts: 1,
          kind: "file_change",
          filePath,
          changeType: "modify",
        });

        expect(psGuard.verifyEvent(makeEv("C:\\work\\repo\\safe.txt"))).toEqual({ allowed: true });

        for (const corruptSeg of [
          "corrupt-final-escaped",
          "corrupt-final-rejected-in-cs",
          "corrupt-parent-missing",
          "corrupt-reparse-target",
        ]) {
          const p = `C:\\work\\repo\\${corruptSeg}`;
          const ev = makeEv(p);
          expect(psGuard.verifyEvent(ev), `guard reject ${corruptSeg}`).toEqual({
            allowed: false,
            reason: "workspace_drift",
            offendingPath: p,
          });
          expect(verifyEventWorkspaceContainment(ev, winWorkspace, winOpts), `stateless reject ${corruptSeg}`).toEqual({
            allowed: false,
            reason: "workspace_drift",
            offendingPath: p,
          });
          expect(evaluateScope(ev, winScope, winOpts).allowed, `scope reject ${corruptSeg}`).toBe(false);
          expect(blocklist.checkEvent(ev), `blocklist reject ${corruptSeg}`).toEqual({
            blocked: true,
            reason: "blocked_path",
          });
        }
      } finally {
        psGuard.close();
      }

      // 4. Raw invalid UTF-8 bytes from bridge stdout trigger fatal TextDecoder rejection
      // (`BRIDGE_PROTOCOL_ERROR`) rather than U+FFFD replacement.
      const r2 = psOps!.openRootDir("C:\\");
      if (r2.kind !== "dir") throw new Error("expected C:\\ dir");
      const w2 = psOps!.stepComponent(r2.handle, "work");
      if (w2.kind !== "dir") throw new Error("expected work dir");
      const rep2 = psOps!.stepComponent(w2.handle, "repo");
      if (rep2.kind !== "dir") throw new Error("expected repo dir");
      expect(psOps!.stepComponent(rep2.handle, "corrupt-raw-utf8")).toEqual({
        kind: "error",
        code: "BRIDGE_PROTOCOL_ERROR",
      });
    } finally {
      psOps!.shutdown();
    }
  });
});

describe("scope repoPath/sourcePath mismatch and adapter historical timestamp hardening", () => {
  test("in-scope sourcePath cannot admit chat from an out-of-scope repoPath (including with workspaceRoot)", () => {
    const ws = createFixtureDir();
    const allowedRepo = join(ws, "app");
    const otherRepo = join(ws, "other-repo");
    mkdirSync(allowedRepo, { recursive: true });
    mkdirSync(otherRepo, { recursive: true });
    const inScopeTranscript = join(allowedRepo, "session.jsonl");
    writeFileSync(inScopeTranscript, "");

    const absScope: StreamScope = {
      kind: "project",
      cutoff: { mode: "all" },
      filter: { repoPath: allowedRepo },
    };
    const relScope: StreamScope = {
      kind: "project",
      cutoff: { mode: "all" },
      filter: { repoPath: "app" },
    };

    const outOfScopeAbsEvent: RawAgentEvent = {
      id: "msg-out-repo-in-source-abs",
      ts: 1_000,
      kind: "message",
      role: "assistant",
      text: "Synthetic chat from other-repo",
      context: {
        repoPath: otherRepo,
        sourcePath: inScopeTranscript,
      },
    };
    const outOfScopeRelEvent: RawAgentEvent = {
      id: "msg-out-repo-in-source-rel",
      ts: 1_001,
      kind: "message",
      role: "assistant",
      text: "Synthetic chat from relative other-repo",
      context: {
        repoPath: "other-repo",
        sourcePath: inScopeTranscript,
      },
    };
    const inScopeBothEvent: RawAgentEvent = {
      id: "msg-both-in-scope",
      ts: 1_002,
      kind: "message",
      role: "assistant",
      text: "Synthetic chat inside app",
      context: {
        repoPath: allowedRepo,
        sourcePath: inScopeTranscript,
      },
    };

    expect(evaluateScope(outOfScopeAbsEvent, absScope, { workspaceRoot: ws })).toEqual({
      allowed: false,
      reason: "repo_mismatch",
    });
    expect(evaluateScope(outOfScopeRelEvent, relScope, { workspaceRoot: ws })).toEqual({
      allowed: false,
      reason: "repo_mismatch",
    });
    expect(evaluateScope(inScopeBothEvent, absScope, { workspaceRoot: ws })).toEqual({
      allowed: true,
    });

    const session = new SharedStreamSession({
      publisher: { kind: "custom" },
      scope: absScope,
      workspaceRoot: ws,
      clock: () => 2_000,
    });
    expect(session.ingest(outOfScopeAbsEvent)).toEqual({
      status: "dropped",
      reason: "repo_mismatch",
    });
    expect(sliceEventsForScope([outOfScopeAbsEvent, inScopeBothEvent], absScope, { workspaceRoot: ws })).toEqual([
      inScopeBothEvent,
    ]);
    expect(session.ingest(inScopeBothEvent).status).toBe("emitted");
  });

  test("ClaudeCodeAdapter.readHistory never fabricates Date.now() for omitted or malformed timestamps", async () => {
    const dir = createFixtureDir();
    const sessionFile = join(dir, "claude-history-ts.jsonl");
    const sinceTs = Date.UTC(2026, 5, 1, 12, 0, 0);
    const beforeTs = Date.UTC(2026, 5, 1, 11, 0, 0);
    const afterTs = Date.UTC(2026, 5, 1, 13, 0, 0);
    const displayClock = Date.UTC(2026, 5, 1, 14, 0, 0);

    const lines = [
      JSON.stringify({
        type: "assistant",
        uuid: "c-before",
        timestamp: new Date(beforeTs).toISOString(),
        message: { role: "assistant", content: "before cutoff" },
      }),
      JSON.stringify({
        type: "assistant",
        uuid: "c-after",
        timestamp: new Date(afterTs).toISOString(),
        message: { role: "assistant", content: "after cutoff" },
      }),
      JSON.stringify({
        type: "assistant",
        uuid: "c-omitted",
        message: { role: "assistant", content: "omitted timestamp" },
      }),
      JSON.stringify({
        type: "assistant",
        uuid: "c-bad-str",
        timestamp: "not-a-timestamp",
        message: { role: "assistant", content: "bad string timestamp" },
      }),
      JSON.stringify({
        type: "assistant",
        uuid: "c-bad-empty",
        timestamp: "",
        message: { role: "assistant", content: "empty string timestamp" },
      }),
      JSON.stringify({
        type: "assistant",
        uuid: "c-bad-null",
        timestamp: null,
        message: { role: "assistant", content: "null timestamp" },
      }),
      JSON.stringify({
        type: "assistant",
        uuid: "c-bad-oor",
        timestamp: 1e20,
        message: { role: "assistant", content: "out of range timestamp" },
      }),
    ];
    writeFileSync(sessionFile, `${lines.join("\n")}\n`, "utf8");

    const adapter = new ClaudeCodeAdapter({ projectsDir: dir });
    const desc = ClaudeCodeAdapter.descriptorForFile(sessionFile);
    const history = await adapter.readHistory(desc);
    expect(history.map((e) => e.id)).toEqual([
      "c-before:asst",
      "c-after:asst",
      "c-omitted:asst",
      "c-bad-str:asst",
      "c-bad-empty:asst",
      "c-bad-null:asst",
      "c-bad-oor:asst",
    ]);

    const omittedEv = history[2]!;
    expect(Number.isNaN(omittedEv.ts)).toBe(true);
    expect(omittedEv.tsOmitted).toBe(true);
    for (const badEv of history.slice(3)) {
      expect(Number.isNaN(badEv.ts)).toBe(true);
      expect(badEv.tsOmitted).toBeUndefined();
    }

    // Time-based cutoff (from_now): only c-after is admitted; omitted and all malformed are rejected.
    const fromNowSession = new SharedStreamSession({
      publisher: { kind: "claude", sessionId: desc.sessionId },
      scope: { kind: "session", cutoff: { mode: "from_now", sinceTs } },
      clock: () => displayClock,
    });
    const fromNowResults = history.map((ev) => fromNowSession.ingest(ev));
    expect(fromNowResults[0]).toEqual({ status: "dropped", reason: "before_cutoff" });
    expect(fromNowResults[1]?.status).toBe("emitted");
    expect(fromNowResults[2]).toEqual({ status: "dropped", reason: "before_cutoff" });
    for (const badRes of fromNowResults.slice(3)) {
      expect(badRes).toEqual({ status: "dropped", reason: "invalid_timestamp" });
    }
    expect(fromNowSession.getHostPreviewEvents().map((e) => e.id)).toEqual(["c-after:asst"]);

    const fromNowBatchSession = new SharedStreamSession({
      publisher: { kind: "claude", sessionId: desc.sessionId },
      scope: { kind: "session", cutoff: { mode: "from_now", sinceTs } },
      clock: () => displayClock,
    });
    fromNowBatchSession.ingestBatch(history);
    expect(fromNowBatchSession.getHostPreviewEvents().map((e) => e.id)).toEqual(["c-after:asst"]);

    // Unrestricted cutoff (all): valid + omitted pass (with clock display ts); explicitly malformed still drop.
    const allSession = new SharedStreamSession({
      publisher: { kind: "claude", sessionId: desc.sessionId },
      scope: { kind: "session", cutoff: { mode: "all" } },
      clock: () => displayClock,
    });
    allSession.ingestBatch(history);
    const allEvents = allSession.getHostPreviewEvents();
    expect(allEvents.map((e) => e.id)).toEqual(["c-before:asst", "c-after:asst", "c-omitted:asst"]);
    expect(allEvents[2]!.ts).toBe(displayClock);
    expect("tsOmitted" in allEvents[2]!).toBe(false);
  });

  test("CodexCliAdapter.readHistory never fabricates Date.now() for omitted or malformed timestamps", async () => {
    const dir = createFixtureDir();
    const rolloutFile = join(dir, "rollout-history-ts.jsonl");
    const sinceTs = Date.UTC(2026, 5, 1, 12, 0, 0);
    const beforeTs = Date.UTC(2026, 5, 1, 11, 0, 0);
    const afterTs = Date.UTC(2026, 5, 1, 13, 0, 0);
    const displayClock = Date.UTC(2026, 5, 1, 14, 0, 0);

    const lines = [
      JSON.stringify({
        type: "session_meta",
        timestamp: new Date(beforeTs).toISOString(),
        payload: { cwd: dir },
      }),
      JSON.stringify({
        type: "event_msg",
        timestamp: new Date(beforeTs).toISOString(),
        payload: { type: "agent_message", message: "before cutoff" },
      }),
      JSON.stringify({
        type: "event_msg",
        timestamp: new Date(afterTs).toISOString(),
        payload: { type: "agent_message", message: "after cutoff" },
      }),
      JSON.stringify({
        type: "event_msg",
        payload: { type: "agent_message", message: "omitted timestamp" },
      }),
      JSON.stringify({
        type: "event_msg",
        timestamp: "not-a-timestamp",
        payload: { type: "agent_message", message: "bad string timestamp" },
      }),
      JSON.stringify({
        type: "event_msg",
        timestamp: "",
        payload: { type: "agent_message", message: "empty string timestamp" },
      }),
      JSON.stringify({
        type: "event_msg",
        timestamp: null,
        payload: { type: "agent_message", message: "null timestamp" },
      }),
      JSON.stringify({
        type: "event_msg",
        timestamp: 1e20,
        payload: { type: "agent_message", message: "out of range timestamp" },
      }),
    ];
    // Omit trailing newline on the final record to exercise both readHistory parseLine branches.
    writeFileSync(rolloutFile, lines.join("\n"), "utf8");

    const adapter = new CodexCliAdapter({ sessionsDir: dir, pollIntervalMs: 25 });
    const desc = CodexCliAdapter.descriptorForFile(rolloutFile);
    const history = await adapter.readHistory(desc);
    expect(history).toHaveLength(7);

    const omittedEv = history[2]!;
    expect(Number.isNaN(omittedEv.ts)).toBe(true);
    expect(omittedEv.tsOmitted).toBe(true);
    for (const badEv of history.slice(3)) {
      expect(Number.isNaN(badEv.ts)).toBe(true);
      expect(badEv.tsOmitted).toBeUndefined();
    }

    // Time-based cutoff (from_now): only after-cutoff event is admitted.
    const fromNowSession = new SharedStreamSession({
      publisher: { kind: "codex", sessionId: desc.sessionId },
      scope: { kind: "session", cutoff: { mode: "from_now", sinceTs } },
      clock: () => displayClock,
    });
    const fromNowResults = history.map((ev) => fromNowSession.ingest(ev));
    expect(fromNowResults[0]).toEqual({ status: "dropped", reason: "before_cutoff" });
    expect(fromNowResults[1]?.status).toBe("emitted");
    expect(fromNowResults[2]).toEqual({ status: "dropped", reason: "before_cutoff" });
    for (const badRes of fromNowResults.slice(3)) {
      expect(badRes).toEqual({ status: "dropped", reason: "invalid_timestamp" });
    }
    expect(fromNowSession.getHostPreviewEvents().map((e) => e.payload.text)).toEqual(["after cutoff"]);

    // Unrestricted cutoff (all): valid + omitted pass; explicitly malformed still drop.
    const allSession = new SharedStreamSession({
      publisher: { kind: "codex", sessionId: desc.sessionId },
      scope: { kind: "session", cutoff: { mode: "all" } },
      clock: () => displayClock,
    });
    allSession.ingestBatch(history);
    const allEvents = allSession.getHostPreviewEvents();
    expect(allEvents.map((e) => e.payload.text)).toEqual([
      "before cutoff",
      "after cutoff",
      "omitted timestamp",
    ]);
    expect(allEvents[2]!.ts).toBe(displayClock);
    expect("tsOmitted" in allEvents[2]!).toBe(false);
  });

  test("AntigravityTranscriptAdapter.readHistory never fabricates Date.now() for omitted or malformed timestamps", async () => {
    const dir = createFixtureDir();
    const transcriptFile = join(dir, "agy-history-ts.jsonl");
    const sinceTs = Date.UTC(2026, 5, 1, 12, 0, 0);
    const beforeTs = Date.UTC(2026, 5, 1, 11, 0, 0);
    const afterTs = Date.UTC(2026, 5, 1, 13, 0, 0);
    const displayClock = Date.UTC(2026, 5, 1, 14, 0, 0);

    const lines = [
      JSON.stringify({
        type: "PLANNER_RESPONSE",
        step_index: 1,
        created_at: new Date(beforeTs).toISOString(),
        content: "before cutoff",
      }),
      JSON.stringify({
        type: "PLANNER_RESPONSE",
        step_index: 2,
        created_at: new Date(afterTs).toISOString(),
        content: "after cutoff",
      }),
      JSON.stringify({
        type: "PLANNER_RESPONSE",
        step_index: 3,
        content: "omitted timestamp",
      }),
      JSON.stringify({
        type: "PLANNER_RESPONSE",
        step_index: 4,
        created_at: "not-a-timestamp",
        content: "bad string timestamp",
      }),
      JSON.stringify({
        type: "PLANNER_RESPONSE",
        step_index: 5,
        created_at: "",
        content: "empty string timestamp",
      }),
      JSON.stringify({
        type: "PLANNER_RESPONSE",
        step_index: 6,
        created_at: null,
        content: "null timestamp",
      }),
      JSON.stringify({
        type: "PLANNER_RESPONSE",
        step_index: 7,
        created_at: 1e20,
        content: "out of range timestamp",
      }),
    ];
    writeFileSync(transcriptFile, `${lines.join("\n")}\n`, "utf8");

    const adapter = new AntigravityTranscriptAdapter({ brainDir: dir });
    const desc = AntigravityTranscriptAdapter.descriptorForFile(transcriptFile);
    const history = await adapter.readHistory(desc);
    expect(history.map((e) => e.id)).toEqual([
      "agy-1-assistant",
      "agy-2-assistant",
      "agy-3-assistant",
      "agy-4-assistant",
      "agy-5-assistant",
      "agy-6-assistant",
      "agy-7-assistant",
    ]);

    const omittedEv = history[2]!;
    expect(Number.isNaN(omittedEv.ts)).toBe(true);
    expect(omittedEv.tsOmitted).toBe(true);
    for (const badEv of history.slice(3)) {
      expect(Number.isNaN(badEv.ts)).toBe(true);
      expect(badEv.tsOmitted).toBeUndefined();
    }

    // Time-based cutoff (from_now): only agy-2-assistant passes; omitted and all malformed are rejected.
    const fromNowSession = new SharedStreamSession({
      publisher: { kind: "custom", sessionId: desc.sessionId },
      scope: { kind: "session", cutoff: { mode: "from_now", sinceTs } },
      clock: () => displayClock,
    });
    const fromNowResults = history.map((ev) => fromNowSession.ingest(ev));
    expect(fromNowResults[0]).toEqual({ status: "dropped", reason: "before_cutoff" });
    expect(fromNowResults[1]?.status).toBe("emitted");
    expect(fromNowResults[2]).toEqual({ status: "dropped", reason: "before_cutoff" });
    for (const badRes of fromNowResults.slice(3)) {
      expect(badRes).toEqual({ status: "dropped", reason: "invalid_timestamp" });
    }
    expect(fromNowSession.getHostPreviewEvents().map((e) => e.id)).toEqual(["agy-2-assistant"]);

    // Unrestricted cutoff (all): valid + omitted pass; explicitly malformed still drop.
    const allSession = new SharedStreamSession({
      publisher: { kind: "custom", sessionId: desc.sessionId },
      scope: { kind: "session", cutoff: { mode: "all" } },
      clock: () => displayClock,
    });
    allSession.ingestBatch(history);
    const allEvents = allSession.getHostPreviewEvents();
    expect(allEvents.map((e) => e.id)).toEqual([
      "agy-1-assistant",
      "agy-2-assistant",
      "agy-3-assistant",
    ]);
    expect(allEvents[2]!.ts).toBe(displayClock);
    expect("tsOmitted" in allEvents[2]!).toBe(false);
  });

  test("Codex history malformed-timestamp record never suppresses or consumes a valid mirror in either direction", async () => {
    const dir = createFixtureDir();
    const sinceTs = Date.UTC(2026, 5, 1, 12, 0, 0);
    const validTs1 = Date.UTC(2026, 5, 1, 13, 0, 0);
    const validTs2 = Date.UTC(2026, 5, 1, 13, 1, 0);
    const validTs3 = Date.UTC(2026, 5, 1, 13, 2, 0);
    const validTs4 = Date.UTC(2026, 5, 1, 13, 3, 0);
    const displayClock = Date.UTC(2026, 5, 1, 14, 0, 0);

    // 1. event_msg (malformed) -> response_item (valid), for both user and assistant messages.
    const forwardFile = join(dir, "rollout-malformed-event-then-valid-response.jsonl");
    writeFileSync(
      forwardFile,
      `${[
        JSON.stringify({ type: "session_meta", timestamp: new Date(validTs1).toISOString(), payload: { cwd: dir } }),
        JSON.stringify({
          type: "event_msg",
          timestamp: "not-a-timestamp",
          payload: { type: "user_message", message: "hello from user" },
        }),
        JSON.stringify({
          type: "response_item",
          timestamp: new Date(validTs1).toISOString(),
          payload: { type: "message", role: "user", content: [{ type: "input_text", text: "hello from user" }] },
        }),
        JSON.stringify({
          type: "event_msg",
          timestamp: "",
          payload: { type: "agent_message", message: "hello from agent" },
        }),
        JSON.stringify({
          type: "response_item",
          timestamp: new Date(validTs2).toISOString(),
          payload: { type: "message", role: "assistant", content: [{ type: "output_text", text: "hello from agent" }] },
        }),
      ].join("\n")}\n`,
      "utf8",
    );

    const adapter = new CodexCliAdapter({ sessionsDir: dir, pollIntervalMs: 25 });
    const forwardDesc = CodexCliAdapter.descriptorForFile(forwardFile);
    const forwardHistory = await adapter.readHistory(forwardDesc);
    expect(forwardHistory).toHaveLength(4);
    expect(Number.isNaN(forwardHistory[0]!.ts)).toBe(true);
    expect(forwardHistory[0]!.tsOmitted).toBeUndefined();
    expect(forwardHistory[1]!.ts).toBe(validTs1);
    expect(Number.isNaN(forwardHistory[2]!.ts)).toBe(true);
    expect(forwardHistory[2]!.tsOmitted).toBeUndefined();
    expect(forwardHistory[3]!.ts).toBe(validTs2);

    for (const cutoff of [
      { mode: "from_now" as const, sinceTs },
      { mode: "time_window" as const, sinceTs, untilTs: displayClock },
      { mode: "all" as const },
    ]) {
      const session = new SharedStreamSession({
        publisher: { kind: "codex", sessionId: forwardDesc.sessionId },
        scope: { kind: "session", cutoff },
        clock: () => displayClock,
      });
      const results = forwardHistory.map((ev) => session.ingest(ev));
      expect(results[0]).toEqual({ status: "dropped", reason: "invalid_timestamp" });
      expect(results[1]?.status).toBe("emitted");
      expect(results[2]).toEqual({ status: "dropped", reason: "invalid_timestamp" });
      expect(results[3]?.status).toBe("emitted");
      const preview = session.getHostPreviewEvents();
      expect(preview.map((e) => ({ text: e.payload.text, ts: e.ts }))).toEqual([
        { text: "hello from user", ts: validTs1 },
        { text: "hello from agent", ts: validTs2 },
      ]);
    }

    // 2. Reverse direction: response_item (malformed) -> event_msg (valid), plus verifying a malformed
    //    record never consumes or overwrites an active pendingMirror from a valid record.
    const reverseFile = join(dir, "rollout-malformed-response-then-valid-event.jsonl");
    writeFileSync(
      reverseFile,
      `${[
        JSON.stringify({ type: "session_meta", timestamp: new Date(validTs1).toISOString(), payload: { cwd: dir } }),
        JSON.stringify({
          type: "response_item",
          timestamp: null,
          payload: { type: "message", role: "user", content: [{ type: "input_text", text: "reverse user" }] },
        }),
        JSON.stringify({
          type: "event_msg",
          timestamp: new Date(validTs1).toISOString(),
          payload: { type: "user_message", message: "reverse user" },
        }),
        JSON.stringify({
          type: "response_item",
          timestamp: 1e20,
          payload: { type: "message", role: "assistant", content: [{ type: "output_text", text: "reverse agent" }] },
        }),
        JSON.stringify({
          type: "event_msg",
          timestamp: new Date(validTs2).toISOString(),
          payload: { type: "agent_message", message: "reverse agent" },
        }),
        // Valid event_msg -> malformed response_item (must not consume pendingMirror) -> valid response_item (deduped).
        JSON.stringify({
          type: "event_msg",
          timestamp: new Date(validTs3).toISOString(),
          payload: { type: "user_message", message: "valid then corrupt mirror" },
        }),
        JSON.stringify({
          type: "response_item",
          timestamp: "bad-ts",
          payload: { type: "message", role: "user", content: [{ type: "input_text", text: "valid then corrupt mirror" }] },
        }),
        JSON.stringify({
          type: "response_item",
          timestamp: new Date(validTs3).toISOString(),
          payload: { type: "message", role: "user", content: [{ type: "input_text", text: "valid then corrupt mirror" }] },
        }),
        // Valid event_msg -> malformed unrelated event_msg (must not overwrite pendingMirror) -> valid response_item (deduped).
        JSON.stringify({
          type: "event_msg",
          timestamp: new Date(validTs4).toISOString(),
          payload: { type: "agent_message", message: "valid then corrupt unrelated" },
        }),
        JSON.stringify({
          type: "event_msg",
          timestamp: "bad-ts",
          payload: { type: "agent_message", message: "corrupt unrelated" },
        }),
        JSON.stringify({
          type: "response_item",
          timestamp: new Date(validTs4).toISOString(),
          payload: { type: "message", role: "assistant", content: [{ type: "output_text", text: "valid then corrupt unrelated" }] },
        }),
      ].join("\n")}\n`,
      "utf8",
    );

    const reverseDesc = CodexCliAdapter.descriptorForFile(reverseFile);
    const reverseHistory = await adapter.readHistory(reverseDesc);
    for (const cutoff of [
      { mode: "from_now" as const, sinceTs },
      { mode: "time_window" as const, sinceTs, untilTs: displayClock },
      { mode: "all" as const },
    ]) {
      const session = new SharedStreamSession({
        publisher: { kind: "codex", sessionId: reverseDesc.sessionId },
        scope: { kind: "session", cutoff },
        clock: () => displayClock,
      });
      session.ingestBatch(reverseHistory);
      const preview = session.getHostPreviewEvents();
      expect(preview.map((e) => ({ text: e.payload.text, ts: e.ts }))).toEqual([
        { text: "reverse user", ts: validTs1 },
        { text: "reverse agent", ts: validTs2 },
        { text: "valid then corrupt mirror", ts: validTs3 },
        { text: "valid then corrupt unrelated", ts: validTs4 },
      ]);
    }
  });

  test("Codex history omitted-timestamp mirror never suppresses a paired dated mirror while dated-first still dedupes undated mirrors", async () => {
    const dir = createFixtureDir();
    const sinceTs = Date.UTC(2026, 5, 1, 12, 0, 0);
    const validTs1 = Date.UTC(2026, 5, 1, 13, 0, 0);
    const validTs2 = Date.UTC(2026, 5, 1, 13, 1, 0);
    const validTs3 = Date.UTC(2026, 5, 1, 13, 2, 0);
    const validTs4 = Date.UTC(2026, 5, 1, 13, 3, 0);
    const displayClock = Date.UTC(2026, 5, 1, 14, 0, 0);

    // 1. Undated event_msg -> dated response_item (user & assistant) and undated response_item -> dated event_msg (user & assistant).
    const undatedThenDatedFile = join(dir, "rollout-undated-then-dated-mirrors.jsonl");
    writeFileSync(
      undatedThenDatedFile,
      `${[
        JSON.stringify({ type: "session_meta", timestamp: new Date(validTs1).toISOString(), payload: { cwd: dir } }),
        // event_msg (omitted) -> response_item (dated)
        JSON.stringify({
          type: "event_msg",
          payload: { type: "user_message", message: "undated event then dated response" },
        }),
        JSON.stringify({
          type: "response_item",
          timestamp: new Date(validTs1).toISOString(),
          payload: { type: "message", role: "user", content: [{ type: "input_text", text: "undated event then dated response" }] },
        }),
        JSON.stringify({
          type: "event_msg",
          payload: { type: "agent_message", message: "undated agent then dated response" },
        }),
        JSON.stringify({
          type: "response_item",
          timestamp: new Date(validTs2).toISOString(),
          payload: { type: "message", role: "assistant", content: [{ type: "output_text", text: "undated agent then dated response" }] },
        }),
        // response_item (omitted) -> event_msg (dated)
        JSON.stringify({
          type: "response_item",
          payload: { type: "message", role: "user", content: [{ type: "input_text", text: "undated response then dated event" }] },
        }),
        JSON.stringify({
          type: "event_msg",
          timestamp: new Date(validTs3).toISOString(),
          payload: { type: "user_message", message: "undated response then dated event" },
        }),
        JSON.stringify({
          type: "response_item",
          payload: { type: "message", role: "assistant", content: [{ type: "output_text", text: "undated response then dated agent" }] },
        }),
        JSON.stringify({
          type: "event_msg",
          timestamp: new Date(validTs4).toISOString(),
          payload: { type: "agent_message", message: "undated response then dated agent" },
        }),
      ].join("\n")}\n`,
      "utf8",
    );

    const adapter = new CodexCliAdapter({ sessionsDir: dir, pollIntervalMs: 25 });
    const undatedThenDatedDesc = CodexCliAdapter.descriptorForFile(undatedThenDatedFile);
    const undatedThenDatedHistory = await adapter.readHistory(undatedThenDatedDesc);
    expect(undatedThenDatedHistory).toHaveLength(8);
    expect(undatedThenDatedHistory[0]!.tsOmitted).toBe(true);
    expect(undatedThenDatedHistory[1]!.ts).toBe(validTs1);
    expect(undatedThenDatedHistory[2]!.tsOmitted).toBe(true);
    expect(undatedThenDatedHistory[3]!.ts).toBe(validTs2);
    expect(undatedThenDatedHistory[4]!.tsOmitted).toBe(true);
    expect(undatedThenDatedHistory[5]!.ts).toBe(validTs3);
    expect(undatedThenDatedHistory[6]!.tsOmitted).toBe(true);
    expect(undatedThenDatedHistory[7]!.ts).toBe(validTs4);

    // Under time-based cutoffs, every undated copy fails closed (before_cutoff) while every dated mirror survives!
    for (const cutoff of [
      { mode: "from_now" as const, sinceTs },
      { mode: "time_window" as const, sinceTs, untilTs: displayClock },
    ]) {
      const session = new SharedStreamSession({
        publisher: { kind: "codex", sessionId: undatedThenDatedDesc.sessionId },
        scope: { kind: "session", cutoff },
        clock: () => displayClock,
      });
      const results = undatedThenDatedHistory.map((ev) => session.ingest(ev));
      expect(results[0]).toEqual({ status: "dropped", reason: "before_cutoff" });
      expect(results[1]?.status).toBe("emitted");
      expect(results[2]).toEqual({ status: "dropped", reason: "before_cutoff" });
      expect(results[3]?.status).toBe("emitted");
      expect(results[4]).toEqual({ status: "dropped", reason: "before_cutoff" });
      expect(results[5]?.status).toBe("emitted");
      expect(results[6]).toEqual({ status: "dropped", reason: "before_cutoff" });
      expect(results[7]?.status).toBe("emitted");
      const preview = session.getHostPreviewEvents();
      expect(preview.map((e) => ({ text: e.payload.text, ts: e.ts }))).toEqual([
        { text: "undated event then dated response", ts: validTs1 },
        { text: "undated agent then dated response", ts: validTs2 },
        { text: "undated response then dated event", ts: validTs3 },
        { text: "undated response then dated agent", ts: validTs4 },
      ]);
    }

    // Under `all`, the dated copies are still preserved with their concrete timestamps.
    const allSession = new SharedStreamSession({
      publisher: { kind: "codex", sessionId: undatedThenDatedDesc.sessionId },
      scope: { kind: "session", cutoff: { mode: "all" } },
      clock: () => displayClock,
    });
    allSession.ingestBatch(undatedThenDatedHistory);
    const allDated = allSession
      .getHostPreviewEvents()
      .filter((e) => e.ts !== displayClock)
      .map((e) => ({ text: e.payload.text, ts: e.ts }));
    expect(allDated).toEqual([
      { text: "undated event then dated response", ts: validTs1 },
      { text: "undated agent then dated response", ts: validTs2 },
      { text: "undated response then dated event", ts: validTs3 },
      { text: "undated response then dated agent", ts: validTs4 },
    ]);

    // 2. Dated-first suppresses undated-second; undated-first suppresses undated-second; repeats stay aligned.
    const dedupFile = join(dir, "rollout-dated-first-and-undated-dedup.jsonl");
    writeFileSync(
      dedupFile,
      `${[
        JSON.stringify({ type: "session_meta", timestamp: new Date(validTs1).toISOString(), payload: { cwd: dir } }),
        // Dated event_msg -> undated response_item (undated duplicate suppressed)
        JSON.stringify({
          type: "event_msg",
          timestamp: new Date(validTs1).toISOString(),
          payload: { type: "user_message", message: "dated event then undated response" },
        }),
        JSON.stringify({
          type: "response_item",
          payload: { type: "message", role: "user", content: [{ type: "input_text", text: "dated event then undated response" }] },
        }),
        // Dated response_item -> undated event_msg (undated duplicate suppressed)
        JSON.stringify({
          type: "response_item",
          timestamp: new Date(validTs2).toISOString(),
          payload: { type: "message", role: "assistant", content: [{ type: "output_text", text: "dated response then undated event" }] },
        }),
        JSON.stringify({
          type: "event_msg",
          payload: { type: "agent_message", message: "dated response then undated event" },
        }),
        // Undated event_msg -> undated response_item (second undated suppressed)
        JSON.stringify({
          type: "event_msg",
          payload: { type: "user_message", message: "both undated" },
        }),
        JSON.stringify({
          type: "response_item",
          payload: { type: "message", role: "user", content: [{ type: "input_text", text: "both undated" }] },
        }),
        // Repeated text across turns: undated+dated turn 1 followed by dated+dated turn 2
        JSON.stringify({
          type: "event_msg",
          payload: { type: "user_message", message: "yes" },
        }),
        JSON.stringify({
          type: "response_item",
          timestamp: new Date(validTs3).toISOString(),
          payload: { type: "message", role: "user", content: [{ type: "input_text", text: "yes" }] },
        }),
        JSON.stringify({
          type: "event_msg",
          timestamp: new Date(validTs4).toISOString(),
          payload: { type: "user_message", message: "yes" },
        }),
        JSON.stringify({
          type: "response_item",
          timestamp: new Date(validTs4).toISOString(),
          payload: { type: "message", role: "user", content: [{ type: "input_text", text: "yes" }] },
        }),
      ].join("\n")}\n`,
      "utf8",
    );

    const dedupDesc = CodexCliAdapter.descriptorForFile(dedupFile);
    const dedupHistory = await adapter.readHistory(dedupDesc);
    // Dated-first pairs emit once; undated+undated emits once; undated+dated emits both; second dated+dated emits once.
    expect(dedupHistory).toHaveLength(6);
    expect(dedupHistory.map((e) => (e.kind === "message" ? { text: e.text, ts: Number.isNaN(e.ts) ? "omitted" : e.ts } : null))).toEqual([
      { text: "dated event then undated response", ts: validTs1 },
      { text: "dated response then undated event", ts: validTs2 },
      { text: "both undated", ts: "omitted" },
      { text: "yes", ts: "omitted" },
      { text: "yes", ts: validTs3 },
      { text: "yes", ts: validTs4 },
    ]);

    for (const cutoff of [
      { mode: "from_now" as const, sinceTs },
      { mode: "time_window" as const, sinceTs, untilTs: displayClock },
    ]) {
      const session = new SharedStreamSession({
        publisher: { kind: "codex", sessionId: dedupDesc.sessionId },
        scope: { kind: "session", cutoff },
        clock: () => displayClock,
      });
      session.ingestBatch(dedupHistory);
      expect(session.getHostPreviewEvents().map((e) => ({ text: e.payload.text, ts: e.ts }))).toEqual([
        { text: "dated event then undated response", ts: validTs1 },
        { text: "dated response then undated event", ts: validTs2 },
        { text: "yes", ts: validTs3 },
        { text: "yes", ts: validTs4 },
      ]);
    }
  });

  test("Codex malformed or omitted-timestamp tool starts never suppress valid mirrored starts while preserving observed paths and blocklist checks", async () => {
    const root = createFixtureDir();
    const workspaceDir = join(root, "ws");
    const outsideDir = join(root, "outside");
    mkdirSync(workspaceDir, { recursive: true });
    mkdirSync(outsideDir, { recursive: true });

    const sinceTs = Date.UTC(2026, 5, 1, 12, 0, 0);
    const validTs1 = Date.UTC(2026, 5, 1, 13, 0, 0);
    const validTs2 = Date.UTC(2026, 5, 1, 13, 1, 0);
    const validTs3 = Date.UTC(2026, 5, 1, 13, 2, 0);
    const validTs4 = Date.UTC(2026, 5, 1, 13, 3, 0);
    const displayClock = Date.UTC(2026, 5, 1, 14, 0, 0);

    // 1. Malformed function_call -> valid exec_command_begin (same call_id & dir) -> duplicate valid exec_command_begin -> valid exec_command_end,
    //    plus reverse direction (malformed exec_command_begin -> valid function_call) and omitted-timestamp start -> dated start.
    const startRecoveryFile = join(root, "rollout-tool-start-recovery.jsonl");
    writeFileSync(
      startRecoveryFile,
      `${[
        JSON.stringify({ type: "session_meta", timestamp: new Date(validTs1).toISOString(), payload: { cwd: workspaceDir } }),
        // Call c1: malformed function_call -> valid exec_command_begin (same dir) -> duplicate valid exec_command_begin -> valid end
        JSON.stringify({
          type: "response_item",
          timestamp: "not-a-timestamp",
          payload: {
            type: "function_call",
            name: "shell",
            call_id: "c1",
            arguments: JSON.stringify({ command: ["ls", "-la"], workdir: workspaceDir }),
          },
        }),
        JSON.stringify({
          type: "event_msg",
          timestamp: new Date(validTs1).toISOString(),
          payload: { type: "exec_command_begin", call_id: "c1", command: ["ls", "-la"], cwd: workspaceDir },
        }),
        JSON.stringify({
          type: "event_msg",
          timestamp: new Date(validTs1).toISOString(),
          payload: { type: "exec_command_begin", call_id: "c1", command: ["ls", "-la"], cwd: workspaceDir },
        }),
        JSON.stringify({
          type: "event_msg",
          timestamp: new Date(validTs2).toISOString(),
          payload: { type: "exec_command_end", call_id: "c1", stdout: "README.md" },
        }),
        // Call c2: malformed exec_command_begin -> valid function_call (same dir) -> valid output
        JSON.stringify({
          type: "event_msg",
          timestamp: "",
          payload: { type: "exec_command_begin", call_id: "c2", command: ["pwd"], cwd: workspaceDir },
        }),
        JSON.stringify({
          type: "response_item",
          timestamp: new Date(validTs3).toISOString(),
          payload: {
            type: "function_call",
            name: "shell",
            call_id: "c2",
            arguments: JSON.stringify({ command: ["pwd"], workdir: workspaceDir }),
          },
        }),
        JSON.stringify({
          type: "response_item",
          timestamp: new Date(validTs4).toISOString(),
          payload: { type: "function_call_output", call_id: "c2", output: workspaceDir },
        }),
        // Call c3: omitted-timestamp function_call -> dated exec_command_begin (same dir) -> omitted duplicate (suppressed)
        JSON.stringify({
          type: "response_item",
          payload: {
            type: "function_call",
            name: "shell",
            call_id: "c3",
            arguments: JSON.stringify({ command: ["echo", "ok"], workdir: workspaceDir }),
          },
        }),
        JSON.stringify({
          type: "event_msg",
          timestamp: new Date(validTs4).toISOString(),
          payload: { type: "exec_command_begin", call_id: "c3", command: ["echo", "ok"], cwd: workspaceDir },
        }),
        JSON.stringify({
          type: "event_msg",
          payload: { type: "exec_command_begin", call_id: "c3", command: ["echo", "ok"], cwd: workspaceDir },
        }),
        // Call c4: dated function_call -> omitted exec_command_begin (same dir) -> omitted duplicate suppressed
        JSON.stringify({
          type: "response_item",
          timestamp: new Date(validTs4).toISOString(),
          payload: {
            type: "function_call",
            name: "shell",
            call_id: "c4",
            arguments: JSON.stringify({ command: ["true"], workdir: workspaceDir }),
          },
        }),
        JSON.stringify({
          type: "event_msg",
          payload: { type: "exec_command_begin", call_id: "c4", command: ["true"], cwd: workspaceDir },
        }),
      ].join("\n")}\n`,
      "utf8",
    );

    const adapter = new CodexCliAdapter({ sessionsDir: root, pollIntervalMs: 25 });
    const recoveryDesc = CodexCliAdapter.descriptorForFile(startRecoveryFile);
    const recoveryHistory = await adapter.readHistory(recoveryDesc);

    for (const cutoff of [
      { mode: "from_now" as const, sinceTs },
      { mode: "time_window" as const, sinceTs, untilTs: displayClock },
    ]) {
      const session = new SharedStreamSession({
        publisher: { kind: "codex", sessionId: recoveryDesc.sessionId },
        scope: { kind: "session", cutoff },
        clock: () => displayClock,
      });
      session.ingestBatch(recoveryHistory);
      const preview = session.getHostPreviewEvents();
      expect(
        preview.map((e) => (e.kind === "activity" ? { summary: e.payload.summary, ts: e.ts } : e.kind)),
      ).toEqual([
        { summary: "shell: ls -la", ts: validTs1 },
        { summary: "shell: ls -la (completed)", ts: validTs2 },
        { summary: "exec_command: pwd", ts: validTs3 },
        { summary: "exec_command: pwd (completed)", ts: validTs4 },
        { summary: "shell: echo ok", ts: validTs4 },
        { summary: "shell: true", ts: validTs4 },
      ]);
    }

    // Under `all`, malformed starts still drop (`invalid_timestamp`), while every valid start & completion emits,
    // and dated-first c4 suppresses its undated duplicate.
    const allRecoverySession = new SharedStreamSession({
      publisher: { kind: "codex", sessionId: recoveryDesc.sessionId },
      scope: { kind: "session", cutoff: { mode: "all" } },
      clock: () => displayClock,
    });
    const allResults = recoveryHistory.map((ev) => allRecoverySession.ingest(ev));
    expect(allResults[0]).toEqual({ status: "dropped", reason: "invalid_timestamp" });
    expect(allResults[1]?.status).toBe("emitted");
    const allSummaries = allRecoverySession
      .getHostPreviewEvents()
      .map((e) => (e.kind === "activity" ? { summary: e.payload.summary, ts: e.ts } : e.kind));
    expect(allSummaries).toContainEqual({ summary: "shell: ls -la", ts: validTs1 });
    expect(allSummaries).toContainEqual({ summary: "shell: ls -la (completed)", ts: validTs2 });
    expect(allSummaries).toContainEqual({ summary: "exec_command: pwd", ts: validTs3 });
    expect(allSummaries).toContainEqual({ summary: "exec_command: pwd (completed)", ts: validTs4 });
    expect(allSummaries).toContainEqual({ summary: "shell: echo ok", ts: validTs4 });
    expect(allSummaries.filter((e) => typeof e === "object" && e.summary === "shell: true")).toEqual([
      { summary: "shell: true", ts: validTs4 },
    ]);

    // 2. Security invariants: observed paths & blocklist checks from a malformed-timestamp first start
    //    are STILL enforced on the valid completion (outside dir, blocked .env file, blocked .ssh dir, and overflow cap).
    const securityFile = join(root, "rollout-malformed-start-security.jsonl");
    const overflowRecords = Array.from({ length: 70 }, (_, idx) =>
      JSON.stringify({
        type: "response_item",
        timestamp: "bad-ts",
        payload: {
          type: "function_call",
          name: "shell",
          call_id: "sec-overflow",
          arguments: JSON.stringify({ command: ["ls"], workdir: join(workspaceDir, `d${idx}`) }),
        },
      }),
    );
    writeFileSync(
      securityFile,
      `${[
        JSON.stringify({ type: "session_meta", timestamp: new Date(validTs1).toISOString(), payload: { cwd: workspaceDir } }),
        // Outside-workspace dir on malformed function_call, in-workspace dir on valid exec_command_begin & end.
        JSON.stringify({
          type: "response_item",
          timestamp: "bad-ts",
          payload: {
            type: "function_call",
            name: "shell",
            call_id: "sec-outside",
            arguments: JSON.stringify({ command: ["cat", "note.txt"], workdir: outsideDir }),
          },
        }),
        JSON.stringify({
          type: "event_msg",
          timestamp: new Date(validTs1).toISOString(),
          payload: { type: "exec_command_begin", call_id: "sec-outside", command: ["cat", "note.txt"], cwd: workspaceDir },
        }),
        JSON.stringify({
          type: "event_msg",
          timestamp: new Date(validTs2).toISOString(),
          payload: { type: "exec_command_end", call_id: "sec-outside", stdout: "foreign data" },
        }),
        // Blocked .env file path on malformed function_call (same dir), benign exec_command_begin & end.
        JSON.stringify({
          type: "response_item",
          timestamp: "bad-ts",
          payload: {
            type: "function_call",
            name: "read",
            call_id: "sec-env-file",
            arguments: JSON.stringify({ path: join(workspaceDir, ".env"), workdir: workspaceDir }),
          },
        }),
        JSON.stringify({
          type: "event_msg",
          timestamp: new Date(validTs1).toISOString(),
          payload: { type: "exec_command_begin", call_id: "sec-env-file", command: ["echo", "ok"], cwd: workspaceDir },
        }),
        JSON.stringify({
          type: "event_msg",
          timestamp: new Date(validTs2).toISOString(),
          payload: { type: "exec_command_end", call_id: "sec-env-file", stdout: "SYNTHETIC_SECRET_SHOULD_BLOCK" },
        }),
        // Blocked .ssh directory on malformed function_call, in-workspace dir on valid exec_command_begin & end.
        JSON.stringify({
          type: "response_item",
          timestamp: "bad-ts",
          payload: {
            type: "function_call",
            name: "shell",
            call_id: "sec-ssh-dir",
            arguments: JSON.stringify({ command: ["ls"], workdir: join(workspaceDir, ".ssh") }),
          },
        }),
        JSON.stringify({
          type: "event_msg",
          timestamp: new Date(validTs1).toISOString(),
          payload: { type: "exec_command_begin", call_id: "sec-ssh-dir", command: ["ls"], cwd: workspaceDir },
        }),
        JSON.stringify({
          type: "event_msg",
          timestamp: new Date(validTs2).toISOString(),
          payload: { type: "exec_command_end", call_id: "sec-ssh-dir", stdout: "id_ed25519" },
        }),
        // Overflow cap tripped by >64 malformed starts still fails closed on subsequent valid start & completion.
        ...overflowRecords,
        JSON.stringify({
          type: "event_msg",
          timestamp: new Date(validTs3).toISOString(),
          payload: { type: "exec_command_begin", call_id: "sec-overflow", command: ["ls"], cwd: workspaceDir },
        }),
        JSON.stringify({
          type: "event_msg",
          timestamp: new Date(validTs4).toISOString(),
          payload: { type: "exec_command_end", call_id: "sec-overflow", stdout: "overflowed" },
        }),
      ].join("\n")}\n`,
      "utf8",
    );

    const secDesc = CodexCliAdapter.descriptorForFile(securityFile);
    const secHistory = await adapter.readHistory(secDesc);
    const completions = secHistory.filter(
      (ev) => ev.kind === "tool_call" && ev.summary.endsWith("(completed)"),
    );
    expect(completions).toHaveLength(4);

    // sec-outside completion fails containment & repoPath scope because malformed start's outsideDir was preserved.
    const outsideCompletion = completions[0]!;
    expect([outsideCompletion.context?.repoPath, ...(outsideCompletion.context?.extraPaths ?? [])]).toContain(outsideDir);
    expect(verifyEventWorkspaceContainment(outsideCompletion, workspaceDir)).toMatchObject({
      allowed: false,
      reason: "workspace_drift",
      offendingPath: outsideDir,
    });
    expect(evaluateScope(outsideCompletion, { cutoff: { mode: "all" }, filter: { repoPath: workspaceDir } })).toEqual({
      allowed: false,
      reason: "repo_mismatch",
    });

    // sec-env-file completion carries the .env filePath from the malformed start and is blocked by PathSourceBlocklist.
    const envCompletion = completions[1]!;
    expect(envCompletion.kind === "tool_call" && envCompletion.filePath).toBe(join(workspaceDir, ".env"));
    const blocklist = new PathSourceBlocklist();
    expect(blocklist.checkEvent(envCompletion)).toEqual({ blocked: true, reason: "blocked_path" });

    // sec-ssh-dir completion carries the .ssh directory from the malformed start and is blocked by PathSourceBlocklist.
    const sshCompletion = completions[2]!;
    expect([sshCompletion.context?.repoPath, ...(sshCompletion.context?.extraPaths ?? [])]).toContain(
      join(workspaceDir, ".ssh"),
    );
    expect(blocklist.checkEvent(sshCompletion)).toEqual({ blocked: true, reason: "blocked_path" });

    // sec-overflow valid start & completion both carry observedPathsOverflowed = true and fail closed.
    const overflowValidStart = secHistory.at(-2)!;
    const overflowCompletion = completions[3]!;
    expect(overflowValidStart.ts).toBe(validTs3);
    expect(overflowValidStart.context?.observedPathsOverflowed).toBe(true);
    expect(overflowCompletion.context?.observedPathsOverflowed).toBe(true);
    expect(verifyEventWorkspaceContainment(overflowCompletion, workspaceDir)).toMatchObject({
      allowed: false,
      reason: "workspace_drift",
    });
    expect(blocklist.checkEvent(overflowCompletion)).toEqual({ blocked: true, reason: "blocked_path" });

    // End-to-end SharedStreamSession check with repoPath filter and raw stdout enabled: none of the 4 blocked/drifted completions leak!
    const secSession = new SharedStreamSession({
      publisher: { kind: "codex", sessionId: secDesc.sessionId },
      scope: { kind: "project", cutoff: { mode: "all" }, filter: { repoPath: workspaceDir } },
      disclosure: { includeRawStdout: true },
      workspaceRoot: workspaceDir,
      clock: () => displayClock,
    });
    secSession.ingestBatch(secHistory);
    const secPreview = secSession.getHostPreviewEvents();
    expect(secPreview.every((e) => !(e.kind === "activity" && e.payload.summary.endsWith("(completed)")))).toBe(true);
    expect(JSON.stringify(secPreview)).not.toContain("SYNTHETIC_SECRET_SHOULD_BLOCK");
    expect(JSON.stringify(secPreview)).not.toContain("foreign data");
    expect(JSON.stringify(secPreview)).not.toContain("id_ed25519");
    expect(JSON.stringify(secPreview)).not.toContain("overflowed");
  });

  test("T3ThreadAdapter.readHistory never fabricates Date.now() for undated/malformed items and rejects them under from_now and time_window", async () => {
    const now = Date.now();
    const beforeTs = now - 60_000;
    const sinceTs = now - 30_000;
    const afterTs = now - 10_000;
    const untilTs = now + 60_000;
    const displayClock = now + 5_000;

    const items: T3ThreadItem[] = [
      {
        itemId: "t3-before",
        position: 0,
        type: "assistant_message",
        status: "completed",
        text: "before cutoff",
        updatedAt: new Date(beforeTs).toISOString(),
      },
      {
        itemId: "t3-after",
        position: 1,
        type: "assistant_message",
        status: "completed",
        text: "inside cutoff",
        updatedAt: new Date(afterTs).toISOString(),
      },
      {
        itemId: "t3-omitted",
        position: 2,
        type: "assistant_message",
        status: "completed",
        text: "omitted updatedAt",
      },
      {
        itemId: "t3-bad-str",
        position: 3,
        type: "assistant_message",
        status: "completed",
        text: "bad string updatedAt",
        updatedAt: "not-a-timestamp",
      },
      {
        itemId: "t3-bad-empty",
        position: 4,
        type: "assistant_message",
        status: "completed",
        text: "empty string updatedAt",
        updatedAt: "",
      },
      {
        itemId: "t3-bad-null",
        position: 5,
        type: "assistant_message",
        status: "completed",
        text: "null updatedAt",
        updatedAt: null as unknown as string,
      },
    ];

    const fetcher: T3ThreadFetcher = async ({ afterPosition = -1 }) => {
      const delta = items.filter((item) => item.position > afterPosition);
      return {
        threadId: "thread:synthetic-history-ts",
        items: delta,
        hasMore: false,
        nextPosition: delta.at(-1)?.position ?? null,
      };
    };

    const adapter = new T3ThreadAdapter({
      threadId: "thread:synthetic-history-ts",
      pollIntervalMs: 10,
      fetcher,
    });
    const [desc] = await adapter.discoverSessions();
    const history = await adapter.readHistory(desc!);

    expect(history.map((e) => e.id)).toEqual([
      "t3-before",
      "t3-after",
      "t3-omitted",
      "t3-bad-str",
      "t3-bad-empty",
      "t3-bad-null",
    ]);
    expect(history[0]!.ts).toBe(beforeTs);
    expect(history[1]!.ts).toBe(afterTs);

    const omittedEv = history[2]!;
    expect(Number.isNaN(omittedEv.ts)).toBe(true);
    expect(omittedEv.tsOmitted).toBe(true);
    for (const badEv of history.slice(3)) {
      expect(Number.isNaN(badEv.ts)).toBe(true);
      expect(badEv.tsOmitted).toBeUndefined();
    }

    // from_now cutoff: only t3-after is admitted; omitted fails closed (before_cutoff) and malformed drops (invalid_timestamp).
    const fromNowSession = new SharedStreamSession({
      publisher: { kind: "custom", sessionId: desc!.sessionId },
      scope: { kind: "session", cutoff: { mode: "from_now", sinceTs } },
      clock: () => displayClock,
    });
    const fromNowResults = history.map((ev) => fromNowSession.ingest(ev));
    expect(fromNowResults[0]).toEqual({ status: "dropped", reason: "before_cutoff" });
    expect(fromNowResults[1]?.status).toBe("emitted");
    expect(fromNowResults[2]).toEqual({ status: "dropped", reason: "before_cutoff" });
    for (const badRes of fromNowResults.slice(3)) {
      expect(badRes).toEqual({ status: "dropped", reason: "invalid_timestamp" });
    }
    expect(fromNowSession.getHostPreviewEvents().map((e) => e.id)).toEqual(["t3-after"]);

    // time_window cutoff (covering Date.now()): undated/malformed historical items STILL fail closed even though untilTs > Date.now().
    const windowSession = new SharedStreamSession({
      publisher: { kind: "custom", sessionId: desc!.sessionId },
      scope: { kind: "session", cutoff: { mode: "time_window", sinceTs, untilTs } },
      clock: () => displayClock,
    });
    const windowResults = history.map((ev) => windowSession.ingest(ev));
    expect(windowResults[0]).toEqual({ status: "dropped", reason: "before_cutoff" });
    expect(windowResults[1]?.status).toBe("emitted");
    expect(windowResults[2]).toEqual({ status: "dropped", reason: "before_cutoff" });
    for (const badRes of windowResults.slice(3)) {
      expect(badRes).toEqual({ status: "dropped", reason: "invalid_timestamp" });
    }
    expect(windowSession.getHostPreviewEvents().map((e) => e.id)).toEqual(["t3-after"]);

    const windowBatchSession = new SharedStreamSession({
      publisher: { kind: "custom", sessionId: desc!.sessionId },
      scope: { kind: "session", cutoff: { mode: "time_window", sinceTs, untilTs } },
      clock: () => displayClock,
    });
    windowBatchSession.ingestBatch(history);
    expect(windowBatchSession.getHostPreviewEvents().map((e) => e.id)).toEqual(["t3-after"]);

    // Unrestricted cutoff (all): valid + omitted pass (with display clock); explicitly malformed still drop.
    const allSession = new SharedStreamSession({
      publisher: { kind: "custom", sessionId: desc!.sessionId },
      scope: { kind: "session", cutoff: { mode: "all" } },
      clock: () => displayClock,
    });
    allSession.ingestBatch(history);
    const allEvents = allSession.getHostPreviewEvents();
    expect(allEvents.map((e) => e.id)).toEqual(["t3-before", "t3-after", "t3-omitted"]);
    expect(allEvents[2]!.ts).toBe(displayClock);
    expect("tsOmitted" in allEvents[2]!).toBe(false);
  });

  test("T3ThreadAdapter.watch rejects undated baseline items against sinceTs while streaming live items normally", async () => {
    const now = Date.now();
    const beforeTs = now - 60_000;
    const sinceTs = now - 30_000;
    const afterTs = now - 10_000;

    let items: T3ThreadItem[] = [
      {
        itemId: "hist-old",
        position: 0,
        type: "assistant_message",
        status: "completed",
        text: "old dated item",
        updatedAt: new Date(beforeTs).toISOString(),
      },
      {
        itemId: "hist-undated",
        position: 1,
        type: "assistant_message",
        status: "completed",
        text: "old undated item",
      },
      {
        itemId: "hist-malformed",
        position: 2,
        type: "assistant_message",
        status: "completed",
        text: "old malformed item",
        updatedAt: "invalid-date",
      },
      {
        itemId: "hist-recent",
        position: 3,
        type: "assistant_message",
        status: "completed",
        text: "recent dated item",
        updatedAt: new Date(afterTs).toISOString(),
      },
      {
        itemId: "hist-running-undated",
        position: 4,
        type: "assistant_message",
        status: "running",
        text: "in-flight draft",
      },
    ];

    const fetcher: T3ThreadFetcher = async ({ afterPosition = -1 }) => {
      const delta = items.filter((item) => item.position > afterPosition);
      return {
        threadId: "thread:synthetic-live-ts",
        items: delta,
        hasMore: false,
        nextPosition: delta.at(-1)?.position ?? null,
      };
    };

    const adapter = new T3ThreadAdapter({
      threadId: "thread:synthetic-live-ts",
      pollIntervalMs: 10,
      sinceTs,
      fetcher,
    });
    const [desc] = await adapter.discoverSessions();
    const received: RawAgentEvent[] = [];
    const stop = await adapter.watch(desc!, (ev) => received.push(ev));
    try {
      // Initial baseline poll must only emit the dated item >= sinceTs (never undated/malformed history items).
      expect(received.map((e) => e.id)).toEqual(["hist-recent"]);
      expect(received[0]!.ts).toBe(afterTs);

      // Status-only transition on the undated running item (identical text) must NOT re-emit.
      items = items.map((item) =>
        item.itemId === "hist-running-undated" ? { ...item, status: "completed" } : item,
      );
      await new Promise((r) => setTimeout(r, 35));
      expect(received.map((e) => e.id)).toEqual(["hist-recent"]);

      // Live new item without updatedAt streams normally with a finite live timestamp (and no tsOmitted).
      const beforeLive = Date.now();
      items = [
        ...items,
        {
          itemId: "live-undated",
          position: 5,
          type: "assistant_message",
          status: "completed",
          text: "fresh live message",
        },
      ];
      const deadline = Date.now() + 1500;
      while (received.length < 2 && Date.now() < deadline) {
        await new Promise((r) => setTimeout(r, 10));
      }
      expect(received.map((e) => e.id)).toEqual(["hist-recent", "live-undated"]);
      const liveEv = received[1]!;
      expect(Number.isFinite(liveEv.ts)).toBe(true);
      expect(liveEv.ts).toBeGreaterThanOrEqual(beforeLive);
      expect(liveEv.tsOmitted).toBeUndefined();
    } finally {
      stop();
    }
  });
});

describe("Astra re-review findings: Claude sidechain system exclusion, Win32 bridge pin retirement, bigint inodes, Win32 junction aliases, and POSIX root", () => {
  test("Claude sidechain system and developer messages never leak into expanded subagent logs", () => {
    const parser = new ClaudeSessionParser();
    const ws = createFixtureDir();
    const baseTs = "2026-12-07T12:00:00.000Z";

    const records = [
      {
        type: "system",
        uuid: "sc-sys-1",
        parentUuid: "parent-1",
        isSidechain: true,
        agentId: "sub-alpha",
        timestamp: baseTs,
        cwd: ws,
        message: { role: "system", content: "SYNTHETIC_SIDECHAIN_SYSTEM_SECRET_1" },
      },
      {
        type: "developer",
        uuid: "sc-dev-1",
        parentUuid: "parent-1",
        isSidechain: true,
        agentId: "sub-alpha",
        timestamp: baseTs,
        cwd: ws,
        message: { role: "developer", content: "SYNTHETIC_SIDECHAIN_DEV_SECRET_2" },
      },
      {
        type: "user",
        uuid: "sc-role-sys-1",
        parentUuid: "parent-1",
        isSidechain: true,
        agentId: "sub-alpha",
        timestamp: baseTs,
        cwd: ws,
        message: { role: "system", content: "SYNTHETIC_SIDECHAIN_ROLE_SYSTEM_SECRET_3" },
      },
      {
        type: "system",
        uuid: "sc-top-content-1",
        parentUuid: "parent-1",
        isSidechain: true,
        agentId: "sub-alpha",
        timestamp: baseTs,
        cwd: ws,
        content: "SYNTHETIC_SIDECHAIN_TOPLEVEL_SYSTEM_SECRET_4",
      },
      {
        type: "summary",
        uuid: "sum-role-msg-sys-1",
        timestamp: baseTs,
        cwd: ws,
        summary: "SYNTHETIC_SUMMARY_MSG_ROLE_SYSTEM_SECRET_5",
        message: { role: "system" },
      },
      {
        type: "summary",
        uuid: "sum-role-msg-dev-1",
        timestamp: baseTs,
        cwd: ws,
        summary: "SYNTHETIC_SUMMARY_MSG_ROLE_DEV_SECRET_6",
        message: { role: "developer" },
      },
      {
        type: "summary",
        uuid: "sum-role-top-sys-1",
        timestamp: baseTs,
        cwd: ws,
        role: "system",
        summary: "SYNTHETIC_SUMMARY_TOP_ROLE_SYSTEM_SECRET_7",
      },
      {
        type: "summary",
        uuid: "sum-role-top-dev-sidechain-1",
        parentUuid: "parent-1",
        isSidechain: true,
        agentId: "sub-alpha",
        timestamp: baseTs,
        cwd: ws,
        role: "developer",
        summary: "SYNTHETIC_SUMMARY_TOP_ROLE_DEV_SECRET_8",
      },
      {
        type: "summary",
        uuid: "sum-safe-1",
        timestamp: baseTs,
        cwd: ws,
        summary: "Safe user-facing goal summary",
      },
      {
        type: "assistant",
        uuid: "sc-safe-1",
        parentUuid: "parent-1",
        isSidechain: true,
        agentId: "sub-alpha",
        timestamp: baseTs,
        cwd: ws,
        message: { role: "assistant", content: "Safe subagent assistant reply" },
      },
    ];

    const parsed = records.flatMap((rec) => parser.parseLine(JSON.stringify(rec)));
    // System/developer sidechain & summary records MUST NOT be converted to subagent_event or goal_update.
    expect(parsed.filter((ev) => ev.kind === "subagent_event")).toHaveLength(1);
    expect(parsed.filter((ev) => ev.kind === "goal_update")).toHaveLength(1);
    expect(parsed.filter((ev) => ev.kind === "message" && (ev.role === "system" || ev.role === "developer"))).toHaveLength(8);

    const pipeline = new RedactionPipeline({ workspaceRoot: ws });
    for (const level of ["activity_plus_chat", "activity_only"] as const) {
      const disclosure = {
        ...DEFAULT_DISCLOSURE_CONFIG,
        level,
        includeSubagentLogs: true,
      };
      const projected: unknown[] = [];
      for (let i = 0; i < parsed.length; i += 1) {
        const res = pipeline.project(parsed[i]!, i + 1, disclosure, {
          expandedSubagentIds: new Set(["sub-alpha"]),
        });
        if (parsed[i]!.kind === "message") {
          expect(res).toEqual({ status: "dropped", reason: "blocked_source" });
        } else {
          expect(res.status).toBe("emitted");
          if (res.status === "emitted") projected.push(res.event);
        }
      }

      const session = new SharedStreamSession({
        publisher: { kind: "claude", sessionId: `sidechain-sys-test-${level}` },
        scope: { kind: "session", cutoff: { mode: "all" } },
        disclosure,
        workspaceRoot: ws,
      });
      session.ingestBatch(parsed);
      const streamEvents = session.getHostPreviewEvents();
      const serialized = JSON.stringify({ projected, streamEvents });
      expect(serialized).not.toContain("SYNTHETIC_SIDECHAIN_SYSTEM_SECRET_1");
      expect(serialized).not.toContain("SYNTHETIC_SIDECHAIN_DEV_SECRET_2");
      expect(serialized).not.toContain("SYNTHETIC_SIDECHAIN_ROLE_SYSTEM_SECRET_3");
      expect(serialized).not.toContain("SYNTHETIC_SIDECHAIN_TOPLEVEL_SYSTEM_SECRET_4");
      expect(serialized).not.toContain("SYNTHETIC_SUMMARY_MSG_ROLE_SYSTEM_SECRET_5");
      expect(serialized).not.toContain("SYNTHETIC_SUMMARY_MSG_ROLE_DEV_SECRET_6");
      expect(serialized).not.toContain("SYNTHETIC_SUMMARY_TOP_ROLE_SYSTEM_SECRET_7");
      expect(serialized).not.toContain("SYNTHETIC_SUMMARY_TOP_ROLE_DEV_SECRET_8");
      expect(streamEvents).toHaveLength(2);
      expect(streamEvents[0]!.kind).toBe("goal_update");
      expect(streamEvents[0]!.payload.goal).toBe("Safe user-facing goal summary");
      expect(streamEvents[1]!.kind).toBe("subagent_summary");
      expect(streamEvents[1]!.payload.transcript).toBe(
        level === "activity_plus_chat" ? "Safe subagent assistant reply" : undefined,
      );
    }
  });

  test("retired Win32 PowerShell sync-worker bridge generation permanently invalidates pinned directory guard", () => {
    const dir = createFixtureDir();
    const spawnCountPath = join(dir, "gen-count.txt");
    writeFileSync(spawnCountPath, "0", "utf8");
    const bridgeChildPath = join(dir, "retire-gen-child.cjs");
    writeFileSync(
      bridgeChildPath,
      [
        'const fs = require("node:fs");',
        'const readline = require("node:readline");',
        `const countPath = ${JSON.stringify(spawnCountPath)};`,
        'const gen = Number(fs.readFileSync(countPath, "utf8").trim() || "0") + 1;',
        'fs.writeFileSync(countPath, String(gen), "utf8");',
        'let nextHandle = 10;',
        'const handles = new Map();',
        'process.stdout.write(JSON.stringify({ ready: true }) + "\\n", "utf8");',
        'const rl = readline.createInterface({ input: process.stdin });',
        'rl.on("line", (line) => {',
        '  if (!line.trim()) return;',
        '  const req = JSON.parse(line);',
        '  if (req.op === "openRoot") {',
        '    const h = nextHandle++;',
        '    handles.set(h, "C:\\\\");',
        '    process.stdout.write(JSON.stringify({ id: req.id, ok: true, kind: "dir", handle: h, finalPath: "\\\\\\\\?\\\\C:\\\\", volumeSerialNumber: 2002, fileIndexHigh: 0, fileIndexLow: 5 }) + "\\n", "utf8");',
        '    return;',
        '  }',
        '  if (req.op === "step") {',
        '    const parent = handles.get(req.handle);',
        '    if (req.segment === "trigger-fatal") {',
        '      process.stdout.write(JSON.stringify({ id: req.id, ok: false, code: "BRIDGE_DEAD" }) + "\\n", "utf8");',
        '      return;',
        '    }',
        '    if (parent === "C:\\\\" && req.segment === "work") {',
        '      const h = nextHandle++;',
        '      handles.set(h, "C:\\\\work");',
        '      process.stdout.write(JSON.stringify({ id: req.id, ok: true, kind: "dir", handle: h, finalPath: "\\\\\\\\?\\\\C:\\\\work", volumeSerialNumber: 2002, fileIndexHigh: 0, fileIndexLow: 50 }) + "\\n", "utf8");',
        '      return;',
        '    }',
        '    if (parent === "C:\\\\work" && req.segment === "repo") {',
        '      const h = nextHandle++;',
        '      handles.set(h, "C:\\\\work\\\\repo");',
        '      process.stdout.write(JSON.stringify({ id: req.id, ok: true, kind: "dir", handle: h, finalPath: "\\\\\\\\?\\\\C:\\\\work\\\\repo", volumeSerialNumber: 2002, fileIndexHigh: 0, fileIndexLow: 100 }) + "\\n", "utf8");',
        '      return;',
        '    }',
        '    if (parent === "C:\\\\work\\\\repo" && req.segment === "safe.txt") {',
        '      process.stdout.write(JSON.stringify({ id: req.id, ok: true, kind: "file", finalPath: "\\\\\\\\?\\\\C:\\\\work\\\\repo\\\\safe.txt" }) + "\\n", "utf8");',
        '      return;',
        '    }',
        '    process.stdout.write(JSON.stringify({ id: req.id, ok: false, status: 0xC0000034, parentFinalPath: "\\\\\\\\?\\\\" + (parent || "C:\\\\") }) + "\\n", "utf8");',
        '    return;',
        '  }',
        '  if (req.op === "close") {',
        '    handles.delete(req.handle);',
        '    process.stdout.write(JSON.stringify({ id: req.id, ok: true }) + "\\n", "utf8");',
        '  }',
        '});',
      ].join("\n"),
      "utf8",
    );

    const psOps = createSyncWorkerWin32HandleOps({
      executablePath: process.execPath,
      args: [bridgeChildPath],
      cwd: dir,
      initTimeoutMs: 5_000,
      callTimeoutMs: 2_000,
    });
    expect(psOps).toBeDefined();

    const safeEv: RawAgentEvent = {
      id: "win-gen-safe",
      ts: 1,
      kind: "file_change",
      filePath: "C:\\work\\repo\\safe.txt",
      changeType: "modify",
    };
    const pathlessEv: RawAgentEvent = {
      id: "win-gen-msg",
      ts: 2,
      kind: "message",
      role: "assistant",
      text: "Synthetic pathless event",
    };

    try {
      const guard = createWorkspaceDriftGuard("C:\\work\\repo", {
        platform: "win32",
        fsOps: { win32HandleOps: psOps! },
      });
      try {
        expect(Number(readFileSync(spawnCountPath, "utf8").trim())).toBe(1);
        expect(guard.verifyEvent(safeEv)).toEqual({ allowed: true });
        expect(guard.verifyBatch([])).toEqual({ allowed: true });

        // Force bridge generation 1 to retire via a fatal response on an independent handle call.
        const probeRoot = psOps!.openRootDir("C:\\");
        if (probeRoot.kind !== "dir") throw new Error("expected C:\\ root");
        expect(psOps!.isHandleAlive!(probeRoot.handle)).toBe(true);
        const fatalRes = psOps!.stepComponent(probeRoot.handle, "trigger-fatal");
        expect(fatalRes).toEqual({ kind: "error", code: "BRIDGE_DEAD" });
        expect(psOps!.isHandleAlive!(probeRoot.handle)).toBe(false);

        // Even after a brand-new bridge generation 2 starts and serves identical paths & identities,
        // the guard that pinned its handle on retired generation 1 MUST fail closed permanently!
        const gen2Root = psOps!.openRootDir("C:\\");
        expect(gen2Root.kind).toBe("dir");
        if (gen2Root.kind === "dir") {
          psOps!.closeHandle(gen2Root.handle);
        }
        expect(Number(readFileSync(spawnCountPath, "utf8").trim())).toBe(2);

        for (let attempt = 0; attempt < 3; attempt += 1) {
          expect(guard.verifyEvent(safeEv)).toEqual({
            allowed: false,
            reason: "workspace_drift",
            offendingPath: "C:\\work\\repo",
          });
          expect(guard.verifyEvent(pathlessEv)).toEqual({
            allowed: false,
            reason: "workspace_drift",
            offendingPath: "C:\\work\\repo",
          });
          expect(guard.verifyBatch([])).toEqual({
            allowed: false,
            reason: "workspace_drift",
            offendingPath: "C:\\work\\repo",
          });
        }
      } finally {
        guard.close();
      }
    } finally {
      psOps!.shutdown();
    }
  });

  test("workspace identity comparisons preserve 64-bit bigint inode/fileIndex precision (2^53 vs 2^53+1) and reject unsafe JS numbers", () => {
    const INO_A = 9007199254740992n; // 2^53 (0x00200000_00000000)
    const INO_B = 9007199254740993n; // 2^53 + 1 (0x00200000_00000001)
    expect(Number(INO_A)).toBe(Number(INO_B)); // Demonstrates why JS Number loses precision here.

    // Part A: POSIX lossless bigint comparison + unsafe JS number rejection.
    let livePosixIno = INO_A;
    const posixFsOps: Partial<ScopeFsOps> = {
      realpathSync: (p) => p,
      lstatSync: (p) => {
        if (p === "/work/repo" || p === "/work" || p === "/") {
          return {
            isSymbolicLink: () => false,
            isDirectory: () => true,
            dev: 7n,
            ino: p === "/work/repo" ? livePosixIno : 1n,
            nlink: 2n,
          };
        }
        if (p === "/work/repo/file.ts") {
          return { isSymbolicLink: () => false, isDirectory: () => false, dev: 7n, ino: 42n, nlink: 1n };
        }
        return undefined;
      },
      readlinkSync: () => {
        throw new Error("not a symlink");
      },
      openDirFdSync: (p) => (p === "/work/repo" ? 101 : -1),
      fstatSync: () => ({
        isSymbolicLink: () => false,
        isDirectory: () => true,
        dev: 7n,
        ino: livePosixIno,
        nlink: 2n,
      }),
      closeSync: () => {},
    };
    const posixEv: RawAgentEvent = {
      id: "posix-64bit",
      ts: 1,
      kind: "file_change",
      filePath: "/work/repo/file.ts",
      changeType: "modify",
    };

    // Matching bigint 2^53 passes; distinct 2^53+1 and unsafe JS number 2^53 both fail closed.
    expect(
      verifyEventWorkspaceContainment(posixEv, "/work/repo", {
        platform: "linux",
        fsOps: posixFsOps,
        workspaceIdentity: { dev: 7n, ino: INO_A },
      }),
    ).toEqual({ allowed: true });
    expect(
      verifyEventWorkspaceContainment(posixEv, "/work/repo", {
        platform: "linux",
        fsOps: posixFsOps,
        workspaceIdentity: { dev: 7n, ino: INO_B },
      }),
    ).toEqual({ allowed: false, reason: "workspace_drift", offendingPath: "/work/repo" });
    expect(
      verifyEventWorkspaceContainment(posixEv, "/work/repo", {
        platform: "linux",
        fsOps: posixFsOps,
        workspaceIdentity: { dev: 7, ino: Number(INO_A) },
      }),
    ).toEqual({ allowed: false, reason: "workspace_drift", offendingPath: "/work/repo" });

    // Pinned POSIX guard rejects 2^53+1 at creation and rejects unsafe JS number at creation,
    // and detects live inode replacement from 2^53 to 2^53+1!
    const badPosixGuard = createWorkspaceDriftGuard("/work/repo", {
      platform: "linux",
      fsOps: posixFsOps,
      workspaceIdentity: { dev: 7n, ino: INO_B },
    });
    expect(badPosixGuard.verifyEvent(posixEv)).toEqual({
      allowed: false,
      reason: "workspace_drift",
      offendingPath: "/work/repo",
    });
    badPosixGuard.close();

    const unsafeNumPosixGuard = createWorkspaceDriftGuard("/work/repo", {
      platform: "linux",
      fsOps: posixFsOps,
      workspaceIdentity: { dev: 7, ino: Number(INO_A) },
    });
    expect(unsafeNumPosixGuard.verifyEvent(posixEv)).toEqual({
      allowed: false,
      reason: "workspace_drift",
      offendingPath: "/work/repo",
    });
    unsafeNumPosixGuard.close();

    const goodPosixGuard = createWorkspaceDriftGuard("/work/repo", {
      platform: "linux",
      fsOps: posixFsOps,
      workspaceIdentity: { dev: 7n, ino: INO_A },
    });
    try {
      expect(goodPosixGuard.verifyEvent(posixEv)).toEqual({ allowed: true });
      livePosixIno = INO_B;
      expect(goodPosixGuard.verifyEvent(posixEv)).toEqual({
        allowed: false,
        reason: "workspace_drift",
        offendingPath: "/work/repo",
      });
    } finally {
      goodPosixGuard.close();
    }

    // Part B: Win32 64-bit fileIndex (2^53 vs 2^53+1) + unsafe JS number rejection.
    const VOL_SERIAL = 0x1a2b3c4d;
    let liveWinFileIndexLow = 0x00000000;
    const winFileIndexHigh = 0x00200000; // 0x00200000 << 32 === 9007199254740992n (2^53)
    let nextH = 1;
    const handlePath = new Map<number, string>();
    const winOps: Win32HandleTraversalOps = {
      openRootDir(driveRoot) {
        if (driveRoot.toUpperCase() !== "C:\\") return { kind: "missing" };
        const h = nextH++;
        handlePath.set(h, "C:\\");
        return {
          kind: "dir",
          handle: h,
          canonicalPath: "C:\\",
          fileIdentity: { volumeSerialNumber: VOL_SERIAL, fileIndexHigh: 0, fileIndexLow: 5 },
        };
      },
      stepComponent(dirHandle, segment) {
        const parent = handlePath.get(dirHandle as number);
        if (!parent) return { kind: "error", code: "INVALID_HANDLE" };
        const low = segment.toLowerCase();
        if (parent === "C:\\" && low === "work") {
          const h = nextH++;
          handlePath.set(h, "C:\\work");
          return {
            kind: "dir",
            handle: h,
            canonicalName: "work",
            fileIdentity: { volumeSerialNumber: VOL_SERIAL, fileIndexHigh: 0, fileIndexLow: 50 },
          };
        }
        if (parent === "C:\\work" && low === "repo") {
          const h = nextH++;
          handlePath.set(h, "C:\\work\\repo");
          return {
            kind: "dir",
            handle: h,
            canonicalName: "repo",
            fileIdentity: {
              volumeSerialNumber: VOL_SERIAL,
              fileIndexHigh: winFileIndexHigh,
              fileIndexLow: liveWinFileIndexLow,
            },
          };
        }
        if (parent === "C:\\work\\repo" && low === "file.ts") {
          return { kind: "file", canonicalName: "file.ts" };
        }
        return { kind: "missing" };
      },
      closeHandle(handle) {
        handlePath.delete(handle as number);
      },
    };
    const winEv: RawAgentEvent = {
      id: "win-64bit",
      ts: 1,
      kind: "file_change",
      filePath: "C:\\work\\repo\\file.ts",
      changeType: "modify",
    };

    expect(
      verifyEventWorkspaceContainment(winEv, "C:\\work\\repo", {
        platform: "win32",
        fsOps: { win32HandleOps: winOps },
        workspaceIdentity: { dev: BigInt(VOL_SERIAL), ino: INO_A },
      }),
    ).toEqual({ allowed: true });
    expect(
      verifyEventWorkspaceContainment(winEv, "C:\\work\\repo", {
        platform: "win32",
        fsOps: { win32HandleOps: winOps },
        workspaceIdentity: { dev: BigInt(VOL_SERIAL), ino: INO_B },
      }),
    ).toEqual({ allowed: false, reason: "workspace_drift", offendingPath: "C:\\work\\repo" });
    // Unsafe JS number (2^53) MUST be rejected fail-closed instead of rounding fileIndex to Number!
    expect(
      verifyEventWorkspaceContainment(winEv, "C:\\work\\repo", {
        platform: "win32",
        fsOps: { win32HandleOps: winOps },
        workspaceIdentity: { dev: VOL_SERIAL, ino: Number(INO_A) },
      }),
    ).toEqual({ allowed: false, reason: "workspace_drift", offendingPath: "C:\\work\\repo" });

    const winGuard = createWorkspaceDriftGuard("C:\\work\\repo", {
      platform: "win32",
      fsOps: { win32HandleOps: winOps },
      workspaceIdentity: { dev: BigInt(VOL_SERIAL), ino: INO_A },
    });
    try {
      expect(winGuard.verifyEvent(winEv)).toEqual({ allowed: true });
      liveWinFileIndexLow = 0x00000001; // Replace directory with 2^53 + 1
      expect(winGuard.verifyEvent(winEv)).toEqual({
        allowed: false,
        reason: "workspace_drift",
        offendingPath: "C:\\work\\repo",
      });
    } finally {
      winGuard.close();
    }
  });

  test("verified Win32 junction alias admits contained descendants while symlink/junction and dot-dot escapes beneath it still trigger drift", () => {
    const VOL = 0x55aa55aa;
    let aliasTarget = "C:\\work\\repo";
    let nextH = 1;
    const handlePath = new Map<number, string>();
    const openHandles = new Set<number>();

    const dirId = (low: number): Win32FileIdentity => ({
      volumeSerialNumber: VOL,
      fileIndexHigh: 0,
      fileIndexLow: low,
    });

    const winOps: Win32HandleTraversalOps = {
      openRootDir(driveRoot) {
        if (driveRoot.toUpperCase() !== "C:\\") return { kind: "missing" };
        const h = nextH++;
        openHandles.add(h);
        handlePath.set(h, "C:\\");
        return { kind: "dir", handle: h, canonicalPath: "C:\\", fileIdentity: dirId(1) };
      },
      stepComponent(dirHandle, segment) {
        const parent = handlePath.get(dirHandle as number);
        if (!parent || !openHandles.has(dirHandle as number)) {
          return { kind: "error", code: "INVALID_HANDLE" };
        }
        const low = segment.toLowerCase();
        if (parent === "C:\\" && low === "alias") {
          return { kind: "reparse", target: aliasTarget };
        }
        if (parent === "C:\\" && low === "work") {
          const h = nextH++;
          openHandles.add(h);
          handlePath.set(h, "C:\\work");
          return { kind: "dir", handle: h, canonicalName: "work", fileIdentity: dirId(2) };
        }
        if (parent === "C:\\work" && low === "repo") {
          const h = nextH++;
          openHandles.add(h);
          handlePath.set(h, "C:\\work\\repo");
          return { kind: "dir", handle: h, canonicalName: "repo", fileIdentity: dirId(3) };
        }
        if (parent === "C:\\work\\repo" && low === "sub") {
          const h = nextH++;
          openHandles.add(h);
          handlePath.set(h, "C:\\work\\repo\\sub");
          return { kind: "dir", handle: h, canonicalName: "sub", fileIdentity: dirId(4) };
        }
        if (parent === "C:\\work\\repo\\sub" && low === "file.ts") {
          return { kind: "file", canonicalName: "file.ts" };
        }
        if (parent === "C:\\work\\repo" && low === "escape") {
          return { kind: "reparse", target: "C:\\outside" };
        }
        if (parent === "C:\\" && low === "outside") {
          const h = nextH++;
          openHandles.add(h);
          handlePath.set(h, "C:\\outside");
          return { kind: "dir", handle: h, canonicalName: "outside", fileIdentity: dirId(99) };
        }
        if (parent === "C:\\outside" && low === "secret.txt") {
          return { kind: "file", canonicalName: "secret.txt" };
        }
        return { kind: "missing" };
      },
      closeHandle(handle) {
        openHandles.delete(handle as number);
        handlePath.delete(handle as number);
      },
    };

    const makeEv = (filePath: string, repoPath?: string): RawAgentEvent => ({
      id: "win-alias-ev",
      ts: 1,
      kind: "file_change",
      filePath,
      changeType: "modify",
      context: repoPath ? { repoPath } : undefined,
    });

    // Guard constructed directly from the junction alias AND guard constructed from canonical + workspaceAliases.
    const aliasGuard = createWorkspaceDriftGuard("C:\\alias", {
      platform: "win32",
      fsOps: { win32HandleOps: winOps },
    });
    const canonicalGuard = createWorkspaceDriftGuard("C:\\work\\repo", {
      platform: "win32",
      workspaceAliases: ["C:\\alias"],
      requirePinnedAliases: true,
      fsOps: { win32HandleOps: winOps },
    });

    try {
      expect(aliasGuard.canonicalWorkspaceRoot).toBe("C:\\work\\repo");
      expect(aliasGuard.workspaceAliases).toEqual(["C:\\alias"]);
      expect(canonicalGuard.workspaceAliases).toEqual(["C:\\alias"]);

      // Valid paths under the verified Win32 junction alias (including alternate case & relative repoPath) are admitted.
      for (const ev of [
        makeEv("C:\\alias\\sub\\file.ts"),
        makeEv("c:\\ALIAS\\sub\\file.ts"),
        makeEv("C:\\alias\\sub\\new-uncreated.ts"),
        makeEv("sub\\file.ts", "C:\\alias"),
        makeEv("file.ts", "C:\\alias\\sub"),
      ]) {
        expect(aliasGuard.verifyEvent(ev)).toEqual({ allowed: true });
        expect(canonicalGuard.verifyEvent(ev)).toEqual({ allowed: true });
        expect(
          verifyEventWorkspaceContainment(ev, "C:\\work\\repo", {
            platform: "win32",
            workspaceAliases: ["C:\\alias"],
            fsOps: { win32HandleOps: winOps },
          }),
        ).toEqual({ allowed: true });
      }

      // Symlink/junction escape AND `..` escape beneath the verified alias MUST still trigger drift!
      for (const escapeEv of [
        makeEv("C:\\alias\\escape\\secret.txt"),
        makeEv("escape\\secret.txt", "C:\\alias"),
        makeEv("C:\\alias\\..\\outside\\secret.txt"),
        makeEv("..\\outside\\secret.txt", "C:\\alias"),
        makeEv("..\\..\\outside\\secret.txt", "C:\\alias\\sub"),
      ]) {
        expect(aliasGuard.verifyEvent(escapeEv).allowed).toBe(false);
        expect(canonicalGuard.verifyEvent(escapeEv).allowed).toBe(false);
        expect(
          verifyEventWorkspaceContainment(escapeEv, "C:\\work\\repo", {
            platform: "win32",
            workspaceAliases: ["C:\\alias"],
            fsOps: { win32HandleOps: winOps },
          }).allowed,
        ).toBe(false);
      }

      // Repointing the junction alias outside the canonical root causes subsequent checks to fail closed.
      aliasTarget = "C:\\outside";
      expect(aliasGuard.verifyEvent(makeEv("C:\\alias\\secret.txt"))).toEqual({
        allowed: false,
        reason: "workspace_drift",
        offendingPath: "C:\\alias",
      });
      expect(canonicalGuard.verifyEvent(makeEv("C:\\work\\repo\\sub\\file.ts"))).toEqual({
        allowed: false,
        reason: "workspace_drift",
        offendingPath: "C:\\alias",
      });
    } finally {
      aliasGuard.close();
      canonicalGuard.close();
    }
    // Zero handle leaks after closing both guards.
    expect(openHandles.size).toBe(0);
  });

  test("POSIX filesystem root `/` is accepted as its own alias without false workspace_drift while non-root workspaces still reject `/` as an alias", () => {
    const posixRootFsOps: Partial<ScopeFsOps> = {
      realpathSync: (p) => {
        if (p === "/" || p === "/work" || p === "/work/repo" || p === "/sub" || p === "/sub/file.ts") {
          return p;
        }
        throw Object.assign(new Error("ENOENT"), { code: "ENOENT" });
      },
      lstatSync: (p) => {
        if (p === "/" || p === "/work" || p === "/work/repo" || p === "/sub") {
          return { isSymbolicLink: () => false, isDirectory: () => true, dev: 1n, ino: p === "/" ? 2n : 20n, nlink: 2n };
        }
        if (p === "/sub/file.ts") {
          return { isSymbolicLink: () => false, isDirectory: () => false, dev: 1n, ino: 99n, nlink: 1n };
        }
        return undefined;
      },
      readlinkSync: () => {
        throw new Error("not a symlink");
      },
      openDirFdSync: (p) => (p === "/" ? 50 : p === "/work/repo" ? 51 : -1),
      fstatSync: (fd) => ({
        isSymbolicLink: () => false,
        isDirectory: () => true,
        dev: 1n,
        ino: fd === 50 ? 2n : 20n,
        nlink: 2n,
      }),
      closeSync: () => {},
    };

    const rootEv: RawAgentEvent = {
      id: "posix-root-ev",
      ts: 1,
      kind: "file_change",
      filePath: "/sub/file.ts",
      changeType: "modify",
    };

    // Synthetic POSIX root `/` with workspaceAliases: ["/"] and requirePinnedAliases: true (exact workspace_live path).
    const rootGuard = createWorkspaceDriftGuard("/", {
      platform: "linux",
      workspaceAliases: ["/"],
      workspaceIdentity: { dev: 1n, ino: 2n },
      requirePinnedAliases: true,
      fsOps: posixRootFsOps,
    });
    try {
      expect(rootGuard.canonicalWorkspaceRoot).toBe("/");
      expect(rootGuard.verifyBatch([])).toEqual({ allowed: true });
      expect(rootGuard.verifyEvent(rootEv)).toEqual({ allowed: true });
    } finally {
      rootGuard.close();
    }

    expect(
      verifyEventWorkspaceContainment(rootEv, "/", {
        platform: "linux",
        workspaceAliases: ["/"],
        workspaceIdentity: { dev: 1n, ino: 2n },
        requirePinnedAliases: true,
        fsOps: posixRootFsOps,
      }),
    ).toEqual({ allowed: true });

    // On real POSIX hosts, real `/` is also accepted with workspaceAliases: ["/"] and requirePinnedAliases: true.
    if (process.platform !== "win32") {
      const realRootGuard = createWorkspaceDriftGuard("/", {
        workspaceAliases: ["/"],
        requirePinnedAliases: true,
      });
      try {
        expect(realRootGuard.canonicalWorkspaceRoot).toBe("/");
        expect(realRootGuard.verifyBatch([])).toEqual({ allowed: true });
      } finally {
        realRootGuard.close();
      }
    }

    // Negative control: a non-root workspace `/work/repo` MUST still reject `/` as a required alias.
    const nonRootGuard = createWorkspaceDriftGuard("/work/repo", {
      platform: "linux",
      workspaceAliases: ["/"],
      requirePinnedAliases: true,
      fsOps: posixRootFsOps,
    });
    try {
      expect(nonRootGuard.verifyBatch([])).toEqual({
        allowed: false,
        reason: "workspace_drift",
        offendingPath: "/",
      });
    } finally {
      nonRootGuard.close();
    }
  });
});

function isProcessAlive(pid: number): boolean {
  try {
    process.kill(pid, 0);
    return true;
  } catch (err) {
    if ((err as NodeJS.ErrnoException)?.code === "ESRCH") {
      return false;
    }
    return true;
  }
}

async function waitForPidExit(pid: number, timeoutMs = 2_000): Promise<boolean> {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    if (!isProcessAlive(pid)) {
      return true;
    }
    await new Promise((r) => setTimeout(r, 20));
  }
  return !isProcessAlive(pid);
}

function existsSyncSafe(filePath: string): boolean {
  try {
    readFileSync(filePath);
    return true;
  } catch {
    return false;
  }
}
