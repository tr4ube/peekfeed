import { afterEach, describe, expect, test } from "bun:test";
import {
  appendFileSync, closeSync, existsSync, lstatSync, mkdirSync, mkdtempSync, openSync, readdirSync,
  readlinkSync, renameSync, rmSync, statSync, symlinkSync, unlinkSync, utimesSync, writeFileSync, writeSync,
} from "node:fs";
import { dirname, join } from "node:path";
import {
  AntigravitySessionParser,
  AntigravityTranscriptAdapter,
  sanitizeAntigravityUserContent,
} from "../src/adapters/antigravity.ts";
import { findSessionByBindNonce, isStructuredBindExecutionLine } from "../src/adapters/bind.ts";
import { discoverSessions } from "../src/adapters/discover.ts";
import { parseFsIdentity, toFsIdentityValue } from "../src/adapters/fs-identity.ts";
import { SourceLostError } from "../src/adapters/jsonl-tailer.ts";
import type { ProjectedStreamEvent, RawAgentEvent } from "../src/core/model.ts";
import { SharedStreamSession } from "../src/core/stream.ts";
import { loadEnvLiteralsFromDirectory } from "../src/security/env-masker.ts";

const fixtureDirs: string[] = [];
const dummySecret = "synthetic-demo-literal-117";

function createFixture(): string {
  const dir = mkdtempSync(join(import.meta.dir, ".antigravity-"));
  fixtureDirs.push(dir);
  return dir;
}

afterEach(() => {
  for (const dir of fixtureDirs.splice(0)) rmSync(dir, { recursive: true, force: true });
});

function jsonl(...records: unknown[]): string {
  return records.map((record) => JSON.stringify(record) + "\n").join("");
}

async function within<T>(promise: Promise<T>, ms: number): Promise<T> {
  let timeout: ReturnType<typeof setTimeout> | undefined;
  try {
    return await Promise.race([
      promise,
      new Promise<never>((_, reject) => {
        timeout = setTimeout(() => reject(new Error(`Transcript event did not arrive within ${ms}ms`)), ms);
      }),
    ]);
  } finally {
    clearTimeout(timeout);
  }
}

describe("AntigravitySessionParser", () => {
  test("extracts user requests while stripping nested harness blocks", () => {
    const content = [
      "Discard wrapper text",
      "<ADDITIONAL_METADATA>private metadata</ADDITIONAL_METADATA>",
      "<USER_REQUEST>  Please fix the parser.\r\n  \r\n\r\n",
      '<t3_context source="x > y">private <T3_CONTEXT>nested</T3_CONTEXT> tail</t3_context>',
      "<RULE priority='high'>private <CONTEXT_SUMMARY>context\ncontinued</CONTEXT_SUMMARY> tail</RULE>",
      "<SYSTEM-REMINDER>private reminder</SYSTEM-REMINDER>",
      "Keep the public output. </USER_REQUEST>",
      "<user_request> Include a test. </user_request>",
    ].join("\n");
    const parser = new AntigravitySessionParser();
    expect(parser.parseLine(JSON.stringify({
      type: "USER_INPUT", step_index: 3, created_at: "2026-01-02T03:04:05Z", content,
    }))).toEqual([{
      id: "agy-3-user",
      ts: Date.parse("2026-01-02T03:04:05Z"),
      kind: "message",
      role: "user",
      text: "Please fix the parser.\n\nKeep the public output.\n\nInclude a test.",
    }]);
    expect(sanitizeAntigravityUserContent("  Plain user text  ")).toBe("Plain user text");
    expect(sanitizeAntigravityUserContent("<USER_REQUEST></USER_REQUEST>internal suffix")).toBe("");
    expect(sanitizeAntigravityUserContent("<CONTEXT_SUMMARY><USER_REQUEST>hidden</USER_REQUEST></CONTEXT_SUMMARY>visible"))
      .toBe("visible");
  });

  test("cuts unclosed internal blocks to the end of the record", () => {
    const trailingBlocks = [
      "<ADDITIONAL_METADATA>private",
      "<CONTEXT_SUMMARY>private",
      '<t3_context foo="bar">private',
      "<RULE>private<RULE>nested</RULE>still private",
      "<system-reminder>private",
      '<rule foo="truncated',
      "<RULE><t3_context></RULE>private</t3_context>",
    ];
    for (const block of trailingBlocks) {
      expect(sanitizeAntigravityUserContent(`decoy <USER_REQUEST>Public ${block}</USER_REQUEST>`))
        .toBe("Public");
    }
    expect(sanitizeAntigravityUserContent("<USER_REQUEST>Public <RULE>private</RULE> message"))
      .toBe("Public  message");
  });

  test("strips bracketed <RULE[path]> blocks, <user_rules>, and <USER_SETTINGS_CHANGE>", () => {
    const bracketedRule = "<RULE[/tmp/workspace/AGENTS.md]>synthetic private rule</RULE[/tmp/workspace/AGENTS.md]>";
    expect(sanitizeAntigravityUserContent(`<USER_REQUEST>Before\n${bracketedRule}\nAfter</USER_REQUEST>`))
      .toBe("Before\n\nAfter");
    expect(sanitizeAntigravityUserContent(`${bracketedRule}Visible outside`))
      .toBe("Visible outside");
    expect(sanitizeAntigravityUserContent(`${bracketedRule}<USER_REQUEST>Visible inside</USER_REQUEST>`))
      .toBe("Visible inside");

    const wrapped = [
      `<user_rules>Intro\n${bracketedRule}\nOutro</user_rules>`,
      "<USER_REQUEST>Keep only this prompt.</USER_REQUEST>",
      "<USER_SETTINGS_CHANGE>The user changed model setting.</USER_SETTINGS_CHANGE>",
    ].join("\n");
    expect(sanitizeAntigravityUserContent(wrapped)).toBe("Keep only this prompt.");
    expect(sanitizeAntigravityUserContent("<user_rules>private rule wrapper</user_rules>Visible<USER_SETTINGS_CHANGE>private change</USER_SETTINGS_CHANGE>"))
      .toBe("Visible");

    const parser = new AntigravitySessionParser();
    const events = parser.parseLine(jsonl({
      type: "PLANNER_RESPONSE",
      step_index: 15,
      created_at: 5000,
      content: `Status ok.${bracketedRule}<user_rules>private</user_rules><USER_SETTINGS_CHANGE>private</USER_SETTINGS_CHANGE>`,
    }));
    expect(events).toEqual([{
      id: "agy-15-assistant",
      ts: 5000,
      kind: "message",
      role: "assistant",
      text: "Status ok.",
    }]);
  });

  test("fails closed on unclosed or truncated bracketed <RULE[path]> and wrapper tags", () => {
    const truncatedBlocks = [
      "<RULE[/tmp/workspace/AGENTS.md]>synthetic private rule",
      "<RULE[/tmp/workspace/AGENTS.md",
      "<RULE[/tmp/workspace/AGENTS.md]><t3_context></RULE[/tmp/workspace/AGENTS.md]>private</t3_context>",
      "<user_rules>synthetic private rule",
      "<USER_SETTINGS_CHANGE>synthetic setting change",
    ];
    for (const block of truncatedBlocks) {
      const inside = sanitizeAntigravityUserContent(`<USER_REQUEST>Public ${block}</USER_REQUEST>`);
      expect(inside).toBe("Public");
      expect(inside).not.toContain("synthetic");
      expect(inside).not.toContain("/tmp/workspace/AGENTS.md");

      const outside = sanitizeAntigravityUserContent(`Public ${block}`);
      expect(outside).toBe("Public");
      expect(outside).not.toContain("synthetic");
      expect(outside).not.toContain("/tmp/workspace/AGENTS.md");
    }
  });

  test("strips self-closing internal tags without swallowing subsequent visible text", () => {
    expect(sanitizeAntigravityUserContent("<runtime_info />Visible after runtime info"))
      .toBe("Visible after runtime info");
    expect(sanitizeAntigravityUserContent("<ADDITIONAL_METADATA/>Visible after metadata"))
      .toBe("Visible after metadata");
    expect(sanitizeAntigravityUserContent("<RULE[/tmp/x.md] />Visible after self-closing rule"))
      .toBe("Visible after self-closing rule");
    expect(sanitizeAntigravityUserContent(
      "<USER_REQUEST>Start <runtime_info /> mid <ADDITIONAL_METADATA/> end <RULE[/tmp/x.md] /> tail</USER_REQUEST>",
    )).toBe("Start  mid  end  tail");
    expect(sanitizeAntigravityUserContent(
      "<user_rules>hidden <runtime_info /> still hidden <RULE[/tmp/x.md] /></user_rules>Still visible",
    )).toBe("Still visible");
  });

  test("requires an exact matching closing tag for bracketed <RULE[...]> blocks", () => {
    expect(sanitizeAntigravityUserContent(
      "<RULE[/synthetic/a.md]>secret1</RULE[/synthetic/b.md]>secret2</RULE[/synthetic/a.md]>visible",
    )).toBe("visible");
    // A bare </RULE> must not close a bracketed opener.
    expect(sanitizeAntigravityUserContent("<RULE[/synthetic/a.md]>secret</RULE>still secret"))
      .toBe("");
    // A bare opener is still closed by a bare closer.
    expect(sanitizeAntigravityUserContent("<RULE>secret</RULE>visible")).toBe("visible");
  });

  test("does not end bracketed <RULE[...]> tags at '>' or '/>' inside the path", () => {
    expect(sanitizeAntigravityUserContent(
      "<RULE[/synthetic/dir/>name.md]>secret body</RULE[/synthetic/dir/>name.md]>visible",
    )).toBe("visible");
    expect(sanitizeAntigravityUserContent(
      "<RULE[/synthetic/dir/>name.md] />visible",
    )).toBe("visible");
    expect(sanitizeAntigravityUserContent("<RULE[/synthetic/a.md]>secret</RULE[/synthetic/a.md]>ok"))
      .toBe("ok");
  });

  test("maps delegated wakeups to subagent states and caps scrubbed summaries", () => {
    const parser = new AntigravitySessionParser();
    const [running] = parser.parseLine(jsonl({
      type: "PLANNER_RESPONSE", step_index: 6,
      tool_calls: [{ name: "mcp_t3-code_delegate_task", args: { taskId: "task-42", title: "Check parser" } }],
    }));
    for (const [status, expected] of [["completed", "done"], ["failed", "failed"], ["queued", "running"]]) {
      const events = parser.parseLine(jsonl({
        type: "USER_INPUT", step_index: 7,
        content: `<USER_REQUEST>Delegated task task-42 (Check parser) [${status}]: <RULE>private</RULE>${"x".repeat(290)}</USER_REQUEST>`,
      }), 1234);
      expect(events).toHaveLength(1);
      expect(events[0]).toMatchObject({
        kind: "subagent_event", ts: 1234, title: "Check parser", status: expected,
        summary: "x".repeat(280), parentEventId: expect.any(String),
      });
      if (running?.kind === "subagent_event" && events[0]?.kind === "subagent_event") {
        expect(events[0].childId).toBe(running.childId);
      } else {
        throw new Error("Expected both delegation events");
      }
    }
  });

  test("maps only selected planner fields to stable, structured events", () => {
    const parser = new AntigravitySessionParser();
    const line = jsonl({
      type: "PLANNER_RESPONSE", step_index: 12, created_at: 4000,
      thinking: "private reasoning",
      content: "Working on it.<system-reminder>private</system-reminder><RULE>private</RULE>" +
        "<ADDITIONAL_METADATA>private</ADDITIONAL_METADATA><CONTEXT_SUMMARY>private</CONTEXT_SUMMARY>" +
        "<t3_context>private unclosed context",
      tool_calls: [
        { name: "edit_file", args: { Path: "src/main.ts", Content: "private edit contents" } },
        { name: "write_file", args: { Path: "src/test.ts", Content: "private write contents" } },
        { name: "run_command", args: { CommandLine: "bun test", toolSummary: "<RULE>private</RULE>Run tests", Stdout: "private stdout" } },
        { name: "read_file", args: { Path: "src/main.ts", Content: "private read contents" } },
        { name: "update_steps", args: { steps: [
          { status: "done", title: "Review" },
          { status: "in_progress", title: "Validate parser <t3_context>private" },
          { status: "in_progress", title: "Secondary title" },
        ] } },
        { name: "update_steps", args: { steps: [{ status: "done" }, { status: "pending" }] } },
        { name: "mcp_t3-code_delegate_task", args: {
          title: `<RULE>private</RULE>${"t".repeat(90)}`,
          toolSummary: "Check fixtures<system-reminder>private",
          task: "private instructions",
        } },
        { name: "invoke_subagent", args: { Role: "Reviewer", Prompt: "private instructions" } },
        { name: "search_web", args: { toolSummary: "Find reference<RULE>private" } },
        { name: "mcp_t3-code_preview_status", args: { Path: "preview.html" } },
        { name: "run_command", args: { CommandLine: "bun --version" } },
      ],
    });
    const events = parser.parseLine(line);
    expect(events).toEqual(parser.parseLine(line));
    expect(events.map(({ id }) => id)).toEqual([
      "agy-12-assistant", ...Array.from({ length: 11 }, (_, i) => `agy-12-${i}`),
    ]);
    expect(events.every(({ ts }) => ts === 4000)).toBe(true);
    expect(events).toMatchObject([
      { kind: "message", role: "assistant", text: "Working on it." },
      { kind: "file_change", changeType: "modify", filePath: "src/main.ts", diffSummary: "edit_file" },
      { kind: "file_change", changeType: "create", filePath: "src/test.ts", diffSummary: "write_file" },
      { kind: "tool_call", toolName: "run_command", command: "bun test", summary: "Run tests" },
      { kind: "tool_call", toolName: "read_file", filePath: "src/main.ts", summary: "Read src/main.ts" },
      { kind: "goal_update", goal: "Validate parser" },
      { kind: "tool_call", toolName: "update_steps", summary: "1/2 steps done" },
      { kind: "subagent_event", parentEventId: "agy-12-assistant", childId: "agy-12-6", title: "t".repeat(80), status: "running", summary: "Check fixtures" },
      { kind: "subagent_event", parentEventId: "agy-12-assistant", childId: "agy-12-7", title: "Reviewer", status: "running", summary: "Reviewer" },
      { kind: "tool_call", toolName: "search_web", summary: "Find reference" },
      { kind: "tool_call", toolName: "mcp_t3-code_preview_status", filePath: "preview.html", summary: "mcp_t3-code_preview_status call" },
      { kind: "tool_call", toolName: "run_command", command: "bun --version", summary: "bun --version" },
    ]);
    for (const event of events) {
      expect(event).not.toHaveProperty("rawFileContent");
      expect(event).not.toHaveProperty("rawStdout");
    }
    expect(JSON.stringify(events)).not.toContain("private");
  });

  test("drops system, generic, malformed and thinking-only records", () => {
    const parser = new AntigravitySessionParser();
    for (const type of ["SYSTEM_MESSAGE", "GENERIC", "UNKNOWN"]) {
      expect(parser.parseLine(jsonl({
        type, content: dummySecret, thinking: dummySecret,
        tool_calls: [{ name: "read_file", args: { Path: dummySecret } }],
      }))).toEqual([]);
    }
    for (const line of [
      "invalid JSON", "null", "[]",
      jsonl({ type: "PLANNER_RESPONSE", thinking: dummySecret, tool_calls: [null, { args: {} }] }),
      jsonl({ type: "USER_INPUT", content: "<RULE>private" }),
    ]) {
      expect(parser.parseLine(line)).toEqual([]);
    }
    const [first] = parser.parseLine(jsonl({ type: "USER_INPUT", created_at: "invalid", content: "First" }), 25);
    const [second] = parser.parseLine(jsonl({ type: "USER_INPUT", content: "Second" }), 25);
    const [third] = parser.parseLine(
      jsonl({ type: "PLANNER_RESPONSE", created_at: "invalid", content: "Third" }),
      25,
    );
    const [omittedHistory] = parser.parseLine(
      jsonl({ type: "PLANNER_RESPONSE", content: "Undated history" }),
      25,
      { preserveOmittedTimestamp: true },
    );
    expect(Number.isNaN(first?.ts)).toBe(true);
    expect(Number.isNaN(third?.ts)).toBe(true);
    expect(second?.ts).toBe(25);
    expect(second?.timestampOmitted).toBeUndefined();
    expect(omittedHistory?.ts).toBe(0);
    expect(omittedHistory?.timestampOmitted).toBe(true);
    expect(first?.id).not.toBe(second?.id);
  });
});

describe("AntigravityTranscriptAdapter", () => {
  test("discovers nested and flat sessions newest first and refuses synthetic symlink escapes", async () => {
    const fixture = createFixture();
    const brainDir = join(fixture, "brain");
    const nested = join(brainDir, "conv-42", ".system_generated", "logs", "transcript.jsonl");
    const direct = join(brainDir, "direct.jsonl");
    const outside = join(fixture, "brain-outside", "conv-escape", ".system_generated", "logs", "transcript.jsonl");
    mkdirSync(dirname(nested), { recursive: true });
    mkdirSync(dirname(outside), { recursive: true });
    writeFileSync(nested, jsonl({ type: "USER_INPUT", step_index: 1, content: "<USER_REQUEST>Nested</USER_REQUEST>" }));
    writeFileSync(direct, "");
    writeFileSync(outside, jsonl({ type: "USER_INPUT", content: dummySecret }));
    utimesSync(nested, 200, 200);
    utimesSync(direct, 100, 100);

    const escapeFile = join(brainDir, "escape.jsonl");
    symlinkSync(outside, escapeFile, "file");
    symlinkSync(join(fixture, "brain-outside", "conv-escape"), join(brainDir, "escape-conversation"), "dir");
    const escapeLogs = join(brainDir, "escape-logs", ".system_generated", "logs");
    mkdirSync(dirname(escapeLogs), { recursive: true });
    symlinkSync(dirname(outside), escapeLogs, "dir");

    const adapter = new AntigravityTranscriptAdapter({ brainDir });
    expect(await new AntigravityTranscriptAdapter().discoverSessions()).toEqual([]);
    expect(await new AntigravityTranscriptAdapter({ brainDir: join(fixture, "missing") }).discoverSessions()).toEqual([]);
    const nestedStat = statSync(nested, { bigint: true });
    const directStat = statSync(direct, { bigint: true });
    const sessions = await adapter.discoverSessions();
    expect(sessions).toEqual([
      {
        kind: "custom",
        sessionId: "conv-42",
        title: "Antigravity (conv-42)",
        sourceLocation: nested,
        updatedAt: 200_000,
        pinnedDev: toFsIdentityValue(nestedStat.dev),
        pinnedIno: toFsIdentityValue(nestedStat.ino),
      },
      {
        kind: "custom",
        sessionId: "direct",
        title: "Antigravity (direct)",
        sourceLocation: direct,
        updatedAt: 100_000,
        pinnedDev: toFsIdentityValue(directStat.dev),
        pinnedIno: toFsIdentityValue(directStat.ino),
      },
    ]);
    expect(parseFsIdentity(sessions[0]!.pinnedDev)).toBe(nestedStat.dev);
    expect(parseFsIdentity(sessions[0]!.pinnedIno)).toBe(nestedStat.ino);
    expect(parseFsIdentity(sessions[1]!.pinnedDev)).toBe(directStat.dev);
    expect(parseFsIdentity(sessions[1]!.pinnedIno)).toBe(directStat.ino);
    expect(AntigravityTranscriptAdapter.descriptorForFile(nested, "Custom title"))
      .toEqual({
        kind: "custom",
        sessionId: "conv-42",
        title: "Custom title",
        sourceLocation: nested,
        updatedAt: 200_000,
      });
    expect(await adapter.readHistory(sessions[0]!)).toMatchObject([{ kind: "message", role: "user", text: "Nested" }]);
    for (const path of [escapeFile, join(escapeLogs, "transcript.jsonl"), dirname(nested)]) {
      const descriptor = AntigravityTranscriptAdapter.descriptorForFile(path);
      await expect(adapter.readHistory(descriptor)).rejects.toThrow();
      await expect(adapter.watch(descriptor, () => {})).rejects.toThrow();
    }
  });

  test("streams live appends to an approved guest through all four redaction stages", async () => {
    const fixture = createFixture();
    const path = join(fixture, "transcript.jsonl");
    const privateHistory = "synthetic pre-watch history";
    writeFileSync(path, jsonl({ type: "USER_INPUT", step_index: 1, content: privateHistory }));
    writeFileSync(join(fixture, ".env"), `DUMMY_TOKEN=${dummySecret}\n`);

    const adapter = new AntigravityTranscriptAdapter();
    const descriptor = AntigravityTranscriptAdapter.descriptorForFile(path);
    const session = new SharedStreamSession({
      publisher: { kind: adapter.kind, sessionId: descriptor.sessionId },
      scope: { kind: "session", cutoff: { mode: "all" } },
      envLiterals: loadEnvLiteralsFromDirectory(fixture),
    });
    const guest = session.knock({ guestName: "Test guest" });
    session.approveGuest(guest.guestId);
    const delivered: ProjectedStreamEvent[] = [];
    const firstBatch = Promise.withResolvers<void>();
    const arrival = Promise.withResolvers<void>();
    const unsubscribe = session.subscribeGuest(guest.guestId, (event) => {
      delivered.push(event);
      if (event.id === "agy-2-2") firstBatch.resolve();
      if (event.id === "agy-3-user") arrival.resolve();
    });

    const raw: RawAgentEvent[] = [];
    const stop = await adapter.watch(descriptor, (event) => {
      raw.push(event);
      session.ingest(event);
    }, arrival.reject);
    const bearer = "DummyBearer987654321";
    try {
      const lastLine = jsonl({
        type: "USER_INPUT", step_index: 3,
        content: `<USER_REQUEST>Example value: ${dummySecret}<RULE>synthetic private rule</RULE></USER_REQUEST>`,
      });
      appendFileSync(path, jsonl(
        {
          type: "PLANNER_RESPONSE", step_index: 2, thinking: "synthetic private reasoning",
          tool_calls: [
            { name: "read_file", args: { Path: ".env" } },
            { name: "run_command", args: {
              CommandLine: "bun test", toolSummary: `Test with Bearer ${bearer}`, Stdout: "synthetic raw stdout",
            } },
            { name: "write_file", args: { Path: "public.txt", Content: "synthetic raw file body" } },
          ],
        },
        { type: "GENERIC", content: "synthetic raw read result" },
      ) + lastLine.slice(0, -1));
      await within(Promise.race([firstBatch.promise, arrival.promise]), 300);
      expect(delivered.map(({ id }) => id)).toEqual(["agy-2-1", "agy-2-2"]);
      appendFileSync(path, "\n");
      await within(arrival.promise, 300);

      expect(raw.map(({ id }) => id)).toEqual(["agy-2-0", "agy-2-1", "agy-2-2", "agy-3-user"]);
      expect(delivered.map(({ id }) => id)).toEqual(["agy-2-1", "agy-2-2", "agy-3-user"]);
      expect(delivered[0]?.redactions.categories).toContain("bearer_token");
      expect(delivered[2]?.redactions.categories).toContain("env_literal");
      expect(delivered[2]).toMatchObject({ kind: "chat", payload: { text: "Example value: [REDACTED:ENV]" } });
      const shared = JSON.stringify(session.getRecentEventsForGuest(guest.guestId));
      for (const hidden of [dummySecret, bearer, ".env", "synthetic", privateHistory]) {
        expect(shared).not.toContain(hidden);
      }
    } finally {
      stop();
      unsubscribe();
    }
  });

  test.each(["symlink", "replacement"])("stops live tailing on a %s swap", async (kind) => {
    const fixture = createFixture();
    const path = join(fixture, "transcript.jsonl");
    const outside = join(fixture, "escape.jsonl");
    const secretLine = jsonl({ type: "USER_INPUT", content: dummySecret });
    writeFileSync(path, "");
    writeFileSync(outside, secretLine);
    const adapter = new AntigravityTranscriptAdapter({ pollIntervalMs: 10 });
    const error = Promise.withResolvers<Error>();
    const seen: RawAgentEvent[] = [];
    const stop = await adapter.watch(
      AntigravityTranscriptAdapter.descriptorForFile(path),
      (event) => seen.push(event),
      error.resolve,
    );
    try {
      renameSync(path, join(fixture, "original.jsonl"));
      if (kind === "symlink") symlinkSync(outside, path, "file");
      else writeFileSync(path, secretLine);
      expect((await within(error.promise, 300)).message).toMatch(/symlink|identity/i);
      expect(seen).toEqual([]);
    } finally {
      stop();
    }
  });

  test("integrates with opt-in discoverSessions and structured Nonce Bind", async () => {
    const fixture = createFixture();
    const workspaceDir = join(fixture, "repo");
    const brainDir = join(fixture, "brain");
    const targetLog = join(brainDir, "conv-target", ".system_generated", "logs", "transcript.jsonl");
    const launcherLog = join(brainDir, "conv-launcher", ".system_generated", "logs", "transcript.jsonl");
    mkdirSync(workspaceDir, { recursive: true });
    mkdirSync(join(brainDir, "conv-target", ".system_generated", "logs"), { recursive: true });
    mkdirSync(join(brainDir, "conv-launcher", ".system_generated", "logs"), { recursive: true });

    const nonce = "pf-bind-11223344aabb";
    const targetExecLine = JSON.stringify({
      type: "PLANNER_RESPONSE",
      step_index: 5,
      tool_calls: [
        { name: "read_file", args: { Path: join(workspaceDir, "README.md") } },
        { id: "ag-run-1", name: "run_command", args: { CommandLine: `echo ${nonce}` } },
      ],
    });
    const targetRespLine = JSON.stringify({
      type: "TOOL_RESPONSE",
      step_index: 6,
      tool_call_id: "ag-run-1",
      name: "run_command",
      output: `${nonce}\n`,
    });
    const launcherProseLine = JSON.stringify({
      type: "USER_INPUT",
      step_index: 2,
      content: `Ask agent to run echo ${nonce}`,
    });
    const launcherOutputLine = JSON.stringify({
      type: "GENERIC",
      step_index: 3,
      content: `[peekfeed] Ask your agent to run once: echo ${nonce}`,
    });

    expect(isStructuredBindExecutionLine(targetExecLine, "antigravity", nonce)).toBe(true);
    expect(isStructuredBindExecutionLine(launcherProseLine, "antigravity", nonce)).toBe(false);
    expect(isStructuredBindExecutionLine(launcherOutputLine, "antigravity", nonce)).toBe(false);

    // Pending PLANNER_RESPONSE alone must not bind before completion evidence arrives.
    writeFileSync(targetLog, `${targetExecLine}\n`);
    writeFileSync(launcherLog, `${JSON.stringify({
      type: "PLANNER_RESPONSE",
      step_index: 1,
      tool_calls: [{ name: "read_file", args: { Path: join(workspaceDir, "index.ts") } }],
    })}\n${launcherProseLine}\n${launcherOutputLine}\n`);

    const discovered = await discoverSessions({
      workspaceDir,
      antigravityBrainDir: brainDir,
      includeDefaultAgentDirs: false,
    });
    expect(discovered.filter((s) => s.agent === "antigravity" && s.matchesWorkspace)).toHaveLength(2);

    expect(
      await findSessionByBindNonce(nonce, {
        workspaceDir,
        antigravityBrainDir: brainDir,
        includeDefaultAgentDirs: false,
      }),
    ).toBeUndefined();

    appendFileSync(targetLog, `${targetRespLine}\n`);

    const bound = await findSessionByBindNonce(nonce, {
      workspaceDir,
      antigravityBrainDir: brainDir,
      includeDefaultAgentDirs: false,
    });
    expect(bound?.agent).toBe("antigravity");
    expect(bound?.sourceLocation).toBe(targetLog);
  });

  test("strips <t3_code_instructions> and <runtime_info> and unwraps JSON-quoted tool args", () => {
    const cleaned = sanitizeAntigravityUserContent(
      `<USER_REQUEST><t3_code_instructions>INTERNAL INSTRUCTIONS</t3_code_instructions><user_request>Hello real user</user_request><runtime_info>INTERNAL RUNTIME</runtime_info></USER_REQUEST>`,
    );
    expect(cleaned).toBe("Hello real user");
    const parser = new AntigravitySessionParser();
    const events = parser.parseLine(JSON.stringify({
      type: "PLANNER_RESPONSE",
      step_index: 9,
      tool_calls: [
        { name: "read_file", args: { Path: JSON.stringify("docs/design/ui.md") } },
        { name: "invoke_subagent", args: { Role: JSON.stringify("Phone Input Auditor") } },
        { name: "update_steps", args: { steps: JSON.stringify([{ title: "Verify audio", status: "in_progress" }]) } },
      ],
    }));
    expect(events[0]).toMatchObject({ kind: "tool_call", filePath: "docs/design/ui.md", summary: "Read docs/design/ui.md" });
    expect(events[1]).toMatchObject({ kind: "subagent_event", title: "Phone Input Auditor" });
    expect(events[2]).toMatchObject({ kind: "goal_update", goal: "Verify audio" });
  });

  test("readHistory to watch handoff delivers records appended in the gap and completing trailing partial records exactly once", async () => {
    const fixture = createFixture();
    const path = join(fixture, "handoff.jsonl");

    const histIndexed = jsonl({
      type: "USER_INPUT",
      step_index: 1,
      created_at: 1000,
      content: "<USER_REQUEST>History indexed</USER_REQUEST>",
    });
    const histUnindexed = jsonl({
      type: "PLANNER_RESPONSE",
      created_at: 1001,
      content: "History unindexed",
    });
    const partialPrefix =
      '{"type":"PLANNER_RESPONSE","step_index":2,"created_at":1002,"content":"Partial_Prefix_';
    const partialSuffix = 'Completed_In_Gap"}\n';
    const gapComplete = jsonl({
      type: "USER_INPUT",
      step_index: 3,
      created_at: 1003,
      content: "<USER_REQUEST>Appended complete in gap</USER_REQUEST>",
    });
    const gapUnindexed = jsonl({
      type: "PLANNER_RESPONSE",
      created_at: 1004,
      content: "Unindexed in gap",
    });
    const liveAfterWatch = jsonl({
      type: "PLANNER_RESPONSE",
      step_index: 4,
      created_at: 1005,
      content: "Live after watch",
    });

    writeFileSync(path, histIndexed + histUnindexed + partialPrefix, "utf8");

    const adapter = new AntigravityTranscriptAdapter({ pollIntervalMs: 10 });
    const descriptor = AntigravityTranscriptAdapter.descriptorForFile(path);

    const historyEvents = await adapter.readHistory(descriptor);
    expect(historyEvents).toHaveLength(2);
    expect(historyEvents[0]).toMatchObject({ id: "agy-1-user", kind: "message", text: "History indexed" });
    expect(historyEvents[1]).toMatchObject({ kind: "message", text: "History unindexed" });

    // Append BOTH the completing suffix for the trailing partial record AND complete new records
    // during the gap between readHistory() and watch().
    appendFileSync(path, partialSuffix + gapComplete + gapUnindexed, "utf8");

    const watchedEvents: RawAgentEvent[] = [];
    const errors: Error[] = [];
    const liveArrived = Promise.withResolvers<void>();
    const stop = await adapter.watch(
      descriptor,
      (ev) => {
        watchedEvents.push(ev);
        if (ev.id === "agy-4-assistant") liveArrived.resolve();
      },
      (err) => {
        errors.push(err);
        liveArrived.reject(err);
      },
    );

    try {
      // Gap records (completed partial + complete records) are delivered immediately on handoff.
      expect(watchedEvents.map((e) => (e.kind === "message" ? e.text : e.id))).toEqual([
        "Partial_Prefix_Completed_In_Gap",
        "Appended complete in gap",
        "Unindexed in gap",
      ]);

      // Parser state (unindexedPrefix & sequence) carried continuously across readHistory -> watch.
      const histUnindexedId = historyEvents[1]!.id;
      const gapUnindexedId = watchedEvents[2]!.id;
      expect(histUnindexedId).toMatch(/^agy-unindexed-[0-9a-f-]+-1-assistant$/);
      expect(gapUnindexedId).toBe(histUnindexedId.replace(/-1-assistant$/, "-2-assistant"));

      // Subsequent live appends also deliver exactly once.
      appendFileSync(path, liveAfterWatch, "utf8");
      await within(liveArrived.promise, 1000);
      expect(errors).toEqual([]);

      const allEvents = [...historyEvents, ...watchedEvents];
      expect(allEvents.map((e) => (e.kind === "message" ? e.text : e.id))).toEqual([
        "History indexed",
        "History unindexed",
        "Partial_Prefix_Completed_In_Gap",
        "Appended complete in gap",
        "Unindexed in gap",
        "Live after watch",
      ]);
      // Zero duplicate IDs across the entire stream.
      expect(new Set(allEvents.map((e) => e.id)).size).toBe(allEvents.length);
    } finally {
      stop();
    }

    // Fail-closed check: rewriting the trailing partial record in-place between readHistory()
    // and watch() must throw SourceLostError instead of stitching old prefix + new suffix.
    const tamperPath = join(fixture, "handoff-tampered.jsonl");
    const tamperedPrefix =
      '{"type":"PLANNER_RESPONSE","step_index":2,"created_at":1002,"content":"TAMPERED_PREFIX';
    expect(Buffer.byteLength(tamperedPrefix, "utf8")).toBe(Buffer.byteLength(partialPrefix, "utf8"));
    writeFileSync(tamperPath, histIndexed + partialPrefix, "utf8");

    const tamperDesc = AntigravityTranscriptAdapter.descriptorForFile(tamperPath);
    const tamperHist = await adapter.readHistory(tamperDesc);
    expect(tamperHist).toHaveLength(1);

    const rwFd = openSync(tamperPath, "r+");
    try {
      const buf = Buffer.from(tamperedPrefix, "utf8");
      writeSync(rwFd, buf, 0, buf.length, Buffer.byteLength(histIndexed, "utf8"));
    } finally {
      closeSync(rwFd);
    }
    appendFileSync(tamperPath, partialSuffix, "utf8");

    await expect(adapter.watch(tamperDesc, () => {})).rejects.toThrow(SourceLostError);
  });

  test("closes tailer fd on every post-open watch() validation failure and reports disappearance as SourceLostError", async () => {
    const fixture = createFixture();
    const listOpenFdsForPath = (targetPath: string): string[] => {
      if (!existsSync("/proc/self/fd")) return [];
      const matches: string[] = [];
      for (const entry of readdirSync("/proc/self/fd")) {
        try {
          const target = readlinkSync(`/proc/self/fd/${entry}`);
          if (target === targetPath || target === `${targetPath} (deleted)`) {
            matches.push(`${entry}->${target}`);
          }
        } catch {
          // Ignore transient fd entries that closed while enumerating /proc/self/fd.
        }
      }
      return matches;
    };

    // Case 1: transcript disappears right before post-open lstatSync() -> SourceLostError and no leaked fd.
    const disappearedPath = join(fixture, "disappeared.jsonl");
    writeFileSync(
      disappearedPath,
      jsonl({ type: "PLANNER_RESPONSE", step_index: 1, created_at: 1000, content: "Initial line" }),
      "utf8",
    );
    const disappearAdapter = new AntigravityTranscriptAdapter({
      brainDir: fixture,
      pollIntervalMs: 25,
      watchPostOpenLstatSync: (p) => {
        unlinkSync(p);
        return lstatSync(p, { bigint: true });
      },
    });
    const disappearDesc = AntigravityTranscriptAdapter.descriptorForFile(disappearedPath);
    await disappearAdapter.readHistory(disappearDesc);
    await expect(disappearAdapter.watch(disappearDesc, () => {})).rejects.toThrow(SourceLostError);
    expect(listOpenFdsForPath(disappearedPath)).toEqual([]);

    // Case 2: unexpected post-open lstat error (e.g. EACCES) also stops tailer and closes its fd.
    const errorPath = join(fixture, "post-open-eacces.jsonl");
    writeFileSync(
      errorPath,
      jsonl({ type: "PLANNER_RESPONSE", step_index: 1, created_at: 1000, content: "Initial line" }),
      "utf8",
    );
    const errorAdapter = new AntigravityTranscriptAdapter({
      brainDir: fixture,
      pollIntervalMs: 25,
      watchPostOpenLstatSync: () => {
        const err = new Error("Synthetic permission denied") as NodeJS.ErrnoException;
        err.code = "EACCES";
        throw err;
      },
    });
    const errorDesc = AntigravityTranscriptAdapter.descriptorForFile(errorPath);
    await errorAdapter.readHistory(errorDesc);
    await expect(errorAdapter.watch(errorDesc, () => {})).rejects.toThrow("Synthetic permission denied");
    expect(listOpenFdsForPath(errorPath)).toEqual([]);
  });

  test("readHistory handles a single line with >100,000 tool_calls without hitting JS argument-count limits", async () => {
    const fixture = createFixture();
    const transcriptPath = join(fixture, "large-tool-batch.jsonl");
    const count = 100_000;
    const toolCallsJson = Array.from({ length: count }, () => '{"name":"r"}').join(",");
    writeFileSync(
      transcriptPath,
      `{"type":"PLANNER_RESPONSE","step_index":1,"created_at":1000,"tool_calls":[${toolCallsJson}]}\n`,
      "utf8",
    );

    const adapter = new AntigravityTranscriptAdapter({ brainDir: fixture, maxHistoryEvents: 200_000 });
    const desc = AntigravityTranscriptAdapter.descriptorForFile(transcriptPath);
    const history = await adapter.readHistory(desc);
    expect(history).toHaveLength(count);
  });
});
