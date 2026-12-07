import { describe, expect, test } from "bun:test";
import { mkdirSync, mkdtempSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { CodexSessionParser, normalizeDirForCompare, scrubCodexMessageText } from "../src/adapters/codex.ts";
import { verifyEventWorkspaceContainment } from "../src/adapters/drift-guard.ts";
import type { RawAgentEvent } from "../src/core/model.ts";
import { evaluateScope } from "../src/core/scope.ts";
import { SharedStreamSession } from "../src/core/stream.ts";
import { PathSourceBlocklist } from "../src/security/blocklist.ts";
import { RedactionPipeline } from "../src/security/projection.ts";

function feed(parser: CodexSessionParser, ...records: unknown[]): RawAgentEvent[] {
  return records.flatMap((r, i) => parser.parseLine(JSON.stringify(r), 1_000 + i));
}

function messages(events: RawAgentEvent[]): Array<{ role: string; text: string }> {
  return events.flatMap((ev) => (ev.kind === "message" ? [{ role: ev.role, text: ev.text }] : []));
}

const SECRET = "sk-dummy-SYNTHETIC-0000000000000000";

describe("Codex adapter: per-call workdir propagates to drift guard", () => {
  test("function_call workdir sets repoPath on call AND matching output, and fails containment", () => {
    const workspaceDir = mkdtempSync(join(tmpdir(), "peekfeed-codex-ws-"));
    try {
      const parser = new CodexSessionParser();
      const events = feed(
        parser,
        { type: "session_meta", payload: { cwd: workspaceDir, git: { branch: "main" } } },
        {
          type: "response_item",
          payload: {
            type: "function_call",
            name: "shell",
            call_id: "w1",
            arguments: JSON.stringify({ command: ["cat", "README.md"], workdir: "/other/repo" }),
          },
        },
        { type: "response_item", payload: { type: "function_call_output", call_id: "w1", output: "foreign" } },
      );
      expect(events).toHaveLength(2);
      for (const ev of events) {
        expect(ev.kind).toBe("tool_call");
        expect(ev.context?.repoPath).toBe("/other/repo");
        expect(ev.context?.branch).toBe("main");
        expect(verifyEventWorkspaceContainment(ev, workspaceDir)).toMatchObject({
          allowed: false,
          reason: "workspace_drift",
          offendingPath: "/other/repo",
        });
      }

      // A call without a workdir keeps the session cwd and stays contained.
      const local = feed(
        parser,
        { type: "response_item", payload: { type: "function_call", name: "exec_command", call_id: "w2", arguments: JSON.stringify({ cmd: "ls" }) } },
        { type: "response_item", payload: { type: "function_call_output", call_id: "w2", output: "ok" } },
      );
      expect(local).toHaveLength(2);
      for (const ev of local) {
        expect(ev.context?.repoPath).toBe(workspaceDir);
        expect(verifyEventWorkspaceContainment(ev, workspaceDir)).toEqual({ allowed: true });
      }
    } finally {
      rmSync(workspaceDir, { recursive: true, force: true });
    }
  });

  test("cwd arg, custom_tool_call, local_shell_call, exec_command_begin and relative escapes carry their dir", () => {
    const workspaceDir = mkdtempSync(join(tmpdir(), "peekfeed-codex-ws-"));
    try {
      const parser = new CodexSessionParser();
      const events = feed(
        parser,
        { type: "session_meta", payload: { cwd: workspaceDir } },
        { type: "response_item", payload: { type: "function_call", name: "exec_command", call_id: "a", arguments: JSON.stringify({ cmd: "ls", cwd: "/elsewhere/a" }) } },
        { type: "response_item", payload: { type: "custom_tool_call", name: "run", call_id: "b", input: JSON.stringify({ workdir: "/elsewhere/b" }) } },
        { type: "response_item", payload: { type: "custom_tool_call_output", call_id: "b", output: "done" } },
        { type: "response_item", payload: { type: "local_shell_call", call_id: "c", action: { type: "exec", command: ["ls"], working_directory: "/elsewhere/c" } } },
        { type: "response_item", payload: { type: "function_call_output", call_id: "c", output: "x" } },
        { type: "event_msg", payload: { type: "exec_command_begin", call_id: "d", command: ["ls"], cwd: "/elsewhere/d" } },
        { type: "event_msg", payload: { type: "exec_command_end", call_id: "d", stdout: "y" } },
        { type: "response_item", payload: { type: "function_call", name: "shell", call_id: "e", arguments: JSON.stringify({ command: ["ls"], workdir: "../../escape" }) } },
      );
      const dirs = events.map((ev) => ev.context?.repoPath);
      expect(dirs).toEqual([
        "/elsewhere/a",
        "/elsewhere/b",
        "/elsewhere/b",
        "/elsewhere/c",
        "/elsewhere/c",
        "/elsewhere/d",
        "/elsewhere/d",
        `${workspaceDir}/../../escape`,
      ]);
      for (const ev of events) {
        expect(verifyEventWorkspaceContainment(ev, workspaceDir).allowed).toBe(false);
      }
    } finally {
      rmSync(workspaceDir, { recursive: true, force: true });
    }
  });

  test("function_call and exec_command_begin for the same call_id emit a single start", () => {
    const parser = new CodexSessionParser();
    const events = feed(
      parser,
      { type: "session_meta", payload: { cwd: "/ws" } },
      { type: "response_item", payload: { type: "function_call", name: "shell", call_id: "s1", arguments: JSON.stringify({ command: ["ls"], workdir: "/other/repo" }) } },
      { type: "event_msg", payload: { type: "exec_command_begin", call_id: "s1", command: ["ls"], cwd: "/other/repo" } },
      { type: "event_msg", payload: { type: "exec_command_end", call_id: "s1", stdout: "a" } },
      { type: "response_item", payload: { type: "function_call_output", call_id: "s1", output: "a" } },
    );
    expect(events.map((ev) => (ev.kind === "tool_call" ? ev.summary : ev.kind))).toEqual([
      "shell: ls",
      "shell: ls (completed)",
    ]);
  });

  describe("a mirrored start naming a different directory is not hidden", () => {
    const begin = (cwd?: string) => ({
      type: "event_msg",
      payload: { type: "exec_command_begin", call_id: "m1", command: ["cat", "secret.txt"], ...(cwd ? { cwd } : {}) },
    });
    const fnCall = (workdir?: string) => ({
      type: "response_item",
      payload: {
        type: "function_call",
        name: "shell",
        call_id: "m1",
        arguments: JSON.stringify({ command: ["cat", "secret.txt"], ...(workdir ? { workdir } : {}) }),
      },
    });
    const end = { type: "event_msg", payload: { type: "exec_command_end", call_id: "m1", stdout: "foreign" } };
    const out = { type: "response_item", payload: { type: "function_call_output", call_id: "m1", output: "foreign" } };

    const cases: Array<[string, (ws: string) => unknown[]]> = [
      ["function_call (inherits cwd) then exec_command_begin (/outside/repo)", () => [fnCall(), begin("/outside/repo"), end, out]],
      ["exec_command_begin (/outside/repo) then function_call (inherits cwd)", () => [begin("/outside/repo"), fnCall(), out, end]],
      ["exec_command_begin (inherits cwd) then function_call (/outside/repo)", () => [begin(), fnCall("/outside/repo"), end, out]],
      ["function_call (/outside/repo) then exec_command_begin (explicit session cwd)", (ws) => [fnCall("/outside/repo"), begin(ws), out, end]],
      ["function_call (workspace subdir) then exec_command_begin (/outside/repo)", (ws) => [fnCall(`${ws}/sub`), begin("/outside/repo"), end, out]],
    ];
    for (const [label, records] of cases) {
      test(label, () => {
        const workspaceDir = mkdtempSync(join(tmpdir(), "peekfeed-codex-ws-"));
        try {
          const events = feed(new CodexSessionParser(), { type: "session_meta", payload: { cwd: workspaceDir } }, ...records(workspaceDir));
          const starts = events.filter((ev) => ev.kind === "tool_call" && !ev.summary.endsWith("(completed)"));
          const completions = events.filter((ev) => ev.kind === "tool_call" && ev.summary.endsWith("(completed)"));
          expect(starts.length).toBeGreaterThanOrEqual(1);
          expect(completions).toHaveLength(1);
          // The drift guard sees the foreign directory on a start event...
          expect(
            starts.some((ev) => ev.context?.repoPath === "/outside/repo" || ev.context?.sourcePath === "/outside/repo"),
          ).toBe(true);
          expect(starts.map((ev) => verifyEventWorkspaceContainment(ev, workspaceDir))).toContainEqual({
            allowed: false,
            reason: "workspace_drift",
            offendingPath: "/outside/repo",
          });
          // ...and the completion carrying the command's output is attributed to it as well.
          expect([completions[0]!.context?.repoPath, ...(completions[0]!.context?.extraPaths ?? [])]).toContain("/outside/repo");
          expect(verifyEventWorkspaceContainment(completions[0]!, workspaceDir)).toMatchObject({
            allowed: false,
            offendingPath: "/outside/repo",
          });
        } finally {
          rmSync(workspaceDir, { recursive: true, force: true });
        }
      });
    }

    for (const order of ["outside-first", "subdir-first"] as const) {
      test(`workspace subdir and foreign dir both fail completion containment (${order})`, () => {
        const records =
          order === "outside-first"
            ? [begin("/outside/repo"), fnCall("/ws/sub")]
            : [fnCall("/ws/sub"), begin("/outside/repo")];
        const flipped = records;
        const events = feed(new CodexSessionParser(), { type: "session_meta", payload: { cwd: "/ws" } }, ...flipped, end, out);
        const completions = events.filter((ev) => ev.kind === "tool_call" && ev.summary.endsWith("(completed)"));
        expect(completions).toHaveLength(1);
        const paths = [completions[0]!.context?.repoPath, ...(completions[0]!.context?.extraPaths ?? [])];
        expect(paths).toContain("/outside/repo");
        expect(verifyEventWorkspaceContainment(completions[0]!, "/ws")).toMatchObject({
          allowed: false,
          offendingPath: "/outside/repo",
        });
      });
    }

    test("a mirrored start that adds a file path is emitted and the completion carries it", () => {
      const events = feed(
        new CodexSessionParser(),
        { type: "session_meta", payload: { cwd: "/ws" } },
        { type: "event_msg", payload: { type: "exec_command_begin", call_id: "f1", command: ["cat", "x"] } },
        { type: "response_item", payload: { type: "function_call", name: "read", call_id: "f1", arguments: JSON.stringify({ path: "/outside/x" }) } },
        { type: "event_msg", payload: { type: "exec_command_end", call_id: "f1", stdout: "x" } },
      );
      expect(events).toHaveLength(3);
      expect(events.map((ev) => (ev.kind === "tool_call" ? ev.filePath : undefined))).toEqual([
        undefined,
        "/outside/x",
        "/outside/x",
      ]);
    });
  });

  test("turn_context updates repoPath for subsequent events", () => {
    const parser = new CodexSessionParser();
    const events = feed(
      parser,
      { type: "session_meta", payload: { cwd: "/ws/one", git: { branch: "feature" } } },
      { type: "event_msg", payload: { type: "agent_message", message: "first" } },
      { type: "turn_context", payload: { cwd: "/ws/two", approval_policy: "never" } },
      { type: "event_msg", payload: { type: "agent_message", message: "second" } },
      { type: "response_item", payload: { type: "function_call", name: "exec_command", call_id: "t1", arguments: JSON.stringify({ cmd: "ls" }) } },
    );
    expect(events.map((ev) => ev.context?.repoPath)).toEqual(["/ws/one", "/ws/two", "/ws/two"]);
    expect(events.every((ev) => ev.context?.branch === "feature")).toBe(true);
  });
});

describe("Codex adapter: completion preserves every observed directory and file", () => {
  const begin = (cwd: string, callId = "n1") => ({
    type: "event_msg",
    payload: { type: "exec_command_begin", call_id: callId, command: ["ls"], cwd },
  });
  const readCall = (path: string, callId = "n1") => ({
    type: "response_item",
    payload: { type: "function_call", name: "read", call_id: callId, arguments: JSON.stringify({ path }) },
  });
  const end = (callId = "n1") => ({ type: "event_msg", payload: { type: "exec_command_end", call_id: callId, stdout: "x" } });
  const split = (events: RawAgentEvent[]) => ({
    starts: events.filter((ev) => ev.kind === "tool_call" && !ev.summary.endsWith("(completed)")),
    completions: events.filter((ev) => ev.kind === "tool_call" && ev.summary.endsWith("(completed)")),
  });

  test("three starts (/ws, /ws/sub, /outside/repo) keep /outside/repo on the completion", () => {
    const events = feed(
      new CodexSessionParser(),
      { type: "session_meta", payload: { cwd: "/ws" } },
      begin("/ws"),
      begin("/ws/sub"),
      begin("/outside/repo"),
      end(),
    );
    const { starts, completions } = split(events);
    expect(starts).toHaveLength(3);
    expect(completions).toHaveLength(1);
    // The third start itself carries the foreign directory too.
    expect(verifyEventWorkspaceContainment(starts[2]!, "/ws")).toMatchObject({ allowed: false, offendingPath: "/outside/repo" });
    expect(verifyEventWorkspaceContainment(completions[0]!, "/ws")).toEqual({
      allowed: false,
      reason: "workspace_drift",
      offendingPath: "/outside/repo",
    });
  });

  test("four starts (/ws/a, /ws/b, /outside/repo, /ws/c) still fail completion containment", () => {
    const events = feed(
      new CodexSessionParser(),
      { type: "session_meta", payload: { cwd: "/ws" } },
      begin("/ws/a"),
      begin("/ws/b"),
      begin("/outside/repo"),
      begin("/ws/c"),
      end(),
    );
    const { starts, completions } = split(events);
    expect(starts).toHaveLength(4);
    expect(completions).toHaveLength(1);
    expect(verifyEventWorkspaceContainment(completions[0]!, "/ws")).toEqual({
      allowed: false,
      reason: "workspace_drift",
      offendingPath: "/outside/repo",
    });
  });

  test("exact duplicates of already-observed directories and files are still deduped", () => {
    const events = feed(
      new CodexSessionParser(),
      { type: "session_meta", payload: { cwd: "/ws" } },
      begin("/ws/a"),
      begin("/ws/b"),
      begin("/outside/repo"),
      begin("/ws/b"),
      begin("/outside/repo"),
      begin("/ws/a"),
      end(),
    );
    const { starts, completions } = split(events);
    expect(starts).toHaveLength(3);
    expect(completions).toHaveLength(1);
    const ctx = completions[0]!.context!;
    expect([ctx.repoPath, ...(ctx.extraPaths ?? [])]).toEqual(["/ws/a", "/ws/b", "/outside/repo"]);
  });

  test("later distinct file paths are not dropped from the completion", () => {
    const events = feed(
      new CodexSessionParser(),
      { type: "session_meta", payload: { cwd: "/ws" } },
      readCall("/ws/ok.txt"),
      readCall("/outside/secret.txt"),
      readCall("/ws/other.txt"),
      end(),
    );
    const { starts, completions } = split(events);
    expect(starts).toHaveLength(3);
    expect(completions).toHaveLength(1);
    expect(verifyEventWorkspaceContainment(completions[0]!, "/ws")).toEqual({
      allowed: false,
      reason: "workspace_drift",
      offendingPath: "/outside/secret.txt",
    });
  });

  test("a denied path in a third start is blocked on the completion", () => {
    const blocklist = new PathSourceBlocklist();
    for (const denied of ["/ws/.env", "~/.ssh/id_rsa"]) {
      const events = feed(
        new CodexSessionParser(),
        { type: "session_meta", payload: { cwd: "/ws" } },
        begin("/ws"),
        begin("/ws/sub"),
        begin(denied),
        end(),
      );
      const { completions } = split(events);
      expect(completions).toHaveLength(1);
      expect(blocklist.checkEvent(completions[0]!)).toEqual({ blocked: true, reason: "blocked_path" });
    }
    // Same for an extra denied file path.
    const fileEvents = feed(
      new CodexSessionParser(),
      { type: "session_meta", payload: { cwd: "/ws" } },
      readCall("/ws/a.txt"),
      readCall("/ws/b.txt"),
      readCall("/ws/.env"),
      readCall("/ws/c.txt"),
      end(),
    );
    expect(blocklist.checkEvent(split(fileEvents).completions[0]!)).toEqual({ blocked: true, reason: "blocked_path" });
  });

  test("emitted events never alias extraPaths", () => {
    const events = feed(
      new CodexSessionParser(),
      { type: "session_meta", payload: { cwd: "/ws" } },
      begin("/ws"),
      begin("/ws/sub"),
      begin("/outside/one"),
      begin("/outside/two"),
      end(),
    );
    const { starts, completions } = split(events);
    // Intermediate starts carry only their own directory (O(1)); the completion carries them all.
    expect(starts[2]!.context!.repoPath).toBe("/outside/one");
    expect(starts[2]!.context!.extraPaths).toBeUndefined();
    expect(starts[3]!.context!.repoPath).toBe("/outside/two");
    expect(starts[3]!.context!.extraPaths).toBeUndefined();
    expect(completions[0]!.context!.repoPath).toBe("/ws");
    expect(completions[0]!.context!.extraPaths).toEqual(["/ws/sub", "/outside/one", "/outside/two"]);
    expect(completions[0]!.context!.extraPaths).not.toBe(starts[3]!.context!.extraPaths);
  });
});

describe("Codex adapter: harness-injected context is stripped", () => {
  test("AGENTS.md, environment_context, user_instructions, permissions, collaboration_mode and system-reminder messages are dropped", () => {
    const parser = new CodexSessionParser();
    const user = (text: string) => ({
      type: "response_item",
      payload: { type: "message", role: "user", content: [{ type: "input_text", text }] },
    });
    const events = feed(
      parser,
      { type: "session_meta", payload: { cwd: "/ws" } },
      user(`# AGENTS.md instructions for /ws\n\n<INSTRUCTIONS>\nnever print ${SECRET}\n</INSTRUCTIONS>`),
      user(`<environment_context>\n  <cwd>/ws</cwd>\n  <shell>bash</shell>\n  <token>${SECRET}</token>\n</environment_context>`),
      user(`<user_instructions>\n\nprivate persona ${SECRET}\n\n</user_instructions>`),
      user(`<system-reminder>email: dummy@example.invalid ${SECRET}</system-reminder>`),
      user(`<t3_code_instructions>orchestrate ${SECRET}</t3_code_instructions>\n<runtime_info>${SECRET}</runtime_info>`),
      {
        type: "response_item",
        payload: { type: "message", role: "developer", content: [{ type: "input_text", text: `<permissions instructions>\nsandbox ${SECRET}\n</permissions instructions>\n<collaboration_mode>pair ${SECRET}</collaboration_mode>` }] },
      },
      user(`# AGENTS.md instructions for /ws\n\nlegacy unwrapped body ${SECRET}`),
      user(`<environment_context>\n<cwd>/ws</cwd> truncated ${SECRET}`),
    );
    expect(messages(events)).toEqual([]);
    expect(JSON.stringify(events)).not.toContain(SECRET);
  });

  test("real user text surrounding injected blocks is preserved; injected parts are removed", () => {
    const parser = new CodexSessionParser();
    const events = feed(
      parser,
      {
        type: "response_item",
        payload: {
          type: "message",
          role: "user",
          content: [
            { type: "input_text", text: `<environment_context><cwd>/ws</cwd></environment_context>` },
            { type: "input_text", text: `Please fix the parser.\n<system-reminder>${SECRET}</system-reminder>` },
          ],
        },
      },
      { type: "event_msg", payload: { type: "user_message", message: `<user_instructions>${SECRET}</user_instructions>\nAlso add tests.` } },
    );
    expect(messages(events)).toEqual([
      { role: "user", text: "Please fix the parser." },
      { role: "user", text: "Also add tests." },
    ]);
    expect(JSON.stringify(events)).not.toContain(SECRET);
  });

  test("assistant text keeps prose about tags but loses system-reminder content", () => {
    expect(scrubCodexMessageText("I read the <environment_context> block.", "assistant"))
      .toBe("I read the <environment_context> block.");
    expect(scrubCodexMessageText(`Done.<system-reminder>${SECRET}</system-reminder>`, "assistant")).toBe("Done.");
  });
});

describe("Codex adapter: event_msg / response_item turn deduplication", () => {
  test("mirrored user and assistant turns are emitted once, in either order", () => {
    const parser = new CodexSessionParser();
    const events = feed(
      parser,
      { type: "session_meta", payload: { cwd: "/ws" } },
      { type: "response_item", payload: { type: "message", role: "user", content: [{ type: "input_text", text: "# AGENTS.md instructions for /ws\n\n<INSTRUCTIONS>x</INSTRUCTIONS>" }] } },
      { type: "response_item", payload: { type: "message", role: "user", content: [{ type: "input_text", text: "Ship it" }] } },
      { type: "event_msg", payload: { type: "user_message", message: "Ship it" } },
      { type: "event_msg", payload: { type: "agent_message", message: "Shipping now." } },
      { type: "response_item", payload: { type: "reasoning", summary: [] } },
      { type: "response_item", payload: { type: "message", role: "assistant", content: [{ type: "output_text", text: "Shipping now." }] } },
    );
    expect(messages(events)).toEqual([
      { role: "user", text: "Ship it" },
      { role: "assistant", text: "Shipping now." },
    ]);
  });

  test("genuine repeats from one source are kept; mirrored repeats pair up one-to-one", () => {
    const parser = new CodexSessionParser();
    const events = feed(
      parser,
      { type: "event_msg", payload: { type: "user_message", message: "yes" } },
      { type: "event_msg", payload: { type: "user_message", message: "yes" } },
      { type: "response_item", payload: { type: "message", role: "user", content: [{ type: "input_text", text: "yes" }] } },
      { type: "response_item", payload: { type: "message", role: "user", content: [{ type: "input_text", text: "yes" }] } },
      { type: "response_item", payload: { type: "message", role: "user", content: [{ type: "input_text", text: "yes" }] } },
    );
    expect(messages(events)).toEqual([
      { role: "user", text: "yes" },
      { role: "user", text: "yes" },
      { role: "user", text: "yes" },
    ]);
  });

  test("a scrubbed-away message between identical assistant messages does not dedupe them", () => {
    const events = feed(
      new CodexSessionParser(),
      { type: "event_msg", payload: { type: "agent_message", message: "Done." } },
      { type: "response_item", payload: { type: "message", role: "user", content: [{ type: "input_text", text: "<environment_context>\n<cwd>/ws</cwd>\n</environment_context>" }] } },
      { type: "response_item", payload: { type: "message", role: "assistant", content: [{ type: "output_text", text: "Done." }] } },
    );
    expect(messages(events)).toEqual([
      { role: "assistant", text: "Done." },
      { role: "assistant", text: "Done." },
    ]);
  });

  test("identical text in a later turn from the other source is not dropped as a mirror", () => {
    const eventUser = (message: string) => ({ type: "event_msg", payload: { type: "user_message", message } });
    const itemUser = (text: string) => ({
      type: "response_item",
      payload: { type: "message", role: "user", content: [{ type: "input_text", text }] },
    });
    const eventAgent = (message: string) => ({ type: "event_msg", payload: { type: "agent_message", message } });
    const itemAgent = (text: string) => ({
      type: "response_item",
      payload: { type: "message", role: "assistant", content: [{ type: "output_text", text }] },
    });

    // Turn boundary.
    expect(messages(feed(
      new CodexSessionParser(),
      eventUser("continue"),
      { type: "turn_context", payload: { cwd: "/ws" } },
      itemUser("continue"),
    ))).toEqual([{ role: "user", text: "continue" }, { role: "user", text: "continue" }]);

    // Tool call / output in between.
    expect(messages(feed(
      new CodexSessionParser(),
      eventAgent("Checking."),
      { type: "response_item", payload: { type: "function_call", name: "shell", call_id: "x1", arguments: JSON.stringify({ command: ["ls"] }) } },
      { type: "response_item", payload: { type: "function_call_output", call_id: "x1", output: "ok" } },
      itemAgent("Checking."),
    ))).toEqual([{ role: "assistant", text: "Checking." }, { role: "assistant", text: "Checking." }]);

    // Opposite role in between.
    expect(messages(feed(
      new CodexSessionParser(),
      eventUser("ok"),
      itemAgent("Sure."),
      itemUser("ok"),
    ))).toEqual([{ role: "user", text: "ok" }, { role: "assistant", text: "Sure." }, { role: "user", text: "ok" }]);

    // A different message from the same source in between.
    expect(messages(feed(
      new CodexSessionParser(),
      eventUser("a"),
      eventUser("b"),
      itemUser("a"),
    ))).toEqual([{ role: "user", text: "a" }, { role: "user", text: "b" }, { role: "user", text: "a" }]);

    // Task boundary in between.
    expect(messages(feed(
      new CodexSessionParser(),
      eventAgent("Done."),
      { type: "event_msg", payload: { type: "task_complete" } },
      { type: "event_msg", payload: { type: "task_started" } },
      itemAgent("Done."),
    ))).toEqual([{ role: "assistant", text: "Done." }, { role: "assistant", text: "Done." }]);
  });

  test("event_msg-only and response_item-only rollouts still emit every turn", () => {
    const onlyEvents = feed(
      new CodexSessionParser(),
      { type: "event_msg", payload: { type: "user_message", message: "a" } },
      { type: "event_msg", payload: { type: "agent_message", message: "b" } },
    );
    const onlyItems = feed(
      new CodexSessionParser(),
      { type: "response_item", payload: { type: "message", role: "user", content: "a" } },
      { type: "response_item", payload: { type: "message", role: "assistant", content: [{ type: "output_text", text: "b" }] } },
    );
    const expected = [{ role: "user", text: "a" }, { role: "assistant", text: "b" }];
    expect(messages(onlyEvents)).toEqual(expected);
    expect(messages(onlyItems)).toEqual(expected);
  });
});

describe("Codex adapter: bounded, fail-closed observed paths (PR #17 review)", () => {
  const begin = (cwd: string | undefined, callId = "n1") => ({
    type: "event_msg",
    payload: { type: "exec_command_begin", call_id: callId, command: ["ls"], ...(cwd ? { cwd } : {}) },
  });
  const fnCall = (callId: string, args: Record<string, unknown>) => ({
    type: "response_item",
    payload: { type: "function_call", name: "read", call_id: callId, arguments: JSON.stringify(args) },
  });
  const end = (callId = "n1") => ({ type: "event_msg", payload: { type: "exec_command_end", call_id: callId, stdout: "x" } });
  const completionsOf = (events: RawAgentEvent[]) =>
    events.filter((ev) => ev.kind === "tool_call" && ev.summary.endsWith("(completed)"));
  const scope = (repoPath: string) => ({ cutoff: { mode: "all" as const }, filter: { repoPath } });

  test("blocklist checks context.repoPath: a denied workspace directory is blocked in any position", () => {
    const blocklist = new PathSourceBlocklist();
    for (const denied of ["/ws/.ssh", "/ws/.env"]) {
      for (const dirs of [
        [denied, "/ws/a", "/ws/b"],
        ["/ws/a", denied, "/ws/b"],
        ["/ws/a", "/ws/b", denied],
      ]) {
        const events = feed(
          new CodexSessionParser(),
          { type: "session_meta", payload: { cwd: "/ws" } },
          ...dirs.map((d) => begin(d)),
          end(),
        );
        const completion = completionsOf(events)[0]!;
        expect(blocklist.checkEvent(completion)).toEqual({ blocked: true, reason: "blocked_path" });
        // Containment alone would have passed: the directory is inside the workspace.
        expect(verifyEventWorkspaceContainment(completion, "/ws")).toEqual({ allowed: true });
      }
    }
    // A bare repoPath on any event is checked too.
    expect(blocklist.checkEvent({ id: "x", ts: 1, kind: "tool_call", toolName: "t", summary: "s", context: { repoPath: "/ws/.ssh" } }))
      .toEqual({ blocked: true, reason: "blocked_path" });
  });

  test("implicit start, explicit start naming the session cwd, then a subdir keeps BOTH on completion", () => {
    const events = feed(
      new CodexSessionParser(),
      { type: "session_meta", payload: { cwd: "/ws" } },
      begin(undefined),
      begin("/ws"),
      begin("/ws/sub"),
      end(),
    );
    const completion = completionsOf(events)[0]!;
    const ctx = completion.context!;
    expect(ctx.repoPath).toBe("/ws");
    expect(ctx.extraPaths).toContain("/ws/sub");
    expect([ctx.repoPath, ...(ctx.extraPaths ?? [])]).toEqual(["/ws", "/ws/sub"]);
    // Narrowing the scope to the subdirectory must reject the call that also ran in /ws.
    expect(evaluateScope(completion, scope("/ws/sub"))).toEqual({ allowed: false, reason: "repo_mismatch" });
  });

  test("two starts naming files in different directories: every file must be in scope", () => {
    const events = feed(
      new CodexSessionParser(),
      { type: "session_meta", payload: { cwd: "/ws" } },
      fnCall("n1", { path: "/ws/other/secret.ts" }),
      fnCall("n1", { path: "/ws/shared/ok.ts" }),
      end(),
    );
    const completion = completionsOf(events)[0]!;
    expect(completion.kind === "tool_call" && completion.filePath).toBe("/ws/other/secret.ts");
    expect(completion.context!.extraPaths).toEqual(["/ws/shared/ok.ts"]);
    expect(evaluateScope(completion, scope("/ws/shared"))).toEqual({ allowed: false, reason: "repo_mismatch" });
    // The reverse order also fails: the primary file is fine, the extra one is not.
    const reversed = feed(
      new CodexSessionParser(),
      { type: "session_meta", payload: { cwd: "/ws" } },
      fnCall("n1", { path: "/ws/shared/ok.ts" }),
      fnCall("n1", { path: "/ws/other/secret.ts" }),
      end(),
    );
    expect(evaluateScope(completionsOf(reversed)[0]!, scope("/ws/shared"))).toEqual({ allowed: false, reason: "repo_mismatch" });
  });

  test("relative file paths resolve against their own start's directory", () => {
    // start 1: foreign dir + relative file; start 2: workspace dir + relative file.
    const events = feed(
      new CodexSessionParser(),
      { type: "session_meta", payload: { cwd: "/ws" } },
      fnCall("n1", { path: "secret.txt", workdir: "/outside/repo" }),
      fnCall("n1", { path: "ok.txt", workdir: "/ws" }),
      end(),
    );
    const completion = completionsOf(events)[0]!;
    expect(completion.context!.extraPaths).toEqual(["/ws", "/ws/ok.txt"]);
    expect(completion.context!.repoPath).toBe("/outside/repo");
    expect(verifyEventWorkspaceContainment(completion, "/ws")).toMatchObject({ allowed: false, offendingPath: "/outside/repo" });

    // Swapped: a workspace dir first, the relative foreign file second.
    const swapped = feed(
      new CodexSessionParser(),
      { type: "session_meta", payload: { cwd: "/ws" } },
      fnCall("n1", { path: "ok.txt", workdir: "/ws" }),
      fnCall("n1", { path: "secret.txt", workdir: "/outside/repo" }),
      end(),
    );
    const swappedCompletion = completionsOf(swapped)[0]!;
    expect(swappedCompletion.context!.extraPaths).toContain("/outside/repo/secret.txt");
    expect(swappedCompletion.context!.extraPaths).not.toContain("secret.txt");
    expect(verifyEventWorkspaceContainment(swappedCompletion, "/ws")).toMatchObject({ allowed: false });
    expect(evaluateScope(swappedCompletion, scope("/ws"))).toEqual({ allowed: false, reason: "repo_mismatch" });

    // `..` climbing out of the narrowed scope is attributed to the start's own directory.
    const climb = feed(
      new CodexSessionParser(),
      { type: "session_meta", payload: { cwd: "/ws" } },
      fnCall("n1", { path: "../other/x.ts", workdir: "/ws/sub" }),
      fnCall("n1", { path: "y.ts", workdir: "/ws/sub" }),
      end(),
    );
    const climbCompletion = completionsOf(climb)[0]!;
    expect(evaluateScope(climbCompletion, scope("/ws/sub"))).toEqual({ allowed: false, reason: "repo_mismatch" });
  });

  test("a pending call survives more than 4,096 intervening calls", () => {
    const parser = new CodexSessionParser();
    const records: unknown[] = [
      { type: "session_meta", payload: { cwd: "/ws" } },
      begin("/ws", "keep"),
      begin("/ws/sub", "keep"),
      begin("/outside/repo", "keep"),
    ];
    for (let i = 0; i < 4_100; i++) records.push(begin("/ws", `other-${i}`), end(`other-${i}`));
    // A late mirrored start of the long-pending call must still be recognized as already seen.
    records.push(begin("/outside/repo", "keep"), end("keep"));
    const events = feed(parser, ...records);
    const completion = completionsOf(events).at(-1)!;
    expect(completion.context!.extraPaths).toContain("/outside/repo");
    expect(verifyEventWorkspaceContainment(completion, "/ws")).toMatchObject({ allowed: false, offendingPath: "/outside/repo" });
    expect(events.filter((ev) => ev.kind === "tool_call" && !ev.summary.endsWith("(completed)") && ev.context?.repoPath === "/outside/repo"))
      .toHaveLength(1);
  });

  test("more than 64 distinct observed paths on one call fails closed without unbounded growth", () => {
    const records: unknown[] = [{ type: "session_meta", payload: { cwd: "/ws" } }];
    for (let i = 0; i < 200; i++) records.push(begin(`/ws/d${i}`));
    records.push(end());
    const events = feed(new CodexSessionParser(), ...records);
    const completion = completionsOf(events)[0]!;
    const extras = completion.context!.extraPaths ?? [];
    expect(extras.length).toBeLessThanOrEqual(64);
    expect(completion.context!.observedPathsOverflowed).toBe(true);
    expect(verifyEventWorkspaceContainment(completion, "/ws")).toMatchObject({ allowed: false, reason: "workspace_drift" });
    expect(evaluateScope(completion, scope("/ws"))).toEqual({ allowed: false, reason: "repo_mismatch" });
    expect(new PathSourceBlocklist().checkEvent(completion)).toEqual({ blocked: true, reason: "blocked_path" });
    // Every start emitted after the overflow is flagged as well; early starts stay clean and O(1).
    const starts = events.filter((ev) => ev.kind === "tool_call" && !ev.summary.endsWith("(completed)"));
    expect(starts.at(-1)!.context!.observedPathsOverflowed).toBe(true);
    expect(starts[0]!.context!.observedPathsOverflowed).toBeUndefined();
    for (const start of starts) expect(start.context!.extraPaths).toBeUndefined();
  });

  test("file paths count toward the per-call cap too", () => {
    const records: unknown[] = [{ type: "session_meta", payload: { cwd: "/ws" } }];
    for (let i = 0; i < 100; i++) records.push(fnCall("n1", { path: `/ws/f${i}.txt` }));
    records.push(end());
    const completion = completionsOf(feed(new CodexSessionParser(), ...records))[0]!;
    expect(completion.context!.observedPathsOverflowed).toBe(true);
    expect((completion.context!.extraPaths ?? []).length).toBeLessThanOrEqual(64);
  });

  test("a relative primary file is anchored to its own start's directory on starts AND completions", () => {
    const root = mkdtempSync(join(tmpdir(), "peekfeed-codex-anchor-"));
    try {
      const ws = join(root, "ws");
      const outside = join(root, "outside");
      mkdirSync(join(ws, "sub"), { recursive: true });
      mkdirSync(outside);
      writeFileSync(join(outside, "secret.txt"), "synthetic");
      symlinkSync(join(outside, "secret.txt"), join(ws, "sub", "link.txt"));
      const events = feed(
        new CodexSessionParser(),
        { type: "session_meta", payload: { cwd: ws } },
        fnCall("n1", { path: "link.txt", workdir: join(ws, "sub") }),
        end(),
      );
      const start = events.find((ev) => ev.kind === "tool_call" && !ev.summary.endsWith("(completed)"))!;
      const completion = completionsOf(events)[0]!;
      for (const ev of [start, completion]) {
        expect(ev.kind === "tool_call" && ev.filePath).toBe(join(ws, "sub", "link.txt"));
        expect(verifyEventWorkspaceContainment(ev, ws)).toMatchObject({ allowed: false });
      }
    } finally {
      rmSync(root, { recursive: true, force: true });
    }
  });

  test("a session cwd change between two implicit starts is emitted and preserved", () => {
    for (const changed of ["/outside/repo", "/ws/.ssh"]) {
      const events = feed(
        new CodexSessionParser(),
        { type: "session_meta", payload: { cwd: "/ws" } },
        begin(undefined),
        { type: "turn_context", payload: { cwd: changed } },
        begin(undefined),
        end(),
      );
      const starts = events.filter((ev) => ev.kind === "tool_call" && !ev.summary.endsWith("(completed)"));
      expect(starts.map((ev) => ev.context?.repoPath)).toEqual(["/ws", changed]);
      const completion = completionsOf(events)[0]!;
      expect([completion.context!.repoPath, ...(completion.context!.extraPaths ?? [])]).toContain(changed);
      if (changed === "/ws/.ssh") {
        // Inside the workspace (drift guard allows it) but a denied directory: the blocklist stops it.
        expect(new PathSourceBlocklist().checkEvent(completion)).toEqual({ blocked: true, reason: "blocked_path" });
      } else {
        expect(verifyEventWorkspaceContainment(completion, "/ws")).toMatchObject({ allowed: false });
        expect(evaluateScope(completion, scope("/ws"))).toEqual({ allowed: false, reason: "repo_mismatch" });
      }
    }
  });

  test("implicit then explicit directories are all retained on the completion", () => {
    const run = (...dirs: Array<string | undefined>) =>
      completionsOf(
        feed(new CodexSessionParser(), { type: "session_meta", payload: { cwd: "/ws" } }, ...dirs.map((d) => begin(d)), end()),
      )[0]!;
    const both = run(undefined, "/ws", "/ws/sub");
    expect(new Set([both.context!.repoPath, ...(both.context!.extraPaths ?? [])])).toEqual(new Set(["/ws", "/ws/sub"]));
    const sub = run(undefined, "/ws/sub");
    expect(sub.context!.repoPath).toBe("/ws/sub");
    expect(sub.context!.extraPaths).toContain("/ws");
  });

  test("an overflowed completion fails closed under unfiltered and branch-only scopes", () => {
    const records: unknown[] = [{ type: "session_meta", payload: { cwd: "/ws", git: { branch: "main" } } }];
    for (let i = 0; i < 100; i++) records.push(begin(`/ws/d${i}`));
    records.push(end());
    const completion = completionsOf(feed(new CodexSessionParser(), ...records))[0]!;
    expect(completion.context!.observedPathsOverflowed).toBe(true);
    expect(evaluateScope(completion, { cutoff: { mode: "all" } })).toEqual({ allowed: false, reason: "repo_mismatch" });
    expect(evaluateScope(completion, { cutoff: { mode: "all" }, filter: { branch: "main" } })).toEqual({
      allowed: false,
      reason: "repo_mismatch",
    });
  });

  test("malformed turn_context or session_meta cwd taints tracked workspace until a valid cwd arrives", () => {
    const workspaceDir = mkdtempSync(join(tmpdir(), "peekfeed-codex-cwd-taint-"));
    try {
      const malformedCwds: unknown[] = [
        null,
        "",
        "   ",
        123,
        { path: workspaceDir },
        [workspaceDir],
        `${workspaceDir}\n/outside`,
        `${workspaceDir}\0/outside`,
      ];

      for (const recordType of ["turn_context", "session_meta"] as const) {
        for (const badCwd of malformedCwds) {
          const parser = new CodexSessionParser();
          const before = feed(
            parser,
            { type: "turn_context", payload: { cwd: workspaceDir, git: { branch: "main" } } },
            { type: "event_msg", payload: { type: "agent_message", message: "Valid turn before taint" } },
          );
          expect(before).toHaveLength(1);
          expect(verifyEventWorkspaceContainment(before[0]!, workspaceDir)).toEqual({ allowed: true });

          // Malformed cwd update MUST clear/taint tracked cwd rather than keeping the previous valid cwd.
          const afterTaint = feed(
            parser,
            { type: recordType, payload: { cwd: badCwd } },
            // A subsequent turn_context that omits `cwd` must preserve the tainted state.
            { type: "turn_context", payload: { git: { branch: "feature" } } },
            { type: "event_msg", payload: { type: "agent_message", message: "Message under malformed cwd" } },
            {
              type: "response_item",
              payload: {
                type: "function_call",
                name: "shell",
                call_id: "rel-under-taint",
                arguments: JSON.stringify({ command: ["ls"], workdir: "sub" }),
              },
            },
          );
          expect(afterTaint).toHaveLength(2);
          for (const ev of afterTaint) {
            expect(ev.context?.repoPath).toBe("");
            expect(verifyEventWorkspaceContainment(ev, workspaceDir)).toMatchObject({
              allowed: false,
              reason: "workspace_drift",
            });
            expect(evaluateScope(ev, scope(workspaceDir))).toEqual({
              allowed: false,
              reason: "repo_mismatch",
            });
            expect(new PathSourceBlocklist().checkEvent(ev)).toEqual({
              blocked: true,
              reason: "blocked_path",
            });
          }

          // Recover cleanly once a valid in-workspace turn_context arrives.
          const recovered = feed(
            parser,
            { type: "turn_context", payload: { cwd: workspaceDir } },
            { type: "event_msg", payload: { type: "agent_message", message: "Recovered after valid cwd" } },
          );
          expect(recovered).toHaveLength(1);
          expect(recovered[0]!.context?.repoPath).toBe(workspaceDir);
          expect(verifyEventWorkspaceContainment(recovered[0]!, workspaceDir)).toEqual({ allowed: true });
          expect(evaluateScope(recovered[0]!, scope(workspaceDir))).toEqual({ allowed: true });
        }
      }
    } finally {
      rmSync(workspaceDir, { recursive: true, force: true });
    }
  });

  test("conflicting in-workspace workdir and out-of-workspace cwd fail containment on BOTH start and completion stdout", () => {
    const rootDir = mkdtempSync(join(tmpdir(), "peekfeed-codex-conflict-dir-"));
    const workspaceDir = join(rootDir, "workspace");
    const outsideDir = join(rootDir, "outside-repo");
    mkdirSync(workspaceDir, { recursive: true });
    mkdirSync(outsideDir, { recursive: true });
    try {
      // 1. function_call with in-workspace workdir and out-of-workspace cwd + function_call_output carrying stdout
      const parser = new CodexSessionParser();
      const events = feed(
        parser,
        { type: "session_meta", payload: { cwd: workspaceDir, git: { branch: "main" } } },
        {
          type: "response_item",
          payload: {
            type: "function_call",
            name: "shell",
            call_id: "conflict-1",
            arguments: JSON.stringify({
              command: ["cat", "README.md"],
              workdir: workspaceDir,
              cwd: outsideDir,
            }),
          },
        },
        {
          type: "response_item",
          payload: {
            type: "function_call_output",
            call_id: "conflict-1",
            output: "SYNTHETIC_FOREIGN_STDOUT",
          },
        },
      );
      expect(events).toHaveLength(2);
      const [startEv, endEv] = events;
      expect(startEv!.kind).toBe("tool_call");
      expect(endEv!.kind).toBe("tool_call");
      if (endEv!.kind === "tool_call") {
        expect(endEv.rawStdout).toBe("SYNTHETIC_FOREIGN_STDOUT");
      }
      for (const ev of [startEv!, endEv!]) {
        expect([ev.context?.repoPath, ...(ev.context?.extraPaths ?? [])]).toContain(outsideDir);
        expect(verifyEventWorkspaceContainment(ev, workspaceDir)).toEqual({
          allowed: false,
          reason: "workspace_drift",
          offendingPath: outsideDir,
        });
        expect(evaluateScope(ev, scope(workspaceDir))).toEqual({
          allowed: false,
          reason: "repo_mismatch",
        });
      }

      // 2. Malformed secondary dir key alongside valid in-workspace workdir fails closed on both start and completion
      const malformedEvents = feed(
        parser,
        {
          type: "response_item",
          payload: {
            type: "function_call",
            name: "shell",
            call_id: "conflict-malformed",
            arguments: JSON.stringify({
              command: ["ls"],
              workdir: workspaceDir,
              cwd: "",
            }),
          },
        },
        {
          type: "response_item",
          payload: {
            type: "function_call_output",
            call_id: "conflict-malformed",
            output: "SYNTHETIC_MALFORMED_STDOUT",
          },
        },
      );
      expect(malformedEvents).toHaveLength(2);
      for (const ev of malformedEvents) {
        expect(verifyEventWorkspaceContainment(ev, workspaceDir)).toMatchObject({
          allowed: false,
          reason: "workspace_drift",
        });
        expect(evaluateScope(ev, scope(workspaceDir))).toEqual({
          allowed: false,
          reason: "repo_mismatch",
        });
        expect(new PathSourceBlocklist().checkEvent(ev)).toEqual({
          blocked: true,
          reason: "blocked_path",
        });
      }

      // 3. Conflicting dir keys across exec_command_begin, local_shell_call, spawn_agent, and apply_patch
      const otherFormEvents = feed(
        parser,
        {
          type: "event_msg",
          payload: {
            type: "exec_command_begin",
            call_id: "conflict-exec",
            command: ["ls"],
            workdir: workspaceDir,
            cwd: outsideDir,
          },
        },
        {
          type: "event_msg",
          payload: {
            type: "exec_command_end",
            call_id: "conflict-exec",
            stdout: "SYNTHETIC_EXEC_STDOUT",
          },
        },
        {
          type: "response_item",
          payload: {
            type: "local_shell_call",
            call_id: "conflict-local",
            action: {
              type: "exec",
              command: ["ls"],
              working_directory: workspaceDir,
              workdir: outsideDir,
            },
          },
        },
        {
          type: "response_item",
          payload: {
            type: "function_call_output",
            call_id: "conflict-local",
            output: "SYNTHETIC_LOCAL_STDOUT",
          },
        },
        {
          type: "response_item",
          payload: {
            type: "function_call",
            name: "spawn_agent",
            call_id: "conflict-sub",
            arguments: JSON.stringify({
              role: "helper",
              workdir: workspaceDir,
              working_dir: outsideDir,
            }),
          },
        },
        {
          type: "response_item",
          payload: {
            type: "function_call_output",
            call_id: "conflict-sub",
            output: "SYNTHETIC_SUB_OUT",
          },
        },
        {
          type: "response_item",
          payload: {
            type: "function_call",
            name: "apply_patch",
            call_id: "conflict-patch",
            arguments: JSON.stringify({
              workdir: workspaceDir,
              cwd: outsideDir,
              patch: "*** Begin Patch\n*** Update File: README.md\n@@\n-a\n+b\n*** End Patch",
            }),
          },
        },
      );
      expect(otherFormEvents).toHaveLength(7);
      for (const ev of otherFormEvents) {
        expect(verifyEventWorkspaceContainment(ev, workspaceDir)).toEqual({
          allowed: false,
          reason: "workspace_drift",
          offendingPath: outsideDir,
        });
        expect(evaluateScope(ev, scope(workspaceDir))).toEqual({
          allowed: false,
          reason: "repo_mismatch",
        });
      }
    } finally {
      rmSync(rootDir, { recursive: true, force: true });
    }
  });

  test("POSIX completion directory matching preserves literal trailing backslashes and retains exact end path for containment", () => {
    // Platform-appropriate separator rules: POSIX never strips literal trailing `\`, while
    // Windows (`win32`) and explicit Windows drive/UNC paths still normalize trailing `\` and `/`.
    expect(normalizeDirForCompare("/ws/dir", "linux")).toBe("/ws/dir");
    expect(normalizeDirForCompare("/ws/dir/", "linux")).toBe("/ws/dir");
    expect(normalizeDirForCompare("/ws/dir\\", "linux")).toBe("/ws/dir\\");
    expect(normalizeDirForCompare("/ws/dir\\/", "linux")).toBe("/ws/dir\\");
    expect(normalizeDirForCompare("/ws/dir", "linux")).not.toBe(normalizeDirForCompare("/ws/dir\\", "linux"));
    expect(normalizeDirForCompare("C:\\ws\\dir\\", "linux")).toBe("C:\\ws\\dir");
    expect(normalizeDirForCompare("C:\\ws\\dir/", "linux")).toBe("C:\\ws\\dir");
    expect(normalizeDirForCompare("\\\\server\\share\\", "linux")).toBe("\\\\server\\share");
    expect(normalizeDirForCompare("C:\\ws\\dir\\", "win32")).toBe("C:\\ws\\dir");

    if (process.platform === "win32") {
      return;
    }

    const rootDir = mkdtempSync(join(tmpdir(), "peekfeed-codex-posix-bs-"));
    try {
      const workspaceDir = join(rootDir, "ws");
      const outsideDir = join(rootDir, "outside");
      const safeSubdir = join(workspaceDir, "dir");
      const backslashSubdir = join(workspaceDir, "dir\\");
      mkdirSync(safeSubdir, { recursive: true });
      mkdirSync(outsideDir, { recursive: true });
      // On POSIX, `dir\` is a distinct directory entry; point it outside workspace to verify drift detection.
      symlinkSync(outsideDir, backslashSubdir);

      // 1) Explicit start in `dir` + exec_command_end naming `dir\` -> distinct POSIX dirs conflict -> fail closed.
      const explicitConflictEvents = feed(
        new CodexSessionParser(),
        { type: "session_meta", payload: { cwd: workspaceDir } },
        {
          type: "event_msg",
          payload: {
            type: "exec_command_begin",
            call_id: "bs-conflict-1",
            command: ["echo", "ok"],
            workdir: safeSubdir,
          },
        },
        {
          type: "event_msg",
          payload: {
            type: "exec_command_end",
            call_id: "bs-conflict-1",
            workdir: backslashSubdir,
            stdout: "SYNTHETIC_POSIX_BACKSLASH_CONFLICT_SECRET",
          },
        },
      );
      expect(explicitConflictEvents.filter((ev) => ev.kind === "tool_call" && ev.summary.endsWith("(completed)"))).toHaveLength(0);

      // 2) Implicit start under session cwd `dir` + exec_command_end naming `dir\` ->
      //    parser MUST retain the exact end path `dir\` (not substitute `dir`) so drift guard blocks it!
      const implicitEndEvents = feed(
        new CodexSessionParser(),
        { type: "session_meta", payload: { cwd: safeSubdir } },
        {
          type: "response_item",
          payload: {
            type: "function_call",
            call_id: "bs-implicit-1",
            name: "shell",
            arguments: JSON.stringify({ command: "echo hi" }),
          },
        },
        {
          type: "event_msg",
          payload: {
            type: "exec_command_end",
            call_id: "bs-implicit-1",
            workdir: backslashSubdir,
            stdout: "SYNTHETIC_POSIX_BACKSLASH_DRIFT_SECRET",
          },
        },
      );
      const completion = implicitEndEvents.find((ev) => ev.kind === "tool_call" && ev.summary.endsWith("(completed)"));
      expect(completion).toBeDefined();
      expect(completion!.context?.repoPath).toBe(backslashSubdir);
      expect(completion!.context?.extraPaths).toContain(safeSubdir);
      expect(verifyEventWorkspaceContainment(completion!, workspaceDir)).toMatchObject({
        allowed: false,
        reason: "workspace_drift",
      });

      // 3) Dual end-record keys (`workdir: dir`, `cwd: dir\`) conflict on POSIX and fail closed.
      const dualEndEvents = feed(
        new CodexSessionParser(),
        { type: "session_meta", payload: { cwd: safeSubdir } },
        {
          type: "response_item",
          payload: {
            type: "function_call",
            call_id: "bs-dual-end-1",
            name: "shell",
            arguments: JSON.stringify({ command: "echo hi" }),
          },
        },
        {
          type: "event_msg",
          payload: {
            type: "exec_command_end",
            call_id: "bs-dual-end-1",
            workdir: safeSubdir,
            cwd: backslashSubdir,
            stdout: "SYNTHETIC_POSIX_DUAL_END_SECRET",
          },
        },
      );
      expect(dualEndEvents.filter((ev) => ev.kind === "tool_call" && ev.summary.endsWith("(completed)"))).toHaveLength(0);
    } finally {
      rmSync(rootDir, { recursive: true, force: true });
    }
  });
});

describe("Codex adapter: role normalization and mirror timestamp/cutoff eligibility", () => {
  test("normalizes mixed-case/padded roles so developer/system stay blocked and drops unrecognized explicit roles", () => {
    const parser = new CodexSessionParser();
    const blocklist = new PathSourceBlocklist();
    const pipeline = new RedactionPipeline();
    const session = new SharedStreamSession({
      publisher: { kind: "codex" },
      admissionMode: "auto",
      scope: { kind: "session", cutoff: { mode: "all" } },
    });
    session.knock();

    const tsBase = Date.parse("2026-12-06T03:00:00.000Z");
    const parseRecord = (role: unknown, text: string, idx: number, omitRole = false) =>
      parser.parseLine(
        JSON.stringify({
          timestamp: tsBase + idx * 1_000,
          type: "response_item",
          payload: {
            type: "message",
            ...(omitRole ? {} : { role }),
            content: [{ type: "output_text", text }],
          },
        }),
        tsBase + idx * 1_000,
      );

    // 1. Mixed-case / padded developer and system roles normalize and are blocked by PathSourceBlocklist & projection.
    const devEvents = parseRecord(" Developer ", "synthetic instruction", 1);
    expect(devEvents).toHaveLength(1);
    expect(devEvents[0]).toMatchObject({ kind: "message", role: "developer", text: "synthetic instruction" });
    expect(blocklist.checkEvent(devEvents[0]!)).toEqual({ blocked: true, reason: "blocked_source" });
    expect(pipeline.project(devEvents[0]!, 1)).toEqual({ status: "dropped", reason: "blocked_source" });
    expect(session.ingest(devEvents[0]!)).toEqual({ status: "dropped", reason: "blocked_source" });

    const sysEvents = parseRecord("SYSTEM", "synthetic system policy", 2);
    expect(sysEvents).toHaveLength(1);
    expect(sysEvents[0]).toMatchObject({ kind: "message", role: "system", text: "synthetic system policy" });
    expect(blocklist.checkEvent(sysEvents[0]!)).toEqual({ blocked: true, reason: "blocked_source" });
    expect(pipeline.project(sysEvents[0]!, 2)).toEqual({ status: "dropped", reason: "blocked_source" });
    expect(session.ingest(sysEvents[0]!)).toEqual({ status: "dropped", reason: "blocked_source" });

    // Defense-in-depth: blocklist also normalizes mixed-case/padded roles directly.
    expect(
      blocklist.checkEvent({
        id: "direct-dev",
        ts: tsBase,
        kind: "message",
        role: " Developer " as "developer",
        text: "synthetic direct developer",
      }),
    ).toEqual({ blocked: true, reason: "blocked_source" });

    // 2. Unrecognized explicit roles (" tool ", empty, arbitrary strings, non-strings) are dropped instead of defaulting to assistant.
    const unrecognizedRoles: unknown[] = [
      " tool ",
      "TOOL",
      "function",
      "custom_internal",
      "",
      "   ",
      null,
      123,
      { role: "developer" },
    ];
    for (let i = 0; i < unrecognizedRoles.length; i += 1) {
      const dropped = parseRecord(unrecognizedRoles[i], `synthetic hidden ${i}`, 10 + i);
      expect(dropped).toEqual([]);
    }

    // 3. Mixed-case / padded user and assistant roles (and omitted role) normalize cleanly.
    const userEvents = parseRecord("  UsEr \t", "synthetic user turn", 30);
    expect(userEvents).toHaveLength(1);
    expect(userEvents[0]).toMatchObject({ kind: "message", role: "user", text: "synthetic user turn" });

    const assistantEvents = parseRecord(" ASSISTANT ", "synthetic assistant turn", 31);
    expect(assistantEvents).toHaveLength(1);
    expect(assistantEvents[0]).toMatchObject({ kind: "message", role: "assistant", text: "synthetic assistant turn" });

    const omittedRoleEvents = parseRecord(undefined, "synthetic omitted role turn", 32, true);
    expect(omittedRoleEvents).toHaveLength(1);
    expect(omittedRoleEvents[0]).toMatchObject({
      kind: "message",
      role: "assistant",
      text: "synthetic omitted role turn",
    });

    // 4. scrubCodexMessageText also normalizes role casing/whitespace.
    expect(
      scrubCodexMessageText("<environment_context><cwd>/ws</cwd></environment_context>\nVisible", " ASSISTANT "),
    ).toBe("<environment_context><cwd>/ws</cwd></environment_context>\nVisible");
    expect(
      scrubCodexMessageText("<environment_context><cwd>/ws</cwd></environment_context>\nVisible", " Developer "),
    ).toBe("Visible");
  });

  test("invalid timestamp record does not suppress its valid dated mirror in either direction (assistant, user, and tool calls)", () => {
    const validIso = "2026-12-06T04:00:00.000Z";
    const validTs = Date.parse(validIso);

    // 1. event_msg.agent_message ("bad" ts) -> response_item.message (valid ts): valid dated copy survives ingestion.
    {
      const parser = new CodexSessionParser();
      const first = parser.parseLine(
        JSON.stringify({
          timestamp: "bad",
          type: "event_msg",
          payload: { type: "agent_message", message: "synthetic assistant reply" },
        }),
      );
      expect(first).toHaveLength(1);
      expect(Number.isNaN(first[0]!.ts)).toBe(true);

      const second = parser.parseLine(
        JSON.stringify({
          timestamp: validIso,
          type: "response_item",
          payload: {
            type: "message",
            role: "assistant",
            content: [{ type: "output_text", text: "synthetic assistant reply" }],
          },
        }),
      );
      expect(second).toHaveLength(1);
      expect(second[0]).toMatchObject({
        kind: "message",
        role: "assistant",
        text: "synthetic assistant reply",
        ts: validTs,
      });

      const session = new SharedStreamSession({
        publisher: { kind: "codex" },
        admissionMode: "auto",
        scope: { kind: "session", cutoff: { mode: "all" } },
      });
      session.knock();
      expect(session.ingest(first[0]!)).toEqual({ status: "dropped", reason: "invalid_timestamp" });
      expect(session.ingest(second[0]!)).toMatchObject({ status: "emitted" });
    }

    // 2. Reverse direction: response_item.message ("bad" ts) -> event_msg.agent_message (valid ts).
    {
      const parser = new CodexSessionParser();
      const first = parser.parseLine(
        JSON.stringify({
          timestamp: "bad",
          type: "response_item",
          payload: {
            type: "message",
            role: "assistant",
            content: [{ type: "output_text", text: "synthetic reverse reply" }],
          },
        }),
      );
      expect(first).toHaveLength(1);
      expect(Number.isNaN(first[0]!.ts)).toBe(true);

      const second = parser.parseLine(
        JSON.stringify({
          timestamp: validIso,
          type: "event_msg",
          payload: { type: "agent_message", message: "synthetic reverse reply" },
        }),
      );
      expect(second).toHaveLength(1);
      expect(second[0]).toMatchObject({
        kind: "message",
        role: "assistant",
        text: "synthetic reverse reply",
        ts: validTs,
      });
    }

    // 3. User message mirrors in both directions (event_msg.user_message <-> response_item.message).
    {
      const p1 = new CodexSessionParser();
      p1.parseLine(
        JSON.stringify({
          timestamp: "bad",
          type: "event_msg",
          payload: { type: "user_message", message: "synthetic user prompt" },
        }),
      );
      const userMirror1 = p1.parseLine(
        JSON.stringify({
          timestamp: validIso,
          type: "response_item",
          payload: {
            type: "message",
            role: "user",
            content: [{ type: "input_text", text: "synthetic user prompt" }],
          },
        }),
      );
      expect(userMirror1).toHaveLength(1);
      expect(userMirror1[0]).toMatchObject({ kind: "message", role: "user", text: "synthetic user prompt", ts: validTs });

      const p2 = new CodexSessionParser();
      p2.parseLine(
        JSON.stringify({
          timestamp: null,
          type: "response_item",
          payload: {
            type: "message",
            role: "user",
            content: [{ type: "input_text", text: "synthetic user prompt 2" }],
          },
        }),
      );
      const userMirror2 = p2.parseLine(
        JSON.stringify({
          timestamp: validIso,
          type: "event_msg",
          payload: { type: "user_message", message: "synthetic user prompt 2" },
        }),
      );
      expect(userMirror2).toHaveLength(1);
      expect(userMirror2[0]).toMatchObject({ kind: "message", role: "user", text: "synthetic user prompt 2", ts: validTs });
    }

    // 4. An intervening invalid-timestamp message does not consume or clobber an active valid mirror run.
    {
      const parser = new CodexSessionParser();
      const first = parser.parseLine(
        JSON.stringify({
          timestamp: validIso,
          type: "event_msg",
          payload: { type: "agent_message", message: "synthetic deduped" },
        }),
      );
      const badIntervening = parser.parseLine(
        JSON.stringify({
          timestamp: "bad",
          type: "response_item",
          payload: {
            type: "message",
            role: "assistant",
            content: [{ type: "output_text", text: "synthetic deduped" }],
          },
        }),
      );
      const validMirror = parser.parseLine(
        JSON.stringify({
          timestamp: validTs + 10,
          type: "response_item",
          payload: {
            type: "message",
            role: "assistant",
            content: [{ type: "output_text", text: "synthetic deduped" }],
          },
        }),
      );
      expect(first).toHaveLength(1);
      expect(badIntervening).toHaveLength(1);
      expect(Number.isNaN(badIntervening[0]!.ts)).toBe(true);
      expect(validMirror).toEqual([]);
    }

    // 5. Tool mirrors: invalid-timestamp start/end does not suppress valid dated mirror AND still carries prior security paths.
    {
      const parser = new CodexSessionParser();
      parser.parseLine(JSON.stringify({ timestamp: validTs - 100, type: "session_meta", payload: { cwd: "/ws" } }));

      const badStart = parser.parseLine(
        JSON.stringify({
          timestamp: "bad",
          type: "event_msg",
          payload: { type: "exec_command_begin", call_id: "t-bad-1", command: ["echo", "hi"], cwd: "/ws" },
        }),
      );
      expect(badStart).toHaveLength(1);
      expect(Number.isNaN(badStart[0]!.ts)).toBe(true);

      const goodStart = parser.parseLine(
        JSON.stringify({
          timestamp: validTs,
          type: "response_item",
          payload: {
            type: "function_call",
            name: "shell",
            call_id: "t-bad-1",
            arguments: JSON.stringify({ command: ["echo", "hi"], workdir: "/ws" }),
          },
        }),
      );
      expect(goodStart).toHaveLength(1);
      expect(goodStart[0]).toMatchObject({ kind: "tool_call", ts: validTs });

      const badEnd = parser.parseLine(
        JSON.stringify({
          timestamp: "bad",
          type: "event_msg",
          payload: { type: "exec_command_end", call_id: "t-bad-1", stdout: "hi" },
        }),
      );
      expect(badEnd).toHaveLength(1);
      expect(Number.isNaN(badEnd[0]!.ts)).toBe(true);

      const goodEnd = parser.parseLine(
        JSON.stringify({
          timestamp: validTs + 50,
          type: "response_item",
          payload: { type: "function_call_output", call_id: "t-bad-1", output: "hi" },
        }),
      );
      expect(goodEnd).toHaveLength(1);
      expect(goodEnd[0]).toMatchObject({ kind: "tool_call", ts: validTs + 50, rawStdout: "hi" });
    }
  });

  test("pre-cutoff or omitted-timestamp copy does not suppress a valid post-cutoff dated mirror", () => {
    const cutoffTs = Date.parse("2026-12-06T05:00:00.000Z");

    // 1. Pre-cutoff event_msg -> post-cutoff response_item (assistant)
    {
      const parser = new CodexSessionParser({ sinceTs: cutoffTs });
      const pre = parser.parseLine(
        JSON.stringify({
          timestamp: cutoffTs - 1_000,
          type: "event_msg",
          payload: { type: "agent_message", message: "synthetic boundary reply" },
        }),
      );
      const post = parser.parseLine(
        JSON.stringify({
          timestamp: cutoffTs + 500,
          type: "response_item",
          payload: {
            type: "message",
            role: "assistant",
            content: [{ type: "output_text", text: "synthetic boundary reply" }],
          },
        }),
      );
      expect(pre).toHaveLength(1);
      expect(post).toHaveLength(1);
      expect(post[0]).toMatchObject({
        kind: "message",
        role: "assistant",
        text: "synthetic boundary reply",
        ts: cutoffTs + 500,
      });

      const session = new SharedStreamSession({
        publisher: { kind: "codex" },
        admissionMode: "auto",
        scope: { kind: "session", cutoff: { mode: "from_now", sinceTs: cutoffTs } },
      });
      session.knock();
      expect(session.ingest(pre[0]!)).toEqual({ status: "dropped", reason: "before_cutoff" });
      expect(session.ingest(post[0]!)).toMatchObject({ status: "emitted" });
    }

    // 2. Reverse direction: pre-cutoff response_item -> post-cutoff event_msg (user)
    {
      const parser = new CodexSessionParser({ sinceTs: cutoffTs });
      const pre = parser.parseLine(
        JSON.stringify({
          timestamp: cutoffTs - 500,
          type: "response_item",
          payload: {
            type: "message",
            role: "user",
            content: [{ type: "input_text", text: "synthetic boundary user" }],
          },
        }),
      );
      const post = parser.parseLine(
        JSON.stringify({
          timestamp: cutoffTs + 500,
          type: "event_msg",
          payload: { type: "user_message", message: "synthetic boundary user" },
        }),
      );
      expect(pre).toHaveLength(1);
      expect(post).toHaveLength(1);
      expect(post[0]).toMatchObject({
        kind: "message",
        role: "user",
        text: "synthetic boundary user",
        ts: cutoffTs + 500,
      });
    }

    // 3. Post-cutoff message -> delayed pre-cutoff mirror -> post-cutoff mirror still deduplicates cleanly.
    {
      const parser = new CodexSessionParser({ sinceTs: cutoffTs });
      const post1 = parser.parseLine(
        JSON.stringify({
          timestamp: cutoffTs + 100,
          type: "event_msg",
          payload: { type: "agent_message", message: "synthetic live msg" },
        }),
      );
      const delayedPre = parser.parseLine(
        JSON.stringify({
          timestamp: cutoffTs - 100,
          type: "response_item",
          payload: {
            type: "message",
            role: "assistant",
            content: [{ type: "output_text", text: "synthetic live msg" }],
          },
        }),
      );
      const post2 = parser.parseLine(
        JSON.stringify({
          timestamp: cutoffTs + 120,
          type: "response_item",
          payload: {
            type: "message",
            role: "assistant",
            content: [{ type: "output_text", text: "synthetic live msg" }],
          },
        }),
      );
      expect(post1).toHaveLength(1);
      expect(delayedPre).toHaveLength(1);
      expect(post2).toEqual([]);
    }

    // 4. Omitted-timestamp copy under preserveOmittedTimestamp does not suppress a dated mirror.
    {
      const parser = new CodexSessionParser();
      const omitted = parser.parseLine(
        JSON.stringify({
          type: "event_msg",
          payload: { type: "agent_message", message: "synthetic omitted then dated" },
        }),
        cutoffTs,
        { preserveOmittedTimestamp: true },
      );
      const dated = parser.parseLine(
        JSON.stringify({
          timestamp: cutoffTs + 250,
          type: "response_item",
          payload: {
            type: "message",
            role: "assistant",
            content: [{ type: "output_text", text: "synthetic omitted then dated" }],
          },
        }),
        cutoffTs,
        { preserveOmittedTimestamp: true },
      );
      expect(omitted).toHaveLength(1);
      expect(omitted[0]!.timestampOmitted).toBe(true);
      expect(dated).toHaveLength(1);
      expect(dated[0]!.timestampOmitted).toBeUndefined();
      expect(dated[0]!.ts).toBe(cutoffTs + 250);
    }

    // 5. suppressedByCutoff (e.g. from_now priming) does not suppress a subsequent live mirror.
    {
      const parser = new CodexSessionParser({ sinceTs: cutoffTs });
      parser.parseLine(
        JSON.stringify({
          timestamp: cutoffTs + 100,
          type: "event_msg",
          payload: { type: "agent_message", message: "synthetic primed skew" },
        }),
        cutoffTs,
        { suppressedByCutoff: true },
      );
      const liveMirror = parser.parseLine(
        JSON.stringify({
          timestamp: cutoffTs + 200,
          type: "response_item",
          payload: {
            type: "message",
            role: "assistant",
            content: [{ type: "output_text", text: "synthetic primed skew" }],
          },
        }),
      );
      expect(liveMirror).toHaveLength(1);
      expect(liveMirror[0]).toMatchObject({
        kind: "message",
        role: "assistant",
        text: "synthetic primed skew",
        ts: cutoffTs + 200,
      });
    }
  });

  test("pre-cutoff tool command is never disclosed on an eligible commandless live mirror while preserving drift and blocklist evidence", () => {
    const sinceTs = 1_000;
    const blocklist = new PathSourceBlocklist();

    // 1. Exact reproduction: tool start at 999 with `echo PRIVATE_DUMMY` + commandless exec_command_begin at 1001.
    {
      const parser = new CodexSessionParser({ sinceTs });
      parser.parseLine(JSON.stringify({ timestamp: 900, type: "session_meta", payload: { cwd: "/ws" } }));

      const preStart = parser.parseLine(
        JSON.stringify({
          timestamp: 999,
          type: "response_item",
          payload: {
            type: "function_call",
            call_id: "call-pre-cmd-1",
            name: "custom_private_tool",
            arguments: JSON.stringify({ command: "echo PRIVATE_DUMMY", workdir: "/ws" }),
          },
        }),
      );
      const liveMirror = parser.parseLine(
        JSON.stringify({
          timestamp: 1_001,
          type: "event_msg",
          payload: {
            type: "exec_command_begin",
            call_id: "call-pre-cmd-1",
            cwd: "/ws",
          },
        }),
      );
      const liveCompletion = parser.parseLine(
        JSON.stringify({
          timestamp: 1_002,
          type: "response_item",
          payload: {
            type: "function_call_output",
            call_id: "call-pre-cmd-1",
            output: "synthetic-ok",
          },
        }),
      );

      expect(preStart).toHaveLength(1);
      expect(liveMirror).toHaveLength(1);
      expect(liveMirror[0]).toMatchObject({
        kind: "tool_call",
        ts: 1_001,
        toolName: "exec_command",
        summary: "exec_command call",
        command: undefined,
      });
      expect(JSON.stringify({ ...liveMirror[0], context: undefined })).not.toContain("PRIVATE_DUMMY");
      expect(liveMirror[0]!.context?.extraCommands).toEqual(["echo PRIVATE_DUMMY"]);
      expect(JSON.stringify(liveMirror)).not.toContain("custom_private_tool");

      expect(liveCompletion).toHaveLength(1);
      expect(liveCompletion[0]).toMatchObject({
        kind: "tool_call",
        ts: 1_002,
        toolName: "exec_command",
        summary: "exec_command call (completed)",
        command: undefined,
      });
      expect(JSON.stringify({ ...liveCompletion[0], context: undefined })).not.toContain("PRIVATE_DUMMY");
      expect(liveCompletion[0]!.context?.extraCommands).toEqual(["echo PRIVATE_DUMMY"]);
      expect(JSON.stringify(liveCompletion)).not.toContain("custom_private_tool");

      const session = new SharedStreamSession({
        publisher: { kind: "codex" },
        admissionMode: "auto",
        scope: { kind: "session", cutoff: { mode: "from_now", sinceTs } },
        workspaceRoot: "/ws",
      });
      const guest = session.knock();
      expect(session.ingest(preStart[0]!)).toEqual({ status: "dropped", reason: "before_cutoff" });
      expect(session.ingest(liveMirror[0]!)).toMatchObject({ status: "emitted" });
      expect(session.ingest(liveCompletion[0]!)).toMatchObject({ status: "emitted" });

      const guestEvents = session.getRecentEventsForGuest(guest.guestId);
      const serialized = JSON.stringify(guestEvents);
      expect(guestEvents).toHaveLength(2);
      expect(serialized).not.toContain("PRIVATE_DUMMY");
      expect(serialized).not.toContain("extraCommands");
      expect(serialized).not.toContain("custom_private_tool");
    }

    // 2. Drift-guard evidence from the pre-cutoff 999 start is preserved on the 1001 commandless mirror.
    {
      const parser = new CodexSessionParser({ sinceTs });
      parser.parseLine(JSON.stringify({ timestamp: 900, type: "session_meta", payload: { cwd: "/ws" } }));
      parser.parseLine(
        JSON.stringify({
          timestamp: 999,
          type: "response_item",
          payload: {
            type: "function_call",
            call_id: "call-pre-drift",
            name: "shell",
            arguments: JSON.stringify({ command: "echo PRIVATE_DUMMY", workdir: "/outside/repo" }),
          },
        }),
      );
      const liveMirror = parser.parseLine(
        JSON.stringify({
          timestamp: 1_001,
          type: "event_msg",
          payload: { type: "exec_command_begin", call_id: "call-pre-drift", cwd: "/ws" },
        }),
      );
      expect(liveMirror).toHaveLength(1);
      expect(liveMirror[0]).toMatchObject({
        kind: "tool_call",
        command: undefined,
        summary: "exec_command call",
      });
      expect(JSON.stringify({ ...liveMirror[0], context: undefined })).not.toContain("PRIVATE_DUMMY");
      expect(liveMirror[0]!.context?.extraCommands).toEqual(["echo PRIVATE_DUMMY"]);
      expect(verifyEventWorkspaceContainment(liveMirror[0]!, "/ws")).toMatchObject({
        allowed: false,
        reason: "workspace_drift",
        offendingPath: "/outside/repo",
      });
    }

    // 3. Blocked-path file evidence from the 999 start is still enforced on the 1001 commandless mirror.
    {
      const parser = new CodexSessionParser({ sinceTs });
      parser.parseLine(JSON.stringify({ timestamp: 900, type: "session_meta", payload: { cwd: "/ws" } }));
      parser.parseLine(
        JSON.stringify({
          timestamp: 999,
          type: "response_item",
          payload: {
            type: "function_call",
            call_id: "call-pre-blocked-file",
            name: "read_file",
            arguments: JSON.stringify({
              command: "echo PRIVATE_DUMMY",
              file_path: "/ws/.env",
              workdir: "/ws",
            }),
          },
        }),
      );
      const liveMirror = parser.parseLine(
        JSON.stringify({
          timestamp: 1_001,
          type: "event_msg",
          payload: { type: "exec_command_begin", call_id: "call-pre-blocked-file", cwd: "/ws" },
        }),
      );
      expect(liveMirror).toHaveLength(1);
      expect(liveMirror[0]).toMatchObject({
        kind: "tool_call",
        command: undefined,
        summary: "exec_command call",
      });
      expect(JSON.stringify({ ...liveMirror[0], context: undefined })).not.toContain("PRIVATE_DUMMY");
      expect(liveMirror[0]!.context?.extraCommands).toEqual(["echo PRIVATE_DUMMY"]);
      expect(blocklist.checkEvent(liveMirror[0]!, { workspaceRoot: "/ws" })).toEqual({
        blocked: true,
        reason: "blocked_path",
      });
    }

    // 4. Blocked-path command-only evidence from the 999 start (`cat .env` in clean `/ws`) fails closed.
    {
      const parser = new CodexSessionParser({ sinceTs });
      parser.parseLine(JSON.stringify({ timestamp: 900, type: "session_meta", payload: { cwd: "/ws" } }));
      parser.parseLine(
        JSON.stringify({
          timestamp: 999,
          type: "response_item",
          payload: {
            type: "function_call",
            call_id: "call-pre-blocked-cmd",
            name: "shell",
            arguments: JSON.stringify({ command: "cat .env", workdir: "/ws" }),
          },
        }),
      );
      const liveMirror = parser.parseLine(
        JSON.stringify({
          timestamp: 1_001,
          type: "event_msg",
          payload: { type: "exec_command_begin", call_id: "call-pre-blocked-cmd", cwd: "/ws" },
        }),
      );
      const liveCompletion = parser.parseLine(
        JSON.stringify({
          timestamp: 1_002,
          type: "response_item",
          payload: { type: "function_call_output", call_id: "call-pre-blocked-cmd", output: "SYNTHETIC_DOTENV_BODY" },
        }),
      );
      expect(liveMirror).toEqual([]);
      expect(liveCompletion).toEqual([]);
    }

    // 5. Positive control: an eligible live mirror that supplies its own command still publishes it.
    {
      const parser = new CodexSessionParser({ sinceTs });
      parser.parseLine(JSON.stringify({ timestamp: 900, type: "session_meta", payload: { cwd: "/ws" } }));
      parser.parseLine(
        JSON.stringify({
          timestamp: 999,
          type: "response_item",
          payload: {
            type: "function_call",
            call_id: "call-live-supplies-cmd",
            name: "shell",
            arguments: JSON.stringify({ command: "echo PUBLIC_LIVE", workdir: "/ws" }),
          },
        }),
      );
      const liveMirror = parser.parseLine(
        JSON.stringify({
          timestamp: 1_001,
          type: "event_msg",
          payload: {
            type: "exec_command_begin",
            call_id: "call-live-supplies-cmd",
            command: ["echo", "PUBLIC_LIVE"],
            cwd: "/ws",
          },
        }),
      );
      expect(liveMirror).toHaveLength(1);
      expect(liveMirror[0]).toMatchObject({
        kind: "tool_call",
        ts: 1_001,
        command: "echo PUBLIC_LIVE",
        summary: "exec_command: echo PUBLIC_LIVE",
      });
    }
  });

  test("pre-cutoff completion does not suppress its eligible mirror while preserving security evidence and deduplicating later copies", () => {
    const sinceTs = 1_000;

    // 1. Exact reproduction: start at 1000, exec_command_end at 999, function_call_output at 1002, duplicate at 1003.
    {
      const parser = new CodexSessionParser({ sinceTs });
      parser.parseLine(JSON.stringify({ timestamp: 900, type: "session_meta", payload: { cwd: "/ws" } }));

      const start = parser.parseLine(
        JSON.stringify({
          timestamp: 1_000,
          type: "response_item",
          payload: {
            type: "function_call",
            call_id: "call-comp-1",
            name: "shell",
            arguments: JSON.stringify({ command: "echo hello", workdir: "/ws" }),
          },
        }),
      );
      const preEnd = parser.parseLine(
        JSON.stringify({
          timestamp: 999,
          type: "event_msg",
          payload: {
            type: "exec_command_end",
            call_id: "call-comp-1",
            stdout: "pre-cutoff-copy",
          },
        }),
      );
      const liveEnd = parser.parseLine(
        JSON.stringify({
          timestamp: 1_002,
          type: "response_item",
          payload: {
            type: "function_call_output",
            call_id: "call-comp-1",
            output: "eligible-copy",
          },
        }),
      );
      const dupEnd = parser.parseLine(
        JSON.stringify({
          timestamp: 1_003,
          type: "event_msg",
          payload: {
            type: "exec_command_end",
            call_id: "call-comp-1",
            stdout: "duplicate-copy",
          },
        }),
      );

      expect(start).toHaveLength(1);
      expect(preEnd).toHaveLength(1);
      expect(preEnd[0]!.ts).toBe(999);
      expect(liveEnd).toHaveLength(1);
      expect(liveEnd[0]).toMatchObject({
        kind: "tool_call",
        ts: 1_002,
        toolName: "shell",
        command: "echo hello",
        summary: "shell: echo hello (completed)",
        rawStdout: "eligible-copy",
      });
      expect(dupEnd).toEqual([]);

      const session = new SharedStreamSession({
        publisher: { kind: "codex" },
        admissionMode: "auto",
        scope: { kind: "session", cutoff: { mode: "from_now", sinceTs } },
        workspaceRoot: "/ws",
      });
      const guest = session.knock();
      expect(session.ingest(start[0]!)).toMatchObject({ status: "emitted" });
      expect(session.ingest(preEnd[0]!)).toEqual({ status: "dropped", reason: "before_cutoff" });
      expect(session.ingest(liveEnd[0]!)).toMatchObject({ status: "emitted" });
      expect(session.getRecentEventsForGuest(guest.guestId)).toHaveLength(2);
    }

    // 2. Security paths from the pre-cutoff 999 completion are preserved on the eligible 1002 completion.
    {
      const parser = new CodexSessionParser({ sinceTs });
      parser.parseLine(JSON.stringify({ timestamp: 900, type: "session_meta", payload: { cwd: "/ws" } }));

      parser.parseLine(
        JSON.stringify({
          timestamp: 1_000,
          type: "response_item",
          payload: {
            type: "function_call",
            call_id: "call-comp-drift",
            name: "shell",
            arguments: JSON.stringify({ command: "echo ok" }),
          },
        }),
      );
      parser.parseLine(
        JSON.stringify({
          timestamp: 999,
          type: "event_msg",
          payload: {
            type: "exec_command_end",
            call_id: "call-comp-drift",
            cwd: "/outside/repo",
            stdout: "pre",
          },
        }),
      );
      const liveEnd = parser.parseLine(
        JSON.stringify({
          timestamp: 1_002,
          type: "response_item",
          payload: {
            type: "function_call_output",
            call_id: "call-comp-drift",
            output: "post",
          },
        }),
      );
      expect(liveEnd).toHaveLength(1);
      expect(verifyEventWorkspaceContainment(liveEnd[0]!, "/ws")).toMatchObject({
        allowed: false,
        reason: "workspace_drift",
        offendingPath: "/outside/repo",
      });
    }

    // 3. A pre-cutoff completion's command is never disclosed onto a commandless call's eligible completion.
    {
      const parser = new CodexSessionParser({ sinceTs });
      parser.parseLine(JSON.stringify({ timestamp: 900, type: "session_meta", payload: { cwd: "/ws" } }));
      parser.parseLine(
        JSON.stringify({
          timestamp: 1_000,
          type: "event_msg",
          payload: { type: "exec_command_begin", call_id: "call-comp-pre-cmd", cwd: "/ws" },
        }),
      );
      parser.parseLine(
        JSON.stringify({
          timestamp: 999,
          type: "event_msg",
          payload: {
            type: "exec_command_end",
            call_id: "call-comp-pre-cmd",
            command: ["echo", "PRIVATE_DUMMY"],
            cwd: "/ws",
            stdout: "pre",
          },
        }),
      );
      const liveEnd = parser.parseLine(
        JSON.stringify({
          timestamp: 1_002,
          type: "response_item",
          payload: {
            type: "function_call_output",
            call_id: "call-comp-pre-cmd",
            output: "post",
          },
        }),
      );
      expect(liveEnd).toHaveLength(1);
      expect(liveEnd[0]).toMatchObject({
        kind: "tool_call",
        ts: 1_002,
        toolName: "exec_command",
        command: undefined,
        summary: "exec_command call (completed)",
      });
      expect(JSON.stringify({ ...liveEnd[0], context: undefined })).not.toContain("PRIVATE_DUMMY");
      expect(liveEnd[0]!.context?.extraCommands).toEqual(["echo PRIVATE_DUMMY"]);
      const session = new SharedStreamSession({
        publisher: { kind: "codex" },
        admissionMode: "auto",
        scope: { kind: "session", cutoff: { mode: "from_now", sinceTs } },
        workspaceRoot: "/ws",
      });
      const guest = session.knock();
      expect(session.ingest(liveEnd[0]!)).toMatchObject({ status: "emitted" });
      const guestSerialized = JSON.stringify(session.getRecentEventsForGuest(guest.guestId));
      expect(guestSerialized).not.toContain("PRIVATE_DUMMY");
      expect(guestSerialized).not.toContain("extraCommands");
    }
  });

  test("withheld pre-cutoff commands are enforced against session extraDenyPatterns via context.extraCommands and never projected to guests", () => {
    const sinceTs = 1_000;
    const parser = new CodexSessionParser({ sinceTs });
    parser.parseLine(JSON.stringify({ timestamp: 900, type: "session_meta", payload: { cwd: "/ws" } }));

    const preStart = parser.parseLine(
      JSON.stringify({
        timestamp: 999,
        type: "response_item",
        payload: {
          type: "function_call",
          call_id: "call-custom-deny",
          name: "shell",
          arguments: JSON.stringify({
            command: "cat custom-secret-dir/token.txt",
            workdir: "/ws",
          }),
        },
      }),
    );
    const liveCompletion = parser.parseLine(
      JSON.stringify({
        timestamp: 1_002,
        type: "response_item",
        payload: {
          type: "function_call_output",
          call_id: "call-custom-deny",
          output: "SYNTHETIC_CUSTOM_SECRET_STDOUT",
        },
      }),
    );

    expect(preStart).toHaveLength(1);
    expect(liveCompletion).toHaveLength(1);
    expect(liveCompletion[0]).toMatchObject({
      kind: "tool_call",
      ts: 1_002,
      toolName: "tool",
      command: undefined,
      rawStdout: "SYNTHETIC_CUSTOM_SECRET_STDOUT",
    });
    expect(liveCompletion[0]!.context?.extraCommands).toEqual(["cat custom-secret-dir/token.txt"]);

    const customBlocklist = new PathSourceBlocklist({
      extraDenyPatterns: ["**/custom-secret-dir/**"],
    });
    expect(customBlocklist.checkEvent(liveCompletion[0]!, { workspaceRoot: "/ws" })).toEqual({
      blocked: true,
      reason: "blocked_path",
    });
    // Malformed non-array / non-string extraCommands fail closed.
    expect(
      customBlocklist.checkEvent(
        {
          ...liveCompletion[0]!,
          context: { repoPath: "/ws", extraCommands: ["ok", 42 as unknown as string] },
        },
        { workspaceRoot: "/ws" },
      ),
    ).toEqual({ blocked: true, reason: "blocked_path" });

    const session = new SharedStreamSession({
      publisher: { kind: "codex" },
      admissionMode: "auto",
      scope: { kind: "session", cutoff: { mode: "from_now", sinceTs } },
      disclosure: { level: "activity_plus_chat", includeRawStdout: true },
      blocklist: { extraDenyPatterns: ["**/custom-secret-dir/**"] },
      workspaceRoot: "/ws",
    });
    const guest = session.knock();
    expect(session.ingest(preStart[0]!)).toEqual({ status: "dropped", reason: "before_cutoff" });
    expect(session.ingest(liveCompletion[0]!)).toEqual({ status: "dropped", reason: "blocked_path" });

    const guestEvents = session.getRecentEventsForGuest(guest.guestId);
    expect(guestEvents).toEqual([]);
    expect(JSON.stringify(guestEvents)).not.toContain("SYNTHETIC_CUSTOM_SECRET_STDOUT");
    expect(JSON.stringify(guestEvents)).not.toContain("custom-secret-dir");
    expect(JSON.stringify(guestEvents)).not.toContain("extraCommands");
  });

  test("eligible mirror does not expose pre-cutoff shell wrapper path while retaining it in context.extraCommands", () => {
    const sinceTs = 1_000;

    // 1. Pre-cutoff wrapped start -> eligible unwrapped start mirror -> eligible commandless completion.
    {
      const parser = new CodexSessionParser({ sinceTs });
      parser.parseLine(JSON.stringify({ timestamp: 900, type: "session_meta", payload: { cwd: "/ws" } }));

      parser.parseLine(
        JSON.stringify({
          timestamp: 999,
          type: "response_item",
          payload: {
            type: "function_call",
            call_id: "call-wrapper-mirror",
            name: "shell",
            arguments: JSON.stringify({
              command: '/opt/private-install/bin/bash -lc "echo ok"',
              workdir: "/ws",
            }),
          },
        }),
      );
      const liveMirror = parser.parseLine(
        JSON.stringify({
          timestamp: 1_001,
          type: "event_msg",
          payload: {
            type: "exec_command_begin",
            call_id: "call-wrapper-mirror",
            command: ["echo", "ok"],
            cwd: "/ws",
          },
        }),
      );
      const liveCompletion = parser.parseLine(
        JSON.stringify({
          timestamp: 1_002,
          type: "response_item",
          payload: {
            type: "function_call_output",
            call_id: "call-wrapper-mirror",
            output: "ok",
          },
        }),
      );

      expect(liveMirror).toHaveLength(1);
      expect(liveMirror[0]).toMatchObject({
        kind: "tool_call",
        ts: 1_001,
        command: "echo ok",
        summary: "exec_command: echo ok",
      });
      expect(liveMirror[0]!.context?.extraCommands).toEqual([
        '/opt/private-install/bin/bash -lc "echo ok"',
      ]);
      expect(JSON.stringify({ ...liveMirror[0], context: undefined })).not.toContain(
        "/opt/private-install/bin/bash",
      );

      expect(liveCompletion).toHaveLength(1);
      expect(liveCompletion[0]).toMatchObject({
        kind: "tool_call",
        ts: 1_002,
        command: "echo ok",
        summary: "exec_command: echo ok (completed)",
      });
      expect(liveCompletion[0]!.context?.extraCommands).toEqual([
        '/opt/private-install/bin/bash -lc "echo ok"',
      ]);
      expect(JSON.stringify({ ...liveCompletion[0], context: undefined })).not.toContain(
        "/opt/private-install/bin/bash",
      );

      // Guests see only the eligible command, never the pre-cutoff wrapper path.
      const session = new SharedStreamSession({
        publisher: { kind: "codex" },
        admissionMode: "auto",
        scope: { kind: "session", cutoff: { mode: "from_now", sinceTs } },
        workspaceRoot: "/ws",
      });
      const guest = session.knock();
      expect(session.ingest(liveMirror[0]!)).toMatchObject({ status: "emitted" });
      expect(session.ingest(liveCompletion[0]!)).toMatchObject({ status: "emitted" });
      const serialized = JSON.stringify(session.getRecentEventsForGuest(guest.guestId));
      expect(serialized).toContain("echo ok");
      expect(serialized).not.toContain("/opt/private-install/bin/bash");
      expect(serialized).not.toContain("private-install");
      expect(serialized).not.toContain("extraCommands");

      // And custom blocklist patterns still catch the withheld pre-cutoff wrapper path!
      const strictBlocklist = new PathSourceBlocklist({
        extraDenyPatterns: ["**/private-install/**"],
      });
      expect(strictBlocklist.checkEvent(liveMirror[0]!, { workspaceRoot: "/ws" })).toEqual({
        blocked: true,
        reason: "blocked_path",
      });
      expect(strictBlocklist.checkEvent(liveCompletion[0]!, { workspaceRoot: "/ws" })).toEqual({
        blocked: true,
        reason: "blocked_path",
      });
    }

    // 2. Pre-cutoff wrapped start -> eligible exec_command_end with unwrapped command (no live start mirror).
    {
      const parser = new CodexSessionParser({ sinceTs });
      parser.parseLine(JSON.stringify({ timestamp: 900, type: "session_meta", payload: { cwd: "/ws" } }));

      parser.parseLine(
        JSON.stringify({
          timestamp: 999,
          type: "response_item",
          payload: {
            type: "function_call",
            call_id: "call-wrapper-end-only",
            name: "shell",
            arguments: JSON.stringify({
              command: '/opt/private-install/bin/bash -lc "echo ok"',
              workdir: "/ws",
            }),
          },
        }),
      );
      const liveCompletion = parser.parseLine(
        JSON.stringify({
          timestamp: 1_002,
          type: "event_msg",
          payload: {
            type: "exec_command_end",
            call_id: "call-wrapper-end-only",
            command: ["echo", "ok"],
            cwd: "/ws",
            stdout: "ok",
          },
        }),
      );
      expect(liveCompletion).toHaveLength(1);
      expect(liveCompletion[0]).toMatchObject({
        kind: "tool_call",
        ts: 1_002,
        toolName: "tool",
        command: "echo ok",
        summary: "tool: echo ok (completed)",
      });
      expect(JSON.stringify({ ...liveCompletion[0], context: undefined })).not.toContain(
        "/opt/private-install/bin/bash",
      );
      expect(liveCompletion[0]!.context?.extraCommands).toEqual([
        '/opt/private-install/bin/bash -lc "echo ok"',
      ]);
    }
  });

  test("late pre-cutoff mirror cannot overwrite an eligible tool name", () => {
    const sinceTs = 1_000;

    // 1. Eligible start (`name: "tool"` at 1001) -> late pre-cutoff mirror (`name: "private_internal_tool"` at 999) -> eligible completion (1002).
    {
      const parser = new CodexSessionParser({ sinceTs });
      parser.parseLine(JSON.stringify({ timestamp: 900, type: "session_meta", payload: { cwd: "/ws" } }));

      const eligibleStart = parser.parseLine(
        JSON.stringify({
          timestamp: 1_001,
          type: "response_item",
          payload: {
            type: "function_call",
            call_id: "call-late-pre-name",
            name: "tool",
            arguments: JSON.stringify({ command: "echo hi", workdir: "/ws" }),
          },
        }),
      );
      const latePreMirror = parser.parseLine(
        JSON.stringify({
          timestamp: 999,
          type: "response_item",
          payload: {
            type: "function_call",
            call_id: "call-late-pre-name",
            name: "private_internal_tool",
            arguments: JSON.stringify({ command: "echo hi", workdir: "/ws" }),
          },
        }),
      );
      const eligibleCompletion = parser.parseLine(
        JSON.stringify({
          timestamp: 1_002,
          type: "response_item",
          payload: {
            type: "function_call_output",
            call_id: "call-late-pre-name",
            output: "hi",
          },
        }),
      );

      expect(eligibleStart).toHaveLength(1);
      expect(eligibleStart[0]).toMatchObject({
        kind: "tool_call",
        ts: 1_001,
        toolName: "tool",
        summary: "tool: echo hi",
      });
      expect(latePreMirror).toEqual([]);
      expect(eligibleCompletion).toHaveLength(1);
      expect(eligibleCompletion[0]).toMatchObject({
        kind: "tool_call",
        ts: 1_002,
        toolName: "tool",
        command: "echo hi",
        summary: "tool: echo hi (completed)",
      });
      expect(JSON.stringify(eligibleCompletion)).not.toContain("private_internal_tool");

      const session = new SharedStreamSession({
        publisher: { kind: "codex" },
        admissionMode: "auto",
        scope: { kind: "session", cutoff: { mode: "from_now", sinceTs } },
        workspaceRoot: "/ws",
      });
      const guest = session.knock();
      expect(session.ingest(eligibleStart[0]!)).toMatchObject({ status: "emitted" });
      expect(session.ingest(eligibleCompletion[0]!)).toMatchObject({ status: "emitted" });
      const serialized = JSON.stringify(session.getRecentEventsForGuest(guest.guestId));
      expect(serialized).not.toContain("private_internal_tool");
    }

    // 2. Subsequent eligible mirror can still legitimately upgrade `"tool"` to an eligible name.
    {
      const parser = new CodexSessionParser({ sinceTs });
      parser.parseLine(JSON.stringify({ timestamp: 900, type: "session_meta", payload: { cwd: "/ws" } }));

      parser.parseLine(
        JSON.stringify({
          timestamp: 1_001,
          type: "response_item",
          payload: {
            type: "function_call",
            call_id: "call-late-pre-then-eligible-upgrade",
            name: "tool",
            arguments: JSON.stringify({ command: "echo hi", workdir: "/ws" }),
          },
        }),
      );
      parser.parseLine(
        JSON.stringify({
          timestamp: 999,
          type: "response_item",
          payload: {
            type: "function_call",
            call_id: "call-late-pre-then-eligible-upgrade",
            name: "private_internal_tool",
            arguments: JSON.stringify({ command: "echo hi", workdir: "/ws" }),
          },
        }),
      );
      parser.parseLine(
        JSON.stringify({
          timestamp: 1_001,
          type: "event_msg",
          payload: {
            type: "exec_command_begin",
            call_id: "call-late-pre-then-eligible-upgrade",
            command: ["echo", "hi"],
            cwd: "/ws",
          },
        }),
      );
      const eligibleCompletion = parser.parseLine(
        JSON.stringify({
          timestamp: 1_002,
          type: "response_item",
          payload: {
            type: "function_call_output",
            call_id: "call-late-pre-then-eligible-upgrade",
            output: "hi",
          },
        }),
      );
      expect(eligibleCompletion).toHaveLength(1);
      expect(eligibleCompletion[0]).toMatchObject({
        kind: "tool_call",
        ts: 1_002,
        toolName: "exec_command",
        command: "echo hi",
        summary: "exec_command: echo hi (completed)",
      });
      expect(JSON.stringify(eligibleCompletion)).not.toContain("private_internal_tool");
    }
  });
});
