import { describe, expect, test } from "bun:test";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { CodexSessionParser, scrubCodexMessageText } from "../src/adapters/codex.ts";
import { verifyEventWorkspaceContainment } from "../src/adapters/drift-guard.ts";
import type { RawAgentEvent } from "../src/core/model.ts";
import { PathSourceBlocklist } from "../src/security/blocklist.ts";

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
          expect([completions[0]!.context?.repoPath, completions[0]!.context?.sourcePath]).toContain("/outside/repo");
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
        const paths = [completions[0]!.context?.repoPath, completions[0]!.context?.sourcePath];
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
    expect([ctx.repoPath, ctx.sourcePath, ...(ctx.extraPaths ?? [])]).toEqual(["/ws/a", "/ws/b", "/outside/repo"]);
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
    expect(starts[2]!.context!.extraPaths).toEqual(["/outside/one"]);
    expect(starts[3]!.context!.extraPaths).toEqual(["/outside/one", "/outside/two"]);
    expect(completions[0]!.context!.extraPaths).toEqual(["/outside/one", "/outside/two"]);
    expect(starts[2]!.context!.extraPaths).not.toBe(starts[3]!.context!.extraPaths);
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
