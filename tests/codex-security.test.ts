import { describe, expect, test } from "bun:test";
import { mkdirSync, mkdtempSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { CodexSessionParser, normalizeDirForCompare, scrubCodexMessageText } from "../src/adapters/codex.ts";
import { verifyEventWorkspaceContainment } from "../src/adapters/drift-guard.ts";
import { DEFAULT_DISCLOSURE_CONFIG, type RawAgentEvent, type StreamScope } from "../src/core/model.ts";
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

const scope = (repoPath: string): StreamScope => ({
  kind: "project",
  cutoff: { mode: "all" },
  filter: { repoPath },
});

function completionsOf(events: RawAgentEvent[]) {
  return events.filter((ev) => ev.kind === "tool_call" && ev.summary.endsWith("(completed)"));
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
    // Retries retain prior directories without mutating already emitted events.
    expect(starts[2]!.context!.repoPath).toBe("/outside/one");
    expect(starts[2]!.context!.extraPaths).toEqual(["/ws", "/ws/sub"]);
    expect(starts[3]!.context!.repoPath).toBe("/outside/two");
    expect(starts[3]!.context!.extraPaths).toEqual(["/ws", "/ws/sub", "/outside/one"]);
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
    // Each retry has bounded evidence. Overflow does not modify the previously emitted starts.
    const starts = events.filter((ev) => ev.kind === "tool_call" && !ev.summary.endsWith("(completed)"));
    expect(starts.at(-1)!.context!.observedPathsOverflowed).toBe(true);
    expect(starts[0]!.context!.observedPathsOverflowed).toBeUndefined();
    expect(starts[0]!.context!.extraPaths).toBeUndefined();
    for (const start of starts) expect(start.context!.extraPaths?.length ?? 0).toBeLessThanOrEqual(64);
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
      expect(completionsOf(explicitConflictEvents)[0]?.context?.observedPathsOverflowed).toBe(true);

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
      expect(completionsOf(dualEndEvents)[0]?.context?.observedPathsOverflowed).toBe(true);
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
      expect(omitted[0]!.tsOmitted).toBe(true);
      expect(dated).toHaveLength(1);
      expect(dated[0]!.tsOmitted).toBeUndefined();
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

  test.each(["src/private-before.ts", ".env"])(
    "post-cutoff completion displays its own file and retains %s for blocklist checks",
    (beforePath) => {
      const workspaceRoot = mkdtempSync(join(tmpdir(), "peekfeed-codex-file-cutoff-"));
      try {
        mkdirSync(join(workspaceRoot, "src"));
        const sinceTs = 1_000;
        const parser = new CodexSessionParser({ sinceTs });
        feed(parser, { type: "session_meta", timestamp: 900, payload: { cwd: workspaceRoot } });
        const start = {
          type: "event_msg",
          timestamp: 999,
          payload: { type: "exec_command_begin", call_id: "file-cutoff", file_path: beforePath },
        };
        const end = {
          type: "event_msg",
          timestamp: 1_001,
          payload: { type: "exec_command_end", call_id: "file-cutoff", file_path: "src/public-after.ts", stdout: "Synthetic result" },
        };

        feed(parser, start);
        const [completion] = feed(parser, end);
        const publicPath = join(workspaceRoot, "src", "public-after.ts");
        expect(completion).toMatchObject({
          kind: "tool_call",
          filePath: publicPath,
        });
        expect(completion?.kind === "tool_call" && completion.summary).toContain("src/public-after.ts");
        expect(completion?.context?.extraPaths).toContain(join(workspaceRoot, beforePath));

        const session = new SharedStreamSession({
          publisher: { kind: "codex" },
          admissionMode: "auto",
          scope: { kind: "session", cutoff: { mode: "from_now", sinceTs } },
          workspaceRoot,
        });
        const guest = session.knock();
        if (beforePath === ".env") {
          expect(session.ingest(completion!)).toEqual({ status: "dropped", reason: "blocked_path" });
          expect(session.getRecentEventsForGuest(guest.guestId)).toEqual([]);
        } else {
          expect(session.ingest(completion!)).toMatchObject({ status: "emitted" });
          const visible = JSON.stringify(session.getRecentEventsForGuest(guest.guestId));
          expect(visible).toContain("src/public-after.ts");
          expect(visible).not.toContain(beforePath);
        }

        // An eligible start's file survives cloning and a late ineligible completion.
        const live = new CodexSessionParser({ sinceTs });
        feed(live, { ...start, timestamp: 1_000, payload: { ...start.payload, file_path: "src/public-after.ts" } });
        feed(live, { ...end, timestamp: 999, payload: { ...end.payload, file_path: beforePath } });
        expect(feed(live.clone(), { ...end, payload: { ...end.payload, file_path: undefined } })).toMatchObject([
          { kind: "tool_call", filePath: "src/public-after.ts", summary: expect.stringContaining("src/public-after.ts") },
        ]);
      } finally {
        rmSync(workspaceRoot, { recursive: true, force: true });
      }
    },
  );

  test("post-cutoff completion after clone resolves all file targets against their relative cwd once", () => {
    const root = mkdtempSync(join(tmpdir(), "peekfeed-codex-relative-cutoff-"));
    const workspace = join(root, "workspace");
    const relativeDir = join(workspace, "src");
    const resultPath = join(relativeDir, "result.ts");
    const outside = join(root, ".env");
    try {
      mkdirSync(join(relativeDir, "src"), { recursive: true });
      writeFileSync(join(relativeDir, "main.ts"), "synthetic main");
      writeFileSync(resultPath, "synthetic result");
      writeFileSync(outside, "synthetic outside target");
      for (const path of [
        join(workspace, "result.ts"),
        join(relativeDir, "src", "result.ts"),
        join(workspace, "main.ts"),
        join(relativeDir, "src", "main.ts"),
      ]) {
        symlinkSync(outside, path);
      }
      const parser = new CodexSessionParser({ sinceTs: 1_000 });
      const start = {
        type: "event_msg",
        timestamp: 999,
        payload: { type: "exec_command_begin", call_id: "relative-cutoff", cwd: "src", file_path: "prior.ts" },
      };
      feed(parser, start);
      const end = {
        type: "event_msg",
        timestamp: 1_001,
        payload: {
          type: "exec_command_end",
          call_id: "relative-cutoff",
          file_path: "main.ts",
          touched_files: ["result.ts"],
          stdout: "Synthetic result",
        },
      };
      const [completion] = feed(parser.clone(), end);
      expect(completion).toMatchObject({
        kind: "tool_call",
        filePath: "main.ts",
        context: { repoPath: "src", workspacePathTargets: [join("src", "result.ts")] },
      });
      expect(completion!.context?.extraPaths).toEqual([join("src", "prior.ts"), "prior.ts"]);
      expect(verifyEventWorkspaceContainment(completion!, workspace)).toEqual({ allowed: true });
      expect(evaluateScope(completion!, scope(workspace), { workspaceRoot: workspace })).toEqual({ allowed: true });

      const sessionOptions = {
        publisher: { kind: "codex" },
        admissionMode: "auto",
        scope: { kind: "session", cutoff: { mode: "from_now", sinceTs: 1_000 } },
        workspaceRoot: workspace,
      } as const;
      expect(new SharedStreamSession(sessionOptions).ingest(completion!)).toMatchObject({ status: "emitted" });
      for (const path of ["src/main.ts", "src/result.ts", "src/prior.ts"]) {
        const blocklist = { extraDenyPatterns: [path] };
        const restricted = new SharedStreamSession({ ...sessionOptions, blocklist });
        expect(restricted.ingest(completion!)).toEqual({ status: "dropped", reason: "blocked_path" });
        expect(verifyEventWorkspaceContainment(completion!, workspace, {
          blocklist: new PathSourceBlocklist(blocklist),
        })).toMatchObject({ allowed: false, reason: "blocked_path" });
      }

      // Legacy callers still get containment checks from both bases for plain extraPaths.
      for (const extraPath of ["result.ts", join("src", "result.ts")]) {
        expect(verifyEventWorkspaceContainment({
          ...completion!,
          context: { ...completion!.context, extraPaths: [extraPath] },
        }, workspace)).toEqual({ allowed: false, reason: "workspace_drift", offendingPath: extraPath });
      }

      // A cwd learned after the start can supply the completion file's base independently of repoPath.
      const cwdAfterStart = new CodexSessionParser({ sinceTs: 1_000 });
      feed(cwdAfterStart, { ...start, payload: { ...start.payload, cwd: undefined, file_path: undefined } });
      feed(cwdAfterStart, { type: "turn_context", timestamp: 1_000, payload: { cwd: "src" } });
      const [withLaterCwd] = feed(cwdAfterStart.clone(), end);
      expect(withLaterCwd).toMatchObject({ filePath: "main.ts", context: { fileTargetBase: "src" } });
      expect(withLaterCwd!.context?.repoPath).toBeUndefined();
      expect(verifyEventWorkspaceContainment(withLaterCwd!, workspace)).toEqual({ allowed: true });
      expect(new SharedStreamSession(sessionOptions).ingest(withLaterCwd!)).toMatchObject({ status: "emitted" });

      const subagent = new CodexSessionParser({ sinceTs: 1_000 });
      feed(subagent, {
        type: "response_item",
        timestamp: 1_000,
        payload: {
          type: "function_call",
          name: "spawn_agent",
          call_id: "relative-subagent",
          arguments: JSON.stringify({ workdir: "src" }),
        },
      });
      const [subagentDone] = feed(subagent.clone(), {
        type: "response_item",
        timestamp: 1_001,
        payload: {
          type: "function_call_output",
          call_id: "relative-subagent",
          touched_files: ["result.ts"],
          output: "Synthetic subagent result",
        },
      });
      expect(subagentDone).toMatchObject({ status: "done", touchedFiles: [join("src", "result.ts")] });
      expect(verifyEventWorkspaceContainment(subagentDone!, workspace)).toEqual({ allowed: true });
      expect(new SharedStreamSession(sessionOptions).ingest(subagentDone!)).toMatchObject({ status: "emitted" });

      const [dotenvCompletion] = feed(parser.clone(), {
        ...end,
        payload: { ...end.payload, touched_files: [".env"] },
      });
      expect(new SharedStreamSession(sessionOptions).ingest(dotenvCompletion!)).toEqual({
        status: "dropped",
        reason: "blocked_path",
      });

      // A pre-cutoff completion copy contributes its own target even when the live copy omits it.
      const noStartFile = new CodexSessionParser({ sinceTs: 1_000 });
      feed(noStartFile, { ...start, payload: { ...start.payload, file_path: undefined } });
      feed(noStartFile, {
        ...end,
        timestamp: 999,
        payload: { ...end.payload, file_path: "earlier.ts", touched_files: [] },
      });
      const [withPriorCopy] = feed(noStartFile.clone(), end);
      expect(withPriorCopy!.context?.workspacePathTargets).toContain(join("src", "earlier.ts"));
      expect(new SharedStreamSession({
        ...sessionOptions,
        blocklist: { extraDenyPatterns: ["src/earlier.ts"] },
      }).ingest(withPriorCopy!)).toEqual({ status: "dropped", reason: "blocked_path" });
      symlinkSync(outside, join(relativeDir, "earlier.ts"));
      expect(verifyEventWorkspaceContainment(withPriorCopy!, workspace)).toEqual({
        allowed: false,
        reason: "workspace_drift",
        offendingPath: join("src", "earlier.ts"),
      });

      // The earlier start's workspace-relative evidence survives even when it matches the display path.
      const [sameSpelling] = feed(parser.clone(), {
        ...end,
        payload: { ...end.payload, file_path: "src/prior.ts" },
      });
      expect(sameSpelling).toMatchObject({ kind: "tool_call", filePath: "src/prior.ts" });
      symlinkSync(outside, join(relativeDir, "prior.ts"));
      expect(verifyEventWorkspaceContainment(sameSpelling!, workspace)).toEqual({
        allowed: false,
        reason: "workspace_drift",
        offendingPath: join("src", "prior.ts"),
      });

      rmSync(join(relativeDir, "prior.ts"));
      rmSync(resultPath);
      symlinkSync(outside, resultPath);
      expect(verifyEventWorkspaceContainment(completion!, workspace)).toEqual({
        allowed: false,
        reason: "workspace_drift",
        offendingPath: join("src", "result.ts"),
      });
      rmSync(resultPath);
      writeFileSync(resultPath, "synthetic result");
      rmSync(join(relativeDir, "main.ts"));
      symlinkSync(outside, join(relativeDir, "main.ts"));
      expect(verifyEventWorkspaceContainment(completion!, workspace)).toEqual({
        allowed: false,
        reason: "workspace_drift",
        offendingPath: "main.ts",
      });
    } finally {
      rmSync(root, { recursive: true, force: true });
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

  test("mirrored start supplying a blocked command updates provenance before dedup and blocks raw stdout on completion", () => {
    const rawDisclosure = {
      ...DEFAULT_DISCLOSURE_CONFIG,
      includeRawStdout: true,
    };
    const blocklist = new PathSourceBlocklist({ workspaceRoot: "/ws" });
    const pipeline = new RedactionPipeline({ workspaceRoot: "/ws" });
    const t1 = "2026-12-07T10:00:01.000Z";
    const t2 = "2026-12-07T10:00:02.000Z";

    // Case 1: first start omits command; dated mirror supplies blocked `cat .env`; completion emits secret stdout.
    const events = feed(
      new CodexSessionParser({ timestampPolicy: "history" }),
      { type: "session_meta", timestamp: t1, payload: { cwd: "/ws" } },
      {
        type: "response_item",
        timestamp: t1,
        payload: { type: "function_call", name: "shell", call_id: "cmd-merge-1", arguments: JSON.stringify({}) },
      },
      {
        type: "event_msg",
        timestamp: t1,
        payload: { type: "exec_command_begin", call_id: "cmd-merge-1", command: ["cat", ".env"], cwd: "/ws" },
      },
      {
        type: "event_msg",
        timestamp: t2,
        payload: { type: "exec_command_end", call_id: "cmd-merge-1", stdout: "SYNTHETIC_ENV_SECRET_MERGE_1" },
      },
    );

    const starts = events.filter((ev) => ev.kind === "tool_call" && !ev.summary.endsWith("(completed)"));
    const completions = completionsOf(events);
    expect(starts).toHaveLength(2);
    expect(starts[1]!.kind === "tool_call" && starts[1]!.command).toBe("cat .env");
    expect(completions).toHaveLength(1);
    expect(completions[0]!.kind === "tool_call" && completions[0]!.command).toBe("cat .env");

    // Both the command-bearing start and the completion carrying rawStdout MUST be dropped by blocklist & projection.
    expect(blocklist.checkEvent(starts[1]!)).toEqual({ blocked: true, reason: "blocked_path" });
    expect(blocklist.checkEvent(completions[0]!)).toEqual({ blocked: true, reason: "blocked_path" });
    expect(pipeline.project(starts[1]!, 1, rawDisclosure)).toEqual({ status: "dropped", reason: "blocked_path" });
    expect(pipeline.project(completions[0]!, 2, rawDisclosure)).toEqual({ status: "dropped", reason: "blocked_path" });

    // Case 2: mirrored start supplying `cat .env` has an omitted or malformed timestamp.
    for (const mirrorTs of [undefined, "not-a-timestamp"] as const) {
      const parser = new CodexSessionParser({ timestampPolicy: "history" });
      const resEvents = feed(
        parser,
        { type: "session_meta", timestamp: t1, payload: { cwd: "/ws" } },
        {
          type: "response_item",
          timestamp: t1,
          payload: { type: "function_call", name: "shell", call_id: "cmd-merge-ts", arguments: JSON.stringify({}) },
        },
        {
          type: "event_msg",
          ...(mirrorTs !== undefined ? { timestamp: mirrorTs } : {}),
          payload: { type: "exec_command_begin", call_id: "cmd-merge-ts", command: ["cat", ".env"], cwd: "/ws" },
        },
        {
          type: "event_msg",
          timestamp: t2,
          payload: { type: "exec_command_end", call_id: "cmd-merge-ts", stdout: "SYNTHETIC_ENV_SECRET_MERGE_TS" },
        },
      );
      const comp = completionsOf(resEvents)[0]!;
      if (mirrorTs === undefined) {
        expect(comp?.kind === "tool_call" && comp.command).toBe("cat .env");
        expect(pipeline.project(comp, 1, rawDisclosure)).toEqual({ status: "dropped", reason: "blocked_path" });
      } else {
        expect(comp).toBeUndefined();
      }
    }

    // End-to-end SharedStreamSession check with raw stdout enabled: secret stdout never reaches guests.
    const session = new SharedStreamSession({
      publisher: { kind: "codex", sessionId: "cmd-merge-session" },
      scope: { kind: "session", cutoff: { mode: "all" } },
      disclosure: rawDisclosure,
      workspaceRoot: "/ws",
    });
    session.ingestBatch(events);
    expect(JSON.stringify(session.getHostPreviewEvents())).not.toContain("SYNTHETIC_ENV_SECRET_MERGE_1");
  });

  test("conflicting commands across mirrored starts fail closed on both the conflicting start and raw-stdout completion", () => {
    const rawDisclosure = {
      ...DEFAULT_DISCLOSURE_CONFIG,
      includeRawStdout: true,
    };
    const blocklist = new PathSourceBlocklist({ workspaceRoot: "/ws" });
    const pipeline = new RedactionPipeline({ workspaceRoot: "/ws" });
    const t1 = "2026-12-07T10:10:01.000Z";
    const t2 = "2026-12-07T10:10:02.000Z";

    for (const [firstCmd, secondCmd, secretOut] of [
      [["echo", "safe"], ["cat", ".env"], "SYNTHETIC_CONFLICT_DOTENV_SECRET"],
      [["echo", "first"], ["echo", "second"], "SYNTHETIC_CONFLICT_BENIGN_STDOUT"],
    ] as const) {
      const events = feed(
        new CodexSessionParser({ timestampPolicy: "history" }),
        { type: "session_meta", timestamp: t1, payload: { cwd: "/ws" } },
        {
          type: "response_item",
          timestamp: t1,
          payload: {
            type: "function_call",
            name: "shell",
            call_id: "cmd-conflict",
            arguments: JSON.stringify({ command: firstCmd, workdir: "/ws" }),
          },
        },
        {
          type: "event_msg",
          timestamp: t1,
          payload: { type: "exec_command_begin", call_id: "cmd-conflict", command: secondCmd, cwd: "/ws" },
        },
        {
          type: "event_msg",
          timestamp: t2,
          payload: { type: "exec_command_end", call_id: "cmd-conflict", stdout: secretOut },
        },
      );

      const starts = events.filter((ev) => ev.kind === "tool_call" && !ev.summary.endsWith("(completed)"));
      expect(starts).toHaveLength(1);
      expect(completionsOf(events)).toHaveLength(0);

      const session = new SharedStreamSession({
        publisher: { kind: "codex", sessionId: "cmd-conflict-session" },
        scope: { kind: "session", cutoff: { mode: "all" } },
        disclosure: rawDisclosure,
        workspaceRoot: "/ws",
      });
      session.ingestBatch(events);
      expect(JSON.stringify(session.getHostPreviewEvents())).not.toContain(secretOut);
    }

    // Positive control: matching benign commands still deduplicate to a single start and emit completion stdout.
    const benignEvents = feed(
      new CodexSessionParser({ timestampPolicy: "history" }),
      { type: "session_meta", timestamp: t1, payload: { cwd: "/ws" } },
      {
        type: "response_item",
        timestamp: t1,
        payload: {
          type: "function_call",
          name: "shell",
          call_id: "cmd-same",
          arguments: JSON.stringify({ command: ["echo", "hello"], workdir: "/ws" }),
        },
      },
      {
        type: "event_msg",
        timestamp: t1,
        payload: { type: "exec_command_begin", call_id: "cmd-same", command: ["echo", "hello"], cwd: "/ws" },
      },
      {
        type: "event_msg",
        timestamp: t2,
        payload: { type: "exec_command_end", call_id: "cmd-same", stdout: "hello" },
      },
    );
    const benignStarts = benignEvents.filter((ev) => ev.kind === "tool_call" && !ev.summary.endsWith("(completed)"));
    expect(benignStarts).toHaveLength(1);
    const benignComp = completionsOf(benignEvents)[0]!;
    const projectedBenign = pipeline.project(benignComp, 1, rawDisclosure);
    expect(projectedBenign.status).toBe("emitted");
    if (projectedBenign.status === "emitted" && projectedBenign.event.kind === "activity") {
      expect(projectedBenign.event.payload.rawStdout).toBe("hello");
    }
  });

  test("verified shell wrappers match unwrapped commands and retain both forms for security checks without false-positive overflow", () => {
    const rawDisclosure = {
      ...DEFAULT_DISCLOSURE_CONFIG,
      includeRawStdout: true,
    };
    const blocklist = new PathSourceBlocklist({ workspaceRoot: "/ws" });
    const pipeline = new RedactionPipeline({ workspaceRoot: "/ws" });
    const t1 = "2026-12-07T10:15:01.000Z";
    const t2 = "2026-12-07T10:15:02.000Z";

    const verifiedWrappers: Array<readonly string[]> = [
      ["bash", "-lc", "pwd"],
      ["/bin/bash", "-lc", "pwd"],
      ["sh", "-c", "pwd"],
      ["/bin/zsh", "-lc", "pwd"],
      ["bash", "-l", "-c", "pwd"],
      ["cmd.exe", "/c", "pwd"],
      ["pwsh", "-NoProfile", "-Command", "pwd"],
    ];

    for (const wrapper of verifiedWrappers) {
      const events = feed(
        new CodexSessionParser({ timestampPolicy: "history" }),
        { type: "session_meta", timestamp: t1, payload: { cwd: "/ws" } },
        {
          type: "response_item",
          timestamp: t1,
          payload: {
            type: "function_call",
            name: "exec_command",
            call_id: "wrap-ok",
            arguments: JSON.stringify({ cmd: "pwd", workdir: "/ws" }),
          },
        },
        {
          type: "event_msg",
          timestamp: t1,
          payload: { type: "exec_command_begin", call_id: "wrap-ok", command: wrapper, cwd: "/ws" },
        },
        {
          type: "event_msg",
          timestamp: t2,
          payload: { type: "exec_command_end", call_id: "wrap-ok", stdout: "/ws" },
        },
      );

      const starts = events.filter((ev) => ev.kind === "tool_call" && !ev.summary.endsWith("(completed)"));
      const completion = completionsOf(events)[0]!;
      expect(starts).toHaveLength(1);
      expect(starts[0]!.context?.observedPathsOverflowed).toBeUndefined();
      expect(completion.context?.observedPathsOverflowed).toBeUndefined();
      expect(completion.kind === "tool_call" && completion.command).toBe("pwd");
      expect(completion.context?.extraCommands).toEqual([wrapper.join(" ")]);
      expect(blocklist.checkEvent(completion)).toEqual({ blocked: false });
      expect(evaluateScope(completion, { cutoff: { mode: "all" } })).toEqual({ allowed: true });
      expect(pipeline.project(completion, 1, rawDisclosure).status).toBe("emitted");
    }

    // Reverse order (wrapper first, unwrapped string second) also matches and retains both forms.
    const reverseEvents = feed(
      new CodexSessionParser({ timestampPolicy: "history" }),
      { type: "session_meta", timestamp: t1, payload: { cwd: "/ws" } },
      {
        type: "event_msg",
        timestamp: t1,
        payload: { type: "exec_command_begin", call_id: "wrap-rev", command: ["bash", "-lc", "pwd"], cwd: "/ws" },
      },
      {
        type: "response_item",
        timestamp: t1,
        payload: {
          type: "function_call",
          name: "exec_command",
          call_id: "wrap-rev",
          arguments: JSON.stringify({ cmd: "pwd", workdir: "/ws" }),
        },
      },
      {
        type: "event_msg",
        timestamp: t2,
        payload: { type: "exec_command_end", call_id: "wrap-rev", stdout: "/ws" },
      },
    );
    const revCompletion = completionsOf(reverseEvents)[0]!;
    expect(revCompletion.context?.observedPathsOverflowed).toBeUndefined();
    expect(revCompletion.kind === "tool_call" && revCompletion.command).toBe("bash -lc pwd");
    expect(revCompletion.context?.extraCommands).toEqual(["pwd"]);

    // Blocked command wrapped in a verified shell still fails blocklist on both start and completion.
    const blockedWrap = feed(
      new CodexSessionParser({ timestampPolicy: "history" }),
      { type: "session_meta", timestamp: t1, payload: { cwd: "/ws" } },
      {
        type: "response_item",
        timestamp: t1,
        payload: {
          type: "function_call",
          name: "exec_command",
          call_id: "wrap-blocked",
          arguments: JSON.stringify({ cmd: "cat .env", workdir: "/ws" }),
        },
      },
      {
        type: "event_msg",
        timestamp: t1,
        payload: { type: "exec_command_begin", call_id: "wrap-blocked", command: ["bash", "-lc", "cat .env"], cwd: "/ws" },
      },
      {
        type: "event_msg",
        timestamp: t2,
        payload: { type: "exec_command_end", call_id: "wrap-blocked", stdout: "SYNTHETIC_WRAP_ENV_SECRET" },
      },
    );
    const blockedComp = completionsOf(blockedWrap)[0]!;
    expect(blockedComp.context?.observedPathsOverflowed).toBeUndefined();
    expect(blockedComp.context?.extraCommands).toEqual(["bash -lc cat .env"]);
    expect(blocklist.checkEvent(blockedComp)).toEqual({ blocked: true, reason: "blocked_path" });
    expect(pipeline.project(blockedComp, 1, rawDisclosure)).toEqual({ status: "dropped", reason: "blocked_path" });

    // Unverified wrappers, extra flags, extra args, different inner commands, or flattened strings still conflict.
    const conflictingMirrors: unknown[] = [
      ["bash", "-lc", "cat .env"],
      ["bash", "-lc", "pwd", "extra-arg"],
      ["bash", "--rcfile", "/etc/passwd", "-lc", "pwd"],
      ["/tmp/evil-bash", "-lc", "pwd"],
      "bash -lc pwd",
    ];
    for (const badMirror of conflictingMirrors) {
      const badEvents = feed(
        new CodexSessionParser({ timestampPolicy: "history" }),
        { type: "session_meta", timestamp: t1, payload: { cwd: "/ws" } },
        {
          type: "response_item",
          timestamp: t1,
          payload: {
            type: "function_call",
            name: "exec_command",
            call_id: "wrap-conflict",
            arguments: JSON.stringify({ cmd: "pwd", workdir: "/ws" }),
          },
        },
        {
          type: "event_msg",
          timestamp: t1,
          payload: { type: "exec_command_begin", call_id: "wrap-conflict", command: badMirror, cwd: "/ws" },
        },
        {
          type: "event_msg",
          timestamp: t2,
          payload: { type: "exec_command_end", call_id: "wrap-conflict", stdout: "SYNTHETIC_BAD_WRAP_STDOUT" },
        },
      );
      const badStarts = badEvents.filter((ev) => ev.kind === "tool_call" && !ev.summary.endsWith("(completed)"));
      expect(badStarts).toHaveLength(1);
      expect(completionsOf(badEvents)).toHaveLength(0);
    }
  });

  test("normalizes padded and mixed-case system/developer roles and drops unrecognized explicit roles from guest projection", () => {
    const t1 = "2026-12-07T10:20:01.000Z";
    const events = feed(
      new CodexSessionParser({ timestampPolicy: "history" }),
      { type: "session_meta", timestamp: t1, payload: { cwd: "/ws" } },
      {
        type: "response_item",
        timestamp: t1,
        payload: { type: "message", role: " Developer ", content: [{ type: "input_text", text: "SYNTHETIC_PADDED_DEV_PROMPT" }] },
      },
      {
        type: "response_item",
        timestamp: t1,
        payload: { type: "message", role: "\tDEVELOPER\n", content: [{ type: "input_text", text: "SYNTHETIC_UPPER_DEV_PROMPT" }] },
      },
      {
        type: "response_item",
        timestamp: t1,
        payload: { type: "message", role: " System ", content: [{ type: "input_text", text: "SYNTHETIC_PADDED_SYS_PROMPT" }] },
      },
      {
        type: "response_item",
        timestamp: t1,
        payload: { type: "message", role: "SYSTEM", content: [{ type: "input_text", text: "SYNTHETIC_UPPER_SYS_PROMPT" }] },
      },
      {
        type: "response_item",
        timestamp: t1,
        payload: { type: "message", role: "tool", content: [{ type: "input_text", text: "SYNTHETIC_UNKNOWN_ROLE_TOOL" }] },
      },
      {
        type: "response_item",
        timestamp: t1,
        payload: { type: "message", role: "   ", content: [{ type: "input_text", text: "SYNTHETIC_BLANK_ROLE" }] },
      },
      {
        type: "response_item",
        timestamp: t1,
        payload: { type: "message", role: null, content: [{ type: "input_text", text: "SYNTHETIC_NULL_ROLE" }] },
      },
      {
        type: "response_item",
        timestamp: t1,
        payload: { type: "message", role: " User ", content: [{ type: "input_text", text: "Visible padded user chat" }] },
      },
      {
        type: "response_item",
        timestamp: t1,
        payload: { type: "message", role: " Assistant ", content: [{ type: "output_text", text: "Visible padded assistant chat" }] },
      },
    );

    const parsedMsgs = messages(events);
    expect(parsedMsgs.filter((m) => m.role === "developer")).toHaveLength(2);
    expect(parsedMsgs.filter((m) => m.role === "system")).toHaveLength(2);
    expect(parsedMsgs.filter((m) => m.role === "user")).toEqual([{ role: "user", text: "Visible padded user chat" }]);
    expect(parsedMsgs.filter((m) => m.role === "assistant")).toEqual([
      { role: "assistant", text: "Visible padded assistant chat" },
    ]);

    for (const level of ["activity_plus_chat", "chat_only"] as const) {
      const session = new SharedStreamSession({
        publisher: { kind: "codex", sessionId: `role-norm-${level}` },
        scope: { kind: "session", cutoff: { mode: "all" } },
        disclosure: { ...DEFAULT_DISCLOSURE_CONFIG, level },
        workspaceRoot: "/ws",
      });
      session.ingestBatch(events);
      const guestVisible = session.getHostPreviewEvents();
      const serialized = JSON.stringify(guestVisible);
      expect(serialized).not.toContain("SYNTHETIC_PADDED_DEV_PROMPT");
      expect(serialized).not.toContain("SYNTHETIC_UPPER_DEV_PROMPT");
      expect(serialized).not.toContain("SYNTHETIC_PADDED_SYS_PROMPT");
      expect(serialized).not.toContain("SYNTHETIC_UPPER_SYS_PROMPT");
      expect(serialized).not.toContain("SYNTHETIC_UNKNOWN_ROLE_TOOL");
      expect(serialized).not.toContain("SYNTHETIC_BLANK_ROLE");
      expect(serialized).not.toContain("SYNTHETIC_NULL_ROLE");
      expect(serialized).toContain("Visible padded user chat");
      expect(serialized).toContain("Visible padded assistant chat");
    }
  });

  test("exec_command_end merges end-only, conflicting, and invalid provenance before emitting raw stdout", () => {
    const rawDisclosure = {
      ...DEFAULT_DISCLOSURE_CONFIG,
      includeRawStdout: true,
    };
    const blocklist = new PathSourceBlocklist({ workspaceRoot: "/fixture" });
    const pipeline = new RedactionPipeline({ workspaceRoot: "/fixture" });
    const t1 = "2026-12-07T10:30:01.000Z";
    const t2 = "2026-12-07T10:30:02.000Z";

    // 1. End-only provenance: empty function_call in /fixture, exec_command_end supplies foreign cwd and blocked command.
    const endOnlyEvents = feed(
      new CodexSessionParser({ timestampPolicy: "history" }),
      { type: "session_meta", timestamp: t1, payload: { cwd: "/fixture" } },
      {
        type: "response_item",
        timestamp: t1,
        payload: { type: "function_call", name: "shell", call_id: "end-only-1", arguments: JSON.stringify({}) },
      },
      {
        type: "event_msg",
        timestamp: t2,
        payload: {
          type: "exec_command_end",
          call_id: "end-only-1",
          cwd: "/other",
          command: ["cat", "denied.key"],
          stdout: "SYNTHETIC_END_ONLY_KEY_SECRET",
        },
      },
    );
    const endOnlyComp = completionsOf(endOnlyEvents)[0]!;
    expect(endOnlyComp.kind === "tool_call" && endOnlyComp.command).toBe("cat denied.key");
    expect(endOnlyComp.context?.repoPath).toBe("/other");
    expect(endOnlyComp.context?.extraPaths).toContain("/fixture");
    expect(verifyEventWorkspaceContainment(endOnlyComp, "/fixture")).toMatchObject({
      allowed: false,
      reason: "workspace_drift",
      offendingPath: "/other",
    });
    expect(evaluateScope(endOnlyComp, scope("/fixture"))).toEqual({ allowed: false, reason: "repo_mismatch" });
    expect(blocklist.checkEvent(endOnlyComp)).toEqual({ blocked: true, reason: "blocked_path" });
    expect(pipeline.project(endOnlyComp, 1, rawDisclosure)).toEqual({ status: "dropped", reason: "blocked_path" });

    const endOnlySession = new SharedStreamSession({
      publisher: { kind: "codex", sessionId: "end-only-session" },
      scope: { kind: "session", cutoff: { mode: "all" } },
      disclosure: rawDisclosure,
      workspaceRoot: "/fixture",
    });
    endOnlySession.ingestBatch(endOnlyEvents);
    expect(JSON.stringify(endOnlySession.getHostPreviewEvents())).not.toContain("SYNTHETIC_END_ONLY_KEY_SECRET");

    // 2. Conflicting explicit cwd between start and exec_command_end fails closed across all guards.
    const conflictCwdEvents = feed(
      new CodexSessionParser({ timestampPolicy: "history" }),
      { type: "session_meta", timestamp: t1, payload: { cwd: "/fixture" } },
      {
        type: "response_item",
        timestamp: t1,
        payload: {
          type: "function_call",
          name: "shell",
          call_id: "end-conflict-cwd",
          arguments: JSON.stringify({ cmd: "echo ok", workdir: "/fixture" }),
        },
      },
      {
        type: "event_msg",
        timestamp: t2,
        payload: {
          type: "exec_command_end",
          call_id: "end-conflict-cwd",
          cwd: "/other",
          command: ["echo", "ok"],
          stdout: "SYNTHETIC_CONFLICT_CWD_STDOUT",
        },
      },
    );
    const conflictCwdComp = completionsOf(conflictCwdEvents)[0]!;
    expect(conflictCwdComp.context?.extraPaths).toContain("/other");
    expect(conflictCwdComp.context?.observedPathsOverflowed).toBe(true);
    expect(verifyEventWorkspaceContainment(conflictCwdComp, "/fixture")).toMatchObject({
      allowed: false,
      reason: "workspace_drift",
    });
    expect(evaluateScope(conflictCwdComp, { cutoff: { mode: "all" } })).toEqual({
      allowed: false,
      reason: "repo_mismatch",
    });
    expect(blocklist.checkEvent(conflictCwdComp)).toEqual({ blocked: true, reason: "blocked_path" });
    expect(pipeline.project(conflictCwdComp, 1, rawDisclosure)).toEqual({ status: "dropped", reason: "blocked_path" });

    // 3. Conflicting command between start and exec_command_end fails closed across all guards.
    for (const [endCmd, secretOut] of [
      [["cat", "denied.key"], "SYNTHETIC_END_CONFLICT_KEY"],
      [["echo", "other"], "SYNTHETIC_END_CONFLICT_BENIGN"],
    ] as const) {
      const conflictCmdEvents = feed(
        new CodexSessionParser({ timestampPolicy: "history" }),
        { type: "session_meta", timestamp: t1, payload: { cwd: "/fixture" } },
        {
          type: "response_item",
          timestamp: t1,
          payload: {
            type: "function_call",
            name: "shell",
            call_id: "end-conflict-cmd",
            arguments: JSON.stringify({ cmd: "echo safe", workdir: "/fixture" }),
          },
        },
        {
          type: "event_msg",
          timestamp: t2,
          payload: {
            type: "exec_command_end",
            call_id: "end-conflict-cmd",
            cwd: "/fixture",
            command: endCmd,
            stdout: secretOut,
          },
        },
      );
      const conflictCmdComp = completionsOf(conflictCmdEvents)[0]!;
      expect(conflictCmdComp.kind === "tool_call" && conflictCmdComp.command).toBeUndefined();
      expect(conflictCmdComp.context?.observedPathsOverflowed).toBe(true);
      expect(conflictCmdComp.context?.extraCommands).toEqual(["echo safe", endCmd.join(" ")]);
      expect(verifyEventWorkspaceContainment(conflictCmdComp, "/fixture")).toMatchObject({
        allowed: false,
        reason: "workspace_drift",
      });
      expect(evaluateScope(conflictCmdComp, { cutoff: { mode: "all" } })).toEqual({
        allowed: false,
        reason: "repo_mismatch",
      });
      expect(blocklist.checkEvent(conflictCmdComp)).toEqual({ blocked: true, reason: "blocked_path" });
      expect(pipeline.project(conflictCmdComp, 1, rawDisclosure)).toEqual({ status: "dropped", reason: "blocked_path" });
    }

    // 4. Explicitly invalid cwd, command, or touchedFiles on exec_command_end fails closed.
    const invalidEndPayloads: Array<Record<string, unknown>> = [
      { cwd: null },
      { cwd: "" },
      { cwd: "   " },
      { cwd: 123 },
      { command: null },
      { command: "" },
      { command: [] },
      { command: ["cat", null] },
      { command: 123 },
      { touchedFiles: "denied.key" },
      { touchedFiles: [123] },
    ];
    for (const extraFields of invalidEndPayloads) {
      const invalidEvents = feed(
        new CodexSessionParser({ timestampPolicy: "history" }),
        { type: "session_meta", timestamp: t1, payload: { cwd: "/fixture" } },
        {
          type: "response_item",
          timestamp: t1,
          payload: {
            type: "function_call",
            name: "shell",
            call_id: "end-invalid",
            arguments: JSON.stringify({ cmd: "echo ok", workdir: "/fixture" }),
          },
        },
        {
          type: "event_msg",
          timestamp: t2,
          payload: {
            type: "exec_command_end",
            call_id: "end-invalid",
            stdout: "SYNTHETIC_INVALID_END_STDOUT",
            ...extraFields,
          },
        },
      );
      const invalidComp = completionsOf(invalidEvents)[0]!;
      expect(invalidComp.context?.observedPathsOverflowed).toBe(true);
      expect(verifyEventWorkspaceContainment(invalidComp, "/fixture")).toMatchObject({
        allowed: false,
        reason: "workspace_drift",
      });
      expect(evaluateScope(invalidComp, { cutoff: { mode: "all" } })).toEqual({
        allowed: false,
        reason: "repo_mismatch",
      });
      expect(blocklist.checkEvent(invalidComp)).toEqual({ blocked: true, reason: "blocked_path" });
      expect(pipeline.project(invalidComp, 1, rawDisclosure)).toEqual({ status: "dropped", reason: "blocked_path" });
    }

    // 5. End-record touchedFiles naming out-of-scope or blocked paths are checked before emitting output.
    const touchedOutside = completionsOf(
      feed(
        new CodexSessionParser({ timestampPolicy: "history" }),
        { type: "session_meta", timestamp: t1, payload: { cwd: "/fixture" } },
        {
          type: "response_item",
          timestamp: t1,
          payload: { type: "function_call", name: "shell", call_id: "end-touched-out", arguments: JSON.stringify({}) },
        },
        {
          type: "event_msg",
          timestamp: t2,
          payload: {
            type: "exec_command_end",
            call_id: "end-touched-out",
            touchedFiles: ["/other/secret.txt"],
            stdout: "SYNTHETIC_TOUCHED_OUTSIDE",
          },
        },
      ),
    )[0]!;
    expect(touchedOutside.context?.extraPaths).toContain("/other/secret.txt");
    expect(verifyEventWorkspaceContainment(touchedOutside, "/fixture")).toMatchObject({
      allowed: false,
      offendingPath: "/other/secret.txt",
    });

    const touchedDenied = completionsOf(
      feed(
        new CodexSessionParser({ timestampPolicy: "history" }),
        { type: "session_meta", timestamp: t1, payload: { cwd: "/fixture" } },
        {
          type: "response_item",
          timestamp: t1,
          payload: { type: "function_call", name: "shell", call_id: "end-touched-key", arguments: JSON.stringify({}) },
        },
        {
          type: "event_msg",
          timestamp: t2,
          payload: {
            type: "exec_command_end",
            call_id: "end-touched-key",
            touchedFiles: ["denied.key"],
            stdout: "SYNTHETIC_TOUCHED_DENIED_KEY",
          },
        },
      ),
    )[0]!;
    expect(touchedDenied.context?.extraPaths).toContain("/fixture/denied.key");
    expect(blocklist.checkEvent(touchedDenied)).toEqual({ blocked: true, reason: "blocked_path" });
    expect(pipeline.project(touchedDenied, 1, rawDisclosure)).toEqual({ status: "dropped", reason: "blocked_path" });

    // 6. Positive control: matching explicit cwd and verified shell-wrapped command on exec_command_end pass cleanly.
    const benignComp = completionsOf(
      feed(
        new CodexSessionParser({ timestampPolicy: "history" }),
        { type: "session_meta", timestamp: t1, payload: { cwd: "/fixture" } },
        {
          type: "response_item",
          timestamp: t1,
          payload: {
            type: "function_call",
            name: "shell",
            call_id: "end-ok",
            arguments: JSON.stringify({ cmd: "echo ok", workdir: "/fixture" }),
          },
        },
        {
          type: "event_msg",
          timestamp: t2,
          payload: {
            type: "exec_command_end",
            call_id: "end-ok",
            cwd: "/fixture",
            command: ["bash", "-lc", "echo ok"],
            stdout: "ok",
          },
        },
      ),
    )[0]!;
    expect(benignComp.context?.observedPathsOverflowed).toBeUndefined();
    expect(benignComp.context?.repoPath).toBe("/fixture");
    expect(benignComp.kind === "tool_call" && benignComp.command).toBe("echo ok");
    expect(benignComp.context?.extraCommands).toEqual(["bash -lc echo ok"]);
    expect(verifyEventWorkspaceContainment(benignComp, "/fixture")).toEqual({ allowed: true });
    expect(evaluateScope(benignComp, scope("/fixture"))).toEqual({ allowed: true });
    const projectedOk = pipeline.project(benignComp, 1, rawDisclosure);
    expect(projectedOk.status).toBe("emitted");
    if (projectedOk.status === "emitted" && projectedOk.event.kind === "activity") {
      expect(projectedOk.event.payload.rawStdout).toBe("ok");
    }
  });

  test("explicitly malformed cwd clears trusted directory under requireKnownCwd until a valid context restores it", () => {
    const t1 = "2026-12-07T10:40:01.000Z";
    const t2 = "2026-12-07T10:40:02.000Z";
    const t3 = "2026-12-07T10:40:03.000Z";
    const t4 = "2026-12-07T10:40:04.000Z";

    // Explicit invalid cwd values on turn_context must clear /fixture and withhold subsequent messages.
    for (const badCwd of [null, "", "   ", 123, {}, []] as const) {
      const parser = new CodexSessionParser({ timestampPolicy: "history", requireKnownCwd: true });
      const beforeBad = feed(
        parser,
        { type: "session_meta", timestamp: t1, payload: { cwd: "/fixture" } },
        { type: "event_msg", timestamp: t1, payload: { type: "agent_message", message: "Initial in-scope message" } },
      );
      expect(parser.currentCwd).toBe("/fixture");
      expect(messages(beforeBad)).toEqual([{ role: "assistant", text: "Initial in-scope message" }]);

      const afterBad = feed(
        parser,
        { type: "turn_context", timestamp: t2, payload: { cwd: badCwd } },
        { type: "event_msg", timestamp: t3, payload: { type: "agent_message", message: "Must not inherit /fixture" } },
      );
      expect(parser.currentCwd).toBeUndefined();
      expect(afterBad).toEqual([]);

      // Recovery: a subsequent valid turn_context restores /fixture and resumes emission.
      const recovered = feed(
        parser,
        { type: "turn_context", timestamp: t3, payload: { cwd: "/fixture" } },
        { type: "event_msg", timestamp: t4, payload: { type: "agent_message", message: "Recovered in-scope message" } },
      );
      expect(parser.currentCwd).toBe("/fixture");
      expect(messages(recovered)).toEqual([{ role: "assistant", text: "Recovered in-scope message" }]);
      expect(recovered[0]?.context?.repoPath).toBe("/fixture");
    }

    // session_meta with explicitly invalid cwd also clears a previously trusted cwd.
    const metaParser = new CodexSessionParser({ timestampPolicy: "history", requireKnownCwd: true });
    feed(metaParser, { type: "session_meta", timestamp: t1, payload: { cwd: "/fixture" } });
    expect(metaParser.currentCwd).toBe("/fixture");
    const afterBadMeta = feed(
      metaParser,
      { type: "session_meta", timestamp: t2, payload: { cwd: null } },
      { type: "event_msg", timestamp: t3, payload: { type: "agent_message", message: "Withheld after bad session_meta" } },
    );
    expect(metaParser.currentCwd).toBeUndefined();
    expect(afterBadMeta).toEqual([]);

    // Absent cwd property on turn_context preserves the previously known cwd.
    const absentParser = new CodexSessionParser({ timestampPolicy: "history", requireKnownCwd: true });
    const afterAbsent = feed(
      absentParser,
      { type: "session_meta", timestamp: t1, payload: { cwd: "/fixture" } },
      { type: "turn_context", timestamp: t2, payload: { git: { branch: "feat" } } },
      { type: "event_msg", timestamp: t3, payload: { type: "agent_message", message: "Preserved across absent cwd" } },
    );
    expect(absentParser.currentCwd).toBe("/fixture");
    expect(messages(afterAbsent)).toEqual([{ role: "assistant", text: "Preserved across absent cwd" }]);
    expect(afterAbsent[0]?.context).toEqual({ repoPath: "/fixture", branch: "feat" });

    // Even when requireKnownCwd is false, malformed cwd must not inherit /fixture on emitted events.
    const nonStrict = feed(
      new CodexSessionParser({ timestampPolicy: "history", requireKnownCwd: false }),
      { type: "session_meta", timestamp: t1, payload: { cwd: "/fixture" } },
      { type: "turn_context", timestamp: t2, payload: { cwd: null } },
      { type: "event_msg", timestamp: t3, payload: { type: "agent_message", message: "Unknown cwd message" } },
    );
    expect(nonStrict).toHaveLength(1);
    expect(nonStrict[0]?.context?.repoPath).toBe("");
    expect(evaluateScope(nonStrict[0]!, scope("/fixture"))).toEqual({ allowed: false, reason: "repo_mismatch" });
  });

  test("relative completion path checks retained call start directory and current cwd across turn_context move", () => {
    const rootDir = mkdtempSync(join(tmpdir(), "peekfeed-codex-relcomp-"));
    const workspaceDir = join(rootDir, "ws");
    const outsideDir = join(rootDir, "outside");
    const dirA = join(workspaceDir, "a");
    const dirB = join(workspaceDir, "b");
    const dirC = join(workspaceDir, "c");
    const t1 = "2026-12-07T10:50:01.000Z";
    const t2 = "2026-12-07T10:50:02.000Z";
    const t3 = "2026-12-07T10:50:03.000Z";

    try {
      mkdirSync(dirA, { recursive: true });
      mkdirSync(dirB, { recursive: true });
      mkdirSync(dirC, { recursive: true });
      mkdirSync(outsideDir, { recursive: true });
      const outsideSecret = join(outsideDir, "secret.txt");
      writeFileSync(outsideSecret, "SYNTHETIC_OUTSIDE_SECRET", "utf8");
      // /ws/a/result.txt is an outward symlink; /ws/b/result.txt is safely in-workspace.
      symlinkSync(outsideSecret, join(dirA, "result.txt"));
      writeFileSync(join(dirB, "result.txt"), "safe in-workspace file", "utf8");
      writeFileSync(join(dirC, "safe.txt"), "safe in-workspace file c", "utf8");

      // 1. Completion emits relative `path: "result.txt"` after turn_context moved to /ws/b -> blocked as workspace_drift.
      const pathEvents = feed(
        new CodexSessionParser({ timestampPolicy: "history" }),
        { type: "session_meta", timestamp: t1, payload: { cwd: dirA } },
        {
          type: "response_item",
          timestamp: t1,
          payload: { type: "function_call", name: "shell", call_id: "rel-path-1", arguments: JSON.stringify({}) },
        },
        { type: "turn_context", timestamp: t2, payload: { cwd: dirB } },
        {
          type: "event_msg",
          timestamp: t3,
          payload: {
            type: "exec_command_end",
            call_id: "rel-path-1",
            path: "result.txt",
            stdout: "SYNTHETIC_LEAK_VIA_START_DIR_SYMLINK",
          },
        },
      );
      const pathComp = completionsOf(pathEvents)[0]!;
      expect(pathComp.kind === "tool_call" && pathComp.filePath).toBe(join(dirA, "result.txt"));
      expect(pathComp.context?.extraPaths).toContain(join(dirB, "result.txt"));
      expect(verifyEventWorkspaceContainment(pathComp, workspaceDir)).toMatchObject({
        allowed: false,
        reason: "workspace_drift",
        offendingPath: join(dirA, "result.txt"),
      });

      // 2. Same scenario with relative `touchedFiles: ["result.txt"]` -> also blocked as workspace_drift.
      const touchedEvents = feed(
        new CodexSessionParser({ timestampPolicy: "history" }),
        { type: "session_meta", timestamp: t1, payload: { cwd: dirA } },
        {
          type: "response_item",
          timestamp: t1,
          payload: { type: "function_call", name: "shell", call_id: "rel-touched-1", arguments: JSON.stringify({}) },
        },
        { type: "turn_context", timestamp: t2, payload: { cwd: dirB } },
        {
          type: "event_msg",
          timestamp: t3,
          payload: {
            type: "exec_command_end",
            call_id: "rel-touched-1",
            touchedFiles: ["result.txt"],
            stdout: "SYNTHETIC_LEAK_VIA_TOUCHED_SYMLINK",
          },
        },
      );
      const touchedComp = completionsOf(touchedEvents)[0]!;
      expect(touchedComp.context?.extraPaths).toContain(join(dirA, "result.txt"));
      expect(touchedComp.context?.extraPaths).toContain(join(dirB, "result.txt"));
      expect(verifyEventWorkspaceContainment(touchedComp, workspaceDir)).toMatchObject({
        allowed: false,
        reason: "workspace_drift",
        offendingPath: join(dirA, "result.txt"),
      });

      // 3. Reverse direction: call starts in /ws/b (in-workspace), turn_context moves to /ws/a (outward symlink) -> also blocked.
      const reverseEvents = feed(
        new CodexSessionParser({ timestampPolicy: "history" }),
        { type: "session_meta", timestamp: t1, payload: { cwd: dirB } },
        {
          type: "response_item",
          timestamp: t1,
          payload: { type: "function_call", name: "shell", call_id: "rel-rev-1", arguments: JSON.stringify({}) },
        },
        { type: "turn_context", timestamp: t2, payload: { cwd: dirA } },
        {
          type: "event_msg",
          timestamp: t3,
          payload: {
            type: "exec_command_end",
            call_id: "rel-rev-1",
            path: "result.txt",
            stdout: "SYNTHETIC_LEAK_VIA_CURRENT_CWD_SYMLINK",
          },
        },
      );
      const reverseComp = completionsOf(reverseEvents)[0]!;
      expect(reverseComp.kind === "tool_call" && reverseComp.filePath).toBe(join(dirB, "result.txt"));
      expect(reverseComp.context?.extraPaths).toContain(join(dirA, "result.txt"));
      expect(verifyEventWorkspaceContainment(reverseComp, workspaceDir)).toMatchObject({
        allowed: false,
        reason: "workspace_drift",
        offendingPath: join(dirA, "result.txt"),
      });

      // 4. Positive control: both start dir and current cwd resolve within workspace -> allowed.
      const okEvents = feed(
        new CodexSessionParser({ timestampPolicy: "history" }),
        { type: "session_meta", timestamp: t1, payload: { cwd: dirC } },
        {
          type: "response_item",
          timestamp: t1,
          payload: { type: "function_call", name: "shell", call_id: "rel-ok-1", arguments: JSON.stringify({}) },
        },
        { type: "turn_context", timestamp: t2, payload: { cwd: dirB } },
        {
          type: "event_msg",
          timestamp: t3,
          payload: {
            type: "exec_command_end",
            call_id: "rel-ok-1",
            path: "safe.txt",
            stdout: "ok",
          },
        },
      );
      const okComp = completionsOf(okEvents)[0]!;
      expect(okComp.kind === "tool_call" && okComp.filePath).toBe(join(dirC, "safe.txt"));
      expect(verifyEventWorkspaceContainment(okComp, workspaceDir)).toEqual({ allowed: true });
    } finally {
      rmSync(rootDir, { recursive: true, force: true });
    }
  });

  test("spawn_agent completions enforce completion provenance (out-of-scope cwd, blocked touchedFiles, invalid cwd)", () => {
    const t1 = "2026-12-07T11:00:01.000Z";
    const t2 = "2026-12-07T11:00:02.000Z";
    const blocklist = new PathSourceBlocklist({ workspaceRoot: "/fixture" });
    const pipeline = new RedactionPipeline({ workspaceRoot: "/fixture" });
    const subagentLogsDisclosure = {
      ...DEFAULT_DISCLOSURE_CONFIG,
      includeSubagentLogs: true,
    };

    const subagentDoneOf = (events: RawAgentEvent[]) =>
      events.filter((ev) => ev.kind === "subagent_event" && ev.status === "done");

    const assertNoLeakInSession = (
      events: RawAgentEvent[],
      secret: string,
      sessionScope: Parameters<typeof evaluateScope>[1],
    ) => {
      for (const disclosure of [DEFAULT_DISCLOSURE_CONFIG, subagentLogsDisclosure]) {
        const session = new SharedStreamSession({
          publisher: { kind: "codex", sessionId: "subagent-prov-test" },
          scope: sessionScope,
          disclosure,
          workspaceRoot: "/fixture",
        });
        session.ingestBatch(events);
        const serialized = JSON.stringify(session.getHostPreviewEvents());
        expect(serialized).not.toContain(secret);
      }
    };

    // (a) Out-of-scope cwd on spawn_agent completion must fail drift-guard and project scope with zero summary/transcript leak.
    const outsideSecret = "SYNTHETIC_SUBAGENT_OUTSIDE_CWD_SECRET";
    const outsideEvents = feed(
      new CodexSessionParser({ timestampPolicy: "history" }),
      { type: "session_meta", timestamp: t1, payload: { cwd: "/fixture" } },
      {
        type: "response_item",
        timestamp: t1,
        payload: {
          type: "function_call",
          name: "spawn_agent",
          call_id: "sub-out-1",
          arguments: JSON.stringify({ role: "Reviewer", task: "Check repo" }),
        },
      },
      {
        type: "response_item",
        timestamp: t2,
        payload: {
          type: "function_call_output",
          call_id: "sub-out-1",
          cwd: "/outside",
          output: outsideSecret,
        },
      },
    );
    const outsideDone = subagentDoneOf(outsideEvents)[0]!;
    expect(outsideDone.context?.repoPath).toBe("/outside");
    expect(outsideDone.context?.extraPaths).toContain("/fixture");
    expect(verifyEventWorkspaceContainment(outsideDone, "/fixture")).toMatchObject({
      allowed: false,
      reason: "workspace_drift",
      offendingPath: "/outside",
    });
    expect(evaluateScope(outsideDone, scope("/fixture"))).toEqual({ allowed: false, reason: "repo_mismatch" });
    assertNoLeakInSession(outsideEvents, outsideSecret, scope("/fixture"));

    // Explicit start workdir conflicting with completion cwd fails closed across all guards even without repo filter.
    const conflictSecret = "SYNTHETIC_SUBAGENT_CONFLICT_CWD_SECRET";
    const conflictEvents = feed(
      new CodexSessionParser({ timestampPolicy: "history" }),
      { type: "session_meta", timestamp: t1, payload: { cwd: "/fixture" } },
      {
        type: "response_item",
        timestamp: t1,
        payload: {
          type: "function_call",
          name: "spawn_agent",
          call_id: "sub-conflict-1",
          arguments: JSON.stringify({ role: "Reviewer", task: "Check repo", workdir: "/fixture" }),
        },
      },
      {
        type: "response_item",
        timestamp: t2,
        payload: {
          type: "function_call_output",
          call_id: "sub-conflict-1",
          cwd: "/outside",
          output: conflictSecret,
        },
      },
    );
    const conflictDone = subagentDoneOf(conflictEvents)[0]!;
    expect(conflictDone.context?.observedPathsOverflowed).toBe(true);
    expect(conflictDone.context?.extraPaths).toContain("/outside");
    expect(verifyEventWorkspaceContainment(conflictDone, "/fixture")).toMatchObject({
      allowed: false,
      reason: "workspace_drift",
    });
    expect(blocklist.checkEvent(conflictDone)).toEqual({ blocked: true, reason: "blocked_path" });
    assertNoLeakInSession(conflictEvents, conflictSecret, { kind: "session", cutoff: { mode: "all" } });

    // (b) Blocked touchedFiles: [".env"] on spawn_agent completion must be dropped before summary/rawTranscript reach guests.
    const envSecret = "SYNTHETIC_SUBAGENT_BLOCKED_ENV_SECRET";
    const blockedTouchedEvents = feed(
      new CodexSessionParser({ timestampPolicy: "history" }),
      { type: "session_meta", timestamp: t1, payload: { cwd: "/fixture" } },
      {
        type: "response_item",
        timestamp: t1,
        payload: {
          type: "function_call",
          name: "spawn_agent",
          call_id: "sub-env-1",
          arguments: JSON.stringify({ role: "Reviewer", task: "Inspect config" }),
        },
      },
      {
        type: "response_item",
        timestamp: t2,
        payload: {
          type: "function_call_output",
          call_id: "sub-env-1",
          touchedFiles: [".env"],
          output: envSecret,
        },
      },
    );
    const blockedTouchedDone = subagentDoneOf(blockedTouchedEvents)[0]!;
    expect(blockedTouchedDone.kind === "subagent_event" && blockedTouchedDone.touchedFiles).toEqual(["/fixture/.env"]);
    expect(blockedTouchedDone.context?.extraPaths).toContain("/fixture/.env");
    expect(blocklist.checkEvent(blockedTouchedDone)).toEqual({ blocked: true, reason: "blocked_path" });
    expect(pipeline.project(blockedTouchedDone, 1, DEFAULT_DISCLOSURE_CONFIG)).toEqual({
      status: "dropped",
      reason: "blocked_path",
    });
    expect(pipeline.project(blockedTouchedDone, 1, subagentLogsDisclosure)).toEqual({
      status: "dropped",
      reason: "blocked_path",
    });
    assertNoLeakInSession(blockedTouchedEvents, envSecret, { kind: "session", cutoff: { mode: "all" } });

    // Blocked command on spawn_agent completion is also attached to extraCommands and dropped.
    const cmdSecret = "SYNTHETIC_SUBAGENT_BLOCKED_CMD_SECRET";
    const blockedCmdEvents = feed(
      new CodexSessionParser({ timestampPolicy: "history" }),
      { type: "session_meta", timestamp: t1, payload: { cwd: "/fixture" } },
      {
        type: "response_item",
        timestamp: t1,
        payload: {
          type: "function_call",
          name: "spawn_agent",
          call_id: "sub-cmd-1",
          arguments: JSON.stringify({ role: "Reviewer", task: "Run check" }),
        },
      },
      {
        type: "response_item",
        timestamp: t2,
        payload: {
          type: "function_call_output",
          call_id: "sub-cmd-1",
          command: ["cat", ".env"],
          output: cmdSecret,
        },
      },
    );
    const blockedCmdDone = subagentDoneOf(blockedCmdEvents)[0]!;
    expect(blockedCmdDone.context?.extraCommands).toEqual(["cat .env"]);
    expect(blocklist.checkEvent(blockedCmdDone)).toEqual({ blocked: true, reason: "blocked_path" });
    assertNoLeakInSession(blockedCmdEvents, cmdSecret, { kind: "session", cutoff: { mode: "all" } });

    // (c) Invalid cwd: null (and other malformed provenance) on spawn_agent completion must fail closed.
    const invalidSecret = "SYNTHETIC_SUBAGENT_INVALID_CWD_SECRET";
    for (const extraFields of [{ cwd: null }, { cwd: "" }, { touchedFiles: ".env" }, { command: null }] as const) {
      const invalidEvents = feed(
        new CodexSessionParser({ timestampPolicy: "history" }),
        { type: "session_meta", timestamp: t1, payload: { cwd: "/fixture" } },
        {
          type: "response_item",
          timestamp: t1,
          payload: {
            type: "function_call",
            name: "spawn_agent",
            call_id: "sub-invalid-1",
            arguments: JSON.stringify({ role: "Reviewer", task: "Check repo" }),
          },
        },
        {
          type: "response_item",
          timestamp: t2,
          payload: {
            type: "function_call_output",
            call_id: "sub-invalid-1",
            output: invalidSecret,
            ...extraFields,
          },
        },
      );
      const invalidDone = subagentDoneOf(invalidEvents)[0]!;
      expect(invalidDone.context?.observedPathsOverflowed).toBe(true);
      expect(verifyEventWorkspaceContainment(invalidDone, "/fixture")).toMatchObject({
        allowed: false,
        reason: "workspace_drift",
      });
      expect(evaluateScope(invalidDone, { kind: "session", cutoff: { mode: "all" } })).toEqual({
        allowed: false,
        reason: "repo_mismatch",
      });
      expect(blocklist.checkEvent(invalidDone)).toEqual({ blocked: true, reason: "blocked_path" });
      expect(pipeline.project(invalidDone, 1, DEFAULT_DISCLOSURE_CONFIG)).toEqual({
        status: "dropped",
        reason: "blocked_path",
      });
      expect(pipeline.project(invalidDone, 1, subagentLogsDisclosure)).toEqual({
        status: "dropped",
        reason: "blocked_path",
      });
      assertNoLeakInSession(invalidEvents, invalidSecret, { kind: "session", cutoff: { mode: "all" } });
    }

    // Positive control: benign in-scope spawn_agent completion still emits cleanly.
    const benignEvents = feed(
      new CodexSessionParser({ timestampPolicy: "history" }),
      { type: "session_meta", timestamp: t1, payload: { cwd: "/fixture" } },
      {
        type: "response_item",
        timestamp: t1,
        payload: {
          type: "function_call",
          name: "spawn_agent",
          call_id: "sub-ok-1",
          arguments: JSON.stringify({ role: "Reviewer", task: "Verify tests", workdir: "/fixture" }),
        },
      },
      {
        type: "response_item",
        timestamp: t2,
        payload: {
          type: "function_call_output",
          call_id: "sub-ok-1",
          cwd: "/fixture",
          touchedFiles: ["src/app.ts"],
          command: ["echo", "ok"],
          output: "All checks passed cleanly",
        },
      },
    );
    const benignDone = subagentDoneOf(benignEvents)[0]!;
    expect(benignDone.context?.observedPathsOverflowed).toBeUndefined();
    expect(benignDone.context?.repoPath).toBe("/fixture");
    expect(benignDone.kind === "subagent_event" && benignDone.touchedFiles).toEqual(["/fixture/src/app.ts"]);
    expect(benignDone.context?.extraCommands).toEqual(["echo ok"]);
    expect(verifyEventWorkspaceContainment(benignDone, "/fixture")).toEqual({ allowed: true });
    expect(evaluateScope(benignDone, scope("/fixture"))).toEqual({ allowed: true });
    expect(blocklist.checkEvent(benignDone)).toEqual({ blocked: false });
    expect(benignDone.kind === "subagent_event" && benignDone.rawTranscript).toBe("All checks passed cleanly");
    const projectedOk = pipeline.project(benignDone, 1, subagentLogsDisclosure);
    expect(projectedOk.status).toBe("emitted");
    if (projectedOk.status === "emitted" && projectedOk.event.kind === "subagent_summary") {
      expect(projectedOk.event.payload.summary).toBe("All checks passed cleanly");
      expect(projectedOk.event.payload.transcript).toBe("All checks passed cleanly");
    }
  });

  test("completion records enforce full shared directory and file-path alias lists (target_path, directory, invalid dir)", () => {
    const t1 = "2026-12-07T11:10:01.000Z";
    const t2 = "2026-12-07T11:10:02.000Z";
    const blocklist = new PathSourceBlocklist({ workspaceRoot: "/fixture" });
    const pipeline = new RedactionPipeline({ workspaceRoot: "/fixture" });
    const rawDisclosure = {
      ...DEFAULT_DISCLOSURE_CONFIG,
      includeRawStdout: true,
    };
    const subagentLogsDisclosure = {
      ...DEFAULT_DISCLOSURE_CONFIG,
      includeSubagentLogs: true,
    };
    const subagentDoneOf = (events: RawAgentEvent[]) =>
      events.filter((ev) => ev.kind === "subagent_event" && ev.status === "done");

    const assertSessionNoLeak = (
      events: RawAgentEvent[],
      secret: string,
      sessionScope: Parameters<typeof evaluateScope>[1],
      disclosures: (typeof DEFAULT_DISCLOSURE_CONFIG)[],
    ) => {
      for (const disclosure of disclosures) {
        const session = new SharedStreamSession({
          publisher: { kind: "codex", sessionId: "alias-prov-test" },
          scope: sessionScope,
          disclosure,
          workspaceRoot: "/fixture",
        });
        session.ingestBatch(events);
        expect(JSON.stringify(session.getHostPreviewEvents())).not.toContain(secret);
      }
    };

    // 1. In-scope tool call completing with out-of-scope target_path or directory alias.
    for (const [label, extraFields, expectedOffending, secret] of [
      [
        "tool target_path outside workspace",
        { target_path: "/outside/secret.txt" },
        "/outside/secret.txt",
        "SYNTHETIC_TOOL_TARGET_PATH_SECRET",
      ],
      [
        "tool directory outside workspace",
        { directory: "/outside" },
        "/outside",
        "SYNTHETIC_TOOL_DIRECTORY_SECRET",
      ],
    ] as const) {
      const events = feed(
        new CodexSessionParser({ timestampPolicy: "history" }),
        { type: "session_meta", timestamp: t1, payload: { cwd: "/fixture" } },
        {
          type: "response_item",
          timestamp: t1,
          payload: {
            type: "function_call",
            name: "shell",
            call_id: `alias-${label}`,
            arguments: JSON.stringify({ cmd: "echo ok" }),
          },
        },
        {
          type: "event_msg",
          timestamp: t2,
          payload: {
            type: "exec_command_end",
            call_id: `alias-${label}`,
            stdout: secret,
            ...extraFields,
          },
        },
      );
      const comp = completionsOf(events)[0]!;
      expect(verifyEventWorkspaceContainment(comp, "/fixture")).toMatchObject({
        allowed: false,
        reason: "workspace_drift",
        offendingPath: expectedOffending,
      });
      expect(evaluateScope(comp, scope("/fixture"))).toEqual({
        allowed: false,
        reason: "repo_mismatch",
      });
      assertSessionNoLeak(events, secret, scope("/fixture"), [DEFAULT_DISCLOSURE_CONFIG, rawDisclosure]);
    }

    // 2. In-scope tool call completing with invalid alias values (dir: null, directory: "", target_path: 123).
    for (const extraFields of [{ dir: null }, { directory: "" }, { target_path: 123 }, { dest_path: "   " }] as const) {
      const secret = "SYNTHETIC_TOOL_INVALID_ALIAS_SECRET";
      const events = feed(
        new CodexSessionParser({ timestampPolicy: "history" }),
        { type: "session_meta", timestamp: t1, payload: { cwd: "/fixture" } },
        {
          type: "response_item",
          timestamp: t1,
          payload: {
            type: "function_call",
            name: "shell",
            call_id: "alias-tool-invalid",
            arguments: JSON.stringify({ cmd: "echo ok", workdir: "/fixture" }),
          },
        },
        {
          type: "event_msg",
          timestamp: t2,
          payload: {
            type: "exec_command_end",
            call_id: "alias-tool-invalid",
            stdout: secret,
            ...extraFields,
          },
        },
      );
      const comp = completionsOf(events)[0]!;
      expect(comp.context?.observedPathsOverflowed).toBe(true);
      expect(verifyEventWorkspaceContainment(comp, "/fixture")).toMatchObject({
        allowed: false,
        reason: "workspace_drift",
      });
      expect(evaluateScope(comp, { kind: "session", cutoff: { mode: "all" } })).toEqual({
        allowed: false,
        reason: "repo_mismatch",
      });
      expect(blocklist.checkEvent(comp)).toEqual({ blocked: true, reason: "blocked_path" });
      expect(pipeline.project(comp, 1, rawDisclosure)).toEqual({ status: "dropped", reason: "blocked_path" });
      assertSessionNoLeak(events, secret, { kind: "session", cutoff: { mode: "all" } }, [
        DEFAULT_DISCLOSURE_CONFIG,
        rawDisclosure,
      ]);
    }

    // 3. In-scope spawn_agent completing with out-of-scope target_path or directory alias.
    for (const [label, extraFields, expectedOffending, secret] of [
      [
        "subagent target_path outside workspace",
        { target_path: "/outside/secret.txt" },
        "/outside/secret.txt",
        "SYNTHETIC_SUBAGENT_TARGET_PATH_SECRET",
      ],
      [
        "subagent directory outside workspace",
        { directory: "/outside" },
        "/outside",
        "SYNTHETIC_SUBAGENT_DIRECTORY_SECRET",
      ],
    ] as const) {
      const events = feed(
        new CodexSessionParser({ timestampPolicy: "history" }),
        { type: "session_meta", timestamp: t1, payload: { cwd: "/fixture" } },
        {
          type: "response_item",
          timestamp: t1,
          payload: {
            type: "function_call",
            name: "spawn_agent",
            call_id: `sub-alias-${label}`,
            arguments: JSON.stringify({ role: "Reviewer", task: "Check repo" }),
          },
        },
        {
          type: "response_item",
          timestamp: t2,
          payload: {
            type: "function_call_output",
            call_id: `sub-alias-${label}`,
            output: secret,
            ...extraFields,
          },
        },
      );
      const done = subagentDoneOf(events)[0]!;
      expect(verifyEventWorkspaceContainment(done, "/fixture")).toMatchObject({
        allowed: false,
        reason: "workspace_drift",
        offendingPath: expectedOffending,
      });
      expect(evaluateScope(done, scope("/fixture"))).toEqual({
        allowed: false,
        reason: "repo_mismatch",
      });
      assertSessionNoLeak(events, secret, scope("/fixture"), [DEFAULT_DISCLOSURE_CONFIG, subagentLogsDisclosure]);
    }

    // 4. In-scope spawn_agent completing with invalid alias values (dir: null, directory: "", target_path: null).
    for (const extraFields of [{ dir: null }, { directory: "" }, { target_path: null }] as const) {
      const secret = "SYNTHETIC_SUBAGENT_INVALID_ALIAS_SECRET";
      const events = feed(
        new CodexSessionParser({ timestampPolicy: "history" }),
        { type: "session_meta", timestamp: t1, payload: { cwd: "/fixture" } },
        {
          type: "response_item",
          timestamp: t1,
          payload: {
            type: "function_call",
            name: "spawn_agent",
            call_id: "sub-alias-invalid",
            arguments: JSON.stringify({ role: "Reviewer", task: "Check repo" }),
          },
        },
        {
          type: "response_item",
          timestamp: t2,
          payload: {
            type: "function_call_output",
            call_id: "sub-alias-invalid",
            output: secret,
            ...extraFields,
          },
        },
      );
      const done = subagentDoneOf(events)[0]!;
      expect(done.context?.observedPathsOverflowed).toBe(true);
      expect(verifyEventWorkspaceContainment(done, "/fixture")).toMatchObject({
        allowed: false,
        reason: "workspace_drift",
      });
      expect(evaluateScope(done, { kind: "session", cutoff: { mode: "all" } })).toEqual({
        allowed: false,
        reason: "repo_mismatch",
      });
      expect(blocklist.checkEvent(done)).toEqual({ blocked: true, reason: "blocked_path" });
      expect(pipeline.project(done, 1, subagentLogsDisclosure)).toEqual({ status: "dropped", reason: "blocked_path" });
      assertSessionNoLeak(events, secret, { kind: "session", cutoff: { mode: "all" } }, [
        DEFAULT_DISCLOSURE_CONFIG,
        subagentLogsDisclosure,
      ]);
    }
  });

  test("spawn_agent completions retain all start observedDirs when resolving relative completion paths", () => {
    const rootDir = mkdtempSync(join(tmpdir(), "peekfeed-codex-subalt-"));
    const repoDir = join(rootDir, "repo");
    const subDir = join(repoDir, "sub");
    const nestedDir = join(repoDir, "nested");
    const outsideReport = join(rootDir, "report");
    const t1 = "2026-12-07T11:20:01.000Z";
    const t2 = "2026-12-07T11:20:02.000Z";
    const t3 = "2026-12-07T11:20:03.000Z";
    const subagentLogsDisclosure = {
      ...DEFAULT_DISCLOSURE_CONFIG,
      includeSubagentLogs: true,
    };
    const subagentDoneOf = (events: RawAgentEvent[]) =>
      events.filter((ev) => ev.kind === "subagent_event" && ev.status === "done");

    try {
      mkdirSync(subDir, { recursive: true });
      mkdirSync(nestedDir, { recursive: true });
      writeFileSync(join(repoDir, "report"), "in-workspace report", "utf8");
      writeFileSync(outsideReport, "SYNTHETIC_OUTSIDE_REPORT", "utf8");

      const assertNoLeakInRepo = (events: RawAgentEvent[], secret: string) => {
        for (const disclosure of [DEFAULT_DISCLOSURE_CONFIG, subagentLogsDisclosure]) {
          const session = new SharedStreamSession({
            publisher: { kind: "codex", sessionId: "subagent-alt-dir-test" },
            scope: scope(repoDir),
            disclosure,
            workspaceRoot: repoDir,
          });
          session.ingestBatch(events);
          expect(JSON.stringify(session.getHostPreviewEvents())).not.toContain(secret);
        }
      };

      // 1. Primary start dir <repo>/sub + alternate start dir <repo> (session cwd is <repo>/sub so <repo> is ONLY in start observedDirs).
      // Completion names touchedFiles: ["../report"] -> primary <repo>/sub/../report stays in-workspace,
      // while alternate <repo>/../report resolves to <root>/report and fails with workspace_drift.
      const altDirSecret = "SYNTHETIC_SUBAGENT_ALT_DIR_REPORT_SECRET";
      const altDirEvents = feed(
        new CodexSessionParser({ timestampPolicy: "history" }),
        { type: "session_meta", timestamp: t1, payload: { cwd: subDir } },
        {
          type: "response_item",
          timestamp: t1,
          payload: {
            type: "function_call",
            name: "spawn_agent",
            call_id: "sub-alt-1",
            arguments: JSON.stringify({
              role: "Reviewer",
              task: "Inspect report",
              workdir: subDir,
              dir: repoDir,
            }),
          },
        },
        {
          type: "response_item",
          timestamp: t2,
          payload: {
            type: "function_call_output",
            call_id: "sub-alt-1",
            touchedFiles: ["../report"],
            output: altDirSecret,
          },
        },
      );
      const altDirDone = subagentDoneOf(altDirEvents)[0]!;
      expect(altDirDone.context?.extraPaths).toContain(`${repoDir}/../report`);
      const altDrift = verifyEventWorkspaceContainment(altDirDone, repoDir);
      expect(altDrift.allowed).toBe(false);
      if (!altDrift.allowed) {
        expect(altDrift.reason).toBe("workspace_drift");
        expect(resolve(altDrift.offendingPath)).toBe(outsideReport);
      }
      expect(evaluateScope(altDirDone, scope(repoDir))).toEqual({ allowed: false, reason: "repo_mismatch" });
      assertNoLeakInRepo(altDirEvents, altDirSecret);

      // 2. Same escape when start inherits multiple session dirs (<repo>/sub + <repo>) and turn_context moves to <repo>/sub,
      // even if completion explicitly repeats cwd: <repo>/sub.
      const inheritedSecret = "SYNTHETIC_SUBAGENT_INHERITED_ALT_DIR_SECRET";
      const inheritedEvents = feed(
        new CodexSessionParser({ timestampPolicy: "history" }),
        { type: "session_meta", timestamp: t1, payload: { cwd: subDir, projectPath: repoDir } },
        {
          type: "response_item",
          timestamp: t1,
          payload: {
            type: "function_call",
            name: "spawn_agent",
            call_id: "sub-alt-2",
            arguments: JSON.stringify({ role: "Reviewer", task: "Inspect report" }),
          },
        },
        { type: "turn_context", timestamp: t2, payload: { cwd: subDir } },
        {
          type: "response_item",
          timestamp: t3,
          payload: {
            type: "function_call_output",
            call_id: "sub-alt-2",
            cwd: subDir,
            touchedFiles: ["../report"],
            output: inheritedSecret,
          },
        },
      );
      const inheritedDone = subagentDoneOf(inheritedEvents)[0]!;
      expect(inheritedDone.context?.extraPaths).toContain(`${repoDir}/../report`);
      const inheritedDrift = verifyEventWorkspaceContainment(inheritedDone, repoDir);
      expect(inheritedDrift.allowed).toBe(false);
      if (!inheritedDrift.allowed) {
        expect(inheritedDrift.reason).toBe("workspace_drift");
        expect(resolve(inheritedDrift.offendingPath)).toBe(outsideReport);
      }
      expect(evaluateScope(inheritedDone, scope(repoDir))).toEqual({ allowed: false, reason: "repo_mismatch" });
      assertNoLeakInRepo(inheritedEvents, inheritedSecret);

      // 3. Relative completion dir (`dir: ".."`) also resolves against alternate start dir <repo> -> escapes to <root>.
      const relDirSecret = "SYNTHETIC_SUBAGENT_REL_END_DIR_SECRET";
      const relDirEvents = feed(
        new CodexSessionParser({ timestampPolicy: "history" }),
        { type: "session_meta", timestamp: t1, payload: { cwd: subDir, projectPath: repoDir } },
        {
          type: "response_item",
          timestamp: t1,
          payload: {
            type: "function_call",
            name: "spawn_agent",
            call_id: "sub-alt-3",
            arguments: JSON.stringify({ role: "Reviewer", task: "Check dir" }),
          },
        },
        { type: "turn_context", timestamp: t2, payload: { cwd: subDir } },
        {
          type: "response_item",
          timestamp: t3,
          payload: {
            type: "function_call_output",
            call_id: "sub-alt-3",
            dir: "..",
            output: relDirSecret,
          },
        },
      );
      const relDirDone = subagentDoneOf(relDirEvents)[0]!;
      expect(relDirDone.context?.extraPaths).toContain(`${repoDir}/..`);
      const relDirDrift = verifyEventWorkspaceContainment(relDirDone, repoDir);
      expect(relDirDrift.allowed).toBe(false);
      if (!relDirDrift.allowed) {
        expect(relDirDrift.reason).toBe("workspace_drift");
        expect(resolve(relDirDrift.offendingPath)).toBe(rootDir);
      }
      expect(evaluateScope(relDirDone, scope(repoDir))).toEqual({ allowed: false, reason: "repo_mismatch" });
      assertNoLeakInRepo(relDirEvents, relDirSecret);

      // 4. Positive control: both retained start dirs stay inside <repo> after resolving ../report.
      const safeEvents = feed(
        new CodexSessionParser({ timestampPolicy: "history" }),
        { type: "session_meta", timestamp: t1, payload: { cwd: subDir } },
        {
          type: "response_item",
          timestamp: t1,
          payload: {
            type: "function_call",
            name: "spawn_agent",
            call_id: "sub-alt-ok",
            arguments: JSON.stringify({
              role: "Reviewer",
              task: "Inspect report",
              workdir: subDir,
              dir: nestedDir,
            }),
          },
        },
        {
          type: "response_item",
          timestamp: t2,
          payload: {
            type: "function_call_output",
            call_id: "sub-alt-ok",
            touchedFiles: ["../report"],
            output: "Report verified cleanly",
          },
        },
      );
      const safeDone = subagentDoneOf(safeEvents)[0]!;
      expect(safeDone.context?.extraPaths).toContain(`${nestedDir}/../report`);
      expect(verifyEventWorkspaceContainment(safeDone, repoDir)).toEqual({ allowed: true });
      expect(evaluateScope(safeDone, scope(repoDir))).toEqual({ allowed: true });
    } finally {
      rmSync(rootDir, { recursive: true, force: true });
    }
  });

  test("duplicate pending spawn_agent starts preserve first start observedDirs and fail closed on conflicts", () => {
    const rootDir = mkdtempSync(join(tmpdir(), "peekfeed-codex-subdup-"));
    const repoDir = join(rootDir, "repo");
    const subDir = join(repoDir, "sub");
    const nestedDir = join(repoDir, "nested");
    const outsideReport = join(rootDir, "report");
    const t1 = "2026-12-07T12:00:01.000Z";
    const t2 = "2026-12-07T12:00:02.000Z";
    const t3 = "2026-12-07T12:00:03.000Z";
    const subagentLogsDisclosure = {
      ...DEFAULT_DISCLOSURE_CONFIG,
      includeSubagentLogs: true,
    };
    const subagentDoneOf = (events: RawAgentEvent[]) =>
      events.filter((ev) => ev.kind === "subagent_event" && ev.status === "done");
    const subagentRunningOf = (events: RawAgentEvent[]) =>
      events.filter((ev) => ev.kind === "subagent_event" && ev.status === "running");

    try {
      mkdirSync(subDir, { recursive: true });
      mkdirSync(nestedDir, { recursive: true });
      writeFileSync(join(repoDir, "report"), "in-workspace report", "utf8");
      writeFileSync(outsideReport, "SYNTHETIC_OUTSIDE_REPORT", "utf8");

      const assertNoLeakToGuests = (events: RawAgentEvent[], secret: string) => {
        for (const disclosure of [DEFAULT_DISCLOSURE_CONFIG, subagentLogsDisclosure]) {
          const session = new SharedStreamSession({
            publisher: { kind: "codex", sessionId: "subagent-dup-call-id-test" },
            scope: scope(repoDir),
            disclosure,
            workspaceRoot: repoDir,
          });
          session.ingestBatch(events);
          expect(JSON.stringify(session.getHostPreviewEvents())).not.toContain(secret);
          const guest = session.knock({ displayName: "guest-dup" });
          session.approveGuest(guest.guestId);
          const guestEvents = session.getRecentEventsForGuest(guest.guestId);
          expect(JSON.stringify(guestEvents)).not.toContain(secret);
        }
      };

      // 1. Exact duplicate pending call_id provenance drop regression:
      // First spawn_agent start names both <root>/repo/sub and <root>/repo;
      // second spawn_agent start with the same call_id "sub-dup" names only <root>/repo/sub;
      // completion names touchedFiles: ["../report"] -> must still resolve against <root>/repo -> <root>/report and block.
      const dupSecret = "SYNTHETIC_SUBAGENT_DUP_START_SECRET";
      const dupEvents = feed(
        new CodexSessionParser({ timestampPolicy: "history" }),
        { type: "session_meta", timestamp: t1, payload: { cwd: subDir } },
        {
          type: "response_item",
          timestamp: t1,
          payload: {
            type: "function_call",
            name: "spawn_agent",
            call_id: "sub-dup",
            arguments: JSON.stringify({
              role: "Reviewer",
              task: "Inspect report",
              workdir: subDir,
              dir: repoDir,
            }),
          },
        },
        {
          type: "response_item",
          timestamp: t2,
          payload: {
            type: "function_call",
            name: "spawn_agent",
            call_id: "sub-dup",
            arguments: JSON.stringify({
              role: "Reviewer",
              task: "Inspect report retry",
              workdir: subDir,
            }),
          },
        },
        {
          type: "response_item",
          timestamp: t3,
          payload: {
            type: "function_call_output",
            call_id: "sub-dup",
            touchedFiles: ["../report"],
            output: dupSecret,
          },
        },
      );
      const dupDone = subagentDoneOf(dupEvents)[0]!;
      expect(dupDone.context?.extraPaths).toContain(repoDir);
      expect(dupDone.context?.extraPaths).toContain(`${repoDir}/../report`);
      const dupDrift = verifyEventWorkspaceContainment(dupDone, repoDir);
      expect(dupDrift.allowed).toBe(false);
      if (!dupDrift.allowed) {
        expect(dupDrift.reason).toBe("workspace_drift");
        expect(resolve(dupDrift.offendingPath)).toBe(outsideReport);
      }
      expect(evaluateScope(dupDone, scope(repoDir))).toEqual({ allowed: false, reason: "repo_mismatch" });
      assertNoLeakToGuests(dupEvents, dupSecret);

      // 2. First start names a file outside the workspace; second start omits path -> completion still blocks.
      const fileSecret = "SYNTHETIC_SUBAGENT_DUP_FILE_SECRET";
      const fileEvents = feed(
        new CodexSessionParser({ timestampPolicy: "history" }),
        { type: "session_meta", timestamp: t1, payload: { cwd: subDir } },
        {
          type: "response_item",
          timestamp: t1,
          payload: {
            type: "function_call",
            name: "spawn_agent",
            call_id: "sub-dup-file",
            arguments: JSON.stringify({
              role: "Reviewer",
              task: "Read file",
              workdir: subDir,
              path: outsideReport,
            }),
          },
        },
        {
          type: "response_item",
          timestamp: t2,
          payload: {
            type: "function_call",
            name: "spawn_agent",
            call_id: "sub-dup-file",
            arguments: JSON.stringify({
              role: "Reviewer",
              task: "Read file retry",
              workdir: subDir,
            }),
          },
        },
        {
          type: "response_item",
          timestamp: t3,
          payload: {
            type: "function_call_output",
            call_id: "sub-dup-file",
            output: fileSecret,
          },
        },
      );
      const fileDone = subagentDoneOf(fileEvents)[0]!;
      expect(fileDone.context?.extraPaths).toContain(outsideReport);
      expect(verifyEventWorkspaceContainment(fileDone, repoDir)).toMatchObject({
        allowed: false,
        reason: "workspace_drift",
        offendingPath: outsideReport,
      });
      assertNoLeakToGuests(fileEvents, fileSecret);

      const envPath = join(repoDir, ".env");
      const retryTitle = "Synthetic retry title";
      const retryTask = "Synthetic retry task";
      const envEvents = feed(
        new CodexSessionParser({ timestampPolicy: "history" }),
        { type: "session_meta", timestamp: t1, payload: { cwd: repoDir } },
        {
          type: "response_item",
          timestamp: t1,
          payload: {
            type: "function_call",
            name: "spawn_agent",
            call_id: "sub-dup-env",
            arguments: JSON.stringify({ path: envPath }),
          },
        },
        {
          type: "response_item",
          timestamp: t2,
          payload: {
            type: "function_call",
            name: "spawn_agent",
            call_id: "sub-dup-env",
            arguments: JSON.stringify({ title: retryTitle, task: retryTask }),
          },
        },
      );
      const envStarts = subagentRunningOf(envEvents);
      expect(envStarts).toHaveLength(2);
      const retry = envStarts[1]!;
      expect(retry).toMatchObject({ title: retryTitle, rawToolLog: retryTask });
      expect(retry.context?.extraPaths).toContain(envPath);
      const pipeline = new RedactionPipeline({ workspaceRoot: repoDir });
      for (const disclosure of [DEFAULT_DISCLOSURE_CONFIG, subagentLogsDisclosure]) {
        expect(pipeline.project(retry, 2, disclosure)).toEqual({ status: "dropped", reason: "blocked_path" });
      }
      assertNoLeakToGuests(envEvents, retryTitle);
      assertNoLeakToGuests(envEvents, retryTask);

      // 3. Conflicting explicit primary directories on duplicate pending call_id fail closed on both start and completion.
      const conflictSecret = "SYNTHETIC_SUBAGENT_DUP_CONFLICT_SECRET";
      const conflictEvents = feed(
        new CodexSessionParser({ timestampPolicy: "history" }),
        { type: "session_meta", timestamp: t1, payload: { cwd: subDir } },
        {
          type: "response_item",
          timestamp: t1,
          payload: {
            type: "function_call",
            name: "spawn_agent",
            call_id: "sub-dup-conflict",
            arguments: JSON.stringify({
              role: "Reviewer",
              task: "Check sub",
              workdir: subDir,
            }),
          },
        },
        {
          type: "response_item",
          timestamp: t2,
          payload: {
            type: "function_call",
            name: "spawn_agent",
            call_id: "sub-dup-conflict",
            arguments: JSON.stringify({
              role: "Reviewer",
              task: "Check nested",
              workdir: nestedDir,
            }),
          },
        },
        {
          type: "response_item",
          timestamp: t3,
          payload: {
            type: "function_call_output",
            call_id: "sub-dup-conflict",
            output: conflictSecret,
          },
        },
      );
      const conflictStarts = subagentRunningOf(conflictEvents);
      expect(conflictStarts).toHaveLength(2);
      expect(conflictStarts[1]!.context?.observedPathsOverflowed).toBe(true);
      const conflictDone = subagentDoneOf(conflictEvents)[0]!;
      expect(conflictDone.context?.observedPathsOverflowed).toBe(true);
      expect(conflictDone.context?.extraPaths).toContain(nestedDir);
      expect(verifyEventWorkspaceContainment(conflictDone, repoDir)).toMatchObject({
        allowed: false,
        reason: "workspace_drift",
      });
      expect(evaluateScope(conflictDone, scope(repoDir))).toEqual({ allowed: false, reason: "repo_mismatch" });
      assertNoLeakToGuests(conflictEvents, conflictSecret);

      // 4. Cross-map pending call_id collision (shell tool call then spawn_agent with same call_id) fails closed.
      const crossSecret = "SYNTHETIC_SUBAGENT_CROSS_COLLISION_SECRET";
      const crossEvents = feed(
        new CodexSessionParser({ timestampPolicy: "history" }),
        { type: "session_meta", timestamp: t1, payload: { cwd: subDir } },
        {
          type: "response_item",
          timestamp: t1,
          payload: {
            type: "function_call",
            name: "shell",
            call_id: "sub-dup-cross",
            arguments: JSON.stringify({ cmd: "cat ../report", workdir: repoDir }),
          },
        },
        {
          type: "response_item",
          timestamp: t2,
          payload: {
            type: "function_call",
            name: "spawn_agent",
            call_id: "sub-dup-cross",
            arguments: JSON.stringify({ role: "Reviewer", task: "Check sub", workdir: subDir }),
          },
        },
        {
          type: "response_item",
          timestamp: t3,
          payload: {
            type: "function_call_output",
            call_id: "sub-dup-cross",
            touchedFiles: ["../report"],
            output: crossSecret,
          },
        },
      );
      expect(subagentDoneOf(crossEvents)).toHaveLength(0);
      assertNoLeakToGuests(crossEvents, crossSecret);

      // 5. Positive control: duplicate spawn_agent starts whose merged observedDirs all stay inside <repo>.
      const okEvents = feed(
        new CodexSessionParser({ timestampPolicy: "history" }),
        { type: "session_meta", timestamp: t1, payload: { cwd: subDir } },
        {
          type: "response_item",
          timestamp: t1,
          payload: {
            type: "function_call",
            name: "spawn_agent",
            call_id: "sub-dup-ok",
            arguments: JSON.stringify({
              role: "Reviewer",
              task: "Inspect report",
              workdir: subDir,
              dir: nestedDir,
            }),
          },
        },
        {
          type: "response_item",
          timestamp: t2,
          payload: {
            type: "function_call",
            name: "spawn_agent",
            call_id: "sub-dup-ok",
            arguments: JSON.stringify({
              role: "Reviewer",
              task: "Inspect report retry",
              workdir: subDir,
            }),
          },
        },
        {
          type: "response_item",
          timestamp: t3,
          payload: {
            type: "function_call_output",
            call_id: "sub-dup-ok",
            touchedFiles: ["../report"],
            output: "Report verified cleanly",
          },
        },
      );
      const okDone = subagentDoneOf(okEvents)[0]!;
      expect(okDone.context?.extraPaths).toContain(`${nestedDir}/../report`);
      expect(verifyEventWorkspaceContainment(okDone, repoDir)).toEqual({ allowed: true });
      expect(evaluateScope(okDone, scope(repoDir))).toEqual({ allowed: true });
    } finally {
      rmSync(rootDir, { recursive: true, force: true });
    }
  });
});

describe("Codex review regressions", () => {
  test("equivalent command aliases are all checked at tool start and completion", () => {
    const command = "echo synthetic";
    const wrapper = '/opt/synthetic-private/bin/bash -lc "echo synthetic"';
    const blocklist = new PathSourceBlocklist({ extraDenyPatterns: ["/opt/synthetic-private/**"] });
    const output = "SYNTHETIC_TOOL_OUTPUT";
    const start = (args: object) => ({
      type: "response_item",
      timestamp: 1_001,
      payload: { type: "function_call", call_id: "alias-call", name: "exec_command", arguments: JSON.stringify(args) },
    });
    const end = (commands: object) => ({
      type: "event_msg",
      timestamp: 1_002,
      payload: { type: "exec_command_end", call_id: "alias-call", stdout: output, ...commands },
    });

    const parser = new CodexSessionParser({ sinceTs: 1_000 });
    const [started] = feed(parser, start({ cmd: command, command: wrapper }));
    expect(started).toMatchObject({ kind: "tool_call", command, context: { extraCommands: [wrapper] } });
    expect(blocklist.checkEvent(started!)).toEqual({ blocked: true, reason: "blocked_path" });

    const [fromClone] = feed(parser.clone(), end({}));
    expect(fromClone).toMatchObject({ kind: "tool_call", command, context: { extraCommands: [wrapper] } });
    expect(blocklist.checkEvent(fromClone!)).toEqual({ blocked: true, reason: "blocked_path" });

    const cleanStart = new CodexSessionParser({ sinceTs: 1_000 });
    const [allowed] = feed(cleanStart, start({ cmd: command }));
    expect(blocklist.checkEvent(allowed!)).toEqual({ blocked: false });
    const [completed] = feed(cleanStart, end({ command, cmd: wrapper }));
    expect(completed).toMatchObject({ kind: "tool_call", command, context: { extraCommands: [wrapper] } });
    expect(blocklist.checkEvent(completed!)).toEqual({ blocked: true, reason: "blocked_path" });
  });

  test("deferred subagent completions retain blocklist evidence through an eligible duplicate and clone", () => {
    const workspaceRoot = "/fixture";
    const blocklist = new PathSourceBlocklist({ workspaceRoot });
    const pipeline = new RedactionPipeline({ workspaceRoot });
    const disclosure = { ...DEFAULT_DISCLOSURE_CONFIG, includeSubagentLogs: true };
    const completion = {
      type: "response_item",
      timestamp: 1_001,
      payload: { type: "function_call_output", call_id: "deferred-subagent", output: "Synthetic result" },
    };
    const ineligibleEvidence = [
      { cwd: "/fixture/subdir", file_path: ".env" },
      { command: "cat .env" },
      { touched_files: Array.from({ length: 65 }, (_, index) => `synthetic-${index}.txt`) },
    ];

    for (const evidence of ineligibleEvidence) {
      const parser = new CodexSessionParser({ sinceTs: 1_000 });
      feed(parser,
        { type: "session_meta", timestamp: 900, payload: { cwd: workspaceRoot } },
        {
          type: "response_item",
          timestamp: 1_000,
          payload: { type: "function_call", call_id: "deferred-subagent", name: "spawn_agent", arguments: "{}" },
        },
      );
      feed(parser, { ...completion, timestamp: 999, payload: { ...completion.payload, ...evidence } });

      for (const pending of [parser, parser.clone()]) {
        const [done] = feed(pending, completion);
        expect(done).toMatchObject({ kind: "subagent_event", status: "done", ts: 1_001 });
        if (evidence.file_path) {
          expect(done?.context?.repoPath).toBe("/fixture/subdir");
          expect(done?.context?.extraPaths).toContain("/fixture/subdir/.env");
        }
        if (evidence.command) expect(done?.context?.extraCommands).toContain(evidence.command);
        if (evidence.touched_files) {
          expect(done?.context?.observedPathsOverflowed).toBe(true);
          expect(done).toMatchObject({ summary: undefined, rawTranscript: undefined });
        }
        expect(blocklist.checkEvent(done!)).toEqual({ blocked: true, reason: "blocked_path" });
        expect(pipeline.project(done!, 1, disclosure)).toEqual({ status: "dropped", reason: "blocked_path" });
      }
    }
  });

  test("late pre-cutoff subagent starts cannot supply or replace a live title", () => {
    const start = (timestamp: number, title: string) => ({
      type: "response_item",
      timestamp,
      payload: { type: "function_call", call_id: "subagent-call", name: "spawn_agent", arguments: JSON.stringify({ title }) },
    });
    const completion = {
      type: "response_item",
      timestamp: 1_001,
      payload: { type: "function_call_output", call_id: "subagent-call", output: "Synthetic result" },
    };
    const historicalStart = start(999, "Synthetic private title");
    const historical = new CodexSessionParser({ sinceTs: 1_000 });
    feed(historical, historicalStart);
    expect(feed(historical.clone(), completion)).toMatchObject([
      { kind: "subagent_event", status: "done", title: "Prior subagent" },
    ]);

    const primed = historical.clone();
    primed.markPreShareCutoff();
    feed(primed, start(1_000, "Synthetic retry title"));
    expect(feed(primed, completion)).toMatchObject([
      { kind: "subagent_event", status: "done", title: "Synthetic retry title" },
    ]);

    const live = new CodexSessionParser({ sinceTs: 1_000 });
    feed(live, start(1_000, "Synthetic live title"));
    const handoff = live.clone();
    feed(handoff, historicalStart);
    expect(feed(handoff, completion)).toMatchObject([
      { kind: "subagent_event", status: "done", title: "Synthetic live title" },
    ]);
  });
});
