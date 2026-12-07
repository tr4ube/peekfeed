import { afterEach, beforeEach, describe, expect, test } from "bun:test";
import {
  appendFileSync,
  lstatSync,
  mkdirSync,
  mkdtempSync,
  realpathSync,
  renameSync,
  rmSync,
  utimesSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { ClaudeSessionParser, stripSystemReminders } from "../src/adapters/claude.ts";
import {
  AmbiguousBindNonceError,
  BIND_NONCE_PREFIX,
  findSessionByBindNonce,
  formatBindCommand,
  generateBindNonce,
  isStructuredBindExecutionLine,
  scanCandidatesForBindNonce,
  waitForBindNonce,
} from "../src/adapters/bind.ts";

const REMINDER_SECRET = "synthetic-reminder-secret-do-not-leak";

function parseAll(...records: unknown[]) {
  const parser = new ClaudeSessionParser();
  return records.flatMap((record) => parser.parseLine(JSON.stringify(record), 1_000));
}

describe("stripSystemReminders", () => {
  test("strips a single block", () => {
    expect(stripSystemReminders(`hello <system-reminder>${REMINDER_SECRET}</system-reminder> world`)).toBe(
      "hello  world",
    );
  });

  test("strips multiple multiline blocks and collapses blank lines", () => {
    const input = [
      "<system-reminder>",
      `line one ${REMINDER_SECRET}`,
      "line two",
      "</system-reminder>",
      "",
      "",
      "Please fix the bug.",
      "",
      "",
      "",
      "<system-reminder>",
      `more ${REMINDER_SECRET}`,
      "</system-reminder>",
      "Thanks!",
    ].join("\n");
    const out = stripSystemReminders(input);
    expect(out).not.toContain(REMINDER_SECRET);
    expect(out).not.toMatch(/system-reminder/i);
    expect(out).toBe("Please fix the bug.\n\nThanks!");
  });

  test("is case-insensitive and tolerates attributes / whitespace in tags", () => {
    const input = `A<SYSTEM-Reminder priority="high" >${REMINDER_SECRET}</ System-REMINDER >B< system-reminder>${REMINDER_SECRET}</system-reminder\n>C`;
    expect(stripSystemReminders(input)).toBe("ABC");
  });

  test("handles nested blocks without leaking the outer tail", () => {
    const input = `keep <system-reminder>a<system-reminder>${REMINDER_SECRET}</system-reminder>${REMINDER_SECRET}</system-reminder> end`;
    expect(stripSystemReminders(input)).toBe("keep  end");
  });

  test("strips an unclosed trailing block and a truncated opening tag", () => {
    expect(stripSystemReminders(`visible\n<system-reminder>\n${REMINDER_SECRET} truncated...`)).toBe("visible");
    expect(stripSystemReminders(`visible <system-remind`)).toBe("visible <system-remind");
    expect(stripSystemReminders(`visible <system-reminder class="x ${REMINDER_SECRET}`)).toBe("visible");
  });

  test("leaves ordinary text untouched (apart from trimming)", () => {
    expect(stripSystemReminders("  plain <b>text</b> \n")).toBe("plain <b>text</b>");
    expect(stripSystemReminders("")).toBe("");
  });
});

describe("ClaudeSessionParser <system-reminder> sanitizing", () => {
  test("reminder-only user and assistant messages are dropped entirely", () => {
    const events = parseAll(
      { type: "user", uuid: "u1", message: { content: `<system-reminder>${REMINDER_SECRET}</system-reminder>` } },
      {
        type: "user",
        uuid: "u2",
        message: { content: [{ type: "text", text: `\n<system-reminder>\n${REMINDER_SECRET}\n</system-reminder>\n` }] },
      },
      {
        type: "assistant",
        uuid: "a1",
        message: { content: [{ type: "text", text: `<system-reminder>${REMINDER_SECRET}` }] },
      },
    );
    expect(events).toEqual([]);
  });

  test("mixed user text keeps the user's words and removes the reminder", () => {
    const events = parseAll(
      {
        type: "user",
        uuid: "u1",
        message: {
          content: `<system-reminder>\nContents of CLAUDE.md: ${REMINDER_SECRET}\n</system-reminder>\nPlease add tests for the parser.`,
        },
      },
      {
        type: "user",
        uuid: "u2",
        message: {
          content: [
            { type: "text", text: `<system-reminder>${REMINDER_SECRET}</system-reminder>` },
            { type: "text", text: "Second block survives." },
          ],
        },
      },
    );
    expect(events.map((e) => (e.kind === "message" ? e.text : undefined))).toEqual([
      "Please add tests for the parser.",
      "Second block survives.",
    ]);
    expect(JSON.stringify(events)).not.toContain(REMINDER_SECRET);
  });

  test("assistant message with tool_use still emits the tool call when its text is reminder-only", () => {
    const events = parseAll({
      type: "assistant",
      uuid: "a1",
      message: {
        content: [
          { type: "text", text: `<system-reminder>${REMINDER_SECRET}</system-reminder>` },
          { type: "tool_use", id: "tool-1", name: "Bash", input: { command: "ls" } },
        ],
      },
    });
    expect(events).toHaveLength(1);
    expect(events[0]!.kind).toBe("tool_call");
  });

  test("tool result rawStdout is stripped of reminders", () => {
    const events = parseAll(
      {
        type: "assistant",
        uuid: "a1",
        message: { content: [{ type: "tool_use", id: "tool-1", name: "Bash", input: { command: "ls" } }] },
      },
      {
        type: "user",
        uuid: "u1",
        message: {
          content: [
            {
              type: "tool_result",
              tool_use_id: "tool-1",
              content: [{ type: "text", text: `README.md\nsrc\n<system-reminder>${REMINDER_SECRET}</system-reminder>` }],
            },
          ],
        },
      },
    );
    const result = events.find((e) => e.id === "u1:res:1");
    expect(result?.kind).toBe("tool_call");
    if (result?.kind === "tool_call") {
      expect(result.rawStdout).toBe("README.md\nsrc");
    }
    expect(JSON.stringify(events)).not.toContain(REMINDER_SECRET);
  });
});

describe("ClaudeSessionParser cross-block / summary / subagent reminder stripping", () => {
  test("a reminder split across two text blocks is stripped entirely (user)", () => {
    const events = parseAll({
      type: "user",
      uuid: "u1",
      message: {
        content: [
          { type: "text", text: "Before the reminder.\n<system-reminder>" },
          { type: "text", text: `${REMINDER_SECRET} body\n</system-reminder>\nAfter the reminder.` },
        ],
      },
    });
    expect(events.map((e) => (e.kind === "message" ? e.text : undefined))).toEqual([
      "Before the reminder.",
      "After the reminder.",
    ]);
    expect(JSON.stringify(events)).not.toContain(REMINDER_SECRET);
    expect(JSON.stringify(events)).not.toMatch(/system-reminder/i);
  });

  test("a reminder spanning three blocks (and an interleaved tool_use) is stripped (assistant)", () => {
    const events = parseAll({
      type: "assistant",
      uuid: "a1",
      message: {
        content: [
          { type: "text", text: `Visible.<system-reminder priority="high">` },
          { type: "text", text: `${REMINDER_SECRET} part one` },
          { type: "tool_use", id: "t1", name: "Bash", input: { command: "ls" } },
          { type: "text", text: `${REMINDER_SECRET} part two</system-reminder>Tail visible.` },
        ],
      },
    });
    const texts = events.filter((e) => e.kind === "message").map((e) => (e.kind === "message" ? e.text : ""));
    expect(texts).toEqual(["Visible.", "Tail visible."]);
    expect(events.some((e) => e.kind === "tool_call")).toBe(true);
    expect(JSON.stringify(events)).not.toContain(REMINDER_SECRET);
  });

  test("nested reminders across block boundaries do not leak the outer tail", () => {
    const events = parseAll({
      type: "user",
      uuid: "u1",
      message: {
        content: [
          { type: "text", text: "keep <system-reminder>outer" },
          { type: "text", text: `<system-reminder>${REMINDER_SECRET}</system-reminder>` },
          { type: "text", text: `${REMINDER_SECRET} outer tail` },
          { type: "text", text: `</system-reminder> end` },
        ],
      },
    });
    expect(events.map((e) => (e.kind === "message" ? e.text : undefined))).toEqual(["keep", "end"]);
    expect(JSON.stringify(events)).not.toContain(REMINDER_SECRET);
  });

  test("an unclosed reminder keeps suppressing later blocks (fail closed)", () => {
    const events = parseAll({
      type: "user",
      uuid: "u1",
      message: {
        content: [
          { type: "text", text: "<system-reminder>" },
          { type: "text", text: REMINDER_SECRET },
          { type: "text", text: `more ${REMINDER_SECRET}` },
        ],
      },
    });
    expect(events).toEqual([]);
  });

  test("cross-block state applies to system and sidechain records too", () => {
    const blocks = [
      { type: "text", text: "Shown.<system-reminder>" },
      { type: "text", text: `${REMINDER_SECRET}</system-reminder>Also shown.` },
    ];
    const events = parseAll(
      { type: "system", uuid: "s1", message: { content: blocks } },
      { type: "assistant", uuid: "c1", isSidechain: true, agentId: "child", message: { content: blocks } },
    );
    expect(JSON.stringify(events)).not.toContain(REMINDER_SECRET);
    const sys = events.find((e) => e.id === "s1:sys");
    expect(sys?.kind === "message" ? sys.text : undefined).toBe("Shown.\nAlso shown.");
    const side = events.find((e) => e.id === "c1:sidechain");
    expect(side?.kind === "subagent_event" ? side.rawTranscript : undefined).toBe("Shown.\nAlso shown.");
  });

  test("summary records are stripped; reminder-only summaries emit no goal_update", () => {
    const events = parseAll(
      { type: "summary", uuid: "g1", summary: `<system-reminder>${REMINDER_SECRET}</system-reminder>Fix parser` },
      { type: "summary", uuid: "g2", summary: `<system-reminder>${REMINDER_SECRET}</system-reminder>` },
      { type: "summary", uuid: "g3", summary: `<system-reminder>${REMINDER_SECRET}` },
    );
    expect(events).toHaveLength(1);
    expect(events[0]!.kind).toBe("goal_update");
    if (events[0]!.kind === "goal_update") expect(events[0]!.goal).toBe("Fix parser");
    expect(JSON.stringify(events)).not.toContain(REMINDER_SECRET);
  });

  test("subagent description/prompt are stripped before truncation, with a safe fallback title", () => {
    const longSecret = `${REMINDER_SECRET} ${"x".repeat(200)}`;
    const events = parseAll(
      {
        type: "assistant",
        uuid: "a1",
        message: {
          content: [
            {
              type: "tool_use",
              id: "sub-1",
              name: "Task",
              // Reminder longer than 80 chars: truncating first would leave a half-open reminder.
              input: {
                description: `<system-reminder>${longSecret}</system-reminder>Review the parser`,
                prompt: `<system-reminder>${longSecret}</system-reminder>Read src/parser.ts`,
              },
            },
            {
              type: "tool_use",
              id: "sub-2",
              name: "Agent",
              input: {
                description: `<system-reminder>${longSecret}</system-reminder>`,
                prompt: `<system-reminder>${longSecret}`,
              },
            },
            {
              type: "tool_use",
              id: "sub-3",
              name: "Task",
              input: { description: `<system-reminder>${longSecret}</system-reminder>`, prompt: "Do the thing" },
            },
          ],
        },
      },
      {
        type: "user",
        uuid: "u1",
        message: { content: [{ type: "tool_result", tool_use_id: "sub-1", content: "done" }] },
      },
    );
    expect(JSON.stringify(events)).not.toContain(REMINDER_SECRET);
    expect(JSON.stringify(events)).not.toMatch(/system-reminder/i);
    const titles = Object.fromEntries(
      events.filter((e) => e.kind === "subagent_event").map((e) => [e.id, e.kind === "subagent_event" ? e.title : ""]),
    );
    expect(titles["a1:substart:1"]).toBe("Review the parser");
    expect(titles["a1:substart:2"]).toBe("Subagent task");
    expect(titles["a1:substart:3"]).toBe("Do the thing");
    expect(titles["u1:subdone:1"]).toBe("Review the parser");
    const start = events.find((e) => e.id === "a1:substart:1");
    expect(start?.kind === "subagent_event" ? start.rawToolLog : undefined).toBe("Read src/parser.ts");
  });

  test("tool summaries strip reminders from the description", () => {
    const events = parseAll({
      type: "assistant",
      uuid: "a1",
      message: {
        content: [
          {
            type: "tool_use",
            id: "t1",
            name: "Bash",
            input: { command: "ls", description: `<system-reminder>${REMINDER_SECRET}</system-reminder>List files` },
          },
          {
            type: "tool_use",
            id: "t2",
            name: "Bash",
            input: { command: "pwd", description: `<system-reminder>${REMINDER_SECRET}</system-reminder>` },
          },
        ],
      },
    });
    expect(JSON.stringify(events)).not.toContain(REMINDER_SECRET);
    const summaries = events.map((e) => (e.kind === "tool_call" ? e.summary : undefined));
    expect(summaries).toEqual(["Bash: List files", "Bash: pwd"]);
  });
});

describe("isStructuredBindExecutionLine", () => {
  const nonce = "pf-bind-0123456789ab";
  const line = (record: unknown) => JSON.stringify(record);
  const claudeToolUse = (command: string, key = "command") =>
    line({ type: "assistant", message: { content: [{ type: "tool_use", id: "t", name: "Bash", input: { [key]: command } }] } });
  const hint = `[peekfeed] Ask your agent to run once: echo ${nonce}`;

  test("Claude: only standalone assistant tool_use.input.command executions match", () => {
    expect(isStructuredBindExecutionLine(claudeToolUse(`echo ${nonce}`), "claude", nonce)).toBe(true);
    expect(isStructuredBindExecutionLine(claudeToolUse(`echo '${nonce}'`), "claude", nonce)).toBe(true);
    expect(isStructuredBindExecutionLine(claudeToolUse(`echo "${nonce}"`), "claude", nonce)).toBe(true);
    expect(isStructuredBindExecutionLine(claudeToolUse(`printf '%s\\n' ${nonce}`), "claude", nonce)).toBe(true);
    expect(isStructuredBindExecutionLine(claudeToolUse(`printf "%s\\n" "${nonce}"`), "claude", nonce)).toBe(true);
    expect(isStructuredBindExecutionLine(claudeToolUse(`# setup\necho ${nonce}`), "claude", nonce)).toBe(true);
    expect(isStructuredBindExecutionLine(claudeToolUse(`  echo ${nonce}   # trailing comment`), "claude", nonce)).toBe(true);

    // Unused sibling fields (`cmd`) and compound/conditional shell chains must be rejected.
    expect(isStructuredBindExecutionLine(claudeToolUse(`echo ${nonce}`, "cmd"), "claude", nonce)).toBe(false);
    expect(isStructuredBindExecutionLine(claudeToolUse(`cd /repo && echo '${nonce}'; true`), "claude", nonce)).toBe(false);
    expect(isStructuredBindExecutionLine(claudeToolUse(`echo "${nonce}" | cat`), "claude", nonce)).toBe(false);
    expect(isStructuredBindExecutionLine(claudeToolUse(`cd /repo && echo ${nonce}`), "claude", nonce)).toBe(false);
    expect(isStructuredBindExecutionLine(claudeToolUse(`true; echo "${nonce}"`), "claude", nonce)).toBe(false);
    expect(isStructuredBindExecutionLine(claudeToolUse(`false && echo ${nonce}`), "claude", nonce)).toBe(false);
    expect(isStructuredBindExecutionLine(claudeToolUse(`true || echo ${nonce}`), "claude", nonce)).toBe(false);
    expect(isStructuredBindExecutionLine(claudeToolUse(`false || echo ${nonce}`), "claude", nonce)).toBe(false);
    expect(isStructuredBindExecutionLine(claudeToolUse(`sleep 1 & echo ${nonce}`), "claude", nonce)).toBe(false);
    expect(isStructuredBindExecutionLine(claudeToolUse(`ls 2>&1 | echo ${nonce}`), "claude", nonce)).toBe(false);
  });

  test("Claude: a bare carriage return is not shell whitespace or a token boundary", () => {
    for (const command of [
      `\recho ${nonce}`,
      `true;\recho ${nonce}`,
      `echo ${nonce}\r`,
      `true; echo ${nonce}\r`,
      `echo '${nonce}'\r`,
    ]) {
      expect(isStructuredBindExecutionLine(claudeToolUse(command), "claude", nonce)).toBe(false);
    }
    expect(isStructuredBindExecutionLine(claudeToolUse(`echo ${nonce}\n`), "claude", nonce)).toBe(true);
    expect(isStructuredBindExecutionLine(claudeToolUse(`echo ${nonce}`), "claude", nonce)).toBe(true);
  });

  test("Claude: echo <nonce> that never occupies an executable command position does not match", () => {
    for (const command of [
      `true # echo ${nonce}`,
      `true #echo ${nonce}`,
      `# echo ${nonce}`,
      `true; # echo ${nonce}`,
      `echo "not a bind: echo ${nonce}"`,
      `echo 'not a bind: echo ${nonce}'`,
      `printf '# echo ${nonce}'`,
      `printf "; echo ${nonce}"`,
      `printf 'a\n echo ${nonce}'`,
      `ls echo ${nonce}`,
      `ls 2>&1 echo ${nonce}`,
      `cat \\; echo-not ${nonce}`,
      `true\\; echo ${nonce}`,
      `echo ok # && echo ${nonce}`,
    ]) {
      expect(isStructuredBindExecutionLine(claudeToolUse(command), "claude", nonce)).toBe(false);
    }
  });

  test("Claude: Bash/Shell rejects argv arrays; Codex shell argv keeps boundaries", () => {
    const claudeArgv = (v: unknown, name = "Bash") =>
      line({ type: "assistant", message: { content: [{ type: "tool_use", id: "t", name, input: { command: v } }] } });
    for (const toolName of ["Bash", "Shell"]) {
      expect(isStructuredBindExecutionLine(claudeArgv(["printf", `; echo ${nonce}`], toolName), "claude", nonce)).toBe(false);
      expect(isStructuredBindExecutionLine(claudeArgv(["printf", "%s", `; echo ${nonce}`], toolName), "claude", nonce)).toBe(false);
      expect(isStructuredBindExecutionLine(claudeArgv(["echo", nonce], toolName), "claude", nonce)).toBe(false);
      expect(isStructuredBindExecutionLine(claudeArgv(["/bin/echo", nonce], toolName), "claude", nonce)).toBe(false);
      expect(isStructuredBindExecutionLine(claudeArgv(["bash", "-lc", `echo ${nonce}`], toolName), "claude", nonce)).toBe(false);
      expect(isStructuredBindExecutionLine(claudeArgv(["bash", "-lc", `true; echo ${nonce}`], toolName), "claude", nonce)).toBe(false);
    }

    const codexArgv = (v: unknown) =>
      line({
        type: "response_item",
        payload: { type: "function_call", name: "shell", call_id: "c1", arguments: JSON.stringify({ command: v }) },
      });
    expect(isStructuredBindExecutionLine(codexArgv(["printf", `; echo ${nonce}`]), "codex", nonce)).toBe(false);
    expect(isStructuredBindExecutionLine(codexArgv(["printf", "%s", `; echo ${nonce}`]), "codex", nonce)).toBe(false);
    expect(isStructuredBindExecutionLine(codexArgv(["echo", nonce]), "codex", nonce)).toBe(true);
    expect(isStructuredBindExecutionLine(codexArgv(["/bin/echo", nonce]), "codex", nonce)).toBe(true);
    expect(isStructuredBindExecutionLine(codexArgv(["/usr/bin/printf", "%s\\n", nonce]), "codex", nonce)).toBe(true);
    expect(isStructuredBindExecutionLine(codexArgv(["./printf", "%s\\n", nonce]), "codex", nonce)).toBe(false);
    expect(isStructuredBindExecutionLine(codexArgv(["/custom/dir/printf", "%s\\n", nonce]), "codex", nonce)).toBe(false);
    expect(isStructuredBindExecutionLine(codexArgv(["bash", "-lc", `echo ${nonce}`]), "codex", nonce)).toBe(true);
    expect(isStructuredBindExecutionLine(codexArgv(["./bash", "-lc", `echo ${nonce}`]), "codex", nonce)).toBe(false);
    expect(isStructuredBindExecutionLine(codexArgv(["bash", "-lc", `true; echo ${nonce}`]), "codex", nonce)).toBe(false);
  });

  test("Codex: direct echo argv compares the argument exactly; shell wrappers accept only -c / -lc", () => {
    const argv = (v: unknown) =>
      line({
        type: "response_item",
        payload: { type: "function_call", name: "shell", call_id: "c1", arguments: JSON.stringify({ command: v }) },
      });
    expect(isStructuredBindExecutionLine(argv(["echo", nonce]), "codex", nonce)).toBe(true);
    expect(isStructuredBindExecutionLine(argv(["echo", `${nonce} extra`]), "codex", nonce)).toBe(false);
    expect(isStructuredBindExecutionLine(argv(["echo", `'${nonce}'`]), "codex", nonce)).toBe(false);
    expect(isStructuredBindExecutionLine(argv(["bash", "-c", `echo ${nonce}`]), "codex", nonce)).toBe(true);
    expect(isStructuredBindExecutionLine(argv(["bash", "-lc", `echo ${nonce}`]), "codex", nonce)).toBe(true);
    for (const flag of ["-nc", "-xc", "-ec", "-cn", "-c ", "-lcx"]) {
      expect(isStructuredBindExecutionLine(argv(["bash", flag, `echo ${nonce}`]), "codex", nonce)).toBe(false);
    }
  });

  test("Claude: backslash-newline before << / <<< cannot smuggle a here-document", () => {
    for (const command of [
      `cat <\\\n<EOF\necho ${nonce}\nEOF`,
      `cat <\\\r\n<EOF\r\necho ${nonce}\r\nEOF`,
      `cat <\\\r\n<EOF\necho ${nonce}\nEOF`,
      `cat a\\ #notcomment <\\\n<EOF\necho ${nonce}\nEOF`,
      `cat <\\\n<<'echo ${nonce}'`,
      `cat <<< 'echo ${nonce}'`,
      `cat <<< "echo ${nonce}"`,
    ]) {
      expect(isStructuredBindExecutionLine(claudeToolUse(command), "claude", nonce)).toBe(false);
    }
    // LF continuations inside a standalone echo bind command still work; compound chains do not.
    expect(isStructuredBindExecutionLine(claudeToolUse(`echo \\\n${nonce}`), "claude", nonce)).toBe(true);
    expect(isStructuredBindExecutionLine(claudeToolUse(`true && \\\n  echo ${nonce}`), "claude", nonce)).toBe(false);
    expect(isStructuredBindExecutionLine(claudeToolUse(`echo '<\\\n<'; echo ${nonce}`), "claude", nonce)).toBe(false);
  });

  test("Claude: unquoted backslash-CRLF fails closed instead of manufacturing a match", () => {
    for (const command of [`ec\\\r\nho ${nonce}`, `echo \\\r\n${nonce}`, `echo\\\r\n ${nonce}`]) {
      expect(isStructuredBindExecutionLine(claudeToolUse(command), "claude", nonce)).toBe(false);
    }
    expect(isStructuredBindExecutionLine(claudeToolUse(`echo '\\\r\n'; echo ${nonce}`), "claude", nonce)).toBe(false);
  });

  test("Claude: # after an escaped space is part of the word, not a comment", () => {
    expect(isStructuredBindExecutionLine(claudeToolUse(`cat a\\ #x <\\\n<EOF\necho ${nonce}\nEOF`), "claude", nonce)).toBe(false);
    // Standalone comment line before standalone echo still binds; multi-command scripts do not.
    expect(isStructuredBindExecutionLine(claudeToolUse(`# c\necho ${nonce}`), "claude", nonce)).toBe(true);
    expect(isStructuredBindExecutionLine(claudeToolUse(`true # c\necho ${nonce}`), "claude", nonce)).toBe(false);
  });

  test("Claude: here-documents never bind", () => {
    const heredoc = `cat <<EOF\necho ${nonce}\nEOF`;
    for (const command of [
      heredoc,
      `cat <<-EOF\n\techo ${nonce}\nEOF`,
      `cat <<'EOF'\necho ${nonce}\nEOF`,
      `cat <<"EOF"\necho ${nonce}\nEOF`,
      `echo ${nonce}\ncat <<EOF\nx\nEOF`,
    ]) {
      expect(isStructuredBindExecutionLine(claudeToolUse(command), "claude", nonce)).toBe(false);
    }
    expect(isStructuredBindExecutionLine(claudeToolUse(["bash", "-lc", heredoc] as unknown as string), "claude", nonce)).toBe(false);
    expect(isStructuredBindExecutionLine(claudeToolUse(`echo '<<'; echo ${nonce}`), "claude", nonce)).toBe(false);
  });

  test("Claude: launcher output, prose and non-execution records never match", () => {
    // Launcher stderr landing in a tool_result.
    expect(isStructuredBindExecutionLine(line({
      type: "user",
      message: { content: [{ type: "tool_result", tool_use_id: "t", content: hint }] },
    }), "claude", nonce)).toBe(false);
    expect(isStructuredBindExecutionLine(line({
      type: "user",
      message: { content: [{ type: "tool_result", tool_use_id: "t", content: [{ type: "text", text: hint }] }] },
    }), "claude", nonce)).toBe(false);
    // Prose / user messages.
    expect(isStructuredBindExecutionLine(line({ type: "assistant", message: { content: `Please run \`echo ${nonce}\`` } }), "claude", nonce)).toBe(false);
    expect(isStructuredBindExecutionLine(line({ type: "assistant", message: { content: [{ type: "text", text: `echo ${nonce}` }] } }), "claude", nonce)).toBe(false);
    expect(isStructuredBindExecutionLine(line({ type: "user", message: { content: `echo ${nonce}` } }), "claude", nonce)).toBe(false);
    // tool_use shape inside a user record is not an execution.
    expect(isStructuredBindExecutionLine(line({ type: "user", message: { content: [{ type: "tool_use", input: { command: `echo ${nonce}` } }] } }), "claude", nonce)).toBe(false);
    // Commands that merely mention the nonce, or a longer nonce sharing the prefix.
    expect(isStructuredBindExecutionLine(claudeToolUse(`grep ${nonce} log.txt`), "claude", nonce)).toBe(false);
    expect(isStructuredBindExecutionLine(claudeToolUse(`grep "echo ${nonce}" log.txt`), "claude", nonce)).toBe(false);
    expect(isStructuredBindExecutionLine(claudeToolUse(`echo ${nonce}abcd`), "claude", nonce)).toBe(false);
    expect(isStructuredBindExecutionLine(claudeToolUse(`echo ${nonce}-x`), "claude", nonce)).toBe(false);
    expect(isStructuredBindExecutionLine(claudeToolUse(`echo '${nonce}"`), "claude", nonce)).toBe(false);
    expect(isStructuredBindExecutionLine(claudeToolUse(`recho ${nonce}`), "claude", nonce)).toBe(false);
    // Wrong agent format, malformed JSON, invalid nonce.
    expect(isStructuredBindExecutionLine(claudeToolUse(`echo ${nonce}`), "codex", nonce)).toBe(false);
    expect(isStructuredBindExecutionLine(`{"type":"assistant", echo ${nonce}`, "claude", nonce)).toBe(false);
    expect(isStructuredBindExecutionLine(claudeToolUse(`echo ${nonce}`), "claude", "pf-bind-xyz")).toBe(false);
  });

  test("Codex: function_call / local_shell_call / exec_command_begin match; outputs do not", () => {
    expect(isStructuredBindExecutionLine(line({
      type: "response_item",
      payload: { type: "function_call", name: "shell", arguments: JSON.stringify({ command: ["bash", "-lc", `echo ${nonce}`] }) },
    }), "codex", nonce)).toBe(true);
    expect(isStructuredBindExecutionLine(line({
      type: "response_item",
      payload: { type: "function_call", name: "exec_command", arguments: JSON.stringify({ cmd: `echo ${nonce}` }) },
    }), "codex", nonce)).toBe(true);
    expect(isStructuredBindExecutionLine(line({
      type: "response_item",
      payload: { type: "local_shell_call", action: { type: "exec", command: ["bash", "-lc", `echo ${nonce}`] } },
    }), "codex", nonce)).toBe(true);
    expect(isStructuredBindExecutionLine(line({
      type: "event_msg",
      payload: { type: "exec_command_begin", command: ["bash", "-lc", `echo ${nonce}`] },
    }), "codex", nonce)).toBe(true);

    expect(isStructuredBindExecutionLine(line({
      type: "response_item",
      payload: { type: "function_call_output", output: hint },
    }), "codex", nonce)).toBe(false);
    expect(isStructuredBindExecutionLine(line({
      type: "event_msg",
      payload: { type: "exec_command_end", stdout: `${nonce}\n`, command: ["bash", "-lc", `echo ${nonce}`] },
    }), "codex", nonce)).toBe(false);
    expect(isStructuredBindExecutionLine(line({
      type: "response_item",
      payload: { type: "message", role: "assistant", content: [{ type: "output_text", text: `echo ${nonce}` }] },
    }), "codex", nonce)).toBe(false);
    expect(isStructuredBindExecutionLine(line({
      type: "event_msg",
      payload: { type: "agent_message", message: `run echo ${nonce}` },
    }), "codex", nonce)).toBe(false);
    expect(isStructuredBindExecutionLine(line({
      type: "response_item",
      payload: { type: "function_call", name: "shell", arguments: JSON.stringify({ command: ["cat", "log"], note: `echo ${nonce}` }) },
    }), "codex", nonce)).toBe(false);
  });

  test("Antigravity: JSON-quoted run_command CommandLine matches; negative cases fail closed", () => {
    const antigravityRun = (args: Record<string, unknown>, name = "run_command") =>
      line({ type: "PLANNER_RESPONSE", tool_calls: [{ name, args }] });

    // JSON-quoted CommandLine variants emitted by real Antigravity transcripts.
    expect(isStructuredBindExecutionLine(
      antigravityRun({ CommandLine: JSON.stringify(`echo ${nonce}`) }),
      "antigravity",
      nonce,
    )).toBe(true);
    expect(isStructuredBindExecutionLine(
      antigravityRun({ CommandLine: JSON.stringify(`echo "${nonce}"`) }),
      "antigravity",
      nonce,
    )).toBe(true);
    expect(isStructuredBindExecutionLine(
      antigravityRun({ CommandLine: JSON.stringify(`echo '${nonce}'`) }),
      "antigravity",
      nonce,
    )).toBe(true);
    // Plain unquoted CommandLine continues to work.
    expect(isStructuredBindExecutionLine(
      antigravityRun({ CommandLine: `echo ${nonce}` }),
      "antigravity",
      nonce,
    )).toBe(true);
    // Compound chains and non-schema fields (`command`/`cmd`) must be rejected.
    expect(isStructuredBindExecutionLine(
      antigravityRun({ CommandLine: JSON.stringify(`cd /repo && echo ${nonce}; true`) }),
      "antigravity",
      nonce,
    )).toBe(false);
    expect(isStructuredBindExecutionLine(
      antigravityRun({ command: JSON.stringify(`echo ${nonce}`) }),
      "antigravity",
      nonce,
    )).toBe(false);

    // Shell comments / quoted text are not executable command positions.
    for (const command of [`true # echo ${nonce}`, `printf '# echo ${nonce}'`, `echo "not a bind: echo ${nonce}"`]) {
      expect(isStructuredBindExecutionLine(
        antigravityRun({ CommandLine: JSON.stringify(command) }),
        "antigravity",
        nonce,
      )).toBe(false);
    }
    // Negative cases: prefix collision, grep mentioning echo, mismatched quotes, non-run_command, prose/output.
    expect(isStructuredBindExecutionLine(
      antigravityRun({ CommandLine: JSON.stringify(`echo ${nonce}abcd`) }),
      "antigravity",
      nonce,
    )).toBe(false);
    expect(isStructuredBindExecutionLine(
      antigravityRun({ CommandLine: JSON.stringify(`grep "echo ${nonce}" log.txt`) }),
      "antigravity",
      nonce,
    )).toBe(false);
    expect(isStructuredBindExecutionLine(
      antigravityRun({ CommandLine: JSON.stringify(`echo '${nonce}"`) }),
      "antigravity",
      nonce,
    )).toBe(false);
    expect(isStructuredBindExecutionLine(
      antigravityRun({ CommandLine: JSON.stringify(`echo "${nonce}'`) }),
      "antigravity",
      nonce,
    )).toBe(false);
    expect(isStructuredBindExecutionLine(
      antigravityRun({ CommandLine: JSON.stringify(`echo ${nonce}`) }, "read_file"),
      "antigravity",
      nonce,
    )).toBe(false);
    expect(isStructuredBindExecutionLine(
      antigravityRun({ Path: JSON.stringify(`/repo/${nonce}`), Content: JSON.stringify(`echo ${nonce}`) }, "write_file"),
      "antigravity",
      nonce,
    )).toBe(false);
    expect(isStructuredBindExecutionLine(
      line({ type: "PLANNER_RESPONSE", content: `Please run \`echo ${nonce}\``, tool_calls: [] }),
      "antigravity",
      nonce,
    )).toBe(false);
    expect(isStructuredBindExecutionLine(
      line({ type: "USER_INPUT", content: `<USER_REQUEST>${hint}</USER_REQUEST>` }),
      "antigravity",
      nonce,
    )).toBe(false);
  });

  test("Generic: only recognized shell tool_call.command matches", () => {
    expect(isStructuredBindExecutionLine(line({ kind: "tool_call", toolName: "sh", command: `echo ${nonce}` }), "generic", nonce)).toBe(true);
    expect(isStructuredBindExecutionLine(line({ kind: "tool_call", toolName: "preview_command", command: `echo ${nonce}` }), "generic", nonce)).toBe(false);
    expect(isStructuredBindExecutionLine(line({ kind: "tool_call", toolName: "display_command", command: `echo ${nonce}` }), "generic", nonce)).toBe(false);
    expect(isStructuredBindExecutionLine(line({ kind: "tool_call", command: `echo ${nonce}` }), "generic", nonce)).toBe(false);
    expect(isStructuredBindExecutionLine(line({ kind: "tool_call", toolName: "sh", command: "peekfeed share --bind", rawStdout: hint }), "generic", nonce)).toBe(false);
    expect(isStructuredBindExecutionLine(line({ kind: "message", role: "assistant", text: `echo ${nonce}` }), "generic", nonce)).toBe(false);
    expect(isStructuredBindExecutionLine(line({ kind: "tool_call", toolName: "sh", summary: `echo ${nonce}`, message: `echo ${nonce}` }), "generic", nonce)).toBe(false);
  });
});

describe("bind nonce helpers", () => {
  test("generateBindNonce has the expected format and is unique", () => {
    const seen = new Set<string>();
    for (let i = 0; i < 200; i += 1) {
      const nonce = generateBindNonce();
      expect(nonce).toMatch(/^pf-bind-[0-9a-f]{12}$/);
      expect(nonce.startsWith(BIND_NONCE_PREFIX)).toBe(true);
      seen.add(nonce);
    }
    expect(seen.size).toBe(200);
    const nonce = generateBindNonce();
    expect(formatBindCommand(nonce)).toBe(`echo ${nonce}`);
  });

  test("invalid nonces are rejected before any scanning", async () => {
    for (const bad of ["", "pf-bind-", "pf-bind-abc", "pf-bind-ABCDEF123456", "x; rm -rf /", "pf-bind-abcdef12 ; ls", `pf-bind-${"a".repeat(33)}`]) {
      expect(() => formatBindCommand(bad)).toThrow("Invalid bind nonce format");
      await expect(findSessionByBindNonce(bad, { includeDefaultAgentDirs: false })).rejects.toThrow(
        "Invalid bind nonce format",
      );
      await expect(waitForBindNonce(bad, { includeDefaultAgentDirs: false })).rejects.toThrow(
        "Invalid bind nonce format",
      );
    }
  });
});

describe("findSessionByBindNonce / waitForBindNonce", () => {
  let root: string;
  let workspaceDir: string;
  let foreignWorkspace: string;
  let claudeProjectsDir: string;
  let codexSessionsDir: string;
  let antigravityBrainDir: string;

  const writeJsonl = (path: string, mtimeMs: number, ...records: unknown[]) => {
    mkdirSync(dirname(path), { recursive: true });
    writeFileSync(path, records.map((r) => JSON.stringify(r) + "\n").join(""));
    utimesSync(path, mtimeMs / 1000, mtimeMs / 1000);
    return realpathSync(path);
  };
  const claudeLine = (cwd: string, uuid: string, content: string) => ({
    type: "assistant",
    uuid,
    cwd,
    timestamp: 1_000,
    message: { content },
  });
  const claudeExec = (cwd: string, uuid: string, command: string) => ({
    type: "assistant",
    uuid,
    cwd,
    timestamp: 1_000,
    message: { content: [{ type: "tool_use", id: `tool-${uuid}`, name: "Bash", input: { command } }] },
  });
  const claudeToolResult = (
    cwd: string,
    uuid: string,
    text: string,
    toolUseId = "tool-x",
    isError?: boolean,
  ) => ({
    type: "user",
    uuid,
    cwd,
    timestamp: 1_000,
    message: {
      content: [
        {
          type: "tool_result",
          tool_use_id: toolUseId,
          ...(isError !== undefined ? { is_error: isError } : {}),
          content: text,
        },
      ],
    },
  });
  const options = () => ({
    workspaceDir,
    claudeProjectsDir,
    codexSessionsDir,
    antigravityBrainDir,
    includeDefaultAgentDirs: false,
  });

  beforeEach(() => {
    root = realpathSync(mkdtempSync(join(tmpdir(), "peekfeed-bind-")));
    workspaceDir = join(root, "repo");
    foreignWorkspace = join(root, "other-repo");
    mkdirSync(workspaceDir, { recursive: true });
    mkdirSync(foreignWorkspace, { recursive: true });
    claudeProjectsDir = join(root, "claude-projects");
    codexSessionsDir = join(root, "codex-sessions");
    antigravityBrainDir = join(root, "antigravity-brain");
  });

  afterEach(() => {
    rmSync(root, { recursive: true, force: true });
  });

  test("locates the exact Claude session even when a sibling session is newer", async () => {
    const nonce = generateBindNonce();
    const target = writeJsonl(join(claudeProjectsDir, "proj", "target.jsonl"), 10_000,
      claudeLine(workspaceDir, "t1", "working"),
      claudeExec(workspaceDir, "t2", formatBindCommand(nonce)),
      claudeToolResult(workspaceDir, "t3", `${nonce}\n`, "tool-t2"),
    );
    writeJsonl(join(claudeProjectsDir, "proj", "newer-sibling.jsonl"), 90_000,
      claudeLine(workspaceDir, "s1", "newer session without the nonce"),
    );
    // A longer nonce sharing our prefix must not count as a match.
    writeJsonl(join(claudeProjectsDir, "proj", "prefix-collision.jsonl"), 95_000,
      claudeExec(workspaceDir, "p1", `echo ${nonce}abcd`),
      claudeToolResult(workspaceDir, "p2", `${nonce}abcd\n`, "tool-p1"),
    );

    const found = await findSessionByBindNonce(nonce, options());
    expect(found?.agent).toBe("claude");
    expect(found?.sourceLocation).toBe(target);
    expect(found?.matchesWorkspace).toBe(true);

    expect(await findSessionByBindNonce(generateBindNonce(), options())).toBeUndefined();
  });

  test("locates a Codex session by nonce", async () => {
    const nonce = generateBindNonce();
    writeJsonl(join(claudeProjectsDir, "proj", "claude.jsonl"), 99_000, claudeLine(workspaceDir, "c1", "busy"));
    const codexPath = writeJsonl(join(codexSessionsDir, "2026", "12", "06", "rollout-a.jsonl"), 20_000,
      { type: "session_meta", payload: { cwd: workspaceDir } },
      {
        type: "response_item",
        payload: {
          type: "function_call",
          name: "shell",
          call_id: "c1",
          arguments: JSON.stringify({ command: ["bash", "-lc", formatBindCommand(nonce)] }),
        },
      },
      { type: "event_msg", payload: { type: "exec_command_end", call_id: "c1", exit_code: 0, stdout: `${nonce}\n` } },
    );
    const found = await findSessionByBindNonce(nonce, options());
    expect(found?.agent).toBe("codex");
    expect(found?.sourceLocation).toBe(codexPath);
  });

  test("ignores foreign-workspace sessions unless allowAnyWorkspace is set", async () => {
    const nonce = generateBindNonce();
    const foreign = writeJsonl(join(claudeProjectsDir, "foreign", "foreign.jsonl"), 50_000,
      claudeExec(foreignWorkspace, "f1", formatBindCommand(nonce)),
      claudeToolResult(foreignWorkspace, "f2", `${nonce}\n`, "tool-f1"),
    );
    // Unverifiable workspace (no cwd metadata) must never match, even with allowAnyWorkspace.
    writeJsonl(join(claudeProjectsDir, "unknown", "no-cwd.jsonl"), 60_000,
      { type: "assistant", uuid: "n1", message: { content: [{ type: "tool_use", id: "tool-n1", name: "Bash", input: { command: formatBindCommand(nonce) } }] } },
      { type: "user", uuid: "n2", message: { content: [{ type: "tool_result", tool_use_id: "tool-n1", content: `${nonce}\n` }] } },
    );

    expect(await findSessionByBindNonce(nonce, options())).toBeUndefined();
    expect(await findSessionByBindNonce(nonce, { ...options(), allowAnyWorkspace: false })).toBeUndefined();

    const found = await findSessionByBindNonce(nonce, { ...options(), allowAnyWorkspace: true });
    expect(found?.sourceLocation).toBe(foreign);
    expect(found?.matchesWorkspace).toBe(false);
    expect(found?.resolvedWorkspaceDir).toBe(foreignWorkspace);
  });

  test("only the tail window is scanned", async () => {
    const nonce = generateBindNonce();
    writeJsonl(join(claudeProjectsDir, "proj", "big.jsonl"), 10_000,
      claudeExec(workspaceDir, "b1", formatBindCommand(nonce)),
      claudeToolResult(workspaceDir, "b1r", `${nonce}\n`, "tool-b1"),
      claudeLine(workspaceDir, "b2", "x".repeat(8 * 1024)),
    );
    expect(await findSessionByBindNonce(nonce, { ...options(), maxScanBytes: 1024 })).toBeUndefined();
    expect(await findSessionByBindNonce(nonce, options())).toBeDefined();
  });

  test("waitForBindNonce resolves promptly when the nonce is appended asynchronously", async () => {
    const nonce = generateBindNonce();
    const target = writeJsonl(join(claudeProjectsDir, "proj", "live.jsonl"), Date.now(),
      claudeLine(workspaceDir, "l1", "waiting for bind"),
    );
    writeJsonl(join(claudeProjectsDir, "proj", "other.jsonl"), Date.now(), claudeLine(workspaceDir, "o1", "noise"));

    const started = Date.now();
    setTimeout(() => {
      appendFileSync(
        target,
        JSON.stringify(claudeExec(workspaceDir, "l2", formatBindCommand(nonce))) +
          "\n" +
          JSON.stringify(claudeToolResult(workspaceDir, "l3", `${nonce}\n`, "tool-l2")) +
          "\n",
      );
    }, 120);
    const found = await waitForBindNonce(nonce, { ...options(), pollIntervalMs: 25, timeoutMs: 5_000 });
    expect(found?.sourceLocation).toBe(target);
    expect(Date.now() - started).toBeLessThan(2_000);
  });

  test("waitForBindNonce returns undefined promptly on abort or timeout", async () => {
    writeJsonl(join(claudeProjectsDir, "proj", "idle.jsonl"), 10_000, claudeLine(workspaceDir, "i1", "idle"));
    const nonce = generateBindNonce();

    const controller = new AbortController();
    let started = Date.now();
    setTimeout(() => controller.abort(), 80);
    const aborted = await waitForBindNonce(nonce, {
      ...options(),
      pollIntervalMs: 10_000,
      timeoutMs: 30_000,
      signal: controller.signal,
    });
    expect(aborted).toBeUndefined();
    expect(Date.now() - started).toBeLessThan(1_000);

    const preAborted = new AbortController();
    preAborted.abort();
    expect(await waitForBindNonce(nonce, { ...options(), signal: preAborted.signal })).toBeUndefined();

    started = Date.now();
    const timedOut = await waitForBindNonce(nonce, { ...options(), pollIntervalMs: 20, timeoutMs: 150 });
    expect(timedOut).toBeUndefined();
    const elapsed = Date.now() - started;
    expect(elapsed).toBeGreaterThanOrEqual(140);
    expect(elapsed).toBeLessThan(1_000);
  });

  test("the launcher's own stderr hint, prose, and user text never bind (only the target's tool_use does)", async () => {
    const nonce = generateBindNonce();
    const hint = `[peekfeed] Ask your agent to run once: ${formatBindCommand(nonce)}`;
    // Newest session: the agent that launched `peekfeed share --bind`. Its log holds the nonce in a
    // tool_result (stderr), in assistant prose, and in a user message — but it never executed it.
    const launcherPath = join(claudeProjectsDir, "proj", "launcher.jsonl");
    writeJsonl(launcherPath, 99_000,
      claudeExec(workspaceDir, "L1", "bun run src/cli.ts share --bind"),
      claudeToolResult(workspaceDir, "L2", hint),
      claudeLine(workspaceDir, "L3", `Please run \`${formatBindCommand(nonce)}\` in the other session.`),
      { type: "assistant", uuid: "L4", cwd: workspaceDir, message: { content: [{ type: "text", text: formatBindCommand(nonce) }] } },
      { type: "user", uuid: "L5", cwd: workspaceDir, message: { content: `ok, ${formatBindCommand(nonce)}` } },
    );
    // A Codex launcher whose stderr landed in function_call_output / exec_command_end.
    writeJsonl(join(codexSessionsDir, "2026", "12", "06", "rollout-launcher.jsonl"), 98_000,
      { type: "session_meta", payload: { cwd: workspaceDir } },
      { type: "response_item", payload: { type: "function_call", name: "shell", arguments: JSON.stringify({ command: ["peekfeed", "share", "--bind"] }) } },
      { type: "response_item", payload: { type: "function_call_output", output: hint } },
      { type: "event_msg", payload: { type: "exec_command_end", stderr: hint } },
    );

    expect(await findSessionByBindNonce(nonce, options())).toBeUndefined();
    expect(await waitForBindNonce(nonce, { ...options(), pollIntervalMs: 20, timeoutMs: 100 })).toBeUndefined();

    const target = writeJsonl(join(claudeProjectsDir, "proj", "target.jsonl"), 10_000,
      claudeLine(workspaceDir, "T1", "working"),
      claudeExec(workspaceDir, "T2", formatBindCommand(nonce)),
      claudeToolResult(workspaceDir, "T3", `${nonce}\n`, "tool-T2"),
    );
    const found = await findSessionByBindNonce(nonce, options());
    expect(found?.sourceLocation).toBe(target);
    expect(found?.sourceLocation).not.toBe(realpathSync(launcherPath));
  });

  test("two sessions executing the same nonce fail closed with an ambiguity error", async () => {
    const nonce = generateBindNonce();
    writeJsonl(join(claudeProjectsDir, "proj", "one.jsonl"), 10_000,
      claudeExec(workspaceDir, "o1", formatBindCommand(nonce)),
      claudeToolResult(workspaceDir, "o2", `${nonce}\n`, "tool-o1"),
    );
    writeJsonl(join(codexSessionsDir, "2026", "12", "06", "rollout-two.jsonl"), 20_000,
      { type: "session_meta", payload: { cwd: workspaceDir } },
      { type: "event_msg", payload: { type: "exec_command_begin", call_id: "c2", command: ["bash", "-lc", formatBindCommand(nonce)] } },
      { type: "event_msg", payload: { type: "exec_command_end", call_id: "c2", exit_code: 0, stdout: `${nonce}\n` } },
    );

    await expect(findSessionByBindNonce(nonce, options())).rejects.toBeInstanceOf(AmbiguousBindNonceError);
    await expect(findSessionByBindNonce(nonce, options())).rejects.toThrow(
      "Ambiguous bind nonce: matched multiple sessions",
    );
    // waitForBindNonce must not spin until timeout on a permanent ambiguity.
    const started = Date.now();
    await expect(
      waitForBindNonce(nonce, { ...options(), pollIntervalMs: 20, timeoutMs: 30_000 }),
    ).rejects.toBeInstanceOf(AmbiguousBindNonceError);
    expect(Date.now() - started).toBeLessThan(2_000);
  });

  test("a partial first line at the start of the tail window is ignored", async () => {
    const nonce = generateBindNonce();
    const execLine = JSON.stringify(claudeExec(workspaceDir, "x1", formatBindCommand(nonce)));
    const resultLine = JSON.stringify(claudeToolResult(workspaceDir, "x1r", `${nonce}\n`, "tool-x1"));
    writeJsonl(join(claudeProjectsDir, "proj", "partial.jsonl"), 10_000,
      claudeExec(workspaceDir, "x1", formatBindCommand(nonce)),
      claudeToolResult(workspaceDir, "x1r", `${nonce}\n`, "tool-x1"),
      claudeLine(workspaceDir, "x2", "y".repeat(64)),
    );
    // Window cuts into the exec line: the truncated record must not be trusted or crash the scan.
    const tailAfterExec = resultLine.length + 1 + JSON.stringify(claudeLine(workspaceDir, "x2", "y".repeat(64))).length + 1;
    expect(await findSessionByBindNonce(nonce, { ...options(), maxScanBytes: tailAfterExec + 20 })).toBeUndefined();
    expect(await findSessionByBindNonce(nonce, { ...options(), maxScanBytes: tailAfterExec + execLine.length + 1 })).toBeDefined();
  });

  test("locates an Antigravity session with JSON-quoted CommandLine and rejects prose/tool output", async () => {
    const nonce = generateBindNonce();
    const hint = `[peekfeed] Ask your agent to run once: ${formatBindCommand(nonce)}`;

    // Noise session with prose, user input, and non-run_command tool calls referencing the nonce.
    const decoyPath = join(antigravityBrainDir, "conv-decoy", ".system_generated", "logs", "transcript.jsonl");
    writeJsonl(
      decoyPath,
      90_000,
      {
        type: "USER_INPUT",
        step_index: 1,
        content: `<USER_REQUEST>${hint}</USER_REQUEST>`,
      },
      {
        type: "PLANNER_RESPONSE",
        step_index: 2,
        content: `Run \`${formatBindCommand(nonce)}\` to bind.`,
        tool_calls: [
          {
            name: "read_file",
            args: {
              Path: JSON.stringify(join(workspaceDir, "README.md")),
              CommandLine: JSON.stringify(formatBindCommand(nonce)),
            },
          },
        ],
      },
      {
        type: "TOOL_OUTPUT",
        step_index: 3,
        output: `${hint}\n${nonce}\n`,
      },
    );

    expect(await findSessionByBindNonce(nonce, options())).toBeUndefined();

    // Pending Antigravity PLANNER_RESPONSE alone (without execution result) MUST NOT bind.
    const targetFile = join(antigravityBrainDir, "conv-target", ".system_generated", "logs", "transcript.jsonl");
    const targetPath = writeJsonl(
      targetFile,
      20_000,
      {
        type: "PLANNER_RESPONSE",
        step_index: 1,
        content: "Binding session.",
        tool_calls: [
          {
            id: "ag-bind-1",
            name: "run_command",
            args: {
              Cwd: JSON.stringify(workspaceDir),
              CommandLine: JSON.stringify(formatBindCommand(nonce)),
            },
          },
        ],
      },
    );
    expect(await findSessionByBindNonce(nonce, options())).toBeUndefined();

    // Once the correlated non-error tool response with clean nonce output lands, it binds.
    appendFileSync(
      targetPath,
      `${JSON.stringify({
        type: "TOOL_RESPONSE",
        step_index: 2,
        tool_call_id: "ag-bind-1",
        name: "run_command",
        output: `${nonce}\n`,
      })}\n`,
    );

    const found = await findSessionByBindNonce(nonce, options());
    expect(found?.agent).toBe("antigravity");
    expect(found?.sourceLocation).toBe(targetPath);
    expect(found?.matchesWorkspace).toBe(true);
    expect(found?.dev).toBeDefined();
    expect(found?.ino).toBeDefined();
    expect(typeof found!.dev === "number" || typeof found!.dev === "string").toBe(true);
    expect(typeof found!.ino === "number" || typeof found!.ino === "string").toBe(true);
  });

  test("findSessionByBindNonce enforces the (dev, ino) pinned at discovery when the file is replaced", async () => {
    const nonce = generateBindNonce();
    const records = [
      {
        type: "PLANNER_RESPONSE",
        step_index: 1,
        tool_calls: [
          {
            id: "ag-swap-1",
            name: "run_command",
            args: { Cwd: JSON.stringify(workspaceDir), CommandLine: JSON.stringify(formatBindCommand(nonce)) },
          },
        ],
      },
      {
        type: "TOOL_RESPONSE",
        step_index: 2,
        tool_call_id: "ag-swap-1",
        name: "run_command",
        output: `${nonce}\n`,
      },
    ];
    const targetPath = writeJsonl(
      join(antigravityBrainDir, "conv-swap", ".system_generated", "logs", "transcript.jsonl"),
      20_000,
      ...records,
    );

    // Control: with no swap the session binds, so the failure below is attributable to the swap only.
    const control = await findSessionByBindNonce(nonce, options());
    expect(control?.sourceLocation).toBe(targetPath);
    const pinnedIno = control?.ino;
    expect(pinnedIno).toBeDefined();
    expect(typeof pinnedIno === "number" || typeof pinnedIno === "string").toBe(true);

    // Replace the file (new inode, same path and same matching content) after discovery pinned the old one.
    let hookCalls = 0;
    const swapped = await findSessionByBindNonce(nonce, {
      ...options(),
      onCandidatesDiscovered: (candidates) => {
        hookCalls++;
        expect(candidates.map((c) => c.sourceLocation)).toEqual([targetPath]);
        expect(candidates[0]?.ino).toBe(pinnedIno);
        const replacementPath = `${targetPath}.replacement`;
        writeJsonl(replacementPath, 30_000, ...records);
        expect(lstatSync(replacementPath, { bigint: true }).ino).not.toBe(pinnedIno);
        renameSync(replacementPath, targetPath);
      },
    });
    expect(hookCalls).toBe(1);
    expect(swapped).toBeUndefined();

    // A fresh discovery pins the replacement's inode and binds again.
    const rebound = await findSessionByBindNonce(nonce, options());
    expect(rebound?.sourceLocation).toBe(targetPath);
    expect(rebound?.ino).toBe(lstatSync(targetPath).ino);
    expect(rebound?.ino).not.toBe(pinnedIno);
  });

  test("scanCandidatesForBindNonce fails closed when pinned (dev, ino) no longer matches after inode replacement", () => {
    const nonce = generateBindNonce();
    const records = [
      {
        type: "PLANNER_RESPONSE",
        step_index: 1,
        tool_calls: [
          {
            id: "ag-pin-1",
            name: "run_command",
            args: {
              Cwd: JSON.stringify(workspaceDir),
              CommandLine: JSON.stringify(formatBindCommand(nonce)),
            },
          },
        ],
      },
      {
        type: "TOOL_RESPONSE",
        step_index: 2,
        tool_call_id: "ag-pin-1",
        name: "run_command",
        output: `${nonce}\n`,
      },
    ];
    const targetPath = writeJsonl(
      join(antigravityBrainDir, "conv-pin", ".system_generated", "logs", "transcript.jsonl"),
      20_000,
      ...records,
    );
    const originalStat = lstatSync(targetPath);
    const pinnedCandidate = {
      sourceLocation: targetPath,
      agent: "antigravity" as const,
      dev: originalStat.dev,
      ino: originalStat.ino,
    };

    // Matching pinned (dev, ino) succeeds.
    expect(scanCandidatesForBindNonce(nonce, [pinnedCandidate])).toEqual(pinnedCandidate);

    // Mismatched dev fails closed.
    expect(
      scanCandidatesForBindNonce(nonce, [{ ...pinnedCandidate, dev: originalStat.dev + 1 }]),
    ).toBeUndefined();

    // Create a replacement file while original still exists to guarantee a distinct inode, then swap atomically.
    const replacementPath = `${targetPath}.replacement`;
    writeJsonl(replacementPath, 30_000, ...records);
    const replacementStat = lstatSync(replacementPath);
    expect(replacementStat.ino).not.toBe(originalStat.ino);
    renameSync(replacementPath, targetPath);

    // Candidate pinned to the old inode must now fail closed.
    expect(scanCandidatesForBindNonce(nonce, [pinnedCandidate])).toBeUndefined();

    // Candidate pinned to the new inode matches.
    const updatedCandidate = {
      sourceLocation: targetPath,
      agent: "antigravity" as const,
      dev: replacementStat.dev,
      ino: replacementStat.ino,
    };
    expect(scanCandidatesForBindNonce(nonce, [updatedCandidate])).toEqual(updatedCandidate);
  });
});
