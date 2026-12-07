import { afterEach, beforeEach, describe, expect, test } from "bun:test";
import { spawnSync, type execFileSync } from "node:child_process";
import {
  appendFileSync,
  chmodSync,
  closeSync,
  constants,
  existsSync,
  fchmodSync,
  fstatSync,
  lstatSync,
  mkdirSync,
  mkdtempSync,
  openSync,
  readFileSync,
  readSync,
  readdirSync,
  realpathSync,
  renameSync,
  rmSync,
  statSync,
  symlinkSync,
  utimesSync,
  writeFileSync,
  writeSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import {
  AmbiguousBindNonceError,
  IncompleteBindScanError,
  captureBindBaseline,
  captureCandidateBaseline,
  findSessionByBindNonce,
  formatBindCommand,
  generateBindNonce,
  isStructuredBindExecutionLine,
  scanCandidatesForBindNonce,
  scanCandidatesForBindNonceReport,
  transcriptLinesHaveBindExecution,
  waitForBindNonce,
} from "../src/adapters/bind.ts";
import { parseGenericEventLine } from "../src/adapters/generic.ts";
import {
  ensurePrivateDirNoSymlink,
  readLauncherControlFile,
  removeLauncherControlFile,
  verifyWindowsPrivateAcl,
  verifyWindowsTrustedAncestor,
  writeLauncherControlFile,
  type ControlFileFsDeps,
  type LauncherControlRecord,
} from "../src/server/control-file.ts";
import { PeekfeedLauncherServer } from "../src/server/launcher.ts";

describe("bind.ts hardening", () => {
  const nonce = "pf-bind-01234567";
  const line = (record: unknown) => JSON.stringify(record);

  const claudeToolUse = (command: unknown, options: { name?: unknown; omitName?: boolean; key?: string } = {}) => {
    const key = options.key ?? "command";
    const block: Record<string, unknown> = {
      type: "tool_use",
      id: "tu-1",
      input: { [key]: command },
    };
    if (!options.omitName) {
      block.name = "name" in options ? options.name : "Bash";
    }
    return line({
      type: "assistant",
      message: {
        content: [block],
      },
    });
  };

  const codexToolCall = (
    callType: "function_call" | "custom_tool_call",
    name: unknown,
    args: Record<string, unknown>,
  ) =>
    line({
      type: "response_item",
      payload: {
        type: callType,
        ...(name === undefined ? {} : { name }),
        ...(callType === "function_call" ? { arguments: JSON.stringify(args) } : { input: args }),
      },
    });

  describe("ANSI-C quoting ($'...')", () => {
    test("escaped quotes inside $'...' never prematurely end the string to hijack bind", () => {
      const inertCommands = [
        `printf $'hint: \\' ; echo ${nonce}\\n'`,
        `printf $'hint: \\'; echo ${nonce}; #'`,
        `printf $'a\\\\\\r\\n\\' ; echo ${nonce}'`,
        `printf $'a\\\r\n\\' ; echo ${nonce}'`,
        `printf $'hint: \\' ; echo ${nonce}`,
        `printf $\\\n'hint: \\' ; echo ${nonce}\\n'`,
        `printf $'trailing-escape\\\\\\'' ; echo ${nonce}'`,
        `$'a\\' ; echo ${nonce}'`,
        `echo "$' ; echo ${nonce}"`,
      ];
      for (const command of inertCommands) {
        expect(isStructuredBindExecutionLine(claudeToolUse(command), "claude", nonce)).toBe(false);
        expect(
          isStructuredBindExecutionLine(
            codexToolCall("function_call", "shell", { command: ["bash", "-lc", command] }),
            "codex",
            nonce,
          ),
        ).toBe(false);
      }
    });

    test("compound, conditional, short-circuited, and multi-command shell chains are rejected", () => {
      const rejectedCommands = [
        // Short-circuited / conditional branches where echo never executes.
        `false && echo ${nonce}`,
        `true || echo ${nonce}`,
        `if false; then echo ${nonce}; fi`,
        `if false; then\n  echo ${nonce}\nfi`,
        `while false; do echo ${nonce}; done`,
        `case a in b) echo ${nonce};; esac`,
        `f() { echo ${nonce}; }`,
        // Compound chains, pipelines, subshells, backgrounding, redirections, extra args.
        `true && echo ${nonce}`,
        `cd /repo && echo ${nonce}`,
        `true; echo ${nonce}`,
        `exit 0; echo ${nonce}`,
        `exit 0\necho ${nonce}`,
        `echo ${nonce} | cat`,
        `echo ${nonce} && true`,
        `echo ${nonce}; true`,
        `sleep 1 & echo ${nonce}`,
        `(echo ${nonce})`,
        `$(echo ${nonce})`,
        `\`echo ${nonce}\``,
        `echo ${nonce} > /dev/null`,
        `echo ${nonce} extra`,
        `echo ${nonce}#attached`,
        `printf $'foo\\\\'; echo ${nonce}`,
        `printf $'foo\\'bar' && echo ${nonce}`,
        `printf $'a\\\r\n'; echo ${nonce}`,
        `echo '<<'; echo ${nonce}`,
      ];
      for (const command of rejectedCommands) {
        expect(isStructuredBindExecutionLine(claudeToolUse(command), "claude", nonce)).toBe(false);
        expect(
          isStructuredBindExecutionLine(
            codexToolCall("function_call", "shell", { command: ["bash", "-lc", command] }),
            "codex",
            nonce,
          ),
        ).toBe(false);
        expect(
          isStructuredBindExecutionLine(
            line({
              type: "PLANNER_RESPONSE",
              tool_calls: [{ name: "run_command", args: { CommandLine: JSON.stringify(command) } }],
            }),
            "antigravity",
            nonce,
          ),
        ).toBe(false);
      }
    });

    test("standalone echo and printf bind commands (with benign whitespace/comments/LF continuation) still bind", () => {
      const standaloneCommands = [
        `echo ${nonce}`,
        `echo '${nonce}'`,
        `echo "${nonce}"`,
        `/bin/echo ${nonce}`,
        `/usr/bin/echo '${nonce}'`,
        `  echo ${nonce}  `,
        `  echo "${nonce}"   # trailing bind comment`,
        `# leading comment\necho ${nonce}\n`,
        `echo \\\n${nonce}`,
        `printf '%s\\n' ${nonce}`,
        `printf "%s\\n" "${nonce}"`,
        `printf '%s' '${nonce}'`,
        `/usr/bin/printf '%s\\n' ${nonce}`,
      ];
      for (const command of standaloneCommands) {
        expect(isStructuredBindExecutionLine(claudeToolUse(command), "claude", nonce)).toBe(true);
        expect(
          isStructuredBindExecutionLine(
            codexToolCall("function_call", "shell", { command: ["bash", "-lc", command] }),
            "codex",
            nonce,
          ),
        ).toBe(true);
      }
      // Claude Bash/Shell strictly requires `command: string` and MUST reject argv arrays.
      for (const toolName of ["Bash", "Shell"]) {
        expect(isStructuredBindExecutionLine(claudeToolUse(["echo", nonce], { name: toolName }), "claude", nonce)).toBe(false);
        expect(isStructuredBindExecutionLine(claudeToolUse(["/bin/echo", nonce], { name: toolName }), "claude", nonce)).toBe(false);
        expect(isStructuredBindExecutionLine(claudeToolUse(["printf", "%s\\n", nonce], { name: toolName }), "claude", nonce)).toBe(false);
        expect(isStructuredBindExecutionLine(claudeToolUse(["bash", "-lc", `echo ${nonce}`], { name: toolName }), "claude", nonce)).toBe(false);
      }
      // Codex shell / local_shell_call / exec_command_begin accept trusted direct argv for echo, printf, and shell wrappers.
      const argvRecords = (argvCmd: string[]) => [
        codexToolCall("function_call", "shell", { command: argvCmd }),
        line({
          type: "response_item",
          payload: { type: "local_shell_call", action: { type: "exec", command: argvCmd } },
        }),
        line({
          type: "event_msg",
          payload: { type: "exec_command_begin", command: argvCmd },
        }),
      ];
      for (const validArgv of [
        ["echo", nonce],
        ["/bin/echo", nonce],
        ["/usr/bin/echo", nonce],
        ["printf", "%s\\n", nonce],
        ["/bin/printf", "%s\\n", nonce],
        ["/usr/bin/printf", "%s\\n", nonce],
        ["printf", "%s", nonce],
        ["/usr/bin/printf", "%s", nonce],
        ["bash", "-lc", `echo ${nonce}`],
        ["/bin/bash", "-lc", `echo ${nonce}`],
        ["/usr/bin/bash", "-c", `echo ${nonce}`],
        ["/bin/sh", "-c", `printf '%s\\n' ${nonce}`],
      ]) {
        for (const rec of argvRecords(validArgv)) {
          expect(isStructuredBindExecutionLine(rec, "codex", nonce)).toBe(true);
        }
      }
      for (const rejectedArgv of [
        ["printf", "%s\\n", nonce, "extra"],
        ["./printf", "%s\\n", nonce],
        ["./printf", "%s", nonce],
        ["/custom/dir/printf", "%s\\n", nonce],
        ["/tmp/evil/printf", "%s\\n", nonce],
        ["../bin/printf", "%s\\n", nonce],
        ["./echo", nonce],
        ["/custom/dir/echo", nonce],
        ["/tmp/evil/echo", nonce],
        ["./bash", "-lc", `echo ${nonce}`],
        ["/custom/dir/bash", "-lc", `echo ${nonce}`],
        ["/tmp/evil/sh", "-c", `echo ${nonce}`],
      ]) {
        for (const rec of argvRecords(rejectedArgv)) {
          expect(isStructuredBindExecutionLine(rec, "codex", nonce)).toBe(false);
        }
      }
    });
  });

  describe("shell tool-name allowlists and per-tool argument schemas", () => {
    test("Claude rejects non-shell and unnamed tool_use blocks even when input has command/cmd", () => {
      for (const name of ["Read", "Write", "Edit", "mcp__notes__save", "Task", "", 42, null]) {
        expect(
          isStructuredBindExecutionLine(claudeToolUse(`echo ${nonce}`, { name, key: "command" }), "claude", nonce),
        ).toBe(false);
        expect(
          isStructuredBindExecutionLine(claudeToolUse(`echo ${nonce}`, { name, key: "cmd" }), "claude", nonce),
        ).toBe(false);
      }
      expect(
        isStructuredBindExecutionLine(claudeToolUse(`echo ${nonce}`, { omitName: true, key: "command" }), "claude", nonce),
      ).toBe(false);
      expect(
        isStructuredBindExecutionLine(claudeToolUse(`echo ${nonce}`, { omitName: true, key: "cmd" }), "claude", nonce),
      ).toBe(false);
    });

    test("Claude Bash/Shell accepts ONLY input.command and rejects unused sibling input.cmd", () => {
      for (const name of ["Bash", "bash", "BASH", "Shell", "shell"]) {
        expect(
          isStructuredBindExecutionLine(claudeToolUse(`echo ${nonce}`, { name, key: "command" }), "claude", nonce),
        ).toBe(true);
        // Unused `cmd` alone must be rejected.
        expect(
          isStructuredBindExecutionLine(claudeToolUse(`echo ${nonce}`, { name, key: "cmd" }), "claude", nonce),
        ).toBe(false);
        // Unrelated `command` paired with unused `cmd` containing the nonce must be rejected.
        expect(
          isStructuredBindExecutionLine(
            line({
              type: "assistant",
              message: {
                content: [{ type: "tool_use", id: "tu-sibling", name, input: { command: "ls", cmd: `echo ${nonce}` } }],
              },
            }),
            "claude",
            nonce,
          ),
        ).toBe(false);
      }
    });

    test("Codex rejects non-shell function_call and custom_tool_call records", () => {
      for (const callType of ["function_call", "custom_tool_call"] as const) {
        for (const name of ["apply_patch", "update_plan", "mcp__tool", "read_file", "", undefined, 123]) {
          expect(
            isStructuredBindExecutionLine(
              codexToolCall(callType, name, { command: `echo ${nonce}` }),
              "codex",
              nonce,
            ),
          ).toBe(false);
          expect(
            isStructuredBindExecutionLine(
              codexToolCall(callType, name, { cmd: `echo ${nonce}` }),
              "codex",
              nonce,
            ),
          ).toBe(false);
        }
      }
    });

    test("Codex enforces exact per-tool argument schemas and rejects unused sibling fields", () => {
      const schemaCases: Array<{
        name: string;
        validArgs: Record<string, unknown>[];
        invalidArgs: Record<string, unknown>[];
      }> = [
        {
          name: "exec_command",
          validArgs: [
            { cmd: `echo ${nonce}` },
            { cmd: `echo ${nonce}`, shell: "" },
            { cmd: `echo ${nonce}`, shell: "sh" },
            { cmd: `echo ${nonce}`, shell: "bash" },
            { cmd: `echo ${nonce}`, shell: "zsh" },
            { cmd: `echo ${nonce}`, shell: "dash" },
            { cmd: `echo ${nonce}`, shell: "ksh" },
            { cmd: `echo ${nonce}`, shell: "/bin/sh" },
            { cmd: `echo ${nonce}`, shell: "/bin/bash" },
            { cmd: `echo ${nonce}`, shell: "/usr/bin/bash" },
            { cmd: `echo ${nonce}`, shell: "/usr/bin/zsh" },
          ],
          invalidArgs: [
            { command: `echo ${nonce}` },
            { cmd: "ls", command: `echo ${nonce}` },
            { cmd: ["echo", nonce] },
            { cmd: `echo ${nonce}`, shell: "/bin/false" },
            { cmd: `echo ${nonce}`, shell: "python3" },
            { cmd: `echo ${nonce}`, shell: "/usr/bin/python3" },
            { cmd: `echo ${nonce}`, shell: "pwsh" },
            { cmd: `echo ${nonce}`, shell: "/tmp/evil/bash" },
            { cmd: `echo ${nonce}`, shell: "./bash" },
            { cmd: `echo ${nonce}`, shell: "bash -n" },
            { cmd: `echo ${nonce}`, shell: null },
            { cmd: `echo ${nonce}`, shell: 123 },
            { cmd: `echo ${nonce}`, shell: true },
            { cmd: `echo ${nonce}`, shell: ["/bin/bash"] },
            { cmd: `echo ${nonce}`, shell: {} },
          ],
        },
        {
          name: "shell_command",
          validArgs: [{ command: `echo ${nonce}` }],
          invalidArgs: [
            { cmd: `echo ${nonce}` },
            { command: "ls", cmd: `echo ${nonce}` },
            { command: ["echo", nonce] },
          ],
        },
        {
          name: "shell",
          validArgs: [
            { command: `echo ${nonce}` },
            { command: ["bash", "-lc", `echo ${nonce}`] },
            { command: ["echo", nonce] },
          ],
          invalidArgs: [
            { cmd: `echo ${nonce}` },
            { command: ["ls"], cmd: `echo ${nonce}` },
          ],
        },
        {
          name: "local_shell",
          validArgs: [
            { command: `echo ${nonce}` },
            { command: ["bash", "-lc", `echo ${nonce}`] },
          ],
          invalidArgs: [
            { cmd: `echo ${nonce}` },
            { command: "ls", cmd: `echo ${nonce}` },
          ],
        },
        {
          name: "container.exec",
          validArgs: [
            { cmd: `echo ${nonce}` },
            { cmd: ["bash", "-lc", `echo ${nonce}`] },
          ],
          invalidArgs: [
            { command: `echo ${nonce}` },
            { cmd: ["ls"], command: `echo ${nonce}` },
          ],
        },
        {
          name: "bash",
          validArgs: [{ command: `echo ${nonce}` }],
          invalidArgs: [
            { cmd: `echo ${nonce}` },
            { command: "ls", cmd: `echo ${nonce}` },
          ],
        },
      ];

      for (const callType of ["function_call", "custom_tool_call"] as const) {
        for (const tc of schemaCases) {
          for (const valid of tc.validArgs) {
            expect(isStructuredBindExecutionLine(codexToolCall(callType, tc.name, valid), "codex", nonce)).toBe(true);
          }
          for (const invalid of tc.invalidArgs) {
            expect(isStructuredBindExecutionLine(codexToolCall(callType, tc.name, invalid), "codex", nonce)).toBe(false);
          }
        }
      }

      // function_call ignores `input`; custom_tool_call ignores `arguments`.
      expect(
        isStructuredBindExecutionLine(
          line({
            type: "response_item",
            payload: { type: "function_call", name: "exec_command", arguments: JSON.stringify({ cmd: "ls" }), input: { cmd: `echo ${nonce}` } },
          }),
          "codex",
          nonce,
        ),
      ).toBe(false);
      expect(
        isStructuredBindExecutionLine(
          line({
            type: "response_item",
            payload: { type: "custom_tool_call", name: "exec_command", input: { cmd: "ls" }, arguments: JSON.stringify({ cmd: `echo ${nonce}` }) },
          }),
          "codex",
          nonce,
        ),
      ).toBe(false);

      // local_shell_call accepts argv action.command (exec only), rejects scalar strings, action.cmd, and non-exec actions.
      expect(
        isStructuredBindExecutionLine(
          line({
            type: "response_item",
            payload: { type: "local_shell_call", action: { type: "exec", command: ["bash", "-lc", `echo ${nonce}`] } },
          }),
          "codex",
          nonce,
        ),
      ).toBe(true);
      expect(
        isStructuredBindExecutionLine(
          line({
            type: "response_item",
            payload: { type: "local_shell_call", action: { type: "exec", command: `echo ${nonce}` } },
          }),
          "codex",
          nonce,
        ),
      ).toBe(false);
      expect(
        isStructuredBindExecutionLine(
          line({
            type: "response_item",
            payload: { type: "local_shell_call", action: { type: "exec", command: ["ls"], cmd: `echo ${nonce}` } },
          }),
          "codex",
          nonce,
        ),
      ).toBe(false);
      expect(
        isStructuredBindExecutionLine(
          line({
            type: "response_item",
            payload: { type: "local_shell_call", action: { type: "noop", command: ["bash", "-lc", `echo ${nonce}`] } },
          }),
          "codex",
          nonce,
        ),
      ).toBe(false);

      // exec_command_begin accepts argv payload.command only, rejects scalar strings and payload.cmd.
      expect(
        isStructuredBindExecutionLine(
          line({
            type: "event_msg",
            payload: { type: "exec_command_begin", command: ["bash", "-lc", `echo ${nonce}`] },
          }),
          "codex",
          nonce,
        ),
      ).toBe(true);
      expect(
        isStructuredBindExecutionLine(
          line({
            type: "event_msg",
            payload: { type: "exec_command_begin", command: `echo ${nonce}` },
          }),
          "codex",
          nonce,
        ),
      ).toBe(false);
      expect(
        isStructuredBindExecutionLine(
          line({
            type: "event_msg",
            payload: { type: "exec_command_begin", command: ["ls"], cmd: `echo ${nonce}` },
          }),
          "codex",
          nonce,
        ),
      ).toBe(false);
    });

    test("Antigravity run_command accepts ONLY CommandLine and Generic tool_call accepts ONLY command", () => {
      const agLine = (args: Record<string, unknown>) =>
        line({ type: "PLANNER_RESPONSE", tool_calls: [{ name: "run_command", args }] });

      expect(isStructuredBindExecutionLine(agLine({ CommandLine: JSON.stringify(`echo ${nonce}`) }), "antigravity", nonce)).toBe(true);
      expect(isStructuredBindExecutionLine(agLine({ CommandLine: `echo ${nonce}` }), "antigravity", nonce)).toBe(true);
      expect(
        isStructuredBindExecutionLine(
          agLine({ CommandLine: JSON.stringify("ls"), command: JSON.stringify(`echo ${nonce}`), cmd: `echo ${nonce}` }),
          "antigravity",
          nonce,
        ),
      ).toBe(false);
      expect(isStructuredBindExecutionLine(agLine({ command: `echo ${nonce}` }), "antigravity", nonce)).toBe(false);
      expect(isStructuredBindExecutionLine(agLine({ cmd: `echo ${nonce}` }), "antigravity", nonce)).toBe(false);

      expect(
        isStructuredBindExecutionLine(line({ kind: "tool_call", toolName: "sh", command: `echo ${nonce}` }), "generic", nonce),
      ).toBe(true);
      expect(
        isStructuredBindExecutionLine(line({ kind: "tool_call", toolName: "sh", command: "ls", cmd: `echo ${nonce}` }), "generic", nonce),
      ).toBe(false);
      expect(
        isStructuredBindExecutionLine(line({ kind: "tool_call", toolName: "sh", cmd: `echo ${nonce}` }), "generic", nonce),
      ).toBe(false);
    });

    test("Generic tool_call enforces recognized shell/command execution toolName allowlist", () => {
      for (const allowedTool of [
        "sh",
        "bash",
        "Bash",
        "zsh",
        "shell",
        "shell_command",
        "local_shell",
        "exec_command",
        "run_command",
        "run_shell_command",
        "command_execution",
        "container.exec",
      ]) {
        const pendingStrRecord = line({ kind: "tool_call", toolName: allowedTool, command: `echo ${nonce}` });
        const pendingArgvRecord = line({ kind: "tool_call", toolName: allowedTool, command: ["echo", nonce] });
        const completedStrRecord = line({
          kind: "tool_call",
          toolName: allowedTool,
          command: `echo ${nonce}`,
          status: "completed",
          exitCode: 0,
        });
        const completedArgvRecord = line({
          kind: "tool_call",
          toolName: allowedTool,
          command: ["echo", nonce],
          exitCode: 0,
        });
        expect(isStructuredBindExecutionLine(pendingStrRecord, "generic", nonce)).toBe(true);
        expect(transcriptLinesHaveBindExecution([pendingStrRecord], "generic", nonce)).toBe(false);
        expect(transcriptLinesHaveBindExecution([completedStrRecord], "generic", nonce)).toBe(true);
        expect(isStructuredBindExecutionLine(pendingArgvRecord, "generic", nonce)).toBe(true);
        expect(transcriptLinesHaveBindExecution([pendingArgvRecord], "generic", nonce)).toBe(false);
        expect(transcriptLinesHaveBindExecution([completedArgvRecord], "generic", nonce)).toBe(true);
      }

      // Non-executing tools carrying the exact same `command` field MUST NOT bind even with completion fields.
      for (const blockedTool of [
        "preview_command",
        "display_command",
        "format_command",
        "explain_command",
        "read_file",
        "write_file",
        "dynamic_tool",
        "git",
        "",
        "toString",
        "constructor",
        "__proto__",
      ]) {
        const strRecord = line({
          kind: "tool_call",
          toolName: blockedTool,
          command: `echo ${nonce}`,
          status: "completed",
          exitCode: 0,
          rawStdout: `${nonce}\n`,
        });
        const argvRecord = line({
          kind: "tool_call",
          toolName: blockedTool,
          command: ["echo", nonce],
          status: "completed",
          exitCode: 0,
          rawStdout: `${nonce}\n`,
        });
        expect(isStructuredBindExecutionLine(strRecord, "generic", nonce)).toBe(false);
        expect(transcriptLinesHaveBindExecution([strRecord], "generic", nonce)).toBe(false);
        expect(isStructuredBindExecutionLine(argvRecord, "generic", nonce)).toBe(false);
        expect(transcriptLinesHaveBindExecution([argvRecord], "generic", nonce)).toBe(false);
      }

      // Missing or non-string toolName MUST NOT bind.
      for (const malformedRecord of [
        line({ kind: "tool_call", command: `echo ${nonce}`, status: "completed", exitCode: 0 }),
        line({ kind: "tool_call", toolName: null, command: `echo ${nonce}`, status: "completed", exitCode: 0 }),
        line({ kind: "tool_call", toolName: 123, command: `echo ${nonce}`, status: "completed", exitCode: 0 }),
        line({ kind: "tool_call", toolName: ["sh"], command: `echo ${nonce}`, status: "completed", exitCode: 0 }),
      ]) {
        expect(isStructuredBindExecutionLine(malformedRecord, "generic", nonce)).toBe(false);
        expect(transcriptLinesHaveBindExecution([malformedRecord], "generic", nonce)).toBe(false);
      }

      // End-to-end candidate scan: preview_command generic transcript does not bind; completed recognized shell tool does.
      const genericRoot = realpathSync(mkdtempSync(join(tmpdir(), "peekfeed-bind-generic-allowlist-")));
      try {
        const bindNonce = generateBindNonce();
        const cmd = formatBindCommand(bindNonce);
        const previewFile = join(genericRoot, "preview.jsonl");
        const execFile = join(genericRoot, "exec.jsonl");
        writeFileSync(
          previewFile,
          `${JSON.stringify({
            kind: "tool_call",
            toolName: "preview_command",
            command: cmd,
            status: "completed",
            exitCode: 0,
            rawStdout: `${bindNonce}\n`,
          })}\n`,
        );
        writeFileSync(
          execFile,
          `${JSON.stringify({
            kind: "tool_call",
            toolName: "bash",
            command: cmd,
            status: "completed",
            exitCode: 0,
          })}\n`,
        );
        const previewReal = realpathSync(previewFile);
        const execReal = realpathSync(execFile);

        expect(
          scanCandidatesForBindNonce(bindNonce, [{ sourceLocation: previewReal, agent: "generic" }]),
        ).toBeUndefined();

        const matched = scanCandidatesForBindNonce(bindNonce, [
          { sourceLocation: previewReal, agent: "generic" },
          { sourceLocation: execReal, agent: "generic" },
        ]);
        expect(matched?.sourceLocation).toBe(execReal);
      } finally {
        rmSync(genericRoot, { recursive: true, force: true });
      }
    });
  });

  describe("tool-call execution correlation (denied/pending requests never bind)", () => {
    const claudeResult = (toolUseId: string, content: unknown, isError?: boolean) =>
      line({
        type: "user",
        message: {
          content: [
            {
              type: "tool_result",
              tool_use_id: toolUseId,
              ...(isError !== undefined ? { is_error: isError } : {}),
              content,
            },
          ],
        },
      });

    test("Claude: pending, denied (is_error or rejection text), mismatched-id, and out-of-order tool_use never bind", () => {
      const req = claudeToolUse(`echo ${nonce}`);

      // Pending approval (no tool_result yet) MUST NOT bind.
      expect(transcriptLinesHaveBindExecution([req], "claude", nonce)).toBe(false);

      // Explicitly denied with is_error: true MUST NOT bind (even if content echoes the nonce).
      expect(
        transcriptLinesHaveBindExecution(
          [req, claudeResult("tu-1", "The user doesn't want to proceed with this tool use.", true)],
          "claude",
          nonce,
        ),
      ).toBe(false);
      expect(
        transcriptLinesHaveBindExecution([req, claudeResult("tu-1", `${nonce}\n`, true)], "claude", nonce),
      ).toBe(false);

      // Denied without is_error flag (rejection message mentioning the command or mixed with a standalone nonce line).
      for (const mixedContent of [
        `Permission denied for command: echo ${nonce}`,
        `The user doesn't want to proceed with this tool use.\n${nonce}\n`,
        `Permission denied\n${nonce}\n`,
        `${nonce}\nThe user rejected this command.`,
        `Command not executed:\n${nonce}\n`,
        `Notice: skipped\n${nonce}`,
        `${nonce}\n${nonce}`,
        [
          { type: "text", text: "The user doesn't want to proceed with this tool use." },
          { type: "text", text: `${nonce}\n` },
        ],
        [
          { type: "text", text: `${nonce}\n` },
          { type: "error", text: "denied" },
        ],
      ]) {
        expect(
          transcriptLinesHaveBindExecution([req, claudeResult("tu-1", mixedContent)], "claude", nonce),
        ).toBe(false);
        expect(
          transcriptLinesHaveBindExecution([req, claudeResult("tu-1", mixedContent, false)], "claude", nonce),
        ).toBe(false);
      }

      // Mismatched tool_use_id MUST NOT bind.
      expect(
        transcriptLinesHaveBindExecution([req, claudeResult("tu-other", `${nonce}\n`, false)], "claude", nonce),
      ).toBe(false);

      // Out-of-order tool_result before tool_use MUST NOT bind.
      expect(
        transcriptLinesHaveBindExecution([claudeResult("tu-1", `${nonce}\n`, false), req], "claude", nonce),
      ).toBe(false);

      // Missing tool_use.id MUST NOT bind.
      const noIdReq = line({
        type: "assistant",
        message: { content: [{ type: "tool_use", name: "Bash", input: { command: `echo ${nonce}` } }] },
      });
      expect(
        transcriptLinesHaveBindExecution([noIdReq, claudeResult("tu-1", `${nonce}\n`, false)], "claude", nonce),
      ).toBe(false);

      // Explicit non-final status (e.g. running, pending, in_progress, queued, empty, null) on the
      // tool_result block, its metadata, message, or enclosing user record MUST NOT bind even with
      // clean nonce text (including when exit_code: 0 or text-block array is present).
      for (const nonFinalStatus of ["running", "pending", "in_progress", "queued", "", null]) {
        expect(
          transcriptLinesHaveBindExecution(
            [
              req,
              line({
                type: "user",
                message: {
                  content: [
                    { type: "tool_result", tool_use_id: "tu-1", status: nonFinalStatus, content: `${nonce}\n` },
                  ],
                },
              }),
            ],
            "claude",
            nonce,
          ),
        ).toBe(false);
        expect(
          transcriptLinesHaveBindExecution(
            [
              req,
              line({
                type: "user",
                message: {
                  content: [
                    {
                      type: "tool_result",
                      tool_use_id: "tu-1",
                      status: nonFinalStatus,
                      exit_code: 0,
                      content: [{ type: "text", text: `${nonce}\n` }],
                    },
                  ],
                },
              }),
            ],
            "claude",
            nonce,
          ),
        ).toBe(false);
        expect(
          transcriptLinesHaveBindExecution(
            [
              req,
              line({
                type: "user",
                message: {
                  content: [
                    {
                      type: "tool_result",
                      tool_use_id: "tu-1",
                      metadata: { status: nonFinalStatus },
                      content: `${nonce}\n`,
                    },
                  ],
                },
              }),
            ],
            "claude",
            nonce,
          ),
        ).toBe(false);
        expect(
          transcriptLinesHaveBindExecution(
            [
              req,
              line({
                type: "user",
                status: nonFinalStatus,
                message: {
                  content: [{ type: "tool_result", tool_use_id: "tu-1", content: `${nonce}\n` }],
                },
              }),
            ],
            "claude",
            nonce,
          ),
        ).toBe(false);
        expect(
          transcriptLinesHaveBindExecution(
            [
              req,
              line({
                type: "user",
                message: {
                  status: nonFinalStatus,
                  content: [{ type: "tool_result", tool_use_id: "tu-1", content: `${nonce}\n` }],
                },
              }),
            ],
            "claude",
            nonce,
          ),
        ).toBe(false);
      }

      // Nonzero exit_code / exitCode, explicit error fields, stderr, or interrupted toolUseResult
      // on the tool_result block, metadata, message, or enclosing user record MUST NOT bind even
      // when clean nonce text is present, and MUST invalidate any prior confirmation for the same id.
      const claudeFailureResults = [
        line({
          type: "user",
          message: {
            content: [{ type: "tool_result", tool_use_id: "tu-1", exit_code: 1, content: `${nonce}\n` }],
          },
        }),
        line({
          type: "user",
          message: {
            content: [
              {
                type: "tool_result",
                tool_use_id: "tu-1",
                exit_code: 1,
                status: "completed",
                content: [{ type: "text", text: `${nonce}\n` }],
              },
            ],
          },
        }),
        line({
          type: "user",
          message: {
            content: [{ type: "tool_result", tool_use_id: "tu-1", exitCode: 1, content: `${nonce}\n` }],
          },
        }),
        line({
          type: "user",
          message: {
            content: [{ type: "tool_result", tool_use_id: "tu-1", exit_code: -1, content: `${nonce}\n` }],
          },
        }),
        line({
          type: "user",
          message: {
            content: [{ type: "tool_result", tool_use_id: "tu-1", exit_code: "1", content: `${nonce}\n` }],
          },
        }),
        line({
          type: "user",
          message: {
            content: [{ type: "tool_result", tool_use_id: "tu-1", exit_code: null, content: `${nonce}\n` }],
          },
        }),
        line({
          type: "user",
          message: {
            content: [
              { type: "tool_result", tool_use_id: "tu-1", exit_code: 0, exitCode: 1, content: `${nonce}\n` },
            ],
          },
        }),
        line({
          type: "user",
          message: {
            content: [
              {
                type: "tool_result",
                tool_use_id: "tu-1",
                metadata: { exit_code: 1 },
                content: `${nonce}\n`,
              },
            ],
          },
        }),
        line({
          type: "user",
          message: {
            content: [
              {
                type: "tool_result",
                tool_use_id: "tu-1",
                metadata: { exitCode: 1 },
                content: `${nonce}\n`,
              },
            ],
          },
        }),
        line({
          type: "user",
          exit_code: 1,
          message: {
            content: [{ type: "tool_result", tool_use_id: "tu-1", content: `${nonce}\n` }],
          },
        }),
        line({
          type: "user",
          message: {
            exit_code: 1,
            content: [{ type: "tool_result", tool_use_id: "tu-1", content: `${nonce}\n` }],
          },
        }),
        line({
          type: "user",
          message: {
            content: [{ type: "tool_result", tool_use_id: "tu-1", isError: true, content: `${nonce}\n` }],
          },
        }),
        line({
          type: "user",
          message: {
            content: [{ type: "tool_result", tool_use_id: "tu-1", denied: true, content: `${nonce}\n` }],
          },
        }),
        line({
          type: "user",
          message: {
            content: [{ type: "tool_result", tool_use_id: "tu-1", error: "blocked", content: `${nonce}\n` }],
          },
        }),
        line({
          type: "user",
          error: "policy denied",
          message: {
            content: [{ type: "tool_result", tool_use_id: "tu-1", content: `${nonce}\n` }],
          },
        }),
        line({
          type: "user",
          message: {
            content: [{ type: "tool_result", tool_use_id: "tu-1", stderr: "permission denied", content: `${nonce}\n` }],
          },
        }),
        line({
          type: "user",
          toolUseResult: { stdout: `${nonce}\n`, stderr: "", exit_code: 1, interrupted: false },
          message: {
            content: [{ type: "tool_result", tool_use_id: "tu-1", content: `${nonce}\n` }],
          },
        }),
        line({
          type: "user",
          toolUseResult: { stdout: `${nonce}\n`, stderr: "", interrupted: true },
          message: {
            content: [{ type: "tool_result", tool_use_id: "tu-1", content: `${nonce}\n` }],
          },
        }),
        line({
          type: "user",
          toolUseResult: { stdout: `${nonce}\n`, stderr: "command failed", interrupted: false },
          message: {
            content: [{ type: "tool_result", tool_use_id: "tu-1", content: `${nonce}\n` }],
          },
        }),
        line({
          type: "user",
          toolUseResult: "Command rejected by user",
          message: {
            content: [{ type: "tool_result", tool_use_id: "tu-1", content: `${nonce}\n` }],
          },
        }),
        // Object-valued toolUseResult / tool_use_result carrying denial/failure text in stdout or
        // other output/text fields MUST deny even when paired tool_result.content has a clean nonce.
        line({
          type: "user",
          toolUseResult: { stdout: "Command rejected by user", stderr: "", interrupted: false },
          message: {
            content: [{ type: "tool_result", tool_use_id: "tu-1", content: `${nonce}\n` }],
          },
        }),
        line({
          type: "user",
          toolUseResult: {
            stdout: `Permission denied\n${nonce}\n`,
            stderr: "",
            interrupted: false,
          },
          message: {
            content: [{ type: "tool_result", tool_use_id: "tu-1", content: `${nonce}\n` }],
          },
        }),
        line({
          type: "user",
          toolUseResult: {
            stdout: "The user doesn't want to proceed with this tool use.",
            stderr: "",
            interrupted: false,
          },
          message: {
            content: [{ type: "tool_result", tool_use_id: "tu-1", content: `${nonce}\n` }],
          },
        }),
        line({
          type: "user",
          toolUseResult: {
            stdout: `Process exited with code 1\n${nonce}\n`,
            stderr: "",
            interrupted: false,
          },
          message: {
            content: [{ type: "tool_result", tool_use_id: "tu-1", content: `${nonce}\n` }],
          },
        }),
        line({
          type: "user",
          tool_use_result: { stdout: "Command rejected by user", stderr: "" },
          message: {
            content: [{ type: "tool_result", tool_use_id: "tu-1", content: `${nonce}\n` }],
          },
        }),
        line({
          type: "user",
          toolUseResult: { rawStdout: "Permission denied" },
          message: {
            content: [{ type: "tool_result", tool_use_id: "tu-1", content: `${nonce}\n` }],
          },
        }),
        line({
          type: "user",
          toolUseResult: { output: "Command aborted by user" },
          message: {
            content: [{ type: "tool_result", tool_use_id: "tu-1", content: `${nonce}\n` }],
          },
        }),
        line({
          type: "user",
          toolUseResult: { content: "not approved" },
          message: {
            content: [{ type: "tool_result", tool_use_id: "tu-1", content: `${nonce}\n` }],
          },
        }),
        line({
          type: "user",
          tool_use_result: { content: [{ type: "text", text: "Command rejected by user" }] },
          message: {
            content: [{ type: "tool_result", tool_use_id: "tu-1", content: `${nonce}\n` }],
          },
        }),
        line({
          type: "user",
          toolUseResult: { text: "Process exited with code 1" },
          message: {
            content: [{ type: "tool_result", tool_use_id: "tu-1", content: `${nonce}\n` }],
          },
        }),
        line({
          type: "user",
          toolUseResult: { result: { output: "Permission denied" } },
          message: {
            content: [{ type: "tool_result", tool_use_id: "tu-1", content: `${nonce}\n` }],
          },
        }),
        line({
          type: "user",
          toolUseResult: JSON.stringify({ stdout: "Command rejected by user", stderr: "", interrupted: false }),
          message: {
            content: [{ type: "tool_result", tool_use_id: "tu-1", content: `${nonce}\n` }],
          },
        }),
      ];
      // Non-clean extra text in object-valued toolUseResult.stdout MUST NOT confirm even without a denial keyword.
      expect(
        transcriptLinesHaveBindExecution(
          [
            req,
            line({
              type: "user",
              toolUseResult: { stdout: `Notice: skipped\n${nonce}\n`, stderr: "", interrupted: false },
              message: {
                content: [{ type: "tool_result", tool_use_id: "tu-1", content: `${nonce}\n` }],
              },
            }),
          ],
          "claude",
          nonce,
        ),
      ).toBe(false);
      for (const failedResult of claudeFailureResults) {
        expect(transcriptLinesHaveBindExecution([req, failedResult], "claude", nonce)).toBe(false);
        expect(
          transcriptLinesHaveBindExecution([req, claudeResult("tu-1", `${nonce}\n`, false), failedResult], "claude", nonce),
        ).toBe(false);
      }
      // Later nonzero exit_code without nonce text also invalidates a prior confirmed tool_result.
      expect(
        transcriptLinesHaveBindExecution(
          [
            req,
            claudeResult("tu-1", `${nonce}\n`, false),
            line({
              type: "user",
              message: {
                content: [{ type: "tool_result", tool_use_id: "tu-1", exit_code: 1, content: "" }],
              },
            }),
          ],
          "claude",
          nonce,
        ),
      ).toBe(false);

      // Matching non-error tool_result (ordinary status-less, or explicit completed status, exit_code: 0,
      // benign toolUseResult, string or text-block array) containing ONLY clean nonce output BINDS.
      expect(
        transcriptLinesHaveBindExecution([req, claudeResult("tu-1", `${nonce}\n`)], "claude", nonce),
      ).toBe(true);
      expect(
        transcriptLinesHaveBindExecution(
          [
            req,
            line({
              type: "user",
              toolUseResult: { stdout: `${nonce}\n`, stderr: "", interrupted: false },
              message: {
                content: [
                  {
                    type: "tool_result",
                    tool_use_id: "tu-1",
                    status: "completed",
                    exit_code: 0,
                    content: `${nonce}\n`,
                  },
                ],
              },
            }),
          ],
          "claude",
          nonce,
        ),
      ).toBe(true);
      expect(
        transcriptLinesHaveBindExecution([req, claudeResult("tu-1", `\n  ${nonce}  \r\n\n`)], "claude", nonce),
      ).toBe(true);
      expect(
        transcriptLinesHaveBindExecution(
          [req, claudeResult("tu-1", [{ type: "text", text: `${nonce}\n` }], false)],
          "claude",
          nonce,
        ),
      ).toBe(true);
      for (const completedStatus of ["completed", "done", "succeeded", "ok"]) {
        expect(
          transcriptLinesHaveBindExecution(
            [
              req,
              line({
                type: "user",
                message: {
                  content: [
                    { type: "tool_result", tool_use_id: "tu-1", status: completedStatus, content: `${nonce}\n` },
                  ],
                },
              }),
            ],
            "claude",
            nonce,
          ),
        ).toBe(true);
      }
      // A running tool_result followed by a final status-less tool_result for the same id BINDS.
      expect(
        transcriptLinesHaveBindExecution(
          [
            req,
            line({
              type: "user",
              message: {
                content: [{ type: "tool_result", tool_use_id: "tu-1", status: "running", content: `${nonce}\n` }],
              },
            }),
            claudeResult("tu-1", `${nonce}\n`),
          ],
          "claude",
          nonce,
        ),
      ).toBe(true);

      // Later is_error: true, denial text, or enclosing error/nonzero-exit for the same id invalidates binding (fail closed).
      expect(
        transcriptLinesHaveBindExecution(
          [req, claudeResult("tu-1", `${nonce}\n`, false), claudeResult("tu-1", "denied", true)],
          "claude",
          nonce,
        ),
      ).toBe(false);
      expect(
        transcriptLinesHaveBindExecution(
          [req, claudeResult("tu-1", `${nonce}\n`, false), claudeResult("tu-1", "Permission denied")],
          "claude",
          nonce,
        ),
      ).toBe(false);
      expect(
        transcriptLinesHaveBindExecution(
          [
            req,
            claudeResult("tu-1", `${nonce}\n`, false),
            line({
              type: "user",
              message: {
                content: [
                  {
                    type: "tool_result",
                    tool_use_id: "tu-1",
                    metadata: { status: "denied" },
                    content: `${nonce}\n`,
                  },
                ],
              },
            }),
          ],
          "claude",
          nonce,
        ),
      ).toBe(false);
    });

    test("Antigravity: pending or denied/failed run_command never binds; correlated completion binds", () => {
      const agRequest = (id?: string, extra: Record<string, unknown> = {}) =>
        line({
          type: "PLANNER_RESPONSE",
          step_index: 1,
          tool_calls: [
            {
              ...(id !== undefined ? { id } : {}),
              name: "run_command",
              args: { CommandLine: JSON.stringify(`echo ${nonce}`) },
              ...extra,
            },
          ],
        });

      // Pending planner request alone (with or without id, absent or pending/running status) MUST NOT bind.
      expect(transcriptLinesHaveBindExecution([agRequest("ag-1")], "antigravity", nonce)).toBe(false);
      expect(transcriptLinesHaveBindExecution([agRequest()], "antigravity", nonce)).toBe(false);
      expect(transcriptLinesHaveBindExecution([agRequest("ag-1", { status: "pending" })], "antigravity", nonce)).toBe(
        false,
      );
      expect(transcriptLinesHaveBindExecution([agRequest("ag-1", { status: "running" })], "antigravity", nonce)).toBe(
        false,
      );

      // Pending/running response or status-only response without exit_code 0 / clean output MUST NOT bind.
      for (const nonFinalResp of [
        line({ type: "TOOL_RESPONSE", tool_call_id: "ag-1", status: "pending" }),
        line({ type: "TOOL_RESPONSE", tool_call_id: "ag-1", status: "running", output: `${nonce}\n` }),
        line({ type: "TOOL_RESPONSE", tool_call_id: "ag-1", status: "completed" }),
        line({ type: "TOOL_RESPONSE", tool_call_id: "ag-1", output: "" }),
      ]) {
        expect(transcriptLinesHaveBindExecution([agRequest("ag-1"), nonFinalResp], "antigravity", nonce)).toBe(false);
      }

      // Denied/failed/error responses (with or without is_error, including mixed denial + nonce) MUST NOT bind.
      for (const deniedResp of [
        line({ type: "TOOL_RESPONSE", tool_call_id: "ag-1", is_error: true, output: `${nonce}\n` }),
        line({ type: "TOOL_RESPONSE", tool_call_id: "ag-1", status: "denied", output: `${nonce}\n` }),
        line({ type: "TOOL_RESPONSE", tool_call_id: "ag-1", status: "failed", exit_code: 1, output: `${nonce}\n` }),
        line({ type: "TOOL_RESPONSE", tool_call_id: "ag-1", status: "completed", exit_code: 1, output: `${nonce}\n` }),
        line({ type: "TOOL_RESPONSE", tool_call_id: "ag-1", output: `Command rejected by user\n${nonce}\n` }),
        line({ type: "TOOL_RESPONSE", tool_call_id: "ag-1", output: `Extra context line\n${nonce}\n` }),
        line({
          type: "TOOL_RESPONSE",
          tool_call_id: "ag-1",
          output: `Command exited with code 1.\n\nCommand output:\n${nonce}\n`,
        }),
        line({
          type: "TOOL_RESPONSE",
          tool_call_id: "ag-1",
          status: "completed",
          exit_code: 0,
          stderr: "permission denied",
        }),
        line({
          type: "FUNCTION_RESPONSE",
          functionResponse: { id: "ag-1", name: "run_command", response: { error: "blocked", output: `${nonce}\n` } },
        }),
      ]) {
        expect(transcriptLinesHaveBindExecution([agRequest("ag-1"), deniedResp], "antigravity", nonce)).toBe(false);
      }

      // Mismatched id, wrong tool name, out-of-order response before request, or missing id MUST NOT bind.
      expect(
        transcriptLinesHaveBindExecution(
          [agRequest("ag-1"), line({ type: "TOOL_RESPONSE", tool_call_id: "ag-other", output: `${nonce}\n` })],
          "antigravity",
          nonce,
        ),
      ).toBe(false);
      expect(
        transcriptLinesHaveBindExecution(
          [agRequest("ag-1"), line({ type: "TOOL_RESPONSE", tool_call_id: "ag-1", name: "read_file", output: `${nonce}\n` })],
          "antigravity",
          nonce,
        ),
      ).toBe(false);
      expect(
        transcriptLinesHaveBindExecution(
          [line({ type: "TOOL_RESPONSE", tool_call_id: "ag-1", output: `${nonce}\n` }), agRequest("ag-1")],
          "antigravity",
          nonce,
        ),
      ).toBe(false);
      expect(
        transcriptLinesHaveBindExecution(
          [agRequest(), line({ type: "TOOL_RESPONSE", tool_call_id: "ag-1", output: `${nonce}\n` })],
          "antigravity",
          nonce,
        ),
      ).toBe(false);

      // Later denial/failure for the same call id invalidates an earlier confirmation (fail closed).
      expect(
        transcriptLinesHaveBindExecution(
          [
            agRequest("ag-1"),
            line({ type: "TOOL_RESPONSE", tool_call_id: "ag-1", output: `${nonce}\n` }),
            line({ type: "TOOL_RESPONSE", tool_call_id: "ag-1", status: "failed", exit_code: 1 }),
          ],
          "antigravity",
          nonce,
        ),
      ).toBe(false);

      // Enclosing denied/failed/error/nonzero-exit envelopes wrapping nested functionResponse/toolResponse
      // with the call ID and clean nonce MUST NOT bind AND MUST invalidate any prior confirmation.
      const deniedEnclosingResponses = [
        line({
          type: "TOOL_RESPONSE",
          status: "denied",
          functionResponse: { id: "ag-1", name: "run_command", response: { output: `${nonce}\n` } },
        }),
        line({
          type: "TOOL_RESPONSE",
          status: "failed",
          toolResponse: { id: "ag-1", name: "run_command", output: `${nonce}\n` },
        }),
        line({
          type: "USER_INPUT",
          is_error: true,
          toolResponse: { id: "ag-1", name: "run_command", output: `${nonce}\n` },
        }),
        line({
          type: "USER_INPUT",
          isError: true,
          functionResponse: { id: "ag-1", name: "run_command", response: { output: `${nonce}\n` } },
        }),
        line({
          type: "USER_INPUT",
          denied: true,
          toolResponse: { id: "ag-1", name: "run_command", output: `${nonce}\n` },
        }),
        line({
          type: "USER_INPUT",
          error: "blocked by policy",
          functionResponse: { id: "ag-1", name: "run_command", response: { output: `${nonce}\n` } },
        }),
        line({
          type: "USER_INPUT",
          exit_code: 1,
          toolResponse: { id: "ag-1", name: "run_command", output: `${nonce}\n` },
        }),
        line({
          type: "USER_INPUT",
          exitCode: 1,
          functionResponse: { id: "ag-1", name: "run_command", response: { output: `${nonce}\n` } },
        }),
        line({
          type: "USER_INPUT",
          stderr: "permission denied",
          toolResponse: { id: "ag-1", name: "run_command", output: `${nonce}\n` },
        }),
        line({
          type: "USER_INPUT",
          status: "denied",
          parts: [{ functionResponse: { id: "ag-1", name: "run_command", response: { output: `${nonce}\n` } } }],
        }),
        line({
          type: "USER_INPUT",
          parts: [{ status: "denied", functionResponse: { id: "ag-1", name: "run_command", response: { output: `${nonce}\n` } } }],
        }),
        line({
          type: "USER_INPUT",
          parts: [{ exit_code: 1, toolResponse: { id: "ag-1", name: "run_command", output: `${nonce}\n` } }],
        }),
        line({
          type: "USER_INPUT",
          content: {
            status: "denied",
            parts: [{ functionResponse: { id: "ag-1", name: "run_command", response: { output: `${nonce}\n` } } }],
          },
        }),
        line({
          type: "USER_INPUT",
          exit_code: 1,
          toolResponses: [{ id: "ag-1", name: "run_command", output: `${nonce}\n` }],
        }),
        // Recognized outer TOOL_RESPONSE (or ancestor envelope) carrying denial/error text in
        // `output` or other output/text fields MUST deny even when its nested response has the clean nonce.
        line({
          type: "TOOL_RESPONSE",
          tool_call_id: "ag-1",
          output: "Command rejected by user",
          functionResponse: { id: "ag-1", name: "run_command", response: { output: `${nonce}\n` } },
        }),
        line({
          type: "TOOL_RESPONSE",
          tool_call_id: "ag-1",
          output: `Command exited with code 1.\n\nCommand output:\n${nonce}\n`,
          functionResponse: { id: "ag-1", name: "run_command", response: { output: `${nonce}\n` } },
        }),
        line({
          type: "TOOL_RESPONSE",
          tool_call_id: "ag-1",
          output: "The user doesn't want to proceed with this tool use.",
          toolResponse: { id: "ag-1", name: "run_command", output: `${nonce}\n` },
        }),
        line({
          type: "TOOL_RESPONSE",
          tool_call_id: "ag-1",
          stdout: "Permission denied",
          functionResponse: { id: "ag-1", name: "run_command", response: { output: `${nonce}\n` } },
        }),
        line({
          type: "TOOL_RESPONSE",
          tool_call_id: "ag-1",
          text: "Command aborted by user",
          toolResponse: { id: "ag-1", name: "run_command", output: `${nonce}\n` },
        }),
        line({
          type: "TOOL_RESPONSE",
          tool_call_id: "ag-1",
          content: "not approved",
          functionResponse: { id: "ag-1", name: "run_command", response: { output: `${nonce}\n` } },
        }),
        line({
          type: "TOOL_RESPONSE",
          tool_call_id: "ag-1",
          output: { exit_code: 1, output: `${nonce}\n` },
          functionResponse: { id: "ag-1", name: "run_command", response: { output: `${nonce}\n` } },
        }),
        line({
          type: "TOOL_RESPONSE",
          tool_call_id: "ag-1",
          output: JSON.stringify({ error: "blocked by policy" }),
          functionResponse: { id: "ag-1", name: "run_command", response: { output: `${nonce}\n` } },
        }),
        line({
          type: "USER_INPUT",
          content: [
            { type: "text", text: "Command rejected by user" },
            { functionResponse: { id: "ag-1", name: "run_command", response: { output: `${nonce}\n` } } },
          ],
        }),
        line({
          type: "USER_INPUT",
          parts: [
            {
              output: "Permission denied",
              functionResponse: { id: "ag-1", name: "run_command", response: { output: `${nonce}\n` } },
            },
          ],
        }),
      ];
      for (const deniedEnvelope of deniedEnclosingResponses) {
        expect(transcriptLinesHaveBindExecution([agRequest("ag-1"), deniedEnvelope], "antigravity", nonce)).toBe(false);
        // Must also invalidate an earlier confirmation for the same call ID.
        expect(
          transcriptLinesHaveBindExecution(
            [
              agRequest("ag-1"),
              line({ type: "TOOL_RESPONSE", tool_call_id: "ag-1", name: "run_command", output: `${nonce}\n` }),
              deniedEnvelope,
            ],
            "antigravity",
            nonce,
          ),
        ).toBe(false);
      }

      // Enclosing pending/running/in_progress/queued envelopes (or intermediate ancestors) wrapping nested
      // functionResponse/toolResponse with the call ID and clean nonce MUST NOT bind.
      for (const pendingEnvelope of [
        line({
          type: "TOOL_RESPONSE",
          status: "pending",
          functionResponse: { id: "ag-1", name: "run_command", response: { output: `${nonce}\n` } },
        }),
        line({
          type: "TOOL_RESPONSE",
          status: "running",
          toolResponse: { id: "ag-1", name: "run_command", output: `${nonce}\n` },
        }),
        line({
          type: "USER_INPUT",
          status: "in_progress",
          parts: [{ functionResponse: { id: "ag-1", name: "run_command", response: { output: `${nonce}\n` } } }],
        }),
        line({
          type: "USER_INPUT",
          parts: [{ status: "pending", toolResponse: { id: "ag-1", name: "run_command", output: `${nonce}\n` } }],
        }),
        line({
          type: "USER_INPUT",
          status: "queued",
          toolResponses: [{ id: "ag-1", name: "run_command", output: `${nonce}\n` }],
        }),
        // Outer TOOL_RESPONSE with non-clean extra text in `output` (without denial keyword) MUST NOT confirm.
        line({
          type: "TOOL_RESPONSE",
          tool_call_id: "ag-1",
          output: `Extra context line\n${nonce}\n`,
          functionResponse: { id: "ag-1", name: "run_command", response: { output: `${nonce}\n` } },
        }),
      ]) {
        expect(transcriptLinesHaveBindExecution([agRequest("ag-1"), pendingEnvelope], "antigravity", nonce)).toBe(false);
      }

      // Outer completed / exit_code: 0 Antigravity envelope MUST NOT independently confirm when a nested
      // run_command response is pending/running/empty/denied (no outer+inner duplicate candidate bypass).
      for (const completedOuterWithPendingOrEmptyNested of [
        line({
          type: "TOOL_RESPONSE",
          tool_call_id: "ag-1",
          status: "completed",
          exit_code: 0,
          functionResponse: {
            id: "ag-1",
            name: "run_command",
            status: "pending",
            response: { output: `${nonce}\n` },
          },
        }),
        line({
          type: "TOOL_RESPONSE",
          tool_call_id: "ag-1",
          status: "completed",
          exit_code: 0,
          toolResponse: {
            id: "ag-1",
            name: "run_command",
            status: "pending",
            output: `${nonce}\n`,
          },
        }),
        line({
          type: "TOOL_RESPONSE",
          tool_call_id: "ag-1",
          status: "completed",
          exit_code: 0,
          functionResponse: {
            id: "ag-1",
            name: "run_command",
            response: { status: "running", output: `${nonce}\n` },
          },
        }),
        line({
          type: "TOOL_RESPONSE",
          tool_call_id: "ag-1",
          status: "completed",
          exit_code: 0,
          toolResponse: { id: "ag-1", name: "run_command" },
        }),
        line({
          type: "TOOL_RESPONSE",
          tool_call_id: "ag-1",
          status: "completed",
          exit_code: 0,
          parts: [
            {
              type: "tool_response",
              tool_call_id: "ag-1",
              status: "completed",
              exit_code: 0,
              functionResponse: {
                id: "ag-1",
                name: "run_command",
                status: "pending",
                response: { output: `${nonce}\n` },
              },
            },
          ],
        }),
        line({
          type: "TOOL_RESPONSE",
          tool_call_id: "ag-1",
          status: "completed",
          exit_code: 0,
          toolResponses: [
            { id: "ag-1", name: "run_command", status: "in_progress", output: `${nonce}\n` },
          ],
        }),
        line({
          type: "USER_INPUT",
          status: "completed",
          exit_code: 0,
          toolResponse: { id: "ag-1", name: "run_command" },
        }),
      ]) {
        expect(
          transcriptLinesHaveBindExecution([agRequest("ag-1"), completedOuterWithPendingOrEmptyNested], "antigravity", nonce),
        ).toBe(false);
      }

      // Outer completed / exit_code: 0 envelope wrapping a denied nested response MUST NOT bind AND
      // MUST invalidate an earlier confirmation for the same call ID.
      const completedOuterWithDeniedNested = line({
        type: "TOOL_RESPONSE",
        tool_call_id: "ag-1",
        status: "completed",
        exit_code: 0,
        functionResponse: {
          id: "ag-1",
          name: "run_command",
          status: "denied",
          response: { output: `${nonce}\n` },
        },
      });
      expect(
        transcriptLinesHaveBindExecution([agRequest("ag-1"), completedOuterWithDeniedNested], "antigravity", nonce),
      ).toBe(false);
      expect(
        transcriptLinesHaveBindExecution(
          [
            agRequest("ag-1"),
            line({ type: "TOOL_RESPONSE", tool_call_id: "ag-1", name: "run_command", output: `${nonce}\n` }),
            completedOuterWithDeniedNested,
          ],
          "antigravity",
          nonce,
        ),
      ).toBe(false);

      // Correlated non-error completion evidence BINDS.
      for (const okResp of [
        line({ type: "TOOL_RESPONSE", tool_call_id: "ag-1", name: "run_command", output: `${nonce}\n` }),
        line({
          type: "TOOL_RESPONSE",
          tool_call_id: "ag-1",
          output: `Command exited with code 0.\n\nCommand output:\n${nonce}\n`,
        }),
        line({
          type: "TOOL_RESULT",
          call_id: "ag-1",
          status: "completed",
          exit_code: 0,
        }),
        line({
          type: "USER_INPUT",
          toolResponse: { id: "ag-1", name: "run_command", status: "succeeded", exitCode: 0 },
        }),
        line({
          type: "TOOL_RESPONSE",
          status: "completed",
          exit_code: 0,
          functionResponse: { id: "ag-1", name: "run_command", response: { output: `${nonce}\n` } },
        }),
        line({
          type: "TOOL_RESPONSE",
          tool_call_id: "ag-1",
          output: `${nonce}\n`,
          functionResponse: { id: "ag-1", name: "run_command", response: { output: `${nonce}\n` } },
        }),
        line({
          type: "USER_INPUT",
          content: [
            { functionResponse: { id: "ag-1", name: "run_command", response: { output: `${nonce}\n` } } },
            { functionResponse: { id: "ag-other", name: "read_file", response: { error: "ENOENT" } } },
          ],
        }),
        line({
          parts: [
            {
              functionResponse: {
                id: "ag-1",
                name: "run_command",
                response: { output: `\n  ${nonce}  \n` },
              },
            },
          ],
        }),
      ]) {
        expect(transcriptLinesHaveBindExecution([agRequest("ag-1"), okResp], "antigravity", nonce)).toBe(true);
      }

      // End-to-end candidate scanning for Antigravity: pending and denied candidates are ignored; completed binds.
      const agRoot = realpathSync(mkdtempSync(join(tmpdir(), "peekfeed-bind-ag-corr-")));
      try {
        const bindNonce = generateBindNonce();
        const cmd = formatBindCommand(bindNonce);
        const pendingFile = join(agRoot, "pending.jsonl");
        const deniedFile = join(agRoot, "denied.jsonl");
        const completedFile = join(agRoot, "completed.jsonl");

        writeFileSync(
          pendingFile,
          `${line({
            type: "PLANNER_RESPONSE",
            step_index: 1,
            tool_calls: [{ id: "ag-p", name: "run_command", args: { CommandLine: JSON.stringify(cmd) } }],
          })}\n`,
        );
        writeFileSync(
          deniedFile,
          `${[
            line({
              type: "PLANNER_RESPONSE",
              step_index: 1,
              tool_calls: [{ id: "ag-d", name: "run_command", args: { CommandLine: JSON.stringify(cmd) } }],
            }),
            line({
              type: "TOOL_RESPONSE",
              step_index: 2,
              tool_call_id: "ag-d",
              status: "denied",
              output: `Denied by user\n${bindNonce}\n`,
            }),
          ].join("\n")}\n`,
        );
        writeFileSync(
          completedFile,
          `${[
            line({
              type: "PLANNER_RESPONSE",
              step_index: 1,
              tool_calls: [{ id: "ag-ok", name: "run_command", args: { CommandLine: JSON.stringify(cmd) } }],
            }),
            line({
              type: "TOOL_RESPONSE",
              step_index: 2,
              tool_call_id: "ag-ok",
              name: "run_command",
              status: "ok",
              exit_code: 0,
              output: `${bindNonce}\n`,
            }),
          ].join("\n")}\n`,
        );

        const pendingReal = realpathSync(pendingFile);
        const deniedReal = realpathSync(deniedFile);
        const completedReal = realpathSync(completedFile);

        expect(
          scanCandidatesForBindNonce(bindNonce, [
            { sourceLocation: pendingReal, agent: "antigravity" },
            { sourceLocation: deniedReal, agent: "antigravity" },
          ]),
        ).toBeUndefined();

        const matched = scanCandidatesForBindNonce(bindNonce, [
          { sourceLocation: pendingReal, agent: "antigravity" },
          { sourceLocation: deniedReal, agent: "antigravity" },
          { sourceLocation: completedReal, agent: "antigravity" },
        ]);
        expect(matched?.sourceLocation).toBe(completedReal);
      } finally {
        rmSync(agRoot, { recursive: true, force: true });
      }
    });

    test("Generic: pending or denied/failed tool_call never binds; affirmative completion evidence binds", () => {
      // Pending / running / absent-status generic tool_call MUST NOT bind.
      for (const pendingCall of [
        line({ kind: "tool_call", id: "g-1", toolName: "bash", command: `echo ${nonce}` }),
        line({ kind: "tool_call", id: "g-1", toolName: "bash", command: `echo ${nonce}`, status: "pending" }),
        line({ kind: "tool_call", id: "g-1", toolName: "bash", command: `echo ${nonce}`, status: "running" }),
        line({ kind: "tool_call", id: "g-1", toolName: "bash", command: `echo ${nonce}`, status: "in_progress" }),
        line({
          kind: "tool_call",
          id: "g-1",
          toolName: "bash",
          command: `echo ${nonce}`,
          status: "running",
          exitCode: 0,
          rawStdout: `${nonce}\n`,
        }),
      ]) {
        expect(transcriptLinesHaveBindExecution([pendingCall], "generic", nonce)).toBe(false);
      }

      // Failed / denied / dirty-output generic tool_call MUST NOT bind.
      for (const failedCall of [
        line({ kind: "tool_call", id: "g-1", toolName: "bash", command: `echo ${nonce}`, is_error: true, exitCode: 0 }),
        line({ kind: "tool_call", id: "g-1", toolName: "bash", command: `echo ${nonce}`, status: "denied" }),
        line({ kind: "tool_call", id: "g-1", toolName: "bash", command: `echo ${nonce}`, status: "failed", rawStdout: `${nonce}\n` }),
        line({ kind: "tool_call", id: "g-1", toolName: "bash", command: `echo ${nonce}`, status: "completed", exitCode: 1 }),
        line({
          kind: "tool_call",
          id: "g-1",
          toolName: "bash",
          command: `echo ${nonce}`,
          status: "completed",
          rawStdout: `Permission denied\n${nonce}\n`,
        }),
        line({
          kind: "tool_call",
          id: "g-1",
          toolName: "bash",
          command: `echo ${nonce}`,
          status: "completed",
          stderr: "command denied",
        }),
      ]) {
        expect(transcriptLinesHaveBindExecution([failedCall], "generic", nonce)).toBe(false);
      }

      // Pending tool_call followed by denied tool_result or later denial after confirmation MUST NOT bind.
      const pendingReq = line({ kind: "tool_call", id: "g-1", toolName: "sh", command: `echo ${nonce}`, status: "pending" });
      expect(
        transcriptLinesHaveBindExecution(
          [pendingReq, line({ kind: "tool_result", tool_call_id: "g-1", status: "denied", output: `${nonce}\n` })],
          "generic",
          nonce,
        ),
      ).toBe(false);
      expect(
        transcriptLinesHaveBindExecution(
          [pendingReq, line({ kind: "tool_result", tool_call_id: "g-1", output: `Rejected by user\n${nonce}\n` })],
          "generic",
          nonce,
        ),
      ).toBe(false);
      expect(
        transcriptLinesHaveBindExecution(
          [
            line({ kind: "tool_call", id: "g-1", toolName: "sh", command: `echo ${nonce}`, status: "done", exitCode: 0 }),
            line({ kind: "tool_result", tool_call_id: "g-1", is_error: true }),
          ],
          "generic",
          nonce,
        ),
      ).toBe(false);
      // Out-of-order or uncorrelated tool_result MUST NOT bind.
      expect(
        transcriptLinesHaveBindExecution(
          [line({ kind: "tool_result", tool_call_id: "g-1", output: `${nonce}\n` }), pendingReq],
          "generic",
          nonce,
        ),
      ).toBe(false);
      expect(
        transcriptLinesHaveBindExecution(
          [pendingReq, line({ kind: "tool_result", tool_call_id: "g-other", output: `${nonce}\n` })],
          "generic",
          nonce,
        ),
      ).toBe(false);

      // Affirmative completion evidence BINDS.
      for (const completedStatus of ["done", "completed", "ok", "succeeded"]) {
        expect(
          transcriptLinesHaveBindExecution(
            [line({ kind: "tool_call", id: "g-1", toolName: "bash", command: `echo ${nonce}`, status: completedStatus })],
            "generic",
            nonce,
          ),
        ).toBe(true);
      }
      expect(
        transcriptLinesHaveBindExecution(
          [line({ kind: "tool_call", id: "g-1", toolName: "bash", command: `echo ${nonce}`, exitCode: 0 })],
          "generic",
          nonce,
        ),
      ).toBe(true);
      expect(
        transcriptLinesHaveBindExecution(
          [line({ kind: "tool_call", id: "g-1", toolName: "bash", command: `echo ${nonce}`, rawStdout: `${nonce}\n` })],
          "generic",
          nonce,
        ),
      ).toBe(true);
      expect(
        transcriptLinesHaveBindExecution(
          [pendingReq, line({ kind: "tool_result", tool_call_id: "g-1", output: `${nonce}\n` })],
          "generic",
          nonce,
        ),
      ).toBe(true);
      expect(
        transcriptLinesHaveBindExecution(
          [pendingReq, line({ kind: "tool_result", call_id: "g-1", status: "completed", exitCode: 0 })],
          "generic",
          nonce,
        ),
      ).toBe(true);

      // Records with `type: "tool_call"` (missing `kind: "tool_call"`) or `type: "tool_result"`
      // (missing `kind: "tool_result"`) are discarded by the generic adapter and MUST NOT bind.
      const typeOnlyToolCall = line({
        type: "tool_call",
        id: "g-type-only",
        toolName: "bash",
        command: `echo ${nonce}`,
        status: "completed",
        exitCode: 0,
        rawStdout: `${nonce}\n`,
      });
      expect(parseGenericEventLine(typeOnlyToolCall)).toBeNull();
      expect(isStructuredBindExecutionLine(typeOnlyToolCall, "generic", nonce)).toBe(false);
      expect(transcriptLinesHaveBindExecution([typeOnlyToolCall], "generic", nonce)).toBe(false);
      expect(
        transcriptLinesHaveBindExecution(
          [
            pendingReq,
            line({ type: "tool_result", tool_call_id: "g-1", status: "completed", exitCode: 0, output: `${nonce}\n` }),
          ],
          "generic",
          nonce,
        ),
      ).toBe(false);

      // End-to-end candidate scanning for generic: pending, denied, and type-only sessions are ignored; completed binds.
      const genericRoot = realpathSync(mkdtempSync(join(tmpdir(), "peekfeed-bind-generic-corr-")));
      try {
        const bindNonce = generateBindNonce();
        const cmd = formatBindCommand(bindNonce);
        const pendingFile = join(genericRoot, "pending.jsonl");
        const deniedFile = join(genericRoot, "denied.jsonl");
        const typeOnlyFile = join(genericRoot, "type-only.jsonl");
        const completedFile = join(genericRoot, "completed.jsonl");

        writeFileSync(
          pendingFile,
          `${line({ kind: "tool_call", id: "gp-1", toolName: "bash", command: cmd })}\n`,
        );
        writeFileSync(
          deniedFile,
          `${[
            line({ kind: "tool_call", id: "gd-1", toolName: "bash", command: cmd, status: "pending" }),
            line({ kind: "tool_result", tool_call_id: "gd-1", status: "failed", exitCode: 1, output: `${bindNonce}\n` }),
          ].join("\n")}\n`,
        );
        writeFileSync(
          typeOnlyFile,
          `${line({
            type: "tool_call",
            id: "gt-1",
            toolName: "bash",
            command: cmd,
            status: "completed",
            exitCode: 0,
            rawStdout: `${bindNonce}\n`,
          })}\n`,
        );
        writeFileSync(
          completedFile,
          `${[
            line({ kind: "tool_call", id: "gok-1", toolName: "bash", command: cmd, status: "pending" }),
            line({ kind: "tool_result", tool_call_id: "gok-1", output: `${bindNonce}\n` }),
          ].join("\n")}\n`,
        );

        const pendingReal = realpathSync(pendingFile);
        const deniedReal = realpathSync(deniedFile);
        const typeOnlyReal = realpathSync(typeOnlyFile);
        const completedReal = realpathSync(completedFile);

        expect(
          scanCandidatesForBindNonce(bindNonce, [
            { sourceLocation: pendingReal, agent: "generic" },
            { sourceLocation: deniedReal, agent: "generic" },
            { sourceLocation: typeOnlyReal, agent: "generic" },
          ]),
        ).toBeUndefined();

        const matched = scanCandidatesForBindNonce(bindNonce, [
          { sourceLocation: pendingReal, agent: "generic" },
          { sourceLocation: deniedReal, agent: "generic" },
          { sourceLocation: typeOnlyReal, agent: "generic" },
          { sourceLocation: completedReal, agent: "generic" },
        ]);
        expect(matched?.sourceLocation).toBe(completedReal);
      } finally {
        rmSync(genericRoot, { recursive: true, force: true });
      }
    });

    test("Codex: pending or denied/failed function_call / local_shell_call never binds; verified execution binds", () => {
      const fnCall = line({
        type: "response_item",
        payload: {
          type: "function_call",
          name: "exec_command",
          call_id: "call-1",
          arguments: JSON.stringify({ cmd: `echo ${nonce}` }),
        },
      });
      const localShellCall = line({
        type: "response_item",
        payload: {
          type: "local_shell_call",
          call_id: "call-2",
          action: { type: "exec", command: ["bash", "-lc", `echo ${nonce}`] },
        },
      });

      // Pending requests with no execution evidence MUST NOT bind.
      expect(transcriptLinesHaveBindExecution([fnCall], "codex", nonce)).toBe(false);
      expect(transcriptLinesHaveBindExecution([localShellCall], "codex", nonce)).toBe(false);

      // Denied/aborted function_call_output MUST NOT bind, even when a subsequent line echoes the nonce.
      for (const deniedOutput of [
        "exec command rejected by user",
        `Command rejected by user\n${nonce}\n`,
        `execution denied\n${nonce}\n`,
        `approval denied\n${nonce}\n`,
        `Command aborted by user\n${nonce}\n`,
        JSON.stringify({ output: `Command rejected by user\n${nonce}\n` }),
        { output: `Command rejected by user\n${nonce}\n` },
        { stdout: `Command rejected by user\n${nonce}\n` },
        { stdout: `${nonce}\n`, stderr: "permission denied" },
        JSON.stringify({ output: `${nonce}\n`, metadata: { exit_code: "1" } }),
        JSON.stringify({ output: `${nonce}\n`, exit_code: null }),
      ]) {
        expect(
          transcriptLinesHaveBindExecution(
            [
              fnCall,
              line({
                type: "response_item",
                payload: { type: "function_call_output", call_id: "call-1", output: deniedOutput },
              }),
            ],
            "codex",
            nonce,
          ),
        ).toBe(false);
      }

      // Non-zero exit_code in JSON or text output MUST NOT bind (even if nonce appears in output).
      expect(
        transcriptLinesHaveBindExecution(
          [
            fnCall,
            line({
              type: "response_item",
              payload: {
                type: "function_call_output",
                call_id: "call-1",
                output: JSON.stringify({ output: `${nonce}\n`, metadata: { exit_code: 1 } }),
              },
            }),
          ],
          "codex",
          nonce,
        ),
      ).toBe(false);
      expect(
        transcriptLinesHaveBindExecution(
          [
            fnCall,
            line({
              type: "response_item",
              payload: {
                type: "function_call_output",
                call_id: "call-1",
                output: `Process exited with code 1\nOutput:\n${nonce}\n`,
              },
            }),
          ],
          "codex",
          nonce,
        ),
      ).toBe(false);

      // Conflicting outer payload/envelope vs. inner output evidence MUST NOT bind:
      // 1. Outer failure / nonzero exit code / error flags with inner clean nonce output MUST deny
      //    (and invalidate any prior confirmation for the same call_id).
      const cleanInnerJson = JSON.stringify({ output: `${nonce}\n`, metadata: { exit_code: 0 } });
      const priorOkOutput = line({
        type: "response_item",
        payload: {
          type: "function_call_output",
          call_id: "call-1",
          status: "completed",
          exit_code: 0,
          output: cleanInnerJson,
        },
      });
      for (const conflictingFailureRecord of [
        line({
          type: "response_item",
          payload: { type: "function_call_output", call_id: "call-1", exit_code: 1, output: cleanInnerJson },
        }),
        line({
          type: "response_item",
          payload: { type: "function_call_output", call_id: "call-1", exitCode: 1, output: `${nonce}\n` },
        }),
        line({
          type: "response_item",
          payload: {
            type: "function_call_output",
            call_id: "call-1",
            metadata: { exit_code: 1 },
            output: cleanInnerJson,
          },
        }),
        line({
          type: "response_item",
          exit_code: 1,
          payload: { type: "function_call_output", call_id: "call-1", output: cleanInnerJson },
        }),
        line({
          type: "response_item",
          exitCode: 1,
          payload: { type: "function_call_output", call_id: "call-1", output: `${nonce}\n` },
        }),
        line({
          type: "response_item",
          is_error: true,
          payload: { type: "function_call_output", call_id: "call-1", output: cleanInnerJson },
        }),
        line({
          type: "response_item",
          payload: { type: "function_call_output", call_id: "call-1", isError: true, output: cleanInnerJson },
        }),
        line({
          type: "response_item",
          payload: { type: "function_call_output", call_id: "call-1", denied: true, output: cleanInnerJson },
        }),
        line({
          type: "response_item",
          payload: { type: "function_call_output", call_id: "call-1", error: "blocked", output: cleanInnerJson },
        }),
        line({
          type: "response_item",
          status: "failed",
          payload: { type: "function_call_output", call_id: "call-1", output: cleanInnerJson },
        }),
        line({
          type: "response_item",
          payload: { type: "function_call_output", call_id: "call-1", status: "cancelled", output: cleanInnerJson },
        }),
        // Outer exit_code: 0 contradicted by inner nonzero exit code or nonzero exit banner.
        line({
          type: "response_item",
          payload: {
            type: "function_call_output",
            call_id: "call-1",
            status: "completed",
            exit_code: 0,
            output: JSON.stringify({ output: `${nonce}\n`, metadata: { exit_code: 1 } }),
          },
        }),
        line({
          type: "response_item",
          payload: {
            type: "function_call_output",
            call_id: "call-1",
            status: "completed",
            exit_code: 0,
            output: JSON.stringify({ output: `${nonce}\n`, exitCode: 1 }),
          },
        }),
        line({
          type: "response_item",
          payload: {
            type: "function_call_output",
            call_id: "call-1",
            status: "completed",
            exit_code: 0,
            output: `Process exited with code 1\nOutput:\n${nonce}\n`,
          },
        }),
      ]) {
        expect(transcriptLinesHaveBindExecution([fnCall, conflictingFailureRecord], "codex", nonce)).toBe(false);
        expect(
          transcriptLinesHaveBindExecution([fnCall, priorOkOutput, conflictingFailureRecord], "codex", nonce),
        ).toBe(false);
      }

      // 2. Pending / running / in_progress / queued status on outer envelope, payload, or decoded output MUST NOT bind.
      for (const nonFinalStatus of ["pending", "running", "in_progress", "queued"]) {
        expect(
          transcriptLinesHaveBindExecution(
            [
              fnCall,
              line({
                type: "response_item",
                payload: {
                  type: "function_call_output",
                  call_id: "call-1",
                  status: nonFinalStatus,
                  output: cleanInnerJson,
                },
              }),
            ],
            "codex",
            nonce,
          ),
        ).toBe(false);
        expect(
          transcriptLinesHaveBindExecution(
            [
              fnCall,
              line({
                type: "response_item",
                status: nonFinalStatus,
                payload: {
                  type: "function_call_output",
                  call_id: "call-1",
                  exit_code: 0,
                  output: `${nonce}\n`,
                },
              }),
            ],
            "codex",
            nonce,
          ),
        ).toBe(false);
        expect(
          transcriptLinesHaveBindExecution(
            [
              fnCall,
              line({
                type: "response_item",
                payload: {
                  type: "function_call_output",
                  call_id: "call-1",
                  exit_code: 0,
                  output: JSON.stringify({ output: `${nonce}\n`, status: nonFinalStatus, metadata: { exit_code: 0 } }),
                },
              }),
            ],
            "codex",
            nonce,
          ),
        ).toBe(false);
        expect(
          transcriptLinesHaveBindExecution(
            [
              localShellCall,
              line({
                type: "event_msg",
                payload: {
                  type: "exec_command_end",
                  call_id: "call-2",
                  status: nonFinalStatus,
                  exit_code: 0,
                  stdout: `${nonce}\n`,
                },
              }),
            ],
            "codex",
            nonce,
          ),
        ).toBe(false);
      }

      // 3. Outer completed + exit_code: 0 with clean inner JSON output BINDS.
      expect(transcriptLinesHaveBindExecution([fnCall, priorOkOutput], "codex", nonce)).toBe(true);

      // exec_command_begin alone stays pending (never confirms before completion outcome is known).
      const execBegin = line({
        type: "event_msg",
        payload: { type: "exec_command_begin", call_id: "call-begin-1", command: ["bash", "-lc", `echo ${nonce}`] },
      });
      expect(transcriptLinesHaveBindExecution([execBegin], "codex", nonce)).toBe(false);
      expect(
        transcriptLinesHaveBindExecution(
          [
            line({
              type: "event_msg",
              payload: { type: "exec_command_begin", command: ["bash", "-lc", `echo ${nonce}`] },
            }),
          ],
          "codex",
          nonce,
        ),
      ).toBe(false);
      expect(
        transcriptLinesHaveBindExecution(
          [
            fnCall,
            line({
              type: "event_msg",
              payload: { type: "exec_command_begin", call_id: "call-1", command: ["bash", "-lc", `echo ${nonce}`] },
            }),
          ],
          "codex",
          nonce,
        ),
      ).toBe(false);

      // exec_command_begin + matching exec_command_end (exit_code: 0, nonce) confirms, while exit_code: 1 or denial text rejects.
      expect(
        transcriptLinesHaveBindExecution(
          [
            execBegin,
            line({
              type: "event_msg",
              payload: { type: "exec_command_end", call_id: "call-begin-1", exit_code: 0, stdout: `${nonce}\n` },
            }),
          ],
          "codex",
          nonce,
        ),
      ).toBe(true);
      expect(
        transcriptLinesHaveBindExecution(
          [
            execBegin,
            line({
              type: "response_item",
              payload: {
                type: "function_call_output",
                call_id: "call-begin-1",
                output: JSON.stringify({ output: `${nonce}\n`, metadata: { exit_code: 0 } }),
              },
            }),
          ],
          "codex",
          nonce,
        ),
      ).toBe(true);
      expect(
        transcriptLinesHaveBindExecution(
          [
            execBegin,
            line({
              type: "event_msg",
              payload: { type: "exec_command_end", call_id: "call-begin-1", exit_code: 1, stdout: `${nonce}\n` },
            }),
          ],
          "codex",
          nonce,
        ),
      ).toBe(false);
      expect(
        transcriptLinesHaveBindExecution(
          [
            execBegin,
            line({
              type: "event_msg",
              payload: {
                type: "exec_command_end",
                call_id: "call-begin-1",
                exit_code: 0,
                stdout: `Command rejected by user\n${nonce}\n`,
              },
            }),
          ],
          "codex",
          nonce,
        ),
      ).toBe(false);

      // exec_command_end MUST inspect EVERY supported output and stderr field on BOTH record and payload
      // (including record.stderr and secondary output/stderr fields) for denial/failure banners before
      // accepting nonce evidence, and any denial/error MUST invalidate an earlier confirmation for call_id.
      const confirmedExecEnd = line({
        type: "event_msg",
        payload: { type: "exec_command_end", call_id: "call-begin-1", exit_code: 0, stdout: `${nonce}\n` },
      });
      for (const deniedExecEnd of [
        // Matching nonce in payload.stdout + denial in record.stderr / record.rawStderr
        line({
          type: "event_msg",
          stderr: "permission denied",
          payload: { type: "exec_command_end", call_id: "call-begin-1", exit_code: 0, stdout: `${nonce}\n` },
        }),
        line({
          type: "event_msg",
          rawStderr: "Command rejected by user",
          payload: { type: "exec_command_end", call_id: "call-begin-1", exit_code: 0, stdout: `${nonce}\n` },
        }),
        // Matching nonce in first nonempty output field (aggregated_output), denial in later output/stderr fields
        line({
          type: "event_msg",
          payload: {
            type: "exec_command_end",
            call_id: "call-begin-1",
            exit_code: 0,
            aggregated_output: `${nonce}\n`,
            formatted_output: "Command rejected by user",
          },
        }),
        line({
          type: "event_msg",
          payload: {
            type: "exec_command_end",
            call_id: "call-begin-1",
            exit_code: 0,
            aggregated_output: `${nonce}\n`,
            stdout: "Process exited with code 1\n",
          },
        }),
        line({
          type: "event_msg",
          payload: {
            type: "exec_command_end",
            call_id: "call-begin-1",
            exit_code: 0,
            stdout: `${nonce}\n`,
            output: "permission denied",
          },
        }),
        line({
          type: "event_msg",
          payload: {
            type: "exec_command_end",
            call_id: "call-begin-1",
            exit_code: 0,
            stdout: `${nonce}\n`,
            result: "not approved",
          },
        }),
        line({
          type: "event_msg",
          payload: {
            type: "exec_command_end",
            call_id: "call-begin-1",
            exit_code: 0,
            stdout: `${nonce}\n`,
            stderr: "benign warning",
            rawStderr: "permission denied",
          },
        }),
        // Denial on outer record output / error fields
        line({
          type: "event_msg",
          output: "permission denied",
          payload: { type: "exec_command_end", call_id: "call-begin-1", exit_code: 0, stdout: `${nonce}\n` },
        }),
        line({
          type: "event_msg",
          stdout: "Process exited with code 1\n",
          payload: { type: "exec_command_end", call_id: "call-begin-1", exit_code: 0, stdout: `${nonce}\n` },
        }),
        line({
          type: "event_msg",
          error: "blocked by policy",
          payload: { type: "exec_command_end", call_id: "call-begin-1", exit_code: 0, stdout: `${nonce}\n` },
        }),
        // Nested failure metadata inside payload.result.output (object, JSON string, deeper nesting, or
        // exceeding depth bound) MUST NOT be skipped even when sibling payload.stdout has a clean nonce.
        line({
          type: "event_msg",
          payload: {
            type: "exec_command_end",
            call_id: "call-begin-1",
            exit_code: 0,
            stdout: `${nonce}\n`,
            result: {
              output: { exit_code: 1, error: "permission denied" },
            },
          },
        }),
        line({
          type: "event_msg",
          payload: {
            type: "exec_command_end",
            call_id: "call-begin-1",
            exit_code: 0,
            stdout: `${nonce}\n`,
            result: {
              output: { metadata: { exit_code: 1 } },
            },
          },
        }),
        line({
          type: "event_msg",
          payload: {
            type: "exec_command_end",
            call_id: "call-begin-1",
            exit_code: 0,
            stdout: `${nonce}\n`,
            result: {
              output: { stderr: "permission denied" },
            },
          },
        }),
        line({
          type: "event_msg",
          payload: {
            type: "exec_command_end",
            call_id: "call-begin-1",
            exit_code: 0,
            stdout: `${nonce}\n`,
            result: {
              output: JSON.stringify({ exit_code: 1, output: `${nonce}\n` }),
            },
          },
        }),
        line({
          type: "event_msg",
          payload: {
            type: "exec_command_end",
            call_id: "call-begin-1",
            exit_code: 0,
            stdout: `${nonce}\n`,
            result: {
              output: {
                result: {
                  output: JSON.stringify({ denied: true }),
                },
              },
            },
          },
        }),
        line({
          type: "event_msg",
          payload: {
            type: "exec_command_end",
            call_id: "call-begin-1",
            exit_code: 0,
            stdout: `${nonce}\n`,
            result: {
              output: "Command rejected by user",
            },
          },
        }),
        // Excessive nesting depth in payload.result.output MUST fail closed.
        (() => {
          let nested: Record<string, unknown> = { exit_code: 0, output: `${nonce}\n` };
          for (let depth = 0; depth < 12; depth += 1) {
            nested = { output: nested };
          }
          return line({
            type: "event_msg",
            payload: {
              type: "exec_command_end",
              call_id: "call-begin-1",
              exit_code: 0,
              stdout: `${nonce}\n`,
              result: nested,
            },
          });
        })(),
      ]) {
        expect(transcriptLinesHaveBindExecution([execBegin, deniedExecEnd], "codex", nonce)).toBe(false);
        // A later denied exec_command_end MUST invalidate an earlier confirmed exec_command_end for the same call_id.
        expect(
          transcriptLinesHaveBindExecution([execBegin, confirmedExecEnd, deniedExecEnd], "codex", nonce),
        ).toBe(false);
      }

      // Non-final status inside payload.result.output MUST NOT confirm alongside sibling payload.stdout.
      expect(
        transcriptLinesHaveBindExecution(
          [
            execBegin,
            line({
              type: "event_msg",
              payload: {
                type: "exec_command_end",
                call_id: "call-begin-1",
                exit_code: 0,
                stdout: `${nonce}\n`,
                result: { output: { status: "running" } },
              },
            }),
          ],
          "codex",
          nonce,
        ),
      ).toBe(false);

      // Benign nested payload.result.output (with denied: false and exit_code: 0) alongside clean payload.stdout STILL binds.
      expect(
        transcriptLinesHaveBindExecution(
          [
            execBegin,
            line({
              type: "event_msg",
              payload: {
                type: "exec_command_end",
                call_id: "call-begin-1",
                exit_code: 0,
                stdout: `${nonce}\n`,
                result: { output: { denied: false, exit_code: 0, output: `${nonce}\n` } },
              },
            }),
          ],
          "codex",
          nonce,
        ),
      ).toBe(true);

      // function_call_output with nested failure inside payload.result.output MUST also deny and invalidate prior confirmation.
      const nestedFnCallFailure = line({
        type: "response_item",
        payload: {
          type: "function_call_output",
          call_id: "call-1",
          output: cleanInnerJson,
          result: { output: { metadata: { exit_code: 1 } } },
        },
      });
      expect(transcriptLinesHaveBindExecution([fnCall, nestedFnCallFailure], "codex", nonce)).toBe(false);
      expect(transcriptLinesHaveBindExecution([fnCall, priorOkOutput, nestedFnCallFailure], "codex", nonce)).toBe(
        false,
      );

      // Later denied exec_command_end (even without nonce) MUST also invalidate an earlier confirmed function_call_output.
      expect(
        transcriptLinesHaveBindExecution(
          [
            fnCall,
            priorOkOutput,
            line({
              type: "event_msg",
              stderr: "permission denied",
              payload: { type: "exec_command_end", call_id: "call-1", exit_code: 0 },
            }),
          ],
          "codex",
          nonce,
        ),
      ).toBe(false);

      // exec_command_begin contradicted by non-zero exec_command_end MUST NOT bind.
      expect(
        transcriptLinesHaveBindExecution(
          [
            fnCall,
            line({
              type: "event_msg",
              payload: { type: "exec_command_begin", call_id: "call-1", command: ["bash", "-lc", `echo ${nonce}`] },
            }),
            line({
              type: "event_msg",
              payload: { type: "exec_command_end", call_id: "call-1", exit_code: 1, stdout: `${nonce}\n` },
            }),
          ],
          "codex",
          nonce,
        ),
      ).toBe(false);

      // Mismatched call_id MUST NOT bind.
      expect(
        transcriptLinesHaveBindExecution(
          [
            fnCall,
            line({
              type: "response_item",
              payload: {
                type: "function_call_output",
                call_id: "call-other",
                output: JSON.stringify({ output: `${nonce}\n`, metadata: { exit_code: 0 } }),
              },
            }),
          ],
          "codex",
          nonce,
        ),
      ).toBe(false);

      // Successful execution evidence BINDS.
      expect(
        transcriptLinesHaveBindExecution(
          [
            fnCall,
            line({
              type: "response_item",
              payload: {
                type: "function_call_output",
                call_id: "call-1",
                output: JSON.stringify({ output: `${nonce}\n`, metadata: { exit_code: 0 } }),
              },
            }),
          ],
          "codex",
          nonce,
        ),
      ).toBe(true);
      expect(
        transcriptLinesHaveBindExecution(
          [
            fnCall,
            line({
              type: "response_item",
              payload: {
                type: "function_call_output",
                call_id: "call-1",
                output: `Chunk ID: c1\nProcess exited with code 0\nOutput:\n${nonce}\n`,
              },
            }),
          ],
          "codex",
          nonce,
        ),
      ).toBe(true);
      expect(
        transcriptLinesHaveBindExecution(
          [
            localShellCall,
            line({
              type: "event_msg",
              payload: { type: "exec_command_end", call_id: "call-2", exit_code: 0, stdout: `${nonce}\n` },
            }),
          ],
          "codex",
          nonce,
        ),
      ).toBe(true);

      // exec_command with unrecognized or non-string `shell` override MUST NOT bind even with matching output.
      for (const badShell of ["/bin/false", "python3", "/usr/bin/python3", "/tmp/evil/bash", "./sh", "bash -n", null, 123, ["/bin/bash"]]) {
        expect(
          transcriptLinesHaveBindExecution(
            [
              line({
                type: "response_item",
                payload: {
                  type: "function_call",
                  name: "exec_command",
                  call_id: "call-bad-shell",
                  arguments: JSON.stringify({ cmd: `echo ${nonce}`, shell: badShell }),
                },
              }),
              line({
                type: "response_item",
                payload: {
                  type: "function_call_output",
                  call_id: "call-bad-shell",
                  output: JSON.stringify({ output: `${nonce}\n`, metadata: { exit_code: 0 } }),
                },
              }),
            ],
            "codex",
            nonce,
          ),
        ).toBe(false);
      }

      // exec_command with trusted POSIX `shell` override (or empty string) still binds when execution succeeds.
      for (const goodShell of ["", "sh", "/bin/bash", "/usr/bin/zsh"]) {
        expect(
          transcriptLinesHaveBindExecution(
            [
              line({
                type: "response_item",
                payload: {
                  type: "function_call",
                  name: "exec_command",
                  call_id: "call-good-shell",
                  arguments: JSON.stringify({ cmd: `echo ${nonce}`, shell: goodShell }),
                },
              }),
              line({
                type: "response_item",
                payload: {
                  type: "function_call_output",
                  call_id: "call-good-shell",
                  output: JSON.stringify({ output: `${nonce}\n`, metadata: { exit_code: 0 } }),
                },
              }),
            ],
            "codex",
            nonce,
          ),
        ).toBe(true);
      }

      // local_shell_call and exec_command_begin MUST reject scalar string commands in transcript correlation too.
      expect(
        transcriptLinesHaveBindExecution(
          [
            line({
              type: "response_item",
              payload: {
                type: "local_shell_call",
                call_id: "call-scalar-local",
                action: { type: "exec", command: `echo ${nonce}` },
              },
            }),
            line({
              type: "response_item",
              payload: {
                type: "local_shell_call_output",
                call_id: "call-scalar-local",
                output: JSON.stringify({ output: `${nonce}\n`, metadata: { exit_code: 0 } }),
              },
            }),
          ],
          "codex",
          nonce,
        ),
      ).toBe(false);
      expect(
        transcriptLinesHaveBindExecution(
          [
            line({
              type: "event_msg",
              payload: { type: "exec_command_begin", call_id: "call-scalar-begin", command: `echo ${nonce}` },
            }),
            line({
              type: "event_msg",
              payload: { type: "exec_command_end", call_id: "call-scalar-begin", exit_code: 0, stdout: `${nonce}\n` },
            }),
          ],
          "codex",
          nonce,
        ),
      ).toBe(false);
      expect(
        transcriptLinesHaveBindExecution(
          [
            line({
              type: "event_msg",
              payload: { type: "exec_command_begin", command: `echo ${nonce}` },
            }),
          ],
          "codex",
          nonce,
        ),
      ).toBe(false);
    });

    test("findSessionByBindNonce and scanCandidatesForBindNonce ignore denied sessions and bind only executed sessions", async () => {
      const bindRoot = realpathSync(mkdtempSync(join(tmpdir(), "peekfeed-bind-deny-")));
      try {
        const ws = join(bindRoot, "repo");
        const claudeDir = join(bindRoot, "claude");
        const codexDir = join(bindRoot, "codex");
        mkdirSync(ws, { recursive: true });
        mkdirSync(join(claudeDir, "proj"), { recursive: true });
        mkdirSync(join(codexDir, "2026", "12", "07"), { recursive: true });

        const bindNonce = generateBindNonce();
        const cmd = formatBindCommand(bindNonce);

        // Session 1 (Claude): user DENIED the Bash tool call (is_error: true).
        const deniedClaude = join(claudeDir, "proj", "denied.jsonl");
        writeFileSync(
          deniedClaude,
          [
            JSON.stringify({
              type: "assistant",
              uuid: "a1",
              cwd: ws,
              message: { content: [{ type: "tool_use", id: "tu-deny", name: "Bash", input: { command: cmd } }] },
            }),
            JSON.stringify({
              type: "user",
              uuid: "u1",
              cwd: ws,
              message: {
                content: [
                  {
                    type: "tool_result",
                    tool_use_id: "tu-deny",
                    is_error: true,
                    content: "User denied tool execution.",
                  },
                ],
              },
            }),
          ].join("\n") + "\n",
        );

        // Session 1b (Claude): denied WITHOUT is_error, mixing denial text and a standalone nonce line.
        const mixedDeniedClaude = join(claudeDir, "proj", "denied-mixed.jsonl");
        writeFileSync(
          mixedDeniedClaude,
          [
            JSON.stringify({
              type: "assistant",
              uuid: "a1b",
              cwd: ws,
              message: { content: [{ type: "tool_use", id: "tu-deny-mixed", name: "Bash", input: { command: cmd } }] },
            }),
            JSON.stringify({
              type: "user",
              uuid: "u1b",
              cwd: ws,
              message: {
                content: [
                  {
                    type: "tool_result",
                    tool_use_id: "tu-deny-mixed",
                    content: `The user doesn't want to proceed with this tool use.\n${bindNonce}\n`,
                  },
                ],
              },
            }),
          ].join("\n") + "\n",
        );

        // Session 2 (Codex): user DENIED the function_call.
        const deniedCodex = join(codexDir, "2026", "12", "07", "rollout-denied.jsonl");
        writeFileSync(
          deniedCodex,
          [
            JSON.stringify({ type: "session_meta", payload: { cwd: ws } }),
            JSON.stringify({
              type: "response_item",
              payload: {
                type: "function_call",
                name: "exec_command",
                call_id: "codex-deny",
                arguments: JSON.stringify({ cmd }),
              },
            }),
            JSON.stringify({
              type: "response_item",
              payload: {
                type: "function_call_output",
                call_id: "codex-deny",
                output: "exec command rejected by user",
              },
            }),
          ].join("\n") + "\n",
        );

        const searchOpts = {
          workspaceDir: ws,
          claudeProjectsDir: claudeDir,
          codexSessionsDir: codexDir,
          includeDefaultAgentDirs: false,
        };

        // None of the denied sessions may bind!
        expect(await findSessionByBindNonce(bindNonce, searchOpts)).toBeUndefined();
        expect(
          scanCandidatesForBindNonce(bindNonce, [
            { sourceLocation: realpathSync(deniedClaude), agent: "claude" },
            { sourceLocation: realpathSync(mixedDeniedClaude), agent: "claude" },
            { sourceLocation: realpathSync(deniedCodex), agent: "codex" },
          ]),
        ).toBeUndefined();

        // Session 3 (Claude): actually executed the bind command with non-error tool_result -> binds cleanly without ambiguity!
        const executedClaude = join(claudeDir, "proj", "executed.jsonl");
        writeFileSync(
          executedClaude,
          [
            JSON.stringify({
              type: "assistant",
              uuid: "a2",
              cwd: ws,
              message: { content: [{ type: "tool_use", id: "tu-ok", name: "Bash", input: { command: cmd } }] },
            }),
            JSON.stringify({
              type: "user",
              uuid: "u2",
              cwd: ws,
              message: { content: [{ type: "tool_result", tool_use_id: "tu-ok", content: `${bindNonce}\n` }] },
            }),
          ].join("\n") + "\n",
        );

        const found = await findSessionByBindNonce(bindNonce, searchOpts);
        expect(found?.sourceLocation).toBe(realpathSync(executedClaude));
        const scanned = scanCandidatesForBindNonce(bindNonce, [
          { sourceLocation: realpathSync(deniedClaude), agent: "claude" },
          { sourceLocation: realpathSync(mixedDeniedClaude), agent: "claude" },
          { sourceLocation: realpathSync(deniedCodex), agent: "codex" },
          { sourceLocation: realpathSync(executedClaude), agent: "claude" },
        ]);
        expect(scanned?.sourceLocation).toBe(realpathSync(executedClaude));
      } finally {
        rmSync(bindRoot, { recursive: true, force: true });
      }
    });

    test("findSessionByBindNonce fails closed with IncompleteBindScanError when eligible candidates are omitted beyond maxCandidates or discovery limit", async () => {
      const bindRoot = realpathSync(mkdtempSync(join(tmpdir(), "peekfeed-bind-cap-")));
      try {
        const ws = join(bindRoot, "repo");
        const foreignWs = join(bindRoot, "other-repo");
        const claudeDir = join(bindRoot, "claude");
        mkdirSync(ws, { recursive: true });
        mkdirSync(foreignWs, { recursive: true });
        mkdirSync(join(claudeDir, "proj"), { recursive: true });
        mkdirSync(join(claudeDir, "foreign"), { recursive: true });

        const writeClaudeSession = (filePath: string, cwd: string, mtimeMs: number, nonceToExec?: string) => {
          const records = nonceToExec
            ? [
                {
                  type: "assistant",
                  uuid: "a1",
                  cwd,
                  message: {
                    content: [{ type: "tool_use", id: "tu-1", name: "Bash", input: { command: formatBindCommand(nonceToExec) } }],
                  },
                },
                {
                  type: "user",
                  uuid: "u1",
                  cwd,
                  message: {
                    content: [{ type: "tool_result", tool_use_id: "tu-1", content: `${nonceToExec}\n` }],
                  },
                },
              ]
            : [{ type: "assistant", uuid: "a0", cwd, message: { content: "idle session" } }];
          writeFileSync(filePath, records.map((r) => JSON.stringify(r)).join("\n") + "\n");
          utimesSync(filePath, mtimeMs / 1000, mtimeMs / 1000);
          return realpathSync(filePath);
        };

        const searchOpts = {
          workspaceDir: ws,
          claudeProjectsDir: claudeDir,
          includeDefaultAgentDirs: false,
        };

        // 1. Two matching workspace sessions + maxCandidates: 1 MUST fail closed with IncompleteBindScanError
        //    (never silently return the newest session as a unique match).
        const dupNonce = generateBindNonce();
        const olderMatch = writeClaudeSession(join(claudeDir, "proj", "older.jsonl"), ws, 10_000, dupNonce);
        const newerMatch = writeClaudeSession(join(claudeDir, "proj", "newer.jsonl"), ws, 20_000, dupNonce);

        try {
          await findSessionByBindNonce(dupNonce, { ...searchOpts, maxCandidates: 1 });
          throw new Error("Expected IncompleteBindScanError");
        } catch (err) {
          expect(err).toBeInstanceOf(IncompleteBindScanError);
          const scanErr = err as IncompleteBindScanError;
          expect(scanErr.scannedCandidates).toBe(1);
          expect(scanErr.omittedCandidates).toBe(1);
          expect(scanErr.discoveryTruncated).toBe(false);
        }

        // waitForBindNonce must fail closed immediately rather than spinning until timeout.
        const started = Date.now();
        await expect(
          waitForBindNonce(dupNonce, { ...searchOpts, maxCandidates: 1, pollIntervalMs: 20, timeoutMs: 30_000 }),
        ).rejects.toBeInstanceOf(IncompleteBindScanError);
        expect(Date.now() - started).toBeLessThan(2_000);

        // Same two matching workspace sessions with discovery limit: 1 MUST also fail closed with IncompleteBindScanError.
        try {
          await findSessionByBindNonce(dupNonce, { ...searchOpts, limit: 1 });
          throw new Error("Expected IncompleteBindScanError on truncated discovery");
        } catch (err) {
          expect(err).toBeInstanceOf(IncompleteBindScanError);
          const scanErr = err as IncompleteBindScanError;
          expect(scanErr.scannedCandidates).toBe(1);
          expect(scanErr.discoveryTruncated).toBe(true);
        }

        // When both candidates are scanned (maxCandidates: 2), the duplicate is proven ambiguous.
        await expect(
          findSessionByBindNonce(dupNonce, { ...searchOpts, maxCandidates: 2 }),
        ).rejects.toBeInstanceOf(AmbiguousBindNonceError);

        // 2. Even if only the newest session matches and the omitted older eligible session is idle,
        //    maxCandidates: 1 cannot prove uniqueness and MUST fail closed; maxCandidates: 2 binds cleanly.
        const singleNonce = generateBindNonce();
        writeClaudeSession(olderMatch, ws, 10_000);
        writeClaudeSession(newerMatch, ws, 20_000, singleNonce);

        await expect(
          findSessionByBindNonce(singleNonce, { ...searchOpts, maxCandidates: 1 }),
        ).rejects.toBeInstanceOf(IncompleteBindScanError);
        const boundBoth = await findSessionByBindNonce(singleNonce, { ...searchOpts, maxCandidates: 2 });
        expect(boundBoth?.sourceLocation).toBe(newerMatch);

        // 3. When no scanned candidate matches under maxCandidates: 1 (e.g. only the omitted older session matched),
        //    findSessionByBindNonce returns undefined (binds nothing).
        const olderOnlyNonce = generateBindNonce();
        writeClaudeSession(olderMatch, ws, 10_000, olderOnlyNonce);
        writeClaudeSession(newerMatch, ws, 20_000);
        expect(await findSessionByBindNonce(olderOnlyNonce, { ...searchOpts, maxCandidates: 1 })).toBeUndefined();

        // 4. Ineligible foreign-workspace sessions do NOT trigger IncompleteBindScanError when allowAnyWorkspace is false,
        //    even with maxCandidates: 1 or limit: 1; when allowAnyWorkspace is true, they ARE eligible and fail closed.
        rmSync(olderMatch);
        const wsOnlyNonce = generateBindNonce();
        writeClaudeSession(newerMatch, ws, 20_000, wsOnlyNonce);
        writeClaudeSession(join(claudeDir, "foreign", "foreign.jsonl"), foreignWs, 30_000, wsOnlyNonce);

        expect((await findSessionByBindNonce(wsOnlyNonce, { ...searchOpts, maxCandidates: 1 }))?.sourceLocation).toBe(
          newerMatch,
        );
        expect((await findSessionByBindNonce(wsOnlyNonce, { ...searchOpts, limit: 1 }))?.sourceLocation).toBe(
          newerMatch,
        );
        await expect(
          findSessionByBindNonce(wsOnlyNonce, { ...searchOpts, allowAnyWorkspace: true, maxCandidates: 1 }),
        ).rejects.toBeInstanceOf(IncompleteBindScanError);
        await expect(
          findSessionByBindNonce(wsOnlyNonce, { ...searchOpts, allowAnyWorkspace: true, limit: 1 }),
        ).rejects.toBeInstanceOf(IncompleteBindScanError);
        await expect(
          findSessionByBindNonce(wsOnlyNonce, { ...searchOpts, allowAnyWorkspace: true, maxCandidates: 2 }),
        ).rejects.toBeInstanceOf(AmbiguousBindNonceError);
      } finally {
        rmSync(bindRoot, { recursive: true, force: true });
      }
    });

    test("unreadable or identity-changed candidates withhold unique bind in findSessionByBindNonce and scanCandidatesForBindNonce", async () => {
      const bindRoot = realpathSync(mkdtempSync(join(tmpdir(), "peekfeed-bind-unreadable-")));
      try {
        const ws = join(bindRoot, "repo");
        const claudeDir = join(bindRoot, "claude");
        mkdirSync(ws, { recursive: true });
        mkdirSync(join(claudeDir, "proj"), { recursive: true });

        const bindNonce = generateBindNonce();
        const makeExecRecords = (idPrefix: string) => [
          {
            type: "assistant",
            uuid: `${idPrefix}-a`,
            cwd: ws,
            message: {
              content: [{ type: "tool_use", id: `${idPrefix}-tu`, name: "Bash", input: { command: formatBindCommand(bindNonce) } }],
            },
          },
          {
            type: "user",
            uuid: `${idPrefix}-u`,
            cwd: ws,
            message: {
              content: [{ type: "tool_result", tool_use_id: `${idPrefix}-tu`, content: `${bindNonce}\n` }],
            },
          },
        ];
        const writeSession = (name: string, mtimeMs: number, records: unknown[]) => {
          const p = join(claudeDir, "proj", name);
          writeFileSync(p, records.map((r) => JSON.stringify(r)).join("\n") + "\n");
          utimesSync(p, mtimeMs / 1000, mtimeMs / 1000);
          return realpathSync(p);
        };

        const sessionA = writeSession("session-a.jsonl", 10_000, makeExecRecords("a"));
        const sessionB = writeSession("session-b.jsonl", 20_000, makeExecRecords("b"));
        const searchOpts = {
          workspaceDir: ws,
          claudeProjectsDir: claudeDir,
          includeDefaultAgentDirs: false,
        };

        // Control: when both files are readable and match, ambiguity is detected.
        await expect(findSessionByBindNonce(bindNonce, searchOpts)).rejects.toBeInstanceOf(AmbiguousBindNonceError);

        // 1. Identity swap between discovery and scanning on sessionB MUST withhold unique bind to sessionA.
        let swapCalls = 0;
        try {
          await findSessionByBindNonce(bindNonce, {
            ...searchOpts,
            onCandidatesDiscovered: () => {
              swapCalls += 1;
              const replacement = `${sessionB}.replacement`;
              writeFileSync(replacement, makeExecRecords("b-replaced").map((r) => JSON.stringify(r)).join("\n") + "\n");
              expect(lstatSync(replacement).ino).not.toBe(lstatSync(sessionB).ino);
              renameSync(replacement, sessionB);
            },
          });
          throw new Error("Expected IncompleteBindScanError when second candidate changed identity");
        } catch (err) {
          expect(err).toBeInstanceOf(IncompleteBindScanError);
          const scanErr = err as IncompleteBindScanError;
          expect(scanErr.scannedCandidates).toBe(2);
          expect(scanErr.unreadableCandidates).toBe(1);
        }
        expect(swapCalls).toBe(1);

        // 2. I/O failure on sessionB in findSessionByBindNonce & waitForBindNonce MUST fail closed immediately.
        const failOnSessionBOps = {
          openSync: ((p: Parameters<typeof openSync>[0], flags: Parameters<typeof openSync>[1], mode?: Parameters<typeof openSync>[2]) => {
            if (String(p) === sessionB) {
              const ioErr = new Error("EIO: synthetic read failure") as NodeJS.ErrnoException;
              ioErr.code = "EIO";
              throw ioErr;
            }
            return openSync(p, flags, mode);
          }) as typeof openSync,
        };
        try {
          await findSessionByBindNonce(bindNonce, { ...searchOpts, fsOps: failOnSessionBOps });
          throw new Error("Expected IncompleteBindScanError on candidate I/O error");
        } catch (err) {
          expect(err).toBeInstanceOf(IncompleteBindScanError);
          expect((err as IncompleteBindScanError).unreadableCandidates).toBe(1);
        }

        const started = Date.now();
        await expect(
          waitForBindNonce(bindNonce, {
            ...searchOpts,
            fsOps: failOnSessionBOps,
            pollIntervalMs: 20,
            timeoutMs: 30_000,
          }),
        ).rejects.toBeInstanceOf(IncompleteBindScanError);
        expect(Date.now() - started).toBeLessThan(2_000);

        // 3. scanCandidatesForBindNonce also fails closed when one candidate matches and another has mismatched identity or I/O failure.
        const statA = lstatSync(sessionA);
        const statB = lstatSync(sessionB);
        expect(() =>
          scanCandidatesForBindNonce(bindNonce, [
            { sourceLocation: sessionA, agent: "claude", dev: statA.dev, ino: statA.ino },
            { sourceLocation: sessionB, agent: "claude", dev: statB.dev, ino: statB.ino + 1 },
          ]),
        ).toThrow(IncompleteBindScanError);

        expect(() =>
          scanCandidatesForBindNonce(
            bindNonce,
            [
              { sourceLocation: sessionA, agent: "claude", dev: statA.dev, ino: statA.ino },
              { sourceLocation: sessionB, agent: "claude", dev: statB.dev, ino: statB.ino },
            ],
            undefined,
            failOnSessionBOps,
          ),
        ).toThrow(IncompleteBindScanError);

        // 4. If two candidates already match AND a third is unreadable, AmbiguousBindNonceError still wins.
        const missingPath = join(claudeDir, "proj", "missing.jsonl");
        expect(() =>
          scanCandidatesForBindNonce(bindNonce, [
            { sourceLocation: sessionA, agent: "claude", dev: statA.dev, ino: statA.ino },
            { sourceLocation: sessionB, agent: "claude", dev: statB.dev, ino: statB.ino },
            { sourceLocation: missingPath, agent: "claude" },
          ]),
        ).toThrow(AmbiguousBindNonceError);

        // 5. If NO candidate matches and one is unreadable, default scan returns undefined,
        //    while scanCandidatesForBindNonceReport reports unreadableCandidates=1 and
        //    failOnUnreadable: true fails closed with IncompleteBindScanError (cached-match revalidation).
        const unmatchedNonce = generateBindNonce();
        const unmatchedCandidates = [
          { sourceLocation: sessionA, agent: "claude" as const, dev: statA.dev, ino: statA.ino },
          { sourceLocation: missingPath, agent: "claude" as const },
        ];
        expect(scanCandidatesForBindNonce(unmatchedNonce, unmatchedCandidates)).toBeUndefined();
        expect(scanCandidatesForBindNonceReport(unmatchedNonce, unmatchedCandidates)).toEqual({
          match: undefined,
          scannedCandidates: 2,
          unreadableCandidates: 1,
        });
        expect(() =>
          scanCandidatesForBindNonce(unmatchedNonce, unmatchedCandidates, undefined, undefined, {
            failOnUnreadable: true,
          }),
        ).toThrow(IncompleteBindScanError);
      } finally {
        rmSync(bindRoot, { recursive: true, force: true });
      }
    });

    test("candidate replaced, unlinked, or symlink-swapped mid-read returns unreadable and fails closed", async () => {
      const bindRoot = realpathSync(mkdtempSync(join(tmpdir(), "peekfeed-bind-midread-swap-")));
      try {
        const ws = join(bindRoot, "repo");
        const claudeDir = join(bindRoot, "claude");
        mkdirSync(ws, { recursive: true });
        mkdirSync(join(claudeDir, "proj"), { recursive: true });

        const bindNonce = generateBindNonce();
        const makeExecRecords = (idPrefix: string) => [
          {
            type: "assistant",
            uuid: `${idPrefix}-a`,
            cwd: ws,
            message: {
              content: [{ type: "tool_use", id: `${idPrefix}-tu`, name: "Bash", input: { command: formatBindCommand(bindNonce) } }],
            },
          },
          {
            type: "user",
            uuid: `${idPrefix}-u`,
            cwd: ws,
            message: {
              content: [{ type: "tool_result", tool_use_id: `${idPrefix}-tu`, content: `${bindNonce}\n` }],
            },
          },
        ];
        const makeNonMatchingRecords = (idPrefix: string) => [
          {
            type: "assistant",
            uuid: `${idPrefix}-nm-a`,
            cwd: ws,
            message: {
              content: [{ type: "text", text: "benign unrelated transcript output " + "x".repeat(120) }],
            },
          },
        ];
        const writeSession = (name: string, mtimeMs: number, records: unknown[]) => {
          const p = join(claudeDir, "proj", name);
          writeFileSync(p, records.map((r) => JSON.stringify(r)).join("\n") + "\n");
          utimesSync(p, mtimeMs / 1000, mtimeMs / 1000);
          return realpathSync(p);
        };

        const sessionA = writeSession("session-a.jsonl", 10_000, makeExecRecords("a"));
        const sessionB = writeSession("session-b.jsonl", 20_000, makeNonMatchingRecords("b"));
        const searchOpts = {
          workspaceDir: ws,
          claudeProjectsDir: claudeDir,
          includeDefaultAgentDirs: false,
        };

        // Helper that caps readSync on targetPath to short chunks and triggers `onMidRead` after the
        // first chunk so the open fd still reads the remaining bytes of the old inode completely.
        const makeMidReadHook = (targetPath: string, onMidRead: () => void) => {
          const targetFds = new Set<number>();
          let targetReadCalls = 0;
          let swapped = false;
          const fsOps = {
            openSync: ((
              p: Parameters<typeof openSync>[0],
              flags: Parameters<typeof openSync>[1],
              mode?: Parameters<typeof openSync>[2],
            ) => {
              const fd = openSync(p, flags, mode);
              if (String(p) === targetPath) targetFds.add(fd);
              return fd;
            }) as typeof openSync,
            readSync: ((fd: number, buf: NodeJS.ArrayBufferView, offset: number, length: number, position: number | null) => {
              if (targetFds.has(fd)) {
                targetReadCalls += 1;
                const bytesRead = readSync(fd, buf, offset, Math.min(length, 24), position);
                if (!swapped) {
                  swapped = true;
                  onMidRead();
                }
                return bytesRead;
              }
              return readSync(fd, buf, offset, length, position);
            }) as typeof readSync,
            closeSync: ((fd: number) => {
              targetFds.delete(fd);
              closeSync(fd);
            }) as typeof closeSync,
          };
          return {
            fsOps,
            getReadCalls: () => targetReadCalls,
            didSwap: () => swapped,
          };
        };

        // 1. Mid-read inode replacement of non-matching sessionB in findSessionByBindNonce MUST withhold unique bind to sessionA.
        const swapInFind = makeMidReadHook(sessionB, () => {
          const replacement = `${sessionB}.replacement-find`;
          writeFileSync(replacement, makeExecRecords("b-replaced-find").map((r) => JSON.stringify(r)).join("\n") + "\n");
          expect(lstatSync(replacement).ino).not.toBe(lstatSync(sessionB).ino);
          renameSync(replacement, sessionB);
        });
        try {
          await findSessionByBindNonce(bindNonce, { ...searchOpts, fsOps: swapInFind.fsOps });
          throw new Error("Expected IncompleteBindScanError when sessionB was replaced mid-read");
        } catch (err) {
          expect(err).toBeInstanceOf(IncompleteBindScanError);
          const scanErr = err as IncompleteBindScanError;
          expect(scanErr.scannedCandidates).toBe(2);
          expect(scanErr.unreadableCandidates).toBe(1);
        }
        expect(swapInFind.didSwap()).toBe(true);
        expect(swapInFind.getReadCalls()).toBeGreaterThan(2);

        // 2. Mid-read inode replacement of non-matching sessionB in scanCandidatesForBindNonce also fails closed.
        writeSession("session-b.jsonl", 20_000, makeNonMatchingRecords("b-scan"));
        const statA = lstatSync(sessionA);
        const statB = lstatSync(sessionB);
        const swapInScan = makeMidReadHook(sessionB, () => {
          const replacement = `${sessionB}.replacement-scan`;
          writeFileSync(replacement, makeExecRecords("b-replaced-scan").map((r) => JSON.stringify(r)).join("\n") + "\n");
          expect(lstatSync(replacement).ino).not.toBe(statB.ino);
          renameSync(replacement, sessionB);
        });
        try {
          scanCandidatesForBindNonce(
            bindNonce,
            [
              { sourceLocation: sessionA, agent: "claude", dev: statA.dev, ino: statA.ino },
              { sourceLocation: sessionB, agent: "claude", dev: statB.dev, ino: statB.ino },
            ],
            undefined,
            swapInScan.fsOps,
          );
          throw new Error("Expected IncompleteBindScanError on mid-read inode swap in scanCandidatesForBindNonce");
        } catch (err) {
          expect(err).toBeInstanceOf(IncompleteBindScanError);
          expect((err as IncompleteBindScanError).unreadableCandidates).toBe(1);
        }
        expect(swapInScan.didSwap()).toBe(true);
        expect(swapInScan.getReadCalls()).toBeGreaterThan(2);

        // 3. Mid-read unlink of non-matching sessionB returns unreadable and fails closed.
        writeSession("session-b.jsonl", 20_000, makeNonMatchingRecords("b-unlink"));
        const unlinkHook = makeMidReadHook(sessionB, () => {
          rmSync(sessionB);
        });
        try {
          scanCandidatesForBindNonce(
            bindNonce,
            [
              { sourceLocation: sessionA, agent: "claude" },
              { sourceLocation: sessionB, agent: "claude" },
            ],
            undefined,
            unlinkHook.fsOps,
          );
          throw new Error("Expected IncompleteBindScanError on mid-read unlink");
        } catch (err) {
          expect(err).toBeInstanceOf(IncompleteBindScanError);
          expect((err as IncompleteBindScanError).unreadableCandidates).toBe(1);
        }
        expect(unlinkHook.didSwap()).toBe(true);
        expect(unlinkHook.getReadCalls()).toBeGreaterThan(2);

        // 4. Mid-read symlink swap pointing back to the moved original inode (same target dev/ino, nlink === 1)
        //    MUST still be detected via lstatSync / canonical path recheck and fail closed.
        writeSession("session-b.jsonl", 20_000, makeNonMatchingRecords("b-symlink"));
        const movedAside = join(bindRoot, "session-b-moved.jsonl");
        const symlinkHook = makeMidReadHook(sessionB, () => {
          renameSync(sessionB, movedAside);
          symlinkSync(movedAside, sessionB);
        });
        try {
          scanCandidatesForBindNonce(
            bindNonce,
            [
              { sourceLocation: sessionA, agent: "claude" },
              { sourceLocation: sessionB, agent: "claude" },
            ],
            undefined,
            symlinkHook.fsOps,
          );
          throw new Error("Expected IncompleteBindScanError on mid-read symlink swap");
        } catch (err) {
          expect(err).toBeInstanceOf(IncompleteBindScanError);
          expect((err as IncompleteBindScanError).unreadableCandidates).toBe(1);
        }
        expect(symlinkHook.didSwap()).toBe(true);
        expect(symlinkHook.getReadCalls()).toBeGreaterThan(2);
        rmSync(sessionB, { force: true });
        rmSync(movedAside, { force: true });

        // 5. Mid-read replacement of a MATCHING candidate must NOT return "match" from the old unlinked fd.
        const swapMatchingHook = makeMidReadHook(sessionA, () => {
          const replacement = `${sessionA}.replacement-match`;
          writeFileSync(replacement, makeNonMatchingRecords("a-replaced").map((r) => JSON.stringify(r)).join("\n") + "\n");
          expect(lstatSync(replacement).ino).not.toBe(lstatSync(sessionA).ino);
          renameSync(replacement, sessionA);
        });
        expect(
          scanCandidatesForBindNonce(
            bindNonce,
            [{ sourceLocation: sessionA, agent: "claude" }],
            undefined,
            swapMatchingHook.fsOps,
          ),
        ).toBeUndefined();
        expect(swapMatchingHook.didSwap()).toBe(true);
        expect(swapMatchingHook.getReadCalls()).toBeGreaterThan(2);

        // 6. Zero-byte candidate replaced immediately after fstatSync also fails closed instead of returning "no_match".
        writeSession("session-a.jsonl", 10_000, makeExecRecords("a-restored"));
        const emptyPath = join(claudeDir, "proj", "session-empty.jsonl");
        writeFileSync(emptyPath, "");
        const emptyReal = realpathSync(emptyPath);
        const emptyFds = new Set<number>();
        let swappedEmpty = false;
        try {
          scanCandidatesForBindNonce(
            bindNonce,
            [
              { sourceLocation: sessionA, agent: "claude" },
              { sourceLocation: emptyReal, agent: "claude" },
            ],
            undefined,
            {
              openSync: ((
                p: Parameters<typeof openSync>[0],
                flags: Parameters<typeof openSync>[1],
                mode?: Parameters<typeof openSync>[2],
              ) => {
                const fd = openSync(p, flags, mode);
                if (String(p) === emptyReal) emptyFds.add(fd);
                return fd;
              }) as typeof openSync,
              fstatSync: ((fd: number) => {
                const st = fstatSync(fd);
                if (emptyFds.has(fd) && !swappedEmpty) {
                  swappedEmpty = true;
                  const replacement = `${emptyReal}.replacement`;
                  writeFileSync(replacement, makeExecRecords("empty-replaced").map((r) => JSON.stringify(r)).join("\n") + "\n");
                  renameSync(replacement, emptyReal);
                }
                return st;
              }) as typeof fstatSync,
              closeSync: ((fd: number) => {
                emptyFds.delete(fd);
                closeSync(fd);
              }) as typeof closeSync,
            },
          );
          throw new Error("Expected IncompleteBindScanError when zero-byte candidate was replaced before return");
        } catch (err) {
          expect(err).toBeInstanceOf(IncompleteBindScanError);
          expect((err as IncompleteBindScanError).unreadableCandidates).toBe(1);
        }
        expect(swappedEmpty).toBe(true);
      } finally {
        rmSync(bindRoot, { recursive: true, force: true });
      }
    });

    test("tail reader preserves a complete bind request starting right after a newline (including UTF-8, CRLF, and duplicate detection)", async () => {
      const bindRoot = realpathSync(mkdtempSync(join(tmpdir(), "peekfeed-bind-boundary-")));
      try {
        const ws = join(bindRoot, "repo");
        const claudeDir = join(bindRoot, "claude");
        mkdirSync(ws, { recursive: true });
        mkdirSync(join(claudeDir, "proj"), { recursive: true });

        const bindNonce = generateBindNonce();
        const prefixLine = JSON.stringify({
          type: "assistant",
          uuid: "p0",
          cwd: ws,
          message: { content: "日本語プレフィックス🚀" + "x".repeat(80) },
        });
        const execLine = JSON.stringify({
          type: "assistant",
          uuid: "e1",
          cwd: ws,
          message: {
            content: [{ type: "tool_use", id: "tu-b1", name: "Bash", input: { command: formatBindCommand(bindNonce) } }],
          },
        });
        const resultLine = JSON.stringify({
          type: "user",
          uuid: "r1",
          cwd: ws,
          message: {
            content: [{ type: "tool_result", tool_use_id: "tu-b1", content: `${bindNonce}\n` }],
          },
        });

        const tailPayload = `${execLine}\n${resultLine}\n`;
        const exactTailBytes = Buffer.byteLength(tailPayload, "utf8");
        const boundaryFile = join(claudeDir, "proj", "boundary.jsonl");
        writeFileSync(boundaryFile, `${prefixLine}\n${tailPayload}`);
        utimesSync(boundaryFile, 10, 10);
        const boundaryReal = realpathSync(boundaryFile);

        const searchOpts = {
          workspaceDir: ws,
          claudeProjectsDir: claudeDir,
          includeDefaultAgentDirs: false,
        };

        // Window starting immediately after `\n` (start > 0, preceding byte === 0x0a) MUST keep execLine intact.
        expect(
          (await findSessionByBindNonce(bindNonce, { ...searchOpts, maxScanBytes: exactTailBytes }))?.sourceLocation,
        ).toBe(boundaryReal);
        expect(
          scanCandidatesForBindNonce(bindNonce, [{ sourceLocation: boundaryReal, agent: "claude" }], exactTailBytes)
            ?.sourceLocation,
        ).toBe(boundaryReal);

        // Window starting directly on the `\n` before execLine (exactTailBytes + 1) also matches cleanly.
        expect(
          scanCandidatesForBindNonce(bindNonce, [{ sourceLocation: boundaryReal, agent: "claude" }], exactTailBytes + 1)
            ?.sourceLocation,
        ).toBe(boundaryReal);

        // Window cutting 1 byte into execLine (exactTailBytes - 1, preceding byte === '{') MUST discard the partial line.
        expect(
          await findSessionByBindNonce(bindNonce, { ...searchOpts, maxScanBytes: exactTailBytes - 1 }),
        ).toBeUndefined();
        expect(
          scanCandidatesForBindNonce(bindNonce, [{ sourceLocation: boundaryReal, agent: "claude" }], exactTailBytes - 1),
        ).toBeUndefined();

        // CRLF line endings: byte immediately before execLine is still 0x0a.
        const crlfTail = `${execLine}\r\n${resultLine}\r\n`;
        const crlfFile = join(claudeDir, "proj", "crlf-only.jsonl");
        writeFileSync(crlfFile, `${prefixLine}\r\n${crlfTail}`);
        const crlfReal = realpathSync(crlfFile);
        expect(
          scanCandidatesForBindNonce(
            bindNonce,
            [{ sourceLocation: crlfReal, agent: "claude" }],
            Buffer.byteLength(crlfTail, "utf8"),
          )?.sourceLocation,
        ).toBe(crlfReal);
        rmSync(crlfFile);

        // Two-session duplicate detection: session2 fits entirely inside exactTailBytes while boundaryFile has
        // execLine right at the start > 0 newline boundary -> MUST detect ambiguity instead of false unique bind!
        const shortFile = join(claudeDir, "proj", "short.jsonl");
        writeFileSync(shortFile, tailPayload);
        utimesSync(shortFile, 20, 20);
        const shortReal = realpathSync(shortFile);

        await expect(
          findSessionByBindNonce(bindNonce, { ...searchOpts, maxScanBytes: exactTailBytes }),
        ).rejects.toBeInstanceOf(AmbiguousBindNonceError);
        expect(() =>
          scanCandidatesForBindNonce(
            bindNonce,
            [
              { sourceLocation: shortReal, agent: "claude" },
              { sourceLocation: boundaryReal, agent: "claude" },
            ],
            exactTailBytes,
          ),
        ).toThrow(AmbiguousBindNonceError);
      } finally {
        rmSync(bindRoot, { recursive: true, force: true });
      }
    });

    test("tail reader loops across short readSync chunks and fails closed on premature EOF", async () => {
      const bindRoot = realpathSync(mkdtempSync(join(tmpdir(), "peekfeed-bind-shortread-")));
      try {
        const ws = join(bindRoot, "repo");
        const claudeDir = join(bindRoot, "claude");
        mkdirSync(ws, { recursive: true });
        mkdirSync(join(claudeDir, "proj"), { recursive: true });

        const bindNonce = generateBindNonce();
        const prefixLine = JSON.stringify({
          type: "assistant",
          uuid: "sr-p0",
          cwd: ws,
          message: { content: "short-read-prefix-" + "z".repeat(120) },
        });
        const execLine = JSON.stringify({
          type: "assistant",
          uuid: "sr-e1",
          cwd: ws,
          message: {
            content: [{ type: "tool_use", id: "tu-sr1", name: "Bash", input: { command: formatBindCommand(bindNonce) } }],
          },
        });
        const resultLine = JSON.stringify({
          type: "user",
          uuid: "sr-r1",
          cwd: ws,
          message: {
            content: [{ type: "tool_result", tool_use_id: "tu-sr1", content: `${bindNonce}\n` }],
          },
        });
        const tailPayload = `${execLine}\n${resultLine}\n`;
        const exactTailBytes = Buffer.byteLength(tailPayload, "utf8");

        const session1 = join(claudeDir, "proj", "short-read-1.jsonl");
        writeFileSync(session1, `${prefixLine}\n${tailPayload}`);
        utimesSync(session1, 10, 10);
        const session1Real = realpathSync(session1);

        // Short-read wrapper returning at most 17 bytes per readSync call.
        let readCalls = 0;
        const shortReadOps = {
          readSync: ((fd: number, buf: NodeJS.ArrayBufferView, offset: number, length: number, position: number | null) => {
            readCalls += 1;
            const capped = Math.min(length, 17);
            return readSync(fd, buf, offset, capped, position);
          }) as typeof readSync,
        };

        // Full-file scan (start === 0) across many short reads succeeds.
        expect(
          scanCandidatesForBindNonce(bindNonce, [{ sourceLocation: session1Real, agent: "claude" }], 64 * 1024, shortReadOps)
            ?.sourceLocation,
        ).toBe(session1Real);
        expect(readCalls).toBeGreaterThan(10);

        // Tail-window scan at exact newline boundary (start > 0) across many short reads succeeds.
        readCalls = 0;
        expect(
          (
            await findSessionByBindNonce(bindNonce, {
              workspaceDir: ws,
              claudeProjectsDir: claudeDir,
              includeDefaultAgentDirs: false,
              maxScanBytes: exactTailBytes,
              fsOps: shortReadOps,
            })
          )?.sourceLocation,
        ).toBe(session1Real);
        expect(readCalls).toBeGreaterThan(10);

        // Premature EOF (readSync returning 0 before planned length) on a second candidate must mark it unreadable
        // and withhold unique bind to session1 via IncompleteBindScanError.
        const session2 = join(claudeDir, "proj", "short-read-2.jsonl");
        writeFileSync(session2, tailPayload);
        utimesSync(session2, 20, 20);
        const session2Real = realpathSync(session2);
        const session2FdSet = new Set<number>();
        const seenReadsForSession2 = new Map<number, number>();
        const prematureEofOps = {
          openSync: ((p: Parameters<typeof openSync>[0], flags: Parameters<typeof openSync>[1], mode?: Parameters<typeof openSync>[2]) => {
            const fd = openSync(p, flags, mode);
            if (String(p) === session2Real) session2FdSet.add(fd);
            return fd;
          }) as typeof openSync,
          readSync: ((fd: number, buf: NodeJS.ArrayBufferView, offset: number, length: number, position: number | null) => {
            if (session2FdSet.has(fd)) {
              const count = seenReadsForSession2.get(fd) ?? 0;
              seenReadsForSession2.set(fd, count + 1);
              if (count === 0) return readSync(fd, buf, offset, Math.min(length, 16), position);
              return 0; // Simulate concurrent truncation / premature EOF before planned length.
            }
            return readSync(fd, buf, offset, length, position);
          }) as typeof readSync,
          closeSync: ((fd: number) => {
            session2FdSet.delete(fd);
            seenReadsForSession2.delete(fd);
            closeSync(fd);
          }) as typeof closeSync,
        };

        try {
          scanCandidatesForBindNonce(
            bindNonce,
            [
              { sourceLocation: session1Real, agent: "claude" },
              { sourceLocation: session2Real, agent: "claude" },
            ],
            64 * 1024,
            prematureEofOps,
          );
          throw new Error("Expected IncompleteBindScanError on premature EOF");
        } catch (err) {
          expect(err).toBeInstanceOf(IncompleteBindScanError);
          expect((err as IncompleteBindScanError).unreadableCandidates).toBe(1);
        }
      } finally {
        rmSync(bindRoot, { recursive: true, force: true });
      }
    });
  });
});

describe("control-file.ts hardening", () => {
  const dirSymlinkType: "junction" | "dir" = process.platform === "win32" ? "junction" : "dir";
  let root: string;

  const makeRecord = (overrides: Partial<LauncherControlRecord> = {}): LauncherControlRecord => ({
    pid: process.pid,
    port: 43210,
    localUrl: "http://127.0.0.1:43210",
    controlSecret: "s".repeat(48),
    workspaceDir: "/synthetic/workspace",
    startedAt: Date.now(),
    ...overrides,
  });

  beforeEach(() => {
    root = realpathSync(mkdtempSync(join(tmpdir(), "peekfeed-ctl-hardening-")));
  });

  afterEach(() => {
    rmSync(root, { recursive: true, force: true });
  });

  test("writeLauncherControlFile refuses ancestor symlink even when intermediate subdirectory already exists", () => {
    const attacker = join(root, "attacker");
    mkdirSync(join(attacker, "sub"), { recursive: true });
    const evilLink = join(root, "evil-link");
    symlinkSync(attacker, evilLink, dirSymlinkType);

    const symlinkedControlPath = join(evilLink, "sub", "peekfeed", "launcher.json");
    expect(() => writeLauncherControlFile(symlinkedControlPath, makeRecord())).toThrow(/symlink|ancestor/i);
    expect(existsSync(join(attacker, "sub", "peekfeed", "launcher.json"))).toBe(false);
    expect(existsSync(join(attacker, "sub", "peekfeed"))).toBe(false);
  });

  test("readLauncherControlFile and removeLauncherControlFile refuse paths traversing an ancestor symlink", () => {
    const targetBase = join(root, "target");
    const realControlPath = join(targetBase, "sub", "peekfeed", "launcher.json");
    const record = makeRecord({ controlSecret: "k".repeat(48) });

    // Create a genuine valid control file at the real non-symlink path first.
    const release = writeLauncherControlFile(realControlPath, record);
    try {
      expect(readLauncherControlFile(realControlPath)).toEqual(record);

      const evilLink = join(root, "evil-link");
      symlinkSync(targetBase, evilLink, dirSymlinkType);
      const viaSymlink = join(evilLink, "sub", "peekfeed", "launcher.json");

      // Reading through the ancestor symlink must fail closed.
      expect(readLauncherControlFile(viaSymlink)).toBeUndefined();
      // Writing through the ancestor symlink must throw.
      expect(() => writeLauncherControlFile(viaSymlink, record)).toThrow(/symlink|ancestor/i);
      // Removing through the ancestor symlink must refuse to unlink the real file.
      removeLauncherControlFile(viaSymlink, { controlSecret: record.controlSecret });
      expect(existsSync(realControlPath)).toBe(true);
      expect(readLauncherControlFile(realControlPath)).toEqual(record);
    } finally {
      release();
    }
    expect(existsSync(realControlPath)).toBe(false);
  });

  test("valid non-symlink path enforces 0700 dir and 0600 file without chmodding pre-existing ancestors", () => {
    const preExistingParent = join(root, "runtime-parent");
    mkdirSync(preExistingParent, { mode: 0o755 });
    chmodSync(preExistingParent, 0o755);

    const ctlPath = join(preExistingParent, "peekfeed", "launcher.json");
    const record = makeRecord();
    const release = writeLauncherControlFile(ctlPath, record);
    try {
      if (process.platform !== "win32") {
        expect(statSync(preExistingParent).mode & 0o777).toBe(0o755);
        expect(lstatSync(dirname(ctlPath)).mode & 0o777).toBe(0o700);
        expect(lstatSync(ctlPath).mode & 0o777).toBe(0o600);
      }
      expect(readLauncherControlFile(ctlPath)).toEqual(record);
    } finally {
      release();
    }
    expect(existsSync(ctlPath)).toBe(false);
  });

  test("writeLauncherControlFile rejects invalid records before creating control dir or staging files", () => {
    const invalidRecords: unknown[] = [
      null,
      {},
      makeRecord({ pid: 0 }),
      makeRecord({ pid: -5 }),
      makeRecord({ pid: 1.5 }),
      makeRecord({ port: 0 }),
      makeRecord({ port: 70_000 }),
      makeRecord({ localUrl: "http://127.0.0.1:9999" }),
      makeRecord({ localUrl: "http://0.0.0.0:43210" }),
      makeRecord({ controlSecret: "too-short" }),
      makeRecord({ workspaceDir: "" }),
      makeRecord({ startedAt: Number.NaN }),
    ];
    for (let idx = 0; idx < invalidRecords.length; idx += 1) {
      const dir = join(root, `invalid-${idx}`, "peekfeed");
      const ctlPath = join(dir, "launcher.json");
      expect(() => writeLauncherControlFile(ctlPath, invalidRecords[idx] as LauncherControlRecord)).toThrow(
        /invalid launcher control record/i,
      );
      expect(existsSync(dir)).toBe(false);
      expect(existsSync(ctlPath)).toBe(false);
    }
  });

  test("stale dead-PID reclamation uses per-dead-inode lock without unlinking a live reclaimer's lock (M11)", () => {
    const ctlDir = join(root, "reclaim-dir");
    const ctlPath = join(ctlDir, "launcher.json");

    // Seed a dead-PID control file through the production writer so both POSIX mode bits (0600)
    // and Windows private ACLs (protected SID-only DACL) are established before testing reclamation.
    const deadRecord = makeRecord({ pid: 2_000_000_000, port: 43211, localUrl: "http://127.0.0.1:43211" });
    writeLauncherControlFile(ctlPath, deadRecord);
    const deadStat = lstatSync(ctlPath);

    const gen0LockPath = join(ctlDir, `.reclaim-${deadStat.dev}-${deadStat.ino}.lock`);
    const gen1LockPath = join(ctlDir, `.reclaim-${deadStat.dev}-${deadStat.ino}.1.lock`);
    const liveRecord = makeRecord({ port: 43212, localUrl: "http://127.0.0.1:43212" });
    const competitorRecord = makeRecord({ port: 43213, localUrl: "http://127.0.0.1:43213" });

    let competitorTested = false;
    const release = writeLauncherControlFile(ctlPath, liveRecord, {
      onPublicationStage(stage) {
        if (stage !== "before-reclaim-unlink" || competitorTested) return;
        competitorTested = true;
        // Winner holds the real gen-0 lock with a live PID (and real 0600 / Windows protected ACL).
        expect(existsSync(gen0LockPath)).toBe(true);
        const lockStatBefore = lstatSync(gen0LockPath);

        // Concurrent live competitor MUST fail closed without unlinking winner's lock or advancing to gen-1.
        expect(() => writeLauncherControlFile(ctlPath, competitorRecord)).toThrow(
          /currently reclaiming stale control file/i,
        );
        expect(existsSync(gen0LockPath)).toBe(true);
        const lockStatAfter = lstatSync(gen0LockPath);
        expect(lockStatAfter.dev).toBe(lockStatBefore.dev);
        expect(lockStatAfter.ino).toBe(lockStatBefore.ino);
        expect(existsSync(gen1LockPath)).toBe(false);
        expect(lstatSync(ctlPath).ino).toBe(deadStat.ino);
      },
    });
    try {
      expect(competitorTested).toBe(true);
      expect(readLauncherControlFile(ctlPath)).toEqual(liveRecord);
      expect(existsSync(gen0LockPath)).toBe(false);
      expect(existsSync(gen1LockPath)).toBe(false);
    } finally {
      release();
    }
  });

  test("crashed reclaimer (dead PID) leaving per-inode reclaim lock recovers cleanly via monotonic generation", () => {
    const ctlDir = join(root, "reclaim-crash-recovery");
    const ctlPath = join(ctlDir, "launcher.json");
    const controlFileModule = join(import.meta.dir, "..", "src", "server", "control-file.ts");

    // Seed a dead-PID control file via the production writer.
    const deadRecord = makeRecord({ pid: 2_000_000_000, port: 43271, localUrl: "http://127.0.0.1:43271" });
    writeLauncherControlFile(ctlPath, deadRecord);
    const deadStat = lstatSync(ctlPath);

    // Spawn a real subprocess that wins the gen-0 reclaim lock and crashes (process.exit(42))
    // right before unlinking the stale control file (skipping finally / lock cleanup).
    const crashScript = `
      import { writeLauncherControlFile } from ${JSON.stringify(controlFileModule)};
      const ctlPath = process.env.PF_TEST_CTL_PATH;
      const wsDir = process.env.PF_TEST_WS_DIR;
      writeLauncherControlFile(
        ctlPath,
        {
          pid: process.pid,
          port: 43272,
          localUrl: "http://127.0.0.1:43272",
          controlSecret: "c".repeat(48),
          workspaceDir: wsDir,
          startedAt: Date.now(),
        },
        {
          onPublicationStage(stage) {
            if (stage === "before-reclaim-unlink") {
              process.exit(42);
            }
          },
        },
      );
    `;

    const crashGen0 = spawnSync(process.execPath, ["-e", crashScript], {
      env: { ...process.env, PF_TEST_CTL_PATH: ctlPath, PF_TEST_WS_DIR: root },
      encoding: "utf8",
    });
    expect(crashGen0.status).toBe(42);
    expect(typeof crashGen0.pid).toBe("number");

    // Confirm gen-0 lock was published with the now-dead subprocess's PID and stale control file still exists.
    const gen0LockPath = join(ctlDir, `.reclaim-${deadStat.dev}-${deadStat.ino}.lock`);
    expect(existsSync(gen0LockPath)).toBe(true);
    const gen0Stat = lstatSync(gen0LockPath);
    const gen0Meta = JSON.parse(readFileSync(gen0LockPath, "utf8")) as {
      pid: number;
      deadDev: number;
      deadIno: number;
      gen: number;
    };
    expect(gen0Meta.pid).toBe(crashGen0.pid);
    expect(gen0Meta.deadDev).toBe(deadStat.dev);
    expect(gen0Meta.deadIno).toBe(deadStat.ino);
    expect(gen0Meta.gen).toBe(0);
    expect(lstatSync(ctlPath).ino).toBe(deadStat.ino);

    // Spawn a SECOND subprocess that supersedes dead gen-0 by publishing gen-1, and ALSO crashes
    // before unlinking the stale control file — proving gen-0 is NOT unlinked while stale target exists!
    const crashGen1 = spawnSync(process.execPath, ["-e", crashScript], {
      env: { ...process.env, PF_TEST_CTL_PATH: ctlPath, PF_TEST_WS_DIR: root },
      encoding: "utf8",
    });
    expect(crashGen1.status).toBe(42);
    expect(typeof crashGen1.pid).toBe("number");

    const gen1LockPath = join(ctlDir, `.reclaim-${deadStat.dev}-${deadStat.ino}.1.lock`);
    const gen2LockPath = join(ctlDir, `.reclaim-${deadStat.dev}-${deadStat.ino}.2.lock`);
    const gen3LockPath = join(ctlDir, `.reclaim-${deadStat.dev}-${deadStat.ino}.3.lock`);
    expect(existsSync(gen0LockPath)).toBe(true);
    expect(lstatSync(gen0LockPath).ino).toBe(gen0Stat.ino);
    expect(existsSync(gen1LockPath)).toBe(true);
    const gen1Stat = lstatSync(gen1LockPath);
    const gen1Meta = JSON.parse(readFileSync(gen1LockPath, "utf8")) as {
      pid: number;
      deadDev: number;
      deadIno: number;
      gen: number;
    };
    expect(gen1Meta.pid).toBe(crashGen1.pid);
    expect(gen1Meta.gen).toBe(1);
    expect(lstatSync(ctlPath).ino).toBe(deadStat.ino);

    // Without manually removing EITHER dead lock (gen-0 or gen-1), a subsequent launcher recovers cleanly
    // via gen-2. While it holds live gen-2, a concurrent competitor MUST fail closed without unlinking
    // gen-0, gen-1, or gen-2. After recovery succeeds, all reclaim locks are cleaned up.
    const recoveredRecord = makeRecord({ port: 43273, localUrl: "http://127.0.0.1:43273" });
    const concurrentRecord = makeRecord({ port: 43275, localUrl: "http://127.0.0.1:43275" });
    let liveGen2Checked = false;
    const release = writeLauncherControlFile(ctlPath, recoveredRecord, {
      onPublicationStage(stage) {
        if (stage !== "before-reclaim-unlink" || liveGen2Checked) return;
        liveGen2Checked = true;
        expect(existsSync(gen0LockPath)).toBe(true);
        expect(existsSync(gen1LockPath)).toBe(true);
        expect(existsSync(gen2LockPath)).toBe(true);
        const gen2Stat = lstatSync(gen2LockPath);

        expect(() => writeLauncherControlFile(ctlPath, concurrentRecord)).toThrow(
          /currently reclaiming stale control file/i,
        );
        expect(lstatSync(gen0LockPath).ino).toBe(gen0Stat.ino);
        expect(lstatSync(gen1LockPath).ino).toBe(gen1Stat.ino);
        expect(lstatSync(gen2LockPath).ino).toBe(gen2Stat.ino);
        expect(existsSync(gen3LockPath)).toBe(false);
      },
    });
    try {
      expect(liveGen2Checked).toBe(true);
      expect(readLauncherControlFile(ctlPath)).toEqual(recoveredRecord);
      const remainingReclaimLocks = readdirSync(ctlDir).filter((name) => name.startsWith(".reclaim-") && name.endsWith(".lock"));
      expect(remainingReclaimLocks).toEqual([]);
    } finally {
      release();
    }
  });

  test("corrupt or symlinked reclaim lock fails closed without unlinking or advancing generation", () => {
    const ctlDir = join(root, "reclaim-corrupt-lock");
    const ctlPath = join(ctlDir, "launcher.json");
    const controlFileModule = join(import.meta.dir, "..", "src", "server", "control-file.ts");

    const deadRecord = makeRecord({ pid: 2_000_000_000, port: 43274, localUrl: "http://127.0.0.1:43274" });
    writeLauncherControlFile(ctlPath, deadRecord);
    const deadStat = lstatSync(ctlPath);

    // Seed a real ACL/0600-compliant gen-0 lock via a crashed subprocess, then corrupt its contents in place
    // (preserving its POSIX 0600 mode and Windows protected SID-only DACL).
    const crashScript = `
      import { writeLauncherControlFile } from ${JSON.stringify(controlFileModule)};
      writeLauncherControlFile(
        process.env.PF_TEST_CTL_PATH,
        {
          pid: process.pid,
          port: 43276,
          localUrl: "http://127.0.0.1:43276",
          controlSecret: "d".repeat(48),
          workspaceDir: process.env.PF_TEST_WS_DIR,
          startedAt: Date.now(),
        },
        {
          onPublicationStage(stage) {
            if (stage === "before-reclaim-unlink") process.exit(42);
          },
        },
      );
    `;
    const seedCrash = spawnSync(process.execPath, ["-e", crashScript], {
      env: { ...process.env, PF_TEST_CTL_PATH: ctlPath, PF_TEST_WS_DIR: root },
      encoding: "utf8",
    });
    expect(seedCrash.status).toBe(42);

    // Case 1: corrupt/unparseable lock file at gen 0 must fail closed and stay untouched.
    const gen0LockPath = join(ctlDir, `.reclaim-${deadStat.dev}-${deadStat.ino}.lock`);
    const gen1LockPath = join(ctlDir, `.reclaim-${deadStat.dev}-${deadStat.ino}.1.lock`);
    writeFileSync(gen0LockPath, "not-valid-lock-metadata\n");
    expect(() => writeLauncherControlFile(ctlPath, makeRecord())).toThrow(/invalid reclaim lock/i);
    expect(existsSync(gen0LockPath)).toBe(true);
    expect(existsSync(gen1LockPath)).toBe(false);
    expect(lstatSync(ctlPath).ino).toBe(deadStat.ino);

    // Case 2: non-0600 (POSIX) reclaim lock fails closed without advancing or unlinking.
    if (process.platform !== "win32") {
      chmodSync(gen0LockPath, 0o644);
      expect(() => writeLauncherControlFile(ctlPath, makeRecord())).toThrow(/without mode 0600/i);
      expect(existsSync(gen0LockPath)).toBe(true);
      expect(existsSync(gen1LockPath)).toBe(false);
    }

    // Case 3: symlinked reclaim lock fails closed without advancing or unlinking.
    rmSync(gen0LockPath);
    const decoyTarget = join(root, "lock-decoy.txt");
    writeFileSync(decoyTarget, "2000000000\n", { mode: 0o600 });
    let createdSymlink = false;
    try {
      symlinkSync(decoyTarget, gen0LockPath);
      createdSymlink = true;
    } catch (err) {
      if (!(process.platform === "win32" && (err as NodeJS.ErrnoException)?.code === "EPERM")) {
        throw err;
      }
    }
    if (createdSymlink) {
      expect(() => writeLauncherControlFile(ctlPath, makeRecord())).toThrow(/symlink|non-regular/i);
      expect(lstatSync(gen0LockPath).isSymbolicLink()).toBe(true);
      expect(existsSync(gen1LockPath)).toBe(false);
    }
  });

  test("ensurePrivateDirNoSymlink and writeLauncherControlFile refuse symlinked directory without altering target mode", () => {
    const targetDir = join(root, "victim-dir");
    mkdirSync(targetDir, { mode: 0o755 });
    chmodSync(targetDir, 0o755);
    const linkDir = join(root, "symlinked-ctl-dir");
    symlinkSync(targetDir, linkDir, dirSymlinkType);

    expect(() => ensurePrivateDirNoSymlink(linkDir)).toThrow(/symlink|non-directory/i);
    if (process.platform !== "win32") {
      expect(statSync(targetDir).mode & 0o777).toBe(0o755);
    }

    expect(() => writeLauncherControlFile(join(linkDir, "launcher.json"), makeRecord())).toThrow(
      /symlink|non-directory/i,
    );
    if (process.platform !== "win32") {
      expect(statSync(targetDir).mode & 0o777).toBe(0o755);
    }
    expect(existsSync(join(targetDir, "launcher.json"))).toBe(false);

    // Also verify symlink pointing to a regular file at 0644 is refused without touching target permissions.
    const targetFile = join(root, "victim-file");
    writeFileSync(targetFile, "untouched\n", { mode: 0o644 });
    chmodSync(targetFile, 0o644);
    const linkToFile = join(root, "symlinked-ctl-file");
    let createdFileSymlink = false;
    try {
      symlinkSync(targetFile, linkToFile);
      createdFileSymlink = true;
    } catch (err) {
      if (!(process.platform === "win32" && (err as NodeJS.ErrnoException)?.code === "EPERM")) {
        throw err;
      }
    }
    if (createdFileSymlink) {
      expect(() => ensurePrivateDirNoSymlink(linkToFile)).toThrow(/symlink|non-directory/i);
      if (process.platform !== "win32") {
        expect(statSync(targetFile).mode & 0o777).toBe(0o644);
      }
    }
  });

  test("ensurePrivateDirNoSymlink enforces 0700 via fchmodSync on an O_DIRECTORY | O_NOFOLLOW fd", () => {
    const ctlDir = join(root, "fd-chmod-dir");
    mkdirSync(ctlDir, { mode: 0o755 });
    chmodSync(ctlDir, 0o755);

    const openCalls: Array<{ path: unknown; flags: unknown; fd: number }> = [];
    const fchmodCalls: Array<{ fd: number; mode: number }> = [];
    const closeCalls: number[] = [];

    const st = ensurePrivateDirNoSymlink(ctlDir, {
      openSync: ((p, flags, mode) => {
        const fd = openSync(p, flags, mode);
        openCalls.push({ path: p, flags, fd });
        return fd;
      }) as typeof openSync,
      fchmodSync: ((fd, mode) => {
        fchmodCalls.push({ fd, mode: Number(mode) });
        return fchmodSync(fd, mode);
      }) as typeof fchmodSync,
      closeSync: ((fd) => {
        closeCalls.push(fd);
        return closeSync(fd);
      }) as typeof closeSync,
    });

    expect(st.isDirectory()).toBe(true);
    if (process.platform !== "win32") {
      expect(statSync(ctlDir).mode & 0o777).toBe(0o700);
      expect(openCalls).toHaveLength(1);
      const flags = Number(openCalls[0]!.flags);
      if (constants.O_DIRECTORY) {
        expect((flags & constants.O_DIRECTORY) !== 0).toBe(true);
      }
      if (constants.O_NOFOLLOW) {
        expect((flags & constants.O_NOFOLLOW) !== 0).toBe(true);
      }
      expect(fchmodCalls).toEqual([{ fd: openCalls[0]!.fd, mode: 0o700 }]);
      expect(closeCalls).toEqual([openCalls[0]!.fd]);

      // A second invocation on the already-0700 directory verifies via fd without re-chmodding.
      fchmodCalls.length = 0;
      ensurePrivateDirNoSymlink(ctlDir, {
        fchmodSync: ((fd, mode) => {
          fchmodCalls.push({ fd, mode: Number(mode) });
          return fchmodSync(fd, mode);
        }) as typeof fchmodSync,
      });
      expect(fchmodCalls).toHaveLength(0);
    }
  });

  test("ensurePrivateDirNoSymlink blocks TOCTOU symlink or file swap between lstatSync and openSync", () => {
    if (process.platform === "win32") return;

    // 1. Directory replaced by symlink to victim dir (0755) right after lstatSync passes.
    const ctlDir = join(root, "toctou-dir");
    const movedDir = join(root, "toctou-moved");
    const victimDir = join(root, "toctou-victim-dir");
    mkdirSync(ctlDir, { mode: 0o755 });
    chmodSync(ctlDir, 0o755);
    mkdirSync(victimDir, { mode: 0o755 });
    chmodSync(victimDir, 0o755);

    let fchmodCalled = false;
    let swapped = false;
    expect(() =>
      ensurePrivateDirNoSymlink(ctlDir, {
        openSync: ((p, flags, mode) => {
          if (!swapped && p === ctlDir) {
            swapped = true;
            renameSync(ctlDir, movedDir);
            symlinkSync(victimDir, ctlDir);
          }
          return openSync(p, flags, mode);
        }) as typeof openSync,
        fchmodSync: ((fd, mode) => {
          fchmodCalled = true;
          return fchmodSync(fd, mode);
        }) as typeof fchmodSync,
      }),
    ).toThrow(/non-symlink directory/i);

    expect(swapped).toBe(true);
    expect(fchmodCalled).toBe(false);
    expect(statSync(victimDir).mode & 0o777).toBe(0o755);
    expect(statSync(movedDir).mode & 0o777).toBe(0o755);

    // 2. Directory replaced by regular file (0644) right after lstatSync passes.
    const ctlDir2 = join(root, "toctou-dir-2");
    const movedDir2 = join(root, "toctou-moved-2");
    mkdirSync(ctlDir2, { mode: 0o755 });
    chmodSync(ctlDir2, 0o755);

    let fchmodCalled2 = false;
    let swapped2 = false;
    expect(() =>
      ensurePrivateDirNoSymlink(ctlDir2, {
        openSync: ((p, flags, mode) => {
          if (!swapped2 && p === ctlDir2) {
            swapped2 = true;
            renameSync(ctlDir2, movedDir2);
            writeFileSync(ctlDir2, "not-a-dir\n", { mode: 0o644 });
            chmodSync(ctlDir2, 0o644);
          }
          return openSync(p, flags, mode);
        }) as typeof openSync,
        fchmodSync: ((fd, mode) => {
          fchmodCalled2 = true;
          return fchmodSync(fd, mode);
        }) as typeof fchmodSync,
      }),
    ).toThrow(/non-symlink directory/i);

    expect(swapped2).toBe(true);
    expect(fchmodCalled2).toBe(false);
    expect(statSync(ctlDir2).mode & 0o777).toBe(0o644);
  });

  test("ensurePrivateDirNoSymlink blocks symlink swap between openSync and fchmodSync without touching target or leaking fd", () => {
    if (process.platform === "win32") return;

    const ctlDir = join(root, "toctou-post-open");
    const movedDir = join(root, "toctou-post-open-moved");
    const victimDir = join(root, "toctou-post-open-victim");
    mkdirSync(ctlDir, { mode: 0o755 });
    chmodSync(ctlDir, 0o755);
    mkdirSync(victimDir, { mode: 0o755 });
    chmodSync(victimDir, 0o755);

    let openedFd: number | undefined;
    const closedFds: number[] = [];

    expect(() =>
      ensurePrivateDirNoSymlink(ctlDir, {
        openSync: ((p, flags, mode) => {
          openedFd = openSync(p, flags, mode);
          return openedFd;
        }) as typeof openSync,
        fchmodSync: ((fd, mode) => {
          renameSync(ctlDir, movedDir);
          symlinkSync(victimDir, ctlDir);
          return fchmodSync(fd, mode);
        }) as typeof fchmodSync,
        closeSync: ((fd) => {
          closedFds.push(fd);
          return closeSync(fd);
        }) as typeof closeSync,
      }),
    ).toThrow(/symlink|changed during verification/i);

    // fchmodSync only affected the original directory fd (movedDir), never the symlink target (victimDir).
    expect(statSync(victimDir).mode & 0o777).toBe(0o755);
    expect(statSync(movedDir).mode & 0o777).toBe(0o700);
    expect(openedFd).toBeDefined();
    expect(closedFds).toEqual([openedFd!]);
  });

  describe("POSIX ancestor ownership/permission policy and publication-time directory swap races", () => {
    test("POSIX rejects group/world-writable non-sticky ancestors, non-root sticky ancestors, and foreign-uid ancestors", () => {
      if (process.platform === "win32") return;
      const myUid = typeof process.getuid === "function" ? process.getuid() : 1000;

      // 1. Group-writable (0775), world-writable (0777), and non-root sticky (1777) ancestors all fail closed.
      for (const [label, badMode] of [
        ["group-writable-0775", 0o775],
        ["world-writable-0777", 0o777],
        ...(myUid !== 0 ? ([["non-root-sticky-1777", 0o1777]] as const) : []),
      ] as const) {
        const badParent = join(root, `bad-ancestor-${label}`);
        mkdirSync(badParent, { mode: 0o755 });
        chmodSync(badParent, badMode);
        const ctlDir = join(badParent, "peekfeed");
        const ctlPath = join(ctlDir, "launcher.json");

        expect(() => ensurePrivateDirNoSymlink(ctlDir)).toThrow(/group\/world-writable control ancestor/i);
        expect(() => writeLauncherControlFile(ctlPath, makeRecord())).toThrow(/group\/world-writable control ancestor/i);
        expect(existsSync(ctlDir)).toBe(false);
        expect(existsSync(ctlPath)).toBe(false);
        expect(readLauncherControlFile(ctlPath)).toBeUndefined();
      }

      // 2. Group/world-writable target control directory itself is refused without creating staging files.
      const writableTarget = join(root, "writable-target-dir");
      mkdirSync(writableTarget, { mode: 0o755 });
      chmodSync(writableTarget, 0o775);
      expect(() => ensurePrivateDirNoSymlink(writableTarget)).toThrow(/group\/world-writable control directory/i);
      expect(() => writeLauncherControlFile(join(writableTarget, "launcher.json"), makeRecord())).toThrow(
        /group\/world-writable control directory/i,
      );
      expect(readdirSync(writableTarget)).toEqual([]);

      // 3. Mocked root-owned non-sticky world-writable ancestor (uid=0, mode=0777) fails closed,
      // while root-owned sticky ancestor (uid=0, mode=1777, like /tmp) succeeds.
      const simulatedParent = join(root, "sim-root-parent");
      mkdirSync(simulatedParent, { mode: 0o755 });
      chmodSync(simulatedParent, 0o755);
      const makeOverriddenLstat = (target: string, overrides: { uid?: number; mode?: number }): typeof lstatSync =>
        ((p: Parameters<typeof lstatSync>[0], opts?: Parameters<typeof lstatSync>[1]) => {
          const st = lstatSync(p, opts as undefined);
          if (String(p) !== target) return st;
          return Object.assign(Object.create(Object.getPrototypeOf(st)), st, overrides);
        }) as typeof lstatSync;

      const rootNonStickyPath = join(simulatedParent, "root-non-sticky", "launcher.json");
      expect(() =>
        writeLauncherControlFile(rootNonStickyPath, makeRecord(), {
          lstatSync: makeOverriddenLstat(simulatedParent, { uid: 0, mode: 0o040777 }),
        }),
      ).toThrow(/group\/world-writable control ancestor/i);
      expect(existsSync(dirname(rootNonStickyPath))).toBe(false);

      const foreignOwnerPath = join(simulatedParent, "foreign-owner", "launcher.json");
      expect(() =>
        writeLauncherControlFile(foreignOwnerPath, makeRecord(), {
          lstatSync: makeOverriddenLstat(simulatedParent, { uid: myUid + 1, mode: 0o040755 }),
        }),
      ).toThrow(/untrusted uid/i);
      expect(existsSync(dirname(foreignOwnerPath))).toBe(false);

      const rootStickyPath = join(simulatedParent, "root-sticky-ok", "launcher.json");
      const releaseSticky = writeLauncherControlFile(rootStickyPath, makeRecord(), {
        lstatSync: makeOverriddenLstat(simulatedParent, { uid: 0, mode: 0o041777 }),
      });
      try {
        expect(existsSync(rootStickyPath)).toBe(true);
      } finally {
        releaseSticky();
      }
      expect(existsSync(rootStickyPath)).toBe(false);

      // 4. Downgrading a pre-existing parent to 0777 after creation makes readLauncherControlFile return undefined
      // and makes removeLauncherControlFile refuse to unlink the file.
      const downgradeParent = join(root, "downgrade-parent");
      mkdirSync(downgradeParent, { mode: 0o755 });
      chmodSync(downgradeParent, 0o755);
      const downgradedCtlPath = join(downgradeParent, "peekfeed", "launcher.json");
      const rec = makeRecord({ controlSecret: "d".repeat(48) });
      const releaseDowngraded = writeLauncherControlFile(downgradedCtlPath, rec);
      try {
        expect(readLauncherControlFile(downgradedCtlPath)).toEqual(rec);
        chmodSync(downgradeParent, 0o777);
        expect(readLauncherControlFile(downgradedCtlPath)).toBeUndefined();
        removeLauncherControlFile(downgradedCtlPath, { controlSecret: rec.controlSecret });
        expect(existsSync(downgradedCtlPath)).toBe(true);
      } finally {
        chmodSync(downgradeParent, 0o755);
        releaseDowngraded();
      }
      expect(existsSync(downgradedCtlPath)).toBe(false);
    });

    test("writeLauncherControlFile aborts fail-closed when directory is swapped AFTER ensurePrivateDirNoSymlink and BEFORE staging", () => {
      if (process.platform === "win32") return;

      const ctlDir = join(root, "race-stage-dir");
      const movedDir = join(root, "race-stage-moved");
      const replacementDir = join(root, "race-stage-replacement");
      mkdirSync(ctlDir, { mode: 0o700 });
      chmodSync(ctlDir, 0o700);
      mkdirSync(replacementDir, { mode: 0o700 });
      chmodSync(replacementDir, 0o700);

      const decoyTarget = join(replacementDir, "launcher.json");
      const decoyContent = "DO-NOT-TOUCH-REPLACEMENT\n";
      writeFileSync(decoyTarget, decoyContent, { mode: 0o600 });
      const decoyStatBefore = lstatSync(decoyTarget);

      let swapped = false;
      let stagingOpened = false;
      let secretWritten = false;
      let linked = false;
      let unlinked = false;

      expect(() =>
        writeLauncherControlFile(join(ctlDir, "launcher.json"), makeRecord({ controlSecret: "r".repeat(48) }), {
          onPublicationStage: (stage) => {
            if (stage === "before-stage" && !swapped) {
              swapped = true;
              renameSync(ctlDir, movedDir);
              renameSync(replacementDir, ctlDir);
            }
          },
          openSync: ((p, flags, mode) => {
            if (String(p).includes(".launcher-")) stagingOpened = true;
            return openSync(p, flags, mode);
          }) as typeof openSync,
          writeFileSync: ((fd, data, opts) => {
            secretWritten = true;
            return writeFileSync(fd, data, opts);
          }) as typeof writeFileSync,
          linkSync: ((src, dst) => {
            linked = true;
            throw new Error(`linkSync should not be called: ${String(src)} -> ${String(dst)}`);
          }) as typeof linkSync,
          unlinkSync: ((p) => {
            unlinked = true;
            throw new Error(`unlinkSync should not be called: ${String(p)}`);
          }) as typeof unlinkSync,
        }),
      ).toThrow(/control directory changed before operation/i);

      expect(swapped).toBe(true);
      expect(stagingOpened).toBe(false);
      expect(secretWritten).toBe(false);
      expect(linked).toBe(false);
      expect(unlinked).toBe(false);

      // Replacement tree (now at ctlDir) is completely untouched.
      const decoyAtCtlDir = join(ctlDir, "launcher.json");
      expect(readdirSync(ctlDir)).toEqual(["launcher.json"]);
      expect(readFileSync(decoyAtCtlDir, "utf8")).toBe(decoyContent);
      expect(lstatSync(decoyAtCtlDir).ino).toBe(decoyStatBefore.ino);
      expect(readdirSync(movedDir)).toEqual([]);
    });

    test("writeLauncherControlFile aborts fail-closed when directory is swapped BEFORE linkSync and NEVER links or unlinks replacement tree", () => {
      if (process.platform === "win32") return;

      const ctlDir = join(root, "race-link-dir");
      const movedDir = join(root, "race-link-moved");
      const replacementDir = join(root, "race-link-replacement");
      mkdirSync(ctlDir, { mode: 0o700 });
      chmodSync(ctlDir, 0o700);
      mkdirSync(replacementDir, { mode: 0o700 });
      chmodSync(replacementDir, 0o700);

      const decoyTargetContent = "REPLACEMENT-LAUNCHER-UNTOUCHED\n";
      writeFileSync(join(replacementDir, "launcher.json"), decoyTargetContent, { mode: 0o600 });
      const decoyTargetIno = lstatSync(join(replacementDir, "launcher.json")).ino;

      let swapped = false;
      let capturedStageName = "";
      let decoyStageIno = 0;
      let linkAttempted = false;
      const unlinkCalls: string[] = [];

      expect(() =>
        writeLauncherControlFile(join(ctlDir, "launcher.json"), makeRecord({ controlSecret: "l".repeat(48) }), {
          onPublicationStage: (stage, ctx) => {
            if (stage === "before-link" && !swapped) {
              swapped = true;
              // Plant a decoy file in replacementDir with the EXACT staging basename so any unguarded
              // staging cleanup would unlink the wrong file in the swapped directory.
              capturedStageName = ctx.stagingPath!.slice(ctx.dir.length + 1);
              const decoyStagePath = join(replacementDir, capturedStageName);
              writeFileSync(decoyStagePath, "DECOY-STAGE-DO-NOT-UNLINK\n", { mode: 0o600 });
              decoyStageIno = lstatSync(decoyStagePath).ino;
              renameSync(ctlDir, movedDir);
              renameSync(replacementDir, ctlDir);
            }
          },
          linkSync: (() => {
            linkAttempted = true;
            throw new Error("linkSync must never be called after directory swap");
          }) as typeof linkSync,
          unlinkSync: ((p) => {
            unlinkCalls.push(String(p));
            throw new Error(`unlinkSync must never be called on swapped directory: ${String(p)}`);
          }) as typeof unlinkSync,
        }),
      ).toThrow(/control directory changed before operation/i);

      expect(swapped).toBe(true);
      expect(linkAttempted).toBe(false);
      expect(unlinkCalls).toEqual([]);

      // Both decoy files inside the replacement tree (now at ctlDir) survive untouched with original inodes.
      expect(readFileSync(join(ctlDir, "launcher.json"), "utf8")).toBe(decoyTargetContent);
      expect(lstatSync(join(ctlDir, "launcher.json")).ino).toBe(decoyTargetIno);
      expect(readFileSync(join(ctlDir, capturedStageName), "utf8")).toBe("DECOY-STAGE-DO-NOT-UNLINK\n");
      expect(lstatSync(join(ctlDir, capturedStageName)).ino).toBe(decoyStageIno);
    });

    test("writeLauncherControlFile aborts fail-closed if an ancestor becomes group/world-writable before linkSync", () => {
      if (process.platform === "win32") return;

      const parentDir = join(root, "race-ancestor-parent");
      mkdirSync(parentDir, { mode: 0o755 });
      chmodSync(parentDir, 0o755);
      const ctlDir = join(parentDir, "peekfeed");
      const ctlPath = join(ctlDir, "launcher.json");

      let linkAttempted = false;
      try {
        expect(() =>
          writeLauncherControlFile(ctlPath, makeRecord({ controlSecret: "a".repeat(48) }), {
            onPublicationStage: (stage) => {
              if (stage === "before-link") {
                chmodSync(parentDir, 0o777);
              }
            },
            linkSync: (() => {
              linkAttempted = true;
              throw new Error("linkSync must never run under untrusted ancestor");
            }) as typeof linkSync,
          }),
        ).toThrow(/group\/world-writable control ancestor/i);
        expect(linkAttempted).toBe(false);
        expect(existsSync(ctlPath)).toBe(false);
      } finally {
        chmodSync(parentDir, 0o755);
      }
    });

    test("stale reclamation and release() refuse to unlink a swapped replacement directory's control file", () => {
      if (process.platform === "win32") return;

      // Part A: Swap right before stale reclamation unlink.
      const reclaimDir = join(root, "race-reclaim-dir");
      const reclaimMoved = join(root, "race-reclaim-moved");
      const reclaimReplacement = join(root, "race-reclaim-replacement");
      mkdirSync(reclaimDir, { mode: 0o700 });
      chmodSync(reclaimDir, 0o700);
      mkdirSync(reclaimReplacement, { mode: 0o700 });
      chmodSync(reclaimReplacement, 0o700);

      const deadRecord = makeRecord({ pid: 2_000_000_001, port: 43221, localUrl: "http://127.0.0.1:43221" });
      writeFileSync(join(reclaimDir, "launcher.json"), `${JSON.stringify(deadRecord)}\n`, { mode: 0o600 });
      chmodSync(join(reclaimDir, "launcher.json"), 0o600);

      const victimRaw = "VICTIM-FILE-MUST-SURVIVE\n";
      writeFileSync(join(reclaimReplacement, "launcher.json"), victimRaw, { mode: 0o600 });
      const victimIno = lstatSync(join(reclaimReplacement, "launcher.json")).ino;

      let reclaimSwapped = false;
      expect(() =>
        writeLauncherControlFile(join(reclaimDir, "launcher.json"), makeRecord({ controlSecret: "m".repeat(48) }), {
          onPublicationStage: (stage) => {
            if (stage === "before-reclaim-unlink" && !reclaimSwapped) {
              reclaimSwapped = true;
              renameSync(reclaimDir, reclaimMoved);
              renameSync(reclaimReplacement, reclaimDir);
            }
          },
        }),
      ).toThrow(/control directory changed before operation/i);

      expect(reclaimSwapped).toBe(true);
      expect(readFileSync(join(reclaimDir, "launcher.json"), "utf8")).toBe(victimRaw);
      expect(lstatSync(join(reclaimDir, "launcher.json")).ino).toBe(victimIno);

      // Part B: Swap right before release() / removeLauncherControlFile().
      const removeDir = join(root, "race-remove-dir");
      const removeMoved = join(root, "race-remove-moved");
      const removeReplacement = join(root, "race-remove-replacement");
      mkdirSync(removeDir, { mode: 0o700 });
      chmodSync(removeDir, 0o700);
      mkdirSync(removeReplacement, { mode: 0o700 });
      chmodSync(removeReplacement, 0o700);

      const liveRecord = makeRecord({ controlSecret: "q".repeat(48) });
      const release = writeLauncherControlFile(join(removeDir, "launcher.json"), liveRecord);

      // Even if the swapped replacement dir holds a file with identical contents (including controlSecret),
      // release() checks pinned (dirDev, dirIno) and (dev, ino) and MUST NOT unlink it.
      const replacementTarget = join(removeReplacement, "launcher.json");
      writeFileSync(replacementTarget, `${JSON.stringify(liveRecord)}\n`, { mode: 0o600 });
      chmodSync(replacementTarget, 0o600);
      const replacementTargetIno = lstatSync(replacementTarget).ino;

      renameSync(removeDir, removeMoved);
      renameSync(removeReplacement, removeDir);
      release();

      expect(existsSync(join(removeDir, "launcher.json"))).toBe(true);
      expect(lstatSync(join(removeDir, "launcher.json")).ino).toBe(replacementTargetIno);
      // Original file in moved dir is also still intact since path no longer resolves to it.
      expect(existsSync(join(removeMoved, "launcher.json"))).toBe(true);
    });
  });

  describe("Windows (win32) ACL enforcement", () => {
    const syntheticAccount = "SYNTHHOST\\alice";
    const syntheticSid = "S-1-5-21-1000-2000-3000-1001";
    const otherSid = "S-1-5-21-1000-2000-3000-500";
    const peerSid = "S-1-5-21-1000-2000-3000-1002";
    const systemSid = "S-1-5-18";
    const adminsSid = "S-1-5-32-544";
    const trustedInstallerSid = "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464";
    const usersSid = "S-1-5-32-545";
    const authenticatedUsersSid = "S-1-5-11";
    const everyoneSid = "S-1-1-0";
    const creatorOwnerSid = "S-1-3-0";

    const WIN_FULL_CONTROL = 0x001f01ff;
    const WIN_READ_EXECUTE_SYNC = 0x001200a9;
    const WIN_APPEND_DATA = 0x00000004;
    const WIN_MODIFY = 0x001301bf;

    type MockWinAce = {
      sid: string;
      type: "Allow" | "Deny";
      rights: number;
      inherited: boolean;
      inheritanceFlags: number;
      propagationFlags: number;
    };
    type MockWinSd = {
      ownerSid: string;
      protected: boolean;
      aces: MockWinAce[];
    };

    const makePrivateSd = (isDir: boolean, ownerSid = syntheticSid): MockWinSd => ({
      ownerSid,
      protected: true,
      aces: [
        {
          sid: syntheticSid,
          type: "Allow",
          rights: WIN_FULL_CONTROL,
          inherited: false,
          inheritanceFlags: isDir ? 3 : 0,
          propagationFlags: 0,
        },
      ],
    });

    const makeSystemAncestorSd = (): MockWinSd => ({
      ownerSid: systemSid,
      protected: false,
      aces: [
        { sid: systemSid, type: "Allow", rights: WIN_FULL_CONTROL, inherited: false, inheritanceFlags: 3, propagationFlags: 0 },
        { sid: adminsSid, type: "Allow", rights: WIN_FULL_CONTROL, inherited: false, inheritanceFlags: 3, propagationFlags: 0 },
        { sid: usersSid, type: "Allow", rights: WIN_READ_EXECUTE_SYNC, inherited: false, inheritanceFlags: 3, propagationFlags: 0 },
        { sid: authenticatedUsersSid, type: "Allow", rights: WIN_READ_EXECUTE_SYNC, inherited: false, inheritanceFlags: 3, propagationFlags: 0 },
        { sid: creatorOwnerSid, type: "Allow", rights: WIN_FULL_CONTROL, inherited: false, inheritanceFlags: 3, propagationFlags: 2 },
      ],
    });

    let savedSystemRoot: string | undefined;
    let savedSystemRootUpper: string | undefined;
    let savedWindir: string | undefined;
    let savedWindirLower: string | undefined;

    beforeEach(() => {
      savedSystemRoot = process.env.SystemRoot;
      savedSystemRootUpper = process.env.SYSTEMROOT;
      savedWindir = process.env.WINDIR;
      savedWindirLower = process.env.windir;
      // Delete ALL case variants BEFORE setting SystemRoot (Windows process.env is case-insensitive!).
      delete process.env.SystemRoot;
      delete process.env.SYSTEMROOT;
      delete process.env.WINDIR;
      delete process.env.windir;
      process.env.SystemRoot = "C:\\Windows";
    });

    afterEach(() => {
      delete process.env.SystemRoot;
      delete process.env.SYSTEMROOT;
      delete process.env.WINDIR;
      delete process.env.windir;
      if (process.platform === "win32") {
        const sr = savedSystemRoot ?? savedSystemRootUpper;
        const wd = savedWindir ?? savedWindirLower;
        if (sr !== undefined) process.env.SystemRoot = sr;
        if (wd !== undefined) process.env.WINDIR = wd;
      } else {
        if (savedSystemRoot !== undefined) process.env.SystemRoot = savedSystemRoot;
        if (savedSystemRootUpper !== undefined) process.env.SYSTEMROOT = savedSystemRootUpper;
        if (savedWindir !== undefined) process.env.WINDIR = savedWindir;
        if (savedWindirLower !== undefined) process.env.windir = savedWindirLower;
      }
    });

    const createMockWindowsExecFile = (options: {
      whoamiOutput?: string;
      whoamiError?: Error;
      icaclsGrantError?: Error;
      sdOutput?: (targetPath: string, isDir: boolean) => MockWinSd | string;
      sdError?: Error | ((targetPath: string) => Error | undefined);
      calls?: Array<{ file: string; args: string[]; env?: NodeJS.ProcessEnv }>;
    } = {}): typeof execFileSync => {
      const granted = new Map<string, boolean>();
      return ((file: string, args: readonly string[] = [], execOpts?: { env?: NodeJS.ProcessEnv }) => {
        const argList = [...args];
        options.calls?.push({ file, args: argList, env: execOpts?.env });
        const lowerFile = file.toLowerCase();
        if (lowerFile === "c:\\windows\\system32\\whoami.exe") {
          if (options.whoamiError) throw options.whoamiError;
          return options.whoamiOutput ?? `"${syntheticAccount}","${syntheticSid}"\r\n`;
        }
        if (lowerFile === "c:\\windows\\system32\\icacls.exe") {
          const targetPath = argList[0] ?? "";
          if (argList.includes("/inheritance:r")) {
            if (options.icaclsGrantError) throw options.icaclsGrantError;
            const grantSpec = argList[argList.indexOf("/grant:r") + 1] ?? "";
            granted.set(targetPath, grantSpec.includes("(OI)(CI)F"));
            return `processed file: ${targetPath}\r\nSuccessfully processed 1 files; Failed processing 0 files\r\n`;
          }
          throw new Error(`Unexpected icacls query invocation (verification must use PowerShell SIDs): ${argList.join(" ")}`);
        }
        if (lowerFile === "c:\\windows\\system32\\windowspowershell\\v1.0\\powershell.exe") {
          const targetPath = execOpts?.env?.PEEKFEED_ACL_PATH ?? "";
          if (!targetPath) {
            throw new Error("Missing PEEKFEED_ACL_PATH env var for security descriptor inspection");
          }
          if (options.sdError) {
            const err = typeof options.sdError === "function" ? options.sdError(targetPath) : options.sdError;
            if (err) throw err;
          }
          const isDir = granted.get(targetPath) ?? (() => {
            try {
              return lstatSync(targetPath).isDirectory();
            } catch {
              return false;
            }
          })();
          if (options.sdOutput) {
            const out = options.sdOutput(targetPath, isDir);
            return typeof out === "string" ? out : `${JSON.stringify(out)}\r\n`;
          }
          return `${JSON.stringify(makePrivateSd(isDir))}\r\n`;
        }
        throw new Error(`Unexpected Windows tool invocation: ${file}`);
      }) as typeof execFileSync;
    };

    test("win32 locks down dir and staging file ACLs via icacls and verifies SID descriptors BEFORE writing controlSecret", () => {
      const ctlDir = join(root, "win-acl-ok", "peekfeed");
      const ctlPath = join(ctlDir, "launcher.json");
      const record = makeRecord({ controlSecret: "w".repeat(48) });
      const events: string[] = [];
      const execCalls: Array<{ file: string; args: string[]; env?: NodeJS.ProcessEnv }> = [];
      let fchmodCalled = false;

      const baseExec = createMockWindowsExecFile({ calls: execCalls });
      const winOps: ControlFileFsDeps = {
        platform: "win32",
        execFileSync: ((file: string, args?: readonly string[], opts?: unknown) => {
          const argList = [...(args ?? [])];
          if (argList.includes("/inheritance:r")) {
            const grantSpec = argList[argList.indexOf("/grant:r") + 1] ?? "";
            events.push(grantSpec.includes("(OI)(CI)F") ? "acl:dir" : "acl:file");
          }
          return (baseExec as (f: string, a?: readonly string[], o?: unknown) => unknown)(file, args, opts);
        }) as typeof execFileSync,
        openSync: ((p, flags, mode) => {
          const pathStr = String(p);
          if (pathStr.includes(".launcher-")) {
            events.push("open:staging");
          }
          return openSync(p, flags, mode);
        }) as typeof openSync,
        writeFileSync: ((fd, data, opts) => {
          events.push("write:secret");
          return writeFileSync(fd, data, opts);
        }) as typeof writeFileSync,
        fchmodSync: ((fd, mode) => {
          fchmodCalled = true;
          return fchmodSync(fd, mode);
        }) as typeof fchmodSync,
      };

      const release = writeLauncherControlFile(ctlPath, record, winOps);
      try {
        // Directory ACL lockdown MUST happen before staging file creation, and staging file ACL
        // lockdown MUST happen before controlSecret is written.
        const dirAclIdx = events.lastIndexOf("acl:dir");
        const openStagingIdx = events.indexOf("open:staging");
        const fileAclIdx = events.indexOf("acl:file");
        const writeSecretIdx = events.indexOf("write:secret");
        expect(dirAclIdx).toBeGreaterThanOrEqual(0);
        expect(openStagingIdx).toBeGreaterThan(dirAclIdx);
        expect(fileAclIdx).toBeGreaterThan(openStagingIdx);
        expect(writeSecretIdx).toBeGreaterThan(fileAclIdx);
        expect(fchmodCalled).toBe(false);

        // Verify exact icacls flags (/L /inheritance:r /grant:r *<SID>:(OI)(CI)F) for ctlDir.
        const dirGrantCall = execCalls.find(
          (c) => c.args[0] === ctlDir && c.args.includes("/inheritance:r"),
        );
        expect(dirGrantCall).toBeDefined();
        expect(dirGrantCall!.args).toEqual([
          ctlDir,
          "/L",
          "/inheritance:r",
          "/grant:r",
          `*${syntheticSid}:(OI)(CI)F`,
        ]);

        // Verify PowerShell security descriptor inspection ran on ancestors AND ctlDir AND file.
        const psTargets = new Set(
          execCalls
            .filter((c) => c.file.toLowerCase().endsWith("powershell.exe"))
            .map((c) => c.env?.PEEKFEED_ACL_PATH),
        );
        expect(psTargets.has(root)).toBe(true);
        expect(psTargets.has(ctlDir)).toBe(true);

        // Reading back on win32 verifies ancestors, directory, and file SID descriptors and returns the record.
        expect(readLauncherControlFile(ctlPath, winOps)).toEqual(record);
      } finally {
        release();
      }
      expect(existsSync(ctlPath)).toBe(false);
    });

    test("win32 fails closed and never creates staging file or writes controlSecret when ACL lockdown or SID verification fails", () => {
      const failureCases: Array<{
        label: string;
        makeExec: (ctlDir: string) => typeof execFileSync;
        expectedError: RegExp;
      }> = [
        {
          label: "icacls non-zero exit",
          makeExec: () => createMockWindowsExecFile({ icaclsGrantError: new Error("icacls exited with status 5") }),
          expectedError: /failed to enforce private windows acl/i,
        },
        {
          label: "whoami failure",
          makeExec: () => createMockWindowsExecFile({ whoamiError: new Error("whoami unavailable") }),
          expectedError: /failed to resolve current windows user sid/i,
        },
        {
          label: "invalid SID from whoami",
          makeExec: () => createMockWindowsExecFile({ whoamiOutput: `"${syntheticAccount}","not-a-sid"\r\n` }),
          expectedError: /invalid account or sid/i,
        },
        {
          label: "extra unauthorized explicit ACE (Everyone) remains on directory",
          makeExec: (ctlDir) =>
            createMockWindowsExecFile({
              sdOutput: (targetPath, isDir) => {
                if (targetPath !== ctlDir) return makePrivateSd(isDir);
                return {
                  ownerSid: syntheticSid,
                  protected: true,
                  aces: [
                    { sid: syntheticSid, type: "Allow", rights: WIN_FULL_CONTROL, inherited: false, inheritanceFlags: 3, propagationFlags: 0 },
                    { sid: everyoneSid, type: "Allow", rights: WIN_READ_EXECUTE_SYNC, inherited: false, inheritanceFlags: 3, propagationFlags: 0 },
                  ],
                };
              },
            }),
          expectedError: /unauthorized windows acl sid "S-1-1-0"/i,
        },
        {
          label: "unprotected DACL inheritance on directory",
          makeExec: (ctlDir) =>
            createMockWindowsExecFile({
              sdOutput: (targetPath, isDir) => {
                if (targetPath !== ctlDir) return makePrivateSd(isDir);
                return {
                  ownerSid: syntheticSid,
                  protected: false,
                  aces: [
                    { sid: syntheticSid, type: "Allow", rights: WIN_FULL_CONTROL, inherited: false, inheritanceFlags: 3, propagationFlags: 0 },
                  ],
                };
              },
            }),
          expectedError: /unprotected windows dacl inheritance/i,
        },
        {
          label: "inherited ACE still present on directory",
          makeExec: (ctlDir) =>
            createMockWindowsExecFile({
              sdOutput: (targetPath, isDir) => {
                if (targetPath !== ctlDir) return makePrivateSd(isDir);
                return {
                  ownerSid: syntheticSid,
                  protected: true,
                  aces: [
                    { sid: syntheticSid, type: "Allow", rights: WIN_FULL_CONTROL, inherited: true, inheritanceFlags: 3, propagationFlags: 0 },
                  ],
                };
              },
            }),
          expectedError: /inherited, inherit-only, or deny/i,
        },
        {
          label: "deny ACE present on directory",
          makeExec: (ctlDir) =>
            createMockWindowsExecFile({
              sdOutput: (targetPath, isDir) => {
                if (targetPath !== ctlDir) return makePrivateSd(isDir);
                return {
                  ownerSid: syntheticSid,
                  protected: true,
                  aces: [
                    { sid: syntheticSid, type: "Deny", rights: WIN_FULL_CONTROL, inherited: false, inheritanceFlags: 3, propagationFlags: 0 },
                  ],
                };
              },
            }),
          expectedError: /inherited, inherit-only, or deny/i,
        },
        {
          label: "missing (OI)(CI)(F) grant on directory",
          makeExec: (ctlDir) =>
            createMockWindowsExecFile({
              sdOutput: (targetPath, isDir) => {
                if (targetPath !== ctlDir) return makePrivateSd(isDir);
                return {
                  ownerSid: syntheticSid,
                  protected: true,
                  aces: [
                    { sid: syntheticSid, type: "Allow", rights: WIN_READ_EXECUTE_SYNC, inherited: false, inheritanceFlags: 3, propagationFlags: 0 },
                  ],
                };
              },
            }),
          expectedError: /missing required current-user full-control grant/i,
        },
      ];

      for (let i = 0; i < failureCases.length; i += 1) {
        const tc = failureCases[i]!;
        const ctlDir = join(root, `win-acl-fail-${i}`);
        mkdirSync(ctlDir, { mode: 0o755 });
        const ctlPath = join(ctlDir, "launcher.json");
        let stagingOpened = false;
        let secretWritten = false;

        expect(() =>
          writeLauncherControlFile(ctlPath, makeRecord({ controlSecret: "x".repeat(48) }), {
            platform: "win32",
            execFileSync: tc.makeExec(ctlDir),
            openSync: ((p, flags, mode) => {
              stagingOpened = true;
              return openSync(p, flags, mode);
            }) as typeof openSync,
            writeFileSync: ((fd, data, opts) => {
              secretWritten = true;
              return writeFileSync(fd, data, opts);
            }) as typeof writeFileSync,
          }),
        ).toThrow(tc.expectedError);

        expect(stagingOpened).toBe(false);
        expect(secretWritten).toBe(false);
        expect(existsSync(ctlPath)).toBe(false);
        expect(readdirSync(ctlDir)).toEqual([]);
      }
    });

    test("win32 compares strictly by SID so colliding lossy/non-ASCII principal display names and non-ASCII paths never bypass verification", () => {
      const nonAsciiDir = join(root, "ワークスペース-日本語", "peekfeed");
      mkdirSync(nonAsciiDir, { recursive: true, mode: 0o700 });
      const nonAsciiFile = join(nonAsciiDir, "launcher.json");
      writeFileSync(nonAsciiFile, `${JSON.stringify(makeRecord())}\n`, { mode: 0o600 });

      // Two distinct Windows accounts whose non-ASCII names collapse to the exact same lossy OEM display name
      // `"SYNTHHOST\\????"` (or replacement char `"\uFFFD"`), differing ONLY in their S-... SIDs!
      const lossyWhoami = `"SYNTHHOST\\????","${syntheticSid}"\r\n`;
      const replacementWhoami = `"SYNTHHOST\\\uFFFD\uFFFD\uFFFD","${syntheticSid}"\r\n`;

      for (const whoamiOutput of [lossyWhoami, replacementWhoami]) {
        const calls: Array<{ file: string; args: string[]; env?: NodeJS.ProcessEnv }> = [];
        // Unauthorized peer SID whose display name would also render as `"SYNTHHOST\\????"` on a non-UTF-8 code page.
        const collidingPeerExec = createMockWindowsExecFile({
          calls,
          whoamiOutput,
          sdOutput: () => ({
            ownerSid: syntheticSid,
            protected: true,
            aces: [
              { sid: syntheticSid, type: "Allow", rights: WIN_FULL_CONTROL, inherited: false, inheritanceFlags: 3, propagationFlags: 0 },
              { sid: peerSid, type: "Allow", rights: WIN_FULL_CONTROL, inherited: false, inheritanceFlags: 3, propagationFlags: 0 },
            ],
          }),
        });

        expect(() => verifyWindowsPrivateAcl(nonAsciiDir, { isDirectory: true }, collidingPeerExec)).toThrow(
          new RegExp(`unauthorized windows acl sid "${peerSid}"`, "i"),
        );
        expect(() => verifyWindowsPrivateAcl(nonAsciiFile, { isDirectory: false }, collidingPeerExec)).toThrow(
          new RegExp(`unauthorized windows acl sid "${peerSid}"`, "i"),
        );

        // Verify path was passed exclusively via PEEKFEED_ACL_PATH to PowerShell (and icacls was NEVER used for verification).
        expect(calls.some((c) => c.file.toLowerCase().endsWith("icacls.exe"))).toBe(false);
        const psCall = calls.find((c) => c.file.toLowerCase().endsWith("powershell.exe"));
        expect(psCall?.env?.PEEKFEED_ACL_PATH).toBe(nonAsciiDir);
        expect(psCall?.args[3]).toContain("Translate([Security.Principal.SecurityIdentifier]).Value");

        // When only current user SID (+ optional SYSTEM S-1-5-18 and Administrators S-1-5-32-544) are present,
        // verification passes even with lossy whoami account names and non-ASCII paths.
        const trustedExec = createMockWindowsExecFile({
          whoamiOutput,
          sdOutput: (_p, isDir) => ({
            ownerSid: syntheticSid,
            protected: true,
            aces: [
              { sid: syntheticSid, type: "Allow", rights: WIN_FULL_CONTROL, inherited: false, inheritanceFlags: isDir ? 3 : 0, propagationFlags: 0 },
              { sid: systemSid, type: "Allow", rights: WIN_FULL_CONTROL, inherited: false, inheritanceFlags: isDir ? 3 : 0, propagationFlags: 0 },
              { sid: adminsSid, type: "Allow", rights: WIN_FULL_CONTROL, inherited: false, inheritanceFlags: isDir ? 3 : 0, propagationFlags: 0 },
            ],
          }),
        });
        expect(() => verifyWindowsPrivateAcl(nonAsciiDir, { isDirectory: true }, trustedExec)).not.toThrow();
        expect(() => verifyWindowsPrivateAcl(nonAsciiFile, { isDirectory: false }, trustedExec)).not.toThrow();
      }
    });

    test("win32 verifies every ancestor directory via SID-based owner and DACL policy (allowing read/traverse system dirs, rejecting replaceable ancestors)", () => {
      const workspaceDir = join(root, "win-shared-ws");
      mkdirSync(workspaceDir, { mode: 0o755 });
      const ctlDir = join(workspaceDir, ".peekfeed");
      const ctlPath = join(ctlDir, "launcher.json");
      const record = makeRecord({ controlSecret: "v".repeat(48) });

      // 1. Standard Windows ancestor (owned by SYSTEM S-1-5-18 or Administrators S-1-5-32-544 with
      //    read/traverse-only ACEs for Users/Authenticated Users + InheritOnly CREATOR OWNER) is ALLOWED.
      const systemAncestorsExec = createMockWindowsExecFile({
        sdOutput: (targetPath, isDir) => {
          if (targetPath === workspaceDir) {
            return { ...makeSystemAncestorSd(), ownerSid: adminsSid };
          }
          if (targetPath === root || !targetPath.startsWith(ctlDir)) {
            return makeSystemAncestorSd();
          }
          return makePrivateSd(isDir);
        },
      });
      const releaseOk = writeLauncherControlFile(ctlPath, record, {
        platform: "win32",
        execFileSync: systemAncestorsExec,
      });
      try {
        expect(readLauncherControlFile(ctlPath, { platform: "win32", execFileSync: systemAncestorsExec })).toEqual(record);
      } finally {
        releaseOk();
      }
      expect(existsSync(ctlPath)).toBe(false);

      // 2. Ancestor owned by an untrusted SID fails closed before creating .peekfeed or staging.
      const untrustedOwnerDir = join(root, "win-untrusted-owner-ws");
      mkdirSync(untrustedOwnerDir, { mode: 0o755 });
      const untrustedOwnerExec = createMockWindowsExecFile({
        sdOutput: (targetPath, isDir) =>
          targetPath === untrustedOwnerDir ? { ...makePrivateSd(true), ownerSid: otherSid } : makePrivateSd(isDir),
      });
      expect(() =>
        verifyWindowsTrustedAncestor(untrustedOwnerDir, { isTargetDir: false }, untrustedOwnerExec),
      ).toThrow(/control ancestor owned by untrusted windows sid/i);
      expect(() =>
        writeLauncherControlFile(join(untrustedOwnerDir, ".peekfeed", "launcher.json"), record, {
          platform: "win32",
          execFileSync: untrustedOwnerExec,
        }),
      ).toThrow(/control ancestor owned by untrusted windows sid/i);
      expect(existsSync(join(untrustedOwnerDir, ".peekfeed"))).toBe(false);

      // 3. Ancestor granting ANY write/modify/delete/delete-child/add-subdir/change-perms/take-ownership/full-control
      //    right to any non-trusted SID (Users, Authenticated Users, Everyone, or peer user) MUST fail closed.
      const unsafeRightsCases: Array<{ label: string; sid: string; rights: number }> = [
        { label: "WriteData/CreateFiles", sid: usersSid, rights: 0x00000002 },
        { label: "AppendData/CreateDirectories", sid: authenticatedUsersSid, rights: 0x00000004 },
        { label: "DeleteSubdirectoriesAndFiles", sid: usersSid, rights: 0x00000040 },
        { label: "Delete", sid: peerSid, rights: 0x00010000 },
        { label: "ChangePermissions (WRITE_DAC)", sid: peerSid, rights: 0x00040000 },
        { label: "TakeOwnership (WRITE_OWNER)", sid: peerSid, rights: 0x00080000 },
        { label: "Modify", sid: usersSid, rights: WIN_MODIFY },
        { label: "FullControl", sid: everyoneSid, rights: WIN_FULL_CONTROL },
        { label: "GenericWrite", sid: peerSid, rights: 0x40000000 },
        { label: "GenericAll", sid: everyoneSid, rights: 0x10000000 },
      ];

      for (let i = 0; i < unsafeRightsCases.length; i += 1) {
        const tc = unsafeRightsCases[i]!;
        const badWs = join(root, `win-unsafe-ancestor-${i}`);
        mkdirSync(badWs, { mode: 0o755 });
        const badExec = createMockWindowsExecFile({
          sdOutput: (targetPath, isDir) => {
            if (targetPath !== badWs) return makePrivateSd(isDir);
            return {
              ownerSid: syntheticSid,
              protected: false,
              aces: [
                { sid: syntheticSid, type: "Allow", rights: WIN_FULL_CONTROL, inherited: false, inheritanceFlags: 3, propagationFlags: 0 },
                { sid: tc.sid, type: "Allow", rights: tc.rights, inherited: false, inheritanceFlags: 3, propagationFlags: 0 },
              ],
            };
          },
        });
        expect(() =>
          writeLauncherControlFile(join(badWs, ".peekfeed", "launcher.json"), record, {
            platform: "win32",
            execFileSync: badExec,
          }),
        ).toThrow(/granting unsafe windows rights/i);
        expect(existsSync(join(badWs, ".peekfeed"))).toBe(false);
      }
    });

    test("win32 inspects drive-letter roots for trusted owner SID and rejects child-deletion/takeover ACEs while accepting standard Windows C:\\ ACLs", () => {
      const makeStandardDriveRootSd = (ownerSid = trustedInstallerSid): MockWinSd => ({
        ownerSid,
        protected: false,
        aces: [
          { sid: systemSid, type: "Allow", rights: WIN_FULL_CONTROL, inherited: false, inheritanceFlags: 3, propagationFlags: 0 },
          { sid: adminsSid, type: "Allow", rights: WIN_FULL_CONTROL, inherited: false, inheritanceFlags: 3, propagationFlags: 0 },
          { sid: trustedInstallerSid, type: "Allow", rights: WIN_FULL_CONTROL, inherited: false, inheritanceFlags: 1, propagationFlags: 0 },
          { sid: usersSid, type: "Allow", rights: WIN_READ_EXECUTE_SYNC, inherited: false, inheritanceFlags: 3, propagationFlags: 0 },
          // Standard Windows C:\ ACL grants Authenticated Users AppendData/CreateDirectories (0x4) on C:\ itself
          // and InheritOnly Modify (IO) for newly created subfolders, neither of which can rename/delete existing children.
          { sid: authenticatedUsersSid, type: "Allow", rights: WIN_APPEND_DATA | 0x00100000, inherited: false, inheritanceFlags: 0, propagationFlags: 0 },
          { sid: authenticatedUsersSid, type: "Allow", rights: WIN_MODIFY, inherited: false, inheritanceFlags: 3, propagationFlags: 2 },
        ],
      });

      const fsRootPath = (() => {
        let cur = root;
        while (dirname(cur) !== cur) cur = dirname(cur);
        return cur;
      })();

      // 1. Standard Windows C:\ ACL owned by TrustedInstaller / SYSTEM / Administrators / current user is ACCEPTED.
      for (const ownerSid of [trustedInstallerSid, systemSid, adminsSid, syntheticSid]) {
        const okDriveExec = createMockWindowsExecFile({
          sdOutput: (targetPath, isDir) =>
            targetPath === "C:\\" || targetPath === fsRootPath ? makeStandardDriveRootSd(ownerSid) : makePrivateSd(isDir),
        });
        expect(() =>
          verifyWindowsTrustedAncestor("C:\\", { isTargetDir: false, isDriveRoot: true }, okDriveExec),
        ).not.toThrow();
        // Auto-detection from drive-letter path also works when isDriveRoot is omitted.
        expect(() =>
          verifyWindowsTrustedAncestor("C:\\", { isTargetDir: false }, okDriveExec),
        ).not.toThrow();
      }

      // End-to-end ancestor walk inspects the filesystem root and succeeds on a standard Windows C:\ ACL.
      const e2eOkDir = join(root, "win-drive-root-ok");
      mkdirSync(e2eOkDir, { mode: 0o755 });
      const e2eOkPath = join(e2eOkDir, ".peekfeed", "launcher.json");
      const e2eOkCalls: Array<{ file: string; args: string[]; env?: NodeJS.ProcessEnv }> = [];
      const e2eOkExec = createMockWindowsExecFile({
        calls: e2eOkCalls,
        sdOutput: (targetPath, isDir) =>
          targetPath === fsRootPath ? makeStandardDriveRootSd(trustedInstallerSid) : makePrivateSd(isDir),
      });
      const rec = makeRecord({ controlSecret: "d".repeat(48) });
      const release = writeLauncherControlFile(e2eOkPath, rec, { platform: "win32", execFileSync: e2eOkExec });
      try {
        const inspectedPaths = new Set(
          e2eOkCalls
            .filter((c) => c.file.toLowerCase().endsWith("powershell.exe"))
            .map((c) => c.env?.PEEKFEED_ACL_PATH),
        );
        expect(inspectedPaths.has(fsRootPath)).toBe(true);
        expect(readLauncherControlFile(e2eOkPath, { platform: "win32", execFileSync: e2eOkExec })).toEqual(rec);
      } finally {
        release();
      }

      // 2. Drive root owned by an untrusted SID MUST fail closed (direct and end-to-end).
      const untrustedRootExec = createMockWindowsExecFile({
        sdOutput: (targetPath, isDir) =>
          targetPath === "C:\\" || targetPath === fsRootPath ? makeStandardDriveRootSd(otherSid) : makePrivateSd(isDir),
      });
      expect(() =>
        verifyWindowsTrustedAncestor("C:\\", { isTargetDir: false, isDriveRoot: true }, untrustedRootExec),
      ).toThrow(/control drive root owned by untrusted windows sid/i);
      const untrustedRootWs = join(root, "win-drive-root-bad-owner");
      mkdirSync(untrustedRootWs, { mode: 0o755 });
      expect(() =>
        writeLauncherControlFile(join(untrustedRootWs, ".peekfeed", "launcher.json"), rec, {
          platform: "win32",
          execFileSync: untrustedRootExec,
        }),
      ).toThrow(/control drive root owned by untrusted windows sid/i);
      expect(existsSync(join(untrustedRootWs, ".peekfeed"))).toBe(false);

      // 3. Drive root granting child deletion, delete, ACL takeover, Modify, FullControl, GenericWrite, or GenericAll
      //    to a non-trusted SID MUST fail closed (direct and end-to-end).
      const unsafeDriveRootRights: Array<{ label: string; sid: string; rights: number }> = [
        { label: "DeleteSubdirectoriesAndFiles (DELETE_CHILD)", sid: peerSid, rights: 0x00000040 },
        { label: "Delete", sid: peerSid, rights: 0x00010000 },
        { label: "ChangePermissions (WRITE_DAC)", sid: peerSid, rights: 0x00040000 },
        { label: "TakeOwnership (WRITE_OWNER)", sid: peerSid, rights: 0x00080000 },
        { label: "Modify", sid: authenticatedUsersSid, rights: WIN_MODIFY },
        { label: "FullControl", sid: everyoneSid, rights: WIN_FULL_CONTROL },
        { label: "GenericWrite", sid: peerSid, rights: 0x40000000 },
        { label: "GenericAll", sid: everyoneSid, rights: 0x10000000 },
      ];

      for (let i = 0; i < unsafeDriveRootRights.length; i += 1) {
        const tc = unsafeDriveRootRights[i]!;
        const badRootSd: MockWinSd = {
          ...makeStandardDriveRootSd(trustedInstallerSid),
          aces: [
            ...makeStandardDriveRootSd(trustedInstallerSid).aces,
            { sid: tc.sid, type: "Allow", rights: tc.rights, inherited: false, inheritanceFlags: 3, propagationFlags: 0 },
          ],
        };
        const badRootExec = createMockWindowsExecFile({
          sdOutput: (targetPath, isDir) =>
            targetPath === "C:\\" || targetPath === fsRootPath ? badRootSd : makePrivateSd(isDir),
        });
        expect(() =>
          verifyWindowsTrustedAncestor("C:\\", { isTargetDir: false, isDriveRoot: true }, badRootExec),
        ).toThrow(/control drive root granting unsafe windows rights/i);

        const badWs = join(root, `win-drive-root-unsafe-${i}`);
        mkdirSync(badWs, { mode: 0o755 });
        expect(() =>
          writeLauncherControlFile(join(badWs, ".peekfeed", "launcher.json"), rec, {
            platform: "win32",
            execFileSync: badRootExec,
          }),
        ).toThrow(/control drive root granting unsafe windows rights/i);
        expect(existsSync(join(badWs, ".peekfeed"))).toBe(false);
      }
    });

    test("win32 aborts fail-closed across publication stages if an ancestor DACL becomes peer-writable mid-operation", () => {
      const stagesToTest: Array<{ stage: "before-stage" | "before-secret-write" | "before-link"; expectSecretWritten: boolean }> = [
        { stage: "before-stage", expectSecretWritten: false },
        { stage: "before-secret-write", expectSecretWritten: false },
        { stage: "before-link", expectSecretWritten: true },
      ];

      for (const tc of stagesToTest) {
        const parentWs = join(root, `win-race-${tc.stage}`);
        mkdirSync(parentWs, { mode: 0o755 });
        const ctlDir = join(parentWs, ".peekfeed");
        const ctlPath = join(ctlDir, "launcher.json");

        let ancestorWeakened = false;
        let secretWritten = false;
        let linkCalled = false;

        const dynamicExec = createMockWindowsExecFile({
          sdOutput: (targetPath, isDir) => {
            if (targetPath === parentWs && ancestorWeakened) {
              return {
                ownerSid: syntheticSid,
                protected: false,
                aces: [
                  { sid: syntheticSid, type: "Allow", rights: WIN_FULL_CONTROL, inherited: false, inheritanceFlags: 3, propagationFlags: 0 },
                  { sid: peerSid, type: "Allow", rights: WIN_MODIFY, inherited: false, inheritanceFlags: 3, propagationFlags: 0 },
                ],
              };
            }
            return makePrivateSd(isDir);
          },
        });

        expect(() =>
          writeLauncherControlFile(ctlPath, makeRecord({ controlSecret: "w".repeat(48) }), {
            platform: "win32",
            execFileSync: dynamicExec,
            onPublicationStage: (stage) => {
              if (stage === tc.stage) ancestorWeakened = true;
            },
            writeFileSync: ((fd, data, opts) => {
              secretWritten = true;
              return writeFileSync(fd, data, opts);
            }) as typeof writeFileSync,
            linkSync: (() => {
              linkCalled = true;
              throw new Error(`linkSync must never execute after ancestor became unsafe at ${tc.stage}`);
            }) as typeof linkSync,
          }),
        ).toThrow(/granting unsafe windows rights/i);

        expect(ancestorWeakened).toBe(true);
        expect(secretWritten).toBe(tc.expectSecretWritten);
        expect(linkCalled).toBe(false);
        expect(existsSync(ctlPath)).toBe(false);
      }

      // Verify stale-reclamation unlink also aborts fail-closed if a Windows ancestor becomes peer-writable
      // right before unlinking the existing control file.
      const reclaimWs = join(root, "win-race-reclaim");
      mkdirSync(reclaimWs, { mode: 0o755 });
      const reclaimCtlDir = join(reclaimWs, ".peekfeed");
      mkdirSync(reclaimCtlDir, { mode: 0o700 });
      const reclaimCtlPath = join(reclaimCtlDir, "launcher.json");
      const deadRec = makeRecord({ pid: 2_000_000_009, port: 43299, localUrl: "http://127.0.0.1:43299" });
      writeFileSync(reclaimCtlPath, `${JSON.stringify(deadRec)}\n`, { mode: 0o600 });
      const deadInoBefore = lstatSync(reclaimCtlPath).ino;
      let reclaimAncestorWeakened = false;
      const reclaimExec = createMockWindowsExecFile({
        sdOutput: (targetPath, isDir) => {
          if (targetPath === reclaimWs && reclaimAncestorWeakened) {
            return {
              ownerSid: syntheticSid,
              protected: false,
              aces: [
                { sid: syntheticSid, type: "Allow", rights: WIN_FULL_CONTROL, inherited: false, inheritanceFlags: 3, propagationFlags: 0 },
                { sid: peerSid, type: "Allow", rights: WIN_MODIFY, inherited: false, inheritanceFlags: 3, propagationFlags: 0 },
              ],
            };
          }
          return makePrivateSd(isDir);
        },
      });
      expect(() =>
        writeLauncherControlFile(reclaimCtlPath, makeRecord({ controlSecret: "y".repeat(48) }), {
          platform: "win32",
          execFileSync: reclaimExec,
          onPublicationStage: (stage) => {
            if (stage === "before-reclaim-unlink") reclaimAncestorWeakened = true;
          },
        }),
      ).toThrow(/granting unsafe windows rights/i);
      expect(reclaimAncestorWeakened).toBe(true);
      expect(existsSync(reclaimCtlPath)).toBe(true);
      expect(lstatSync(reclaimCtlPath).ino).toBe(deadInoBefore);

      // Also verify readLauncherControlFile returns undefined and removeLauncherControlFile refuses to unlink
      // if an ancestor becomes peer-writable before removal.
      const removeWs = join(root, "win-race-remove");
      mkdirSync(removeWs, { mode: 0o755 });
      const removeCtlPath = join(removeWs, ".peekfeed", "launcher.json");
      let removeAncestorWeakened = false;
      const removeExec = createMockWindowsExecFile({
        sdOutput: (targetPath, isDir) => {
          if (targetPath === removeWs && removeAncestorWeakened) {
            return {
              ownerSid: syntheticSid,
              protected: false,
              aces: [
                { sid: syntheticSid, type: "Allow", rights: WIN_FULL_CONTROL, inherited: false, inheritanceFlags: 3, propagationFlags: 0 },
                { sid: peerSid, type: "Allow", rights: 0x00000040, inherited: false, inheritanceFlags: 3, propagationFlags: 0 },
              ],
            };
          }
          return makePrivateSd(isDir);
        },
      });
      const rec = makeRecord({ controlSecret: "u".repeat(48) });
      const release = writeLauncherControlFile(removeCtlPath, rec, {
        platform: "win32",
        execFileSync: removeExec,
      });
      try {
        expect(readLauncherControlFile(removeCtlPath, { platform: "win32", execFileSync: removeExec })).toEqual(rec);
        removeAncestorWeakened = true;
        expect(readLauncherControlFile(removeCtlPath, { platform: "win32", execFileSync: removeExec })).toBeUndefined();
        removeLauncherControlFile(removeCtlPath, { controlSecret: rec.controlSecret }, {
          platform: "win32",
          execFileSync: removeExec,
        });
        expect(existsSync(removeCtlPath)).toBe(true);
      } finally {
        removeAncestorWeakened = false;
        release();
      }
      expect(existsSync(removeCtlPath)).toBe(false);
    });

    test("win32 staging file ACL failure fails closed without writing controlSecret or leaving temp files", () => {
      const ctlDir = join(root, "win-stage-acl-fail");
      mkdirSync(ctlDir, { mode: 0o755 });
      const ctlPath = join(ctlDir, "launcher.json");
      let secretWritten = false;
      const aclCalls: Array<{ path: string; isDirectory: boolean }> = [];

      expect(() =>
        writeLauncherControlFile(ctlPath, makeRecord({ controlSecret: "z".repeat(48) }), {
          platform: "win32",
          verifyWindowsTrustedAncestor: () => {},
          verifyWindowsPrivateAcl: () => {},
          enforceWindowsPrivateAcl: (targetPath, opts) => {
            aclCalls.push({ path: targetPath, isDirectory: opts.isDirectory });
            if (!opts.isDirectory) {
              throw new Error("simulated staging file ACL failure");
            }
          },
          writeFileSync: ((fd, data, opts) => {
            secretWritten = true;
            return writeFileSync(fd, data, opts);
          }) as typeof writeFileSync,
        }),
      ).toThrow(/simulated staging file ACL failure/i);

      expect(aclCalls).toHaveLength(2);
      expect(aclCalls[0]).toEqual({ path: ctlDir, isDirectory: true });
      expect(aclCalls[1]!.isDirectory).toBe(false);
      expect(secretWritten).toBe(false);
      expect(existsSync(ctlPath)).toBe(false);
      expect(readdirSync(ctlDir)).toEqual([]);
    });

    test("win32 refuses symlink/non-directory and detects directory swap during ACL enforcement", () => {
      const victimDir = join(root, "win-victim-dir");
      mkdirSync(victimDir, { mode: 0o755 });
      const symlinkDir = join(root, "win-symlink-dir");
      symlinkSync(victimDir, symlinkDir, dirSymlinkType);
      const regularFile = join(root, "win-regular-file");
      writeFileSync(regularFile, "not-a-dir\n");

      let aclCalled = false;
      let secretWritten = false;
      const failIfCalledOps: ControlFileFsDeps = {
        platform: "win32",
        verifyWindowsTrustedAncestor: () => {},
        verifyWindowsPrivateAcl: () => {},
        enforceWindowsPrivateAcl: () => {
          aclCalled = true;
        },
        writeFileSync: ((fd, data, opts) => {
          secretWritten = true;
          return writeFileSync(fd, data, opts);
        }) as typeof writeFileSync,
      };

      expect(() => ensurePrivateDirNoSymlink(symlinkDir, failIfCalledOps)).toThrow(/symlink|non-directory/i);
      expect(() => ensurePrivateDirNoSymlink(regularFile, failIfCalledOps)).toThrow(/symlink|non-directory/i);
      expect(() =>
        writeLauncherControlFile(join(symlinkDir, "launcher.json"), makeRecord(), failIfCalledOps),
      ).toThrow(/symlink|non-directory/i);
      expect(aclCalled).toBe(false);
      expect(secretWritten).toBe(false);
      expect(readdirSync(victimDir)).toEqual([]);

      // Directory swapped to a symlink while enforceWindowsPrivateAcl is running must fail closed
      // before any staging file is created or controlSecret is written.
      const swapDir = join(root, "win-swap-dir");
      const movedDir = join(root, "win-swap-moved");
      mkdirSync(swapDir, { mode: 0o755 });
      let stagingOpened = false;
      let secretWrittenAfterSwap = false;

      expect(() =>
        writeLauncherControlFile(join(swapDir, "launcher.json"), makeRecord(), {
          platform: "win32",
          verifyWindowsTrustedAncestor: () => {},
          verifyWindowsPrivateAcl: () => {},
          enforceWindowsPrivateAcl: (targetPath, opts) => {
            if (opts.isDirectory && targetPath === swapDir) {
              renameSync(swapDir, movedDir);
              symlinkSync(victimDir, swapDir, dirSymlinkType);
            }
          },
          openSync: ((p, flags, mode) => {
            stagingOpened = true;
            return openSync(p, flags, mode);
          }) as typeof openSync,
          writeFileSync: ((fd, data, opts) => {
            secretWrittenAfterSwap = true;
            return writeFileSync(fd, data, opts);
          }) as typeof writeFileSync,
        }),
      ).toThrow(/symlink|changed during verification/i);

      expect(stagingOpened).toBe(false);
      expect(secretWrittenAfterSwap).toBe(false);
      expect(readdirSync(victimDir)).toEqual([]);
      expect(readdirSync(movedDir)).toEqual([]);
    });

    test("win32 rejects mismatched owner SID even when DACL contains only the current user", () => {
      const ctlDir = join(root, "win-owner-mismatch");
      mkdirSync(ctlDir, { mode: 0o700 });
      const ctlPath = join(ctlDir, "launcher.json");
      const record = makeRecord({ controlSecret: "o".repeat(48) });
      writeFileSync(ctlPath, `${JSON.stringify(record)}\n`, { mode: 0o600 });

      const calls: Array<{ file: string; args: string[]; env?: NodeJS.ProcessEnv }> = [];
      const dirOwnedByOtherExec = createMockWindowsExecFile({
        calls,
        sdOutput: (targetPath, isDir) =>
          targetPath === ctlDir || targetPath === ctlPath
            ? makePrivateSd(targetPath === ctlDir, otherSid)
            : makePrivateSd(isDir),
      });

      // 1. Direct verifyWindowsPrivateAcl rejects both directory and file when owner SID mismatches.
      expect(() => verifyWindowsPrivateAcl(ctlDir, { isDirectory: true }, dirOwnedByOtherExec)).toThrow(
        /non-current windows sid/i,
      );
      expect(() => verifyWindowsPrivateAcl(ctlPath, { isDirectory: false }, dirOwnedByOtherExec)).toThrow(
        /non-current windows sid/i,
      );

      // Confirm powershell received target path via PEEKFEED_ACL_PATH env var and checks ReparsePoint.
      const psCall = calls.find((c) => c.file.toLowerCase().endsWith("powershell.exe"));
      expect(psCall).toBeDefined();
      expect(psCall!.args.slice(0, 3)).toEqual(["-NoProfile", "-NonInteractive", "-Command"]);
      expect(psCall!.args[3]).toContain("ReparsePoint");
      expect(psCall!.env?.PEEKFEED_ACL_PATH).toBe(ctlDir);

      // 2. ensurePrivateDirNoSymlink rejects directory owned by another SID.
      expect(() =>
        ensurePrivateDirNoSymlink(ctlDir, { platform: "win32", execFileSync: dirOwnedByOtherExec }),
      ).toThrow(/non-current windows sid/i);

      // 3. writeLauncherControlFile rejects directory owned by another SID before opening staging or writing secrets.
      let stagingOpened = false;
      let secretWritten = false;
      expect(() =>
        writeLauncherControlFile(join(ctlDir, "other.json"), record, {
          platform: "win32",
          execFileSync: dirOwnedByOtherExec,
          openSync: ((p, flags, mode) => {
            stagingOpened = true;
            return openSync(p, flags, mode);
          }) as typeof openSync,
          writeFileSync: ((fd, data, opts) => {
            secretWritten = true;
            return writeFileSync(fd, data, opts);
          }) as typeof writeFileSync,
        }),
      ).toThrow(/non-current windows sid/i);
      expect(stagingOpened).toBe(false);
      expect(secretWritten).toBe(false);

      // 4. writeLauncherControlFile also rejects when dir owner matches but staging file owner mismatches.
      const fileOwnedByOtherExec = createMockWindowsExecFile({
        sdOutput: (targetPath, isDir) =>
          targetPath.startsWith(ctlDir) && targetPath !== ctlDir
            ? makePrivateSd(false, otherSid)
            : makePrivateSd(isDir),
      });
      let secretWrittenOnFileMismatch = false;
      expect(() =>
        writeLauncherControlFile(join(ctlDir, "new-launcher.json"), record, {
          platform: "win32",
          execFileSync: fileOwnedByOtherExec,
          writeFileSync: ((fd, data, opts) => {
            secretWrittenOnFileMismatch = true;
            return writeFileSync(fd, data, opts);
          }) as typeof writeFileSync,
        }),
      ).toThrow(/non-current windows sid/i);
      expect(secretWrittenOnFileMismatch).toBe(false);

      // 5. readLauncherControlFile returns undefined (fails closed) when dir OR file owner SID mismatches.
      expect(readLauncherControlFile(ctlPath, { platform: "win32", execFileSync: dirOwnedByOtherExec })).toBeUndefined();
      expect(readLauncherControlFile(ctlPath, { platform: "win32", execFileSync: fileOwnedByOtherExec })).toBeUndefined();

      // 6. ReparsePoint/error exit or malformed owner SID / JSON output also fail closed.
      const reparseErrExec = createMockWindowsExecFile({
        sdError: new Error("powershell exited with status 2"),
      });
      expect(() => verifyWindowsPrivateAcl(ctlDir, { isDirectory: true }, reparseErrExec)).toThrow(
        /failed to verify windows security descriptor/i,
      );

      const malformedOwnerExec = createMockWindowsExecFile({
        sdOutput: () => JSON.stringify({ ...makePrivateSd(true), ownerSid: "not-a-valid-sid" }),
      });
      expect(() => verifyWindowsPrivateAcl(ctlDir, { isDirectory: true }, malformedOwnerExec)).toThrow(
        /unexpected owner sid output/i,
      );

      const emptyAcesExec = createMockWindowsExecFile({
        sdOutput: () => JSON.stringify({ ownerSid: syntheticSid, protected: true, aces: [] }),
      });
      expect(() => verifyWindowsPrivateAcl(ctlDir, { isDirectory: true }, emptyAcesExec)).toThrow(
        /no ace entries found/i,
      );

      // 7. Case-insensitive matching SID succeeds when DACL is valid.
      const lowercaseMatchExec = createMockWindowsExecFile({
        sdOutput: () => ({
          ownerSid: syntheticSid.toLowerCase(),
          protected: true,
          aces: [
            { sid: syntheticSid.toLowerCase(), type: "Allow", rights: WIN_FULL_CONTROL, inherited: false, inheritanceFlags: 3, propagationFlags: 0 },
          ],
        }),
      });
      expect(() => verifyWindowsPrivateAcl(ctlDir, { isDirectory: true }, lowercaseMatchExec)).not.toThrow();
    });

    test("win32 verifies ownership BEFORE invoking mutating icacls and retains post-change verification", () => {
      const ctlDir = join(root, "win-precheck-owner");
      mkdirSync(ctlDir, { mode: 0o700 });
      const ctlPath = join(ctlDir, "launcher.json");
      const record = makeRecord({ controlSecret: "v".repeat(48) });

      // 1. Existing directory owned by another SID: icacls MUST NOT be invoked at all.
      const dirCalls: Array<{ file: string; args: string[]; env?: NodeJS.ProcessEnv }> = [];
      const dirMismatchExec = createMockWindowsExecFile({
        calls: dirCalls,
        sdOutput: (targetPath, isDir) =>
          targetPath === ctlDir ? makePrivateSd(true, otherSid) : makePrivateSd(isDir),
      });
      expect(() =>
        ensurePrivateDirNoSymlink(ctlDir, { platform: "win32", execFileSync: dirMismatchExec }),
      ).toThrow(/non-current windows sid/i);
      expect(dirCalls.some((c) => c.file.toLowerCase().endsWith("icacls.exe"))).toBe(false);

      // 2. writeLauncherControlFile on a directory owned by another SID: icacls MUST NOT be invoked.
      const writeDirCalls: Array<{ file: string; args: string[]; env?: NodeJS.ProcessEnv }> = [];
      const writeDirMismatchExec = createMockWindowsExecFile({
        calls: writeDirCalls,
        sdOutput: (targetPath, isDir) =>
          targetPath === ctlDir ? makePrivateSd(true, otherSid) : makePrivateSd(isDir),
      });
      expect(() =>
        writeLauncherControlFile(ctlPath, record, { platform: "win32", execFileSync: writeDirMismatchExec }),
      ).toThrow(/non-current windows sid/i);
      expect(writeDirCalls.some((c) => c.file.toLowerCase().endsWith("icacls.exe"))).toBe(false);

      // 3. Pre-check PowerShell/reparse-point error also aborts BEFORE invoking icacls.
      const reparseCalls: Array<{ file: string; args: string[]; env?: NodeJS.ProcessEnv }> = [];
      const reparseFailExec = createMockWindowsExecFile({
        calls: reparseCalls,
        sdError: (targetPath) => (targetPath === ctlDir ? new Error("powershell exited with status 2") : undefined),
      });
      expect(() =>
        ensurePrivateDirNoSymlink(ctlDir, { platform: "win32", execFileSync: reparseFailExec }),
      ).toThrow(/failed to verify windows security descriptor/i);
      expect(reparseCalls.some((c) => c.file.toLowerCase().endsWith("icacls.exe"))).toBe(false);

      // 4. Post-change ownership verification is retained: if pre-check matches so icacls runs,
      //    a post-change owner mismatch still fails closed.
      const postMismatchCalls: Array<{ file: string; args: string[]; env?: NodeJS.ProcessEnv }> = [];
      let icaclsRan = false;
      const basePostExec = createMockWindowsExecFile({
        calls: postMismatchCalls,
        sdOutput: (targetPath, isDir) =>
          targetPath === ctlDir && icaclsRan ? makePrivateSd(true, otherSid) : makePrivateSd(isDir),
      });
      const postMismatchExec = ((file: string, args?: readonly string[], opts?: unknown) => {
        if (file.toLowerCase().endsWith("icacls.exe")) icaclsRan = true;
        return (basePostExec as (f: string, a?: readonly string[], o?: unknown) => unknown)(file, args, opts);
      }) as typeof execFileSync;
      expect(() =>
        ensurePrivateDirNoSymlink(ctlDir, { platform: "win32", execFileSync: postMismatchExec }),
      ).toThrow(/non-current windows sid/i);
      expect(icaclsRan).toBe(true);
    });

    test("win32 reclamation aborts without unlinking existing control file when destination ACL verification fails", () => {
      const ctlDir = join(root, "win-reclaim-acl-fail");
      mkdirSync(ctlDir, { mode: 0o700 });
      const ctlPath = join(ctlDir, "launcher.json");

      // Seed an existing live launcher's control file (distinct live PID so clobbering it would be a live takeover).
      const liveOtherPid = process.ppid > 0 && process.ppid !== process.pid ? process.ppid : 1;
      const existingRecord = makeRecord({
        pid: liveOtherPid,
        port: 43255,
        localUrl: "http://127.0.0.1:43255",
        controlSecret: "e".repeat(48),
      });
      const existingRaw = `${JSON.stringify(existingRecord)}\n`;
      writeFileSync(ctlPath, existingRaw, { mode: 0o600 });
      const beforeStat = lstatSync(ctlPath);

      // Case A: verifyWindowsPrivateAcl fails ONLY for the existing destination ctlPath (dir & staging pass).
      const replacementRecord = makeRecord({
        port: 43256,
        localUrl: "http://127.0.0.1:43256",
        controlSecret: "n".repeat(48),
      });
      expect(() =>
        writeLauncherControlFile(ctlPath, replacementRecord, {
          platform: "win32",
          verifyWindowsTrustedAncestor: () => {},
          enforceWindowsPrivateAcl: () => {
            // Dir and staging file enforcement succeed.
          },
          verifyWindowsPrivateAcl: (targetPath) => {
            if (targetPath === ctlPath) {
              throw new Error(`Simulated destination ACL verification failure: ${targetPath}`);
            }
          },
        }),
      ).toThrow(/simulated destination acl verification failure/i);

      // Existing destination file MUST survive with the exact same inode and byte-for-byte contents,
      // and no staging or reclaim-lock artifacts may remain.
      expect(existsSync(ctlPath)).toBe(true);
      const afterStatA = lstatSync(ctlPath);
      expect(afterStatA.dev).toBe(beforeStat.dev);
      expect(afterStatA.ino).toBe(beforeStat.ino);
      expect(readFileSync(ctlPath, "utf8")).toBe(existingRaw);
      expect(readdirSync(ctlDir)).toEqual(["launcher.json"]);

      // Case B: Full execFileSync path where dir & staging pass SID descriptor checks,
      // but existing ctlPath fails owner SID verification during reclamation.
      const destOwnerFailExec = createMockWindowsExecFile({
        sdOutput: (targetPath, isDir) =>
          targetPath === ctlPath ? makePrivateSd(false, otherSid) : makePrivateSd(isDir),
      });
      expect(() =>
        writeLauncherControlFile(ctlPath, replacementRecord, {
          platform: "win32",
          execFileSync: destOwnerFailExec,
        }),
      ).toThrow(/non-current windows sid/i);

      const afterStatB = lstatSync(ctlPath);
      expect(afterStatB.dev).toBe(beforeStat.dev);
      expect(afterStatB.ino).toBe(beforeStat.ino);
      expect(readFileSync(ctlPath, "utf8")).toBe(existingRaw);
      expect(readdirSync(ctlDir)).toEqual(["launcher.json"]);
    });

    test("win32 fails closed when SystemRoot and WINDIR are unset, relative, or contain traversal without invoking bare PATH tools", () => {
      const ctlDir = join(root, "win-bad-systemroot");
      mkdirSync(ctlDir, { mode: 0o700 });
      const ctlPath = join(ctlDir, "launcher.json");
      const record = makeRecord({ controlSecret: "p".repeat(48) });

      const invalidEnvCases: Array<{
        label: string;
        SystemRoot?: string;
        WINDIR?: string;
      }> = [
        { label: "both unset" },
        { label: "empty strings", SystemRoot: "", WINDIR: "" },
        { label: "relative SystemRoot", SystemRoot: "Windows" },
        { label: "relative WINDIR", WINDIR: "Windows" },
        { label: "drive-relative SystemRoot", SystemRoot: "C:Windows" },
        { label: "UNC SystemRoot", SystemRoot: "\\\\attacker\\share\\Windows" },
        { label: "dot-dot traversal in SystemRoot", SystemRoot: "C:\\Windows\\..\\Evil" },
        { label: "dot-dot traversal in WINDIR", WINDIR: "C:\\Windows\\..\\Evil" },
        { label: "bare drive root", SystemRoot: "C:\\" },
        { label: "invalid SystemRoot does not fall back to valid WINDIR", SystemRoot: "Windows", WINDIR: "C:\\Windows" },
      ];

      for (const tc of invalidEnvCases) {
        delete process.env.SystemRoot;
        delete process.env.SYSTEMROOT;
        delete process.env.WINDIR;
        delete process.env.windir;
        if (tc.SystemRoot !== undefined) process.env.SystemRoot = tc.SystemRoot;
        if (tc.WINDIR !== undefined) process.env.WINDIR = tc.WINDIR;

        const invokedTools: string[] = [];
        const spyExec = ((file: string) => {
          invokedTools.push(file);
          throw new Error(`execFileSync should never be called for invalid SystemRoot (${tc.label}): ${file}`);
        }) as typeof execFileSync;

        expect(() => verifyWindowsPrivateAcl(ctlDir, { isDirectory: true }, spyExec)).toThrow(
          /cannot resolve trusted windows system tool/i,
        );
        expect(() => ensurePrivateDirNoSymlink(ctlDir, { platform: "win32", execFileSync: spyExec })).toThrow(
          /cannot resolve trusted windows system tool/i,
        );
        expect(() =>
          writeLauncherControlFile(ctlPath, record, { platform: "win32", execFileSync: spyExec }),
        ).toThrow(/cannot resolve trusted windows system tool/i);
        expect(readLauncherControlFile(ctlPath, { platform: "win32", execFileSync: spyExec })).toBeUndefined();

        // Crucial: execFileSync must NEVER have been invoked with bare "whoami", "icacls", or "powershell.exe".
        expect(invokedTools).toEqual([]);
      }

      // Valid WINDIR when SystemRoot is unset resolves trusted absolute System32 paths:
      // verifyWindowsPrivateAcl uses whoami + powershell (never icacls text parsing),
      // while ensurePrivateDirNoSymlink uses whoami + icacls (enforcement) + powershell (verification).
      delete process.env.SystemRoot;
      delete process.env.SYSTEMROOT;
      delete process.env.WINDIR;
      delete process.env.windir;
      process.env.WINDIR = "C:/Windows/";
      const verifyCalls: Array<{ file: string; args: string[]; env?: NodeJS.ProcessEnv }> = [];
      const mockVerifyExec = createMockWindowsExecFile({ calls: verifyCalls });
      expect(() => verifyWindowsPrivateAcl(ctlDir, { isDirectory: true }, mockVerifyExec)).not.toThrow();
      expect(verifyCalls.map((c) => c.file)).toEqual([
        "C:\\Windows\\System32\\whoami.exe",
        "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
      ]);

      const enforceCalls: Array<{ file: string; args: string[]; env?: NodeJS.ProcessEnv }> = [];
      const mockEnforceExec = createMockWindowsExecFile({ calls: enforceCalls });
      expect(() => ensurePrivateDirNoSymlink(ctlDir, { platform: "win32", execFileSync: mockEnforceExec })).not.toThrow();
      const enforceTools = new Set(enforceCalls.map((c) => c.file));
      expect(enforceTools.has("C:\\Windows\\System32\\whoami.exe")).toBe(true);
      expect(enforceTools.has("C:\\Windows\\System32\\icacls.exe")).toBe(true);
      expect(enforceTools.has("C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe")).toBe(true);
    });
  });

  test("same-process second writer or PeekfeedLauncherServer cannot clobber a live control record", async () => {
    // Part A: Direct writeLauncherControlFile rejects a second same-PID writer without modifying the live file.
    const directDir = join(root, "same-pid-direct");
    const directCtlPath = join(directDir, "launcher.json");
    const firstRecord = makeRecord({
      pid: process.pid,
      port: 43301,
      localUrl: "http://127.0.0.1:43301",
      controlSecret: "a".repeat(48),
    });
    const secondRecord = makeRecord({
      pid: process.pid,
      port: 43302,
      localUrl: "http://127.0.0.1:43302",
      controlSecret: "b".repeat(48),
    });

    const releaseFirst = writeLauncherControlFile(directCtlPath, firstRecord);
    try {
      const beforeStat = lstatSync(directCtlPath);
      expect(() => writeLauncherControlFile(directCtlPath, secondRecord)).toThrow(/already owns/i);

      const afterStat = lstatSync(directCtlPath);
      expect(afterStat.dev).toBe(beforeStat.dev);
      expect(afterStat.ino).toBe(beforeStat.ino);
      expect(readLauncherControlFile(directCtlPath)).toEqual(firstRecord);
      expect(readdirSync(directDir)).toEqual(["launcher.json"]);
    } finally {
      releaseFirst();
    }
    expect(existsSync(directCtlPath)).toBe(false);

    // Once released cleanly, a new writer in the same process can claim the path.
    const releaseSecond = writeLauncherControlFile(directCtlPath, secondRecord);
    try {
      expect(readLauncherControlFile(directCtlPath)).toEqual(secondRecord);
    } finally {
      releaseSecond();
    }

    // Part B: Two PeekfeedLauncherServer instances in the same process sharing one controlFilePath.
    const wsDir = join(root, "same-pid-workspace");
    const ctlPath = join(root, "same-pid-runtime", "launcher.json");
    const consentDir = join(root, "same-pid-consents");
    mkdirSync(wsDir, { recursive: true });

    const launcher1 = new PeekfeedLauncherServer({
      workspaceDir: wsDir,
      controlFilePath: ctlPath,
      consentConfigDir: consentDir,
      discoverOptions: { includeDefaultAgentDirs: false },
      renderHtml: () => "<h1>launcher1</h1>",
      tunnelBinaryPath: join(root, "absent-cloudflared"),
    });
    const launcher2 = new PeekfeedLauncherServer({
      workspaceDir: wsDir,
      controlFilePath: ctlPath,
      consentConfigDir: consentDir,
      discoverOptions: { includeDefaultAgentDirs: false },
      renderHtml: () => "<h1>launcher2</h1>",
      tunnelBinaryPath: join(root, "absent-cloudflared"),
    });

    try {
      const addr1 = await launcher1.start();
      const recordBefore = readLauncherControlFile(ctlPath);
      expect(recordBefore).toBeDefined();
      expect(recordBefore?.pid).toBe(process.pid);
      expect(recordBefore?.port).toBe(addr1.port);
      expect(recordBefore?.localUrl).toBe(addr1.localUrl);
      const statBefore = lstatSync(ctlPath);

      await expect(launcher2.start()).rejects.toThrow(/already owns/i);

      const statAfter = lstatSync(ctlPath);
      expect(statAfter.dev).toBe(statBefore.dev);
      expect(statAfter.ino).toBe(statBefore.ino);
      expect(readLauncherControlFile(ctlPath)).toEqual(recordBefore);
      expect(readdirSync(dirname(ctlPath))).toEqual(["launcher.json"]);
    } finally {
      await launcher2.close();
      await launcher1.close();
    }
    expect(existsSync(ctlPath)).toBe(false);
  });

  test("refuses to claim uniqueness when a second candidate's bind execution scrolls past maxScanBytes, while allowing large pre-baseline sessions", async () => {
    const bindRoot = realpathSync(mkdtempSync(join(tmpdir(), "peekfeed-bind-scrollout-")));
    try {
      const ws = join(bindRoot, "repo");
      const claudeDir = join(bindRoot, "claude-projects");
      mkdirSync(ws, { recursive: true });
      mkdirSync(join(claudeDir, "proj"), { recursive: true });

      const quietFile = join(claudeDir, "proj", "quiet.jsonl");
      const noisyFile = join(claudeDir, "proj", "noisy.jsonl");

      // Seed both sessions before nonce issuance; noisyFile already has pre-existing history
      // larger than maxScanBytes (2048 bytes).
      const maxScanBytes = 2048;
      const seedLine = (id: string, padLen: number) =>
        JSON.stringify({
          type: "assistant",
          uuid: id,
          cwd: ws,
          message: { content: "p".repeat(padLen) },
        }) + "\n";

      writeFileSync(quietFile, seedLine("q0", 64));
      writeFileSync(noisyFile, seedLine("n0", maxScanBytes * 2));
      const quietReal = realpathSync(quietFile);
      const noisyReal = realpathSync(noisyFile);

      const searchOpts = {
        workspaceDir: ws,
        claudeProjectsDir: claudeDir,
        includeDefaultAgentDirs: false,
        maxScanBytes,
      };

      // Capture baseline before issuing the nonce.
      const baseline = await captureBindBaseline(searchOpts);
      expect(baseline.size).toBe(2);
      expect(baseline.get(noisyReal)?.offset).toBeGreaterThan(maxScanBytes);

      const nonce = generateBindNonce();
      const bindPair = (prefix: string) =>
        JSON.stringify({
          type: "assistant",
          uuid: `${prefix}-exec`,
          cwd: ws,
          message: {
            content: [{ type: "tool_use", id: `${prefix}-tu`, name: "Bash", input: { command: formatBindCommand(nonce) } }],
          },
        }) +
        "\n" +
        JSON.stringify({
          type: "user",
          uuid: `${prefix}-res`,
          cwd: ws,
          message: {
            content: [{ type: "tool_result", tool_use_id: `${prefix}-tu`, content: `${nonce}\n` }],
          },
        }) +
        "\n";

      // 1. Quiet session executes nonce; noisy session stays idle (or appends < maxScanBytes of noise).
      // With baseline, noisy session's pre-baseline >maxScanBytes history does NOT block binding quietFile.
      appendFileSync(quietFile, bindPair("q1"));
      appendFileSync(noisyFile, seedLine("n1", 128));
      const uniqueWithBaseline = await findSessionByBindNonce(nonce, { ...searchOpts, baseline });
      expect(uniqueWithBaseline?.sourceLocation).toBe(quietReal);

      // Without baseline, noisyFile has uninspected pre-tail bytes -> refuses to claim quietFile is unique.
      try {
        await findSessionByBindNonce(nonce, searchOpts);
        throw new Error("Expected IncompleteBindScanError without baseline when noisyFile exceeds maxScanBytes");
      } catch (err) {
        expect(err).toBeInstanceOf(IncompleteBindScanError);
        expect((err as IncompleteBindScanError).unverifiedCandidates).toBe(1);
      }

      // 2. Now noisyFile ALSO executes the nonce and appends > maxScanBytes of noise so its execution
      // scrolls completely out of the tail window.
      appendFileSync(noisyFile, bindPair("n2") + seedLine("n3", maxScanBytes + 512));

      // Even WITH baseline, the post-baseline interval now exceeds maxScanBytes without matching in tail ->
      // MUST fail closed with IncompleteBindScanError instead of claiming quietFile is unique.
      try {
        await findSessionByBindNonce(nonce, { ...searchOpts, baseline });
        throw new Error("Expected IncompleteBindScanError when second execution scrolled past maxScanBytes");
      } catch (err) {
        expect(err).toBeInstanceOf(IncompleteBindScanError);
        expect((err as IncompleteBindScanError).unverifiedCandidates).toBe(1);
      }

      await expect(
        waitForBindNonce(nonce, { ...searchOpts, baseline, pollIntervalMs: 10, timeoutMs: 500 }),
      ).rejects.toBeInstanceOf(IncompleteBindScanError);

      // Direct scanCandidatesForBindNonce with baseline also refuses to claim quietFile is unique.
      const noisyBase = baseline.get(noisyReal)!;
      const quietBase = baseline.get(quietReal)!;
      try {
        scanCandidatesForBindNonce(
          nonce,
          [
            { sourceLocation: quietReal, agent: "claude", dev: quietBase.dev, ino: quietBase.ino, baseline: quietBase },
            { sourceLocation: noisyReal, agent: "claude", dev: noisyBase.dev, ino: noisyBase.ino, baseline: noisyBase },
          ],
          maxScanBytes,
        );
        throw new Error("Expected IncompleteBindScanError in scanCandidatesForBindNonce");
      } catch (err) {
        expect(err).toBeInstanceOf(IncompleteBindScanError);
        expect((err as IncompleteBindScanError).unverifiedCandidates).toBe(1);
      }

      // 3. Replacing noisyFile's inode after baseline capture also fails closed.
      const freshNonce = generateBindNonce();
      const freshQuiet = join(claudeDir, "proj", "fresh-quiet.jsonl");
      const freshOther = join(claudeDir, "proj", "fresh-other.jsonl");
      writeFileSync(freshQuiet, seedLine("fq0", 32));
      writeFileSync(freshOther, seedLine("fo0", 32));
      const freshQuietReal = realpathSync(freshQuiet);
      const freshOtherReal = realpathSync(freshOther);
      const freshBase = captureCandidateBaseline({ sourceLocation: freshOtherReal, agent: "claude" });
      expect(freshBase).toBeDefined();
      const freshBaselineMap = new Map([
        [freshQuietReal, captureCandidateBaseline({ sourceLocation: freshQuietReal, agent: "claude" })!],
        [freshOtherReal, freshBase!],
      ]);
      appendFileSync(freshQuiet, bindPair("fq1").replaceAll(nonce, freshNonce));
      const replacement = join(claudeDir, "proj", "fresh-other-replacement.jsonl");
      writeFileSync(replacement, seedLine("fo-new", 32));
      renameSync(replacement, freshOther);
      await expect(
        findSessionByBindNonce(freshNonce, {
          ...searchOpts,
          sessionFilter: (s) => s.sourceLocation === freshQuietReal || s.sourceLocation === freshOtherReal,
          baseline: freshBaselineMap,
        }),
      ).rejects.toBeInstanceOf(IncompleteBindScanError);
    } finally {
      rmSync(bindRoot, { recursive: true, force: true });
    }
  });

  test("detects same-inode in-place rewrites on large transcripts (> maxScanBytes) via baseline prefix SHA-256 and fails closed", async () => {
    const bindRoot = realpathSync(mkdtempSync(join(tmpdir(), "peekfeed-bind-same-inode-rewrite-")));
    try {
      const ws = join(bindRoot, "repo");
      const claudeDir = join(bindRoot, "claude-projects");
      mkdirSync(ws, { recursive: true });
      mkdirSync(join(claudeDir, "proj"), { recursive: true });

      const candA = join(claudeDir, "proj", "cand-a.jsonl");
      const candB = join(claudeDir, "proj", "cand-b.jsonl");
      const maxScanBytes = 2048;

      const makePaddingLine = (id: string, padLen: number) =>
        JSON.stringify({
          type: "assistant",
          uuid: id,
          cwd: ws,
          message: { content: "x".repeat(padLen) },
        }) + "\n";

      // Seed candA (> 64 KiB streaming hash chunk AND > maxScanBytes, with small metadata header line)
      // and candB before nonce issuance.
      const initialCandAContent =
        makePaddingLine("a0", 64) +
        Array.from({ length: 18 }, (_, i) => makePaddingLine(`a-pad-${i}`, 4096)).join("");
      writeFileSync(candA, initialCandAContent);
      writeFileSync(candB, makePaddingLine("b0", 64));
      const candAReal = realpathSync(candA);
      const candBReal = realpathSync(candB);
      const originalStatA = lstatSync(candAReal, { bigint: true });
      const originalSizeA = Number(originalStatA.size);
      expect(originalSizeA).toBeGreaterThan(maxScanBytes);

      const searchOpts = {
        workspaceDir: ws,
        claudeProjectsDir: claudeDir,
        includeDefaultAgentDirs: false,
        maxScanBytes,
      };
      const baseline = await captureBindBaseline(searchOpts);
      const baseA = baseline.get(candAReal)!;
      const baseB = baseline.get(candBReal)!;
      expect(baseA.offset).toBe(originalSizeA);
      expect(baseA.prefixSha256).toMatch(/^[0-9a-f]{64}$/);
      expect(baseA.incomplete).toBeUndefined();

      const nonce = generateBindNonce();
      const bindPair = (prefix: string) =>
        JSON.stringify({
          type: "assistant",
          uuid: `${prefix}-exec`,
          cwd: ws,
          message: {
            content: [{ type: "tool_use", id: `${prefix}-tu`, name: "Bash", input: { command: formatBindCommand(nonce) } }],
          },
        }) +
        "\n" +
        JSON.stringify({
          type: "user",
          uuid: `${prefix}-res`,
          cwd: ws,
          message: {
            content: [{ type: "tool_result", tool_use_id: `${prefix}-tu`, content: `${nonce}\n` }],
          },
        }) +
        "\n";

      // Candidate B executes the bind nonce normally.
      appendFileSync(candB, bindPair("b1"));

      // Case 1: Candidate A is rewritten IN PLACE on the SAME inode, hiding a bind execution at
      // offset 0 (before the tail window) and ending at the EXACT original size (size === baseline.offset).
      const hiddenExec = bindPair("a-hidden");
      const fillerTemplate = makePaddingLine("a-fill", 0);
      const fillerOverhead = Buffer.byteLength(fillerTemplate, "utf8");
      const exactPadLen = originalSizeA - Buffer.byteLength(hiddenExec, "utf8") - fillerOverhead;
      expect(exactPadLen).toBeGreaterThan(maxScanBytes);
      const sameSizeRewrite = hiddenExec + makePaddingLine("a-fill", exactPadLen);
      expect(Buffer.byteLength(sameSizeRewrite, "utf8")).toBe(originalSizeA);

      // writeFileSync truncates and writes in place, preserving the same inode.
      writeFileSync(candA, sameSizeRewrite);
      const sameSizeStatA = lstatSync(candAReal, { bigint: true });
      expect(sameSizeStatA.ino).toBe(originalStatA.ino);
      expect(sameSizeStatA.dev).toBe(originalStatA.dev);
      expect(Number(sameSizeStatA.size)).toBe(originalSizeA);

      try {
        await findSessionByBindNonce(nonce, { ...searchOpts, baseline });
        throw new Error("Expected IncompleteBindScanError on same-size same-inode rewrite");
      } catch (err) {
        expect(err).toBeInstanceOf(IncompleteBindScanError);
        expect((err as IncompleteBindScanError).unverifiedCandidates).toBe(1);
      }

      // Direct scanCandidatesForBindNonce with captured baselines must also fail closed.
      try {
        scanCandidatesForBindNonce(
          nonce,
          [
            { sourceLocation: candAReal, agent: "claude", dev: baseA.dev, ino: baseA.ino, baseline: baseA },
            { sourceLocation: candBReal, agent: "claude", dev: baseB.dev, ino: baseB.ino, baseline: baseB },
          ],
          maxScanBytes,
        );
        throw new Error("Expected IncompleteBindScanError in direct scan on same-size same-inode rewrite");
      } catch (err) {
        expect(err).toBeInstanceOf(IncompleteBindScanError);
        expect((err as IncompleteBindScanError).unverifiedCandidates).toBe(1);
      }

      // Case 2: Candidate A is rewritten IN PLACE on the SAME inode, ending SLIGHTLY LARGER than
      // originalSizeA (delta < maxScanBytes), still hiding the bind execution at offset 0.
      const slightlyLargerRewrite = sameSizeRewrite + makePaddingLine("a-tail", 64);
      writeFileSync(candA, slightlyLargerRewrite);
      const largerStatA = lstatSync(candAReal, { bigint: true });
      expect(largerStatA.ino).toBe(originalStatA.ino);
      expect(Number(largerStatA.size)).toBeGreaterThan(originalSizeA);
      expect(Number(largerStatA.size) - originalSizeA).toBeLessThan(maxScanBytes);

      try {
        await findSessionByBindNonce(nonce, { ...searchOpts, baseline });
        throw new Error("Expected IncompleteBindScanError on slightly-larger same-inode rewrite");
      } catch (err) {
        expect(err).toBeInstanceOf(IncompleteBindScanError);
        expect((err as IncompleteBindScanError).unverifiedCandidates).toBe(1);
      }

      // Case 3: When a file's pre-baseline prefix exceeds maxBaselinePrefixBytes, baseline capture
      // marks it incomplete instead of hashing unbounded bytes, and scanning fails closed.
      writeFileSync(candA, initialCandAContent);
      const cappedBaseline = await captureBindBaseline({
        ...searchOpts,
        maxBaselinePrefixBytes: 1024,
      });
      const cappedBaseA = cappedBaseline.get(candAReal)!;
      expect(cappedBaseA.incomplete).toBe(true);
      expect(cappedBaseA.prefixSha256).toBeUndefined();

      try {
        await findSessionByBindNonce(nonce, {
          ...searchOpts,
          maxBaselinePrefixBytes: 1024,
          baseline: cappedBaseline,
        });
        throw new Error("Expected IncompleteBindScanError when baseline exceeded maxBaselinePrefixBytes");
      } catch (err) {
        expect(err).toBeInstanceOf(IncompleteBindScanError);
        expect((err as IncompleteBindScanError).unverifiedCandidates).toBe(1);
      }
    } finally {
      rmSync(bindRoot, { recursive: true, force: true });
    }
  });

  test("backs up baseline over unfinished trailing JSONL records and fails closed when unfinished line exceeds maxScanBytes", async () => {
    const bindRoot = realpathSync(mkdtempSync(join(tmpdir(), "peekfeed-bind-unfinished-jsonl-")));
    try {
      const ws = join(bindRoot, "repo");
      const claudeDir = join(bindRoot, "claude-projects");
      mkdirSync(ws, { recursive: true });
      mkdirSync(join(claudeDir, "proj"), { recursive: true });

      const candA = join(claudeDir, "proj", "cand-unfinished-a.jsonl");
      const candB = join(claudeDir, "proj", "cand-b.jsonl");
      const maxScanBytes = 2048;

      const makePaddingLine = (id: string, padLen: number) =>
        JSON.stringify({
          type: "assistant",
          uuid: id,
          cwd: ws,
          message: { content: "y".repeat(padLen) },
        }) + "\n";

      // Scenario 1: Candidate A (> maxScanBytes) ends mid-JSONL-record (no trailing '\n') at
      // baseline capture, then finishes that record with the bind command and appends the tool result.
      const prefixA = makePaddingLine("a0", maxScanBytes * 2);
      const prefixABytes = Buffer.byteLength(prefixA, "utf8");
      const unfinishedStart =
        `{"type":"assistant","uuid":"a-exec","cwd":${JSON.stringify(ws)},"message":{"content":[{"type":"tool_use","id":"a-tu","name":"Bash","input":`;
      writeFileSync(candA, prefixA + unfinishedStart);
      writeFileSync(candB, makePaddingLine("b0", 64));
      const candAReal = realpathSync(candA);
      const candBReal = realpathSync(candB);

      const searchOpts = {
        workspaceDir: ws,
        claudeProjectsDir: claudeDir,
        includeDefaultAgentDirs: false,
        maxScanBytes,
      };
      const baseline = await captureBindBaseline(searchOpts);
      const baseA = baseline.get(candAReal)!;
      expect(baseA.offset).toBe(prefixABytes);
      expect(baseA.prefixSha256).toMatch(/^[0-9a-f]{64}$/);
      expect(baseA.incomplete).toBeUndefined();

      const nonce = generateBindNonce();
      const finishRecordA =
        `${JSON.stringify({ command: formatBindCommand(nonce) })}}]}}\n` +
        JSON.stringify({
          type: "user",
          uuid: "a-res",
          cwd: ws,
          message: {
            content: [{ type: "tool_result", tool_use_id: "a-tu", content: `${nonce}\n` }],
          },
        }) +
        "\n";
      const bindPairB =
        JSON.stringify({
          type: "assistant",
          uuid: "b-exec",
          cwd: ws,
          message: {
            content: [{ type: "tool_use", id: "b-tu", name: "Bash", input: { command: formatBindCommand(nonce) } }],
          },
        }) +
        "\n" +
        JSON.stringify({
          type: "user",
          uuid: "b-res",
          cwd: ws,
          message: {
            content: [{ type: "tool_result", tool_use_id: "b-tu", content: `${nonce}\n` }],
          },
        }) +
        "\n";

      // Complete Candidate A's unfinished JSONL record with the bind command + tool result.
      appendFileSync(candA, finishRecordA);

      // Alone, Candidate A must be detected (not discarded as a leading partial line!).
      const matchedA = await findSessionByBindNonce(nonce, { ...searchOpts, baseline });
      expect(matchedA?.sourceLocation).toBe(candAReal);

      // When Candidate B ALSO executes the nonce, binding must detect BOTH -> AmbiguousBindNonceError
      // (never falsely selecting Candidate B as unique).
      appendFileSync(candB, bindPairB);
      await expect(findSessionByBindNonce(nonce, { ...searchOpts, baseline })).rejects.toBeInstanceOf(
        AmbiguousBindNonceError,
      );

      // Scenario 2: If Candidate A also appends > maxScanBytes of noise after completing the record
      // so the completed post-boundary interval exceeds maxScanBytes, binding fails closed with
      // IncompleteBindScanError instead of falsely selecting Candidate B as unique.
      appendFileSync(candA, makePaddingLine("a-noise", maxScanBytes + 512));
      try {
        await findSessionByBindNonce(nonce, { ...searchOpts, baseline });
        throw new Error("Expected IncompleteBindScanError when completed interval exceeded maxScanBytes");
      } catch (err) {
        expect(err).toBeInstanceOf(IncompleteBindScanError);
        expect((err as IncompleteBindScanError).unverifiedCandidates).toBe(1);
      }

      // Scenario 3: At baseline capture, Candidate A's trailing unfinished line ALREADY exceeds
      // maxScanBytes. Baseline MUST be marked incomplete and scanning MUST fail closed (never
      // falsely selecting Candidate B as unique).
      const candOverA = join(claudeDir, "proj", "cand-overlong-unfinished-a.jsonl");
      const candOverB = join(claudeDir, "proj", "cand-overlong-b.jsonl");
      const overlongUnfinished =
        `{"type":"assistant","uuid":"oa-exec","cwd":${JSON.stringify(ws)},"pad":"${"z".repeat(maxScanBytes + 256)}","message":{"content":[{"type":"tool_use","id":"oa-tu","name":"Bash","input":`;
      writeFileSync(candOverA, makePaddingLine("oa0", 256) + overlongUnfinished);
      writeFileSync(candOverB, makePaddingLine("ob0", 64));
      const candOverAReal = realpathSync(candOverA);
      const candOverBReal = realpathSync(candOverB);

      const overOpts = {
        ...searchOpts,
        sessionFilter: (s: { sourceLocation: string }) =>
          s.sourceLocation === candOverAReal || s.sourceLocation === candOverBReal,
      };
      const overBaseline = await captureBindBaseline(overOpts);
      const overBaseA = overBaseline.get(candOverAReal)!;
      expect(overBaseA.incomplete).toBe(true);
      expect(overBaseA.prefixSha256).toBeUndefined();

      const overNonce = generateBindNonce();
      // Candidate A completes its overlong unfinished line with the bind execution + tool result,
      // while Candidate B also executes overNonce.
      appendFileSync(
        candOverA,
        `${JSON.stringify({ command: formatBindCommand(overNonce) })}}]}}\n` +
          JSON.stringify({
            type: "user",
            uuid: "oa-res",
            cwd: ws,
            message: {
              content: [{ type: "tool_result", tool_use_id: "oa-tu", content: `${overNonce}\n` }],
            },
          }) +
          "\n",
      );
      appendFileSync(candOverB, bindPairB.replaceAll(nonce, overNonce));

      try {
        await findSessionByBindNonce(overNonce, { ...overOpts, baseline: overBaseline });
        throw new Error("Expected IncompleteBindScanError when baseline unfinished line exceeded maxScanBytes");
      } catch (err) {
        expect(err).toBeInstanceOf(IncompleteBindScanError);
        expect((err as IncompleteBindScanError).unverifiedCandidates).toBe(1);
      }

      // Direct scanCandidatesForBindNonce with the incomplete baseline also fails closed.
      const overBaseB = overBaseline.get(candOverBReal)!;
      try {
        scanCandidatesForBindNonce(
          overNonce,
          [
            { sourceLocation: candOverAReal, agent: "claude", dev: overBaseA.dev, ino: overBaseA.ino, baseline: overBaseA },
            { sourceLocation: candOverBReal, agent: "claude", dev: overBaseB.dev, ino: overBaseB.ino, baseline: overBaseB },
          ],
          maxScanBytes,
        );
        throw new Error("Expected IncompleteBindScanError in direct scan with incomplete baseline");
      } catch (err) {
        expect(err).toBeInstanceOf(IncompleteBindScanError);
        expect((err as IncompleteBindScanError).unverifiedCandidates).toBe(1);
      }
    } finally {
      rmSync(bindRoot, { recursive: true, force: true });
    }
  });

  test("concurrent same-inode rewrite of an already-hashed chunk during prefix hashing fails closed instead of producing a false unique bind", async () => {
    const bindRoot = realpathSync(mkdtempSync(join(tmpdir(), "peekfeed-bind-midhash-rewrite-")));
    try {
      const ws = join(bindRoot, "repo");
      const claudeDir = join(bindRoot, "claude-projects");
      mkdirSync(ws, { recursive: true });
      mkdirSync(join(claudeDir, "proj"), { recursive: true });

      const candA = join(claudeDir, "proj", "cand-midhash-a.jsonl");
      const candB = join(claudeDir, "proj", "cand-midhash-b.jsonl");
      const maxScanBytes = 2048;

      const makePaddingLine = (id: string, padLen: number) =>
        JSON.stringify({
          type: "assistant",
          uuid: id,
          cwd: ws,
          message: { content: "p".repeat(padLen) },
        }) + "\n";

      // Make Candidate A larger than BASELINE_IO_CHUNK_BYTES (64 KiB) using normal-sized JSONL
      // lines (so discovery resolves cwd within its metadata header window) while ensuring
      // hashOpenFdPrefix reads >= 2 chunks.
      const chunk0HeaderLine = makePaddingLine("a-chunk0-head", 1024);
      const chunk0Rest = Array.from({ length: 68 }, (_, i) => makePaddingLine(`a-c0-${i}`, 1024)).join("");
      const chunk0Part = chunk0HeaderLine + chunk0Rest;
      const chunk1Part = Array.from({ length: 30 }, (_, i) => makePaddingLine(`a-c1-${i}`, 1024)).join("");
      const initialPrefixA = chunk0Part + chunk1Part;
      const initialPrefixABytes = Buffer.byteLength(initialPrefixA, "utf8");
      expect(Buffer.byteLength(chunk0Part, "utf8")).toBeGreaterThan(64 * 1024);
      expect(initialPrefixABytes).toBeGreaterThan(96 * 1024);

      writeFileSync(candA, initialPrefixA);
      writeFileSync(candB, makePaddingLine("b0", 128));
      const candAReal = realpathSync(candA);
      const candBReal = realpathSync(candB);
      const originalStatA = lstatSync(candAReal, { bigint: true });

      const searchOpts = {
        workspaceDir: ws,
        claudeProjectsDir: claudeDir,
        includeDefaultAgentDirs: false,
        maxScanBytes,
      };
      const baseline = await captureBindBaseline(searchOpts);
      const baseA = baseline.get(candAReal)!;
      const baseB = baseline.get(candBReal)!;
      expect(baseA.offset).toBe(initialPrefixABytes);
      expect(baseA.prefixSha256).toMatch(/^[0-9a-f]{64}$/);
      expect(baseA.incomplete).toBeUndefined();

      const nonce = generateBindNonce();
      const makeBindPair = (prefix: string) =>
        JSON.stringify({
          type: "assistant",
          uuid: `${prefix}-exec`,
          cwd: ws,
          message: {
            content: [{ type: "tool_use", id: `${prefix}-tu`, name: "Bash", input: { command: formatBindCommand(nonce) } }],
          },
        }) +
        "\n" +
        JSON.stringify({
          type: "user",
          uuid: `${prefix}-res`,
          cwd: ws,
          message: {
            content: [{ type: "tool_result", tool_use_id: `${prefix}-tu`, content: `${nonce}\n` }],
          },
        }) +
        "\n";

      // Candidate B executes the bind nonce.
      appendFileSync(candB, makeBindPair("b"));

      // Positive control: without any concurrent mutation, Candidate B is selected uniquely.
      const cleanMatch = await findSessionByBindNonce(nonce, { ...searchOpts, baseline });
      expect(cleanMatch?.sourceLocation).toBe(candBReal);

      // Build an exact-same-length replacement for the start of chunk 0 containing a bind execution,
      // preserving exact byte length, inode, and the final boundary LF at offset initialPrefixABytes - 1.
      const bindPairA = makeBindPair("a");
      const bindPairABytes = Buffer.byteLength(bindPairA, "utf8");
      const chunk0HeadLines = chunk0HeaderLine + makePaddingLine("a-c0-0", 1024);
      const chunk0HeadBytes = Buffer.byteLength(chunk0HeadLines, "utf8");
      const fillerTemplate = makePaddingLine("a-fill", 0);
      const fillerPadLen = chunk0HeadBytes - bindPairABytes - Buffer.byteLength(fillerTemplate, "utf8");
      expect(fillerPadLen).toBeGreaterThan(0);
      const rewrittenChunk0 = Buffer.from(bindPairA + makePaddingLine("a-fill", fillerPadLen), "utf8");
      expect(rewrittenChunk0.length).toBe(chunk0HeadBytes);
      expect(rewrittenChunk0[rewrittenChunk0.length - 1]).toBe(0x0a);

      // Ensure subsequent in-place write advances ctimeNs/mtimeNs even on coarse filesystem clocks.
      await Bun.sleep(20);

      // Case 1 (statSize === intervalStart, zero tail): mutate chunk 0 IN PLACE right after chunk 0
      // has already been read by hashOpenFdPrefix. The hash still matches and boundary LF is intact,
      // so only descriptor metadata (size/ctimeNs/mtimeNs) catches the mid-scan rewrite.
      const runMidHashRewriteScan = (mode: "find" | "direct") => {
        const candAFds = new Set<number>();
        let candAChunkReads = 0;
        let mutated = false;
        const hookOps = {
          openSync: ((
            p: Parameters<typeof openSync>[0],
            flags: Parameters<typeof openSync>[1],
            openMode?: Parameters<typeof openSync>[2],
          ) => {
            const fd = openSync(p, flags, openMode);
            if (String(p) === candAReal) candAFds.add(fd);
            return fd;
          }) as typeof openSync,
          readSync: ((
            fd: number,
            buffer: NodeJS.ArrayBufferView,
            offset: number,
            length: number,
            position: number | null,
          ) => {
            const n = readSync(fd, buffer, offset, length, position);
            if (candAFds.has(fd) && position === 0) {
              candAChunkReads += 1;
              if (!mutated) {
                mutated = true;
                // Overwrite already-hashed chunk 0 in place on the SAME inode, preserving file size and boundary LF.
                const wfd = openSync(candAReal, "r+");
                try {
                  writeSync(wfd, rewrittenChunk0, 0, rewrittenChunk0.length, 0);
                } finally {
                  closeSync(wfd);
                }
              }
            }
            return n;
          }) as typeof readSync,
          closeSync: ((fd: number) => {
            candAFds.delete(fd);
            closeSync(fd);
          }) as typeof closeSync,
        };
        const invoke = () =>
          mode === "find"
            ? findSessionByBindNonce(nonce, { ...searchOpts, baseline, fsOps: hookOps })
            : Promise.resolve().then(() =>
                scanCandidatesForBindNonce(
                  nonce,
                  [
                    { sourceLocation: candAReal, agent: "claude", dev: baseA.dev, ino: baseA.ino, baseline: baseA },
                    { sourceLocation: candBReal, agent: "claude", dev: baseB.dev, ino: baseB.ino, baseline: baseB },
                  ],
                  maxScanBytes,
                  hookOps,
                ),
              );
        return { invoke, didMutate: () => mutated, getChunk0Reads: () => candAChunkReads };
      };

      const case1 = runMidHashRewriteScan("find");
      try {
        await case1.invoke();
        throw new Error("Expected IncompleteBindScanError on mid-hash chunk rewrite (zero tail)");
      } catch (err) {
        expect(err).toBeInstanceOf(IncompleteBindScanError);
        expect((err as IncompleteBindScanError).unverifiedCandidates).toBe(1);
      }
      expect(case1.didMutate()).toBe(true);
      expect(case1.getChunk0Reads()).toBeGreaterThanOrEqual(1);
      const afterCase1Stat = lstatSync(candAReal, { bigint: true });
      expect(afterCase1Stat.ino).toBe(originalStatA.ino);
      expect(afterCase1Stat.size).toBe(originalStatA.size);
      expect(readFileSync(candAReal)[initialPrefixABytes - 1]).toBe(0x0a);

      // Case 2 (statSize > intervalStart, non-empty benign tail): restore initial prefix on same inode,
      // append a small benign tail (< maxScanBytes), sleep so timestamps advance, then mutate chunk 0
      // during hashing while leaving the benign tail and boundary LF untouched.
      const restoreFd = openSync(candAReal, "r+");
      try {
        const origChunk0Buf = Buffer.from(chunk0HeadLines, "utf8");
        writeSync(restoreFd, origChunk0Buf, 0, origChunk0Buf.length, 0);
      } finally {
        closeSync(restoreFd);
      }
      appendFileSync(candA, makePaddingLine("a-benign-tail", 64));
      const withTailStatA = lstatSync(candAReal, { bigint: true });
      expect(withTailStatA.ino).toBe(originalStatA.ino);
      expect(Number(withTailStatA.size)).toBeGreaterThan(initialPrefixABytes);
      expect(Number(withTailStatA.size) - initialPrefixABytes).toBeLessThan(maxScanBytes);

      await Bun.sleep(20);

      const case2 = runMidHashRewriteScan("direct");
      try {
        await case2.invoke();
        throw new Error("Expected IncompleteBindScanError on mid-hash chunk rewrite (non-empty tail)");
      } catch (err) {
        expect(err).toBeInstanceOf(IncompleteBindScanError);
        expect((err as IncompleteBindScanError).unverifiedCandidates).toBe(1);
      }
      expect(case2.didMutate()).toBe(true);
      const afterCase2Stat = lstatSync(candAReal, { bigint: true });
      expect(afterCase2Stat.ino).toBe(withTailStatA.ino);
      expect(afterCase2Stat.size).toBe(withTailStatA.size);
      expect(readFileSync(candAReal)[initialPrefixABytes - 1]).toBe(0x0a);
    } finally {
      rmSync(bindRoot, { recursive: true, force: true });
    }
  });
});
