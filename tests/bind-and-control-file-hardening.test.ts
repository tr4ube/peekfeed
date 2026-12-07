import { afterEach, beforeEach, describe, expect, test } from "bun:test";
import type { execFileSync } from "node:child_process";
import {
  chmodSync,
  closeSync,
  constants,
  existsSync,
  fchmodSync,
  lstatSync,
  mkdirSync,
  mkdtempSync,
  openSync,
  readFileSync,
  readdirSync,
  realpathSync,
  renameSync,
  rmSync,
  statSync,
  symlinkSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { isStructuredBindExecutionLine } from "../src/adapters/bind.ts";
import {
  ensurePrivateDirNoSymlink,
  readLauncherControlFile,
  removeLauncherControlFile,
  verifyWindowsPrivateAcl,
  writeLauncherControlFile,
  type ControlFileFsDeps,
  type LauncherControlRecord,
} from "../src/server/control-file.ts";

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
      // Claude Bash only accepts a string `command`; argv arrays fail Claude Bash input validation
      // and must never count as proof of execution.
      for (const argvCmd of [
        ["echo", nonce],
        ["/bin/echo", nonce],
        ["printf", "%s\\n", nonce],
        ["printf", "%s", nonce],
        ["bash", "-lc", `echo ${nonce}`],
      ]) {
        expect(isStructuredBindExecutionLine(claudeToolUse(argvCmd), "claude", nonce)).toBe(false);
      }

      // Direct argv for echo, printf, and shell wrappers on tools that actually execute argv arrays
      // (Codex `shell`, `local_shell_call`, and `exec_command_begin`).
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

      // Extra arguments and untrusted/project-local executable paths in direct argv must be rejected
      // for printf, echo, and shell wrappers alike.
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
          validArgs: [{ cmd: `echo ${nonce}` }],
          invalidArgs: [
            { command: `echo ${nonce}` },
            { cmd: "ls", command: `echo ${nonce}` },
            { cmd: ["echo", nonce] },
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

      // local_shell_call accepts action.command (exec only), rejects action.cmd and non-exec actions.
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

      // exec_command_begin accepts payload.command only, rejects payload.cmd.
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
  });
});

describe("control-file.ts hardening", () => {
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
    symlinkSync(attacker, evilLink);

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
      symlinkSync(targetBase, evilLink);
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

  test("stale dead-PID reclamation uses per-dead-inode lock without unlinking another reclaimer's lock (M11)", () => {
    const ctlDir = join(root, "reclaim-dir");
    mkdirSync(ctlDir, { mode: 0o700 });
    const ctlPath = join(ctlDir, "launcher.json");

    // Seed a dead-PID control file.
    const deadRecord = makeRecord({ pid: 2_000_000_000, port: 43211, localUrl: "http://127.0.0.1:43211" });
    writeFileSync(ctlPath, `${JSON.stringify(deadRecord)}\n`, { mode: 0o600 });
    chmodSync(ctlPath, 0o600);
    const deadStat = lstatSync(ctlPath);

    // Pre-create the per-dead-inode lock as if another reclaimer won the race.
    const lockPath = join(ctlDir, `.reclaim-${deadStat.dev}-${deadStat.ino}.lock`);
    writeFileSync(lockPath, "99999\n", { mode: 0o600 });
    const lockStatBefore = lstatSync(lockPath);

    expect(() => writeLauncherControlFile(ctlPath, makeRecord())).toThrow(/currently reclaiming stale control file/i);
    // The winner's lock file MUST remain intact with the same inode.
    expect(existsSync(lockPath)).toBe(true);
    const lockStatAfter = lstatSync(lockPath);
    expect(lockStatAfter.dev).toBe(lockStatBefore.dev);
    expect(lockStatAfter.ino).toBe(lockStatBefore.ino);

    // Once the competing lock is cleared, reclamation succeeds cleanly and removes its own lock.
    rmSync(lockPath);
    const liveRecord = makeRecord({ port: 43212, localUrl: "http://127.0.0.1:43212" });
    const release = writeLauncherControlFile(ctlPath, liveRecord);
    try {
      expect(readLauncherControlFile(ctlPath)).toEqual(liveRecord);
      expect(existsSync(lockPath)).toBe(false);
    } finally {
      release();
    }
  });

  test("ensurePrivateDirNoSymlink and writeLauncherControlFile refuse symlinked directory without altering target mode", () => {
    const targetDir = join(root, "victim-dir");
    mkdirSync(targetDir, { mode: 0o755 });
    chmodSync(targetDir, 0o755);
    const linkDir = join(root, "symlinked-ctl-dir");
    symlinkSync(targetDir, linkDir);

    expect(() => ensurePrivateDirNoSymlink(linkDir)).toThrow(/symlink|non-directory/i);
    expect(statSync(targetDir).mode & 0o777).toBe(0o755);

    expect(() => writeLauncherControlFile(join(linkDir, "launcher.json"), makeRecord())).toThrow(
      /symlink|non-directory/i,
    );
    expect(statSync(targetDir).mode & 0o777).toBe(0o755);
    expect(existsSync(join(targetDir, "launcher.json"))).toBe(false);

    // Also verify symlink pointing to a regular file at 0644 is refused without touching target permissions.
    const targetFile = join(root, "victim-file");
    writeFileSync(targetFile, "untouched\n", { mode: 0o644 });
    chmodSync(targetFile, 0o644);
    const linkToFile = join(root, "symlinked-ctl-file");
    symlinkSync(targetFile, linkToFile);

    expect(() => ensurePrivateDirNoSymlink(linkToFile)).toThrow(/symlink|non-directory/i);
    expect(statSync(targetFile).mode & 0o777).toBe(0o644);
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
    let savedSystemRoot: string | undefined;
    let savedSystemRootUpper: string | undefined;
    let savedWindir: string | undefined;
    let savedWindirLower: string | undefined;

    beforeEach(() => {
      savedSystemRoot = process.env.SystemRoot;
      savedSystemRootUpper = process.env.SYSTEMROOT;
      savedWindir = process.env.WINDIR;
      savedWindirLower = process.env.windir;
      process.env.SystemRoot = "C:\\Windows";
      delete process.env.SYSTEMROOT;
      delete process.env.WINDIR;
      delete process.env.windir;
    });

    afterEach(() => {
      if (savedSystemRoot === undefined) delete process.env.SystemRoot;
      else process.env.SystemRoot = savedSystemRoot;
      if (savedSystemRootUpper === undefined) delete process.env.SYSTEMROOT;
      else process.env.SYSTEMROOT = savedSystemRootUpper;
      if (savedWindir === undefined) delete process.env.WINDIR;
      else process.env.WINDIR = savedWindir;
      if (savedWindirLower === undefined) delete process.env.windir;
      else process.env.windir = savedWindirLower;
    });

    const createMockWindowsExecFile = (options: {
      whoamiOutput?: string;
      whoamiError?: Error;
      icaclsGrantError?: Error;
      icaclsQueryOutput?: (targetPath: string, isDir: boolean) => string;
      ownerSidOutput?: (targetPath: string, isDir: boolean) => string;
      ownerSidError?: Error | ((targetPath: string) => Error | undefined);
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
          const isDir = granted.get(targetPath) ?? false;
          if (options.icaclsQueryOutput) {
            return options.icaclsQueryOutput(targetPath, isDir);
          }
          const perms = isDir ? "(OI)(CI)(F)" : "(F)";
          return `${targetPath} ${syntheticAccount}:${perms}\r\n\r\nSuccessfully processed 1 files; Failed processing 0 files\r\n`;
        }
        if (lowerFile === "c:\\windows\\system32\\windowspowershell\\v1.0\\powershell.exe") {
          const targetPath = execOpts?.env?.PEEKFEED_ACL_PATH ?? "";
          if (!targetPath) {
            throw new Error("Missing PEEKFEED_ACL_PATH env var for owner SID check");
          }
          if (options.ownerSidError) {
            const err =
              typeof options.ownerSidError === "function" ? options.ownerSidError(targetPath) : options.ownerSidError;
            if (err) throw err;
          }
          const isDir = granted.get(targetPath) ?? false;
          if (options.ownerSidOutput) {
            return options.ownerSidOutput(targetPath, isDir);
          }
          return `${syntheticSid}\r\n`;
        }
        throw new Error(`Unexpected Windows tool invocation: ${file}`);
      }) as typeof execFileSync;
    };

    test("win32 locks down dir and staging file ACLs via icacls BEFORE writing controlSecret", () => {
      const ctlDir = join(root, "win-acl-ok", "peekfeed");
      const ctlPath = join(ctlDir, "launcher.json");
      const record = makeRecord({ controlSecret: "w".repeat(48) });
      const events: string[] = [];
      const execCalls: Array<{ file: string; args: string[] }> = [];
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

        // Reading back on win32 verifies both directory and file ACLs and returns the record.
        expect(readLauncherControlFile(ctlPath, winOps)).toEqual(record);
      } finally {
        release();
      }
      expect(existsSync(ctlPath)).toBe(false);
    });

    test("win32 fails closed and never creates staging file or writes controlSecret when ACL lockdown fails", () => {
      const failureCases: Array<{
        label: string;
        exec: typeof execFileSync;
        expectedError: RegExp;
      }> = [
        {
          label: "icacls non-zero exit",
          exec: createMockWindowsExecFile({ icaclsGrantError: new Error("icacls exited with status 5") }),
          expectedError: /failed to enforce private windows acl/i,
        },
        {
          label: "whoami failure",
          exec: createMockWindowsExecFile({ whoamiError: new Error("whoami unavailable") }),
          expectedError: /failed to resolve current windows user sid/i,
        },
        {
          label: "invalid SID from whoami",
          exec: createMockWindowsExecFile({ whoamiOutput: `"${syntheticAccount}","not-a-sid"\r\n` }),
          expectedError: /invalid account or sid/i,
        },
        {
          label: "extra non-owner explicit ACE remains on directory",
          exec: createMockWindowsExecFile({
            icaclsQueryOutput: (targetPath) =>
              `${targetPath} ${syntheticAccount}:(OI)(CI)(F)\r\n` +
              `             Everyone:(OI)(CI)(F)\r\n\r\n` +
              `Successfully processed 1 files; Failed processing 0 files\r\n`,
          }),
          expectedError: /non-owner windows acl principal "Everyone"/i,
        },
        {
          label: "inherited ACE still present on directory",
          exec: createMockWindowsExecFile({
            icaclsQueryOutput: (targetPath) =>
              `${targetPath} ${syntheticAccount}:(I)(OI)(CI)(F)\r\n\r\n` +
              `Successfully processed 1 files; Failed processing 0 files\r\n`,
          }),
          expectedError: /inherited, inherit-only, or deny/i,
        },
        {
          label: "deny ACE present on directory",
          exec: createMockWindowsExecFile({
            icaclsQueryOutput: (targetPath) =>
              `${targetPath} ${syntheticAccount}:(DENY)(F)\r\n\r\n` +
              `Successfully processed 1 files; Failed processing 0 files\r\n`,
          }),
          expectedError: /inherited, inherit-only, or deny/i,
        },
        {
          label: "missing (OI)(CI)(F) grant on directory",
          exec: createMockWindowsExecFile({
            icaclsQueryOutput: (targetPath) =>
              `${targetPath} ${syntheticAccount}:(RX)\r\n\r\n` +
              `Successfully processed 1 files; Failed processing 0 files\r\n`,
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
            execFileSync: tc.exec,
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

    test("win32 staging file ACL failure fails closed without writing controlSecret or leaving temp files", () => {
      const ctlDir = join(root, "win-stage-acl-fail");
      mkdirSync(ctlDir, { mode: 0o755 });
      const ctlPath = join(ctlDir, "launcher.json");
      let secretWritten = false;
      const aclCalls: Array<{ path: string; isDirectory: boolean }> = [];

      expect(() =>
        writeLauncherControlFile(ctlPath, makeRecord({ controlSecret: "z".repeat(48) }), {
          platform: "win32",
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
      symlinkSync(victimDir, symlinkDir);
      const regularFile = join(root, "win-regular-file");
      writeFileSync(regularFile, "not-a-dir\n");

      let aclCalled = false;
      let secretWritten = false;
      const failIfCalledOps: ControlFileFsDeps = {
        platform: "win32",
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
          enforceWindowsPrivateAcl: (targetPath, opts) => {
            if (opts.isDirectory && targetPath === swapDir) {
              renameSync(swapDir, movedDir);
              symlinkSync(victimDir, swapDir);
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

    test("win32 rejects mismatched owner SID even when icacls DACL contains only the current user", () => {
      const ctlDir = join(root, "win-owner-mismatch");
      mkdirSync(ctlDir, { mode: 0o700 });
      const ctlPath = join(ctlDir, "launcher.json");
      const record = makeRecord({ controlSecret: "o".repeat(48) });
      writeFileSync(ctlPath, `${JSON.stringify(record)}\n`, { mode: 0o600 });

      const calls: Array<{ file: string; args: string[]; env?: NodeJS.ProcessEnv }> = [];
      const dirOwnedByOtherExec = createMockWindowsExecFile({
        calls,
        icaclsQueryOutput: (targetPath) => {
          const perms = targetPath === ctlDir ? "(OI)(CI)(F)" : "(F)";
          return `${targetPath} ${syntheticAccount}:${perms}\r\n\r\nSuccessfully processed 1 files; Failed processing 0 files\r\n`;
        },
        ownerSidOutput: () => `${otherSid}\r\n`,
      });

      // 1. Direct verifyWindowsPrivateAcl rejects both directory and file when owner SID mismatches.
      expect(() => verifyWindowsPrivateAcl(ctlDir, { isDirectory: true }, dirOwnedByOtherExec)).toThrow(
        /non-current windows sid/i,
      );
      expect(() => verifyWindowsPrivateAcl(ctlPath, { isDirectory: false }, dirOwnedByOtherExec)).toThrow(
        /non-current windows sid/i,
      );

      // Confirm icacls DACL query ran AND powershell received target path via PEEKFEED_ACL_PATH env var.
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
        icaclsQueryOutput: (targetPath) => {
          const perms = targetPath === ctlDir ? "(OI)(CI)(F)" : "(F)";
          return `${targetPath} ${syntheticAccount}:${perms}\r\n\r\nSuccessfully processed 1 files; Failed processing 0 files\r\n`;
        },
        ownerSidOutput: (targetPath) => (targetPath === ctlDir ? `${syntheticSid}\r\n` : `${otherSid}\r\n`),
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

      // 6. ReparsePoint/error exit or malformed owner SID output also fail closed.
      const reparseErrExec = createMockWindowsExecFile({
        icaclsQueryOutput: (targetPath) =>
          `${targetPath} ${syntheticAccount}:(OI)(CI)(F)\r\n\r\nSuccessfully processed 1 files; Failed processing 0 files\r\n`,
        ownerSidError: new Error("powershell exited with status 2"),
      });
      expect(() => verifyWindowsPrivateAcl(ctlDir, { isDirectory: true }, reparseErrExec)).toThrow(
        /failed to verify windows owner sid/i,
      );

      const malformedOwnerExec = createMockWindowsExecFile({
        icaclsQueryOutput: (targetPath) =>
          `${targetPath} ${syntheticAccount}:(OI)(CI)(F)\r\n\r\nSuccessfully processed 1 files; Failed processing 0 files\r\n`,
        ownerSidOutput: () => "not-a-valid-sid\r\n",
      });
      expect(() => verifyWindowsPrivateAcl(ctlDir, { isDirectory: true }, malformedOwnerExec)).toThrow(
        /unexpected owner sid output/i,
      );

      // 7. Case-insensitive matching SID succeeds when DACL is valid.
      const lowercaseMatchExec = createMockWindowsExecFile({
        icaclsQueryOutput: (targetPath) =>
          `${targetPath} ${syntheticAccount}:(OI)(CI)(F)\r\n\r\nSuccessfully processed 1 files; Failed processing 0 files\r\n`,
        ownerSidOutput: () => `${syntheticSid.toLowerCase()}\r\n`,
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
        ownerSidOutput: () => `${otherSid}\r\n`,
      });
      expect(() =>
        ensurePrivateDirNoSymlink(ctlDir, { platform: "win32", execFileSync: dirMismatchExec }),
      ).toThrow(/non-current windows sid/i);
      expect(dirCalls.some((c) => c.file.toLowerCase().endsWith("icacls.exe"))).toBe(false);
      expect(dirCalls.map((c) => c.file)).toEqual([
        "C:\\Windows\\System32\\whoami.exe",
        "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
      ]);

      // 2. writeLauncherControlFile on a directory owned by another SID: icacls MUST NOT be invoked.
      const writeDirCalls: Array<{ file: string; args: string[]; env?: NodeJS.ProcessEnv }> = [];
      const writeDirMismatchExec = createMockWindowsExecFile({
        calls: writeDirCalls,
        ownerSidOutput: () => `${otherSid}\r\n`,
      });
      expect(() =>
        writeLauncherControlFile(ctlPath, record, { platform: "win32", execFileSync: writeDirMismatchExec }),
      ).toThrow(/non-current windows sid/i);
      expect(writeDirCalls.some((c) => c.file.toLowerCase().endsWith("icacls.exe"))).toBe(false);

      // 3. Pre-check PowerShell/reparse-point error also aborts BEFORE invoking icacls.
      const reparseCalls: Array<{ file: string; args: string[]; env?: NodeJS.ProcessEnv }> = [];
      const reparseFailExec = createMockWindowsExecFile({
        calls: reparseCalls,
        ownerSidError: new Error("powershell exited with status 2"),
      });
      expect(() =>
        ensurePrivateDirNoSymlink(ctlDir, { platform: "win32", execFileSync: reparseFailExec }),
      ).toThrow(/failed to verify windows owner sid/i);
      expect(reparseCalls.some((c) => c.file.toLowerCase().endsWith("icacls.exe"))).toBe(false);

      // 4. Post-change ownership verification is retained: if pre-check matches so icacls runs,
      //    a post-change owner mismatch still fails closed.
      const postMismatchCalls: Array<{ file: string; args: string[]; env?: NodeJS.ProcessEnv }> = [];
      let ownerChecks = 0;
      const postMismatchExec = createMockWindowsExecFile({
        calls: postMismatchCalls,
        ownerSidOutput: () => {
          ownerChecks += 1;
          return ownerChecks === 1 ? `${syntheticSid}\r\n` : `${otherSid}\r\n`;
        },
      });
      expect(() =>
        ensurePrivateDirNoSymlink(ctlDir, { platform: "win32", execFileSync: postMismatchExec }),
      ).toThrow(/non-current windows sid/i);
      expect(ownerChecks).toBe(2);
      expect(postMismatchCalls.map((c) => c.file)).toEqual([
        "C:\\Windows\\System32\\whoami.exe",
        "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
        "C:\\Windows\\System32\\icacls.exe",
        "C:\\Windows\\System32\\icacls.exe",
        "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
      ]);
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

      // Case B: Full execFileSync path where dir & staging pass DACL + owner SID,
      // but existing ctlPath fails owner SID verification during reclamation.
      const destOwnerFailExec = createMockWindowsExecFile({
        ownerSidOutput: (targetPath) => (targetPath === ctlPath ? `${otherSid}\r\n` : `${syntheticSid}\r\n`),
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

      // Valid WINDIR when SystemRoot is unset resolves trusted absolute System32 paths for all three tools.
      delete process.env.SystemRoot;
      delete process.env.SYSTEMROOT;
      delete process.env.windir;
      process.env.WINDIR = "C:/Windows/";
      const validCalls: Array<{ file: string; args: string[]; env?: NodeJS.ProcessEnv }> = [];
      const mockExec = createMockWindowsExecFile({
        calls: validCalls,
        icaclsQueryOutput: (targetPath) =>
          `${targetPath} ${syntheticAccount}:(OI)(CI)(F)\r\n\r\nSuccessfully processed 1 files; Failed processing 0 files\r\n`,
      });
      expect(() => verifyWindowsPrivateAcl(ctlDir, { isDirectory: true }, mockExec)).not.toThrow();
      expect(validCalls.map((c) => c.file)).toEqual([
        "C:\\Windows\\System32\\whoami.exe",
        "C:\\Windows\\System32\\icacls.exe",
        "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
      ]);
    });
  });
});
