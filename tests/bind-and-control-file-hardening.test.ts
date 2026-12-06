import { afterEach, beforeEach, describe, expect, test } from "bun:test";
import {
  chmodSync,
  existsSync,
  lstatSync,
  mkdirSync,
  mkdtempSync,
  realpathSync,
  rmSync,
  statSync,
  symlinkSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { isStructuredBindExecutionLine } from "../src/adapters/bind.ts";
import {
  readLauncherControlFile,
  removeLauncherControlFile,
  writeLauncherControlFile,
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

    test("real execution after a properly closed $'...' still binds", () => {
      const executableCommands = [
        `printf $'foo\\\\'; echo ${nonce}`,
        `printf $'foo\\'bar' && echo ${nonce}`,
        `printf $'a\\\r\n'; echo ${nonce}`,
        `printf $'<<'; echo ${nonce}`,
        `printf $'"'; echo ${nonce}`,
        `echo "$'"; echo ${nonce}`,
        // Plain POSIX single-quoted strings keep literal backslash semantics.
        `echo 'a\\'; echo ${nonce}`,
        // Escaped dollar before single quote is literal `$` + plain single quote.
        `echo \\$'a\\'; echo ${nonce}`,
      ];
      for (const command of executableCommands) {
        expect(isStructuredBindExecutionLine(claudeToolUse(command), "claude", nonce)).toBe(true);
      }
    });
  });

  describe("shell tool-name allowlists for Claude and Codex", () => {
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

    test("Claude accepts Bash and shell tool_use blocks (case-insensitive)", () => {
      for (const name of ["Bash", "bash", "BASH", "Shell", "shell"]) {
        expect(
          isStructuredBindExecutionLine(claudeToolUse(`echo ${nonce}`, { name, key: "command" }), "claude", nonce),
        ).toBe(true);
        expect(
          isStructuredBindExecutionLine(claudeToolUse(`echo ${nonce}`, { name, key: "cmd" }), "claude", nonce),
        ).toBe(true);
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

    test("Codex accepts shell-specific function_call / custom_tool_call names and shell record types", () => {
      for (const callType of ["function_call", "custom_tool_call"] as const) {
        for (const name of ["shell", "shell_command", "exec_command", "local_shell", "container.exec", "bash", "Shell"]) {
          expect(
            isStructuredBindExecutionLine(
              codexToolCall(callType, name, { command: `echo ${nonce}` }),
              "codex",
              nonce,
            ),
          ).toBe(true);
        }
      }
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
            type: "event_msg",
            payload: { type: "exec_command_begin", command: ["bash", "-lc", `echo ${nonce}`] },
          }),
          "codex",
          nonce,
        ),
      ).toBe(true);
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
      expect(statSync(preExistingParent).mode & 0o777).toBe(0o755);
      expect(lstatSync(dirname(ctlPath)).mode & 0o777).toBe(0o700);
      expect(lstatSync(ctlPath).mode & 0o777).toBe(0o600);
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
});
