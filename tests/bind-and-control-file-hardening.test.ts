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
