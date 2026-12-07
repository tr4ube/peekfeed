import { afterEach, describe, expect, test } from "bun:test";
import {
  chmodSync, lstatSync, mkdirSync, mkdtempSync, readFileSync, realpathSync, renameSync, rmSync,
  symlinkSync, writeFileSync, type BigIntStats,
} from "node:fs";
import { tmpdir } from "node:os";
import { basename, join } from "node:path";
import { ClaudeSessionParser } from "../src/adapters/claude.ts";
import { DirectoryConsentStore } from "../src/adapters/consents.ts";
import {
  analyzeDiscoveredSessions, discoverSessions, resolveExplicitSourcePath, type DiscoveredSession,
} from "../src/adapters/discover.ts";
import { verifyEventWorkspaceContainment } from "../src/adapters/drift-guard.ts";
import { parseGenericEventLine } from "../src/adapters/generic.ts";
import type { RawAgentEvent } from "../src/core/model.ts";

const fixtures: string[] = [];

function fixture(parent = import.meta.dir): string {
  const path = mkdtempSync(join(realpathSync(parent), ".consents-drift-"));
  fixtures.push(path);
  return path;
}

afterEach(() => {
  for (const path of fixtures.splice(0)) rmSync(path, { recursive: true, force: true });
});

function planner(...args: Record<string, string>[]): string {
  return JSON.stringify({ type: "PLANNER_RESPONSE", tool_calls: args.map((arg) => ({ args: arg })) }) + "\n";
}

function fileChange(filePath: string): RawAgentEvent {
  return { id: "edit", ts: 0, kind: "file_change", filePath, changeType: "modify" };
}

describe("directory consents", () => {
  test("stores private grants, deduplicates, validates directory identity, and revokes", () => {
    const root = fixture();
    const configDir = join(root, "config", "peekfeed");
    const transcripts = join(root, "brain");
    mkdirSync(transcripts);
    const store = new DirectoryConsentStore({ configDir });

    expect(store.list()).toEqual([]);
    const grant = store.grant("antigravity", transcripts);
    const { dev, ino } = lstatSync(transcripts, { bigint: true });
    expect(grant).toMatchObject({ agent: "antigravity", realpath: transcripts, dev, ino });
    expect(lstatSync(configDir).mode & 0o777).toBe(0o700);
    expect(lstatSync(join(configDir, "consents.json")).mode & 0o777).toBe(0o600);
    expect(store.grant("antigravity", transcripts)).toEqual(grant);
    expect(new DirectoryConsentStore({ configDir }).list()).toEqual([grant]);
    expect(store.hasValidConsent("antigravity", transcripts)).toBe(true);

    renameSync(transcripts, join(root, "old-brain"));
    mkdirSync(transcripts);
    expect(store.hasValidConsent("antigravity", transcripts)).toBe(false);
    const replacement = store.grant("antigravity", transcripts);
    expect(replacement.id).not.toBe(grant.id);
    expect(store.list()).toEqual([replacement]);
    expect(store.revoke(grant.id)).toBeUndefined();
    expect(store.revoke(replacement.id)).toEqual(replacement);
    expect(new DirectoryConsentStore({ configDir }).list()).toEqual([]);
    expect(store.hasValidConsent("antigravity", transcripts)).toBe(false);
  });

  test("refuses symlinked grant directories, config directories, and consent files", () => {
    const root = fixture();
    const target = join(root, "target");
    const link = join(root, "link");
    mkdirSync(target);
    symlinkSync(target, link, "dir");

    expect(() => new DirectoryConsentStore({ configDir: link }).grant("antigravity", target)).toThrow(/symlink/);
    expect(() => new DirectoryConsentStore({ configDir: join(link, "config") }).list()).toThrow(/symlink/);

    const configDir = join(root, "config");
    mkdirSync(configDir, { mode: 0o700 });
    const store = new DirectoryConsentStore({ configDir });
    store.grant("antigravity", target);
    expect(() => store.grant("antigravity", link)).toThrow(/symlink/);
    expect(() => store.grant("antigravity", link + "/")).toThrow(/symlink/);
    expect(store.hasValidConsent("antigravity", link)).toBe(false);

    const storeFile = join(configDir, "consents.json");
    const targetFile = join(root, "consents-original.json");
    renameSync(storeFile, targetFile);
    symlinkSync(targetFile, storeFile, "file");
    expect(() => store.list()).toThrow(/symlink/);
    expect(() => store.grant("antigravity", target)).toThrow(/symlink/);
    expect(store.hasValidConsent("antigravity", target)).toBe(false);
    expect(lstatSync(storeFile).isSymbolicLink()).toBe(true);
  });

  test("distinguishes 64-bit colliding directory inodes losslessly and requires fresh consent for unsafe legacy numbers", async () => {
    const root = fixture();
    const configDir = join(root, "config", "peekfeed");
    const workspaceDir = join(root, "repo");
    const brain = join(root, "brain");
    mkdirSync(workspaceDir);
    mkdirSync(brain);
    writeFileSync(join(brain, "session.jsonl"), planner({ Cwd: workspaceDir, Path: join(workspaceDir, "app.ts") }));

    // 2^53 and 2^53 + 1 both round to the exact same IEEE-754 JS number (9007199254740992).
    const inoA = 9007199254740992n;
    const inoB = 9007199254740993n;
    expect(Number(inoA)).toBe(Number(inoB));
    const dev64 = 9007199254740995n;

    let currentIno = inoA;
    const fakeDirectoryLstat = (path: string): BigIntStats => {
      const real = lstatSync(path, { bigint: true });
      return Object.assign(Object.create(Object.getPrototypeOf(real)), real, {
        dev: dev64,
        ino: currentIno,
      });
    };

    const store = new DirectoryConsentStore({ configDir, directoryLstatSync: fakeDirectoryLstat });
    const grant = store.grant("antigravity", brain);
    expect(grant.dev).toBe(dev64);
    expect(grant.ino).toBe(inoA);

    // Persisted JSON must encode 64-bit IDs losslessly as decimal strings.
    const persistedRaw = JSON.parse(readFileSync(join(configDir, "consents.json"), "utf8"));
    expect(persistedRaw).toHaveLength(1);
    expect(persistedRaw[0].dev).toBe(dev64.toString());
    expect(persistedRaw[0].ino).toBe(inoA.toString());

    expect(store.hasValidConsent("antigravity", brain)).toBe(true);
    expect(
      await discoverSessions({ workspaceDir, consentStore: store, includeDefaultAgentDirs: false }),
    ).toHaveLength(1);

    // A replacement directory with a colliding 64-bit inode must NOT inherit consent.
    currentIno = inoB;
    expect(store.hasValidConsent("antigravity", brain)).toBe(false);
    expect(
      await discoverSessions({ workspaceDir, consentStore: store, includeDefaultAgentDirs: false }),
    ).toEqual([]);

    // Legacy safe-integer numeric entries remain valid for backward compatibility.
    const legacyConfigDir = join(root, "legacy-config", "peekfeed");
    mkdirSync(legacyConfigDir, { recursive: true, mode: 0o700 });
    chmodSync(legacyConfigDir, 0o700);
    const realStat = lstatSync(brain, { bigint: true });
    const legacyFile = join(legacyConfigDir, "consents.json");
    writeFileSync(
      legacyFile,
      JSON.stringify([
        {
          id: "legacy-safe",
          agent: "antigravity",
          realpath: brain,
          dev: Number(realStat.dev),
          ino: Number(realStat.ino),
          grantedAt: 1_700_000_000_000,
        },
      ]) + "\n",
      { mode: 0o600 },
    );
    chmodSync(legacyFile, 0o600);
    const legacySafeStore = new DirectoryConsentStore({ configDir: legacyConfigDir });
    expect(legacySafeStore.hasValidConsent("antigravity", brain)).toBe(true);
    expect(legacySafeStore.list()).toEqual([
      {
        id: "legacy-safe",
        agent: "antigravity",
        realpath: brain,
        dev: realStat.dev,
        ino: realStat.ino,
        grantedAt: 1_700_000_000_000,
      },
    ]);

    // Legacy unsafe numeric IDs outside Number.isSafeInteger(...) must require fresh consent,
    // even if the directory's current bigint inode numerically equals the rounded JS number.
    const unsafeConfigDir = join(root, "unsafe-legacy-config", "peekfeed");
    mkdirSync(unsafeConfigDir, { recursive: true, mode: 0o700 });
    chmodSync(unsafeConfigDir, 0o700);
    const unsafeFile = join(unsafeConfigDir, "consents.json");
    writeFileSync(
      unsafeFile,
      JSON.stringify([
        {
          id: "legacy-unsafe",
          agent: "antigravity",
          realpath: brain,
          dev: 1,
          ino: Number(inoA), // 9007199254740992 -> !Number.isSafeInteger(...)
          grantedAt: 1_700_000_000_000,
        },
      ]) + "\n",
      { mode: 0o600 },
    );
    chmodSync(unsafeFile, 0o600);
    currentIno = inoA;
    const unsafeStore = new DirectoryConsentStore({
      configDir: unsafeConfigDir,
      directoryLstatSync: (path: string): BigIntStats => {
        const real = lstatSync(path, { bigint: true });
        return Object.assign(Object.create(Object.getPrototypeOf(real)), real, {
          dev: 1n,
          ino: currentIno,
        });
      },
    });
    expect(unsafeStore.list()).toEqual([]);
    expect(unsafeStore.hasValidConsent("antigravity", brain)).toBe(false);
    expect(
      await discoverSessions({ workspaceDir, consentStore: unsafeStore, includeDefaultAgentDirs: false }),
    ).toEqual([]);

    // Re-granting fresh consent succeeds and upgrades the store to lossless string persistence.
    const refreshed = unsafeStore.grant("antigravity", brain);
    expect(refreshed.ino).toBe(inoA);
    expect(unsafeStore.hasValidConsent("antigravity", brain)).toBe(true);
    const upgradedRaw = JSON.parse(readFileSync(unsafeFile, "utf8"));
    expect(upgradedRaw).toHaveLength(1);
    expect(upgradedRaw[0].ino).toBe(inoA.toString());
  });
});

describe("workspace drift", () => {
  test("allows valid paths and checks every structured path before emitting an event", () => {
    const root = fixture();
    const workspace = join(root, "repo");
    const outside = join(root, "repo-other");
    mkdirSync(workspace);
    mkdirSync(join(outside, "nested"), { recursive: true });
    const file = join(workspace, "index.ts");
    writeFileSync(file, "");
    const escape = join(workspace, "escape");
    symlinkSync(join(outside, "nested"), escape, "dir");
    symlinkSync(join(outside, "missing-target"), join(workspace, "dangling"), "dir");

    for (const path of ["index.ts", file, join(workspace, "deleted", "index.ts")]) {
      expect(verifyEventWorkspaceContainment(fileChange(path), workspace)).toEqual({ allowed: true });
    }
    for (const path of [
      "../repo-other/index.ts", "../repo/index.ts", outside, join(outside, "deleted", "index.ts"),
      "escape/index.ts", escape, "escape/../index.ts", "dangling/new.ts",
    ]) {
      expect(verifyEventWorkspaceContainment(fileChange(path), workspace)).toEqual({
        allowed: false, reason: "workspace_drift", offendingPath: path,
      });
    }

    const toolCall: RawAgentEvent = { id: "tool", ts: 0, kind: "tool_call", toolName: "read", summary: "" };
    const contexts = [{ repoPath: outside }, { repoPath: workspace, sourcePath: outside }];
    for (const context of contexts) {
      expect(verifyEventWorkspaceContainment({ ...toolCall, context }, workspace)).toEqual({
        allowed: false, reason: "workspace_drift", offendingPath: outside,
      });
    }
    expect(verifyEventWorkspaceContainment({ ...toolCall, filePath: outside }, workspace).allowed).toBe(false);
    expect(verifyEventWorkspaceContainment({
      id: "child", ts: 0, kind: "subagent_event", title: "Check", childId: "1", parentEventId: "parent",
      status: "done", touchedFiles: ["index.ts", outside],
    }, workspace)).toEqual({ allowed: false, reason: "workspace_drift", offendingPath: outside });
  });

  test("fails closed on malformed non-array extraPaths, context, and touchedFiles parsed from generic JSONL", () => {
    const root = fixture();
    const workspace = join(root, "repo");
    const outside = join(root, "outside");
    mkdirSync(workspace);
    mkdirSync(outside);
    writeFileSync(join(workspace, "index.ts"), "");

    // Valid generic event with array extraPaths passes
    const validEv = parseGenericEventLine(JSON.stringify({
      id: "ok",
      ts: 1000,
      kind: "message",
      role: "assistant",
      text: "ok",
      context: { repoPath: workspace, extraPaths: ["index.ts"] },
    }));
    expect(validEv).not.toBeNull();
    expect(verifyEventWorkspaceContainment(validEv!, workspace)).toEqual({ allowed: true });

    // Object extraPaths must fail closed as workspace_drift (never throw TypeError on spread)
    const objExtraEv = parseGenericEventLine(JSON.stringify({
      id: "obj-extra",
      ts: 1001,
      kind: "message",
      role: "assistant",
      text: "bad",
      context: { repoPath: workspace, extraPaths: { path: join(outside, "secret.txt") } },
    }));
    expect(objExtraEv).not.toBeNull();
    expect(verifyEventWorkspaceContainment(objExtraEv!, workspace)).toEqual({
      allowed: false,
      reason: "workspace_drift",
      offendingPath: "[object Object]",
    });

    // String extraPaths must fail closed rather than spreading character-by-character
    for (const rawString of [join(outside, "secret.txt"), "abc", ""]) {
      const strExtraEv = parseGenericEventLine(JSON.stringify({
        id: "str-extra",
        ts: 1002,
        kind: "message",
        role: "assistant",
        text: "bad",
        context: { repoPath: workspace, extraPaths: rawString },
      }));
      expect(strExtraEv).not.toBeNull();
      expect(verifyEventWorkspaceContainment(strExtraEv!, workspace)).toEqual({
        allowed: false,
        reason: "workspace_drift",
        offendingPath: rawString,
      });
    }

    // Non-string or empty elements inside extraPaths array must fail closed
    for (const badArray of [["index.ts", 42], ["index.ts", null], ["index.ts", ""], ["index.ts", { p: "index.ts" }]]) {
      const badElemEv = parseGenericEventLine(JSON.stringify({
        id: "bad-elem",
        ts: 1003,
        kind: "message",
        role: "assistant",
        text: "bad",
        context: { repoPath: workspace, extraPaths: badArray },
      }));
      expect(badElemEv).not.toBeNull();
      expect(verifyEventWorkspaceContainment(badElemEv!, workspace).allowed).toBe(false);
    }

    // Malformed non-object context and non-array subagent touchedFiles must fail closed
    for (const badContext of [null, "abc", [workspace], 123]) {
      const badCtxEv = parseGenericEventLine(JSON.stringify({
        id: "bad-ctx",
        ts: 1004,
        kind: "message",
        role: "assistant",
        text: "bad",
        context: badContext,
      }));
      expect(badCtxEv).not.toBeNull();
      expect(verifyEventWorkspaceContainment(badCtxEv!, workspace).allowed).toBe(false);
    }

    for (const badTouched of ["abc", { file: "index.ts" }, "", ["index.ts", 123]]) {
      const badSubEv = parseGenericEventLine(JSON.stringify({
        id: "bad-sub",
        ts: 1005,
        kind: "subagent_event",
        parentEventId: "p1",
        childId: "c1",
        title: "Sub",
        status: "done",
        touchedFiles: badTouched,
      }));
      expect(badSubEv).not.toBeNull();
      expect(verifyEventWorkspaceContainment(badSubEv!, workspace).allowed).toBe(false);
    }
  });

  test("resolves relative generic event targets against verified context.repoPath subdirectory", () => {
    const root = fixture();
    const workspace = join(root, "repo");
    const sub = join(workspace, "sub");
    const outside = join(root, "outside");
    mkdirSync(sub, { recursive: true });
    mkdirSync(outside, { recursive: true });

    // Benign file at workspace root with the same relative name as the escaping symlink in `sub/`.
    writeFileSync(join(workspace, "target.txt"), "safe root file\n");
    writeFileSync(join(outside, "secret.txt"), "SYNTHETIC_OUTSIDE_SECRET\n");
    symlinkSync(join(outside, "secret.txt"), join(sub, "target.txt"), "file");
    writeFileSync(join(sub, "safe.txt"), "safe subdir file\n");
    symlinkSync(outside, join(workspace, "escape-dir"), "dir");

    for (const repoPath of [sub, "sub"]) {
      // Relative `filePath` on `file_change` resolves inside `sub/`, catching the escaping symlink.
      const fileChangeEv = parseGenericEventLine(JSON.stringify({
        id: "gen-fc-symlink",
        ts: 2000,
        kind: "file_change",
        filePath: "target.txt",
        changeType: "modify",
        diffSummary: "modify target.txt",
        context: { repoPath },
      }));
      expect(fileChangeEv).not.toBeNull();
      expect(verifyEventWorkspaceContainment(fileChangeEv!, workspace)).toEqual({
        allowed: false,
        reason: "workspace_drift",
        offendingPath: "target.txt",
      });

      // Relative `filePath` on `tool_call`, `touchedFiles` on `subagent_event`, and `extraPaths` also resolve inside `sub/`.
      const toolCallEv = parseGenericEventLine(JSON.stringify({
        id: "gen-tc-symlink",
        ts: 2001,
        kind: "tool_call",
        toolName: "read_file",
        summary: "read target.txt",
        filePath: "target.txt",
        context: { repoPath },
      }));
      expect(toolCallEv).not.toBeNull();
      expect(verifyEventWorkspaceContainment(toolCallEv!, workspace)).toEqual({
        allowed: false,
        reason: "workspace_drift",
        offendingPath: "target.txt",
      });

      const subagentEv = parseGenericEventLine(JSON.stringify({
        id: "gen-sub-symlink",
        ts: 2002,
        kind: "subagent_event",
        parentEventId: "p1",
        childId: "c1",
        title: "Worker",
        status: "done",
        touchedFiles: ["safe.txt", "target.txt"],
        context: { repoPath },
      }));
      expect(subagentEv).not.toBeNull();
      expect(verifyEventWorkspaceContainment(subagentEv!, workspace)).toEqual({
        allowed: false,
        reason: "workspace_drift",
        offendingPath: "target.txt",
      });

      const extraPathsEv = parseGenericEventLine(JSON.stringify({
        id: "gen-extra-symlink",
        ts: 2003,
        kind: "message",
        role: "assistant",
        text: "checked",
        context: { repoPath, extraPaths: ["target.txt"] },
      }));
      expect(extraPathsEv).not.toBeNull();
      expect(verifyEventWorkspaceContainment(extraPathsEv!, workspace)).toEqual({
        allowed: false,
        reason: "workspace_drift",
        offendingPath: "target.txt",
      });

      // Positive control: a real file inside `sub/` is allowed.
      const safeEv = parseGenericEventLine(JSON.stringify({
        id: "gen-fc-safe",
        ts: 2004,
        kind: "file_change",
        filePath: "safe.txt",
        changeType: "modify",
        diffSummary: "modify safe.txt",
        context: { repoPath },
      }));
      expect(safeEv).not.toBeNull();
      expect(verifyEventWorkspaceContainment(safeEv!, workspace)).toEqual({ allowed: true });

      // Valid parent-relative traversal staying inside workspace (`sub` + `../target.txt` -> `workspace/target.txt`) passes.
      const parentInsideEv = parseGenericEventLine(JSON.stringify({
        id: "gen-fc-parent-inside",
        ts: 2005,
        kind: "file_change",
        filePath: "../target.txt",
        changeType: "modify",
        diffSummary: "modify workspace root target from sub",
        context: { repoPath },
      }));
      expect(parentInsideEv).not.toBeNull();
      expect(verifyEventWorkspaceContainment(parentInsideEv!, workspace)).toEqual({ allowed: true });

      // Parent-relative traversal escaping workspace root or resolving via an escaping symlink is rejected.
      for (const escapingPath of [
        "../../outside/secret.txt",
        "../../repo/target.txt",
        "../escape-dir/secret.txt",
      ]) {
        const parentEscapeEv = parseGenericEventLine(JSON.stringify({
          id: "gen-fc-parent-escape",
          ts: 2005,
          kind: "file_change",
          filePath: escapingPath,
          changeType: "modify",
          diffSummary: "escape workspace",
          context: { repoPath },
        }));
        expect(parentEscapeEv).not.toBeNull();
        expect(verifyEventWorkspaceContainment(parentEscapeEv!, workspace)).toEqual({
          allowed: false,
          reason: "workspace_drift",
          offendingPath: escapingPath,
        });
      }
    }

    // Absent `context.repoPath` falls back to workspace root (`workspace/target.txt` is safe).
    const rootFallbackEv = parseGenericEventLine(JSON.stringify({
      id: "gen-fc-root",
      ts: 2006,
      kind: "file_change",
      filePath: "target.txt",
      changeType: "modify",
      diffSummary: "modify root target.txt",
    }));
    expect(rootFallbackEv).not.toBeNull();
    expect(verifyEventWorkspaceContainment(rootFallbackEv!, workspace)).toEqual({ allowed: true });

    // Outside or symlink-escaping `context.repoPath` is rejected.
    for (const badRepoPath of [outside, "../outside", join(workspace, "escape-dir"), "escape-dir"]) {
      const outsideRepoEv = parseGenericEventLine(JSON.stringify({
        id: "gen-bad-repo",
        ts: 2007,
        kind: "file_change",
        filePath: "safe.txt",
        changeType: "modify",
        diffSummary: "outside repo",
        context: { repoPath: badRepoPath },
      }));
      expect(outsideRepoEv).not.toBeNull();
      expect(verifyEventWorkspaceContainment(outsideRepoEv!, workspace)).toEqual({
        allowed: false,
        reason: "workspace_drift",
        offendingPath: badRepoPath,
      });
    }
  });

  test("validates message attachments[].sourcePath against workspace containment and allows valid parent-relative paths inside workspace", () => {
    const root = fixture();
    const workspace = join(root, "project");
    const sub = join(workspace, "sub");
    const nested = join(workspace, "a", "b");
    const otherProject = join(root, "other-project");
    mkdirSync(sub, { recursive: true });
    mkdirSync(nested, { recursive: true });
    mkdirSync(otherProject, { recursive: true });

    writeFileSync(join(workspace, "README.md"), "# Synthetic Project\n");
    writeFileSync(join(workspace, "in-workspace.png"), "SYNTHETIC_OK_IMG");
    writeFileSync(join(otherProject, "outside.txt"), "SYNTHETIC_OUTSIDE_DATA");
    writeFileSync(join(otherProject, "diagram.png"), "SYNTHETIC_OTHER_PROJECT_IMG");
    symlinkSync(join(otherProject, "outside.txt"), join(workspace, "symlink-to-outside"), "file");
    symlinkSync(join(otherProject, "missing.txt"), join(workspace, "dangling-outside"), "file");

    // 1. Valid parent-relative paths staying within workspace pass containment.
    for (const [repoPath, filePath] of [
      [sub, "../README.md"],
      ["sub", "../README.md"],
      [sub, "../new-prospective.md"],
      [nested, "../../README.md"],
    ] as const) {
      const okEv = parseGenericEventLine(JSON.stringify({
        id: "parent-ok",
        ts: 3000,
        kind: "file_change",
        filePath,
        changeType: "modify",
        diffSummary: "edit inside workspace",
        context: { repoPath },
      }));
      expect(okEv).not.toBeNull();
      expect(verifyEventWorkspaceContainment(okEv!, workspace)).toEqual({ allowed: true });
    }

    // 2. Parent-relative escapes past workspace root or via symlinks fail closed as workspace_drift.
    for (const [repoPath, filePath] of [
      [workspace, "../README.md"],
      [sub, "../../outside.txt"],
      [sub, "../../project/README.md"],
      [sub, "../symlink-to-outside"],
      [sub, "../dangling-outside"],
      [nested, "../../../outside.txt"],
    ] as const) {
      const badEv = parseGenericEventLine(JSON.stringify({
        id: "parent-bad",
        ts: 3001,
        kind: "file_change",
        filePath,
        changeType: "modify",
        diffSummary: "escape attempt",
        context: { repoPath },
      }));
      expect(badEv).not.toBeNull();
      expect(verifyEventWorkspaceContainment(badEv!, workspace)).toEqual({
        allowed: false,
        reason: "workspace_drift",
        offendingPath: filePath,
      });
    }

    // 3. Message attachments[].sourcePath outside workspace fails closed even with an in-workspace repoPath
    //    and ordinary filename.
    const syntheticB64 = Buffer.from("SYNTHETIC_ATT_BYTES", "utf8").toString("base64");
    const outsideAttPath = join(otherProject, "diagram.png");
    for (const badAttSource of [
      outsideAttPath,
      "../other-project/diagram.png",
      join(workspace, "symlink-to-outside"),
      "",
      null,
      42,
    ]) {
      const driftMsg = parseGenericEventLine(JSON.stringify({
        id: "msg-att-drift",
        ts: 3002,
        kind: "message",
        role: "assistant",
        text: "Sharing diagram",
        context: { repoPath: workspace },
        attachments: [
          {
            id: "att-1",
            name: "diagram.png",
            mimeType: "image/png",
            kind: "image",
            sourcePath: badAttSource,
            dataBase64: syntheticB64,
          },
        ],
      }));
      expect(driftMsg).not.toBeNull();
      expect(verifyEventWorkspaceContainment(driftMsg!, workspace).allowed).toBe(false);
    }

    // Malformed non-array attachments or non-object attachment entries fail closed too.
    for (const badAttachments of ["diagram.png", { sourcePath: outsideAttPath }, [null], ["diagram.png"]]) {
      const badAttMsg = parseGenericEventLine(JSON.stringify({
        id: "msg-att-malformed",
        ts: 3003,
        kind: "message",
        role: "assistant",
        text: "Bad attachments",
        context: { repoPath: workspace },
        attachments: badAttachments,
      }));
      expect(badAttMsg).not.toBeNull();
      expect(verifyEventWorkspaceContainment(badAttMsg!, workspace).allowed).toBe(false);
    }

    // Positive controls: in-workspace attachment sourcePath and attachment without sourcePath pass.
    for (const att of [
      { id: "att-in", name: "in-workspace.png", mimeType: "image/png", kind: "image", sourcePath: join(workspace, "in-workspace.png"), dataBase64: syntheticB64 },
      { id: "att-rel", name: "in-workspace.png", mimeType: "image/png", kind: "image", sourcePath: "../in-workspace.png", dataBase64: syntheticB64 },
      { id: "att-none", name: "diagram.png", mimeType: "image/png", kind: "image", dataBase64: syntheticB64 },
    ]) {
      const okMsg = parseGenericEventLine(JSON.stringify({
        id: "msg-att-ok",
        ts: 3004,
        kind: "message",
        role: "assistant",
        text: "Safe attachment",
        context: { repoPath: sub },
        attachments: [att],
      }));
      expect(okMsg).not.toBeNull();
      expect(verifyEventWorkspaceContainment(okMsg!, workspace)).toEqual({ allowed: true });
    }
  });

  test("Claude relative cwd is applied once so symlinks under workspace/pkg/link reject both tool_use and Read tool_result", () => {
    const root = fixture();
    const workspace = join(root, "project");
    const pkgDir = join(workspace, "pkg");
    const otherDir = join(workspace, "other");
    const safeDir = join(pkgDir, "safe");
    const outsideDir = join(root, "outside-secret");
    mkdirSync(safeDir, { recursive: true });
    mkdirSync(otherDir, { recursive: true });
    mkdirSync(outsideDir, { recursive: true });

    writeFileSync(join(outsideDir, "file"), "SYNTHETIC_OUTSIDE_FILE_CONTENT\n", "utf8");
    writeFileSync(join(safeDir, "ok.txt"), "SYNTHETIC_SAFE_CONTENT\n", "utf8");
    writeFileSync(join(workspace, "README.md"), "# Synthetic Workspace\n", "utf8");
    symlinkSync(outsideDir, join(pkgDir, "link"), "dir");

    // 1. Same relative cwd ("pkg") on tool_use and Read tool_result
    const parserSameCwd = new ClaudeSessionParser();
    const useEvents = parserSameCwd.parseLine(
      JSON.stringify({
        type: "assistant",
        uuid: "u-rel-use-1",
        cwd: "pkg",
        timestamp: 1000,
        message: {
          role: "assistant",
          content: [{ type: "tool_use", id: "tu-rel-1", name: "Read", input: { file_path: "link/file" } }],
        },
      }),
    );
    expect(useEvents).toHaveLength(1);
    expect(verifyEventWorkspaceContainment(useEvents[0]!, workspace)).toEqual({
      allowed: false,
      reason: "workspace_drift",
      offendingPath: "link/file",
    });

    const resultEvents = parserSameCwd.parseLine(
      JSON.stringify({
        type: "user",
        uuid: "u-rel-res-1",
        cwd: "pkg",
        timestamp: 1001,
        message: {
          role: "user",
          content: [{ type: "tool_result", tool_use_id: "tu-rel-1", content: "SYNTHETIC_OUTSIDE_FILE_CONTENT" }],
        },
      }),
    );
    expect(resultEvents).toHaveLength(1);
    expect(verifyEventWorkspaceContainment(resultEvents[0]!, workspace)).toEqual({
      allowed: false,
      reason: "workspace_drift",
      offendingPath: "link/file",
    });

    // 2. Relative cwd ("pkg") on tool_use followed by changed/omitted cwd on Read tool_result
    for (const resultCwd of [undefined, "other", workspace, otherDir] as const) {
      const parserChangedCwd = new ClaudeSessionParser();
      const startEvs = parserChangedCwd.parseLine(
        JSON.stringify({
          type: "assistant",
          uuid: "u-rel-use-2",
          cwd: "pkg",
          timestamp: 2000,
          message: {
            role: "assistant",
            content: [{ type: "tool_use", id: "tu-rel-2", name: "Read", input: { file_path: "link/file" } }],
          },
        }),
      );
      expect(startEvs).toHaveLength(1);
      expect(verifyEventWorkspaceContainment(startEvs[0]!, workspace).allowed).toBe(false);

      const endEvs = parserChangedCwd.parseLine(
        JSON.stringify({
          type: "user",
          uuid: "u-rel-res-2",
          ...(resultCwd !== undefined ? { cwd: resultCwd } : {}),
          timestamp: 2001,
          message: {
            role: "user",
            content: [{ type: "tool_result", tool_use_id: "tu-rel-2", content: "SYNTHETIC_OUTSIDE_FILE_CONTENT" }],
          },
        }),
      );
      expect(endEvs).toHaveLength(1);
      expect(verifyEventWorkspaceContainment(endEvs[0]!, workspace)).toMatchObject({
        allowed: false,
        reason: "workspace_drift",
      });
    }

    // 3. Positive controls: in-workspace file under relative cwd ("pkg") and parent-relative "../README.md"
    for (const [safePath, resultCwd] of [
      ["safe/ok.txt", "pkg"],
      ["safe/ok.txt", "other"],
      ["../README.md", "pkg"],
      ["../README.md", "other"],
    ] as const) {
      const parserOk = new ClaudeSessionParser();
      const okStart = parserOk.parseLine(
        JSON.stringify({
          type: "assistant",
          uuid: "u-rel-ok-start",
          cwd: "pkg",
          timestamp: 3000,
          message: {
            role: "assistant",
            content: [{ type: "tool_use", id: "tu-ok", name: "Read", input: { file_path: safePath } }],
          },
        }),
      );
      const okEnd = parserOk.parseLine(
        JSON.stringify({
          type: "user",
          uuid: "u-rel-ok-end",
          cwd: resultCwd,
          timestamp: 3001,
          message: {
            role: "user",
            content: [{ type: "tool_result", tool_use_id: "tu-ok", content: "ok" }],
          },
        }),
      );
      expect(okStart).toHaveLength(1);
      expect(okEnd).toHaveLength(1);
      expect(verifyEventWorkspaceContainment(okStart[0]!, workspace)).toEqual({ allowed: true });
      expect(verifyEventWorkspaceContainment(okEnd[0]!, workspace)).toEqual({ allowed: true });
    }
  });
});

describe("Antigravity discovery", () => {
  test("uses all tail paths to find the repo root and detects conflicting roots", async () => {
    const root = fixture();
    const workspaceDir = join(root, "repo");
    const foreign = join(root, "foreign");
    const nested = join(workspaceDir, "src", "nested");
    const brain = join(root, "brain");
    mkdirSync(nested, { recursive: true });
    mkdirSync(join(workspaceDir, ".git"));
    mkdirSync(foreign);
    writeFileSync(join(foreign, ".git"), "gitdir: synthetic-worktree\n");
    mkdirSync(brain);
    writeFileSync(join(workspaceDir, ".env"), "DUMMY_SECRET=synthetic-antigravity-root\n");
    const source = join(brain, "agreed.jsonl");
    const file = join(nested, "index.ts");
    writeFileSync(file, "");
    writeFileSync(source,
      planner({ Cwd: foreign }) + JSON.stringify({ padding: "x".repeat(1024 * 1024) }) + "\n" +
      planner({ Path: JSON.stringify(file) }) + planner({ Cwd: nested, Path: join(nested, "deleted.ts") }),
    );
    writeFileSync(join(brain, "conflict.jsonl"), planner({ Cwd: workspaceDir, Path: join(foreign, "index.ts") }));
    writeFileSync(join(brain, "conflict-across-lines.jsonl"), planner({ Cwd: foreign }) + planner({ Path: file }));

    const consentRoot = fixture();
    const consentStore = new DirectoryConsentStore({ configDir: join(consentRoot, "config") });
    const options = { workspaceDir, consentStore, includeDefaultAgentDirs: false };
    expect(await discoverSessions({ ...options, antigravityBrainDir: brain })).toEqual([]);
    const grant = consentStore.grant("antigravity", brain);
    const sessions = await discoverSessions(options);
    const workspaceStat = lstatSync(workspaceDir, { bigint: true });
    const fileStat = lstatSync(source, { bigint: true });
    expect(sessions).toHaveLength(3);
    expect(sessions[0]).toMatchObject({
      sourceLocation: source, resolvable: true, matchesWorkspace: true, resolvedWorkspaceDir: workspaceDir,
      dev: fileStat.dev, ino: fileStat.ino, wsDev: workspaceStat.dev, wsIno: workspaceStat.ino,
    });
    for (const session of sessions.slice(1)) {
      expect(session).toMatchObject({ resolvable: false, matchesWorkspace: false });
      expect(session.resolvedWorkspaceDir).toBeUndefined();
    }
    expect(await resolveExplicitSourcePath(source, options)).toEqual(sessions[0]);
    await expect(resolveExplicitSourcePath(join(brain, "conflict.jsonl"), options)).rejects.toThrow(/verify.*workspace/i);
    consentStore.revoke(grant.id);
    expect(await discoverSessions(options)).toEqual([]);
    await expect(resolveExplicitSourcePath(source, options)).rejects.toThrow(/consent/i);
  });

  test("without Git requires at least one absolute path and canonical containment of every path", async () => {
    // Use the system temp directory so the checkout's own .git is outside the ancestor walk.
    const root = fixture(tmpdir());
    const workspaceDir = join(root, "repo");
    const foreign = join(root, "foreign");
    const brain = join(root, "brain");
    mkdirSync(workspaceDir);
    mkdirSync(foreign);
    mkdirSync(brain);
    symlinkSync(foreign, join(workspaceDir, "escape"), "dir");
    const consentRoot = fixture();
    const consentStore = new DirectoryConsentStore({ configDir: join(consentRoot, "config") });
    consentStore.grant("antigravity", brain);

    const records = {
      "inside.jsonl": planner({ Cwd: workspaceDir, Path: join(workspaceDir, "new.ts") }),
      "empty.jsonl": planner({ Path: "relative.ts" }),
      "outside.jsonl": planner({ Cwd: workspaceDir }, { Cwd: foreign }),
      "symlink.jsonl": planner({ Path: join(workspaceDir, "escape", "new.ts") }),
    };
    for (const [file, record] of Object.entries(records)) writeFileSync(join(brain, file), record);
    const sessions = await discoverSessions({ workspaceDir, consentStore, includeDefaultAgentDirs: false });
    expect(sessions).toHaveLength(4);
    expect(sessions[0]).toMatchObject({ sessionId: "inside", resolvedWorkspaceDir: workspaceDir, resolvable: true });
    for (const session of sessions.slice(1)) {
      expect(session.resolvable).toBe(false);
      expect(session.resolvedWorkspaceDir).toBeUndefined();
    }
  });
});

describe("discovery analysis and pasted sources", () => {
  test("avoids focusing on multiple recent verified workspace sessions", () => {
    const newest: DiscoveredSession = {
      id: "newest", agent: "generic", sessionId: "newest", title: "Newest",
      sourceLocation: "newest.jsonl", updatedAt: 1_000_000, matchesWorkspace: true,
    };
    const other = { ...newest, id: "other", updatedAt: newest.updatedAt - 60_000 };
    const unverified = { ...newest, id: "unverified", resolvable: false, updatedAt: newest.updatedAt + 1 };

    const sessions = [other, unverified, newest];
    expect(analyzeDiscoveredSessions(sessions)).toEqual({
      sessions, ambiguous: true, focusId: null, ambiguousIds: ["newest", "other"],
    });
    expect(analyzeDiscoveredSessions([{ ...other, updatedAt: newest.updatedAt - 600_000 }, newest])).toMatchObject({
      ambiguous: false, focusId: "newest", ambiguousIds: [],
    });
  });

  test("verifies regular in-workspace JSONL files and refuses non-files, symlinks, and unconsented sources", async () => {
    const root = fixture();
    const workspaceDir = join(root, "repo");
    mkdirSync(workspaceDir);
    const source = join(workspaceDir, "stream.jsonl");
    const falseFile = join(workspaceDir, "directory.jsonl");
    const outside = join(root, "outside.jsonl");
    const link = join(workspaceDir, "link.jsonl");
    const options = { workspaceDir };
    writeFileSync(source, JSON.stringify(fileChange("index.ts")) + "\n");
    writeFileSync(outside, "");
    mkdirSync(falseFile);
    symlinkSync(source, link, "file");
    symlinkSync(root, join(workspaceDir, "parent"), "dir");

    expect(await resolveExplicitSourcePath(basename(source), options)).toMatchObject({
      agent: "generic", matchesWorkspace: true, resolvable: true,
      sourceLocation: source, resolvedWorkspaceDir: workspaceDir,
      dev: lstatSync(source, { bigint: true }).dev, ino: lstatSync(source, { bigint: true }).ino,
    });
    await expect(resolveExplicitSourcePath(link, options)).rejects.toThrow(/symlink/i);
    await expect(resolveExplicitSourcePath(outside, options)).rejects.toThrow(/outside/i);
    await expect(resolveExplicitSourcePath(falseFile, options)).rejects.toThrow(/regular file/i);
    await expect(resolveExplicitSourcePath(`${workspaceDir}/parent/outside.jsonl`, options)).rejects.toThrow(/symlink/i);
  });
});
