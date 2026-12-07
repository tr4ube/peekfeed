import { afterEach, describe, expect, spyOn, test } from "bun:test";
import * as fs from "node:fs";
import {
  lstatSync, mkdirSync, mkdtempSync, realpathSync, renameSync, rmSync, symlinkSync, writeFileSync,
} from "node:fs";
import { homedir, tmpdir } from "node:os";
import { basename, join } from "node:path";
import { DirectoryConsentStore } from "../src/adapters/consents.ts";
import {
  analyzeDiscoveredSessions, discoverSessions, discoverSessionsWithMeta, pickBestWorkspaceSession,
  resolveExplicitSourcePath, type DiscoveredSession,
} from "../src/adapters/discover.ts";
import { verifyEventWorkspaceContainment } from "../src/adapters/drift-guard.ts";
import { formatStatId } from "../src/adapters/stat-id.ts";
import type { RawAgentEvent } from "../src/core/model.ts";

const fixtures: string[] = [];

function fixture(parent = tmpdir()): string {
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
    const homeDir = join(root, "home");
    mkdirSync(homeDir, { recursive: true });
    const configDir = join(root, "config", "peekfeed");
    const transcripts = join(root, "brain");
    mkdirSync(transcripts);
    const store = new DirectoryConsentStore({ configDir, homeDir });

    expect(store.list()).toEqual([]);
    const grant = store.grant("antigravity", transcripts);
    const { dev, ino } = lstatSync(transcripts);
    expect(grant).toMatchObject({ agent: "antigravity", realpath: transcripts, dev, ino });
    expect(lstatSync(configDir).mode & 0o777).toBe(0o700);
    expect(lstatSync(join(configDir, "consents.json")).mode & 0o777).toBe(0o600);
    expect(store.grant("antigravity", transcripts)).toEqual(grant);
    expect(new DirectoryConsentStore({ configDir, homeDir }).list()).toEqual([grant]);
    expect(store.hasValidConsent("antigravity", transcripts)).toBe(true);

    renameSync(transcripts, join(root, "old-brain"));
    mkdirSync(transcripts);
    expect(store.hasValidConsent("antigravity", transcripts)).toBe(false);
    const replacement = store.grant("antigravity", transcripts);
    expect(replacement.id).not.toBe(grant.id);
    expect(store.list()).toEqual([replacement]);
    expect(store.revoke(grant.id)).toBeUndefined();
    expect(store.revoke(replacement.id)).toEqual(replacement);
    expect(new DirectoryConsentStore({ configDir, homeDir }).list()).toEqual([]);
    expect(store.hasValidConsent("antigravity", transcripts)).toBe(false);
  });

  test("rejects non-object constructor arguments instead of falling back to the default config dir", () => {
    const root = fixture();
    const consentFile = join(root, "consents.json");
    expect(() => new DirectoryConsentStore(consentFile as never)).toThrow(TypeError);
    expect(() => new DirectoryConsentStore(null as never)).toThrow(TypeError);
    expect(() => new DirectoryConsentStore(["config"] as never)).toThrow(TypeError);
  });

  test("refuses symlinked grant directories, config directories, and consent files", () => {
    const root = fixture();
    const homeDir = join(root, "home");
    mkdirSync(homeDir, { recursive: true });
    const target = join(root, "target");
    const link = join(root, "link");
    mkdirSync(target);
    symlinkSync(target, link, "dir");

    expect(() => new DirectoryConsentStore({ configDir: link, homeDir }).grant("antigravity", target)).toThrow(/symlink/);
    expect(() => new DirectoryConsentStore({ configDir: join(link, "config"), homeDir }).list()).toThrow(/symlink/);

    const configDir = join(root, "config");
    mkdirSync(configDir, { mode: 0o700 });
    const store = new DirectoryConsentStore({ configDir, homeDir });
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

  test("never probes the process real home directory when a synthetic fixture homeDir is supplied", () => {
    const root = fixture();
    const homeDir = join(root, "home");
    mkdirSync(homeDir, { recursive: true });
    const configDir = join(root, "config", "peekfeed");
    const brain = join(root, "brain");
    mkdirSync(brain);

    const processHome = homedir();
    const agentDirs = [".claude", ".codex", ".gemini", ".antigravity", ".t3"];
    const probed: string[] = [];
    const realLstat = fs.lstatSync;
    const realRealpathNative = fs.realpathSync.native;
    const lstatSpy = spyOn(fs, "lstatSync").mockImplementation((path, ...rest) => {
      probed.push(String(path));
      return realLstat(path, ...(rest as [fs.StatSyncOptions?]));
    });
    const realpathSpy = spyOn(fs.realpathSync, "native").mockImplementation((path, ...rest) => {
      probed.push(String(path));
      return realRealpathNative(path, ...(rest as [fs.EncodingOption?]));
    });

    try {
      const store = new DirectoryConsentStore({ configDir, homeDir });
      const grant = store.grant("antigravity", brain);
      expect(store.list()).toEqual([grant]);
      expect(store.revoke(grant.id)).toEqual(grant);
    } finally {
      lstatSpy.mockRestore();
      realpathSpy.mockRestore();
    }

    for (const name of agentDirs) {
      expect(probed).toContain(join(homeDir, name));
      if (processHome !== homeDir) {
        expect(probed).not.toContain(join(processHome, name));
      }
    }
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
    const oversizedMixed = join(brain, "oversized-mixed-prefix.jsonl");
    const file = join(nested, "index.ts");
    writeFileSync(file, "");
    writeFileSync(source,
      planner({ Path: JSON.stringify(file) }) + planner({ Cwd: nested, Path: join(nested, "deleted.ts") }),
    );
    writeFileSync(oversizedMixed,
      planner({ Cwd: foreign }) + JSON.stringify({ padding: "x".repeat(1024 * 1024) }) + "\n" +
      planner({ Path: JSON.stringify(file) }) + planner({ Cwd: nested, Path: join(nested, "deleted.ts") }),
    );
    writeFileSync(join(brain, "conflict.jsonl"), planner({ Cwd: workspaceDir, Path: join(foreign, "index.ts") }));
    writeFileSync(join(brain, "conflict-across-lines.jsonl"), planner({ Cwd: foreign }) + planner({ Path: file }));

    const consentRoot = fixture();
    const consentHome = join(consentRoot, "home");
    mkdirSync(consentHome, { recursive: true });
    const consentStore = new DirectoryConsentStore({ configDir: join(consentRoot, "config"), homeDir: consentHome });
    const options = { workspaceDir, consentStore, includeDefaultAgentDirs: false, homeDir: consentHome };
    expect(await discoverSessions({ ...options, antigravityBrainDir: brain })).toEqual([]);
    const grant = consentStore.grant("antigravity", brain);
    const sessions = await discoverSessions(options);
    const workspaceStat = lstatSync(workspaceDir, { bigint: true });
    const fileStat = lstatSync(source, { bigint: true });
    expect(sessions).toHaveLength(4);
    const agreedSession = sessions.find((s) => s.sourceLocation === source);
    expect(agreedSession).toMatchObject({
      sourceLocation: source, resolvable: true, matchesWorkspace: true, resolvedWorkspaceDir: workspaceDir,
      dev: formatStatId(fileStat.dev), ino: formatStatId(fileStat.ino),
      wsDev: formatStatId(workspaceStat.dev), wsIno: formatStatId(workspaceStat.ino),
    });
    for (const unverifiedName of ["oversized-mixed-prefix.jsonl", "conflict.jsonl", "conflict-across-lines.jsonl"]) {
      const session = sessions.find((s) => s.sourceLocation === join(brain, unverifiedName));
      expect(session).toMatchObject({ resolvable: false, matchesWorkspace: false });
      expect(session?.resolvedWorkspaceDir).toBeUndefined();
      expect(session?.workspaceHint).toBeUndefined();
    }
    expect(await resolveExplicitSourcePath(source, options)).toEqual(agreedSession!);
    await expect(resolveExplicitSourcePath(oversizedMixed, options)).rejects.toThrow(/verify.*workspace/i);
    await expect(resolveExplicitSourcePath(join(brain, "conflict.jsonl"), options)).rejects.toThrow(/verify.*workspace/i);
    consentStore.revoke(grant.id);
    expect(await discoverSessions(options)).toEqual([]);
    await expect(resolveExplicitSourcePath(source, options)).rejects.toThrow(/consent/i);
  });

  test("without Git requires at least one absolute path and canonical containment of every path", async () => {
    // Establish a deterministic Git-root search boundary inside the synthetic fixture so host
    // filesystem state (such as /tmp/.git) cannot influence ancestor traversal.
    const outer = fixture(tmpdir());
    mkdirSync(join(outer, ".git"));
    const root = join(outer, "sandbox");
    const workspaceDir = join(root, "repo");
    const foreign = join(root, "foreign");
    const brain = join(root, "brain");
    mkdirSync(workspaceDir, { recursive: true });
    mkdirSync(foreign);
    mkdirSync(brain);
    symlinkSync(foreign, join(workspaceDir, "escape"), "dir");
    const consentRoot = fixture();
    const consentHome = join(consentRoot, "home");
    mkdirSync(consentHome, { recursive: true });
    const consentStore = new DirectoryConsentStore({ configDir: join(consentRoot, "config"), homeDir: consentHome });
    consentStore.grant("antigravity", brain);

    const records = {
      "inside.jsonl": planner({ Cwd: workspaceDir, Path: join(workspaceDir, "new.ts") }),
      "empty.jsonl": planner({ Path: "relative.ts" }),
      "outside.jsonl": planner({ Cwd: workspaceDir }, { Cwd: foreign }),
      "symlink.jsonl": planner({ Path: join(workspaceDir, "escape", "new.ts") }),
    };
    for (const [file, record] of Object.entries(records)) writeFileSync(join(brain, file), record);
    const sessions = await discoverSessions({
      workspaceDir,
      consentStore,
      includeDefaultAgentDirs: false,
      homeDir: root,
    });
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
      sessions, ambiguous: true, focusId: null, ambiguousIds: ["newest", "other"], truncated: false,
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
    const options = { workspaceDir, homeDir: root };
    writeFileSync(source, JSON.stringify(fileChange("index.ts")) + "\n");
    writeFileSync(outside, "");
    mkdirSync(falseFile);
    symlinkSync(source, link, "file");
    symlinkSync(root, join(workspaceDir, "parent"), "dir");

    expect(await resolveExplicitSourcePath(basename(source), options)).toMatchObject({
      agent: "generic", matchesWorkspace: true, resolvable: true,
      sourceLocation: source, resolvedWorkspaceDir: workspaceDir,
      dev: lstatSync(source).dev, ino: lstatSync(source).ino,
    });
    await expect(resolveExplicitSourcePath(link, options)).rejects.toThrow(/symlink/i);
    await expect(resolveExplicitSourcePath(outside, options)).rejects.toThrow(/outside/i);
    await expect(resolveExplicitSourcePath(falseFile, options)).rejects.toThrow(/regular file/i);
    await expect(resolveExplicitSourcePath(`${workspaceDir}/parent/outside.jsonl`, options)).rejects.toThrow(/symlink/i);
  });

  test("preserves truncation metadata when discoverSessionsWithMeta().sessions is passed directly to pickBestWorkspaceSession and analyzeDiscoveredSessions", async () => {
    const root = fixture();
    const workspaceDir = join(root, "repo");
    const claudeDir = join(root, "claude-projects");
    mkdirSync(workspaceDir, { recursive: true });
    mkdirSync(join(claudeDir, "proj"), { recursive: true });

    const s1 = join(claudeDir, "proj", "s1.jsonl");
    const s2 = join(claudeDir, "proj", "s2.jsonl");
    writeFileSync(s1, JSON.stringify({ type: "user", cwd: workspaceDir, message: { content: "one" } }) + "\n");
    writeFileSync(s2, JSON.stringify({ type: "user", cwd: workspaceDir, message: { content: "two" } }) + "\n");

    const baseOpts = {
      workspaceDir,
      homeDir: root,
      claudeProjectsDir: claudeDir,
      includeDefaultAgentDirs: false,
    };

    // Truncated discovery (limit: 1 with 2 matching sessions).
    const truncatedResult = await discoverSessionsWithMeta({ ...baseOpts, limit: 1 });
    expect(truncatedResult.truncated).toBe(true);
    expect(truncatedResult.sessions).toHaveLength(1);

    // Passing `.sessions` directly without an explicit `{ truncated }` override must stay fail-closed.
    expect(pickBestWorkspaceSession(truncatedResult.sessions)).toBeUndefined();
    const analysis = analyzeDiscoveredSessions(truncatedResult.sessions);
    expect(analysis.truncated).toBe(true);
    expect(analysis.focusId).toBeNull();
    expect(pickBestWorkspaceSession(analysis.sessions)).toBeUndefined();

    // Non-truncated discovery with a single session still selects and focuses normally.
    rmSync(s2);
    const fullResult = await discoverSessionsWithMeta({ ...baseOpts, limit: 10 });
    expect(fullResult.truncated).toBe(false);
    expect(fullResult.sessions).toHaveLength(1);
    expect(pickBestWorkspaceSession(fullResult.sessions)?.sourceLocation).toBe(s1);
    expect(analyzeDiscoveredSessions(fullResult.sessions)).toMatchObject({
      truncated: false,
      ambiguous: false,
      focusId: fullResult.sessions[0]!.id,
    });
  });
});
