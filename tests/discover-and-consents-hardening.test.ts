import { afterEach, describe, expect, spyOn, test } from "bun:test";
import { spawnSync } from "node:child_process";
import * as fs from "node:fs";
import {
  chmodSync, existsSync, lstatSync, mkdirSync, mkdtempSync, readFileSync, realpathSync, renameSync, rmSync, symlinkSync, utimesSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { DirectoryConsentStore, type DirectoryConsent } from "../src/adapters/consents.ts";
import {
  analyzeDiscoveredSessions, discoverSessions, resolveExplicitSourcePath, type DiscoveredSession,
} from "../src/adapters/discover.ts";

const fixtures: string[] = [];

function fixture(parent = tmpdir()): string {
  const path = mkdtempSync(join(realpathSync(parent), "peekfeed-hardening-"));
  fixtures.push(path);
  return path;
}

afterEach(() => {
  for (const path of fixtures.splice(0)) {
    rmSync(path, { recursive: true, force: true });
  }
});

function writeJsonl(path: string, updatedAt: number, ...records: unknown[]): string {
  mkdirSync(dirname(path), { recursive: true });
  writeFileSync(path, records.map((record) => JSON.stringify(record) + "\n").join(""));
  utimesSync(path, updatedAt / 1000, updatedAt / 1000);
  return path;
}

function planner(...args: Record<string, string>[]): string {
  return JSON.stringify({ type: "PLANNER_RESPONSE", tool_calls: args.map((arg) => ({ args: arg })) }) + "\n";
}

function writeConsentStoreFile(configDir: string, content: string, fileMode = 0o600): string {
  mkdirSync(configDir, { recursive: true, mode: 0o700 });
  chmodSync(configDir, 0o700);
  const filePath = join(configDir, "consents.json");
  writeFileSync(filePath, content, { mode: fileMode });
  chmodSync(filePath, fileMode);
  return filePath;
}

describe("discover.ts hardening", () => {
  test("inspects lowercase cwd in Antigravity transcripts for both conflict detection and resolution", async () => {
    const root = fixture();
    const workspaceDir = join(root, "repo");
    const foreignDir = join(root, "foreign");
    const brainDir = join(root, "brain");
    const configDir = join(root, "config", "peekfeed");
    mkdirSync(join(workspaceDir, ".git"), { recursive: true });
    mkdirSync(join(foreignDir, ".git"), { recursive: true });
    mkdirSync(brainDir, { recursive: true });

    const workspaceFile = join(workspaceDir, "src", "app.ts");
    mkdirSync(dirname(workspaceFile), { recursive: true });
    writeFileSync(workspaceFile, "export const ok = true;\n");

    const conflictingLowerCwd = join(brainDir, "conflict-lower-cwd.jsonl");
    writeFileSync(
      conflictingLowerCwd,
      planner({ Path: workspaceFile, cwd: foreignDir }),
    );

    const conflictingBothCwds = join(brainDir, "conflict-both-cwds.jsonl");
    writeFileSync(
      conflictingBothCwds,
      planner({ Cwd: workspaceDir, cwd: foreignDir }),
    );

    const lowerCwdOnly = join(brainDir, "lower-cwd-only.jsonl");
    writeFileSync(
      lowerCwdOnly,
      planner({ cwd: workspaceDir }),
    );

    const quotedLowerCwd = join(brainDir, "quoted-lower-cwd.jsonl");
    writeFileSync(
      quotedLowerCwd,
      planner({ cwd: JSON.stringify(workspaceDir) }),
    );

    const consentStore = new DirectoryConsentStore({ configDir });
    consentStore.grant("antigravity", brainDir);

    const options = { workspaceDir, consentStore, includeDefaultAgentDirs: false };
    const sessions = await discoverSessions(options);
    const byId = new Map(sessions.map((session) => [session.sessionId, session]));

    expect(byId.get("conflict-lower-cwd")).toMatchObject({
      resolvable: false,
      matchesWorkspace: false,
      resolvedWorkspaceDir: undefined,
    });
    expect(byId.get("conflict-both-cwds")).toMatchObject({
      resolvable: false,
      matchesWorkspace: false,
      resolvedWorkspaceDir: undefined,
    });
    expect(byId.get("lower-cwd-only")).toMatchObject({
      resolvable: true,
      matchesWorkspace: true,
      resolvedWorkspaceDir: workspaceDir,
    });
    expect(byId.get("quoted-lower-cwd")).toMatchObject({
      resolvable: true,
      matchesWorkspace: true,
      resolvedWorkspaceDir: workspaceDir,
    });

    await expect(resolveExplicitSourcePath(conflictingLowerCwd, { workspaceDir, consentStore }))
      .rejects.toThrow(/verify.*workspace/i);
    await expect(resolveExplicitSourcePath(conflictingBothCwds, { workspaceDir, consentStore }))
      .rejects.toThrow(/verify.*workspace/i);
    expect(await resolveExplicitSourcePath(lowerCwdOnly, { workspaceDir, consentStore })).toMatchObject({
      agent: "antigravity",
      resolvable: true,
      matchesWorkspace: true,
      resolvedWorkspaceDir: workspaceDir,
    });
  });

  test("fails closed on broken consent stores without breaking discovery or in-workspace explicit resolution", async () => {
    const root = fixture();
    const workspaceDir = join(root, "repo");
    const claudeProjectsDir = join(root, "claude-projects");
    const codexSessionsDir = join(root, "codex-sessions");
    const brainDir = join(root, "brain");
    mkdirSync(join(workspaceDir, ".peekfeed"), { recursive: true });
    mkdirSync(brainDir, { recursive: true });

    const claudePath = writeJsonl(
      join(claudeProjectsDir, "proj", "claude.jsonl"),
      20_000,
      { type: "assistant", cwd: workspaceDir, gitBranch: "main" },
    );
    const codexPath = writeJsonl(
      join(codexSessionsDir, "2026", "rollout.jsonl"),
      30_000,
      { type: "session_meta", payload: { cwd: workspaceDir, git: { branch: "main" } } },
    );
    const genericPath = writeJsonl(
      join(workspaceDir, ".peekfeed", "local.jsonl"),
      25_000,
      { id: "1", ts: 1, kind: "message", role: "assistant", text: "ok" },
    );
    const antigravityPath = join(brainDir, "agy.jsonl");
    writeFileSync(antigravityPath, planner({ cwd: workspaceDir }));

    const brokenCases: Array<{ name: string; setup: (configDir: string) => void }> = [
      {
        name: "corrupted JSON",
        setup: (configDir) => {
          writeConsentStoreFile(configDir, "{not valid json");
        },
      },
      {
        name: "permissive file mode 0644",
        setup: (configDir) => {
          writeConsentStoreFile(configDir, "[]\n", 0o644);
        },
      },
      {
        name: "symlinked consents.json",
        setup: (configDir) => {
          mkdirSync(configDir, { recursive: true, mode: 0o700 });
          chmodSync(configDir, 0o700);
          const target = join(root, "symlink-target-consents.json");
          writeFileSync(target, "[]\n", { mode: 0o600 });
          symlinkSync(target, join(configDir, "consents.json"), "file");
        },
      },
    ];

    for (const [index, broken] of brokenCases.entries()) {
      const configDir = join(root, `broken-config-${index}`);
      broken.setup(configDir);
      const consentStore = new DirectoryConsentStore({ configDir });

      const discovered = await discoverSessions({
        workspaceDir,
        claudeProjectsDir,
        codexSessionsDir,
        consentStore,
        includeDefaultAgentDirs: false,
      });
      expect(discovered.map((session) => session.sourceLocation).sort()).toEqual(
        [claudePath, codexPath, genericPath].sort(),
      );
      expect(discovered.some((session) => session.agent === "antigravity")).toBe(false);

      const resolvedLocal = await resolveExplicitSourcePath(genericPath, { workspaceDir, consentStore });
      expect(resolvedLocal).toMatchObject({
        agent: "generic",
        matchesWorkspace: true,
        resolvable: true,
        sourceLocation: genericPath,
      });

      await expect(resolveExplicitSourcePath(antigravityPath, { workspaceDir, consentStore }))
        .rejects.toThrow(/consent/i);
    }
  });

  test("falls back from empty or non-absolute cwd to valid absolute projectPath", async () => {
    const root = fixture();
    const workspaceDir = join(root, "repo");
    const foreignDir = join(root, "foreign");
    const claudeProjectsDir = join(root, "claude-projects");
    const codexSessionsDir = join(root, "codex-sessions");
    mkdirSync(workspaceDir, { recursive: true });
    mkdirSync(foreignDir, { recursive: true });

    const claudeEmptyCwd = writeJsonl(
      join(claudeProjectsDir, "proj", "empty-cwd.jsonl"),
      50_000,
      { type: "assistant", cwd: "", projectPath: workspaceDir, gitBranch: "main" },
    );
    const claudeRelativeCwd = writeJsonl(
      join(claudeProjectsDir, "proj", "relative-cwd.jsonl"),
      40_000,
      { type: "assistant", cwd: "relative/dir", projectPath: workspaceDir },
    );
    const claudePrefersValidCwd = writeJsonl(
      join(claudeProjectsDir, "proj", "valid-cwd.jsonl"),
      30_000,
      { type: "assistant", cwd: workspaceDir, projectPath: foreignDir },
    );
    const claudeSecondLineFallback = writeJsonl(
      join(claudeProjectsDir, "proj", "second-line.jsonl"),
      20_000,
      { type: "assistant", cwd: "", projectPath: "still-relative" },
      { type: "assistant", projectPath: workspaceDir },
    );
    const codexEmptyCwd = writeJsonl(
      join(codexSessionsDir, "2026", "rollout-empty-cwd.jsonl"),
      45_000,
      { type: "session_meta", payload: { cwd: "", projectPath: workspaceDir, git: { branch: "dev" } } },
    );

    const sessions = await discoverSessions({
      workspaceDir,
      claudeProjectsDir,
      codexSessionsDir,
      includeDefaultAgentDirs: false,
    });
    const byPath = new Map(sessions.map((session) => [session.sourceLocation, session]));

    for (const path of [
      claudeEmptyCwd,
      claudeRelativeCwd,
      claudePrefersValidCwd,
      claudeSecondLineFallback,
      codexEmptyCwd,
    ]) {
      expect(byPath.get(path)).toMatchObject({
        matchesWorkspace: true,
        resolvable: true,
        resolvedWorkspaceDir: workspaceDir,
      });
    }
    expect(byPath.get(codexEmptyCwd)?.branch).toBe("dev");
  });

  test("normalizes non-finite and negative limits in discoverSessions", async () => {
    const root = fixture();
    const workspaceDir = join(root, "repo");
    const genericDir = join(workspaceDir, ".peekfeed");
    mkdirSync(genericDir, { recursive: true });

    for (let i = 0; i < 35; i++) {
      writeJsonl(
        join(genericDir, `session-${String(i).padStart(2, "0")}.jsonl`),
        10_000 + i * 1_000,
        { id: `msg-${i}`, ts: i, kind: "message", role: "assistant", text: `line ${i}` },
      );
    }

    const base = { workspaceDir, includeDefaultAgentDirs: false };
    expect(await discoverSessions(base)).toHaveLength(30);
    expect(await discoverSessions({ ...base, limit: Number.NaN })).toHaveLength(30);
    expect(await discoverSessions({ ...base, limit: Number.POSITIVE_INFINITY })).toHaveLength(35);
    expect(await discoverSessions({ ...base, limit: 2.9 })).toHaveLength(2);
    expect(await discoverSessions({ ...base, limit: 0 })).toHaveLength(0);
    expect(await discoverSessions({ ...base, limit: -5 })).toHaveLength(0);
    expect(await discoverSessions({ ...base, limit: Number.NEGATIVE_INFINITY })).toHaveLength(0);
  });

  test("normalizes NaN, negative, and infinite windowMs in analyzeDiscoveredSessions", () => {
    const mk = (id: string, updatedAt: number): DiscoveredSession => ({
      id,
      agent: "generic",
      sessionId: id,
      title: id,
      sourceLocation: `${id}.jsonl`,
      updatedAt,
      matchesWorkspace: true,
      resolvable: true,
    });

    const newest = mk("newest", 1_000_000);
    const withinDefault = mk("within-default", newest.updatedAt - 60_000);
    const older = mk("older", newest.updatedAt - 600_000);
    const tied = mk("tied", newest.updatedAt);

    // NaN falls back to default 5 minute window.
    expect(analyzeDiscoveredSessions([withinDefault, newest], Number.NaN)).toMatchObject({
      ambiguous: true,
      focusId: null,
      ambiguousIds: ["newest", "within-default"],
    });
    expect(analyzeDiscoveredSessions([older, newest], Number.NaN)).toMatchObject({
      ambiguous: false,
      focusId: "newest",
      ambiguousIds: [],
    });

    // Negative finite and -Infinity clamp to 0: distinct timestamps focus on newest, tied timestamps stay ambiguous.
    for (const neg of [-100, Number.NEGATIVE_INFINITY, 0]) {
      expect(analyzeDiscoveredSessions([withinDefault, newest], neg)).toMatchObject({
        ambiguous: false,
        focusId: "newest",
        ambiguousIds: [],
      });
      expect(analyzeDiscoveredSessions([tied, newest], neg)).toMatchObject({
        ambiguous: true,
        focusId: null,
      });
    }

    // +Infinity acts as an unbounded window.
    expect(analyzeDiscoveredSessions([older, newest], Number.POSITIVE_INFINITY)).toMatchObject({
      ambiguous: true,
      focusId: null,
      ambiguousIds: ["newest", "older"],
    });
  });

  test("short-circuits immediately with zero scans or reads when limit <= 0", async () => {
    const root = fixture();
    const workspaceDir = join(root, "repo");
    const claudeProjectsDir = join(root, "claude-projects");
    const codexSessionsDir = join(root, "codex-sessions");
    const brainDir = join(root, "brain");
    const configDir = join(root, "config", "peekfeed");
    mkdirSync(join(workspaceDir, ".peekfeed"), { recursive: true });
    mkdirSync(brainDir, { recursive: true });

    writeJsonl(
      join(claudeProjectsDir, "proj", "claude-1.jsonl"),
      50_000,
      { type: "assistant", cwd: workspaceDir },
    );
    writeJsonl(
      join(codexSessionsDir, "2026", "rollout-1.jsonl"),
      60_000,
      { type: "session_meta", payload: { cwd: workspaceDir } },
    );
    writeJsonl(
      join(workspaceDir, ".peekfeed", "local.jsonl"),
      70_000,
      { id: "1", ts: 1, kind: "message", role: "assistant", text: "ok" },
    );
    writeFileSync(join(brainDir, "agy.jsonl"), planner({ cwd: workspaceDir }));

    const consentStore = new DirectoryConsentStore({ configDir });
    consentStore.grant("antigravity", brainDir);

    const readdirSpy = spyOn(fs, "readdirSync");
    const openSpy = spyOn(fs, "openSync");
    const readSpy = spyOn(fs, "readSync");
    const lstatSpy = spyOn(fs, "lstatSync");
    const listConsentsSpy = spyOn(consentStore, "list");

    try {
      for (const limit of [0, -1, -100, Number.NEGATIVE_INFINITY]) {
        const result = await discoverSessions({
          workspaceDir,
          claudeProjectsDir,
          codexSessionsDir,
          consentStore,
          includeDefaultAgentDirs: false,
          limit,
        });
        expect(result).toEqual([]);
      }
      expect(readdirSpy).not.toHaveBeenCalled();
      expect(openSpy).not.toHaveBeenCalled();
      expect(readSpy).not.toHaveBeenCalled();
      expect(lstatSpy).not.toHaveBeenCalled();
      expect(listConsentsSpy).not.toHaveBeenCalled();

      // Positive control: limit: 1 actually exercises the spied filesystem & consentStore paths.
      const one = await discoverSessions({
        workspaceDir,
        claudeProjectsDir,
        codexSessionsDir,
        consentStore,
        includeDefaultAgentDirs: false,
        limit: 1,
      });
      expect(one).toHaveLength(1);
      expect(readdirSpy).toHaveBeenCalled();
      expect(openSpy).toHaveBeenCalled();
      expect(lstatSpy).toHaveBeenCalled();
      expect(listConsentsSpy).toHaveBeenCalled();
    } finally {
      readdirSpy.mockRestore();
      openSpy.mockRestore();
      readSpy.mockRestore();
      lstatSpy.mockRestore();
      listConsentsSpy.mockRestore();
    }
  });

  test("bounds metadata reads and memory for finite limits across >100 synthetic session files", async () => {
    const root = fixture();
    const workspaceDir = join(root, "repo");
    const foreignDir = join(root, "foreign");
    const matchingClaudeDir = join(root, "claude-matching");
    const foreignClaudeDir = join(root, "claude-foreign");
    mkdirSync(workspaceDir, { recursive: true });
    mkdirSync(foreignDir, { recursive: true });

    const totalFiles = 120;
    for (let i = 0; i < totalFiles; i++) {
      const mtime = 100_000 + i * 1_000;
      const name = `session-${String(i).padStart(3, "0")}.jsonl`;
      writeJsonl(
        join(matchingClaudeDir, "proj", name),
        mtime,
        { type: "assistant", cwd: workspaceDir, gitBranch: "main" },
      );
      writeJsonl(
        join(foreignClaudeDir, "proj", name),
        mtime,
        { type: "assistant", cwd: foreignDir, gitBranch: "other" },
      );
      writeJsonl(
        join(workspaceDir, ".peekfeed", name),
        mtime,
        { id: `msg-${i}`, ts: i, kind: "message", role: "assistant", text: `line ${i}` },
      );
    }

    const expectedTop5Ids = ["session-119", "session-118", "session-117", "session-116", "session-115"];

    // Subcase 1: 120 workspace-matching Claude sessions with limit: 5 -> returns newest 5 with <= 5 metadata reads.
    const emptyWorkspace = join(root, "empty-ws-for-claude");
    mkdirSync(emptyWorkspace, { recursive: true });
    // Put matching Claude sessions pointing to emptyWorkspace (no .peekfeed dir so Claude sessions compete directly).
    const matchingClaudeOnlyDir = join(root, "claude-matching-only");
    for (let i = 0; i < totalFiles; i++) {
      writeJsonl(
        join(matchingClaudeOnlyDir, "proj", `session-${String(i).padStart(3, "0")}.jsonl`),
        100_000 + i * 1_000,
        { type: "assistant", cwd: emptyWorkspace, gitBranch: "main" },
      );
    }

    const readSpy = spyOn(fs, "readSync");
    const openSpy = spyOn(fs, "openSync");
    try {
      const topMatching = await discoverSessions({
        workspaceDir: emptyWorkspace,
        claudeProjectsDir: matchingClaudeOnlyDir,
        includeDefaultAgentDirs: false,
        limit: 5,
      });
      expect(topMatching.map((s) => s.sessionId)).toEqual(expectedTop5Ids);
      expect(topMatching.every((s) => s.matchesWorkspace)).toBe(true);
      expect(readSpy.mock.calls.length).toBe(5);
      expect(openSpy.mock.calls.length).toBe(5);

      // Subcase 2: 120 foreign Claude sessions with limit: 5 -> returns newest 5 and caps metadata reads strictly below 120.
      readSpy.mockClear();
      openSpy.mockClear();
      const topForeign = await discoverSessions({
        workspaceDir: emptyWorkspace,
        claudeProjectsDir: foreignClaudeDir,
        includeDefaultAgentDirs: false,
        limit: 5,
      });
      expect(topForeign.map((s) => s.sessionId)).toEqual(expectedTop5Ids);
      expect(topForeign.every((s) => !s.matchesWorkspace)).toBe(true);
      expect(readSpy.mock.calls.length).toBeGreaterThanOrEqual(5);
      expect(readSpy.mock.calls.length).toBeLessThanOrEqual(32);

      // Subcase 3: 120 workspace-local generic sessions with limit: 5 -> returns newest 5 with 0 content reads and 5 opens.
      readSpy.mockClear();
      openSpy.mockClear();
      const topGeneric = await discoverSessions({
        workspaceDir,
        includeDefaultAgentDirs: false,
        limit: 5,
      });
      expect(topGeneric.map((s) => s.sessionId)).toEqual(expectedTop5Ids);
      expect(topGeneric.every((s) => s.matchesWorkspace && s.agent === "generic")).toBe(true);
      expect(readSpy.mock.calls.length).toBe(0);
      expect(openSpy.mock.calls.length).toBe(5);
    } finally {
      readSpy.mockRestore();
      openSpy.mockRestore();
    }
  });
});

describe("consents.ts hardening", () => {
  test("rejects symlink traversal with .. segments while allowing clean non-symlink .. and trailing slashes", () => {
    const root = fixture();
    const configDir = join(root, "config", "peekfeed");
    const real = join(root, "real");
    const other = join(root, "other");
    const sub = join(root, "sub");
    const link = join(root, "link");
    const dangling = join(root, "dangling");
    mkdirSync(real);
    mkdirSync(other);
    mkdirSync(sub);
    symlinkSync(other, link, "dir");
    symlinkSync(join(root, "does-not-exist"), dangling, "dir");

    const store = new DirectoryConsentStore({ configDir });

    expect(() => store.grant("antigravity", `${link}/../real`)).toThrow(/symlink/i);
    expect(() => store.grant("antigravity", `${link}/..`)).toThrow(/symlink/i);
    expect(() => store.grant("antigravity", `${dangling}/../real`)).toThrow(/symlink/i);
    expect(() => store.grant("antigravity", "")).toThrow(/directory|symlink/i);

    // Legitimate grants for real and root must not validate paths traversing through symlinks.
    const realGrant = store.grant("antigravity", `${sub}/../real/`);
    expect(realGrant.realpath).toBe(real);
    expect(store.hasValidConsent("antigravity", real)).toBe(true);
    expect(store.hasValidConsent("antigravity", `${sub}/../real`)).toBe(true);
    expect(store.hasValidConsent("antigravity", `${link}/../real`)).toBe(false);

    store.grant("antigravity", root);
    expect(store.hasValidConsent("antigravity", `${link}/..`)).toBe(false);

    // Relative path checks against cwd.
    const previousCwd = process.cwd();
    try {
      process.chdir(root);
      expect(() => store.grant("antigravity", "link/../real")).toThrow(/symlink/i);
      expect(store.hasValidConsent("antigravity", "link/../real")).toBe(false);
      expect(store.hasValidConsent("antigravity", "sub/../real")).toBe(true);
    } finally {
      process.chdir(previousCwd);
    }
  });

  test("rejects empty/whitespace configDir and symlinked homedir agent-config bypasses", () => {
    expect(() => new DirectoryConsentStore({ configDir: "" })).toThrow(/non-empty/i);
    expect(() => new DirectoryConsentStore({ configDir: "   \t\n " })).toThrow(/non-empty/i);

    const root = fixture();
    const realHome = join(root, "real-home");
    const linkHome = join(root, "link-home");
    mkdirSync(realHome);
    symlinkSync(realHome, linkHome, "dir");

    const consentsModule = fileURLToPath(new URL("../src/adapters/consents.ts", import.meta.url));
    const probe = (homeValue: string, configDir: string) => {
      const script = [
        `import { DirectoryConsentStore } from ${JSON.stringify(consentsModule)};`,
        `try {`,
        `  const store = new DirectoryConsentStore({ configDir: process.env.TEST_CONFIG_DIR });`,
        `  console.log(JSON.stringify({ ok: true, count: store.list().length }));`,
        `} catch (error) {`,
        `  console.log(JSON.stringify({ ok: false, message: error instanceof Error ? error.message : String(error) }));`,
        `}`,
      ].join("\n");
      const result = spawnSync(process.execPath, ["-e", script], {
        env: { ...process.env, HOME: homeValue, TEST_CONFIG_DIR: configDir },
        encoding: "utf8",
      });
      expect(result.status).toBe(0);
      return JSON.parse(result.stdout.trim()) as { ok: boolean; message?: string; count?: number };
    };

    // Case 1: HOME goes through a symlink, configDir uses canonical realpath (or symlinked path).
    for (const agentDir of [".claude", ".codex", ".gemini", ".antigravity", ".t3"]) {
      const viaReal = probe(linkHome, join(realHome, agentDir, "peekfeed"));
      expect(viaReal.ok).toBe(false);
      expect(viaReal.message).toMatch(/agent config/i);

      const viaLink = probe(linkHome, join(linkHome, agentDir, "peekfeed"));
      expect(viaLink.ok).toBe(false);
      expect(viaLink.message).toMatch(/agent config/i);
    }

    // Case 2: HOME is canonical realpath, configDir goes through symlink to HOME (or canonical path).
    for (const agentDir of [".claude", ".codex", ".gemini", ".antigravity", ".t3"]) {
      const viaLink = probe(realHome, join(linkHome, agentDir, "peekfeed"));
      expect(viaLink.ok).toBe(false);
      expect(viaLink.message).toMatch(/agent config/i);

      const viaReal = probe(realHome, join(realHome, agentDir));
      expect(viaReal.ok).toBe(false);
      expect(viaReal.message).toMatch(/agent config/i);
    }

    // Case 3: An agent config directory itself is a symlink to an external target directory.
    const agentTargetsRoot = join(root, "external-agent-targets");
    const agentAliasRoot = join(root, "external-agent-aliases");
    mkdirSync(agentTargetsRoot, { recursive: true });
    mkdirSync(agentAliasRoot, { recursive: true });
    for (const agentDir of [".claude", ".codex", ".gemini", ".antigravity", ".t3"]) {
      const target = join(agentTargetsRoot, agentDir.slice(1));
      const alias = join(agentAliasRoot, agentDir.slice(1));
      mkdirSync(target, { recursive: true });
      symlinkSync(target, join(realHome, agentDir), "dir");
      symlinkSync(target, alias, "dir");

      for (const homeValue of [realHome, linkHome]) {
        for (const candidate of [target, join(target, "peekfeed"), join(alias, "peekfeed")]) {
          const res = probe(homeValue, candidate);
          expect(res.ok).toBe(false);
          expect(res.message).toMatch(/agent config/i);
        }
      }
    }

    // Dangling symlinked agent dir target is also rejected before creation.
    const danglingHome = join(root, "dangling-home");
    const futureClaude = join(root, "future-claude-target");
    mkdirSync(danglingHome, { recursive: true });
    symlinkSync(futureClaude, join(danglingHome, ".claude"), "dir");
    const viaDanglingTarget = probe(danglingHome, join(futureClaude, "peekfeed"));
    expect(viaDanglingTarget.ok).toBe(false);
    expect(viaDanglingTarget.message).toMatch(/agent config/i);

    // Outside agent config dirs (including sibling names near symlink targets) still works.
    expect(probe(realHome, join(realHome, ".config", "peekfeed"))).toEqual({ ok: true, count: 0 });
    expect(probe(linkHome, join(realHome, ".config", "peekfeed"))).toEqual({ ok: true, count: 0 });
    expect(probe(realHome, join(agentTargetsRoot, "claude-unrelated", "peekfeed"))).toEqual({ ok: true, count: 0 });
  });

  test("rejects nested dangling symlink chains into agent dirs and handles symlink cycles safely", () => {
    const root = fixture();
    const brain = join(root, "brain");
    mkdirSync(brain);

    const consentsModule = fileURLToPath(new URL("../src/adapters/consents.ts", import.meta.url));
    const probeGrant = (homeValue: string, configDir: string) => {
      const script = [
        `import { DirectoryConsentStore } from ${JSON.stringify(consentsModule)};`,
        `try {`,
        `  const store = new DirectoryConsentStore({ configDir: process.env.TEST_CONFIG_DIR });`,
        `  const grant = store.grant("antigravity", process.env.TEST_BRAIN_DIR);`,
        `  console.log(JSON.stringify({ ok: true, id: grant.id }));`,
        `} catch (error) {`,
        `  console.log(JSON.stringify({ ok: false, message: error instanceof Error ? error.message : String(error) }));`,
        `}`,
      ].join("\n");
      const result = spawnSync(process.execPath, ["-e", script], {
        env: { ...process.env, HOME: homeValue, TEST_CONFIG_DIR: configDir, TEST_BRAIN_DIR: brain },
        encoding: "utf8",
        timeout: 10_000,
      });
      expect(result.status).toBe(0);
      return JSON.parse(result.stdout.trim()) as { ok: boolean; message?: string; id?: string };
    };

    // Nested dangling symlink chain:
    //   <home>/.claude -> alias/agent
    //   <home>/alias   -> future  (does NOT exist yet)
    const nestedHome = join(root, "nested-dangling-home");
    const futureDir = join(nestedHome, "future");
    mkdirSync(nestedHome, { recursive: true });
    symlinkSync("alias/agent", join(nestedHome, ".claude"), "dir");
    symlinkSync("future", join(nestedHome, "alias"), "dir");
    symlinkSync("future/agent", join(nestedHome, "other-alias"), "dir");

    for (const candidate of [
      join(futureDir, "agent", "peekfeed"),
      join(futureDir, "agent"),
      join(nestedHome, "alias", "agent", "peekfeed"),
      join(nestedHome, "other-alias", "peekfeed"),
    ]) {
      const res = probeGrant(nestedHome, candidate);
      expect(res.ok).toBe(false);
      expect(res.message).toMatch(/agent config/i);
      expect(existsSync(futureDir)).toBe(false);
    }

    // Nested dangling chain with `..` and an absolute symlink target:
    //   <home>/.codex -> sub/../abs-alias/agent
    //   <home>/abs-alias -> <root>/abs-future  (does NOT exist yet)
    const absFutureDir = join(root, "abs-future");
    mkdirSync(join(nestedHome, "sub"));
    symlinkSync(absFutureDir, join(nestedHome, "abs-alias"), "dir");
    symlinkSync("sub/../abs-alias/agent", join(nestedHome, ".codex"), "dir");

    const viaAbsChain = probeGrant(nestedHome, join(absFutureDir, "agent", "peekfeed"));
    expect(viaAbsChain.ok).toBe(false);
    expect(viaAbsChain.message).toMatch(/agent config/i);
    expect(existsSync(absFutureDir)).toBe(false);

    // Unrelated paths outside the dangling targets still succeed.
    expect(probeGrant(nestedHome, join(nestedHome, ".config", "peekfeed")).ok).toBe(true);
    expect(probeGrant(nestedHome, join(nestedHome, "future-sibling", "peekfeed")).ok).toBe(true);
    expect(existsSync(futureDir)).toBe(false);

    // Symlink cycles terminate cleanly without infinite looping.
    const cycleHome = join(root, "cycle-home");
    mkdirSync(cycleHome, { recursive: true });
    symlinkSync("loop-a", join(cycleHome, ".claude"), "dir");
    symlinkSync("loop-b", join(cycleHome, "loop-a"), "dir");
    symlinkSync(".claude", join(cycleHome, "loop-b"), "dir");
    symlinkSync("self-loop", join(cycleHome, "self-loop"), "dir");

    for (const candidate of [
      join(cycleHome, ".claude", "peekfeed"),
      join(cycleHome, "loop-a", "peekfeed"),
      join(cycleHome, "loop-b", "peekfeed"),
    ]) {
      const res = probeGrant(cycleHome, candidate);
      expect(res.ok).toBe(false);
      expect(res.message).toMatch(/agent config/i);
    }

    const viaSelfLoop = probeGrant(cycleHome, join(cycleHome, "self-loop", "peekfeed"));
    expect(viaSelfLoop.ok).toBe(false);
    expect(viaSelfLoop.message).toMatch(/symlink/i);

    // Legitimate configDir still works when an agent dir is a symlink cycle.
    expect(probeGrant(cycleHome, join(cycleHome, ".config", "peekfeed")).ok).toBe(true);
  });

  test("resolves symlinks after missing-segment .. traversal in both agent dirs and configDir", () => {
    const root = fixture();
    const brain = join(root, "brain");
    mkdirSync(brain);

    const consentsModule = fileURLToPath(new URL("../src/adapters/consents.ts", import.meta.url));
    const probeGrant = (homeValue: string, configDir: string) => {
      const script = [
        `import { DirectoryConsentStore } from ${JSON.stringify(consentsModule)};`,
        `try {`,
        `  const store = new DirectoryConsentStore({ configDir: process.env.TEST_CONFIG_DIR });`,
        `  const grant = store.grant("antigravity", process.env.TEST_BRAIN_DIR);`,
        `  console.log(JSON.stringify({ ok: true, id: grant.id }));`,
        `} catch (error) {`,
        `  console.log(JSON.stringify({ ok: false, message: error instanceof Error ? error.message : String(error) }));`,
        `}`,
      ].join("\n");
      const result = spawnSync(process.execPath, ["-e", script], {
        env: { ...process.env, HOME: homeValue, TEST_CONFIG_DIR: configDir, TEST_BRAIN_DIR: brain },
        encoding: "utf8",
        timeout: 10_000,
      });
      expect(result.status).toBe(0);
      return JSON.parse(result.stdout.trim()) as { ok: boolean; message?: string; id?: string };
    };

    // Direction 1: Agent dir traverses a non-existent segment followed by `..` back into an existing
    // directory and then hits a symlink:
    //   <home>/.claude -> missing/../alias/agent        (`missing` does NOT exist)
    //   <home>/.gemini -> missing-a/missing-b/../../alias/agent-deep
    //   <home>/alias   -> <root>/real-target            (exists; `agent` subdir does NOT exist yet)
    const agentHome = join(root, "missing-dotdot-agent-home");
    const realTarget = join(root, "real-target");
    const missingDir = join(agentHome, "missing");
    const missingDeepDir = join(agentHome, "missing-a");
    mkdirSync(agentHome, { recursive: true });
    mkdirSync(realTarget, { recursive: true });
    symlinkSync(realTarget, join(agentHome, "alias"), "dir");
    symlinkSync("missing/../alias/agent", join(agentHome, ".claude"), "dir");
    symlinkSync("missing-a/missing-b/../../alias/agent-deep", join(agentHome, ".gemini"), "dir");

    for (const candidate of [
      join(realTarget, "agent", "peekfeed"),
      join(realTarget, "agent"),
      join(realTarget, "agent-deep", "peekfeed"),
      join(agentHome, "alias", "agent", "peekfeed"),
    ]) {
      const res = probeGrant(agentHome, candidate);
      expect(res.ok).toBe(false);
      expect(res.message).toMatch(/agent config/i);
      expect(existsSync(missingDir)).toBe(false);
      expect(existsSync(missingDeepDir)).toBe(false);
      expect(existsSync(join(realTarget, "agent"))).toBe(false);
      expect(existsSync(join(realTarget, "agent-deep"))).toBe(false);
    }

    // Sibling path outside the resolved symlink target still succeeds without creating missing dirs.
    expect(probeGrant(agentHome, join(realTarget, "agent-unrelated", "peekfeed")).ok).toBe(true);
    expect(existsSync(missingDir)).toBe(false);
    expect(existsSync(join(realTarget, "agent"))).toBe(false);

    // Direction 2: configDir traverses a non-existent segment followed by `..` into an agent dir
    // (both directly in configDir and via a symlink expanded during resolution):
    //   <home>/alias-claude -> .claude
    //   <home>/cfg-link     -> missing/../alias-claude   (`missing` does NOT exist)
    //   <home>/cfg-deep     -> missing-a/missing-b/../../alias-claude
    //   <home>/missing-loop -> missing/../missing-loop
    const configHome = join(root, "missing-dotdot-config-home");
    const configMissing = join(configHome, "missing");
    const configMissingDeep = join(configHome, "missing-a");
    mkdirSync(configHome, { recursive: true });
    symlinkSync(".claude", join(configHome, "alias-claude"), "dir");
    symlinkSync("missing/../alias-claude", join(configHome, "cfg-link"), "dir");
    symlinkSync("missing-a/missing-b/../../alias-claude", join(configHome, "cfg-deep"), "dir");
    symlinkSync("missing/../missing-loop", join(configHome, "missing-loop"), "dir");

    for (const candidate of [
      `${configHome}/missing/../.claude/peekfeed`,
      `${configHome}/missing/../alias-claude/peekfeed`,
      join(configHome, "cfg-link", "peekfeed"),
      join(configHome, "cfg-deep", "peekfeed"),
    ]) {
      const res = probeGrant(configHome, candidate);
      expect(res.ok).toBe(false);
      expect(res.message).toMatch(/agent config/i);
      expect(existsSync(configMissing)).toBe(false);
      expect(existsSync(configMissingDeep)).toBe(false);
    }

    // A symlink cycle traversing missing/.. terminates cleanly and is rejected.
    const loopRes = probeGrant(configHome, join(configHome, "missing-loop", "peekfeed"));
    expect(loopRes.ok).toBe(false);
    expect(loopRes.message).toMatch(/symlink/i);
    expect(existsSync(configMissing)).toBe(false);

    // Legitimate configDir still succeeds.
    expect(probeGrant(configHome, join(configHome, ".config", "peekfeed")).ok).toBe(true);
  });

  test("validates agent at runtime in grant() and cleans up all duplicate entries for a realpath", () => {
    const root = fixture();
    const configDir = join(root, "config", "peekfeed");
    const brain = join(root, "brain");
    const otherBrain = join(root, "other-brain");
    mkdirSync(brain);
    mkdirSync(otherBrain);

    const store = new DirectoryConsentStore({ configDir });
    const invalidAgent = "claude" as unknown as "antigravity";
    expect(() => store.grant(invalidAgent, brain)).toThrow(/Unsupported consent agent/);
    expect(store.hasValidConsent(invalidAgent, brain)).toBe(false);
    // Store remains unbricked and empty.
    expect(store.list()).toEqual([]);

    const otherGrant = store.grant("antigravity", otherBrain);
    const brainStat = lstatSync(brain);

    // Seed two stale duplicates for `brain` alongside `otherGrant`.
    const staleDupes: DirectoryConsent[] = [
      otherGrant,
      { id: "stale-1", agent: "antigravity", realpath: brain, dev: brainStat.dev + 1, ino: brainStat.ino + 1, grantedAt: 100 },
      { id: "stale-2", agent: "antigravity", realpath: brain, dev: brainStat.dev + 2, ino: brainStat.ino + 2, grantedAt: 200 },
    ];
    writeConsentStoreFile(configDir, JSON.stringify(staleDupes) + "\n");

    const freshGrant = store.grant("antigravity", brain);
    expect(store.list()).toEqual([otherGrant, freshGrant]);

    // Seed one stale duplicate plus the matching grant -> grant() still deduplicates the stale entry.
    writeConsentStoreFile(
      configDir,
      JSON.stringify([
        otherGrant,
        { id: "stale-3", agent: "antigravity", realpath: brain, dev: brainStat.dev + 3, ino: brainStat.ino + 3, grantedAt: 300 },
        freshGrant,
      ]) + "\n",
    );
    const kept = store.grant("antigravity", brain);
    expect(kept).toEqual(freshGrant);
    expect(store.list()).toEqual([otherGrant, freshGrant]);
    expect(lstatSync(join(configDir, "consents.json")).mode & 0o777).toBe(0o600);
  });

  test("enforces strict schema validation and maximum file size in list()", () => {
    const root = fixture();
    const brain = join(root, "brain");
    mkdirSync(brain);
    const { dev, ino } = lstatSync(brain);

    const invalidEntries: unknown[] = [
      { id: "", agent: "antigravity", realpath: brain, dev, ino, grantedAt: 1 },
      { id: "   ", agent: "antigravity", realpath: brain, dev, ino, grantedAt: 1 },
      { id: "trailing-sep", agent: "antigravity", realpath: `${brain}/`, dev, ino, grantedAt: 1 },
      { id: "unnormalized", agent: "antigravity", realpath: `${root}/sub/../brain`, dev, ino, grantedAt: 1 },
      { id: "relative", agent: "antigravity", realpath: "brain", dev, ino, grantedAt: 1 },
      { id: "neg-dev", agent: "antigravity", realpath: brain, dev: -1, ino, grantedAt: 1 },
      { id: "neg-ino", agent: "antigravity", realpath: brain, dev, ino: -1, grantedAt: 1 },
      { id: "unsafe-dev", agent: "antigravity", realpath: brain, dev: Number.MAX_SAFE_INTEGER + 2, ino, grantedAt: 1 },
      { id: "float-ino", agent: "antigravity", realpath: brain, dev, ino: 1.5, grantedAt: 1 },
      { id: "empty-str-dev", agent: "antigravity", realpath: brain, dev: "", ino, grantedAt: 1 },
      { id: "leading-zero-ino", agent: "antigravity", realpath: brain, dev, ino: "01", grantedAt: 1 },
      { id: "neg-str-ino", agent: "antigravity", realpath: brain, dev, ino: "-1", grantedAt: 1 },
      { id: "padded-str-dev", agent: "antigravity", realpath: brain, dev: " 123", ino, grantedAt: 1 },
      { id: "hex-str-ino", agent: "antigravity", realpath: brain, dev, ino: "0x10", grantedAt: 1 },
      { id: "sci-str-ino", agent: "antigravity", realpath: brain, dev, ino: "1e20", grantedAt: 1 },
      { id: "huge-str-ino", agent: "antigravity", realpath: brain, dev, ino: "9".repeat(40), grantedAt: 1 },
    ];

    for (const [index, entry] of invalidEntries.entries()) {
      const configDir = join(root, `invalid-schema-${index}`);
      writeConsentStoreFile(configDir, JSON.stringify([entry]) + "\n");
      const store = new DirectoryConsentStore({ configDir });
      expect(() => store.list()).toThrow(/Invalid consent store/);
    }

    // Oversized consents.json is rejected before loading unbounded memory.
    const oversizedConfigDir = join(root, "oversized-config");
    const oversizedPayload = "[" + " ".repeat(1024 * 1024 + 16) + "]";
    writeConsentStoreFile(oversizedConfigDir, oversizedPayload);
    const oversizedStore = new DirectoryConsentStore({ configDir: oversizedConfigDir });
    expect(() => oversizedStore.list()).toThrow(/exceeds maximum size/i);
  });

  test("enforces the 1 MiB limit in persist() without corrupting existing grants", () => {
    const root = fixture();
    const configDir = join(root, "config", "peekfeed");
    const brainA = join(root, "brain-a");
    const brainB = join(root, "brain-b-日本語-overflow");
    mkdirSync(brainA);
    mkdirSync(brainB);

    const store = new DirectoryConsentStore({ configDir });
    const grantA = store.grant("antigravity", brainA);

    // Seed valid grants just under the 1 MiB UTF-8 byte boundary so adding grantB crosses 1 MiB.
    const seeded: DirectoryConsent[] = [grantA];
    const maxBytes = 1024 * 1024;
    const fillerDir = join(root, "p".repeat(180));
    let currentBytes = Buffer.byteLength(JSON.stringify(seeded) + "\n", "utf8");
    let index = 0;
    while (true) {
      const candidate: DirectoryConsent = {
        id: `seed-${String(index).padStart(6, "0")}`,
        agent: "antigravity",
        realpath: `${fillerDir}-${String(index).padStart(6, "0")}`,
        dev: 1,
        ino: index + 1,
        grantedAt: 1_700_000_000_000 + index,
      };
      const entryBytes = 1 + Buffer.byteLength(JSON.stringify(candidate), "utf8");
      if (currentBytes + entryBytes > maxBytes - 500) break;
      seeded.push(candidate);
      currentBytes += entryBytes;
      index++;
    }

    // Add one final padded grant so the serialized store sits exactly 20 bytes below 1 MiB
    // regardless of the host TMPDIR path length.
    const padBase: DirectoryConsent = {
      id: "seed-pad",
      agent: "antigravity",
      realpath: join(root, "pad-"),
      dev: 1,
      ino: index + 1,
      grantedAt: 1_700_000_000_000 + index,
    };
    const padLen = maxBytes - 20 - Buffer.byteLength(JSON.stringify([...seeded, padBase]) + "\n", "utf8");
    expect(padLen).toBeGreaterThan(0);
    seeded.push({ ...padBase, realpath: join(root, `pad-${"x".repeat(padLen)}`) });

    const beforeBytes = Buffer.from(JSON.stringify(seeded) + "\n", "utf8");
    expect(beforeBytes.byteLength).toBe(maxBytes - 20);
    const storeFile = writeConsentStoreFile(configDir, beforeBytes.toString("utf8"));

    expect(store.list()).toEqual(seeded);
    expect(store.hasValidConsent("antigravity", brainA)).toBe(true);

    // Adding brainB would cross the 1 MiB limit -> must throw and leave existing store untouched.
    expect(() => store.grant("antigravity", brainB)).toThrow(/exceeds maximum size/i);
    expect(readFileSync(storeFile)).toEqual(beforeBytes);
    expect(store.list()).toEqual(seeded);
    expect(store.hasValidConsent("antigravity", brainA)).toBe(true);
    expect(store.hasValidConsent("antigravity", brainB)).toBe(false);

    // Existing grants remain cleanly revocable.
    expect(store.revoke(grantA.id)).toEqual(grantA);
    expect(store.hasValidConsent("antigravity", brainA)).toBe(false);
    expect(store.list()).toEqual(seeded.slice(1));
  });

  test("persists and validates 64-bit dev/ino identities above Number.MAX_SAFE_INTEGER without precision loss", () => {
    const root = fixture();
    const configDir = join(root, "config", "peekfeed");
    const brain = join(root, "brain-64bit");
    mkdirSync(brain);

    const largeDev = BigInt(Number.MAX_SAFE_INTEGER) + 10n; // 9007199254741001n
    const largeInoA = BigInt(Number.MAX_SAFE_INTEGER) + 2n; // 9007199254740993n
    const largeInoB = BigInt(Number.MAX_SAFE_INTEGER) + 1n; // 9007199254740992n (collides with A in float64)
    let currentIno = largeInoA;

    const realLstat = fs.lstatSync;
    const spy = spyOn(fs, "lstatSync").mockImplementation((path, options) => {
      const stat = realLstat(path, options as Parameters<typeof realLstat>[1]);
      if (typeof path === "string" && path === brain && options && typeof options === "object" && "bigint" in options && options.bigint && stat) {
        stat.dev = largeDev;
        stat.ino = currentIno;
      }
      return stat;
    });

    try {
      const store = new DirectoryConsentStore({ configDir });
      const grant = store.grant("antigravity", brain);
      expect(grant.dev).toBe(largeDev.toString());
      expect(grant.ino).toBe(largeInoA.toString());

      // Round-tripping through disk passes schema validation and preserves exact 64-bit identity.
      expect(new DirectoryConsentStore({ configDir }).list()).toEqual([grant]);
      expect(store.hasValidConsent("antigravity", brain)).toBe(true);

      // Re-granting the same directory deduplicates cleanly.
      expect(store.grant("antigravity", brain)).toEqual(grant);

      // Adjacent 64-bit inode that would collide as a JS float64 number is detected as drifted.
      currentIno = largeInoB;
      expect(store.hasValidConsent("antigravity", brain)).toBe(false);

      // Re-granting under the new 64-bit inode replaces the stale grant cleanly.
      const replacement = store.grant("antigravity", brain);
      expect(replacement.id).not.toBe(grant.id);
      expect(replacement.ino).toBe(largeInoB.toString());
      expect(store.list()).toEqual([replacement]);
      expect(store.hasValidConsent("antigravity", brain)).toBe(true);

      // Revocation works normally.
      expect(store.revoke(replacement.id)).toEqual(replacement);
      expect(store.list()).toEqual([]);
    } finally {
      spy.mockRestore();
    }
  });

  test("serializes concurrent cross-process grant() and revoke() without restoring revoked grants, and recovers stale locks", async () => {
    const root = fixture();
    const configDir = join(root, "config", "peekfeed");
    const store = new DirectoryConsentStore({ configDir });

    const rounds = 10;
    const revokeDirs: string[] = [];
    const grantDirs: string[] = [];
    const revokeIds: string[] = [];
    for (let i = 0; i < rounds; i++) {
      const dirA = join(root, `brain-revoke-${i}`);
      const dirB = join(root, `brain-grant-${i}`);
      mkdirSync(dirA);
      mkdirSync(dirB);
      revokeDirs.push(dirA);
      grantDirs.push(dirB);
      revokeIds.push(store.grant("antigravity", dirA).id);
    }

    const consentsModule = fileURLToPath(new URL("../src/adapters/consents.ts", import.meta.url));
    const startAt = Date.now() + 120;
    const waitSnippet = `const sab = new Int32Array(new SharedArrayBuffer(4)); const wait = ${startAt} - Date.now(); if (wait > 0) Atomics.wait(sab, 0, 0, wait);`;

    const grantWorkerScript = [
      `import { DirectoryConsentStore } from ${JSON.stringify(consentsModule)};`,
      waitSnippet,
      `const store = new DirectoryConsentStore({ configDir: process.env.TEST_CONFIG_DIR });`,
      `for (const dir of JSON.parse(process.env.TEST_GRANT_DIRS)) {`,
      `  store.grant("antigravity", dir);`,
      `}`,
    ].join("\n");

    const revokeWorkerScript = [
      `import { DirectoryConsentStore } from ${JSON.stringify(consentsModule)};`,
      waitSnippet,
      `const store = new DirectoryConsentStore({ configDir: process.env.TEST_CONFIG_DIR });`,
      `for (const id of JSON.parse(process.env.TEST_REVOKE_IDS)) {`,
      `  store.revoke(id);`,
      `}`,
    ].join("\n");

    const sharedEnv = {
      ...process.env,
      TEST_CONFIG_DIR: configDir,
      TEST_GRANT_DIRS: JSON.stringify(grantDirs),
      TEST_REVOKE_IDS: JSON.stringify(revokeIds),
    };

    const grantProc = Bun.spawn([process.execPath, "-e", grantWorkerScript], {
      env: sharedEnv,
      stdout: "pipe",
      stderr: "pipe",
    });
    const revokeProc = Bun.spawn([process.execPath, "-e", revokeWorkerScript], {
      env: sharedEnv,
      stdout: "pipe",
      stderr: "pipe",
    });

    const [grantExit, revokeExit] = await Promise.all([grantProc.exited, revokeProc.exited]);
    expect(grantExit).toBe(0);
    expect(revokeExit).toBe(0);

    const finalGrants = store.list();
    expect(finalGrants).toHaveLength(rounds);
    expect(finalGrants.map((g) => g.realpath).sort()).toEqual([...grantDirs].sort());
    for (const dirA of revokeDirs) {
      expect(store.hasValidConsent("antigravity", dirA)).toBe(false);
    }
    for (const dirB of grantDirs) {
      expect(store.hasValidConsent("antigravity", dirB)).toBe(true);
    }
    expect(existsSync(join(configDir, ".consents.lock"))).toBe(false);
    expect(existsSync(join(configDir, ".consents.lock.reclaim"))).toBe(false);

    // Stale lock recovery: dead PID lock is safely reclaimed.
    const deadChild = spawnSync(process.execPath, ["-e", "process.exit(0)"]);
    expect(deadChild.status).toBe(0);
    const deadPid = deadChild.pid;
    const staleBrain = join(root, "brain-after-dead-lock");
    mkdirSync(staleBrain);
    writeFileSync(
      join(configDir, ".consents.lock"),
      JSON.stringify({ pid: deadPid, token: "dead-lock-token", createdAt: Date.now() }) + "\n",
      { mode: 0o600 },
    );
    const recoveredGrant = store.grant("antigravity", staleBrain);
    expect(store.hasValidConsent("antigravity", staleBrain)).toBe(true);
    expect(existsSync(join(configDir, ".consents.lock"))).toBe(false);

    // Stale lock recovery: expired lock age is safely reclaimed even if PID is alive.
    const expiredLockPath = join(configDir, ".consents.lock");
    const expiredAt = Date.now() - 60_000;
    writeFileSync(
      expiredLockPath,
      JSON.stringify({ pid: process.pid, token: "expired-lock-token", createdAt: expiredAt }) + "\n",
      { mode: 0o600 },
    );
    utimesSync(expiredLockPath, expiredAt / 1000, expiredAt / 1000);
    expect(store.revoke(recoveredGrant.id)?.id).toBe(recoveredGrant.id);
    expect(existsSync(expiredLockPath)).toBe(false);

    // Symlink at lock path fails closed without unlinking or modifying the symlink target.
    const decoyTarget = join(root, "decoy-lock-target.txt");
    writeFileSync(decoyTarget, "untouched\n", { mode: 0o600 });
    symlinkSync(decoyTarget, expiredLockPath, "file");
    expect(() => store.grant("antigravity", staleBrain)).toThrow(/regular file|symlink/i);
    expect(lstatSync(expiredLockPath).isSymbolicLink()).toBe(true);
    expect(readFileSync(decoyTarget, "utf8")).toBe("untouched\n");
  });

  test("revalidates protected agent-directory symlinks dynamically on every operation after construction", () => {
    const root = fixture();
    const syntheticHome = join(root, "home");
    const configDir = join(root, "store-parent", "peekfeed");
    const brainA = join(root, "brain-a");
    const brainB = join(root, "brain-b");
    mkdirSync(syntheticHome, { mode: 0o700 });
    mkdirSync(brainA);
    mkdirSync(brainB);

    const consentsModule = fileURLToPath(new URL("../src/adapters/consents.ts", import.meta.url));
    const script = [
      `import { readFileSync, symlinkSync, unlinkSync } from "node:fs";`,
      `import { join } from "node:path";`,
      `import { DirectoryConsentStore } from ${JSON.stringify(consentsModule)};`,
      `const home = process.env.HOME;`,
      `const configDir = process.env.TEST_CONFIG_DIR;`,
      `const storeParent = process.env.TEST_STORE_PARENT;`,
      `const brainA = process.env.TEST_BRAIN_A;`,
      `const brainB = process.env.TEST_BRAIN_B;`,
      `const store = new DirectoryConsentStore({ configDir });`,
      `const grantA = store.grant("antigravity", brainA);`,
      `const filePath = join(configDir, "consents.json");`,
      `const before = readFileSync(filePath, "utf8");`,
      `// Retarget ~/.claude to point directly at the already-constructed store's configDir.`,
      `const claudeLink = join(home, ".claude");`,
      `symlinkSync(configDir, claudeLink, "dir");`,
      `const capture = (fn) => { try { return { ok: true, value: fn() }; } catch (e) { return { ok: false, message: e instanceof Error ? e.message : String(e) }; } };`,
      `const listRes = capture(() => store.list());`,
      `const hasRes = store.hasValidConsent("antigravity", brainA);`,
      `const grantRes = capture(() => store.grant("antigravity", brainB));`,
      `const revokeRes = capture(() => store.revoke(grantA.id));`,
      `const afterClaude = readFileSync(filePath, "utf8");`,
      `// Now retarget ~/.gemini to point at an ancestor of configDir.`,
      `unlinkSync(claudeLink);`,
      `symlinkSync(storeParent, join(home, ".gemini"), "dir");`,
      `const geminiGrantRes = capture(() => store.grant("antigravity", brainB));`,
      `const geminiHasRes = store.hasValidConsent("antigravity", brainA);`,
      `const afterGemini = readFileSync(filePath, "utf8");`,
      `console.log(JSON.stringify({ listRes, hasRes, grantRes, revokeRes, geminiGrantRes, geminiHasRes, unchangedClaude: before === afterClaude, unchangedGemini: before === afterGemini }));`,
    ].join("\n");

    const result = spawnSync(process.execPath, ["-e", script], {
      env: {
        ...process.env,
        HOME: syntheticHome,
        TEST_CONFIG_DIR: configDir,
        TEST_STORE_PARENT: join(root, "store-parent"),
        TEST_BRAIN_A: brainA,
        TEST_BRAIN_B: brainB,
      },
      encoding: "utf8",
    });
    expect(result.status).toBe(0);
    const parsed = JSON.parse(result.stdout.trim()) as {
      listRes: { ok: boolean; message?: string };
      hasRes: boolean;
      grantRes: { ok: boolean; message?: string };
      revokeRes: { ok: boolean; message?: string };
      geminiGrantRes: { ok: boolean; message?: string };
      geminiHasRes: boolean;
      unchangedClaude: boolean;
      unchangedGemini: boolean;
    };

    expect(parsed.listRes.ok).toBe(false);
    expect(parsed.listRes.message).toMatch(/agent config/i);
    expect(parsed.hasRes).toBe(false);
    expect(parsed.grantRes.ok).toBe(false);
    expect(parsed.grantRes.message).toMatch(/agent config/i);
    expect(parsed.revokeRes.ok).toBe(false);
    expect(parsed.revokeRes.message).toMatch(/agent config/i);
    expect(parsed.geminiGrantRes.ok).toBe(false);
    expect(parsed.geminiGrantRes.message).toMatch(/agent config/i);
    expect(parsed.geminiHasRes).toBe(false);
    expect(parsed.unchangedClaude).toBe(true);
    expect(parsed.unchangedGemini).toBe(true);
    expect(existsSync(join(configDir, ".consents.lock"))).toBe(false);
  });

  test("rejects unsafe writable ancestors and aborts fail-closed without touching replacement trees on parent swap at publish", () => {
    const root = fixture();
    const brainA = join(root, "brain-a");
    const brainB = join(root, "brain-b");
    mkdirSync(brainA);
    mkdirSync(brainB);

    // 1. World-writable non-sticky ancestor is rejected.
    const worldWritableParent = join(root, "world-writable");
    mkdirSync(worldWritableParent, { mode: 0o777 });
    chmodSync(worldWritableParent, 0o777);
    const worldStore = new DirectoryConsentStore({ configDir: join(worldWritableParent, "peekfeed") });
    expect(() => worldStore.grant("antigravity", brainA)).toThrow(/world-writable/i);
    expect(() => worldStore.list()).toThrow(/world-writable/i);

    // 2. Unshielded group-writable ancestor directly under /tmp (outside any 0700 barrier) is rejected.
    const unshieldedParent = mkdtempSync(join(realpathSync(tmpdir()), "peekfeed-group-writable-"));
    fixtures.push(unshieldedParent);
    chmodSync(unshieldedParent, 0o775);
    const groupStore = new DirectoryConsentStore({ configDir: join(unshieldedParent, "peekfeed") });
    expect(() => groupStore.grant("antigravity", brainA)).toThrow(/group-writable/i);
    expect(() => groupStore.list()).toThrow(/group-writable/i);

    // 3. Parent-directory swap at publication aborts fail-closed and leaves the replacement tree untouched.
    const liveParent = join(root, "swap-parent");
    const movedParent = join(root, "swap-parent-moved");
    const replacementParent = join(root, "swap-parent-replacement");
    const configDir = join(liveParent, "peekfeed");
    mkdirSync(liveParent, { mode: 0o700 });
    chmodSync(liveParent, 0o700);
    mkdirSync(join(replacementParent, "peekfeed", "decoy-subdir"), { recursive: true, mode: 0o700 });
    chmodSync(replacementParent, 0o700);
    chmodSync(join(replacementParent, "peekfeed"), 0o700);
    const decoyConsentsContent = "DECOY_CONSENTS_MUST_STAY_UNTOUCHED\n";
    const decoyLockContent = "DECOY_LOCK_MUST_STAY_UNTOUCHED\n";
    writeFileSync(join(replacementParent, "peekfeed", "consents.json"), decoyConsentsContent, { mode: 0o600 });
    writeFileSync(join(replacementParent, "peekfeed", ".consents.lock"), decoyLockContent, { mode: 0o600 });

    const store = new DirectoryConsentStore({ configDir });
    store.grant("antigravity", brainA);

    const realWriteFileSync = fs.writeFileSync;
    let swapped = false;
    const writeSpy = spyOn(fs, "writeFileSync").mockImplementation((...args) => {
      realWriteFileSync(...(args as Parameters<typeof realWriteFileSync>));
      // Trigger the swap right after persistUnlocked writes the JSON Buffer payload and before publish/cleanup.
      if (!swapped && Buffer.isBuffer(args[1])) {
        swapped = true;
        renameSync(liveParent, movedParent);
        renameSync(replacementParent, liveParent);
      }
    });

    try {
      expect(() => store.grant("antigravity", brainB)).toThrow(/changed before write/i);
    } finally {
      writeSpy.mockRestore();
    }

    expect(swapped).toBe(true);
    expect(readFileSync(join(liveParent, "peekfeed", "consents.json"), "utf8")).toBe(decoyConsentsContent);
    expect(readFileSync(join(liveParent, "peekfeed", ".consents.lock"), "utf8")).toBe(decoyLockContent);
    expect(existsSync(join(liveParent, "peekfeed", "decoy-subdir"))).toBe(true);

    // 4. Parent-directory symlink swap at publication also aborts fail-closed without touching the symlink target.
    const symlinkLiveParent = join(root, "symlink-swap-parent");
    const symlinkMovedParent = join(root, "symlink-swap-parent-moved");
    const symlinkTargetParent = join(root, "symlink-target-parent");
    const symlinkConfigDir = join(symlinkLiveParent, "peekfeed");
    mkdirSync(symlinkLiveParent, { mode: 0o700 });
    chmodSync(symlinkLiveParent, 0o700);
    mkdirSync(join(symlinkTargetParent, "peekfeed"), { recursive: true, mode: 0o700 });
    chmodSync(symlinkTargetParent, 0o700);
    chmodSync(join(symlinkTargetParent, "peekfeed"), 0o700);
    writeFileSync(join(symlinkTargetParent, "peekfeed", "consents.json"), decoyConsentsContent, { mode: 0o600 });
    writeFileSync(join(symlinkTargetParent, "peekfeed", ".consents.lock"), decoyLockContent, { mode: 0o600 });

    const symlinkStore = new DirectoryConsentStore({ configDir: symlinkConfigDir });
    symlinkStore.grant("antigravity", brainA);

    let symlinkSwapped = false;
    const symlinkWriteSpy = spyOn(fs, "writeFileSync").mockImplementation((...args) => {
      realWriteFileSync(...(args as Parameters<typeof realWriteFileSync>));
      if (!symlinkSwapped && Buffer.isBuffer(args[1])) {
        symlinkSwapped = true;
        renameSync(symlinkLiveParent, symlinkMovedParent);
        symlinkSync(symlinkTargetParent, symlinkLiveParent, "dir");
      }
    });

    try {
      expect(() => symlinkStore.grant("antigravity", brainB)).toThrow(/symlink|changed/i);
    } finally {
      symlinkWriteSpy.mockRestore();
    }

    expect(symlinkSwapped).toBe(true);
    expect(lstatSync(symlinkLiveParent).isSymbolicLink()).toBe(true);
    expect(readFileSync(join(symlinkTargetParent, "peekfeed", "consents.json"), "utf8")).toBe(decoyConsentsContent);
    expect(readFileSync(join(symlinkTargetParent, "peekfeed", ".consents.lock"), "utf8")).toBe(decoyLockContent);
  });
});
