import { afterEach, beforeEach, describe, expect, spyOn, test } from "bun:test";
import { spawnSync } from "node:child_process";
import { createHash, randomUUID } from "node:crypto";
import * as fs from "node:fs";
import {
  appendFileSync, chmodSync, existsSync, lstatSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, realpathSync, renameSync, rmSync, symlinkSync, unlinkSync, utimesSync,
  writeFileSync,
} from "node:fs";
import { homedir, tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import {
  AmbiguousBindNonceError, BindConsentRevokedError, captureBindBaseline, captureCandidateBaseline, findSessionByBindNonce, generateBindNonce,
  IncompleteBindScanError, scanCandidatesForBindNonce, waitForBindNonce,
} from "../src/adapters/bind.ts";
import {
  DirectoryConsentStore, getCurrentProcessNamespaceIdentity, parseDarwinPlatformUuid,
  parseGetfaclMinimalOnly, parseLinuxMachineId, parseNsswitchLocalOnly, parsePosixGroupMembers,
  type ConsentStoreOptions, type DirectoryConsent,
} from "../src/adapters/consents.ts";
import {
  analyzeDiscoveredSessions, discoverSessions, discoverSessionsWithMeta, isDiscoveryTruncated,
  pickBestWorkspaceSession, resolveExplicitSourcePath, type DiscoveredSession,
} from "../src/adapters/discover.ts";
import { JsonlFileTailer } from "../src/adapters/jsonl-tailer.ts";
import { resolveAutoDetectedShareSession, runShare } from "../src/cli.ts";
import { PeekfeedLauncherServer } from "../src/server/launcher.ts";

const fixtures: string[] = [];
const originalHome = process.env.HOME;
const originalXdgConfigHome = process.env.XDG_CONFIG_HOME;
let syntheticTestHome = "";

function fixture(parent = tmpdir()): string {
  const path = mkdtempSync(join(realpathSync(parent), "peekfeed-hardening-"));
  fixtures.push(path);
  return path;
}

function createConsentStore(options: ConsentStoreOptions = {}): DirectoryConsentStore {
  return new DirectoryConsentStore({
    homeDir: syntheticTestHome,
    ...options,
  });
}

function isolatedChildEnv(extra: Record<string, string> = {}): Record<string, string | undefined> {
  return {
    ...process.env,
    HOME: syntheticTestHome,
    XDG_CONFIG_HOME: join(syntheticTestHome, ".config"),
    ...extra,
  };
}

beforeEach(() => {
  syntheticTestHome = fixture();
  chmodSync(syntheticTestHome, 0o700);
  process.env.HOME = syntheticTestHome;
  process.env.XDG_CONFIG_HOME = join(syntheticTestHome, ".config");
});

afterEach(() => {
  if (originalHome === undefined) {
    delete process.env.HOME;
  } else {
    process.env.HOME = originalHome;
  }
  if (originalXdgConfigHome === undefined) {
    delete process.env.XDG_CONFIG_HOME;
  } else {
    process.env.XDG_CONFIG_HOME = originalXdgConfigHome;
  }
  syntheticTestHome = "";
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

    const consentStore = createConsentStore({ configDir });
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
      const consentStore = createConsentStore({ configDir });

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

    const consentStore = createConsentStore({ configDir });
    consentStore.grant("antigravity", brainDir);

    const readdirSpy = spyOn(fs, "readdirSync");
    const opendirSpy = spyOn(fs, "opendirSync");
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
      expect(opendirSpy).not.toHaveBeenCalled();
      expect(openSpy).not.toHaveBeenCalled();
      expect(readSpy).not.toHaveBeenCalled();
      expect(lstatSpy).not.toHaveBeenCalled();
      expect(listConsentsSpy).not.toHaveBeenCalled();

      // Positive control: limit: 1 uses streaming opendirSync (never readdirSync) and reads consents once.
      const one = await discoverSessions({
        workspaceDir,
        claudeProjectsDir,
        codexSessionsDir,
        consentStore,
        includeDefaultAgentDirs: false,
        limit: 1,
      });
      expect(one).toHaveLength(1);
      expect(readdirSpy).not.toHaveBeenCalled();
      expect(opendirSpy).toHaveBeenCalled();
      expect(openSpy).toHaveBeenCalled();
      expect(lstatSpy).toHaveBeenCalled();
      expect(listConsentsSpy).toHaveBeenCalledTimes(1);
    } finally {
      readdirSpy.mockRestore();
      opendirSpy.mockRestore();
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

  test("bounds streaming directory entry enumeration via opendirSync and stops opening subsequent roots when global budget hits 0", async () => {
    const root = fixture();
    const workspaceDir = join(root, "repo");
    const hugeClaudeDir = join(root, "huge-claude");
    const hugeProj = join(hugeClaudeDir, "proj");
    mkdirSync(workspaceDir, { recursive: true });
    mkdirSync(hugeProj, { recursive: true });

    // Subcase 1: Single huge directory (>4096 entries) must stream with opendirSync and cap readSync calls.
    const totalHugeEntries = 4300;
    for (let i = 0; i < totalHugeEntries; i++) {
      writeFileSync(
        join(hugeProj, `entry-${String(i).padStart(4, "0")}.jsonl`),
        JSON.stringify({ type: "assistant", cwd: workspaceDir }) + "\n",
      );
    }

    const realOpendirSync = fs.opendirSync;
    const openedDirs: string[] = [];
    let dirReadCalls = 0;
    const readdirSpy = spyOn(fs, "readdirSync");
    const readSpy = spyOn(fs, "readSync");
    const opendirSpy = spyOn(fs, "opendirSync").mockImplementation((path, options) => {
      openedDirs.push(String(path));
      const handle = realOpendirSync(path, options as Parameters<typeof realOpendirSync>[1]);
      const realDirRead = handle.readSync.bind(handle);
      handle.readSync = () => {
        dirReadCalls++;
        return realDirRead();
      };
      return handle;
    });

    try {
      const hugeResult = await discoverSessionsWithMeta({
        workspaceDir,
        claudeProjectsDir: hugeClaudeDir,
        includeDefaultAgentDirs: false,
        limit: 5,
      });
      expect(hugeResult.truncated).toBe(true);
      expect(hugeResult.sessions).toHaveLength(5);
      expect(readdirSpy).not.toHaveBeenCalled();
      expect(openedDirs).toEqual([hugeClaudeDir, hugeProj]);
      // Total dir.readSync() calls must never read all 4300 entries (bounded by MAX_SCANNED_ENTRIES=4096 + EOF on root).
      expect(dirReadCalls).toBeLessThanOrEqual(4098);
      expect(dirReadCalls).toBeLessThan(totalHugeEntries);
      expect(readSpy.mock.calls.length).toBeLessThanOrEqual(32);

      // Subcase 2: Multiple roots exhausting the 4096 global entry budget must NOT open trailing Antigravity/Generic roots.
      openedDirs.length = 0;
      dirReadCalls = 0;
      readSpy.mockClear();

      const configDir = join(root, "budget-config", "peekfeed");
      const consentStore = createConsentStore({ configDir });
      const brainRoots: string[] = [];
      for (let i = 0; i < 18; i++) {
        const dir = join(root, `brain-root-${String(i).padStart(2, "0")}`);
        mkdirSync(dir, { recursive: true });
        for (let j = 0; j < 260; j++) {
          writeFileSync(join(dir, `note-${j}.txt`), "x");
        }
        consentStore.grant("antigravity", dir);
        brainRoots.push(dir);
      }
      const trailingGenericDir = join(root, "trailing-generic");
      mkdirSync(trailingGenericDir, { recursive: true });
      writeFileSync(join(trailingGenericDir, "stream.jsonl"), "{}\n");

      const multiResult = await discoverSessionsWithMeta({
        workspaceDir,
        consentStore,
        genericDirs: [trailingGenericDir],
        includeDefaultAgentDirs: false,
        limit: 5,
      });
      expect(multiResult.truncated).toBe(true);
      expect(readdirSpy).not.toHaveBeenCalled();
      // 16 roots * 256 entries = 4096 exhausts the global budget -> roots #16, #17 and trailingGenericDir are never opened.
      expect(openedDirs).toHaveLength(16);
      expect(openedDirs).not.toContain(brainRoots[16]!);
      expect(openedDirs).not.toContain(brainRoots[17]!);
      expect(openedDirs).not.toContain(trailingGenericDir);
      expect(dirReadCalls).toBeLessThanOrEqual(4096);
    } finally {
      readdirSpy.mockRestore();
      readSpy.mockRestore();
      opendirSpy.mockRestore();
    }
  });

  test("marks truncated discovery and suppresses automatic launcher focus when foreign sessions hide an older workspace match", async () => {
    const root = fixture();
    const workspaceDir = join(root, "repo-alpha");
    const foreignDir = join(root, "repo-beta");
    const claudeProjectsDir = join(root, "claude-projects");
    mkdirSync(join(workspaceDir, ".git"), { recursive: true, mode: 0o755 });
    mkdirSync(join(foreignDir, ".git"), { recursive: true });

    const baseTime = Date.now() - 10_000;
    // 1 newest matching session (read #1)
    writeJsonl(
      join(claudeProjectsDir, "proj", "match-new.jsonl"),
      baseTime,
      { type: "assistant", cwd: workspaceDir, gitBranch: "main" },
    );
    // 120 foreign sessions right below match-new (exhaust the default 120 metadata read budget)
    for (let i = 0; i < 120; i++) {
      writeJsonl(
        join(claudeProjectsDir, "proj", `foreign-${String(i).padStart(3, "0")}.jsonl`),
        baseTime - (i + 1) * 500,
        { type: "assistant", cwd: foreignDir, gitBranch: "other" },
      );
    }
    // 2nd matching session 2 minutes older than match-new (inside the 5-minute ambiguity window, past the 120-read cap)
    writeJsonl(
      join(claudeProjectsDir, "proj", "match-old.jsonl"),
      baseTime - 120_000,
      { type: "assistant", cwd: workspaceDir, gitBranch: "main" },
    );

    const detailed = await discoverSessionsWithMeta({
      workspaceDir,
      claudeProjectsDir,
      includeDefaultAgentDirs: false,
    });
    expect(detailed.truncated).toBe(true);
    expect(detailed.sessions.filter((s) => s.matchesWorkspace).map((s) => s.sessionId)).toEqual(["match-new"]);

    const legacy = await discoverSessions({
      workspaceDir,
      claudeProjectsDir,
      includeDefaultAgentDirs: false,
    });
    expect(isDiscoveryTruncated(legacy)).toBe(true);
    const analyzed = analyzeDiscoveredSessions(legacy);
    expect(analyzed.truncated).toBe(true);
    expect(analyzed.ambiguous).toBe(false);
    expect(analyzed.ambiguousIds).toEqual([]);
    expect(analyzed.focusId).toBeNull();

    // End-to-end launcher check: GET /api/launcher/sessions suppresses automatic single-session focus on truncated discovery
    // WITHOUT entering a broken 1-pin ambiguous state, while keeping the visible match cleanly selectable/startable.
    const launcher = new PeekfeedLauncherServer({
      workspaceDir,
      discoverOptions: {
        workspaceDir,
        claudeProjectsDir,
        includeDefaultAgentDirs: false,
      },
      consentStore: createConsentStore({ configDir: join(root, "launcher-config", "peekfeed") }),
      controlFilePath: join(root, "launcher-runtime", "launcher.json"),
      tunnelBinaryPath: join(root, "absent-cloudflared"),
    });
    try {
      const started = await launcher.start();
      const exchangeRes = await fetch(`${started.localUrl}/api/launcher/bootstrap`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Origin: started.localUrl,
          "Sec-Fetch-Site": "same-origin",
        },
        body: JSON.stringify({ bootstrap: started.bootstrapToken }),
      });
      expect(exchangeRes.status).toBe(200);
      const { sessionBearer } = (await exchangeRes.json()) as { sessionBearer: string };

      const sessionsRes = await fetch(`${started.localUrl}/api/launcher/sessions`, {
        headers: {
          Authorization: `Bearer ${sessionBearer}`,
          "Sec-Fetch-Site": "same-origin",
        },
      });
      expect(sessionsRes.status).toBe(200);
      const snapshot = (await sessionsRes.json()) as {
        snapshotId: string;
        sessions: Array<{ pin: string; matchesWorkspace: boolean }>;
        ambiguous: boolean;
        ambiguousPins: string[];
        focus: string | null;
        truncated: boolean;
      };
      expect(snapshot.truncated).toBe(true);
      expect(snapshot.ambiguous).toBe(false);
      expect(snapshot.ambiguousPins).toEqual([]);
      expect(snapshot.focus).toBeNull();
      const matchingSessions = snapshot.sessions.filter((s) => s.matchesWorkspace);
      expect(matchingSessions).toHaveLength(1);

      // Direct bind request on 1 visible truncated match returns 409 not_ambiguous (never offered as ambiguous).
      const bindRes = await fetch(`${started.localUrl}/api/launcher/bind`, {
        method: "POST",
        headers: {
          Authorization: `Bearer ${sessionBearer}`,
          "Content-Type": "application/json",
          Origin: started.localUrl,
          "Sec-Fetch-Site": "same-origin",
        },
        body: JSON.stringify({ snapshotId: snapshot.snapshotId }),
      });
      expect(bindRes.status).toBe(409);

      // Explicitly starting the 1 visible match by its pin succeeds cleanly.
      const startRes = await fetch(`${started.localUrl}/api/launcher/start`, {
        method: "POST",
        headers: {
          Authorization: `Bearer ${sessionBearer}`,
          "Content-Type": "application/json",
          Origin: started.localUrl,
          "Sec-Fetch-Site": "same-origin",
        },
        body: JSON.stringify({
          clientRequestId: "11111111-1111-4111-8111-111111111111",
          target: { kind: "discovered", pin: matchingSessions[0]!.pin },
          online: false,
          shareAll: false,
        }),
      });
      expect(startRes.status).toBe(200);
    } finally {
      await launcher.close();
    }

    // Truncated scan with >= 2 visible recent workspace matches sets ambiguous: true with >= 2 pins,
    // suppresses auto-focus, and refuses nonce bind because hidden sessions may also match.
    const twoMatchTruncDir = join(root, "claude-two-match-trunc");
    writeJsonl(
      join(twoMatchTruncDir, "proj", "match-a.jsonl"),
      baseTime,
      { type: "assistant", cwd: workspaceDir, gitBranch: "main" },
    );
    writeJsonl(
      join(twoMatchTruncDir, "proj", "match-b.jsonl"),
      baseTime - 10_000,
      { type: "assistant", cwd: workspaceDir, gitBranch: "main" },
    );
    for (let i = 0; i < 120; i++) {
      writeJsonl(
        join(twoMatchTruncDir, "proj", `foreign-two-${String(i).padStart(3, "0")}.jsonl`),
        baseTime - 20_000 - i * 500,
        { type: "assistant", cwd: foreignDir, gitBranch: "other" },
      );
    }
    const twoMatchResult = await discoverSessionsWithMeta({
      workspaceDir,
      claudeProjectsDir: twoMatchTruncDir,
      includeDefaultAgentDirs: false,
    });
    expect(twoMatchResult.truncated).toBe(true);
    const twoMatchAnalyzed = analyzeDiscoveredSessions(twoMatchResult.sessions, undefined, {
      truncated: twoMatchResult.truncated,
    });
    expect(twoMatchAnalyzed.truncated).toBe(true);
    expect(twoMatchAnalyzed.ambiguous).toBe(true);
    expect(twoMatchAnalyzed.ambiguousIds).toHaveLength(2);
    expect(twoMatchAnalyzed.focusId).toBeNull();

    // Positive control: when discovery is NOT truncated, a unique workspace match still receives focus.
    const cleanClaudeDir = join(root, "claude-clean");
    writeJsonl(
      join(cleanClaudeDir, "proj", "only-match.jsonl"),
      baseTime,
      { type: "assistant", cwd: workspaceDir, gitBranch: "main" },
    );
    writeJsonl(
      join(cleanClaudeDir, "proj", "one-foreign.jsonl"),
      baseTime - 1_000,
      { type: "assistant", cwd: foreignDir, gitBranch: "other" },
    );
    const cleanDetailed = await discoverSessionsWithMeta({
      workspaceDir,
      claudeProjectsDir: cleanClaudeDir,
      includeDefaultAgentDirs: false,
    });
    expect(cleanDetailed.truncated).toBe(false);
    const cleanAnalyzed = analyzeDiscoveredSessions(cleanDetailed.sessions, undefined, {
      truncated: cleanDetailed.truncated,
    });
    expect(cleanAnalyzed.truncated).toBe(false);
    expect(cleanAnalyzed.ambiguous).toBe(false);
    expect(cleanAnalyzed.focusId).toBe(cleanDetailed.sessions.find((s) => s.matchesWorkspace)!.id);
  });

  test("refuses CLI auto-pick on truncated discovery both with and without --agent", async () => {
    const root = fixture();
    const syntheticHome = join(root, "home");
    const workspaceDir = join(root, "repo-cli-trunc");
    const foreignDir = join(root, "repo-cli-foreign");
    const claudeProjectsDir = join(syntheticHome, ".claude", "projects");
    mkdirSync(join(workspaceDir, ".git"), { recursive: true });
    mkdirSync(join(foreignDir, ".git"), { recursive: true });
    mkdirSync(claudeProjectsDir, { recursive: true });

    const baseTime = Date.now() - 10_000;
    // Older visible match within metadata budget + 120 foreign sessions exhausting the budget + another hidden match.
    writeJsonl(
      join(claudeProjectsDir, "proj", "visible-match.jsonl"),
      baseTime,
      { type: "assistant", cwd: workspaceDir, gitBranch: "main" },
    );
    for (let i = 0; i < 120; i++) {
      writeJsonl(
        join(claudeProjectsDir, "proj", `foreign-${String(i).padStart(3, "0")}.jsonl`),
        baseTime - (i + 1) * 500,
        { type: "assistant", cwd: foreignDir, gitBranch: "other" },
      );
    }
    writeJsonl(
      join(claudeProjectsDir, "proj", "skipped-match.jsonl"),
      baseTime - 120_000,
      { type: "assistant", cwd: workspaceDir, gitBranch: "main" },
    );

    // Direct pickBestWorkspaceSession check: refuses truncated results even after filtering.
    const rawTruncated = await discoverSessions({
      workspaceDir,
      claudeProjectsDir,
      includeDefaultAgentDirs: false,
    });
    expect(isDiscoveryTruncated(rawTruncated)).toBe(true);
    expect(pickBestWorkspaceSession(rawTruncated)).toBeUndefined();
    expect(pickBestWorkspaceSession(rawTruncated.filter((s) => s.agent === "claude"), { truncated: true })).toBeUndefined();

    // Helper check: refuses auto-pick both without explicitAgent and with explicitAgent: "claude".
    await expect(resolveAutoDetectedShareSession({
      workspaceDir,
      claudeProjectsDir,
      includeDefaultAgentDirs: false,
    })).rejects.toThrow(/truncated/i);
    await expect(resolveAutoDetectedShareSession({
      workspaceDir,
      explicitAgent: "claude",
      claudeProjectsDir,
      includeDefaultAgentDirs: false,
    })).rejects.toThrow(/truncated/i);

    // End-to-end CLI subprocess check (both without --agent and with --agent claude).
    const cliPath = fileURLToPath(new URL("../src/cli.ts", import.meta.url));
    for (const extraArgs of [[], ["--agent", "claude"]]) {
      const proc = spawnSync(
        process.execPath,
        ["run", cliPath, "share", "--workspace", workspaceDir, "--no-tui", "--tunnel", "none", ...extraArgs],
        {
          env: { ...process.env, HOME: syntheticHome },
          encoding: "utf8",
          timeout: 10_000,
        },
      );
      expect(proc.status).not.toBe(0);
      expect(proc.stderr).toMatch(/truncated/i);
    }

    // Positive control: non-truncated discovery still auto-picks cleanly both with and without explicitAgent.
    const cleanClaudeDir = join(root, "clean-cli-claude");
    const onlyPath = writeJsonl(
      join(cleanClaudeDir, "proj", "only-clean.jsonl"),
      baseTime,
      { type: "assistant", cwd: workspaceDir, gitBranch: "main" },
    );
    expect((await resolveAutoDetectedShareSession({
      workspaceDir,
      claudeProjectsDir: cleanClaudeDir,
      includeDefaultAgentDirs: false,
    }))?.sourceLocation).toBe(onlyPath);
    expect((await resolveAutoDetectedShareSession({
      workspaceDir,
      explicitAgent: "claude",
      claudeProjectsDir: cleanClaudeDir,
      includeDefaultAgentDirs: false,
    }))?.sourceLocation).toBe(onlyPath);
  });

  test("marks discovery truncated and suppresses focus when opendirSync fails with EMFILE or EACCES across scanners", async () => {
    const root = fixture();
    const workspaceDir = join(root, "repo-opendir-err");
    const claudeDir = join(root, "claude-projects");
    const codexDir = join(root, "codex-sessions");
    const brainDir = join(root, "brain-dir");
    const genericDir = join(root, "generic-dir");
    const configDir = join(root, "opendir-config", "peekfeed");
    mkdirSync(join(workspaceDir, ".git"), { recursive: true });
    mkdirSync(join(claudeDir, "proj-ok"), { recursive: true });
    mkdirSync(join(claudeDir, "proj-blocked"), { recursive: true });
    mkdirSync(join(codexDir, "2026"), { recursive: true });
    mkdirSync(brainDir, { recursive: true });
    mkdirSync(genericDir, { recursive: true });

    const now = Date.now() - 5_000;
    writeJsonl(
      join(claudeDir, "proj-ok", "match.jsonl"),
      now,
      { type: "assistant", cwd: workspaceDir, gitBranch: "main" },
    );
    writeJsonl(
      join(claudeDir, "proj-blocked", "hidden.jsonl"),
      now + 1_000,
      { type: "assistant", cwd: workspaceDir, gitBranch: "main" },
    );
    writeJsonl(
      join(codexDir, "2026", "rollout.jsonl"),
      now,
      { type: "session_meta", payload: { cwd: workspaceDir } },
    );
    writeFileSync(join(brainDir, "agy.jsonl"), planner({ cwd: workspaceDir }));
    writeJsonl(join(genericDir, "stream.jsonl"), now, { id: "1", ts: 1, kind: "message", role: "assistant", text: "ok" });

    const consentStore = createConsentStore({ configDir });
    consentStore.grant("antigravity", brainDir);

    const realOpendirSync = fs.opendirSync;
    let failTarget = "";
    let failCode = "";
    const opendirSpy = spyOn(fs, "opendirSync").mockImplementation((path, options) => {
      if (String(path) === failTarget) {
        const err = new Error(`simulated ${failCode}`) as NodeJS.ErrnoException;
        err.code = failCode;
        throw err;
      }
      return realOpendirSync(path, options as Parameters<typeof realOpendirSync>[1]);
    });

    try {
      // 1. Claude project subdir throws EMFILE -> truncated === true and focusId === null despite 1 visible match.
      failTarget = join(claudeDir, "proj-blocked");
      failCode = "EMFILE";
      const claudeRes = await discoverSessionsWithMeta({
        workspaceDir,
        claudeProjectsDir: claudeDir,
        includeDefaultAgentDirs: false,
      });
      expect(claudeRes.truncated).toBe(true);
      expect(claudeRes.sessions.filter((s) => s.matchesWorkspace)).toHaveLength(1);
      const claudeAnalysis = analyzeDiscoveredSessions(claudeRes.sessions, undefined, { truncated: claudeRes.truncated });
      expect(claudeAnalysis.truncated).toBe(true);
      expect(claudeAnalysis.focusId).toBeNull();
      expect(claudeAnalysis.ambiguous).toBe(false);

      // 2. Codex subdir throws EACCES -> truncated === true.
      failTarget = join(codexDir, "2026");
      failCode = "EACCES";
      const codexRes = await discoverSessionsWithMeta({
        workspaceDir,
        codexSessionsDir: codexDir,
        includeDefaultAgentDirs: false,
      });
      expect(codexRes.truncated).toBe(true);

      // 3. Antigravity root throws EACCES -> truncated === true.
      failTarget = brainDir;
      failCode = "EACCES";
      const agyRes = await discoverSessionsWithMeta({
        workspaceDir,
        consentStore,
        includeDefaultAgentDirs: false,
      });
      expect(agyRes.truncated).toBe(true);

      // 4. Generic root throws EMFILE -> truncated === true.
      failTarget = genericDir;
      failCode = "EMFILE";
      const genericRes = await discoverSessionsWithMeta({
        workspaceDir,
        genericDirs: [genericDir],
        includeDefaultAgentDirs: false,
      });
      expect(genericRes.truncated).toBe(true);

      // 5. Positive control: ENOENT and ENOTDIR on a disappearing subdir do NOT falsely mark truncated.
      for (const benignCode of ["ENOENT", "ENOTDIR"]) {
        failTarget = join(claudeDir, "proj-blocked");
        failCode = benignCode;
        const benignRes = await discoverSessionsWithMeta({
          workspaceDir,
          claudeProjectsDir: claudeDir,
          includeDefaultAgentDirs: false,
        });
        expect(benignRes.truncated).toBe(false);
        const benignAnalysis = analyzeDiscoveredSessions(benignRes.sessions, undefined, { truncated: benignRes.truncated });
        expect(benignAnalysis.focusId).toBe(benignRes.sessions[0]!.id);
      }
    } finally {
      opendirSpy.mockRestore();
    }
  });

  test("caches consent snapshot in O(1) across hundreds of grants and entries while enforcing mid-discovery revocation fail-closed", async () => {
    const root = fixture();
    const workspaceDir = join(root, "repo");
    const brainDir = join(root, "brain-main");
    const configDir = join(root, "config", "peekfeed");
    mkdirSync(join(workspaceDir, ".git"), { recursive: true });
    mkdirSync(brainDir, { recursive: true });

    const fileInWorkspace = join(workspaceDir, "index.ts");
    writeFileSync(fileInWorkspace, "export const ok = true;\n");

    // Populate 180 non-jsonl junk entries + 20 valid Antigravity transcripts in the consented brainDir.
    for (let i = 0; i < 180; i++) {
      writeFileSync(join(brainDir, `unrelated-${i}.txt`), "ignored");
    }
    const baseTime = Date.now() - 5_000;
    for (let i = 0; i < 20; i++) {
      const p = join(brainDir, `agy-${String(i).padStart(2, "0")}.jsonl`);
      writeFileSync(p, planner({ Cwd: workspaceDir, Path: fileInWorkspace }));
      utimesSync(p, (baseTime + i * 100) / 1000, (baseTime + i * 100) / 1000);
    }

    const consentStore = createConsentStore({ configDir });
    const realGrant = consentStore.grant("antigravity", brainDir);

    // Seed 150 total grants (1 real + 149 additional synthetic grants) directly into consents.json.
    const manyGrants: DirectoryConsent[] = [realGrant];
    for (let i = 0; i < 149; i++) {
      manyGrants.push({
        id: `extra-grant-${i}`,
        agent: "antigravity",
        realpath: join(root, `missing-brain-${i}`),
        dev: 1,
        ino: 10_000 + i,
        grantedAt: 1_700_000_000_000 + i,
      });
    }
    const consentsFilePath = writeConsentStoreFile(configDir, JSON.stringify(manyGrants) + "\n");

    const listSpy = spyOn(consentStore, "list");
    const realOpenSync = fs.openSync;
    let consentFileOpens = 0;
    const openSpy = spyOn(fs, "openSync").mockImplementation((path, ...rest) => {
      if (String(path) === consentsFilePath) {
        consentFileOpens++;
      }
      return realOpenSync(path, ...(rest as [fs.OpenMode, fs.Mode?]));
    });

    try {
      const result = await discoverSessionsWithMeta({
        workspaceDir,
        consentStore,
        includeDefaultAgentDirs: false,
        limit: 5,
      });
      expect(result.sessions).toHaveLength(5);
      expect(result.sessions.every((s) => s.agent === "antigravity" && s.matchesWorkspace)).toBe(true);
      // 150 grants exceeds MAX_CONSENT_ROOTS (64) -> discovery marks truncated.
      expect(result.truncated).toBe(true);
      // Consent store must be read/parsed ONCE (O(1)), never per grant or per directory entry.
      expect(listSpy).toHaveBeenCalledTimes(1);
      expect(consentFileOpens).toBe(1);
    } finally {
      listSpy.mockRestore();
      openSpy.mockRestore();
    }

    // Mid-discovery revocation: revoking consent after scanning brainDir prevents opening any transcript.
    const freshConfigDir = join(root, "revoke-mid-config", "peekfeed");
    const freshStore = createConsentStore({ configDir: freshConfigDir });
    const grant = freshStore.grant("antigravity", brainDir);

    const realOpendirSync = fs.opendirSync;
    let revokedMidScan = false;
    const revokeOpendirSpy = spyOn(fs, "opendirSync").mockImplementation((path, options) => {
      const handle = realOpendirSync(path, options as Parameters<typeof realOpendirSync>[1]);
      if (!revokedMidScan && String(path) === brainDir) {
        revokedMidScan = true;
        const realClose = handle.closeSync.bind(handle);
        handle.closeSync = () => {
          realClose();
          freshStore.revoke(grant.id);
        };
      }
      return handle;
    });

    try {
      const afterRevoke = await discoverSessions({
        workspaceDir,
        consentStore: freshStore,
        includeDefaultAgentDirs: false,
        limit: 5,
      });
      expect(revokedMidScan).toBe(true);
      expect(afterRevoke).toEqual([]);
    } finally {
      revokeOpendirSpy.mockRestore();
    }
  });

  test("revalidates retained Antigravity sessions before returning discovery results when consent is revoked during a later candidate read", async () => {
    const root = fixture();
    const workspaceDir = join(root, "repo-discover-late-revoke");
    const brainDir = join(root, "brain-late-revoke");
    const claudeDir = join(root, "claude-late-revoke");
    const configDir = join(root, "config-late-revoke", "peekfeed");
    mkdirSync(join(workspaceDir, ".git"), { recursive: true });
    mkdirSync(brainDir, { recursive: true });
    mkdirSync(claudeDir, { recursive: true });

    const wsFile = join(workspaceDir, "index.ts");
    writeFileSync(wsFile, "export const v = 1;\n");

    const now = Date.now();
    // Candidate 1 (newer -> inspected and collected FIRST): Antigravity transcript.
    const agPath = writeJsonl(
      join(brainDir, "conv-collected-first", ".system_generated", "logs", "transcript.jsonl"),
      now,
      {
        type: "PLANNER_RESPONSE",
        step_index: 1,
        tool_calls: [{ id: "ag-1", name: "read_file", args: { Cwd: JSON.stringify(workspaceDir), Path: JSON.stringify(wsFile) } }],
      },
    );
    // Candidate 2 (older -> inspected SECOND): Claude transcript.
    const claudePath = writeJsonl(
      join(claudeDir, "proj", "later-claude.jsonl"),
      now - 5_000,
      { type: "assistant", uuid: "c-1", cwd: workspaceDir, gitBranch: "main" },
    );

    const discoverStore = createConsentStore({ configDir });
    const externalStore = createConsentStore({ configDir });
    const grant1 = discoverStore.grant("antigravity", brainDir);

    // Positive control: without revocation, both sessions are returned.
    const beforeRevoke = await discoverSessionsWithMeta({
      workspaceDir,
      claudeProjectsDir: claudeDir,
      consentStore: discoverStore,
      includeDefaultAgentDirs: false,
      homeDir: root,
    });
    expect(beforeRevoke.truncated).toBe(false);
    expect(beforeRevoke.sessions.map((s) => s.sourceLocation)).toEqual([agPath, claudePath]);

    // Case 1: another store instance revokes the grant while the later Claude candidate is being read.
    // The already-collected Antigravity session must be discarded before returning.
    const claudeStat = lstatSync(claudePath);
    const agStat = lstatSync(agPath);
    const realReadSync = fs.readSync;
    let sawAgRead = false;
    let revokedDuringClaudeRead = false;
    const readSpy = spyOn(fs, "readSync").mockImplementation((fd, buffer, offset, length, position) => {
      if (typeof position === "number") {
        const st = fs.fstatSync(fd);
        if (st.ino === agStat.ino && st.dev === agStat.dev) {
          sawAgRead = true;
        }
        if (sawAgRead && !revokedDuringClaudeRead && st.ino === claudeStat.ino && st.dev === claudeStat.dev) {
          revokedDuringClaudeRead = true;
          expect(externalStore.revoke(grant1.id)?.id).toBe(grant1.id);
        }
      }
      return realReadSync(fd, buffer, offset, length, position);
    });
    try {
      const afterRevoke = await discoverSessionsWithMeta({
        workspaceDir,
        claudeProjectsDir: claudeDir,
        consentStore: discoverStore,
        includeDefaultAgentDirs: false,
        homeDir: root,
      });
      expect(sawAgRead).toBe(true);
      expect(revokedDuringClaudeRead).toBe(true);
      expect(afterRevoke.truncated).toBe(false);
      expect(afterRevoke.sessions.map((s) => s.sourceLocation)).toEqual([claudePath]);
      expect(afterRevoke.sessions.some((s) => s.agent === "antigravity")).toBe(false);
    } finally {
      readSpy.mockRestore();
    }

    // Case 2: consent store becomes unreadable (mode 0644) while the later Claude candidate is read ->
    // final revalidation discards the Antigravity session AND marks discovery truncated (fail closed).
    discoverStore.grant("antigravity", brainDir);
    const consentsFile = join(configDir, "consents.json");
    let brokeConsentDuringClaudeRead = false;
    const readSpy2 = spyOn(fs, "readSync").mockImplementation((fd, buffer, offset, length, position) => {
      if (!brokeConsentDuringClaudeRead && typeof position === "number") {
        const st = fs.fstatSync(fd);
        if (st.ino === claudeStat.ino && st.dev === claudeStat.dev) {
          brokeConsentDuringClaudeRead = true;
          chmodSync(consentsFile, 0o644);
        }
      }
      return realReadSync(fd, buffer, offset, length, position);
    });
    try {
      const afterConsentError = await discoverSessionsWithMeta({
        workspaceDir,
        claudeProjectsDir: claudeDir,
        consentStore: discoverStore,
        includeDefaultAgentDirs: false,
        homeDir: root,
      });
      expect(brokeConsentDuringClaudeRead).toBe(true);
      expect(afterConsentError.truncated).toBe(true);
      expect(afterConsentError.sessions.map((s) => s.sourceLocation)).toEqual([claudePath]);
      expect(afterConsentError.sessions.some((s) => s.agent === "antigravity")).toBe(false);
    } finally {
      readSpy2.mockRestore();
      chmodSync(consentsFile, 0o600);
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

    const store = createConsentStore({ configDir });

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
    expect(() => createConsentStore({ configDir: "" })).toThrow(/non-empty/i);
    expect(() => createConsentStore({ configDir: "   \t\n " })).toThrow(/non-empty/i);
    expect(() => createConsentStore({ configDir: join(syntheticTestHome, "ok"), homeDir: "" })).toThrow(/non-empty/i);

    const root = fixture();
    const realHome = join(root, "real-home");
    const linkHome = join(root, "link-home");
    mkdirSync(realHome, { mode: 0o700 });
    chmodSync(realHome, 0o700);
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
    mkdirSync(agentTargetsRoot, { recursive: true, mode: 0o700 });
    chmodSync(agentTargetsRoot, 0o700);
    mkdirSync(agentAliasRoot, { recursive: true, mode: 0o700 });
    chmodSync(agentAliasRoot, 0o700);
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
    mkdirSync(nestedHome, { recursive: true, mode: 0o700 });
    chmodSync(nestedHome, 0o700);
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
    mkdirSync(cycleHome, { recursive: true, mode: 0o700 });
    chmodSync(cycleHome, 0o700);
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
    mkdirSync(agentHome, { recursive: true, mode: 0o700 });
    chmodSync(agentHome, 0o700);
    mkdirSync(realTarget, { recursive: true, mode: 0o700 });
    chmodSync(realTarget, 0o700);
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
    mkdirSync(configHome, { recursive: true, mode: 0o700 });
    chmodSync(configHome, 0o700);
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

    const store = createConsentStore({ configDir });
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
      { id: "null-dev", agent: "antigravity", realpath: brain, dev: null, ino, grantedAt: 1 },
      { id: "mixed-bad-dev-legacy-ino", agent: "antigravity", realpath: brain, dev: -1, ino: Number.MAX_SAFE_INTEGER + 2, grantedAt: 1 },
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
      const store = createConsentStore({ configDir });
      expect(() => store.list()).toThrow(/Invalid consent store/);
    }

    // Oversized consents.json is rejected before loading unbounded memory.
    const oversizedConfigDir = join(root, "oversized-config");
    const oversizedPayload = "[" + " ".repeat(1024 * 1024 + 16) + "]";
    writeConsentStoreFile(oversizedConfigDir, oversizedPayload);
    const oversizedStore = createConsentStore({ configDir: oversizedConfigDir });
    expect(() => oversizedStore.list()).toThrow(/exceeds maximum size/i);
  });

  test("enforces the 1 MiB limit in persist() without corrupting existing grants", () => {
    const root = fixture();
    const configDir = join(root, "config", "peekfeed");
    const brainA = join(root, "brain-a");
    const brainB = join(root, "brain-b-日本語-overflow");
    mkdirSync(brainA);
    mkdirSync(brainB);

    const store = createConsentStore({ configDir });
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
      const store = createConsentStore({ configDir });
      const grant = store.grant("antigravity", brain);
      expect(grant.dev).toBe(largeDev.toString());
      expect(grant.ino).toBe(largeInoA.toString());

      // Round-tripping through disk passes schema validation and preserves exact 64-bit identity.
      expect(createConsentStore({ configDir }).list()).toEqual([grant]);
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
    const store = createConsentStore({ configDir });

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

    const sharedEnv = isolatedChildEnv({
      TEST_CONFIG_DIR: configDir,
      TEST_GRANT_DIRS: JSON.stringify(grantDirs),
      TEST_REVOKE_IDS: JSON.stringify(revokeIds),
    });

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

    // Stale lock recovery: same-namespace dead PID lock is safely reclaimed.
    const deadChild = spawnSync(process.execPath, ["-e", "process.exit(0)"]);
    expect(deadChild.status).toBe(0);
    const deadPid = deadChild.pid;
    const localNs = getCurrentProcessNamespaceIdentity();
    const staleBrain = join(root, "brain-after-dead-lock");
    mkdirSync(staleBrain);
    const lockPath = join(configDir, ".consents.lock");
    writeFileSync(
      lockPath,
      JSON.stringify({ pid: deadPid, token: "dead-lock-token", createdAt: Date.now(), ...(localNs ?? {}) }) + "\n",
      { mode: 0o600 },
    );
    const recoveredGrant = store.grant("antigravity", staleBrain);
    expect(store.hasValidConsent("antigravity", staleBrain)).toBe(true);
    expect(existsSync(lockPath)).toBe(false);

    // Live-PID aged lock MUST NEVER be reclaimed (tested with both another live process PID and process.pid).
    const shortTimeoutStore = createConsentStore({ configDir, lockTimeoutMs: 120 });
    const liveHolder = Bun.spawn([process.execPath, "-e", "setTimeout(() => {}, 30000)"], {
      stdout: "ignore",
      stderr: "ignore",
    });
    try {
      const agedAt = Date.now() - 120_000;
      for (const livePid of [liveHolder.pid, process.pid]) {
        const agedPayload = JSON.stringify({ pid: livePid, token: `live-lock-${livePid}`, createdAt: agedAt }) + "\n";
        writeFileSync(lockPath, agedPayload, { mode: 0o600 });
        utimesSync(lockPath, agedAt / 1000, agedAt / 1000);
        const beforeStat = lstatSync(lockPath, { bigint: true });

        expect(() => shortTimeoutStore.revoke(recoveredGrant.id)).toThrow(/timed out acquiring consent store lock/i);
        expect(existsSync(lockPath)).toBe(true);
        const afterStat = lstatSync(lockPath, { bigint: true });
        expect(afterStat.dev).toBe(beforeStat.dev);
        expect(afterStat.ino).toBe(beforeStat.ino);
        expect(readFileSync(lockPath, "utf8")).toBe(agedPayload);
        unlinkSync(lockPath);
      }
    } finally {
      liveHolder.kill();
      await liveHolder.exited;
    }

    // Paused-writer protection: if a writer loses its lock while paused before renameSync, it MUST abort fail-closed
    // and NEVER overwrite a subsequent revocation (nor unlink another writer's newly acquired lock).
    const pausedConfigDir = join(root, "paused-writer-config", "peekfeed");
    const pausedStore = createConsentStore({ configDir: pausedConfigDir });
    const pausedBrainA = join(root, "paused-brain-a");
    const pausedBrainB = join(root, "paused-brain-b");
    mkdirSync(pausedBrainA);
    mkdirSync(pausedBrainB);
    const pausedGrantA = pausedStore.grant("antigravity", pausedBrainA);

    const realWriteFileSync = fs.writeFileSync;
    let writer1Paused = false;
    const pauseSpy = spyOn(fs, "writeFileSync").mockImplementation((...args) => {
      realWriteFileSync(...(args as Parameters<typeof realWriteFileSync>));
      // Pause Writer 1 right after writing its temp consents.json payload and before renameSync.
      if (!writer1Paused && Buffer.isBuffer(args[1])) {
        writer1Paused = true;
        // Simulate Writer 1's lock being lost and Writer 2 revoking grantA cleanly.
        unlinkSync(join(pausedConfigDir, ".consents.lock"));
        const writer2 = createConsentStore({ configDir: pausedConfigDir });
        expect(writer2.revoke(pausedGrantA.id)?.id).toBe(pausedGrantA.id);
        expect(writer2.hasValidConsent("antigravity", pausedBrainA)).toBe(false);
      }
    });
    try {
      expect(() => pausedStore.grant("antigravity", pausedBrainB)).toThrow(/lock ownership lost/i);
    } finally {
      pauseSpy.mockRestore();
    }
    expect(writer1Paused).toBe(true);
    expect(pausedStore.hasValidConsent("antigravity", pausedBrainA)).toBe(false);
    expect(pausedStore.hasValidConsent("antigravity", pausedBrainB)).toBe(false);
    expect(pausedStore.list()).toEqual([]);

    // Also verify when Writer 2 still holds a fresh lock during Writer 1's resume, Writer 1 aborts AND leaves Writer 2's lock intact.
    const pausedGrantA2 = pausedStore.grant("antigravity", pausedBrainA);
    const activeWriter2LockContent = JSON.stringify({ pid: process.pid, token: "writer-2-active", createdAt: Date.now() }) + "\n";
    let writer1PausedWithReplacementLock = false;
    const pauseSpy2 = spyOn(fs, "writeFileSync").mockImplementation((...args) => {
      realWriteFileSync(...(args as Parameters<typeof realWriteFileSync>));
      if (!writer1PausedWithReplacementLock && Buffer.isBuffer(args[1])) {
        writer1PausedWithReplacementLock = true;
        const pausedLockPath = join(pausedConfigDir, ".consents.lock");
        unlinkSync(pausedLockPath);
        const writer2 = createConsentStore({ configDir: pausedConfigDir });
        expect(writer2.revoke(pausedGrantA2.id)?.id).toBe(pausedGrantA2.id);
        realWriteFileSync(pausedLockPath, activeWriter2LockContent, { mode: 0o600 });
      }
    });
    try {
      expect(() => pausedStore.grant("antigravity", pausedBrainB)).toThrow(/lock ownership lost/i);
    } finally {
      pauseSpy2.mockRestore();
    }
    expect(writer1PausedWithReplacementLock).toBe(true);
    expect(readFileSync(join(pausedConfigDir, ".consents.lock"), "utf8")).toBe(activeWriter2LockContent);
    unlinkSync(join(pausedConfigDir, ".consents.lock"));
    expect(pausedStore.hasValidConsent("antigravity", pausedBrainA)).toBe(false);
    expect(pausedStore.list()).toEqual([]);

    // Same-inode lock replacement (in-place overwrite preserving exact dev/ino):
    // 1) verifyHeldLock must detect token mismatch and releaseLock must preserve the replacement lock.
    const sameInodeLockPath = join(pausedConfigDir, ".consents.lock");
    const sameInodeWriter2Content = JSON.stringify({ pid: process.pid, token: "writer-2-same-inode", createdAt: Date.now() }) + "\n";
    let beforeSameInodeStat: fs.BigIntStats | undefined;
    let writer1PausedSameInode = false;
    const sameInodeSpy = spyOn(fs, "writeFileSync").mockImplementation((...args) => {
      realWriteFileSync(...(args as Parameters<typeof realWriteFileSync>));
      if (!writer1PausedSameInode && Buffer.isBuffer(args[1])) {
        writer1PausedSameInode = true;
        beforeSameInodeStat = lstatSync(sameInodeLockPath, { bigint: true });
        // Overwrite in place without unlinking so (dev, ino) is guaranteed identical on every filesystem.
        realWriteFileSync(sameInodeLockPath, sameInodeWriter2Content, { mode: 0o600 });
        const replacedStat = lstatSync(sameInodeLockPath, { bigint: true });
        expect(replacedStat.dev).toBe(beforeSameInodeStat.dev);
        expect(replacedStat.ino).toBe(beforeSameInodeStat.ino);
      }
    });
    try {
      expect(() => pausedStore.grant("antigravity", pausedBrainB)).toThrow(/lock ownership lost/i);
    } finally {
      sameInodeSpy.mockRestore();
    }
    expect(writer1PausedSameInode).toBe(true);
    const afterSameInodeStat = lstatSync(sameInodeLockPath, { bigint: true });
    expect(afterSameInodeStat.dev).toBe(beforeSameInodeStat!.dev);
    expect(afterSameInodeStat.ino).toBe(beforeSameInodeStat!.ino);
    expect(readFileSync(sameInodeLockPath, "utf8")).toBe(sameInodeWriter2Content);
    unlinkSync(sameInodeLockPath);
    expect(pausedStore.list()).toEqual([]);

    // 2) Even if Writer 1 aborts from an unrelated write error before verifyHeldLock re-runs,
    //    releaseLock MUST verify exact lock (pid, token) and NEVER unlink a same-inode replacement lock.
    const sameInodeFailContent = JSON.stringify({ pid: process.pid, token: "writer-2-same-inode-on-error", createdAt: Date.now() }) + "\n";
    let beforeErrorSameInodeStat: fs.BigIntStats | undefined;
    let writer1FailedWithSameInodeReplacement = false;
    const sameInodeErrorSpy = spyOn(fs, "writeFileSync").mockImplementation((...args) => {
      if (!writer1FailedWithSameInodeReplacement && Buffer.isBuffer(args[1])) {
        writer1FailedWithSameInodeReplacement = true;
        beforeErrorSameInodeStat = lstatSync(sameInodeLockPath, { bigint: true });
        realWriteFileSync(sameInodeLockPath, sameInodeFailContent, { mode: 0o600 });
        throw new Error("simulated write failure before verifyHeldLock");
      }
      realWriteFileSync(...(args as Parameters<typeof realWriteFileSync>));
    });
    try {
      expect(() => pausedStore.grant("antigravity", pausedBrainB)).toThrow(/simulated write failure/i);
    } finally {
      sameInodeErrorSpy.mockRestore();
    }
    expect(writer1FailedWithSameInodeReplacement).toBe(true);
    const afterErrorSameInodeStat = lstatSync(sameInodeLockPath, { bigint: true });
    expect(afterErrorSameInodeStat.dev).toBe(beforeErrorSameInodeStat!.dev);
    expect(afterErrorSameInodeStat.ino).toBe(beforeErrorSameInodeStat!.ino);
    expect(readFileSync(sameInodeLockPath, "utf8")).toBe(sameInodeFailContent);
    unlinkSync(sameInodeLockPath);
    expect(pausedStore.list()).toEqual([]);

    // Symlink at lock path fails closed without unlinking or modifying the symlink target.
    const decoyTarget = join(root, "decoy-lock-target.txt");
    writeFileSync(decoyTarget, "untouched\n", { mode: 0o600 });
    symlinkSync(decoyTarget, lockPath, "file");
    expect(() => store.grant("antigravity", staleBrain)).toThrow(/regular file|symlink/i);
    expect(lstatSync(lockPath).isSymbolicLink()).toBe(true);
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
    const worldStore = createConsentStore({ configDir: join(worldWritableParent, "peekfeed") });
    expect(() => worldStore.grant("antigravity", brainA)).toThrow(/world-writable/i);
    expect(() => worldStore.list()).toThrow(/world-writable/i);

    // 2. Group-writable ancestors:
    //    2a. Single-member UPG 0775 ~/.config (e.g. under standard Linux umask 0002 beneath a 0700 home) SUCCEEDS.
    const currentUid = typeof process.getuid === "function" ? BigInt(process.getuid()) : 1000n;
    const currentGid = typeof process.getgid === "function" ? BigInt(process.getgid()) : 1000n;
    const singleMemberUpg = () => new Set<bigint>([currentUid]);
    const multiMemberGroup = () => new Set<bigint>([currentUid, currentUid + 1n]);

    const upgHome = join(root, "upg-home-0700");
    const upgDotConfig = join(upgHome, ".config");
    const upgConfigDir = join(upgDotConfig, "peekfeed");
    mkdirSync(upgHome, { mode: 0o700 });
    chmodSync(upgHome, 0o700);
    mkdirSync(upgDotConfig, { mode: 0o775 });
    chmodSync(upgDotConfig, 0o775);

    const upgStore = createConsentStore({
      configDir: upgConfigDir,
      lookupGroupMembers: singleMemberUpg,
      checkNoExtendedAcl: () => true,
    });
    const upgGrant = upgStore.grant("antigravity", brainA);
    expect(upgStore.list()).toEqual([upgGrant]);
    expect(upgStore.hasValidConsent("antigravity", brainA)).toBe(true);
    expect(upgStore.revoke(upgGrant.id)).toEqual(upgGrant);
    expect(upgStore.list()).toEqual([]);

    // World-writable (0777) is STILL unconditionally rejected even with single-member UPG!
    const worldUpgStore = createConsentStore({
      configDir: join(worldWritableParent, "peekfeed"),
      lookupGroupMembers: singleMemberUpg,
      checkNoExtendedAcl: () => true,
    });
    expect(() => worldUpgStore.grant("antigravity", brainA)).toThrow(/world-writable/i);

    // 2b. Multi-member group-writable ancestor (both 0775 and 0770 under a 0700 outer dir) is STRICTLY rejected.
    const unshieldedParent = mkdtempSync(join(realpathSync(tmpdir()), "peekfeed-group-writable-"));
    fixtures.push(unshieldedParent);
    chmodSync(unshieldedParent, 0o775);
    const multiMemberStore = createConsentStore({
      configDir: join(unshieldedParent, "peekfeed"),
      lookupGroupMembers: multiMemberGroup,
      checkNoExtendedAcl: () => true,
    });
    expect(() => multiMemberStore.grant("antigravity", brainA)).toThrow(/group-writable/i);
    expect(() => multiMemberStore.list()).toThrow(/group-writable/i);

    const privateOuter = join(root, "private-outer-0700");
    const groupInner = join(privateOuter, "group-inner-0770");
    const shieldedConfigDir = join(groupInner, "peekfeed");
    mkdirSync(privateOuter, { mode: 0o700 });
    chmodSync(privateOuter, 0o700);
    mkdirSync(groupInner, { mode: 0o770 });
    chmodSync(groupInner, 0o770);
    mkdirSync(shieldedConfigDir, { mode: 0o700 });
    chmodSync(shieldedConfigDir, 0o700);
    writeConsentStoreFile(shieldedConfigDir, "[]\n");
    const shieldedMultiStore = createConsentStore({
      configDir: shieldedConfigDir,
      lookupGroupMembers: multiMemberGroup,
      checkNoExtendedAcl: () => true,
    });
    expect(() => shieldedMultiStore.grant("antigravity", brainA)).toThrow(/group-writable/i);
    expect(() => shieldedMultiStore.list()).toThrow(/group-writable/i);
    expect(shieldedMultiStore.hasValidConsent("antigravity", brainA)).toBe(false);

    // 2c. Undetermined / empty group lookup fails closed on group-writable ancestors.
    for (const failingLookup of [() => undefined, () => new Set<bigint>()]) {
      const failClosedStore = createConsentStore({
        configDir: shieldedConfigDir,
        lookupGroupMembers: failingLookup,
        checkNoExtendedAcl: () => true,
      });
      expect(() => failClosedStore.grant("antigravity", brainA)).toThrow(/group-writable/i);
      expect(() => failClosedStore.list()).toThrow(/group-writable/i);
    }

    // 2c-ii. Extended POSIX ACLs (or undetermined ACL check) fail closed even for a single-member UPG 0775 ancestor!
    for (const failingAclCheck of [() => false, () => { throw new Error("acl probe error"); }]) {
      const aclFailStore = createConsentStore({
        configDir: upgConfigDir,
        lookupGroupMembers: singleMemberUpg,
        checkNoExtendedAcl: failingAclCheck,
      });
      expect(() => aclFailStore.grant("antigravity", brainA)).toThrow(/extended ACL|group-writable/i);
      expect(() => aclFailStore.list()).toThrow(/extended ACL|group-writable/i);
    }

    // 2d. Foreign-group-writable (stat.gid !== currentGid) and foreign-owned (stat.uid !== currentUid) ancestors are rejected
    //     even if lookupGroupMembers would report a single member.
    const realLstat = fs.lstatSync;
    let fakeMode: "foreign-gid" | "foreign-uid" = "foreign-gid";
    const foreignStatSpy = spyOn(fs, "lstatSync").mockImplementation((path, options) => {
      const stat = realLstat(path, options as Parameters<typeof realLstat>[1]);
      if (
        String(path) === upgDotConfig &&
        options &&
        typeof options === "object" &&
        "bigint" in options &&
        options.bigint &&
        stat
      ) {
        if (fakeMode === "foreign-gid") {
          stat.gid = currentGid + 1n;
        } else {
          stat.uid = currentUid + 1n;
        }
      }
      return stat;
    });
    try {
      fakeMode = "foreign-gid";
      expect(() => upgStore.grant("antigravity", brainA)).toThrow(/group-writable/i);
      expect(() => upgStore.list()).toThrow(/group-writable/i);

      fakeMode = "foreign-uid";
      expect(() => upgStore.grant("antigravity", brainA)).toThrow(/owned by/i);
      expect(() => upgStore.list()).toThrow(/owned by/i);
    } finally {
      foreignStatSpy.mockRestore();
    }

    // 2e. Unit tests for parsePosixGroupMembers() against synthetic /etc/passwd and /etc/group fixtures.
    const synthPasswd = [
      "root:x:0:0:root:/root:/bin/sh",
      "alice:x:1000:1000:Alice:/home/alice:/bin/bash",
      "bob:x:1001:1001:Bob:/home/bob:/bin/bash",
      "carol:x:1002:100:Carol:/home/carol:/bin/bash",
      "dave:x:1003:100:Dave:/home/dave:/bin/bash",
    ].join("\n");
    const synthGroup = [
      "root:x:0:",
      "users:x:100:",
      "alice:x:1000:",
      "bob:x:1001:bob",
      "shared:x:2000:alice,bob",
      "unknownmem:x:2001:alice,ghost",
      "dupgid:x:2002:alice",
      "dupgid2:x:2002:bob",
    ].join("\n");
    expect([...(parsePosixGroupMembers(1000n, synthPasswd, synthGroup) ?? [])]).toEqual([1000n]);
    expect([...(parsePosixGroupMembers(1001n, synthPasswd, synthGroup) ?? [])]).toEqual([1001n]);
    expect(parsePosixGroupMembers(100n, synthPasswd, synthGroup)).toEqual(new Set([1002n, 1003n]));
    expect(parsePosixGroupMembers(2000n, synthPasswd, synthGroup)).toEqual(new Set([1000n, 1001n]));
    expect(parsePosixGroupMembers(2001n, synthPasswd, synthGroup)).toBeUndefined();
    expect(parsePosixGroupMembers(2002n, synthPasswd, synthGroup)).toEqual(new Set([1000n, 1001n]));
    expect(parsePosixGroupMembers(9999n, synthPasswd, synthGroup)).toBeUndefined();
    expect(parsePosixGroupMembers(1000n, synthPasswd, `${synthGroup}\n+:::\n`)).toBeUndefined();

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

    const store = createConsentStore({ configDir });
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

    const symlinkStore = createConsentStore({ configDir: symlinkConfigDir });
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

  test("uses scoped monotonic-generation reclaim locks so concurrent reclaimers on a dead gen-0 lock never unlink each other's gen-1 lock", async () => {
    const root = fixture();
    const configDir = join(root, "monotonic-reclaim", "peekfeed");
    const brainA = join(root, "brain-reclaim-a");
    const brainB = join(root, "brain-reclaim-b");
    mkdirSync(configDir, { recursive: true, mode: 0o700 });
    chmodSync(configDir, 0o700);
    mkdirSync(brainA);
    mkdirSync(brainB);

    const deadChild = spawnSync(process.execPath, ["-e", "process.exit(0)"]);
    expect(deadChild.status).toBe(0);
    const deadPid = deadChild.pid;
    const localNs = getCurrentProcessNamespaceIdentity();

    const lockPath = join(configDir, ".consents.lock");
    const deadMainToken = "dead-main-lock-token";
    writeFileSync(
      lockPath,
      JSON.stringify({ pid: deadPid, token: deadMainToken, createdAt: Date.now() - 10_000, ...(localNs ?? {}) }) + "\n",
      { mode: 0o600 },
    );
    const mainStat = lstatSync(lockPath, { bigint: true });
    const staleKey = createHash("sha256")
      .update(`${mainStat.dev}:${mainStat.ino}:${deadPid}:${deadMainToken}`)
      .digest("hex")
      .slice(0, 24);
    const gen0Path = join(configDir, `.consents.lock.reclaim.${staleKey}.0`);
    const gen1Path = join(configDir, `.consents.lock.reclaim.${staleKey}.1`);
    const gen2Path = join(configDir, `.consents.lock.reclaim.${staleKey}.2`);
    writeFileSync(
      gen0Path,
      JSON.stringify({ pid: deadPid, token: "dead-reclaim-gen0", createdAt: Date.now() - 10_000, ...(localNs ?? {}) }) + "\n",
      { mode: 0o600 },
    );
    const gen0Stat = lstatSync(gen0Path, { bigint: true });

    // Part A: Deterministic interleaving — Reclaimer 1 wins gen-1 while leaving dead gen-0 as a tombstone;
    // Reclaimer 2 concurrently encounters dead gen-0, competes for gen-1, hits EEXIST, sees Reclaimer 1 alive,
    // and NEVER unlinks gen-0, gen-1, or `.consents.lock`.
    const realLinkSync = fs.linkSync;
    let interleaved = false;
    let reclaimer2AttemptedGen1 = false;
    let gen1StatBeforeContention: fs.BigIntStats | undefined;
    let gen1ContentBeforeContention = "";
    const linkSpy = spyOn(fs, "linkSync").mockImplementation((existingPath, newPath) => {
      if (interleaved && String(newPath) === gen1Path) {
        reclaimer2AttemptedGen1 = true;
      }
      realLinkSync(existingPath, newPath);
      if (!interleaved && String(newPath) === gen1Path) {
        interleaved = true;
        // Gen-0 must still exist as a tombstone when Reclaimer 1 acquires gen-1.
        expect(existsSync(gen0Path)).toBe(true);
        const curGen0 = lstatSync(gen0Path, { bigint: true });
        expect(curGen0.dev).toBe(gen0Stat.dev);
        expect(curGen0.ino).toBe(gen0Stat.ino);

        gen1StatBeforeContention = lstatSync(gen1Path, { bigint: true });
        gen1ContentBeforeContention = readFileSync(gen1Path, "utf8");

        // Reclaimer 2 concurrently tries to recover the same stale lock while Reclaimer 1 holds gen-1.
        const reclaimer2 = createConsentStore({ configDir, lockTimeoutMs: 60 });
        expect(() => reclaimer2.grant("antigravity", brainB)).toThrow(/timed out acquiring consent store lock/i);

        // Strict mutual exclusion: gen-0, gen-1, and `.consents.lock` are all still intact; gen-2 was never created.
        expect(existsSync(gen0Path)).toBe(true);
        expect(existsSync(gen1Path)).toBe(true);
        expect(existsSync(gen2Path)).toBe(false);
        expect(existsSync(lockPath)).toBe(true);
        const gen1After = lstatSync(gen1Path, { bigint: true });
        expect(gen1After.dev).toBe(gen1StatBeforeContention.dev);
        expect(gen1After.ino).toBe(gen1StatBeforeContention.ino);
        expect(readFileSync(gen1Path, "utf8")).toBe(gen1ContentBeforeContention);
      }
    });

    const reclaimer1 = createConsentStore({ configDir });
    try {
      const grantA = reclaimer1.grant("antigravity", brainA);
      expect(grantA.realpath).toBe(brainA);
    } finally {
      linkSpy.mockRestore();
    }

    expect(interleaved).toBe(true);
    expect(reclaimer2AttemptedGen1).toBe(true);
    expect(reclaimer1.hasValidConsent("antigravity", brainA)).toBe(true);
    expect(reclaimer1.hasValidConsent("antigravity", brainB)).toBe(false);
    // All lock and reclaim tombstone files are cleaned up after `.consents.lock` is removed.
    expect(readdirSync(configDir).filter((name) => name.startsWith(".consents.lock"))).toEqual([]);

    // Part B: Real concurrent multi-process race starting from dead `.consents.lock` + dead gen-0 tombstone.
    const multiConfigDir = join(root, "monotonic-reclaim-multi", "peekfeed");
    mkdirSync(multiConfigDir, { recursive: true, mode: 0o700 });
    chmodSync(multiConfigDir, 0o700);
    const multiLockPath = join(multiConfigDir, ".consents.lock");
    writeFileSync(
      multiLockPath,
      JSON.stringify({ pid: deadPid, token: "dead-multi-main", createdAt: Date.now() - 10_000, ...(localNs ?? {}) }) + "\n",
      { mode: 0o600 },
    );
    const multiMainStat = lstatSync(multiLockPath, { bigint: true });
    const multiKey = createHash("sha256")
      .update(`${multiMainStat.dev}:${multiMainStat.ino}:${deadPid}:dead-multi-main`)
      .digest("hex")
      .slice(0, 24);
    writeFileSync(
      join(multiConfigDir, `.consents.lock.reclaim.${multiKey}.0`),
      JSON.stringify({ pid: deadPid, token: "dead-multi-gen0", createdAt: Date.now() - 10_000, ...(localNs ?? {}) }) + "\n",
      { mode: 0o600 },
    );

    const workerDirs = [0, 1, 2].map((idx) => {
      const dir = join(root, `multi-reclaim-brain-${idx}`);
      mkdirSync(dir);
      return dir;
    });
    const consentsModule = fileURLToPath(new URL("../src/adapters/consents.ts", import.meta.url));
    const startAt = Date.now() + 100;
    const workerScript = [
      `import { DirectoryConsentStore } from ${JSON.stringify(consentsModule)};`,
      `const sab = new Int32Array(new SharedArrayBuffer(4));`,
      `const wait = ${startAt} - Date.now();`,
      `if (wait > 0) Atomics.wait(sab, 0, 0, wait);`,
      `const store = new DirectoryConsentStore({ configDir: process.env.TEST_CONFIG_DIR });`,
      `store.grant("antigravity", process.env.TEST_BRAIN_DIR);`,
    ].join("\n");

    const procs = workerDirs.map((dir) =>
      Bun.spawn([process.execPath, "-e", workerScript], {
        env: isolatedChildEnv({ TEST_CONFIG_DIR: multiConfigDir, TEST_BRAIN_DIR: dir }),
        stdout: "pipe",
        stderr: "pipe",
      }),
    );
    const exits = await Promise.all(procs.map((p) => p.exited));
    expect(exits).toEqual([0, 0, 0]);

    const verifyStore = createConsentStore({ configDir: multiConfigDir });
    expect(verifyStore.list().map((g) => g.realpath).sort()).toEqual([...workerDirs].sort());
    expect(readdirSync(multiConfigDir).filter((name) => name.startsWith(".consents.lock"))).toEqual([]);
  });

  test("fails closed (undetermined) on lock metadata read/I/O errors without reclaiming aged locks, while reclaiming genuinely corrupt aged locks", () => {
    const root = fixture();
    const configDir = join(root, "io-err-lock", "peekfeed");
    const brainA = join(root, "io-err-brain-a");
    const brainB = join(root, "io-err-brain-b");
    mkdirSync(configDir, { recursive: true, mode: 0o700 });
    chmodSync(configDir, 0o700);
    mkdirSync(brainA);
    mkdirSync(brainB);

    const lockPath = join(configDir, ".consents.lock");
    const agedAt = Date.now() - 60_000;
    const livePayload = JSON.stringify({ pid: process.pid, token: "live-io-err-lock", createdAt: agedAt }) + "\n";
    writeFileSync(lockPath, livePayload, { mode: 0o600 });
    utimesSync(lockPath, agedAt / 1000, agedAt / 1000);
    const beforeStat = lstatSync(lockPath, { bigint: true });

    const shortTimeoutStore = createConsentStore({ configDir, lockTimeoutMs: 100 });

    // 1. Inject EIO, EACCES, and EMFILE on readSync for the aged lock file -> MUST fail closed and NOT reclaim!
    for (const errnoCode of ["EIO", "EACCES", "EMFILE"] as const) {
      const realOpenSync = fs.openSync;
      const realReadSync = fs.readSync;
      const lockFds = new Set<number>();
      const openSpy = spyOn(fs, "openSync").mockImplementation((path, ...rest) => {
        const fd = realOpenSync(path, ...(rest as [fs.OpenMode, fs.Mode?]));
        if (String(path) === lockPath) {
          lockFds.add(fd);
        }
        return fd;
      });
      const readSpy = spyOn(fs, "readSync").mockImplementation((fd, ...rest) => {
        if (lockFds.has(fd)) {
          const err = new Error(`simulated ${errnoCode} on lock read`) as NodeJS.ErrnoException;
          err.code = errnoCode;
          throw err;
        }
        return realReadSync(fd, ...(rest as [NodeJS.ArrayBufferView, number, number, number | null]));
      });
      try {
        expect(() => shortTimeoutStore.grant("antigravity", brainA)).toThrow(/timed out acquiring consent store lock/i);
      } finally {
        readSpy.mockRestore();
        openSpy.mockRestore();
      }
      expect(existsSync(lockPath)).toBe(true);
      const afterStat = lstatSync(lockPath, { bigint: true });
      expect(afterStat.dev).toBe(beforeStat.dev);
      expect(afterStat.ino).toBe(beforeStat.ino);
      expect(readFileSync(lockPath, "utf8")).toBe(livePayload);
    }

    // 2. Inject EACCES on openSync for the aged lock file -> MUST also fail closed and NOT reclaim!
    const realOpenSync = fs.openSync;
    const openErrSpy = spyOn(fs, "openSync").mockImplementation((path, ...rest) => {
      if (String(path) === lockPath) {
        const err = new Error("simulated EACCES on lock open") as NodeJS.ErrnoException;
        err.code = "EACCES";
        throw err;
      }
      return realOpenSync(path, ...(rest as [fs.OpenMode, fs.Mode?]));
    });
    try {
      expect(() => shortTimeoutStore.grant("antigravity", brainA)).toThrow(/timed out acquiring consent store lock/i);
    } finally {
      openErrSpy.mockRestore();
    }
    expect(existsSync(lockPath)).toBe(true);
    expect(readFileSync(lockPath, "utf8")).toBe(livePayload);

    // 3. Positive control: genuinely corrupt aged (>2s) bytes (both malformed JSON and oversized) ARE reclaimed cleanly.
    writeFileSync(lockPath, "{truncated-corrupt-bytes", { mode: 0o600 });
    utimesSync(lockPath, agedAt / 1000, agedAt / 1000);
    const store = createConsentStore({ configDir });
    expect(store.grant("antigravity", brainA).realpath).toBe(brainA);
    expect(existsSync(lockPath)).toBe(false);

    writeFileSync(lockPath, "X".repeat(5000), { mode: 0o600 });
    utimesSync(lockPath, agedAt / 1000, agedAt / 1000);
    expect(store.grant("antigravity", brainB).realpath).toBe(brainB);
    expect(existsSync(lockPath)).toBe(false);
  });

  test("indexes snapshot (dev, ino) identities in an O(1) Set across hundreds of duplicate stale entries and deduplicates on grant", () => {
    const root = fixture();
    const configDir = join(root, "o1-snapshot-index", "peekfeed");
    const brainDir = join(root, "brain-o1");
    const otherBrain = join(root, "brain-other-o1");
    mkdirSync(brainDir);
    mkdirSync(otherBrain);

    const store = createConsentStore({ configDir });
    const realGrant = store.grant("antigravity", brainDir);
    const realStat = lstatSync(brainDir, { bigint: true });

    // Seed 500 duplicate stale entries for the exact same (agent, realpath) plus the matching grant at the tail.
    const dupes: DirectoryConsent[] = [];
    for (let i = 0; i < 400; i++) {
      dupes.push({
        id: `stale-distinct-${i}`,
        agent: "antigravity",
        realpath: brainDir,
        dev: Number(realStat.dev) + 1,
        ino: Number(realStat.ino) + i + 1,
        grantedAt: 1_700_000_000_000 + i,
      });
    }
    for (let i = 0; i < 100; i++) {
      dupes.push({
        id: `stale-identical-${i}`,
        agent: "antigravity",
        realpath: brainDir,
        dev: Number(realStat.dev) + 2,
        ino: Number(realStat.ino) + 999,
        grantedAt: 1_700_000_100_000 + i,
      });
    }
    dupes.push(realGrant);
    writeConsentStoreFile(configDir, JSON.stringify(dupes) + "\n");

    const snap = store.snapshot();
    const arraySomeSpy = spyOn(Array.prototype, "some");
    const setHasSpy = spyOn(Set.prototype, "has");
    try {
      expect(snap.hasValidConsent("antigravity", brainDir)).toBe(true);
      expect(arraySomeSpy).not.toHaveBeenCalled();
      expect(setHasSpy).toHaveBeenCalledTimes(1);

      arraySomeSpy.mockClear();
      setHasSpy.mockClear();
      expect(snap.hasValidConsent("antigravity", otherBrain)).toBe(false);
      expect(arraySomeSpy).not.toHaveBeenCalled();
    } finally {
      arraySomeSpy.mockRestore();
      setHasSpy.mockRestore();
    }

    // Re-granting deduplicates all 500 duplicate stale entries down to the single valid grant.
    const kept = store.grant("antigravity", brainDir);
    expect(kept).toEqual(realGrant);
    expect(store.list()).toEqual([realGrant]);
  });

  test("refuses nonce binding when discovery is truncated by 256 newer foreign sessions hiding a second matching workspace session", async () => {
    const root = fixture();
    const workspaceDir = join(root, "bind-ws");
    const foreignDir = join(root, "bind-foreign");
    const claudeProjectsDir = join(root, "claude-bind-trunc");
    mkdirSync(join(workspaceDir, ".git"), { recursive: true });
    mkdirSync(join(foreignDir, ".git"), { recursive: true });
    mkdirSync(claudeProjectsDir, { recursive: true });

    const nonce = generateBindNonce();
    const baseTime = Date.now() - 10_000;
    const claudeBindExec = (cwd: string) => [
      {
        type: "assistant",
        cwd,
        gitBranch: "main",
        message: {
          role: "assistant",
          content: [{ type: "tool_use", id: "bind-trunc-1", name: "Bash", input: { command: `echo ${nonce}` } }],
        },
      },
      {
        type: "user",
        cwd,
        message: {
          role: "user",
          content: [{ type: "tool_result", tool_use_id: "bind-trunc-1", content: `${nonce}\n` }],
        },
      },
    ];

    // Two workspace sessions both executed the bind nonce, with 256 foreign sessions ranked between them.
    const newestMatch = writeJsonl(
      join(claudeProjectsDir, "proj", "ws-newest.jsonl"),
      baseTime,
      ...claudeBindExec(workspaceDir),
    );
    for (let i = 0; i < 256; i++) {
      writeJsonl(
        join(claudeProjectsDir, "proj", `foreign-ranked-${String(i).padStart(3, "0")}.jsonl`),
        baseTime - (i + 1) * 1_000,
        { type: "assistant", cwd: foreignDir, gitBranch: "other" },
      );
    }
    writeJsonl(
      join(claudeProjectsDir, "proj", "ws-oldest.jsonl"),
      baseTime - 300_000,
      ...claudeBindExec(workspaceDir),
    );

    const meta = await discoverSessionsWithMeta({
      workspaceDir,
      claudeProjectsDir,
      includeDefaultAgentDirs: false,
      limit: 200,
    });
    expect(meta.truncated).toBe(true);
    expect(meta.sessions.filter((s) => s.matchesWorkspace).map((s) => s.sourceLocation)).toEqual([newestMatch]);

    // findSessionByBindNonce MUST fail closed instead of falsely claiming `ws-newest` is a unique match.
    await expect(
      findSessionByBindNonce(nonce, {
        workspaceDir,
        claudeProjectsDir,
        includeDefaultAgentDirs: false,
      }),
    ).rejects.toBeInstanceOf(IncompleteBindScanError);

    // waitForBindNonce MUST fail fast on IncompleteBindScanError rather than spinning until timeout.
    const startedAt = Date.now();
    await expect(
      waitForBindNonce(nonce, {
        workspaceDir,
        claudeProjectsDir,
        includeDefaultAgentDirs: false,
        pollIntervalMs: 25,
        timeoutMs: 30_000,
      }),
    ).rejects.toBeInstanceOf(IncompleteBindScanError);
    expect(Date.now() - startedAt).toBeLessThan(5_000);

    // Also fail closed when maxCandidates clips eligible workspace candidates (even without discovery budget truncation).
    const smallClaudeDir = join(root, "claude-bind-cap");
    writeJsonl(join(smallClaudeDir, "proj", "ws-a.jsonl"), baseTime, ...claudeBindExec(workspaceDir));
    writeJsonl(join(smallClaudeDir, "proj", "ws-b.jsonl"), baseTime - 1_000, ...claudeBindExec(workspaceDir));
    await expect(
      findSessionByBindNonce(nonce, {
        workspaceDir,
        claudeProjectsDir: smallClaudeDir,
        includeDefaultAgentDirs: false,
        maxCandidates: 1,
      }),
    ).rejects.toBeInstanceOf(IncompleteBindScanError);

    // Without maxCandidates truncation, both matching sessions are scanned and trigger AmbiguousBindNonceError.
    await expect(
      findSessionByBindNonce(nonce, {
        workspaceDir,
        claudeProjectsDir: smallClaudeDir,
        includeDefaultAgentDirs: false,
      }),
    ).rejects.toBeInstanceOf(AmbiguousBindNonceError);

    // Positive control: untruncated scan with a single unique match still binds cleanly.
    const uniqueClaudeDir = join(root, "claude-bind-unique");
    const uniquePath = writeJsonl(
      join(uniqueClaudeDir, "proj", "ws-only.jsonl"),
      baseTime,
      ...claudeBindExec(workspaceDir),
    );
    writeJsonl(join(uniqueClaudeDir, "proj", "foreign-only.jsonl"), baseTime - 1_000, {
      type: "assistant",
      cwd: foreignDir,
      gitBranch: "other",
    });
    const bound = await findSessionByBindNonce(nonce, {
      workspaceDir,
      claudeProjectsDir: uniqueClaudeDir,
      includeDefaultAgentDirs: false,
    });
    expect(bound?.sourceLocation).toBe(uniquePath);
  });

  test("recovers safely from legacy numeric dev/ino > Number.MAX_SAFE_INTEGER entries while preserving and allowing revocation of unrelated valid grants", () => {
    const root = fixture();
    const configDir = join(root, "legacy-upgrade", "peekfeed");
    const validBrain = join(root, "valid-brain");
    const legacyInoBrain = join(root, "legacy-ino-brain");
    const legacyDevBrain = join(root, "legacy-dev-brain");
    mkdirSync(validBrain);
    mkdirSync(legacyInoBrain);
    mkdirSync(legacyDevBrain);

    const store = createConsentStore({ configDir });
    const validGrant = store.grant("antigravity", validBrain);
    const legacyInoStat = lstatSync(legacyInoBrain);
    const legacyDevStat = lstatSync(legacyDevBrain);

    // Simulate a legacy pre-BigInt consents.json written by origin/main containing numeric stat IDs above MAX_SAFE_INTEGER.
    const unsafeNumericId = Number.MAX_SAFE_INTEGER + 2; // 9007199254740992 (precision lost in float64)
    const legacyEntries = [
      {
        id: "legacy-unsafe-ino",
        agent: "antigravity",
        realpath: legacyInoBrain,
        dev: legacyInoStat.dev,
        ino: unsafeNumericId,
        grantedAt: 1_700_000_000_001,
      },
      validGrant,
      {
        id: "legacy-unsafe-dev",
        agent: "antigravity",
        realpath: legacyDevBrain,
        dev: unsafeNumericId,
        ino: legacyDevStat.ino,
        grantedAt: 1_700_000_000_002,
      },
    ];
    const storeFile = writeConsentStoreFile(configDir, JSON.stringify(legacyEntries) + "\n");

    // 1. Unrelated valid grant remains readable and active, while unverifiable legacy entries are discarded.
    expect(store.list()).toEqual([validGrant]);
    expect(store.hasValidConsent("antigravity", validBrain)).toBe(true);
    expect(store.hasValidConsent("antigravity", legacyInoBrain)).toBe(false);
    expect(store.hasValidConsent("antigravity", legacyDevBrain)).toBe(false);

    // Even if the filesystem currently reports BigInt(unsafeNumericId), the legacy precision-lost entry MUST require fresh consent.
    const realLstat = fs.lstatSync;
    const largeInoSpy = spyOn(fs, "lstatSync").mockImplementation((path, options) => {
      const stat = realLstat(path, options as Parameters<typeof realLstat>[1]);
      if (
        String(path) === legacyInoBrain &&
        options &&
        typeof options === "object" &&
        "bigint" in options &&
        options.bigint &&
        stat
      ) {
        stat.ino = BigInt(unsafeNumericId);
      }
      return stat;
    });
    try {
      expect(store.hasValidConsent("antigravity", legacyInoBrain)).toBe(false);
      expect(store.snapshot().hasValidConsent("antigravity", legacyInoBrain)).toBe(false);
      expect(store.snapshot().hasValidConsent("antigravity", validBrain)).toBe(true);
    } finally {
      largeInoSpy.mockRestore();
    }

    // 2. Unrelated valid grant can be revoked cleanly, and persistence prunes the unverifiable legacy entries on disk.
    expect(store.revoke(validGrant.id)).toEqual(validGrant);
    expect(store.hasValidConsent("antigravity", validBrain)).toBe(false);
    expect(store.list()).toEqual([]);
    expect(JSON.parse(readFileSync(storeFile, "utf8"))).toEqual([]);

    // 3. Re-seed legacy store and verify granting fresh consent for the legacy directory works cleanly and preserves the valid grant.
    writeConsentStoreFile(configDir, JSON.stringify(legacyEntries) + "\n");
    const freshInoSpy = spyOn(fs, "lstatSync").mockImplementation((path, options) => {
      const stat = realLstat(path, options as Parameters<typeof realLstat>[1]);
      if (
        String(path) === legacyInoBrain &&
        options &&
        typeof options === "object" &&
        "bigint" in options &&
        options.bigint &&
        stat
      ) {
        stat.ino = BigInt(Number.MAX_SAFE_INTEGER) + 3n;
      }
      return stat;
    });
    try {
      const freshGrant = store.grant("antigravity", legacyInoBrain);
      expect(freshGrant.ino).toBe((BigInt(Number.MAX_SAFE_INTEGER) + 3n).toString());
      expect(store.list()).toEqual([validGrant, freshGrant]);
      expect(store.hasValidConsent("antigravity", validBrain)).toBe(true);
      expect(store.hasValidConsent("antigravity", legacyInoBrain)).toBe(true);
      expect(store.hasValidConsent("antigravity", legacyDevBrain)).toBe(false);
    } finally {
      freshInoSpy.mockRestore();
    }
  });

  test("keeps all DirectoryConsentStore filesystem probes strictly inside synthetic fixture home under default bun test", () => {
    const baseTmp = existsSync("/tmp") ? "/tmp" : tmpdir();
    const isoHome = fixture(baseTmp);
    chmodSync(isoHome, 0o700);
    const root = fixture(baseTmp);
    const configDir = join(root, "isolated-config", "peekfeed");
    const brain = join(root, "isolated-brain");
    mkdirSync(brain);

    const realProcessHome = homedir();
    const agentNames = [".claude", ".codex", ".gemini", ".antigravity", ".t3"];
    const probedPaths: string[] = [];

    const realLstat = fs.lstatSync;
    const realRealpathNative = fs.realpathSync.native;
    const lstatSpy = spyOn(fs, "lstatSync").mockImplementation((path, ...rest) => {
      probedPaths.push(String(path));
      return realLstat(path, ...(rest as [fs.StatSyncOptions?]));
    });
    const realpathSpy = spyOn(fs.realpathSync, "native").mockImplementation((path, ...rest) => {
      probedPaths.push(String(path));
      return realRealpathNative(path, ...(rest as [fs.EncodingOption?]));
    });

    try {
      const store = createConsentStore({ configDir, homeDir: isoHome });
      const grant = store.grant("antigravity", brain);
      expect(store.list()).toEqual([grant]);
      expect(store.hasValidConsent("antigravity", brain)).toBe(true);
      expect(store.snapshot().hasValidConsent("antigravity", brain)).toBe(true);
      expect(store.revoke(grant.id)).toEqual(grant);
    } finally {
      lstatSpy.mockRestore();
      realpathSpy.mockRestore();
    }

    // Verify all 5 agent config dirs were probed inside isoHome and NEVER under realProcessHome.
    const agentProbes = probedPaths.filter((p) => agentNames.some((name) => p.includes(`/${name}`)));
    expect(agentProbes.length).toBeGreaterThan(0);
    for (const name of agentNames) {
      expect(probedPaths).toContain(join(isoHome, name));
    }
    for (const p of agentProbes) {
      expect(p.startsWith(isoHome)).toBe(true);
      if (realProcessHome !== isoHome) {
        expect(p.startsWith(realProcessHome)).toBe(false);
      }
    }
    if (realProcessHome !== isoHome && !root.startsWith(realProcessHome)) {
      for (const p of probedPaths) {
        expect(p.startsWith(realProcessHome)).toBe(false);
      }
    }

    // Also verify child workers using isolatedChildEnv() probe strictly inside synthetic home.
    const consentsModule = fileURLToPath(new URL("../src/adapters/consents.ts", import.meta.url));
    const childScript = [
      `import { homedir } from "node:os";`,
      `import { DirectoryConsentStore } from ${JSON.stringify(consentsModule)};`,
      `const store = new DirectoryConsentStore({ configDir: process.env.TEST_CONFIG_DIR });`,
      `store.list();`,
      `console.log(JSON.stringify({ home: homedir() }));`,
    ].join("\n");
    const childRes = spawnSync(process.execPath, ["-e", childScript], {
      env: isolatedChildEnv({ HOME: isoHome, XDG_CONFIG_HOME: join(isoHome, ".config"), TEST_CONFIG_DIR: configDir }),
      encoding: "utf8",
      timeout: 10_000,
    });
    expect(childRes.status).toBe(0);
    expect(JSON.parse(childRes.stdout.trim())).toEqual({ home: isoHome });
  });

  test("never steals a live paused writer's lock right before renameSync even after the corrupt grace period, while still reclaiming dead-PID locks", () => {
    const root = fixture();
    const configDir = join(root, "live-paused-rename", "peekfeed");
    const brainA = join(root, "brain-live-a");
    const brainB = join(root, "brain-live-b");
    const brainC = join(root, "brain-live-c");
    mkdirSync(brainA);
    mkdirSync(brainB);
    mkdirSync(brainC);

    const store = createConsentStore({ configDir });
    const grantA = store.grant("antigravity", brainA);
    const lockPath = join(configDir, ".consents.lock");
    const consentsModule = fileURLToPath(new URL("../src/adapters/consents.ts", import.meta.url));

    // Pause Writer 1 AFTER its final verifyHeldLock/destination check, immediately before renameSync(tmp, consents.json).
    const realRenameSync = fs.renameSync;
    let contenderResult: { ok: boolean; message?: string } | undefined;
    let lockStatBeforeContender: fs.BigIntStats | undefined;
    let lockContentBeforeContender = "";
    let paused = false;

    const renameSpy = spyOn(fs, "renameSync").mockImplementation((oldPath, newPath) => {
      if (!paused && String(newPath) === join(configDir, "consents.json")) {
        paused = true;
        // Age the live writer's lock file mtime far past LOCK_CORRUPT_GRACE_MS (2s -> 60s old).
        const agedAt = Date.now() - 60_000;
        utimesSync(lockPath, agedAt / 1000, agedAt / 1000);
        lockStatBeforeContender = lstatSync(lockPath, { bigint: true });
        lockContentBeforeContender = readFileSync(lockPath, "utf8");

        // Spawn a REAL separate OS contender process so process.kill(writerPid, 0) checks cross-process liveness.
        const contenderScript = [
          `import { DirectoryConsentStore } from ${JSON.stringify(consentsModule)};`,
          `const store = new DirectoryConsentStore({ configDir: process.env.TEST_CONFIG_DIR, lockTimeoutMs: 120 });`,
          `try {`,
          `  store.revoke(process.env.TEST_REVOKE_ID);`,
          `  console.log(JSON.stringify({ ok: true }));`,
          `} catch (err) {`,
          `  console.log(JSON.stringify({ ok: false, message: err instanceof Error ? err.message : String(err) }));`,
          `}`,
        ].join("\n");
        const res = spawnSync(process.execPath, ["-e", contenderScript], {
          env: isolatedChildEnv({ TEST_CONFIG_DIR: configDir, TEST_REVOKE_ID: grantA.id }),
          encoding: "utf8",
          timeout: 10_000,
        });
        expect(res.status).toBe(0);
        contenderResult = JSON.parse(res.stdout.trim()) as { ok: boolean; message?: string };

        // Live paused writer's lock MUST remain untouched (same dev/ino and content).
        expect(existsSync(lockPath)).toBe(true);
        const afterContenderStat = lstatSync(lockPath, { bigint: true });
        expect(afterContenderStat.dev).toBe(lockStatBeforeContender.dev);
        expect(afterContenderStat.ino).toBe(lockStatBeforeContender.ino);
        expect(readFileSync(lockPath, "utf8")).toBe(lockContentBeforeContender);
      }
      return realRenameSync(oldPath, newPath);
    });

    let grantB: DirectoryConsent;
    try {
      grantB = store.grant("antigravity", brainB);
    } finally {
      renameSpy.mockRestore();
    }

    expect(paused).toBe(true);
    expect(contenderResult?.ok).toBe(false);
    expect(contenderResult?.message).toMatch(/timed out acquiring consent store lock/i);
    expect(existsSync(lockPath)).toBe(false);
    // Writer 1 completed cleanly and preserved both grantA and grantB with zero lost updates.
    expect(store.list()).toEqual([grantA, grantB]);

    // Contrast: once a same-namespace holder PID is confirmed dead (ESRCH), a contender cleanly reclaims the lock.
    const deadHolder = spawnSync(process.execPath, ["-e", "process.exit(0)"], {
      env: isolatedChildEnv(),
    });
    expect(deadHolder.status).toBe(0);
    const localNs = getCurrentProcessNamespaceIdentity();
    writeFileSync(
      lockPath,
      JSON.stringify({ pid: deadHolder.pid, token: "dead-holder-token", createdAt: Date.now(), ...(localNs ?? {}) }) + "\n",
      { mode: 0o600 },
    );
    const grantC = store.grant("antigravity", brainC);
    expect(store.list()).toEqual([grantA, grantB, grantC]);
    expect(existsSync(lockPath)).toBe(false);
  });

  test("fails closed on non-local /etc/nsswitch.conf sources (SSSD/LDAP/compat/systemd) and extended POSIX ACLs in UPG checks", () => {
    // 1. /etc/nsswitch.conf local-only parser unit tests.
    expect(parseNsswitchLocalOnly("passwd: files\ngroup: files\n")).toBe(true);
    expect(parseNsswitchLocalOnly("passwd: files # local only\ngroup: files\nhosts: files dns\n")).toBe(true);
    expect(parseNsswitchLocalOnly("passwd: files [SUCCESS=return]\ngroup: files\ninitgroups: files\n")).toBe(true);

    // Non-local NSS sources MUST fail closed.
    expect(parseNsswitchLocalOnly("passwd: files sss\ngroup: files\n")).toBe(false);
    expect(parseNsswitchLocalOnly("passwd: files\ngroup: files ldap\n")).toBe(false);
    expect(parseNsswitchLocalOnly("passwd: files systemd\ngroup: files systemd\n")).toBe(false);
    expect(parseNsswitchLocalOnly("passwd: compat\ngroup: compat\n")).toBe(false);
    expect(parseNsswitchLocalOnly("passwd: files\ngroup: files\ninitgroups: files sss\n")).toBe(false);
    expect(parseNsswitchLocalOnly("passwd: files[NOTFOUND=return] sss\ngroup: files\n")).toBe(false);
    expect(parseNsswitchLocalOnly("passwd: files \\\n  ldap\ngroup: files\n")).toBe(false);
    expect(parseNsswitchLocalOnly("passwd: files\n")).toBe(false); // missing group
    expect(parseNsswitchLocalOnly("group: files\n")).toBe(false); // missing passwd
    expect(parseNsswitchLocalOnly("passwd: files\ngroup: files\ngroup: files sss\n")).toBe(false); // duplicate

    // 2. getfacl minimal-only parser unit tests.
    expect(parseGetfaclMinimalOnly("user::rwx\ngroup::rwx\nother::r-x\n")).toBe(true);
    expect(parseGetfaclMinimalOnly("user::rwx\ngroup::r-x\nother::---\n")).toBe(true);
    expect(parseGetfaclMinimalOnly("user::rwx\nuser:1001:rwx\ngroup::rwx\nmask::rwx\nother::r-x\n")).toBe(false);
    expect(parseGetfaclMinimalOnly("user::rwx\ngroup::rwx\ngroup:2000:rwx\nmask::rwx\nother::r-x\n")).toBe(false);
    expect(parseGetfaclMinimalOnly("user::rwx\ngroup::rwx\nother::r-x\ndefault:user::rwx\n")).toBe(false);
    expect(parseGetfaclMinimalOnly("")).toBe(false);
    expect(parseGetfaclMinimalOnly("user::rwx\ngroup::rwx\n")).toBe(false); // missing other

    // 3. On Linux hosts with /usr/bin/getfacl + setfacl + ACL-enabled tmpdir, verify real end-to-end ACL enforcement.
    if (process.platform === "linux" && existsSync("/usr/bin/getfacl")) {
      const root = fixture();
      const currentUid = BigInt(process.getuid!());
      const upgHome = join(root, "real-acl-home");
      const upgDotConfig = join(upgHome, ".config");
      const upgConfigDir = join(upgDotConfig, "peekfeed");
      const brain = join(root, "real-acl-brain");
      mkdirSync(upgHome, { mode: 0o700 });
      chmodSync(upgHome, 0o700);
      mkdirSync(upgDotConfig, { mode: 0o775 });
      chmodSync(upgDotConfig, 0o775);
      mkdirSync(brain);

      // Uses default checkPosixNoExtendedAcl (real /usr/bin/getfacl) on a clean 0775 ancestor -> succeeds.
      const realAclStore = createConsentStore({
        configDir: upgConfigDir,
        lookupGroupMembers: () => new Set<bigint>([currentUid]),
      });
      const grant = realAclStore.grant("antigravity", brain);
      expect(realAclStore.list()).toEqual([grant]);

      // If setfacl is supported on this filesystem, add an extended ACL entry and verify fail-closed rejection.
      const setAcl = spawnSync("setfacl", ["-m", "u:0:rx", upgDotConfig], { encoding: "utf8" });
      if (setAcl.status === 0) {
        expect(() => realAclStore.list()).toThrow(/extended ACL|group-writable/i);
        expect(() => realAclStore.grant("antigravity", brain)).toThrow(/extended ACL|group-writable/i);
        spawnSync("setfacl", ["-b", upgDotConfig], { encoding: "utf8" });
        expect(realAclStore.list()).toEqual([grant]);
      }
    }
  });

  test("rejects launcher nonce bind on truncated snapshot with 2 visible recent workspace sessions and a 3rd hidden behind metadata budget, while preserving manual selection", async () => {
    const root = fixture();
    const workspaceDir = join(root, "repo-three-trunc");
    const foreignDir = join(root, "repo-three-foreign");
    const claudeProjectsDir = join(root, "claude-three-trunc");
    mkdirSync(join(workspaceDir, ".git"), { recursive: true, mode: 0o755 });
    mkdirSync(join(foreignDir, ".git"), { recursive: true });
    mkdirSync(claudeProjectsDir, { recursive: true });

    const nonce = generateBindNonce();
    const baseTime = Date.now() - 10_000;
    const claudeBindExec = (cwd: string) => [
      {
        type: "assistant",
        cwd,
        gitBranch: "main",
        message: {
          role: "assistant",
          content: [{ type: "tool_use", id: "bind-ambig-1", name: "Bash", input: { command: `echo ${nonce}` } }],
        },
      },
      {
        type: "user",
        cwd,
        message: {
          role: "user",
          content: [{ type: "tool_result", tool_use_id: "bind-ambig-1", content: `${nonce}\n` }],
        },
      },
    ];

    // 2 visible recent workspace sessions (visible #1 has the nonce, visible #2 does not),
    // 120 foreign sessions exhausting the default 120-read budget, and a 3rd workspace session
    // behind the metadata budget that ALSO executed the same nonce.
    writeJsonl(
      join(claudeProjectsDir, "proj", "ws-visible-1.jsonl"),
      baseTime,
      ...claudeBindExec(workspaceDir),
    );
    writeJsonl(
      join(claudeProjectsDir, "proj", "ws-visible-2.jsonl"),
      baseTime - 5_000,
      { type: "assistant", cwd: workspaceDir, gitBranch: "main" },
    );
    for (let i = 0; i < 120; i++) {
      writeJsonl(
        join(claudeProjectsDir, "proj", `foreign-pad-${String(i).padStart(3, "0")}.jsonl`),
        baseTime - 10_000 - i * 500,
        { type: "assistant", cwd: foreignDir, gitBranch: "other" },
      );
    }
    writeJsonl(
      join(claudeProjectsDir, "proj", "ws-hidden-3.jsonl"),
      baseTime - 120_000,
      ...claudeBindExec(workspaceDir),
    );

    const launcher = new PeekfeedLauncherServer({
      workspaceDir,
      discoverOptions: {
        workspaceDir,
        claudeProjectsDir,
        includeDefaultAgentDirs: false,
      },
      consentStore: createConsentStore({ configDir: join(root, "launcher-three-cfg", "peekfeed") }),
      controlFilePath: join(root, "launcher-three-rt", "launcher.json"),
      renderHtml: () => "",
      tunnelBinaryPath: join(root, "absent-cloudflared"),
    });
    try {
      const started = await launcher.start();
      const exchangeRes = await fetch(`${started.localUrl}/api/launcher/bootstrap`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Origin: started.localUrl,
          "Sec-Fetch-Site": "same-origin",
        },
        body: JSON.stringify({ bootstrap: started.bootstrapToken }),
      });
      expect(exchangeRes.status).toBe(200);
      const { sessionBearer } = (await exchangeRes.json()) as { sessionBearer: string };

      const sessionsRes = await fetch(`${started.localUrl}/api/launcher/sessions`, {
        headers: {
          Authorization: `Bearer ${sessionBearer}`,
          "Sec-Fetch-Site": "same-origin",
        },
      });
      expect(sessionsRes.status).toBe(200);
      const snapshot = (await sessionsRes.json()) as {
        snapshotId: string;
        sessions: Array<{ pin: string; matchesWorkspace: boolean }>;
        ambiguous: boolean;
        ambiguousPins: string[];
        focus: string | null;
        truncated: boolean;
      };
      expect(snapshot.truncated).toBe(true);
      expect(snapshot.ambiguous).toBe(true);
      expect(snapshot.ambiguousPins).toHaveLength(2);
      expect(snapshot.focus).toBeNull();

      // POST /api/launcher/bind MUST reject this truncated generation both without pins and with ambiguousPins.
      for (const payload of [
        { snapshotId: snapshot.snapshotId },
        { snapshotId: snapshot.snapshotId, pins: snapshot.ambiguousPins },
      ]) {
        const bindRes = await fetch(`${started.localUrl}/api/launcher/bind`, {
          method: "POST",
          headers: {
            Authorization: `Bearer ${sessionBearer}`,
            "Content-Type": "application/json",
            Origin: started.localUrl,
            "Sec-Fetch-Site": "same-origin",
          },
          body: JSON.stringify(payload),
        });
        expect(bindRes.status).toBe(409);
        const errBody = (await bindRes.json()) as { error?: string; code?: string };
        expect(errBody.code ?? errBody.error).toBe("discovery_truncated");
      }

      // Manual selection of a visible pinned session still starts cleanly.
      const startRes = await fetch(`${started.localUrl}/api/launcher/start`, {
        method: "POST",
        headers: {
          Authorization: `Bearer ${sessionBearer}`,
          "Content-Type": "application/json",
          Origin: started.localUrl,
          "Sec-Fetch-Site": "same-origin",
        },
        body: JSON.stringify({
          clientRequestId: "22222222-2222-4222-8222-222222222222",
          target: { kind: "discovered", pin: snapshot.ambiguousPins[0]! },
          online: false,
          shareAll: false,
        }),
      });
      expect(startRes.status).toBe(200);
    } finally {
      await launcher.close();
    }
  });

  test("marks discovery truncated on 31 recent workspace transcripts (default limit 30) and preserves verified foreign bind candidates past 199 unresolved transcripts", async () => {
    const root = fixture();
    const workspaceDir = join(root, "repo-31-ws");
    const foreignDir = join(root, "repo-31-foreign");
    const claude31Dir = join(root, "claude-31");
    mkdirSync(join(workspaceDir, ".git"), { recursive: true });
    mkdirSync(join(foreignDir, ".git"), { recursive: true });
    mkdirSync(claude31Dir, { recursive: true });

    const baseTime = Date.now() - 10_000;
    for (let i = 0; i < 31; i++) {
      writeJsonl(
        join(claude31Dir, "proj", `ws-${String(i).padStart(2, "0")}.jsonl`),
        baseTime - i * 1_000,
        { type: "assistant", cwd: workspaceDir, gitBranch: "main" },
      );
    }

    // Subcase A: 31 workspace transcripts with default limit 30 -> canStopForMtime skips #31 and MUST set truncated: true.
    const meta31 = await discoverSessionsWithMeta({
      workspaceDir,
      claudeProjectsDir: claude31Dir,
      includeDefaultAgentDirs: false,
    });
    expect(meta31.sessions).toHaveLength(30);
    expect(meta31.truncated).toBe(true);

    const legacy31 = await discoverSessions({
      workspaceDir,
      claudeProjectsDir: claude31Dir,
      includeDefaultAgentDirs: false,
    });
    expect(isDiscoveryTruncated(legacy31)).toBe(true);
    expect(pickBestWorkspaceSession(legacy31)).toBeUndefined();
    await expect(
      resolveAutoDetectedShareSession({
        workspaceDir,
        claudeProjectsDir: claude31Dir,
        includeDefaultAgentDirs: false,
      }),
    ).rejects.toThrow(/truncated/i);

    // Also verify workspace-local generic transcripts (31 files) set truncated: true.
    const genericWs = join(root, "repo-31-generic");
    mkdirSync(join(genericWs, ".git"), { recursive: true });
    for (let i = 0; i < 31; i++) {
      writeJsonl(
        join(genericWs, ".peekfeed", `stream-${String(i).padStart(2, "0")}.jsonl`),
        baseTime - i * 1_000,
        { id: `ev-${i}`, ts: baseTime - i * 1_000, kind: "message", role: "assistant", text: "hi" },
      );
    }
    const genericMeta31 = await discoverSessionsWithMeta({
      workspaceDir: genericWs,
      includeDefaultAgentDirs: false,
    });
    expect(genericMeta31.sessions).toHaveLength(30);
    expect(genericMeta31.truncated).toBe(true);

    // Subcase B: allowAnyWorkspace: true with 199 newer unresolved transcripts + 2 verified foreign transcripts
    // (total 201 <= 256 metadata read budget). Both verified sessions contain the nonce.
    const claude201Dir = join(root, "claude-199-unresolved");
    const nonce = generateBindNonce();
    const claudeBindExec = (cwd: string) => [
      {
        type: "assistant",
        cwd,
        gitBranch: "main",
        message: {
          role: "assistant",
          content: [{ type: "tool_use", id: "bind-201-1", name: "Bash", input: { command: `echo ${nonce}` } }],
        },
      },
      {
        type: "user",
        cwd,
        message: {
          role: "user",
          content: [{ type: "tool_result", tool_use_id: "bind-201-1", content: `${nonce}\n` }],
        },
      },
    ];
    for (let i = 0; i < 199; i++) {
      writeJsonl(
        join(claude201Dir, "proj", `unresolved-${String(i).padStart(3, "0")}.jsonl`),
        baseTime - i * 100,
        { type: "summary", summary: `Unresolved session ${i}` },
      );
    }
    const verifiedForeign1 = writeJsonl(
      join(claude201Dir, "proj", "foreign-verified-1.jsonl"),
      baseTime - 30_000,
      ...claudeBindExec(foreignDir),
    );
    const verifiedForeign2 = writeJsonl(
      join(claude201Dir, "proj", "foreign-verified-2.jsonl"),
      baseTime - 31_000,
      ...claudeBindExec(foreignDir),
    );

    // Unfiltered discoverSessionsWithMeta(limit: 200) drops the 201st session and MUST report truncated: true.
    const unfiltered200 = await discoverSessionsWithMeta({
      workspaceDir,
      claudeProjectsDir: claude201Dir,
      includeDefaultAgentDirs: false,
      limit: 200,
    });
    expect(unfiltered200.sessions).toHaveLength(200);
    expect(unfiltered200.truncated).toBe(true);

    // findSessionByBindNonce(allowAnyWorkspace: true) MUST NOT return foreign-verified-1 as a unique match;
    // with pre-collector eligibility filtering, both verified foreign sessions are inspected -> AmbiguousBindNonceError.
    await expect(
      findSessionByBindNonce(nonce, {
        workspaceDir,
        claudeProjectsDir: claude201Dir,
        includeDefaultAgentDirs: false,
        allowAnyWorkspace: true,
      }),
    ).rejects.toBeInstanceOf(AmbiguousBindNonceError);

    // If only the 2nd verified foreign session contains the nonce (1st does not), pre-collector eligibility
    // ensures it is still found cleanly rather than dropped by the 199 unresolved transcripts.
    writeJsonl(verifiedForeign1, baseTime - 30_000, { type: "assistant", cwd: foreignDir, gitBranch: "other" });
    const uniqueForeign = await findSessionByBindNonce(nonce, {
      workspaceDir,
      claudeProjectsDir: claude201Dir,
      includeDefaultAgentDirs: false,
      allowAnyWorkspace: true,
    });
    expect(uniqueForeign?.sourceLocation).toBe(verifiedForeign2);
  });

  test("refuses unique bind match on candidate read EIO/unexpected EOF and loops to complete short reads within byte budget", async () => {
    const root = fixture();
    const workspaceDir = join(root, "repo-bind-io");
    const claudeDir = join(root, "claude-bind-io");
    mkdirSync(join(workspaceDir, ".git"), { recursive: true });
    mkdirSync(claudeDir, { recursive: true });

    const nonce = generateBindNonce();
    const baseTime = Date.now() - 5_000;
    const claudeBindExec = (cwd: string, pad: string) => [
      {
        type: "assistant",
        cwd,
        gitBranch: "main",
        message: {
          role: "assistant",
          content: [
            { type: "text", text: pad },
            { type: "tool_use", id: "bind-io-1", name: "Bash", input: { command: `echo ${nonce}` } },
          ],
        },
      },
      {
        type: "user",
        cwd,
        message: {
          role: "user",
          content: [{ type: "tool_result", tool_use_id: "bind-io-1", content: `${nonce}\n` }],
        },
      },
    ];

    const sess1 = writeJsonl(
      join(claudeDir, "proj", "cand-1.jsonl"),
      baseTime,
      ...claudeBindExec(workspaceDir, "a".repeat(250)),
    );
    const sess2 = writeJsonl(
      join(claudeDir, "proj", "cand-2.jsonl"),
      baseTime - 1_000,
      ...claudeBindExec(workspaceDir, "b".repeat(250)),
    );
    const stat1 = lstatSync(sess1);
    const stat2 = lstatSync(sess2);
    const pinnedCandidates = [
      { sourceLocation: sess1, agent: "claude" as const, dev: stat1.dev, ino: stat1.ino },
      { sourceLocation: sess2, agent: "claude" as const, dev: stat2.dev, ino: stat2.ino },
    ];

    // 1. Transient EIO reading candidate 2: BOTH scanCandidatesForBindNonce and findSessionByBindNonce
    // MUST throw IncompleteBindScanError instead of falsely returning candidate 1 as unique.
    const realReadSync = fs.readSync;
    let injectEio = true;
    const eioSpy = spyOn(fs, "readSync").mockImplementation((fd, buffer, offset, length, position) => {
      if (injectEio && typeof position === "number") {
        try {
          const st = fs.fstatSync(fd);
          if (st.ino === stat2.ino && st.dev === stat2.dev) {
            const err = new Error("Synthetic EIO on candidate 2") as NodeJS.ErrnoException;
            err.code = "EIO";
            throw err;
          }
        } catch (err) {
          if ((err as NodeJS.ErrnoException).code === "EIO") throw err;
        }
      }
      return realReadSync(fd, buffer, offset, length, position);
    });
    try {
      expect(() => scanCandidatesForBindNonce(nonce, pinnedCandidates)).toThrow(IncompleteBindScanError);
      await expect(
        findSessionByBindNonce(nonce, {
          workspaceDir,
          claudeProjectsDir: claudeDir,
          includeDefaultAgentDirs: false,
        }),
      ).rejects.toBeInstanceOf(IncompleteBindScanError);

      // Inject EIO ONLY after discovery (during bind scan) via onCandidatesDiscovered so both candidates are discovered.
      injectEio = false;
      await expect(
        findSessionByBindNonce(nonce, {
          workspaceDir,
          claudeProjectsDir: claudeDir,
          includeDefaultAgentDirs: false,
          onCandidatesDiscovered: () => {
            injectEio = true;
          },
        }),
      ).rejects.toBeInstanceOf(IncompleteBindScanError);
    } finally {
      eioSpy.mockRestore();
    }

    // 2. Short reads (32 bytes per readSync call): MUST loop to read the full planned tail window within maxScanBytes.
    let shortReadCalls = 0;
    const shortReadSpy = spyOn(fs, "readSync").mockImplementation((fd, buffer, offset, length, position) => {
      if (typeof position === "number" && typeof length === "number" && length > 32) {
        shortReadCalls++;
        return realReadSync(fd, buffer, offset, 32, position);
      }
      return realReadSync(fd, buffer, offset, length, position);
    });
    try {
      // With both candidates containing the nonce under short reads -> AmbiguousBindNonceError (neither missed!).
      expect(() => scanCandidatesForBindNonce(nonce, pinnedCandidates)).toThrow(AmbiguousBindNonceError);
      expect(shortReadCalls).toBeGreaterThan(4);

      // With only candidate 1 containing the nonce -> loops through short reads and finds candidate 1 cleanly.
      shortReadCalls = 0;
      const single = scanCandidatesForBindNonce(nonce, [pinnedCandidates[0]!]);
      expect(single?.sourceLocation).toBe(sess1);
      expect(shortReadCalls).toBeGreaterThan(2);
    } finally {
      shortReadSpy.mockRestore();
    }

    // 3. Unexpected EOF mid-tail on candidate 2 (after partial short read) MUST NOT count as verified non-match.
    const seenCand2Fds = new Set<number>();
    const eofSpy = spyOn(fs, "readSync").mockImplementation((fd, buffer, offset, length, position) => {
      if (typeof position === "number") {
        try {
          const st = fs.fstatSync(fd);
          if (st.ino === stat2.ino && st.dev === stat2.dev) {
            if (!seenCand2Fds.has(fd)) {
              seenCand2Fds.add(fd);
              return realReadSync(fd, buffer, offset, Math.min(16, length ?? 16), position);
            }
            return 0; // Unexpected EOF before full planned window
          }
        } catch {
          // ignore
        }
      }
      return realReadSync(fd, buffer, offset, length, position);
    });
    try {
      expect(() => scanCandidatesForBindNonce(nonce, pinnedCandidates)).toThrow(IncompleteBindScanError);
    } finally {
      eofSpy.mockRestore();
    }

    // 4. End-to-end launcher GET /api/launcher/bind/:nonce under transient EIO on candidate 2 stays pending
    // (never falsely reports candidate 1 as matched), then detects 409 ambiguous_bind_nonce once EIO recovers.
    const launcher = new PeekfeedLauncherServer({
      workspaceDir,
      discoverOptions: {
        workspaceDir,
        claudeProjectsDir: claudeDir,
        includeDefaultAgentDirs: false,
      },
      consentStore: createConsentStore({ configDir: join(root, "launcher-bind-eio-cfg", "peekfeed") }),
      controlFilePath: join(root, "launcher-bind-eio-rt", "launcher.json"),
      renderHtml: () => "",
      tunnelBinaryPath: join(root, "absent-cloudflared"),
    });
    try {
      const started = await launcher.start();
      const { sessionBearer } = (await (
        await fetch(`${started.localUrl}/api/launcher/bootstrap`, {
          method: "POST",
          headers: {
            "Content-Type": "application/json",
            Origin: started.localUrl,
            "Sec-Fetch-Site": "same-origin",
          },
          body: JSON.stringify({ bootstrap: started.bootstrapToken }),
        })
      ).json()) as { sessionBearer: string };
      const snap = (await (
        await fetch(`${started.localUrl}/api/launcher/sessions`, {
          headers: { Authorization: `Bearer ${sessionBearer}`, "Sec-Fetch-Site": "same-origin" },
        })
      ).json()) as { snapshotId: string; ambiguousPins: string[] };
      expect(snap.ambiguousPins).toHaveLength(2);

      const bindCreated = (await (
        await fetch(`${started.localUrl}/api/launcher/bind`, {
          method: "POST",
          headers: {
            Authorization: `Bearer ${sessionBearer}`,
            "Content-Type": "application/json",
            Origin: started.localUrl,
            "Sec-Fetch-Site": "same-origin",
          },
          body: JSON.stringify({ snapshotId: snap.snapshotId, pins: snap.ambiguousPins }),
        })
      ).json()) as { nonce: string };

      const liveExec = (cwd: string) =>
        [
          {
            type: "assistant",
            cwd,
            gitBranch: "main",
            message: {
              role: "assistant",
              content: [{ type: "tool_use", id: "live-bind-1", name: "Bash", input: { command: `echo ${bindCreated.nonce}` } }],
            },
          },
          {
            type: "user",
            cwd,
            message: {
              role: "user",
              content: [{ type: "tool_result", tool_use_id: "live-bind-1", content: `${bindCreated.nonce}\n` }],
            },
          },
        ]
          .map((record) => JSON.stringify(record) + "\n")
          .join("");
      fs.appendFileSync(sess1, liveExec(workspaceDir));
      fs.appendFileSync(sess2, liveExec(workspaceDir));

      let failCand2 = true;
      const pollEioSpy = spyOn(fs, "readSync").mockImplementation((fd, buffer, offset, length, position) => {
        if (failCand2 && typeof position === "number") {
          try {
            const st = fs.fstatSync(fd);
            if (st.ino === stat2.ino && st.dev === stat2.dev) {
              const err = new Error("Synthetic transient EIO during bind poll") as NodeJS.ErrnoException;
              err.code = "EIO";
              throw err;
            }
          } catch (err) {
            if ((err as NodeJS.ErrnoException).code === "EIO") throw err;
          }
        }
        return realReadSync(fd, buffer, offset, length, position);
      });
      try {
        const firstPoll = await fetch(`${started.localUrl}/api/launcher/bind/${bindCreated.nonce}`, {
          headers: { Authorization: `Bearer ${sessionBearer}`, "Sec-Fetch-Site": "same-origin" },
        });
        expect(firstPoll.status).toBe(200);
        const firstBody = (await firstPoll.json()) as { status: string; matched: boolean; incompleteScan?: boolean };
        expect(firstBody).toMatchObject({ status: "pending", matched: false, incompleteScan: true });

        // Once transient EIO clears, next poll reads both candidates and returns 409 ambiguous_bind_nonce.
        failCand2 = false;
        const secondPoll = await fetch(`${started.localUrl}/api/launcher/bind/${bindCreated.nonce}`, {
          headers: { Authorization: `Bearer ${sessionBearer}`, "Sec-Fetch-Site": "same-origin" },
        });
        expect(secondPoll.status).toBe(409);
        expect(await secondPoll.json()).toEqual({ error: "ambiguous_bind_nonce" });
      } finally {
        pollEioSpy.mockRestore();
      }
    } finally {
      await launcher.close();
    }
  });

  test("recovers cleanly after a one-shot verifyHeldLock read error so subsequent grant/revoke in the same process succeeds", () => {
    const root = fixture();
    const configDir = join(root, "oneshot-io-recover", "peekfeed");
    const brainA = join(root, "oneshot-brain-a");
    const brainB = join(root, "oneshot-brain-b");
    mkdirSync(brainA);
    mkdirSync(brainB);

    const store = createConsentStore({ configDir, lockTimeoutMs: 250 });
    const grantA = store.grant("antigravity", brainA);
    const lockPath = join(configDir, ".consents.lock");

    // Case 1: One-shot EIO on the first lock-file read during verifyHeldLock (post-link or pre-write).
    const realReadSync = fs.readSync;
    let failedOnce = false;
    const readSpy = spyOn(fs, "readSync").mockImplementation((fd, buffer, offset, length, position) => {
      if (!failedOnce && existsSync(lockPath)) {
        try {
          const lockStat = lstatSync(lockPath, { bigint: true });
          const fdStat = fs.fstatSync(fd, { bigint: true });
          if (fdStat.dev === lockStat.dev && fdStat.ino === lockStat.ino) {
            failedOnce = true;
            const err = new Error("Synthetic one-shot EIO reading held lock") as NodeJS.ErrnoException;
            err.code = "EIO";
            throw err;
          }
        } catch (err) {
          if ((err as NodeJS.ErrnoException).code === "EIO") throw err;
        }
      }
      return realReadSync(fd, buffer, offset, length, position);
    });

    try {
      expect(() => store.revoke(grantA.id)).toThrow(/lock ownership lost|directory changed/i);
    } finally {
      readSpy.mockRestore();
    }

    expect(failedOnce).toBe(true);
    // Cleanup independently reverified pinned inode/PID/token after I/O recovered and released the lock!
    expect(existsSync(lockPath)).toBe(false);
    // Failed revoke did not mutate consents.json.
    expect(store.list()).toEqual([grantA]);

    // A second operation in the SAME process succeeds immediately without waiting for process exit.
    expect(store.revoke(grantA.id)).toEqual(grantA);
    expect(store.list()).toEqual([]);
    const grantB = store.grant("antigravity", brainB);
    expect(store.list()).toEqual([grantB]);
    expect(existsSync(lockPath)).toBe(false);

    // Case 2: One-shot EIO on the 2nd verifyHeldLock call (inside persistUnlocked, after acquireWriteLock succeeded).
    // Each readBoundedUtf8() does 2 readSync calls (payload + EOF), so the 2nd verifyHeldLock begins at read #3.
    let lockReadsSeen = 0;
    let failedInPersist = false;
    const persistReadSpy = spyOn(fs, "readSync").mockImplementation((fd, buffer, offset, length, position) => {
      if (!failedInPersist && existsSync(lockPath)) {
        try {
          const lockStat = lstatSync(lockPath, { bigint: true });
          const fdStat = fs.fstatSync(fd, { bigint: true });
          if (fdStat.dev === lockStat.dev && fdStat.ino === lockStat.ino) {
            lockReadsSeen++;
            if (lockReadsSeen === 3) {
              failedInPersist = true;
              const err = new Error("Synthetic one-shot EIO in persistUnlocked verifyHeldLock") as NodeJS.ErrnoException;
              err.code = "EIO";
              throw err;
            }
          }
        } catch (err) {
          if ((err as NodeJS.ErrnoException).code === "EIO") throw err;
        }
      }
      return realReadSync(fd, buffer, offset, length, position);
    });
    try {
      expect(() => store.revoke(grantB.id)).toThrow(/lock ownership lost/i);
    } finally {
      persistReadSpy.mockRestore();
    }

    expect(failedInPersist).toBe(true);
    expect(existsSync(lockPath)).toBe(false);
    expect(store.list()).toEqual([grantB]);
    // Revocation immediately succeeds in the same process after recovery.
    expect(store.revoke(grantB.id)).toEqual(grantB);
    expect(store.list()).toEqual([]);
  });

  test("scopes PID liveness checks to verified common host and PID namespace so cross-namespace contenders cannot steal a live writer's lock", () => {
    const root = fixture();
    const configDir = join(root, "cross-pidns", "peekfeed");
    const brainA = join(root, "pidns-brain-a");
    const brainB = join(root, "pidns-brain-b");
    const brainC = join(root, "pidns-brain-c");
    mkdirSync(brainA);
    mkdirSync(brainB);
    mkdirSync(brainC);

    const nsContainerA = { bootId: "boot-shared-host-1", pidNs: "pid:[4026531001]" };
    const nsContainerB = { bootId: "boot-shared-host-1", pidNs: "pid:[4026532002]" };
    const nsOtherHost = { bootId: "boot-other-host-2", pidNs: "pid:[4026531001]" };

    const storeA = createConsentStore({
      configDir,
      lockTimeoutMs: 120,
      getProcessNamespace: () => nsContainerA,
    });
    const storeB = createConsentStore({
      configDir,
      lockTimeoutMs: 120,
      getProcessNamespace: () => nsContainerB,
    });
    const storeOtherHost = createConsentStore({
      configDir,
      lockTimeoutMs: 120,
      getProcessNamespace: () => nsOtherHost,
    });
    const storeUnknownNs = createConsentStore({
      configDir,
      lockTimeoutMs: 120,
      getProcessNamespace: () => undefined,
    });

    const grantA = storeA.grant("antigravity", brainA);
    const lockPath = join(configDir, ".consents.lock");

    // 1. Pause Container A right before renameSync; make kill(holderPid, 0) return ESRCH as seen from Container B.
    // Container B MUST NOT steal Container A's lock despite ESRCH and aged mtime.
    const realRenameSync = fs.renameSync;
    const realKill = process.kill;
    let paused = false;
    let killSpyCalls = 0;

    const renameSpy = spyOn(fs, "renameSync").mockImplementation((oldPath, newPath) => {
      if (!paused && String(newPath) === join(configDir, "consents.json")) {
        paused = true;
        const agedAt = Date.now() - 60_000;
        utimesSync(lockPath, agedAt / 1000, agedAt / 1000);
        const beforeStat = lstatSync(lockPath, { bigint: true });
        const beforeContent = readFileSync(lockPath, "utf8");

        const killSpy = spyOn(process, "kill").mockImplementation((pid, signal) => {
          killSpyCalls++;
          const err = new Error("ESRCH in different PID namespace") as NodeJS.ErrnoException;
          err.code = "ESRCH";
          throw err;
        });
        try {
          expect(() => storeB.revoke(grantA.id)).toThrow(/timed out acquiring consent store lock/i);
        } finally {
          killSpy.mockRestore();
        }

        // Cross-namespace contender did not call kill() and left Container A's lock completely untouched.
        expect(killSpyCalls).toBe(0);
        expect(existsSync(lockPath)).toBe(true);
        const afterStat = lstatSync(lockPath, { bigint: true });
        expect(afterStat.dev).toBe(beforeStat.dev);
        expect(afterStat.ino).toBe(beforeStat.ino);
        expect(readFileSync(lockPath, "utf8")).toBe(beforeContent);
      }
      return realRenameSync(oldPath, newPath);
    });

    let grantB: DirectoryConsent;
    try {
      grantB = storeA.grant("antigravity", brainB);
    } finally {
      renameSpy.mockRestore();
    }

    expect(paused).toBe(true);
    expect(existsSync(lockPath)).toBe(false);
    expect(storeA.list()).toEqual([grantA, grantB]);
    // After Container A finishes and releases its lock, Container B cleanly revokes grantA without losing grantB.
    expect(storeB.revoke(grantA.id)).toEqual(grantA);
    expect(storeB.list()).toEqual([grantB]);

    // 2. Dead PID lock from Container A MUST fail closed for:
    //    - Container B (different pidNs)
    //    - Other Host (different bootId)
    //    - Unknown local namespace (getProcessNamespace returns undefined)
    //    - Legacy lock missing bootId/pidNs
    const deadChild = spawnSync(process.execPath, ["-e", "process.exit(0)"], { env: isolatedChildEnv() });
    expect(deadChild.status).toBe(0);
    const deadPid = deadChild.pid;

    writeFileSync(
      lockPath,
      JSON.stringify({ pid: deadPid, token: "dead-container-a", createdAt: Date.now() - 60_000, ...nsContainerA }) + "\n",
      { mode: 0o600 },
    );
    expect(() => storeB.grant("antigravity", brainC)).toThrow(/timed out acquiring consent store lock/i);
    expect(() => storeOtherHost.grant("antigravity", brainC)).toThrow(/timed out acquiring consent store lock/i);
    expect(() => storeUnknownNs.grant("antigravity", brainC)).toThrow(/timed out acquiring consent store lock/i);
    expect(existsSync(lockPath)).toBe(true);

    // Same host + same PID namespace DOES reclaim the confirmed-dead lock cleanly.
    const grantC = storeA.grant("antigravity", brainC);
    expect(storeA.list()).toEqual([grantB, grantC]);
    expect(existsSync(lockPath)).toBe(false);

    // Legacy lock without namespace metadata also fails closed rather than trusting ESRCH.
    writeFileSync(
      lockPath,
      JSON.stringify({ pid: deadPid, token: "legacy-no-ns", createdAt: Date.now() - 60_000 }) + "\n",
      { mode: 0o600 },
    );
    expect(() => storeA.revoke(grantC.id)).toThrow(/timed out acquiring consent store lock/i);
    expect(existsSync(lockPath)).toBe(true);
    unlinkSync(lockPath);
    expect(realKill).toBeTypeOf("function");
  });

  test("marks discovery truncated when per-candidate lstatSync fails with EACCES/EIO in Antigravity and generic scanners while ignoring vanished ENOENT entries", async () => {
    const root = fixture();
    const workspaceDir = join(root, "repo");
    const brainDir = join(root, "brain");
    const extraGenericDir = join(root, "generic-extra");
    const wsGenericDir = join(workspaceDir, ".peekfeed");
    mkdirSync(join(workspaceDir, ".git"), { recursive: true });
    mkdirSync(brainDir, { recursive: true });
    mkdirSync(extraGenericDir, { recursive: true });
    mkdirSync(wsGenericDir, { recursive: true });
    const srcFile = join(workspaceDir, "index.ts");
    writeFileSync(srcFile, "export const v = 1;\n");

    const now = Date.now();
    // Antigravity: one visible transcript, one nested transcript whose lstat will fail, and one non-transcript dir (ENOENT on .system_generated).
    const agGood = join(brainDir, "good.jsonl");
    writeFileSync(agGood, planner({ Path: srcFile }));
    const agNestedDir = join(brainDir, "conv-fail");
    const agNestedTranscript = join(agNestedDir, ".system_generated", "logs", "transcript.jsonl");
    mkdirSync(dirname(agNestedTranscript), { recursive: true });
    writeFileSync(agNestedTranscript, planner({ Path: srcFile }));
    mkdirSync(join(brainDir, "empty-conv-dir"), { recursive: true });

    // Generic: workspace-local and extra generic transcripts.
    const wsGenGood = writeJsonl(join(wsGenericDir, "good.jsonl"), now, { id: "1", ts: 1, kind: "message", role: "user", text: "ok" });
    const wsGenFail = writeJsonl(join(wsGenericDir, "fail.jsonl"), now - 1000, { id: "2", ts: 2, kind: "message", role: "user", text: "fail" });
    const extraGenGood = writeJsonl(join(extraGenericDir, "extra-good.jsonl"), now, { id: "3", ts: 3, kind: "message", role: "user", text: "ok" });
    const extraGenFail = writeJsonl(join(extraGenericDir, "extra-fail.jsonl"), now - 1000, { id: "4", ts: 4, kind: "message", role: "user", text: "fail" });

    const realLstat = fs.lstatSync;
    let failTarget: string | undefined;
    let failCode: "EACCES" | "EIO" | "ENOENT" = "EACCES";
    const lstatSpy = spyOn(fs, "lstatSync").mockImplementation((target, ...rest) => {
      if (failTarget && String(target) === failTarget) {
        const err = new Error(`Synthetic ${failCode} on ${target}`) as NodeJS.ErrnoException;
        err.code = failCode;
        throw err;
      }
      return realLstat(target, ...(rest as [fs.StatSyncOptions?]));
    });

    try {
      // Baseline: empty-conv-dir triggers ENOENT on .system_generated, which must NOT truncate discovery.
      const agBaseline = await discoverSessionsWithMeta({
        workspaceDir,
        antigravityBrainDir: brainDir,
        includeDefaultAgentDirs: false,
        homeDir: root,
      });
      expect(agBaseline.truncated).toBe(false);
      expect(agBaseline.sessions.filter((s) => s.agent === "antigravity")).toHaveLength(2);

      // 1. scanAntigravityDirectory: EACCES on nested .system_generated/logs/transcript.jsonl marks truncated: true.
      failTarget = agNestedTranscript;
      failCode = "EACCES";
      const agFailRes = await discoverSessionsWithMeta({
        workspaceDir,
        antigravityBrainDir: brainDir,
        includeDefaultAgentDirs: false,
        homeDir: root,
      });
      expect(agFailRes.truncated).toBe(true);
      expect(analyzeDiscoveredSessions(agFailRes.sessions, undefined, { truncated: agFailRes.truncated }).focusId).toBeNull();
      expect(pickBestWorkspaceSession(agFailRes.sessions, { truncated: agFailRes.truncated })).toBeUndefined();

      // 2. scanAntigravityDirectory: EIO on .system_generated subdirectory also marks truncated: true.
      failTarget = join(agNestedDir, ".system_generated");
      failCode = "EIO";
      const agSubdirEio = await discoverSessionsWithMeta({
        workspaceDir,
        antigravityBrainDir: brainDir,
        includeDefaultAgentDirs: false,
        homeDir: root,
      });
      expect(agSubdirEio.truncated).toBe(true);

      // 3. scanGenericDirectory (workspace-local .peekfeed): EIO on one candidate marks truncated: true.
      failTarget = wsGenFail;
      failCode = "EIO";
      const wsGenFailRes = await discoverSessionsWithMeta({
        workspaceDir,
        includeDefaultAgentDirs: false,
        homeDir: root,
      });
      expect(wsGenFailRes.truncated).toBe(true);
      expect(wsGenFailRes.sessions.some((s) => s.sourceLocation === wsGenGood)).toBe(true);
      expect(analyzeDiscoveredSessions(wsGenFailRes.sessions, undefined, { truncated: wsGenFailRes.truncated }).focusId).toBeNull();

      // 4. scanGenericDirectory (extraGenericRoots): EACCES on one candidate marks truncated: true.
      failTarget = extraGenFail;
      failCode = "EACCES";
      const extraGenFailRes = await discoverSessionsWithMeta({
        workspaceDir,
        genericDirs: [extraGenericDir],
        includeDefaultAgentDirs: false,
        homeDir: root,
      });
      expect(extraGenFailRes.truncated).toBe(true);
      expect(extraGenFailRes.sessions.some((s) => s.sourceLocation === extraGenGood)).toBe(true);

      // 5. Vanished entry (ENOENT) between readdir and lstat does NOT falsely mark truncated: true.
      failTarget = extraGenFail;
      failCode = "ENOENT";
      const vanishedRes = await discoverSessionsWithMeta({
        workspaceDir,
        genericDirs: [extraGenericDir],
        includeDefaultAgentDirs: false,
        homeDir: root,
      });
      expect(vanishedRes.truncated).toBe(false);
    } finally {
      lstatSpy.mockRestore();
    }
  });

  test("propagates workspace and root resolution EIO/EACCES errors to truncated discovery and refuses false unique bind while preserving missing-path handling", async () => {
    const root = fixture();
    const workspaceDir = join(root, "repo");
    const subWorkspace = join(workspaceDir, "packages", "app");
    const deletedWorkspace = join(root, "deleted-workspace");
    const claudeDir = join(root, "claude-projects");
    const brainDir = join(root, "brain");
    mkdirSync(join(workspaceDir, ".git"), { recursive: true });
    mkdirSync(subWorkspace, { recursive: true });
    mkdirSync(claudeDir, { recursive: true });
    mkdirSync(brainDir, { recursive: true });
    const appFile = join(subWorkspace, "main.ts");
    writeFileSync(appFile, "export const ok = true;\n");

    const now = Date.now();
    const nonce = generateBindNonce();
    // Two Claude candidates: cand1 references workspaceDir directly; cand2 references subWorkspace (eligible!).
    // Both execute the bind nonce; cand3 references a deleted path (ENOENT) which must NOT truncate discovery.
    const cand1 = writeJsonl(
      join(claudeDir, "proj", "cand1.jsonl"),
      now,
      {
        type: "assistant",
        cwd: workspaceDir,
        gitBranch: "main",
        message: {
          role: "assistant",
          content: [{ type: "tool_use", id: "bind-eio-1", name: "Bash", input: { command: `echo ${nonce}` } }],
        },
      },
      {
        type: "user",
        cwd: workspaceDir,
        message: {
          role: "user",
          content: [{ type: "tool_result", tool_use_id: "bind-eio-1", content: `${nonce}\n` }],
        },
      },
    );
    const cand2 = writeJsonl(
      join(claudeDir, "proj", "cand2.jsonl"),
      now - 1000,
      {
        type: "assistant",
        cwd: subWorkspace,
        gitBranch: "main",
        message: {
          role: "assistant",
          content: [{ type: "tool_use", id: "bind-eio-2", name: "Bash", input: { command: `echo ${nonce}` } }],
        },
      },
      {
        type: "user",
        cwd: subWorkspace,
        message: {
          role: "user",
          content: [{ type: "tool_result", tool_use_id: "bind-eio-2", content: `${nonce}\n` }],
        },
      },
    );
    writeJsonl(join(claudeDir, "proj", "deleted-cwd.jsonl"), now - 2000, {
      type: "assistant",
      cwd: deletedWorkspace,
      gitBranch: "main",
      message: { role: "assistant", content: [] },
    });

    // Antigravity transcript referencing appFile inside workspaceDir.
    writeFileSync(join(brainDir, "ag.jsonl"), planner({ Path: appFile }));

    // Baseline: deletedWorkspace triggers ENOENT in canonicalDirectory, leaving truncated: false.
    const baseline = await discoverSessionsWithMeta({
      workspaceDir,
      claudeProjectsDir: claudeDir,
      includeDefaultAgentDirs: false,
      homeDir: root,
    });
    expect(baseline.truncated).toBe(false);
    expect(baseline.sessions.filter((s) => s.matchesWorkspace)).toHaveLength(2);
    expect(baseline.sessions.find((s) => s.sessionId === "deleted-cwd")?.resolvable).toBe(false);

    const realRealpathNative = fs.realpathSync.native;
    const realLstat = fs.lstatSync;
    let failRealpathTarget: string | undefined;
    let failLstatTarget: string | undefined;

    const realpathSpy = spyOn(fs.realpathSync, "native").mockImplementation((target, ...rest) => {
      if (failRealpathTarget && String(target) === failRealpathTarget) {
        const err = new Error(`Synthetic EIO resolving ${target}`) as NodeJS.ErrnoException;
        err.code = "EIO";
        throw err;
      }
      return realRealpathNative(target, ...(rest as [fs.EncodingOption?]));
    });
    const lstatSpy = spyOn(fs, "lstatSync").mockImplementation((target, ...rest) => {
      if (failLstatTarget && String(target) === failLstatTarget) {
        const err = new Error(`Synthetic EIO stating ${target}`) as NodeJS.ErrnoException;
        err.code = "EIO";
        throw err;
      }
      return realLstat(target, ...(rest as [fs.StatSyncOptions?]));
    });

    try {
      // 1. Transient EIO resolving cand2's cwd -> truncated: true, focusId: null, and findSessionByBindNonce throws IncompleteBindScanError (refuses false unique bind to cand1!).
      failRealpathTarget = subWorkspace;
      const claudeCwdEio = await discoverSessionsWithMeta({
        workspaceDir,
        claudeProjectsDir: claudeDir,
        includeDefaultAgentDirs: false,
        homeDir: root,
      });
      expect(claudeCwdEio.truncated).toBe(true);
      expect(claudeCwdEio.sessions.some((s) => s.sourceLocation === cand1)).toBe(true);
      expect(claudeCwdEio.sessions.some((s) => s.sourceLocation === cand2)).toBe(false);
      expect(analyzeDiscoveredSessions(claudeCwdEio.sessions, undefined, { truncated: claudeCwdEio.truncated }).focusId).toBeNull();
      expect(pickBestWorkspaceSession(claudeCwdEio.sessions, { truncated: claudeCwdEio.truncated })).toBeUndefined();
      await expect(
        findSessionByBindNonce(nonce, {
          workspaceDir,
          claudeProjectsDir: claudeDir,
          includeDefaultAgentDirs: false,
          homeDir: root,
        }),
      ).rejects.toThrow(IncompleteBindScanError);

      // 2. Transient EIO resolving claudeProjectsDir root itself (sourceCount === 0) -> truncated: true.
      failRealpathTarget = claudeDir;
      const rootEio = await discoverSessionsWithMeta({
        workspaceDir,
        claudeProjectsDir: claudeDir,
        includeDefaultAgentDirs: false,
        homeDir: root,
      });
      expect(rootEio).toEqual({ sessions: [], truncated: true });

      // 3. Transient EIO resolving workspaceDir itself -> truncated: true.
      failRealpathTarget = workspaceDir;
      const wsRootEio = await discoverSessionsWithMeta({
        workspaceDir,
        claudeProjectsDir: claudeDir,
        includeDefaultAgentDirs: false,
        homeDir: root,
      });
      expect(wsRootEio.truncated).toBe(true);

      // 4. Antigravity path resolution hitting EIO in canonicalizePath (realpathSync.native) -> truncated: true.
      failRealpathTarget = appFile;
      const agRealpathEio = await discoverSessionsWithMeta({
        workspaceDir,
        antigravityBrainDir: brainDir,
        includeDefaultAgentDirs: false,
        homeDir: root,
      });
      expect(agRealpathEio.truncated).toBe(true);

      // 5. Antigravity Git-root walk hitting EIO in lstatSync(join(dir, ".git")) -> truncated: true.
      failRealpathTarget = undefined;
      failLstatTarget = join(workspaceDir, ".git");
      const agGitWalkEio = await discoverSessionsWithMeta({
        workspaceDir,
        antigravityBrainDir: brainDir,
        includeDefaultAgentDirs: false,
        homeDir: root,
      });
      expect(agGitWalkEio.truncated).toBe(true);
    } finally {
      realpathSpy.mockRestore();
      lstatSpy.mockRestore();
    }
  });

  test("loops short readSync chunks to read full metadata windows in Claude, Codex, and Antigravity and marks unexpected EOF truncated", async () => {
    const root = fixture();
    const workspaceDir = join(root, "repo");
    const foreignDir = join(root, "foreign");
    const claudeDir = join(root, "claude");
    const codexDir = join(root, "codex");
    const brainDir = join(root, "brain");
    mkdirSync(join(workspaceDir, ".git"), { recursive: true });
    mkdirSync(join(foreignDir, ".git"), { recursive: true });
    mkdirSync(claudeDir, { recursive: true });
    mkdirSync(codexDir, { recursive: true });
    mkdirSync(brainDir, { recursive: true });

    const wsFile = join(workspaceDir, "index.ts");
    const foreignFile = join(foreignDir, "other.ts");
    writeFileSync(wsFile, "export const ws = 1;\n");
    writeFileSync(foreignFile, "export const foreign = 2;\n");

    const now = Date.now();
    // Claude transcript where line 1 is padding and line 2 has cwd (so a 24-byte short read would miss cwd).
    const claudeFile = writeJsonl(
      join(claudeDir, "proj", "claude-short.jsonl"),
      now,
      { type: "summary", summary: "synthetic-padding-line-before-cwd" },
      { type: "user", cwd: workspaceDir, gitBranch: "feat/short-read", message: { role: "user", content: "hi" } },
    );
    // Codex transcript where line 1 is non-meta and line 2 is session_meta with cwd.
    const codexFile = writeJsonl(
      join(codexDir, "2026", "01", "01", "codex-short.jsonl"),
      now - 1000,
      { type: "event_msg", payload: { type: "agent_message", message: "padding-before-session-meta" } },
      { type: "session_meta", payload: { cwd: workspaceDir, git: { branch: "feat/codex-short" } } },
    );
    // Antigravity transcript where line 1 matches workspaceDir and line 2 introduces a conflicting foreign path.
    // A single short read returning only line 1 would falsely classify this session as matching workspaceDir!
    const agLine1 = planner({ Path: wsFile });
    const agLine2 = planner({ Path: foreignFile });
    const agConflictFile = join(brainDir, "ag-short-conflict.jsonl");
    writeFileSync(agConflictFile, agLine1 + agLine2);

    const claudeStat = lstatSync(claudeFile);
    const codexStat = lstatSync(codexFile);
    const agStat = lstatSync(agConflictFile);
    const realReadSync = fs.readSync;

    // 1. Force chunked short reads (19 bytes max for Claude/Codex, exact agLine1 boundary for Antigravity) + one EINTR retry.
    let eintrInjected = false;
    let agReads = 0;
    const shortReadSpy = spyOn(fs, "readSync").mockImplementation((fd, buffer, offset, length, position) => {
      if (typeof position === "number" && typeof length === "number") {
        try {
          const st = fs.fstatSync(fd);
          if (st.dev === claudeStat.dev && st.ino === claudeStat.ino) {
            if (!eintrInjected) {
              eintrInjected = true;
              const err = new Error("Synthetic EINTR") as NodeJS.ErrnoException;
              err.code = "EINTR";
              throw err;
            }
            return realReadSync(fd, buffer, offset, Math.min(length, 19), position);
          }
          if (st.dev === codexStat.dev && st.ino === codexStat.ino) {
            return realReadSync(fd, buffer, offset, Math.min(length, 19), position);
          }
          if (st.dev === agStat.dev && st.ino === agStat.ino) {
            agReads++;
            // First call returns ONLY line 1 (matching workspace); second call returns line 2 (conflicting foreign).
            const cap = agReads === 1 ? Buffer.byteLength(agLine1, "utf8") : length;
            return realReadSync(fd, buffer, offset, Math.min(length, cap), position);
          }
        } catch (err) {
          if ((err as NodeJS.ErrnoException).code === "EINTR") throw err;
        }
      }
      return realReadSync(fd, buffer, offset, length, position);
    });

    try {
      const res = await discoverSessionsWithMeta({
        workspaceDir,
        claudeProjectsDir: claudeDir,
        codexSessionsDir: codexDir,
        antigravityBrainDir: brainDir,
        includeDefaultAgentDirs: false,
        homeDir: root,
      });
      expect(eintrInjected).toBe(true);
      expect(agReads).toBeGreaterThanOrEqual(2);
      expect(res.truncated).toBe(false);

      const claudeSession = res.sessions.find((s) => s.sourceLocation === claudeFile);
      expect(claudeSession).toMatchObject({
        matchesWorkspace: true,
        resolvedWorkspaceDir: workspaceDir,
        branch: "feat/short-read",
      });

      const codexSession = res.sessions.find((s) => s.sourceLocation === codexFile);
      expect(codexSession).toMatchObject({
        matchesWorkspace: true,
        resolvedWorkspaceDir: workspaceDir,
        branch: "feat/codex-short",
      });

      // Because readWindowExact looped past the short read, the conflicting line 2 was detected!
      const agSession = res.sessions.find((s) => s.sourceLocation === agConflictFile);
      expect(agSession).toMatchObject({
        matchesWorkspace: false,
        resolvable: false,
      });
      expect(agSession?.resolvedWorkspaceDir).toBeUndefined();
    } finally {
      shortReadSpy.mockRestore();
    }

    // 2. Unexpected EOF (bytesRead === 0 before targetBytes) marks discovery truncated: true for BOTH metadataForFile and metadataForAntigravity.
    const seenFds = new Set<number>();
    let targetIno = claudeStat.ino;
    let targetDev = claudeStat.dev;
    const eofSpy = spyOn(fs, "readSync").mockImplementation((fd, buffer, offset, length, position) => {
      if (typeof position === "number" && typeof length === "number") {
        try {
          const st = fs.fstatSync(fd);
          if (st.dev === targetDev && st.ino === targetIno) {
            if (!seenFds.has(fd)) {
              seenFds.add(fd);
              return realReadSync(fd, buffer, offset, Math.min(length, 16), position);
            }
            return 0; // Unexpected EOF before targetBytes
          }
        } catch {
          // ignore
        }
      }
      return realReadSync(fd, buffer, offset, length, position);
    });

    try {
      // Claude unexpected EOF -> truncated: true
      const claudeEof = await discoverSessionsWithMeta({
        workspaceDir,
        claudeProjectsDir: claudeDir,
        includeDefaultAgentDirs: false,
        homeDir: root,
      });
      expect(claudeEof.truncated).toBe(true);

      // Codex unexpected EOF -> truncated: true
      seenFds.clear();
      targetIno = codexStat.ino;
      targetDev = codexStat.dev;
      const codexEof = await discoverSessionsWithMeta({
        workspaceDir,
        codexSessionsDir: codexDir,
        includeDefaultAgentDirs: false,
        homeDir: root,
      });
      expect(codexEof.truncated).toBe(true);

      // Antigravity unexpected EOF -> truncated: true (never accepts partial match!)
      seenFds.clear();
      targetIno = agStat.ino;
      targetDev = agStat.dev;
      const agEof = await discoverSessionsWithMeta({
        workspaceDir,
        antigravityBrainDir: brainDir,
        includeDefaultAgentDirs: false,
        homeDir: root,
      });
      expect(agEof.truncated).toBe(true);
      expect(agEof.sessions.find((s) => s.sourceLocation === agConflictFile)).toBeUndefined();
    } finally {
      eofSpy.mockRestore();
    }
  });

  test("retries transient EIO during releaseLock (both read and unlink) while keeping lock.fd pinned open and revalidating ownership", () => {
    const root = fixture();
    const configDir = join(root, "release-lock-retry", "peekfeed");
    const brainA = join(root, "brain-a");
    const brainB = join(root, "brain-b");
    const brainC = join(root, "brain-c");
    mkdirSync(brainA);
    mkdirSync(brainB);
    mkdirSync(brainC);

    const store = createConsentStore({ configDir, lockTimeoutMs: 250 });
    const lockPath = join(configDir, ".consents.lock");
    const consentsPath = join(configDir, "consents.json");

    // Case 1: One-shot EIO on readSync inside releaseLock itself (strictly AFTER renameSync persisted consents.json).
    const realRenameSync = fs.renameSync;
    const realReadSync = fs.readSync;
    const realUnlinkSync = fs.unlinkSync;
    const realFstatSync = fs.fstatSync;
    const realCloseSync = fs.closeSync;
    let renamed = false;
    let readFailedInRelease = false;
    let pinnedLockFd: number | undefined;
    let pinnedLockFdClosedBeforeRetry = false;
    let pinnedLockFdVerifiedOnRetry = false;

    const renameSpy1 = spyOn(fs, "renameSync").mockImplementation((oldPath, newPath) => {
      const result = realRenameSync(oldPath, newPath);
      if (String(newPath) === consentsPath) {
        renamed = true;
      }
      return result;
    });
    const readSpy1 = spyOn(fs, "readSync").mockImplementation((fd, buffer, offset, length, position) => {
      if (renamed && !readFailedInRelease && existsSync(lockPath)) {
        try {
          const lockStat = lstatSync(lockPath, { bigint: true });
          const fdStat = realFstatSync(fd, { bigint: true });
          if (fdStat.dev === lockStat.dev && fdStat.ino === lockStat.ino) {
            readFailedInRelease = true;
            const err = new Error("Synthetic one-shot EIO reading lock in releaseLock") as NodeJS.ErrnoException;
            err.code = "EIO";
            throw err;
          }
        } catch (err) {
          if ((err as NodeJS.ErrnoException).code === "EIO") throw err;
        }
      }
      return realReadSync(fd, buffer, offset, length, position);
    });
    const fstatSpy1 = spyOn(fs, "fstatSync").mockImplementation((fd, options) => {
      const res = realFstatSync(fd, options as Parameters<typeof fs.fstatSync>[1]);
      if (renamed && existsSync(lockPath)) {
        const lockStat = lstatSync(lockPath, { bigint: true });
        if (BigInt(res.dev) === lockStat.dev && BigInt(res.ino) === lockStat.ino) {
          if (!readFailedInRelease && pinnedLockFd === undefined) {
            // First fstatSync on the lock inode inside releaseLock is the pinned lock.fd!
            pinnedLockFd = fd;
          } else if (readFailedInRelease && pinnedLockFd !== undefined && fd === pinnedLockFd) {
            pinnedLockFdVerifiedOnRetry = true;
          }
        }
      }
      return res;
    });
    const closeSpy1 = spyOn(fs, "closeSync").mockImplementation((fd) => {
      if (pinnedLockFd !== undefined && fd === pinnedLockFd && existsSync(lockPath)) {
        pinnedLockFdClosedBeforeRetry = true;
      }
      return realCloseSync(fd);
    });

    let grantA: DirectoryConsent;
    try {
      grantA = store.grant("antigravity", brainA);
    } finally {
      renameSpy1.mockRestore();
      readSpy1.mockRestore();
      fstatSpy1.mockRestore();
      closeSpy1.mockRestore();
    }

    expect(renamed).toBe(true);
    expect(readFailedInRelease).toBe(true);
    expect(pinnedLockFd).toBeDefined();
    expect(pinnedLockFdClosedBeforeRetry).toBe(false);
    expect(pinnedLockFdVerifiedOnRetry).toBe(true);
    // Lock was cleanly released on retry despite the one-shot read EIO in releaseLock!
    expect(existsSync(lockPath)).toBe(false);
    expect(store.list()).toEqual([grantA]);
    // Subsequent grant/revoke in the SAME process succeeds immediately.
    const grantB = store.grant("antigravity", brainB);
    expect(store.list()).toEqual([grantA, grantB]);
    expect(existsSync(lockPath)).toBe(false);

    // Case 2: One-shot EIO on unlinkSync(lockPath) inside releaseLock itself.
    let unlinkFailedOnce = false;
    let revalidatedReadsAfterUnlinkEio = 0;
    const unlinkSpy = spyOn(fs, "unlinkSync").mockImplementation((target) => {
      if (!unlinkFailedOnce && String(target) === lockPath) {
        unlinkFailedOnce = true;
        const err = new Error("Synthetic one-shot EIO unlinking lock in releaseLock") as NodeJS.ErrnoException;
        err.code = "EIO";
        throw err;
      }
      return realUnlinkSync(target);
    });
    const readSpy2 = spyOn(fs, "readSync").mockImplementation((fd, buffer, offset, length, position) => {
      if (unlinkFailedOnce && existsSync(lockPath)) {
        try {
          const lockStat = lstatSync(lockPath, { bigint: true });
          const fdStat = realFstatSync(fd, { bigint: true });
          if (fdStat.dev === lockStat.dev && fdStat.ino === lockStat.ino) {
            revalidatedReadsAfterUnlinkEio++;
          }
        } catch {
          // ignore
        }
      }
      return realReadSync(fd, buffer, offset, length, position);
    });

    try {
      expect(store.revoke(grantA.id)).toEqual(grantA);
    } finally {
      unlinkSpy.mockRestore();
      readSpy2.mockRestore();
    }

    expect(unlinkFailedOnce).toBe(true);
    // Retry performed full ownership revalidation (reading lock metadata) before the second unlinkSync!
    expect(revalidatedReadsAfterUnlinkEio).toBeGreaterThan(0);
    expect(existsSync(lockPath)).toBe(false);
    expect(store.list()).toEqual([grantB]);
    // Immediate subsequent grant & revoke in the SAME process succeed without lock timeout.
    const grantC = store.grant("antigravity", brainC);
    expect(store.list()).toEqual([grantB, grantC]);
    expect(store.revoke(grantB.id)).toEqual(grantB);
    expect(store.revoke(grantC.id)).toEqual(grantC);
    expect(store.list()).toEqual([]);
    expect(existsSync(lockPath)).toBe(false);

    // Case 3: If a foreign lock swaps in after a transient unlink EIO, retry revalidation refuses to unlink the foreign lock.
    let swappedOnUnlink = false;
    const foreignPayload = JSON.stringify({ pid: 999999, token: "foreign-lock", createdAt: Date.now() }) + "\n";
    const swapUnlinkSpy = spyOn(fs, "unlinkSync").mockImplementation((target) => {
      if (!swappedOnUnlink && String(target) === lockPath) {
        swappedOnUnlink = true;
        // Replace lockPath with a brand-new foreign inode while returning transient EIO.
        const foreignTmp = join(configDir, ".foreign-lock.tmp");
        writeFileSync(foreignTmp, foreignPayload, { mode: 0o600 });
        realRenameSync(foreignTmp, lockPath);
        const err = new Error("Synthetic EIO before swap detected") as NodeJS.ErrnoException;
        err.code = "EIO";
        throw err;
      }
      return realUnlinkSync(target);
    });
    try {
      store.grant("antigravity", brainA);
    } finally {
      swapUnlinkSpy.mockRestore();
    }
    expect(swappedOnUnlink).toBe(true);
    expect(existsSync(lockPath)).toBe(true);
    expect(readFileSync(lockPath, "utf8")).toBe(foreignPayload);
    realUnlinkSync(lockPath);
  });

  test("marks discovery truncated and refuses to auto-select Claude when a configured Codex root fails canonicalDirectory with EACCES", async () => {
    const root = fixture();
    const workspaceDir = join(root, "repo");
    const claudeDir = join(root, "claude-projects");
    const codexDir = join(root, "codex-sessions");
    mkdirSync(join(workspaceDir, ".git"), { recursive: true });
    mkdirSync(claudeDir, { recursive: true });
    mkdirSync(codexDir, { recursive: true });

    const now = Date.now();
    const nonce = generateBindNonce();
    const claudeFile = writeJsonl(
      join(claudeDir, "proj", "claude-only.jsonl"),
      now,
      {
        type: "assistant",
        cwd: workspaceDir,
        gitBranch: "main",
        message: {
          role: "assistant",
          content: [{ type: "tool_use", id: "bind-codex-1", name: "Bash", input: { command: `echo ${nonce}` } }],
        },
      },
      {
        type: "user",
        cwd: workspaceDir,
        message: {
          role: "user",
          content: [{ type: "tool_result", tool_use_id: "bind-codex-1", content: `${nonce}\n` }],
        },
      },
    );
    writeJsonl(join(codexDir, "2026", "01", "01", "codex-hidden.jsonl"), now - 500, {
      type: "session_meta",
      payload: { cwd: workspaceDir, git: { branch: "main" } },
    });

    const realRealpathNative = fs.realpathSync.native;
    const realpathSpy = spyOn(fs.realpathSync, "native").mockImplementation((target, ...rest) => {
      if (String(target) === codexDir) {
        const err = new Error("Synthetic EACCES resolving Codex root") as NodeJS.ErrnoException;
        err.code = "EACCES";
        throw err;
      }
      return realRealpathNative(target, ...(rest as [fs.EncodingOption?]));
    });

    try {
      const meta = await discoverSessionsWithMeta({
        workspaceDir,
        claudeProjectsDir: claudeDir,
        codexSessionsDir: codexDir,
        includeDefaultAgentDirs: false,
        homeDir: root,
      });
      expect(meta.truncated).toBe(true);
      expect(meta.sessions).toHaveLength(1);
      expect(meta.sessions[0]?.sourceLocation).toBe(claudeFile);

      const discovered = await discoverSessions({
        workspaceDir,
        claudeProjectsDir: claudeDir,
        codexSessionsDir: codexDir,
        includeDefaultAgentDirs: false,
        homeDir: root,
      });
      expect(discovered).toHaveLength(1);
      expect(isDiscoveryTruncated(discovered)).toBe(true);
      expect(pickBestWorkspaceSession(discovered)).toBeUndefined();
      const analysis = analyzeDiscoveredSessions(discovered);
      expect(analysis.truncated).toBe(true);
      expect(analysis.focusId).toBeNull();
      await expect(
        resolveAutoDetectedShareSession({
          workspaceDir,
          claudeProjectsDir: claudeDir,
          codexSessionsDir: codexDir,
          includeDefaultAgentDirs: false,
        }),
      ).rejects.toThrow(/truncated.*automatic session selection was skipped/i);

      await expect(
        findSessionByBindNonce(nonce, {
          workspaceDir,
          claudeProjectsDir: claudeDir,
          codexSessionsDir: codexDir,
          includeDefaultAgentDirs: false,
          homeDir: root,
        }),
      ).rejects.toThrow(IncompleteBindScanError);
    } finally {
      realpathSpy.mockRestore();
    }
  });

  test("keeps a complete JSONL bind record starting at the exact nonzero tail scan boundary while still dropping mid-line fragments", async () => {
    const root = fixture();
    const workspaceDir = join(root, "repo");
    const claudeDir = join(root, "claude-projects");
    mkdirSync(join(workspaceDir, ".git"), { recursive: true });
    mkdirSync(join(claudeDir, "proj"), { recursive: true });

    const now = Date.now();
    const nonce = generateBindNonce();
    const bindRecord = JSON.stringify({
      type: "assistant",
      cwd: workspaceDir,
      gitBranch: "main",
      message: {
        role: "assistant",
        content: [{ type: "tool_use", id: "bind-boundary-1", name: "Bash", input: { command: `echo ${nonce}` } }],
      },
    });
    const bindResultRecord = JSON.stringify({
      type: "user",
      cwd: workspaceDir,
      message: {
        role: "user",
        content: [{ type: "tool_result", tool_use_id: "bind-boundary-1", content: `${nonce}\n` }],
      },
    });
    const paddingRecord = JSON.stringify({
      type: "user",
      cwd: workspaceDir,
      message: { role: "user", content: "x".repeat(400) },
    });

    // Candidate 1: short file (start === 0) with the same bind nonce.
    const cand1 = join(claudeDir, "proj", "cand-short.jsonl");
    writeFileSync(cand1, `${bindRecord}\n${bindResultRecord}\n`);
    utimesSync(cand1, now / 1000, now / 1000);

    // Candidate 2: nonzero tail offset lands at the EXACT start of `bindRecord` (immediately after LF 0x0a).
    const tailChunk = `${bindRecord}\n${bindResultRecord}\n`;
    const exactBoundaryScanBytes = Buffer.byteLength(tailChunk, "utf8");
    const cand2 = join(claudeDir, "proj", "cand-exact-boundary.jsonl");
    writeFileSync(cand2, `${paddingRecord}\n${tailChunk}`);
    utimesSync(cand2, (now - 1000) / 1000, (now - 1000) / 1000);
    expect(lstatSync(cand2).size).toBeGreaterThan(exactBoundaryScanBytes);

    // Direct candidate scan must see cand2 at the exact boundary and detect ambiguity with cand1.
    expect(
      scanCandidatesForBindNonce(nonce, [{ sourceLocation: cand2, agent: "claude" }], exactBoundaryScanBytes)?.sourceLocation,
    ).toBe(cand2);
    expect(() =>
      scanCandidatesForBindNonce(
        nonce,
        [
          { sourceLocation: cand1, agent: "claude" },
          { sourceLocation: cand2, agent: "claude" },
        ],
        exactBoundaryScanBytes,
      ),
    ).toThrow(AmbiguousBindNonceError);

    // End-to-end discovery + bind scan must also fail closed as ambiguous rather than uniquely binding cand1.
    await expect(
      findSessionByBindNonce(nonce, {
        workspaceDir,
        claudeProjectsDir: claudeDir,
        includeDefaultAgentDirs: false,
        homeDir: root,
        maxScanBytes: exactBoundaryScanBytes,
      }),
    ).rejects.toThrow(AmbiguousBindNonceError);

    // CRLF boundary cases: preceding `\r\n` (byte at start-1 is 0x0a) AND boundary splitting `\r` | `\n`.
    const candCrlf = join(root, "cand-crlf.jsonl");
    const crlfTailChunk = `${bindRecord}\r\n${bindResultRecord}\r\n`;
    writeFileSync(candCrlf, `${paddingRecord}\r\n${crlfTailChunk}`);
    const crlfTailBytes = Buffer.byteLength(crlfTailChunk, "utf8");
    expect(
      scanCandidatesForBindNonce(nonce, [{ sourceLocation: candCrlf, agent: "claude" }], crlfTailBytes)?.sourceLocation,
    ).toBe(candCrlf);
    expect(
      scanCandidatesForBindNonce(nonce, [{ sourceLocation: candCrlf, agent: "claude" }], crlfTailBytes + 1)?.sourceLocation,
    ).toBe(candCrlf);

    // Negative security case: preceding byte is NOT LF (mid-line fragment resembling a valid JSON bind record).
    // Must discard the partial first line so a mid-line fragment cannot forge a match or trigger false ambiguity.
    const candMidLine = join(root, "cand-midline-fragment.jsonl");
    writeFileSync(candMidLine, `{"type":"user","junk":"${"a".repeat(300)}${bindRecord}\n${bindResultRecord}\n`);
    const candMidLineSize = lstatSync(candMidLine).size;
    expect(
      scanCandidatesForBindNonce(nonce, [{ sourceLocation: candMidLine, agent: "claude" }], exactBoundaryScanBytes),
    ).toBeUndefined();
    // Without a baseline, candMidLine has uninspected bytes before the tail window -> fail closed with IncompleteBindScanError (not AmbiguousBindNonceError).
    expect(() =>
      scanCandidatesForBindNonce(
        nonce,
        [
          { sourceLocation: cand1, agent: "claude" },
          { sourceLocation: candMidLine, agent: "claude" },
        ],
        exactBoundaryScanBytes,
      ),
    ).toThrow(IncompleteBindScanError);
    // A bare or mid-line baselineOffset without cryptographic prefix verification must also fail closed
    // with IncompleteBindScanError (never trusting unverified/mid-line pre-baseline bytes and never
    // triggering false AmbiguousBindNonceError).
    expect(() =>
      scanCandidatesForBindNonce(
        nonce,
        [
          { sourceLocation: cand1, agent: "claude" },
          {
            sourceLocation: candMidLine,
            agent: "claude",
            baselineOffset: candMidLineSize - exactBoundaryScanBytes,
          },
        ],
        exactBoundaryScanBytes,
      ),
    ).toThrow(IncompleteBindScanError);
    // With a verified baseline captured at an LF boundary before a post-baseline malformed line
    // containing an embedded bindRecord substring, cand1 is uniquely selected without false ambiguity.
    const candVerifiedPrefixMidLine = join(root, "cand-verified-prefix-midline.jsonl");
    writeFileSync(candVerifiedPrefixMidLine, `${paddingRecord}\n${paddingRecord}\n`);
    const verifiedMidBase = captureCandidateBaseline(
      { sourceLocation: candVerifiedPrefixMidLine, agent: "claude" },
      undefined,
      { maxScanBytes: exactBoundaryScanBytes + 64 },
    );
    expect(verifiedMidBase?.prefixSha256).toBeDefined();
    expect(verifiedMidBase?.incomplete).toBeUndefined();
    appendFileSync(candVerifiedPrefixMidLine, `{"type":"user","junk":"aaa${bindRecord}\n${bindResultRecord}\n`);
    expect(
      scanCandidatesForBindNonce(
        nonce,
        [
          { sourceLocation: cand1, agent: "claude" },
          {
            sourceLocation: candVerifiedPrefixMidLine,
            agent: "claude",
            baseline: verifiedMidBase,
          },
        ],
        exactBoundaryScanBytes + 64,
      )?.sourceLocation,
    ).toBe(cand1);
  });

  test("treats cross-boot consent locks with equal machine-id as undetermined so cloned VMs sharing storage never clobber live writers", () => {
    const root = fixture();
    const configDir = join(root, "cloned-vm-shared-storage", "peekfeed");
    const brainA = join(root, "shared-brain-a");
    const brainB = join(root, "shared-brain-b");
    const brainC = join(root, "shared-brain-c");
    mkdirSync(brainA);
    mkdirSync(brainB);
    mkdirSync(brainC);

    // Two cloned Linux VMs sharing /etc/machine-id (identical hostId) and shared consent storage,
    // running concurrently with independent kernel bootIds.
    const sharedMachineId = "0123456789abcdef0123456789abcdef";
    const clonedHostId = parseLinuxMachineId(sharedMachineId)!;
    const vm1Ns = { hostId: clonedHostId, bootId: "boot-alpha-1", pidNs: "pid:[4026531001]" };
    const vm1OtherPidNs = { hostId: clonedHostId, bootId: "boot-alpha-1", pidNs: "pid:[4026532002]" };
    const vm2Ns = { hostId: clonedHostId, bootId: "boot-alpha-2", pidNs: "pid:[4026531001]" };
    const vm2OtherPidNs = { hostId: clonedHostId, bootId: "boot-alpha-2", pidNs: "pid:[4026539999]" };
    const hostBNs = { hostId: "linux:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb", bootId: "boot-beta-1", pidNs: "pid:[4026531001]" };
    const noHostIdBoot2 = { bootId: "boot-alpha-2", pidNs: "pid:[4026531001]" };

    const storeVm1 = createConsentStore({
      configDir,
      lockTimeoutMs: 120,
      getProcessNamespace: () => vm1Ns,
    });
    const storeVm1OtherPidNs = createConsentStore({
      configDir,
      lockTimeoutMs: 120,
      getProcessNamespace: () => vm1OtherPidNs,
    });
    const storeVm2 = createConsentStore({
      configDir,
      lockTimeoutMs: 120,
      getProcessNamespace: () => vm2Ns,
    });
    const storeVm2OtherPidNs = createConsentStore({
      configDir,
      lockTimeoutMs: 120,
      getProcessNamespace: () => vm2OtherPidNs,
    });
    const storeHostB = createConsentStore({
      configDir,
      lockTimeoutMs: 120,
      getProcessNamespace: () => hostBNs,
    });
    const storeNoHostIdBoot2 = createConsentStore({
      configDir,
      lockTimeoutMs: 120,
      getProcessNamespace: () => noHostIdBoot2,
    });

    const grantA = storeVm1.grant("antigravity", brainA);
    const lockPath = join(configDir, ".consents.lock");

    // 1. Active lock written by VM1 (same hostId, boot-alpha-1) must NOT be reclaimed by VM2
    //    (same hostId, boot-alpha-2), VM2 with another pidNs, Host B, VM1's other pidNs, or
    //    a store without hostId — even when aged and kill(pid, 0) would return ESRCH.
    const vm1LockPayload = JSON.stringify({
      pid: process.pid,
      token: "vm1-active-token",
      createdAt: Date.now(),
      ...vm1Ns,
    }) + "\n";
    writeFileSync(lockPath, vm1LockPayload, { mode: 0o600 });
    const vm1LockStat = lstatSync(lockPath, { bigint: true });
    const agedSec = (Date.now() - 60_000) / 1000;
    utimesSync(lockPath, agedSec, agedSec);

    let killCalls = 0;
    const killSpy = spyOn(process, "kill").mockImplementation(() => {
      killCalls++;
      const err = new Error("Synthetic ESRCH") as NodeJS.ErrnoException;
      err.code = "ESRCH";
      throw err;
    });
    try {
      expect(() => storeVm2.grant("antigravity", brainB)).toThrow(/timed out acquiring consent store lock/i);
      expect(() => storeVm2.revoke(grantA.id)).toThrow(/timed out acquiring consent store lock/i);
      expect(() => storeVm2OtherPidNs.grant("antigravity", brainB)).toThrow(/timed out acquiring consent store lock/i);
      expect(() => storeHostB.grant("antigravity", brainB)).toThrow(/timed out acquiring consent store lock/i);
      expect(() => storeVm1OtherPidNs.revoke(grantA.id)).toThrow(/timed out acquiring consent store lock/i);
      expect(() => storeNoHostIdBoot2.revoke(grantA.id)).toThrow(/timed out acquiring consent store lock/i);
    } finally {
      killSpy.mockRestore();
    }
    expect(killCalls).toBe(0);
    expect(existsSync(lockPath)).toBe(true);
    const untouchedStat = lstatSync(lockPath, { bigint: true });
    expect(untouchedStat.dev).toBe(vm1LockStat.dev);
    expect(untouchedStat.ino).toBe(vm1LockStat.ino);
    expect(readFileSync(lockPath, "utf8")).toBe(vm1LockPayload);
    unlinkSync(lockPath);

    // 2. Simultaneous live writers with equal machine-id and different bootIds:
    //    While VM1 holds the lock during grant(brainB), VM2's concurrent grant/revoke MUST NOT
    //    reclaim VM1's lock; then while VM2 holds the lock during revoke(grantA.id), VM1's
    //    concurrent grant/revoke MUST NOT reclaim VM2's lock.
    const consentsFile = join(configDir, "consents.json");
    const realRenameSync = fs.renameSync;

    let vm2TriedDuringVm1Write = false;
    let vm1HeldLockStat: fs.BigIntStats | undefined;
    const renameSpy1 = spyOn(fs, "renameSync").mockImplementation((oldPath, newPath) => {
      if (!vm2TriedDuringVm1Write && String(newPath) === consentsFile) {
        vm2TriedDuringVm1Write = true;
        vm1HeldLockStat = lstatSync(lockPath, { bigint: true });
        expect(() => storeVm2.grant("antigravity", brainC)).toThrow(/timed out acquiring consent store lock/i);
        expect(() => storeVm2.revoke(grantA.id)).toThrow(/timed out acquiring consent store lock/i);
        const lockAfterVm2 = lstatSync(lockPath, { bigint: true });
        expect(lockAfterVm2.dev).toBe(vm1HeldLockStat.dev);
        expect(lockAfterVm2.ino).toBe(vm1HeldLockStat.ino);
      }
      return realRenameSync(oldPath, newPath);
    });
    let grantB: DirectoryConsent;
    try {
      grantB = storeVm1.grant("antigravity", brainB);
    } finally {
      renameSpy1.mockRestore();
    }
    expect(vm2TriedDuringVm1Write).toBe(true);
    expect(existsSync(lockPath)).toBe(false);
    expect(storeVm1.list().map((g) => g.id).sort()).toEqual([grantA.id, grantB.id].sort());

    let vm1TriedDuringVm2Write = false;
    let vm2HeldLockStat: fs.BigIntStats | undefined;
    const renameSpy2 = spyOn(fs, "renameSync").mockImplementation((oldPath, newPath) => {
      if (!vm1TriedDuringVm2Write && String(newPath) === consentsFile) {
        vm1TriedDuringVm2Write = true;
        vm2HeldLockStat = lstatSync(lockPath, { bigint: true });
        expect(() => storeVm1.grant("antigravity", brainC)).toThrow(/timed out acquiring consent store lock/i);
        expect(() => storeVm1.revoke(grantB.id)).toThrow(/timed out acquiring consent store lock/i);
        const lockAfterVm1 = lstatSync(lockPath, { bigint: true });
        expect(lockAfterVm1.dev).toBe(vm2HeldLockStat.dev);
        expect(lockAfterVm1.ino).toBe(vm2HeldLockStat.ino);
      }
      return realRenameSync(oldPath, newPath);
    });
    try {
      expect(storeVm2.revoke(grantA.id)?.id).toBe(grantA.id);
    } finally {
      renameSpy2.mockRestore();
    }
    expect(vm1TriedDuringVm2Write).toBe(true);
    expect(existsSync(lockPath)).toBe(false);
    expect(storeVm2.list().map((g) => g.id)).toEqual([grantB.id]);

    // 3. Positive control: same bootId + same pidNs + confirmed-dead PID still recovers cleanly.
    const deadChild = spawnSync(process.execPath, ["-e", "process.exit(0)"], { env: isolatedChildEnv() });
    expect(deadChild.status).toBe(0);
    const deadPid = deadChild.pid;
    writeFileSync(
      lockPath,
      JSON.stringify({ pid: deadPid, token: "same-boot-dead-pid", createdAt: Date.now(), ...vm1Ns }) + "\n",
      { mode: 0o600 },
    );
    const grantC = storeVm1.grant("antigravity", brainC);
    expect(storeVm1.list().map((g) => g.id).sort()).toEqual([grantB.id, grantC.id].sort());
    expect(existsSync(lockPath)).toBe(false);

    // 4. A lock missing hostId also fails closed across bootId changes.
    writeFileSync(
      lockPath,
      JSON.stringify({ pid: deadPid, token: "legacy-no-hostid", createdAt: Date.now() - 60_000, bootId: "boot-alpha-1", pidNs: "pid:[4026531001]" }) + "\n",
      { mode: 0o600 },
    );
    expect(() => storeVm2.revoke(grantC.id)).toThrow(/timed out acquiring consent store lock/i);
    expect(existsSync(lockPath)).toBe(true);
    unlinkSync(lockPath);

    // 5. Synthetic parser validation for Linux machine-id and macOS IOPlatformUUID (hashed, never raw).
    const linuxHostId = parseLinuxMachineId(`  ${sharedMachineId.toUpperCase()}\n`);
    expect(linuxHostId).toMatch(/^linux:[0-9a-f]{32}$/);
    expect(linuxHostId).not.toContain(sharedMachineId);
    expect(parseLinuxMachineId(sharedMachineId)).toBe(linuxHostId);
    expect(parseLinuxMachineId("")).toBeUndefined();
    expect(parseLinuxMachineId("uninitialized\n")).toBeUndefined();
    expect(parseLinuxMachineId("0".repeat(32))).toBeUndefined();
    expect(parseLinuxMachineId("not-a-valid-hex-id")).toBeUndefined();

    const syntheticUuid = "12345678-9ABC-DEF0-1234-56789ABCDEF0";
    const darwinHostId = parseDarwinPlatformUuid(`  "IOPlatformUUID" = "${syntheticUuid}"\n`);
    expect(darwinHostId).toMatch(/^darwin:[0-9a-f]{32}$/);
    expect(darwinHostId).not.toContain(syntheticUuid.toLowerCase());
    expect(parseDarwinPlatformUuid(`"IOPlatformUUID" = "${syntheticUuid.toLowerCase()}"`)).toBe(darwinHostId);
    expect(parseDarwinPlatformUuid(`"IOPlatformUUID" = "00000000-0000-0000-0000-000000000000"`)).toBeUndefined();
    expect(parseDarwinPlatformUuid("no platform uuid here")).toBeUndefined();
  });

  test("preserves LF-aligned Antigravity conflicting cwd record at the exact 1 MiB tail boundary and discards mid-line fragments", async () => {
    const root = fixture();
    const workspaceDir = join(root, "repo");
    const foreignDir = join(root, "foreign");
    const brainDir = join(root, "brain");
    const midLineBrainDir = join(root, "brain-midline");
    const configDir = join(root, "config", "peekfeed");
    const claudeDir = join(root, "claude-projects");
    mkdirSync(join(workspaceDir, ".git"), { recursive: true });
    mkdirSync(join(foreignDir, ".git"), { recursive: true });
    mkdirSync(brainDir, { recursive: true });
    mkdirSync(midLineBrainDir, { recursive: true });
    mkdirSync(join(claudeDir, "proj"), { recursive: true });

    const wsFile = join(workspaceDir, "src.ts");
    writeFileSync(wsFile, "export const ok = true;\n");

    const consentStore = createConsentStore({ configDir });
    consentStore.grant("antigravity", brainDir);

    const TAIL_BYTES = 1024 * 1024;
    const foreignRecord = planner({ Cwd: foreignDir });
    const workspaceRecord = planner({ Cwd: workspaceDir, Path: wsFile });
    const paddingPrefix = "{\"type\":\"NOTE\",\"pad\":\"";
    const paddingSuffix = "\"}\n";
    const remaining =
      TAIL_BYTES -
      Buffer.byteLength(foreignRecord, "utf8") -
      Buffer.byteLength(workspaceRecord, "utf8") -
      Buffer.byteLength(paddingPrefix, "utf8") -
      Buffer.byteLength(paddingSuffix, "utf8");
    expect(remaining).toBeGreaterThan(0);
    const tailChunk = `${foreignRecord}${workspaceRecord}${paddingPrefix}${"a".repeat(remaining)}${paddingSuffix}`;
    expect(Buffer.byteLength(tailChunk, "utf8")).toBe(TAIL_BYTES);

    // 1. LF-aligned conflicting foreign cwd record starting at the exact 1 MiB tail boundary (tailStart > 0, byte at tailStart - 1 is 0x0a).
    const lfBoundaryFile = join(brainDir, "lf-boundary-conflict.jsonl");
    const earlierLine = JSON.stringify({ type: "NOTE", pad: "earlier-line-before-tail" }) + "\n";
    writeFileSync(lfBoundaryFile, earlierLine + tailChunk);
    expect(lstatSync(lfBoundaryFile).size).toBe(Buffer.byteLength(earlierLine, "utf8") + TAIL_BYTES);

    // 2. CRLF-aligned conflicting foreign cwd record at the exact 1 MiB tail boundary (byte at tailStart - 1 is still 0x0a).
    const crlfBoundaryFile = join(brainDir, "crlf-boundary-conflict.jsonl");
    const earlierCrlf = JSON.stringify({ type: "NOTE", pad: "earlier-crlf-line" }) + "\r\n";
    writeFileSync(crlfBoundaryFile, earlierCrlf + tailChunk);
    expect(lstatSync(crlfBoundaryFile).size).toBe(Buffer.byteLength(earlierCrlf, "utf8") + TAIL_BYTES);

    // 3. Mid-line fragment at tailStart (preceding byte is NOT 0x0a): forged foreign JSON suffix inside an earlier line MUST be discarded.
    const midLineFile = join(midLineBrainDir, "midline-fragment-ok.jsonl");
    const nonLfPrefix = `{"type":"NOTE","junk":"${"b".repeat(128)}`;
    writeFileSync(midLineFile, nonLfPrefix + tailChunk);
    expect(lstatSync(midLineFile).size).toBe(Buffer.byteLength(nonLfPrefix, "utf8") + TAIL_BYTES);

    // 4. Exact 64 KiB head boundary in metadataForFile (Claude): complete record ends at byte 65536 with LF at byte 65536.
    const HEAD_BYTES = 64 * 1024;
    const claudeHeadBoundaryFile = join(claudeDir, "proj", "exact-64k-head.jsonl");
    const claudeMetaLine = JSON.stringify({ type: "user", cwd: workspaceDir, gitBranch: "feat/exact-64k" });
    const headPadPrefix = "{\"type\":\"summary\",\"summary\":\"";
    const headPadSuffix = "\"}\n";
    const headPadLen =
      HEAD_BYTES -
      Buffer.byteLength(claudeMetaLine, "utf8") -
      Buffer.byteLength(headPadPrefix, "utf8") -
      Buffer.byteLength(headPadSuffix, "utf8");
    expect(headPadLen).toBeGreaterThan(0);
    const headExactPrefix = `${headPadPrefix}${"p".repeat(headPadLen)}${headPadSuffix}${claudeMetaLine}`;
    expect(Buffer.byteLength(headExactPrefix, "utf8")).toBe(HEAD_BYTES);
    writeFileSync(claudeHeadBoundaryFile, `${headExactPrefix}\n{"type":"assistant","note":"trailing-after-64k"}\n`);
    expect(lstatSync(claudeHeadBoundaryFile).size).toBeGreaterThan(HEAD_BYTES);

    // LF/CRLF-aligned tail conflicts already prove mixed roots without needing earlier bytes (truncated: false).
    const result = await discoverSessionsWithMeta({
      workspaceDir,
      claudeProjectsDir: claudeDir,
      consentStore,
      includeDefaultAgentDirs: false,
      homeDir: root,
    });
    expect(result.truncated).toBe(false);

    const lfSession = result.sessions.find((s) => s.sourceLocation === lfBoundaryFile);
    expect(lfSession).toMatchObject({ resolvable: false, matchesWorkspace: false });
    expect(lfSession?.resolvedWorkspaceDir).toBeUndefined();
    await expect(
      resolveExplicitSourcePath(lfBoundaryFile, { workspaceDir, consentStore, homeDir: root }),
    ).rejects.toThrow(/verify.*workspace/i);

    const crlfSession = result.sessions.find((s) => s.sourceLocation === crlfBoundaryFile);
    expect(crlfSession).toMatchObject({ resolvable: false, matchesWorkspace: false });
    expect(crlfSession?.resolvedWorkspaceDir).toBeUndefined();
    await expect(
      resolveExplicitSourcePath(crlfBoundaryFile, { workspaceDir, consentStore, homeDir: root }),
    ).rejects.toThrow(/verify.*workspace/i);

    const claudeHeadSession = result.sessions.find((s) => s.sourceLocation === claudeHeadBoundaryFile);
    expect(claudeHeadSession).toMatchObject({
      resolvable: true,
      matchesWorkspace: true,
      resolvedWorkspaceDir: workspaceDir,
      branch: "feat/exact-64k",
    });

    // Mid-line fragment is discarded so the tail contains only workspaceRecord, and because earlier
    // bytes before the 1 MiB tail were skipped, discovery marks truncated: true (blocking auto-selection)
    // AND refuses to certify the individual indeterminate session as a verified workspace match.
    consentStore.grant("antigravity", midLineBrainDir);
    const midLineResult = await discoverSessionsWithMeta({
      workspaceDir,
      antigravityBrainDir: midLineBrainDir,
      consentStore,
      includeDefaultAgentDirs: false,
      homeDir: root,
    });
    expect(midLineResult.truncated).toBe(true);
    expect(pickBestWorkspaceSession(midLineResult.sessions, { truncated: midLineResult.truncated })).toBeUndefined();
    const midLineSession = midLineResult.sessions.find((s) => s.sourceLocation === midLineFile);
    expect(midLineSession).toMatchObject({
      resolvable: false,
      matchesWorkspace: false,
    });
    expect(midLineSession?.resolvedWorkspaceDir).toBeUndefined();
    expect(midLineSession?.workspaceHint).toBeUndefined();
    // Because earlier bytes before the 1 MiB tail were skipped (indeterminate), manual path
    // resolution must refuse to certify workspace exclusivity or issue a pin.
    await expect(
      resolveExplicitSourcePath(midLineFile, { workspaceDir, consentStore, homeDir: root }),
    ).rejects.toThrow(/verify.*workspace|not inspected/i);
  });

  test("fails closed (truncated: true) on unexpected filesystem errors like ETIMEDOUT during candidate verification for agent and generic sources", async () => {
    const root = fixture();
    const workspaceDir = join(root, "repo");
    const claudeDir = join(root, "claude-projects");
    const extraGenericDir = join(root, "extra-generic");
    mkdirSync(join(workspaceDir, ".git"), { recursive: true });
    mkdirSync(join(workspaceDir, ".peekfeed"), { recursive: true });
    mkdirSync(join(claudeDir, "proj"), { recursive: true });
    mkdirSync(extraGenericDir, { recursive: true });

    const now = Date.now();
    const nonce = generateBindNonce();

    const claudeCand1 = writeJsonl(
      join(claudeDir, "proj", "cand-1.jsonl"),
      now,
      {
        type: "assistant",
        cwd: workspaceDir,
        gitBranch: "main",
        message: {
          role: "assistant",
          content: [{ type: "tool_use", id: "bind-etimedout-1", name: "Bash", input: { command: `echo ${nonce}` } }],
        },
      },
      {
        type: "user",
        cwd: workspaceDir,
        message: {
          role: "user",
          content: [{ type: "tool_result", tool_use_id: "bind-etimedout-1", content: `${nonce}\n` }],
        },
      },
    );
    const claudeCand2 = writeJsonl(
      join(claudeDir, "proj", "cand-2.jsonl"),
      now - 1000,
      {
        type: "assistant",
        cwd: workspaceDir,
        gitBranch: "main",
        message: {
          role: "assistant",
          content: [{ type: "tool_use", id: "bind-etimedout-2", name: "Bash", input: { command: `echo ${nonce}` } }],
        },
      },
      {
        type: "user",
        cwd: workspaceDir,
        message: {
          role: "user",
          content: [{ type: "tool_result", tool_use_id: "bind-etimedout-2", content: `${nonce}\n` }],
        },
      },
    );
    const wsGenericOk = writeJsonl(join(workspaceDir, ".peekfeed", "ws-ok.jsonl"), now, {
      id: "1",
      ts: now,
      kind: "message",
      role: "assistant",
      text: "ok",
    });
    const wsGenericFail = writeJsonl(join(workspaceDir, ".peekfeed", "ws-fail.jsonl"), now - 1000, {
      id: "2",
      ts: now - 1000,
      kind: "message",
      role: "assistant",
      text: "fail",
    });
    const extraGenericOk = writeJsonl(join(extraGenericDir, "extra-ok.jsonl"), now, {
      id: "3",
      ts: now,
      kind: "message",
      role: "assistant",
      text: "ok",
    });
    const extraGenericFail = writeJsonl(join(extraGenericDir, "extra-fail.jsonl"), now - 1000, {
      id: "4",
      ts: now - 1000,
      kind: "message",
      role: "assistant",
      text: "fail",
    });

    const realOpenSync = fs.openSync;
    const realRealpathNative = fs.realpathSync.native;
    let failOpenPath: string | null = null;
    let failOpenCode = "ETIMEDOUT";
    let failRealpathPath: string | null = null;
    let failRealpathCode = "EHOSTDOWN";

    const openSpy = spyOn(fs, "openSync").mockImplementation((target, ...rest) => {
      if (failOpenPath && String(target) === failOpenPath) {
        const err = new Error(`Synthetic ${failOpenCode} opening ${target}`) as NodeJS.ErrnoException;
        err.code = failOpenCode;
        throw err;
      }
      return realOpenSync(target, ...(rest as [fs.OpenMode, fs.Mode?]));
    });
    const realpathSpy = spyOn(fs.realpathSync, "native").mockImplementation((target, ...rest) => {
      if (failRealpathPath && String(target) === failRealpathPath) {
        const err = new Error(`Synthetic ${failRealpathCode} resolving ${target}`) as NodeJS.ErrnoException;
        err.code = failRealpathCode;
        throw err;
      }
      return realRealpathNative(target, ...(rest as [fs.EncodingOption?]));
    });

    try {
      // 1. ETIMEDOUT on openSync for Claude candidate 2 while candidate 1 exists -> truncated: true & auto-selection suppressed.
      failOpenPath = claudeCand2;
      failOpenCode = "ETIMEDOUT";
      const claudeMeta = await discoverSessionsWithMeta({
        workspaceDir,
        claudeProjectsDir: claudeDir,
        includeDefaultAgentDirs: false,
        homeDir: root,
      });
      expect(claudeMeta.truncated).toBe(true);
      expect(claudeMeta.sessions.some((s) => s.sourceLocation === claudeCand1)).toBe(true);
      expect(claudeMeta.sessions.some((s) => s.sourceLocation === claudeCand2)).toBe(false);

      const claudeDiscovered = await discoverSessions({
        workspaceDir,
        claudeProjectsDir: claudeDir,
        includeDefaultAgentDirs: false,
        homeDir: root,
      });
      expect(isDiscoveryTruncated(claudeDiscovered)).toBe(true);
      expect(pickBestWorkspaceSession(claudeDiscovered)).toBeUndefined();
      const claudeAnalysis = analyzeDiscoveredSessions(claudeDiscovered);
      expect(claudeAnalysis.truncated).toBe(true);
      expect(claudeAnalysis.focusId).toBeNull();
      await expect(
        resolveAutoDetectedShareSession({
          workspaceDir,
          claudeProjectsDir: claudeDir,
          includeDefaultAgentDirs: false,
        }),
      ).rejects.toThrow(/truncated.*automatic session selection was skipped/i);
      await expect(
        findSessionByBindNonce(nonce, {
          workspaceDir,
          claudeProjectsDir: claudeDir,
          includeDefaultAgentDirs: false,
          homeDir: root,
        }),
      ).rejects.toThrow(IncompleteBindScanError);

      // 2. Unexpected network/storage errors on realpathSync (EHOSTDOWN, ENETUNREACH) during source verification also fail closed.
      failOpenPath = null;
      for (const code of ["EHOSTDOWN", "ENETUNREACH"] as const) {
        failRealpathPath = claudeCand2;
        failRealpathCode = code;
        const netMeta = await discoverSessionsWithMeta({
          workspaceDir,
          claudeProjectsDir: claudeDir,
          includeDefaultAgentDirs: false,
          homeDir: root,
        });
        expect(netMeta.truncated).toBe(true);
        expect(pickBestWorkspaceSession(netMeta.sessions, { truncated: netMeta.truncated })).toBeUndefined();
      }
      failRealpathPath = null;

      // 3. Workspace-local generic candidate handler: ETIMEDOUT on openSync marks truncated: true and suppresses auto-selection.
      failOpenPath = wsGenericFail;
      failOpenCode = "ETIMEDOUT";
      const wsGenericMeta = await discoverSessionsWithMeta({
        workspaceDir,
        includeDefaultAgentDirs: false,
        homeDir: root,
      });
      expect(wsGenericMeta.truncated).toBe(true);
      expect(wsGenericMeta.sessions.map((s) => s.sourceLocation)).toEqual([wsGenericOk]);
      expect(pickBestWorkspaceSession(wsGenericMeta.sessions, { truncated: wsGenericMeta.truncated })).toBeUndefined();
      expect(analyzeDiscoveredSessions(wsGenericMeta.sessions, undefined, { truncated: wsGenericMeta.truncated }).focusId).toBeNull();

      // 4. Extra generic candidate handler: ETIMEDOUT on openSync marks truncated: true and suppresses auto-selection.
      failOpenPath = extraGenericFail;
      failOpenCode = "ETIMEDOUT";
      const extraGenericMeta = await discoverSessionsWithMeta({
        workspaceDir,
        genericDirs: [extraGenericDir],
        includeDefaultAgentDirs: false,
        homeDir: root,
      });
      expect(extraGenericMeta.truncated).toBe(true);
      expect(extraGenericMeta.sessions.some((s) => s.sourceLocation === wsGenericOk)).toBe(true);
      expect(extraGenericMeta.sessions.some((s) => s.sourceLocation === extraGenericOk)).toBe(true);
      expect(extraGenericMeta.sessions.some((s) => s.sourceLocation === extraGenericFail)).toBe(false);
      expect(
        pickBestWorkspaceSession(extraGenericMeta.sessions, { truncated: extraGenericMeta.truncated }),
      ).toBeUndefined();

      // 5. Positive control: benign disappearing/symlink errors (ENOENT, ENOTDIR, ELOOP) on openSync do NOT falsely mark truncated.
      for (const benignCode of ["ENOENT", "ENOTDIR", "ELOOP"] as const) {
        failOpenPath = claudeCand2;
        failOpenCode = benignCode;
        const benignClaude = await discoverSessionsWithMeta({
          workspaceDir,
          claudeProjectsDir: claudeDir,
          includeDefaultAgentDirs: false,
          homeDir: root,
        });
        expect(benignClaude.truncated).toBe(false);
        expect(benignClaude.sessions.some((s) => s.sourceLocation === claudeCand1)).toBe(true);
        expect(benignClaude.sessions.some((s) => s.sourceLocation === claudeCand2)).toBe(false);
      }

      failOpenPath = wsGenericFail;
      failOpenCode = "ENOENT";
      const benignWsGeneric = await discoverSessionsWithMeta({
        workspaceDir,
        includeDefaultAgentDirs: false,
        homeDir: root,
      });
      expect(benignWsGeneric.truncated).toBe(false);
      expect(benignWsGeneric.sessions.map((s) => s.sourceLocation)).toEqual([wsGenericOk]);
    } finally {
      openSpy.mockRestore();
      realpathSpy.mockRestore();
    }
  });

  test("marks discovery truncated and disables auto-selection and binding when consent store snapshot or refresh throws", async () => {
    const root = fixture();
    const workspaceDir = join(root, "repo");
    const claudeDir = join(root, "claude-projects");
    const brainDir = join(root, "brain");
    const configDir = join(root, "config", "peekfeed");
    mkdirSync(join(workspaceDir, ".git"), { recursive: true });
    mkdirSync(join(claudeDir, "proj"), { recursive: true });
    mkdirSync(brainDir, { recursive: true });

    const now = Date.now();
    const nonce = generateBindNonce();
    const wsFile = join(workspaceDir, "index.ts");
    writeFileSync(wsFile, "export const ok = true;\n");

    const claudeVisible = writeJsonl(
      join(claudeDir, "proj", "visible-claude.jsonl"),
      now - 2_000,
      { type: "user", cwd: workspaceDir, gitBranch: "main" },
      {
        type: "assistant",
        cwd: workspaceDir,
        message: {
          content: [{ type: "tool_use", id: "tool_1", name: "Bash", input: { command: `echo ${nonce}` } }],
        },
      },
      {
        type: "user",
        cwd: workspaceDir,
        message: {
          content: [{ type: "tool_result", tool_use_id: "tool_1", content: `${nonce}\n` }],
        },
      },
    );
    const antigravityFile = join(brainDir, "consented-ag.jsonl");
    writeFileSync(antigravityFile, planner({ Cwd: workspaceDir, Path: wsFile }));
    utimesSync(antigravityFile, (now - 1_000) / 1000, (now - 1_000) / 1000);

    const consentStore = createConsentStore({ configDir });
    consentStore.grant("antigravity", brainDir);

    // Positive control: healthy consent store discovers both sessions with truncated: false.
    const healthy = await discoverSessionsWithMeta({
      workspaceDir,
      claudeProjectsDir: claudeDir,
      consentStore,
      includeDefaultAgentDirs: false,
      homeDir: root,
    });
    expect(healthy.truncated).toBe(false);
    expect(healthy.sessions.map((s) => s.sourceLocation).sort()).toEqual([antigravityFile, claudeVisible].sort());

    // 1. Initial consentStore.snapshot() throws alongside one visible workspace session.
    const snapshotError = Object.assign(new Error("simulated transient EIO reading consent store"), { code: "EIO" });
    const snapshotSpy = spyOn(consentStore, "snapshot").mockImplementation(() => {
      throw snapshotError;
    });
    try {
      const meta = await discoverSessionsWithMeta({
        workspaceDir,
        claudeProjectsDir: claudeDir,
        consentStore,
        includeDefaultAgentDirs: false,
        homeDir: root,
      });
      expect(meta.truncated).toBe(true);
      expect(meta.sessions.map((s) => s.sourceLocation)).toEqual([claudeVisible]);
      expect(pickBestWorkspaceSession(meta.sessions, { truncated: meta.truncated })).toBeUndefined();
      const analyzedMeta = analyzeDiscoveredSessions(meta.sessions, undefined, { truncated: meta.truncated });
      expect(analyzedMeta.truncated).toBe(true);
      expect(analyzedMeta.focusId).toBeNull();

      const discovered = await discoverSessions({
        workspaceDir,
        claudeProjectsDir: claudeDir,
        consentStore,
        includeDefaultAgentDirs: false,
        homeDir: root,
      });
      expect(discovered.map((s) => s.sourceLocation)).toEqual([claudeVisible]);
      expect(isDiscoveryTruncated(discovered)).toBe(true);
      expect(pickBestWorkspaceSession(discovered)).toBeUndefined();
      const analyzed = analyzeDiscoveredSessions(discovered);
      expect(analyzed.truncated).toBe(true);
      expect(analyzed.focusId).toBeNull();

      await expect(
        findSessionByBindNonce(nonce, {
          workspaceDir,
          claudeProjectsDir: claudeDir,
          consentStore,
          includeDefaultAgentDirs: false,
          homeDir: root,
        }),
      ).rejects.toThrow(IncompleteBindScanError);

      // Early sourceCount === 0 path must also report truncated: true and fail closed for bind.
      const noOtherSources = await discoverSessionsWithMeta({
        workspaceDir,
        consentStore,
        includeDefaultAgentDirs: false,
        homeDir: root,
      });
      expect(noOtherSources).toEqual({ sessions: [], truncated: true });
      await expect(
        findSessionByBindNonce(nonce, {
          workspaceDir,
          consentStore,
          includeDefaultAgentDirs: false,
          homeDir: root,
        }),
      ).rejects.toThrow(IncompleteBindScanError);

      // End-to-end launcher: GET /api/launcher/sessions reports truncated: true and focus: null;
      // POST /api/launcher/bind refuses with 409 discovery_truncated.
      const launcher = new PeekfeedLauncherServer({
        workspaceDir,
        discoverOptions: {
          workspaceDir,
          claudeProjectsDir: claudeDir,
          includeDefaultAgentDirs: false,
          homeDir: root,
        },
        consentStore,
        controlFilePath: join(root, "launcher-consent-eio", "launcher.json"),
        renderHtml: () => "",
        tunnelBinaryPath: join(root, "absent-cloudflared"),
      });
      try {
        const started = await launcher.start();
        const bsRes = await fetch(`${started.localUrl}/api/launcher/bootstrap`, {
          method: "POST",
          headers: {
            "Content-Type": "application/json",
            Origin: started.localUrl,
            "Sec-Fetch-Site": "same-origin",
          },
          body: JSON.stringify({ bootstrap: started.bootstrapToken }),
        });
        expect(bsRes.status).toBe(200);
        const { sessionBearer } = (await bsRes.json()) as { sessionBearer: string };

        const sessionsRes = await fetch(`${started.localUrl}/api/launcher/sessions`, {
          headers: { Authorization: `Bearer ${sessionBearer}`, "Sec-Fetch-Site": "same-origin" },
        });
        expect(sessionsRes.status).toBe(200);
        const snapshot = (await sessionsRes.json()) as {
          snapshotId: string;
          sessions: Array<{ agent: string; pin: string }>;
          focus: string | null;
          truncated: boolean;
        };
        expect(snapshot.truncated).toBe(true);
        expect(snapshot.focus).toBeNull();
        expect(snapshot.sessions).toHaveLength(1);
        expect(snapshot.sessions[0]?.agent).toBe("claude");

        const bindRes = await fetch(`${started.localUrl}/api/launcher/bind`, {
          method: "POST",
          headers: {
            "Content-Type": "application/json",
            Authorization: `Bearer ${sessionBearer}`,
            Origin: started.localUrl,
            "Sec-Fetch-Site": "same-origin",
          },
          body: JSON.stringify({ snapshotId: snapshot.snapshotId }),
        });
        expect(bindRes.status).toBe(409);
        const bindErr = (await bindRes.json()) as { error?: string };
        expect(bindErr.error).toBe("discovery_truncated");
      } finally {
        await launcher.close();
      }
    } finally {
      snapshotSpy.mockRestore();
    }

    // 2. Initial snapshot() succeeds, then refreshSnapshot() throws during Antigravity candidate evaluation.
    const refreshError = Object.assign(new Error("simulated transient EIO refreshing consent store"), { code: "EIO" });
    const refreshSpy = spyOn(consentStore, "refreshSnapshot").mockImplementation(() => {
      throw refreshError;
    });
    try {
      const refreshedMeta = await discoverSessionsWithMeta({
        workspaceDir,
        claudeProjectsDir: claudeDir,
        consentStore,
        includeDefaultAgentDirs: false,
        homeDir: root,
      });
      expect(refreshedMeta.truncated).toBe(true);
      expect(refreshedMeta.sessions.map((s) => s.sourceLocation)).toEqual([claudeVisible]);
      expect(pickBestWorkspaceSession(refreshedMeta.sessions, { truncated: refreshedMeta.truncated })).toBeUndefined();
      const analyzedRefresh = analyzeDiscoveredSessions(refreshedMeta.sessions, undefined, {
        truncated: refreshedMeta.truncated,
      });
      expect(analyzedRefresh.truncated).toBe(true);
      expect(analyzedRefresh.focusId).toBeNull();

      await expect(
        findSessionByBindNonce(nonce, {
          workspaceDir,
          claudeProjectsDir: claudeDir,
          consentStore,
          includeDefaultAgentDirs: false,
          homeDir: root,
        }),
      ).rejects.toThrow(IncompleteBindScanError);
    } finally {
      refreshSpy.mockRestore();
    }
  });

  test("marks discovery truncated and disables auto-selection and binding on unexpected I/O error during grant identity check, while treating ENOENT and identity mismatch as benign", async () => {
    const root = fixture();
    const workspaceDir = join(root, "repo");
    const claudeDir = join(root, "claude-projects");
    const brainDir = join(root, "brain");
    const configDir = join(root, "config", "peekfeed");
    mkdirSync(join(workspaceDir, ".git"), { recursive: true });
    mkdirSync(join(claudeDir, "proj"), { recursive: true });
    mkdirSync(brainDir, { recursive: true });

    const now = Date.now();
    const nonce = generateBindNonce();
    const wsFile = join(workspaceDir, "index.ts");
    writeFileSync(wsFile, "export const ok = true;\n");

    const claudeVisible = writeJsonl(
      join(claudeDir, "proj", "visible-claude.jsonl"),
      now - 2_000,
      { type: "user", cwd: workspaceDir, gitBranch: "main" },
      {
        type: "assistant",
        cwd: workspaceDir,
        message: {
          content: [{ type: "tool_use", id: "tool_1", name: "Bash", input: { command: `echo ${nonce}` } }],
        },
      },
      {
        type: "user",
        cwd: workspaceDir,
        message: {
          content: [{ type: "tool_result", tool_use_id: "tool_1", content: `${nonce}\n` }],
        },
      },
    );
    const antigravityFile = join(brainDir, "consented-ag.jsonl");
    writeFileSync(antigravityFile, planner({ Cwd: workspaceDir, Path: wsFile }));
    utimesSync(antigravityFile, (now - 1_000) / 1000, (now - 1_000) / 1000);

    const consentStore = createConsentStore({ configDir });
    consentStore.grant("antigravity", brainDir);

    // Baseline healthy control: both sessions discovered with truncated: false.
    expect(consentStore.checkConsentStatus("antigravity", brainDir)).toBe("valid");
    expect(consentStore.snapshot().checkConsentStatus("antigravity", brainDir)).toBe("valid");
    const healthy = await discoverSessionsWithMeta({
      workspaceDir,
      claudeProjectsDir: claudeDir,
      consentStore,
      includeDefaultAgentDirs: false,
      homeDir: root,
    });
    expect(healthy.truncated).toBe(false);
    expect(healthy.sessions.map((s) => s.sourceLocation).sort()).toEqual([antigravityFile, claudeVisible].sort());

    const realLstatSync = fs.lstatSync;
    let injectCode: string | null = null;
    let skipConsentCalls = 0;
    let discoverBrainCalls = 0;
    let consentBrainCalls = 0;
    let injectedCount = 0;

    // Intercept ONLY bigint lstatSync calls targeting brainDir inside consents.ts (directoryIdentity)
    // so consentStore.snapshot() and discover.ts resolveRootDirectory(brainDir) both succeed normally.
    const lstatSpy = spyOn(fs, "lstatSync").mockImplementation(((target: fs.PathLike, options?: fs.StatSyncOptions) => {
      if (String(target) === brainDir) {
        const isBigint = Boolean(options && typeof options === "object" && "bigint" in options && options.bigint);
        const fromConsents = (new Error().stack ?? "").includes("consents.ts");
        if (isBigint && fromConsents) {
          consentBrainCalls++;
          if (injectCode && consentBrainCalls > skipConsentCalls) {
            injectedCount++;
            const err = new Error(`Synthetic ${injectCode} inspecting granted directory ${brainDir}`) as NodeJS.ErrnoException;
            err.code = injectCode;
            throw err;
          }
        } else {
          discoverBrainCalls++;
        }
      }
      return realLstatSync(target, options as Parameters<typeof realLstatSync>[1]);
    }) as typeof fs.lstatSync);

    try {
      // 1. Unexpected I/O errors (EIO, ETIMEDOUT, EACCES) during root grant identity check.
      for (const ioCode of ["EIO", "ETIMEDOUT", "EACCES"] as const) {
        injectCode = ioCode;
        skipConsentCalls = 0;
        discoverBrainCalls = 0;
        consentBrainCalls = 0;
        injectedCount = 0;

        // Direct API distinguishes io_error while keeping hasValidConsent() fail-closed as false.
        expect(consentStore.snapshot().checkConsentStatus("antigravity", brainDir)).toBe("io_error");
        expect(consentStore.snapshot().hasValidConsent("antigravity", brainDir)).toBe(false);
        expect(consentStore.checkConsentStatus("antigravity", brainDir)).toBe("io_error");
        expect(consentStore.hasValidConsent("antigravity", brainDir)).toBe(false);

        discoverBrainCalls = 0;
        consentBrainCalls = 0;
        injectedCount = 0;
        const meta = await discoverSessionsWithMeta({
          workspaceDir,
          claudeProjectsDir: claudeDir,
          consentStore,
          includeDefaultAgentDirs: false,
          homeDir: root,
        });
        // Confirm resolveRootDirectory(brainDir) succeeded and EIO hit ONLY the grant identity check.
        expect(discoverBrainCalls).toBe(1);
        expect(injectedCount).toBe(1);
        expect(meta.truncated).toBe(true);
        expect(meta.sessions.map((s) => s.sourceLocation)).toEqual([claudeVisible]);
        expect(pickBestWorkspaceSession(meta.sessions, { truncated: meta.truncated })).toBeUndefined();
        const analysis = analyzeDiscoveredSessions(meta.sessions, undefined, { truncated: meta.truncated });
        expect(analysis.truncated).toBe(true);
        expect(analysis.focusId).toBeNull();
      }

      // Full auto-selection, bind, early sourceCount === 0, and explicit antigravityBrainDir paths under EIO.
      injectCode = "EIO";
      skipConsentCalls = 0;

      const discovered = await discoverSessions({
        workspaceDir,
        claudeProjectsDir: claudeDir,
        consentStore,
        includeDefaultAgentDirs: false,
        homeDir: root,
      });
      expect(discovered.map((s) => s.sourceLocation)).toEqual([claudeVisible]);
      expect(isDiscoveryTruncated(discovered)).toBe(true);
      expect(pickBestWorkspaceSession(discovered)).toBeUndefined();
      expect(analyzeDiscoveredSessions(discovered).focusId).toBeNull();

      // End-to-end launcher: GET /api/launcher/sessions reports truncated: true and focus: null;
      // POST /api/launcher/bind refuses with 409 discovery_truncated.
      const launcher = new PeekfeedLauncherServer({
        workspaceDir,
        discoverOptions: {
          workspaceDir,
          claudeProjectsDir: claudeDir,
          includeDefaultAgentDirs: false,
          homeDir: root,
        },
        consentStore,
        controlFilePath: join(root, "launcher-grant-identity-eio", "launcher.json"),
        renderHtml: () => "",
        tunnelBinaryPath: join(root, "absent-cloudflared"),
      });
      try {
        const started = await launcher.start();
        const bsRes = await fetch(`${started.localUrl}/api/launcher/bootstrap`, {
          method: "POST",
          headers: {
            "Content-Type": "application/json",
            Origin: started.localUrl,
            "Sec-Fetch-Site": "same-origin",
          },
          body: JSON.stringify({ bootstrap: started.bootstrapToken }),
        });
        expect(bsRes.status).toBe(200);
        const { sessionBearer } = (await bsRes.json()) as { sessionBearer: string };

        const sessionsRes = await fetch(`${started.localUrl}/api/launcher/sessions`, {
          headers: { Authorization: `Bearer ${sessionBearer}`, "Sec-Fetch-Site": "same-origin" },
        });
        expect(sessionsRes.status).toBe(200);
        const snapshot = (await sessionsRes.json()) as {
          snapshotId: string;
          sessions: Array<{ agent: string; pin: string }>;
          focus: string | null;
          truncated: boolean;
        };
        expect(snapshot.truncated).toBe(true);
        expect(snapshot.focus).toBeNull();
        expect(snapshot.sessions).toHaveLength(1);
        expect(snapshot.sessions[0]?.agent).toBe("claude");

        const bindRes = await fetch(`${started.localUrl}/api/launcher/bind`, {
          method: "POST",
          headers: {
            "Content-Type": "application/json",
            Authorization: `Bearer ${sessionBearer}`,
            Origin: started.localUrl,
            "Sec-Fetch-Site": "same-origin",
          },
          body: JSON.stringify({ snapshotId: snapshot.snapshotId }),
        });
        expect(bindRes.status).toBe(409);
        const bindErr = (await bindRes.json()) as { error?: string };
        expect(bindErr.error).toBe("discovery_truncated");
      } finally {
        await launcher.close();
      }

      await expect(
        findSessionByBindNonce(nonce, {
          workspaceDir,
          claudeProjectsDir: claudeDir,
          consentStore,
          includeDefaultAgentDirs: false,
          homeDir: root,
        }),
      ).rejects.toThrow(IncompleteBindScanError);

      // Early sourceCount === 0 path must also report truncated: true.
      const onlyConsentMeta = await discoverSessionsWithMeta({
        workspaceDir,
        consentStore,
        includeDefaultAgentDirs: false,
        homeDir: root,
      });
      expect(onlyConsentMeta).toEqual({ sessions: [], truncated: true });

      // Explicit antigravityBrainDir + consentStore path must also fail closed on identity EIO.
      discoverBrainCalls = 0;
      consentBrainCalls = 0;
      injectedCount = 0;
      const explicitDirMeta = await discoverSessionsWithMeta({
        workspaceDir,
        claudeProjectsDir: claudeDir,
        antigravityBrainDir: brainDir,
        consentStore,
        includeDefaultAgentDirs: false,
        homeDir: root,
      });
      expect(discoverBrainCalls).toBe(1);
      expect(injectedCount).toBe(1);
      expect(explicitDirMeta.truncated).toBe(true);
      expect(explicitDirMeta.sessions.map((s) => s.sourceLocation)).toEqual([claudeVisible]);
      expect(pickBestWorkspaceSession(explicitDirMeta.sessions, { truncated: explicitDirMeta.truncated })).toBeUndefined();

      // 2. Per-candidate revalidation path: initial root identity check (2 bigint lstat calls) succeeds,
      // then EIO fires ONLY during candidate evaluation's consent revalidation.
      injectCode = "EIO";
      skipConsentCalls = 2;
      discoverBrainCalls = 0;
      consentBrainCalls = 0;
      injectedCount = 0;
      const candidateRevalMeta = await discoverSessionsWithMeta({
        workspaceDir,
        claudeProjectsDir: claudeDir,
        consentStore,
        includeDefaultAgentDirs: false,
        homeDir: root,
      });
      expect(discoverBrainCalls).toBe(1);
      expect(consentBrainCalls).toBe(3);
      expect(injectedCount).toBe(1);
      expect(candidateRevalMeta.truncated).toBe(true);
      expect(candidateRevalMeta.sessions.map((s) => s.sourceLocation)).toEqual([claudeVisible]);
      expect(
        pickBestWorkspaceSession(candidateRevalMeta.sessions, { truncated: candidateRevalMeta.truncated }),
      ).toBeUndefined();
      expect(
        analyzeDiscoveredSessions(candidateRevalMeta.sessions, undefined, { truncated: candidateRevalMeta.truncated }).focusId,
      ).toBeNull();

      consentBrainCalls = 0;
      injectedCount = 0;
      await expect(
        findSessionByBindNonce(nonce, {
          workspaceDir,
          claudeProjectsDir: claudeDir,
          consentStore,
          includeDefaultAgentDirs: false,
          homeDir: root,
        }),
      ).rejects.toThrow(IncompleteBindScanError);

      // 3. Positive control A: benign ENOENT/ENOTDIR/ELOOP during identity check does NOT spuriously mark truncated.
      for (const benignCode of ["ENOENT", "ENOTDIR", "ELOOP"] as const) {
        injectCode = benignCode;
        skipConsentCalls = 0;
        consentBrainCalls = 0;
        injectedCount = 0;

        expect(consentStore.snapshot().checkConsentStatus("antigravity", brainDir)).toBe("invalid");
        expect(consentStore.snapshot().hasValidConsent("antigravity", brainDir)).toBe(false);

        consentBrainCalls = 0;
        injectedCount = 0;
        const benignMeta = await discoverSessionsWithMeta({
          workspaceDir,
          claudeProjectsDir: claudeDir,
          consentStore,
          includeDefaultAgentDirs: false,
          homeDir: root,
        });
        expect(injectedCount).toBe(1);
        expect(benignMeta.truncated).toBe(false);
        expect(benignMeta.sessions.map((s) => s.sourceLocation)).toEqual([claudeVisible]);
        expect(pickBestWorkspaceSession(benignMeta.sessions, { truncated: benignMeta.truncated })?.sourceLocation).toBe(
          claudeVisible,
        );
        const benignAnalysis = analyzeDiscoveredSessions(benignMeta.sessions, undefined, {
          truncated: benignMeta.truncated,
        });
        expect(benignAnalysis.truncated).toBe(false);
        expect(benignAnalysis.focusId).toBe(benignMeta.sessions[0]!.id);
      }
    } finally {
      lstatSpy.mockRestore();
    }

    // 4. Positive control B: real directory identity mismatch (dir replaced with a new inode) does NOT mark truncated.
    const replacedTemp = join(root, "brain-replaced-old");
    renameSync(brainDir, replacedTemp);
    mkdirSync(brainDir, { recursive: true });
    writeFileSync(join(brainDir, "replacement-ag.jsonl"), planner({ Cwd: workspaceDir, Path: wsFile }));

    expect(consentStore.snapshot().checkConsentStatus("antigravity", brainDir)).toBe("invalid");
    expect(consentStore.snapshot().hasValidConsent("antigravity", brainDir)).toBe(false);

    const mismatchMeta = await discoverSessionsWithMeta({
      workspaceDir,
      claudeProjectsDir: claudeDir,
      consentStore,
      includeDefaultAgentDirs: false,
      homeDir: root,
    });
    expect(mismatchMeta.truncated).toBe(false);
    expect(mismatchMeta.sessions.map((s) => s.sourceLocation)).toEqual([claudeVisible]);
    expect(pickBestWorkspaceSession(mismatchMeta.sessions, { truncated: mismatchMeta.truncated })?.sourceLocation).toBe(
      claudeVisible,
    );
    const mismatchAnalysis = analyzeDiscoveredSessions(mismatchMeta.sessions, undefined, {
      truncated: mismatchMeta.truncated,
    });
    expect(mismatchAnalysis.truncated).toBe(false);
    expect(mismatchAnalysis.focusId).toBe(mismatchMeta.sessions[0]!.id);
  });

  test("rejects preview, start, and nonce-scan on cached explicit-antigravityBrainDir pins after revocation via a second consent store", async () => {
    const root = fixture();
    const workspaceDir = join(root, "repo-ext-revoke");
    const brainDir = join(root, "ag-brain-explicit");
    const configDir = join(root, "config", "peekfeed");
    mkdirSync(join(workspaceDir, ".git"), { recursive: true, mode: 0o755 });
    mkdirSync(brainDir, { recursive: true });

    const wsFile = join(workspaceDir, "src", "index.ts");
    mkdirSync(dirname(wsFile), { recursive: true });
    writeFileSync(wsFile, "export const v = 1;\n");

    const now = Date.now();
    const ag1Path = join(brainDir, "conv-a", ".system_generated", "logs", "transcript.jsonl");
    const ag2Path = join(brainDir, "conv-b", ".system_generated", "logs", "transcript.jsonl");
    writeJsonl(
      ag1Path,
      now,
      { type: "PLANNER_RESPONSE", step_index: 1, content: "Working A", tool_calls: [{ args: { Cwd: workspaceDir, Path: wsFile } }] },
    );
    writeJsonl(
      ag2Path,
      now - 1_000,
      { type: "PLANNER_RESPONSE", step_index: 1, content: "Working B", tool_calls: [{ args: { Cwd: workspaceDir, Path: wsFile } }] },
    );

    const storeA = createConsentStore({ configDir });
    const storeB = createConsentStore({ configDir });
    const grant = storeA.grant("antigravity", brainDir);

    const launcher = new PeekfeedLauncherServer({
      workspaceDir,
      discoverOptions: {
        workspaceDir,
        antigravityBrainDir: brainDir,
        includeDefaultAgentDirs: false,
        homeDir: root,
      },
      consentStore: storeA,
      controlFilePath: join(root, "launcher-ext-revoke", "launcher.json"),
      renderHtml: () => "",
      tunnelBinaryPath: join(root, "absent-cloudflared"),
    });

    try {
      const started = await launcher.start();
      const bsRes = await fetch(`${started.localUrl}/api/launcher/bootstrap`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Origin: started.localUrl,
          "Sec-Fetch-Site": "same-origin",
        },
        body: JSON.stringify({ bootstrap: started.bootstrapToken }),
      });
      expect(bsRes.status).toBe(200);
      const { sessionBearer } = (await bsRes.json()) as { sessionBearer: string };
      const getHeaders = { Authorization: `Bearer ${sessionBearer}`, "Sec-Fetch-Site": "same-origin" };
      const postHeaders = {
        ...getHeaders,
        "Content-Type": "application/json",
        Origin: started.localUrl,
      };

      const sessionsRes = await fetch(`${started.localUrl}/api/launcher/sessions`, { headers: getHeaders });
      expect(sessionsRes.status).toBe(200);
      const snapshot = (await sessionsRes.json()) as {
        snapshotId: string;
        sessions: Array<{ agent: string; pin: string; title: string }>;
        ambiguous: boolean;
        ambiguousPins: string[];
        truncated: boolean;
      };
      expect(snapshot.truncated).toBe(false);
      expect(snapshot.ambiguous).toBe(true);
      expect(snapshot.ambiguousPins).toHaveLength(2);
      expect(snapshot.sessions.every((s) => s.agent === "antigravity")).toBe(true);
      const cachedPin = snapshot.sessions.find((s) => s.title.includes("conv-a"))!.pin;

      // Positive control before revocation: preview and starting a live share succeed.
      const prePreviewRes = await fetch(`${started.localUrl}/api/launcher/preview`, {
        method: "POST",
        headers: postHeaders,
        body: JSON.stringify({ pin: cachedPin, disclosure: "activity_plus_chat" }),
      });
      expect(prePreviewRes.status).toBe(200);
      const { previewId } = (await prePreviewRes.json()) as { previewId: string };

      const liveStartRes = await fetch(`${started.localUrl}/api/launcher/start`, {
        method: "POST",
        headers: postHeaders,
        body: JSON.stringify({
          clientRequestId: randomUUID(),
          target: { kind: "discovered", pin: cachedPin },
          admissionMode: "auto",
          online: false,
          shareAll: false,
          level: "activity_plus_chat",
        }),
      });
      expect(liveStartRes.status).toBe(200);
      const runningShare = (await liveStartRes.json()) as { shareId: string; localUrl: string };

      const knockRes = await fetch(`${runningShare.localUrl}/api/knock`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ guestName: "LiveGuest" }),
      });
      expect(knockRes.status).toBe(201);
      const { guestToken } = (await knockRes.json()) as { guestToken: string };

      // Open a guest SSE stream and verify live delivery works BEFORE revocation.
      const sseRes = await fetch(`${runningShare.localUrl}/api/stream/sse`, {
        headers: { Authorization: `Bearer ${guestToken}` },
      });
      expect(sseRes.status).toBe(200);
      const sseReader = sseRes.body!.getReader();
      const decoder = new TextDecoder();
      let sseBuffer = "";
      const readSseUntil = async (predicate: (text: string) => boolean, timeoutMs = 3000): Promise<boolean> => {
        const deadline = Date.now() + timeoutMs;
        while (Date.now() < deadline) {
          if (predicate(sseBuffer)) return true;
          const remaining = Math.max(10, deadline - Date.now());
          const chunk = await Promise.race([
            sseReader.read(),
            Bun.sleep(remaining).then(() => ({ done: false as const, value: undefined })),
          ]);
          if (chunk.value) {
            sseBuffer += decoder.decode(chunk.value, { stream: true });
          }
          if (chunk.done) {
            return predicate(sseBuffer);
          }
        }
        return predicate(sseBuffer);
      };

      appendFileSync(
        ag1Path,
        JSON.stringify({
          type: "PLANNER_RESPONSE",
          step_index: 2,
          content: "Live event before external revoke",
          tool_calls: [{ args: { Cwd: workspaceDir, Path: wsFile } }],
        }) + "\n",
      );
      expect(await readSseUntil((text) => text.includes("Live event before external revoke"))).toBe(true);

      // Issue a bind nonce before revocation (after share start, which clears prior pending binds)
      // so the already-active bind must still fail closed with 409 consent_revoked after external revoke.
      const preBindRes = await fetch(`${started.localUrl}/api/launcher/bind`, {
        method: "POST",
        headers: postHeaders,
        body: JSON.stringify({ snapshotId: snapshot.snapshotId }),
      });
      expect(preBindRes.status).toBe(200);
      const { nonce } = (await preBindRes.json()) as { nonce: string };

      // Revoke via a second DirectoryConsentStore instance so launcher's local pin/bind caches stay populated
      // and the running Antigravity share's live tailer must detect revocation on the next live batch.
      const tailerStopSpy = spyOn(JsonlFileTailer.prototype, "stop");
      try {
        expect(storeB.revoke(grant.id)?.id).toBe(grant.id);

        // Immediately append a new record to the already-running share's transcript.
        appendFileSync(
          ag1Path,
          JSON.stringify({
            type: "PLANNER_RESPONSE",
            step_index: 3,
            content: "SENSITIVE_AFTER_EXTERNAL_REVOKE",
            tool_calls: [{ args: { Cwd: workspaceDir, Path: wsFile } }],
          }) + "\n",
        );

        // Drain the SSE stream to EOF (terminated with consent_revoked) without publishing the appended event.
        const drainDeadline = Date.now() + 3000;
        while (Date.now() < drainDeadline) {
          const remaining = Math.max(10, drainDeadline - Date.now());
          const chunk = await Promise.race([
            sseReader.read(),
            Bun.sleep(remaining).then(() => ({ done: false as const, value: undefined })),
          ]);
          if (chunk.value) {
            sseBuffer += decoder.decode(chunk.value, { stream: true });
          }
          if (chunk.done) break;
        }
        expect(sseBuffer).not.toContain("SENSITIVE_AFTER_EXTERNAL_REVOKE");
        expect(sseBuffer).toContain("consent_revoked");
        expect(tailerStopSpy.mock.calls.length).toBeGreaterThanOrEqual(1);

        // Active share must be closed cleanly.
        let activeState: { active: boolean } = { active: true };
        const activeDeadline = Date.now() + 2000;
        while (Date.now() < activeDeadline) {
          const activeRes = await fetch(`${started.localUrl}/api/launcher/active`, { headers: getHeaders });
          expect(activeRes.status).toBe(200);
          activeState = (await activeRes.json()) as { active: boolean };
          if (!activeState.active) break;
          await Bun.sleep(25);
        }
        expect(activeState.active).toBe(false);
      } finally {
        tailerStopSpy.mockRestore();
        await sseReader.cancel().catch(() => undefined);
      }

      // 1. Preview with cached pin must reject with 409 consent_revoked.
      const postPreviewRes = await fetch(`${started.localUrl}/api/launcher/preview`, {
        method: "POST",
        headers: postHeaders,
        body: JSON.stringify({ pin: cachedPin, disclosure: "activity_plus_chat" }),
      });
      expect(postPreviewRes.status).toBe(409);
      expect(JSON.stringify(await postPreviewRes.json())).toContain("consent_revoked");

      // 2. Start (both from_now and preview-bound shareAll) with cached pin must reject with 409 consent_revoked.
      for (const startPayload of [
        { clientRequestId: randomUUID(), target: { kind: "discovered", pin: cachedPin } },
        { clientRequestId: randomUUID(), target: { kind: "discovered", pin: cachedPin }, shareAll: true, previewId },
      ]) {
        const startRes = await fetch(`${started.localUrl}/api/launcher/start`, {
          method: "POST",
          headers: postHeaders,
          body: JSON.stringify(startPayload),
        });
        expect(startRes.status).toBe(409);
        expect(JSON.stringify(await startRes.json())).toContain("consent_revoked");
      }

      // 3. Nonce-scan on the already-active bind must reject with 409 consent_revoked.
      const bindPollRes = await fetch(`${started.localUrl}/api/launcher/bind/${encodeURIComponent(nonce)}`, {
        headers: getHeaders,
      });
      expect(bindPollRes.status).toBe(409);
      expect(await bindPollRes.json()).toEqual({ error: "consent_revoked" });

      // 4. Starting a new bind from the still-cached snapshot must also reject with 409 consent_revoked.
      const postBindRes = await fetch(`${started.localUrl}/api/launcher/bind`, {
        method: "POST",
        headers: postHeaders,
        body: JSON.stringify({ snapshotId: snapshot.snapshotId }),
      });
      expect(postBindRes.status).toBe(409);
      expect(JSON.stringify(await postBindRes.json())).toContain("consent_revoked");

      // 5. Fresh discovery after revocation exposes zero Antigravity sessions.
      const afterSessionsRes = await fetch(`${started.localUrl}/api/launcher/sessions`, { headers: getHeaders });
      expect(afterSessionsRes.status).toBe(200);
      const afterSnapshot = (await afterSessionsRes.json()) as { sessions: unknown[]; truncated: boolean };
      expect(afterSnapshot.truncated).toBe(false);
      expect(afterSnapshot.sessions).toHaveLength(0);
    } finally {
      await launcher.close();
    }
  });

  test("marks discovery truncated and fails bind closed when Codex, Claude, or Antigravity metadata exceeds its read window before workspace resolution", async () => {
    const root = fixture();
    const workspaceDir = join(root, "repo-oversized-meta");
    const codexDir = join(root, "codex-sessions");
    const claudeDir = join(root, "claude-projects");
    const brainDir = join(root, "ag-brain");
    const configDir = join(root, "config", "peekfeed");
    mkdirSync(join(workspaceDir, ".git"), { recursive: true });
    mkdirSync(codexDir, { recursive: true });
    mkdirSync(claudeDir, { recursive: true });
    mkdirSync(brainDir, { recursive: true });

    const now = Date.now();
    const codexNonce = generateBindNonce();

    // 1. Codex: first session_meta line crosses the 64 KiB boundary so cwd cannot be established within METADATA_BYTES.
    const oversizedCodex = writeJsonl(
      join(codexDir, "2026", "oversized-meta.jsonl"),
      now,
      {
        type: "session_meta",
        payload: {
          instructions: "x".repeat(70 * 1024),
          cwd: workspaceDir,
          git: { branch: "main" },
        },
      },
      {
        type: "response_item",
        payload: {
          type: "function_call",
          call_id: "codex-oversized-1",
          name: "exec_command",
          arguments: JSON.stringify({ cmd: `echo ${codexNonce}` }),
        },
      },
      {
        type: "response_item",
        payload: {
          type: "function_call_output",
          call_id: "codex-oversized-1",
          output: `${codexNonce}\n`,
        },
      },
    );
    const normalCodex = writeJsonl(
      join(codexDir, "2026", "normal-meta.jsonl"),
      now - 1_000,
      { type: "session_meta", payload: { cwd: workspaceDir, git: { branch: "main" } } },
      {
        type: "response_item",
        payload: {
          type: "function_call",
          call_id: "codex-normal-1",
          name: "exec_command",
          arguments: JSON.stringify({ cmd: `echo ${codexNonce}` }),
        },
      },
      {
        type: "response_item",
        payload: {
          type: "function_call_output",
          call_id: "codex-normal-1",
          output: `${codexNonce}\n`,
        },
      },
    );

    const codexMeta = await discoverSessionsWithMeta({
      workspaceDir,
      codexSessionsDir: codexDir,
      includeDefaultAgentDirs: false,
      homeDir: root,
    });
    expect(codexMeta.truncated).toBe(true);
    expect(pickBestWorkspaceSession(codexMeta.sessions, { truncated: codexMeta.truncated })).toBeUndefined();
    expect(analyzeDiscoveredSessions(codexMeta.sessions, undefined, { truncated: codexMeta.truncated }).focusId).toBeNull();

    // Bind MUST fail closed with IncompleteBindScanError instead of reporting normalCodex as a unique match.
    try {
      await findSessionByBindNonce(codexNonce, {
        workspaceDir,
        codexSessionsDir: codexDir,
        includeDefaultAgentDirs: false,
        homeDir: root,
      });
      throw new Error("Expected IncompleteBindScanError for oversized Codex session_meta");
    } catch (err) {
      expect(err).toBeInstanceOf(IncompleteBindScanError);
      expect((err as IncompleteBindScanError).discoveryTruncated).toBe(true);
    }

    // Positive control for Codex: a large (>64 KiB) transcript whose session_meta fits within 64 KiB is NOT truncated.
    writeJsonl(
      oversizedCodex,
      now,
      { type: "session_meta", payload: { cwd: workspaceDir, git: { branch: "main" } } },
      { type: "event_msg", payload: { type: "agent_message", message: "y".repeat(70 * 1024) } },
    );
    const codexHealthy = await discoverSessionsWithMeta({
      workspaceDir,
      codexSessionsDir: codexDir,
      includeDefaultAgentDirs: false,
      homeDir: root,
    });
    expect(codexHealthy.truncated).toBe(false);
    const boundNormalCodex = await findSessionByBindNonce(codexNonce, {
      workspaceDir,
      codexSessionsDir: codexDir,
      includeDefaultAgentDirs: false,
      homeDir: root,
    });
    expect(boundNormalCodex?.sourceLocation).toBe(normalCodex);

    // 2. Claude: an oversized (>64 KiB) opening record without cwd before a later cwd record also marks discovery truncated.
    const claudeNonce = generateBindNonce();
    writeJsonl(
      join(claudeDir, "proj", "oversized-head.jsonl"),
      now,
      { type: "summary", summary: "s".repeat(70 * 1024) },
      {
        type: "assistant",
        uuid: "c-ov-1",
        cwd: workspaceDir,
        message: { content: [{ type: "tool_use", id: "cl-ov-1", name: "Bash", input: { command: `echo ${claudeNonce}` } }] },
      },
      {
        type: "user",
        uuid: "c-ov-2",
        cwd: workspaceDir,
        message: { content: [{ type: "tool_result", tool_use_id: "cl-ov-1", content: `${claudeNonce}\n` }] },
      },
    );
    writeJsonl(
      join(claudeDir, "proj", "normal-head.jsonl"),
      now - 1_000,
      {
        type: "assistant",
        uuid: "c-norm-1",
        cwd: workspaceDir,
        message: { content: [{ type: "tool_use", id: "cl-norm-1", name: "Bash", input: { command: `echo ${claudeNonce}` } }] },
      },
      {
        type: "user",
        uuid: "c-norm-2",
        cwd: workspaceDir,
        message: { content: [{ type: "tool_result", tool_use_id: "cl-norm-1", content: `${claudeNonce}\n` }] },
      },
    );

    const claudeMeta = await discoverSessionsWithMeta({
      workspaceDir,
      claudeProjectsDir: claudeDir,
      includeDefaultAgentDirs: false,
      homeDir: root,
    });
    expect(claudeMeta.truncated).toBe(true);
    await expect(
      findSessionByBindNonce(claudeNonce, {
        workspaceDir,
        claudeProjectsDir: claudeDir,
        includeDefaultAgentDirs: false,
        homeDir: root,
      }),
    ).rejects.toThrow(IncompleteBindScanError);

    // 3. Antigravity: >1 MiB transcript whose tool-call workspace metadata fell before the 1 MiB tail window marks truncated.
    const agNonce = generateBindNonce();
    const consentStore = createConsentStore({ configDir });
    consentStore.grant("antigravity", brainDir);
    const agOversizedPath = join(brainDir, "conv-pre-tail", ".system_generated", "logs", "transcript.jsonl");
    mkdirSync(dirname(agOversizedPath), { recursive: true });
    writeFileSync(
      agOversizedPath,
      planner({ Cwd: workspaceDir }) +
        JSON.stringify({ type: "NOTE", pad: "z".repeat(1024 * 1024 + 4096) }) +
        "\n",
    );
    const agNormalPath = join(brainDir, "conv-normal", ".system_generated", "logs", "transcript.jsonl");
    writeJsonl(
      agNormalPath,
      now - 1_000,
      {
        type: "PLANNER_RESPONSE",
        step_index: 1,
        tool_calls: [
          {
            id: "ag-n-1",
            name: "run_command",
            args: { Cwd: JSON.stringify(workspaceDir), CommandLine: JSON.stringify(`echo ${agNonce}`) },
          },
        ],
      },
      { type: "TOOL_RESPONSE", step_index: 2, tool_call_id: "ag-n-1", name: "run_command", output: `${agNonce}\n` },
    );

    const agMeta = await discoverSessionsWithMeta({
      workspaceDir,
      consentStore,
      includeDefaultAgentDirs: false,
      homeDir: root,
    });
    expect(agMeta.truncated).toBe(true);
    await expect(
      findSessionByBindNonce(agNonce, {
        workspaceDir,
        consentStore,
        includeDefaultAgentDirs: false,
        homeDir: root,
      }),
    ).rejects.toThrow(IncompleteBindScanError);
  });

  test("invokes the bind sessionFilter predicate strictly once per candidate even when stateful", async () => {
    const root = fixture();
    const workspaceDir = join(root, "repo-stateful-filter");
    const claudeDir = join(root, "claude-projects");
    mkdirSync(join(workspaceDir, ".git"), { recursive: true });
    mkdirSync(claudeDir, { recursive: true });

    const now = Date.now();
    const nonce = generateBindNonce();
    writeJsonl(
      join(claudeDir, "proj", "idle.jsonl"),
      now,
      { type: "assistant", uuid: "idle-1", cwd: workspaceDir, message: { content: "idle" } },
    );
    const targetPath = writeJsonl(
      join(claudeDir, "proj", "target.jsonl"),
      now - 1_000,
      {
        type: "assistant",
        uuid: "t-1",
        cwd: workspaceDir,
        message: { content: [{ type: "tool_use", id: "tool-stateful", name: "Bash", input: { command: `echo ${nonce}` } }] },
      },
      {
        type: "user",
        uuid: "t-2",
        cwd: workspaceDir,
        message: { content: [{ type: "tool_result", tool_use_id: "tool-stateful", content: `${nonce}\n` }] },
      },
    );

    // A stateful single-use predicate accepts each distinct session ID once and rejects it on any second call.
    const seenIds = new Set<string>();
    const callCounts = new Map<string, number>();
    const singleUseFilter = (session: DiscoveredSession): boolean => {
      callCounts.set(session.id, (callCounts.get(session.id) ?? 0) + 1);
      if (seenIds.has(session.id)) return false;
      seenIds.add(session.id);
      return true;
    };

    const found = await findSessionByBindNonce(nonce, {
      workspaceDir,
      claudeProjectsDir: claudeDir,
      includeDefaultAgentDirs: false,
      homeDir: root,
      sessionFilter: singleUseFilter,
    });
    expect(found?.sourceLocation).toBe(targetPath);
    expect(callCounts.size).toBe(2);
    for (const count of callCounts.values()) {
      expect(count).toBe(1);
    }
  });

  test("fails fast with IncompleteBindScanError in waitForBindNonce on exact one-candidate limit overflow when the match is in the dropped session", async () => {
    const root = fixture();
    const workspaceDir = join(root, "repo-limit-overflow");
    const claudeDir = join(root, "claude-projects");
    mkdirSync(join(workspaceDir, ".git"), { recursive: true });
    mkdirSync(claudeDir, { recursive: true });

    const now = Date.now();
    const nonce = generateBindNonce();
    // Session 1 (newer) has NO match; Session 2 (older) has the match and is dropped by limit: 1.
    writeJsonl(
      join(claudeDir, "proj", "newer-no-match.jsonl"),
      now,
      { type: "assistant", uuid: "n-1", cwd: workspaceDir, message: { content: "no bind here" } },
    );
    writeJsonl(
      join(claudeDir, "proj", "older-has-match.jsonl"),
      now - 1_000,
      {
        type: "assistant",
        uuid: "o-1",
        cwd: workspaceDir,
        message: { content: [{ type: "tool_use", id: "tool-overflow", name: "Bash", input: { command: `echo ${nonce}` } }] },
      },
      {
        type: "user",
        uuid: "o-2",
        cwd: workspaceDir,
        message: { content: [{ type: "tool_result", tool_use_id: "tool-overflow", content: `${nonce}\n` }] },
      },
    );

    // Direct findSessionByBindNonce must throw IncompleteBindScanError with discoveryTruncated: true.
    try {
      await findSessionByBindNonce(nonce, {
        workspaceDir,
        claudeProjectsDir: claudeDir,
        includeDefaultAgentDirs: false,
        homeDir: root,
        limit: 1,
      });
      throw new Error("Expected IncompleteBindScanError on exact one-candidate overflow");
    } catch (err) {
      expect(err).toBeInstanceOf(IncompleteBindScanError);
      const scanErr = err as IncompleteBindScanError;
      expect(scanErr.discoveryTruncated).toBe(true);
      expect(scanErr.scannedCandidates).toBe(1);
    }

    // waitForBindNonce must fail fast on the first poll rather than polling until timeoutMs.
    let polls = 0;
    const startedAt = Date.now();
    await expect(
      waitForBindNonce(nonce, {
        workspaceDir,
        claudeProjectsDir: claudeDir,
        includeDefaultAgentDirs: false,
        homeDir: root,
        limit: 1,
        pollIntervalMs: 50,
        timeoutMs: 30_000,
        onCandidatesDiscovered: () => {
          polls += 1;
        },
      }),
    ).rejects.toBeInstanceOf(IncompleteBindScanError);
    expect(polls).toBe(1);
    expect(Date.now() - startedAt).toBeLessThan(2_000);
  });

  test("scopes CLI auto-detection by --agent before bounded collection so unrelated Codex sessions cannot trigger truncation for --agent claude", async () => {
    const root = fixture();
    const workspaceDir = join(root, "repo-scoped-agent");
    const claudeDir = join(root, "claude-projects");
    const codexDir = join(root, "codex-sessions");
    mkdirSync(join(workspaceDir, ".git"), { recursive: true });
    mkdirSync(claudeDir, { recursive: true });
    mkdirSync(codexDir, { recursive: true });

    const baseTime = Date.now();
    const claudeSession = writeJsonl(
      join(claudeDir, "proj", "only-claude.jsonl"),
      baseTime,
      { type: "assistant", cwd: workspaceDir, gitBranch: "main" },
    );
    // 30 older workspace Codex sessions fill the default limit (30) when unscoped.
    for (let i = 0; i < 30; i++) {
      writeJsonl(
        join(codexDir, "2026", `older-codex-${String(i).padStart(2, "0")}.jsonl`),
        baseTime - (i + 1) * 1_000,
        { type: "session_meta", payload: { cwd: workspaceDir, git: { branch: "main" } } },
      );
    }

    // Explicitly scoped to Claude: succeeds and selects the single workspace Claude session.
    const scopedBest = await resolveAutoDetectedShareSession({
      workspaceDir,
      explicitAgent: "claude",
      claudeProjectsDir: claudeDir,
      codexSessionsDir: codexDir,
      includeDefaultAgentDirs: false,
    });
    expect(scopedBest?.agent).toBe("claude");
    expect(scopedBest?.sourceLocation).toBe(claudeSession);

    // Unscoped discovery across all agents still sees 31 workspace sessions (> default limit 30) and fails closed.
    await expect(
      resolveAutoDetectedShareSession({
        workspaceDir,
        claudeProjectsDir: claudeDir,
        codexSessionsDir: codexDir,
        includeDefaultAgentDirs: false,
      }),
    ).rejects.toThrow(/truncated/i);

    // Default-dirs discovery with agents: ["claude"] also skips 30 older Codex sessions under ~/.codex/sessions.
    const defaultClaudeSession = writeJsonl(
      join(syntheticTestHome, ".claude", "projects", "proj", "home-claude.jsonl"),
      baseTime,
      { type: "assistant", cwd: workspaceDir, gitBranch: "main" },
    );
    for (let i = 0; i < 30; i++) {
      writeJsonl(
        join(syntheticTestHome, ".codex", "sessions", "2026", `home-codex-${String(i).padStart(2, "0")}.jsonl`),
        baseTime - (i + 1) * 1_000,
        { type: "session_meta", payload: { cwd: workspaceDir, git: { branch: "main" } } },
      );
    }
    const defaultScopedMeta = await discoverSessionsWithMeta({
      workspaceDir,
      homeDir: syntheticTestHome,
      agents: ["claude"],
      includeDefaultAgentDirs: true,
    });
    expect(defaultScopedMeta.truncated).toBe(false);
    expect(defaultScopedMeta.sessions.map((s) => s.sourceLocation)).toEqual([defaultClaudeSession]);

    // Genuinely truncated requested agent (31 workspace Claude sessions) still fails closed under explicitAgent: "claude".
    const crowdedClaudeDir = join(root, "crowded-claude-projects");
    for (let i = 0; i < 31; i++) {
      writeJsonl(
        join(crowdedClaudeDir, "proj", `claude-${String(i).padStart(2, "0")}.jsonl`),
        baseTime - i * 1_000,
        { type: "assistant", cwd: workspaceDir, gitBranch: "main" },
      );
    }
    await expect(
      resolveAutoDetectedShareSession({
        workspaceDir,
        explicitAgent: "claude",
        claudeProjectsDir: crowdedClaudeDir,
        codexSessionsDir: codexDir,
        includeDefaultAgentDirs: false,
      }),
    ).rejects.toThrow(/truncated/i);

    // Mixed-workspace case: 1 local Claude session + 30 verified foreign Claude sessions (31 total,
    // all fitting within the 120 metadata inspection budget). Foreign sessions are filtered before
    // bounded collection, so CLI auto-detection selects the sole local match both unscoped and with --agent claude.
    const foreignDir = join(root, "repo-foreign-mixed");
    mkdirSync(join(foreignDir, ".git"), { recursive: true });
    const mixedClaudeDir = join(root, "mixed-workspace-claude-projects");
    const soleLocalClaude = writeJsonl(
      join(mixedClaudeDir, "proj", "sole-local.jsonl"),
      baseTime - 50_000,
      { type: "assistant", cwd: workspaceDir, gitBranch: "main" },
    );
    for (let i = 0; i < 30; i++) {
      writeJsonl(
        join(mixedClaudeDir, "proj", `foreign-${String(i).padStart(2, "0")}.jsonl`),
        baseTime - i * 1_000,
        { type: "assistant", cwd: foreignDir, gitBranch: "other" },
      );
    }
    const mixedUnscoped = await resolveAutoDetectedShareSession({
      workspaceDir,
      claudeProjectsDir: mixedClaudeDir,
      includeDefaultAgentDirs: false,
    });
    expect(mixedUnscoped?.agent).toBe("claude");
    expect(mixedUnscoped?.sourceLocation).toBe(soleLocalClaude);

    const mixedScoped = await resolveAutoDetectedShareSession({
      workspaceDir,
      explicitAgent: "claude",
      claudeProjectsDir: mixedClaudeDir,
      includeDefaultAgentDirs: false,
    });
    expect(mixedScoped?.agent).toBe("claude");
    expect(mixedScoped?.sourceLocation).toBe(soleLocalClaude);

    // When foreign sessions exceed the metadata read budget (120) so uninspected candidates remain,
    // CLI auto-detection still fails closed with truncation.
    const overBudgetClaudeDir = join(root, "over-budget-mixed-claude");
    writeJsonl(
      join(overBudgetClaudeDir, "proj", "local-top.jsonl"),
      baseTime,
      { type: "assistant", cwd: workspaceDir, gitBranch: "main" },
    );
    for (let i = 0; i < 120; i++) {
      writeJsonl(
        join(overBudgetClaudeDir, "proj", `foreign-over-${String(i).padStart(3, "0")}.jsonl`),
        baseTime - (i + 1) * 100,
        { type: "assistant", cwd: foreignDir, gitBranch: "other" },
      );
    }
    await expect(
      resolveAutoDetectedShareSession({
        workspaceDir,
        explicitAgent: "claude",
        claudeProjectsDir: overBudgetClaudeDir,
        includeDefaultAgentDirs: false,
      }),
    ).rejects.toThrow(/truncated/i);
  });

  test("revoking Antigravity directory consent during onCandidatesDiscovered blocks waitForBindNonce from reading or matching the revoked transcript", async () => {
    const root = fixture();
    const workspaceDir = join(root, "repo-bind-ag-revoke");
    const brainDir = join(root, "ag-brain-revoke");
    const configDir = join(root, "config", "peekfeed");
    mkdirSync(join(workspaceDir, ".git"), { recursive: true });
    mkdirSync(brainDir, { recursive: true });

    const nonce = generateBindNonce();
    const now = Date.now();
    const transcriptPath = writeJsonl(
      join(brainDir, "conv-revoke", ".system_generated", "logs", "transcript.jsonl"),
      now,
      {
        type: "PLANNER_RESPONSE",
        step_index: 1,
        tool_calls: [
          {
            id: "ag-revoke-1",
            name: "run_command",
            args: { Cwd: JSON.stringify(workspaceDir), CommandLine: JSON.stringify(`echo ${nonce}`) },
          },
        ],
      },
      {
        type: "TOOL_RESPONSE",
        step_index: 2,
        tool_call_id: "ag-revoke-1",
        name: "run_command",
        output: `${nonce}\n`,
      },
    );

    const storeA = createConsentStore({ configDir });
    const storeB = createConsentStore({ configDir });
    const grant1 = storeA.grant("antigravity", brainDir);

    // Positive control before revocation: waitForBindNonce finds the Antigravity session.
    const preRevokeMatch = await waitForBindNonce(nonce, {
      workspaceDir,
      consentStore: storeA,
      includeDefaultAgentDirs: false,
      homeDir: root,
      timeoutMs: 100,
      pollIntervalMs: 20,
    });
    expect(preRevokeMatch?.agent).toBe("antigravity");
    expect(preRevokeMatch?.sourceLocation).toBe(transcriptPath);

    // Case 1 (grant-driven discovery): revoking consent inside onCandidatesDiscovered must prevent opening/reading/matching.
    const openedDuringGrantScan: string[] = [];
    let discoveredCountGrantScan = 0;
    const afterGrantRevoke = await waitForBindNonce(nonce, {
      workspaceDir,
      consentStore: storeA,
      includeDefaultAgentDirs: false,
      homeDir: root,
      timeoutMs: 80,
      pollIntervalMs: 20,
      onCandidatesDiscovered: (candidates) => {
        if (candidates.length > 0) {
          discoveredCountGrantScan += candidates.length;
          expect(storeB.revoke(grant1.id)?.id).toBe(grant1.id);
        }
      },
      fsOps: {
        openSync: ((path: fs.PathLike, flags?: fs.OpenMode, mode?: fs.Mode) => {
          openedDuringGrantScan.push(String(path));
          return fs.openSync(path, flags as fs.OpenMode, mode);
        }) as typeof fs.openSync,
      },
    });
    expect(discoveredCountGrantScan).toBe(1);
    expect(afterGrantRevoke).toBeUndefined();
    expect(openedDuringGrantScan).toEqual([]);

    // Case 2 (explicit antigravityBrainDir + consentStore): revoking inside onCandidatesDiscovered also blocks reading/matching.
    const grant2 = storeA.grant("antigravity", brainDir);
    const openedDuringExplicitScan: string[] = [];
    let discoveredCountExplicitScan = 0;
    const afterExplicitRevoke = await waitForBindNonce(nonce, {
      workspaceDir,
      antigravityBrainDir: brainDir,
      consentStore: storeA,
      includeDefaultAgentDirs: false,
      homeDir: root,
      timeoutMs: 80,
      pollIntervalMs: 20,
      onCandidatesDiscovered: (candidates) => {
        if (candidates.length > 0) {
          discoveredCountExplicitScan += candidates.length;
          expect(storeB.revoke(grant2.id)?.id).toBe(grant2.id);
        }
      },
      fsOps: {
        openSync: ((path: fs.PathLike, flags?: fs.OpenMode, mode?: fs.Mode) => {
          openedDuringExplicitScan.push(String(path));
          return fs.openSync(path, flags as fs.OpenMode, mode);
        }) as typeof fs.openSync,
      },
    });
    expect(discoveredCountExplicitScan).toBe(1);
    expect(afterExplicitRevoke).toBeUndefined();
    expect(openedDuringExplicitScan).toEqual([]);

    // Case 3: failing consent snapshot revalidation inside onCandidatesDiscovered fails closed with IncompleteBindScanError without reading.
    const grant3 = storeA.grant("antigravity", brainDir);
    const consentsFile = join(configDir, "consents.json");
    const openedDuringSnapshotFailure: string[] = [];
    try {
      await expect(
        waitForBindNonce(nonce, {
          workspaceDir,
          consentStore: storeA,
          includeDefaultAgentDirs: false,
          homeDir: root,
          timeoutMs: 80,
          pollIntervalMs: 20,
          onCandidatesDiscovered: (candidates) => {
            expect(candidates).toHaveLength(1);
            // Break permissions on consents.json so revalidation throws instead of silently reading.
            chmodSync(consentsFile, 0o644);
          },
          fsOps: {
            openSync: ((path: fs.PathLike, flags?: fs.OpenMode, mode?: fs.Mode) => {
              openedDuringSnapshotFailure.push(String(path));
              return fs.openSync(path, flags as fs.OpenMode, mode);
            }) as typeof fs.openSync,
          },
        }),
      ).rejects.toThrow(IncompleteBindScanError);
      expect(openedDuringSnapshotFailure).toEqual([]);
    } finally {
      chmodSync(consentsFile, 0o600);
    }

    // Case 4: revoking consent mid-read (after open, during readSync) discards the match via post-read revalidation.
    let revokedMidRead = false;
    const afterMidReadRevoke = await findSessionByBindNonce(nonce, {
      workspaceDir,
      consentStore: storeA,
      includeDefaultAgentDirs: false,
      homeDir: root,
      fsOps: {
        readSync: ((fd: number, buffer: NodeJS.ArrayBufferView, offset: number, length: number, position: fs.ReadPosition | null) => {
          if (!revokedMidRead) {
            revokedMidRead = true;
            expect(storeB.revoke(grant3.id)?.id).toBe(grant3.id);
          }
          return fs.readSync(fd, buffer, offset, length, position);
        }) as typeof fs.readSync,
      },
    });
    expect(revokedMidRead).toBe(true);
    expect(afterMidReadRevoke).toBeUndefined();
  });

  test("constructing DirectoryConsentStore or PeekfeedLauncherServer with a temp configDir and omitted homeDir does not probe homedir() agent directories", () => {
    const root = fixture();
    const workspaceDir = join(root, "repo-lazy-consent-ctor");
    const configDir = join(root, "temp-consents-config", "peekfeed");
    mkdirSync(workspaceDir, { recursive: true });

    const processHome = homedir();
    const agentNames = [".claude", ".codex", ".gemini", ".antigravity", ".t3"];
    const probedPaths: string[] = [];

    const realLstat = fs.lstatSync;
    const realRealpathNative = fs.realpathSync.native;
    const realRealpath = fs.realpathSync;
    const realReadlink = fs.readlinkSync;
    const lstatSpy = spyOn(fs, "lstatSync").mockImplementation((path, ...rest) => {
      probedPaths.push(String(path));
      return realLstat(path, ...(rest as [fs.StatSyncOptions?]));
    });
    const realpathNativeSpy = spyOn(fs.realpathSync, "native").mockImplementation((path, ...rest) => {
      probedPaths.push(String(path));
      return realRealpathNative(path, ...(rest as [fs.EncodingOption?]));
    });
    const realpathSpy = spyOn(fs, "realpathSync").mockImplementation((path, ...rest) => {
      probedPaths.push(String(path));
      return realRealpath(path, ...(rest as [fs.EncodingOption?]));
    });
    const readlinkSpy = spyOn(fs, "readlinkSync").mockImplementation((path, ...rest) => {
      probedPaths.push(String(path));
      return realReadlink(path, ...(rest as [fs.EncodingOption?]));
    });

    try {
      // Constructing DirectoryConsentStore without explicit homeDir must not touch the filesystem at all.
      const store = new DirectoryConsentStore({ configDir });
      expect(store).toBeInstanceOf(DirectoryConsentStore);
      expect(probedPaths).toEqual([]);

      // Constructing PeekfeedLauncherServer with temp consentConfigDir and disabled default discovery
      // must not probe protected agent directories under homedir().
      const launcher = new PeekfeedLauncherServer({
        workspaceDir,
        port: 0,
        consentConfigDir: configDir,
        disableControlFile: true,
        discoverOptions: {
          workspaceDir,
          includeDefaultAgentDirs: false,
        },
        renderHtml: () => "<html><body>ok</body></html>",
      });
      expect(launcher).toBeInstanceOf(PeekfeedLauncherServer);
    } finally {
      lstatSpy.mockRestore();
      realpathNativeSpy.mockRestore();
      realpathSpy.mockRestore();
      readlinkSpy.mockRestore();
    }

    for (const name of agentNames) {
      expect(probedPaths).not.toContain(join(processHome, name));
    }
    expect(probedPaths.filter((p) => agentNames.some((name) => p.includes(`/${name}`)))).toEqual([]);

    // Lazy validation must still reject protected agent directories once an actual store operation runs
    // (both with explicit homeDir and with inherited process HOME in a child process).
    const protectedStore = new DirectoryConsentStore({
      configDir: join(syntheticTestHome, ".claude", "peekfeed"),
      homeDir: syntheticTestHome,
    });
    expect(() => protectedStore.list()).toThrow(/agent config/i);

    const consentsModule = fileURLToPath(new URL("../src/adapters/consents.ts", import.meta.url));
    const childScript = [
      `import { DirectoryConsentStore } from ${JSON.stringify(consentsModule)};`,
      `const store = new DirectoryConsentStore({ configDir: process.env.TEST_CONFIG_DIR });`,
      `let listErr = null;`,
      `try { store.list(); } catch (e) { listErr = e instanceof Error ? e.message : String(e); }`,
      `console.log(JSON.stringify({ constructed: true, listErr }));`,
    ].join("\n");
    const childRes = spawnSync(process.execPath, ["-e", childScript], {
      env: isolatedChildEnv({
        TEST_CONFIG_DIR: join(syntheticTestHome, ".claude", "peekfeed"),
      }),
      encoding: "utf8",
      timeout: 10_000,
    });
    expect(childRes.status).toBe(0);
    const parsedChild = JSON.parse(childRes.stdout.trim()) as { constructed: boolean; listErr: string | null };
    expect(parsedChild.constructed).toBe(true);
    expect(parsedChild.listErr).toMatch(/agent config/i);
  });

  test("revoking a matched Antigravity candidate's consent during a later candidate's scan discards the match in findSessionByBindNonce", async () => {
    const root = fixture();
    const workspaceDir = join(root, "repo-bind-late-revoke");
    const brainDir = join(root, "ag-brain-late-revoke");
    const claudeDir = join(root, "claude-late-revoke");
    const configDir = join(root, "config", "peekfeed");
    mkdirSync(join(workspaceDir, ".git"), { recursive: true });
    mkdirSync(brainDir, { recursive: true });
    mkdirSync(claudeDir, { recursive: true });

    const nonce = generateBindNonce();
    const now = Date.now();
    // Candidate 1 (newer mtime -> scanned FIRST): Antigravity session that matches the nonce.
    const agPath = writeJsonl(
      join(brainDir, "conv-first-match", ".system_generated", "logs", "transcript.jsonl"),
      now,
      {
        type: "PLANNER_RESPONSE",
        step_index: 1,
        tool_calls: [
          {
            id: "ag-late-1",
            name: "run_command",
            args: { Cwd: JSON.stringify(workspaceDir), CommandLine: JSON.stringify(`echo ${nonce}`) },
          },
        ],
      },
      {
        type: "TOOL_RESPONSE",
        step_index: 2,
        tool_call_id: "ag-late-1",
        name: "run_command",
        output: `${nonce}\n`,
      },
    );
    // Candidate 2 (older mtime -> scanned SECOND): Claude session with no bind execution.
    const claudePath = writeJsonl(
      join(claudeDir, "proj", "second-claude.jsonl"),
      now - 5_000,
      { type: "assistant", uuid: "c-later-1", cwd: workspaceDir, message: { content: "idle" } },
    );

    const storeA = createConsentStore({ configDir });
    const storeB = createConsentStore({ configDir });
    const grant1 = storeA.grant("antigravity", brainDir);

    // Positive control: without revocation during candidate 2's scan, candidate 1 matches.
    const positive = await findSessionByBindNonce(nonce, {
      workspaceDir,
      claudeProjectsDir: claudeDir,
      consentStore: storeA,
      includeDefaultAgentDirs: false,
      homeDir: root,
    });
    expect(positive?.agent).toBe("antigravity");
    expect(positive?.sourceLocation).toBe(agPath);

    // Case 1: revoke candidate 1's grant while candidate 2 (Claude) is being read -> final revalidation discards the revoked match.
    const claudeStat = lstatSync(claudePath);
    const openedOrder: string[] = [];
    let revokedDuringLaterScan = false;
    const afterLaterRevoke = await findSessionByBindNonce(nonce, {
      workspaceDir,
      claudeProjectsDir: claudeDir,
      consentStore: storeA,
      includeDefaultAgentDirs: false,
      homeDir: root,
      fsOps: {
        openSync: ((path: fs.PathLike, flags?: fs.OpenMode, mode?: fs.Mode) => {
          openedOrder.push(String(path));
          return fs.openSync(path, flags as fs.OpenMode, mode);
        }) as typeof fs.openSync,
        readSync: ((fd: number, buffer: NodeJS.ArrayBufferView, offset: number, length: number, position: fs.ReadPosition | null) => {
          const st = fs.fstatSync(fd);
          if (!revokedDuringLaterScan && st.ino === claudeStat.ino && st.dev === claudeStat.dev) {
            revokedDuringLaterScan = true;
            expect(storeB.revoke(grant1.id)?.id).toBe(grant1.id);
          }
          return fs.readSync(fd, buffer, offset, length, position);
        }) as typeof fs.readSync,
      },
    });
    expect(openedOrder).toEqual([agPath, claudePath]);
    expect(revokedDuringLaterScan).toBe(true);
    expect(afterLaterRevoke).toBeUndefined();

    // Case 2: consent store becomes unreadable/corrupt (io_error) during candidate 2's scan -> fails closed with IncompleteBindScanError.
    storeA.grant("antigravity", brainDir);
    const consentsFile = join(configDir, "consents.json");
    let brokeConsentDuringLaterScan = false;
    try {
      await expect(
        findSessionByBindNonce(nonce, {
          workspaceDir,
          claudeProjectsDir: claudeDir,
          consentStore: storeA,
          includeDefaultAgentDirs: false,
          homeDir: root,
          fsOps: {
            readSync: ((fd: number, buffer: NodeJS.ArrayBufferView, offset: number, length: number, position: fs.ReadPosition | null) => {
              const st = fs.fstatSync(fd);
              if (!brokeConsentDuringLaterScan && st.ino === claudeStat.ino && st.dev === claudeStat.dev) {
                brokeConsentDuringLaterScan = true;
                chmodSync(consentsFile, 0o644);
              }
              return fs.readSync(fd, buffer, offset, length, position);
            }) as typeof fs.readSync,
          },
        }),
      ).rejects.toThrow(IncompleteBindScanError);
      expect(brokeConsentDuringLaterScan).toBe(true);
    } finally {
      chmodSync(consentsFile, 0o600);
    }

    // Case 3 (two-match late revocation): BOTH Antigravity (scanned 1st) and Claude (scanned 2nd)
    // execute the bind nonce, and Antigravity's grant is revoked while Claude is being read.
    // Consent must be rechecked for every retained Antigravity match BEFORE reporting ambiguity:
    // - under "skip" (findSessionByBindNonce & scanCandidatesForBindNonce), returns the sole eligible Claude match
    // - under "throw" (scanCandidatesForBindNonce), throws BindConsentRevokedError (not AmbiguousBindNonceError)
    const twoMatchNonce = generateBindNonce();
    const twoMatchNow = Date.now() + 5_000;
    const agTwoMatchPath = writeJsonl(
      join(brainDir, "conv-two-match", ".system_generated", "logs", "transcript.jsonl"),
      twoMatchNow,
      {
        type: "PLANNER_RESPONSE",
        step_index: 1,
        tool_calls: [
          {
            id: "ag-two-1",
            name: "run_command",
            args: { Cwd: JSON.stringify(workspaceDir), CommandLine: JSON.stringify(`echo ${twoMatchNonce}`) },
          },
        ],
      },
      {
        type: "TOOL_RESPONSE",
        step_index: 2,
        tool_call_id: "ag-two-1",
        name: "run_command",
        output: `${twoMatchNonce}\n`,
      },
    );
    const claudeTwoMatchPath = writeJsonl(
      join(claudeDir, "proj", "second-matching-claude.jsonl"),
      twoMatchNow - 2_000,
      {
        type: "assistant",
        uuid: "c-two-1",
        cwd: workspaceDir,
        message: {
          role: "assistant",
          content: [{ type: "tool_use", id: "c-two-tool-1", name: "Bash", input: { command: `echo ${twoMatchNonce}` } }],
        },
      },
      {
        type: "user",
        uuid: "c-two-2",
        cwd: workspaceDir,
        message: {
          role: "user",
          content: [{ type: "tool_result", tool_use_id: "c-two-tool-1", content: `${twoMatchNonce}\n` }],
        },
      },
    );
    const claudeTwoMatchStat = lstatSync(claudeTwoMatchPath);

    const grantSkip = storeA.grant("antigravity", brainDir);
    // Positive control: without revocation, two matches throw AmbiguousBindNonceError.
    await expect(
      findSessionByBindNonce(twoMatchNonce, {
        workspaceDir,
        claudeProjectsDir: claudeDir,
        consentStore: storeA,
        includeDefaultAgentDirs: false,
        homeDir: root,
      }),
    ).rejects.toBeInstanceOf(AmbiguousBindNonceError);

    // Under "skip" via findSessionByBindNonce: revoking Antigravity while reading Claude returns Claude.
    let revokedTwoMatchSkip = false;
    const skipMatch = await findSessionByBindNonce(twoMatchNonce, {
      workspaceDir,
      claudeProjectsDir: claudeDir,
      consentStore: storeA,
      includeDefaultAgentDirs: false,
      homeDir: root,
      fsOps: {
        readSync: ((fd: number, buffer: NodeJS.ArrayBufferView, offset: number, length: number, position: fs.ReadPosition | null) => {
          const st = fs.fstatSync(fd);
          if (!revokedTwoMatchSkip && st.ino === claudeTwoMatchStat.ino && st.dev === claudeTwoMatchStat.dev) {
            revokedTwoMatchSkip = true;
            expect(storeB.revoke(grantSkip.id)?.id).toBe(grantSkip.id);
          }
          return fs.readSync(fd, buffer, offset, length, position);
        }) as typeof fs.readSync,
      },
    });
    expect(revokedTwoMatchSkip).toBe(true);
    expect(skipMatch?.agent).toBe("claude");
    expect(skipMatch?.sourceLocation).toBe(claudeTwoMatchPath);

    // Under "throw" via scanCandidatesForBindNonce: revoking Antigravity while reading Claude throws BindConsentRevokedError.
    const grantThrow = storeA.grant("antigravity", brainDir);
    let revokedTwoMatchThrow = false;
    expect(() =>
      scanCandidatesForBindNonce(
        twoMatchNonce,
        [
          { sourceLocation: agTwoMatchPath, agent: "antigravity" },
          { sourceLocation: claudeTwoMatchPath, agent: "claude" },
        ],
        undefined,
        {
          readSync: ((fd: number, buffer: NodeJS.ArrayBufferView, offset: number, length: number, position: fs.ReadPosition | null) => {
            const st = fs.fstatSync(fd);
            if (!revokedTwoMatchThrow && st.ino === claudeTwoMatchStat.ino && st.dev === claudeTwoMatchStat.dev) {
              revokedTwoMatchThrow = true;
              expect(storeB.revoke(grantThrow.id)?.id).toBe(grantThrow.id);
            }
            return fs.readSync(fd, buffer, offset, length, position);
          }) as typeof fs.readSync,
        },
        { consentStore: storeA, onRevokedConsent: "throw" },
      ),
    ).toThrow(BindConsentRevokedError);
    expect(revokedTwoMatchThrow).toBe(true);

    // Under consent I/O error during Claude read with two matches: fails closed with IncompleteBindScanError.
    storeA.grant("antigravity", brainDir);
    let brokeConsentTwoMatch = false;
    try {
      await expect(
        findSessionByBindNonce(twoMatchNonce, {
          workspaceDir,
          claudeProjectsDir: claudeDir,
          consentStore: storeA,
          includeDefaultAgentDirs: false,
          homeDir: root,
          fsOps: {
            readSync: ((fd: number, buffer: NodeJS.ArrayBufferView, offset: number, length: number, position: fs.ReadPosition | null) => {
              const st = fs.fstatSync(fd);
              if (!brokeConsentTwoMatch && st.ino === claudeTwoMatchStat.ino && st.dev === claudeTwoMatchStat.dev) {
                brokeConsentTwoMatch = true;
                chmodSync(consentsFile, 0o644);
              }
              return fs.readSync(fd, buffer, offset, length, position);
            }) as typeof fs.readSync,
          },
        }),
      ).rejects.toBeInstanceOf(IncompleteBindScanError);
      expect(brokeConsentTwoMatch).toBe(true);
    } finally {
      chmodSync(consentsFile, 0o600);
    }
  });

  test("launcher GET /api/launcher/bind/:nonce revalidates Antigravity consent before reading each candidate and before returning a match", async () => {
    const root = fixture();
    const workspaceDir = join(root, "repo-launcher-bind-revoke");
    const brainDir = join(root, "ag-brain-launcher-revoke");
    const claudeDir = join(root, "claude-launcher-revoke");
    const configDir = join(root, "config", "peekfeed");
    mkdirSync(join(workspaceDir, ".git"), { recursive: true });
    mkdirSync(brainDir, { recursive: true });
    mkdirSync(claudeDir, { recursive: true });

    const now = Date.now();
    // Case A setup: Claude candidate is newer (scanned 1st); Antigravity candidate is older (scanned 2nd).
    const claudePath = writeJsonl(
      join(claudeDir, "proj", "cand-claude.jsonl"),
      now,
      { type: "assistant", uuid: "lc-1", cwd: workspaceDir, message: { content: "idle" } },
    );
    const agPath = writeJsonl(
      join(brainDir, "conv-launcher-ag", ".system_generated", "logs", "transcript.jsonl"),
      now - 2_000,
      {
        type: "PLANNER_RESPONSE",
        step_index: 1,
        tool_calls: [{ id: "init-1", name: "run_command", args: { Cwd: JSON.stringify(workspaceDir), CommandLine: JSON.stringify("pwd") } }],
      },
    );

    const launcherConsentStore = createConsentStore({ configDir });
    const externalConsentStore = createConsentStore({ configDir });
    const grant1 = launcherConsentStore.grant("antigravity", brainDir);

    const launcher = new PeekfeedLauncherServer({
      workspaceDir,
      discoverOptions: {
        workspaceDir,
        claudeProjectsDir: claudeDir,
        includeDefaultAgentDirs: false,
        homeDir: root,
      },
      consentStore: launcherConsentStore,
      controlFilePath: join(root, "launcher-runtime", "launcher.json"),
      renderHtml: () => "<html><body>ok</body></html>",
      tunnelBinaryPath: join(root, "absent-cloudflared"),
    });

    const realOpenSync = fs.openSync;
    const realReadSync = fs.readSync;
    const appendAgBindExecution = (targetPath: string, bindNonce: string, id: string) => {
      fs.appendFileSync(
        targetPath,
        [
          {
            type: "PLANNER_RESPONSE",
            step_index: 2,
            tool_calls: [
              {
                id,
                name: "run_command",
                args: { Cwd: JSON.stringify(workspaceDir), CommandLine: JSON.stringify(`echo ${bindNonce}`) },
              },
            ],
          },
          { type: "TOOL_RESPONSE", step_index: 3, tool_call_id: id, name: "run_command", output: `${bindNonce}\n` },
        ]
          .map((record) => JSON.stringify(record) + "\n")
          .join(""),
      );
    };

    try {
      const started = await launcher.start();
      const { sessionBearer } = (await (
        await fetch(`${started.localUrl}/api/launcher/bootstrap`, {
          method: "POST",
          headers: {
            "Content-Type": "application/json",
            Origin: started.localUrl,
            "Sec-Fetch-Site": "same-origin",
          },
          body: JSON.stringify({ bootstrap: started.bootstrapToken }),
        })
      ).json()) as { sessionBearer: string };

      const createAmbiguousBind = async () => {
        const snapRes = await fetch(`${started.localUrl}/api/launcher/sessions`, {
          headers: { Authorization: `Bearer ${sessionBearer}`, "Sec-Fetch-Site": "same-origin" },
        });
        expect(snapRes.status).toBe(200);
        const snap = (await snapRes.json()) as { snapshotId: string; ambiguous: boolean; ambiguousPins: string[] };
        expect(snap.ambiguous).toBe(true);
        expect(snap.ambiguousPins).toHaveLength(2);
        const bindRes = await fetch(`${started.localUrl}/api/launcher/bind`, {
          method: "POST",
          headers: {
            Authorization: `Bearer ${sessionBearer}`,
            "Content-Type": "application/json",
            Origin: started.localUrl,
            "Sec-Fetch-Site": "same-origin",
          },
          body: JSON.stringify({ snapshotId: snap.snapshotId, pins: snap.ambiguousPins }),
        });
        expect(bindRes.status).toBe(200);
        return (await bindRes.json()) as { nonce: string };
      };

      // Subcase 1: Revoking the LATER Antigravity candidate's grant while scanning the EARLIER Claude candidate
      // must abort with 409 consent_revoked WITHOUT ever opening or reading the revoked Antigravity transcript.
      const bind1 = await createAmbiguousBind();
      appendAgBindExecution(agPath, bind1.nonce, "ag-bind-1");
      utimesSync(claudePath, now / 1000, now / 1000);
      utimesSync(agPath, (now - 2_000) / 1000, (now - 2_000) / 1000);

      const claudeStat = lstatSync(claudePath);
      const openedPaths1: string[] = [];
      let revokedDuringClaudeRead = false;
      const openSpy1 = spyOn(fs, "openSync").mockImplementation((path, flags, mode) => {
        openedPaths1.push(String(path));
        return realOpenSync(path, flags as fs.OpenMode, mode);
      });
      const readSpy1 = spyOn(fs, "readSync").mockImplementation((fd, buffer, offset, length, position) => {
        if (!revokedDuringClaudeRead && typeof position === "number") {
          const st = fs.fstatSync(fd);
          if (st.ino === claudeStat.ino && st.dev === claudeStat.dev) {
            revokedDuringClaudeRead = true;
            expect(externalConsentStore.revoke(grant1.id)?.id).toBe(grant1.id);
          }
        }
        return realReadSync(fd, buffer, offset, length, position);
      });
      try {
        const poll1 = await fetch(`${started.localUrl}/api/launcher/bind/${encodeURIComponent(bind1.nonce)}`, {
          headers: { Authorization: `Bearer ${sessionBearer}`, "Sec-Fetch-Site": "same-origin" },
        });
        expect(poll1.status).toBe(409);
        expect(await poll1.json()).toEqual({ error: "consent_revoked" });
      } finally {
        openSpy1.mockRestore();
        readSpy1.mockRestore();
      }
      expect(revokedDuringClaudeRead).toBe(true);
      expect(openedPaths1).toContain(claudePath);
      expect(openedPaths1).not.toContain(agPath);

      // Subcase 2: Antigravity candidate is newer (scanned 1st and matches), and its grant is revoked while
      // scanning the LATER Claude candidate -> final pre-return check rejects with 409 consent_revoked.
      const grant2 = launcherConsentStore.grant("antigravity", brainDir);
      const laterNow = Date.now() + 10_000;
      utimesSync(agPath, laterNow / 1000, laterNow / 1000);
      utimesSync(claudePath, (laterNow - 2_000) / 1000, (laterNow - 2_000) / 1000);

      const bind2 = await createAmbiguousBind();
      appendAgBindExecution(agPath, bind2.nonce, "ag-bind-2");
      utimesSync(agPath, laterNow / 1000, laterNow / 1000);

      let revokedAfterAgMatch = false;
      const readSpy2 = spyOn(fs, "readSync").mockImplementation((fd, buffer, offset, length, position) => {
        if (!revokedAfterAgMatch && typeof position === "number") {
          const st = fs.fstatSync(fd);
          if (st.ino === claudeStat.ino && st.dev === claudeStat.dev) {
            revokedAfterAgMatch = true;
            expect(externalConsentStore.revoke(grant2.id)?.id).toBe(grant2.id);
          }
        }
        return realReadSync(fd, buffer, offset, length, position);
      });
      try {
        const poll2 = await fetch(`${started.localUrl}/api/launcher/bind/${encodeURIComponent(bind2.nonce)}`, {
          headers: { Authorization: `Bearer ${sessionBearer}`, "Sec-Fetch-Site": "same-origin" },
        });
        expect(poll2.status).toBe(409);
        expect(await poll2.json()).toEqual({ error: "consent_revoked" });
      } finally {
        readSpy2.mockRestore();
      }
      expect(revokedAfterAgMatch).toBe(true);

      // Subcase 3 (two-match late revocation under launcher "throw" policy): Antigravity is scanned 1st
      // and matches, Claude is scanned 2nd and ALSO matches, while Antigravity's grant is revoked during
      // Claude's read -> launcher MUST report 409 consent_revoked (NOT ambiguous_bind_nonce).
      const grant3 = launcherConsentStore.grant("antigravity", brainDir);
      const thirdNow = Date.now() + 20_000;
      utimesSync(agPath, thirdNow / 1000, thirdNow / 1000);
      utimesSync(claudePath, (thirdNow - 2_000) / 1000, (thirdNow - 2_000) / 1000);

      const bind3 = await createAmbiguousBind();
      appendAgBindExecution(agPath, bind3.nonce, "ag-bind-3");
      fs.appendFileSync(
        claudePath,
        [
          {
            type: "assistant",
            uuid: "lc-bind-3a",
            cwd: workspaceDir,
            message: {
              role: "assistant",
              content: [{ type: "tool_use", id: "lc-tool-3", name: "Bash", input: { command: `echo ${bind3.nonce}` } }],
            },
          },
          {
            type: "user",
            uuid: "lc-bind-3b",
            cwd: workspaceDir,
            message: {
              role: "user",
              content: [{ type: "tool_result", tool_use_id: "lc-tool-3", content: `${bind3.nonce}\n` }],
            },
          },
        ]
          .map((record) => JSON.stringify(record) + "\n")
          .join(""),
      );
      utimesSync(agPath, thirdNow / 1000, thirdNow / 1000);
      utimesSync(claudePath, (thirdNow - 2_000) / 1000, (thirdNow - 2_000) / 1000);

      let revokedDuringTwoMatchRead = false;
      const readSpy3 = spyOn(fs, "readSync").mockImplementation((fd, buffer, offset, length, position) => {
        if (!revokedDuringTwoMatchRead && typeof position === "number") {
          const st = fs.fstatSync(fd);
          if (st.ino === claudeStat.ino && st.dev === claudeStat.dev) {
            revokedDuringTwoMatchRead = true;
            expect(externalConsentStore.revoke(grant3.id)?.id).toBe(grant3.id);
          }
        }
        return realReadSync(fd, buffer, offset, length, position);
      });
      try {
        const poll3 = await fetch(`${started.localUrl}/api/launcher/bind/${encodeURIComponent(bind3.nonce)}`, {
          headers: { Authorization: `Bearer ${sessionBearer}`, "Sec-Fetch-Site": "same-origin" },
        });
        expect(poll3.status).toBe(409);
        expect(await poll3.json()).toEqual({ error: "consent_revoked" });
      } finally {
        readSpy3.mockRestore();
      }
      expect(revokedDuringTwoMatchRead).toBe(true);
    } finally {
      await launcher.close();
    }
  });

  test("marks >1 MiB Antigravity transcript with foreign prefix and workspace-only tail as truncated so auto-selection and bind fail closed", async () => {
    const root = fixture();
    const workspaceDir = join(root, "repo-mixed-prefix");
    const foreignDir = join(root, "repo-foreign-prefix");
    const brainDir = join(root, "ag-brain-mixed-prefix");
    const foreignOnlyBrainDir = join(root, "ag-brain-foreign-tail");
    const configDir = join(root, "config", "peekfeed");
    mkdirSync(join(workspaceDir, ".git"), { recursive: true, mode: 0o755 });
    mkdirSync(join(foreignDir, ".git"), { recursive: true });
    mkdirSync(brainDir, { recursive: true });
    mkdirSync(foreignOnlyBrainDir, { recursive: true });

    const wsFile = join(workspaceDir, "app.ts");
    writeFileSync(wsFile, "export const v = 1;\n");

    const nonce = generateBindNonce();
    const mixedTranscriptPath = join(brainDir, "conv-mixed-over-1mib", ".system_generated", "logs", "transcript.jsonl");
    mkdirSync(dirname(mixedTranscriptPath), { recursive: true });
    // Uninspected prefix names a different repository before >1 MiB of padding; final 1 MiB tail names ONLY workspaceDir.
    writeFileSync(
      mixedTranscriptPath,
      planner({ Cwd: foreignDir }) +
        JSON.stringify({ type: "NOTE", pad: "m".repeat(1024 * 1024 + 4096) }) +
        "\n" +
        JSON.stringify({
          type: "PLANNER_RESPONSE",
          step_index: 10,
          tool_calls: [
            {
              id: "ag-mixed-bind-1",
              name: "run_command",
              args: { Cwd: JSON.stringify(workspaceDir), Path: JSON.stringify(wsFile), CommandLine: JSON.stringify(`echo ${nonce}`) },
            },
          ],
        }) +
        "\n" +
        JSON.stringify({ type: "TOOL_RESPONSE", step_index: 11, tool_call_id: "ag-mixed-bind-1", name: "run_command", output: `${nonce}\n` }) +
        "\n",
    );
    expect(lstatSync(mixedTranscriptPath).size).toBeGreaterThan(1024 * 1024);

    const consentStore = createConsentStore({ configDir });
    consentStore.grant("antigravity", brainDir);

    const meta = await discoverSessionsWithMeta({
      workspaceDir,
      consentStore,
      includeDefaultAgentDirs: false,
      homeDir: root,
    });
    expect(meta.truncated).toBe(true);
    const mixedSession = meta.sessions.find((s) => s.sourceLocation === mixedTranscriptPath);
    expect(mixedSession).toMatchObject({
      resolvable: false,
      matchesWorkspace: false,
    });
    expect(mixedSession?.resolvedWorkspaceDir).toBeUndefined();
    expect(mixedSession?.workspaceHint).toBeUndefined();
    expect(pickBestWorkspaceSession(meta.sessions, { truncated: meta.truncated })).toBeUndefined();
    expect(analyzeDiscoveredSessions(meta.sessions, undefined, { truncated: meta.truncated })).toMatchObject({
      truncated: true,
      focusId: null,
    });

    const discovered = await discoverSessions({
      workspaceDir,
      consentStore,
      includeDefaultAgentDirs: false,
      homeDir: root,
    });
    expect(isDiscoveryTruncated(discovered)).toBe(true);
    expect(pickBestWorkspaceSession(discovered)).toBeUndefined();
    expect(analyzeDiscoveredSessions(discovered)).toMatchObject({
      truncated: true,
      focusId: null,
    });

    await expect(
      resolveAutoDetectedShareSession({
        workspaceDir,
        antigravityBrainDir: brainDir,
        includeDefaultAgentDirs: false,
      }),
    ).rejects.toThrow(/truncated/i);

    await expect(
      findSessionByBindNonce(nonce, {
        workspaceDir,
        consentStore,
        includeDefaultAgentDirs: false,
        homeDir: root,
      }),
    ).rejects.toThrow(IncompleteBindScanError);

    // Manual path resolution (resolveExplicitSourcePath & launcher POST /api/launcher/resolve-path)
    // must ALSO refuse to certify a workspace match or issue a pin for an indeterminate transcript.
    await expect(
      resolveExplicitSourcePath(mixedTranscriptPath, {
        workspaceDir,
        consentStore,
        homeDir: root,
      }),
    ).rejects.toThrow(/verify.*workspace|not inspected/i);

    const smallVerifiedPath = join(brainDir, "conv-small-verified", ".system_generated", "logs", "transcript.jsonl");
    mkdirSync(dirname(smallVerifiedPath), { recursive: true });
    writeFileSync(smallVerifiedPath, planner({ Cwd: workspaceDir, Path: wsFile }));

    const launcher = new PeekfeedLauncherServer({
      workspaceDir,
      discoverOptions: {
        workspaceDir,
        includeDefaultAgentDirs: false,
        homeDir: root,
      },
      consentStore,
      controlFilePath: join(root, "launcher-mixed-prefix", "launcher.json"),
      renderHtml: () => "<html><body>ok</body></html>",
      tunnelBinaryPath: join(root, "absent-cloudflared"),
    });
    try {
      const started = await launcher.start();
      const { sessionBearer } = (await (
        await fetch(`${started.localUrl}/api/launcher/bootstrap`, {
          method: "POST",
          headers: {
            "Content-Type": "application/json",
            Origin: started.localUrl,
            "Sec-Fetch-Site": "same-origin",
          },
          body: JSON.stringify({ bootstrap: started.bootstrapToken }),
        })
      ).json()) as { sessionBearer: string };

      const indeterminateRes = await fetch(`${started.localUrl}/api/launcher/resolve-path`, {
        method: "POST",
        headers: {
          Authorization: `Bearer ${sessionBearer}`,
          "Content-Type": "application/json",
          Origin: started.localUrl,
          "Sec-Fetch-Site": "same-origin",
        },
        body: JSON.stringify({ path: mixedTranscriptPath }),
      });
      expect(indeterminateRes.status).toBe(422);
      const indeterminateBody = (await indeterminateRes.json()) as { error?: string; session?: unknown };
      expect(indeterminateBody.error).toMatch(/verify.*workspace|not inspected/i);
      expect(indeterminateBody.session).toBeUndefined();

      // Positive control: a fully inspected (<= 1 MiB) Antigravity transcript naming only workspaceDir
      // resolves cleanly and receives a verified pin.
      const verifiedRes = await fetch(`${started.localUrl}/api/launcher/resolve-path`, {
        method: "POST",
        headers: {
          Authorization: `Bearer ${sessionBearer}`,
          "Content-Type": "application/json",
          Origin: started.localUrl,
          "Sec-Fetch-Site": "same-origin",
        },
        body: JSON.stringify({ path: smallVerifiedPath }),
      });
      expect(verifiedRes.status).toBe(200);
      const verifiedBody = (await verifiedRes.json()) as { session?: { pin?: string; matchesWorkspace?: boolean } };
      expect(verifiedBody.session?.matchesWorkspace).toBe(true);
      expect(typeof verifiedBody.session?.pin).toBe("string");
      expect(verifiedBody.session?.pin?.length).toBeGreaterThan(0);

      // Session picker discovery (/api/launcher/sessions) must ALSO refuse to mark the indeterminate
      // transcript as a verified workspace match and reject manual preview/start using its discovery pin,
      // while keeping the fully verified session in the same snapshot selectable and shareable.
      const sessionsRes = await fetch(`${started.localUrl}/api/launcher/sessions`, {
        headers: {
          Authorization: `Bearer ${sessionBearer}`,
          "Sec-Fetch-Site": "same-origin",
        },
      });
      expect(sessionsRes.status).toBe(200);
      const snapshot = (await sessionsRes.json()) as {
        snapshotId: string;
        truncated: boolean;
        focus: string | null;
        sessions: Array<{
          id: string;
          pin: string;
          title: string;
          matchesWorkspace: boolean;
          resolvable: boolean;
          workspaceHint?: string;
        }>;
      };
      expect(snapshot.truncated).toBe(true);
      expect(snapshot.focus).toBeNull();

      const mixedClient = snapshot.sessions.find((s) => s.title.includes("conv-mixed-over-1mib"));
      expect(mixedClient).toBeDefined();
      expect(mixedClient).toMatchObject({
        matchesWorkspace: false,
        resolvable: false,
      });
      expect(mixedClient?.workspaceHint).toBeUndefined();

      const mixedPreviewRes = await fetch(`${started.localUrl}/api/launcher/preview`, {
        method: "POST",
        headers: {
          Authorization: `Bearer ${sessionBearer}`,
          "Content-Type": "application/json",
          Origin: started.localUrl,
          "Sec-Fetch-Site": "same-origin",
        },
        body: JSON.stringify({ pin: mixedClient!.pin, disclosure: "activity_plus_chat" }),
      });
      expect(mixedPreviewRes.status).toBe(422);
      expect(await mixedPreviewRes.json()).toMatchObject({ code: "unresolvable_workspace" });

      const mixedStartRes = await fetch(`${started.localUrl}/api/launcher/start`, {
        method: "POST",
        headers: {
          Authorization: `Bearer ${sessionBearer}`,
          "Content-Type": "application/json",
          Origin: started.localUrl,
          "Sec-Fetch-Site": "same-origin",
        },
        body: JSON.stringify({
          clientRequestId: randomUUID(),
          target: { kind: "discovered", pin: mixedClient!.pin },
          online: false,
          shareAll: false,
        }),
      });
      expect(mixedStartRes.status).toBe(422);
      expect(await mixedStartRes.json()).toMatchObject({ code: "unresolvable_workspace" });

      const verifiedClient = snapshot.sessions.find((s) => s.title.includes("conv-small-verified"));
      expect(verifiedClient).toBeDefined();
      expect(verifiedClient).toMatchObject({
        matchesWorkspace: true,
        resolvable: true,
      });

      const verifiedPreviewRes = await fetch(`${started.localUrl}/api/launcher/preview`, {
        method: "POST",
        headers: {
          Authorization: `Bearer ${sessionBearer}`,
          "Content-Type": "application/json",
          Origin: started.localUrl,
          "Sec-Fetch-Site": "same-origin",
        },
        body: JSON.stringify({ pin: verifiedClient!.pin, disclosure: "activity_plus_chat" }),
      });
      expect(verifiedPreviewRes.status).toBe(200);
      const verifiedPreview = (await verifiedPreviewRes.json()) as { previewId?: string };
      expect(typeof verifiedPreview.previewId).toBe("string");

      const verifiedStartRes = await fetch(`${started.localUrl}/api/launcher/start`, {
        method: "POST",
        headers: {
          Authorization: `Bearer ${sessionBearer}`,
          "Content-Type": "application/json",
          Origin: started.localUrl,
          "Sec-Fetch-Site": "same-origin",
        },
        body: JSON.stringify({
          clientRequestId: randomUUID(),
          target: { kind: "discovered", pin: verifiedClient!.pin },
          online: false,
          shareAll: false,
        }),
      });
      expect(verifiedStartRes.status).toBe(200);
    } finally {
      await launcher.close();
    }

    // Control: a >1 MiB Antigravity transcript whose tail ALREADY proves it is out-of-workspace (foreignDir only)
    // does NOT falsely poison discovery truncation for workspaceDir, while still refusing to certify a resolved
    // workspace root from a truncated tail.
    const foreignTailPath = join(foreignOnlyBrainDir, "conv-foreign-tail", ".system_generated", "logs", "transcript.jsonl");
    mkdirSync(dirname(foreignTailPath), { recursive: true });
    writeFileSync(
      foreignTailPath,
      JSON.stringify({ type: "NOTE", pad: "f".repeat(1024 * 1024 + 4096) }) +
        "\n" +
        planner({ Cwd: foreignDir }),
    );
    const foreignConsentStore = createConsentStore({ configDir: join(root, "config-foreign", "peekfeed") });
    foreignConsentStore.grant("antigravity", foreignOnlyBrainDir);
    const foreignMeta = await discoverSessionsWithMeta({
      workspaceDir,
      consentStore: foreignConsentStore,
      includeDefaultAgentDirs: false,
      homeDir: root,
    });
    expect(foreignMeta.truncated).toBe(false);
    expect(foreignMeta.sessions).toHaveLength(1);
    expect(foreignMeta.sessions[0]).toMatchObject({
      sourceLocation: foreignTailPath,
      matchesWorkspace: false,
      resolvable: false,
    });
    expect(foreignMeta.sessions[0]?.resolvedWorkspaceDir).toBeUndefined();
    expect(foreignMeta.sessions[0]?.workspaceHint).toBeUndefined();
  });

  test("captureBindBaseline and launcher POST /api/launcher/bind revalidate Antigravity consent before each baseline read and before retaining results", async () => {
    const root = fixture();
    const workspaceDir = join(root, "repo-baseline-consent-revoke");
    const brainDir1 = join(root, "ag-brain-1");
    const brainDir2 = join(root, "ag-brain-2");
    const configDir = join(root, "config", "peekfeed");
    mkdirSync(join(workspaceDir, ".git"), { recursive: true });
    mkdirSync(brainDir1, { recursive: true });
    mkdirSync(brainDir2, { recursive: true });

    const now = Date.now();
    // Candidate 1 is newer (captured 1st); Candidate 2 is older (captured 2nd).
    const ag1Path = writeJsonl(
      join(brainDir1, "conv-ag-first", ".system_generated", "logs", "transcript.jsonl"),
      now,
      {
        type: "PLANNER_RESPONSE",
        step_index: 1,
        tool_calls: [{ id: "ag1-init", name: "run_command", args: { Cwd: JSON.stringify(workspaceDir), CommandLine: JSON.stringify("pwd") } }],
      },
    );
    const ag2Path = writeJsonl(
      join(brainDir2, "conv-ag-second", ".system_generated", "logs", "transcript.jsonl"),
      now - 2_000,
      {
        type: "PLANNER_RESPONSE",
        step_index: 1,
        tool_calls: [{ id: "ag2-init", name: "run_command", args: { Cwd: JSON.stringify(workspaceDir), CommandLine: JSON.stringify("ls") } }],
      },
    );
    const ag1Real = realpathSync(ag1Path);
    const ag2Real = realpathSync(ag2Path);
    const ag1Stat = lstatSync(ag1Real, { bigint: true });
    const ag2Stat = lstatSync(ag2Real, { bigint: true });

    const storeA = createConsentStore({ configDir });
    const storeB = createConsentStore({ configDir });
    const realOpenSync = fs.openSync;
    const realReadSync = fs.readSync;

    // 1. captureBindBaseline: revoking Candidate 2's grant during Candidate 1's baseline read
    // must prevent Candidate 2 from ever being opened or retained.
    let grant1 = storeA.grant("antigravity", brainDir1);
    let grant2 = storeA.grant("antigravity", brainDir2);
    {
      const openedPaths: string[] = [];
      let revokedSecondDuringFirst = false;
      const baselines = await captureBindBaseline({
        workspaceDir,
        consentStore: storeA,
        includeDefaultAgentDirs: false,
        homeDir: root,
        fsOps: {
          openSync: ((path: fs.PathLike, flags: fs.OpenMode, mode?: fs.Mode) => {
            openedPaths.push(String(path));
            return realOpenSync(path, flags, mode);
          }) as typeof fs.openSync,
          readSync: ((fd: number, buffer: NodeJS.ArrayBufferView, offset: number, length: number, position: fs.ReadPosition | null) => {
            if (!revokedSecondDuringFirst) {
              const st = fs.fstatSync(fd, { bigint: true });
              if (st.ino === ag1Stat.ino && st.dev === ag1Stat.dev) {
                revokedSecondDuringFirst = true;
                expect(storeB.revoke(grant2.id)?.id).toBe(grant2.id);
              }
            }
            return realReadSync(fd, buffer, offset, length, position);
          }) as typeof fs.readSync,
        },
      });
      expect(revokedSecondDuringFirst).toBe(true);
      expect(openedPaths).toContain(ag1Real);
      expect(openedPaths).not.toContain(ag2Real);
      expect(baselines.has(ag1Real)).toBe(true);
      expect(baselines.has(ag2Real)).toBe(false);
    }

    // 2. captureBindBaseline: revoking Candidate 1's grant during its OWN read must not retain its baseline.
    grant2 = storeA.grant("antigravity", brainDir2);
    {
      let revokedFirstDuringSelf = false;
      const baselines = await captureBindBaseline({
        workspaceDir,
        consentStore: storeA,
        includeDefaultAgentDirs: false,
        homeDir: root,
        fsOps: {
          readSync: ((fd: number, buffer: NodeJS.ArrayBufferView, offset: number, length: number, position: fs.ReadPosition | null) => {
            if (!revokedFirstDuringSelf) {
              const st = fs.fstatSync(fd, { bigint: true });
              if (st.ino === ag1Stat.ino && st.dev === ag1Stat.dev) {
                revokedFirstDuringSelf = true;
                expect(storeB.revoke(grant1.id)?.id).toBe(grant1.id);
              }
            }
            return realReadSync(fd, buffer, offset, length, position);
          }) as typeof fs.readSync,
        },
      });
      expect(revokedFirstDuringSelf).toBe(true);
      expect(baselines.has(ag1Real)).toBe(false);
      expect(baselines.has(ag2Real)).toBe(true);
    }

    // 3. captureBindBaseline: revoking Candidate 1's grant during Candidate 2's read purges Candidate 1 before return.
    grant1 = storeA.grant("antigravity", brainDir1);
    {
      let revokedFirstDuringSecond = false;
      const baselines = await captureBindBaseline({
        workspaceDir,
        consentStore: storeA,
        includeDefaultAgentDirs: false,
        homeDir: root,
        fsOps: {
          readSync: ((fd: number, buffer: NodeJS.ArrayBufferView, offset: number, length: number, position: fs.ReadPosition | null) => {
            if (!revokedFirstDuringSecond) {
              const st = fs.fstatSync(fd, { bigint: true });
              if (st.ino === ag2Stat.ino && st.dev === ag2Stat.dev) {
                revokedFirstDuringSecond = true;
                expect(storeB.revoke(grant1.id)?.id).toBe(grant1.id);
              }
            }
            return realReadSync(fd, buffer, offset, length, position);
          }) as typeof fs.readSync,
        },
      });
      expect(revokedFirstDuringSecond).toBe(true);
      expect(baselines.has(ag1Real)).toBe(false);
      expect(baselines.has(ag2Real)).toBe(true);
    }

    // 4. Launcher POST /api/launcher/bind: revoking Candidate 2's grant during Candidate 1's baseline read
    // must abort with 409 consent_revoked WITHOUT ever opening Candidate 2.
    grant1 = storeA.grant("antigravity", brainDir1);
    const launcher = new PeekfeedLauncherServer({
      workspaceDir,
      discoverOptions: {
        workspaceDir,
        includeDefaultAgentDirs: false,
        homeDir: root,
      },
      consentStore: storeA,
      controlFilePath: join(root, "launcher-baseline-revoke", "launcher.json"),
      renderHtml: () => "<html><body>ok</body></html>",
      tunnelBinaryPath: join(root, "absent-cloudflared"),
    });
    try {
      const started = await launcher.start();
      const { sessionBearer } = (await (
        await fetch(`${started.localUrl}/api/launcher/bootstrap`, {
          method: "POST",
          headers: {
            "Content-Type": "application/json",
            Origin: started.localUrl,
            "Sec-Fetch-Site": "same-origin",
          },
          body: JSON.stringify({ bootstrap: started.bootstrapToken }),
        })
      ).json()) as { sessionBearer: string };

      const getAmbiguousSnap = async () => {
        const snapRes = await fetch(`${started.localUrl}/api/launcher/sessions`, {
          headers: { Authorization: `Bearer ${sessionBearer}`, "Sec-Fetch-Site": "same-origin" },
        });
        expect(snapRes.status).toBe(200);
        const snap = (await snapRes.json()) as { snapshotId: string; ambiguous: boolean; ambiguousPins: string[] };
        expect(snap.ambiguous).toBe(true);
        expect(snap.ambiguousPins).toHaveLength(2);
        return snap;
      };

      // Subcase 4a: revoke Candidate 2 while hashing Candidate 1 -> 409 consent_revoked, Candidate 2 NEVER opened.
      const snap1 = await getAmbiguousSnap();
      const openedDuringBind1: string[] = [];
      let revokedSecondInLauncher = false;
      const openSpy1 = spyOn(fs, "openSync").mockImplementation((path, flags, mode) => {
        openedDuringBind1.push(String(path));
        return realOpenSync(path, flags as fs.OpenMode, mode);
      });
      const readSpy1 = spyOn(fs, "readSync").mockImplementation((fd, buffer, offset, length, position) => {
        if (!revokedSecondInLauncher && typeof position === "number") {
          const st = fs.fstatSync(fd, { bigint: true });
          if (st.ino === ag1Stat.ino && st.dev === ag1Stat.dev) {
            revokedSecondInLauncher = true;
            expect(storeB.revoke(grant2.id)?.id).toBe(grant2.id);
          }
        }
        return realReadSync(fd, buffer, offset, length, position);
      });
      try {
        const bindRes = await fetch(`${started.localUrl}/api/launcher/bind`, {
          method: "POST",
          headers: {
            Authorization: `Bearer ${sessionBearer}`,
            "Content-Type": "application/json",
            Origin: started.localUrl,
            "Sec-Fetch-Site": "same-origin",
          },
          body: JSON.stringify({ snapshotId: snap1.snapshotId, pins: snap1.ambiguousPins }),
        });
        expect(bindRes.status).toBe(409);
        expect(await bindRes.json()).toMatchObject({ code: "consent_revoked" });
      } finally {
        openSpy1.mockRestore();
        readSpy1.mockRestore();
      }
      expect(revokedSecondInLauncher).toBe(true);
      expect(openedDuringBind1).toContain(ag1Real);
      expect(openedDuringBind1).not.toContain(ag2Real);

      // Subcase 4b: revoke Candidate 1 while hashing Candidate 1 -> 409 consent_revoked before retaining or opening Candidate 2.
      grant2 = storeA.grant("antigravity", brainDir2);
      const snap2 = await getAmbiguousSnap();
      const openedDuringBind2: string[] = [];
      let revokedFirstSelfInLauncher = false;
      const openSpy2 = spyOn(fs, "openSync").mockImplementation((path, flags, mode) => {
        openedDuringBind2.push(String(path));
        return realOpenSync(path, flags as fs.OpenMode, mode);
      });
      const readSpy2 = spyOn(fs, "readSync").mockImplementation((fd, buffer, offset, length, position) => {
        if (!revokedFirstSelfInLauncher && typeof position === "number") {
          const st = fs.fstatSync(fd, { bigint: true });
          if (st.ino === ag1Stat.ino && st.dev === ag1Stat.dev) {
            revokedFirstSelfInLauncher = true;
            expect(storeB.revoke(grant1.id)?.id).toBe(grant1.id);
          }
        }
        return realReadSync(fd, buffer, offset, length, position);
      });
      try {
        const bindRes = await fetch(`${started.localUrl}/api/launcher/bind`, {
          method: "POST",
          headers: {
            Authorization: `Bearer ${sessionBearer}`,
            "Content-Type": "application/json",
            Origin: started.localUrl,
            "Sec-Fetch-Site": "same-origin",
          },
          body: JSON.stringify({ snapshotId: snap2.snapshotId, pins: snap2.ambiguousPins }),
        });
        expect(bindRes.status).toBe(409);
        expect(await bindRes.json()).toMatchObject({ code: "consent_revoked" });
      } finally {
        openSpy2.mockRestore();
        readSpy2.mockRestore();
      }
      expect(revokedFirstSelfInLauncher).toBe(true);
      expect(openedDuringBind2).toContain(ag1Real);
      expect(openedDuringBind2).not.toContain(ag2Real);

      // Subcase 4c: revoke Candidate 1 while hashing Candidate 2 -> 409 consent_revoked before storing active bind.
      grant1 = storeA.grant("antigravity", brainDir1);
      const snap3 = await getAmbiguousSnap();
      let revokedFirstDuringSecondInLauncher = false;
      const readSpy3 = spyOn(fs, "readSync").mockImplementation((fd, buffer, offset, length, position) => {
        if (!revokedFirstDuringSecondInLauncher && typeof position === "number") {
          const st = fs.fstatSync(fd, { bigint: true });
          if (st.ino === ag2Stat.ino && st.dev === ag2Stat.dev) {
            revokedFirstDuringSecondInLauncher = true;
            expect(storeB.revoke(grant1.id)?.id).toBe(grant1.id);
          }
        }
        return realReadSync(fd, buffer, offset, length, position);
      });
      try {
        const bindRes = await fetch(`${started.localUrl}/api/launcher/bind`, {
          method: "POST",
          headers: {
            Authorization: `Bearer ${sessionBearer}`,
            "Content-Type": "application/json",
            Origin: started.localUrl,
            "Sec-Fetch-Site": "same-origin",
          },
          body: JSON.stringify({ snapshotId: snap3.snapshotId, pins: snap3.ambiguousPins }),
        });
        expect(bindRes.status).toBe(409);
        expect(await bindRes.json()).toMatchObject({ code: "consent_revoked" });
      } finally {
        readSpy3.mockRestore();
      }
      expect(revokedFirstDuringSecondInLauncher).toBe(true);
    } finally {
      await launcher.close();
    }
  });

  test("share --bind --antigravity-dir captures baseline for unchanged >256 KiB Antigravity transcript without consent store while still enforcing consent store when supplied", async () => {
    const root = fixture();
    const workspaceDir = join(root, "repo-explicit-ag-bind");
    const brainDir = join(root, "ag-explicit-brain");
    const claudeDir = join(root, "claude-projects");
    const configDir = join(root, "config", "peekfeed");
    mkdirSync(join(workspaceDir, ".git"), { recursive: true });
    mkdirSync(brainDir, { recursive: true });
    mkdirSync(join(claudeDir, "proj-1"), { recursive: true });

    const now = Date.now();
    // Create an unchanged Antigravity transcript strictly larger than the 256 KiB bind tail window.
    const agPath = join(brainDir, "conv-large-unchanged", ".system_generated", "logs", "transcript.jsonl");
    mkdirSync(dirname(agPath), { recursive: true });
    const agRecords: string[] = [
      JSON.stringify({
        type: "PLANNER_RESPONSE",
        step_index: 1,
        tool_calls: [
          {
            id: "ag-init",
            name: "run_command",
            args: { Cwd: JSON.stringify(workspaceDir), CommandLine: JSON.stringify("pwd") },
          },
        ],
      }),
    ];
    const padding = "x".repeat(4096);
    for (let i = 0; i < 80; i++) {
      agRecords.push(
        JSON.stringify({
          type: "PLANNER_RESPONSE",
          step_index: i + 2,
          thought: `synthetic-padding-${i}-${padding}`,
        }),
      );
    }
    const agContent = agRecords.join("\n") + "\n";
    expect(Buffer.byteLength(agContent, "utf8")).toBeGreaterThan(256 * 1024);
    writeFileSync(agPath, agContent, "utf8");
    utimesSync(agPath, (now - 5_000) / 1000, (now - 5_000) / 1000);
    const agReal = realpathSync(agPath);

    // Create a matching Claude session in the same workspace.
    const claudePath = writeJsonl(
      join(claudeDir, "proj-1", "target-claude.jsonl"),
      now,
      {
        type: "user",
        cwd: workspaceDir,
        timestamp: "2026-12-08T00:00:00.000Z",
        message: { content: "starting session" },
      },
    );
    const claudeReal = realpathSync(claudePath);

    // 1. Direct captureBindBaseline + findSessionByBindNonce with explicit antigravityBrainDir (no consentStore):
    //    baseline MUST include the >256 KiB Antigravity transcript so it doesn't block a unique match!
    const explicitBaseline = await captureBindBaseline({
      workspaceDir,
      homeDir: root,
      antigravityBrainDir: brainDir,
      claudeProjectsDir: claudeDir,
      includeDefaultAgentDirs: false,
    });
    expect(explicitBaseline.has(agReal)).toBe(true);
    expect(explicitBaseline.get(agReal)!.offset).toBeGreaterThan(256 * 1024);
    expect(explicitBaseline.get(agReal)!.prefixSha256).toBeDefined();
    expect(explicitBaseline.has(claudeReal)).toBe(true);

    const nonce1 = generateBindNonce();
    appendFileSync(
      claudePath,
      [
        JSON.stringify({
          type: "assistant",
          cwd: workspaceDir,
          timestamp: "2026-12-08T00:00:01.000Z",
          message: {
            content: [{ type: "tool_use", id: "bind-u1", name: "Bash", input: { command: `echo ${nonce1}` } }],
          },
        }),
        JSON.stringify({
          type: "user",
          cwd: workspaceDir,
          timestamp: "2026-12-08T00:00:02.000Z",
          message: {
            content: [{ type: "tool_result", tool_use_id: "bind-u1", is_error: false, content: `${nonce1}\n` }],
          },
        }),
      ].join("\n") + "\n",
      "utf8",
    );

    const matched = await findSessionByBindNonce(nonce1, {
      workspaceDir,
      homeDir: root,
      antigravityBrainDir: brainDir,
      claudeProjectsDir: claudeDir,
      includeDefaultAgentDirs: false,
      baseline: explicitBaseline,
    });
    expect(matched?.sourceLocation).toBe(claudeReal);

    // 2. When a consentStore IS supplied alongside antigravityBrainDir, per-candidate consent store
    //    revalidation is still enforced (unconsented brainDir is skipped; consented brainDir is captured).
    const store = createConsentStore({ configDir });
    const unconsentedBaseline = await captureBindBaseline({
      workspaceDir,
      homeDir: root,
      antigravityBrainDir: brainDir,
      claudeProjectsDir: claudeDir,
      consentStore: store,
      includeDefaultAgentDirs: false,
    });
    expect(unconsentedBaseline.has(agReal)).toBe(false);
    expect(unconsentedBaseline.has(claudeReal)).toBe(true);

    store.grant("antigravity", brainDir);
    const consentedBaseline = await captureBindBaseline({
      workspaceDir,
      homeDir: root,
      antigravityBrainDir: brainDir,
      claudeProjectsDir: claudeDir,
      consentStore: store,
      includeDefaultAgentDirs: false,
    });
    expect(consentedBaseline.has(agReal)).toBe(true);

    // 3. End-to-end `share --bind --antigravity-dir <dir>` via runShare succeeds with the unchanged
    //    >256 KiB Antigravity transcript present alongside the matching Claude session.
    let selectedByCli: DiscoveredSession | undefined;
    await runShare(
      {
        workspace: workspaceDir,
        bind: true,
        "antigravity-dir": brainDir,
        "bind-timeout": "5s",
        "no-tui": true,
        "no-default-dirs": true,
        port: "0",
      },
      {
        discoverOptions: {
          homeDir: root,
          claudeProjectsDir: claudeDir,
          includeDefaultAgentDirs: false,
        },
        bindPollIntervalMs: 20,
        hostMetaBaseDir: root,
        onBindNonceGenerated: (nonce) => {
          appendFileSync(
            claudePath,
            [
              JSON.stringify({
                type: "assistant",
                cwd: workspaceDir,
                timestamp: "2026-12-08T00:00:05.000Z",
                message: {
                  content: [{ type: "tool_use", id: "bind-cli-1", name: "Bash", input: { command: `echo ${nonce}` } }],
                },
              }),
              JSON.stringify({
                type: "user",
                cwd: workspaceDir,
                timestamp: "2026-12-08T00:00:06.000Z",
                message: {
                  content: [{ type: "tool_result", tool_use_id: "bind-cli-1", is_error: false, content: `${nonce}\n` }],
                },
              }),
            ].join("\n") + "\n",
            "utf8",
          );
        },
        onSessionSelected: (sess) => {
          selectedByCli = sess;
        },
        onShareReady: async ({ cleanup }) => {
          await cleanup();
        },
      },
    );
    expect(selectedByCli?.sourceLocation).toBe(claudeReal);
  });
});
