import { afterEach, describe, expect, spyOn, test } from "bun:test";
import { execFileSync } from "node:child_process";
import * as fs from "node:fs";
import {
  chmodSync, existsSync, mkdirSync, mkdtempSync, readFileSync, realpathSync, rmSync, symlinkSync, writeFileSync,
} from "node:fs";
import { delimiter, join } from "node:path";
import { setTimeout as delay } from "node:timers/promises";
import { WorkspaceSensorAdapter } from "../src/adapters/workspace-sensor.ts";
import type { WorkspaceSensorOptions } from "../src/adapters/workspace-sensor.ts";
import type { RawAgentEvent, RawFileChangeEvent } from "../src/core/model.ts";

const fixtures: string[] = [];
const stops: (() => void)[] = [];
const envRestorers: (() => void)[] = [];
const realGit = Bun.which("git")!;

afterEach(() => {
  for (const stop of stops.splice(0)) stop();
  for (const restore of envRestorers.splice(0).reverse()) restore();
  for (const fixture of fixtures.splice(0)) rmSync(fixture, { recursive: true, force: true });
});

function git(cwd: string, ...args: string[]): string {
  return execFileSync(realGit, args, { cwd, encoding: "utf8", stdio: ["ignore", "pipe", "pipe"] }).trim();
}

function setEnv(key: string, value: string): void {
  const previous = process.env[key];
  envRestorers.push(() => {
    if (previous === undefined) delete process.env[key];
    else process.env[key] = previous;
  });
  process.env[key] = value;
}

function quoteShell(value: string): string {
  return "'" + value.replaceAll("'", "'\\''") + "'";
}

function recordGit(directory: string, beforeGit = "") {
  const bin = join(directory, "bin");
  const log = join(directory, "git-calls");
  mkdirSync(bin);
  writeFileSync(log, "");
  write(bin, "git", `#!/bin/sh
printf '%s\\n' "$*" >> ${quoteShell(log)}
${beforeGit}
exec ${quoteShell(realGit)} "$@"
`);
  chmodSync(join(bin, "git"), 0o755);
  setEnv("PATH", `${bin}${delimiter}${process.env.PATH}`);
  return () => readFileSync(log, "utf8").split("\n").filter(Boolean);
}

function write(root: string, path: string, data: string | Buffer): void {
  writeFileSync(join(root, path), data);
}

function fixture() {
  const directory = mkdtempSync(join(import.meta.dir, ".workspace-sensor-"));
  fixtures.push(directory);
  const root = join(directory, "repo");
  mkdirSync(root);
  git(root, "init", "-q", "-b", "main");
  git(root, "config", "user.name", "Synthetic Fixture");
  git(root, "config", "user.email", "fixture@example.test");
  git(root, "config", "commit.gpgsign", "false");
  git(root, "config", "core.hooksPath", join(directory, "unused-hooks"));
  return { directory, root };
}

function commit(root: string, subject = "Initial fixture"): void {
  git(root, "add", "--all");
  git(root, "commit", "-qm", subject);
}

function adapterFor(root: string, options: Partial<WorkspaceSensorOptions> = {}) {
  return new WorkspaceSensorAdapter({ workspaceDir: root, ...options });
}

async function start(adapter: WorkspaceSensorAdapter) {
  const [session] = await adapter.discoverSessions();
  const events: RawAgentEvent[] = [];
  const errors: Error[] = [];
  const stop = await adapter.watch(session!, (event) => events.push(event), (error) => errors.push(error));
  stops.push(stop);
  return { events, errors, stop };
}

async function waitFor<T>(read: () => T | undefined): Promise<T> {
  const deadline = Date.now() + 1500;
  do {
    const result = read();
    if (result !== undefined) return result;
    await delay(15);
  } while (Date.now() < deadline);
  throw new Error("Timed out waiting for a workspace event");
}

function findChange(
  events: RawAgentEvent[], filePath: string, changeType: RawFileChangeEvent["changeType"],
): RawFileChangeEvent | undefined {
  return events.find((event): event is RawFileChangeEvent =>
    event.kind === "file_change" && event.filePath === filePath && event.changeType === changeType
  );
}

describe("WorkspaceSensorAdapter", () => {
  test("discovers a canonical workspace and rejects files as roots", async () => {
    const { directory, root } = fixture();
    const alias = join(directory, "alias");
    symlinkSync(root, alias, "dir");
    const descriptor = WorkspaceSensorAdapter.descriptorForWorkspace(alias, "Synthetic workspace");
    expect(descriptor).toMatchObject({
      kind: "custom", title: "Synthetic workspace", cwd: realpathSync(root), sourceLocation: realpathSync(root),
    });
    expect((await adapterFor(alias).discoverSessions())[0]?.sessionId).toBe(descriptor.sessionId);
    write(root, "file.ts", "fixture");
    expect(() => adapterFor(join(root, "file.ts"))).toThrow("directory");
    expect(() => WorkspaceSensorAdapter.descriptorForWorkspace(join(root, "file.ts"))).toThrow("directory");
  });

  test("watches creates, modifications and deletions from its starting baseline", async () => {
    const { root } = fixture();
    write(root, "tracked.ts", "old\n");
    commit(root);
    write(root, "already-dirty.ts", "existed before watch");
    const { events, errors } = await start(adapterFor(root, {
      reconcileIntervalMs: 10_000, maxDiffLines: 7, maxDiffBytes: 150,
    }));

    write(root, "created.ts", "new\n");
    await waitFor(() => findChange(events, "created.ts", "create"));
    write(root, "tracked.ts", `replacement\n${"🙂".repeat(60)}\nthird\nfourth\n`);
    const modified = await waitFor(() => findChange(events, "tracked.ts", "modify"));
    expect(modified.context).toEqual({ branch: "main" });
    expect(modified.diffSummary).toBe("+4 / -1");
    expect(modified.diffPatch).toContain("@@");
    expect(modified.diffPatch).toContain("-old\n+replacement\n");
    expect(modified.diffPatch).not.toContain("🙂");
    expect(modified.diffPatch!.trimEnd().split("\n").length).toBeLessThanOrEqual(7);
    expect(Buffer.byteLength(modified.diffPatch!)).toBeLessThanOrEqual(150);
    expect(modified).not.toHaveProperty("rawFileContent");

    rmSync(join(root, "tracked.ts"));
    await waitFor(() => findChange(events, "tracked.ts", "delete"));
    expect(events).toHaveLength(3);
    expect(errors).toEqual([]);
  });

  test("skips blocked paths, excluded directories, symlinks and nested Git roots", async () => {
    const { directory, root } = fixture();
    mkdirSync(join(root, ".peekfeed"));
    mkdirSync(join(root, "private"));
    const forbidden = [".env", ".envrc", "secret.pem", ".peekfeed/host.json", "private/hidden.ts"];
    for (const path of forbidden) write(root, path, "synthetic original\n");
    write(root, "visible.ts", "old\n");
    commit(root);
    mkdirSync(join(root, "nested"));
    git(join(root, "nested"), "init", "-q");
    mkdirSync(join(root, "gitfile"));
    write(root, "gitfile/.git", "gitdir: ../synthetic-metadata\n");
    mkdirSync(join(root, "node_modules"));
    mkdirSync(join(directory, "outside"));
    write(directory, "outside/target.ts", "synthetic original\n");
    symlinkSync(join(directory, "outside"), join(root, "outside-link"), "dir");
    symlinkSync(join(directory, "outside/target.ts"), join(root, "linked.ts"));

    const adapter = adapterFor(root, {
      debounceMs: 25, reconcileIntervalMs: 75, blocklist: { extraDenyPatterns: ["private"] },
    });
    const calls = recordGit(directory);
    const { events, errors } = await start(adapter);
    for (const path of forbidden) write(root, path, "synthetic changed\n");
    write(root, "nested/only-nested.ts", "synthetic changed\n");
    write(root, "gitfile/only-gitfile.ts", "synthetic changed\n");
    write(root, "node_modules/ignored.ts", "synthetic changed\n");
    write(directory, "outside/target.ts", "synthetic changed\n");
    write(root, "visible.ts", "new\n");
    await waitFor(() => findChange(events, "visible.ts", "modify"));
    await delay(100);
    expect(events).toHaveLength(1);
    expect(errors).toEqual([]);

    const [session] = await adapter.discoverSessions();
    const history = await adapter.readHistory(session!);
    expect(history).toHaveLength(1);
    expect(findChange(history, "visible.ts", "modify")?.diffPatch).toContain("+new");
    const diffs = calls().filter((line) => line.includes(" diff --no-ext-diff "));
    expect(diffs).toHaveLength(2);
    expect(diffs.every((line) => line.endsWith("-- visible.ts"))).toBe(true);
  });

  test("uses literal pathspecs and keeps diff bodies for lockfiles and binaries out of events", async () => {
    const { root } = fixture();
    const tricky = ["--weird.ts", "space and 'quote.ts", ":(glob)*.ts"];
    const summaryOnly = ["package-lock.json", "bun.lock", "Cargo.lock", "Gemfile.lock", "binary.dat"];
    for (const path of [...tricky, ...summaryOnly]) write(root, path, "before\n");
    commit(root);
    const { events } = await start(adapterFor(root, { debounceMs: 25 }));
    for (const [index, path] of tricky.entries()) write(root, path, `new content ${index}\n`);
    for (const path of summaryOnly) write(root, path, Buffer.from(
      path === "binary.dat" ? "\0synthetic binary data" : "synthetic lock data",
    ));
    await waitFor(() => events.length === tricky.length + summaryOnly.length ? events : undefined);

    for (const [index, path] of tricky.entries()) {
      const event = findChange(events, path, "modify");
      expect(event?.diffSummary).toBe("+1 / -1");
      expect(event?.diffPatch).toContain(`+new content ${index}\n`);
      expect(event?.diffPatch?.match(/^diff --git /gm)).toHaveLength(1);
    }
    for (const path of summaryOnly) {
      const event = findChange(events, path, "modify");
      expect(event).toBeDefined();
      expect(event).not.toHaveProperty("diffPatch");
      expect(event).not.toHaveProperty("rawFileContent");
    }
  });

  test.each([
    ["filter clean", "filter.synthetic.clean", "*.ts filter=synthetic\n"],
    ["filter process", "filter.synthetic.process", "*.ts filter=synthetic\n"],
    ["filter smudge", "filter.synthetic.smudge", "*.ts filter=synthetic\n"],
    ["fsmonitor", "core.fsmonitor", ""],
    ["diff command", "diff.synthetic.command", "*.ts diff=synthetic\n"],
    ["diff textconv", "diff.synthetic.textconv", "*.ts diff=synthetic\n"],
    ["include", "include.path", ""],
    ["conditional include", "includeIf.gitdir:./.path", ""],
  ])("falls back to metadata when Git config contains %s", async (_name, key, attributes) => {
    const { directory, root } = fixture();
    write(root, "tracked.ts", "before\n");
    write(root, ".gitattributes", attributes);
    commit(root);
    const marker = join(directory, "ran");
    const command = join(directory, "synthetic-helper");
    write(directory, "synthetic-helper", `#!/bin/sh
: > ${quoteShell(marker)}
`);
    chmodSync(command, 0o755);
    git(root, "config", key, command);
    const calls = recordGit(directory);
    const adapter = adapterFor(root, { debounceMs: 25 });
    const { events, errors } = await start(adapter);
    write(root, "tracked.ts", "after\n");
    const event = await waitFor(() => findChange(events, "tracked.ts", "modify"));
    const [session] = await adapter.discoverSessions();
    expect(await adapter.readHistory(session!)).toEqual([]);
    expect(event.diffPatch).toBeUndefined();
    expect(event.context).toEqual({});
    expect(calls()).toEqual([]);
    expect(existsSync(marker)).toBe(false);
    expect(errors).toEqual([]);
  });

  test("checks linked worktree and common config before reading Git history", async () => {
    const { directory, root } = fixture();
    write(root, "tracked.ts", "before\n");
    commit(root);
    const worktree = join(directory, "worktree");
    git(root, "worktree", "add", "-qb", "linked", worktree);
    const adapter = adapterFor(worktree);
    const [session] = await adapter.discoverSessions();
    write(worktree, "tracked.ts", "after\n");
    expect(findChange(await adapter.readHistory(session!), "tracked.ts", "modify")?.diffPatch).toContain("+after");

    const calls = recordGit(directory);
    git(root, "config", "extensions.worktreeConfig", "true");
    git(worktree, "config", "--worktree", "filter.synthetic.clean", "synthetic-helper");
    expect(await adapter.readHistory(session!)).toEqual([]);
    git(worktree, "config", "--worktree", "--unset", "filter.synthetic.clean");
    git(root, "config", "core.fsmonitor", "synthetic-helper");
    expect(await adapter.readHistory(session!)).toEqual([]);
    expect(calls()).toEqual([]);
  });

  test("switches to metadata when Git config can no longer be safely inspected", async () => {
    const { directory, root } = fixture();
    write(root, "tracked.ts", "before\n");
    commit(root);
    const calls = recordGit(directory);
    const adapter = adapterFor(root, { debounceMs: 25 });
    const { events, errors } = await start(adapter);
    const baselineCalls = calls();

    const config = join(root, ".git", "config");
    const outsideConfig = join(directory, "linked-config");
    writeFileSync(outsideConfig, readFileSync(config));
    rmSync(config);
    symlinkSync(outsideConfig, config);
    write(root, "tracked.ts", "after\n");

    const event = await waitFor(() => findChange(events, "tracked.ts", "modify"));
    expect(event.diffPatch).toBeUndefined();
    expect(event.context).toEqual({});
    expect(calls()).toEqual(baselineCalls);
    expect(errors).toEqual([]);
  });

  test("strips inherited Git overrides and supplies safe Git options", async () => {
    const { directory, root } = fixture();
    write(root, "tracked.ts", "before\n");
    commit(root);
    const marker = join(directory, "inherited-override");
    const calls = recordGit(directory, `
if [ "$GIT_EXTERNAL_DIFF$GIT_DIR$GIT_CONFIG_COUNT$GIT_CONFIG_KEY_0" ] ||
   [ "$GIT_CONFIG_GLOBAL" != /dev/null ] || [ "$GIT_CONFIG_NOSYSTEM" != 1 ] ||
   [ "$GIT_TERMINAL_PROMPT" != 0 ]; then
  : > ${quoteShell(marker)}
fi
`);
    setEnv("GIT_EXTERNAL_DIFF", "synthetic-external-diff");
    setEnv("GIT_DIR", join(directory, "synthetic-git-dir"));
    setEnv("GIT_CONFIG_COUNT", "1");
    setEnv("GIT_CONFIG_KEY_0", "core.fsmonitor");
    setEnv("GIT_CONFIG_VALUE_0", "synthetic-fsmonitor");
    const { events } = await start(adapterFor(root, { debounceMs: 25 }));
    write(root, "tracked.ts", "after\n");
    const event = await waitFor(() => findChange(events, "tracked.ts", "modify"));
    expect(event.diffPatch).toContain("+after");
    expect(existsSync(marker)).toBe(false);
    expect(calls().length).toBeGreaterThan(0);
    for (const call of calls()) {
      expect(call).toContain("--no-optional-locks");
      expect(call).toContain("-c core.fsmonitor=false -c core.hooksPath=/dev/null -c diff.external= -c core.autocrlf=false");
    }
  });

  test("protects pre-existing hunks through unrelated commits and resumes diffing after a clean commit", async () => {
    const { root } = fixture();
    for (const path of ["dirty.ts", "other.ts"]) write(root, path, "before\n");
    commit(root);
    write(root, "dirty.ts", "synthetic private hunk\n");
    const { events } = await start(adapterFor(root, { debounceMs: 25, reconcileIntervalMs: 50 }));

    write(root, "other.ts", "unrelated\n");
    git(root, "add", "--", "other.ts");
    git(root, "commit", "-qm", "Unrelated synthetic commit");
    await waitFor(() => events.find((event) => event.kind === "tool_call" && event.summary.includes("Unrelated synthetic commit")));
    write(root, "dirty.ts", "synthetic private hunk\nnew live line\n");
    const dirty = await waitFor(() => findChange(events, "dirty.ts", "modify"));
    expect(dirty.diffSummary).toBe("modified (pre-existing dirty file; patch omitted)");
    expect(dirty.diffPatch).toBeUndefined();
    expect(JSON.stringify(events)).not.toContain("synthetic private hunk");

    commit(root, "Commit the dirty file");
    await waitFor(() => events.find((event) => event.kind === "tool_call" && event.summary.endsWith("Commit the dirty file")));
    write(root, "dirty.ts", "post-commit live edit\n");
    await waitFor(() => events.find((event) => event.kind === "file_change" && event.filePath === "dirty.ts" &&
      event.diffPatch?.includes("+post-commit live edit")));
  });

  test("resumes diffing a pre-existing dirty file after a revert without a commit", async () => {
    const { root } = fixture();
    write(root, "tracked.ts", "before\n");
    commit(root);
    write(root, "tracked.ts", "synthetic private hunk\n");
    const { events } = await start(adapterFor(root, { debounceMs: 25 }));
    git(root, "restore", "--", "tracked.ts");
    await waitFor(() => findChange(events, "tracked.ts", "modify"));
    write(root, "tracked.ts", "live edit after restore\n");
    const diff = await waitFor(() => events.find((event) => event.kind === "file_change" &&
      event.diffPatch?.includes("+live edit after restore")));
    expect(JSON.stringify(diff)).not.toContain("synthetic private hunk");
    expect(JSON.stringify(events)).not.toContain("synthetic private hunk");
  });

  test.each([
    ["apply", false],
    ["pop", true],
  ])("keeps a file private while a startup stash still holds it, across %s plus a same-window live edit", async (_name, pop) => {
    const { root } = fixture();
    write(root, "tracked.ts", "before\n");
    commit(root);
    write(root, "tracked.ts", "synthetic private hunk\n");
    git(root, "stash", "push");
    git(root, "stash", "apply");
    const { events, errors } = await start(adapterFor(root, { debounceMs: 150, reconcileIntervalMs: 50 }));
    git(root, "restore", "--", "tracked.ts");
    await waitFor(() => findChange(events, "tracked.ts", "modify"));
    await delay(400);

    // The stash still touches tracked.ts, so a clean worktree must not release it.
    let offset = events.length;
    write(root, "tracked.ts", "live edit while stash exists\n");
    const live = await waitFor(() => findChange(events.slice(offset), "tracked.ts", "modify"));
    expect(live.diffPatch).toBeUndefined();
    expect(live.diffSummary).toBe("modified (pre-existing dirty file; patch omitted)");
    git(root, "restore", "--", "tracked.ts");
    await waitFor(() => findChange(events.slice(offset + 1), "tracked.ts", "modify"));
    await delay(400);

    offset = events.length;
    git(root, "stash", pop ? "pop" : "apply");
    // No wait: the edit must land before the adapter observes the restore.
    write(root, "tracked.ts", "synthetic private hunk\nnext live edit\n");
    const dirty = await waitFor(() => findChange(events.slice(offset), "tracked.ts", "modify"));
    expect(dirty.diffPatch).toBeUndefined();
    expect(dirty.diffSummary).toBe("modified (pre-existing dirty file; patch omitted)");
    await delay(400);
    expect(JSON.stringify(events)).not.toContain("synthetic private hunk");

    // Once the stash is gone and the file is clean, live edits resume diffing.
    if (!pop) git(root, "stash", "drop");
    await delay(400);
    offset = events.length;
    git(root, "restore", "--", "tracked.ts");
    await waitFor(() => findChange(events.slice(offset), "tracked.ts", "modify"));
    await delay(400);
    write(root, "tracked.ts", "live edit after stash is gone\n");
    await waitFor(() => events.find((event) => event.kind === "file_change" &&
      event.diffPatch?.includes("+live edit after stash is gone")));
    expect(JSON.stringify(events)).not.toContain("synthetic private hunk");
    expect(errors).toEqual([]);
  });

  test.each([
    ["index-only", false],
    ["staged plus worktree", true],
  ])("keeps stash-held nested-workspace files private under diff.relative=true (%s)", async (_name, alsoWorktree) => {
    const { root: repoRoot } = fixture();
    git(repoRoot, "config", "diff.relative", "true");
    const sub = join(repoRoot, "sub");
    mkdirSync(sub);
    write(repoRoot, "sub/tracked.ts", "before\n");
    commit(repoRoot);
    write(repoRoot, "sub/tracked.ts", "synthetic private hunk\n");
    git(repoRoot, "add", "--", "sub/tracked.ts");
    if (alsoWorktree) write(repoRoot, "sub/tracked.ts", "synthetic private hunk\nsynthetic private worktree hunk\n");
    git(sub, "stash", "push");
    git(sub, "stash", "apply", "--index");
    const { events, errors } = await start(adapterFor(sub, { debounceMs: 150, reconcileIntervalMs: 50 }));
    git(repoRoot, "reset", "-q", "--hard");
    await waitFor(() => findChange(events, "tracked.ts", "modify"));
    await delay(400);

    const offset = events.length;
    git(sub, "stash", "apply", "--index");
    // No wait: the edit must land before the adapter observes the restore.
    write(repoRoot, "sub/tracked.ts", "synthetic private hunk\nnext live edit\n");
    const dirty = await waitFor(() => findChange(events.slice(offset), "tracked.ts", "modify"));
    expect(dirty.diffPatch).toBeUndefined();
    await delay(400);
    expect(JSON.stringify(events)).not.toContain("synthetic private");
    expect(errors).toEqual([]);
  });

  test("does not release clean candidates when a stash changes while another diff runs", async () => {
    const { directory, root } = fixture();
    write(root, "tracked.ts", "before\n");
    write(root, "other.ts", "before\n");
    commit(root);
    write(root, "tracked.ts", "synthetic private hunk\n");
    const marker = join(directory, "stashed-mid-diff");
    recordGit(directory, `
case "$*" in
  *--unified=3*other.ts*)
    if [ ! -e ${quoteShell(marker)} ]; then
      : > ${quoteShell(marker)}
      ${quoteShell(realGit)} -C ${quoteShell(root)} stash push --quiet -- other.ts
    fi
    ;;
esac
`);
    const { events } = await start(adapterFor(root, { debounceMs: 150 }));
    git(root, "restore", "--", "tracked.ts");
    write(root, "other.ts", "mid-diff live edit\n");
    await waitFor(() => findChange(events, "other.ts", "modify"));
    expect(existsSync(marker)).toBe(true);
    await waitFor(() => findChange(events, "tracked.ts", "modify"));
    await delay(400);

    const offset = events.length;
    write(root, "tracked.ts", "synthetic private hunk\nlive edit\n");
    const dirty = await waitFor(() => findChange(events.slice(offset), "tracked.ts", "modify"));
    expect(dirty.diffPatch).toBeUndefined();
    expect(dirty.diffSummary).toBe("modified (pre-existing dirty file; patch omitted)");
    expect(JSON.stringify(events)).not.toContain("synthetic private hunk");
  });

  test.each([
    ["an empty stash stack", false],
    ["an older unrelated stash", true],
  ])("keeps pre-existing WIP private across stash and pop with %s", async (_scenario, olderStash) => {
    const { root } = fixture();
    const privateWip = "PRE_EXISTING_WIP_DUMMY";
    write(root, "app.ts", "before\n");
    write(root, "other.ts", "before\n");
    commit(root);
    if (olderStash) {
      write(root, "other.ts", "older unrelated stash\n");
      git(root, "stash", "push");
    }
    write(root, "app.ts", `before\n${privateWip}\n`);
    const { events, errors } = await start(adapterFor(root, { debounceMs: 25, reconcileIntervalMs: 50 }));

    git(root, "stash", "push");
    await waitFor(() => findChange(events, "app.ts", "modify"));
    expect(git(root, "status", "--porcelain")).toBe("");

    write(root, "other.ts", "unrelated commit while WIP is stashed\n");
    commit(root, "Commit while stashed");
    await waitFor(() => events.find((event) => event.kind === "tool_call" && event.summary.endsWith("Commit while stashed")));

    let offset = events.length;
    git(root, "stash", "pop");
    const restored = await waitFor(() => findChange(events.slice(offset), "app.ts", "modify"));
    expect(readFileSync(join(root, "app.ts"), "utf8")).toContain(privateWip);
    expect(restored.diffPatch).toBeUndefined();

    offset = events.length;
    write(root, "app.ts", `before\n${privateWip}\nlive edit alongside restored WIP\n`);
    const dirty = await waitFor(() => findChange(events.slice(offset), "app.ts", "modify"));
    expect(dirty.diffPatch).toBeUndefined();

    offset = events.length;
    git(root, "restore", "--", "app.ts");
    await waitFor(() => findChange(events.slice(offset), "app.ts", "modify"));
    write(root, "app.ts", "live edit after restore\n");
    await waitFor(() => events.find((event) => event.kind === "file_change" &&
      event.filePath === "app.ts" && event.diffPatch?.includes("+live edit after restore")));

    expect(events.every((event) => event.kind !== "file_change" || !event.diffPatch?.includes(privateWip))).toBe(true);
    expect(errors).toEqual([]);
  });

  test.each([
    ["an empty stash stack", false, false],
    ["an older unrelated stash", true, false],
    ["an empty stash stack and identical stash metadata", false, true],
  ])("keeps WIP private when stash push and pop bracket reconciliation with %s", async (_scenario, olderStash, coarseTimestamps) => {
    const { directory, root } = fixture();
    const privateWip = "PRE_EXISTING_WIP_DUMMY";
    for (const path of ["app.ts", "other.ts"]) write(root, path, "before\n");
    commit(root);
    if (olderStash) {
      write(root, "other.ts", "unrelated stash\n");
      git(root, "stash", "push");
    }
    const originalStashes = git(root, "stash", "list", "--format=%H");
    const statsRead: string[] = [];
    if (coarseTimestamps) {
      const lstat = fs.lstatSync;
      const gitDir = join(root, ".git");
      const metadataPaths = new Set(["", "refs", "refs/stash", "logs", "logs/refs", "logs/refs/stash"]
        .map((path) => join(gitDir, path)));
      const spy = spyOn(fs, "lstatSync").mockImplementation((path, options) => {
        if (typeof path === "string" && metadataPaths.has(path) && options?.bigint) {
          const stat = lstat(path, { bigint: true, throwIfNoEntry: false });
          if (stat?.isDirectory()) {
            // Keep the stat fields seen by the fingerprint fixed across the round trip.
            stat.mtimeNs = stat.ctimeNs = stat.size = 0n;
          }
          statsRead.push(stat ? `${stat.dev}:${stat.ino}:${stat.size}:${stat.mtimeNs}:${stat.ctimeNs}` : "");
          return stat;
        }
        return lstat(path, options);
      });
      envRestorers.push(() => spy.mockRestore());
    }
    const runRace = quoteShell(join(directory, "run-race"));
    const cleanStatus = quoteShell(join(directory, "clean-status"));
    const fixtureGit = `${quoteShell(realGit)} -C ${quoteShell(root)}`;
    recordGit(directory, `
case "$*" in
  *" status --porcelain=v1 "*)
    if [ -f ${runRace} ]; then
      set -e
      rm ${runRace}
      ${fixtureGit} stash push --quiet
      ${quoteShell(realGit)} "$@" > ${cleanStatus}
      ${fixtureGit} stash pop --quiet
      cat ${cleanStatus}
      exit
    fi
    ;;
esac
`);
    write(root, "app.ts", `${privateWip}\n`);
    const { events, errors } = await start(adapterFor(root, { reconcileIntervalMs: 10_000, debounceMs: 25 }));

    statsRead.length = 0;
    write(directory, "run-race", "");
    write(root, "app.ts", `${privateWip}\nlive edit\n`);
    const restored = await waitFor(() => findChange(events, "app.ts", "modify"));
    expect(readFileSync(join(directory, "clean-status"), "utf8")).toBe("");
    expect(git(root, "stash", "list", "--format=%H")).toBe(originalStashes);
    if (coarseTimestamps) {
      expect(statsRead.length).toBeGreaterThanOrEqual(24);
      expect(statsRead.slice(12, 24)).toEqual(statsRead.slice(0, 12));
    }
    expect(readFileSync(join(root, "app.ts"), "utf8")).toContain(privateWip);
    expect(restored.diffSummary).toBe("modified (pre-existing dirty file; patch omitted)");
    expect(restored.diffPatch).toBeUndefined();

    const offset = events.length;
    write(root, "app.ts", `${privateWip}\nlive edit\nanother live edit\n`);
    const dirty = await waitFor(() => findChange(events.slice(offset), "app.ts", "modify"));
    expect(dirty.diffSummary).toBe("modified (pre-existing dirty file; patch omitted)");
    expect(dirty.diffPatch).toBeUndefined();
    expect(JSON.stringify(events)).not.toContain(privateWip);
    expect(errors).toEqual([]);
  });

  test("keeps the watch metadata-only when a stash push hides WIP from startup status", async () => {
    const { directory, root } = fixture();
    const privateWip = "PRE_EXISTING_WIP_DUMMY";
    for (const path of ["app.ts", "other.ts"]) write(root, path, "before\n");
    commit(root);
    write(root, "app.ts", `${privateWip}\n`);
    const pushMarker = quoteShell(join(directory, "pushed"));
    const calls = recordGit(directory, `
case "$*" in
  *" status --porcelain=v1 "*)
    if [ ! -f ${pushMarker} ]; then
      set -e
      ${quoteShell(realGit)} -C ${quoteShell(root)} stash push --quiet
      : > ${pushMarker}
    fi
    ;;
esac
`);
    const { events, errors } = await start(adapterFor(root, { debounceMs: 25 }));
    expect(git(root, "status", "--porcelain")).toBe("");
    git(root, "stash", "pop");
    write(root, "app.ts", `${privateWip}\nlive edit\n`);
    const restored = await waitFor(() => findChange(events, "app.ts", "modify"));
    write(root, "other.ts", "unrelated live edit\n");
    const unrelated = await waitFor(() => findChange(events, "other.ts", "modify"));
    expect(restored.diffPatch).toBeUndefined();
    expect(unrelated.diffPatch).toBeUndefined();
    expect(calls().some((line) => line.includes(" diff --no-ext-diff "))).toBe(false);
    expect(JSON.stringify(events)).not.toContain(privateWip);
    expect(errors).toEqual([]);
  });

  test("reconciliation independently detects file edits, branch switches and commits", async () => {
    const { root } = fixture();
    write(root, "tracked.ts", "before\n");
    commit(root);
    const { events } = await start(adapterFor(root, { debounceMs: 10_000, reconcileIntervalMs: 35 }));
    git(root, "switch", "-qc", "work");
    const branch = await waitFor(() => events.find((event) =>
      event.kind === "tool_call" && event.summary === "Switched branch to work"
    ));
    expect(branch).toMatchObject({ toolName: "git", context: { branch: "work" } });

    write(root, "tracked.ts", "after\n");
    await waitFor(() => findChange(events, "tracked.ts", "modify"));
    commit(root, "Synthetic milestone");
    const sha = git(root, "rev-parse", "--short", "HEAD");
    const milestone = await waitFor(() => events.find((event) =>
      event.kind === "tool_call" && event.summary === `Commit ${sha}: Synthetic milestone`
    ));
    expect(milestone).toMatchObject({ toolName: "git", context: { branch: "work" } });
    expect(events).toHaveLength(3);
  });

  test("counts-only mode skips Git and emits only live aggregate counts across branches and commits", async () => {
    const { directory, root } = fixture();
    write(root, "modified.ts", "before\n");
    write(root, "deleted.ts", "before\n");
    commit(root);
    const calls = recordGit(directory);
    const adapter = adapterFor(root, { includePaths: false, debounceMs: 25, reconcileIntervalMs: 80 });
    const { events } = await start(adapter);

    write(root, "modified.ts", "synthetic patch text\n");
    write(root, "created.ts", "synthetic new text\n");
    write(root, ".env", "synthetic blocked text\n");
    rmSync(join(root, "deleted.ts"));

    await waitFor(() => events[0]);
    const [session] = await adapter.discoverSessions();
    expect(await adapter.readHistory(session!)).toEqual([]);
    git(root, "switch", "-qc", "private-branch");
    commit(root, "Synthetic private commit");
    await delay(150);
    expect(events).toEqual([{
      id: expect.any(String),
      ts: expect.any(Number),
      kind: "tool_call",
      toolName: "workspace_activity",
      summary: "Workspace updated (1 modified, 1 created, 1 deleted)",
      context: {},
    }]);
    expect(calls()).toEqual([]);
  });

  test("reads current dirty files from a Git subdirectory", async () => {
    const { root } = fixture();
    const subdirectory = join(root, "sub");
    mkdirSync(subdirectory);
    write(root, "outside.ts", "before\n");
    write(subdirectory, "unstaged.ts", "before\n");
    write(subdirectory, "staged.ts", "before\n");
    commit(root);
    write(root, "outside.ts", "after\n");
    write(subdirectory, "unstaged.ts", "after\n");
    write(subdirectory, "staged.ts", "after\n");
    git(root, "add", "--", "sub/staged.ts");
    write(subdirectory, "untracked with space.ts", "after\n");
    write(subdirectory, ".env.local", "synthetic secret\n");
    const adapter = adapterFor(subdirectory);
    const [session] = await adapter.discoverSessions();
    const history = await adapter.readHistory(session!);
    expect(history).toHaveLength(3);
    expect(findChange(history, "unstaged.ts", "modify")?.diffPatch).toContain("+after\n");
    expect(findChange(history, "staged.ts", "modify")).toBeDefined();
    expect(findChange(history, "untracked with space.ts", "create")).toBeDefined();
  });

  test("keeps tracked files stable at the cap and respects includeDiffs", async () => {
    const { root } = fixture();
    write(root, "first.ts", "before\n");
    commit(root);
    const { events } = await start(adapterFor(root, { debounceMs: 25, maxTrackedFiles: 1, includeDiffs: false }));
    write(root, "earlier.ts", "new\n");
    write(root, "first.ts", "updated\n");
    const changed = await waitFor(() => findChange(events, "first.ts", "modify"));
    expect(changed).not.toHaveProperty("diffPatch");
    expect(events).toHaveLength(1);
  });

  test("caps Git diff subprocesses per batch while emitting every file change", async () => {
    const { directory, root } = fixture();
    const paths = ["one.ts", "two.ts", "three.ts", "four.ts"];
    for (const path of paths) write(root, path, "before\n");
    commit(root);
    const calls = recordGit(directory);
    const { events } = await start(adapterFor(root, { debounceMs: 25, maxDiffsPerBatch: 2 }));
    for (const path of paths) write(root, path, "after\n");
    await waitFor(() => events.length === paths.length ? events : undefined);
    expect(calls().filter((line) => line.includes(" diff --no-ext-diff "))).toHaveLength(2);
    const changes = events.filter((event) => event.kind === "file_change");
    expect(changes.map((event) => event.filePath).sort()).toEqual(paths.sort());
    expect(changes.filter((event) => event.diffPatch?.includes("+after"))).toHaveLength(2);
    const capped = changes.filter((event) => event.diffSummary === "modified (batch diff cap reached)");
    expect(capped).toHaveLength(2);
    expect(capped.every((event) => event.diffPatch === undefined)).toBe(true);
  });

  test("delivers completed diffs incrementally and stop aborts an in-flight diff", async () => {
    const { directory, root } = fixture();
    write(root, "a-fast.ts", "before\n");
    write(root, "z-slow.ts", "before\n");
    write(root, "zz-capped.ts", "before\n");
    commit(root);
    const pidFile = join(directory, "slow-git-pid");
    const firstDiff = join(directory, "first-diff");
    const calls = recordGit(directory, `
case "$*" in
  *" diff --no-ext-diff "*)
    if [ -f ${quoteShell(firstDiff)} ]; then
      printf '%s\\n' "$$" > ${quoteShell(pidFile)}
      exec sleep 30
    fi
    : > ${quoteShell(firstDiff)}
    ;;
esac
`);
    const { events, errors, stop } = await start(adapterFor(root, { debounceMs: 25, maxDiffsPerBatch: 2 }));
    write(root, "a-fast.ts", "fast edit\n");
    write(root, "z-slow.ts", "slow edit\n");
    write(root, "zz-capped.ts", "capped edit\n");
    const pid = await waitFor(() => {
      if (!existsSync(pidFile)) return undefined;
      return Number(readFileSync(pidFile, "utf8")) || undefined;
    });
    const completed = events.filter((event) => event.kind === "file_change");
    expect(completed.some((event) => event.diffPatch?.includes(" edit\n"))).toBe(true);
    expect(completed.some((event) => event.diffSummary === "modified (batch diff cap reached)")).toBe(true);
    expect(events).toHaveLength(2);
    stop();
    const deadline = Date.now() + 500;
    let running = true;
    while (running && Date.now() < deadline) {
      try {
        process.kill(pid, 0);
      } catch (error) {
        if ((error as NodeJS.ErrnoException).code !== "ESRCH") throw error;
        running = false;
      }
      if (running) await delay(10);
    }
    expect(running).toBe(false);
    expect(calls().filter((line) => line.includes(" diff --no-ext-diff "))).toHaveLength(2);
    expect(events).toHaveLength(2);
    expect(errors).toEqual([]);
  });

  test("stop cancels pending work and allows a child process to exit", async () => {
    const { root } = fixture();
    const { events, stop } = await start(adapterFor(root, { debounceMs: 30, reconcileIntervalMs: 40 }));
    write(root, "pending.ts", "pending\n");
    stop();
    stop();
    write(root, "after-stop.ts", "after\n");
    await delay(120);
    expect(events).toEqual([]);

    const script = `
      import { writeFileSync } from "node:fs";
      import { join } from "node:path";
      import { setTimeout as delay } from "node:timers/promises";
      import { WorkspaceSensorAdapter } from ${JSON.stringify(new URL("../src/adapters/workspace-sensor.ts", import.meta.url).href)};
      const root = process.argv[1];
      const adapter = new WorkspaceSensorAdapter({ workspaceDir: root, debounceMs: 30000, reconcileIntervalMs: 30000 });
      const [session] = await adapter.discoverSessions();
      const stop = await adapter.watch(session, () => { throw new Error("Unexpected event"); });
      writeFileSync(join(root, "child.ts"), "pending");
      await delay(50);
      stop();
    `;
    execFileSync(process.execPath, ["-e", script, root], { timeout: 2500, stdio: "pipe" });
  });
});
