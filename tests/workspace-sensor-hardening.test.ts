import { afterEach, describe, expect, spyOn, test } from "bun:test";
import { execFileSync } from "node:child_process";
import {
  chmodSync, existsSync, mkdirSync, mkdtempSync, readFileSync, renameSync, rmSync, writeFileSync,
} from "node:fs";
import { delimiter, join } from "node:path";
import { setTimeout as delay } from "node:timers/promises";
import { SourceLostError } from "../src/adapters/jsonl-tailer.ts";
import { WorkspaceSensorAdapter } from "../src/adapters/workspace-sensor.ts";
import type { WorkspaceSensorOptions } from "../src/adapters/workspace-sensor.ts";
import type { RawAgentEvent, RawFileChangeEvent } from "../src/core/model.ts";

const fixtures: string[] = [];
const stops: (() => void)[] = [];
const restorers: (() => void)[] = [];
const realGit = Bun.which("git")!;

afterEach(() => {
  for (const stop of stops.splice(0)) stop();
  for (const restore of restorers.splice(0).reverse()) restore();
  for (const fixture of fixtures.splice(0)) rmSync(fixture, { recursive: true, force: true });
});

function git(cwd: string, ...args: string[]): string {
  return execFileSync(realGit, args, { cwd, encoding: "utf8", stdio: ["ignore", "pipe", "pipe"] }).trim();
}

function setEnv(key: string, value: string): void {
  const previous = process.env[key];
  restorers.push(() => {
    if (previous === undefined) delete process.env[key];
    else process.env[key] = previous;
  });
  process.env[key] = value;
}

function quoteShell(value: string): string {
  return "'" + value.replaceAll("'", "'\\''") + "'";
}

function write(root: string, path: string, data: string | Buffer): void {
  writeFileSync(join(root, path), data);
}

function recordGit(directory: string) {
  const bin = join(directory, "bin");
  const log = join(directory, "git-calls");
  mkdirSync(bin, { recursive: true });
  writeFileSync(log, "");
  write(bin, "git", `#!/bin/sh
printf '%s\\n' "$*" >> ${quoteShell(log)}
exec ${quoteShell(realGit)} "$@"
`);
  chmodSync(join(bin, "git"), 0o755);
  setEnv("PATH", `${bin}${delimiter}${process.env.PATH}`);
  return () => readFileSync(log, "utf8").split("\n").filter(Boolean);
}

function fixture() {
  const directory = mkdtempSync(join(import.meta.dir, ".workspace-sensor-hardening-"));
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

function createSignedCommit(
  root: string,
  subject: string,
  signatureKind: "openpgp" | "ssh" | "x509" = "openpgp",
): string {
  git(root, "add", "--all");
  const tree = git(root, "write-tree");
  let parent = "";
  try {
    parent = git(root, "rev-parse", "HEAD");
  } catch {
    parent = "";
  }
  const [beginLine, endLine] = signatureKind === "ssh"
    ? ["-----BEGIN SSH SIGNATURE-----", "-----END SSH SIGNATURE-----"]
    : signatureKind === "x509"
      ? ["-----BEGIN SIGNED MESSAGE-----", "-----END SIGNED MESSAGE-----"]
      : ["-----BEGIN PGP SIGNATURE-----", "-----END PGP SIGNATURE-----"];
  const rawCommit = [
    `tree ${tree}`,
    ...(parent ? [`parent ${parent}`] : []),
    "author Synthetic Fixture <fixture@example.test> 1700000000 +0000",
    "committer Synthetic Fixture <fixture@example.test> 1700000000 +0000",
    `gpgsig ${beginLine}`,
    " synthetic-signature-payload",
    ` ${endLine}`,
    "",
    subject,
    "",
  ].join("\n");
  const oid = execFileSync(realGit, ["hash-object", "-t", "commit", "-w", "--stdin"], {
    cwd: root,
    input: rawCommit,
    encoding: "utf8",
    stdio: ["pipe", "pipe", "pipe"],
  }).trim();
  git(root, "update-ref", "HEAD", oid);
  return oid;
}

function createMarkerHelper(directory: string, name: string): { marker: string; command: string } {
  const marker = join(directory, `${name}.marker`);
  const command = join(directory, `${name}.sh`);
  write(directory, `${name}.sh`, `#!/bin/sh
: > ${quoteShell(marker)}
exit 0
`);
  chmodSync(command, 0o755);
  return { marker, command };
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
  return { session: session!, events, errors, stop };
}

async function waitFor<T>(read: () => T | undefined): Promise<T> {
  const deadline = Date.now() + 2000;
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

describe("WorkspaceSensorAdapter hardening", () => {
  test.each([
    ["gpg.program", "gpg.program", "openpgp"],
    ["gpg.openpgp.program", "gpg.openpgp.program", "openpgp"],
    ["gpg.ssh.program", "gpg.ssh.program", "ssh"],
    ["gpg.x509.program", "gpg.x509.program", "x509"],
  ] as const)(
    "blocks %s with log.showSignature=true across readHistory, commit transitions, and stash inspection",
    async (_label, configKey, signatureKind) => {
      const { directory, root } = fixture();
      write(root, "tracked.ts", "initial\n");
      createSignedCommit(root, "Initial signed commit", signatureKind);

      // Create a stash so stash inspection code paths are also exercised.
      write(root, "tracked.ts", "stashed synthetic wip\n");
      git(root, "stash", "push");
      git(root, "stash", "apply");

      const { marker, command } = createMarkerHelper(directory, "gpg-helper");
      git(root, "config", "log.showSignature", "true");
      git(root, "config", configKey, command);

      const calls = recordGit(directory);
      const adapter = adapterFor(root, { debounceMs: 25, reconcileIntervalMs: 40 });
      const [session] = await adapter.discoverSessions();

      // 1. readHistory() falls back cleanly without running git or the helper.
      expect(await adapter.readHistory(session!)).toEqual([]);
      expect(existsSync(marker)).toBe(false);
      expect(calls()).toEqual([]);

      // 2. watch() falls back cleanly across file edits, signed commit transitions, and stash operations.
      const { events, errors } = await start(adapter);
      write(root, "tracked.ts", "modified for signed commit\n");
      const edit = await waitFor(() => findChange(events, "tracked.ts", "modify"));
      expect(edit.diffPatch).toBeUndefined();
      expect(edit.context).toEqual({});

      // Transition HEAD to a new signed commit so watch() exercises its commit milestone path.
      createSignedCommit(root, "Second signed commit", signatureKind);
      write(root, "second.ts", "after signed commit\n");
      const created = await waitFor(() => findChange(events, "second.ts", "create"));
      expect(created.diffPatch).toBeUndefined();

      // Mutate stash stack during watch() as well.
      write(root, "tracked.ts", "another stash change\n");
      git(root, "stash", "push");
      git(root, "stash", "pop");
      await delay(120);

      expect(existsSync(marker)).toBe(false);
      expect(calls()).toEqual([]);
      expect(errors).toEqual([]);
    },
  );

  test("passes defense-in-depth flags for log.showSignature, --no-show-signature, --no-notes, --no-ext-diff, and --no-textconv", async () => {
    const { directory, root } = fixture();
    write(root, "tracked.ts", "initial\n");
    createSignedCommit(root, "Initial signed commit", "openpgp");
    write(root, "tracked.ts", "pre-existing synthetic wip\n");
    git(root, "stash", "push");
    git(root, "stash", "apply");

    // Enable log.showSignature without a custom gpg.program so safeGitConfig allows git.
    git(root, "config", "log.showSignature", "true");

    const calls = recordGit(directory);
    const adapter = adapterFor(root, { debounceMs: 25, reconcileIntervalMs: 40 });
    const { events, errors } = await start(adapter);

    // Clean tracked.ts so watch() inspects the pre-existing stash via gitStashTouchedPaths().
    git(root, "restore", "--", "tracked.ts");
    await waitFor(() => findChange(events, "tracked.ts", "modify"));
    await waitFor(() => calls().find((line) => line.includes(" stash show ")));

    // Transition HEAD to a new signed commit to exercise git log in watch().
    write(root, "next.ts", "new file\n");
    createSignedCommit(root, "Next signed milestone", "openpgp");
    const milestone = await waitFor(() =>
      events.find((event) => event.kind === "tool_call" && event.summary.includes("Next signed milestone")),
    );
    expect(milestone.toolName).toBe("git");

    const recorded = calls();
    expect(recorded.length).toBeGreaterThan(0);
    for (const line of recorded) {
      expect(line).toContain("-c log.showSignature=false");
    }

    const logCalls = recorded.filter((line) => line.includes(" log -1 "));
    expect(logCalls.length).toBeGreaterThan(0);
    for (const line of logCalls) {
      expect(line).toContain("--no-show-signature");
      expect(line).toContain("--no-notes");
    }

    const stashShowCalls = recorded.filter((line) => line.includes(" stash show "));
    expect(stashShowCalls.length).toBeGreaterThan(0);
    for (const line of stashShowCalls) {
      expect(line).toContain("--no-ext-diff");
      expect(line).toContain("--no-textconv");
    }

    const stashDiffCalls = recorded.filter((line) => line.includes(" diff ") && line.includes("^1"));
    expect(stashDiffCalls.length).toBeGreaterThan(0);
    for (const line of stashDiffCalls) {
      expect(line).toContain("--no-ext-diff");
      expect(line).toContain("--no-textconv");
    }

    expect(errors).toEqual([]);
  });

  test("rejects [diff] external in safeGitConfig and never executes it across readHistory, watch, or stash inspection", async () => {
    const { directory, root } = fixture();
    write(root, "tracked.ts", "before\n");
    commit(root);
    write(root, "tracked.ts", "pre-existing dirty\n");
    git(root, "stash", "push");
    git(root, "stash", "apply");

    const { marker, command } = createMarkerHelper(directory, "diff-external");
    git(root, "config", "diff.external", command);

    const calls = recordGit(directory);
    const adapter = adapterFor(root, { debounceMs: 25, reconcileIntervalMs: 40 });
    const [session] = await adapter.discoverSessions();

    expect(await adapter.readHistory(session!)).toEqual([]);
    expect(existsSync(marker)).toBe(false);
    expect(calls()).toEqual([]);

    const { events, errors } = await start(adapter);
    write(root, "tracked.ts", "after edit\n");
    const changed = await waitFor(() => findChange(events, "tracked.ts", "modify"));
    expect(changed.diffPatch).toBeUndefined();
    expect(changed.context).toEqual({});

    git(root, "restore", "--", "tracked.ts");
    await delay(120);

    expect(existsSync(marker)).toBe(false);
    expect(calls()).toEqual([]);
    expect(errors).toEqual([]);
  });

  test("allows benign [gpg] format = ssh without gpg*.program and preserves diffs and git milestones", async () => {
    const { root } = fixture();
    git(root, "config", "gpg.format", "ssh");
    write(root, "tracked.ts", "before\n");
    commit(root);

    const adapter = adapterFor(root, { debounceMs: 25, reconcileIntervalMs: 40 });
    const [session] = await adapter.discoverSessions();

    write(root, "tracked.ts", "history edit\n");
    const history = await adapter.readHistory(session!);
    const histChange = findChange(history, "tracked.ts", "modify");
    expect(histChange?.context).toEqual({ branch: "main" });
    expect(histChange?.diffPatch).toContain("+history edit\n");

    git(root, "restore", "--", "tracked.ts");
    const { events, errors } = await start(adapter);

    write(root, "tracked.ts", "live edit\n");
    const modified = await waitFor(() => findChange(events, "tracked.ts", "modify"));
    expect(modified.context).toEqual({ branch: "main" });
    expect(modified.diffPatch).toContain("+live edit\n");

    git(root, "switch", "-qc", "feature");
    const branchEvent = await waitFor(() =>
      events.find((event) => event.kind === "tool_call" && event.summary === "Switched branch to feature"),
    );
    expect(branchEvent).toMatchObject({ toolName: "git", context: { branch: "feature" } });

    commit(root, "Benign gpg format commit");
    const sha = git(root, "rev-parse", "--short", "HEAD");
    const commitEvent = await waitFor(() =>
      events.find((event) => event.kind === "tool_call" && event.summary === `Commit ${sha}: Benign gpg format commit`),
    );
    expect(commitEvent).toMatchObject({ toolName: "git", context: { branch: "feature" } });
    expect(errors).toEqual([]);
  });

  test("sanitizes non-finite and non-positive numeric options to safe bounds without busy-looping", async () => {
    const { root } = fixture();
    const largeLines = Array.from({ length: 120 }, (_, i) => `line-${i}-${"x".repeat(40)}`).join("\n") + "\n";
    write(root, "large.ts", "initial\n");
    commit(root);
    write(root, "large.ts", largeLines);

    const intervalDelays: (number | undefined)[] = [];
    const origSetInterval = globalThis.setInterval;
    const intervalSpy = spyOn(globalThis, "setInterval").mockImplementation(((
      fn: (...args: unknown[]) => void,
      ms?: number,
      ...args: unknown[]
    ) => {
      intervalDelays.push(ms);
      return origSetInterval(fn, ms, ...args);
    }) as typeof setInterval);
    restorers.push(() => intervalSpy.mockRestore());

    // Non-finite and negative options must fall back to defaults instead of disabling caps or busy-spinning.
    const invalidConfigs: Partial<WorkspaceSensorOptions>[] = [
      {
        debounceMs: Number.NaN,
        reconcileIntervalMs: Number.NaN,
        maxDiffLines: Number.NaN,
        maxDiffBytes: Number.NaN,
        maxDiffsPerBatch: Number.NaN,
        maxTrackedFiles: Number.NaN,
      },
      {
        debounceMs: Number.POSITIVE_INFINITY,
        reconcileIntervalMs: Number.POSITIVE_INFINITY,
        maxDiffLines: Number.POSITIVE_INFINITY,
        maxDiffBytes: Number.POSITIVE_INFINITY,
        maxDiffsPerBatch: Number.POSITIVE_INFINITY,
        maxTrackedFiles: Number.POSITIVE_INFINITY,
      },
      {
        debounceMs: Number.NEGATIVE_INFINITY,
        reconcileIntervalMs: Number.NEGATIVE_INFINITY,
        maxDiffLines: Number.NEGATIVE_INFINITY,
        maxDiffBytes: Number.NEGATIVE_INFINITY,
        maxDiffsPerBatch: Number.NEGATIVE_INFINITY,
        maxTrackedFiles: Number.NEGATIVE_INFINITY,
      },
      {
        debounceMs: -50,
        reconcileIntervalMs: -50,
        maxTrackedFiles: -5,
      },
      {
        debounceMs: 0,
        reconcileIntervalMs: 0,
        maxTrackedFiles: 0,
      },
    ];

    for (const opts of invalidConfigs) {
      intervalDelays.length = 0;
      const adapter = adapterFor(root, opts);
      const [session] = await adapter.discoverSessions();

      // maxTrackedFiles must fall back to 5000 (not 0/negative) so files are still tracked.
      const history = await adapter.readHistory(session!);
      const changed = findChange(history, "large.ts", "modify");
      expect(changed).toBeDefined();
      expect(changed?.diffPatch).toBeDefined();
      // maxDiffLines (default 80) and maxDiffBytes (default 4096) must still cap the large diff.
      expect(changed!.diffPatch!.trimEnd().split("\n").length).toBeLessThanOrEqual(80);
      expect(Buffer.byteLength(changed!.diffPatch!)).toBeLessThanOrEqual(4096);

      const { errors, stop } = await start(adapter);
      expect(intervalDelays).toEqual([2500]);
      stop();
      expect(errors).toEqual([]);
    }

    // Small positive reconcileIntervalMs clamps at 10ms, while 25ms and huge values stay safely bounded.
    intervalDelays.length = 0;
    const tinyStop = (await start(adapterFor(root, { reconcileIntervalMs: 1 }))).stop;
    expect(intervalDelays).toEqual([10]);
    tinyStop();

    intervalDelays.length = 0;
    const smallStop = (await start(adapterFor(root, { reconcileIntervalMs: 25 }))).stop;
    expect(intervalDelays).toEqual([25]);
    smallStop();

    intervalDelays.length = 0;
    const hugeStop = (await start(adapterFor(root, { debounceMs: 1e20, reconcileIntervalMs: 1e20 }))).stop;
    expect(intervalDelays).toEqual([2_147_483_647]);
    hugeStop();

    // Verify debounceMs sanitization directly when filesystem events schedule a debounced flush.
    const timeoutDelays: (number | undefined)[] = [];
    const origSetTimeout = globalThis.setTimeout;
    const timeoutSpy = spyOn(globalThis, "setTimeout").mockImplementation(((
      fn: (...args: unknown[]) => void,
      ms?: number,
      ...args: unknown[]
    ) => {
      timeoutDelays.push(ms);
      return origSetTimeout(fn, ms, ...args);
    }) as typeof setTimeout);
    restorers.push(() => timeoutSpy.mockRestore());

    for (const [input, expected] of [
      [Number.NaN, 250],
      [Number.POSITIVE_INFINITY, 250],
      [-25, 250],
      [0, 0],
      [1e20, 2_147_483_647],
    ] as const) {
      timeoutDelays.length = 0;
      const { stop } = await start(adapterFor(root, { debounceMs: input, reconcileIntervalMs: 10_000 }));
      write(root, "debounce-probe.ts", `probe-${String(input)}\n`);
      await waitFor(() => (timeoutDelays.includes(expected) ? true : undefined));
      expect(timeoutDelays).toContain(expected);
      stop();
    }

    // Zero and finite negative maxDiffLines / maxDiffBytes clamp to 0 (omit patch text, keep diffSummary).
    for (const opts of [
      { maxDiffLines: 0, maxDiffBytes: 0 },
      { maxDiffLines: -10 },
      { maxDiffBytes: -100 },
    ] as Partial<WorkspaceSensorOptions>[]) {
      const clampedAdapter = adapterFor(root, opts);
      const [clampedSession] = await clampedAdapter.discoverSessions();
      const clampedHistory = await clampedAdapter.readHistory(clampedSession!);
      const clampedChanged = findChange(clampedHistory, "large.ts", "modify");
      expect(clampedChanged?.diffSummary).toBe("+120 / -1");
      expect(clampedChanged?.diffPatch).toBeUndefined();
    }
  });

  test("clamps finite negative and zero maxDiffsPerBatch/diff limits to 0 on watch while falling back for non-finite values", async () => {
    const { directory, root } = fixture();
    write(root, "tracked.ts", "initial\n");
    commit(root);

    const calls = recordGit(directory);

    for (const maxDiffsPerBatch of [-5, -1, 0]) {
      const beforeDiffCalls = calls().filter((line) => line.includes(" diff --no-ext-diff ")).length;
      const { events, errors, stop } = await start(adapterFor(root, {
        debounceMs: 25,
        reconcileIntervalMs: 10_000,
        maxDiffsPerBatch,
      }));
      write(root, "tracked.ts", `clamped-batch-${maxDiffsPerBatch}\n`);
      const changed = await waitFor(() => findChange(events, "tracked.ts", "modify"));
      expect(changed.diffPatch).toBeUndefined();
      expect(changed.diffSummary).toBe("modified (batch diff cap reached)");
      expect(calls().filter((line) => line.includes(" diff --no-ext-diff ")).length).toBe(beforeDiffCalls);
      expect(errors).toEqual([]);
      stop();
      git(root, "restore", "--", "tracked.ts");
    }

    for (const opts of [{ maxDiffLines: -10 }, { maxDiffBytes: -100 }] as Partial<WorkspaceSensorOptions>[]) {
      const { events, errors, stop } = await start(adapterFor(root, {
        debounceMs: 25,
        reconcileIntervalMs: 10_000,
        ...opts,
      }));
      write(root, "tracked.ts", `clamped-limit-${JSON.stringify(opts)}\n`);
      const changed = await waitFor(() => findChange(events, "tracked.ts", "modify"));
      expect(changed.diffPatch).toBeUndefined();
      expect(changed.diffSummary).toBe("+1 / -1");
      expect(errors).toEqual([]);
      stop();
      git(root, "restore", "--", "tracked.ts");
    }

    for (const maxDiffsPerBatch of [Number.NaN, Number.POSITIVE_INFINITY, Number.NEGATIVE_INFINITY]) {
      const { events, errors, stop } = await start(adapterFor(root, {
        debounceMs: 25,
        reconcileIntervalMs: 10_000,
        maxDiffsPerBatch,
      }));
      const content = `non-finite-${String(maxDiffsPerBatch)}\n`;
      write(root, "tracked.ts", content);
      const changed = await waitFor(() => findChange(events, "tracked.ts", "modify"));
      expect(changed.diffPatch).toContain(`+${content}`);
      expect(errors).toEqual([]);
      stop();
      git(root, "restore", "--", "tracked.ts");
    }
  });

  test("stops with SourceLostError without emitting milestone or diff if pinned root is replaced while gitState or diff is pending", async () => {
    // Case 1: root directory replaced while gitState() is pending during flush.
    {
      const { directory, root } = fixture();
      write(root, "tracked.ts", "v1\n");
      commit(root);

      const adapter = adapterFor(root, { debounceMs: 20, reconcileIntervalMs: 10_000 });
      const { events, errors, stop } = await start(adapter);

      const originalGitState = (
        adapter as unknown as { gitState: (...args: unknown[]) => Promise<{ branch?: string; head?: string }> }
      ).gitState.bind(adapter);
      let swappedDuringGitState = false;
      const gitStateSpy = spyOn(
        adapter as unknown as { gitState: (...args: unknown[]) => Promise<{ branch?: string; head?: string }> },
        "gitState",
      ).mockImplementation(async (...args: unknown[]) => {
        const result = await originalGitState(...args);
        if (!swappedDuringGitState) {
          swappedDuringGitState = true;
          renameSync(root, join(directory, "repo-old"));
          mkdirSync(root, { recursive: true });
        }
        // Return a different branch to ensure even a milestone would have fired without revalidation.
        return { ...result, branch: "switched-branch" };
      });
      restorers.push(() => gitStateSpy.mockRestore());

      write(root, "tracked.ts", "v2\n");
      const err = await waitFor(() => errors[0]);
      expect(err).toBeInstanceOf(SourceLostError);
      await delay(60);
      expect(events).toEqual([]);
      expect(errors).toHaveLength(1);
      stop();
    }

    // Case 2: root directory replaced while diff() is pending during flush.
    {
      const { directory, root } = fixture();
      write(root, "tracked.ts", "v1\n");
      commit(root);

      const adapter = adapterFor(root, { debounceMs: 20, reconcileIntervalMs: 10_000 });
      const { events, errors, stop } = await start(adapter);

      const originalDiff = (
        adapter as unknown as { diff: (...args: unknown[]) => Promise<Record<string, unknown>> }
      ).diff.bind(adapter);
      let swappedDuringDiff = false;
      const diffSpy = spyOn(
        adapter as unknown as { diff: (...args: unknown[]) => Promise<Record<string, unknown>> },
        "diff",
      ).mockImplementation(async (...args: unknown[]) => {
        const result = await originalDiff(...args);
        if (!swappedDuringDiff) {
          swappedDuringDiff = true;
          renameSync(root, join(directory, "repo-old"));
          mkdirSync(root, { recursive: true });
        }
        return result;
      });
      restorers.push(() => diffSpy.mockRestore());

      write(root, "tracked.ts", "v2\n");
      const err = await waitFor(() => errors[0]);
      expect(err).toBeInstanceOf(SourceLostError);
      await delay(60);
      expect(events).toEqual([]);
      expect(errors).toHaveLength(1);
      stop();
    }
  });
});
