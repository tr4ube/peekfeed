import { execFile } from "node:child_process";
import { createHash, randomUUID } from "node:crypto";
import {
  closeSync, constants, fstatSync, lstatSync, openSync, readdirSync, readSync,
  realpathSync, statSync, watch as watchFs,
} from "node:fs";
import type { BigIntStats, FSWatcher, Stats } from "node:fs";
import { basename, dirname, join, relative, resolve, sep } from "node:path";
import { promisify } from "node:util";
import type { EventContext, RawAgentEvent, RawFileChangeEvent } from "../core/model.ts";
import { PathSourceBlocklist } from "../security/blocklist.ts";
import type { BlocklistOptions } from "../security/blocklist.ts";
import { SourceLostError } from "./jsonl-tailer.ts";
import type { PublisherAdapter, SessionDescriptor } from "./types.ts";

export interface WorkspaceSensorOptions {
  workspaceDir: string;
  /** Optional uncanonicalized/configured workspace path (e.g. symlink) that must keep resolving to the pinned root. */
  configuredWorkspaceDir?: string;
  /** Optional pinned 64-bit device id of the workspace root directory. */
  expectedRootDev?: bigint;
  /** Optional pinned 64-bit inode id of the workspace root directory. */
  expectedRootIno?: bigint;
  debounceMs?: number;
  reconcileIntervalMs?: number;
  includePaths?: boolean;
  includeDiffs?: boolean;
  maxDiffLines?: number;
  maxDiffBytes?: number;
  maxDiffsPerBatch?: number;
  maxTrackedFiles?: number;
  blocklist?: BlocklistOptions;
}

const EXCLUDED_NAMES = new Set([
  ".git", ".peekfeed", "node_modules", "dist", "build", ".next", ".nuxt", ".turbo",
  ".cache", "coverage", ".venv", "venv", "__pycache__", "target", ".idea", ".vscode",
]);
const LOCKFILES = new Set([
  "package-lock.json", "yarn.lock", "pnpm-lock.yaml", "bun.lock", "bun.lockb",
  "cargo.lock", "poetry.lock", "gemfile.lock", "go.sum",
]);
const PRE_EXISTING_DIRTY_SUMMARY = "modified (pre-existing dirty file; patch omitted)";
const MAX_DIRTY_HASH_BYTES = 256 * 1024;

const MAX_TIMER_MS = 2_147_483_647;

const execGit = promisify(execFile);
const GIT_OPTIONS = [
  "--no-pager", "--no-optional-locks",
  "-c", "core.fsmonitor=false", "-c", "core.hooksPath=/dev/null",
  "-c", "diff.external=", "-c", "core.autocrlf=false",
  "-c", "log.showSignature=false",
];

function sanitizeNonNegativeInt(
  value: number | undefined,
  fallback: number,
  max = Number.MAX_SAFE_INTEGER,
): number {
  if (typeof value !== "number" || !Number.isFinite(value) || value < 0) return fallback;
  return Math.min(max, Math.floor(value));
}

function clampNonNegativeInt(
  value: number | undefined,
  fallback: number,
  max = Number.MAX_SAFE_INTEGER,
): number {
  if (typeof value !== "number" || !Number.isFinite(value)) return fallback;
  return Math.min(max, Math.max(0, Math.floor(value)));
}

function sanitizePositiveInt(
  value: number | undefined,
  fallback: number,
  min = 1,
  max = Number.MAX_SAFE_INTEGER,
): number {
  if (typeof value !== "number" || !Number.isFinite(value) || value <= 0) return fallback;
  return Math.min(max, Math.max(min, Math.floor(value)));
}

type ChangeType = Exclude<RawFileChangeEvent["changeType"], "rename">;
type Changes = Map<string, ChangeType>;
type Snapshot = Map<string, Pick<Stats, "mtimeMs" | "size">>;
type GitState = { branch?: string; head?: string };
type GitRepository = { top: string; gitDir: string; prefix: string };
// `stable` omits the git directory root, whose mtime changes on every commit or
// index lock, so it can be compared across flushes to detect stash changes.
type StashState = { entries: string[]; fingerprint: string; stable: string };

function canonicalDirectory(path: string): string {
  const root = realpathSync(path);
  if (!lstatSync(root).isDirectory()) throw new Error("Workspace path must be a directory");
  return root;
}

function statPath(path: string): Stats | undefined {
  try {
    return lstatSync(path, { throwIfNoEntry: false });
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code === "ENOTDIR") return undefined;
    throw error;
  }
}

function readRegularFile(path: string, limit: number, expected: Stats): Buffer {
  const fd = openSync(path, constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK);
  try {
    const stat = fstatSync(fd);
    if (!stat.isFile() || stat.dev !== expected.dev || stat.ino !== expected.ino ||
        stat.size > limit) throw new Error("Invalid file");
    const buffer = Buffer.alloc(stat.size + 1);
    let length = 0;
    while (length < buffer.length) {
      const read = readSync(fd, buffer, length, buffer.length - length, null);
      if (!read) break;
      length += read;
    }
    const after = fstatSync(fd);
    if (length !== stat.size || stat.mtimeMs !== after.mtimeMs || stat.ctimeMs !== after.ctimeMs) {
      throw new Error("File changed while reading");
    }
    return buffer.subarray(0, length);
  } finally {
    closeSync(fd);
  }
}

function readGitMetadata(path: string, limit: number): string {
  const stat = lstatSync(path);
  if (!stat.isFile()) throw new Error("Git metadata must be a regular file");
  return new TextDecoder("utf-8", { fatal: true, ignoreBOM: true }).decode(readRegularFile(path, limit, stat));
}

function gitDirectoryFromFile(path: string, prefix: string): string {
  const contents = readGitMetadata(path, 4096).replace(/\r?\n$/, "");
  const target = contents.slice(prefix.length);
  if (!contents.startsWith(prefix) || !target || target !== target.trim() || /[\r\n\0]/.test(target)) {
    throw new Error("Invalid Git directory pointer");
  }
  return canonicalDirectory(resolve(dirname(path), target));
}

function gitCommonDirectory(repo: GitRepository): string {
  const commonPath = join(repo.gitDir, "commondir");
  return statPath(commonPath) ? gitDirectoryFromFile(commonPath, "") : repo.gitDir;
}

function stashFingerprint(repo: GitRepository): { full: string; stable: string } | undefined {
  try {
    const commonDir = gitCommonDirectory(repo);
    // This fingerprint only covers the files backend.
    if (statPath(join(commonDir, "reftable"))) return undefined;
    const fingerprint = [commonDir];
    const stable = [commonDir];
    for (const [path, file] of [
      ["", false], ["refs", false], ["refs/stash", true],
      ["logs", false], ["logs/refs", false], ["logs/refs/stash", true],
    ] as const) {
      const stat = lstatSync(join(commonDir, path), { bigint: true, throwIfNoEntry: false });
      if (stat && !(file ? stat.isFile() : stat.isDirectory())) return undefined;
      // Directory changes can reveal a push and pop, but both can happen
      // within one timestamp tick and leave the same fingerprint.
      const entry = stat ? `${stat.dev}:${stat.ino}:${stat.size}:${stat.mtimeNs}:${stat.ctimeNs}` : "";
      fingerprint.push(entry);
      if (path !== "") stable.push(entry);
    }
    return { full: JSON.stringify(fingerprint), stable: JSON.stringify(stable) };
  } catch {
    return undefined;
  }
}

function safeGitConfig(path: string): boolean {
  let section = "";
  for (const line of readGitMetadata(path, 256 * 1024).split(/\r?\n/)) {
    if (/^[ \t]*(?:[#;]|$)/.test(line)) continue;
    // Only accept config syntax we can inspect unambiguously. Continuations and
    // compound lines fall back to filesystem monitoring.
    if (/[\0\r]|\\$/.test(line)) return false;
    const header = /^[ \t]*\[([a-z0-9-]+)(?:\.[a-z0-9.-]+|[ \t]+"(?:[^"\\]|\\["\\])*")?\][ \t]*(?:[#;].*)?$/i.exec(line);
    if (header) {
      section = header[1]!.toLowerCase();
      if (section === "include" || section === "includeif") return false;
      continue;
    }
    const variable = /^[ \t]*([a-z][a-z0-9-]*)[ \t]*(?:=(.*)|[#;].*|$)/i.exec(line);
    if (!section || !variable) return false;
    const key = variable[1]!.toLowerCase();
    if ((section === "filter" && ["clean", "process", "smudge"].includes(key)) ||
        (section === "core" && key === "fsmonitor") ||
        (section === "diff" && ["command", "textconv", "external"].includes(key)) ||
        (section === "gpg" && key === "program") ||
        (section === "extensions" && key === "partialclone") ||
        (section === "remote" && key === "promisor")) {
      return false;
    }
  }
  return true;
}

export class WorkspaceSensorAdapter implements PublisherAdapter {
  readonly kind = "custom" as const;
  private readonly configuredRoot: string;
  private readonly expectedRootDev?: bigint;
  private readonly expectedRootIno?: bigint;
  private readonly root: string;
  private readonly blocklist: PathSourceBlocklist;
  private readonly debounceMs: number;
  private readonly reconcileIntervalMs: number;
  private readonly includePaths: boolean;
  private readonly includeDiffs: boolean;
  private readonly maxDiffLines: number;
  private readonly maxDiffBytes: number;
  private readonly maxDiffsPerBatch: number;
  private readonly maxTrackedFiles: number;

  constructor(options: WorkspaceSensorOptions) {
    this.configuredRoot = resolve(options.configuredWorkspaceDir ?? options.workspaceDir);
    this.expectedRootDev = options.expectedRootDev;
    this.expectedRootIno = options.expectedRootIno;
    this.root = canonicalDirectory(options.workspaceDir);
    this.blocklist = new PathSourceBlocklist(options.blocklist);
    this.debounceMs = sanitizeNonNegativeInt(options.debounceMs, 250, MAX_TIMER_MS);
    this.reconcileIntervalMs = sanitizePositiveInt(options.reconcileIntervalMs, 2500, 10, MAX_TIMER_MS);
    this.includePaths = options.includePaths ?? true;
    this.includeDiffs = this.includePaths && (options.includeDiffs ?? true);
    this.maxDiffLines = clampNonNegativeInt(options.maxDiffLines, 80);
    this.maxDiffBytes = clampNonNegativeInt(options.maxDiffBytes, 4096);
    this.maxDiffsPerBatch = clampNonNegativeInt(options.maxDiffsPerBatch, 8);
    this.maxTrackedFiles = sanitizePositiveInt(options.maxTrackedFiles, 5000, 1);
  }

  static descriptorForWorkspace(workspaceDir: string, title?: string): SessionDescriptor {
    const root = canonicalDirectory(workspaceDir);
    return {
      kind: "custom",
      sessionId: createHash("sha256").update(root).digest("hex"),
      title: title ?? basename(root),
      cwd: root,
      sourceLocation: root,
    };
  }

  async discoverSessions(): Promise<SessionDescriptor[]> {
    return [WorkspaceSensorAdapter.descriptorForWorkspace(this.root)];
  }

  private isEligiblePath(path: string): boolean {
    const parts = path.split("/");
    let prefix = "";
    for (const [index, part] of parts.entries()) {
      prefix = prefix ? `${prefix}/${part}` : part;
      const name = part.toLowerCase();
      if (!part || part === "." || part === ".." || name === ".git" || name === ".peekfeed" ||
          (index < parts.length - 1 && EXCLUDED_NAMES.has(name)) ||
          /^\.env[^.]/i.test(part) || this.blocklist.isBlockedPath(prefix)) {
        return false;
      }
    }
    return true;
  }

  // undefined is a missing path. null means a path that must be ignored even as a deletion.
  private eligibleStat(path: string): Stats | undefined | null {
    if (!this.isEligiblePath(path)) return null;
    const parts = path.split("/");
    let absolute = this.root;
    for (const part of parts.slice(0, -1)) {
      absolute = join(absolute, part);
      const stat = statPath(absolute);
      if (!stat) return undefined;
      if (!stat.isDirectory() || statPath(join(absolute, ".git"))) return null;
    }
    const target = join(absolute, parts[parts.length - 1]!);
    const stat = statPath(target);
    if (!stat || stat.isFile() ||
        (stat.isDirectory() && !EXCLUDED_NAMES.has(basename(path).toLowerCase()) && !statPath(join(target, ".git")))) {
      return stat;
    }
    return null;
  }

  private scan(previous: Snapshot = new Map()): { files: Snapshot; changes: Changes } {
    const files: Snapshot = new Map();
    const changes: Changes = new Map();
    if (!statPath(this.root)?.isDirectory()) return { files, changes };

    // Keep tracking existing files when new arrivals would push the workspace over the cap.
    for (const [path, before] of previous) {
      const after = this.eligibleStat(path);
      if (after === undefined || after?.isDirectory()) changes.set(path, "delete");
      if (!after?.isFile()) continue;
      files.set(path, after);
      if (before.mtimeMs !== after.mtimeMs || before.size !== after.size) {
        changes.set(path, "modify");
      }
    }

    const directories = [""];
    while (directories.length && files.size < this.maxTrackedFiles) {
      const relative = directories.pop()!;
      const absolute = join(this.root, relative);
      // Recheck queued directories in case they were removed or replaced during this scan.
      if (relative && !this.eligibleStat(relative)?.isDirectory()) {
        continue;
      }
      let names: string[];
      try {
        names = readdirSync(absolute);
      } catch (error) {
        const code = (error as NodeJS.ErrnoException).code;
        if (code === "ENOENT" || code === "ENOTDIR") continue;
        throw error;
      }
      for (const name of names) {
        const path = relative ? `${relative}/${name}` : name;
        if (files.has(path) || !this.isEligiblePath(path)) continue;
        const stat = statPath(join(absolute, name));
        if (stat?.isDirectory() && !EXCLUDED_NAMES.has(name.toLowerCase())) directories.push(path);
        if (!stat?.isFile()) continue;
        files.set(path, stat);
        changes.set(path, "create");
        if (files.size >= this.maxTrackedFiles) break;
      }
    }
    return { files, changes };
  }

  private gitRepository(): GitRepository | undefined {
    if (!this.includePaths) return undefined;
    try {
      if (!statPath(this.root)?.isDirectory()) return undefined;
      let top = this.root;
      while (true) {
        const path = join(top, ".git");
        const entry = statPath(path);
        if (entry) {
          const gitDir = entry.isDirectory() ? path : gitDirectoryFromFile(path, "gitdir: ");
          const prefix = relative(top, this.root).split(sep).join("/");
          return { top, gitDir, prefix: prefix ? `${prefix}/` : "" };
        }
        const parent = dirname(top);
        if (parent === top) return undefined;
        top = parent;
      }
    } catch {
      return undefined;
    }
  }

  private async git(repo: GitRepository, args: string[], signal?: AbortSignal): Promise<string | undefined> {
    try {
      if (signal?.aborted) return undefined;
      // Linked worktrees inherit the common config and may add a per-worktree config.
      const commonDir = gitCommonDirectory(repo);
      if (!statPath(join(repo.gitDir, "HEAD"))?.isFile() ||
          !statPath(join(commonDir, "objects"))?.isDirectory()) return undefined;
      if (!safeGitConfig(join(commonDir, "config"))) return undefined;
      const localConfig = join(repo.gitDir, "config");
      if (commonDir !== repo.gitDir && statPath(localConfig) && !safeGitConfig(localConfig)) return undefined;
      const worktreeConfig = join(repo.gitDir, "config.worktree");
      if (statPath(worktreeConfig) && !safeGitConfig(worktreeConfig)) return undefined;

      const env = Object.fromEntries(Object.entries(process.env).filter(([key]) => !/^GIT_/i.test(key)));
      const { stdout } = await execGit("git", [
        ...GIT_OPTIONS, `--git-dir=${repo.gitDir}`, `--work-tree=${repo.top}`, ...args,
      ], {
        cwd: this.root,
        encoding: "utf8",
        signal,
        timeout: 1500,
        maxBuffer: 256 * 1024,
        env: {
          ...env,
          GIT_CONFIG_NOSYSTEM: "1",
          GIT_CONFIG_GLOBAL: "/dev/null",
          GIT_TERMINAL_PROMPT: "0",
          GIT_LITERAL_PATHSPECS: "1",
          GIT_NO_LAZY_FETCH: "1",
        },
      });
      return stdout;
    } catch {
      return undefined;
    }
  }

  private async gitBranch(repo: GitRepository, signal?: AbortSignal): Promise<string | undefined> {
    return (await this.git(repo, ["rev-parse", "--abbrev-ref", "HEAD"], signal))?.trim() ||
      (await this.git(repo, ["symbolic-ref", "--quiet", "--short", "HEAD"], signal))?.trim();
  }

  private async gitState(repo: GitRepository, signal: AbortSignal): Promise<GitState> {
    const branch = await this.gitBranch(repo, signal);
    const head = (await this.git(repo, ["rev-parse", "--short", "HEAD"], signal))?.trim();
    return { branch, head };
  }

  private async gitStatus(repo: GitRepository, signal?: AbortSignal): Promise<Map<string, string> | undefined> {
    const status = await this.git(repo, [
      "status", "--porcelain=v1", "-z", "--untracked-files=all", "--no-renames", "--ignore-submodules=all",
    ], signal);
    if (status === undefined || status.includes("\ufffd")) return undefined;
    const paths = new Map<string, string>();
    for (const entry of status.split("\0")) {
      const path = entry.slice(3);
      if (path.startsWith(repo.prefix) && path.length > repo.prefix.length) {
        paths.set(path.slice(repo.prefix.length), entry.slice(0, 2));
      }
    }
    return paths;
  }

  private async gitStashState(repo: GitRepository, signal: AbortSignal): Promise<StashState | undefined> {
    const before = stashFingerprint(repo);
    if (before === undefined) return undefined;
    const output = await this.git(repo, [
      "stash", "list", "--format=%H", "--no-patch", "--no-show-signature", "--no-notes",
    ], signal);
    if (output === undefined || before.full !== stashFingerprint(repo)?.full) return undefined;
    const entries = output.trim().split("\n").filter(Boolean);
    if (entries.some((entry) => !/^(?:[a-f0-9]{40}|[a-f0-9]{64})$/.test(entry))) return undefined;
    return {
      entries,
      fingerprint: JSON.stringify([before.full, entries]),
      stable: JSON.stringify([before.stable, entries]),
    };
  }

  // Workspace-relative paths a stash commit touches (worktree, index and
  // untracked parts). undefined means inspection failed: callers fail closed.
  // --no-relative keeps output repo-root-relative even when diff.relative=true
  // is configured and the workspace is a subdirectory of the repository.
  private async gitStashTouchedPaths(
    repo: GitRepository, oid: string, signal: AbortSignal,
  ): Promise<Set<string> | undefined> {
    const outputs = [
      await this.git(repo, [
        "stash", "show", "--include-untracked", "--no-ext-diff", "--no-textconv", "--name-only", "-z", "--no-relative", oid,
      ], signal),
      await this.git(repo, [
        "diff", "--no-ext-diff", "--no-textconv", "--no-relative", "--name-only", "-z", `${oid}^1`, `${oid}^2`,
      ], signal),
    ];
    const paths = new Set<string>();
    for (const output of outputs) {
      if (output === undefined || output.includes("\ufffd")) return undefined;
      for (const path of output.split("\0")) {
        if (path.startsWith(repo.prefix) && path.length > repo.prefix.length) paths.add(path.slice(repo.prefix.length));
      }
    }
    return paths;
  }

  private canDiff(path: string): boolean {
    if (!this.includeDiffs || LOCKFILES.has(basename(path).toLowerCase())) return false;
    const stat = this.eligibleStat(path);
    return stat !== null && !stat?.isDirectory();
  }

  private contentHash(path: string): string | null | undefined {
    try {
      const stat = this.eligibleStat(path);
      if (stat === undefined) return null;
      if (!stat?.isFile()) return undefined;
      const contents = readRegularFile(join(this.root, path), MAX_DIRTY_HASH_BYTES, stat);
      return createHash("sha256").update(contents).digest("hex");
    } catch {
      return undefined;
    }
  }

  private async diff(
    repo: GitRepository, path: string, signal?: AbortSignal,
  ): Promise<Pick<RawFileChangeEvent, "diffSummary" | "diffPatch">> {
    // Literal pathspecs prevent Git from treating glob characters or a leading colon as syntax.
    const output = await this.git(repo, [
      "diff", "--no-ext-diff", "--unified=3", "--no-textconv", "--no-renames",
      "--no-color", "--ignore-submodules=all", "--", path,
    ], signal);
    if (!output || output.includes("\0") ||
        /^(?:Binary files .* differ|GIT binary patch|(?:old mode|new mode|new file mode|deleted file mode) 120000)$/m.test(output)) {
      return {};
    }

    let added = 0;
    let removed = 0;
    let inHunk = false;
    let patchBytes = 0;
    const patch: string[] = [];
    const lines = output.match(/[^\n]*\n|[^\n]+$/g) ?? [];
    for (const line of lines) {
      if (line.startsWith("@@ ")) inHunk = true;
      if (inHunk && line.startsWith("+")) added++;
      if (inHunk && line.startsWith("-")) removed++;
      const lineBytes = Buffer.byteLength(line);
      if (patch.length < this.maxDiffLines && patchBytes + lineBytes <= this.maxDiffBytes) {
        patch.push(line);
        patchBytes += lineBytes;
      } else {
        // Keep counting the full patch, while retaining only a contiguous prefix.
        patchBytes = Infinity;
      }
    }
    return {
      diffSummary: `+${added} / -${removed}`,
      ...(patch.length ? { diffPatch: patch.join("") } : {}),
    };
  }

  private activityEvent(changes: Changes): RawAgentEvent {
    const counts = { modify: 0, create: 0, delete: 0 };
    for (const change of changes.values()) counts[change]++;
    const labels = [
      counts.modify && `${counts.modify} modified`,
      counts.create && `${counts.create} created`,
      counts.delete && `${counts.delete} deleted`,
    ].filter(Boolean);
    return {
      id: randomUUID(),
      ts: Date.now(),
      kind: "tool_call",
      toolName: "workspace_activity",
      summary: `Workspace updated (${labels.join(", ")})`,
      context: {},
    };
  }

  private fileEvent(
    filePath: string, changeType: ChangeType, context: EventContext,
    diff: Pick<RawFileChangeEvent, "diffSummary" | "diffPatch">,
  ): RawFileChangeEvent {
    return { id: randomUUID(), ts: Date.now(), kind: "file_change", filePath, changeType, ...diff, context };
  }

  async readHistory(_session: SessionDescriptor): Promise<RawAgentEvent[]> {
    // Filesystem metadata has no historical baseline for categorizing changes.
    const repo = this.gitRepository();
    if (!repo) return [];
    const status = await this.gitStatus(repo);
    if (!status?.size) return [];
    const branch = await this.gitBranch(repo);
    const context = branch ? { branch } : {};

    const events: RawAgentEvent[] = [];
    for (const [path, xy] of status) {
      if (events.length >= this.maxTrackedFiles) break;
      const stat = this.eligibleStat(path);
      if (stat === null || stat?.isDirectory() || (!stat && !xy.includes("D"))) continue;
      const changeType = !stat ? "delete" : xy === "??" || xy.includes("A") ? "create" : "modify";
      events.push(this.fileEvent(path, changeType, context, this.canDiff(path) ? await this.diff(repo, path) : {}));
    }
    return events;
  }

  async watch(
    _session: SessionDescriptor,
    onEvent: (event: RawAgentEvent) => void,
    onError?: (error: Error) => void,
  ): Promise<() => void> {
    let pinnedRootStat: BigIntStats;
    try {
      const configuredReal = realpathSync.native(this.configuredRoot);
      const currentReal = realpathSync.native(this.root);
      const currentLstat = lstatSync(this.root, { bigint: true });
      const currentStat = statSync(currentReal, { bigint: true });
      if (
        configuredReal !== this.root ||
        currentReal !== this.root ||
        currentLstat.isSymbolicLink() ||
        !currentLstat.isDirectory() ||
        !currentStat.isDirectory() ||
        currentLstat.dev !== currentStat.dev ||
        currentLstat.ino !== currentStat.ino ||
        (this.expectedRootDev !== undefined && currentStat.dev !== this.expectedRootDev) ||
        (this.expectedRootIno !== undefined && currentStat.ino !== this.expectedRootIno) ||
        realpathSync.native(this.configuredRoot) !== this.root
      ) {
        throw new SourceLostError("Workspace directory identity changed before live watch started");
      }
      pinnedRootStat = currentStat;
    } catch (error) {
      if (error instanceof SourceLostError) throw error;
      throw new SourceLostError("Workspace directory is no longer accessible");
    }

    const rootMatchesPin = (): boolean => {
      try {
        const configuredReal = realpathSync.native(this.configuredRoot);
        if (configuredReal !== this.root) return false;
        const currentReal = realpathSync.native(this.root);
        if (currentReal !== this.root) return false;
        const currentLstat = lstatSync(this.root, { bigint: true });
        if (currentLstat.isSymbolicLink() || !currentLstat.isDirectory()) return false;
        const currentStat = statSync(currentReal, { bigint: true });
        return (
          currentStat.isDirectory() &&
          currentLstat.dev === currentStat.dev &&
          currentLstat.ino === currentStat.ino &&
          currentStat.dev === pinnedRootStat.dev &&
          currentStat.ino === pinnedRootStat.ino &&
          realpathSync.native(this.configuredRoot) === this.root
        );
      } catch {
        return false;
      }
    };

    const controller = new AbortController();
    const { signal } = controller;
    const repo = this.gitRepository();
    const diffBaselineRepo = repo && this.includeDiffs ? repo : undefined;
    const initialStashes = diffBaselineRepo && await this.gitStashState(diffBaselineRepo, signal);
    let files = this.scan().files;
    const initialStatus = diffBaselineRepo && initialStashes && await this.gitStatus(diffBaselineRepo, signal);
    const preExistingDirtyPaths = new Set(initialStatus?.keys());
    const preExistingDirtyHashes = new Map<string, string | null>();
    for (const path of preExistingDirtyPaths) {
      if (LOCKFILES.has(basename(path).toLowerCase())) continue;
      const hash = this.contentHash(path);
      if (hash !== undefined) preExistingDirtyHashes.set(path, hash);
    }
    const baselineStashes = diffBaselineRepo && initialStatus && await this.gitStashState(diffBaselineRepo, signal);
    const verifiedStatus = diffBaselineRepo && baselineStashes && baselineStashes.fingerprint === initialStashes?.fingerprint
      ? await this.gitStatus(diffBaselineRepo, signal)
      : undefined;
    // A push may hide dirty paths from the initial status. Without a reliable
    // baseline, keep the entire watch in metadata-only mode.
    const hasDiffBaseline = diffBaselineRepo && initialStatus && verifiedStatus && baselineStashes &&
      verifiedStatus.size === initialStatus.size &&
      [...verifiedStatus].every(([path, status]) => initialStatus.get(path) === status) &&
      baselineStashes.fingerprint === (await this.gitStashState(diffBaselineRepo, signal))?.fingerprint;
    if (hasDiffBaseline) {
      for (const [path, hash] of preExistingDirtyHashes) {
        if (hash !== this.contentHash(path)) preExistingDirtyHashes.delete(path);
      }
    }
    const initialStashIds = new Set(initialStashes?.entries);
    const stashTouched = new Map<string, Set<string> | null>();
    // True only if every stash inspected cleanly and none touches the path.
    const stashesLeavePathAlone = async (repo: GitRepository, entries: string[], paths: string[]): Promise<boolean> => {
      for (const oid of entries) {
        if (!stashTouched.has(oid)) stashTouched.set(oid, (await this.gitStashTouchedPaths(repo, oid, signal)) ?? null);
        const touched = stashTouched.get(oid);
        if (!touched || paths.some((path) => touched.has(path))) return false;
      }
      return true;
    };
    let lastStashState = baselineStashes || undefined;
    const protectRestoredContent = (path: string): boolean => {
      const baselineHash = preExistingDirtyHashes.get(path);
      if (baselineHash === undefined) return false;
      const hash = this.contentHash(path);
      if (hash !== undefined && hash !== baselineHash) return false;
      preExistingDirtyPaths.add(path);
      return true;
    };
    let git = repo ? await this.gitState(repo, signal) : {};
    let stopped = false;
    let flushing = false;
    let flushAgain = false;
    let pending: ReturnType<typeof setTimeout> | undefined;
    let watcher: FSWatcher | undefined;
    let interval: ReturnType<typeof setInterval> | undefined;

    const stopWatch = () => {
      if (stopped) return;
      stopped = true;
      controller.abort();
      clearTimeout(pending);
      pending = undefined;
      if (interval !== undefined) {
        clearInterval(interval);
        interval = undefined;
      }
      watcher?.close();
      watcher = undefined;
    };

    const ensureRootPinned = (): boolean => {
      if (stopped) return false;
      if (!rootMatchesPin()) {
        stopWatch();
        onError?.(new SourceLostError("Workspace directory identity changed during live watch"));
        return false;
      }
      return true;
    };

    const emitEvent = (event: RawAgentEvent): boolean => {
      if (!ensureRootPinned()) return false;
      onEvent(event);
      return !stopped;
    };

    const flush = async () => {
      clearTimeout(pending);
      pending = undefined;
      if (stopped) return;
      if (flushing) {
        flushAgain = true;
        return;
      }
      flushing = true;
      try {
        if (!ensureRootPinned()) return;
        const next = this.scan(files);
        if (!ensureRootPinned()) return;
        files = next.files;
        if (!this.includePaths) {
          if (next.changes.size) emitEvent(this.activityEvent(next.changes));
          return;
        }

        const currentRepo = this.gitRepository();
        const sameRepo = repo && currentRepo?.gitDir === repo.gitDir && currentRepo.top === repo.top ? repo : undefined;
        const nextGit = sameRepo ? await this.gitState(sameRepo, signal) : {};
        if (!ensureRootPinned()) return;
        const context = nextGit.branch ? { branch: nextGit.branch } : {};
        let milestone: string | undefined;
        if (git.branch && nextGit.branch && git.branch !== nextGit.branch) {
          milestone = `Switched branch to ${nextGit.branch}`;
        } else if (sameRepo && nextGit.head && git.head !== nextGit.head) {
          const subject = (await this.git(sameRepo, [
            "log", "-1", "--format=%s", "--no-show-signature", "--no-notes", nextGit.head, "--",
          ], signal))?.trim();
          if (!ensureRootPinned()) return;
          milestone = `Commit ${nextGit.head}${subject ? `: ${subject}` : ""}`;
        }

        let diffRepo = hasDiffBaseline && (nextGit.branch || nextGit.head) ? sameRepo : undefined;
        const cleanHashes = new Map<string, string | null>();
        let stashChanged = false;
        if (diffRepo && (preExistingDirtyHashes.size || preExistingDirtyPaths.size)) {
          // Check on every flush, even after a path was released: a pop plus a
          // live edit inside one debounce window looks like an ordinary edit.
          const currentStashState = await this.gitStashState(diffRepo, signal);
          if (!ensureRootPinned()) return;
          stashChanged = !currentStashState || !lastStashState ||
            currentStashState.stable !== lastStashState.stable;
          if (stashChanged) {
            for (const path of preExistingDirtyHashes.keys()) preExistingDirtyPaths.add(path);
          }
          if (currentStashState) lastStashState = currentStashState;
          else diffRepo = undefined;
        }
        if (diffRepo && preExistingDirtyPaths.size) {
          // Only release a clean path after a stable status check with no new
          // stash that could still restore its pre-existing contents.
          const beforeStatus = await this.gitStashState(diffRepo, signal);
          if (!ensureRootPinned()) return;
          const status = await this.gitStatus(diffRepo, signal);
          if (!ensureRootPinned()) return;
          if (status) {
            let cleanPaths = [...preExistingDirtyPaths].filter((path) =>
              !status.has(path) && preExistingDirtyHashes.has(path)
            );
            // A stash that still holds a path's pre-existing content can be
            // re-applied (even without touching refs/stash), so keep it protected.
            if (cleanPaths.length && beforeStatus?.entries.every((entry) => initialStashIds.has(entry))) {
              const releasable: string[] = [];
              for (const path of cleanPaths) {
                if (await stashesLeavePathAlone(diffRepo, beforeStatus.entries, [path])) releasable.push(path);
                if (!ensureRootPinned()) return;
              }
              cleanPaths = releasable;
            }
            if (cleanPaths.length && !stashChanged && beforeStatus?.entries.every((entry) => initialStashIds.has(entry)) &&
                beforeStatus.fingerprint === (await this.gitStashState(diffRepo, signal))?.fingerprint) {
              if (!ensureRootPinned()) return;
              // A stash round trip can leave identical metadata. Check the
              // worktree and index again before releasing any clean path.
              const hashes = new Map(cleanPaths.map((path) => [path, this.contentHash(path)]));
              const cleanAfterStash = await this.gitStatus(diffRepo, signal);
              if (!ensureRootPinned()) return;
              const stashAfterCheck = await this.gitStashState(diffRepo, signal);
              if (!ensureRootPinned()) return;
              const headAfterCheck = (await this.git(diffRepo, ["rev-parse", "--short", "HEAD"], signal))?.trim();
              if (!ensureRootPinned()) return;
              if (cleanAfterStash && beforeStatus.fingerprint === stashAfterCheck?.fingerprint &&
                  nextGit.head === headAfterCheck) {
                for (const [path, hash] of hashes) {
                  if (!cleanAfterStash.has(path) && hash !== undefined && hash === this.contentHash(path)) {
                    cleanHashes.set(path, hash);
                  }
                }
              }
            }
            if (!ensureRootPinned()) return;
          } else {
            diffRepo = undefined;
          }
        }
        if (nextGit.branch || nextGit.head) git = nextGit;
        if (milestone) {
          if (!emitEvent({
            id: randomUUID(),
            ts: Date.now(),
            kind: "tool_call",
            toolName: "git",
            summary: milestone,
            context,
          })) {
            return;
          }
        }
        const diffQueue: [string, ChangeType][] = [];
        for (const [path, changeType] of next.changes) {
          if (!ensureRootPinned()) return;
          let diff: Pick<RawFileChangeEvent, "diffSummary" | "diffPatch"> = {};
          if (preExistingDirtyPaths.has(path) || (diffRepo && protectRestoredContent(path))) {
            diff = { diffSummary: PRE_EXISTING_DIRTY_SUMMARY };
          } else if (diffRepo && this.canDiff(path)) {
            if (diffQueue.length < this.maxDiffsPerBatch) {
              diffQueue.push([path, changeType]);
              continue;
            }
            diff = { diffSummary: "modified (batch diff cap reached)" };
          }
          if (!emitEvent(this.fileEvent(path, changeType, context, diff))) return;
        }
        if (!diffRepo) return;
        for (const [path, changeType] of diffQueue) {
          if (!ensureRootPinned()) return;
          let diff = !protectRestoredContent(path) && this.canDiff(path)
            ? await this.diff(diffRepo, path, signal)
            : {};
          if (!ensureRootPinned()) return;
          if (preExistingDirtyHashes.size) {
            // A stash change while the diff ran may have mixed restored WIP into it.
            const afterDiff = await this.gitStashState(diffRepo, signal);
            if (!ensureRootPinned()) return;
            if (!afterDiff || !lastStashState || afterDiff.stable !== lastStashState.stable) {
              for (const hashed of preExistingDirtyHashes.keys()) preExistingDirtyPaths.add(hashed);
              // A stash change or read failure mid-diff invalidates release candidates.
              cleanHashes.clear();
              if (afterDiff) lastStashState = afterDiff;
              diff = { diffSummary: PRE_EXISTING_DIRTY_SUMMARY };
            }
          }
          if (!emitEvent(this.fileEvent(path, changeType, context, preExistingDirtyPaths.has(path) || protectRestoredContent(path)
            ? { diffSummary: PRE_EXISTING_DIRTY_SUMMARY }
            : diff))) {
            return;
          }
        }
        // Keep release candidates protected through this batch.
        for (const [path, hash] of cleanHashes) {
          if (hash === this.contentHash(path)) preExistingDirtyPaths.delete(path);
        }
      } catch (error) {
        if (!stopped) onError?.(error as Error);
      } finally {
        flushing = false;
        if (flushAgain && !stopped) {
          flushAgain = false;
          void flush();
        }
      }
    };

    try {
      watcher = watchFs(this.root, { recursive: true }, (_event, filename) => {
        // Recursive watches can report excluded paths. Use eligible notifications only as scan hints.
        if (stopped) return;
        try {
          if (filename && this.eligibleStat(filename.split(sep).join("/")) === null) return;
        } catch {
          // Let reconciliation retry and report persistent filesystem errors.
          return;
        }
        clearTimeout(pending);
        pending = setTimeout(flush, this.debounceMs);
      });
      watcher.on("error", () => {
        watcher?.close();
        watcher = undefined;
        // Reconciliation remains active on filesystems that cannot sustain a recursive watch.
      });
    } catch {
      // Recursive watching is optional on some platforms and filesystems.
    }

    if (!rootMatchesPin()) {
      stopWatch();
      throw new SourceLostError("Workspace directory identity changed during live watch startup");
    }

    interval = setInterval(flush, this.reconcileIntervalMs);
    return stopWatch;
  }
}
