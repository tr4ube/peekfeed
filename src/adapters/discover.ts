import { createHash } from "node:crypto";
import {
  closeSync, constants, fstatSync, lstatSync, opendirSync, openSync, readSync, realpathSync,
  type Dir, type Stats,
} from "node:fs";
import { homedir } from "node:os";
import { basename, dirname, isAbsolute, join, resolve, sep } from "node:path";
import { AntigravityTranscriptAdapter } from "./antigravity.ts";
import type { DirectoryConsentSnapshot, DirectoryConsentStore } from "./consents.ts";
import { canonicalizePath, isWithin } from "./drift-guard.ts";
import { GenericJsonlAdapter } from "./generic.ts";
import type { SessionDescriptor } from "./types.ts";

export type DiscoveredAgentKind = "claude" | "codex" | "antigravity" | "generic";

export interface DiscoveredSession {
  id: string;
  agent: DiscoveredAgentKind;
  sessionId: string;
  title: string;
  updatedAt: number;
  matchesWorkspace: boolean;
  branch?: string;
  workspaceHint?: string;
  /** Canonical workspace root verified from session metadata (never sent to guests). */
  resolvedWorkspaceDir?: string;
  resolvable?: boolean;
  dev?: number;
  ino?: number;
  wsDev?: number;
  wsIno?: number;
  sourceLocation: string;
}

export interface DiscoverSessionsOptions {
  workspaceDir?: string;
  homeDir?: string;
  claudeProjectsDir?: string;
  codexSessionsDir?: string;
  /** Explicit Antigravity root. When a consent store is supplied, this limits scanning to that grant. */
  antigravityBrainDir?: string;
  consentStore?: DirectoryConsentStore;
  genericDirs?: string[];
  includeDefaultAgentDirs?: boolean;
  limit?: number;
  /** Optional predicate applied before bounded result collection so ineligible sessions do not evict eligible ones. */
  sessionFilter?: (session: DiscoveredSession) => boolean;
}

export interface DiscoverSessionsResult {
  sessions: DiscoveredSession[];
  truncated: boolean;
}

export interface AnalyzeDiscoveredSessionsOptions {
  truncated?: boolean;
}

export interface PickBestWorkspaceSessionOptions {
  truncated?: boolean;
}

export interface DiscoveryAnalysis {
  sessions: DiscoveredSession[];
  ambiguous: boolean;
  ambiguousIds: string[];
  focusId: string | null;
  truncated: boolean;
}

// Read up to 64 KiB so large Codex `session_meta` lines (> 4 KiB) are not dropped.
const METADATA_BYTES = 64 * 1024;
const ANTIGRAVITY_METADATA_BYTES = 1024 * 1024;
const DEFAULT_DISCOVER_LIMIT = 30;
const DEFAULT_AMBIGUITY_WINDOW_MS = 5 * 60 * 1000;
const MAX_SCANNED_ENTRIES = 4096;
const MAX_CANDIDATE_POOL_CAP = 512;
const MAX_METADATA_READS_CAP = 256;
const MAX_UNBOUNDED_METADATA_READS = 4096;
const MAX_CONSENT_ROOTS = 64;
const MAX_GENERIC_ROOTS = 64;

const EMPTY_CONSENT_SNAPSHOT: DirectoryConsentSnapshot = {
  grants: [],
  hasValidConsent: () => false,
};

const TRUNCATED_DISCOVERY_RESULTS = new WeakSet<readonly DiscoveredSession[]>();
const UNREADABLE_IO_ERROR_CODES = new Set([
  "EIO",
  "EACCES",
  "EPERM",
  "EMFILE",
  "ENFILE",
  "EBUSY",
  "EAGAIN",
  "ESTALE",
  "ENOMEM",
]);
const NON_IO_PATH_ERROR_CODES = new Set([
  "ENOENT",
  "ENOTDIR",
  "ELOOP",
  "ENAMETOOLONG",
  "EINVAL",
  "ERR_INVALID_ARG_VALUE",
]);

class IndeterminateDiscoveryIoError extends Error {
  constructor(message: string, options?: { cause?: unknown }) {
    super(message, options);
    this.name = "IndeterminateDiscoveryIoError";
  }
}

function isUnreadableCandidateIoError(error: unknown): boolean {
  if (error instanceof IndeterminateDiscoveryIoError) return true;
  const code = (error as NodeJS.ErrnoException | undefined)?.code;
  return typeof code === "string" && UNREADABLE_IO_ERROR_CODES.has(code);
}

function safeConsentSnapshot(store?: DirectoryConsentStore): DirectoryConsentSnapshot {
  if (!store) return EMPTY_CONSENT_SNAPSHOT;
  try {
    return store.snapshot();
  } catch {
    return EMPTY_CONSENT_SNAPSHOT;
  }
}

function safeRefreshConsentSnapshot(
  store: DirectoryConsentStore,
  current?: DirectoryConsentSnapshot,
): DirectoryConsentSnapshot {
  try {
    return store.refreshSnapshot(current);
  } catch {
    return EMPTY_CONSENT_SNAPSHOT;
  }
}

function normalizeLimit(limit: number | undefined): number {
  if (limit === undefined || typeof limit !== "number" || Number.isNaN(limit)) {
    return DEFAULT_DISCOVER_LIMIT;
  }
  if (limit === Number.POSITIVE_INFINITY) return Number.POSITIVE_INFINITY;
  return Math.max(0, Math.floor(limit));
}

function normalizeWindowMs(windowMs: number): number {
  if (typeof windowMs !== "number" || Number.isNaN(windowMs)) {
    return DEFAULT_AMBIGUITY_WINDOW_MS;
  }
  if (windowMs === Number.POSITIVE_INFINITY) return Number.POSITIVE_INFINITY;
  return Math.max(0, windowMs);
}

interface VerifiedPath {
  path: string;
  stat: Stats;
}

interface DiscoveryCandidate {
  agent: DiscoveredAgentKind;
  rootPath: string;
  sourceLocation: string;
  mtimeMs: number;
  descriptor: SessionDescriptor;
  workspaceLocalGeneric?: boolean;
  consentDir?: string;
}

class BoundedCandidatePool {
  private readonly items = new Map<string, DiscoveryCandidate>();
  private readonly cap: number;
  private evicted = false;

  constructor(cap: number) {
    this.cap = cap;
  }

  add(candidate: DiscoveryCandidate): void {
    const key = `${candidate.agent}:${candidate.sourceLocation}`;
    const existing = this.items.get(key);
    if (existing) {
      if (candidate.workspaceLocalGeneric || !existing.workspaceLocalGeneric) {
        this.items.set(key, candidate);
      }
      return;
    }
    this.items.set(key, candidate);
    if (this.items.size >= this.cap * 2) {
      this.compact();
    }
  }

  has(agent: DiscoveredAgentKind, sourceLocation: string): boolean {
    return this.items.has(`${agent}:${sourceLocation}`);
  }

  wasTruncated(): boolean {
    return this.evicted;
  }

  toSortedArray(): DiscoveryCandidate[] {
    const sorted = [...this.items.values()].sort((a, b) => b.mtimeMs - a.mtimeMs);
    if (sorted.length > this.cap) {
      sorted.length = this.cap;
      this.evicted = true;
    }
    return sorted;
  }

  private compact(): void {
    const top = this.toSortedArray();
    this.items.clear();
    for (const item of top) {
      this.items.set(`${item.agent}:${item.sourceLocation}`, item);
    }
  }
}

class BoundedSessionCollector {
  private readonly matching: DiscoveredSession[] = [];
  private readonly nonMatching: DiscoveredSession[] = [];
  private readonly limit: number;
  private omitted = false;

  constructor(limit: number) {
    this.limit = limit;
  }

  private maxNonMatching(): number {
    if (!Number.isFinite(this.limit)) return Number.POSITIVE_INFINITY;
    return Math.max(0, this.limit - this.matching.length);
  }

  private insertSorted(target: DiscoveredSession[], session: DiscoveredSession, cap: number): boolean {
    const existingIndex = target.findIndex((item) => item.id === session.id);
    if (existingIndex !== -1) {
      target.splice(existingIndex, 1);
    }
    let idx = target.length;
    while (idx > 0 && target[idx - 1]!.updatedAt < session.updatedAt) {
      idx--;
    }
    if (idx < cap) {
      target.splice(idx, 0, session);
      if (target.length > cap) {
        target.length = cap;
        return true;
      }
      return false;
    }
    return true;
  }

  add(session: DiscoveredSession): void {
    if (this.limit <= 0) {
      this.omitted = true;
      return;
    }

    const matchingIdx = this.matching.findIndex((item) => item.id === session.id);
    if (matchingIdx !== -1) {
      if (!session.matchesWorkspace) return;
      if (this.insertSorted(this.matching, session, this.limit)) {
        this.omitted = true;
      }
      return;
    }

    const nonMatchingIdx = this.nonMatching.findIndex((item) => item.id === session.id);
    if (session.matchesWorkspace) {
      if (nonMatchingIdx !== -1) {
        this.nonMatching.splice(nonMatchingIdx, 1);
      }
      if (this.insertSorted(this.matching, session, this.limit)) {
        this.omitted = true;
      }
      const allowedNonMatching = this.maxNonMatching();
      if (this.nonMatching.length > allowedNonMatching) {
        this.nonMatching.length = allowedNonMatching;
        this.omitted = true;
      }
      return;
    }

    const allowedNonMatching = this.maxNonMatching();
    if (allowedNonMatching <= 0) {
      this.omitted = true;
      return;
    }
    if (nonMatchingIdx !== -1) {
      if (this.insertSorted(this.nonMatching, session, allowedNonMatching)) {
        this.omitted = true;
      }
      return;
    }
    if (
      this.nonMatching.length >= allowedNonMatching &&
      session.updatedAt <= this.nonMatching[allowedNonMatching - 1]!.updatedAt
    ) {
      this.omitted = true;
      return;
    }
    if (this.insertSorted(this.nonMatching, session, allowedNonMatching)) {
      this.omitted = true;
    }
  }

  wasTruncated(): boolean {
    return this.omitted;
  }

  canStopForMtime(candidateMtimeMs: number): boolean {
    if (!Number.isFinite(this.limit) || this.matching.length < this.limit) return false;
    return candidateMtimeMs <= this.matching[this.limit - 1]!.updatedAt;
  }

  canAcceptNonMatchingMtime(candidateMtimeMs: number): boolean {
    const allowed = this.maxNonMatching();
    if (allowed <= 0) return false;
    if (!Number.isFinite(allowed) || this.nonMatching.length < allowed) return true;
    return candidateMtimeMs > this.nonMatching[allowed - 1]!.updatedAt;
  }

  results(): DiscoveredSession[] {
    return [...this.matching, ...this.nonMatching];
  }
}

function withVerifiedSource<T>(
  path: string,
  useSource: (source: VerifiedPath, fd: number) => T,
  suppliedPath = path,
): T {
  const stat = lstatSync(suppliedPath);
  if (stat.isSymbolicLink()) throw new Error("Source path must not be a symlink");
  if (!stat.isFile()) throw new Error("Source path must be a regular file");
  if (realpathSync.native(suppliedPath) !== path) throw new Error("Source path must not pass through a symlink");
  const fd = openSync(path, constants.O_RDONLY | constants.O_NONBLOCK | constants.O_NOFOLLOW);
  try {
    const opened = fstatSync(fd);
    if (!opened.isFile() || opened.dev !== stat.dev || opened.ino !== stat.ino ||
        realpathSync.native(path) !== path) {
      throw new Error("Source file changed during verification");
    }
    return useSource({ path, stat: opened }, fd);
  } finally {
    closeSync(fd);
  }
}

function readWindowExact(
  fd: number,
  buffer: Buffer,
  targetBytes: number,
  offset: number,
): number {
  let totalRead = 0;
  while (totalRead < targetBytes) {
    let bytesRead: number;
    try {
      bytesRead = readSync(fd, buffer, totalRead, targetBytes - totalRead, offset + totalRead);
    } catch (error) {
      if ((error as NodeJS.ErrnoException | undefined)?.code === "EINTR") continue;
      throw new IndeterminateDiscoveryIoError("Failed reading discovery metadata window", { cause: error });
    }
    if (bytesRead <= 0) {
      throw new IndeterminateDiscoveryIoError(
        `Unexpected EOF while reading discovery metadata window (${totalRead}/${targetBytes} bytes at offset ${offset})`,
      );
    }
    totalRead += bytesRead;
  }
  return totalRead;
}

function metadataForFile(
  fd: number,
  size: number,
  agent: "claude" | "codex",
): { cwd?: string; branch?: string } {
  const targetBytes = Math.min(size, METADATA_BYTES);
  if (targetBytes <= 0) return {};
  const buffer = Buffer.alloc(targetBytes);
  const bytesRead = readWindowExact(fd, buffer, targetBytes, 0);
  const lines = buffer.toString("utf8", 0, bytesRead).split("\n");
  if (bytesRead < size) lines.pop();

  let cwd: string | undefined;
  let branch: string | undefined;
  for (const line of lines) {
    try {
      const record = JSON.parse(line);
      if (agent === "codex" && record?.type !== "session_meta") continue;
      const metadata = agent === "codex" ? record?.payload : record;
      const path = [metadata?.cwd, metadata?.projectPath].find(
        (value): value is string => typeof value === "string" && isAbsolute(value),
      );
      const gitBranch = agent === "codex" ? metadata?.git?.branch : metadata?.gitBranch;
      if (path !== undefined) cwd ??= path;
      if (typeof gitBranch === "string" && gitBranch) branch ??= gitBranch;
      if (cwd && branch) break;
    } catch {
      // Skip malformed lines.
    }
  }
  return { cwd, branch };
}

function canonicalDirectory(path: string): VerifiedPath | undefined {
  try {
    const canonical = realpathSync.native(path);
    const stat = lstatSync(canonical);
    if (stat.isDirectory()) return { path: canonical, stat };
  } catch (error) {
    if (isMissingOrNotDir(error)) {
      return undefined;
    }
    if (isUnreadableCandidateIoError(error)) {
      throw error;
    }
    const code = (error as NodeJS.ErrnoException | undefined)?.code;
    if (typeof code !== "string" || !NON_IO_PATH_ERROR_CODES.has(code)) {
      throw new IndeterminateDiscoveryIoError(`Failed resolving directory ${path}`, { cause: error });
    }
    // Benign invalid or circular paths resolve as absent.
  }
}

function safeLstatOptional(target: string): Stats | undefined {
  try {
    return lstatSync(target);
  } catch (error) {
    if (isMissingOrNotDir(error)) return undefined;
    if (isUnreadableCandidateIoError(error)) throw error;
    const code = (error as NodeJS.ErrnoException | undefined)?.code;
    if (typeof code === "string" && NON_IO_PATH_ERROR_CODES.has(code)) {
      return undefined;
    }
    throw new IndeterminateDiscoveryIoError(`Failed inspecting path ${target}`, { cause: error });
  }
}

function findProjectRoot(path: string, home: string): string | undefined {
  let dir = safeLstatOptional(path)?.isDirectory() ? path : dirname(path);
  while (dir !== home && dirname(dir) !== dir) {
    const git = safeLstatOptional(join(dir, ".git"));
    if (git?.isDirectory() || git?.isFile()) return dir;
    dir = dirname(dir);
  }
}

function absoluteToolPath(value: unknown): string | undefined {
  if (typeof value !== "string") return undefined;
  if (value.startsWith('"') && value.endsWith('"')) {
    try {
      value = JSON.parse(value);
    } catch {
      return undefined;
    }
  }
  if (typeof value === "string" && isAbsolute(value)) return value;
}

function metadataForAntigravity(
  fd: number,
  size: number,
  workspace: VerifiedPath | undefined,
  homeDir = homedir(),
): { root?: VerifiedPath; allPathsInWorkspace: boolean } {
  const length = Math.min(size, ANTIGRAVITY_METADATA_BYTES);
  if (length <= 0) return { allPathsInWorkspace: false };
  const start = size - length;
  const buffer = Buffer.alloc(length);
  const bytesRead = readWindowExact(fd, buffer, length, start);
  const lines = buffer.toString("utf8", 0, bytesRead).split("\n");
  // At a nonzero offset, the first line might be a fragment.
  if (start > 0) lines.shift();

  const extracted = new Set<string>();
  for (const line of lines) {
    try {
      const record = JSON.parse(line);
      if (record?.type !== "PLANNER_RESPONSE" || !Array.isArray(record.tool_calls)) continue;
      for (const call of record.tool_calls) {
        for (const value of [call?.args?.Cwd, call?.args?.cwd, call?.args?.Path]) {
          const path = absoluteToolPath(value);
          if (path !== undefined) extracted.add(path);
        }
      }
    } catch {
      // Skip malformed lines.
    }
  }
  if (extracted.size === 0) return { allPathsInWorkspace: false };

  try {
    const paths = [...extracted].map(canonicalizePath);
    const allPathsInWorkspace = workspace !== undefined && paths.length > 0 &&
      paths.every((path) => isWithin(workspace.path, path));
    const resolvedHomeDir = resolve(homeDir);
    const home = canonicalDirectory(resolvedHomeDir)?.path ?? resolvedHomeDir;
    const resolvedRoots = paths.map((path) => findProjectRoot(path, home));
    const hasSomeGitRoot = resolvedRoots.some((root) => root !== undefined);
    const hasMissingGitRoot = resolvedRoots.some((root) => root === undefined);
    // Consensus requires EVERY extracted path to agree on the same canonical Git root.
    // Mixing a Git-backed path with a non-Git path fails closed (resolvable: false).
    if (hasSomeGitRoot && hasMissingGitRoot) {
      return { allPathsInWorkspace: false };
    }
    if (hasSomeGitRoot) {
      const roots = new Set(resolvedRoots.filter((root): root is string => root !== undefined));
      if (roots.size !== 1) return { allPathsInWorkspace };
      const [root] = roots;
      return { root: root ? canonicalDirectory(root) : undefined, allPathsInWorkspace };
    }
    // No-Git fallback applies ONLY when ALL extracted paths lack a Git root and every one is contained.
    return { root: allPathsInWorkspace ? workspace : undefined, allPathsInWorkspace };
  } catch (error) {
    if (isUnreadableCandidateIoError(error)) {
      throw error;
    }
    const code = (error as NodeJS.ErrnoException | undefined)?.code;
    if (typeof code !== "string" || !NON_IO_PATH_ERROR_CODES.has(code)) {
      throw new IndeterminateDiscoveryIoError("Failed resolving Antigravity workspace paths", { cause: error });
    }
    return { allPathsInWorkspace: false };
  }
}

function matchesAntigravityWorkspace(
  workspace: VerifiedPath | undefined,
  project: VerifiedPath | undefined,
  allPathsInWorkspace: boolean,
): boolean {
  return Boolean(workspace && project && (
    isWithin(workspace.path, project.path) ||
    (allPathsInWorkspace && isWithin(project.path, workspace.path))
  ));
}

function describeSession(
  descriptor: SessionDescriptor,
  agent: DiscoveredAgentKind,
  source: VerifiedPath,
  matchesWorkspace: boolean,
  workspace?: VerifiedPath,
  branch?: string,
  workspaceHint = workspace ? basename(workspace.path) : undefined,
): DiscoveredSession {
  const id = createHash("sha256").update(`${agent}:${source.path}`).digest("hex").slice(0, 32);
  return {
    id,
    agent,
    sessionId: descriptor.sessionId,
    title: descriptor.title ?? descriptor.sessionId,
    updatedAt: source.stat.mtimeMs,
    matchesWorkspace,
    branch,
    workspaceHint,
    resolvedWorkspaceDir: workspace?.path,
    sourceLocation: source.path,
    resolvable: workspace !== undefined,
    dev: source.stat.dev,
    ino: source.stat.ino,
    wsDev: workspace?.stat.dev,
    wsIno: workspace?.stat.ino,
  };
}

function buildAgentDescriptor(
  agent: "claude" | "codex",
  filePath: string,
  mtimeMs: number,
): SessionDescriptor {
  const sessionId = basename(filePath, ".jsonl");
  return {
    kind: agent,
    sessionId,
    title: agent === "claude" ? `Claude Code (${sessionId})` : `Codex CLI (${sessionId})`,
    updatedAt: mtimeMs,
    sourceLocation: filePath,
  };
}

function buildGenericDescriptor(filePath: string, mtimeMs: number): SessionDescriptor {
  const sessionId = basename(filePath, ".jsonl");
  return {
    kind: "custom",
    sessionId,
    title: `Generic Stream (${sessionId})`,
    updatedAt: mtimeMs,
    sourceLocation: filePath,
  };
}

function buildAntigravityDescriptor(filePath: string, mtimeMs: number): SessionDescriptor {
  const logDir = dirname(filePath);
  const generatedDir = dirname(logDir);
  const nestedTranscript = basename(filePath) === "transcript.jsonl" &&
    basename(logDir) === "logs" && basename(generatedDir) === ".system_generated";
  const sessionId = nestedTranscript ? basename(dirname(generatedDir)) : basename(filePath, ".jsonl");
  return {
    kind: "custom",
    sessionId,
    title: `Antigravity (${sessionId})`,
    updatedAt: mtimeMs,
    sourceLocation: filePath,
  };
}

interface ScanBudget {
  totalRemaining: number;
  truncated: boolean;
}

function isMissingOrNotDir(error: unknown): boolean {
  const code = (error as NodeJS.ErrnoException | undefined)?.code;
  return code === "ENOENT" || code === "ENOTDIR";
}

function scanAgentDirectory(
  agent: "claude" | "codex",
  rootPath: string,
  maxDepth: number,
  sourceEntryLimit: number,
  budget: ScanBudget,
  pool: BoundedCandidatePool,
): void {
  let sourceScanned = 0;
  const walk = (dir: string, depth: number) => {
    if (sourceScanned >= sourceEntryLimit || budget.totalRemaining <= 0) {
      budget.truncated = true;
      return;
    }
    let dirHandle: Dir;
    try {
      dirHandle = opendirSync(dir);
    } catch (error) {
      if (!isMissingOrNotDir(error)) {
        budget.truncated = true;
      }
      return;
    }
    let exhaustedDir = false;
    try {
      while (sourceScanned < sourceEntryLimit && budget.totalRemaining > 0) {
        const entry = dirHandle.readSync();
        if (!entry) {
          exhaustedDir = true;
          break;
        }
        sourceScanned++;
        budget.totalRemaining--;

        if (entry.isSymbolicLink()) continue;
        const full = join(dir, entry.name);
        let stat: Stats;
        try {
          stat = lstatSync(full);
        } catch (error) {
          if (!isMissingOrNotDir(error)) {
            budget.truncated = true;
          }
          continue;
        }
        if (stat.isSymbolicLink()) continue;
        if (stat.isDirectory()) {
          if (depth < maxDepth) {
            walk(full, depth + 1);
          }
          continue;
        }
        if (!stat.isFile() || !entry.name.endsWith(".jsonl")) continue;
        if (agent === "claude" && entry.name.startsWith("agent-")) continue;
        if (!isWithin(rootPath, full)) continue;

        pool.add({
          agent,
          rootPath,
          sourceLocation: full,
          mtimeMs: stat.mtimeMs,
          descriptor: buildAgentDescriptor(agent, full, stat.mtimeMs),
        });
      }
    } catch {
      budget.truncated = true;
      return;
    } finally {
      try {
        dirHandle.closeSync();
      } catch {
        // Ignore close errors.
      }
    }
    if (!exhaustedDir) {
      budget.truncated = true;
    }
  };
  walk(rootPath, 0);
}

function scanAntigravityDirectory(
  rootPath: string,
  sourceEntryLimit: number,
  budget: ScanBudget,
  pool: BoundedCandidatePool,
): void {
  if (sourceEntryLimit <= 0 || budget.totalRemaining <= 0) {
    budget.truncated = true;
    return;
  }
  let sourceScanned = 0;
  let dirHandle: Dir;
  try {
    dirHandle = opendirSync(rootPath);
  } catch (error) {
    if (!isMissingOrNotDir(error)) {
      budget.truncated = true;
    }
    return;
  }
  let exhaustedDir = false;
  try {
    while (sourceScanned < sourceEntryLimit && budget.totalRemaining > 0) {
      const entry = dirHandle.readSync();
      if (!entry) {
        exhaustedDir = true;
        break;
      }
      sourceScanned++;
      budget.totalRemaining--;

      if (entry.isSymbolicLink()) continue;
      try {
        let filePath = join(rootPath, entry.name);
        if (entry.isDirectory()) {
          const generated = join(filePath, ".system_generated");
          const logs = join(generated, "logs");
          const generatedStat = lstatSync(generated);
          if (generatedStat.isSymbolicLink() || !generatedStat.isDirectory()) continue;
          const logsStat = lstatSync(logs);
          if (logsStat.isSymbolicLink() || !logsStat.isDirectory()) continue;
          filePath = join(logs, "transcript.jsonl");
        } else if (!entry.isFile() || !entry.name.endsWith(".jsonl")) {
          continue;
        }

        const stat = lstatSync(filePath);
        if (stat.isSymbolicLink() || !stat.isFile()) continue;
        if (!isWithin(rootPath, filePath)) continue;

        pool.add({
          agent: "antigravity",
          rootPath,
          sourceLocation: filePath,
          mtimeMs: stat.mtimeMs,
          descriptor: buildAntigravityDescriptor(filePath, stat.mtimeMs),
          consentDir: rootPath,
        });
      } catch (error) {
        if (!isMissingOrNotDir(error)) {
          budget.truncated = true;
        }
        // Skip incomplete, inaccessible, or unsafe transcript paths.
      }
    }
  } catch {
    budget.truncated = true;
    return;
  } finally {
    try {
      dirHandle.closeSync();
    } catch {
      // Ignore close errors.
    }
  }
  if (!exhaustedDir) {
    budget.truncated = true;
  }
}

function scanGenericDirectory(
  rootPath: string,
  workspaceLocal: boolean,
  sourceEntryLimit: number,
  budget: ScanBudget,
  pool: BoundedCandidatePool,
  workspaceGenericPool?: BoundedCandidatePool,
): void {
  if (sourceEntryLimit <= 0 || budget.totalRemaining <= 0) {
    budget.truncated = true;
    return;
  }
  let sourceScanned = 0;
  let dirHandle: Dir;
  try {
    dirHandle = opendirSync(rootPath);
  } catch (error) {
    if (!isMissingOrNotDir(error)) {
      budget.truncated = true;
    }
    return;
  }
  let exhaustedDir = false;
  try {
    while (sourceScanned < sourceEntryLimit && budget.totalRemaining > 0) {
      const entry = dirHandle.readSync();
      if (!entry) {
        exhaustedDir = true;
        break;
      }
      sourceScanned++;
      budget.totalRemaining--;

      if (entry.isSymbolicLink() || !entry.isFile() || !entry.name.endsWith(".jsonl")) continue;
      const filePath = join(rootPath, entry.name);
      if (!workspaceLocal && workspaceGenericPool?.has("generic", filePath)) continue;
      try {
        const stat = lstatSync(filePath);
        if (stat.isSymbolicLink() || !stat.isFile()) continue;
        if (!isWithin(rootPath, filePath)) continue;

        pool.add({
          agent: "generic",
          rootPath,
          sourceLocation: filePath,
          mtimeMs: stat.mtimeMs,
          descriptor: buildGenericDescriptor(filePath, stat.mtimeMs),
          workspaceLocalGeneric: workspaceLocal,
        });
      } catch (error) {
        if (!isMissingOrNotDir(error)) {
          budget.truncated = true;
        }
        // The entry can change after reading the directory.
      }
    }
  } catch {
    budget.truncated = true;
    return;
  } finally {
    try {
      dirHandle.closeSync();
    } catch {
      // Ignore close errors.
    }
  }
  if (!exhaustedDir) {
    budget.truncated = true;
  }
}

export function isDiscoveryTruncated(sessions: readonly DiscoveredSession[]): boolean {
  return TRUNCATED_DISCOVERY_RESULTS.has(sessions);
}

export async function discoverSessionsWithMeta(
  options: DiscoverSessionsOptions = {},
): Promise<DiscoverSessionsResult> {
  const limit = normalizeLimit(options.limit);
  if (limit <= 0) return { sessions: [], truncated: false };

  const workspaceDir = resolve(options.workspaceDir ?? process.cwd());
  const homeDir = options.homeDir !== undefined ? resolve(options.homeDir) : homedir();
  const workspaceStreamDir = join(workspaceDir, ".peekfeed");
  let rootResolutionErrored = false;
  const resolveRootDirectory = (path: string): VerifiedPath | undefined => {
    try {
      return canonicalDirectory(path);
    } catch (error) {
      if (isUnreadableCandidateIoError(error)) {
        rootResolutionErrored = true;
      }
      return undefined;
    }
  };
  const realWorkspace = resolveRootDirectory(workspaceDir);
  const useDefaults = options.includeDefaultAgentDirs ?? (
    options.claudeProjectsDir === undefined &&
    options.codexSessionsDir === undefined &&
    options.genericDirs === undefined
  );
  const claudeDir = options.claudeProjectsDir ?? (useDefaults ? join(homeDir, ".claude", "projects") : undefined);
  const codexDir = options.codexSessionsDir ?? (useDefaults ? join(homeDir, ".codex", "sessions") : undefined);

  const claudeRoot = claudeDir === undefined ? undefined : resolveRootDirectory(claudeDir);
  const codexRoot = codexDir === undefined ? undefined : resolveRootDirectory(codexDir);

  let consentSnapshot = options.consentStore ? safeConsentSnapshot(options.consentStore) : undefined;
  const antigravityRoots: VerifiedPath[] = [];
  const seenAntigravityRoots = new Set<string>();
  let consentRootsTruncated = false;

  if (options.antigravityBrainDir === undefined) {
    const grants = consentSnapshot?.grants ?? [];
    let inspectedGrants = 0;
    for (const grant of grants) {
      if (inspectedGrants >= MAX_CONSENT_ROOTS) {
        consentRootsTruncated = true;
        break;
      }
      inspectedGrants++;
      const root = resolveRootDirectory(grant.realpath);
      if (!root || seenAntigravityRoots.has(root.path)) continue;
      if (consentSnapshot && !consentSnapshot.hasValidConsent("antigravity", grant.realpath)) continue;
      seenAntigravityRoots.add(root.path);
      antigravityRoots.push(root);
    }
  } else {
    const root = resolveRootDirectory(options.antigravityBrainDir);
    if (root && (!consentSnapshot || consentSnapshot.hasValidConsent("antigravity", options.antigravityBrainDir))) {
      seenAntigravityRoots.add(root.path);
      antigravityRoots.push(root);
    }
  }

  const workspaceGenericRoot = (() => {
    const root = resolveRootDirectory(workspaceStreamDir);
    if (!root || !realWorkspace || root.path !== join(realWorkspace.path, ".peekfeed")) return undefined;
    return root;
  })();

  const extraGenericRoots: VerifiedPath[] = [];
  const seenGenericRoots = new Set<string>(workspaceGenericRoot ? [workspaceGenericRoot.path] : []);
  let extraGenericRootsTruncated = false;
  let inspectedGenericDirs = 0;
  for (const dir of new Set((options.genericDirs ?? []).map((path) => resolve(path)))) {
    if (inspectedGenericDirs >= MAX_GENERIC_ROOTS) {
      extraGenericRootsTruncated = true;
      break;
    }
    inspectedGenericDirs++;
    const root = resolveRootDirectory(dir);
    if (!root || seenGenericRoots.has(root.path)) continue;
    seenGenericRoots.add(root.path);
    extraGenericRoots.push(root);
  }

  const sourceCount =
    (workspaceGenericRoot ? 1 : 0) +
    (claudeRoot ? 1 : 0) +
    (codexRoot ? 1 : 0) +
    antigravityRoots.length +
    extraGenericRoots.length;
  if (sourceCount === 0) {
    return {
      sessions: [],
      truncated: rootResolutionErrored || consentRootsTruncated || extraGenericRootsTruncated,
    };
  }

  const isFiniteLimit = Number.isFinite(limit);
  const workspacePoolCap = isFiniteLimit
    ? Math.min(MAX_CANDIDATE_POOL_CAP, Math.max(limit * 2, 16))
    : MAX_SCANNED_ENTRIES;
  const generalPoolCap = isFiniteLimit
    ? Math.min(MAX_CANDIDATE_POOL_CAP, Math.max(limit * 8, 64))
    : MAX_SCANNED_ENTRIES;
  const maxMetadataReads = isFiniteLimit
    ? Math.min(MAX_METADATA_READS_CAP, Math.max(limit * 4, 32))
    : MAX_UNBOUNDED_METADATA_READS;

  const perSourceEntryLimit = Math.max(256, Math.floor(MAX_SCANNED_ENTRIES / sourceCount));
  const scanBudget: ScanBudget = { totalRemaining: MAX_SCANNED_ENTRIES, truncated: false };
  const workspaceGenericPool = new BoundedCandidatePool(workspacePoolCap);
  const generalPool = new BoundedCandidatePool(generalPoolCap);

  if (workspaceGenericRoot) {
    scanGenericDirectory(workspaceGenericRoot.path, true, perSourceEntryLimit, scanBudget, workspaceGenericPool);
  }
  if (claudeRoot) {
    scanAgentDirectory("claude", claudeRoot.path, 2, perSourceEntryLimit, scanBudget, generalPool);
  }
  if (codexRoot) {
    scanAgentDirectory("codex", codexRoot.path, 4, perSourceEntryLimit, scanBudget, generalPool);
  }
  for (const root of antigravityRoots) {
    if (scanBudget.totalRemaining <= 0) {
      scanBudget.truncated = true;
      break;
    }
    scanAntigravityDirectory(root.path, perSourceEntryLimit, scanBudget, generalPool);
  }
  for (const root of extraGenericRoots) {
    if (scanBudget.totalRemaining <= 0) {
      scanBudget.truncated = true;
      break;
    }
    scanGenericDirectory(
      root.path,
      false,
      perSourceEntryLimit,
      scanBudget,
      generalPool,
      workspaceGenericPool,
    );
  }

  const workspaceCandidates = workspaceGenericPool.toSortedArray();
  const generalCandidates = generalPool.toSortedArray();
  const collector = new BoundedSessionCollector(limit);
  const sessionFilter = options.sessionFilter;
  const collect = (session: DiscoveredSession): void => {
    if (sessionFilter && !sessionFilter(session)) return;
    collector.add(session);
  };
  let stoppedWithUnexaminedCandidates = false;
  let metadataBudgetExhausted = false;
  let metadataReadErrored = false;

  // Verify workspace-local generic candidates first (no file-content metadata reads required).
  for (const candidate of workspaceCandidates) {
    if (collector.canStopForMtime(candidate.mtimeMs)) {
      stoppedWithUnexaminedCandidates = true;
      break;
    }
    try {
      collect(withVerifiedSource(candidate.sourceLocation, (source) => describeSession(
        candidate.descriptor, "generic", source, true, realWorkspace,
      )));
    } catch (error) {
      if (isUnreadableCandidateIoError(error)) {
        metadataReadErrored = true;
      }
      // Ignore unsafe or disappearing sources.
    }
  }

  // Evaluate remaining candidates newest-first under a strict metadata-read work budget.
  let metadataReads = 0;
  for (const candidate of generalCandidates) {
    if (collector.canStopForMtime(candidate.mtimeMs)) {
      stoppedWithUnexaminedCandidates = true;
      break;
    }

    if (candidate.agent === "generic") {
      if (!sessionFilter && !collector.canAcceptNonMatchingMtime(candidate.mtimeMs)) {
        stoppedWithUnexaminedCandidates = true;
        continue;
      }
      try {
        collect(withVerifiedSource(candidate.sourceLocation, (source) => describeSession(
          candidate.descriptor, "generic", source, false, undefined,
        )));
      } catch (error) {
        if (isUnreadableCandidateIoError(error)) {
          metadataReadErrored = true;
        }
        // Ignore unsafe or disappearing sources.
      }
      continue;
    }

    if (metadataReads >= maxMetadataReads) {
      metadataBudgetExhausted = true;
      break;
    }
    if (candidate.agent === "antigravity" && options.consentStore && candidate.consentDir) {
      consentSnapshot = safeRefreshConsentSnapshot(options.consentStore, consentSnapshot);
      if (!consentSnapshot.hasValidConsent("antigravity", candidate.consentDir)) continue;
    }

    metadataReads++;
    try {
      if (candidate.agent === "claude" || candidate.agent === "codex") {
        collect(withVerifiedSource(candidate.sourceLocation, (source, fd) => {
          const { cwd, branch } = metadataForFile(fd, source.stat.size, candidate.agent as "claude" | "codex");
          const realCwd = cwd ? canonicalDirectory(cwd) : undefined;
          const matchesWorkspace = Boolean(realWorkspace && realCwd && isWithin(realWorkspace.path, realCwd.path));
          const workspaceHint = realCwd ? basename(realCwd.path) : cwd ? basename(cwd) : undefined;
          return describeSession(
            candidate.descriptor,
            candidate.agent,
            source,
            matchesWorkspace,
            realCwd,
            branch,
            workspaceHint,
          );
        }));
      } else {
        collect(withVerifiedSource(candidate.sourceLocation, (source, fd) => {
          const { root: project, allPathsInWorkspace } = metadataForAntigravity(
            fd,
            source.stat.size,
            realWorkspace,
            homeDir,
          );
          const matchesWorkspace = matchesAntigravityWorkspace(realWorkspace, project, allPathsInWorkspace);
          return describeSession(candidate.descriptor, "antigravity", source, matchesWorkspace, project);
        }));
      }
    } catch (error) {
      if (isUnreadableCandidateIoError(error)) {
        metadataReadErrored = true;
      }
      // Ignore unsafe or unreadable sources.
    }
  }

  const truncated =
    rootResolutionErrored ||
    consentRootsTruncated ||
    extraGenericRootsTruncated ||
    scanBudget.truncated ||
    workspaceGenericPool.wasTruncated() ||
    generalPool.wasTruncated() ||
    metadataBudgetExhausted ||
    metadataReadErrored ||
    stoppedWithUnexaminedCandidates ||
    collector.wasTruncated();

  return {
    sessions: collector.results(),
    truncated,
  };
}

export async function discoverSessions(options: DiscoverSessionsOptions = {}): Promise<DiscoveredSession[]> {
  const result = await discoverSessionsWithMeta(options);
  if (result.truncated) {
    TRUNCATED_DISCOVERY_RESULTS.add(result.sessions);
  }
  return result.sessions;
}

export function pickBestWorkspaceSession(
  sessions: readonly DiscoveredSession[],
  options?: PickBestWorkspaceSessionOptions,
): DiscoveredSession | undefined {
  const truncated = options?.truncated ?? isDiscoveryTruncated(sessions);
  if (truncated) return undefined;
  let best: DiscoveredSession | undefined;
  for (const session of sessions) {
    if (session.matchesWorkspace && session.resolvable !== false && (!best || session.updatedAt > best.updatedAt)) {
      best = session;
    }
  }
  return best;
}

export function analyzeDiscoveredSessions(
  sessions: readonly DiscoveredSession[],
  windowMs = DEFAULT_AMBIGUITY_WINDOW_MS,
  options?: AnalyzeDiscoveredSessionsOptions,
): DiscoveryAnalysis {
  const normalizedWindowMs = normalizeWindowMs(windowMs);
  const truncated = options?.truncated ?? isDiscoveryTruncated(sessions);
  const candidates = sessions
    .filter((session) => session.matchesWorkspace && session.resolvable !== false)
    .sort((a, b) => b.updatedAt - a.updatedAt);
  const top = candidates[0];
  const recent = top ? candidates.filter((session) => session.updatedAt >= top.updatedAt - normalizedWindowMs) : [];
  const ambiguous = recent.length >= 2;
  return {
    sessions: [...sessions],
    ambiguous,
    ambiguousIds: ambiguous ? recent.map((session) => session.id) : [],
    focusId: ambiguous || truncated ? null : top?.id ?? null,
    truncated,
  };
}

export async function resolveExplicitSourcePath(
  rawPath: string,
  options: { workspaceDir: string; consentStore?: DirectoryConsentStore; homeDir?: string },
): Promise<DiscoveredSession> {
  const workspace = canonicalDirectory(options.workspaceDir);
  if (!workspace) throw new Error("Cannot verify workspace directory");
  const homeDir = options.homeDir !== undefined ? resolve(options.homeDir) : homedir();
  const suppliedPath = isAbsolute(rawPath) ? rawPath : `${workspace.path}${sep}${rawPath}`;
  const path = resolve(workspace.path, rawPath);
  if (!suppliedPath.endsWith(".jsonl")) throw new Error("Source path must be a .jsonl file");

  const { consentStore } = options;
  const consentSnapshot = consentStore ? safeConsentSnapshot(consentStore) : undefined;
  const consent = consentSnapshot
    ? consentSnapshot.grants.find((grant) =>
        isWithin(grant.realpath, path) && consentSnapshot.hasValidConsent("antigravity", grant.realpath),
      )
    : undefined;
  if (!consent && !isWithin(workspace.path, path)) {
    throw new Error("Cannot verify workspace for a source outside it without Antigravity directory consent");
  }
  return withVerifiedSource(path, (source, fd) => {
    if (consent) {
      const { root, allPathsInWorkspace } = metadataForAntigravity(fd, source.stat.size, workspace, homeDir);
      if (!matchesAntigravityWorkspace(workspace, root, allPathsInWorkspace)) {
        throw new Error("Cannot verify Antigravity source belongs to this workspace");
      }
      return describeSession(AntigravityTranscriptAdapter.descriptorForFile(path), "antigravity", source, true, root);
    }
    return describeSession(GenericJsonlAdapter.descriptorForFile(path), "generic", source, true, workspace);
  }, suppliedPath);
}
