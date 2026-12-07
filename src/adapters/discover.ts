import { createHash } from "node:crypto";
import {
  closeSync, constants, fstatSync, lstatSync, opendirSync, openSync, readSync, realpathSync,
  type BigIntStats, type Dir, type Stats,
} from "node:fs";
import { homedir } from "node:os";
import { basename, dirname, isAbsolute, join, resolve, sep } from "node:path";
import {
  AntigravityTranscriptAdapter,
  extractAntigravityToolCallPathEvidence,
  type AntigravityFsOps,
} from "./antigravity.ts";
import type { ConsentCheckStatus, DirectoryConsentSnapshot, DirectoryConsentStore } from "./consents.ts";
import { canonicalizePath, isWithin } from "./drift-guard.ts";
import {
  statDevBigInt,
  statInoBigInt,
  statNlinkBigInt,
  toFsIdentityValue,
  type FsIdentityValue,
} from "./fs-identity.ts";
import { GenericJsonlAdapter } from "./generic.ts";
import { normalizeFsPin, SourceLostError } from "./jsonl-tailer.ts";
import { formatStatId, parseExactStatSize, statMtimeMs, type FileStatId, type SerializableStatId } from "./stat-id.ts";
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
  /** Optional lexical workspace alias when the configured/session path resolves via symlinked parents (never sent to guests). */
  lexicalWorkspaceDir?: string;
  /** Canonical authorized root directory for opt-in sources such as Antigravity brainDir (never sent to guests). */
  authorizedRoot?: string;
  /** Device ID of `authorizedRoot` captured at discovery/selection time (never sent to guests). */
  authorizedRootDev?: FileStatId;
  /** Inode ID of `authorizedRoot` captured at discovery/selection time (never sent to guests). */
  authorizedRootIno?: FileStatId;
  resolvable?: boolean;
  dev?: FileStatId;
  ino?: FileStatId;
  wsDev?: FileStatId;
  wsIno?: FileStatId;
  sourceLocation: string;
}

export interface DiscoverSessionsOptions {
  workspaceDir?: string;
  homeDir?: string;
  claudeProjectsDir?: string;
  codexSessionsDir?: string;
  /** Explicit Antigravity root. When a consent store is supplied, this limits scanning to that grant. */
  antigravityBrainDir?: string;
  /**
   * Startup-captured canonical root identity for `antigravityBrainDir`.
   * When set, discovery fails closed with SourceLostError if `antigravityBrainDir` no longer
   * resolves to this exact real directory (path, dev, ino).
   */
  antigravityBrainDirPin?: { path: string; dev: FileStatId; ino: FileStatId };
  consentStore?: DirectoryConsentStore;
  genericDirs?: string[];
  includeDefaultAgentDirs?: boolean;
  limit?: number;
  /** Optional list of agents to scan; when supplied, unrelated agent directories are skipped before scanning. */
  agents?: readonly DiscoveredAgentKind[];
  /** Optional predicate applied before bounded result collection so ineligible sessions do not evict eligible ones. */
  sessionFilter?: (session: DiscoveredSession) => boolean;
  /**
   * Test seam: invoked after Antigravity enumeration returns pinned descriptors and before
   * `discoverSessions()` reopens each descriptor for metadata inspection.
   */
  beforeAntigravityMetadataRead?: (descriptors: readonly SessionDescriptor[]) => void | Promise<void>;
  /** Test seam: override synchronous filesystem calls during discovery. */
  fsOps?: AntigravityFsOps;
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
  checkConsentStatus: () => "invalid",
};

const TRUNCATED_DISCOVERY_RESULTS = new WeakSet<readonly DiscoveredSession[]>();
// Benign missing/invalid-path codes when resolving untrusted metadata paths or configured roots.
const BENIGN_PATH_ERROR_CODES = new Set([
  "ENOENT",
  "ENOTDIR",
  "ELOOP",
  "ENAMETOOLONG",
  "EINVAL",
  "ERR_INVALID_ARG_VALUE",
]);
// Benign missing/unsafe-path codes when verifying a discovered candidate source file.
// Any other error (e.g. EIO, EACCES, ETIMEDOUT, EHOSTDOWN, ENETUNREACH) fails closed as indeterminate.
const BENIGN_CANDIDATE_SOURCE_ERROR_CODES = new Set([
  "ENOENT",
  "ENOTDIR",
  "ELOOP",
  "EISDIR",
]);

class IndeterminateDiscoveryIoError extends Error {
  constructor(message: string, options?: { cause?: unknown }) {
    super(message, options);
    this.name = "IndeterminateDiscoveryIoError";
  }
}

class UnsafeSourceError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "UnsafeSourceError";
  }
}

function isBenignPathError(error: unknown): boolean {
  if (error instanceof IndeterminateDiscoveryIoError) return false;
  const code = (error as NodeJS.ErrnoException | undefined)?.code;
  return typeof code === "string" && BENIGN_PATH_ERROR_CODES.has(code);
}

function isBenignCandidateSourceError(error: unknown): boolean {
  if (error instanceof UnsafeSourceError) return true;
  if (error instanceof IndeterminateDiscoveryIoError) return false;
  const code = (error as NodeJS.ErrnoException | undefined)?.code;
  return typeof code === "string" && BENIGN_CANDIDATE_SOURCE_ERROR_CODES.has(code);
}

interface SafeConsentSnapshotResult {
  snapshot: DirectoryConsentSnapshot;
  errored: boolean;
}

function safeConsentSnapshot(store?: DirectoryConsentStore): SafeConsentSnapshotResult {
  if (!store) return { snapshot: EMPTY_CONSENT_SNAPSHOT, errored: false };
  try {
    return { snapshot: store.snapshot(), errored: false };
  } catch {
    return { snapshot: EMPTY_CONSENT_SNAPSHOT, errored: true };
  }
}

function safeRefreshConsentSnapshot(
  store: DirectoryConsentStore,
  current?: DirectoryConsentSnapshot,
): SafeConsentSnapshotResult {
  try {
    const snapshot =
      typeof store.refreshSnapshot === "function"
        ? store.refreshSnapshot(current)
        : store.snapshot();
    return { snapshot, errored: false };
  } catch {
    return { snapshot: EMPTY_CONSENT_SNAPSHOT, errored: true };
  }
}

function checkSnapshotConsent(
  snapshot: DirectoryConsentSnapshot,
  agent: "antigravity",
  dir: string,
): ConsentCheckStatus {
  try {
    if (typeof snapshot.checkConsentStatus === "function") {
      return snapshot.checkConsentStatus(agent, dir);
    }
    return snapshot.hasValidConsent(agent, dir) ? "valid" : "invalid";
  } catch {
    return "io_error";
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
  stat: BigIntStats;
}

interface DiscoveryCandidate {
  agent: DiscoveredAgentKind;
  rootPath: string;
  sourceLocation: string;
  mtimeMs: number;
  descriptor: SessionDescriptor;
  workspaceLocalGeneric?: boolean;
  consentDir?: string;
  authorizedRoot?: { path: string; dev: bigint; ino: bigint };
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

function resolveDiscoverRealpath(path: string, fsOps?: AntigravityFsOps): string {
  if (fsOps?.realpathSync?.native) {
    return fsOps.realpathSync.native(path);
  }
  if (fsOps?.realpathSync) {
    return fsOps.realpathSync(path);
  }
  return realpathSync.native(path);
}

function withVerifiedSource<T>(
  path: string,
  useSource: (source: VerifiedPath, fd: number) => T,
  suppliedPath = path,
  expectedPin?: { dev?: FsIdentityValue; ino?: FsIdentityValue },
  fsOps?: AntigravityFsOps,
): T {
  const expectedDev = normalizeFsPin(expectedPin?.dev, "Source file device pin");
  const expectedIno = normalizeFsPin(expectedPin?.ino, "Source file inode pin");
  const fsLstat = fsOps?.lstatSync ?? lstatSync;
  const fsFstat = fsOps?.fstatSync ?? fstatSync;
  const fsOpen = fsOps?.openSync ?? openSync;
  const fsClose = fsOps?.closeSync ?? closeSync;

  const stat = fsLstat(suppliedPath, { bigint: true });
  if (stat.isSymbolicLink()) throw new UnsafeSourceError("Source path must not be a symlink");
  if (!stat.isFile()) throw new UnsafeSourceError("Source path must be a regular file");
  const statDev = statDevBigInt(stat);
  const statIno = statInoBigInt(stat);
  if (expectedDev !== undefined && statDev !== expectedDev) {
    throw new UnsafeSourceError("Source file device does not match discovery pin");
  }
  if (expectedIno !== undefined && statIno !== expectedIno) {
    throw new UnsafeSourceError("Source file inode does not match discovery pin");
  }
  if (resolveDiscoverRealpath(suppliedPath, fsOps) !== path) {
    throw new UnsafeSourceError("Source path must not pass through a symlink");
  }
  const fd = fsOpen(path, constants.O_RDONLY | constants.O_NONBLOCK | constants.O_NOFOLLOW);
  try {
    const opened = fsFstat(fd, { bigint: true });
    if (!opened.isFile() || resolveDiscoverRealpath(path, fsOps) !== path) {
      throw new UnsafeSourceError("Source file changed during verification");
    }
    const openedDev = statDevBigInt(opened);
    const openedIno = statInoBigInt(opened);
    if (openedDev !== statDev || openedIno !== statIno) {
      throw new IndeterminateDiscoveryIoError("Source file changed during verification");
    }
    if (expectedDev !== undefined && openedDev !== expectedDev) {
      throw new UnsafeSourceError("Source file device does not match discovery pin");
    }
    if (expectedIno !== undefined && openedIno !== expectedIno) {
      throw new UnsafeSourceError("Source file inode does not match discovery pin");
    }
    if (statNlinkBigInt(opened) === 0n) {
      throw new UnsafeSourceError("Source file was unlinked during verification");
    }
    if (parseExactStatSize(opened.size) === undefined) {
      throw new IndeterminateDiscoveryIoError("Source file size exceeds supported range");
    }
    return useSource({ path, stat: opened }, fd);
  } finally {
    fsClose(fd);
  }
}

function readWindowExact(
  fd: number,
  buffer: Buffer,
  targetBytes: number,
  offset: number,
  fsReadSync: typeof readSync = readSync,
): number {
  let totalRead = 0;
  while (totalRead < targetBytes) {
    let bytesRead: number;
    try {
      bytesRead = fsReadSync(fd, buffer, totalRead, targetBytes - totalRead, offset + totalRead);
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
): { cwd?: string; branch?: string; indeterminate?: boolean } {
  const targetBytes = Math.min(size, METADATA_BYTES);
  if (targetBytes <= 0) return {};
  const hasFollowingByte = targetBytes < size;
  const readLength = hasFollowingByte ? targetBytes + 1 : targetBytes;
  const raw = Buffer.alloc(readLength);
  readWindowExact(fd, raw, readLength, 0);
  const endsAtLineBoundary = !hasFollowingByte || raw[targetBytes] === 0x0a;
  const lines = raw.subarray(0, targetBytes).toString("utf8").split("\n");
  if (!endsAtLineBoundary) lines.pop();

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
  const indeterminate = cwd === undefined && hasFollowingByte;
  return { cwd, branch, indeterminate };
}

function canonicalDirectory(path: string): VerifiedPath | undefined {
  try {
    const canonical = realpathSync.native(path);
    const stat = lstatSync(canonical, { bigint: true });
    if (stat.isDirectory()) return { path: canonical, stat };
  } catch (error) {
    if (isBenignPathError(error)) {
      return undefined;
    }
    throw new IndeterminateDiscoveryIoError(`Failed resolving directory ${path}`, { cause: error });
  }
}

function safeLstatOptional(target: string): Stats | undefined {
  try {
    return lstatSync(target);
  } catch (error) {
    if (isBenignPathError(error)) {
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

function metadataForAntigravity(
  fd: number,
  size: number,
  workspace: VerifiedPath | undefined,
  homeDir = homedir(),
  fsReadSync: typeof readSync = readSync,
): { root?: VerifiedPath; allPathsInWorkspace: boolean; indeterminate?: boolean } {
  const length = Math.min(size, ANTIGRAVITY_METADATA_BYTES);
  if (length <= 0) return { allPathsInWorkspace: false };
  const start = size - length;
  const hasPrecedingByte = start > 0;
  const readStart = hasPrecedingByte ? start - 1 : 0;
  const readLength = hasPrecedingByte ? length + 1 : length;
  const raw = Buffer.alloc(readLength);
  readWindowExact(fd, raw, readLength, readStart, fsReadSync);
  const startsAtLineBoundary = !hasPrecedingByte || raw[0] === 0x0a;
  const buffer = hasPrecedingByte ? raw.subarray(1) : raw;
  const lines = buffer.toString("utf8").split("\n");
  // At a nonzero offset, discard the first line only when it starts mid-line (preceding byte is not LF).
  if (!startsAtLineBoundary) lines.shift();

  const extracted = new Set<string>();
  let hasUnanchoredRelative = false;
  for (const line of lines) {
    try {
      const record = JSON.parse(line);
      if (record?.type !== "PLANNER_RESPONSE" || !Array.isArray(record.tool_calls)) continue;
      for (const call of record.tool_calls) {
        const args =
          call && typeof call === "object" && !Array.isArray(call) &&
          call.args && typeof call.args === "object" && !Array.isArray(call.args)
            ? (call.args as Record<string, unknown>)
            : undefined;
        const evidence = extractAntigravityToolCallPathEvidence(args);
        for (const path of evidence.absolutePaths) {
          extracted.add(path);
        }
        if (evidence.hasUnanchoredRelative) {
          hasUnanchoredRelative = true;
        }
      }
    } catch {
      // Skip malformed lines.
    }
  }
  if (hasUnanchoredRelative) return { allPathsInWorkspace: false };
  if (extracted.size === 0) return { allPathsInWorkspace: false, indeterminate: hasPrecedingByte };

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
    let project: VerifiedPath | undefined;
    if (hasSomeGitRoot) {
      const roots = new Set(resolvedRoots.filter((root): root is string => root !== undefined));
      if (roots.size !== 1) return { allPathsInWorkspace };
      const [root] = roots;
      project = root ? canonicalDirectory(root) : undefined;
    } else {
      // No-Git fallback applies ONLY when ALL extracted paths lack a Git root and every one is contained.
      project = allPathsInWorkspace ? workspace : undefined;
    }
    // When earlier bytes before the 1 MiB tail were skipped, tail-only paths cannot establish
    // workspace exclusivity across the full transcript. Never certify a resolved workspace root
    // from a truncated tail, and mark indeterminate when the tail matches the current workspace
    // so discovery truncation blocks auto-selection/bind without letting a proven foreign-tail
    // transcript falsely poison discovery truncation.
    const matchesTailWorkspace = matchesAntigravityWorkspace(workspace, project, allPathsInWorkspace);
    const indeterminate = hasPrecedingByte && matchesTailWorkspace;
    return {
      root: hasPrecedingByte ? undefined : project,
      allPathsInWorkspace: hasPrecedingByte ? false : allPathsInWorkspace,
      indeterminate,
    };
  } catch (error) {
    if (error instanceof IndeterminateDiscoveryIoError) {
      throw error;
    }
    if (isBenignPathError(error)) {
      return { allPathsInWorkspace: false };
    }
    throw new IndeterminateDiscoveryIoError("Failed resolving Antigravity workspace paths", { cause: error });
  }
}

function resolveAntigravityWorkspaceMatch(
  workspace: VerifiedPath | undefined,
  project: VerifiedPath | undefined,
  allPathsInWorkspace: boolean,
): { matchesWorkspace: boolean; resolvedWorkspace?: VerifiedPath } {
  if (!workspace || !project) {
    return { matchesWorkspace: false, resolvedWorkspace: project };
  }
  if (isWithin(workspace.path, project.path)) {
    return { matchesWorkspace: true, resolvedWorkspace: project };
  }
  if (allPathsInWorkspace && isWithin(project.path, workspace.path)) {
    // When matching via an ancestor Git root because every observed path lies inside
    // the selected subdirectory workspace, pin containment to that subdirectory
    // (and its dev/ino identity) rather than widening to the ancestor Git root.
    return { matchesWorkspace: true, resolvedWorkspace: workspace };
  }
  return { matchesWorkspace: false, resolvedWorkspace: project };
}

function matchesAntigravityWorkspace(
  workspace: VerifiedPath | undefined,
  project: VerifiedPath | undefined,
  allPathsInWorkspace: boolean,
): boolean {
  return resolveAntigravityWorkspaceMatch(workspace, project, allPathsInWorkspace).matchesWorkspace;
}

function describeSession(
  descriptor: SessionDescriptor,
  agent: DiscoveredAgentKind,
  source: VerifiedPath,
  matchesWorkspace: boolean,
  workspace?: VerifiedPath,
  branch?: string,
  workspaceHint = workspace ? basename(workspace.path) : undefined,
  lexicalWorkspaceDir?: string,
  authorizedRoot?: { path: string; dev: FsIdentityValue; ino: FsIdentityValue },
): DiscoveredSession {
  const id = createHash("sha256").update(`${agent}:${source.path}`).digest("hex").slice(0, 32);
  const rootDev = authorizedRoot !== undefined ? normalizeFsPin(authorizedRoot.dev, "Authorized root device pin") : undefined;
  const rootIno = authorizedRoot !== undefined ? normalizeFsPin(authorizedRoot.ino, "Authorized root inode pin") : undefined;
  return {
    id,
    agent,
    sessionId: descriptor.sessionId,
    title: descriptor.title ?? descriptor.sessionId,
    updatedAt: statMtimeMs(source.stat),
    matchesWorkspace,
    branch,
    workspaceHint,
    resolvedWorkspaceDir: workspace?.path,
    lexicalWorkspaceDir:
      lexicalWorkspaceDir && workspace && lexicalWorkspaceDir !== workspace.path
        ? lexicalWorkspaceDir
        : undefined,
    ...(authorizedRoot !== undefined
      ? {
          authorizedRoot: authorizedRoot.path,
          authorizedRootDev: rootDev !== undefined ? formatStatId(rootDev) : undefined,
          authorizedRootIno: rootIno !== undefined ? formatStatId(rootIno) : undefined,
        }
      : {}),
    sourceLocation: source.path,
    resolvable: workspace !== undefined,
    dev: formatStatId(statDevBigInt(source.stat)),
    ino: formatStatId(statInoBigInt(source.stat)),
    wsDev: workspace ? formatStatId(statDevBigInt(workspace.stat)) : undefined,
    wsIno: workspace ? formatStatId(statInoBigInt(workspace.stat)) : undefined,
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
  root: VerifiedPath,
  sourceEntryLimit: number,
  budget: ScanBudget,
  pool: BoundedCandidatePool,
  fsOps?: AntigravityFsOps,
): void {
  const rootPath = root.path;
  const fsLstat = fsOps?.lstatSync ?? lstatSync;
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
          const generatedStat = fsLstat(generated, { bigint: true });
          if (generatedStat.isSymbolicLink() || !generatedStat.isDirectory()) continue;
          const logsStat = fsLstat(logs, { bigint: true });
          if (logsStat.isSymbolicLink() || !logsStat.isDirectory()) continue;
          filePath = join(logs, "transcript.jsonl");
        } else if (!entry.isFile() || !entry.name.endsWith(".jsonl")) {
          continue;
        }

        const stat = fsLstat(filePath, { bigint: true });
        if (stat.isSymbolicLink() || !stat.isFile()) continue;
        if (!isWithin(rootPath, filePath)) continue;

        const mtimeMs = statMtimeMs(stat);
        const descriptor = buildAntigravityDescriptor(filePath, mtimeMs);
        descriptor.pinnedDev = toFsIdentityValue(statDevBigInt(stat));
        descriptor.pinnedIno = toFsIdentityValue(statInoBigInt(stat));

        pool.add({
          agent: "antigravity",
          rootPath,
          sourceLocation: filePath,
          mtimeMs,
          descriptor,
          consentDir: rootPath,
          authorizedRoot: {
            path: rootPath,
            dev: statDevBigInt(root.stat),
            ino: statInoBigInt(root.stat),
          },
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

  const allowedAgents = options.agents !== undefined ? new Set(options.agents) : undefined;
  if (allowedAgents !== undefined && allowedAgents.size === 0) {
    return { sessions: [], truncated: false };
  }
  const includeClaude = allowedAgents === undefined || allowedAgents.has("claude");
  const includeCodex = allowedAgents === undefined || allowedAgents.has("codex");
  const includeAntigravity = allowedAgents === undefined || allowedAgents.has("antigravity");
  const includeGeneric = allowedAgents === undefined || allowedAgents.has("generic");

  const workspaceDir = resolve(options.workspaceDir ?? process.cwd());
  const homeDir = options.homeDir !== undefined ? resolve(options.homeDir) : homedir();
  const workspaceStreamDir = join(workspaceDir, ".peekfeed");
  let rootResolutionErrored = false;
  const resolveRootDirectory = (path: string): VerifiedPath | undefined => {
    try {
      return canonicalDirectory(path);
    } catch {
      rootResolutionErrored = true;
      return undefined;
    }
  };
  const realWorkspace = resolveRootDirectory(workspaceDir);
  const useDefaults = options.includeDefaultAgentDirs ?? (
    options.claudeProjectsDir === undefined &&
    options.codexSessionsDir === undefined &&
    options.genericDirs === undefined
  );
  const claudeDir = includeClaude
    ? (options.claudeProjectsDir ?? (useDefaults ? join(homeDir, ".claude", "projects") : undefined))
    : undefined;
  const codexDir = includeCodex
    ? (options.codexSessionsDir ?? (useDefaults ? join(homeDir, ".codex", "sessions") : undefined))
    : undefined;

  const claudeRoot = claudeDir === undefined ? undefined : resolveRootDirectory(claudeDir);
  const codexRoot = codexDir === undefined ? undefined : resolveRootDirectory(codexDir);

  let consentSnapshot: DirectoryConsentSnapshot | undefined;
  let consentSnapshotErrored = false;
  if (includeAntigravity && options.consentStore) {
    const initialConsent = safeConsentSnapshot(options.consentStore);
    consentSnapshot = initialConsent.snapshot;
    consentSnapshotErrored = initialConsent.errored;
  }
  const antigravityRoots: VerifiedPath[] = [];
  const seenAntigravityRoots = new Set<string>();
  let consentRootsTruncated = false;

  if (includeAntigravity) {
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
        if (consentSnapshot) {
          const consentStatus = checkSnapshotConsent(consentSnapshot, "antigravity", grant.realpath);
          if (consentStatus === "io_error") {
            consentSnapshotErrored = true;
            continue;
          }
          if (consentStatus !== "valid") continue;
        }
        seenAntigravityRoots.add(root.path);
        antigravityRoots.push(root);
      }
    } else {
      let root: VerifiedPath | undefined;
      if (options.antigravityBrainDirPin) {
        const pin = options.antigravityBrainDirPin;
        const expectedPinDev = normalizeFsPin(pin.dev, "Antigravity brainDir device pin");
        const expectedPinIno = normalizeFsPin(pin.ino, "Antigravity brainDir inode pin");
        const fsLstat = options.fsOps?.lstatSync ?? lstatSync;
        let dirStat: BigIntStats;
        try {
          dirStat = fsLstat(options.antigravityBrainDir, { bigint: true });
        } catch {
          throw new SourceLostError("Antigravity brainDir disappeared during discovery");
        }
        if (dirStat.isSymbolicLink() || !dirStat.isDirectory()) {
          throw new SourceLostError(
            "Antigravity brainDir became a symlink or non-directory during discovery",
          );
        }
        let canonical: string;
        let canonicalStat: BigIntStats;
        try {
          canonical = resolveDiscoverRealpath(options.antigravityBrainDir, options.fsOps);
          canonicalStat = fsLstat(canonical, { bigint: true });
        } catch {
          throw new SourceLostError("Antigravity brainDir disappeared during discovery");
        }
        const dirDev = statDevBigInt(dirStat);
        const dirIno = statInoBigInt(dirStat);
        const canonicalDev = statDevBigInt(canonicalStat);
        const canonicalIno = statInoBigInt(canonicalStat);
        if (
          !canonicalStat.isDirectory() ||
          canonicalDev !== dirDev ||
          canonicalIno !== dirIno ||
          canonical !== pin.path ||
          canonicalDev !== expectedPinDev ||
          canonicalIno !== expectedPinIno
        ) {
          throw new SourceLostError("Antigravity brainDir changed during discovery");
        }
        root = { path: canonical, stat: canonicalStat };
      } else {
        root = resolveRootDirectory(options.antigravityBrainDir);
      }
      if (root) {
        if (!consentSnapshot) {
          seenAntigravityRoots.add(root.path);
          antigravityRoots.push(root);
        } else {
          const consentStatus = checkSnapshotConsent(consentSnapshot, "antigravity", options.antigravityBrainDir);
          if (consentStatus === "io_error") {
            consentSnapshotErrored = true;
          } else if (consentStatus === "valid") {
            seenAntigravityRoots.add(root.path);
            antigravityRoots.push(root);
          }
        }
      }
    }
  }

  const workspaceGenericRoot = includeGeneric
    ? (() => {
        const root = resolveRootDirectory(workspaceStreamDir);
        if (!root || !realWorkspace || root.path !== join(realWorkspace.path, ".peekfeed")) return undefined;
        return root;
      })()
    : undefined;

  const extraGenericRoots: VerifiedPath[] = [];
  const seenGenericRoots = new Set<string>(workspaceGenericRoot ? [workspaceGenericRoot.path] : []);
  let extraGenericRootsTruncated = false;
  let inspectedGenericDirs = 0;
  if (includeGeneric) {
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
  }

  const sourceCount =
    (workspaceGenericRoot ? 1 : 0) +
    (claudeRoot ? 1 : 0) +
    (codexRoot ? 1 : 0) +
    antigravityRoots.length +
    extraGenericRoots.length;
  if (sourceCount === 0) {
    return makeDiscoveryResult(
      [],
      rootResolutionErrored ||
        consentSnapshotErrored ||
        consentRootsTruncated ||
        extraGenericRootsTruncated,
    );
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
    scanAntigravityDirectory(root, perSourceEntryLimit, scanBudget, generalPool, options.fsOps);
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
  if (options.beforeAntigravityMetadataRead) {
    const agDescriptors = generalCandidates
      .filter((candidate) => candidate.agent === "antigravity")
      .map((candidate) => candidate.descriptor);
    await options.beforeAntigravityMetadataRead(agDescriptors);
  }
  const collector = new BoundedSessionCollector(limit);
  const antigravityConsentDirs = new Map<string, string>();
  const sessionFilter = options.sessionFilter;
  const collect = (session: DiscoveredSession): void => {
    if (sessionFilter && !sessionFilter(session)) return;
    collector.add(session);
  };
  let stoppedWithUnexaminedCandidates = false;
  let metadataBudgetExhausted = false;
  let metadataReadErrored = false;
  let metadataWindowTruncated = false;

  // Verify workspace-local generic candidates first (no file-content metadata reads required).
  for (const candidate of workspaceCandidates) {
    if (collector.canStopForMtime(candidate.mtimeMs)) {
      stoppedWithUnexaminedCandidates = true;
      break;
    }
    try {
      collect(withVerifiedSource(candidate.sourceLocation, (source) => describeSession(
        candidate.descriptor, "generic", source, true, realWorkspace,
        undefined, undefined, workspaceDir,
      )));
    } catch (error) {
      if (!isBenignCandidateSourceError(error)) {
        metadataReadErrored = true;
      }
      // Ignore unsafe or disappearing sources; fail closed on unexpected filesystem errors.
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
        if (!isBenignCandidateSourceError(error)) {
          metadataReadErrored = true;
        }
        // Ignore unsafe or disappearing sources; fail closed on unexpected filesystem errors.
      }
      continue;
    }

    if (metadataReads >= maxMetadataReads) {
      metadataBudgetExhausted = true;
      break;
    }
    if (candidate.agent === "antigravity" && options.consentStore && candidate.consentDir) {
      const refreshedConsent = safeRefreshConsentSnapshot(options.consentStore, consentSnapshot);
      consentSnapshot = refreshedConsent.snapshot;
      if (refreshedConsent.errored) {
        consentSnapshotErrored = true;
      }
      const consentStatus = checkSnapshotConsent(consentSnapshot, "antigravity", candidate.consentDir);
      if (consentStatus === "io_error") {
        consentSnapshotErrored = true;
        continue;
      }
      if (consentStatus !== "valid") continue;
    }

    metadataReads++;
    try {
      if (candidate.agent === "claude" || candidate.agent === "codex") {
        collect(withVerifiedSource(candidate.sourceLocation, (source, fd) => {
          const { cwd, branch, indeterminate } = metadataForFile(
            fd,
            Number(source.stat.size),
            candidate.agent as "claude" | "codex",
          );
          if (indeterminate) {
            metadataWindowTruncated = true;
          }
          const realCwd = cwd ? canonicalDirectory(cwd) : undefined;
          const matchesWorkspace = Boolean(realWorkspace && realCwd && isWithin(realWorkspace.path, realCwd.path));
          const workspaceHint = realCwd ? basename(realCwd.path) : cwd ? basename(cwd) : undefined;
          const lexicalCwd = cwd && realCwd ? resolve(cwd) : undefined;
          return describeSession(
            candidate.descriptor,
            candidate.agent,
            source,
            matchesWorkspace,
            realCwd,
            branch,
            workspaceHint,
            lexicalCwd,
          );
        }));
      } else {
        const session = withVerifiedSource(
          candidate.sourceLocation,
          (source, fd) => {
            const { root: project, allPathsInWorkspace, indeterminate } = metadataForAntigravity(
              fd,
              Number(source.stat.size),
              realWorkspace,
              homeDir,
              options.fsOps?.readSync,
            );
            if (indeterminate) {
              metadataWindowTruncated = true;
              return describeSession(
                candidate.descriptor,
                "antigravity",
                source,
                false,
                undefined,
                undefined,
                undefined,
                undefined,
                candidate.authorizedRoot,
              );
            }
            const { matchesWorkspace, resolvedWorkspace } = resolveAntigravityWorkspaceMatch(
              realWorkspace,
              project,
              allPathsInWorkspace,
            );
            return describeSession(
              candidate.descriptor,
              "antigravity",
              source,
              matchesWorkspace,
              resolvedWorkspace,
              undefined,
              undefined,
              undefined,
              candidate.authorizedRoot,
            );
          },
          candidate.sourceLocation,
          { dev: candidate.descriptor.pinnedDev, ino: candidate.descriptor.pinnedIno },
          options.fsOps,
        );
        if (candidate.consentDir) {
          antigravityConsentDirs.set(session.id, candidate.consentDir);
        }
        collect(session);
      }
    } catch (error) {
      if (!isBenignCandidateSourceError(error)) {
        metadataReadErrored = true;
      }
      // Ignore unsafe or disappearing sources; fail closed on unexpected filesystem errors.
    }
  }

  // Revalidate retained Antigravity sessions against current consent before returning so
  // a grant revoked while a later candidate was inspected can never leak a revoked session.
  let sessions = collector.results();
  if (options.consentStore && sessions.some((session) => session.agent === "antigravity")) {
    const refreshedConsent = safeRefreshConsentSnapshot(options.consentStore, consentSnapshot);
    consentSnapshot = refreshedConsent.snapshot;
    if (refreshedConsent.errored) {
      consentSnapshotErrored = true;
    }
    const finalConsentStatusByDir = new Map<string, ConsentCheckStatus>();
    sessions = sessions.filter((session) => {
      if (session.agent !== "antigravity") return true;
      const consentDir = antigravityConsentDirs.get(session.id);
      if (!consentDir) return false;
      let status = finalConsentStatusByDir.get(consentDir);
      if (status === undefined) {
        status = checkSnapshotConsent(consentSnapshot!, "antigravity", consentDir);
        finalConsentStatusByDir.set(consentDir, status);
      }
      if (status === "io_error") {
        consentSnapshotErrored = true;
        return false;
      }
      return status === "valid";
    });
  }

  const truncated =
    rootResolutionErrored ||
    consentSnapshotErrored ||
    consentRootsTruncated ||
    extraGenericRootsTruncated ||
    scanBudget.truncated ||
    workspaceGenericPool.wasTruncated() ||
    generalPool.wasTruncated() ||
    metadataBudgetExhausted ||
    metadataReadErrored ||
    metadataWindowTruncated ||
    stoppedWithUnexaminedCandidates ||
    collector.wasTruncated();

  return makeDiscoveryResult(sessions, truncated);
}

function makeDiscoveryResult(sessions: DiscoveredSession[], truncated: boolean): DiscoverSessionsResult {
  if (truncated) {
    TRUNCATED_DISCOVERY_RESULTS.add(sessions);
  }
  return {
    sessions,
    truncated,
  };
}

export async function discoverSessions(options: DiscoverSessionsOptions = {}): Promise<DiscoveredSession[]> {
  return (await discoverSessionsWithMeta(options)).sessions;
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
  const copiedSessions = [...sessions];
  if (truncated) {
    TRUNCATED_DISCOVERY_RESULTS.add(copiedSessions);
  }
  return {
    sessions: copiedSessions,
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
  const consentSnapshot = consentStore ? safeConsentSnapshot(consentStore).snapshot : undefined;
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
      const { root, allPathsInWorkspace, indeterminate } = metadataForAntigravity(
        fd,
        Number(source.stat.size),
        workspace,
        homeDir,
      );
      if (consentStore) {
        const refreshed = safeRefreshConsentSnapshot(consentStore, consentSnapshot);
        if (refreshed.errored || checkSnapshotConsent(refreshed.snapshot, "antigravity", consent.realpath) !== "valid") {
          throw new Error("Antigravity directory consent was revoked");
        }
      }
      if (indeterminate) {
        throw new Error(
          "Cannot verify Antigravity source belongs exclusively to this workspace because earlier transcript content was not inspected",
        );
      }
      const { matchesWorkspace, resolvedWorkspace } = resolveAntigravityWorkspaceMatch(
        workspace,
        root,
        allPathsInWorkspace,
      );
      if (!matchesWorkspace) {
        throw new Error("Cannot verify Antigravity source belongs to this workspace");
      }
      return describeSession(
        AntigravityTranscriptAdapter.descriptorForFile(path),
        "antigravity",
        source,
        true,
        resolvedWorkspace,
        undefined,
        undefined,
        undefined,
        { path: consent.realpath, dev: consent.dev, ino: consent.ino },
      );
    }
    return describeSession(
      GenericJsonlAdapter.descriptorForFile(path),
      "generic",
      source,
      true,
      workspace,
      undefined,
      undefined,
      resolve(options.workspaceDir),
    );
  }, suppliedPath);
}
