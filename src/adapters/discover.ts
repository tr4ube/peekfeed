import { createHash } from "node:crypto";
import {
  closeSync,
  constants,
  fstatSync,
  lstatSync,
  openSync,
  readdirSync,
  readSync,
  realpathSync,
  type BigIntStats,
} from "node:fs";
import { homedir } from "node:os";
import { basename, dirname, isAbsolute, join, resolve, sep } from "node:path";
import { AntigravityTranscriptAdapter, type AntigravityFsOps } from "./antigravity.ts";
import { ClaudeCodeAdapter } from "./claude.ts";
import { CodexCliAdapter } from "./codex.ts";
import type { DirectoryConsentStore } from "./consents.ts";
import { canonicalizePath, isWithin } from "./drift-guard.ts";
import {
  statDevBigInt,
  statInoBigInt,
  statMtimeMsNumber,
  statNlinkBigInt,
  statSizeNumber,
  toFsIdentityValue,
  type FsIdentityValue,
} from "./fs-identity.ts";
import { GenericJsonlAdapter } from "./generic.ts";
import { normalizeFsPin, SourceLostError } from "./jsonl-tailer.ts";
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
  /** Canonical authorized root directory for opt-in sources such as Antigravity brainDir (never sent to guests). */
  authorizedRoot?: string;
  /** Device ID of `authorizedRoot` captured at discovery/selection time (never sent to guests). */
  authorizedRootDev?: FsIdentityValue;
  /** Inode ID of `authorizedRoot` captured at discovery/selection time (never sent to guests). */
  authorizedRootIno?: FsIdentityValue;
  resolvable?: boolean;
  dev?: FsIdentityValue;
  ino?: FsIdentityValue;
  wsDev?: FsIdentityValue;
  wsIno?: FsIdentityValue;
  sourceLocation: string;
}

export interface DiscoverSessionsOptions {
  workspaceDir?: string;
  claudeProjectsDir?: string;
  codexSessionsDir?: string;
  /** Explicit Antigravity root. When a consent store is supplied, this limits scanning to that grant. */
  antigravityBrainDir?: string;
  /**
   * Startup-captured canonical root identity for `antigravityBrainDir`.
   * When set, discovery fails closed with SourceLostError if `antigravityBrainDir` no longer
   * resolves to this exact real directory (path, dev, ino).
   */
  antigravityBrainDirPin?: { path: string; dev: FsIdentityValue; ino: FsIdentityValue };
  consentStore?: DirectoryConsentStore;
  genericDirs?: string[];
  includeDefaultAgentDirs?: boolean;
  limit?: number;
  /**
   * Test seam: invoked after Antigravity adapter enumeration returns pinned descriptors and before
   * `discoverSessions()` reopens each descriptor for metadata inspection.
   */
  beforeAntigravityMetadataRead?: (descriptors: readonly SessionDescriptor[]) => void | Promise<void>;
  /** Test seam: override synchronous filesystem calls during discovery. */
  fsOps?: AntigravityFsOps;
}

export interface DiscoveryAnalysis {
  sessions: DiscoveredSession[];
  ambiguous: boolean;
  ambiguousIds: string[];
  focusId: string | null;
}

// Read up to 64 KiB so large Codex `session_meta` lines (> 4 KiB) are not dropped.
const METADATA_BYTES = 64 * 1024;
const ANTIGRAVITY_METADATA_BYTES = 1024 * 1024;

interface VerifiedPath {
  path: string;
  stat: BigIntStats;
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
  if (stat.isSymbolicLink()) throw new Error("Source path must not be a symlink");
  if (!stat.isFile()) throw new Error("Source path must be a regular file");
  const statDev = statDevBigInt(stat);
  const statIno = statInoBigInt(stat);
  if (expectedDev !== undefined && statDev !== expectedDev) {
    throw new SourceLostError("Source file device does not match discovery pin");
  }
  if (expectedIno !== undefined && statIno !== expectedIno) {
    throw new SourceLostError("Source file inode does not match discovery pin");
  }
  if (resolveDiscoverRealpath(suppliedPath, fsOps) !== path) {
    throw new Error("Source path must not pass through a symlink");
  }
  const fd = fsOpen(path, constants.O_RDONLY | constants.O_NONBLOCK | constants.O_NOFOLLOW);
  try {
    const opened = fsFstat(fd, { bigint: true });
    const openedDev = statDevBigInt(opened);
    const openedIno = statInoBigInt(opened);
    if (
      !opened.isFile() ||
      statNlinkBigInt(opened) === 0n ||
      openedDev !== statDev ||
      openedIno !== statIno ||
      (expectedDev !== undefined && openedDev !== expectedDev) ||
      (expectedIno !== undefined && openedIno !== expectedIno) ||
      resolveDiscoverRealpath(path, fsOps) !== path
    ) {
      throw new SourceLostError("Source file changed during verification");
    }
    return useSource({ path, stat: opened }, fd);
  } finally {
    fsClose(fd);
  }
}

function metadataForFile(
  fd: number,
  size: number,
  agent: "claude" | "codex",
  fsRead: typeof readSync = readSync,
): { cwd?: string; branch?: string } {
  const buffer = Buffer.alloc(METADATA_BYTES);
  const bytesRead = fsRead(fd, buffer, 0, buffer.length, 0);
  const lines = buffer.toString("utf8", 0, bytesRead).split("\n");
  if (bytesRead < size) lines.pop();

  let cwd: string | undefined;
  let branch: string | undefined;
  for (const line of lines) {
    try {
      const record = JSON.parse(line);
      if (agent === "codex" && record?.type !== "session_meta") continue;
      const metadata = agent === "codex" ? record?.payload : record;
      const path = metadata?.cwd ?? metadata?.projectPath;
      const gitBranch = agent === "codex" ? metadata?.git?.branch : metadata?.gitBranch;
      if (typeof path === "string" && isAbsolute(path)) cwd ??= path;
      if (typeof gitBranch === "string" && gitBranch) branch ??= gitBranch;
      if (cwd && branch) break;
    } catch {
      // Skip malformed lines.
    }
  }
  return { cwd, branch };
}

function canonicalDirectory(path: string, fsOps?: AntigravityFsOps): VerifiedPath | undefined {
  try {
    const canonical = resolveDiscoverRealpath(path, fsOps);
    const stat = (fsOps?.lstatSync ?? lstatSync)(canonical, { bigint: true });
    if (stat.isDirectory()) return { path: canonical, stat };
  } catch {
    // Directories can disappear during discovery.
  }
}

function findProjectRoot(path: string, home: string): string | undefined {
  let dir = lstatSync(path, { throwIfNoEntry: false })?.isDirectory() ? path : dirname(path);
  while (dir !== home && dirname(dir) !== dir) {
    const git = lstatSync(join(dir, ".git"), { throwIfNoEntry: false });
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
  fsRead: typeof readSync = readSync,
): { root?: VerifiedPath; allPathsInWorkspace: boolean } {
  const length = Math.min(size, ANTIGRAVITY_METADATA_BYTES);
  const start = size - length;
  const buffer = Buffer.alloc(length);
  const bytesRead = fsRead(fd, buffer, 0, length, start);
  const lines = buffer.toString("utf8", 0, bytesRead).split("\n");
  // At a nonzero offset, the first line might be a fragment.
  if (start > 0) lines.shift();

  const extracted = new Set<string>();
  for (const line of lines) {
    try {
      const record = JSON.parse(line);
      if (record?.type !== "PLANNER_RESPONSE" || !Array.isArray(record.tool_calls)) continue;
      for (const call of record.tool_calls) {
        for (const value of [call?.args?.Cwd, call?.args?.Path]) {
          const path = absoluteToolPath(value);
          if (path !== undefined) extracted.add(path);
        }
      }
    } catch {
      // Skip malformed lines.
    }
  }

  try {
    const paths = [...extracted].map(canonicalizePath);
    const allPathsInWorkspace = workspace !== undefined && paths.length > 0 &&
      paths.every((path) => isWithin(workspace.path, path));
    const home = canonicalDirectory(homedir())?.path ?? homedir();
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
  } catch {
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
  authorizedRoot?: { path: string; dev: FsIdentityValue; ino: FsIdentityValue },
): DiscoveredSession {
  const id = createHash("sha256").update(`${agent}:${source.path}`).digest("hex").slice(0, 32);
  const normalizedAuthDev =
    authorizedRoot !== undefined
      ? toFsIdentityValue(normalizeFsPin(authorizedRoot.dev, "Authorized root device pin")!)
      : undefined;
  const normalizedAuthIno =
    authorizedRoot !== undefined
      ? toFsIdentityValue(normalizeFsPin(authorizedRoot.ino, "Authorized root inode pin")!)
      : undefined;
  return {
    id,
    agent,
    sessionId: descriptor.sessionId,
    title: descriptor.title ?? descriptor.sessionId,
    updatedAt: statMtimeMsNumber(source.stat),
    matchesWorkspace,
    branch,
    workspaceHint,
    resolvedWorkspaceDir: workspace?.path,
    ...(authorizedRoot !== undefined
      ? {
          authorizedRoot: authorizedRoot.path,
          authorizedRootDev: normalizedAuthDev,
          authorizedRootIno: normalizedAuthIno,
        }
      : {}),
    sourceLocation: source.path,
    resolvable: workspace !== undefined,
    dev: toFsIdentityValue(statDevBigInt(source.stat)),
    ino: toFsIdentityValue(statInoBigInt(source.stat)),
    wsDev: workspace ? toFsIdentityValue(statDevBigInt(workspace.stat)) : undefined,
    wsIno: workspace ? toFsIdentityValue(statInoBigInt(workspace.stat)) : undefined,
  };
}

export async function discoverSessions(options: DiscoverSessionsOptions = {}): Promise<DiscoveredSession[]> {
  const fsOps = options.fsOps;
  const fsLstat = fsOps?.lstatSync ?? lstatSync;
  const fsRead = fsOps?.readSync ?? readSync;
  const workspaceDir = resolve(options.workspaceDir ?? process.cwd());
  const workspaceStreamDir = join(workspaceDir, ".peekfeed");
  const realWorkspace = canonicalDirectory(workspaceDir);
  const useDefaults = options.includeDefaultAgentDirs ?? (
    options.claudeProjectsDir === undefined &&
    options.codexSessionsDir === undefined &&
    options.genericDirs === undefined
  );
  const claudeDir = options.claudeProjectsDir ?? (useDefaults ? join(homedir(), ".claude", "projects") : undefined);
  const codexDir = options.codexSessionsDir ?? (useDefaults ? join(homedir(), ".codex", "sessions") : undefined);
  const sessions = new Map<string, DiscoveredSession>();
  const add = (session: DiscoveredSession) => {
    if (session.matchesWorkspace || !sessions.get(session.id)?.matchesWorkspace) sessions.set(session.id, session);
  };

  const discoverAgent = async (agent: "claude" | "codex", dir: string | undefined) => {
    const root = dir === undefined ? undefined : canonicalDirectory(dir, fsOps);
    if (!root) return;
    const adapter = agent === "claude"
      ? new ClaudeCodeAdapter({ projectsDir: root.path, fsOps })
      : new CodexCliAdapter({ sessionsDir: root.path, fsOps });

    for (const descriptor of await adapter.discoverSessions()) {
      if (!isWithin(root.path, descriptor.sourceLocation)) continue;
      try {
        add(withVerifiedSource(
          descriptor.sourceLocation,
          (source, fd) => {
            const { cwd, branch } = metadataForFile(fd, statSizeNumber(source.stat), agent, fsRead);
            const realCwd = cwd ? canonicalDirectory(cwd) : undefined;
            const matchesWorkspace = Boolean(realWorkspace && realCwd && isWithin(realWorkspace.path, realCwd.path));
            const workspaceHint = realCwd ? basename(realCwd.path) : cwd ? basename(cwd) : undefined;
            return describeSession(descriptor, agent, source, matchesWorkspace, realCwd, branch, workspaceHint);
          },
          descriptor.sourceLocation,
          { dev: descriptor.pinnedDev, ino: descriptor.pinnedIno },
          fsOps,
        ));
      } catch {
        // Ignore unsafe or unreadable sources.
      }
    }
  };

  const discoverAntigravity = async (dir: string) => {
    const pin =
      options.antigravityBrainDir !== undefined && dir === options.antigravityBrainDir
        ? options.antigravityBrainDirPin
        : undefined;
    let root: VerifiedPath | undefined;
    if (pin !== undefined) {
      const expectedPinDev = normalizeFsPin(pin.dev, "Antigravity brainDir device pin")!;
      const expectedPinIno = normalizeFsPin(pin.ino, "Antigravity brainDir inode pin")!;
      let dirStat: BigIntStats;
      try {
        dirStat = fsLstat(dir, { bigint: true });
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
        canonical = resolveDiscoverRealpath(dir, fsOps);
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
      root = canonicalDirectory(dir, fsOps);
    }
    if (!root || (options.consentStore && !options.consentStore.hasValidConsent("antigravity", dir))) return;
    const rootDev = statDevBigInt(root.stat);
    const rootIno = statInoBigInt(root.stat);
    const adapter = new AntigravityTranscriptAdapter({
      brainDir: root.path,
      pinnedBrainDir: root.path,
      pinnedBrainDirDev: rootDev,
      pinnedBrainDirIno: rootIno,
      fsOps,
    });
    const descriptors = await adapter.discoverSessions();
    if (options.beforeAntigravityMetadataRead) {
      await options.beforeAntigravityMetadataRead(descriptors);
    }
    for (const descriptor of descriptors) {
      if (!isWithin(root.path, descriptor.sourceLocation)) continue;
      if (descriptor.pinnedDev === undefined || descriptor.pinnedIno === undefined) continue;
      if (options.consentStore && !options.consentStore.hasValidConsent("antigravity", root.path)) return;
      try {
        add(withVerifiedSource(
          descriptor.sourceLocation,
          (source, fd) => {
            const { root: project, allPathsInWorkspace } = metadataForAntigravity(
              fd,
              statSizeNumber(source.stat),
              realWorkspace,
              fsRead,
            );
            const matchesWorkspace = matchesAntigravityWorkspace(realWorkspace, project, allPathsInWorkspace);
            return describeSession(
              descriptor,
              "antigravity",
              source,
              matchesWorkspace,
              project,
              undefined,
              undefined,
              { path: root.path, dev: rootDev, ino: rootIno },
            );
          },
          descriptor.sourceLocation,
          { dev: descriptor.pinnedDev, ino: descriptor.pinnedIno },
          fsOps,
        ));
      } catch {
        // Ignore unsafe or unreadable sources.
      }
    }
  };

  const antigravityDirs = options.antigravityBrainDir === undefined
    ? (options.consentStore?.list() ?? []).map((grant) => grant.realpath)
    : [options.antigravityBrainDir];
  await Promise.all([
    discoverAgent("claude", claudeDir),
    discoverAgent("codex", codexDir),
    ...antigravityDirs.map(discoverAntigravity),
  ]);

  // Only the workspace-local scan is implicit. Explicit generic roots can live elsewhere.
  const genericDirs = new Set([...(options.genericDirs ?? []), workspaceStreamDir].map((path) => resolve(path)));
  for (const dir of genericDirs) {
    const root = canonicalDirectory(dir);
    if (!root) continue;
    const matchesWorkspace = dir === workspaceStreamDir;
    if (matchesWorkspace && (!realWorkspace || root.path !== join(realWorkspace.path, ".peekfeed"))) continue;
    try {
      for (const entry of readdirSync(root.path, { withFileTypes: true })) {
        if (!entry.isFile() || !entry.name.endsWith(".jsonl")) continue;
        const path = join(root.path, entry.name);
        try {
          add(withVerifiedSource(path, (source) => describeSession(
            GenericJsonlAdapter.descriptorForFile(path), "generic", source,
            matchesWorkspace, matchesWorkspace ? realWorkspace : undefined,
          )));
        } catch {
          // The entry can change after readdir.
        }
      }
    } catch {
      // Ignore missing or unreadable directories.
    }
  }

  return [...sessions.values()]
    .sort((a, b) => Number(b.matchesWorkspace) - Number(a.matchesWorkspace) || b.updatedAt - a.updatedAt)
    .slice(0, Math.max(0, options.limit ?? 30));
}

export function pickBestWorkspaceSession(sessions: readonly DiscoveredSession[]): DiscoveredSession | undefined {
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
  windowMs = 5 * 60 * 1000,
): DiscoveryAnalysis {
  const candidates = sessions
    .filter((session) => session.matchesWorkspace && session.resolvable !== false)
    .sort((a, b) => b.updatedAt - a.updatedAt);
  const top = candidates[0];
  const recent = top ? candidates.filter((session) => session.updatedAt >= top.updatedAt - windowMs) : [];
  const ambiguous = recent.length >= 2;
  return {
    sessions: [...sessions],
    ambiguous,
    ambiguousIds: ambiguous ? recent.map((session) => session.id) : [],
    focusId: ambiguous ? null : top?.id ?? null,
  };
}

export async function resolveExplicitSourcePath(
  rawPath: string,
  options: { workspaceDir: string; consentStore?: DirectoryConsentStore },
): Promise<DiscoveredSession> {
  const workspace = canonicalDirectory(options.workspaceDir);
  if (!workspace) throw new Error("Cannot verify workspace directory");
  const suppliedPath = isAbsolute(rawPath) ? rawPath : `${workspace.path}${sep}${rawPath}`;
  const path = resolve(workspace.path, rawPath);
  if (!suppliedPath.endsWith(".jsonl")) throw new Error("Source path must be a .jsonl file");

  const { consentStore } = options;
  const consent = consentStore?.list().find((grant) =>
    isWithin(grant.realpath, path) && consentStore.hasValidConsent("antigravity", grant.realpath),
  );
  if (!consent && !isWithin(workspace.path, path)) {
    throw new Error("Cannot verify workspace for a source outside it without Antigravity directory consent");
  }
  return withVerifiedSource(path, (source, fd) => {
    if (consent) {
      const { root, allPathsInWorkspace } = metadataForAntigravity(fd, statSizeNumber(source.stat), workspace);
      if (!matchesAntigravityWorkspace(workspace, root, allPathsInWorkspace)) {
        throw new Error("Cannot verify Antigravity source belongs to this workspace");
      }
      return describeSession(
        AntigravityTranscriptAdapter.descriptorForFile(path),
        "antigravity",
        source,
        true,
        root,
        undefined,
        undefined,
        { path: consent.realpath, dev: consent.dev, ino: consent.ino },
      );
    }
    return describeSession(GenericJsonlAdapter.descriptorForFile(path), "generic", source, true, workspace);
  }, suppliedPath);
}
