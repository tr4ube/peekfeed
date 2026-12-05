import { createHash } from "node:crypto";
import { closeSync, constants, fstatSync, openSync, readdirSync, readSync, realpathSync } from "node:fs";
import { homedir } from "node:os";
import { basename, dirname, isAbsolute, join, relative, resolve, sep } from "node:path";
import { AntigravityTranscriptAdapter } from "./antigravity.ts";
import { ClaudeCodeAdapter } from "./claude.ts";
import { CodexCliAdapter } from "./codex.ts";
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
  sourceLocation: string;
}

export interface DiscoverSessionsOptions {
  workspaceDir?: string;
  claudeProjectsDir?: string;
  codexSessionsDir?: string;
  /** Opt-in Antigravity brain/transcripts directory (never scanned silently by default). */
  antigravityBrainDir?: string;
  genericDirs?: string[];
  includeDefaultAgentDirs?: boolean;
  limit?: number;
}

// Read up to 64 KiB so large Codex `session_meta` lines (> 4 KiB) are not dropped.
const METADATA_BYTES = 64 * 1024;

function isWithin(root: string, path: string): boolean {
  const remainder = relative(root, path);
  return remainder !== ".." && !remainder.startsWith(`..${sep}`) && !isAbsolute(remainder);
}

function safeSourceLocation(root: string, path: string): string | undefined {
  try {
    const source = realpathSync(path);
    if (isWithin(root, source)) return source;
  } catch {
    // Files can disappear during discovery.
  }
}

function metadataForFile(
  filePath: string,
  agent: "claude" | "codex",
): { cwd?: string; branch?: string } {
  let fd: number | undefined;
  try {
    fd = openSync(filePath, constants.O_RDONLY | constants.O_NONBLOCK);
    const stat = fstatSync(fd);
    if (!stat.isFile()) return {};
    const buffer = Buffer.alloc(METADATA_BYTES);
    const bytesRead = readSync(fd, buffer, 0, buffer.length, 0);
    const lines = buffer.toString("utf8", 0, bytesRead).split("\n");
    if (bytesRead < stat.size) lines.pop();

    let cwd: string | undefined;
    let branch: string | undefined;
    for (const line of lines) {
      try {
        const record = JSON.parse(line);
        if (agent === "codex" && record?.type !== "session_meta") continue;
        const metadata = agent === "codex" ? record?.payload : record;
        const path = metadata?.cwd ?? metadata?.projectPath;
        const gitBranch = agent === "codex" ? metadata?.git?.branch : metadata?.gitBranch;
        if (typeof path === "string" && isAbsolute(path)) cwd ??= resolve(path);
        if (typeof gitBranch === "string" && gitBranch) branch ??= gitBranch;
        if (cwd && branch) break;
      } catch {
        // Skip malformed lines.
      }
    }
    return { cwd, branch };
  } catch {
    return {};
  } finally {
    if (fd !== undefined) closeSync(fd);
  }
}

function metadataForAntigravity(filePath: string): { cwd?: string } {
  let fd: number | undefined;
  try {
    fd = openSync(filePath, constants.O_RDONLY | constants.O_NONBLOCK | (constants.O_NOFOLLOW ?? 0));
    const stat = fstatSync(fd);
    if (!stat.isFile() || stat.size === 0) return {};
    const length = Math.min(stat.size, METADATA_BYTES);
    const buffer = Buffer.alloc(length);
    const bytesRead = readSync(fd, buffer, 0, length, stat.size - length);
    const lines = buffer.toString("utf8", 0, bytesRead).split("\n");
    if (stat.size > length) lines.shift();

    for (let i = lines.length - 1; i >= 0; i -= 1) {
      const line = lines[i]?.trim();
      if (!line) continue;
      try {
        const record = JSON.parse(line);
        if (record?.type !== "PLANNER_RESPONSE" || !Array.isArray(record.tool_calls)) continue;
        for (const call of record.tool_calls) {
          const args = call?.args;
          if (!args || typeof args !== "object") continue;
          const rawCwd = typeof args.Cwd === "string" && isAbsolute(args.Cwd) ? args.Cwd : undefined;
          if (rawCwd) return { cwd: resolve(rawCwd) };
          const rawPath = typeof args.Path === "string" && isAbsolute(args.Path) ? args.Path : undefined;
          if (rawPath) return { cwd: resolve(dirname(rawPath)) };
        }
      } catch {
        // Skip malformed lines.
      }
    }
    return {};
  } catch {
    return {};
  } finally {
    if (fd !== undefined) closeSync(fd);
  }
}

function canonicalDirectory(path: string): string | undefined {
  try {
    return realpathSync(path);
  } catch {
    return undefined;
  }
}

export async function discoverSessions(options: DiscoverSessionsOptions = {}): Promise<DiscoveredSession[]> {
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

  const add = (
    descriptor: SessionDescriptor,
    agent: DiscoveredAgentKind,
    sourceLocation: string,
    matchesWorkspace: boolean,
    branch?: string,
    workspaceHint?: string,
    resolvedWorkspaceDir?: string,
  ) => {
    const id = createHash("sha256").update(`${agent}:${sourceLocation}`).digest("hex").slice(0, 32);
    if (!matchesWorkspace && sessions.get(id)?.matchesWorkspace) return;
    sessions.set(id, {
      id,
      agent,
      sessionId: descriptor.sessionId,
      title: descriptor.title ?? descriptor.sessionId,
      updatedAt: descriptor.updatedAt ?? 0,
      matchesWorkspace,
      branch,
      workspaceHint,
      resolvedWorkspaceDir,
      sourceLocation,
    });
  };

  const discoverAgent = async (agent: "claude" | "codex", dir: string | undefined) => {
    if (dir === undefined) return;
    const root = canonicalDirectory(dir);
    if (root === undefined) return;
    const adapter = agent === "claude"
      ? new ClaudeCodeAdapter({ projectsDir: root })
      : new CodexCliAdapter({ sessionsDir: root });

    for (const descriptor of await adapter.discoverSessions()) {
      const source = safeSourceLocation(root, descriptor.sourceLocation);
      if (source === undefined) continue;
      const { cwd, branch } = metadataForFile(source, agent);
      // Require canonical containment on disk — never rely on lossy path encoding or lexical symlinks.
      const realCwd = cwd ? canonicalDirectory(cwd) : undefined;
      const matchesWorkspace = Boolean(realWorkspace && realCwd && isWithin(realWorkspace, realCwd));
      const workspaceHint = realCwd ? basename(realCwd) : cwd ? basename(cwd) : undefined;
      add(descriptor, agent, source, matchesWorkspace, branch, workspaceHint, realCwd);
    }
  };

    const discoverAntigravity = async (dir: string | undefined) => {
    if (dir === undefined) return;
    const root = canonicalDirectory(dir);
    if (root === undefined) return;
    const adapter = new AntigravityTranscriptAdapter({ brainDir: root });
    for (const descriptor of await adapter.discoverSessions()) {
      const source = safeSourceLocation(root, descriptor.sourceLocation);
      if (source === undefined) continue;
      const { cwd } = metadataForAntigravity(source);
      const realCwd = cwd ? canonicalDirectory(cwd) : undefined;
      const matchesWorkspace = Boolean(realWorkspace && realCwd && isWithin(realWorkspace, realCwd));
      const workspaceHint = realCwd ? basename(realCwd) : cwd ? basename(cwd) : undefined;
      add(descriptor, "antigravity", source, matchesWorkspace, undefined, workspaceHint, realCwd);
    }
  };

  await Promise.all([
    discoverAgent("claude", claudeDir),
    discoverAgent("codex", codexDir),
    discoverAntigravity(options.antigravityBrainDir),
  ]);

  // Only the workspace-local scan is implicit. Explicit generic roots can live elsewhere.
  const genericDirs = new Set([...(options.genericDirs ?? []), workspaceStreamDir].map((path) => resolve(path)));
  for (const dir of genericDirs) {
    const root = canonicalDirectory(dir);
    if (root === undefined) continue;
    const matchesWorkspace = dir === workspaceStreamDir;
    if (matchesWorkspace && (!realWorkspace || root !== join(realWorkspace, ".peekfeed"))) continue;
    try {
      for (const entry of readdirSync(root, { withFileTypes: true })) {
        if (!entry.isFile() || !entry.name.endsWith(".jsonl")) continue;
        const source = join(root, entry.name);
        const descriptor = GenericJsonlAdapter.descriptorForFile(source);
        add(
          descriptor,
          "generic",
          source,
          matchesWorkspace,
          undefined,
          matchesWorkspace ? basename(workspaceDir) : undefined,
          matchesWorkspace ? realWorkspace : undefined,
        );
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
    if (session.matchesWorkspace && (!best || session.updatedAt > best.updatedAt)) {
      best = session;
    }
  }
  return best;
}
