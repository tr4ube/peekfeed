import type { RawAgentEvent } from "../core/model.ts";
import { normalizePathForMatch } from "../core/scope.ts";

export interface BlocklistOptions {
  extraDenyPatterns?: string[];
  /**
   * When true, non-secret template files like `.env.example` / `.env.sample` / `.env.template`
   * are exempted from the `.env*` path blocklist. Defaults to false (strictest).
   */
  allowEnvTemplates?: boolean;
}

const ENV_TEMPLATE_BASENAMES = new Set([".env.example", ".env.sample", ".env.template"]);

const ENV_DENY_PATTERNS: readonly string[] = [
  "**/.env",
  "**/.env.*",
];

const NON_ENV_DENY_PATTERNS: readonly string[] = [
  "**/.ssh/**",
  "**/*.pem",
  "**/*.key",
  "**/*.p12",
  "**/*.pfx",
  "**/*.jks",
  "**/*.kdbx",
  "**/id_rsa",
  "**/id_ed25519",
  "**/id_ecdsa",
  "**/id_dsa",
  "**/credentials.json",
  "**/.aws/credentials",
  "**/.kube/config",
  "**/.npmrc",
  "**/.netrc",
  "**/.pypirc",
  "**/.git-credentials",
  "**/auth.json",
  "**/secrets.json",
  "**/secrets.yaml",
  "**/secrets.yml",
  "**/.gemini/**",
  "**/.claude/**",
  "**/.codex/**",
  "**/.t3/**",
  "**/.peekfeed/**",
  "**/antigravity-acp/**",
  "**/handoffs/**",
  "**/T3-CONTEXT.md",
  "**/CLAUDE.local.md",
  "**/MEMORY.md",
  "**/memory/**",
];

function globToRegExp(glob: string): RegExp {
  const normalized = normalizePathForMatch(glob);
  let out = "^";
  let i = 0;

  while (i < normalized.length) {
    if (i > 0 && normalized.slice(i) === "/**") {
      out += "(?:/.*)?";
      break;
    }
    const ch = normalized[i]!;
    if (ch === "*") {
      if (normalized[i + 1] === "*") {
        if (normalized[i + 2] === "/") {
          out += "(?:.*/)?";
          i += 3;
        } else {
          out += ".*";
          i += 2;
        }
      } else {
        out += "[^/]*";
        i += 1;
      }
    } else if (ch === "?") {
      out += "[^/]";
      i += 1;
    } else if ("\\^$+?.()|[]{}".includes(ch)) {
      out += `\\${ch}`;
      i += 1;
    } else {
      out += ch;
      i += 1;
    }
  }

  out += "$";
  return new RegExp(out, "i");
}

function collapseSingleDotSegments(path: string): string {
  if (!path.includes(".")) {
    return path;
  }
  const leadingSlash = path.startsWith("/");
  const rawParts = (leadingSlash ? path.slice(1) : path).split("/");
  // Collapse redundant `.` segments while preserving `..` so traversal past denied dirs stays blocked.
  const parts = rawParts.filter((part) => part !== "" && part !== ".");
  if (parts.length === 0) {
    return leadingSlash ? "/" : ".";
  }
  return leadingSlash ? `/${parts.join("/")}` : parts.join("/");
}

function normalizeCandidatePath(rawPath: string): string {
  let normalized = normalizePathForMatch(rawPath.trim());
  if (normalized.startsWith("~/")) {
    normalized = `home/${normalized.slice(2)}`;
  }
  return collapseSingleDotSegments(normalized);
}

function getBasename(normalizedPath: string): string {
  const idx = normalizedPath.lastIndexOf("/");
  return idx === -1 ? normalizedPath : normalizedPath.slice(idx + 1);
}

function expandT3WorktreeCandidates(candidate: string): string[] {
  // User git checkouts created by T3 live under `.t3/worktrees/<project>/<branch>/...`.
  // Strip ONLY the first `.t3/worktrees/` segment while preserving any parent prefix (so denied
  // ancestors like `.ssh/.t3/worktrees/...` or `.t3/userdata/.t3/worktrees/...` remain blocked)
  // and requiring at least `<project>/<branch>` after it.
  // Also retain the worktree-relative `<project>/<branch>/...` form so anchored custom deny
  // patterns (e.g. `project/branch/private/**`) continue matching absolute worktree paths.
  if (/(?:^|\/)\.\.(?:\/|$)/.test(candidate)) {
    return [candidate];
  }
  const match = /^((?:.*?\/)?)\.t3\/worktrees\/([^/]+\/[^/]+(?:\/.*)?)$/i.exec(candidate);
  if (!match) {
    return [candidate];
  }
  const ancestorPreserving = `${match[1]}${match[2]}`;
  const worktreeRelative = match[2]!;
  return ancestorPreserving === worktreeRelative
    ? [ancestorPreserving]
    : [ancestorPreserving, worktreeRelative];
}

export class PathSourceBlocklist {
  private readonly compiledEnvPatterns: RegExp[];
  private readonly compiledStrictPatterns: RegExp[];
  private readonly allowEnvTemplates: boolean;

  constructor(options: BlocklistOptions = {}) {
    this.allowEnvTemplates = options.allowEnvTemplates ?? false;
    this.compiledEnvPatterns = ENV_DENY_PATTERNS.map(globToRegExp);
    this.compiledStrictPatterns = [
      ...NON_ENV_DENY_PATTERNS,
      ...(options.extraDenyPatterns ?? []),
    ].map(globToRegExp);
  }

  isBlockedPath(filePath: string): boolean {
    if (typeof filePath !== "string" || !filePath.trim()) {
      return false;
    }
    const candidates = expandT3WorktreeCandidates(normalizeCandidatePath(filePath));
    const basename = getBasename(candidates[0]!).toLowerCase();
    const matchForms = candidates.flatMap((candidate) =>
      candidate.startsWith("/") ? [candidate] : [candidate, `/${candidate}`],
    );

    // Denied directories / non-env artifacts always take precedence over env template exemptions.
    if (this.compiledStrictPatterns.some((regex) => matchForms.some((form) => regex.test(form)))) {
      return true;
    }

    if (this.allowEnvTemplates && ENV_TEMPLATE_BASENAMES.has(basename)) {
      return false;
    }

    return this.compiledEnvPatterns.some((regex) => matchForms.some((form) => regex.test(form)));
  }

  /**
   * Scans freeform command/tool strings for tokens referencing blocked paths or artifacts.
   */
  containsBlockedPathReference(text: string): boolean {
    if (!text.trim()) {
      return false;
    }
    const tokens = text.match(/[^\s"'`<>|;&()]+/g) ?? [];
    for (const rawToken of tokens) {
      const cleaned = rawToken.replace(/^[([{]+|[)\]},:;]+$/g, "");
      if (cleaned && this.isBlockedPath(cleaned)) {
        return true;
      }
      const eqIdx = cleaned.indexOf("=");
      if (eqIdx > 0 && eqIdx < cleaned.length - 1) {
        const rhs = cleaned.slice(eqIdx + 1);
        if (rhs && this.isBlockedPath(rhs)) {
          return true;
        }
      }
    }
    return false;
  }

  checkEvent(event: RawAgentEvent): { blocked: boolean; reason?: "blocked_path" | "blocked_source" } {
    const rawContext: unknown = event.context;
    if (
      rawContext !== undefined &&
      (rawContext === null || typeof rawContext !== "object" || Array.isArray(rawContext))
    ) {
      return { blocked: true, reason: "blocked_path" };
    }
    if (event.context?.observedPathsOverflowed) {
      return { blocked: true, reason: "blocked_path" };
    }
    const rawRepoPath: unknown = event.context?.repoPath;
    if (rawRepoPath !== undefined) {
      if (typeof rawRepoPath !== "string" || rawRepoPath.trim().length === 0 || this.isBlockedPath(rawRepoPath)) {
        return { blocked: true, reason: "blocked_path" };
      }
    }
    const rawSourcePath: unknown = event.context?.sourcePath;
    if (rawSourcePath !== undefined) {
      if (typeof rawSourcePath !== "string" || rawSourcePath.trim().length === 0 || this.isBlockedPath(rawSourcePath)) {
        return { blocked: true, reason: "blocked_path" };
      }
    }
    const rawExtraPaths: unknown = event.context?.extraPaths;
    if (rawExtraPaths !== undefined) {
      if (!Array.isArray(rawExtraPaths)) {
        return { blocked: true, reason: "blocked_path" };
      }
      for (let i = 0; i < rawExtraPaths.length; i += 1) {
        const path: unknown = rawExtraPaths[i];
        if (typeof path !== "string" || path.trim().length === 0 || this.isBlockedPath(path)) {
          return { blocked: true, reason: "blocked_path" };
        }
      }
    }

    if (event.kind === "message") {
      if (event.role === "system" || event.role === "developer" || event.isMemory) {
        return { blocked: true, reason: "blocked_source" };
      }
      return { blocked: false };
    }

    if (event.kind === "file_change") {
      const rawFilePath: unknown = event.filePath;
      if (typeof rawFilePath !== "string" || rawFilePath.trim().length === 0 || this.isBlockedPath(rawFilePath)) {
        return { blocked: true, reason: "blocked_path" };
      }
      return { blocked: false };
    }

    if (event.kind === "tool_call") {
      const rawFilePath: unknown = event.filePath;
      if (rawFilePath !== undefined) {
        if (typeof rawFilePath !== "string" || rawFilePath.trim().length === 0 || this.isBlockedPath(rawFilePath)) {
          return { blocked: true, reason: "blocked_path" };
        }
      }
      const rawCommand: unknown = event.command;
      if (rawCommand !== undefined) {
        if (typeof rawCommand !== "string" || this.containsBlockedPathReference(rawCommand)) {
          return { blocked: true, reason: "blocked_path" };
        }
      }
      return { blocked: false };
    }

    if (event.kind === "subagent_event") {
      const rawTouchedFiles: unknown = event.touchedFiles;
      if (rawTouchedFiles !== undefined) {
        if (!Array.isArray(rawTouchedFiles)) {
          return { blocked: true, reason: "blocked_path" };
        }
        for (let i = 0; i < rawTouchedFiles.length; i += 1) {
          const entry: unknown = rawTouchedFiles[i];
          if (typeof entry !== "string" || entry.trim().length === 0) {
            return { blocked: true, reason: "blocked_path" };
          }
        }
      }
      return { blocked: false };
    }

    return { blocked: false };
  }
}
