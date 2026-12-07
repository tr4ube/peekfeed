import { lstatSync, realpathSync } from "node:fs";
import { basename, dirname, isAbsolute, join, sep } from "node:path";
import type { RawAgentEvent } from "../core/model.ts";
import {
  joinPreservingSegments,
  normalizePathForMatch,
  resolvePathForMatch,
} from "../core/scope.ts";

export interface BlocklistOptions {
  extraDenyPatterns?: string[];
  /**
   * When true, non-secret template files like `.env.example` / `.env.sample` / `.env.template`
   * are exempted from the `.env*` path blocklist. Defaults to false (strictest).
   */
  allowEnvTemplates?: boolean;
  /**
   * Optional workspace root used as a fallback anchor when resolving relative event paths
   * for anchored/canonical blocklist checks.
   */
  workspaceRoot?: string;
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
  return new RegExp(out, "is");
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
  const match = /^((?:.*?\/)?)\.t3\/worktrees\/([^/]+\/[^/]+(?:\/.*)?)$/is.exec(candidate);
  if (!match) {
    return [candidate];
  }
  const ancestorPreserving = `${match[1]}${match[2]}`;
  const worktreeRelative = match[2]!;
  return ancestorPreserving === worktreeRelative
    ? [ancestorPreserving]
    : [ancestorPreserving, worktreeRelative];
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

function isAbsoluteOrHomePath(rawPath: string): boolean {
  const trimmed = rawPath.trim();
  return (
    trimmed.startsWith("/") ||
    trimmed.startsWith("\\") ||
    /^[A-Za-z]:/.test(trimmed) ||
    trimmed.startsWith("~/") ||
    trimmed.startsWith("~\\")
  );
}

function isLocalAbsoluteFsPath(rawPath: string): boolean {
  if (!rawPath || rawPath.includes("\0")) {
    return false;
  }
  if (sep === "/") {
    return rawPath.startsWith("/") && !/^\/\/[^/]/.test(rawPath);
  }
  return isAbsolute(rawPath);
}

function joinLexicalForBlocklist(basePath: string, relPath: string): string {
  const endsWithSep = basePath.endsWith("/") || basePath.endsWith("\\");
  return endsWithSep ? `${basePath}${relPath}` : `${basePath}/${relPath}`;
}

function tryCanonicalizeForBlocklist(
  fsPath: string,
): { canonical: string | null; blockedBySymlinkError: boolean } {
  if (!isLocalAbsoluteFsPath(fsPath)) {
    return { canonical: null, blockedBySymlinkError: false };
  }
  const missingParts: string[] = [];
  let ancestor = fsPath;
  while (true) {
    try {
      const canonical = realpathSync.native(ancestor);
      return {
        canonical: join(canonical, ...missingParts.reverse()),
        blockedBySymlinkError: false,
      };
    } catch (error) {
      const code = (error as NodeJS.ErrnoException)?.code;
      if (code === "ELOOP") {
        return { canonical: null, blockedBySymlinkError: true };
      }
      if (code !== "ENOENT") {
        return { canonical: null, blockedBySymlinkError: false };
      }
      const parent = dirname(ancestor);
      const name = basename(ancestor);
      try {
        if (lstatSync(ancestor, { throwIfNoEntry: false })) {
          // Dangling symlink (lstat finds entry, realpath gets ENOENT): fail closed.
          return { canonical: null, blockedBySymlinkError: true };
        }
      } catch {
        return { canonical: null, blockedBySymlinkError: true };
      }
      if (parent === ancestor || name === "..") {
        return { canonical: null, blockedBySymlinkError: false };
      }
      if (name !== ".") {
        missingParts.push(name);
      }
      ancestor = parent;
    }
  }
}

export class PathSourceBlocklist {
  private readonly compiledEnvPatterns: RegExp[];
  private readonly compiledStrictPatterns: RegExp[];
  private readonly allowEnvTemplates: boolean;
  private readonly workspaceRoot?: string;

  constructor(options: BlocklistOptions = {}) {
    this.allowEnvTemplates = options.allowEnvTemplates ?? false;
    this.workspaceRoot =
      typeof options.workspaceRoot === "string" && options.workspaceRoot.trim() !== ""
        ? options.workspaceRoot
        : undefined;
    this.compiledEnvPatterns = ENV_DENY_PATTERNS.map(globToRegExp);
    this.compiledStrictPatterns = [
      ...NON_ENV_DENY_PATTERNS,
      ...(options.extraDenyPatterns ?? []),
    ].map(globToRegExp);
  }

  private isBlockedRawPath(filePath: string): boolean {
    if (!filePath.trim()) {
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
   * Resolves the effective base path for relative path fields on `event` (combining
   * `event.context.repoPath` with the pipeline's `workspaceRoot` when applicable).
   */
  resolveEventBasePath(event: RawAgentEvent): string | undefined {
    const rawContext = event.context as unknown;
    if (isRecord(rawContext) && typeof rawContext.repoPath === "string" && rawContext.repoPath.trim() !== "") {
      const repoPath = rawContext.repoPath;
      if (!isAbsoluteOrHomePath(repoPath) && this.workspaceRoot) {
        return isLocalAbsoluteFsPath(this.workspaceRoot)
          ? joinPreservingSegments(this.workspaceRoot, repoPath)
          : joinLexicalForBlocklist(this.workspaceRoot, repoPath);
      }
      return repoPath;
    }
    return this.workspaceRoot;
  }

  /**
   * Checks a path against deny rules across three representations:
   * (a) original spelling (preserving traversal like `../.env` or `.ssh/../foo`),
   * (b) `basePath`-anchored & lexically resolved path (e.g. `repoPath: "/ws/.aws"` + `"credentials"`),
   * (c) canonical destination on disk via realpath/ancestor resolution (catching symlinks to denied targets).
   */
  isBlockedPath(filePath: string, basePath?: string): boolean {
    if (typeof filePath !== "string") {
      return true;
    }
    if (!filePath.trim()) {
      return false;
    }

    // (a) Original spelling.
    if (this.isBlockedRawPath(filePath)) {
      return true;
    }

    // (b) Anchored & lexically resolved path.
    const hasBase = typeof basePath === "string" && basePath.trim() !== "";
    const isAbsOrHome = isAbsoluteOrHomePath(filePath);
    let lexicalCandidate: string | null = null;
    if (!isAbsOrHome && hasBase) {
      const anchored = joinLexicalForBlocklist(basePath.trim(), filePath.trim());
      lexicalCandidate = resolvePathForMatch(anchored) ?? anchored;
      if (this.isBlockedRawPath(lexicalCandidate)) {
        return true;
      }
    } else {
      const trimmedPath = filePath.trim();
      const resolved = resolvePathForMatch(trimmedPath);
      if (resolved && resolved !== trimmedPath) {
        lexicalCandidate = resolved;
        if (this.isBlockedRawPath(resolved)) {
          return true;
        }
      }
    }

    // (c) Canonical destination on disk (resolving symlinks and existing ancestors).
    const fsTargets: string[] = [];
    if (isLocalAbsoluteFsPath(filePath)) {
      fsTargets.push(filePath);
    } else if (!isAbsOrHome && hasBase && isLocalAbsoluteFsPath(basePath)) {
      fsTargets.push(joinPreservingSegments(basePath, filePath));
    }
    if (lexicalCandidate && isLocalAbsoluteFsPath(lexicalCandidate) && !fsTargets.includes(lexicalCandidate)) {
      fsTargets.push(lexicalCandidate);
    }

    for (const fsTarget of fsTargets) {
      const { canonical, blockedBySymlinkError } = tryCanonicalizeForBlocklist(fsTarget);
      if (blockedBySymlinkError) {
        return true;
      }
      if (canonical !== null && this.isBlockedRawPath(canonical)) {
        return true;
      }
    }

    return false;
  }

  /**
   * Scans freeform command/tool strings for tokens referencing blocked paths or artifacts.
   * Fails closed on defined non-string commands.
   */
  containsBlockedPathReference(text: string, basePath?: string): boolean {
    if (typeof text !== "string") {
      return true;
    }
    if (!text.trim()) {
      return false;
    }
    const tokens = text.match(/[^\s"'`<>|;&()]+/g) ?? [];
    for (const rawToken of tokens) {
      const cleaned = rawToken.replace(/^[([{]+|[)\]},:;]+$/g, "");
      if (cleaned && this.isBlockedPath(cleaned, basePath)) {
        return true;
      }
      const eqIdx = cleaned.indexOf("=");
      if (eqIdx > 0 && eqIdx < cleaned.length - 1) {
        const rhs = cleaned.slice(eqIdx + 1);
        if (rhs && this.isBlockedPath(rhs, basePath)) {
          return true;
        }
      }
    }
    return false;
  }

  checkEvent(event: RawAgentEvent): { blocked: boolean; reason?: "blocked_path" | "blocked_source" } {
    const rawContext = event.context as unknown;
    if (
      rawContext !== undefined &&
      (rawContext === null || typeof rawContext !== "object" || Array.isArray(rawContext))
    ) {
      return { blocked: true, reason: "blocked_path" };
    }
    if (event.context?.observedPathsOverflowed) {
      return { blocked: true, reason: "blocked_path" };
    }
    if (
      event.context &&
      event.context.repoPath !== undefined &&
      this.isBlockedPath(event.context.repoPath, this.workspaceRoot)
    ) {
      return { blocked: true, reason: "blocked_path" };
    }
    const eventBasePath = this.resolveEventBasePath(event);
    if (
      event.context &&
      event.context.sourcePath !== undefined &&
      this.isBlockedPath(event.context.sourcePath, eventBasePath)
    ) {
      return { blocked: true, reason: "blocked_path" };
    }
    if (event.context && event.context.extraPaths !== undefined) {
      const extraPaths = event.context.extraPaths as unknown;
      if (!Array.isArray(extraPaths)) {
        return { blocked: true, reason: "blocked_path" };
      }
      for (let i = 0; i < extraPaths.length; i += 1) {
        if (this.isBlockedPath(extraPaths[i] as string, eventBasePath)) {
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
      if (this.isBlockedPath(event.filePath, eventBasePath)) {
        return { blocked: true, reason: "blocked_path" };
      }
      return { blocked: false };
    }

    if (event.kind === "tool_call") {
      if (event.filePath !== undefined && this.isBlockedPath(event.filePath, eventBasePath)) {
        return { blocked: true, reason: "blocked_path" };
      }
      if (
        event.command !== undefined &&
        (typeof event.command !== "string" || this.containsBlockedPathReference(event.command, eventBasePath))
      ) {
        return { blocked: true, reason: "blocked_path" };
      }
      return { blocked: false };
    }

    return { blocked: false };
  }
}
