import { lstatSync, realpathSync } from "node:fs";
import { basename, dirname, isAbsolute, join, relative, resolve, sep } from "node:path";
import type { RawAgentEvent } from "../core/model.ts";
import {
  isWithin,
  joinPreservingSegments,
  normalizePathForMatch,
  resolvePathForMatch,
} from "../core/scope.ts";

export interface BlocklistFsOps {
  realpathSync: (path: string) => string;
  lstatSync: (path: string) => { isSymbolicLink(): boolean } | undefined;
}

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
  /**
   * Optional filesystem hooks for deterministic testing (defaults to `node:fs`).
   */
  fsOps?: Partial<BlocklistFsOps>;
}

const DEFAULT_BLOCKLIST_FS_OPS: BlocklistFsOps = {
  realpathSync: (path) => realpathSync.native(path),
  lstatSync: (path) => lstatSync(path, { throwIfNoEntry: false }),
};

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

function normalizeLiteralCandidate(rawPath: string): string {
  return collapseSingleDotSegments(normalizePathForMatch(rawPath));
}

function normalizeTrimmedTildeCandidate(rawPath: string): string | null {
  const trimmed = rawPath.trim();
  if (!trimmed) {
    return null;
  }
  let normalized = normalizePathForMatch(trimmed);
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

function isAbsolutePathSpelling(rawPath: string): boolean {
  return rawPath.startsWith("/") || rawPath.startsWith("\\") || /^[A-Za-z]:/.test(rawPath);
}

function isLocalAbsoluteFsPath(rawPath: string): boolean {
  if (!rawPath || rawPath.includes("\0")) {
    return false;
  }
  if (process.platform !== "win32") {
    return rawPath.startsWith("/");
  }
  return isAbsolute(rawPath);
}

function normalizeLocalFsPath(rawPath: string): string {
  if (process.platform !== "win32" && rawPath.startsWith("//")) {
    return rawPath.replace(/^\/+/, "/");
  }
  return rawPath;
}

function joinLexicalForBlocklist(basePath: string, relPath: string): string {
  const endsWithSep = basePath.endsWith("/") || basePath.endsWith("\\");
  return endsWithSep ? `${basePath}${relPath}` : `${basePath}/${relPath}`;
}

function tryCanonicalizeForBlocklist(
  fsPath: string,
  fsOps: BlocklistFsOps,
): { canonicalPaths: string[]; blockedByError: boolean } {
  if (!isLocalAbsoluteFsPath(fsPath)) {
    return { canonicalPaths: [], blockedByError: false };
  }
  const missingParts: string[] = [];
  let ancestor = normalizeLocalFsPath(fsPath);
  let sawNotDir = false;
  while (true) {
    try {
      const canonical = fsOps.realpathSync(ancestor);
      const full =
        missingParts.length === 0 ? canonical : join(canonical, ...[...missingParts].reverse());
      const canonicalPaths = sawNotDir && full !== canonical ? [canonical, full] : [full];
      return { canonicalPaths, blockedByError: false };
    } catch (error) {
      const code = (error as NodeJS.ErrnoException)?.code;
      if (code !== "ENOENT" && code !== "ENOTDIR") {
        // EACCES, EPERM, ELOOP, ENAMETOOLONG, EIO, or any other unverifiable fs error: fail closed.
        return { canonicalPaths: [], blockedByError: true };
      }
      if (code === "ENOTDIR") {
        sawNotDir = true;
      }
      const parent = dirname(ancestor);
      const name = basename(ancestor);
      try {
        if (fsOps.lstatSync(ancestor)) {
          // Dangling symlink (lstat finds entry, realpath gets ENOENT/ENOTDIR): fail closed.
          return { canonicalPaths: [], blockedByError: true };
        }
      } catch (lstatError) {
        const lstatCode = (lstatError as NodeJS.ErrnoException)?.code;
        if (lstatCode !== "ENOENT" && !(code === "ENOTDIR" && lstatCode === "ENOTDIR")) {
          return { canonicalPaths: [], blockedByError: true };
        }
      }
      if (parent === ancestor) {
        return { canonicalPaths: [], blockedByError: true };
      }
      if (name === "..") {
        try {
          if (fsOps.lstatSync(parent)) {
            return { canonicalPaths: [], blockedByError: true };
          }
        } catch (parentError) {
          const parentCode = (parentError as NodeJS.ErrnoException)?.code;
          if (parentCode !== "ENOENT" && parentCode !== "ENOTDIR") {
            return { canonicalPaths: [], blockedByError: true };
          }
        }
        return { canonicalPaths: [], blockedByError: false };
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
  private readonly fsOps: BlocklistFsOps;

  constructor(options: BlocklistOptions = {}) {
    this.allowEnvTemplates = options.allowEnvTemplates ?? false;
    this.workspaceRoot =
      typeof options.workspaceRoot === "string" && options.workspaceRoot.length > 0
        ? options.workspaceRoot
        : undefined;
    this.fsOps = {
      realpathSync: options.fsOps?.realpathSync ?? DEFAULT_BLOCKLIST_FS_OPS.realpathSync,
      lstatSync: options.fsOps?.lstatSync ?? DEFAULT_BLOCKLIST_FS_OPS.lstatSync,
    };
    this.compiledEnvPatterns = ENV_DENY_PATTERNS.map(globToRegExp);
    this.compiledStrictPatterns = [
      ...NON_ENV_DENY_PATTERNS,
      ...(options.extraDenyPatterns ?? []),
    ].map(globToRegExp);
  }

  private isBlockedNormalizedCandidate(normalized: string): boolean {
    if (!normalized) {
      return false;
    }
    const candidates = expandT3WorktreeCandidates(normalized);
    const base = getBasename(candidates[0]!).toLowerCase();
    const matchForms = candidates.flatMap((candidate) =>
      candidate.startsWith("/") ? [candidate] : [candidate, `/${candidate}`],
    );

    // Denied directories / non-env artifacts always take precedence over env template exemptions.
    if (this.compiledStrictPatterns.some((regex) => matchForms.some((form) => regex.test(form)))) {
      return true;
    }

    if (this.allowEnvTemplates && ENV_TEMPLATE_BASENAMES.has(base)) {
      return false;
    }

    return this.compiledEnvPatterns.some((regex) => matchForms.some((form) => regex.test(form)));
  }

  private isBlockedRawPath(filePath: string): boolean {
    if (filePath.length === 0) {
      return false;
    }
    const literal = normalizeLiteralCandidate(filePath);
    if (this.isBlockedNormalizedCandidate(literal)) {
      return true;
    }
    const trimmedTilde = normalizeTrimmedTildeCandidate(filePath);
    if (trimmedTilde !== null && trimmedTilde !== literal && this.isBlockedNormalizedCandidate(trimmedTilde)) {
      return true;
    }
    return false;
  }

  private isBlockedRelativeToAnchor(candidatePath: string, anchor: string): boolean {
    // Check raw prefix-stripped relative tail first so dot-segment traversal through a denied
    // workspace-relative directory (e.g. `<ws>/private/../public/ok.txt`) stays blocked.
    const normCandidate = normalizePathForMatch(candidatePath);
    const normAnchor = normalizePathForMatch(anchor);
    const anchorPrefix = normAnchor === "/" ? "/" : `${normAnchor}/`;
    if (normCandidate.startsWith(anchorPrefix)) {
      const rawRel = normCandidate.slice(anchorPrefix.length);
      if (rawRel.length > 0 && this.isBlockedRawPath(rawRel)) {
        return true;
      }
    }
    // Also check the lexically resolved relative path (e.g. `<ws>/sub/../private/link.txt`).
    if (isWithin(anchor, candidatePath)) {
      const rel = relative(anchor, candidatePath);
      if (rel.length > 0 && this.isBlockedRawPath(rel)) {
        return true;
      }
    }
    return false;
  }

  /**
   * Resolves the effective base path for relative path fields on `event` (combining
   * `event.context.repoPath` with the pipeline's `workspaceRoot` when applicable).
   */
  resolveEventBasePath(event: RawAgentEvent): string | undefined {
    const rawContext = event.context as unknown;
    if (isRecord(rawContext) && typeof rawContext.repoPath === "string" && rawContext.repoPath.length > 0) {
      const repoPath = rawContext.repoPath;
      if (!isAbsolutePathSpelling(repoPath) && this.workspaceRoot) {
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
   * (a) original spelling (both raw literal and trimmed/tilde-expanded, preserving traversal),
   * (b) `basePath`-anchored & lexically resolved path (e.g. `repoPath: "/ws/.aws"` + `"credentials"`,
   *     including literal relative `~/...` and whitespace-only filenames without trimming),
   * (c) canonical destination on disk via realpath/ancestor resolution (catching symlinks to denied
   *     targets and failing closed on unverifiable filesystem errors such as EACCES/ELOOP).
   */
  isBlockedPath(filePath: string, basePath?: string): boolean {
    if (typeof filePath !== "string" || filePath.includes("\0")) {
      return true;
    }
    if (filePath.length === 0) {
      return false;
    }

    // (a) Original spelling (both untrimmed literal and trimmed/tilde-expanded forms).
    if (this.isBlockedRawPath(filePath)) {
      return true;
    }

    const trimmed = filePath.trim();
    if (trimmed.startsWith("~/") || trimmed.startsWith("~\\")) {
      const tildeExpanded = `home/${normalizePathForMatch(trimmed).slice(2)}`;
      const resolvedTilde = resolvePathForMatch(tildeExpanded);
      if (resolvedTilde && this.isBlockedRawPath(resolvedTilde)) {
        return true;
      }
    }

    // (b) Anchored & lexically resolved path (preserve exact raw spelling; never trim away filenames).
    // When `basePath` is omitted, fall back to `this.workspaceRoot` so direct calls to
    // `isBlockedPath(relPath)` / `containsBlockedPathReference(...)` still resolve relative symlinks.
    const effectiveBasePath =
      typeof basePath === "string" && basePath.length > 0
        ? !isAbsolutePathSpelling(basePath) && this.workspaceRoot
          ? isLocalAbsoluteFsPath(this.workspaceRoot)
            ? joinPreservingSegments(this.workspaceRoot, basePath)
            : joinLexicalForBlocklist(this.workspaceRoot, basePath)
          : basePath
        : this.workspaceRoot;
    const hasBase = typeof effectiveBasePath === "string" && effectiveBasePath.length > 0;
    const localBasePath =
      typeof basePath === "string" && basePath.length > 0
        ? isLocalAbsoluteFsPath(basePath)
          ? basePath
          : this.workspaceRoot &&
              isLocalAbsoluteFsPath(this.workspaceRoot) &&
              (process.platform !== "win32" || !isAbsolutePathSpelling(basePath))
            ? joinPreservingSegments(this.workspaceRoot, basePath)
            : undefined
        : this.workspaceRoot && isLocalAbsoluteFsPath(this.workspaceRoot)
          ? this.workspaceRoot
          : undefined;
    const isAbs = isAbsolutePathSpelling(filePath);
    let lexicalCandidate: string | null = null;
    if (!isAbs && hasBase) {
      const anchored = joinLexicalForBlocklist(effectiveBasePath, filePath);
      lexicalCandidate = resolvePathForMatch(normalizeLocalFsPath(anchored)) ?? anchored;
      if (this.isBlockedRawPath(lexicalCandidate)) {
        return true;
      }
    } else {
      const lexicalInput = normalizeLocalFsPath(filePath);
      const resolved = resolvePathForMatch(lexicalInput);
      if (resolved && resolved !== filePath) {
        lexicalCandidate = resolved;
        if (this.isBlockedRawPath(resolved)) {
          return true;
        }
      }
      if (trimmed.length > 0 && trimmed !== filePath) {
        const resolvedTrimmed = resolvePathForMatch(normalizeLocalFsPath(trimmed));
        if (resolvedTrimmed && this.isBlockedRawPath(resolvedTrimmed)) {
          return true;
        }
      }
    }

    // (c) Lexical workspace-relative & canonical on-disk checks (resolving symlinks and ancestors).
    const fsTargets: string[] = [];
    const addFsTarget = (candidate: string): void => {
      const normalized = normalizeLocalFsPath(candidate);
      if (!fsTargets.includes(normalized)) {
        fsTargets.push(normalized);
      }
    };
    const addLocalCandidate = (candidate: string): void => {
      if (isLocalAbsoluteFsPath(candidate)) {
        addFsTarget(candidate);
        return;
      }
      if (localBasePath && (process.platform !== "win32" || !isAbsolutePathSpelling(candidate))) {
        addFsTarget(joinPreservingSegments(localBasePath, candidate));
        if (process.platform !== "win32") {
          addFsTarget(resolve(normalizeLocalFsPath(localBasePath), candidate));
        }
      }
    };
    addLocalCandidate(filePath);
    if (trimmed.length > 0 && trimmed !== filePath) {
      addLocalCandidate(trimmed);
    }
    if (lexicalCandidate && isLocalAbsoluteFsPath(lexicalCandidate)) {
      addFsTarget(lexicalCandidate);
    }

    const anchorCandidates: string[] = [];
    if (this.workspaceRoot && isLocalAbsoluteFsPath(this.workspaceRoot)) {
      anchorCandidates.push(normalizeLocalFsPath(this.workspaceRoot));
    }
    if (localBasePath) {
      const normalizedBase = normalizeLocalFsPath(localBasePath);
      if (!anchorCandidates.includes(normalizedBase)) {
        anchorCandidates.push(normalizedBase);
      }
    }
    let canonicalAnchors: string[] | null = null;
    const getCanonicalAnchors = (): { anchors: string[]; blockedByError: boolean } => {
      if (canonicalAnchors !== null) {
        return { anchors: canonicalAnchors, blockedByError: false };
      }
      const resolved: string[] = [];
      for (const anchor of anchorCandidates) {
        const anchorResult = tryCanonicalizeForBlocklist(anchor, this.fsOps);
        if (anchorResult.blockedByError) {
          return { anchors: [], blockedByError: true };
        }
        for (const c of anchorResult.canonicalPaths) {
          if (!resolved.includes(c)) {
            resolved.push(c);
          }
        }
      }
      canonicalAnchors = resolved;
      return { anchors: resolved, blockedByError: false };
    };

    for (const fsTarget of fsTargets) {
      // Check workspace-relative deny patterns BEFORE symlink resolution so an absolute path
      // inside a denied workspace-relative prefix (e.g. `<ws>/private/link-to-benign.txt`)
      // is blocked even if the symlink points to a benign file outside `private/`.
      if (anchorCandidates.length > 0) {
        for (const anchor of anchorCandidates) {
          if (this.isBlockedRelativeToAnchor(fsTarget, anchor)) {
            return true;
          }
        }
        const anchorInfo = getCanonicalAnchors();
        if (anchorInfo.blockedByError) {
          return true;
        }
        for (const canonicalAnchor of anchorInfo.anchors) {
          if (this.isBlockedRelativeToAnchor(fsTarget, canonicalAnchor)) {
            return true;
          }
        }
        const parentDir = dirname(fsTarget);
        const leafName = basename(fsTarget);
        if (parentDir !== fsTarget && leafName !== "" && leafName !== "." && leafName !== "..") {
          const parentResult = tryCanonicalizeForBlocklist(parentDir, this.fsOps);
          if (parentResult.blockedByError) {
            return true;
          }
          for (const canonicalParent of parentResult.canonicalPaths) {
            const unfollowedLeaf = join(canonicalParent, leafName);
            for (const canonicalAnchor of anchorInfo.anchors) {
              if (this.isBlockedRelativeToAnchor(unfollowedLeaf, canonicalAnchor)) {
                return true;
              }
            }
          }
        }
      }

      const { canonicalPaths, blockedByError } = tryCanonicalizeForBlocklist(fsTarget, this.fsOps);
      if (blockedByError) {
        return true;
      }
      for (const canonical of canonicalPaths) {
        if (this.isBlockedRawPath(canonical)) {
          return true;
        }
        if (anchorCandidates.length > 0) {
          const anchorInfo = getCanonicalAnchors();
          if (anchorInfo.blockedByError) {
            return true;
          }
          for (const canonicalAnchor of anchorInfo.anchors) {
            if (this.isBlockedRelativeToAnchor(canonical, canonicalAnchor)) {
              return true;
            }
          }
        }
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
    // Also inspect quoted arguments so whitespace-only or space-bearing filenames (e.g. `cat " "`)
    // are canonicalized and checked against deny rules.
    const quotedRe = /"([^"\\]*(?:\\.[^"\\]*)*)"|'([^']*)'/g;
    let match: RegExpExecArray | null;
    while ((match = quotedRe.exec(text)) !== null) {
      const quoted = match[1] ?? match[2] ?? "";
      if (quoted.length > 0 && this.isBlockedPath(quoted, basePath)) {
        return true;
      }
    }
    return false;
  }

  private isBlockedStructuredPath(value: unknown, basePath?: string): boolean {
    if (typeof value !== "string" || value.length === 0) {
      return true;
    }
    return this.isBlockedPath(value, basePath);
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
      this.isBlockedStructuredPath(event.context.repoPath, this.workspaceRoot)
    ) {
      return { blocked: true, reason: "blocked_path" };
    }
    const eventBasePath = this.resolveEventBasePath(event);
    if (
      event.context &&
      event.context.sourcePath !== undefined &&
      this.isBlockedStructuredPath(event.context.sourcePath, eventBasePath)
    ) {
      return { blocked: true, reason: "blocked_path" };
    }
    if (event.context && event.context.extraPaths !== undefined) {
      const extraPaths = event.context.extraPaths as unknown;
      if (!Array.isArray(extraPaths)) {
        return { blocked: true, reason: "blocked_path" };
      }
      for (let i = 0; i < extraPaths.length; i += 1) {
        if (this.isBlockedStructuredPath(extraPaths[i], eventBasePath)) {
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
      if (this.isBlockedStructuredPath(event.filePath, eventBasePath)) {
        return { blocked: true, reason: "blocked_path" };
      }
      return { blocked: false };
    }

    if (event.kind === "tool_call") {
      if (event.filePath !== undefined && this.isBlockedStructuredPath(event.filePath, eventBasePath)) {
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
