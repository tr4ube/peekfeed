import { lstatSync, readlinkSync, realpathSync } from "node:fs";
import { dirname, isAbsolute, join, parse, relative, resolve, sep } from "node:path";
import type { RawAgentEvent } from "../core/model.ts";
import { normalizePathForMatch } from "../core/scope.ts";

const MAX_SYMLINK_HOPS = 40;

export interface BlocklistResolveOptions {
  basePath?: string;
  baseDirs?: readonly string[];
  /**
   * Additional root directories used only for workspace-relative canonical pattern checks
   * (without resolving relative target paths against them).
   */
  canonicalBaseDirs?: readonly string[];
  /**
   * When true (used for attachment paths), a dangling symlink or unreadable symlink/ancestor
   * fails closed as blocked.
   */
  failClosedOnUnresolvableSymlink?: boolean;
}

export interface CheckEventOptions {
  workspaceRoot?: string;
}

function isValidPathString(value: unknown): value is string {
  return typeof value === "string" && value.length > 0 && !value.includes("\0");
}

function isWithinDir(root: string, candidate: string): boolean {
  const rel = relative(root, candidate);
  return rel !== ".." && !rel.startsWith(`..${sep}`) && !isAbsolute(rel);
}

function splitPathSegments(pathWithoutRoot: string): string[] {
  return pathWithoutRoot
    .split(sep === "/" ? "/" : /[/\\]/)
    .filter((segment) => segment.length > 0 && segment !== ".");
}

export function collectBlocklistBaseDirs(
  event: RawAgentEvent,
  workspaceRoot?: string,
): string[] {
  const bases: string[] = [];
  const pushUnique = (dir: string): void => {
    if (dir && !bases.includes(dir)) {
      bases.push(dir);
    }
  };
  const validWorkspaceRoot = isValidPathString(workspaceRoot) ? workspaceRoot : undefined;
  const rawRepoPath: unknown = event.context?.repoPath;
  if (isValidPathString(rawRepoPath)) {
    if (isAbsolute(rawRepoPath)) {
      pushUnique(rawRepoPath);
    } else if (validWorkspaceRoot) {
      pushUnique(
        `${validWorkspaceRoot}${validWorkspaceRoot.endsWith(sep) ? "" : sep}${rawRepoPath}`,
      );
    }
  }
  if (validWorkspaceRoot) {
    pushUnique(validWorkspaceRoot);
  }
  return bases;
}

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
  let normalized = normalizePathForMatch(rawPath);
  if (normalized.startsWith("~/")) {
    normalized = `home/${normalized.slice(2)}`;
  }
  return collapseSingleDotSegments(normalized);
}

function collapseDotDotSegments(normalized: string): string | null {
  if (!/(?:^|\/)\.\.(?:\/|$)/.test(normalized)) {
    return null;
  }
  const leadingSlash = normalized.startsWith("/");
  const rawParts = (leadingSlash ? normalized.slice(1) : normalized).split("/");
  const stack: string[] = [];
  for (const part of rawParts) {
    if (part === "" || part === ".") {
      continue;
    }
    if (part === "..") {
      if (stack.length > 0 && stack[stack.length - 1] !== "..") {
        // Never pop past a Windows drive root (e.g. `C:/..`).
        if (stack.length === 1 && !leadingSlash && /^[A-Za-z]:$/.test(stack[0]!)) {
          return null;
        }
        stack.pop();
      } else {
        if (leadingSlash) {
          return null;
        }
        stack.push("..");
      }
    } else {
      stack.push(part);
    }
  }
  if (stack.length === 0) {
    return leadingSlash ? "/" : ".";
  }
  return leadingSlash ? `/${stack.join("/")}` : stack.join("/");
}

function isRelativePathForBlocklist(rawPath: string): boolean {
  if (!isValidPathString(rawPath)) {
    return false;
  }
  return !(
    rawPath.startsWith("/") ||
    rawPath.startsWith("\\") ||
    rawPath === "~" ||
    rawPath.startsWith("~/") ||
    rawPath.startsWith("~\\") ||
    /^[A-Za-z]:/.test(rawPath)
  );
}

function joinBaseAndRelative(basePath: string, relativePath: string): string {
  const joinSep = basePath.endsWith("/") || basePath.endsWith("\\") ? "" : "/";
  return `${basePath}${joinSep}${relativePath}`;
}

function getBasename(normalizedPath: string): string {
  const idx = normalizedPath.lastIndexOf("/");
  return idx === -1 ? normalizedPath : normalizedPath.slice(idx + 1);
}

function staysWithinWorktreeRoot(rest: string): boolean {
  if (!rest) {
    return true;
  }
  let depth = 0;
  for (const part of rest.split("/")) {
    if (part === "" || part === ".") {
      continue;
    }
    depth += part === ".." ? -1 : 1;
    if (depth < 0) {
      return false;
    }
  }
  return true;
}

function expandT3WorktreeCandidates(candidate: string): string[] {
  // User git checkouts created by T3 live under `.t3/worktrees/<project>/<branch>/...`.
  // Strip ONLY the first `.t3/worktrees/` segment while preserving any parent prefix (so denied
  // ancestors like `.ssh/.t3/worktrees/...` or `.t3/userdata/.t3/worktrees/...` remain blocked)
  // and requiring at least `<project>/<branch>` after it.
  // Also retain the worktree-relative `<project>/<branch>/...` form so anchored custom deny
  // patterns (e.g. `project/branch/private/**`) continue matching absolute worktree paths.
  // Refuse to strip whenever `..` appears before the worktree root or escapes past `<project>/<branch>`.
  const match = /^((?:.*?\/)?)\.t3\/worktrees\/([^/]+)\/([^/]+)(\/.*)?$/i.exec(candidate);
  if (!match) {
    return [candidate];
  }
  const prefix = match[1]!;
  const project = match[2]!;
  const branch = match[3]!;
  const rest = match[4] ?? "";
  if (
    /(?:^|\/)\.\.(?:\/|$)/.test(prefix) ||
    project === "." ||
    project === ".." ||
    branch === "." ||
    branch === ".." ||
    !staysWithinWorktreeRoot(rest)
  ) {
    return [candidate];
  }
  const worktreeRelative = `${project}/${branch}${rest}`;
  const ancestorPreserving = `${prefix}${worktreeRelative}`;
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

  private isSingleCandidateBlocked(candidate: string): boolean {
    const candidates = expandT3WorktreeCandidates(candidate);
    const basename = getBasename(candidates[0]!).toLowerCase();
    const matchForms = candidates.flatMap((item) =>
      item.startsWith("/") ? [item] : [item, `/${item}`],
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

  private isNormalizedCandidateBlocked(normalized: string): boolean {
    if (this.isSingleCandidateBlocked(normalized)) {
      return true;
    }
    const collapsed = collapseDotDotSegments(normalized);
    if (collapsed !== null && collapsed !== normalized && this.isSingleCandidateBlocked(collapsed)) {
      return true;
    }
    return false;
  }

  isBlockedPath(filePath: string, basePath?: string): boolean {
    if (typeof filePath !== "string" || filePath.length === 0) {
      return false;
    }
    if (filePath.includes("\0")) {
      return true;
    }
    if (this.isNormalizedCandidateBlocked(normalizeCandidatePath(filePath))) {
      return true;
    }
    if (
      typeof basePath === "string" &&
      basePath.length > 0 &&
      isRelativePathForBlocklist(filePath)
    ) {
      if (basePath.includes("\0")) {
        return true;
      }
      const joined = joinBaseAndRelative(basePath, filePath);
      if (this.isNormalizedCandidateBlocked(normalizeCandidatePath(joined))) {
        return true;
      }
    }
    return false;
  }

  /**
   * Checks BOTH the supplied path spelling AND its filesystem symlink/realpath resolution
   * (including intermediate symlink targets, chained symlinks, and canonicalized workspace-relative
   * forms) against the blocklist.
   */
  isBlockedResolvedPath(filePath: string, options: BlocklistResolveOptions = {}): boolean {
    if (typeof filePath !== "string" || filePath.length === 0) {
      return false;
    }
    if (filePath.includes("\0")) {
      return true;
    }
    if (this.isBlockedPath(filePath, options.basePath)) {
      return true;
    }

    const baseDirs = (options.baseDirs ?? []).filter(
      (dir): dir is string => isValidPathString(dir),
    );
    const canonicalBaseInputs = [
      ...baseDirs,
      ...(options.canonicalBaseDirs ?? []).filter((dir): dir is string => isValidPathString(dir)),
    ];
    const canonicalBases: string[] = [];
    for (const base of canonicalBaseInputs) {
      const absBase = isAbsolute(base) ? base : resolve(base);
      try {
        const canonical = realpathSync.native(absBase);
        if (!canonicalBases.includes(canonical)) {
          canonicalBases.push(canonical);
        }
      } catch {
        // Ignore unresolvable base dir here; target inspection handles it.
      }
    }

    const isAnyCandidateBlocked = (candidate: string): boolean => {
      if (this.isBlockedPath(candidate)) {
        return true;
      }
      for (const cBase of canonicalBases) {
        if (isWithinDir(cBase, candidate)) {
          const rel = relative(cBase, candidate);
          if (rel && this.isBlockedPath(rel)) {
            return true;
          }
        }
      }
      return false;
    };

    const targets: string[] = [];
    const pushTarget = (t: string): void => {
      if (t && !targets.includes(t)) {
        targets.push(t);
      }
    };

    if (isAbsolute(filePath)) {
      pushTarget(filePath);
    } else {
      for (const base of baseDirs) {
        const absBase = isAbsolute(base) ? base : resolve(base);
        pushTarget(`${absBase}${absBase.endsWith(sep) ? "" : sep}${filePath}`);
      }
    }

    if (targets.length === 0) {
      return false;
    }

    const failClosed = options.failClosedOnUnresolvableSymlink ?? false;

    for (const target of targets) {
      if (this.inspectTargetSymlinksAndRealpath(target, isAnyCandidateBlocked, failClosed)) {
        return true;
      }
    }

    return false;
  }

  private inspectTargetSymlinksAndRealpath(
    target: string,
    isAnyCandidateBlocked: (candidate: string) => boolean,
    failClosedOnUnresolvableSymlink: boolean,
  ): boolean {
    const parsedRoot = parse(target).root;
    const root = parsedRoot || (sep === "/" ? "/" : resolve("."));
    let current = root;
    const queue = splitPathSegments(parsedRoot ? target.slice(parsedRoot.length) : target);
    let hops = 0;
    let pendingLinkSegments = 0;
    let brokeEarly = false;

    while (queue.length > 0) {
      const seg = queue.shift()!;
      if (seg === "..") {
        current = dirname(current);
        if (pendingLinkSegments > 0) {
          pendingLinkSegments -= 1;
        }
        continue;
      }

      const nextPath = current === root ? `${root}${seg}` : join(current, seg);
      let st: ReturnType<typeof lstatSync>;
      try {
        st = lstatSync(nextPath);
      } catch (err) {
        const code = (err as NodeJS.ErrnoException)?.code;
        if (code === "ENOENT") {
          const unresolvedFull = queue.length > 0 ? join(nextPath, ...queue) : nextPath;
          if (isAnyCandidateBlocked(nextPath) || isAnyCandidateBlocked(unresolvedFull)) {
            return true;
          }
          if (pendingLinkSegments > 0 && failClosedOnUnresolvableSymlink) {
            return true;
          }
          brokeEarly = true;
          break;
        }
        if (failClosedOnUnresolvableSymlink) {
          return true;
        }
        brokeEarly = true;
        break;
      }

      if (st.isSymbolicLink()) {
        hops += 1;
        if (hops > MAX_SYMLINK_HOPS) {
          return true;
        }
        let linkTarget: string;
        try {
          linkTarget = readlinkSync(nextPath);
        } catch {
          if (failClosedOnUnresolvableSymlink) {
            return true;
          }
          brokeEarly = true;
          break;
        }

        if (this.isBlockedPath(linkTarget)) {
          return true;
        }
        const hopDest = isAbsolute(linkTarget)
          ? linkTarget
          : resolve(dirname(nextPath), linkTarget);
        if (isAnyCandidateBlocked(hopDest)) {
          return true;
        }
        if (queue.length > 0) {
          const fullThroughHop = join(hopDest, ...queue);
          if (isAnyCandidateBlocked(fullThroughHop)) {
            return true;
          }
        }

        if (pendingLinkSegments > 0) {
          pendingLinkSegments -= 1;
        }
        if (isAbsolute(linkTarget)) {
          const linkRoot = parse(linkTarget).root || "/";
          const linkSegs = splitPathSegments(linkTarget.slice(linkRoot.length));
          current = linkRoot;
          queue.unshift(...linkSegs);
          pendingLinkSegments += linkSegs.length;
        } else {
          const linkSegs = splitPathSegments(linkTarget);
          current = dirname(nextPath);
          queue.unshift(...linkSegs);
          pendingLinkSegments += linkSegs.length;
        }
        continue;
      }

      current = nextPath;
      if (pendingLinkSegments > 0) {
        pendingLinkSegments -= 1;
      }
    }

    if (!brokeEarly && isAnyCandidateBlocked(current)) {
      return true;
    }

    try {
      const resolved = realpathSync.native(target);
      if (isAnyCandidateBlocked(resolved)) {
        return true;
      }
    } catch (err) {
      const code = (err as NodeJS.ErrnoException)?.code;
      if (code !== "ENOENT" && failClosedOnUnresolvableSymlink) {
        return true;
      }
    }

    return false;
  }

  /**
   * Scans freeform command/tool strings for tokens referencing blocked paths or artifacts,
   * checking both lexical patterns and symlink/realpath targets against any provided working
   * directories while safely tolerating non-existent operand tokens.
   */
  containsBlockedPathReference(
    text: string,
    basePathOrOptions?: string | BlocklistResolveOptions,
  ): boolean {
    if (!text.trim()) {
      return false;
    }

    const resolveOptions: BlocklistResolveOptions =
      typeof basePathOrOptions === "string"
        ? {
            basePath: basePathOrOptions,
            baseDirs:
              isValidPathString(basePathOrOptions) && isAbsolute(basePathOrOptions)
                ? [basePathOrOptions]
                : [],
          }
        : (basePathOrOptions ?? {});

    const lexicalBases: string[] = [];
    const addLexicalBase = (candidate: string | undefined): void => {
      if (isValidPathString(candidate) && !lexicalBases.includes(candidate)) {
        lexicalBases.push(candidate);
      }
    };
    addLexicalBase(resolveOptions.basePath);
    for (const dir of resolveOptions.baseDirs ?? []) {
      addLexicalBase(dir);
    }

    const resolveBaseDirs: string[] = [];
    for (const dir of resolveOptions.baseDirs ?? []) {
      if (isValidPathString(dir) && !resolveBaseDirs.includes(dir)) {
        resolveBaseDirs.push(dir);
      }
    }
    if (
      resolveBaseDirs.length === 0 &&
      isValidPathString(resolveOptions.basePath) &&
      isAbsolute(resolveOptions.basePath)
    ) {
      resolveBaseDirs.push(resolveOptions.basePath);
    }

    const checkedCandidates = new Set<string>();
    const isCandidateBlocked = (candidate: string): boolean => {
      if (!candidate || checkedCandidates.has(candidate)) {
        return false;
      }
      checkedCandidates.add(candidate);
      for (const lexicalBase of lexicalBases) {
        if (this.isBlockedPath(candidate, lexicalBase)) {
          return true;
        }
      }
      return this.isBlockedResolvedPath(candidate, {
        basePath: resolveOptions.basePath,
        baseDirs: resolveBaseDirs,
        canonicalBaseDirs: resolveOptions.canonicalBaseDirs,
        failClosedOnUnresolvableSymlink: resolveOptions.failClosedOnUnresolvableSymlink,
      });
    };

    const tokens = text.match(/[^\s"'`<>|;&()]+/g) ?? [];
    for (const rawToken of tokens) {
      const cleaned = rawToken.replace(/^[([{]+|[)\]},:;]+$/g, "");
      if (cleaned && isCandidateBlocked(cleaned)) {
        return true;
      }
      const eqIdx = cleaned.indexOf("=");
      if (eqIdx > 0 && eqIdx < cleaned.length - 1) {
        const rhs = cleaned.slice(eqIdx + 1);
        if (rhs && isCandidateBlocked(rhs)) {
          return true;
        }
      }
    }

    const quotedRegex = /"([^"\r\n]+)"|'([^'\r\n]+)'/g;
    let quotedMatch: RegExpExecArray | null;
    while ((quotedMatch = quotedRegex.exec(text)) !== null) {
      const quoted = (quotedMatch[1] ?? quotedMatch[2] ?? "").trim();
      if (quoted && isCandidateBlocked(quoted)) {
        return true;
      }
    }

    return false;
  }

  checkEvent(
    event: RawAgentEvent,
    options: CheckEventOptions = {},
  ): { blocked: boolean; reason?: "blocked_path" | "blocked_source" } {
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
    const workspaceBaseDirs = isValidPathString(options.workspaceRoot)
      ? [options.workspaceRoot]
      : [];
    const rawRepoPath: unknown = event.context?.repoPath;
    let eventRepoPath: string | undefined;
    if (rawRepoPath !== undefined) {
      if (
        !isValidPathString(rawRepoPath) ||
        this.isBlockedResolvedPath(rawRepoPath, { baseDirs: workspaceBaseDirs })
      ) {
        return { blocked: true, reason: "blocked_path" };
      }
      eventRepoPath = rawRepoPath;
    }
    const baseDirs = collectBlocklistBaseDirs(event, options.workspaceRoot);
    const rawSourcePath: unknown = event.context?.sourcePath;
    if (rawSourcePath !== undefined) {
      if (
        !isValidPathString(rawSourcePath) ||
        this.isBlockedResolvedPath(rawSourcePath, { basePath: eventRepoPath, baseDirs })
      ) {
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
        if (
          !isValidPathString(path) ||
          this.isBlockedResolvedPath(path, { basePath: eventRepoPath, baseDirs })
        ) {
          return { blocked: true, reason: "blocked_path" };
        }
      }
    }

    let cachedCommandBases:
      | { lexicalBases: string[]; resolveBases: string[] }
      | undefined;
    const getCommandBases = (): { lexicalBases: string[]; resolveBases: string[] } => {
      if (cachedCommandBases) {
        return cachedCommandBases;
      }
      const lexicalBases: string[] = [];
      const resolveBases: string[] = [];
      const addLexicalBase = (candidate: string | undefined): void => {
        if (isValidPathString(candidate) && !lexicalBases.includes(candidate)) {
          lexicalBases.push(candidate);
        }
      };
      const addResolveBase = (candidate: string | undefined): void => {
        if (!isValidPathString(candidate) || !isAbsolute(candidate)) {
          return;
        }
        if (!resolveBases.includes(candidate)) {
          resolveBases.push(candidate);
        }
        addLexicalBase(candidate);
        try {
          const real = realpathSync.native(candidate);
          if (!resolveBases.includes(real)) {
            resolveBases.push(real);
          }
          addLexicalBase(real);
        } catch {
          // Ignore unresolvable cwd; lexical base path is still checked.
        }
      };

      const validWorkspaceRoot = isValidPathString(options.workspaceRoot)
        ? options.workspaceRoot
        : undefined;
      const primaryCommandBase =
        eventRepoPath !== undefined
          ? isAbsolute(eventRepoPath)
            ? eventRepoPath
            : validWorkspaceRoot && isAbsolute(validWorkspaceRoot)
              ? `${validWorkspaceRoot}${validWorkspaceRoot.endsWith(sep) ? "" : sep}${eventRepoPath}`
              : eventRepoPath
          : validWorkspaceRoot;

      addLexicalBase(eventRepoPath);
      addLexicalBase(primaryCommandBase);
      addResolveBase(primaryCommandBase);

      if (Array.isArray(rawExtraPaths)) {
        for (const extra of rawExtraPaths) {
          if (!isValidPathString(extra)) continue;
          addLexicalBase(extra);
          if (isAbsolute(extra)) {
            addResolveBase(extra);
          } else if (primaryCommandBase && isAbsolute(primaryCommandBase)) {
            addResolveBase(
              `${primaryCommandBase}${primaryCommandBase.endsWith(sep) ? "" : sep}${extra}`,
            );
          } else if (validWorkspaceRoot && isAbsolute(validWorkspaceRoot)) {
            addResolveBase(
              `${validWorkspaceRoot}${validWorkspaceRoot.endsWith(sep) ? "" : sep}${extra}`,
            );
          }
        }
      }

      cachedCommandBases = { lexicalBases, resolveBases };
      return cachedCommandBases;
    };

    const isCommandBlocked = (rawCommand: unknown): boolean => {
      if (typeof rawCommand !== "string") {
        return true;
      }
      const { lexicalBases, resolveBases } = getCommandBases();
      if (
        this.containsBlockedPathReference(rawCommand, {
          basePath: lexicalBases[0],
          baseDirs: resolveBases,
          canonicalBaseDirs: workspaceBaseDirs,
        })
      ) {
        return true;
      }
      for (let i = 1; i < lexicalBases.length; i += 1) {
        const lexicalBase = lexicalBases[i]!;
        if (
          !resolveBases.includes(lexicalBase) &&
          this.containsBlockedPathReference(rawCommand, lexicalBase)
        ) {
          return true;
        }
      }
      return false;
    };

    const rawExtraCommands: unknown = event.context?.extraCommands;
    if (rawExtraCommands !== undefined) {
      if (!Array.isArray(rawExtraCommands)) {
        return { blocked: true, reason: "blocked_path" };
      }
      for (let i = 0; i < rawExtraCommands.length; i += 1) {
        if (isCommandBlocked(rawExtraCommands[i])) {
          return { blocked: true, reason: "blocked_path" };
        }
      }
    }

    if (event.kind === "message") {
      const normalizedRole =
        typeof event.role === "string" ? event.role.trim().toLowerCase() : "";
      if (normalizedRole === "system" || normalizedRole === "developer" || event.isMemory) {
        return { blocked: true, reason: "blocked_source" };
      }
      return { blocked: false };
    }

    if (event.kind === "file_change") {
      const rawFilePath: unknown = event.filePath;
      if (
        !isValidPathString(rawFilePath) ||
        this.isBlockedResolvedPath(rawFilePath, { basePath: eventRepoPath, baseDirs })
      ) {
        return { blocked: true, reason: "blocked_path" };
      }
      return { blocked: false };
    }

    if (event.kind === "tool_call") {
      const rawFilePath: unknown = event.filePath;
      if (rawFilePath !== undefined) {
        if (
          !isValidPathString(rawFilePath) ||
          this.isBlockedResolvedPath(rawFilePath, { basePath: eventRepoPath, baseDirs })
        ) {
          return { blocked: true, reason: "blocked_path" };
        }
      }
      const rawCommand: unknown = event.command;
      if (rawCommand !== undefined && isCommandBlocked(rawCommand)) {
        return { blocked: true, reason: "blocked_path" };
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
          if (
            !isValidPathString(entry) ||
            this.isBlockedResolvedPath(entry, { basePath: eventRepoPath, baseDirs })
          ) {
            return { blocked: true, reason: "blocked_path" };
          }
        }
      }
      return { blocked: false };
    }

    return { blocked: false };
  }
}
