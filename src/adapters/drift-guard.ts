import { lstatSync, readlinkSync, realpathSync } from "node:fs";
import { posix, win32 } from "node:path";
import type { RawAgentEvent } from "../core/model.ts";
import {
  canonicalizePath,
  hasUnpairedUtf16Surrogate,
  isValidWin32CanonicalSegment,
  isWin32LocalDrivePath,
  isWin32VerbatimPath,
  isWithin,
  joinPreservingSegments,
  MAX_ATTACHMENTS_PER_EVENT,
  normalizeWin32LookupSegment,
  type ScopeFsOps,
  type ScopeLstatResult,
  type ScopeRuntimeOptions,
  type Win32HandleStepResult,
  type Win32HandleTraversalOps,
  type Win32RootOpenResult,
} from "../core/scope.ts";
import { getDefaultWin32HandleOps } from "../core/win32-handle-ops.ts";

export { canonicalizePath, isWithin };

const MAX_SYMLINK_HOPS = 40;
const MAX_WALK_STEPS = 4096;

const DEFAULT_DRIFT_FS_OPS: ScopeFsOps = {
  realpathSync: (path) => realpathSync.native(path),
  lstatSync: (path) => lstatSync(path, { throwIfNoEntry: false }),
  readlinkSync: (path) => readlinkSync(path, "utf8"),
};

function resolveDriftFsOps(
  overrides?: Partial<ScopeFsOps>,
  platform: NodeJS.Platform = process.platform,
): ScopeFsOps {
  if (!overrides) {
    if (platform === "win32") {
      return {
        ...DEFAULT_DRIFT_FS_OPS,
        win32HandleOps: getDefaultWin32HandleOps(),
      };
    }
    return DEFAULT_DRIFT_FS_OPS;
  }
  return {
    realpathSync: overrides.realpathSync ?? DEFAULT_DRIFT_FS_OPS.realpathSync,
    lstatSync: overrides.lstatSync ?? DEFAULT_DRIFT_FS_OPS.lstatSync,
    readlinkSync: overrides.readlinkSync ?? DEFAULT_DRIFT_FS_OPS.readlinkSync,
    win32HandleOps: overrides.win32HandleOps,
  };
}

export type DriftCheckResult =
  | { allowed: true }
  | { allowed: false; reason: "workspace_drift"; offendingPath: string };

export interface PosixWorkspaceIdentity {
  dev: number | bigint;
  ino: number | bigint;
}

export interface DriftGuardOptions extends ScopeRuntimeOptions {
  /**
   * Optional lexical workspace alias prefixes (e.g. `/tmp/project` when the canonical workspace
   * root is `/private/tmp/project`). On POSIX, an alias prefix is accepted ONLY after verifying
   * via `realpathSync` that it resolves to the fixed canonical workspace root; descendants after
   * that prefix are walked component-by-component strictly inside that fixed canonical root.
   */
  workspaceAliases?: readonly string[];
  /**
   * Optional pinned POSIX directory identity (`dev`, `ino`) captured once at share / guard
   * creation time. When provided, containment fails closed if the canonical workspace root
   * disappears, becomes a symlink or non-directory, or changes device/inode identity.
   */
  workspaceIdentity?: PosixWorkspaceIdentity;
  /**
   * When true, the pinned POSIX canonical workspace root must continue to exist on disk; `ENOENT`
   * fails closed as `workspace_drift` instead of allowing virtual path checks.
   */
  requireExistingWorkspace?: boolean;
  /**
   * When true, every alias in `workspaceAliases` was verified at guard creation time and must
   * continue to resolve to the fixed canonical workspace root; if any pinned alias disappears or
   * resolves elsewhere, containment fails closed as `workspace_drift`.
   */
  requirePinnedAliases?: boolean;
}

export interface WorkspaceDriftGuard {
  readonly canonicalWorkspaceRoot: string;
  readonly workspaceAliases: readonly string[];
  verifyEvent(event: RawAgentEvent): DriftCheckResult;
  verifyBatch(events: readonly RawAgentEvent[]): DriftCheckResult;
}

/** Placeholder offending path reported when a call's observed-path list overflowed. */
export const OVERFLOW_OFFENDING_PATH = "(observed paths overflow)";

/** Placeholder offending path reported when a message's attachment list exceeds the bound. */
export const ATTACHMENTS_OVERFLOW_OFFENDING_PATH = "(attachments overflow)";

function getRelativeBaseDepth(
  canonicalWorkspaceRoot: string,
  relativeBase: string,
  platform: NodeJS.Platform,
): number | null {
  if (!isWithin(canonicalWorkspaceRoot, relativeBase, platform)) {
    return null;
  }
  const pathApi = platform === "win32" ? win32 : posix;
  const rel = pathApi.relative(canonicalWorkspaceRoot, relativeBase);
  if (rel === "" || rel === ".") {
    return 0;
  }
  if (rel === ".." || rel.startsWith(`..${pathApi.sep}`) || pathApi.isAbsolute(rel)) {
    return null;
  }
  let depth = 0;
  for (const part of rel.split(platform === "win32" ? /[/\\]/ : "/")) {
    if (part === "" || part === ".") continue;
    if (part === "..") return null;
    depth += 1;
  }
  return depth;
}

function escapesWorkspaceRelativeRoot(
  path: string,
  initialDepth: number,
  platform: NodeJS.Platform,
): boolean {
  let depth = initialDepth;
  for (const part of path.split(platform === "win32" ? /[/\\]/ : "/")) {
    if (part === "" || part === ".") continue;
    depth += part === ".." ? -1 : 1;
    if (depth < 0) return true;
  }
  return false;
}

function isUnsafeOrCrossPlatformPath(path: string, platform: NodeJS.Platform): boolean {
  if (path === "" || path.includes("\0")) return true;
  if (platform !== "win32") {
    if (/^[A-Za-z]:/.test(path) || path.startsWith("\\") || /^\/\/[^/]/.test(path)) {
      return true;
    }
    return false;
  }
  // On Win32, reject UNC (`\\server\share`, `//server/share`, `/\server\share`, `\/server/share`),
  // non-drive device namespaces (`\\?\UNC\...`, `\\.\pipe\...`, `\\?\GLOBALROOT\...`, ...),
  // current-drive-rooted paths (`\foo`, `/foo`), and drive-relative paths (`C:`, `C:foo`)
  // BEFORE any filesystem syscall.
  if (/^[\\/]{2}/.test(path)) {
    return !isWin32LocalDrivePath(path);
  }
  if (/^[\\/]/.test(path)) {
    return true;
  }
  if (/^[A-Za-z]:/.test(path)) {
    return !/^[A-Za-z]:[\\/]/.test(path);
  }
  return false;
}

function describeInvalidPath(value: unknown): string {
  if (typeof value === "string") return value;
  if (value === null) return "null";
  if (typeof value === "number" || typeof value === "boolean" || typeof value === "bigint") {
    return String(value);
  }
  return `(invalid path: ${typeof value})`;
}

function driftResult(offendingPath: unknown): DriftCheckResult {
  return {
    allowed: false,
    reason: "workspace_drift",
    offendingPath: describeInvalidPath(offendingPath),
  };
}

function parseWin32LocalDrivePath(
  rawPath: string,
): { root: string; segments: string[]; isVerbatim: boolean } | null {
  if (
    !rawPath ||
    rawPath.includes("\0") ||
    hasUnpairedUtf16Surrogate(rawPath) ||
    !isWin32LocalDrivePath(rawPath)
  ) {
    return null;
  }
  const isVerbatim = isWin32VerbatimPath(rawPath);
  let winPath = rawPath.replaceAll("/", "\\");
  const device = /^\\\\[?.]\\(.*)$/s.exec(winPath);
  if (device) {
    winPath = device[1]!;
  }
  const drive = /^([A-Za-z]:)\\(.*)$/s.exec(winPath);
  if (!drive) {
    return null;
  }
  return {
    root: `${drive[1]!.toUpperCase()}\\`,
    segments: drive[2]!.split("\\"),
    isVerbatim,
  };
}

function parseAbsoluteLocalPath(
  rawPath: string,
  platform: NodeJS.Platform,
): { root: string; segments: string[] } | null {
  if (!rawPath || rawPath.includes("\0")) {
    return null;
  }
  if (platform === "win32") {
    return parseWin32LocalDrivePath(rawPath);
  }
  if (!rawPath.startsWith("/") || /^\/\/[^/]/.test(rawPath)) {
    return null;
  }
  return {
    root: "/",
    segments: rawPath.split("/"),
  };
}

function normalizeWorkspaceRootForCheck(
  canonicalWorkspaceRoot: string,
  platform: NodeJS.Platform,
): string | null {
  if (platform !== "win32") {
    const parsed = parseAbsoluteLocalPath(canonicalWorkspaceRoot, platform);
    if (!parsed) {
      return null;
    }
    const parts: string[] = [];
    for (const segment of parsed.segments) {
      if (segment === "" || segment === ".") {
        continue;
      }
      if (segment === "..") {
        return null;
      }
      parts.push(segment);
    }
    return parts.length === 0 ? "/" : posix.join("/", ...parts);
  }
  const parsed = parseWin32LocalDrivePath(canonicalWorkspaceRoot);
  if (!parsed) {
    return null;
  }
  const parts: string[] = [];
  for (const segment of parsed.segments) {
    if (segment === "" || segment === ".") {
      continue;
    }
    if (segment === "..") {
      return null;
    }
    parts.push(segment);
  }
  return parts.length === 0 ? parsed.root : win32.join(parsed.root, ...parts);
}

interface WalkState {
  currentCanonical: string;
  missingParts: string[];
  enteredWorkspace: boolean;
}

interface WalkBounds {
  hops: number;
  steps: number;
}

interface VerifiedPosixAlias {
  path: string;
  segments: string[];
}

function normalizePosixWorkspaceAlias(rawAlias: string): VerifiedPosixAlias | null {
  if (typeof rawAlias !== "string" || isUnsafeOrCrossPlatformPath(rawAlias, "linux")) {
    return null;
  }
  const parsed = parseAbsoluteLocalPath(rawAlias, "linux");
  if (!parsed) {
    return null;
  }
  const segments: string[] = [];
  for (const seg of parsed.segments) {
    if (seg === "" || seg === ".") {
      continue;
    }
    if (seg === "..") {
      return null;
    }
    segments.push(seg);
  }
  if (segments.length === 0) {
    return null;
  }
  return {
    path: posix.join("/", ...segments),
    segments,
  };
}

function matchPosixAliasPrefix(
  pathSegments: readonly string[],
  verifiedAliases: readonly VerifiedPosixAlias[],
): string[] | null {
  for (const alias of verifiedAliases) {
    let matched = 0;
    let i = 0;
    let failed = false;
    while (i < pathSegments.length && matched < alias.segments.length) {
      const seg = pathSegments[i]!;
      i += 1;
      if (seg === "" || seg === ".") {
        continue;
      }
      if (seg === ".." || seg !== alias.segments[matched]) {
        failed = true;
        break;
      }
      matched += 1;
    }
    if (!failed && matched === alias.segments.length) {
      return pathSegments.slice(i);
    }
  }
  return null;
}

type PosixWorkspaceContextResult =
  | { ok: true; canonicalRoot: string; verifiedAliases: VerifiedPosixAlias[] }
  | { ok: false; offendingPath: string };

function verifyPosixWorkspaceIdentity(
  canonicalRoot: string,
  fsOps: ScopeFsOps,
  expectedIdentity?: PosixWorkspaceIdentity,
): boolean {
  let stat: ScopeLstatResult | undefined;
  try {
    stat = fsOps.lstatSync(canonicalRoot);
  } catch {
    return false;
  }
  if (!stat || stat.isSymbolicLink()) {
    return false;
  }
  if (typeof stat.isDirectory === "function" && !stat.isDirectory()) {
    return false;
  }
  if (expectedIdentity) {
    if (stat.dev === undefined || stat.ino === undefined) {
      return false;
    }
    if (stat.dev !== expectedIdentity.dev || stat.ino !== expectedIdentity.ino) {
      return false;
    }
  }
  return true;
}

function resolvePosixWorkspaceContext(
  fixedCanonicalRoot: string,
  fsOps: ScopeFsOps,
  options?: DriftGuardOptions,
): PosixWorkspaceContextResult {
  const requireExisting =
    options?.requireExistingWorkspace === true ||
    options?.workspaceIdentity !== undefined ||
    options?.requirePinnedAliases === true;
  const requirePinnedAliases = options?.requirePinnedAliases === true;

  let workspaceExists = true;
  try {
    const realRoot = fsOps.realpathSync(fixedCanonicalRoot);
    if (
      typeof realRoot !== "string" ||
      isUnsafeOrCrossPlatformPath(realRoot, "linux") ||
      !posix.isAbsolute(realRoot) ||
      realRoot !== fixedCanonicalRoot
    ) {
      // Never adopt a changed realpath as the new workspace root: if the fixed canonical
      // workspace path now resolves elsewhere (e.g. moved and replaced with a symlink), fail closed.
      return { ok: false, offendingPath: fixedCanonicalRoot };
    }
  } catch (error) {
    if ((error as NodeJS.ErrnoException)?.code === "ENOENT") {
      if (requireExisting) {
        return { ok: false, offendingPath: fixedCanonicalRoot };
      }
      workspaceExists = false;
    } else {
      return { ok: false, offendingPath: fixedCanonicalRoot };
    }
  }

  if (workspaceExists && (options?.workspaceIdentity !== undefined || requireExisting)) {
    if (!verifyPosixWorkspaceIdentity(fixedCanonicalRoot, fsOps, options?.workspaceIdentity)) {
      return { ok: false, offendingPath: fixedCanonicalRoot };
    }
  }

  const verifiedAliases: VerifiedPosixAlias[] = [];
  const seenAliasPaths = new Set<string>();
  if (options?.workspaceAliases) {
    for (const rawAlias of options.workspaceAliases) {
      const normalized = normalizePosixWorkspaceAlias(rawAlias);
      if (!normalized) {
        if (requirePinnedAliases) {
          return { ok: false, offendingPath: describeInvalidPath(rawAlias) };
        }
        continue;
      }
      if (normalized.path === fixedCanonicalRoot || seenAliasPaths.has(normalized.path)) {
        continue;
      }
      if (!workspaceExists) {
        if (requirePinnedAliases) {
          return { ok: false, offendingPath: normalized.path };
        }
        continue;
      }
      try {
        if (fsOps.realpathSync(normalized.path) !== fixedCanonicalRoot) {
          if (requirePinnedAliases) {
            return { ok: false, offendingPath: normalized.path };
          }
          continue;
        }
      } catch {
        if (requirePinnedAliases) {
          return { ok: false, offendingPath: normalized.path };
        }
        continue;
      }
      seenAliasPaths.add(normalized.path);
      verifiedAliases.push(normalized);
    }
  }

  return { ok: true, canonicalRoot: fixedCanonicalRoot, verifiedAliases };
}

function isWithinOrWorkspaceAncestor(
  candidate: string,
  canonicalWorkspaceRoot: string,
  enteredWorkspace: boolean,
  platform: NodeJS.Platform,
): { allowed: boolean; insideWorkspace: boolean } {
  if (isWithin(canonicalWorkspaceRoot, candidate, platform)) {
    return { allowed: true, insideWorkspace: true };
  }
  if (!enteredWorkspace && isWithin(candidate, canonicalWorkspaceRoot, platform)) {
    return { allowed: true, insideWorkspace: false };
  }
  return { allowed: false, insideWorkspace: false };
}

function isWin32CaseInsensitiveWithin(root: string, candidate: string): boolean {
  const remainder = win32.relative(root, candidate);
  return (
    remainder !== ".." &&
    !remainder.startsWith("..\\") &&
    !win32.isAbsolute(remainder)
  );
}

/**
 * Pre-step lexical ancestor gate for uncanonicalized Win32 input segments: allows alternate-case
 * spellings (e.g. `C:\work\REPO\src\main.ts` when the canonical root is `C:\work\Repo`) to reach
 * `stepComponent`, where `GetFinalPathNameByHandleW` returns the exact on-disk casing and
 * `checkCurrentPosition()` subsequently enforces strict case-sensitive canonical containment.
 */
function isWin32LexicalPreStepAllowed(
  candidate: string,
  canonicalWorkspaceRoot: string,
  enteredWorkspace: boolean,
): boolean {
  if (isWin32CaseInsensitiveWithin(canonicalWorkspaceRoot, candidate)) {
    return true;
  }
  if (!enteredWorkspace && isWin32CaseInsensitiveWithin(candidate, canonicalWorkspaceRoot)) {
    return true;
  }
  return false;
}

function walkPosixAbsolutePath(
  parsedPath: { root: string; segments: string[] },
  canonicalWorkspaceRoot: string,
  verifiedAliases: readonly VerifiedPosixAlias[],
  fsOps: ScopeFsOps,
  platform: NodeJS.Platform,
  bounds: WalkBounds,
  allowMissing: boolean,
): { canonical: string; exists: boolean; state: WalkState } | null {
  const aliasRemainder = matchPosixAliasPrefix(parsedPath.segments, verifiedAliases);
  if (aliasRemainder !== null) {
    return walkPosixSegmentsContained(
      {
        currentCanonical: canonicalWorkspaceRoot,
        missingParts: [],
        enteredWorkspace: true,
      },
      aliasRemainder,
      canonicalWorkspaceRoot,
      verifiedAliases,
      fsOps,
      platform,
      bounds,
      allowMissing,
    );
  }
  let rootCanonical: string;
  try {
    rootCanonical = fsOps.realpathSync(parsedPath.root);
  } catch {
    return null;
  }
  return walkPosixSegmentsContained(
    {
      currentCanonical: rootCanonical,
      missingParts: [],
      enteredWorkspace: isWithin(canonicalWorkspaceRoot, rootCanonical, platform),
    },
    parsedPath.segments,
    canonicalWorkspaceRoot,
    verifiedAliases,
    fsOps,
    platform,
    bounds,
    allowMissing,
  );
}

function walkPosixSegmentsContained(
  initial: WalkState,
  segments: readonly string[],
  canonicalWorkspaceRoot: string,
  verifiedAliases: readonly VerifiedPosixAlias[],
  fsOps: ScopeFsOps,
  platform: NodeJS.Platform,
  bounds: WalkBounds,
  allowMissing: boolean,
): { canonical: string; exists: boolean; state: WalkState } | null {
  if (platform === "win32") {
    return null;
  }
  const pathApi = posix;
  let currentCanonical = initial.currentCanonical;
  const missingParts = [...initial.missingParts];
  let enteredWorkspace = initial.enteredWorkspace;

  const checkCurrentPosition = (): boolean => {
    const logical =
      missingParts.length === 0 ? currentCanonical : pathApi.join(currentCanonical, ...missingParts);
    const check = isWithinOrWorkspaceAncestor(
      logical,
      canonicalWorkspaceRoot,
      enteredWorkspace,
      platform,
    );
    if (!check.allowed) {
      return false;
    }
    if (check.insideWorkspace) {
      enteredWorkspace = true;
    }
    return true;
  };

  if (!checkCurrentPosition()) {
    return null;
  }

  for (const segment of segments) {
    bounds.steps += 1;
    if (bounds.steps > MAX_WALK_STEPS) {
      return null;
    }
    if (segment === "" || segment === ".") {
      continue;
    }
    if (segment === "..") {
      if (missingParts.length > 0) {
        return null;
      }
      if (pathApi.dirname(currentCanonical) === currentCanonical) {
        return null;
      }
      let parentCanonical: string;
      try {
        parentCanonical = fsOps.realpathSync(joinPreservingSegments(currentCanonical, "..", platform));
      } catch {
        return null;
      }
      currentCanonical = parentCanonical;
      if (!checkCurrentPosition()) {
        return null;
      }
      continue;
    }

    if (missingParts.length > 0) {
      if (!allowMissing) {
        return null;
      }
      missingParts.push(segment);
      if (!checkCurrentPosition()) {
        return null;
      }
      continue;
    }

    const nextCandidate = pathApi.join(currentCanonical, segment);
    const nextCheck = isWithinOrWorkspaceAncestor(
      nextCandidate,
      canonicalWorkspaceRoot,
      enteredWorkspace,
      platform,
    );
    if (!nextCheck.allowed) {
      return null;
    }
    let stat: { isSymbolicLink(): boolean } | undefined;
    try {
      stat = fsOps.lstatSync(nextCandidate);
    } catch (error) {
      if ((error as NodeJS.ErrnoException)?.code === "ENOENT") {
        stat = undefined;
      } else {
        return null;
      }
    }

    if (!stat) {
      if (!allowMissing) {
        return null;
      }
      missingParts.push(segment);
      if (!checkCurrentPosition()) {
        return null;
      }
      continue;
    }

    if (stat.isSymbolicLink()) {
      bounds.hops += 1;
      if (bounds.hops > MAX_SYMLINK_HOPS) {
        return null;
      }
      let linkTarget: string;
      try {
        linkTarget = fsOps.readlinkSync(nextCandidate);
      } catch {
        return null;
      }
      if (!linkTarget || linkTarget.includes("\0")) {
        return null;
      }

      const isTargetAbs = linkTarget.startsWith("/");

      let resolvedTarget: { canonical: string; exists: boolean; state: WalkState } | null;
      if (isTargetAbs) {
        const parsedTarget = parseAbsoluteLocalPath(linkTarget, platform);
        if (!parsedTarget) {
          return null;
        }
        resolvedTarget = walkPosixAbsolutePath(
          parsedTarget,
          canonicalWorkspaceRoot,
          verifiedAliases,
          fsOps,
          platform,
          bounds,
          false,
        );
      } else {
        const relSegments = linkTarget.split("/");
        resolvedTarget = walkPosixSegmentsContained(
          {
            currentCanonical,
            missingParts: [],
            enteredWorkspace,
          },
          relSegments,
          canonicalWorkspaceRoot,
          verifiedAliases,
          fsOps,
          platform,
          bounds,
          false,
        );
      }

      if (!resolvedTarget || !resolvedTarget.exists) {
        return null;
      }
      if (nextCheck.insideWorkspace) {
        enteredWorkspace = true;
      }
      currentCanonical = resolvedTarget.canonical;
      if (!checkCurrentPosition()) {
        return null;
      }
      continue;
    }

    let resolvedNext: string;
    try {
      resolvedNext = fsOps.realpathSync(nextCandidate);
    } catch {
      return null;
    }
    currentCanonical = resolvedNext;
    if (!checkCurrentPosition()) {
      return null;
    }
  }

  const canonical =
    missingParts.length === 0 ? currentCanonical : pathApi.join(currentCanonical, ...missingParts);
  return {
    canonical,
    exists: missingParts.length === 0,
    state: { currentCanonical, missingParts, enteredWorkspace },
  };
}

interface Win32HandleFrame {
  handle: unknown;
  canonical: string;
}

interface Win32WalkState {
  stack: Win32HandleFrame[];
  currentCanonical: string;
  currentIsFile: boolean;
  missingParts: string[];
  enteredWorkspace: boolean;
}

function walkWin32SegmentsContained(
  initial: Win32WalkState,
  segments: readonly string[],
  isVerbatim: boolean,
  canonicalWorkspaceRoot: string,
  handleOps: Win32HandleTraversalOps,
  trackHandle: (handle: unknown) => unknown,
  bounds: WalkBounds,
  allowMissing: boolean,
): { canonical: string; exists: boolean; state: Win32WalkState } | null {
  let stack = [...initial.stack];
  let currentCanonical = initial.currentCanonical;
  let currentIsFile = initial.currentIsFile;
  const missingParts = [...initial.missingParts];
  let enteredWorkspace = initial.enteredWorkspace;

  const checkCurrentPosition = (): boolean => {
    const logical =
      missingParts.length === 0 ? currentCanonical : win32.join(currentCanonical, ...missingParts);
    const check = isWithinOrWorkspaceAncestor(
      logical,
      canonicalWorkspaceRoot,
      enteredWorkspace,
      "win32",
    );
    if (!check.allowed) {
      return false;
    }
    if (check.insideWorkspace) {
      enteredWorkspace = true;
    }
    return true;
  };

  if (!checkCurrentPosition()) {
    return null;
  }

  for (const segment of segments) {
    bounds.steps += 1;
    if (bounds.steps > MAX_WALK_STEPS) {
      return null;
    }
    if (segment === "") {
      continue;
    }
    if (segment === ".") {
      if (currentIsFile) {
        return null;
      }
      continue;
    }
    if (segment === "..") {
      if (missingParts.length > 0 || currentIsFile || stack.length <= 1) {
        return null;
      }
      stack.pop();
      const parentCanonical = stack[stack.length - 1]!.canonical;
      if (!isWin32LocalDrivePath(parentCanonical)) {
        return null;
      }
      currentCanonical = parentCanonical;
      if (!checkCurrentPosition()) {
        return null;
      }
      continue;
    }

    const lookupSegment = normalizeWin32LookupSegment(segment, isVerbatim);
    if (lookupSegment === null) {
      return null;
    }

    if (missingParts.length > 0) {
      if (!allowMissing) {
        return null;
      }
      missingParts.push(lookupSegment);
      if (!checkCurrentPosition()) {
        return null;
      }
      continue;
    }

    if (currentIsFile || stack.length === 0) {
      return null;
    }

    const nextCandidate = win32.join(currentCanonical, lookupSegment);
    if (!isWin32LexicalPreStepAllowed(nextCandidate, canonicalWorkspaceRoot, enteredWorkspace)) {
      return null;
    }

    let step: Win32HandleStepResult;
    try {
      step = handleOps.stepComponent(stack[stack.length - 1]!.handle, lookupSegment);
    } catch {
      return null;
    }

    if (step.kind === "missing") {
      if (!allowMissing) {
        return null;
      }
      missingParts.push(lookupSegment);
      if (!checkCurrentPosition()) {
        return null;
      }
      continue;
    }

    if (step.kind === "dir") {
      trackHandle(step.handle);
      if (!isValidWin32CanonicalSegment(step.canonicalName)) {
        return null;
      }
      const nextCanonical = win32.join(currentCanonical, step.canonicalName);
      if (!isWin32LocalDrivePath(nextCanonical)) {
        return null;
      }
      stack.push({ handle: step.handle, canonical: nextCanonical });
      currentCanonical = nextCanonical;
      currentIsFile = false;
      if (!checkCurrentPosition()) {
        return null;
      }
      continue;
    }

    if (step.kind === "file") {
      if (!isValidWin32CanonicalSegment(step.canonicalName)) {
        return null;
      }
      const nextCanonical = win32.join(currentCanonical, step.canonicalName);
      if (!isWin32LocalDrivePath(nextCanonical)) {
        return null;
      }
      currentCanonical = nextCanonical;
      currentIsFile = true;
      if (!checkCurrentPosition()) {
        return null;
      }
      continue;
    }

    if (step.kind === "reparse") {
      bounds.hops += 1;
      if (bounds.hops > MAX_SYMLINK_HOPS) {
        return null;
      }
      const linkTarget = step.target;
      if (typeof linkTarget !== "string" || !linkTarget || linkTarget.includes("\0")) {
        return null;
      }

      const isTargetAbs =
        linkTarget.startsWith("/") ||
        linkTarget.startsWith("\\") ||
        /^[A-Za-z]:/.test(linkTarget) ||
        win32.isAbsolute(linkTarget);

      let resolvedTarget: { canonical: string; exists: boolean; state: Win32WalkState } | null;
      if (isTargetAbs) {
        const parsedTarget = parseWin32LocalDrivePath(linkTarget);
        if (!parsedTarget) {
          return null;
        }
        let targetRootRes: Win32RootOpenResult;
        try {
          targetRootRes = handleOps.openRootDir(parsedTarget.root);
        } catch {
          return null;
        }
        if (targetRootRes.kind !== "dir") {
          return null;
        }
        trackHandle(targetRootRes.handle);
        if (!isWin32LocalDrivePath(targetRootRes.canonicalPath)) {
          return null;
        }
        resolvedTarget = walkWin32SegmentsContained(
          {
            stack: [{ handle: targetRootRes.handle, canonical: targetRootRes.canonicalPath }],
            currentCanonical: targetRootRes.canonicalPath,
            currentIsFile: false,
            missingParts: [],
            enteredWorkspace: isWithin(canonicalWorkspaceRoot, targetRootRes.canonicalPath, "win32"),
          },
          parsedTarget.segments,
          // Reparse substitute names use NT-native semantics (no Win32 trailing-dot/space stripping).
          true,
          canonicalWorkspaceRoot,
          handleOps,
          trackHandle,
          bounds,
          false,
        );
      } else {
        const relSegments = linkTarget.split(/[\\/]+/);
        resolvedTarget = walkWin32SegmentsContained(
          {
            stack: [...stack],
            currentCanonical,
            currentIsFile: false,
            missingParts: [],
            enteredWorkspace,
          },
          relSegments,
          // Relative NT symlink targets also use NT-native semantics.
          true,
          canonicalWorkspaceRoot,
          handleOps,
          trackHandle,
          bounds,
          false,
        );
      }

      if (!resolvedTarget || !resolvedTarget.exists) {
        return null;
      }
      if (isWithin(canonicalWorkspaceRoot, nextCandidate, "win32")) {
        enteredWorkspace = true;
      }
      stack = resolvedTarget.state.stack;
      currentCanonical = resolvedTarget.canonical;
      currentIsFile = resolvedTarget.state.currentIsFile;
      if (!checkCurrentPosition()) {
        return null;
      }
      continue;
    }

    return null;
  }

  const canonical =
    missingParts.length === 0 ? currentCanonical : win32.join(currentCanonical, ...missingParts);
  return {
    canonical,
    exists: missingParts.length === 0,
    state: { stack, currentCanonical, currentIsFile, missingParts, enteredWorkspace },
  };
}

function resolveWin32ContainedPath(
  path: string,
  relativeBase: string,
  normalizedWorkspaceRoot: string,
  handleOps: Win32HandleTraversalOps | undefined,
): string | null {
  if (!handleOps) {
    // Handle-relative no-reparse traversal is unavailable on Win32: fail closed without
    // calling pathname-based `lstatSync`/`readlinkSync`/`realpathSync`.
    return null;
  }
  const openedHandles: unknown[] = [];
  const trackHandle = (handle: unknown): unknown => {
    openedHandles.push(handle);
    return handle;
  };
  try {
    const bounds: WalkBounds = { hops: 0, steps: 0 };
    const absolute = win32.isAbsolute(path);

    if (!absolute) {
      const normalizedRelativeBase = normalizeWorkspaceRootForCheck(relativeBase, "win32");
      if (!normalizedRelativeBase) {
        return null;
      }
      const baseDepth = getRelativeBaseDepth(normalizedWorkspaceRoot, normalizedRelativeBase, "win32");
      if (baseDepth === null || escapesWorkspaceRelativeRoot(path, baseDepth, "win32")) {
        return null;
      }
      const target = joinPreservingSegments(normalizedRelativeBase, path, "win32");
      if (isUnsafeOrCrossPlatformPath(target, "win32")) {
        return null;
      }

      const parsedBase = parseWin32LocalDrivePath(normalizedRelativeBase);
      if (!parsedBase) {
        return null;
      }
      const rootRes = handleOps.openRootDir(parsedBase.root);
      if (rootRes.kind !== "dir") {
        return null;
      }
      trackHandle(rootRes.handle);
      if (!isWin32LocalDrivePath(rootRes.canonicalPath)) {
        return null;
      }
      const baseWalk = walkWin32SegmentsContained(
        {
          stack: [{ handle: rootRes.handle, canonical: rootRes.canonicalPath }],
          currentCanonical: rootRes.canonicalPath,
          currentIsFile: false,
          missingParts: [],
          enteredWorkspace: isWithin(normalizedWorkspaceRoot, rootRes.canonicalPath, "win32"),
        },
        parsedBase.segments,
        parsedBase.isVerbatim,
        normalizedWorkspaceRoot,
        handleOps,
        trackHandle,
        bounds,
        true,
      );
      if (!baseWalk || !isWithin(normalizedWorkspaceRoot, baseWalk.canonical, "win32")) {
        return null;
      }

      const relSegments = path.split(/[/\\]/);
      const walked = walkWin32SegmentsContained(
        { ...baseWalk.state, enteredWorkspace: true },
        relSegments,
        false,
        normalizedWorkspaceRoot,
        handleOps,
        trackHandle,
        bounds,
        true,
      );
      if (!walked || !isWithin(normalizedWorkspaceRoot, walked.canonical, "win32")) {
        return null;
      }
      return walked.canonical;
    }

    const parsedPath = parseWin32LocalDrivePath(path);
    if (!parsedPath) {
      return null;
    }
    const rootRes = handleOps.openRootDir(parsedPath.root);
    if (rootRes.kind !== "dir") {
      return null;
    }
    trackHandle(rootRes.handle);
    if (!isWin32LocalDrivePath(rootRes.canonicalPath)) {
      return null;
    }
    const walked = walkWin32SegmentsContained(
      {
        stack: [{ handle: rootRes.handle, canonical: rootRes.canonicalPath }],
        currentCanonical: rootRes.canonicalPath,
        currentIsFile: false,
        missingParts: [],
        enteredWorkspace: isWithin(normalizedWorkspaceRoot, rootRes.canonicalPath, "win32"),
      },
      parsedPath.segments,
      parsedPath.isVerbatim,
      normalizedWorkspaceRoot,
      handleOps,
      trackHandle,
      bounds,
      true,
    );
    if (!walked || !isWithin(normalizedWorkspaceRoot, walked.canonical, "win32")) {
      return null;
    }
    return walked.canonical;
  } finally {
    for (let i = openedHandles.length - 1; i >= 0; i -= 1) {
      try {
        handleOps.closeHandle(openedHandles[i]);
      } catch {
        // Best-effort cleanup of remaining handles.
      }
    }
  }
}

function resolveContainedPath(
  path: unknown,
  relativeBase: string,
  canonicalWorkspaceRoot: string,
  options?: DriftGuardOptions,
  verifiedPosixWorkspace?: { canonicalRoot: string; verifiedAliases: VerifiedPosixAlias[] },
): string | null {
  const platform = options?.platform ?? process.platform;
  if (
    typeof path !== "string" ||
    isUnsafeOrCrossPlatformPath(path, platform) ||
    typeof canonicalWorkspaceRoot !== "string" ||
    isUnsafeOrCrossPlatformPath(canonicalWorkspaceRoot, platform) ||
    typeof relativeBase !== "string" ||
    isUnsafeOrCrossPlatformPath(relativeBase, platform)
  ) {
    return null;
  }
  try {
    const normalizedWorkspaceRoot = normalizeWorkspaceRootForCheck(canonicalWorkspaceRoot, platform);
    if (!normalizedWorkspaceRoot) {
      return null;
    }
    const fsOps = resolveDriftFsOps(options?.fsOps, platform);
    if (platform === "win32") {
      return resolveWin32ContainedPath(path, relativeBase, normalizedWorkspaceRoot, fsOps.win32HandleOps);
    }

    const posixWorkspace =
      verifiedPosixWorkspace ??
      (() => {
        const res = resolvePosixWorkspaceContext(normalizedWorkspaceRoot, fsOps, options);
        return res.ok ? res : null;
      })();
    if (!posixWorkspace) {
      return null;
    }
    const { canonicalRoot: effectiveWorkspaceRoot, verifiedAliases } = posixWorkspace;

    const pathApi = posix;
    const bounds: WalkBounds = { hops: 0, steps: 0 };
    const absolute = pathApi.isAbsolute(path);

    if (!absolute) {
      const normalizedRelativeBase = normalizeWorkspaceRootForCheck(relativeBase, platform);
      if (!normalizedRelativeBase) {
        return null;
      }
      const parsedBase = parseAbsoluteLocalPath(normalizedRelativeBase, platform);
      if (!parsedBase) {
        return null;
      }
      const lexicalBaseDepth = getRelativeBaseDepth(
        effectiveWorkspaceRoot,
        normalizedRelativeBase,
        platform,
      );
      if (lexicalBaseDepth !== null && escapesWorkspaceRelativeRoot(path, lexicalBaseDepth, platform)) {
        return null;
      }
      if (lexicalBaseDepth === null) {
        const aliasBaseRemainder = matchPosixAliasPrefix(parsedBase.segments, verifiedAliases);
        if (aliasBaseRemainder === null) {
          return null;
        }
        const aliasBaseDepth = aliasBaseRemainder.filter((seg) => seg !== "" && seg !== ".").length;
        if (
          aliasBaseRemainder.includes("..") ||
          escapesWorkspaceRelativeRoot(path, aliasBaseDepth, platform)
        ) {
          return null;
        }
      }
      const target = joinPreservingSegments(normalizedRelativeBase, path, platform);
      if (isUnsafeOrCrossPlatformPath(target, platform)) {
        return null;
      }

      const baseWalk = walkPosixAbsolutePath(
        parsedBase,
        effectiveWorkspaceRoot,
        verifiedAliases,
        fsOps,
        platform,
        bounds,
        true,
      );
      if (!baseWalk || !isWithin(effectiveWorkspaceRoot, baseWalk.canonical, platform)) {
        return null;
      }
      const canonicalBaseDepth = getRelativeBaseDepth(
        effectiveWorkspaceRoot,
        baseWalk.canonical,
        platform,
      );
      if (canonicalBaseDepth === null || escapesWorkspaceRelativeRoot(path, canonicalBaseDepth, platform)) {
        return null;
      }

      const relSegments = path.split("/");
      const walked = walkPosixSegmentsContained(
        { ...baseWalk.state, enteredWorkspace: true },
        relSegments,
        effectiveWorkspaceRoot,
        verifiedAliases,
        fsOps,
        platform,
        bounds,
        true,
      );
      if (!walked || !isWithin(effectiveWorkspaceRoot, walked.canonical, platform)) {
        return null;
      }
      return walked.canonical;
    }

    const parsedPath = parseAbsoluteLocalPath(path, platform);
    if (!parsedPath) {
      return null;
    }
    const walked = walkPosixAbsolutePath(
      parsedPath,
      effectiveWorkspaceRoot,
      verifiedAliases,
      fsOps,
      platform,
      bounds,
      true,
    );
    if (!walked || !isWithin(effectiveWorkspaceRoot, walked.canonical, platform)) {
      return null;
    }
    return walked.canonical;
  } catch {
    // Unverifiable paths fail closed.
    return null;
  }
}

export function verifyEventWorkspaceContainment(
  event: RawAgentEvent,
  canonicalWorkspaceRoot: string,
  options?: DriftGuardOptions,
): DriftCheckResult {
  const rawContext = event.context as unknown;
  if (rawContext !== undefined && (rawContext === null || typeof rawContext !== "object" || Array.isArray(rawContext))) {
    return driftResult(rawContext);
  }
  const eventContext = event.context;
  if (eventContext?.observedPathsOverflowed) {
    // The retained observed-path list is incomplete, so containment cannot be proven.
    return { allowed: false, reason: "workspace_drift", offendingPath: OVERFLOW_OFFENDING_PATH };
  }
  if (event.kind === "message" && event.attachments !== undefined) {
    if (!Array.isArray(event.attachments)) {
      return driftResult(event.attachments);
    }
    if (event.attachments.length > MAX_ATTACHMENTS_PER_EVENT) {
      return {
        allowed: false,
        reason: "workspace_drift",
        offendingPath: ATTACHMENTS_OVERFLOW_OFFENDING_PATH,
      };
    }
  }

  const platform = options?.platform ?? process.platform;
  let verifiedPosixWorkspace: { canonicalRoot: string; verifiedAliases: VerifiedPosixAlias[] } | undefined;
  let effectiveCanonicalWorkspaceRoot = canonicalWorkspaceRoot;
  if (platform !== "win32") {
    if (
      typeof canonicalWorkspaceRoot !== "string" ||
      isUnsafeOrCrossPlatformPath(canonicalWorkspaceRoot, platform)
    ) {
      return driftResult(canonicalWorkspaceRoot);
    }
    const normalizedWorkspaceRoot = normalizeWorkspaceRootForCheck(canonicalWorkspaceRoot, platform);
    if (!normalizedWorkspaceRoot) {
      return driftResult(canonicalWorkspaceRoot);
    }
    const fsOps = resolveDriftFsOps(options?.fsOps, platform);
    const posixCtx = resolvePosixWorkspaceContext(normalizedWorkspaceRoot, fsOps, options);
    if (!posixCtx.ok) {
      return driftResult(posixCtx.offendingPath);
    }
    verifiedPosixWorkspace = posixCtx;
    effectiveCanonicalWorkspaceRoot = posixCtx.canonicalRoot;
  }

  let relativeBase = effectiveCanonicalWorkspaceRoot;
  if (eventContext && eventContext.repoPath !== undefined) {
    const canonicalRepoPath = resolveContainedPath(
      eventContext.repoPath,
      effectiveCanonicalWorkspaceRoot,
      effectiveCanonicalWorkspaceRoot,
      options,
      verifiedPosixWorkspace,
    );
    if (canonicalRepoPath === null) {
      return driftResult(eventContext.repoPath);
    }
    relativeBase = canonicalRepoPath;
  }

  const paths: unknown[] = [];
  if (eventContext && eventContext.sourcePath !== undefined) {
    paths.push(eventContext.sourcePath);
  }
  if (eventContext && eventContext.extraPaths !== undefined) {
    if (!Array.isArray(eventContext.extraPaths)) {
      return driftResult(eventContext.extraPaths);
    }
    for (let i = 0; i < eventContext.extraPaths.length; i += 1) {
      paths.push(eventContext.extraPaths[i]);
    }
  }
  if (event.kind === "file_change") {
    paths.push(event.filePath);
  } else if (event.kind === "tool_call" && event.filePath !== undefined) {
    paths.push(event.filePath);
  }
  if (event.kind === "subagent_event" && event.touchedFiles !== undefined) {
    if (!Array.isArray(event.touchedFiles)) {
      return driftResult(event.touchedFiles);
    }
    for (let i = 0; i < event.touchedFiles.length; i += 1) {
      paths.push(event.touchedFiles[i]);
    }
  }
  if (event.kind === "message" && event.attachments !== undefined) {
    for (let i = 0; i < event.attachments.length; i += 1) {
      const att = event.attachments[i] as unknown;
      if (att === null || typeof att !== "object" || Array.isArray(att)) {
        return driftResult(att);
      }
      const sourcePath = (att as { sourcePath?: unknown }).sourcePath;
      if (sourcePath !== undefined) {
        paths.push(sourcePath);
      }
    }
  }

  for (const path of paths) {
    if (
      resolveContainedPath(
        path,
        relativeBase,
        effectiveCanonicalWorkspaceRoot,
        options,
        verifiedPosixWorkspace,
      ) === null
    ) {
      return driftResult(path);
    }
  }

  return { allowed: true };
}

function createFailClosedDriftGuard(
  offendingWorkspace: string,
): WorkspaceDriftGuard {
  const failure = driftResult(offendingWorkspace);
  return {
    canonicalWorkspaceRoot: offendingWorkspace,
    workspaceAliases: [],
    verifyEvent: () => failure,
    verifyBatch: () => failure,
  };
}

/**
 * Captures and pins the canonical workspace root (and on POSIX, its directory stat identity and
 * initially verified lexical aliases) ONCE at drift-guard / share creation time.
 *
 * The pinned canonical root stays fixed for the entire lifetime of the guard. On every subsequent
 * verification, if the pinned workspace path disappears, changes stat identity, or resolves
 * elsewhere (e.g. moved and replaced with a symlink to another directory), or if any pinned alias
 * disappears or resolves outside the fixed canonical root, containment fails closed with
 * `workspace_drift`.
 */
export function createWorkspaceDriftGuard(
  workspaceRoot: string,
  options?: DriftGuardOptions,
): WorkspaceDriftGuard {
  const platform = options?.platform ?? process.platform;
  if (typeof workspaceRoot !== "string" || isUnsafeOrCrossPlatformPath(workspaceRoot, platform)) {
    return createFailClosedDriftGuard(describeInvalidPath(workspaceRoot));
  }

  if (platform === "win32") {
    const normalizedRoot = normalizeWorkspaceRootForCheck(workspaceRoot, "win32");
    if (!normalizedRoot) {
      return createFailClosedDriftGuard(workspaceRoot);
    }
    const winOpts: DriftGuardOptions = {
      fsOps: options?.fsOps,
      platform: "win32",
    };
    return {
      canonicalWorkspaceRoot: normalizedRoot,
      workspaceAliases: [],
      verifyEvent: (event) => verifyEventWorkspaceContainment(event, normalizedRoot, winOpts),
      verifyBatch: (events) => {
        for (const ev of events) {
          const check = verifyEventWorkspaceContainment(ev, normalizedRoot, winOpts);
          if (!check.allowed) {
            return check;
          }
        }
        return { allowed: true };
      },
    };
  }

  const normalizedInputRoot = normalizeWorkspaceRootForCheck(workspaceRoot, platform);
  if (!normalizedInputRoot) {
    return createFailClosedDriftGuard(workspaceRoot);
  }
  const fsOps = resolveDriftFsOps(options?.fsOps, platform);

  let canonicalRoot: string;
  try {
    const resolved = fsOps.realpathSync(normalizedInputRoot);
    if (
      typeof resolved !== "string" ||
      isUnsafeOrCrossPlatformPath(resolved, "linux") ||
      !posix.isAbsolute(resolved)
    ) {
      return createFailClosedDriftGuard(workspaceRoot);
    }
    const normalizedCanonical = normalizeWorkspaceRootForCheck(resolved, platform);
    if (!normalizedCanonical || normalizedCanonical !== resolved) {
      return createFailClosedDriftGuard(workspaceRoot);
    }
    canonicalRoot = normalizedCanonical;
  } catch {
    return createFailClosedDriftGuard(workspaceRoot);
  }

  let stat: ScopeLstatResult | undefined;
  try {
    stat = fsOps.lstatSync(canonicalRoot);
  } catch {
    return createFailClosedDriftGuard(canonicalRoot);
  }
  if (!stat || stat.isSymbolicLink()) {
    return createFailClosedDriftGuard(canonicalRoot);
  }
  if (typeof stat.isDirectory === "function" && !stat.isDirectory()) {
    return createFailClosedDriftGuard(canonicalRoot);
  }

  let pinnedIdentity: PosixWorkspaceIdentity | undefined = options?.workspaceIdentity;
  if (pinnedIdentity) {
    if (
      stat.dev === undefined ||
      stat.ino === undefined ||
      stat.dev !== pinnedIdentity.dev ||
      stat.ino !== pinnedIdentity.ino
    ) {
      return createFailClosedDriftGuard(canonicalRoot);
    }
  } else if (stat.dev !== undefined && stat.ino !== undefined) {
    pinnedIdentity = { dev: stat.dev, ino: stat.ino };
  }

  const pinnedAliases: string[] = [];
  const seenAliases = new Set<string>();
  const tryPinAlias = (rawAlias: string, alreadyVerified: boolean): void => {
    const normalized = normalizePosixWorkspaceAlias(rawAlias);
    if (!normalized || normalized.path === canonicalRoot || seenAliases.has(normalized.path)) {
      return;
    }
    if (!alreadyVerified) {
      try {
        if (fsOps.realpathSync(normalized.path) !== canonicalRoot) {
          return;
        }
      } catch {
        return;
      }
    }
    seenAliases.add(normalized.path);
    pinnedAliases.push(normalized.path);
  };

  if (normalizedInputRoot !== canonicalRoot) {
    tryPinAlias(normalizedInputRoot, true);
  }
  if (options?.workspaceAliases) {
    for (const rawAlias of options.workspaceAliases) {
      tryPinAlias(rawAlias, false);
    }
  }

  const frozenAliases = Object.freeze([...pinnedAliases]);
  const pinnedOptions: DriftGuardOptions = {
    fsOps: options?.fsOps,
    platform,
    workspaceAliases: frozenAliases,
    workspaceIdentity: pinnedIdentity,
    requireExistingWorkspace: true,
    requirePinnedAliases: true,
  };

  const verifyRootStillPinned = (): DriftCheckResult => {
    const ctx = resolvePosixWorkspaceContext(canonicalRoot, fsOps, pinnedOptions);
    return ctx.ok ? { allowed: true } : driftResult(ctx.offendingPath);
  };

  return {
    canonicalWorkspaceRoot: canonicalRoot,
    workspaceAliases: frozenAliases,
    verifyEvent: (event) => verifyEventWorkspaceContainment(event, canonicalRoot, pinnedOptions),
    verifyBatch: (events) => {
      if (events.length === 0) {
        return verifyRootStillPinned();
      }
      for (const ev of events) {
        const check = verifyEventWorkspaceContainment(ev, canonicalRoot, pinnedOptions);
        if (!check.allowed) {
          return check;
        }
      }
      return { allowed: true };
    },
  };
}
