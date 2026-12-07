import { execFile } from "node:child_process";
import { createHash } from "node:crypto";
import { promisify } from "node:util";
import { isValidDateTimestamp, type RawAgentEvent, type RawFileChangeEvent } from "../core/model.ts";
import { PathSourceBlocklist } from "../security/blocklist.ts";
import { PollingSyncBridge } from "./live-sync.ts";
import {
  parseRecordTimestamp,
  type ParsedRecordTimestamp,
  type ParseLineOptions,
  type RecordTimestampPolicy,
} from "./timestamp.ts";
import type { PublisherAdapter, SessionDescriptor } from "./types.ts";

export interface T3ThreadItem {
  itemId: string;
  position: number;
  type: string;
  status?: string;
  text?: string | null;
  textTruncated?: boolean;
  nextTextOffset?: number | null;
  title?: string | null;
  createdAt?: string;
  updatedAt?: string;
  sourceThreadId?: string;
  threadId?: string;
  toolName?: string;
  name?: string;
  summary?: string;
  input?: unknown;
  output?: unknown;
  command?: string;
  aggregatedOutput?: string;
  payload?: unknown;
  [key: string]: unknown;
}

export interface T3ThreadReadResult {
  threadId?: string;
  thread?: {
    threadId?: string;
    title?: string;
    parentThreadId?: string | null;
    [key: string]: unknown;
  };
  items: readonly T3ThreadItem[];
  hasMore: boolean;
  nextPosition: number | null;
  [key: string]: unknown;
}

export interface T3ThreadReadRequest {
  threadId: string;
  environmentId?: string;
  afterPosition?: number;
  itemId?: string;
  textOffset?: number;
}

export type T3ThreadFetcher = (
  request: T3ThreadReadRequest,
  signal?: AbortSignal,
) => Promise<T3ThreadReadResult>;

const SHARED_BLOCKLIST = new PathSourceBlocklist();
const NON_TERMINAL_STATUSES = new Set(["running", "pending", "waiting", "starting", "queued"]);
export const MAX_TEXT_CONTINUATION_PAGES = 32;
export const MAX_HYDRATION_REVISION_RETRIES = 3;
export const MAX_HYDRATION_TOTAL_BYTES = 2 * 1024 * 1024;
export const HYDRATION_TRUNCATION_MARKER = "[omitted: exceeded 2 MiB hydration limit]";
export const TRUNCATED_TEXT_OMISSION_MARKER = "[omitted: truncated text unavailable]";
const RESOLVED_TRUNCATED_OMISSION = Symbol("resolvedTruncatedOmission");

function markResolvedTruncatedOmission(item: T3ThreadItem): T3ThreadItem {
  return Object.assign({}, item, { [RESOLVED_TRUNCATED_OMISSION]: true });
}

function isResolvedTruncatedOmission(item: T3ThreadItem): boolean {
  return (item as Record<symbol, unknown>)[RESOLVED_TRUNCATED_OMISSION] === true;
}
export const MAX_ACTIVE_HYDRATIONS = 64;
const MAX_DIFF_HEADER_LENGTH = 4096;
const MAX_DIFF_GIT_SPLIT_CANDIDATES = 16;
const MAX_DIFF_GIT_TOKENS = 32;
export const MAX_OBSERVED_DIFF_PATHS = 64;
const HUNK_HEADER_RE = /^@@ -\d+(?:,(\d+))? \+\d+(?:,(\d+))? @@(?:\s|$)/;
const NEW_FILE_MODE_RE = /^new file mode [0-7]{3,6}$/;
const DELETED_FILE_MODE_RE = /^deleted file mode [0-7]{3,6}$/;

function asRecord(value: unknown): Record<string, unknown> | undefined {
  if (value && typeof value === "object" && !Array.isArray(value)) {
    return value as Record<string, unknown>;
  }
}

function decodeJson(value: unknown): unknown {
  if (typeof value !== "string") return value;
  try {
    return JSON.parse(value) as unknown;
  } catch {
    return value;
  }
}

function nonEmptyString(value: unknown): string | undefined {
  return typeof value === "string" ? value.trim() || undefined : undefined;
}

function serialize(value: unknown): string | undefined {
  if (value === undefined || value === null) return undefined;
  return typeof value === "string" ? value : JSON.stringify(value);
}

function isDelegatedChildThreadId(threadId: unknown): boolean {
  return nonEmptyString(threadId)?.startsWith("thread:delegated-task:") ?? false;
}

function unquoteDiffPath(raw: string): string {
  const withoutCr = raw.endsWith("\r") ? raw.slice(0, -1) : raw;
  if (withoutCr.length < 2 || !withoutCr.startsWith('"') || !withoutCr.endsWith('"')) {
    return withoutCr;
  }
  const inner = withoutCr.slice(1, -1);
  const chunks: Buffer[] = [];
  let literalStart = 0;

  const flushLiteral = (end: number) => {
    if (end > literalStart) {
      chunks.push(Buffer.from(inner.slice(literalStart, end), "utf8"));
    }
  };

  for (let i = 0; i < inner.length; i += 1) {
    if (inner[i] === "\\" && i + 1 < inner.length) {
      const next = inner[i + 1]!;
      if (next >= "0" && next <= "7") {
        flushLiteral(i);
        const oct = inner.slice(i + 1, i + 4).match(/^[0-7]{1,3}/)?.[0] ?? next;
        chunks.push(Buffer.from([parseInt(oct, 8) & 0xff]));
        i += oct.length;
        literalStart = i + 1;
        continue;
      }
      const mapped =
        next === "a" ? 0x07 :
        next === "b" ? 0x08 :
        next === "f" ? 0x0c :
        next === "t" ? 0x09 :
        next === "n" ? 0x0a :
        next === "r" ? 0x0d :
        next === "v" ? 0x0b :
        next === '"' ? 0x22 :
        next === "\\" ? 0x5c :
        undefined;
      if (mapped !== undefined) {
        flushLiteral(i);
        chunks.push(Buffer.from([mapped]));
        i += 1;
        literalStart = i + 1;
        continue;
      }
    }
  }
  flushLiteral(inner.length);
  return Buffer.concat(chunks).toString("utf8");
}

function normalizeDiffHeaderPaths(raw: string): string[] {
  const unquoted = unquoteDiffPath(raw);
  if (!unquoted.trim() || unquoted === "/dev/null") return [];
  const candidates = [unquoted];
  if (/^[ab]\//.test(unquoted)) {
    const stripped = unquoted.slice(2);
    if (stripped.trim() && stripped !== "/dev/null") {
      candidates.push(stripped);
    }
  }
  return candidates;
}

function normalizeUnquotedSectionPath(
  unquoted: string,
  side: "old" | "new" | "none",
): string | undefined {
  if (!unquoted.trim() || unquoted === "/dev/null") return undefined;
  if (side === "old" && unquoted.startsWith("a/")) {
    const stripped = unquoted.slice(2);
    return stripped.trim() && stripped !== "/dev/null" ? stripped : undefined;
  }
  if (side === "new" && unquoted.startsWith("b/")) {
    const stripped = unquoted.slice(2);
    return stripped.trim() && stripped !== "/dev/null" ? stripped : undefined;
  }
  return unquoted;
}

function normalizeSectionHeaderPath(
  raw: string,
  side: "old" | "new" | "none",
): string | undefined {
  return normalizeUnquotedSectionPath(unquoteDiffPath(raw), side);
}

interface DiffHeaderInspection {
  blocked: boolean;
  paths: string[];
  overflowed: boolean;
  changeType: RawFileChangeEvent["changeType"];
  targetPath?: string;
}

interface DiffSection {
  paths: Set<string>;
  gitOldPath?: string;
  gitNewPath?: string;
  gitAmbiguous: boolean;
  hasDiffGit: boolean;
  oldHeaderUnquoted?: string;
  newHeaderUnquoted?: string;
  oldHeaderPath?: string;
  newHeaderPath?: string;
  renameFromPath?: string;
  renameToPath?: string;
  copyToPath?: string;
  noPrefix: boolean;
  oldHeaderNull: boolean;
  newHeaderNull: boolean;
  oldHeaderSeen: boolean;
  newHeaderSeen: boolean;
  newFileMode: boolean;
  deletedFileMode: boolean;
  renameFrom: boolean;
  renameTo: boolean;
  sawHunk: boolean;
  hasMetadata: boolean;
}

function createDiffSection(): DiffSection {
  return {
    paths: new Set<string>(),
    gitAmbiguous: false,
    hasDiffGit: false,
    noPrefix: false,
    oldHeaderNull: false,
    newHeaderNull: false,
    oldHeaderSeen: false,
    newHeaderSeen: false,
    newFileMode: false,
    deletedFileMode: false,
    renameFrom: false,
    renameTo: false,
    sawHunk: false,
    hasMetadata: false,
  };
}

function resolveSectionTargetPath(section: DiffSection): string | undefined {
  if (section.renameToPath) return section.renameToPath;
  if (section.copyToPath) return section.copyToPath;
  if (section.newHeaderPath) return section.newHeaderPath;
  if (section.oldHeaderPath) return section.oldHeaderPath;
  if (section.renameFromPath) return section.renameFromPath;
  if (!section.gitAmbiguous) {
    return section.gitNewPath ?? section.gitOldPath;
  }
  return undefined;
}

function resolveDiffTargetPath(sections: readonly DiffSection[]): string | undefined {
  const populated = sections.filter((section) => section.hasMetadata);
  if (populated.length === 0) return undefined;
  let targetPath: string | undefined;
  for (const section of populated) {
    const sectionTarget = resolveSectionTargetPath(section);
    if (!sectionTarget) return undefined;
    if (targetPath === undefined) {
      targetPath = sectionTarget;
    } else if (sectionTarget !== targetPath) {
      return undefined;
    }
  }
  return targetPath;
}

function addSectionPath(section: DiffSection, path: string | undefined): void {
  if (path && section.paths.size < MAX_OBSERVED_DIFF_PATHS) {
    section.paths.add(path);
  }
}

function normalizeTargetPaths(filePath: string): string[] {
  const slashNormalized = filePath.trim().replace(/\\/g, "/");
  if (!slashNormalized || slashNormalized === "/dev/null") return [];
  const variants = new Set<string>([slashNormalized]);
  let trimmedDot = slashNormalized;
  while (trimmedDot.startsWith("./")) {
    trimmedDot = trimmedDot.slice(2);
  }
  if (trimmedDot && trimmedDot !== "/dev/null") {
    variants.add(trimmedDot);
  }
  return Array.from(variants);
}

type SectionMatch = { kind: "exact" } | { kind: "suffix"; length: number } | { kind: "none" };

function sectionMatchScore(
  section: DiffSection,
  targetPaths: readonly string[],
): SectionMatch {
  if (section.paths.size === 0 || targetPaths.length === 0) return { kind: "none" };
  const normalizedSectionPaths: string[] = [];
  for (const raw of section.paths) {
    const normalized = raw.replace(/\\/g, "/");
    if (targetPaths.includes(normalized)) {
      return { kind: "exact" };
    }
    let trimmedDot = normalized;
    while (trimmedDot.startsWith("./")) {
      trimmedDot = trimmedDot.slice(2);
    }
    if (targetPaths.includes(trimmedDot)) {
      return { kind: "exact" };
    }
    normalizedSectionPaths.push(trimmedDot);
  }
  let bestSuffixLength = 0;
  for (const target of targetPaths) {
    for (const candidate of normalizedSectionPaths) {
      if (!candidate) continue;
      if (target.endsWith(`/${candidate}`)) {
        bestSuffixLength = Math.max(bestSuffixLength, candidate.length);
      } else if (candidate.endsWith(`/${target}`)) {
        bestSuffixLength = Math.max(bestSuffixLength, target.length);
      }
    }
  }
  return bestSuffixLength > 0 ? { kind: "suffix", length: bestSuffixLength } : { kind: "none" };
}

function classifyDiffSection(section: DiffSection): RawFileChangeEvent["changeType"] {
  const isCreate = section.newFileMode || (section.oldHeaderNull && !section.newHeaderNull);
  const isDelete = section.deletedFileMode || (section.newHeaderNull && !section.oldHeaderNull);
  const isRename = section.renameFrom && section.renameTo;
  if (isCreate && !isDelete) return "create";
  if (isDelete && !isCreate) return "delete";
  if (isRename && !isCreate && !isDelete) return "rename";
  return "modify";
}

function classifyMatchingSections(sections: readonly DiffSection[]): RawFileChangeEvent["changeType"] {
  const first = classifyDiffSection(sections[0]!);
  for (let i = 1; i < sections.length; i += 1) {
    if (classifyDiffSection(sections[i]!) !== first) {
      return "modify";
    }
  }
  return first;
}

function classifyDiffSections(
  sections: readonly DiffSection[],
  targetFilePath?: string,
): RawFileChangeEvent["changeType"] {
  const populated = sections.filter((section) => section.hasMetadata);
  if (populated.length === 0) return "modify";
  if (targetFilePath) {
    const targetPaths = normalizeTargetPaths(targetFilePath);
    const exactMatches: DiffSection[] = [];
    let bestSuffixLength = 0;
    let bestSuffixMatches: DiffSection[] = [];
    for (const section of populated) {
      const match = sectionMatchScore(section, targetPaths);
      if (match.kind === "exact") {
        exactMatches.push(section);
      } else if (match.kind === "suffix") {
        if (match.length > bestSuffixLength) {
          bestSuffixLength = match.length;
          bestSuffixMatches = [section];
        } else if (match.length === bestSuffixLength) {
          bestSuffixMatches.push(section);
        }
      }
    }
    if (exactMatches.length > 0) {
      return classifyMatchingSections(exactMatches);
    }
    if (bestSuffixMatches.length > 0) {
      return classifyMatchingSections(bestSuffixMatches);
    }
    return "modify";
  }
  if (populated.length === 1) {
    return classifyDiffSection(populated[0]!);
  }
  return "modify";
}

function isDiffHeaderLine(line: string): boolean {
  return (
    line.startsWith("diff --git ") ||
    line.startsWith("--- ") ||
    line.startsWith("+++ ") ||
    NEW_FILE_MODE_RE.test(line) ||
    DELETED_FILE_MODE_RE.test(line) ||
    line.startsWith("rename from ") ||
    line.startsWith("rename to ") ||
    line.startsWith("copy from ") ||
    line.startsWith("copy to ") ||
    HUNK_HEADER_RE.test(line)
  );
}

function recordDiffPaths(
  paths: readonly string[],
  observedPaths: Set<string>,
  state: { overflowed: boolean },
): boolean {
  for (const path of paths) {
    if (!path) continue;
    if (
      SHARED_BLOCKLIST.isBlockedPath(path) ||
      SHARED_BLOCKLIST.containsBlockedPathReference(path)
    ) {
      return true;
    }
    if (!observedPaths.has(path)) {
      if (observedPaths.size >= MAX_OBSERVED_DIFF_PATHS) {
        state.overflowed = true;
      } else {
        observedPaths.add(path);
      }
    }
  }
  return false;
}

function inspectDiffGitHeader(
  rest: string,
  observedPaths: Set<string>,
  state: { overflowed: boolean },
  section: DiffSection,
): boolean {
  if (rest.length > MAX_DIFF_HEADER_LENGTH) {
    return true;
  }
  const raw = rest.endsWith("\r") ? rest.slice(0, -1) : rest;
  if (!raw.trim()) return false;

  if (raw.includes('"')) {
    const tokens: string[] = [];
    const tokenRe = /"(?:\\.|[^"\\])*"|\S+/g;
    for (const match of raw.matchAll(tokenRe)) {
      if (tokens.length >= MAX_DIFF_GIT_TOKENS) {
        return true;
      }
      const token = match[0];
      if (token.startsWith('"') && (token.length < 2 || !token.endsWith('"'))) {
        return true;
      }
      if (recordDiffPaths(normalizeDiffHeaderPaths(token), observedPaths, state)) {
        return true;
      }
      tokens.push(token);
    }
    if (tokens.length === 2) {
      const oldUnquoted = unquoteDiffPath(tokens[0]!);
      const newUnquoted = unquoteDiffPath(tokens[1]!);
      if (oldUnquoted.startsWith("a/") && newUnquoted.startsWith("b/")) {
        const oldPath = normalizeSectionHeaderPath(tokens[0]!, "old");
        const newPath = normalizeSectionHeaderPath(tokens[1]!, "new");
        addSectionPath(section, oldPath);
        addSectionPath(section, newPath);
        section.gitOldPath = oldPath;
        section.gitNewPath = newPath;
      } else {
        section.noPrefix = true;
        const oldPath = normalizeSectionHeaderPath(tokens[0]!, "none");
        const newPath = normalizeSectionHeaderPath(tokens[1]!, "none");
        addSectionPath(section, oldPath);
        addSectionPath(section, newPath);
        section.gitOldPath = oldPath;
        section.gitNewPath = newPath;
      }
    } else {
      section.gitAmbiguous = true;
      for (const token of tokens) {
        addSectionPath(section, normalizeSectionHeaderPath(token, "none"));
      }
    }
    return false;
  }

  let symmetricHalf: string | undefined;
  if (raw.length >= 3 && raw.length % 2 === 1) {
    const mid = (raw.length - 1) / 2;
    if (raw[mid] === " ") {
      const half = raw.slice(0, mid);
      if (half.includes(" ") && half === raw.slice(mid + 1)) {
        symmetricHalf = half;
      }
    }
  }

  if (raw.startsWith("a/")) {
    const firstIdx = raw.indexOf(" b/", 2);
    if (firstIdx !== -1) {
      const splitIndices: number[] = [];
      let idx = firstIdx;
      while (idx !== -1) {
        splitIndices.push(idx);
        if (splitIndices.length > MAX_DIFF_GIT_SPLIT_CANDIDATES) {
          return true;
        }
        idx = raw.indexOf(" b/", idx + 3);
      }
      const sectionPairs: Array<[string | undefined, string | undefined]> = [];
      for (const splitIdx of splitIndices) {
        const oldRaw = raw.slice(0, splitIdx);
        const newRaw = raw.slice(splitIdx + 1);
        if (recordDiffPaths(normalizeDiffHeaderPaths(oldRaw), observedPaths, state)) {
          return true;
        }
        if (recordDiffPaths(normalizeDiffHeaderPaths(newRaw), observedPaths, state)) {
          return true;
        }
        sectionPairs.push([
          normalizeSectionHeaderPath(oldRaw, "old"),
          normalizeSectionHeaderPath(newRaw, "new"),
        ]);
      }
      const equalPairs =
        sectionPairs.length > 1
          ? sectionPairs.filter(([oldPath, newPath]) => oldPath !== undefined && oldPath === newPath)
          : sectionPairs;
      if (equalPairs.length > 0 || symmetricHalf === undefined) {
        const chosenPairs = equalPairs.length > 0 ? equalPairs : sectionPairs;
        for (const [oldPath, newPath] of chosenPairs) {
          addSectionPath(section, oldPath);
          addSectionPath(section, newPath);
        }
        if (chosenPairs.length === 1) {
          section.gitOldPath = chosenPairs[0]![0];
          section.gitNewPath = chosenPairs[0]![1];
        } else {
          section.gitAmbiguous = true;
        }
        return false;
      }
    }
  }

  let recordedSymmetricSectionPath = false;
  if (symmetricHalf !== undefined) {
    if (recordDiffPaths(normalizeDiffHeaderPaths(symmetricHalf), observedPaths, state)) {
      return true;
    }
    section.noPrefix = true;
    const symPath = normalizeSectionHeaderPath(symmetricHalf, "none");
    addSectionPath(section, symPath);
    section.gitOldPath = symPath;
    section.gitNewPath = symPath;
    recordedSymmetricSectionPath = true;
  }

  section.noPrefix = true;
  let tokenCount = 0;
  const rawTokens: string[] = [];
  for (const match of raw.matchAll(/\S+/g)) {
    tokenCount += 1;
    if (tokenCount > MAX_DIFF_GIT_TOKENS) {
      return true;
    }
    if (recordDiffPaths(normalizeDiffHeaderPaths(match[0]), observedPaths, state)) {
      return true;
    }
    rawTokens.push(match[0]);
    if (!recordedSymmetricSectionPath) {
      addSectionPath(section, normalizeSectionHeaderPath(match[0], "none"));
    }
  }
  if (!recordedSymmetricSectionPath) {
    if (rawTokens.length === 2) {
      section.gitOldPath = normalizeSectionHeaderPath(rawTokens[0]!, "none");
      section.gitNewPath = normalizeSectionHeaderPath(rawTokens[1]!, "none");
    } else {
      section.gitAmbiguous = true;
    }
  }
  return false;
}

function inspectDiffHeaders(text: string, targetFilePath?: string): DiffHeaderInspection {
  let oldRemaining = 0;
  let newRemaining = 0;
  const observedPaths = new Set<string>();
  const state = { overflowed: false };
  const sections: DiffSection[] = [];
  let currentSection: DiffSection | undefined;

  const startNewSection = (): DiffSection => {
    const section = createDiffSection();
    sections.push(section);
    currentSection = section;
    return section;
  };
  const ensureSection = (): DiffSection => currentSection ?? startNewSection();

  for (const line of text.split(/\r?\n/)) {
    if (oldRemaining > 0 || newRemaining > 0) {
      const prefix = line[0];
      if (prefix === " " || line.length === 0) {
        if (oldRemaining > 0 && newRemaining > 0) {
          oldRemaining -= 1;
          newRemaining -= 1;
          continue;
        }
      } else if (prefix === "-") {
        if (oldRemaining > 0) {
          oldRemaining -= 1;
          continue;
        }
      } else if (prefix === "+") {
        if (newRemaining > 0) {
          newRemaining -= 1;
          continue;
        }
      } else if (prefix === "\\") {
        continue;
      }
      // Line cannot belong to the active hunk; exit hunk and inspect it as a header line.
      oldRemaining = 0;
      newRemaining = 0;
    }

    const hunkMatch = HUNK_HEADER_RE.exec(line);
    if (hunkMatch) {
      if (currentSection) {
        currentSection.sawHunk = true;
      }
      oldRemaining = hunkMatch[1] === undefined ? 1 : Number(hunkMatch[1]);
      newRemaining = hunkMatch[2] === undefined ? 1 : Number(hunkMatch[2]);
      continue;
    }

    if (line.startsWith("diff --git ")) {
      const section = startNewSection();
      section.hasMetadata = true;
      section.hasDiffGit = true;
      if (inspectDiffGitHeader(line.slice("diff --git ".length), observedPaths, state, section)) {
        return { blocked: true, paths: [], overflowed: false, changeType: "modify" };
      }
      continue;
    }
    if (NEW_FILE_MODE_RE.test(line)) {
      const section = currentSection?.sawHunk ? startNewSection() : ensureSection();
      section.newFileMode = true;
      section.hasMetadata = true;
      continue;
    }
    if (DELETED_FILE_MODE_RE.test(line)) {
      const section = currentSection?.sawHunk ? startNewSection() : ensureSection();
      section.deletedFileMode = true;
      section.hasMetadata = true;
      continue;
    }
    if (line.startsWith("--- ") || line.startsWith("+++ ")) {
      if (line.length > MAX_DIFF_HEADER_LENGTH) {
        return { blocked: true, paths: [], overflowed: false, changeType: "modify" };
      }
      const isOld = line.startsWith("--- ");
      const section =
        !currentSection ||
        currentSection.sawHunk ||
        (isOld ? (currentSection.oldHeaderSeen || currentSection.newHeaderSeen) : currentSection.newHeaderSeen)
          ? startNewSection()
          : currentSection;
      section.hasMetadata = true;
      const rawPath = line.slice(4).split("\t", 1)[0] ?? "";
      const unquoted = unquoteDiffPath(rawPath);
      if (isOld) {
        section.oldHeaderSeen = true;
        if (unquoted === "/dev/null") {
          section.oldHeaderNull = true;
        } else if (unquoted.trim()) {
          section.oldHeaderUnquoted = unquoted;
        }
      } else {
        section.newHeaderSeen = true;
        if (unquoted === "/dev/null") {
          section.newHeaderNull = true;
        } else if (unquoted.trim()) {
          section.newHeaderUnquoted = unquoted;
        }
      }
      if (recordDiffPaths(normalizeDiffHeaderPaths(rawPath), observedPaths, state)) {
        return { blocked: true, paths: [], overflowed: false, changeType: "modify" };
      }
      continue;
    }
    if (line.startsWith("rename from ") || line.startsWith("rename to ")) {
      if (line.length > MAX_DIFF_HEADER_LENGTH) {
        return { blocked: true, paths: [], overflowed: false, changeType: "modify" };
      }
      const isFrom = line.startsWith("rename from ");
      const section =
        !currentSection || currentSection.sawHunk || (isFrom ? currentSection.renameFrom : currentSection.renameTo)
          ? startNewSection()
          : currentSection;
      section.hasMetadata = true;
      if (isFrom) {
        section.renameFrom = true;
      } else {
        section.renameTo = true;
      }
      const rawPath = line.slice(isFrom ? "rename from ".length : "rename to ".length);
      if (recordDiffPaths(normalizeDiffHeaderPaths(rawPath), observedPaths, state)) {
        return { blocked: true, paths: [], overflowed: false, changeType: "modify" };
      }
      const sectionPath = normalizeSectionHeaderPath(rawPath, "none");
      addSectionPath(section, sectionPath);
      if (isFrom) {
        section.renameFromPath = sectionPath;
      } else {
        section.renameToPath = sectionPath;
      }
      continue;
    }
    if (line.startsWith("copy from ") || line.startsWith("copy to ")) {
      if (line.length > MAX_DIFF_HEADER_LENGTH) {
        return { blocked: true, paths: [], overflowed: false, changeType: "modify" };
      }
      const isTo = line.startsWith("copy to ");
      const section = currentSection?.sawHunk ? startNewSection() : ensureSection();
      section.hasMetadata = true;
      const rawPath = line.slice(isTo ? "copy to ".length : "copy from ".length);
      if (recordDiffPaths(normalizeDiffHeaderPaths(rawPath), observedPaths, state)) {
        return { blocked: true, paths: [], overflowed: false, changeType: "modify" };
      }
      const sectionPath = normalizeSectionHeaderPath(rawPath, "none");
      addSectionPath(section, sectionPath);
      if (isTo) {
        section.copyToPath = sectionPath;
      }
    }
  }
  for (const section of sections) {
    const literalSamePair =
      !section.hasDiffGit &&
      section.oldHeaderUnquoted !== undefined &&
      section.newHeaderUnquoted !== undefined &&
      section.oldHeaderUnquoted === section.newHeaderUnquoted;
    const preservePrefix = section.noPrefix || literalSamePair;
    if (section.oldHeaderUnquoted !== undefined) {
      section.oldHeaderPath = normalizeUnquotedSectionPath(
        section.oldHeaderUnquoted,
        preservePrefix ? "none" : "old",
      );
      addSectionPath(section, section.oldHeaderPath);
    }
    if (section.newHeaderUnquoted !== undefined) {
      section.newHeaderPath = normalizeUnquotedSectionPath(
        section.newHeaderUnquoted,
        preservePrefix ? "none" : "new",
      );
      addSectionPath(section, section.newHeaderPath);
    }
  }
  return {
    blocked: false,
    paths: Array.from(observedPaths),
    overflowed: state.overflowed,
    changeType: classifyDiffSections(sections, targetFilePath),
    targetPath: resolveDiffTargetPath(sections),
  };
}

function referencesBlockedArtifact(values: readonly unknown[]): boolean {
  for (const value of values) {
    if (typeof value !== "string" || !value.trim()) continue;
    if (SHARED_BLOCKLIST.isBlockedPath(value) || SHARED_BLOCKLIST.containsBlockedPathReference(value)) {
      return true;
    }
  }
  return false;
}

function getItemSourceThreadId(item: T3ThreadItem): { valid: boolean; value?: string } {
  const rawSource = item.sourceThreadId;
  const rawThread = item.threadId;
  if (rawSource != null && typeof rawSource !== "string") return { valid: false };
  if (rawThread != null && typeof rawThread !== "string") return { valid: false };
  const sourceId = nonEmptyString(rawSource);
  const threadId = nonEmptyString(rawThread);
  if (rawSource != null && !sourceId) return { valid: false };
  if (rawThread != null && !threadId) return { valid: false };
  if (sourceId && threadId && sourceId !== threadId) return { valid: false };
  return { valid: true, value: sourceId ?? threadId };
}

function getEffectiveSourceThreadId(
  item: T3ThreadItem,
  enclosingThreadId: string | undefined,
): { valid: boolean; value?: string } {
  const itemSource = getItemSourceThreadId(item);
  if (!itemSource.valid) return { valid: false };
  return { valid: true, value: itemSource.value ?? nonEmptyString(enclosingThreadId) };
}

function isForeignSourceThread(
  effectiveThreadId: string | undefined,
  pageThreadId: string | undefined,
): effectiveThreadId is string {
  return effectiveThreadId !== undefined && effectiveThreadId !== pageThreadId;
}

function isHighSurrogate(code: number): boolean {
  return code >= 0xd800 && code <= 0xdbff;
}

function isLowSurrogate(code: number): boolean {
  return code >= 0xdc00 && code <= 0xdfff;
}

function hasSplitSurrogateBoundary(prefix: string, nextChunk: string): boolean {
  return (
    prefix.length > 0 &&
    nextChunk.length > 0 &&
    isHighSurrogate(prefix.charCodeAt(prefix.length - 1)) &&
    isLowSurrogate(nextChunk.charCodeAt(0))
  );
}

function joinedUtf8ByteLength(
  prefixText: string,
  prefixBytes: number,
  nextChunk: string,
): number {
  const chunkBytes = Buffer.byteLength(nextChunk, "utf8");
  return prefixBytes + chunkBytes - (hasSplitSurrogateBoundary(prefixText, nextChunk) ? 2 : 0);
}

function parseSourceTimestamp(item: T3ThreadItem): number | undefined {
  if (typeof item.updatedAt === "string") {
    const updated = Date.parse(item.updatedAt);
    if (isValidDateTimestamp(updated)) {
      return updated;
    }
  }
  if (typeof item.createdAt === "string") {
    const created = Date.parse(item.createdAt);
    if (isValidDateTimestamp(created)) {
      return created;
    }
  }
  return undefined;
}

function parseT3ItemTimestamp(
  item: T3ThreadItem,
  fallbackOrOptions?: number | ParseLineOptions,
): ParsedRecordTimestamp {
  const sourceTs = parseSourceTimestamp(item);
  if (sourceTs !== undefined) {
    return { ts: sourceTs };
  }
  const rawSourceTs = item.updatedAt !== undefined ? item.updatedAt : item.createdAt;
  return parseRecordTimestamp(rawSourceTs, fallbackOrOptions);
}

function isPreShareInitialItem(
  item: T3ThreadItem,
  sinceTs: number | undefined,
): boolean {
  if (sinceTs === undefined) {
    return true;
  }
  const sourceTs = parseSourceTimestamp(item);
  return sourceTs === undefined || sourceTs < sinceTs;
}

function isValidTruncationMetadata(item: Record<string, unknown>): boolean {
  const { textTruncated, nextTextOffset } = item;
  if (textTruncated !== undefined && typeof textTruncated !== "boolean") {
    return false;
  }
  if (
    nextTextOffset !== undefined &&
    nextTextOffset !== null &&
    (typeof nextTextOffset !== "number" ||
      !Number.isSafeInteger(nextTextOffset) ||
      nextTextOffset < 0)
  ) {
    return false;
  }
  if (nextTextOffset !== undefined && nextTextOffset !== null && textTruncated !== true) {
    return false;
  }
  return true;
}

function parseItem(
  item: T3ThreadItem,
  fallbackOrOptions?: number | ParseLineOptions,
): RawAgentEvent | undefined {
  const sourceThread = getItemSourceThreadId(item);
  if (!sourceThread.valid || !isValidTruncationMetadata(item)) {
    return;
  }
  const parsedTs = parseT3ItemTimestamp(item, fallbackOrOptions);
  const base = {
    id: item.itemId,
    ts: parsedTs.ts,
    ...(parsedTs.tsOmitted ? { tsOmitted: true as const } : {}),
    context: sourceThread.value ? { threadId: sourceThread.value } : undefined,
  };
  switch (item.type) {
    case "user_message":
    case "assistant_message": {
      // Fail closed on truncated/incomplete chat messages: never publish raw partial text before
      // hydration completes, because an env literal or secret split at the truncation boundary
      // would miss exact-value masking and expose its prefix. Only adapter-constructed omission
      // markers carrying the private RESOLVED_TRUNCATED_OMISSION symbol are emitted while truncated.
      if (item.textTruncated === true && !isResolvedTruncatedOmission(item)) {
        return;
      }
      const text = item.text;
      if (!text?.trim() || (item.type === "assistant_message" && /^workspace ready\.?$/i.test(text.trim()))) {
        return;
      }
      const role = item.type === "user_message" ? "user" : "assistant";
      return {
        ...base,
        kind: "message",
        role,
        speaker: { name: role, kind: role === "user" ? "human" : "agent" },
        text,
      };
    }
    case "dynamic_tool":
    case "command_execution": {
      if (item.type === "command_execution" && /^workspace ready\.?$/i.test((item.title ?? "").trim())) {
        return;
      }
      // Never derive guest-visible tool fields (payload, command, rawStdout, etc.) from
      // truncated item.text: a secret split across the source truncation boundary would miss
      // exact-value masking and leak its prefix through projection.
      const isTruncated = item.textTruncated === true;
      const payload =
        asRecord(decodeJson(item.payload)) ??
        (!isTruncated ? asRecord(decodeJson(item.text)) : undefined);
      const input = decodeJson(item.input ?? payload?.input);
      const args = asRecord(input);
      let commandFromText: string | undefined;
      let stdoutFromText: string | undefined;
      if (!isTruncated && item.type === "command_execution" && typeof item.text === "string") {
        const lines = item.text.split(/\r?\n/);
        if (lines[0]?.startsWith("$ ")) {
          commandFromText = lines[0].slice(2).trim() || undefined;
          stdoutFromText = lines.slice(1).join("\n").trim() || undefined;
        }
      }
      const toolName =
        nonEmptyString(item.toolName ?? item.name ?? payload?.toolName ?? payload?.name ?? args?.toolName) ??
        item.type;
      const summary =
        nonEmptyString(item.summary ?? payload?.summary ?? args?.summary ?? args?.description ?? item.title) ??
        toolName;
      const filePath = nonEmptyString(args?.filePath ?? args?.file_path ?? args?.path ?? args?.Path);
      const command = nonEmptyString(
        item.command ?? payload?.command ?? args?.command ?? args?.CommandLine ?? commandFromText,
      );
      const output =
        item.output ?? payload?.output ?? item.aggregatedOutput ?? payload?.aggregatedOutput ?? stdoutFromText;
      const truncatedCommandLine =
        isTruncated && item.type === "command_execution" && typeof item.text === "string"
          ? (() => {
              const firstLine = item.text.split(/\r?\n/, 1)[0];
              return firstLine?.startsWith("$ ") ? firstLine.slice(2).trim() || undefined : undefined;
            })()
          : undefined;
      const references = [
        toolName,
        summary,
        item.title,
        filePath,
        command,
        truncatedCommandLine,
        serialize(input),
        item.type === "dynamic_tool" && !payload ? item.text : undefined,
      ];
      if (referencesBlockedArtifact(references)) {
        return;
      }
      return {
        ...base,
        kind: "tool_call",
        toolName,
        summary,
        filePath,
        command,
        rawStdout: serialize(output),
      };
    }
    case "file_change": {
      // Fail closed on truncated/incomplete file_change items: we cannot verify that no blocked
      // or out-of-scope file path appears in the omitted continuation of a multi-file patch.
      if (item.textTruncated === true) {
        return;
      }
      const text = typeof item.text === "string" ? item.text : "";
      const firstLine = text.split(/\r?\n/, 1)[0]?.trim();
      const explicitFilePath = nonEmptyString(item.filePath);
      const targetFilePath =
        explicitFilePath ?? (firstLine && !isDiffHeaderLine(firstLine) ? firstLine : undefined);
      if (targetFilePath && referencesBlockedArtifact([targetFilePath, item.title])) {
        return;
      }
      const diffInspection = inspectDiffHeaders(text, targetFilePath);
      if (diffInspection.blocked) {
        return;
      }
      const filePath = targetFilePath ?? diffInspection.targetPath;
      if (!filePath || referencesBlockedArtifact([filePath, item.title])) {
        return;
      }
      const extraPaths = diffInspection.paths.filter((path) => path !== filePath);
      const context =
        base.context || extraPaths.length > 0 || diffInspection.overflowed
          ? {
              ...base.context,
              ...(extraPaths.length > 0 ? { extraPaths } : {}),
              ...(diffInspection.overflowed ? { observedPathsOverflowed: true as const } : {}),
            }
          : undefined;
      return {
        ...base,
        ...(context ? { context } : {}),
        kind: "file_change",
        filePath,
        changeType: diffInspection.changeType,
        diffPatch: text.includes("\n") ? text : undefined,
      };
    }
    case "subagent": {
      const title = nonEmptyString(item.title) ?? "Subagent";
      const explicitSummary = nonEmptyString(item.summary);
      if (referencesBlockedArtifact([title, explicitSummary])) {
        return;
      }
      // Never derive guest-visible summary or transcript from truncated subagent text: a secret
      // split across the source truncation boundary would miss exact-value masking. When truncated,
      // emit only independently supplied metadata and omit all text-derived fields.
      // When complete, pass the full un-truncated first line so projection applies exact-value
      // masking and secret scrubbing BEFORE imposing any display length limit.
      const isTruncated = item.textTruncated === true;
      const text = !isTruncated && typeof item.text === "string" ? item.text.trim() : "";
      const firstLine = text
        .split(/\r\n|[\r\n\u2028\u2029]/)
        .find((line) => line.trim().length > 0)
        ?.trim();
      const summary = isTruncated
        ? (explicitSummary ?? title)
        : (firstLine ?? explicitSummary ?? title);
      const status =
        item.status === "completed" ? "done" : item.status === "failed" ? "failed" : "running";
      const parentChildId = nonEmptyString(item.parentChildId ?? item.parentSubagentId);
      return {
        ...base,
        kind: "subagent_event",
        parentEventId: nonEmptyString(item.runId) ?? item.itemId,
        ...(parentChildId ? { parentChildId } : {}),
        childId: nonEmptyString(item.subagentId) ?? item.itemId,
        title,
        status,
        summary,
        rawTranscript: text || undefined,
      };
    }
  }
}

export function parseT3ThreadItems(
  items: readonly T3ThreadItem[],
  options?: {
    threadTitle?: string;
    fallbackTs?: number;
    timestampPolicy?: RecordTimestampPolicy;
  },
): RawAgentEvent[] {
  const timestampOptions: ParseLineOptions | undefined =
    options?.timestampPolicy !== undefined || options?.fallbackTs !== undefined
      ? { fallbackTs: options.fallbackTs, timestampPolicy: options.timestampPolicy }
      : undefined;
  const events: RawAgentEvent[] = [];
  for (const item of items) {
    const event = parseItem(item, timestampOptions);
    if (event) events.push(event);
  }
  return events;
}

const execFileAsync = promisify(execFile);

export function createAcpT3ThreadFetcher(
  options: { nodeBin?: string; entrypoint?: string } = {},
): T3ThreadFetcher {
  const nodeBin = options.nodeBin ?? process.env.T3_ACP_MCP_NODE;
  const entrypoint = options.entrypoint ?? process.env.T3_ACP_MCP_ENTRYPOINT;

  return async (request, signal) => {
    if (!nodeBin) throw new Error("Set T3_ACP_MCP_NODE to the T3 ACP runtime executable");
    if (signal?.aborted) throw new Error("T3 thread read aborted");

    let stdout: string;
    try {
      ({ stdout } = await execFileAsync(
        nodeBin,
        [
          ...(entrypoint ? [entrypoint] : []),
          "acp-mcp-call",
          "t3_thread_read",
          JSON.stringify({ ...request, view: "activity" }),
        ],
        {
          env: { ...process.env, ELECTRON_RUN_AS_NODE: "1" },
          encoding: "utf8",
          timeout: 30_000,
          maxBuffer: 16 * 1024 * 1024,
          signal,
        },
      ));
    } catch (caught) {
      if (signal?.aborted) {
        throw new Error("T3 thread read aborted");
      }
      // Subprocess errors can contain raw thread output and invocation arguments.
      const code = (caught as NodeJS.ErrnoException).code;
      throw new Error(
        code === undefined ? "T3 thread read command failed" : `T3 thread read command failed (${code})`,
      );
    }

    return unwrapT3ThreadRead(stdout);
  };
}

export function unwrapT3ThreadRead(raw: unknown): T3ThreadReadResult {
  const envelope = asRecord(decodeJson(raw));
  const result = asRecord(envelope?.result) ?? envelope;
  const textContent = Array.isArray(result?.content)
    ? result.content.find((content: unknown) => asRecord(content)?.type === "text")
    : undefined;
  const payload =
    asRecord(result?.structuredContent) ??
    asRecord(decodeJson(asRecord(textContent)?.text)) ??
    result;
  if (
    result?.isError ||
    !payload ||
    !Array.isArray(payload.items) ||
    typeof payload.hasMore !== "boolean" ||
    !(payload.nextPosition === null || Number.isSafeInteger(payload.nextPosition))
  ) {
    throw new Error("Invalid response from t3_thread_read");
  }
  for (const item of payload.items) {
    if (
      !asRecord(item) ||
      !Number.isSafeInteger(item.position) ||
      typeof item.itemId !== "string" ||
      typeof item.type !== "string" ||
      (item.text != null && typeof item.text !== "string") ||
      (item.title != null && typeof item.title !== "string") ||
      (item.updatedAt != null && typeof item.updatedAt !== "string") ||
      (item.sourceThreadId != null && typeof item.sourceThreadId !== "string") ||
      (item.threadId != null && typeof item.threadId !== "string") ||
      !isValidTruncationMetadata(item)
    ) {
      throw new Error("Invalid item in t3_thread_read");
    }
  }
  return payload as unknown as T3ThreadReadResult;
}

export interface T3HydrationProgress {
  baseFingerprint: string;
  text: string;
  nextTextOffset: number;
  byteLength: number;
  updatedAt?: string;
  filePath?: string;
  title?: string;
}

export interface T3PreShareSuppression {
  baseFingerprint: string;
  identityFingerprint: string;
  prefixLength: number;
  prefixHash: string;
  wasTruncated: boolean;
  timestamp?: ParsedItemTimestamp;
  filePath?: string | null;
  title?: string | null;
}

export interface T3RetainedPreShareDigest {
  timestamp?: ParsedItemTimestamp;
  revision?: string;
  itemType?: string;
  isTextOnly?: boolean;
  textHash?: string;
  textLength?: number;
  preShareSuppression?: T3PreShareSuppression;
}

export interface T3EvictedItemState {
  position: number;
  timestamp?: ParsedItemTimestamp;
  revision?: string;
  itemType?: string;
  isTextOnly?: boolean;
  textHash?: string;
  textLength?: number;
  preShare?: boolean;
  preShareSuppression?: T3PreShareSuppression;
}

export interface T3DeltaCursor {
  afterPosition: number;
  baseline: Map<string, string>;
  positions?: Map<string, number>;
  mutablePositions?: Map<string, number>;
  runningTimestamps?: Map<string, ParsedItemTimestamp>;
  completedItems?: Map<string, T3CompletedItemState>;
  evictedItems?: Map<string, T3EvictedItemState>;
  retainedPreShareDigests?: Map<string, T3RetainedPreShareDigest>;
  hydrations?: Map<string, T3HydrationProgress>;
  hydratedFingerprints?: Map<string, string>;
  cappedHydrationFingerprints?: Map<string, string>;
  suppressedPreShare?: Map<string, T3PreShareSuppression>;
  unresolvedFloor?: number;
  unresolvedCeiling?: number;
  unresolvedPositions?: Set<number>;
  unresolvedItems?: Map<string, number>;
  prunedThroughPosition?: number;
  prunedMaxTimestamp?: ParsedItemTimestamp;
  hasPrunedUndated?: boolean;
  preShareMaxTimestamp?: ParsedItemTimestamp;
  preShareMaxPosition?: number;
  preShareEvicted?: boolean;
}

interface T3DeltaOptions {
  threadId?: string;
  allowChildThread?: boolean;
}

type T3Update = { event: RawAgentEvent; revision: string };
type T3DeltaEntry = {
  key: string;
  event: RawAgentEvent;
  revision: string;
};

const CHILD_THREAD_ERROR =
  "Refusing to read a delegated child thread because t3_thread_read marks child results as delivered. Share the parent thread instead.";
const THREAD_MISMATCH_ERROR = "T3 page does not match the shared thread";
const CONTINUATION_SOURCE_MISMATCH_ERROR =
  "T3 continuation chunk sourceThreadId does not match item";
const CONTINUATION_TYPE_MISMATCH_ERROR =
  "T3 continuation chunk type does not match item";

function assertShareableThread(page: T3ThreadReadResult, options?: T3DeltaOptions): void {
  if (
    !options?.allowChildThread &&
    (page.thread?.parentThreadId != null ||
      page.parentThreadId != null ||
      [options?.threadId, page.thread?.threadId, page.threadId].some(isDelegatedChildThreadId))
  ) {
    throw new Error(CHILD_THREAD_ERROR);
  }

  const rawPageThreadId = page.threadId;
  const rawNestedThreadId = page.thread?.threadId;
  if (rawPageThreadId != null && typeof rawPageThreadId !== "string") {
    throw new Error(THREAD_MISMATCH_ERROR);
  }
  if (rawNestedThreadId != null && typeof rawNestedThreadId !== "string") {
    throw new Error(THREAD_MISMATCH_ERROR);
  }
  const pageThreadId = nonEmptyString(rawPageThreadId);
  const nestedThreadId = nonEmptyString(rawNestedThreadId);
  if (pageThreadId && nestedThreadId && pageThreadId !== nestedThreadId) {
    throw new Error(THREAD_MISMATCH_ERROR);
  }
  const expectedThreadId = nonEmptyString(options?.threadId);
  if (expectedThreadId) {
    if (
      (rawPageThreadId != null && pageThreadId !== expectedThreadId) ||
      (rawNestedThreadId != null && nestedThreadId !== expectedThreadId)
    ) {
      throw new Error(THREAD_MISMATCH_ERROR);
    }
  }
}

function isRunningItem(item: T3ThreadItem): boolean {
  return NON_TERMINAL_STATUSES.has(item.status ?? "");
}

function isTextOnlyItemType(type: string): boolean {
  return type === "user_message" || type === "assistant_message";
}

function isHydratableItemType(type: string): boolean {
  return isTextOnlyItemType(type) || type === "file_change";
}

function isHydratableTruncatedItem(item: T3ThreadItem): boolean {
  return (
    isHydratableItemType(item.type) &&
    getItemSourceThreadId(item).valid &&
    item.textTruncated === true &&
    typeof item.nextTextOffset === "number" &&
    Number.isSafeInteger(item.nextTextOffset) &&
    item.nextTextOffset >= 0
  );
}

function isMutableItem(
  item: T3ThreadItem,
  options?: { requireNextTextOffset?: boolean },
): boolean {
  if (!getItemSourceThreadId(item).valid) {
    return false;
  }
  if (isRunningItem(item)) return true;
  if (!isHydratableItemType(item.type) || item.textTruncated !== true) {
    return false;
  }
  if (options?.requireNextTextOffset) {
    return isHydratableTruncatedItem(item);
  }
  return true;
}

type ContinuationChunkMatch =
  | { status: "matched"; item: T3ThreadItem }
  | { status: "revision_mismatch" }
  | { status: "missing" };

function selectMatchingContinuationChunk(
  original: T3ThreadItem,
  candidates: readonly T3ThreadItem[],
  originalEnclosingThreadId: string | undefined,
  continuationEnclosingThreadId: string | undefined,
  expectedUpdatedAt: string | undefined = nonEmptyString(original.updatedAt),
  expectedFilePath: string | undefined = nonEmptyString(original.filePath),
  expectedTitle: string | undefined = nonEmptyString(original.title),
): ContinuationChunkMatch {
  const sameId = candidates.filter((it) => it.itemId === original.itemId);
  if (sameId.length === 0) return { status: "missing" };

  const origEffective = getEffectiveSourceThreadId(original, originalEnclosingThreadId);
  if (!origEffective.valid) {
    throw new Error(CONTINUATION_SOURCE_MISMATCH_ERROR);
  }

  let sawSourceConflict = false;
  let sawTypeConflict = false;
  let sawRevisionConflict = false;
  for (const candidate of sameId) {
    const chunkEffective = getEffectiveSourceThreadId(candidate, continuationEnclosingThreadId);
    if (!chunkEffective.valid || chunkEffective.value !== origEffective.value) {
      sawSourceConflict = true;
      continue;
    }
    if (candidate.type !== original.type) {
      sawTypeConflict = true;
      continue;
    }
    const candidateUpdatedAt = nonEmptyString(candidate.updatedAt);
    if (
      expectedUpdatedAt !== undefined &&
      candidateUpdatedAt !== undefined &&
      expectedUpdatedAt !== candidateUpdatedAt
    ) {
      sawRevisionConflict = true;
      continue;
    }
    if (original.type === "file_change") {
      const candFilePath = nonEmptyString(candidate.filePath);
      const candTitle = nonEmptyString(candidate.title);
      if (
        (expectedFilePath !== undefined && candFilePath !== undefined && expectedFilePath !== candFilePath) ||
        (expectedTitle !== undefined && candTitle !== undefined && expectedTitle !== candTitle)
      ) {
        sawRevisionConflict = true;
        continue;
      }
    }
    return { status: "matched", item: candidate };
  }

  if (sawRevisionConflict) {
    return { status: "revision_mismatch" };
  }
  if (sawTypeConflict) {
    throw new Error(CONTINUATION_TYPE_MISMATCH_ERROR);
  }
  if (sawSourceConflict) {
    throw new Error(CONTINUATION_SOURCE_MISMATCH_ERROR);
  }
  return { status: "missing" };
}

function selectMatchingBaseItem(
  original: T3ThreadItem,
  candidates: readonly T3ThreadItem[],
  originalEnclosingThreadId: string | undefined,
  rereadEnclosingThreadId: string | undefined,
): T3ThreadItem | undefined {
  const sameId = candidates.filter((it) => it.itemId === original.itemId);
  if (sameId.length === 0) return undefined;

  const origEffective = getEffectiveSourceThreadId(original, originalEnclosingThreadId);
  if (!origEffective.valid) {
    throw new Error(CONTINUATION_SOURCE_MISMATCH_ERROR);
  }

  let sawSourceConflict = false;
  let sawTypeConflict = false;
  let matched: T3ThreadItem | undefined;
  for (const candidate of sameId) {
    const candidateEffective = getEffectiveSourceThreadId(candidate, rereadEnclosingThreadId);
    if (!candidateEffective.valid || candidateEffective.value !== origEffective.value) {
      sawSourceConflict = true;
      continue;
    }
    if (candidate.type !== original.type) {
      sawTypeConflict = true;
      continue;
    }
    matched = candidate;
  }

  if (matched) return matched;
  if (sawTypeConflict) {
    throw new Error(CONTINUATION_TYPE_MISMATCH_ERROR);
  }
  if (sawSourceConflict) {
    throw new Error(CONTINUATION_SOURCE_MISMATCH_ERROR);
  }
  return undefined;
}

const LOCAL_ID_ESCAPE_PREFIX = "t3l:";
const QUALIFIED_THREAD_ID_PREFIX_RE = /^[1-9]\d*:/;

function qualifyThreadId(threadId: string, id: string): string {
  return `${threadId.length}:${threadId}:${id}`;
}

function escapeLocalEventId(id: string): string {
  if (id.startsWith(LOCAL_ID_ESCAPE_PREFIX) || QUALIFIED_THREAD_ID_PREFIX_RE.test(id)) {
    return `${LOCAL_ID_ESCAPE_PREFIX}${id}`;
  }
  return id;
}

function itemTrackingKey(effectiveThreadId: string | undefined, itemId: string): string {
  return effectiveThreadId !== undefined
    ? `t:${qualifyThreadId(effectiveThreadId, itemId)}`
    : `u:${itemId}`;
}

function qualifyEventForThread(event: RawAgentEvent, threadId: string): RawAgentEvent {
  if (event.kind === "subagent_event") {
    return {
      ...event,
      id: qualifyThreadId(threadId, event.id),
      childId: qualifyThreadId(threadId, event.childId),
      parentEventId: qualifyThreadId(threadId, event.parentEventId),
      ...(event.parentChildId !== undefined
        ? { parentChildId: qualifyThreadId(threadId, event.parentChildId) }
        : {}),
    };
  }
  return { ...event, id: qualifyThreadId(threadId, event.id) };
}

function escapeLocalEventIds(event: RawAgentEvent): RawAgentEvent {
  if (event.kind === "subagent_event") {
    const id = escapeLocalEventId(event.id);
    const childId = escapeLocalEventId(event.childId);
    const parentEventId = escapeLocalEventId(event.parentEventId);
    const parentChildId =
      event.parentChildId !== undefined ? escapeLocalEventId(event.parentChildId) : undefined;
    if (
      id === event.id &&
      childId === event.childId &&
      parentEventId === event.parentEventId &&
      parentChildId === event.parentChildId
    ) {
      return event;
    }
    return {
      ...event,
      id,
      childId,
      parentEventId,
      ...(parentChildId !== undefined ? { parentChildId } : {}),
    };
  }
  const id = escapeLocalEventId(event.id);
  return id === event.id ? event : { ...event, id };
}

function normalizeMetadataValue(value: unknown): string | null {
  if (typeof value === "string") return value;
  if (value == null) return null;
  if (typeof value === "number" || typeof value === "boolean") {
    return `${typeof value}:${String(value)}`;
  }
  return `non-primitive:${typeof value}`;
}

function hashText(text: string): string {
  return createHash("sha256").update(text).digest("hex");
}

function computeHydrationBaseFingerprint(
  item: T3ThreadItem,
  effectiveThreadId: string | undefined,
): string {
  return createHash("sha256")
    .update(
      JSON.stringify([
        item.type,
        effectiveThreadId ?? null,
        item.position,
        normalizeMetadataValue(item.createdAt),
        normalizeMetadataValue(item.updatedAt),
        item.text ?? "",
        item.nextTextOffset ?? null,
        ...(item.type === "file_change"
          ? [normalizeMetadataValue(item.filePath), normalizeMetadataValue(item.title)]
          : []),
      ]),
    )
    .digest("hex");
}

function computePreShareIdentityFingerprint(
  item: T3ThreadItem,
  effectiveThreadId: string | undefined,
): string {
  return createHash("sha256")
    .update(
      JSON.stringify([
        item.type,
        effectiveThreadId ?? null,
        normalizeMetadataValue(item.createdAt),
        normalizeMetadataValue(item.updatedAt),
        ...(item.type === "file_change"
          ? [normalizeMetadataValue(item.filePath), normalizeMetadataValue(item.title)]
          : []),
      ]),
    )
    .digest("hex");
}

function computePreShareBaseFingerprint(
  item: T3ThreadItem,
  effectiveThreadId: string | undefined,
): string {
  return createHash("sha256")
    .update(
      JSON.stringify([
        item.type,
        effectiveThreadId ?? null,
        normalizeMetadataValue(item.createdAt),
        normalizeMetadataValue(item.updatedAt),
        item.text ?? "",
        ...(item.type === "file_change"
          ? [normalizeMetadataValue(item.filePath), normalizeMetadataValue(item.title)]
          : []),
      ]),
    )
    .digest("hex");
}

function createPreShareSuppression(
  item: T3ThreadItem,
  effectiveThreadId: string | undefined,
): T3PreShareSuppression {
  const prefix = item.text ?? "";
  const timestamp = parseItemTimestamp(item);
  return {
    baseFingerprint: computePreShareBaseFingerprint(item, effectiveThreadId),
    identityFingerprint: computePreShareIdentityFingerprint(item, effectiveThreadId),
    prefixLength: prefix.length,
    prefixHash: hashText(prefix),
    wasTruncated: item.textTruncated === true,
    ...(timestamp ? { timestamp } : {}),
    ...(item.type === "file_change"
      ? {
          filePath: normalizeMetadataValue(item.filePath),
          title: normalizeMetadataValue(item.title),
        }
      : {}),
  };
}

function matchesSuppressedPreShareInlineExpansion(
  entry: T3PreShareSuppression | undefined,
  item: T3ThreadItem,
  effectiveThreadId: string | undefined,
): boolean {
  if (!entry || !entry.wasTruncated || !isHydratableItemType(item.type)) {
    return false;
  }
  if (entry.identityFingerprint !== computePreShareIdentityFingerprint(item, effectiveThreadId)) {
    return false;
  }
  const text = item.text ?? "";
  return (
    text.length >= entry.prefixLength &&
    hashText(text.slice(0, entry.prefixLength)) === entry.prefixHash
  );
}

function computeItemContentRevision(
  item: T3ThreadItem,
  effectiveThreadId: string | undefined,
  pageThreadId: string | undefined,
  fallbackOrOptions?: number | ParseLineOptions,
  qualifyAllIds = false,
  trackTimestampState = false,
): { event: RawAgentEvent; revision: string } | undefined {
  let event = parseItem(item, fallbackOrOptions);
  if (!event) return undefined;

  if (effectiveThreadId) {
    event.context = event.context
      ? { ...event.context, threadId: event.context.threadId ?? effectiveThreadId }
      : { threadId: effectiveThreadId };
  }
  if (qualifyAllIds && effectiveThreadId) {
    event = qualifyEventForThread(event, effectiveThreadId);
  } else if (isForeignSourceThread(effectiveThreadId, pageThreadId)) {
    event = qualifyEventForThread(event, effectiveThreadId);
  } else {
    event = escapeLocalEventIds(event);
  }
  // Ignore concrete timestamp values so a status-only transition between valid timestamps with
  // identical content stays deduplicated. When tracking timestamp eligibility, classify the
  // source item's timestamp (valid/omitted/invalid) so an item rejected for a missing or
  // malformed timestamp is reconsidered once it acquires a valid timestamp, while still
  // skipping status-only retries whose timestamp remains unchanged (e.g. still omitted).
  const { ts: _ts, tsOmitted: _tsOmitted, ...content } = event;
  const revisionInput = trackTimestampState
    ? (() => {
        const sourceTs = parseT3ItemTimestamp(item, { timestampPolicy: "history" });
        const timestampState = isValidDateTimestamp(sourceTs.ts)
          ? "valid"
          : sourceTs.tsOmitted
            ? "omitted"
            : "invalid";
        return { content, timestampState };
      })()
    : content;
  const revision = createHash("sha256").update(JSON.stringify(revisionInput)).digest("hex");
  return { event, revision };
}

function collectPageDelta(
  page: T3ThreadReadResult,
  baseline: ReadonlyMap<string, string> | undefined,
  afterPosition: number,
  threadId: string | undefined,
  fallbackOrOptions?: number | ParseLineOptions,
  skipItemIndices?: ReadonlySet<number>,
  qualifyAllIds = false,
  trackTimestampState = false,
) {
  const entries: T3DeltaEntry[] = [];
  const pageRevisions = new Map<string, string>();
  const truncatedItemIds: string[] = [];
  const runningItemIds: string[] = [];
  const pageThreadId = nonEmptyString(threadId);
  let skipped = 0;
  let highWaterMark = Math.max(afterPosition, page.nextPosition ?? -1);
  let firstMutablePosition = Infinity;

  for (let idx = 0; idx < page.items.length; idx += 1) {
    const item = page.items[idx]!;
    const effectiveSource = getEffectiveSourceThreadId(item, pageThreadId);
    if (!effectiveSource.valid) {
      continue;
    }
    highWaterMark = Math.max(highWaterMark, item.position);
    if (skipItemIndices?.has(idx)) {
      skipped += 1;
      continue;
    }
    if (item.textTruncated === true) truncatedItemIds.push(item.itemId);
    if (isRunningItem(item)) {
      runningItemIds.push(item.itemId);
    }
    if (isMutableItem(item)) {
      firstMutablePosition = Math.min(firstMutablePosition, item.position);
    }

    const computed = computeItemContentRevision(
      item,
      effectiveSource.value,
      pageThreadId,
      fallbackOrOptions,
      qualifyAllIds,
      trackTimestampState,
    );
    if (!computed) continue;
    const { event, revision } = computed;
    const key = itemTrackingKey(effectiveSource.value, item.itemId);
    if ((pageRevisions.get(key) ?? baseline?.get(key)) === revision) {
      skipped += 1;
    } else {
      entries.push({ key, event, revision });
      pageRevisions.set(key, revision);
    }
  }

  const updates: T3Update[] = entries.map(({ event, revision }) => ({ event, revision }));
  return { entries, updates, skipped, highWaterMark, firstMutablePosition, truncatedItemIds, runningItemIds };
}

export const MAX_TRACKED_ITEMS_PER_THREAD = 5000;
export const MAX_REPLAY_WINDOW_REVISIONS = 10_000;
export const MAX_EVICTED_SETTLED_REVISIONS = 20_000;
const MAX_OVERFLOW_OBSERVED_POSITIONS = 10_000;
const REPLAY_WINDOW_CAPACITY_ERROR =
  `T3 thread replay window exceeded maximum tracked revisions (${MAX_REPLAY_WINDOW_REVISIONS}); refusing to evict unverified history`;
const EVICTED_REPLAY_CAPACITY_ERROR =
  `T3 thread evicted replay tracking exceeded maximum tracked identities (${MAX_EVICTED_SETTLED_REVISIONS}); stopping before discarding replay suppression state`;

export class T3ReplayCapacityError extends Error {
  readonly code = "replay_capacity_exceeded" as const;

  constructor(message: string) {
    super(message);
    this.name = "T3ReplayCapacityError";
  }
}

function trimMapToMax<K, V>(map: Map<K, V>, max: number): void {
  while (map.size > max) {
    const oldest = map.keys().next().value;
    if (oldest === undefined) break;
    map.delete(oldest);
  }
}

interface UnresolvedOverflowState {
  unresolvedFloor?: number;
  unresolvedCeiling?: number;
  unresolvedPositions?: Set<number>;
  unresolvedItems?: Map<string, number>;
  prunedThroughPosition?: number;
}

interface OverflowPollTracker {
  remainingPositions: Set<number>;
  remainingItems: Map<string, number>;
  remainingPositionCounts: Map<number, number>;
  newOverflowPositions: Set<number>;
  newOverflowItems: Map<string, number>;
  newOverflowPositionCounts: Map<number, number>;
}

function addTrackedOverflowItem(
  items: Map<string, number>,
  positionCounts: Map<number, number>,
  positions: Set<number>,
  key: string,
  pos: number,
): void {
  const prevPos = items.get(key);
  if (prevPos !== undefined && prevPos !== pos) {
    const prevCount = (positionCounts.get(prevPos) ?? 0) - 1;
    if (prevCount <= 0) {
      positionCounts.delete(prevPos);
      positions.delete(prevPos);
    } else {
      positionCounts.set(prevPos, prevCount);
    }
  }
  if (prevPos !== pos) {
    items.set(key, pos);
    positionCounts.set(pos, (positionCounts.get(pos) ?? 0) + 1);
    positions.add(pos);
  }
}

function removeTrackedOverflowItem(
  items: Map<string, number>,
  positionCounts: Map<number, number>,
  positions: Set<number>,
  key: string,
): void {
  const prevPos = items.get(key);
  if (prevPos === undefined) return;
  items.delete(key);
  const nextCount = (positionCounts.get(prevPos) ?? 0) - 1;
  if (nextCount <= 0) {
    positionCounts.delete(prevPos);
    positions.delete(prevPos);
  } else {
    positionCounts.set(prevPos, nextCount);
  }
}

function createOverflowPollTracker(
  mutablePositions: Map<string, number>,
  prev: UnresolvedOverflowState | undefined,
): OverflowPollTracker {
  const remainingPositions = new Set<number>(prev?.unresolvedPositions);
  if (prev?.unresolvedPositions === undefined) {
    if (prev?.unresolvedFloor !== undefined && Number.isFinite(prev.unresolvedFloor)) {
      remainingPositions.add(prev.unresolvedFloor);
    }
    if (prev?.unresolvedCeiling !== undefined && Number.isFinite(prev.unresolvedCeiling)) {
      remainingPositions.add(prev.unresolvedCeiling);
    }
  }
  const remainingItems = new Map<string, number>();
  const remainingPositionCounts = new Map<number, number>();
  if (prev?.unresolvedItems) {
    for (const [key, pos] of prev.unresolvedItems) {
      addTrackedOverflowItem(remainingItems, remainingPositionCounts, remainingPositions, key, pos);
    }
  }
  while (mutablePositions.size > MAX_TRACKED_ITEMS_PER_THREAD) {
    const oldest = mutablePositions.entries().next().value;
    if (oldest === undefined) break;
    const [key, pos] = oldest;
    mutablePositions.delete(key);
    addTrackedOverflowItem(remainingItems, remainingPositionCounts, remainingPositions, key, pos);
    if (
      remainingPositions.size > MAX_OVERFLOW_OBSERVED_POSITIONS ||
      remainingItems.size > MAX_OVERFLOW_OBSERVED_POSITIONS ||
      mutablePositions.size + remainingItems.size > MAX_REPLAY_WINDOW_REVISIONS
    ) {
      throw new T3ReplayCapacityError(REPLAY_WINDOW_CAPACITY_ERROR);
    }
  }
  return {
    remainingPositions,
    remainingItems,
    remainingPositionCounts,
    newOverflowPositions: new Set<number>(),
    newOverflowItems: new Map<string, number>(),
    newOverflowPositionCounts: new Map<number, number>(),
  };
}

function observeOverflowItem(tracker: OverflowPollTracker, key: string, pos: number): void {
  removeTrackedOverflowItem(
    tracker.remainingItems,
    tracker.remainingPositionCounts,
    tracker.remainingPositions,
    key,
  );
  removeTrackedOverflowItem(
    tracker.newOverflowItems,
    tracker.newOverflowPositionCounts,
    tracker.newOverflowPositions,
    key,
  );
  // Support legacy cursors that only carried unresolvedPositions/unresolvedFloor without unresolvedItems.
  if (tracker.remainingPositions.has(pos) && !tracker.remainingPositionCounts.has(pos)) {
    tracker.remainingPositions.delete(pos);
  }
}

function recordOverflowItem(tracker: OverflowPollTracker, key: string, pos: number): void {
  addTrackedOverflowItem(
    tracker.newOverflowItems,
    tracker.newOverflowPositionCounts,
    tracker.newOverflowPositions,
    key,
    pos,
  );
  if (
    tracker.newOverflowPositions.size > MAX_OVERFLOW_OBSERVED_POSITIONS ||
    tracker.newOverflowItems.size > MAX_OVERFLOW_OBSERVED_POSITIONS
  ) {
    throw new T3ReplayCapacityError(REPLAY_WINDOW_CAPACITY_ERROR);
  }
}

function isTrackerOverflowKey(tracker: OverflowPollTracker, key: string): boolean {
  return tracker.remainingItems.has(key) || tracker.newOverflowItems.has(key);
}

const COMPLETED_TEXT_PREFIX_SAMPLE_CHARS = 256;
const COMPLETED_TEXT_CHUNK_CHARS = 4096;
const MAX_COMPLETED_ITEM_TEXT_CHARS = MAX_HYDRATION_TOTAL_BYTES;
const MAX_COMPLETED_TEXT_BUDGET_CHARS = MAX_HYDRATION_TOTAL_BYTES;

export interface ParsedItemTimestamp {
  ms: number;
  subMsFraction: string;
}

export interface T3CompletedItemState {
  position: number;
  timestamp?: ParsedItemTimestamp;
  createdAt?: string | null;
  updatedAt?: string | null;
  itemType?: string;
  isTextOnly?: boolean;
  capped?: boolean;
  filePath?: string | null;
  title?: string | null;
  textLength: number;
  textHash: string;
  textPrefixSample: string;
  preShare?: boolean;
  textChunkHashes?: readonly string[];
}

function parseTimestampString(raw: unknown): ParsedItemTimestamp | undefined {
  if (typeof raw !== "string") return undefined;
  const trimmed = raw.trim();
  if (!trimmed) return undefined;
  const ms = Date.parse(trimmed);
  if (!Number.isFinite(ms)) return undefined;
  const fracMatch = /\.(\d+)(?:Z|[+-]\d{2}:?\d{2})?$/i.exec(trimmed);
  const subMsFraction =
    fracMatch && fracMatch[1]!.length > 3 ? fracMatch[1]!.slice(3).replace(/0+$/, "") : "";
  return { ms, subMsFraction };
}

function parseItemTimestamp(item: T3ThreadItem): ParsedItemTimestamp | undefined {
  return parseTimestampString(item.updatedAt) ?? parseTimestampString(item.createdAt);
}

function compareItemTimestamps(a: ParsedItemTimestamp, b: ParsedItemTimestamp): number {
  if (a.ms !== b.ms) return a.ms - b.ms;
  if (a.subMsFraction === b.subMsFraction) return 0;
  return a.subMsFraction < b.subMsFraction ? -1 : 1;
}

function maxItemTimestamp(
  a: ParsedItemTimestamp | undefined,
  b: ParsedItemTimestamp | undefined,
): ParsedItemTimestamp | undefined {
  if (!a) return b;
  if (!b) return a;
  return compareItemTimestamps(a, b) >= 0 ? a : b;
}

function buildCompletedTextChunkHashes(text: string): readonly string[] {
  const count = Math.floor(text.length / COMPLETED_TEXT_CHUNK_CHARS);
  const hashes: string[] = new Array(count);
  for (let i = 0; i < count; i += 1) {
    hashes[i] = hashText(
      text.slice(i * COMPLETED_TEXT_CHUNK_CHARS, (i + 1) * COMPLETED_TEXT_CHUNK_CHARS),
    );
  }
  return hashes;
}

function compactCompletedItemState(meta: T3CompletedItemState): T3CompletedItemState {
  if (meta.textPrefixSample.length <= COMPLETED_TEXT_PREFIX_SAMPLE_CHARS) {
    return meta;
  }
  return {
    ...meta,
    textPrefixSample: meta.textPrefixSample.slice(0, COMPLETED_TEXT_PREFIX_SAMPLE_CHARS),
    textChunkHashes: meta.textChunkHashes ?? buildCompletedTextChunkHashes(meta.textPrefixSample),
  };
}

function enforceCompletedTextBudget(
  completedItems: Map<string, T3CompletedItemState>,
  maxTotalChars = MAX_COMPLETED_TEXT_BUDGET_CHARS,
): void {
  let totalChars = 0;
  for (const meta of completedItems.values()) {
    totalChars += meta.textPrefixSample.length;
  }
  if (totalChars <= maxTotalChars) {
    return;
  }
  const compactable: Array<{ id: string; pos: number; meta: T3CompletedItemState }> = [];
  for (const [id, meta] of completedItems) {
    if (meta.textPrefixSample.length > COMPLETED_TEXT_PREFIX_SAMPLE_CHARS) {
      compactable.push({ id, pos: meta.position, meta });
    }
  }
  compactable.sort((a, b) => a.pos - b.pos);
  for (const { id, meta } of compactable) {
    if (totalChars <= maxTotalChars) {
      break;
    }
    const compacted = compactCompletedItemState(meta);
    totalChars -= meta.textPrefixSample.length - compacted.textPrefixSample.length;
    completedItems.set(id, compacted);
  }
}

function createCompletedItemState(
  item: T3ThreadItem,
  priorTimestamp?: ParsedItemTimestamp,
  preShare?: boolean,
  capped?: boolean,
): T3CompletedItemState {
  const text = typeof item.text === "string" ? item.text : "";
  const isTextOnly = isTextOnlyItemType(item.type);
  const retainFull = text.length <= MAX_COMPLETED_ITEM_TEXT_CHARS;
  return {
    position: item.position,
    timestamp: maxItemTimestamp(priorTimestamp, parseItemTimestamp(item)),
    createdAt: normalizeMetadataValue(item.createdAt),
    updatedAt: normalizeMetadataValue(item.updatedAt),
    itemType: item.type,
    isTextOnly,
    ...(capped ? { capped: true } : {}),
    ...(item.type === "file_change"
      ? {
          filePath: normalizeMetadataValue(item.filePath),
          title: normalizeMetadataValue(item.title),
        }
      : {}),
    textLength: text.length,
    textHash: hashText(text),
    textPrefixSample: retainFull ? text : text.slice(0, COMPLETED_TEXT_PREFIX_SAMPLE_CHARS),
    ...(preShare ? { preShare: true } : {}),
    ...(retainFull ? {} : { textChunkHashes: buildCompletedTextChunkHashes(text) }),
  };
}

function isStaleItemRevision(
  item: T3ThreadItem,
  activeRunningTs: ParsedItemTimestamp | undefined,
  completed: T3CompletedItemState | undefined,
  options?: { requireNextTextOffset?: boolean },
): boolean {
  const incomingTs = parseItemTimestamp(item);
  if (activeRunningTs && incomingTs && compareItemTimestamps(incomingTs, activeRunningTs) < 0) {
    return true;
  }
  if (completed) {
    const tsCmp =
      incomingTs && completed.timestamp
        ? compareItemTimestamps(incomingTs, completed.timestamp)
        : undefined;
    if (tsCmp !== undefined && tsCmp < 0) {
      return true;
    }
    if (isMutableItem(item, options)) {
      if (tsCmp !== undefined && tsCmp > 0) {
        // Demonstrably newer revision (strictly later timestamp): accept and pin cursor.
        return false;
      }
      if (isRunningItem(item)) {
        // Stale running replay of an already-completed revision.
        return true;
      }
      if (
        (completed.timestamp !== undefined && incomingTs === undefined) ||
        isTruncatedSnapshotOfCompleted(completed, item)
      ) {
        // Stale truncated snapshot of the already-completed revision.
        return true;
      }
    }
  }
  return false;
}

function recordAcceptedItemRevision(
  key: string,
  item: T3ThreadItem,
  runningTimestamps: Map<string, ParsedItemTimestamp>,
  completedItems: Map<string, T3CompletedItemState>,
  options?: {
    requireNextTextOffset?: boolean;
    extraPriorTs?: ParsedItemTimestamp;
    preShare?: boolean;
    unchangedRevision?: boolean;
    capped?: boolean;
  },
): void {
  const incomingTs = parseItemTimestamp(item);
  const existingCompleted = completedItems.get(key);
  const highestKnownTs = maxItemTimestamp(
    maxItemTimestamp(runningTimestamps.get(key), existingCompleted?.timestamp),
    options?.extraPriorTs,
  );
  if (isMutableItem(item, options)) {
    completedItems.delete(key);
    const nextTs = maxItemTimestamp(highestKnownTs, incomingTs);
    if (nextTs) {
      runningTimestamps.set(key, nextTs);
    }
  } else {
    runningTimestamps.delete(key);
    const nextCompleted = createCompletedItemState(item, highestKnownTs, undefined, options?.capped);
    const unchangedCompleted =
      existingCompleted !== undefined &&
      !existingCompleted.capped &&
      !nextCompleted.capped &&
      existingCompleted.itemType === nextCompleted.itemType &&
      (nextCompleted.isTextOnly === true
        ? existingCompleted.textLength === nextCompleted.textLength &&
          existingCompleted.textHash === nextCompleted.textHash
        : options?.unchangedRevision === true);
    const preShare =
      options?.preShare === true
        ? true
        : options?.preShare === false && !unchangedCompleted
          ? false
          : existingCompleted?.preShare;
    completedItems.set(key, preShare ? { ...nextCompleted, preShare: true } : nextCompleted);
  }
}

interface EvictedSettledCheckContext {
  evictedItems?: ReadonlyMap<string, T3EvictedItemState>;
  prunedThroughPosition: number;
  sinceTs?: number;
  effectiveThreadId: string | undefined;
  pageThreadId: string | undefined;
  qualifyAllIds?: boolean;
  trackTimestampState?: boolean;
}

function matchesTrackedDigestContent(
  digest: {
    revision?: string;
    itemType?: string;
    isTextOnly?: boolean;
    textHash?: string;
    textLength?: number;
    preShareSuppression?: T3PreShareSuppression;
  },
  item: T3ThreadItem,
  effectiveThreadId: string | undefined,
  pageThreadId: string | undefined,
  qualifyAllIds = false,
  trackTimestampState = false,
): boolean {
  if (digest.revision !== undefined) {
    const computed = computeItemContentRevision(
      item,
      effectiveThreadId,
      pageThreadId,
      0,
      qualifyAllIds,
      trackTimestampState,
    );
    if (computed !== undefined && computed.revision === digest.revision) {
      return true;
    }
  }
  if (
    digest.isTextOnly === true &&
    isTextOnlyItemType(item.type) &&
    (digest.itemType === undefined || digest.itemType === item.type) &&
    digest.textHash !== undefined &&
    typeof item.text === "string" &&
    item.text.length === digest.textLength &&
    hashText(item.text) === digest.textHash
  ) {
    return true;
  }
  if (digest.preShareSuppression !== undefined && isHydratableItemType(item.type)) {
    const sup = digest.preShareSuppression;
    const fileChangeMetadataMatches =
      item.type !== "file_change" ||
      (normalizeMetadataValue(item.filePath) === (sup.filePath ?? null) &&
        normalizeMetadataValue(item.title) === (sup.title ?? null));
    if (
      (digest.itemType === undefined || digest.itemType === item.type) &&
      fileChangeMetadataMatches &&
      typeof item.text === "string" &&
      item.text.length === sup.prefixLength &&
      hashText(item.text) === sup.prefixHash
    ) {
      return true;
    }
    if (matchesSuppressedPreShareInlineExpansion(sup, item, effectiveThreadId)) {
      return true;
    }
  }
  return false;
}

function matchesEvictedItemContent(
  evicted: T3EvictedItemState,
  item: T3ThreadItem,
  effectiveThreadId: string | undefined,
  pageThreadId: string | undefined,
  qualifyAllIds = false,
  trackTimestampState = false,
): boolean {
  return matchesTrackedDigestContent(
    evicted,
    item,
    effectiveThreadId,
    pageThreadId,
    qualifyAllIds,
    trackTimestampState,
  );
}

function isEvictedSettledReplay(
  item: T3ThreadItem,
  key: string,
  context: EvictedSettledCheckContext,
): boolean {
  const evicted = context.evictedItems?.get(key);
  if (evicted === undefined) {
    // Unknown ID: never drop genuinely new IDs at higher positions due to undated flags or
    // shared timestamp watermarks. Only suppress items behind the already-pruned position floor.
    return context.prunedThroughPosition >= 0 && item.position <= context.prunedThroughPosition;
  }

  // Known evicted identity: matching content digest is always a replay even at a higher
  // position and later updatedAt.
  if (
    matchesEvictedItemContent(
      evicted,
      item,
      context.effectiveThreadId,
      context.pageThreadId,
      context.qualifyAllIds,
      context.trackTimestampState,
    )
  ) {
    return true;
  }

  const incomingTs = parseItemTimestamp(item);
  const tsCmp =
    incomingTs && evicted.timestamp
      ? compareItemTimestamps(incomingTs, evicted.timestamp)
      : undefined;

  if (item.position <= evicted.position || item.position <= context.prunedThroughPosition) {
    if (!(tsCmp !== undefined && tsCmp > 0)) {
      return true;
    }
  }

  if (incomingTs === undefined) {
    return true;
  }

  if (tsCmp !== undefined && tsCmp <= 0) {
    return true;
  }

  if (
    evicted.preShare === true &&
    context.sinceTs !== undefined &&
    incomingTs.ms < context.sinceTs
  ) {
    return true;
  }

  return false;
}

type TruncatedSnapshotComparison = "match" | "mismatch" | "indeterminate";

function classifyTruncatedSnapshotOfCompleted(
  completed: T3CompletedItemState,
  item: T3ThreadItem,
): TruncatedSnapshotComparison {
  if (completed.capped) {
    return "mismatch";
  }
  if (completed.itemType !== undefined && completed.itemType !== item.type) {
    return "mismatch";
  }
  if (
    item.type === "file_change" &&
    (normalizeMetadataValue(item.filePath) !== (completed.filePath ?? null) ||
      normalizeMetadataValue(item.title) !== (completed.title ?? null))
  ) {
    return "mismatch";
  }
  const incomingText = typeof item.text === "string" ? item.text : "";
  if (incomingText.length > completed.textLength) {
    return "mismatch";
  }
  const hasNewPositionOrRevisionMetadata =
    item.position > completed.position ||
    (completed.createdAt !== undefined &&
      normalizeMetadataValue(item.createdAt) !== completed.createdAt) ||
    (completed.updatedAt !== undefined &&
      normalizeMetadataValue(item.updatedAt) !== completed.updatedAt);

  if (incomingText.length === completed.textLength) {
    if (hashText(incomingText) !== completed.textHash) {
      return "mismatch";
    }
    return hasNewPositionOrRevisionMetadata && item.textTruncated === true
      ? "indeterminate"
      : "match";
  }
  if (incomingText.length <= completed.textPrefixSample.length) {
    if (!completed.textPrefixSample.startsWith(incomingText)) {
      return "mismatch";
    }
    return hasNewPositionOrRevisionMetadata ? "indeterminate" : "match";
  }
  if (!incomingText.startsWith(completed.textPrefixSample)) {
    return "mismatch";
  }
  if (completed.textChunkHashes) {
    const fullChunks = Math.floor(incomingText.length / COMPLETED_TEXT_CHUNK_CHARS);
    for (let i = 0; i < fullChunks; i += 1) {
      const expected = completed.textChunkHashes[i];
      if (expected === undefined) {
        return "mismatch";
      }
      const chunk = incomingText.slice(
        i * COMPLETED_TEXT_CHUNK_CHARS,
        (i + 1) * COMPLETED_TEXT_CHUNK_CHARS,
      );
      if (hashText(chunk) !== expected) {
        return "mismatch";
      }
    }
    if (fullChunks > 0 && fullChunks * COMPLETED_TEXT_CHUNK_CHARS === incomingText.length) {
      return hasNewPositionOrRevisionMetadata ? "indeterminate" : "match";
    }
  }
  // An unverified suffix beyond the retained prefix sample / verified chunk boundary cannot prove
  // equality with the completed text; treat it as indeterminate so edits past char 256 are never hidden.
  return "indeterminate";
}

function isTruncatedSnapshotOfCompleted(
  completed: T3CompletedItemState,
  item: T3ThreadItem,
): boolean {
  return classifyTruncatedSnapshotOfCompleted(completed, item) === "match";
}

function applyPageMutableItems(
  mutablePositions: Map<string, number>,
  items: readonly T3ThreadItem[],
  tracker: OverflowPollTracker,
  pageThreadId: string | undefined,
  completedItemsOut?: Map<string, T3CompletedItemState>,
  rawItemsForObservation?: readonly T3ThreadItem[],
  options?: { requireNextTextOffset?: boolean },
  runningTimestampsOut?: Map<string, ParsedItemTimestamp>,
  existingCompletedItems?: ReadonlyMap<string, T3CompletedItemState>,
): void {
  for (const item of rawItemsForObservation ?? items) {
    const eff = getEffectiveSourceThreadId(item, pageThreadId);
    if (!eff.valid) continue;
    const key = itemTrackingKey(eff.value, item.itemId);
    observeOverflowItem(tracker, key, item.position);
  }

  // Last occurrence per (effectiveThreadId, itemId) wins; process terminal deletions first so
  // freed slots can absorb previously overflowed mutable items in the same page.
  const latestByKey = new Map<string, { item: T3ThreadItem; position: number; mutable: boolean }>();
  const highestTsByKey = new Map<string, ParsedItemTimestamp>();
  for (const item of items) {
    const eff = getEffectiveSourceThreadId(item, pageThreadId);
    if (!eff.valid) continue;
    const key = itemTrackingKey(eff.value, item.itemId);
    latestByKey.set(key, { item, position: item.position, mutable: isMutableItem(item, options) });
    const ts = parseItemTimestamp(item);
    if (ts) {
      const prev = highestTsByKey.get(key);
      if (!prev || compareItemTimestamps(ts, prev) > 0) {
        highestTsByKey.set(key, ts);
      }
    }
  }

  for (const [key, entry] of latestByKey) {
    if (!entry.mutable) {
      const priorTs = maxItemTimestamp(
        maxItemTimestamp(runningTimestampsOut?.get(key), highestTsByKey.get(key)),
        maxItemTimestamp(
          completedItemsOut?.get(key)?.timestamp,
          existingCompletedItems?.get(key)?.timestamp,
        ),
      );
      mutablePositions.delete(key);
      runningTimestampsOut?.delete(key);
      if (completedItemsOut) {
        completedItemsOut.set(key, createCompletedItemState(entry.item, priorTs));
      }
    }
  }

  for (const [key, entry] of latestByKey) {
    if (!entry.mutable) continue;
    if (runningTimestampsOut) {
      const priorCompletedTs = maxItemTimestamp(
        completedItemsOut?.get(key)?.timestamp,
        existingCompletedItems?.get(key)?.timestamp,
      );
      const nextTs = maxItemTimestamp(
        maxItemTimestamp(runningTimestampsOut.get(key), highestTsByKey.get(key)),
        priorCompletedTs,
      );
      if (nextTs) {
        runningTimestampsOut.set(key, nextTs);
      }
    }
    if (mutablePositions.has(key) || mutablePositions.size < MAX_TRACKED_ITEMS_PER_THREAD) {
      mutablePositions.delete(key);
      mutablePositions.set(key, entry.position);
    } else {
      // Retain full identity & timestamp for overflowed unresolved items up to the strict replay budget
      // so stale-revision protection is never silently dropped.
      recordOverflowItem(tracker, key, entry.position);
    }
  }
}

function finalizeOverflowPoll(
  mutablePositions: Map<string, number>,
  tracker: OverflowPollTracker,
): UnresolvedOverflowState {
  while (mutablePositions.size > MAX_TRACKED_ITEMS_PER_THREAD) {
    const oldest = mutablePositions.entries().next().value;
    if (oldest === undefined) break;
    const [key, pos] = oldest;
    mutablePositions.delete(key);
    recordOverflowItem(tracker, key, pos);
  }

  const mergedItems = new Map<string, number>(tracker.remainingItems);
  for (const [key, pos] of tracker.newOverflowItems) {
    mergedItems.set(key, pos);
    if (
      mergedItems.size > MAX_OVERFLOW_OBSERVED_POSITIONS ||
      mutablePositions.size + mergedItems.size > MAX_REPLAY_WINDOW_REVISIONS
    ) {
      throw new T3ReplayCapacityError(REPLAY_WINDOW_CAPACITY_ERROR);
    }
  }

  const merged = new Set<number>(tracker.remainingPositions);
  for (const pos of tracker.newOverflowPositions) {
    merged.add(pos);
    if (merged.size > MAX_OVERFLOW_OBSERVED_POSITIONS) {
      throw new T3ReplayCapacityError(REPLAY_WINDOW_CAPACITY_ERROR);
    }
  }
  for (const pos of mergedItems.values()) {
    merged.add(pos);
    if (merged.size > MAX_OVERFLOW_OBSERVED_POSITIONS) {
      throw new T3ReplayCapacityError(REPLAY_WINDOW_CAPACITY_ERROR);
    }
  }

  if (merged.size === 0 && mergedItems.size === 0) {
    return {};
  }

  let nextFloor = Infinity;
  let nextCeiling = -Infinity;
  for (const pos of merged) {
    if (pos < nextFloor) nextFloor = pos;
    if (pos > nextCeiling) nextCeiling = pos;
  }

  return {
    unresolvedFloor: nextFloor,
    ...(nextCeiling !== nextFloor ? { unresolvedCeiling: nextCeiling } : {}),
    unresolvedPositions: merged,
    ...(mergedItems.size > 0 ? { unresolvedItems: mergedItems } : {}),
  };
}

function computeTrackerFirstMutable(
  mutablePositions: ReadonlyMap<string, number>,
  tracker: OverflowPollTracker,
): number {
  let first = Infinity;
  for (const pos of tracker.remainingPositions) {
    if (pos < first) first = pos;
  }
  for (const pos of tracker.newOverflowPositions) {
    if (pos < first) first = pos;
  }
  for (const pos of mutablePositions.values()) {
    if (pos < first) first = pos;
  }
  return first;
}

interface PruneSettledResult {
  maxPrunedPos: number;
  minPrunedPos?: number;
  maxPrunedTs?: ParsedItemTimestamp;
  prunedUndated: boolean;
  prunedPreShare: boolean;
}

const EMPTY_PRUNE_RESULT: PruneSettledResult = {
  maxPrunedPos: -1,
  prunedUndated: false,
  prunedPreShare: false,
};

function countDistinctTrackedEvictedKeys(
  evictedItems: ReadonlyMap<string, T3EvictedItemState> | undefined,
  retainedPreShareDigests: ReadonlyMap<string, T3RetainedPreShareDigest> | undefined,
): number {
  let count = evictedItems?.size ?? 0;
  if (retainedPreShareDigests) {
    for (const id of retainedPreShareDigests.keys()) {
      if (!evictedItems?.has(id)) {
        count += 1;
      }
    }
  }
  return count;
}

function pruneSettledReplayEntries(
  baseline: Map<string, string>,
  positions: Map<string, number>,
  mutablePositions: ReadonlyMap<string, number>,
  settledThrough: number,
  hydrations?: Map<string, T3HydrationProgress>,
  hydratedFingerprints?: Map<string, string>,
  cappedHydrationFingerprints?: Map<string, string>,
  suppressedPreShare?: Map<string, T3PreShareSuppression>,
  unresolvedItems?: ReadonlyMap<string, number>,
  tracker?: OverflowPollTracker,
  completedItems?: Map<string, T3CompletedItemState>,
  evictedItems?: Map<string, T3EvictedItemState>,
  retainedPreShareDigests?: Map<string, T3RetainedPreShareDigest>,
): PruneSettledResult {
  const isPinned = (id: string): boolean =>
    mutablePositions.has(id) ||
    (unresolvedItems?.has(id) ?? false) ||
    (tracker ? isTrackerOverflowKey(tracker, id) : false);

  // Release in-flight partial hydration buffers for settled items immediately; they hold raw
  // text up to MAX_HYDRATION_TOTAL_BYTES and are never needed once an item is no longer mutable.
  if (hydrations) {
    for (const id of hydrations.keys()) {
      const pos = positions.get(id) ?? completedItems?.get(id)?.position ?? -1;
      if (pos <= settledThrough && !isPinned(id)) {
        hydrations.delete(id);
      }
    }
  }

  // Retain settled revision, position, completion, hydration fingerprint, and pre-share
  // suppression metadata in lockstep up to MAX_REPLAY_WINDOW_REVISIONS so settled or suppressed
  // pre-share items that reappear at a higher position on a later poll are recognized as
  // duplicates instead of re-emitted.
  const upperBound =
    baseline.size +
    positions.size +
    (completedItems?.size ?? 0) +
    (hydratedFingerprints?.size ?? 0) +
    (cappedHydrationFingerprints?.size ?? 0) +
    (suppressedPreShare?.size ?? 0);
  if (upperBound <= MAX_REPLAY_WINDOW_REVISIONS) {
    if (completedItems) enforceCompletedTextBudget(completedItems);
    return EMPTY_PRUNE_RESULT;
  }

  const allKeys = new Set<string>();
  for (const id of baseline.keys()) allKeys.add(id);
  for (const id of positions.keys()) allKeys.add(id);
  if (completedItems) {
    for (const id of completedItems.keys()) allKeys.add(id);
  }
  if (hydratedFingerprints) {
    for (const id of hydratedFingerprints.keys()) allKeys.add(id);
  }
  if (cappedHydrationFingerprints) {
    for (const id of cappedHydrationFingerprints.keys()) allKeys.add(id);
  }
  if (suppressedPreShare) {
    for (const id of suppressedPreShare.keys()) allKeys.add(id);
  }

  if (allKeys.size <= MAX_REPLAY_WINDOW_REVISIONS) {
    if (completedItems) enforceCompletedTextBudget(completedItems);
    return EMPTY_PRUNE_RESULT;
  }

  const excess = allKeys.size - MAX_REPLAY_WINDOW_REVISIONS;
  const prunable: Array<{ id: string; pos: number }> = [];
  for (const id of allKeys) {
    const pos = positions.get(id) ?? completedItems?.get(id)?.position;
    if (pos !== undefined && pos <= settledThrough && !isPinned(id)) {
      prunable.push({ id, pos });
    }
  }
  if (prunable.length < excess) {
    throw new T3ReplayCapacityError(REPLAY_WINDOW_CAPACITY_ERROR);
  }
  prunable.sort((a, b) => a.pos - b.pos);
  if (evictedItems || retainedPreShareDigests) {
    let projectedCount = countDistinctTrackedEvictedKeys(evictedItems, retainedPreShareDigests);
    const added = new Set<string>();
    for (let i = 0; i < excess; i += 1) {
      const id = prunable[i]!.id;
      if (!evictedItems?.has(id) && !retainedPreShareDigests?.has(id) && !added.has(id)) {
        added.add(id);
        projectedCount += 1;
      }
    }
    if (projectedCount > MAX_EVICTED_SETTLED_REVISIONS) {
      throw new T3ReplayCapacityError(EVICTED_REPLAY_CAPACITY_ERROR);
    }
  }
  let maxPrunedPos = -1;
  let minPrunedPos: number | undefined;
  let maxPrunedTs: ParsedItemTimestamp | undefined;
  let prunedUndated = false;
  let prunedPreShare = false;
  for (let i = 0; i < excess; i += 1) {
    const { id, pos } = prunable[i]!;
    const completedMeta = completedItems?.get(id);
    const suppressedMeta = suppressedPreShare?.get(id);
    const baselineRevision = baseline.get(id);
    const evictedTs = maxItemTimestamp(completedMeta?.timestamp, suppressedMeta?.timestamp);
    if (evictedTs) {
      maxPrunedTs = maxItemTimestamp(maxPrunedTs, evictedTs);
    } else {
      prunedUndated = true;
    }
    const isPreShare = Boolean(completedMeta?.preShare || suppressedMeta !== undefined);
    if (isPreShare) {
      prunedPreShare = true;
    }
    const priorEvicted = evictedItems?.get(id);
    const mergedTs = maxItemTimestamp(priorEvicted?.timestamp, evictedTs);
    const itemType = completedMeta?.itemType ?? priorEvicted?.itemType;
    const isTextOnly =
      completedMeta !== undefined ? completedMeta.isTextOnly === true : priorEvicted?.isTextOnly;
    const mergedRevision =
      baselineRevision !== undefined ? baselineRevision : priorEvicted?.revision;
    const mergedTextDigest =
      completedMeta !== undefined
        ? completedMeta.isTextOnly === true
          ? { textHash: completedMeta.textHash, textLength: completedMeta.textLength }
          : {}
        : priorEvicted?.isTextOnly === true && priorEvicted.textHash !== undefined
          ? { textHash: priorEvicted.textHash, textLength: priorEvicted.textLength }
          : {};
    const mergedPreShareSuppression =
      suppressedMeta !== undefined ? suppressedMeta : priorEvicted?.preShareSuppression;
    if (evictedItems) {
      evictedItems.set(id, {
        position: Math.max(priorEvicted?.position ?? -1, pos),
        ...(mergedTs ? { timestamp: mergedTs } : {}),
        ...(mergedRevision !== undefined ? { revision: mergedRevision } : {}),
        ...(itemType !== undefined ? { itemType } : {}),
        ...(isTextOnly !== undefined ? { isTextOnly } : {}),
        ...mergedTextDigest,
        ...(isPreShare || priorEvicted?.preShare ? { preShare: true } : {}),
        ...(mergedPreShareSuppression !== undefined
          ? { preShareSuppression: mergedPreShareSuppression }
          : {}),
      });
    }
    if (retainedPreShareDigests && (isPreShare || priorEvicted?.preShare) && !retainedPreShareDigests.has(id)) {
      retainedPreShareDigests.set(id, {
        ...(mergedTs ? { timestamp: mergedTs } : {}),
        ...(mergedRevision !== undefined ? { revision: mergedRevision } : {}),
        ...(itemType !== undefined ? { itemType } : {}),
        ...(isTextOnly !== undefined ? { isTextOnly } : {}),
        ...mergedTextDigest,
        ...(mergedPreShareSuppression !== undefined
          ? { preShareSuppression: mergedPreShareSuppression }
          : {}),
      });
    }
    baseline.delete(id);
    positions.delete(id);
    completedItems?.delete(id);
    hydrations?.delete(id);
    hydratedFingerprints?.delete(id);
    cappedHydrationFingerprints?.delete(id);
    suppressedPreShare?.delete(id);
    if (pos > maxPrunedPos) {
      maxPrunedPos = pos;
    }
    if (minPrunedPos === undefined || pos < minPrunedPos) {
      minPrunedPos = pos;
    }
  }
  if (completedItems) enforceCompletedTextBudget(completedItems);
  return { maxPrunedPos, minPrunedPos, maxPrunedTs, prunedUndated, prunedPreShare };
}

function getTotalHydrationBytes(
  hydrations: ReadonlyMap<string, T3HydrationProgress>,
  excludeId?: string,
): number {
  let total = 0;
  for (const [id, entry] of hydrations) {
    if (id !== excludeId) total += entry.byteLength;
  }
  return total;
}

/** Reduce one page without changing the cursor. Items without a valid timestamp use zero. */
export function reduceT3ThreadPage(
  page: T3ThreadReadResult,
  cursor: T3DeltaCursor | undefined,
  options?: T3DeltaOptions,
) {
  assertShareableThread(page, options);
  const pageThreadId = nonEmptyString(options?.threadId ?? page.thread?.threadId ?? page.threadId);
  const runningTimestamps = new Map(cursor?.runningTimestamps);
  const completedItems = new Map(cursor?.completedItems);
  const evictedItems = new Map(cursor?.evictedItems);
  let prunedThroughPosition = cursor?.prunedThroughPosition ?? -1;
  let prunedMaxTimestamp = cursor?.prunedMaxTimestamp;
  let hasPrunedUndated = cursor?.hasPrunedUndated === true;
  let staleSkipped = 0;
  let rawHighWaterMark = Math.max(cursor?.afterPosition ?? -1, page.nextPosition ?? -1);
  const filteredItems: T3ThreadItem[] = [];
  for (const item of page.items) {
    const eff = getEffectiveSourceThreadId(item, pageThreadId);
    if (!eff.valid || !isValidTruncationMetadata(item)) continue;
    rawHighWaterMark = Math.max(rawHighWaterMark, item.position);
    const key = itemTrackingKey(eff.value, item.itemId);
    if (isStaleItemRevision(item, runningTimestamps.get(key), completedItems.get(key))) {
      staleSkipped += 1;
      continue;
    }
    if (
      !(cursor?.baseline.has(key) ?? false) &&
      !completedItems.has(key) &&
      !runningTimestamps.has(key) &&
      !(cursor?.mutablePositions?.has(key) ?? false) &&
      !(cursor?.unresolvedItems?.has(key) ?? false) &&
      isEvictedSettledReplay(item, key, {
        evictedItems,
        prunedThroughPosition,
        effectiveThreadId: eff.value,
        pageThreadId,
      })
    ) {
      staleSkipped += 1;
      continue;
    }
    evictedItems.delete(key);
    filteredItems.push(item);
    recordAcceptedItemRevision(key, item, runningTimestamps, completedItems);
  }
  const filteredPage: T3ThreadReadResult =
    filteredItems.length !== page.items.length ? { ...page, items: filteredItems } : page;
  const { entries, highWaterMark: deltaHighWaterMark, firstMutablePosition: _pageFirstMutable, ...delta } =
    collectPageDelta(filteredPage, cursor?.baseline, cursor?.afterPosition ?? -1, pageThreadId, 0);
  const highWaterMark = Math.max(rawHighWaterMark, deltaHighWaterMark);
  const baseline = new Map(cursor?.baseline);
  const positions = new Map(cursor?.positions);
  const mutablePositions = new Map(cursor?.mutablePositions);
  const pagePositions = new Map<string, number>();
  for (const item of filteredItems) {
    const eff = getEffectiveSourceThreadId(item, pageThreadId);
    if (!eff.valid) continue;
    const key = itemTrackingKey(eff.value, item.itemId);
    pagePositions.set(key, item.position);
    if (baseline.has(key)) {
      positions.delete(key);
      positions.set(key, item.position);
    }
  }
  const overflowTracker = createOverflowPollTracker(mutablePositions, cursor);
  applyPageMutableItems(
    mutablePositions,
    filteredItems,
    overflowTracker,
    pageThreadId,
    undefined,
    undefined,
    undefined,
    runningTimestamps,
    completedItems,
  );
  const overflow = finalizeOverflowPoll(mutablePositions, overflowTracker);
  for (const key of runningTimestamps.keys()) {
    if (!mutablePositions.has(key) && !(overflow.unresolvedItems?.has(key) ?? false)) {
      runningTimestamps.delete(key);
    }
  }
  for (const { key, revision } of entries) {
    baseline.delete(key);
    baseline.set(key, revision);
    const pos = pagePositions.get(key);
    if (pos !== undefined) {
      positions.delete(key);
      positions.set(key, pos);
    }
  }
  let firstMutablePosition = overflow.unresolvedFloor ?? Infinity;
  for (const pos of mutablePositions.values()) {
    firstMutablePosition = Math.min(firstMutablePosition, pos);
  }
  const nextAfterPosition = Math.min(highWaterMark, firstMutablePosition - 1);
  const pruned = pruneSettledReplayEntries(
    baseline,
    positions,
    mutablePositions,
    nextAfterPosition,
    undefined,
    undefined,
    undefined,
    undefined,
    overflow.unresolvedItems,
    undefined,
    completedItems,
    evictedItems,
  );
  prunedThroughPosition = Math.max(prunedThroughPosition, pruned.maxPrunedPos);
  prunedMaxTimestamp = maxItemTimestamp(prunedMaxTimestamp, pruned.maxPrunedTs);
  if (pruned.prunedUndated) {
    hasPrunedUndated = true;
  }
  return {
    ...delta,
    skipped: delta.skipped + staleSkipped,
    nextCursor: {
      afterPosition: nextAfterPosition,
      baseline,
      ...(positions.size > 0 ? { positions } : {}),
      ...(mutablePositions.size > 0 ? { mutablePositions } : {}),
      ...(runningTimestamps.size > 0 ? { runningTimestamps } : {}),
      ...(completedItems.size > 0 ? { completedItems } : {}),
      ...(evictedItems.size > 0 ? { evictedItems } : {}),
      ...(prunedThroughPosition >= 0 ? { prunedThroughPosition } : {}),
      ...(prunedMaxTimestamp ? { prunedMaxTimestamp } : {}),
      ...(hasPrunedUndated ? { hasPrunedUndated: true } : {}),
      ...overflow,
    },
  };
}

export type T3DeltaReducer = typeof reduceT3ThreadPage;

interface T3IngestThread extends UnresolvedOverflowState {
  baseline: Map<string, string>;
  baselinePositions: Map<string, number>;
  runningPositions: Map<string, number>;
  runningTimestamps: Map<string, ParsedItemTimestamp>;
  completedItems: Map<string, T3CompletedItemState>;
  evictedItems: Map<string, T3EvictedItemState>;
  highWaterMark: number;
  prunedThroughPosition: number;
  prunedMaxTimestamp?: ParsedItemTimestamp;
  hasPrunedUndated: boolean;
}

const MAX_INGEST_THREADS = 128;

/** Keep recently used thread cursors and revisions for the lifetime of the sidecar. */
export class T3IngestState {
  private readonly threads = new Map<string, T3IngestThread>();

  ingestPage(rawPayload: unknown, options?: { allowChildThread?: boolean; threadId?: string }) {
    const page = unwrapT3ThreadRead(rawPayload);
    assertShareableThread(page, options);
    const threadId = nonEmptyString(page.thread?.threadId ?? page.threadId);
    if (!threadId) throw new Error("Missing thread ID in t3_thread_read");
    if (options?.threadId && threadId !== options.threadId) {
      throw new Error("T3 page does not match the shared thread");
    }

    const state = this.threads.get(threadId) ?? {
      baseline: new Map<string, string>(),
      baselinePositions: new Map<string, number>(),
      runningPositions: new Map<string, number>(),
      runningTimestamps: new Map<string, ParsedItemTimestamp>(),
      completedItems: new Map<string, T3CompletedItemState>(),
      evictedItems: new Map<string, T3EvictedItemState>(),
      highWaterMark: -1,
      prunedThroughPosition: -1,
      prunedMaxTimestamp: undefined,
      hasPrunedUndated: false,
    };

    // Namespace event and subagent IDs in unpinned multi-thread push mode with an injective
    // length-prefixed encoding so distinct (threadId, id) pairs can never collide.
    const namespaceIds = !options?.threadId;

    // Validate item thread identity BEFORE mutating per-item state, ignore stale retries of
    // items already seen at a newer/completed revision (across previous pages AND earlier in
    // the current page, while accepting demonstrably newer revisions even if mutable/truncated),
    // and ignore already-settled evicted items using tracked evicted identities & digests.
    let staleSkipped = 0;
    let rawHighWaterMark = Math.max(state.highWaterMark, page.nextPosition ?? -1);
    const filteredItems: T3ThreadItem[] = [];
    const pageRunningTimestamps = new Map<string, ParsedItemTimestamp | null>();
    const pageCompletedItems = new Map<string, T3CompletedItemState | null>();
    const promotedEvictedKeys = new Set<string>();
    for (const item of page.items) {
      const eff = getEffectiveSourceThreadId(item, threadId);
      if (!eff.valid) {
        continue;
      }
      rawHighWaterMark = Math.max(rawHighWaterMark, item.position);
      const key = itemTrackingKey(eff.value, item.itemId);
      const incomingTs = parseItemTimestamp(item);
      const pageRunningTs = pageRunningTimestamps.get(key);
      const activeRunningTs =
        pageRunningTs === undefined ? state.runningTimestamps.get(key) : (pageRunningTs ?? undefined);
      const pageCompleted = pageCompletedItems.get(key);
      const completed =
        pageCompleted === undefined ? state.completedItems.get(key) : (pageCompleted ?? undefined);
      if (isStaleItemRevision(item, activeRunningTs, completed)) {
        staleSkipped += 1;
        continue;
      }
      if (
        !state.baseline.has(key) &&
        !pageCompletedItems.has(key) &&
        !pageRunningTimestamps.has(key) &&
        !state.completedItems.has(key) &&
        !state.runningPositions.has(key) &&
        !state.runningTimestamps.has(key) &&
        !(state.unresolvedItems?.has(key) ?? false) &&
        isEvictedSettledReplay(item, key, {
          evictedItems: state.evictedItems,
          prunedThroughPosition: state.prunedThroughPosition,
          effectiveThreadId: eff.value,
          pageThreadId: threadId,
          qualifyAllIds: namespaceIds,
          trackTimestampState: true,
        })
      ) {
        staleSkipped += 1;
        continue;
      }
      if (state.evictedItems.has(key)) {
        promotedEvictedKeys.add(key);
      }
      filteredItems.push(item);
      const highestKnownTs = maxItemTimestamp(activeRunningTs, completed?.timestamp);
      if (isMutableItem(item)) {
        pageCompletedItems.set(key, null);
        const nextTs = maxItemTimestamp(highestKnownTs, incomingTs);
        if (nextTs) {
          pageRunningTimestamps.set(key, nextTs);
        }
      } else {
        pageRunningTimestamps.set(key, null);
        pageCompletedItems.set(key, createCompletedItemState(item, highestKnownTs));
      }
    }

    const filteredPage: T3ThreadReadResult =
      filteredItems.length !== page.items.length ? { ...page, items: filteredItems } : page;
    // Snapshot pages can carry historical items; never synthesize Date.now() for missing or
    // malformed updatedAt fields or they would bypass time-based cutoffs such as `from_now`.
    const delta = collectPageDelta(
      filteredPage,
      state.baseline,
      state.highWaterMark,
      threadId,
      { timestampPolicy: "history" },
      undefined,
      namespaceIds,
      true,
    );
    const nextHighWaterMark = Math.max(rawHighWaterMark, delta.highWaterMark);

    const pagePositions = new Map<string, number>();
    const stagedPositionUpdates = new Map<string, number>();
    for (const item of filteredItems) {
      const eff = getEffectiveSourceThreadId(item, threadId);
      if (!eff.valid) continue;
      const key = itemTrackingKey(eff.value, item.itemId);
      pagePositions.set(key, item.position);
      if (state.baseline.has(key)) {
        stagedPositionUpdates.set(key, item.position);
      }
    }

    const nextRunningPositions = new Map(state.runningPositions);
    const nextRunningTimestamps = new Map(state.runningTimestamps);
    const stagedCompletedItems = new Map<string, T3CompletedItemState>();
    const overflowTracker = createOverflowPollTracker(nextRunningPositions, state);
    applyPageMutableItems(
      nextRunningPositions,
      filteredItems,
      overflowTracker,
      threadId,
      stagedCompletedItems,
      undefined,
      undefined,
      nextRunningTimestamps,
      state.completedItems,
    );
    const overflow = finalizeOverflowPoll(nextRunningPositions, overflowTracker);
    const isUnresolvedKey = (key: string) =>
      nextRunningPositions.has(key) || (overflow.unresolvedItems?.has(key) ?? false);
    for (const [key, ts] of pageRunningTimestamps) {
      if (!isUnresolvedKey(key)) continue;
      if (ts !== null) {
        const prev = nextRunningTimestamps.get(key);
        if (!prev || compareItemTimestamps(ts, prev) > 0) {
          nextRunningTimestamps.set(key, ts);
        }
      } else {
        nextRunningTimestamps.delete(key);
      }
    }
    for (const key of nextRunningTimestamps.keys()) {
      if (!isUnresolvedKey(key)) {
        nextRunningTimestamps.delete(key);
      }
    }

    let nextAfterPosition = Math.min(nextHighWaterMark, (overflow.unresolvedFloor ?? Infinity) - 1);
    for (const position of nextRunningPositions.values()) {
      nextAfterPosition = Math.min(nextAfterPosition, position - 1);
    }

    const stagedBaselineUpdates = new Map<string, string>();
    const updates: RawAgentEvent[] = [];
    for (const { key, event, revision } of delta.entries) {
      stagedBaselineUpdates.set(key, revision);
      const pos = pagePositions.get(key);
      if (pos !== undefined) {
        stagedPositionUpdates.set(key, pos);
      }
      updates.push(event);
    }

    // Validate capacity and compute oldest settled entries to prune BEFORE mutating `state`.
    // Keep terminal completion markers synchronized with the replay window so a completion marker
    // is never evicted while its revision is still retained (and evictions advance prunedThroughPosition).
    let idsToPrune: Array<{ id: string; pos: number }> = [];
    if (
      state.baseline.size +
        state.completedItems.size +
        stagedBaselineUpdates.size +
        stagedCompletedItems.size >
      MAX_REPLAY_WINDOW_REVISIONS
    ) {
      let existingTrackedCount = state.baseline.size;
      for (const id of state.completedItems.keys()) {
        if (!state.baseline.has(id)) existingTrackedCount += 1;
      }
      let newTrackedCount = 0;
      const countedNewKeys = new Set<string>();
      for (const id of stagedBaselineUpdates.keys()) {
        if (!state.baseline.has(id) && !state.completedItems.has(id)) {
          countedNewKeys.add(id);
          newTrackedCount += 1;
        }
      }
      for (const id of stagedCompletedItems.keys()) {
        if (!state.baseline.has(id) && !state.completedItems.has(id) && !countedNewKeys.has(id)) {
          countedNewKeys.add(id);
          newTrackedCount += 1;
        }
      }
      const projectedSize = existingTrackedCount + newTrackedCount;
      if (projectedSize > MAX_REPLAY_WINDOW_REVISIONS) {
        const excess = projectedSize - MAX_REPLAY_WINDOW_REVISIONS;
        const prunable: Array<{ id: string; pos: number }> = [];
        const visited = new Set<string>();
        const consider = (id: string) => {
          if (visited.has(id)) return;
          visited.add(id);
          const pos =
            stagedPositionUpdates.get(id) ??
            stagedCompletedItems.get(id)?.position ??
            state.baselinePositions.get(id) ??
            state.completedItems.get(id)?.position;
          if (pos !== undefined && pos <= nextAfterPosition && !isUnresolvedKey(id)) {
            prunable.push({ id, pos });
          }
        };
        for (const id of state.baseline.keys()) consider(id);
        for (const id of state.completedItems.keys()) consider(id);
        for (const id of stagedBaselineUpdates.keys()) consider(id);
        for (const id of stagedCompletedItems.keys()) consider(id);
        if (prunable.length < excess) {
          throw new T3ReplayCapacityError(REPLAY_WINDOW_CAPACITY_ERROR);
        }
        prunable.sort((a, b) => a.pos - b.pos);
        idsToPrune = prunable.slice(0, excess);
        let projectedEvictedSize = state.evictedItems.size - promotedEvictedKeys.size;
        const alreadyCountedEvicted = new Set<string>();
        for (const { id } of idsToPrune) {
          if (
            (!state.evictedItems.has(id) || promotedEvictedKeys.has(id)) &&
            !alreadyCountedEvicted.has(id)
          ) {
            alreadyCountedEvicted.add(id);
            projectedEvictedSize += 1;
          }
        }
        if (projectedEvictedSize > MAX_EVICTED_SETTLED_REVISIONS) {
          throw new T3ReplayCapacityError(EVICTED_REPLAY_CAPACITY_ERROR);
        }
      }
    }

    // Commit atomically after all capacity checks succeed.
    state.highWaterMark = nextHighWaterMark;
    state.runningPositions = nextRunningPositions;
    state.runningTimestamps = nextRunningTimestamps;
    state.unresolvedFloor = overflow.unresolvedFloor;
    state.unresolvedCeiling = overflow.unresolvedCeiling;
    state.unresolvedPositions = overflow.unresolvedPositions;
    state.unresolvedItems = overflow.unresolvedItems;
    for (const id of promotedEvictedKeys) {
      state.evictedItems.delete(id);
    }
    for (const [id, completedMeta] of stagedCompletedItems) {
      state.completedItems.delete(id);
      state.completedItems.set(id, completedMeta);
    }
    for (const id of nextRunningPositions.keys()) {
      state.completedItems.delete(id);
    }
    if (overflow.unresolvedItems) {
      for (const id of overflow.unresolvedItems.keys()) {
        state.completedItems.delete(id);
      }
    }
    for (const [id, pos] of stagedPositionUpdates) {
      state.baselinePositions.delete(id);
      state.baselinePositions.set(id, pos);
    }
    for (const [id, revision] of stagedBaselineUpdates) {
      state.baseline.delete(id);
      state.baseline.set(id, revision);
    }
    for (const { id, pos } of idsToPrune) {
      const completedMeta = state.completedItems.get(id);
      const baselineRevision = state.baseline.get(id);
      const evictedTs = completedMeta?.timestamp;
      if (evictedTs) {
        state.prunedMaxTimestamp = maxItemTimestamp(state.prunedMaxTimestamp, evictedTs);
      } else {
        state.hasPrunedUndated = true;
      }
      const priorEvicted = state.evictedItems.get(id);
      const mergedTs = maxItemTimestamp(priorEvicted?.timestamp, evictedTs);
      const itemType = completedMeta?.itemType ?? priorEvicted?.itemType;
      const isTextOnly =
        completedMeta !== undefined ? completedMeta.isTextOnly === true : priorEvicted?.isTextOnly;
      const mergedTextDigest =
        completedMeta !== undefined
          ? completedMeta.isTextOnly === true
            ? { textHash: completedMeta.textHash, textLength: completedMeta.textLength }
            : {}
          : priorEvicted?.isTextOnly === true && priorEvicted.textHash !== undefined
            ? { textHash: priorEvicted.textHash, textLength: priorEvicted.textLength }
            : {};
      state.evictedItems.set(id, {
        position: Math.max(priorEvicted?.position ?? -1, pos),
        ...(mergedTs ? { timestamp: mergedTs } : {}),
        ...(baselineRevision !== undefined
          ? { revision: baselineRevision }
          : priorEvicted?.revision !== undefined
            ? { revision: priorEvicted.revision }
            : {}),
        ...(itemType !== undefined ? { itemType } : {}),
        ...(isTextOnly !== undefined ? { isTextOnly } : {}),
        ...mergedTextDigest,
      });
      state.baseline.delete(id);
      state.baselinePositions.delete(id);
      state.completedItems.delete(id);
      state.prunedThroughPosition = Math.max(state.prunedThroughPosition, pos);
    }
    enforceCompletedTextBudget(state.completedItems);

    this.threads.delete(threadId);
    this.threads.set(threadId, state);
    trimMapToMax(this.threads, MAX_INGEST_THREADS);
    return {
      threadId,
      updates,
      skipped: delta.skipped + staleSkipped,
      nextAfterPosition,
      hasMore: page.hasMore,
      truncatedItemIds: delta.truncatedItemIds,
      runningItemIds: delta.runningItemIds,
    };
  }
}

interface ThreadDelta {
  cursor: T3DeltaCursor;
  updates: Map<string, T3Update>;
}

export interface T3ThreadAdapterOptions {
  threadId: string;
  environmentId?: string;
  pollIntervalMs?: number;
  /** Optional cutoff timestamp; when watching fresh without history, events >= sinceTs are emitted. */
  sinceTs?: number;
  /**
   * Reading a delegated child thread via `t3_thread_read` marks its result as delivered.
   * Keep false (default) to avoid orchestration side effects.
   */
  allowChildThread?: boolean;
  fetcher?: T3ThreadFetcher;
}

export class T3ThreadAdapter implements PublisherAdapter {
  readonly kind = "custom" as const;
  private readonly options: T3ThreadAdapterOptions;
  private readonly fetcher: T3ThreadFetcher;
  private historyCursor?: T3DeltaCursor;

  constructor(options: T3ThreadAdapterOptions) {
    if (!options.allowChildThread && isDelegatedChildThreadId(options.threadId)) {
      throw new Error(CHILD_THREAD_ERROR);
    }
    this.options = options;
    this.fetcher = options.fetcher ?? createAcpT3ThreadFetcher();
  }

  async discoverSessions(): Promise<SessionDescriptor[]> {
    return [
      {
        kind: this.kind,
        sessionId: this.options.threadId,
        sourceLocation: `t3://thread/${encodeURIComponent(this.options.threadId)}`,
      },
    ];
  }

  private saveHydrationProgress(
    hydrations: Map<string, T3HydrationProgress>,
    itemId: string,
    baseFingerprint: string,
    baseOffset: number,
    text: string,
    nextTextOffset: number,
    byteLength: number,
    updatedAt?: string,
    filePath?: string,
    title?: string,
  ): void {
    if (nextTextOffset <= baseOffset || nextTextOffset !== text.length) {
      hydrations.delete(itemId);
      return;
    }
    const otherBytes = getTotalHydrationBytes(hydrations, itemId);
    const hasExisting = hydrations.has(itemId);
    if (
      (!hasExisting && hydrations.size >= MAX_ACTIVE_HYDRATIONS) ||
      otherBytes + byteLength > MAX_HYDRATION_TOTAL_BYTES
    ) {
      hydrations.delete(itemId);
      return;
    }
    hydrations.delete(itemId);
    hydrations.set(itemId, {
      baseFingerprint,
      text,
      nextTextOffset,
      byteLength,
      ...(updatedAt !== undefined ? { updatedAt } : {}),
      ...(filePath !== undefined ? { filePath } : {}),
      ...(title !== undefined ? { title } : {}),
    });
  }

  private async hydrateTruncatedText(
    item: T3ThreadItem,
    trackingKey: string,
    effectiveThreadId: string | undefined,
    pageThreadId: string | undefined,
    hydrations: Map<string, T3HydrationProgress>,
    hydratedFingerprints: Map<string, string>,
    cappedHydrationFingerprints: Map<string, string>,
    baseFingerprint: string,
    signal?: AbortSignal,
  ): Promise<{
    item: T3ThreadItem;
    baseItem: T3ThreadItem;
    baseFingerprint: string;
    skipDelta?: boolean;
    unverifiedReread?: boolean;
    terminallyTruncated?: boolean;
  }> {
    let currentItem = item;
    let currentEnclosingThreadId = pageThreadId;
    let currentBaseFingerprint = baseFingerprint;
    let revisionRetries = 0;

    while (true) {
      if (isRunningItem(currentItem) || !isHydratableTruncatedItem(currentItem)) {
        hydrations.delete(trackingKey);
        hydratedFingerprints.delete(trackingKey);
        cappedHydrationFingerprints.delete(trackingKey);
        if (isTextOnlyItemType(currentItem.type) && currentItem.textTruncated === true) {
          if (isRunningItem(currentItem)) {
            return {
              item: currentItem,
              baseItem: currentItem,
              baseFingerprint: currentBaseFingerprint,
              skipDelta: true,
            };
          }
          return {
            item: markResolvedTruncatedOmission({
              ...currentItem,
              text: TRUNCATED_TEXT_OMISSION_MARKER,
              textTruncated: true,
              nextTextOffset: null,
            }),
            baseItem: currentItem,
            baseFingerprint: currentBaseFingerprint,
            terminallyTruncated: true,
          };
        }
        return {
          item: currentItem,
          baseItem: currentItem,
          baseFingerprint: currentBaseFingerprint,
        };
      }

      const baseText = currentItem.text ?? "";
      const baseOffset = currentItem.nextTextOffset!;
      if (baseOffset !== baseText.length) {
        // Fail closed on discontinuous base offsets (forward gap or overlap mismatch):
        // skipping source text could leave blocked diff headers or split secrets uninspected.
        hydrations.delete(trackingKey);
        hydratedFingerprints.delete(trackingKey);
        cappedHydrationFingerprints.delete(trackingKey);
        return {
          item: {
            ...currentItem,
            textTruncated: true,
            nextTextOffset: baseOffset,
          },
          baseItem: currentItem,
          baseFingerprint: currentBaseFingerprint,
          skipDelta: true,
        };
      }

      const existing = revisionRetries === 0 ? hydrations.get(trackingKey) : undefined;
      let fullText: string;
      let offset: number;
      let byteLength: number;
      let expectedUpdatedAt = nonEmptyString(currentItem.updatedAt);
      let expectedFilePath =
        currentItem.type === "file_change" ? nonEmptyString(currentItem.filePath) : undefined;
      let expectedTitle =
        currentItem.type === "file_change" ? nonEmptyString(currentItem.title) : undefined;

      if (
        existing &&
        existing.baseFingerprint === currentBaseFingerprint &&
        existing.nextTextOffset > baseOffset &&
        existing.nextTextOffset === existing.text.length
      ) {
        fullText = existing.text;
        offset = existing.nextTextOffset;
        byteLength = existing.byteLength;
        if (expectedUpdatedAt === undefined) {
          expectedUpdatedAt = existing.updatedAt;
        }
        if (currentItem.type === "file_change") {
          if (expectedFilePath === undefined) {
            expectedFilePath = existing.filePath;
          }
          if (expectedTitle === undefined) {
            expectedTitle = existing.title;
          }
        }
      } else {
        hydrations.delete(trackingKey);
        fullText = baseText;
        offset = baseOffset;
        byteLength = Buffer.byteLength(baseText, "utf8");
      }

      const withAdoptedMetadata = (base: T3ThreadItem): T3ThreadItem =>
        base.type === "file_change"
          ? {
              ...base,
              ...(expectedFilePath !== undefined ? { filePath: expectedFilePath } : {}),
              ...(expectedTitle !== undefined ? { title: expectedTitle } : {}),
            }
          : base;

      const finishCapped = () => {
        // Fail closed on over-cap items: never slice raw text at the 2 MiB boundary before
        // downstream env-literal masking and secret scrubbing, because a secret straddling
        // the boundary would lose its full match and leak an unmasked prefix.
        hydrations.delete(trackingKey);
        hydratedFingerprints.delete(trackingKey);
        cappedHydrationFingerprints.delete(trackingKey);
        cappedHydrationFingerprints.set(trackingKey, currentBaseFingerprint);
        return {
          item: markResolvedTruncatedOmission({
            ...withAdoptedMetadata(currentItem),
            text: HYDRATION_TRUNCATION_MARKER,
            textTruncated: true,
            nextTextOffset: null,
          }),
          baseItem: currentItem,
          baseFingerprint: currentBaseFingerprint,
        };
      };

      if (byteLength > MAX_HYDRATION_TOTAL_BYTES) {
        return finishCapped();
      }

      let pages = 0;
      let revisionMismatch = false;

      while (pages < MAX_TEXT_CONTINUATION_PAGES) {
        if (signal?.aborted) throw new Error("T3 thread read aborted");
        pages += 1;
        const cont = unwrapT3ThreadRead(
          await this.fetcher(
            {
              threadId: this.options.threadId,
              environmentId: this.options.environmentId,
              itemId: currentItem.itemId,
              textOffset: offset,
            },
            signal,
          ),
        );
        assertShareableThread(cont, this.options);
        const contThreadId = nonEmptyString(
          cont.thread?.threadId ?? cont.threadId ?? this.options.threadId,
        );
        const match = selectMatchingContinuationChunk(
          currentItem,
          cont.items,
          currentEnclosingThreadId,
          contThreadId,
          expectedUpdatedAt,
          expectedFilePath,
          expectedTitle,
        );
        if (match.status === "revision_mismatch") {
          revisionMismatch = true;
          break;
        }
        const chunkItem = match.status === "matched" ? match.item : undefined;
        if (!chunkItem || typeof chunkItem.text !== "string") {
          this.saveHydrationProgress(
            hydrations,
            trackingKey,
            currentBaseFingerprint,
            baseOffset,
            fullText,
            offset,
            byteLength,
            expectedUpdatedAt,
            expectedFilePath,
            expectedTitle,
          );
          return {
            item: {
              ...withAdoptedMetadata(currentItem),
              text: fullText,
              textTruncated: true,
              nextTextOffset: offset,
            },
            baseItem: currentItem,
            baseFingerprint: currentBaseFingerprint,
            skipDelta: true,
          };
        }

        // Validate contiguous UTF-16 offset advancement BEFORE adopting metadata or appending a
        // truncated continuation chunk so non-advancing, forward-gap, or overlap-mismatched
        // responses never skip source text or mutate accumulated text.
        if (chunkItem.textTruncated) {
          if (
            typeof chunkItem.nextTextOffset !== "number" ||
            !Number.isSafeInteger(chunkItem.nextTextOffset) ||
            chunkItem.nextTextOffset <= offset ||
            chunkItem.nextTextOffset !== offset + chunkItem.text.length
          ) {
            this.saveHydrationProgress(
              hydrations,
              trackingKey,
              currentBaseFingerprint,
              baseOffset,
              fullText,
              offset,
              byteLength,
              expectedUpdatedAt,
              expectedFilePath,
              expectedTitle,
            );
            return {
              item: {
                ...withAdoptedMetadata(currentItem),
                text: fullText,
                textTruncated: true,
                nextTextOffset: offset,
              },
              baseItem: currentItem,
              baseFingerprint: currentBaseFingerprint,
              skipDelta: true,
            };
          }
        }

        if (expectedUpdatedAt === undefined) {
          expectedUpdatedAt = nonEmptyString(chunkItem.updatedAt);
        }

        if (currentItem.type === "file_change") {
          if (expectedFilePath === undefined) {
            expectedFilePath = nonEmptyString(chunkItem.filePath);
          }
          if (expectedTitle === undefined) {
            expectedTitle = nonEmptyString(chunkItem.title);
          }
        }

        const nextByteLength = joinedUtf8ByteLength(fullText, byteLength, chunkItem.text);
        if (
          nextByteLength > MAX_HYDRATION_TOTAL_BYTES ||
          (nextByteLength === MAX_HYDRATION_TOTAL_BYTES && chunkItem.textTruncated)
        ) {
          return finishCapped();
        }

        fullText += chunkItem.text;
        byteLength = nextByteLength;

        if (!chunkItem.textTruncated) {
          hydrations.delete(trackingKey);
          cappedHydrationFingerprints.delete(trackingKey);
          hydratedFingerprints.delete(trackingKey);
          hydratedFingerprints.set(trackingKey, currentBaseFingerprint);
          return {
            item: {
              ...withAdoptedMetadata(currentItem),
              text: fullText,
              textTruncated: false,
              nextTextOffset: null,
            },
            baseItem: currentItem,
            baseFingerprint: currentBaseFingerprint,
          };
        }
        offset = chunkItem.nextTextOffset!;
      }

      if (!revisionMismatch) {
        this.saveHydrationProgress(
          hydrations,
          trackingKey,
          currentBaseFingerprint,
          baseOffset,
          fullText,
          offset,
          byteLength,
          expectedUpdatedAt,
          expectedFilePath,
          expectedTitle,
        );
        // Never emit raw partial text while hydration is incomplete: an env literal or secret
        // spanning the page-budget boundary would miss exact-value masking and leak its prefix.
        return {
          item: {
            ...withAdoptedMetadata(currentItem),
            text: fullText,
            textTruncated: true,
            nextTextOffset: offset,
          },
          baseItem: currentItem,
          baseFingerprint: currentBaseFingerprint,
          skipDelta: true,
        };
      }

      // Discard partial hydration on revision mismatch and reread the base item before emitting.
      hydrations.delete(trackingKey);
      hydratedFingerprints.delete(trackingKey);
      cappedHydrationFingerprints.delete(trackingKey);

      if (revisionRetries >= MAX_HYDRATION_REVISION_RETRIES) {
        return {
          item: { ...currentItem, textTruncated: true, nextTextOffset: baseOffset },
          baseItem: currentItem,
          baseFingerprint: currentBaseFingerprint,
          skipDelta: true,
          unverifiedReread: true,
        };
      }
      revisionRetries += 1;

      if (signal?.aborted) throw new Error("T3 thread read aborted");
      const rereadPage = unwrapT3ThreadRead(
        await this.fetcher(
          {
            threadId: this.options.threadId,
            environmentId: this.options.environmentId,
            afterPosition: currentItem.position - 1,
          },
          signal,
        ),
      );
      assertShareableThread(rereadPage, this.options);
      const rereadThreadId = nonEmptyString(
        rereadPage.thread?.threadId ?? rereadPage.threadId ?? this.options.threadId,
      );
      const freshBase = selectMatchingBaseItem(
        currentItem,
        rereadPage.items,
        currentEnclosingThreadId,
        rereadThreadId,
      );
      if (!freshBase) {
        return {
          item: { ...currentItem, textTruncated: false, nextTextOffset: null },
          baseItem: currentItem,
          baseFingerprint: currentBaseFingerprint,
          skipDelta: true,
          unverifiedReread: true,
        };
      }
      currentItem = freshBase;
      currentEnclosingThreadId = rereadThreadId;
      currentBaseFingerprint = computeHydrationBaseFingerprint(freshBase, effectiveThreadId);
    }
  }

  private async readDelta(
    cursor?: T3DeltaCursor,
    signal?: AbortSignal,
    options?: {
      suppressPreShare?: boolean;
      sinceTs?: number;
      timestampOptions?: ParseLineOptions;
    },
  ): Promise<ThreadDelta> {
    const { threadId, environmentId } = this.options;
    const updates: ThreadDelta["updates"] = new Map();
    const baseline = new Map(cursor?.baseline);
    const positions = new Map(cursor?.positions);
    const mutablePositions = new Map(cursor?.mutablePositions);
    const runningTimestamps = new Map(cursor?.runningTimestamps);
    const completedItems = new Map(cursor?.completedItems);
    const evictedItems = new Map(cursor?.evictedItems);
    const retainedPreShareDigests = new Map(cursor?.retainedPreShareDigests);
    const hydrations = new Map(cursor?.hydrations);
    const hydratedFingerprints = new Map(cursor?.hydratedFingerprints);
    const cappedHydrationFingerprints = new Map(cursor?.cappedHydrationFingerprints);
    const suppressedPreShare = new Map(cursor?.suppressedPreShare);
    const overflowTracker = createOverflowPollTracker(mutablePositions, cursor);
    let prunedThroughPosition = cursor?.prunedThroughPosition ?? -1;
    let prunedMaxTimestamp = cursor?.prunedMaxTimestamp;
    let hasPrunedUndated = cursor?.hasPrunedUndated === true;
    let preShareMaxTimestamp = cursor?.preShareMaxTimestamp;
    let preShareMaxPosition = cursor?.preShareMaxPosition ?? -1;
    let preShareEvicted = cursor?.preShareEvicted === true;
    let afterPosition = cursor?.afterPosition ?? -1;
    let highWaterMark = afterPosition;
    const retainPreShareDigest = (key: string, digest: T3RetainedPreShareDigest) => {
      if (retainedPreShareDigests.has(key)) {
        return;
      }
      if (
        !evictedItems.has(key) &&
        countDistinctTrackedEvictedKeys(evictedItems, retainedPreShareDigests) + 1 >
          MAX_EVICTED_SETTLED_REVISIONS
      ) {
        throw new T3ReplayCapacityError(EVICTED_REPLAY_CAPACITY_ERROR);
      }
      retainedPreShareDigests.set(key, digest);
    };
    const retainFromEvictedIfPreShare = (key: string) => {
      const evictedEntry = evictedItems.get(key);
      if (evictedEntry?.preShare !== true) {
        return;
      }
      retainPreShareDigest(key, {
        ...(evictedEntry.timestamp ? { timestamp: evictedEntry.timestamp } : {}),
        ...(evictedEntry.revision !== undefined ? { revision: evictedEntry.revision } : {}),
        ...(evictedEntry.itemType !== undefined ? { itemType: evictedEntry.itemType } : {}),
        ...(evictedEntry.isTextOnly !== undefined ? { isTextOnly: evictedEntry.isTextOnly } : {}),
        ...(evictedEntry.isTextOnly === true && evictedEntry.textHash !== undefined
          ? { textHash: evictedEntry.textHash, textLength: evictedEntry.textLength }
          : {}),
        ...(evictedEntry.preShareSuppression !== undefined
          ? { preShareSuppression: evictedEntry.preShareSuppression }
          : {}),
      });
    };
    const retainFromActiveIfPreShare = (
      key: string,
      priorPreShareSuppression?: T3PreShareSuppression,
    ) => {
      const activeCompleted = completedItems.get(key);
      if (activeCompleted?.preShare !== true) {
        return;
      }
      const activeRevision = baseline.get(key);
      retainPreShareDigest(key, {
        ...(activeCompleted.timestamp ? { timestamp: activeCompleted.timestamp } : {}),
        ...(activeRevision !== undefined ? { revision: activeRevision } : {}),
        ...(activeCompleted.itemType !== undefined ? { itemType: activeCompleted.itemType } : {}),
        ...(activeCompleted.isTextOnly !== undefined ? { isTextOnly: activeCompleted.isTextOnly } : {}),
        ...(activeCompleted.isTextOnly === true
          ? { textHash: activeCompleted.textHash, textLength: activeCompleted.textLength }
          : {}),
        ...(priorPreShareSuppression !== undefined
          ? { preShareSuppression: priorPreShareSuppression }
          : {}),
      });
    };
    const clearDeferredPendingState = (key: string, position: number) => {
      hydrations.delete(key);
      hydratedFingerprints.delete(key);
      cappedHydrationFingerprints.delete(key);
      mutablePositions.delete(key);
      runningTimestamps.delete(key);
      if (!baseline.has(key)) {
        positions.delete(key);
      }
      observeOverflowItem(overflowTracker, key, position);
    };
    const recordPreShareObservation = (observedItem: T3ThreadItem) => {
      const observedTs = parseItemTimestamp(observedItem);
      if (observedTs) {
        preShareMaxTimestamp = maxItemTimestamp(preShareMaxTimestamp, observedTs);
      }
      if (observedItem.position > preShareMaxPosition) {
        preShareMaxPosition = observedItem.position;
      }
    };
    const applyPruneResult = (pruned: PruneSettledResult) => {
      prunedThroughPosition = Math.max(prunedThroughPosition, pruned.maxPrunedPos);
      prunedMaxTimestamp = maxItemTimestamp(prunedMaxTimestamp, pruned.maxPrunedTs);
      if (pruned.prunedUndated) {
        hasPrunedUndated = true;
      }
      if (
        pruned.prunedPreShare ||
        (pruned.minPrunedPos !== undefined &&
          preShareMaxPosition >= 0 &&
          pruned.minPrunedPos <= preShareMaxPosition)
      ) {
        preShareEvicted = true;
      }
    };

    while (true) {
      if (signal?.aborted) throw new Error("T3 thread read aborted");
      const page = unwrapT3ThreadRead(await this.fetcher({ threadId, environmentId, afterPosition }, signal));
      assertShareableThread(page, this.options);
      const pageThreadId = nonEmptyString(page.thread?.threadId ?? page.threadId ?? threadId);

      highWaterMark = Math.max(highWaterMark, page.nextPosition ?? -1);
      const validRawItems: T3ThreadItem[] = [];
      const items: T3ThreadItem[] = [];
      const skipDeltaIndices = new Set<number>();
      const suppressedOnThisPage = new Set<string>();
      const suppressedCompletedPosOnPage = new Map<string, number>();
      const pagePositions = new Map<string, number>();
      const pageNow = Date.now();
      for (let idx = 0; idx < page.items.length; idx += 1) {
        const item = page.items[idx]!;
        const eff = getEffectiveSourceThreadId(item, pageThreadId);
        if (!eff.valid) {
          continue;
        }
        highWaterMark = Math.max(highWaterMark, item.position);
        const key = itemTrackingKey(eff.value, item.itemId);
        if (
          isStaleItemRevision(
            item,
            runningTimestamps.get(key),
            completedItems.get(key),
            { requireNextTextOffset: true },
          )
        ) {
          continue;
        }
        const retainedPreShare = retainedPreShareDigests.get(key);
        if (
          retainedPreShare !== undefined &&
          !isHydratableTruncatedItem(item) &&
          !isRunningItem(item) &&
          matchesTrackedDigestContent(retainedPreShare, item, eff.value, pageThreadId, false, true)
        ) {
          clearDeferredPendingState(key, item.position);
          suppressedCompletedPosOnPage.set(key, item.position);
          continue;
        }
        if (
          !baseline.has(key) &&
          !completedItems.has(key) &&
          !mutablePositions.has(key) &&
          !runningTimestamps.has(key) &&
          !hydrations.has(key) &&
          !hydratedFingerprints.has(key) &&
          !cappedHydrationFingerprints.has(key) &&
          !suppressedPreShare.has(key) &&
          !isTrackerOverflowKey(overflowTracker, key) &&
          isEvictedSettledReplay(item, key, {
            evictedItems,
            prunedThroughPosition,
            sinceTs: this.options.sinceTs,
            effectiveThreadId: eff.value,
            pageThreadId,
            trackTimestampState: true,
          })
        ) {
          continue;
        }
        const outIdx = items.length;
        pagePositions.set(key, item.position);
        if (
          baseline.has(key) ||
          mutablePositions.has(key) ||
          hydrations.has(key) ||
          hydratedFingerprints.has(key) ||
          cappedHydrationFingerprints.has(key) ||
          suppressedPreShare.has(key)
        ) {
          positions.delete(key);
          positions.set(key, item.position);
        }
        if (isRunningItem(item)) {
          hydrations.delete(key);
          hydratedFingerprints.delete(key);
          cappedHydrationFingerprints.delete(key);
          const existingPreShare = suppressedPreShare.get(key);
          let isSuppressedPreShare = false;
          if (isHydratableItemType(item.type)) {
            const preShareFingerprint = computePreShareBaseFingerprint(item, eff.value);
            isSuppressedPreShare = existingPreShare?.baseFingerprint === preShareFingerprint;
            if (
              !isSuppressedPreShare &&
              item.textTruncated !== true &&
              matchesSuppressedPreShareInlineExpansion(existingPreShare, item, eff.value)
            ) {
              isSuppressedPreShare = true;
              suppressedPreShare.set(key, createPreShareSuppression(item, eff.value));
            } else if (!isSuppressedPreShare) {
              suppressedPreShare.delete(key);
              if (options?.suppressPreShare && isPreShareInitialItem(item, options.sinceTs)) {
                isSuppressedPreShare = true;
                recordPreShareObservation(item);
                suppressedPreShare.set(key, createPreShareSuppression(item, eff.value));
              }
            } else if (existingPreShare && item.textTruncated === true && !existingPreShare.wasTruncated) {
              suppressedPreShare.set(key, createPreShareSuppression(item, eff.value));
            }
            if (isSuppressedPreShare) {
              if (options?.suppressPreShare) {
                recordPreShareObservation(item);
              }
              suppressedOnThisPage.add(key);
              positions.delete(key);
              positions.set(key, item.position);
            } else {
              suppressedOnThisPage.delete(key);
            }
          } else {
            suppressedPreShare.delete(key);
            if (options?.suppressPreShare && isPreShareInitialItem(item, options.sinceTs)) {
              isSuppressedPreShare = true;
              recordPreShareObservation(item);
              suppressedOnThisPage.add(key);
            } else {
              suppressedOnThisPage.delete(key);
            }
          }
          const evictedEntry = evictedItems.get(key);
          if (!isSuppressedPreShare) {
            retainFromActiveIfPreShare(key, existingPreShare);
            retainFromEvictedIfPreShare(key);
          }
          const deferUnverifiedPreShareRunning =
            !isSuppressedPreShare &&
            (evictedEntry?.preShare === true || retainedPreShareDigests.has(key));
          const withholdTruncatedRunning =
            isTextOnlyItemType(item.type) && item.textTruncated === true;
          validRawItems.push(item);
          if (deferUnverifiedPreShareRunning || withholdTruncatedRunning) {
            skipDeltaIndices.add(outIdx);
          }
          if (!deferUnverifiedPreShareRunning) {
            evictedItems.delete(key);
            recordAcceptedItemRevision(key, item, runningTimestamps, completedItems, {
              requireNextTextOffset: true,
            });
          }
          items.push(item);
        } else if (isHydratableTruncatedItem(item)) {
          const baseFingerprint = computeHydrationBaseFingerprint(item, eff.value);
          const preShareFingerprint = computePreShareBaseFingerprint(item, eff.value);
          const alreadyHydrated = hydratedFingerprints.get(key) === baseFingerprint;
          const alreadyCapped =
            !alreadyHydrated && cappedHydrationFingerprints.get(key) === baseFingerprint;
          if (alreadyHydrated || alreadyCapped) {
            // Already settled (fully hydrated or capped at MAX_HYDRATION_TOTAL_BYTES) for this
            // exact base item: avoid restarting hydration or emitting a shorter baseText when an
            // earlier running item pins the cursor.
            hydrations.delete(key);
            if (alreadyHydrated) {
              suppressedPreShare.delete(key);
            } else if (suppressedPreShare.has(key)) {
              // Capped pre-share items only have the capped revision in baseline; retain
              // pre-share suppression until the item leaves the replay window so a later
              // inline arrival of the full pre-share text is still suppressed.
              const retained = suppressedPreShare.get(key)!;
              suppressedPreShare.delete(key);
              suppressedPreShare.set(key, retained);
            }
            positions.delete(key);
            positions.set(key, item.position);
            const prevCompleted = completedItems.get(key);
            if (prevCompleted && item.position > prevCompleted.position) {
              completedItems.set(key, { ...prevCompleted, position: item.position });
            }
            validRawItems.push(item);
            skipDeltaIndices.add(outIdx);
            items.push({ ...item, textTruncated: alreadyCapped, nextTextOffset: null });
          } else {
            hydratedFingerprints.delete(key);
            cappedHydrationFingerprints.delete(key);
            const existingPreShare = suppressedPreShare.get(key);
            let isSuppressedPreShare =
              existingPreShare?.baseFingerprint === preShareFingerprint ||
              matchesSuppressedPreShareInlineExpansion(existingPreShare, item, eff.value);
            if (!isSuppressedPreShare) {
              suppressedPreShare.delete(key);
              if (options?.suppressPreShare && isPreShareInitialItem(item, options.sinceTs)) {
                isSuppressedPreShare = true;
                recordPreShareObservation(item);
              }
            }
            const hydrated = await this.hydrateTruncatedText(
              item,
              key,
              eff.value,
              pageThreadId,
              hydrations,
              hydratedFingerprints,
              cappedHydrationFingerprints,
              baseFingerprint,
              signal,
            );
            const effectiveBaseItem = hydrated.baseItem;
            const effectiveBaseFingerprint = hydrated.baseFingerprint;
            const existingCompleted = completedItems.get(key);
            if (
              effectiveBaseItem !== item &&
              !hydrated.unverifiedReread &&
              isStaleItemRevision(
                hydrated.item,
                runningTimestamps.get(key),
                existingCompleted,
                { requireNextTextOffset: true },
              )
            ) {
              continue;
            }
            const hydratedMutable = isMutableItem(hydrated.item, { requireNextTextOffset: true });
            const retainedAfterHydration = retainedPreShareDigests.get(key);
            if (
              retainedAfterHydration !== undefined &&
              !hydrated.unverifiedReread &&
              !hydratedMutable &&
              matchesTrackedDigestContent(
                retainedAfterHydration,
                hydrated.item,
                eff.value,
                pageThreadId,
                false,
                true,
              )
            ) {
              clearDeferredPendingState(key, item.position);
              suppressedCompletedPosOnPage.set(key, item.position);
              continue;
            }
            const evictedEntry = evictedItems.get(key);
            if (
              evictedEntry !== undefined &&
              !hydrated.unverifiedReread &&
              isEvictedSettledReplay(hydrated.item, key, {
                evictedItems,
                prunedThroughPosition,
                sinceTs: this.options.sinceTs,
                effectiveThreadId: eff.value,
                pageThreadId,
                trackTimestampState: true,
              })
            ) {
              clearDeferredPendingState(key, item.position);
              continue;
            }
            const hydratedIncomingTs = parseItemTimestamp(hydrated.item);
            const hydratedTsNewer =
              existingCompleted?.timestamp !== undefined &&
              hydratedIncomingTs !== undefined &&
              compareItemTimestamps(hydratedIncomingTs, existingCompleted.timestamp) > 0;
            const indeterminateVsCompleted =
              !hydrated.unverifiedReread &&
              existingCompleted !== undefined &&
              !hydratedTsNewer &&
              hydratedMutable
                ? classifyTruncatedSnapshotOfCompleted(existingCompleted, hydrated.item)
                : undefined;
            if (indeterminateVsCompleted === "match") {
              hydrations.delete(key);
              hydratedFingerprints.delete(key);
              cappedHydrationFingerprints.delete(key);
              mutablePositions.delete(key);
              runningTimestamps.delete(key);
              observeOverflowItem(overflowTracker, key, item.position);
              continue;
            }
            const deferUnverifiedPartial =
              indeterminateVsCompleted === "indeterminate" ||
              (hydratedMutable &&
                (evictedEntry?.preShare === true ||
                  retainedAfterHydration !== undefined ||
                  existingCompleted?.preShare === true));
            if (effectiveBaseItem !== item) {
              const rereadPreShareFingerprint = computePreShareBaseFingerprint(
                effectiveBaseItem,
                eff.value,
              );
              isSuppressedPreShare =
                existingPreShare?.baseFingerprint === rereadPreShareFingerprint ||
                matchesSuppressedPreShareInlineExpansion(existingPreShare, effectiveBaseItem, eff.value);
              if (!isSuppressedPreShare) {
                suppressedPreShare.delete(key);
                if (
                  options?.suppressPreShare &&
                  isPreShareInitialItem(effectiveBaseItem, options.sinceTs)
                ) {
                  isSuppressedPreShare = true;
                  recordPreShareObservation(effectiveBaseItem);
                }
              }
            }
            const hydrationFullyCompleted =
              hydratedFingerprints.get(key) === effectiveBaseFingerprint;
            const hydrationCapped =
              cappedHydrationFingerprints.get(key) === effectiveBaseFingerprint ||
              hydrated.terminallyTruncated === true;
            if (hydrated.skipDelta || deferUnverifiedPartial) {
              skipDeltaIndices.add(outIdx);
              if (isSuppressedPreShare) {
                suppressedOnThisPage.add(key);
                if (hydrationFullyCompleted) {
                  suppressedPreShare.delete(key);
                } else {
                  suppressedPreShare.delete(key);
                  suppressedPreShare.set(key, createPreShareSuppression(effectiveBaseItem, eff.value));
                }
              } else {
                suppressedOnThisPage.delete(key);
              }
            } else if (isSuppressedPreShare) {
              suppressedOnThisPage.add(key);
              if (
                hydrationFullyCompleted ||
                (!hydrationCapped && !isRunningItem(hydrated.item) && hydrated.item.textTruncated !== true)
              ) {
                // Hydration fully completed (not capped), or reread base is already complete
                // inline; fingerprint/baseline now suppress future polls.
                suppressedPreShare.delete(key);
              } else {
                // Hydration spans another poll, hit the 2 MiB cap, or reread base is running;
                // retain suppression so finishing or arriving inline later never emits pre-share
                // history.
                suppressedPreShare.delete(key);
                suppressedPreShare.set(key, createPreShareSuppression(effectiveBaseItem, eff.value));
              }
            } else {
              suppressedOnThisPage.delete(key);
            }
            if (
              hydrations.has(key) ||
              hydratedFingerprints.has(key) ||
              cappedHydrationFingerprints.has(key) ||
              suppressedPreShare.has(key)
            ) {
              positions.delete(key);
              positions.set(key, effectiveBaseItem.position);
            }
            pagePositions.set(key, effectiveBaseItem.position);
            validRawItems.push(item);
            if (!deferUnverifiedPartial) {
              if (!isSuppressedPreShare && !hydrated.skipDelta) {
                retainFromActiveIfPreShare(key, existingPreShare);
                retainFromEvictedIfPreShare(key);
              }
              evictedItems.delete(key);
              if (!hydrated.skipDelta || hydratedMutable) {
                recordAcceptedItemRevision(key, hydrated.item, runningTimestamps, completedItems, {
                  requireNextTextOffset: true,
                  extraPriorTs: parseItemTimestamp(item),
                  preShare: isSuppressedPreShare,
                  capped: hydrationCapped,
                });
              }
            }
            items.push(hydrated.item);
          }
        } else {
          hydrations.delete(key);
          hydratedFingerprints.delete(key);
          cappedHydrationFingerprints.delete(key);
          const existingPreShare = suppressedPreShare.get(key);
          let completedPreShare = false;
          if (matchesSuppressedPreShareInlineExpansion(existingPreShare, item, eff.value)) {
            completedPreShare = true;
            suppressedOnThisPage.add(key);
            if (item.textTruncated === true) {
              suppressedPreShare.delete(key);
              suppressedPreShare.set(key, createPreShareSuppression(item, eff.value));
              positions.delete(key);
              positions.set(key, item.position);
            } else {
              // Completed inline expansion of the suppressed pre-share revision: baseline records
              // the full pre-share revision below without emitting, so future genuine edits emit.
              suppressedPreShare.delete(key);
            }
          } else {
            const matchedExactPreShare =
              existingPreShare !== undefined &&
              existingPreShare.baseFingerprint === computePreShareBaseFingerprint(item, eff.value);
            suppressedPreShare.delete(key);
            if (options?.suppressPreShare && isPreShareInitialItem(item, options.sinceTs)) {
              completedPreShare = true;
              recordPreShareObservation(item);
              suppressedOnThisPage.add(key);
              if (isHydratableItemType(item.type) && item.textTruncated === true) {
                suppressedPreShare.delete(key);
                suppressedPreShare.set(key, createPreShareSuppression(item, eff.value));
                positions.delete(key);
                positions.set(key, item.position);
              }
            } else {
              completedPreShare = matchedExactPreShare;
              suppressedOnThisPage.delete(key);
            }
          }
          let unchangedActivePreShare = false;
          const activeCompleted = completedItems.get(key);
          if (!completedPreShare && activeCompleted?.preShare === true) {
            if (isTextOnlyItemType(item.type)) {
              const txt = typeof item.text === "string" ? item.text : "";
              unchangedActivePreShare =
                !activeCompleted.capped &&
                activeCompleted.itemType === item.type &&
                txt.length === activeCompleted.textLength &&
                hashText(txt) === activeCompleted.textHash;
            } else {
              const activeRev = baseline.get(key);
              const computedRev =
                activeRev !== undefined
                  ? computeItemContentRevision(item, eff.value, pageThreadId, 0, false, true)?.revision
                  : undefined;
              unchangedActivePreShare =
                activeCompleted.itemType === item.type &&
                activeRev !== undefined &&
                computedRev === activeRev;
            }
          }
          if (!completedPreShare && !unchangedActivePreShare) {
            retainFromActiveIfPreShare(key, existingPreShare);
            retainFromEvictedIfPreShare(key);
          }
          const terminallyTruncated = isTextOnlyItemType(item.type) && item.textTruncated === true;
          const emittedItem = terminallyTruncated
            ? markResolvedTruncatedOmission({ ...item, text: TRUNCATED_TEXT_OMISSION_MARKER, nextTextOffset: null })
            : item;
          validRawItems.push(item);
          evictedItems.delete(key);
          recordAcceptedItemRevision(key, emittedItem, runningTimestamps, completedItems, {
            requireNextTextOffset: true,
            preShare: completedPreShare,
            unchangedRevision: unchangedActivePreShare,
            capped: terminallyTruncated,
          });
          items.push(emittedItem);
        }
      }
      applyPageMutableItems(
        mutablePositions,
        items,
        overflowTracker,
        pageThreadId,
        undefined,
        validRawItems,
        { requireNextTextOffset: true },
        runningTimestamps,
        completedItems,
      );
      for (const [k, settledPos] of suppressedCompletedPosOnPage) {
        const pinnedPos = mutablePositions.get(k);
        if (pinnedPos !== undefined && pinnedPos <= settledPos) {
          mutablePositions.delete(k);
          runningTimestamps.delete(k);
          if (!baseline.has(k)) {
            positions.delete(k);
          }
        }
      }
      for (const [id, pos] of mutablePositions) {
        positions.delete(id);
        positions.set(id, pos);
      }
      const delta = collectPageDelta(
        { ...page, items },
        baseline,
        afterPosition,
        pageThreadId,
        options?.timestampOptions ?? pageNow,
        skipDeltaIndices.size > 0 ? skipDeltaIndices : undefined,
        false,
        true,
      );
      highWaterMark = Math.max(highWaterMark, delta.highWaterMark);
      for (const { key, event, revision } of delta.entries) {
        if (!suppressedOnThisPage.has(key)) {
          updates.set(key, { event, revision });
        }
        baseline.delete(key);
        baseline.set(key, revision);
        const pos = pagePositions.get(key);
        if (pos !== undefined) {
          positions.delete(key);
          positions.set(key, pos);
        }
      }

      if (!page.hasMore) {
        const overflow = finalizeOverflowPoll(mutablePositions, overflowTracker);
        for (const key of runningTimestamps.keys()) {
          if (!mutablePositions.has(key) && !(overflow.unresolvedItems?.has(key) ?? false)) {
            runningTimestamps.delete(key);
          }
        }
        let firstMutablePosition = overflow.unresolvedFloor ?? Infinity;
        for (const pos of mutablePositions.values()) {
          firstMutablePosition = Math.min(firstMutablePosition, pos);
        }
        const nextAfterPosition = Math.min(highWaterMark, firstMutablePosition - 1);
        // Prune oldest settled entries only when tracked metadata exceeds MAX_REPLAY_WINDOW_REVISIONS,
        // while releasing in-flight hydration buffers for settled items immediately.
        applyPruneResult(
          pruneSettledReplayEntries(
            baseline,
            positions,
            mutablePositions,
            nextAfterPosition,
            hydrations,
            hydratedFingerprints,
            cappedHydrationFingerprints,
            suppressedPreShare,
            overflow.unresolvedItems,
            undefined,
            completedItems,
            evictedItems,
            retainedPreShareDigests,
          ),
        );
        // Never evict entries still inside the active replay window; fail closed instead of
        // risking silent re-emission of unchanged history on subsequent polls.
        if (
          baseline.size > MAX_REPLAY_WINDOW_REVISIONS ||
          positions.size > MAX_REPLAY_WINDOW_REVISIONS ||
          completedItems.size > MAX_REPLAY_WINDOW_REVISIONS
        ) {
          throw new T3ReplayCapacityError(REPLAY_WINDOW_CAPACITY_ERROR);
        }
        return {
          cursor: {
            afterPosition: nextAfterPosition,
            baseline,
            positions,
            mutablePositions,
            ...(runningTimestamps.size > 0 ? { runningTimestamps } : {}),
            ...(completedItems.size > 0 ? { completedItems } : {}),
            ...(evictedItems.size > 0 ? { evictedItems } : {}),
            ...(retainedPreShareDigests.size > 0 ? { retainedPreShareDigests } : {}),
            ...(hydrations.size > 0 ? { hydrations } : {}),
            ...(hydratedFingerprints.size > 0 ? { hydratedFingerprints } : {}),
            ...(cappedHydrationFingerprints.size > 0 ? { cappedHydrationFingerprints } : {}),
            ...(suppressedPreShare.size > 0 ? { suppressedPreShare } : {}),
            ...(prunedThroughPosition >= 0 ? { prunedThroughPosition } : {}),
            ...(prunedMaxTimestamp ? { prunedMaxTimestamp } : {}),
            ...(hasPrunedUndated ? { hasPrunedUndated: true } : {}),
            ...(preShareMaxTimestamp ? { preShareMaxTimestamp } : {}),
            ...(preShareMaxPosition >= 0 ? { preShareMaxPosition } : {}),
            ...(preShareEvicted ? { preShareEvicted: true } : {}),
            ...overflow,
          },
          updates,
        };
      }
      if (page.nextPosition === null || page.nextPosition <= afterPosition) {
        throw new Error("T3 thread pagination cursor did not advance");
      }
      afterPosition = page.nextPosition;

      if (
        baseline.size +
          completedItems.size +
          hydratedFingerprints.size +
          cappedHydrationFingerprints.size +
          suppressedPreShare.size >
          MAX_REPLAY_WINDOW_REVISIONS ||
        positions.size > MAX_REPLAY_WINDOW_REVISIONS
      ) {
        const currentFirstMutable = computeTrackerFirstMutable(mutablePositions, overflowTracker);
        const settledThrough = Math.min(afterPosition, currentFirstMutable - 1);
        applyPruneResult(
          pruneSettledReplayEntries(
            baseline,
            positions,
            mutablePositions,
            settledThrough,
            hydrations,
            hydratedFingerprints,
            cappedHydrationFingerprints,
            suppressedPreShare,
            undefined,
            overflowTracker,
            completedItems,
            evictedItems,
            retainedPreShareDigests,
          ),
        );
        if (
          baseline.size > MAX_REPLAY_WINDOW_REVISIONS ||
          positions.size > MAX_REPLAY_WINDOW_REVISIONS ||
          completedItems.size > MAX_REPLAY_WINDOW_REVISIONS
        ) {
          throw new T3ReplayCapacityError(REPLAY_WINDOW_CAPACITY_ERROR);
        }
      }
    }
  }

  async readHistory(_session: SessionDescriptor): Promise<RawAgentEvent[]> {
    const { cursor, updates } = await this.readDelta(undefined, undefined, {
      timestampOptions: { timestampPolicy: "history" },
    });
    this.historyCursor = cursor;
    return Array.from(updates.values(), ({ event }) => event);
  }

  async watch(
    _session: SessionDescriptor,
    onEvent: (event: RawAgentEvent) => void,
    onError?: (error: Error) => void,
  ): Promise<() => void> {
    const initialCursor = this.historyCursor;
    let resolveReady: (() => void) | undefined;
    let rejectReady: ((err: Error) => void) | undefined;
    const ready = new Promise<void>((resolve, reject) => {
      resolveReady = resolve;
      rejectReady = reject;
    });

    let settledInitial = Boolean(initialCursor);
    if (settledInitial) {
      resolveReady?.();
    }

    const bridge = new PollingSyncBridge<T3DeltaCursor | undefined>({
      initialCursor,
      pollIntervalMs: this.options.pollIntervalMs,
      maxTrackedIds: MAX_REPLAY_WINDOW_REVISIONS,
      fetchDelta: async (cursor, signal) => {
        try {
          const delta = await this.readDelta(
            cursor,
            signal,
            cursor
              ? undefined
              : {
                  suppressPreShare: true,
                  sinceTs: this.options.sinceTs,
                  timestampOptions: { timestampPolicy: "history" },
                },
          );
          let emittedEntries: Array<[string, { event: RawAgentEvent; revision: string }]>;
          if (cursor) {
            emittedEntries = Array.from(delta.updates.entries());
          } else if (this.options.sinceTs !== undefined) {
            emittedEntries = Array.from(delta.updates.entries()).filter(
              ([, { event }]) =>
                isValidDateTimestamp(event.ts) && event.ts >= this.options.sinceTs!,
            );
          } else {
            emittedEntries = [];
          }

          const events = emittedEntries.map(([, { event }]) => event);
          const revisionKeys =
            emittedEntries.length > 0
              ? Object.fromEntries(emittedEntries.map(([, { event, revision }]) => [event.id, revision]))
              : undefined;

          if (!settledInitial) {
            settledInitial = true;
            resolveReady?.();
          }
          return { events, nextCursor: delta.cursor, revisionKeys };
        } catch (err) {
          const error = err instanceof Error ? err : new Error(String(err));
          if (!settledInitial) {
            settledInitial = true;
            rejectReady?.(error);
          } else if (error instanceof T3ReplayCapacityError) {
            bridge.stop();
            try {
              onError?.(error);
            } catch {
              // Ignore error reporter failures after stopping on replay capacity exhaustion.
            }
          }
          throw error;
        }
      },
      onEvent,
      onError,
    });

    const stop = bridge.start();
    if (!initialCursor) {
      try {
        await ready;
      } catch (err) {
        stop();
        throw err;
      }
    }
    return stop;
  }
}
