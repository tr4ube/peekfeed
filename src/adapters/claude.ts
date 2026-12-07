import { resolveParseLineTimestampConfig, type ParseLineOptions } from "./timestamp.ts";
import { lstatSync, readdirSync, statSync } from "node:fs";
import { basename, isAbsolute, join, sep } from "node:path";
import type { EventContext, RawAgentEvent, SubagentStatus } from "../core/model.ts";
import {
  statDevBigInt,
  statInoBigInt,
  statMtimeMsNumber,
  statSizeNumber,
  toFsIdentityValue,
} from "./fs-identity.ts";
import type { PublisherAdapter, SessionDescriptor } from "./types.ts";
import {
  canonicalizeWorkspaceRoot,
  checkRecordBatchContainment,
  verifyPathsWorkspaceContainment,
  WorkspaceDriftError,
} from "./drift-guard.ts";
import {
  computeByteFingerprint,
  computeHistoryObservedFingerprint,
  DEFAULT_MAX_HISTORY_BYTES,
  DEFAULT_MAX_HISTORY_EVENTS,
  DEFAULT_MAX_HISTORY_LINES,
  HistoryLimitError,
  JsonlFileTailer,
  normalizeFsPin,
  readPinnedFile,
  SourceLostError,
  streamPinnedJsonlPrefixForHandoff,
  type FileStatLike,
  type ObservedByteFingerprint,
  type PinnedFsOps,
  type StreamJsonlOptions,
} from "./jsonl-tailer.ts";

export interface ClaudeAdapterOptions {
  /**
   * Directory containing Claude Code project folders (`<projectsDir>/<encoded-cwd>/<sessionId>.jsonl`)
   * OR a direct directory of `.jsonl` session files.
   * Deliberately optional/explicit so callers decide which path to share and tests stay isolated.
   */
  projectsDir?: string;
  /** Poll interval for JSONL tailer fallback (ms). */
  pollIntervalMs?: number;
  /** Optional custom fd chunk reader for `readHistory()` (defaults to `fs.readSync`). */
  historyReadChunk?: StreamJsonlOptions["readChunk"];
  /** Optional custom `lstatSync` hook for `readHistory()` (defaults to `fs.lstatSync(path, { bigint: true })`). */
  historyLstatSync?: (path: string) => FileStatLike;
  /** Optional custom `fstatSync` hook for `readHistory()` (defaults to `fs.fstatSync(fd, { bigint: true })`). */
  historyFstatSync?: (fd: number) => FileStatLike;
  maxHistoryBytes?: number;
  maxHistoryLines?: number;
  maxHistoryEvents?: number;
  /** Test seam: invoked right before opening JsonlFileTailer during watch(). */
  beforeTailerStart?: () => void;
  /** Test seam: override synchronous filesystem calls. */
  fsOps?: PinnedFsOps;
}

interface ClaudeContentBlock {
  type?: string;
  text?: string;
  id?: string;
  name?: string;
  input?: Record<string, unknown>;
  tool_use_id?: string;
  content?: string | Array<{ type?: string; text?: string }>;
  is_error?: boolean;
}

interface ClaudeRawLine {
  role?: string;
  type?: string;
  uuid?: string;
  parentUuid?: string | null;
  sessionId?: string;
  timestamp?: string | number;
  cwd?: string;
  projectPath?: string;
  gitBranch?: string;
  isSidechain?: boolean;
  agentId?: string;
  summary?: string;
  message?: {
    role?: string;
    content?: string | ClaudeContentBlock[];
  };
}

const CLAUDE_TOOL_PATH_KEYS = ["file_path", "path", "notebook_path"] as const;

function anchorRelativePath(path: string, baseDir: string | undefined): string {
  if (isAbsolute(path) || !baseDir) return path;
  return `${baseDir}${baseDir.endsWith(sep) || baseDir.endsWith("/") ? "" : sep}${path}`;
}

/**
 * Anchor a relative tool path against an absolute working directory so the emitted
 * `filePath` is self-contained (and never double-prefixed by downstream containment checks).
 * When the working directory itself is relative, keep `filePath` unprefixed and return the
 * workspace-relative composed path separately for `extraPaths` / raw-line checking.
 */
function resolveClaudeToolFilePath(
  rawFilePath: string | undefined,
  baseDir: string | undefined,
): { filePath?: string; composedRelativePath?: string } {
  if (rawFilePath === undefined) return {};
  if (isAbsolute(rawFilePath) || !baseDir) {
    return { filePath: rawFilePath };
  }
  const composed = anchorRelativePath(rawFilePath, baseDir);
  if (isAbsolute(baseDir)) {
    return { filePath: composed };
  }
  return { filePath: rawFilePath, composedRelativePath: composed };
}

function collectToolInputPaths(input: Record<string, unknown> | undefined): string[] {
  if (!input) return [];
  const paths: string[] = [];
  for (const key of CLAUDE_TOOL_PATH_KEYS) {
    const val = input[key];
    if (typeof val === "string" && val.trim() && !paths.includes(val)) {
      paths.push(val);
    }
  }
  return paths;
}

function extractClaudeWorkspacePaths(parsed: Record<string, unknown>): {
  repoPath?: string;
  extraPaths?: string[];
  allPaths: string[];
} {
  const cwd = typeof parsed.cwd === "string" && parsed.cwd.trim() ? parsed.cwd : undefined;
  const projectPath =
    typeof parsed.projectPath === "string" && parsed.projectPath.trim()
      ? parsed.projectPath
      : undefined;
  const repoPath = cwd ?? projectPath;
  const extraPaths =
    cwd !== undefined && projectPath !== undefined && projectPath !== cwd
      ? [projectPath]
      : undefined;
  const allPaths: string[] = [];
  const addAll = (candidate: string | undefined) => {
    if (candidate !== undefined && !allPaths.includes(candidate)) {
      allPaths.push(candidate);
    }
  };
  addAll(cwd);
  if (projectPath !== cwd) addAll(projectPath);

  const message =
    parsed.message && typeof parsed.message === "object" && !Array.isArray(parsed.message)
      ? (parsed.message as Record<string, unknown>)
      : undefined;
  if (Array.isArray(message?.content)) {
    for (const block of message.content) {
      if (!block || typeof block !== "object" || Array.isArray(block)) continue;
      const rec = block as Record<string, unknown>;
      if (rec.type !== "tool_use") continue;
      const input =
        rec.input && typeof rec.input === "object" && !Array.isArray(rec.input)
          ? (rec.input as Record<string, unknown>)
          : undefined;
      for (const rawToolPath of collectToolInputPaths(input)) {
        addAll(anchorRelativePath(rawToolPath, repoPath));
      }
    }
  }
  return { repoPath, extraPaths, allPaths };
}

export function extractClaudeRawLineWorkspacePaths(rawLine: string): string[] {
  let parsed: unknown;
  try {
    parsed = JSON.parse(rawLine);
  } catch {
    return [];
  }
  if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
    return [];
  }
  return extractClaudeWorkspacePaths(parsed as Record<string, unknown>).allPaths;
}

interface PendingSubagentCall {
  parentEventId: string;
  childId: string;
  title: string;
  cwd?: string;
  extraPaths?: unknown[];
}

function asNonEmptyString(value: unknown): string | undefined {
  return typeof value === "string" && value.trim() !== "" ? value : undefined;
}

function asNonEmptyPathString(value: unknown): string | undefined {
  return typeof value === "string" && value.length > 0 ? value : undefined;
}

function anchorPathToCwd(filePath: string | undefined, cwd: string | undefined): string | undefined {
  if (filePath === undefined) {
    return undefined;
  }
  if (isAbsolute(filePath) || !cwd) {
    return filePath;
  }
  // Preserve intermediate symlinks and dot segments (`..`, `.`) so containment/drift checks canonicalize the real target.
  return `${cwd}${cwd.endsWith(sep) || cwd.endsWith("/") ? "" : sep}${filePath}`;
}

function mergeStartContext(
  base: EventContext,
  startCwd: string | undefined,
  anchoredPaths?: readonly unknown[],
): EventContext {
  let repoPath = base.repoPath;
  const extraPaths: unknown[] = base.extraPaths ? [...base.extraPaths] : [];
  const seenExtra = new Set<unknown>(extraPaths);
  let changed = false;

  if (startCwd !== undefined) {
    if (repoPath === undefined) {
      repoPath = startCwd;
      changed = true;
    } else {
      const isInvalidStartCwd = typeof startCwd !== "string" || startCwd.length === 0;
      if ((isInvalidStartCwd || repoPath !== startCwd) && !seenExtra.has(startCwd)) {
        seenExtra.add(startCwd);
        extraPaths.push(startCwd);
        changed = true;
      }
    }
  }

  if (anchoredPaths) {
    for (const path of anchoredPaths) {
      if (path === undefined) {
        continue;
      }
      // Preserve explicitly supplied malformed/empty path values (e.g. "", null, 0, false, objects)
      // so downstream containment, scope, and blocklist checks fail closed. Only deduplicate
      // against `repoPath` when `path` is absolute — a relative path matching a relative
      // `repoPath` (e.g. `cwd: "pkg"`, `file_path: "pkg"`) denotes `pkg/pkg`, not `pkg`.
      const isInvalid = typeof path !== "string" || path.length === 0;
      const duplicatesRepoPath = !isInvalid && isAbsolute(path) && path === repoPath;
      if (!duplicatesRepoPath && !seenExtra.has(path)) {
        seenExtra.add(path);
        extraPaths.push(path);
        changed = true;
      }
    }
  }

  if (!changed) {
    return base;
  }
  return {
    ...base,
    repoPath,
    ...(extraPaths.length > 0 ? { extraPaths: extraPaths as string[] } : {}),
  };
}

function mergeCompletionContext(
  base: EventContext,
  startCwd: string | undefined,
  filePath: string | undefined,
  anchoredPaths?: readonly unknown[],
): { context: EventContext; filePath: string | undefined } {
  const isRelativeStartCwd =
    typeof startCwd === "string" && startCwd.length > 0 && !isAbsolute(startCwd);

  // When the tool_use ran under a relative cwd (e.g. "pkg"), its relative paths were left
  // un-prefixed so the start event's `repoPath: "pkg"` only anchors them once. If the later
  // tool_result carries a DIFFERENT cwd (e.g. "other", "/ws/other", or malformed ""), keeping
  // the completion's `repoPath` would resolve those start-relative paths under the wrong dir.
  // Instead, anchor them once against `startCwd` (yielding workspace-relative "pkg/...") and
  // clear `repoPath` so drift-guard resolves `startCwd`, the completion cwd, and every anchored
  // path directly against the workspace root without double-prefixing.
  if (isRelativeStartCwd && base.repoPath !== undefined && base.repoPath !== startCwd) {
    const anchoredFilePath = filePath !== undefined ? anchorPathToCwd(filePath, startCwd) : undefined;
    const extraPaths: unknown[] = base.extraPaths ? [...base.extraPaths] : [];
    const seenExtra = new Set<unknown>(extraPaths);
    const addExtra = (val: unknown) => {
      if (val === undefined) return;
      if (!seenExtra.has(val)) {
        seenExtra.add(val);
        extraPaths.push(val);
      }
    };
    addExtra(base.repoPath);
    addExtra(startCwd);
    if (anchoredPaths) {
      for (const path of anchoredPaths) {
        addExtra(path);
      }
    }
    const { repoPath: _omitRepoPath, ...restBase } = base;
    return {
      context: {
        ...restBase,
        ...(extraPaths.length > 0 ? { extraPaths: extraPaths as string[] } : {}),
      },
      filePath: anchoredFilePath,
    };
  }

  // Similarly, if tool_use omitted cwd entirely and carried relative paths, a later tool_result
  // cwd must not shift those workspace-relative paths into a subdirectory.
  if (startCwd === undefined && base.repoPath !== undefined) {
    const hasRelativePath =
      (typeof filePath === "string" && filePath.length > 0 && !isAbsolute(filePath)) ||
      (anchoredPaths?.some((p) => typeof p === "string" && p.length > 0 && !isAbsolute(p)) ?? false);
    if (hasRelativePath) {
      const extraPaths: unknown[] = base.extraPaths ? [...base.extraPaths] : [];
      const seenExtra = new Set<unknown>(extraPaths);
      const addExtra = (val: unknown) => {
        if (val === undefined) return;
        if (!seenExtra.has(val)) {
          seenExtra.add(val);
          extraPaths.push(val);
        }
      };
      addExtra(base.repoPath);
      if (anchoredPaths) {
        for (const path of anchoredPaths) {
          addExtra(path);
        }
      }
      const { repoPath: _omitRepoPath, ...restBase } = base;
      return {
        context: {
          ...restBase,
          ...(extraPaths.length > 0 ? { extraPaths: extraPaths as string[] } : {}),
        },
        filePath,
      };
    }
  }

  return {
    context: mergeStartContext(base, startCwd, anchoredPaths),
    filePath,
  };
}

const FILE_MODIFY_TOOLS = new Set(["Edit", "MultiEdit", "Write", "NotebookEdit", "edit", "write"]);
const SUBAGENT_TOOLS = new Set(["Task", "Agent", "dispatch_agent", "invoke_subagent"]);

// Opening tag: case-insensitive, optional whitespace/attributes (`<system-reminder foo="x">`).
const REMINDER_OPEN = String.raw`<\s*system-reminder\b[^>]{0,512}>`;
const REMINDER_CLOSE = String.raw`<\s*\/\s*system-reminder\s*>`;
// Innermost closed block: content may not contain another opening tag, so nested blocks unwind
// from the inside out instead of leaking the tail of an outer block.
const REMINDER_INNERMOST_BLOCK = new RegExp(
  `${REMINDER_OPEN}(?:(?!<\\s*system-reminder\\b)[\\s\\S])*?${REMINDER_CLOSE}`,
  "gi",
);
// Anything from a dangling (unclosed or truncated mid-tag) opener to end of text.
const REMINDER_UNCLOSED_TAIL = /<\s*system-reminder\b[\s\S]*$/i;
const REMINDER_STRAY_CLOSE = new RegExp(REMINDER_CLOSE, "gi");

/**
 * Remove harness-injected `<system-reminder>` blocks (which can carry system prompts, memory, user
 * e-mail, git status, etc.) from transcript text before it ever reaches the sharing pipeline.
 * Also drops an unclosed trailing block (truncated record) so partial reminder content cannot leak.
 */
export function stripSystemReminders(text: string): string {
  if (typeof text !== "string" || text === "") {
    return "";
  }
  if (!/system-reminder/i.test(text)) {
    return text.trim();
  }
  let out = text;
  for (let guard = 0; guard < 64; guard += 1) {
    const next = out.replace(REMINDER_INNERMOST_BLOCK, "");
    if (next === out) break;
    out = next;
  }
  out = out.replace(REMINDER_UNCLOSED_TAIL, "").replace(REMINDER_STRAY_CLOSE, "");
  return out
    .replace(/[ \t]+$/gm, "")
    .replace(/\n{3,}/g, "\n\n")
    .trim();
}

// Any opening or closing tag, used by the stateful cross-block scrubber below.
const REMINDER_TAG = new RegExp(`${REMINDER_OPEN}|${REMINDER_CLOSE}`, "gi");
const REMINDER_CLOSE_ONLY = new RegExp(`^${REMINDER_CLOSE}$`, "i");
// Opening tag that never closed its `>` (truncated or over-long attributes) inside visible text.
const REMINDER_DANGLING_OPEN = /<\s*system-reminder\b/i;

/**
 * Stateful `<system-reminder>` scrubber for a sequence of text blocks belonging to one message.
 * Claude can split one reminder across adjacent `text` blocks (`<system-reminder>` in block N,
 * body + `</system-reminder>` in block N+1). Scrubbing each block independently would leak the body
 * of block N+1, so the open/nesting depth is carried from block to block. An unclosed reminder keeps
 * suppressing text in later blocks until its matching close tag (fail closed).
 */
export class SystemReminderScrubber {
  private depth = 0;

  get inReminder(): boolean {
    return this.depth > 0;
  }

  /** Returns the visible part of `text`, updating open-reminder state for the next block. */
  push(text: string): string {
    if (typeof text !== "string" || text === "") {
      return "";
    }
    if (this.depth === 0 && !/system-reminder/i.test(text)) {
      return text.trim();
    }
    let visible = "";
    let cursor = 0;
    const emit = (segment: string) => {
      if (this.depth > 0 || segment === "") return;
      const dangling = segment.search(REMINDER_DANGLING_OPEN);
      if (dangling === -1) {
        visible += segment;
        return;
      }
      // A malformed/truncated opener: keep what precedes it and treat the rest as reminder content.
      visible += segment.slice(0, dangling);
      this.depth += 1;
    };
    REMINDER_TAG.lastIndex = 0;
    for (let match = REMINDER_TAG.exec(text); match; match = REMINDER_TAG.exec(text)) {
      emit(text.slice(cursor, match.index));
      cursor = match.index + match[0].length;
      if (REMINDER_CLOSE_ONLY.test(match[0])) {
        this.depth = Math.max(0, this.depth - 1);
      } else {
        this.depth += 1;
      }
    }
    emit(text.slice(cursor));
    // Belt and braces: the regular single-block stripper is idempotent on already-clean text.
    return stripSystemReminders(visible);
  }
}

/** Scrub several text blocks of one message, carrying open-reminder state across them. */
export function stripSystemRemindersAcrossBlocks(texts: readonly string[]): string[] {
  const scrubber = new SystemReminderScrubber();
  return texts.map((text) => scrubber.push(text));
}

/** First non-empty value among `keys` after `<system-reminder>` stripping. */
function pickScrubbedString(obj: Record<string, unknown> | undefined, keys: string[]): string | undefined {
  if (!obj || typeof obj !== "object" || Array.isArray(obj)) {
    return undefined;
  }
  for (const key of keys) {
    const val = obj[key];
    if (typeof val === "string") {
      const cleaned = stripSystemReminders(val);
      if (cleaned) {
        return cleaned;
      }
    }
  }
  return undefined;
}

/** Maximum valid ECMAScript Date time value in milliseconds (±8.64e15). */
const MAX_VALID_DATE_MS = 8_640_000_000_000_000;

function parseTimestamp(
  value: unknown,
  hasTimestamp: boolean,
  fallback: number,
  preserveOmittedTimestamp = false,
): { ts: number; timestampOmitted?: true } {
  if (!hasTimestamp || value === undefined) {
    return preserveOmittedTimestamp ? { ts: Number.NaN, timestampOmitted: true } : { ts: fallback };
  }
  if (typeof value === "number" && Number.isFinite(value) && Math.abs(value) <= MAX_VALID_DATE_MS) {
    return { ts: value };
  }
  if (typeof value === "string") {
    const parsed = Date.parse(value);
    if (Number.isFinite(parsed) && Math.abs(parsed) <= MAX_VALID_DATE_MS) {
      return { ts: parsed };
    }
  }
  // Explicitly supplied malformed/unparseable/out-of-range timestamp: fail closed as NaN
  // instead of substituting parse/arrival time (which would bypass from_now cutoffs).
  return { ts: Number.NaN };
}

function extractTextFromContent(
  content: string | ClaudeContentBlock[] | undefined,
): string {
  if (typeof content === "string") {
    return stripSystemReminders(content);
  }
  if (!Array.isArray(content)) {
    return "";
  }
  return stripSystemRemindersAcrossBlocks(
    content
      .filter((b) => b && b.type === "text" && typeof b.text === "string")
      .map((b) => b.text!),
  )
    .filter(Boolean)
    .join("\n")
    .trim();
}

function extractToolResultText(
  content: string | Array<{ type?: string; text?: string }> | undefined,
): string {
  if (typeof content === "string") {
    return stripSystemReminders(content);
  }
  if (!Array.isArray(content)) {
    return "";
  }
  return stripSystemReminders(
    content
      .filter((item) => item && typeof item.text === "string")
      .map((item) => item.text!)
      .join("\n"),
  );
}

const CLAUDE_DIR_KEYS = ["cwd", "workdir", "working_directory"] as const;
const CLAUDE_FILE_KEYS = ["file_path", "path", "notebook_path"] as const;

function pickString(obj: Record<string, unknown> | undefined, keys: readonly string[]): string | undefined {
  if (!obj || typeof obj !== "object" || Array.isArray(obj)) {
    return undefined;
  }
  for (const key of keys) {
    const val = obj[key];
    if (typeof val === "string" && val.trim()) {
      return val;
    }
  }
  return undefined;
}

function collectPathValues(
  obj: Record<string, unknown> | undefined,
  keys: readonly string[],
): { valid: string[]; invalid: unknown[] } {
  if (!obj || typeof obj !== "object" || Array.isArray(obj)) {
    return { valid: [], invalid: [] };
  }
  const valid: string[] = [];
  const seenValid = new Set<string>();
  const invalid: unknown[] = [];
  for (const key of keys) {
    if (!Object.prototype.hasOwnProperty.call(obj, key)) {
      continue;
    }
    const val = obj[key];
    if (val === undefined) {
      continue;
    }
    // Preserve whitespace-only POSIX filenames and directories verbatim (e.g. " " or "  ").
    // Explicitly supplied empty or non-string path values are retained in `invalid` so
    // callers fail closed instead of treating the tool call as pathless.
    if (typeof val === "string" && val.length > 0) {
      if (!seenValid.has(val)) {
        seenValid.add(val);
        valid.push(val);
      }
    } else {
      invalid.push(val);
    }
  }
  return { valid, invalid };
}

function extractAnchoredInputPaths(
  input: unknown,
  recordCwd: string | undefined,
): {
  primaryFilePath?: string;
  anchoredFiles: string[];
  extraPaths: unknown[];
  hasInvalidPath: boolean;
} {
  if (input !== undefined && (input === null || typeof input !== "object" || Array.isArray(input))) {
    // A non-object tool input (e.g. null, array, primitive) cannot have verified path arguments.
    const invalidSentinel: unknown = typeof input === "string" && input.length > 0 ? "" : input;
    return {
      primaryFilePath: undefined,
      anchoredFiles: [],
      extraPaths: [invalidSentinel],
      hasInvalidPath: true,
    };
  }

  const inputObj = input as Record<string, unknown> | undefined;
  const dirValues = collectPathValues(inputObj, CLAUDE_DIR_KEYS);
  const fileValues = collectPathValues(inputObj, CLAUDE_FILE_KEYS);

  // Only anchor input paths against `recordCwd` when `recordCwd` is absolute. When `recordCwd`
  // is relative (e.g. "pkg"), the emitted event already carries `context.repoPath = "pkg"`, so
  // prefixing relative input paths here would cause `verifyEventWorkspaceContainment` to apply
  // `pkg` a second time (`workspace/pkg/pkg/...`).
  const absoluteRecordCwd = recordCwd !== undefined && isAbsolute(recordCwd) ? recordCwd : undefined;

  const anchoredDirs: string[] = [];
  const seenAnchoredDirs = new Set<string>();
  const wsAnchoredDirs: string[] = [];
  const seenWsAnchoredDirs = new Set<string>();
  for (const rawDir of dirValues.valid) {
    const anchoredDir = anchorPathToCwd(rawDir, absoluteRecordCwd);
    if (anchoredDir !== undefined && !seenAnchoredDirs.has(anchoredDir)) {
      seenAnchoredDirs.add(anchoredDir);
      anchoredDirs.push(anchoredDir);
    }
    const wsDir = anchorPathToCwd(rawDir, recordCwd);
    if (wsDir !== undefined && !seenWsAnchoredDirs.has(wsDir)) {
      seenWsAnchoredDirs.add(wsDir);
      wsAnchoredDirs.push(wsDir);
    }
  }

  const primaryBaseDir = anchoredDirs[0] ?? absoluteRecordCwd;
  const primaryWsBaseDir = wsAnchoredDirs[0] ?? recordCwd;
  const anchoredFiles: string[] = [];
  const seenAnchoredFiles = new Set<string>();
  const allWsAnchoredFiles: string[] = [];
  const seenAllWsAnchoredFiles = new Set<string>();
  let primaryFilePath: string | undefined;

  for (const rawFile of fileValues.valid) {
    const primaryAnchored = anchorPathToCwd(rawFile, primaryBaseDir) ?? rawFile;
    if (primaryFilePath === undefined) {
      primaryFilePath = primaryAnchored;
    }
    if (!seenAnchoredFiles.has(primaryAnchored)) {
      seenAnchoredFiles.add(primaryAnchored);
      anchoredFiles.push(primaryAnchored);
    }
    const primaryWsAnchored = anchorPathToCwd(rawFile, primaryWsBaseDir) ?? rawFile;
    if (!seenAllWsAnchoredFiles.has(primaryWsAnchored)) {
      seenAllWsAnchoredFiles.add(primaryWsAnchored);
      allWsAnchoredFiles.push(primaryWsAnchored);
    }
    if (!isAbsolute(rawFile)) {
      for (const baseDir of wsAnchoredDirs) {
        const altAnchored = anchorPathToCwd(rawFile, baseDir);
        if (altAnchored !== undefined && !seenAllWsAnchoredFiles.has(altAnchored)) {
          seenAllWsAnchoredFiles.add(altAnchored);
          allWsAnchoredFiles.push(altAnchored);
        }
      }
    }
  }

  const invalidValues = [...dirValues.invalid, ...fileValues.invalid];
  const hasInvalidPath = invalidValues.length > 0;

  const extraPaths: unknown[] = [];
  const seenExtra = new Set<unknown>();
  for (const p of [...wsAnchoredDirs, ...allWsAnchoredFiles, ...invalidValues]) {
    if (!seenExtra.has(p)) {
      seenExtra.add(p);
      extraPaths.push(p);
    }
  }

  return { primaryFilePath, anchoredFiles, extraPaths, hasInvalidPath };
}

function buildToolSummary(toolName: string, input: Record<string, unknown> | undefined): string {
  const filePath = collectPathValues(input, CLAUDE_FILE_KEYS).valid[0];
  const command = pickString(input, ["command", "cmd"]);
  const pattern = pickString(input, ["pattern", "query"]);
  const description = pickScrubbedString(input, ["description"]);

  if (description) {
    return `${toolName}: ${description}`;
  }
  if (filePath) {
    return `${toolName} ${filePath}`;
  }
  if (command) {
    const shortCmd = command.length > 80 ? `${command.slice(0, 77)}...` : command;
    return `${toolName}: ${shortCmd}`;
  }
  if (pattern) {
    return `${toolName} (${pattern})`;
  }
  return `${toolName} call`;
}

export const DEFAULT_MAX_PENDING_CLAUDE_ENTRIES = 4_096;

export interface ClaudeSessionParserOptions {
  /** Maximum number of unmatched pending tool_use entries retained (default 4096). */
  maxPendingTools?: number;
  /** Maximum number of unmatched pending Task/Agent subagent entries retained (default 4096). */
  maxPendingSubagents?: number;
}

export interface ClaudeSessionParserStats {
  pendingToolsSize: number;
  pendingSubagentsSize: number;
}

function normalizePendingCap(value: number | undefined, fallback: number): number {
  if (typeof value !== "number" || !Number.isFinite(value)) {
    return fallback;
  }
  return Math.max(0, Math.floor(value));
}

function setBoundedMapEntry<V>(
  map: Map<string, V>,
  key: string,
  value: V,
  maxSize: number,
  onEvict?: (evictedKey: string) => void,
): void {
  if (map.has(key)) {
    map.delete(key);
  }
  if (maxSize <= 0) {
    onEvict?.(key);
    return;
  }
  while (map.size >= maxSize) {
    const oldest = map.keys().next().value;
    if (oldest === undefined) break;
    map.delete(oldest);
    onEvict?.(oldest);
  }
  map.set(key, value);
}

/**
 * Stateful parser for Claude Code JSONL session records.
 * Converts Claude Code messages, tool calls, file edits, and Task/Agent subagents
 * into harness-independent `RawAgentEvent` objects.
 *
 * Pending tool and subagent maps are strictly bounded (LRU eviction) so long-lived sessions
 * with unmatched pre-cutoff or abandoned tool starts cannot exhaust memory; completions for
 * evicted entries fail closed by emitting no event (never exposing rawFileContent or bypassing
 * containment).
 */
export class ClaudeSessionParser {
  private readonly maxPendingTools: number;
  private readonly maxPendingSubagents: number;
  private readonly maxAmbiguousToolUseIds: number;
  private readonly pendingSubagents = new Map<string, PendingSubagentCall>();
  private readonly pendingTools = new Map<
    string,
    {
      toolName: string;
      filePath?: string;
      command?: string;
      summary: string;
      cwd?: string;
      extraPaths?: unknown[];
      hasInvalidPath?: boolean;
    }
  >();
  private readonly pendingFileModifyIds = new Set<string>();
  private readonly ambiguousToolUseIds = new Set<string>();
  private lineSeq = 0;

  constructor(options: ClaudeSessionParserOptions = {}) {
    this.maxPendingTools = normalizePendingCap(
      options.maxPendingTools,
      DEFAULT_MAX_PENDING_CLAUDE_ENTRIES,
    );
    this.maxPendingSubagents = normalizePendingCap(
      options.maxPendingSubagents,
      DEFAULT_MAX_PENDING_CLAUDE_ENTRIES,
    );
    this.maxAmbiguousToolUseIds = Math.max(
      DEFAULT_MAX_PENDING_CLAUDE_ENTRIES,
      this.maxPendingTools + this.maxPendingSubagents,
    );
  }

  clone(): ClaudeSessionParser {
    const copy = new ClaudeSessionParser({
      maxPendingTools: this.maxPendingTools,
      maxPendingSubagents: this.maxPendingSubagents,
    });
    copy.lineSeq = this.lineSeq;
    for (const [key, value] of this.pendingSubagents) {
      copy.pendingSubagents.set(key, { ...value });
    }
    for (const [key, value] of this.pendingTools) {
      copy.pendingTools.set(key, {
        ...value,
        ...(value.extraPaths ? { extraPaths: [...value.extraPaths] } : {}),
      });
    }
    for (const id of this.pendingFileModifyIds) {
      copy.pendingFileModifyIds.add(id);
    }
    for (const id of this.ambiguousToolUseIds) {
      copy.ambiguousToolUseIds.add(id);
    }
    return copy;
  }

  private markAmbiguousToolUseId(id: string): void {
    this.pendingTools.delete(id);
    this.pendingSubagents.delete(id);
    this.pendingFileModifyIds.delete(id);
    if (this.ambiguousToolUseIds.has(id)) {
      this.ambiguousToolUseIds.delete(id);
    }
    while (this.ambiguousToolUseIds.size >= this.maxAmbiguousToolUseIds) {
      const oldest = this.ambiguousToolUseIds.values().next().value;
      if (oldest === undefined) break;
      this.ambiguousToolUseIds.delete(oldest);
    }
    if (this.maxAmbiguousToolUseIds > 0) {
      this.ambiguousToolUseIds.add(id);
    }
  }

  private recordPendingFileModifyId(id: string): void {
    if (this.pendingFileModifyIds.has(id)) {
      this.pendingFileModifyIds.delete(id);
    }
    if (this.maxPendingTools <= 0) {
      this.markAmbiguousToolUseId(id);
      return;
    }
    while (this.pendingFileModifyIds.size >= this.maxPendingTools) {
      const oldest = this.pendingFileModifyIds.values().next().value;
      if (oldest === undefined) break;
      this.pendingFileModifyIds.delete(oldest);
      this.markAmbiguousToolUseId(oldest);
    }
    this.pendingFileModifyIds.add(id);
  }

  getStats(): ClaudeSessionParserStats {
    return {
      pendingToolsSize: this.pendingTools.size,
      pendingSubagentsSize: this.pendingSubagents.size,
    };
  }

  parseLine(
    rawLine: string,
    fallbackOrOptions?: number | ParseLineOptions,
    options: { preserveOmittedTimestamp?: boolean } = {},
  ): RawAgentEvent[] {
    let parsed: ClaudeRawLine;
    try {
      parsed = JSON.parse(rawLine) as ClaudeRawLine;
    } catch {
      return [];
    }
    if (!parsed || typeof parsed !== "object") {
      return [];
    }

    this.lineSeq += 1;
    const baseId = asNonEmptyString(parsed.uuid) ?? `claude-${this.lineSeq}`;
    const { fallbackTs, policy } = resolveParseLineTimestampConfig(fallbackOrOptions);
    const hasTimestamp = Object.prototype.hasOwnProperty.call(parsed, "timestamp");
    const { ts, timestampOmitted } = parseTimestamp(
      parsed.timestamp,
      hasTimestamp,
      fallbackTs,
      options.preserveOmittedTimestamp === true || policy === "history",
    );
    const finish = (list: RawAgentEvent[]): RawAgentEvent[] => {
      if (timestampOmitted) {
        for (const ev of list) {
          ev.tsOmitted = true;
        }
      }
      return list;
    };
    const rawCwd = Object.prototype.hasOwnProperty.call(parsed, "cwd") ? parsed.cwd : undefined;
    const rawProjectPath = Object.prototype.hasOwnProperty.call(parsed, "projectPath")
      ? (parsed as Record<string, unknown>).projectPath
      : undefined;
    const recordCwd = asNonEmptyPathString(rawCwd) ?? asNonEmptyPathString(rawProjectPath);
    const baseRepoPath = (rawCwd !== undefined ? rawCwd : rawProjectPath) as string | undefined;
    const baseExtraPaths: unknown[] =
      rawCwd !== undefined && rawProjectPath !== undefined && rawProjectPath !== rawCwd
        ? [rawProjectPath]
        : [];
    const context: EventContext = {
      // Preserve any explicitly supplied `cwd`/`projectPath` (including malformed non-strings or `""`)
      // so downstream workspace drift containment fails closed instead of treating it as absent.
      repoPath: baseRepoPath,
      branch: parsed.gitBranch,
      ...(baseExtraPaths.length > 0 ? { extraPaths: baseExtraPaths as string[] } : {}),
    };
    const makeContext = (): EventContext => context;

    const events: RawAgentEvent[] = [];

    // Enforce system/developer role classification BEFORE summary and sidechain conversion so
    // role-marked `summary` records cannot expose system/developer content as `goal_update`
    // (even under `activity_only`) and sidechain system/developer records can NEVER be wrapped
    // into a `subagent_event` whose `rawTranscript` would bypass Stage 1 system-message exclusion.
    const rawType = typeof parsed.type === "string" ? parsed.type.trim().toLowerCase() : "";
    const rawTopRole = typeof parsed.role === "string" ? parsed.role.trim().toLowerCase() : "";
    const rawMessageRole =
      typeof parsed.message?.role === "string" ? parsed.message.role.trim().toLowerCase() : "";
    if (
      rawType === "system" ||
      rawType === "developer" ||
      rawTopRole === "system" ||
      rawTopRole === "developer" ||
      rawMessageRole === "system" ||
      rawMessageRole === "developer"
    ) {
      const text = extractTextFromContent(
        parsed.message?.content ??
          parsed.content ??
          (typeof parsed.summary === "string" ? parsed.summary : undefined),
      );
      if (text) {
        events.push({
          id: `${baseId}:sys`,
          ts,
          kind: "message",
          role:
            rawType === "developer" || rawTopRole === "developer" || rawMessageRole === "developer"
              ? "developer"
              : "system",
          text,
          context: makeContext(),
        });
      }
      return finish(events);
    }

    if (parsed.type === "summary") {
      const goal = typeof parsed.summary === "string" ? stripSystemReminders(parsed.summary) : "";
      if (goal) {
        events.push({
          id: `${baseId}:goal`,
          ts,
          kind: "goal_update",
          goal,
          context: makeContext(),
        });
      }
      return finish(events);
    }

    // Sidechain records belong to a subagent track — collapse into subagent summary events
    if (parsed.isSidechain) {
      const childId = parsed.agentId ?? parsed.parentUuid ?? `sidechain-${this.lineSeq}`;
      const text = extractTextFromContent(parsed.message?.content);
      const sidechainCwd = recordCwd;
      const touchedFilesSet = new Set<string>();
      const sidechainExtraPathsSet = new Set<unknown>();
      if (Array.isArray(parsed.message?.content)) {
        for (const block of parsed.message.content) {
          if (block?.type === "tool_use") {
            const { anchoredFiles, extraPaths } = extractAnchoredInputPaths(block.input, sidechainCwd);
            for (const f of anchoredFiles) {
              touchedFilesSet.add(f);
            }
            for (const p of extraPaths) {
              sidechainExtraPathsSet.add(p);
            }
          }
        }
      }
      const touchedFiles = Array.from(touchedFilesSet);
      const sidechainExtraPaths = Array.from(sidechainExtraPathsSet);
      events.push({
        id: `${baseId}:sidechain`,
        ts,
        kind: "subagent_event",
        parentEventId: parsed.parentUuid ?? baseId,
        childId,
        title: `Subagent ${childId}`,
        status: "running",
        touchedFiles,
        rawTranscript: text || undefined,
        context: mergeStartContext(context, baseRepoPath, sidechainExtraPaths),
      });
      return finish(events);
    }

    if (parsed.type === "system") {
      const text = extractTextFromContent(parsed.message?.content);
      if (text) {
        events.push({
          id: `${baseId}:sys`,
          ts,
          kind: "message",
          role: "system",
          text,
          context: makeContext(),
        });
      }
      return finish(events);
    }

    const content = parsed.message?.content;

    if (parsed.type === "user") {
      if (typeof content === "string") {
        const text = stripSystemReminders(content);
        if (text) {
          events.push({
            id: `${baseId}:user`,
            ts,
            kind: "message",
            role: "user",
            text,
            context: makeContext(),
          });
        }
        return finish(events);
      }

      if (Array.isArray(content)) {
        // One scrubber per message so a reminder split across text blocks never leaks.
        const scrubber = new SystemReminderScrubber();
        let blockIdx = 0;
        for (const block of content) {
          blockIdx += 1;
          if (!block || typeof block !== "object") {
            continue;
          }
          if (block.type === "text") {
            const text = typeof block.text === "string" ? scrubber.push(block.text) : "";
            if (text) {
              events.push({
                id: `${baseId}:u${blockIdx}`,
                ts,
                kind: "message",
                role: "user",
                text,
                context: makeContext(),
              });
            }
          } else if (block.type === "tool_result") {
            const toolUseId = asNonEmptyString(block.tool_use_id);
            if (!toolUseId) {
              continue;
            }
            if (this.ambiguousToolUseIds.has(toolUseId)) {
              this.pendingSubagents.delete(toolUseId);
              this.pendingTools.delete(toolUseId);
              this.pendingFileModifyIds.delete(toolUseId);
              continue;
            }
            const sub = this.pendingSubagents.get(toolUseId);
            const pendingTool = this.pendingTools.get(toolUseId);
            const isPendingFileModify = this.pendingFileModifyIds.has(toolUseId);
            // Defense in depth: if an ID is simultaneously pending across conflicting kinds,
            // taint it and suppress its tool_result so raw tool output can never leak as a
            // guest-visible subagent summary.
            if ((sub && (pendingTool || isPendingFileModify)) || (pendingTool && isPendingFileModify)) {
              this.markAmbiguousToolUseId(toolUseId);
              continue;
            }
            if (isPendingFileModify) {
              this.pendingFileModifyIds.delete(toolUseId);
              continue;
            }
            const resultText = extractToolResultText(block.content);
            if (sub) {
              const status: SubagentStatus = block.is_error ? "failed" : "done";
              const shortSummary =
                resultText.length > 240 ? `${resultText.slice(0, 237)}...` : resultText;
              const { context: subDoneContext } = mergeCompletionContext(
                context,
                sub.cwd,
                undefined,
                sub.extraPaths,
              );
              events.push({
                id: `${baseId}:subdone:${blockIdx}`,
                ts,
                kind: "subagent_event",
                parentEventId: sub.parentEventId,
                childId: sub.childId,
                title: sub.title,
                status,
                summary: shortSummary || (block.is_error ? "Subagent failed" : "Subagent completed"),
                rawTranscript: resultText || undefined,
                context: subDoneContext,
              });
              this.pendingSubagents.delete(toolUseId);
              continue;
            }

            if (pendingTool) {
              const isReadTool = pendingTool.toolName === "Read" || pendingTool.toolName === "read";
              const { context: toolResultContext, filePath: resolvedFilePath } = mergeCompletionContext(
                context,
                pendingTool.cwd,
                pendingTool.filePath,
                pendingTool.extraPaths,
              );
              events.push({
                id: `${baseId}:res:${blockIdx}`,
                ts,
                kind: "tool_call",
                toolName: pendingTool.toolName,
                summary: `${pendingTool.summary} (${block.is_error ? "error" : "completed"})`,
                filePath: resolvedFilePath,
                command: pendingTool.command,
                rawStdout: isReadTool ? undefined : resultText || undefined,
                rawFileContent:
                  isReadTool && !pendingTool.hasInvalidPath && resolvedFilePath !== undefined
                    ? resultText || undefined
                    : undefined,
                context: toolResultContext,
              });
              this.pendingTools.delete(toolUseId);
            }
          }
        }
      }
      return finish(events);
    }

    if (parsed.type === "assistant") {
      if (typeof content === "string") {
        const text = stripSystemReminders(content);
        if (text) {
          events.push({
            id: `${baseId}:asst`,
            ts,
            kind: "message",
            role: "assistant",
            text,
            context: makeContext(),
          });
        }
        return finish(events);
      }

      if (Array.isArray(content)) {
        // One scrubber per message so a reminder split across text blocks never leaks.
        const scrubber = new SystemReminderScrubber();
        let blockIdx = 0;
        for (const block of content) {
          blockIdx += 1;
          if (!block || typeof block !== "object") {
            continue;
          }
          if (block.type === "text") {
            const text = typeof block.text === "string" ? scrubber.push(block.text) : "";
            if (text) {
              events.push({
                id: `${baseId}:a${blockIdx}`,
                ts,
                kind: "message",
                role: "assistant",
                text,
                context: makeContext(),
              });
            }
          } else if (block.type === "tool_use" && typeof block.name === "string" && block.name) {
            const toolName = block.name;
            const input = block.input;
            const validToolUseId = asNonEmptyString(block.id);
            const childId = validToolUseId ?? `${baseId}:tool:${blockIdx}`;

            const startCwd = recordCwd;
            const {
              primaryFilePath,
              extraPaths: inputExtraPaths,
              hasInvalidPath,
            } = extractAnchoredInputPaths(input, startCwd);

            if (SUBAGENT_TOOLS.has(toolName)) {
              // Strip reminders BEFORE truncating so a cut can never leave a half-open reminder.
              const title =
                pickScrubbedString(input, ["description", "role", "subagent_type", "prompt"]) ??
                "Subagent task";
              const shortTitle = title.length > 80 ? `${title.slice(0, 77)}...` : title;
              const subExtraPaths = inputExtraPaths;
              if (validToolUseId !== undefined) {
                if (
                  this.ambiguousToolUseIds.has(validToolUseId) ||
                  this.pendingTools.has(validToolUseId) ||
                  this.pendingFileModifyIds.has(validToolUseId)
                ) {
                  // Cross-kind collision with an outstanding tool call (or already-ambiguous ID):
                  // fail closed so a subsequent tool_result can never leak raw tool output as a
                  // guest-visible subagent summary.
                  this.markAmbiguousToolUseId(validToolUseId);
                } else {
                  setBoundedMapEntry(
                    this.pendingSubagents,
                    validToolUseId,
                    {
                      parentEventId: baseId,
                      childId: validToolUseId,
                      title: shortTitle,
                      cwd: baseRepoPath,
                      ...(subExtraPaths.length > 0 ? { extraPaths: subExtraPaths } : {}),
                    },
                    this.maxPendingSubagents,
                    (evictedId) => {
                      // Evicting (or zero-cap dropping) a subagent taints the ID across both maps
                      // so a late tool_result or colliding opposite-kind call fails closed.
                      this.markAmbiguousToolUseId(evictedId);
                    },
                  );
                }
              }
              events.push({
                id: `${baseId}:substart:${blockIdx}`,
                ts,
                kind: "subagent_event",
                parentEventId: baseId,
                childId,
                title: shortTitle,
                status: "running",
                rawToolLog: pickScrubbedString(input, ["prompt"]),
                context: mergeStartContext(context, baseRepoPath, subExtraPaths),
              });
              continue;
            }

            const filePath = primaryFilePath;
            const command = pickString(input, ["command", "cmd"]);
            const summary = buildToolSummary(toolName, input);
            const toolExtraPaths = inputExtraPaths;

            if (FILE_MODIFY_TOOLS.has(toolName) && filePath) {
              if (validToolUseId !== undefined) {
                if (
                  this.ambiguousToolUseIds.has(validToolUseId) ||
                  this.pendingSubagents.has(validToolUseId) ||
                  this.pendingTools.has(validToolUseId)
                ) {
                  this.markAmbiguousToolUseId(validToolUseId);
                } else {
                  this.recordPendingFileModifyId(validToolUseId);
                }
              }
              const newContent = pickString(input, ["content", "new_string"]);
              const changeType =
                toolName === "Write" || toolName === "write" ? "create" : "modify";
              events.push({
                id: `${baseId}:file:${blockIdx}`,
                ts,
                kind: "file_change",
                filePath,
                changeType,
                diffSummary: summary,
                rawFileContent: hasInvalidPath ? undefined : newContent,
                context: mergeStartContext(context, baseRepoPath, toolExtraPaths),
              });
            } else {
              if (validToolUseId !== undefined) {
                if (
                  this.ambiguousToolUseIds.has(validToolUseId) ||
                  this.pendingSubagents.has(validToolUseId) ||
                  this.pendingFileModifyIds.has(validToolUseId)
                ) {
                  // Cross-kind collision with an outstanding subagent (or file-modify tool /
                  // already-ambiguous ID): fail closed so the tool_result can never misroute
                  // into a subagent summary or leak raw file content.
                  this.markAmbiguousToolUseId(validToolUseId);
                } else {
                  setBoundedMapEntry(
                    this.pendingTools,
                    validToolUseId,
                    {
                      toolName,
                      filePath,
                      command,
                      summary,
                      cwd: baseRepoPath,
                      ...(toolExtraPaths.length > 0 ? { extraPaths: toolExtraPaths } : {}),
                      ...(hasInvalidPath ? { hasInvalidPath: true } : {}),
                    },
                    this.maxPendingTools,
                    (evictedId) => {
                      // Symmetric fail-closed guard: evicting (or zero-cap dropping) a pending tool
                      // taints the ID across both maps so its result cannot misroute into a subagent.
                      this.markAmbiguousToolUseId(evictedId);
                    },
                  );
                }
              }
              events.push({
                id: `${baseId}:tool:${blockIdx}`,
                ts,
                kind: "tool_call",
                toolName,
                summary,
                filePath,
                command,
                context: mergeStartContext(context, baseRepoPath, toolExtraPaths),
              });
            }
          }
        }
      }
    }

    return finish(events);
  }
}

function collectJsonlFiles(rootDir: string, maxDepth = 2): string[] {
  const results: string[] = [];
  const walk = (dir: string, depth: number) => {
    let entries: string[];
    try {
      entries = readdirSync(dir);
    } catch {
      return;
    }
    for (const entry of entries) {
      const full = join(dir, entry);
      let st;
      try {
        st = statSync(full);
      } catch {
        continue;
      }
      if (st.isDirectory() && depth < maxDepth) {
        walk(full, depth + 1);
      } else if (st.isFile() && entry.endsWith(".jsonl") && !entry.startsWith("agent-")) {
        results.push(full);
      }
    }
  };
  walk(rootDir, 0);
  return results;
}

interface ClaudeHistoryHandoff {
  sourceLocation: string;
  offset: number;
  observedByteLength: number;
  prefixSha256?: string;
  observedFingerprint?: ObservedByteFingerprint;
  checkpointInvalidated?: boolean;
  dev: bigint;
  ino: bigint;
  parser: ClaudeSessionParser;
  pendingEvents?: RawAgentEvent[];
  requestedStartOffset?: number;
}

export class ClaudeCodeAdapter implements PublisherAdapter {
  readonly kind = "claude" as const;
  private readonly projectsDir?: string;
  private readonly pollIntervalMs: number;
  private readonly historyReadChunk?: StreamJsonlOptions["readChunk"];
  private readonly historyLstatFn?: (path: string) => FileStatLike;
  private readonly historyFstatFn?: (fd: number) => FileStatLike;
  private readonly maxHistoryBytes: number;
  private readonly maxHistoryLines: number;
  private readonly maxHistoryEvents: number;
  private readonly beforeTailerStart?: () => void;
  private readonly fsOps?: PinnedFsOps;
  private readonly historyPins = new WeakMap<
    SessionDescriptor,
    {
      path: string;
      dev: bigint;
      ino: bigint;
      observedByteLength: number;
      observedFingerprint?: ObservedByteFingerprint;
    }
  >();
  private readonly historyHandoffs = new WeakMap<SessionDescriptor, ClaudeHistoryHandoff>();

  constructor(options: ClaudeAdapterOptions = {}) {
    this.projectsDir = options.projectsDir;
    this.pollIntervalMs = options.pollIntervalMs ?? 300;
    this.historyReadChunk = options.historyReadChunk;
    this.historyLstatFn = options.historyLstatSync;
    this.historyFstatFn = options.historyFstatSync;
    this.maxHistoryBytes = options.maxHistoryBytes ?? DEFAULT_MAX_HISTORY_BYTES;
    this.maxHistoryLines = options.maxHistoryLines ?? DEFAULT_MAX_HISTORY_LINES;
    this.maxHistoryEvents = options.maxHistoryEvents ?? DEFAULT_MAX_HISTORY_EVENTS;
    this.beforeTailerStart = options.beforeTailerStart;
    this.fsOps = options.fsOps;
  }

  static descriptorForFile(filePath: string, title?: string): SessionDescriptor {
    let updatedAt: number | undefined;
    try {
      updatedAt = statSync(filePath).mtimeMs;
    } catch {
      updatedAt = undefined;
    }
    const sessionId = basename(filePath, ".jsonl");
    return {
      kind: "claude",
      sessionId,
      title: title ?? `Claude Code (${sessionId})`,
      updatedAt,
      sourceLocation: filePath,
    };
  }

  async discoverSessions(): Promise<SessionDescriptor[]> {
    if (!this.projectsDir) {
      return [];
    }
    const files = collectJsonlFiles(this.projectsDir, 2);
    const descriptors: SessionDescriptor[] = [];

    for (const filePath of files) {
      let st;
      try {
        st = (this.fsOps?.lstatSync ?? lstatSync)(filePath, { bigint: true });
        if (!st.isFile()) {
          continue;
        }
      } catch {
        continue;
      }
      descriptors.push({
        kind: "claude",
        sessionId: basename(filePath, ".jsonl"),
        title: `Claude Code (${basename(filePath, ".jsonl")})`,
        updatedAt: statMtimeMsNumber(st),
        sourceLocation: filePath,
        pinnedDev: toFsIdentityValue(statDevBigInt(st)),
        pinnedIno: toFsIdentityValue(statInoBigInt(st)),
      });
    }

    return descriptors.sort((a, b) => (b.updatedAt ?? 0) - (a.updatedAt ?? 0));
  }

  async readHistory(session: SessionDescriptor): Promise<RawAgentEvent[]> {
    const canonicalWorkspaceRoot =
      session.workspaceRoot !== undefined
        ? (() => {
            try {
              return canonicalizeWorkspaceRoot(session.workspaceRoot);
            } catch {
              throw new SourceLostError("Selected workspace directory is no longer accessible");
            }
          })()
        : undefined;
    const parser = new ClaudeSessionParser();
    const events: RawAgentEvent[] = [];
    const consumeLine = (trimmed: string) => {
      if (canonicalWorkspaceRoot !== undefined) {
        const rawPaths = extractClaudeRawLineWorkspacePaths(trimmed);
        if (rawPaths.length > 0) {
          const rawCheck = verifyPathsWorkspaceContainment(rawPaths, canonicalWorkspaceRoot);
          if (!rawCheck.allowed) {
            throw new WorkspaceDriftError(rawCheck.offendingPath);
          }
        }
      }
      const recordEvents = parser.parseLine(trimmed, { timestampPolicy: "history" });
      if (recordEvents.length === 0) return;
      if (canonicalWorkspaceRoot !== undefined) {
        const check = checkRecordBatchContainment(recordEvents, canonicalWorkspaceRoot);
        if (!check.allowed) {
          throw new WorkspaceDriftError(check.offendingPath);
        }
      }
      if (events.length + recordEvents.length > this.maxHistoryEvents) {
        throw new HistoryLimitError(
          `Transcript history exceeds maximum event count of ${this.maxHistoryEvents}; share with --from-now instead`,
        );
      }
      for (const ev of recordEvents) {
        events.push(ev);
      }
    };

    if (this.fsOps) {
      const { raw, stat } = readPinnedFile(session.sourceLocation, {
        pinnedDev: session.pinnedDev,
        pinnedIno: session.pinnedIno,
        fsOps: this.fsOps,
      });
      if (raw.length > this.maxHistoryBytes) {
        throw new HistoryLimitError(
          `Transcript history exceeds maximum size of ${this.maxHistoryBytes} bytes; share with --from-now instead`,
        );
      }
      let linesSeen = 0;
      let cursor = 0;
      let nlIdx = raw.indexOf(0x0a, cursor);
      while (nlIdx !== -1) {
        linesSeen += 1;
        if (linesSeen > this.maxHistoryLines) {
          throw new HistoryLimitError(
            `Transcript history exceeds maximum line count of ${this.maxHistoryLines}; share with --from-now instead`,
          );
        }
        let lineEnd = nlIdx;
        if (lineEnd > cursor && raw[lineEnd - 1] === 0x0d) {
          lineEnd -= 1;
        }
        const trimmed = raw.subarray(cursor, lineEnd).toString("utf8").trim();
        if (trimmed) {
          consumeLine(trimmed);
        }
        cursor = nlIdx + 1;
        nlIdx = raw.indexOf(0x0a, cursor);
      }

      let handoffOffset = raw.length;
      if (cursor < raw.length) {
        linesSeen += 1;
        if (linesSeen > this.maxHistoryLines) {
          throw new HistoryLimitError(
            `Transcript history exceeds maximum line count of ${this.maxHistoryLines}; share with --from-now instead`,
          );
        }
        const trimmed = raw.subarray(cursor).toString("utf8").trim();
        if (trimmed) {
          let isValidJson = false;
          try {
            JSON.parse(trimmed);
            isValidJson = true;
          } catch {
            isValidJson = false;
          }
          if (isValidJson) {
            consumeLine(trimmed);
          } else {
            handoffOffset = cursor;
          }
        }
      }

      const observedByteLength = Math.max(statSizeNumber(stat), raw.length);
      const observedFingerprint = computeHistoryObservedFingerprint(raw, handoffOffset);
      const prefixSha256 =
        handoffOffset > 0 ? computeByteFingerprint(raw, 0, handoffOffset)?.sha256 : undefined;
      const statDev = statDevBigInt(stat);
      const statIno = statInoBigInt(stat);
      this.historyPins.set(session, {
        path: session.sourceLocation,
        dev: statDev,
        ino: statIno,
        observedByteLength,
        observedFingerprint,
      });
      this.historyHandoffs.set(session, {
        sourceLocation: session.sourceLocation,
        offset: handoffOffset,
        observedByteLength,
        prefixSha256,
        observedFingerprint,
        dev: statDev,
        ino: statIno,
        parser,
      });
      return events;
    }

    const { handoffOffset, prefixSha256, fullFileSha256, fileSize, minObservedSize, dev, ino } =
      streamPinnedJsonlPrefixForHandoff(
        session.sourceLocation,
        {
          pinnedDev: session.pinnedDev,
          pinnedIno: session.pinnedIno,
          maxFileBytes: this.maxHistoryBytes,
          maxLines: this.maxHistoryLines,
          readChunk: this.historyReadChunk,
          lstatSync: this.historyLstatFn,
          fstatSync: this.historyFstatFn,
        },
        consumeLine,
      );
    const observedByteLength = Math.max(fileSize, minObservedSize);
    const observedFingerprint =
      fileSize > 0
        ? { offset: 0, length: fileSize, sha256: fullFileSha256 }
        : undefined;
    this.historyPins.set(session, {
      path: session.sourceLocation,
      dev,
      ino,
      observedByteLength,
      observedFingerprint,
    });
    this.historyHandoffs.set(session, {
      sourceLocation: session.sourceLocation,
      offset: handoffOffset,
      observedByteLength,
      prefixSha256,
      observedFingerprint,
      dev,
      ino,
      parser,
    });
    return events;
  }

  async watch(
    session: SessionDescriptor,
    onEvent: (event: RawAgentEvent) => void,
    onError?: (error: Error) => void,
  ): Promise<() => void> {
    const canonicalWorkspaceRoot =
      session.workspaceRoot !== undefined
        ? (() => {
            try {
              return canonicalizeWorkspaceRoot(session.workspaceRoot);
            } catch {
              throw new SourceLostError("Selected workspace directory is no longer accessible");
            }
          })()
        : undefined;

    const requestedPinnedDev = normalizeFsPin(session.pinnedDev, "Source file device pin");
    const requestedPinnedIno = normalizeFsPin(session.pinnedIno, "Source file inode pin");
    const pendingHandoff = this.historyHandoffs.get(session);
    const historyPin = this.historyPins.get(session);
    const matchingHistoryPin = historyPin?.path === session.sourceLocation ? historyPin : undefined;
    const matchingPinHandoff =
      pendingHandoff !== undefined && pendingHandoff.sourceLocation === session.sourceLocation
        ? pendingHandoff
        : undefined;
    const pinnedDev = requestedPinnedDev ?? matchingHistoryPin?.dev;
    const pinnedIno = requestedPinnedIno ?? matchingHistoryPin?.ino;
    const strictPin = pinnedDev !== undefined || pinnedIno !== undefined;

    const samePathAndOffsetHandoff =
      matchingPinHandoff !== undefined &&
      matchingPinHandoff.requestedStartOffset === session.startOffset
        ? matchingPinHandoff
        : undefined;

    let currentDev = pinnedDev;
    let currentIno = pinnedIno;
    if (
      samePathAndOffsetHandoff !== undefined &&
      (currentDev === undefined || currentIno === undefined)
    ) {
      try {
        const st = (this.fsOps?.lstatSync ?? lstatSync)(session.sourceLocation, { bigint: true });
        if (!st.isSymbolicLink() && st.isFile()) {
          if (currentDev === undefined) currentDev = statDevBigInt(st);
          if (currentIno === undefined) currentIno = statInoBigInt(st);
        }
      } catch {
        // Leave undefined so the retry checkpoint will not match.
      }
    }

    const handoffMatches =
      samePathAndOffsetHandoff !== undefined &&
      currentDev !== undefined &&
      currentIno !== undefined &&
      currentDev === samePathAndOffsetHandoff.dev &&
      currentIno === samePathAndOffsetHandoff.ino;
    const handoff = handoffMatches ? samePathAndOffsetHandoff : undefined;
    if (samePathAndOffsetHandoff !== undefined && !handoffMatches) {
      const devChanged = currentDev !== samePathAndOffsetHandoff.dev;
      const inoChanged = currentIno !== samePathAndOffsetHandoff.ino;
      const devRefreshed =
        !devChanged || (requestedPinnedDev !== undefined && requestedPinnedDev === currentDev);
      const inoRefreshed =
        !inoChanged || (requestedPinnedIno !== undefined && requestedPinnedIno === currentIno);
      const callerRepinnedAway =
        currentDev !== undefined &&
        currentIno !== undefined &&
        (devChanged || inoChanged) &&
        devRefreshed &&
        inoRefreshed;
      if (!callerRepinnedAway) {
        throw new SourceLostError("Claude transcript identity changed before checkpoint resumption");
      }
      this.historyHandoffs.delete(session);
    } else if (pendingHandoff !== undefined && !handoffMatches) {
      this.historyHandoffs.delete(session);
    }
    if (handoff?.checkpointInvalidated) {
      throw new SourceLostError(
        "Claude transcript content changed before retry checkpoint was captured",
      );
    }

    const historyPinMatchesEffectivePin =
      matchingHistoryPin !== undefined &&
      pinnedDev === matchingHistoryPin.dev &&
      pinnedIno === matchingHistoryPin.ino;
    const observedByteLength =
      handoff !== undefined
        ? Math.max(
            handoff.observedByteLength,
            historyPinMatchesEffectivePin ? matchingHistoryPin.observedByteLength : 0,
          )
        : historyPinMatchesEffectivePin
          ? matchingHistoryPin.observedByteLength
          : undefined;
    const observedFingerprint =
      handoff !== undefined
        ? (handoff.observedFingerprint ??
            (historyPinMatchesEffectivePin ? matchingHistoryPin.observedFingerprint : undefined))
        : historyPinMatchesEffectivePin
          ? matchingHistoryPin.observedFingerprint
          : undefined;

    this.beforeTailerStart?.();

    const effectivePinnedDev = handoff !== undefined ? handoff.dev : pinnedDev;
    const effectivePinnedIno = handoff !== undefined ? handoff.ino : pinnedIno;
    const effectiveStrictPin =
      strictPin || effectivePinnedDev !== undefined || effectivePinnedIno !== undefined;
    const expectedPrefixSha256 =
      handoff?.prefixSha256 !== undefined
        ? handoff.prefixSha256
        : observedFingerprint &&
            observedFingerprint.offset === 0 &&
            observedFingerprint.length === (handoff !== undefined ? handoff.offset : session.startOffset)
          ? observedFingerprint.sha256
          : undefined;

    const tailer = new JsonlFileTailer(session.sourceLocation, {
      startFrom: "end",
      pollIntervalMs: this.pollIntervalMs,
      pinnedDev: effectivePinnedDev,
      pinnedIno: effectivePinnedIno,
      startOffset: handoff !== undefined ? handoff.offset : session.startOffset,
      expectedPrefixSha256,
      verifyPrefixContinuity: true,
      continuityMode: expectedPrefixSha256 !== undefined ? "full" : "anchor",
      ...(expectedPrefixSha256 === undefined ? { anchorVerifyBytes: 0 } : {}),
      observedByteLength,
      observedFingerprint,
      fsOps: this.fsOps,
    });
    if (
      handoff !== undefined &&
      (!tailer.isOpen ||
        tailer.openedDevBigInt !== handoff.dev ||
        tailer.openedInoBigInt !== handoff.ino)
    ) {
      tailer.stop();
      throw new SourceLostError("Claude transcript identity changed before checkpoint resumption");
    }
    const parser = handoff ? handoff.parser.clone() : new ClaudeSessionParser();
    let starting = true;
    let stopped = false;
    let startupError: Error | undefined;
    const initialEvents: RawAgentEvent[] = handoff?.pendingEvents ? [...handoff.pendingEvents] : [];
    const fail = (err: Error) => {
      if (stopped) return;
      if (starting && (effectiveStrictPin || err instanceof SourceLostError || err instanceof WorkspaceDriftError)) {
        stopped = true;
        tailer.stop();
        startupError ??= err;
        return;
      }
      if (err instanceof WorkspaceDriftError) {
        stopped = true;
        tailer.stop();
      }
      onError?.(err);
    };
    let stop: () => void;
    try {
      stop = tailer.start(
        (line) => {
          if (stopped) return;
          if (canonicalWorkspaceRoot !== undefined) {
            const rawPaths = extractClaudeRawLineWorkspacePaths(line);
            if (rawPaths.length > 0) {
              const rawCheck = verifyPathsWorkspaceContainment(rawPaths, canonicalWorkspaceRoot);
              if (!rawCheck.allowed) {
                fail(new WorkspaceDriftError(rawCheck.offendingPath));
                return;
              }
            }
          }
          const recordEvents = parser.parseLine(line);
          if (recordEvents.length === 0) return;
          if (canonicalWorkspaceRoot !== undefined) {
            const check = checkRecordBatchContainment(recordEvents, canonicalWorkspaceRoot);
            if (!check.allowed) {
              fail(new WorkspaceDriftError(check.offendingPath));
              return;
            }
          }
          for (const ev of recordEvents) {
            if (stopped) break;
            if (starting) {
              initialEvents.push(ev);
            } else {
              onEvent(ev);
            }
          }
        },
        fail,
      );
    } catch (err) {
      stopped = true;
      tailer.stop();
      throw err;
    }
    if (
      startupError ||
      stopped ||
      (effectiveStrictPin && !tailer.isOpen) ||
      (handoff !== undefined &&
        (!tailer.isOpen ||
          tailer.openedDevBigInt !== handoff.dev ||
          tailer.openedInoBigInt !== handoff.ino))
    ) {
      stopped = true;
      stop();
      throw startupError ?? new SourceLostError("Claude transcript failed to open during startup");
    }

    const drainedOffset = Math.max(0, tailer.byteOffset - tailer.pendingByteLength);
    const checkpointObservedByteLength = Math.max(
      observedByteLength ?? 0,
      tailer.observedByteLength,
    );
    const needsHistoryPinUpdate = historyPinMatchesEffectivePin && matchingHistoryPin !== undefined;
    const checkpointDev = tailer.openedDevBigInt ?? effectivePinnedDev;
    const checkpointIno = tailer.openedInoBigInt ?? effectivePinnedIno;
    const saveRetryCheckpoint = (fromIndex: number) => {
      if (checkpointDev === undefined || checkpointIno === undefined) {
        return;
      }
      const captured = tailer.captureCheckpointFingerprint();
      const observedLengthAtCheckpoint = Math.max(
        checkpointObservedByteLength,
        tailer.observedByteLength,
      );
      this.historyHandoffs.set(session, {
        sourceLocation: session.sourceLocation,
        offset: drainedOffset,
        observedByteLength: observedLengthAtCheckpoint,
        observedFingerprint: captured.fingerprint ?? observedFingerprint,
        ...(captured.verified ? {} : { checkpointInvalidated: true }),
        dev: checkpointDev,
        ino: checkpointIno,
        parser,
        pendingEvents: initialEvents.slice(fromIndex),
        requestedStartOffset: session.startOffset,
      });
    };

    // Consume BEFORE delivering synchronous startup events so re-entrant watch() inside onEvent
    // cannot replay the handoff; saveRetryCheckpoint restores the exact remaining checkpoint on throw.
    if (pendingHandoff !== undefined && this.historyHandoffs.get(session) === pendingHandoff) {
      this.historyHandoffs.delete(session);
    }

    for (let i = 0; i < initialEvents.length; i += 1) {
      if (stopped) {
        try {
          saveRetryCheckpoint(i);
        } finally {
          stop();
        }
        throw startupError ?? new SourceLostError("Claude transcript stopped during startup delivery");
      }
      const ev = initialEvents[i]!;
      if (canonicalWorkspaceRoot !== undefined) {
        const check = checkRecordBatchContainment([ev], canonicalWorkspaceRoot);
        if (!check.allowed) {
          stopped = true;
          stop();
          throw new WorkspaceDriftError(check.offendingPath);
        }
      }
      try {
        onEvent(ev);
      } catch (error) {
        stopped = true;
        try {
          saveRetryCheckpoint(i);
        } finally {
          stop();
        }
        throw error instanceof Error ? error : new Error(String(error));
      }
    }

    starting = false;
    if (needsHistoryPinUpdate) {
      this.historyPins.set(session, {
        ...matchingHistoryPin,
        observedByteLength: Math.max(checkpointObservedByteLength, tailer.observedByteLength),
        observedFingerprint: tailer.getTrailingFingerprint() ?? observedFingerprint,
      });
    }
    return () => {
      stopped = true;
      stop();
    };
  }
}
