import { readdirSync, statSync } from "node:fs";
import { basename, isAbsolute, join, sep } from "node:path";
import type { EventContext, RawAgentEvent, SubagentStatus } from "../core/model.ts";
import type { PublisherAdapter, SessionDescriptor } from "./types.ts";
import {
  canonicalizeWorkspaceRoot,
  checkRecordBatchContainment,
  verifyPathsWorkspaceContainment,
  WorkspaceDriftError,
} from "./drift-guard.ts";
import {
  DEFAULT_MAX_HISTORY_BYTES,
  DEFAULT_MAX_HISTORY_EVENTS,
  DEFAULT_MAX_HISTORY_LINES,
  HistoryLimitError,
  JsonlFileTailer,
  SourceLostError,
  streamPinnedJsonlPrefixForHandoff,
} from "./jsonl-tailer.ts";
import { sameStatId } from "./stat-id.ts";
import {
  parseRecordTimestamp,
  stampParsedTimestamp,
  type ParseLineOptions,
} from "./timestamp.ts";

export interface ClaudeAdapterOptions {
  /**
   * Directory containing Claude Code project folders (`<projectsDir>/<encoded-cwd>/<sessionId>.jsonl`)
   * OR a direct directory of `.jsonl` session files.
   * Deliberately optional/explicit so callers decide which path to share and tests stay isolated.
   */
  projectsDir?: string;
  /** Poll interval for JSONL tailer fallback (ms). */
  pollIntervalMs?: number;
  maxHistoryBytes?: number;
  maxHistoryLines?: number;
  maxHistoryEvents?: number;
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
  type?: string;
  role?: string;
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
  content?: string | ClaudeContentBlock[];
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
  extraPaths?: string[];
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
  if (!obj) {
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

function pickString(obj: Record<string, unknown> | undefined, keys: string[]): string | undefined {
  if (!obj) {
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

function buildToolSummary(toolName: string, input: Record<string, unknown> | undefined): string {
  const filePath = pickString(input, ["file_path", "path", "notebook_path"]);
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

/**
 * Stateful parser for Claude Code JSONL session records.
 * Converts Claude Code messages, tool calls, file edits, and Task/Agent subagents
 * into harness-independent `RawAgentEvent` objects.
 */
export class ClaudeSessionParser {
  private readonly pendingSubagents = new Map<string, PendingSubagentCall>();
  private readonly pendingTools = new Map<
    string,
    {
      toolName: string;
      filePath?: string;
      command?: string;
      summary: string;
      extraPaths?: string[];
    }
  >();
  private lineSeq = 0;

  parseLine(rawLine: string, fallbackOrOptions?: number | ParseLineOptions): RawAgentEvent[] {
    let parsed: ClaudeRawLine;
    try {
      parsed = JSON.parse(rawLine) as ClaudeRawLine;
    } catch {
      return [];
    }
    if (!parsed || typeof parsed !== "object") {
      return [];
    }

    const parsedTs = parseRecordTimestamp(parsed.timestamp, fallbackOrOptions);
    return stampParsedTimestamp(this.parseRecord(parsed, parsedTs.ts), parsedTs);
  }

  private parseRecord(parsed: ClaudeRawLine, ts: number): RawAgentEvent[] {
    this.lineSeq += 1;
    const baseId = parsed.uuid ?? `claude-${this.lineSeq}`;
    const { repoPath, extraPaths } = extractClaudeWorkspacePaths(
      parsed as Record<string, unknown>,
    );
    const makeContext = (additionalExtraPaths?: readonly string[]): EventContext => {
      const mergedExtra: string[] = extraPaths ? [...extraPaths] : [];
      if (additionalExtraPaths) {
        for (const p of additionalExtraPaths) {
          if (p !== repoPath && !mergedExtra.includes(p)) {
            mergedExtra.push(p);
          }
        }
      }
      return {
        repoPath,
        branch: parsed.gitBranch,
        ...(mergedExtra.length > 0 ? { extraPaths: mergedExtra } : {}),
      };
    };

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
      return events;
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
      return events;
    }

    // Sidechain records belong to a subagent track — collapse into subagent summary events
    if (parsed.isSidechain) {
      const childId = parsed.agentId ?? parsed.parentUuid ?? `sidechain-${this.lineSeq}`;
      const text = extractTextFromContent(parsed.message?.content);
      const touchedFiles: string[] = [];
      const sidechainExtraPaths: string[] = [];
      if (Array.isArray(parsed.message?.content)) {
        for (const block of parsed.message.content) {
          if (block?.type === "tool_use") {
            for (const rawPath of collectToolInputPaths(block.input)) {
              const resolved = resolveClaudeToolFilePath(rawPath, repoPath);
              if (resolved.filePath && !touchedFiles.includes(resolved.filePath)) {
                touchedFiles.push(resolved.filePath);
              }
              if (
                resolved.composedRelativePath &&
                !sidechainExtraPaths.includes(resolved.composedRelativePath)
              ) {
                sidechainExtraPaths.push(resolved.composedRelativePath);
              }
            }
          }
        }
      }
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
        context: makeContext(sidechainExtraPaths),
      });
      return events;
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
        return events;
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
          } else if (block.type === "tool_result" && block.tool_use_id) {
            const resultText = extractToolResultText(block.content);
            const sub = this.pendingSubagents.get(block.tool_use_id);
            if (sub) {
              const status: SubagentStatus = block.is_error ? "failed" : "done";
              const shortSummary =
                resultText.length > 240 ? `${resultText.slice(0, 237)}...` : resultText;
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
                context: makeContext(sub.extraPaths),
              });
              this.pendingSubagents.delete(block.tool_use_id);
              continue;
            }

            const pendingTool = this.pendingTools.get(block.tool_use_id);
            if (pendingTool) {
              const isReadTool = pendingTool.toolName === "Read" || pendingTool.toolName === "read";
              events.push({
                id: `${baseId}:res:${blockIdx}`,
                ts,
                kind: "tool_call",
                toolName: pendingTool.toolName,
                summary: `${pendingTool.summary} (${block.is_error ? "error" : "completed"})`,
                filePath: pendingTool.filePath,
                command: pendingTool.command,
                rawStdout: isReadTool ? undefined : resultText || undefined,
                rawFileContent: isReadTool ? resultText || undefined : undefined,
                context: makeContext(pendingTool.extraPaths),
              });
              this.pendingTools.delete(block.tool_use_id);
            }
          }
        }
      }
      return events;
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
        return events;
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
          } else if (block.type === "tool_use" && block.name) {
            const toolName = block.name;
            const input = block.input;
            const toolUseId = block.id ?? `${baseId}:tool:${blockIdx}`;

            if (SUBAGENT_TOOLS.has(toolName)) {
              // Strip reminders BEFORE truncating so a cut can never leave a half-open reminder.
              const title =
                pickScrubbedString(input, ["description", "role", "subagent_type", "prompt"]) ??
                "Subagent task";
              const shortTitle = title.length > 80 ? `${title.slice(0, 77)}...` : title;
              const subExtraPaths = collectToolInputPaths(input).map((p) =>
                anchorRelativePath(p, repoPath),
              );
              this.pendingSubagents.set(toolUseId, {
                parentEventId: baseId,
                childId: toolUseId,
                title: shortTitle,
                ...(subExtraPaths.length > 0 ? { extraPaths: subExtraPaths } : {}),
              });
              events.push({
                id: `${baseId}:substart:${blockIdx}`,
                ts,
                kind: "subagent_event",
                parentEventId: baseId,
                childId: toolUseId,
                title: shortTitle,
                status: "running",
                rawToolLog: pickScrubbedString(input, ["prompt"]),
                context: makeContext(subExtraPaths),
              });
              continue;
            }

            const rawFilePath = pickString(input, ["file_path", "path", "notebook_path"]);
            const resolvedPrimary = resolveClaudeToolFilePath(rawFilePath, repoPath);
            const filePath = resolvedPrimary.filePath;
            const toolExtraPaths: string[] = [];
            if (resolvedPrimary.composedRelativePath) {
              toolExtraPaths.push(resolvedPrimary.composedRelativePath);
            }
            for (const rawPath of collectToolInputPaths(input)) {
              if (rawPath === rawFilePath) continue;
              const anchored = anchorRelativePath(rawPath, repoPath);
              if (anchored !== filePath && !toolExtraPaths.includes(anchored)) {
                toolExtraPaths.push(anchored);
              }
            }
            const command = pickString(input, ["command", "cmd"]);
            const summary = buildToolSummary(toolName, input);

            if (FILE_MODIFY_TOOLS.has(toolName) && filePath) {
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
                rawFileContent: newContent,
                context: makeContext(toolExtraPaths),
              });
            } else {
              this.pendingTools.set(toolUseId, {
                toolName,
                filePath,
                command,
                summary,
                ...(toolExtraPaths.length > 0 ? { extraPaths: toolExtraPaths } : {}),
              });
              events.push({
                id: `${baseId}:tool:${blockIdx}`,
                ts,
                kind: "tool_call",
                toolName,
                summary,
                filePath,
                command,
                context: makeContext(toolExtraPaths),
              });
            }
          }
        }
      }
    }

    return events;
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

export class ClaudeCodeAdapter implements PublisherAdapter {
  readonly kind = "claude" as const;
  private readonly projectsDir?: string;
  private readonly pollIntervalMs: number;
  private readonly maxHistoryBytes: number;
  private readonly maxHistoryLines: number;
  private readonly maxHistoryEvents: number;
  private readonly historyHandoffs = new WeakMap<
    SessionDescriptor,
    {
      sourceLocation: string;
      offset: number;
      dev: bigint;
      ino: bigint;
      prefixSha256: string;
      parser: ClaudeSessionParser;
      invalidated?: boolean;
    }
  >();

  constructor(options: ClaudeAdapterOptions = {}) {
    this.projectsDir = options.projectsDir;
    this.pollIntervalMs = options.pollIntervalMs ?? 300;
    this.maxHistoryBytes = options.maxHistoryBytes ?? DEFAULT_MAX_HISTORY_BYTES;
    this.maxHistoryLines = options.maxHistoryLines ?? DEFAULT_MAX_HISTORY_LINES;
    this.maxHistoryEvents = options.maxHistoryEvents ?? DEFAULT_MAX_HISTORY_EVENTS;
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
      let updatedAt = 0;
      try {
        updatedAt = statSync(filePath).mtimeMs;
      } catch {
        continue;
      }
      descriptors.push({
        kind: "claude",
        sessionId: basename(filePath, ".jsonl"),
        title: `Claude Code (${basename(filePath, ".jsonl")})`,
        updatedAt,
        sourceLocation: filePath,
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
    const { handoffOffset, prefixSha256, dev, ino } = streamPinnedJsonlPrefixForHandoff(
      session.sourceLocation,
      {
        pinnedDev: session.pinnedDev,
        pinnedIno: session.pinnedIno,
        maxFileBytes: this.maxHistoryBytes,
        maxLines: this.maxHistoryLines,
      },
      (trimmed) => {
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
        events.push(...recordEvents);
      },
    );
    this.historyHandoffs.set(session, {
      sourceLocation: session.sourceLocation,
      offset: handoffOffset,
      dev,
      ino,
      prefixSha256,
      parser,
    });
    return events;
  }

  async watch(
    session: SessionDescriptor,
    onEvent: (event: RawAgentEvent) => void,
    onError?: (error: Error) => void,
  ): Promise<() => void> {
    const pendingHandoff = this.historyHandoffs.get(session);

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

    const handoff =
      session.startOffset === undefined &&
      pendingHandoff !== undefined &&
      pendingHandoff.sourceLocation === session.sourceLocation &&
      (session.pinnedDev === undefined || sameStatId(session.pinnedDev, pendingHandoff.dev)) &&
      (session.pinnedIno === undefined || sameStatId(session.pinnedIno, pendingHandoff.ino))
        ? pendingHandoff
        : undefined;

    if (handoff?.invalidated) {
      throw new SourceLostError(
        "History handoff was invalidated by a previous failed watch; re-read history before retrying",
      );
    }

    const parser = handoff?.parser ?? new ClaudeSessionParser();
    const tailer = new JsonlFileTailer(session.sourceLocation, {
      startFrom: "end",
      pollIntervalMs: this.pollIntervalMs,
      pinnedDev: session.pinnedDev ?? handoff?.dev,
      pinnedIno: session.pinnedIno ?? handoff?.ino,
      startOffset: session.startOffset ?? handoff?.offset,
      expectedPrefixSha256: handoff?.prefixSha256,
      verifyPrefixContinuity: true,
      continuityMode: handoff ? "full" : "anchor",
    });
    let stopped = false;
    let starting = true;
    let parserMutated = false;
    let startupError: Error | undefined;
    let stop: (() => void) | undefined;
    try {
      const fail = (error: Error) => {
        if (stopped) return;
        stopped = true;
        tailer.stop();
        if (starting) {
          startupError ??= error;
          return;
        }
        onError?.(error);
      };
      stop = tailer.start((line) => {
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
        parserMutated = true;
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
          onEvent(ev);
        }
      }, fail);
      starting = false;
      if (startupError) {
        throw startupError;
      }
      if (stopped) stop();
    } catch (err) {
      stopped = true;
      if (handoff && parserMutated) {
        handoff.invalidated = true;
      }
      if (stop) {
        stop();
      } else {
        tailer.stop();
      }
      throw err;
    }
    if (this.historyHandoffs.get(session) === pendingHandoff) {
      this.historyHandoffs.delete(session);
    }
    return () => {
      stopped = true;
      stop?.();
    };
  }
}
