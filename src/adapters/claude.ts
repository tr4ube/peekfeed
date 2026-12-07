import {
  closeSync,
  constants,
  fstatSync,
  lstatSync,
  openSync,
  readdirSync,
  statSync,
  type Stats,
} from "node:fs";
import { basename, isAbsolute, join, sep } from "node:path";
import type { EventContext, RawAgentEvent, SubagentStatus } from "../core/model.ts";
import type { PublisherAdapter, SessionDescriptor } from "./types.ts";
import {
  JsonlFileTailer,
  SourceLostError,
  streamCompleteJsonlLinesFromFd,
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
  /** Optional custom `lstatSync` hook for `readHistory()` (defaults to `fs.lstatSync`). */
  historyLstatSync?: (path: string) => Stats;
  /** Optional custom `fstatSync` hook for `readHistory()` (defaults to `fs.fstatSync`). */
  historyFstatSync?: (fd: number) => Stats;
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
  uuid?: string;
  parentUuid?: string | null;
  sessionId?: string;
  timestamp?: string | number;
  cwd?: string;
  gitBranch?: string;
  isSidechain?: boolean;
  agentId?: string;
  summary?: string;
  message?: {
    role?: string;
    content?: string | ClaudeContentBlock[];
  };
}

interface PendingSubagentCall {
  parentEventId: string;
  childId: string;
  title: string;
  cwd?: string;
  extraPaths?: string[];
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
  anchoredPaths?: readonly string[],
): EventContext {
  let repoPath = base.repoPath;
  const extraPaths = base.extraPaths ? [...base.extraPaths] : [];
  let changed = false;

  if (startCwd !== undefined) {
    if (repoPath === undefined) {
      repoPath = startCwd;
      changed = true;
    } else if (repoPath !== startCwd && !extraPaths.includes(startCwd)) {
      extraPaths.push(startCwd);
      changed = true;
    }
  }

  if (anchoredPaths) {
    for (const path of anchoredPaths) {
      if (path && path !== repoPath && !extraPaths.includes(path)) {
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
    ...(extraPaths.length > 0 ? { extraPaths } : {}),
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

function parseTimestamp(value: string | number | undefined, fallback: number): number {
  if (typeof value === "number" && Number.isFinite(value)) {
    return value;
  }
  if (typeof value === "string") {
    const parsed = Date.parse(value);
    if (Number.isFinite(parsed)) {
      return parsed;
    }
  }
  return fallback;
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

function pickAllStrings(obj: Record<string, unknown> | undefined, keys: readonly string[]): string[] {
  if (!obj) {
    return [];
  }
  const values: string[] = [];
  for (const key of keys) {
    const val = obj[key];
    // Preserve whitespace-only POSIX filenames and directories verbatim (e.g. " " or "  ").
    if (typeof val === "string" && val.length > 0 && !values.includes(val)) {
      values.push(val);
    }
  }
  return values;
}

function extractAnchoredInputPaths(
  input: Record<string, unknown> | undefined,
  recordCwd: string | undefined,
): {
  primaryFilePath?: string;
  anchoredFiles: string[];
  extraPaths: string[];
} {
  const anchoredDirs: string[] = [];
  for (const rawDir of pickAllStrings(input, CLAUDE_DIR_KEYS)) {
    const anchoredDir = anchorPathToCwd(rawDir, recordCwd);
    if (anchoredDir !== undefined && !anchoredDirs.includes(anchoredDir)) {
      anchoredDirs.push(anchoredDir);
    }
  }

  const primaryBaseDir = anchoredDirs[0] ?? recordCwd;
  const rawFiles = pickAllStrings(input, CLAUDE_FILE_KEYS);
  const anchoredFiles: string[] = [];
  const allAnchoredFiles: string[] = [];
  let primaryFilePath: string | undefined;

  for (const rawFile of rawFiles) {
    const primaryAnchored = anchorPathToCwd(rawFile, primaryBaseDir) ?? rawFile;
    if (primaryFilePath === undefined) {
      primaryFilePath = primaryAnchored;
    }
    if (!anchoredFiles.includes(primaryAnchored)) {
      anchoredFiles.push(primaryAnchored);
    }
    if (!allAnchoredFiles.includes(primaryAnchored)) {
      allAnchoredFiles.push(primaryAnchored);
    }
    if (!isAbsolute(rawFile)) {
      for (const baseDir of anchoredDirs) {
        const altAnchored = anchorPathToCwd(rawFile, baseDir);
        if (altAnchored !== undefined && !allAnchoredFiles.includes(altAnchored)) {
          allAnchoredFiles.push(altAnchored);
        }
      }
    }
  }

  const extraPaths: string[] = [];
  for (const p of [...anchoredDirs, ...allAnchoredFiles]) {
    if (!extraPaths.includes(p)) {
      extraPaths.push(p);
    }
  }

  return { primaryFilePath, anchoredFiles, extraPaths };
}

function buildToolSummary(toolName: string, input: Record<string, unknown> | undefined): string {
  const filePath = pickAllStrings(input, CLAUDE_FILE_KEYS)[0];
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
      cwd?: string;
      extraPaths?: string[];
    }
  >();
  private lineSeq = 0;

  parseLine(rawLine: string, fallbackTs = Date.now()): RawAgentEvent[] {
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
    const ts = parseTimestamp(parsed.timestamp, fallbackTs);
    const rawCwd = parsed.cwd;
    const recordCwd = asNonEmptyPathString(rawCwd);
    const context: EventContext = {
      // Preserve any explicitly supplied `cwd` (including malformed non-strings or `""`)
      // so downstream workspace drift containment fails closed instead of treating it as absent.
      repoPath: rawCwd,
      branch: parsed.gitBranch,
    };

    const events: RawAgentEvent[] = [];

    if (parsed.type === "summary") {
      const goal = typeof parsed.summary === "string" ? stripSystemReminders(parsed.summary) : "";
      if (goal) {
        events.push({
          id: `${baseId}:goal`,
          ts,
          kind: "goal_update",
          goal,
          context,
        });
      }
      return events;
    }

    // Sidechain records belong to a subagent track — collapse into subagent summary events
    if (parsed.isSidechain) {
      const childId = parsed.agentId ?? parsed.parentUuid ?? `sidechain-${this.lineSeq}`;
      const text = extractTextFromContent(parsed.message?.content);
      const sidechainCwd = recordCwd;
      const touchedFiles: string[] = [];
      const sidechainExtraPaths: string[] = [];
      if (Array.isArray(parsed.message?.content)) {
        for (const block of parsed.message.content) {
          if (block?.type === "tool_use") {
            const { anchoredFiles, extraPaths } = extractAnchoredInputPaths(block.input, sidechainCwd);
            for (const f of anchoredFiles) {
              if (!touchedFiles.includes(f)) {
                touchedFiles.push(f);
              }
            }
            for (const p of extraPaths) {
              if (!sidechainExtraPaths.includes(p)) {
                sidechainExtraPaths.push(p);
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
        context: mergeStartContext(context, rawCwd, sidechainExtraPaths),
      });
      return events;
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
          context,
        });
      }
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
            context,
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
                context,
              });
            }
          } else if (block.type === "tool_result") {
            const toolUseId = asNonEmptyString(block.tool_use_id);
            if (!toolUseId) {
              continue;
            }
            const resultText = extractToolResultText(block.content);
            const sub = this.pendingSubagents.get(toolUseId);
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
                context: mergeStartContext(context, sub.cwd, sub.extraPaths),
              });
              this.pendingSubagents.delete(toolUseId);
              continue;
            }

            const pendingTool = this.pendingTools.get(toolUseId);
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
                context: mergeStartContext(context, pendingTool.cwd, pendingTool.extraPaths),
              });
              this.pendingTools.delete(toolUseId);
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
            context,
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
                context,
              });
            }
          } else if (block.type === "tool_use" && typeof block.name === "string" && block.name) {
            const toolName = block.name;
            const input = block.input;
            const validToolUseId = asNonEmptyString(block.id);
            const childId = validToolUseId ?? `${baseId}:tool:${blockIdx}`;

            const startCwd = recordCwd;
            const { primaryFilePath, extraPaths: inputExtraPaths } = extractAnchoredInputPaths(
              input,
              startCwd,
            );

            if (SUBAGENT_TOOLS.has(toolName)) {
              // Strip reminders BEFORE truncating so a cut can never leave a half-open reminder.
              const title =
                pickScrubbedString(input, ["description", "role", "subagent_type", "prompt"]) ??
                "Subagent task";
              const shortTitle = title.length > 80 ? `${title.slice(0, 77)}...` : title;
              const subExtraPaths = inputExtraPaths;
              if (validToolUseId !== undefined) {
                this.pendingSubagents.set(validToolUseId, {
                  parentEventId: baseId,
                  childId: validToolUseId,
                  title: shortTitle,
                  cwd: rawCwd,
                  ...(subExtraPaths.length > 0 ? { extraPaths: subExtraPaths } : {}),
                });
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
                context: mergeStartContext(context, rawCwd, subExtraPaths),
              });
              continue;
            }

            const filePath = primaryFilePath;
            const command = pickString(input, ["command", "cmd"]);
            const summary = buildToolSummary(toolName, input);
            const toolExtraPaths = inputExtraPaths;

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
                context: mergeStartContext(context, rawCwd, toolExtraPaths),
              });
            } else {
              if (validToolUseId !== undefined) {
                this.pendingTools.set(validToolUseId, {
                  toolName,
                  filePath,
                  command,
                  summary,
                  cwd: rawCwd,
                  ...(toolExtraPaths.length > 0 ? { extraPaths: toolExtraPaths } : {}),
                });
              }
              events.push({
                id: `${baseId}:tool:${blockIdx}`,
                ts,
                kind: "tool_call",
                toolName,
                summary,
                filePath,
                command,
                context: mergeStartContext(context, rawCwd, toolExtraPaths),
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

interface ClaudeHistoryState {
  sourceLocation: string;
  offset: number;
  minObservedSize: number;
  dev: number;
  ino: number;
  parser: ClaudeSessionParser;
}

export class ClaudeCodeAdapter implements PublisherAdapter {
  readonly kind = "claude" as const;
  private readonly projectsDir?: string;
  private readonly pollIntervalMs: number;
  private readonly historyReadChunk?: StreamJsonlOptions["readChunk"];
  private readonly historyLstatFn: (path: string) => Stats;
  private readonly historyFstatFn: (fd: number) => Stats;
  private readonly historyStates = new WeakMap<SessionDescriptor, ClaudeHistoryState>();

  constructor(options: ClaudeAdapterOptions = {}) {
    this.projectsDir = options.projectsDir;
    this.pollIntervalMs = options.pollIntervalMs ?? 300;
    this.historyReadChunk = options.historyReadChunk;
    this.historyLstatFn = options.historyLstatSync ?? ((path) => lstatSync(path));
    this.historyFstatFn = options.historyFstatSync ?? ((fd) => fstatSync(fd));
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
    this.historyStates.delete(session);
    const pathStat = this.historyLstatFn(session.sourceLocation);
    if (pathStat.isSymbolicLink() || !pathStat.isFile()) {
      throw new SourceLostError(`Session source is a symlink or non-file: ${session.sourceLocation}`);
    }
    const fd = openSync(
      session.sourceLocation,
      constants.O_RDONLY | constants.O_NONBLOCK | (constants.O_NOFOLLOW ?? 0),
    );
    const parser = new ClaudeSessionParser();
    const events: RawAgentEvent[] = [];
    let dev: number;
    let ino: number;
    let consumedOffset = 0;
    let minObservedSize = 0;
    try {
      const st = this.historyFstatFn(fd);
      if (!st.isFile() || st.dev !== pathStat.dev || st.ino !== pathStat.ino) {
        throw new SourceLostError(`Session source identity changed during open: ${session.sourceLocation}`);
      }
      if (st.nlink === 0) {
        throw new SourceLostError(`Session source has been unlinked: ${session.sourceLocation}`);
      }
      if (session.pinnedDev !== undefined && st.dev !== session.pinnedDev) {
        throw new SourceLostError("Source file device does not match pin");
      }
      if (session.pinnedIno !== undefined && st.ino !== session.pinnedIno) {
        throw new SourceLostError("Source file inode does not match pin");
      }
      if (st.size < pathStat.size) {
        throw new SourceLostError(`Session source shrunk during open: ${session.sourceLocation}`);
      }
      dev = st.dev;
      ino = st.ino;
      const targetSize = st.size;
      const result = streamCompleteJsonlLinesFromFd(
        fd,
        (trimmed) => {
          events.push(...parser.parseLine(trimmed));
        },
        { maxBytes: targetSize, readChunk: this.historyReadChunk, parseCompleteFinalLine: true },
      );
      if (result.eofEarly) {
        throw new SourceLostError(`Session source truncated during read: ${session.sourceLocation}`);
      }
      consumedOffset = result.consumedOffset;
      minObservedSize = Math.max(targetSize, pathStat.size, result.bytesRead);
    } finally {
      try {
        closeSync(fd);
      } catch {
        // ignore close error
      }
    }

    this.historyStates.set(session, {
      sourceLocation: session.sourceLocation,
      offset: consumedOffset,
      minObservedSize,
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
    let handoff: ClaudeHistoryState | undefined;
    if (session.startOffset !== undefined) {
      this.historyStates.delete(session);
    } else {
      const candidate = this.historyStates.get(session);
      if (candidate) {
        if (candidate.sourceLocation !== session.sourceLocation) {
          this.historyStates.delete(session);
        } else {
          if (
            (session.pinnedDev !== undefined && session.pinnedDev !== candidate.dev) ||
            (session.pinnedIno !== undefined && session.pinnedIno !== candidate.ino)
          ) {
            throw new SourceLostError("Source file identity does not match history handoff");
          }
          handoff = candidate;
        }
      }
    }
    const parser = handoff?.parser ?? new ClaudeSessionParser();
    const tailer = new JsonlFileTailer(session.sourceLocation, {
      startFrom: "end",
      pollIntervalMs: this.pollIntervalMs,
      pinnedDev: session.pinnedDev ?? handoff?.dev,
      pinnedIno: session.pinnedIno ?? handoff?.ino,
      startOffset: session.startOffset ?? handoff?.offset,
      minObservedSize: session.startOffset === undefined ? handoff?.minObservedSize : undefined,
    });
    // Consume the handoff only after pinned open/validation succeeds, and strictly before
    // tailer.start() synchronously drains records and invokes onEvent.
    if (handoff) {
      this.historyStates.delete(session);
    }
    let stopped = false;
    const stop = tailer.start(
      (line) => {
        if (stopped) {
          return;
        }
        for (const ev of parser.parseLine(line)) {
          if (stopped) {
            break;
          }
          onEvent(ev);
        }
      },
      onError
        ? (error) => {
            if (stopped) {
              return;
            }
            onError(error);
          }
        : undefined,
    );
    return () => {
      if (stopped) {
        return;
      }
      stopped = true;
      stop();
    };
  }
}
