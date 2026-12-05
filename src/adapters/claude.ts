import { readdirSync, readFileSync, statSync } from "node:fs";
import { basename, join } from "node:path";
import type { EventContext, RawAgentEvent, SubagentStatus } from "../core/model.ts";
import type { PublisherAdapter, SessionDescriptor } from "./types.ts";
import { JsonlFileTailer } from "./jsonl-tailer.ts";

export interface ClaudeAdapterOptions {
  /**
   * Directory containing Claude Code project folders (`<projectsDir>/<encoded-cwd>/<sessionId>.jsonl`)
   * OR a direct directory of `.jsonl` session files.
   * Deliberately optional/explicit so callers decide which path to share and tests stay isolated.
   */
  projectsDir?: string;
  /** Poll interval for JSONL tailer fallback (ms). */
  pollIntervalMs?: number;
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
}

const FILE_MODIFY_TOOLS = new Set(["Edit", "MultiEdit", "Write", "NotebookEdit", "edit", "write"]);
const SUBAGENT_TOOLS = new Set(["Task", "Agent", "dispatch_agent", "invoke_subagent"]);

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
    return content;
  }
  if (!Array.isArray(content)) {
    return "";
  }
  return content
    .filter((b) => b && b.type === "text" && typeof b.text === "string")
    .map((b) => b.text!)
    .join("\n")
    .trim();
}

function extractToolResultText(
  content: string | Array<{ type?: string; text?: string }> | undefined,
): string {
  if (typeof content === "string") {
    return content;
  }
  if (!Array.isArray(content)) {
    return "";
  }
  return content
    .filter((item) => item && typeof item.text === "string")
    .map((item) => item.text!)
    .join("\n");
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
  const description = pickString(input, ["description"]);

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
    { toolName: string; filePath?: string; command?: string; summary: string }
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
    const baseId = parsed.uuid ?? `claude-${this.lineSeq}`;
    const ts = parseTimestamp(parsed.timestamp, fallbackTs);
    const context: EventContext = {
      repoPath: parsed.cwd,
      branch: parsed.gitBranch,
    };

    const events: RawAgentEvent[] = [];

    if (parsed.type === "summary" && typeof parsed.summary === "string" && parsed.summary.trim()) {
      events.push({
        id: `${baseId}:goal`,
        ts,
        kind: "goal_update",
        goal: parsed.summary.trim(),
        context,
      });
      return events;
    }

    // Sidechain records belong to a subagent track — collapse into subagent summary events
    if (parsed.isSidechain) {
      const childId = parsed.agentId ?? parsed.parentUuid ?? `sidechain-${this.lineSeq}`;
      const text = extractTextFromContent(parsed.message?.content);
      const touchedFiles: string[] = [];
      if (Array.isArray(parsed.message?.content)) {
        for (const block of parsed.message.content) {
          if (block?.type === "tool_use") {
            const fp = pickString(block.input, ["file_path", "path"]);
            if (fp) {
              touchedFiles.push(fp);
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
        context,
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
      if (typeof content === "string" && content.trim()) {
        events.push({
          id: `${baseId}:user`,
          ts,
          kind: "message",
          role: "user",
          text: content.trim(),
          context,
        });
        return events;
      }

      if (Array.isArray(content)) {
        let blockIdx = 0;
        for (const block of content) {
          blockIdx += 1;
          if (!block || typeof block !== "object") {
            continue;
          }
          if (block.type === "text" && block.text?.trim()) {
            events.push({
              id: `${baseId}:u${blockIdx}`,
              ts,
              kind: "message",
              role: "user",
              text: block.text.trim(),
              context,
            });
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
                context,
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
                context,
              });
              this.pendingTools.delete(block.tool_use_id);
            }
          }
        }
      }
      return events;
    }

    if (parsed.type === "assistant") {
      if (typeof content === "string" && content.trim()) {
        events.push({
          id: `${baseId}:asst`,
          ts,
          kind: "message",
          role: "assistant",
          text: content.trim(),
          context,
        });
        return events;
      }

      if (Array.isArray(content)) {
        let blockIdx = 0;
        for (const block of content) {
          blockIdx += 1;
          if (!block || typeof block !== "object") {
            continue;
          }
          if (block.type === "text" && block.text?.trim()) {
            events.push({
              id: `${baseId}:a${blockIdx}`,
              ts,
              kind: "message",
              role: "assistant",
              text: block.text.trim(),
              context,
            });
          } else if (block.type === "tool_use" && block.name) {
            const toolName = block.name;
            const input = block.input;
            const toolUseId = block.id ?? `${baseId}:tool:${blockIdx}`;

            if (SUBAGENT_TOOLS.has(toolName)) {
              const title =
                pickString(input, ["description", "role", "subagent_type", "prompt"]) ??
                `${toolName} subagent`;
              const shortTitle = title.length > 80 ? `${title.slice(0, 77)}...` : title;
              this.pendingSubagents.set(toolUseId, {
                parentEventId: baseId,
                childId: toolUseId,
                title: shortTitle,
              });
              events.push({
                id: `${baseId}:substart:${blockIdx}`,
                ts,
                kind: "subagent_event",
                parentEventId: baseId,
                childId: toolUseId,
                title: shortTitle,
                status: "running",
                rawToolLog: pickString(input, ["prompt"]),
                context,
              });
              continue;
            }

            const filePath = pickString(input, ["file_path", "path", "notebook_path"]);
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
                context,
              });
            } else {
              this.pendingTools.set(toolUseId, { toolName, filePath, command, summary });
              events.push({
                id: `${baseId}:tool:${blockIdx}`,
                ts,
                kind: "tool_call",
                toolName,
                summary,
                filePath,
                command,
                context,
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

  constructor(options: ClaudeAdapterOptions = {}) {
    this.projectsDir = options.projectsDir;
    this.pollIntervalMs = options.pollIntervalMs ?? 300;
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
    const raw = readFileSync(session.sourceLocation, "utf8");
    const parser = new ClaudeSessionParser();
    const events: RawAgentEvent[] = [];
    for (const line of raw.split(/\r?\n/)) {
      const trimmed = line.trim();
      if (!trimmed) {
        continue;
      }
      events.push(...parser.parseLine(trimmed));
    }
    return events;
  }

  async watch(
    session: SessionDescriptor,
    onEvent: (event: RawAgentEvent) => void,
    onError?: (error: Error) => void,
  ): Promise<() => void> {
    const parser = new ClaudeSessionParser();
    const tailer = new JsonlFileTailer(session.sourceLocation, {
      startFrom: "end",
      pollIntervalMs: this.pollIntervalMs,
    });
    return tailer.start((line) => {
      for (const ev of parser.parseLine(line)) {
        onEvent(ev);
      }
    }, onError);
  }
}
