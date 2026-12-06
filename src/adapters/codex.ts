import { readdirSync, readFileSync, statSync } from "node:fs";
import { basename, join } from "node:path";
import type { EventContext, RawAgentEvent } from "../core/model.ts";
import type { PublisherAdapter, SessionDescriptor } from "./types.ts";
import { JsonlFileTailer } from "./jsonl-tailer.ts";

export interface CodexAdapterOptions {
  /**
   * Directory containing Codex CLI rollout JSONL logs (e.g. `<sessionsDir>/YYYY/MM/DD/rollout-*.jsonl`).
   * Kept explicit so tests and users control exactly what path is read.
   */
  sessionsDir?: string;
  pollIntervalMs?: number;
}

interface CodexRolloutLine {
  timestamp?: string | number;
  type?: string;
  payload?: Record<string, unknown>;
}

function parseTs(value: string | number | undefined, fallback: number): number {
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

function extractCodexContentText(content: unknown): string {
  if (typeof content === "string") {
    return content;
  }
  if (!Array.isArray(content)) {
    return "";
  }
  const parts: string[] = [];
  for (const item of content) {
    if (item && typeof item === "object") {
      const rec = item as Record<string, unknown>;
      if (typeof rec.text === "string") {
        parts.push(rec.text);
      } else if (typeof rec.input_text === "string") {
        parts.push(rec.input_text);
      } else if (typeof rec.output_text === "string") {
        parts.push(rec.output_text);
      }
    }
  }
  return parts.join("\n").trim();
}

function parseJsonSafe(raw: unknown): Record<string, unknown> | undefined {
  if (raw && typeof raw === "object" && !Array.isArray(raw)) {
    return raw as Record<string, unknown>;
  }
  if (typeof raw === "string") {
    try {
      const parsed = JSON.parse(raw);
      if (parsed && typeof parsed === "object" && !Array.isArray(parsed)) {
        return parsed as Record<string, unknown>;
      }
    } catch {
      return undefined;
    }
  }
  return undefined;
}

/**
 * Stateful parser for Codex CLI rollout JSONL records (`session_meta`, `response_item`, `event_msg`).
 */
export class CodexSessionParser {
  private context: EventContext = {};
  private readonly pendingCalls = new Map<
    string,
    { name: string; command?: string; filePath?: string; summary: string }
  >();
  private readonly pendingSubagents = new Map<string, { title: string; parentEventId: string }>();
  private seq = 0;

  parseLine(rawLine: string, fallbackTs = Date.now()): RawAgentEvent[] {
    let record: CodexRolloutLine;
    try {
      record = JSON.parse(rawLine) as CodexRolloutLine;
    } catch {
      return [];
    }
    if (!record || typeof record !== "object") {
      return [];
    }

    this.seq += 1;
    const id = `codex-${this.seq}`;
    const ts = parseTs(record.timestamp, fallbackTs);
    const payload = record.payload ?? {};

    if (record.type === "session_meta") {
      const cwd = typeof payload.cwd === "string" ? payload.cwd : undefined;
      const git =
        payload.git && typeof payload.git === "object"
          ? (payload.git as Record<string, unknown>)
          : undefined;
      const branch = typeof git?.branch === "string" ? git.branch : undefined;
      this.context = {
        repoPath: cwd ?? this.context.repoPath,
        branch: branch ?? this.context.branch,
      };
      return [];
    }

    if (record.type === "event_msg") {
      const msgType = typeof payload.type === "string" ? payload.type : "";
      if (msgType === "user_message" && typeof payload.message === "string" && payload.message.trim()) {
        return [
          {
            id: `${id}:user`,
            ts,
            kind: "message",
            role: "user",
            text: payload.message.trim(),
            context: { ...this.context },
          },
        ];
      }
      if (msgType === "agent_message" && typeof payload.message === "string" && payload.message.trim()) {
        return [
          {
            id: `${id}:agent`,
            ts,
            kind: "message",
            role: "assistant",
            text: payload.message.trim(),
            context: { ...this.context },
          },
        ];
      }
      if (msgType === "task_started" && typeof payload.goal === "string" && payload.goal.trim()) {
        return [
          {
            id: `${id}:goal`,
            ts,
            kind: "goal_update",
            goal: payload.goal.trim(),
            context: { ...this.context },
          },
        ];
      }
      return [];
    }

    if (record.type === "response_item") {
      const itemType = typeof payload.type === "string" ? payload.type : "";

      if (itemType === "message") {
        const roleRaw = typeof payload.role === "string" ? payload.role : "assistant";
        const role =
          roleRaw === "user" || roleRaw === "assistant" || roleRaw === "system" || roleRaw === "developer"
            ? roleRaw
            : "assistant";
        const text = extractCodexContentText(payload.content);
        if (!text) {
          return [];
        }
        return [
          {
            id: `${id}:msg`,
            ts,
            kind: "message",
            role,
            text,
            context: { ...this.context },
          },
        ];
      }

      if (itemType === "function_call" || itemType === "custom_tool_call") {
        const name = typeof payload.name === "string" ? payload.name : "tool";
        const callId = typeof payload.call_id === "string" ? payload.call_id : id;
        const args = parseJsonSafe(payload.arguments ?? payload.input);

        if (name === "spawn_agent" || name === "subagent") {
          const title =
            (typeof args?.role === "string" && args.role) ||
            (typeof args?.title === "string" && args.title) ||
            "Codex subagent";
          this.pendingSubagents.set(callId, { title, parentEventId: id });
          return [
            {
              id: `${id}:substart`,
              ts,
              kind: "subagent_event",
              parentEventId: id,
              childId: callId,
              title,
              status: "running",
              rawToolLog: typeof args?.task === "string" ? args.task : undefined,
              context: { ...this.context },
            },
          ];
        }

        if (name === "apply_patch") {
          const patchText =
            typeof payload.input === "string"
              ? payload.input
              : typeof args?.patch === "string"
                ? args.patch
                : "";
          const fileMatch = patchText.match(/\*\*\* (?:Update|Add|Delete) File: (.+)/);
          const filePath = fileMatch?.[1]?.trim() ?? "unknown-file";
          const changeType = patchText.includes("*** Add File:")
            ? "create"
            : patchText.includes("*** Delete File:")
              ? "delete"
              : "modify";
          return [
            {
              id: `${id}:patch`,
              ts,
              kind: "file_change",
              filePath,
              changeType,
              diffSummary: `apply_patch (${changeType}) ${filePath}`,
              diffPatch: patchText || undefined,
              context: { ...this.context },
            },
          ];
        }

        const command =
          typeof args?.cmd === "string"
            ? args.cmd
            : typeof args?.command === "string"
              ? args.command
              : Array.isArray(args?.command)
                ? args.command.map(String).join(" ")
                : undefined;
        const filePath =
          typeof args?.path === "string"
            ? args.path
            : typeof args?.file_path === "string"
              ? args.file_path
              : undefined;
        const summary = command
          ? `${name}: ${command.length > 80 ? `${command.slice(0, 77)}...` : command}`
          : filePath
            ? `${name} ${filePath}`
            : `${name} call`;

        this.pendingCalls.set(callId, { name, command, filePath, summary });
        return [
          {
            id: `${id}:call`,
            ts,
            kind: "tool_call",
            toolName: name,
            summary,
            filePath,
            command,
            context: { ...this.context },
          },
        ];
      }

      if (itemType === "function_call_output" || itemType === "custom_tool_call_output") {
        const callId = typeof payload.call_id === "string" ? payload.call_id : "";
        const output = typeof payload.output === "string" ? payload.output : "";

        const sub = this.pendingSubagents.get(callId);
        if (sub) {
          this.pendingSubagents.delete(callId);
          return [
            {
              id: `${id}:subdone`,
              ts,
              kind: "subagent_event",
              parentEventId: sub.parentEventId,
              childId: callId,
              title: sub.title,
              status: "done",
              summary: output.length > 240 ? `${output.slice(0, 237)}...` : output || "Completed",
              rawTranscript: output || undefined,
              context: { ...this.context },
            },
          ];
        }

        const call = this.pendingCalls.get(callId);
        if (call) {
          this.pendingCalls.delete(callId);
          return [
            {
              id: `${id}:out`,
              ts,
              kind: "tool_call",
              toolName: call.name,
              summary: `${call.summary} (completed)`,
              filePath: call.filePath,
              command: call.command,
              rawStdout: output || undefined,
              context: { ...this.context },
            },
          ];
        }
      }
    }

    return [];
  }
}

function collectRolloutFiles(rootDir: string, maxDepth = 4): string[] {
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
      } else if (st.isFile() && entry.endsWith(".jsonl")) {
        results.push(full);
      }
    }
  };
  walk(rootDir, 0);
  return results;
}

export class CodexCliAdapter implements PublisherAdapter {
  readonly kind = "codex" as const;
  private readonly sessionsDir?: string;
  private readonly pollIntervalMs: number;

  constructor(options: CodexAdapterOptions = {}) {
    this.sessionsDir = options.sessionsDir;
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
      kind: "codex",
      sessionId,
      title: title ?? `Codex CLI (${sessionId})`,
      updatedAt,
      sourceLocation: filePath,
    };
  }

  async discoverSessions(): Promise<SessionDescriptor[]> {
    if (!this.sessionsDir) {
      return [];
    }
    const files = collectRolloutFiles(this.sessionsDir, 4);
    const descriptors: SessionDescriptor[] = [];
    for (const filePath of files) {
      let updatedAt = 0;
      try {
        updatedAt = statSync(filePath).mtimeMs;
      } catch {
        continue;
      }
      descriptors.push({
        kind: "codex",
        sessionId: basename(filePath, ".jsonl"),
        title: `Codex CLI (${basename(filePath, ".jsonl")})`,
        updatedAt,
        sourceLocation: filePath,
      });
    }
    return descriptors.sort((a, b) => (b.updatedAt ?? 0) - (a.updatedAt ?? 0));
  }

  async readHistory(session: SessionDescriptor): Promise<RawAgentEvent[]> {
    const raw = readFileSync(session.sourceLocation, "utf8");
    const parser = new CodexSessionParser();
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
    const parser = new CodexSessionParser();
    const tailer = new JsonlFileTailer(session.sourceLocation, {
      startFrom: "end",
      pollIntervalMs: this.pollIntervalMs,
      pinnedDev: session.pinnedDev,
      pinnedIno: session.pinnedIno,
      startOffset: session.startOffset,
    });
    return tailer.start((line) => {
      for (const ev of parser.parseLine(line)) {
        onEvent(ev);
      }
    }, onError);
  }
}
