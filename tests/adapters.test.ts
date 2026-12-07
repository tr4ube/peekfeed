import { describe, expect, spyOn, test } from "bun:test";
import { appendFileSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { ClaudeCodeAdapter } from "../src/adapters/claude.ts";
import { CodexCliAdapter, CodexSessionParser } from "../src/adapters/codex.ts";
import { GenericJsonlAdapter } from "../src/adapters/generic.ts";
import { SharedStreamSession } from "../src/core/stream.ts";
import type { ProjectedStreamEvent, RawAgentEvent } from "../src/core/model.ts";

describe("Publisher adapters (Claude Code, Codex CLI, Generic JSONL)", () => {
  test("ClaudeCodeAdapter parses history and tails live JSONL into SharedStreamSession safely", async () => {
    const tempDir = mkdtempSync(join(tmpdir(), "peekfeed-claude-adapter-"));
    const sessionFile = join(tempDir, "session-demo.jsonl");

    try {
      const dummyEnv = "DUMMY_CLAUDE_ENV_SECRET_777";
      const lines = [
        JSON.stringify({
          type: "summary",
          uuid: "u0",
          timestamp: "2026-12-06T02:00:00.000Z",
          cwd: "/work/demo",
          gitBranch: "feat/mcp",
          summary: "Wire Claude Code adapter and Read-only MCP",
        }),
        JSON.stringify({
          type: "system",
          uuid: "u-sys",
          timestamp: "2026-12-06T02:00:01.000Z",
          message: { role: "system", content: "Hidden system prompt must never leak" },
        }),
        JSON.stringify({
          type: "assistant",
          uuid: "u1",
          timestamp: "2026-12-06T02:00:02.000Z",
          cwd: "/work/demo",
          gitBranch: "feat/mcp",
          message: {
            role: "assistant",
            content: [
              {
                type: "tool_use",
                id: "tu-edit-env",
                name: "Edit",
                input: { file_path: "/work/demo/.env.local", new_string: `API_KEY=${dummyEnv}` },
              },
              {
                type: "tool_use",
                id: "tu-edit-src",
                name: "Edit",
                input: { file_path: "/work/demo/src/mcp.ts", new_string: "export const ok = true;" },
              },
              {
                type: "tool_use",
                id: "tu-bash",
                name: "Bash",
                input: { command: "bun test", description: "Run unit tests" },
              },
              {
                type: "tool_use",
                id: "tu-task",
                name: "Task",
                input: { description: "Audit redaction rules", prompt: "Inspect scrubber.ts" },
              },
            ],
          },
        }),
        JSON.stringify({
          type: "user",
          uuid: "u2",
          timestamp: "2026-12-06T02:00:05.000Z",
          message: {
            role: "user",
            content: [
              {
                type: "tool_result",
                tool_use_id: "tu-bash",
                content: `VERBOSE STDOUT WITH ${dummyEnv}`,
              },
              {
                type: "tool_result",
                tool_use_id: "tu-task",
                content: `Subagent finished checking Bearer DummySubToken123456`,
              },
            ],
          },
        }),
      ];

      writeFileSync(sessionFile, `${lines.join("\n")}\n`, "utf8");

      const adapter = new ClaudeCodeAdapter({ projectsDir: tempDir, pollIntervalMs: 30 });
      const discovered = await adapter.discoverSessions();
      expect(discovered).toHaveLength(1);
      expect(discovered[0]!.sessionId).toBe("session-demo");

      const session = new SharedStreamSession({
        publisher: { kind: "claude", sessionId: "session-demo" },
        scope: { kind: "session", cutoff: { mode: "all" } },
        envLiterals: [dummyEnv],
      });
      const guest = session.knock({ guestName: "Teammate", agentName: "Codex" });
      session.approveGuest(guest.guestId);

      const history = await adapter.readHistory(discovered[0]!);
      for (const ev of history) {
        session.ingest(ev);
      }

      const status = session.getStatusForGuest(guest.guestId);
      expect(status.currentGoal).toBe("Wire Claude Code adapter and Read-only MCP");
      expect(status.activeFiles).toEqual(["/work/demo/src/mcp.ts"]);
      expect(status.subagents).toHaveLength(1);
      expect(status.subagents[0]!.title).toBe("Audit redaction rules");
      expect(status.subagents[0]!.status).toBe("done");

      const allEvents = session.getRecentEventsForGuest(guest.guestId);
      const serialized = JSON.stringify({ status, allEvents });
      expect(serialized).not.toContain(dummyEnv);
      expect(serialized).not.toContain("DummySubToken123456");
      expect(serialized).not.toContain("Hidden system prompt");
      expect(serialized).not.toContain("VERBOSE STDOUT");
      expect(serialized).not.toContain(".env.local");

      // Now verify real-time tailing when Claude Code appends a new line
      const liveReceived: ProjectedStreamEvent[] = [];
      session.subscribeGuest(guest.guestId, (ev) => liveReceived.push(ev));

      const stopWatch = await adapter.watch(discovered[0]!, (ev) => {
        session.ingest(ev);
      });

      try {
        appendFileSync(
          sessionFile,
          `${JSON.stringify({
            type: "assistant",
            uuid: "u3-live",
            timestamp: "2026-12-06T02:00:10.000Z",
            message: {
              role: "assistant",
              content: [{ type: "text", text: "Live update streamed via tailer!" }],
            },
          })}\n`,
          "utf8",
        );

        await new Promise((r) => setTimeout(r, 120));
        expect(liveReceived.some((e) => e.kind === "chat" && e.payload.text.includes("Live update"))).toBe(true);
      } finally {
        await stopWatch();
      }
    } finally {
      rmSync(tempDir, { recursive: true, force: true });
    }
  });

  test("CodexCliAdapter parses rollout JSONL (session_meta, apply_patch, shell, spawn_agent) into SharedStreamSession", async () => {
    const tempDir = mkdtempSync(join(tmpdir(), "peekfeed-codex-adapter-"));
    const rolloutFile = join(tempDir, "rollout-2026-12-06.jsonl");

    try {
      const lines = [
        JSON.stringify({
          timestamp: "2026-12-06T02:10:00.000Z",
          type: "session_meta",
          payload: { cwd: "/work/codex-app", git: { branch: "main" } },
        }),
        JSON.stringify({
          timestamp: "2026-12-06T02:10:01.000Z",
          type: "event_msg",
          payload: { type: "task_started", goal: "Add WebSocket relay interface" },
        }),
        JSON.stringify({
          timestamp: "2026-12-06T02:10:02.000Z",
          type: "response_item",
          payload: {
            type: "custom_tool_call",
            call_id: "c1",
            name: "apply_patch",
            input: "*** Begin Patch\n*** Update File: src/transport/types.ts\n@@\n+export const v = 1;\n*** End Patch",
          },
        }),
        JSON.stringify({
          timestamp: "2026-12-06T02:10:03.000Z",
          type: "response_item",
          payload: {
            type: "function_call",
            call_id: "c2",
            name: "spawn_agent",
            arguments: JSON.stringify({ role: "Security Reviewer", task: "Check redaction" }),
          },
        }),
        JSON.stringify({
          timestamp: "2026-12-06T02:10:05.000Z",
          type: "response_item",
          payload: {
            type: "function_call_output",
            call_id: "c2",
            output: "Reviewed and approved with zero issues",
          },
        }),
        JSON.stringify({
          timestamp: "2026-12-06T02:10:06.000Z",
          type: "response_item",
          payload: {
            type: "message",
            role: "assistant",
            content: [{ type: "output_text", text: "Transport interface is ready." }],
          },
        }),
      ];

      writeFileSync(rolloutFile, `${lines.join("\n")}\n`, "utf8");

      const adapter = new CodexCliAdapter({ sessionsDir: tempDir });
      const sessions = await adapter.discoverSessions();
      expect(sessions).toHaveLength(1);

      const session = new SharedStreamSession({
        publisher: { kind: "codex" },
        scope: { kind: "session", cutoff: { mode: "all" } },
      });
      const guest = session.knock({ guestName: "Claude Partner", agentName: "Claude Code" });
      session.approveGuest(guest.guestId);

      const history = await adapter.readHistory(sessions[0]!);
      for (const ev of history) {
        session.ingest(ev);
      }

      const status = session.getStatusForGuest(guest.guestId);
      expect(status.currentGoal).toBe("Add WebSocket relay interface");
      expect(status.activeFiles).toEqual(["src/transport/types.ts"]);
      expect(status.subagents).toHaveLength(1);
      expect(status.subagents[0]!.title).toBe("Security Reviewer");
      expect(status.subagents[0]!.status).toBe("done");
    } finally {
      rmSync(tempDir, { recursive: true, force: true });
    }
  });

  test("GenericJsonlAdapter lets any custom agent or harness stream standard RawAgentEvent lines", async () => {
    const tempDir = mkdtempSync(join(tmpdir(), "peekfeed-generic-adapter-"));
    const logFile = join(tempDir, "custom-agent.jsonl");

    try {
      writeFileSync(
        logFile,
        `${JSON.stringify({
          id: "g1",
          ts: 1000,
          kind: "goal_update",
          goal: "Cursor / OpenCode agent refactoring UI",
        })}\n`,
        "utf8",
      );
      const adapter = new GenericJsonlAdapter({ filePath: logFile });
      const [desc] = await adapter.discoverSessions();
      const history = await adapter.readHistory(desc!);
      expect(history).toHaveLength(1);
      expect(history[0]!.kind).toBe("goal_update");
    } finally {
      rmSync(tempDir, { recursive: true, force: true });
    }
  });

  test("ClaudeCodeAdapter and CodexCliAdapter readHistory handle >100,000 events from a single line without RangeError", async () => {
    const tempDir = mkdtempSync(join(tmpdir(), "peekfeed-large-line-"));
    const count = 100_000;

    try {
      const claudeFile = join(tempDir, "claude-large-line.jsonl");
      const claudeBlocks = Array.from({ length: count }, () => '{"type":"tool_use","name":"Read"}').join(",");
      writeFileSync(
        claudeFile,
        `{"type":"assistant","uuid":"big-1","timestamp":"2026-12-06T02:00:00.000Z","message":{"role":"assistant","content":[${claudeBlocks}]}}\n`,
        "utf8",
      );
      const claudeAdapter = new ClaudeCodeAdapter({ projectsDir: tempDir, maxHistoryEvents: 200_000 });
      const claudeHistory = await claudeAdapter.readHistory(ClaudeCodeAdapter.descriptorForFile(claudeFile));
      expect(claudeHistory).toHaveLength(count);

      const codexFile = join(tempDir, "codex-large-line.jsonl");
      writeFileSync(
        codexFile,
        `${JSON.stringify({
          timestamp: "2026-12-06T02:10:00.000Z",
          type: "event_msg",
          payload: { type: "agent_message", message: "large batch trigger" },
        })}\n`,
        "utf8",
      );
      const syntheticBatch: RawAgentEvent[] = Array.from({ length: count }, (_, i) => ({
        id: `codex-big-${i}`,
        ts: 1000 + i,
        kind: "tool_call",
        toolName: "read_file",
        summary: `call ${i}`,
      }));
      const parseSpy = spyOn(CodexSessionParser.prototype, "parseLine").mockReturnValue(syntheticBatch);
      try {
        const codexAdapter = new CodexCliAdapter({ sessionsDir: tempDir, maxHistoryEvents: 200_000 });
        const codexHistory = await codexAdapter.readHistory(CodexCliAdapter.descriptorForFile(codexFile));
        expect(codexHistory).toHaveLength(count);
      } finally {
        parseSpy.mockRestore();
      }
    } finally {
      rmSync(tempDir, { recursive: true, force: true });
    }
  });
});
