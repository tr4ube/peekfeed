import { afterEach, describe, expect, test } from "bun:test";
import { randomUUID } from "node:crypto";
import { appendFileSync, mkdirSync, mkdtempSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import {
  AntigravitySessionParser,
  AntigravityTranscriptAdapter,
  extractAntigravityRawLinePathEvidence,
  MAX_ANTIGRAVITY_DISTINCT_PATHS_PER_RECORD,
  MAX_ANTIGRAVITY_PATH_REFS_PER_RECORD,
} from "../src/adapters/antigravity.ts";
import {
  CodexCliAdapter,
  CodexSessionParser,
  extractCodexRawLinePathEvidence,
} from "../src/adapters/codex.ts";
import { DirectoryConsentStore } from "../src/adapters/consents.ts";
import {
  OVERFLOW_OFFENDING_PATH,
  verifyEventWorkspaceContainment,
  verifyPathsWorkspaceContainment,
  WorkspaceDriftError,
} from "../src/adapters/drift-guard.ts";
import { attachTranscriptShareSource } from "../src/cli.ts";
import type { RawAgentEvent } from "../src/core/model.ts";
import {
  PeekfeedLauncherServer,
  type ActiveShareSummary,
  type LauncherAddress,
} from "../src/server/launcher.ts";
import { renderLauncherPickerHtml } from "../src/web/picker-ui.ts";

const tempDirs: string[] = [];

function createTempDir(prefix: string): string {
  const dir = mkdtempSync(join(tmpdir(), prefix));
  tempDirs.push(dir);
  return dir;
}

async function waitFor(
  predicate: () => Promise<boolean> | boolean,
  timeoutMs = 2500,
  intervalMs = 15,
): Promise<void> {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    if (await predicate()) return;
    await Bun.sleep(intervalMs);
  }
  throw new Error(`Timed out after ${timeoutMs}ms waiting for condition`);
}

async function bootstrapClient(started: LauncherAddress): Promise<{
  getHeaders: Record<string, string>;
  postHeaders: Record<string, string>;
}> {
  const res = await fetch(`${started.localUrl}/api/launcher/bootstrap`, {
    method: "POST",
    headers: {
      "Content-Type": "application/json",
      Origin: started.localUrl,
      "Sec-Fetch-Site": "same-origin",
    },
    body: JSON.stringify({ bootstrap: started.bootstrapToken }),
  });
  expect(res.status).toBe(200);
  const { sessionBearer } = (await res.json()) as { sessionBearer: string };
  return {
    getHeaders: {
      Authorization: `Bearer ${sessionBearer}`,
      "Sec-Fetch-Site": "same-origin",
    },
    postHeaders: {
      Authorization: `Bearer ${sessionBearer}`,
      "Content-Type": "application/json",
      Origin: started.localUrl,
      "Sec-Fetch-Site": "same-origin",
    },
  };
}

async function fetchShareGuestEvents(share: ActiveShareSummary): Promise<unknown[]> {
  const knockRes = await fetch(`${share.localUrl}/api/knock`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ guestName: "Synthetic Guest" }),
  });
  expect(knockRes.status).toBe(201);
  const { guestToken } = (await knockRes.json()) as { guestToken: string };
  const eventsRes = await fetch(`${share.localUrl}/api/stream/events`, {
    headers: { Authorization: `Bearer ${guestToken}` },
  });
  expect(eventsRes.status).toBe(200);
  const body = (await eventsRes.json()) as { events: unknown[] };
  return body.events;
}

function feedCodex(parser: CodexSessionParser, ...records: unknown[]): RawAgentEvent[] {
  return records.flatMap((record, idx) => parser.parseLine(JSON.stringify(record), 10_000 + idx));
}

afterEach(() => {
  while (tempDirs.length > 0) {
    const dir = tempDirs.pop()!;
    rmSync(dir, { recursive: true, force: true });
  }
});

describe("Astra PR #32 Finding 2: Codex retains all conflicting dir/file aliases per tool call", () => {
  test("parser retains both in-workspace args.workdir and out-of-workspace payload.cwd on start, completion, and pre-share cutoff", () => {
    const root = createTempDir("peekfeed-codex-alias-dir-");
    const ws = join(root, "ws");
    const outside = join(root, "outside");
    mkdirSync(ws, { recursive: true });
    mkdirSync(outside, { recursive: true });

    const conflictingFnCall = {
      type: "response_item",
      payload: {
        type: "function_call",
        name: "shell",
        call_id: "c-dir-1",
        cwd: outside,
        arguments: JSON.stringify({ command: ["ls"], workdir: ws }),
      },
    };
    const fnOutput = {
      type: "response_item",
      payload: { type: "function_call_output", call_id: "c-dir-1", output: "synthetic output" },
    };

    const rawEvidence = extractCodexRawLinePathEvidence(JSON.stringify(conflictingFnCall), ws);
    expect(rawEvidence.overflowed).toBe(false);
    expect(rawEvidence.paths).toContain(ws);
    expect(rawEvidence.paths).toContain(outside);

    // Normal history/live parse: BOTH start and completion fail containment.
    const events = feedCodex(
      new CodexSessionParser(),
      { type: "session_meta", payload: { cwd: ws } },
      conflictingFnCall,
      fnOutput,
    );
    expect(events).toHaveLength(2);
    for (const ev of events) {
      expect(ev.context?.repoPath).toBe(ws);
      expect(ev.context?.extraPaths).toContain(outside);
      expect(verifyEventWorkspaceContainment(ev, ws)).toEqual({
        allowed: false,
        reason: "workspace_drift",
        offendingPath: outside,
      });
    }

    // Pre-share from_now cutoff: completion must STILL fail containment with outside path.
    const preShareParser = new CodexSessionParser();
    feedCodex(preShareParser, { type: "session_meta", payload: { cwd: ws } }, conflictingFnCall);
    preShareParser.markPreShareCutoff();
    const [completion] = feedCodex(preShareParser, fnOutput);
    expect(completion).toBeDefined();
    expect(completion!.context?.extraPaths).toContain(outside);
    expect(verifyEventWorkspaceContainment(completion!, ws)).toEqual({
      allowed: false,
      reason: "workspace_drift",
      offendingPath: outside,
    });
  });

  test("parser retains conflicting path vs file_path/target_path/dir aliases across function_call, local_shell_call, exec_command_begin, apply_patch, and spawn_agent", () => {
    const root = createTempDir("peekfeed-codex-alias-files-");
    const ws = join(root, "ws");
    const sub = join(ws, "sub");
    const outside = join(root, "outside");
    mkdirSync(sub, { recursive: true });
    mkdirSync(outside, { recursive: true });

    const inWsFile = join(ws, "ok.ts");
    const outsideFile = join(outside, "secret.ts");

    // 1. function_call with in-workspace `path` and out-of-workspace `file_path`
    {
      const parser = new CodexSessionParser();
      const events = feedCodex(
        parser,
        { type: "session_meta", payload: { cwd: ws } },
        {
          type: "response_item",
          payload: {
            type: "function_call",
            name: "read_file",
            call_id: "c-file-1",
            arguments: JSON.stringify({ path: inWsFile, file_path: outsideFile }),
          },
        },
        { type: "response_item", payload: { type: "function_call_output", call_id: "c-file-1", output: "ok" } },
      );
      expect(events).toHaveLength(2);
      for (const ev of events) {
        expect(ev.context?.extraPaths).toContain(outsideFile);
        expect(verifyEventWorkspaceContainment(ev, ws)).toEqual({
          allowed: false,
          reason: "workspace_drift",
          offendingPath: outsideFile,
        });
      }
    }

    // 2. function_call with in-workspace `path` and out-of-workspace `target_path` + `dir`
    {
      const parser = new CodexSessionParser();
      const events = feedCodex(
        parser,
        { type: "session_meta", payload: { cwd: ws } },
        {
          type: "response_item",
          payload: {
            type: "function_call",
            name: "copy_file",
            call_id: "c-file-2",
            arguments: JSON.stringify({ workdir: ws, dir: outside, path: inWsFile, target_path: outsideFile }),
          },
        },
        { type: "response_item", payload: { type: "function_call_output", call_id: "c-file-2", output: "ok" } },
      );
      expect(events).toHaveLength(2);
      for (const ev of events) {
        expect(ev.context?.extraPaths).toContain(outside);
        expect(ev.context?.extraPaths).toContain(outsideFile);
        expect(verifyEventWorkspaceContainment(ev, ws).allowed).toBe(false);
      }
    }

    // 3. local_shell_call & exec_command_begin with conflicting dir aliases
    {
      const parser = new CodexSessionParser();
      const events = feedCodex(
        parser,
        { type: "session_meta", payload: { cwd: ws } },
        {
          type: "response_item",
          payload: {
            type: "local_shell_call",
            call_id: "c-shell-1",
            cwd: outside,
            action: { command: ["ls"], working_directory: ws },
          },
        },
        { type: "response_item", payload: { type: "function_call_output", call_id: "c-shell-1", output: "ok" } },
        {
          type: "event_msg",
          payload: { type: "exec_command_begin", call_id: "c-exec-1", command: ["ls"], workdir: ws, cwd: outside },
        },
        { type: "event_msg", payload: { type: "exec_command_end", call_id: "c-exec-1", stdout: "ok" } },
      );
      expect(events).toHaveLength(4);
      for (const ev of events) {
        expect(ev.context?.extraPaths).toContain(outside);
        expect(verifyEventWorkspaceContainment(ev, ws)).toEqual({
          allowed: false,
          reason: "workspace_drift",
          offendingPath: outside,
        });
      }
    }

    // 4. apply_patch with conflicting args.workdir (in-ws) + payload.cwd (outside) preserves outside dir
    {
      const [patchEv] = feedCodex(
        new CodexSessionParser(),
        { type: "session_meta", payload: { cwd: ws } },
        {
          type: "response_item",
          payload: {
            type: "function_call",
            name: "apply_patch",
            call_id: "c-patch-1",
            cwd: outside,
            arguments: JSON.stringify({
              workdir: ws,
              patch: "*** Begin Patch\n*** Update File: ok.ts\n@@\n+export const x = 1;\n*** End Patch",
            }),
          },
        },
      );
      expect(patchEv?.kind).toBe("file_change");
      expect(patchEv!.context?.extraPaths).toContain(outside);
      expect(verifyEventWorkspaceContainment(patchEv!, ws)).toEqual({
        allowed: false,
        reason: "workspace_drift",
        offendingPath: outside,
      });
    }

    // 5. spawn_agent with conflicting args.workdir + payload.cwd fails both start & completion
    {
      const events = feedCodex(
        new CodexSessionParser(),
        { type: "session_meta", payload: { cwd: ws } },
        {
          type: "response_item",
          payload: {
            type: "function_call",
            name: "spawn_agent",
            call_id: "c-sub-1",
            cwd: outside,
            arguments: JSON.stringify({ workdir: ws, role: "Helper" }),
          },
        },
        { type: "response_item", payload: { type: "function_call_output", call_id: "c-sub-1", output: "done" } },
      );
      expect(events).toHaveLength(2);
      for (const ev of events) {
        expect(ev.context?.extraPaths).toContain(outside);
        expect(verifyEventWorkspaceContainment(ev, ws)).toEqual({
          allowed: false,
          reason: "workspace_drift",
          offendingPath: outside,
        });
      }
    }

    // 6. Two in-workspace dirs (ws/sub and ws) + relative path "../escape.ts" that escapes ws from ws
    {
      const events = feedCodex(
        new CodexSessionParser(),
        { type: "session_meta", payload: { cwd: ws } },
        {
          type: "response_item",
          payload: {
            type: "function_call",
            name: "read_file",
            call_id: "c-rel-1",
            cwd: ws,
            arguments: JSON.stringify({ workdir: sub, path: "../escape.ts" }),
          },
        },
        { type: "response_item", payload: { type: "function_call_output", call_id: "c-rel-1", output: "x" } },
      );
      expect(events).toHaveLength(2);
      for (const ev of events) {
        expect(ev.context?.extraPaths).toContain(`${ws}/../escape.ts`);
        expect(verifyEventWorkspaceContainment(ev, ws).allowed).toBe(false);
      }
    }

    // Positive control: consistent in-workspace aliases pass containment cleanly.
    {
      const events = feedCodex(
        new CodexSessionParser(),
        { type: "session_meta", payload: { cwd: ws } },
        {
          type: "response_item",
          payload: {
            type: "function_call",
            name: "read_file",
            call_id: "c-ok-1",
            cwd: ws,
            arguments: JSON.stringify({ workdir: ws, path: inWsFile, file_path: join(ws, "other.ts") }),
          },
        },
        { type: "response_item", payload: { type: "function_call_output", call_id: "c-ok-1", output: "ok" } },
      );
      expect(events).toHaveLength(2);
      for (const ev of events) {
        expect(verifyEventWorkspaceContainment(ev, ws)).toEqual({ allowed: true });
      }
    }
  });

  test("CodexCliAdapter and CLI attachTranscriptShareSource reject conflicting workdir/cwd and path/file_path in BOTH history and live modes with zero emitted events", async () => {
    const root = createTempDir("peekfeed-codex-adapter-conflict-");
    const ws = join(root, "ws");
    const outside = join(root, "outside");
    mkdirSync(ws, { recursive: true });
    mkdirSync(outside, { recursive: true });

    const cases: Array<{ name: string; callRecord: Record<string, unknown>; callId: string }> = [
      {
        name: "in-workspace args.workdir + out-of-workspace payload.cwd",
        callId: "conflict-dir",
        callRecord: {
          timestamp: "2026-12-08T00:00:01.000Z",
          type: "response_item",
          payload: {
            type: "function_call",
            name: "shell",
            call_id: "conflict-dir",
            cwd: outside,
            arguments: JSON.stringify({ command: ["cat", "secret.txt"], workdir: ws }),
          },
        },
      },
      {
        name: "in-workspace args.path + out-of-workspace args.file_path",
        callId: "conflict-file",
        callRecord: {
          timestamp: "2026-12-08T00:00:01.000Z",
          type: "response_item",
          payload: {
            type: "function_call",
            name: "read_file",
            call_id: "conflict-file",
            arguments: JSON.stringify({ path: join(ws, "safe.ts"), file_path: join(outside, "secret.ts") }),
          },
        },
      },
    ];

    const adapter = new CodexCliAdapter({ pollIntervalMs: 15 });

    for (const tc of cases) {
      const metaLine = JSON.stringify({
        timestamp: "2026-12-08T00:00:00.000Z",
        type: "session_meta",
        payload: { cwd: ws },
      });
      const callLine = JSON.stringify(tc.callRecord);
      const outputLine = JSON.stringify({
        timestamp: "2026-12-08T00:00:02.000Z",
        type: "response_item",
        payload: { type: "function_call_output", call_id: tc.callId, output: "LEAKED_OUTPUT" },
      });

      // 1. Adapter + CLI history mode: throws WorkspaceDriftError with ZERO emitted events.
      const historyFile = join(root, `rollout-hist-${tc.callId}.jsonl`);
      writeFileSync(historyFile, `${metaLine}\n${callLine}\n${outputLine}\n`, "utf8");
      await expect(
        adapter.readHistory({
          ...CodexCliAdapter.descriptorForFile(historyFile),
          workspaceRoot: ws,
        }),
      ).rejects.toThrow(WorkspaceDriftError);

      const cliHistEvents: RawAgentEvent[] = [];
      await expect(
        attachTranscriptShareSource(
          { agent: "codex", sessionPath: historyFile, workspaceRoot: ws, pollIntervalMs: 15 },
          { shareAll: true, onEvent: (ev) => cliHistEvents.push(ev) },
        ),
      ).rejects.toThrow(WorkspaceDriftError);
      expect(cliHistEvents).toEqual([]);

      // 2. CLI live mode: appending conflicting call + output triggers onDrift and emits ZERO events.
      const liveFile = join(root, `rollout-live-${tc.callId}.jsonl`);
      writeFileSync(liveFile, `${metaLine}\n`, "utf8");
      const liveEvents: RawAgentEvent[] = [];
      const liveDrifts: Error[] = [];
      const stopLive = await attachTranscriptShareSource(
        { agent: "codex", sessionPath: liveFile, workspaceRoot: ws, pollIntervalMs: 15 },
        {
          shareAll: false,
          onEvent: (ev) => liveEvents.push(ev),
          onError: (err) => liveDrifts.push(err),
        },
      );
      try {
        appendFileSync(liveFile, `${callLine}\n${outputLine}\n`, "utf8");
        await waitFor(() => liveDrifts.length > 0);
        expect(liveDrifts[0]).toBeInstanceOf(WorkspaceDriftError);
        expect(liveEvents).toEqual([]);
      } finally {
        await stopLive();
      }

      // 3. Adapter live from_now pre-share completion: conflicting call opened BEFORE watch, output arrives LIVE ->
      //    triggers WorkspaceDriftError and emits ZERO events.
      const preShareFile = join(root, `rollout-preshare-${tc.callId}.jsonl`);
      writeFileSync(preShareFile, `${metaLine}\n${callLine}\n`, "utf8");
      const preEvents: RawAgentEvent[] = [];
      const preErrors: Error[] = [];
      const stopPre = await adapter.watch(
        { ...CodexCliAdapter.descriptorForFile(preShareFile), workspaceRoot: ws },
        (ev) => preEvents.push(ev),
        (err) => preErrors.push(err),
      );
      try {
        appendFileSync(preShareFile, `${outputLine}\n`, "utf8");
        await waitFor(() => preErrors.length > 0);
        expect(preErrors[0]).toBeInstanceOf(WorkspaceDriftError);
        expect(preEvents).toEqual([]);
      } finally {
        stopPre();
      }
    }
  });

  test("PeekfeedLauncherServer drift guard rejects conflicting Codex dir/file aliases in preview and pauses live shares with zero emitted events", async () => {
    const root = createTempDir("peekfeed-launcher-codex-conflict-");
    const ws = join(root, "ws");
    const outside = join(root, "outside");
    const codexSessionsDir = join(root, "codex-sessions");
    const configDir = join(root, "config");
    mkdirSync(ws, { recursive: true, mode: 0o755 });
    mkdirSync(outside, { recursive: true });
    mkdirSync(codexSessionsDir, { recursive: true });
    mkdirSync(configDir, { recursive: true, mode: 0o700 });

    const metaLine = JSON.stringify({
      timestamp: "2026-12-08T00:00:00.000Z",
      type: "session_meta",
      payload: { cwd: ws },
    });
    const dirConflictCall = JSON.stringify({
      timestamp: "2026-12-08T00:00:01.000Z",
      type: "response_item",
      payload: {
        type: "function_call",
        name: "shell",
        call_id: "lc-dir",
        cwd: outside,
        arguments: JSON.stringify({ command: ["ls"], workdir: ws }),
      },
    });
    const dirConflictOut = JSON.stringify({
      timestamp: "2026-12-08T00:00:02.000Z",
      type: "response_item",
      payload: { type: "function_call_output", call_id: "lc-dir", output: "SHOULD_NOT_EMIT_DIR" },
    });
    const fileConflictCall = JSON.stringify({
      timestamp: "2026-12-08T00:00:03.000Z",
      type: "response_item",
      payload: {
        type: "function_call",
        name: "read_file",
        call_id: "lc-file",
        arguments: JSON.stringify({ path: join(ws, "ok.ts"), file_path: join(outside, "secret.ts") }),
      },
    });
    const fileConflictOut = JSON.stringify({
      timestamp: "2026-12-08T00:00:04.000Z",
      type: "response_item",
      payload: { type: "function_call_output", call_id: "lc-file", output: "SHOULD_NOT_EMIT_FILE" },
    });

    const dirHistFile = join(codexSessionsDir, "rollout-dir-hist.jsonl");
    const fileHistFile = join(codexSessionsDir, "rollout-file-hist.jsonl");
    const liveFile = join(codexSessionsDir, "rollout-live.jsonl");
    const preShareFile = join(codexSessionsDir, "rollout-preshare.jsonl");
    writeFileSync(dirHistFile, `${metaLine}\n${dirConflictCall}\n${dirConflictOut}\n`, "utf8");
    writeFileSync(fileHistFile, `${metaLine}\n${fileConflictCall}\n${fileConflictOut}\n`, "utf8");
    writeFileSync(liveFile, `${metaLine}\n`, "utf8");
    writeFileSync(preShareFile, `${metaLine}\n${dirConflictCall}\n`, "utf8");

    const launcher = new PeekfeedLauncherServer({
      workspaceDir: ws,
      port: 0,
      renderHtml: renderLauncherPickerHtml,
      consentConfigDir: configDir,
      disableControlFile: true,
      discoverOptions: {
        workspaceDir: ws,
        homeDir: root,
        codexSessionsDir,
        includeDefaultAgentDirs: false,
      },
    });

    const addr = await launcher.start();
    try {
      const client = await bootstrapClient(addr);

      const discRes = await fetch(`${addr.localUrl}/api/launcher/sessions`, { headers: client.getHeaders });
      expect(discRes.status).toBe(200);
      const discBody = (await discRes.json()) as {
        sessions: Array<{ pin: string; title: string; id: string }>;
      };
      const pinForBasename = (stem: string) => {
        const entry = discBody.sessions.find((s) => s.title.includes(stem));
        expect(entry).toBeDefined();
        return entry!.pin;
      };

      // 1. Preview rejects BOTH conflicting dir and conflicting file transcripts with 422 workspace_drift.
      for (const stem of ["rollout-dir-hist", "rollout-file-hist"]) {
        const prevRes = await fetch(`${addr.localUrl}/api/launcher/preview`, {
          method: "POST",
          headers: client.postHeaders,
          body: JSON.stringify({ pin: pinForBasename(stem), disclosure: "activity_plus_chat" }),
        });
        expect(prevRes.status).toBe(422);
        const prevBody = (await prevRes.json()) as { code?: string };
        expect(prevBody.code).toBe("workspace_drift");
      }

      // 2. Live share pauses on conflicting file_path alias and emits ZERO events.
      const startLiveRes = await fetch(`${addr.localUrl}/api/launcher/start`, {
        method: "POST",
        headers: client.postHeaders,
        body: JSON.stringify({
          clientRequestId: randomUUID(),
          target: { kind: "discovered", pin: pinForBasename("rollout-live") },
          admissionMode: "auto",
          shareAll: false,
          online: false,
        }),
      });
      expect(startLiveRes.status).toBe(200);
      const liveShare = (await startLiveRes.json()) as ActiveShareSummary;

      appendFileSync(liveFile, `${fileConflictCall}\n${fileConflictOut}\n`, "utf8");
      await waitFor(async () => {
        const st = (await (
          await fetch(`${addr.localUrl}/api/launcher/active`, { headers: client.getHeaders })
        ).json()) as { active?: boolean; share?: ActiveShareSummary };
        return st.share?.paused === true;
      });
      const liveActive = (await (
        await fetch(`${addr.localUrl}/api/launcher/active`, { headers: client.getHeaders })
      ).json()) as { active?: boolean; share?: ActiveShareSummary };
      expect(liveActive.share?.pauseReason).toBe("workspace_drift");
      expect(await fetchShareGuestEvents(liveShare)).toEqual([]);

      await fetch(`${addr.localUrl}/api/host/shares/${liveShare.shareId}/stop`, {
        method: "POST",
        headers: client.postHeaders,
        body: "{}",
      });

      // 3. Live from_now share with pre-share conflicting args.workdir + payload.cwd pauses when completion arrives.
      const startPreRes = await fetch(`${addr.localUrl}/api/launcher/start`, {
        method: "POST",
        headers: client.postHeaders,
        body: JSON.stringify({
          clientRequestId: randomUUID(),
          target: { kind: "discovered", pin: pinForBasename("rollout-preshare") },
          admissionMode: "auto",
          shareAll: false,
          online: false,
        }),
      });
      expect(startPreRes.status).toBe(200);
      const preShare = (await startPreRes.json()) as ActiveShareSummary;

      appendFileSync(preShareFile, `${dirConflictOut}\n`, "utf8");
      await waitFor(async () => {
        const st = (await (
          await fetch(`${addr.localUrl}/api/launcher/active`, { headers: client.getHeaders })
        ).json()) as { active?: boolean; share?: ActiveShareSummary };
        return st.share?.paused === true;
      });
      const preActive = (await (
        await fetch(`${addr.localUrl}/api/launcher/active`, { headers: client.getHeaders })
      ).json()) as { active?: boolean; share?: ActiveShareSummary };
      expect(preActive.share?.pauseReason).toBe("workspace_drift");
      expect(await fetchShareGuestEvents(preShare)).toEqual([]);
    } finally {
      await launcher.close();
    }
  });
});

describe("Astra PR #32 Finding 3: Antigravity bounds per-record path evidence and fails closed on overflow", () => {
  test("mixed-call record deterministically triggers overflow and emits zero events for both distinct-path and total-path-ref bounds", () => {
    const ws = "/synthetic/workspace";
    const parser = new AntigravitySessionParser();

    // 1. Distinct-path overflow during collection (> MAX_ANTIGRAVITY_DISTINCT_PATHS_PER_RECORD).
    const distinctOverflowCalls = [
      { name: "run_command", args: { CommandLine: "bun test", Cwd: ws } },
      ...Array.from({ length: MAX_ANTIGRAVITY_DISTINCT_PATHS_PER_RECORD + 20 }, (_, i) => ({
        name: "edit_file", // missing Path -> dropped call carrying a distinct Cwd
        args: { Cwd: `${ws}/dir-${i}` },
      })),
    ];
    const distinctOverflowLine = JSON.stringify({
      type: "PLANNER_RESPONSE",
      step_index: 10,
      content: "Assistant text that must NOT be emitted on overflow",
      tool_calls: distinctOverflowCalls,
    });
    const distinctEvents = parser.parseLine(distinctOverflowLine);
    expect(distinctEvents).toEqual([]);
    expect(parser.lastRecordOverflowed).toBe(true);
    expect(parser.overflowCount).toBe(1);

    const rawEvidence = extractAntigravityRawLinePathEvidence(distinctOverflowLine);
    expect(rawEvidence.overflowed).toBe(true);
    expect(rawEvidence.paths.length).toBe(MAX_ANTIGRAVITY_DISTINCT_PATHS_PER_RECORD);

    // 2. Total path-reference overflow (D <= distinct cap, E * D > MAX_ANTIGRAVITY_PATH_REFS_PER_RECORD)
    //    Tested in BOTH orders: dropped calls first, and emitted calls first.
    const droppedDistinct = 20;
    expect(droppedDistinct).toBeLessThanOrEqual(MAX_ANTIGRAVITY_DISTINCT_PATHS_PER_RECORD);
    const emittedCount = Math.floor(MAX_ANTIGRAVITY_PATH_REFS_PER_RECORD / droppedDistinct) + 5;
    expect(emittedCount * droppedDistinct).toBeGreaterThan(MAX_ANTIGRAVITY_PATH_REFS_PER_RECORD);

    const droppedCalls = Array.from({ length: droppedDistinct }, (_, i) => ({
      name: "edit_file", // dropped (no Path), carries distinct in-workspace Cwd
      args: { Cwd: `${ws}/dropped-${i}` },
    }));
    const emittedCalls = Array.from({ length: emittedCount }, (_, i) => ({
      name: "run_command",
      args: { CommandLine: `echo step-${i}` },
    }));

    const droppedFirstLine = JSON.stringify({
      type: "PLANNER_RESPONSE",
      step_index: 11,
      content: "Mixed record dropped-first must fail closed",
      tool_calls: [...droppedCalls, ...emittedCalls],
    });
    expect(parser.parseLine(droppedFirstLine)).toEqual([]);
    expect(parser.lastRecordOverflowed).toBe(true);
    expect(parser.overflowCount).toBe(2);

    const emittedFirstLine = JSON.stringify({
      type: "PLANNER_RESPONSE",
      step_index: 12,
      content: "Mixed record emitted-first must fail closed before expansion",
      tool_calls: [...emittedCalls, ...droppedCalls],
    });
    expect(parser.parseLine(emittedFirstLine)).toEqual([]);
    expect(parser.lastRecordOverflowed).toBe(true);
    expect(parser.overflowCount).toBe(3);

    // 3. Subsequent within-bounds mixed record resets lastRecordOverflowed and deduplicates cleanly.
    const validMixedLine = JSON.stringify({
      type: "PLANNER_RESPONSE",
      step_index: 13,
      content: "Within-bounds response",
      tool_calls: [
        { name: "run_command", args: { CommandLine: "bun test", Cwd: `${ws}/sub-a` } },
        { name: "edit_file", args: { Cwd: `${ws}/sub-b` } }, // dropped
        { name: "edit_file", args: { Cwd: `${ws}/sub-b` } }, // duplicate dropped
        { name: "edit_file", args: { Cwd: `${ws}/sub-a` } }, // matches emitted event's repoPath
      ],
    });
    const validEvents = parser.parseLine(validMixedLine);
    expect(parser.lastRecordOverflowed).toBe(false);
    expect(parser.overflowCount).toBe(3);
    expect(validEvents).toHaveLength(2);
    expect(validEvents[0]?.context?.extraPaths).toEqual([`${ws}/sub-b`, `${ws}/sub-a`]);
    expect(validEvents[1]?.context?.repoPath).toBe(`${ws}/sub-a`);
    expect(validEvents[1]?.context?.extraPaths).toEqual([`${ws}/sub-b`]);
  });

  test("AntigravityTranscriptAdapter and PeekfeedLauncherServer fail closed on mixed-call overflow in history and live modes with zero emitted events", async () => {
    const root = createTempDir("peekfeed-agy-overflow-e2e-");
    const ws = join(root, "ws");
    const brainDir = join(root, "brain");
    const configDir = join(root, "config");
    mkdirSync(ws, { recursive: true, mode: 0o755 });
    mkdirSync(brainDir, { recursive: true });
    mkdirSync(configDir, { recursive: true, mode: 0o700 });

    const droppedDistinct = 20;
    const emittedCount = Math.floor(MAX_ANTIGRAVITY_PATH_REFS_PER_RECORD / droppedDistinct) + 5;
    for (let i = 0; i < droppedDistinct; i += 1) {
      mkdirSync(join(ws, `d-${i}`), { recursive: true });
    }

    const validAnchorLine = JSON.stringify({
      type: "PLANNER_RESPONSE",
      step_index: 1,
      content: "Initial workspace anchor",
      tool_calls: [{ name: "read_file", args: { Cwd: ws, Path: "README.md" } }],
    });
    writeFileSync(join(ws, "README.md"), "# synthetic\n", "utf8");

    // All paths in this mixed-call record are INSIDE ws and D = 20 <= distinct cap,
    // so only the E * D total path-ref bound triggers overflow.
    const mixedOverflowLine = JSON.stringify({
      type: "PLANNER_RESPONSE",
      step_index: 2,
      content: "SHOULD_NEVER_BE_EMITTED_ON_OVERFLOW",
      tool_calls: [
        ...Array.from({ length: emittedCount }, (_, i) => ({
          name: "run_command",
          args: { CommandLine: `echo ${i}` },
        })),
        ...Array.from({ length: droppedDistinct }, (_, i) => ({
          name: "edit_file",
          args: { Cwd: join(ws, `d-${i}`) },
        })),
      ],
    });

    const histTranscript = join(brainDir, "conv-overflow-hist", ".system_generated", "logs", "transcript.jsonl");
    const liveTranscript = join(brainDir, "conv-overflow-live", ".system_generated", "logs", "transcript.jsonl");
    mkdirSync(dirname(histTranscript), { recursive: true });
    mkdirSync(dirname(liveTranscript), { recursive: true });
    writeFileSync(histTranscript, `${validAnchorLine}\n${mixedOverflowLine}\n`, "utf8");
    writeFileSync(liveTranscript, `${validAnchorLine}\n`, "utf8");

    // 1. Adapter readHistory fails closed with WorkspaceDriftError(OVERFLOW_OFFENDING_PATH).
    const adapter = new AntigravityTranscriptAdapter({ brainDir, pollIntervalMs: 15 });
    let histErr: unknown;
    try {
      await adapter.readHistory({
        ...AntigravityTranscriptAdapter.descriptorForFile(histTranscript),
        workspaceRoot: ws,
      });
    } catch (err) {
      histErr = err;
    }
    expect(histErr).toBeInstanceOf(WorkspaceDriftError);
    expect((histErr as WorkspaceDriftError).offendingPath).toBe(OVERFLOW_OFFENDING_PATH);

    // 2. Adapter live watch fails closed with WorkspaceDriftError(OVERFLOW_OFFENDING_PATH) and emits ZERO events.
    const liveEvents: RawAgentEvent[] = [];
    const liveErrors: Error[] = [];
    const stopWatch = await adapter.watch(
      { ...AntigravityTranscriptAdapter.descriptorForFile(liveTranscript), workspaceRoot: ws },
      (ev) => liveEvents.push(ev),
      (err) => liveErrors.push(err),
    );
    try {
      appendFileSync(liveTranscript, `${mixedOverflowLine}\n`, "utf8");
      await waitFor(() => liveErrors.length > 0);
      expect(liveErrors[0]).toBeInstanceOf(WorkspaceDriftError);
      expect((liveErrors[0] as WorkspaceDriftError).offendingPath).toBe(OVERFLOW_OFFENDING_PATH);
      expect(liveEvents).toEqual([]);
    } finally {
      stopWatch();
    }

    // 3. Launcher preview rejects mixed-call overflow (422 workspace_drift), and live share pauses with ZERO events.
    const launcherLiveTranscript = join(
      brainDir,
      "conv-overflow-launcher-live",
      ".system_generated",
      "logs",
      "transcript.jsonl",
    );
    mkdirSync(dirname(launcherLiveTranscript), { recursive: true });
    writeFileSync(launcherLiveTranscript, `${validAnchorLine}\n`, "utf8");

    const consentStore = new DirectoryConsentStore({ configDir, homeDir: root });
    consentStore.grant("antigravity", brainDir);

    const launcher = new PeekfeedLauncherServer({
      workspaceDir: ws,
      port: 0,
      renderHtml: renderLauncherPickerHtml,
      consentStore,
      disableControlFile: true,
      discoverOptions: {
        workspaceDir: ws,
        homeDir: root,
        antigravityBrainDir: brainDir,
        consentStore,
        includeDefaultAgentDirs: false,
      },
    });
    const addr = await launcher.start();
    try {
      const client = await bootstrapClient(addr);

      const discRes = await fetch(`${addr.localUrl}/api/launcher/sessions`, { headers: client.getHeaders });
      expect(discRes.status).toBe(200);
      const discBody = (await discRes.json()) as {
        sessions: Array<{ pin: string; title: string }>;
      };
      const pinForTitle = (stem: string) => {
        const entry = discBody.sessions.find((s) => s.title.includes(stem));
        expect(entry).toBeDefined();
        return entry!.pin;
      };

      // Preview rejects mixed-call overflow.
      const prevRes = await fetch(`${addr.localUrl}/api/launcher/preview`, {
        method: "POST",
        headers: client.postHeaders,
        body: JSON.stringify({ pin: pinForTitle("conv-overflow-hist"), disclosure: "activity_plus_chat" }),
      });
      expect(prevRes.status).toBe(422);
      expect(((await prevRes.json()) as { code?: string }).code).toBe("workspace_drift");

      // Live share pauses on mixed-call overflow and emits ZERO events.
      const startRes = await fetch(`${addr.localUrl}/api/launcher/start`, {
        method: "POST",
        headers: client.postHeaders,
        body: JSON.stringify({
          clientRequestId: randomUUID(),
          target: { kind: "discovered", pin: pinForTitle("conv-overflow-launcher-live") },
          admissionMode: "auto",
          shareAll: false,
          online: false,
        }),
      });
      expect(startRes.status).toBe(200);
      const liveShare = (await startRes.json()) as ActiveShareSummary;

      appendFileSync(launcherLiveTranscript, `${mixedOverflowLine}\n`, "utf8");
      await waitFor(async () => {
        const st = (await (
          await fetch(`${addr.localUrl}/api/launcher/active`, { headers: client.getHeaders })
        ).json()) as { active?: boolean; share?: ActiveShareSummary };
        return st.share?.paused === true;
      });
      const activeBody = (await (
        await fetch(`${addr.localUrl}/api/launcher/active`, { headers: client.getHeaders })
      ).json()) as { active?: boolean; share?: ActiveShareSummary };
      expect(activeBody.share?.pauseReason).toBe("workspace_drift");
      expect(await fetchShareGuestEvents(liveShare)).toEqual([]);
    } finally {
      await launcher.close();
    }
  });
});

describe("Astra PR #32 Finding 2 follow-up: Codex resolves relative tool paths against all active session directory aliases", () => {
  test("two-record session_meta + relative tool path rejects outward-pointing symlink under the second session directory in parser, history, live watch, from_now completion, and launcher preview", async () => {
    const root = createTempDir("peekfeed-codex-multi-session-dir-");
    const ws = join(root, "ws");
    const dirA = join(ws, "dir-a");
    const dirB = join(ws, "dir-b");
    const outside = join(root, "outside");
    mkdirSync(join(dirA, "link-out"), { recursive: true });
    mkdirSync(dirB, { recursive: true });
    mkdirSync(outside, { recursive: true });

    // Under dirA, `link-out/secret.txt` is an ordinary in-workspace file.
    // Under dirB, `link-out` is an outward-pointing symlink to `outside`.
    writeFileSync(join(dirA, "link-out", "secret.txt"), "harmless-in-ws\n", "utf8");
    writeFileSync(join(outside, "secret.txt"), "SYNTHETIC_OUTSIDE_SECRET\n", "utf8");
    symlinkSync(outside, join(dirB, "link-out"), "dir");

    // Also create a genuinely safe relative path under BOTH dirA and dirB for positive control.
    writeFileSync(join(dirA, "safe.txt"), "safe-a\n", "utf8");
    writeFileSync(join(dirB, "safe.txt"), "safe-b\n", "utf8");

    const sessionMeta = {
      type: "session_meta",
      payload: { cwd: dirA, projectPath: dirB },
    };
    const relativeToolCall = {
      type: "response_item",
      payload: {
        type: "function_call",
        name: "read_file",
        call_id: "c-multi-dir-1",
        arguments: JSON.stringify({ path: "link-out/secret.txt" }),
      },
    };
    const relativeToolOutput = {
      type: "response_item",
      payload: {
        type: "function_call_output",
        call_id: "c-multi-dir-1",
        output: "synthetic-output",
      },
    };
    const relativeWorkdirCall = {
      type: "response_item",
      payload: {
        type: "function_call",
        name: "shell",
        call_id: "c-multi-dir-wd",
        arguments: JSON.stringify({ command: ["cat", "secret.txt"], workdir: "link-out" }),
      },
    };
    const relativePatchCall = {
      type: "response_item",
      payload: {
        type: "function_call",
        name: "apply_patch",
        call_id: "c-multi-dir-patch",
        arguments: JSON.stringify({
          patch: "*** Begin Patch\n*** Update File: link-out/secret.txt\n@@\n+leak\n*** End Patch",
        }),
      },
    };
    const safeToolCall = {
      type: "response_item",
      payload: {
        type: "function_call",
        name: "read_file",
        call_id: "c-safe-1",
        arguments: JSON.stringify({ path: "safe.txt" }),
      },
    };
    const safeToolOutput = {
      type: "response_item",
      payload: {
        type: "function_call_output",
        call_id: "c-safe-1",
        output: "safe-output",
      },
    };

    const expectedSecondPath = join(dirB, "link-out/secret.txt");

    // 1. Parser & raw-line evidence both preserve the path resolved under the second session dir.
    const parser = new CodexSessionParser();
    const events = feedCodex(parser, sessionMeta, relativeToolCall, relativeToolOutput);
    expect(parser.activeSessionDirs).toEqual([dirA, dirB]);
    expect(events).toHaveLength(2);
    for (const ev of events) {
      expect(ev.context?.extraPaths).toContain(dirB);
      expect(ev.context?.extraPaths).toContain(expectedSecondPath);
      expect(verifyEventWorkspaceContainment(ev, ws)).toEqual({
        allowed: false,
        reason: "workspace_drift",
        offendingPath: expectedSecondPath,
      });
    }

    const rawEvidence = extractCodexRawLinePathEvidence(
      JSON.stringify(relativeToolCall),
      parser.activeSessionDirs,
    );
    expect(rawEvidence.overflowed).toBe(false);
    expect(rawEvidence.paths).toContain(join(dirA, "link-out/secret.txt"));
    expect(rawEvidence.paths).toContain(expectedSecondPath);

    // Relative explicit workdir and apply_patch also resolve against both session directories.
    const [wdEvent] = feedCodex(new CodexSessionParser(), sessionMeta, relativeWorkdirCall);
    expect(wdEvent?.context?.extraPaths).toContain(join(dirB, "link-out"));
    expect(verifyEventWorkspaceContainment(wdEvent!, ws).allowed).toBe(false);

    const [patchEvent] = feedCodex(new CodexSessionParser(), sessionMeta, relativePatchCall);
    expect(patchEvent?.context?.extraPaths).toContain(expectedSecondPath);
    expect(verifyEventWorkspaceContainment(patchEvent!, ws).allowed).toBe(false);

    // 2. History mode (CodexCliAdapter.readHistory): rejects the two-record transcript.
    const sessionsDir = join(root, "codex-sessions");
    mkdirSync(sessionsDir, { recursive: true });
    const adapter = new CodexCliAdapter({ sessionsDir, pollIntervalMs: 15 });

    const histPath = join(sessionsDir, "rollout-multi-dir-hist.jsonl");
    writeFileSync(
      histPath,
      [sessionMeta, relativeToolCall, relativeToolOutput].map((r) => JSON.stringify(r)).join("\n") + "\n",
      "utf8",
    );
    let histErr: unknown;
    try {
      await adapter.readHistory({ ...CodexCliAdapter.descriptorForFile(histPath), workspaceRoot: ws });
    } catch (err) {
      histErr = err;
    }
    expect(histErr).toBeInstanceOf(WorkspaceDriftError);
    expect((histErr as WorkspaceDriftError).offendingPath).toBe(expectedSecondPath);

    // 3. Live mode (CodexCliAdapter.watch): session_meta in initial file, relative call appended live.
    const livePath = join(sessionsDir, "rollout-multi-dir-live.jsonl");
    writeFileSync(livePath, `${JSON.stringify(sessionMeta)}\n`, "utf8");
    const liveEvents: RawAgentEvent[] = [];
    const liveErrors: Error[] = [];
    const stopLive = await adapter.watch(
      { ...CodexCliAdapter.descriptorForFile(livePath), workspaceRoot: ws },
      (ev) => liveEvents.push(ev),
      (err) => liveErrors.push(err),
    );
    try {
      appendFileSync(
        livePath,
        `${JSON.stringify(relativeToolCall)}\n${JSON.stringify(relativeToolOutput)}\n`,
        "utf8",
      );
      await waitFor(() => liveErrors.length > 0);
      expect(liveErrors[0]).toBeInstanceOf(WorkspaceDriftError);
      expect((liveErrors[0] as WorkspaceDriftError).offendingPath).toBe(expectedSecondPath);
      expect(liveEvents).toEqual([]);
    } finally {
      stopLive();
    }

    // 4. Live from_now pre-share completion: session_meta + start before cutoff, completion arrives live.
    const fromNowPath = join(sessionsDir, "rollout-multi-dir-fromnow.jsonl");
    writeFileSync(
      fromNowPath,
      `${JSON.stringify(sessionMeta)}\n${JSON.stringify(relativeToolCall)}\n`,
      "utf8",
    );
    const fromNowEvents: RawAgentEvent[] = [];
    const fromNowErrors: Error[] = [];
    const stopFromNow = await adapter.watch(
      { ...CodexCliAdapter.descriptorForFile(fromNowPath), workspaceRoot: ws },
      (ev) => fromNowEvents.push(ev),
      (err) => fromNowErrors.push(err),
    );
    try {
      appendFileSync(fromNowPath, `${JSON.stringify(relativeToolOutput)}\n`, "utf8");
      await waitFor(() => fromNowErrors.length > 0);
      expect(fromNowErrors[0]).toBeInstanceOf(WorkspaceDriftError);
      expect((fromNowErrors[0] as WorkspaceDriftError).offendingPath).toBe(expectedSecondPath);
      expect(fromNowEvents).toEqual([]);
    } finally {
      stopFromNow();
    }

    // 5. Positive control: safe relative path under BOTH session directories passes history and live watch.
    const safePath = join(sessionsDir, "rollout-multi-dir-safe.jsonl");
    writeFileSync(
      safePath,
      `${JSON.stringify(sessionMeta)}\n${JSON.stringify(safeToolCall)}\n${JSON.stringify(safeToolOutput)}\n`,
      "utf8",
    );
    const safeHist = await adapter.readHistory({ ...CodexCliAdapter.descriptorForFile(safePath), workspaceRoot: ws });
    expect(safeHist).toHaveLength(2);

    const safeLivePath = join(sessionsDir, "rollout-multi-dir-safe-live.jsonl");
    writeFileSync(safeLivePath, `${JSON.stringify(sessionMeta)}\n`, "utf8");
    const safeLiveEvents: RawAgentEvent[] = [];
    const safeLiveErrors: Error[] = [];
    const stopSafe = await adapter.watch(
      { ...CodexCliAdapter.descriptorForFile(safeLivePath), workspaceRoot: ws },
      (ev) => safeLiveEvents.push(ev),
      (err) => safeLiveErrors.push(err),
    );
    try {
      appendFileSync(safeLivePath, `${JSON.stringify(safeToolCall)}\n${JSON.stringify(safeToolOutput)}\n`, "utf8");
      await waitFor(() => safeLiveEvents.length >= 2);
      expect(safeLiveErrors).toEqual([]);
      expect(safeLiveEvents).toHaveLength(2);
    } finally {
      stopSafe();
    }

    // 6. Launcher preview also rejects the two-record escaping transcript via createLineContainmentParser.
    const launcher = new PeekfeedLauncherServer({
      workspaceDir: ws,
      port: 0,
      renderHtml: renderLauncherPickerHtml,
      disableControlFile: true,
      discoverOptions: {
        workspaceDir: ws,
        homeDir: root,
        codexSessionsDir: sessionsDir,
        includeDefaultAgentDirs: false,
      },
    });
    const addr = await launcher.start();
    try {
      const client = await bootstrapClient(addr);
      const discRes = await fetch(`${addr.localUrl}/api/launcher/sessions`, { headers: client.getHeaders });
      expect(discRes.status).toBe(200);
      const discBody = (await discRes.json()) as { sessions: Array<{ pin: string; title: string }> };
      const histPin = discBody.sessions.find((s) => s.title.includes("rollout-multi-dir-hist"))?.pin;
      expect(histPin).toBeDefined();

      const prevRes = await fetch(`${addr.localUrl}/api/launcher/preview`, {
        method: "POST",
        headers: client.postHeaders,
        body: JSON.stringify({ pin: histPin, disclosure: "activity_plus_chat" }),
      });
      expect(prevRes.status).toBe(422);
      expect(((await prevRes.json()) as { code?: string }).code).toBe("workspace_drift");
    } finally {
      await launcher.close();
    }
  });

  test("two-record session_meta with workspace-relative alternate session directory rejects outward-pointing symlink under it in parser, raw evidence, history, and live watch", async () => {
    const root = createTempDir("peekfeed-codex-rel-alt-dir-");
    const ws = join(root, "ws");
    const dirA = join(ws, "dir-a");
    const dirBRel = "dir-b";
    const dirBAbs = join(ws, dirBRel);
    const outside = join(root, "outside");
    mkdirSync(dirA, { recursive: true });
    mkdirSync(dirBAbs, { recursive: true });
    mkdirSync(outside, { recursive: true });

    // Place a legitimate `target.txt` at BOTH workspace root and primary dir-a so dropping the
    // relative base `"dir-b"` would falsely check `ws/target.txt` and accept the record!
    writeFileSync(join(ws, "target.txt"), "root-safe-contents", "utf8");
    writeFileSync(join(dirA, "target.txt"), "dir-a-safe-contents", "utf8");
    writeFileSync(join(dirA, "safe.txt"), "safe-a", "utf8");
    writeFileSync(join(dirBAbs, "safe.txt"), "safe-b", "utf8");
    // Place a regular file at `ws/dir-a/dir-a` to verify relative primary `cwd: "dir-a"` never
    // double-anchors `safe.txt` into `dir-a/dir-a/safe.txt`.
    writeFileSync(join(dirA, "dir-a"), "not-a-directory", "utf8");

    // Outward-pointing symlinks ONLY under the workspace-relative alternate directory `dir-b`.
    writeFileSync(join(outside, "secret.txt"), "SYNTHETIC_OUTSIDE_SECRET", "utf8");
    symlinkSync(join(outside, "secret.txt"), join(dirBAbs, "target.txt"));
    symlinkSync(outside, join(dirBAbs, "link-dir"));

    const sessionMeta = {
      type: "session_meta",
      payload: {
        cwd: dirA,
        workdir: dirBRel,
      },
    };
    const relativeToolCall = {
      type: "response_item",
      payload: {
        type: "function_call",
        name: "read_file",
        call_id: "c-rel-alt-1",
        arguments: JSON.stringify({ path: "target.txt" }),
      },
    };
    const relativeToolOutput = {
      type: "response_item",
      payload: {
        type: "function_call_output",
        call_id: "c-rel-alt-1",
        output: "leaked-output",
      },
    };
    const relativeWorkdirCall = {
      type: "response_item",
      payload: {
        type: "function_call",
        name: "shell",
        call_id: "c-rel-alt-wd",
        arguments: JSON.stringify({ command: ["cat", "secret.txt"], workdir: "link-dir" }),
      },
    };
    const relativePatchCall = {
      type: "response_item",
      payload: {
        type: "function_call",
        name: "apply_patch",
        call_id: "c-rel-alt-patch",
        arguments: JSON.stringify({
          patch: "*** Begin Patch\n*** Update File: target.txt\n@@\n+leak\n*** End Patch",
        }),
      },
    };
    const safeToolCall = {
      type: "response_item",
      payload: {
        type: "function_call",
        name: "read_file",
        call_id: "c-rel-alt-safe",
        arguments: JSON.stringify({ path: "safe.txt" }),
      },
    };
    const safeToolOutput = {
      type: "response_item",
      payload: {
        type: "function_call_output",
        call_id: "c-rel-alt-safe",
        output: "safe-output",
      },
    };

    const expectedRelAltPath = `${dirBRel}/target.txt`;

    // 1. Parser state & raw-line evidence both preserve the composed workspace-relative path.
    const parser = new CodexSessionParser();
    const events = feedCodex(parser, sessionMeta, relativeToolCall, relativeToolOutput);
    expect(parser.activeSessionDirs).toEqual([dirA, dirBRel]);
    expect(events).toHaveLength(2);
    for (const ev of events) {
      expect(ev.context?.extraPaths).toContain(dirBRel);
      expect(ev.context?.extraPaths).toContain(expectedRelAltPath);
      expect(verifyEventWorkspaceContainment(ev, ws)).toEqual({
        allowed: false,
        reason: "workspace_drift",
        offendingPath: expectedRelAltPath,
      });
    }

    const rawEvidence = extractCodexRawLinePathEvidence(
      JSON.stringify(relativeToolCall),
      parser.activeSessionDirs,
    );
    expect(rawEvidence.overflowed).toBe(false);
    expect(rawEvidence.paths).toContain(join(dirA, "target.txt"));
    expect(rawEvidence.paths).toContain(expectedRelAltPath);
    expect(rawEvidence.paths).not.toContain("target.txt");
    expect(verifyPathsWorkspaceContainment(rawEvidence.paths, ws)).toEqual({
      allowed: false,
      reason: "workspace_drift",
      offendingPath: expectedRelAltPath,
    });

    // Relative workdir and apply_patch also compose with the relative alternate session dir.
    const [wdEvent] = feedCodex(new CodexSessionParser(), sessionMeta, relativeWorkdirCall);
    expect(wdEvent?.context?.extraPaths).toContain(`${dirBRel}/link-dir`);
    expect(verifyEventWorkspaceContainment(wdEvent!, ws).allowed).toBe(false);

    const [patchEvent] = feedCodex(new CodexSessionParser(), sessionMeta, relativePatchCall);
    expect(patchEvent?.context?.extraPaths).toContain(expectedRelAltPath);
    expect(verifyEventWorkspaceContainment(patchEvent!, ws).allowed).toBe(false);

    // Relative primary session directory (`cwd: "dir-a"`) also works without double-anchoring.
    const relPrimaryMeta = { type: "session_meta", payload: { cwd: "dir-a", workdir: dirBRel } };
    const relPrimarySafeEvents = feedCodex(new CodexSessionParser(), relPrimaryMeta, safeToolCall, safeToolOutput);
    expect(relPrimarySafeEvents).toHaveLength(2);
    for (const ev of relPrimarySafeEvents) {
      expect(verifyEventWorkspaceContainment(ev, ws)).toEqual({ allowed: true });
    }
    const relPrimaryBadEvents = feedCodex(new CodexSessionParser(), relPrimaryMeta, relativeToolCall);
    expect(relPrimaryBadEvents).toHaveLength(1);
    expect(verifyEventWorkspaceContainment(relPrimaryBadEvents[0]!, ws)).toEqual({
      allowed: false,
      reason: "workspace_drift",
      offendingPath: expectedRelAltPath,
    });

    // 2. History mode (CodexCliAdapter.readHistory): rejects the two-record transcript.
    const sessionsDir = join(root, "codex-sessions");
    mkdirSync(sessionsDir, { recursive: true });
    const adapter = new CodexCliAdapter({ sessionsDir, pollIntervalMs: 15 });

    const histPath = join(sessionsDir, "rollout-rel-alt-hist.jsonl");
    writeFileSync(
      histPath,
      `${JSON.stringify(sessionMeta)}\n${JSON.stringify(relativeToolCall)}\n`,
      "utf8",
    );
    let histErr: unknown;
    try {
      await adapter.readHistory({ ...CodexCliAdapter.descriptorForFile(histPath), workspaceRoot: ws });
    } catch (err) {
      histErr = err;
    }
    expect(histErr).toBeInstanceOf(WorkspaceDriftError);
    expect((histErr as WorkspaceDriftError).offendingPath).toBe(expectedRelAltPath);

    // 3. Live mode (CodexCliAdapter.watch): rejects when the second record arrives live.
    const livePath = join(sessionsDir, "rollout-rel-alt-live.jsonl");
    writeFileSync(livePath, `${JSON.stringify(sessionMeta)}\n`, "utf8");
    const liveEvents: RawAgentEvent[] = [];
    const liveErrors: Error[] = [];
    const stopLive = await adapter.watch(
      { ...CodexCliAdapter.descriptorForFile(livePath), workspaceRoot: ws },
      (ev) => liveEvents.push(ev),
      (err) => liveErrors.push(err),
    );
    try {
      appendFileSync(
        livePath,
        `${JSON.stringify(relativeToolCall)}\n${JSON.stringify(relativeToolOutput)}\n`,
        "utf8",
      );
      await waitFor(() => liveErrors.length > 0);
      expect(liveErrors[0]).toBeInstanceOf(WorkspaceDriftError);
      expect((liveErrors[0] as WorkspaceDriftError).offendingPath).toBe(expectedRelAltPath);
      expect(liveEvents).toEqual([]);
    } finally {
      stopLive();
    }

    // 4. Positive control: safe relative file under both dirA and relative dirB passes history and live.
    const safeHistPath = join(sessionsDir, "rollout-rel-alt-safe-hist.jsonl");
    writeFileSync(
      safeHistPath,
      `${JSON.stringify(sessionMeta)}\n${JSON.stringify(safeToolCall)}\n${JSON.stringify(safeToolOutput)}\n`,
      "utf8",
    );
    const safeHist = await adapter.readHistory({ ...CodexCliAdapter.descriptorForFile(safeHistPath), workspaceRoot: ws });
    expect(safeHist).toHaveLength(2);

    const safeLivePath = join(sessionsDir, "rollout-rel-alt-safe-live.jsonl");
    writeFileSync(safeLivePath, `${JSON.stringify(sessionMeta)}\n`, "utf8");
    const safeLiveEvents: RawAgentEvent[] = [];
    const safeLiveErrors: Error[] = [];
    const stopSafeLive = await adapter.watch(
      { ...CodexCliAdapter.descriptorForFile(safeLivePath), workspaceRoot: ws },
      (ev) => safeLiveEvents.push(ev),
      (err) => safeLiveErrors.push(err),
    );
    try {
      appendFileSync(
        safeLivePath,
        `${JSON.stringify(safeToolCall)}\n${JSON.stringify(safeToolOutput)}\n`,
        "utf8",
      );
      await waitFor(() => safeLiveEvents.length >= 2);
      expect(safeLiveErrors).toEqual([]);
      expect(safeLiveEvents).toHaveLength(2);
    } finally {
      stopSafeLive();
    }
  });
});
