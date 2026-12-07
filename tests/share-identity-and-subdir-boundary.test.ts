import { afterEach, describe, expect, spyOn, test } from "bun:test";
import { randomUUID } from "node:crypto";
import * as fs from "node:fs";
import {
  appendFileSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  realpathSync,
  renameSync,
  rmSync,
  statSync,
  symlinkSync,
  unlinkSync,
  writeFileSync,
} from "node:fs";
import { homedir, tmpdir } from "node:os";
import { dirname, join } from "node:path";
import {
  AntigravityTranscriptAdapter,
  extractAntigravityRawLinePaths,
  extractAntigravityToolCallPathEvidence,
} from "../src/adapters/antigravity.ts";
import { scanCandidatesForBindNonce } from "../src/adapters/bind.ts";
import { ClaudeCodeAdapter, ClaudeSessionParser } from "../src/adapters/claude.ts";
import { CodexCliAdapter } from "../src/adapters/codex.ts";
import { DirectoryConsentStore } from "../src/adapters/consents.ts";
import {
  analyzeDiscoveredSessions,
  discoverSessionsWithMeta,
  pickBestWorkspaceSession,
  resolveExplicitSourcePath,
} from "../src/adapters/discover.ts";
import {
  checkRecordBatchContainment,
  verifyEventWorkspaceContainment,
  WorkspaceDriftError,
} from "../src/adapters/drift-guard.ts";
import { GenericJsonlAdapter } from "../src/adapters/generic.ts";
import {
  JsonlFileTailer,
  readPinnedJsonlFile,
  SourceLostError,
  streamPinnedJsonlPrefixForHandoff,
} from "../src/adapters/jsonl-tailer.ts";
import {
  attachTranscriptShareSource,
  runShare,
  verifyPinnedWorkspaceIdentity,
} from "../src/cli.ts";
import type { RawAgentEvent } from "../src/core/model.ts";
import { PeekfeedLauncherServer } from "../src/server/launcher.ts";
import { WorkspaceSensorAdapter } from "../src/adapters/workspace-sensor.ts";

const tempDirs: string[] = [];

function createTempDir(prefix: string): string {
  const dir = mkdtempSync(join(tmpdir(), prefix));
  tempDirs.push(dir);
  return realpathSync.native(dir);
}

afterEach(() => {
  while (tempDirs.length > 0) {
    const dir = tempDirs.pop()!;
    rmSync(dir, { recursive: true, force: true });
  }
});

function claudeLine(record: Record<string, unknown>): string {
  return `${JSON.stringify(record)}\n`;
}

function antigravityPlannerLine(args: Record<string, unknown>, content = ""): string {
  return `${JSON.stringify({
    type: "PLANNER_RESPONSE",
    content,
    tool_calls: [{ name: "read_file", args }],
  })}\n`;
}

async function waitFor(predicate: () => Promise<boolean> | boolean, timeoutMs = 4000): Promise<void> {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    if (await predicate()) return;
    await new Promise((r) => setTimeout(r, 25));
  }
  throw new Error(`Timed out after ${timeoutMs}ms waiting for condition`);
}

function replaceFileAtomically(targetPath: string, stagingPath: string, content: string): void {
  const originalStat = statSync(targetPath);
  writeFileSync(stagingPath, content, "utf8");
  const stagingStat = statSync(stagingPath);
  expect(stagingStat.dev === originalStat.dev && stagingStat.ino === originalStat.ino).toBe(false);
  renameSync(stagingPath, targetPath);
}

describe("Finding 1: CLI share and adapters preserve verified file identity across selection and startup", () => {
  test("ClaudeCodeAdapter, CodexCliAdapter, AntigravityTranscriptAdapter, and GenericJsonlAdapter reject rotated/symlinked files on pinned readHistory() and watch()", async () => {
    const root = createTempDir("peekfeed-adapter-pin-");
    const brainDir = join(root, "brain");
    mkdirSync(brainDir, { recursive: true });

    const cases = [
      {
        name: "claude",
        path: join(root, "claude-session.jsonl"),
        original: claudeLine({
          type: "assistant",
          timestamp: "2026-12-07T00:00:00.000Z",
          message: { content: [{ type: "text", text: "original claude history" }] },
        }),
        replacement: claudeLine({
          type: "assistant",
          timestamp: "2026-12-07T00:00:01.000Z",
          message: { content: [{ type: "text", text: "REPLACED CLAUDE SECRET" }] },
        }),
        makeAdapter: () => new ClaudeCodeAdapter({ pollIntervalMs: 20 }),
        makeDescriptor: (p: string) => ClaudeCodeAdapter.descriptorForFile(p),
      },
      {
        name: "codex",
        path: join(root, "codex-rollout.jsonl"),
        original: `${JSON.stringify({
          timestamp: "2026-12-07T00:00:00.000Z",
          type: "event_msg",
          payload: { type: "agent_message", message: "original codex history" },
        })}\n`,
        replacement: `${JSON.stringify({
          timestamp: "2026-12-07T00:00:01.000Z",
          type: "event_msg",
          payload: { type: "agent_message", message: "REPLACED CODEX SECRET" },
        })}\n`,
        makeAdapter: () => new CodexCliAdapter({ pollIntervalMs: 20 }),
        makeDescriptor: (p: string) => CodexCliAdapter.descriptorForFile(p),
      },
      {
        name: "antigravity",
        path: join(brainDir, "conv-ag", ".system_generated", "logs", "transcript.jsonl"),
        original: `${JSON.stringify({ type: "USER_INPUT", content: "original antigravity history" })}\n`,
        replacement: `${JSON.stringify({ type: "USER_INPUT", content: "REPLACED ANTIGRAVITY SECRET" })}\n`,
        makeAdapter: () => new AntigravityTranscriptAdapter({ brainDir, pollIntervalMs: 20 }),
        makeDescriptor: (p: string) => AntigravityTranscriptAdapter.descriptorForFile(p),
      },
      {
        name: "generic",
        path: join(root, "generic-stream.jsonl"),
        original: `${JSON.stringify({
          id: "g-1",
          ts: 1_700_000_000_000,
          kind: "message",
          role: "assistant",
          text: "original generic history",
        })}\n`,
        replacement: `${JSON.stringify({
          id: "g-2",
          ts: 1_700_000_001_000,
          kind: "message",
          role: "assistant",
          text: "REPLACED GENERIC SECRET",
        })}\n`,
        makeAdapter: () => new GenericJsonlAdapter({ pollIntervalMs: 20 }),
        makeDescriptor: (p: string) => GenericJsonlAdapter.descriptorForFile(p),
      },
    ];

    for (const item of cases) {
      mkdirSync(dirname(item.path), { recursive: true });
      writeFileSync(item.path, item.original, "utf8");
      const origStat = statSync(item.path);
      const adapter = item.makeAdapter();
      const pinnedDescriptor = {
        ...item.makeDescriptor(item.path),
        pinnedDev: origStat.dev,
        pinnedIno: origStat.ino,
      };

      // Positive control: matching (dev, ino) reads original history cleanly.
      const history = await adapter.readHistory(pinnedDescriptor);
      expect(history).toHaveLength(1);
      expect(JSON.stringify(history)).toContain(`original ${item.name} history`);

      // Mismatched pinnedDev rejects before reading history.
      await expect(
        adapter.readHistory({ ...pinnedDescriptor, pinnedDev: origStat.dev + 1 }),
      ).rejects.toThrow(SourceLostError);

      // Atomically rotate the transcript to a new inode; BOTH readHistory and watch must reject.
      replaceFileAtomically(item.path, join(root, `${item.name}-replacement.jsonl`), item.replacement);
      await expect(adapter.readHistory(pinnedDescriptor)).rejects.toThrow(SourceLostError);
      await expect(adapter.watch(pinnedDescriptor, () => {})).rejects.toThrow(SourceLostError);

      // Replace the transcript with a symlink; BOTH readHistory and watch must reject.
      const decoyTarget = join(root, `${item.name}-decoy.jsonl`);
      writeFileSync(decoyTarget, item.replacement, "utf8");
      rmSync(item.path);
      symlinkSync(decoyTarget, item.path, "file");
      await expect(adapter.readHistory(pinnedDescriptor)).rejects.toThrow();
      await expect(adapter.watch(pinnedDescriptor, () => {})).rejects.toThrow();

      // Verify readHistory() -> watch() handoff pins (dev, ino) even when descriptor had no explicit pin,
      // AND retains that identity across failed watch() retries so a second watch() STILL rejects the replacement.
      rmSync(item.path);
      writeFileSync(item.path, item.original, "utf8");
      const unpinnedDesc = item.makeDescriptor(item.path);
      const unpinnedHistory = await adapter.readHistory(unpinnedDesc);
      expect(unpinnedHistory).toHaveLength(1);
      replaceFileAtomically(item.path, join(root, `${item.name}-handoff-swap.jsonl`), item.replacement);
      const leakedEvents: RawAgentEvent[] = [];
      await expect(adapter.watch(unpinnedDesc, (ev) => leakedEvents.push(ev))).rejects.toThrow(SourceLostError);
      // Retry watch() on the exact same unpinned descriptor after rejection: must STILL reject and publish nothing.
      await expect(adapter.watch(unpinnedDesc, (ev) => leakedEvents.push(ev))).rejects.toThrow(SourceLostError);
      appendFileSync(item.path, item.replacement, "utf8");
      await expect(adapter.watch(unpinnedDesc, (ev) => leakedEvents.push(ev))).rejects.toThrow(SourceLostError);
      expect(leakedEvents).toEqual([]);

      // Verify same-inode in-place prefix rewrite on an unpinned descriptor ALSO rejects on BOTH first and second watch().
      rmSync(item.path);
      writeFileSync(item.path, item.original, "utf8");
      const inplaceDesc = item.makeDescriptor(item.path);
      const inplaceHistory = await adapter.readHistory(inplaceDesc);
      expect(inplaceHistory).toHaveLength(1);
      const rewrittenSameLen = item.original.replace("original", "TAMPERED");
      expect(Buffer.byteLength(rewrittenSameLen)).toBe(Buffer.byteLength(item.original));
      const rwFd = fs.openSync(item.path, "r+");
      try {
        fs.writeSync(rwFd, rewrittenSameLen, 0, "utf8");
      } finally {
        fs.closeSync(rwFd);
      }
      const inplaceLeaked: RawAgentEvent[] = [];
      await expect(adapter.watch(inplaceDesc, (ev) => inplaceLeaked.push(ev))).rejects.toThrow(SourceLostError);
      await expect(adapter.watch(inplaceDesc, (ev) => inplaceLeaked.push(ev))).rejects.toThrow(SourceLostError);
      expect(inplaceLeaked).toEqual([]);

      // Positive control: a fresh readHistory() establishes a new valid handoff and subsequent watch() succeeds.
      rmSync(item.path);
      writeFileSync(item.path, item.original, "utf8");
      const freshHistory = await adapter.readHistory(unpinnedDesc);
      expect(freshHistory).toHaveLength(1);
      const liveAfterFresh: RawAgentEvent[] = [];
      const stopFresh = await adapter.watch(unpinnedDesc, (ev) => liveAfterFresh.push(ev));
      try {
        appendFileSync(item.path, item.original, "utf8");
        await waitFor(() => liveAfterFresh.length >= 1);
      } finally {
        await stopFresh();
      }

      // Partial initial-drain failure where the transcript is tampered in-place before checkpoint capture
      // invalidates the checkpoint so retrying watch() fails closed with SourceLostError until a fresh readHistory().
      rmSync(item.path);
      writeFileSync(item.path, item.original, "utf8");
      const partialDesc = item.makeDescriptor(item.path);
      expect(await adapter.readHistory(partialDesc)).toHaveLength(1);
      appendFileSync(item.path, item.original, "utf8");
      await expect(
        adapter.watch(partialDesc, () => {
          const tamperFd = fs.openSync(item.path, "r+");
          try {
            fs.writeSync(tamperFd, Buffer.from("X"), 0, 1, 0);
          } finally {
            fs.closeSync(tamperFd);
          }
          throw new Error("synthetic-initial-drain-callback-error");
        }),
      ).rejects.toThrow("synthetic-initial-drain-callback-error");
      const retryAfterPartial: RawAgentEvent[] = [];
      await expect(
        adapter.watch(partialDesc, (ev) => retryAfterPartial.push(ev)),
      ).rejects.toThrow(SourceLostError);
      expect(retryAfterPartial).toEqual([]);
    }
  });

  test("runShare rejects transcript rotation after auto-discovery and before adapter startup in BOTH live and --all modes", async () => {
    const root = createTempDir("peekfeed-cli-auto-rotate-");
    const workspaceDir = join(root, "workspace");
    const claudeProjectsDir = join(root, "claude-projects");
    const projectBucket = join(claudeProjectsDir, "proj-1");
    mkdirSync(workspaceDir, { recursive: true });
    mkdirSync(projectBucket, { recursive: true });

    const transcriptPath = join(projectBucket, "sess-auto.jsonl");
    const originalContent = [
      claudeLine({
        type: "user",
        cwd: workspaceDir,
        timestamp: "2026-12-07T01:00:00.000Z",
        message: { content: "Original workspace prompt" },
      }),
      claudeLine({
        type: "assistant",
        cwd: workspaceDir,
        timestamp: "2026-12-07T01:00:01.000Z",
        message: { content: [{ type: "text", text: "Original verified reply" }] },
      }),
    ].join("");
    const replacementContent = claudeLine({
      type: "assistant",
      cwd: workspaceDir,
      timestamp: "2026-12-07T01:00:02.000Z",
      message: { content: [{ type: "text", text: "UNTRUSTED ROTATED TRANSCRIPT PAYLOAD" }] },
    });

    for (const shareAll of [false, true]) {
      writeFileSync(transcriptPath, originalContent, "utf8");
      let readyCalled = false;
      let err: unknown;
      try {
        await runShare(
          {
            workspace: workspaceDir,
            all: shareAll,
            "no-tui": true,
            "no-default-dirs": true,
            port: "0",
          },
          {
            discoverOptions: {
              homeDir: root,
              claudeProjectsDir,
              includeDefaultAgentDirs: false,
            },
            hostMetaBaseDir: root,
            onSessionSelected: (selected) => {
              expect(selected.agent).toBe("claude");
              expect(selected.sourceLocation).toBe(transcriptPath);
              expect(selected.dev).toBeTypeOf("number");
              expect(selected.ino).toBeTypeOf("number");
              replaceFileAtomically(
                transcriptPath,
                join(root, `auto-rotated-${shareAll ? "all" : "live"}.jsonl`),
                replacementContent,
              );
            },
            onShareReady: () => {
              readyCalled = true;
            },
          },
        );
      } catch (caught) {
        err = caught;
      }
      expect(readyCalled).toBe(false);
      expect(err).toBeInstanceOf(SourceLostError);
    }

    // Positive control: without rotation, --all reads and shares the verified original history.
    writeFileSync(transcriptPath, originalContent, "utf8");
    let sharedEventsText = "";
    await runShare(
      {
        workspace: workspaceDir,
        all: true,
        "no-tui": true,
        "no-default-dirs": true,
        port: "0",
      },
      {
        discoverOptions: {
          homeDir: root,
          claudeProjectsDir,
          includeDefaultAgentDirs: false,
        },
        hostMetaBaseDir: root,
        onShareReady: ({ session }) => {
          sharedEventsText = JSON.stringify(session.getHostPreviewEvents());
        },
      },
    );
    expect(sharedEventsText).toContain("Original verified reply");
    expect(sharedEventsText).not.toContain("UNTRUSTED ROTATED TRANSCRIPT PAYLOAD");
  });

  test("runShare rejects transcript rotation after --bind nonce selection and before adapter startup in BOTH live and --all modes", async () => {
    const root = createTempDir("peekfeed-cli-bind-rotate-");
    const workspaceDir = join(root, "workspace");
    const claudeProjectsDir = join(root, "claude-projects");
    const projectBucket = join(claudeProjectsDir, "proj-bind");
    mkdirSync(workspaceDir, { recursive: true });
    mkdirSync(projectBucket, { recursive: true });

    const transcriptPath = join(projectBucket, "sess-bind.jsonl");
    const replacementContent = claudeLine({
      type: "assistant",
      cwd: workspaceDir,
      timestamp: "2026-12-07T02:00:05.000Z",
      message: { content: [{ type: "text", text: "HIJACKED AFTER NONCE BIND" }] },
    });

    for (const shareAll of [false, true]) {
      writeFileSync(
        transcriptPath,
        claudeLine({
          type: "user",
          cwd: workspaceDir,
          timestamp: "2026-12-07T02:00:00.000Z",
          message: { content: "Initial bound session message" },
        }),
        "utf8",
      );

      let readyCalled = false;
      let err: unknown;
      try {
        await runShare(
          {
            workspace: workspaceDir,
            bind: true,
            "bind-timeout": "5s",
            all: shareAll,
            "no-tui": true,
            "no-default-dirs": true,
            port: "0",
          },
          {
            discoverOptions: {
              homeDir: root,
              claudeProjectsDir,
              includeDefaultAgentDirs: false,
            },
            bindPollIntervalMs: 20,
            hostMetaBaseDir: root,
            onBindNonceGenerated: (nonce) => {
              appendFileSync(
                transcriptPath,
                claudeLine({
                  type: "assistant",
                  cwd: workspaceDir,
                  timestamp: "2026-12-07T02:00:01.000Z",
                  message: {
                    content: [
                      {
                        type: "tool_use",
                        id: "tool-bind-1",
                        name: "Bash",
                        input: { command: `echo ${nonce}` },
                      },
                    ],
                  },
                }) +
                  claudeLine({
                    type: "user",
                    cwd: workspaceDir,
                    timestamp: "2026-12-07T02:00:02.000Z",
                    message: {
                      content: [
                        {
                          type: "tool_result",
                          tool_use_id: "tool-bind-1",
                          content: `${nonce}\n`,
                        },
                      ],
                    },
                  }),
                "utf8",
              );
            },
            onSessionSelected: (selected) => {
              expect(selected.agent).toBe("claude");
              expect(selected.sourceLocation).toBe(transcriptPath);
              replaceFileAtomically(
                transcriptPath,
                join(root, `bind-rotated-${shareAll ? "all" : "live"}.jsonl`),
                replacementContent,
              );
            },
            onShareReady: () => {
              readyCalled = true;
            },
          },
        );
      } catch (caught) {
        err = caught;
      }

      expect(readyCalled).toBe(false);
      expect(err).toBeInstanceOf(SourceLostError);
    }
  });

  test("attachTranscriptShareSource rejects workspace directory swap and emits zero events on failure", async () => {
    const root = createTempDir("peekfeed-attach-ws-swap-");
    const wsOriginal = join(root, "ws");
    const wsReplacement = join(root, "ws-other");
    mkdirSync(wsOriginal, { recursive: true });
    mkdirSync(wsReplacement, { recursive: true });

    const transcriptPath = join(root, "claude.jsonl");
    writeFileSync(
      transcriptPath,
      claudeLine({
        type: "assistant",
        cwd: wsOriginal,
        timestamp: "2026-12-07T03:00:00.000Z",
        message: { content: [{ type: "text", text: "Should not emit if workspace swapped" }] },
      }),
      "utf8",
    );
    const fileStat = statSync(transcriptPath);
    const wsStat = statSync(wsOriginal);

    // Swap workspace directory to a different inode.
    renameSync(wsOriginal, join(root, "ws-moved"));
    renameSync(wsReplacement, wsOriginal);

    const received: RawAgentEvent[] = [];
    await expect(
      attachTranscriptShareSource(
        {
          agent: "claude",
          sessionPath: transcriptPath,
          pinnedDev: fileStat.dev,
          pinnedIno: fileStat.ino,
          requireCanonicalPath: true,
          boundWorkspaceDir: wsOriginal,
          pinnedWsDev: wsStat.dev,
          pinnedWsIno: wsStat.ino,
        },
        {
          shareAll: true,
          onEvent: (ev) => received.push(ev),
        },
      ),
    ).rejects.toThrow(SourceLostError);
    expect(received).toEqual([]);
  });
});

describe("Finding 2: Antigravity subdirectory workspace match pins live boundary instead of widening to ancestor Git root", () => {
  test("discovery, explicit resolution, and live launcher guard pin containment to repo/service-a and block subsequent repo/service-b drift", async () => {
    const root = createTempDir("peekfeed-ag-subdir-boundary-");
    const repoDir = join(root, "repo");
    const serviceA = join(repoDir, "service-a");
    const serviceB = join(repoDir, "service-b");
    const brainDir = join(root, "brain");
    const configDir = join(root, "config", "peekfeed");

    mkdirSync(join(repoDir, ".git"), { recursive: true, mode: 0o755 });
    mkdirSync(join(serviceA, "src"), { recursive: true, mode: 0o755 });
    mkdirSync(join(serviceB, "src"), { recursive: true });
    mkdirSync(brainDir, { recursive: true });

    const fileInA = join(serviceA, "src", "a.ts");
    const fileInA2 = join(serviceA, "src", "a2.ts");
    const fileInB = join(serviceB, "src", "b.ts");
    writeFileSync(fileInA, "export const a = 1;\n", "utf8");
    writeFileSync(fileInA2, "export const a2 = 2;\n", "utf8");
    writeFileSync(fileInB, "export const secretB = 'service-b-only';\n", "utf8");

    const transcriptPath = join(brainDir, "conv-service-a", ".system_generated", "logs", "transcript.jsonl");
    mkdirSync(dirname(transcriptPath), { recursive: true });
    writeFileSync(
      transcriptPath,
      antigravityPlannerLine({ Cwd: serviceA, Path: fileInA }, "Working strictly inside service-a"),
      "utf8",
    );

    const consentStore = new DirectoryConsentStore({ configDir, homeDir: root });
    consentStore.grant("antigravity", brainDir);

    const serviceAStat = statSync(serviceA);
    const repoStat = statSync(repoDir);
    expect(serviceAStat.ino).not.toBe(repoStat.ino);

    // 1. Discovery from repo/service-a must match AND pin resolvedWorkspaceDir/wsDev/wsIno to repo/service-a (NOT repo).
    const discovered = await discoverSessionsWithMeta({
      workspaceDir: serviceA,
      consentStore,
      includeDefaultAgentDirs: false,
      homeDir: root,
    });
    expect(discovered.truncated).toBe(false);
    expect(discovered.sessions).toHaveLength(1);
    expect(discovered.sessions[0]).toMatchObject({
      agent: "antigravity",
      matchesWorkspace: true,
      resolvable: true,
      resolvedWorkspaceDir: serviceA,
      wsDev: serviceAStat.dev,
      wsIno: serviceAStat.ino,
      workspaceHint: "service-a",
    });

    // 2. Manual explicit resolution from repo/service-a must also pin to repo/service-a (NOT repo).
    const explicitResolved = await resolveExplicitSourcePath(transcriptPath, {
      workspaceDir: serviceA,
      consentStore,
      homeDir: root,
    });
    expect(explicitResolved).toMatchObject({
      agent: "antigravity",
      matchesWorkspace: true,
      resolvable: true,
      resolvedWorkspaceDir: serviceA,
      wsDev: serviceAStat.dev,
      wsIno: serviceAStat.ino,
      workspaceHint: "service-a",
    });

    // 3. Start launcher in repo/service-a and verify live drift guard enforces repo/service-a boundary.
    const launcher = new PeekfeedLauncherServer({
      workspaceDir: serviceA,
      port: 0,
      controlFilePath: join(root, "launcher.json"),
      consentStore,
      discoverOptions: {
        workspaceDir: serviceA,
        includeDefaultAgentDirs: false,
        homeDir: root,
      },
    });
    const started = await launcher.start();
    try {
      const bootstrapToken = new URL(started.launcherUrl).hash.replace(/^#bootstrap=/, "");
      const exchangeRes = await fetch(`${started.localUrl}/api/launcher/bootstrap`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Origin: started.localUrl,
          "Sec-Fetch-Site": "same-origin",
        },
        body: JSON.stringify({ bootstrap: bootstrapToken }),
      });
      expect(exchangeRes.status).toBe(200);
      const { sessionBearer } = (await exchangeRes.json()) as { sessionBearer: string };

      const authHeaders = {
        Authorization: `Bearer ${sessionBearer}`,
        "Content-Type": "application/json",
        Origin: started.localUrl,
        "Sec-Fetch-Site": "same-origin",
      };

      const sessionsRes = await fetch(`${started.localUrl}/api/launcher/sessions`, {
        headers: { Authorization: `Bearer ${sessionBearer}` },
      });
      expect(sessionsRes.status).toBe(200);
      const snapshot = (await sessionsRes.json()) as {
        sessions: Array<{ pin: string; title: string; matchesWorkspace: boolean; resolvable: boolean }>;
      };
      const targetSession = snapshot.sessions.find((s) => s.title.includes("conv-service-a"));
      expect(targetSession).toBeDefined();
      expect(targetSession).toMatchObject({
        matchesWorkspace: true,
        resolvable: true,
      });

      const startRes = await fetch(`${started.localUrl}/api/launcher/start`, {
        method: "POST",
        headers: authHeaders,
        body: JSON.stringify({
          clientRequestId: randomUUID(),
          target: { kind: "discovered", pin: targetSession!.pin },
          admissionMode: "auto",
          online: false,
          shareAll: false,
        }),
      });
      expect(startRes.status).toBe(200);
      const activeShare = (await startRes.json()) as { shareUrl: string; paused: boolean };
      expect(activeShare.paused).toBe(false);

      // Connect an approved guest to inspect what actually streams out.
      const knockRes = await fetch(`${activeShare.shareUrl}/api/knock`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ guestName: "Verifier", agentName: "test-agent" }),
      });
      expect(knockRes.status).toBe(201);
      const { guestToken } = (await knockRes.json()) as { guestToken: string };

      const fetchGuestEvents = async (): Promise<Array<{ kind: string; payload: Record<string, unknown> }>> => {
        const res = await fetch(`${activeShare.shareUrl}/api/stream/events`, {
          headers: { Authorization: `Bearer ${guestToken}` },
        });
        expect(res.status).toBe(200);
        const data = (await res.json()) as { events: Array<{ kind: string; payload: Record<string, unknown> }> };
        return data.events;
      };

      // Append an in-boundary live event referencing repo/service-a/src/a2.ts -> must pass through.
      appendFileSync(
        transcriptPath,
        antigravityPlannerLine({ Cwd: serviceA, Path: fileInA2 }, "Editing inside service-a"),
        "utf8",
      );
      await waitFor(async () => {
        const events = await fetchGuestEvents();
        return JSON.stringify(events).includes("Editing inside service-a");
      });

      // Append an out-of-boundary live event referencing sibling repo/service-b/src/b.ts ->
      // live workspace drift guard must pause the share and NEVER emit the service-b event.
      appendFileSync(
        transcriptPath,
        antigravityPlannerLine({ Cwd: serviceB, Path: fileInB }, "LEAKED SIBLING SERVICE-B EVENT"),
        "utf8",
      );
      await waitFor(async () => {
        const statusRes = await fetch(`${started.localUrl}/api/launcher/active`, {
          headers: { Authorization: `Bearer ${sessionBearer}` },
        });
        expect(statusRes.status).toBe(200);
        const status = (await statusRes.json()) as {
          active: boolean;
          share?: { paused: boolean; pauseReason: string | null };
        };
        return status.share?.paused === true && status.share?.pauseReason === "workspace_drift";
      });

      const finalEvents = await fetchGuestEvents();
      const serializedEvents = JSON.stringify(finalEvents);
      expect(serializedEvents).toContain("Editing inside service-a");
      expect(serializedEvents).not.toContain("LEAKED SIBLING SERVICE-B EVENT");
      expect(serializedEvents).not.toContain("service-b");
    } finally {
      await launcher.close();
    }

    // 4. After the transcript touches repo/service-b, re-discovering from repo/service-a must no longer match,
    // while discovering from the repo root itself still matches with resolvedWorkspaceDir === repoDir.
    const rediscoveredFromA = await discoverSessionsWithMeta({
      workspaceDir: serviceA,
      consentStore,
      includeDefaultAgentDirs: false,
      homeDir: root,
    });
    expect(rediscoveredFromA.sessions[0]).toMatchObject({
      matchesWorkspace: false,
      resolvedWorkspaceDir: repoDir,
    });

    const rediscoveredFromRepo = await discoverSessionsWithMeta({
      workspaceDir: repoDir,
      consentStore,
      includeDefaultAgentDirs: false,
      homeDir: root,
    });
    expect(rediscoveredFromRepo.sessions[0]).toMatchObject({
      matchesWorkspace: true,
      resolvedWorkspaceDir: repoDir,
      wsDev: repoStat.dev,
      wsIno: repoStat.ino,
    });
  });
});

describe("Astra re-review regressions: first-drain source loss, 64-bit inode precision, and synthetic homeDir isolation", () => {
  test("Finding 1: rotation after tailer opens fd and before first live drain finishes rejects startup in BOTH live and --all modes with ZERO events emitted", async () => {
    const root = createTempDir("peekfeed-first-drain-rotate-");
    const workspaceDir = join(root, "workspace");
    const claudeProjectsDir = join(root, "claude-projects");
    const projectBucket = join(claudeProjectsDir, "proj-drain");
    mkdirSync(workspaceDir, { recursive: true });
    mkdirSync(projectBucket, { recursive: true });

    const transcriptPath = join(projectBucket, "sess-drain.jsonl");
    const originalContent = [
      claudeLine({
        type: "user",
        cwd: workspaceDir,
        timestamp: "2026-12-07T04:00:00.000Z",
        message: { content: "Original prompt before first drain" },
      }),
      claudeLine({
        type: "assistant",
        cwd: workspaceDir,
        timestamp: "2026-12-07T04:00:01.000Z",
        message: { content: [{ type: "text", text: "Original history that MUST NOT emit on startup drain loss" }] },
      }),
    ].join("");
    const replacementContent = claudeLine({
      type: "assistant",
      cwd: workspaceDir,
      timestamp: "2026-12-07T04:00:02.000Z",
      message: { content: [{ type: "text", text: "ROTATED BEFORE FIRST LIVE DRAIN" }] },
    });

    for (const shareAll of [false, true]) {
      writeFileSync(transcriptPath, originalContent, "utf8");
      const origStat = statSync(transcriptPath, { bigint: true });
      const origStart = JsonlFileTailer.prototype.start;
      let rotatedBeforeDrain = false;
      const startSpy = spyOn(JsonlFileTailer.prototype, "start").mockImplementation(function (
        this: JsonlFileTailer,
        onLine,
        onError,
      ) {
        if (!rotatedBeforeDrain) {
          rotatedBeforeDrain = true;
          replaceFileAtomically(
            transcriptPath,
            join(root, `drain-rotated-${shareAll ? "all" : "live"}.jsonl`),
            replacementContent,
          );
        }
        return origStart.call(this, onLine, onError);
      });

      const received: RawAgentEvent[] = [];
      const errors: Error[] = [];
      try {
        await expect(
          attachTranscriptShareSource(
            {
              agent: "claude",
              sessionPath: transcriptPath,
              pinnedDev: origStat.dev,
              pinnedIno: origStat.ino,
              requireCanonicalPath: true,
              pollIntervalMs: 20,
            },
            {
              shareAll,
              onEvent: (ev) => received.push(ev),
              onError: (err) => errors.push(err),
            },
          ),
        ).rejects.toThrow(SourceLostError);
      } finally {
        startSpy.mockRestore();
      }
      expect(rotatedBeforeDrain).toBe(true);
      expect(received).toEqual([]);
      expect(errors).toEqual([]);
    }

    // Verify end-to-end runShare() also rejects without reporting readiness or publishing buffered history.
    for (const shareAll of [false, true]) {
      writeFileSync(transcriptPath, originalContent, "utf8");
      const origStart = JsonlFileTailer.prototype.start;
      let rotatedBeforeDrain = false;
      const startSpy = spyOn(JsonlFileTailer.prototype, "start").mockImplementation(function (
        this: JsonlFileTailer,
        onLine,
        onError,
      ) {
        if (!rotatedBeforeDrain) {
          rotatedBeforeDrain = true;
          replaceFileAtomically(
            transcriptPath,
            join(root, `runshare-drain-rotated-${shareAll ? "all" : "live"}.jsonl`),
            replacementContent,
          );
        }
        return origStart.call(this, onLine, onError);
      });

      let readyCalled = false;
      let caught: unknown;
      try {
        await runShare(
          {
            workspace: workspaceDir,
            all: shareAll,
            "no-tui": true,
            "no-default-dirs": true,
            port: "0",
          },
          {
            discoverOptions: {
              homeDir: root,
              claudeProjectsDir,
              includeDefaultAgentDirs: false,
            },
            hostMetaBaseDir: root,
            onShareReady: () => {
              readyCalled = true;
            },
          },
        );
      } catch (err) {
        caught = err;
      } finally {
        startSpy.mockRestore();
      }
      expect(rotatedBeforeDrain).toBe(true);
      expect(readyCalled).toBe(false);
      expect(caught).toBeInstanceOf(SourceLostError);
    }

    // Defense-in-depth: even if an adapter invokes onError during watch() and returns normally
    // without throwing, attachTranscriptShareSource must stop the watcher, reject, and emit ZERO events.
    for (const shareAll of [false, true]) {
      writeFileSync(transcriptPath, originalContent, "utf8");
      const origStat = statSync(transcriptPath, { bigint: true });
      let stopCalled = false;
      const watchSpy = spyOn(ClaudeCodeAdapter.prototype, "watch").mockImplementation(
        async (_session, _onEvent, onError) => {
          onError?.(new SourceLostError("Synthetic startup onError during watch"));
          return () => {
            stopCalled = true;
          };
        },
      );

      const received: RawAgentEvent[] = [];
      const errors: Error[] = [];
      try {
        await expect(
          attachTranscriptShareSource(
            {
              agent: "claude",
              sessionPath: transcriptPath,
              pinnedDev: origStat.dev,
              pinnedIno: origStat.ino,
              requireCanonicalPath: true,
            },
            {
              shareAll,
              onEvent: (ev) => received.push(ev),
              onError: (err) => errors.push(err),
            },
          ),
        ).rejects.toThrow(SourceLostError);
      } finally {
        watchSpy.mockRestore();
      }
      expect(stopCalled).toBe(true);
      expect(received).toEqual([]);
      expect(errors).toEqual([]);
    }
  });

  test("Finding 2: adjacent 64-bit inode values (9007199254740992n vs 9007199254740993n) are preserved losslessly and distinguished for BOTH transcript file pins and workspace directory pins", async () => {
    const INO_A = 9007199254740992n; // 2^53
    const INO_B = 9007199254740993n; // 2^53 + 1 (rounds to 9007199254740992 as JS number)
    const DEV_64 = 9007199254740995n;
    expect(Number(INO_A)).toBe(Number(INO_B)); // Sanity check: JS number loses precision here.

    const root = createTempDir("peekfeed-64bit-inode-");
    const workspaceDir = join(root, "workspace");
    const claudeProjectsDir = join(root, "claude-projects");
    const projectBucket = join(claudeProjectsDir, "proj-64");
    const configDir = join(root, "config", "peekfeed");
    mkdirSync(workspaceDir, { recursive: true });
    mkdirSync(projectBucket, { recursive: true });

    const transcriptPath = join(projectBucket, "sess-64.jsonl");
    const workspaceGenericPath = join(workspaceDir, "explicit-64.jsonl");
    const nonce = "pf-bind-64a1b2c3d4e5";
    writeFileSync(
      transcriptPath,
      claudeLine({
        type: "user",
        cwd: workspaceDir,
        timestamp: "2026-12-07T05:00:00.000Z",
        message: { content: "64-bit inode session" },
      }) +
        claudeLine({
          type: "assistant",
          cwd: workspaceDir,
          timestamp: "2026-12-07T05:00:01.000Z",
          message: {
            content: [
              {
                type: "tool_use",
                id: "tool-64",
                name: "Bash",
                input: { command: `echo ${nonce}` },
              },
            ],
          },
        }) +
        claudeLine({
          type: "user",
          cwd: workspaceDir,
          timestamp: "2026-12-07T05:00:02.000Z",
          message: {
            content: [{ type: "tool_result", tool_use_id: "tool-64", content: `${nonce}\n` }],
          },
        }),
      "utf8",
    );

    const realLstat = fs.lstatSync;
    const realStat = fs.statSync;
    const realFstat = fs.fstatSync;
    const realOpen = fs.openSync;
    const realClose = fs.closeSync;

    let currentFileIno = INO_A;
    let currentWsIno = INO_A;
    const transcriptFds = new Set<number>();

    const patchBigIntStat = (
      stat: fs.Stats | fs.BigIntStats | undefined,
      options: unknown,
      target: "file" | "ws",
    ) => {
      if (
        stat &&
        options &&
        typeof options === "object" &&
        "bigint" in options &&
        (options as { bigint?: boolean }).bigint
      ) {
        const bigStat = stat as fs.BigIntStats;
        bigStat.dev = DEV_64;
        bigStat.ino = target === "file" ? currentFileIno : currentWsIno;
      }
      return stat;
    };

    const isPatchedFile = (p: fs.PathLike) => String(p) === transcriptPath || String(p) === workspaceGenericPath;
    const openSpy = spyOn(fs, "openSync").mockImplementation((p, flags, mode) => {
      const fd = realOpen(p, flags as fs.OpenMode, mode);
      if (isPatchedFile(p)) {
        transcriptFds.add(fd);
      }
      return fd;
    });
    const closeSpy = spyOn(fs, "closeSync").mockImplementation((fd) => {
      transcriptFds.delete(fd);
      return realClose(fd);
    });
    const lstatSpy = spyOn(fs, "lstatSync").mockImplementation((p, options) => {
      const st = realLstat(p, options as Parameters<typeof realLstat>[1]);
      if (isPatchedFile(p)) return patchBigIntStat(st, options, "file") as typeof st;
      if (String(p) === workspaceDir) return patchBigIntStat(st, options, "ws") as typeof st;
      return st;
    });
    const statSpy = spyOn(fs, "statSync").mockImplementation((p, options) => {
      const st = realStat(p, options as Parameters<typeof realStat>[1]);
      if (isPatchedFile(p)) return patchBigIntStat(st, options, "file") as typeof st;
      if (String(p) === workspaceDir) return patchBigIntStat(st, options, "ws") as typeof st;
      return st;
    });
    const fstatSpy = spyOn(fs, "fstatSync").mockImplementation((fd, options) => {
      const st = realFstat(fd, options as Parameters<typeof realFstat>[1]);
      if (transcriptFds.has(fd)) return patchBigIntStat(st, options, "file") as typeof st;
      return st;
    });

    try {
      // 1. Discovery produces lossless JSON-serializable 64-bit pins for both file and workspace.
      const discoveredA = await discoverSessionsWithMeta({
        workspaceDir,
        homeDir: root,
        claudeProjectsDir,
        includeDefaultAgentDirs: false,
      });
      expect(discoveredA.sessions).toHaveLength(1);
      const sessA = discoveredA.sessions[0]!;
      expect(sessA.dev).toBe(DEV_64.toString());
      expect(sessA.ino).toBe(INO_A.toString());
      expect(sessA.wsDev).toBe(DEV_64.toString());
      expect(sessA.wsIno).toBe(INO_A.toString());
      expect(() => JSON.stringify(sessA)).not.toThrow();

      // Explicit source resolution also preserves lossless 64-bit file and workspace pins.
      writeFileSync(workspaceGenericPath, `${JSON.stringify({ kind: "message", role: "assistant", text: "explicit 64" })}\n`, "utf8");
      const explicitSess = await resolveExplicitSourcePath(workspaceGenericPath, {
        workspaceDir,
        homeDir: root,
      });
      expect(explicitSess.dev).toBe(DEV_64.toString());
      expect(explicitSess.ino).toBe(INO_A.toString());
      expect(explicitSess.wsDev).toBe(DEV_64.toString());
      expect(explicitSess.wsIno).toBe(INO_A.toString());

      // Positive control: matching 64-bit file & workspace pins succeed everywhere.
      const readOk = readPinnedJsonlFile(transcriptPath, { pinnedDev: sessA.dev, pinnedIno: sessA.ino });
      expect(readOk.dev).toBe(DEV_64);
      expect(readOk.ino).toBe(INO_A);
      expect(() => verifyPinnedWorkspaceIdentity(workspaceDir, sessA.wsDev, sessA.wsIno)).not.toThrow();
      const bindOk = scanCandidatesForBindNonce(nonce, [sessA]);
      expect(bindOk?.sourceLocation).toBe(transcriptPath);

      // Precision-lost JS float (> MAX_SAFE_INTEGER) MUST fail closed instead of matching either inode.
      const unsafeFloat = Number(INO_A);
      expect(() =>
        readPinnedJsonlFile(transcriptPath, { pinnedDev: DEV_64, pinnedIno: unsafeFloat }),
      ).toThrow(SourceLostError);
      expect(() => verifyPinnedWorkspaceIdentity(workspaceDir, DEV_64, unsafeFloat)).toThrow(SourceLostError);

      // 2. Swap ONLY the transcript file inode from 9007199254740992n -> 9007199254740993n:
      //    readPinnedJsonlFile, JsonlFileTailer, attachTranscriptShareSource, and bind scan MUST reject!
      currentFileIno = INO_B;
      expect(() =>
        readPinnedJsonlFile(transcriptPath, { pinnedDev: sessA.dev, pinnedIno: sessA.ino }),
      ).toThrow(SourceLostError);
      expect(
        () => new JsonlFileTailer(transcriptPath, { pinnedDev: sessA.dev, pinnedIno: sessA.ino }),
      ).toThrow(SourceLostError);
      const fileSwapEvents: RawAgentEvent[] = [];
      await expect(
        attachTranscriptShareSource(
          {
            agent: "claude",
            sessionPath: transcriptPath,
            pinnedDev: sessA.dev,
            pinnedIno: sessA.ino,
            requireCanonicalPath: true,
            boundWorkspaceDir: workspaceDir,
            pinnedWsDev: sessA.wsDev,
            pinnedWsIno: sessA.wsIno,
          },
          {
            shareAll: true,
            onEvent: (ev) => fileSwapEvents.push(ev),
          },
        ),
      ).rejects.toThrow(SourceLostError);
      expect(fileSwapEvents).toEqual([]);
      // Bind scan rejects the swapped transcript file as unreadable (does not match).
      expect(scanCandidatesForBindNonce(nonce, [sessA])).toBeUndefined();

      // 3. Restore file inode to INO_A and swap ONLY workspace directory inode 9007199254740992n -> 9007199254740993n:
      //    verifyPinnedWorkspaceIdentity and attachTranscriptShareSource MUST reject!
      currentFileIno = INO_A;
      currentWsIno = INO_B;
      expect(() => verifyPinnedWorkspaceIdentity(workspaceDir, sessA.wsDev, sessA.wsIno)).toThrow(SourceLostError);
      const wsSwapEvents: RawAgentEvent[] = [];
      await expect(
        attachTranscriptShareSource(
          {
            agent: "claude",
            sessionPath: transcriptPath,
            pinnedDev: sessA.dev,
            pinnedIno: sessA.ino,
            requireCanonicalPath: true,
            boundWorkspaceDir: workspaceDir,
            pinnedWsDev: sessA.wsDev,
            pinnedWsIno: sessA.wsIno,
          },
          {
            shareAll: true,
            onEvent: (ev) => wsSwapEvents.push(ev),
          },
        ),
      ).rejects.toThrow(SourceLostError);
      expect(wsSwapEvents).toEqual([]);

      // 4. Verify PeekfeedLauncherServer distinguishes 9007199254740992n vs 9007199254740993n
      //    for BOTH transcript file pins AND workspace directory pins.
      currentFileIno = INO_A;
      currentWsIno = INO_A;
      const consentStore = new DirectoryConsentStore({ configDir, homeDir: root });
      const launcher = new PeekfeedLauncherServer({
        workspaceDir,
        port: 0,
        controlFilePath: join(root, "launcher-64.json"),
        consentStore,
        discoverOptions: {
          workspaceDir,
          homeDir: root,
          claudeProjectsDir,
          includeDefaultAgentDirs: false,
        },
      });
      const started = await launcher.start();
      try {
        const bootstrapToken = new URL(started.launcherUrl).hash.replace(/^#bootstrap=/, "");
        const bsRes = await fetch(`${started.localUrl}/api/launcher/bootstrap`, {
          method: "POST",
          headers: {
            "Content-Type": "application/json",
            Origin: started.localUrl,
            "Sec-Fetch-Site": "same-origin",
          },
          body: JSON.stringify({ bootstrap: bootstrapToken }),
        });
        expect(bsRes.status).toBe(200);
        const { sessionBearer } = (await bsRes.json()) as { sessionBearer: string };
        const authHeaders = {
          Authorization: `Bearer ${sessionBearer}`,
          "Content-Type": "application/json",
          Origin: started.localUrl,
          "Sec-Fetch-Site": "same-origin",
        };

        const sessionsResA = await fetch(`${started.localUrl}/api/launcher/sessions`, {
          headers: { Authorization: `Bearer ${sessionBearer}` },
        });
        expect(sessionsResA.status).toBe(200);
        const snapA = (await sessionsResA.json()) as {
          sessions: Array<{ pin: string; identityHash: string }>;
        };
        expect(snapA.sessions).toHaveLength(1);
        const pinA = snapA.sessions[0]!.pin;
        const hashA = snapA.sessions[0]!.identityHash;

        // Swap transcript file inode 9007199254740992n -> 9007199254740993n:
        // starting with pinA MUST be rejected with 409 source_changed, and refresh produces a distinct identityHash!
        currentFileIno = INO_B;
        const fileSwapStartRes = await fetch(`${started.localUrl}/api/launcher/start`, {
          method: "POST",
          headers: authHeaders,
          body: JSON.stringify({
            clientRequestId: randomUUID(),
            target: { kind: "discovered", pin: pinA },
            admissionMode: "auto",
            online: false,
            shareAll: false,
          }),
        });
        expect(fileSwapStartRes.status).toBe(409);
        expect(await fileSwapStartRes.json()).toMatchObject({ code: "source_changed" });

        const sessionsResFileB = await fetch(`${started.localUrl}/api/launcher/sessions`, {
          headers: { Authorization: `Bearer ${sessionBearer}` },
        });
        const snapFileB = (await sessionsResFileB.json()) as {
          sessions: Array<{ pin: string; identityHash: string }>;
        };
        expect(snapFileB.sessions[0]!.identityHash).not.toBe(hashA);

        // Restore file inode to INO_A and swap workspace directory inode 9007199254740992n -> 9007199254740993n:
        // starting with pinA MUST be rejected with 409 workspace_changed, and refresh produces a distinct identityHash!
        currentFileIno = INO_A;
        currentWsIno = INO_B;
        const wsSwapStartRes = await fetch(`${started.localUrl}/api/launcher/start`, {
          method: "POST",
          headers: authHeaders,
          body: JSON.stringify({
            clientRequestId: randomUUID(),
            target: { kind: "discovered", pin: pinA },
            admissionMode: "auto",
            online: false,
            shareAll: false,
          }),
        });
        expect(wsSwapStartRes.status).toBe(409);
        expect(await wsSwapStartRes.json()).toMatchObject({ code: "workspace_changed" });

        const sessionsResWsB = await fetch(`${started.localUrl}/api/launcher/sessions`, {
          headers: { Authorization: `Bearer ${sessionBearer}` },
        });
        const snapWsB = (await sessionsResWsB.json()) as {
          sessions: Array<{ pin: string; identityHash: string }>;
        };
        expect(snapWsB.sessions[0]!.identityHash).not.toBe(hashA);
      } finally {
        await launcher.close();
      }
    } finally {
      openSpy.mockRestore();
      closeSpy.mockRestore();
      lstatSpy.mockRestore();
      statSpy.mockRestore();
      fstatSpy.mockRestore();
    }
  });

  test("Finding 3: DirectoryConsentStore with synthetic homeDir never probes real process homedir() agent config directories", () => {
    const root = createTempDir("peekfeed-consent-home-isolation-");
    const configDir = join(root, "config", "peekfeed");
    const brainDir = join(root, "brain");
    mkdirSync(brainDir, { recursive: true });

    const processHome = homedir();
    const agentConfigPrefixes = [".claude", ".codex", ".gemini", ".antigravity", ".t3"].map((name) =>
      join(processHome, name),
    );
    const probedRealHomeAgentPaths: string[] = [];

    const realLstat = fs.lstatSync;
    const realRealpathNative = fs.realpathSync.native;
    const lstatSpy = spyOn(fs, "lstatSync").mockImplementation((p, ...rest) => {
      const s = String(p);
      if (agentConfigPrefixes.some((prefix) => s === prefix || s.startsWith(`${prefix}/`))) {
        probedRealHomeAgentPaths.push(s);
      }
      return realLstat(p, ...(rest as [Parameters<typeof realLstat>[1]]));
    });
    const realpathSpy = spyOn(fs.realpathSync, "native").mockImplementation((p, ...rest) => {
      const s = String(p);
      if (agentConfigPrefixes.some((prefix) => s === prefix || s.startsWith(`${prefix}/`))) {
        probedRealHomeAgentPaths.push(s);
      }
      return realRealpathNative(p, ...(rest as [Parameters<typeof realRealpathNative>[1]]));
    });

    try {
      const consentStore = new DirectoryConsentStore({ configDir, homeDir: root });
      const grant = consentStore.grant("antigravity", brainDir);
      expect(consentStore.hasValidConsent("antigravity", brainDir)).toBe(true);
      expect(consentStore.revoke(grant.id)).toEqual(grant);
    } finally {
      lstatSpy.mockRestore();
      realpathSpy.mockRestore();
    }

    expect(probedRealHomeAgentPaths).toEqual([]);
  });

  test("CLI runShare and attachTranscriptShareSource enforce record-level workspace containment on live append and --all history drift (repo/service-a -> repo/service-b on same inode)", async () => {
    const root = createTempDir("peekfeed-cli-subdir-drift-");
    const repoDir = join(root, "repo");
    const serviceA = join(repoDir, "service-a");
    const serviceB = join(repoDir, "service-b");
    const brainDir = join(root, "brain");

    mkdirSync(join(repoDir, ".git"), { recursive: true, mode: 0o755 });
    mkdirSync(join(serviceA, "src"), { recursive: true, mode: 0o755 });
    mkdirSync(join(serviceB, "src"), { recursive: true });
    mkdirSync(brainDir, { recursive: true });

    const fileInA = join(serviceA, "src", "a.ts");
    const fileInA2 = join(serviceA, "src", "a2.ts");
    const fileInB = join(serviceB, "src", "b.ts");
    writeFileSync(fileInA, "export const a = 1;\n", "utf8");
    writeFileSync(fileInA2, "export const a2 = 2;\n", "utf8");
    writeFileSync(fileInB, "export const secretB = 'service-b-only';\n", "utf8");

    const transcriptPath = join(brainDir, "conv-cli-service-a", ".system_generated", "logs", "transcript.jsonl");
    mkdirSync(dirname(transcriptPath), { recursive: true });

    const initialLine = antigravityPlannerLine(
      { Cwd: serviceA, Path: fileInA },
      "Working strictly inside service-a",
    );
    const inBoundaryLiveLine = antigravityPlannerLine(
      { Cwd: serviceA, Path: fileInA2 },
      "Editing inside service-a",
    );
    const driftedSiblingLine = antigravityPlannerLine(
      { Cwd: serviceB, Path: fileInB },
      "LEAKED SIBLING SERVICE-B EVENT",
    );
    const postDriftLine = antigravityPlannerLine(
      { Cwd: serviceA, Path: fileInA2 },
      "POST-DRIFT RECORD MUST NOT INGEST",
    );

    // 1. Live append drift via runShare (both --from-now and --all modes):
    //    auto-selects repo/service-a transcript, streams in-boundary service-a events,
    //    then fails closed and stops BEFORE publishing ANY event from a sibling service-b record
    //    appended on the same inode (including its assistant text message).
    for (const shareAll of [false, true]) {
      writeFileSync(transcriptPath, initialLine, "utf8");
      const origIno = statSync(transcriptPath, { bigint: true }).ino;
      const adapterErrors: Error[] = [];
      let readyCalled = false;

      await runShare(
        {
          workspace: serviceA,
          "antigravity-dir": brainDir,
          all: shareAll,
          auto: true,
          "no-tui": true,
          "no-default-dirs": true,
          port: "0",
          "poll-ms": "20",
        },
        {
          discoverOptions: {
            homeDir: root,
            includeDefaultAgentDirs: false,
          },
          hostMetaBaseDir: root,
          onSessionSelected: (selected) => {
            expect(selected.agent).toBe("antigravity");
            expect(selected.sourceLocation).toBe(transcriptPath);
            expect(selected.resolvedWorkspaceDir).toBe(serviceA);
          },
          onAdapterError: (err) => {
            adapterErrors.push(err);
          },
          onShareReady: async ({ session, shareUrl }) => {
            readyCalled = true;
            expect(session.getState()).toBe("active");
            if (shareAll) {
              expect(JSON.stringify(session.getHostPreviewEvents())).toContain(
                "Working strictly inside service-a",
              );
            }

            // Knock as an approved guest to inspect published stream output.
            const knockRes = await fetch(`${shareUrl}/api/knock`, {
              method: "POST",
              headers: { "Content-Type": "application/json" },
              body: JSON.stringify({ guestName: "CliVerifier", agentName: "test-agent" }),
            });
            expect(knockRes.status).toBe(201);
            const { guestToken } = (await knockRes.json()) as { guestToken: string };

            // In-boundary live append on the same inode must pass through.
            appendFileSync(transcriptPath, inBoundaryLiveLine, "utf8");
            expect(statSync(transcriptPath, { bigint: true }).ino).toBe(origIno);
            await waitFor(async () => {
              const res = await fetch(`${shareUrl}/api/stream/events`, {
                headers: { Authorization: `Bearer ${guestToken}` },
              });
              if (res.status !== 200) return false;
              const data = (await res.json()) as { events: unknown[] };
              return JSON.stringify(data.events).includes("Editing inside service-a");
            });

            // Sibling repo/service-b planner record appended on the SAME inode must trigger
            // record-level workspace drift, stop the share & watcher, and NEVER publish
            // EITHER its assistant message OR its tool_call.
            appendFileSync(transcriptPath, driftedSiblingLine, "utf8");
            expect(statSync(transcriptPath, { bigint: true }).ino).toBe(origIno);
            await waitFor(
              () =>
                session.getState() === "stopped" &&
                adapterErrors.some((err) => err instanceof WorkspaceDriftError),
            );

            // Subsequent records appended after drift must also never be read or ingested.
            appendFileSync(transcriptPath, postDriftLine, "utf8");
            await new Promise((r) => setTimeout(r, 120));

            const hostEventsSerialized = JSON.stringify(session.getHostPreviewEvents());
            expect(hostEventsSerialized).toContain("Editing inside service-a");
            expect(hostEventsSerialized).not.toContain("LEAKED SIBLING SERVICE-B EVENT");
            expect(hostEventsSerialized).not.toContain("service-b");
            expect(hostEventsSerialized).not.toContain("POST-DRIFT RECORD MUST NOT INGEST");

            // Guest stream access must be revoked/closed after fail-closed stop.
            const postDriftRes = await fetch(`${shareUrl}/api/stream/events`, {
              headers: { Authorization: `Bearer ${guestToken}` },
            });
            expect(postDriftRes.status).not.toBe(200);
          },
        },
      );

      expect(readyCalled).toBe(true);
      expect(adapterErrors.some((err) => err instanceof WorkspaceDriftError)).toBe(true);
    }

    // 2. --all history drift via runShare (auto-selected on repo/service-a, then sibling
    //    repo/service-b record appended on the SAME inode before history replay):
    //    must reject with WorkspaceDriftError, never reach onShareReady, and publish ZERO events.
    writeFileSync(transcriptPath, initialLine, "utf8");
    const origHistoryIno = statSync(transcriptPath, { bigint: true }).ino;
    let historyReadyCalled = false;
    let historyDriftError: unknown;
    try {
      await runShare(
        {
          workspace: serviceA,
          "antigravity-dir": brainDir,
          all: true,
          "no-tui": true,
          "no-default-dirs": true,
          port: "0",
          "poll-ms": "20",
        },
        {
          discoverOptions: {
            homeDir: root,
            includeDefaultAgentDirs: false,
          },
          hostMetaBaseDir: root,
          onSessionSelected: (selected) => {
            expect(selected.agent).toBe("antigravity");
            expect(selected.resolvedWorkspaceDir).toBe(serviceA);
            appendFileSync(transcriptPath, driftedSiblingLine, "utf8");
            expect(statSync(transcriptPath, { bigint: true }).ino).toBe(origHistoryIno);
          },
          onShareReady: () => {
            historyReadyCalled = true;
          },
        },
      );
    } catch (err) {
      historyDriftError = err;
    }
    expect(historyReadyCalled).toBe(false);
    expect(historyDriftError).toBeInstanceOf(WorkspaceDriftError);

    // 3. Explicit --session with --all when history already contains a repo/service-b record:
    //    runShare must also fail closed with WorkspaceDriftError before readiness.
    let explicitReadyCalled = false;
    let explicitDriftError: unknown;
    try {
      await runShare(
        {
          workspace: serviceA,
          agent: "antigravity",
          session: transcriptPath,
          all: true,
          "no-tui": true,
          "no-default-dirs": true,
          port: "0",
        },
        {
          discoverOptions: {
            homeDir: root,
            includeDefaultAgentDirs: false,
          },
          hostMetaBaseDir: root,
          onShareReady: () => {
            explicitReadyCalled = true;
          },
        },
      );
    } catch (err) {
      explicitDriftError = err;
    }
    expect(explicitReadyCalled).toBe(false);
    expect(explicitDriftError).toBeInstanceOf(WorkspaceDriftError);

    // 4. Direct attachTranscriptShareSource check verifying record-level atomicity:
    //    neither the earlier assistant text event nor the tool_call event from a drifted
    //    multi-event planner record is ever emitted (both --all history and live watch).
    const fileStat = statSync(transcriptPath, { bigint: true });
    const wsStat = statSync(serviceA, { bigint: true });
    const historyReceived: RawAgentEvent[] = [];
    await expect(
      attachTranscriptShareSource(
        {
          agent: "antigravity",
          sessionPath: transcriptPath,
          pinnedDev: fileStat.dev,
          pinnedIno: fileStat.ino,
          requireCanonicalPath: true,
          boundWorkspaceDir: serviceA,
          pinnedWsDev: wsStat.dev,
          pinnedWsIno: wsStat.ino,
          antigravityBrainDir: brainDir,
          pollIntervalMs: 20,
        },
        {
          shareAll: true,
          onEvent: (ev) => historyReceived.push(ev),
        },
      ),
    ).rejects.toThrow(WorkspaceDriftError);
    expect(historyReceived).toEqual([]);

    writeFileSync(transcriptPath, initialLine, "utf8");
    const liveFileStat = statSync(transcriptPath, { bigint: true });
    const liveReceived: RawAgentEvent[] = [];
    const liveErrors: Error[] = [];
    const stopLive = await attachTranscriptShareSource(
      {
        agent: "antigravity",
        sessionPath: transcriptPath,
        pinnedDev: liveFileStat.dev,
        pinnedIno: liveFileStat.ino,
        requireCanonicalPath: true,
        boundWorkspaceDir: serviceA,
        pinnedWsDev: wsStat.dev,
        pinnedWsIno: wsStat.ino,
        antigravityBrainDir: brainDir,
        pollIntervalMs: 20,
      },
      {
        shareAll: false,
        onEvent: (ev) => liveReceived.push(ev),
        onError: (err) => liveErrors.push(err),
      },
    );
    try {
      appendFileSync(transcriptPath, driftedSiblingLine, "utf8");
      await waitFor(() => liveErrors.length > 0);
      appendFileSync(transcriptPath, postDriftLine, "utf8");
      await new Promise((r) => setTimeout(r, 100));
      expect(liveErrors[0]).toBeInstanceOf(WorkspaceDriftError);
      expect(liveReceived).toEqual([]);
    } finally {
      await stopLive();
    }
  });
});

describe("Astra PR #32 review regressions: Codex from-now context, Antigravity raw path evidence, CLI live workspace pin, and Claude projectPath", () => {
  test("Finding 1: Codex from-now sharing recovers active turn_context working directory through tail-start offset and blocks sibling drift", async () => {
    const root = createTempDir("peekfeed-codex-fromnow-drift-");
    const repoDir = join(root, "repo");
    const serviceA = join(repoDir, "service-a");
    const serviceB = join(repoDir, "service-b");
    const codexSessionsDir = join(root, "codex-sessions", "2026", "12", "07");
    mkdirSync(serviceA, { recursive: true });
    mkdirSync(serviceB, { recursive: true });
    mkdirSync(codexSessionsDir, { recursive: true });

    const rolloutPath = join(codexSessionsDir, "rollout-fromnow-drift.jsonl");
    const sessionMetaA = `${JSON.stringify({
      timestamp: "2026-12-07T10:00:00.000Z",
      type: "session_meta",
      payload: { cwd: serviceA, git: { branch: "main" } },
    })}\n`;
    const turnContextB = `${JSON.stringify({
      timestamp: "2026-12-07T10:00:01.000Z",
      type: "turn_context",
      payload: { cwd: serviceB, approval_policy: "never" },
    })}\n`;
    const ordinaryAfterAttach = `${JSON.stringify({
      timestamp: new Date(Date.now() + 60_000).toISOString(),
      type: "event_msg",
      payload: { type: "agent_message", message: "LEAKED ORDINARY MESSAGE IN SIBLING SERVICE-B" },
    })}\n`;

    // 1. Pre-attachment turn_context switch to sibling service-b:
    //    Discovery selects via initial session_meta (service-a), then from-now runShare MUST
    //    recover the active turn_context (service-b) through EOF and reject with WorkspaceDriftError
    //    so a subsequent ordinary message can never leak to guests.
    writeFileSync(rolloutPath, sessionMetaA + turnContextB, "utf8");
    let readyCalled = false;
    let driftErr: unknown;
    try {
      await runShare(
        {
          workspace: serviceA,
          agent: "codex",
          all: false,
          auto: true,
          "no-tui": true,
          "no-default-dirs": true,
          port: "0",
          "poll-ms": "20",
        },
        {
          discoverOptions: {
            homeDir: root,
            codexSessionsDir: join(root, "codex-sessions"),
            includeDefaultAgentDirs: false,
          },
          hostMetaBaseDir: root,
          onSessionSelected: (selected) => {
            expect(selected.agent).toBe("codex");
            expect(selected.sourceLocation).toBe(rolloutPath);
          },
          onShareReady: () => {
            readyCalled = true;
          },
        },
      );
    } catch (err) {
      driftErr = err;
    }
    expect(readyCalled).toBe(false);
    expect(driftErr).toBeInstanceOf(WorkspaceDriftError);

    // Direct attachTranscriptShareSource in from-now mode also rejects before emitting any event.
    const driftedStat = statSync(rolloutPath, { bigint: true });
    const wsStatA = statSync(serviceA, { bigint: true });
    const receivedFromNow: RawAgentEvent[] = [];
    await expect(
      attachTranscriptShareSource(
        {
          agent: "codex",
          sessionPath: rolloutPath,
          pinnedDev: driftedStat.dev,
          pinnedIno: driftedStat.ino,
          requireCanonicalPath: true,
          boundWorkspaceDir: serviceA,
          pinnedWsDev: wsStatA.dev,
          pinnedWsIno: wsStatA.ino,
          pollIntervalMs: 20,
        },
        {
          shareAll: false,
          onEvent: (ev) => receivedFromNow.push(ev),
        },
      ),
    ).rejects.toThrow(WorkspaceDriftError);
    expect(receivedFromNow).toEqual([]);

    // 2. Pending call started in sibling service-b before EOF, followed by turn_context back to service-a
    //    before EOF: from-now watch recovers pendingCalls state through EOF and blocks completion when
    //    exec_command_end arrives after attachment!
    const pendingInB =
      sessionMetaA +
      turnContextB +
      `${JSON.stringify({
        timestamp: "2026-12-07T10:00:02.000Z",
        type: "event_msg",
        payload: { type: "exec_command_begin", call_id: "call-b-1", command: ["cat", "secret.txt"] },
      })}\n` +
      `${JSON.stringify({
        timestamp: "2026-12-07T10:00:03.000Z",
        type: "turn_context",
        payload: { cwd: serviceA },
      })}\n`;
    writeFileSync(rolloutPath, pendingInB, "utf8");
    const pendingStat = statSync(rolloutPath, { bigint: true });
    const pendingEvents: RawAgentEvent[] = [];
    const pendingErrors: Error[] = [];
    const stopPending = await attachTranscriptShareSource(
      {
        agent: "codex",
        sessionPath: rolloutPath,
        pinnedDev: pendingStat.dev,
        pinnedIno: pendingStat.ino,
        requireCanonicalPath: true,
        boundWorkspaceDir: serviceA,
        pinnedWsDev: wsStatA.dev,
        pinnedWsIno: wsStatA.ino,
        pollIntervalMs: 20,
      },
      {
        shareAll: false,
        onEvent: (ev) => pendingEvents.push(ev),
        onError: (err) => pendingErrors.push(err),
      },
    );
    try {
      appendFileSync(
        rolloutPath,
        `${JSON.stringify({
          timestamp: "2026-12-07T10:00:04.000Z",
          type: "event_msg",
          payload: {
            type: "exec_command_end",
            call_id: "call-b-1",
            stdout: "SERVICE-B SECRET OUTPUT",
          },
        })}\n`,
        "utf8",
      );
      await waitFor(() => pendingErrors.length > 0);
      expect(pendingErrors[0]).toBeInstanceOf(WorkspaceDriftError);
      expect(pendingEvents).toEqual([]);
    } finally {
      await stopPending();
    }

    // 3. Positive control + live turn_context switch via runShare (from-now):
    //    in-workspace message inherits recovered service-a cwd and reaches approved guest,
    //    then live turn_context -> service-b + ordinary message stops share before leaking to guest.
    writeFileSync(rolloutPath, sessionMetaA, "utf8");
    const liveErrors: Error[] = [];
    await runShare(
      {
        workspace: serviceA,
        agent: "codex",
        all: false,
        auto: true,
        "no-tui": true,
        "no-default-dirs": true,
        port: "0",
        "poll-ms": "20",
      },
      {
        discoverOptions: {
          homeDir: root,
          codexSessionsDir: join(root, "codex-sessions"),
          includeDefaultAgentDirs: false,
        },
        hostMetaBaseDir: root,
        onAdapterError: (err) => liveErrors.push(err),
        onShareReady: async ({ session, shareUrl }) => {
          const knockRes = await fetch(`${shareUrl}/api/knock`, {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ guestName: "CodexGuest", agentName: "test-agent" }),
          });
          expect(knockRes.status).toBe(201);
          const { guestToken } = (await knockRes.json()) as { guestToken: string };

          appendFileSync(
            rolloutPath,
            `${JSON.stringify({
              timestamp: new Date(Date.now() + 1_000).toISOString(),
              type: "event_msg",
              payload: { type: "agent_message", message: "Safe message inside service-a" },
            })}\n`,
            "utf8",
          );
          await waitFor(async () => {
            const res = await fetch(`${shareUrl}/api/stream/events`, {
              headers: { Authorization: `Bearer ${guestToken}` },
            });
            if (res.status !== 200) return false;
            const data = (await res.json()) as { events: unknown[] };
            return JSON.stringify(data.events).includes("Safe message inside service-a");
          });

          appendFileSync(rolloutPath, turnContextB + ordinaryAfterAttach, "utf8");
          await waitFor(
            () =>
              session.getState() === "stopped" &&
              liveErrors.some((err) => err instanceof WorkspaceDriftError),
          );

          const serialized = JSON.stringify(session.getHostPreviewEvents());
          expect(serialized).toContain("Safe message inside service-a");
          expect(serialized).not.toContain("LEAKED ORDINARY MESSAGE IN SIBLING SERVICE-B");
          const postRes = await fetch(`${shareUrl}/api/stream/events`, {
            headers: { Authorization: `Bearer ${guestToken}` },
          });
          expect(postRes.status).not.toBe(200);
        },
      },
    );
    expect(liveErrors.some((err) => err instanceof WorkspaceDriftError)).toBe(true);
  });

  test("Finding 2: Antigravity validates ALL raw planner record path evidence (run_command Path, edit_file without Path + sibling Cwd/cwd) in history and live modes without leaking assistant text", async () => {
    const root = createTempDir("peekfeed-agy-raw-paths-");
    const repoDir = join(root, "repo");
    const serviceA = join(repoDir, "service-a");
    const serviceB = join(repoDir, "service-b");
    const brainDir = join(root, "brain");
    mkdirSync(join(repoDir, ".git"), { recursive: true, mode: 0o755 });
    mkdirSync(join(serviceA, "src"), { recursive: true, mode: 0o755 });
    mkdirSync(join(serviceB, "src"), { recursive: true });
    mkdirSync(brainDir, { recursive: true });

    const fileInA = join(serviceA, "src", "a.ts");
    const fileInB = join(serviceB, "src", "secret.ts");
    writeFileSync(fileInA, "export const ok = true;\n", "utf8");
    writeFileSync(fileInB, "export const secret = 'b';\n", "utf8");

    const transcriptPath = join(
      brainDir,
      "conv-agy-path-evidence",
      ".system_generated",
      "logs",
      "transcript.jsonl",
    );
    mkdirSync(dirname(transcriptPath), { recursive: true });

    const initialLine = antigravityPlannerLine(
      { Cwd: serviceA, Path: fileInA },
      "Initial safe service-a work",
    );

    const driftedCases = [
      {
        label: "run_command with outside Path and in-workspace Cwd",
        secretText: "LEAKED RUN_COMMAND ASSISTANT TEXT WITH OUTSIDE PATH",
        line: `${JSON.stringify({
          type: "PLANNER_RESPONSE",
          content: "LEAKED RUN_COMMAND ASSISTANT TEXT WITH OUTSIDE PATH",
          tool_calls: [
            {
              name: "run_command",
              args: { Cwd: serviceA, Path: fileInB, CommandLine: "echo running" },
            },
          ],
        })}\n`,
      },
      {
        label: "run_command with outside Path only (no Cwd)",
        secretText: "LEAKED RUN_COMMAND PATH ONLY TEXT",
        line: `${JSON.stringify({
          type: "PLANNER_RESPONSE",
          content: "LEAKED RUN_COMMAND PATH ONLY TEXT",
          tool_calls: [
            {
              name: "run_command",
              args: { Path: fileInB, CommandLine: "echo running" },
            },
          ],
        })}\n`,
      },
      {
        label: "edit_file without Path but with sibling Cwd plus assistant text",
        secretText: "LEAKED EDIT_FILE ASSISTANT TEXT WITH SIBLING CWD",
        line: `${JSON.stringify({
          type: "PLANNER_RESPONSE",
          content: "LEAKED EDIT_FILE ASSISTANT TEXT WITH SIBLING CWD",
          tool_calls: [
            {
              name: "edit_file",
              args: { Cwd: serviceB },
            },
          ],
        })}\n`,
      },
      {
        label: "edit_file without Path with lowercase sibling cwd plus assistant text",
        secretText: "LEAKED EDIT_FILE LOWERCASE CWD TEXT",
        line: `${JSON.stringify({
          type: "PLANNER_RESPONSE",
          content: "LEAKED EDIT_FILE LOWERCASE CWD TEXT",
          tool_calls: [
            {
              name: "edit_file",
              args: { cwd: serviceB },
            },
          ],
        })}\n`,
      },
      {
        label: "read_file with in-workspace Cwd + Path but sibling lowercase cwd",
        secretText: "LEAKED MIXED CWD CASE ASSISTANT TEXT",
        line: `${JSON.stringify({
          type: "PLANNER_RESPONSE",
          content: "LEAKED MIXED CWD CASE ASSISTANT TEXT",
          tool_calls: [
            {
              name: "read_file",
              args: { Cwd: serviceA, cwd: serviceB, Path: fileInA },
            },
          ],
        })}\n`,
      },
    ];

    for (const tc of driftedCases) {
      // History mode (--all): must reject with WorkspaceDriftError and leak ZERO events.
      writeFileSync(transcriptPath, initialLine + tc.line, "utf8");
      const historyStat = statSync(transcriptPath, { bigint: true });
      const wsStatA = statSync(serviceA, { bigint: true });
      const historyReceived: RawAgentEvent[] = [];
      await expect(
        attachTranscriptShareSource(
          {
            agent: "antigravity",
            sessionPath: transcriptPath,
            pinnedDev: historyStat.dev,
            pinnedIno: historyStat.ino,
            requireCanonicalPath: true,
            boundWorkspaceDir: serviceA,
            pinnedWsDev: wsStatA.dev,
            pinnedWsIno: wsStatA.ino,
            antigravityBrainDir: brainDir,
            pollIntervalMs: 20,
          },
          {
            shareAll: true,
            onEvent: (ev) => historyReceived.push(ev),
          },
        ),
      ).rejects.toThrow(WorkspaceDriftError);
      expect(historyReceived).toEqual([]);

      // Live mode (runShare with approved guest): must stop BEFORE publishing assistant text or tool event.
      writeFileSync(transcriptPath, initialLine, "utf8");
      const liveErrors: Error[] = [];
      await runShare(
        {
          workspace: serviceA,
          "antigravity-dir": brainDir,
          all: false,
          auto: true,
          "no-tui": true,
          "no-default-dirs": true,
          port: "0",
          "poll-ms": "20",
        },
        {
          discoverOptions: {
            homeDir: root,
            includeDefaultAgentDirs: false,
          },
          hostMetaBaseDir: root,
          onAdapterError: (err) => liveErrors.push(err),
          onShareReady: async ({ session, shareUrl }) => {
            const knockRes = await fetch(`${shareUrl}/api/knock`, {
              method: "POST",
              headers: { "Content-Type": "application/json" },
              body: JSON.stringify({ guestName: "AgyGuest", agentName: "test-agent" }),
            });
            expect(knockRes.status).toBe(201);
            const { guestToken } = (await knockRes.json()) as { guestToken: string };

            appendFileSync(transcriptPath, tc.line, "utf8");
            await waitFor(
              () =>
                session.getState() === "stopped" &&
                liveErrors.some((err) => err instanceof WorkspaceDriftError),
            );

            const serialized = JSON.stringify(session.getHostPreviewEvents());
            expect(serialized).not.toContain(tc.secretText);
            expect(serialized).not.toContain("service-b");
            const postRes = await fetch(`${shareUrl}/api/stream/events`, {
              headers: { Authorization: `Bearer ${guestToken}` },
            });
            expect(postRes.status).not.toBe(200);
          },
        },
      );
      expect(liveErrors.some((err) => err instanceof WorkspaceDriftError)).toBe(true);
    }

    // Zero-event drifted planner record (edit_file without Path and NO assistant content) must also fail closed.
    const emptyContentDriftedLine = `${JSON.stringify({
      type: "PLANNER_RESPONSE",
      tool_calls: [{ name: "edit_file", args: { Cwd: serviceB } }],
    })}\n`;
    writeFileSync(transcriptPath, initialLine + emptyContentDriftedLine, "utf8");
    const adapter = new AntigravityTranscriptAdapter({ brainDir, pollIntervalMs: 20 });
    await expect(
      adapter.readHistory({
        ...AntigravityTranscriptAdapter.descriptorForFile(transcriptPath),
        workspaceRoot: serviceA,
      }),
    ).rejects.toThrow(WorkspaceDriftError);
  });

  test("Finding 3: CLI re-verifies workspace (dev, ino) pin on live events and stops before publishing after workspace directory replacement at the same pathname", async () => {
    const root = createTempDir("peekfeed-cli-live-ws-swap-");
    const claudeProjectsDir = join(root, "claude-projects");
    const projectBucket = join(claudeProjectsDir, "proj-swap");
    mkdirSync(projectBucket, { recursive: true });

    const transcriptPath = join(projectBucket, "sess-ws-swap.jsonl");

    // Test both auto-discovered (boundWorkspaceDir + wsDev/wsIno) AND explicit --session (workspaceRoot only).
    for (const mode of ["auto", "explicit"] as const) {
      const wsPath = join(root, `workspace-${mode}`);
      const wsReplacement = join(root, `workspace-${mode}-replacement`);
      const wsDisplaced = join(root, `workspace-${mode}-old`);
      mkdirSync(wsPath, { recursive: true });
      mkdirSync(wsReplacement, { recursive: true });

      const origWsStat = statSync(wsPath, { bigint: true });
      const replacementWsStat = statSync(wsReplacement, { bigint: true });
      expect(
        origWsStat.dev === replacementWsStat.dev && origWsStat.ino === replacementWsStat.ino,
      ).toBe(false);

      writeFileSync(
        transcriptPath,
        claudeLine({
          type: "user",
          cwd: wsPath,
          timestamp: "2026-12-07T11:00:00.000Z",
          message: { content: `Initial prompt (${mode})` },
        }),
        "utf8",
      );
      const origTranscriptIno = statSync(transcriptPath, { bigint: true }).ino;

      const adapterErrors: Error[] = [];
      let readyCalled = false;

      const flags: Record<string, string | boolean> =
        mode === "auto"
          ? {
              workspace: wsPath,
              all: false,
              auto: true,
              "no-tui": true,
              "no-default-dirs": true,
              port: "0",
              "poll-ms": "20",
            }
          : {
              workspace: wsPath,
              agent: "claude",
              session: transcriptPath,
              all: false,
              auto: true,
              "no-tui": true,
              "no-default-dirs": true,
              port: "0",
              "poll-ms": "20",
            };

      await runShare(flags, {
        discoverOptions: {
          homeDir: root,
          claudeProjectsDir,
          includeDefaultAgentDirs: false,
        },
        hostMetaBaseDir: root,
        onAdapterError: (err) => adapterErrors.push(err),
        onShareReady: async ({ session, shareUrl }) => {
          readyCalled = true;
          const knockRes = await fetch(`${shareUrl}/api/knock`, {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ guestName: `SwapGuest-${mode}`, agentName: "test-agent" }),
          });
          expect(knockRes.status).toBe(201);
          const { guestToken } = (await knockRes.json()) as { guestToken: string };

          // Positive control before directory swap: live event referencing wsPath reaches guest.
          appendFileSync(
            transcriptPath,
            claudeLine({
              type: "assistant",
              cwd: wsPath,
              timestamp: new Date(Date.now() + 1_000).toISOString(),
              message: { content: [{ type: "text", text: `Safe pre-swap reply (${mode})` }] },
            }),
            "utf8",
          );
          await waitFor(async () => {
            const res = await fetch(`${shareUrl}/api/stream/events`, {
              headers: { Authorization: `Bearer ${guestToken}` },
            });
            if (res.status !== 200) return false;
            const data = (await res.json()) as { events: unknown[] };
            return JSON.stringify(data.events).includes(`Safe pre-swap reply (${mode})`);
          });

          // Replace the workspace directory at the EXACT same pathname with a different directory.
          // The transcript file inode stays completely valid and unchanged.
          renameSync(wsPath, wsDisplaced);
          renameSync(wsReplacement, wsPath);
          const swappedWsStat = statSync(wsPath, { bigint: true });
          expect(swappedWsStat.ino).toBe(replacementWsStat.ino);
          expect(swappedWsStat.ino).not.toBe(origWsStat.ino);
          expect(statSync(transcriptPath, { bigint: true }).ino).toBe(origTranscriptIno);

          // Append a live event referencing the SAME pathname wsPath: MUST stop before publishing!
          appendFileSync(
            transcriptPath,
            claudeLine({
              type: "assistant",
              cwd: wsPath,
              timestamp: new Date(Date.now() + 2_000).toISOString(),
              message: {
                content: [{ type: "text", text: `LEAKED POST-SWAP WORKSPACE EVENT (${mode})` }],
              },
            }),
            "utf8",
          );

          await waitFor(
            () =>
              session.getState() === "stopped" &&
              adapterErrors.some((err) => err instanceof SourceLostError),
          );

          // Give any stray poll tick time to settle, then verify ZERO post-swap events leaked.
          await new Promise((r) => setTimeout(r, 80));
          const serialized = JSON.stringify(session.getHostPreviewEvents());
          expect(serialized).toContain(`Safe pre-swap reply (${mode})`);
          expect(serialized).not.toContain(`LEAKED POST-SWAP WORKSPACE EVENT (${mode})`);

          const postSwapRes = await fetch(`${shareUrl}/api/stream/events`, {
            headers: { Authorization: `Bearer ${guestToken}` },
          });
          expect(postSwapRes.status).not.toBe(200);
        },
      });

      expect(readyCalled).toBe(true);
      expect(adapterErrors.some((err) => err instanceof SourceLostError)).toBe(true);
    }
  });

  test("Finding 4: Claude parser and drift containment preserve and validate projectPath (both projectPath-only and mixed cwd + sibling projectPath) in history and live modes", async () => {
    const root = createTempDir("peekfeed-claude-projectpath-drift-");
    const repoDir = join(root, "repo");
    const serviceA = join(repoDir, "service-a");
    const serviceB = join(repoDir, "service-b");
    const claudeProjectsDir = join(root, "claude-projects");
    const projectBucket = join(claudeProjectsDir, "proj-pp");
    mkdirSync(serviceA, { recursive: true });
    mkdirSync(serviceB, { recursive: true });
    mkdirSync(projectBucket, { recursive: true });

    const transcriptPath = join(projectBucket, "sess-projectpath.jsonl");
    const initialLine = claudeLine({
      type: "user",
      projectPath: serviceA,
      timestamp: "2026-12-07T12:00:00.000Z",
      message: { content: "Initial Claude prompt with projectPath only" },
    });
    const safeLiveLine = claudeLine({
      type: "assistant",
      projectPath: serviceA,
      timestamp: new Date(Date.now() + 60_000).toISOString(),
      message: { content: [{ type: "text", text: "Safe reply inside service-a projectPath" }] },
    });

    const driftedCases = [
      {
        label: "sibling projectPath with no cwd",
        secretText: "LEAKED VIA SIBLING PROJECTPATH WITHOUT CWD",
        line: claudeLine({
          type: "assistant",
          projectPath: serviceB,
          timestamp: new Date(Date.now() + 61_000).toISOString(),
          message: {
            content: [{ type: "text", text: "LEAKED VIA SIBLING PROJECTPATH WITHOUT CWD" }],
          },
        }),
      },
      {
        label: "in-workspace cwd plus sibling projectPath",
        secretText: "LEAKED VIA IN-WORKSPACE CWD PLUS SIBLING PROJECTPATH",
        line: claudeLine({
          type: "assistant",
          cwd: serviceA,
          projectPath: serviceB,
          timestamp: new Date(Date.now() + 62_000).toISOString(),
          message: {
            content: [
              { type: "text", text: "LEAKED VIA IN-WORKSPACE CWD PLUS SIBLING PROJECTPATH" },
            ],
          },
        }),
      },
      {
        label: "sibling cwd plus in-workspace projectPath",
        secretText: "LEAKED VIA SIBLING CWD PLUS IN-WORKSPACE PROJECTPATH",
        line: claudeLine({
          type: "assistant",
          cwd: serviceB,
          projectPath: serviceA,
          timestamp: new Date(Date.now() + 63_000).toISOString(),
          message: {
            content: [
              { type: "text", text: "LEAKED VIA SIBLING CWD PLUS IN-WORKSPACE PROJECTPATH" },
            ],
          },
        }),
      },
    ];

    for (const tc of driftedCases) {
      // History mode (--all): runShare must reject with WorkspaceDriftError and never reach onShareReady.
      writeFileSync(transcriptPath, initialLine + tc.line, "utf8");
      let historyReadyCalled = false;
      let historyErr: unknown;
      try {
        await runShare(
          {
            workspace: serviceA,
            all: true,
            "no-tui": true,
            "no-default-dirs": true,
            port: "0",
            "poll-ms": "20",
          },
          {
            discoverOptions: {
              homeDir: root,
              claudeProjectsDir,
              includeDefaultAgentDirs: false,
            },
            hostMetaBaseDir: root,
            onShareReady: () => {
              historyReadyCalled = true;
            },
          },
        );
      } catch (err) {
        historyErr = err;
      }
      expect(historyReadyCalled).toBe(false);
      expect(historyErr).toBeInstanceOf(WorkspaceDriftError);

      // Live mode (from-now via runShare with approved guest): safe service-a projectPath message
      // streams cleanly, then drifted record stops share with WorkspaceDriftError and never leaks.
      writeFileSync(transcriptPath, initialLine, "utf8");
      const liveErrors: Error[] = [];
      await runShare(
        {
          workspace: serviceA,
          all: false,
          auto: true,
          "no-tui": true,
          "no-default-dirs": true,
          port: "0",
          "poll-ms": "20",
        },
        {
          discoverOptions: {
            homeDir: root,
            claudeProjectsDir,
            includeDefaultAgentDirs: false,
          },
          hostMetaBaseDir: root,
          onSessionSelected: (selected) => {
            expect(selected.agent).toBe("claude");
            expect(selected.resolvedWorkspaceDir).toBe(serviceA);
          },
          onAdapterError: (err) => liveErrors.push(err),
          onShareReady: async ({ session, shareUrl }) => {
            const knockRes = await fetch(`${shareUrl}/api/knock`, {
              method: "POST",
              headers: { "Content-Type": "application/json" },
              body: JSON.stringify({ guestName: "ClaudePPGuest", agentName: "test-agent" }),
            });
            expect(knockRes.status).toBe(201);
            const { guestToken } = (await knockRes.json()) as { guestToken: string };

            appendFileSync(transcriptPath, safeLiveLine, "utf8");
            await waitFor(async () => {
              const res = await fetch(`${shareUrl}/api/stream/events`, {
                headers: { Authorization: `Bearer ${guestToken}` },
              });
              if (res.status !== 200) return false;
              const data = (await res.json()) as { events: unknown[] };
              return JSON.stringify(data.events).includes(
                "Safe reply inside service-a projectPath",
              );
            });

            appendFileSync(transcriptPath, tc.line, "utf8");
            await waitFor(
              () =>
                session.getState() === "stopped" &&
                liveErrors.some((err) => err instanceof WorkspaceDriftError),
            );

            const serialized = JSON.stringify(session.getHostPreviewEvents());
            expect(serialized).toContain("Safe reply inside service-a projectPath");
            expect(serialized).not.toContain(tc.secretText);
            const postRes = await fetch(`${shareUrl}/api/stream/events`, {
              headers: { Authorization: `Bearer ${guestToken}` },
            });
            expect(postRes.status).not.toBe(200);
          },
        },
      );
      expect(liveErrors.some((err) => err instanceof WorkspaceDriftError)).toBe(true);
    }
  });
});

async function bootstrapLauncher(launcher: PeekfeedLauncherServer) {
  const started = await launcher.start();
  const bootstrapToken = new URL(started.launcherUrl).hash.replace(/^#bootstrap=/, "");
  const exchangeRes = await fetch(`${started.localUrl}/api/launcher/bootstrap`, {
    method: "POST",
    headers: {
      "Content-Type": "application/json",
      Origin: started.localUrl,
      "Sec-Fetch-Site": "same-origin",
    },
    body: JSON.stringify({ bootstrap: bootstrapToken }),
  });
  expect(exchangeRes.status).toBe(200);
  const { sessionBearer } = (await exchangeRes.json()) as { sessionBearer: string };
  const authHeaders = {
    Authorization: `Bearer ${sessionBearer}`,
    "Content-Type": "application/json",
    Origin: started.localUrl,
    "Sec-Fetch-Site": "same-origin",
  };
  return { started, sessionBearer, authHeaders };
}

describe("Astra re-review regressions (round 2): Codex split offsets/deferred/streaming, Launcher preview/workspace_live pins, Antigravity relative Cwd+Path", () => {
  function codexLine(record: Record<string, unknown>): string {
    return `${JSON.stringify(record)}\n`;
  }

  test("Finding 1: CodexCliAdapter.watch catches a turn_context workspace switch even when explicit startOffset lands mid-line inside turn_context", async () => {
    const root = createTempDir("peekfeed-codex-split-offset-");
    const wsA = join(root, "ws-a");
    const wsB = join(root, "ws-b");
    mkdirSync(wsA, { recursive: true });
    mkdirSync(wsB, { recursive: true });

    const metaLine = codexLine({
      timestamp: "2026-12-07T12:00:00.000Z",
      type: "session_meta",
      payload: { id: "codex-split-1", cwd: wsA },
    });
    const driftTurnLine = codexLine({
      timestamp: "2026-12-07T12:01:00.000Z",
      type: "turn_context",
      payload: { cwd: wsB },
    });
    const secretMsgLine = codexLine({
      timestamp: "2026-12-07T12:02:00.000Z",
      type: "event_msg",
      payload: { type: "agent_message", message: "LEAKED UNDER STALE WORKSPACE A" },
    });

    // Sub-case A: explicit startOffset splits an already-written turn_context line on disk.
    const fileA = join(root, "rollout-split-complete.jsonl");
    writeFileSync(fileA, metaLine + driftTurnLine + secretMsgLine, "utf8");
    const splitInsideTurn =
      Buffer.byteLength(metaLine, "utf8") + Math.floor(Buffer.byteLength(driftTurnLine, "utf8") / 2);

    const adapterA = new CodexCliAdapter({ pollIntervalMs: 15 });
    const eventsA: RawAgentEvent[] = [];
    const errorsA: Error[] = [];
    let watchErrA: unknown;
    try {
      const stop = await adapterA.watch(
        {
          kind: "codex",
          sessionId: "codex-split-a",
          title: "Codex split A",
          sourceLocation: fileA,
          workspaceRoot: wsA,
          startOffset: splitInsideTurn,
        },
        (ev) => eventsA.push(ev),
        (err) => errorsA.push(err),
      );
      stop();
    } catch (err) {
      watchErrA = err;
    }
    expect(watchErrA).toBeInstanceOf(WorkspaceDriftError);
    expect(eventsA).toHaveLength(0);

    // Sub-case B: explicit startOffset lands at EOF mid-line inside an incomplete turn_context,
    // then the line completes and an ordinary message follows.
    const fileB = join(root, "rollout-split-pending.jsonl");
    const halfIdx = Math.floor(driftTurnLine.length / 2);
    const turnPart1 = driftTurnLine.slice(0, halfIdx);
    const turnPart2 = driftTurnLine.slice(halfIdx);
    writeFileSync(fileB, metaLine + turnPart1, "utf8");
    const midLineOffset = statSync(fileB).size;

    const adapterB = new CodexCliAdapter({ pollIntervalMs: 15 });
    const eventsB: RawAgentEvent[] = [];
    const errorsB: Error[] = [];
    const stopB = await adapterB.watch(
      {
        kind: "codex",
        sessionId: "codex-split-b",
        title: "Codex split B",
        sourceLocation: fileB,
        workspaceRoot: wsA,
        startOffset: midLineOffset,
      },
      (ev) => eventsB.push(ev),
      (err) => errorsB.push(err),
    );
    try {
      appendFileSync(fileB, turnPart2 + secretMsgLine, "utf8");
      await waitFor(() => errorsB.some((err) => err instanceof WorkspaceDriftError));
      await new Promise((r) => setTimeout(r, 60));
      expect(eventsB).toHaveLength(0);
      expect(errorsB.some((err) => err instanceof WorkspaceDriftError)).toBe(true);
    } finally {
      stopB();
    }
  });

  test("Finding 2: deferred CodexCliAdapter.watch primes initial session_meta/turn_context on first appearance and blocks sibling-workspace messages", async () => {
    const root = createTempDir("peekfeed-codex-deferred-");
    const wsA = join(root, "ws-a");
    const wsB = join(root, "ws-b");
    mkdirSync(wsA, { recursive: true });
    mkdirSync(wsB, { recursive: true });

    // Sub-case A: file appears with outside-workspace session_meta, then receives an ordinary message.
    const deferredPath1 = join(root, "rollout-deferred-meta.jsonl");
    const adapter1 = new CodexCliAdapter({ pollIntervalMs: 15 });
    const events1: RawAgentEvent[] = [];
    const errors1: Error[] = [];
    const stop1 = await adapter1.watch(
      {
        kind: "codex",
        sessionId: "deferred-meta",
        title: "Deferred Meta",
        sourceLocation: deferredPath1,
        workspaceRoot: wsA,
      },
      (ev) => events1.push(ev),
      (err) => errors1.push(err),
    );
    try {
      writeFileSync(
        deferredPath1,
        codexLine({
          timestamp: "2026-12-07T12:00:00.000Z",
          type: "session_meta",
          payload: { id: "deferred-meta", cwd: wsB },
        }),
        "utf8",
      );
      await waitFor(() => errors1.some((err) => err instanceof WorkspaceDriftError));
      appendFileSync(
        deferredPath1,
        codexLine({
          timestamp: "2026-12-07T12:01:00.000Z",
          type: "event_msg",
          payload: { type: "agent_message", message: "LEAKED VIA DEFERRED EMPTY CONTEXT" },
        }),
        "utf8",
      );
      await new Promise((r) => setTimeout(r, 60));
      expect(events1).toHaveLength(0);
      expect(errors1.some((err) => err instanceof WorkspaceDriftError)).toBe(true);
    } finally {
      stop1();
    }

    // Sub-case B: file appears in a single write containing outside-workspace turn_context + ordinary message.
    const deferredPath2 = join(root, "rollout-deferred-turn.jsonl");
    const adapter2 = new CodexCliAdapter({ pollIntervalMs: 15 });
    const events2: RawAgentEvent[] = [];
    const errors2: Error[] = [];
    const stop2 = await adapter2.watch(
      {
        kind: "codex",
        sessionId: "deferred-turn",
        title: "Deferred Turn",
        sourceLocation: deferredPath2,
        workspaceRoot: wsA,
      },
      (ev) => events2.push(ev),
      (err) => errors2.push(err),
    );
    try {
      writeFileSync(
        deferredPath2,
        codexLine({
          timestamp: "2026-12-07T12:00:00.000Z",
          type: "turn_context",
          payload: { cwd: wsB },
        }) +
          codexLine({
            timestamp: "2026-12-07T12:01:00.000Z",
            type: "event_msg",
            payload: { type: "agent_message", message: "LEAKED SAME-WRITE DEFERRED MESSAGE" },
          }),
        "utf8",
      );
      await waitFor(() => errors2.some((err) => err instanceof WorkspaceDriftError));
      await new Promise((r) => setTimeout(r, 60));
      expect(events2).toHaveLength(0);
      expect(errors2.some((err) => err instanceof WorkspaceDriftError)).toBe(true);
    } finally {
      stop2();
    }

    // Positive control: deferred appearance with in-workspace session_meta emits live messages cleanly.
    const deferredPath3 = join(root, "rollout-deferred-safe.jsonl");
    const adapter3 = new CodexCliAdapter({ pollIntervalMs: 15 });
    const events3: RawAgentEvent[] = [];
    const errors3: Error[] = [];
    const stop3 = await adapter3.watch(
      {
        kind: "codex",
        sessionId: "deferred-safe",
        title: "Deferred Safe",
        sourceLocation: deferredPath3,
        workspaceRoot: wsA,
      },
      (ev) => events3.push(ev),
      (err) => errors3.push(err),
    );
    try {
      writeFileSync(
        deferredPath3,
        codexLine({
          timestamp: "2026-12-07T12:00:00.000Z",
          type: "session_meta",
          payload: { id: "deferred-safe", cwd: wsA },
        }) +
          codexLine({
            timestamp: "2026-12-07T12:01:00.000Z",
            type: "event_msg",
            payload: { type: "agent_message", message: "Safe deferred in-workspace reply" },
          }),
        "utf8",
      );
      await waitFor(() => events3.length >= 1);
      expect(errors3).toHaveLength(0);
      expect(JSON.stringify(events3)).toContain("Safe deferred in-workspace reply");
    } finally {
      stop3();
    }
  });

  test("Finding 3: launcher history preview ending mid-line inside Codex turn_context rewinds live handoff and blocks post-drift messages (both before and after start)", async () => {
    for (const completeTiming of ["before_start", "after_start"] as const) {
      const root = createTempDir(`peekfeed-launcher-preview-split-${completeTiming}-`);
      const wsA = join(root, "ws-a");
      const wsB = join(root, "ws-b");
      const codexSessionsDir = join(root, "codex-sessions");
      const rolloutDir = join(codexSessionsDir, "2026", "12", "07");
      mkdirSync(wsA, { recursive: true, mode: 0o755 });
      mkdirSync(wsB, { recursive: true, mode: 0o755 });
      mkdirSync(rolloutDir, { recursive: true });

      const rolloutPath = join(rolloutDir, `rollout-preview-split-${completeTiming}.jsonl`);
      const metaLine = codexLine({
        timestamp: "2026-12-07T12:00:00.000Z",
        type: "session_meta",
        payload: { id: `preview-split-${completeTiming}`, cwd: wsA },
      });
      const safeHistoryLine = codexLine({
        timestamp: "2026-12-07T12:00:30.000Z",
        type: "event_msg",
        payload: { type: "agent_message", message: `Safe previewed reply (${completeTiming})` },
      });
      const driftTurnLine = codexLine({
        timestamp: "2026-12-07T12:01:00.000Z",
        type: "turn_context",
        payload: { cwd: wsB },
      });
      const secretPostDriftLine = codexLine({
        timestamp: "2026-12-07T12:02:00.000Z",
        type: "event_msg",
        payload: { type: "agent_message", message: `LEAKED POST-DRIFT MESSAGE (${completeTiming})` },
      });

      const splitPoint = Math.floor(driftTurnLine.length / 2);
      const turnPart1 = driftTurnLine.slice(0, splitPoint);
      const turnPart2 = driftTurnLine.slice(splitPoint);

      // Write complete safe history PLUS the first half of a turn_context record (no trailing newline).
      writeFileSync(rolloutPath, metaLine + safeHistoryLine + turnPart1, "utf8");

      const launcher = new PeekfeedLauncherServer({
        workspaceDir: wsA,
        port: 0,
        controlFilePath: join(root, "launcher.json"),
        renderHtml: () => "<html></html>",
        discoverOptions: {
          workspaceDir: wsA,
          homeDir: root,
          codexSessionsDir,
          includeDefaultAgentDirs: false,
        },
      });
      const { started, sessionBearer, authHeaders } = await bootstrapLauncher(launcher);
      try {
        const sessionsRes = await fetch(`${started.localUrl}/api/launcher/sessions`, {
          headers: { Authorization: `Bearer ${sessionBearer}` },
        });
        expect(sessionsRes.status).toBe(200);
        const snapshot = (await sessionsRes.json()) as {
          sessions: Array<{ pin: string; agent: string }>;
        };
        const target = snapshot.sessions.find((s) => s.agent === "codex");
        expect(target).toBeDefined();

        const previewRes = await fetch(`${started.localUrl}/api/launcher/preview`, {
          method: "POST",
          headers: authHeaders,
          body: JSON.stringify({ pin: target!.pin, disclosure: "activity_plus_chat" }),
        });
        expect(previewRes.status).toBe(200);
        const preview = (await previewRes.json()) as { previewId: string };

        if (completeTiming === "before_start") {
          appendFileSync(rolloutPath, turnPart2 + secretPostDriftLine, "utf8");
        }

        const startRes = await fetch(`${started.localUrl}/api/launcher/start`, {
          method: "POST",
          headers: authHeaders,
          body: JSON.stringify({
            clientRequestId: randomUUID(),
            target: { kind: "discovered", pin: target!.pin },
            level: "activity_plus_chat",
            admissionMode: "auto",
            ttl: "1h",
            online: false,
            shareAll: true,
            previewId: preview.previewId,
          }),
        });
        expect(startRes.status).toBe(200);
        const startBody = (await startRes.json()) as {
          shareUrl: string;
          paused: boolean;
          pauseReason: string | null;
        };

        const knockRes = await fetch(`${startBody.shareUrl}/api/knock`, {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ guestName: `SplitGuest-${completeTiming}`, agentName: "test-agent" }),
        });
        expect(knockRes.status).toBe(201);
        const { guestToken } = (await knockRes.json()) as { guestToken: string };

        if (completeTiming === "after_start") {
          expect(startBody.paused).toBe(false);
          appendFileSync(rolloutPath, turnPart2 + secretPostDriftLine, "utf8");
        }

        await waitFor(async () => {
          const activeRes = await fetch(`${started.localUrl}/api/launcher/active`, {
            headers: { Authorization: `Bearer ${sessionBearer}` },
          });
          if (activeRes.status !== 200) return false;
          const active = (await activeRes.json()) as {
            share?: { paused: boolean; pauseReason: string | null };
          };
          return active.share?.paused === true && active.share?.pauseReason === "workspace_drift";
        });

        await new Promise((r) => setTimeout(r, 150));
        const eventsRes = await fetch(`${startBody.shareUrl}/api/stream/events`, {
          headers: { Authorization: `Bearer ${guestToken}` },
        });
        expect(eventsRes.status).toBe(200);
        const guestEvents = JSON.stringify(await eventsRes.json());
        expect(guestEvents).toContain(`Safe previewed reply (${completeTiming})`);
        expect(guestEvents).not.toContain(`LEAKED POST-DRIFT MESSAGE (${completeTiming})`);
      } finally {
        await launcher.close();
      }
    }
  });

  test("Finding 4: Antigravity composes relative Cwd/cwd with relative Path so workspace/sub/item symlink and traversal escapes block the entire record in history and live modes", async () => {
    const root = createTempDir("peekfeed-ag-relative-cwd-path-");
    const wsA = join(root, "ws-a");
    const wsB = join(root, "ws-b");
    const brainDir = join(root, "brain");
    const subDir = join(wsA, "sub");
    mkdirSync(subDir, { recursive: true });
    mkdirSync(wsB, { recursive: true });
    mkdirSync(brainDir, { recursive: true });

    const outsideSecret = join(wsB, "secret.txt");
    writeFileSync(outsideSecret, "TOP SECRET", "utf8");
    writeFileSync(join(subDir, "safe.txt"), "safe content", "utf8");
    // wsA/sub is inside wsA and wsA/item does not exist, ONLY wsA/sub/item escapes via symlink!
    symlinkSync(outsideSecret, join(subDir, "item"));

    const safeInitialLine = antigravityPlannerLine(
      { Cwd: "sub", Path: "safe.txt" },
      "Safe relative Cwd+Path inside workspace",
    );

    const escapeCases = [
      {
        label: "Cwd relative + Path relative symlink escape",
        args: { Cwd: "sub", Path: "item" },
        secretText: "LEAKED ASSISTANT TEXT WITH UPPER CWD SYMLINK ESCAPE",
      },
      {
        label: "cwd lowercase relative + Path relative symlink escape",
        args: { cwd: "sub", Path: "item" },
        secretText: "LEAKED ASSISTANT TEXT WITH LOWER CWD SYMLINK ESCAPE",
      },
      {
        label: "Cwd relative + Path dot-dot escape",
        args: { Cwd: "sub", Path: "../../ws-b/secret.txt" },
        secretText: "LEAKED ASSISTANT TEXT WITH RELATIVE DOTDOT ESCAPE",
      },
    ];

    const adapter = new AntigravityTranscriptAdapter({ brainDir, pollIntervalMs: 15 });

    // Positive control: safe relative Cwd + Path succeeds in both history and live modes.
    const safeTranscript = join(brainDir, "conv-safe.jsonl");
    writeFileSync(safeTranscript, safeInitialLine, "utf8");
    const safeHistory = await adapter.readHistory({
      kind: "custom",
      sessionId: "conv-safe",
      title: "AG Safe",
      sourceLocation: safeTranscript,
      workspaceRoot: wsA,
    });
    expect(JSON.stringify(safeHistory)).toContain("Safe relative Cwd+Path inside workspace");

    for (const [idx, tc] of escapeCases.entries()) {
      const escapeLine = antigravityPlannerLine(tc.args, tc.secretText);

      // History mode: must throw WorkspaceDriftError and block the entire record (including assistant text).
      const historyPath = join(brainDir, `conv-hist-${idx}.jsonl`);
      writeFileSync(historyPath, safeInitialLine + escapeLine, "utf8");
      let historyErr: unknown;
      try {
        await adapter.readHistory({
          kind: "custom",
          sessionId: `conv-hist-${idx}`,
          title: `AG Hist ${idx}`,
          sourceLocation: historyPath,
          workspaceRoot: wsA,
        });
      } catch (err) {
        historyErr = err;
      }
      expect(historyErr).toBeInstanceOf(WorkspaceDriftError);

      // Live mode: must report WorkspaceDriftError and emit ZERO events from the escaping record.
      const livePath = join(brainDir, `conv-live-${idx}.jsonl`);
      writeFileSync(livePath, safeInitialLine, "utf8");
      const liveEvents: RawAgentEvent[] = [];
      const liveErrors: Error[] = [];
      const stop = await adapter.watch(
        {
          kind: "custom",
          sessionId: `conv-live-${idx}`,
          title: `AG Live ${idx}`,
          sourceLocation: livePath,
          workspaceRoot: wsA,
        },
        (ev) => liveEvents.push(ev),
        (err) => liveErrors.push(err),
      );
      try {
        appendFileSync(livePath, escapeLine, "utf8");
        await waitFor(() => liveErrors.some((err) => err instanceof WorkspaceDriftError));
        await new Promise((r) => setTimeout(r, 60));
        expect(liveEvents).toHaveLength(0);
        expect(JSON.stringify(liveEvents)).not.toContain(tc.secretText);
      } finally {
        stop();
      }
    }
  });

  test("Finding 5: launcher workspace_live sessions pin workspace (dev, ino) and stop without publishing post-swap relative or counts-only events", async () => {
    for (const includePaths of [true, false]) {
      const root = createTempDir(`peekfeed-launcher-wslive-swap-${includePaths ? "paths" : "counts"}-`);
      const wsPath = join(root, "workspace");
      const wsDisplaced = join(root, "workspace-old");
      const wsReplacement = join(root, "workspace-replacement");
      mkdirSync(wsPath, { recursive: true, mode: 0o755 });
      mkdirSync(wsReplacement, { recursive: true, mode: 0o755 });
      writeFileSync(join(wsPath, "initial.ts"), "export const v = 1;\n", "utf8");

      const origStat = statSync(wsPath, { bigint: true });
      const replacementStat = statSync(wsReplacement, { bigint: true });
      expect(origStat.ino).not.toBe(replacementStat.ino);

      const launcher = new PeekfeedLauncherServer({
        workspaceDir: wsPath,
        port: 0,
        controlFilePath: join(root, "launcher.json"),
        renderHtml: () => "<html></html>",
        workspaceSensorDebounceMs: 15,
        workspaceSensorReconcileIntervalMs: 40,
        discoverOptions: {
          workspaceDir: wsPath,
          homeDir: root,
          includeDefaultAgentDirs: false,
        },
      });
      const { started, sessionBearer, authHeaders } = await bootstrapLauncher(launcher);
      try {
        const startRes = await fetch(`${started.localUrl}/api/launcher/start`, {
          method: "POST",
          headers: authHeaders,
          body: JSON.stringify({
            clientRequestId: randomUUID(),
            target: { kind: "workspace_live", title: "Live Pin Test", includePaths },
            level: "activity_plus_chat",
            admissionMode: "auto",
            ttl: "1h",
            online: false,
            shareAll: false,
          }),
        });
        expect(startRes.status).toBe(200);
        const startBody = (await startRes.json()) as {
          shareUrl: string;
          paused: boolean;
          pauseReason: string | null;
        };
        expect(startBody.paused).toBe(false);

        const knockRes = await fetch(`${startBody.shareUrl}/api/knock`, {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ guestName: "WsLiveGuest", agentName: "test-agent" }),
        });
        expect(knockRes.status).toBe(201);
        const { guestToken } = (await knockRes.json()) as { guestToken: string };

        // Positive control before directory swap: editing inside wsPath streams to guest.
        writeFileSync(join(wsPath, "pre-swap.ts"), "export const ok = true;\n", "utf8");
        let preSwapEventCount = 0;
        await waitFor(async () => {
          const res = await fetch(`${startBody.shareUrl}/api/stream/events`, {
            headers: { Authorization: `Bearer ${guestToken}` },
          });
          if (res.status !== 200) return false;
          const data = (await res.json()) as { events: unknown[] };
          preSwapEventCount = data.events.length;
          return includePaths
            ? JSON.stringify(data.events).includes("pre-swap.ts")
            : data.events.length >= 1;
        });

        // Swap wsPath for a completely different directory at the exact same pathname.
        renameSync(wsPath, wsDisplaced);
        renameSync(wsReplacement, wsPath);
        expect(statSync(wsPath, { bigint: true }).ino).toBe(replacementStat.ino);

        // Trigger a file write inside the replacement directory at wsPath.
        writeFileSync(join(wsPath, "replacement-secret.ts"), "export const secret = 1;\n", "utf8");

        await waitFor(async () => {
          const activeRes = await fetch(`${started.localUrl}/api/launcher/active`, {
            headers: { Authorization: `Bearer ${sessionBearer}` },
          });
          if (activeRes.status !== 200) return false;
          const active = (await activeRes.json()) as {
            share?: { paused: boolean; pauseReason: string | null };
          };
          return active.share?.paused === true && active.share?.pauseReason === "source_lost";
        });

        // Wait across multiple reconcile ticks and verify ZERO post-swap events leaked to guest.
        await new Promise((r) => setTimeout(r, 150));
        const afterRes = await fetch(`${startBody.shareUrl}/api/stream/events`, {
          headers: { Authorization: `Bearer ${guestToken}` },
        });
        expect(afterRes.status).toBe(200);
        const afterData = (await afterRes.json()) as { events: unknown[] };
        expect(afterData.events.length).toBe(preSwapEventCount);
        expect(JSON.stringify(afterData.events)).not.toContain("replacement-secret.ts");
      } finally {
        await launcher.close();
      }
    }
  });

  test("Finding 6: Codex from-now priming streams multi-chunk (>160 KiB) transcripts across 64 KiB boundaries without buffering the full file", async () => {
    const root = createTempDir("peekfeed-codex-streaming-priming-");
    const wsA = join(root, "ws-a");
    const wsB = join(root, "ws-b");
    const codexSessionsDir = join(root, "codex-sessions");
    const rolloutDir = join(codexSessionsDir, "2026", "12", "07");
    mkdirSync(wsA, { recursive: true, mode: 0o755 });
    mkdirSync(wsB, { recursive: true, mode: 0o755 });
    mkdirSync(rolloutDir, { recursive: true });

    const buildLargeCodexTranscript = (targetCwdAtBoundary: string): string => {
      const parts: string[] = [];
      parts.push(
        codexLine({
          timestamp: "2026-12-07T12:00:00.000Z",
          type: "session_meta",
          payload: { id: "large-stream-session", cwd: wsA },
        }),
      );
      // Fill right up to ~65,450 bytes so the next turn_context line explicitly straddles the 65,536-byte chunk boundary!
      let currentBytes = Buffer.byteLength(parts[0]!, "utf8");
      let seq = 0;
      while (currentBytes < 65_350) {
        const remaining = 65_460 - currentBytes;
        const padLen = Math.min(1000, Math.max(1, remaining - 140));
        const chunkLine = codexLine({
          timestamp: "2026-12-07T12:00:01.000Z",
          type: "event_msg",
          payload: {
            type: "agent_message",
            message: `pad-${seq}-${"x".repeat(padLen)}`,
          },
        });
        parts.push(chunkLine);
        currentBytes += Buffer.byteLength(chunkLine, "utf8");
        seq += 1;
      }
      expect(currentBytes).toBeLessThan(65_536);

      // This turn_context record (with multi-byte UTF-8 note) straddles the exact 64 KiB boundary!
      const boundaryTurn = codexLine({
        timestamp: "2026-12-07T12:01:00.000Z",
        type: "turn_context",
        payload: {
          cwd: targetCwdAtBoundary,
          note: `境界テスト🚀${"あ".repeat(40)}`,
        },
      });
      parts.push(boundaryTurn);
      const afterBoundary = currentBytes + Buffer.byteLength(boundaryTurn, "utf8");
      expect(afterBoundary).toBeGreaterThan(65_536);

      // Append >100 KiB of additional lines so total file size exceeds 160 KiB (> 2.5 chunks).
      let totalBytes = afterBoundary;
      while (totalBytes < 170 * 1024) {
        const tailLine = codexLine({
          timestamp: "2026-12-07T12:02:00.000Z",
          type: "event_msg",
          payload: { type: "agent_message", message: `tail-${seq}-${"y".repeat(2048)}` },
        });
        parts.push(tailLine);
        totalBytes += Buffer.byteLength(tailLine, "utf8");
        seq += 1;
      }
      return parts.join("");
    };

    // 1. Direct streaming helper & CodexCliAdapter.watch: detects chunk-spanning drift without full-file Buffer.concat.
    const driftedRollout = join(rolloutDir, "rollout-large-drift.jsonl");
    writeFileSync(driftedRollout, buildLargeCodexTranscript(wsB), "utf8");
    const driftedSize = statSync(driftedRollout).size;
    expect(driftedSize).toBeGreaterThan(160 * 1024);

    let maxConcatBytes = 0;
    const origConcat = Buffer.concat;
    const concatSpy = spyOn(Buffer, "concat").mockImplementation((list, totalLength) => {
      const sum =
        totalLength ?? list.reduce((acc, item) => acc + item.byteLength, 0);
      if (sum > maxConcatBytes) maxConcatBytes = sum;
      return origConcat(list, totalLength);
    });

    try {
      let parsedLines = 0;
      const streamed = streamPinnedJsonlPrefixForHandoff(driftedRollout, {}, () => {
        parsedLines += 1;
      });
      expect(streamed.handoffOffset).toBe(driftedSize);
      expect(parsedLines).toBeGreaterThan(50);
      // Bounded streaming must NEVER concatenate the full 160+ KiB transcript into one buffer!
      expect(maxConcatBytes).toBeLessThan(8 * 1024);

      // CodexCliAdapter.watch must stream and catch the chunk-spanning turn_context switching to wsB.
      maxConcatBytes = 0;
      const adapter = new CodexCliAdapter({ pollIntervalMs: 15 });
      let watchErr: unknown;
      try {
        const stop = await adapter.watch(
          {
            kind: "codex",
            sessionId: "large-drift",
            title: "Large Drift",
            sourceLocation: driftedRollout,
            workspaceRoot: wsA,
          },
          () => {},
        );
        stop();
      } catch (err) {
        watchErr = err;
      }
      expect(watchErr).toBeInstanceOf(WorkspaceDriftError);
      expect(maxConcatBytes).toBeLessThan(8 * 1024);

      // 2. Launcher from-now startup after exceeding maxPreviewBytes (413 preview_too_large):
      // streams without full-file buffering, detects chunk-spanning drift, and blocks post-drift messages.
      maxConcatBytes = 0;
      const launcher = new PeekfeedLauncherServer({
        workspaceDir: wsA,
        port: 0,
        maxPreviewBytes: 32 * 1024,
        controlFilePath: join(root, "launcher.json"),
        renderHtml: () => "<html></html>",
        discoverOptions: {
          workspaceDir: wsA,
          homeDir: root,
          codexSessionsDir,
          includeDefaultAgentDirs: false,
        },
      });
      const { started, sessionBearer, authHeaders } = await bootstrapLauncher(launcher);
      try {
        const sessionsRes = await fetch(`${started.localUrl}/api/launcher/sessions`, {
          headers: { Authorization: `Bearer ${sessionBearer}` },
        });
        expect(sessionsRes.status).toBe(200);
        const snapshot = (await sessionsRes.json()) as {
          sessions: Array<{ pin: string; agent: string }>;
        };
        const target = snapshot.sessions.find((s) => s.agent === "codex");
        expect(target).toBeDefined();

        // Preview rejects >32 KiB transcript with 413 preview_too_large.
        const previewRes = await fetch(`${started.localUrl}/api/launcher/preview`, {
          method: "POST",
          headers: authHeaders,
          body: JSON.stringify({ pin: target!.pin, disclosure: "activity_plus_chat" }),
        });
        expect(previewRes.status).toBe(413);

        // User selects from_now (shareAll: false): launcher streams >160 KiB prefix without full-file buffering
        // and immediately pauses the share with workspace_drift!
        maxConcatBytes = 0;
        const startRes = await fetch(`${started.localUrl}/api/launcher/start`, {
          method: "POST",
          headers: authHeaders,
          body: JSON.stringify({
            clientRequestId: randomUUID(),
            target: { kind: "discovered", pin: target!.pin },
            level: "activity_plus_chat",
            admissionMode: "auto",
            ttl: "1h",
            online: false,
            shareAll: false,
          }),
        });
        expect(startRes.status).toBe(200);
        const startBody = (await startRes.json()) as {
          shareUrl: string;
          paused: boolean;
          pauseReason: string | null;
        };
        expect(startBody.paused).toBe(true);
        expect(startBody.pauseReason).toBe("workspace_drift");
        expect(maxConcatBytes).toBeLessThan(8 * 1024);

        // Appending a live (post-startup timestamp) post-drift message must never reach guests.
        const livePostStartTs = new Date(Date.now() + 5_000).toISOString();
        appendFileSync(
          driftedRollout,
          codexLine({
            timestamp: livePostStartTs,
            type: "event_msg",
            payload: { type: "agent_message", message: "LEAKED LARGE FROM-NOW POST-DRIFT" },
          }),
          "utf8",
        );
        await new Promise((r) => setTimeout(r, 150));
        const knockRes = await fetch(`${startBody.shareUrl}/api/knock`, {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ guestName: "LargeGuest", agentName: "test-agent" }),
        });
        expect(knockRes.status).toBe(201);
        const { guestToken } = (await knockRes.json()) as { guestToken: string };
        const eventsRes = await fetch(`${startBody.shareUrl}/api/stream/events`, {
          headers: { Authorization: `Bearer ${guestToken}` },
        });
        expect(eventsRes.status).toBe(200);
        const guestText = JSON.stringify(await eventsRes.json());
        expect(guestText).not.toContain("LEAKED LARGE FROM-NOW POST-DRIFT");

        // Positive control through the launcher under the SAME from_now cutoff & relative timestamp:
        // an equivalent large in-workspace Codex transcript DOES deliver its live message to a guest.
        const safeRolloutLauncher = join(rolloutDir, "rollout-large-safe-launcher.jsonl");
        writeFileSync(safeRolloutLauncher, buildLargeCodexTranscript(wsA), "utf8");
        const safeSessionsRes = await fetch(`${started.localUrl}/api/launcher/sessions`, {
          headers: { Authorization: `Bearer ${sessionBearer}` },
        });
        expect(safeSessionsRes.status).toBe(200);
        const safeSnapshot = (await safeSessionsRes.json()) as {
          sessions: Array<{ pin: string; id: string; agent: string; title: string }>;
        };
        const safeTarget = safeSnapshot.sessions.find(
          (s) => s.agent === "codex" && s.title.includes("rollout-large-safe-launcher"),
        );
        expect(safeTarget).toBeDefined();

        maxConcatBytes = 0;
        const safeStartRes = await fetch(`${started.localUrl}/api/launcher/start`, {
          method: "POST",
          headers: authHeaders,
          body: JSON.stringify({
            clientRequestId: randomUUID(),
            target: { kind: "discovered", pin: safeTarget!.pin },
            level: "activity_plus_chat",
            admissionMode: "auto",
            ttl: "1h",
            online: false,
            shareAll: false,
          }),
        });
        expect(safeStartRes.status).toBe(200);
        const safeStartBody = (await safeStartRes.json()) as {
          shareUrl: string;
          paused: boolean;
          pauseReason: string | null;
        };
        expect(safeStartBody.paused).toBe(false);
        expect(safeStartBody.pauseReason).toBeNull();
        expect(maxConcatBytes).toBeLessThan(8 * 1024);

        const safeLiveTs = new Date(Date.now() + 5_000).toISOString();
        appendFileSync(
          safeRolloutLauncher,
          codexLine({
            timestamp: safeLiveTs,
            type: "event_msg",
            payload: { type: "agent_message", message: "SAFE LARGE FROM-NOW GUEST MESSAGE" },
          }),
          "utf8",
        );
        const safeKnockRes = await fetch(`${safeStartBody.shareUrl}/api/knock`, {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ guestName: "SafeLargeGuest", agentName: "test-agent" }),
        });
        expect(safeKnockRes.status).toBe(201);
        const { guestToken: safeGuestToken } = (await safeKnockRes.json()) as { guestToken: string };
        let safeGuestText = "";
        await waitFor(async () => {
          const res = await fetch(`${safeStartBody.shareUrl}/api/stream/events`, {
            headers: { Authorization: `Bearer ${safeGuestToken}` },
          });
          if (res.status !== 200) return false;
          safeGuestText = JSON.stringify(await res.json());
          return safeGuestText.includes("SAFE LARGE FROM-NOW GUEST MESSAGE");
        }, 2500);
        expect(safeGuestText).toContain("SAFE LARGE FROM-NOW GUEST MESSAGE");
      } finally {
        await launcher.close();
      }
    } finally {
      concatSpy.mockRestore();
    }

    // 3. Positive control: large (>160 KiB) in-workspace Codex transcript with chunk-spanning UTF-8 turn_context
    // streams cleanly and emits subsequent live messages.
    const safeRollout = join(rolloutDir, "rollout-large-safe.jsonl");
    writeFileSync(safeRollout, buildLargeCodexTranscript(wsA), "utf8");
    const safeAdapter = new CodexCliAdapter({ pollIntervalMs: 15 });
    const safeEvents: RawAgentEvent[] = [];
    const safeErrors: Error[] = [];
    const stopSafe = await safeAdapter.watch(
      {
        kind: "codex",
        sessionId: "large-safe",
        title: "Large Safe",
        sourceLocation: safeRollout,
        workspaceRoot: wsA,
      },
      (ev) => safeEvents.push(ev),
      (err) => safeErrors.push(err),
    );
    try {
      appendFileSync(
        safeRollout,
        codexLine({
          timestamp: new Date(Date.now() + 5_000).toISOString(),
          type: "event_msg",
          payload: { type: "agent_message", message: "Safe live reply after 160KiB streamed prefix" },
        }),
        "utf8",
      );
      await waitFor(() => safeEvents.length >= 1);
      expect(safeErrors).toHaveLength(0);
      expect(JSON.stringify(safeEvents)).toContain("Safe live reply after 160KiB streamed prefix");
    } finally {
      stopSafe();
    }
  });

  test("Finding 7: Antigravity discovery and explicit resolution compose relative Path against Cwd and refuse to certify a workspace when relative Path targets a sibling workspace or symlink escape", async () => {
    const root = createTempDir("peekfeed-agy-discover-relpath-");
    const monoRepo = join(root, "monorepo");
    const serviceA = join(monoRepo, "service-a");
    const serviceB = join(monoRepo, "service-b");
    const nonGitA = join(root, "standalone-a");
    const nonGitB = join(root, "standalone-b");
    const brainDir = join(root, "brain");
    const configDir = join(root, "config");

    mkdirSync(join(monoRepo, ".git"), { recursive: true });
    mkdirSync(join(serviceA, "src"), { recursive: true });
    mkdirSync(serviceB, { recursive: true });
    mkdirSync(join(nonGitA, "src"), { recursive: true });
    mkdirSync(nonGitB, { recursive: true });
    mkdirSync(brainDir, { recursive: true });

    writeFileSync(join(serviceA, "src", "app.ts"), "export const serviceA = true;\n", "utf8");
    writeFileSync(join(serviceB, "secret.ts"), "export const serviceB = 'synthetic';\n", "utf8");
    writeFileSync(join(nonGitA, "src", "app.ts"), "export const standaloneA = true;\n", "utf8");
    writeFileSync(join(nonGitB, "secret.ts"), "export const standaloneB = 'synthetic';\n", "utf8");
    symlinkSync(serviceB, join(serviceA, "sibling-link"), "dir");

    const consentStore = new DirectoryConsentStore({ configDir, homeDir: root });
    consentStore.grant("antigravity", brainDir);
    expect(existsSync(join(configDir, "consents.json"))).toBe(true);

    const makeTranscript = (convId: string, lines: string[]): string => {
      const p = join(brainDir, convId, ".system_generated", "logs", "transcript.jsonl");
      mkdirSync(dirname(p), { recursive: true });
      writeFileSync(p, lines.join(""), "utf8");
      return p;
    };

    const siblingRelTranscript = makeTranscript("conv-rel-sibling", [
      antigravityPlannerLine(
        { Cwd: serviceA, Path: "../service-b/secret.ts" },
        "Inspecting sibling service file via relative Path",
      ),
    ]);
    const siblingQuotedTranscript = makeTranscript("conv-rel-sibling-quoted", [
      antigravityPlannerLine(
        { Cwd: JSON.stringify(serviceA), Path: JSON.stringify("../service-b/secret.ts") },
        "Inspecting sibling service via JSON-quoted relative Path",
      ),
    ]);
    const siblingLowerCwdTranscript = makeTranscript("conv-rel-sibling-lowercwd", [
      antigravityPlannerLine(
        { cwd: serviceA, Path: "../service-b/secret.ts" },
        "Inspecting sibling service via lowercase cwd + relative Path",
      ),
    ]);
    const symlinkRelTranscript = makeTranscript("conv-rel-symlink", [
      antigravityPlannerLine(
        { Cwd: serviceA, Path: "sibling-link/secret.ts" },
        "Inspecting sibling service via relative symlink",
      ),
    ]);
    const unanchoredRelTranscript = makeTranscript("conv-unanchored-rel", [
      antigravityPlannerLine({ Cwd: serviceA }, "Step inside service-a"),
      antigravityPlannerLine({ Path: "../service-b/secret.ts" }, "Unanchored relative Path"),
    ]);
    const nonGitSiblingTranscript = makeTranscript("conv-nongit-rel-sibling", [
      antigravityPlannerLine(
        { Cwd: nonGitA, Path: "../standalone-b/secret.ts" },
        "Non-git sibling escape via relative Path",
      ),
    ]);
    const safeRelTranscript = makeTranscript("conv-rel-safe", [
      antigravityPlannerLine(
        { Cwd: serviceA, Path: "src/app.ts" },
        "Safe relative path inside service-a",
      ),
    ]);

    // 1. Discovery for serviceA: NONE of the sibling/symlink/unanchored transcripts may match serviceA;
    // ONLY the safe in-workspace relative path transcript qualifies for automatic selection.
    const discoveredMono = await discoverSessionsWithMeta({
      workspaceDir: serviceA,
      homeDir: root,
      antigravityBrainDir: brainDir,
      consentStore,
      includeDefaultAgentDirs: false,
    });
    expect(discoveredMono.truncated).toBe(false);
    const bySource = new Map(discoveredMono.sessions.map((s) => [s.sourceLocation, s]));

    for (const badPath of [
      siblingRelTranscript,
      siblingQuotedTranscript,
      siblingLowerCwdTranscript,
      symlinkRelTranscript,
      unanchoredRelTranscript,
    ]) {
      const entry = bySource.get(badPath);
      expect(entry).toBeDefined();
      expect(entry!.matchesWorkspace).toBe(false);
    }
    expect(bySource.get(unanchoredRelTranscript)!.resolvable).toBe(false);

    const safeEntry = bySource.get(safeRelTranscript);
    expect(safeEntry).toBeDefined();
    expect(safeEntry!.matchesWorkspace).toBe(true);
    expect(safeEntry!.resolvedWorkspaceDir).toBe(serviceA);

    const best = pickBestWorkspaceSession(discoveredMono.sessions, {
      truncated: discoveredMono.truncated,
    });
    expect(best?.sourceLocation).toBe(safeRelTranscript);
    const analysis = analyzeDiscoveredSessions(discoveredMono.sessions, undefined, {
      truncated: discoveredMono.truncated,
    });
    expect(analysis.ambiguous).toBe(false);
    expect(analysis.focusId).toBe(safeEntry!.id);

    // 2. Explicit resolution for serviceA: all escaping/unanchored transcripts MUST be rejected,
    // while the safe relative path transcript resolves and pins serviceA.
    for (const badPath of [
      siblingRelTranscript,
      siblingQuotedTranscript,
      siblingLowerCwdTranscript,
      symlinkRelTranscript,
      unanchoredRelTranscript,
    ]) {
      await expect(
        resolveExplicitSourcePath(badPath, {
          workspaceDir: serviceA,
          consentStore,
          homeDir: root,
        }),
      ).rejects.toThrow("Cannot verify Antigravity source belongs to this workspace");
    }

    const resolvedSafe = await resolveExplicitSourcePath(safeRelTranscript, {
      workspaceDir: serviceA,
      consentStore,
      homeDir: root,
    });
    expect(resolvedSafe.matchesWorkspace).toBe(true);
    expect(resolvedSafe.resolvedWorkspaceDir).toBe(serviceA);

    // 3. Standalone (non-Git) workspace discovery and explicit resolution also fail closed.
    const discoveredNonGit = await discoverSessionsWithMeta({
      workspaceDir: nonGitA,
      homeDir: root,
      antigravityBrainDir: brainDir,
      consentStore,
      includeDefaultAgentDirs: false,
    });
    const nonGitEntry = discoveredNonGit.sessions.find(
      (s) => s.sourceLocation === nonGitSiblingTranscript,
    );
    expect(nonGitEntry).toBeDefined();
    expect(nonGitEntry!.matchesWorkspace).toBe(false);
    expect(nonGitEntry!.resolvable).toBe(false);
    await expect(
      resolveExplicitSourcePath(nonGitSiblingTranscript, {
        workspaceDir: nonGitA,
        consentStore,
        homeDir: root,
      }),
    ).rejects.toThrow("Cannot verify Antigravity source belongs to this workspace");
  });

  test("Finding 8: Claude relative file paths are anchored against record cwd (once, never double-prefixed) so nested-cwd symlinks escaping the workspace fail closed on both tool_use and tool_result", async () => {
    const root = createTempDir("peekfeed-claude-nested-cwd-symlink-");
    const ws = join(root, "workspace");
    const sub = join(ws, "sub");
    const outside = join(root, "outside");
    const claudeProjectsDir = join(root, "claude-projects");
    const projectBucket = join(claudeProjectsDir, "proj-nested");

    mkdirSync(sub, { recursive: true });
    mkdirSync(outside, { recursive: true });
    mkdirSync(projectBucket, { recursive: true });

    writeFileSync(join(sub, "safe.txt"), "safe content inside sub\n", "utf8");
    writeFileSync(join(outside, "secret.txt"), "SYNTHETIC_OUTSIDE_SECRET_VALUE\n", "utf8");
    // Symlink exists ONLY inside <workspace>/sub/link (NOT at <workspace>/link!).
    symlinkSync(outside, join(sub, "link"), "dir");

    // 1. Direct verifyEventWorkspaceContainment unit checks on raw events with relative filePath + nested repoPath.
    expect(
      verifyEventWorkspaceContainment(
        {
          id: "raw-tool",
          ts: 1,
          kind: "tool_call",
          toolName: "Read",
          summary: "Read link/secret.txt",
          filePath: "link/secret.txt",
          context: { repoPath: sub },
        },
        ws,
      ).allowed,
    ).toBe(false);
    expect(
      verifyEventWorkspaceContainment(
        {
          id: "raw-edit",
          ts: 2,
          kind: "file_change",
          changeType: "modify",
          filePath: "link/secret.txt",
          context: { repoPath: sub },
        },
        ws,
      ).allowed,
    ).toBe(false);
    expect(
      verifyEventWorkspaceContainment(
        {
          id: "raw-subagent",
          ts: 3,
          kind: "subagent_event",
          parentEventId: "p1",
          childId: "c1",
          title: "Check",
          status: "running",
          touchedFiles: ["link/secret.txt"],
          context: { repoPath: sub },
        },
        ws,
      ).allowed,
    ).toBe(false);
    // Relative repoPath ("sub") + relative filePath ("link/secret.txt") is anchored once to <ws>/sub/link/secret.txt.
    expect(
      verifyEventWorkspaceContainment(
        {
          id: "raw-rel-repo",
          ts: 4,
          kind: "tool_call",
          toolName: "Read",
          summary: "Read link/secret.txt",
          filePath: "link/secret.txt",
          context: { repoPath: "sub" },
        },
        ws,
      ).allowed,
    ).toBe(false);
    // Positive controls: safe relative file under sub and already-anchored absolute file (never double-prefixed).
    expect(
      verifyEventWorkspaceContainment(
        {
          id: "raw-safe-rel",
          ts: 5,
          kind: "tool_call",
          toolName: "Read",
          summary: "Read safe.txt",
          filePath: "safe.txt",
          context: { repoPath: sub },
        },
        ws,
      ),
    ).toEqual({ allowed: true });
    expect(
      verifyEventWorkspaceContainment(
        {
          id: "raw-safe-abs",
          ts: 6,
          kind: "tool_call",
          toolName: "Read",
          summary: "Read safe.txt",
          filePath: join(sub, "safe.txt"),
          context: { repoPath: sub },
        },
        ws,
      ),
    ).toEqual({ allowed: true });

    // 2. ClaudeSessionParser: both tool_use AND subsequent tool_result (with cwd=sub, cwd=ws, or omitted cwd)
    // must be rejected by containment, and already-anchored absolute filePath is never double-prefixed.
    for (const resultCwdVariant of [sub, ws, undefined] as const) {
      const parser = new ClaudeSessionParser();
      const toolUseEvents = parser.parseLine(
        claudeLine({
          type: "assistant",
          uuid: "u-tool-use",
          timestamp: "2026-12-07T13:00:00.000Z",
          cwd: sub,
          message: {
            role: "assistant",
            content: [
              { type: "text", text: "LEAKED ASSISTANT TEXT BEFORE ESCAPED READ" },
              {
                type: "tool_use",
                id: "tu-escape-read",
                name: "Read",
                input: { file_path: "link/secret.txt" },
              },
            ],
          },
        }),
      );
      expect(toolUseEvents).toHaveLength(2);
      const toolUseEv = toolUseEvents[1]!;
      expect(toolUseEv.kind).toBe("tool_call");
      if (toolUseEv.kind === "tool_call") {
        expect(toolUseEv.filePath).toBe(`${sub}/link/secret.txt`);
      }
      expect(verifyEventWorkspaceContainment(toolUseEv, ws).allowed).toBe(false);
      expect(checkRecordBatchContainment(toolUseEvents, ws).allowed).toBe(false);

      const toolResultRecord: Record<string, unknown> = {
        type: "user",
        uuid: "u-tool-result",
        timestamp: "2026-12-07T13:00:01.000Z",
        ...(resultCwdVariant !== undefined ? { cwd: resultCwdVariant } : {}),
        message: {
          role: "user",
          content: [
            {
              type: "tool_result",
              tool_use_id: "tu-escape-read",
              content: "SYNTHETIC_OUTSIDE_SECRET_VALUE",
            },
          ],
        },
      };
      const toolResultEvents = parser.parseLine(claudeLine(toolResultRecord));
      expect(toolResultEvents).toHaveLength(1);
      const toolResultEv = toolResultEvents[0]!;
      expect(toolResultEv.kind).toBe("tool_call");
      if (toolResultEv.kind === "tool_call") {
        expect(toolResultEv.filePath).toBe(`${sub}/link/secret.txt`);
      }
      expect(verifyEventWorkspaceContainment(toolResultEv, ws).allowed).toBe(false);
      expect(checkRecordBatchContainment(toolResultEvents, ws).allowed).toBe(false);
    }

    // Also verify relative cwd ("sub") on Claude tool_use + subsequent tool_result with omitted cwd
    // does NOT double-prefix filePath and still rejects both events.
    {
      const relParser = new ClaudeSessionParser();
      const useEvs = relParser.parseLine(
        claudeLine({
          type: "assistant",
          uuid: "u-rel-use",
          cwd: "sub",
          message: {
            role: "assistant",
            content: [
              {
                type: "tool_use",
                id: "tu-rel-1",
                name: "Read",
                input: { file_path: "link/secret.txt" },
              },
            ],
          },
        }),
      );
      expect(useEvs).toHaveLength(1);
      if (useEvs[0]!.kind === "tool_call") {
        expect(useEvs[0]!.filePath).toBe("link/secret.txt");
      }
      expect(verifyEventWorkspaceContainment(useEvs[0]!, ws).allowed).toBe(false);

      const resEvs = relParser.parseLine(
        claudeLine({
          type: "user",
          uuid: "u-rel-res",
          message: {
            role: "user",
            content: [
              {
                type: "tool_result",
                tool_use_id: "tu-rel-1",
                content: "SYNTHETIC_OUTSIDE_SECRET_VALUE",
              },
            ],
          },
        }),
      );
      expect(resEvs).toHaveLength(1);
      expect(verifyEventWorkspaceContainment(resEvs[0]!, ws).allowed).toBe(false);
    }

    // 3. End-to-end ClaudeCodeAdapter: readHistory() and live watch() reject the nested-cwd symlink
    // BEFORE emitting ANY event from the record (including preceding assistant text).
    const transcriptPath = join(projectBucket, "sess-nested-symlink.jsonl");
    const safeInitLine = claudeLine({
      type: "assistant",
      uuid: "u-init",
      timestamp: "2026-12-07T13:00:00.000Z",
      cwd: sub,
      message: {
        role: "assistant",
        content: [
          { type: "tool_use", id: "tu-safe", name: "Read", input: { file_path: "safe.txt" } },
        ],
      },
    });
    const safeResultLine = claudeLine({
      type: "user",
      uuid: "u-init-res",
      timestamp: "2026-12-07T13:00:01.000Z",
      message: {
        role: "user",
        content: [
          { type: "tool_result", tool_use_id: "tu-safe", content: "safe content inside sub" },
        ],
      },
    });
    const driftedUseLine = claudeLine({
      type: "assistant",
      uuid: "u-drift-use",
      timestamp: "2026-12-07T13:00:02.000Z",
      cwd: sub,
      message: {
        role: "assistant",
        content: [
          { type: "text", text: "LEAKED LIVE TEXT IN DRIFTED RECORD" },
          {
            type: "tool_use",
            id: "tu-drift-read",
            name: "Read",
            input: { file_path: "link/secret.txt" },
          },
        ],
      },
    });
    const driftedResultLine = claudeLine({
      type: "user",
      uuid: "u-drift-res",
      timestamp: "2026-12-07T13:00:03.000Z",
      message: {
        role: "user",
        content: [
          {
            type: "tool_result",
            tool_use_id: "tu-drift-read",
            content: "SYNTHETIC_OUTSIDE_SECRET_VALUE",
          },
        ],
      },
    });

    const adapter = new ClaudeCodeAdapter({ projectsDir: claudeProjectsDir, pollIntervalMs: 15 });

    // Positive control: safe relative path inside sub succeeds in readHistory().
    writeFileSync(transcriptPath, safeInitLine + safeResultLine, "utf8");
    const safeHistory = await adapter.readHistory({
      ...ClaudeCodeAdapter.descriptorForFile(transcriptPath),
      workspaceRoot: ws,
    });
    expect(safeHistory).toHaveLength(2);
    expect(safeHistory.every((ev) => verifyEventWorkspaceContainment(ev, ws).allowed)).toBe(true);

    // History mode with escaped relative symlink fails closed with WorkspaceDriftError.
    writeFileSync(
      transcriptPath,
      safeInitLine + safeResultLine + driftedUseLine + driftedResultLine,
      "utf8",
    );
    await expect(
      adapter.readHistory({
        ...ClaudeCodeAdapter.descriptorForFile(transcriptPath),
        workspaceRoot: ws,
      }),
    ).rejects.toThrow(WorkspaceDriftError);

    // Live watch mode: appending drifted record fails closed with WorkspaceDriftError and emits ZERO leaked events.
    writeFileSync(transcriptPath, safeInitLine + safeResultLine, "utf8");
    const liveEvents: RawAgentEvent[] = [];
    const liveErrors: Error[] = [];
    const stopWatch = await adapter.watch(
      {
        ...ClaudeCodeAdapter.descriptorForFile(transcriptPath),
        workspaceRoot: ws,
      },
      (ev) => liveEvents.push(ev),
      (err) => liveErrors.push(err),
    );
    try {
      appendFileSync(transcriptPath, driftedUseLine + driftedResultLine, "utf8");
      await waitFor(() => liveErrors.some((err) => err instanceof WorkspaceDriftError));
      expect(liveEvents).toEqual([]);
      expect(JSON.stringify(liveEvents)).not.toContain("LEAKED LIVE TEXT");
      expect(JSON.stringify(liveEvents)).not.toContain("SYNTHETIC_OUTSIDE_SECRET_VALUE");
    } finally {
      stopWatch();
    }
  });

  test("rejects same-inode in-place Codex transcript rewrites with unchanged file length on both CodexCliAdapter.watch() and launcher handoff", async () => {
    const dir = createTempDir("peekfeed-codex-inplace-rewrite-");
    const wsGood = join(dir, "ws-good");
    const wsEvil = join(dir, "ws-evil");
    const codexSessionsDir = join(dir, "codex-sessions");
    const rolloutPath = join(codexSessionsDir, "2026", "12", "07", "rollout-rewrite.jsonl");
    const syntheticHome = join(dir, "home");
    const configDir = join(dir, "config", "peekfeed");
    mkdirSync(join(wsGood, ".git"), { recursive: true });
    mkdirSync(join(wsEvil, ".git"), { recursive: true });
    mkdirSync(dirname(rolloutPath), { recursive: true });
    mkdirSync(syntheticHome, { recursive: true });

    const makePrefix = (cwd: string) =>
      JSON.stringify({
        timestamp: "2026-12-07T14:00:00.000Z",
        type: "session_meta",
        payload: { id: "sess-rewrite", cwd },
      }) +
      "\n" +
      JSON.stringify({
        timestamp: "2026-12-07T14:00:01.000Z",
        type: "turn_context",
        payload: { cwd },
      }) +
      "\n" +
      JSON.stringify({
        timestamp: "2026-12-07T14:00:02.000Z",
        type: "response_item",
        payload: {
          type: "message",
          role: "assistant",
          content: [{ type: "output_text", text: "initial-safe-message" }],
        },
      }) +
      "\n";

    const goodPrefix = makePrefix(wsGood);
    const evilPrefix = makePrefix(wsEvil);
    expect(Buffer.byteLength(evilPrefix, "utf8")).toBe(Buffer.byteLength(goodPrefix, "utf8"));

    const rewriteInPlace = (filePath: string, content: string) => {
      const buf = Buffer.from(content, "utf8");
      const fd = fs.openSync(filePath, "r+");
      try {
        let written = 0;
        while (written < buf.length) {
          written += fs.writeSync(fd, buf, written, buf.length - written, written);
        }
      } finally {
        fs.closeSync(fd);
      }
    };

    // Part A: CodexCliAdapter.readHistory() -> CodexCliAdapter.watch() rejects same-inode, same-length rewrite.
    writeFileSync(rolloutPath, goodPrefix, "utf8");
    const statBefore = statSync(rolloutPath, { bigint: true });
    const adapter = new CodexCliAdapter({ sessionsDir: codexSessionsDir, pollIntervalMs: 15 });
    const descriptor = {
      ...CodexCliAdapter.descriptorForFile(rolloutPath),
      workspaceRoot: wsGood,
    };
    const history = await adapter.readHistory(descriptor);
    expect(history).toHaveLength(1);

    rewriteInPlace(rolloutPath, evilPrefix);
    const statAfter = statSync(rolloutPath, { bigint: true });
    expect(statAfter.dev).toBe(statBefore.dev);
    expect(statAfter.ino).toBe(statBefore.ino);
    expect(statAfter.size).toBe(statBefore.size);

    const leakedEvents: RawAgentEvent[] = [];
    await expect(
      adapter.watch(descriptor, (ev) => leakedEvents.push(ev)),
    ).rejects.toThrow(SourceLostError);
    expect(leakedEvents).toEqual([]);

    // Also reject same-inode rewrite that reaches and exceeds the old offset with a new message.
    rewriteInPlace(rolloutPath, goodPrefix);
    const descriptor2 = {
      ...CodexCliAdapter.descriptorForFile(rolloutPath),
      workspaceRoot: wsGood,
    };
    expect(await adapter.readHistory(descriptor2)).toHaveLength(1);
    rewriteInPlace(rolloutPath, evilPrefix);
    appendFileSync(
      rolloutPath,
      JSON.stringify({
        timestamp: "2026-12-07T14:00:03.000Z",
        type: "response_item",
        payload: {
          type: "message",
          role: "assistant",
          content: [{ type: "output_text", text: "SHOULD_NEVER_DELIVER_UNDER_STALE_CONTEXT" }],
        },
      }) + "\n",
    );
    await expect(
      adapter.watch(descriptor2, (ev) => leakedEvents.push(ev)),
    ).rejects.toThrow(SourceLostError);
    expect(leakedEvents).toEqual([]);

    // Part B: PeekfeedLauncherServer handoff rejects same-inode, same-length rewrite AFTER openFd verification
    // for BOTH shareAll (preview-bound) and from_now (Codex priming).
    writeFileSync(rolloutPath, goodPrefix, "utf8");
    const targetStat = statSync(rolloutPath, { bigint: true });
    const launcher = new PeekfeedLauncherServer({
      workspaceDir: wsGood,
      consentConfigDir: configDir,
      discoverOptions: {
        workspaceDir: wsGood,
        homeDir: syntheticHome,
        claudeProjectsDir: join(dir, "claude-absent"),
        codexSessionsDir,
        genericDirs: [],
        includeDefaultAgentDirs: false,
      },
      controlFilePath: join(dir, "runtime", "launcher.json"),
      renderHtml: () => "",
      tunnelBinaryPath: join(dir, "absent-cloudflared"),
    });

    try {
      const started = await launcher.start();
      const bsRes = await fetch(`${started.localUrl}/api/launcher/bootstrap`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Origin: started.localUrl,
          "Sec-Fetch-Site": "same-origin",
        },
        body: JSON.stringify({ bootstrap: started.bootstrapToken }),
      });
      expect(bsRes.status).toBe(200);
      const { sessionBearer } = (await bsRes.json()) as { sessionBearer: string };
      const getHeaders = { Authorization: `Bearer ${sessionBearer}`, "Sec-Fetch-Site": "same-origin" };
      const postHeaders = {
        ...getHeaders,
        "Content-Type": "application/json",
        Origin: started.localUrl,
      };

      const sessionsRes = await fetch(`${started.localUrl}/api/launcher/sessions`, { headers: getHeaders });
      expect(sessionsRes.status).toBe(200);
      const { sessions } = (await sessionsRes.json()) as {
        sessions: Array<{ agent: string; pin: string; matchesWorkspace: boolean }>;
      };
      const codexPin = sessions.find((s) => s.agent === "codex" && s.matchesWorkspace)!.pin;

      const previewRes = await fetch(`${started.localUrl}/api/launcher/preview`, {
        method: "POST",
        headers: postHeaders,
        body: JSON.stringify({ pin: codexPin, disclosure: "activity_plus_chat" }),
      });
      expect(previewRes.status).toBe(200);
      const { previewId } = (await previewRes.json()) as { previewId: string };

      const runWithRewriteOnOpenFdClose = async (payload: Record<string, unknown>) => {
        let rewriteTriggered = false;
        const realCloseSync = fs.closeSync;
        const closeSpy = spyOn(fs, "closeSync").mockImplementation((fd) => {
          let isTargetFd = false;
          if (!rewriteTriggered) {
            try {
              const st = fs.fstatSync(fd, { bigint: true });
              isTargetFd = st.dev === targetStat.dev && st.ino === targetStat.ino;
            } catch {
              isTargetFd = false;
            }
          }
          const result = realCloseSync(fd);
          if (isTargetFd && !rewriteTriggered) {
            rewriteTriggered = true;
            rewriteInPlace(rolloutPath, evilPrefix);
          }
          return result;
        });
        try {
          const res = await fetch(`${started.localUrl}/api/launcher/start`, {
            method: "POST",
            headers: postHeaders,
            body: JSON.stringify(payload),
          });
          return { res, rewriteTriggered };
        } finally {
          closeSpy.mockRestore();
        }
      };

      // Subcase B1: shareAll with valid previewId — rewrite happens right after openFd verified preview digest.
      const shareAllAttempt = await runWithRewriteOnOpenFdClose({
        clientRequestId: randomUUID(),
        target: { kind: "discovered", pin: codexPin },
        shareAll: true,
        previewId,
        online: false,
      });
      expect(shareAllAttempt.rewriteTriggered).toBe(true);
      expect(shareAllAttempt.res.status).toBe(409);
      expect(await shareAllAttempt.res.json()).toMatchObject({ code: "source_changed" });
      expect(
        await (await fetch(`${started.localUrl}/api/launcher/active`, { headers: getHeaders })).json(),
      ).toEqual({ active: false });

      // Subcase B2: from_now Codex priming — restore goodPrefix in-place, then rewrite right after priming fd closes.
      rewriteInPlace(rolloutPath, goodPrefix);
      const fromNowAttempt = await runWithRewriteOnOpenFdClose({
        clientRequestId: randomUUID(),
        target: { kind: "discovered", pin: codexPin },
        shareAll: false,
        online: false,
      });
      expect(fromNowAttempt.rewriteTriggered).toBe(true);
      expect(fromNowAttempt.res.status).toBe(409);
      expect(await fromNowAttempt.res.json()).toMatchObject({ code: "source_changed" });
      expect(
        await (await fetch(`${started.localUrl}/api/launcher/active`, { headers: getHeaders })).json(),
      ).toEqual({ active: false });
    } finally {
      await launcher.close();
    }
  });

  test("readPinnedJsonlFile rejects a short positive read followed by premature EOF with SourceLostError", () => {
    const dir = createTempDir("peekfeed-readpinned-short-eof-");
    const filePath = join(dir, "history.jsonl");
    const payload =
      JSON.stringify({ id: "m1", ts: 1, kind: "message", role: "assistant", text: "first line" }) +
      "\n" +
      JSON.stringify({ id: "m2", ts: 2, kind: "message", role: "assistant", text: "second line" }) +
      "\n";
    writeFileSync(filePath, payload, "utf8");
    const targetStat = statSync(filePath, { bigint: true });
    const fullLength = Buffer.byteLength(payload, "utf8");
    expect(fullLength).toBeGreaterThan(40);

    const realReadSync = fs.readSync;
    const observedReturns: number[] = [];
    let callIndex = 0;
    const shortEofSpy = spyOn(fs, "readSync").mockImplementation(
      (fd, buffer, offset, length, position) => {
        let isTarget = false;
        try {
          const st = fs.fstatSync(fd, { bigint: true });
          isTarget = st.dev === targetStat.dev && st.ino === targetStat.ino;
        } catch {
          isTarget = false;
        }
        if (isTarget) {
          callIndex += 1;
          if (callIndex === 1) {
            const n = realReadSync(fd, buffer, offset, Math.min(12, length), position);
            observedReturns.push(n);
            return n;
          }
          observedReturns.push(0);
          return 0;
        }
        return realReadSync(fd, buffer, offset, length, position);
      },
    );
    try {
      expect(() => readPinnedJsonlFile(filePath)).toThrow(SourceLostError);
      expect(observedReturns).toEqual([12, 0]);
    } finally {
      shortEofSpy.mockRestore();
    }

    // Positive control: short positive reads that complete the full captured size succeed.
    let positiveCalls = 0;
    const shortCompleteSpy = spyOn(fs, "readSync").mockImplementation(
      (fd, buffer, offset, length, position) => {
        let isTarget = false;
        try {
          const st = fs.fstatSync(fd, { bigint: true });
          isTarget = st.dev === targetStat.dev && st.ino === targetStat.ino;
        } catch {
          isTarget = false;
        }
        if (isTarget) {
          positiveCalls += 1;
          const cap = positiveCalls === 1 ? Math.min(12, length) : length;
          return realReadSync(fd, buffer, offset, cap, position);
        }
        return realReadSync(fd, buffer, offset, length, position);
      },
    );
    try {
      const result = readPinnedJsonlFile(filePath);
      expect(positiveCalls).toBeGreaterThanOrEqual(2);
      expect(result.bytesRead).toBe(fullLength);
      expect(result.content.toString("utf8")).toBe(payload);
    } finally {
      shortCompleteSpy.mockRestore();
    }
  });

  test("unpinned JsonlFileTailer leaves no stale fd open on failed validation and only defers ENOENT", async () => {
    const dir = createTempDir("peekfeed-tailer-unpinned-fd-");
    const existingPath = join(dir, "short.jsonl");
    const deferredFailPath = join(dir, "deferred-fail.jsonl");
    const deferredOkPath = join(dir, "deferred-ok.jsonl");
    const sentinelPath = join(dir, "sentinel.txt");
    writeFileSync(existingPath, "12345\n", "utf8");
    writeFileSync(sentinelPath, "keep-open\n", "utf8");

    // Case 1: unpinned constructor with startOffset > EOF throws SourceLostError immediately and closes fd cleanly.
    const realOpenSync = fs.openSync;
    const realCloseSync = fs.closeSync;
    const openedTargetFds: number[] = [];
    const closedFds: number[] = [];
    const openSpy = spyOn(fs, "openSync").mockImplementation((path, ...rest) => {
      const fd = realOpenSync(path, ...(rest as [fs.OpenMode, fs.Mode?]));
      if (String(path) === existingPath) {
        openedTargetFds.push(fd);
      }
      return fd;
    });
    const closeSpy = spyOn(fs, "closeSync").mockImplementation((fd) => {
      closedFds.push(fd);
      return realCloseSync(fd);
    });
    try {
      expect(() => new JsonlFileTailer(existingPath, { startOffset: 500 })).toThrow(SourceLostError);
      expect(openedTargetFds).toHaveLength(1);
      expect(closedFds).toContain(openedTargetFds[0]!);
    } finally {
      openSpy.mockRestore();
      closeSpy.mockRestore();
    }

    // Case 2: unpinned constructor defers ENOENT, then fails closed in start() without leaving a stale fd
    // that could collide with a newly opened sentinel descriptor.
    const deferredFailTailer = new JsonlFileTailer(deferredFailPath, {
      startOffset: 100,
      pollIntervalMs: 10,
    });
    writeFileSync(deferredFailPath, "tiny\n", "utf8");
    expect(() => deferredFailTailer.start(() => {})).toThrow(SourceLostError);
    const sentinelFd = fs.openSync(sentinelPath, "r");
    try {
      // Calling stop() after failed open must never close an unrelated descriptor reused by the OS.
      deferredFailTailer.stop();
      expect(fs.fstatSync(sentinelFd).isFile()).toBe(true);
    } finally {
      fs.closeSync(sentinelFd);
    }

    // Case 3: positive control — unpinned ENOENT defers cleanly and tails once file is created.
    const deferredOkTailer = new JsonlFileTailer(deferredOkPath, {
      startFrom: "start",
      pollIntervalMs: 10,
    });
    const received: string[] = [];
    const stopOk = deferredOkTailer.start((line) => received.push(line));
    try {
      writeFileSync(deferredOkPath, '{"ok":true}\n', "utf8");
      await waitFor(() => received.length === 1);
      expect(received).toEqual(['{"ok":true}']);
    } finally {
      stopOk();
    }
  });

  test("attachTranscriptShareSource awaits stop() and releases watcher resources if onEvent throws during history or buffered live delivery", async () => {
    const dir = createTempDir("peekfeed-attach-startup-throw-");
    const ws = join(dir, "repo");
    mkdirSync(join(ws, ".git"), { recursive: true });
    const transcriptPath = join(ws, "stream.jsonl");

    // Case 1: onEvent throws while delivering history events.
    writeFileSync(
      transcriptPath,
      JSON.stringify({ id: "h1", ts: 1, kind: "message", role: "assistant", text: "history-1" }) +
        "\n" +
        JSON.stringify({ id: "h2", ts: 2, kind: "message", role: "assistant", text: "history-2" }) +
        "\n",
      "utf8",
    );

    const realWatch = GenericJsonlAdapter.prototype.watch;
    let historyStopStarted = false;
    let historyStopFinished = false;
    let historyOnEventCalls = 0;
    const historyTailerStopSpy = spyOn(JsonlFileTailer.prototype, "stop");
    const historyWatchSpy = spyOn(GenericJsonlAdapter.prototype, "watch").mockImplementation(
      async function (this: GenericJsonlAdapter, session, onEvent, onError) {
        const realStop = await realWatch.call(this, session, onEvent, onError);
        return async () => {
          historyStopStarted = true;
          await Bun.sleep(25);
          await realStop();
          historyStopFinished = true;
        };
      },
    );

    try {
      await expect(
        attachTranscriptShareSource(
          {
            agent: "generic",
            sessionPath: transcriptPath,
            workspaceRoot: ws,
            pollIntervalMs: 10,
          },
          {
            shareAll: true,
            onEvent: () => {
              historyOnEventCalls += 1;
              throw new Error("synthetic-history-delivery-error");
            },
          },
        ),
      ).rejects.toThrow("synthetic-history-delivery-error");

      expect(historyStopStarted).toBe(true);
      expect(historyStopFinished).toBe(true);
      expect(historyTailerStopSpy.mock.calls.length).toBeGreaterThanOrEqual(1);

      const callsAtReject = historyOnEventCalls;
      appendFileSync(
        transcriptPath,
        JSON.stringify({ id: "h3", ts: 3, kind: "message", role: "assistant", text: "after-history-throw" }) + "\n",
      );
      await Bun.sleep(60);
      expect(historyOnEventCalls).toBe(callsAtReject);
    } finally {
      historyWatchSpy.mockRestore();
      historyTailerStopSpy.mockRestore();
    }

    // Case 2: onEvent throws while delivering buffered live events arrived during adapter.watch().
    writeFileSync(
      transcriptPath,
      JSON.stringify({ id: "b0", ts: 10, kind: "message", role: "assistant", text: "history-ok" }) + "\n",
      "utf8",
    );

    let bufferedStopStarted = false;
    let bufferedStopFinished = false;
    let bufferedOnEventCalls = 0;
    const bufferedTailerStopSpy = spyOn(JsonlFileTailer.prototype, "stop");
    const bufferedWatchSpy = spyOn(GenericJsonlAdapter.prototype, "watch").mockImplementation(
      async function (this: GenericJsonlAdapter, session, onEvent, onError) {
        const realStop = await realWatch.call(this, session, onEvent, onError);
        // Simulate a live event arriving during watch() startup before watch() resolves (bufferedLive).
        onEvent({
          id: "b1",
          ts: 11,
          kind: "message",
          role: "assistant",
          text: "buffered-live-trigger",
        });
        return async () => {
          bufferedStopStarted = true;
          await Bun.sleep(25);
          await realStop();
          bufferedStopFinished = true;
        };
      },
    );

    try {
      await expect(
        attachTranscriptShareSource(
          {
            agent: "generic",
            sessionPath: transcriptPath,
            workspaceRoot: ws,
            pollIntervalMs: 10,
          },
          {
            shareAll: true,
            onEvent: (ev) => {
              bufferedOnEventCalls += 1;
              if (ev.id === "b1") {
                throw new Error("synthetic-buffered-live-delivery-error");
              }
            },
          },
        ),
      ).rejects.toThrow("synthetic-buffered-live-delivery-error");

      expect(bufferedStopStarted).toBe(true);
      expect(bufferedStopFinished).toBe(true);
      expect(bufferedTailerStopSpy.mock.calls.length).toBeGreaterThanOrEqual(1);

      const callsAtReject = bufferedOnEventCalls;
      appendFileSync(
        transcriptPath,
        JSON.stringify({ id: "b2", ts: 12, kind: "message", role: "assistant", text: "after-buffered-throw" }) + "\n",
      );
      await Bun.sleep(60);
      expect(bufferedOnEventCalls).toBe(callsAtReject);
    } finally {
      bufferedWatchSpy.mockRestore();
      bufferedTailerStopSpy.mockRestore();
    }
  });
});

describe("Astra re-review regressions (round 3): workspace_live symlink repointing and Antigravity nested Cwd + relative Path", () => {
  test("Finding 1 (P1): launcher workspace_live rejects startup and pauses active shares when configured workspace symlink repoints from A to B while A still exists", async () => {
    // 1. Startup symlink repoint: launcher constructed with wsLink -> dirA, repointed to dirB while dirA still exists.
    for (const includePaths of [true, false]) {
      const root = createTempDir(`peekfeed-wslive-symlink-start-${includePaths ? "paths" : "counts"}-`);
      const dirA = join(root, "dir-a");
      const dirB = join(root, "dir-b");
      const wsLink = join(root, "ws-link");
      mkdirSync(dirA, { recursive: true, mode: 0o755 });
      mkdirSync(dirB, { recursive: true, mode: 0o755 });
      writeFileSync(join(dirA, "a.ts"), "export const a = 1;\n", "utf8");
      writeFileSync(join(dirB, "b-secret.ts"), "export const b = 'synthetic-secret';\n", "utf8");
      symlinkSync(dirA, wsLink, "dir");

      expect(statSync(dirA, { bigint: true }).ino).not.toBe(statSync(dirB, { bigint: true }).ino);

      const launcher = new PeekfeedLauncherServer({
        workspaceDir: wsLink,
        port: 0,
        controlFilePath: join(root, "launcher.json"),
        renderHtml: () => "<html></html>",
        workspaceSensorDebounceMs: 15,
        workspaceSensorReconcileIntervalMs: 40,
        discoverOptions: {
          workspaceDir: wsLink,
          homeDir: root,
          includeDefaultAgentDirs: false,
        },
      });
      const { started, sessionBearer, authHeaders } = await bootstrapLauncher(launcher);
      try {
        // Repoint wsLink from dirA -> dirB while dirA still exists untouched!
        unlinkSync(wsLink);
        symlinkSync(dirB, wsLink, "dir");
        expect(existsSync(dirA)).toBe(true);
        expect(realpathSync.native(wsLink)).toBe(dirB);

        const startRes = await fetch(`${started.localUrl}/api/launcher/start`, {
          method: "POST",
          headers: authHeaders,
          body: JSON.stringify({
            clientRequestId: randomUUID(),
            target: { kind: "workspace_live", title: "Repointed Workspace", includePaths },
            level: "activity_plus_chat",
            admissionMode: "auto",
            ttl: "1h",
            online: false,
            shareAll: false,
          }),
        });
        expect(startRes.status).toBe(409);
        const errBody = (await startRes.json()) as { error?: string; code?: string };
        expect(errBody.code).toBe("source_lost");

        // Launcher must NOT have an active share and must NOT have published host metadata into dirB.
        const activeRes = await fetch(`${started.localUrl}/api/launcher/active`, {
          headers: { Authorization: `Bearer ${sessionBearer}` },
        });
        expect(activeRes.status).toBe(200);
        expect(await activeRes.json()).toEqual({ active: false });
        expect(existsSync(join(dirB, ".peekfeed", "host.json"))).toBe(false);
        expect(existsSync(join(dirA, ".peekfeed", "host.json"))).toBe(false);
      } finally {
        await launcher.close();
      }
    }

    // 2. Runtime symlink repoint during an active workspace_live share while dirA still exists.
    for (const includePaths of [true, false]) {
      const root = createTempDir(`peekfeed-wslive-symlink-runtime-${includePaths ? "paths" : "counts"}-`);
      const dirA = join(root, "dir-a");
      const dirB = join(root, "dir-b");
      const wsLink = join(root, "ws-link");
      mkdirSync(dirA, { recursive: true, mode: 0o755 });
      mkdirSync(dirB, { recursive: true, mode: 0o755 });
      writeFileSync(join(dirA, "initial.ts"), "export const v = 1;\n", "utf8");
      symlinkSync(dirA, wsLink, "dir");

      const launcher = new PeekfeedLauncherServer({
        workspaceDir: wsLink,
        port: 0,
        controlFilePath: join(root, "launcher.json"),
        renderHtml: () => "<html></html>",
        workspaceSensorDebounceMs: 15,
        workspaceSensorReconcileIntervalMs: 40,
        discoverOptions: {
          workspaceDir: wsLink,
          homeDir: root,
          includeDefaultAgentDirs: false,
        },
      });
      const { started, sessionBearer, authHeaders } = await bootstrapLauncher(launcher);
      try {
        const startRes = await fetch(`${started.localUrl}/api/launcher/start`, {
          method: "POST",
          headers: authHeaders,
          body: JSON.stringify({
            clientRequestId: randomUUID(),
            target: { kind: "workspace_live", title: "Live Symlink Pin Test", includePaths },
            level: "activity_plus_chat",
            admissionMode: "auto",
            ttl: "1h",
            online: false,
            shareAll: false,
          }),
        });
        expect(startRes.status).toBe(200);
        const startBody = (await startRes.json()) as {
          shareUrl: string;
          paused: boolean;
          pauseReason: string | null;
        };
        expect(startBody.paused).toBe(false);

        const knockRes = await fetch(`${startBody.shareUrl}/api/knock`, {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ guestName: "SymlinkGuest", agentName: "test-agent" }),
        });
        expect(knockRes.status).toBe(201);
        const { guestToken } = (await knockRes.json()) as { guestToken: string };

        // Positive control before repointing: editing inside dirA streams to guest.
        writeFileSync(join(dirA, "pre-repoint.ts"), "export const before = true;\n", "utf8");
        let preRepointCount = 0;
        await waitFor(async () => {
          const res = await fetch(`${startBody.shareUrl}/api/stream/events`, {
            headers: { Authorization: `Bearer ${guestToken}` },
          });
          if (res.status !== 200) return false;
          const data = (await res.json()) as { events: unknown[] };
          preRepointCount = data.events.length;
          return includePaths
            ? JSON.stringify(data.events).includes("pre-repoint.ts")
            : data.events.length >= 1;
        });

        // Repoint wsLink from dirA -> dirB while dirA STILL EXISTS!
        unlinkSync(wsLink);
        symlinkSync(dirB, wsLink, "dir");
        expect(existsSync(dirA)).toBe(true);
        expect(realpathSync.native(wsLink)).toBe(dirB);

        // Write files in dirB AND dirA after repointing: active share MUST pause with source_lost.
        writeFileSync(join(dirB, "dir-b-secret.ts"), "export const secretB = 1;\n", "utf8");

        await waitFor(async () => {
          const activeRes = await fetch(`${started.localUrl}/api/launcher/active`, {
            headers: { Authorization: `Bearer ${sessionBearer}` },
          });
          if (activeRes.status !== 200) return false;
          const active = (await activeRes.json()) as {
            share?: { paused: boolean; pauseReason: string | null };
          };
          return active.share?.paused === true && active.share?.pauseReason === "source_lost";
        });

        writeFileSync(join(dirA, "post-repoint-a.ts"), "export const afterA = 1;\n", "utf8");
        await new Promise((r) => setTimeout(r, 150));

        const afterRes = await fetch(`${startBody.shareUrl}/api/stream/events`, {
          headers: { Authorization: `Bearer ${guestToken}` },
        });
        expect(afterRes.status).toBe(200);
        const afterData = (await afterRes.json()) as { events: unknown[] };
        expect(afterData.events.length).toBe(preRepointCount);
        expect(JSON.stringify(afterData.events)).not.toContain("dir-b-secret.ts");
        expect(JSON.stringify(afterData.events)).not.toContain("post-repoint-a.ts");
      } finally {
        await launcher.close();
      }
    }

    // 3. Direct WorkspaceSensorAdapter.watch check: repointing configured symlink A -> B while A still exists
    // triggers SourceLostError via the sensor's own reconciliation loop without relying on HTTP polling.
    {
      const root = createTempDir("peekfeed-sensor-symlink-repoint-");
      const dirA = join(root, "dir-a");
      const dirB = join(root, "dir-b");
      const wsLink = join(root, "ws-link");
      mkdirSync(dirA, { recursive: true });
      mkdirSync(dirB, { recursive: true });
      writeFileSync(join(dirA, "a.ts"), "export const a = 1;\n", "utf8");
      symlinkSync(dirA, wsLink, "dir");

      const dirAStat = statSync(dirA, { bigint: true });
      const sensor = new WorkspaceSensorAdapter({
        workspaceDir: dirA,
        configuredWorkspaceDir: wsLink,
        expectedRootDev: dirAStat.dev,
        expectedRootIno: dirAStat.ino,
        debounceMs: 15,
        reconcileIntervalMs: 30,
      });
      const events: RawAgentEvent[] = [];
      const errors: Error[] = [];
      const stop = await sensor.watch(
        WorkspaceSensorAdapter.descriptorForWorkspace(dirA, "Symlink Sensor"),
        (ev) => events.push(ev),
        (err) => errors.push(err),
      );
      try {
        unlinkSync(wsLink);
        symlinkSync(dirB, wsLink, "dir");
        expect(existsSync(dirA)).toBe(true);

        await waitFor(() => errors.some((err) => err instanceof SourceLostError));
        writeFileSync(join(dirA, "late-a.ts"), "export const lateA = 1;\n", "utf8");
        writeFileSync(join(dirB, "late-b.ts"), "export const lateB = 1;\n", "utf8");
        await new Promise((r) => setTimeout(r, 100));
        expect(JSON.stringify(events)).not.toContain("late-a.ts");
        expect(JSON.stringify(events)).not.toContain("late-b.ts");
      } finally {
        stop();
      }
    }
  });

  test("Finding 2 (P2): Antigravity allows nested Cwd + relative Path=../README.md across discovery, history, live watch, and launcher while still rejecting escaping and unanchored paths", async () => {
    const root = createTempDir("peekfeed-agy-nested-cwd-parent-rel-");
    const repoRoot = join(root, "monorepo");
    const ws = join(repoRoot, "workspace");
    const sub = join(ws, "sub");
    const sibling = join(repoRoot, "sibling");
    const outside = join(root, "outside");
    const brainDir = join(root, "brain");
    const configDir = join(root, "config");

    mkdirSync(join(repoRoot, ".git"), { recursive: true, mode: 0o755 });
    mkdirSync(sub, { recursive: true, mode: 0o755 });
    mkdirSync(sibling, { recursive: true });
    mkdirSync(outside, { recursive: true });
    mkdirSync(brainDir, { recursive: true });

    writeFileSync(join(ws, "README.md"), "# Workspace Readme\n", "utf8");
    writeFileSync(join(sub, "index.ts"), "export const nested = true;\n", "utf8");
    writeFileSync(join(sibling, "secret.ts"), "export const siblingSecret = 'synthetic';\n", "utf8");
    writeFileSync(join(outside, "outside.txt"), "SYNTHETIC_OUTSIDE_FILE\n", "utf8");
    // Symlink inside <workspace> pointing out to sibling directory.
    symlinkSync(sibling, join(ws, "sibling-link"), "dir");

    // 1. Direct path-evidence unit checks.
    const nestedParentEvidence = extractAntigravityToolCallPathEvidence({
      Cwd: sub,
      Path: "../README.md",
    });
    expect(nestedParentEvidence.hasUnanchoredRelative).toBe(false);
    expect(nestedParentEvidence.allPaths).toContain(sub);
    expect(nestedParentEvidence.allPaths).toContain(`${sub}/../README.md`);
    expect(nestedParentEvidence.allPaths).not.toContain("../README.md");
    expect(nestedParentEvidence.absolutePaths).toEqual([sub, `${sub}/../README.md`]);

    const lowerCwdEvidence = extractAntigravityToolCallPathEvidence({
      cwd: sub,
      Path: "../README.md",
    });
    expect(lowerCwdEvidence.hasUnanchoredRelative).toBe(false);
    expect(lowerCwdEvidence.allPaths).not.toContain("../README.md");
    expect(lowerCwdEvidence.allPaths).toContain(`${sub}/../README.md`);

    const bareNoCwdEvidence = extractAntigravityToolCallPathEvidence({
      Path: "../README.md",
    });
    expect(bareNoCwdEvidence.hasUnanchoredRelative).toBe(true);
    expect(bareNoCwdEvidence.allPaths).toEqual(["../README.md"]);
    expect(bareNoCwdEvidence.absolutePaths).toEqual([]);

    const relativeCwdEvidence = extractAntigravityToolCallPathEvidence({
      Cwd: "sub",
      Path: "../README.md",
    });
    expect(relativeCwdEvidence.hasUnanchoredRelative).toBe(true);
    expect(relativeCwdEvidence.allPaths).toEqual(["sub", "sub/../README.md"]);

    const rawPathsLine = antigravityPlannerLine(
      { Cwd: sub, Path: "../README.md" },
      "Reading parent README from nested sub directory",
    );
    expect(extractAntigravityRawLinePaths(rawPathsLine)).toEqual([sub, `${sub}/../README.md`]);

    const consentStore = new DirectoryConsentStore({ configDir, homeDir: root });
    consentStore.grant("antigravity", brainDir);
    expect(existsSync(join(configDir, "consents.json"))).toBe(true);

    const makeTranscript = (convId: string, lines: string[]): string => {
      const p = join(brainDir, convId, ".system_generated", "logs", "transcript.jsonl");
      mkdirSync(dirname(p), { recursive: true });
      writeFileSync(p, lines.join(""), "utf8");
      return p;
    };

    const validParentRelLine = antigravityPlannerLine(
      { Cwd: sub, Path: "../README.md" },
      "Valid parent README access from Cwd=<workspace>/sub",
    );
    const validLowerCwdParentRelLine = antigravityPlannerLine(
      { cwd: sub, Path: "../README.md" },
      "Valid parent README access from lowercase cwd=<workspace>/sub",
    );
    const validQuotedParentRelLine = antigravityPlannerLine(
      { Cwd: JSON.stringify(sub), Path: JSON.stringify("../README.md") },
      "Valid parent README access with JSON-quoted args",
    );

    const validTranscript = makeTranscript("conv-nested-parent-valid", [
      validParentRelLine,
      validLowerCwdParentRelLine,
    ]);

    // 2. Discovery & explicit resolution accept Cwd=<workspace>/sub + Path=../README.md.
    const discovered = await discoverSessionsWithMeta({
      workspaceDir: ws,
      homeDir: root,
      antigravityBrainDir: brainDir,
      consentStore,
      includeDefaultAgentDirs: false,
    });
    const validEntry = discovered.sessions.find((s) => s.sourceLocation === validTranscript);
    expect(validEntry).toBeDefined();
    expect(validEntry!.matchesWorkspace).toBe(true);
    expect(validEntry!.resolvedWorkspaceDir).toBe(ws);

    const resolvedValid = await resolveExplicitSourcePath(validTranscript, {
      workspaceDir: ws,
      consentStore,
      homeDir: root,
    });
    expect(resolvedValid.matchesWorkspace).toBe(true);
    expect(resolvedValid.resolvedWorkspaceDir).toBe(ws);

    // 3. AntigravityTranscriptAdapter.readHistory() AND live watch() succeed without workspace_drift.
    const adapter = new AntigravityTranscriptAdapter({ brainDir, pollIntervalMs: 15 });
    const historyEvents = await adapter.readHistory({
      ...AntigravityTranscriptAdapter.descriptorForFile(validTranscript),
      workspaceRoot: ws,
    });
    expect(JSON.stringify(historyEvents)).toContain(
      "Valid parent README access from Cwd=<workspace>/sub",
    );
    expect(JSON.stringify(historyEvents)).toContain(
      "Valid parent README access from lowercase cwd=<workspace>/sub",
    );

    const liveEvents: RawAgentEvent[] = [];
    const liveErrors: Error[] = [];
    const stopValidWatch = await adapter.watch(
      {
        ...AntigravityTranscriptAdapter.descriptorForFile(validTranscript),
        workspaceRoot: ws,
      },
      (ev) => liveEvents.push(ev),
      (err) => liveErrors.push(err),
    );
    try {
      appendFileSync(validTranscript, validQuotedParentRelLine, "utf8");
      await waitFor(() =>
        JSON.stringify(liveEvents).includes("Valid parent README access with JSON-quoted args"),
      );
      await new Promise((r) => setTimeout(r, 60));
      expect(liveErrors).toEqual([]);
    } finally {
      stopValidWatch();
    }

    // 4. End-to-end launcher preview + shareAll start + live append must NOT pause for workspace_drift.
    const launcher = new PeekfeedLauncherServer({
      workspaceDir: ws,
      port: 0,
      controlFilePath: join(root, "launcher.json"),
      consentStore,
      renderHtml: () => "<html></html>",
      discoverOptions: {
        workspaceDir: ws,
        homeDir: root,
        antigravityBrainDir: brainDir,
        includeDefaultAgentDirs: false,
      },
    });
    const { started, sessionBearer, authHeaders } = await bootstrapLauncher(launcher);
    try {
      const sessionsRes = await fetch(`${started.localUrl}/api/launcher/sessions`, {
        headers: { Authorization: `Bearer ${sessionBearer}` },
      });
      expect(sessionsRes.status).toBe(200);
      const sessionsData = (await sessionsRes.json()) as {
        sessions: Array<{ pin: string; agent: string; matchesWorkspace: boolean }>;
      };
      const agTarget = sessionsData.sessions.find(
        (s) => s.agent === "antigravity" && s.matchesWorkspace,
      );
      expect(agTarget).toBeDefined();

      const previewRes = await fetch(`${started.localUrl}/api/launcher/preview`, {
        method: "POST",
        headers: authHeaders,
        body: JSON.stringify({ pin: agTarget!.pin, disclosure: "activity_plus_chat" }),
      });
      expect(previewRes.status).toBe(200);
      const preview = (await previewRes.json()) as { previewId: string };

      const startRes = await fetch(`${started.localUrl}/api/launcher/start`, {
        method: "POST",
        headers: authHeaders,
        body: JSON.stringify({
          clientRequestId: randomUUID(),
          target: { kind: "discovered", pin: agTarget!.pin },
          level: "activity_plus_chat",
          admissionMode: "auto",
          ttl: "1h",
          online: false,
          shareAll: true,
          previewId: preview.previewId,
        }),
      });
      expect(startRes.status).toBe(200);
      const startBody = (await startRes.json()) as {
        shareUrl: string;
        paused: boolean;
        pauseReason: string | null;
      };
      expect(startBody.paused).toBe(false);

      const knockRes = await fetch(`${startBody.shareUrl}/api/knock`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ guestName: "AgyGuest", agentName: "test-agent" }),
      });
      expect(knockRes.status).toBe(201);
      const { guestToken } = (await knockRes.json()) as { guestToken: string };

      appendFileSync(
        validTranscript,
        antigravityPlannerLine(
          { Cwd: sub, Path: "../README.md" },
          "Live nested Cwd parent README message",
        ),
        "utf8",
      );
      await waitFor(async () => {
        const res = await fetch(`${startBody.shareUrl}/api/stream/events`, {
          headers: { Authorization: `Bearer ${guestToken}` },
        });
        if (res.status !== 200) return false;
        return JSON.stringify(await res.json()).includes("Live nested Cwd parent README message");
      });

      const activeRes = await fetch(`${started.localUrl}/api/launcher/active`, {
        headers: { Authorization: `Bearer ${sessionBearer}` },
      });
      const activeData = (await activeRes.json()) as {
        share?: { paused: boolean; pauseReason: string | null };
      };
      expect(activeData.share?.paused).toBe(false);
      expect(activeData.share?.pauseReason).toBeNull();
    } finally {
      await launcher.close();
    }

    // 5. Escaping composed paths, symlink escapes, and unanchored bare ../ paths MUST still fail closed
    // across discovery, readHistory, and live watch!
    const failCases: Array<{
      id: string;
      workspaceRoot: string;
      args: Record<string, unknown>;
      secretText: string;
      expectHistoryAndLiveReject: boolean;
    }> = [
      {
        id: "escape-outside-dotdot",
        workspaceRoot: ws,
        args: { Cwd: sub, Path: "../../../outside/outside.txt" },
        secretText: "LEAKED_OUTSIDE_DOTDOT",
        expectHistoryAndLiveReject: true,
      },
      {
        id: "escape-double-dot-above-ws",
        workspaceRoot: ws,
        args: { Cwd: sub, Path: "../../outside.txt" },
        secretText: "LEAKED_DOUBLE_DOT_OUTSIDE",
        expectHistoryAndLiveReject: true,
      },
      {
        id: "escape-sibling-from-ws-root",
        workspaceRoot: ws,
        args: { Cwd: ws, Path: "../sibling/secret.ts" },
        secretText: "LEAKED_SIBLING_FROM_ROOT",
        expectHistoryAndLiveReject: true,
      },
      {
        id: "escape-sibling-from-sub",
        workspaceRoot: ws,
        args: { Cwd: sub, Path: "../../sibling/secret.ts" },
        secretText: "LEAKED_SIBLING_FROM_SUB",
        expectHistoryAndLiveReject: true,
      },
      {
        id: "escape-sibling-when-sub-is-workspace",
        workspaceRoot: sub,
        args: { Cwd: sub, Path: "../sibling/secret.ts" },
        secretText: "LEAKED_SIBLING_SUBDIR_WS",
        expectHistoryAndLiveReject: true,
      },
      {
        id: "escape-parent-symlink",
        workspaceRoot: ws,
        args: { Cwd: sub, Path: "../sibling-link/secret.ts" },
        secretText: "LEAKED_PARENT_SYMLINK",
        expectHistoryAndLiveReject: true,
      },
      {
        id: "escape-bare-no-cwd",
        workspaceRoot: ws,
        args: { Path: "../README.md" },
        secretText: "LEAKED_BARE_NO_CWD",
        expectHistoryAndLiveReject: true,
      },
      {
        id: "escape-relative-cwd-dotdot",
        workspaceRoot: ws,
        args: { Cwd: "sub", Path: "../../outside.txt" },
        secretText: "LEAKED_REL_CWD_DOTDOT",
        expectHistoryAndLiveReject: true,
      },
      {
        id: "relative-cwd-unanchored-discovery",
        workspaceRoot: ws,
        args: { Cwd: "sub", Path: "../README.md" },
        secretText: "RELATIVE_CWD_DISCOVERY_ONLY",
        expectHistoryAndLiveReject: false,
      },
    ];

    for (const tc of failCases) {
      const badLine = antigravityPlannerLine(tc.args, tc.secretText);
      const badTranscript = makeTranscript(`conv-fail-${tc.id}`, [badLine]);

      // Discovery & explicit resolution MUST reject every single case.
      const disc = await discoverSessionsWithMeta({
        workspaceDir: tc.workspaceRoot,
        homeDir: root,
        antigravityBrainDir: brainDir,
        consentStore,
        includeDefaultAgentDirs: false,
      });
      const discEntry = disc.sessions.find((s) => s.sourceLocation === badTranscript);
      expect(discEntry).toBeDefined();
      expect(discEntry!.matchesWorkspace).toBe(false);
      await expect(
        resolveExplicitSourcePath(badTranscript, {
          workspaceDir: tc.workspaceRoot,
          consentStore,
          homeDir: root,
        }),
      ).rejects.toThrow("Cannot verify Antigravity source belongs to this workspace");

      if (!tc.expectHistoryAndLiveReject) continue;

      // History mode MUST throw WorkspaceDriftError.
      let historyErr: unknown;
      try {
        await adapter.readHistory({
          ...AntigravityTranscriptAdapter.descriptorForFile(badTranscript),
          workspaceRoot: tc.workspaceRoot,
        });
      } catch (err) {
        historyErr = err;
      }
      expect(historyErr).toBeInstanceOf(WorkspaceDriftError);

      // Live watch mode MUST emit WorkspaceDriftError and ZERO events from the escaping record.
      const liveTranscript = makeTranscript(`conv-live-fail-${tc.id}`, [
        antigravityPlannerLine({ Cwd: tc.workspaceRoot, Path: "index.ts" }, "Safe init"),
      ]);
      const received: RawAgentEvent[] = [];
      const errors: Error[] = [];
      const stop = await adapter.watch(
        {
          ...AntigravityTranscriptAdapter.descriptorForFile(liveTranscript),
          workspaceRoot: tc.workspaceRoot,
        },
        (ev) => received.push(ev),
        (err) => errors.push(err),
      );
      try {
        appendFileSync(liveTranscript, badLine, "utf8");
        await waitFor(() => errors.some((err) => err instanceof WorkspaceDriftError));
        await new Promise((r) => setTimeout(r, 60));
        expect(received).toHaveLength(0);
        expect(JSON.stringify(received)).not.toContain(tc.secretText);
      } finally {
        stop();
      }
    }
  });
});
