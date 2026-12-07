import { afterEach, describe, expect, spyOn, test } from "bun:test";
import { randomUUID } from "node:crypto";
import * as fs from "node:fs";
import {
  appendFileSync,
  mkdirSync,
  mkdtempSync,
  realpathSync,
  renameSync,
  rmSync,
  statSync,
  symlinkSync,
  writeFileSync,
} from "node:fs";
import { homedir, tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { AntigravityTranscriptAdapter } from "../src/adapters/antigravity.ts";
import { scanCandidatesForBindNonce } from "../src/adapters/bind.ts";
import { ClaudeCodeAdapter } from "../src/adapters/claude.ts";
import { CodexCliAdapter } from "../src/adapters/codex.ts";
import { DirectoryConsentStore } from "../src/adapters/consents.ts";
import {
  discoverSessionsWithMeta,
  resolveExplicitSourcePath,
} from "../src/adapters/discover.ts";
import { GenericJsonlAdapter } from "../src/adapters/generic.ts";
import {
  JsonlFileTailer,
  readPinnedJsonlFile,
  SourceLostError,
} from "../src/adapters/jsonl-tailer.ts";
import {
  attachTranscriptShareSource,
  runShare,
  verifyPinnedWorkspaceIdentity,
} from "../src/cli.ts";
import type { RawAgentEvent } from "../src/core/model.ts";
import { PeekfeedLauncherServer } from "../src/server/launcher.ts";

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

      // Verify readHistory() -> watch() handoff pins (dev, ino) even when descriptor had no explicit pin.
      rmSync(item.path);
      writeFileSync(item.path, item.original, "utf8");
      const unpinnedDesc = item.makeDescriptor(item.path);
      const unpinnedHistory = await adapter.readHistory(unpinnedDesc);
      expect(unpinnedHistory).toHaveLength(1);
      replaceFileAtomically(item.path, join(root, `${item.name}-handoff-swap.jsonl`), item.replacement);
      await expect(adapter.watch(unpinnedDesc, () => {})).rejects.toThrow(SourceLostError);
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

    mkdirSync(join(repoDir, ".git"), { recursive: true });
    mkdirSync(join(serviceA, "src"), { recursive: true });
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
});
