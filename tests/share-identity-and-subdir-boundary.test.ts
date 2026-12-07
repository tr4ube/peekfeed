import { afterEach, describe, expect, test } from "bun:test";
import { randomUUID } from "node:crypto";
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
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { AntigravityTranscriptAdapter } from "../src/adapters/antigravity.ts";
import { ClaudeCodeAdapter } from "../src/adapters/claude.ts";
import { CodexCliAdapter } from "../src/adapters/codex.ts";
import { DirectoryConsentStore } from "../src/adapters/consents.ts";
import {
  discoverSessionsWithMeta,
  resolveExplicitSourcePath,
} from "../src/adapters/discover.ts";
import { GenericJsonlAdapter } from "../src/adapters/generic.ts";
import { SourceLostError } from "../src/adapters/jsonl-tailer.ts";
import {
  attachTranscriptShareSource,
  runShare,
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

    const consentStore = new DirectoryConsentStore({ configDir });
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
