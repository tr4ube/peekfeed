import { afterEach, describe, expect, spyOn, test } from "bun:test";
import { createHash, randomUUID } from "node:crypto";
import * as fs from "node:fs";
import {
  appendFileSync,
  chmodSync,
  closeSync,
  lstatSync,
  mkdirSync,
  mkdtempSync,
  openSync,
  readFileSync,
  realpathSync,
  rmSync,
  statSync,
  symlinkSync,
  utimesSync,
  writeFileSync,
  writeSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { AntigravityTranscriptAdapter } from "../src/adapters/antigravity.ts";
import { ClaudeCodeAdapter } from "../src/adapters/claude.ts";
import {
  CodexCliAdapter,
  CodexSessionParser,
  MAX_PENDING_CALLS,
  MAX_PENDING_SUBAGENTS,
  MAX_TRACKED_CALL_IDS,
} from "../src/adapters/codex.ts";
import {
  DirectoryConsentStore,
  parseDarwinLsAclSafe,
  type DarwinAclCheckOptions,
} from "../src/adapters/consents.ts";
import { WorkspaceDriftError } from "../src/adapters/drift-guard.ts";
import { GenericJsonlAdapter } from "../src/adapters/generic.ts";
import {
  DEFAULT_MAX_PREFIX_VERIFY_BYTES,
  HistoryLimitError,
  JsonlFileTailer,
  readPinnedJsonlFile,
  SourceLostError,
} from "../src/adapters/jsonl-tailer.ts";
import { attachTranscriptShareSource, runShare } from "../src/cli.ts";
import type { RawAgentEvent } from "../src/core/model.ts";
import { RedactionPipeline } from "../src/security/projection.ts";
import { PeekfeedLauncherServer, readBoundedFromOpenFd } from "../src/server/launcher.ts";
import { renderLauncherPickerHtml } from "../src/web/picker-ui.ts";

const tempDirs: string[] = [];

function createTempDir(prefix: string): string {
  const dir = mkdtempSync(join(tmpdir(), prefix));
  tempDirs.push(dir);
  return dir;
}

async function waitFor(predicate: () => Promise<boolean> | boolean, timeoutMs = 2500, intervalMs = 15): Promise<void> {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    if (await predicate()) return;
    await Bun.sleep(intervalMs);
  }
  throw new Error(`Timed out after ${timeoutMs}ms waiting for condition`);
}

afterEach(() => {
  while (tempDirs.length > 0) {
    const dir = tempDirs.pop()!;
    rmSync(dir, { recursive: true, force: true });
  }
});

describe("Astra PR #32 re-review hardening regressions", () => {
  test("Finding 1: runShare fails closed when workspace symlink repoints between .env literal loading/startup and WorkspaceSensorAdapter attachment", async () => {
    const root = createTempDir("peekfeed-cli-ws-pin-");
    const wsA = join(root, "ws-a");
    const wsB = join(root, "ws-b");
    const wsLink = join(root, "ws-link");
    const hostMetaBaseDir = join(root, "host-meta");
    mkdirSync(join(wsA, ".git"), { recursive: true, mode: 0o755 });
    mkdirSync(join(wsB, ".git"), { recursive: true, mode: 0o755 });
    mkdirSync(hostMetaBaseDir, { recursive: true, mode: 0o755 });

    // Synthetic dummy .env secrets unique to each workspace.
    writeFileSync(join(wsA, ".env"), "DUMMY_ALPHA_TOKEN=synthetic-alpha-secret-value-1111\n", "utf8");
    writeFileSync(join(wsB, ".env"), "DUMMY_BETA_TOKEN=synthetic-beta-secret-value-2222\n", "utf8");
    writeFileSync(join(wsB, "beta-file.txt"), "synthetic-beta-secret-value-2222\n", "utf8");
    symlinkSync(wsA, wsLink);

    // Helper script run as --tunnel-cmd: executes AFTER .env loading & server startup,
    // BEFORE WorkspaceSensorAdapter attachment. Repoints wsLink -> wsB and prints a dummy URL.
    const swapScriptPath = join(root, "swap-and-tunnel.ts");
    writeFileSync(
      swapScriptPath,
      [
        'import { symlinkSync, renameSync } from "node:fs";',
        `const tmpLink = ${JSON.stringify(join(root, "ws-link-next"))};`,
        `symlinkSync(${JSON.stringify(wsB)}, tmpLink);`,
        `renameSync(tmpLink, ${JSON.stringify(wsLink)});`,
        'console.log("https://synthetic-tunnel.example.test");',
        "setInterval(() => {}, 60_000);",
      ].join("\n"),
      "utf8",
    );

    let readyCalled = false;
    await expect(
      runShare(
        {
          "workspace-live": true,
          workspace: wsLink,
          "no-tui": true,
          "tunnel-cmd": `${JSON.stringify(process.execPath)} run ${JSON.stringify(swapScriptPath)}`,
        },
        {
          hostMetaBaseDir,
          onShareReady: async ({ cleanup }) => {
            readyCalled = true;
            await cleanup();
          },
        },
      ),
    ).rejects.toThrow(SourceLostError);
    expect(readyCalled).toBe(false);

    // Positive control: repoint wsLink back to wsA and use a non-swapping tunnel script -> succeeds cleanly.
    const stableLinkTmp = join(root, "ws-link-stable");
    symlinkSync(wsA, stableLinkTmp);
    fs.renameSync(stableLinkTmp, wsLink);

    const stableScriptPath = join(root, "stable-tunnel.ts");
    writeFileSync(
      stableScriptPath,
      [
        'console.log("https://synthetic-stable.example.test");',
        "setInterval(() => {}, 60_000);",
      ].join("\n"),
      "utf8",
    );

    let positiveReady = false;
    await runShare(
      {
        "workspace-live": true,
        workspace: wsLink,
        "no-tui": true,
        "tunnel-cmd": `${JSON.stringify(process.execPath)} run ${JSON.stringify(stableScriptPath)}`,
      },
      {
        hostMetaBaseDir,
        onShareReady: async ({ session, cleanup }) => {
          positiveReady = true;
          session.ingest({
            id: "check-redact",
            ts: Date.now(),
            kind: "message",
            role: "assistant",
            text: "Checking synthetic-alpha-secret-value-1111 redaction",
          });
          const events = session.getHostPreviewEvents();
          const msg = events.find((e) => e.id === "check-redact");
          expect(JSON.stringify(msg?.payload)).not.toContain("synthetic-alpha-secret-value-1111");
          await cleanup();
        },
      },
    );
    expect(positiveReady).toBe(true);
  });

  test("Finding 2: live Codex tailer detects same-inode in-place rewrite of consumed turn_context prefix AFTER watch() returns", async () => {
    const root = createTempDir("peekfeed-codex-live-prefix-");
    const wsA = join(root, "ws-a");
    const wsB = join(root, "ws-b");
    mkdirSync(join(wsA, ".git"), { recursive: true });
    mkdirSync(join(wsB, ".git"), { recursive: true });

    const rolloutPath = join(root, "rollout-live-prefix.jsonl");
    const prefixLine =
      JSON.stringify({
        timestamp: "2026-04-01T00:00:00.000Z",
        type: "turn_context",
        payload: { cwd: wsA },
      }) + "\n";
    writeFileSync(rolloutPath, prefixLine, "utf8");
    const beforeStat = statSync(rolloutPath, { bigint: true });

    const adapter = new CodexCliAdapter({ pollIntervalMs: 15 });
    const descriptor = {
      ...CodexCliAdapter.descriptorForFile(rolloutPath),
      pinnedDev: beforeStat.dev,
      pinnedIno: beforeStat.ino,
      workspaceRoot: wsA,
    };

    const events: RawAgentEvent[] = [];
    const errors: Error[] = [];
    const stop = await adapter.watch(
      descriptor,
      (ev) => events.push(ev),
      (err) => errors.push(err),
    );

    try {
      // Step 1: Benign live append must succeed and advance the running prefix digest.
      appendFileSync(
        rolloutPath,
        JSON.stringify({
          timestamp: "2026-04-01T00:00:01.000Z",
          type: "event_msg",
          payload: { type: "agent_message", message: "benign-ws-a-message" },
        }) + "\n",
      );
      await waitFor(() => events.length === 1);
      expect(events[0]!.kind).toBe("message");
      expect((events[0] as Extract<RawAgentEvent, { kind: "message" }>).text).toBe("benign-ws-a-message");

      // Step 2: AFTER watch() has returned and processed a live message, rewrite the consumed
      // turn_context prefix IN PLACE on the SAME inode (equal byte length: ws-a -> ws-b)
      // and append a new record that must NEVER be attributed to stale ws-a context.
      const original = readFileSync(rolloutPath, "utf8");
      const rewrittenPrefix = original.replace(wsA, wsB);
      expect(Buffer.byteLength(rewrittenPrefix)).toBe(Buffer.byteLength(original));
      const appendedEvil =
        JSON.stringify({
          timestamp: "2026-04-01T00:00:02.000Z",
          type: "event_msg",
          payload: { type: "agent_message", message: "forbidden-after-inplace-rewrite" },
        }) + "\n";

      const fd = openSync(rolloutPath, "r+");
      try {
        writeSync(fd, rewrittenPrefix + appendedEvil, 0, "utf8");
      } finally {
        closeSync(fd);
      }

      const afterStat = statSync(rolloutPath, { bigint: true });
      expect(afterStat.ino).toBe(beforeStat.ino);
      expect(afterStat.size).toBeGreaterThan(beforeStat.size);

      await waitFor(() => errors.length > 0);
      expect(errors[0]).toBeInstanceOf(SourceLostError);
      expect(errors[0]!.message).toContain("checkpoint digest mismatch");
      expect(events.map((e) => JSON.stringify(e)).join("\n")).not.toContain(
        "forbidden-after-inplace-rewrite",
      );
    } finally {
      await stop();
    }
  });

  test("Finding 3: ClaudeCodeAdapter rejects same-inode in-place rewrite between readHistory() and watch()", async () => {
    const root = createTempDir("peekfeed-claude-handoff-digest-");
    const ws = join(root, "repo");
    mkdirSync(join(ws, ".git"), { recursive: true });

    const sessionPath = join(root, "claude-session.jsonl");
    const safeFile = join(ws, "safe.ts");
    const evilFile = join(ws, "evil.ts");
    expect(Buffer.byteLength(safeFile)).toBe(Buffer.byteLength(evilFile));

    const toolUseLine =
      JSON.stringify({
        type: "assistant",
        uuid: "u-1",
        cwd: ws,
        timestamp: "2026-04-01T00:00:00.000Z",
        message: {
          content: [
            {
              type: "tool_use",
              id: "toolu_1",
              name: "Read",
              input: { file_path: safeFile },
            },
          ],
        },
      }) + "\n";
    writeFileSync(sessionPath, toolUseLine, "utf8");
    const beforeStat = statSync(sessionPath, { bigint: true });

    const adapter = new ClaudeCodeAdapter({ pollIntervalMs: 15 });
    const descriptor = {
      ...ClaudeCodeAdapter.descriptorForFile(sessionPath),
      pinnedDev: beforeStat.dev,
      pinnedIno: beforeStat.ino,
      workspaceRoot: ws,
    };

    const history = await adapter.readHistory(descriptor);
    expect(history).toHaveLength(1);

    // Rewrite the already-consumed tool_use record IN PLACE on the SAME inode (same byte length),
    // and append a matching tool_result so any unverified handoff would associate it with stale safe.ts.
    const rewrittenToolUse = toolUseLine.replace(safeFile, evilFile);
    expect(Buffer.byteLength(rewrittenToolUse)).toBe(Buffer.byteLength(toolUseLine));
    const toolResultLine =
      JSON.stringify({
        type: "user",
        uuid: "u-2",
        cwd: ws,
        timestamp: "2026-04-01T00:00:01.000Z",
        message: {
          content: [
            {
              type: "tool_result",
              tool_use_id: "toolu_1",
              content: "synthetic-result-body",
            },
          ],
        },
      }) + "\n";

    const fd = openSync(sessionPath, "r+");
    try {
      writeSync(fd, rewrittenToolUse + toolResultLine, 0, "utf8");
    } finally {
      closeSync(fd);
    }
    expect(statSync(sessionPath, { bigint: true }).ino).toBe(beforeStat.ino);

    const liveEvents: RawAgentEvent[] = [];
    await expect(
      adapter.watch(descriptor, (ev) => liveEvents.push(ev)),
    ).rejects.toThrow(SourceLostError);
    expect(liveEvents).toHaveLength(0);

    // Positive control: untouched prefix between readHistory() and watch() streams appended tool_result cleanly.
    const cleanPath = join(root, "claude-clean.jsonl");
    writeFileSync(cleanPath, toolUseLine, "utf8");
    const cleanStat = statSync(cleanPath, { bigint: true });
    const cleanDescriptor = {
      ...ClaudeCodeAdapter.descriptorForFile(cleanPath),
      pinnedDev: cleanStat.dev,
      pinnedIno: cleanStat.ino,
      workspaceRoot: ws,
    };
    const cleanHistory = await adapter.readHistory(cleanDescriptor);
    expect(cleanHistory).toHaveLength(1);
    appendFileSync(cleanPath, toolResultLine, "utf8");

    const cleanLive: RawAgentEvent[] = [];
    const stopClean = await adapter.watch(cleanDescriptor, (ev) => cleanLive.push(ev));
    try {
      await waitFor(() => cleanLive.length === 1);
      expect(cleanLive[0]!.kind).toBe("tool_call");
    } finally {
      await stopClean();
    }
  });

  test("Finding 4a: JsonlFileTailer.drain fails closed with SourceLostError on premature EOF when failOnShrink is enabled", async () => {
    const root = createTempDir("peekfeed-tailer-eof-");
    const filePath = join(root, "stream.jsonl");
    const initial = '{"seq":1}\n';
    writeFileSync(filePath, initial, "utf8");
    const st = statSync(filePath, { bigint: true });

    const tailer = new JsonlFileTailer(filePath, {
      startFrom: "end",
      pollIntervalMs: 15,
      pinnedDev: st.dev,
      pinnedIno: st.ino,
      failOnShrink: true,
    });

    const lines: string[] = [];
    const errors: Error[] = [];
    const stop = tailer.start(
      (line) => lines.push(line),
      (err) => errors.push(err),
    );

    const realReadSync = fs.readSync;
    const readSpy = spyOn(fs, "readSync").mockImplementation((fd, buffer, offset, length, position) => {
      // Let prefix continuity verification at position 0 succeed; simulate premature EOF (0 bytes)
      // when drain attempts to read newly appended bytes at `initial.length`.
      if (position === Buffer.byteLength(initial)) {
        return 0;
      }
      return realReadSync(fd, buffer, offset, length, position);
    });

    try {
      appendFileSync(filePath, '{"seq":2}\n', "utf8");
      await waitFor(() => errors.length > 0);
      expect(errors[0]).toBeInstanceOf(SourceLostError);
      expect(errors[0]!.message).toContain("premature EOF");
      expect(lines).toHaveLength(0);
    } finally {
      readSpy.mockRestore();
      stop();
    }
  });

  test("Finding 4b: readBoundedFromOpenFd and POST /api/launcher/preview reject premature EOF without issuing a previewId", async () => {
    const root = createTempDir("peekfeed-preview-eof-");
    const ws = join(root, "repo-alpha");
    const claudeDir = join(root, "claude-projects");
    const consentHomeDir = join(root, "home");
    mkdirSync(join(ws, ".git"), { recursive: true, mode: 0o755 });
    mkdirSync(consentHomeDir, { recursive: true });

    const sessPath = join(claudeDir, "proj", "eof-sess.jsonl");
    mkdirSync(dirname(sessPath), { recursive: true });
    const content =
      JSON.stringify({
        type: "assistant",
        uuid: "m-1",
        cwd: ws,
        timestamp: 1_700_000_000_000,
        message: { content: "Preview message line one" },
      }) +
      "\n" +
      JSON.stringify({
        type: "assistant",
        uuid: "m-2",
        cwd: ws,
        timestamp: 1_700_000_001_000,
        message: { content: "Preview message line two" },
      }) +
      "\n";
    writeFileSync(sessPath, content, "utf8");
    utimesSync(sessPath, Date.now() / 1000, Date.now() / 1000);
    const fullSize = Buffer.byteLength(content);

    // Part 1: Direct unit test of readBoundedFromOpenFd on premature EOF.
    const directFd = openSync(sessPath, "r");
    const realReadSync = fs.readSync;
    let directCalls = 0;
    const directSpy = spyOn(fs, "readSync").mockImplementation((fd, buffer, offset, length, position) => {
      if (fd === directFd) {
        directCalls += 1;
        if (directCalls === 1) {
          return realReadSync(fd, buffer, offset, Math.min(16, length), position);
        }
        return 0;
      }
      return realReadSync(fd, buffer, offset, length, position);
    });
    try {
      expect(() => readBoundedFromOpenFd(directFd, fullSize, { exactBytes: true })).toThrow(SourceLostError);
    } finally {
      directSpy.mockRestore();
      closeSync(directFd);
    }

    // Part 2: End-to-end POST /api/launcher/preview rejects premature EOF with 409 and stores no preview.
    const launcher = new PeekfeedLauncherServer({
      workspaceDir: ws,
      discoverOptions: {
        workspaceDir: ws,
        homeDir: consentHomeDir,
        claudeProjectsDir: claudeDir,
        codexSessionsDir: join(root, "codex-absent"),
        genericDirs: [],
        includeDefaultAgentDirs: false,
      },
      consentStore: new DirectoryConsentStore({
        configDir: join(root, "config", "peekfeed"),
        homeDir: consentHomeDir,
      }),
      controlFilePath: join(root, "runtime", "peekfeed", "launcher.json"),
      renderHtml: renderLauncherPickerHtml,
      tunnelBinaryPath: join(root, "absent-cloudflared"),
      verifyRetryDelayMs: 10,
    });

    try {
      const started = await launcher.start();
      const bs = await fetch(`${started.localUrl}/api/launcher/bootstrap`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Origin: started.localUrl,
          "Sec-Fetch-Site": "same-origin",
        },
        body: JSON.stringify({ bootstrap: started.bootstrapToken }),
      });
      expect(bs.status).toBe(200);
      const { sessionBearer } = (await bs.json()) as { sessionBearer: string };
      const getHeaders = { Authorization: `Bearer ${sessionBearer}`, "Sec-Fetch-Site": "same-origin" };
      const postHeaders = {
        ...getHeaders,
        "Content-Type": "application/json",
        Origin: started.localUrl,
      };
      const { sessions } = (await (
        await fetch(`${started.localUrl}/api/launcher/sessions`, { headers: getHeaders })
      ).json()) as { sessions: Array<{ pin: string }> };
      const pin = sessions[0]!.pin;

      const sessStat = statSync(sessPath, { bigint: true });
      let previewReadCalls = 0;
      const previewReadSpy = spyOn(fs, "readSync").mockImplementation((fd, buffer, offset, length, position) => {
        try {
          const st = fs.fstatSync(fd, { bigint: true });
          if (st.dev === sessStat.dev && st.ino === sessStat.ino) {
            previewReadCalls += 1;
            if (previewReadCalls === 1) {
              return realReadSync(fd, buffer, offset, Math.min(20, length), position);
            }
            return 0;
          }
        } catch {
          // ignore
        }
        return realReadSync(fd, buffer, offset, length, position);
      });

      try {
        const failedPreview = await fetch(`${started.localUrl}/api/launcher/preview`, {
          method: "POST",
          headers: postHeaders,
          body: JSON.stringify({ pin, disclosure: "activity_plus_chat" }),
        });
        expect(failedPreview.status).toBe(409);
        const body = (await failedPreview.json()) as { previewId?: string; code?: string };
        expect(body.previewId).toBeUndefined();
        expect(body.code).toBe("source_changed");
      } finally {
        previewReadSpy.mockRestore();
      }

      // Positive control: without premature EOF, preview succeeds with full size.
      const okPreview = await fetch(`${started.localUrl}/api/launcher/preview`, {
        method: "POST",
        headers: postHeaders,
        body: JSON.stringify({ pin, disclosure: "activity_plus_chat" }),
      });
      expect(okPreview.status).toBe(200);
      const okBody = (await okPreview.json()) as { previewId: string; maxByteOffset: number };
      expect(okBody.previewId).toBeTruthy();
      expect(okBody.maxByteOffset).toBe(fullSize);
    } finally {
      await launcher.close();
    }
  });

  test("Finding 5: AntigravityTranscriptAdapter.watch closes tailer descriptor when post-open lstatSync throws ENOENT or EACCES", async () => {
    const root = createTempDir("peekfeed-ag-fd-leak-");
    const brainDir = join(root, "brain");
    const transcriptPath = join(brainDir, "conv-1", ".system_generated", "logs", "transcript.jsonl");
    mkdirSync(dirname(transcriptPath), { recursive: true });
    writeFileSync(
      transcriptPath,
      JSON.stringify({ ts: 1_700_000_000_000, role: "assistant", text: "hello" }) + "\n",
      "utf8",
    );

    const adapter = new AntigravityTranscriptAdapter({ brainDir, pollIntervalMs: 15 });
    const descriptor = AntigravityTranscriptAdapter.descriptorForFile(transcriptPath);

    for (const errorCode of ["ENOENT", "EACCES"] as const) {
      const realOpenSync = fs.openSync;
      const realCloseSync = fs.closeSync;
      const realLstatSync = fs.lstatSync;
      const openedFds: number[] = [];
      const closedFds: number[] = [];
      let tailerOpened = false;
      let lstatCallsAfterOpen = 0;
      let injected = false;

      const openSpy = spyOn(fs, "openSync").mockImplementation((path, ...rest) => {
        const fd = realOpenSync(path, ...(rest as [fs.OpenMode, fs.Mode?]));
        if (String(path) === transcriptPath) {
          openedFds.push(fd);
          tailerOpened = true;
        }
        return fd;
      });
      const closeSpy = spyOn(fs, "closeSync").mockImplementation((fd) => {
        closedFds.push(fd);
        return realCloseSync(fd);
      });
      const lstatSpy = spyOn(fs, "lstatSync").mockImplementation((path, options) => {
        // Let JsonlFileTailer's single post-checkpoint lstatSync pass so we specifically hit
        // AntigravityTranscriptAdapter.watch's post-constructor lstatSync(path, { bigint: true }).
        if (tailerOpened && !injected && String(path) === transcriptPath) {
          lstatCallsAfterOpen += 1;
          if (lstatCallsAfterOpen === 2) {
            injected = true;
            const err = Object.assign(new Error(`synthetic ${errorCode}`), { code: errorCode });
            throw err;
          }
        }
        return realLstatSync(path, options as Parameters<typeof lstatSync>[1]);
      });
      const stopSpy = spyOn(JsonlFileTailer.prototype, "stop");

      try {
        if (errorCode === "ENOENT") {
          await expect(adapter.watch(descriptor, () => {})).rejects.toThrow(SourceLostError);
        } else {
          await expect(adapter.watch(descriptor, () => {})).rejects.toThrow("synthetic EACCES");
        }
        expect(injected).toBe(true);
        expect(openedFds).toHaveLength(1);
        expect(stopSpy.mock.calls.length).toBeGreaterThanOrEqual(1);
        for (const fd of openedFds) {
          expect(closedFds).toContain(fd);
        }
      } finally {
        openSpy.mockRestore();
        closeSpy.mockRestore();
        lstatSpy.mockRestore();
        stopSpy.mockRestore();
      }
    }
  });
});

describe("Astra PR #32 follow-up hardening regressions (round 3)", () => {
  async function bootstrapLauncher(launcher: PeekfeedLauncherServer) {
    const started = await launcher.start();
    const bs = await fetch(`${started.localUrl}/api/launcher/bootstrap`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Origin: started.localUrl,
        "Sec-Fetch-Site": "same-origin",
      },
      body: JSON.stringify({ bootstrap: started.bootstrapToken }),
    });
    expect(bs.status).toBe(200);
    const { sessionBearer } = (await bs.json()) as { sessionBearer: string };
    const authHeaders = {
      Authorization: `Bearer ${sessionBearer}`,
      "Content-Type": "application/json",
      Origin: started.localUrl,
      "Sec-Fetch-Site": "same-origin",
    };
    return { started, sessionBearer, authHeaders };
  }

  async function readGuestEventsText(shareUrl: string, guestToken: string): Promise<string> {
    const res = await fetch(`${shareUrl}/api/stream/events`, {
      headers: { Authorization: `Bearer ${guestToken}` },
    });
    expect(res.status).toBe(200);
    return JSON.stringify(await res.json());
  }

  test("Finding 1: Codex from_now suppresses pre-share tool call command/summary/filePath on post-share completion in both launcher and CLI while preserving drift checks", async () => {
    const root = createTempDir("peekfeed-codex-preshare-call-");
    const wsA = join(root, "ws-a");
    const wsB = join(root, "ws-b");
    const codexSessionsDir = join(root, "codex-sessions");
    const rolloutDir = join(codexSessionsDir, "2026", "12", "07");
    const hostMetaBaseDir = join(root, "host-meta");
    mkdirSync(join(wsA, ".git"), { recursive: true, mode: 0o755 });
    mkdirSync(join(wsB, ".git"), { recursive: true, mode: 0o755 });
    mkdirSync(rolloutDir, { recursive: true });
    mkdirSync(hostMetaBaseDir, { recursive: true, mode: 0o755 });

    const preShareTs = new Date(Date.now() - 60_000).toISOString();
    const makeInitialPreShareLines = () =>
      [
        JSON.stringify({
          timestamp: preShareTs,
          type: "session_meta",
          payload: { id: "codex-preshare-1", cwd: wsA },
        }),
        JSON.stringify({
          timestamp: preShareTs,
          type: "event_msg",
          payload: {
            type: "exec_command_begin",
            call_id: "call-pre-1",
            command: ["echo", "PRE_SHARE_SECRET_COMMAND_ALPHA"],
            workdir: wsA,
          },
        }),
        JSON.stringify({
          timestamp: preShareTs,
          type: "response_item",
          payload: {
            type: "function_call",
            call_id: "call-pre-file",
            name: "read_file",
            arguments: JSON.stringify({ file_path: join(wsA, "pre-share-private-notes.md") }),
          },
        }),
        JSON.stringify({
          timestamp: preShareTs,
          type: "response_item",
          payload: {
            type: "function_call",
            call_id: "call-pre-sub",
            name: "spawn_agent",
            arguments: JSON.stringify({ title: "PRE_SHARE_SUBAGENT_SECRET_TITLE" }),
          },
        }),
      ].join("\n") + "\n";

    // (A) Launcher from_now path
    const launcherRollout = join(rolloutDir, "rollout-preshare-launcher.jsonl");
    writeFileSync(launcherRollout, makeInitialPreShareLines(), "utf8");
    const launcher = new PeekfeedLauncherServer({
      workspaceDir: wsA,
      port: 0,
      controlFilePath: join(root, "launcher.json"),
      renderHtml: renderLauncherPickerHtml,
      discoverOptions: {
        workspaceDir: wsA,
        homeDir: root,
        codexSessionsDir,
        includeDefaultAgentDirs: false,
      },
      consentStore: new DirectoryConsentStore({
        configDir: join(root, "config-launcher", "peekfeed"),
        homeDir: root,
      }),
    });

    try {
      const { started, sessionBearer, authHeaders } = await bootstrapLauncher(launcher);
      const sessionsRes = await fetch(`${started.localUrl}/api/launcher/sessions`, {
        headers: { Authorization: `Bearer ${sessionBearer}`, "Sec-Fetch-Site": "same-origin" },
      });
      expect(sessionsRes.status).toBe(200);
      const { sessions } = (await sessionsRes.json()) as {
        sessions: Array<{ pin: string; agent: string }>;
      };
      const codexTarget = sessions.find((s) => s.agent === "codex");
      expect(codexTarget).toBeDefined();

      const startRes = await fetch(`${started.localUrl}/api/launcher/start`, {
        method: "POST",
        headers: authHeaders,
        body: JSON.stringify({
          clientRequestId: randomUUID(),
          target: { kind: "discovered", pin: codexTarget!.pin },
          level: "activity_plus_chat",
          admissionMode: "auto",
          ttl: "1h",
          online: false,
          shareAll: false,
        }),
      });
      expect(startRes.status).toBe(200);
      const { shareUrl, paused } = (await startRes.json()) as { shareUrl: string; paused: boolean };
      expect(paused).toBe(false);

      const postShareTs = new Date(Date.now() + 5_000).toISOString();
      // Complete pre-share calls, then run a genuinely post-share command and live message.
      appendFileSync(
        launcherRollout,
        [
          JSON.stringify({
            timestamp: postShareTs,
            type: "event_msg",
            payload: { type: "exec_command_end", call_id: "call-pre-1", stdout: "ok" },
          }),
          JSON.stringify({
            timestamp: postShareTs,
            type: "response_item",
            payload: { type: "function_call_output", call_id: "call-pre-file", output: "done" },
          }),
          JSON.stringify({
            timestamp: postShareTs,
            type: "response_item",
            payload: { type: "function_call_output", call_id: "call-pre-sub", output: "sub done" },
          }),
          JSON.stringify({
            timestamp: postShareTs,
            type: "event_msg",
            payload: {
              type: "exec_command_begin",
              call_id: "call-post-1",
              command: ["echo", "POST_SHARE_VISIBLE_COMMAND"],
              workdir: wsA,
            },
          }),
          JSON.stringify({
            timestamp: postShareTs,
            type: "event_msg",
            payload: { type: "exec_command_end", call_id: "call-post-1", stdout: "post-ok" },
          }),
          JSON.stringify({
            timestamp: postShareTs,
            type: "event_msg",
            payload: { type: "agent_message", message: "LAUNCHER_POST_SHARE_MARKER" },
          }),
        ].join("\n") + "\n",
        "utf8",
      );

      const knockRes = await fetch(`${shareUrl}/api/knock`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ guestName: "PreShareGuest", agentName: "test-agent" }),
      });
      expect(knockRes.status).toBe(201);
      const { guestToken } = (await knockRes.json()) as { guestToken: string };

      let guestText = "";
      await waitFor(async () => {
        guestText = await readGuestEventsText(shareUrl, guestToken);
        return guestText.includes("LAUNCHER_POST_SHARE_MARKER");
      });
      expect(guestText).toContain("LAUNCHER_POST_SHARE_MARKER");
      expect(guestText).toContain("POST_SHARE_VISIBLE_COMMAND");
      expect(guestText).not.toContain("PRE_SHARE_SECRET_COMMAND_ALPHA");
      expect(guestText).not.toContain("pre-share-private-notes.md");
      expect(guestText).not.toContain("PRE_SHARE_SUBAGENT_SECRET_TITLE");
    } finally {
      await launcher.close();
    }

    // (B) CLI from_now path (runShare --all=false)
    const cliRollout = join(rolloutDir, "rollout-preshare-cli.jsonl");
    writeFileSync(cliRollout, makeInitialPreShareLines(), "utf8");
    await runShare(
      {
        workspace: wsA,
        agent: "codex",
        session: cliRollout,
        all: false,
        auto: true,
        "no-tui": true,
        "poll-ms": "15",
      },
      {
        hostMetaBaseDir,
        onShareReady: async ({ shareUrl, cleanup }) => {
          try {
            const postShareTs = new Date(Date.now() + 5_000).toISOString();
            appendFileSync(
              cliRollout,
              [
                JSON.stringify({
                  timestamp: postShareTs,
                  type: "event_msg",
                  payload: { type: "exec_command_end", call_id: "call-pre-1", stdout: "ok" },
                }),
                JSON.stringify({
                  timestamp: postShareTs,
                  type: "response_item",
                  payload: { type: "function_call_output", call_id: "call-pre-file", output: "done" },
                }),
                JSON.stringify({
                  timestamp: postShareTs,
                  type: "response_item",
                  payload: { type: "function_call_output", call_id: "call-pre-sub", output: "sub done" },
                }),
                JSON.stringify({
                  timestamp: postShareTs,
                  type: "event_msg",
                  payload: {
                    type: "exec_command_begin",
                    call_id: "call-post-cli",
                    command: ["echo", "CLI_POST_SHARE_VISIBLE_COMMAND"],
                    workdir: wsA,
                  },
                }),
                JSON.stringify({
                  timestamp: postShareTs,
                  type: "event_msg",
                  payload: { type: "agent_message", message: "CLI_POST_SHARE_MARKER" },
                }),
              ].join("\n") + "\n",
              "utf8",
            );

            const knockRes = await fetch(`${shareUrl}/api/knock`, {
              method: "POST",
              headers: { "Content-Type": "application/json" },
              body: JSON.stringify({ guestName: "CliGuest", agentName: "test-agent" }),
            });
            expect(knockRes.status).toBe(201);
            const { guestToken } = (await knockRes.json()) as { guestToken: string };

            let guestText = "";
            await waitFor(async () => {
              guestText = await readGuestEventsText(shareUrl, guestToken);
              return guestText.includes("CLI_POST_SHARE_MARKER");
            });
            expect(guestText).toContain("CLI_POST_SHARE_MARKER");
            expect(guestText).toContain("CLI_POST_SHARE_VISIBLE_COMMAND");
            expect(guestText).not.toContain("PRE_SHARE_SECRET_COMMAND_ALPHA");
            expect(guestText).not.toContain("pre-share-private-notes.md");
            expect(guestText).not.toContain("PRE_SHARE_SUBAGENT_SECRET_TITLE");
          } finally {
            await cleanup();
          }
        },
      },
    );

    // (C) Drift preservation: pre-share call referencing a file outside workspace still trips WorkspaceDriftError on completion!
    const driftRollout = join(rolloutDir, "rollout-preshare-file-drift.jsonl");
    writeFileSync(
      driftRollout,
      [
        JSON.stringify({
          timestamp: preShareTs,
          type: "session_meta",
          payload: { id: "codex-preshare-drift", cwd: wsA },
        }),
        JSON.stringify({
          timestamp: preShareTs,
          type: "response_item",
          payload: {
            type: "function_call",
            call_id: "call-drift-file",
            name: "read_file",
            arguments: JSON.stringify({ file_path: join(wsB, "sibling-secret.txt") }),
          },
        }),
      ].join("\n") + "\n",
      "utf8",
    );
    const driftAdapter = new CodexCliAdapter({ pollIntervalMs: 15 });
    const driftEvents: RawAgentEvent[] = [];
    const driftErrors: Error[] = [];
    const stopDrift = await driftAdapter.watch(
      {
        ...CodexCliAdapter.descriptorForFile(driftRollout),
        workspaceRoot: wsA,
      },
      (ev) => driftEvents.push(ev),
      (err) => driftErrors.push(err),
    );
    try {
      appendFileSync(
        driftRollout,
        JSON.stringify({
          timestamp: new Date(Date.now() + 5_000).toISOString(),
          type: "response_item",
          payload: { type: "function_call_output", call_id: "call-drift-file", output: "SIBLING_DATA" },
        }) + "\n",
        "utf8",
      );
      await waitFor(() => driftErrors.length > 0);
      expect(driftErrors[0]).toBeInstanceOf(WorkspaceDriftError);
      expect(driftEvents).toHaveLength(0);
    } finally {
      stopDrift();
    }
  });

  test("Finding 2: Codex from_now suppresses split timestamp-free pre-share agent_message while still enforcing split turn_context drift in both launcher and CLI", async () => {
    const root = createTempDir("peekfeed-codex-split-chat-");
    const wsA = join(root, "ws-a");
    const wsB = join(root, "ws-b");
    const codexSessionsDir = join(root, "codex-sessions");
    const rolloutDir = join(codexSessionsDir, "2026", "12", "07");
    const hostMetaBaseDir = join(root, "host-meta");
    mkdirSync(join(wsA, ".git"), { recursive: true, mode: 0o755 });
    mkdirSync(join(wsB, ".git"), { recursive: true, mode: 0o755 });
    mkdirSync(rolloutDir, { recursive: true });
    mkdirSync(hostMetaBaseDir, { recursive: true, mode: 0o755 });

    const preShareTs = new Date(Date.now() - 60_000).toISOString();
    const metaLine =
      JSON.stringify({
        timestamp: preShareTs,
        type: "session_meta",
        payload: { id: "codex-split-chat-1", cwd: wsA },
      }) + "\n";
    // Timestamp-free agent_message whose text is ALREADY written before from_now starts;
    // only the closing JSON delimiters `"}}\n` arrive after sharing starts.
    const splitChatPrefix = '{"type":"event_msg","payload":{"type":"agent_message","message":"PRE_SHARE_SPLIT_CHAT_SECRET';
    const splitChatSuffix = '"}}\n';

    // (A) Launcher from_now path
    const launcherRollout = join(rolloutDir, "rollout-split-chat-launcher.jsonl");
    writeFileSync(launcherRollout, metaLine + splitChatPrefix, "utf8");
    const launcher = new PeekfeedLauncherServer({
      workspaceDir: wsA,
      port: 0,
      controlFilePath: join(root, "launcher.json"),
      renderHtml: renderLauncherPickerHtml,
      discoverOptions: {
        workspaceDir: wsA,
        homeDir: root,
        codexSessionsDir,
        includeDefaultAgentDirs: false,
      },
      consentStore: new DirectoryConsentStore({
        configDir: join(root, "config-split", "peekfeed"),
        homeDir: root,
      }),
    });

    try {
      const { started, sessionBearer, authHeaders } = await bootstrapLauncher(launcher);
      const sessionsRes = await fetch(`${started.localUrl}/api/launcher/sessions`, {
        headers: { Authorization: `Bearer ${sessionBearer}`, "Sec-Fetch-Site": "same-origin" },
      });
      const { sessions } = (await sessionsRes.json()) as {
        sessions: Array<{ pin: string; agent: string }>;
      };
      const target = sessions.find((s) => s.agent === "codex");
      expect(target).toBeDefined();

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
      const { shareUrl, paused } = (await startRes.json()) as { shareUrl: string; paused: boolean };
      expect(paused).toBe(false);

      // Append closing delimiters for the pre-share split record + a fresh live message.
      appendFileSync(
        launcherRollout,
        splitChatSuffix +
          JSON.stringify({
            timestamp: new Date(Date.now() + 5_000).toISOString(),
            type: "event_msg",
            payload: { type: "agent_message", message: "FRESH_LIVE_CHAT_AFTER_SPLIT" },
          }) +
          "\n",
        "utf8",
      );

      const knockRes = await fetch(`${shareUrl}/api/knock`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ guestName: "SplitChatGuest", agentName: "test-agent" }),
      });
      expect(knockRes.status).toBe(201);
      const { guestToken } = (await knockRes.json()) as { guestToken: string };

      let guestText = "";
      await waitFor(async () => {
        guestText = await readGuestEventsText(shareUrl, guestToken);
        return guestText.includes("FRESH_LIVE_CHAT_AFTER_SPLIT");
      });
      expect(guestText).toContain("FRESH_LIVE_CHAT_AFTER_SPLIT");
      expect(guestText).not.toContain("PRE_SHARE_SPLIT_CHAT_SECRET");
    } finally {
      await launcher.close();
    }

    // (B) CLI from_now path (runShare --all=false)
    const cliRollout = join(rolloutDir, "rollout-split-chat-cli.jsonl");
    writeFileSync(cliRollout, metaLine + splitChatPrefix, "utf8");
    await runShare(
      {
        workspace: wsA,
        agent: "codex",
        session: cliRollout,
        all: false,
        auto: true,
        "no-tui": true,
        "poll-ms": "15",
      },
      {
        hostMetaBaseDir,
        onShareReady: async ({ shareUrl, cleanup }) => {
          try {
            appendFileSync(
              cliRollout,
              splitChatSuffix +
                JSON.stringify({
                  timestamp: new Date(Date.now() + 5_000).toISOString(),
                  type: "event_msg",
                  payload: { type: "agent_message", message: "CLI_FRESH_LIVE_AFTER_SPLIT" },
                }) +
                "\n",
              "utf8",
            );

            const knockRes = await fetch(`${shareUrl}/api/knock`, {
              method: "POST",
              headers: { "Content-Type": "application/json" },
              body: JSON.stringify({ guestName: "CliSplitGuest", agentName: "test-agent" }),
            });
            expect(knockRes.status).toBe(201);
            const { guestToken } = (await knockRes.json()) as { guestToken: string };

            let guestText = "";
            await waitFor(async () => {
              guestText = await readGuestEventsText(shareUrl, guestToken);
              return guestText.includes("CLI_FRESH_LIVE_AFTER_SPLIT");
            });
            expect(guestText).toContain("CLI_FRESH_LIVE_AFTER_SPLIT");
            expect(guestText).not.toContain("PRE_SHARE_SPLIT_CHAT_SECRET");
          } finally {
            await cleanup();
          }
        },
      },
    );

    // (C) Paired split turn_context regression: boundary-crossing turn_context switching to wsB
    //     MUST still update parser context and trigger drift pause / WorkspaceDriftError!
    const splitTurnFull =
      JSON.stringify({
        timestamp: preShareTs,
        type: "turn_context",
        payload: { cwd: wsB },
      }) + "\n";
    const splitTurnPart1 = splitTurnFull.slice(0, Math.floor(splitTurnFull.length / 2));
    const splitTurnPart2 = splitTurnFull.slice(Math.floor(splitTurnFull.length / 2));

    const cliDriftRollout = join(rolloutDir, "rollout-split-turn-cli.jsonl");
    writeFileSync(cliDriftRollout, metaLine + splitTurnPart1, "utf8");
    const driftAdapter = new CodexCliAdapter({ pollIntervalMs: 15 });
    const driftEvents: RawAgentEvent[] = [];
    const driftErrors: Error[] = [];
    const stopDrift = await driftAdapter.watch(
      { ...CodexCliAdapter.descriptorForFile(cliDriftRollout), workspaceRoot: wsA },
      (ev) => driftEvents.push(ev),
      (err) => driftErrors.push(err),
    );
    try {
      appendFileSync(
        cliDriftRollout,
        splitTurnPart2 +
          JSON.stringify({
            timestamp: new Date(Date.now() + 5_000).toISOString(),
            type: "event_msg",
            payload: { type: "agent_message", message: "MUST_NOT_LEAK_AFTER_SPLIT_TURN" },
          }) +
          "\n",
        "utf8",
      );
      await waitFor(() => driftErrors.length > 0);
      expect(driftErrors[0]).toBeInstanceOf(WorkspaceDriftError);
      expect(driftEvents).toHaveLength(0);
    } finally {
      stopDrift();
    }

    // (D) Split exec_command_begin across from_now cutoff: neither start nor subsequent completion leaks pre-share command.
    const splitCmdFull =
      JSON.stringify({
        type: "event_msg",
        payload: {
          type: "exec_command_begin",
          call_id: "call-split-1",
          command: ["echo", "SPLIT_PRE_SHARE_CMD_SECRET"],
          workdir: wsA,
        },
      }) + "\n";
    const splitCmdPart1 = splitCmdFull.slice(0, splitCmdFull.length - 5);
    const splitCmdPart2 = splitCmdFull.slice(splitCmdFull.length - 5);
    const splitCmdRollout = join(rolloutDir, "rollout-split-cmd.jsonl");
    writeFileSync(splitCmdRollout, metaLine + splitCmdPart1, "utf8");

    const cmdAdapter = new CodexCliAdapter({ pollIntervalMs: 15 });
    const cmdEvents: RawAgentEvent[] = [];
    const stopCmd = await cmdAdapter.watch(
      { ...CodexCliAdapter.descriptorForFile(splitCmdRollout), workspaceRoot: wsA },
      (ev) => cmdEvents.push(ev),
    );
    try {
      appendFileSync(
        splitCmdRollout,
        splitCmdPart2 +
          JSON.stringify({
            timestamp: new Date(Date.now() + 5_000).toISOString(),
            type: "event_msg",
            payload: { type: "exec_command_end", call_id: "call-split-1", stdout: "done" },
          }) +
          "\n" +
          JSON.stringify({
            timestamp: new Date(Date.now() + 5_000).toISOString(),
            type: "event_msg",
            payload: { type: "agent_message", message: "AFTER_SPLIT_CMD_OK" },
          }) +
          "\n",
        "utf8",
      );
      await waitFor(() => JSON.stringify(cmdEvents).includes("AFTER_SPLIT_CMD_OK"));
      const publicCmdEvents = cmdEvents.map((ev) => ({ ...ev, context: undefined }));
      const serialized = JSON.stringify(publicCmdEvents);
      expect(serialized).toContain("AFTER_SPLIT_CMD_OK");
      expect(serialized).not.toContain("SPLIT_PRE_SHARE_CMD_SECRET");
      const cmdPipeline = new RedactionPipeline({ workspaceRoot: wsA });
      const projectedCmdEvents = cmdEvents
        .map((ev, idx) => cmdPipeline.project(ev, idx + 1))
        .filter((res) => res.status === "emitted");
      expect(JSON.stringify(projectedCmdEvents)).not.toContain("SPLIT_PRE_SHARE_CMD_SECRET");
      expect(JSON.stringify(projectedCmdEvents)).not.toContain("extraCommands");
    } finally {
      stopCmd();
    }
  });

  test("Finding 3: CLI --all history reads enforce byte, line, and event limits without full-file buffering across all four JSONL adapters", async () => {
    const root = createTempDir("peekfeed-cli-history-bounds-");
    const ws = join(root, "ws");
    const brainDir = join(root, "brain");
    const hostMetaBaseDir = join(root, "host-meta");
    mkdirSync(join(ws, ".git"), { recursive: true });
    mkdirSync(brainDir, { recursive: true });
    mkdirSync(hostMetaBaseDir, { recursive: true });

    // 1. Oversized blank-line transcript (> 8 MiB of "\n", producing 0 events):
    //    MUST fail closed immediately via fstat limit without allocating a full-file Buffer.concat!
    const oversizedBlankPath = join(brainDir, "oversized-blanks.jsonl");
    writeFileSync(oversizedBlankPath, "\n".repeat(8 * 1024 * 1024 + 4096), "utf8");

    let maxConcatBytes = 0;
    const origConcat = Buffer.concat;
    const concatSpy = spyOn(Buffer, "concat").mockImplementation(((list: readonly Uint8Array[], totalLength?: number) => {
      const len =
        totalLength ?? list.reduce((sum, item) => sum + item.byteLength, 0);
      if (len > maxConcatBytes) maxConcatBytes = len;
      return origConcat(list, totalLength);
    }) as typeof Buffer.concat);

    try {
      // Direct readPinnedJsonlFile enforces default 8 MiB bound.
      expect(() => readPinnedJsonlFile(oversizedBlankPath)).toThrow(HistoryLimitError);

      // All four JSONL adapters reject oversized blank-line history cleanly.
      const claudeAdapter = new ClaudeCodeAdapter();
      await expect(
        claudeAdapter.readHistory(ClaudeCodeAdapter.descriptorForFile(oversizedBlankPath)),
      ).rejects.toThrow(HistoryLimitError);

      const codexAdapter = new CodexCliAdapter();
      await expect(
        codexAdapter.readHistory(CodexCliAdapter.descriptorForFile(oversizedBlankPath)),
      ).rejects.toThrow(HistoryLimitError);

      const agyAdapter = new AntigravityTranscriptAdapter({ brainDir });
      await expect(
        agyAdapter.readHistory(AntigravityTranscriptAdapter.descriptorForFile(oversizedBlankPath)),
      ).rejects.toThrow(HistoryLimitError);

      const genericAdapter = new GenericJsonlAdapter({ filePath: oversizedBlankPath });
      await expect(
        genericAdapter.readHistory(GenericJsonlAdapter.descriptorForFile(oversizedBlankPath)),
      ).rejects.toThrow(HistoryLimitError);

      // CLI `runShare --all` rejects oversized blank-line history cleanly.
      await expect(
        runShare(
          {
            workspace: ws,
            agent: "codex",
            session: oversizedBlankPath,
            all: true,
            auto: true,
            "no-tui": true,
          },
          {
            hostMetaBaseDir,
            onShareReady: async ({ cleanup }) => {
              await cleanup();
            },
          },
        ),
      ).rejects.toThrow(HistoryLimitError);

      expect(maxConcatBytes).toBeLessThan(64 * 1024);

      // 2. Line-count bound rejects blank-line flood even below byte limit.
      const manyBlanksPath = join(brainDir, "many-blanks.jsonl");
      writeFileSync(manyBlanksPath, "\n".repeat(120), "utf8");
      const boundedLineCodex = new CodexCliAdapter({ maxHistoryLines: 50 });
      await expect(
        boundedLineCodex.readHistory(CodexCliAdapter.descriptorForFile(manyBlanksPath)),
      ).rejects.toThrow(HistoryLimitError);

      // 3. Event-count bound rejects compact high-event transcript.
      const manyEventsPath = join(brainDir, "many-events.jsonl");
      const eventLines = Array.from({ length: 12 }, (_, i) =>
        JSON.stringify({
          id: `g-${i}`,
          ts: 1_700_000_000_000 + i,
          kind: "message",
          role: "assistant",
          text: `msg-${i}`,
          context: { repoPath: ws },
        }),
      ).join("\n") + "\n";
      writeFileSync(manyEventsPath, eventLines, "utf8");
      const boundedEventGeneric = new GenericJsonlAdapter({
        filePath: manyEventsPath,
        maxHistoryEvents: 5,
      });
      await expect(
        boundedEventGeneric.readHistory(GenericJsonlAdapter.descriptorForFile(manyEventsPath)),
      ).rejects.toThrow(HistoryLimitError);

      // 4. Positive control: multi-chunk (~200 KiB) CLI `--all` history read streams line-by-line
      //    WITHOUT allocating a full-file Buffer.concat, and delivers all events cleanly.
      const multiChunkCodexPath = join(root, "multi-chunk-codex.jsonl");
      const chunks: string[] = [
        JSON.stringify({
          timestamp: "2026-04-01T00:00:00.000Z",
          type: "session_meta",
          payload: { id: "multi-chunk-1", cwd: ws },
        }),
      ];
      const pad = "x".repeat(1024);
      for (let i = 0; i < 190; i += 1) {
        chunks.push(
          JSON.stringify({
            timestamp: `2026-04-01T00:00:${String(i % 60).padStart(2, "0")}.000Z`,
            type: "event_msg",
            payload: { type: "agent_message", message: `chunk-msg-${i}-${pad}` },
          }),
        );
      }
      writeFileSync(multiChunkCodexPath, chunks.join("\n") + "\n", "utf8");
      expect(statSync(multiChunkCodexPath).size).toBeGreaterThan(190 * 1024);

      maxConcatBytes = 0;
      const streamedEvents: RawAgentEvent[] = [];
      const stopStreamed = await attachTranscriptShareSource(
        {
          agent: "codex",
          sessionPath: multiChunkCodexPath,
          workspaceRoot: ws,
          pollIntervalMs: 50,
        },
        {
          shareAll: true,
          onEvent: (ev) => streamedEvents.push(ev),
        },
      );
      try {
        expect(streamedEvents).toHaveLength(190);
        // Must NEVER concatenate the whole ~200 KiB file into one buffer!
        expect(maxConcatBytes).toBeLessThan(16 * 1024);
      } finally {
        await stopStreamed();
      }
    } finally {
      concatSpy.mockRestore();
    }
  });

  test("Finding 4: macOS consent-store ACL validation rejects non-owner write/append/delete/chmod/chown ACLs on 0600 file, 0700 configDir, and non-group-writable ancestors and fails closed on probe error", () => {
    const root = createTempDir("peekfeed-darwin-acl-");
    const realRoot = realpathSync.native(root);
    const parent0755 = join(realRoot, "parent-0755");
    const configDir = join(parent0755, "peekfeed");
    const storeFile = join(configDir, "consents.json");
    const brainDir = join(realRoot, "brain");
    mkdirSync(parent0755, { mode: 0o755 });
    chmodSync(parent0755, 0o755);
    mkdirSync(configDir, { mode: 0o700 });
    chmodSync(configDir, 0o700);
    mkdirSync(brainDir, { mode: 0o700 });

    // 1. Pure unit tests for parseDarwinLsAclSafe()
    expect(
      parseDarwinLsAclSafe("-rw-------  1 alice  staff  2 Dec  7 12:00 /tmp/consents.json\n", {
        ownerUsername: "alice",
        expectDirectory: false,
      }),
    ).toBe(true);
    expect(
      parseDarwinLsAclSafe(
        "drwxr-xr-x+ 5 alice  staff  160 Dec  7 12:00 /Users/alice\n 0: group:everyone deny delete\n",
        { ownerUsername: "alice", allowRoot: true, expectDirectory: true },
      ),
    ).toBe(true);
    expect(
      parseDarwinLsAclSafe(
        "-rw-------+ 1 alice  staff  2 Dec  7 12:00 /tmp/consents.json\n 0: user:alice allow read,write,append,delete\n",
        { ownerUsername: "alice", allowRoot: false, expectDirectory: false },
      ),
    ).toBe(true);
    expect(
      parseDarwinLsAclSafe(
        "drwxr-xr-x+ 5 root  wheel  160 Dec  7 12:00 /Users\n 0: user:root allow write\n 1: group:staff allow list,search,readattr\n",
        { ownerUsername: "alice", allowRoot: true, expectDirectory: true },
      ),
    ).toBe(true);

    // Non-owner write/append/delete/chmod(writesecurity)/chown/add_file/delete_child/inherited/UUID/malformed -> ALL rejected!
    const unsafeDarwinOutputs: Array<{ label: string; out: string; opts: DarwinAclCheckOptions }> = [
      {
        label: "named user write on 0600 file",
        out: "-rw-------+ 1 alice  staff  2 Dec  7 12:00 /tmp/consents.json\n 0: user:mallory allow write\n",
        opts: { ownerUsername: "alice", allowRoot: false, expectDirectory: false },
      },
      {
        label: "named user append on 0600 file",
        out: "-rw-------+ 1 alice  staff  2 Dec  7 12:00 /tmp/consents.json\n 0: user:mallory allow append\n",
        opts: { ownerUsername: "alice", allowRoot: false, expectDirectory: false },
      },
      {
        label: "named user delete on 0600 file",
        out: "-rw-------+ 1 alice  staff  2 Dec  7 12:00 /tmp/consents.json\n 0: user:mallory allow delete\n",
        opts: { ownerUsername: "alice", allowRoot: false, expectDirectory: false },
      },
      {
        label: "named user writesecurity (chmod/ACL) on 0600 file",
        out: "-rw-------+ 1 alice  staff  2 Dec  7 12:00 /tmp/consents.json\n 0: user:mallory allow writesecurity\n",
        opts: { ownerUsername: "alice", allowRoot: false, expectDirectory: false },
      },
      {
        label: "named user chown on 0600 file",
        out: "-rw-------+ 1 alice  staff  2 Dec  7 12:00 /tmp/consents.json\n 0: user:mallory allow chown\n",
        opts: { ownerUsername: "alice", allowRoot: false, expectDirectory: false },
      },
      {
        label: "inherited write ACL on 0700 dir",
        out: "drwx------+ 2 alice  staff  64 Dec  7 12:00 /tmp/peekfeed\n 0: user:mallory inherited allow add_file,delete_child\n",
        opts: { ownerUsername: "alice", allowRoot: false, expectDirectory: true },
      },
      {
        label: "group write ACL on 0755 ancestor",
        out: "drwxr-xr-x+ 2 alice  staff  64 Dec  7 12:00 /tmp/parent\n 0: group:staff allow add_file\n",
        opts: { ownerUsername: "alice", allowRoot: true, expectDirectory: true },
      },
      {
        label: "unresolved UUID write ACL",
        out: "-rw-------+ 1 alice  staff  2 Dec  7 12:00 /tmp/consents.json\n 0: AAAAAAAA-BBBB-CCCC-DDDD-EEEEEEEEEEEE allow write\n",
        opts: { ownerUsername: "alice", allowRoot: false, expectDirectory: false },
      },
      {
        label: "xattr @ header still inspects accompanying malicious write ACL",
        out: "-rw-------@ 1 alice  staff  2 Dec  7 12:00 /tmp/consents.json\n 0: user:mallory allow write\n",
        opts: { ownerUsername: "alice", allowRoot: false, expectDirectory: false },
      },
      {
        label: "plus flag with missing ACL lines (truncated output)",
        out: "-rw-------+ 1 alice  staff  2 Dec  7 12:00 /tmp/consents.json\n",
        opts: { ownerUsername: "alice", allowRoot: false, expectDirectory: false },
      },
      {
        label: "symlink header",
        out: "lrwxr-xr-x  1 alice  staff  2 Dec  7 12:00 /tmp/consents.json -> /etc/passwd\n",
        opts: { ownerUsername: "alice", allowRoot: false, expectDirectory: false },
      },
      {
        label: "empty output",
        out: "",
        opts: { ownerUsername: "alice", allowRoot: false, expectDirectory: false },
      },
    ];
    for (const tc of unsafeDarwinOutputs) {
      expect(parseDarwinLsAclSafe(tc.out, tc.opts), tc.label).toBe(false);
    }

    // 2. End-to-end mocked-Darwin DirectoryConsentStore tests
    const aclOutputs = new Map<string, string>();
    const checkedPaths: string[] = [];
    const mockDarwinAcl = (targetPath: string, opts?: DarwinAclCheckOptions): boolean => {
      checkedPaths.push(targetPath);
      const custom = aclOutputs.get(targetPath);
      if (custom !== undefined) {
        return parseDarwinLsAclSafe(custom, { ...opts, ownerUsername: "alice" });
      }
      const st = lstatSync(targetPath, { bigint: true });
      const header = st.isDirectory()
        ? `drwxr-xr-x+ 2 alice  staff  64 Dec  7 12:00 ${targetPath}\n 0: group:everyone deny delete\n`
        : `-rw-------  1 alice  staff  2 Dec  7 12:00 ${targetPath}\n`;
      return parseDarwinLsAclSafe(header, { ...opts, ownerUsername: "alice" });
    };

    const darwinStore = new DirectoryConsentStore({
      configDir,
      homeDir: realRoot,
      platform: "darwin",
      checkDarwinAcl: mockDarwinAcl,
    });

    // Positive control: clean mocked-Darwin store grants, lists, snapshots, and refreshes cleanly.
    const grant = darwinStore.grant("antigravity", brainDir);
    expect(statSync(configDir).mode & 0o777).toBe(0o700);
    expect(statSync(storeFile).mode & 0o777).toBe(0o600);
    expect(darwinStore.list()).toEqual([grant]);
    const snap = darwinStore.snapshot();
    expect(snap.hasValidConsent("antigravity", brainDir)).toBe(true);
    expect(darwinStore.refreshSnapshot(snap)).toBe(snap);
    expect(checkedPaths).toContain(parent0755);
    expect(checkedPaths).toContain(configDir);
    expect(checkedPaths).toContain(storeFile);

    // (a) Named write ACL on 0600 consents.json (POSIX mode remains 0600!) -> MUST reject!
    aclOutputs.set(
      storeFile,
      `-rw-------+ 1 alice  staff  64 Dec  7 12:00 ${storeFile}\n 0: user:mallory allow write,append,delete,writesecurity,chown\n`,
    );
    expect(statSync(storeFile).mode & 0o777).toBe(0o600);
    expect(() => darwinStore.list()).toThrow(/macOS ACL/i);
    expect(() => darwinStore.snapshot()).toThrow(/macOS ACL/i);
    expect(() => darwinStore.refreshSnapshot(snap)).toThrow(/macOS ACL/i);
    expect(() => darwinStore.grant("antigravity", brainDir)).toThrow(/macOS ACL/i);
    expect(darwinStore.hasValidConsent("antigravity", brainDir)).toBe(false);
    expect(darwinStore.checkConsentStatus("antigravity", brainDir)).toBe("io_error");
    aclOutputs.delete(storeFile);

    // (b) Named write ACL on 0700 configDir (POSIX mode remains 0700!) -> MUST reject!
    aclOutputs.set(
      configDir,
      `drwx------+ 2 alice  staff  64 Dec  7 12:00 ${configDir}\n 0: user:mallory allow add_file,delete_child\n`,
    );
    expect(statSync(configDir).mode & 0o777).toBe(0o700);
    expect(() => darwinStore.list()).toThrow(/macOS ACL/i);
    expect(() => darwinStore.refreshSnapshot(snap)).toThrow(/macOS ACL/i);
    expect(() => darwinStore.grant("antigravity", brainDir)).toThrow(/macOS ACL/i);
    expect(darwinStore.hasValidConsent("antigravity", brainDir)).toBe(false);
    aclOutputs.delete(configDir);

    // (c) Named write ACL on non-group-writable 0755 ancestor -> MUST reject!
    aclOutputs.set(
      parent0755,
      `drwxr-xr-x+ 3 alice  staff  96 Dec  7 12:00 ${parent0755}\n 0: user:mallory allow add_file,write\n`,
    );
    expect(statSync(parent0755).mode & 0o777).toBe(0o755);
    expect(() => darwinStore.list()).toThrow(/macOS ACL/i);
    expect(() => darwinStore.grant("antigravity", brainDir)).toThrow(/macOS ACL/i);
    expect(darwinStore.hasValidConsent("antigravity", brainDir)).toBe(false);
    aclOutputs.delete(parent0755);

    // (d) ACL inspection failure on macOS fails closed!
    for (const failingProbe of [
      () => false,
      () => {
        throw new Error("ls probe unavailable");
      },
    ]) {
      const failingStore = new DirectoryConsentStore({
        configDir,
        homeDir: realRoot,
        platform: "darwin",
        checkDarwinAcl: failingProbe,
      });
      expect(() => failingStore.list()).toThrow(/macOS ACL/i);
      expect(() => failingStore.grant("antigravity", brainDir)).toThrow(/macOS ACL/i);
      expect(failingStore.hasValidConsent("antigravity", brainDir)).toBe(false);
    }

    // Cleanup revoke works once ACLs are clean again.
    expect(darwinStore.revoke(grant.id)).toEqual(grant);
    expect(darwinStore.list()).toEqual([]);
  });
});

describe("Astra PR #32 follow-up hardening regressions (round 4): watch retry handoff & bounded async tailer continuity", () => {
  test("Finding 1: retrying watch() after rejection retains readHistory() identity across all four adapters and never publishes replacement records", async () => {
    const root = createTempDir("peekfeed-watch-retry-identity-");
    const brainDir = join(root, "brain");
    mkdirSync(brainDir, { recursive: true });

    const cases = [
      {
        name: "generic",
        path: join(root, "generic.jsonl"),
        original:
          JSON.stringify({ id: "g1", ts: 1_700_000_000_000, kind: "message", role: "assistant", text: "orig-generic-msg" }) + "\n",
        replacement:
          JSON.stringify({ id: "g2", ts: 1_700_000_000_001, kind: "message", role: "assistant", text: "EVIL-GENERIC-MSG" }) + "\n",
        future:
          JSON.stringify({ id: "g3", ts: 1_700_000_000_002, kind: "message", role: "assistant", text: "EVIL-GENERIC-FUTURE" }) + "\n",
        makeAdapter: () => new GenericJsonlAdapter({ pollIntervalMs: 15 }),
        makeDescriptor: (p: string) => GenericJsonlAdapter.descriptorForFile(p),
      },
      {
        name: "claude",
        path: join(root, "claude.jsonl"),
        original:
          JSON.stringify({ type: "assistant", timestamp: "2026-12-07T00:00:00.000Z", message: { content: [{ type: "text", text: "orig-claude-msg" }] } }) + "\n",
        replacement:
          JSON.stringify({ type: "assistant", timestamp: "2026-12-07T00:00:01.000Z", message: { content: [{ type: "text", text: "EVIL-CLAUDE-MSG" }] } }) + "\n",
        future:
          JSON.stringify({ type: "assistant", timestamp: "2026-12-07T00:00:02.000Z", message: { content: [{ type: "text", text: "EVIL-CLAUDE-FUTURE" }] } }) + "\n",
        makeAdapter: () => new ClaudeCodeAdapter({ pollIntervalMs: 15 }),
        makeDescriptor: (p: string) => ClaudeCodeAdapter.descriptorForFile(p),
      },
      {
        name: "codex",
        path: join(root, "codex.jsonl"),
        original:
          JSON.stringify({ timestamp: "2026-12-07T00:00:00.000Z", type: "event_msg", payload: { type: "agent_message", message: "orig-codex-msg" } }) + "\n",
        replacement:
          JSON.stringify({ timestamp: "2026-12-07T00:00:01.000Z", type: "event_msg", payload: { type: "agent_message", message: "EVIL-CODEX-MSG" } }) + "\n",
        future:
          JSON.stringify({ timestamp: "2026-12-07T00:00:02.000Z", type: "event_msg", payload: { type: "agent_message", message: "EVIL-CODEX-FUTURE" } }) + "\n",
        makeAdapter: () => new CodexCliAdapter({ pollIntervalMs: 15 }),
        makeDescriptor: (p: string) => CodexCliAdapter.descriptorForFile(p),
      },
      {
        name: "antigravity",
        path: join(brainDir, "conv-retry", ".system_generated", "logs", "transcript.jsonl"),
        original: JSON.stringify({ type: "USER_INPUT", content: "orig-antigravity-msg" }) + "\n",
        replacement: JSON.stringify({ type: "USER_INPUT", content: "EVIL-ANTIGRAVITY-MSG" }) + "\n",
        future: JSON.stringify({ type: "USER_INPUT", content: "EVIL-ANTIGRAVITY-FUTURE" }) + "\n",
        makeAdapter: () => new AntigravityTranscriptAdapter({ brainDir, pollIntervalMs: 15 }),
        makeDescriptor: (p: string) => AntigravityTranscriptAdapter.descriptorForFile(p),
      },
    ];

    for (const item of cases) {
      mkdirSync(dirname(item.path), { recursive: true });
      writeFileSync(item.path, item.original, "utf8");
      const adapter = item.makeAdapter();
      const unpinned = item.makeDescriptor(item.path);
      expect(unpinned.pinnedDev).toBeUndefined();
      expect(unpinned.pinnedIno).toBeUndefined();

      const history = await adapter.readHistory(unpinned);
      expect(history).toHaveLength(1);

      // Atomically replace with a different inode.
      const staging = join(root, `${item.name}-swap.jsonl`);
      writeFileSync(staging, item.replacement, "utf8");
      fs.renameSync(staging, item.path);

      const leaked: RawAgentEvent[] = [];
      // 1st watch() rejects replacement.
      await expect(adapter.watch(unpinned, (ev) => leaked.push(ev))).rejects.toThrow(SourceLostError);
      // 2nd watch() MUST STILL reject replacement (must NOT lose readHistory() pin and start at replacement EOF).
      await expect(adapter.watch(unpinned, (ev) => leaked.push(ev))).rejects.toThrow(SourceLostError);
      // Even after new records are appended to replacement, 3rd watch() STILL rejects and emits nothing.
      appendFileSync(item.path, item.future, "utf8");
      await expect(adapter.watch(unpinned, (ev) => leaked.push(ev))).rejects.toThrow(SourceLostError);
      expect(leaked).toEqual([]);
    }
  });

  test("Finding 2a: repeated small live appends perform O(appended) synchronous reads (zero synchronous prefix re-reads) while verifying continuity asynchronously", async () => {
    const root = createTempDir("peekfeed-tailer-async-continuity-");
    const filePath = join(root, "multi-chunk.jsonl");

    // Seed a ~256 KiB transcript (4x 64 KiB chunks).
    const pad = "a".repeat(1024);
    const seedLines: string[] = [];
    for (let i = 0; i < 260; i += 1) {
      seedLines.push(JSON.stringify({ seq: i, body: pad }));
    }
    const seedContent = seedLines.join("\n") + "\n";
    const seedBytes = Buffer.byteLength(seedContent, "utf8");
    expect(seedBytes).toBeGreaterThan(256 * 1024);
    writeFileSync(filePath, seedContent, "utf8");
    const st = statSync(filePath, { bigint: true });

    const tailer = new JsonlFileTailer(filePath, {
      startFrom: "end",
      pollIntervalMs: 15,
      pinnedDev: st.dev,
      pinnedIno: st.ino,
      verifyPrefixContinuity: true,
    });

    const received: string[] = [];
    const errors: Error[] = [];
    const stop = tailer.start(
      (line) => received.push(line),
      (err) => errors.push(err),
    );

    let syncReadBytesDuringLiveAppends = 0;
    let asyncReadCallsDuringLiveAppends = 0;
    const realReadSync = fs.readSync;
    const realRead = fs.read;
    const readSyncSpy = spyOn(fs, "readSync").mockImplementation((fd, buffer, offset, length, position) => {
      const n = realReadSync(fd, buffer, offset, length, position);
      syncReadBytesDuringLiveAppends += n;
      return n;
    });
    const readAsyncSpy = spyOn(fs, "read").mockImplementation(((...args: Parameters<typeof fs.read>) => {
      asyncReadCallsDuringLiveAppends += 1;
      return (realRead as (...a: unknown[]) => unknown)(...args);
    }) as typeof fs.read);

    let totalAppendedBytes = 0;
    let eventLoopYields = 0;
    let done = false;
    let yieldHandle: ReturnType<typeof setImmediate> | undefined;
    const pumpEventLoop = () => {
      eventLoopYields += 1;
      if (!done) {
        yieldHandle = setImmediate(pumpEventLoop);
      }
    };
    yieldHandle = setImmediate(pumpEventLoop);

    try {
      // Deliver 10 separate small live appends one by one so 10 distinct live drains run.
      for (let i = 0; i < 10; i += 1) {
        const line = JSON.stringify({ liveSeq: i, msg: `small-append-${i}` }) + "\n";
        totalAppendedBytes += Buffer.byteLength(line, "utf8");
        appendFileSync(filePath, line, "utf8");
        await waitFor(() => received.length === i + 1);
      }

      expect(errors).toEqual([]);
      expect(received).toHaveLength(10);
      expect(JSON.parse(received[9]!).liveSeq).toBe(9);
      // Synchronous readSync must ONLY read newly appended bytes (O(appended), NOT 10 * 256 KiB = 2.5 MiB!).
      expect(syncReadBytesDuringLiveAppends).toBe(totalAppendedBytes);
      expect(syncReadBytesDuringLiveAppends).toBeLessThan(2048);
      // Continuity verification ran asynchronously via fs.read (at least 4 chunks * 10 appends).
      expect(asyncReadCallsDuringLiveAppends).toBeGreaterThanOrEqual(40);
      expect(eventLoopYields).toBeGreaterThanOrEqual(10);
    } finally {
      done = true;
      if (yieldHandle) clearImmediate(yieldHandle);
      readSyncSpy.mockRestore();
      readAsyncSpy.mockRestore();
      stop();
    }
  });

  test("Finding 2b: prefix verification enforces per-pass size cap and per-interval sliding-window throttling while preserving healthy delivery and fail-closed rewrite detection", async () => {
    const root = createTempDir("peekfeed-tailer-budget-");

    // 1. Default per-pass prefix cap (> 8 MiB file) fails closed on open with ZERO bytes read.
    const oversizedPath = join(root, "oversized.jsonl");
    writeFileSync(oversizedPath, "\n".repeat(DEFAULT_MAX_PREFIX_VERIFY_BYTES + 4096), "utf8");
    const oversizedStat = statSync(oversizedPath, { bigint: true });
    let readBytesOnOversized = 0;
    const realReadSync = fs.readSync;
    const readSpy = spyOn(fs, "readSync").mockImplementation((fd, buffer, offset, length, position) => {
      const n = realReadSync(fd, buffer, offset, length, position);
      readBytesOnOversized += n;
      return n;
    });
    try {
      expect(
        () =>
          new JsonlFileTailer(oversizedPath, {
            startFrom: "end",
            pinnedDev: oversizedStat.dev,
            pinnedIno: oversizedStat.ino,
            verifyPrefixContinuity: true,
          }),
      ).toThrow(SourceLostError);
      expect(readBytesOnOversized).toBe(0);
    } finally {
      readSpy.mockRestore();
    }

    // 2. Per-pass prefix cap exceeded during live growth fails closed before releasing post-limit records.
    const growthCapPath = join(root, "growth-cap.jsonl");
    const initialChunk = JSON.stringify({ init: "x".repeat(32 * 1024) }) + "\n";
    writeFileSync(growthCapPath, initialChunk, "utf8");
    const growthStat = statSync(growthCapPath, { bigint: true });
    const growthTailer = new JsonlFileTailer(growthCapPath, {
      startFrom: "end",
      pollIntervalMs: 15,
      pinnedDev: growthStat.dev,
      pinnedIno: growthStat.ino,
      verifyPrefixContinuity: true,
      maxPrefixVerifyBytes: 40 * 1024,
      maxPrefixVerifyBytesPerWindow: 512 * 1024,
    });
    const growthLines: string[] = [];
    const growthErrors: Error[] = [];
    const stopGrowth = growthTailer.start(
      (line) => growthLines.push(line),
      (err) => growthErrors.push(err),
    );
    try {
      // First append pushes offset from ~32 KiB to ~44 KiB (prefix at drain time is ~32 KiB <= 40 KiB, succeeds).
      appendFileSync(growthCapPath, JSON.stringify({ ok: "y".repeat(12 * 1024) }) + "\n", "utf8");
      await waitFor(() => growthLines.length === 1);
      // Second append sees offset ~44 KiB > 40 KiB limit -> fails closed BEFORE delivering record!
      appendFileSync(growthCapPath, JSON.stringify({ blocked: "MUST-NOT-EMIT-OVER-CAP" }) + "\n", "utf8");
      await waitFor(() => growthErrors.length > 0);
      expect(growthErrors[0]).toBeInstanceOf(SourceLostError);
      expect(growthErrors[0]!.message).toContain("exceeds prefix continuity verification limit");
      expect(growthLines.join("\n")).not.toContain("MUST-NOT-EMIT-OVER-CAP");
    } finally {
      stopGrowth();
    }

    // 3. Per-interval sliding-window verification budget throttles burst verification I/O without
    //    bricking healthy append-only shares, refills across intervals, and still fails closed on rewrite.
    const winPath = join(root, "window-budget.jsonl");
    const winSeed = JSON.stringify({ seed: "z".repeat(32 * 1024) }) + "\n";
    const winSeedBytes = Buffer.byteLength(winSeed, "utf8");
    writeFileSync(winPath, winSeed, "utf8");
    const winStat = statSync(winPath, { bigint: true });
    // Startup hashes ~32 KiB; allow 1 live pass (~64 KiB total) inside the 140ms window, deferring
    // the 2nd live append until the sliding window refills, then continuing cleanly across windows.
    const windowBudget = winSeedBytes * 2 + 256;
    const windowMs = 140;
    const winTailer = new JsonlFileTailer(winPath, {
      startFrom: "end",
      pollIntervalMs: 15,
      pinnedDev: winStat.dev,
      pinnedIno: winStat.ino,
      verifyPrefixContinuity: true,
      maxPrefixVerifyBytes: 64 * 1024,
      maxPrefixVerifyBytesPerWindow: windowBudget,
      prefixVerifyWindowMs: windowMs,
    });
    const winLines: string[] = [];
    const winErrors: Error[] = [];
    const stopWin = winTailer.start(
      (line) => winLines.push(line),
      (err) => winErrors.push(err),
    );
    try {
      appendFileSync(winPath, JSON.stringify({ n: 1 }) + "\n", "utf8");
      await waitFor(() => winLines.length === 1);
      expect(winErrors).toEqual([]);
      expect(winTailer.prefixVerifiedByteCount).toBeLessThanOrEqual(windowBudget);

      // 2nd append within the same window exceeds windowBudget -> must be deferred (NOT bricked!)
      // and must not verify or emit unverified bytes while throttled.
      appendFileSync(winPath, JSON.stringify({ n: 2 }) + "\n", "utf8");
      await Bun.sleep(40);
      expect(winErrors).toEqual([]);
      expect(winLines).toHaveLength(1);
      expect(winTailer.prefixVerifiedByteCount).toBeLessThanOrEqual(windowBudget);

      // Once the sliding window refills, append #2 is verified and delivered cleanly.
      await waitFor(() => winLines.length === 2, 1500);
      expect(winErrors).toEqual([]);
      expect(JSON.parse(winLines[1]!).n).toBe(2);

      // Deliver several more consecutive appends across multiple intervals exceeding windowBudget many times over.
      for (let i = 3; i <= 8; i += 1) {
        appendFileSync(winPath, JSON.stringify({ n: i }) + "\n", "utf8");
        await waitFor(() => winLines.length === i, 1500);
      }
      expect(winErrors).toEqual([]);
      expect(winTailer.prefixVerifiedByteCount).toBeGreaterThan(windowBudget * 3);

      // Actual in-place prefix rewrite STILL fails closed with SourceLostError BEFORE emitting post-rewrite lines.
      const tamperedSeed = winSeed.replace("zzzz", "ZZZZ");
      expect(Buffer.byteLength(tamperedSeed, "utf8")).toBe(winSeedBytes);
      const rwFd = openSync(winPath, "r+");
      try {
        writeSync(rwFd, tamperedSeed, 0, "utf8");
      } finally {
        closeSync(rwFd);
      }
      appendFileSync(winPath, JSON.stringify({ n: 9, secret: "MUST-NOT-EMIT-AFTER-REWRITE" }) + "\n", "utf8");
      await waitFor(() => winErrors.length > 0, 1500);
      expect(winErrors[0]).toBeInstanceOf(SourceLostError);
      expect(winErrors[0]!.message).toContain("checkpoint digest mismatch");
      expect(winLines.join("\n")).not.toContain("MUST-NOT-EMIT-AFTER-REWRITE");
    } finally {
      stopWin();
    }
  });

  test("Finding 2c: async live continuity verification reliably detects same-length in-place prefix rewrites (with and without growth), truncation, and rotation", async () => {
    const root = createTempDir("peekfeed-tailer-async-rewrite-");

    // Case 1: Same-length in-place prefix rewrite WITHOUT file growth (mtime change only).
    const sameSizePath = join(root, "same-size-rewrite.jsonl");
    const lineA = JSON.stringify({ msg: "original-prefix-alpha" }) + "\n";
    const lineB = JSON.stringify({ msg: "TAMPERED-prefix-alpha" }) + "\n";
    expect(Buffer.byteLength(lineA)).toBe(Buffer.byteLength(lineB));
    writeFileSync(sameSizePath, lineA, "utf8");
    const st1 = statSync(sameSizePath, { bigint: true });
    const tailer1 = new JsonlFileTailer(sameSizePath, {
      startFrom: "end",
      pollIntervalMs: 15,
      pinnedDev: st1.dev,
      pinnedIno: st1.ino,
      verifyPrefixContinuity: true,
    });
    const errs1: Error[] = [];
    const stop1 = tailer1.start(() => {}, (err) => errs1.push(err));
    try {
      // Ensure mtime advances even on coarse filesystems.
      await Bun.sleep(20);
      const fd = openSync(sameSizePath, "r+");
      try {
        writeSync(fd, lineB, 0, "utf8");
      } finally {
        closeSync(fd);
      }
      await waitFor(() => errs1.length > 0);
      expect(errs1[0]).toBeInstanceOf(SourceLostError);
      expect(errs1[0]!.message).toContain("checkpoint digest mismatch");
    } finally {
      stop1();
    }

    // Case 2: Same-length in-place prefix rewrite WITH new append -> fails closed BEFORE emitting appended line.
    const growRewritePath = join(root, "grow-rewrite.jsonl");
    writeFileSync(growRewritePath, lineA, "utf8");
    const st2 = statSync(growRewritePath, { bigint: true });
    const tailer2 = new JsonlFileTailer(growRewritePath, {
      startFrom: "end",
      pollIntervalMs: 15,
      pinnedDev: st2.dev,
      pinnedIno: st2.ino,
      verifyPrefixContinuity: true,
    });
    const lines2: string[] = [];
    const errs2: Error[] = [];
    const stop2 = tailer2.start(
      (line) => lines2.push(line),
      (err) => errs2.push(err),
    );
    try {
      const fd = openSync(growRewritePath, "r+");
      try {
        writeSync(fd, lineB + JSON.stringify({ msg: "NEVER-EMIT-AFTER-REWRITE" }) + "\n", 0, "utf8");
      } finally {
        closeSync(fd);
      }
      await waitFor(() => errs2.length > 0);
      expect(errs2[0]).toBeInstanceOf(SourceLostError);
      expect(errs2[0]!.message).toContain("checkpoint digest mismatch");
      expect(lines2).toEqual([]);
    } finally {
      stop2();
    }

    // Case 3: In-place truncation fails closed with SourceLostError.
    const truncPath = join(root, "truncate.jsonl");
    writeFileSync(truncPath, lineA + lineA, "utf8");
    const st3 = statSync(truncPath, { bigint: true });
    const tailer3 = new JsonlFileTailer(truncPath, {
      startFrom: "end",
      pollIntervalMs: 15,
      pinnedDev: st3.dev,
      pinnedIno: st3.ino,
      verifyPrefixContinuity: true,
    });
    const errs3: Error[] = [];
    const stop3 = tailer3.start(() => {}, (err) => errs3.push(err));
    try {
      writeFileSync(truncPath, lineA.slice(0, 5), "utf8");
      await waitFor(() => errs3.length > 0);
      expect(errs3[0]).toBeInstanceOf(SourceLostError);
    } finally {
      stop3();
    }

    // Case 4: Atomic inode rotation fails closed with SourceLostError and emits nothing from replacement.
    const rotPath = join(root, "rotate.jsonl");
    writeFileSync(rotPath, lineA, "utf8");
    const st4 = statSync(rotPath, { bigint: true });
    const tailer4 = new JsonlFileTailer(rotPath, {
      startFrom: "end",
      pollIntervalMs: 15,
      pinnedDev: st4.dev,
      pinnedIno: st4.ino,
      verifyPrefixContinuity: true,
    });
    const lines4: string[] = [];
    const errs4: Error[] = [];
    const stop4 = tailer4.start(
      (line) => lines4.push(line),
      (err) => errs4.push(err),
    );
    try {
      const staging = join(root, "rotate-next.jsonl");
      writeFileSync(staging, lineA + JSON.stringify({ msg: "NEVER-EMIT-ROTATED" }) + "\n", "utf8");
      fs.renameSync(staging, rotPath);
      await waitFor(() => errs4.length > 0);
      expect(errs4[0]).toBeInstanceOf(SourceLostError);
      expect(lines4).toEqual([]);
    } finally {
      stop4();
    }
  });
});

describe("Astra PR #32 follow-up hardening regressions (round 5): readHistory failure retention, tailer restart race, and >8 MiB from_now recovery", () => {
  test("Finding 1: failed readHistory() refresh while transcript is absent retains prior handoff pin and invalidation across all four adapters", async () => {
    const root = createTempDir("peekfeed-r5-readhistory-fail-");
    const brainDir = join(root, "brain");
    mkdirSync(brainDir, { recursive: true });

    const cases = [
      {
        name: "generic",
        path: join(root, "generic.jsonl"),
        original:
          JSON.stringify({ id: "g1", ts: 1_700_000_000_000, kind: "message", role: "assistant", text: "orig-generic" }) + "\n",
        extra:
          JSON.stringify({ id: "g2", ts: 1_700_000_000_001, kind: "message", role: "assistant", text: "extra-generic" }) + "\n",
        replacement:
          JSON.stringify({ id: "g3", ts: 1_700_000_000_002, kind: "message", role: "assistant", text: "EVIL-GENERIC-REPLACEMENT" }) + "\n",
        future:
          JSON.stringify({ id: "g4", ts: 1_700_000_000_003, kind: "message", role: "assistant", text: "EVIL-GENERIC-FUTURE" }) + "\n",
        makeAdapter: () => new GenericJsonlAdapter({ pollIntervalMs: 15 }),
        makeDescriptor: (p: string) => GenericJsonlAdapter.descriptorForFile(p),
      },
      {
        name: "claude",
        path: join(root, "claude.jsonl"),
        original:
          JSON.stringify({ type: "assistant", timestamp: "2026-12-07T00:00:00.000Z", message: { content: [{ type: "text", text: "orig-claude" }] } }) + "\n",
        extra:
          JSON.stringify({ type: "assistant", timestamp: "2026-12-07T00:00:01.000Z", message: { content: [{ type: "text", text: "extra-claude" }] } }) + "\n",
        replacement:
          JSON.stringify({ type: "assistant", timestamp: "2026-12-07T00:00:02.000Z", message: { content: [{ type: "text", text: "EVIL-CLAUDE-REPLACEMENT" }] } }) + "\n",
        future:
          JSON.stringify({ type: "assistant", timestamp: "2026-12-07T00:00:03.000Z", message: { content: [{ type: "text", text: "EVIL-CLAUDE-FUTURE" }] } }) + "\n",
        makeAdapter: () => new ClaudeCodeAdapter({ pollIntervalMs: 15 }),
        makeDescriptor: (p: string) => ClaudeCodeAdapter.descriptorForFile(p),
      },
      {
        name: "codex",
        path: join(root, "codex.jsonl"),
        original:
          JSON.stringify({ timestamp: "2026-12-07T00:00:00.000Z", type: "event_msg", payload: { type: "agent_message", message: "orig-codex" } }) + "\n",
        extra:
          JSON.stringify({ timestamp: "2026-12-07T00:00:01.000Z", type: "event_msg", payload: { type: "agent_message", message: "extra-codex" } }) + "\n",
        replacement:
          JSON.stringify({ timestamp: "2026-12-07T00:00:02.000Z", type: "event_msg", payload: { type: "agent_message", message: "EVIL-CODEX-REPLACEMENT" } }) + "\n",
        future:
          JSON.stringify({ timestamp: "2026-12-07T00:00:03.000Z", type: "event_msg", payload: { type: "agent_message", message: "EVIL-CODEX-FUTURE" } }) + "\n",
        makeAdapter: () => new CodexCliAdapter({ pollIntervalMs: 15 }),
        makeDescriptor: (p: string) => CodexCliAdapter.descriptorForFile(p),
      },
      {
        name: "antigravity",
        path: join(brainDir, "conv-r5-refresh", ".system_generated", "logs", "transcript.jsonl"),
        original: JSON.stringify({ type: "USER_INPUT", content: "orig-antigravity" }) + "\n",
        extra: JSON.stringify({ type: "USER_INPUT", content: "extra-antigravity" }) + "\n",
        replacement: JSON.stringify({ type: "USER_INPUT", content: "EVIL-ANTIGRAVITY-REPLACEMENT" }) + "\n",
        future: JSON.stringify({ type: "USER_INPUT", content: "EVIL-ANTIGRAVITY-FUTURE" }) + "\n",
        makeAdapter: () => new AntigravityTranscriptAdapter({ brainDir, pollIntervalMs: 15 }),
        makeDescriptor: (p: string) => AntigravityTranscriptAdapter.descriptorForFile(p),
      },
    ];

    for (const item of cases) {
      mkdirSync(dirname(item.path), { recursive: true });

      // Subcase A: readHistory() pins identity -> watch() rejects replacement -> failed readHistory()
      // while absent MUST NOT clear the pin -> subsequent watch() still fails closed with SourceLostError.
      writeFileSync(item.path, item.original, "utf8");
      const adapterA = item.makeAdapter();
      const unpinnedA = item.makeDescriptor(item.path);
      expect(unpinnedA.pinnedDev).toBeUndefined();
      expect(unpinnedA.pinnedIno).toBeUndefined();
      expect(await adapterA.readHistory(unpinnedA)).toHaveLength(1);

      const staging = join(root, `${item.name}-r5-swap.jsonl`);
      writeFileSync(staging, item.replacement, "utf8");
      fs.renameSync(staging, item.path);

      const leakedA: RawAgentEvent[] = [];
      await expect(adapterA.watch(unpinnedA, (ev) => leakedA.push(ev))).rejects.toThrow(SourceLostError);

      // Transcript temporarily disappears while caller attempts readHistory() refresh.
      rmSync(item.path);
      await expect(adapterA.readHistory(unpinnedA)).rejects.toThrow();

      // Replacement reappears and gets future records: watch() MUST STILL fail closed!
      writeFileSync(item.path, item.replacement + item.future, "utf8");
      await expect(adapterA.watch(unpinnedA, (ev) => leakedA.push(ev))).rejects.toThrow(SourceLostError);
      expect(leakedA).toEqual([]);

      // Subcase B: watch() fails AFTER parser mutation (setting handoff.invalidated = true) ->
      // caller tries readHistory() refresh while transcript is temporarily absent (fails) ->
      // replacement appears -> watch() MUST STILL fail closed with invalidated SourceLostError!
      const pathB = join(dirname(item.path), `${item.name === "antigravity" ? "transcript.jsonl" : `${item.name}-b.jsonl`}`);
      writeFileSync(pathB, item.original, "utf8");
      const adapterB = item.makeAdapter();
      const unpinnedB = item.makeDescriptor(pathB);
      expect(await adapterB.readHistory(unpinnedB)).toHaveLength(1);

      // Append a line so watch()'s initial sync drain runs, tamper the file in-place before throwing from onEvent
      // so the retry checkpoint is invalidated.
      appendFileSync(pathB, item.extra, "utf8");
      await expect(
        adapterB.watch(unpinnedB, () => {
          const tamperFd = fs.openSync(pathB, "r+");
          try {
            fs.writeSync(tamperFd, Buffer.from("X"), 0, 1, 0);
          } finally {
            fs.closeSync(tamperFd);
          }
          throw new Error("synthetic consumer failure during initial drain");
        }),
      ).rejects.toThrow("synthetic consumer failure");

      // Confirm handoff is now invalidated.
      const leakedB: RawAgentEvent[] = [];
      await expect(adapterB.watch(unpinnedB, (ev) => leakedB.push(ev))).rejects.toThrow(SourceLostError);

      // Temporarily absent during readHistory() refresh -> fails without erasing invalidation!
      rmSync(pathB);
      await expect(adapterB.readHistory(unpinnedB)).rejects.toThrow();

      // Replacement appears -> watch() MUST STILL reject with SourceLostError and emit nothing.
      writeFileSync(pathB, item.replacement + item.future, "utf8");
      await expect(adapterB.watch(unpinnedB, (ev) => leakedB.push(ev))).rejects.toThrow(SourceLostError);
      expect(leakedB).toEqual([]);

      // Positive control: once a valid readHistory() SUCCEEDS, watch() replaces the handoff and streams live.
      expect(await adapterB.readHistory(unpinnedB)).toHaveLength(2);
      const liveEvents: RawAgentEvent[] = [];
      const stopB = await adapterB.watch(unpinnedB, (ev) => liveEvents.push(ev));
      try {
        appendFileSync(pathB, item.extra, "utf8");
        await waitFor(() => liveEvents.length === 1);
      } finally {
        await stopB();
      }
    }
  });

  test("Finding 2: restarting JsonlFileTailer during an in-flight async read isolates callbacks, closes the detached old fd, and preserves full continuity checks on the new fd", async () => {
    const root = createTempDir("peekfeed-r5-tailer-restart-");
    const filePath = join(root, "restart-race.jsonl");
    const line0 = JSON.stringify({ seq: 0, msg: "original-line-alpha" }) + "\n";
    const line0Tampered = JSON.stringify({ seq: 0, msg: "TAMPERED-line-alpha" }) + "\n";
    expect(Buffer.byteLength(line0)).toBe(Buffer.byteLength(line0Tampered));
    writeFileSync(filePath, line0, "utf8");
    const st = statSync(filePath, { bigint: true });

    const realOpenSync = fs.openSync;
    const realCloseSync = fs.closeSync;
    const realRead = fs.read;
    const openedFds: number[] = [];
    const closedFds: number[] = [];
    let pausedRead: (() => void) | undefined;
    let pauseNextAsyncRead = false;

    const openSpy = spyOn(fs, "openSync").mockImplementation((path, ...rest) => {
      const fd = realOpenSync(path, ...(rest as [fs.OpenMode, fs.Mode?]));
      if (String(path) === filePath) {
        openedFds.push(fd);
      }
      return fd;
    });
    const closeSpy = spyOn(fs, "closeSync").mockImplementation((fd) => {
      closedFds.push(fd);
      return realCloseSync(fd);
    });
    const readSpy = spyOn(fs, "read").mockImplementation(((...args: unknown[]) => {
      if (pauseNextAsyncRead && pausedRead === undefined) {
        pauseNextAsyncRead = false;
        pausedRead = () => {
          (realRead as (...a: unknown[]) => unknown)(...args);
        };
        return undefined;
      }
      return (realRead as (...a: unknown[]) => unknown)(...args);
    }) as typeof fs.read);

    let stop2: (() => void) | undefined;
    const tailer = new JsonlFileTailer(filePath, {
      startFrom: "end",
      pollIntervalMs: 15,
      pinnedDev: st.dev,
      pinnedIno: st.ino,
      verifyPrefixContinuity: true,
    });

    try {
      expect(openedFds).toHaveLength(1);
      const oldFd = openedFds[0]!;

      const oldLines: string[] = [];
      const oldErrors: Error[] = [];
      const stop1 = tailer.start(
        (line) => oldLines.push(line),
        (err) => oldErrors.push(err),
      );

      // Pause the in-flight async continuity read triggered by appending line1.
      pauseNextAsyncRead = true;
      const line1 = JSON.stringify({ seq: 1, msg: "during-run-1" }) + "\n";
      appendFileSync(filePath, line1, "utf8");
      await waitFor(() => pausedRead !== undefined);

      // Stop run 1 while its async read is STILL in flight, and immediately start run 2.
      stop1();
      // Old fd must stay open until its in-flight fs.read settles (prevents fd-reuse race).
      expect(closedFds).not.toContain(oldFd);

      const newLines: string[] = [];
      const newErrors: Error[] = [];
      stop2 = tailer.start(
        (line) => newLines.push(line),
        (err) => newErrors.push(err),
      );

      // Run 2 MUST open a fresh fd (never reuse the detached old fd!).
      expect(openedFds).toHaveLength(2);
      const newFd = openedFds[1]!;
      expect(newFd).not.toBe(oldFd);

      // Now let run 1's paused async read settle!
      pausedRead!();
      await waitFor(() => closedFds.includes(oldFd));
      await Bun.sleep(40);

      // (a) Old callback and error handler receive ZERO events/errors.
      expect(oldLines).toEqual([]);
      expect(oldErrors).toEqual([]);
      // (b) Detached old fd was closed cleanly once its in-flight read settled.
      expect(closedFds).toContain(oldFd);
      expect(closedFds).not.toContain(newFd);

      // (c) Run 2 streams new live lines normally to the new callback only.
      const line2 = JSON.stringify({ seq: 2, msg: "live-on-run-2" }) + "\n";
      appendFileSync(filePath, line2, "utf8");
      await waitFor(() => newLines.length === 1);
      expect(JSON.parse(newLines[0]!).msg).toBe("live-on-run-2");
      expect(oldLines).toEqual([]);

      // (d) Run 2 maintains FULL prefix continuity / rewrite detection on its fresh fd!
      const rwFd = realOpenSync(filePath, "r+");
      try {
        writeSync(rwFd, line0Tampered, 0, "utf8");
      } finally {
        realCloseSync(rwFd);
      }
      appendFileSync(filePath, JSON.stringify({ seq: 3, msg: "MUST-NOT-EMIT-AFTER-REWRITE" }) + "\n", "utf8");
      await waitFor(() => newErrors.length > 0);
      expect(newErrors[0]).toBeInstanceOf(SourceLostError);
      expect(newErrors[0]!.message).toContain("checkpoint digest mismatch");
      expect(newLines.join("\n")).not.toContain("MUST-NOT-EMIT-AFTER-REWRITE");
      expect(oldLines).toEqual([]);
      expect(oldErrors).toEqual([]);

      // Clean close of newFd as well.
      stop2();
      stop2 = undefined;
      await waitFor(() => closedFds.includes(newFd));
    } finally {
      stop2?.();
      tailer.stop();
      readSpy.mockRestore();
      openSpy.mockRestore();
      closeSpy.mockRestore();
    }
  });

  test("Finding 3: >8 MiB transcripts under default 8 MiB limit recover cleanly via from_now for non-Codex and reconcile Codex without synchronous multi-MB stalls", async () => {
    const root = createTempDir("peekfeed-r5-over8mb-fromnow-");
    const ws = join(root, "repo");
    const claudeDir = join(root, "claude-projects");
    const codexDir = join(root, "codex-sessions");
    const rolloutDir = join(codexDir, "2026", "12", "07");
    const consentHomeDir = join(root, "home");
    mkdirSync(join(ws, ".git"), { recursive: true, mode: 0o755 });
    mkdirSync(join(claudeDir, "proj"), { recursive: true });
    mkdirSync(rolloutDir, { recursive: true });
    mkdirSync(consentHomeDir, { recursive: true });

    // Generate a real >8.2 MiB newline-terminated Claude transcript quickly in memory.
    const claudeLargePath = join(claudeDir, "proj", "large-over-8mb.jsonl");
    const pad16k = "x".repeat(16 * 1024);
    const claudeRecordLine =
      JSON.stringify({
        type: "assistant",
        uuid: "hist-pad",
        cwd: ws,
        timestamp: "2026-12-07T00:00:00.000Z",
        message: { content: [{ type: "text", text: `PRE_SHARE_LARGE_HISTORY_${pad16k}` }] },
      }) + "\n";
    const claudeCopies = Math.ceil((DEFAULT_MAX_PREFIX_VERIFY_BYTES + 256 * 1024) / Buffer.byteLength(claudeRecordLine, "utf8"));
    writeFileSync(claudeLargePath, claudeRecordLine.repeat(claudeCopies), "utf8");
    const claudeSize = statSync(claudeLargePath).size;
    expect(claudeSize).toBeGreaterThan(DEFAULT_MAX_PREFIX_VERIFY_BYTES);

    // Generate a real >8.2 MiB Codex transcript AND a ~256 KiB Codex transcript (<=8 MiB).
    const codexLargePath = join(rolloutDir, "rollout-over-8mb.jsonl");
    const codexMeta =
      JSON.stringify({ timestamp: "2026-12-07T00:00:00.000Z", type: "session_meta", payload: { id: "codex-8mb", cwd: ws } }) + "\n";
    const codexPadLine =
      JSON.stringify({ timestamp: "2026-12-07T00:00:01.000Z", type: "event_msg", payload: { type: "agent_message", message: pad16k } }) + "\n";
    const codexCopies = Math.ceil((DEFAULT_MAX_PREFIX_VERIFY_BYTES + 256 * 1024) / Buffer.byteLength(codexPadLine, "utf8"));
    writeFileSync(codexLargePath, codexMeta + codexPadLine.repeat(codexCopies), "utf8");
    const codexLargeStat = statSync(codexLargePath, { bigint: true });
    expect(Number(codexLargeStat.size)).toBeGreaterThan(DEFAULT_MAX_PREFIX_VERIFY_BYTES);

    const codexMediumPath = join(rolloutDir, "rollout-medium-256k.jsonl");
    writeFileSync(codexMediumPath, codexMeta + codexPadLine.repeat(16), "utf8");
    const codexMediumStat = statSync(codexMediumPath, { bigint: true });
    expect(Number(codexMediumStat.size)).toBeGreaterThan(256 * 1024);
    expect(Number(codexMediumStat.size)).toBeLessThan(DEFAULT_MAX_PREFIX_VERIFY_BYTES);

    // Use ACTUAL default maxPreviewBytes (8 MiB — no override!).
    const launcher = new PeekfeedLauncherServer({
      workspaceDir: ws,
      port: 0,
      controlFilePath: join(root, "launcher.json"),
      renderHtml: renderLauncherPickerHtml,
      discoverOptions: {
        workspaceDir: ws,
        homeDir: consentHomeDir,
        claudeProjectsDir: claudeDir,
        codexSessionsDir: codexDir,
        genericDirs: [],
        includeDefaultAgentDirs: false,
      },
      consentStore: new DirectoryConsentStore({
        configDir: join(root, "config", "peekfeed"),
        homeDir: consentHomeDir,
      }),
    });

    try {
      const started = await launcher.start();
      const bs = await fetch(`${started.localUrl}/api/launcher/bootstrap`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Origin: started.localUrl,
          "Sec-Fetch-Site": "same-origin",
        },
        body: JSON.stringify({ bootstrap: started.bootstrapToken }),
      });
      expect(bs.status).toBe(200);
      const { sessionBearer } = (await bs.json()) as { sessionBearer: string };
      const getHeaders = { Authorization: `Bearer ${sessionBearer}`, "Sec-Fetch-Site": "same-origin" };
      const postHeaders = {
        ...getHeaders,
        "Content-Type": "application/json",
        Origin: started.localUrl,
      };

      const { sessions } = (await (
        await fetch(`${started.localUrl}/api/launcher/sessions`, { headers: getHeaders })
      ).json()) as {
        sessions: Array<{ pin: string; agent: string; title: string }>;
      };
      const claudeLarge = sessions.find((s) => s.agent === "claude" && s.title.includes("large-over-8mb"));
      const codexLarge = sessions.find((s) => s.agent === "codex" && s.title.includes("rollout-over-8mb"));
      const codexMedium = sessions.find((s) => s.agent === "codex" && s.title.includes("rollout-medium-256k"));
      expect(claudeLarge).toBeDefined();
      expect(codexLarge).toBeDefined();
      expect(codexMedium).toBeDefined();

      // 1. Claude >8.2 MiB: preview rejects with 413 preview_too_large advising from_now.
      const claudePreview = await fetch(`${started.localUrl}/api/launcher/preview`, {
        method: "POST",
        headers: postHeaders,
        body: JSON.stringify({ pin: claudeLarge!.pin, disclosure: "activity_plus_chat" }),
      });
      expect(claudePreview.status).toBe(413);
      const claudePreviewBody = (await claudePreview.json()) as { code: string; error: string };
      expect(claudePreviewBody.code).toBe("preview_too_large");
      expect(claudePreviewBody.error).toContain("from_now");

      // 2. Claude >8.2 MiB: following the advice to share from_now SUCCEEDS and streams new live events!
      const claudeStart = await fetch(`${started.localUrl}/api/launcher/start`, {
        method: "POST",
        headers: postHeaders,
        body: JSON.stringify({
          clientRequestId: randomUUID(),
          target: { kind: "discovered", pin: claudeLarge!.pin },
          level: "activity_plus_chat",
          admissionMode: "auto",
          ttl: "1h",
          online: false,
          shareAll: false,
        }),
      });
      expect(claudeStart.status).toBe(200);
      const claudeStartBody = (await claudeStart.json()) as { shareUrl: string; paused: boolean };
      expect(claudeStartBody.paused).toBe(false);

      const liveTs = new Date(Date.now() + 5_000).toISOString();
      const liveClaudeLine =
        JSON.stringify({
          type: "assistant",
          uuid: "live-over-8mb-1",
          cwd: ws,
          timestamp: liveTs,
          message: { content: [{ type: "text", text: "LIVE_OVER_8MB_CLAUDE_MESSAGE" }] },
        }) + "\n";
      appendFileSync(claudeLargePath, liveClaudeLine, "utf8");

      const knockRes = await fetch(`${claudeStartBody.shareUrl}/api/knock`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ guestName: "LargeFromNowGuest", agentName: "test-agent" }),
      });
      expect(knockRes.status).toBe(201);
      const { guestToken } = (await knockRes.json()) as { guestToken: string };

      let guestText = "";
      await waitFor(async () => {
        const res = await fetch(`${claudeStartBody.shareUrl}/api/stream/events`, {
          headers: { Authorization: `Bearer ${guestToken}` },
        });
        expect(res.status).toBe(200);
        guestText = JSON.stringify(await res.json());
        return guestText.includes("LIVE_OVER_8MB_CLAUDE_MESSAGE");
      });
      expect(guestText).toContain("LIVE_OVER_8MB_CLAUDE_MESSAGE");
      expect(guestText).not.toContain("PRE_SHARE_LARGE_HISTORY_");

      // 3. Anchor continuity still catches in-place rewrites of live-tailed bytes on the >8.2 MiB share.
      const tamperedLiveLine = liveClaudeLine.replace("LIVE_OVER_8MB_CLAUDE_MESSAGE", "TAMPERED_8MB_CLAUDE_MESSAGE!");
      expect(Buffer.byteLength(tamperedLiveLine)).toBe(Buffer.byteLength(liveClaudeLine));
      const rwFd = openSync(claudeLargePath, "r+");
      try {
        writeSync(rwFd, tamperedLiveLine, claudeSize, "utf8");
      } finally {
        closeSync(rwFd);
      }
      appendFileSync(
        claudeLargePath,
        JSON.stringify({
          type: "assistant",
          uuid: "live-over-8mb-2",
          cwd: ws,
          timestamp: new Date(Date.now() + 6_000).toISOString(),
          message: { content: [{ type: "text", text: "MUST_NOT_LEAK_AFTER_ANCHOR_REWRITE" }] },
        }) + "\n",
        "utf8",
      );
      await waitFor(async () => {
        const activeRes = await fetch(`${started.localUrl}/api/launcher/active`, { headers: getHeaders });
        const activeBody = (await activeRes.json()) as {
          active?: boolean;
          share?: { paused?: boolean; pauseReason?: string | null };
        };
        return activeBody.share?.paused === true && activeBody.share?.pauseReason === "source_lost";
      });
      const afterRewriteText = JSON.stringify(
        await (
          await fetch(`${claudeStartBody.shareUrl}/api/stream/events`, {
            headers: { Authorization: `Bearer ${guestToken}` },
          })
        ).json(),
      );
      expect(afterRewriteText).not.toContain("MUST_NOT_LEAK_AFTER_ANCHOR_REWRITE");

      // 4. Codex >8.2 MiB: preview does NOT give misleading from_now advice, and from_now fails
      //    closed immediately with 413 transcript_too_large and ZERO bytes read from the large file.
      let codexLargeSyncReadBytes = 0;
      let codexLargeAsyncReads = 0;
      const realReadSync = fs.readSync;
      const realRead = fs.read;
      const readSyncSpy = spyOn(fs, "readSync").mockImplementation((fd, buffer, offset, length, position) => {
        const n = realReadSync(fd, buffer, offset, length, position);
        try {
          const fSt = fs.fstatSync(fd, { bigint: true });
          if (fSt.dev === codexLargeStat.dev && fSt.ino === codexLargeStat.ino) {
            codexLargeSyncReadBytes += n;
          }
        } catch {
          // ignore
        }
        return n;
      });
      const readAsyncSpy = spyOn(fs, "read").mockImplementation(((...args: unknown[]) => {
        try {
          const fd = args[0] as number;
          const fSt = fs.fstatSync(fd, { bigint: true });
          if (fSt.dev === codexLargeStat.dev && fSt.ino === codexLargeStat.ino) {
            codexLargeAsyncReads += 1;
          }
        } catch {
          // ignore
        }
        return (realRead as (...a: unknown[]) => unknown)(...args);
      }) as typeof fs.read);

      try {
        const codexLargePreview = await fetch(`${started.localUrl}/api/launcher/preview`, {
          method: "POST",
          headers: postHeaders,
          body: JSON.stringify({ pin: codexLarge!.pin, disclosure: "activity_plus_chat" }),
        });
        expect(codexLargePreview.status).toBe(413);
        const codexLargePreviewBody = (await codexLargePreview.json()) as { code: string; error: string };
        expect(codexLargePreviewBody.code).toBe("preview_too_large");
        expect(codexLargePreviewBody.error).not.toContain("from_now");

        const codexLargeStart = await fetch(`${started.localUrl}/api/launcher/start`, {
          method: "POST",
          headers: postHeaders,
          body: JSON.stringify({
            clientRequestId: randomUUID(),
            target: { kind: "discovered", pin: codexLarge!.pin },
            level: "activity_plus_chat",
            admissionMode: "auto",
            ttl: "1h",
            online: false,
            shareAll: false,
          }),
        });
        expect(codexLargeStart.status).toBe(413);
        const codexLargeStartBody = (await codexLargeStart.json()) as { code: string; error: string };
        expect(codexLargeStartBody.code).toBe("transcript_too_large");
        expect(codexLargeStartBody.error).not.toContain("from_now");
        expect(codexLargeSyncReadBytes).toBe(0);
        expect(codexLargeAsyncReads).toBe(0);
      } finally {
        readSyncSpy.mockRestore();
        readAsyncSpy.mockRestore();
      }

      // 5. Codex ~256 KiB (<=8 MiB): from_now primes asynchronously via fs.read and streams live events cleanly.
      let codexMediumAsyncPrimingCalls = 0;
      const mediumReadAsyncSpy = spyOn(fs, "read").mockImplementation(((...args: unknown[]) => {
        try {
          const fd = args[0] as number;
          const fSt = fs.fstatSync(fd, { bigint: true });
          if (fSt.dev === codexMediumStat.dev && fSt.ino === codexMediumStat.ino) {
            codexMediumAsyncPrimingCalls += 1;
          }
        } catch {
          // ignore
        }
        return (realRead as (...a: unknown[]) => unknown)(...args);
      }) as typeof fs.read);
      try {
        const codexMedStart = await fetch(`${started.localUrl}/api/launcher/start`, {
          method: "POST",
          headers: postHeaders,
          body: JSON.stringify({
            clientRequestId: randomUUID(),
            target: { kind: "discovered", pin: codexMedium!.pin },
            level: "activity_plus_chat",
            admissionMode: "auto",
            ttl: "1h",
            online: false,
            shareAll: false,
          }),
        });
        expect(codexMedStart.status).toBe(200);
        const codexMedBody = (await codexMedStart.json()) as { shareUrl: string; paused: boolean };
        expect(codexMedBody.paused).toBe(false);
        expect(codexMediumAsyncPrimingCalls).toBeGreaterThanOrEqual(4);

        appendFileSync(
          codexMediumPath,
          JSON.stringify({
            timestamp: new Date(Date.now() + 5_000).toISOString(),
            type: "event_msg",
            payload: { type: "agent_message", message: "CODEX_ASYNC_PRIMED_LIVE_MSG" },
          }) + "\n",
          "utf8",
        );
        const medKnock = await fetch(`${codexMedBody.shareUrl}/api/knock`, {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ guestName: "CodexMediumGuest", agentName: "test-agent" }),
        });
        expect(medKnock.status).toBe(201);
        const { guestToken: medToken } = (await medKnock.json()) as { guestToken: string };
        await waitFor(async () => {
          const res = await fetch(`${codexMedBody.shareUrl}/api/stream/events`, {
            headers: { Authorization: `Bearer ${medToken}` },
          });
          expect(res.status).toBe(200);
          return JSON.stringify(await res.json()).includes("CODEX_ASYNC_PRIMED_LIVE_MSG");
        });
      } finally {
        mediumReadAsyncSpy.mockRestore();
      }
    } finally {
      await launcher.close();
    }
  });
});

describe("Astra PR #32 follow-up hardening regressions (round 6): healthy multi-MiB verification refill & Codex watch bounds", () => {
  test("Finding 1: healthy 4.5+ MiB append-only shares deliver 18+ consecutive appends across multiple verification intervals under default budgets and still reject in-place prefix rewrites", async () => {
    const root = createTempDir("peekfeed-r6-healthy-multimb-");
    const ws = join(root, "repo");
    mkdirSync(join(ws, ".git"), { recursive: true });

    // Create a ~4.5 MiB Codex transcript: 18 separately drained appends + startup pass totals ~85.5 MiB
    // of prefix verification I/O (well past the old 64 MiB non-replenishing lifetime cap) using
    // unmodified default JsonlFileTailer verification budgets.
    const rolloutPath = join(root, "rollout-4p5mb.jsonl");
    const metaLine =
      JSON.stringify({
        timestamp: "2026-12-07T00:00:00.000Z",
        type: "session_meta",
        payload: { id: "codex-4p5mb", cwd: ws },
      }) + "\n";
    const pad16k = "a".repeat(16 * 1024);
    const padLine =
      JSON.stringify({
        timestamp: "2026-12-07T00:00:01.000Z",
        type: "event_msg",
        payload: { type: "agent_message", message: `PREFIX_MARKER_ALPHA_${pad16k}` },
      }) + "\n";
    const targetSeedBytes = Math.floor(4.5 * 1024 * 1024);
    const padCopies = Math.ceil(targetSeedBytes / Buffer.byteLength(padLine, "utf8"));
    writeFileSync(rolloutPath, metaLine + padLine.repeat(padCopies), "utf8");
    const seedStat = statSync(rolloutPath, { bigint: true });
    expect(Number(seedStat.size)).toBeGreaterThan(4.5 * 1024 * 1024);
    expect(Number(seedStat.size)).toBeLessThan(DEFAULT_MAX_PREFIX_VERIFY_BYTES);

    const adapter = new CodexCliAdapter({ pollIntervalMs: 15 });
    const descriptor = {
      ...CodexCliAdapter.descriptorForFile(rolloutPath),
      pinnedDev: seedStat.dev,
      pinnedIno: seedStat.ino,
      workspaceRoot: ws,
    };

    const events: RawAgentEvent[] = [];
    const errors: Error[] = [];
    const stop = await adapter.watch(
      descriptor,
      (ev) => events.push(ev),
      (err) => errors.push(err),
    );

    try {
      const totalAppends = 18;
      for (let i = 1; i <= totalAppends; i += 1) {
        appendFileSync(
          rolloutPath,
          JSON.stringify({
            timestamp: new Date(Date.now() + i * 1000).toISOString(),
            type: "event_msg",
            payload: { type: "agent_message", message: `healthy-append-${i}` },
          }) + "\n",
          "utf8",
        );
        await waitFor(() => events.length === i, 4000);
        expect(errors).toEqual([]);
      }
      expect(events).toHaveLength(totalAppends);
      expect((events[totalAppends - 1] as Extract<RawAgentEvent, { kind: "message" }>).text).toBe(
        `healthy-append-${totalAppends}`,
      );

      // Now perform a genuine same-length in-place rewrite of the consumed prefix and append a new message.
      const tamperedPad = padLine.replace("PREFIX_MARKER_ALPHA_", "TAMPER_MARKER_ALPHA_");
      expect(Buffer.byteLength(tamperedPad, "utf8")).toBe(Buffer.byteLength(padLine, "utf8"));
      const rwFd = openSync(rolloutPath, "r+");
      try {
        writeSync(rwFd, tamperedPad, Buffer.byteLength(metaLine, "utf8"), "utf8");
      } finally {
        closeSync(rwFd);
      }
      appendFileSync(
        rolloutPath,
        JSON.stringify({
          timestamp: new Date(Date.now() + 60_000).toISOString(),
          type: "event_msg",
          payload: { type: "agent_message", message: "MUST-NOT-DELIVER-POST-REWRITE" },
        }) + "\n",
        "utf8",
      );
      await waitFor(() => errors.length > 0, 4000);
      expect(errors[0]).toBeInstanceOf(SourceLostError);
      expect(errors[0]!.message).toContain("checkpoint digest mismatch");
      expect(events.map((e) => JSON.stringify(e)).join("\n")).not.toContain(
        "MUST-NOT-DELIVER-POST-REWRITE",
      );
    } finally {
      await stop();
    }
  }, 15_000);

  test("Finding 2: CodexCliAdapter.watch rejects >8 MiB transcripts pre-scan with zero bytes read and bounds retained parser state under unmatched call floods", async () => {
    const root = createTempDir("peekfeed-r6-codex-watch-bounds-");
    const ws = join(root, "repo");
    mkdirSync(join(ws, ".git"), { recursive: true });

    // Part A: >8 MiB transcript fails closed via CodexCliAdapter.watch() BEFORE scanning/reading any bytes.
    const oversizedPath = join(root, "rollout-oversized.jsonl");
    const metaLine =
      JSON.stringify({
        timestamp: "2026-12-07T00:00:00.000Z",
        type: "session_meta",
        payload: { id: "codex-oversized", cwd: ws },
      }) + "\n";
    const padLine =
      JSON.stringify({
        timestamp: "2026-12-07T00:00:01.000Z",
        type: "event_msg",
        payload: { type: "agent_message", message: "p".repeat(16 * 1024) },
      }) + "\n";
    const copies = Math.ceil(
      (DEFAULT_MAX_PREFIX_VERIFY_BYTES + 128 * 1024) / Buffer.byteLength(padLine, "utf8"),
    );
    writeFileSync(oversizedPath, metaLine + padLine.repeat(copies), "utf8");
    const oversizedStat = statSync(oversizedPath, { bigint: true });
    expect(Number(oversizedStat.size)).toBeGreaterThan(DEFAULT_MAX_PREFIX_VERIFY_BYTES);

    let syncReadBytes = 0;
    let asyncReads = 0;
    const realReadSync = fs.readSync;
    const realRead = fs.read;
    const readSyncSpy = spyOn(fs, "readSync").mockImplementation((fd, buffer, offset, length, position) => {
      const n = realReadSync(fd, buffer, offset, length, position);
      try {
        const fSt = fs.fstatSync(fd, { bigint: true });
        if (fSt.dev === oversizedStat.dev && fSt.ino === oversizedStat.ino) {
          syncReadBytes += n;
        }
      } catch {
        // ignore
      }
      return n;
    });
    const readAsyncSpy = spyOn(fs, "read").mockImplementation(((...args: unknown[]) => {
      try {
        const fd = args[0] as number;
        const fSt = fs.fstatSync(fd, { bigint: true });
        if (fSt.dev === oversizedStat.dev && fSt.ino === oversizedStat.ino) {
          asyncReads += 1;
        }
      } catch {
        // ignore
      }
      return (realRead as (...a: unknown[]) => unknown)(...args);
    }) as typeof fs.read);

    try {
      const adapter = new CodexCliAdapter({ pollIntervalMs: 15 });
      const descriptor = {
        ...CodexCliAdapter.descriptorForFile(oversizedPath),
        pinnedDev: oversizedStat.dev,
        pinnedIno: oversizedStat.ino,
        workspaceRoot: ws,
      };
      const events: RawAgentEvent[] = [];
      await expect(adapter.watch(descriptor, (ev) => events.push(ev))).rejects.toThrow(HistoryLimitError);
      expect(syncReadBytes).toBe(0);
      expect(asyncReads).toBe(0);
      expect(events).toEqual([]);
    } finally {
      readSyncSpy.mockRestore();
      readAsyncSpy.mockRestore();
    }

    // Part B: Within-8-MiB transcript flooded with unmatched tool calls + subagents bounds retained
    // parser maps cleanly through CodexCliAdapter.watch() (evicting oldest abandoned entries while
    // keeping recent calls scrubbed and correlated).
    const floodPath = join(root, "rollout-unmatched-flood.jsonl");
    const unmatchedToolCount = MAX_PENDING_CALLS + 2_000;
    const unmatchedSubagentCount = MAX_PENDING_SUBAGENTS + 500;
    const floodLines: string[] = [metaLine.trimEnd()];
    for (let i = 0; i < unmatchedToolCount; i += 1) {
      floodLines.push(
        JSON.stringify({
          timestamp: "2026-12-07T00:00:01.000Z",
          type: "event_msg",
          payload: {
            type: "exec_command_begin",
            call_id: `flood-call-${i}`,
            command: i === unmatchedToolCount - 1 ? "echo SECRET_RECENT_CMD" : "echo c",
            workdir: ws,
          },
        }),
      );
    }
    for (let i = 0; i < unmatchedSubagentCount; i += 1) {
      floodLines.push(
        JSON.stringify({
          timestamp: "2026-12-07T00:00:02.000Z",
          type: "response_item",
          payload: {
            type: "function_call",
            call_id: `flood-sub-${i}`,
            name: "spawn_agent",
            arguments: JSON.stringify({
              title: i === unmatchedSubagentCount - 1 ? "SECRET_RECENT_SUBAGENT" : "s",
            }),
          },
        }),
      );
    }
    writeFileSync(floodPath, floodLines.join("\n") + "\n", "utf8");
    const floodStat = statSync(floodPath, { bigint: true });
    expect(Number(floodStat.size)).toBeLessThan(DEFAULT_MAX_PREFIX_VERIFY_BYTES);

    // Direct parser state-bound check on the exact same flood + 5,000 completed calls.
    const directParser = new CodexSessionParser();
    for (const line of floodLines) {
      directParser.parseLine(line);
    }
    for (let i = 0; i < MAX_TRACKED_CALL_IDS + 1_000; i += 1) {
      directParser.parseLine(
        JSON.stringify({
          type: "event_msg",
          payload: { type: "exec_command_begin", call_id: `done-${i}`, command: "echo ok", workdir: ws },
        }),
      );
      directParser.parseLine(
        JSON.stringify({
          type: "event_msg",
          payload: { type: "exec_command_end", call_id: `done-${i}`, stdout: "ok" },
        }),
      );
    }
    expect(directParser.retainedStateCounts.pendingCalls).toBeLessThanOrEqual(MAX_PENDING_CALLS);
    expect(directParser.retainedStateCounts.pendingSubagents).toBeLessThanOrEqual(MAX_PENDING_SUBAGENTS);
    expect(directParser.retainedStateCounts.startedCalls).toBeLessThanOrEqual(MAX_TRACKED_CALL_IDS);

    // End-to-end verification through CodexCliAdapter.watch():
    const watchAdapter = new CodexCliAdapter({ pollIntervalMs: 15 });
    const floodDescriptor = {
      ...CodexCliAdapter.descriptorForFile(floodPath),
      pinnedDev: floodStat.dev,
      pinnedIno: floodStat.ino,
      workspaceRoot: ws,
    };
    const floodEvents: RawAgentEvent[] = [];
    const floodErrors: Error[] = [];
    const stopFlood = await watchAdapter.watch(
      floodDescriptor,
      (ev) => floodEvents.push(ev),
      (err) => floodErrors.push(err),
    );
    try {
      appendFileSync(
        floodPath,
        [
          // Evicted oldest tool call & subagent -> must be dropped (not emitted!).
          JSON.stringify({
            timestamp: "2026-12-07T00:01:00.000Z",
            type: "event_msg",
            payload: { type: "exec_command_end", call_id: "flood-call-0", stdout: "EVICTED_CALL_OUTPUT" },
          }),
          JSON.stringify({
            timestamp: "2026-12-07T00:01:01.000Z",
            type: "response_item",
            payload: { type: "function_call_output", call_id: "flood-sub-0", output: "EVICTED_SUB_OUTPUT" },
          }),
          // Most recent retained pre-share tool call & subagent -> emitted with scrubbed pre-share metadata.
          JSON.stringify({
            timestamp: "2026-12-07T00:01:02.000Z",
            type: "event_msg",
            payload: {
              type: "exec_command_end",
              call_id: `flood-call-${unmatchedToolCount - 1}`,
              stdout: "RETAINED_CALL_OUTPUT",
            },
          }),
          JSON.stringify({
            timestamp: "2026-12-07T00:01:03.000Z",
            type: "response_item",
            payload: {
              type: "function_call_output",
              call_id: `flood-sub-${unmatchedSubagentCount - 1}`,
              output: "RETAINED_SUB_OUTPUT",
            },
          }),
          JSON.stringify({
            timestamp: "2026-12-07T00:01:04.000Z",
            type: "event_msg",
            payload: { type: "agent_message", message: "FLOOD_FLUSH_MARKER" },
          }),
        ].join("\n") + "\n",
        "utf8",
      );

      await waitFor(() =>
        floodEvents.some((ev) => ev.kind === "message" && ev.text === "FLOOD_FLUSH_MARKER"),
      );
      expect(floodErrors).toEqual([]);
      const publicFloodEvents = floodEvents.map((ev) => ({ ...ev, context: undefined }));
      const serialized = JSON.stringify(publicFloodEvents);
      expect(serialized).not.toContain("EVICTED_CALL_OUTPUT");
      expect(serialized).not.toContain("EVICTED_SUB_OUTPUT");
      expect(serialized).not.toContain("SECRET_RECENT_CMD");
      expect(serialized).not.toContain("SECRET_RECENT_SUBAGENT");
      expect(serialized).toContain("RETAINED_CALL_OUTPUT");
      expect(serialized).toContain("RETAINED_SUB_OUTPUT");
      const floodPipeline = new RedactionPipeline({ workspaceRoot: ws });
      const projectedFloodEvents = floodEvents
        .map((ev, idx) => floodPipeline.project(ev, idx + 1))
        .filter((res) => res.status === "emitted");
      expect(JSON.stringify(projectedFloodEvents)).not.toContain("SECRET_RECENT_CMD");
      expect(JSON.stringify(projectedFloodEvents)).not.toContain("extraCommands");
    } finally {
      await stopFlood();
    }
  });
});

describe("Astra PR #32 follow-up hardening regressions (round 6): mid-chunk same-inode rewrite verification", () => {
  test("JsonlFileTailer sync drain and async tailer both fail closed without emitting stale chunk bytes when a same-inode rewrite mutates the current chunk while keeping the preceding prefix intact", async () => {
    const root = createTempDir("peekfeed-tailer-midchunk-rewrite-");
    const prefixLine = JSON.stringify({ seq: 0, msg: "intact-prefix-record-alpha" }) + "\n";
    const staleChunkLine = JSON.stringify({ seq: 1, msg: "STALE-CHUNK-MUST-NEVER-EMIT-1" }) + "\n";
    const rewrittenChunkLine = JSON.stringify({ seq: 1, msg: "REWRITTEN-IN-PLACE-CHUNK-0001" }) + "\n";
    expect(Buffer.byteLength(staleChunkLine, "utf8")).toBe(Buffer.byteLength(rewrittenChunkLine, "utf8"));
    const prefixLen = Buffer.byteLength(prefixLine, "utf8");
    const prefixSha256 = createHash("sha256").update(prefixLine, "utf8").digest("hex");

    const realReadSync = fs.readSync;
    const overwriteInPlaceAndBumpMtime = (targetPath: string, writeOffset: number, content: string) => {
      const wfd = openSync(targetPath, "r+");
      try {
        writeSync(wfd, content, writeOffset, "utf8");
      } finally {
        closeSync(wfd);
      }
      const bumped = Math.floor(Date.now() / 1000) + 10;
      fs.utimesSync(targetPath, bumped, bumped);
    };

    // 1. Sync drain with non-empty intact prefix: in-place rewrite inside the current chunk during readSync.
    {
      const syncPath = join(root, "sync-midchunk-with-prefix.jsonl");
      writeFileSync(syncPath, prefixLine + staleChunkLine, "utf8");
      const st = statSync(syncPath, { bigint: true });
      const tailer = new JsonlFileTailer(syncPath, {
        pinnedDev: st.dev,
        pinnedIno: st.ino,
        startOffset: prefixLen,
        expectedPrefixSha256: prefixSha256,
        verifyPrefixContinuity: true,
        pollIntervalMs: 15,
      });

      let rewrote = false;
      const readSpy = spyOn(fs, "readSync").mockImplementation((fd, buffer, offset, length, position) => {
        const n = realReadSync(fd, buffer, offset, length, position);
        if (!rewrote && position === prefixLen) {
          const fdSt = fs.fstatSync(fd, { bigint: true });
          if (fdSt.ino === st.ino && fdSt.dev === st.dev) {
            rewrote = true;
            overwriteInPlaceAndBumpMtime(syncPath, prefixLen, rewrittenChunkLine);
          }
        }
        return n;
      });

      const emitted: string[] = [];
      let startErr: unknown;
      try {
        tailer.start((line) => emitted.push(line));
      } catch (err) {
        startErr = err;
      } finally {
        readSpy.mockRestore();
        tailer.stop();
      }
      expect(rewrote).toBe(true);
      expect(startErr).toBeInstanceOf(SourceLostError);
      expect((startErr as Error).message).toMatch(/checkpoint digest mismatch/i);
      expect(emitted).toEqual([]);
    }

    // 2. Sync drain with empty prefix (startFrom: "start", offset === 0): in-place rewrite during first chunk read.
    {
      const syncZeroPath = join(root, "sync-midchunk-zero-prefix.jsonl");
      writeFileSync(syncZeroPath, staleChunkLine, "utf8");
      const st = statSync(syncZeroPath, { bigint: true });
      const tailer = new JsonlFileTailer(syncZeroPath, {
        startFrom: "start",
        pinnedDev: st.dev,
        pinnedIno: st.ino,
        verifyPrefixContinuity: true,
        pollIntervalMs: 15,
      });

      let rewrote = false;
      const readSpy = spyOn(fs, "readSync").mockImplementation((fd, buffer, offset, length, position) => {
        const n = realReadSync(fd, buffer, offset, length, position);
        if (!rewrote && position === 0) {
          const fdSt = fs.fstatSync(fd, { bigint: true });
          if (fdSt.ino === st.ino && fdSt.dev === st.dev) {
            rewrote = true;
            overwriteInPlaceAndBumpMtime(syncZeroPath, 0, rewrittenChunkLine);
          }
        }
        return n;
      });

      const emitted: string[] = [];
      let startErr: unknown;
      try {
        tailer.start((line) => emitted.push(line));
      } catch (err) {
        startErr = err;
      } finally {
        readSpy.mockRestore();
        tailer.stop();
      }
      expect(rewrote).toBe(true);
      expect(startErr).toBeInstanceOf(SourceLostError);
      expect((startErr as Error).message).toMatch(/checkpoint digest mismatch/i);
      expect(emitted).toEqual([]);
    }

    // 3. Async tailer with non-empty intact prefix: in-place rewrite inside the appended chunk during readSync.
    {
      const asyncPath = join(root, "async-midchunk-with-prefix.jsonl");
      writeFileSync(asyncPath, prefixLine, "utf8");
      const st = statSync(asyncPath, { bigint: true });
      const tailer = new JsonlFileTailer(asyncPath, {
        startFrom: "end",
        pinnedDev: st.dev,
        pinnedIno: st.ino,
        verifyPrefixContinuity: true,
        pollIntervalMs: 15,
      });

      const emitted: string[] = [];
      const errors: Error[] = [];
      let rewrote = false;
      const readSpy = spyOn(fs, "readSync").mockImplementation((fd, buffer, offset, length, position) => {
        const n = realReadSync(fd, buffer, offset, length, position);
        if (!rewrote && position === prefixLen) {
          const fdSt = fs.fstatSync(fd, { bigint: true });
          if (fdSt.ino === st.ino && fdSt.dev === st.dev) {
            rewrote = true;
            overwriteInPlaceAndBumpMtime(asyncPath, prefixLen, rewrittenChunkLine);
          }
        }
        return n;
      });

      const stop = tailer.start(
        (line) => emitted.push(line),
        (err) => errors.push(err),
      );
      try {
        appendFileSync(asyncPath, staleChunkLine, "utf8");
        await waitFor(() => errors.length > 0);
        expect(rewrote).toBe(true);
        expect(errors[0]).toBeInstanceOf(SourceLostError);
        expect(errors[0]!.message).toMatch(/checkpoint digest mismatch/i);
        expect(emitted).toEqual([]);
      } finally {
        readSpy.mockRestore();
        stop();
      }
    }

    // 4. Async tailer with empty prefix (initially empty file): in-place rewrite inside first appended chunk.
    {
      const asyncZeroPath = join(root, "async-midchunk-zero-prefix.jsonl");
      writeFileSync(asyncZeroPath, "", "utf8");
      const st = statSync(asyncZeroPath, { bigint: true });
      const tailer = new JsonlFileTailer(asyncZeroPath, {
        startFrom: "start",
        pinnedDev: st.dev,
        pinnedIno: st.ino,
        verifyPrefixContinuity: true,
        pollIntervalMs: 15,
      });

      const emitted: string[] = [];
      const errors: Error[] = [];
      let rewrote = false;
      const readSpy = spyOn(fs, "readSync").mockImplementation((fd, buffer, offset, length, position) => {
        const n = realReadSync(fd, buffer, offset, length, position);
        if (!rewrote && position === 0) {
          const fdSt = fs.fstatSync(fd, { bigint: true });
          if (fdSt.ino === st.ino && fdSt.dev === st.dev) {
            rewrote = true;
            overwriteInPlaceAndBumpMtime(asyncZeroPath, 0, rewrittenChunkLine);
          }
        }
        return n;
      });

      const stop = tailer.start(
        (line) => emitted.push(line),
        (err) => errors.push(err),
      );
      try {
        appendFileSync(asyncZeroPath, staleChunkLine, "utf8");
        await waitFor(() => errors.length > 0);
        expect(rewrote).toBe(true);
        expect(errors[0]).toBeInstanceOf(SourceLostError);
        expect(errors[0]!.message).toMatch(/checkpoint digest mismatch/i);
        expect(emitted).toEqual([]);
      } finally {
        readSpy.mockRestore();
        stop();
      }
    }

    // 5. Positive control: legitimate concurrent append PAST the current chunk during readSync succeeds cleanly.
    {
      const appendOkPath = join(root, "async-midchunk-concurrent-append.jsonl");
      writeFileSync(appendOkPath, prefixLine, "utf8");
      const st = statSync(appendOkPath, { bigint: true });
      const firstAppend = JSON.stringify({ seq: 1, msg: "legit-chunk-one" }) + "\n";
      const secondAppend = JSON.stringify({ seq: 2, msg: "legit-concurrent-append-two" }) + "\n";
      const tailer = new JsonlFileTailer(appendOkPath, {
        startFrom: "end",
        pinnedDev: st.dev,
        pinnedIno: st.ino,
        verifyPrefixContinuity: true,
        pollIntervalMs: 15,
      });

      const emitted: string[] = [];
      const errors: Error[] = [];
      let appendedDuringRead = false;
      const readSpy = spyOn(fs, "readSync").mockImplementation((fd, buffer, offset, length, position) => {
        const n = realReadSync(fd, buffer, offset, length, position);
        if (!appendedDuringRead && position === prefixLen) {
          const fdSt = fs.fstatSync(fd, { bigint: true });
          if (fdSt.ino === st.ino && fdSt.dev === st.dev) {
            appendedDuringRead = true;
            appendFileSync(appendOkPath, secondAppend, "utf8");
          }
        }
        return n;
      });

      const stop = tailer.start(
        (line) => emitted.push(line),
        (err) => errors.push(err),
      );
      try {
        appendFileSync(appendOkPath, firstAppend, "utf8");
        await waitFor(() => emitted.length >= 2);
        expect(appendedDuringRead).toBe(true);
        expect(errors).toEqual([]);
        expect(emitted).toEqual([firstAppend.trim(), secondAppend.trim()]);
      } finally {
        readSpy.mockRestore();
        stop();
      }
    }
  });
});
