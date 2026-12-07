import { afterEach, describe, expect, spyOn, test } from "bun:test";
import * as fs from "node:fs";
import {
  appendFileSync,
  closeSync,
  lstatSync,
  mkdirSync,
  mkdtempSync,
  openSync,
  readFileSync,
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
import { CodexCliAdapter } from "../src/adapters/codex.ts";
import { DirectoryConsentStore } from "../src/adapters/consents.ts";
import { JsonlFileTailer, SourceLostError } from "../src/adapters/jsonl-tailer.ts";
import { runShare } from "../src/cli.ts";
import type { RawAgentEvent } from "../src/core/model.ts";
import { PeekfeedLauncherServer, readBoundedFromOpenFd } from "../src/server/launcher.ts";
import { renderLauncherPickerHtml } from "../src/web/picker-ui.ts";

const tempDirs: string[] = [];

function createTempDir(prefix: string): string {
  const dir = mkdtempSync(join(tmpdir(), prefix));
  tempDirs.push(dir);
  return dir;
}

async function waitFor(predicate: () => boolean, timeoutMs = 2500, intervalMs = 15): Promise<void> {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    if (predicate()) return;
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
    mkdirSync(join(wsA, ".git"), { recursive: true });
    mkdirSync(join(wsB, ".git"), { recursive: true });
    mkdirSync(hostMetaBaseDir, { recursive: true });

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
    mkdirSync(join(ws, ".git"), { recursive: true });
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
