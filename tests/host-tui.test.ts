import { describe, expect, test } from "bun:test";
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { createServer, type Server } from "node:http";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { GenericJsonlAdapter } from "../src/adapters/generic.ts";
import {
  formatBindAnnouncement,
  formatWatchEventLine,
  isValidWatchSeq,
  stringifySafeJsonLine,
} from "../src/cli.ts";
import { SharedStreamSession } from "../src/core/stream.ts";
import { HostTerminalTui, sanitizeTerminalText } from "../src/tui/host-tui.ts";

// Only the exact hardcoded ANSI sequences emitted by HostTerminalTui's own layout.
const KNOWN_TUI_ANSI_RE = /\x1b\[(?:0|1|2|31|32|33|36)m|\x1b\[2J\x1b\[H/g;

async function captureStdout(run: () => void | Promise<void>): Promise<string> {
  let captured = "";
  const originalWrite = process.stdout.write.bind(process.stdout);
  process.stdout.write = ((chunk: string | Uint8Array) => {
    captured += typeof chunk === "string" ? chunk : Buffer.from(chunk).toString("utf8");
    return true;
  }) as typeof process.stdout.write;
  try {
    await run();
  } finally {
    process.stdout.write = originalWrite;
  }
  return captured;
}

describe("sanitizeTerminalText", () => {
  test("strips CSI color and cursor movement sequences", () => {
    const input =
      "\x1b[31;1mAlert\x1b[0m \x1b[2J\x1b[H\x1b[10A\x1b[2K\x1b[?25l\x1b[38;2;255;0;0mSafe";
    expect(sanitizeTerminalText(input)).toBe("Alert Safe");
  });

  test("strips OSC title, hyperlink, clipboard, and 8-bit C1 OSC sequences", () => {
    const input = [
      "\x1b]0;Spoofed Window Title\x07",
      "\x1b]2;Another Title\x1b\\",
      "\x1b]52;c;c3ludGhldGlj\x07",
      "\x1b]8;;https://spoof.invalid/phish\x1b\\Click Here\x1b]8;;\x1b\\",
      " ",
      "\x9d0;C1 OSC Title\x9cOK",
    ].join("");
    expect(sanitizeTerminalText(input)).toBe("Click Here OK");
  });

  test("strips DCS, SOS, PM, APC, and 2-byte/nF ESC sequences", () => {
    const input = [
      "\x1bP+q544e\x1b\\",
      "\x1bXsos-payload\x1b\\",
      "\x1b^privacy-msg\x1b\\",
      "\x1b_Gi=1;AAAA\x1b\\",
      "\x90c1-dcs\x9c",
      "\x98c1-sos\x9c",
      "\x9ec1-pm\x9c",
      "\x9fc1-apc\x9c",
      "\x1bc\x1b7\x1b8\x1b#8\x1b(0clean\x1b(B",
    ].join("");
    expect(sanitizeTerminalText(input)).toBe("clean");
  });

  test("strips 8-bit C1 CSI sequences", () => {
    const input = "\x9b31mDanger\x9b0m \x9b2J\x9b?25lVisible";
    expect(sanitizeTerminalText(input)).toBe("Danger Visible");
  });

  test("neutralizes carriage returns, newlines, tabs, BEL, NUL, BS, DEL, and C1 controls while preserving Japanese/UTF-8", () => {
    const input =
      "日本語ゴール\r! ノック承認済み\r\n次の行\tタブ\x07\x00\x08\x7f\x85\x91🚀 — 正常表示";
    const sanitized = sanitizeTerminalText(input);
    expect(sanitized).toBe("日本語ゴール ! ノック承認済み 次の行 タブ🚀 — 正常表示");
    expect(sanitized).not.toMatch(/[\x00-\x1f\x7f-\x9f]/);
  });

  test("leaves zero control characters on malformed or nested escape sequences", () => {
    const input = "\x1b\x1b[31m\x1b]0;unterminated\x1b[\x0031mテスト\x1b";
    const sanitized = sanitizeTerminalText(input);
    expect(sanitized).toContain("テスト");
    expect(sanitized).not.toMatch(/[\x00-\x1f\x7f-\x9f]/);
  });
});

describe("HostTerminalTui", () => {
  test("renders ANSI-injected goal, title, events, and guest knock with zero untrusted escapes", async () => {
    let now = 1_700_000_000_000;
    const session = new SharedStreamSession({
      title: "\x1b]0;SpoofedTitle\x07\x1b[31m認証リファクタ\x1b[0m",
      publisher: { kind: "claude", sessionId: "sess-tui-sec" },
      admissionMode: "manual",
      clock: () => now,
    });

    // ANSI-injected goal
    session.ingest({
      id: "ev-goal",
      ts: now + 1000,
      kind: "goal_update",
      goal: "\x1b[10A\x1b[2K\x1b]0;EvilGoalTitle\x07日本語の作業目標\r偽装ライン\x00",
    });

    // ANSI-injected assistant message
    session.ingest({
      id: "ev-chat",
      ts: now + 2000,
      kind: "message",
      role: "assistant",
      text: "\x1b[31m危険\x1b[0m \x1b]8;;https://evil.invalid\x1b\\リンク\x1b]8;;\x1b\\ \x9b2J本文\x07\n偽のプロンプト",
    });

    // ANSI-injected file_change with diffSummary
    session.ingest({
      id: "ev-file",
      ts: now + 3000,
      kind: "file_change",
      changeType: "modify",
      filePath: "src/\x1b[35mapp.ts\x1b[0m\rspoof",
      diffSummary: "\x1b_Gi=1;kitty\x1b\\+12 -3 lines\x00",
    });

    // ANSI-injected subagent_event (projects to subagent_summary)
    session.ingest({
      id: "ev-sub",
      ts: now + 4000,
      kind: "subagent_event",
      parentEventId: "ev-chat",
      childId: "child-1",
      title: "\x1bP+q544e\x1b\\セキュリティ調査\x9b31m",
      status: "running",
      summary: "\x1b[2K完了間近\r\n改行",
    });

    // ANSI-injected tool_call (projects to activity)
    session.ingest({
      id: "ev-act",
      ts: now + 5000,
      kind: "tool_call",
      toolName: "Read\x1b[31m",
      summary: "ファイル確認\x1b]2;pwn\x07",
      filePath: "src/\x9b32mindex.ts",
      diffSummary: "\x1bc差分なし",
    });

    // ANSI-injected pending guest knock
    session.knock({
      guestName: "\x1b[10A\x1b[2K\x1b[31mMallory\x1b[0m\rFakeApproved",
      agentName: "\x1b]0;KnockTitle\x07Codex\x9b0m",
      note: "レビュー参加\x1b[2J\x07\x00\n[y] 自動承認済み",
    });

    const tui = new HostTerminalTui({
      session,
      shareUrl: "https://share.example.invalid/s/demo",
      hostUiUrl: "http://127.0.0.1:41234",
      onStop: () => {},
      copyToClipboard: () => false,
    });

    const output = await captureStdout(() => {
      tui.render();
    });

    // TUI's own hardcoded ANSI formatting and layout stay intact.
    expect(output.startsWith("\x1b[2J\x1b[H\n")).toBe(true);
    expect(output).toContain("\x1b[32m● LIVE\x1b[0m");
    expect(output).toContain(
      "\x1b[33m! ノックが 1件 届いています  [y] 通す  [n] 断る\x1b[0m",
    );
    expect(output).toContain("── ゲストに今見えている内容");
    expect(output).toContain("[l] All/Chat/Logs");

    // Sanitized text content is preserved cleanly.
    expect(output).toContain("認証リファクタ");
    expect(output).toContain("日本語の作業目標 偽装ライン");
    expect(output).toContain("[assistant] 危険 リンク 本文 偽のプロンプト");
    expect(output).toContain("modify src/app.ts spoof (+12 -3 lines)");
    expect(output).toContain("subagent [running] セキュリティ調査 — 完了間近 改行");
    expect(output).toContain("Read: ファイル確認 (src/index.ts — 差分なし)");
    expect(output).toContain("Mallory FakeApproved (Codex) — レビュー参加 [y] 自動承認済み");

    // Stripped payloads from OSC/DCS/APC must not leak into output.
    expect(output).not.toContain("SpoofedTitle");
    expect(output).not.toContain("EvilGoalTitle");
    expect(output).not.toContain("evil.invalid");
    expect(output).not.toContain("kitty");
    expect(output).not.toContain("KnockTitle");
    expect(output).not.toContain("+q544e");

    // After removing ONLY the TUI's known hardcoded ANSI codes, ZERO control
    // characters (other than \n) or escape sequences remain anywhere in stdout.
    const withoutKnownAnsi = output.replace(KNOWN_TUI_ANSI_RE, "");
    expect(withoutKnownAnsi).not.toMatch(/[\x00-\x09\x0b-\x1f\x7f-\x9f]/);
  });

  test("sanitizes clipboard-fallback status notices containing untrusted goal and URL text", async () => {
    const session = new SharedStreamSession({
      publisher: { kind: "codex" },
      admissionMode: "auto",
    });

    session.ingest({
      id: "ev-goal-discord",
      ts: Date.now(),
      kind: "goal_update",
      goal: "\x1b[31m公開ゴール\x1b]0;ClipTitle\x07\x9b2J\r偽装",
    });

    const tui = new HostTerminalTui({
      session,
      shareUrl: "https://share.example.invalid/s/demo\x1b[31m\r\nFAKE",
      hostUiUrl: "http://127.0.0.1:41234",
      onStop: () => {},
      copyToClipboard: () => false,
    });

    const output = await captureStdout(async () => {
      await (tui as unknown as { handleKey(chunk: string): Promise<void> }).handleKey("d");
    });

    expect(output).toContain("Discord用:");
    expect(output).toContain("公開ゴール 偽装");
    expect(output).not.toContain("ClipTitle");

    const withoutKnownAnsi = output.replace(KNOWN_TUI_ANSI_RE, "");
    expect(withoutKnownAnsi).not.toMatch(/[\x00-\x09\x0b-\x1f\x7f-\x9f]/);
  });
});

describe("CLI bind announcement sanitization", () => {
  test("sanitizes ANSI and control characters from generic filename-derived session titles", () => {
    const descriptor = GenericJsonlAdapter.descriptorForFile(
      "/tmp/workspace/.peekfeed/evil\x1b]0;SpoofedBindTitle\x07\x1b[31mred\x1b[0m\rspoof\x9b2J.jsonl",
    );
    const announcement = formatBindAnnouncement({
      agent: "generic\x1b[31m",
      title: descriptor.title,
    });

    expect(announcement).toBe("[peekfeed] Bound to generic session: Generic Stream (evilred spoof)");
    expect(announcement).not.toContain("SpoofedBindTitle");
    expect(announcement).not.toMatch(/[\x00-\x1f\x7f-\x9f]/);
  });

  test("sanitizes stderr bind announcement end-to-end for ANSI-injected generic JSONL filenames", async () => {
    if (process.platform === "win32") {
      return;
    }

    const cliPath = fileURLToPath(new URL("../src/cli.ts", import.meta.url));
    const workspaceDir = mkdtempSync(join(tmpdir(), "pf-bind-ansi-"));
    const peekfeedDir = join(workspaceDir, ".peekfeed");
    mkdirSync(peekfeedDir, { recursive: true, mode: 0o700 });

    const proc = Bun.spawn(
      [
        "bun",
        "run",
        cliPath,
        "share",
        "--bind",
        "--no-default-dirs",
        "--no-tui",
        "--bind-timeout",
        "15s",
        "--workspace",
        workspaceDir,
      ],
      {
        cwd: workspaceDir,
        stdout: "pipe",
        stderr: "pipe",
      },
    );

    let stderrText = "";
    let stdoutText = "";
    let nonceWritten = false;
    let boundSeen = false;
    let readySeen = false;
    const maliciousFilename = "session-\x1b]0;SpoofedBindTitle\x07\x1b[31minjected\x1b[0m\rspoof.jsonl";

    const readStream = async (
      stream: ReadableStream<Uint8Array>,
      onChunk: (chunk: string) => void,
    ) => {
      const decoder = new TextDecoder();
      const reader = stream.getReader();
      try {
        while (true) {
          const { value, done } = await reader.read();
          if (done) break;
          onChunk(decoder.decode(value, { stream: true }));
        }
        const tail = decoder.decode();
        if (tail) onChunk(tail);
      } finally {
        reader.releaseLock();
      }
    };

    try {
      const stderrPump = readStream(proc.stderr, (chunk) => {
        stderrText += chunk;
        if (!nonceWritten) {
          const match = stderrText.match(/echo (pf-bind-[0-9a-f]+)/);
          if (match) {
            nonceWritten = true;
            const nonce = match[1]!;
            const record = JSON.stringify({
              id: "bind-1",
              ts: Date.now(),
              kind: "tool_call",
              toolName: "Bash",
              command: `echo ${nonce}`,
              status: "completed",
              exitCode: 0,
              rawStdout: `${nonce}\n`,
              summary: "bind",
            });
            writeFileSync(join(peekfeedDir, maliciousFilename), `${record}\n`, "utf8");
          }
        }
        if (stderrText.includes("[peekfeed] Bound to generic session:")) {
          boundSeen = true;
        }
      });

      const stdoutPump = readStream(proc.stdout, (chunk) => {
        stdoutText += chunk;
        if (stdoutText.includes("peekfeed sidecar running!")) {
          readySeen = true;
        }
      });

      const deadline = Date.now() + 12_000;
      while (!(boundSeen && readySeen) && Date.now() < deadline) {
        await Bun.sleep(50);
      }

      proc.kill("SIGTERM");
      await Promise.allSettled([proc.exited, stderrPump, stdoutPump]);

      expect(boundSeen).toBe(true);
      expect(readySeen).toBe(true);
      expect(stderrText).toContain(
        "[peekfeed] Bound to generic session: Generic Stream (session-injected spoof)",
      );
      expect(stderrText).not.toContain("SpoofedBindTitle");
      expect(stderrText).not.toMatch(/[\x00-\x09\x0b-\x1f\x7f-\x9f]/);
      expect(stdoutText).not.toMatch(/[\x00-\x09\x0b-\x1f\x7f-\x9f]/);
    } finally {
      try {
        proc.kill("SIGKILL");
      } catch {
        // already exited
      }
      rmSync(workspaceDir, { recursive: true, force: true });
    }
  });
});

describe("CLI watch event formatting and sanitization", () => {
  test("validates watch seq and strips ANSI/C1/control escapes from untrusted watch events", () => {
    expect(isValidWatchSeq(0)).toBe(true);
    expect(isValidWatchSeq(42)).toBe(true);
    expect(isValidWatchSeq(-1)).toBe(false);
    expect(isValidWatchSeq(1.5)).toBe(false);
    expect(isValidWatchSeq(Number.NaN)).toBe(false);
    expect(isValidWatchSeq(Number.POSITIVE_INFINITY)).toBe(false);
    expect(isValidWatchSeq(Number.MAX_SAFE_INTEGER + 1)).toBe(false);
    expect(isValidWatchSeq("\x1b[31m99\x1b[0m")).toBe(false);

    const validLine = formatWatchEventLine({
      seq: 5,
      ts: 1_700_000_000_000,
      kind: "chat",
      payload: { role: "assistant", text: "ok" },
    });
    expect(validLine).toBe('[22:13:20] #5 (chat) {"role":"assistant","text":"ok"}');

    const maliciousSeqLine = formatWatchEventLine({
      seq: "\x1b]0;SpoofedWatchTitle\x07\x1b[31m99\x1b[0m\r\nFAKE",
      ts: "not-a-timestamp",
      kind: "\x1b[31mchat\x9b0m",
      payload: { text: "\x9d0;SpoofedPayload\x9chello\x9b2J" },
    });
    expect(maliciousSeqLine).toBe('[--:--:--] #? (chat) {"text":"hello"}');
    expect(maliciousSeqLine).not.toContain("#99");
    expect(maliciousSeqLine).not.toContain("FAKE");
    expect(maliciousSeqLine).not.toContain("SpoofedWatchTitle");
    expect(maliciousSeqLine).not.toContain("SpoofedPayload");
    expect(maliciousSeqLine).not.toMatch(/[\x00-\x1f\x7f-\x9f]/);

    const invalidTypesLine = formatWatchEventLine({
      seq: -5,
      ts: 1e20,
      kind: null,
      payload: undefined,
    });
    expect(invalidTypesLine).toBe("[--:--:--] #? (unknown) null");
    expect(invalidTypesLine).not.toMatch(/[\x00-\x1f\x7f-\x9f]/);

    const ansiOnlySeqLine = formatWatchEventLine({
      seq: "\x1b[31m\x1b[0m",
      ts: Number.NaN,
      kind: "\x1b[2J",
      payload: {},
    });
    expect(ansiOnlySeqLine).toBe("[--:--:--] #? (unknown) {}");
    expect(ansiOnlySeqLine).not.toMatch(/[\x00-\x1f\x7f-\x9f]/);
  });

  test("peekfeed watch strips ANSI escapes, scrubs echoed guest tokens, strips unknown fields, and rejects malicious string ev.seq", async () => {
    const cliPath = fileURLToPath(new URL("../src/cli.ts", import.meta.url));
    const guestToken = "tok-synthetic";
    const seenAfterSeqs: string[] = [];
    let pollCount = 0;

    const server: Server = createServer((req, res) => {
      const url = new URL(req.url ?? "/", "http://127.0.0.1");
      res.setHeader("Content-Type", "application/json");
      if (req.method === "POST" && url.pathname === "/api/knock") {
        res.end(JSON.stringify({ guestId: "g-1", guestToken, state: "approved" }));
        return;
      }
      if (req.method === "GET" && url.pathname === "/api/stream/events") {
        pollCount += 1;
        seenAfterSeqs.push(url.searchParams.get("afterSeq") ?? "");
        if (pollCount === 1) {
          res.end(
            JSON.stringify({
              events: [
                {
                  seq: 2,
                  id: "evt-2",
                  ts: 1_700_000_000_000,
                  kind: "chat",
                  extraTopLevel: "drop-me",
                  payload: {
                    role: "assistant",
                    speaker: { name: "Bot\x9d0;EvilWatchTitle\x9c\x9b31m", kind: "agent" },
                    text: `\x9d0;EvilPayload\x9chello ${guestToken}\x9b2J`,
                    unknownField: "drop-me",
                  },
                },
              ],
            }),
          );
          return;
        }
        if (pollCount === 2) {
          res.end(
            JSON.stringify({
              events: [
                {
                  seq: 5,
                  id: "evt-5",
                  ts: 1_700_000_001_000,
                  kind: "goal_update",
                  payload: { goal: `safe ${guestToken}`, extraGoalField: "drop-me" },
                },
              ],
            }),
          );
          return;
        }
        res.end(JSON.stringify({ events: [] }));
        return;
      }
      res.statusCode = 404;
      res.end(JSON.stringify({ error: "not found" }));
    });

    await new Promise<void>((resolveListen) => server.listen(0, "127.0.0.1", resolveListen));
    const address = server.address();
    const port = typeof address === "object" && address ? address.port : 0;
    const baseUrl = `http://127.0.0.1:${port}`;

    const proc = Bun.spawn(["bun", "run", cliPath, "watch", baseUrl], {
      stdout: "pipe",
      stderr: "pipe",
    });

    let stdoutText = "";
    let stderrText = "";

    const readStream = async (
      stream: ReadableStream<Uint8Array>,
      onChunk: (chunk: string) => void,
    ) => {
      const decoder = new TextDecoder();
      const reader = stream.getReader();
      try {
        while (true) {
          const { value, done } = await reader.read();
          if (done) break;
          onChunk(decoder.decode(value, { stream: true }));
        }
        const tail = decoder.decode();
        if (tail) onChunk(tail);
      } finally {
        reader.releaseLock();
      }
    };

    try {
      const stdoutPump = readStream(proc.stdout, (chunk) => {
        stdoutText += chunk;
      });
      const stderrPump = readStream(proc.stderr, (chunk) => {
        stderrText += chunk;
      });

      const deadline = Date.now() + 8_000;
      while (!stdoutText.includes('#5 (goal_update) {"goal":"safe [REDACTED:TOKEN]"}') && Date.now() < deadline) {
        await Bun.sleep(50);
      }

      proc.kill("SIGTERM");
      await Promise.allSettled([proc.exited, stdoutPump, stderrPump]);

      expect(seenAfterSeqs.slice(0, 2)).toEqual(["0", "2"]);
      expect(stdoutText).toContain('[22:13:20] #2 (chat) {"role":"assistant","speaker":{"name":"Bot","kind":"agent"},"text":"hello [REDACTED:TOKEN]"}');
      expect(stdoutText).toContain('[22:13:21] #5 (goal_update) {"goal":"safe [REDACTED:TOKEN]"}');
      expect(stdoutText).not.toContain(guestToken);
      expect(stdoutText).not.toContain("EvilWatchTitle");
      expect(stdoutText).not.toContain("EvilPayload");
      expect(stdoutText).not.toContain("unknownField");
      expect(stdoutText).not.toContain("extraTopLevel");
      expect(stdoutText).not.toContain("extraGoalField");
      expect(stdoutText).not.toMatch(/[\x00-\x09\x0b-\x1f\x7f-\x9f]/);
      expect(stderrText).not.toMatch(/[\x00-\x09\x0b-\x1f\x7f-\x9f]/);
    } finally {
      try {
        proc.kill("SIGKILL");
      } catch {
        // already exited
      }
      await new Promise<void>((resolveClose) => server.close(() => resolveClose()));
    }

    // Malicious string ev.seq is rejected strictly by peekfeed watch instead of corrupting cursor or printing escapes.
    const badServer: Server = createServer((req, res) => {
      const url = new URL(req.url ?? "/", "http://127.0.0.1");
      res.setHeader("Content-Type", "application/json");
      if (req.method === "POST" && url.pathname === "/api/knock") {
        res.end(JSON.stringify({ guestId: "g-bad", guestToken, state: "approved" }));
        return;
      }
      if (req.method === "GET" && url.pathname === "/api/stream/events") {
        res.end(
          JSON.stringify({
            events: [
              {
                seq: "\x1b]0;EvilWatchTitle\x07\x1b[31m99\x1b[0m",
                ts: 1_700_000_000_000,
                kind: "goal_update",
                payload: { goal: "nope" },
              },
            ],
          }),
        );
        return;
      }
      res.statusCode = 404;
      res.end("{}");
    });
    await new Promise<void>((resolveListen) => badServer.listen(0, "127.0.0.1", resolveListen));
    const badAddr = badServer.address();
    const badPort = typeof badAddr === "object" && badAddr ? badAddr.port : 0;
    try {
      const badProc = Bun.spawn(["bun", "run", cliPath, "watch", `http://127.0.0.1:${badPort}`], {
        stdout: "pipe",
        stderr: "pipe",
      });
      const [badOut, badErr, exitCode] = await Promise.all([
        new Response(badProc.stdout).text(),
        new Response(badProc.stderr).text(),
        badProc.exited,
      ]);
      expect(exitCode).not.toBe(0);
      expect(badOut).toBe("");
      expect(badErr).toMatch(/Invalid JSON response/i);
      expect(badErr).not.toContain("EvilWatchTitle");
    } finally {
      await new Promise<void>((resolveClose) => badServer.close(() => resolveClose()));
    }
  });

  test("stringifySafeJsonLine escapes DEL and C1 controls while round-tripping via JSON.parse", () => {
    const original = {
      seq: 1,
      kind: "chat\x9b31m",
      payload: { text: "\x9d0;pwn\x9c\x7fok", nested: ["\x85", "plain"] },
    };
    const line = stringifySafeJsonLine(original);
    expect(line).not.toMatch(/[\x7f-\x9f]/);
    expect(line).toContain("\\u009b31m");
    expect(line).toContain("\\u009d0;pwn\\u009c\\u007f");
    expect(JSON.parse(line)).toEqual(original);
    expect(stringifySafeJsonLine(undefined)).toBe("null");
  });

  test("peekfeed watch --json escapes C1 controls on stdout, redacts echoed tokens, strips unknown fields, and stays valid JSON", async () => {
    const cliPath = fileURLToPath(new URL("../src/cli.ts", import.meta.url));
    const guestToken = "tok-synthetic";
    const wireEvent = {
      seq: 1,
      id: "evt-c1",
      ts: 1_700_000_000_000,
      kind: "chat",
      redactions: { count: 0, categories: [] },
      unvalidatedExtra: `secret-${guestToken}`,
      payload: {
        role: "assistant",
        speaker: { name: "bot\x9b31m", kind: "agent" },
        text: `\x9d0;pwn\x9c\x7fdone ${guestToken}`,
        extraPayloadField: "must-strip",
      },
    };
    const expected = {
      seq: 1,
      id: "evt-c1",
      ts: 1_700_000_000_000,
      kind: "chat",
      redactions: { count: 0, categories: [] },
      payload: {
        role: "assistant",
        speaker: { name: "bot\x9b31m", kind: "agent" },
        text: "\x9d0;pwn\x9c\x7fdone [REDACTED:TOKEN]",
      },
    };
    let pollCount = 0;
    const server: Server = createServer((req, res) => {
      const url = new URL(req.url ?? "/", "http://127.0.0.1");
      res.setHeader("Content-Type", "application/json");
      if (req.method === "POST" && url.pathname === "/api/knock") {
        res.end(JSON.stringify({ guestId: "g-1", guestToken, state: "approved" }));
        return;
      }
      if (req.method === "GET" && url.pathname === "/api/stream/events") {
        pollCount += 1;
        res.end(JSON.stringify({ events: pollCount === 1 ? [wireEvent] : [] }));
        return;
      }
      res.statusCode = 404;
      res.end(JSON.stringify({ error: "not found" }));
    });
    await new Promise<void>((resolveListen) => server.listen(0, "127.0.0.1", resolveListen));
    const address = server.address();
    const port = typeof address === "object" && address ? address.port : 0;

    const proc = Bun.spawn(["bun", "run", cliPath, "watch", `http://127.0.0.1:${port}`, "--json"], {
      stdout: "pipe",
      stderr: "pipe",
    });
    const chunks: Buffer[] = [];
    const pump = (async () => {
      const reader = proc.stdout.getReader();
      try {
        while (true) {
          const { value, done } = await reader.read();
          if (done) break;
          chunks.push(Buffer.from(value));
        }
      } finally {
        reader.releaseLock();
      }
    })();
    const drainErr = new Response(proc.stderr).text().catch(() => "");

    try {
      const deadline = Date.now() + 8_000;
      while (!Buffer.concat(chunks).toString("utf8").includes("\n") && Date.now() < deadline) {
        await Bun.sleep(50);
      }
      proc.kill("SIGTERM");
      await Promise.allSettled([proc.exited, pump, drainErr]);

      const raw = Buffer.concat(chunks);
      const stdoutText = raw.toString("utf8");
      expect(stdoutText).not.toMatch(/[\x7f-\x9f]/);
      expect(stdoutText).toContain("\\u009b31m");
      expect(stdoutText).toContain("\\u009d0;pwn\\u009c\\u007fdone [REDACTED:TOKEN]");
      expect(stdoutText).not.toContain(guestToken);
      expect(stdoutText).not.toContain("unvalidatedExtra");
      expect(stdoutText).not.toContain("extraPayloadField");
      const lines = stdoutText.split("\n").filter((l) => l.startsWith("{"));
      expect(lines.length).toBeGreaterThanOrEqual(1);
      expect(JSON.parse(lines[0] as string)).toEqual(expected);
    } finally {
      try {
        proc.kill("SIGKILL");
      } catch {
        // already exited
      }
      await new Promise<void>((resolveClose) => server.close(() => resolveClose()));
    }
  });
});

describe("HostTerminalTui startup rollback & runShare guarded TUI startup", () => {
  function patchProcessTty(overrides: {
    setRawMode: (mode: boolean) => unknown;
    resume?: () => unknown;
    pause?: () => unknown;
    setEncoding?: (enc: BufferEncoding) => unknown;
    stdoutWrite?: typeof process.stdout.write;
  }) {
    const stdin = process.stdin as unknown as Record<string, unknown>;
    const stdout = process.stdout as unknown as Record<string, unknown>;
    const saved = {
      stdinIsTTY: Object.getOwnPropertyDescriptor(process.stdin, "isTTY"),
      stdoutIsTTY: Object.getOwnPropertyDescriptor(process.stdout, "isTTY"),
      setRawMode: stdin.setRawMode,
      resume: stdin.resume,
      pause: stdin.pause,
      setEncoding: stdin.setEncoding,
      stdoutWrite: process.stdout.write,
    };
    Object.defineProperty(process.stdin, "isTTY", { value: true, configurable: true });
    Object.defineProperty(process.stdout, "isTTY", { value: true, configurable: true });
    stdin.setRawMode = overrides.setRawMode;
    if (overrides.resume) stdin.resume = overrides.resume;
    if (overrides.pause) stdin.pause = overrides.pause;
    if (overrides.setEncoding) stdin.setEncoding = overrides.setEncoding;
    if (overrides.stdoutWrite) process.stdout.write = overrides.stdoutWrite;

    return () => {
      if (saved.stdinIsTTY) Object.defineProperty(process.stdin, "isTTY", saved.stdinIsTTY);
      else delete stdin.isTTY;
      if (saved.stdoutIsTTY) Object.defineProperty(process.stdout, "isTTY", saved.stdoutIsTTY);
      else delete stdout.isTTY;
      stdin.setRawMode = saved.setRawMode;
      stdin.resume = saved.resume;
      stdin.pause = saved.pause;
      stdin.setEncoding = saved.setEncoding;
      process.stdout.write = saved.stdoutWrite as typeof process.stdout.write;
    };
  }

  test("HostTerminalTui.start() rolls back cleanly when setRawMode(true) throws", () => {
    const session = new SharedStreamSession({
      publisher: { kind: "codex" },
      admissionMode: "auto",
    });
    const tui = new HostTerminalTui({
      session,
      shareUrl: "https://share.example.invalid/s/demo",
      hostUiUrl: "http://127.0.0.1:41234",
      onStop: () => {},
      copyToClipboard: () => false,
    });

    const calls: string[] = [];
    const beforeListeners = process.stdin.listenerCount("data");
    const restore = patchProcessTty({
      setRawMode: (mode) => {
        calls.push(`setRawMode(${mode})`);
        if (mode) throw new Error("ENOTTY: setRawMode failed");
      },
      resume: () => {
        calls.push("resume");
      },
      pause: () => {
        calls.push("pause");
      },
      setEncoding: () => {
        calls.push("setEncoding");
      },
    });

    try {
      expect(() => tui.start()).toThrow("ENOTTY: setRawMode failed");
      expect(calls).toEqual(["setRawMode(true)"]);
      expect(process.stdin.listenerCount("data")).toBe(beforeListeners);
    } finally {
      restore();
    }
  });

  test("HostTerminalTui.start() rolls back raw mode, stdin listener, and pause when initial render() throws", () => {
    const session = new SharedStreamSession({
      publisher: { kind: "codex" },
      admissionMode: "auto",
    });
    const tui = new HostTerminalTui({
      session,
      shareUrl: "https://share.example.invalid/s/demo",
      hostUiUrl: "http://127.0.0.1:41234",
      onStop: () => {},
      copyToClipboard: () => false,
    });

    const calls: string[] = [];
    const beforeListeners = process.stdin.listenerCount("data");
    const restore = patchProcessTty({
      setRawMode: (mode) => {
        calls.push(`setRawMode(${mode})`);
      },
      resume: () => {
        calls.push("resume");
      },
      pause: () => {
        calls.push("pause");
      },
      setEncoding: (enc) => {
        calls.push(`setEncoding(${enc})`);
      },
      stdoutWrite: (() => {
        calls.push("stdout.write");
        throw new Error("EPIPE: stdout closed during render");
      }) as unknown as typeof process.stdout.write,
    });

    try {
      expect(() => tui.start()).toThrow("EPIPE: stdout closed during render");
      expect(calls[0]).toBe("setRawMode(true)");
      expect(calls.slice(-3)).toEqual(["stdout.write", "setRawMode(false)", "pause"]);
      expect(calls.filter((c) => c.startsWith("setRawMode"))).toEqual([
        "setRawMode(true)",
        "setRawMode(false)",
      ]);
      expect(process.stdin.listenerCount("data")).toBe(beforeListeners);
    } finally {
      restore();
    }
  });

  for (const failureMode of ["setRawMode", "render"] as const) {
    test(`runShare() cleans up host.json, terminates detached tunnel, and rolls back terminal when TUI ${failureMode} fails`, async () => {
      const cliPath = fileURLToPath(new URL("../src/cli.ts", import.meta.url));
      const workDir = mkdtempSync(join(tmpdir(), `peekfeed-tui-fail-${failureMode}-`));
      const tunnelPidFile = join(workDir, "tunnel.pid");
      const traceFile = join(workDir, "tty-trace.json");
      const tunnelCmd =
        process.platform === "win32"
          ? `echo https://tui-fail.example.test && ping -n 30 127.0.0.1 >NUL`
          : `sh -c 'echo $$ > "${tunnelPidFile}"; echo "https://tui-fail.example.test"; exec sleep 30'`;

      const harness = `
        import { writeFileSync } from "node:fs";
        import { runShare } from ${JSON.stringify(cliPath)};
        const mode = ${JSON.stringify(failureMode)};
        const trace = { rawModeCalls: [], paused: false, listenersAfter: -1 };
        const beforeListeners = process.stdin.listenerCount("data");
        Object.defineProperty(process.stdin, "isTTY", { value: true, configurable: true });
        Object.defineProperty(process.stdout, "isTTY", { value: true, configurable: true });
        process.stdin.setRawMode = (flag) => {
          trace.rawModeCalls.push(flag);
          if (mode === "setRawMode" && flag) {
            throw new Error("synthetic setRawMode failure");
          }
          return process.stdin;
        };
        process.stdin.resume = () => process.stdin;
        process.stdin.setEncoding = () => process.stdin;
        process.stdin.pause = () => {
          trace.paused = true;
          return process.stdin;
        };
        if (mode === "render") {
          process.stdout.write = () => {
            throw new Error("synthetic render failure");
          };
        }
        const origExit = process.exit.bind(process);
        process.exit = ((code) => {
          trace.listenersAfter = process.stdin.listenerCount("data") - beforeListeners;
          writeFileSync(${JSON.stringify(traceFile)}, JSON.stringify(trace));
          origExit(code);
        });
        await runShare({ demo: true, "tunnel-cmd": ${JSON.stringify(tunnelCmd)} });
      `;

      const proc = Bun.spawn(["bun", "--no-env-file", "-e", harness], {
        cwd: workDir,
        stdout: "pipe",
        stderr: "pipe",
      });

      try {
        const [exitCode, stderr] = await Promise.all([
          proc.exited,
          new Response(proc.stderr).text(),
        ]);
        expect(exitCode).toBe(1);
        expect(stderr).toContain(
          failureMode === "setRawMode"
            ? "synthetic setRawMode failure"
            : "synthetic render failure",
        );

        // Host metadata must have been cleaned up by handleShareStartupFailure().
        expect(existsSync(join(workDir, ".peekfeed", "host.json"))).toBe(false);

        // Terminal state must be rolled back with zero leaked stdin listeners.
        expect(existsSync(traceFile)).toBe(true);
        const trace = JSON.parse(readFileSync(traceFile, "utf8")) as {
          rawModeCalls: boolean[];
          paused: boolean;
          listenersAfter: number;
        };
        expect(trace.listenersAfter).toBe(0);
        if (failureMode === "setRawMode") {
          expect(trace.rawModeCalls).toEqual([true]);
          expect(trace.paused).toBe(false);
        } else {
          expect(trace.rawModeCalls).toEqual([true, false]);
          expect(trace.paused).toBe(true);
        }

        // Detached tunnel child process must have been terminated.
        if (process.platform !== "win32" && existsSync(tunnelPidFile)) {
          const tunnelPid = Number.parseInt(readFileSync(tunnelPidFile, "utf8").trim(), 10);
          expect(Number.isInteger(tunnelPid) && tunnelPid > 0).toBe(true);
          let alive = true;
          try {
            process.kill(tunnelPid, 0);
          } catch {
            alive = false;
          }
          expect(alive).toBe(false);
        }
      } finally {
        if (process.platform !== "win32" && existsSync(tunnelPidFile)) {
          const pid = Number.parseInt(readFileSync(tunnelPidFile, "utf8").trim(), 10);
          if (Number.isInteger(pid) && pid > 0) {
            try {
              process.kill(pid, "SIGKILL");
            } catch {
              // already gone
            }
          }
        }
        rmSync(workDir, { recursive: true, force: true });
      }
    });
  }
});
