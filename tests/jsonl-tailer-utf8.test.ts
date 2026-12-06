import { describe, expect, test } from "bun:test";
import { appendFileSync, mkdtempSync, rmSync, truncateSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { JsonlFileTailer } from "../src/adapters/jsonl-tailer.ts";

async function sleep(ms: number): Promise<void> {
  await new Promise((resolve) => setTimeout(resolve, ms));
}

async function waitFor(
  predicate: () => boolean,
  timeoutMs = 2000,
  stepMs = 15,
): Promise<void> {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    if (predicate()) {
      return;
    }
    await sleep(stepMs);
  }
  throw new Error(`Timed out after ${timeoutMs}ms waiting for condition`);
}

describe("JsonlFileTailer UTF-8 raw Buffer line splitting", () => {
  test("preserves 3-byte Japanese characters and 4-byte emoji split mid-character across incremental writes", async () => {
    const tempDir = mkdtempSync(join(tmpdir(), "peekfeed-jsonl-utf8-split-"));
    const filePath = join(tempDir, "session.jsonl");
    writeFileSync(filePath, "");

    const received: string[] = [];
    const errors: Error[] = [];
    const tailer = new JsonlFileTailer(filePath, {
      startFrom: "start",
      pollIntervalMs: 20,
    });
    const stop = tailer.start(
      (line) => received.push(line),
      (err) => errors.push(err),
    );

    try {
      // Case 1: Split inside a 3-byte Japanese character ("語" = E8 AA 9E) across two writes
      const payload1 = { id: "cjk-split", text: "日本語テスト🚀🎉ライブ共有" };
      const expectedLine1 = JSON.stringify(payload1);
      const bytes1 = Buffer.from(`${expectedLine1}\n`, "utf8");
      const jpCharBytes = Buffer.from("語", "utf8");
      expect(jpCharBytes.length).toBe(3);

      const jpOffset = bytes1.indexOf(jpCharBytes);
      expect(jpOffset).toBeGreaterThan(0);
      const splitInsideJp = jpOffset + 1; // 1 byte of 3-byte char in chunk 1, 2 bytes in chunk 2

      appendFileSync(filePath, bytes1.subarray(0, splitInsideJp));
      // Wait for multiple poll cycles so the tailer drains the incomplete UTF-8 fragment
      await sleep(75);
      expect(received).toHaveLength(0);

      appendFileSync(filePath, bytes1.subarray(splitInsideJp));
      await waitFor(() => received.length === 1);

      expect(received[0]).toBe(expectedLine1);
      expect(received[0]).not.toContain("\uFFFD");
      expect(JSON.parse(received[0]!)).toEqual(payload1);

      // Case 2: Split inside a 4-byte emoji ("🚀" = F0 9F 9A 80) across three writes
      const payload2 = { id: "emoji-split", text: "進捗確認🚀✨完了🙌" };
      const expectedLine2 = JSON.stringify(payload2);
      const bytes2 = Buffer.from(`${expectedLine2}\n`, "utf8");
      const emojiBytes = Buffer.from("🚀", "utf8");
      expect(emojiBytes.length).toBe(4);

      const emojiOffset = bytes2.indexOf(emojiBytes);
      expect(emojiOffset).toBeGreaterThan(0);
      const split1 = emojiOffset + 1; // F0
      const split2 = emojiOffset + 3; // 9F 9A

      appendFileSync(filePath, bytes2.subarray(0, split1));
      await sleep(75);
      expect(received).toHaveLength(1);

      appendFileSync(filePath, bytes2.subarray(split1, split2));
      await sleep(75);
      expect(received).toHaveLength(1);

      appendFileSync(filePath, bytes2.subarray(split2));
      await waitFor(() => received.length === 2);

      expect(received[1]).toBe(expectedLine2);
      expect(received[1]).not.toContain("\uFFFD");
      expect(JSON.parse(received[1]!)).toEqual(payload2);
      expect(errors).toHaveLength(0);
    } finally {
      stop();
      rmSync(tempDir, { recursive: true, force: true });
    }
  });

  test("handles CRLF line endings including split across CR/LF and multi-byte UTF-8", async () => {
    const tempDir = mkdtempSync(join(tmpdir(), "peekfeed-jsonl-utf8-crlf-"));
    const filePath = join(tempDir, "crlf.jsonl");
    writeFileSync(filePath, "");

    const received: string[] = [];
    const errors: Error[] = [];
    const tailer = new JsonlFileTailer(filePath, {
      startFrom: "start",
      pollIntervalMs: 20,
    });
    const stop = tailer.start(
      (line) => received.push(line),
      (err) => errors.push(err),
    );

    try {
      const line1 = JSON.stringify({ id: "crlf-1", text: "改行コード検証🧪" });
      const line2 = JSON.stringify({ id: "crlf-2", text: "二行目も安全に読める🔥" });
      const line3 = JSON.stringify({ id: "crlf-split", text: "分割されたCRLF🎯" });

      // Two CRLF lines in one write
      appendFileSync(filePath, Buffer.from(`${line1}\r\n${line2}\r\n`, "utf8"));
      await waitFor(() => received.length === 2);
      expect(received[0]).toBe(line1);
      expect(received[1]).toBe(line2);
      expect(received[0]).not.toContain("\r");
      expect(received[1]).not.toContain("\r");

      // Split right between \r (0x0d) and \n (0x0a)
      appendFileSync(filePath, Buffer.from(`${line3}\r`, "utf8"));
      await sleep(75);
      expect(received).toHaveLength(2);

      appendFileSync(filePath, Buffer.from("\n", "utf8"));
      await waitFor(() => received.length === 3);
      expect(received[2]).toBe(line3);
      expect(received[2]).not.toContain("\r");
      expect(received[2]).not.toContain("\uFFFD");
      expect(errors).toHaveLength(0);
    } finally {
      stop();
      rmSync(tempDir, { recursive: true, force: true });
    }
  });

  test("handles normal multi-line bursts followed by a trailing partial multi-byte line", async () => {
    const tempDir = mkdtempSync(join(tmpdir(), "peekfeed-jsonl-utf8-burst-"));
    const filePath = join(tempDir, "burst.jsonl");
    writeFileSync(filePath, "");

    const received: string[] = [];
    const errors: Error[] = [];
    const tailer = new JsonlFileTailer(filePath, {
      startFrom: "start",
      pollIntervalMs: 20,
    });
    const stop = tailer.start(
      (line) => received.push(line),
      (err) => errors.push(err),
    );

    try {
      const burstLines = [
        JSON.stringify({ seq: 1, msg: "ASCII line one" }),
        JSON.stringify({ seq: 2, msg: "日本語バーストメッセージ🇯🇵" }),
        JSON.stringify({ seq: 3, msg: "Emoji burst 🚀🔥🎉✨" }),
      ];
      const trailingLine = JSON.stringify({ seq: 4, msg: "末尾の絵文字分割テスト🐙日本語" });
      const trailingBytes = Buffer.from(`${trailingLine}\n`, "utf8");
      const octopusOffset = trailingBytes.indexOf(Buffer.from("🐙", "utf8"));
      expect(octopusOffset).toBeGreaterThan(0);
      const splitIdx = octopusOffset + 2; // Split right in middle of 4-byte octopus emoji

      // Single write containing 3 complete lines + blank line + first half of line 4
      const burstBuffer = Buffer.concat([
        Buffer.from(`${burstLines[0]}\n\n${burstLines[1]}\r\n${burstLines[2]}\n`, "utf8"),
        trailingBytes.subarray(0, splitIdx),
      ]);
      appendFileSync(filePath, burstBuffer);

      await waitFor(() => received.length === 3);
      expect(received).toEqual(burstLines);

      // Ensure partial line 4 is not emitted early
      await sleep(75);
      expect(received).toHaveLength(3);

      // Finish line 4
      appendFileSync(filePath, trailingBytes.subarray(splitIdx));
      await waitFor(() => received.length === 4);

      expect(received[3]).toBe(trailingLine);
      expect(received[3]).not.toContain("\uFFFD");
      expect(JSON.parse(received[3]!)).toEqual({ seq: 4, msg: "末尾の絵文字分割テスト🐙日本語" });
      expect(errors).toHaveLength(0);
    } finally {
      stop();
      rmSync(tempDir, { recursive: true, force: true });
    }
  });

  test("resets buffered partial UTF-8 bytes cleanly on shrink when failOnShrink is false", async () => {
    const tempDir = mkdtempSync(join(tmpdir(), "peekfeed-jsonl-utf8-shrink-"));
    const filePath = join(tempDir, "shrink.jsonl");
    writeFileSync(filePath, "");

    const received: string[] = [];
    const errors: Error[] = [];
    const tailer = new JsonlFileTailer(filePath, {
      startFrom: "start",
      pollIntervalMs: 20,
      failOnShrink: false,
    });
    const stop = tailer.start(
      (line) => received.push(line),
      (err) => errors.push(err),
    );

    try {
      // Write a long incomplete line ending mid-3-byte Japanese character (no newline)
      const longPartial = Buffer.from(
        '{"id":"stale-partial-that-should-be-discarded-on-truncate","text":"日本語テスト',
        "utf8",
      );
      // Drop the last byte of the final 3-byte char ("ト") so remainder ends mid-character
      appendFileSync(filePath, longPartial.subarray(0, longPartial.length - 1));
      await sleep(75);
      expect(received).toHaveLength(0);

      // Truncate in-place (same inode) and write a shorter complete UTF-8 line
      const freshLine = JSON.stringify({ id: "fresh", text: "再開🚀" });
      expect(Buffer.byteLength(`${freshLine}\n`, "utf8")).toBeLessThan(longPartial.length - 1);
      truncateSync(filePath, 0);
      appendFileSync(filePath, Buffer.from(`${freshLine}\n`, "utf8"));

      await waitFor(() => received.length === 1);
      expect(received[0]).toBe(freshLine);
      expect(received[0]).not.toContain("\uFFFD");
      expect(errors).toHaveLength(0);
    } finally {
      stop();
      rmSync(tempDir, { recursive: true, force: true });
    }
  });
});
