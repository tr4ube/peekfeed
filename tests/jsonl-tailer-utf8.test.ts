import { describe, expect, spyOn, test } from "bun:test";
import {
  appendFileSync,
  closeSync,
  fstatSync,
  lstatSync,
  mkdirSync,
  mkdtempSync,
  openSync,
  readSync,
  rmSync,
  truncateSync,
  writeFileSync,
  writeSync,
  type BigIntStats,
} from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { JsonlFileTailer, JsonlLineTooLongError, SourceLostError } from "../src/adapters/jsonl-tailer.ts";

interface LineCollector {
  readonly lines: string[];
  readonly onLine: (line: string) => void;
  waitForCount: (count: number, timeoutMs?: number) => Promise<void>;
}

function createLineCollector(): LineCollector {
  const lines: string[] = [];
  const waiters: Array<{
    count: number;
    resolve: () => void;
    reject: (err: Error) => void;
    timer: ReturnType<typeof setTimeout>;
  }> = [];

  const onLine = (line: string) => {
    lines.push(line);
    for (let i = waiters.length - 1; i >= 0; i -= 1) {
      const waiter = waiters[i]!;
      if (lines.length >= waiter.count) {
        clearTimeout(waiter.timer);
        waiters.splice(i, 1);
        waiter.resolve();
      }
    }
  };

  const waitForCount = (count: number, timeoutMs = 2000): Promise<void> => {
    if (lines.length >= count) {
      return Promise.resolve();
    }
    return new Promise<void>((resolve, reject) => {
      const timer = setTimeout(() => {
        const idx = waiters.findIndex((w) => w.timer === timer);
        if (idx !== -1) {
          waiters.splice(idx, 1);
        }
        reject(new Error(`Timed out after ${timeoutMs}ms waiting for ${count} lines (got ${lines.length})`));
      }, timeoutMs);
      waiters.push({ count, resolve, reject, timer });
    });
  };

  return { lines, onLine, waitForCount };
}

async function waitForOffset(
  tailer: JsonlFileTailer,
  expectedOffset: number,
  timeoutMs = 2000,
): Promise<void> {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    if (tailer.byteOffset >= expectedOffset) {
      return;
    }
    await new Promise((resolve) => setTimeout(resolve, 1));
  }
  throw new Error(
    `Timed out after ${timeoutMs}ms waiting for byteOffset >= ${expectedOffset} (got ${tailer.byteOffset})`,
  );
}

describe("JsonlFileTailer UTF-8 raw Buffer line splitting", () => {
  test("preserves 3-byte Japanese characters and 4-byte emoji split mid-character across incremental writes", async () => {
    const tempDir = mkdtempSync(join(tmpdir(), "peekfeed-jsonl-utf8-split-"));
    const filePath = join(tempDir, "session.jsonl");
    writeFileSync(filePath, "");

    const collector = createLineCollector();
    const errors: Error[] = [];
    const tailer = new JsonlFileTailer(filePath, {
      startFrom: "start",
      pollIntervalMs: 10,
    });
    const stop = tailer.start(collector.onLine, (err) => errors.push(err));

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
      await waitForOffset(tailer, splitInsideJp);
      expect(collector.lines).toHaveLength(0);
      expect(tailer.pendingByteLength).toBe(splitInsideJp);

      appendFileSync(filePath, bytes1.subarray(splitInsideJp));
      await collector.waitForCount(1);

      expect(collector.lines[0]).toBe(expectedLine1);
      expect(collector.lines[0]).not.toContain("\uFFFD");
      expect(JSON.parse(collector.lines[0]!)).toEqual(payload1);
      expect(tailer.pendingByteLength).toBe(0);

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
      await waitForOffset(tailer, bytes1.length + split1);
      expect(collector.lines).toHaveLength(1);
      expect(tailer.pendingByteLength).toBe(split1);

      appendFileSync(filePath, bytes2.subarray(split1, split2));
      await waitForOffset(tailer, bytes1.length + split2);
      expect(collector.lines).toHaveLength(1);
      expect(tailer.pendingByteLength).toBe(split2);

      appendFileSync(filePath, bytes2.subarray(split2));
      await collector.waitForCount(2);

      expect(collector.lines[1]).toBe(expectedLine2);
      expect(collector.lines[1]).not.toContain("\uFFFD");
      expect(JSON.parse(collector.lines[1]!)).toEqual(payload2);
      expect(tailer.pendingByteLength).toBe(0);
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

    const collector = createLineCollector();
    const errors: Error[] = [];
    const tailer = new JsonlFileTailer(filePath, {
      startFrom: "start",
      pollIntervalMs: 10,
    });
    const stop = tailer.start(collector.onLine, (err) => errors.push(err));

    try {
      const line1 = JSON.stringify({ id: "crlf-1", text: "改行コード検証🧪" });
      const line2 = JSON.stringify({ id: "crlf-2", text: "二行目も安全に読める🔥" });
      const line3 = JSON.stringify({ id: "crlf-split", text: "分割されたCRLF🎯" });

      // Two CRLF lines in one write
      const initialChunk = Buffer.from(`${line1}\r\n${line2}\r\n`, "utf8");
      appendFileSync(filePath, initialChunk);
      await collector.waitForCount(2);
      expect(collector.lines[0]).toBe(line1);
      expect(collector.lines[1]).toBe(line2);
      expect(collector.lines[0]).not.toContain("\r");
      expect(collector.lines[1]).not.toContain("\r");

      // Split right between \r (0x0d) and \n (0x0a)
      const line3WithCr = Buffer.from(`${line3}\r`, "utf8");
      appendFileSync(filePath, line3WithCr);
      await waitForOffset(tailer, initialChunk.length + line3WithCr.length);
      expect(collector.lines).toHaveLength(2);
      expect(tailer.pendingByteLength).toBe(line3WithCr.length);

      appendFileSync(filePath, Buffer.from("\n", "utf8"));
      await collector.waitForCount(3);
      expect(collector.lines[2]).toBe(line3);
      expect(collector.lines[2]).not.toContain("\r");
      expect(collector.lines[2]).not.toContain("\uFFFD");
      expect(tailer.pendingByteLength).toBe(0);

      // Multi-chunk partial line ending in \r followed by standalone \n
      const line4 = JSON.stringify({ id: "crlf-multi-chunk", text: "複数チャンクCRLF🎉" });
      const line4Bytes = Buffer.from(`${line4}\r`, "utf8");
      const mid = Math.floor(line4Bytes.length / 2);
      const baseOffset = initialChunk.length + line3WithCr.length + 1;
      appendFileSync(filePath, line4Bytes.subarray(0, mid));
      await waitForOffset(tailer, baseOffset + mid);
      appendFileSync(filePath, line4Bytes.subarray(mid));
      await waitForOffset(tailer, baseOffset + line4Bytes.length);
      expect(collector.lines).toHaveLength(3);

      appendFileSync(filePath, Buffer.from("\n", "utf8"));
      await collector.waitForCount(4);
      expect(collector.lines[3]).toBe(line4);
      expect(collector.lines[3]).not.toContain("\r");
      expect(collector.lines[3]).not.toContain("\uFFFD");
      expect(tailer.pendingByteLength).toBe(0);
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

    const collector = createLineCollector();
    const errors: Error[] = [];
    const tailer = new JsonlFileTailer(filePath, {
      startFrom: "start",
      pollIntervalMs: 10,
    });
    const stop = tailer.start(collector.onLine, (err) => errors.push(err));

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

      await collector.waitForCount(3);
      await waitForOffset(tailer, burstBuffer.length);
      expect(collector.lines).toEqual(burstLines);
      expect(tailer.pendingByteLength).toBe(splitIdx);

      // Finish line 4
      appendFileSync(filePath, trailingBytes.subarray(splitIdx));
      await collector.waitForCount(4);

      expect(collector.lines[3]).toBe(trailingLine);
      expect(collector.lines[3]).not.toContain("\uFFFD");
      expect(JSON.parse(collector.lines[3]!)).toEqual({ seq: 4, msg: "末尾の絵文字分割テスト🐙日本語" });
      expect(tailer.pendingByteLength).toBe(0);
      expect(errors).toHaveLength(0);
    } finally {
      stop();
      rmSync(tempDir, { recursive: true, force: true });
    }
  });

  test("reassembles a long fragmented multi-byte UTF-8 record across many small chunks with a single concat and clears pending chunks on stop", async () => {
    const tempDir = mkdtempSync(join(tmpdir(), "peekfeed-jsonl-utf8-long-frag-"));
    const filePath = join(tempDir, "long-fragmented.jsonl");
    writeFileSync(filePath, "");

    const collector = createLineCollector();
    const errors: Error[] = [];
    const tailer = new JsonlFileTailer(filePath, {
      startFrom: "start",
      pollIntervalMs: 5,
    });
    const stop = tailer.start(collector.onLine, (err) => errors.push(err));
    const concatSpy = spyOn(Buffer, "concat");

    try {
      // ~36 KB record packed with 3-byte Japanese characters and 4-byte emojis
      const payload = {
        id: "long-fragmented-utf8",
        text: "日本語ログ出力🚀✨進捗テスト🐙🎉".repeat(750),
      };
      const expectedLine = JSON.stringify(payload);
      const fullBytes = Buffer.from(`${expectedLine}\n`, "utf8");
      expect(fullBytes.length).toBeGreaterThan(30_000);

      // Prime chunk size (137 bytes) splits repeatedly inside 3-byte and 4-byte UTF-8 sequences
      const chunkSize = 137;
      const chunks: Buffer[] = [];
      for (let pos = 0; pos < fullBytes.length; pos += chunkSize) {
        chunks.push(fullBytes.subarray(pos, Math.min(pos + chunkSize, fullBytes.length)));
      }
      expect(chunks.length).toBeGreaterThan(200);

      let written = 0;
      // Deliver every chunk except the final newline-bearing chunk one drain at a time
      for (let i = 0; i < chunks.length - 1; i += 1) {
        const chunk = chunks[i]!;
        appendFileSync(filePath, chunk);
        written += chunk.length;
        await waitForOffset(tailer, written);
      }

      // No newline has arrived yet: zero emissions and zero Buffer.concat calls
      expect(collector.lines).toHaveLength(0);
      expect(tailer.pendingByteLength).toBe(written);
      expect(concatSpy).toHaveBeenCalledTimes(0);

      // Deliver the final chunk containing the newline -> exactly one Buffer.concat call
      const finalChunk = chunks[chunks.length - 1]!;
      appendFileSync(filePath, finalChunk);
      await collector.waitForCount(1);

      expect(concatSpy).toHaveBeenCalledTimes(1);
      expect(tailer.pendingByteLength).toBe(0);
      expect(collector.lines[0]).toBe(expectedLine);
      expect(collector.lines[0]).not.toContain("\uFFFD");
      expect(JSON.parse(collector.lines[0]!)).toEqual(payload);

      // Verify stop() clears any buffered partial chunks
      const trailingPartial = Buffer.from('{"id":"stopped-partial","text":"中断テスト🚀', "utf8");
      appendFileSync(filePath, trailingPartial);
      await waitForOffset(tailer, fullBytes.length + trailingPartial.length);
      expect(tailer.pendingByteLength).toBe(trailingPartial.length);

      stop();
      expect(tailer.pendingByteLength).toBe(0);
      expect(errors).toHaveLength(0);
    } finally {
      concatSpy.mockRestore();
      stop();
      rmSync(tempDir, { recursive: true, force: true });
    }
  });

  test("resets buffered partial UTF-8 bytes cleanly on shrink when failOnShrink is false", async () => {
    const tempDir = mkdtempSync(join(tmpdir(), "peekfeed-jsonl-utf8-shrink-"));
    const filePath = join(tempDir, "shrink.jsonl");
    writeFileSync(filePath, "");

    const collector = createLineCollector();
    const errors: Error[] = [];
    const tailer = new JsonlFileTailer(filePath, {
      startFrom: "start",
      pollIntervalMs: 10,
      failOnShrink: false,
    });
    const stop = tailer.start(collector.onLine, (err) => errors.push(err));

    try {
      // Write a long incomplete line ending mid-3-byte Japanese character (no newline)
      const longPartial = Buffer.from(
        '{"id":"stale-partial-that-should-be-discarded-on-truncate","text":"日本語テスト',
        "utf8",
      );
      // Drop the last byte of the final 3-byte char ("ト") so pendingChunks ends mid-character
      const truncatedPartial = longPartial.subarray(0, longPartial.length - 1);
      appendFileSync(filePath, truncatedPartial);
      await waitForOffset(tailer, truncatedPartial.length);
      expect(collector.lines).toHaveLength(0);
      expect(tailer.pendingByteLength).toBe(truncatedPartial.length);

      // Truncate in-place (same inode) and write a shorter complete UTF-8 line
      const freshLine = JSON.stringify({ id: "fresh", text: "再開🚀" });
      expect(Buffer.byteLength(`${freshLine}\n`, "utf8")).toBeLessThan(truncatedPartial.length);
      truncateSync(filePath, 0);
      appendFileSync(filePath, Buffer.from(`${freshLine}\n`, "utf8"));

      await collector.waitForCount(1);
      expect(collector.lines[0]).toBe(freshLine);
      expect(collector.lines[0]).not.toContain("\uFFFD");
      expect(tailer.pendingByteLength).toBe(0);
      expect(errors).toHaveLength(0);
    } finally {
      stop();
      rmSync(tempDir, { recursive: true, force: true });
    }
  });

  test("seeds initialPendingBytes at startOffset without re-reading overwritten disk prefix bytes", async () => {
    const tempDir = mkdtempSync(join(tmpdir(), "peekfeed-jsonl-initial-pending-"));
    const filePath = join(tempDir, "seeded.jsonl");

    const line1 = JSON.stringify({ id: "line-1", text: "verified history line" }) + "\n";
    const verifiedLine2 = JSON.stringify({ id: "line-2", text: "VERIFIED_PREFIX_日本語🚀_SUFFIX" });
    const line2Bytes = Buffer.from(`${verifiedLine2}\n`, "utf8");
    const emojiOffset = line2Bytes.indexOf(Buffer.from("🚀", "utf8"));
    expect(emojiOffset).toBeGreaterThan(0);
    const splitAt = emojiOffset + 2; // Split right in middle of 4-byte emoji
    const verifiedPrefix = line2Bytes.subarray(0, splitAt);
    const remainingSuffix = line2Bytes.subarray(splitAt);

    const line1Bytes = Buffer.from(line1, "utf8");
    const initialBuffer = Buffer.concat([line1Bytes, verifiedPrefix]);
    writeFileSync(filePath, initialBuffer);
    const st = lstatSync(filePath);

    // Reject newline-containing initialPendingBytes
    expect(
      () =>
        new JsonlFileTailer(filePath, {
          pinnedDev: st.dev,
          pinnedIno: st.ino,
          startOffset: initialBuffer.length,
          initialPendingBytes: Buffer.from('{"a":1}\n', "utf8"),
        }),
    ).toThrow(RangeError);

    // Mutate the on-disk partial prefix in-place (same inode, exact same byte length)
    const replacementPrefix = Buffer.alloc(verifiedPrefix.length, 0x58); // "XXXX..."
    const rwFd = openSync(filePath, "r+");
    try {
      writeSync(rwFd, replacementPrefix, 0, replacementPrefix.length, line1Bytes.length);
    } finally {
      closeSync(rwFd);
    }

    const received: Array<{ line: string; startOffset: number; endOffset: number }> = [];
    const errors: Error[] = [];
    const tailer = new JsonlFileTailer(filePath, {
      pinnedDev: st.dev,
      pinnedIno: st.ino,
      startOffset: initialBuffer.length,
      minObservedSize: initialBuffer.length,
      initialPendingBytes: verifiedPrefix,
      pollIntervalMs: 10,
    });
    expect(tailer.pendingByteLength).toBe(verifiedPrefix.length);
    expect(tailer.byteOffset).toBe(initialBuffer.length);

    const stop = tailer.start(
      (line, meta) => received.push({ line, startOffset: meta.startOffset, endOffset: meta.endOffset }),
      (err) => errors.push(err),
    );
    try {
      appendFileSync(filePath, remainingSuffix);
      const deadline = Date.now() + 2000;
      while (received.length < 1 && Date.now() < deadline) {
        await new Promise((r) => setTimeout(r, 5));
      }
      expect(received).toHaveLength(1);
      expect(received[0]!.line).toBe(verifiedLine2);
      expect(received[0]!.line).not.toContain("XXXX");
      expect(received[0]!.line).not.toContain("\uFFFD");
      expect(received[0]!.startOffset).toBe(line1Bytes.length);
      expect(received[0]!.endOffset).toBe(line1Bytes.length + line2Bytes.length);
      expect(tailer.pendingByteLength).toBe(0);
      expect(errors).toHaveLength(0);
    } finally {
      stop();
      rmSync(tempDir, { recursive: true, force: true });
    }
  });

  test("reads large bursts in bounded chunks and halts immediately when callback calls stop()", () => {
    const tempDir = mkdtempSync(join(tmpdir(), "peekfeed-jsonl-chunked-stop-"));
    const filePath = join(tempDir, "burst-stop.jsonl");
    const chunkSize = 8 * 1024;
    const recordCount = 4000;
    const lines: string[] = [];
    for (let i = 0; i < recordCount; i += 1) {
      lines.push(JSON.stringify({ seq: i, padding: "x".repeat(120) }));
    }
    const payload = Buffer.from(`${lines.join("\n")}\n`, "utf8");
    expect(payload.length).toBeGreaterThan(chunkSize * 40);
    writeFileSync(filePath, payload);

    const readLengths: number[] = [];
    const received: Array<{ line: string; startOffset: number; endOffset: number }> = [];
    const errors: Error[] = [];
    const tailer = new JsonlFileTailer(filePath, {
      startFrom: "start",
      pollIntervalMs: 10,
      chunkSize,
      readSync: (fd, buf, off, len, pos) => {
        readLengths.push(len);
        expect(buf.length).toBeLessThanOrEqual(chunkSize);
        return readSync(fd, buf, off, len, pos);
      },
    });

    const stop = tailer.start(
      (line, meta) => {
        received.push({ line, startOffset: meta.startOffset, endOffset: meta.endOffset });
        // Stop on the very first record in the burst (tailer.stop() works synchronously during initial drain)
        tailer.stop();
      },
      (err) => errors.push(err),
    );

    try {
      expect(errors).toHaveLength(0);
      expect(received).toHaveLength(1);
      expect(received[0]!.line).toBe(lines[0]);
      expect(received[0]!.startOffset).toBe(0);
      expect(received[0]!.endOffset).toBe(Buffer.byteLength(`${lines[0]}\n`, "utf8"));
      // Must have issued only a single bounded chunk read (<= chunkSize), never reading/allocating the full burst
      expect(readLengths).toHaveLength(1);
      expect(readLengths[0]!).toBeLessThanOrEqual(chunkSize);
      expect(tailer.byteOffset).toBe(received[0]!.endOffset);
      expect(tailer.pendingByteLength).toBe(0);
    } finally {
      stop();
      rmSync(tempDir, { recursive: true, force: true });
    }
  });

  test("fails closed with JsonlLineTooLongError and bounds memory on oversized live or seeded lines without delivering subsequent lines", async () => {
    const tempDir = mkdtempSync(join(tmpdir(), "peekfeed-jsonl-max-line-"));
    const maxLineBytes = 256;
    const chunkSize = 128;

    try {
      // 1. Unterminated partial line crossing maxLineBytes across polls fails closed immediately
      const unterminatedPath = join(tempDir, "oversized-unterminated.jsonl");
      writeFileSync(unterminatedPath, "");
      const received1: Array<{ line: string; startOffset: number; endOffset: number }> = [];
      const errors1: Error[] = [];
      const tailer1 = new JsonlFileTailer(unterminatedPath, {
        startFrom: "start",
        pollIntervalMs: 10,
        chunkSize,
        maxLineBytes,
      });
      const stop1 = tailer1.start(
        (line, meta) => received1.push({ line, startOffset: meta.startOffset, endOffset: meta.endOffset }),
        (err) => errors1.push(err),
      );
      try {
        // Poll 1: unterminated partial line within limit (200 bytes <= 256)
        appendFileSync(unterminatedPath, Buffer.alloc(200, 0x61));
        await waitForOffset(tailer1, 200);
        expect(tailer1.pendingByteLength).toBe(200);
        expect(received1).toHaveLength(0);
        expect(errors1).toHaveLength(0);

        // Poll 2: crosses maxLineBytes without newline -> drops pending buffer, stops, and signals error
        appendFileSync(unterminatedPath, Buffer.alloc(200, 0x62));
        const deadline1 = Date.now() + 2000;
        while (errors1.length < 1 && Date.now() < deadline1) {
          await new Promise((r) => setTimeout(r, 5));
        }
        expect(errors1).toHaveLength(1);
        expect(errors1[0]).toBeInstanceOf(JsonlLineTooLongError);
        expect(tailer1.pendingByteLength).toBe(0);
        expect(received1).toHaveLength(0);

        // Appending newline + valid line afterwards MUST NOT be delivered (tailer already stopped)
        appendFileSync(
          unterminatedPath,
          Buffer.from(`tail-end\n${JSON.stringify({ id: "must-not-deliver-1", ok: true })}\n`, "utf8"),
        );
        await new Promise((r) => setTimeout(r, 60));
        expect(received1).toHaveLength(0);
        expect(tailer1.pendingByteLength).toBe(0);
      } finally {
        stop1();
      }

      // 2. Oversized complete line + valid next line in the SAME chunk fails closed without delivering next line
      const sameChunkPath = join(tempDir, "oversized-same-chunk.jsonl");
      writeFileSync(sameChunkPath, "");
      const received2: string[] = [];
      const errors2: Error[] = [];
      const tailer2 = new JsonlFileTailer(sameChunkPath, {
        startFrom: "start",
        pollIntervalMs: 10,
        chunkSize: 4096,
        maxLineBytes,
      });
      const stop2 = tailer2.start(
        (line) => received2.push(line),
        (err) => errors2.push(err),
      );
      try {
        const oversizedLine = JSON.stringify({ pad: "x".repeat(300) });
        const validNext = JSON.stringify({ id: "must-not-deliver-2", ok: true });
        appendFileSync(sameChunkPath, `${oversizedLine}\n${validNext}\n`, "utf8");
        const deadline2 = Date.now() + 2000;
        while (errors2.length < 1 && Date.now() < deadline2) {
          await new Promise((r) => setTimeout(r, 5));
        }
        await new Promise((r) => setTimeout(r, 60));
        expect(errors2).toHaveLength(1);
        expect(errors2[0]).toBeInstanceOf(JsonlLineTooLongError);
        expect(received2).toHaveLength(0);
        expect(tailer2.pendingByteLength).toBe(0);
      } finally {
        stop2();
      }

      // 3. Seeded initialPendingBytes + live continuation exceeding maxLineBytes fails closed
      const seededPath = join(tempDir, "seeded-oversized.jsonl");
      const seedPrefix = Buffer.alloc(200, 0x73); // 200 bytes <= 256
      writeFileSync(seededPath, seedPrefix);
      const st1 = lstatSync(seededPath);
      const seededReceived: string[] = [];
      const seededErrors: Error[] = [];
      const seededTailer = new JsonlFileTailer(seededPath, {
        pinnedDev: st1.dev,
        pinnedIno: st1.ino,
        startOffset: seedPrefix.length,
        minObservedSize: seedPrefix.length,
        initialPendingBytes: seedPrefix,
        chunkSize,
        maxLineBytes,
        pollIntervalMs: 10,
      });
      expect(seededTailer.pendingByteLength).toBe(200);
      const stopSeeded = seededTailer.start(
        (line) => seededReceived.push(line),
        (err) => seededErrors.push(err),
      );
      try {
        const nextValid = JSON.stringify({ id: "must-not-deliver-seeded", ok: true });
        appendFileSync(
          seededPath,
          Buffer.concat([Buffer.alloc(100, 0x74), Buffer.from(`\n${nextValid}\n`, "utf8")]),
        );
        const deadline3 = Date.now() + 2000;
        while (seededErrors.length < 1 && Date.now() < deadline3) {
          await new Promise((r) => setTimeout(r, 5));
        }
        await new Promise((r) => setTimeout(r, 60));
        expect(seededErrors).toHaveLength(1);
        expect(seededErrors[0]).toBeInstanceOf(JsonlLineTooLongError);
        expect(seededReceived).toHaveLength(0);
        expect(seededTailer.pendingByteLength).toBe(0);
      } finally {
        stopSeeded();
      }

      // 4. Seeded initialPendingBytes already exceeding maxLineBytes throws JsonlLineTooLongError immediately
      const alreadyOverPath = join(tempDir, "already-oversized-seed.jsonl");
      const overSeed = Buffer.alloc(400, 0x7a); // 400 > 256
      writeFileSync(alreadyOverPath, overSeed);
      const st2 = lstatSync(alreadyOverPath);
      expect(
        () =>
          new JsonlFileTailer(alreadyOverPath, {
            pinnedDev: st2.dev,
            pinnedIno: st2.ino,
            startOffset: overSeed.length,
            minObservedSize: overSeed.length,
            initialPendingBytes: overSeed,
            chunkSize,
            maxLineBytes,
            pollIntervalMs: 10,
          }),
      ).toThrow(JsonlLineTooLongError);
    } finally {
      rmSync(tempDir, { recursive: true, force: true });
    }
  });

  test("compares 64-bit dev/ino losslessly and rejects distinct inodes that round to the same JS number", async () => {
    const tempDir = mkdtempSync(join(tmpdir(), "peekfeed-bigint-ino-"));
    try {
      const filePath = join(tempDir, "large-inode.jsonl");
      const line1 = JSON.stringify({ step: 1, msg: "initial" }) + "\n";
      const line2 = JSON.stringify({ step: 2, msg: "after-replacement" }) + "\n";
      writeFileSync(filePath, line1, "utf8");

      const inoA = 9007199254740992n; // 2^53
      const inoB = 9007199254740993n; // 2^53 + 1
      const devA = 9007199254740994n;
      const devB = 9007199254740995n;
      // Sanity check: both inodes collapse to the identical IEEE-754 number.
      expect(Number(inoA)).toBe(Number(inoB));
      expect(inoA).not.toBe(inoB);

      const withIdentity = (base: BigIntStats, dev: bigint, ino: bigint): BigIntStats =>
        Object.assign(Object.create(Object.getPrototypeOf(base)), base, { dev, ino });

      // 1. Open-time pin check must reject 9007199254740993n when pinned to 9007199254740992n.
      expect(
        () =>
          new JsonlFileTailer(filePath, {
            startFrom: "start",
            pinnedDev: devA,
            pinnedIno: inoA,
            lstatSync: (p) => withIdentity(lstatSync(p, { bigint: true }), devA, inoB),
            fstatSync: (fd) => withIdentity(fstatSync(fd, { bigint: true }), devA, inoB),
          }),
      ).toThrow(SourceLostError);

      // 2. Open-time device mismatch on large 64-bit dev values must also fail closed.
      expect(
        () =>
          new JsonlFileTailer(filePath, {
            startFrom: "start",
            pinnedDev: devA,
            pinnedIno: inoA,
            lstatSync: (p) => withIdentity(lstatSync(p, { bigint: true }), devB, inoA),
            fstatSync: (fd) => withIdentity(fstatSync(fd, { bigint: true }), devB, inoA),
          }),
      ).toThrow(SourceLostError);

      // 3. Lossy JS number > Number.MAX_SAFE_INTEGER fails closed rather than silently comparing.
      expect(
        () =>
          new JsonlFileTailer(filePath, {
            startFrom: "start",
            pinnedDev: 1,
            pinnedIno: Number(inoA),
          }),
      ).toThrow(SourceLostError);

      // 4. Live replacement swapping path inode from 9007199254740992n to 9007199254740993n during
      //    drain must fail closed with SourceLostError and emit zero lines from the replacement.
      let replacedOnDisk = false;
      const tailerSwap = new JsonlFileTailer(filePath, {
        startFrom: "end",
        pollIntervalMs: 10,
        pinnedDev: devA,
        pinnedIno: inoA,
        lstatSync: (p) => withIdentity(lstatSync(p, { bigint: true }), devA, replacedOnDisk ? inoB : inoA),
        fstatSync: (fd) => withIdentity(fstatSync(fd, { bigint: true }), devA, inoA),
      });
      const swapLines: string[] = [];
      const swapErrors: Error[] = [];
      const stopSwap = tailerSwap.start(
        (line) => swapLines.push(line),
        (err) => swapErrors.push(err),
      );
      try {
        replacedOnDisk = true;
        appendFileSync(filePath, line2, "utf8");
        const deadline = Date.now() + 2000;
        while (swapErrors.length < 1 && Date.now() < deadline) {
          await new Promise((r) => setTimeout(r, 5));
        }
        expect(swapErrors).toHaveLength(1);
        expect(swapErrors[0]).toBeInstanceOf(SourceLostError);
        expect(swapLines).toEqual([]);
      } finally {
        stopSwap();
      }

      // 5. Positive control: matching 64-bit bigint dev/ino succeeds and delivers lines cleanly.
      const tailerOk = new JsonlFileTailer(filePath, {
        startFrom: "start",
        pollIntervalMs: 10,
        pinnedDev: devA,
        pinnedIno: inoB,
        lstatSync: (p) => withIdentity(lstatSync(p, { bigint: true }), devA, inoB),
        fstatSync: (fd) => withIdentity(fstatSync(fd, { bigint: true }), devA, inoB),
      });
      const okLines: string[] = [];
      const okErrors: Error[] = [];
      const stopOk = tailerOk.start(
        (line) => okLines.push(line),
        (err) => okErrors.push(err),
      );
      try {
        expect(okErrors).toEqual([]);
        expect(okLines).toHaveLength(2);
        expect(JSON.parse(okLines[0]!)).toEqual({ step: 1, msg: "initial" });
        expect(JSON.parse(okLines[1]!)).toEqual({ step: 2, msg: "after-replacement" });
      } finally {
        stopOk();
      }
    } finally {
      rmSync(tempDir, { recursive: true, force: true });
    }
  });

  test("yields to the event loop between batches on large short-record bursts while preserving offsets, ordering, and stop semantics", async () => {
    const tempDir = mkdtempSync(join(tmpdir(), "peekfeed-jsonl-burst-yield-"));
    try {
      const totalRecords = 1500;
      const lines: string[] = [];
      const expectedOffsets: Array<{ startOffset: number; endOffset: number }> = [];
      let cursor = 0;
      for (let i = 0; i < totalRecords; i += 1) {
        const line = JSON.stringify({ seq: i, tag: i % 17 === 0 ? "日本語🚀" : "ok" });
        const len = Buffer.byteLength(`${line}\n`, "utf8");
        lines.push(line);
        expectedOffsets.push({ startOffset: cursor, endOffset: cursor + len });
        cursor += len;
      }
      const burstFile = join(tempDir, "short-burst.jsonl");
      writeFileSync(burstFile, `${lines.join("\n")}\n`, "utf8");

      // 1) Full burst drain yields so an interleaved timer runs strictly mid-burst,
      //    and all records still arrive in exact order with exact offsets.
      const received: Array<{ line: string; startOffset: number; endOffset: number }> = [];
      const errors: Error[] = [];
      let deliveredAtTimer = -1;
      const tailer = new JsonlFileTailer(burstFile, {
        startFrom: "start",
        pollIntervalMs: 50,
        chunkSize: 64 * 1024,
        maxLinesPerDrain: 128,
        maxBytesPerDrain: 256 * 1024,
      });

      const timerDone = new Promise<void>((resolveTimer) => {
        setTimeout(() => {
          deliveredAtTimer = received.length;
          resolveTimer();
        }, 0);
      });

      const stop = tailer.start(
        (line, meta) => received.push({ line, startOffset: meta.startOffset, endOffset: meta.endOffset }),
        (err) => errors.push(err),
      );

      try {
        // Initial synchronous drain MUST NOT monopolize the event loop to drain the entire burst.
        expect(received.length).toBe(128);
        expect(tailer.byteOffset).toBe(expectedOffsets[127]!.endOffset);

        await timerDone;
        // Interleaved timer MUST have executed before the entire burst drained.
        expect(deliveredAtTimer).toBeGreaterThan(0);
        expect(deliveredAtTimer).toBeLessThan(totalRecords);

        const deadline = Date.now() + 5000;
        while (received.length < totalRecords && Date.now() < deadline) {
          await new Promise((r) => setTimeout(r, 5));
        }

        expect(errors).toEqual([]);
        expect(received).toHaveLength(totalRecords);
        expect(tailer.byteOffset).toBe(cursor);
        expect(tailer.pendingByteLength).toBe(0);
        for (let i = 0; i < totalRecords; i += 1) {
          expect(received[i]!.line).toBe(lines[i]);
          expect(received[i]!.startOffset).toBe(expectedOffsets[i]!.startOffset);
          expect(received[i]!.endOffset).toBe(expectedOffsets[i]!.endOffset);
        }
      } finally {
        stop();
      }

      // 2) An interleaved timer calling stop() mid-burst halts draining cleanly without further callbacks.
      const stopReceived: Array<{ line: string; startOffset: number; endOffset: number }> = [];
      const stopErrors: Error[] = [];
      const stopTailer = new JsonlFileTailer(burstFile, {
        startFrom: "start",
        pollIntervalMs: 10,
        chunkSize: 64 * 1024,
        maxLinesPerDrain: 100,
      });
      let stopHandle: (() => void) | undefined;
      let countAtStop = -1;
      const stoppedMidBurst = new Promise<void>((resolveStop) => {
        setTimeout(() => {
          countAtStop = stopReceived.length;
          stopHandle?.();
          resolveStop();
        }, 0);
      });
      stopHandle = stopTailer.start(
        (line, meta) => stopReceived.push({ line, startOffset: meta.startOffset, endOffset: meta.endOffset }),
        (err) => stopErrors.push(err),
      );
      try {
        await stoppedMidBurst;
        await new Promise((r) => setTimeout(r, 50));
        expect(stopErrors).toEqual([]);
        expect(countAtStop).toBeGreaterThan(0);
        expect(countAtStop).toBeLessThan(totalRecords);
        expect(stopReceived.length).toBe(countAtStop);
        expect(stopTailer.byteOffset).toBe(stopReceived.at(-1)!.endOffset);
        expect(stopTailer.pendingByteLength).toBe(0);
      } finally {
        stopHandle();
      }
    } finally {
      rmSync(tempDir, { recursive: true, force: true });
    }
  });
});
