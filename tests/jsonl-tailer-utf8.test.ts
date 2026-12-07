import { describe, expect, spyOn, test } from "bun:test";
import {
  appendFileSync,
  closeSync,
  lstatSync,
  mkdirSync,
  mkdtempSync,
  openSync,
  readSync,
  rmSync,
  truncateSync,
  writeFileSync,
  writeSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { JsonlFileTailer } from "../src/adapters/jsonl-tailer.ts";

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

  test("bounds memory for oversized unterminated lines across chunks, polls, and seeded initialPendingBytes", async () => {
    const tempDir = mkdtempSync(join(tmpdir(), "peekfeed-jsonl-max-line-"));
    const filePath = join(tempDir, "oversized.jsonl");
    writeFileSync(filePath, "");

    const maxLineBytes = 256;
    const chunkSize = 128;
    const received: Array<{ line: string; startOffset: number; endOffset: number }> = [];
    const errors: Error[] = [];
    const tailer = new JsonlFileTailer(filePath, {
      startFrom: "start",
      pollIntervalMs: 10,
      chunkSize,
      maxLineBytes,
    });
    const stop = tailer.start(
      (line, meta) => received.push({ line, startOffset: meta.startOffset, endOffset: meta.endOffset }),
      (err) => errors.push(err),
    );

    try {
      // Poll 1: unterminated partial line within limit (200 bytes <= 256)
      const part1 = Buffer.alloc(200, 0x61); // "aaa..."
      appendFileSync(filePath, part1);
      await waitForOffset(tailer, 200);
      expect(tailer.pendingByteLength).toBe(200);
      expect(received).toHaveLength(0);

      // Poll 2: crosses maxLineBytes without a newline (200 + 200 = 400 > 256) -> discarded immediately
      const part2 = Buffer.alloc(200, 0x62);
      appendFileSync(filePath, part2);
      await waitForOffset(tailer, 400);
      expect(tailer.pendingByteLength).toBe(0);
      expect(received).toHaveLength(0);

      // Poll 3: multi-chunk unterminated growth (2048 more bytes) stays at 0 retained pending bytes
      const part3 = Buffer.alloc(2048, 0x63);
      appendFileSync(filePath, part3);
      await waitForOffset(tailer, 2448);
      expect(tailer.pendingByteLength).toBe(0);
      expect(received).toHaveLength(0);

      // Poll 4: terminates the oversized line and immediately appends a valid line
      const validAfter = JSON.stringify({ id: "after-oversized", ok: true });
      const part4 = Buffer.from(`tail-end\n${validAfter}\n`, "utf8");
      const expectedValidStart = 2448 + Buffer.byteLength("tail-end\n", "utf8");
      const expectedValidEnd = expectedValidStart + Buffer.byteLength(`${validAfter}\n`, "utf8");
      appendFileSync(filePath, part4);

      const deadline = Date.now() + 2000;
      while (received.length < 1 && Date.now() < deadline) {
        await new Promise((r) => setTimeout(r, 5));
      }
      expect(received).toHaveLength(1);
      expect(received[0]!.line).toBe(validAfter);
      expect(received[0]!.startOffset).toBe(expectedValidStart);
      expect(received[0]!.endOffset).toBe(expectedValidEnd);
      expect(tailer.pendingByteLength).toBe(0);
      expect(errors).toHaveLength(0);
    } finally {
      stop();
      rmSync(tempDir, { recursive: true, force: true });
    }

    // Seeded initialPendingBytes + live continuation exceeding maxLineBytes is also bounded & discarded
    const seededPath = join(tempDir, "seeded-oversized.jsonl");
    mkdirSync(tempDir, { recursive: true });
    const seedPrefix = Buffer.alloc(200, 0x73); // 200 bytes <= 256
    writeFileSync(seededPath, seedPrefix);
    const st1 = lstatSync(seededPath);
    const seededReceived: string[] = [];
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
    const stopSeeded = seededTailer.start((line) => seededReceived.push(line));
    try {
      const nextValid = JSON.stringify({ id: "after-seeded-oversized", ok: true });
      // 100 more bytes pushes seeded 200-byte partial line to 300 > 256, then valid line follows
      appendFileSync(seededPath, Buffer.concat([Buffer.alloc(100, 0x74), Buffer.from(`\n${nextValid}\n`, "utf8")]));
      const deadline = Date.now() + 2000;
      while (seededReceived.length < 1 && Date.now() < deadline) {
        await new Promise((r) => setTimeout(r, 5));
      }
      expect(seededReceived).toEqual([nextValid]);
      expect(seededTailer.pendingByteLength).toBe(0);
    } finally {
      stopSeeded();
    }

    // Seeded initialPendingBytes already exceeding maxLineBytes is discarded immediately at construction
    const alreadyOverPath = join(tempDir, "already-oversized-seed.jsonl");
    const overSeed = Buffer.alloc(400, 0x7a); // 400 > 256
    writeFileSync(alreadyOverPath, overSeed);
    const st2 = lstatSync(alreadyOverPath);
    const overReceived: string[] = [];
    const overTailer = new JsonlFileTailer(alreadyOverPath, {
      pinnedDev: st2.dev,
      pinnedIno: st2.ino,
      startOffset: overSeed.length,
      minObservedSize: overSeed.length,
      initialPendingBytes: overSeed,
      chunkSize,
      maxLineBytes,
      pollIntervalMs: 10,
    });
    expect(overTailer.pendingByteLength).toBe(0);
    const stopOver = overTailer.start((line) => overReceived.push(line));
    try {
      const afterOverValid = JSON.stringify({ id: "after-over-seed", ok: true });
      appendFileSync(alreadyOverPath, Buffer.from(`rest-of-oversized\n${afterOverValid}\n`, "utf8"));
      const deadline = Date.now() + 2000;
      while (overReceived.length < 1 && Date.now() < deadline) {
        await new Promise((r) => setTimeout(r, 5));
      }
      expect(overReceived).toEqual([afterOverValid]);
      expect(overTailer.pendingByteLength).toBe(0);
    } finally {
      stopOver();
      rmSync(tempDir, { recursive: true, force: true });
    }
  });
});
