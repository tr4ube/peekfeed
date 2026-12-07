import { createHash, timingSafeEqual } from "node:crypto";
import { closeSync, constants, fstatSync, lstatSync, openSync, readSync, watch, type FSWatcher, type Stats } from "node:fs";

const SHA256_HEX_RE = /^[0-9a-f]{64}$/i;

function sha256HexEqual(a: string, b: string): boolean {
  if (!SHA256_HEX_RE.test(a) || !SHA256_HEX_RE.test(b)) {
    return false;
  }
  return timingSafeEqual(Buffer.from(a.toLowerCase(), "hex"), Buffer.from(b.toLowerCase(), "hex"));
}

export class SourceLostError extends Error {
  readonly code = "source_lost" as const;

  constructor(message: string) {
    super(message);
    this.name = "SourceLostError";
  }
}

export class JsonlLineTooLongError extends Error {
  readonly code = "line_too_long" as const;

  constructor(maxLineBytes: number) {
    super(`JSONL line exceeded maxLineBytes (${maxLineBytes})`);
    this.name = "JsonlLineTooLongError";
  }
}

export interface StreamJsonlOptions {
  /** Snapshot byte upper bound (e.g. initial `fstatSync(fd).size`). Reads strictly at most `maxBytes`. */
  maxBytes: number;
  /** Chunk size in bytes (default: 64 KiB). */
  chunkSize?: number;
  /** Optional safety cap on a single line in bytes; throws if exceeded. */
  maxLineBytes?: number;
  /** Optional custom fd chunk reader (defaults to `fs.readSync`). */
  readChunk?: (fd: number, buffer: Buffer, offset: number, length: number, position: number) => number;
  /**
   * When true, if bytes remain after the last `0x0a` at `maxBytes` (without early EOF),
   * decode strictly as UTF-8 and test with `JSON.parse`: if valid complete JSON, emit it
   * and advance `consumedOffset` to `bytesRead`; otherwise leave it unconsumed so a handoff
   * tailer reads it once completed. Defaults to false.
   */
  parseCompleteFinalLine?: boolean;
}

export interface StreamJsonlResult {
  /** Total bytes read from the open fd (`<= maxBytes`). */
  bytesRead: number;
  /** Exact byte offset immediately after the last consumed line (`<= bytesRead`). */
  consumedOffset: number;
  /** Hex-encoded SHA-256 digest of the exact consumed prefix bytes `[0, consumedOffset)`. */
  consumedSha256: string;
  /** True when unconsumed trailing bytes remain after the last consumed line (an incomplete trailing record). */
  hasTrailingIncomplete: boolean;
  /** True when `readSync` reached EOF before `maxBytes` (file shrunk during read). */
  eofEarly: boolean;
}

/**
 * Streams complete `0x0a`-delimited JSONL lines from an already-open file descriptor up to a
 * fixed `maxBytes` snapshot boundary, chunk by chunk, without buffering the full file in memory.
 * Splits on raw `0x0a` bytes so UTF-8 multibyte characters spanning chunk boundaries stay intact,
 * and leaves any incomplete trailing line unconsumed so a handoff tailer can re-read it cleanly
 * from `consumedOffset` once completed.
 */
export function streamCompleteJsonlLinesFromFd(
  fd: number,
  onLine: (line: string) => void,
  options: StreamJsonlOptions,
): StreamJsonlResult {
  const consumedHash = createHash("sha256");
  const maxBytes = Math.max(0, options.maxBytes);
  if (maxBytes === 0) {
    return {
      bytesRead: 0,
      consumedOffset: 0,
      consumedSha256: consumedHash.digest("hex"),
      hasTrailingIncomplete: false,
      eofEarly: false,
    };
  }
  const chunkSize = Math.max(1, options.chunkSize ?? 64 * 1024);
  const maxLineBytes = options.maxLineBytes;
  const readChunk = options.readChunk ?? readSync;
  const readBuf = Buffer.allocUnsafe(Math.min(chunkSize, maxBytes));

  let bytesRead = 0;
  let consumedOffset = 0;
  let pendingChunks: Buffer[] = [];
  let pendingBytes = 0;
  let eofEarly = false;

  while (bytesRead < maxBytes) {
    const toRead = Math.min(readBuf.length, maxBytes - bytesRead);
    const n = readChunk(fd, readBuf, 0, toRead, bytesRead);
    if (n <= 0) {
      eofEarly = bytesRead < maxBytes;
      break;
    }
    const chunkStartOffset = bytesRead;
    bytesRead += n;
    const incoming = readBuf.subarray(0, n);

    let cursor = 0;
    let nlIdx = incoming.indexOf(0x0a, cursor);
    while (nlIdx !== -1) {
      let lineBuf: Buffer;
      if (pendingChunks.length > 0) {
        const segment = incoming.subarray(cursor, nlIdx);
        if (maxLineBytes !== undefined && pendingBytes + segment.length > maxLineBytes) {
          throw new JsonlLineTooLongError(maxLineBytes);
        }
        for (const chunk of pendingChunks) {
          consumedHash.update(chunk);
        }
        if (segment.length > 0) {
          pendingChunks.push(segment);
          pendingBytes += segment.length;
        }
        lineBuf =
          pendingChunks.length === 1
            ? pendingChunks[0]!
            : Buffer.concat(pendingChunks, pendingBytes);
        pendingChunks = [];
        pendingBytes = 0;
      } else {
        lineBuf = incoming.subarray(cursor, nlIdx);
        if (maxLineBytes !== undefined && lineBuf.length > maxLineBytes) {
          throw new JsonlLineTooLongError(maxLineBytes);
        }
      }
      consumedHash.update(incoming.subarray(cursor, nlIdx + 1));

      let lineEnd = lineBuf.length;
      if (lineEnd > 0 && lineBuf[lineEnd - 1] === 0x0d) {
        lineEnd -= 1;
      }
      const trimmed = lineBuf.subarray(0, lineEnd).toString("utf8").trim();
      consumedOffset = chunkStartOffset + nlIdx + 1;
      if (trimmed) {
        onLine(trimmed);
      }

      cursor = nlIdx + 1;
      nlIdx = incoming.indexOf(0x0a, cursor);
    }

    if (cursor < incoming.length) {
      const tailLen = incoming.length - cursor;
      if (maxLineBytes !== undefined && pendingBytes + tailLen > maxLineBytes) {
        throw new JsonlLineTooLongError(maxLineBytes);
      }
      // Copy out of reused readBuf before the next readSync overwrites it.
      pendingChunks.push(Buffer.from(incoming.subarray(cursor)));
      pendingBytes += tailLen;
    }
  }

  if (options.parseCompleteFinalLine && !eofEarly && pendingBytes > 0) {
    const lineBuf =
      pendingChunks.length === 1
        ? pendingChunks[0]!
        : Buffer.concat(pendingChunks, pendingBytes);
    let lineEnd = lineBuf.length;
    if (lineEnd > 0 && lineBuf[lineEnd - 1] === 0x0d) {
      lineEnd -= 1;
    }
    let validFinalLine: string | undefined;
    try {
      const decoded = new TextDecoder("utf-8", { fatal: true }).decode(lineBuf.subarray(0, lineEnd));
      const trimmed = decoded.trim();
      if (trimmed) {
        JSON.parse(trimmed);
        validFinalLine = trimmed;
      }
    } catch {
      validFinalLine = undefined;
    }
    if (validFinalLine !== undefined) {
      consumedHash.update(lineBuf);
      consumedOffset = bytesRead;
      pendingChunks = [];
      pendingBytes = 0;
      onLine(validFinalLine);
    }
  }

  return {
    bytesRead,
    consumedOffset,
    consumedSha256: consumedHash.digest("hex"),
    hasTrailingIncomplete: pendingBytes > 0,
    eofEarly,
  };
}

export interface JsonlLineMeta {
  /** Byte offset in the pinned file where this line began. */
  startOffset: number;
  /** Byte offset immediately after this line's terminating `0x0a`. */
  endOffset: number;
}

export const DEFAULT_TAIL_CHUNK_BYTES = 64 * 1024;
export const DEFAULT_MAX_LIVE_LINE_BYTES = 16 * 1024 * 1024;

export interface JsonlTailerOptions {
  /** Start reading from byte 0 ("start") or current EOF ("end"). Defaults to "end". */
  startFrom?: "start" | "end";
  /** Fallback poll interval in ms in case fs.watch misses rapid appends. Defaults to 300ms. */
  pollIntervalMs?: number;
  /** Chunk size in bytes for live incremental reads (default: 64 KiB). */
  chunkSize?: number;
  /** Maximum retained/decoded bytes for a single live line before stopping with JsonlLineTooLongError (default: 16 MiB). */
  maxLineBytes?: number;
  /** Expected device ID for strict open-fd pinning. */
  pinnedDev?: number;
  /** Expected inode for strict open-fd pinning. */
  pinnedIno?: number;
  /** Explicit starting byte offset (overrides startFrom when provided). */
  startOffset?: number;
  /**
   * Minimum file size previously observed for this pinned file (e.g. a snapshot's full
   * `bytesRead` when `startOffset` rewinds to an earlier complete-record boundary before
   * a partial trailing record). Used monotonically alongside `offset` for shrink detection.
   */
  minObservedSize?: number;
  /**
   * Expected hex-encoded SHA-256 digest of bytes `[0, expectedPrefixBytes)` (defaulting to
   * `startOffset ?? 0`). Verified ONCE against the opened pinned fd during startup before any
   * live records are delivered, failing closed with `SourceLostError` on mismatch or read error
   * to prevent same-length in-place prefix rewrites from reusing stale historical parser state.
   */
  expectedPrefixSha256?: string;
  /** Byte length of the prefix covered by `expectedPrefixSha256` (defaults to `startOffset ?? 0`). */
  expectedPrefixBytes?: number;
  /**
   * Already-verified trailing partial-line bytes ending at `startOffset`.
   * Seeded directly into the pending line buffer so live tailing continues reading from
   * `startOffset` without re-reading those verified prefix bytes from disk.
   * Must not contain `0x0a` (newline).
   */
  initialPendingBytes?: Buffer;
  /** Stop with SourceLostError if file shrinks below current offset (default: true). */
  failOnShrink?: boolean;
  /** Optional custom `fstatSync` hook (defaults to `fs.fstatSync`). */
  fstatSync?: (fd: number) => Stats;
  /** Optional custom `lstatSync` hook (defaults to `fs.lstatSync`). */
  lstatSync?: (path: string) => Stats;
  /** Optional custom `readSync` hook (defaults to `fs.readSync`). */
  readSync?: (fd: number, buffer: Buffer, offset: number, length: number, position: number | null) => number;
}

/**
 * Tails a newline-delimited JSON file incrementally from a single pinned open file descriptor.
 * Opens with O_RDONLY | O_NOFOLLOW | O_NONBLOCK, verifies fstat dev/ino against pin,
 * and stops with SourceLostError on inode/dev change, symlink swap, nlink === 0, or shrink.
 */
export class JsonlFileTailer {
  private readonly filePath: string;
  private readonly pollIntervalMs: number;
  private readonly chunkSize: number;
  private readonly maxLineBytes: number;
  private readonly startFrom: "start" | "end";
  private readonly explicitStartOffset?: number;
  private readonly expectedPrefixSha256?: string;
  private readonly expectedPrefixBytes?: number;
  private readonly failOnShrink: boolean;
  private readonly strictPin: boolean;
  private readonly fstatFn: (fd: number) => Stats;
  private readonly lstatFn: (path: string) => Stats;
  private readonly readFn: (
    fd: number,
    buffer: Buffer,
    offset: number,
    length: number,
    position: number | null,
  ) => number;
  private offset = 0;
  private minObservedSize = 0;
  private pendingChunks: Buffer[] = [];
  private pendingBytes = 0;
  private pendingLineStartOffset?: number;
  private fd?: number;
  private pinnedDev?: number;
  private pinnedIno?: number;
  private watcher?: FSWatcher;
  private timer?: ReturnType<typeof setInterval>;
  private stopped = false;

  constructor(filePath: string, options: JsonlTailerOptions = {}) {
    this.filePath = filePath;
    this.pollIntervalMs = options.pollIntervalMs ?? 300;
    const rawChunkSize = options.chunkSize ?? DEFAULT_TAIL_CHUNK_BYTES;
    this.chunkSize =
      Number.isFinite(rawChunkSize) && rawChunkSize >= 1
        ? Math.floor(rawChunkSize)
        : DEFAULT_TAIL_CHUNK_BYTES;
    const rawMaxLineBytes = options.maxLineBytes ?? DEFAULT_MAX_LIVE_LINE_BYTES;
    this.maxLineBytes =
      Number.isFinite(rawMaxLineBytes) && rawMaxLineBytes >= 1
        ? Math.floor(rawMaxLineBytes)
        : DEFAULT_MAX_LIVE_LINE_BYTES;
    this.startFrom = options.startFrom ?? "end";
    this.explicitStartOffset = options.startOffset;
    const initialMinObserved =
      options.minObservedSize !== undefined && Number.isFinite(options.minObservedSize)
        ? Math.max(0, options.minObservedSize)
        : 0;
    const initialStart =
      options.startOffset !== undefined && Number.isFinite(options.startOffset)
        ? Math.max(0, options.startOffset)
        : 0;
    let initialPendingLen = 0;
    if (options.initialPendingBytes && options.initialPendingBytes.length > 0) {
      if (options.initialPendingBytes.includes(0x0a)) {
        throw new RangeError("initialPendingBytes must not contain newline bytes");
      }
      initialPendingLen = options.initialPendingBytes.length;
      if (initialPendingLen > this.maxLineBytes) {
        // Fail closed: an oversized partial record cannot be safely skipped without risking
        // stale parser state (e.g. skipped workspace context changes).
        throw new JsonlLineTooLongError(this.maxLineBytes);
      }
      const seed = Buffer.from(options.initialPendingBytes);
      this.pendingChunks.push(seed);
      this.pendingBytes = seed.length;
    }
    this.minObservedSize = Math.max(initialMinObserved, initialStart, initialPendingLen);
    this.expectedPrefixSha256 = options.expectedPrefixSha256;
    this.expectedPrefixBytes = options.expectedPrefixBytes;
    if (this.expectedPrefixSha256 !== undefined && !SHA256_HEX_RE.test(this.expectedPrefixSha256)) {
      throw new SourceLostError("Invalid expected prefix digest");
    }
    this.failOnShrink = options.failOnShrink ?? true;
    this.pinnedDev = options.pinnedDev;
    this.pinnedIno = options.pinnedIno;
    this.strictPin =
      options.pinnedDev !== undefined ||
      options.pinnedIno !== undefined ||
      options.expectedPrefixSha256 !== undefined;
    this.fstatFn = options.fstatSync ?? ((fd) => fstatSync(fd));
    this.lstatFn = options.lstatSync ?? ((path) => lstatSync(path));
    this.readFn = options.readSync ?? ((fd, buf, off, len, pos) => readSync(fd, buf, off, len, pos));

    try {
      this.openPinnedFd();
    } catch (err) {
      if (this.strictPin || (err as NodeJS.ErrnoException)?.code !== "ENOENT") {
        throw err;
      }
      // Allow deferred open ONLY for ENOENT when tailing a not-yet-created file without an explicit pin.
    }
  }

  get byteOffset(): number {
    return this.offset;
  }

  get pendingByteLength(): number {
    return this.pendingBytes;
  }

  private openPinnedFd(): void {
    let pathStat: Stats;
    try {
      pathStat = this.lstatFn(this.filePath);
    } catch (err) {
      const code = (err as NodeJS.ErrnoException)?.code;
      if (this.strictPin && (code === "ENOENT" || code === "ENOTDIR")) {
        throw new SourceLostError("Source file disappeared before live tailing started");
      }
      throw err;
    }
    if (pathStat.isSymbolicLink() || !pathStat.isFile()) {
      throw new SourceLostError("Source file is a symlink or non-file");
    }
    let fd: number;
    try {
      fd = openSync(
        this.filePath,
        constants.O_RDONLY | constants.O_NONBLOCK | (constants.O_NOFOLLOW ?? 0),
      );
    } catch (err) {
      const code = (err as NodeJS.ErrnoException)?.code;
      if (code === "ELOOP") {
        throw new SourceLostError("Source file is a symlink or non-file");
      }
      if (this.strictPin && (code === "ENOENT" || code === "ENOTDIR")) {
        throw new SourceLostError("Source file disappeared during open");
      }
      throw err;
    }
    try {
      const fdStat = this.fstatFn(fd);
      if (!fdStat.isFile() || fdStat.dev !== pathStat.dev || fdStat.ino !== pathStat.ino) {
        throw new SourceLostError("Source file identity changed during open");
      }
      if (this.pinnedDev !== undefined && fdStat.dev !== this.pinnedDev) {
        throw new SourceLostError("Source file device does not match pin");
      }
      if (this.pinnedIno !== undefined && fdStat.ino !== this.pinnedIno) {
        throw new SourceLostError("Source file inode does not match pin");
      }
      if (fdStat.nlink === 0) {
        throw new SourceLostError("Source file has been unlinked");
      }
      const minRequiredSize = Math.max(0, this.explicitStartOffset ?? 0, this.minObservedSize);
      if (
        (this.explicitStartOffset !== undefined || this.minObservedSize > 0) &&
        (pathStat.size < minRequiredSize || fdStat.size < minRequiredSize)
      ) {
        throw new SourceLostError("Source file shrunk before live tailing started");
      }
      if (this.failOnShrink && fdStat.size < pathStat.size) {
        throw new SourceLostError("Source file shrunk before live tailing started");
      }
      let maxObservedSize = Math.max(minRequiredSize, pathStat.size, fdStat.size);
      if (this.expectedPrefixSha256 !== undefined) {
        const prefixBytes = this.expectedPrefixBytes ?? this.explicitStartOffset ?? 0;
        if (
          !Number.isSafeInteger(prefixBytes) ||
          prefixBytes < 0 ||
          pathStat.size < prefixBytes ||
          fdStat.size < prefixBytes
        ) {
          throw new SourceLostError("Source file prefix length mismatch before live tailing started");
        }
        maxObservedSize = Math.max(maxObservedSize, prefixBytes);
        const hash = createHash("sha256");
        if (prefixBytes > 0) {
          const verifyBuf = Buffer.allocUnsafe(Math.min(this.chunkSize, prefixBytes));
          let verifiedPos = 0;
          while (verifiedPos < prefixBytes) {
            const toRead = Math.min(verifyBuf.length, prefixBytes - verifiedPos);
            let n: number;
            try {
              n = this.readFn(fd, verifyBuf, 0, toRead, verifiedPos);
            } catch {
              throw new SourceLostError("Source file unreadable while verifying handoff prefix");
            }
            if (n <= 0 || n > toRead) {
              throw new SourceLostError("Source file truncated while verifying handoff prefix");
            }
            hash.update(verifyBuf.subarray(0, n));
            verifiedPos += n;
          }
          const postVerifyStat = this.fstatFn(fd);
          const requiredPostVerifySize = this.failOnShrink
            ? maxObservedSize
            : Math.max(minRequiredSize, prefixBytes);
          if (
            !postVerifyStat.isFile() ||
            postVerifyStat.nlink === 0 ||
            postVerifyStat.dev !== fdStat.dev ||
            postVerifyStat.ino !== fdStat.ino ||
            postVerifyStat.size < requiredPostVerifySize
          ) {
            throw new SourceLostError("Source file changed while verifying handoff prefix");
          }
          maxObservedSize = Math.max(maxObservedSize, postVerifyStat.size);
        }
        const actualDigest = hash.digest("hex");
        if (!sha256HexEqual(actualDigest, this.expectedPrefixSha256)) {
          throw new SourceLostError("Source file prefix digest mismatch before live tailing started");
        }
      }
      this.pinnedDev = fdStat.dev;
      this.pinnedIno = fdStat.ino;
      this.fd = fd;
      if (this.explicitStartOffset !== undefined) {
        this.offset = Math.max(0, this.explicitStartOffset);
      } else {
        this.offset = this.startFrom === "start" ? 0 : fdStat.size;
      }
      this.minObservedSize = Math.max(this.minObservedSize, this.offset, maxObservedSize);
      this.pendingLineStartOffset =
        this.pendingBytes > 0 ? Math.max(0, this.offset - this.pendingBytes) : undefined;
    } catch (err) {
      try {
        closeSync(fd);
      } catch {
        // ignore close failure
      }
      throw err;
    }
  }

  start(onLine: (line: string, meta: JsonlLineMeta) => void, onError?: (err: Error) => void): () => void {
    this.stopped = false;

    const failLost = (reason: string) => {
      this.stop();
      onError?.(new SourceLostError(reason));
    };

    const failOversizedLine = () => {
      this.stop();
      onError?.(new JsonlLineTooLongError(this.maxLineBytes));
    };

    const drain = () => {
      if (this.stopped) {
        return;
      }
      try {
        if (this.fd === undefined) {
          try {
            this.openPinnedFd();
          } catch (err) {
            if (err instanceof SourceLostError) {
              failLost(err.message);
              return;
            }
            if ((err as NodeJS.ErrnoException)?.code === "ENOENT") {
              return;
            }
            throw err;
          }
        }

        const fdStat = this.fstatFn(this.fd!);
        if (!fdStat.isFile() || fdStat.nlink === 0) {
          failLost("Source file was unlinked during live tailing");
          return;
        }
        if (fdStat.ino !== this.pinnedIno || fdStat.dev !== this.pinnedDev) {
          failLost("Source file descriptor identity mismatch during live tailing");
          return;
        }

        let pathStat;
        try {
          pathStat = this.lstatFn(this.filePath);
        } catch (err) {
          const code = (err as NodeJS.ErrnoException)?.code;
          if (code === "ENOENT" || code === "ENOTDIR") {
            failLost("Source file disappeared during live tailing");
            return;
          }
          throw err;
        }
        if (pathStat.isSymbolicLink() || !pathStat.isFile()) {
          failLost("Source file became a symlink or non-file; stopped tailing");
          return;
        }
        if (pathStat.ino !== this.pinnedIno || pathStat.dev !== this.pinnedDev) {
          failLost("Source file identity changed during live tailing; stopped for safety");
          return;
        }

        const shrinkFloor = Math.max(this.offset, this.minObservedSize);
        if (fdStat.size < shrinkFloor) {
          if (this.failOnShrink) {
            failLost("Source file shrunk or rotated during live tailing");
            return;
          }
          this.offset = 0;
          this.minObservedSize = fdStat.size;
          this.pendingChunks = [];
          this.pendingBytes = 0;
          this.pendingLineStartOffset = undefined;
        }
        this.minObservedSize = Math.max(this.minObservedSize, fdStat.size);
        if (pathStat.size < Math.max(this.offset, this.minObservedSize)) {
          if (this.failOnShrink) {
            failLost("Source file shrunk or rotated during live tailing");
            return;
          }
          this.offset = 0;
          this.minObservedSize = pathStat.size;
          this.pendingChunks = [];
          this.pendingBytes = 0;
          this.pendingLineStartOffset = undefined;
          return;
        }
        this.minObservedSize = Math.max(this.minObservedSize, pathStat.size);
        const targetSize = fdStat.size;
        if (targetSize <= this.offset) {
          return;
        }

        const readBuf = Buffer.allocUnsafe(Math.min(this.chunkSize, targetSize - this.offset));
        while (!this.stopped && this.fd !== undefined && this.offset < targetSize) {
          const readStartOffset = this.offset;
          const toRead = Math.min(readBuf.length, targetSize - readStartOffset);
          const bytesRead = this.readFn(this.fd, readBuf, 0, toRead, readStartOffset);
          if (bytesRead < toRead && this.failOnShrink) {
            const postReadStat = this.fstatFn(this.fd);
            if (!postReadStat.isFile() || postReadStat.nlink === 0) {
              failLost("Source file was unlinked during live tailing");
              return;
            }
            if (postReadStat.ino !== this.pinnedIno || postReadStat.dev !== this.pinnedDev) {
              failLost("Source file descriptor identity mismatch during live tailing");
              return;
            }
            if (postReadStat.size < Math.max(this.offset, this.minObservedSize)) {
              failLost("Source file shrunk or rotated during live tailing");
              return;
            }
            this.minObservedSize = Math.max(this.minObservedSize, postReadStat.size);
          }
          if (bytesRead <= 0) {
            break;
          }

          const incoming = readBuf.subarray(0, bytesRead);
          let cursor = 0;
          let nlIdx = incoming.indexOf(0x0a, cursor);
          while (!this.stopped && nlIdx !== -1) {
            const segmentLen = nlIdx - cursor;
            const lineEndOffset = readStartOffset + nlIdx + 1;

            if (this.pendingBytes + segmentLen > this.maxLineBytes) {
              // Fail closed immediately without advancing past the oversized record or
              // delivering any subsequent lines under potentially stale parser state.
              failOversizedLine();
              return;
            }

            let lineBuf: Buffer;
            let lineStartOffset: number;
            if (this.pendingChunks.length > 0) {
              lineStartOffset = this.pendingLineStartOffset ?? readStartOffset;
              const segment = incoming.subarray(cursor, nlIdx);
              if (segment.length > 0) {
                this.pendingChunks.push(segment);
                this.pendingBytes += segment.length;
              }
              lineBuf =
                this.pendingChunks.length === 1
                  ? this.pendingChunks[0]!
                  : Buffer.concat(this.pendingChunks, this.pendingBytes);
              this.pendingChunks = [];
              this.pendingBytes = 0;
              this.pendingLineStartOffset = undefined;
            } else {
              lineStartOffset = readStartOffset + cursor;
              lineBuf = incoming.subarray(cursor, nlIdx);
            }

            let lineEnd = lineBuf.length;
            if (lineEnd > 0 && lineBuf[lineEnd - 1] === 0x0d) {
              lineEnd -= 1;
            }
            const trimmed = lineBuf.subarray(0, lineEnd).toString("utf8").trim();
            this.offset = lineEndOffset;
            this.minObservedSize = Math.max(this.minObservedSize, this.offset);
            if (trimmed) {
              onLine(trimmed, { startOffset: lineStartOffset, endOffset: lineEndOffset });
              if (this.stopped) {
                return;
              }
            }

            cursor = nlIdx + 1;
            nlIdx = incoming.indexOf(0x0a, cursor);
          }

          if (this.stopped) {
            return;
          }

          if (cursor < incoming.length) {
            const tailLen = incoming.length - cursor;
            if (this.pendingBytes + tailLen > this.maxLineBytes) {
              // Bound memory immediately and fail closed: do not silently skip an oversized
              // record and continue delivering subsequent lines with stale parser state.
              failOversizedLine();
              return;
            }
            if (this.pendingChunks.length === 0) {
              this.pendingLineStartOffset = readStartOffset + cursor;
            }
            // Copy out of reused readBuf before the next chunk overwrites it.
            const tail = Buffer.from(incoming.subarray(cursor));
            this.pendingChunks.push(tail);
            this.pendingBytes += tail.length;
          }

          this.offset = readStartOffset + bytesRead;
          this.minObservedSize = Math.max(this.minObservedSize, this.offset);
        }
      } catch (err) {
        const error = err instanceof Error ? err : new Error(String(err));
        if ((error as NodeJS.ErrnoException).code !== "ENOENT") {
          onError?.(error);
        }
      }
    };

    // Immediate drain in case startFrom === "start" or lines arrived before start()
    drain();

    if (!this.stopped) {
      try {
        this.watcher = watch(this.filePath, () => {
          drain();
        });
        this.watcher.on("error", (err) => {
          onError?.(err instanceof Error ? err : new Error(String(err)));
        });
      } catch {
        // Fallback to polling only if fs.watch cannot attach
      }

      this.timer = setInterval(drain, this.pollIntervalMs);
      this.timer.unref?.();
    }

    return () => {
      this.stop();
    };
  }

  stop(): void {
    this.stopped = true;
    this.pendingChunks = [];
    this.pendingBytes = 0;
    this.pendingLineStartOffset = undefined;
    if (this.watcher) {
      this.watcher.close();
      this.watcher = undefined;
    }
    if (this.timer) {
      clearInterval(this.timer);
      this.timer = undefined;
    }
    if (this.fd !== undefined) {
      const fd = this.fd;
      this.fd = undefined;
      try {
        closeSync(fd);
      } catch {
        // ignore close error
      }
    }
  }
}
