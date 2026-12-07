import {
  closeSync,
  constants,
  fstatSync,
  lstatSync,
  openSync,
  readSync,
  watch,
  type BigIntStats,
  type FSWatcher,
} from "node:fs";
import { parseExactStatId, parseExactStatSize, type FileStatId } from "./stat-id.ts";

export class SourceLostError extends Error {
  readonly code = "source_lost" as const;

  constructor(message: string) {
    super(message);
    this.name = "SourceLostError";
  }
}

export interface ReadPinnedJsonlOptions {
  /** Expected device ID for strict open-fd pinning. */
  pinnedDev?: FileStatId;
  /** Expected inode for strict open-fd pinning. */
  pinnedIno?: FileStatId;
}

export interface ReadPinnedJsonlResult {
  content: Buffer;
  bytesRead: number;
  dev: bigint;
  ino: bigint;
}

/**
 * Safely reads a regular JSONL file from an open descriptor opened with
 * `O_RDONLY | O_NONBLOCK | O_NOFOLLOW`, rejecting symlinks, non-files,
 * unlinked files, `(dev, ino)` pin mismatches, and mid-read rotation.
 */
export function readPinnedJsonlFile(
  filePath: string,
  options: ReadPinnedJsonlOptions = {},
): ReadPinnedJsonlResult {
  const strictPin = options.pinnedDev !== undefined || options.pinnedIno !== undefined;
  const expectedDev = options.pinnedDev !== undefined ? parseExactStatId(options.pinnedDev) : undefined;
  if (options.pinnedDev !== undefined && expectedDev === undefined) {
    throw new SourceLostError("Source file device pin is invalid or lost precision");
  }
  const expectedIno = options.pinnedIno !== undefined ? parseExactStatId(options.pinnedIno) : undefined;
  if (options.pinnedIno !== undefined && expectedIno === undefined) {
    throw new SourceLostError("Source file inode pin is invalid or lost precision");
  }

  let pathStat: BigIntStats;
  try {
    pathStat = lstatSync(filePath, { bigint: true });
  } catch (err) {
    if (strictPin && (err as NodeJS.ErrnoException)?.code === "ENOENT") {
      throw new SourceLostError("Source file disappeared before history read");
    }
    throw err;
  }
  if (pathStat.isSymbolicLink() || !pathStat.isFile()) {
    throw new SourceLostError("Source file is a symlink or non-file");
  }

  let fd: number;
  try {
    fd = openSync(
      filePath,
      constants.O_RDONLY | constants.O_NONBLOCK | (constants.O_NOFOLLOW ?? 0),
    );
  } catch (err) {
    const code = (err as NodeJS.ErrnoException)?.code;
    if (code === "ELOOP") {
      throw new SourceLostError("Source file is a symlink");
    }
    if (strictPin && code === "ENOENT") {
      throw new SourceLostError("Source file disappeared during open");
    }
    throw err;
  }

  let st: BigIntStats;
  let bytesRead = 0;
  const chunks: Buffer[] = [];
  try {
    st = fstatSync(fd, { bigint: true });
    if (!st.isFile() || st.dev !== pathStat.dev || st.ino !== pathStat.ino) {
      throw new SourceLostError("Source file identity changed during open");
    }
    if (expectedDev !== undefined && st.dev !== expectedDev) {
      throw new SourceLostError("Source file device does not match pin");
    }
    if (expectedIno !== undefined && st.ino !== expectedIno) {
      throw new SourceLostError("Source file inode does not match pin");
    }
    if (st.nlink === 0n) {
      throw new SourceLostError("Source file has been unlinked");
    }
    const fileSize = parseExactStatSize(st.size);
    if (fileSize === undefined) {
      throw new SourceLostError("Source file size exceeds supported range");
    }

    const chunkSize = 65536;
    while (bytesRead < fileSize) {
      const toRead = Math.min(chunkSize, fileSize - bytesRead);
      const buf = Buffer.allocUnsafe(toRead);
      let n: number;
      try {
        n = readSync(fd, buf, 0, toRead, bytesRead);
      } catch (err) {
        if ((err as NodeJS.ErrnoException)?.code === "EINTR") {
          continue;
        }
        throw err;
      }
      if (n <= 0) {
        break;
      }
      chunks.push(buf.subarray(0, n));
      bytesRead += n;
    }

    const postFdStat = fstatSync(fd, { bigint: true });
    if (
      !postFdStat.isFile() ||
      postFdStat.nlink === 0n ||
      postFdStat.dev !== st.dev ||
      postFdStat.ino !== st.ino
    ) {
      throw new SourceLostError("Source file was unlinked or changed during history read");
    }
    let postPathStat: BigIntStats;
    try {
      postPathStat = lstatSync(filePath, { bigint: true });
    } catch (err) {
      if ((err as NodeJS.ErrnoException)?.code === "ENOENT") {
        throw new SourceLostError("Source file disappeared during history read");
      }
      throw err;
    }
    if (
      postPathStat.isSymbolicLink() ||
      !postPathStat.isFile() ||
      postPathStat.dev !== st.dev ||
      postPathStat.ino !== st.ino
    ) {
      throw new SourceLostError("Source file rotated during history read");
    }
  } finally {
    closeSync(fd);
  }

  return {
    content: chunks.length === 0 ? Buffer.alloc(0) : Buffer.concat(chunks, bytesRead),
    bytesRead,
    dev: st.dev,
    ino: st.ino,
  };
}

/**
 * Iterates complete newline-delimited JSON lines in `buffer`, invoking `onLine` for each
 * non-empty trimmed line, and parses a trailing unterminated line only if it is valid JSON.
 * Returns the byte offset where live tailing should resume so an incomplete trailing line
 * is parsed once finished.
 */
export function parseJsonlBufferForHandoff(
  buffer: Buffer,
  onLine: (trimmedLine: string) => void,
): number {
  let cursor = 0;
  let nlIdx = buffer.indexOf(0x0a, cursor);
  while (nlIdx !== -1) {
    let lineEnd = nlIdx;
    if (lineEnd > cursor && buffer[lineEnd - 1] === 0x0d) {
      lineEnd -= 1;
    }
    const trimmed = buffer.subarray(cursor, lineEnd).toString("utf8").trim();
    if (trimmed) {
      onLine(trimmed);
    }
    cursor = nlIdx + 1;
    nlIdx = buffer.indexOf(0x0a, cursor);
  }

  let handoffOffset = buffer.length;
  if (cursor < buffer.length) {
    const trimmed = buffer.subarray(cursor).toString("utf8").trim();
    if (trimmed) {
      let isValidJson = false;
      try {
        JSON.parse(trimmed);
        isValidJson = true;
      } catch {
        isValidJson = false;
      }
      if (isValidJson) {
        onLine(trimmed);
      } else {
        handoffOffset = cursor;
      }
    }
  }
  return handoffOffset;
}

export interface JsonlTailerOptions {
  /** Start reading from byte 0 ("start") or current EOF ("end"). Defaults to "end". */
  startFrom?: "start" | "end";
  /** Fallback poll interval in ms in case fs.watch misses rapid appends. Defaults to 300ms. */
  pollIntervalMs?: number;
  /** Expected device ID for strict open-fd pinning. */
  pinnedDev?: FileStatId;
  /** Expected inode for strict open-fd pinning. */
  pinnedIno?: FileStatId;
  /** Explicit starting byte offset (overrides startFrom when provided). */
  startOffset?: number;
  /** Stop with SourceLostError if file shrinks below current offset (default: true). */
  failOnShrink?: boolean;
}

/**
 * Tails a newline-delimited JSON file incrementally from a single pinned open file descriptor.
 * Opens with O_RDONLY | O_NOFOLLOW | O_NONBLOCK, verifies exact 64-bit fstat dev/ino against pin,
 * and stops with SourceLostError on inode/dev change, symlink swap, nlink === 0, or shrink.
 */
export class JsonlFileTailer {
  private readonly filePath: string;
  private readonly pollIntervalMs: number;
  private readonly startFrom: "start" | "end";
  private readonly explicitStartOffset?: number;
  private readonly failOnShrink: boolean;
  private readonly strictPin: boolean;
  private offset = 0;
  private pendingChunks: Buffer[] = [];
  private pendingBytes = 0;
  private fd?: number;
  private pinnedDev?: bigint;
  private pinnedIno?: bigint;
  private watcher?: FSWatcher;
  private timer?: ReturnType<typeof setInterval>;
  private stopped = false;

  constructor(filePath: string, options: JsonlTailerOptions = {}) {
    this.filePath = filePath;
    this.pollIntervalMs = options.pollIntervalMs ?? 300;
    this.startFrom = options.startFrom ?? "end";
    this.explicitStartOffset = options.startOffset;
    this.failOnShrink = options.failOnShrink ?? true;
    this.strictPin = options.pinnedDev !== undefined || options.pinnedIno !== undefined;

    if (options.pinnedDev !== undefined) {
      const parsedDev = parseExactStatId(options.pinnedDev);
      if (parsedDev === undefined) {
        throw new SourceLostError("Source file device pin is invalid or lost precision");
      }
      this.pinnedDev = parsedDev;
    }
    if (options.pinnedIno !== undefined) {
      const parsedIno = parseExactStatId(options.pinnedIno);
      if (parsedIno === undefined) {
        throw new SourceLostError("Source file inode pin is invalid or lost precision");
      }
      this.pinnedIno = parsedIno;
    }

    try {
      this.openPinnedFd();
    } catch (err) {
      if (this.strictPin) {
        throw err;
      }
      // Allow deferred open when tailing a not-yet-created file without an explicit pin.
      if ((err as NodeJS.ErrnoException)?.code !== "ENOENT") {
        // Leave fd undefined so start() reports on first drain.
      }
    }
  }

  get byteOffset(): number {
    return this.offset;
  }

  get pendingByteLength(): number {
    return this.pendingBytes;
  }

  private openPinnedFd(): void {
    let pathStat: BigIntStats;
    try {
      pathStat = lstatSync(this.filePath, { bigint: true });
    } catch (err) {
      if (this.strictPin && (err as NodeJS.ErrnoException)?.code === "ENOENT") {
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
        throw new SourceLostError("Source file is a symlink");
      }
      if (this.strictPin && code === "ENOENT") {
        throw new SourceLostError("Source file disappeared during open");
      }
      throw err;
    }
    try {
      const fdStat = fstatSync(fd, { bigint: true });
      if (!fdStat.isFile() || fdStat.dev !== pathStat.dev || fdStat.ino !== pathStat.ino) {
        throw new SourceLostError("Source file identity changed during open");
      }
      if (this.pinnedDev !== undefined && fdStat.dev !== this.pinnedDev) {
        throw new SourceLostError("Source file device does not match pin");
      }
      if (this.pinnedIno !== undefined && fdStat.ino !== this.pinnedIno) {
        throw new SourceLostError("Source file inode does not match pin");
      }
      if (fdStat.nlink === 0n) {
        throw new SourceLostError("Source file has been unlinked");
      }
      const fileSize = parseExactStatSize(fdStat.size);
      if (fileSize === undefined) {
        throw new SourceLostError("Source file size exceeds supported range");
      }
      this.pinnedDev = fdStat.dev;
      this.pinnedIno = fdStat.ino;
      this.fd = fd;
      if (this.explicitStartOffset !== undefined) {
        if (this.explicitStartOffset > fileSize) {
          throw new SourceLostError("Source file shrunk before live tailing started");
        }
        this.offset = Math.max(0, this.explicitStartOffset);
      } else {
        this.offset = this.startFrom === "start" ? 0 : fileSize;
      }
    } catch (err) {
      try {
        closeSync(fd);
      } catch {
        // ignore close failure
      }
      throw err;
    }
  }

  start(onLine: (line: string) => void, onError?: (err: Error) => void): () => void {
    this.stopped = false;
    let initialDrain = true;
    let startupError: Error | undefined;

    const reportError = (err: Error) => {
      if (initialDrain) {
        startupError ??= err;
        return;
      }
      onError?.(err);
    };

    const failLost = (reason: string) => {
      this.stop();
      reportError(new SourceLostError(reason));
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

        const fdStat = fstatSync(this.fd!, { bigint: true });
        if (!fdStat.isFile() || fdStat.nlink === 0n) {
          failLost("Source file was unlinked during live tailing");
          return;
        }
        if (fdStat.ino !== this.pinnedIno || fdStat.dev !== this.pinnedDev) {
          failLost("Source file descriptor identity mismatch during live tailing");
          return;
        }
        const fileSize = parseExactStatSize(fdStat.size);
        if (fileSize === undefined) {
          failLost("Source file size exceeds supported range");
          return;
        }

        let pathStat: BigIntStats;
        try {
          pathStat = lstatSync(this.filePath, { bigint: true });
        } catch (err) {
          if ((err as NodeJS.ErrnoException)?.code === "ENOENT") {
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

        if (fileSize < this.offset) {
          if (this.failOnShrink) {
            failLost("Source file shrunk or rotated during live tailing");
            return;
          }
          this.offset = 0;
          this.pendingChunks = [];
          this.pendingBytes = 0;
        }
        if (fileSize === this.offset) {
          return;
        }

        const bytesToRead = fileSize - this.offset;
        const buffer = Buffer.alloc(bytesToRead);
        const bytesRead = readSync(this.fd!, buffer, 0, bytesToRead, this.offset);
        if (bytesRead <= 0) {
          return;
        }
        this.offset += bytesRead;

        const incoming = buffer.subarray(0, bytesRead);
        const lines: string[] = [];
        let cursor = 0;
        let nlIdx = incoming.indexOf(0x0a, cursor);
        while (nlIdx !== -1) {
          let lineBuf: Buffer;
          if (this.pendingChunks.length > 0) {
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
          } else {
            lineBuf = incoming.subarray(cursor, nlIdx);
          }

          let lineEnd = lineBuf.length;
          if (lineEnd > 0 && lineBuf[lineEnd - 1] === 0x0d) {
            lineEnd -= 1;
          }
          lines.push(lineBuf.subarray(0, lineEnd).toString("utf8"));

          cursor = nlIdx + 1;
          nlIdx = incoming.indexOf(0x0a, cursor);
        }

        if (cursor < incoming.length) {
          const tail = Buffer.from(incoming.subarray(cursor));
          this.pendingChunks.push(tail);
          this.pendingBytes += tail.length;
        }

        for (const rawLine of lines) {
          const trimmed = rawLine.trim();
          if (trimmed) {
            onLine(trimmed);
          }
        }
      } catch (err) {
        const error = err instanceof Error ? err : new Error(String(err));
        if ((error as NodeJS.ErrnoException).code !== "ENOENT") {
          reportError(error);
        }
      }
    };

    // Immediate drain in case startFrom === "start" or lines arrived before start()
    drain();
    initialDrain = false;
    if (startupError) {
      this.stop();
      throw startupError;
    }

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
