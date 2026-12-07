import { createHash } from "node:crypto";
import {
  closeSync,
  constants,
  fstatSync,
  lstatSync,
  openSync,
  readFileSync,
  readSync,
  watch,
  type FSWatcher,
  type Stats,
} from "node:fs";

export class SourceLostError extends Error {
  readonly code = "source_lost" as const;

  constructor(message: string) {
    super(message);
    this.name = "SourceLostError";
  }
}

export interface PinnedFileReadOptions {
  /** Expected device ID verified via fstat on the open fd. */
  pinnedDev?: number;
  /** Expected inode verified via fstat on the open fd. */
  pinnedIno?: number;
}

export interface PinnedFileReadResult {
  raw: Buffer;
  stat: Stats;
}

/**
 * Opens a regular transcript file with O_RDONLY | O_NONBLOCK | O_NOFOLLOW, verifies fstat
 * identity against the pathname and optional (dev, ino) pins, and reads directly from the
 * verified file descriptor. Fails closed with SourceLostError on symlink, non-file, unlink,
 * missing pinned file, or identity change before/during the read.
 */
export function readPinnedFile(
  filePath: string,
  options: PinnedFileReadOptions = {},
): PinnedFileReadResult {
  const strictPin = options.pinnedDev !== undefined || options.pinnedIno !== undefined;
  let pathStat: Stats;
  try {
    pathStat = lstatSync(filePath);
  } catch (err) {
    if (strictPin && (err as NodeJS.ErrnoException)?.code === "ENOENT") {
      throw new SourceLostError("Source file disappeared before history read");
    }
    throw err;
  }
  if (pathStat.isSymbolicLink() || !pathStat.isFile()) {
    throw new SourceLostError("Source file is a symlink or non-file");
  }
  if (options.pinnedDev !== undefined && pathStat.dev !== options.pinnedDev) {
    throw new SourceLostError("Source file device does not match pin");
  }
  if (options.pinnedIno !== undefined && pathStat.ino !== options.pinnedIno) {
    throw new SourceLostError("Source file inode does not match pin");
  }

  let fd: number;
  try {
    fd = openSync(
      filePath,
      constants.O_RDONLY | (constants.O_NONBLOCK ?? 0) | (constants.O_NOFOLLOW ?? 0),
    );
  } catch (err) {
    const code = (err as NodeJS.ErrnoException)?.code;
    if (code === "ELOOP") {
      throw new SourceLostError("Source file is a symlink or non-file");
    }
    if (strictPin && code === "ENOENT") {
      throw new SourceLostError("Source file disappeared before history read");
    }
    throw err;
  }

  try {
    const fdStat = fstatSync(fd);
    if (!fdStat.isFile() || fdStat.dev !== pathStat.dev || fdStat.ino !== pathStat.ino) {
      throw new SourceLostError("Source file identity changed during history read");
    }
    if (options.pinnedDev !== undefined && fdStat.dev !== options.pinnedDev) {
      throw new SourceLostError("Source file device does not match pin");
    }
    if (options.pinnedIno !== undefined && fdStat.ino !== options.pinnedIno) {
      throw new SourceLostError("Source file inode does not match pin");
    }
    if (fdStat.nlink === 0) {
      throw new SourceLostError("Source file has been unlinked");
    }

    const raw = readFileSync(fd);

    let afterStat: Stats;
    try {
      afterStat = lstatSync(filePath);
    } catch (err) {
      if ((err as NodeJS.ErrnoException)?.code === "ENOENT") {
        throw new SourceLostError("Source file disappeared during history read");
      }
      throw err;
    }
    if (
      afterStat.isSymbolicLink() ||
      !afterStat.isFile() ||
      afterStat.dev !== fdStat.dev ||
      afterStat.ino !== fdStat.ino
    ) {
      throw new SourceLostError("Source file identity changed during history read");
    }

    return { raw, stat: fdStat };
  } finally {
    closeSync(fd);
  }
}

export interface ObservedByteFingerprint {
  /** Starting byte offset of the observed byte range on the source inode. */
  offset: number;
  /** Exact byte length of the observed byte range (must be > 0). */
  length: number;
  /** Lowercase hex SHA-256 digest of the bytes at [offset, offset + length). */
  sha256: string;
}

const COMPLETE_TAIL_FINGERPRINT_BYTES = 4096;

/**
 * Computes a SHA-256 fingerprint for the exact byte range `[offset, offset + length)`.
 */
export function computeByteFingerprint(
  raw: Buffer,
  offset: number,
  length = raw.length - offset,
): ObservedByteFingerprint | undefined {
  if (offset < 0 || length <= 0 || offset + length > raw.length) {
    return undefined;
  }
  return {
    offset,
    length,
    sha256: createHash("sha256").update(raw.subarray(offset, offset + length)).digest("hex"),
  };
}

/**
 * Computes an observed byte fingerprint for a history-to-live handoff.
 * When `handoffOffset < raw.length` (incomplete trailing bytes), fingerprints the exact
 * trailing byte range `[handoffOffset, raw.length)`. Otherwise fingerprints up to the
 * last 4 KiB of the observed history so an in-place same-inode rewrite fails closed.
 */
export function computeHistoryObservedFingerprint(
  raw: Buffer,
  handoffOffset: number,
): ObservedByteFingerprint | undefined {
  if (raw.length === 0) {
    return undefined;
  }
  if (handoffOffset >= 0 && handoffOffset < raw.length) {
    return computeByteFingerprint(raw, handoffOffset, raw.length - handoffOffset);
  }
  const tailLength = Math.min(raw.length, COMPLETE_TAIL_FINGERPRINT_BYTES);
  return computeByteFingerprint(raw, raw.length - tailLength, tailLength);
}

function hashFdRange(fd: number, offset: number, length: number): string | null {
  if (offset < 0 || length <= 0) {
    return null;
  }
  const hash = createHash("sha256");
  const chunkSize = Math.min(length, 64 * 1024);
  const buf = Buffer.allocUnsafe(chunkSize);
  let remaining = length;
  let pos = offset;
  while (remaining > 0) {
    const toRead = Math.min(remaining, chunkSize);
    const n = readSync(fd, buf, 0, toRead, pos);
    if (n <= 0) {
      return null;
    }
    hash.update(buf.subarray(0, n));
    pos += n;
    remaining -= n;
  }
  return hash.digest("hex");
}

export interface JsonlTailerOptions {
  /** Start reading from byte 0 ("start") or current EOF ("end"). Defaults to "end". */
  startFrom?: "start" | "end";
  /** Fallback poll interval in ms in case fs.watch misses rapid appends. Defaults to 300ms. */
  pollIntervalMs?: number;
  /** Expected device ID for strict open-fd pinning. */
  pinnedDev?: number;
  /** Expected inode for strict open-fd pinning. */
  pinnedIno?: number;
  /** Explicit starting byte offset (overrides startFrom when provided). */
  startOffset?: number;
  /** Minimum byte length already observed on this inode (e.g., from readHistory()). */
  observedByteLength?: number;
  /** Cryptographic fingerprint of bytes already observed on this inode, verified on open and initial drain. */
  observedFingerprint?: ObservedByteFingerprint;
  /** Stop with SourceLostError if file shrinks below current offset or observedByteLength (default: true). */
  failOnShrink?: boolean;
}

/**
 * Tails a newline-delimited JSON file incrementally from a single pinned open file descriptor.
 * Opens with O_RDONLY | O_NOFOLLOW | O_NONBLOCK, verifies fstat dev/ino against pin,
 * and stops with SourceLostError on inode/dev change, symlink swap, nlink === 0, or shrink.
 */
export class JsonlFileTailer {
  private readonly filePath: string;
  private readonly pollIntervalMs: number;
  private readonly startFrom: "start" | "end";
  private readonly explicitStartOffset?: number;
  private readonly observedFingerprint?: ObservedByteFingerprint;
  private readonly failOnShrink: boolean;
  private readonly strictPin: boolean;
  private offset = 0;
  private observedSize: number;
  private pendingFingerprintCheck: boolean;
  private pendingChunks: Buffer[] = [];
  private pendingBytes = 0;
  private fd?: number;
  private pinnedDev?: number;
  private pinnedIno?: number;
  private watcher?: FSWatcher;
  private timer?: ReturnType<typeof setInterval>;
  private stopped = false;

  constructor(filePath: string, options: JsonlTailerOptions = {}) {
    this.filePath = filePath;
    this.pollIntervalMs = options.pollIntervalMs ?? 300;
    this.startFrom = options.startFrom ?? "end";
    this.explicitStartOffset = options.startOffset;
    this.observedFingerprint = options.observedFingerprint;
    this.pendingFingerprintCheck = options.observedFingerprint !== undefined;
    const fingerprintEnd = options.observedFingerprint
      ? Math.max(0, options.observedFingerprint.offset + options.observedFingerprint.length)
      : 0;
    this.observedSize = Math.max(
      0,
      options.observedByteLength ?? 0,
      options.startOffset ?? 0,
      fingerprintEnd,
    );
    this.failOnShrink = options.failOnShrink ?? true;
    this.pinnedDev = options.pinnedDev;
    this.pinnedIno = options.pinnedIno;
    this.strictPin = options.pinnedDev !== undefined || options.pinnedIno !== undefined;

    try {
      this.openPinnedFd();
    } catch (err) {
      if (this.strictPin) {
        if ((err as NodeJS.ErrnoException)?.code === "ENOENT") {
          throw new SourceLostError("Source file disappeared before live tailing");
        }
        throw err;
      }
      if (err instanceof SourceLostError) {
        throw err;
      }
      // Allow deferred open when tailing a not-yet-created file without an explicit pin.
      if ((err as NodeJS.ErrnoException)?.code !== "ENOENT") {
        // Leave fd undefined so start() reports on first drain.
      }
    }
  }

  get isOpen(): boolean {
    return this.fd !== undefined;
  }

  get byteOffset(): number {
    return this.offset;
  }

  get pendingByteLength(): number {
    return this.pendingBytes;
  }

  get observedByteLength(): number {
    return this.observedSize;
  }

  get openedDev(): number | undefined {
    return this.pinnedDev;
  }

  get openedIno(): number | undefined {
    return this.pinnedIno;
  }

  /**
   * Returns a cryptographic fingerprint for the currently buffered incomplete trailing bytes,
   * or (when no incomplete bytes are buffered) up to the last 4 KiB read from the open fd.
   * Call before `stop()` when capturing a retry checkpoint.
   */
  getTrailingFingerprint(): ObservedByteFingerprint | undefined {
    if (this.pendingBytes > 0) {
      const offset = Math.max(0, this.offset - this.pendingBytes);
      const hash = createHash("sha256");
      for (const chunk of this.pendingChunks) {
        hash.update(chunk);
      }
      return {
        offset,
        length: this.pendingBytes,
        sha256: hash.digest("hex"),
      };
    }
    if (this.fd !== undefined && this.offset > 0) {
      const tailLength = Math.min(this.offset, COMPLETE_TAIL_FINGERPRINT_BYTES);
      const offset = this.offset - tailLength;
      try {
        const sha256 = hashFdRange(this.fd, offset, tailLength);
        if (sha256 !== null) {
          return { offset, length: tailLength, sha256 };
        }
      } catch {
        // Fall through to any previously verified fingerprint.
      }
    }
    return this.observedFingerprint;
  }

  private verifyObservedFingerprintOnFd(fd: number, fdSize: number): void {
    const fp = this.observedFingerprint;
    if (fp === undefined) {
      return;
    }
    if (fp.offset < 0 || fp.length <= 0) {
      throw new SourceLostError("Source file observed fingerprint is invalid");
    }
    if (fdSize < fp.offset + fp.length) {
      throw new SourceLostError("Source file shrunk before live tailing started");
    }
    const actualHash = hashFdRange(fd, fp.offset, fp.length);
    if (actualHash !== fp.sha256) {
      throw new SourceLostError("Source file content changed before live tailing started");
    }
  }

  private openPinnedFd(): void {
    const pathStat = lstatSync(this.filePath);
    if (pathStat.isSymbolicLink() || !pathStat.isFile()) {
      throw new SourceLostError("Source file is a symlink or non-file");
    }
    const fd = openSync(
      this.filePath,
      constants.O_RDONLY | constants.O_NONBLOCK | (constants.O_NOFOLLOW ?? 0),
    );
    try {
      const fdStat = fstatSync(fd);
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
      let nextOffset: number;
      if (this.explicitStartOffset !== undefined) {
        if (this.explicitStartOffset > fdStat.size) {
          throw new SourceLostError("Source file shrunk before live tailing started");
        }
        nextOffset = Math.max(0, this.explicitStartOffset);
      } else {
        nextOffset = this.startFrom === "start" ? 0 : fdStat.size;
      }
      if (this.failOnShrink && fdStat.size < this.observedSize) {
        throw new SourceLostError("Source file shrunk before live tailing started");
      }
      this.verifyObservedFingerprintOnFd(fd, fdStat.size);
      this.pinnedDev = fdStat.dev;
      this.pinnedIno = fdStat.ino;
      this.fd = fd;
      this.offset = nextOffset;
      this.observedSize = Math.max(this.observedSize, fdStat.size, nextOffset);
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

    const failLost = (reason: string) => {
      this.stop();
      onError?.(new SourceLostError(reason));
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
              if (this.strictPin) {
                failLost("Source file disappeared before live tailing");
              }
              return;
            }
            throw err;
          }
        }

        const fdStat = fstatSync(this.fd!);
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
          pathStat = lstatSync(this.filePath);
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

        const expectedMinSize = Math.max(this.offset, this.observedSize);
        if (fdStat.size < expectedMinSize) {
          if (this.failOnShrink) {
            failLost("Source file shrunk or rotated during live tailing");
            return;
          }
          this.offset = 0;
          this.observedSize = fdStat.size;
          this.pendingChunks = [];
          this.pendingBytes = 0;
        } else if (fdStat.size > this.observedSize) {
          this.observedSize = fdStat.size;
        }
        if (
          this.pendingFingerprintCheck &&
          this.observedFingerprint !== undefined &&
          (fdStat.size === this.offset || this.observedFingerprint.offset < this.offset)
        ) {
          try {
            this.verifyObservedFingerprintOnFd(this.fd!, fdStat.size);
          } catch (err) {
            if (err instanceof SourceLostError) {
              failLost(err.message);
              return;
            }
            throw err;
          }
          this.pendingFingerprintCheck = false;
        }
        if (fdStat.size === this.offset) {
          return;
        }

        const bytesToRead = fdStat.size - this.offset;
        const buffer = Buffer.alloc(bytesToRead);
        const bytesRead = readSync(this.fd!, buffer, 0, bytesToRead, this.offset);
        if (bytesRead < bytesToRead && this.failOnShrink) {
          const afterReadStat = fstatSync(this.fd!);
          if (afterReadStat.size < Math.max(this.offset, this.observedSize)) {
            failLost("Source file shrunk or rotated during live tailing");
            return;
          }
        }
        if (bytesRead <= 0) {
          return;
        }
        if (this.pendingFingerprintCheck && this.observedFingerprint !== undefined) {
          const fp = this.observedFingerprint;
          const relStart = fp.offset - this.offset;
          const relEnd = relStart + fp.length;
          if (relStart < 0) {
            try {
              this.verifyObservedFingerprintOnFd(
                this.fd!,
                Math.max(fdStat.size, this.offset + bytesRead),
              );
            } catch (err) {
              if (err instanceof SourceLostError) {
                failLost(err.message);
                return;
              }
              throw err;
            }
          } else if (relEnd > bytesRead) {
            failLost("Source file shrunk or changed before live tailing started");
            return;
          } else {
            const actualHash = createHash("sha256")
              .update(buffer.subarray(relStart, relEnd))
              .digest("hex");
            if (actualHash !== fp.sha256) {
              failLost("Source file content changed before live tailing started");
              return;
            }
          }
          this.pendingFingerprintCheck = false;
        }
        this.offset += bytesRead;
        if (this.offset > this.observedSize) {
          this.observedSize = this.offset;
        }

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
        if ((error as NodeJS.ErrnoException).code === "ENOENT") {
          if (this.strictPin) {
            failLost("Source file disappeared during live tailing");
          }
        } else {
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
