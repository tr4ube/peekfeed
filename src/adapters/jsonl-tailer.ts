import { closeSync, constants, fstatSync, lstatSync, openSync, readSync, watch, type FSWatcher } from "node:fs";

export class SourceLostError extends Error {
  readonly code = "source_lost" as const;

  constructor(message: string) {
    super(message);
    this.name = "SourceLostError";
  }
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
  /** Stop with SourceLostError if file shrinks below current offset (default: true). */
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
  private readonly failOnShrink: boolean;
  private readonly strictPin: boolean;
  private offset = 0;
  private remainder: Buffer = Buffer.alloc(0);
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
    this.failOnShrink = options.failOnShrink ?? true;
    this.pinnedDev = options.pinnedDev;
    this.pinnedIno = options.pinnedIno;
    this.strictPin = options.pinnedDev !== undefined || options.pinnedIno !== undefined;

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
      this.pinnedDev = fdStat.dev;
      this.pinnedIno = fdStat.ino;
      this.fd = fd;
      if (this.explicitStartOffset !== undefined) {
        if (this.explicitStartOffset > fdStat.size) {
          throw new SourceLostError("Source file shrunk before live tailing started");
        }
        this.offset = Math.max(0, this.explicitStartOffset);
      } else {
        this.offset = this.startFrom === "start" ? 0 : fdStat.size;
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

        if (fdStat.size < this.offset) {
          if (this.failOnShrink) {
            failLost("Source file shrunk or rotated during live tailing");
            return;
          }
          this.offset = 0;
          this.remainder = Buffer.alloc(0);
        }
        if (fdStat.size === this.offset) {
          return;
        }

        const bytesToRead = fdStat.size - this.offset;
        const buffer = Buffer.alloc(bytesToRead);
        const bytesRead = readSync(this.fd!, buffer, 0, bytesToRead, this.offset);
        if (bytesRead <= 0) {
          return;
        }
        this.offset += bytesRead;

        const incoming = buffer.subarray(0, bytesRead);
        const combined =
          this.remainder.length > 0 ? Buffer.concat([this.remainder, incoming]) : incoming;

        const lines: string[] = [];
        let lineStart = 0;
        let newlineIdx = combined.indexOf(0x0a, lineStart);
        while (newlineIdx !== -1) {
          let lineEnd = newlineIdx;
          if (lineEnd > lineStart && combined[lineEnd - 1] === 0x0d) {
            lineEnd -= 1;
          }
          lines.push(combined.subarray(lineStart, lineEnd).toString("utf8"));
          lineStart = newlineIdx + 1;
          newlineIdx = combined.indexOf(0x0a, lineStart);
        }

        this.remainder =
          lineStart < combined.length ? Buffer.from(combined.subarray(lineStart)) : Buffer.alloc(0);

        for (const rawLine of lines) {
          const trimmed = rawLine.trim();
          if (trimmed) {
            onLine(trimmed);
          }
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
