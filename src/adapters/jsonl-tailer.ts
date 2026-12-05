import { closeSync, constants, fstatSync, lstatSync, openSync, readSync, watch, type FSWatcher } from "node:fs";

export interface JsonlTailerOptions {
  /** Start reading from byte 0 ("start") or current EOF ("end"). Defaults to "end". */
  startFrom?: "start" | "end";
  /** Fallback poll interval in ms in case fs.watch misses rapid appends. Defaults to 300ms. */
  pollIntervalMs?: number;
}

/**
 * Tails a newline-delimited JSON file incrementally, handling partial line writes,
 * file truncation, and platforms where fs.watch events may coalesce.
 * Pins file identity (dev/ino) and refuses symlinks to prevent live TOCTOU file swaps.
 */
export class JsonlFileTailer {
  private readonly filePath: string;
  private readonly pollIntervalMs: number;
  private offset = 0;
  private remainder = "";
  private pinnedDev?: number;
  private pinnedIno?: number;
  private watcher?: FSWatcher;
  private timer?: ReturnType<typeof setInterval>;
  private stopped = false;

  constructor(filePath: string, options: JsonlTailerOptions = {}) {
    this.filePath = filePath;
    this.pollIntervalMs = options.pollIntervalMs ?? 300;
    try {
      const st = lstatSync(filePath);
      if (!st.isSymbolicLink() && st.isFile()) {
        this.pinnedDev = st.dev;
        this.pinnedIno = st.ino;
        if (options.startFrom !== "start") {
          this.offset = st.size;
        }
      }
    } catch {
      this.offset = 0;
    }
  }

  start(onLine: (line: string) => void, onError?: (err: Error) => void): () => void {
    this.stopped = false;

    const drain = () => {
      if (this.stopped) {
        return;
      }
      try {
        const stats = lstatSync(this.filePath);
        if (stats.isSymbolicLink() || !stats.isFile()) {
          this.stop();
          onError?.(new Error("Source file became a symlink or non-file; stopped tailing"));
          return;
        }
        if (this.pinnedIno === undefined) {
          this.pinnedDev = stats.dev;
          this.pinnedIno = stats.ino;
        } else if (stats.ino !== this.pinnedIno || stats.dev !== this.pinnedDev) {
          this.stop();
          onError?.(new Error("Source file identity changed during live tailing; stopped for safety"));
          return;
        }
        if (stats.size < this.offset) {
          // File rotated or truncated
          this.offset = 0;
          this.remainder = "";
        }
        if (stats.size === this.offset) {
          return;
        }

        const bytesToRead = stats.size - this.offset;
        const buffer = Buffer.alloc(bytesToRead);
        const fd = openSync(
          this.filePath,
          constants.O_RDONLY | constants.O_NONBLOCK | (constants.O_NOFOLLOW ?? 0),
        );
        let bytesRead = 0;
        try {
          const fdStat = fstatSync(fd);
          if (!fdStat.isFile() || fdStat.ino !== this.pinnedIno || fdStat.dev !== this.pinnedDev) {
            this.stop();
            onError?.(new Error("Source file descriptor mismatch during live tailing; stopped for safety"));
            return;
          }
          bytesRead = readSync(fd, buffer, 0, bytesToRead, this.offset);
        } finally {
          closeSync(fd);
        }

        if (bytesRead <= 0) {
          return;
        }
        this.offset += bytesRead;

        const chunk = this.remainder + buffer.subarray(0, bytesRead).toString("utf8");
        const lines = chunk.split(/\r?\n/);
        this.remainder = lines.pop() ?? "";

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

    try {
      this.watcher = watch(this.filePath, () => {
        drain();
      });
      this.watcher.on("error", (err) => {
        onError?.(err instanceof Error ? err : new Error(String(err)));
      });
    } catch {
      // Fallback to polling only if the file does not exist yet
    }

    this.timer = setInterval(drain, this.pollIntervalMs);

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
  }
}
