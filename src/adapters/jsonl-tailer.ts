import { createHash, type Hash } from "node:crypto";
import {
  closeSync,
  constants,
  fstatSync,
  lstatSync,
  openSync,
  readFileSync,
  readSync,
  watch,
  type BigIntStats,
  type FSWatcher,
} from "node:fs";
import {
  parseOptionalFsIdentity,
  statDevBigInt,
  statInoBigInt,
  statNlinkBigInt,
  statSizeNumber,
  toFsIdentityValue,
  type FsIdentityValue,
} from "./fs-identity.ts";

export class SourceLostError extends Error {
  readonly code = "source_lost" as const;

  constructor(message: string) {
    super(message);
    this.name = "SourceLostError";
  }
}

export interface PinnedFsOps {
  lstatSync?: (path: string, options: { bigint: true }) => BigIntStats;
  fstatSync?: (fd: number, options: { bigint: true }) => BigIntStats;
  openSync?: typeof openSync;
  readSync?: typeof readSync;
  readFileSync?: (fd: number) => Buffer;
  closeSync?: typeof closeSync;
}

export function normalizeFsPin(
  value: FsIdentityValue | undefined,
  label = "Source file identity pin",
): bigint | undefined {
  try {
    return parseOptionalFsIdentity(value, label);
  } catch (err) {
    throw new SourceLostError(err instanceof Error ? err.message : `${label} is invalid`);
  }
}

export interface PinnedFileReadOptions {
  /** Expected device ID verified via fstat on the open fd. */
  pinnedDev?: FsIdentityValue;
  /** Expected inode verified via fstat on the open fd. */
  pinnedIno?: FsIdentityValue;
  /** Optional test seam overriding synchronous filesystem calls. */
  fsOps?: PinnedFsOps;
}

export interface PinnedFileReadResult {
  raw: Buffer;
  stat: BigIntStats;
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
  const pinnedDev = normalizeFsPin(options.pinnedDev, "Source file device pin");
  const pinnedIno = normalizeFsPin(options.pinnedIno, "Source file inode pin");
  const strictPin = pinnedDev !== undefined || pinnedIno !== undefined;
  const fsLstat = options.fsOps?.lstatSync ?? lstatSync;
  const fsFstat = options.fsOps?.fstatSync ?? fstatSync;
  const fsOpen = options.fsOps?.openSync ?? openSync;
  const fsReadFile = options.fsOps?.readFileSync ?? readFileSync;
  const fsClose = options.fsOps?.closeSync ?? closeSync;

  let pathStat: BigIntStats;
  try {
    pathStat = fsLstat(filePath, { bigint: true });
  } catch (err) {
    if (strictPin && (err as NodeJS.ErrnoException)?.code === "ENOENT") {
      throw new SourceLostError("Source file disappeared before history read");
    }
    throw err;
  }
  if (pathStat.isSymbolicLink() || !pathStat.isFile()) {
    throw new SourceLostError("Source file is a symlink or non-file");
  }
  const pathDev = statDevBigInt(pathStat);
  const pathIno = statInoBigInt(pathStat);
  const pathSize = statSizeNumber(pathStat);
  if (pinnedDev !== undefined && pathDev !== pinnedDev) {
    throw new SourceLostError("Source file device does not match pin");
  }
  if (pinnedIno !== undefined && pathIno !== pinnedIno) {
    throw new SourceLostError("Source file inode does not match pin");
  }

  let fd: number;
  try {
    fd = fsOpen(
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
    const fdStat = fsFstat(fd, { bigint: true });
    const fdDev = statDevBigInt(fdStat);
    const fdIno = statInoBigInt(fdStat);
    if (!fdStat.isFile() || fdDev !== pathDev || fdIno !== pathIno) {
      throw new SourceLostError("Source file identity changed during history read");
    }
    if (pinnedDev !== undefined && fdDev !== pinnedDev) {
      throw new SourceLostError("Source file device does not match pin");
    }
    if (pinnedIno !== undefined && fdIno !== pinnedIno) {
      throw new SourceLostError("Source file inode does not match pin");
    }
    if (statNlinkBigInt(fdStat) === 0n) {
      throw new SourceLostError("Source file has been unlinked");
    }
    const fdSize = statSizeNumber(fdStat);
    if (fdSize < pathSize) {
      throw new SourceLostError("Source file shrunk before history read");
    }
    let observedSize = Math.max(pathSize, fdSize);

    const raw = fsReadFile(fd);
    if (raw.length < observedSize) {
      throw new SourceLostError("Source file shrunk during history read");
    }
    observedSize = Math.max(observedSize, raw.length);

    let afterStat: BigIntStats;
    try {
      afterStat = fsLstat(filePath, { bigint: true });
    } catch (err) {
      if ((err as NodeJS.ErrnoException)?.code === "ENOENT") {
        throw new SourceLostError("Source file disappeared during history read");
      }
      throw err;
    }
    if (
      afterStat.isSymbolicLink() ||
      !afterStat.isFile() ||
      statDevBigInt(afterStat) !== fdDev ||
      statInoBigInt(afterStat) !== fdIno
    ) {
      throw new SourceLostError("Source file identity changed during history read");
    }
    const afterSize = statSizeNumber(afterStat);
    if (afterSize < observedSize) {
      throw new SourceLostError("Source file shrunk during history read");
    }

    return { raw, stat: afterSize > fdSize ? afterStat : fdStat };
  } finally {
    fsClose(fd);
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

const HASH_CHUNK_BYTES = 64 * 1024;

/**
 * Computes a SHA-256 fingerprint for the exact byte range `[offset, offset + length)`.
 * Updates the hash in bounded 64 KiB chunks.
 */
export function computeByteFingerprint(
  raw: Buffer,
  offset: number,
  length = raw.length - offset,
): ObservedByteFingerprint | undefined {
  if (offset < 0 || length <= 0 || offset + length > raw.length) {
    return undefined;
  }
  const hash = createHash("sha256");
  let pos = offset;
  const end = offset + length;
  while (pos < end) {
    const chunkEnd = Math.min(end, pos + HASH_CHUNK_BYTES);
    hash.update(raw.subarray(pos, chunkEnd));
    pos = chunkEnd;
  }
  return {
    offset,
    length,
    sha256: hash.digest("hex"),
  };
}

/**
 * Computes an observed byte fingerprint for a history-to-live handoff.
 * Fingerprints the full consumed prefix `[0, raw.length)` — including any observed
 * incomplete trailing record bytes — so an in-place same-inode rewrite anywhere in
 * the prefix (such as rewriting initial session metadata) fails closed.
 */
export function computeHistoryObservedFingerprint(
  raw: Buffer,
  _handoffOffset = raw.length,
): ObservedByteFingerprint | undefined {
  if (raw.length === 0) {
    return undefined;
  }
  return computeByteFingerprint(raw, 0, raw.length);
}

function readFdFully(
  fd: number,
  buffer: Buffer,
  length: number,
  position: number,
  fsReadSync: typeof readSync = readSync,
): number {
  let total = 0;
  while (total < length) {
    const toRead = length - total;
    const n = fsReadSync(fd, buffer, total, toRead, position + total);
    if (n <= 0) {
      break;
    }
    total += Math.min(n, toRead);
  }
  return total;
}

function feedFdRangeToHashes(
  fd: number,
  hashes: readonly Hash[],
  offset: number,
  length: number,
  fsReadSync: typeof readSync = readSync,
): boolean {
  if (offset < 0 || length < 0) {
    return false;
  }
  if (length === 0) {
    return true;
  }
  const chunkSize = Math.min(length, HASH_CHUNK_BYTES);
  const buf = Buffer.allocUnsafe(chunkSize);
  let remaining = length;
  let pos = offset;
  while (remaining > 0) {
    const toRead = Math.min(remaining, chunkSize);
    const n = fsReadSync(fd, buf, 0, toRead, pos);
    if (n <= 0) {
      return false;
    }
    const readCount = Math.min(n, toRead);
    const slice = buf.subarray(0, readCount);
    for (const hash of hashes) {
      hash.update(slice);
    }
    pos += readCount;
    remaining -= readCount;
  }
  return true;
}

function feedFdRangeToHash(
  fd: number,
  hash: Hash,
  offset: number,
  length: number,
  fsReadSync: typeof readSync = readSync,
): boolean {
  return feedFdRangeToHashes(fd, [hash], offset, length, fsReadSync);
}

function hashFdRange(
  fd: number,
  offset: number,
  length: number,
  fsReadSync: typeof readSync = readSync,
): string | null {
  if (offset < 0 || length <= 0) {
    return null;
  }
  const hash = createHash("sha256");
  if (!feedFdRangeToHash(fd, hash, offset, length, fsReadSync)) {
    return null;
  }
  return hash.digest("hex");
}

export interface JsonlTailerOptions {
  /** Start reading from byte 0 ("start") or current EOF ("end"). Defaults to "end". */
  startFrom?: "start" | "end";
  /** Fallback poll interval in ms in case fs.watch misses rapid appends. Defaults to 300ms. */
  pollIntervalMs?: number;
  /** Expected device ID for strict open-fd pinning. */
  pinnedDev?: FsIdentityValue;
  /** Expected inode for strict open-fd pinning. */
  pinnedIno?: FsIdentityValue;
  /** Explicit starting byte offset (overrides startFrom when provided). */
  startOffset?: number;
  /** Minimum byte length already observed on this inode (e.g., from readHistory()). */
  observedByteLength?: number;
  /** Cryptographic fingerprint of bytes already observed on this inode, verified on open and initial drain. */
  observedFingerprint?: ObservedByteFingerprint;
  /** Stop with SourceLostError if file shrinks below current offset or observedByteLength (default: true). */
  failOnShrink?: boolean;
  /** Optional test seam overriding synchronous filesystem calls. */
  fsOps?: PinnedFsOps;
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
  private readonly fsOps?: PinnedFsOps;
  private offset = 0;
  private observedSize: number;
  private pendingFingerprintCheck: boolean;
  private rangeHashOffset = 0;
  private rangeHash?: Hash;
  private rangeHashedBytes = 0;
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
    this.fsOps = options.fsOps;
    this.pinnedDev = normalizeFsPin(options.pinnedDev, "Source file device pin");
    this.pinnedIno = normalizeFsPin(options.pinnedIno, "Source file inode pin");
    this.strictPin = this.pinnedDev !== undefined || this.pinnedIno !== undefined;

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

  /**
   * Monotonically incorporates a file size independently verified on the same pinned inode
   * (for example, during adapter startup or live per-line path validation).
   * When `failOnShrink` is enabled, throws `SourceLostError` if `size` is smaller than
   * the highest offset or size already observed by this tailer.
   */
  observeVerifiedSize(size: number): void {
    if (!Number.isFinite(size) || size < 0) {
      throw new SourceLostError("Source file size is invalid");
    }
    const minObserved = Math.max(this.offset, this.observedSize);
    if (size < minObserved) {
      if (this.failOnShrink) {
        throw new SourceLostError("Source file shrunk or rotated during live tailing");
      }
      return;
    }
    if (size > this.observedSize) {
      this.observedSize = size;
    }
  }

  get openedDev(): number | bigint | undefined {
    return this.pinnedDev !== undefined ? toFsIdentityValue(this.pinnedDev) : undefined;
  }

  get openedIno(): number | bigint | undefined {
    return this.pinnedIno !== undefined ? toFsIdentityValue(this.pinnedIno) : undefined;
  }

  get openedDevBigInt(): bigint | undefined {
    return this.pinnedDev;
  }

  get openedInoBigInt(): bigint | undefined {
    return this.pinnedIno;
  }

  /**
   * Returns a cryptographic fingerprint for the tracked observed/consumed byte range
   * `[rangeHashOffset, rangeHashOffset + rangeHashedBytes)` computed incrementally from
   * verified/drained in-memory bytes (never rereading unauthenticated bytes from disk).
   */
  getTrailingFingerprint(): ObservedByteFingerprint | undefined {
    if (this.rangeHash !== undefined && this.rangeHashedBytes > 0) {
      return {
        offset: this.rangeHashOffset,
        length: this.rangeHashedBytes,
        sha256: this.rangeHash.copy().digest("hex"),
      };
    }
    return this.observedFingerprint;
  }

  /**
   * Captures a retry-checkpoint fingerprint from the in-memory incremental drain hash
   * (without rereading unconsumed history before the start offset) and verifies that the
   * authenticated byte range on the pinned fd still matches on disk.
   *
   * Call before `stop()` when capturing a retry checkpoint. If `verified` is `false`,
   * the file was modified in place between drain and checkpoint capture and callers must
   * reject checkpoint resumption.
   */
  captureCheckpointFingerprint(): {
    fingerprint: ObservedByteFingerprint | undefined;
    verified: boolean;
  } {
    const fingerprint = this.getTrailingFingerprint();
    if (fingerprint === undefined) {
      return { fingerprint: undefined, verified: true };
    }
    if (this.fd === undefined) {
      return { fingerprint, verified: false };
    }
    const fsFstat = this.fsOps?.fstatSync ?? fstatSync;
    const fsRead = this.fsOps?.readSync ?? readSync;
    try {
      const fdStat = fsFstat(this.fd, { bigint: true });
      const fdSize = statSizeNumber(fdStat);
      const rangeEnd = fingerprint.offset + fingerprint.length;
      if (
        !fdStat.isFile() ||
        statNlinkBigInt(fdStat) === 0n ||
        statDevBigInt(fdStat) !== this.pinnedDev ||
        statInoBigInt(fdStat) !== this.pinnedIno ||
        fdSize < rangeEnd ||
        (this.failOnShrink && fdSize < this.observedSize)
      ) {
        return { fingerprint, verified: false };
      }
      if (this.failOnShrink && fdSize > this.observedSize) {
        this.observedSize = fdSize;
      }
      if (fingerprint.offset === 0) {
        const diskHash = hashFdRange(this.fd, 0, fingerprint.length, fsRead);
        return {
          fingerprint,
          verified: diskHash === fingerprint.sha256,
        };
      }
      const fullHash = createHash("sha256");
      const consumedDiskHash = createHash("sha256");
      if (
        !feedFdRangeToHash(this.fd, fullHash, 0, fingerprint.offset, fsRead) ||
        !feedFdRangeToHashes(
          this.fd,
          [fullHash, consumedDiskHash],
          fingerprint.offset,
          fingerprint.length,
          fsRead,
        )
      ) {
        return { fingerprint, verified: false };
      }
      if (consumedDiskHash.digest("hex") !== fingerprint.sha256) {
        return { fingerprint, verified: false };
      }
      return {
        fingerprint: {
          offset: 0,
          length: rangeEnd,
          sha256: fullHash.digest("hex"),
        },
        verified: true,
      };
    } catch {
      return { fingerprint, verified: false };
    }
  }

  private verifyObservedFingerprintOnFd(fd: number, fdSize: number, upToOffset?: number): void {
    const fp = this.observedFingerprint;
    if (fp === undefined) {
      return;
    }
    if (fp.offset < 0 || fp.length <= 0) {
      throw new SourceLostError("Source file observed fingerprint is invalid");
    }
    const fpEnd = fp.offset + fp.length;
    if (fdSize < fpEnd) {
      throw new SourceLostError("Source file shrunk before live tailing started");
    }
    const fsRead = this.fsOps?.readSync ?? readSync;
    const hash = createHash("sha256");
    if (!feedFdRangeToHash(fd, hash, fp.offset, fp.length, fsRead)) {
      throw new SourceLostError("Source file content changed before live tailing started");
    }
    if (hash.copy().digest("hex") !== fp.sha256) {
      throw new SourceLostError("Source file content changed before live tailing started");
    }
    if (upToOffset !== undefined && upToOffset > fpEnd) {
      if (!feedFdRangeToHash(fd, hash, fpEnd, upToOffset - fpEnd, fsRead)) {
        throw new SourceLostError("Source file shrunk before live tailing started");
      }
      this.rangeHashOffset = fp.offset;
      this.rangeHash = hash;
      this.rangeHashedBytes = upToOffset - fp.offset;
    } else {
      this.rangeHashOffset = fp.offset;
      this.rangeHash = hash;
      this.rangeHashedBytes = fp.length;
    }
  }

  private openPinnedFd(): void {
    const fsLstat = this.fsOps?.lstatSync ?? lstatSync;
    const fsFstat = this.fsOps?.fstatSync ?? fstatSync;
    const fsOpen = this.fsOps?.openSync ?? openSync;
    const fsClose = this.fsOps?.closeSync ?? closeSync;

    const pathStat = fsLstat(this.filePath, { bigint: true });
    if (pathStat.isSymbolicLink() || !pathStat.isFile()) {
      throw new SourceLostError("Source file is a symlink or non-file");
    }
    const pathDev = statDevBigInt(pathStat);
    const pathIno = statInoBigInt(pathStat);
    const pathSize = statSizeNumber(pathStat);
    const fd = fsOpen(
      this.filePath,
      constants.O_RDONLY | constants.O_NONBLOCK | (constants.O_NOFOLLOW ?? 0),
    );
    try {
      const fdStat = fsFstat(fd, { bigint: true });
      const fdDev = statDevBigInt(fdStat);
      const fdIno = statInoBigInt(fdStat);
      if (!fdStat.isFile() || fdDev !== pathDev || fdIno !== pathIno) {
        throw new SourceLostError("Source file identity changed during open");
      }
      if (this.pinnedDev !== undefined && fdDev !== this.pinnedDev) {
        throw new SourceLostError("Source file device does not match pin");
      }
      if (this.pinnedIno !== undefined && fdIno !== this.pinnedIno) {
        throw new SourceLostError("Source file inode does not match pin");
      }
      if (statNlinkBigInt(fdStat) === 0n) {
        throw new SourceLostError("Source file has been unlinked");
      }
      const fdSize = statSizeNumber(fdStat);
      let observed = this.observedSize;
      if (this.failOnShrink) {
        if (pathSize < observed) {
          throw new SourceLostError("Source file shrunk before live tailing started");
        }
        observed = Math.max(observed, pathSize);
        if (fdSize < observed) {
          throw new SourceLostError("Source file shrunk before live tailing started");
        }
        observed = Math.max(observed, fdSize);
      }
      let nextOffset: number;
      if (this.explicitStartOffset !== undefined) {
        if (this.explicitStartOffset > fdSize) {
          throw new SourceLostError("Source file shrunk before live tailing started");
        }
        nextOffset = Math.max(0, this.explicitStartOffset);
      } else {
        nextOffset = this.startFrom === "start" ? 0 : fdSize;
      }
      this.verifyObservedFingerprintOnFd(fd, fdSize, nextOffset);
      if (this.observedFingerprint !== undefined) {
        const postVerifyStat = fsFstat(fd, { bigint: true });
        if (
          !postVerifyStat.isFile() ||
          statNlinkBigInt(postVerifyStat) === 0n ||
          statDevBigInt(postVerifyStat) !== fdDev ||
          statInoBigInt(postVerifyStat) !== fdIno
        ) {
          throw new SourceLostError("Source file changed or was unlinked before live tailing started");
        }
        const postVerifySize = statSizeNumber(postVerifyStat);
        if (this.failOnShrink) {
          if (postVerifySize < observed) {
            throw new SourceLostError("Source file shrunk before live tailing started");
          }
          observed = Math.max(observed, postVerifySize);
        }
      }
      if (this.observedFingerprint === undefined) {
        this.rangeHashOffset = nextOffset;
        this.rangeHash = createHash("sha256");
        this.rangeHashedBytes = 0;
      }
      this.pinnedDev = fdDev;
      this.pinnedIno = fdIno;
      this.fd = fd;
      this.offset = nextOffset;
      this.observedSize = Math.max(observed, fdSize, nextOffset);
    } catch (err) {
      try {
        fsClose(fd);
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

        const fsLstat = this.fsOps?.lstatSync ?? lstatSync;
        const fsFstat = this.fsOps?.fstatSync ?? fstatSync;
        const fsRead = this.fsOps?.readSync ?? readSync;

        let pathStat: BigIntStats;
        try {
          pathStat = fsLstat(this.filePath, { bigint: true });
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
        if (statInoBigInt(pathStat) !== this.pinnedIno || statDevBigInt(pathStat) !== this.pinnedDev) {
          failLost("Source file identity changed during live tailing; stopped for safety");
          return;
        }
        const pathSize = statSizeNumber(pathStat);
        if (this.failOnShrink) {
          if (pathSize < Math.max(this.offset, this.observedSize)) {
            failLost("Source file shrunk or rotated during live tailing");
            return;
          }
          if (pathSize > this.observedSize) {
            this.observedSize = pathSize;
          }
        }

        const fdStat = fsFstat(this.fd!, { bigint: true });
        if (!fdStat.isFile() || statNlinkBigInt(fdStat) === 0n) {
          failLost("Source file was unlinked during live tailing");
          return;
        }
        if (statInoBigInt(fdStat) !== this.pinnedIno || statDevBigInt(fdStat) !== this.pinnedDev) {
          failLost("Source file descriptor identity mismatch during live tailing");
          return;
        }

        const fdSize = statSizeNumber(fdStat);
        const expectedMinSize = Math.max(this.offset, this.observedSize);
        if (fdSize < expectedMinSize) {
          if (this.failOnShrink) {
            failLost("Source file shrunk or rotated during live tailing");
            return;
          }
          this.offset = 0;
          this.observedSize = fdSize;
          this.pendingChunks = [];
          this.pendingBytes = 0;
          this.rangeHashOffset = 0;
          this.rangeHash = createHash("sha256");
          this.rangeHashedBytes = 0;
        } else if (fdSize > this.observedSize) {
          this.observedSize = fdSize;
        }
        if (
          this.pendingFingerprintCheck &&
          this.observedFingerprint !== undefined &&
          fdSize === this.offset
        ) {
          try {
            this.verifyObservedFingerprintOnFd(this.fd!, fdSize, this.offset);
          } catch (err) {
            if (err instanceof SourceLostError) {
              failLost(err.message);
              return;
            }
            throw err;
          }
          if (this.failOnShrink) {
            const postVerifyStat = fsFstat(this.fd!, { bigint: true });
            const postVerifySize = statSizeNumber(postVerifyStat);
            if (
              !postVerifyStat.isFile() ||
              statNlinkBigInt(postVerifyStat) === 0n ||
              statDevBigInt(postVerifyStat) !== this.pinnedDev ||
              statInoBigInt(postVerifyStat) !== this.pinnedIno ||
              postVerifySize < Math.max(this.offset, this.observedSize)
            ) {
              failLost("Source file shrunk or rotated during live tailing");
              return;
            }
            if (postVerifySize > this.observedSize) {
              this.observedSize = postVerifySize;
            }
          }
          this.pendingFingerprintCheck = false;
        }
        if (fdSize === this.offset) {
          return;
        }

        const bytesToRead = fdSize - this.offset;
        const buffer = Buffer.alloc(bytesToRead);
        const bytesRead = readFdFully(this.fd!, buffer, bytesToRead, this.offset, fsRead);
        if (bytesRead < bytesToRead && this.failOnShrink) {
          const afterReadStat = fsFstat(this.fd!, { bigint: true });
          const afterReadSize = statSizeNumber(afterReadStat);
          if (
            !afterReadStat.isFile() ||
            statNlinkBigInt(afterReadStat) === 0n ||
            statDevBigInt(afterReadStat) !== this.pinnedDev ||
            statInoBigInt(afterReadStat) !== this.pinnedIno ||
            afterReadSize < Math.max(this.offset, this.observedSize)
          ) {
            failLost("Source file shrunk or rotated during live tailing");
            return;
          }
          if (afterReadSize > this.observedSize) {
            this.observedSize = afterReadSize;
          }
        }
        if (bytesRead <= 0) {
          return;
        }
        if (this.pendingFingerprintCheck && this.observedFingerprint !== undefined) {
          const fp = this.observedFingerprint;
          if (fp.offset < 0 || fp.length <= 0) {
            failLost("Source file observed fingerprint is invalid");
            return;
          }
          const fpStart = fp.offset;
          const fpEnd = fp.offset + fp.length;
          if (fpEnd <= this.offset) {
            try {
              this.verifyObservedFingerprintOnFd(
                this.fd!,
                Math.max(fdSize, this.offset + bytesRead),
                this.offset,
              );
            } catch (err) {
              if (err instanceof SourceLostError) {
                failLost(err.message);
                return;
              }
              throw err;
            }
          } else if (fpStart >= this.offset) {
            const relStart = fpStart - this.offset;
            const relEnd = fpEnd - this.offset;
            if (relEnd > bytesRead) {
              failLost("Source file shrunk or changed before live tailing started");
              return;
            }
            const actualHash = createHash("sha256")
              .update(buffer.subarray(relStart, relEnd))
              .digest("hex");
            if (actualHash !== fp.sha256) {
              failLost("Source file content changed before live tailing started");
              return;
            }
            this.rangeHashOffset = this.offset;
            this.rangeHash = createHash("sha256");
            this.rangeHashedBytes = 0;
          } else {
            const overlapBytes = fpEnd - this.offset;
            if (overlapBytes > bytesRead) {
              failLost("Source file shrunk or changed before live tailing started");
              return;
            }
            const hash = createHash("sha256");
            if (!feedFdRangeToHash(this.fd!, hash, fpStart, this.offset - fpStart, fsRead)) {
              failLost("Source file shrunk or changed before live tailing started");
              return;
            }
            hash.update(buffer.subarray(0, overlapBytes));
            if (hash.copy().digest("hex") !== fp.sha256) {
              failLost("Source file content changed before live tailing started");
              return;
            }
            if (bytesRead > overlapBytes) {
              hash.update(buffer.subarray(overlapBytes, bytesRead));
            }
            this.rangeHashOffset = fpStart;
            this.rangeHash = hash;
            this.rangeHashedBytes = this.offset + bytesRead - fpStart;
          }
          this.pendingFingerprintCheck = false;
        }
        if (
          this.rangeHash !== undefined &&
          this.rangeHashOffset + this.rangeHashedBytes === this.offset
        ) {
          this.rangeHash.update(buffer.subarray(0, bytesRead));
          this.rangeHashedBytes += bytesRead;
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
    this.rangeHash = undefined;
    this.rangeHashedBytes = 0;
    this.rangeHashOffset = 0;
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
        (this.fsOps?.closeSync ?? closeSync)(fd);
      } catch {
        // ignore close error
      }
    }
  }
}
