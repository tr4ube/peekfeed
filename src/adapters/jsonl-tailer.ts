import { createHash, timingSafeEqual, type Hash } from "node:crypto";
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

export interface StreamJsonlPrefixOptions {
  /** Read chunk size in bytes (default: 64 KiB). */
  chunkSize?: number;
  /** Maximum single-line byte length before failing closed (default: 16 MiB). */
  maxLineBytes?: number;
}

export interface StreamPinnedJsonlPrefixOptions
  extends ReadPinnedJsonlOptions,
    StreamJsonlPrefixOptions {
  /** Optional explicit prefix byte count `[0, maxBytes)`. Defaults to current file size. */
  maxBytes?: number;
}

export interface StreamJsonlFdPrefixResult {
  handoffOffset: number;
  prefixSha256: string;
}

export interface StreamPinnedJsonlPrefixResult extends StreamJsonlFdPrefixResult {
  fileSize: number;
  dev: bigint;
  ino: bigint;
}

const DEFAULT_STREAM_CHUNK_BYTES = 64 * 1024;
const DEFAULT_MAX_LINE_BYTES = 16 * 1024 * 1024;

function parseExpectedSha256Hex(hex: string): Buffer | undefined {
  if (!/^[0-9a-fA-F]{64}$/.test(hex)) {
    return undefined;
  }
  const buf = Buffer.from(hex, "hex");
  return buf.length === 32 ? buf : undefined;
}

function hashOpenFdPrefixSha256(fd: number, byteLength: number): Hash {
  const hash = createHash("sha256");
  if (byteLength > 0) {
    const chunkSize = Math.min(DEFAULT_STREAM_CHUNK_BYTES, byteLength);
    const buf = Buffer.allocUnsafe(chunkSize);
    let pos = 0;
    while (pos < byteLength) {
      const toRead = Math.min(chunkSize, byteLength - pos);
      let n: number;
      try {
        n = readSync(fd, buf, 0, toRead, pos);
      } catch (err) {
        if ((err as NodeJS.ErrnoException)?.code === "EINTR") {
          continue;
        }
        throw err;
      }
      if (n <= 0) {
        throw new SourceLostError("Source file shrunk during checkpoint verification");
      }
      hash.update(buf.subarray(0, n));
      pos += n;
    }
  }
  return hash;
}

function verifyOpenFdPrefixSha256(fd: number, byteLength: number, expectedDigest: Buffer): Hash {
  const hash = hashOpenFdPrefixSha256(fd, byteLength);
  const actual = hash.copy().digest();
  if (actual.length !== expectedDigest.length || !timingSafeEqual(actual, expectedDigest)) {
    throw new SourceLostError("Source file checkpoint digest mismatch; file was rewritten in place");
  }
  return hash;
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
        throw new SourceLostError("Source file shrunk during history read");
      }
      chunks.push(buf.subarray(0, n));
      bytesRead += n;
    }

    const postFdStat = fstatSync(fd, { bigint: true });
    const postSize = parseExactStatSize(postFdStat.size);
    if (
      !postFdStat.isFile() ||
      postFdStat.nlink === 0n ||
      postFdStat.dev !== st.dev ||
      postFdStat.ino !== st.ino ||
      postSize === undefined ||
      postSize < fileSize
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
    } else {
      handoffOffset = cursor;
    }
  }
  return handoffOffset;
}

/**
 * Streams `[0, targetBytes)` from an already-open file descriptor in bounded chunks,
 * invoking `onLine` for each non-empty complete JSONL line without buffering the full file.
 * Parses a trailing unterminated line only if it is valid JSON; otherwise rewinds to the
 * exact byte offset where that incomplete line starts. Returns both `handoffOffset` and the
 * SHA-256 hex digest of the exact `[0, handoffOffset)` prefix bytes that established parser state.
 */
export function streamJsonlFdPrefixWithDigest(
  fd: number,
  targetBytes: number,
  onLine: (trimmedLine: string) => void,
  options: StreamJsonlPrefixOptions = {},
): StreamJsonlFdPrefixResult {
  if (!Number.isSafeInteger(targetBytes) || targetBytes < 0) {
    throw new SourceLostError("Invalid prefix byte length");
  }
  const hash = createHash("sha256");
  if (targetBytes === 0) {
    return { handoffOffset: 0, prefixSha256: hash.digest("hex") };
  }

  const chunkSize = Math.max(1, Math.min(options.chunkSize ?? DEFAULT_STREAM_CHUNK_BYTES, targetBytes));
  const maxLineBytes = Math.max(1, options.maxLineBytes ?? DEFAULT_MAX_LINE_BYTES);
  const readBuf = Buffer.allocUnsafe(chunkSize);

  let fileOffset = 0;
  let lineStartOffset = 0;
  let partialChunks: Buffer[] = [];
  let partialBytes = 0;

  while (fileOffset < targetBytes) {
    const toRead = Math.min(chunkSize, targetBytes - fileOffset);
    let n: number;
    try {
      n = readSync(fd, readBuf, 0, toRead, fileOffset);
    } catch (err) {
      if ((err as NodeJS.ErrnoException)?.code === "EINTR") {
        continue;
      }
      throw err;
    }
    if (n <= 0) {
      throw new SourceLostError("Source file shrunk during prefix scan");
    }

    const chunkStartOffset = fileOffset;
    fileOffset += n;
    const chunk = readBuf.subarray(0, n);
    let cursor = 0;
    let nlIdx = chunk.indexOf(0x0a, cursor);

    while (nlIdx !== -1) {
      const segment = chunk.subarray(cursor, nlIdx);
      const totalLineBytes = partialBytes + segment.length;
      if (totalLineBytes > maxLineBytes) {
        throw new SourceLostError("JSONL line exceeds maximum buffered size");
      }

      if (partialChunks.length > 0) {
        for (const p of partialChunks) {
          hash.update(p);
        }
      }
      hash.update(chunk.subarray(cursor, nlIdx + 1));

      let lineBuf: Buffer;
      if (partialChunks.length > 0) {
        if (segment.length > 0) {
          partialChunks.push(segment);
          partialBytes += segment.length;
        }
        lineBuf =
          partialChunks.length === 1
            ? partialChunks[0]!
            : Buffer.concat(partialChunks, partialBytes);
        partialChunks = [];
        partialBytes = 0;
      } else {
        lineBuf = segment;
      }

      let lineEnd = lineBuf.length;
      if (lineEnd > 0 && lineBuf[lineEnd - 1] === 0x0d) {
        lineEnd -= 1;
      }
      const trimmed = lineBuf.subarray(0, lineEnd).toString("utf8").trim();
      if (trimmed) {
        onLine(trimmed);
      }

      cursor = nlIdx + 1;
      lineStartOffset = chunkStartOffset + cursor;
      nlIdx = chunk.indexOf(0x0a, cursor);
    }

    if (cursor < n) {
      const tailLen = n - cursor;
      if (partialBytes + tailLen > maxLineBytes) {
        throw new SourceLostError("JSONL line exceeds maximum buffered size");
      }
      partialChunks.push(Buffer.from(chunk.subarray(cursor, n)));
      partialBytes += tailLen;
    }
  }

  if (partialBytes > 0) {
    const trailingBuf =
      partialChunks.length === 1
        ? partialChunks[0]!
        : Buffer.concat(partialChunks, partialBytes);
    let lineEnd = trailingBuf.length;
    if (lineEnd > 0 && trailingBuf[lineEnd - 1] === 0x0d) {
      lineEnd -= 1;
    }
    const trimmed = trailingBuf.subarray(0, lineEnd).toString("utf8").trim();
    if (!trimmed) {
      return { handoffOffset: lineStartOffset, prefixSha256: hash.digest("hex") };
    }
    let isValidJson = false;
    try {
      JSON.parse(trimmed);
      isValidJson = true;
    } catch {
      isValidJson = false;
    }
    if (isValidJson) {
      for (const p of partialChunks) {
        hash.update(p);
      }
      onLine(trimmed);
      return { handoffOffset: fileOffset, prefixSha256: hash.digest("hex") };
    }
    return { handoffOffset: lineStartOffset, prefixSha256: hash.digest("hex") };
  }

  return { handoffOffset: fileOffset, prefixSha256: hash.digest("hex") };
}

/**
 * Streams `[0, targetBytes)` from an already-open file descriptor in bounded chunks,
 * invoking `onLine` for each non-empty complete JSONL line without buffering the full file.
 * Parses a trailing unterminated line only if it is valid JSON; otherwise returns the exact
 * byte offset where that incomplete line starts so live tailing parses it whole once completed.
 */
export function streamJsonlFdPrefixForHandoff(
  fd: number,
  targetBytes: number,
  onLine: (trimmedLine: string) => void,
  options: StreamJsonlPrefixOptions = {},
): number {
  return streamJsonlFdPrefixWithDigest(fd, targetBytes, onLine, options).handoffOffset;
}

/**
 * Safely opens a regular JSONL file with `O_RDONLY | O_NONBLOCK | O_NOFOLLOW`, validates
 * its `(dev, ino)` pin, streams `[0, maxBytes ?? fileSize)` in bounded chunks through `onLine`,
 * verifies post-read identity, and returns the exact handoff byte offset.
 */
export function streamPinnedJsonlPrefixForHandoff(
  filePath: string,
  options: StreamPinnedJsonlPrefixOptions,
  onLine: (trimmedLine: string) => void,
): StreamPinnedJsonlPrefixResult {
  const strictPin = options.pinnedDev !== undefined || options.pinnedIno !== undefined;
  const expectedDev = options.pinnedDev !== undefined ? parseExactStatId(options.pinnedDev) : undefined;
  if (options.pinnedDev !== undefined && expectedDev === undefined) {
    throw new SourceLostError("Source file device pin is invalid or lost precision");
  }
  const expectedIno = options.pinnedIno !== undefined ? parseExactStatId(options.pinnedIno) : undefined;
  if (options.pinnedIno !== undefined && expectedIno === undefined) {
    throw new SourceLostError("Source file inode pin is invalid or lost precision");
  }
  if (options.maxBytes !== undefined && (!Number.isSafeInteger(options.maxBytes) || options.maxBytes < 0)) {
    throw new SourceLostError("Source file start offset is invalid");
  }

  let pathStat: BigIntStats;
  try {
    pathStat = lstatSync(filePath, { bigint: true });
  } catch (err) {
    if (strictPin && (err as NodeJS.ErrnoException)?.code === "ENOENT") {
      throw new SourceLostError("Source file disappeared before prefix scan");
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

  try {
    const st = fstatSync(fd, { bigint: true });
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
    if (options.maxBytes !== undefined && options.maxBytes > fileSize) {
      throw new SourceLostError("Source file shrunk before live tailing started");
    }

    const targetBytes = options.maxBytes ?? fileSize;
    const { handoffOffset, prefixSha256 } = streamJsonlFdPrefixWithDigest(fd, targetBytes, onLine, {
      chunkSize: options.chunkSize,
      maxLineBytes: options.maxLineBytes,
    });

    const postFdStat = fstatSync(fd, { bigint: true });
    const postSize = parseExactStatSize(postFdStat.size);
    if (
      !postFdStat.isFile() ||
      postFdStat.nlink === 0n ||
      postFdStat.dev !== st.dev ||
      postFdStat.ino !== st.ino ||
      postSize === undefined ||
      postSize < targetBytes
    ) {
      throw new SourceLostError("Source file was unlinked or changed during prefix scan");
    }
    let postPathStat: BigIntStats;
    try {
      postPathStat = lstatSync(filePath, { bigint: true });
    } catch (err) {
      if ((err as NodeJS.ErrnoException)?.code === "ENOENT") {
        throw new SourceLostError("Source file disappeared during prefix scan");
      }
      throw err;
    }
    if (
      postPathStat.isSymbolicLink() ||
      !postPathStat.isFile() ||
      postPathStat.dev !== st.dev ||
      postPathStat.ino !== st.ino
    ) {
      throw new SourceLostError("Source file rotated during prefix scan");
    }

    return {
      handoffOffset,
      prefixSha256,
      fileSize,
      dev: st.dev,
      ino: st.ino,
    };
  } finally {
    closeSync(fd);
  }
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
  /** Expected hex SHA-256 digest of bytes `[0, startOffset)` verified on the live fd before tailing. */
  expectedPrefixSha256?: string;
  /**
   * Verify SHA-256 continuity of `[0, offset)` against the live fd before releasing new records
   * (detects same-inode in-place rewrites after `watch()` has returned).
   * Defaults to true whenever `expectedPrefixSha256` or `(pinnedDev, pinnedIno)` pinning is active.
   */
  verifyPrefixContinuity?: boolean;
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
  private readonly expectedPrefixDigest?: Buffer;
  private readonly verifyPrefixContinuity: boolean;
  private readonly failOnShrink: boolean;
  private readonly strictPin: boolean;
  private offset = 0;
  private consumedPrefixHash?: Hash;
  private lastStatMtimeNs?: bigint;
  private lastStatCtimeNs?: bigint;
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
    this.verifyPrefixContinuity =
      options.verifyPrefixContinuity ??
      (options.expectedPrefixSha256 !== undefined || this.strictPin);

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
    if (options.expectedPrefixSha256 !== undefined) {
      const parsedDigest = parseExpectedSha256Hex(options.expectedPrefixSha256);
      if (parsedDigest === undefined) {
        throw new SourceLostError("Source file checkpoint digest is invalid");
      }
      this.expectedPrefixDigest = parsedDigest;
    }

    try {
      this.openPinnedFd();
    } catch (err) {
      this.fd = undefined;
      if (this.strictPin) {
        throw err;
      }
      // Allow deferred open ONLY when tailing a not-yet-created file without an explicit pin.
      const isDeferredMissing =
        !(err instanceof SourceLostError) &&
        (err as NodeJS.ErrnoException)?.code === "ENOENT";
      if (!isDeferredMissing) {
        throw err;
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
      let startOffset: number;
      if (this.explicitStartOffset !== undefined) {
        if (!Number.isSafeInteger(this.explicitStartOffset)) {
          throw new SourceLostError("Source file start offset is invalid");
        }
        if (this.explicitStartOffset > fileSize) {
          throw new SourceLostError("Source file shrunk before live tailing started");
        }
        startOffset = Math.max(0, this.explicitStartOffset);
      } else {
        startOffset = this.startFrom === "start" ? 0 : fileSize;
      }
      let prefixHash: Hash | undefined;
      let verifiedStat = fdStat;
      if (this.expectedPrefixDigest !== undefined || this.verifyPrefixContinuity) {
        if (this.expectedPrefixDigest !== undefined) {
          prefixHash = verifyOpenFdPrefixSha256(fd, startOffset, this.expectedPrefixDigest);
        } else {
          prefixHash = hashOpenFdPrefixSha256(fd, startOffset);
        }
        if (this.expectedPrefixDigest !== undefined || startOffset > 0) {
          const postFdStat = fstatSync(fd, { bigint: true });
          const postSize = parseExactStatSize(postFdStat.size);
          if (
            !postFdStat.isFile() ||
            postFdStat.nlink === 0n ||
            postFdStat.dev !== fdStat.dev ||
            postFdStat.ino !== fdStat.ino ||
            postSize === undefined ||
            postSize < startOffset
          ) {
            throw new SourceLostError("Source file changed during checkpoint verification");
          }
          let postPathStat: BigIntStats;
          try {
            postPathStat = lstatSync(this.filePath, { bigint: true });
          } catch (err) {
            if ((err as NodeJS.ErrnoException)?.code === "ENOENT") {
              throw new SourceLostError("Source file disappeared during checkpoint verification");
            }
            throw err;
          }
          if (
            postPathStat.isSymbolicLink() ||
            !postPathStat.isFile() ||
            postPathStat.dev !== fdStat.dev ||
            postPathStat.ino !== fdStat.ino
          ) {
            throw new SourceLostError("Source file rotated during checkpoint verification");
          }
          verifiedStat = postFdStat;
        }
      }
      this.pinnedDev = fdStat.dev;
      this.pinnedIno = fdStat.ino;
      this.offset = startOffset;
      this.consumedPrefixHash = prefixHash;
      this.lastStatMtimeNs = verifiedStat.mtimeNs;
      this.lastStatCtimeNs = verifiedStat.ctimeNs;
      this.fd = fd;
    } catch (err) {
      this.fd = undefined;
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
          if (this.verifyPrefixContinuity) {
            this.consumedPrefixHash = createHash("sha256");
          }
        }
        if (fileSize === this.offset) {
          if (
            this.verifyPrefixContinuity &&
            this.offset > 0 &&
            this.consumedPrefixHash !== undefined &&
            (fdStat.mtimeNs !== this.lastStatMtimeNs || fdStat.ctimeNs !== this.lastStatCtimeNs)
          ) {
            verifyOpenFdPrefixSha256(this.fd!, this.offset, this.consumedPrefixHash.copy().digest());
            this.lastStatMtimeNs = fdStat.mtimeNs;
            this.lastStatCtimeNs = fdStat.ctimeNs;
          }
          return;
        }

        if (
          this.verifyPrefixContinuity &&
          this.offset > 0 &&
          this.consumedPrefixHash !== undefined
        ) {
          verifyOpenFdPrefixSha256(this.fd!, this.offset, this.consumedPrefixHash.copy().digest());
        }

        let observedMtimeNs = fdStat.mtimeNs;
        let observedCtimeNs = fdStat.ctimeNs;
        const readBuf = Buffer.allocUnsafe(
          Math.min(DEFAULT_STREAM_CHUNK_BYTES, fileSize - this.offset),
        );
        while (this.offset < fileSize && !this.stopped) {
          const toRead = Math.min(readBuf.length, fileSize - this.offset);
          let bytesRead: number;
          try {
            bytesRead = readSync(this.fd!, readBuf, 0, toRead, this.offset);
          } catch (err) {
            if ((err as NodeJS.ErrnoException)?.code === "EINTR") {
              continue;
            }
            throw err;
          }
          if (bytesRead <= 0) {
            if (this.failOnShrink) {
              failLost("Source file shrunk or reached premature EOF during live tailing");
              return;
            }
            break;
          }

          const postFdStat = fstatSync(this.fd!, { bigint: true });
          const postSize = parseExactStatSize(postFdStat.size);
          if (
            !postFdStat.isFile() ||
            postFdStat.nlink === 0n ||
            postFdStat.dev !== this.pinnedDev ||
            postFdStat.ino !== this.pinnedIno ||
            postSize === undefined
          ) {
            failLost("Source file changed during live tailing");
            return;
          }
          if (this.failOnShrink && postSize < fileSize) {
            failLost("Source file shrunk during live tailing");
            return;
          }
          if (
            this.verifyPrefixContinuity &&
            this.offset > 0 &&
            this.consumedPrefixHash !== undefined &&
            (postFdStat.mtimeNs !== observedMtimeNs || postFdStat.ctimeNs !== observedCtimeNs)
          ) {
            verifyOpenFdPrefixSha256(this.fd!, this.offset, this.consumedPrefixHash.copy().digest());
          }
          observedMtimeNs = postFdStat.mtimeNs;
          observedCtimeNs = postFdStat.ctimeNs;
          this.lastStatMtimeNs = postFdStat.mtimeNs;
          this.lastStatCtimeNs = postFdStat.ctimeNs;

          const incoming = readBuf.subarray(0, bytesRead);
          this.consumedPrefixHash?.update(incoming);
          this.offset += bytesRead;
          const lines: string[] = [];
          let cursor = 0;
          let nlIdx = incoming.indexOf(0x0a, cursor);
          while (nlIdx !== -1) {
            const segment = incoming.subarray(cursor, nlIdx);
            if (this.pendingBytes + segment.length > DEFAULT_MAX_LINE_BYTES) {
              failLost("JSONL line exceeds maximum buffered size");
              return;
            }
            let lineBuf: Buffer;
            if (this.pendingChunks.length > 0) {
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
              lineBuf = segment;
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
            if (this.pendingBytes + tail.length > DEFAULT_MAX_LINE_BYTES) {
              failLost("JSONL line exceeds maximum buffered size");
              return;
            }
            this.pendingChunks.push(tail);
            this.pendingBytes += tail.length;
          }

          for (const rawLine of lines) {
            if (this.stopped) break;
            const trimmed = rawLine.trim();
            if (trimmed) {
              onLine(trimmed);
            }
          }
        }
      } catch (err) {
        if (err instanceof SourceLostError) {
          failLost(err.message);
          return;
        }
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
    this.consumedPrefixHash = undefined;
    this.lastStatMtimeNs = undefined;
    this.lastStatCtimeNs = undefined;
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
