import { createHash, timingSafeEqual, type Hash } from "node:crypto";
import {
  closeSync,
  constants,
  fstatSync,
  lstatSync,
  openSync,
  read,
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
import { parseExactStatId, parseExactStatSize, type FileStatId } from "./stat-id.ts";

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

export class HistoryLimitError extends Error {
  readonly code = "history_too_large" as const;

  constructor(message: string) {
    super(message);
    this.name = "HistoryLimitError";
  }
}

export const DEFAULT_MAX_HISTORY_BYTES = 8 * 1024 * 1024;
export const DEFAULT_MAX_HISTORY_LINES = 200_000;
export const DEFAULT_MAX_HISTORY_EVENTS = 50_000;
export const DEFAULT_MAX_PREFIX_VERIFY_BYTES = 8 * 1024 * 1024;
export const DEFAULT_MAX_PREFIX_VERIFY_BYTES_PER_WINDOW = 32 * 1024 * 1024;
export const DEFAULT_PREFIX_VERIFY_WINDOW_MS = 1_000;
export const DEFAULT_ANCHOR_VERIFY_BYTES = 64 * 1024;

export interface ReadPinnedJsonlOptions {
  /** Expected device ID for strict open-fd pinning. */
  pinnedDev?: FileStatId;
  /** Expected inode for strict open-fd pinning. */
  pinnedIno?: FileStatId;
  /** Maximum file size in bytes before failing closed (default: DEFAULT_MAX_HISTORY_BYTES). */
  maxBytes?: number;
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
  /** Optional hard cap on total bytes scanned; throws HistoryLimitError before reading if exceeded. */
  maxFileBytes?: number;
  /** Optional hard cap on total lines scanned (including blank lines); throws HistoryLimitError if exceeded. */
  maxLines?: number;
}

export interface JsonlLineMeta {
  /** Exact file byte offset where this line begins. */
  startOffset: number;
  /** Exact file byte offset immediately after this line's terminating newline. */
  endOffset: number;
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
  fullFileSha256: string;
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

function hashOpenFdRangeSha256(
  fd: number,
  startOffset: number,
  byteLength: number,
  fsReadSync: typeof readSync = readSync,
): Hash {
  const hash = createHash("sha256");
  if (byteLength > 0) {
    const chunkSize = Math.min(DEFAULT_STREAM_CHUNK_BYTES, byteLength);
    const buf = Buffer.allocUnsafe(chunkSize);
    let pos = 0;
    while (pos < byteLength) {
      const toRead = Math.min(chunkSize, byteLength - pos);
      let n: number;
      try {
        n = fsReadSync(fd, buf, 0, toRead, startOffset + pos);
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

function verifyOpenFdRangeSha256(
  fd: number,
  startOffset: number,
  byteLength: number,
  expectedDigest: Buffer,
  fsReadSync: typeof readSync = readSync,
): Hash {
  const hash = hashOpenFdRangeSha256(fd, startOffset, byteLength, fsReadSync);
  const actual = hash.copy().digest();
  if (actual.length !== expectedDigest.length || !timingSafeEqual(actual, expectedDigest)) {
    throw new SourceLostError("Source file checkpoint digest mismatch; file was rewritten in place");
  }
  return hash;
}

function readFdChunkAsync(
  fd: number,
  buf: Buffer,
  offset: number,
  length: number,
  position: number,
): Promise<number> {
  return new Promise<number>((resolve, reject) => {
    try {
      read(fd, buf, offset, length, position, (err, bytesRead) => {
        if (err) {
          reject(err);
          return;
        }
        resolve(bytesRead);
      });
    } catch (err) {
      reject(err);
    }
  });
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
  const maxBytes = options.maxBytes ?? DEFAULT_MAX_HISTORY_BYTES;
  if (!Number.isSafeInteger(maxBytes) || maxBytes < 0) {
    throw new SourceLostError("Source file maximum history size is invalid");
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
    if (fileSize > maxBytes) {
      throw new HistoryLimitError(
        `Transcript history exceeds maximum size of ${maxBytes} bytes; share with --from-now instead`,
      );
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
      if (bytesRead + n > maxBytes) {
        throw new HistoryLimitError(
          `Transcript history exceeds maximum size of ${maxBytes} bytes; share with --from-now instead`,
        );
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
  const maxFileBytes = options.maxFileBytes;
  if (maxFileBytes !== undefined) {
    if (!Number.isSafeInteger(maxFileBytes) || maxFileBytes < 0) {
      throw new SourceLostError("Invalid maximum history byte limit");
    }
    if (targetBytes > maxFileBytes) {
      throw new HistoryLimitError(
        `Transcript history exceeds maximum size of ${maxFileBytes} bytes; share with --from-now instead`,
      );
    }
  }
  const maxLines = options.maxLines;
  if (maxLines !== undefined && (!Number.isSafeInteger(maxLines) || maxLines < 0)) {
    throw new SourceLostError("Invalid maximum history line limit");
  }
  const hash = createHash("sha256");
  const fullHash = createHash("sha256");
  if (targetBytes === 0) {
    const emptyDigest = hash.digest("hex");
    return { handoffOffset: 0, prefixSha256: emptyDigest, fullFileSha256: emptyDigest };
  }

  const chunkSize = Math.max(1, Math.min(options.chunkSize ?? DEFAULT_STREAM_CHUNK_BYTES, targetBytes));
  const maxLineBytes = Math.max(1, options.maxLineBytes ?? DEFAULT_MAX_LINE_BYTES);
  const readBuf = Buffer.allocUnsafe(chunkSize);

  let fileOffset = 0;
  let lineStartOffset = 0;
  let linesScanned = 0;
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
    fullHash.update(chunk);
    let cursor = 0;
    let nlIdx = chunk.indexOf(0x0a, cursor);

    while (nlIdx !== -1) {
      linesScanned += 1;
      if (maxLines !== undefined && linesScanned > maxLines) {
        throw new HistoryLimitError(
          `Transcript history exceeds maximum line count of ${maxLines}; share with --from-now instead`,
        );
      }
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
      return {
        handoffOffset: lineStartOffset,
        prefixSha256: hash.digest("hex"),
        fullFileSha256: fullHash.digest("hex"),
      };
    }
    let isValidJson = false;
    try {
      JSON.parse(trimmed);
      isValidJson = true;
    } catch {
      isValidJson = false;
    }
    if (isValidJson) {
      linesScanned += 1;
      if (maxLines !== undefined && linesScanned > maxLines) {
        throw new HistoryLimitError(
          `Transcript history exceeds maximum line count of ${maxLines}; share with --from-now instead`,
        );
      }
      for (const p of partialChunks) {
        hash.update(p);
      }
      onLine(trimmed);
      return {
        handoffOffset: fileOffset,
        prefixSha256: hash.digest("hex"),
        fullFileSha256: fullHash.digest("hex"),
      };
    }
    return {
      handoffOffset: lineStartOffset,
      prefixSha256: hash.digest("hex"),
      fullFileSha256: fullHash.digest("hex"),
    };
  }

  return {
    handoffOffset: fileOffset,
    prefixSha256: hash.digest("hex"),
    fullFileSha256: fullHash.digest("hex"),
  };
}

/**
 * Asynchronously streams `[0, targetBytes)` from an already-open file descriptor in bounded chunks
 * using `fs.read` so multi-megabyte prefix scans never stall the event loop.
 * Enforces `maxFileBytes` before issuing any read and returns both `handoffOffset` and the SHA-256
 * hex digest of `[0, handoffOffset)`.
 */
export async function streamJsonlFdPrefixWithDigestAsync(
  fd: number,
  targetBytes: number,
  onLine: (trimmedLine: string) => void,
  options: StreamJsonlPrefixOptions = {},
): Promise<StreamJsonlFdPrefixResult> {
  if (!Number.isSafeInteger(targetBytes) || targetBytes < 0) {
    throw new SourceLostError("Invalid prefix byte length");
  }
  const maxFileBytes = options.maxFileBytes;
  if (maxFileBytes !== undefined) {
    if (!Number.isSafeInteger(maxFileBytes) || maxFileBytes < 0) {
      throw new SourceLostError("Invalid maximum history byte limit");
    }
    if (targetBytes > maxFileBytes) {
      throw new HistoryLimitError(
        `Transcript history exceeds maximum size of ${maxFileBytes} bytes; share with --from-now instead`,
      );
    }
  }
  const maxLines = options.maxLines;
  if (maxLines !== undefined && (!Number.isSafeInteger(maxLines) || maxLines < 0)) {
    throw new SourceLostError("Invalid maximum history line limit");
  }
  const hash = createHash("sha256");
  const fullHash = createHash("sha256");
  if (targetBytes === 0) {
    const emptyDigest = hash.digest("hex");
    return { handoffOffset: 0, prefixSha256: emptyDigest, fullFileSha256: emptyDigest };
  }

  const chunkSize = Math.max(1, Math.min(options.chunkSize ?? DEFAULT_STREAM_CHUNK_BYTES, targetBytes));
  const maxLineBytes = Math.max(1, options.maxLineBytes ?? DEFAULT_MAX_LINE_BYTES);
  const readBuf = Buffer.allocUnsafe(chunkSize);

  let fileOffset = 0;
  let lineStartOffset = 0;
  let linesScanned = 0;
  let partialChunks: Buffer[] = [];
  let partialBytes = 0;

  while (fileOffset < targetBytes) {
    const toRead = Math.min(chunkSize, targetBytes - fileOffset);
    let n: number;
    try {
      n = await readFdChunkAsync(fd, readBuf, 0, toRead, fileOffset);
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
    fullHash.update(chunk);
    let cursor = 0;
    let nlIdx = chunk.indexOf(0x0a, cursor);

    while (nlIdx !== -1) {
      linesScanned += 1;
      if (maxLines !== undefined && linesScanned > maxLines) {
        throw new HistoryLimitError(
          `Transcript history exceeds maximum line count of ${maxLines}; share with --from-now instead`,
        );
      }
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
      return {
        handoffOffset: lineStartOffset,
        prefixSha256: hash.digest("hex"),
        fullFileSha256: fullHash.digest("hex"),
      };
    }
    let isValidJson = false;
    try {
      JSON.parse(trimmed);
      isValidJson = true;
    } catch {
      isValidJson = false;
    }
    if (isValidJson) {
      linesScanned += 1;
      if (maxLines !== undefined && linesScanned > maxLines) {
        throw new HistoryLimitError(
          `Transcript history exceeds maximum line count of ${maxLines}; share with --from-now instead`,
        );
      }
      for (const p of partialChunks) {
        hash.update(p);
      }
      onLine(trimmed);
      return {
        handoffOffset: fileOffset,
        prefixSha256: hash.digest("hex"),
        fullFileSha256: fullHash.digest("hex"),
      };
    }
    return {
      handoffOffset: lineStartOffset,
      prefixSha256: hash.digest("hex"),
      fullFileSha256: fullHash.digest("hex"),
    };
  }

  return {
    handoffOffset: fileOffset,
    prefixSha256: hash.digest("hex"),
    fullFileSha256: fullHash.digest("hex"),
  };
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
  const maxBytes = options.maxBytes ?? DEFAULT_MAX_HISTORY_BYTES;
  if (!Number.isSafeInteger(maxBytes) || maxBytes < 0) {
    throw new SourceLostError("Source file maximum history size is invalid");
  }
  if (options.maxBytes !== undefined && (!Number.isSafeInteger(options.maxBytes) || options.maxBytes < 0)) {
    throw new SourceLostError("Source file start offset is invalid");
  }
  if (options.maxFileBytes !== undefined && (!Number.isSafeInteger(options.maxFileBytes) || options.maxFileBytes < 0)) {
    throw new SourceLostError("Invalid maximum history byte limit");
  }
  if (options.maxLines !== undefined && (!Number.isSafeInteger(options.maxLines) || options.maxLines < 0)) {
    throw new SourceLostError("Invalid maximum history line limit");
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
    if (options.maxFileBytes !== undefined && targetBytes > options.maxFileBytes) {
      throw new HistoryLimitError(
        `Transcript history exceeds maximum size of ${options.maxFileBytes} bytes; share with --from-now instead`,
      );
    }
    const { handoffOffset, prefixSha256, fullFileSha256 } = streamJsonlFdPrefixWithDigest(fd, targetBytes, onLine, {
      chunkSize: options.chunkSize,
      maxLineBytes: options.maxLineBytes,
      maxFileBytes: options.maxFileBytes,
      maxLines: options.maxLines,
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
      fullFileSha256,
      fileSize,
      dev: st.dev,
      ino: st.ino,
    };
  } finally {
    closeSync(fd);
  }
}

/**
 * Async counterpart to `streamPinnedJsonlPrefixForHandoff`: opens with `O_RDONLY | O_NONBLOCK | O_NOFOLLOW`,
 * validates `(dev, ino)` pin and `maxFileBytes` BEFORE reading any bytes, streams `[0, maxBytes ?? fileSize)`
 * asynchronously in bounded chunks via `fs.read`, and verifies post-read identity before closing the fd.
 */
export async function streamPinnedJsonlPrefixForHandoffAsync(
  filePath: string,
  options: StreamPinnedJsonlPrefixOptions,
  onLine: (trimmedLine: string) => void,
): Promise<StreamPinnedJsonlPrefixResult> {
  const strictPin = options.pinnedDev !== undefined || options.pinnedIno !== undefined;
  const expectedDev = options.pinnedDev !== undefined ? parseExactStatId(options.pinnedDev) : undefined;
  if (options.pinnedDev !== undefined && expectedDev === undefined) {
    throw new SourceLostError("Source file device pin is invalid or lost precision");
  }
  const expectedIno = options.pinnedIno !== undefined ? parseExactStatId(options.pinnedIno) : undefined;
  if (options.pinnedIno !== undefined && expectedIno === undefined) {
    throw new SourceLostError("Source file inode pin is invalid or lost precision");
  }
  const maxBytes = options.maxBytes ?? DEFAULT_MAX_HISTORY_BYTES;
  if (!Number.isSafeInteger(maxBytes) || maxBytes < 0) {
    throw new SourceLostError("Source file maximum history size is invalid");
  }
  if (options.maxBytes !== undefined && (!Number.isSafeInteger(options.maxBytes) || options.maxBytes < 0)) {
    throw new SourceLostError("Source file start offset is invalid");
  }
  if (options.maxFileBytes !== undefined && (!Number.isSafeInteger(options.maxFileBytes) || options.maxFileBytes < 0)) {
    throw new SourceLostError("Invalid maximum history byte limit");
  }
  if (options.maxLines !== undefined && (!Number.isSafeInteger(options.maxLines) || options.maxLines < 0)) {
    throw new SourceLostError("Invalid maximum history line limit");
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
    if (options.maxFileBytes !== undefined && targetBytes > options.maxFileBytes) {
      throw new HistoryLimitError(
        `Transcript history exceeds maximum size of ${options.maxFileBytes} bytes; share with --from-now instead`,
      );
    }
    const { handoffOffset, prefixSha256, fullFileSha256 } = await streamJsonlFdPrefixWithDigestAsync(
      fd,
      targetBytes,
      onLine,
      {
        chunkSize: options.chunkSize,
        maxLineBytes: options.maxLineBytes,
        maxFileBytes: options.maxFileBytes,
        maxLines: options.maxLines,
      },
    );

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
      fullFileSha256,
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
   * Verify SHA-256 continuity against the live fd before releasing new records
   * (detects same-inode in-place rewrites after `watch()` has returned).
   * Defaults to true whenever `expectedPrefixSha256` or `(pinnedDev, pinnedIno)` pinning is active.
   */
  verifyPrefixContinuity?: boolean;
  /**
   * Prefix continuity verification mode when `verifyPrefixContinuity` is enabled:
   * - `"full"` (default): verifies SHA-256 of the entire `[0, offset)` prefix on open and live drains.
   *   Required whenever parser state depends on pre-share history (`expectedPrefixSha256`, Codex priming).
   * - `"anchor"`: for `from_now` sharing where pre-share history is not shared and the parser starts
   *   clean at `startOffset`. Anchors `(dev, ino)`, `startOffset`, and SHA-256 of the trailing anchor
   *   window `[Math.max(0, startOffset - anchorVerifyBytes), startOffset)` plus all newly consumed
   *   live bytes `[startOffset, offset)` within the verification budgets. Cannot be combined with
   *   `expectedPrefixSha256`.
   */
  continuityMode?: "full" | "anchor";
  /**
   * Trailing anchor window size in bytes before `startOffset` when `continuityMode === "anchor"`
   * (default: DEFAULT_ANCHOR_VERIFY_BYTES = 64 KiB).
   */
  anchorVerifyBytes?: number;
  /**
   * Maximum consumed prefix byte length allowed for a single prefix continuity verification pass
   * before failing closed with SourceLostError (default: DEFAULT_MAX_PREFIX_VERIFY_BYTES = 8 MiB).
   */
  maxPrefixVerifyBytes?: number;
  /**
   * Maximum prefix continuity verification bytes allowed within each sliding time window
   * (`prefixVerifyWindowMs`) before deferring delivery of newly appended bytes until the window
   * refills (default: DEFAULT_MAX_PREFIX_VERIFY_BYTES_PER_WINDOW = 32 MiB).
   * Throttling never drops or skips verification and never emits unverified bytes; actual digest
   * mismatches, shrink, or replacement still fail closed with SourceLostError.
   */
  maxPrefixVerifyBytesPerWindow?: number;
  /**
   * Sliding time window duration in milliseconds for `maxPrefixVerifyBytesPerWindow`
   * (default: DEFAULT_PREFIX_VERIFY_WINDOW_MS = 1000 ms). Set to 0 to disable window throttling.
   */
  prefixVerifyWindowMs?: number;
  /** Stop with SourceLostError if file shrinks below current offset or observedByteLength (default: true). */
  failOnShrink?: boolean;
  /** Minimum byte length already observed on this inode (e.g., from readHistory()). */
  observedByteLength?: number;
  /** Cryptographic fingerprint of bytes already observed on this inode, verified on open and initial drain. */
  observedFingerprint?: ObservedByteFingerprint;
  /** Optional test seam overriding synchronous filesystem calls. */
  fsOps?: PinnedFsOps;
}

interface ManagedFd {
  readonly fd: number;
  opsInFlight: number;
  closeRequested: boolean;
  closed: boolean;
}

function yieldToEventLoop(): Promise<void> {
  return new Promise<void>((resolve) => {
    setImmediate(resolve);
  });
}

const MAX_CHUNK_METADATA_VERIFY_RETRIES = 8;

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
  private readonly continuityMode: "full" | "anchor";
  private readonly anchorVerifyBytes: number;
  private readonly maxPrefixVerifyBytes: number;
  private readonly maxPrefixVerifyBytesPerWindow: number;
  private readonly prefixVerifyWindowMs: number;
  private readonly failOnShrink: boolean;
  private readonly strictPin: boolean;
  private readonly observedFingerprint?: ObservedByteFingerprint;
  private readonly fsOps?: PinnedFsOps;
  private offset = 0;
  private observedSize: number;
  private pendingFingerprintCheck: boolean;
  private rangeHashOffset = 0;
  private rangeHash?: Hash;
  private rangeHashedBytes = 0;
  private verifyStartOffset = 0;
  private currentLineStartOffset = 0;
  private consumedPrefixHash?: Hash;
  private totalPrefixVerifiedBytes = 0;
  private readonly verifyWindowEntries: Array<{ atMs: number; bytes: number }> = [];
  private verifyWindowBytes = 0;
  private lastStatMtimeNs?: bigint;
  private lastStatCtimeNs?: bigint;
  private pendingChunks: Buffer[] = [];
  private pendingBytes = 0;
  private fdHandle?: ManagedFd;
  private pinnedDev?: bigint;
  private pinnedIno?: bigint;
  private watcher?: FSWatcher;
  private timer?: ReturnType<typeof setInterval>;
  private cancelActiveRun?: () => void;
  private runGeneration = 0;
  private running = false;
  private stopped = false;

  constructor(filePath: string, options: JsonlTailerOptions = {}) {
    this.filePath = filePath;
    this.pollIntervalMs = options.pollIntervalMs ?? 300;
    this.startFrom = options.startFrom ?? "end";
    this.explicitStartOffset = options.startOffset;
    this.observedFingerprint = options.observedFingerprint;
    this.pendingFingerprintCheck = options.observedFingerprint !== undefined;
    this.fsOps = options.fsOps;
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
    this.strictPin = options.pinnedDev !== undefined || options.pinnedIno !== undefined;
    this.verifyPrefixContinuity =
      options.verifyPrefixContinuity ??
      (options.expectedPrefixSha256 !== undefined || this.strictPin);
    this.continuityMode = options.continuityMode ?? "full";
    if (this.continuityMode === "anchor" && options.expectedPrefixSha256 !== undefined) {
      throw new SourceLostError(
        "Anchor continuity mode cannot be combined with expectedPrefixSha256",
      );
    }

    if (
      options.maxPrefixVerifyBytes !== undefined &&
      (!Number.isSafeInteger(options.maxPrefixVerifyBytes) || options.maxPrefixVerifyBytes < 0)
    ) {
      throw new SourceLostError("Source file prefix verification byte limit is invalid");
    }
    if (
      options.maxPrefixVerifyBytesPerWindow !== undefined &&
      (!Number.isSafeInteger(options.maxPrefixVerifyBytesPerWindow) ||
        options.maxPrefixVerifyBytesPerWindow < 0)
    ) {
      throw new SourceLostError("Source file prefix verification window budget is invalid");
    }
    if (
      options.prefixVerifyWindowMs !== undefined &&
      (!Number.isSafeInteger(options.prefixVerifyWindowMs) || options.prefixVerifyWindowMs < 0)
    ) {
      throw new SourceLostError("Source file prefix verification window interval is invalid");
    }
    if (
      options.anchorVerifyBytes !== undefined &&
      (!Number.isSafeInteger(options.anchorVerifyBytes) || options.anchorVerifyBytes < 0)
    ) {
      throw new SourceLostError("Source file anchor verification byte window is invalid");
    }
    this.maxPrefixVerifyBytes = options.maxPrefixVerifyBytes ?? DEFAULT_MAX_PREFIX_VERIFY_BYTES;
    this.maxPrefixVerifyBytesPerWindow =
      options.maxPrefixVerifyBytesPerWindow ??
      Math.max(DEFAULT_MAX_PREFIX_VERIFY_BYTES_PER_WINDOW, this.maxPrefixVerifyBytes);
    this.prefixVerifyWindowMs = options.prefixVerifyWindowMs ?? DEFAULT_PREFIX_VERIFY_WINDOW_MS;
    this.anchorVerifyBytes =
      options.anchorVerifyBytes ?? Math.min(DEFAULT_ANCHOR_VERIFY_BYTES, this.maxPrefixVerifyBytes);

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
      this.fdHandle = undefined;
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

  get isOpen(): boolean {
    return this.fdHandle !== undefined;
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

  captureCheckpointFingerprint(): {
    fingerprint: ObservedByteFingerprint | undefined;
    verified: boolean;
  } {
    const fingerprint = this.getTrailingFingerprint();
    if (fingerprint === undefined) {
      return { fingerprint: undefined, verified: true };
    }
    if (this.fdHandle === undefined) {
      return { fingerprint, verified: false };
    }
    const fd = this.fdHandle.fd;
    const fsFstat = this.fsOps?.fstatSync ?? fstatSync;
    const fsRead = this.fsOps?.readSync ?? readSync;
    try {
      const fdStat = fsFstat(fd, { bigint: true });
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
        const diskHash = hashFdRange(fd, 0, fingerprint.length, fsRead);
        return {
          fingerprint,
          verified: diskHash === fingerprint.sha256,
        };
      }
      const fullHash = createHash("sha256");
      const consumedDiskHash = createHash("sha256");
      if (
        !feedFdRangeToHash(fd, fullHash, 0, fingerprint.offset, fsRead) ||
        !feedFdRangeToHashes(
          fd,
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

  get prefixVerifiedByteCount(): number {
    return this.totalPrefixVerifiedBytes;
  }

  get prefixVerifyWindowByteCount(): number {
    this.pruneVerifyWindow(performance.now());
    return this.verifyWindowBytes;
  }

  private releaseManagedFd(handle: ManagedFd): void {
    handle.closeRequested = true;
    if (handle.opsInFlight === 0 && !handle.closed) {
      handle.closed = true;
      const fsClose = this.fsOps?.closeSync ?? closeSync;
      try {
        fsClose(handle.fd);
      } catch {
        // ignore close error
      }
    }
  }

  private pruneVerifyWindow(nowMs: number): void {
    if (this.prefixVerifyWindowMs <= 0) {
      this.verifyWindowEntries.length = 0;
      this.verifyWindowBytes = 0;
      return;
    }
    const cutoff = nowMs - this.prefixVerifyWindowMs;
    while (this.verifyWindowEntries.length > 0 && this.verifyWindowEntries[0]!.atMs <= cutoff) {
      this.verifyWindowBytes -= this.verifyWindowEntries.shift()!.bytes;
    }
    if (this.verifyWindowEntries.length === 0) {
      this.verifyWindowBytes = 0;
    }
  }

  private checkSinglePassPrefixVerifyLimit(byteLength: number): void {
    if (byteLength > this.maxPrefixVerifyBytes) {
      throw new SourceLostError(
        `Source file prefix size (${byteLength} bytes) exceeds prefix continuity verification limit (${this.maxPrefixVerifyBytes} bytes)`,
      );
    }
  }

  /**
   * Validates the per-pass prefix size cap (failing closed with SourceLostError if exceeded) and
   * returns the number of milliseconds to defer before starting another verification pass if the
   * current sliding-window I/O budget is full (0 means verification may proceed immediately).
   */
  private getPrefixVerifyThrottleDelayMs(byteLength: number, nowMs = performance.now()): number {
    if (byteLength <= 0) {
      return 0;
    }
    this.checkSinglePassPrefixVerifyLimit(byteLength);
    if (this.prefixVerifyWindowMs <= 0) {
      return 0;
    }
    this.pruneVerifyWindow(nowMs);
    if (this.verifyWindowBytes === 0) {
      return 0;
    }
    if (this.verifyWindowBytes + byteLength <= this.maxPrefixVerifyBytesPerWindow) {
      return 0;
    }
    let remaining = this.verifyWindowBytes;
    let waitUntilMs = nowMs + this.prefixVerifyWindowMs;
    for (const entry of this.verifyWindowEntries) {
      remaining -= entry.bytes;
      if (remaining <= 0 || remaining + byteLength <= this.maxPrefixVerifyBytesPerWindow) {
        waitUntilMs = entry.atMs + this.prefixVerifyWindowMs;
        break;
      }
    }
    return Math.max(1, Math.ceil(waitUntilMs - nowMs));
  }

  private recordPrefixVerifiedBytes(bytes: number, nowMs = performance.now()): void {
    if (bytes <= 0) {
      return;
    }
    this.totalPrefixVerifiedBytes += bytes;
    if (this.prefixVerifyWindowMs > 0) {
      this.pruneVerifyWindow(nowMs);
      this.verifyWindowEntries.push({ atMs: nowMs, bytes });
      this.verifyWindowBytes += bytes;
    }
  }

  private verifyPrefixSync(
    fd: number,
    startOffset: number,
    byteLength: number,
    expectedDigest: Buffer,
  ): number {
    const throttleDelayMs = this.getPrefixVerifyThrottleDelayMs(byteLength);
    if (throttleDelayMs > 0) {
      return throttleDelayMs;
    }
    verifyOpenFdRangeSha256(fd, startOffset, byteLength, expectedDigest, this.fsOps?.readSync ?? readSync);
    this.recordPrefixVerifiedBytes(byteLength);
    return 0;
  }

  private readChunkAsync(
    handle: ManagedFd,
    runGen: number,
    buf: Buffer,
    offset: number,
    length: number,
    position: number,
  ): Promise<number> {
    return new Promise<number>((resolve, reject) => {
      if (
        this.stopped ||
        this.runGeneration !== runGen ||
        this.fdHandle !== handle ||
        handle.closeRequested ||
        handle.closed
      ) {
        resolve(-1);
        return;
      }
      handle.opsInFlight += 1;
      const finish = (err: NodeJS.ErrnoException | null, bytesRead: number) => {
        handle.opsInFlight -= 1;
        if (handle.closeRequested && handle.opsInFlight === 0 && !handle.closed) {
          handle.closed = true;
          try {
            closeSync(handle.fd);
          } catch {
            // ignore close error
          }
        }
        if (
          this.stopped ||
          this.runGeneration !== runGen ||
          this.fdHandle !== handle ||
          handle.closeRequested
        ) {
          resolve(-1);
          return;
        }
        if (err) {
          reject(err);
          return;
        }
        resolve(bytesRead);
      };
      try {
        read(handle.fd, buf, offset, length, position, (err, bytesRead) => {
          finish(err, bytesRead);
        });
      } catch (err) {
        finish(err as NodeJS.ErrnoException, 0);
      }
    });
  }

  private async verifyPrefixAsync(
    handle: ManagedFd,
    runGen: number,
    startOffset: number,
    byteLength: number,
    expectedDigest: Buffer,
  ): Promise<{ status: "verified" } | { status: "cancelled" } | { status: "throttled"; retryAfterMs: number }> {
    if (this.stopped || this.runGeneration !== runGen || this.fdHandle !== handle) {
      return { status: "cancelled" };
    }
    const throttleDelayMs = this.getPrefixVerifyThrottleDelayMs(byteLength);
    if (throttleDelayMs > 0) {
      return { status: "throttled", retryAfterMs: throttleDelayMs };
    }
    const hash = createHash("sha256");
    let verifiedBytes = 0;
    try {
      if (byteLength > 0) {
        const chunkSize = Math.min(DEFAULT_STREAM_CHUNK_BYTES, byteLength);
        const buf = Buffer.allocUnsafe(chunkSize);
        let pos = 0;
        while (pos < byteLength) {
          if (this.stopped || this.runGeneration !== runGen || this.fdHandle !== handle) {
            return { status: "cancelled" };
          }
          const toRead = Math.min(chunkSize, byteLength - pos);
          let n: number;
          try {
            n = await this.readChunkAsync(handle, runGen, buf, 0, toRead, startOffset + pos);
          } catch (err) {
            if ((err as NodeJS.ErrnoException)?.code === "EINTR") {
              continue;
            }
            throw err;
          }
          if (n < 0 || this.stopped || this.runGeneration !== runGen || this.fdHandle !== handle) {
            return { status: "cancelled" };
          }
          if (n === 0) {
            throw new SourceLostError("Source file shrunk during checkpoint verification");
          }
          hash.update(buf.subarray(0, n));
          pos += n;
          verifiedBytes += n;
        }
      }
    } finally {
      if (verifiedBytes > 0) {
        this.recordPrefixVerifiedBytes(verifiedBytes);
      }
    }
    if (this.stopped || this.runGeneration !== runGen || this.fdHandle !== handle) {
      return { status: "cancelled" };
    }
    const actual = hash.digest();
    if (actual.length !== expectedDigest.length || !timingSafeEqual(actual, expectedDigest)) {
      throw new SourceLostError("Source file checkpoint digest mismatch; file was rewritten in place");
    }
    return { status: "verified" };
  }

  private statPinnedPathOrFail(failLost: (reason: string) => void): BigIntStats | undefined {
    const fsLstat = this.fsOps?.lstatSync ?? lstatSync;
    let pathStat: BigIntStats;
    try {
      pathStat = fsLstat(this.filePath, { bigint: true });
    } catch (err) {
      if ((err as NodeJS.ErrnoException)?.code === "ENOENT") {
        failLost("Source file disappeared during live tailing");
        return undefined;
      }
      throw err;
    }
    if (pathStat.isSymbolicLink() || !pathStat.isFile()) {
      failLost("Source file became a symlink or non-file; stopped tailing");
      return undefined;
    }
    if (pathStat.ino !== this.pinnedIno || pathStat.dev !== this.pinnedDev) {
      failLost("Source file identity changed during live tailing; stopped for safety");
      return undefined;
    }
    const pathSize = parseExactStatSize(pathStat.size);
    if (pathSize !== undefined && this.failOnShrink) {
      if (pathSize < Math.max(this.offset, this.observedSize)) {
        failLost("Source file shrunk or rotated during live tailing");
        return undefined;
      }
      if (pathSize > this.observedSize) {
        this.observedSize = pathSize;
      }
    }
    return pathStat;
  }

  private processIncomingChunk(
    incoming: Buffer,
    onLine: (line: string, meta: JsonlLineMeta) => void,
    failLost: (reason: string) => void,
    isCurrentRun: () => boolean,
  ): boolean {
    const chunkStartOffset = this.offset;
    this.consumedPrefixHash?.update(incoming);
    if (this.rangeHash !== undefined) {
      const rangeEnd = this.rangeHashOffset + this.rangeHashedBytes;
      if (chunkStartOffset === rangeEnd) {
        this.rangeHash.update(incoming);
        this.rangeHashedBytes += incoming.length;
      } else if (chunkStartOffset < rangeEnd && chunkStartOffset + incoming.length > rangeEnd) {
        const tailSlice = incoming.subarray(rangeEnd - chunkStartOffset);
        this.rangeHash.update(tailSlice);
        this.rangeHashedBytes += tailSlice.length;
      }
    }
    this.offset += incoming.length;
    if (this.offset > this.observedSize) {
      this.observedSize = this.offset;
    }
    const lines: Array<{ raw: string; startOffset: number; endOffset: number }> = [];
    let cursor = 0;
    let nlIdx = incoming.indexOf(0x0a, cursor);
    while (nlIdx !== -1) {
      const segment = incoming.subarray(cursor, nlIdx);
      if (this.pendingBytes + segment.length > DEFAULT_MAX_LINE_BYTES) {
        failLost("JSONL line exceeds maximum buffered size");
        return false;
      }
      const lineStartOffset =
        this.pendingChunks.length > 0 ? this.currentLineStartOffset : chunkStartOffset + cursor;
      const lineEndOffset = chunkStartOffset + nlIdx + 1;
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
      lines.push({
        raw: lineBuf.subarray(0, lineEnd).toString("utf8"),
        startOffset: lineStartOffset,
        endOffset: lineEndOffset,
      });

      cursor = nlIdx + 1;
      this.currentLineStartOffset = chunkStartOffset + cursor;
      nlIdx = incoming.indexOf(0x0a, cursor);
    }

    if (cursor < incoming.length) {
      if (this.pendingChunks.length === 0) {
        this.currentLineStartOffset = chunkStartOffset + cursor;
      }
      const tail = Buffer.from(incoming.subarray(cursor));
      if (this.pendingBytes + tail.length > DEFAULT_MAX_LINE_BYTES) {
        failLost("JSONL line exceeds maximum buffered size");
        return false;
      }
      this.pendingChunks.push(tail);
      this.pendingBytes += tail.length;
    }

    for (const entry of lines) {
      if (!isCurrentRun()) break;
      const trimmed = entry.raw.trim();
      if (trimmed) {
        onLine(trimmed, { startOffset: entry.startOffset, endOffset: entry.endOffset });
      }
    }
    return isCurrentRun();
  }

  private openPinnedFd(): void {
    const fsLstat = this.fsOps?.lstatSync ?? lstatSync;
    const fsFstat = this.fsOps?.fstatSync ?? fstatSync;
    const fsOpen = this.fsOps?.openSync ?? openSync;
    const fsRead = this.fsOps?.readSync ?? readSync;
    const fsClose = this.fsOps?.closeSync ?? closeSync;
    let pathStat: BigIntStats;
    try {
      pathStat = fsLstat(this.filePath, { bigint: true });
    } catch (err) {
      if (this.strictPin && (err as NodeJS.ErrnoException)?.code === "ENOENT") {
        throw new SourceLostError("Source file disappeared before live tailing started");
      }
      throw err;
    }
    if (pathStat.isSymbolicLink() || !pathStat.isFile()) {
      throw new SourceLostError("Source file is a symlink or non-file");
    }
    const pathSize = parseExactStatSize(pathStat.size);
    if (pathSize === undefined) {
      throw new SourceLostError("Source file size exceeds supported range");
    }
    let fd: number;
    try {
      fd = fsOpen(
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
      const fdStat = fsFstat(fd, { bigint: true });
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
      let observed = this.observedSize;
      if (this.failOnShrink) {
        if (pathSize < observed) {
          throw new SourceLostError("Source file shrunk before live tailing started");
        }
        observed = Math.max(observed, pathSize);
        if (fileSize < observed) {
          throw new SourceLostError("Source file shrunk before live tailing started");
        }
        observed = Math.max(observed, fileSize);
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
      this.verifyObservedFingerprintOnFd(fd, fileSize, startOffset);
      const verifyStartOffset =
        this.continuityMode === "anchor"
          ? Math.max(0, startOffset - this.anchorVerifyBytes)
          : 0;
      const verifyLength = startOffset - verifyStartOffset;
      let prefixHash: Hash | undefined;
      let verifiedStat = fdStat;
      if (this.expectedPrefixDigest !== undefined || this.verifyPrefixContinuity) {
        this.checkSinglePassPrefixVerifyLimit(verifyLength);
        if (this.expectedPrefixDigest !== undefined) {
          prefixHash = verifyOpenFdRangeSha256(fd, 0, startOffset, this.expectedPrefixDigest, fsRead);
        } else {
          prefixHash = hashOpenFdRangeSha256(fd, verifyStartOffset, verifyLength, fsRead);
        }
        this.recordPrefixVerifiedBytes(verifyLength);
        if (this.expectedPrefixDigest !== undefined || this.observedFingerprint !== undefined || startOffset > 0) {
          const postFdStat = fsFstat(fd, { bigint: true });
          const postSize = parseExactStatSize(postFdStat.size);
          if (
            !postFdStat.isFile() ||
            postFdStat.nlink === 0n ||
            postFdStat.dev !== fdStat.dev ||
            postFdStat.ino !== fdStat.ino ||
            postSize === undefined ||
            postSize < startOffset ||
            (this.failOnShrink && postSize < observed)
          ) {
            throw new SourceLostError("Source file changed during checkpoint verification");
          }
          if (this.failOnShrink) {
            observed = Math.max(observed, postSize);
          }
          let postPathStat: BigIntStats;
          try {
            postPathStat = fsLstat(this.filePath, { bigint: true });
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
      } else if (this.observedFingerprint !== undefined) {
        const postFdStat = fsFstat(fd, { bigint: true });
        const postSize = parseExactStatSize(postFdStat.size);
        if (
          !postFdStat.isFile() ||
          postFdStat.nlink === 0n ||
          postFdStat.dev !== fdStat.dev ||
          postFdStat.ino !== fdStat.ino ||
          postSize === undefined ||
          (this.failOnShrink && postSize < observed)
        ) {
          throw new SourceLostError("Source file changed or was unlinked before live tailing started");
        }
        if (this.failOnShrink) {
          observed = Math.max(observed, postSize);
        }
        verifiedStat = postFdStat;
      }
      if (this.observedFingerprint === undefined) {
        this.rangeHashOffset = startOffset;
        this.rangeHash = createHash("sha256");
        this.rangeHashedBytes = 0;
      }
      this.pinnedDev = fdStat.dev;
      this.pinnedIno = fdStat.ino;
      this.offset = startOffset;
      this.observedSize = Math.max(observed, fileSize, startOffset);
      this.verifyStartOffset = verifyStartOffset;
      this.currentLineStartOffset = startOffset;
      this.consumedPrefixHash = prefixHash;
      this.lastStatMtimeNs = verifiedStat.mtimeNs;
      this.lastStatCtimeNs = verifiedStat.ctimeNs;
      this.fdHandle = {
        fd,
        opsInFlight: 0,
        closeRequested: false,
        closed: false,
      };
    } catch (err) {
      this.fdHandle = undefined;
      try {
        fsClose(fd);
      } catch {
        // ignore close failure
      }
      throw err;
    }
  }

  start(onLine: (line: string, meta: JsonlLineMeta) => void, onError?: (err: Error) => void): () => void {
    if (this.running) {
      this.stop();
    }
    const runGen = ++this.runGeneration;
    this.stopped = false;
    this.running = true;
    let initialDrain = true;
    let initialDeferredDelayMs: number | undefined;
    let startupError: Error | undefined;
    let drainInFlight = false;
    let drainPending = false;
    let drainImmediate: ReturnType<typeof setImmediate> | undefined;
    let deferredDrainTimer: ReturnType<typeof setTimeout> | undefined;
    let deferredDrainDeadlineMs: number | undefined;

    this.cancelActiveRun = () => {
      drainPending = false;
      if (drainImmediate) {
        clearImmediate(drainImmediate);
        drainImmediate = undefined;
      }
      if (deferredDrainTimer) {
        clearTimeout(deferredDrainTimer);
        deferredDrainTimer = undefined;
      }
      deferredDrainDeadlineMs = undefined;
    };

    const isCurrentRun = () => !this.stopped && this.runGeneration === runGen;

    const scheduleDeferredDrain = (delayMs: number) => {
      if (!isCurrentRun()) {
        return;
      }
      const clampedDelay = Math.max(1, Math.ceil(delayMs));
      const nextDeadline = performance.now() + clampedDelay;
      if (
        deferredDrainTimer !== undefined &&
        deferredDrainDeadlineMs !== undefined &&
        deferredDrainDeadlineMs <= nextDeadline
      ) {
        return;
      }
      if (deferredDrainTimer !== undefined) {
        clearTimeout(deferredDrainTimer);
      }
      deferredDrainDeadlineMs = nextDeadline;
      deferredDrainTimer = setTimeout(() => {
        deferredDrainTimer = undefined;
        deferredDrainDeadlineMs = undefined;
        if (!isCurrentRun()) {
          return;
        }
        scheduleLiveDrain();
      }, clampedDelay);
      deferredDrainTimer.unref?.();
    };

    const reportError = (err: Error) => {
      if (initialDrain) {
        startupError ??= err;
        return;
      }
      if (!isCurrentRun()) {
        return;
      }
      onError?.(err);
    };

    const failLost = (reason: string) => {
      if (!isCurrentRun()) {
        return;
      }
      this.stop();
      const err = new SourceLostError(reason);
      if (initialDrain) {
        startupError ??= err;
        return;
      }
      onError?.(err);
    };

    const drainSync = () => {
      if (!isCurrentRun()) {
        return;
      }
      try {
        if (this.fdHandle === undefined) {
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

        const handle = this.fdHandle!;
        const fd = handle.fd;
        const fsFstat = this.fsOps?.fstatSync ?? fstatSync;
        const fsRead = this.fsOps?.readSync ?? readSync;
        const fdStat = fsFstat(fd, { bigint: true });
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

        if (!this.statPinnedPathOrFail(failLost)) {
          return;
        }

        if (fileSize < Math.max(this.offset, this.observedSize)) {
          if (this.failOnShrink) {
            failLost("Source file shrunk or rotated during live tailing");
            return;
          }
          this.offset = 0;
          this.observedSize = fileSize;
          this.verifyStartOffset = 0;
          this.currentLineStartOffset = 0;
          this.pendingChunks = [];
          this.pendingBytes = 0;
          if (this.verifyPrefixContinuity) {
            this.consumedPrefixHash = createHash("sha256");
          }
        } else if (fileSize > this.observedSize) {
          this.observedSize = fileSize;
        }
        if (fileSize === this.offset) {
          if (this.pendingFingerprintCheck && this.observedFingerprint !== undefined) {
            try {
              this.verifyObservedFingerprintOnFd(fd, fileSize, this.offset);
            } catch (err) {
              if (err instanceof SourceLostError) {
                failLost(err.message);
                return;
              }
              throw err;
            }
            const postVerifyFdStat = fsFstat(fd, { bigint: true });
            const postVerifySize = parseExactStatSize(postVerifyFdStat.size);
            if (
              !postVerifyFdStat.isFile() ||
              postVerifyFdStat.nlink === 0n ||
              postVerifyFdStat.dev !== this.pinnedDev ||
              postVerifyFdStat.ino !== this.pinnedIno ||
              postVerifySize === undefined ||
              (this.failOnShrink && postVerifySize < Math.max(this.offset, this.observedSize))
            ) {
              failLost("Source file shrunk or rotated during live tailing");
              return;
            }
            if (postVerifySize > this.observedSize) {
              this.observedSize = postVerifySize;
            }
            this.pendingFingerprintCheck = false;
          }
          const verifyLen = this.offset - this.verifyStartOffset;
          if (
            this.verifyPrefixContinuity &&
            verifyLen > 0 &&
            this.consumedPrefixHash !== undefined &&
            (fdStat.mtimeNs !== this.lastStatMtimeNs || fdStat.ctimeNs !== this.lastStatCtimeNs)
          ) {
            const throttleDelayMs = this.verifyPrefixSync(
              fd,
              this.verifyStartOffset,
              verifyLen,
              this.consumedPrefixHash.copy().digest(),
            );
            if (throttleDelayMs > 0) {
              initialDeferredDelayMs = throttleDelayMs;
              return;
            }
            const postVerifyFdStat = fsFstat(fd, { bigint: true });
            const postVerifySize = parseExactStatSize(postVerifyFdStat.size);
            if (
              !postVerifyFdStat.isFile() ||
              postVerifyFdStat.nlink === 0n ||
              postVerifyFdStat.dev !== this.pinnedDev ||
              postVerifyFdStat.ino !== this.pinnedIno ||
              postVerifySize === undefined ||
              (this.failOnShrink && postVerifySize < this.offset)
            ) {
              failLost("Source file changed during live tailing");
              return;
            }
            if (!this.statPinnedPathOrFail(failLost)) {
              return;
            }
            if (
              postVerifyFdStat.mtimeNs === fdStat.mtimeNs &&
              postVerifyFdStat.ctimeNs === fdStat.ctimeNs &&
              postVerifySize === fileSize
            ) {
              this.lastStatMtimeNs = postVerifyFdStat.mtimeNs;
              this.lastStatCtimeNs = postVerifyFdStat.ctimeNs;
            } else {
              initialDeferredDelayMs = Math.min(initialDeferredDelayMs ?? 1, 1);
            }
          }
          return;
        }
        if (this.pendingFingerprintCheck && this.observedFingerprint !== undefined) {
          try {
            this.verifyObservedFingerprintOnFd(fd, fileSize, this.offset);
          } catch (err) {
            if (err instanceof SourceLostError) {
              failLost(err.message);
              return;
            }
            throw err;
          }
          this.pendingFingerprintCheck = false;
        }

        const initialVerifyLen = this.offset - this.verifyStartOffset;
        if (
          this.verifyPrefixContinuity &&
          initialVerifyLen > 0 &&
          this.consumedPrefixHash !== undefined
        ) {
          const throttleDelayMs = this.verifyPrefixSync(
            fd,
            this.verifyStartOffset,
            initialVerifyLen,
            this.consumedPrefixHash.copy().digest(),
          );
          if (throttleDelayMs > 0) {
            initialDeferredDelayMs = throttleDelayMs;
            return;
          }
          const postVerifyFdStat = fstatSync(fd, { bigint: true });
          const postVerifySize = parseExactStatSize(postVerifyFdStat.size);
          if (
            !postVerifyFdStat.isFile() ||
            postVerifyFdStat.nlink === 0n ||
            postVerifyFdStat.dev !== this.pinnedDev ||
            postVerifyFdStat.ino !== this.pinnedIno ||
            postVerifySize === undefined
          ) {
            failLost("Source file changed during live tailing");
            return;
          }
          if (this.failOnShrink && postVerifySize < fileSize) {
            failLost("Source file shrunk during live tailing");
            return;
          }
          if (!this.statPinnedPathOrFail(failLost)) {
            return;
          }
          if (postVerifySize > fileSize) {
            initialDeferredDelayMs = Math.min(initialDeferredDelayMs ?? 1, 1);
          }
        }

        let observedSize = fileSize;
        let observedMtimeNs = fdStat.mtimeNs;
        let observedCtimeNs = fdStat.ctimeNs;
        const readBuf = Buffer.allocUnsafe(
          Math.min(DEFAULT_STREAM_CHUNK_BYTES, fileSize - this.offset),
        );
        while (this.offset < fileSize && isCurrentRun() && this.fdHandle === handle) {
          const toRead = Math.min(readBuf.length, fileSize - this.offset);
          let bytesRead: number;
          try {
            bytesRead = fsRead(fd, readBuf, 0, toRead, this.offset);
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

          const postFdStat = fsFstat(fd, { bigint: true });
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
          const chunk = readBuf.subarray(0, bytesRead);
          const metadataChanged =
            postSize !== observedSize ||
            postFdStat.mtimeNs !== observedMtimeNs ||
            postFdStat.ctimeNs !== observedCtimeNs;
          if (
            this.verifyPrefixContinuity &&
            this.consumedPrefixHash !== undefined &&
            metadataChanged
          ) {
            const verifyWithChunkLen = this.offset - this.verifyStartOffset + bytesRead;
            const expectedWithChunkDigest = this.consumedPrefixHash.copy().update(chunk).digest();
            let verifySize = postSize;
            let verifyMtimeNs = postFdStat.mtimeNs;
            let verifyCtimeNs = postFdStat.ctimeNs;
            let stabilized = false;
            for (let attempt = 0; attempt < MAX_CHUNK_METADATA_VERIFY_RETRIES; attempt += 1) {
              const throttleDelayMs = this.verifyPrefixSync(
                fd,
                this.verifyStartOffset,
                verifyWithChunkLen,
                expectedWithChunkDigest,
              );
              if (throttleDelayMs > 0) {
                initialDeferredDelayMs = throttleDelayMs;
                return;
              }
              const recheckFdStat = fstatSync(fd, { bigint: true });
              const recheckSize = parseExactStatSize(recheckFdStat.size);
              if (
                !recheckFdStat.isFile() ||
                recheckFdStat.nlink === 0n ||
                recheckFdStat.dev !== this.pinnedDev ||
                recheckFdStat.ino !== this.pinnedIno ||
                recheckSize === undefined
              ) {
                failLost("Source file changed during live tailing");
                return;
              }
              if (this.failOnShrink && recheckSize < fileSize) {
                failLost("Source file shrunk during live tailing");
                return;
              }
              if (!this.statPinnedPathOrFail(failLost)) {
                return;
              }
              if (
                recheckSize === verifySize &&
                recheckFdStat.mtimeNs === verifyMtimeNs &&
                recheckFdStat.ctimeNs === verifyCtimeNs
              ) {
                observedSize = recheckSize;
                observedMtimeNs = recheckFdStat.mtimeNs;
                observedCtimeNs = recheckFdStat.ctimeNs;
                this.lastStatMtimeNs = recheckFdStat.mtimeNs;
                this.lastStatCtimeNs = recheckFdStat.ctimeNs;
                if (recheckSize > fileSize) {
                  initialDeferredDelayMs = Math.min(initialDeferredDelayMs ?? 1, 1);
                }
                stabilized = true;
                break;
              }
              verifySize = recheckSize;
              verifyMtimeNs = recheckFdStat.mtimeNs;
              verifyCtimeNs = recheckFdStat.ctimeNs;
            }
            if (!stabilized) {
              initialDeferredDelayMs = Math.min(initialDeferredDelayMs ?? 1, 1);
              return;
            }
          } else {
            observedSize = postSize;
            observedMtimeNs = postFdStat.mtimeNs;
            observedCtimeNs = postFdStat.ctimeNs;
            this.lastStatMtimeNs = postFdStat.mtimeNs;
            this.lastStatCtimeNs = postFdStat.ctimeNs;
          }

          if (
            !this.processIncomingChunk(
              chunk,
              onLine,
              failLost,
              isCurrentRun,
            )
          ) {
            return;
          }
        }
      } catch (err) {
        if (!isCurrentRun()) {
          return;
        }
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

    const drainLiveAsync = async (): Promise<void> => {
      if (!isCurrentRun()) {
        return;
      }
      try {
        if (this.fdHandle === undefined) {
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

        const handle = this.fdHandle!;
        const fd = handle.fd;
        const fsFstat = this.fsOps?.fstatSync ?? fstatSync;
        const fsRead = this.fsOps?.readSync ?? readSync;
        const fdStat = fsFstat(fd, { bigint: true });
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

        if (!this.statPinnedPathOrFail(failLost)) {
          return;
        }

        if (fileSize < Math.max(this.offset, this.observedSize)) {
          if (this.failOnShrink) {
            failLost("Source file shrunk or rotated during live tailing");
            return;
          }
          this.offset = 0;
          this.observedSize = fileSize;
          this.verifyStartOffset = 0;
          this.currentLineStartOffset = 0;
          this.pendingChunks = [];
          this.pendingBytes = 0;
          if (this.verifyPrefixContinuity) {
            this.consumedPrefixHash = createHash("sha256");
          }
        } else if (fileSize > this.observedSize) {
          this.observedSize = fileSize;
        }

        if (fileSize === this.offset) {
          const verifyLen = this.offset - this.verifyStartOffset;
          if (
            this.verifyPrefixContinuity &&
            verifyLen > 0 &&
            this.consumedPrefixHash !== undefined &&
            (fdStat.mtimeNs !== this.lastStatMtimeNs || fdStat.ctimeNs !== this.lastStatCtimeNs)
          ) {
            const verifyOffset = this.offset;
            const verifyResult = await this.verifyPrefixAsync(
              handle,
              runGen,
              this.verifyStartOffset,
              verifyLen,
              this.consumedPrefixHash.copy().digest(),
            );
            if (verifyResult.status === "throttled") {
              drainPending = false;
              scheduleDeferredDrain(verifyResult.retryAfterMs);
              return;
            }
            if (verifyResult.status !== "verified" || !isCurrentRun() || this.fdHandle !== handle) {
              return;
            }
            const postVerifyFdStat = fstatSync(fd, { bigint: true });
            const postVerifySize = parseExactStatSize(postVerifyFdStat.size);
            if (
              !postVerifyFdStat.isFile() ||
              postVerifyFdStat.nlink === 0n ||
              postVerifyFdStat.dev !== this.pinnedDev ||
              postVerifyFdStat.ino !== this.pinnedIno ||
              postVerifySize === undefined ||
              (this.failOnShrink && postVerifySize < verifyOffset)
            ) {
              failLost("Source file changed during live tailing");
              return;
            }
            if (!this.statPinnedPathOrFail(failLost)) {
              return;
            }
            if (
              postVerifyFdStat.mtimeNs === fdStat.mtimeNs &&
              postVerifyFdStat.ctimeNs === fdStat.ctimeNs &&
              postVerifySize === fileSize
            ) {
              this.lastStatMtimeNs = postVerifyFdStat.mtimeNs;
              this.lastStatCtimeNs = postVerifyFdStat.ctimeNs;
            } else {
              drainPending = true;
            }
          }
          return;
        }

        const initialVerifyLen = this.offset - this.verifyStartOffset;
        if (
          this.verifyPrefixContinuity &&
          initialVerifyLen > 0 &&
          this.consumedPrefixHash !== undefined
        ) {
          const verifyResult = await this.verifyPrefixAsync(
            handle,
            runGen,
            this.verifyStartOffset,
            initialVerifyLen,
            this.consumedPrefixHash.copy().digest(),
          );
          if (verifyResult.status === "throttled") {
            drainPending = false;
            scheduleDeferredDrain(verifyResult.retryAfterMs);
            return;
          }
          if (verifyResult.status !== "verified" || !isCurrentRun() || this.fdHandle !== handle) {
            return;
          }
          const postVerifyFdStat = fstatSync(fd, { bigint: true });
          const postVerifySize = parseExactStatSize(postVerifyFdStat.size);
          if (
            !postVerifyFdStat.isFile() ||
            postVerifyFdStat.nlink === 0n ||
            postVerifyFdStat.dev !== this.pinnedDev ||
            postVerifyFdStat.ino !== this.pinnedIno ||
            postVerifySize === undefined
          ) {
            failLost("Source file changed during live tailing");
            return;
          }
          if (this.failOnShrink && postVerifySize < fileSize) {
            failLost("Source file shrunk during live tailing");
            return;
          }
          if (!this.statPinnedPathOrFail(failLost)) {
            return;
          }
          if (postVerifySize > fileSize) {
            drainPending = true;
          }
        }

        let observedSize = fileSize;
        let observedMtimeNs = fdStat.mtimeNs;
        let observedCtimeNs = fdStat.ctimeNs;
        const readBuf = Buffer.allocUnsafe(
          Math.min(DEFAULT_STREAM_CHUNK_BYTES, fileSize - this.offset),
        );
        while (this.offset < fileSize && isCurrentRun() && this.fdHandle === handle) {
          const toRead = Math.min(readBuf.length, fileSize - this.offset);
          let bytesRead: number;
          try {
            bytesRead = fsRead(fd, readBuf, 0, toRead, this.offset);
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

          const postFdStat = fsFstat(fd, { bigint: true });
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
          const chunk = readBuf.subarray(0, bytesRead);
          const metadataChanged =
            postSize !== observedSize ||
            postFdStat.mtimeNs !== observedMtimeNs ||
            postFdStat.ctimeNs !== observedCtimeNs;
          if (
            this.verifyPrefixContinuity &&
            this.consumedPrefixHash !== undefined &&
            metadataChanged
          ) {
            const verifyWithChunkLen = this.offset - this.verifyStartOffset + bytesRead;
            const expectedWithChunkDigest = this.consumedPrefixHash.copy().update(chunk).digest();
            let verifySize = postSize;
            let verifyMtimeNs = postFdStat.mtimeNs;
            let verifyCtimeNs = postFdStat.ctimeNs;
            let stabilized = false;
            for (let attempt = 0; attempt < MAX_CHUNK_METADATA_VERIFY_RETRIES; attempt += 1) {
              const verifyResult = await this.verifyPrefixAsync(
                handle,
                runGen,
                this.verifyStartOffset,
                verifyWithChunkLen,
                expectedWithChunkDigest,
              );
              if (verifyResult.status === "throttled") {
                drainPending = false;
                scheduleDeferredDrain(verifyResult.retryAfterMs);
                return;
              }
              if (verifyResult.status !== "verified" || !isCurrentRun() || this.fdHandle !== handle) {
                return;
              }
              const recheckFdStat = fstatSync(fd, { bigint: true });
              const recheckSize = parseExactStatSize(recheckFdStat.size);
              if (
                !recheckFdStat.isFile() ||
                recheckFdStat.nlink === 0n ||
                recheckFdStat.dev !== this.pinnedDev ||
                recheckFdStat.ino !== this.pinnedIno ||
                recheckSize === undefined
              ) {
                failLost("Source file changed during live tailing");
                return;
              }
              if (this.failOnShrink && recheckSize < fileSize) {
                failLost("Source file shrunk during live tailing");
                return;
              }
              if (!this.statPinnedPathOrFail(failLost)) {
                return;
              }
              if (
                recheckSize === verifySize &&
                recheckFdStat.mtimeNs === verifyMtimeNs &&
                recheckFdStat.ctimeNs === verifyCtimeNs
              ) {
                observedSize = recheckSize;
                observedMtimeNs = recheckFdStat.mtimeNs;
                observedCtimeNs = recheckFdStat.ctimeNs;
                this.lastStatMtimeNs = recheckFdStat.mtimeNs;
                this.lastStatCtimeNs = recheckFdStat.ctimeNs;
                if (recheckSize > fileSize) {
                  drainPending = true;
                }
                stabilized = true;
                break;
              }
              verifySize = recheckSize;
              verifyMtimeNs = recheckFdStat.mtimeNs;
              verifyCtimeNs = recheckFdStat.ctimeNs;
            }
            if (!stabilized) {
              drainPending = false;
              scheduleDeferredDrain(Math.max(1, Math.min(this.pollIntervalMs, 25)));
              return;
            }
          } else {
            observedSize = postSize;
            observedMtimeNs = postFdStat.mtimeNs;
            observedCtimeNs = postFdStat.ctimeNs;
            this.lastStatMtimeNs = postFdStat.mtimeNs;
            this.lastStatCtimeNs = postFdStat.ctimeNs;
          }

          if (
            !this.processIncomingChunk(
              chunk,
              onLine,
              failLost,
              isCurrentRun,
            )
          ) {
            return;
          }
          if (this.offset < fileSize && isCurrentRun() && this.fdHandle === handle) {
            await yieldToEventLoop();
            if (!isCurrentRun() || this.fdHandle !== handle) {
              return;
            }
            if (!this.statPinnedPathOrFail(failLost)) {
              return;
            }
          }
        }
      } catch (err) {
        if (!isCurrentRun()) {
          return;
        }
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

    const scheduleLiveDrain = () => {
      if (!isCurrentRun()) {
        return;
      }
      if (drainInFlight) {
        drainPending = true;
        return;
      }
      drainInFlight = true;
      void drainLiveAsync().finally(() => {
        drainInFlight = false;
        if (drainPending && isCurrentRun()) {
          drainPending = false;
          drainImmediate = setImmediate(() => {
            drainImmediate = undefined;
            if (!isCurrentRun()) {
              return;
            }
            scheduleLiveDrain();
          });
          drainImmediate.unref?.();
        }
      });
    };

    // Immediate synchronous drain in case startFrom === "start" or lines/rotation occurred before start()
    drainSync();
    initialDrain = false;
    if (startupError) {
      if (this.runGeneration === runGen) {
        this.stop();
      }
      if (onError) {
        onError(startupError);
        return () => {};
      }
      throw startupError;
    }

    if (isCurrentRun()) {
      try {
        this.watcher = watch(this.filePath, () => {
          if (!isCurrentRun()) return;
          scheduleLiveDrain();
        });
        this.watcher.on("error", (err) => {
          if (!isCurrentRun()) return;
          onError?.(err instanceof Error ? err : new Error(String(err)));
        });
      } catch {
        // Fallback to polling only if fs.watch cannot attach
      }

      this.timer = setInterval(() => {
        if (!isCurrentRun()) return;
        scheduleLiveDrain();
      }, this.pollIntervalMs);
      this.timer.unref?.();

      if (initialDeferredDelayMs !== undefined) {
        scheduleDeferredDrain(initialDeferredDelayMs);
      }
    }

    return () => {
      if (this.runGeneration === runGen) {
        this.stop();
      }
    };
  }

  stop(): void {
    this.runGeneration += 1;
    this.stopped = true;
    this.running = false;
    this.cancelActiveRun?.();
    this.cancelActiveRun = undefined;
    this.verifyStartOffset = 0;
    this.currentLineStartOffset = 0;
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
    const handle = this.fdHandle;
    this.fdHandle = undefined;
    if (handle) {
      this.releaseManagedFd(handle);
    }
  }
}
