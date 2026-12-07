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
  type Stats,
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
import { parseExactStatId, parseExactStatSize, sameStatId, type FileStatId } from "./stat-id.ts";

export type FileIdentityId = FileStatId;
export type FileStatLike = Stats | BigIntStats;

export function normalizeFileIdentityId(value: FileIdentityId): bigint | null {
  return parseExactStatId(value) ?? null;
}

export function fileIdentityEqual(a: FileIdentityId, b: FileIdentityId): boolean {
  return sameStatId(a, b);
}

export function isUnlinkedStat(stat: FileStatLike): boolean {
  return stat.nlink === 0 || stat.nlink === 0n;
}

export function statSizeToSafeNumber(stat: FileStatLike): number {
  const size = parseExactStatSize(stat.size);
  if (size === undefined) {
    throw new SourceLostError("Source file size out of safe integer range");
  }
  return size;
}

const SHA256_HEX_RE = /^[0-9a-f]{64}$/i;

function statTimestampNs(stat: FileStatLike, field: "mtimeNs" | "ctimeNs"): bigint | undefined {
  const val = (stat as Partial<BigIntStats>)[field];
  return typeof val === "bigint" ? val : undefined;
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

export const DEFAULT_TAIL_CHUNK_BYTES = 64 * 1024;
export const DEFAULT_MAX_LIVE_LINE_BYTES = 16 * 1024 * 1024;
export const DEFAULT_MAX_LINES_PER_DRAIN = 256;
export const DEFAULT_MAX_BYTES_PER_DRAIN = 256 * 1024;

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
  /** Hex-encoded SHA-256 digest of all read bytes `[0, bytesRead)` (including any incomplete trailing line). */
  bytesReadSha256: string;
  /** True when unconsumed trailing bytes remain after the last consumed line (an incomplete trailing record). */
  hasTrailingIncomplete: boolean;
  /** Copy of unconsumed trailing bytes `[consumedOffset, bytesRead)` when `hasTrailingIncomplete` is true. */
  trailingPendingBytes?: Buffer;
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
  const fullHash = createHash("sha256");
  const maxBytes = Math.max(0, options.maxBytes);
  if (maxBytes === 0) {
    const emptyDigest = consumedHash.digest("hex");
    return {
      bytesRead: 0,
      consumedOffset: 0,
      consumedSha256: emptyDigest,
      bytesReadSha256: emptyDigest,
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
    fullHash.update(incoming);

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

  const trailingPendingBytes =
    pendingBytes > 0
      ? pendingChunks.length === 1
        ? Buffer.from(pendingChunks[0]!)
        : Buffer.concat(pendingChunks, pendingBytes)
      : undefined;

  return {
    bytesRead,
    consumedOffset,
    consumedSha256: consumedHash.digest("hex"),
    bytesReadSha256: fullHash.digest("hex"),
    hasTrailingIncomplete: pendingBytes > 0,
    trailingPendingBytes,
    eofEarly,
  };
}

/**
 * Async counterpart to `streamCompleteJsonlLinesFromFd` using `fs.read` so multi-megabyte
 * `from_now` priming never blocks the event loop.
 */
export async function streamCompleteJsonlLinesFromFdAsync(
  fd: number,
  onLine: (line: string) => void,
  options: StreamJsonlOptions,
): Promise<StreamJsonlResult> {
  const consumedHash = createHash("sha256");
  const fullHash = createHash("sha256");
  const maxBytes = Math.max(0, options.maxBytes);
  if (maxBytes === 0) {
    const emptyDigest = consumedHash.digest("hex");
    return {
      bytesRead: 0,
      consumedOffset: 0,
      consumedSha256: emptyDigest,
      bytesReadSha256: emptyDigest,
      hasTrailingIncomplete: false,
      eofEarly: false,
    };
  }
  const chunkSize = Math.max(1, options.chunkSize ?? 64 * 1024);
  const maxLineBytes = options.maxLineBytes;
  const readBuf = Buffer.allocUnsafe(Math.min(chunkSize, maxBytes));

  let bytesRead = 0;
  let consumedOffset = 0;
  let pendingChunks: Buffer[] = [];
  let pendingBytes = 0;
  let eofEarly = false;

  while (bytesRead < maxBytes) {
    const toRead = Math.min(readBuf.length, maxBytes - bytesRead);
    let n: number;
    try {
      n = await readFdChunkAsync(fd, readBuf, 0, toRead, bytesRead);
    } catch (err) {
      if ((err as NodeJS.ErrnoException)?.code === "EINTR") {
        continue;
      }
      throw err;
    }
    if (n <= 0) {
      eofEarly = bytesRead < maxBytes;
      break;
    }
    const chunkStartOffset = bytesRead;
    bytesRead += n;
    const incoming = readBuf.subarray(0, n);
    fullHash.update(incoming);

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

  const trailingPendingBytes =
    pendingBytes > 0
      ? pendingChunks.length === 1
        ? Buffer.from(pendingChunks[0]!)
        : Buffer.concat(pendingChunks, pendingBytes)
      : undefined;

  return {
    bytesRead,
    consumedOffset,
    consumedSha256: consumedHash.digest("hex"),
    bytesReadSha256: fullHash.digest("hex"),
    hasTrailingIncomplete: pendingBytes > 0,
    trailingPendingBytes,
    eofEarly,
  };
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
  fsReadSync: (fd: number, buffer: Buffer, offset: number, length: number, position: number | null) => number = readSync,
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
  fsReadSync: (fd: number, buffer: Buffer, offset: number, length: number, position: number | null) => number = readSync,
): boolean {
  return feedFdRangeToHashes(fd, [hash], offset, length, fsReadSync);
}

function hashFdRange(
  fd: number,
  offset: number,
  length: number,
  fsReadSync: (fd: number, buffer: Buffer, offset: number, length: number, position: number | null) => number = readSync,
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
  /** Optional custom fd chunk reader (defaults to `fs.readSync`). */
  readChunk?: (fd: number, buffer: Buffer, offset: number, length: number, position: number) => number;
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
  /** Optional custom `lstatSync` hook (defaults to `fs.lstatSync(path, { bigint: true })`). */
  lstatSync?: (path: string) => FileStatLike;
  /** Optional custom `fstatSync` hook (defaults to `fs.fstatSync(fd, { bigint: true })`). */
  fstatSync?: (fd: number) => FileStatLike;
}

export interface StreamJsonlFdPrefixResult {
  handoffOffset: number;
  prefixSha256: string;
  bytesRead?: number;
  bytesReadSha256?: string;
  fullFileSha256: string;
  trailingPendingBytes?: Buffer;
}

export interface StreamPinnedJsonlPrefixResult extends StreamJsonlFdPrefixResult {
  fileSize: number;
  minObservedSize: number;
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
  readFn: (fd: number, buffer: Buffer, offset: number, length: number, position: number | null) => number = readSync,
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
        n = readFn(fd, buf, 0, toRead, startOffset + pos);
      } catch (err) {
        if ((err as NodeJS.ErrnoException)?.code === "EINTR") {
          continue;
        }
        throw new SourceLostError("Source file unreadable during checkpoint verification");
      }
      if (n <= 0 || n > toRead) {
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
  readFn: (fd: number, buffer: Buffer, offset: number, length: number, position: number | null) => number = readSync,
): Hash {
  const hash = hashOpenFdRangeSha256(fd, startOffset, byteLength, readFn);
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
    return {
      handoffOffset: 0,
      prefixSha256: emptyDigest,
      bytesRead: 0,
      bytesReadSha256: emptyDigest,
      fullFileSha256: emptyDigest,
    };
  }

  const chunkSize = Math.max(1, Math.min(options.chunkSize ?? DEFAULT_STREAM_CHUNK_BYTES, targetBytes));
  const maxLineBytes = Math.max(1, options.maxLineBytes ?? DEFAULT_MAX_LINE_BYTES);
  const readChunkFn = options.readChunk ?? readSync;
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
      n = readChunkFn(fd, readBuf, 0, toRead, fileOffset);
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
    let validFinalLine: string | undefined;
    try {
      const decoded = new TextDecoder("utf-8", { fatal: true }).decode(trailingBuf.subarray(0, lineEnd));
      const trimmed = decoded.trim();
      if (trimmed) {
        JSON.parse(trimmed);
        validFinalLine = trimmed;
      }
    } catch {
      validFinalLine = undefined;
    }
    const fullDigest = fullHash.digest("hex");
    if (validFinalLine !== undefined) {
      linesScanned += 1;
      if (maxLines !== undefined && linesScanned > maxLines) {
        throw new HistoryLimitError(
          `Transcript history exceeds maximum line count of ${maxLines}; share with --from-now instead`,
        );
      }
      for (const p of partialChunks) {
        hash.update(p);
      }
      onLine(validFinalLine);
      const digest = hash.digest("hex");
      return {
        handoffOffset: fileOffset,
        prefixSha256: digest,
        bytesRead: fileOffset,
        bytesReadSha256: fullDigest,
        fullFileSha256: fullDigest,
      };
    }
    return {
      handoffOffset: lineStartOffset,
      prefixSha256: hash.digest("hex"),
      bytesRead: fileOffset,
      bytesReadSha256: fullDigest,
      fullFileSha256: fullDigest,
      trailingPendingBytes: Buffer.from(trailingBuf),
    };
  }

  const fullDigest = fullHash.digest("hex");
  return {
    handoffOffset: fileOffset,
    prefixSha256: hash.digest("hex"),
    bytesRead: fileOffset,
    bytesReadSha256: fullDigest,
    fullFileSha256: fullDigest,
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
    return {
      handoffOffset: 0,
      prefixSha256: emptyDigest,
      bytesRead: 0,
      bytesReadSha256: emptyDigest,
      fullFileSha256: emptyDigest,
    };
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
    let validFinalLine: string | undefined;
    try {
      const decoded = new TextDecoder("utf-8", { fatal: true }).decode(trailingBuf.subarray(0, lineEnd));
      const trimmed = decoded.trim();
      if (trimmed) {
        JSON.parse(trimmed);
        validFinalLine = trimmed;
      }
    } catch {
      validFinalLine = undefined;
    }
    const fullDigest = fullHash.digest("hex");
    if (validFinalLine !== undefined) {
      linesScanned += 1;
      if (maxLines !== undefined && linesScanned > maxLines) {
        throw new HistoryLimitError(
          `Transcript history exceeds maximum line count of ${maxLines}; share with --from-now instead`,
        );
      }
      for (const p of partialChunks) {
        hash.update(p);
      }
      onLine(validFinalLine);
      const digest = hash.digest("hex");
      return {
        handoffOffset: fileOffset,
        prefixSha256: digest,
        bytesRead: fileOffset,
        bytesReadSha256: fullDigest,
        fullFileSha256: fullDigest,
      };
    }
    return {
      handoffOffset: lineStartOffset,
      prefixSha256: hash.digest("hex"),
      bytesRead: fileOffset,
      bytesReadSha256: fullDigest,
      fullFileSha256: fullDigest,
      trailingPendingBytes: Buffer.from(trailingBuf),
    };
  }

  const fullDigest = fullHash.digest("hex");
  return {
    handoffOffset: fileOffset,
    prefixSha256: hash.digest("hex"),
    bytesRead: fileOffset,
    bytesReadSha256: fullDigest,
    fullFileSha256: fullDigest,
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

  const lstatFn = options.lstatSync ?? ((p: string) => lstatSync(p, { bigint: true }));
  const fstatFn = options.fstatSync ?? ((f: number) => fstatSync(f, { bigint: true }));

  let pathStat: FileStatLike;
  try {
    pathStat = lstatFn(filePath);
  } catch (err) {
    const code = (err as NodeJS.ErrnoException)?.code;
    if (strictPin && (code === "ENOENT" || code === "ENOTDIR")) {
      throw new SourceLostError("Source file disappeared before prefix scan");
    }
    throw err;
  }
  if (pathStat.isSymbolicLink() || !pathStat.isFile()) {
    throw new SourceLostError("Source file is a symlink or non-file");
  }
  const pathDev = parseExactStatId(pathStat.dev);
  const pathIno = parseExactStatId(pathStat.ino);
  if (pathDev === undefined || pathIno === undefined) {
    throw new SourceLostError("Source file identity is invalid or lost precision");
  }
  const pathSize = parseExactStatSize(pathStat.size);
  if (pathSize === undefined) {
    throw new SourceLostError("Source file size exceeds supported range");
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
    if (strictPin && (code === "ENOENT" || code === "ENOTDIR")) {
      throw new SourceLostError("Source file disappeared during open");
    }
    throw err;
  }

  try {
    const st = fstatFn(fd);
    const stDev = parseExactStatId(st.dev);
    const stIno = parseExactStatId(st.ino);
    if (!st.isFile() || stDev === undefined || stIno === undefined || stDev !== pathDev || stIno !== pathIno) {
      throw new SourceLostError("Source file identity changed during open");
    }
    if (expectedDev !== undefined && stDev !== expectedDev) {
      throw new SourceLostError("Source file device does not match pin");
    }
    if (expectedIno !== undefined && stIno !== expectedIno) {
      throw new SourceLostError("Source file inode does not match pin");
    }
    if (isUnlinkedStat(st)) {
      throw new SourceLostError("Source file has been unlinked");
    }
    const fileSize = parseExactStatSize(st.size);
    if (fileSize === undefined) {
      throw new SourceLostError("Source file size exceeds supported range");
    }
    if (fileSize < pathSize) {
      throw new SourceLostError("Source file shrunk during open");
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
    const {
      handoffOffset,
      prefixSha256,
      bytesRead,
      bytesReadSha256,
      fullFileSha256,
      trailingPendingBytes,
    } = streamJsonlFdPrefixWithDigest(fd, targetBytes, onLine, {
      chunkSize: options.chunkSize,
      maxLineBytes: options.maxLineBytes,
      maxFileBytes: options.maxFileBytes,
      maxLines: options.maxLines,
      readChunk: options.readChunk,
    });

    const postFdStat = fstatFn(fd);
    const postDev = parseExactStatId(postFdStat.dev);
    const postIno = parseExactStatId(postFdStat.ino);
    const postSize = parseExactStatSize(postFdStat.size);
    if (
      !postFdStat.isFile() ||
      isUnlinkedStat(postFdStat) ||
      postDev !== stDev ||
      postIno !== stIno ||
      postSize === undefined ||
      postSize < targetBytes
    ) {
      throw new SourceLostError("Source file was unlinked or changed during prefix scan");
    }
    let postPathStat: FileStatLike;
    try {
      postPathStat = lstatFn(filePath);
    } catch (err) {
      const code = (err as NodeJS.ErrnoException)?.code;
      if (code === "ENOENT" || code === "ENOTDIR") {
        throw new SourceLostError("Source file disappeared during prefix scan");
      }
      throw err;
    }
    const postPathDev = parseExactStatId(postPathStat.dev);
    const postPathIno = parseExactStatId(postPathStat.ino);
    if (
      postPathStat.isSymbolicLink() ||
      !postPathStat.isFile() ||
      postPathDev !== stDev ||
      postPathIno !== stIno
    ) {
      throw new SourceLostError("Source file rotated during prefix scan");
    }

    return {
      handoffOffset,
      prefixSha256,
      bytesRead,
      bytesReadSha256,
      fullFileSha256,
      trailingPendingBytes,
      fileSize,
      minObservedSize: Math.max(fileSize, pathSize, postSize),
      dev: stDev,
      ino: stIno,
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
    const {
      handoffOffset,
      prefixSha256,
      bytesRead,
      bytesReadSha256,
      fullFileSha256,
      trailingPendingBytes,
    } = await streamJsonlFdPrefixWithDigestAsync(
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
      bytesRead,
      bytesReadSha256,
      fullFileSha256,
      trailingPendingBytes,
      fileSize,
      minObservedSize: Math.max(fileSize, postSize),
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
  /** Chunk size in bytes for live incremental reads (default: 64 KiB). */
  chunkSize?: number;
  /** Maximum retained/decoded bytes for a single live line before stopping with JsonlLineTooLongError (default: 16 MiB). */
  maxLineBytes?: number;
  /** Maximum newline-delimited records processed in a single synchronous drain turn before yielding (default: 256). */
  maxLinesPerDrain?: number;
  /** Maximum bytes read in a single synchronous drain turn before yielding (default: 256 KiB). */
  maxBytesPerDrain?: number;
  /** Expected device ID for strict open-fd pinning. */
  pinnedDev?: FileStatId;
  /** Expected inode for strict open-fd pinning. */
  pinnedIno?: FileStatId;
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
   * `startOffset ?? 0`). Verified on the live fd before tailing.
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
  /** Optional custom `fstatSync` hook (defaults to `fs.fstatSync(fd, { bigint: true })`). */
  fstatSync?: (fd: number) => FileStatLike;
  /** Optional custom `lstatSync` hook (defaults to `fs.lstatSync(path, { bigint: true })`). */
  lstatSync?: (path: string) => FileStatLike;
  /** Optional custom `readSync` hook (defaults to `fs.readSync`). */
  readSync?: (fd: number, buffer: Buffer, offset: number, length: number, position: number | null) => number;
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
  private readonly chunkSize: number;
  private readonly maxLineBytes: number;
  private readonly maxLinesPerDrain: number;
  private readonly maxBytesPerDrain: number;
  private readonly startFrom: "start" | "end";
  private readonly explicitStartOffset?: number;
  private readonly expectedPrefixDigest?: Buffer;
  private readonly expectedPrefixBytes?: number;
  private readonly verifyPrefixContinuity: boolean;
  private readonly continuityMode: "full" | "anchor";
  private readonly anchorVerifyBytes: number;
  private readonly maxPrefixVerifyBytes: number;
  private readonly maxPrefixVerifyBytesPerWindow: number;
  private readonly prefixVerifyWindowMs: number;
  private readonly hasCustomReadFn: boolean;
  private readonly failOnShrink: boolean;
  private readonly strictPin: boolean;
  private readonly fstatFn: (fd: number) => FileStatLike;
  private readonly lstatFn: (path: string) => FileStatLike;
  private readonly readFn: (
    fd: number,
    buffer: Buffer,
    offset: number,
    length: number,
    position: number | null,
  ) => number;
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
    const rawMaxLinesPerDrain = options.maxLinesPerDrain ?? DEFAULT_MAX_LINES_PER_DRAIN;
    this.maxLinesPerDrain =
      Number.isFinite(rawMaxLinesPerDrain) && rawMaxLinesPerDrain >= 1
        ? Math.floor(rawMaxLinesPerDrain)
        : DEFAULT_MAX_LINES_PER_DRAIN;
    const rawMaxBytesPerDrain = options.maxBytesPerDrain ?? DEFAULT_MAX_BYTES_PER_DRAIN;
    this.maxBytesPerDrain =
      Number.isFinite(rawMaxBytesPerDrain) && rawMaxBytesPerDrain >= 1
        ? Math.floor(rawMaxBytesPerDrain)
        : DEFAULT_MAX_BYTES_PER_DRAIN;
    this.startFrom = options.startFrom ?? "end";
    this.explicitStartOffset = options.startOffset;
    const initialMinObserved =
      options.minObservedSize !== undefined && Number.isFinite(options.minObservedSize)
        ? Math.max(0, options.minObservedSize)
        : 0;
    const initialObservedByteLength =
      options.observedByteLength !== undefined && Number.isFinite(options.observedByteLength)
        ? Math.max(0, options.observedByteLength)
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
    this.observedFingerprint = options.observedFingerprint;
    this.pendingFingerprintCheck = options.observedFingerprint !== undefined;
    this.fsOps = options.fsOps;
    const fingerprintEnd = options.observedFingerprint
      ? Math.max(0, options.observedFingerprint.offset + options.observedFingerprint.length)
      : 0;
    this.observedSize = Math.max(
      initialMinObserved,
      initialObservedByteLength,
      initialStart,
      initialPendingLen,
      fingerprintEnd,
    );
    this.expectedPrefixBytes = options.expectedPrefixBytes;
    if (options.expectedPrefixSha256 !== undefined && !SHA256_HEX_RE.test(options.expectedPrefixSha256)) {
      throw new SourceLostError("Source file checkpoint digest is invalid");
    }
    this.failOnShrink = options.failOnShrink ?? true;
    this.strictPin =
      options.pinnedDev !== undefined ||
      options.pinnedIno !== undefined ||
      options.expectedPrefixSha256 !== undefined;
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
    this.fstatFn =
      options.fstatSync ?? ((fd) => (options.fsOps?.fstatSync ?? fstatSync)(fd, { bigint: true }));
    this.lstatFn =
      options.lstatSync ?? ((path) => (options.fsOps?.lstatSync ?? lstatSync)(path, { bigint: true }));
    this.hasCustomReadFn = options.readSync !== undefined || options.fsOps?.readSync !== undefined;
    this.readFn =
      options.readSync ??
      ((fd, buf, off, len, pos) => (options.fsOps?.readSync ?? readSync)(fd, buf, off, len, pos));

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
    try {
      const fdStat = this.fstatFn(fd);
      const fdSize = statSizeNumber(fdStat);
      const rangeEnd = fingerprint.offset + fingerprint.length;
      if (
        !fdStat.isFile() ||
        isUnlinkedStat(fdStat) ||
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
        const diskHash = hashFdRange(fd, 0, fingerprint.length, this.readFn);
        return {
          fingerprint,
          verified: diskHash === fingerprint.sha256,
        };
      }
      const fullHash = createHash("sha256");
      const consumedDiskHash = createHash("sha256");
      if (
        !feedFdRangeToHash(fd, fullHash, 0, fingerprint.offset, this.readFn) ||
        !feedFdRangeToHashes(
          fd,
          [fullHash, consumedDiskHash],
          fingerprint.offset,
          fingerprint.length,
          this.readFn,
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
    const hash = createHash("sha256");
    if (!feedFdRangeToHash(fd, hash, fp.offset, fp.length, this.readFn)) {
      throw new SourceLostError("Source file content changed before live tailing started");
    }
    if (hash.copy().digest("hex") !== fp.sha256) {
      throw new SourceLostError("Source file content changed before live tailing started");
    }
    if (upToOffset !== undefined && upToOffset > fpEnd) {
      if (!feedFdRangeToHash(fd, hash, fpEnd, upToOffset - fpEnd, this.readFn)) {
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
    verifyOpenFdRangeSha256(fd, startOffset, byteLength, expectedDigest, this.readFn);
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
          const fsClose = this.fsOps?.closeSync ?? closeSync;
          try {
            fsClose(handle.fd);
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
            n = this.hasCustomReadFn
              ? this.readFn(handle.fd, buf, 0, toRead, startOffset + pos)
              : await this.readChunkAsync(handle, runGen, buf, 0, toRead, startOffset + pos);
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

  private statPinnedPathOrFail(failLost: (reason: string) => void): FileStatLike | undefined {
    let pathStat: FileStatLike;
    try {
      pathStat = this.lstatFn(this.filePath);
    } catch (err) {
      const code = (err as NodeJS.ErrnoException)?.code;
      if (code === "ENOENT" || code === "ENOTDIR") {
        failLost("Source file disappeared during live tailing");
        return undefined;
      }
      throw err;
    }
    if (pathStat.isSymbolicLink() || !pathStat.isFile()) {
      failLost("Source file became a symlink or non-file; stopped tailing");
      return undefined;
    }
    if (
      this.pinnedIno === undefined ||
      this.pinnedDev === undefined ||
      !fileIdentityEqual(pathStat.ino, this.pinnedIno) ||
      !fileIdentityEqual(pathStat.dev, this.pinnedDev)
    ) {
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

  private updateRangeHash(sliceStartOffset: number, slice: Buffer): void {
    if (this.rangeHash === undefined || slice.length === 0) {
      return;
    }
    const rangeEnd = this.rangeHashOffset + this.rangeHashedBytes;
    if (sliceStartOffset === rangeEnd) {
      this.rangeHash.update(slice);
      this.rangeHashedBytes += slice.length;
    } else if (sliceStartOffset < rangeEnd && sliceStartOffset + slice.length > rangeEnd) {
      const tailSlice = slice.subarray(rangeEnd - sliceStartOffset);
      this.rangeHash.update(tailSlice);
      this.rangeHashedBytes += tailSlice.length;
    }
  }

  private processIncomingChunk(
    incoming: Buffer,
    onLine: (line: string, meta: JsonlLineMeta) => void,
    failOversizedLine: () => void,
    isCurrentRun: () => boolean,
    maxLinesRemaining: number,
  ): { ok: boolean; linesEmitted: number; yielded: boolean } {
    const chunkStartOffset = this.offset;
    let cursor = 0;
    let linesEmitted = 0;
    let yielded = false;
    let nlIdx = incoming.indexOf(0x0a, cursor);
    while (isCurrentRun() && nlIdx !== -1) {
      const segment = incoming.subarray(cursor, nlIdx);
      if (this.pendingBytes + segment.length > this.maxLineBytes) {
        failOversizedLine();
        return { ok: false, linesEmitted, yielded: false };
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
      const trimmed = lineBuf.subarray(0, lineEnd).toString("utf8").trim();

      const lineSlice = incoming.subarray(cursor, nlIdx + 1);
      this.consumedPrefixHash?.update(lineSlice);
      this.updateRangeHash(chunkStartOffset + cursor, lineSlice);
      this.offset = lineEndOffset;
      this.observedSize = Math.max(this.observedSize, this.offset);
      cursor = nlIdx + 1;
      this.currentLineStartOffset = chunkStartOffset + cursor;
      linesEmitted += 1;

      if (trimmed) {
        onLine(trimmed, { startOffset: lineStartOffset, endOffset: lineEndOffset });
        if (!isCurrentRun()) {
          return { ok: false, linesEmitted, yielded: false };
        }
      }

      if (linesEmitted >= maxLinesRemaining) {
        yielded = cursor < incoming.length;
        return { ok: true, linesEmitted, yielded: true };
      }
      nlIdx = incoming.indexOf(0x0a, cursor);
    }

    if (!isCurrentRun()) {
      return { ok: false, linesEmitted, yielded: false };
    }

    if (cursor < incoming.length) {
      const tailLen = incoming.length - cursor;
      if (this.pendingBytes + tailLen > this.maxLineBytes) {
        failOversizedLine();
        return { ok: false, linesEmitted, yielded: false };
      }
      if (this.pendingChunks.length === 0) {
        this.currentLineStartOffset = chunkStartOffset + cursor;
      }
      const tailSlice = incoming.subarray(cursor);
      const tail = Buffer.from(tailSlice);
      this.pendingChunks.push(tail);
      this.pendingBytes += tail.length;
      this.consumedPrefixHash?.update(tailSlice);
      this.updateRangeHash(chunkStartOffset + cursor, tailSlice);
      this.offset = chunkStartOffset + incoming.length;
      this.observedSize = Math.max(this.observedSize, this.offset);
    }

    return { ok: isCurrentRun(), linesEmitted, yielded };
  }

  private openPinnedFd(): void {
    const fsOpen = this.fsOps?.openSync ?? openSync;
    const fsClose = this.fsOps?.closeSync ?? closeSync;
    let pathStat: FileStatLike;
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
    const pathDev = parseExactStatId(pathStat.dev);
    const pathIno = parseExactStatId(pathStat.ino);
    if (pathDev === undefined || pathIno === undefined) {
      throw new SourceLostError("Source file identity is invalid or lost precision");
    }
    const pathSize = statSizeToSafeNumber(pathStat);
    let fd: number;
    try {
      fd = fsOpen(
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
      const fdDev = parseExactStatId(fdStat.dev);
      const fdIno = parseExactStatId(fdStat.ino);
      if (
        !fdStat.isFile() ||
        fdDev === undefined ||
        fdIno === undefined ||
        fdDev !== pathDev ||
        fdIno !== pathIno
      ) {
        throw new SourceLostError("Source file identity changed during open");
      }
      if (this.pinnedDev !== undefined && fdDev !== this.pinnedDev) {
        throw new SourceLostError("Source file device does not match pin");
      }
      if (this.pinnedIno !== undefined && fdIno !== this.pinnedIno) {
        throw new SourceLostError("Source file inode does not match pin");
      }
      if (isUnlinkedStat(fdStat)) {
        throw new SourceLostError("Source file has been unlinked");
      }
      const fileSize = parseExactStatSize(fdStat.size);
      if (fileSize === undefined) {
        throw new SourceLostError("Source file size exceeds supported range");
      }
      const minRequiredSize = Math.max(0, this.explicitStartOffset ?? 0, this.observedSize);
      if (
        (this.explicitStartOffset !== undefined || this.observedSize > 0) &&
        (pathSize < minRequiredSize || fileSize < minRequiredSize)
      ) {
        throw new SourceLostError("Source file shrunk before live tailing started");
      }
      if (this.failOnShrink && fileSize < pathSize) {
        throw new SourceLostError("Source file shrunk before live tailing started");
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
      let verifiedStat: FileStatLike = fdStat;
      let maxObservedSize = Math.max(minRequiredSize, pathSize, fileSize, startOffset);
      if (this.expectedPrefixDigest !== undefined || this.verifyPrefixContinuity) {
        if (this.expectedPrefixDigest !== undefined) {
          const prefixBytes = this.expectedPrefixBytes ?? startOffset;
          if (
            !Number.isSafeInteger(prefixBytes) ||
            prefixBytes < 0 ||
            pathSize < prefixBytes ||
            fileSize < prefixBytes
          ) {
            throw new SourceLostError("Source file prefix length mismatch before live tailing started");
          }
          maxObservedSize = Math.max(maxObservedSize, prefixBytes);
          const totalVerifyLen = Math.max(prefixBytes, startOffset);
          this.checkSinglePassPrefixVerifyLimit(totalVerifyLen);
          prefixHash = verifyOpenFdRangeSha256(fd, 0, prefixBytes, this.expectedPrefixDigest, this.readFn);
          if (startOffset > prefixBytes) {
            const extraLen = startOffset - prefixBytes;
            const extraBuf = Buffer.allocUnsafe(Math.min(DEFAULT_STREAM_CHUNK_BYTES, extraLen));
            let pos = prefixBytes;
            while (pos < startOffset) {
              const toRead = Math.min(extraBuf.length, startOffset - pos);
              let n: number;
              try {
                n = this.readFn(fd, extraBuf, 0, toRead, pos);
              } catch (err) {
                if ((err as NodeJS.ErrnoException)?.code === "EINTR") continue;
                throw err;
              }
              if (n <= 0 || n > toRead) {
                throw new SourceLostError("Source file shrunk during checkpoint verification");
              }
              prefixHash.update(extraBuf.subarray(0, n));
              pos += n;
            }
          }
          this.recordPrefixVerifiedBytes(totalVerifyLen);
        } else {
          this.checkSinglePassPrefixVerifyLimit(verifyLength);
          prefixHash = hashOpenFdRangeSha256(fd, verifyStartOffset, verifyLength, this.readFn);
          this.recordPrefixVerifiedBytes(verifyLength);
        }
        const verifiedByteCount = this.expectedPrefixDigest !== undefined
          ? Math.max(this.expectedPrefixBytes ?? startOffset, startOffset)
          : startOffset;
        if (
          this.expectedPrefixDigest !== undefined ||
          this.observedFingerprint !== undefined ||
          verifiedByteCount > 0
        ) {
          const postFdStat = this.fstatFn(fd);
          const postDev = parseExactStatId(postFdStat.dev);
          const postIno = parseExactStatId(postFdStat.ino);
          const postSize = parseExactStatSize(postFdStat.size);
          const requiredPostVerifySize = this.failOnShrink
            ? maxObservedSize
            : Math.max(minRequiredSize, verifiedByteCount);
          if (
            !postFdStat.isFile() ||
            isUnlinkedStat(postFdStat) ||
            postDev !== fdDev ||
            postIno !== fdIno ||
            postSize === undefined ||
            postSize < requiredPostVerifySize
          ) {
            throw new SourceLostError("Source file changed during checkpoint verification");
          }
          let postPathStat: FileStatLike;
          try {
            postPathStat = this.lstatFn(this.filePath);
          } catch (err) {
            const code = (err as NodeJS.ErrnoException)?.code;
            if (code === "ENOENT" || code === "ENOTDIR") {
              throw new SourceLostError("Source file disappeared during checkpoint verification");
            }
            throw err;
          }
          const postPathDev = parseExactStatId(postPathStat.dev);
          const postPathIno = parseExactStatId(postPathStat.ino);
          if (
            postPathStat.isSymbolicLink() ||
            !postPathStat.isFile() ||
            postPathDev !== fdDev ||
            postPathIno !== fdIno
          ) {
            throw new SourceLostError("Source file rotated during checkpoint verification");
          }
          maxObservedSize = Math.max(maxObservedSize, postSize);
          verifiedStat = postFdStat;
        }
      } else if (this.observedFingerprint !== undefined) {
        const postFdStat = this.fstatFn(fd);
        const postDev = parseExactStatId(postFdStat.dev);
        const postIno = parseExactStatId(postFdStat.ino);
        const postSize = parseExactStatSize(postFdStat.size);
        if (
          !postFdStat.isFile() ||
          isUnlinkedStat(postFdStat) ||
          postDev !== fdDev ||
          postIno !== fdIno ||
          postSize === undefined ||
          (this.failOnShrink && postSize < maxObservedSize)
        ) {
          throw new SourceLostError("Source file changed or was unlinked before live tailing started");
        }
        maxObservedSize = Math.max(maxObservedSize, postSize);
        verifiedStat = postFdStat;
      }
      if (this.observedFingerprint === undefined) {
        this.rangeHashOffset = startOffset;
        this.rangeHash = createHash("sha256");
        this.rangeHashedBytes = 0;
      }
      this.pinnedDev = fdDev;
      this.pinnedIno = fdIno;
      this.offset = startOffset;
      this.observedSize = Math.max(this.observedSize, startOffset, maxObservedSize);
      this.verifyStartOffset = verifyStartOffset;
      this.currentLineStartOffset =
        this.pendingBytes > 0 ? Math.max(0, startOffset - this.pendingBytes) : startOffset;
      this.consumedPrefixHash = prefixHash;
      this.lastStatMtimeNs = statTimestampNs(verifiedStat, "mtimeNs");
      this.lastStatCtimeNs = statTimestampNs(verifiedStat, "ctimeNs");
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
      const clampedDelay = delayMs <= 0 ? 0 : Math.max(1, Math.ceil(delayMs));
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
      if (onError) {
        onError(err);
        return;
      }
      if (initialDrain) {
        startupError ??= err;
      }
    };

    const failLost = (reason: string) => {
      if (!isCurrentRun()) {
        return;
      }
      this.stop();
      const err = new SourceLostError(reason);
      if (onError) {
        onError(err);
        return;
      }
      if (initialDrain) {
        startupError ??= err;
      }
    };

    const failOversizedLine = () => {
      if (!isCurrentRun()) {
        return;
      }
      this.stop();
      const err = new JsonlLineTooLongError(this.maxLineBytes);
      if (onError) {
        onError(err);
        return;
      }
      if (initialDrain) {
        startupError ??= err;
      }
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
        const fdStat = this.fstatFn(fd);
        if (!fdStat.isFile() || isUnlinkedStat(fdStat)) {
          failLost("Source file was unlinked during live tailing");
          return;
        }
        if (
          this.pinnedIno === undefined ||
          this.pinnedDev === undefined ||
          !fileIdentityEqual(fdStat.ino, this.pinnedIno) ||
          !fileIdentityEqual(fdStat.dev, this.pinnedDev)
        ) {
          failLost("Source file descriptor identity mismatch during live tailing");
          return;
        }
        const fileSize = parseExactStatSize(fdStat.size);
        if (fileSize === undefined) {
          failLost("Source file size exceeds supported range");
          return;
        }

        const shrinkFloor = Math.max(this.offset, this.observedSize);
        if (fileSize < shrinkFloor) {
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
        }
        this.observedSize = Math.max(this.observedSize, fileSize);

        const pathStat = this.statPinnedPathOrFail(failLost);
        if (!pathStat) {
          return;
        }
        const pathSize = parseExactStatSize(pathStat.size);
        if (pathSize === undefined) {
          failLost("Source file size exceeds supported range");
          return;
        }
        if (pathSize < Math.max(this.offset, this.observedSize)) {
          if (this.failOnShrink) {
            failLost("Source file shrunk or rotated during live tailing");
            return;
          }
          this.offset = 0;
          this.observedSize = pathSize;
          this.verifyStartOffset = 0;
          this.currentLineStartOffset = 0;
          this.pendingChunks = [];
          this.pendingBytes = 0;
          if (this.verifyPrefixContinuity) {
            this.consumedPrefixHash = createHash("sha256");
          }
          return;
        }
        this.observedSize = Math.max(this.observedSize, pathSize);

        const fdMtimeNs = statTimestampNs(fdStat, "mtimeNs");
        const fdCtimeNs = statTimestampNs(fdStat, "ctimeNs");
        if (fileSize <= this.offset) {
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
            const postVerifyFdStat = this.fstatFn(fd);
            const postVerifySize = parseExactStatSize(postVerifyFdStat.size);
            if (
              !postVerifyFdStat.isFile() ||
              isUnlinkedStat(postVerifyFdStat) ||
              !fileIdentityEqual(postVerifyFdStat.dev, this.pinnedDev) ||
              !fileIdentityEqual(postVerifyFdStat.ino, this.pinnedIno) ||
              postVerifySize === undefined ||
              (this.failOnShrink && postVerifySize < Math.max(this.offset, this.observedSize))
            ) {
              failLost("Source file shrunk or rotated during live tailing");
              return;
            }
            this.observedSize = Math.max(this.observedSize, postVerifySize);
            this.pendingFingerprintCheck = false;
          }
          const verifyLen = this.offset - this.verifyStartOffset;
          if (
            this.verifyPrefixContinuity &&
            verifyLen > 0 &&
            this.consumedPrefixHash !== undefined &&
            (fdMtimeNs !== this.lastStatMtimeNs || fdCtimeNs !== this.lastStatCtimeNs)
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
            const postVerifyFdStat = this.fstatFn(fd);
            const postVerifySize = parseExactStatSize(postVerifyFdStat.size);
            if (
              !postVerifyFdStat.isFile() ||
              isUnlinkedStat(postVerifyFdStat) ||
              !fileIdentityEqual(postVerifyFdStat.dev, this.pinnedDev) ||
              !fileIdentityEqual(postVerifyFdStat.ino, this.pinnedIno) ||
              postVerifySize === undefined ||
              (this.failOnShrink && postVerifySize < Math.max(this.offset, this.observedSize))
            ) {
              failLost("Source file changed during live tailing");
              return;
            }
            if (!this.statPinnedPathOrFail(failLost)) {
              return;
            }
            this.observedSize = Math.max(this.observedSize, postVerifySize);
            const postVerifyMtimeNs = statTimestampNs(postVerifyFdStat, "mtimeNs");
            const postVerifyCtimeNs = statTimestampNs(postVerifyFdStat, "ctimeNs");
            if (
              postVerifyMtimeNs === fdMtimeNs &&
              postVerifyCtimeNs === fdCtimeNs &&
              postVerifySize === fileSize
            ) {
              this.lastStatMtimeNs = postVerifyMtimeNs;
              this.lastStatCtimeNs = postVerifyCtimeNs;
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
          const postVerifyFdStat = this.fstatFn(fd);
          const postVerifySize = parseExactStatSize(postVerifyFdStat.size);
          if (
            !postVerifyFdStat.isFile() ||
            isUnlinkedStat(postVerifyFdStat) ||
            !fileIdentityEqual(postVerifyFdStat.dev, this.pinnedDev) ||
            !fileIdentityEqual(postVerifyFdStat.ino, this.pinnedIno) ||
            postVerifySize === undefined
          ) {
            failLost("Source file changed during live tailing");
            return;
          }
          if (this.failOnShrink && postVerifySize < Math.max(fileSize, this.observedSize)) {
            failLost("Source file shrunk during live tailing");
            return;
          }
          if (!this.statPinnedPathOrFail(failLost)) {
            return;
          }
          this.observedSize = Math.max(this.observedSize, postVerifySize);
          if (postVerifySize > fileSize) {
            initialDeferredDelayMs = Math.min(initialDeferredDelayMs ?? 1, 1);
          }
        }

        let observedSize = fileSize;
        let observedMtimeNs = fdMtimeNs;
        let observedCtimeNs = fdCtimeNs;
        const readBuf = Buffer.allocUnsafe(
          Math.min(this.chunkSize, this.maxBytesPerDrain, fileSize - this.offset),
        );
        let bytesInTurn = 0;
        let linesInTurn = 0;
        let yielded = false;

        while (this.offset < fileSize && isCurrentRun() && this.fdHandle === handle) {
          const remainingByteBudget = this.maxBytesPerDrain - bytesInTurn;
          if (remainingByteBudget <= 0 || linesInTurn >= this.maxLinesPerDrain) {
            yielded = true;
            break;
          }
          const toRead = Math.min(readBuf.length, remainingByteBudget, fileSize - this.offset);
          let bytesRead: number;
          try {
            bytesRead = this.readFn(fd, readBuf, 0, toRead, this.offset);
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

          const postFdStat = this.fstatFn(fd);
          const postSize = parseExactStatSize(postFdStat.size);
          if (
            !postFdStat.isFile() ||
            isUnlinkedStat(postFdStat) ||
            !fileIdentityEqual(postFdStat.dev, this.pinnedDev) ||
            !fileIdentityEqual(postFdStat.ino, this.pinnedIno) ||
            postSize === undefined
          ) {
            failLost("Source file changed during live tailing");
            return;
          }
          if (this.failOnShrink && postSize < Math.max(fileSize, this.observedSize)) {
            failLost("Source file shrunk during live tailing");
            return;
          }
          this.observedSize = Math.max(this.observedSize, postSize);
          const postMtimeNs = statTimestampNs(postFdStat, "mtimeNs");
          const postCtimeNs = statTimestampNs(postFdStat, "ctimeNs");
          const chunk = readBuf.subarray(0, bytesRead);
          const metadataChanged =
            postSize !== observedSize ||
            postMtimeNs !== observedMtimeNs ||
            postCtimeNs !== observedCtimeNs;
          if (
            this.verifyPrefixContinuity &&
            this.consumedPrefixHash !== undefined &&
            metadataChanged
          ) {
            const verifyWithChunkLen = this.offset - this.verifyStartOffset + bytesRead;
            const expectedWithChunkDigest = this.consumedPrefixHash.copy().update(chunk).digest();
            let verifySize = postSize;
            let verifyMtimeNs = postMtimeNs;
            let verifyCtimeNs = postCtimeNs;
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
              const recheckFdStat = this.fstatFn(fd);
              const recheckSize = parseExactStatSize(recheckFdStat.size);
              if (
                !recheckFdStat.isFile() ||
                isUnlinkedStat(recheckFdStat) ||
                !fileIdentityEqual(recheckFdStat.dev, this.pinnedDev) ||
                !fileIdentityEqual(recheckFdStat.ino, this.pinnedIno) ||
                recheckSize === undefined
              ) {
                failLost("Source file changed during live tailing");
                return;
              }
              if (this.failOnShrink && recheckSize < Math.max(fileSize, this.observedSize)) {
                failLost("Source file shrunk during live tailing");
                return;
              }
              if (!this.statPinnedPathOrFail(failLost)) {
                return;
              }
              this.observedSize = Math.max(this.observedSize, recheckSize);
              const recheckMtimeNs = statTimestampNs(recheckFdStat, "mtimeNs");
              const recheckCtimeNs = statTimestampNs(recheckFdStat, "ctimeNs");
              if (
                recheckSize === verifySize &&
                recheckMtimeNs === verifyMtimeNs &&
                recheckCtimeNs === verifyCtimeNs
              ) {
                observedSize = recheckSize;
                observedMtimeNs = recheckMtimeNs;
                observedCtimeNs = recheckCtimeNs;
                this.lastStatMtimeNs = recheckMtimeNs;
                this.lastStatCtimeNs = recheckCtimeNs;
                if (recheckSize > fileSize) {
                  initialDeferredDelayMs = Math.min(initialDeferredDelayMs ?? 1, 1);
                }
                stabilized = true;
                break;
              }
              verifySize = recheckSize;
              verifyMtimeNs = recheckMtimeNs;
              verifyCtimeNs = recheckCtimeNs;
            }
            if (!stabilized) {
              initialDeferredDelayMs = Math.min(initialDeferredDelayMs ?? 1, 1);
              return;
            }
          } else {
            observedSize = postSize;
            observedMtimeNs = postMtimeNs;
            observedCtimeNs = postCtimeNs;
            this.lastStatMtimeNs = postMtimeNs;
            this.lastStatCtimeNs = postCtimeNs;
          }

          bytesInTurn += bytesRead;
          const chunkResult = this.processIncomingChunk(
            chunk,
            onLine,
            failOversizedLine,
            isCurrentRun,
            this.maxLinesPerDrain - linesInTurn,
          );
          if (!chunkResult.ok) {
            return;
          }
          linesInTurn += chunkResult.linesEmitted;
          if (chunkResult.yielded || linesInTurn >= this.maxLinesPerDrain) {
            yielded = this.offset < fileSize;
            break;
          }
          if (bytesInTurn >= this.maxBytesPerDrain && this.offset < fileSize) {
            yielded = true;
            break;
          }
        }

        if (yielded && isCurrentRun() && this.fdHandle === handle && this.offset < fileSize) {
          initialDeferredDelayMs = 0;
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
        const fdStat = this.fstatFn(fd);
        if (!fdStat.isFile() || isUnlinkedStat(fdStat)) {
          failLost("Source file was unlinked during live tailing");
          return;
        }
        if (
          this.pinnedIno === undefined ||
          this.pinnedDev === undefined ||
          !fileIdentityEqual(fdStat.ino, this.pinnedIno) ||
          !fileIdentityEqual(fdStat.dev, this.pinnedDev)
        ) {
          failLost("Source file descriptor identity mismatch during live tailing");
          return;
        }
        const fileSize = parseExactStatSize(fdStat.size);
        if (fileSize === undefined) {
          failLost("Source file size exceeds supported range");
          return;
        }

        const shrinkFloor = Math.max(this.offset, this.observedSize);
        if (fileSize < shrinkFloor) {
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
        }
        this.observedSize = Math.max(this.observedSize, fileSize);

        const pathStat = this.statPinnedPathOrFail(failLost);
        if (!pathStat) {
          return;
        }
        const pathSize = parseExactStatSize(pathStat.size);
        if (pathSize === undefined) {
          failLost("Source file size exceeds supported range");
          return;
        }
        if (pathSize < Math.max(this.offset, this.observedSize)) {
          if (this.failOnShrink) {
            failLost("Source file shrunk or rotated during live tailing");
            return;
          }
          this.offset = 0;
          this.observedSize = pathSize;
          this.verifyStartOffset = 0;
          this.currentLineStartOffset = 0;
          this.pendingChunks = [];
          this.pendingBytes = 0;
          if (this.verifyPrefixContinuity) {
            this.consumedPrefixHash = createHash("sha256");
          }
          return;
        }
        this.observedSize = Math.max(this.observedSize, pathSize);

        const fdMtimeNs = statTimestampNs(fdStat, "mtimeNs");
        const fdCtimeNs = statTimestampNs(fdStat, "ctimeNs");
        if (fileSize <= this.offset) {
          const verifyLen = this.offset - this.verifyStartOffset;
          if (
            this.verifyPrefixContinuity &&
            verifyLen > 0 &&
            this.consumedPrefixHash !== undefined &&
            (fdMtimeNs !== this.lastStatMtimeNs || fdCtimeNs !== this.lastStatCtimeNs)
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
            const postVerifyFdStat = this.fstatFn(fd);
            const postVerifySize = parseExactStatSize(postVerifyFdStat.size);
            if (
              !postVerifyFdStat.isFile() ||
              isUnlinkedStat(postVerifyFdStat) ||
              !fileIdentityEqual(postVerifyFdStat.dev, this.pinnedDev) ||
              !fileIdentityEqual(postVerifyFdStat.ino, this.pinnedIno) ||
              postVerifySize === undefined ||
              (this.failOnShrink && postVerifySize < Math.max(verifyOffset, this.observedSize))
            ) {
              failLost("Source file changed during live tailing");
              return;
            }
            if (!this.statPinnedPathOrFail(failLost)) {
              return;
            }
            this.observedSize = Math.max(this.observedSize, postVerifySize);
            const postVerifyMtimeNs = statTimestampNs(postVerifyFdStat, "mtimeNs");
            const postVerifyCtimeNs = statTimestampNs(postVerifyFdStat, "ctimeNs");
            if (
              postVerifyMtimeNs === fdMtimeNs &&
              postVerifyCtimeNs === fdCtimeNs &&
              postVerifySize === fileSize
            ) {
              this.lastStatMtimeNs = postVerifyMtimeNs;
              this.lastStatCtimeNs = postVerifyCtimeNs;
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
          const postVerifyFdStat = this.fstatFn(fd);
          const postVerifySize = parseExactStatSize(postVerifyFdStat.size);
          if (
            !postVerifyFdStat.isFile() ||
            isUnlinkedStat(postVerifyFdStat) ||
            !fileIdentityEqual(postVerifyFdStat.dev, this.pinnedDev) ||
            !fileIdentityEqual(postVerifyFdStat.ino, this.pinnedIno) ||
            postVerifySize === undefined
          ) {
            failLost("Source file changed during live tailing");
            return;
          }
          if (this.failOnShrink && postVerifySize < Math.max(fileSize, this.observedSize)) {
            failLost("Source file shrunk during live tailing");
            return;
          }
          if (!this.statPinnedPathOrFail(failLost)) {
            return;
          }
          this.observedSize = Math.max(this.observedSize, postVerifySize);
          if (postVerifySize > fileSize) {
            drainPending = true;
          }
        }

        let observedSize = fileSize;
        let observedMtimeNs = fdMtimeNs;
        let observedCtimeNs = fdCtimeNs;
        const readBuf = Buffer.allocUnsafe(
          Math.min(this.chunkSize, this.maxBytesPerDrain, fileSize - this.offset),
        );
        let bytesInTurn = 0;
        let linesInTurn = 0;
        let yielded = false;

        while (this.offset < fileSize && isCurrentRun() && this.fdHandle === handle) {
          const remainingByteBudget = this.maxBytesPerDrain - bytesInTurn;
          if (remainingByteBudget <= 0 || linesInTurn >= this.maxLinesPerDrain) {
            yielded = true;
            break;
          }
          const toRead = Math.min(readBuf.length, remainingByteBudget, fileSize - this.offset);
          let bytesRead: number;
          try {
            bytesRead = this.readFn(fd, readBuf, 0, toRead, this.offset);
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

          const postFdStat = this.fstatFn(fd);
          const postSize = parseExactStatSize(postFdStat.size);
          if (
            !postFdStat.isFile() ||
            isUnlinkedStat(postFdStat) ||
            !fileIdentityEqual(postFdStat.dev, this.pinnedDev) ||
            !fileIdentityEqual(postFdStat.ino, this.pinnedIno) ||
            postSize === undefined
          ) {
            failLost("Source file changed during live tailing");
            return;
          }
          if (this.failOnShrink && postSize < Math.max(fileSize, this.observedSize)) {
            failLost("Source file shrunk during live tailing");
            return;
          }
          this.observedSize = Math.max(this.observedSize, postSize);
          const postMtimeNs = statTimestampNs(postFdStat, "mtimeNs");
          const postCtimeNs = statTimestampNs(postFdStat, "ctimeNs");
          const chunk = readBuf.subarray(0, bytesRead);
          const metadataChanged =
            postSize !== observedSize ||
            postMtimeNs !== observedMtimeNs ||
            postCtimeNs !== observedCtimeNs;
          if (
            this.verifyPrefixContinuity &&
            this.consumedPrefixHash !== undefined &&
            metadataChanged
          ) {
            const verifyWithChunkLen = this.offset - this.verifyStartOffset + bytesRead;
            const expectedWithChunkDigest = this.consumedPrefixHash.copy().update(chunk).digest();
            let verifySize = postSize;
            let verifyMtimeNs = postMtimeNs;
            let verifyCtimeNs = postCtimeNs;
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
              const recheckFdStat = this.fstatFn(fd);
              const recheckSize = parseExactStatSize(recheckFdStat.size);
              if (
                !recheckFdStat.isFile() ||
                isUnlinkedStat(recheckFdStat) ||
                !fileIdentityEqual(recheckFdStat.dev, this.pinnedDev) ||
                !fileIdentityEqual(recheckFdStat.ino, this.pinnedIno) ||
                recheckSize === undefined
              ) {
                failLost("Source file changed during live tailing");
                return;
              }
              if (this.failOnShrink && recheckSize < Math.max(fileSize, this.observedSize)) {
                failLost("Source file shrunk during live tailing");
                return;
              }
              if (!this.statPinnedPathOrFail(failLost)) {
                return;
              }
              this.observedSize = Math.max(this.observedSize, recheckSize);
              const recheckMtimeNs = statTimestampNs(recheckFdStat, "mtimeNs");
              const recheckCtimeNs = statTimestampNs(recheckFdStat, "ctimeNs");
              if (
                recheckSize === verifySize &&
                recheckMtimeNs === verifyMtimeNs &&
                recheckCtimeNs === verifyCtimeNs
              ) {
                observedSize = recheckSize;
                observedMtimeNs = recheckMtimeNs;
                observedCtimeNs = recheckCtimeNs;
                this.lastStatMtimeNs = recheckMtimeNs;
                this.lastStatCtimeNs = recheckCtimeNs;
                if (recheckSize > fileSize) {
                  drainPending = true;
                }
                stabilized = true;
                break;
              }
              verifySize = recheckSize;
              verifyMtimeNs = recheckMtimeNs;
              verifyCtimeNs = recheckCtimeNs;
            }
            if (!stabilized) {
              drainPending = false;
              scheduleDeferredDrain(Math.max(1, Math.min(this.pollIntervalMs, 25)));
              return;
            }
          } else {
            observedSize = postSize;
            observedMtimeNs = postMtimeNs;
            observedCtimeNs = postCtimeNs;
            this.lastStatMtimeNs = postMtimeNs;
            this.lastStatCtimeNs = postCtimeNs;
          }

          bytesInTurn += bytesRead;
          const chunkResult = this.processIncomingChunk(
            chunk,
            onLine,
            failOversizedLine,
            isCurrentRun,
            this.maxLinesPerDrain - linesInTurn,
          );
          if (!chunkResult.ok) {
            return;
          }
          linesInTurn += chunkResult.linesEmitted;
          if (chunkResult.yielded || linesInTurn >= this.maxLinesPerDrain) {
            yielded = this.offset < fileSize;
            break;
          }
          if (bytesInTurn >= this.maxBytesPerDrain && this.offset < fileSize) {
            yielded = true;
            break;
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

        if (yielded && isCurrentRun() && this.fdHandle === handle && this.offset < fileSize) {
          drainPending = false;
          scheduleDeferredDrain(0);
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
