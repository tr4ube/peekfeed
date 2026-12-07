import type { BigIntStats, Stats } from "node:fs";

/**
 * Lossless filesystem identity value (`dev` or `ino`).
 * Accepts safe non-negative integers, exact 64-bit `bigint` values, or canonical decimal strings.
 * Unsafe JavaScript numbers (`!Number.isSafeInteger(v)`) are rejected to prevent 64-bit precision loss.
 */
export type FsIdentityValue = number | bigint | string;

/**
 * JSON-serializable lossless filesystem identity value (`dev` or `ino`).
 * Safe non-negative integers remain `number`; values above `Number.MAX_SAFE_INTEGER` serialize as
 * canonical decimal strings.
 */
export type SerializableFsIdentityValue = number | string;

export const MAX_SAFE_FS_IDENTITY_BIGINT = BigInt(Number.MAX_SAFE_INTEGER);

const CANONICAL_DECIMAL_UINT = /^(?:0|[1-9][0-9]*)$/;

export function isValidFsIdentity(value: unknown): value is FsIdentityValue {
  if (typeof value === "bigint") {
    return value >= 0n;
  }
  if (typeof value === "number") {
    return Number.isSafeInteger(value) && value >= 0;
  }
  if (typeof value === "string") {
    return CANONICAL_DECIMAL_UINT.test(value);
  }
  return false;
}

export function parseFsIdentity(value: unknown, label = "Filesystem identity"): bigint {
  if (typeof value === "bigint") {
    if (value < 0n) {
      throw new RangeError(`${label} must be a non-negative integer`);
    }
    return value;
  }
  if (typeof value === "number") {
    if (!Number.isSafeInteger(value) || value < 0) {
      throw new RangeError(
        `${label} must be a safe non-negative integer, bigint, or decimal string`,
      );
    }
    return BigInt(value);
  }
  if (typeof value === "string") {
    if (!CANONICAL_DECIMAL_UINT.test(value)) {
      throw new RangeError(`${label} must be a canonical non-negative decimal string`);
    }
    return BigInt(value);
  }
  throw new RangeError(
    `${label} must be a safe non-negative integer, bigint, or decimal string`,
  );
}

export function parseOptionalFsIdentity(
  value: FsIdentityValue | undefined,
  label = "Filesystem identity",
): bigint | undefined {
  if (value === undefined) {
    return undefined;
  }
  return parseFsIdentity(value, label);
}

/**
 * Converts a `bigint` filesystem ID to `number` when lossless (`<= Number.MAX_SAFE_INTEGER`)
 * or preserves the exact `bigint` when above `Number.MAX_SAFE_INTEGER`.
 */
export function toFsIdentityValue(value: bigint): number | bigint {
  if (value < 0n) {
    throw new RangeError("Filesystem identity must be a non-negative integer");
  }
  return value <= MAX_SAFE_FS_IDENTITY_BIGINT ? Number(value) : value;
}

/**
 * Converts a `bigint` filesystem ID to a JSON-serializable lossless representation:
 * `number` when `<= Number.MAX_SAFE_INTEGER`, or a canonical decimal string otherwise.
 */
export function toSerializableFsIdentityValue(value: bigint): SerializableFsIdentityValue {
  if (value < 0n) {
    throw new RangeError("Filesystem identity must be a non-negative integer");
  }
  return value <= MAX_SAFE_FS_IDENTITY_BIGINT ? Number(value) : value.toString();
}

export function sameFsIdentity(
  a: FsIdentityValue | undefined,
  b: FsIdentityValue | undefined,
): boolean {
  if (a === undefined || b === undefined) {
    return a === b;
  }
  try {
    return parseFsIdentity(a) === parseFsIdentity(b);
  } catch {
    return false;
  }
}

export function statDevBigInt(stat: BigIntStats | Stats): bigint {
  return parseFsIdentity(stat.dev, "Stat device ID");
}

export function statInoBigInt(stat: BigIntStats | Stats): bigint {
  return parseFsIdentity(stat.ino, "Stat inode ID");
}

export function statNlinkBigInt(stat: BigIntStats | Stats): bigint {
  return typeof stat.nlink === "bigint" ? stat.nlink : BigInt(stat.nlink);
}

export function statSizeNumber(stat: BigIntStats | Stats): number {
  const size = typeof stat.size === "bigint" ? Number(stat.size) : stat.size;
  if (!Number.isFinite(size) || size < 0) {
    throw new RangeError("Stat size must be a non-negative finite number");
  }
  return size;
}

export function statMtimeMsNumber(stat: BigIntStats | Stats): number {
  return typeof stat.mtimeMs === "bigint" ? Number(stat.mtimeMs) : stat.mtimeMs;
}
