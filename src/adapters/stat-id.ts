import type { BigIntStats } from "node:fs";

/**
 * Lossless filesystem stat identifier (`dev` or `ino`).
 * Accepts exact `bigint`, safe non-negative integer `number`, or canonical unsigned decimal `string`.
 */
export type FileStatId = number | string | bigint;

/**
 * JSON-serializable lossless filesystem stat identifier:
 * safe `number` when `<= Number.MAX_SAFE_INTEGER`, or canonical decimal `string` for 64-bit values.
 */
export type SerializableStatId = number | string;

const MAX_SAFE_STAT_ID = BigInt(Number.MAX_SAFE_INTEGER);
const MAX_STAT_ID_DIGITS = 39;
const CANONICAL_UINT_RE = /^(?:0|[1-9][0-9]*)$/;

/**
 * Parses a lossless stat identity (`bigint`, safe non-negative integer `number`,
 * or canonical unsigned decimal `string`) into an exact `bigint`.
 * Returns `undefined` for precision-lost floats (`> Number.MAX_SAFE_INTEGER`),
 * negative values, non-integers, or malformed strings.
 */
export function parseExactStatId(value: unknown): bigint | undefined {
  if (typeof value === "bigint") {
    return value >= 0n ? value : undefined;
  }
  if (typeof value === "number") {
    return Number.isSafeInteger(value) && value >= 0 ? BigInt(value) : undefined;
  }
  if (typeof value === "string") {
    if (value.length > MAX_STAT_ID_DIGITS || !CANONICAL_UINT_RE.test(value)) {
      return undefined;
    }
    return BigInt(value);
  }
  return undefined;
}

/**
 * Converts a `BigIntStats.size` (or safe `number` size) into a safe non-negative JS `number`.
 * Returns `undefined` if negative, non-integer, or larger than `Number.MAX_SAFE_INTEGER`.
 */
export function parseExactStatSize(value: unknown): number | undefined {
  if (typeof value === "bigint") {
    return value >= 0n && value <= MAX_SAFE_STAT_ID ? Number(value) : undefined;
  }
  if (typeof value === "number") {
    return Number.isSafeInteger(value) && value >= 0 ? value : undefined;
  }
  return undefined;
}

/**
 * Formats an exact `bigint` stat ID into a JSON-serializable lossless value:
 * a JS `number` when `<= Number.MAX_SAFE_INTEGER`, or a canonical decimal `string` otherwise.
 */
export function formatStatId(value: bigint): SerializableStatId {
  if (value < 0n) {
    throw new Error("Filesystem stat identity must be non-negative");
  }
  if (value <= MAX_SAFE_STAT_ID) {
    return Number(value);
  }
  const serialized = value.toString();
  if (serialized.length > MAX_STAT_ID_DIGITS) {
    throw new Error("Filesystem stat identity exceeds supported range");
  }
  return serialized;
}

/**
 * Compares two stat IDs for exact 64-bit equality.
 * Fails closed (`false`) if either side is missing, malformed, or a precision-lost float.
 */
export function sameStatId(a: FileStatId | undefined, b: FileStatId | undefined): boolean {
  if (a === undefined || b === undefined) {
    return false;
  }
  const pa = parseExactStatId(a);
  const pb = parseExactStatId(b);
  return pa !== undefined && pb !== undefined && pa === pb;
}

/**
 * Extracts millisecond `mtimeMs` as a JS `number` from a `BigIntStats` object,
 * preserving sub-millisecond fractional precision when `mtimeNs` matches `mtimeMs`.
 */
export function statMtimeMs(stat: BigIntStats): number {
  if (typeof stat.mtimeNs === "bigint" && stat.mtimeNs / 1_000_000n === stat.mtimeMs) {
    const wholeMs = stat.mtimeNs / 1_000_000n;
    const subMsNs = stat.mtimeNs % 1_000_000n;
    return Number(wholeMs) + Number(subMsNs) / 1_000_000;
  }
  return Number(stat.mtimeMs);
}
