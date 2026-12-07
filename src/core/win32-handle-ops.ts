import { existsSync } from "node:fs";
import { createRequire } from "node:module";
import {
  hasUnpairedUtf16Surrogate,
  type Win32FileIdentity,
  type Win32HandleStepResult,
  type Win32HandleTraversalOps,
  type Win32RootOpenResult,
} from "./scope.ts";

export const WIN32_CONSTANTS = {
  OBJ_CASE_INSENSITIVE: 0x00000040,
  FILE_LIST_DIRECTORY: 0x00000001,
  FILE_READ_DATA: 0x00000001,
  FILE_READ_ATTRIBUTES: 0x00000080,
  SYNCHRONIZE: 0x00100000,
  FILE_SHARE_READ: 0x00000001,
  FILE_SHARE_WRITE: 0x00000002,
  FILE_SHARE_DELETE: 0x00000004,
  /**
   * Read + write sharing WITHOUT `FILE_SHARE_DELETE`: prevents concurrent rename or deletion
   * of opened directory/file handles relied on for Win32 canonical ancestry during traversal.
   */
  FILE_SHARE_NO_DELETE: 0x00000003,
  FILE_SHARE_ALL: 0x00000007,
  FILE_DIRECTORY_FILE: 0x00000001,
  FILE_SYNCHRONOUS_IO_NONALERT: 0x00000020,
  FILE_OPEN_FOR_BACKUP_INTENT: 0x00004000,
  FILE_OPEN_REPARSE_POINT: 0x00200000,
  FILE_ATTRIBUTE_DIRECTORY: 0x00000010,
  FILE_ATTRIBUTE_REPARSE_POINT: 0x00000400,
  FSCTL_GET_REPARSE_POINT: 0x000900a8,
  IO_REPARSE_TAG_MOUNT_POINT: 0xa0000003,
  IO_REPARSE_TAG_SYMLINK: 0xa000000c,
  SYMLINK_FLAG_RELATIVE: 0x00000001,
  MAXIMUM_REPARSE_DATA_BUFFER_SIZE: 16384,
  FILE_NAME_NORMALIZED: 0x00000000,
  VOLUME_NAME_DOS: 0x00000000,
  DRIVE_UNKNOWN: 0,
  DRIVE_NO_ROOT_DIR: 1,
  DRIVE_REMOVABLE: 2,
  DRIVE_FIXED: 3,
  DRIVE_REMOTE: 4,
  DRIVE_CDROM: 5,
  DRIVE_RAMDISK: 6,
  ERROR_FILE_NOT_FOUND: 2,
  ERROR_INSUFFICIENT_BUFFER: 122,
  STATUS_SUCCESS: 0x00000000,
  STATUS_NO_SUCH_FILE: 0xc000000f,
  STATUS_ACCESS_DENIED: 0xc0000022,
  STATUS_OBJECT_NAME_INVALID: 0xc0000033,
  STATUS_OBJECT_NAME_NOT_FOUND: 0xc0000034,
  STATUS_OBJECT_PATH_INVALID: 0xc0000039,
  STATUS_OBJECT_PATH_NOT_FOUND: 0xc000003a,
  STATUS_NOT_A_DIRECTORY: 0xc0000103,
  STATUS_NAME_TOO_LONG: 0xc0000106,
} as const;

/**
 * Share-accounted read access (`FILE_LIST_DIRECTORY` / `FILE_READ_DATA` = `0x00000001`) plus
 * `FILE_READ_ATTRIBUTES | SYNCHRONIZE` (`0x00100081`). Attribute-only opens (`0x00100080`) do
 * not participate in Windows `IoCheckShareAccess` accounting, so omitting `FILE_SHARE_DELETE`
 * only blocks concurrent renames/deletes when a data/list access bit is also requested.
 */
const DESIRED_ACCESS =
  WIN32_CONSTANTS.FILE_LIST_DIRECTORY |
  WIN32_CONSTANTS.FILE_READ_ATTRIBUTES |
  WIN32_CONSTANTS.SYNCHRONIZE;
const ROOT_OPEN_OPTIONS =
  WIN32_CONSTANTS.FILE_DIRECTORY_FILE |
  WIN32_CONSTANTS.FILE_OPEN_REPARSE_POINT |
  WIN32_CONSTANTS.FILE_SYNCHRONOUS_IO_NONALERT |
  WIN32_CONSTANTS.FILE_OPEN_FOR_BACKUP_INTENT;
const STEP_OPEN_OPTIONS =
  WIN32_CONSTANTS.FILE_OPEN_REPARSE_POINT |
  WIN32_CONSTANTS.FILE_SYNCHRONOUS_IO_NONALERT |
  WIN32_CONSTANTS.FILE_OPEN_FOR_BACKUP_INTENT;

const BY_HANDLE_FILE_INFORMATION_SIZE = 52;
const INITIAL_FINAL_PATH_CHARS = 512;
const MAX_FINAL_PATH_CHARS = 32768;
const MAX_UNICODE_STRING_BYTES = 0xfffc;
const INVALID_HANDLE_VALUE_64 = 0xffffffffffffffffn;
const INVALID_HANDLE_VALUE_32 = 0xffffffffn;

export interface Win32NativeOpenRefs {
  unicodeStringBuf: Uint8Array;
  nameUtf16Buf: Uint8Array;
}

/**
 * Low-level Win32 native syscall backend used by `createWin32HandleOpsFromNativeBackend`.
 * Separating ABI encoding/decoding from FFI bindings allows deterministic unit testing on any OS.
 */
export interface Win32NativeBackend {
  pointerSize: 4 | 8;
  addressOf: (buffer: Uint8Array) => bigint;
  queryDosDeviceW: (
    deviceNameBuf: Uint8Array,
    targetPathBuf: Uint8Array,
    ucchMax: number,
  ) => number;
  getDriveTypeW: (rootPathBuf: Uint8Array) => number;
  getLastError?: () => number;
  ntOpenFile: (
    outHandleBuf: Uint8Array,
    desiredAccess: number,
    objectAttributesBuf: Uint8Array,
    ioStatusBlockBuf: Uint8Array,
    shareAccess: number,
    openOptions: number,
    refs: Win32NativeOpenRefs,
  ) => number;
  getFileInformationByHandle: (handle: bigint, fileInfoBuf: Uint8Array) => number;
  deviceIoControlGetReparsePoint: (
    handle: bigint,
    ioControlCode: number,
    outBuf: Uint8Array,
    bytesReturnedBuf: Uint8Array,
  ) => number;
  getFinalPathNameByHandleW: (
    handle: bigint,
    outBuf: Uint8Array,
    cchFilePath: number,
    flags: number,
  ) => number;
  closeHandle: (handle: bigint) => void;
}

export function encodeUtf16LeWithNull(text: string): Uint8Array {
  const bytes = new Uint8Array((text.length + 1) * 2);
  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  for (let i = 0; i < text.length; i += 1) {
    view.setUint16(i * 2, text.charCodeAt(i), true);
  }
  view.setUint16(text.length * 2, 0, true);
  return bytes;
}

export function decodeUtf16Le(buf: Uint8Array, byteOffset: number, byteLength: number): string {
  if (byteLength <= 0) {
    return "";
  }
  const view = new DataView(buf.buffer, buf.byteOffset + byteOffset, byteLength);
  const charCount = byteLength >>> 1;
  let out = "";
  const chunkSize = 1024;
  for (let offset = 0; offset < charCount; offset += chunkSize) {
    const end = Math.min(charCount, offset + chunkSize);
    const codes: number[] = [];
    for (let i = offset; i < end; i += 1) {
      codes.push(view.getUint16(i * 2, true));
    }
    out += String.fromCharCode(...codes);
  }
  return out;
}

function writePointer(view: DataView, byteOffset: number, value: bigint, pointerSize: 4 | 8): void {
  if (pointerSize === 8) {
    view.setBigUint64(byteOffset, value & 0xffffffffffffffffn, true);
  } else {
    view.setUint32(byteOffset, Number(value & 0xffffffffn), true);
  }
}

function readPointer(buf: Uint8Array, byteOffset: number, pointerSize: 4 | 8): bigint {
  const view = new DataView(buf.buffer, buf.byteOffset, buf.byteLength);
  if (pointerSize === 8) {
    return view.getBigUint64(byteOffset, true);
  }
  return BigInt(view.getUint32(byteOffset, true));
}

function isInvalidNativeHandle(handle: bigint, pointerSize: 4 | 8): boolean {
  if (handle === 0n) {
    return true;
  }
  return pointerSize === 8
    ? handle === INVALID_HANDLE_VALUE_64
    : handle === INVALID_HANDLE_VALUE_32;
}

function encodeUnicodeString(
  text: string,
  addressOf: (buffer: Uint8Array) => bigint,
  pointerSize: 4 | 8,
): { unicodeStringBuf: Uint8Array; nameUtf16Buf: Uint8Array } | null {
  if (hasUnpairedUtf16Surrogate(text)) {
    return null;
  }
  const byteLength = text.length * 2;
  if (byteLength > MAX_UNICODE_STRING_BYTES) {
    return null;
  }
  const nameUtf16Buf = encodeUtf16LeWithNull(text);
  const unicodeStringBuf = new Uint8Array(pointerSize === 8 ? 16 : 8);
  const view = new DataView(unicodeStringBuf.buffer);
  view.setUint16(0, byteLength, true);
  view.setUint16(2, byteLength + 2, true);
  writePointer(view, pointerSize === 8 ? 8 : 4, addressOf(nameUtf16Buf), pointerSize);
  return { unicodeStringBuf, nameUtf16Buf };
}

function encodeObjectAttributes(
  rootHandle: bigint,
  unicodeStringAddress: bigint,
  attributes: number,
  pointerSize: 4 | 8,
): Uint8Array {
  const size = pointerSize === 8 ? 48 : 24;
  const buf = new Uint8Array(size);
  const view = new DataView(buf.buffer);
  view.setUint32(0, size, true);
  if (pointerSize === 8) {
    writePointer(view, 8, rootHandle, 8);
    writePointer(view, 16, unicodeStringAddress, 8);
    view.setUint32(24, attributes >>> 0, true);
    writePointer(view, 32, 0n, 8);
    writePointer(view, 40, 0n, 8);
  } else {
    writePointer(view, 4, rootHandle, 4);
    writePointer(view, 8, unicodeStringAddress, 4);
    view.setUint32(12, attributes >>> 0, true);
    writePointer(view, 16, 0n, 4);
    writePointer(view, 20, 0n, 4);
  }
  return buf;
}

function isNtSuccess(status: number): boolean {
  return (status | 0) >= 0;
}

export function mapWin32NtStatusToStepResult(
  status: number,
): Extract<Win32HandleStepResult, { kind: "missing" | "not_dir" | "error" }> {
  const code = status >>> 0;
  if (
    code === WIN32_CONSTANTS.STATUS_OBJECT_NAME_NOT_FOUND ||
    code === WIN32_CONSTANTS.STATUS_OBJECT_PATH_NOT_FOUND ||
    code === WIN32_CONSTANTS.STATUS_NO_SUCH_FILE
  ) {
    return { kind: "missing" };
  }
  if (code === WIN32_CONSTANTS.STATUS_NOT_A_DIRECTORY) {
    return { kind: "not_dir" };
  }
  if (code === WIN32_CONSTANTS.STATUS_NAME_TOO_LONG) {
    return { kind: "error", code: "ENAMETOOLONG" };
  }
  if (code === WIN32_CONSTANTS.STATUS_ACCESS_DENIED) {
    return { kind: "error", code: "EACCES" };
  }
  if (
    code === WIN32_CONSTANTS.STATUS_OBJECT_NAME_INVALID ||
    code === WIN32_CONSTANTS.STATUS_OBJECT_PATH_INVALID
  ) {
    return { kind: "error", code: "EINVAL" };
  }
  return { kind: "error", code: `NTSTATUS_0x${code.toString(16).padStart(8, "0")}` };
}

function mapWin32NtStatusToRootResult(
  status: number,
): Extract<Win32RootOpenResult, { kind: "missing" | "error" }> {
  const mapped = mapWin32NtStatusToStepResult(status);
  if (mapped.kind === "missing") {
    return { kind: "missing" };
  }
  if (mapped.kind === "not_dir") {
    return { kind: "error", code: "ENOTDIR" };
  }
  return mapped;
}

function hasAmbiguousWin32ReparseSegment(rawPath: string): boolean {
  for (const seg of rawPath.split(/[\\/]/)) {
    if (seg.length === 0 || seg === "." || seg === "..") {
      continue;
    }
    const last = seg.charCodeAt(seg.length - 1);
    if (last === 0x2e || last === 0x20) {
      return true;
    }
  }
  return false;
}

function normalizeNtAbsoluteReparseTarget(rawSubstitute: string): string | null {
  if (!rawSubstitute || rawSubstitute.includes("\0")) {
    return null;
  }
  // Standard NT local drive target: `\??\C:\path` or `\??\C:`
  const ntDrive = /^\\\?\?\\([A-Za-z]:)(?:\\(.*))?$/s.exec(rawSubstitute);
  if (ntDrive) {
    const drive = ntDrive[1]!.toUpperCase();
    const rest = ntDrive[2] ?? "";
    if (hasAmbiguousWin32ReparseSegment(rest)) {
      return null;
    }
    return `${drive}\\${rest}`;
  }
  // Standard NT UNC target: `\??\UNC\server\share...` -> `\\?\UNC\server\share...`
  const ntUnc = /^\\\?\?\\UNC\\(.*)$/is.exec(rawSubstitute);
  if (ntUnc) {
    const rest = ntUnc[1]!;
    if (hasAmbiguousWin32ReparseSegment(rest)) {
      return null;
    }
    return `\\\\?\\UNC\\${rest}`;
  }
  // Already Win32 local drive or extended/device/UNC path starting with `\`.
  if (/^[A-Za-z]:[\\/]/.test(rawSubstitute) || rawSubstitute.startsWith("\\")) {
    if (hasAmbiguousWin32ReparseSegment(rawSubstitute)) {
      return null;
    }
    return rawSubstitute;
  }
  return null;
}

export type ParsedWin32ReparseResult =
  | { kind: "reparse"; target: string }
  | { kind: "error"; code: string };

/**
 * Parses a raw Win32 `REPARSE_DATA_BUFFER` returned by `DeviceIoControl(FSCTL_GET_REPARSE_POINT)`.
 * Always uses `SubstituteName` (which the Windows kernel actually resolves), never `PrintName`,
 * and fails closed on unknown reparse tags or malformed/out-of-bounds offsets.
 */
export function parseWin32ReparseDataBuffer(
  buf: Uint8Array,
  bytesReturned: number,
): ParsedWin32ReparseResult {
  if (!Number.isInteger(bytesReturned) || bytesReturned < 8 || bytesReturned > buf.byteLength) {
    return { kind: "error", code: "MALFORMED_REPARSE_BUFFER" };
  }
  const view = new DataView(buf.buffer, buf.byteOffset, bytesReturned);
  const reparseTag = view.getUint32(0, true);
  const reparseDataLength = view.getUint16(4, true);
  const totalDeclared = 8 + reparseDataLength;
  if (totalDeclared > bytesReturned) {
    return { kind: "error", code: "MALFORMED_REPARSE_BUFFER" };
  }

  if (reparseTag === WIN32_CONSTANTS.IO_REPARSE_TAG_SYMLINK) {
    if (totalDeclared < 20) {
      return { kind: "error", code: "MALFORMED_REPARSE_BUFFER" };
    }
    const subOffset = view.getUint16(8, true);
    const subLength = view.getUint16(10, true);
    const flags = view.getUint32(16, true);
    const pathBufStart = 20;
    if (
      subLength === 0 ||
      (subOffset & 1) !== 0 ||
      (subLength & 1) !== 0 ||
      pathBufStart + subOffset + subLength > totalDeclared
    ) {
      return { kind: "error", code: "MALFORMED_REPARSE_BUFFER" };
    }
    const substitute = decodeUtf16Le(buf, pathBufStart + subOffset, subLength);
    if (!substitute || substitute.includes("\0") || hasUnpairedUtf16Surrogate(substitute)) {
      return { kind: "error", code: "MALFORMED_REPARSE_TARGET" };
    }
    if ((flags & WIN32_CONSTANTS.SYMLINK_FLAG_RELATIVE) !== 0) {
      if (
        substitute.startsWith("\\") ||
        substitute.startsWith("/") ||
        /^[A-Za-z]:/.test(substitute)
      ) {
        return { kind: "error", code: "MALFORMED_REPARSE_TARGET" };
      }
      if (hasAmbiguousWin32ReparseSegment(substitute)) {
        return { kind: "error", code: "AMBIGUOUS_REPARSE_TARGET" };
      }
      return { kind: "reparse", target: substitute };
    }
    if (hasAmbiguousWin32ReparseSegment(substitute)) {
      return { kind: "error", code: "AMBIGUOUS_REPARSE_TARGET" };
    }
    const normalized = normalizeNtAbsoluteReparseTarget(substitute);
    if (!normalized) {
      return { kind: "error", code: "MALFORMED_REPARSE_TARGET" };
    }
    return { kind: "reparse", target: normalized };
  }

  if (reparseTag === WIN32_CONSTANTS.IO_REPARSE_TAG_MOUNT_POINT) {
    if (totalDeclared < 16) {
      return { kind: "error", code: "MALFORMED_REPARSE_BUFFER" };
    }
    const subOffset = view.getUint16(8, true);
    const subLength = view.getUint16(10, true);
    const pathBufStart = 16;
    if (
      subLength === 0 ||
      (subOffset & 1) !== 0 ||
      (subLength & 1) !== 0 ||
      pathBufStart + subOffset + subLength > totalDeclared
    ) {
      return { kind: "error", code: "MALFORMED_REPARSE_BUFFER" };
    }
    const substitute = decodeUtf16Le(buf, pathBufStart + subOffset, subLength);
    if (!substitute || substitute.includes("\0") || hasUnpairedUtf16Surrogate(substitute)) {
      return { kind: "error", code: "MALFORMED_REPARSE_TARGET" };
    }
    if (hasAmbiguousWin32ReparseSegment(substitute)) {
      return { kind: "error", code: "AMBIGUOUS_REPARSE_TARGET" };
    }
    const normalized = normalizeNtAbsoluteReparseTarget(substitute);
    if (!normalized) {
      return { kind: "error", code: "MALFORMED_REPARSE_TARGET" };
    }
    return { kind: "reparse", target: normalized };
  }

  return { kind: "error", code: "UNSUPPORTED_REPARSE_TAG" };
}

function isValidCanonicalSegment(name: string): boolean {
  return (
    name.length > 0 &&
    name !== "." &&
    name !== ".." &&
    !name.includes("\0") &&
    !name.includes("\\") &&
    !name.includes("/") &&
    !name.includes(":") &&
    !hasUnpairedUtf16Surrogate(name)
  );
}

function normalizeDosFinalPath(finalPath: string): string | null {
  if (!finalPath || finalPath.includes("\0") || hasUnpairedUtf16Surrogate(finalPath)) {
    return null;
  }
  let normalized = finalPath;
  if (/^\\\\[?.]\\UNC\\/i.test(normalized)) {
    return null;
  }
  const extendedDrive = /^\\\\[?.]\\([A-Za-z]:\\.*)$/s.exec(normalized);
  if (extendedDrive) {
    normalized = extendedDrive[1]!;
  } else if (normalized.startsWith("\\\\")) {
    return null;
  }
  if (!/^[A-Za-z]:\\/.test(normalized)) {
    return null;
  }
  return `${normalized[0]!.toUpperCase()}${normalized.slice(1)}`;
}

export function extractCanonicalDriveRootFromFinalPath(finalPath: string): string | null {
  const normalized = normalizeDosFinalPath(finalPath);
  if (!normalized) {
    return null;
  }
  if (normalized.length > 3 && normalized.endsWith("\\")) {
    return normalized.slice(0, -1);
  }
  return normalized;
}

export function extractCanonicalParentAndSegmentFromFinalPath(
  finalPath: string,
): { canonicalPath: string; parentPath: string; segment: string } | null {
  const normalized = normalizeDosFinalPath(finalPath);
  if (!normalized) {
    return null;
  }
  const trimmed =
    normalized.length > 3 && normalized.endsWith("\\") ? normalized.slice(0, -1) : normalized;
  const lastSlash = trimmed.lastIndexOf("\\");
  if (lastSlash < 2 || lastSlash >= trimmed.length - 1) {
    return null;
  }
  const segment = trimmed.slice(lastSlash + 1);
  if (!isValidCanonicalSegment(segment)) {
    return null;
  }
  const parentPath = lastSlash === 2 ? trimmed.slice(0, 3) : trimmed.slice(0, lastSlash);
  return {
    canonicalPath: trimmed,
    parentPath,
    segment,
  };
}

export function extractCanonicalSegmentFromFinalPath(finalPath: string): string | null {
  return extractCanonicalParentAndSegmentFromFinalPath(finalPath)?.segment ?? null;
}

function queryFinalPathFromBackend(backend: Win32NativeBackend, handle: bigint): string | null {
  let cch = INITIAL_FINAL_PATH_CHARS;
  for (let attempt = 0; attempt < 2; attempt += 1) {
    const buf = new Uint8Array(cch * 2);
    const needed = backend.getFinalPathNameByHandleW(
      handle,
      buf,
      cch,
      WIN32_CONSTANTS.VOLUME_NAME_DOS | WIN32_CONSTANTS.FILE_NAME_NORMALIZED,
    );
    if (needed === 0) {
      return null;
    }
    if (needed < cch) {
      return decodeUtf16Le(buf, 0, needed * 2);
    }
    if (needed >= MAX_FINAL_PATH_CHARS) {
      return null;
    }
    cch = needed + 1;
  }
  return null;
}

function validateStepSegmentInput(segment: string): boolean {
  return (
    typeof segment === "string" &&
    segment.length > 0 &&
    segment !== "." &&
    segment !== ".." &&
    !segment.includes("\0") &&
    !segment.includes("\\") &&
    !segment.includes("/") &&
    !segment.includes(":") &&
    !hasUnpairedUtf16Surrogate(segment)
  );
}

const MAX_SUBST_HOPS = 8;
const MAX_SUBST_SEGMENTS = 256;
const QUERY_DOS_DEVICE_SIZES = [512, 4096, 32768] as const;

const ALLOWED_LOCAL_DOS_DEVICE_PATTERNS: readonly RegExp[] = [
  /^\\Device\\HarddiskVolume[0-9]+$/i,
  /^\\Device\\Harddisk[0-9]+\\(?:Partition[0-9]+|DP\([^\\]+\))$/i,
  /^\\Device\\HarddiskDmVolumes\\[^\\]+\\[^\\]+$/i,
  /^\\Device\\Volume\{[0-9a-fA-F-]+\}$/i,
  /^\\Device\\Floppy[0-9]+$/i,
  /^\\Device\\Ramdisk(?:[0-9]+|\\[^\\]+)?$/i,
  /^\\Device\\(?:True|Vera)CryptVolume[A-Za-z0-9_]+$/i,
];

export interface ParsedSubstDosDeviceTarget {
  drive: string;
  segments: string[];
}

/**
 * Parses a local `subst` `QueryDosDeviceW` target (e.g. `\??\C:\work\sub` or `\??\C:`) into
 * the underlying drive letter and validated relative suffix segments. Rejects `\??\UNC\...`,
 * traversal/empty/colon/slash suffix segments, and all non-drive targets.
 */
export function parseSubstDosDeviceTarget(target: string): ParsedSubstDosDeviceTarget | null {
  if (!target || target.includes("\0") || hasUnpairedUtf16Surrogate(target)) {
    return null;
  }
  const match = /^\\\?\?\\([A-Za-z]):(?:\\(.*))?$/s.exec(target);
  if (!match) {
    return null;
  }
  const drive = match[1]!.toUpperCase();
  const rawRest = match[2] ?? "";
  const trimmed = rawRest.replace(/\\+$/, "");
  if (trimmed.length === 0) {
    return { drive, segments: [] };
  }
  const segments = trimmed.split("\\");
  for (const segment of segments) {
    if (!validateStepSegmentInput(segment) || hasAmbiguousWin32ReparseSegment(segment)) {
      return null;
    }
  }
  return { drive, segments };
}

/**
 * Extracts the target drive letter if a `QueryDosDeviceW` target is a local `subst` mapping
 * (e.g. `\??\C:\work` or `\??\C:`). Rejects `\??\UNC\...` and all other non-drive targets.
 */
export function parseSubstDosDeviceDrive(target: string): string | null {
  return parseSubstDosDeviceTarget(target)?.drive ?? null;
}

/**
 * Returns true only when a `QueryDosDeviceW` NT device target identifies a local disk/volume
 * device (never `\Device\LanmanRedirector\...`, `\Device\Mup\...`, `\Device\WebDavRedirector\...`,
 * or any other network/virtual redirector).
 */
export function isAllowedLocalWin32DosDeviceTarget(target: string): boolean {
  if (!target || target.includes("\0")) {
    return false;
  }
  return ALLOWED_LOCAL_DOS_DEVICE_PATTERNS.some((pattern) => pattern.test(target));
}

export function isAllowedLocalWin32DriveType(driveType: number): boolean {
  return (
    driveType === WIN32_CONSTANTS.DRIVE_FIXED ||
    driveType === WIN32_CONSTANTS.DRIVE_REMOVABLE ||
    driveType === WIN32_CONSTANTS.DRIVE_RAMDISK
  );
}

function queryFirstDosDeviceTargetFromBackend(
  backend: Win32NativeBackend,
  driveLetter: string,
): { kind: "ok"; target: string } | { kind: "missing" } | { kind: "error"; code: string } {
  const deviceNameBuf = encodeUtf16LeWithNull(`${driveLetter}:`);
  for (const cch of QUERY_DOS_DEVICE_SIZES) {
    const targetBuf = new Uint8Array(cch * 2);
    const written = backend.queryDosDeviceW(deviceNameBuf, targetBuf, cch);
    if (written > 0) {
      const limit = Math.min(written, cch);
      const view = new DataView(targetBuf.buffer, targetBuf.byteOffset, targetBuf.byteLength);
      let firstLen = 0;
      while (firstLen < limit && view.getUint16(firstLen * 2, true) !== 0) {
        firstLen += 1;
      }
      if (firstLen === 0) {
        return { kind: "error", code: "NON_LOCAL_ROOT" };
      }
      return { kind: "ok", target: decodeUtf16Le(targetBuf, 0, firstLen * 2) };
    }
    const lastError = backend.getLastError?.() ?? WIN32_CONSTANTS.ERROR_FILE_NOT_FOUND;
    if (lastError === WIN32_CONSTANTS.ERROR_FILE_NOT_FOUND) {
      return { kind: "missing" };
    }
    if (lastError !== WIN32_CONSTANTS.ERROR_INSUFFICIENT_BUFFER) {
      return { kind: "error", code: "NON_LOCAL_ROOT" };
    }
  }
  return { kind: "error", code: "NON_LOCAL_ROOT" };
}

type VerifiedLocalDriveTarget =
  | { kind: "ok"; deviceTarget: string; substSegments: string[] }
  | { kind: "missing" }
  | { kind: "error"; code: string };

function verifyLocalDriveBeforeOpen(
  backend: Win32NativeBackend,
  driveLetter: string,
): VerifiedLocalDriveTarget {
  const visited = new Set<string>();
  let currentDrive = driveLetter;
  let deviceTarget: string | null = null;
  let substSegments: string[] = [];

  for (let hop = 0; hop < MAX_SUBST_HOPS; hop += 1) {
    if (visited.has(currentDrive)) {
      return { kind: "error", code: "NON_LOCAL_ROOT" };
    }
    visited.add(currentDrive);

    const dosRes = queryFirstDosDeviceTargetFromBackend(backend, currentDrive);
    if (dosRes.kind !== "ok") {
      return dosRes;
    }

    const substTarget = parseSubstDosDeviceTarget(dosRes.target);
    if (substTarget !== null) {
      if (substTarget.segments.length + substSegments.length > MAX_SUBST_SEGMENTS) {
        return { kind: "error", code: "NON_LOCAL_ROOT" };
      }
      substSegments = [...substTarget.segments, ...substSegments];
      currentDrive = substTarget.drive;
      continue;
    }

    if (!isAllowedLocalWin32DosDeviceTarget(dosRes.target)) {
      return { kind: "error", code: "NON_LOCAL_ROOT" };
    }
    deviceTarget = dosRes.target;
    break;
  }

  if (deviceTarget === null) {
    return { kind: "error", code: "NON_LOCAL_ROOT" };
  }

  const checkDriveType = (letter: string): { kind: "ok" } | { kind: "missing" } | { kind: "error"; code: string } => {
    const driveType = backend.getDriveTypeW(encodeUtf16LeWithNull(`${letter}:\\`));
    if (driveType === WIN32_CONSTANTS.DRIVE_NO_ROOT_DIR) {
      return { kind: "missing" };
    }
    if (!isAllowedLocalWin32DriveType(driveType)) {
      return { kind: "error", code: "NON_LOCAL_ROOT" };
    }
    return { kind: "ok" };
  };

  const primaryType = checkDriveType(driveLetter);
  if (primaryType.kind !== "ok") {
    return primaryType;
  }
  if (currentDrive !== driveLetter) {
    const targetType = checkDriveType(currentDrive);
    if (targetType.kind !== "ok") {
      return targetType;
    }
  }

  return { kind: "ok", deviceTarget, substSegments };
}

function readWin32FileIdentityFromFileInfoBuf(fileInfoBuf: Uint8Array): Win32FileIdentity {
  const view = new DataView(fileInfoBuf.buffer, fileInfoBuf.byteOffset, fileInfoBuf.byteLength);
  return {
    volumeSerialNumber: view.getUint32(28, true),
    fileIndexHigh: view.getUint32(44, true),
    fileIndexLow: view.getUint32(48, true),
  };
}

/**
 * Builds a `Win32HandleTraversalOps` implementation over a low-level `Win32NativeBackend`
 * using handle-relative `NtOpenFile(..., FILE_OPEN_REPARSE_POINT)` traversal.
 */
export function createWin32HandleOpsFromNativeBackend(
  backend: Win32NativeBackend,
): Win32HandleTraversalOps {
  const { pointerSize } = backend;
  const ioStatusSize = pointerSize * 2;
  const handlePaths = new Map<bigint, string>();

  const parseCallerHandle = (handle: unknown): bigint | null => {
    if (typeof handle === "bigint") {
      return isInvalidNativeHandle(handle, pointerSize) ? null : handle;
    }
    if (typeof handle === "number" && Number.isSafeInteger(handle) && handle > 0) {
      const big = BigInt(handle);
      return isInvalidNativeHandle(big, pointerSize) ? null : big;
    }
    return null;
  };

  return {
    openRootDir(driveRoot: string): Win32RootOpenResult {
      const match = /^([A-Za-z]):[\\/]$/.exec(driveRoot);
      if (!match) {
        return { kind: "error", code: "INVALID_DRIVE_ROOT" };
      }
      const driveLetter = match[1]!.toUpperCase();
      // Resolve the drive to its verified local NT volume device (plus any `subst` suffix)
      // BEFORE NtOpenFile, then open that exact local NT device path directly instead of
      // re-opening `\??\X:\`, eliminating drive-mapping TOCTOU between validation and open.
      const localCheck = verifyLocalDriveBeforeOpen(backend, driveLetter);
      if (localCheck.kind !== "ok") {
        return localCheck;
      }

      const openPinned = (
        rootHandle: bigint,
        objectName: string,
        openOptions: number,
      ): { kind: "handle"; handle: bigint } | Extract<Win32RootOpenResult, { kind: "missing" | "error" }> => {
        const encodedName = encodeUnicodeString(objectName, backend.addressOf, pointerSize);
        if (!encodedName) {
          return { kind: "error", code: "ENAMETOOLONG" };
        }
        const objectAttributesBuf = encodeObjectAttributes(
          rootHandle,
          backend.addressOf(encodedName.unicodeStringBuf),
          WIN32_CONSTANTS.OBJ_CASE_INSENSITIVE,
          pointerSize,
        );
        const outHandleBuf = new Uint8Array(pointerSize);
        const ioStatusBuf = new Uint8Array(ioStatusSize);
        const status = backend.ntOpenFile(
          outHandleBuf,
          DESIRED_ACCESS,
          objectAttributesBuf,
          ioStatusBuf,
          WIN32_CONSTANTS.FILE_SHARE_NO_DELETE,
          openOptions,
          encodedName,
        );
        if (!isNtSuccess(status)) {
          return mapWin32NtStatusToRootResult(status);
        }
        const opened = readPointer(outHandleBuf, 0, pointerSize);
        if (isInvalidNativeHandle(opened, pointerSize)) {
          return { kind: "error", code: "INVALID_HANDLE" };
        }
        return { kind: "handle", handle: opened };
      };

      const validateNonReparseDir = (
        handle: bigint,
      ):
        | { ok: true; fileIdentity: Win32FileIdentity }
        | { ok: false; error: Extract<Win32RootOpenResult, { kind: "error" }> } => {
        const fileInfoBuf = new Uint8Array(BY_HANDLE_FILE_INFORMATION_SIZE);
        if (backend.getFileInformationByHandle(handle, fileInfoBuf) === 0) {
          return { ok: false, error: { kind: "error", code: "GET_FILE_INFO_FAILED" } };
        }
        const attrs = new DataView(fileInfoBuf.buffer).getUint32(0, true);
        if ((attrs & WIN32_CONSTANTS.FILE_ATTRIBUTE_REPARSE_POINT) !== 0) {
          return { ok: false, error: { kind: "error", code: "REPARSE_ROOT" } };
        }
        if ((attrs & WIN32_CONSTANTS.FILE_ATTRIBUTE_DIRECTORY) === 0) {
          return { ok: false, error: { kind: "error", code: "ENOTDIR" } };
        }
        return { ok: true, fileIdentity: readWin32FileIdentityFromFileInfoBuf(fileInfoBuf) };
      };

      const ntVolumeRoot = `${localCheck.deviceTarget}\\`;
      const volOpen = openPinned(0n, ntVolumeRoot, ROOT_OPEN_OPTIONS);
      if (volOpen.kind !== "handle") {
        return volOpen;
      }

      const pinnedChain: bigint[] = [volOpen.handle];
      let currentHandle = volOpen.handle;
      let transferred = false;
      try {
        const rootCheck = validateNonReparseDir(currentHandle);
        if (!rootCheck.ok) {
          return rootCheck.error;
        }
        let currentFileIdentity = rootCheck.fileIdentity;
        const rootFinalPath = queryFinalPathFromBackend(backend, currentHandle);
        if (!rootFinalPath) {
          return { kind: "error", code: "GET_FINAL_PATH_FAILED" };
        }
        let currentCanonicalPath = extractCanonicalDriveRootFromFinalPath(rootFinalPath);
        if (!currentCanonicalPath) {
          return { kind: "error", code: "NON_LOCAL_ROOT" };
        }

        // If the drive was mapped via `subst`, traverse each suffix segment relative to the
        // pinned volume handle with FILE_OPEN_REPARSE_POINT and no FILE_SHARE_DELETE, keeping
        // the ancestor chain pinned and verifying full final ancestry at each step.
        for (const segment of localCheck.substSegments) {
          const stepOpen = openPinned(currentHandle, segment, STEP_OPEN_OPTIONS);
          if (stepOpen.kind !== "handle") {
            if (stepOpen.kind === "missing") {
              const parentFinalPath = queryFinalPathFromBackend(backend, currentHandle);
              if (!parentFinalPath) {
                return { kind: "error", code: "GET_FINAL_PATH_FAILED" };
              }
              const actualParentPath = extractCanonicalDriveRootFromFinalPath(parentFinalPath);
              if (!actualParentPath || actualParentPath !== currentCanonicalPath) {
                return { kind: "error", code: "ANCESTRY_CHANGED" };
              }
            }
            return stepOpen;
          }
          const nextHandle = stepOpen.handle;
          pinnedChain.push(nextHandle);
          const segCheck = validateNonReparseDir(nextHandle);
          if (!segCheck.ok) {
            return segCheck.error;
          }
          const segFinalPath = queryFinalPathFromBackend(backend, nextHandle);
          if (!segFinalPath) {
            return { kind: "error", code: "GET_FINAL_PATH_FAILED" };
          }
          const extracted = extractCanonicalParentAndSegmentFromFinalPath(segFinalPath);
          if (!extracted) {
            return { kind: "error", code: "NON_LOCAL_ROOT" };
          }
          if (extracted.parentPath !== currentCanonicalPath) {
            return { kind: "error", code: "ANCESTRY_CHANGED" };
          }
          currentHandle = nextHandle;
          currentCanonicalPath = extracted.canonicalPath;
          currentFileIdentity = segCheck.fileIdentity;
        }

        handlePaths.set(currentHandle, currentCanonicalPath);
        transferred = true;
        return {
          kind: "dir",
          handle: currentHandle,
          canonicalPath: currentCanonicalPath,
          fileIdentity: currentFileIdentity,
        };
      } finally {
        for (let i = pinnedChain.length - 1; i >= 0; i -= 1) {
          const h = pinnedChain[i]!;
          if (transferred && h === currentHandle) {
            continue;
          }
          try {
            backend.closeHandle(h);
          } catch {
            // Best-effort handle cleanup.
          }
        }
      }
    },

    stepComponent(dirHandle: unknown, segment: string): Win32HandleStepResult {
      const parentHandle = parseCallerHandle(dirHandle);
      if (parentHandle === null) {
        return { kind: "error", code: "INVALID_HANDLE" };
      }
      const expectedParentPath = handlePaths.get(parentHandle);
      if (!expectedParentPath) {
        return { kind: "error", code: "INVALID_HANDLE" };
      }
      if (!validateStepSegmentInput(segment)) {
        return { kind: "error", code: "EINVAL" };
      }
      const encodedName = encodeUnicodeString(segment, backend.addressOf, pointerSize);
      if (!encodedName) {
        return { kind: "error", code: "ENAMETOOLONG" };
      }
      const objectAttributesBuf = encodeObjectAttributes(
        parentHandle,
        backend.addressOf(encodedName.unicodeStringBuf),
        WIN32_CONSTANTS.OBJ_CASE_INSENSITIVE,
        pointerSize,
      );
      const outHandleBuf = new Uint8Array(pointerSize);
      const ioStatusBuf = new Uint8Array(ioStatusSize);
      const status = backend.ntOpenFile(
        outHandleBuf,
        DESIRED_ACCESS,
        objectAttributesBuf,
        ioStatusBuf,
        WIN32_CONSTANTS.FILE_SHARE_NO_DELETE,
        STEP_OPEN_OPTIONS,
        encodedName,
      );
      if (!isNtSuccess(status)) {
        const mapped = mapWin32NtStatusToStepResult(status);
        if (mapped.kind === "missing") {
          const parentFinalPath = queryFinalPathFromBackend(backend, parentHandle);
          if (!parentFinalPath) {
            return { kind: "error", code: "GET_FINAL_PATH_FAILED" };
          }
          const actualParentPath = extractCanonicalDriveRootFromFinalPath(parentFinalPath);
          if (!actualParentPath || actualParentPath !== expectedParentPath) {
            return { kind: "error", code: "ANCESTRY_CHANGED" };
          }
        }
        return mapped;
      }

      const handle = readPointer(outHandleBuf, 0, pointerSize);
      if (isInvalidNativeHandle(handle, pointerSize)) {
        return { kind: "error", code: "INVALID_HANDLE" };
      }

      let transferred = false;
      try {
        const fileInfoBuf = new Uint8Array(BY_HANDLE_FILE_INFORMATION_SIZE);
        if (backend.getFileInformationByHandle(handle, fileInfoBuf) === 0) {
          return { kind: "error", code: "GET_FILE_INFO_FAILED" };
        }
        const attrs = new DataView(fileInfoBuf.buffer).getUint32(0, true);
        if ((attrs & WIN32_CONSTANTS.FILE_ATTRIBUTE_REPARSE_POINT) !== 0) {
          const parentFinalPath = queryFinalPathFromBackend(backend, parentHandle);
          if (!parentFinalPath) {
            return { kind: "error", code: "GET_FINAL_PATH_FAILED" };
          }
          const actualParentPath = extractCanonicalDriveRootFromFinalPath(parentFinalPath);
          if (!actualParentPath || actualParentPath !== expectedParentPath) {
            return { kind: "error", code: "ANCESTRY_CHANGED" };
          }
          const reparseBuf = new Uint8Array(WIN32_CONSTANTS.MAXIMUM_REPARSE_DATA_BUFFER_SIZE);
          const bytesReturnedBuf = new Uint8Array(4);
          const ok = backend.deviceIoControlGetReparsePoint(
            handle,
            WIN32_CONSTANTS.FSCTL_GET_REPARSE_POINT,
            reparseBuf,
            bytesReturnedBuf,
          );
          if (ok === 0) {
            return { kind: "error", code: "GET_REPARSE_POINT_FAILED" };
          }
          const bytesReturned = new DataView(bytesReturnedBuf.buffer).getUint32(0, true);
          return parseWin32ReparseDataBuffer(reparseBuf, bytesReturned);
        }

        const finalPath = queryFinalPathFromBackend(backend, handle);
        if (!finalPath) {
          return { kind: "error", code: "GET_FINAL_PATH_FAILED" };
        }
        const extracted = extractCanonicalParentAndSegmentFromFinalPath(finalPath);
        if (!extracted) {
          return { kind: "error", code: "INVALID_CANONICAL_NAME" };
        }
        if (extracted.parentPath !== expectedParentPath) {
          return { kind: "error", code: "ANCESTRY_CHANGED" };
        }

        if ((attrs & WIN32_CONSTANTS.FILE_ATTRIBUTE_DIRECTORY) !== 0) {
          const fileIdentity = readWin32FileIdentityFromFileInfoBuf(fileInfoBuf);
          handlePaths.set(handle, extracted.canonicalPath);
          transferred = true;
          return { kind: "dir", handle, canonicalName: extracted.segment, fileIdentity };
        }
        return { kind: "file", canonicalName: extracted.segment };
      } finally {
        if (!transferred) {
          try {
            backend.closeHandle(handle);
          } catch {
            // Best-effort handle cleanup.
          }
        }
      }
    },

    closeHandle(handle: unknown): void {
      const nativeHandle = parseCallerHandle(handle);
      if (nativeHandle === null) {
        return;
      }
      handlePaths.delete(nativeHandle);
      backend.closeHandle(nativeHandle);
    },

    isHandleAlive(handle: unknown): boolean {
      const nativeHandle = parseCallerHandle(handle);
      return nativeHandle !== null && handlePaths.has(nativeHandle);
    },
  };
}

interface BunFfiModule {
  FFIType: Record<string, number>;
  dlopen: (
    path: string,
    symbols: Record<string, { args: number[]; returns: number }>,
  ) => { symbols: Record<string, (...args: unknown[]) => unknown> };
  ptr: (buffer: Uint8Array) => number;
}

function createBunFfiWin32Backend(): Win32NativeBackend | undefined {
  if (typeof (globalThis as { Bun?: unknown }).Bun === "undefined") {
    return undefined;
  }
  try {
    const req = createRequire(import.meta.url);
    const bunFfiSpecifier = ["bun", "ffi"].join(":");
    const ffi = req(bunFfiSpecifier) as BunFfiModule;
    if (!ffi || typeof ffi.dlopen !== "function" || typeof ffi.ptr !== "function" || !ffi.FFIType) {
      return undefined;
    }
    const pointerSize: 4 | 8 = process.arch === "ia32" ? 4 : 8;
    const handleType = pointerSize === 8 ? ffi.FFIType.u64! : ffi.FFIType.u32!;
    const ptrType = ffi.FFIType.ptr!;
    const u32Type = ffi.FFIType.u32!;
    const i32Type = ffi.FFIType.i32!;

    const ntdll = ffi.dlopen("ntdll.dll", {
      NtOpenFile: {
        args: [ptrType, u32Type, ptrType, ptrType, u32Type, u32Type],
        returns: u32Type,
      },
      NtClose: {
        args: [handleType],
        returns: u32Type,
      },
    });

    const kernel32 = ffi.dlopen("kernel32.dll", {
      QueryDosDeviceW: {
        args: [ptrType, ptrType, u32Type],
        returns: u32Type,
      },
      GetDriveTypeW: {
        args: [ptrType],
        returns: u32Type,
      },
      GetLastError: {
        args: [],
        returns: u32Type,
      },
      GetFileInformationByHandle: {
        args: [handleType, ptrType],
        returns: i32Type,
      },
      DeviceIoControl: {
        args: [handleType, u32Type, ptrType, u32Type, ptrType, u32Type, ptrType, ptrType],
        returns: i32Type,
      },
      GetFinalPathNameByHandleW: {
        args: [handleType, ptrType, u32Type, u32Type],
        returns: u32Type,
      },
    });

    const toHandleArg = (handle: bigint): bigint | number =>
      pointerSize === 8 ? handle : Number(handle & 0xffffffffn);

    let lastQueryDosDeviceError = 0;

    return {
      pointerSize,
      addressOf: (buffer: Uint8Array): bigint => BigInt(ffi.ptr(buffer)),
      queryDosDeviceW: (deviceNameBuf, targetPathBuf, ucchMax): number => {
        const res =
          Number(
            kernel32.symbols.QueryDosDeviceW!(
              ffi.ptr(deviceNameBuf),
              ffi.ptr(targetPathBuf),
              ucchMax >>> 0,
            ),
          ) >>> 0;
        lastQueryDosDeviceError = res === 0 ? Number(kernel32.symbols.GetLastError!()) >>> 0 : 0;
        return res;
      },
      getDriveTypeW: (rootPathBuf): number =>
        Number(kernel32.symbols.GetDriveTypeW!(ffi.ptr(rootPathBuf))) >>> 0,
      getLastError: (): number => lastQueryDosDeviceError,
      ntOpenFile: (
        outHandleBuf,
        desiredAccess,
        objectAttributesBuf,
        ioStatusBlockBuf,
        shareAccess,
        openOptions,
        refs,
      ): number => {
        // Keep UTF-16LE / UNICODE_STRING backing buffers strongly referenced across the FFI call.
        const keepAlive = refs;
        const status = Number(
          ntdll.symbols.NtOpenFile!(
            ffi.ptr(outHandleBuf),
            desiredAccess >>> 0,
            ffi.ptr(objectAttributesBuf),
            ffi.ptr(ioStatusBlockBuf),
            shareAccess >>> 0,
            openOptions >>> 0,
          ),
        );
        void keepAlive.nameUtf16Buf.byteLength;
        void keepAlive.unicodeStringBuf.byteLength;
        return status >>> 0;
      },
      getFileInformationByHandle: (handle, fileInfoBuf): number =>
        Number(kernel32.symbols.GetFileInformationByHandle!(toHandleArg(handle), ffi.ptr(fileInfoBuf))),
      deviceIoControlGetReparsePoint: (handle, ioControlCode, outBuf, bytesReturnedBuf): number =>
        Number(
          kernel32.symbols.DeviceIoControl!(
            toHandleArg(handle),
            ioControlCode >>> 0,
            0,
            0,
            ffi.ptr(outBuf),
            outBuf.byteLength >>> 0,
            ffi.ptr(bytesReturnedBuf),
            0,
          ),
        ),
      getFinalPathNameByHandleW: (handle, outBuf, cchFilePath, flags): number =>
        Number(
          kernel32.symbols.GetFinalPathNameByHandleW!(
            toHandleArg(handle),
            ffi.ptr(outBuf),
            cchFilePath >>> 0,
            flags >>> 0,
          ),
        ) >>> 0,
      closeHandle: (handle): void => {
        ntdll.symbols.NtClose!(toHandleArg(handle));
      },
    };
  } catch {
    return undefined;
  }
}

export const WIN32_POWERSHELL_BRIDGE_SCRIPT = [
  "& {",
  "$ErrorActionPreference = 'Stop'",
  "$utf8NoBom = [System.Text.UTF8Encoding]::new($false, $true)",
  "$OutputEncoding = $utf8NoBom",
  "$code = @'",
  "using System;",
  "using System.Collections;",
  "using System.Collections.Generic;",
  "using System.Runtime.InteropServices;",
  "using System.Text;",
  "public static class PeekfeedWin32HandleBridge {",
  "  [StructLayout(LayoutKind.Sequential)]",
  "  public struct UNICODE_STRING { public ushort Length; public ushort MaximumLength; public IntPtr Buffer; }",
  "  [StructLayout(LayoutKind.Sequential)]",
  "  public struct OBJECT_ATTRIBUTES { public uint Length; public IntPtr RootDirectory; public IntPtr ObjectName; public uint Attributes; public IntPtr SecurityDescriptor; public IntPtr SecurityQualityOfService; }",
  "  [StructLayout(LayoutKind.Sequential)]",
  "  public struct IO_STATUS_BLOCK { public IntPtr Status; public IntPtr Information; }",
  "  [StructLayout(LayoutKind.Sequential)]",
  "  public struct FILETIME { public uint Low; public uint High; }",
  "  [StructLayout(LayoutKind.Sequential)]",
  "  public struct BY_HANDLE_FILE_INFORMATION { public uint FileAttributes; public FILETIME CreationTime; public FILETIME LastAccessTime; public FILETIME LastWriteTime; public uint VolumeSerialNumber; public uint FileSizeHigh; public uint FileSizeLow; public uint NumberOfLinks; public uint FileIndexHigh; public uint FileIndexLow; }",
  "  [DllImport(\"ntdll.dll\")] public static extern uint NtOpenFile(out IntPtr handle, uint access, ref OBJECT_ATTRIBUTES oa, out IO_STATUS_BLOCK iosb, uint share, uint options);",
  "  [DllImport(\"ntdll.dll\")] public static extern uint NtClose(IntPtr handle);",
  "  [DllImport(\"kernel32.dll\", CharSet=CharSet.Unicode, SetLastError=true)] public static extern uint QueryDosDeviceW(string lpDeviceName, char[] lpTargetPath, uint ucchMax);",
  "  [DllImport(\"kernel32.dll\", CharSet=CharSet.Unicode)] public static extern uint GetDriveTypeW(string lpRootPathName);",
  "  [DllImport(\"kernel32.dll\", SetLastError=true)] public static extern bool GetFileInformationByHandle(IntPtr handle, out BY_HANDLE_FILE_INFORMATION info);",
  "  [DllImport(\"kernel32.dll\", SetLastError=true)] public static extern bool DeviceIoControl(IntPtr handle, uint code, IntPtr inBuf, uint inSize, byte[] outBuf, uint outSize, out uint returned, IntPtr overlapped);",
  "  [DllImport(\"kernel32.dll\", CharSet=CharSet.Unicode, SetLastError=true)] public static extern uint GetFinalPathNameByHandleW(IntPtr handle, StringBuilder buf, uint cch, uint flags);",
  "  private static readonly Dictionary<long, IntPtr> Handles = new Dictionary<long, IntPtr>();",
  "  private static long NextId = 1;",
  "  private static bool IsInvalidHandle(IntPtr h) { return h == IntPtr.Zero || h == new IntPtr(-1); }",
  "  private static bool IsAsciiDigits(string s, int start, int end) {",
  "    if (end <= start) return false;",
  "    for (int i = start; i < end; i++) { if (s[i] < '0' || s[i] > '9') return false; }",
  "    return true;",
  "  }",
  "  private static bool IsAsciiAlnumUnderscore(string s, int start, int end) {",
  "    if (end <= start) return false;",
  "    for (int i = start; i < end; i++) {",
  "      char c = s[i];",
  "      bool ok = (c >= '0' && c <= '9') || (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || c == '_';",
  "      if (!ok) return false;",
  "    }",
  "    return true;",
  "  }",
  "  private static readonly Encoding StrictUtf16Le = new UnicodeEncoding(false, false, true);",
  "  private static bool HasUnpairedSurrogate(string s) {",
  "    if (string.IsNullOrEmpty(s)) return false;",
  "    for (int i = 0; i < s.Length; i++) {",
  "      char c = s[i];",
  "      if (char.IsHighSurrogate(c)) {",
  "        if (i + 1 >= s.Length || !char.IsLowSurrogate(s[i + 1])) return true;",
  "        i++;",
  "      } else if (char.IsLowSurrogate(c)) {",
  "        return true;",
  "      }",
  "    }",
  "    return false;",
  "  }",
  "  private static bool IsValidStepSegment(string seg) {",
  "    if (string.IsNullOrEmpty(seg) || seg == \".\" || seg == \"..\") return false;",
  "    if (HasUnpairedSurrogate(seg)) return false;",
  "    return seg.IndexOf('\\0') < 0 && seg.IndexOf('\\\\') < 0 && seg.IndexOf('/') < 0 && seg.IndexOf(':') < 0;",
  "  }",
  "  private static bool HasTrailingDotOrSpace(string seg) {",
  "    if (string.IsNullOrEmpty(seg) || seg == \".\" || seg == \"..\") return false;",
  "    char last = seg[seg.Length - 1];",
  "    return last == '.' || last == ' ';",
  "  }",
  "  private static bool TryParseSubstDriveAndSuffix(string target, out char drive, out List<string> segments) {",
  "    drive = '\\0';",
  "    segments = null;",
  "    if (target == null || target.Length < 6 || target.IndexOf('\\0') >= 0 || HasUnpairedSurrogate(target)) return false;",
  "    if (!target.StartsWith(\"\\\\??\\\\\", StringComparison.Ordinal)) return false;",
  "    char c = target[4];",
  "    bool isLetter = (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z');",
  "    if (!isLetter || target[5] != ':') return false;",
  "    if (target.Length > 6 && target[6] != '\\\\') return false;",
  "    var parsed = new List<string>();",
  "    if (target.Length > 7) {",
  "      string rest = target.Substring(7);",
  "      int end = rest.Length;",
  "      while (end > 0 && rest[end - 1] == '\\\\') end--;",
  "      if (end > 0) {",
  "        string[] parts = rest.Substring(0, end).Split('\\\\');",
  "        for (int i = 0; i < parts.Length; i++) {",
  "          if (!IsValidStepSegment(parts[i]) || HasTrailingDotOrSpace(parts[i])) return false;",
  "          parsed.Add(parts[i]);",
  "        }",
  "      }",
  "    }",
  "    drive = char.ToUpperInvariant(c);",
  "    segments = parsed;",
  "    return true;",
  "  }",
  "  private static bool IsAllowedLocalDosDevice(string target) {",
  "    if (string.IsNullOrEmpty(target) || target.IndexOf('\\0') >= 0) return false;",
  "    if (target.StartsWith(\"\\\\Device\\\\HarddiskVolume\", StringComparison.OrdinalIgnoreCase))",
  "      return IsAsciiDigits(target, 22, target.Length);",
  "    if (target.StartsWith(\"\\\\Device\\\\HarddiskDmVolumes\\\\\", StringComparison.OrdinalIgnoreCase)) {",
  "      int sep = target.IndexOf('\\\\', 26);",
  "      return sep > 26 && sep + 1 < target.Length && target.IndexOf('\\\\', sep + 1) < 0;",
  "    }",
  "    if (target.StartsWith(\"\\\\Device\\\\Harddisk\", StringComparison.OrdinalIgnoreCase)) {",
  "      int sep = target.IndexOf('\\\\', 16);",
  "      if (sep <= 16 || !IsAsciiDigits(target, 16, sep)) return false;",
  "      string rest = target.Substring(sep + 1);",
  "      if (rest.StartsWith(\"Partition\", StringComparison.OrdinalIgnoreCase)) return IsAsciiDigits(rest, 9, rest.Length);",
  "      if (rest.StartsWith(\"DP(\", StringComparison.OrdinalIgnoreCase) && rest.EndsWith(\")\", StringComparison.Ordinal) && rest.Length > 4 && rest.IndexOf('\\\\') < 0) return true;",
  "      return false;",
  "    }",
  "    if (target.StartsWith(\"\\\\Device\\\\Volume{\", StringComparison.OrdinalIgnoreCase) && target.EndsWith(\"}\", StringComparison.Ordinal) && target.Length >= 17) {",
  "      for (int i = 15; i < target.Length - 1; i++) {",
  "        char c = target[i];",
  "        bool ok = (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F') || c == '-';",
  "        if (!ok) return false;",
  "      }",
  "      return true;",
  "    }",
  "    if (target.StartsWith(\"\\\\Device\\\\Floppy\", StringComparison.OrdinalIgnoreCase))",
  "      return IsAsciiDigits(target, 14, target.Length);",
  "    if (target.StartsWith(\"\\\\Device\\\\Ramdisk\", StringComparison.OrdinalIgnoreCase)) {",
  "      if (target.Length == 15) return true;",
  "      if (target[15] == '\\\\') return target.Length > 16 && target.IndexOf('\\\\', 16) < 0;",
  "      return IsAsciiDigits(target, 15, target.Length);",
  "    }",
  "    if (target.StartsWith(\"\\\\Device\\\\TrueCryptVolume\", StringComparison.OrdinalIgnoreCase))",
  "      return IsAsciiAlnumUnderscore(target, 23, target.Length);",
  "    if (target.StartsWith(\"\\\\Device\\\\VeraCryptVolume\", StringComparison.OrdinalIgnoreCase))",
  "      return IsAsciiAlnumUnderscore(target, 23, target.Length);",
  "    return false;",
  "  }",
  "  private static int QueryFirstDosDeviceTarget(char driveLetter, out string target) {",
  "    target = null;",
  "    int[] sizes = new int[] { 512, 4096, 32768 };",
  "    string dev = driveLetter.ToString() + \":\";",
  "    for (int i = 0; i < sizes.Length; i++) {",
  "      char[] buf = new char[sizes[i]];",
  "      uint n = QueryDosDeviceW(dev, buf, (uint)buf.Length);",
  "      if (n > 0) {",
  "        int limit = (int)Math.Min(n, (uint)buf.Length);",
  "        int len = 0;",
  "        while (len < limit && buf[len] != '\\0') len++;",
  "        if (len == 0) return -1;",
  "        target = new string(buf, 0, len);",
  "        if (HasUnpairedSurrogate(target)) return -1;",
  "        return 0;",
  "      }",
  "      int err = Marshal.GetLastWin32Error();",
  "      if (err == 2) return 1;",
  "      if (err != 122) return -1;",
  "    }",
  "    return -1;",
  "  }",
  "  private static int ValidateLocalDrive(char driveLetter, out string deviceTarget, out List<string> substSegments) {",
  "    deviceTarget = null;",
  "    substSegments = new List<string>();",
  "    int visited = 0;",
  "    char cur = char.ToUpperInvariant(driveLetter);",
  "    for (int hop = 0; hop < 8; hop++) {",
  "      int bit = 1 << (cur - 'A');",
  "      if ((visited & bit) != 0) return -1;",
  "      visited |= bit;",
  "      string target;",
  "      int q = QueryFirstDosDeviceTarget(cur, out target);",
  "      if (q != 0) return q;",
  "      char nextDrive;",
  "      List<string> hopSegments;",
  "      if (TryParseSubstDriveAndSuffix(target, out nextDrive, out hopSegments)) {",
  "        if (hopSegments.Count + substSegments.Count > 256) return -1;",
  "        hopSegments.AddRange(substSegments);",
  "        substSegments = hopSegments;",
  "        cur = nextDrive;",
  "        continue;",
  "      }",
  "      if (!IsAllowedLocalDosDevice(target)) return -1;",
  "      deviceTarget = target;",
  "      break;",
  "    }",
  "    if (deviceTarget == null) return -1;",
  "    uint dt = GetDriveTypeW(driveLetter.ToString() + \":\\\\\");",
  "    if (dt == 1u) return 1;",
  "    if (dt != 2u && dt != 3u && dt != 6u) return -1;",
  "    if (cur != driveLetter) {",
  "      uint dt2 = GetDriveTypeW(cur.ToString() + \":\\\\\");",
  "      if (dt2 == 1u) return 1;",
  "      if (dt2 != 2u && dt2 != 3u && dt2 != 6u) return -1;",
  "    }",
  "    return 0;",
  "  }",
  "  private static string QueryFinalPath(IntPtr h) {",
  "    int cch = 512;",
  "    for (int i = 0; i < 2; i++) {",
  "      var sb = new StringBuilder(cch);",
  "      uint n = GetFinalPathNameByHandleW(h, sb, (uint)cch, 0);",
  "      if (n == 0) return null;",
  "      if (n < (uint)cch) {",
  "        string s = sb.ToString();",
  "        if (s.IndexOf('\\0') >= 0 || HasUnpairedSurrogate(s)) return null;",
  "        return s;",
  "      }",
  "      if (n >= 32768) return null;",
  "      cch = (int)n + 1;",
  "    }",
  "    return null;",
  "  }",
  "  private static uint OpenRelative(IntPtr root, string name, uint options, out IntPtr h) {",
  "    h = IntPtr.Zero;",
  "    if (name == null || HasUnpairedSurrogate(name)) return 0xC0000033u;",
  "    byte[] bytes = StrictUtf16Le.GetBytes(name);",
  "    if (bytes.Length > 65532) return 0xC0000106u;",
  "    IntPtr namePtr = Marshal.AllocHGlobal(bytes.Length + 2);",
  "    IntPtr usPtr = IntPtr.Zero;",
  "    try {",
  "      Marshal.Copy(bytes, 0, namePtr, bytes.Length);",
  "      Marshal.WriteInt16(namePtr, bytes.Length, 0);",
  "      var us = new UNICODE_STRING { Length = (ushort)bytes.Length, MaximumLength = (ushort)(bytes.Length + 2), Buffer = namePtr };",
  "      usPtr = Marshal.AllocHGlobal(Marshal.SizeOf(typeof(UNICODE_STRING)));",
  "      Marshal.StructureToPtr(us, usPtr, false);",
  "      var oa = new OBJECT_ATTRIBUTES { Length = (uint)Marshal.SizeOf(typeof(OBJECT_ATTRIBUTES)), RootDirectory = root, ObjectName = usPtr, Attributes = 0x40u, SecurityDescriptor = IntPtr.Zero, SecurityQualityOfService = IntPtr.Zero };",
  "      IO_STATUS_BLOCK iosb;",
  "      return NtOpenFile(out h, 0x00100081u, ref oa, out iosb, 0x3u, options);",
  "    } finally {",
  "      if (usPtr != IntPtr.Zero) Marshal.FreeHGlobal(usPtr);",
  "      Marshal.FreeHGlobal(namePtr);",
  "    }",
  "  }",
  "  private static Hashtable ValidatePinnedDirHandle(IntPtr h, out BY_HANDLE_FILE_INFORMATION info) {",
  "    if (!GetFileInformationByHandle(h, out info)) return new Hashtable { {\"ok\", false}, {\"code\", \"GET_FILE_INFO_FAILED\"} };",
  "    if ((info.FileAttributes & 0x400u) != 0) return new Hashtable { {\"ok\", false}, {\"code\", \"REPARSE_ROOT\"} };",
  "    if ((info.FileAttributes & 0x10u) == 0) return new Hashtable { {\"ok\", false}, {\"code\", \"ENOTDIR\"} };",
  "    return null;",
  "  }",
  "  private static string NormalizeDosFinalPath(string fp) {",
  "    if (string.IsNullOrEmpty(fp) || fp.IndexOf('\\0') >= 0 || HasUnpairedSurrogate(fp)) return null;",
  "    string s = fp;",
  "    if (s.StartsWith(\"\\\\\\\\?\\\\UNC\\\\\", StringComparison.OrdinalIgnoreCase) || s.StartsWith(\"\\\\\\\\.\\\\UNC\\\\\", StringComparison.OrdinalIgnoreCase)) return null;",
  "    if ((s.StartsWith(\"\\\\\\\\?\\\\\", StringComparison.Ordinal) || s.StartsWith(\"\\\\\\\\.\\\\\", StringComparison.Ordinal)) && s.Length >= 7 && s[5] == ':' && s[6] == '\\\\') {",
  "      s = s.Substring(4);",
  "    } else if (s.StartsWith(\"\\\\\\\\\", StringComparison.Ordinal)) {",
  "      return null;",
  "    }",
  "    if (s.Length < 3 || !((s[0] >= 'A' && s[0] <= 'Z') || (s[0] >= 'a' && s[0] <= 'z')) || s[1] != ':' || s[2] != '\\\\') return null;",
  "    if (s.Length > 3 && s.EndsWith(\"\\\\\", StringComparison.Ordinal)) s = s.Substring(0, s.Length - 1);",
  "    return char.ToUpperInvariant(s[0]) + s.Substring(1);",
  "  }",
  "  private static bool HasExactParentPath(string childFinalPath, string expectedParent, out string normalizedChild) {",
  "    normalizedChild = NormalizeDosFinalPath(childFinalPath);",
  "    if (normalizedChild == null) return false;",
  "    int lastSlash = normalizedChild.LastIndexOf('\\\\');",
  "    if (lastSlash < 2 || lastSlash >= normalizedChild.Length - 1) return false;",
  "    string actualParent = lastSlash == 2 ? normalizedChild.Substring(0, 3) : normalizedChild.Substring(0, lastSlash);",
  "    return string.Equals(actualParent, expectedParent, StringComparison.Ordinal);",
  "  }",
  "  public static Hashtable OpenRoot(string ntPath) {",
  "    if (ntPath == null || ntPath.Length != 7 || !ntPath.StartsWith(\"\\\\??\\\\\", StringComparison.Ordinal) || ntPath[5] != ':' || ntPath[6] != '\\\\')",
  "      return new Hashtable { {\"ok\", false}, {\"code\", \"INVALID_DRIVE_ROOT\"} };",
  "    char dl = ntPath[4];",
  "    if (!((dl >= 'A' && dl <= 'Z') || (dl >= 'a' && dl <= 'z')))",
  "      return new Hashtable { {\"ok\", false}, {\"code\", \"INVALID_DRIVE_ROOT\"} };",
  "    string deviceTarget;",
  "    List<string> substSegments;",
  "    int localCheck = ValidateLocalDrive(char.ToUpperInvariant(dl), out deviceTarget, out substSegments);",
  "    if (localCheck == 1) return new Hashtable { {\"ok\", false}, {\"status\", 0xC0000034u} };",
  "    if (localCheck != 0) return new Hashtable { {\"ok\", false}, {\"code\", \"NON_LOCAL_ROOT\"} };",
  "    IntPtr current;",
  "    uint st = OpenRelative(IntPtr.Zero, deviceTarget + \"\\\\\", 0x00204021u, out current);",
  "    if ((int)st < 0) return new Hashtable { {\"ok\", false}, {\"status\", st} };",
  "    if (IsInvalidHandle(current)) return new Hashtable { {\"ok\", false}, {\"code\", \"INVALID_HANDLE\"} };",
  "    var pinnedChain = new List<IntPtr>();",
  "    pinnedChain.Add(current);",
  "    bool keep = false;",
  "    try {",
  "      BY_HANDLE_FILE_INFORMATION currentInfo;",
  "      Hashtable rootErr = ValidatePinnedDirHandle(current, out currentInfo);",
  "      if (rootErr != null) return rootErr;",
  "      string fp = QueryFinalPath(current);",
  "      if (fp == null) return new Hashtable { {\"ok\", false}, {\"code\", \"GET_FINAL_PATH_FAILED\"} };",
  "      string currentNorm = NormalizeDosFinalPath(fp);",
  "      if (currentNorm == null) return new Hashtable { {\"ok\", false}, {\"code\", \"NON_LOCAL_ROOT\"} };",
  "      for (int i = 0; i < substSegments.Count; i++) {",
  "        IntPtr next;",
  "        uint segSt = OpenRelative(current, substSegments[i], 0x00204020u, out next);",
  "        if ((int)segSt < 0) {",
  "          if (segSt == 0xC0000034u || segSt == 0xC000003Au || segSt == 0xC000000Fu) {",
  "            string parentFp = QueryFinalPath(current);",
  "            if (parentFp == null) return new Hashtable { {\"ok\", false}, {\"code\", \"GET_FINAL_PATH_FAILED\"} };",
  "            string actualParentNorm = NormalizeDosFinalPath(parentFp);",
  "            if (actualParentNorm == null || !string.Equals(actualParentNorm, currentNorm, StringComparison.Ordinal))",
  "              return new Hashtable { {\"ok\", false}, {\"code\", \"ANCESTRY_CHANGED\"} };",
  "          }",
  "          return new Hashtable { {\"ok\", false}, {\"status\", segSt} };",
  "        }",
  "        if (IsInvalidHandle(next)) return new Hashtable { {\"ok\", false}, {\"code\", \"INVALID_HANDLE\"} };",
  "        pinnedChain.Add(next);",
  "        BY_HANDLE_FILE_INFORMATION segInfo;",
  "        Hashtable segErr = ValidatePinnedDirHandle(next, out segInfo);",
  "        if (segErr != null) return segErr;",
  "        string segFp = QueryFinalPath(next);",
  "        if (segFp == null) return new Hashtable { {\"ok\", false}, {\"code\", \"GET_FINAL_PATH_FAILED\"} };",
  "        string nextNorm;",
  "        if (!HasExactParentPath(segFp, currentNorm, out nextNorm)) return new Hashtable { {\"ok\", false}, {\"code\", \"ANCESTRY_CHANGED\"} };",
  "        current = next;",
  "        fp = segFp;",
  "        currentNorm = nextNorm;",
  "        currentInfo = segInfo;",
  "      }",
  "      long id = NextId++;",
  "      Handles[id] = current;",
  "      keep = true;",
  "      return new Hashtable { {\"ok\", true}, {\"kind\", \"dir\"}, {\"handle\", id}, {\"finalPath\", fp}, {\"volumeSerialNumber\", currentInfo.VolumeSerialNumber}, {\"fileIndexHigh\", currentInfo.FileIndexHigh}, {\"fileIndexLow\", currentInfo.FileIndexLow} };",
  "    } finally {",
  "      for (int i = pinnedChain.Count - 1; i >= 0; i--) {",
  "        IntPtr h = pinnedChain[i];",
  "        if (keep && h == current) continue;",
  "        if (!IsInvalidHandle(h)) NtClose(h);",
  "      }",
  "    }",
  "  }",
  "  public static Hashtable Step(long parentId, string seg) {",
  "    if (!IsValidStepSegment(seg)) return new Hashtable { {\"ok\", false}, {\"code\", \"EINVAL\"} };",
  "    IntPtr parent;",
  "    if (!Handles.TryGetValue(parentId, out parent)) return new Hashtable { {\"ok\", false}, {\"code\", \"INVALID_HANDLE\"} };",
  "    IntPtr h;",
  "    uint st = OpenRelative(parent, seg, 0x00204020u, out h);",
  "    if ((int)st < 0) {",
  "      if (st == 0xC0000034u || st == 0xC000003Au || st == 0xC000000Fu) {",
  "        string parentFp = QueryFinalPath(parent);",
  "        if (parentFp == null) return new Hashtable { {\"ok\", false}, {\"code\", \"GET_FINAL_PATH_FAILED\"} };",
  "        return new Hashtable { {\"ok\", false}, {\"status\", st}, {\"parentFinalPath\", parentFp} };",
  "      }",
  "      return new Hashtable { {\"ok\", false}, {\"status\", st} };",
  "    }",
  "    if (IsInvalidHandle(h)) return new Hashtable { {\"ok\", false}, {\"code\", \"INVALID_HANDLE\"} };",
  "    bool keep = false;",
  "    try {",
  "      BY_HANDLE_FILE_INFORMATION info;",
  "      if (!GetFileInformationByHandle(h, out info)) return new Hashtable { {\"ok\", false}, {\"code\", \"GET_FILE_INFO_FAILED\"} };",
  "      if ((info.FileAttributes & 0x400u) != 0) {",
  "        string parentFp = QueryFinalPath(parent);",
  "        if (parentFp == null) return new Hashtable { {\"ok\", false}, {\"code\", \"GET_FINAL_PATH_FAILED\"} };",
  "        byte[] buf = new byte[16384];",
  "        uint ret = 0;",
  "        if (!DeviceIoControl(h, 0x000900A8u, IntPtr.Zero, 0, buf, (uint)buf.Length, out ret, IntPtr.Zero))",
  "          return new Hashtable { {\"ok\", false}, {\"code\", \"GET_REPARSE_POINT_FAILED\"} };",
  "        return new Hashtable { {\"ok\", true}, {\"kind\", \"reparse\"}, {\"reparseBase64\", Convert.ToBase64String(buf, 0, (int)ret)}, {\"parentFinalPath\", parentFp} };",
  "      }",
  "      string fp = QueryFinalPath(h);",
  "      if (fp == null) return new Hashtable { {\"ok\", false}, {\"code\", \"GET_FINAL_PATH_FAILED\"} };",
  "      if ((info.FileAttributes & 0x10u) != 0) {",
  "        long id = NextId++;",
  "        Handles[id] = h;",
  "        keep = true;",
  "        return new Hashtable { {\"ok\", true}, {\"kind\", \"dir\"}, {\"handle\", id}, {\"finalPath\", fp}, {\"volumeSerialNumber\", info.VolumeSerialNumber}, {\"fileIndexHigh\", info.FileIndexHigh}, {\"fileIndexLow\", info.FileIndexLow} };",
  "      }",
  "      return new Hashtable { {\"ok\", true}, {\"kind\", \"file\"}, {\"finalPath\", fp} };",
  "    } finally { if (!keep && !IsInvalidHandle(h)) NtClose(h); }",
  "  }",
  "  public static void Close(long id) {",
  "    IntPtr h;",
  "    if (Handles.TryGetValue(id, out h)) { Handles.Remove(id); NtClose(h); }",
  "  }",
  "  public static void CloseAll() { foreach (var kv in Handles) NtClose(kv.Value); Handles.Clear(); }",
  "}",
  "'@",
  "Add-Type -TypeDefinition $code -Language CSharp",
  "$bridgeIn = [System.IO.StreamReader]::new([Console]::OpenStandardInput(), $utf8NoBom, $false)",
  "$bridgeOut = [System.IO.StreamWriter]::new([Console]::OpenStandardOutput(), $utf8NoBom)",
  "$bridgeOut.AutoFlush = $true",
  "$bridgeOut.WriteLine('{\"ready\":true}')",
  "try {",
  "  while (($line = $bridgeIn.ReadLine()) -ne $null) {",
  "    if ($line.Length -eq 0) { continue }",
  "    $reqId = $null",
  "    try {",
  "      $req = ConvertFrom-Json -InputObject $line",
  "      $reqId = $req.id",
  "      if ($req.op -eq 'openRoot') {",
  "        $res = [PeekfeedWin32HandleBridge]::OpenRoot([string]$req.ntPath)",
  "      } elseif ($req.op -eq 'step') {",
  "        $res = [PeekfeedWin32HandleBridge]::Step([long]$req.handle, [string]$req.segment)",
  "      } elseif ($req.op -eq 'close') {",
  "        [PeekfeedWin32HandleBridge]::Close([long]$req.handle)",
  "        $res = @{ ok = $true }",
  "      } else {",
  "        $res = @{ ok = $false; code = 'UNKNOWN_OP' }",
  "      }",
  "    } catch {",
  "      $res = @{ ok = $false; code = 'BRIDGE_EXCEPTION' }",
  "    }",
  "    if ($null -ne $reqId) { $res['id'] = $reqId }",
  "    try {",
  "      $bridgeOut.WriteLine((ConvertTo-Json -InputObject $res -Compress))",
  "    } catch {",
  "      $errRes = @{ ok = $false; code = 'BRIDGE_ENCODING_ERROR' }",
  "      if ($null -ne $reqId) { $errRes['id'] = $reqId }",
  "      $bridgeOut.WriteLine((ConvertTo-Json -InputObject $errRes -Compress))",
  "    }",
  "  }",
  "} finally { [PeekfeedWin32HandleBridge]::CloseAll(); $bridgeOut.Flush() }",
  "}",
  "",
].join("\n");

function readEnvCaseInsensitive(
  env: NodeJS.ProcessEnv,
  name: string,
): string | undefined {
  if (Object.prototype.hasOwnProperty.call(env, name)) {
    return env[name];
  }
  const lower = name.toLowerCase();
  for (const key of Object.keys(env)) {
    if (key.toLowerCase() === lower) {
      return env[key];
    }
  }
  return undefined;
}

function normalizeTrustedWindowsSystemRoot(rawValue: string | undefined): string | null {
  if (typeof rawValue !== "string" || rawValue.length === 0) {
    return null;
  }
  if (rawValue.includes("\0") || rawValue.trim() !== rawValue) {
    return null;
  }
  const trimmedTrailing = rawValue.replace(/\\+$/, "");
  if (!/^[A-Za-z]:\\(?:[^\\/:*?"<>|\x00-\x1f]+\\)*[^\\/:*?"<>|\x00-\x1f]+$/.test(trimmedTrailing)) {
    return null;
  }
  const segments = trimmedTrailing.slice(3).split("\\");
  if (segments.length === 0) {
    return null;
  }
  for (const segment of segments) {
    if (
      segment.length === 0 ||
      segment === "." ||
      segment === ".." ||
      segment.endsWith(" ") ||
      segment.endsWith(".")
    ) {
      return null;
    }
  }
  return `${trimmedTrailing[0]!.toUpperCase()}${trimmedTrailing.slice(1)}`;
}

export interface TrustedWindowsPowerShellLaunch {
  executablePath: string;
  cwd: string;
}

/**
 * Resolves the trusted absolute Windows PowerShell executable path and safe working directory
 * strictly from `SystemRoot` / `WINDIR`. Never uses `PATH`, caller `cwd`, or bare executable
 * names (`powershell.exe` / `pwsh.exe`), failing closed (`null`) if unavailable or invalid.
 */
export function resolveTrustedWindowsPowerShellLaunch(
  env: NodeJS.ProcessEnv = process.env,
  existsSyncFn?: (filePath: string) => boolean,
): TrustedWindowsPowerShellLaunch | null {
  const rawSystemRoot =
    readEnvCaseInsensitive(env, "SystemRoot") ?? readEnvCaseInsensitive(env, "WINDIR");
  const systemRoot = normalizeTrustedWindowsSystemRoot(rawSystemRoot);
  if (!systemRoot) {
    return null;
  }
  const executablePath = `${systemRoot}\\System32\\WindowsPowerShell\\v1.0\\powershell.exe`;
  if (existsSyncFn && !existsSyncFn(executablePath)) {
    return null;
  }
  return {
    executablePath,
    cwd: systemRoot,
  };
}

const NODE_PS_WORKER_SOURCE = `
const { parentPort, workerData } = require("node:worker_threads");
const { spawn } = require("node:child_process");
const executablePath = workerData.executablePath;
const launchArgs = Array.isArray(workerData.args) ? workerData.args : [];
const launchCwd = workerData.cwd;
const script = typeof workerData.script === "string" ? workerData.script : "";

let child = null;
let started = false;
let ready = false;
let dead = false;
let lineBuf = "";
const pending = new Map();

function closeOrphanedHandle(handle) {
  if (typeof handle === "number" && Number.isSafeInteger(handle) && handle > 0 && child && child.stdin && !child.stdin.destroyed && child.stdin.writable) {
    try {
      child.stdin.write(JSON.stringify({ id: -1, op: "close", handle }) + "\\n", "utf8");
    } catch {}
  }
}

function handlePipeFailure(sourceProc) {
  if (sourceProc !== child && dead) {
    return;
  }
  failAllPending(started ? "BRIDGE_EXITED" : "POWERSHELL_UNAVAILABLE");
  if (sourceProc === child) {
    terminateChild();
  }
}

function writeChildStdin(sourceProc, text) {
  if (!sourceProc || !sourceProc.stdin || sourceProc.stdin.destroyed || !sourceProc.stdin.writable) {
    handlePipeFailure(sourceProc);
    return false;
  }
  try {
    sourceProc.stdin.write(text, "utf8", (err) => {
      if (err) {
        handlePipeFailure(sourceProc);
      }
    });
    return true;
  } catch {
    handlePipeFailure(sourceProc);
    return false;
  }
}

function deliverToSlot(entry, obj) {
  if (Atomics.load(entry.ctrl, 0) !== 0) {
    if (obj && obj.ok && typeof obj.handle === "number") {
      closeOrphanedHandle(obj.handle);
    }
    return false;
  }
  const encoded = Buffer.from(JSON.stringify(obj), "utf8");
  let oversized = false;
  if (encoded.byteLength > entry.dataBuf.byteLength) {
    oversized = true;
    if (obj && obj.ok && typeof obj.handle === "number") {
      closeOrphanedHandle(obj.handle);
    }
    const fallback = Buffer.from(JSON.stringify({ id: entry.reqId, ok: false, code: "RESPONSE_TOO_LARGE" }), "utf8");
    entry.dataBuf.set(fallback, 0);
    Atomics.store(entry.ctrl, 1, fallback.byteLength);
  } else {
    entry.dataBuf.set(encoded, 0);
    Atomics.store(entry.ctrl, 1, encoded.byteLength);
  }
  if (Atomics.compareExchange(entry.ctrl, 0, 0, 1) === 0) {
    Atomics.notify(entry.ctrl, 0, 1);
  } else if (!oversized && obj && obj.ok && typeof obj.handle === "number") {
    closeOrphanedHandle(obj.handle);
  }
  if (oversized) {
    failAllPending("RESPONSE_TOO_LARGE");
    terminateChild();
  }
  return oversized;
}

function failAllPending(code) {
  dead = true;
  for (const entry of pending.values()) {
    deliverToSlot(entry, { id: entry.reqId, ok: false, code });
  }
  pending.clear();
}

function terminateChild() {
  if (!child) return;
  const proc = child;
  child = null;
  try {
    if (proc.stdin && !proc.stdin.destroyed) {
      proc.stdin.end();
    }
  } catch {}
  try {
    proc.kill();
  } catch {}
  if (proc.exitCode === null && proc.signalCode === null) {
    const forceKillTimer = setTimeout(() => {
      if (proc.exitCode === null && proc.signalCode === null) {
        try {
          proc.kill("SIGKILL");
        } catch {}
      }
    }, 150);
    if (typeof forceKillTimer.unref === "function") {
      forceKillTimer.unref();
    }
    proc.once("exit", () => {
      clearTimeout(forceKillTimer);
    });
  }
}

const MAX_RAW_LINE_CHARS = 2 * 1024 * 1024;

function startShell() {
  if (typeof executablePath !== "string" || executablePath.length === 0) {
    failAllPending("POWERSHELL_UNAVAILABLE");
    return;
  }
  let proc;
  try {
    proc = spawn(executablePath, launchArgs, {
      cwd: launchCwd,
      stdio: ["pipe", "pipe", "ignore"],
      windowsHide: true,
      shell: false,
    });
  } catch {
    failAllPending("POWERSHELL_UNAVAILABLE");
    return;
  }
  child = proc;
  started = false;
  proc.once("error", () => {
    handlePipeFailure(proc);
  });
  proc.once("exit", () => {
    if (proc === child || !dead) {
      failAllPending("BRIDGE_EXITED");
    }
  });
  if (proc.stdin) {
    proc.stdin.on("error", () => {
      handlePipeFailure(proc);
    });
  }
  if (proc.stdout) {
    proc.stdout.on("error", () => {
      handlePipeFailure(proc);
    });
  }
  const stdoutDecoder = new TextDecoder("utf-8", { fatal: true });
  proc.stdout.on("data", (chunk) => {
    let decodedChunk;
    try {
      decodedChunk = stdoutDecoder.decode(chunk, { stream: true });
    } catch {
      lineBuf = "";
      failAllPending("BRIDGE_PROTOCOL_ERROR");
      terminateChild();
      return;
    }
    lineBuf += decodedChunk;
    if (lineBuf.length > MAX_RAW_LINE_CHARS) {
      lineBuf = "";
      failAllPending("RESPONSE_TOO_LARGE");
      terminateChild();
      return;
    }
    let nl;
    while ((nl = lineBuf.indexOf("\\n")) !== -1) {
      const line = lineBuf.slice(0, nl).trim();
      lineBuf = lineBuf.slice(nl + 1);
      if (!line) continue;
      let parsed;
      try {
        parsed = JSON.parse(line);
      } catch {
        continue;
      }
      if (!ready && parsed && parsed.ready === true) {
        started = true;
        ready = true;
        if (!dead) {
          for (const [reqId, entry] of Array.from(pending.entries())) {
            if (dead) break;
            if (Atomics.load(entry.ctrl, 0) !== 0) {
              pending.delete(reqId);
              continue;
            }
            if (!writeChildStdin(proc, entry.line + "\\n")) {
              return;
            }
          }
        }
        continue;
      }
      if (!parsed || typeof parsed.id !== "number") {
        failAllPending("BRIDGE_PROTOCOL_ERROR");
        terminateChild();
        return;
      }
      if (parsed.id < 0) {
        continue;
      }
      const entry = pending.get(parsed.id);
      if (!entry) {
        if (parsed.ok && typeof parsed.handle === "number") {
          closeOrphanedHandle(parsed.handle);
        }
        continue;
      }
      pending.delete(parsed.id);
      if (deliverToSlot(entry, parsed)) {
        return;
      }
    }
  });
  if (script.length > 0) {
    writeChildStdin(proc, script + "\\n");
  }
}

startShell();

parentPort.on("message", (msg) => {
  if (msg && msg.type === "shutdown") {
    failAllPending("BRIDGE_SHUTDOWN");
    terminateChild();
    try {
      parentPort.close();
    } catch {}
    return;
  }
  if (msg && msg.type === "close_orphan") {
    closeOrphanedHandle(msg.handle);
    return;
  }
  if (msg && msg.type === "cancel" && typeof msg.reqId === "number") {
    pending.delete(msg.reqId);
    return;
  }
  if (!msg || msg.type !== "request" || typeof msg.reqId !== "number" || !msg.ctrlBuf || !msg.dataBuf) {
    return;
  }
  const ctrl = new Int32Array(msg.ctrlBuf);
  if (Atomics.load(ctrl, 0) !== 0) {
    return;
  }
  const entry = {
    reqId: msg.reqId,
    line: JSON.stringify(msg.payload),
    ctrl,
    dataBuf: new Uint8Array(msg.dataBuf),
  };
  if (dead) {
    deliverToSlot(entry, { id: entry.reqId, ok: false, code: "BRIDGE_DEAD" });
    return;
  }
  pending.set(entry.reqId, entry);
  if (ready) {
    writeChildStdin(child, entry.line + "\\n");
  }
});
`;

interface PowerShellBridgeResponse {
  id?: number;
  ok?: boolean;
  kind?: string;
  handle?: number;
  finalPath?: string;
  parentFinalPath?: string;
  reparseBase64?: string;
  volumeSerialNumber?: number;
  fileIndexHigh?: number;
  fileIndexLow?: number;
  status?: number;
  code?: string;
}

function extractBridgeFileIdentity(res: PowerShellBridgeResponse): Win32FileIdentity | undefined {
  const isUint32 = (v: unknown): v is number =>
    typeof v === "number" && Number.isInteger(v) && v >= 0 && v <= 0xffffffff;
  if (
    isUint32(res.volumeSerialNumber) &&
    isUint32(res.fileIndexHigh) &&
    isUint32(res.fileIndexLow)
  ) {
    return {
      volumeSerialNumber: res.volumeSerialNumber,
      fileIndexHigh: res.fileIndexHigh,
      fileIndexLow: res.fileIndexLow,
    };
  }
  return undefined;
}

interface WorkerBridgeHandle {
  readonly __win32BridgeGen: number;
  readonly id: number;
}

function isWorkerBridgeHandle(value: unknown): value is WorkerBridgeHandle {
  if (!value || typeof value !== "object") {
    return false;
  }
  const rec = value as Record<string, unknown>;
  return (
    typeof rec.__win32BridgeGen === "number" &&
    Number.isSafeInteger(rec.__win32BridgeGen) &&
    rec.__win32BridgeGen > 0 &&
    typeof rec.id === "number" &&
    Number.isSafeInteger(rec.id) &&
    rec.id > 0
  );
}

export interface SyncWorkerBridgeLike {
  postMessage: (msg: unknown) => void;
  unref: () => void;
  terminate: () => Promise<number>;
  on?: (event: string, listener: (...args: unknown[]) => void) => unknown;
}

export interface SyncWorkerWin32BridgeOptions {
  executablePath: string;
  args: readonly string[];
  cwd: string;
  script?: string;
  initTimeoutMs?: number;
  callTimeoutMs?: number;
  /**
   * Defaults to `true` (production behavior): permanently retire and tear down the bridge worker
   * and child process on timeout so late replies can never leak handles or confuse future calls.
   */
  retireOnTimeout?: boolean;
  /**
   * Test-only hook invoked after `Atomics.wait` returns `"timed-out"` and before the caller
   * executes `Atomics.compareExchange(ctrl, 0, 0, 2)`, allowing deterministic reproduction of
   * the post-timeout/pre-CAS reply publication race.
   */
  onWaitTimedOutBeforeCasForTesting?: (ctrl: Int32Array) => void;
  /**
   * Test-only hook to observe or wrap worker creation (e.g. to verify `worker.on("error")` handling).
   */
  workerFactoryForTesting?: (
    code: string,
    opts: { eval: boolean; workerData: unknown },
  ) => SyncWorkerBridgeLike;
}

interface ActiveWorkerBridge {
  generation: number;
  worker: SyncWorkerBridgeLike;
  initialized: boolean;
  retired: boolean;
  nextReqId: number;
  handlePaths: Map<number, string>;
  handleRefCounts: Map<number, number>;
  liveHandles: Set<WorkerBridgeHandle>;
}

function isFatalBridgeResponse(parsed: PowerShellBridgeResponse): boolean {
  return (
    !parsed.ok &&
    (parsed.code === "POWERSHELL_UNAVAILABLE" ||
      parsed.code === "BRIDGE_EXITED" ||
      parsed.code === "BRIDGE_DEAD" ||
      parsed.code === "BRIDGE_SHUTDOWN" ||
      parsed.code === "BRIDGE_PROTOCOL_ERROR" ||
      parsed.code === "RESPONSE_TOO_LARGE")
  );
}

function decodePublishedSlotResponse(
  ctrl: Int32Array,
  dataView: Uint8Array,
): PowerShellBridgeResponse | null {
  const len = Atomics.load(ctrl, 1);
  if (len <= 0 || len > dataView.byteLength) {
    return null;
  }
  const copy = new Uint8Array(len);
  copy.set(dataView.subarray(0, len));
  try {
    const decoded = new TextDecoder("utf-8", { fatal: true }).decode(copy);
    return JSON.parse(decoded) as PowerShellBridgeResponse;
  } catch {
    return null;
  }
}

/**
 * Builds a synchronous `Win32HandleTraversalOps` over a background `worker_threads` bridge using
 * per-request correlation IDs, per-request `SharedArrayBuffer` response slots, and permanent
 * bridge retirement/teardown on timeout or protocol error.
 */
export function createSyncWorkerWin32HandleOps(
  options: SyncWorkerWin32BridgeOptions,
): (Win32HandleTraversalOps & { shutdown: () => void }) | undefined {
  if (typeof SharedArrayBuffer === "undefined" || typeof Atomics === "undefined") {
    return undefined;
  }
  const initTimeoutMs = options.initTimeoutMs ?? 15_000;
  const callTimeoutMs = options.callTimeoutMs ?? 5_000;
  const retireOnTimeout = options.retireOnTimeout ?? true;

  try {
    const req = createRequire(import.meta.url);
    const workerThreads = req("node:worker_threads") as {
      Worker: new (
        code: string,
        opts: { eval: boolean; workerData: unknown },
      ) => SyncWorkerBridgeLike;
    };

    let activeBridge: ActiveWorkerBridge | null = null;
    let nextGeneration = 0;

    const retireBridge = (bridge: ActiveWorkerBridge | null): void => {
      if (!bridge || bridge.retired) {
        return;
      }
      bridge.retired = true;
      bridge.handlePaths.clear();
      bridge.handleRefCounts.clear();
      bridge.liveHandles.clear();
      if (activeBridge === bridge) {
        activeBridge = null;
      }
      try {
        bridge.worker.postMessage({ type: "shutdown" });
      } catch {
        // Worker may already be gone.
      }
      const timer = setTimeout(() => {
        void bridge.worker.terminate();
      }, 300);
      if (typeof timer.unref === "function") {
        timer.unref();
      }
    };

    let exitListenerAttached = false;
    const onProcessExit = (): void => {
      exitListenerAttached = false;
      retireBridge(activeBridge);
    };
    const attachExitListener = (): void => {
      if (!exitListenerAttached) {
        process.once("exit", onProcessExit);
        exitListenerAttached = true;
      }
    };
    const detachExitListener = (): void => {
      if (exitListenerAttached) {
        process.removeListener("exit", onProcessExit);
        exitListenerAttached = false;
      }
    };
    attachExitListener();

    const startBridge = (): ActiveWorkerBridge => {
      attachExitListener();
      const generation = ++nextGeneration;
      const workerOpts = {
        eval: true,
        workerData: {
          executablePath: options.executablePath,
          args: [...options.args],
          cwd: options.cwd,
          script: options.script ?? "",
        },
      };
      const worker = options.workerFactoryForTesting
        ? options.workerFactoryForTesting(NODE_PS_WORKER_SOURCE, workerOpts)
        : new workerThreads.Worker(NODE_PS_WORKER_SOURCE, workerOpts);
      worker.unref();
      const bridge: ActiveWorkerBridge = {
        generation,
        worker,
        initialized: false,
        retired: false,
        nextReqId: 0,
        handlePaths: new Map<number, string>(),
        handleRefCounts: new Map<number, number>(),
        liveHandles: new Set<WorkerBridgeHandle>(),
      };
      if (typeof worker.on === "function") {
        worker.on("error", () => {
          retireBridge(bridge);
        });
        worker.on("exit", () => {
          retireBridge(bridge);
        });
      }
      activeBridge = bridge;
      return bridge;
    };

    const getOrStartBridge = (): ActiveWorkerBridge => {
      if (activeBridge && !activeBridge.retired) {
        return activeBridge;
      }
      return startBridge();
    };

    const callBridge = (
      bridge: ActiveWorkerBridge,
      payload: Record<string, unknown>,
    ): PowerShellBridgeResponse | null => {
      if (bridge.retired) {
        return null;
      }
      const reqId = ++bridge.nextReqId;
      const ctrlBuf = new SharedArrayBuffer(8);
      const ctrl = new Int32Array(ctrlBuf);
      const dataBuf = new SharedArrayBuffer(262144);
      const dataView = new Uint8Array(dataBuf);
      try {
        bridge.worker.postMessage({
          type: "request",
          reqId,
          payload: { ...payload, id: reqId },
          ctrlBuf,
          dataBuf,
        });
      } catch {
        retireBridge(bridge);
        return null;
      }
      const timeoutMs = bridge.initialized ? callTimeoutMs : initTimeoutMs;
      const waitRes = Atomics.wait(ctrl, 0, 0, timeoutMs);
      if (waitRes === "timed-out") {
        options.onWaitTimedOutBeforeCasForTesting?.(ctrl);
        // Atomically mark slot as TIMED_OUT (2) so any late reply in the worker is discarded
        // and any late directory handle is closed rather than leaked.
        const prevState = Atomics.compareExchange(ctrl, 0, 0, 2);
        if (prevState === 1) {
          // The worker published a reply between Atomics.wait timing out and our compareExchange.
          // Because the worker observed 0 -> 1, it considers handle ownership transferred to us.
          const published = decodePublishedSlotResponse(ctrl, dataView);
          if (retireOnTimeout) {
            retireBridge(bridge);
          } else if (
            published &&
            published.id === reqId &&
            published.ok &&
            typeof published.handle === "number" &&
            Number.isSafeInteger(published.handle) &&
            published.handle > 0
          ) {
            try {
              bridge.worker.postMessage({ type: "close_orphan", handle: published.handle });
            } catch {
              retireBridge(bridge);
            }
          } else if (!published || published.id !== reqId || isFatalBridgeResponse(published)) {
            retireBridge(bridge);
          }
          return null;
        }
        if (retireOnTimeout) {
          retireBridge(bridge);
        } else {
          try {
            bridge.worker.postMessage({ type: "cancel", reqId });
          } catch {
            retireBridge(bridge);
          }
        }
        return null;
      }
      const slotState = Atomics.load(ctrl, 0);
      if (slotState !== 1) {
        retireBridge(bridge);
        return null;
      }
      const parsed = decodePublishedSlotResponse(ctrl, dataView);
      if (!parsed || parsed.id !== reqId) {
        retireBridge(bridge);
        return null;
      }
      if (isFatalBridgeResponse(parsed)) {
        retireBridge(bridge);
        return parsed;
      }
      bridge.initialized = true;
      return parsed;
    };

    return {
      openRootDir(driveRoot: string): Win32RootOpenResult {
        const match = /^([A-Za-z]):[\\/]$/.exec(driveRoot);
        if (!match) {
          return { kind: "error", code: "INVALID_DRIVE_ROOT" };
        }
        const ntPath = `\\??\\${match[1]!.toUpperCase()}:\\`;
        const bridge = getOrStartBridge();
        const res = callBridge(bridge, { op: "openRoot", ntPath });
        if (!res) {
          return { kind: "error", code: "BRIDGE_TIMEOUT" };
        }
        if (!res.ok) {
          if (typeof res.status === "number") {
            return mapWin32NtStatusToRootResult(res.status);
          }
          return { kind: "error", code: res.code ?? "BRIDGE_ERROR" };
        }
        if (
          res.kind !== "dir" ||
          typeof res.handle !== "number" ||
          !Number.isSafeInteger(res.handle) ||
          res.handle <= 0 ||
          typeof res.finalPath !== "string"
        ) {
          return { kind: "error", code: "BRIDGE_PROTOCOL_ERROR" };
        }
        const canonicalPath = extractCanonicalDriveRootFromFinalPath(res.finalPath);
        if (!canonicalPath) {
          callBridge(bridge, { op: "close", handle: res.handle });
          return { kind: "error", code: "NON_LOCAL_ROOT" };
        }
        bridge.handlePaths.set(res.handle, canonicalPath);
        bridge.handleRefCounts.set(res.handle, (bridge.handleRefCounts.get(res.handle) ?? 0) + 1);
        const fileIdentity = extractBridgeFileIdentity(res);
        const taggedHandle: WorkerBridgeHandle = Object.freeze({
          __win32BridgeGen: bridge.generation,
          id: res.handle,
        });
        bridge.liveHandles.add(taggedHandle);
        return fileIdentity
          ? { kind: "dir", handle: taggedHandle, canonicalPath, fileIdentity }
          : { kind: "dir", handle: taggedHandle, canonicalPath };
      },

      stepComponent(dirHandle: unknown, segment: string): Win32HandleStepResult {
        if (!isWorkerBridgeHandle(dirHandle)) {
          return { kind: "error", code: "INVALID_HANDLE" };
        }
        if (!validateStepSegmentInput(segment)) {
          return { kind: "error", code: "EINVAL" };
        }
        const bridge = activeBridge;
        if (!bridge || bridge.retired || bridge.generation !== dirHandle.__win32BridgeGen) {
          return { kind: "error", code: "INVALID_HANDLE" };
        }
        const expectedParentPath = bridge.handlePaths.get(dirHandle.id);
        if (!expectedParentPath) {
          return { kind: "error", code: "INVALID_HANDLE" };
        }
        const res = callBridge(bridge, { op: "step", handle: dirHandle.id, segment });
        if (!res) {
          return { kind: "error", code: "BRIDGE_TIMEOUT" };
        }
        if (!res.ok) {
          if (typeof res.status === "number") {
            const mapped = mapWin32NtStatusToStepResult(res.status);
            if (mapped.kind === "missing") {
              if (typeof res.parentFinalPath !== "string" || res.parentFinalPath.length === 0) {
                return { kind: "error", code: "BRIDGE_PROTOCOL_ERROR" };
              }
              const actualParent = extractCanonicalDriveRootFromFinalPath(res.parentFinalPath);
              if (!actualParent || actualParent !== expectedParentPath) {
                return { kind: "error", code: "ANCESTRY_CHANGED" };
              }
            }
            return mapped;
          }
          return { kind: "error", code: res.code ?? "BRIDGE_ERROR" };
        }
        if (res.kind === "reparse") {
          if (
            typeof res.reparseBase64 !== "string" ||
            typeof res.parentFinalPath !== "string" ||
            res.parentFinalPath.length === 0
          ) {
            return { kind: "error", code: "BRIDGE_PROTOCOL_ERROR" };
          }
          const actualParent = extractCanonicalDriveRootFromFinalPath(res.parentFinalPath);
          if (!actualParent || actualParent !== expectedParentPath) {
            return { kind: "error", code: "ANCESTRY_CHANGED" };
          }
          const raw = Buffer.from(res.reparseBase64, "base64");
          return parseWin32ReparseDataBuffer(raw, raw.byteLength);
        }
        if (typeof res.finalPath !== "string") {
          if (res.kind === "dir" && typeof res.handle === "number") {
            callBridge(bridge, { op: "close", handle: res.handle });
          }
          return { kind: "error", code: "BRIDGE_PROTOCOL_ERROR" };
        }
        const extracted = extractCanonicalParentAndSegmentFromFinalPath(res.finalPath);
        if (!extracted) {
          if (res.kind === "dir" && typeof res.handle === "number") {
            callBridge(bridge, { op: "close", handle: res.handle });
          }
          return { kind: "error", code: "INVALID_CANONICAL_NAME" };
        }
        if (extracted.parentPath !== expectedParentPath) {
          if (res.kind === "dir" && typeof res.handle === "number") {
            callBridge(bridge, { op: "close", handle: res.handle });
          }
          return { kind: "error", code: "ANCESTRY_CHANGED" };
        }
        if (
          res.kind === "dir" &&
          typeof res.handle === "number" &&
          Number.isSafeInteger(res.handle) &&
          res.handle > 0
        ) {
          bridge.handlePaths.set(res.handle, extracted.canonicalPath);
          bridge.handleRefCounts.set(res.handle, (bridge.handleRefCounts.get(res.handle) ?? 0) + 1);
          const fileIdentity = extractBridgeFileIdentity(res);
          const taggedHandle: WorkerBridgeHandle = Object.freeze({
            __win32BridgeGen: bridge.generation,
            id: res.handle,
          });
          bridge.liveHandles.add(taggedHandle);
          return fileIdentity
            ? { kind: "dir", handle: taggedHandle, canonicalName: extracted.segment, fileIdentity }
            : { kind: "dir", handle: taggedHandle, canonicalName: extracted.segment };
        }
        if (res.kind === "file") {
          return { kind: "file", canonicalName: extracted.segment };
        }
        return { kind: "error", code: "BRIDGE_PROTOCOL_ERROR" };
      },

      closeHandle(handle: unknown): void {
        if (!isWorkerBridgeHandle(handle)) {
          return;
        }
        const bridge = activeBridge;
        if (!bridge || bridge.retired || bridge.generation !== handle.__win32BridgeGen) {
          return;
        }
        if (!bridge.liveHandles.delete(handle)) {
          return;
        }
        const remaining = (bridge.handleRefCounts.get(handle.id) ?? 1) - 1;
        if (remaining <= 0) {
          bridge.handleRefCounts.delete(handle.id);
          bridge.handlePaths.delete(handle.id);
        } else {
          bridge.handleRefCounts.set(handle.id, remaining);
        }
        callBridge(bridge, { op: "close", handle: handle.id });
      },

      isHandleAlive(handle: unknown): boolean {
        if (!isWorkerBridgeHandle(handle)) {
          return false;
        }
        const bridge = activeBridge;
        if (!bridge || bridge.retired || bridge.generation !== handle.__win32BridgeGen) {
          return false;
        }
        return bridge.liveHandles.has(handle);
      },

      shutdown(): void {
        detachExitListener();
        retireBridge(activeBridge);
      },
    };
  } catch {
    return undefined;
  }
}

function createNodePowerShellWin32HandleOps(): Win32HandleTraversalOps | undefined {
  const launch = resolveTrustedWindowsPowerShellLaunch(process.env, existsSync);
  if (!launch) {
    return undefined;
  }
  return createSyncWorkerWin32HandleOps({
    executablePath: launch.executablePath,
    args: ["-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command", "-"],
    cwd: launch.cwd,
    script: WIN32_POWERSHELL_BRIDGE_SCRIPT,
    initTimeoutMs: 15_000,
    callTimeoutMs: 5_000,
    retireOnTimeout: true,
  });
}

let cachedDefaultWin32HandleOps: Win32HandleTraversalOps | undefined;
let defaultWin32HandleOpsInitialized = false;
let testDefaultProviderOverride: (() => Win32HandleTraversalOps | undefined) | null = null;

/**
 * Test-only hook to override the production runtime default Win32 handle traversal provider
 * (e.g. on Linux CI to verify `scope.ts`, `blocklist.ts`, and `drift-guard.ts` default wiring).
 * Always restore with `setDefaultWin32HandleOpsProviderForTesting(null)` in a `finally` block.
 */
export function setDefaultWin32HandleOpsProviderForTesting(
  provider: (() => Win32HandleTraversalOps | undefined) | null,
): void {
  testDefaultProviderOverride = provider;
}

/**
 * Returns the runtime default handle-relative Win32 traversal implementation on Windows
 * (Bun FFI `ntdll.dll`/`kernel32.dll`, or a zero-dependency Node.js PowerShell `.NET` P/Invoke
 * bridge when `bun:ffi` is unavailable). Returns `undefined` on non-Windows platforms.
 */
export function getDefaultWin32HandleOps(): Win32HandleTraversalOps | undefined {
  if (testDefaultProviderOverride !== null) {
    return testDefaultProviderOverride();
  }
  if (process.platform !== "win32") {
    return undefined;
  }
  if (!defaultWin32HandleOpsInitialized) {
    defaultWin32HandleOpsInitialized = true;
    const bunBackend = createBunFfiWin32Backend();
    if (bunBackend) {
      cachedDefaultWin32HandleOps = createWin32HandleOpsFromNativeBackend(bunBackend);
    } else {
      cachedDefaultWin32HandleOps = createNodePowerShellWin32HandleOps();
    }
  }
  return cachedDefaultWin32HandleOps;
}
