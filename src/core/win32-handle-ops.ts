import { createRequire } from "node:module";
import type {
  Win32HandleStepResult,
  Win32HandleTraversalOps,
  Win32RootOpenResult,
} from "./scope.ts";

export const WIN32_CONSTANTS = {
  OBJ_CASE_INSENSITIVE: 0x00000040,
  FILE_READ_ATTRIBUTES: 0x00000080,
  SYNCHRONIZE: 0x00100000,
  FILE_SHARE_READ: 0x00000001,
  FILE_SHARE_WRITE: 0x00000002,
  FILE_SHARE_DELETE: 0x00000004,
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

const DESIRED_ACCESS =
  WIN32_CONSTANTS.FILE_READ_ATTRIBUTES | WIN32_CONSTANTS.SYNCHRONIZE;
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

function normalizeNtAbsoluteReparseTarget(rawSubstitute: string): string | null {
  if (!rawSubstitute || rawSubstitute.includes("\0")) {
    return null;
  }
  // Standard NT local drive target: `\??\C:\path` or `\??\C:`
  const ntDrive = /^\\\?\?\\([A-Za-z]:)(?:\\(.*))?$/s.exec(rawSubstitute);
  if (ntDrive) {
    const drive = ntDrive[1]!.toUpperCase();
    const rest = ntDrive[2] ?? "";
    return `${drive}\\${rest}`;
  }
  // Standard NT UNC target: `\??\UNC\server\share...` -> `\\?\UNC\server\share...`
  const ntUnc = /^\\\?\?\\UNC\\(.*)$/is.exec(rawSubstitute);
  if (ntUnc) {
    return `\\\\?\\UNC\\${ntUnc[1]!}`;
  }
  // Already Win32 local drive or extended/device/UNC path starting with `\`.
  if (/^[A-Za-z]:[\\/]/.test(rawSubstitute) || rawSubstitute.startsWith("\\")) {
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
    if (!substitute || substitute.includes("\0")) {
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
      return { kind: "reparse", target: substitute };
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
    !name.includes(":")
  );
}

function normalizeDosFinalPath(finalPath: string): string | null {
  if (!finalPath || finalPath.includes("\0")) {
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

export function extractCanonicalSegmentFromFinalPath(finalPath: string): string | null {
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
  return isValidCanonicalSegment(segment) ? segment : null;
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
    !segment.includes(":")
  );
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
      const ntRootPath = `\\??\\${match[1]!.toUpperCase()}:\\`;
      const encodedName = encodeUnicodeString(ntRootPath, backend.addressOf, pointerSize);
      if (!encodedName) {
        return { kind: "error", code: "ENAMETOOLONG" };
      }
      const objectAttributesBuf = encodeObjectAttributes(
        0n,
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
        WIN32_CONSTANTS.FILE_SHARE_ALL,
        ROOT_OPEN_OPTIONS,
        encodedName,
      );
      if (!isNtSuccess(status)) {
        return mapWin32NtStatusToRootResult(status);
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
          return { kind: "error", code: "REPARSE_ROOT" };
        }
        if ((attrs & WIN32_CONSTANTS.FILE_ATTRIBUTE_DIRECTORY) === 0) {
          return { kind: "error", code: "ENOTDIR" };
        }
        const finalPath = queryFinalPathFromBackend(backend, handle);
        if (!finalPath) {
          return { kind: "error", code: "GET_FINAL_PATH_FAILED" };
        }
        const canonicalPath = extractCanonicalDriveRootFromFinalPath(finalPath);
        if (!canonicalPath) {
          return { kind: "error", code: "NON_LOCAL_ROOT" };
        }
        transferred = true;
        return { kind: "dir", handle, canonicalPath };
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

    stepComponent(dirHandle: unknown, segment: string): Win32HandleStepResult {
      const parentHandle = parseCallerHandle(dirHandle);
      if (parentHandle === null) {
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
        WIN32_CONSTANTS.FILE_SHARE_ALL,
        STEP_OPEN_OPTIONS,
        encodedName,
      );
      if (!isNtSuccess(status)) {
        return mapWin32NtStatusToStepResult(status);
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
        const canonicalName = extractCanonicalSegmentFromFinalPath(finalPath);
        if (!canonicalName) {
          return { kind: "error", code: "INVALID_CANONICAL_NAME" };
        }

        if ((attrs & WIN32_CONSTANTS.FILE_ATTRIBUTE_DIRECTORY) !== 0) {
          transferred = true;
          return { kind: "dir", handle, canonicalName };
        }
        return { kind: "file", canonicalName };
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
      backend.closeHandle(nativeHandle);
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

    return {
      pointerSize,
      addressOf: (buffer: Uint8Array): bigint => BigInt(ffi.ptr(buffer)),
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

const POWERSHELL_BRIDGE_SCRIPT = [
  "$ErrorActionPreference = 'Stop'",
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
  "  [DllImport(\"kernel32.dll\", SetLastError=true)] public static extern bool GetFileInformationByHandle(IntPtr handle, out BY_HANDLE_FILE_INFORMATION info);",
  "  [DllImport(\"kernel32.dll\", SetLastError=true)] public static extern bool DeviceIoControl(IntPtr handle, uint code, IntPtr inBuf, uint inSize, byte[] outBuf, uint outSize, out uint returned, IntPtr overlapped);",
  "  [DllImport(\"kernel32.dll\", CharSet=CharSet.Unicode, SetLastError=true)] public static extern uint GetFinalPathNameByHandleW(IntPtr handle, StringBuilder buf, uint cch, uint flags);",
  "  private static readonly Dictionary<long, IntPtr> Handles = new Dictionary<long, IntPtr>();",
  "  private static long NextId = 1;",
  "  private static bool IsInvalidHandle(IntPtr h) { return h == IntPtr.Zero || h == new IntPtr(-1); }",
  "  private static string QueryFinalPath(IntPtr h) {",
  "    int cch = 512;",
  "    for (int i = 0; i < 2; i++) {",
  "      var sb = new StringBuilder(cch);",
  "      uint n = GetFinalPathNameByHandleW(h, sb, (uint)cch, 0);",
  "      if (n == 0) return null;",
  "      if (n < (uint)cch) return sb.ToString();",
  "      if (n >= 32768) return null;",
  "      cch = (int)n + 1;",
  "    }",
  "    return null;",
  "  }",
  "  private static uint OpenRelative(IntPtr root, string name, uint options, out IntPtr h) {",
  "    h = IntPtr.Zero;",
  "    byte[] bytes = Encoding.Unicode.GetBytes(name);",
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
  "      return NtOpenFile(out h, 0x00100080u, ref oa, out iosb, 0x7u, options);",
  "    } finally {",
  "      if (usPtr != IntPtr.Zero) Marshal.FreeHGlobal(usPtr);",
  "      Marshal.FreeHGlobal(namePtr);",
  "    }",
  "  }",
  "  public static Hashtable OpenRoot(string ntPath) {",
  "    IntPtr h;",
  "    uint st = OpenRelative(IntPtr.Zero, ntPath, 0x00204021u, out h);",
  "    if ((int)st < 0) return new Hashtable { {\"ok\", false}, {\"status\", st} };",
  "    if (IsInvalidHandle(h)) return new Hashtable { {\"ok\", false}, {\"code\", \"INVALID_HANDLE\"} };",
  "    bool keep = false;",
  "    try {",
  "      BY_HANDLE_FILE_INFORMATION info;",
  "      if (!GetFileInformationByHandle(h, out info)) return new Hashtable { {\"ok\", false}, {\"code\", \"GET_FILE_INFO_FAILED\"} };",
  "      if ((info.FileAttributes & 0x400u) != 0) return new Hashtable { {\"ok\", false}, {\"code\", \"REPARSE_ROOT\"} };",
  "      if ((info.FileAttributes & 0x10u) == 0) return new Hashtable { {\"ok\", false}, {\"code\", \"ENOTDIR\"} };",
  "      string fp = QueryFinalPath(h);",
  "      if (fp == null) return new Hashtable { {\"ok\", false}, {\"code\", \"GET_FINAL_PATH_FAILED\"} };",
  "      long id = NextId++;",
  "      Handles[id] = h;",
  "      keep = true;",
  "      return new Hashtable { {\"ok\", true}, {\"kind\", \"dir\"}, {\"handle\", id}, {\"finalPath\", fp} };",
  "    } finally { if (!keep && !IsInvalidHandle(h)) NtClose(h); }",
  "  }",
  "  public static Hashtable Step(long parentId, string seg) {",
  "    IntPtr parent;",
  "    if (!Handles.TryGetValue(parentId, out parent)) return new Hashtable { {\"ok\", false}, {\"code\", \"INVALID_HANDLE\"} };",
  "    IntPtr h;",
  "    uint st = OpenRelative(parent, seg, 0x00204020u, out h);",
  "    if ((int)st < 0) return new Hashtable { {\"ok\", false}, {\"status\", st} };",
  "    if (IsInvalidHandle(h)) return new Hashtable { {\"ok\", false}, {\"code\", \"INVALID_HANDLE\"} };",
  "    bool keep = false;",
  "    try {",
  "      BY_HANDLE_FILE_INFORMATION info;",
  "      if (!GetFileInformationByHandle(h, out info)) return new Hashtable { {\"ok\", false}, {\"code\", \"GET_FILE_INFO_FAILED\"} };",
  "      if ((info.FileAttributes & 0x400u) != 0) {",
  "        byte[] buf = new byte[16384];",
  "        uint ret = 0;",
  "        if (!DeviceIoControl(h, 0x000900A8u, IntPtr.Zero, 0, buf, (uint)buf.Length, out ret, IntPtr.Zero))",
  "          return new Hashtable { {\"ok\", false}, {\"code\", \"GET_REPARSE_POINT_FAILED\"} };",
  "        return new Hashtable { {\"ok\", true}, {\"kind\", \"reparse\"}, {\"reparseBase64\", Convert.ToBase64String(buf, 0, (int)ret)} };",
  "      }",
  "      string fp = QueryFinalPath(h);",
  "      if (fp == null) return new Hashtable { {\"ok\", false}, {\"code\", \"GET_FINAL_PATH_FAILED\"} };",
  "      if ((info.FileAttributes & 0x10u) != 0) {",
  "        long id = NextId++;",
  "        Handles[id] = h;",
  "        keep = true;",
  "        return new Hashtable { {\"ok\", true}, {\"kind\", \"dir\"}, {\"handle\", id}, {\"finalPath\", fp} };",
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
  "[Console]::Out.WriteLine('{\"ready\":true}')",
  "[Console]::Out.Flush()",
  "try {",
  "  while (($line = [Console]::In.ReadLine()) -ne $null) {",
  "    if ($line.Length -eq 0) { continue }",
  "    try {",
  "      $req = ConvertFrom-Json -InputObject $line",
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
  "    [Console]::Out.WriteLine((ConvertTo-Json -InputObject $res -Compress))",
  "    [Console]::Out.Flush()",
  "  }",
  "} finally { [PeekfeedWin32HandleBridge]::CloseAll() }",
].join("\n");

const NODE_PS_WORKER_SOURCE = `
const { parentPort, workerData } = require("node:worker_threads");
const { spawn } = require("node:child_process");
const ctrl = new Int32Array(workerData.ctrlBuf);
const dataBuf = new Uint8Array(workerData.dataBuf);
const script = workerData.script;

let child = null;
let ready = false;
let dead = false;
let lineBuf = "";
const pending = [];

function writeResponse(obj) {
  const encoded = Buffer.from(JSON.stringify(obj), "utf8");
  if (encoded.byteLength > dataBuf.byteLength) {
    const fallback = Buffer.from(JSON.stringify({ ok: false, code: "RESPONSE_TOO_LARGE" }), "utf8");
    dataBuf.set(fallback, 0);
    Atomics.store(ctrl, 1, fallback.byteLength);
  } else {
    dataBuf.set(encoded, 0);
    Atomics.store(ctrl, 1, encoded.byteLength);
  }
  Atomics.store(ctrl, 0, 1);
  Atomics.notify(ctrl, 0, 1);
}

function failPending(code) {
  dead = true;
  while (pending.length > 0) {
    pending.shift();
    writeResponse({ ok: false, code });
  }
}

function startShell(executables, idx) {
  if (idx >= executables.length) {
    failPending("POWERSHELL_UNAVAILABLE");
    return;
  }
  const exe = executables[idx];
  const proc = spawn(exe, ["-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command", "-"], {
    stdio: ["pipe", "pipe", "ignore"],
    windowsHide: true,
  });
  let started = false;
  proc.once("error", () => {
    if (!started) {
      startShell(executables, idx + 1);
    } else {
      failPending("BRIDGE_EXITED");
    }
  });
  proc.once("exit", () => {
    if (proc === child) {
      failPending("BRIDGE_EXITED");
    }
  });
  proc.stdout.setEncoding("utf8");
  proc.stdout.on("data", (chunk) => {
    lineBuf += chunk;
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
        child = proc;
        for (const msg of pending) {
          child.stdin.write(msg + "\\n");
        }
        continue;
      }
      if (pending.length > 0) {
        pending.shift();
        writeResponse(parsed);
      }
    }
  });
  proc.stdin.write(script + "\\n");
}

startShell(["powershell.exe", "pwsh.exe"], 0);

parentPort.on("message", (msg) => {
  if (dead) {
    writeResponse({ ok: false, code: "BRIDGE_DEAD" });
    return;
  }
  const line = JSON.stringify(msg);
  pending.push(line);
  if (ready && child && child.stdin.writable) {
    child.stdin.write(line + "\\n");
  }
});
`;

interface PowerShellBridgeResponse {
  ok?: boolean;
  kind?: string;
  handle?: number;
  finalPath?: string;
  reparseBase64?: string;
  status?: number;
  code?: string;
}

function createNodePowerShellWin32HandleOps(): Win32HandleTraversalOps | undefined {
  if (typeof SharedArrayBuffer === "undefined" || typeof Atomics === "undefined") {
    return undefined;
  }
  try {
    const req = createRequire(import.meta.url);
    const workerThreads = req("node:worker_threads") as {
      Worker: new (
        code: string,
        options: { eval: boolean; workerData: unknown },
      ) => {
        postMessage: (msg: unknown) => void;
        unref: () => void;
        terminate: () => Promise<number>;
      };
    };
    const ctrlBuf = new SharedArrayBuffer(8);
    const ctrl = new Int32Array(ctrlBuf);
    const dataBuf = new SharedArrayBuffer(65536);
    const dataView = new Uint8Array(dataBuf);
    const worker = new workerThreads.Worker(NODE_PS_WORKER_SOURCE, {
      eval: true,
      workerData: {
        ctrlBuf,
        dataBuf,
        script: POWERSHELL_BRIDGE_SCRIPT,
      },
    });
    worker.unref();
    process.once("exit", () => {
      void worker.terminate();
    });

    let initialized = false;
    const callBridge = (payload: Record<string, unknown>): PowerShellBridgeResponse | null => {
      Atomics.store(ctrl, 0, 0);
      Atomics.store(ctrl, 1, 0);
      worker.postMessage(payload);
      const timeoutMs = initialized ? 5_000 : 15_000;
      const waitRes = Atomics.wait(ctrl, 0, 0, timeoutMs);
      if (waitRes === "timed-out") {
        return null;
      }
      initialized = true;
      const len = Atomics.load(ctrl, 1);
      if (len <= 0 || len > dataView.byteLength) {
        return null;
      }
      const copy = new Uint8Array(len);
      copy.set(dataView.subarray(0, len));
      try {
        return JSON.parse(Buffer.from(copy).toString("utf8")) as PowerShellBridgeResponse;
      } catch {
        return null;
      }
    };

    return {
      openRootDir(driveRoot: string): Win32RootOpenResult {
        const match = /^([A-Za-z]):[\\/]$/.exec(driveRoot);
        if (!match) {
          return { kind: "error", code: "INVALID_DRIVE_ROOT" };
        }
        const ntPath = `\\??\\${match[1]!.toUpperCase()}:\\`;
        const res = callBridge({ op: "openRoot", ntPath });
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
          typeof res.finalPath !== "string"
        ) {
          return { kind: "error", code: "BRIDGE_PROTOCOL_ERROR" };
        }
        const canonicalPath = extractCanonicalDriveRootFromFinalPath(res.finalPath);
        if (!canonicalPath) {
          callBridge({ op: "close", handle: res.handle });
          return { kind: "error", code: "NON_LOCAL_ROOT" };
        }
        return { kind: "dir", handle: res.handle, canonicalPath };
      },

      stepComponent(dirHandle: unknown, segment: string): Win32HandleStepResult {
        if (typeof dirHandle !== "number" || !Number.isSafeInteger(dirHandle) || dirHandle <= 0) {
          return { kind: "error", code: "INVALID_HANDLE" };
        }
        if (!validateStepSegmentInput(segment)) {
          return { kind: "error", code: "EINVAL" };
        }
        const res = callBridge({ op: "step", handle: dirHandle, segment });
        if (!res) {
          return { kind: "error", code: "BRIDGE_TIMEOUT" };
        }
        if (!res.ok) {
          if (typeof res.status === "number") {
            return mapWin32NtStatusToStepResult(res.status);
          }
          return { kind: "error", code: res.code ?? "BRIDGE_ERROR" };
        }
        if (res.kind === "reparse" && typeof res.reparseBase64 === "string") {
          const raw = Buffer.from(res.reparseBase64, "base64");
          return parseWin32ReparseDataBuffer(raw, raw.byteLength);
        }
        if (typeof res.finalPath !== "string") {
          return { kind: "error", code: "BRIDGE_PROTOCOL_ERROR" };
        }
        const canonicalName = extractCanonicalSegmentFromFinalPath(res.finalPath);
        if (!canonicalName) {
          if (res.kind === "dir" && typeof res.handle === "number") {
            callBridge({ op: "close", handle: res.handle });
          }
          return { kind: "error", code: "INVALID_CANONICAL_NAME" };
        }
        if (res.kind === "dir" && typeof res.handle === "number") {
          return { kind: "dir", handle: res.handle, canonicalName };
        }
        if (res.kind === "file") {
          return { kind: "file", canonicalName };
        }
        return { kind: "error", code: "BRIDGE_PROTOCOL_ERROR" };
      },

      closeHandle(handle: unknown): void {
        if (typeof handle !== "number" || !Number.isSafeInteger(handle) || handle <= 0) {
          return;
        }
        callBridge({ op: "close", handle });
      },
    };
  } catch {
    return undefined;
  }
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
