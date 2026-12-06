import { timingSafeEqual } from "node:crypto";
import {
  chmodSync,
  closeSync,
  constants,
  fstatSync,
  lstatSync,
  mkdirSync,
  mkdtempSync,
  openSync,
  readFileSync,
  renameSync,
  rmSync,
  unlinkSync,
  writeSync,
} from "node:fs";
import { resolve } from "node:path";

export const DEFAULT_HOST_FILE = ".peekfeed/host.json";

export interface HostMetadata {
  localUrl: string;
  hostToken: string;
  ingestUrl: string;
  t3IngestUrl: string;
  shareUrl: string;
  startedAt: number;
}

function tokensMatch(actual: unknown, expected: string): boolean {
  if (typeof actual !== "string") {
    return false;
  }
  const a = Buffer.from(actual, "utf8");
  const b = Buffer.from(expected, "utf8");
  return a.length === b.length && timingSafeEqual(a, b);
}

/**
 * Atomically publishes local host connection metadata to `<baseDir>/.peekfeed/host.json`
 * with mode `0600`, refusing symlinked `.peekfeed` directories and cleaning up only if
 * device, inode, regular-file status, and `hostToken` still belong to this share.
 */
export function publishHostMetadata(
  metadata: HostMetadata,
  baseDir: string = process.cwd(),
): () => void {
  const directory = resolve(baseDir, ".peekfeed");
  const hostMetaPath = resolve(baseDir, DEFAULT_HOST_FILE);
  try {
    const existingDir = lstatSync(directory);
    if (existingDir.isSymbolicLink() || !existingDir.isDirectory()) {
      throw new Error(`Refusing to write host metadata into non-directory or symlink: ${directory}`);
    }
  } catch (err) {
    if ((err as NodeJS.ErrnoException)?.code !== "ENOENT") {
      throw err;
    }
    mkdirSync(directory, { recursive: true, mode: 0o700 });
  }
  const temporaryDirectory = mkdtempSync(resolve(directory, "host-"));
  let publishedDev: number | undefined;
  let publishedIno: number | undefined;
  try {
    const temporaryFile = resolve(temporaryDirectory, "host.json");
    const payload = Buffer.from(`${JSON.stringify(metadata)}\n`, "utf8");
    const fd = openSync(
      temporaryFile,
      constants.O_WRONLY | constants.O_CREAT | constants.O_EXCL | (constants.O_NOFOLLOW ?? 0),
      0o600,
    );
    try {
      let offset = 0;
      while (offset < payload.length) {
        const written = writeSync(fd, payload, offset, payload.length - offset);
        if (written <= 0) {
          throw new Error("Short write while staging host metadata");
        }
        offset += written;
      }
      chmodSync(temporaryFile, 0o600);
      const st = fstatSync(fd);
      publishedDev = st.dev;
      publishedIno = st.ino;
    } finally {
      closeSync(fd);
    }
    renameSync(temporaryFile, hostMetaPath);
  } finally {
    rmSync(temporaryDirectory, { recursive: true, force: true });
  }
  return () => {
    if (publishedDev === undefined || publishedIno === undefined) {
      return;
    }
    let fd: number | undefined;
    try {
      const dirStat = lstatSync(directory);
      if (dirStat.isSymbolicLink() || !dirStat.isDirectory()) {
        return;
      }
      fd = openSync(
        hostMetaPath,
        constants.O_RDONLY | constants.O_NONBLOCK | (constants.O_NOFOLLOW ?? 0),
      );
      const fdStat = fstatSync(fd);
      if (!fdStat.isFile() || fdStat.dev !== publishedDev || fdStat.ino !== publishedIno) {
        return;
      }
      const current = JSON.parse(readFileSync(fd, "utf8")) as { hostToken?: unknown } | null;
      if (!current || !tokensMatch(current.hostToken, metadata.hostToken)) {
        return;
      }
      const pathStat = lstatSync(hostMetaPath);
      if (
        pathStat.isSymbolicLink() ||
        !pathStat.isFile() ||
        pathStat.dev !== publishedDev ||
        pathStat.ino !== publishedIno
      ) {
        return;
      }
      unlinkSync(hostMetaPath);
    } catch {
      // A removed, replaced, symlinked, or unreadable file is no longer managed by this share.
    } finally {
      if (fd !== undefined) {
        try {
          closeSync(fd);
        } catch {
          // Ignore close errors.
        }
      }
    }
  };
}
