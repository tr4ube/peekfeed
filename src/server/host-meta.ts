import {
  chmodSync,
  lstatSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  renameSync,
  rmSync,
  unlinkSync,
  writeFileSync,
} from "node:fs";
import { resolve } from "node:path";

export const DEFAULT_HOST_FILE = ".peekfeed/host.json";

export function resolveHostMetadataPath(baseDir: string = process.cwd()): string {
  return resolve(baseDir, DEFAULT_HOST_FILE);
}

export type HostMetadataCleanup = (() => void) & {
  readonly hostMetaPath: string;
};

export interface HostMetadata {
  localUrl: string;
  hostToken: string;
  ingestUrl: string;
  t3IngestUrl: string;
  shareUrl: string;
  startedAt: number;
}

/**
 * Atomically publishes local host connection metadata to `<baseDir>/.peekfeed/host.json`
 * with mode `0600`, refusing symlinked `.peekfeed` directories and cleaning up only if
 * both the inode and `hostToken` still belong to this share.
 */
export function publishHostMetadata(
  metadata: HostMetadata,
  baseDir: string = process.cwd(),
): HostMetadataCleanup {
  const directory = resolve(baseDir, ".peekfeed");
  const hostMetaPath = resolveHostMetadataPath(baseDir);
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
  let publishedIno: number | undefined;
  try {
    const temporaryFile = resolve(temporaryDirectory, "host.json");
    writeFileSync(temporaryFile, `${JSON.stringify(metadata)}\n`, { mode: 0o600 });
    chmodSync(temporaryFile, 0o600);
    publishedIno = lstatSync(temporaryFile).ino;
    renameSync(temporaryFile, hostMetaPath);
  } finally {
    rmSync(temporaryDirectory, { recursive: true, force: true });
  }
  const cleanup = () => {
    let stat;
    try {
      stat = lstatSync(hostMetaPath);
    } catch (err) {
      const code = (err as NodeJS.ErrnoException)?.code;
      if (code === "ENOENT" || code === "ENOTDIR") {
        return;
      }
      throw err;
    }
    if (stat.isSymbolicLink() || !stat.isFile()) {
      return;
    }
    if (publishedIno !== undefined && stat.ino !== publishedIno) {
      return;
    }

    let raw: string;
    try {
      raw = readFileSync(hostMetaPath, "utf8");
    } catch (err) {
      const code = (err as NodeJS.ErrnoException)?.code;
      if (code === "ENOENT" || code === "ENOTDIR") {
        return;
      }
      throw err;
    }

    let current: { hostToken?: unknown } | null;
    try {
      current = JSON.parse(raw) as { hostToken?: unknown } | null;
    } catch {
      // Unparseable content cannot carry our verified hostToken (e.g. replaced in place).
      return;
    }
    if (current?.hostToken !== metadata.hostToken) {
      return;
    }

    try {
      unlinkSync(hostMetaPath);
    } catch (err) {
      const code = (err as NodeJS.ErrnoException)?.code;
      if (code === "ENOENT" || code === "ENOTDIR" || code === "EISDIR") {
        return;
      }
      throw err;
    }
  };
  return Object.assign(cleanup, { hostMetaPath });
}
