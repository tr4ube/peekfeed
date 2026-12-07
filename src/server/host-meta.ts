import {
  chmodSync,
  lstatSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  renameSync,
  rmSync,
  writeFileSync,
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

/**
 * Atomically publishes local host connection metadata to `<baseDir>/.peekfeed/host.json`
 * with mode `0600`, refusing symlinked `.peekfeed` directories and cleaning up only if
 * both the inode and `hostToken` still belong to this share.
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
    if (typeof process.getuid === "function") {
      if (existingDir.uid !== process.getuid()) {
        throw new Error(`Refusing to write host metadata into directory not owned by current user: ${directory}`);
      }
      if ((existingDir.mode & 0o022) !== 0) {
        chmodSync(directory, 0o700);
      }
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
  return () => {
    try {
      const stat = lstatSync(hostMetaPath);
      if (publishedIno !== undefined && stat.ino !== publishedIno) {
        return;
      }
      const current = JSON.parse(readFileSync(hostMetaPath, "utf8"));
      if (current?.hostToken === metadata.hostToken) rmSync(hostMetaPath, { force: true });
    } catch {
      // A removed, replaced, or unreadable file is no longer managed by this share.
    }
  };
}
