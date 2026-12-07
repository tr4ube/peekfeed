import { createHash, randomBytes } from "node:crypto";
import {
  closeSync,
  constants,
  fchmodSync,
  fstatSync,
  linkSync,
  lstatSync,
  mkdirSync,
  openSync,
  readFileSync,
  realpathSync,
  unlinkSync,
  writeFileSync,
  type Stats,
} from "node:fs";
import { dirname, isAbsolute, join, resolve } from "node:path";

export interface LauncherControlRecord {
  pid: number;
  port: number;
  localUrl: string;
  controlSecret: string;
  workspaceDir: string;
  startedAt: number;
}

function isProcessAlive(pid: number): boolean {
  if (!Number.isInteger(pid) || pid <= 0) return false;
  try {
    process.kill(pid, 0);
    return true;
  } catch (err) {
    return (err as NodeJS.ErrnoException)?.code === "EPERM";
  }
}

function currentUid(): number | undefined {
  return typeof process.getuid === "function" ? process.getuid() : undefined;
}

function assertNoSymlinkAncestors(dirPath: string, lstatFn: typeof lstatSync = lstatSync): void {
  let current = resolve(dirPath);
  while (true) {
    let st: Stats | undefined;
    try {
      st = lstatFn(current);
    } catch (err) {
      const code = (err as NodeJS.ErrnoException)?.code;
      if (code === "ENOENT") {
        // Non-existent intermediate directory; keep walking upward to inspect existing ancestors.
      } else if (code === "ENOTDIR") {
        throw new Error(`Refusing non-directory control ancestor: ${current}`);
      } else {
        throw err;
      }
    }
    if (st && (st.isSymbolicLink() || !st.isDirectory())) {
      throw new Error(`Refusing symlinked or non-directory control ancestor: ${current}`);
    }
    const parent = dirname(current);
    if (parent === current) break;
    current = parent;
  }
}

export interface PrivateDirFsOps {
  lstatSync?: typeof lstatSync;
  mkdirSync?: typeof mkdirSync;
  openSync?: typeof openSync;
  fstatSync?: typeof fstatSync;
  fchmodSync?: typeof fchmodSync;
  closeSync?: typeof closeSync;
}

export function ensurePrivateDirNoSymlink(dirPath: string, ops?: PrivateDirFsOps): Stats {
  const fsLstat = ops?.lstatSync ?? lstatSync;
  const fsMkdir = ops?.mkdirSync ?? mkdirSync;
  const fsOpen = ops?.openSync ?? openSync;
  const fsFstat = ops?.fstatSync ?? fstatSync;
  const fsFchmod = ops?.fchmodSync ?? fchmodSync;
  const fsClose = ops?.closeSync ?? closeSync;

  const abs = resolve(dirPath);
  assertNoSymlinkAncestors(abs, fsLstat);
  const parent = dirname(abs);
  if (parent !== abs) {
    let parentStat: Stats | undefined;
    try {
      parentStat = fsLstat(parent);
    } catch (err) {
      if ((err as NodeJS.ErrnoException)?.code !== "ENOENT") throw err;
    }
    if (!parentStat) {
      ensurePrivateDirNoSymlink(parent, ops);
    } else if (parentStat.isSymbolicLink() || !parentStat.isDirectory()) {
      throw new Error(`Refusing symlinked or non-directory control parent: ${parent}`);
    }
  }

  let stat: Stats | undefined;
  try {
    stat = fsLstat(abs);
  } catch (err) {
    if ((err as NodeJS.ErrnoException)?.code !== "ENOENT") throw err;
  }
  if (!stat) {
    try {
      fsMkdir(abs, { mode: 0o700 });
    } catch (err) {
      if ((err as NodeJS.ErrnoException)?.code !== "EEXIST") throw err;
    }
    stat = fsLstat(abs);
  }
  if (stat.isSymbolicLink() || !stat.isDirectory()) {
    throw new Error(`Control directory must be a non-symlink directory: ${abs}`);
  }
  const uid = currentUid();
  if (uid !== undefined && stat.uid !== uid) {
    throw new Error(`Control directory owner mismatch: ${abs}`);
  }

  if (process.platform === "win32") {
    // Windows does not support POSIX O_DIRECTORY/O_NOFOLLOW directory fds or fchmodSync.
    return stat;
  }

  const openFlags =
    constants.O_RDONLY |
    (constants.O_NONBLOCK ?? 0) |
    (constants.O_DIRECTORY ?? 0) |
    (constants.O_NOFOLLOW ?? 0);
  let fd: number;
  try {
    fd = fsOpen(abs, openFlags);
  } catch (err) {
    const code = (err as NodeJS.ErrnoException)?.code;
    if (code === "ELOOP" || code === "ENOTDIR" || code === "EMLINK") {
      throw new Error(`Control directory must be a non-symlink directory: ${abs}`);
    }
    throw err;
  }

  try {
    let fdStat = fsFstat(fd);
    if (!fdStat.isDirectory()) {
      throw new Error(`Control directory must be a non-symlink directory: ${abs}`);
    }
    if (uid !== undefined && fdStat.uid !== uid) {
      throw new Error(`Control directory owner mismatch: ${abs}`);
    }
    if (fdStat.dev !== stat.dev || fdStat.ino !== stat.ino) {
      throw new Error(`Control directory changed during verification: ${abs}`);
    }
    if ((fdStat.mode & 0o777) !== 0o700) {
      fsFchmod(fd, 0o700);
      fdStat = fsFstat(fd);
      if (!fdStat.isDirectory() || (fdStat.mode & 0o777) !== 0o700) {
        throw new Error(`Control directory requires mode 0700: ${abs}`);
      }
    }
    assertNoSymlinkAncestors(abs, fsLstat);
    const postStat = fsLstat(abs);
    if (
      postStat.isSymbolicLink() ||
      !postStat.isDirectory() ||
      postStat.dev !== fdStat.dev ||
      postStat.ino !== fdStat.ino ||
      (postStat.mode & 0o777) !== 0o700
    ) {
      throw new Error(`Control directory changed during verification: ${abs}`);
    }
    return fdStat;
  } finally {
    fsClose(fd);
  }
}

function isValidRecord(value: unknown): value is LauncherControlRecord {
  if (!value || typeof value !== "object" || Array.isArray(value)) return false;
  const r = value as Partial<LauncherControlRecord>;
  return (
    typeof r.pid === "number" &&
    Number.isInteger(r.pid) &&
    r.pid > 0 &&
    typeof r.port === "number" &&
    Number.isInteger(r.port) &&
    r.port > 0 &&
    r.port <= 65535 &&
    typeof r.localUrl === "string" &&
    r.localUrl === `http://127.0.0.1:${r.port}` &&
    typeof r.controlSecret === "string" &&
    r.controlSecret.length >= 32 &&
    typeof r.workspaceDir === "string" &&
    r.workspaceDir.length > 0 &&
    typeof r.startedAt === "number" &&
    Number.isFinite(r.startedAt)
  );
}

/**
 * Resolves the default `0600` daemon control file path:
 * `$XDG_RUNTIME_DIR/peekfeed/launcher-<wsHash>.json`,
 * falling back to `<workspaceDir>/.peekfeed/launcher.json` when `$XDG_RUNTIME_DIR` is unset.
 */
export function defaultLauncherControlFilePath(workspaceDir: string): string {
  const canonicalWs = (() => {
    try {
      return realpathSync.native(resolve(workspaceDir));
    } catch {
      return resolve(workspaceDir);
    }
  })();
  const xdgRuntime = process.env.XDG_RUNTIME_DIR;
  if (xdgRuntime && isAbsolute(xdgRuntime)) {
    const hash = createHash("sha256").update(canonicalWs).digest("hex").slice(0, 12);
    return join(xdgRuntime, "peekfeed", `launcher-${hash}.json`);
  }
  return join(canonicalWs, ".peekfeed", "launcher.json");
}

function inspectExistingFile(filePath: string): { stat: Stats; record?: LauncherControlRecord } | undefined {
  let pathStat: Stats;
  try {
    pathStat = lstatSync(filePath);
  } catch (err) {
    if ((err as NodeJS.ErrnoException)?.code === "ENOENT") return undefined;
    throw err;
  }
  if (pathStat.isSymbolicLink() || !pathStat.isFile()) {
    throw new Error(`Refusing symlink or non-regular control file: ${filePath}`);
  }
  const uid = currentUid();
  if (uid !== undefined && pathStat.uid !== uid) {
    throw new Error(`Control file owner mismatch: ${filePath}`);
  }
  let fd: number | undefined;
  try {
    fd = openSync(filePath, constants.O_RDONLY | constants.O_NONBLOCK | (constants.O_NOFOLLOW ?? 0));
    const fdStat = fstatSync(fd);
    if (!fdStat.isFile() || fdStat.dev !== pathStat.dev || fdStat.ino !== pathStat.ino) {
      throw new Error("Control file changed during inspection");
    }
    if (uid !== undefined && fdStat.uid !== uid) {
      throw new Error("Control file owner mismatch");
    }
    if ((fdStat.mode & 0o777) !== 0o600) {
      return { stat: fdStat };
    }
    const raw = readFileSync(fd, "utf8");
    const parsed: unknown = JSON.parse(raw);
    return { stat: fdStat, record: isValidRecord(parsed) ? parsed : undefined };
  } catch {
    return { stat: pathStat };
  } finally {
    if (fd !== undefined) {
      try {
        closeSync(fd);
      } catch {
        // ignore
      }
    }
  }
}

/**
 * Safely reads and validates a live daemon control file (`0600`, non-symlink, same uid, alive PID).
 * Returns `undefined` when missing, malformed, or owned by a dead process.
 */
export function readLauncherControlFile(filePath: string): LauncherControlRecord | undefined {
  try {
    const absPath = resolve(filePath);
    const dir = dirname(absPath);
    assertNoSymlinkAncestors(dir);
    const dirStat = lstatSync(dir);
    if (dirStat.isSymbolicLink() || !dirStat.isDirectory()) return undefined;
    const uid = currentUid();
    if (uid !== undefined && dirStat.uid !== uid) return undefined;
    if ((dirStat.mode & 0o777) !== 0o700) return undefined;

    const inspected = inspectExistingFile(absPath);
    if (!inspected?.record) return undefined;
    if (!isProcessAlive(inspected.record.pid)) return undefined;
    return inspected.record;
  } catch {
    return undefined;
  }
}

function acquirePerInodeReclaimLock(dir: string, deadDev: number, deadIno: number): () => void {
  const lockPath = join(dir, `.reclaim-${deadDev}-${deadIno}.lock`);
  const lockStage = join(dir, `.reclaim-stage-${process.pid}-${randomBytes(8).toString("hex")}.tmp`);
  const createFlags =
    constants.O_WRONLY |
    constants.O_CREAT |
    constants.O_EXCL |
    (constants.O_NOFOLLOW ?? 0);

  // Stage a fully written 0600 lock file first so lockPath is never observed empty.
  const fd = openSync(lockStage, createFlags, 0o600);
  let lockDev = 0;
  let lockIno = 0;
  try {
    writeFileSync(fd, `${process.pid}\n`, "utf8");
    fchmodSync(fd, 0o600);
    const st = fstatSync(fd);
    if (!st.isFile() || (st.mode & 0o777) !== 0o600) {
      throw new Error("Failed to enforce 0600 permissions on reclaim lock file");
    }
    lockDev = st.dev;
    lockIno = st.ino;
  } catch (err) {
    try {
      unlinkSync(lockStage);
    } catch {
      // ignore
    }
    throw err;
  } finally {
    closeSync(fd);
  }

  try {
    // Atomic no-replace publication keyed by the exact dead control-file inode (dev, ino):
    // at most ONE reclaimer can ever win `.reclaim-${deadDev}-${deadIno}.lock`.
    // A concurrent reclaimer gets EEXIST and fails closed without ever unlinking the winner's lock (M11).
    linkSync(lockStage, lockPath);
  } catch (err) {
    if ((err as NodeJS.ErrnoException)?.code === "EEXIST") {
      throw new Error(`Another peekfeed launcher is currently reclaiming stale control file ${lockPath}`);
    }
    throw err;
  } finally {
    try {
      unlinkSync(lockStage);
    } catch {
      // ignore
    }
  }

  return () => {
    try {
      assertNoSymlinkAncestors(dir);
      const st = lstatSync(lockPath);
      if (st.isFile() && !st.isSymbolicLink() && st.dev === lockDev && st.ino === lockIno) {
        unlinkSync(lockPath);
      }
    } catch {
      // ignore
    }
  };
}

/**
 * Atomically publishes a fully written `0600` daemon control file using a private staging file +
 * atomic no-replace `linkSync` (never exposing an empty file or admitting two racing launchers).
 * Stale dead-PID reclamation uses a per-dead-inode atomic lock so two reclaimers can never
 * unlink each other's lock or both enter control-record replacement (M11).
 */
export function writeLauncherControlFile(
  filePath: string,
  record: LauncherControlRecord,
): () => void {
  if (!isValidRecord(record)) {
    throw new Error("Invalid launcher control record");
  }
  const absPath = resolve(filePath);
  const dir = dirname(absPath);
  ensurePrivateDirNoSymlink(dir);

  // 1. Write the COMPLETE JSON payload into a private 0600 staging file first.
  const stagingPath = join(dir, `.launcher-${process.pid}-${randomBytes(8).toString("hex")}.tmp`);
  const createFlags =
    constants.O_WRONLY |
    constants.O_CREAT |
    constants.O_EXCL |
    (constants.O_NOFOLLOW ?? 0);
  const fd = openSync(stagingPath, createFlags, 0o600);
  let writtenDev = 0;
  let writtenIno = 0;
  try {
    const st = fstatSync(fd);
    if (!st.isFile()) {
      throw new Error("Control staging file is not a regular file");
    }
    writeFileSync(fd, `${JSON.stringify(record)}\n`, "utf8");
    fchmodSync(fd, 0o600);
    const verified = fstatSync(fd);
    if ((verified.mode & 0o777) !== 0o600) {
      throw new Error("Failed to enforce 0600 permissions on control file");
    }
    writtenDev = verified.dev;
    writtenIno = verified.ino;
  } catch (err) {
    try {
      unlinkSync(stagingPath);
    } catch {
      // ignore
    }
    throw err;
  } finally {
    closeSync(fd);
  }

  // 2. Atomically publish with no-replace `linkSync`; serialize stale-record reclamation per dead inode.
  try {
    try {
      linkSync(stagingPath, absPath);
    } catch (err) {
      if ((err as NodeJS.ErrnoException)?.code !== "EEXIST") {
        throw err;
      }
      const existing = inspectExistingFile(absPath);
      if (!existing) {
        // Vanished between EEXIST and inspect; attempt one clean atomic link.
        linkSync(stagingPath, absPath);
      } else {
        if (existing.record && isProcessAlive(existing.record.pid) && existing.record.pid !== process.pid) {
          throw new Error(`Another peekfeed launcher (pid ${existing.record.pid}) already owns ${absPath}`);
        }
        const releaseLock = acquirePerInodeReclaimLock(dir, existing.stat.dev, existing.stat.ino);
        try {
          // Re-verify absPath still points to the exact dead inode we locked before unlinking.
          const current = inspectExistingFile(absPath);
          if (current) {
            if (current.stat.dev !== existing.stat.dev || current.stat.ino !== existing.stat.ino) {
              throw new Error(`Control file changed during reclamation: ${absPath}`);
            }
            if (current.record && isProcessAlive(current.record.pid) && current.record.pid !== process.pid) {
              throw new Error(`Another peekfeed launcher (pid ${current.record.pid}) already owns ${absPath}`);
            }
            unlinkSync(absPath);
          }
          linkSync(stagingPath, absPath);
        } finally {
          releaseLock();
        }
      }
    }
  } finally {
    try {
      unlinkSync(stagingPath);
    } catch {
      // ignore
    }
  }

  return () => {
    removeLauncherControlFile(absPath, {
      dev: writtenDev,
      ino: writtenIno,
      controlSecret: record.controlSecret,
    });
  };
}

export function removeLauncherControlFile(
  filePath: string,
  expected?: { dev?: number; ino?: number; controlSecret?: string },
): void {
  const absPath = resolve(filePath);
  try {
    const dir = dirname(absPath);
    assertNoSymlinkAncestors(dir);
    const dirStat = lstatSync(dir);
    if (dirStat.isSymbolicLink() || !dirStat.isDirectory()) return;
    const st = lstatSync(absPath);
    if (st.isSymbolicLink() || !st.isFile()) return;
    if (expected?.dev !== undefined && st.dev !== expected.dev) return;
    if (expected?.ino !== undefined && st.ino !== expected.ino) return;
    if (expected?.controlSecret !== undefined) {
      const inspected = inspectExistingFile(absPath);
      if (inspected?.record?.controlSecret !== expected.controlSecret) return;
    }
    unlinkSync(absPath);
  } catch {
    // Already removed or inaccessible.
  }
}
