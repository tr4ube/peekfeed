import { randomUUID } from "node:crypto";
import {
  closeSync, constants, fchmodSync, fstatSync, lstatSync, mkdirSync, mkdtempSync,
  openSync, readSync, realpathSync, renameSync, rmSync, writeFileSync, type Stats,
} from "node:fs";
import { homedir } from "node:os";
import { basename, dirname, isAbsolute, join, parse, relative, resolve, sep } from "node:path";

const AGENT_CONFIG_DIRS = [".claude", ".codex", ".gemini", ".antigravity", ".t3"] as const;
const MAX_CONSENT_STORE_BYTES = 1024 * 1024;

export interface DirectoryConsent {
  id: string;
  agent: "antigravity";
  realpath: string;
  dev: number;
  ino: number;
  grantedAt: number;
}

export interface ConsentStoreOptions {
  configDir?: string;
}

function missing(error: unknown): boolean {
  return (error as NodeJS.ErrnoException).code === "ENOENT";
}

function directoryIdentity(rawDir: string): { path: string; stat: Stats } {
  if (typeof rawDir !== "string" || rawDir.length === 0) {
    throw new Error("Consent requires a directory without a symlink");
  }
  let current: string;
  let remainder: string;
  if (isAbsolute(rawDir)) {
    const { root } = parse(rawDir);
    current = root;
    remainder = rawDir.slice(root.length);
  } else {
    const cwd = process.cwd();
    if (realpathSync.native(cwd) !== cwd) {
      throw new Error("Consent directory must not pass through a symlink");
    }
    current = cwd;
    remainder = rawDir;
  }

  let stat = lstatSync(current);
  if (stat.isSymbolicLink()) throw new Error("Consent directory must not pass through a symlink");
  if (!stat.isDirectory()) throw new Error("Consent requires a directory without a symlink");

  const segments = (sep === "\\" ? remainder.split(/[\\/]/) : remainder.split(sep)).filter(Boolean);
  for (const segment of segments) {
    if (segment === ".") continue;
    current = segment === ".." ? dirname(current) : join(current, segment);
    stat = lstatSync(current);
    if (stat.isSymbolicLink()) throw new Error("Consent directory must not pass through a symlink");
    if (!stat.isDirectory()) throw new Error("Consent requires a directory without a symlink");
  }

  const resolved = resolve(rawDir);
  const path = realpathSync.native(current);
  if (path !== current || path !== resolved) {
    throw new Error("Consent directory must not pass through a symlink");
  }
  const verified = lstatSync(path);
  if (!verified.isDirectory() || verified.dev !== stat.dev || verified.ino !== stat.ino) {
    throw new Error("Consent directory changed during verification");
  }
  return { path, stat };
}

function tryCanonicalizePath(target: string): string | undefined {
  const resolved = resolve(target);
  const tail: string[] = [];
  let cursor = resolved;
  while (true) {
    try {
      return join(realpathSync.native(cursor), ...tail);
    } catch (error) {
      if (!missing(error)) return undefined;
      const parent = dirname(cursor);
      if (parent === cursor) return undefined;
      tail.unshift(basename(cursor));
      cursor = parent;
    }
  }
}

function readBoundedUtf8(fd: number, maxBytes: number): string {
  const chunks: Buffer[] = [];
  let total = 0;
  const scratch = Buffer.allocUnsafe(Math.min(64 * 1024, maxBytes + 1));
  while (true) {
    const remaining = maxBytes + 1 - total;
    const bytesRead = readSync(fd, scratch, 0, Math.min(scratch.length, remaining), null);
    if (bytesRead === 0) break;
    total += bytesRead;
    if (total > maxBytes) {
      throw new Error(`Consent store exceeds maximum size of ${maxBytes} bytes`);
    }
    chunks.push(Buffer.from(scratch.subarray(0, bytesRead)));
  }
  return Buffer.concat(chunks, total).toString("utf8");
}

function checkedConfigDir(path: string, create: boolean): Stats | undefined {
  const parent = dirname(path);
  if (parent !== path && !checkedConfigDir(parent, create)) return undefined;
  let stat: Stats;
  try {
    stat = lstatSync(path);
  } catch (error) {
    if (!missing(error)) throw error;
    if (!create) return undefined;
    // A second store instance can create the directory after our lstat.
    try {
      mkdirSync(path, { mode: 0o700 });
    } catch (mkdirError) {
      if ((mkdirError as NodeJS.ErrnoException).code !== "EEXIST") throw mkdirError;
    }
    stat = lstatSync(path);
  }
  if (!stat.isDirectory()) throw new Error("Consent config path must be a directory without symlinks");
  return stat;
}

function isNonNegativeSafeInteger(value: unknown): value is number {
  return typeof value === "number" && Number.isSafeInteger(value) && value >= 0;
}

function isNormalizedAbsolutePath(path: string): boolean {
  if (!isAbsolute(path) || resolve(path) !== path) return false;
  const { root } = parse(path);
  return path.length === root.length || !path.endsWith(sep);
}

function isDirectoryConsent(value: unknown): value is DirectoryConsent {
  if (!value || typeof value !== "object") return false;
  const grant = value as Partial<DirectoryConsent>;
  return typeof grant.id === "string" && grant.id.trim().length > 0 &&
    grant.agent === "antigravity" &&
    typeof grant.realpath === "string" && isNormalizedAbsolutePath(grant.realpath) &&
    isNonNegativeSafeInteger(grant.dev) && isNonNegativeSafeInteger(grant.ino) &&
    typeof grant.grantedAt === "number" && Number.isFinite(grant.grantedAt);
}

export class DirectoryConsentStore {
  private readonly configDir: string;
  private readonly filePath: string;

  constructor(options: ConsentStoreOptions = {}) {
    if (options.configDir !== undefined && (typeof options.configDir !== "string" || options.configDir.trim().length === 0)) {
      throw new Error("Consent configDir must be a non-empty path");
    }
    const xdg = process.env.XDG_CONFIG_HOME;
    this.configDir = resolve(options.configDir ?? join(xdg && isAbsolute(xdg) ? xdg : join(homedir(), ".config"), "peekfeed"));

    const home = homedir();
    const homeRoots = new Set<string>([resolve(home)]);
    try {
      homeRoots.add(realpathSync.native(home));
    } catch {
      // Ignore if homedir does not exist or cannot be canonicalized.
    }
    const configCandidates = new Set<string>([this.configDir]);
    const canonicalConfigDir = tryCanonicalizePath(this.configDir);
    if (canonicalConfigDir !== undefined) configCandidates.add(canonicalConfigDir);

    for (const homeRoot of homeRoots) {
      for (const name of AGENT_CONFIG_DIRS) {
        const agentDir = join(homeRoot, name);
        for (const candidate of configCandidates) {
          const rel = relative(agentDir, candidate);
          if (rel !== ".." && !rel.startsWith(`..${sep}`) && !isAbsolute(rel)) {
            throw new Error("Consent config must be outside agent config directories");
          }
        }
      }
    }
    this.filePath = join(this.configDir, "consents.json");
  }

  list(): DirectoryConsent[] {
    const config = checkedConfigDir(this.configDir, false);
    if (!config) return [];
    let stat: Stats;
    try {
      stat = lstatSync(this.filePath);
    } catch (error) {
      if (missing(error)) return [];
      throw error;
    }
    if (!stat.isFile()) throw new Error("Consent store must be a regular file without a symlink");
    const fd = openSync(this.filePath, constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK);
    try {
      const opened = fstatSync(fd);
      const current = checkedConfigDir(this.configDir, false);
      if (!opened.isFile() || opened.dev !== stat.dev || opened.ino !== stat.ino ||
          !current || current.dev !== config.dev || current.ino !== config.ino) {
        throw new Error("Consent store changed during verification");
      }
      if ((config.mode & 0o777) !== 0o700 || (opened.mode & 0o777) !== 0o600) {
        throw new Error("Consent store requires directory mode 0700 and file mode 0600");
      }
      if (opened.size > MAX_CONSENT_STORE_BYTES) {
        throw new Error(`Consent store exceeds maximum size of ${MAX_CONSENT_STORE_BYTES} bytes`);
      }
      const parsed: unknown = JSON.parse(readBoundedUtf8(fd, MAX_CONSENT_STORE_BYTES));
      if (!Array.isArray(parsed) || !parsed.every(isDirectoryConsent)) {
        throw new Error("Invalid consent store");
      }
      return parsed;
    } finally {
      closeSync(fd);
    }
  }

  grant(agent: "antigravity", rawDir: string): DirectoryConsent {
    if (agent !== "antigravity") {
      throw new Error(`Unsupported consent agent: ${String(agent)}`);
    }
    const { path, stat } = directoryIdentity(rawDir);
    const grants = this.list();
    const matching = grants.filter((grant) => grant.agent === agent && grant.realpath === path);
    const existing = matching.find((grant) => grant.dev === stat.dev && grant.ino === stat.ino);
    if (existing && matching.length === 1) return existing;
    const remaining = grants.filter((entry) => !(entry.agent === agent && entry.realpath === path));
    if (existing) {
      this.persist([...remaining, existing]);
      return existing;
    }
    const grant: DirectoryConsent = {
      id: randomUUID(), agent, realpath: path, dev: stat.dev, ino: stat.ino, grantedAt: Date.now(),
    };
    this.persist([...remaining, grant]);
    return grant;
  }

  revoke(id: string): DirectoryConsent | undefined {
    const grants = this.list();
    const revoked = grants.find((grant) => grant.id === id);
    if (revoked) this.persist(grants.filter((grant) => grant.id !== id));
    return revoked;
  }

  hasValidConsent(agent: "antigravity", dir: string): boolean {
    if (agent !== "antigravity") return false;
    try {
      const { path, stat } = directoryIdentity(dir);
      return this.list().some((grant) =>
        grant.agent === agent && grant.realpath === path && grant.dev === stat.dev && grant.ino === stat.ino,
      );
    } catch {
      return false;
    }
  }

  private persist(grants: DirectoryConsent[]): void {
    const config = checkedConfigDir(this.configDir, true)!;
    if ((config.mode & 0o777) !== 0o700) throw new Error("Consent config directory requires mode 0700");
    const temporaryDir = mkdtempSync(join(this.configDir, ".consents-"));
    try {
      const temporaryFile = join(temporaryDir, "consents.json");
      const fd = openSync(temporaryFile, constants.O_WRONLY | constants.O_CREAT | constants.O_EXCL | constants.O_NOFOLLOW, 0o600);
      try {
        fchmodSync(fd, 0o600);
        writeFileSync(fd, JSON.stringify(grants) + "\n");
      } finally {
        closeSync(fd);
      }
      const current = checkedConfigDir(this.configDir, false);
      if (!current || current.dev !== config.dev || current.ino !== config.ino) {
        throw new Error("Consent config directory changed before write");
      }
      // Recheck the destination before replacing it.
      const destination = lstatSync(this.filePath, { throwIfNoEntry: false });
      if (destination && !destination.isFile()) throw new Error("Consent store must be a regular file without a symlink");
      renameSync(temporaryFile, this.filePath);
    } finally {
      rmSync(temporaryDir, { recursive: true, force: true });
    }
  }
}
