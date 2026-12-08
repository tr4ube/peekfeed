import { randomUUID } from "node:crypto";
import {
  chmodSync, closeSync, constants, fstatSync, lstatSync, mkdirSync, mkdtempSync,
  openSync, readFileSync, realpathSync, renameSync, rmSync, writeFileSync, type Stats,
} from "node:fs";
import { homedir } from "node:os";
import { dirname, isAbsolute, join, parse, relative, resolve, sep } from "node:path";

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
  // A trailing separator would cause lstat to follow a final directory symlink.
  const root = parse(rawDir).root;
  let supplied = rawDir;
  while (supplied.length > root.length && supplied.endsWith(sep)) supplied = supplied.slice(0, -1);
  const stat = lstatSync(supplied);
  if (!stat.isDirectory()) throw new Error("Consent requires a directory without a symlink");
  const path = realpathSync.native(supplied);
  if (path !== resolve(supplied)) throw new Error("Consent directory must not pass through a symlink");
  const current = lstatSync(path);
  if (!current.isDirectory() || current.dev !== stat.dev || current.ino !== stat.ino) {
    throw new Error("Consent directory changed during verification");
  }
  return { path, stat };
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

function isDirectoryConsent(value: unknown): value is DirectoryConsent {
  if (!value || typeof value !== "object") return false;
  const grant = value as Partial<DirectoryConsent>;
  return typeof grant.id === "string" && grant.agent === "antigravity" &&
    typeof grant.realpath === "string" && isAbsolute(grant.realpath) &&
    Number.isInteger(grant.dev) && Number.isInteger(grant.ino) && Number.isFinite(grant.grantedAt);
}

export class DirectoryConsentStore {
  private readonly configDir: string;
  private readonly filePath: string;

  constructor(options: ConsentStoreOptions = {}) {
    const xdg = process.env.XDG_CONFIG_HOME;
    this.configDir = resolve(options.configDir ?? join(xdg && isAbsolute(xdg) ? xdg : join(homedir(), ".config"), "peekfeed"));
    for (const name of [".claude", ".codex", ".gemini", ".antigravity", ".t3"]) {
      const rel = relative(join(homedir(), name), this.configDir);
      if (rel !== ".." && !rel.startsWith(`..${sep}`) && !isAbsolute(rel)) {
        throw new Error("Consent config must be outside agent config directories");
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
      const parsed: unknown = JSON.parse(readFileSync(fd, "utf8"));
      if (!Array.isArray(parsed) || !parsed.every(isDirectoryConsent)) {
        throw new Error("Invalid consent store");
      }
      return parsed;
    } finally {
      closeSync(fd);
    }
  }

  grant(agent: "antigravity", rawDir: string): DirectoryConsent {
    const { path, stat } = directoryIdentity(rawDir);
    const grants = this.list();
    const existing = grants.find((grant) => grant.agent === agent && grant.realpath === path);
    if (existing?.dev === stat.dev && existing.ino === stat.ino) return existing;
    const grant: DirectoryConsent = {
      id: randomUUID(), agent, realpath: path, dev: stat.dev, ino: stat.ino, grantedAt: Date.now(),
    };
    this.persist([...grants.filter((entry) => entry !== existing), grant]);
    return grant;
  }

  revoke(id: string): DirectoryConsent | undefined {
    const grants = this.list();
    const revoked = grants.find((grant) => grant.id === id);
    if (revoked) this.persist(grants.filter((grant) => grant.id !== id));
    return revoked;
  }

  hasValidConsent(agent: "antigravity", dir: string): boolean {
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
        writeFileSync(fd, JSON.stringify(grants) + "\n");
        chmodSync(temporaryFile, 0o600);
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
