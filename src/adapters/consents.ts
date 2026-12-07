import { randomUUID } from "node:crypto";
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
  realpathSync,
  renameSync,
  rmSync,
  writeFileSync,
  type BigIntStats,
} from "node:fs";
import { homedir } from "node:os";
import { dirname, isAbsolute, join, parse, relative, resolve, sep } from "node:path";
import {
  isValidFsIdentity,
  parseFsIdentity,
  statDevBigInt,
  statInoBigInt,
  toSerializableFsIdentityValue,
  type SerializableFsIdentityValue,
} from "./fs-identity.ts";

export interface DirectoryConsent {
  id: string;
  agent: "antigravity";
  realpath: string;
  dev: SerializableFsIdentityValue;
  ino: SerializableFsIdentityValue;
  grantedAt: number;
}

export interface ConsentStoreOptions {
  configDir?: string;
}

function missing(error: unknown): boolean {
  return (error as NodeJS.ErrnoException).code === "ENOENT";
}

function directoryIdentity(rawDir: string): { path: string; stat: BigIntStats } {
  // A trailing separator would cause lstat to follow a final directory symlink.
  const root = parse(rawDir).root;
  let supplied = rawDir;
  while (supplied.length > root.length && supplied.endsWith(sep)) supplied = supplied.slice(0, -1);
  const stat = lstatSync(supplied, { bigint: true });
  if (!stat.isDirectory()) throw new Error("Consent requires a directory without a symlink");
  const path = realpathSync.native(supplied);
  if (path !== resolve(supplied)) throw new Error("Consent directory must not pass through a symlink");
  const current = lstatSync(path, { bigint: true });
  if (
    !current.isDirectory() ||
    statDevBigInt(current) !== statDevBigInt(stat) ||
    statInoBigInt(current) !== statInoBigInt(stat)
  ) {
    throw new Error("Consent directory changed during verification");
  }
  return { path, stat };
}

function checkedConfigDir(path: string, create: boolean): BigIntStats | undefined {
  const parent = dirname(path);
  if (parent !== path && !checkedConfigDir(parent, create)) return undefined;
  let stat: BigIntStats;
  try {
    stat = lstatSync(path, { bigint: true });
  } catch (error) {
    if (!missing(error)) throw error;
    if (!create) return undefined;
    // A second store instance can create the directory after our lstat.
    try {
      mkdirSync(path, { mode: 0o700 });
    } catch (mkdirError) {
      if ((mkdirError as NodeJS.ErrnoException).code !== "EEXIST") throw mkdirError;
    }
    stat = lstatSync(path, { bigint: true });
  }
  if (!stat.isDirectory()) throw new Error("Consent config path must be a directory without symlinks");
  return stat;
}

function isDirectoryConsent(value: unknown): value is DirectoryConsent {
  if (!value || typeof value !== "object") return false;
  const grant = value as Partial<DirectoryConsent>;
  return typeof grant.id === "string" && grant.agent === "antigravity" &&
    typeof grant.realpath === "string" && isAbsolute(grant.realpath) &&
    isValidFsIdentity(grant.dev) && isValidFsIdentity(grant.ino) &&
    typeof grant.dev !== "bigint" && typeof grant.ino !== "bigint" &&
    Number.isFinite(grant.grantedAt);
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
    let stat: BigIntStats;
    try {
      stat = lstatSync(this.filePath, { bigint: true });
    } catch (error) {
      if (missing(error)) return [];
      throw error;
    }
    if (!stat.isFile()) throw new Error("Consent store must be a regular file without a symlink");
    const fd = openSync(this.filePath, constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK);
    try {
      const opened = fstatSync(fd, { bigint: true });
      const current = checkedConfigDir(this.configDir, false);
      if (
        !opened.isFile() ||
        statDevBigInt(opened) !== statDevBigInt(stat) ||
        statInoBigInt(opened) !== statInoBigInt(stat) ||
        !current ||
        statDevBigInt(current) !== statDevBigInt(config) ||
        statInoBigInt(current) !== statInoBigInt(config)
      ) {
        throw new Error("Consent store changed during verification");
      }
      if ((config.mode & 0o777n) !== 0o700n || (opened.mode & 0o777n) !== 0o600n) {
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
    const statDev = statDevBigInt(stat);
    const statIno = statInoBigInt(stat);
    const grants = this.list();
    const existing = grants.find((grant) => grant.agent === agent && grant.realpath === path);
    if (
      existing &&
      parseFsIdentity(existing.dev) === statDev &&
      parseFsIdentity(existing.ino) === statIno
    ) {
      return existing;
    }
    const grant: DirectoryConsent = {
      id: randomUUID(),
      agent,
      realpath: path,
      dev: toSerializableFsIdentityValue(statDev),
      ino: toSerializableFsIdentityValue(statIno),
      grantedAt: Date.now(),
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
      const statDev = statDevBigInt(stat);
      const statIno = statInoBigInt(stat);
      return this.list().some((grant) =>
        grant.agent === agent &&
        grant.realpath === path &&
        parseFsIdentity(grant.dev) === statDev &&
        parseFsIdentity(grant.ino) === statIno,
      );
    } catch {
      return false;
    }
  }

  private persist(grants: DirectoryConsent[]): void {
    const config = checkedConfigDir(this.configDir, true)!;
    if ((config.mode & 0o777n) !== 0o700n) throw new Error("Consent config directory requires mode 0700");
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
      if (
        !current ||
        statDevBigInt(current) !== statDevBigInt(config) ||
        statInoBigInt(current) !== statInoBigInt(config)
      ) {
        throw new Error("Consent config directory changed before write");
      }
      // Recheck the destination before replacing it.
      const destination = lstatSync(this.filePath, { bigint: true, throwIfNoEntry: false });
      if (destination && !destination.isFile()) throw new Error("Consent store must be a regular file without a symlink");
      renameSync(temporaryFile, this.filePath);
    } finally {
      rmSync(temporaryDir, { recursive: true, force: true });
    }
  }
}
