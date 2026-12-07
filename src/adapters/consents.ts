import { randomUUID } from "node:crypto";
import {
  chmodSync, closeSync, constants, fstatSync, lstatSync, mkdirSync, mkdtempSync,
  openSync, readFileSync, realpathSync, renameSync, rmSync, writeFileSync, type BigIntStats,
} from "node:fs";
import { homedir } from "node:os";
import { dirname, isAbsolute, join, parse, relative, resolve, sep } from "node:path";

export interface DirectoryConsent {
  id: string;
  agent: "antigravity";
  realpath: string;
  dev: bigint;
  ino: bigint;
  grantedAt: number;
}

export interface ConsentStoreOptions {
  configDir?: string;
  /** Optional directory lstat override for deterministic 64-bit identity tests. */
  directoryLstatSync?: (path: string) => BigIntStats;
}

const CANONICAL_UNSIGNED_INT_RE = /^(0|[1-9][0-9]*)$/;

type ParsedConsentId =
  | { kind: "valid"; value: bigint }
  | { kind: "legacy_unsafe" }
  | { kind: "invalid" };

type ParsedConsentEntry =
  | { kind: "valid"; grant: DirectoryConsent }
  | { kind: "legacy_unsafe" }
  | { kind: "invalid" };

interface PersistedDirectoryConsent {
  id: string;
  agent: "antigravity";
  realpath: string;
  dev: string;
  ino: string;
  grantedAt: number;
}

function missing(error: unknown): boolean {
  return (error as NodeJS.ErrnoException).code === "ENOENT";
}

function defaultBigIntLstat(path: string): BigIntStats {
  return lstatSync(path, { bigint: true });
}

function directoryIdentity(
  rawDir: string,
  statFn: (path: string) => BigIntStats,
): { path: string; stat: BigIntStats } {
  // A trailing separator would cause lstat to follow a final directory symlink.
  const root = parse(rawDir).root;
  let supplied = rawDir;
  while (supplied.length > root.length && supplied.endsWith(sep)) supplied = supplied.slice(0, -1);
  const stat = statFn(supplied);
  if (!stat.isDirectory()) throw new Error("Consent requires a directory without a symlink");
  const path = realpathSync.native(supplied);
  if (path !== resolve(supplied)) throw new Error("Consent directory must not pass through a symlink");
  const current = statFn(path);
  if (!current.isDirectory() || current.dev !== stat.dev || current.ino !== stat.ino) {
    throw new Error("Consent directory changed during verification");
  }
  if (stat.dev < 0n || stat.ino < 0n) {
    throw new Error("Consent directory identity must be non-negative");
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

function parsePersistedFileId(value: unknown): ParsedConsentId {
  if (typeof value === "string") {
    return CANONICAL_UNSIGNED_INT_RE.test(value)
      ? { kind: "valid", value: BigInt(value) }
      : { kind: "invalid" };
  }
  if (typeof value === "number") {
    if (!Number.isFinite(value) || !Number.isInteger(value) || value < 0) {
      return { kind: "invalid" };
    }
    if (!Number.isSafeInteger(value)) {
      return { kind: "legacy_unsafe" };
    }
    return { kind: "valid", value: BigInt(value) };
  }
  return { kind: "invalid" };
}

function parsePersistedConsent(value: unknown): ParsedConsentEntry {
  if (!value || typeof value !== "object" || Array.isArray(value)) {
    return { kind: "invalid" };
  }
  const grant = value as Record<string, unknown>;
  if (
    typeof grant.id !== "string" ||
    grant.agent !== "antigravity" ||
    typeof grant.realpath !== "string" ||
    !isAbsolute(grant.realpath) ||
    typeof grant.grantedAt !== "number" ||
    !Number.isFinite(grant.grantedAt)
  ) {
    return { kind: "invalid" };
  }
  const dev = parsePersistedFileId(grant.dev);
  const ino = parsePersistedFileId(grant.ino);
  if (dev.kind === "invalid" || ino.kind === "invalid") {
    return { kind: "invalid" };
  }
  if (dev.kind === "legacy_unsafe" || ino.kind === "legacy_unsafe") {
    return { kind: "legacy_unsafe" };
  }
  return {
    kind: "valid",
    grant: {
      id: grant.id,
      agent: grant.agent,
      realpath: grant.realpath,
      dev: dev.value,
      ino: ino.value,
      grantedAt: grant.grantedAt,
    },
  };
}

function serializeConsent(grant: DirectoryConsent): PersistedDirectoryConsent {
  return {
    id: grant.id,
    agent: grant.agent,
    realpath: grant.realpath,
    dev: grant.dev.toString(),
    ino: grant.ino.toString(),
    grantedAt: grant.grantedAt,
  };
}

export class DirectoryConsentStore {
  private readonly configDir: string;
  private readonly filePath: string;
  private readonly directoryLstatFn: (path: string) => BigIntStats;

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
    this.directoryLstatFn = options.directoryLstatSync ?? defaultBigIntLstat;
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
      if (!opened.isFile() || opened.dev !== stat.dev || opened.ino !== stat.ino ||
          !current || current.dev !== config.dev || current.ino !== config.ino) {
        throw new Error("Consent store changed during verification");
      }
      if ((config.mode & 0o777n) !== 0o700n || (opened.mode & 0o777n) !== 0o600n) {
        throw new Error("Consent store requires directory mode 0700 and file mode 0600");
      }
      const parsed: unknown = JSON.parse(readFileSync(fd, "utf8"));
      if (!Array.isArray(parsed)) {
        throw new Error("Invalid consent store");
      }
      const grants: DirectoryConsent[] = [];
      for (const entry of parsed) {
        const result = parsePersistedConsent(entry);
        if (result.kind === "invalid") {
          throw new Error("Invalid consent store");
        }
        // Legacy numeric IDs outside Number.isSafeInteger(...) are lossy and cannot be trusted;
        // omit them so callers require fresh consent with lossless bigint persistence.
        if (result.kind === "valid") {
          grants.push(result.grant);
        }
      }
      return grants;
    } finally {
      closeSync(fd);
    }
  }

  grant(agent: "antigravity", rawDir: string): DirectoryConsent {
    const { path, stat } = directoryIdentity(rawDir, this.directoryLstatFn);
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
      const { path, stat } = directoryIdentity(dir, this.directoryLstatFn);
      return this.list().some((grant) =>
        grant.agent === agent && grant.realpath === path && grant.dev === stat.dev && grant.ino === stat.ino,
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
        writeFileSync(fd, JSON.stringify(grants.map(serializeConsent)) + "\n");
        chmodSync(temporaryFile, 0o600);
      } finally {
        closeSync(fd);
      }
      const current = checkedConfigDir(this.configDir, false);
      if (!current || current.dev !== config.dev || current.ino !== config.ino) {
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
