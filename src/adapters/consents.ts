import { randomUUID } from "node:crypto";
import {
  closeSync, constants, fchmodSync, fstatSync, lstatSync, mkdirSync, mkdtempSync,
  openSync, readlinkSync, readSync, realpathSync, renameSync, rmSync, writeFileSync,
  type BigIntStats,
} from "node:fs";
import { homedir } from "node:os";
import { dirname, isAbsolute, join, parse, relative, resolve, sep } from "node:path";

const AGENT_CONFIG_DIRS = [".claude", ".codex", ".gemini", ".antigravity", ".t3"] as const;
const MAX_CONSENT_STORE_BYTES = 1024 * 1024;
const MAX_SYMLINK_DEPTH = 40;
const MAX_SAFE_STAT_ID = BigInt(Number.MAX_SAFE_INTEGER);
const MAX_STAT_ID_DIGITS = 39;
const CANONICAL_UINT_RE = /^(?:0|[1-9][0-9]*)$/;

export type ConsentStatId = number | string;

export interface DirectoryConsent {
  id: string;
  agent: "antigravity";
  realpath: string;
  dev: ConsentStatId;
  ino: ConsentStatId;
  grantedAt: number;
}

export interface ConsentStoreOptions {
  configDir?: string;
}

function missing(error: unknown): boolean {
  return (error as NodeJS.ErrnoException).code === "ENOENT";
}

function directoryIdentity(rawDir: string): { path: string; stat: BigIntStats } {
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

  let stat = lstatSync(current, { bigint: true });
  if (stat.isSymbolicLink()) throw new Error("Consent directory must not pass through a symlink");
  if (!stat.isDirectory()) throw new Error("Consent requires a directory without a symlink");

  const segments = (sep === "\\" ? remainder.split(/[\\/]/) : remainder.split(sep)).filter(Boolean);
  for (const segment of segments) {
    if (segment === ".") continue;
    current = segment === ".." ? dirname(current) : join(current, segment);
    stat = lstatSync(current, { bigint: true });
    if (stat.isSymbolicLink()) throw new Error("Consent directory must not pass through a symlink");
    if (!stat.isDirectory()) throw new Error("Consent requires a directory without a symlink");
  }

  const resolved = resolve(rawDir);
  const path = realpathSync.native(current);
  if (path !== current || path !== resolved) {
    throw new Error("Consent directory must not pass through a symlink");
  }
  const verified = lstatSync(path, { bigint: true });
  if (!verified.isDirectory() || verified.dev !== stat.dev || verified.ino !== stat.ino) {
    throw new Error("Consent directory changed during verification");
  }
  return { path, stat };
}

function splitPathSegments(pathFragment: string): string[] {
  return (sep === "\\" ? pathFragment.split(/[\\/]/) : pathFragment.split(sep)).filter(Boolean);
}

interface ResolvedPathCandidates {
  paths: string[];
  loopExceeded: boolean;
}

function resolvePathCandidates(target: string): ResolvedPathCandidates {
  const initial = resolve(target);
  const paths = new Set<string>([initial]);
  let current = parse(initial).root;
  const queue = splitPathSegments(initial.slice(current.length));
  let hops = 0;
  let missingDepth = 0;

  while (queue.length > 0) {
    const segment = queue.shift()!;
    if (segment === ".") continue;
    if (segment === "..") {
      const parent = dirname(current);
      if (parent !== current) {
        current = parent;
        if (missingDepth > 0) {
          missingDepth--;
        }
      }
      continue;
    }

    const next = join(current, segment);
    if (missingDepth > 0) {
      current = next;
      missingDepth++;
      continue;
    }

    let stat;
    try {
      stat = lstatSync(next);
    } catch (error) {
      const code = (error as NodeJS.ErrnoException).code;
      if (code === "ENOENT" || code === "ENOTDIR") {
        current = next;
        missingDepth = 1;
        continue;
      }
      if (!queue.includes("..")) {
        paths.add(resolve(next, ...queue));
      }
      return { paths: [...paths], loopExceeded: false };
    }

    if (!stat.isSymbolicLink()) {
      current = next;
      continue;
    }

    if (!queue.includes("..")) {
      paths.add(resolve(next, ...queue));
    }
    if (hops >= MAX_SYMLINK_DEPTH) {
      return { paths: [...paths], loopExceeded: true };
    }

    let linkTarget: string;
    try {
      linkTarget = readlinkSync(next);
    } catch {
      return { paths: [...paths], loopExceeded: false };
    }

    hops++;
    if (isAbsolute(linkTarget)) {
      const targetRoot = parse(linkTarget).root;
      current = targetRoot === "\\" && sep === "\\" ? parse(current).root : targetRoot;
      queue.unshift(...splitPathSegments(linkTarget.slice(targetRoot.length)));
    } else {
      queue.unshift(...splitPathSegments(linkTarget));
    }
  }

  paths.add(current);
  return { paths: [...paths], loopExceeded: false };
}

function protectedAgentDirPaths(agentDir: string): string[] {
  const paths = new Set<string>(resolvePathCandidates(agentDir).paths);
  try {
    paths.add(realpathSync.native(agentDir));
  } catch {
    // Ignore missing, cyclic, or unreadable paths already handled component-by-component.
  }
  return [...paths];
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

function parseStatId(value: unknown): bigint | undefined {
  if (typeof value === "number") {
    return Number.isSafeInteger(value) && value >= 0 ? BigInt(value) : undefined;
  }
  if (typeof value === "string") {
    if (value.length > MAX_STAT_ID_DIGITS || !CANONICAL_UINT_RE.test(value)) return undefined;
    return BigInt(value);
  }
  return undefined;
}

function serializeStatId(value: bigint): ConsentStatId {
  if (value < 0n) {
    throw new Error("Consent directory identity must be non-negative");
  }
  if (value <= MAX_SAFE_STAT_ID) {
    return Number(value);
  }
  const serialized = value.toString();
  if (serialized.length > MAX_STAT_ID_DIGITS) {
    throw new Error("Consent directory identity exceeds supported range");
  }
  return serialized;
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
    parseStatId(grant.dev) !== undefined && parseStatId(grant.ino) !== undefined &&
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
    const homeRoots = new Set<string>(resolvePathCandidates(home).paths);
    try {
      homeRoots.add(realpathSync.native(home));
    } catch {
      // Ignore if homedir does not exist or cannot be canonicalized.
    }
    const resolvedConfig = resolvePathCandidates(this.configDir);
    const configCandidates = new Set<string>(resolvedConfig.paths);
    try {
      configCandidates.add(realpathSync.native(this.configDir));
    } catch {
      // Ignore missing or cyclic configDir paths; component-by-component resolution still applies.
    }

    for (const homeRoot of homeRoots) {
      for (const name of AGENT_CONFIG_DIRS) {
        const agentDir = join(homeRoot, name);
        for (const protectedDir of protectedAgentDirPaths(agentDir)) {
          for (const candidate of configCandidates) {
            const rel = relative(protectedDir, candidate);
            if (rel !== ".." && !rel.startsWith(`..${sep}`) && !isAbsolute(rel)) {
              throw new Error("Consent config must be outside agent config directories");
            }
          }
        }
      }
    }
    if (resolvedConfig.loopExceeded) {
      throw new Error("Consent config path must be a directory without symlinks");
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
      if (!opened.isFile() || opened.dev !== stat.dev || opened.ino !== stat.ino ||
          !current || current.dev !== config.dev || current.ino !== config.ino) {
        throw new Error("Consent store changed during verification");
      }
      if ((config.mode & 0o777n) !== 0o700n || (opened.mode & 0o777n) !== 0o600n) {
        throw new Error("Consent store requires directory mode 0700 and file mode 0600");
      }
      if (opened.size > BigInt(MAX_CONSENT_STORE_BYTES)) {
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
    const existing = matching.find((grant) =>
      parseStatId(grant.dev) === stat.dev && parseStatId(grant.ino) === stat.ino,
    );
    if (existing && matching.length === 1) return existing;
    const remaining = grants.filter((entry) => !(entry.agent === agent && entry.realpath === path));
    if (existing) {
      this.persist([...remaining, existing]);
      return existing;
    }
    const grant: DirectoryConsent = {
      id: randomUUID(),
      agent,
      realpath: path,
      dev: serializeStatId(stat.dev),
      ino: serializeStatId(stat.ino),
      grantedAt: Date.now(),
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
        grant.agent === agent &&
        grant.realpath === path &&
        parseStatId(grant.dev) === stat.dev &&
        parseStatId(grant.ino) === stat.ino,
      );
    } catch {
      return false;
    }
  }

  private persist(grants: DirectoryConsent[]): void {
    const payload = Buffer.from(JSON.stringify(grants) + "\n", "utf8");
    if (payload.byteLength > MAX_CONSENT_STORE_BYTES) {
      throw new Error(`Consent store exceeds maximum size of ${MAX_CONSENT_STORE_BYTES} bytes`);
    }
    const config = checkedConfigDir(this.configDir, true)!;
    if ((config.mode & 0o777n) !== 0o700n) throw new Error("Consent config directory requires mode 0700");
    const temporaryDir = mkdtempSync(join(this.configDir, ".consents-"));
    try {
      const temporaryFile = join(temporaryDir, "consents.json");
      const fd = openSync(temporaryFile, constants.O_WRONLY | constants.O_CREAT | constants.O_EXCL | constants.O_NOFOLLOW, 0o600);
      try {
        fchmodSync(fd, 0o600);
        writeFileSync(fd, payload);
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
