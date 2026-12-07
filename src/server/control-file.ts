import { execFileSync } from "node:child_process";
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

function assertTrustedAncestors(
  dirPath: string,
  options: {
    lstatSync?: typeof lstatSync;
    platform?: NodeJS.Platform;
    allowMissing?: boolean;
    checkTargetDir?: boolean;
  } = {},
): void {
  const fsLstat = options.lstatSync ?? lstatSync;
  const platform = options.platform ?? process.platform;
  const allowMissing = options.allowMissing ?? true;
  const checkTargetDir = options.checkTargetDir ?? true;
  const uid = currentUid();
  const targetAbs = resolve(dirPath);
  let current = targetAbs;

  while (true) {
    const isTargetDir = current === targetAbs;
    let st: Stats | undefined;
    try {
      st = fsLstat(current);
    } catch (err) {
      const code = (err as NodeJS.ErrnoException)?.code;
      if (code === "ENOENT" && allowMissing) {
        // Non-existent intermediate directory; keep walking upward to inspect existing ancestors.
      } else if (code === "ENOTDIR") {
        throw new Error(`Refusing non-directory control ancestor: ${current}`);
      } else {
        throw err;
      }
    }
    if (st) {
      if (st.isSymbolicLink() || !st.isDirectory()) {
        throw new Error(`Refusing symlinked or non-directory control ancestor: ${current}`);
      }
      if (platform !== "win32") {
        if (isTargetDir) {
          if (checkTargetDir) {
            if (uid !== undefined && st.uid !== uid) {
              throw new Error(`Control directory owner mismatch: ${current}`);
            }
            if ((st.mode & 0o022) !== 0) {
              throw new Error(`Refusing group/world-writable control directory: ${current}`);
            }
          }
        } else {
          if (uid !== undefined && st.uid !== uid && st.uid !== 0) {
            throw new Error(`Refusing control ancestor owned by untrusted uid (${st.uid}): ${current}`);
          }
          const groupOrWorldWritable = (st.mode & 0o022) !== 0;
          const stickyRoot = st.uid === 0 && (st.mode & 0o1000) !== 0;
          if (groupOrWorldWritable && !stickyRoot) {
            throw new Error(`Refusing group/world-writable control ancestor: ${current}`);
          }
        }
      }
    }
    const parent = dirname(current);
    if (parent === current) break;
    current = parent;
  }
}

const WINDOWS_SID_RE = /^S-\d+-\d+(?:-\d+)+$/i;
const WINDOWS_CSV_PAIR_RE = /^"((?:[^"]|"")*)","((?:[^"]|"")*)"$/;
const WINDOWS_OWNER_SID_ENV_VAR = "PEEKFEED_ACL_PATH";
const WINDOWS_OWNER_SID_PS_SCRIPT = [
  "$ErrorActionPreference = 'Stop';",
  `$item = Get-Item -LiteralPath $env:${WINDOWS_OWNER_SID_ENV_VAR} -Force;`,
  "if ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) { exit 2 };",
  "$item.GetAccessControl([Security.AccessControl.AccessControlSections]::Owner).GetOwner([Security.Principal.SecurityIdentifier]).Value",
].join(" ");

const WINDOWS_SYSTEM_TOOL_REL_PATHS = {
  icacls: "System32\\icacls.exe",
  whoami: "System32\\whoami.exe",
  powershell: "System32\\WindowsPowerShell\\v1.0\\powershell.exe",
} as const;

type WindowsSystemTool = keyof typeof WINDOWS_SYSTEM_TOOL_REL_PATHS;

export interface WindowsPrivateAclOptions {
  /** True for a directory (`(OI)(CI)F`), false for a single file (`F`). */
  isDirectory: boolean;
}

interface WindowsCurrentUser {
  account: string;
  sid: string;
}

function parseTrustedWindowsSystemRoot(raw: string | undefined): string | undefined {
  if (typeof raw !== "string") return undefined;
  const trimmed = raw.trim();
  if (!trimmed || trimmed.includes("\0") || /[\r\n]/.test(trimmed)) return undefined;
  if (!/^[A-Za-z]:[\\/]/.test(trimmed)) return undefined;
  const drive = trimmed.slice(0, 2);
  const rest = trimmed.slice(2);
  const segments = rest.split(/[\\/]+/).filter((seg) => seg.length > 0);
  if (segments.length === 0) return undefined;
  if (segments.some((seg) => seg === "." || seg === "..")) return undefined;
  return `${drive}\\${segments.join("\\")}`;
}

function windowsSystemToolPath(tool: WindowsSystemTool, env: NodeJS.ProcessEnv = process.env): string {
  const rawRoot =
    env.SystemRoot?.trim() ||
    env.SYSTEMROOT?.trim() ||
    env.WINDIR?.trim() ||
    env.windir?.trim();
  const trustedRoot = parseTrustedWindowsSystemRoot(rawRoot);
  if (!trustedRoot) {
    throw new Error(
      `Cannot resolve trusted Windows system tool "${tool}": SystemRoot/WINDIR must be an absolute Windows drive path without traversal segments`,
    );
  }
  return `${trustedRoot}\\${WINDOWS_SYSTEM_TOOL_REL_PATHS[tool]}`;
}

function resolveWindowsCurrentUser(execFile: typeof execFileSync = execFileSync): WindowsCurrentUser {
  const whoamiPath = windowsSystemToolPath("whoami");
  let raw: string | Buffer;
  try {
    raw = execFile(whoamiPath, ["/user", "/fo", "csv", "/nh"], {
      encoding: "utf8",
      windowsHide: true,
      stdio: ["ignore", "pipe", "pipe"],
    });
  } catch (err) {
    throw new Error(
      `Failed to resolve current Windows user SID via whoami: ${err instanceof Error ? err.message : String(err)}`,
    );
  }
  const text = String(raw).replace(/^\uFEFF/, "");
  const firstLine = text
    .split(/\r?\n/)
    .map((line) => line.trim())
    .find((line) => line.length > 0);
  if (!firstLine) {
    throw new Error("Failed to resolve current Windows user SID: empty whoami output");
  }
  const match = WINDOWS_CSV_PAIR_RE.exec(firstLine);
  if (!match) {
    throw new Error("Failed to resolve current Windows user SID: unexpected whoami format");
  }
  const account = match[1]!.replace(/""/g, '"').trim();
  const sid = match[2]!.replace(/""/g, '"').trim();
  if (!account || !WINDOWS_SID_RE.test(sid)) {
    throw new Error("Failed to resolve current Windows user SID: invalid account or SID");
  }
  return { account, sid };
}

function parseIcaclsAceEntry(entry: string, targetPath: string): { principal: string; perms: string } {
  const idx = entry.indexOf(":(");
  if (idx <= 0) {
    throw new Error(`Malformed Windows ACL entry for ${targetPath}: ${entry}`);
  }
  const principal = entry.slice(0, idx).trim();
  const perms = entry.slice(idx + 1).trim();
  if (!principal || !/^(?:\([^()]+\))+$/.test(perms)) {
    throw new Error(`Malformed Windows ACL entry for ${targetPath}: ${entry}`);
  }
  return { principal, perms };
}

function parseIcaclsOutput(output: string, targetPath: string): Array<{ principal: string; perms: string }> {
  const lines = output.replace(/^\uFEFF/, "").split(/\r?\n/);
  const entries: Array<{ principal: string; perms: string }> = [];
  let started = false;
  for (const rawLine of lines) {
    if (!started) {
      if (rawLine.trim().length === 0) continue;
      started = true;
      if (rawLine.length <= targetPath.length) {
        throw new Error(`Unexpected icacls output for ${targetPath}`);
      }
      const prefix = rawLine.slice(0, targetPath.length);
      const remainder = rawLine.slice(targetPath.length);
      if (prefix.toLowerCase() !== targetPath.toLowerCase() || !/^\s+/.test(remainder)) {
        throw new Error(`Unexpected icacls target line for ${targetPath}`);
      }
      entries.push(parseIcaclsAceEntry(remainder.trim(), targetPath));
    } else {
      if (rawLine.trim().length === 0) break;
      if (!/^\s+/.test(rawLine)) {
        throw new Error(`Unexpected icacls continuation line for ${targetPath}`);
      }
      entries.push(parseIcaclsAceEntry(rawLine.trim(), targetPath));
    }
  }
  if (entries.length === 0) {
    throw new Error(`Unable to verify Windows ACL for ${targetPath}: no ACE entries found`);
  }
  return entries;
}

function verifyWindowsOwnerSid(
  targetPath: string,
  user: WindowsCurrentUser,
  execFile: typeof execFileSync = execFileSync,
): void {
  const powershellPath = windowsSystemToolPath("powershell");
  let raw: string | Buffer;
  try {
    raw = execFile(
      powershellPath,
      ["-NoProfile", "-NonInteractive", "-Command", WINDOWS_OWNER_SID_PS_SCRIPT],
      {
        encoding: "utf8",
        windowsHide: true,
        stdio: ["ignore", "pipe", "pipe"],
        env: {
          ...process.env,
          [WINDOWS_OWNER_SID_ENV_VAR]: targetPath,
        },
      },
    );
  } catch (err) {
    throw new Error(
      `Failed to verify Windows owner SID on ${targetPath}: ${err instanceof Error ? err.message : String(err)}`,
    );
  }

  const lines = String(raw)
    .replace(/^\uFEFF/, "")
    .split(/\r?\n/)
    .map((line) => line.trim())
    .filter((line) => line.length > 0);
  if (lines.length !== 1 || !WINDOWS_SID_RE.test(lines[0]!)) {
    throw new Error(`Failed to verify Windows owner SID on ${targetPath}: unexpected owner SID output`);
  }
  const ownerSid = lines[0]!;
  if (ownerSid.toLowerCase() !== user.sid.toLowerCase()) {
    throw new Error(
      `Refusing control path owned by non-current Windows SID "${ownerSid}" (expected "${user.sid}"): ${targetPath}`,
    );
  }
}

function verifyWindowsPrivateAclDefault(
  targetPath: string,
  options: WindowsPrivateAclOptions,
  execFile: typeof execFileSync = execFileSync,
  resolvedUser?: WindowsCurrentUser,
): void {
  if (!targetPath || targetPath.includes("\0")) {
    throw new Error("Invalid Windows control path for ACL verification");
  }
  const user = resolvedUser ?? resolveWindowsCurrentUser(execFile);
  const icaclsPath = windowsSystemToolPath("icacls");
  let output: string | Buffer;
  try {
    output = execFile(icaclsPath, [targetPath, "/L"], {
      encoding: "utf8",
      windowsHide: true,
      stdio: ["ignore", "pipe", "pipe"],
    });
  } catch (err) {
    throw new Error(
      `Failed to verify Windows ACL on ${targetPath}: ${err instanceof Error ? err.message : String(err)}`,
    );
  }

  const aces = parseIcaclsOutput(String(output), targetPath);
  const allowedPrincipals = new Set([
    user.account.toLowerCase(),
    user.sid.toLowerCase(),
    `*${user.sid.toLowerCase()}`,
  ]);

  let hasRequiredGrant = false;
  for (const ace of aces) {
    if (!allowedPrincipals.has(ace.principal.toLowerCase())) {
      throw new Error(`Refusing control path with non-owner Windows ACL principal "${ace.principal}": ${targetPath}`);
    }
    const tokens = new Set(
      (ace.perms.match(/\(([^()]+)\)/g) ?? []).map((tok) => tok.slice(1, -1).toUpperCase()),
    );
    if (tokens.has("I") || tokens.has("DENY") || tokens.has("N") || tokens.has("IO")) {
      throw new Error(`Refusing control path with inherited, inherit-only, or deny Windows ACE: ${targetPath}`);
    }
    if (options.isDirectory) {
      if (tokens.has("OI") && tokens.has("CI") && tokens.has("F")) {
        hasRequiredGrant = true;
      }
    } else if (tokens.has("F")) {
      hasRequiredGrant = true;
    }
  }

  if (!hasRequiredGrant) {
    throw new Error(`Control path Windows ACL missing required current-user full-control grant: ${targetPath}`);
  }

  verifyWindowsOwnerSid(targetPath, user, execFile);
}

export function verifyWindowsPrivateAcl(
  targetPath: string,
  options: WindowsPrivateAclOptions,
  execFile: typeof execFileSync = execFileSync,
): void {
  verifyWindowsPrivateAclDefault(targetPath, options, execFile);
}

function enforceWindowsPrivateAclDefault(
  targetPath: string,
  options: WindowsPrivateAclOptions,
  execFile: typeof execFileSync = execFileSync,
): void {
  if (!targetPath || targetPath.includes("\0")) {
    throw new Error("Invalid Windows control path for ACL enforcement");
  }
  const user = resolveWindowsCurrentUser(execFile);
  // Verify ownership (and non-reparse-point status) BEFORE invoking the mutating icacls
  // command so an owner-mismatch error never leaves an existing path's DACL modified.
  verifyWindowsOwnerSid(targetPath, user, execFile);
  const icaclsPath = windowsSystemToolPath("icacls");
  const grantSpec = options.isDirectory ? `*${user.sid}:(OI)(CI)F` : `*${user.sid}:F`;
  try {
    execFile(icaclsPath, [targetPath, "/L", "/inheritance:r", "/grant:r", grantSpec], {
      encoding: "utf8",
      windowsHide: true,
      stdio: ["ignore", "pipe", "pipe"],
    });
  } catch (err) {
    throw new Error(
      `Failed to enforce private Windows ACL on ${targetPath}: ${err instanceof Error ? err.message : String(err)}`,
    );
  }
  verifyWindowsPrivateAclDefault(targetPath, options, execFile, user);
}

export interface PrivateDirFsOps {
  lstatSync?: typeof lstatSync;
  mkdirSync?: typeof mkdirSync;
  openSync?: typeof openSync;
  fstatSync?: typeof fstatSync;
  fchmodSync?: typeof fchmodSync;
  closeSync?: typeof closeSync;
  platform?: NodeJS.Platform;
  execFileSync?: typeof execFileSync;
  enforceWindowsPrivateAcl?: (targetPath: string, options: WindowsPrivateAclOptions) => void;
}

export type ControlFilePublicationStage =
  | "before-stage"
  | "before-link"
  | "before-reclaim-unlink"
  | "before-stage-cleanup"
  | "before-remove";

export interface ControlFilePublicationStageContext {
  dir: string;
  targetPath: string;
  stagingPath?: string;
}

export interface ControlFileFsDeps extends PrivateDirFsOps {
  writeFileSync?: typeof writeFileSync;
  linkSync?: typeof linkSync;
  unlinkSync?: typeof unlinkSync;
  verifyWindowsPrivateAcl?: (targetPath: string, options: WindowsPrivateAclOptions) => void;
  /** Test seam invoked right before re-verifying directory identity at each publication/cleanup stage. */
  onPublicationStage?: (stage: ControlFilePublicationStage, context: ControlFilePublicationStageContext) => void;
}

interface VerifiedControlDir {
  dir: string;
  dev: number;
  ino: number;
}

function assertVerifiedControlDir(expected: VerifiedControlDir, ops?: ControlFileFsDeps): Stats {
  const fsLstat = ops?.lstatSync ?? lstatSync;
  const fsOpen = ops?.openSync ?? openSync;
  const fsFstat = ops?.fstatSync ?? fstatSync;
  const fsClose = ops?.closeSync ?? closeSync;
  const platform = ops?.platform ?? process.platform;
  const uid = currentUid();

  assertTrustedAncestors(expected.dir, { lstatSync: fsLstat, platform, allowMissing: false });

  if (platform === "win32") {
    const st = fsLstat(expected.dir);
    if (
      st.isSymbolicLink() ||
      !st.isDirectory() ||
      st.dev !== expected.dev ||
      st.ino !== expected.ino
    ) {
      throw new Error(`Control directory changed before operation: ${expected.dir}`);
    }
    return st;
  }

  const openFlags =
    constants.O_RDONLY |
    (constants.O_NONBLOCK ?? 0) |
    (constants.O_DIRECTORY ?? 0) |
    (constants.O_NOFOLLOW ?? 0);
  let fd: number;
  try {
    fd = fsOpen(expected.dir, openFlags);
  } catch (err) {
    const code = (err as NodeJS.ErrnoException)?.code;
    if (code === "ELOOP" || code === "ENOTDIR" || code === "EMLINK" || code === "ENOENT") {
      throw new Error(`Control directory changed before operation: ${expected.dir}`);
    }
    throw err;
  }

  try {
    const fdStat = fsFstat(fd);
    if (
      !fdStat.isDirectory() ||
      (uid !== undefined && fdStat.uid !== uid) ||
      (fdStat.mode & 0o777) !== 0o700 ||
      fdStat.dev !== expected.dev ||
      fdStat.ino !== expected.ino
    ) {
      throw new Error(`Control directory changed before operation: ${expected.dir}`);
    }
    assertTrustedAncestors(expected.dir, { lstatSync: fsLstat, platform, allowMissing: false });
    const pathStat = fsLstat(expected.dir);
    if (
      pathStat.isSymbolicLink() ||
      !pathStat.isDirectory() ||
      pathStat.dev !== expected.dev ||
      pathStat.ino !== expected.ino ||
      (pathStat.mode & 0o777) !== 0o700
    ) {
      throw new Error(`Control directory changed before operation: ${expected.dir}`);
    }
    return fdStat;
  } finally {
    fsClose(fd);
  }
}

function safeUnlinkVerifiedFile(
  filePath: string,
  expectedFile: { dev: number; ino: number },
  verifiedDir: VerifiedControlDir,
  ops?: ControlFileFsDeps,
): void {
  const fsLstat = ops?.lstatSync ?? lstatSync;
  const fsUnlink = ops?.unlinkSync ?? unlinkSync;
  assertVerifiedControlDir(verifiedDir, ops);
  const st = fsLstat(filePath);
  if (st.isSymbolicLink() || !st.isFile() || st.dev !== expectedFile.dev || st.ino !== expectedFile.ino) {
    return;
  }
  fsUnlink(filePath);
}

export function ensurePrivateDirNoSymlink(dirPath: string, ops?: PrivateDirFsOps): Stats {
  const fsLstat = ops?.lstatSync ?? lstatSync;
  const fsMkdir = ops?.mkdirSync ?? mkdirSync;
  const fsOpen = ops?.openSync ?? openSync;
  const fsFstat = ops?.fstatSync ?? fstatSync;
  const fsFchmod = ops?.fchmodSync ?? fchmodSync;
  const fsClose = ops?.closeSync ?? closeSync;
  const platform = ops?.platform ?? process.platform;
  const winEnforceAcl =
    ops?.enforceWindowsPrivateAcl ??
    ((targetPath: string, aclOpts: WindowsPrivateAclOptions) =>
      enforceWindowsPrivateAclDefault(targetPath, aclOpts, ops?.execFileSync));

  const abs = resolve(dirPath);
  assertTrustedAncestors(abs, { lstatSync: fsLstat, platform, allowMissing: true });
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
  if (platform !== "win32" && uid !== undefined && stat.uid !== uid) {
    throw new Error(`Control directory owner mismatch: ${abs}`);
  }
  if (platform !== "win32" && (stat.mode & 0o022) !== 0) {
    throw new Error(`Refusing group/world-writable control directory: ${abs}`);
  }

  if (platform === "win32") {
    // Windows lacks POSIX O_DIRECTORY/O_NOFOLLOW directory fds and mode-bit 0700 enforcement.
    // Re-verify ancestors & lstat, lock down & verify a strict current-user-only ACL (fail closed),
    // and re-verify afterwards that the directory was not swapped to a symlink/reparse point.
    assertTrustedAncestors(abs, { lstatSync: fsLstat, platform, allowMissing: false });
    const preAclStat = fsLstat(abs);
    if (preAclStat.isSymbolicLink() || !preAclStat.isDirectory()) {
      throw new Error(`Control directory must be a non-symlink directory: ${abs}`);
    }
    if (preAclStat.dev !== stat.dev || preAclStat.ino !== stat.ino) {
      throw new Error(`Control directory changed during verification: ${abs}`);
    }
    winEnforceAcl(abs, { isDirectory: true });
    assertTrustedAncestors(abs, { lstatSync: fsLstat, platform, allowMissing: false });
    const postStat = fsLstat(abs);
    if (
      postStat.isSymbolicLink() ||
      !postStat.isDirectory() ||
      postStat.dev !== preAclStat.dev ||
      postStat.ino !== preAclStat.ino
    ) {
      throw new Error(`Control directory changed during verification: ${abs}`);
    }
    return postStat;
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
    if ((fdStat.mode & 0o022) !== 0) {
      throw new Error(`Refusing group/world-writable control directory: ${abs}`);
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
    assertTrustedAncestors(abs, { lstatSync: fsLstat, platform, allowMissing: false });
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

function inspectExistingFile(
  filePath: string,
  ops?: ControlFileFsDeps,
): { stat: Stats; record?: LauncherControlRecord } | undefined {
  const fsLstat = ops?.lstatSync ?? lstatSync;
  const fsOpen = ops?.openSync ?? openSync;
  const fsFstat = ops?.fstatSync ?? fstatSync;
  const fsClose = ops?.closeSync ?? closeSync;
  const platform = ops?.platform ?? process.platform;
  const winVerifyAcl =
    ops?.verifyWindowsPrivateAcl ??
    ((targetPath: string, aclOpts: WindowsPrivateAclOptions) =>
      verifyWindowsPrivateAclDefault(targetPath, aclOpts, ops?.execFileSync));

  let pathStat: Stats;
  try {
    pathStat = fsLstat(filePath);
  } catch (err) {
    if ((err as NodeJS.ErrnoException)?.code === "ENOENT") return undefined;
    throw err;
  }
  if (pathStat.isSymbolicLink() || !pathStat.isFile()) {
    throw new Error(`Refusing symlink or non-regular control file: ${filePath}`);
  }
  const uid = currentUid();
  if (platform !== "win32" && uid !== undefined && pathStat.uid !== uid) {
    throw new Error(`Control file owner mismatch: ${filePath}`);
  }
  let fd: number | undefined;
  try {
    try {
      fd = fsOpen(filePath, constants.O_RDONLY | (constants.O_NONBLOCK ?? 0) | (constants.O_NOFOLLOW ?? 0));
    } catch (err) {
      if ((err as NodeJS.ErrnoException)?.code === "ENOENT") return undefined;
      throw err;
    }
    const fdStat = fsFstat(fd);
    if (!fdStat.isFile() || fdStat.dev !== pathStat.dev || fdStat.ino !== pathStat.ino) {
      throw new Error(`Control file changed during inspection: ${filePath}`);
    }
    if (platform !== "win32" && uid !== undefined && fdStat.uid !== uid) {
      throw new Error(`Control file owner mismatch: ${filePath}`);
    }
    if (platform === "win32") {
      winVerifyAcl(filePath, { isDirectory: false });
      const postAclStat = fsLstat(filePath);
      if (
        postAclStat.isSymbolicLink() ||
        !postAclStat.isFile() ||
        postAclStat.dev !== fdStat.dev ||
        postAclStat.ino !== fdStat.ino
      ) {
        throw new Error(`Control file changed during ACL verification: ${filePath}`);
      }
    } else if ((fdStat.mode & 0o777) !== 0o600) {
      throw new Error(`Refusing control file without mode 0600: ${filePath}`);
    }
    const raw = readFileSync(fd, "utf8");
    let parsed: unknown;
    try {
      parsed = JSON.parse(raw);
    } catch {
      return { stat: fdStat };
    }
    return { stat: fdStat, record: isValidRecord(parsed) ? parsed : undefined };
  } finally {
    if (fd !== undefined) {
      try {
        fsClose(fd);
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
export function readLauncherControlFile(
  filePath: string,
  ops?: ControlFileFsDeps,
): LauncherControlRecord | undefined {
  try {
    const fsLstat = ops?.lstatSync ?? lstatSync;
    const platform = ops?.platform ?? process.platform;
    const winVerifyAcl =
      ops?.verifyWindowsPrivateAcl ??
      ((targetPath: string, aclOpts: WindowsPrivateAclOptions) =>
        verifyWindowsPrivateAclDefault(targetPath, aclOpts, ops?.execFileSync));

    const absPath = resolve(filePath);
    const dir = dirname(absPath);
    assertTrustedAncestors(dir, { lstatSync: fsLstat, platform, allowMissing: false });
    const dirStat = fsLstat(dir);
    if (dirStat.isSymbolicLink() || !dirStat.isDirectory()) return undefined;
    const uid = currentUid();
    if (platform !== "win32" && uid !== undefined && dirStat.uid !== uid) return undefined;
    const verifiedDir: VerifiedControlDir = { dir, dev: dirStat.dev, ino: dirStat.ino };
    if (platform === "win32") {
      winVerifyAcl(dir, { isDirectory: true });
      assertVerifiedControlDir(verifiedDir, ops);
    } else {
      if ((dirStat.mode & 0o777) !== 0o700) return undefined;
      assertVerifiedControlDir(verifiedDir, ops);
    }

    const inspected = inspectExistingFile(absPath, ops);
    assertVerifiedControlDir(verifiedDir, ops);
    if (!inspected?.record) return undefined;
    if (!isProcessAlive(inspected.record.pid)) return undefined;
    return inspected.record;
  } catch {
    return undefined;
  }
}

function acquirePerInodeReclaimLock(
  verifiedDir: VerifiedControlDir,
  deadDev: number,
  deadIno: number,
  ops?: ControlFileFsDeps,
): () => void {
  const fsLstat = ops?.lstatSync ?? lstatSync;
  const fsOpen = ops?.openSync ?? openSync;
  const fsWriteFile = ops?.writeFileSync ?? writeFileSync;
  const fsFchmod = ops?.fchmodSync ?? fchmodSync;
  const fsFstat = ops?.fstatSync ?? fstatSync;
  const fsClose = ops?.closeSync ?? closeSync;
  const fsLink = ops?.linkSync ?? linkSync;
  const platform = ops?.platform ?? process.platform;
  const winEnforceAcl =
    ops?.enforceWindowsPrivateAcl ??
    ((targetPath: string, aclOpts: WindowsPrivateAclOptions) =>
      enforceWindowsPrivateAclDefault(targetPath, aclOpts, ops?.execFileSync));

  const { dir } = verifiedDir;
  const lockPath = join(dir, `.reclaim-${deadDev}-${deadIno}.lock`);
  const lockStage = join(dir, `.reclaim-stage-${process.pid}-${randomBytes(8).toString("hex")}.tmp`);
  const createFlags =
    constants.O_WRONLY |
    constants.O_CREAT |
    constants.O_EXCL |
    (constants.O_NOFOLLOW ?? 0);

  assertVerifiedControlDir(verifiedDir, ops);

  // Stage a fully written 0600 lock file first so lockPath is never observed empty.
  const fd = fsOpen(lockStage, createFlags, 0o600);
  let lockDev: number | undefined;
  let lockIno: number | undefined;
  let fdClosed = false;
  try {
    const initialSt = fsFstat(fd);
    if (!initialSt.isFile()) {
      throw new Error("Reclaim lock staging file is not a regular file");
    }
    lockDev = initialSt.dev;
    lockIno = initialSt.ino;
    if (platform === "win32") {
      assertVerifiedControlDir(verifiedDir, ops);
      winEnforceAcl(lockStage, { isDirectory: false });
      const postAclStat = fsLstat(lockStage);
      if (
        postAclStat.isSymbolicLink() ||
        !postAclStat.isFile() ||
        postAclStat.dev !== initialSt.dev ||
        postAclStat.ino !== initialSt.ino
      ) {
        throw new Error("Reclaim lock staging file changed during ACL enforcement");
      }
    }
    fsWriteFile(fd, `${process.pid}\n`, "utf8");
    if (platform !== "win32") {
      fsFchmod(fd, 0o600);
    }
    const st = fsFstat(fd);
    if (!st.isFile() || (platform !== "win32" && (st.mode & 0o777) !== 0o600)) {
      throw new Error("Failed to enforce 0600 permissions on reclaim lock file");
    }
    lockDev = st.dev;
    lockIno = st.ino;
  } catch (err) {
    if (!fdClosed) {
      try {
        fsClose(fd);
      } catch {
        // ignore
      }
      fdClosed = true;
    }
    if (lockDev !== undefined && lockIno !== undefined) {
      try {
        safeUnlinkVerifiedFile(lockStage, { dev: lockDev, ino: lockIno }, verifiedDir, ops);
      } catch {
        // ignore
      }
    }
    throw err;
  } finally {
    if (!fdClosed) {
      fsClose(fd);
      fdClosed = true;
    }
  }

  try {
    assertVerifiedControlDir(verifiedDir, ops);
    const stageStat = fsLstat(lockStage);
    if (stageStat.isSymbolicLink() || !stageStat.isFile() || stageStat.dev !== lockDev || stageStat.ino !== lockIno) {
      throw new Error(`Reclaim lock staging file changed before link: ${lockStage}`);
    }
    // Atomic no-replace publication keyed by the exact dead control-file inode (dev, ino):
    // at most ONE reclaimer can ever win `.reclaim-${deadDev}-${deadIno}.lock`.
    // A concurrent reclaimer gets EEXIST and fails closed without ever unlinking the winner's lock (M11).
    fsLink(lockStage, lockPath);
  } catch (err) {
    if ((err as NodeJS.ErrnoException)?.code === "EEXIST") {
      throw new Error(`Another peekfeed launcher is currently reclaiming stale control file ${lockPath}`);
    }
    throw err;
  } finally {
    if (lockDev !== undefined && lockIno !== undefined) {
      try {
        safeUnlinkVerifiedFile(lockStage, { dev: lockDev, ino: lockIno }, verifiedDir, ops);
      } catch {
        // ignore
      }
    }
  }

  const finalLockDev = lockDev!;
  const finalLockIno = lockIno!;
  return () => {
    try {
      safeUnlinkVerifiedFile(lockPath, { dev: finalLockDev, ino: finalLockIno }, verifiedDir, ops);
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
  ops?: ControlFileFsDeps,
): () => void {
  if (!isValidRecord(record)) {
    throw new Error("Invalid launcher control record");
  }
  const fsLstat = ops?.lstatSync ?? lstatSync;
  const fsOpen = ops?.openSync ?? openSync;
  const fsFstat = ops?.fstatSync ?? fstatSync;
  const fsWriteFile = ops?.writeFileSync ?? writeFileSync;
  const fsFchmod = ops?.fchmodSync ?? fchmodSync;
  const fsClose = ops?.closeSync ?? closeSync;
  const fsLink = ops?.linkSync ?? linkSync;
  const fsUnlink = ops?.unlinkSync ?? unlinkSync;
  const platform = ops?.platform ?? process.platform;
  const winEnforceAcl =
    ops?.enforceWindowsPrivateAcl ??
    ((targetPath: string, aclOpts: WindowsPrivateAclOptions) =>
      enforceWindowsPrivateAclDefault(targetPath, aclOpts, ops?.execFileSync));

  const absPath = resolve(filePath);
  const dir = dirname(absPath);
  const dirStat = ensurePrivateDirNoSymlink(dir, ops);
  const verifiedDir: VerifiedControlDir = { dir, dev: dirStat.dev, ino: dirStat.ino };

  // 1. Write the COMPLETE JSON payload into a private 0600 staging file first.
  const stagingPath = join(dir, `.launcher-${process.pid}-${randomBytes(8).toString("hex")}.tmp`);
  const createFlags =
    constants.O_WRONLY |
    constants.O_CREAT |
    constants.O_EXCL |
    (constants.O_NOFOLLOW ?? 0);

  ops?.onPublicationStage?.("before-stage", { dir, targetPath: absPath, stagingPath });
  assertVerifiedControlDir(verifiedDir, ops);

  const fd = fsOpen(stagingPath, createFlags, 0o600);
  let stagedDev: number | undefined;
  let stagedIno: number | undefined;
  let writtenDev = 0;
  let writtenIno = 0;
  let fdClosed = false;
  try {
    const st = fsFstat(fd);
    if (!st.isFile()) {
      throw new Error("Control staging file is not a regular file");
    }
    stagedDev = st.dev;
    stagedIno = st.ino;
    if (platform === "win32") {
      // Enforce and verify a strict current-user-only ACL on the empty staging file
      // BEFORE writing controlSecret (in addition to inheriting `(OI)(CI)F` from `dir`).
      assertVerifiedControlDir(verifiedDir, ops);
      winEnforceAcl(stagingPath, { isDirectory: false });
      const postAclStat = fsLstat(stagingPath);
      if (
        postAclStat.isSymbolicLink() ||
        !postAclStat.isFile() ||
        postAclStat.dev !== st.dev ||
        postAclStat.ino !== st.ino
      ) {
        throw new Error("Control staging file changed during ACL enforcement");
      }
    }
    fsWriteFile(fd, `${JSON.stringify(record)}\n`, "utf8");
    if (platform !== "win32") {
      fsFchmod(fd, 0o600);
      const verified = fsFstat(fd);
      if ((verified.mode & 0o777) !== 0o600) {
        throw new Error("Failed to enforce 0600 permissions on control file");
      }
      writtenDev = verified.dev;
      writtenIno = verified.ino;
    } else {
      const verified = fsFstat(fd);
      if (!verified.isFile() || verified.dev !== st.dev || verified.ino !== st.ino) {
        throw new Error("Control staging file changed during write");
      }
      writtenDev = verified.dev;
      writtenIno = verified.ino;
    }
  } catch (err) {
    if (!fdClosed) {
      try {
        fsClose(fd);
      } catch {
        // ignore
      }
      fdClosed = true;
    }
    if (stagedDev !== undefined && stagedIno !== undefined) {
      try {
        ops?.onPublicationStage?.("before-stage-cleanup", { dir, targetPath: absPath, stagingPath });
        safeUnlinkVerifiedFile(stagingPath, { dev: stagedDev, ino: stagedIno }, verifiedDir, ops);
      } catch {
        // ignore
      }
    }
    throw err;
  } finally {
    if (!fdClosed) {
      fsClose(fd);
      fdClosed = true;
    }
  }

  const assertReadyToLink = () => {
    ops?.onPublicationStage?.("before-link", { dir, targetPath: absPath, stagingPath });
    assertVerifiedControlDir(verifiedDir, ops);
    const stageStat = fsLstat(stagingPath);
    if (
      stageStat.isSymbolicLink() ||
      !stageStat.isFile() ||
      stageStat.dev !== writtenDev ||
      stageStat.ino !== writtenIno
    ) {
      throw new Error(`Control staging file changed before publication: ${stagingPath}`);
    }
  };

  // 2. Atomically publish with no-replace `linkSync`; serialize stale-record reclamation per dead inode.
  try {
    try {
      assertReadyToLink();
      fsLink(stagingPath, absPath);
    } catch (err) {
      if ((err as NodeJS.ErrnoException)?.code !== "EEXIST") {
        throw err;
      }
      assertVerifiedControlDir(verifiedDir, ops);
      const existing = inspectExistingFile(absPath, ops);
      if (!existing) {
        // Vanished between EEXIST and inspect; attempt one clean atomic link.
        assertReadyToLink();
        fsLink(stagingPath, absPath);
      } else {
        if (existing.record && isProcessAlive(existing.record.pid) && existing.record.pid !== process.pid) {
          throw new Error(`Another peekfeed launcher (pid ${existing.record.pid}) already owns ${absPath}`);
        }
        const releaseLock = acquirePerInodeReclaimLock(verifiedDir, existing.stat.dev, existing.stat.ino, ops);
        try {
          // Re-verify dir identity and absPath still points to the exact dead inode we locked before unlinking.
          assertVerifiedControlDir(verifiedDir, ops);
          const current = inspectExistingFile(absPath, ops);
          if (current) {
            if (current.stat.dev !== existing.stat.dev || current.stat.ino !== existing.stat.ino) {
              throw new Error(`Control file changed during reclamation: ${absPath}`);
            }
            if (current.record && isProcessAlive(current.record.pid) && current.record.pid !== process.pid) {
              throw new Error(`Another peekfeed launcher (pid ${current.record.pid}) already owns ${absPath}`);
            }
            ops?.onPublicationStage?.("before-reclaim-unlink", { dir, targetPath: absPath, stagingPath });
            assertVerifiedControlDir(verifiedDir, ops);
            const preUnlinkStat = fsLstat(absPath);
            if (
              preUnlinkStat.isSymbolicLink() ||
              !preUnlinkStat.isFile() ||
              preUnlinkStat.dev !== existing.stat.dev ||
              preUnlinkStat.ino !== existing.stat.ino
            ) {
              throw new Error(`Control file changed during reclamation: ${absPath}`);
            }
            fsUnlink(absPath);
          }
          assertReadyToLink();
          fsLink(stagingPath, absPath);
        } finally {
          releaseLock();
        }
      }
    }
  } finally {
    try {
      ops?.onPublicationStage?.("before-stage-cleanup", { dir, targetPath: absPath, stagingPath });
      safeUnlinkVerifiedFile(stagingPath, { dev: writtenDev, ino: writtenIno }, verifiedDir, ops);
    } catch {
      // ignore
    }
  }

  return () => {
    removeLauncherControlFile(
      absPath,
      {
        dev: writtenDev,
        ino: writtenIno,
        dirDev: verifiedDir.dev,
        dirIno: verifiedDir.ino,
        controlSecret: record.controlSecret,
      },
      ops,
    );
  };
}

export function removeLauncherControlFile(
  filePath: string,
  expected?: { dev?: number; ino?: number; dirDev?: number; dirIno?: number; controlSecret?: string },
  ops?: ControlFileFsDeps,
): void {
  const fsLstat = ops?.lstatSync ?? lstatSync;
  const fsUnlink = ops?.unlinkSync ?? unlinkSync;
  const platform = ops?.platform ?? process.platform;
  const absPath = resolve(filePath);
  try {
    const dir = dirname(absPath);
    ops?.onPublicationStage?.("before-remove", { dir, targetPath: absPath });
    assertTrustedAncestors(dir, { lstatSync: fsLstat, platform, allowMissing: false });
    const dirStat = fsLstat(dir);
    if (dirStat.isSymbolicLink() || !dirStat.isDirectory()) return;
    const uid = currentUid();
    if (platform !== "win32") {
      if (uid !== undefined && dirStat.uid !== uid) return;
      if ((dirStat.mode & 0o777) !== 0o700) return;
    }
    if (expected?.dirDev !== undefined && dirStat.dev !== expected.dirDev) return;
    if (expected?.dirIno !== undefined && dirStat.ino !== expected.dirIno) return;
    const verifiedDir: VerifiedControlDir = { dir, dev: dirStat.dev, ino: dirStat.ino };
    assertVerifiedControlDir(verifiedDir, ops);
    const st = fsLstat(absPath);
    if (st.isSymbolicLink() || !st.isFile()) return;
    if (expected?.dev !== undefined && st.dev !== expected.dev) return;
    if (expected?.ino !== undefined && st.ino !== expected.ino) return;
    if (expected?.controlSecret !== undefined) {
      const inspected = inspectExistingFile(absPath, ops);
      if (inspected?.record?.controlSecret !== expected.controlSecret) return;
    }
    assertVerifiedControlDir(verifiedDir, ops);
    const finalSt = fsLstat(absPath);
    if (finalSt.isSymbolicLink() || !finalSt.isFile() || finalSt.dev !== st.dev || finalSt.ino !== st.ino) {
      return;
    }
    fsUnlink(absPath);
  } catch {
    // Already removed, changed, or inaccessible.
  }
}
