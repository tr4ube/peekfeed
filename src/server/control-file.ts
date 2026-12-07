import { execFile as execFileCallback, execFileSync, type ExecFileOptions } from "node:child_process";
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

export type WindowsExecFileAsync = (
  file: string,
  args: readonly string[],
  options: ExecFileOptions & { encoding: "utf8" },
) => Promise<string | Buffer | { stdout: string | Buffer; stderr?: string | Buffer }>;

const WINDOWS_ACL_EXEC_TIMEOUT_MS = 15_000;
const WINDOWS_ACL_EXEC_MAX_BUFFER = 1024 * 1024;

function defaultWindowsExecFileAsync(
  file: string,
  args: readonly string[],
  options: ExecFileOptions & { encoding: "utf8" },
): Promise<string> {
  return new Promise((resolvePromise, rejectPromise) => {
    execFileCallback(
      file,
      [...args],
      {
        timeout: WINDOWS_ACL_EXEC_TIMEOUT_MS,
        maxBuffer: WINDOWS_ACL_EXEC_MAX_BUFFER,
        ...options,
      },
      (err, stdout) => {
        if (err) {
          rejectPromise(err);
          return;
        }
        resolvePromise(typeof stdout === "string" ? stdout : String(stdout));
      },
    );
  });
}

async function execWindowsToolStdoutAsync(
  execImpl: WindowsExecFileAsync,
  file: string,
  args: readonly string[],
  options: ExecFileOptions & { encoding: "utf8" },
): Promise<string> {
  const result = await execImpl(file, args, options);
  if (typeof result === "string") {
    return result;
  }
  if (Buffer.isBuffer(result)) {
    return result.toString("utf8");
  }
  const stdout = result.stdout;
  return typeof stdout === "string" ? stdout : stdout.toString("utf8");
}

export function createWindowsUserSidResolver(execFile?: typeof execFileSync): () => string {
  let cached: string | undefined;
  return () => {
    if (cached === undefined) {
      cached = resolveWindowsCurrentUserSid(execFile);
    }
    return cached;
  };
}

export function createWindowsUserSidResolverAsync(
  execFileImpl?: WindowsExecFileAsync,
): () => Promise<string> {
  let cached: string | undefined;
  let inflight: Promise<string> | undefined;
  return () => {
    if (cached !== undefined) {
      return Promise.resolve(cached);
    }
    if (!inflight) {
      inflight = resolveWindowsCurrentUserSidAsync(execFileImpl).then(
        (sid) => {
          cached = sid;
          inflight = undefined;
          return sid;
        },
        (err) => {
          inflight = undefined;
          throw err;
        },
      );
    }
    return inflight;
  };
}

function assertTrustedAncestors(
  dirPath: string,
  options: {
    lstatSync?: typeof lstatSync;
    platform?: NodeJS.Platform;
    allowMissing?: boolean;
    checkTargetDir?: boolean;
    execFileSync?: typeof execFileSync;
    verifyWindowsTrustedAncestor?: (ancestorPath: string, opts: WindowsTrustedAncestorOptions) => void;
    resolveWindowsUserSid?: () => string;
  } = {},
): void {
  const fsLstat = options.lstatSync ?? lstatSync;
  const platform = options.platform ?? process.platform;
  const allowMissing = options.allowMissing ?? true;
  const checkTargetDir = options.checkTargetDir ?? true;
  const uid = currentUid();
  const targetAbs = resolve(dirPath);
  let current = targetAbs;
  const getWinUserSid = options.resolveWindowsUserSid ?? createWindowsUserSidResolver(options.execFileSync);

  while (true) {
    const isTargetDir = current === targetAbs;
    const parent = dirname(current);
    const isFilesystemRoot = parent === current;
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
      } else {
        const isDriveRoot =
          isFilesystemRoot && (/^[A-Za-z]:[\\/]?$/.test(current) || (process.platform !== "win32" && current === "/"));
        if (isFilesystemRoot && (isTargetDir || !isDriveRoot)) {
          throw new Error(`Refusing untrusted Windows root control ancestor: ${current}`);
        }
        if (isDriveRoot || !isTargetDir || checkTargetDir) {
          const ancestorOpts: WindowsTrustedAncestorOptions = isDriveRoot
            ? { isTargetDir: false, isDriveRoot: true }
            : { isTargetDir };
          if (options.verifyWindowsTrustedAncestor) {
            options.verifyWindowsTrustedAncestor(current, ancestorOpts);
          } else {
            verifyWindowsTrustedAncestorDefault(current, ancestorOpts, options.execFileSync, getWinUserSid());
          }
        }
      }
    }
    if (isFilesystemRoot) break;
    current = parent;
  }
}

const WINDOWS_SID_RE = /^S-\d+-\d+(?:-\d+)+$/i;
const WINDOWS_CSV_PAIR_RE = /^"((?:[^"]|"")*)","((?:[^"]|"")*)"$/;
const WINDOWS_SYSTEM_SID = "s-1-5-18";
const WINDOWS_ADMINISTRATORS_SID = "s-1-5-32-544";
const WINDOWS_TRUSTED_INSTALLER_SID = "s-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464";
const WINDOWS_CREATOR_OWNER_SID = "s-1-3-0";

// Exact Win32 ACCESS_MASK / .NET FileSystemRights bitmasks.
const WIN_RIGHT_READ_DATA = 0x00000001;
const WIN_RIGHT_APPEND_DATA = 0x00000004; // CreateDirectories on directories
const WIN_RIGHT_READ_EA = 0x00000008;
const WIN_RIGHT_EXECUTE = 0x00000020;
const WIN_RIGHT_READ_ATTRIBUTES = 0x00000080;
const WIN_RIGHT_READ_PERMISSIONS = 0x00020000;
const WIN_RIGHT_SYNCHRONIZE = 0x00100000;
const WIN_RIGHT_GENERIC_ALL = 0x10000000;
const WIN_RIGHT_GENERIC_EXECUTE = 0x20000000;
const WIN_RIGHT_GENERIC_READ = 0x80000000;
const WIN_RIGHT_FULL_CONTROL = 0x001f01ff;

// Allowlist of read/traverse-only rights permitted for non-trusted SIDs on ancestor directories.
// Any bit outside this mask (WriteData/CreateFiles, AppendData/CreateDirectories, WriteEA,
// DeleteSubdirectoriesAndFiles, WriteAttributes, Delete, ChangePermissions, TakeOwnership,
// Modify, FullControl, GenericWrite, GenericAll, or unknown access bits) fails closed.
const WIN_SAFE_ANCESTOR_NON_TRUSTED_RIGHTS =
  (WIN_RIGHT_READ_DATA |
    WIN_RIGHT_READ_EA |
    WIN_RIGHT_EXECUTE |
    WIN_RIGHT_READ_ATTRIBUTES |
    WIN_RIGHT_READ_PERMISSIONS |
    WIN_RIGHT_SYNCHRONIZE |
    WIN_RIGHT_GENERIC_EXECUTE |
    WIN_RIGHT_GENERIC_READ) >>>
  0;

// On a Windows drive root (e.g. C:\), standard Windows ACLs also grant Authenticated Users / Users
// CreateDirectories/AppendData (0x4) to create new top-level folders, which cannot rename, delete,
// or replace existing children or modify the drive root's ACL. Any right permitting deletion,
// renaming, child replacement, or ACL takeover (DeleteSubdirectoriesAndFiles/DELETE_CHILD, Delete,
// ChangePermissions/WRITE_DAC, TakeOwnership/WRITE_OWNER, Modify, FullControl, GenericWrite,
// GenericAll, WriteData, etc.) fails closed.
const WIN_SAFE_DRIVE_ROOT_NON_TRUSTED_RIGHTS =
  (WIN_SAFE_ANCESTOR_NON_TRUSTED_RIGHTS | WIN_RIGHT_APPEND_DATA) >>> 0;

// .NET InheritanceFlags / PropagationFlags
const WIN_INHERIT_CONTAINER = 1; // ContainerInherit (CI)
const WIN_INHERIT_OBJECT = 2; // ObjectInherit (OI)
const WIN_PROP_NO_PROPAGATE = 1; // NoPropagateInherit (NP)
const WIN_PROP_INHERIT_ONLY = 2; // InheritOnly (IO)

const WINDOWS_ACL_PATH_ENV_VAR = "PEEKFEED_ACL_PATH";
const WINDOWS_SD_INSPECT_PS_SCRIPT = [
  "$ErrorActionPreference = 'Stop';",
  `$item = Get-Item -LiteralPath $env:${WINDOWS_ACL_PATH_ENV_VAR} -Force;`,
  "if ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) { exit 2 };",
  "$sd = $item.GetAccessControl([Security.AccessControl.AccessControlSections]::Owner -bor [Security.AccessControl.AccessControlSections]::Access);",
  "$owner = $sd.GetOwner([Security.Principal.SecurityIdentifier]).Value;",
  "$aces = @($sd.GetAccessRules($true, $true, [Security.Principal.SecurityIdentifier]) | ForEach-Object {",
  "  @{",
  "    sid = $_.IdentityReference.Translate([Security.Principal.SecurityIdentifier]).Value;",
  "    type = $_.AccessControlType.ToString();",
  "    rights = [int]$_.FileSystemRights;",
  "    inherited = [bool]$_.IsInherited;",
  "    inheritanceFlags = [int]$_.InheritanceFlags;",
  "    propagationFlags = [int]$_.PropagationFlags;",
  "  }",
  "});",
  "@{ ownerSid = $owner; protected = [bool]$sd.AreAccessRulesProtected; aces = $aces } | ConvertTo-Json -Compress -Depth 4",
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

export interface WindowsTrustedAncestorOptions {
  /** True when inspecting the target control directory itself before lockdown; false for strict ancestors. */
  isTargetDir: boolean;
  /** True when inspecting a Windows local drive-letter root (e.g. `C:\`). */
  isDriveRoot?: boolean;
}

export interface WindowsAceRecord {
  sid: string;
  type: "Allow" | "Deny";
  rights: number;
  inherited: boolean;
  inheritanceFlags: number;
  propagationFlags: number;
}

export interface WindowsSecurityDescriptor {
  ownerSid: string;
  protected: boolean;
  aces: WindowsAceRecord[];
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

function parseWindowsCurrentUserSid(raw: string | Buffer): string {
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
  // Extract ONLY the pure-ASCII SID column; never rely on or compare the display account name.
  const sid = match[2]!.replace(/""/g, '"').trim();
  if (!WINDOWS_SID_RE.test(sid)) {
    throw new Error("Failed to resolve current Windows user SID: invalid account or SID");
  }
  return sid;
}

function resolveWindowsCurrentUserSid(execFile: typeof execFileSync = execFileSync): string {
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
  return parseWindowsCurrentUserSid(raw);
}

async function resolveWindowsCurrentUserSidAsync(
  execFileImpl: WindowsExecFileAsync = defaultWindowsExecFileAsync,
): Promise<string> {
  const whoamiPath = windowsSystemToolPath("whoami");
  let raw: string;
  try {
    raw = await execWindowsToolStdoutAsync(execFileImpl, whoamiPath, ["/user", "/fo", "csv", "/nh"], {
      encoding: "utf8",
      windowsHide: true,
    });
  } catch (err) {
    throw new Error(
      `Failed to resolve current Windows user SID via whoami: ${err instanceof Error ? err.message : String(err)}`,
    );
  }
  return parseWindowsCurrentUserSid(raw);
}

function parseWindowsSecurityDescriptor(raw: string, targetPath: string): WindowsSecurityDescriptor {
  const text = raw.replace(/^\uFEFF/, "").trim();
  if (!text) {
    throw new Error(`Failed to inspect Windows security descriptor on ${targetPath}: empty output`);
  }
  let parsed: unknown;
  try {
    parsed = JSON.parse(text);
  } catch {
    throw new Error(`Failed to inspect Windows security descriptor on ${targetPath}: malformed JSON output`);
  }
  if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
    throw new Error(`Failed to inspect Windows security descriptor on ${targetPath}: unexpected payload`);
  }
  const obj = parsed as Record<string, unknown>;
  const ownerSid = typeof obj.ownerSid === "string" ? obj.ownerSid.trim() : "";
  if (!WINDOWS_SID_RE.test(ownerSid)) {
    throw new Error(`Failed to verify Windows owner SID on ${targetPath}: unexpected owner SID output`);
  }
  if (typeof obj.protected !== "boolean") {
    throw new Error(`Failed to inspect Windows security descriptor on ${targetPath}: missing protected flag`);
  }
  if (!Array.isArray(obj.aces) || obj.aces.length === 0) {
    throw new Error(`Unable to verify Windows ACL for ${targetPath}: no ACE entries found`);
  }

  const aces: WindowsAceRecord[] = [];
  for (const rawAce of obj.aces) {
    if (!rawAce || typeof rawAce !== "object" || Array.isArray(rawAce)) {
      throw new Error(`Malformed Windows ACE entry for ${targetPath}`);
    }
    const rec = rawAce as Record<string, unknown>;
    const sid = typeof rec.sid === "string" ? rec.sid.trim() : "";
    const type = rec.type;
    const rights = rec.rights;
    const inherited = rec.inherited;
    const inheritanceFlags = rec.inheritanceFlags;
    const propagationFlags = rec.propagationFlags;
    if (
      !WINDOWS_SID_RE.test(sid) ||
      (type !== "Allow" && type !== "Deny") ||
      typeof rights !== "number" ||
      !Number.isInteger(rights) ||
      rights < -0x80000000 ||
      rights > 0xffffffff ||
      typeof inherited !== "boolean" ||
      typeof inheritanceFlags !== "number" ||
      !Number.isInteger(inheritanceFlags) ||
      inheritanceFlags < 0 ||
      typeof propagationFlags !== "number" ||
      !Number.isInteger(propagationFlags) ||
      propagationFlags < 0
    ) {
      throw new Error(`Malformed Windows ACE entry for ${targetPath}`);
    }
    aces.push({ sid, type, rights, inherited, inheritanceFlags, propagationFlags });
  }
  return { ownerSid, protected: obj.protected, aces };
}

export function inspectWindowsSecurityDescriptor(
  targetPath: string,
  execFile: typeof execFileSync = execFileSync,
): WindowsSecurityDescriptor {
  if (!targetPath || targetPath.includes("\0")) {
    throw new Error("Invalid Windows control path for security descriptor inspection");
  }
  const powershellPath = windowsSystemToolPath("powershell");
  let raw: string | Buffer;
  try {
    raw = execFile(
      powershellPath,
      ["-NoProfile", "-NonInteractive", "-Command", WINDOWS_SD_INSPECT_PS_SCRIPT],
      {
        encoding: "utf8",
        windowsHide: true,
        stdio: ["ignore", "pipe", "pipe"],
        env: {
          ...process.env,
          [WINDOWS_ACL_PATH_ENV_VAR]: targetPath,
        },
      },
    );
  } catch (err) {
    throw new Error(
      `Failed to verify Windows security descriptor on ${targetPath}: ${err instanceof Error ? err.message : String(err)}`,
    );
  }
  return parseWindowsSecurityDescriptor(String(raw), targetPath);
}

export async function inspectWindowsSecurityDescriptorAsync(
  targetPath: string,
  execFileImpl: WindowsExecFileAsync = defaultWindowsExecFileAsync,
): Promise<WindowsSecurityDescriptor> {
  if (!targetPath || targetPath.includes("\0")) {
    throw new Error("Invalid Windows control path for security descriptor inspection");
  }
  const powershellPath = windowsSystemToolPath("powershell");
  let raw: string;
  try {
    raw = await execWindowsToolStdoutAsync(
      execFileImpl,
      powershellPath,
      ["-NoProfile", "-NonInteractive", "-Command", WINDOWS_SD_INSPECT_PS_SCRIPT],
      {
        encoding: "utf8",
        windowsHide: true,
        env: {
          ...process.env,
          [WINDOWS_ACL_PATH_ENV_VAR]: targetPath,
        },
      },
    );
  } catch (err) {
    throw new Error(
      `Failed to verify Windows security descriptor on ${targetPath}: ${err instanceof Error ? err.message : String(err)}`,
    );
  }
  return parseWindowsSecurityDescriptor(raw, targetPath);
}

function assertWindowsTrustedAncestorDescriptor(
  ancestorPath: string,
  options: WindowsTrustedAncestorOptions,
  userSid: string,
  sd: WindowsSecurityDescriptor,
): void {
  const userSidLower = userSid.toLowerCase();
  const ownerSidLower = sd.ownerSid.toLowerCase();
  const isDriveRoot =
    !options.isTargetDir &&
    (options.isDriveRoot ?? /^[A-Za-z]:[\\/]?$/.test(ancestorPath));
  const trustedSids = new Set(
    options.isTargetDir
      ? [userSidLower, WINDOWS_SYSTEM_SID, WINDOWS_ADMINISTRATORS_SID]
      : [userSidLower, WINDOWS_SYSTEM_SID, WINDOWS_ADMINISTRATORS_SID, WINDOWS_TRUSTED_INSTALLER_SID],
  );

  if (options.isTargetDir) {
    if (ownerSidLower !== userSidLower) {
      throw new Error(
        `Refusing control path owned by non-current Windows SID "${sd.ownerSid}" (expected "${userSid}"): ${ancestorPath}`,
      );
    }
  } else if (!trustedSids.has(ownerSidLower)) {
    throw new Error(
      `Refusing control ${isDriveRoot ? "drive root" : "ancestor"} owned by untrusted Windows SID "${sd.ownerSid}": ${ancestorPath}`,
    );
  }

  const safeNonTrustedRights = isDriveRoot
    ? WIN_SAFE_DRIVE_ROOT_NON_TRUSTED_RIGHTS
    : WIN_SAFE_ANCESTOR_NON_TRUSTED_RIGHTS;

  for (const ace of sd.aces) {
    if (ace.type === "Deny") {
      // A Deny ACE does not grant write/delete/rename rights on an ancestor directory.
      continue;
    }
    const sidLower = ace.sid.toLowerCase();
    if (trustedSids.has(sidLower)) {
      continue;
    }
    if (
      (ace.propagationFlags & WIN_PROP_INHERIT_ONLY) !== 0 &&
      (isDriveRoot || sidLower === WINDOWS_CREATOR_OWNER_SID)
    ) {
      // Inherit-only ACEs do not grant rights on the directory itself (e.g. CREATOR OWNER on
      // system directories, or Windows' default `Authenticated Users:(OI)(CI)(IO)(M)` on `C:\`).
      // Every child directory along the path is independently inspected by the ancestor walk.
      continue;
    }
    const rights = ace.rights >>> 0;
    if ((rights & ~safeNonTrustedRights) !== 0) {
      throw new Error(
        `Refusing control ${options.isTargetDir ? "directory" : isDriveRoot ? "drive root" : "ancestor"} granting unsafe Windows rights (0x${rights.toString(16)}) to untrusted SID "${ace.sid}": ${ancestorPath}`,
      );
    }
  }
}

function verifyWindowsTrustedAncestorDefault(
  ancestorPath: string,
  options: WindowsTrustedAncestorOptions,
  execFile: typeof execFileSync = execFileSync,
  resolvedUserSid?: string,
): void {
  if (!ancestorPath || ancestorPath.includes("\0")) {
    throw new Error("Invalid Windows ancestor path for security descriptor verification");
  }
  const userSid = resolvedUserSid ?? resolveWindowsCurrentUserSid(execFile);
  const sd = inspectWindowsSecurityDescriptor(ancestorPath, execFile);
  assertWindowsTrustedAncestorDescriptor(ancestorPath, options, userSid, sd);
}

export function verifyWindowsTrustedAncestor(
  ancestorPath: string,
  options: WindowsTrustedAncestorOptions = { isTargetDir: false },
  execFile: typeof execFileSync = execFileSync,
  resolvedUserSid?: string,
): void {
  verifyWindowsTrustedAncestorDefault(ancestorPath, options, execFile, resolvedUserSid);
}

export async function verifyWindowsTrustedAncestorAsync(
  ancestorPath: string,
  options: WindowsTrustedAncestorOptions = { isTargetDir: false },
  execFileImpl: WindowsExecFileAsync = defaultWindowsExecFileAsync,
  resolvedUserSid?: string,
): Promise<void> {
  if (!ancestorPath || ancestorPath.includes("\0")) {
    throw new Error("Invalid Windows ancestor path for security descriptor verification");
  }
  const userSid = resolvedUserSid ?? (await resolveWindowsCurrentUserSidAsync(execFileImpl));
  const sd = await inspectWindowsSecurityDescriptorAsync(ancestorPath, execFileImpl);
  assertWindowsTrustedAncestorDescriptor(ancestorPath, options, userSid, sd);
}

function assertWindowsPrivateAclDescriptor(
  targetPath: string,
  options: WindowsPrivateAclOptions,
  userSid: string,
  sd: WindowsSecurityDescriptor,
): void {
  const userSidLower = userSid.toLowerCase();

  if (sd.ownerSid.toLowerCase() !== userSidLower) {
    throw new Error(
      `Refusing control path owned by non-current Windows SID "${sd.ownerSid}" (expected "${userSid}"): ${targetPath}`,
    );
  }
  if (!sd.protected) {
    throw new Error(`Refusing control path with unprotected Windows DACL inheritance: ${targetPath}`);
  }

  const allowedSids = new Set([userSidLower, WINDOWS_SYSTEM_SID, WINDOWS_ADMINISTRATORS_SID]);
  let hasRequiredGrant = false;

  for (const ace of sd.aces) {
    const sidLower = ace.sid.toLowerCase();
    if (!allowedSids.has(sidLower)) {
      throw new Error(`Refusing control path with unauthorized Windows ACL SID "${ace.sid}": ${targetPath}`);
    }
    if (ace.inherited || ace.type !== "Allow" || (ace.propagationFlags & WIN_PROP_INHERIT_ONLY) !== 0) {
      throw new Error(`Refusing control path with inherited, inherit-only, or deny Windows ACE: ${targetPath}`);
    }
    if (sidLower === userSidLower) {
      const rights = ace.rights >>> 0;
      const hasFullControl =
        (rights & WIN_RIGHT_FULL_CONTROL) === WIN_RIGHT_FULL_CONTROL ||
        (rights & WIN_RIGHT_GENERIC_ALL) !== 0;
      if (options.isDirectory) {
        const hasOiCi =
          (ace.inheritanceFlags & (WIN_INHERIT_CONTAINER | WIN_INHERIT_OBJECT)) ===
            (WIN_INHERIT_CONTAINER | WIN_INHERIT_OBJECT) &&
          (ace.propagationFlags & WIN_PROP_NO_PROPAGATE) === 0;
        if (hasFullControl && hasOiCi) {
          hasRequiredGrant = true;
        }
      } else if (hasFullControl) {
        hasRequiredGrant = true;
      }
    }
  }

  if (!hasRequiredGrant) {
    throw new Error(`Control path Windows ACL missing required current-user full-control grant: ${targetPath}`);
  }
}

function verifyWindowsPrivateAclDefault(
  targetPath: string,
  options: WindowsPrivateAclOptions,
  execFile: typeof execFileSync = execFileSync,
  resolvedUserSid?: string,
): void {
  if (!targetPath || targetPath.includes("\0")) {
    throw new Error("Invalid Windows control path for ACL verification");
  }
  const userSid = resolvedUserSid ?? resolveWindowsCurrentUserSid(execFile);
  const sd = inspectWindowsSecurityDescriptor(targetPath, execFile);
  assertWindowsPrivateAclDescriptor(targetPath, options, userSid, sd);
}

export function verifyWindowsPrivateAcl(
  targetPath: string,
  options: WindowsPrivateAclOptions,
  execFile: typeof execFileSync = execFileSync,
  resolvedUserSid?: string,
): void {
  verifyWindowsPrivateAclDefault(targetPath, options, execFile, resolvedUserSid);
}

export async function verifyWindowsPrivateAclAsync(
  targetPath: string,
  options: WindowsPrivateAclOptions,
  execFileImpl: WindowsExecFileAsync = defaultWindowsExecFileAsync,
  resolvedUserSid?: string,
): Promise<void> {
  if (!targetPath || targetPath.includes("\0")) {
    throw new Error("Invalid Windows control path for ACL verification");
  }
  const userSid = resolvedUserSid ?? (await resolveWindowsCurrentUserSidAsync(execFileImpl));
  const sd = await inspectWindowsSecurityDescriptorAsync(targetPath, execFileImpl);
  assertWindowsPrivateAclDescriptor(targetPath, options, userSid, sd);
}

function enforceWindowsPrivateAclDefault(
  targetPath: string,
  options: WindowsPrivateAclOptions,
  execFile: typeof execFileSync = execFileSync,
  resolvedUserSid?: string,
): void {
  if (!targetPath || targetPath.includes("\0")) {
    throw new Error("Invalid Windows control path for ACL enforcement");
  }
  const userSid = resolvedUserSid ?? resolveWindowsCurrentUserSid(execFile);
  // Verify ownership (and non-reparse-point status) BEFORE invoking mutating icacls
  // so an owner-mismatch or reparse-point error never leaves an existing path's DACL modified.
  const preSd = inspectWindowsSecurityDescriptor(targetPath, execFile);
  if (preSd.ownerSid.toLowerCase() !== userSid.toLowerCase()) {
    throw new Error(
      `Refusing control path owned by non-current Windows SID "${preSd.ownerSid}" (expected "${userSid}"): ${targetPath}`,
    );
  }
  const icaclsPath = windowsSystemToolPath("icacls");
  const grantSpec = options.isDirectory ? `*${userSid}:(OI)(CI)F` : `*${userSid}:F`;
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
  verifyWindowsPrivateAclDefault(targetPath, options, execFile, userSid);
}

export function enforceWindowsPrivateAcl(
  targetPath: string,
  options: WindowsPrivateAclOptions,
  execFile: typeof execFileSync = execFileSync,
  resolvedUserSid?: string,
): void {
  enforceWindowsPrivateAclDefault(targetPath, options, execFile, resolvedUserSid);
}

export async function enforceWindowsPrivateAclAsync(
  targetPath: string,
  options: WindowsPrivateAclOptions,
  execFileImpl: WindowsExecFileAsync = defaultWindowsExecFileAsync,
  resolvedUserSid?: string,
): Promise<void> {
  if (!targetPath || targetPath.includes("\0")) {
    throw new Error("Invalid Windows control path for ACL enforcement");
  }
  const userSid = resolvedUserSid ?? (await resolveWindowsCurrentUserSidAsync(execFileImpl));
  // Verify ownership (and non-reparse-point status) BEFORE invoking mutating icacls
  // so an owner-mismatch or reparse-point error never leaves an existing path's DACL modified.
  const preSd = await inspectWindowsSecurityDescriptorAsync(targetPath, execFileImpl);
  if (preSd.ownerSid.toLowerCase() !== userSid.toLowerCase()) {
    throw new Error(
      `Refusing control path owned by non-current Windows SID "${preSd.ownerSid}" (expected "${userSid}"): ${targetPath}`,
    );
  }
  const icaclsPath = windowsSystemToolPath("icacls");
  const grantSpec = options.isDirectory ? `*${userSid}:(OI)(CI)F` : `*${userSid}:F`;
  try {
    await execWindowsToolStdoutAsync(
      execFileImpl,
      icaclsPath,
      [targetPath, "/L", "/inheritance:r", "/grant:r", grantSpec],
      {
        encoding: "utf8",
        windowsHide: true,
      },
    );
  } catch (err) {
    throw new Error(
      `Failed to enforce private Windows ACL on ${targetPath}: ${err instanceof Error ? err.message : String(err)}`,
    );
  }
  await verifyWindowsPrivateAclAsync(targetPath, options, execFileImpl, userSid);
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
  verifyWindowsPrivateAcl?: (targetPath: string, options: WindowsPrivateAclOptions) => void;
  verifyWindowsTrustedAncestor?: (ancestorPath: string, options: WindowsTrustedAncestorOptions) => void;
}

export type ControlFilePublicationStage =
  | "before-stage"
  | "before-secret-write"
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
  /** Test seam invoked right before re-verifying directory/ancestor trust at each publication/cleanup stage. */
  onPublicationStage?: (stage: ControlFilePublicationStage, context: ControlFilePublicationStageContext) => void;
}

interface VerifiedControlDir {
  dir: string;
  dev: number;
  ino: number;
}

function assertVerifiedControlDir(
  expected: VerifiedControlDir,
  ops?: ControlFileFsDeps,
  resolveWinUserSid?: () => string,
): Stats {
  const fsLstat = ops?.lstatSync ?? lstatSync;
  const fsOpen = ops?.openSync ?? openSync;
  const fsFstat = ops?.fstatSync ?? fstatSync;
  const fsClose = ops?.closeSync ?? closeSync;
  const platform = ops?.platform ?? process.platform;
  const uid = currentUid();

  if (platform === "win32") {
    const getWinUserSid = resolveWinUserSid ?? createWindowsUserSidResolver(ops?.execFileSync);
    assertTrustedAncestors(expected.dir, {
      lstatSync: fsLstat,
      platform,
      allowMissing: false,
      checkTargetDir: false,
      execFileSync: ops?.execFileSync,
      verifyWindowsTrustedAncestor: ops?.verifyWindowsTrustedAncestor,
      resolveWindowsUserSid: getWinUserSid,
    });
    if (ops?.verifyWindowsPrivateAcl) {
      ops.verifyWindowsPrivateAcl(expected.dir, { isDirectory: true });
    } else {
      verifyWindowsPrivateAclDefault(expected.dir, { isDirectory: true }, ops?.execFileSync, getWinUserSid());
    }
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

  assertTrustedAncestors(expected.dir, { lstatSync: fsLstat, platform, allowMissing: false });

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
  resolveWinUserSid?: () => string,
): void {
  const fsLstat = ops?.lstatSync ?? lstatSync;
  const fsUnlink = ops?.unlinkSync ?? unlinkSync;
  assertVerifiedControlDir(verifiedDir, ops, resolveWinUserSid);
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
  const getWinUserSid = createWindowsUserSidResolver(ops?.execFileSync);
  const winEnforceAcl =
    ops?.enforceWindowsPrivateAcl ??
    ((targetPath: string, aclOpts: WindowsPrivateAclOptions) =>
      enforceWindowsPrivateAclDefault(targetPath, aclOpts, ops?.execFileSync, getWinUserSid()));

  const abs = resolve(dirPath);
  assertTrustedAncestors(abs, {
    lstatSync: fsLstat,
    platform,
    allowMissing: true,
    execFileSync: ops?.execFileSync,
    verifyWindowsTrustedAncestor: ops?.verifyWindowsTrustedAncestor,
    resolveWindowsUserSid: getWinUserSid,
  });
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
  let createdByUs = false;
  if (!stat) {
    try {
      fsMkdir(abs, { mode: 0o700 });
      createdByUs = true;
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
    // Re-verify ancestors & lstat, lock down & verify a strict SID-based private ACL (fail closed),
    // and re-verify afterwards that neither ancestors nor the directory changed to untrusted/reparse targets.
    assertTrustedAncestors(abs, {
      lstatSync: fsLstat,
      platform,
      allowMissing: false,
      execFileSync: ops?.execFileSync,
      verifyWindowsTrustedAncestor: ops?.verifyWindowsTrustedAncestor,
      resolveWindowsUserSid: getWinUserSid,
    });
    const preAclStat = fsLstat(abs);
    if (preAclStat.isSymbolicLink() || !preAclStat.isDirectory()) {
      throw new Error(`Control directory must be a non-symlink directory: ${abs}`);
    }
    if (preAclStat.dev !== stat.dev || preAclStat.ino !== stat.ino) {
      throw new Error(`Control directory changed during verification: ${abs}`);
    }
    winEnforceAcl(abs, { isDirectory: true });
    assertTrustedAncestors(abs, {
      lstatSync: fsLstat,
      platform,
      allowMissing: false,
      checkTargetDir: false,
      execFileSync: ops?.execFileSync,
      verifyWindowsTrustedAncestor: ops?.verifyWindowsTrustedAncestor,
      resolveWindowsUserSid: getWinUserSid,
    });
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
    // Strip inherited special bits (e.g., parent setgid) on directories we newly created
    // so subsequent strict 0700 checks succeed, while leaving pre-existing 02700 dirs intact.
    const modeMask = createdByUs ? 0o7777 : 0o777;
    if ((fdStat.mode & modeMask) !== 0o700) {
      fsFchmod(fd, 0o700);
      fdStat = fsFstat(fd);
      if (!fdStat.isDirectory() || (fdStat.mode & modeMask) !== 0o700) {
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
      (postStat.mode & modeMask) !== 0o700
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
  resolveWinUserSid?: () => string,
): { stat: Stats; record?: LauncherControlRecord } | undefined {
  const fsLstat = ops?.lstatSync ?? lstatSync;
  const fsOpen = ops?.openSync ?? openSync;
  const fsFstat = ops?.fstatSync ?? fstatSync;
  const fsClose = ops?.closeSync ?? closeSync;
  const platform = ops?.platform ?? process.platform;
  const getWinUserSid = resolveWinUserSid ?? createWindowsUserSidResolver(ops?.execFileSync);
  const winVerifyAcl =
    ops?.verifyWindowsPrivateAcl ??
    ((targetPath: string, aclOpts: WindowsPrivateAclOptions) =>
      verifyWindowsPrivateAclDefault(targetPath, aclOpts, ops?.execFileSync, getWinUserSid()));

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
    const getWinUserSid = createWindowsUserSidResolver(ops?.execFileSync);

    const absPath = resolve(filePath);
    const dir = dirname(absPath);
    assertTrustedAncestors(dir, {
      lstatSync: fsLstat,
      platform,
      allowMissing: false,
      checkTargetDir: platform !== "win32",
      execFileSync: ops?.execFileSync,
      verifyWindowsTrustedAncestor: ops?.verifyWindowsTrustedAncestor,
      resolveWindowsUserSid: getWinUserSid,
    });
    const dirStat = fsLstat(dir);
    if (dirStat.isSymbolicLink() || !dirStat.isDirectory()) return undefined;
    const uid = currentUid();
    if (platform !== "win32" && uid !== undefined && dirStat.uid !== uid) return undefined;
    if (platform !== "win32" && (dirStat.mode & 0o777) !== 0o700) return undefined;
    const verifiedDir: VerifiedControlDir = { dir, dev: dirStat.dev, ino: dirStat.ino };
    assertVerifiedControlDir(verifiedDir, ops, getWinUserSid);

    const inspected = inspectExistingFile(absPath, ops, getWinUserSid);
    assertVerifiedControlDir(verifiedDir, ops, getWinUserSid);
    if (!inspected?.record) return undefined;
    if (!isProcessAlive(inspected.record.pid)) return undefined;
    return inspected.record;
  } catch {
    return undefined;
  }
}

const MAX_RECLAIM_GENERATIONS = 64;
const MAX_RECLAIM_VANISH_RETRIES = 4;
const MAX_RECLAIM_LOCK_BYTES = 4096;

interface ReclaimLockMetadata {
  pid: number;
  owner: string;
  deadDev: number;
  deadIno: number;
  gen: number;
  createdAt: number;
}

function reclaimLockPathForGen(dir: string, deadDev: number, deadIno: number, gen: number): string {
  return gen === 0
    ? join(dir, `.reclaim-${deadDev}-${deadIno}.lock`)
    : join(dir, `.reclaim-${deadDev}-${deadIno}.${gen}.lock`);
}

function parseReclaimLockPid(
  raw: string,
  expectedDeadDev: number,
  expectedDeadIno: number,
  expectedGen: number,
): number | undefined {
  const trimmed = raw.trim();
  if (!trimmed) return undefined;
  if (trimmed.startsWith("{")) {
    let parsed: unknown;
    try {
      parsed = JSON.parse(trimmed);
    } catch {
      return undefined;
    }
    if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) return undefined;
    const obj = parsed as Partial<ReclaimLockMetadata>;
    if (
      typeof obj.pid !== "number" ||
      !Number.isSafeInteger(obj.pid) ||
      obj.pid <= 0 ||
      typeof obj.owner !== "string" ||
      obj.owner.length === 0 ||
      obj.deadDev !== expectedDeadDev ||
      obj.deadIno !== expectedDeadIno ||
      obj.gen !== expectedGen
    ) {
      return undefined;
    }
    return obj.pid;
  }
  // Backward-compatible legacy plain-PID lock format (`"<pid>\n"`), gen 0 only.
  if (expectedGen === 0 && /^[1-9]\d{0,9}$/.test(trimmed)) {
    const pid = Number(trimmed);
    if (Number.isSafeInteger(pid) && pid > 0) return pid;
  }
  return undefined;
}

type InspectedReclaimLock =
  | { status: "missing" }
  | { status: "dead"; pid: number; dev: number; ino: number }
  | { status: "alive"; pid: number; dev: number; ino: number };

function inspectReclaimLockFile(
  lockPath: string,
  expectedDeadDev: number,
  expectedDeadIno: number,
  expectedGen: number,
  verifiedDir: VerifiedControlDir,
  ops?: ControlFileFsDeps,
  resolveWinUserSid?: () => string,
): InspectedReclaimLock {
  const fsLstat = ops?.lstatSync ?? lstatSync;
  const fsOpen = ops?.openSync ?? openSync;
  const fsFstat = ops?.fstatSync ?? fstatSync;
  const fsClose = ops?.closeSync ?? closeSync;
  const platform = ops?.platform ?? process.platform;
  const getWinUserSid = resolveWinUserSid ?? createWindowsUserSidResolver(ops?.execFileSync);
  const winVerifyAcl =
    ops?.verifyWindowsPrivateAcl ??
    ((targetPath: string, aclOpts: WindowsPrivateAclOptions) =>
      verifyWindowsPrivateAclDefault(targetPath, aclOpts, ops?.execFileSync, getWinUserSid()));

  assertVerifiedControlDir(verifiedDir, ops, getWinUserSid);

  let pathStat: Stats;
  try {
    pathStat = fsLstat(lockPath);
  } catch (err) {
    if ((err as NodeJS.ErrnoException)?.code === "ENOENT") return { status: "missing" };
    throw err;
  }
  if (pathStat.isSymbolicLink() || !pathStat.isFile()) {
    throw new Error(`Refusing symlink or non-regular reclaim lock file: ${lockPath}`);
  }
  const uid = currentUid();
  if (platform !== "win32" && uid !== undefined && pathStat.uid !== uid) {
    throw new Error(`Reclaim lock owner mismatch: ${lockPath}`);
  }

  let fd: number | undefined;
  let fdStat: Stats;
  let raw: string;
  try {
    try {
      fd = fsOpen(lockPath, constants.O_RDONLY | (constants.O_NONBLOCK ?? 0) | (constants.O_NOFOLLOW ?? 0));
    } catch (err) {
      if ((err as NodeJS.ErrnoException)?.code === "ENOENT") return { status: "missing" };
      throw err;
    }
    fdStat = fsFstat(fd);
    if (!fdStat.isFile() || fdStat.dev !== pathStat.dev || fdStat.ino !== pathStat.ino) {
      throw new Error(`Reclaim lock file changed during inspection: ${lockPath}`);
    }
    if (platform !== "win32") {
      if (uid !== undefined && fdStat.uid !== uid) {
        throw new Error(`Reclaim lock owner mismatch: ${lockPath}`);
      }
      if ((fdStat.mode & 0o777) !== 0o600) {
        throw new Error(`Refusing reclaim lock file without mode 0600: ${lockPath}`);
      }
    } else {
      winVerifyAcl(lockPath, { isDirectory: false });
      const postAclStat = fsLstat(lockPath);
      if (
        postAclStat.isSymbolicLink() ||
        !postAclStat.isFile() ||
        postAclStat.dev !== fdStat.dev ||
        postAclStat.ino !== fdStat.ino
      ) {
        throw new Error(`Reclaim lock file changed during ACL verification: ${lockPath}`);
      }
    }
    if (fdStat.size > MAX_RECLAIM_LOCK_BYTES) {
      throw new Error(`Refusing oversized reclaim lock file: ${lockPath}`);
    }
    raw = readFileSync(fd, "utf8");
  } finally {
    if (fd !== undefined) {
      try {
        fsClose(fd);
      } catch {
        // ignore
      }
    }
  }

  const pid = parseReclaimLockPid(raw, expectedDeadDev, expectedDeadIno, expectedGen);
  if (pid === undefined) {
    throw new Error(`Refusing invalid reclaim lock file: ${lockPath}`);
  }
  if (isProcessAlive(pid)) {
    return { status: "alive", pid, dev: fdStat.dev, ino: fdStat.ino };
  }
  return { status: "dead", pid, dev: fdStat.dev, ino: fdStat.ino };
}

function tryPublishReclaimLockGeneration(
  verifiedDir: VerifiedControlDir,
  lockPath: string,
  deadDev: number,
  deadIno: number,
  gen: number,
  ops?: ControlFileFsDeps,
  resolveWinUserSid?: () => string,
): { acquired: true; dev: number; ino: number } | { acquired: false } {
  const fsLstat = ops?.lstatSync ?? lstatSync;
  const fsOpen = ops?.openSync ?? openSync;
  const fsWriteFile = ops?.writeFileSync ?? writeFileSync;
  const fsFchmod = ops?.fchmodSync ?? fchmodSync;
  const fsFstat = ops?.fstatSync ?? fstatSync;
  const fsClose = ops?.closeSync ?? closeSync;
  const fsLink = ops?.linkSync ?? linkSync;
  const platform = ops?.platform ?? process.platform;
  const getWinUserSid = resolveWinUserSid ?? createWindowsUserSidResolver(ops?.execFileSync);
  const winEnforceAcl =
    ops?.enforceWindowsPrivateAcl ??
    ((targetPath: string, aclOpts: WindowsPrivateAclOptions) =>
      enforceWindowsPrivateAclDefault(targetPath, aclOpts, ops?.execFileSync, getWinUserSid()));

  const { dir } = verifiedDir;
  const owner = randomBytes(8).toString("hex");
  const lockStage = join(dir, `.reclaim-stage-${process.pid}-${owner}.tmp`);
  const createFlags =
    constants.O_WRONLY |
    constants.O_CREAT |
    constants.O_EXCL |
    (constants.O_NOFOLLOW ?? 0);

  assertVerifiedControlDir(verifiedDir, ops, getWinUserSid);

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
      assertVerifiedControlDir(verifiedDir, ops, getWinUserSid);
      winEnforceAcl(lockStage, { isDirectory: false });
      assertVerifiedControlDir(verifiedDir, ops, getWinUserSid);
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
    const metadata: ReclaimLockMetadata = {
      pid: process.pid,
      owner,
      deadDev,
      deadIno,
      gen,
      createdAt: Date.now(),
    };
    fsWriteFile(fd, `${JSON.stringify(metadata)}\n`, "utf8");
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
        safeUnlinkVerifiedFile(lockStage, { dev: lockDev, ino: lockIno }, verifiedDir, ops, getWinUserSid);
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
    assertVerifiedControlDir(verifiedDir, ops, getWinUserSid);
    const stageStat = fsLstat(lockStage);
    if (stageStat.isSymbolicLink() || !stageStat.isFile() || stageStat.dev !== lockDev || stageStat.ino !== lockIno) {
      throw new Error(`Reclaim lock staging file changed before link: ${lockStage}`);
    }
    // Atomic no-replace publication for (deadDev, deadIno, gen): at most ONE reclaimer
    // can ever win `lockPath`. A concurrent reclaimer gets EEXIST without ever unlinking it.
    fsLink(lockStage, lockPath);
    return { acquired: true, dev: lockDev!, ino: lockIno! };
  } catch (err) {
    if ((err as NodeJS.ErrnoException)?.code === "EEXIST") {
      return { acquired: false };
    }
    throw err;
  } finally {
    if (lockDev !== undefined && lockIno !== undefined) {
      try {
        safeUnlinkVerifiedFile(lockStage, { dev: lockDev, ino: lockIno }, verifiedDir, ops, getWinUserSid);
      } catch {
        // ignore
      }
    }
  }
}

/**
 * Ownership-checked monotonic-generation per-inode reclaim lock:
 * - Generation 0 uses `.reclaim-<dev>-<ino>.lock`; subsequent generations use `.reclaim-<dev>-<ino>.<gen>.lock`.
 * - A live owner at generation `g` causes immediate fail-closed contention without unlinking its lock (M11).
 * - A crashed/dead owner at generation `g` (verified dead PID while target control-file inode still matches)
 *   is never raced on unlink; instead callers advance monotonically to `g + 1` where atomic `linkSync`
 *   elects at most one superseding reclaimer. Superseded dead locks are cleaned up by exact verified inode
 *   only after the stale control file has been replaced.
 */
function acquirePerInodeReclaimLock(
  verifiedDir: VerifiedControlDir,
  absPath: string,
  deadDev: number,
  deadIno: number,
  ops?: ControlFileFsDeps,
  resolveWinUserSid?: () => string,
): (reclaimCompleted: boolean) => void {
  const getWinUserSid = resolveWinUserSid ?? createWindowsUserSidResolver(ops?.execFileSync);
  const { dir } = verifiedDir;
  const supersededDeadLocks: Array<{ path: string; dev: number; ino: number }> = [];
  let gen = 0;
  let vanishRetries = 0;

  while (gen < MAX_RECLAIM_GENERATIONS) {
    const lockPath = reclaimLockPathForGen(dir, deadDev, deadIno, gen);
    const attempt = tryPublishReclaimLockGeneration(
      verifiedDir,
      lockPath,
      deadDev,
      deadIno,
      gen,
      ops,
      getWinUserSid,
    );
    if (attempt.acquired) {
      const ownedLockDev = attempt.dev;
      const ownedLockIno = attempt.ino;
      return (reclaimCompleted: boolean) => {
        if (reclaimCompleted) {
          for (let i = supersededDeadLocks.length - 1; i >= 0; i--) {
            const deadLock = supersededDeadLocks[i]!;
            try {
              safeUnlinkVerifiedFile(
                deadLock.path,
                { dev: deadLock.dev, ino: deadLock.ino },
                verifiedDir,
                ops,
                getWinUserSid,
              );
            } catch {
              // ignore
            }
          }
        }
        try {
          safeUnlinkVerifiedFile(
            lockPath,
            { dev: ownedLockDev, ino: ownedLockIno },
            verifiedDir,
            ops,
            getWinUserSid,
          );
        } catch {
          // ignore
        }
      };
    }

    const inspected = inspectReclaimLockFile(
      lockPath,
      deadDev,
      deadIno,
      gen,
      verifiedDir,
      ops,
      getWinUserSid,
    );

    // Re-verify the stale control file still points to the exact dead inode before retrying or superseding.
    assertVerifiedControlDir(verifiedDir, ops, getWinUserSid);
    const currentTarget = inspectExistingFile(absPath, ops, getWinUserSid);
    if (!currentTarget || currentTarget.stat.dev !== deadDev || currentTarget.stat.ino !== deadIno) {
      throw new Error(`Control file changed during reclamation: ${absPath}`);
    }
    if (currentTarget.record && isProcessAlive(currentTarget.record.pid)) {
      throw new Error(`Another peekfeed launcher (pid ${currentTarget.record.pid}) already owns ${absPath}`);
    }

    if (inspected.status === "missing") {
      vanishRetries += 1;
      if (vanishRetries > MAX_RECLAIM_VANISH_RETRIES) {
        throw new Error(`Another peekfeed launcher is currently reclaiming stale control file ${lockPath}`);
      }
      continue;
    }

    if (inspected.status === "alive") {
      throw new Error(`Another peekfeed launcher is currently reclaiming stale control file ${lockPath}`);
    }

    // Verified dead owner at generation `gen`: keep `lockPath` intact while stale target exists
    // and advance monotonically to `gen + 1`.
    supersededDeadLocks.push({ path: lockPath, dev: inspected.dev, ino: inspected.ino });
    gen += 1;
  }

  throw new Error(`Exceeded maximum reclaim lock generations for stale control file ${absPath}`);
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
  const getWinUserSid = createWindowsUserSidResolver(ops?.execFileSync);
  const winEnforceAcl =
    ops?.enforceWindowsPrivateAcl ??
    ((targetPath: string, aclOpts: WindowsPrivateAclOptions) =>
      enforceWindowsPrivateAclDefault(targetPath, aclOpts, ops?.execFileSync, getWinUserSid()));
  const winVerifyAcl =
    ops?.verifyWindowsPrivateAcl ??
    ((targetPath: string, aclOpts: WindowsPrivateAclOptions) =>
      verifyWindowsPrivateAclDefault(targetPath, aclOpts, ops?.execFileSync, getWinUserSid()));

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
  assertVerifiedControlDir(verifiedDir, ops, getWinUserSid);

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
      // Enforce and verify a strict SID-based private ACL on the empty staging file
      // BEFORE writing controlSecret (in addition to inheriting `(OI)(CI)F` from `dir`).
      assertVerifiedControlDir(verifiedDir, ops, getWinUserSid);
      winEnforceAcl(stagingPath, { isDirectory: false });
      ops?.onPublicationStage?.("before-secret-write", { dir, targetPath: absPath, stagingPath });
      assertVerifiedControlDir(verifiedDir, ops, getWinUserSid);
      const postAclStat = fsLstat(stagingPath);
      if (
        postAclStat.isSymbolicLink() ||
        !postAclStat.isFile() ||
        postAclStat.dev !== st.dev ||
        postAclStat.ino !== st.ino
      ) {
        throw new Error("Control staging file changed during ACL enforcement");
      }
    } else {
      ops?.onPublicationStage?.("before-secret-write", { dir, targetPath: absPath, stagingPath });
      assertVerifiedControlDir(verifiedDir, ops);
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
        safeUnlinkVerifiedFile(stagingPath, { dev: stagedDev, ino: stagedIno }, verifiedDir, ops, getWinUserSid);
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
    assertVerifiedControlDir(verifiedDir, ops, getWinUserSid);
    if (platform === "win32") {
      winVerifyAcl(stagingPath, { isDirectory: false });
    }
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
      assertVerifiedControlDir(verifiedDir, ops, getWinUserSid);
      const existing = inspectExistingFile(absPath, ops, getWinUserSid);
      if (!existing) {
        // Vanished between EEXIST and inspect; attempt one clean atomic link.
        assertReadyToLink();
        fsLink(stagingPath, absPath);
      } else {
        if (existing.record && isProcessAlive(existing.record.pid)) {
          throw new Error(`Another peekfeed launcher (pid ${existing.record.pid}) already owns ${absPath}`);
        }
        const releaseLock = acquirePerInodeReclaimLock(
          verifiedDir,
          absPath,
          existing.stat.dev,
          existing.stat.ino,
          ops,
          getWinUserSid,
        );
        let reclaimCompleted = false;
        try {
          // Re-verify dir identity and absPath still points to the exact dead inode we locked before unlinking.
          assertVerifiedControlDir(verifiedDir, ops, getWinUserSid);
          const current = inspectExistingFile(absPath, ops, getWinUserSid);
          if (current) {
            if (current.stat.dev !== existing.stat.dev || current.stat.ino !== existing.stat.ino) {
              throw new Error(`Control file changed during reclamation: ${absPath}`);
            }
            if (current.record && isProcessAlive(current.record.pid)) {
              throw new Error(`Another peekfeed launcher (pid ${current.record.pid}) already owns ${absPath}`);
            }
            ops?.onPublicationStage?.("before-reclaim-unlink", { dir, targetPath: absPath, stagingPath });
            assertVerifiedControlDir(verifiedDir, ops, getWinUserSid);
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
          reclaimCompleted = true;
        } finally {
          releaseLock(reclaimCompleted);
        }
      }
    }
  } finally {
    try {
      ops?.onPublicationStage?.("before-stage-cleanup", { dir, targetPath: absPath, stagingPath });
      safeUnlinkVerifiedFile(stagingPath, { dev: writtenDev, ino: writtenIno }, verifiedDir, ops, getWinUserSid);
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
    const getWinUserSid = createWindowsUserSidResolver(ops?.execFileSync);
    ops?.onPublicationStage?.("before-remove", { dir, targetPath: absPath });
    assertTrustedAncestors(dir, {
      lstatSync: fsLstat,
      platform,
      allowMissing: false,
      checkTargetDir: platform !== "win32",
      execFileSync: ops?.execFileSync,
      verifyWindowsTrustedAncestor: ops?.verifyWindowsTrustedAncestor,
      resolveWindowsUserSid: getWinUserSid,
    });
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
    assertVerifiedControlDir(verifiedDir, ops, getWinUserSid);
    const st = fsLstat(absPath);
    if (st.isSymbolicLink() || !st.isFile()) return;
    if (expected?.dev !== undefined && st.dev !== expected.dev) return;
    if (expected?.ino !== undefined && st.ino !== expected.ino) return;
    if (expected?.controlSecret !== undefined) {
      const inspected = inspectExistingFile(absPath, ops, getWinUserSid);
      if (inspected?.record?.controlSecret !== expected.controlSecret) return;
    }
    assertVerifiedControlDir(verifiedDir, ops, getWinUserSid);
    const finalSt = fsLstat(absPath);
    if (finalSt.isSymbolicLink() || !finalSt.isFile() || finalSt.dev !== st.dev || finalSt.ino !== st.ino) {
      return;
    }
    fsUnlink(absPath);
  } catch {
    // Already removed, changed, or inaccessible.
  }
}
