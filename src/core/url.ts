/**
 * Normalizes a base HTTP(S) URL by trimming whitespace and collapsing a root-only
 * pathname (`/` or `///`) to `""`, while preserving non-root pathnames (including
 * meaningful trailing slashes such as `/room/`), `url.search` (including query values
 * ending in `/`), and `url.hash` verbatim.
 *
 * Slash boundaries are normalized when joining sub-endpoints via `appendUrlPath`.
 *
 * Examples:
 * - normalizeBaseUrl("https://demo.example.test/") -> "https://demo.example.test"
 * - normalizeBaseUrl("https://demo.example.test/room/") -> "https://demo.example.test/room/"
 * - normalizeBaseUrl("https://demo.example.test?route=team/") -> "https://demo.example.test?route=team/"
 * - normalizeBaseUrl("https://demo.example.test/room/?sig=fixture") -> "https://demo.example.test/room/?sig=fixture"
 */
export function normalizeBaseUrl(rawUrl: string): string {
  const trimmed = rawUrl.trim();
  try {
    const url = new URL(trimmed);
    if (url.protocol !== "http:" && url.protocol !== "https:") {
      return trimmed.replace(/\/+$/, "");
    }
    const normalizedPath = /^\/+$/.test(url.pathname) ? "" : url.pathname;
    return `${url.origin}${normalizedPath}${url.search}${url.hash}`;
  } catch {
    return trimmed.replace(/\/+$/, "");
  }
}

/**
 * Formats an HTTP(S) URL for logs/banners by keeping only the scheme + host (+ optional port),
 * omitting userinfo, path, query string, and fragment so routing tokens or signatures never leak.
 */
export function formatSafeUrlForLog(rawUrl: string): string {
  const trimmed = rawUrl.trim();
  try {
    const url = new URL(trimmed);
    if ((url.protocol === "http:" || url.protocol === "https:") && url.origin !== "null") {
      return url.origin;
    }
  } catch {
    // Fall through to redacted placeholder for malformed or non-HTTP(S) URLs.
  }
  return "[redacted-url]";
}

export type ShellKind = "posix" | "powershell" | "cmd";

export interface ShellCommandVariants {
  posix: string;
  powershell: string;
  cmd: string;
}

/**
 * Characters that are passed literally without quoting across POSIX sh/bash/zsh,
 * Windows PowerShell, and Windows cmd.exe (no whitespace, quotes, `?`, `&`, `=`, `%`,
 * `$`, `!`, `^`, `;`, `|`, `<`, `>`, `(`, `)`, `*`, `~`, `#`, `,`, `\`, or `@`).
 */
const SAFE_UNQUOTED_CROSS_SHELL_ARG_RE = /^[A-Za-z0-9_.:/+][A-Za-z0-9_.:/+-]*$/;

/**
 * Returns true if `value` can be passed unquoted as a single literal argument in POSIX sh,
 * PowerShell, and Windows Command Prompt (`cmd.exe`) without shell interpretation.
 */
export function isCrossShellSafeArg(value: string): boolean {
  return SAFE_UNQUOTED_CROSS_SHELL_ARG_RE.test(value);
}

/**
 * POSIX single-quotes a shell argument so metacharacters like `&`, `?`, `;`, `$`, spaces,
 * and quotes are passed literally without shell interpretation.
 */
export function quotePosixShellArg(value: string): string {
  return `'${value.replaceAll("'", "'\\''")}'`;
}

/**
 * PowerShell single-quotes a shell argument so `&`, `?`, `%`, `$`, spaces, and quotes
 * are passed literally (doubling any single-quote delimiter).
 */
export function quotePowerShellArg(value: string): string {
  return `'${value.replace(/['\u2018\u2019\u201a\u201b]/g, "$&$&")}'`;
}

/**
 * Encodes `value` as a PowerShell string expression containing no `!`, `%`, `$`, `` ` ``,
 * `"`, `^`, `\r`, `\n`, or Unicode smart single quotes so it can be embedded inside
 * `powershell -NoProfile -Command "& ..."` and executed identically under Windows
 * `cmd.exe` (`/V:OFF`), `cmd.exe /V:ON` (delayed expansion), Windows PowerShell 5.1, and
 * PowerShell 7 (`pwsh`) without any shell variable expansion or character mutation.
 */
export function formatPowerShellStringExpr(value: string): string {
  if (value.length === 0) {
    return "''";
  }
  const parts: string[] = [];
  let literal = "";
  let hasEncodedChar = false;
  const flushLiteral = () => {
    if (literal.length > 0) {
      parts.push(`'${literal}'`);
      literal = "";
    }
  };
  for (let i = 0; i < value.length; i += 1) {
    const ch = value[i]!;
    const code = value.charCodeAt(i);
    if (ch === "'") {
      literal += "''";
    } else if (
      ch === "!" ||
      ch === '"' ||
      ch === "$" ||
      ch === "%" ||
      ch === "^" ||
      ch === "`" ||
      ch === "\r" ||
      ch === "\n" ||
      code === 0x2018 ||
      code === 0x2019 ||
      code === 0x201a ||
      code === 0x201b
    ) {
      flushLiteral();
      parts.push(`[char]${code}`);
      hasEncodedChar = true;
    } else {
      literal += ch;
    }
  }
  flushLiteral();
  if (!hasEncodedChar) {
    return parts[0]!;
  }
  // Ensure the leftmost operand is always a System.String so PowerShell `+` always performs
  // string concatenation (never `[char] + [char]` integer addition or `[char] + string` cast).
  if (!parts[0]!.startsWith("'")) {
    parts.unshift("''");
  }
  return `(${parts.join(" + ")})`;
}

/**
 * Quotes an argument for interactive Windows Command Prompt (`cmd.exe`) + Win32
 * `CommandLineToArgvW` / CRT argv parsing:
 * - Wraps content in double quotes `"..."` so `&`, `|`, `<`, `>`, `^`, `?`, `=`, `(`, `)`,
 *   `;`, `,`, `'`, and whitespace are treated literally by `cmd.exe`.
 * - Breaks out around `%` as `^%` so `%VAR%` environment expansion cannot trigger on
 *   percent-encoded URL segments (e.g. `%2F`, `%20`, `%PATH%`) while still concatenating
 *   into one argument in `CommandLineToArgvW`.
 * - Breaks out around `"` as `\^"` (doubling any preceding trailing backslashes inside the
 *   closing quote) so `cmd.exe` never toggles out of quoted mode early and the child process
 *   receives a literal `"`.
 *
 * Note on delayed expansion (`cmd /V:ON`): `cmd.exe` has no single raw argument sequence
 * that produces a literal `!` identically under both `/V:OFF` and `/V:ON`. Callers building
 * complete `cmd.exe` commands should use `formatCmdCommand` / `buildShellCommands`, which
 * automatically switches to a delayed-expansion-safe `powershell -NoProfile -Command`
 * wrapper whenever any command argument contains `!`.
 */
export function quoteCmdShellArg(value: string): string {
  if (value.length === 0) {
    return '""';
  }
  let out = "";
  let chunk = "";
  const flushChunk = () => {
    if (!chunk) {
      return;
    }
    let trailingBackslashes = 0;
    for (let i = chunk.length - 1; i >= 0 && chunk[i] === "\\"; i -= 1) {
      trailingBackslashes += 1;
    }
    out += `"${chunk}${"\\".repeat(trailingBackslashes)}"`;
    chunk = "";
  };

  for (let i = 0; i < value.length; i += 1) {
    const ch = value[i]!;
    if (ch === "%") {
      flushChunk();
      out += "^%";
    } else if (ch === '"') {
      flushChunk();
      out += '\\^"';
    } else {
      chunk += ch;
    }
  }
  flushChunk();
  return out;
}

/**
 * Formats an argument for the specified shell, leaving cross-shell-safe values (such as
 * plain `https://host/path` share URLs) unquoted so they work unmodified in POSIX sh,
 * PowerShell, and Windows `cmd.exe`.
 */
export function formatShellArg(value: string, shell: ShellKind = "posix"): string {
  if (isCrossShellSafeArg(value)) {
    return value;
  }
  if (shell === "powershell") {
    return quotePowerShellArg(value);
  }
  if (shell === "cmd") {
    return quoteCmdShellArg(value);
  }
  return quotePosixShellArg(value);
}

function hasUserPowerShellModulePath(env: NodeJS.ProcessEnv): boolean {
  const raw = env.PSModulePath;
  if (!raw) {
    return false;
  }
  const userProfile = env.USERPROFILE?.trim().replace(/[\\/]+$/, "").toLowerCase();
  for (const entry of raw.split(";")) {
    const trimmed = entry.trim();
    if (!trimmed) {
      continue;
    }
    if (/[\\/]Documents[\\/](?:Windows)?PowerShell[\\/]Modules(?:[\\/]|$)/i.test(trimmed)) {
      return true;
    }
    if (
      userProfile &&
      trimmed.toLowerCase().startsWith(`${userProfile}\\`) &&
      /[\\/](?:Windows)?PowerShell[\\/]Modules(?:[\\/]|$)/i.test(trimmed)
    ) {
      return true;
    }
  }
  return false;
}

/**
 * Detects the host's active shell family for CLI command formatting.
 *
 * On Windows, Windows PowerShell 5.1 frequently lacks `POWERSHELL_DISTRIBUTION_CHANNEL`
 * (which is only set by PowerShell 7+). Interactive `cmd.exe` sets `PROMPT`, whereas
 * Windows PowerShell 5.1 does not (or adds a user-profile `WindowsPowerShell\Modules`
 * segment to `PSModulePath` when launched from `cmd.exe`). When Windows shell detection is
 * ambiguous, this defaults to `"powershell"` so single-quoted URLs never suffer `$name`
 * variable expansion in Windows PowerShell 5.1.
 */
export function detectHostShell(
  platform: NodeJS.Platform = process.platform,
  env: NodeJS.ProcessEnv = process.env,
): ShellKind {
  if (platform !== "win32") {
    return "posix";
  }
  if (
    env.MSYSTEM ||
    (env.SHELL && /(?:^|[/\\])(?:ba|z|da|a|k)?sh(?:\.exe)?$/i.test(env.SHELL.trim()))
  ) {
    return "posix";
  }
  if (
    env.POWERSHELL_DISTRIBUTION_CHANNEL ||
    env.PSExecutionPolicyPreference ||
    env.__PSLockdownPolicy ||
    hasUserPowerShellModulePath(env)
  ) {
    return "powershell";
  }
  if (typeof env.PROMPT === "string" && env.PROMPT.trim().length > 0) {
    return "cmd";
  }
  return "powershell";
}

function formatPowerShellTokenForCmdWrapper(token: string, isDynamicArg: boolean): string {
  if (!isDynamicArg) {
    if (token === "--") {
      return "'--'";
    }
    if (isCrossShellSafeArg(token)) {
      return token;
    }
  }
  if (isCrossShellSafeArg(token)) {
    return token;
  }
  return formatPowerShellStringExpr(token);
}

/**
 * Builds a Windows `cmd.exe` command string that is safe under both default `cmd.exe`
 * (`/V:OFF`) and delayed expansion (`cmd /V:ON`).
 *
 * When `arg` contains `!` (which `cmd /V:ON` expands or strips even inside double quotes),
 * delegates execution via `powershell -NoProfile -Command` using `[char]` concatenation so
 * zero `!`, `%`, `$`, `` ` ``, `^`, or inner `"` characters appear on the `cmd.exe` line.
 */
export function formatCmdCommand(prefix: string, arg: string, suffix = ""): string {
  const tail = suffix ? ` ${suffix}` : "";
  if (isCrossShellSafeArg(arg) && !prefix.includes("!") && !suffix.includes("!")) {
    return `${prefix} ${arg}${tail}`;
  }
  if (!arg.includes("!") && !prefix.includes("!") && !suffix.includes("!")) {
    return `${prefix} ${quoteCmdShellArg(arg)}${tail}`;
  }
  const prefixTokens = prefix
    .trim()
    .split(/\s+/)
    .filter(Boolean)
    .map((tok) => formatPowerShellTokenForCmdWrapper(tok, false));
  const suffixTokens = suffix
    .trim()
    .split(/\s+/)
    .filter(Boolean)
    .map((tok) => formatPowerShellTokenForCmdWrapper(tok, false));
  const innerParts = [
    ...prefixTokens,
    formatPowerShellTokenForCmdWrapper(arg, true),
    ...suffixTokens,
  ];
  return `powershell -NoProfile -Command "& ${innerParts.join(" ")}"`;
}

/**
 * Builds shell-specific command strings for POSIX sh, PowerShell, and Windows `cmd.exe`.
 */
export function buildShellCommands(
  prefix: string,
  arg: string,
  suffix = "",
): ShellCommandVariants {
  const tail = suffix ? ` ${suffix}` : "";
  return {
    posix: `${prefix} ${formatShellArg(arg, "posix")}${tail}`,
    powershell: `${prefix} ${formatShellArg(arg, "powershell")}${tail}`,
    cmd: formatCmdCommand(prefix, arg, suffix),
  };
}

/**
 * Returns a single unquoted command line when `arg` is cross-shell-safe, or clearly
 * shell-labeled lines (POSIX / PowerShell / Windows cmd.exe) when quoting is required.
 */
export function formatLabeledShellCommands(
  prefix: string,
  arg: string,
  suffix = "",
): string[] {
  const cmds = buildShellCommands(prefix, arg, suffix);
  if (cmds.posix === cmds.powershell && cmds.posix === cmds.cmd) {
    return [cmds.posix];
  }
  if (cmds.posix === cmds.powershell) {
    return [
      `POSIX / PowerShell : ${cmds.posix}`,
      `Windows cmd.exe    : ${cmds.cmd}`,
    ];
  }
  return [
    `POSIX sh        : ${cmds.posix}`,
    `PowerShell      : ${cmds.powershell}`,
    `Windows cmd.exe : ${cmds.cmd}`,
  ];
}

function decodeRawQueryKey(segment: string): string {
  const eqIdx = segment.indexOf("=");
  const rawKey = eqIdx === -1 ? segment : segment.slice(0, eqIdx);
  const plusAsSpace = rawKey.replace(/\+/g, " ");
  try {
    return decodeURIComponent(plusAsSpace);
  } catch {
    for (const [k] of new URLSearchParams(`${rawKey}=`)) {
      return k;
    }
    return rawKey;
  }
}

function mergeRawQuery(
  baseSearch: string,
  extraQuery: string,
  stripQueryKeys?: Iterable<string>,
): string {
  const rawBase = baseSearch.startsWith("?") ? baseSearch.slice(1) : baseSearch;
  const rawExtra = extraQuery.replace(/^\?/, "");
  const extraSegments = rawExtra.split("&").filter((seg) => seg.length > 0);
  const removedKeys = new Set(extraSegments.map(decodeRawQueryKey));
  if (stripQueryKeys) {
    for (const key of stripQueryKeys) {
      removedKeys.add(key);
    }
  }
  if (extraSegments.length === 0 && removedKeys.size === 0) {
    return rawBase ? `?${rawBase}` : "";
  }
  const keptBaseSegments = rawBase
    ? rawBase.split("&").filter((seg) => seg.length === 0 || !removedKeys.has(decodeRawQueryKey(seg)))
    : [];
  const merged = [...keptBaseSegments, ...extraSegments].join("&");
  return merged ? `?${merged}` : "";
}

/**
 * Appends a path suffix (and optional query string on the suffix) to a base URL
 * without corrupting or re-encoding untouched query parameters on the base URL.
 *
 * Callers can pass `options.stripQueryKeys` to strip inherited endpoint-owned query keys
 * (such as `afterSeq`, `limit`, `waitMs`) from the base URL even when the suffix omits them.
 *
 * Examples:
 * - appendUrlPath("https://demo.example.test?mode=live", "/context.md")
 *   -> "https://demo.example.test/context.md?mode=live"
 * - appendUrlPath("https://demo.example.test:8443/prefix?mode=live", "/context.md")
 *   -> "https://demo.example.test:8443/prefix/context.md?mode=live"
 * - appendUrlPath("https://demo.example.test?route=a%20b&sig=x%2Fy", "/api/stream/events?afterSeq=5")
 *   -> "https://demo.example.test/api/stream/events?route=a%20b&sig=x%2Fy&afterSeq=5"
 */
export function appendUrlPath(
  baseUrl: string,
  suffixPath: string,
  options?: { stripQueryKeys?: readonly string[] },
): string {
  const trimmedBase = baseUrl.trim();
  const hashIndex = suffixPath.indexOf("#");
  const suffixWithoutHash = hashIndex === -1 ? suffixPath : suffixPath.slice(0, hashIndex);
  const qIndex = suffixWithoutHash.indexOf("?");
  const rawPath = qIndex === -1 ? suffixWithoutHash : suffixWithoutHash.slice(0, qIndex);
  const suffixQuery = qIndex === -1 ? "" : suffixWithoutHash.slice(qIndex + 1);
  const normalizedSuffixPath = rawPath.startsWith("/") ? rawPath : `/${rawPath}`;

  try {
    const url = new URL(trimmedBase);
    const basePath = url.pathname.replace(/\/+$/, "");
    url.pathname = `${basePath}${normalizedSuffixPath}`;
    url.hash = "";
    if (suffixQuery || (options?.stripQueryKeys && options.stripQueryKeys.length > 0)) {
      url.search = mergeRawQuery(url.search, suffixQuery, options?.stripQueryKeys);
    }
    return url.toString();
  } catch {
    const fallbackBase = trimmedBase.replace(/\/+$/, "");
    const fallbackSuffix = suffixQuery
      ? `${normalizedSuffixPath}?${suffixQuery}`
      : normalizedSuffixPath;
    return `${fallbackBase}${fallbackSuffix}`;
  }
}
