/**
 * Normalizes a base HTTP(S) URL by trimming whitespace and removing trailing slashes
 * from `url.pathname` ONLY, preserving `url.search` (including query values ending in `/`)
 * and `url.hash` verbatim.
 *
 * Examples:
 * - normalizeBaseUrl("https://demo.example.test/") -> "https://demo.example.test"
 * - normalizeBaseUrl("https://demo.example.test/prefix/") -> "https://demo.example.test/prefix"
 * - normalizeBaseUrl("https://demo.example.test?route=team/") -> "https://demo.example.test?route=team/"
 * - normalizeBaseUrl("https://demo.example.test/prefix/?route=team/") -> "https://demo.example.test/prefix?route=team/"
 */
export function normalizeBaseUrl(rawUrl: string): string {
  const trimmed = rawUrl.trim();
  try {
    const url = new URL(trimmed);
    if (url.protocol !== "http:" && url.protocol !== "https:") {
      return trimmed.replace(/\/+$/, "");
    }
    const normalizedPath = url.pathname.replace(/\/+$/, "");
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

/**
 * Detects the host's active shell family for CLI command formatting.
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
  if (env.POWERSHELL_DISTRIBUTION_CHANNEL) {
    return "powershell";
  }
  return "cmd";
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
    cmd: `${prefix} ${formatShellArg(arg, "cmd")}${tail}`,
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

function mergeRawQuery(baseSearch: string, extraQuery: string): string {
  const rawBase = baseSearch.startsWith("?") ? baseSearch.slice(1) : baseSearch;
  const rawExtra = extraQuery.replace(/^\?/, "");
  const extraSegments = rawExtra.split("&").filter((seg) => seg.length > 0);
  if (extraSegments.length === 0) {
    return rawBase ? `?${rawBase}` : "";
  }
  const extraKeys = new Set(extraSegments.map(decodeRawQueryKey));
  const keptBaseSegments = rawBase
    ? rawBase.split("&").filter((seg) => seg.length === 0 || !extraKeys.has(decodeRawQueryKey(seg)))
    : [];
  const merged = [...keptBaseSegments, ...extraSegments].join("&");
  return merged ? `?${merged}` : "";
}

/**
 * Appends a path suffix (and optional query string on the suffix) to a base URL
 * without corrupting or re-encoding untouched query parameters on the base URL.
 *
 * Examples:
 * - appendUrlPath("https://demo.example.test?mode=live", "/context.md")
 *   -> "https://demo.example.test/context.md?mode=live"
 * - appendUrlPath("https://demo.example.test:8443/prefix?mode=live", "/context.md")
 *   -> "https://demo.example.test:8443/prefix/context.md?mode=live"
 * - appendUrlPath("https://demo.example.test?route=a%20b&sig=x%2Fy", "/api/stream/events?afterSeq=5")
 *   -> "https://demo.example.test/api/stream/events?route=a%20b&sig=x%2Fy&afterSeq=5"
 */
export function appendUrlPath(baseUrl: string, suffixPath: string): string {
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
    if (suffixQuery) {
      url.search = mergeRawQuery(url.search, suffixQuery);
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
