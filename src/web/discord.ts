import { isIPv4, isIPv6 } from "node:net";
import type { AdmissionMode, StreamLifecycleState } from "../core/model.ts";
import { scrubSecretsAndPii } from "../security/scrubber.ts";

export interface DiscordShareMessageOptions {
  shareUrl: string;
  contextUrl?: string;
  goal?: string;
  admissionMode: AdmissionMode;
  state?: StreamLifecycleState;
}

export interface OpenGraphMetaOptions {
  shareUrl: string;
  title?: string;
  goal?: string;
  admissionMode: AdmissionMode;
  state: StreamLifecycleState;
}

const MAX_DISCORD_GOAL_CHARS = 100;
const MAX_OG_TITLE_CHARS = 80;
const MAX_OG_DESCRIPTION_CHARS = 160;

const CONTROL_CHARS_RE = /[\x00-\x1f\x7f-\x9f]/g;
// Strip non-whitespace C0/C1 control chars, format chars (\p{Cf}), and all Unicode
// Default_Ignorable_Code_Point chars (including variation selectors U+FE00-U+FE0F /
// U+E0100-U+E01EF, U+00AD, U+034F, U+180E, U+200B-U+200F, U+202A-U+202E, U+2060-U+206F,
// U+FEFF) before scrubbing so they cannot split secrets or PII past the redactor and remain
// visually readable or reassemble when stripped. (\t, \n, \r stay intact for multiline
// secret matching, then collapse to spaces.)
const INLINE_STRIPPED_CHARS_RE =
  /[\u0000-\u0008\u000b\u000c\u000e-\u001f\u007f-\u009f\p{Cf}\p{Default_Ignorable_Code_Point}]/gu;
const URL_STRIPPED_CHARS_RE = /[\x00-\x1f\x7f-\x9f\p{Cf}\p{Default_Ignorable_Code_Point}]/gu;
// Only percent-encode characters that are invalid in RFC 3986 URLs and unsafe for Discord
// `<url>` framing or inline code spans (`...`). Valid URL bytes like `@`, `(`, `)`, `[`, `]`
// are preserved verbatim so signed/query-routed URLs remain byte-for-byte intact.
const DISCORD_URL_UNSAFE_ENCODE_MAP: Record<string, string> = {
  "<": "%3C",
  ">": "%3E",
  "`": "%60",
};
const DISCORD_URL_UNSAFE_ENCODE_RE = /[<>`\s]/g;

const VALID_DNS_HOSTNAME_RE =
  /^(?=.{1,253}$)(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)*[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.?$/;

export function isSafeDiscordHostname(hostname: string): boolean {
  if (!hostname) {
    return false;
  }
  if (hostname.startsWith("[") && hostname.endsWith("]")) {
    const inner = hostname.slice(1, -1);
    return /^[0-9a-fA-F:.]+$/.test(inner) && isIPv6(inner);
  }
  if (isIPv4(hostname)) {
    return true;
  }
  return VALID_DNS_HOSTNAME_RE.test(hostname);
}

function parseSafeHttpUrl(raw: string): URL {
  const cleaned = raw.replace(URL_STRIPPED_CHARS_RE, "").trim();
  let parsed: URL;
  try {
    parsed = new URL(cleaned);
  } catch {
    throw new Error("Discord share URL must be a valid http(s) URL");
  }
  if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
    throw new Error("Discord share URL must use http or https");
  }
  if (parsed.username || parsed.password) {
    throw new Error("Discord share URL must not contain credentials");
  }
  if (!isSafeDiscordHostname(parsed.hostname)) {
    throw new Error("Discord share URL must have a valid hostname");
  }
  return parsed;
}

function encodeUnsafeDiscordUrlChars(segment: string): string {
  return segment.replace(
    DISCORD_URL_UNSAFE_ENCODE_RE,
    (ch) => DISCORD_URL_UNSAFE_ENCODE_MAP[ch] ?? "%20",
  );
}

function formatValidatedDiscordUrl(raw: string): string {
  const parsed = parseSafeHttpUrl(raw);
  const pathname = encodeUnsafeDiscordUrlChars(parsed.pathname);
  const search = encodeUnsafeDiscordUrlChars(parsed.search);
  const hash = encodeUnsafeDiscordUrlChars(parsed.hash);
  // Keep root-only URLs without query/hash compact (`https://host`), while preserving
  // every non-root pathname (including trailing slashes like `/p@th(a)/`) and any
  // query/hash-bearing path verbatim so signed share URLs are never mutated.
  const isBareRoot = !search && !hash && pathname === "/";
  const pathPart = isBareRoot ? "" : pathname;
  return `${parsed.origin}${pathPart}${search}${hash}`;
}

export function deriveDefaultContextUrl(shareUrl: string): string {
  const parsed = parseSafeHttpUrl(shareUrl);
  const basePath = parsed.pathname.replace(/\/+$/, "");
  const pathname = encodeUnsafeDiscordUrlChars(`${basePath}/context.md`);
  const search = encodeUnsafeDiscordUrlChars(parsed.search);
  return `${parsed.origin}${pathname}${search}`;
}

function formatDiscordViewUrl(url: string): string {
  // Wrap in inline code if the URL literally contains a Discord @everyone/@here mention so it
  // cannot ping a channel without mutating signed URL bytes; otherwise frame with <url> so
  // Discord parses the full URL verbatim without markdown link injection or trailing ')' truncation.
  return /@(everyone|here)\b/i.test(url) ? `\`${url}\`` : `<${url}>`;
}

// Characters safe to pass unquoted in POSIX sh/bash/zsh, PowerShell, and Windows cmd.exe.
// Excludes query/shell metacharacters (?, &, =, ;, ,, %, !, ^, $, `, ', ", (, ), [, ], {, },
// |, <, >, *, #, \, whitespace) and avoids leading ~ or @ (tilde/splatting expansion).
const CROSS_SHELL_SAFE_ARG_RE = /^[A-Za-z0-9._:/-][A-Za-z0-9._~:/@-]*$/;
// PowerShell also recognizes Unicode typographic quotes as string delimiters:
// - Double quotes: U+201C (“), U+201D (”), U+201E („), plus U+201F (‟) defensively.
// - Single quotes: U+2018 (‘), U+2019 (’), U+201A (‚), U+201B (‛).
const POWERSHELL_SINGLE_QUOTE_RE = /['\u2018\u2019\u201a\u201b]/g;
// Windows PowerShell 5.1 drops unescaped embedded ASCII `"` (and corrupts arguments that
// contain whitespace and end with `\`, or contain control chars `\r`/`\n`/`\0`) when passing
// arguments to native executables (e.g. bun.exe), while PowerShell 7.3+ escapes `"` itself.
// No single PowerShell literal quoting syntax survives both 5.1 and 7.3+ verbatim for these
// characters, so PowerShell command generation refuses them rather than silently mutating argv.
const POWERSHELL_NATIVE_UNSAFE_RE = /["\r\n\0]/;
const POWERSHELL_WHITESPACE_TRAILING_BS_RE = /\s[\s\S]*\\$/;
// Safe inside double quotes in BOTH Windows cmd.exe and PowerShell.
const DOUBLE_QUOTE_WIN_DUAL_SAFE_RE = /^[^"$`%!\\\r\n\0\u201c\u201d\u201e\u201f]+$/;

export function isCrossShellSafeArg(arg: string): boolean {
  return arg.length > 0 && CROSS_SHELL_SAFE_ARG_RE.test(arg);
}

export function isWindowsDualShellSafeArg(arg: string): boolean {
  return isCrossShellSafeArg(arg) || DOUBLE_QUOTE_WIN_DUAL_SAFE_RE.test(arg);
}

export function shellQuotePosix(arg: string): string {
  if (isCrossShellSafeArg(arg)) {
    return arg;
  }
  return `'${arg.replace(/'/g, "'\\''")}'`;
}

export function canShellQuotePowerShell(arg: string): boolean {
  return (
    arg.length > 0 &&
    !POWERSHELL_NATIVE_UNSAFE_RE.test(arg) &&
    !POWERSHELL_WHITESPACE_TRAILING_BS_RE.test(arg)
  );
}

export function shellQuotePowerShell(arg: string): string {
  if (isCrossShellSafeArg(arg)) {
    return arg;
  }
  if (!canShellQuotePowerShell(arg)) {
    throw new Error(
      "Argument contains characters that cannot be safely quoted for PowerShell native commands",
    );
  }
  return `'${arg.replace(POWERSHELL_SINGLE_QUOTE_RE, (q) => q + q)}'`;
}

export function canShellQuoteCmd(arg: string): boolean {
  return arg.length > 0 && !/["!\r\n\0]/.test(arg);
}

function wrapCmdDoubleQuotedSegment(segment: string): string {
  if (!segment) {
    return '""';
  }
  const escaped = segment.replace(/\\+$/g, (m) => m + m);
  return `"${escaped}"`;
}

export function shellQuoteCmd(arg: string): string {
  if (isCrossShellSafeArg(arg)) {
    return arg;
  }
  if (!canShellQuoteCmd(arg)) {
    throw new Error("Argument contains characters that cannot be safely quoted for cmd.exe");
  }
  if (!arg.includes("%")) {
    return wrapCmdDoubleQuotedSegment(arg);
  }
  const parts = arg.split("%");
  const out: string[] = [];
  for (let i = 0; i < parts.length; i += 1) {
    const part = parts[i]!;
    const isEdge = i === 0 || i === parts.length - 1;
    if (part.length > 0 || !isEdge) {
      out.push(wrapCmdDoubleQuotedSegment(part));
    }
    if (i < parts.length - 1) {
      out.push("%");
    }
  }
  return out.join("");
}

export function shellQuoteWindows(arg: string): string {
  if (isCrossShellSafeArg(arg)) {
    return arg;
  }
  if (DOUBLE_QUOTE_WIN_DUAL_SAFE_RE.test(arg)) {
    return `"${arg}"`;
  }
  return shellQuotePowerShell(arg);
}

const DISCORD_MARKDOWN_ESCAPE_RE = /[\\`*_~|[\]()<>#]/g;

function escapeDiscordMarkdown(text: string): string {
  return text
    .replace(DISCORD_MARKDOWN_ESCAPE_RE, "\\$&")
    .replace(/:\/\//g, "\\://")
    .replace(/\b(discord\.gg)\//gi, "$1\\/")
    .replace(/^[-+]/, "\\$&");
}

function trimDanglingEscape(text: string): string {
  let backslashes = 0;
  for (let i = text.length - 1; i >= 0 && text[i] === "\\"; i -= 1) {
    backslashes += 1;
  }
  return backslashes % 2 === 1 ? text.slice(0, -1) : text;
}

function neutralizeDiscordMentions(text: string): string {
  return text
    .replace(CONTROL_CHARS_RE, "")
    .replace(/@(everyone|here)\b/gi, "@\u200b$1")
    .replace(/<@(!?&?\d+)>/g, "<@\u200b$1>")
    .trim();
}

function sanitizeDiscordGoal(text: string): string {
  return escapeDiscordMarkdown(neutralizeDiscordMentions(text));
}

function escapeHtmlAttr(value: string): string {
  return value
    .replaceAll("&", "&amp;")
    .replaceAll('"', "&quot;")
    .replaceAll("'", "&#39;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;");
}

function sanitizeInlineText(
  value: string | undefined,
  maxChars: number,
  transform?: (text: string) => string,
  options?: { trimDanglingBackslash?: boolean },
): string | undefined {
  if (!value) {
    return undefined;
  }
  const normalized = value.replace(INLINE_STRIPPED_CHARS_RE, "");
  const scrubbedRaw = scrubSecretsAndPii(normalized, {
    redactPii: true,
    redactHighEntropy: true,
  }).text;
  const collapsed = scrubbedRaw.replace(/\s+/g, " ").trim();
  if (!collapsed) {
    return undefined;
  }
  const scrubbed = scrubSecretsAndPii(collapsed, {
    redactPii: true,
    redactHighEntropy: true,
  }).text;
  const processed = transform ? transform(scrubbed) : scrubbed;
  if (!processed) {
    return undefined;
  }
  if (processed.length <= maxChars) {
    return processed;
  }
  const base = processed.slice(0, Math.max(1, maxChars - 1)).trimEnd();
  const safeSlice = options?.trimDanglingBackslash
    ? trimDanglingEscape(base).trimEnd()
    : base;
  return `${safeSlice}…`;
}

/**
 * Formats a clean, ready-to-paste Discord Markdown block for sharing a peekfeed session
 * with both humans (browser view) and agents (1-line context prompt or MCP command).
 *
 * Security: In `manual` admission mode, the session goal is never included so private
 * context is not leaked before host knock approval.
 */
export function formatDiscordShareMessage(options: DiscordShareMessageOptions): string {
  const cleanShareUrl = formatValidatedDiscordUrl(options.shareUrl);
  const state = options.state ?? "active";

  if (state !== "active") {
    return "**peekfeed** — この共有セッションは終了しました";
  }

  if (options.admissionMode === "manual") {
    const needsQuoting = !isCrossShellSafeArg(cleanShareUrl);
    const lines = [
      "**peekfeed** — ライブ共有（Read-Only・手動ノック）",
      `閲覧 / ノック: ${formatDiscordViewUrl(cleanShareUrl)}`,
      `MCP接続: \`bun run src/cli.ts mcp ${shellQuotePosix(cleanShareUrl)}\``,
    ];
    if (needsQuoting) {
      if (canShellQuotePowerShell(cleanShareUrl)) {
        lines.push(
          `MCP接続 (PowerShell): \`bun run src/cli.ts mcp ${shellQuotePowerShell(cleanShareUrl)}\``,
        );
      }
      if (canShellQuoteCmd(cleanShareUrl)) {
        lines.push(
          `MCP接続 (cmd.exe): \`bun run src/cli.ts mcp ${shellQuoteCmd(cleanShareUrl)}\``,
        );
      }
    }
    return lines.join("\n");
  }

  const contextUrl = options.contextUrl
    ? formatValidatedDiscordUrl(options.contextUrl)
    : deriveDefaultContextUrl(options.shareUrl);
  const safeGoal = sanitizeInlineText(
    options.goal,
    MAX_DISCORD_GOAL_CHARS,
    sanitizeDiscordGoal,
    { trimDanglingBackslash: true },
  );

  const lines = ["**peekfeed** — ライブ共有（Read-Only）"];
  if (safeGoal) {
    lines.push(`> ${safeGoal}`);
  }
  lines.push(`閲覧: ${formatDiscordViewUrl(cleanShareUrl)}`);
  lines.push(`Agent用: \`この共有セッションを読んで今の作業状況を教えて: ${contextUrl}\``);

  return lines.join("\n");
}

/**
 * Renders HTML-escaped Open Graph meta tags for link unfurling (e.g. Discord embeds).
 *
 * Security: When `admissionMode === "manual"` or `state !== "active"`, session details
 * (`title`, `goal`) are strictly withheld and replaced with generic safe copy.
 */
export function renderOpenGraphMetaTags(options: OpenGraphMetaOptions): string {
  const cleanShareUrl = formatValidatedDiscordUrl(options.shareUrl);

  let ogTitle: string;
  let ogDescription: string;

  if (options.state !== "active") {
    ogTitle = "peekfeed — Session Ended";
    ogDescription = "This shared session has ended";
  } else if (options.admissionMode === "manual") {
    ogTitle = "peekfeed — Live Shared Session";
    ogDescription = "Read-only live agent session (knock approval required)";
  } else {
    const safeTitle = sanitizeInlineText(options.title, MAX_OG_TITLE_CHARS);
    const safeGoal = sanitizeInlineText(options.goal, MAX_OG_DESCRIPTION_CHARS);
    ogTitle = safeTitle ? `peekfeed — ${safeTitle}` : "peekfeed — Live Shared Session";
    ogDescription = safeGoal ?? "Read-only live agent session";
  }

  return [
    `<meta property="og:title" content="${escapeHtmlAttr(ogTitle)}" />`,
    `<meta property="og:description" content="${escapeHtmlAttr(ogDescription)}" />`,
    `<meta property="og:url" content="${escapeHtmlAttr(cleanShareUrl)}" />`,
    `<meta property="og:type" content="website" />`,
    `<meta name="theme-color" content="#34D399" />`,
  ].join("\n");
}
