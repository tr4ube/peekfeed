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

const DISCORD_URL_UNSAFE_RE = /[\x00-\x1f\x7f-\x9f`]+/g;
const CONTROL_CHARS_RE = /[\x00-\x1f\x7f-\x9f]/g;
// Strip non-whitespace C0/C1 control chars, format chars (\p{Cf}), and all Unicode
// Default_Ignorable_Code_Point chars (including variation selectors U+FE00-U+FE0F /
// U+E0100-U+E01EF, U+00AD, U+034F, U+180E, U+200B-U+200F, U+202A-U+202E, U+2060-U+206F,
// U+FEFF) before scrubbing so they cannot split secrets or PII past the redactor and remain
// visually readable or reassemble when stripped. (\t, \n, \r stay intact for multiline
// secret matching, then collapse to spaces.)
const INLINE_STRIPPED_CHARS_RE =
  /[\u0000-\u0008\u000b\u000c\u000e-\u001f\u007f-\u009f\p{Cf}\p{Default_Ignorable_Code_Point}]/gu;

function normalizeBaseUrl(url: string): string {
  return url.trim().replace(/\/+$/, "");
}

function sanitizeDiscordUrl(url: string): string {
  return url.replace(DISCORD_URL_UNSAFE_RE, "").trim();
}

function neutralizeDiscordMentions(text: string): string {
  return text
    .replace(CONTROL_CHARS_RE, "")
    .replace(/@(everyone|here)\b/gi, "@\u200b$1")
    .replace(/<@(!?&?\d+)>/g, "<@\u200b$1>")
    .trim();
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
  return `${processed.slice(0, Math.max(1, maxChars - 1)).trimEnd()}…`;
}

/**
 * Formats a clean, ready-to-paste Discord Markdown block for sharing a peekfeed session
 * with both humans (browser view) and agents (1-line context prompt or MCP command).
 *
 * Security: In `manual` admission mode, the session goal is never included so private
 * context is not leaked before host knock approval.
 */
export function formatDiscordShareMessage(options: DiscordShareMessageOptions): string {
  const cleanShareUrl = normalizeBaseUrl(sanitizeDiscordUrl(options.shareUrl));
  const state = options.state ?? "active";

  if (state !== "active") {
    return "**peekfeed** — この共有セッションは終了しました";
  }

  if (options.admissionMode === "manual") {
    return [
      "**peekfeed** — ライブ共有（Read-Only・手動ノック）",
      `閲覧 / ノック: ${cleanShareUrl}`,
      `MCP接続: \`bun run src/cli.ts mcp ${cleanShareUrl}\``,
    ].join("\n");
  }

  const sanitizedContextUrl = options.contextUrl ? sanitizeDiscordUrl(options.contextUrl) : "";
  const contextUrl = sanitizedContextUrl || `${cleanShareUrl}/context.md`;
  const safeGoal = sanitizeInlineText(
    options.goal,
    MAX_DISCORD_GOAL_CHARS,
    neutralizeDiscordMentions,
  );

  const lines = ["**peekfeed** — ライブ共有（Read-Only）"];
  if (safeGoal) {
    lines.push(`> ${safeGoal}`);
  }
  lines.push(`閲覧: ${cleanShareUrl}`);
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
  const cleanShareUrl = normalizeBaseUrl(options.shareUrl);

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
