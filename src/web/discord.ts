import type { AdmissionMode, StreamLifecycleState } from "../core/model.ts";
import { appendUrlPath, buildShellCommands, normalizeBaseUrl } from "../core/url.ts";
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

function formatDiscordMcpLines(url: string): string[] {
  const cmds = buildShellCommands("bun run src/cli.ts mcp", url);
  if (cmds.posix === cmds.powershell && cmds.posix === cmds.cmd) {
    return [`MCP接続: \`${cmds.posix}\``];
  }
  if (cmds.posix === cmds.powershell) {
    return [
      `MCP接続 (sh/PowerShell): \`${cmds.posix}\``,
      `MCP接続 (cmd.exe): \`${cmds.cmd}\``,
    ];
  }
  return [
    `MCP接続 (sh): \`${cmds.posix}\``,
    `MCP接続 (PowerShell): \`${cmds.powershell}\``,
    `MCP接続 (cmd.exe): \`${cmds.cmd}\``,
  ];
}

function escapeHtmlAttr(value: string): string {
  return value
    .replaceAll("&", "&amp;")
    .replaceAll('"', "&quot;")
    .replaceAll("'", "&#39;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;");
}

function sanitizeInlineText(value: string | undefined, maxChars: number): string | undefined {
  if (!value) {
    return undefined;
  }
  const scrubbed = scrubSecretsAndPii(value, { redactPii: true, redactHighEntropy: true }).text;
  const collapsed = scrubbed.replace(/\s+/g, " ").trim();
  if (!collapsed) {
    return undefined;
  }
  if (collapsed.length <= maxChars) {
    return collapsed;
  }
  return `${collapsed.slice(0, Math.max(1, maxChars - 1)).trimEnd()}…`;
}

/**
 * Formats a clean, ready-to-paste Discord Markdown block for sharing a peekfeed session
 * with both humans (browser view) and agents (1-line context prompt or MCP command).
 *
 * Security: In `manual` admission mode, the session goal is never included so private
 * context is not leaked before host knock approval.
 */
export function formatDiscordShareMessage(options: DiscordShareMessageOptions): string {
  const cleanShareUrl = normalizeBaseUrl(options.shareUrl);
  const state = options.state ?? "active";

  if (state !== "active") {
    return "**peekfeed** — この共有セッションは終了しました";
  }

  if (options.admissionMode === "manual") {
    return [
      "**peekfeed** — ライブ共有（Read-Only・手動ノック）",
      `閲覧 / ノック: ${cleanShareUrl}`,
      ...formatDiscordMcpLines(cleanShareUrl),
    ].join("\n");
  }

  const contextUrl = options.contextUrl?.trim() || appendUrlPath(cleanShareUrl, "/context.md");
  const safeGoal = sanitizeInlineText(options.goal, MAX_DISCORD_GOAL_CHARS);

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
