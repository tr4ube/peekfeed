import { spawn, type ChildProcess } from "node:child_process";
import { StringDecoder } from "node:string_decoder";
import { scrubSecretsAndPii } from "../security/scrubber.ts";
import type { StreamTransportAdapter, TransportHandle } from "./types.ts";

const GENERIC_HTTPS_URL_RE = /https:\/\/[a-z0-9.-]+\.[a-z]{2,}(?::\d+)?(?:[/?][^\s"<>`\x00-\x1f\x7f#]*)?/i;
const URL_AUTHORITY_CREDENTIALS_RE = /([a-z][a-z0-9+.-]*:\/\/)[^\s"<>`\x00-\x1f\x7f/?#]*@/gi;
// Redact incomplete/unterminated URL authorities containing userinfo (e.g. "https://user:pass" paused before "@host")
// while leaving normal host:port and IPv6 literals intact.
const INCOMPLETE_URL_CREDENTIALS_RE =
  /([a-z][a-z0-9+.-]*:\/\/)(?!\[REDACTED:CREDENTIALS\])(?!\[[0-9a-f:.]+\](?::\d+)?(?:[/?#\s"<>'`)\]},;\x00-\x1f\x7f]|$))[^\s"<>`\x00-\x1f\x7f/?#@:]*:(?!\d+(?:[/?#\s"<>'`)\]},;\x00-\x1f\x7f]|$))[^\s"<>`\x00-\x1f\x7f/?#]*/gi;
const SECRET_KEY_CORE =
  "(?:[A-Za-z0-9_-]*[_-])?(?:password|passwd|pwd|secret|token|api[_-]?key|access[_-]?token|refresh[_-]?token|client[_-]?secret|private[_-]?key|auth[_-]?token)";
const SECRET_KEY_SUFFIX_RE =
  /(?:^|[_-])(?:password|passwd|pwd|secret|token|api[_-]?key|access[_-]?token|refresh[_-]?token|client[_-]?secret|private[_-]?key|auth[_-]?token)$/i;
const KEY_WORD_CHAR_RE = /[A-Za-z0-9_-]/;
const PEM_HEADER_CHAR_RE = /[A-Z0-9 -]/;
const MAX_KEY_TAIL_CHARS = 32;
const PEM_TAIL_CHARS = 16;
const SECRET_KEY_ONLY_LINE_RE = new RegExp(
  `(?<![A-Za-z0-9_-])(?:["']?${SECRET_KEY_CORE}["']?)[ \\t]*[:=][ \\t]*(?:#.*)?$`,
  "i",
);
const QUOTED_SECRET_OPEN_RE = new RegExp(
  `(?<![A-Za-z0-9_-])(?:["']?${SECRET_KEY_CORE}["']?)[ \\t]*[:=][ \\t]*(["'])`,
  "gi",
);
const JSON_KEY_AT_RE = /"[A-Za-z0-9_.$@-]+"\s*:/y;
const YAML_BLOCK_SCALAR_SECRET_RE = new RegExp(
  `^(([ \\t]*(?:-[ \\t]+)?)(?:["']?${SECRET_KEY_CORE}["']?)[ \\t]*:[ \\t]*)(?:(?:![^\\s]*|&[^\\s]+)[ \\t]+)*[|>](?:[+-][1-9]|[1-9][+-]|[+-]|[1-9])?[ \\t]*(?:#.*)?$`,
  "i",
);
const LEADING_INDENT_RE = /^([ \t]*)/;
const LEADING_KEY_PREFIX_RE = /^([ \t]*(?:-[ \t]+)?)/;
const BLANK_LINE_RE = /^[ \t]*$/;
const PRIVATE_KEY_BEGIN_RE = /-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----/;
const PRIVATE_KEY_END_RE = /-----END [A-Z0-9 ]*PRIVATE KEY-----/;
const SINGLE_QUOTE_PREFIX_BOUNDARY_RE = /[=:(\[{,]$/;
const MAX_PENDING_TOKEN_CHARS = 8_192;
const MAX_DIAGNOSTIC_LOG_CHARS = 4_000;
const MAX_PENDING_LOG_LINE_CHARS = 16_384;
const SAFE_STREAM_ID_RE = /^[A-Za-z0-9._-]+$/;
const MAX_STREAM_ID_LENGTH = 128;
const WRAPPING_PAIRS: ReadonlyArray<readonly [string, string]> = [
  ["(", ")"],
  ["[", "]"],
  ["{", "}"],
];

function isHardDelimiterChar(ch: string): boolean {
  const code = ch.charCodeAt(0);
  if (code <= 0x20 || code === 0x7f) return true;
  if (ch === '"' || ch === "<" || ch === ">" || ch === "`") return true;
  return /\s/.test(ch);
}

function sanitizeDiagnosticLine(line: string): string {
  const withoutFullCreds = line.replace(URL_AUTHORITY_CREDENTIALS_RE, "$1[REDACTED:CREDENTIALS]@");
  const withoutIncompleteCreds = withoutFullCreds.replace(
    INCOMPLETE_URL_CREDENTIALS_RE,
    "$1[REDACTED:CREDENTIALS]",
  );
  return scrubSecretsAndPii(withoutIncompleteCreds, {
    redactPii: true,
    redactHighEntropy: true,
    redactLocalPaths: true,
  }).text;
}

function measureIndent(prefix: string): number {
  let cols = 0;
  for (let i = 0; i < prefix.length; i += 1) {
    cols += prefix[i] === "\t" ? 4 - (cols % 4) : 1;
  }
  return cols;
}

function isJsonKeyStartAt(line: string, index: number): boolean {
  JSON_KEY_AT_RE.lastIndex = index;
  return JSON_KEY_AT_RE.test(line);
}

function findUnescapedQuote(line: string, start: number, quote: '"' | "'"): number {
  let i = start;
  while (i < line.length) {
    const ch = line[i]!;
    if (ch === "\\") {
      i += 2;
      continue;
    }
    if (ch === quote) {
      return i;
    }
    i += 1;
  }
  return -1;
}

function findQuotedSecretOpenEndingAt(line: string, quoteIdx: number, quote: '"' | "'"): number {
  QUOTED_SECRET_OPEN_RE.lastIndex = 0;
  let match = QUOTED_SECRET_OPEN_RE.exec(line);
  while (match) {
    const openQuotePos = match.index + match[0].length - 1;
    if (openQuotePos === quoteIdx && match[1] === quote) {
      return match.index;
    }
    if (openQuotePos > quoteIdx) {
      break;
    }
    match = QUOTED_SECRET_OPEN_RE.exec(line);
  }
  return -1;
}

function detectUnterminatedQuotedSecret(line: string): '"' | "'" | null {
  QUOTED_SECRET_OPEN_RE.lastIndex = 0;
  let match = QUOTED_SECRET_OPEN_RE.exec(line);
  while (match) {
    const quote = match[1] as '"' | "'";
    const valueStart = match.index + match[0].length;
    const closeIdx = findUnescapedQuote(line, valueStart, quote);
    if (closeIdx === -1) {
      return quote;
    }
    if (quote === '"' && isJsonKeyStartAt(line, closeIdx)) {
      QUOTED_SECRET_OPEN_RE.lastIndex = closeIdx;
    } else {
      QUOTED_SECRET_OPEN_RE.lastIndex = closeIdx + 1;
    }
    match = QUOTED_SECRET_OPEN_RE.exec(line);
  }
  return null;
}

function isSecretKeyTail(tail: string, overflowed: boolean): boolean {
  if (!tail) return false;
  return SECRET_KEY_SUFFIX_RE.test(overflowed ? `x${tail}` : tail);
}

interface DiagnosticMultilineState {
  inPrivateKeyBlock: boolean;
  openQuotedSecretQuote: '"' | "'" | null;
  yamlSecretBlockIndent: number | null;
  pendingSecretKeyIndent: number | null;
}

/**
 * O(1)-memory streaming state tracker for oversized diagnostic lines (>16 KiB).
 * Continues tracking PEM private keys, multiline quoted secrets, YAML block scalars,
 * and secret-key-only lines across the discarded suffix so no multiline secret opened
 * past the buffer cap can leak on subsequent lines.
 */
function createOverflowLineTracker(initial: DiagnosticMultilineState) {
  let pemTail = "";
  let pemHeaderKind: "begin" | "end" | null = null;
  let openedPemOnThisLine = false;

  let overflowOpenQuote: '"' | "'" | null = null;
  let overflowEscaped = false;
  let kvStage: "idle" | "in_key" | "after_key_ws" | "after_sep" = "idle";
  let keyTail = "";
  let keyOverflowed = false;
  let tailKeyOnly: "none" | "after_sep" | "comment" = "none";

  let inLeadingWs = true;
  let leadingIndent = 0;
  let dashIndent = 0;
  let sawDashSpace = false;
  let keyIndent = 0;
  let lineStartStage:
    | "leading_ws"
    | "after_dash"
    | "in_key"
    | "after_key_ws"
    | "after_sep"
    | "yaml_tag_or_anchor"
    | "yaml_block_header"
    | "yaml_block_trailing_ws"
    | "yaml_block_comment"
    | "failed" = "leading_ws";
  let lineKeyTail = "";
  let lineKeyOverflowed = false;
  let yamlSawSign = false;
  let yamlSawDigit = false;
  let sawListDash = false;

  const advanceIndent = (cols: number, ch: string): number =>
    ch === "\t" ? cols + (4 - (cols % 4)) : cols + 1;

  const feedPemChar = (ch: string) => {
    if (initial.inPrivateKeyBlock) {
      return;
    }
    pemTail = pemTail.length >= PEM_TAIL_CHARS ? pemTail.slice(1) + ch : pemTail + ch;
    if (pemHeaderKind !== null) {
      if (pemTail.endsWith("PRIVATE KEY-----")) {
        openedPemOnThisLine = pemHeaderKind === "begin";
        pemHeaderKind = null;
      } else if (!PEM_HEADER_CHAR_RE.test(ch)) {
        pemHeaderKind = null;
      }
    }
    if (pemTail.endsWith("-----BEGIN ")) {
      pemHeaderKind = "begin";
    } else if (pemTail.endsWith("-----END ")) {
      pemHeaderKind = "end";
    }
  };

  const feedLineStartChar = (ch: string) => {
    if (lineStartStage === "failed" || lineStartStage === "yaml_block_comment") {
      return;
    }
    if (lineStartStage === "leading_ws") {
      if (ch === " " || ch === "\t") {
        leadingIndent = advanceIndent(leadingIndent, ch);
        return;
      }
      inLeadingWs = false;
      keyIndent = leadingIndent;
      if (ch === "-") {
        dashIndent = leadingIndent + 1;
        sawDashSpace = false;
        lineStartStage = "after_dash";
        return;
      }
      if (ch === '"' || ch === "'") {
        lineKeyTail = "";
        lineKeyOverflowed = false;
        lineStartStage = "in_key";
        return;
      }
      if (KEY_WORD_CHAR_RE.test(ch)) {
        lineKeyTail = ch;
        lineKeyOverflowed = false;
        lineStartStage = "in_key";
        return;
      }
      lineStartStage = "failed";
      return;
    }
    if (lineStartStage === "after_dash") {
      if (ch === " " || ch === "\t") {
        dashIndent = advanceIndent(dashIndent, ch);
        sawDashSpace = true;
        return;
      }
      if (!sawDashSpace) {
        lineStartStage = "failed";
        return;
      }
      sawListDash = true;
      keyIndent = dashIndent;
      if (ch === '"' || ch === "'") {
        lineKeyTail = "";
        lineKeyOverflowed = false;
        lineStartStage = "in_key";
        return;
      }
      if (KEY_WORD_CHAR_RE.test(ch)) {
        lineKeyTail = ch;
        lineKeyOverflowed = false;
        lineStartStage = "in_key";
        return;
      }
      lineStartStage = "failed";
      return;
    }
    if (lineStartStage === "in_key") {
      if (KEY_WORD_CHAR_RE.test(ch)) {
        if (lineKeyTail.length >= MAX_KEY_TAIL_CHARS) {
          lineKeyTail = lineKeyTail.slice(1) + ch;
          lineKeyOverflowed = true;
        } else {
          lineKeyTail += ch;
        }
        return;
      }
      if (!isSecretKeyTail(lineKeyTail, lineKeyOverflowed)) {
        lineStartStage = "failed";
        return;
      }
      if (ch === '"' || ch === "'" || ch === " " || ch === "\t") {
        lineStartStage = "after_key_ws";
        return;
      }
      if (ch === ":") {
        lineStartStage = "after_sep";
        return;
      }
      lineStartStage = "failed";
      return;
    }
    if (lineStartStage === "after_key_ws") {
      if (ch === " " || ch === "\t") {
        return;
      }
      if (ch === ":") {
        lineStartStage = "after_sep";
        return;
      }
      lineStartStage = "failed";
      return;
    }
    if (lineStartStage === "after_sep") {
      if (ch === " " || ch === "\t") {
        return;
      }
      if (ch === "!" || ch === "&") {
        lineStartStage = "yaml_tag_or_anchor";
        return;
      }
      if (ch === "|" || ch === ">") {
        yamlSawSign = false;
        yamlSawDigit = false;
        lineStartStage = "yaml_block_header";
        return;
      }
      lineStartStage = "failed";
      return;
    }
    if (lineStartStage === "yaml_tag_or_anchor") {
      if (ch === " " || ch === "\t") {
        lineStartStage = "after_sep";
      }
      return;
    }
    if (lineStartStage === "yaml_block_header") {
      if ((ch === "+" || ch === "-") && !yamlSawSign) {
        yamlSawSign = true;
        return;
      }
      if (ch >= "1" && ch <= "9" && !yamlSawDigit) {
        yamlSawDigit = true;
        return;
      }
      if (ch === " " || ch === "\t") {
        lineStartStage = "yaml_block_trailing_ws";
        return;
      }
      if (ch === "#") {
        lineStartStage = "yaml_block_comment";
        return;
      }
      lineStartStage = "failed";
      return;
    }
    if (lineStartStage === "yaml_block_trailing_ws") {
      if (ch === " " || ch === "\t") {
        return;
      }
      if (ch === "#") {
        lineStartStage = "yaml_block_comment";
        return;
      }
      lineStartStage = "failed";
    }
  };

  const feedQuotedSecretChar = (ch: string, wasLeadingWs: boolean) => {
    if (initial.openQuotedSecretQuote !== null) {
      return;
    }
    // Indented quoted value on the line following a secret-key-only line (e.g. `password:\n  "secret...`).
    if (
      wasLeadingWs &&
      ch !== " " &&
      ch !== "\t" &&
      initial.pendingSecretKeyIndent !== null &&
      leadingIndent > initial.pendingSecretKeyIndent &&
      (ch === '"' || ch === "'")
    ) {
      overflowOpenQuote = ch;
      overflowEscaped = false;
      kvStage = "idle";
      tailKeyOnly = "none";
      return;
    }

    if (overflowOpenQuote !== null) {
      if (overflowEscaped) {
        overflowEscaped = false;
        return;
      }
      if (ch === "\\") {
        overflowEscaped = true;
        return;
      }
      if (ch === overflowOpenQuote) {
        overflowOpenQuote = null;
        kvStage = "idle";
        tailKeyOnly = "none";
      }
      return;
    }

    if (tailKeyOnly === "after_sep") {
      if (ch === "#") {
        tailKeyOnly = "comment";
      } else if (ch !== " " && ch !== "\t") {
        tailKeyOnly = "none";
      }
    }

    if (KEY_WORD_CHAR_RE.test(ch)) {
      if (kvStage === "in_key") {
        if (keyTail.length >= MAX_KEY_TAIL_CHARS) {
          keyTail = keyTail.slice(1) + ch;
          keyOverflowed = true;
        } else {
          keyTail += ch;
        }
      } else {
        kvStage = "in_key";
        keyTail = ch;
        keyOverflowed = false;
      }
      return;
    }

    if (ch === '"' || ch === "'") {
      if (kvStage === "after_sep") {
        overflowOpenQuote = ch;
        overflowEscaped = false;
        kvStage = "idle";
        tailKeyOnly = "none";
        return;
      }
      if (kvStage === "in_key" && isSecretKeyTail(keyTail, keyOverflowed)) {
        kvStage = "after_key_ws";
        return;
      }
      kvStage = "idle";
      return;
    }

    if (ch === ":" || ch === "=") {
      if (
        (kvStage === "in_key" && isSecretKeyTail(keyTail, keyOverflowed)) ||
        kvStage === "after_key_ws"
      ) {
        kvStage = "after_sep";
        tailKeyOnly = "after_sep";
        return;
      }
      kvStage = "idle";
      return;
    }

    if (ch === " " || ch === "\t") {
      if (kvStage === "in_key") {
        kvStage = isSecretKeyTail(keyTail, keyOverflowed) ? "after_key_ws" : "idle";
      }
      return;
    }

    kvStage = "idle";
  };

  const feedChar = (ch: string) => {
    const wasLeadingWs = inLeadingWs;
    feedPemChar(ch);
    feedLineStartChar(ch);
    feedQuotedSecretChar(ch, wasLeadingWs);
  };

  return {
    feed(str: string) {
      for (let i = 0; i < str.length; i += 1) {
        feedChar(str[i]!);
      }
    },
    feedChar,
    finish(): DiagnosticMultilineState {
      const next: DiagnosticMultilineState = { ...initial };

      if (!next.inPrivateKeyBlock && openedPemOnThisLine) {
        next.inPrivateKeyBlock = true;
      }
      if (next.openQuotedSecretQuote === null && overflowOpenQuote !== null) {
        next.openQuotedSecretQuote = overflowOpenQuote;
      }

      if (next.yamlSecretBlockIndent !== null && !inLeadingWs && leadingIndent <= next.yamlSecretBlockIndent) {
        next.yamlSecretBlockIndent = null;
      }

      if (
        !initial.inPrivateKeyBlock &&
        initial.openQuotedSecretQuote === null &&
        next.yamlSecretBlockIndent === null
      ) {
        const isYamlBlock =
          lineStartStage === "yaml_block_header" ||
          lineStartStage === "yaml_block_trailing_ws" ||
          lineStartStage === "yaml_block_comment";
        const isSecretKeyOnly = tailKeyOnly === "after_sep" || tailKeyOnly === "comment";

        if (next.inPrivateKeyBlock || next.openQuotedSecretQuote !== null) {
          next.pendingSecretKeyIndent = null;
        } else if (isYamlBlock) {
          next.yamlSecretBlockIndent = keyIndent;
          next.pendingSecretKeyIndent = null;
        } else if (isSecretKeyOnly) {
          next.pendingSecretKeyIndent = sawListDash ? keyIndent : leadingIndent;
        } else if (next.pendingSecretKeyIndent !== null) {
          if (inLeadingWs || leadingIndent <= next.pendingSecretKeyIndent) {
            next.pendingSecretKeyIndent = null;
          }
        }
      }

      return next;
    },
  };
}

function createDiagnosticLogBuffer() {
  const sanitizedLines: string[] = [];
  let sanitizedChars = 0;
  let pendingLine = "";
  let overflowTracker: ReturnType<typeof createOverflowLineTracker> | null = null;
  let pendingCr = false;
  let inPrivateKeyBlock = false;
  let openQuotedSecretQuote: '"' | "'" | null = null;
  let yamlSecretBlockIndent: number | null = null;
  let pendingSecretKeyIndent: number | null = null;

  const pushSanitizedLine = (cleanLine: string) => {
    let entry = cleanLine;
    if (entry.length > MAX_DIAGNOSTIC_LOG_CHARS) {
      // Entry is already fully redacted; drop leading excess to stay within budget.
      entry = entry.slice(-MAX_DIAGNOSTIC_LOG_CHARS);
      sanitizedLines.length = 0;
      sanitizedChars = 0;
    }
    sanitizedLines.push(entry);
    sanitizedChars += entry.length + (sanitizedLines.length > 1 ? 1 : 0);
    while (sanitizedChars > MAX_DIAGNOSTIC_LOG_CHARS && sanitizedLines.length > 1) {
      const removed = sanitizedLines.shift()!;
      sanitizedChars -= removed.length + 1;
    }
  };

  const processLine = (rawLine: string): string | null => {
    let line = rawLine;

    if (inPrivateKeyBlock) {
      const endMatch = PRIVATE_KEY_END_RE.exec(line);
      if (!endMatch) {
        return null;
      }
      inPrivateKeyBlock = false;
      pendingSecretKeyIndent = null;
      line = line.slice(endMatch.index + endMatch[0].length);
      if (!line) {
        return null;
      }
    }

    if (openQuotedSecretQuote !== null) {
      const closeIdx = findUnescapedQuote(line, 0, openQuotedSecretQuote);
      if (closeIdx === -1) {
        return null;
      }
      const activeQuote = openQuotedSecretQuote;
      openQuotedSecretQuote = null;
      pendingSecretKeyIndent = null;
      if (activeQuote === '"' && isJsonKeyStartAt(line, closeIdx)) {
        line = line.slice(closeIdx);
      } else {
        const kvStart = findQuotedSecretOpenEndingAt(line, closeIdx, activeQuote);
        line = kvStart !== -1 ? line.slice(kvStart) : line.slice(closeIdx + 1);
      }
      if (!line) {
        return null;
      }
    }

    if (yamlSecretBlockIndent !== null) {
      if (BLANK_LINE_RE.test(line)) {
        return null;
      }
      const lineIndent = measureIndent(LEADING_INDENT_RE.exec(line)?.[1] ?? "");
      if (lineIndent > yamlSecretBlockIndent) {
        return null;
      }
      yamlSecretBlockIndent = null;
    }

    const beginMatch = PRIVATE_KEY_BEGIN_RE.exec(line);
    if (beginMatch) {
      const afterBegin = line.slice(beginMatch.index + beginMatch[0].length);
      if (!PRIVATE_KEY_END_RE.test(afterBegin)) {
        const prefix = line.slice(0, beginMatch.index);
        const sanitizedPrefix = prefix ? sanitizeDiagnosticLine(prefix) : "";
        inPrivateKeyBlock = true;
        const unterminatedQuote = detectUnterminatedQuotedSecret(line);
        if (unterminatedQuote !== null) {
          openQuotedSecretQuote = unterminatedQuote;
        }
        pendingSecretKeyIndent = null;
        return `${sanitizedPrefix}[REDACTED:PRIVATE_KEY]`;
      }
    }

    const yamlBlockMatch = YAML_BLOCK_SCALAR_SECRET_RE.exec(line);
    if (yamlBlockMatch) {
      pendingSecretKeyIndent = null;
      yamlSecretBlockIndent = measureIndent(yamlBlockMatch[2] ?? "");
      const sanitizedPrefix = sanitizeDiagnosticLine(yamlBlockMatch[1]!);
      return `${sanitizedPrefix}[REDACTED:SECRET]`;
    }

    if (pendingSecretKeyIndent !== null) {
      if (!BLANK_LINE_RE.test(line)) {
        const leadingWs = LEADING_INDENT_RE.exec(line)?.[1] ?? "";
        if (measureIndent(leadingWs) > pendingSecretKeyIndent) {
          const trimmed = line.slice(leadingWs.length);
          if (
            (trimmed[0] === '"' || trimmed[0] === "'") &&
            findUnescapedQuote(trimmed, 1, trimmed[0]) === -1
          ) {
            openQuotedSecretQuote = trimmed[0];
            pendingSecretKeyIndent = null;
          }
          return `${leadingWs}[REDACTED:SECRET]`;
        }
      }
      pendingSecretKeyIndent = null;
    }

    const sanitized = sanitizeDiagnosticLine(line);
    const unterminatedQuote = detectUnterminatedQuotedSecret(line);
    if (unterminatedQuote !== null) {
      openQuotedSecretQuote = unterminatedQuote;
      pendingSecretKeyIndent = null;
    } else if (SECRET_KEY_ONLY_LINE_RE.test(line)) {
      pendingSecretKeyIndent = measureIndent(LEADING_KEY_PREFIX_RE.exec(line)?.[1] ?? "");
    }
    return sanitized;
  };

  const commitPendingLine = () => {
    if (overflowTracker !== null) {
      const nextState = overflowTracker.finish();
      inPrivateKeyBlock = nextState.inPrivateKeyBlock;
      openQuotedSecretQuote = nextState.openQuotedSecretQuote;
      yamlSecretBlockIndent = nextState.yamlSecretBlockIndent;
      pendingSecretKeyIndent = nextState.pendingSecretKeyIndent;
      overflowTracker = null;
      pendingLine = "";
      return;
    }
    const line = pendingLine;
    pendingLine = "";
    const sanitized = processLine(line);
    if (sanitized !== null) {
      pushSanitizedLine(sanitized);
    }
  };

  const handleOversizedPendingLine = () => {
    const line = pendingLine;
    pendingLine = "";
    overflowTracker = createOverflowLineTracker({
      inPrivateKeyBlock,
      openQuotedSecretQuote,
      yamlSecretBlockIndent,
      pendingSecretKeyIndent,
    });
    overflowTracker.feed(line);
  };

  return {
    append(text: string) {
      for (let i = 0; i < text.length; i += 1) {
        const ch = text[i]!;
        if (pendingCr) {
          pendingCr = false;
          if (ch === "\n") {
            continue;
          }
        }
        if (ch === "\r" || ch === "\n") {
          if (ch === "\r") {
            pendingCr = true;
          }
          commitPendingLine();
          continue;
        }
        if (overflowTracker !== null) {
          overflowTracker.feedChar(ch);
          continue;
        }
        pendingLine += ch;
        if (pendingLine.length > MAX_PENDING_LOG_LINE_CHARS) {
          // Drop the entire oversized unredacted line rather than slicing into a secret key or URL,
          // while continuing to track multiline secret state across the discarded suffix.
          handleOversizedPendingLine();
        }
      }
    },
    getSanitized(): string {
      // Only return completed (newline-terminated) lines; never flush unfinished trailing lines
      // that may have been cut off mid-credential or mid-JSON string.
      return sanitizedLines.join("\n");
    },
  };
}

function isSingleQuoteBoundaryPrefix(beforeQuote: string): boolean {
  return beforeQuote.length === 0 || SINGLE_QUOTE_PREFIX_BOUNDARY_RE.test(beforeQuote);
}

function stripMatchedWrappers(prefix: string, candidate: string): string {
  let c = candidate;
  const openers: string[] = [];
  for (let i = prefix.length - 1; i >= 0; i -= 1) {
    const ch = prefix[i]!;
    if (ch === "'") {
      if (isSingleQuoteBoundaryPrefix(prefix.slice(0, i))) {
        openers.unshift(ch);
        continue;
      }
      break;
    }
    if (WRAPPING_PAIRS.some(([o]) => o === ch)) {
      openers.unshift(ch);
      continue;
    }
    break;
  }
  for (const open of openers) {
    if (c.length === 0) break;
    const close = c[c.length - 1];
    const matched =
      (open === "'" && close === "'") ||
      WRAPPING_PAIRS.some(([o, cl]) => o === open && cl === close);
    if (!matched) break;
    c = c.slice(0, -1);
  }
  return c;
}

function stripSurroundingDelimiters(prefix: string, candidate: string): string {
  if (prefix.endsWith("'") && isSingleQuoteBoundaryPrefix(prefix.slice(0, -1))) {
    const structuredFieldEnd = /'(?=[,;]+(?:[A-Za-z0-9_-]+=|'[A-Za-z0-9_-]+':))/.exec(candidate);
    if (structuredFieldEnd) {
      return candidate.slice(0, structuredFieldEnd.index);
    }
    const closingQuoteMatch = /^([\s\S]*)'[,;.)\]}]*$/.exec(candidate);
    if (closingQuoteMatch) {
      return closingQuoteMatch[1]!;
    }
  }
  return stripMatchedWrappers(prefix, candidate);
}

function extractValidatedTunnelUrl(token: string, urlPattern: RegExp): string | undefined {
  const schemeMatch = /https?:\/\//i.exec(token);
  if (!schemeMatch) {
    return undefined;
  }
  const prefix = token.slice(0, schemeMatch.index);
  const candidate = stripSurroundingDelimiters(prefix, token.slice(schemeMatch.index));

  const schemeIdx = candidate.indexOf("://");
  if (schemeIdx === -1) {
    return undefined;
  }
  const afterScheme = candidate.slice(schemeIdx + 3);
  const authorityEnd = afterScheme.search(/[/?#]/);
  const rawAuthority = authorityEnd === -1 ? afterScheme : afterScheme.slice(0, authorityEnd);
  if (!rawAuthority || rawAuthority.includes("@") || rawAuthority.includes("\\")) {
    return undefined;
  }

  let parsed: URL;
  try {
    parsed = new URL(candidate);
  } catch {
    return undefined;
  }
  if (parsed.protocol !== "https:" && parsed.protocol !== "http:") {
    return undefined;
  }
  if (parsed.username || parsed.password) {
    return undefined;
  }
  if (parsed.hash || candidate.includes("#")) {
    return undefined;
  }
  if (!parsed.hostname) {
    return undefined;
  }

  const nonGlobalPattern = new RegExp(urlPattern.source, urlPattern.flags.replace(/[gy]/g, ""));
  const match = nonGlobalPattern.exec(candidate);
  if (!match || match.index !== 0 || match[0] !== candidate) {
    return undefined;
  }

  const strippedPath = parsed.pathname.replace(/\/+$/, "");
  const pathPart = strippedPath || (parsed.search ? "/" : "");
  return `${parsed.origin}${pathPart}${parsed.search}`;
}

export interface CommandTunnelOptions {
  /**
   * Shell command template containing `{port}`, e.g.:
   * `ngrok http {port}` or `ssh -R 80:127.0.0.1:{port} nokey@localhost.run`
   */
  commandTemplate: string;
  /** Optional custom regex to extract the public HTTPS URL from stdout/stderr. */
  urlPattern?: RegExp;
  /** Timeout in ms waiting for public URL. Defaults to 20000ms. */
  startupTimeoutMs?: number;
  spawnImpl?: typeof spawn;
  /** Optional custom teardown implementation (for deterministic unit tests). */
  terminateImpl?: (child: ChildProcess, groupKnownGone: () => boolean) => Promise<void>;
}

const IS_WINDOWS = process.platform === "win32";
const TERM_GRACE_MS = 2000;
const KILL_WAIT_MS = 1000;
const POLL_MS = 25;

const sleep = (ms: number) => new Promise<void>((r) => setTimeout(r, ms));

/** Signal the whole POSIX process group led by `pid`. Never throws (ESRCH = already gone). */
function signalGroup(pid: number, signal: NodeJS.Signals | 0): boolean {
  try {
    process.kill(-pid, signal);
    return true;
  } catch {
    return false;
  }
}

async function waitForGroupGone(pid: number, timeoutMs: number): Promise<boolean> {
  const deadline = Date.now() + timeoutMs;
  while (signalGroup(pid, 0)) {
    if (Date.now() >= deadline) return false;
    await sleep(POLL_MS);
  }
  return true;
}

function waitForExit(child: ChildProcess, timeoutMs: number): Promise<void> {
  return new Promise((resolveDone) => {
    if (child.exitCode !== null || child.signalCode) {
      resolveDone();
      return;
    }
    const timer = setTimeout(resolveDone, timeoutMs);
    child.once("exit", () => {
      clearTimeout(timer);
      resolveDone();
    });
  });
}

/** taskkill exit code when the target PID does not exist (already gone). */
const TASKKILL_NOT_FOUND = 128;

export interface TaskkillResult {
  code: number | null;
  error?: Error;
}

/** Run `taskkill /PID <pid> /T /F`. Never throws; reports exit code or spawn error. */
export function runTaskkill(pid: number, spawnImpl: typeof spawn = spawn): Promise<TaskkillResult> {
  return new Promise((resolveDone) => {
    try {
      const killer = spawnImpl("taskkill", ["/PID", String(pid), "/T", "/F"], {
        stdio: "ignore",
        windowsHide: true,
      });
      killer.once("error", (error) => resolveDone({ code: null, error }));
      killer.once("exit", (code) => resolveDone({ code }));
    } catch (error) {
      resolveDone({ code: null, error: error instanceof Error ? error : new Error(String(error)) });
    }
  });
}

function destroyStdio(child: ChildProcess): void {
  for (const stream of [child.stdout, child.stderr, child.stdin]) {
    try {
      stream?.destroy();
    } catch {
      // ignore
    }
  }
}

export interface TerminateOptions {
  isWindows?: boolean;
  taskkill?: (pid: number) => Promise<TaskkillResult>;
  /**
   * True (default) when `child` is a shell wrapper (`shell: true`) that may have spawned
   * descendant processes. On Windows, if the shell leader has already exited before tree kill
   * starts (or exits before `taskkill /T /F` finds it), descendant termination cannot be
   * confirmed without risking a recycled PID — so teardown fails closed unless `shellWrapped`
   * is explicitly `false`.
   */
  shellWrapped?: boolean;
}

/** Tears down the tunnel process tree. Rejects if teardown could not be confirmed. */
export async function terminate(
  child: ChildProcess,
  groupKnownGone: () => boolean,
  opts: TerminateOptions = {},
): Promise<void> {
  const isWindows = opts.isWindows ?? IS_WINDOWS;
  const taskkill = opts.taskkill ?? ((p: number) => runTaskkill(p));
  const shellWrapped = opts.shellWrapped ?? true;
  const pid = child.pid;
  const leaderGoneAtStart = child.exitCode !== null || !!child.signalCode;

  try {
    if (isWindows && pid !== undefined) {
      if (leaderGoneAtStart) {
        // Windows can reuse a PID immediately after the leader exits, so never call taskkill
        // on an already-exited PID (it could terminate an unrelated process tree).
        if (shellWrapped) {
          throw new Error(
            "Failed to confirm tunnel process tree termination (shell leader already exited before tree kill; refusing to run taskkill on a potentially recycled PID)",
          );
        }
        return;
      }
      const res = await taskkill(pid);
      if (res.code !== 0) {
        const taskkillDetail = res.error ? `error: ${res.error.message}` : `exit code ${res.code}`;
        // Re-read leader state: it may have exited while taskkill was running.
        const leaderGone = child.exitCode !== null || !!child.signalCode;
        if (!leaderGone) {
          // Tree kill failed with a live leader: fall back to killing the shell for best-effort
          // cleanup, but reject because descendant termination could not be confirmed.
          try {
            child.kill();
          } catch {
            // ignore
          }
          await waitForExit(child, TERM_GRACE_MS);
          if (child.exitCode === null && !child.signalCode) {
            throw new Error(
              `Failed to terminate tunnel process tree (taskkill ${taskkillDetail}); leader did not exit`,
            );
          }
          throw new Error(
            `Failed to terminate tunnel process tree (taskkill ${taskkillDetail}); fallback only terminated shell leader`,
          );
        } else if (res.code !== TASKKILL_NOT_FOUND || shellWrapped) {
          // For a shell-wrapped command on Windows, exit code 128 ("not found") only proves the
          // shell PID was absent when taskkill ran; descendant tunnel processes may still be alive.
          throw new Error(
            res.code === TASKKILL_NOT_FOUND
              ? `Failed to confirm tunnel process tree termination (taskkill ${taskkillDetail}; shell leader exited before tree kill could confirm descendants)`
              : `Failed to terminate tunnel process tree (taskkill ${taskkillDetail})`,
          );
        }
      }
    } else if (!isWindows && pid !== undefined) {
      // Spawned detached: pid is the owned pgid, so signal the whole group even if the
      // shell leader already exited (descendants may outlive it). The only skip is when the
      // group was observed fully gone at leader exit, which avoids signalling a recycled pgid.
      if (!groupKnownGone()) {
        signalGroup(pid, "SIGTERM");
        if (!(await waitForGroupGone(pid, TERM_GRACE_MS))) {
          signalGroup(pid, "SIGKILL");
          if (!(await waitForGroupGone(pid, KILL_WAIT_MS))) {
            throw new Error("Failed to terminate tunnel process group");
          }
        }
      }
    } else if (!leaderGoneAtStart) {
      // No pid (e.g. injected spawn stub): fall back to signalling the child directly.
      const exited = waitForExit(child, TERM_GRACE_MS);
      try {
        child.kill("SIGTERM");
      } catch {
        // ignore
      }
      await exited;
      if (child.exitCode === null && !child.signalCode) {
        try {
          child.kill("SIGKILL");
        } catch {
          // ignore
        }
      }
    }
  } finally {
    destroyStdio(child);
  }
}

const stopping = new WeakMap<ChildProcess, Promise<void>>();

/**
 * Shared teardown: concurrent callers get the exact same in-flight promise, and once teardown
 * succeeds every subsequent caller receives that resolved promise. If an attempt rejects, the
 * cache entry is cleared before rejecting so a later caller can retry cleanup.
 */
function stopProcess(
  child: ChildProcess,
  groupKnownGone: () => boolean,
  terminateImpl: (child: ChildProcess, groupKnownGone: () => boolean) => Promise<void> = terminate,
): Promise<void> {
  let p = stopping.get(child);
  if (!p) {
    let raw: Promise<void>;
    try {
      raw = terminateImpl(child, groupKnownGone);
    } catch (err) {
      raw = Promise.reject(err);
    }
    const attempt: Promise<void> = raw.catch((err) => {
      if (stopping.get(child) === attempt) {
        stopping.delete(child);
      }
      throw err;
    });
    stopping.set(child, attempt);
    p = attempt;
  }
  return p;
}

/**
 * Generic pluggable command tunnel adapter so any CLI tunnel tool (ngrok, bore,
 * localhost.run, tailscale funnel, corporate tunnel) works without modifying peekfeed.
 */
export class CommandTunnelAdapter implements StreamTransportAdapter {
  readonly mode = "local_tunnel" as const;
  private readonly options: CommandTunnelOptions;

  constructor(options: CommandTunnelOptions) {
    if (!options.commandTemplate.trim()) {
      throw new Error("commandTemplate is required");
    }
    this.options = options;
  }

  async start(params: { localPort: number; streamId: string }): Promise<TransportHandle> {
    if (
      !Number.isInteger(params.localPort) ||
      params.localPort < 1 ||
      params.localPort > 65535
    ) {
      throw new Error("Invalid localPort for command tunnel: expected an integer in 1..65535");
    }
    if (
      typeof params.streamId !== "string" ||
      params.streamId.length === 0 ||
      params.streamId.length > MAX_STREAM_ID_LENGTH ||
      !SAFE_STREAM_ID_RE.test(params.streamId)
    ) {
      throw new Error(
        `Invalid streamId for command tunnel: must be 1..${MAX_STREAM_ID_LENGTH} characters matching /^[A-Za-z0-9._-]+$/`,
      );
    }

    const command = this.options.commandTemplate
      .replaceAll("{port}", String(params.localPort))
      .replaceAll("{streamId}", params.streamId);
    const urlPattern = this.options.urlPattern ?? GENERIC_HTTPS_URL_RE;
    const timeoutMs = this.options.startupTimeoutMs ?? 20_000;
    const spawnFn = this.options.spawnImpl ?? spawn;
    const terminateImpl = this.options.terminateImpl ?? terminate;

    const child = spawnFn(command, {
      shell: true,
      // POSIX: own process group so close()/failure can signal the shell AND its children.
      detached: !IS_WINDOWS,
      windowsHide: true,
      stdio: ["ignore", "pipe", "pipe"],
    });

    // POSIX: the group is owned from spawn time (pgid === child.pid). Record whether it was
    // already fully gone when the leader exited, so a much later close() never signals a
    // recycled pgid; otherwise close() keeps signalling the group until it is verified gone.
    let groupGone = false;
    const groupKnownGone = () => groupGone;
    child.once("exit", () => {
      if (!IS_WINDOWS && child.pid !== undefined && !signalGroup(child.pid, 0)) groupGone = true;
    });

    const publicUrl = await new Promise<string>((resolveUrl, rejectUrl) => {
      let settled = false;

      const createStreamScanner = () => {
        const decoder = new StringDecoder("utf8");
        const diagnosticLogs = createDiagnosticLogBuffer();
        let pending = "";
        let discardUntilDelimiter = false;

        const emitPendingToken = (): boolean => {
          if (!pending) return false;
          const token = pending;
          pending = "";
          const validUrl = extractValidatedTunnelUrl(token, urlPattern);
          if (validUrl) {
            finish(null, validUrl);
            return true;
          }
          return false;
        };

        const consumeText = (text: string, flushRemaining: boolean) => {
          if (settled) return;
          if (text) {
            diagnosticLogs.append(text);
          }

          for (let i = 0; i < text.length; i += 1) {
            if (settled) return;
            const ch = text[i]!;

            if (isHardDelimiterChar(ch)) {
              if (discardUntilDelimiter) {
                discardUntilDelimiter = false;
                pending = "";
              } else if (emitPendingToken()) {
                return;
              }
              continue;
            }

            if (discardUntilDelimiter) {
              continue;
            }

            pending += ch;
            if (pending.length > MAX_PENDING_TOKEN_CHARS) {
              const schemeMatch = /https?:\/\//i.exec(pending);
              if (schemeMatch) {
                const keepFrom = Math.max(0, schemeMatch.index - 8);
                const urlTail = pending.slice(keepFrom);
                if (urlTail.length > MAX_PENDING_TOKEN_CHARS) {
                  discardUntilDelimiter = true;
                  pending = "";
                } else {
                  pending = urlTail;
                }
              } else {
                // Keep enough tail to preserve any partial scheme prefix and quote/wrapper prefix.
                pending = pending.slice(-16);
              }
            }
          }

          if (flushRemaining && !settled) {
            // Never flush unfinished (non-newline-terminated) diagnostic lines on stream EOF.
            if (discardUntilDelimiter) {
              discardUntilDelimiter = false;
              pending = "";
            } else {
              emitPendingToken();
            }
          }
        };

        return {
          onData: (chunk: Buffer | string) => {
            const text = typeof chunk === "string" ? chunk : decoder.write(chunk);
            if (text) consumeText(text, false);
          },
          onEnd: () => {
            const remaining = decoder.end();
            consumeText(remaining, true);
          },
          getSanitizedLogs: () => diagnosticLogs.getSanitized(),
        };
      };

      const stdoutScanner = createStreamScanner();
      const stderrScanner = createStreamScanner();
      const getDiagnosticOutput = () =>
        [stdoutScanner.getSanitizedLogs(), stderrScanner.getSanitizedLogs()]
          .filter((part) => part.length > 0)
          .join("\n");

      const finish = (err: Error | null, url?: string) => {
        if (settled) return;
        settled = true;
        clearTimeout(timer);
        child.stdout?.off("data", stdoutScanner.onData);
        child.stdout?.off("end", stdoutScanner.onEnd);
        child.stderr?.off("data", stderrScanner.onData);
        child.stderr?.off("end", stderrScanner.onEnd);
        if (err) {
          // Finish teardown BEFORE rejecting so callers never observe failure while the tunnel lives.
          void stopProcess(child, groupKnownGone, terminateImpl).then(
            () => rejectUrl(err),
            (teardownErr) => rejectUrl(new Error(`${err.message}\n${(teardownErr as Error).message}`)),
          );
        } else {
          // Keep stdio draining so long-lived tunnel processes cannot block on full pipe buffers.
          child.stdout?.resume();
          child.stderr?.resume();
          resolveUrl(url!);
        }
      };

      const timer = setTimeout(() => {
        finish(
          new Error(
            `Timed out after ${timeoutMs}ms waiting for tunnel URL. Output:\n${getDiagnosticOutput()}`,
          ),
        );
      }, timeoutMs);

      child.stdout?.on("data", stdoutScanner.onData);
      child.stdout?.once("end", stdoutScanner.onEnd);
      child.stderr?.on("data", stderrScanner.onData);
      child.stderr?.once("end", stderrScanner.onEnd);
      child.once("error", (err) => finish(err));
      child.once("exit", (code) => {
        finish(
          new Error(
            `Tunnel command exited early (code=${code ?? "null"}). Output:\n${getDiagnosticOutput()}`,
          ),
        );
      });
    });

    return {
      mode: "local_tunnel",
      publicUrl,
      // Not `async`: concurrent callers share the in-flight promise, succeeded teardowns stay cached,
      // and failed attempts clear the cache in stopProcess() so subsequent close() calls can retry.
      close: () => stopProcess(child, groupKnownGone, terminateImpl),
    };
  }
}
