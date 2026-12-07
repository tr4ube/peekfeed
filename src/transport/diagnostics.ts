import { scrubSecretsAndPii } from "../security/scrubber.ts";
import { sanitizeTerminalText } from "../tui/host-tui.ts";

const DEFAULT_MAX_DIAGNOSTIC_CHARS = 2000;
const DEFAULT_MAX_LINE_CHARS = 512;
const DEFAULT_MAX_PENDING_LINE_CHARS = 16_384;
const TRUNCATED_OVERSIZED_STREAM = "[diagnostic output truncated: oversized line omitted]";

const ALREADY_REDACTED_EXACT_RE = /^\[REDACTED:[A-Z0-9_]+\]$/;
const PEM_BEGIN_RE = /-----BEGIN [A-Z0-9 ]{0,40}PRIVATE KEY(?: BLOCK)?-----/i;
const PEM_END_RE = /-----END [A-Z0-9 ]{0,40}PRIVATE KEY(?: BLOCK)?-----/i;
const PEM_SINGLE_LINE_RE =
  /-----BEGIN [A-Z0-9 ]{0,40}PRIVATE KEY(?: BLOCK)?-----[\s\S]*?-----END [A-Z0-9 ]{0,40}PRIVATE KEY(?: BLOCK)?-----/gi;
const ALREADY_REDACTED_URI_USERINFO_RE = /^\[REDACTED:[A-Z0-9_]+\]@/;
const AUTH_HEADER_RE = /\b((?:Proxy-)?Authorization["']?[ \t]*:[ \t]*)([^\r\n]+)/gi;
const AUTH_SCHEME_PREFIX_RE =
  /^(Basic|Bearer|Digest|Token|ApiKey|OAuth|AWS4-HMAC-SHA256|Negotiate|NTLM|HOBA|Mutual|SCRAM-SHA-256|SCRAM-SHA-1|VAPID|DPoP)[ \t]+/i;
const ALREADY_REDACTED_AUTH_VALUE_RE =
  /^(?:Bearer[ \t]+\[REDACTED:BEARER\]|(?:(?:Basic|Bearer|Digest|Token|ApiKey|OAuth|AWS4-HMAC-SHA256|Negotiate|NTLM|HOBA|Mutual|SCRAM-SHA-256|SCRAM-SHA-1|VAPID|DPoP)[ \t]+)?\[REDACTED:AUTH\])$/i;
const BASIC_TOKEN_RE = /\b(Basic[ \t]+)([A-Za-z0-9+/]{8,}={0,2})(?=$|[\s,;'"`<>()\[\]{}])/gi;
const COOKIE_HEADER_RE = /\b((?:Set-)?Cookie["']?[ \t]*:[ \t]*)([^\r\n]+)/gi;
const SECRET_HEADER_RE =
  /\b((?:X-(?:Api|Auth|Access|Session|Refresh|Secret|Csrf|Xsrf|Amz-Security|Amz-Credential|Amz-Signature|Goog-Api|Functions|Client|Private|Internal)[A-Za-z0-9-]*|Api-Key|Private-Token|Ocp-Apim-Subscription-Key|Proxy-Authenticate|WWW-Authenticate)["']?[ \t]*:[ \t]*)([^\r\n]+)/gi;
const SENSITIVE_CLI_FLAG_SUFFIXES = new Set([
  "token",
  "authtoken",
  "password",
  "passwd",
  "pwd",
  "secret",
  "apikey",
  "key",
  "auth",
  "passphrase",
  "credential",
  "credentials",
]);
const URL_QUERY_OR_HASH_RE = /([a-z][a-z0-9+.-]{1,15}:\/\/[^\s"'`<>?#]+)([?#][^\s"'`<>]*)/gi;
const SECRET_FIELD_KEY_CORE =
  "(?:[A-Za-z0-9]+[_.-]+)*(?:passwords?|passwd|pwd|passphrases?|secret[_-]?keys?|secretkeys?|secrets?|tokens?|api[_-]?keys?|apikeys?|access[_-]?tokens?|refresh[_-]?tokens?|client[_-]?secrets?|private[_-]?keys?|auth[_-]?tokens?|authtokens?|credentials?)";
const SECRET_FIELD_KEY_EXACT_RE = new RegExp(`^${SECRET_FIELD_KEY_CORE}$`, "i");
const LINE_SECRET_YAML_OR_KV_RE = new RegExp(
  `^([ \\t]*)((?:-[ \\t]+)+)?(["']?)(${SECRET_FIELD_KEY_CORE})\\3([ \\t]*)([:=])(?!\\/\\/)([ \\t]*)([^\\r\\n]*)$`,
  "i",
);
const YAML_MAPPING_KEY_LINE_RE = /^[ \t]*["']?[A-Za-z0-9_.-]+["']?[ \t]*:(?:[ \t]|$)/;
const YAML_SEQUENCE_ITEM_LINE_RE = /^[ \t]*-(?:[ \t]|$)/;
const YAML_BLOCK_SCALAR_HEADER_RE = /^[|>](?:[+-]\d?|\d[+-]?)?(?:[ \t]+#[^\r\n]*)?[ \t]*$/;
const TRAILING_SECRET_KEY_RE = new RegExp(
  `(?:^|[\\s,{])["']?(?:(?:proxy-)?authorization|(?:set-)?cookie|${SECRET_FIELD_KEY_CORE})["']?[ \\t]*[:=][ \\t]*(?:[|>](?:[+-]\\d?|\\d[+-]?)?(?:[ \\t]+#[^\\r\\n]*)?)?[ \\t]*$`,
  "i",
);
const SENSITIVE_HEADER_LINE_RE =
  /\b(?:(?:Proxy-)?Authorization|(?:Set-)?Cookie|X-(?:Api|Auth|Access|Session|Refresh|Secret|Csrf|Xsrf|Amz-Security|Amz-Credential|Amz-Signature|Goog-Api|Functions|Client|Private|Internal)[A-Za-z0-9-]*|Api-Key|Private-Token|Ocp-Apim-Subscription-Key|Proxy-Authenticate|WWW-Authenticate)["']?[ \t]*:/i;

export type TunnelLiteralSecretMasker =
  | ((input: string) => string)
  | { mask(input: string): { text: string } | string };

export interface TunnelDiagnosticLogOptions {
  maxTotalChars?: number;
  maxLineChars?: number;
  maxPendingLineChars?: number;
  workspaceRoot?: string;
  /**
   * Optional workspace literal-secret masker (e.g. `EnvLiteralMasker` loaded from `.env` files)
   * so unlabeled, low-entropy secrets printed by tunnel subprocesses are redacted before retention.
   */
  literalSecretMasker?: TunnelLiteralSecretMasker;
}

function applyLiteralSecretMasker(
  text: string,
  masker: TunnelLiteralSecretMasker | undefined,
): string {
  if (!text || !masker) {
    return text;
  }
  if (typeof masker === "function") {
    return masker(text);
  }
  const result = masker.mask(text);
  return typeof result === "string" ? result : result.text;
}

export interface TunnelStreamDiagnosticCollector {
  push(text: string): void;
}

function isAlreadyRedactedToken(value: string): boolean {
  const unquoted = value.trim().replace(/^["']|["']$/g, "");
  return ALREADY_REDACTED_EXACT_RE.test(unquoted);
}

function isFlagNameCharCode(code: number): boolean {
  return (
    (code >= 65 && code <= 90) ||
    (code >= 97 && code <= 122) ||
    (code >= 48 && code <= 57) ||
    code === 45 || // -
    code === 95 // _
  );
}

function isSensitiveCliFlagName(rawName: string): boolean {
  const lower = rawName.toLowerCase();
  if (lower === "p" || SENSITIVE_CLI_FLAG_SUFFIXES.has(lower)) {
    return true;
  }
  let segStart = 0;
  for (let i = 0; i < lower.length; i += 1) {
    const ch = lower.charCodeAt(i);
    const isSep = ch === 45 || ch === 95;
    const isAlnum = (ch >= 97 && ch <= 122) || (ch >= 48 && ch <= 57);
    if (isSep) {
      if (i === segStart) {
        return false;
      }
      segStart = i + 1;
    } else if (!isAlnum) {
      return false;
    }
  }
  if (segStart === 0 || segStart >= lower.length) {
    return false;
  }
  return SENSITIVE_CLI_FLAG_SUFFIXES.has(lower.slice(segStart));
}

function isCliFlagBoundaryBefore(text: string, index: number): boolean {
  if (index === 0) return true;
  const ch = text[index - 1]!;
  return (
    ch === " " ||
    ch === "\t" ||
    ch === "\r" ||
    ch === "\n" ||
    ch === '"' ||
    ch === "'" ||
    ch === "`" ||
    ch === "(" ||
    ch === "[" ||
    ch === ","
  );
}

function canOpenOuterQuote(text: string, index: number): boolean {
  if (index > 0) {
    const prev = text.charCodeAt(index - 1);
    const isWordChar =
      (prev >= 65 && prev <= 90) ||
      (prev >= 97 && prev <= 122) ||
      (prev >= 48 && prev <= 57) ||
      prev === 95;
    if (isWordChar) {
      return false;
    }
  }
  if (index + 1 < text.length && (text[index + 1] === " " || text[index + 1] === "\t")) {
    if (index === 0) return false;
    const prev = text[index - 1]!;
    if (prev !== ":" && prev !== "=" && prev !== "[" && prev !== "," && prev !== "(" && prev !== "{") {
      return false;
    }
  }
  return true;
}

function readCliFlagToken(text: string, start: number): { nameEnd: number; sensitive: boolean } {
  const len = text.length;
  let nameStart = start + 1;
  if (nameStart < len && text[nameStart] === "-") {
    nameStart += 1;
  }
  let nameEnd = nameStart;
  while (nameEnd < len && isFlagNameCharCode(text.charCodeAt(nameEnd))) {
    nameEnd += 1;
  }
  if (nameEnd === nameStart) {
    return { nameEnd, sensitive: false };
  }
  return {
    nameEnd,
    sensitive: isSensitiveCliFlagName(text.slice(nameStart, nameEnd)),
  };
}

function scanQuotedContent(
  text: string,
  startIndex: number,
  quote: string,
  outerQuote: string | null = null,
): { contentEnd: number; end: number; closed: boolean } {
  const len = text.length;
  let i = startIndex;
  while (i < len) {
    const c = text[i]!;
    if (c === "\r" || c === "\n") {
      return { contentEnd: i, end: i, closed: false };
    }
    if (outerQuote !== null && c === outerQuote) {
      return { contentEnd: i, end: i, closed: false };
    }
    if (c === "\\" && i + 1 < len && text[i + 1] !== "\r" && text[i + 1] !== "\n") {
      i += 2;
      continue;
    }
    if (c === quote) {
      return { contentEnd: i, end: i + 1, closed: true };
    }
    i += 1;
  }
  return { contentEnd: i, end: i, closed: false };
}

function scanQuotedStringElement(
  text: string,
  openIndex: number,
  quote: string,
  outerQuote: string | null = null,
): { contentEnd: number; end: number; closed: boolean } {
  return scanQuotedContent(text, openIndex + 1, quote, outerQuote);
}

function scanEscapedQuotedContent(
  text: string,
  startIndex: number,
  quoteChar: '"' | "'",
  outerQuote: string | null,
): { contentEnd: number; end: number; closed: boolean } {
  const len = text.length;
  let i = startIndex;
  while (i < len) {
    const c = text[i]!;
    if (c === "\r" || c === "\n") {
      return { contentEnd: i, end: i, closed: false };
    }
    if (outerQuote !== null && c === outerQuote) {
      return { contentEnd: i, end: i, closed: false };
    }
    if (c === "\\") {
      if (
        i + 3 < len &&
        text[i + 1] === "\\" &&
        text[i + 2] === "\\" &&
        (text[i + 3] === quoteChar || text[i + 3] === "\\")
      ) {
        i += 4;
        continue;
      }
      if (i + 1 < len && text[i + 1] === quoteChar) {
        return { contentEnd: i, end: i + 2, closed: true };
      }
      if (i + 1 < len && text[i + 1] !== "\r" && text[i + 1] !== "\n") {
        i += 2;
        continue;
      }
    }
    i += 1;
  }
  return { contentEnd: i, end: i, closed: false };
}

function scanEscapedQuotedStringElement(
  text: string,
  openIndex: number,
  quoteChar: '"' | "'",
  outerQuote: string | null,
): { contentEnd: number; end: number; closed: boolean } {
  return scanEscapedQuotedContent(text, openIndex + 2, quoteChar, outerQuote);
}

function isValidArrayElementPrefix(text: string, start: number): boolean {
  let pos = start - 1;
  while (pos >= 0 && (text[pos] === " " || text[pos] === "\t")) {
    pos -= 1;
  }
  if (pos < 0) {
    return true;
  }
  const prev = text[pos]!;
  return prev !== ":" && prev !== "=";
}

type ArrayTriviaResult =
  | { kind: "eol"; inBlockComment: boolean }
  | { kind: "token"; pos: number };

function skipArrayTrivia(
  text: string,
  startPos: number,
  inBlockComment: boolean,
): ArrayTriviaResult {
  const len = text.length;
  let pos = startPos;
  let insideBlock = inBlockComment;

  while (pos < len) {
    if (insideBlock) {
      const closeIdx = text.indexOf("*/", pos);
      if (closeIdx === -1) {
        return { kind: "eol", inBlockComment: true };
      }
      pos = closeIdx + 2;
      insideBlock = false;
      continue;
    }

    while (pos < len && (text[pos] === " " || text[pos] === "\t")) {
      pos += 1;
    }
    if (pos >= len) {
      return { kind: "eol", inBlockComment: false };
    }

    const ch = text[pos]!;
    if (ch === "#") {
      return { kind: "eol", inBlockComment: false };
    }
    if (ch === "/" && pos + 1 < len) {
      const next = text[pos + 1]!;
      if (next === "/") {
        return { kind: "eol", inBlockComment: false };
      }
      if (next === "*") {
        const closeIdx = text.indexOf("*/", pos + 2);
        if (closeIdx === -1) {
          return { kind: "eol", inBlockComment: true };
        }
        pos = closeIdx + 2;
        continue;
      }
    }

    return { kind: "token", pos };
  }

  return { kind: "eol", inBlockComment: insideBlock };
}

interface ArrayFlagPairResult {
  replacement: string;
  nextIndex: number;
  pendingNextLineValue?: boolean;
  inArrayBlockComment?: boolean;
}

function tryRedactQuotedArrayFlagPair(
  text: string,
  start: number,
  quote: '"' | "'",
  outerQuote: string | null = null,
): ArrayFlagPairResult | null {
  const len = text.length;
  if (start + 1 >= len || text[start + 1] !== "-") {
    return null;
  }
  const flag = readCliFlagToken(text, start + 1);
  if (!flag.sensitive || flag.nameEnd >= len || text[flag.nameEnd] !== quote) {
    return null;
  }
  let pos = flag.nameEnd + 1;
  while (pos < len && (text[pos] === " " || text[pos] === "\t")) {
    pos += 1;
  }
  if (pos >= len || text[pos] !== ",") {
    return null;
  }
  pos += 1;
  const trivia = skipArrayTrivia(text, pos, false);
  if (trivia.kind === "eol") {
    if (isValidArrayElementPrefix(text, start)) {
      return {
        replacement: text.slice(start, len),
        nextIndex: len,
        pendingNextLineValue: true,
        inArrayBlockComment: trivia.inBlockComment,
      };
    }
    return null;
  }
  pos = trivia.pos;
  if (pos >= len || (text[pos] !== '"' && text[pos] !== "'")) {
    return null;
  }
  const valQuote = text[pos]!;
  if (outerQuote !== null && valQuote === outerQuote) {
    return null;
  }
  const scanned = scanQuotedStringElement(text, pos, valQuote, outerQuote);
  const rawInner = text.slice(pos + 1, scanned.contentEnd);
  if (rawInner.length === 0 || isAlreadyRedactedToken(rawInner)) {
    return {
      replacement: text.slice(start, scanned.end),
      nextIndex: scanned.end,
    };
  }
  return {
    replacement: `${text.slice(start, pos + 1)}[REDACTED:SECRET]${scanned.closed ? valQuote : ""}`,
    nextIndex: scanned.end,
  };
}

function tryRedactEscapedArrayFlagPair(
  text: string,
  start: number,
  quoteChar: '"' | "'",
  outerQuote: string | null,
): ArrayFlagPairResult | null {
  const len = text.length;
  if (start + 2 >= len || text[start + 2] !== "-") {
    return null;
  }
  const flag = readCliFlagToken(text, start + 2);
  if (
    !flag.sensitive ||
    flag.nameEnd + 1 >= len ||
    text[flag.nameEnd] !== "\\" ||
    text[flag.nameEnd + 1] !== quoteChar
  ) {
    return null;
  }
  let pos = flag.nameEnd + 2;
  while (pos < len && (text[pos] === " " || text[pos] === "\t")) {
    pos += 1;
  }
  if (pos >= len || text[pos] !== ",") {
    return null;
  }
  pos += 1;
  const trivia = skipArrayTrivia(text, pos, false);
  if (trivia.kind === "eol") {
    if (isValidArrayElementPrefix(text, start)) {
      return {
        replacement: text.slice(start, len),
        nextIndex: len,
        pendingNextLineValue: true,
        inArrayBlockComment: trivia.inBlockComment,
      };
    }
    return null;
  }
  pos = trivia.pos;
  if (pos + 1 >= len || text[pos] !== "\\" || text[pos + 1] !== quoteChar) {
    return null;
  }
  const scanned = scanEscapedQuotedStringElement(text, pos, quoteChar, outerQuote);
  const rawInner = text.slice(pos + 2, scanned.contentEnd);
  const escapedQuote = `\\${quoteChar}`;
  if (rawInner.length === 0 || isAlreadyRedactedToken(rawInner)) {
    return {
      replacement: text.slice(start, scanned.end),
      nextIndex: scanned.end,
    };
  }
  return {
    replacement: `${text.slice(start, pos + 2)}[REDACTED:SECRET]${scanned.closed ? escapedQuote : ""}`,
    nextIndex: scanned.end,
  };
}

function redactLeadingArrayElement(
  line: string,
  inBlockComment: boolean,
): { line: string; keepPending: boolean; inBlockComment: boolean } {
  const len = line.length;
  const trivia = skipArrayTrivia(line, 0, inBlockComment);
  if (trivia.kind === "eol") {
    return { line, keepPending: true, inBlockComment: trivia.inBlockComment };
  }

  const pos = trivia.pos;
  const ch = line[pos]!;

  if (ch === "]" || ch === ")" || ch === "}") {
    return { line, keepPending: false, inBlockComment: false };
  }

  if (ch === '"' || ch === "'") {
    const scanned = scanQuotedStringElement(line, pos, ch, null);
    const rawInner = line.slice(pos + 1, scanned.contentEnd);
    if (rawInner.length === 0 || isAlreadyRedactedToken(rawInner)) {
      return { line, keepPending: false, inBlockComment: false };
    }
    const replacement = `${ch}[REDACTED:SECRET]${scanned.closed ? ch : ""}`;
    return {
      line: line.slice(0, pos) + replacement + line.slice(scanned.end),
      keepPending: false,
      inBlockComment: false,
    };
  }

  if (ch === "\\" && pos + 1 < len && (line[pos + 1] === '"' || line[pos + 1] === "'")) {
    const quoteChar = line[pos + 1] as '"' | "'";
    const scanned = scanEscapedQuotedStringElement(line, pos, quoteChar, null);
    const rawInner = line.slice(pos + 2, scanned.contentEnd);
    if (rawInner.length === 0 || isAlreadyRedactedToken(rawInner)) {
      return { line, keepPending: false, inBlockComment: false };
    }
    const escapedQuote = `\\${quoteChar}`;
    const replacement = `${escapedQuote}[REDACTED:SECRET]${scanned.closed ? escapedQuote : ""}`;
    return {
      line: line.slice(0, pos) + replacement + line.slice(scanned.end),
      keepPending: false,
      inBlockComment: false,
    };
  }

  return { line, keepPending: false, inBlockComment: false };
}

/**
 * Scans a single POSIX-like CLI flag argument value through its argument boundary in O(n),
 * consuming all adjacent unquoted, single-quoted, double-quoted, escaped-quote (`\"...\"`),
 * and backslash-escaped segments while preserving any enclosing outer string delimiter.
 */
function scanCliArgValue(
  text: string,
  start: number,
  outerQuote: string | null,
  escapedOuterQuoteChar: '"' | "'" | null,
  lastEscapedDoubleQuote: number,
  lastEscapedSingleQuote: number,
): number {
  const len = text.length;
  let i = start;

  while (i < len) {
    const ch = text[i]!;

    if (ch === " " || ch === "\t" || ch === "\r" || ch === "\n") {
      break;
    }

    if (outerQuote !== null && ch === outerQuote) {
      break;
    }

    if (
      escapedOuterQuoteChar !== null &&
      ch === "\\" &&
      i + 1 < len &&
      text[i + 1] === escapedOuterQuoteChar
    ) {
      break;
    }

    // Single-quoted shell segment: '...'
    if (ch === "'") {
      i += 1;
      while (i < len) {
        const c = text[i]!;
        if (c === "\r" || c === "\n") break;
        if (outerQuote === '"') {
          if (c === "\\" && i + 1 < len && text[i + 1] !== "\r" && text[i + 1] !== "\n") {
            i += 2;
            continue;
          }
          if (c === '"') {
            break;
          }
        } else if (outerQuote === "`" && c === "`") {
          break;
        }
        i += 1;
        if (c === "'") {
          break;
        }
      }
      continue;
    }

    // Double-quoted shell segment: "..."
    if (ch === '"') {
      i += 1;
      while (i < len) {
        const c = text[i]!;
        if (c === "\r" || c === "\n") break;
        if ((outerQuote === "'" && c === "'") || (outerQuote === "`" && c === "`")) {
          break;
        }
        if (c === "\\" && i + 1 < len && text[i + 1] !== "\r" && text[i + 1] !== "\n") {
          i += 2;
          continue;
        }
        i += 1;
        if (c === '"') {
          break;
        }
      }
      continue;
    }

    // Backslash escapes and JSON/escaped-quote shell segments (`\"...\"`, `\'...\'`).
    if (ch === "\\") {
      if (i + 1 >= len || text[i + 1] === "\r" || text[i + 1] === "\n") {
        i += 1;
        continue;
      }
      const next = text[i + 1]!;

      if (
        next === '"' &&
        (outerQuote === '"' || (outerQuote === null && i < lastEscapedDoubleQuote))
      ) {
        const scanned = scanEscapedQuotedStringElement(text, i, '"', outerQuote);
        i = scanned.end;
        continue;
      }

      if (
        next === "'" &&
        (outerQuote === "'" || (outerQuote === null && i < lastEscapedSingleQuote))
      ) {
        const scanned = scanEscapedQuotedStringElement(text, i, "'", outerQuote);
        i = scanned.end;
        continue;
      }

      // Inside an outer quoted string (e.g. JSON `"..."`), `\\` represents a literal backslash in
      // the inner command, so `\\ ` is a shell-escaped space while `\\"` ends before the outer `"`.
      if (outerQuote !== null && next === "\\") {
        if (
          i + 2 < len &&
          text[i + 2] !== outerQuote &&
          text[i + 2] !== "\r" &&
          text[i + 2] !== "\n"
        ) {
          if (
            i + 3 < len &&
            text[i + 2] === "\\" &&
            (text[i + 3] === outerQuote || text[i + 3] === "\\")
          ) {
            i += 4;
            continue;
          }
          i += 3;
          continue;
        }
        i += 2;
        continue;
      }

      i += 2;
      continue;
    }

    i += 1;
  }

  return i;
}

/**
 * Single-pass O(n) redactor for sensitive CLI flags in shell commands, JSON-embedded commands,
 * and structured argument arrays (`["--password","..."]`, `['--token','...']`, `[\"--password\",\"...\"]`).
 */
function redactCliSecretFlags(
  text: string,
): { text: string; pendingArraySecretValue: boolean; inArrayBlockComment: boolean } {
  const len = text.length;
  if (len < 4 || text.indexOf("-") === -1) {
    return { text, pendingArraySecretValue: false, inArrayBlockComment: false };
  }

  const lastEscapedDoubleQuote = text.lastIndexOf('\\"');
  const lastEscapedSingleQuote = text.lastIndexOf("\\'");
  let out = "";
  let chunkStart = 0;
  let outerQuote: '"' | "'" | "`" | null = null;
  let lastOpeningQuoteIndex = -1;
  let lastOpeningQuoteChar: '"' | "'" | "`" | null = null;
  let lastOpeningEscapedQuoteIndex = -1;
  let lastOpeningEscapedQuoteChar: '"' | "'" | null = null;
  let pendingArraySecretValue = false;
  let inArrayBlockComment = false;
  let i = 0;

  while (i < len) {
    const ch = text[i]!;

    // Handle escaped-quote array elements (`\"--password\",\"val\"` or `\'--password\',\'val\'`)
    // before generic backslash skipping inside or outside outer strings.
    if (ch === "\\" && i + 1 < len) {
      const next = text[i + 1]!;
      if (next === '"' || next === "'") {
        const escapedPair = tryRedactEscapedArrayFlagPair(text, i, next, outerQuote);
        if (escapedPair) {
          out += text.slice(chunkStart, i) + escapedPair.replacement;
          i = escapedPair.nextIndex;
          chunkStart = i;
          if (escapedPair.pendingNextLineValue) {
            pendingArraySecretValue = true;
            inArrayBlockComment = Boolean(escapedPair.inArrayBlockComment);
          }
          continue;
        }
        if (canOpenOuterQuote(text, i)) {
          lastOpeningEscapedQuoteIndex = i + 1;
          lastOpeningEscapedQuoteChar = next;
        }
        // Skip the escaped quote pair so `\"` does not falsely open or close an outer quote.
        i += 2;
        continue;
      }
      if (next === "\\" || (outerQuote !== null && next !== "\r" && next !== "\n")) {
        i += 2;
        continue;
      }
    }

    // Track enclosing outer string delimiters (`"..."`, `'...'`, `` `...` ``) and check for
    // structured array flag/value element pairs (`"--password","val"`, `'--token','val'`),
    // including arrays embedded inside an outer string of a different quote kind.
    if (ch === '"' || ch === "'" || ch === "`") {
      if ((ch === '"' || ch === "'") && ch !== outerQuote) {
        const arrayPair = tryRedactQuotedArrayFlagPair(text, i, ch, outerQuote);
        if (arrayPair) {
          out += text.slice(chunkStart, i) + arrayPair.replacement;
          i = arrayPair.nextIndex;
          chunkStart = i;
          if (arrayPair.pendingNextLineValue) {
            pendingArraySecretValue = true;
            inArrayBlockComment = Boolean(arrayPair.inArrayBlockComment);
          }
          continue;
        }
      }
      if (outerQuote === null) {
        if (canOpenOuterQuote(text, i)) {
          outerQuote = ch;
          lastOpeningQuoteIndex = i;
          lastOpeningQuoteChar = ch;
        }
      } else if (ch === outerQuote) {
        outerQuote = null;
      } else if (canOpenOuterQuote(text, i)) {
        lastOpeningQuoteIndex = i;
        lastOpeningQuoteChar = ch;
      }
      i += 1;
      continue;
    }

    // Check for inline CLI secret flag (`--flag value`, `--flag=value`, `-p value`, `-p=value`),
    // including quoted flag names (`"--password" dummy`, `'--token' val`, `\"--password\" dummy`)
    // and quoted `--flag=value` tokens (`"--password=dummy phrase"`).
    if (ch === "-" && isCliFlagBoundaryBefore(text, i)) {
      const flag = readCliFlagToken(text, i);
      if (!flag.sensitive) {
        i = Math.max(i + 1, flag.nameEnd);
        continue;
      }

      const tokenQuote: '"' | "'" | "`" | null =
        lastOpeningQuoteIndex === i - 1 ? lastOpeningQuoteChar : null;
      const escapedTokenQuoteChar: '"' | "'" | null =
        tokenQuote === null && lastOpeningEscapedQuoteIndex === i - 1
          ? lastOpeningEscapedQuoteChar
          : null;

      // Quoted flag name followed by whitespace or `=` and a value argument.
      let flagClosed = false;
      let afterFlagPos = flag.nameEnd;
      if (
        (tokenQuote === '"' || tokenQuote === "'") &&
        flag.nameEnd < len &&
        text[flag.nameEnd] === tokenQuote
      ) {
        flagClosed = true;
        afterFlagPos = flag.nameEnd + 1;
      } else if (
        escapedTokenQuoteChar !== null &&
        flag.nameEnd + 1 < len &&
        text[flag.nameEnd] === "\\" &&
        text[flag.nameEnd + 1] === escapedTokenQuoteChar
      ) {
        flagClosed = true;
        afterFlagPos = flag.nameEnd + 2;
      }

      if (flagClosed) {
        let sepPos = afterFlagPos;
        while (sepPos < len && (text[sepPos] === " " || text[sepPos] === "\t")) {
          sepPos += 1;
        }

        let hasSeparator = false;
        if (sepPos < len && text[sepPos] === "=") {
          hasSeparator = true;
          sepPos += 1;
          while (sepPos < len && (text[sepPos] === " " || text[sepPos] === "\t")) {
            sepPos += 1;
          }
        } else if (sepPos > afterFlagPos && sepPos < len) {
          const nextCh = text[sepPos]!;
          if (
            nextCh !== ":" &&
            nextCh !== "," &&
            nextCh !== "]" &&
            nextCh !== "}" &&
            nextCh !== ")" &&
            nextCh !== "\r" &&
            nextCh !== "\n"
          ) {
            hasSeparator = true;
          }
        }

        if (!hasSeparator) {
          i = flag.nameEnd;
          continue;
        }

        if (tokenQuote !== null && tokenQuote === outerQuote) {
          outerQuote = null;
        }

        const valueEnd = scanCliArgValue(
          text,
          sepPos,
          outerQuote,
          null,
          lastEscapedDoubleQuote,
          lastEscapedSingleQuote,
        );
        const rawValue = text.slice(sepPos, valueEnd);
        if (rawValue.length > 0 && !isAlreadyRedactedToken(rawValue)) {
          out += text.slice(chunkStart, sepPos) + "[REDACTED:SECRET]";
          chunkStart = valueEnd;
        }
        i = valueEnd;
        continue;
      }

      let sepPos = flag.nameEnd;
      while (sepPos < len && (text[sepPos] === " " || text[sepPos] === "\t")) {
        sepPos += 1;
      }

      let hasSeparator = false;
      let isEqualsForm = false;
      if (sepPos < len && text[sepPos] === "=") {
        hasSeparator = true;
        isEqualsForm = true;
        sepPos += 1;
        while (sepPos < len && (text[sepPos] === " " || text[sepPos] === "\t")) {
          sepPos += 1;
        }
      } else if (sepPos > flag.nameEnd) {
        hasSeparator = true;
      }

      if (!hasSeparator) {
        i = flag.nameEnd;
        continue;
      }

      // When a `--flag=value` token begins inside quotes or escaped quotes, scan through
      // the matching closing quote so spaces inside the quoted value do not terminate early.
      let valueEnd: number;
      if (isEqualsForm && tokenQuote !== null) {
        const outerBound = outerQuote !== null && outerQuote !== tokenQuote ? outerQuote : null;
        valueEnd = scanQuotedContent(text, sepPos, tokenQuote, outerBound).contentEnd;
      } else if (isEqualsForm && escapedTokenQuoteChar !== null) {
        valueEnd = scanEscapedQuotedContent(text, sepPos, escapedTokenQuoteChar, outerQuote).contentEnd;
      } else {
        valueEnd = scanCliArgValue(
          text,
          sepPos,
          outerQuote,
          escapedTokenQuoteChar,
          lastEscapedDoubleQuote,
          lastEscapedSingleQuote,
        );
      }

      const rawValue = text.slice(sepPos, valueEnd);
      if (rawValue.length > 0 && !isAlreadyRedactedToken(rawValue)) {
        out += text.slice(chunkStart, sepPos) + "[REDACTED:SECRET]";
        chunkStart = valueEnd;
      }
      i = valueEnd;
      continue;
    }

    i += 1;
  }

  if (chunkStart === 0) {
    return { text, pendingArraySecretValue, inArrayBlockComment };
  }
  return { text: out + text.slice(chunkStart), pendingArraySecretValue, inArrayBlockComment };
}

function isUriSchemeStartCharCode(code: number): boolean {
  return (code >= 65 && code <= 90) || (code >= 97 && code <= 122);
}

function isUriSchemeCharCode(code: number): boolean {
  return (
    isUriSchemeStartCharCode(code) ||
    (code >= 48 && code <= 57) ||
    code === 43 || // +
    code === 45 || // -
    code === 46 // .
  );
}

function isWordCharCode(code: number): boolean {
  return (
    isUriSchemeStartCharCode(code) ||
    (code >= 48 && code <= 57) ||
    code === 95 // _
  );
}

/**
 * Returns true for characters valid in RFC 3986 `userinfo` (`unreserved / pct-encoded /
 * sub-delims / ":"`), plus `@` for unencoded `@` inside passwords (e.g. `user:p@ss@host`)
 * and non-ASCII non-whitespace characters. Explicitly rejects whitespace, `/`, `?`, `#`,
 * quotes (`"`, `` ` ``, and `'` when closing a single-quoted URI wrapper), brackets
 * (`<`, `>`, `[`, `]`, `{`, `}`), backslash (`\`), pipe (`|`), and caret (`^`).
 */
function isUriUserinfoChar(ch: string, code: number, stopOnSingleQuote: boolean): boolean {
  if (code <= 0x20 || code === 0x7f) {
    return false;
  }
  if (code >= 0x80) {
    return !/\s/.test(ch);
  }
  if (
    (code >= 65 && code <= 90) || // A-Z
    (code >= 97 && code <= 122) || // a-z
    (code >= 48 && code <= 57) // 0-9
  ) {
    return true;
  }
  if (code === 39) {
    return !stopOnSingleQuote;
  }
  switch (code) {
    case 45: // -
    case 46: // .
    case 95: // _
    case 126: // ~
    case 37: // %
    case 33: // !
    case 36: // $
    case 38: // &
    case 40: // (
    case 41: // )
    case 42: // *
    case 43: // +
    case 44: // ,
    case 59: // ;
    case 61: // =
    case 58: // :
    case 64: // @
      return true;
    default:
      return false;
  }
}

/**
 * Linear-time (ReDoS-free) scanner that redacts complete RFC 3986 URI userinfo
 * (`scheme://userinfo@host`, with or without `:password`, including commas and all
 * RFC 3986 sub-delims `! $ & ' ( ) * + , ; =`) without over-matching across whitespace,
 * quotes, or brackets.
 */
function redactUriCredentials(text: string): string {
  const len = text.length;
  let searchFrom = 0;
  let chunkStart = 0;
  let out = "";

  while (searchFrom < len) {
    const schemeSep = text.indexOf("://", searchFrom);
    if (schemeSep === -1) {
      break;
    }

    let schemeStart = schemeSep;
    while (schemeStart > 0 && isUriSchemeCharCode(text.charCodeAt(schemeStart - 1))) {
      schemeStart -= 1;
    }
    const schemeLen = schemeSep - schemeStart;
    const validScheme =
      schemeLen >= 2 &&
      schemeLen <= 16 &&
      isUriSchemeStartCharCode(text.charCodeAt(schemeStart)) &&
      (schemeStart === 0 || !isWordCharCode(text.charCodeAt(schemeStart - 1)));

    const authStart = schemeSep + 3;
    if (!validScheme || authStart >= len) {
      searchFrom = authStart;
      continue;
    }

    if (text.startsWith("[REDACTED:", authStart)) {
      const alreadyMatch = ALREADY_REDACTED_URI_USERINFO_RE.exec(
        text.slice(authStart, authStart + 64),
      );
      if (alreadyMatch) {
        searchFrom = authStart + alreadyMatch[0].length;
        continue;
      }
    }

    const prevChar = schemeStart > 0 ? text[schemeStart - 1]! : "";
    const stopOnSingleQuote = prevChar === "'";
    const wrappedInParens = prevChar === "(";
    let parenDepth = 0;
    let lastAt = -1;
    let i = authStart;

    while (i < len) {
      const ch = text[i]!;
      const code = text.charCodeAt(i);
      if (wrappedInParens) {
        if (ch === "(") {
          parenDepth += 1;
          i += 1;
          continue;
        }
        if (ch === ")") {
          if (parenDepth === 0) {
            break;
          }
          parenDepth -= 1;
          i += 1;
          continue;
        }
      }
      if (!isUriUserinfoChar(ch, code, stopOnSingleQuote)) {
        break;
      }
      if (ch === "@") {
        lastAt = i;
      }
      i += 1;
    }

    if (lastAt > authStart) {
      out += text.slice(chunkStart, authStart) + "[REDACTED:CREDENTIALS]";
      chunkStart = lastAt;
      searchFrom = lastAt + 1;
    } else {
      // Back up by 1 char when stopped at `/` so an adjacent `,socks5://` after a
      // credential-less URI is never skipped.
      searchFrom = Math.max(authStart, i - 1);
    }
  }

  if (chunkStart === 0) {
    return text;
  }
  return out + text.slice(chunkStart);
}

interface SecretContinuationIndent {
  itemIndent: number;
  keyIndent: number;
  mode: "block" | "plain";
  allowEqualIndentSequence?: boolean;
}

function measureLeadingIndent(text: string): number {
  let width = 0;
  for (let i = 0; i < text.length; i += 1) {
    const ch = text[i]!;
    if (ch === " ") {
      width += 1;
    } else if (ch === "\t") {
      width += 4;
    } else {
      break;
    }
  }
  return width;
}

function measureInlineWidth(text: string): number {
  let width = 0;
  for (let i = 0; i < text.length; i += 1) {
    width += text[i] === "\t" ? 4 : 1;
  }
  return width;
}

function isSecretContinuationLine(
  line: string,
  lineIndent: number,
  cont: SecretContinuationIndent,
): boolean {
  // YAML permits block sequence entries (`- ...` or bare `-`) under an empty mapping value
  // to share the exact indentation column of the parent mapping key (`keyIndent`).
  if (
    cont.allowEqualIndentSequence &&
    lineIndent === cont.keyIndent &&
    YAML_SEQUENCE_ITEM_LINE_RE.test(line)
  ) {
    return true;
  }
  if (lineIndent <= cont.itemIndent) {
    return false;
  }
  if (cont.mode === "plain") {
    return !YAML_MAPPING_KEY_LINE_RE.test(line);
  }
  if (lineIndent > cont.keyIndent) {
    return true;
  }
  return !YAML_MAPPING_KEY_LINE_RE.test(line);
}

function scanUnclosedQuoteContinuation(
  line: string,
  quote: '"' | "'",
): { closed: boolean; end: number } {
  const len = line.length;
  let i = 0;
  while (i < len) {
    const ch = line[i]!;
    if (quote === '"') {
      if (ch === "\\" && i + 1 < len && line[i + 1] !== "\r" && line[i + 1] !== "\n") {
        i += 2;
        continue;
      }
      if (ch === '"') {
        return { closed: true, end: i + 1 };
      }
    } else if (ch === "'") {
      if (line.startsWith("'\\''", i)) {
        // POSIX shell escaped single quote (`'\''`) inside single-quoted string.
        i += 4;
        continue;
      }
      if (i + 1 < len && line[i + 1] === "'") {
        // YAML doubled single-quote escape (`''`) or adjacent empty single-quoted string.
        i += 2;
        continue;
      }
      return { closed: true, end: i + 1 };
    }
    i += 1;
  }
  return { closed: false, end: len };
}

function isSecretKeyStartCharCode(code: number): boolean {
  return (
    (code >= 65 && code <= 90) ||
    (code >= 97 && code <= 122) ||
    (code >= 48 && code <= 57)
  );
}

function isSecretKeyCharCode(code: number): boolean {
  return isSecretKeyStartCharCode(code) || code === 95 || code === 45 || code === 46;
}

function isUnquotedKeyBoundaryBefore(text: string, index: number): boolean {
  if (index === 0) return true;
  const ch = text[index - 1]!;
  return (
    ch === " " ||
    ch === "\t" ||
    ch === "{" ||
    ch === "," ||
    ch === ";" ||
    ch === "(" ||
    ch === "[" ||
    ch === "]"
  );
}

function isQuotedKeyBoundaryBefore(text: string, index: number): boolean {
  if (index === 0) return true;
  const ch = text[index - 1]!;
  return (
    ch === " " ||
    ch === "\t" ||
    ch === "{" ||
    ch === "," ||
    ch === ";" ||
    ch === "(" ||
    ch === "[" ||
    ch === "]" ||
    ch === "=" ||
    ch === ":"
  );
}

function isStructuredValueTerminator(ch: string, enclosingQuote: '"' | "'" | null): boolean {
  return (
    ch === "," ||
    ch === "}" ||
    ch === "]" ||
    ch === ";" ||
    (enclosingQuote !== null && ch === enclosingQuote)
  );
}

function scanSingleQuotedScalar(
  text: string,
  openIndex = 0,
  allowBackslashEscape = true,
): { contentEnd: number; end: number; closed: boolean } {
  const len = text.length;
  let i = openIndex + 1;
  while (i < len) {
    const c = text[i]!;
    if (c === "\r" || c === "\n") {
      return { contentEnd: i, end: i, closed: false };
    }
    if (
      allowBackslashEscape &&
      c === "\\" &&
      i + 1 < len &&
      text[i + 1] !== "\r" &&
      text[i + 1] !== "\n"
    ) {
      i += 2;
      continue;
    }
    if (c === "'") {
      if (text.startsWith("'\\''", i)) {
        // POSIX shell escaped single quote (`'\''`) inside single-quoted string.
        i += 4;
        continue;
      }
      if (i + 1 < len && text[i + 1] === "'") {
        // YAML doubled single-quote escape (`''`)
        i += 2;
        continue;
      }
      return { contentEnd: i, end: i + 1, closed: true };
    }
    i += 1;
  }
  return { contentEnd: i, end: i, closed: false };
}

function scanUnquotedScalarEnd(
  text: string,
  valStart: number,
  braceDepth: number,
  enclosingQuote: '"' | "'" | null,
): number {
  const len = text.length;
  let i = valStart;
  while (i < len) {
    const ch = text[i]!;
    if (ch === "\r" || ch === "\n") {
      break;
    }
    if (enclosingQuote !== null) {
      if (ch === "\\" && i + 1 < len && text[i + 1] !== "\r" && text[i + 1] !== "\n") {
        i += 2;
        continue;
      }
      if (ch === enclosingQuote) {
        break;
      }
      if (braceDepth > 0 && (ch === "," || ch === "}" || ch === "]")) {
        break;
      }
    } else if (braceDepth > 0 && (ch === "," || ch === "}" || ch === "]")) {
      break;
    }
    i += 1;
  }
  while (i > valStart && (text[i - 1] === " " || text[i - 1] === "\t")) {
    i -= 1;
  }
  return i;
}

function scanBalancedContainerEnd(
  text: string,
  openIndex: number,
  openChar: "{" | "[",
  closeChar: "}" | "]",
  enclosingQuote: '"' | "'" | null,
): { end: number; closed: boolean } {
  const len = text.length;
  let depth = 0;
  let innerQuote: '"' | "'" | null = null;
  let innerEscapedQuote: '"' | "'" | null = null;
  let i = openIndex;

  while (i < len) {
    const ch = text[i]!;
    if (ch === "\r" || ch === "\n") {
      return { end: i, closed: false };
    }

    if (enclosingQuote !== null) {
      if (ch === "\\" && i + 1 < len && text[i + 1] !== "\r" && text[i + 1] !== "\n") {
        if (innerEscapedQuote !== null) {
          if (
            i + 3 < len &&
            text[i + 1] === "\\" &&
            text[i + 2] === "\\" &&
            (text[i + 3] === innerEscapedQuote || text[i + 3] === "\\")
          ) {
            i += 4;
            continue;
          }
          if (text[i + 1] === innerEscapedQuote) {
            innerEscapedQuote = null;
          }
          i += 2;
          continue;
        }
        if (innerQuote === null && (text[i + 1] === '"' || text[i + 1] === "'")) {
          innerEscapedQuote = text[i + 1] as '"' | "'";
          i += 2;
          continue;
        }
        i += 2;
        continue;
      }
      if (ch === enclosingQuote) {
        return { end: i, closed: false };
      }
      if (innerEscapedQuote !== null) {
        i += 1;
        continue;
      }
    } else if (innerQuote !== null) {
      if (ch === "\\" && i + 1 < len && text[i + 1] !== "\r" && text[i + 1] !== "\n") {
        i += 2;
        continue;
      }
    }

    if (innerQuote !== null) {
      if (ch === innerQuote) {
        if (innerQuote === "'" && i + 1 < len && text[i + 1] === "'") {
          i += 2;
          continue;
        }
        innerQuote = null;
      }
      i += 1;
      continue;
    }

    if (ch === '"' || ch === "'") {
      innerQuote = ch;
      i += 1;
      continue;
    }

    if (ch === openChar) {
      depth += 1;
    } else if (ch === closeChar) {
      depth -= 1;
      if (depth === 0) {
        return { end: i + 1, closed: true };
      }
    }
    i += 1;
  }

  return { end: len, closed: false };
}

function isJsonKeywordLiteral(value: string): boolean {
  return value === "null" || value === "true" || value === "false";
}

function tryMatchEscapedQuotedKey(
  text: string,
  start: number,
): { sensitive: boolean; valStart: number } | null {
  const len = text.length;
  if (start + 2 >= len || text[start] !== "\\") {
    return null;
  }
  const quoteChar = text[start + 1]!;
  if (quoteChar !== '"' && quoteChar !== "'") {
    return null;
  }
  if (!isQuotedKeyBoundaryBefore(text, start)) {
    return null;
  }
  const keyStart = start + 2;
  if (keyStart >= len || !isSecretKeyStartCharCode(text.charCodeAt(keyStart))) {
    return null;
  }
  let k = keyStart;
  while (k < len && isSecretKeyCharCode(text.charCodeAt(k))) {
    k += 1;
  }
  if (k + 1 >= len || text[k] !== "\\" || text[k + 1] !== quoteChar) {
    return null;
  }
  let pos = k + 2;
  while (pos < len && (text[pos] === " " || text[pos] === "\t")) {
    pos += 1;
  }
  if (pos >= len) {
    return null;
  }
  const sep = text[pos]!;
  if (sep !== "=" && !(sep === ":" && text.slice(pos, pos + 3) !== "://")) {
    return null;
  }
  pos += 1;
  while (pos < len && (text[pos] === " " || text[pos] === "\t")) {
    pos += 1;
  }
  const key = text.slice(keyStart, k);
  return {
    sensitive: SECRET_FIELD_KEY_EXACT_RE.test(key),
    valStart: pos,
  };
}

function tryMatchQuotedKey(
  text: string,
  start: number,
  quoteChar: '"' | "'",
): { sensitive: boolean; valStart: number } | null {
  const len = text.length;
  if (!isQuotedKeyBoundaryBefore(text, start)) {
    return null;
  }
  const scanned = scanQuotedStringElement(text, start, quoteChar);
  if (!scanned.closed || scanned.contentEnd === start + 1) {
    return null;
  }
  let pos = scanned.end;
  while (pos < len && (text[pos] === " " || text[pos] === "\t")) {
    pos += 1;
  }
  if (pos >= len) {
    return null;
  }
  const sep = text[pos]!;
  if (sep !== "=" && !(sep === ":" && text.slice(pos, pos + 3) !== "://")) {
    return null;
  }
  pos += 1;
  while (pos < len && (text[pos] === " " || text[pos] === "\t")) {
    pos += 1;
  }
  const key = text.slice(start + 1, scanned.contentEnd);
  return {
    sensitive: SECRET_FIELD_KEY_EXACT_RE.test(key),
    valStart: pos,
  };
}

/**
 * Single-pass O(n) redactor for sensitive fields inside structured JSON/JS/YAML-flow
 * objects, escaped JSON payloads, and prefixed diagnostic lines (e.g.
 * `[ERROR] password: first dummy words`, `ERR password=first dummy words`,
 * `{"passphrase":"dummy words","status":"ok"}`).
 */
function redactInlineAndStructuredSecretFields(
  text: string,
): { text: string; unclosedQuote: '"' | "'" | null } {
  const len = text.length;
  let out = "";
  let chunkStart = 0;
  let enclosingQuote: '"' | "'" | null = null;
  let braceDepth = 0;
  let unclosedQuote: '"' | "'" | null = null;
  let i = 0;

  const redactScalarAt = (valStart: number, inStructuredObject: boolean): number => {
    if (valStart >= len) {
      return len;
    }
    const restTrimmed = text.slice(valStart).trim();
    if (!restTrimmed || YAML_BLOCK_SCALAR_HEADER_RE.test(restTrimmed)) {
      return len;
    }

    const first = text[valStart]!;
    if (first === "{" || first === "[") {
      if (first === "[" && text.startsWith("[REDACTED:", valStart)) {
        const closeBracket = text.indexOf("]", valStart);
        if (closeBracket !== -1) {
          const token = text.slice(valStart, closeBracket + 1);
          if (isAlreadyRedactedToken(token)) {
            let afterPos = closeBracket + 1;
            while (afterPos < len && (text[afterPos] === " " || text[afterPos] === "\t")) {
              afterPos += 1;
            }
            if (afterPos >= len || isStructuredValueTerminator(text[afterPos]!, enclosingQuote)) {
              return closeBracket + 1;
            }
          }
        }
      }
      const closeChar = first === "{" ? "}" : "]";
      const scanned = scanBalancedContainerEnd(text, valStart, first, closeChar, enclosingQuote);
      let shouldStopAtContainerEnd = inStructuredObject || !scanned.closed;
      if (!shouldStopAtContainerEnd) {
        let afterPos = scanned.end;
        while (afterPos < len && (text[afterPos] === " " || text[afterPos] === "\t")) {
          afterPos += 1;
        }
        if (afterPos >= len || isStructuredValueTerminator(text[afterPos]!, enclosingQuote)) {
          shouldStopAtContainerEnd = true;
        }
      }
      if (shouldStopAtContainerEnd) {
        out += text.slice(chunkStart, valStart) + "[REDACTED:SECRET]";
        chunkStart = scanned.end;
        return scanned.end;
      }
    }

    if ((first === '"' || first === "'") && first !== enclosingQuote) {
      let scanned =
        first === '"'
          ? scanQuotedStringElement(text, valStart, '"', enclosingQuote)
          : scanSingleQuotedScalar(text, valStart, true);
      if (!scanned.closed && first === "'" && enclosingQuote === null) {
        const literalScanned = scanSingleQuotedScalar(text, valStart, false);
        if (literalScanned.closed) {
          let afterPos = literalScanned.end;
          while (afterPos < len && (text[afterPos] === " " || text[afterPos] === "\t")) {
            afterPos += 1;
          }
          if (afterPos >= len || isStructuredValueTerminator(text[afterPos]!, enclosingQuote)) {
            scanned = literalScanned;
          }
        }
      }
      if (scanned.closed) {
        let afterPos = scanned.end;
        while (afterPos < len && (text[afterPos] === " " || text[afterPos] === "\t")) {
          afterPos += 1;
        }
        if (afterPos >= len || isStructuredValueTerminator(text[afterPos]!, enclosingQuote)) {
          const inner = text.slice(valStart + 1, scanned.contentEnd);
          if (inner.length > 0 && !isAlreadyRedactedToken(inner)) {
            out += text.slice(chunkStart, valStart + 1) + "[REDACTED:SECRET]";
            chunkStart = scanned.contentEnd;
          }
          return scanned.end;
        }
      }
      if (!scanned.closed && enclosingQuote === null) {
        unclosedQuote = first;
        out += text.slice(chunkStart, valStart) + "[REDACTED:SECRET]";
        chunkStart = len;
        return len;
      }
      const scalarEnd = scanUnquotedScalarEnd(
        text,
        valStart,
        inStructuredObject ? Math.max(1, braceDepth) : 0,
        enclosingQuote,
      );
      out += text.slice(chunkStart, valStart) + "[REDACTED:SECRET]";
      chunkStart = scalarEnd;
      return scalarEnd;
    }

    const effectiveBraceDepth = inStructuredObject ? Math.max(1, braceDepth) : 0;
    const scalarEnd = scanUnquotedScalarEnd(text, valStart, effectiveBraceDepth, enclosingQuote);
    const rawVal = text.slice(valStart, scalarEnd);
    const trimmedVal = rawVal.trim();
    if (
      trimmedVal.length > 0 &&
      !isAlreadyRedactedToken(trimmedVal) &&
      !(inStructuredObject && isJsonKeywordLiteral(trimmedVal))
    ) {
      out += text.slice(chunkStart, valStart) + "[REDACTED:SECRET]";
      chunkStart = scalarEnd;
    }
    return scalarEnd;
  };

  while (i < len) {
    const ch = text[i]!;

    if (enclosingQuote === null) {
      if (ch === "{") {
        braceDepth += 1;
        i += 1;
        continue;
      }
      if (ch === "}") {
        braceDepth = Math.max(0, braceDepth - 1);
        i += 1;
        continue;
      }
    }

    if (ch === "\\" && i + 1 < len) {
      const next = text[i + 1]!;
      if (next === '"' || next === "'") {
        const escapedKey = tryMatchEscapedQuotedKey(text, i);
        if (escapedKey) {
          if (!escapedKey.sensitive) {
            i = escapedKey.valStart;
            continue;
          }
          const valStart = escapedKey.valStart;
          if (
            valStart + 1 < len &&
            text[valStart] === "\\" &&
            (text[valStart + 1] === '"' || text[valStart + 1] === "'")
          ) {
            const valQuote = text[valStart + 1] as '"' | "'";
            const scanned = scanEscapedQuotedStringElement(text, valStart, valQuote, enclosingQuote);
            if (scanned.closed) {
              const inner = text.slice(valStart + 2, scanned.contentEnd);
              if (inner.length > 0 && !isAlreadyRedactedToken(inner)) {
                out += text.slice(chunkStart, valStart + 2) + "[REDACTED:SECRET]";
                chunkStart = scanned.contentEnd;
              }
              i = scanned.end;
              continue;
            }
          }
          i = redactScalarAt(valStart, true);
          continue;
        }
      }
      if (next !== "\r" && next !== "\n") {
        i += 2;
        continue;
      }
    }

    if (ch === '"' || ch === "'") {
      if (ch !== enclosingQuote) {
        const quotedKey = tryMatchQuotedKey(text, i, ch);
        if (quotedKey) {
          if (!quotedKey.sensitive) {
            i = quotedKey.valStart;
            continue;
          }
          i = redactScalarAt(quotedKey.valStart, braceDepth > 0 || enclosingQuote === null);
          continue;
        }
      }
      if (enclosingQuote === null) {
        if (canOpenOuterQuote(text, i)) {
          enclosingQuote = ch;
        }
      } else if (ch === enclosingQuote) {
        enclosingQuote = null;
      }
      i += 1;
      continue;
    }

    if (isSecretKeyStartCharCode(text.charCodeAt(i)) && isUnquotedKeyBoundaryBefore(text, i)) {
      let k = i;
      while (k < len && isSecretKeyCharCode(text.charCodeAt(k))) {
        k += 1;
      }
      const key = text.slice(i, k);
      if (SECRET_FIELD_KEY_EXACT_RE.test(key)) {
        let sepPos = k;
        while (sepPos < len && (text[sepPos] === " " || text[sepPos] === "\t")) {
          sepPos += 1;
        }
        if (
          sepPos < len &&
          (text[sepPos] === "=" || (text[sepPos] === ":" && text.slice(sepPos, sepPos + 3) !== "://"))
        ) {
          let valStart = sepPos + 1;
          while (valStart < len && (text[valStart] === " " || text[valStart] === "\t")) {
            valStart += 1;
          }
          i = redactScalarAt(valStart, braceDepth > 0 && enclosingQuote === null);
          continue;
        }
      }
      i = k;
      continue;
    }

    i += 1;
  }

  if (chunkStart === 0) {
    return { text, unclosedQuote };
  }
  return { text: out + text.slice(chunkStart), unclosedQuote };
}

/**
 * Redacts complete scalar values for line-oriented YAML / key-value secret fields,
 * prefixed diagnostics (e.g. `[ERROR] password: first dummy words`,
 * `ERR password=first dummy words`), and structured JSON/flow fields (e.g.
 * `{"passphrase":"dummy words"}`), and reports YAML indentation or unclosed-quote
 * state when subsequent lines belong to the sensitive value.
 */
function redactLineSecretFields(
  line: string,
): {
  text: string;
  secretContinuation: SecretContinuationIndent | null;
  unclosedQuote: '"' | "'" | null;
} {
  const lineMatch = LINE_SECRET_YAML_OR_KV_RE.exec(line);
  if (lineMatch) {
    const leadingWs = lineMatch[1]!;
    const listPrefix = lineMatch[2] ?? "";
    const keyQuote = lineMatch[3]!;
    const keyName = lineMatch[4]!;
    const beforeSep = lineMatch[5]!;
    const sep = lineMatch[6]!;
    const afterSep = lineMatch[7]!;
    const rawValue = lineMatch[8]!;
    const prefix = `${leadingWs}${listPrefix}${keyQuote}${keyName}${keyQuote}${beforeSep}${sep}${afterSep}`;
    const leadingIndent = measureLeadingIndent(leadingWs);
    const lastDashIdx = listPrefix.lastIndexOf("-");
    const itemIndent =
      leadingIndent + (lastDashIdx > 0 ? measureInlineWidth(listPrefix.slice(0, lastDashIdx)) : 0);
    const keyIndent = leadingIndent + (listPrefix ? measureInlineWidth(listPrefix) : 0);
    const blockContinuation: SecretContinuationIndent = { itemIndent, keyIndent, mode: "block" };
    const mappingBlockContinuation: SecretContinuationIndent = {
      itemIndent,
      keyIndent,
      mode: "block",
      allowEqualIndentSequence: sep === ":",
    };
    const plainContinuation: SecretContinuationIndent = { itemIndent, keyIndent, mode: "plain" };
    const trimmed = rawValue.trim();

    if (!trimmed || (sep === ":" && afterSep.length > 0 && trimmed.startsWith("#"))) {
      return { text: line, secretContinuation: mappingBlockContinuation, unclosedQuote: null };
    }
    if (YAML_BLOCK_SCALAR_HEADER_RE.test(trimmed)) {
      return { text: line, secretContinuation: blockContinuation, unclosedQuote: null };
    }
    if (isAlreadyRedactedToken(trimmed)) {
      return { text: line, secretContinuation: null, unclosedQuote: null };
    }
    if (trimmed === "{" || trimmed === "[") {
      return { text: line, secretContinuation: blockContinuation, unclosedQuote: null };
    }
    if (rawValue[0] === "{" || rawValue[0] === "[") {
      const closeChar = rawValue[0] === "{" ? "}" : "]";
      const scanned = scanBalancedContainerEnd(rawValue, 0, rawValue[0], closeChar, null);
      if (scanned.closed) {
        const after = rawValue.slice(scanned.end);
        if (/^[ \t]*[,}\];]*[ \t]*$/.test(after)) {
          return {
            text: `${prefix}[REDACTED:SECRET]${after}`,
            secretContinuation: null,
            unclosedQuote: null,
          };
        }
        const siblingMatch = /^([ \t]*[,;])([ \t]*["']?[A-Za-z0-9_.-]+["']?[ \t]*[:=].*)$/.exec(
          after,
        );
        if (siblingMatch) {
          const siblingRedacted = redactInlineAndStructuredSecretFields(siblingMatch[2]!);
          return {
            text: `${prefix}[REDACTED:SECRET]${siblingMatch[1]!}${siblingRedacted.text}`,
            secretContinuation: null,
            unclosedQuote: siblingRedacted.unclosedQuote,
          };
        }
      }
      return {
        text: `${prefix}[REDACTED:SECRET]`,
        secretContinuation: sep === ":" ? blockContinuation : null,
        unclosedQuote: null,
      };
    }

    const firstChar = rawValue[0];
    if (firstChar === '"' || firstChar === "'") {
      let scanned =
        firstChar === '"'
          ? scanQuotedStringElement(rawValue, 0, '"')
          : scanSingleQuotedScalar(rawValue, 0, true);
      if (!scanned.closed && firstChar === "'") {
        const literalScanned = scanSingleQuotedScalar(rawValue, 0, false);
        if (
          literalScanned.closed &&
          /^[ \t]*[,}\];]*[ \t]*$/.test(rawValue.slice(literalScanned.end))
        ) {
          scanned = literalScanned;
        }
      }
      if (scanned.closed) {
        const inner = rawValue.slice(1, scanned.contentEnd);
        const after = rawValue.slice(scanned.end);
        // Preserve trailing text only when it is pure structural punctuation (e.g. JSON `,`, `}`,
        // `]`, `;`) or a comma/semicolon-delimited sibling field; otherwise redact through EOL.
        if (/^[ \t]*[,}\];]*[ \t]*$/.test(after)) {
          const redactedInner =
            inner.length === 0 || isAlreadyRedactedToken(inner) ? inner : "[REDACTED:SECRET]";
          return {
            text: `${prefix}${firstChar}${redactedInner}${firstChar}${after}`,
            secretContinuation: null,
            unclosedQuote: null,
          };
        }
        const siblingMatch = /^([ \t]*[,;])([ \t]*["']?[A-Za-z0-9_.-]+["']?[ \t]*[:=].*)$/.exec(
          after,
        );
        if (siblingMatch) {
          const redactedInner =
            inner.length === 0 || isAlreadyRedactedToken(inner) ? inner : "[REDACTED:SECRET]";
          const siblingRedacted = redactInlineAndStructuredSecretFields(siblingMatch[2]!);
          return {
            text: `${prefix}${firstChar}${redactedInner}${firstChar}${siblingMatch[1]!}${siblingRedacted.text}`,
            secretContinuation: null,
            unclosedQuote: siblingRedacted.unclosedQuote,
          };
        }
        return {
          text: `${prefix}[REDACTED:SECRET]`,
          secretContinuation: sep === ":" ? plainContinuation : null,
          unclosedQuote: null,
        };
      }
      return {
        text: `${prefix}[REDACTED:SECRET]`,
        secretContinuation: null,
        unclosedQuote: firstChar,
      };
    }

    return {
      text: `${prefix}[REDACTED:SECRET]`,
      secretContinuation: sep === ":" ? plainContinuation : null,
      unclosedQuote: null,
    };
  }

  const inlineRedacted = redactInlineAndStructuredSecretFields(line);
  return {
    text: inlineRedacted.text,
    secretContinuation: null,
    unclosedQuote: inlineRedacted.unclosedQuote,
  };
}

function scrubDiagnosticLine(
  cleanLine: string,
  workspaceRoot?: string,
  literalSecretMasker?: TunnelLiteralSecretMasker,
): {
  text: string;
  pendingArraySecretValue: boolean;
  inArrayBlockComment: boolean;
  secretContinuation: SecretContinuationIndent | null;
  unclosedQuote: '"' | "'" | null;
} {
  // Redact arbitrary scheme://userinfo@host URIs (with or without `:password`, including
  // commas and all RFC 3986 sub-delims) BEFORE scrubSecretsAndPii so user-only credentials
  // never leak and EMAIL_RE cannot eat `pass@host` leaving `user`.
  let text = redactUriCredentials(cleanLine);

  text = text.replace(URL_QUERY_OR_HASH_RE, (full, base: string, suffix: string) => {
    const marker = suffix.startsWith("#") ? "#[REDACTED:FRAGMENT]" : "?[REDACTED:QUERY]";
    if (suffix === marker) {
      return full;
    }
    return `${base}${marker}`;
  });

  // Redact CLI secret flags BEFORE scrubSecretsAndPii so KV_SECRET_FIELD_RE cannot stop early
  // at commas, semicolons, quotes, or backslash escapes inside `--flag=value` / `--flag value`.
  const cliRedacted = redactCliSecretFlags(text);
  text = cliRedacted.text;
  const pendingArraySecretValue = cliRedacted.pendingArraySecretValue;
  const inArrayBlockComment = cliRedacted.inArrayBlockComment;

  // Redact full line-oriented YAML / key-value, prefixed, and structured JSON secret scalars
  // BEFORE scrubSecretsAndPii so multi-word scalars never leak trailing words.
  const fieldRedacted = redactLineSecretFields(text);
  text = fieldRedacted.text;
  const secretContinuation = fieldRedacted.secretContinuation;
  const unclosedQuote = fieldRedacted.unclosedQuote;

  // Mask known workspace literal secrets BEFORE pattern/entropy/path scrubbing so low-entropy
  // unlabeled values (including ones containing emails/IPs/path fragments) are masked intact.
  text = applyLiteralSecretMasker(text, literalSecretMasker);

  text = scrubSecretsAndPii(text, {
    redactPii: true,
    redactHighEntropy: true,
    redactLocalPaths: true,
    workspaceRoot,
  }).text;

  // Redact entire Authorization / Proxy-Authorization header field values through end-of-line
  // so multi-parameter schemes (Digest, AWS4-HMAC-SHA256, OAuth, Negotiate, etc.) never leak.
  text = text.replace(AUTH_HEADER_RE, (full, prefix: string, value: string) => {
    const trimmed = value.trim();
    if (ALREADY_REDACTED_AUTH_VALUE_RE.test(trimmed)) {
      return full;
    }
    const schemeMatch = AUTH_SCHEME_PREFIX_RE.exec(trimmed);
    if (schemeMatch) {
      return `${prefix}${schemeMatch[1]} [REDACTED:AUTH]`;
    }
    return `${prefix}[REDACTED:AUTH]`;
  });

  text = text.replace(BASIC_TOKEN_RE, (full, prefix: string, value: string) => {
    if (isAlreadyRedactedToken(value) || /^[a-z]+$/.test(value)) {
      return full;
    }
    return `${prefix}[REDACTED:AUTH]`;
  });

  text = text.replace(COOKIE_HEADER_RE, (full, prefix: string, value: string) => {
    if (isAlreadyRedactedToken(value)) {
      return full;
    }
    return `${prefix}[REDACTED:COOKIE]`;
  });

  text = text.replace(SECRET_HEADER_RE, (full, prefix: string, value: string) => {
    if (isAlreadyRedactedToken(value)) {
      return full;
    }
    return `${prefix}[REDACTED:SECRET]`;
  });

  return { text, pendingArraySecretValue, inArrayBlockComment, secretContinuation, unclosedQuote };
}

function boundRedactedLine(line: string, maxLineChars: number): string {
  if (line.length <= maxLineChars) {
    return line;
  }
  const suffix = " ...[truncated]";
  const budget = Math.max(0, maxLineChars - suffix.length);
  let cut = line.slice(0, budget);
  // Avoid cutting in the middle of a `[REDACTED:...]` placeholder.
  const lastRedactedStart = cut.lastIndexOf("[REDACTED:");
  if (lastRedactedStart !== -1 && cut.indexOf("]", lastRedactedStart) === -1) {
    cut = cut.slice(0, lastRedactedStart).trimEnd();
  }
  return `${cut}${suffix}`;
}

/**
 * Buffers complete newline-terminated lines from tunnel subprocess streams, sanitizes and
 * redacts each complete line before retention, withholds unfinished trailing fragments so
 * partial credentials/URLs are never exposed, and bounds total diagnostic output AFTER
 * redaction by dropping oldest complete lines.
 */
export class TunnelDiagnosticLog {
  private readonly maxTotalChars: number;
  private readonly maxLineChars: number;
  private readonly maxPendingLineChars: number;
  private readonly workspaceRoot?: string;
  private readonly literalSecretMasker?: TunnelLiteralSecretMasker;
  private readonly redactedLines: string[] = [];
  private totalChars = 0;

  constructor(options: TunnelDiagnosticLogOptions = {}) {
    this.maxTotalChars = Math.max(64, options.maxTotalChars ?? DEFAULT_MAX_DIAGNOSTIC_CHARS);
    this.maxLineChars = Math.min(
      this.maxTotalChars,
      Math.max(32, options.maxLineChars ?? DEFAULT_MAX_LINE_CHARS),
    );
    this.maxPendingLineChars = Math.max(
      256,
      options.maxPendingLineChars ?? DEFAULT_MAX_PENDING_LINE_CHARS,
    );
    this.workspaceRoot = options.workspaceRoot;
    this.literalSecretMasker = options.literalSecretMasker;
  }

  createStreamCollector(): TunnelStreamDiagnosticCollector {
    let pendingLine = "";
    let streamSuppressed = false;
    let inPrivateKeyBlock = false;
    let pendingUnclosedQuote: '"' | "'" | null = null;
    let pendingSecretContinuation: SecretContinuationIndent | null = null;
    let pendingArraySecretValue = false;
    let inArrayBlockComment = false;

    const suppressOversizedStream = () => {
      pendingLine = "";
      streamSuppressed = true;
      inPrivateKeyBlock = false;
      pendingUnclosedQuote = null;
      pendingSecretContinuation = null;
      pendingArraySecretValue = false;
      inArrayBlockComment = false;
      this.appendRedactedLine(TRUNCATED_OVERSIZED_STREAM);
    };

    const commitCompleteLine = (rawLine: string) => {
      const cleanLine = sanitizeTerminalText(rawLine);
      const isBlank = cleanLine.trim().length === 0;
      const lineIndent = isBlank ? 0 : measureLeadingIndent(cleanLine);

      // Track pendingSecretContinuation independently of PEM mode: it stays active across
      // more-indented lines, blank lines, equal-indent YAML sequences (when allowed), and
      // nested indented PEM blocks, ending when a non-blank line dedents back to or below
      // the sensitive field's indentation.
      if (
        pendingSecretContinuation !== null &&
        !isBlank &&
        !isSecretContinuationLine(cleanLine, lineIndent, pendingSecretContinuation)
      ) {
        pendingSecretContinuation = null;
      }

      if (inPrivateKeyBlock) {
        const endMatch = PEM_END_RE.exec(cleanLine);
        if (endMatch) {
          const afterEnd = cleanLine
            .slice(endMatch.index + endMatch[0].length)
            .replace(PEM_SINGLE_LINE_RE, "[REDACTED:PRIVATE_KEY]");
          if (!PEM_BEGIN_RE.test(afterEnd)) {
            inPrivateKeyBlock = false;
            if (pendingUnclosedQuote !== null) {
              const quoteScan = scanUnclosedQuoteContinuation(afterEnd, pendingUnclosedQuote);
              if (quoteScan.closed) {
                pendingUnclosedQuote = null;
              }
            }
          }
        }
        return;
      }

      if (pendingUnclosedQuote !== null) {
        pendingArraySecretValue = false;
        inArrayBlockComment = false;
        if (isBlank) {
          return;
        }
        if (PEM_BEGIN_RE.test(cleanLine)) {
          const afterSingleLineScrub = cleanLine.replace(
            PEM_SINGLE_LINE_RE,
            "[REDACTED:PRIVATE_KEY]",
          );
          const remainingBegin = PEM_BEGIN_RE.exec(afterSingleLineScrub);
          if (remainingBegin) {
            const beforeBegin = afterSingleLineScrub.slice(0, remainingBegin.index);
            if (scanUnclosedQuoteContinuation(beforeBegin, pendingUnclosedQuote).closed) {
              pendingUnclosedQuote = null;
            }
            inPrivateKeyBlock = true;
            this.appendRedactedLine("[REDACTED:PRIVATE_KEY]");
            return;
          }
        }
        const quoteScan = scanUnclosedQuoteContinuation(cleanLine, pendingUnclosedQuote);
        if (!quoteScan.closed) {
          this.appendRedactedLine("[REDACTED:SECRET]");
          return;
        }
        pendingUnclosedQuote = null;
        const afterQuote = cleanLine.slice(quoteScan.end);
        const siblingMatch = /^([ \t]*[,;])([ \t]*["']?[A-Za-z0-9_.-]+["']?[ \t]*[:=].*)$/.exec(
          afterQuote,
        );
        if (siblingMatch) {
          const scrubbedSibling = scrubDiagnosticLine(
            siblingMatch[2]!,
            this.workspaceRoot,
            this.literalSecretMasker,
          );
          if (scrubbedSibling.unclosedQuote !== null) {
            pendingUnclosedQuote = scrubbedSibling.unclosedQuote;
          } else if (scrubbedSibling.secretContinuation !== null) {
            pendingSecretContinuation = scrubbedSibling.secretContinuation;
          }
          if (scrubbedSibling.pendingArraySecretValue) {
            pendingArraySecretValue = true;
            inArrayBlockComment = scrubbedSibling.inArrayBlockComment;
          }
          this.appendRedactedLine(
            `[REDACTED:SECRET]${siblingMatch[1]!}${scrubbedSibling.text.trimEnd()}`,
          );
          return;
        }
        if (afterQuote.trim().length > 0 && !/^[ \t]*[,}\];]*[ \t]*$/.test(afterQuote)) {
          const scrubbedTail = scrubDiagnosticLine(
            afterQuote,
            this.workspaceRoot,
            this.literalSecretMasker,
          );
          if (scrubbedTail.unclosedQuote !== null) {
            pendingUnclosedQuote = scrubbedTail.unclosedQuote;
          }
        }
        this.appendRedactedLine("[REDACTED:SECRET]");
        return;
      }

      let workingLine = cleanLine;
      if (PEM_BEGIN_RE.test(workingLine)) {
        const afterSingleLineScrub = workingLine.replace(
          PEM_SINGLE_LINE_RE,
          "[REDACTED:PRIVATE_KEY]",
        );
        const remainingBegin = PEM_BEGIN_RE.exec(afterSingleLineScrub);
        if (remainingBegin) {
          inPrivateKeyBlock = true;
          pendingArraySecretValue = false;
          inArrayBlockComment = false;
          if (pendingSecretContinuation !== null) {
            this.appendRedactedLine("[REDACTED:PRIVATE_KEY]");
          } else {
            const beforeBegin = afterSingleLineScrub.slice(0, remainingBegin.index);
            const scrubbedPrefixResult = beforeBegin
              ? scrubDiagnosticLine(beforeBegin, this.workspaceRoot, this.literalSecretMasker)
              : null;
            if (scrubbedPrefixResult?.unclosedQuote) {
              pendingUnclosedQuote = scrubbedPrefixResult.unclosedQuote;
            }
            const scrubbedPrefix = scrubbedPrefixResult ? scrubbedPrefixResult.text : "";
            this.appendRedactedLine(`${scrubbedPrefix}[REDACTED:PRIVATE_KEY]`);
          }
          return;
        }
        workingLine = afterSingleLineScrub;
      }

      if (pendingSecretContinuation !== null) {
        pendingArraySecretValue = false;
        inArrayBlockComment = false;
        if (isBlank) {
          return;
        }
        this.appendRedactedLine("[REDACTED:SECRET]");
        return;
      }

      if (pendingArraySecretValue) {
        const arrayStep = redactLeadingArrayElement(workingLine, inArrayBlockComment);
        pendingArraySecretValue = arrayStep.keepPending;
        inArrayBlockComment = arrayStep.inBlockComment;
        if (arrayStep.keepPending) {
          const scrubbedComment = scrubDiagnosticLine(
            workingLine,
            this.workspaceRoot,
            this.literalSecretMasker,
          ).text.trimEnd();
          if (scrubbedComment.length > 0) {
            this.appendRedactedLine(scrubbedComment);
          }
          return;
        }
        workingLine = arrayStep.line;
      }

      const scrubbedResult = scrubDiagnosticLine(
        workingLine,
        this.workspaceRoot,
        this.literalSecretMasker,
      );
      if (scrubbedResult.unclosedQuote !== null) {
        pendingUnclosedQuote = scrubbedResult.unclosedQuote;
      } else if (scrubbedResult.secretContinuation !== null) {
        pendingSecretContinuation = scrubbedResult.secretContinuation;
      } else if (
        TRAILING_SECRET_KEY_RE.test(workingLine) ||
        SENSITIVE_HEADER_LINE_RE.test(workingLine)
      ) {
        pendingSecretContinuation = { itemIndent: lineIndent, keyIndent: lineIndent, mode: "block" };
      }

      if (scrubbedResult.pendingArraySecretValue) {
        pendingArraySecretValue = true;
        inArrayBlockComment = scrubbedResult.inArrayBlockComment;
      }
      const scrubbed = scrubbedResult.text.trimEnd();
      if (scrubbed.length === 0) {
        return;
      }
      this.appendRedactedLine(scrubbed);
    };

    return {
      push: (text: string) => {
        if (!text || streamSuppressed) return;
        let pos = 0;
        while (pos < text.length) {
          const nlIdx = text.indexOf("\n", pos);
          if (nlIdx === -1) {
            const remainder = text.slice(pos);
            if (pendingLine.length + remainder.length > this.maxPendingLineChars) {
              suppressOversizedStream();
              return;
            }
            pendingLine += remainder;
            return;
          }

          const segment = text.slice(pos, nlIdx);
          if (pendingLine.length + segment.length > this.maxPendingLineChars) {
            suppressOversizedStream();
            return;
          }
          const rawLine = (pendingLine + segment).replace(/\r$/, "");
          pendingLine = "";
          commitCompleteLine(rawLine);
          pos = nlIdx + 1;
        }
      },
    };
  }

  private appendRedactedLine(line: string): void {
    const bounded = boundRedactedLine(line, this.maxLineChars);
    const addedChars = bounded.length + (this.redactedLines.length > 0 ? 1 : 0);
    this.redactedLines.push(bounded);
    this.totalChars += addedChars;

    while (this.redactedLines.length > 1 && this.totalChars > this.maxTotalChars) {
      const removed = this.redactedLines.shift()!;
      this.totalChars -= removed.length + 1;
    }
  }

  format(): string {
    return this.redactedLines.join("\n").trim();
  }
}
