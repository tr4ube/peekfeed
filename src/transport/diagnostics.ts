import { EnvLiteralMasker } from "../security/env-masker.ts";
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
const SECRET_FIELD_KEY_CORE =
  "(?:[A-Za-z0-9]+[_.-]+)*(?:passwords?|passwd|pwd|passphrases?|secret[_-]?keys?|secretkeys?|secrets?|tokens?|api[_-]?keys?|apikeys?|access[_-]?tokens?|refresh[_-]?tokens?|client[_-]?secrets?|private[_-]?keys?|auth[_-]?tokens?|authtokens?|credentials?)";
const SECRET_FIELD_KEY_EXACT_RE = new RegExp(`^${SECRET_FIELD_KEY_CORE}$`, "i");
const LINE_SECRET_YAML_OR_KV_RE = new RegExp(
  `^([ \\t]*)((?:-[ \\t]+)+)?(["']?)(${SECRET_FIELD_KEY_CORE})\\3([ \\t]*)([:=])(?!\\/\\/)([ \\t]*)([^\\r\\n]*)$`,
  "i",
);
const YAML_MAPPING_KEY_LINE_RE = /^[ \t]*["']?[A-Za-z0-9_.-]+["']?[ \t]*:(?:[ \t]|$)/;
const YAML_SEQUENCE_ITEM_LINE_RE = /^[ \t]*-(?:[ \t]|$)/;
const YAML_COMMENT_LINE_RE = /^[ \t]*#/;
const YAML_NODE_PROPERTY_TOKEN = "(?:&[^\\s,\\[\\]{}]+|!(?:<[^\\s>]+>|[^\\s,\\[\\]{}]*))";
const YAML_PROPERTY_ONLY_VALUE_RE = new RegExp(
  `^${YAML_NODE_PROPERTY_TOKEN}(?:[ \\t]+${YAML_NODE_PROPERTY_TOKEN})*(?:[ \\t]+#[^\\r\\n]*)?[ \\t]*$`,
);
const YAML_PROPERTY_BLOCK_SCALAR_HEADER_RE = new RegExp(
  `^(?:${YAML_NODE_PROPERTY_TOKEN}[ \\t]+)+[|>](?:[+-]\\d?|\\d[+-]?)?(?:[ \\t]+#[^\\r\\n]*)?[ \\t]*$`,
);
const YAML_PROPERTY_OPEN_COLLECTION_RE = new RegExp(
  `^(?:${YAML_NODE_PROPERTY_TOKEN}[ \\t]+)+[{[]$`,
);
const YAML_BLOCK_SCALAR_HEADER_RE = /^[|>](?:[+-]\d?|\d[+-]?)?(?:[ \t]+#[^\r\n]*)?[ \t]*$/;
const TRAILING_SECRET_KEY_RE = new RegExp(
  `(?:^|[\\s,{])["']?(?:(?:proxy-)?authorization|(?:set-)?cookie|${SECRET_FIELD_KEY_CORE})["']?[ \\t]*[:=][ \\t]*(?:[|>](?:[+-]\\d?|\\d[+-]?)?(?:[ \\t]+#[^\\r\\n]*)?)?[ \\t]*$`,
  "i",
);
const SENSITIVE_HEADER_LINE_RE =
  /\b(?:(?:Proxy-)?Authorization|(?:Set-)?Cookie|X-(?:Api|Auth|Access|Session|Refresh|Secret|Csrf|Xsrf|Amz-Security|Amz-Credential|Amz-Signature|Goog-Api|Functions|Client|Private|Internal)[A-Za-z0-9-]*|Api-Key|Private-Token|Ocp-Apim-Subscription-Key|Proxy-Authenticate|WWW-Authenticate)["']?[ \t]*:/i;

type QuoteDelimiter = '"' | "'" | "`";

interface TextSpan {
  start: number;
  end: number;
}

interface TextEdit {
  start: number;
  end: number;
  replacement: string;
}

interface MultilineLiteralMatcher {
  spanMatcher: EnvLiteralMasker;
  holdPrefixes: readonly string[];
  maxLiteralChars: number;
}

export type TunnelLiteralSecretMasker =
  | ((input: string) => string)
  | {
      mask(input: string): { text: string } | string;
      getLiterals?: () => readonly string[];
    };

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

function extractMaskerLiterals(
  masker: TunnelLiteralSecretMasker | undefined,
): readonly string[] | null {
  if (!masker || typeof masker === "function" || typeof masker.getLiterals !== "function") {
    return null;
  }
  const raw = masker.getLiterals();
  if (!Array.isArray(raw)) {
    return null;
  }
  if (raw.length === 0) {
    return [];
  }
  const out = new Set<string>();
  for (const lit of raw) {
    if (typeof lit !== "string" || !lit) continue;
    const normalized = lit.replace(/\r\n?/g, "\n");
    out.add(normalized);
    const sanitized = normalized
      .split("\n")
      .map((part) => sanitizeTerminalText(part))
      .join("\n");
    if (sanitized.trim().length > 0) {
      out.add(sanitized);
    }
    if (normalized.startsWith("\n")) {
      const stripped = normalized.replace(/^\n+/, "");
      if (stripped.length >= 4) {
        out.add(stripped);
      }
      const strippedSanitized = sanitized.replace(/^\n+/, "");
      if (strippedSanitized.length >= 4) {
        out.add(strippedSanitized);
      }
    }
  }
  return Array.from(out).sort((a, b) => b.length - a.length);
}

function buildMultilineLiteralMatcher(
  allLiterals: readonly string[] | null,
): MultilineLiteralMatcher | null {
  if (!allLiterals || allLiterals.length === 0) {
    return null;
  }
  const multilineLiterals = allLiterals.filter((lit) => lit.includes("\n"));
  if (multilineLiterals.length === 0) {
    return null;
  }
  const holdPrefixSet = new Set<string>();
  let maxLiteralChars = 0;
  for (const lit of multilineLiterals) {
    if (lit.length > maxLiteralChars) {
      maxLiteralChars = lit.length;
    }
    let idx = lit.indexOf("\n");
    while (idx !== -1) {
      // Only hold proper line-terminated prefixes (not the full literal ending in `\n`
      // and not pure-newline prefixes that would hold every ordinary line).
      if (idx < lit.length - 1) {
        const prefix = lit.slice(0, idx + 1);
        if (!/^\n+$/.test(prefix)) {
          holdPrefixSet.add(prefix);
        }
      }
      idx = lit.indexOf("\n", idx + 1);
    }
  }
  return {
    spanMatcher: EnvLiteralMasker.fromExactLiterals(multilineLiterals),
    holdPrefixes: Array.from(holdPrefixSet),
    maxLiteralChars,
  };
}

function mergeSpans(spans: TextSpan[]): TextSpan[] {
  if (spans.length <= 1) {
    return spans;
  }
  spans.sort((a, b) => a.start - b.start || a.end - b.end);
  const merged: TextSpan[] = [{ start: spans[0]!.start, end: spans[0]!.end }];
  for (let i = 1; i < spans.length; i += 1) {
    const curr = spans[i]!;
    const prev = merged[merged.length - 1]!;
    if (curr.start <= prev.end) {
      if (curr.end > prev.end) {
        prev.end = curr.end;
      }
    } else {
      merged.push({ start: curr.start, end: curr.end });
    }
  }
  return merged;
}

function projectSpansThroughEdits(
  spans: readonly TextSpan[],
  edits: readonly TextEdit[],
): TextSpan[] {
  if (spans.length === 0 || edits.length === 0) {
    return spans.map((s) => ({ start: s.start, end: s.end }));
  }

  const mappedEdits: Array<{
    inStart: number;
    inEnd: number;
    outStart: number;
    outEnd: number;
    deltaAfter: number;
  }> = [];
  let delta = 0;
  for (const edit of edits) {
    const outStart = edit.start + delta;
    const outEnd = outStart + edit.replacement.length;
    delta += edit.replacement.length - (edit.end - edit.start);
    mappedEdits.push({
      inStart: edit.start,
      inEnd: edit.end,
      outStart,
      outEnd,
      deltaAfter: delta,
    });
  }

  const projected: TextSpan[] = [];
  for (const span of spans) {
    const { start: s, end: e } = span;
    if (s >= e) continue;

    // If the entire literal span was already completely replaced by a single redaction edit,
    // no characters of the literal remain in the transformed text.
    let fullyCovered = false;
    for (const ed of mappedEdits) {
      if (ed.inStart > s) break;
      if (ed.inStart <= s && e <= ed.inEnd) {
        fullyCovered = true;
        break;
      }
    }
    if (fullyCovered) {
      continue;
    }

    // Map start position `s`.
    let outStart = s;
    let deltaBeforeS = 0;
    for (const ed of mappedEdits) {
      if (ed.inEnd <= s) {
        deltaBeforeS = ed.deltaAfter;
        outStart = s + deltaBeforeS;
      } else if (ed.inStart <= s && s < ed.inEnd) {
        outStart = ed.outStart;
        break;
      } else {
        outStart = s + deltaBeforeS;
        break;
      }
    }

    // Map end position `e`.
    let outEnd = e;
    let deltaBeforeE = 0;
    for (const ed of mappedEdits) {
      if (ed.inEnd < e) {
        deltaBeforeE = ed.deltaAfter;
        outEnd = e + deltaBeforeE;
      } else if (ed.inStart < e && e <= ed.inEnd) {
        outEnd = ed.outEnd;
        break;
      } else {
        outEnd = e + deltaBeforeE;
        break;
      }
    }

    if (outStart < outEnd) {
      projected.push({ start: outStart, end: outEnd });
    }
  }

  return mergeSpans(projected);
}

function applySpansReplacement(
  text: string,
  spans: readonly TextSpan[],
  replacement: string,
): string {
  if (spans.length === 0) {
    return text;
  }
  let out = "";
  let pos = 0;
  for (const span of spans) {
    out += text.slice(pos, span.start) + replacement;
    pos = span.end;
  }
  return out + text.slice(pos);
}

export interface TunnelStreamDiagnosticCollector {
  push(text: string): void;
}

function isAlreadyRedactedToken(value: string): boolean {
  const unquoted = value.trim().replace(/^["'`]|["'`]$/g, "");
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
  edit?: TextEdit;
  nextIndex: number;
  pendingNextLineValue?: boolean;
  inArrayBlockComment?: boolean;
  unclosedQuote?: '"' | "'";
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
  const valQuote = text[pos] as '"' | "'";
  if (outerQuote !== null && valQuote === outerQuote) {
    return null;
  }
  const scanned = scanQuotedStringElement(text, pos, valQuote, outerQuote);
  const unclosedQuote =
    !scanned.closed && outerQuote === null && scanned.end === len ? valQuote : undefined;
  const rawInner = text.slice(pos + 1, scanned.contentEnd);
  if (rawInner.length === 0 || isAlreadyRedactedToken(rawInner)) {
    return {
      nextIndex: scanned.end,
      unclosedQuote,
    };
  }
  return {
    edit: {
      start: pos + 1,
      end: scanned.contentEnd,
      replacement: "[REDACTED:SECRET]",
    },
    nextIndex: scanned.end,
    unclosedQuote,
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
  if (rawInner.length === 0 || isAlreadyRedactedToken(rawInner)) {
    return {
      nextIndex: scanned.end,
    };
  }
  return {
    edit: {
      start: pos + 2,
      end: scanned.contentEnd,
      replacement: "[REDACTED:SECRET]",
    },
    nextIndex: scanned.end,
  };
}

function redactLeadingArrayElement(
  line: string,
  inBlockComment: boolean,
): {
  line: string;
  keepPending: boolean;
  inBlockComment: boolean;
  unclosedQuote: '"' | "'" | null;
} {
  const len = line.length;
  const trivia = skipArrayTrivia(line, 0, inBlockComment);
  if (trivia.kind === "eol") {
    return { line, keepPending: true, inBlockComment: trivia.inBlockComment, unclosedQuote: null };
  }

  const pos = trivia.pos;
  const ch = line[pos]!;

  if (ch === "]" || ch === ")" || ch === "}") {
    return { line, keepPending: false, inBlockComment: false, unclosedQuote: null };
  }

  if (ch === '"' || ch === "'") {
    const scanned = scanQuotedStringElement(line, pos, ch, null);
    const unclosedQuote = !scanned.closed && scanned.end === len ? ch : null;
    const rawInner = line.slice(pos + 1, scanned.contentEnd);
    if (rawInner.length === 0 || isAlreadyRedactedToken(rawInner)) {
      return { line, keepPending: false, inBlockComment: false, unclosedQuote };
    }
    const replacement = `${ch}[REDACTED:SECRET]${scanned.closed ? ch : ""}`;
    return {
      line: line.slice(0, pos) + replacement + line.slice(scanned.end),
      keepPending: false,
      inBlockComment: false,
      unclosedQuote,
    };
  }

  if (ch === "\\" && pos + 1 < len && (line[pos + 1] === '"' || line[pos + 1] === "'")) {
    const quoteChar = line[pos + 1] as '"' | "'";
    const scanned = scanEscapedQuotedStringElement(line, pos, quoteChar, null);
    const rawInner = line.slice(pos + 2, scanned.contentEnd);
    if (rawInner.length === 0 || isAlreadyRedactedToken(rawInner)) {
      return { line, keepPending: false, inBlockComment: false, unclosedQuote: null };
    }
    const escapedQuote = `\\${quoteChar}`;
    const replacement = `${escapedQuote}[REDACTED:SECRET]${scanned.closed ? escapedQuote : ""}`;
    return {
      line: line.slice(0, pos) + replacement + line.slice(scanned.end),
      keepPending: false,
      inBlockComment: false,
      unclosedQuote: null,
    };
  }

  return { line, keepPending: false, inBlockComment: false, unclosedQuote: null };
}

/**
 * Scans a single POSIX-like CLI flag argument value through its argument boundary in O(n),
 * consuming all adjacent unquoted, single-quoted, double-quoted, escaped-quote (`\"...\"`),
 * and backslash-escaped segments while preserving any enclosing outer string delimiter.
 * Reports `unclosedQuote` when an unenclosed single- or double-quoted segment reaches EOL.
 */
function scanCliArgValue(
  text: string,
  start: number,
  outerQuote: string | null,
  escapedOuterQuoteChar: '"' | "'" | null,
  lastEscapedDoubleQuote: number,
  lastEscapedSingleQuote: number,
): { end: number; unclosedQuote: '"' | "'" | null } {
  const len = text.length;
  let i = start;
  let unclosedQuote: '"' | "'" | null = null;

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
      let closed = false;
      let stoppedByOuter = false;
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
            stoppedByOuter = true;
            break;
          }
        } else if (outerQuote === "`" && c === "`") {
          stoppedByOuter = true;
          break;
        }
        i += 1;
        if (c === "'") {
          closed = true;
          break;
        }
      }
      if (!closed && !stoppedByOuter && outerQuote === null) {
        unclosedQuote = "'";
      }
      continue;
    }

    // Double-quoted shell segment: "..."
    if (ch === '"') {
      let closed = false;
      let stoppedByOuter = false;
      i += 1;
      while (i < len) {
        const c = text[i]!;
        if (c === "\r" || c === "\n") break;
        if ((outerQuote === "'" && c === "'") || (outerQuote === "`" && c === "`")) {
          stoppedByOuter = true;
          break;
        }
        if (c === "\\" && i + 1 < len && text[i + 1] !== "\r" && text[i + 1] !== "\n") {
          i += 2;
          continue;
        }
        i += 1;
        if (c === '"') {
          closed = true;
          break;
        }
      }
      if (!closed && !stoppedByOuter && outerQuote === null) {
        unclosedQuote = '"';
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

  return { end: i, unclosedQuote };
}

/**
 * Single-pass O(n) redactor for sensitive CLI flags in shell commands, JSON-embedded commands,
 * and structured argument arrays (`["--password","..."]`, `['--token','...']`, `[\"--password\",\"...\"]`).
 */
function redactCliSecretFlags(text: string): {
  text: string;
  edits: TextEdit[];
  pendingArraySecretValue: boolean;
  inArrayBlockComment: boolean;
  unclosedQuote: QuoteDelimiter | null;
} {
  const len = text.length;
  if (len < 4 || text.indexOf("-") === -1) {
    return {
      text,
      edits: [],
      pendingArraySecretValue: false,
      inArrayBlockComment: false,
      unclosedQuote: null,
    };
  }

  const lastEscapedDoubleQuote = text.lastIndexOf('\\"');
  const lastEscapedSingleQuote = text.lastIndexOf("\\'");
  let out = "";
  let chunkStart = 0;
  const edits: TextEdit[] = [];
  let outerQuote: QuoteDelimiter | null = null;
  let lastOpeningQuoteIndex = -1;
  let lastOpeningQuoteChar: QuoteDelimiter | null = null;
  let lastOpeningEscapedQuoteIndex = -1;
  let lastOpeningEscapedQuoteChar: '"' | "'" | null = null;
  let pendingArraySecretValue = false;
  let inArrayBlockComment = false;
  let unclosedQuote: QuoteDelimiter | null = null;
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
          if (escapedPair.edit) {
            out += text.slice(chunkStart, escapedPair.edit.start) + escapedPair.edit.replacement;
            chunkStart = escapedPair.edit.end;
            edits.push(escapedPair.edit);
          }
          i = escapedPair.nextIndex;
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
          if (arrayPair.edit) {
            out += text.slice(chunkStart, arrayPair.edit.start) + arrayPair.edit.replacement;
            chunkStart = arrayPair.edit.end;
            edits.push(arrayPair.edit);
          }
          i = arrayPair.nextIndex;
          if (arrayPair.pendingNextLineValue) {
            pendingArraySecretValue = true;
            inArrayBlockComment = Boolean(arrayPair.inArrayBlockComment);
          }
          if (arrayPair.unclosedQuote) {
            unclosedQuote = arrayPair.unclosedQuote;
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

      const tokenQuote: QuoteDelimiter | null =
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

        const scannedArg = scanCliArgValue(
          text,
          sepPos,
          outerQuote,
          null,
          lastEscapedDoubleQuote,
          lastEscapedSingleQuote,
        );
        const valueEnd = scannedArg.end;
        if (scannedArg.unclosedQuote !== null) {
          unclosedQuote = scannedArg.unclosedQuote;
        }
        const rawValue = text.slice(sepPos, valueEnd);
        if (rawValue.length > 0 && !isAlreadyRedactedToken(rawValue)) {
          out += text.slice(chunkStart, sepPos) + "[REDACTED:SECRET]";
          chunkStart = valueEnd;
          edits.push({ start: sepPos, end: valueEnd, replacement: "[REDACTED:SECRET]" });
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
        const scannedQuoted = scanQuotedContent(text, sepPos, tokenQuote, outerBound);
        valueEnd = scannedQuoted.contentEnd;
        if (
          !scannedQuoted.closed &&
          outerBound === null &&
          scannedQuoted.end === len &&
          (tokenQuote === '"' || tokenQuote === "'")
        ) {
          unclosedQuote = tokenQuote;
        }
      } else if (isEqualsForm && escapedTokenQuoteChar !== null) {
        valueEnd = scanEscapedQuotedContent(text, sepPos, escapedTokenQuoteChar, outerQuote).contentEnd;
      } else {
        const scannedArg = scanCliArgValue(
          text,
          sepPos,
          outerQuote,
          escapedTokenQuoteChar,
          lastEscapedDoubleQuote,
          lastEscapedSingleQuote,
        );
        valueEnd = scannedArg.end;
        if (scannedArg.unclosedQuote !== null) {
          unclosedQuote = scannedArg.unclosedQuote;
        }
      }

      const rawValue = text.slice(sepPos, valueEnd);
      if (rawValue.length > 0 && !isAlreadyRedactedToken(rawValue)) {
        out += text.slice(chunkStart, sepPos) + "[REDACTED:SECRET]";
        chunkStart = valueEnd;
        edits.push({ start: sepPos, end: valueEnd, replacement: "[REDACTED:SECRET]" });
      }
      i = valueEnd;
      continue;
    }

    i += 1;
  }

  if (chunkStart === 0) {
    return { text, edits, pendingArraySecretValue, inArrayBlockComment, unclosedQuote };
  }
  return {
    text: out + text.slice(chunkStart),
    edits,
    pendingArraySecretValue,
    inArrayBlockComment,
    unclosedQuote,
  };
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
function redactUriCredentials(text: string): { text: string; edits: TextEdit[] } {
  const len = text.length;
  let searchFrom = 0;
  let chunkStart = 0;
  let out = "";
  const edits: TextEdit[] = [];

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
      edits.push({ start: authStart, end: lastAt, replacement: "[REDACTED:CREDENTIALS]" });
      chunkStart = lastAt;
      searchFrom = lastAt + 1;
    } else {
      // Back up by 1 char when stopped at `/` so an adjacent `,socks5://` after a
      // credential-less URI is never skipped.
      searchFrom = Math.max(authStart, i - 1);
    }
  }

  if (chunkStart === 0) {
    return { text, edits };
  }
  return { text: out + text.slice(chunkStart), edits };
}

function isUrlDiagnosticStopChar(ch: string, code: number, stopOnSingleQuote: boolean): boolean {
  if (code <= 0x20 || code === 0x7f) {
    return true;
  }
  if (code >= 0x80) {
    return /\s/.test(ch);
  }
  if (code === 39) {
    return stopOnSingleQuote;
  }
  return (
    code === 34 || // "
    code === 96 || // `
    code === 60 || // <
    code === 62 // >
  );
}

/**
 * Linear-time quote-aware URL scanner that redacts `?query` and `#fragment` suffixes.
 * Single quotes (`'`) are valid RFC 3986 sub-delimiters in paths, queries, and fragments and
 * terminate the URL only when the URL itself was opened by `'`.
 */
function redactUrlQueryAndFragment(text: string): { text: string; edits: TextEdit[] } {
  const len = text.length;
  let searchFrom = 0;
  let chunkStart = 0;
  let out = "";
  const edits: TextEdit[] = [];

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
      isUriSchemeStartCharCode(text.charCodeAt(schemeStart));

    const afterScheme = schemeSep + 3;
    if (!validScheme || afterScheme >= len) {
      searchFrom = afterScheme;
      continue;
    }

    const stopOnSingleQuote = schemeStart > 0 && text[schemeStart - 1] === "'";

    let i = afterScheme;
    while (i < len) {
      const ch = text[i]!;
      const code = text.charCodeAt(i);
      if (ch === "?" || ch === "#" || isUrlDiagnosticStopChar(ch, code, stopOnSingleQuote)) {
        break;
      }
      i += 1;
    }

    if (i === afterScheme || i >= len || (text[i] !== "?" && text[i] !== "#")) {
      searchFrom = Math.max(afterScheme, i);
      continue;
    }

    const suffixStart = i;
    const isFragment = text[suffixStart] === "#";
    let end = suffixStart + 1;
    while (end < len) {
      const ch = text[end]!;
      const code = text.charCodeAt(end);
      if (isUrlDiagnosticStopChar(ch, code, stopOnSingleQuote)) {
        break;
      }
      end += 1;
    }

    const suffix = text.slice(suffixStart, end);
    const marker = isFragment ? "#[REDACTED:FRAGMENT]" : "?[REDACTED:QUERY]";
    if (suffix !== marker) {
      const replacement = isFragment ? "[REDACTED:FRAGMENT]" : "[REDACTED:QUERY]";
      out += text.slice(chunkStart, suffixStart) + marker;
      edits.push({
        start: suffixStart + 1,
        end,
        replacement,
      });
      chunkStart = end;
    }
    searchFrom = end;
  }

  if (chunkStart === 0) {
    return { text, edits };
  }
  return { text: out + text.slice(chunkStart), edits };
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
  // YAML comment-only lines do not terminate block mappings, sequences, or scalars
  // regardless of indentation (including column-zero comments before or between items).
  if (YAML_COMMENT_LINE_RE.test(line)) {
    return true;
  }
  // YAML permits block sequence entries (`- ...` or bare `-`) under an empty or
  // property-only mapping value to share the exact indentation column of the parent key.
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
  quote: QuoteDelimiter,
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
    } else if (quote === "`") {
      if (ch === "`") {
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

function scanBacktickQuotedScalar(
  text: string,
  openIndex = 0,
): { contentEnd: number; end: number; closed: boolean } {
  const len = text.length;
  let i = openIndex + 1;
  while (i < len) {
    const c = text[i]!;
    if (c === "\r" || c === "\n") {
      return { contentEnd: i, end: i, closed: false };
    }
    if (c === "`") {
      return { contentEnd: i, end: i + 1, closed: true };
    }
    i += 1;
  }
  return { contentEnd: i, end: i, closed: false };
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
): { sensitive: boolean; valStart: number; isEqualsSep: boolean } | null {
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
    isEqualsSep: sep === "=",
  };
}

function tryMatchQuotedKey(
  text: string,
  start: number,
  quoteChar: '"' | "'",
): { sensitive: boolean; valStart: number; isEqualsSep: boolean } | null {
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
    isEqualsSep: sep === "=",
  };
}

/**
 * Single-pass O(n) redactor for sensitive fields inside structured JSON/JS/YAML-flow
 * objects, escaped JSON payloads, and prefixed diagnostic lines (e.g.
 * `[ERROR] password: first dummy words`, `ERR password=first dummy words`,
 * `{"passphrase":"dummy words","status":"ok"}`).
 */
function redactInlineAndStructuredSecretFields(text: string): {
  text: string;
  edits: TextEdit[];
  unclosedQuote: QuoteDelimiter | null;
} {
  const len = text.length;
  let out = "";
  let chunkStart = 0;
  const edits: TextEdit[] = [];
  let enclosingQuote: '"' | "'" | null = null;
  let braceDepth = 0;
  let unclosedQuote: QuoteDelimiter | null = null;
  let i = 0;

  const pushRedaction = (start: number, end: number) => {
    out += text.slice(chunkStart, start) + "[REDACTED:SECRET]";
    chunkStart = end;
    edits.push({ start, end, replacement: "[REDACTED:SECRET]" });
  };

  const redactScalarAt = (
    valStart: number,
    inStructuredObject: boolean,
    isEqualsSep: boolean,
  ): number => {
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
        pushRedaction(valStart, scanned.end);
        return scanned.end;
      }
    }

    if (
      (first === '"' || first === "'" || (first === "`" && isEqualsSep && enclosingQuote === null)) &&
      first !== enclosingQuote
    ) {
      let scanned =
        first === '"'
          ? scanQuotedStringElement(text, valStart, '"', enclosingQuote)
          : first === "'"
            ? scanSingleQuotedScalar(text, valStart, true)
            : scanBacktickQuotedScalar(text, valStart);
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
            pushRedaction(valStart + 1, scanned.contentEnd);
          }
          return scanned.end;
        }
      }
      if (!scanned.closed && enclosingQuote === null) {
        unclosedQuote = first;
        pushRedaction(valStart, len);
        return len;
      }
      const scalarEnd = scanUnquotedScalarEnd(
        text,
        valStart,
        inStructuredObject ? Math.max(1, braceDepth) : 0,
        enclosingQuote,
      );
      pushRedaction(valStart, scalarEnd);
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
      pushRedaction(valStart, scalarEnd);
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
                pushRedaction(valStart + 2, scanned.contentEnd);
              }
              i = scanned.end;
              continue;
            }
          }
          i = redactScalarAt(valStart, true, escapedKey.isEqualsSep);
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
          i = redactScalarAt(
            quotedKey.valStart,
            braceDepth > 0 || enclosingQuote === null,
            quotedKey.isEqualsSep,
          );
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
          const isEqualsSep = text[sepPos] === "=";
          let valStart = sepPos + 1;
          while (valStart < len && (text[valStart] === " " || text[valStart] === "\t")) {
            valStart += 1;
          }
          i = redactScalarAt(valStart, braceDepth > 0 && enclosingQuote === null, isEqualsSep);
          continue;
        }
      }
      i = k;
      continue;
    }

    i += 1;
  }

  if (chunkStart === 0) {
    return { text, edits, unclosedQuote };
  }
  return { text: out + text.slice(chunkStart), edits, unclosedQuote };
}

/**
 * Redacts complete scalar values for line-oriented YAML / key-value secret fields,
 * prefixed diagnostics (e.g. `[ERROR] password: first dummy words`,
 * `ERR password=first dummy words`), and structured JSON/flow fields (e.g.
 * `{"passphrase":"dummy words"}`), and reports YAML indentation or unclosed-quote
 * state when subsequent lines belong to the sensitive value.
 */
function redactLineSecretFields(line: string): {
  text: string;
  edits: TextEdit[];
  secretContinuation: SecretContinuationIndent | null;
  unclosedQuote: QuoteDelimiter | null;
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
    const valOffset = prefix.length;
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
    const isYamlMapping = sep === ":" && (afterSep.length > 0 || keyQuote.length > 0);

    if (
      !trimmed ||
      (sep === ":" && afterSep.length > 0 && trimmed.startsWith("#")) ||
      (isYamlMapping && YAML_PROPERTY_ONLY_VALUE_RE.test(trimmed))
    ) {
      return {
        text: line,
        edits: [],
        secretContinuation: mappingBlockContinuation,
        unclosedQuote: null,
      };
    }
    if (
      YAML_BLOCK_SCALAR_HEADER_RE.test(trimmed) ||
      (isYamlMapping && YAML_PROPERTY_BLOCK_SCALAR_HEADER_RE.test(trimmed))
    ) {
      return {
        text: line,
        edits: [],
        secretContinuation: blockContinuation,
        unclosedQuote: null,
      };
    }
    if (isAlreadyRedactedToken(trimmed)) {
      return { text: line, edits: [], secretContinuation: null, unclosedQuote: null };
    }
    if (
      trimmed === "{" ||
      trimmed === "[" ||
      (isYamlMapping && YAML_PROPERTY_OPEN_COLLECTION_RE.test(trimmed))
    ) {
      return {
        text: line,
        edits: [],
        secretContinuation: blockContinuation,
        unclosedQuote: null,
      };
    }
    if (rawValue[0] === "{" || rawValue[0] === "[") {
      const closeChar = rawValue[0] === "{" ? "}" : "]";
      const scanned = scanBalancedContainerEnd(rawValue, 0, rawValue[0], closeChar, null);
      if (scanned.closed) {
        const after = rawValue.slice(scanned.end);
        if (/^[ \t]*[,}\];]*[ \t]*$/.test(after)) {
          return {
            text: `${prefix}[REDACTED:SECRET]${after}`,
            edits: [
              { start: valOffset, end: valOffset + scanned.end, replacement: "[REDACTED:SECRET]" },
            ],
            secretContinuation: null,
            unclosedQuote: null,
          };
        }
        const siblingMatch = /^([ \t]*[,;])([ \t]*["']?[A-Za-z0-9_.-]+["']?[ \t]*[:=].*)$/.exec(
          after,
        );
        if (siblingMatch) {
          const siblingRedacted = redactInlineAndStructuredSecretFields(siblingMatch[2]!);
          const sibOffset = valOffset + scanned.end + siblingMatch[1]!.length;
          return {
            text: `${prefix}[REDACTED:SECRET]${siblingMatch[1]!}${siblingRedacted.text}`,
            edits: [
              { start: valOffset, end: valOffset + scanned.end, replacement: "[REDACTED:SECRET]" },
              ...siblingRedacted.edits.map((e) => ({
                start: e.start + sibOffset,
                end: e.end + sibOffset,
                replacement: e.replacement,
              })),
            ],
            secretContinuation: null,
            unclosedQuote: siblingRedacted.unclosedQuote,
          };
        }
      }
      return {
        text: `${prefix}[REDACTED:SECRET]`,
        edits: [{ start: valOffset, end: line.length, replacement: "[REDACTED:SECRET]" }],
        secretContinuation: sep === ":" ? blockContinuation : null,
        unclosedQuote: null,
      };
    }

    const firstChar = rawValue[0];
    if (firstChar === '"' || firstChar === "'" || (firstChar === "`" && sep === "=")) {
      let scanned =
        firstChar === '"'
          ? scanQuotedStringElement(rawValue, 0, '"')
          : firstChar === "'"
            ? scanSingleQuotedScalar(rawValue, 0, true)
            : scanBacktickQuotedScalar(rawValue, 0);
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
          const shouldRedact = inner.length > 0 && !isAlreadyRedactedToken(inner);
          const redactedInner = shouldRedact ? "[REDACTED:SECRET]" : inner;
          return {
            text: `${prefix}${firstChar}${redactedInner}${firstChar}${after}`,
            edits: shouldRedact
              ? [
                  {
                    start: valOffset + 1,
                    end: valOffset + scanned.contentEnd,
                    replacement: "[REDACTED:SECRET]",
                  },
                ]
              : [],
            secretContinuation: null,
            unclosedQuote: null,
          };
        }
        const siblingMatch = /^([ \t]*[,;])([ \t]*["']?[A-Za-z0-9_.-]+["']?[ \t]*[:=].*)$/.exec(
          after,
        );
        if (siblingMatch) {
          const shouldRedact = inner.length > 0 && !isAlreadyRedactedToken(inner);
          const redactedInner = shouldRedact ? "[REDACTED:SECRET]" : inner;
          const siblingRedacted = redactInlineAndStructuredSecretFields(siblingMatch[2]!);
          const sibOffset = valOffset + scanned.end + siblingMatch[1]!.length;
          const edits: TextEdit[] = [];
          if (shouldRedact) {
            edits.push({
              start: valOffset + 1,
              end: valOffset + scanned.contentEnd,
              replacement: "[REDACTED:SECRET]",
            });
          }
          for (const e of siblingRedacted.edits) {
            edits.push({
              start: e.start + sibOffset,
              end: e.end + sibOffset,
              replacement: e.replacement,
            });
          }
          return {
            text: `${prefix}${firstChar}${redactedInner}${firstChar}${siblingMatch[1]!}${siblingRedacted.text}`,
            edits,
            secretContinuation: null,
            unclosedQuote: siblingRedacted.unclosedQuote,
          };
        }
        return {
          text: `${prefix}[REDACTED:SECRET]`,
          edits: [{ start: valOffset, end: line.length, replacement: "[REDACTED:SECRET]" }],
          secretContinuation: sep === ":" ? plainContinuation : null,
          unclosedQuote: null,
        };
      }
      return {
        text: `${prefix}[REDACTED:SECRET]`,
        edits: [{ start: valOffset, end: line.length, replacement: "[REDACTED:SECRET]" }],
        secretContinuation: null,
        unclosedQuote: firstChar,
      };
    }

    return {
      text: `${prefix}[REDACTED:SECRET]`,
      edits: [{ start: valOffset, end: line.length, replacement: "[REDACTED:SECRET]" }],
      secretContinuation: sep === ":" ? plainContinuation : null,
      unclosedQuote: null,
    };
  }

  const inlineRedacted = redactInlineAndStructuredSecretFields(line);
  return {
    text: inlineRedacted.text,
    edits: inlineRedacted.edits,
    secretContinuation: null,
    unclosedQuote: inlineRedacted.unclosedQuote,
  };
}

function scrubPostLiteralStages(text: string, workspaceRoot?: string): string {
  let out = scrubSecretsAndPii(text, {
    redactPii: true,
    redactHighEntropy: true,
    redactLocalPaths: true,
    workspaceRoot,
  }).text;

  // Redact entire Authorization / Proxy-Authorization header field values through end-of-line
  // so multi-parameter schemes (Digest, AWS4-HMAC-SHA256, OAuth, Negotiate, etc.) never leak.
  out = out.replace(AUTH_HEADER_RE, (full, prefix: string, value: string) => {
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

  out = out.replace(BASIC_TOKEN_RE, (full, prefix: string, value: string) => {
    if (isAlreadyRedactedToken(value) || /^[a-z]+$/.test(value)) {
      return full;
    }
    return `${prefix}[REDACTED:AUTH]`;
  });

  out = out.replace(COOKIE_HEADER_RE, (full, prefix: string, value: string) => {
    if (isAlreadyRedactedToken(value)) {
      return full;
    }
    return `${prefix}[REDACTED:COOKIE]`;
  });

  out = out.replace(SECRET_HEADER_RE, (full, prefix: string, value: string) => {
    if (isAlreadyRedactedToken(value)) {
      return full;
    }
    return `${prefix}[REDACTED:SECRET]`;
  });

  return out;
}

function scrubDiagnosticLine(
  cleanLine: string,
  workspaceRoot?: string,
  literalSecretMasker?: TunnelLiteralSecretMasker,
  literalSpanMatcher?: EnvLiteralMasker | null,
  hasOpaqueLiteralMasker?: boolean,
): {
  text: string;
  pendingArraySecretValue: boolean;
  inArrayBlockComment: boolean;
  secretContinuation: SecretContinuationIndent | null;
  unclosedQuote: QuoteDelimiter | null;
} {
  let spanMatcher = literalSpanMatcher;
  let isOpaque = hasOpaqueLiteralMasker;
  if (spanMatcher === undefined && isOpaque === undefined) {
    const extracted = extractMaskerLiterals(literalSecretMasker);
    isOpaque = extracted === null && literalSecretMasker !== undefined;
    spanMatcher =
      extracted && extracted.length > 0 ? EnvLiteralMasker.fromExactLiterals(extracted) : null;
  }

  // When a custom opaque literal masker (without `getLiterals()`) matches the original line,
  // derive structural continuation state from the original line while scrubbing the
  // pre-masked text so URL/structural rewrites cannot defeat exact literal matching.
  if (isOpaque && literalSecretMasker) {
    const preMasked = applyLiteralSecretMasker(cleanLine, literalSecretMasker);
    if (preMasked !== cleanLine) {
      const origUri = redactUriCredentials(cleanLine);
      const origUrl = redactUrlQueryAndFragment(origUri.text);
      const origCli = redactCliSecretFlags(origUrl.text);
      const origField = redactLineSecretFields(origCli.text);

      const maskedUri = redactUriCredentials(preMasked);
      const maskedUrl = redactUrlQueryAndFragment(maskedUri.text);
      const maskedCli = redactCliSecretFlags(maskedUrl.text);
      const maskedField = redactLineSecretFields(maskedCli.text);
      const text = scrubPostLiteralStages(
        applyLiteralSecretMasker(maskedField.text, literalSecretMasker),
        workspaceRoot,
      );
      return {
        text,
        pendingArraySecretValue: origCli.pendingArraySecretValue,
        inArrayBlockComment: origCli.inArrayBlockComment,
        secretContinuation: origField.secretContinuation,
        unclosedQuote: origField.unclosedQuote ?? origCli.unclosedQuote,
      };
    }
  }

  // Identify exact literal spans on the ORIGINAL line BEFORE URI/URL/CLI/field rewrites so
  // transformations (such as `?query` -> `?[REDACTED:QUERY]`) never defeat exact masking,
  // while structural continuation detection still operates on the untouched original syntax.
  let literalSpans = spanMatcher ? spanMatcher.findSpans(cleanLine, { mergeAdjacent: true }) : [];

  // Redact arbitrary scheme://userinfo@host URIs (with or without `:password`, including
  // commas and all RFC 3986 sub-delims) BEFORE scrubSecretsAndPii so user-only credentials
  // never leak and EMAIL_RE cannot eat `pass@host` leaving `user`.
  const uriRedacted = redactUriCredentials(cleanLine);
  let text = uriRedacted.text;
  if (literalSpans.length > 0 && uriRedacted.edits.length > 0) {
    literalSpans = projectSpansThroughEdits(literalSpans, uriRedacted.edits);
  }

  const urlRedacted = redactUrlQueryAndFragment(text);
  text = urlRedacted.text;
  if (literalSpans.length > 0 && urlRedacted.edits.length > 0) {
    literalSpans = projectSpansThroughEdits(literalSpans, urlRedacted.edits);
  }

  // Redact CLI secret flags BEFORE scrubSecretsAndPii so KV_SECRET_FIELD_RE cannot stop early
  // at commas, semicolons, quotes, or backslash escapes inside `--flag=value` / `--flag value`.
  const cliRedacted = redactCliSecretFlags(text);
  text = cliRedacted.text;
  if (literalSpans.length > 0 && cliRedacted.edits.length > 0) {
    literalSpans = projectSpansThroughEdits(literalSpans, cliRedacted.edits);
  }
  const pendingArraySecretValue = cliRedacted.pendingArraySecretValue;
  const inArrayBlockComment = cliRedacted.inArrayBlockComment;

  // Redact full line-oriented YAML / key-value, prefixed, and structured JSON secret scalars
  // BEFORE scrubSecretsAndPii so multi-word scalars never leak trailing words.
  const fieldRedacted = redactLineSecretFields(text);
  text = fieldRedacted.text;
  if (literalSpans.length > 0 && fieldRedacted.edits.length > 0) {
    literalSpans = projectSpansThroughEdits(literalSpans, fieldRedacted.edits);
  }
  const secretContinuation = fieldRedacted.secretContinuation;
  const unclosedQuote = fieldRedacted.unclosedQuote ?? cliRedacted.unclosedQuote;

  // Mask known workspace literal spans BEFORE pattern/entropy/path scrubbing so low-entropy
  // unlabeled values (including ones containing URLs/emails/IPs/path fragments) are masked intact.
  if (literalSpans.length > 0) {
    text = applySpansReplacement(text, literalSpans, "[REDACTED:ENV]");
  }
  text = applyLiteralSecretMasker(text, literalSecretMasker);

  text = scrubPostLiteralStages(text, workspaceRoot);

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

interface HeldLineEntry {
  clean: string;
  origLines: string[];
  multilineMasked: boolean;
}

/**
 * Buffers complete newline-terminated lines from tunnel subprocess streams, sanitizes and
 * redacts each complete line before retention, withholds unfinished trailing fragments and
 * potential multiline-secret prefixes so partial credentials/URLs are never exposed, and
 * bounds total diagnostic output AFTER redaction by dropping oldest complete lines.
 */
export class TunnelDiagnosticLog {
  private readonly maxTotalChars: number;
  private readonly maxLineChars: number;
  private readonly maxPendingLineChars: number;
  private readonly workspaceRoot?: string;
  private readonly literalSecretMasker?: TunnelLiteralSecretMasker;
  private readonly literalSpanMatcher: EnvLiteralMasker | null;
  private readonly hasOpaqueLiteralMasker: boolean;
  private readonly multilineMatcher: MultilineLiteralMatcher | null;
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
    const extractedLiterals = extractMaskerLiterals(options.literalSecretMasker);
    this.hasOpaqueLiteralMasker =
      extractedLiterals === null && options.literalSecretMasker !== undefined;
    this.literalSpanMatcher =
      extractedLiterals && extractedLiterals.length > 0
        ? EnvLiteralMasker.fromExactLiterals(extractedLiterals)
        : null;
    this.multilineMatcher = buildMultilineLiteralMatcher(extractedLiterals);
  }

  createStreamCollector(): TunnelStreamDiagnosticCollector {
    let pendingLine = "";
    let streamSuppressed = false;
    let inPrivateKeyBlock = false;
    let pendingUnclosedQuote: QuoteDelimiter | null = null;
    let pendingSecretContinuation: SecretContinuationIndent | null = null;
    let pendingArraySecretValue = false;
    let inArrayBlockComment = false;
    let heldLines: HeldLineEntry[] = [];
    let heldChars = 0;
    const maxHeldChars = this.multilineMatcher
      ? Math.max(this.maxPendingLineChars, this.multilineMatcher.maxLiteralChars * 2)
      : 0;

    const suppressOversizedStream = () => {
      pendingLine = "";
      heldLines = [];
      heldChars = 0;
      streamSuppressed = true;
      inPrivateKeyBlock = false;
      pendingUnclosedQuote = null;
      pendingSecretContinuation = null;
      pendingArraySecretValue = false;
      inArrayBlockComment = false;
      this.appendRedactedLine(TRUNCATED_OVERSIZED_STREAM);
    };

    const commitCompleteLine = (cleanLine: string, emit: boolean) => {
      const isBlank = cleanLine.trim().length === 0;
      const lineIndent = isBlank ? 0 : measureLeadingIndent(cleanLine);

      // Track pendingSecretContinuation independently of PEM mode: it stays active across
      // more-indented lines, blank lines, comment-only lines, equal-indent YAML sequences
      // (when allowed), and nested indented PEM blocks, ending when a non-blank, non-comment
      // line dedents back to or below the sensitive field's indentation.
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
            if (emit) {
              this.appendRedactedLine("[REDACTED:PRIVATE_KEY]");
            }
            return;
          }
        }
        const quoteScan = scanUnclosedQuoteContinuation(cleanLine, pendingUnclosedQuote);
        if (!quoteScan.closed) {
          if (emit) {
            this.appendRedactedLine("[REDACTED:SECRET]");
          }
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
            this.literalSpanMatcher,
            this.hasOpaqueLiteralMasker,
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
          if (emit) {
            this.appendRedactedLine(
              `[REDACTED:SECRET]${siblingMatch[1]!}${scrubbedSibling.text.trimEnd()}`,
            );
          }
          return;
        }
        if (afterQuote.trim().length > 0 && !/^[ \t]*[,}\];]*[ \t]*$/.test(afterQuote)) {
          const scrubbedTail = scrubDiagnosticLine(
            afterQuote,
            this.workspaceRoot,
            this.literalSecretMasker,
            this.literalSpanMatcher,
            this.hasOpaqueLiteralMasker,
          );
          if (scrubbedTail.unclosedQuote !== null) {
            pendingUnclosedQuote = scrubbedTail.unclosedQuote;
          }
        }
        if (emit) {
          this.appendRedactedLine("[REDACTED:SECRET]");
        }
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
            if (emit) {
              this.appendRedactedLine("[REDACTED:PRIVATE_KEY]");
            }
          } else {
            const beforeBegin = afterSingleLineScrub.slice(0, remainingBegin.index);
            const scrubbedPrefixResult = beforeBegin
              ? scrubDiagnosticLine(
                  beforeBegin,
                  this.workspaceRoot,
                  this.literalSecretMasker,
                  this.literalSpanMatcher,
                  this.hasOpaqueLiteralMasker,
                )
              : null;
            if (scrubbedPrefixResult?.unclosedQuote) {
              pendingUnclosedQuote = scrubbedPrefixResult.unclosedQuote;
            }
            if (emit) {
              const scrubbedPrefix = scrubbedPrefixResult ? scrubbedPrefixResult.text : "";
              this.appendRedactedLine(`${scrubbedPrefix}[REDACTED:PRIVATE_KEY]`);
            }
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
        if (emit) {
          this.appendRedactedLine("[REDACTED:SECRET]");
        }
        return;
      }

      let leadingArrayUnclosedQuote: QuoteDelimiter | null = null;
      if (pendingArraySecretValue) {
        const arrayStep = redactLeadingArrayElement(workingLine, inArrayBlockComment);
        pendingArraySecretValue = arrayStep.keepPending;
        inArrayBlockComment = arrayStep.inBlockComment;
        if (arrayStep.keepPending) {
          if (emit) {
            const scrubbedComment = scrubDiagnosticLine(
              workingLine,
              this.workspaceRoot,
              this.literalSecretMasker,
              this.literalSpanMatcher,
              this.hasOpaqueLiteralMasker,
            ).text.trimEnd();
            if (scrubbedComment.length > 0) {
              this.appendRedactedLine(scrubbedComment);
            }
          }
          return;
        }
        leadingArrayUnclosedQuote = arrayStep.unclosedQuote;
        workingLine = arrayStep.line;
      }

      const scrubbedResult = scrubDiagnosticLine(
        workingLine,
        this.workspaceRoot,
        this.literalSecretMasker,
        this.literalSpanMatcher,
        this.hasOpaqueLiteralMasker,
      );
      const effectiveUnclosedQuote = scrubbedResult.unclosedQuote ?? leadingArrayUnclosedQuote;
      if (effectiveUnclosedQuote !== null) {
        pendingUnclosedQuote = effectiveUnclosedQuote;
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
      if (!emit) {
        return;
      }
      const scrubbed = scrubbedResult.text.trimEnd();
      if (scrubbed.length === 0) {
        return;
      }
      this.appendRedactedLine(scrubbed);
    };

    const commitHeldEntry = (entry: HeldLineEntry) => {
      if (!entry.multilineMasked && entry.origLines.length === 1) {
        commitCompleteLine(entry.clean, true);
        return;
      }
      // Snapshot structural state before emitting the multiline-masked line, then replay the
      // original lines without emission so cross-line structural continuations (quotes, YAML
      // blocks, PEM blocks, CLI arrays) stay faithful to the original output.
      const savedPem = inPrivateKeyBlock;
      const savedQuote = pendingUnclosedQuote;
      const savedCont = pendingSecretContinuation;
      const savedArr = pendingArraySecretValue;
      const savedArrComment = inArrayBlockComment;

      commitCompleteLine(entry.clean, true);

      inPrivateKeyBlock = savedPem;
      pendingUnclosedQuote = savedQuote;
      pendingSecretContinuation = savedCont;
      pendingArraySecretValue = savedArr;
      inArrayBlockComment = savedArrComment;
      for (const origLine of entry.origLines) {
        commitCompleteLine(origLine, false);
      }
    };

    const processCleanLine = (cleanLine: string) => {
      const matcher = this.multilineMatcher;
      if (!matcher) {
        commitCompleteLine(cleanLine, true);
        return;
      }

      heldLines.push({ clean: cleanLine, origLines: [cleanLine], multilineMasked: false });
      heldChars += cleanLine.length + 1;
      if (heldChars > maxHeldChars) {
        suppressOversizedStream();
        return;
      }

      // 1. Replace any complete multiline literal matches across held lines before retention.
      const lineStarts: number[] = [];
      const lineEnds: number[] = [];
      let cursor = 0;
      for (const entry of heldLines) {
        lineStarts.push(cursor);
        cursor += entry.clean.length;
        lineEnds.push(cursor);
        cursor += 1; // "\n"
      }
      const withTrailingNl = `${heldLines.map((e) => e.clean).join("\n")}\n`;
      const matches = matcher.spanMatcher.findSpans(withTrailingNl, { mergeAdjacent: true });

      if (matches.length > 0) {
        const finalNlIdx = withTrailingNl.length - 1;
        let finalNlConsumed = false;
        const consumedBreak = new Array<boolean>(Math.max(0, heldLines.length - 1)).fill(false);

        for (const m of matches) {
          if (m.start <= finalNlIdx && finalNlIdx < m.end) {
            finalNlConsumed = true;
          }
          for (let k = 0; k < heldLines.length - 1; k += 1) {
            const nlPos = lineEnds[k]!;
            if (m.start <= nlPos && nlPos < m.end) {
              consumedBreak[k] = true;
            }
          }
        }

        const groups: number[][] = [];
        let currGroup: number[] = [0];
        for (let k = 0; k < heldLines.length - 1; k += 1) {
          if (consumedBreak[k]) {
            currGroup.push(k + 1);
          } else {
            groups.push(currGroup);
            currGroup = [k + 1];
          }
        }
        groups.push(currGroup);

        let replaced = applySpansReplacement(withTrailingNl, matches, "[REDACTED:ENV]");
        if (!finalNlConsumed && replaced.endsWith("\n")) {
          replaced = replaced.slice(0, -1);
        }
        const replacedLines = replaced.split("\n");
        const rebuilt: HeldLineEntry[] = [];
        for (let g = 0; g < groups.length; g += 1) {
          const idxs = groups[g]!;
          const origLines: string[] = [];
          let anyMasked = idxs.length > 1;
          for (const idx of idxs) {
            const entry = heldLines[idx]!;
            for (const ol of entry.origLines) {
              origLines.push(ol);
            }
            if (entry.multilineMasked) {
              anyMasked = true;
            }
          }
          const newClean = replacedLines[g] ?? "";
          if (!anyMasked && idxs.length === 1 && newClean !== heldLines[idxs[0]!]!.clean) {
            anyMasked = true;
          }
          rebuilt.push({ clean: newClean, origLines, multilineMasked: anyMasked });
        }
        heldLines = rebuilt;
      }

      // 2. Flush every leading line that cannot participate in a future multiline literal match;
      // hold only the minimal trailing suffix matching a known multiline literal prefix.
      const nextStarts: number[] = [];
      let nextCursor = 0;
      for (const entry of heldLines) {
        nextStarts.push(nextCursor);
        nextCursor += entry.clean.length + 1;
      }
      const nextWithNl = `${heldLines.map((e) => e.clean).join("\n")}\n`;
      let earliestHoldPos = nextWithNl.length;
      for (const prefix of matcher.holdPrefixes) {
        if (nextWithNl.endsWith(prefix)) {
          const startPos = nextWithNl.length - prefix.length;
          if (startPos < earliestHoldPos) {
            earliestHoldPos = startPos;
          }
        }
      }

      if (earliestHoldPos === nextWithNl.length) {
        const toFlush = heldLines;
        heldLines = [];
        heldChars = 0;
        for (const entry of toFlush) {
          commitHeldEntry(entry);
        }
        return;
      }

      let holdFromIdx = heldLines.length - 1;
      for (let k = heldLines.length - 1; k >= 0; k -= 1) {
        if (nextStarts[k]! <= earliestHoldPos) {
          holdFromIdx = k;
          break;
        }
      }

      if (holdFromIdx > 0) {
        const toFlush = heldLines.slice(0, holdFromIdx);
        heldLines = heldLines.slice(holdFromIdx);
        for (const entry of toFlush) {
          commitHeldEntry(entry);
        }
      }

      heldChars = 0;
      for (const entry of heldLines) {
        heldChars += entry.clean.length + 1;
      }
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
          processCleanLine(sanitizeTerminalText(rawLine));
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
