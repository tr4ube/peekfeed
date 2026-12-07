import type { RedactionCategory } from "../core/model.ts";
import { normalizePathForMatch } from "../core/scope.ts";

export interface ScrubOptions {
  redactPii?: boolean;
  redactHighEntropy?: boolean;
  redactLocalPaths?: boolean;
  workspaceRoot?: string;
  standalonePath?: boolean;
}

export interface ScrubResult {
  text: string;
  count: number;
  categories: RedactionCategory[];
}

const PRIVATE_KEY_LABEL =
  "(?:[A-Z0-9]{1,16}(?:[ -][A-Z0-9]{1,16}){0,4} )?(?:PRIVATE|SECRET) KEY(?: BLOCK)?";

export const PRIVATE_KEY_BEGIN_SOURCE =
  `(?:-{5}BEGIN ${PRIVATE_KEY_LABEL}-{5}|-{4} BEGIN ${PRIVATE_KEY_LABEL} -{4})`;
export const PRIVATE_KEY_END_SOURCE =
  `(?:-{5}END ${PRIVATE_KEY_LABEL}-{5}|-{4} END ${PRIVATE_KEY_LABEL} -{4})`;

export function scanPrivateKeyBlocks(
  input: string,
  maxTailChars = 160,
): {
  text: string;
  completeCount: number;
  unclosedBeginIdx: number;
  unclosedTail: string;
} {
  if (!input.includes("PRIVATE KEY") && !input.includes("SECRET KEY")) {
    return { text: input, completeCount: 0, unclosedBeginIdx: -1, unclosedTail: "" };
  }

  const beginRe = new RegExp(PRIVATE_KEY_BEGIN_SOURCE, "g");
  const endRe = new RegExp(PRIVATE_KEY_END_SOURCE, "g");
  const parts: string[] = [];
  let cursor = 0;
  let completeCount = 0;
  let unclosedBeginIdx = -1;
  let unclosedTail = "";
  let outLen = 0;

  let beginMatch: RegExpExecArray | null;
  while ((beginMatch = beginRe.exec(input)) !== null) {
    const beginStart = beginMatch.index;
    const beginEnd = beginStart + beginMatch[0].length;
    endRe.lastIndex = beginEnd;
    const endMatch = endRe.exec(input);
    if (!endMatch) {
      const prefix = input.slice(cursor, beginStart);
      unclosedBeginIdx = outLen + prefix.length;
      const tailStart = Math.max(beginEnd, input.length - maxTailChars);
      unclosedTail = input.slice(tailStart);
      break;
    }
    const endEnd = endMatch.index + endMatch[0].length;
    const prefix = input.slice(cursor, beginStart);
    parts.push(prefix, "[REDACTED:PRIVATE_KEY]");
    outLen += prefix.length + "[REDACTED:PRIVATE_KEY]".length;
    completeCount += 1;
    cursor = endEnd;
    beginRe.lastIndex = endEnd;
  }

  if (completeCount === 0) {
    return { text: input, completeCount: 0, unclosedBeginIdx, unclosedTail };
  }
  if (cursor < input.length) {
    parts.push(input.slice(cursor));
  }
  return {
    text: parts.join(""),
    completeCount,
    unclosedBeginIdx,
    unclosedTail,
  };
}

const CONNECTION_STRING_SCHEME_RE =
  /\b(postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|redis|rediss|amqp|amqps|mssql|https?):\/\//gi;

function isControlOrWhitespace(code: number): boolean {
  return code <= 0x20 || code === 0x7f;
}

function isQuoteChar(ch: string | undefined): boolean {
  return ch === "'" || ch === '"' || ch === "`";
}

function isOuterQuoteClose(input: string, quoteIdx: number): boolean {
  const next = input[quoteIdx + 1];
  if (next === undefined) {
    return true;
  }
  const nextCode = next.charCodeAt(0);
  if (isControlOrWhitespace(nextCode)) {
    return true;
  }
  if (next === "]" || next === "}" || next === ">") {
    return true;
  }
  if (next === ")") {
    const afterParen = input[quoteIdx + 2];
    return (
      afterParen === undefined ||
      isControlOrWhitespace(afterParen.charCodeAt(0)) ||
      isQuoteChar(afterParen) ||
      afterParen === ")" ||
      afterParen === "]" ||
      afterParen === "}" ||
      afterParen === "," ||
      afterParen === ";" ||
      afterParen === ":" ||
      afterParen === "." ||
      afterParen === "+" ||
      afterParen === "|" ||
      afterParen === ">" ||
      afterParen === "?" ||
      afterParen === "!"
    );
  }
  if (next === "," || next === ";") {
    const afterSep = input[quoteIdx + 2];
    return (
      afterSep === undefined ||
      isControlOrWhitespace(afterSep.charCodeAt(0)) ||
      isQuoteChar(afterSep) ||
      afterSep === "<" ||
      afterSep === ")" ||
      afterSep === "]" ||
      afterSep === "}"
    );
  }
  if (next === ":" || next === "+" || next === "|") {
    const afterOp = input[quoteIdx + 2];
    return (
      afterOp !== undefined &&
      (isControlOrWhitespace(afterOp.charCodeAt(0)) || isQuoteChar(afterOp) || afterOp === "<")
    );
  }
  return false;
}

function isPrevTokenSeparator(ch: string | undefined): boolean {
  return (
    ch === "," ||
    ch === ";" ||
    ch === "=" ||
    ch === "(" ||
    ch === "[" ||
    ch === "{" ||
    ch === "+" ||
    ch === "|"
  );
}

function isClosingQuoteAfterSep(input: string, quoteIdx: number): boolean {
  if (isOuterQuoteClose(input, quoteIdx)) {
    return true;
  }
  return input[quoteIdx + 1] === ",";
}

function isValidPortNumber(str: string): boolean {
  if (str.length === 0 || str.length > 5 || str.charCodeAt(0) === 48) {
    return false;
  }
  let value = 0;
  for (let i = 0; i < str.length; i += 1) {
    const code = str.charCodeAt(i);
    if (code < 48 || code > 57) {
      return false;
    }
    value = value * 10 + (code - 48);
  }
  return value >= 1 && value <= 65535;
}

function isValidIpv4(host: string): boolean {
  const parts = host.split(".");
  if (parts.length !== 4) {
    return false;
  }
  for (const part of parts) {
    if (part.length === 0 || part.length > 3) {
      return false;
    }
    if (part.length > 1 && part.charCodeAt(0) === 48) {
      return false;
    }
    let val = 0;
    for (let i = 0; i < part.length; i += 1) {
      const code = part.charCodeAt(i);
      if (code < 48 || code > 57) {
        return false;
      }
      val = val * 10 + (code - 48);
    }
    if (val > 255) {
      return false;
    }
  }
  return true;
}

function isValidBracketedIpv6(host: string): boolean {
  if (host.length < 4 || !host.startsWith("[") || !host.endsWith("]")) {
    return false;
  }
  const inner = host.slice(1, -1);
  if (!inner.includes(":")) {
    return false;
  }
  for (let i = 0; i < inner.length; i += 1) {
    const c = inner.charCodeAt(i);
    const isHex =
      (c >= 48 && c <= 57) ||
      (c >= 65 && c <= 70) ||
      (c >= 97 && c <= 102) ||
      c === 58 ||
      c === 46;
    if (!isHex) {
      return false;
    }
  }
  return true;
}

function isCompletedHostname(host: string): boolean {
  if (host.length === 0) {
    return false;
  }
  if (host.toLowerCase() === "localhost") {
    return true;
  }
  if (isValidBracketedIpv6(host) || isValidIpv4(host)) {
    return true;
  }
  if (!host.includes(".")) {
    return false;
  }
  const labels = host.split(".");
  if (labels.length < 2) {
    return false;
  }
  for (let l = 0; l < labels.length; l += 1) {
    const label = labels[l]!;
    if (label.length === 0 || label.length > 63) {
      return false;
    }
    if (label.startsWith("-") || label.endsWith("-")) {
      return false;
    }
    for (let i = 0; i < label.length; i += 1) {
      const c = label.charCodeAt(i);
      const isValid =
        (c >= 65 && c <= 90) ||
        (c >= 97 && c <= 122) ||
        (c >= 48 && c <= 57) ||
        c === 45;
      if (!isValid) {
        return false;
      }
    }
  }
  const tld = labels[labels.length - 1]!;
  if (tld.length < 2) {
    return false;
  }
  if (tld.toLowerCase().startsWith("xn--")) {
    return tld.length >= 6;
  }
  for (let i = 0; i < tld.length; i += 1) {
    const c = tld.charCodeAt(i);
    const isLetter = (c >= 65 && c <= 90) || (c >= 97 && c <= 122);
    if (!isLetter) {
      return false;
    }
  }
  return true;
}

function isCompletedHostPort(segment: string): boolean {
  const colonIdx = segment.lastIndexOf(":");
  if (colonIdx <= 0 || colonIdx === segment.length - 1) {
    return false;
  }
  const host = segment.slice(0, colonIdx);
  const port = segment.slice(colonIdx + 1);
  return isValidPortNumber(port) && isCompletedHostname(host);
}

function isCompletedHostOrHostPort(segment: string): boolean {
  return isCompletedHostPort(segment) || isCompletedHostname(segment);
}

function isBraceCloseBoundary(ch: string | undefined): boolean {
  if (ch === undefined) {
    return true;
  }
  if (isControlOrWhitespace(ch.charCodeAt(0))) {
    return true;
  }
  return (
    ch === "," ||
    ch === ";" ||
    ch === "|" ||
    ch === "{" ||
    ch === "}" ||
    ch === "]" ||
    ch === ")" ||
    ch === ":"
  );
}

function isAngleCloseBoundary(ch: string | undefined): boolean {
  if (ch === undefined) {
    return true;
  }
  if (isControlOrWhitespace(ch.charCodeAt(0))) {
    return true;
  }
  return (
    ch === "," ||
    ch === ";" ||
    ch === "|" ||
    ch === "{" ||
    ch === "}" ||
    ch === "]" ||
    ch === ")" ||
    ch === ":" ||
    ch === "." ||
    ch === "!" ||
    ch === "?" ||
    ch === "<" ||
    ch === ">" ||
    isQuoteChar(ch)
  );
}

/**
 * Authority-bounded connection-string credential scrubber:
 * locates `<scheme>://`, scans strictly within the URI authority (never crossing `/`, `?`, `#`,
 * whitespace, control chars, a matching outer closing quote, or an outer/post-host `>`/`}` at a
 * structural boundary), finds the last `@` inside that authority (ignoring any closed wrapped
 * token `'...'`, `"..."`, `` `...` ``, or `<...>` after a separator once a completed host or `@`
 * has been seen), verifies `user:pass` (allowing userinfo characters accepted by WHATWG URL
 * parsers including `'`, `"`, `` ` ``, `<`, `>`, `,`, `;`, `^`, `|`, `{`, and `}`), and replaces
 * `userinfo@` with `[REDACTED:CREDENTIALS]@` while preserving outer wrappers, host, port, path,
 * query, and fragment. Fails closed on ambiguous unspaced pipe tokens that form a valid WHATWG
 * credential URL (e.g. `https://alice.smith:443|dummy@db.example`).
 */
function scrubConnectionStrings(input: string): { text: string; count: number } {
  if (!input.includes("://") || !input.includes("@")) {
    return { text: input, count: 0 };
  }

  CONNECTION_STRING_SCHEME_RE.lastIndex = 0;
  let out = "";
  let copyFrom = 0;
  let count = 0;

  let match: RegExpExecArray | null;
  while ((match = CONNECTION_STRING_SCHEME_RE.exec(input)) !== null) {
    const matchStart = match.index;
    const authorityStart = matchStart + match[0].length;
    const prevCh = matchStart > 0 ? input[matchStart - 1] : undefined;
    const outerQuote = isQuoteChar(prevCh) ? prevCh : undefined;
    const outerAngle = prevCh === "<";

    let authorityEnd = authorityStart;
    let openBracesInAuthority = 0;
    let openAnglesInAuthority = 0;
    let lastAtInScan = -1;
    let lastBraceFailPos = -1;
    let lastAngleFailPos = -1;
    let lastSepHostCheckPos = -1;
    let sawCompletedHostSep = false;
    let pendingSepWrappedStart = -1;
    let pendingSepWrappedCloser: "'" | '"' | "`" | ">" | undefined;
    let sawCandidateOuterCloseSep = false;
    let sepWrappedSpans: Array<[number, number]> | undefined;

    while (authorityEnd < input.length) {
      const ch = input[authorityEnd]!;
      const code = ch.charCodeAt(0);
      // Hard authority terminators: path, query, fragment, and whitespace/control.
      // Allow WHATWG-accepted userinfo chars (`"`, `` ` ``, `<`, `>`, `^`, `|`, `{`, `}`, `'`)
      // before `@` while respecting outer wrapper closers and post-host boundaries.
      if (ch === "/" || ch === "?" || ch === "#" || isControlOrWhitespace(code)) {
        break;
      }
      if (ch === "@") {
        lastAtInScan = authorityEnd;
        openBracesInAuthority = 0;
        openAnglesInAuthority = 0;
      } else if (
        outerQuote === undefined &&
        !sawCompletedHostSep &&
        (ch === "," || ch === ";" || ch === "|")
      ) {
        const hostStart = lastAtInScan === -1 ? authorityStart : lastAtInScan + 1;
        const hostLen = authorityEnd - hostStart;
        if (
          lastSepHostCheckPos < hostStart &&
          hostLen > 0 &&
          hostLen <= 260 &&
          isCompletedHostOrHostPort(input.slice(hostStart, authorityEnd))
        ) {
          sawCompletedHostSep = true;
        }
        lastSepHostCheckPos = authorityEnd;
      } else if (ch === "{") {
        openBracesInAuthority += 1;
      } else if (ch === "}") {
        if (openBracesInAuthority > 0) {
          openBracesInAuthority -= 1;
        } else {
          const hostStart = lastAtInScan === -1 ? authorityStart : lastAtInScan + 1;
          const hostLen = authorityEnd - hostStart;
          if (
            lastBraceFailPos < hostStart &&
            hostLen > 0 &&
            hostLen <= 260 &&
            isBraceCloseBoundary(input[authorityEnd + 1]) &&
            isCompletedHostOrHostPort(input.slice(hostStart, authorityEnd))
          ) {
            break;
          }
          lastBraceFailPos = authorityEnd;
        }
      } else if (ch === "<") {
        if (
          !outerAngle &&
          pendingSepWrappedStart === -1 &&
          authorityEnd > authorityStart &&
          isPrevTokenSeparator(input[authorityEnd - 1]) &&
          (lastAtInScan !== -1 || sawCompletedHostSep || sawCandidateOuterCloseSep)
        ) {
          pendingSepWrappedStart = authorityEnd;
          pendingSepWrappedCloser = ">";
        } else {
          openAnglesInAuthority += 1;
        }
      } else if (ch === ">") {
        if (pendingSepWrappedCloser === ">") {
          if (isAngleCloseBoundary(input[authorityEnd + 1])) {
            sepWrappedSpans ??= [];
            sepWrappedSpans.push([pendingSepWrappedStart, authorityEnd]);
          }
          pendingSepWrappedStart = -1;
          pendingSepWrappedCloser = undefined;
        } else if (openAnglesInAuthority > 0) {
          openAnglesInAuthority -= 1;
        } else {
          const hostStart = lastAtInScan === -1 ? authorityStart : lastAtInScan + 1;
          const hostLen = authorityEnd - hostStart;
          if (
            (outerAngle || lastAtInScan !== -1) &&
            lastAngleFailPos < hostStart &&
            hostLen > 0 &&
            hostLen <= 260 &&
            isAngleCloseBoundary(input[authorityEnd + 1]) &&
            isCompletedHostOrHostPort(input.slice(hostStart, authorityEnd))
          ) {
            break;
          }
          lastAngleFailPos = authorityEnd;
        }
      }
      if (ch === "'" || ch === '"' || ch === "`") {
        // Count preceding backslashes to distinguish escaped quotes from unescaped ones.
        let backslashes = 0;
        for (let b = authorityEnd - 1; b >= authorityStart && input[b] === "\\"; b -= 1) {
          backslashes += 1;
        }
        const isEscaped = backslashes % 2 === 1;
        if (!isEscaped) {
          if (outerQuote === ch) {
            if (
              pendingSepWrappedCloser === ch &&
              isClosingQuoteAfterSep(input, authorityEnd)
            ) {
              sepWrappedSpans ??= [];
              sepWrappedSpans.push([pendingSepWrappedStart, authorityEnd]);
              pendingSepWrappedStart = -1;
              pendingSepWrappedCloser = undefined;
            }
            if (isOuterQuoteClose(input, authorityEnd)) {
              break;
            }
            const nextAfterQuote = input[authorityEnd + 1];
            if (nextAfterQuote === ";" || nextAfterQuote === ",") {
              sawCandidateOuterCloseSep = true;
            } else if (
              sawCandidateOuterCloseSep &&
              pendingSepWrappedStart === -1 &&
              authorityEnd > authorityStart &&
              isPrevTokenSeparator(input[authorityEnd - 1])
            ) {
              pendingSepWrappedStart = authorityEnd;
              pendingSepWrappedCloser = ch;
            }
          } else if (pendingSepWrappedCloser === ch) {
            if (isClosingQuoteAfterSep(input, authorityEnd)) {
              sepWrappedSpans ??= [];
              sepWrappedSpans.push([pendingSepWrappedStart, authorityEnd]);
            }
            pendingSepWrappedStart = -1;
            pendingSepWrappedCloser = undefined;
          } else if (
            pendingSepWrappedStart === -1 &&
            authorityEnd > authorityStart &&
            isPrevTokenSeparator(input[authorityEnd - 1]) &&
            (lastAtInScan !== -1 || sawCompletedHostSep || sawCandidateOuterCloseSep)
          ) {
            pendingSepWrappedStart = authorityEnd;
            pendingSepWrappedCloser = ch;
          }
        }
      }
      authorityEnd += 1;
    }

    let authority = input.slice(authorityStart, authorityEnd);
    let lastAt = authority.lastIndexOf("@");

    // Ignore any `@` that only appears inside a separate closed wrapped token immediately
    // following a delimiter after a completed host or `@` (e.g. `url=https://h:8443,'a@b'`,
    // `url=https://h:8443,"a@b"`, `url=https://h:8443,<a@b>`), while keeping credential userinfo
    // containing quotes/angle-brackets intact.
    if (lastAt !== -1 && sepWrappedSpans !== undefined) {
      for (let s = sepWrappedSpans.length - 1; s >= 0 && lastAt !== -1; s -= 1) {
        const [spanStart, spanEnd] = sepWrappedSpans[s]!;
        const absAt = authorityStart + lastAt;
        if (absAt > spanStart && absAt < spanEnd) {
          authorityEnd = spanStart;
          authority = input.slice(authorityStart, authorityEnd);
          lastAt = authority.lastIndexOf("@");
        }
      }
    }

    if (lastAt === -1) {
      continue;
    }

    const userinfo = authority.slice(0, lastAt);
    if (ALREADY_REDACTED_EXACT_RE.test(userinfo)) {
      CONNECTION_STRING_SCHEME_RE.lastIndex = authorityStart + lastAt + 1;
      continue;
    }

    const colonIdx = userinfo.indexOf(":");
    if (colonIdx === -1 || colonIdx === userinfo.length - 1) {
      continue;
    }

    out += input.slice(copyFrom, authorityStart);
    out += "[REDACTED:CREDENTIALS]@";
    copyFrom = authorityStart + lastAt + 1;
    count += 1;
    CONNECTION_STRING_SCHEME_RE.lastIndex = copyFrom;
  }

  if (count === 0) {
    return { text: input, count: 0 };
  }

  out += input.slice(copyFrom);
  return { text: out, count };
}

const BEARER_TOKEN_RE = /\b(Bearer\s+)([A-Za-z0-9._~+/=-]{8,})/gi;

const JWT_RE = /\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b/g;

const API_KEY_PATTERNS: readonly RegExp[] = [
  /\bsk-(?:proj-|ant-|live-|test-)?[A-Za-z0-9_-]{16,}\b/g,
  /\brk_(?:live|test)_[A-Za-z0-9]{16,}\b/g,
  /\bgh[pousr]_[A-Za-z0-9]{20,}\b/g,
  /\bgithub_pat_[A-Za-z0-9_]{20,}\b/g,
  /\bAIza[0-9A-Za-z_-]{20,}\b/g,
  /\bxox[baprs]-[0-9A-Za-z-]{10,}\b/g,
  /\bAKIA[0-9A-Z]{16}\b/g,
  /\bglpat-[A-Za-z0-9_-]{16,}\b/g,
  /\bnpm_[A-Za-z0-9]{20,}\b/g,
];

export const SECRET_FIELD_KEY_PATTERN =
  "(?:[A-Za-z0-9_-]*[_-])?(?:password|passphrase|passwd|pwd|secret|token|api[_-]?key|access[_-]?token|refresh[_-]?token|client[_-]?secret|private[_-]?key|auth[_-]?token)";

// Prefix matcher for JSON string secret fields; value boundaries are scanned in linear time
// by redactJsonSecretFields() so multiline JSON values are fully redacted while truncated
// single-line secrets never consume the opening quote of a subsequent field.
const JSON_SECRET_FIELD_PREFIX_RE = new RegExp(
  `"${SECRET_FIELD_KEY_PATTERN}"\\s*:\\s*"`,
  "gi",
);
const JSON_KEY_AT_RE = /"[A-Za-z0-9_.$@-]+"\s*:/y;
const SINGLE_QUOTED_KEY_AT_RE = /'[A-Za-z0-9_.$@-]+'\s*:/y;
const JSON_KEY_LINE_PREFIX_RE = /^[ \t{[,]*$/;
const LINE_KV_SECRET_OPEN_QUOTE_RE = new RegExp(
  `^[ \\t]*(?:["']?${SECRET_FIELD_KEY_PATTERN}["']?[ \\t]*[:=][ \\t]*)$`,
  "i",
);
const LINE_ANY_KV_OPEN_QUOTE_RE = /^[ \t]*(?:["']?[A-Za-z0-9_.$@-]+["']?[ \t]*[:=][ \t]*)$/;
const TRAILING_LOG_FIELD_AT_RE =
  /(?:[A-Za-z0-9_.$@-]+[ \t]*[:=]|"[A-Za-z0-9_.$@-]+"[ \t]*:|'[A-Za-z0-9_.$@-]+'[ \t]*:)/y;

const KV_SECRET_KEY_PATTERN = `(?:(?<![A-Za-z0-9_-])${SECRET_FIELD_KEY_PATTERN}|"${SECRET_FIELD_KEY_PATTERN}"|'${SECRET_FIELD_KEY_PATTERN}')`;

const YAML_VERBATIM_TAG = String.raw`!<[^>\s]+>`;
const REDACTED_PLACEHOLDER_PATTERN = String.raw`\[REDACTED:[A-Z0-9_]+\]`;
const YAML_NON_VERBATIM_PROPERTY = String.raw`(?:!(?:[^\s,\[\]{}<>]|${REDACTED_PLACEHOLDER_PATTERN})*|&(?:[^\s,\[\]{}]|${REDACTED_PLACEHOLDER_PATTERN})+)`;
const YAML_NODE_PROPERTY = String.raw`(?:${YAML_VERBATIM_TAG}|${YAML_NON_VERBATIM_PROPERTY})`;
const YAML_NODE_PROPERTIES_PREFIX = String.raw`(?:${YAML_VERBATIM_TAG}[ \t]*|${YAML_NON_VERBATIM_PROPERTY}[ \t]+){0,2}`;
const YAML_NODE_PROPERTY_PAIR = String.raw`(?:${YAML_VERBATIM_TAG}(?:[ \t]*${YAML_NODE_PROPERTY})?|${YAML_NON_VERBATIM_PROPERTY}(?:[ \t]+${YAML_NODE_PROPERTY})?)`;
const YAML_BLOCK_SCALAR_INDICATOR = String.raw`[|>](?:[+-][1-9]|[1-9][+-]|[+-]|[1-9])?`;
const YAML_BLOCK_SCALAR_HEADER_RE = new RegExp(
  `^([ \\t]*(?:-[ \\t]+)*)${YAML_NODE_PROPERTIES_PREFIX}(${KV_SECRET_KEY_PATTERN})[ \\t]*:[ \\t]*${YAML_NODE_PROPERTIES_PREFIX}(${YAML_BLOCK_SCALAR_INDICATOR})(?:[ \\t]+#[^\\r\\n]*)?[ \\t]*$`,
  "i",
);
const YAML_BLOCK_SCALAR_KEY_ONLY_RE = new RegExp(
  `^([ \\t]*(?:-[ \\t]+)*)${YAML_NODE_PROPERTIES_PREFIX}(${KV_SECRET_KEY_PATTERN})[ \\t]*:(?:[ \\t]*${YAML_NODE_PROPERTY_PAIR})?(?:[ \\t]+#[^\\r\\n]*)?[ \\t]*$`,
  "i",
);
const YAML_NEXT_LINE_BLOCK_SCALAR_RE = new RegExp(
  `^([ \\t]+)${YAML_NODE_PROPERTIES_PREFIX}(${YAML_BLOCK_SCALAR_INDICATOR})(?:[ \\t]+#[^\\r\\n]*)?[ \\t]*$`,
);
const YAML_NEXT_LINE_PROPERTY_ONLY_RE = new RegExp(
  `^([ \\t]+)${YAML_NODE_PROPERTY_PAIR}(?:[ \\t]+#[^\\r\\n]*)?[ \\t]*$`,
);
const YAML_BLOCK_SCALAR_REST_RE = new RegExp(
  `^${YAML_NODE_PROPERTIES_PREFIX}${YAML_BLOCK_SCALAR_INDICATOR}(?:[ \\t]+#[^\\r\\n]*)?[ \\t]*$`,
);
const YAML_BLOCK_SCALAR_INDICATOR_ONLY_RE = new RegExp(
  `^${YAML_BLOCK_SCALAR_INDICATOR}(?:[ \\t]+#[^\\r\\n]*)?[ \\t]*$`,
);
const YAML_EXPLICIT_PREFIX_RE = /^([ \t]*(?:(?:-[ \t]+)|(?::[ \t]+))*)\?(?=$|[ \t])/;
const YAML_EXPLICIT_COLON_BLOCK_HEADER_RE = new RegExp(
  `^[ \\t]+${YAML_NODE_PROPERTIES_PREFIX}(${YAML_BLOCK_SCALAR_INDICATOR})(?:[ \\t]+#[^\\r\\n]*)?[ \\t]*$`,
);
const YAML_EXPLICIT_COLON_KEY_ONLY_RE = new RegExp(
  `^(?:[ \\t]+${YAML_NODE_PROPERTY_PAIR})?(?:[ \\t]+#[^\\r\\n]*)?[ \\t]*$`,
);
const YAML_EXPLICIT_Q_RE = /\?(?=[ \t\r\n]|$)/g;
const YAML_NON_VERBATIM_PROPERTY_AT_RE = new RegExp(YAML_NON_VERBATIM_PROPERTY, "y");
const ASCII_SECRET_KEY_CHARS_RE = /^[A-Za-z0-9_-]+$/;
const SECRET_FIELD_KEY_SUFFIX_RE =
  /(?:^|[_-])(?:password|passphrase|passwd|pwd|secret|token|api[_-]?key|access[_-]?token|refresh[_-]?token|client[_-]?secret|private[_-]?key|auth[_-]?token)$/i;
const KV_SECRET_KEY_SEP_RE = new RegExp(`(${KV_SECRET_KEY_PATTERN})([ \\t]*([:=])[ \\t]*)`, "gi");
const VERBATIM_TAG_EQ_SECRET_RE = new RegExp(`(${KV_SECRET_KEY_PATTERN})(=)`, "gi");
const YAML_ESCAPED_DOUBLE_QUOTED_KEY_PATTERN = String.raw`"(?:[A-Za-z0-9_-]|\\(?:x[0-9a-fA-F]{2}|u[0-9a-fA-F]{4}|U[0-9a-fA-F]{8}|\r?\n[ \t]*)){1,256}"`;
const ESCAPED_QUOTED_KEY_SEP_RE = new RegExp(
  `(${YAML_ESCAPED_DOUBLE_QUOTED_KEY_PATTERN})([ \\t]*([:=])[ \\t]*)`,
  "g",
);
const YAML_ESCAPED_QUOTED_BLOCK_HEADER_RE = new RegExp(
  `^([ \\t]*(?:-[ \\t]+)*)${YAML_NODE_PROPERTIES_PREFIX}(${YAML_ESCAPED_DOUBLE_QUOTED_KEY_PATTERN})[ \\t]*:[ \\t]*${YAML_NODE_PROPERTIES_PREFIX}(${YAML_BLOCK_SCALAR_INDICATOR})(?:[ \\t]+#[^\\r\\n]*)?[ \\t]*$`,
);
const YAML_ESCAPED_QUOTED_BLOCK_KEY_ONLY_RE = new RegExp(
  `^([ \\t]*(?:-[ \\t]+)*)${YAML_NODE_PROPERTIES_PREFIX}(${YAML_ESCAPED_DOUBLE_QUOTED_KEY_PATTERN})[ \\t]*:(?:[ \\t]*${YAML_NODE_PROPERTY_PAIR})?(?:[ \\t]+#[^\\r\\n]*)?[ \\t]*$`,
);

function isSecretFieldKeyCharCode(code: number): boolean {
  return (
    (code >= 65 && code <= 90) ||
    (code >= 97 && code <= 122) ||
    (code >= 48 && code <= 57) ||
    code === 95 ||
    code === 45
  );
}

function isSecretFieldKeyName(candidate: string): boolean {
  if (candidate.length === 0 || !ASCII_SECRET_KEY_CHARS_RE.test(candidate)) {
    return false;
  }
  const tail = candidate.length > 32 ? candidate.slice(-32) : candidate;
  return SECRET_FIELD_KEY_SUFFIX_RE.test(tail);
}

/**
 * Decodes a YAML double-quoted key starting at `openQuotePos` (which must be `"`),
 * supporting YAML `\` + EOL line folding and `\xHH`, `\uHHHH`, and `\UHHHHHHHH` Unicode
 * scalar escapes (rejecting surrogate code points U+D800..U+DFFF and values > U+10FFFF).
 * Returns `{ decoded, afterQuotePos }` if the decoded key is a secret field key, else `null`.
 */
function decodeYamlDoubleQuotedSecretKey(
  input: string,
  openQuotePos: number,
  options?: { allowLineFold?: boolean },
): { decoded: string; afterQuotePos: number } | null {
  if (openQuotePos >= input.length || input.charCodeAt(openQuotePos) !== 34) {
    return null;
  }
  const allowLineFold = options?.allowLineFold ?? true;
  let i = openQuotePos + 1;
  let decoded = "";
  let closed = false;
  while (i < input.length) {
    const c = input.charCodeAt(i);
    if (c === 34) {
      closed = true;
      i += 1;
      break;
    }
    if (isEolCode(c)) {
      return null;
    }
    if (c === 92) {
      if (i + 1 >= input.length) {
        return null;
      }
      const nextCode = input.charCodeAt(i + 1);
      if (allowLineFold && isEolCode(nextCode)) {
        let cont = advancePastEol(input, i + 1);
        while (cont < input.length && isHorizontalSpaceCode(input.charCodeAt(cont))) {
          cont += 1;
        }
        i = cont;
        continue;
      }
      if (nextCode === 120 && i + 3 < input.length) {
        const hex = input.slice(i + 2, i + 4);
        if (!/^[0-9a-fA-F]{2}$/.test(hex)) {
          return null;
        }
        const codePoint = Number.parseInt(hex, 16);
        if (!isSecretFieldKeyCharCode(codePoint) || decoded.length >= 256) {
          return null;
        }
        decoded += String.fromCodePoint(codePoint);
        i += 4;
        continue;
      }
      if (nextCode === 117 && i + 5 < input.length) {
        const hex = input.slice(i + 2, i + 6);
        if (!/^[0-9a-fA-F]{4}$/.test(hex)) {
          return null;
        }
        const codePoint = Number.parseInt(hex, 16);
        if (
          (codePoint >= 0xd800 && codePoint <= 0xdfff) ||
          !isSecretFieldKeyCharCode(codePoint) ||
          decoded.length >= 256
        ) {
          return null;
        }
        decoded += String.fromCodePoint(codePoint);
        i += 6;
        continue;
      }
      if (nextCode === 85 && i + 9 < input.length) {
        const hex = input.slice(i + 2, i + 10);
        if (!/^[0-9a-fA-F]{8}$/.test(hex)) {
          return null;
        }
        const codePoint = Number.parseInt(hex, 16);
        if (
          codePoint > 0x10ffff ||
          (codePoint >= 0xd800 && codePoint <= 0xdfff) ||
          !isSecretFieldKeyCharCode(codePoint) ||
          decoded.length >= 256
        ) {
          return null;
        }
        decoded += String.fromCodePoint(codePoint);
        i += 10;
        continue;
      }
      return null;
    }
    if (!isSecretFieldKeyCharCode(c) || decoded.length >= 256) {
      return null;
    }
    decoded += input[i]!;
    i += 1;
  }
  if (!closed || !isSecretFieldKeyName(decoded)) {
    return null;
  }
  return { decoded, afterQuotePos: i };
}

/**
 * Scrubs single-line key/value secrets inside a YAML comment span (`# ...`, no newlines)
 * using local RegExp instances so outer `scrubKvSecretFields` match cursors are never mutated.
 */
function scrubYamlCommentKvSecrets(comment: string): { text: string; count: number } {
  if (!comment.includes(":") && !comment.includes("=")) {
    return { text: comment, count: 0 };
  }
  const kvRe = new RegExp(KV_SECRET_KEY_SEP_RE.source, "gi");
  const escRe =
    comment.includes('"') && comment.includes("\\")
      ? new RegExp(ESCAPED_QUOTED_KEY_SEP_RE.source, "g")
      : null;

  let kvMatch = kvRe.exec(comment);
  let escMatch = escRe ? escRe.exec(comment) : null;
  if (kvMatch === null && escMatch === null) {
    return { text: comment, count: 0 };
  }

  let out = "";
  let copyFrom = 0;
  let count = 0;
  const lastCloseBrace = comment.lastIndexOf("}");
  const lastCloseBracket = comment.lastIndexOf("]");

  const advanceTo = (pos: number) => {
    if (kvMatch !== null && kvMatch.index < pos) {
      kvRe.lastIndex = pos;
      kvMatch = kvRe.exec(comment);
    }
    if (escRe !== null && escMatch !== null && escMatch.index < pos) {
      escRe.lastIndex = pos;
      escMatch = escRe.exec(comment);
    }
  };

  while (kvMatch !== null || escMatch !== null) {
    const useEsc = escMatch !== null && (kvMatch === null || escMatch.index < kvMatch.index);
    let valueStart: number;
    if (useEsc) {
      const m = escMatch!;
      escMatch = escRe!.exec(comment);
      if (!m[1]!.includes("\\") || !decodeYamlDoubleQuotedSecretKey(comment, m.index, { allowLineFold: false })) {
        continue;
      }
      valueStart = m.index + m[0].length;
    } else {
      const m = kvMatch!;
      kvMatch = kvRe.exec(comment);
      valueStart = m.index + m[0].length;
    }

    if (valueStart >= comment.length) {
      continue;
    }

    const firstChar = comment[valueStart]!;
    let openQuote = "";
    let closeQuote = "";
    let valueEnd = valueStart;
    let matchEnd = valueStart;

    if (firstChar === "'") {
      openQuote = "'";
      let i = valueStart + 1;
      let closed = false;
      while (i < comment.length) {
        const ch = comment[i]!;
        if (ch === "'") {
          if (comment[i + 1] === "'") {
            i += 2;
            continue;
          }
          if (isQuotedKeyStartAt(comment, i, "'")) {
            valueEnd = i;
            matchEnd = i;
            break;
          }
          closed = true;
          valueEnd = i;
          matchEnd = i + 1;
          closeQuote = "'";
          break;
        }
        if (ch === "\\") {
          const next = comment[i + 1];
          if (next === "\\") {
            i += 2;
            continue;
          }
          if (next === "'") {
            if (comment[i + 2] === "'") {
              i += 1;
              continue;
            }
            i += 2;
            continue;
          }
          i += next !== undefined ? 2 : 1;
          continue;
        }
        i += 1;
      }
      if (!closed && matchEnd === valueStart) {
        valueEnd = i;
        matchEnd = i;
      }
    } else if (firstChar === '"') {
      openQuote = '"';
      let i = valueStart + 1;
      let closed = false;
      while (i < comment.length) {
        const ch = comment[i]!;
        if (ch === '"') {
          if (isQuotedKeyStartAt(comment, i, '"')) {
            valueEnd = i;
            matchEnd = i;
            break;
          }
          closed = true;
          valueEnd = i;
          matchEnd = i + 1;
          closeQuote = '"';
          break;
        }
        if (ch === "\\") {
          i += comment[i + 1] !== undefined ? 2 : 1;
          continue;
        }
        i += 1;
      }
      if (!closed && matchEnd === valueStart) {
        valueEnd = i;
        matchEnd = i;
      }
    } else if (firstChar === "`") {
      openQuote = "`";
      let i = valueStart + 1;
      let closed = false;
      while (i < comment.length) {
        const ch = comment[i]!;
        if (ch === "`") {
          closed = true;
          valueEnd = i;
          matchEnd = i + 1;
          closeQuote = "`";
          break;
        }
        if (ch === "\\") {
          i += comment[i + 1] !== undefined ? 2 : 1;
          continue;
        }
        i += 1;
      }
      if (!closed && matchEnd === valueStart) {
        valueEnd = i;
        matchEnd = i;
      }
    } else {
      let i = valueStart;
      let braceDepth = 0;
      let bracketDepth = 0;
      while (i < comment.length) {
        const ch = comment[i]!;
        if (ch === "{") {
          if (i < lastCloseBrace) {
            braceDepth += 1;
          }
          i += 1;
          continue;
        }
        if (ch === "}") {
          if (braceDepth > 0) {
            braceDepth -= 1;
            i += 1;
            continue;
          }
          if (bracketDepth === 0) {
            break;
          }
          i += 1;
          continue;
        }
        if (ch === "[") {
          if (i < lastCloseBracket) {
            bracketDepth += 1;
          }
          i += 1;
          continue;
        }
        if (ch === "]") {
          if (bracketDepth > 0) {
            bracketDepth -= 1;
            i += 1;
            continue;
          }
          if (braceDepth === 0) {
            break;
          }
          i += 1;
          continue;
        }
        if (braceDepth > 0 || bracketDepth > 0) {
          const code = comment.charCodeAt(i);
          if ((code < 0x20 && !isHorizontalSpaceCode(code)) || code === 0x7f) {
            break;
          }
          i += 1;
          continue;
        }
        if (isBareKvStopChar(ch)) {
          break;
        }
        i += 1;
      }
      valueEnd = i;
      matchEnd = i;
    }

    const rawValue = comment.slice(valueStart + openQuote.length, valueEnd);
    if (!rawValue || ALREADY_REDACTED_EXACT_RE.test(rawValue)) {
      advanceTo(matchEnd);
      continue;
    }

    out += comment.slice(copyFrom, valueStart);
    out += `${openQuote}[REDACTED:SECRET]${closeQuote}`;
    copyFrom = matchEnd;
    count += 1;
    advanceTo(matchEnd);
  }

  if (count === 0) {
    return { text: comment, count: 0 };
  }
  out += comment.slice(copyFrom);
  return { text: out, count };
}

function findNonVerbatimPropertyEndIn(input: string, startPos: number, inFlow: boolean): number {
  YAML_NON_VERBATIM_PROPERTY_AT_RE.lastIndex = startPos;
  const propMatch = YAML_NON_VERBATIM_PROPERTY_AT_RE.exec(input);
  if (!propMatch) {
    return -1;
  }
  const end = propMatch.index + propMatch[0].length;
  if (end < input.length) {
    const afterCode = input.charCodeAt(end);
    const isFlowEnd = inFlow && (afterCode === 44 || afterCode === 125 || afterCode === 93);
    if (!isHorizontalSpaceCode(afterCode) && !isEolCode(afterCode) && !isFlowEnd) {
      return -1;
    }
  }
  return end;
}

function createVerbatimTagFinder(input: string): (startPos: number) => number {
  // Interval cache for strictly O(n) verbatim-tag lookahead: if an unclosed `!<...` starting at
  // `noVerbatimCloseStart` hits whitespace/EOL/EOF at `noVerbatimCloseEnd` without seeing `>`,
  // no `!<` in `[noVerbatimCloseStart, noVerbatimCloseEnd)` can close before the same boundary.
  let noVerbatimCloseStart = -1;
  let noVerbatimCloseEnd = -1;
  return (startPos: number): number => {
    if (
      startPos + 2 >= input.length ||
      input.charCodeAt(startPos) !== 33 ||
      input.charCodeAt(startPos + 1) !== 60
    ) {
      return -1;
    }
    if (startPos >= noVerbatimCloseStart && startPos < noVerbatimCloseEnd) {
      return -1;
    }
    let i = startPos + 2;
    while (i < input.length) {
      const c = input.charCodeAt(i);
      if (c === 62) {
        // YAML 1.2 c-verbatim-tag requires at least one URI character (`!<...>`), rejecting `!<>`.
        return i > startPos + 2 ? i + 1 : -1;
      }
      if (isVerbatimTagWhitespaceCode(input, i)) {
        noVerbatimCloseStart = startPos;
        noVerbatimCloseEnd = i;
        return -1;
      }
      i += 1;
    }
    noVerbatimCloseStart = startPos;
    noVerbatimCloseEnd = i;
    return -1;
  };
}

type ExplicitHeaderSpan =
  | { kind: "prop"; start: number; end: number }
  | { kind: "comment"; start: number; end: number };

interface ExplicitYamlKeyMatch {
  colonPos: number;
  colonLineStart: number;
  afterSep: number;
  colonIndent: number;
  hasSpaceAfterSep: boolean;
  isFlow: boolean;
  headerSpans: ExplicitHeaderSpan[];
}

/**
 * Parses a YAML explicit mapping key (`? <sensitive-key>` followed by matching `:`) in either
 * block or flow context, handling optional YAML node properties (`&anchor`, `!tag`, `!<...>`),
 * comments/blank lines, unquoted/single-quoted/double-quoted/block-scalar keys, and CRLF/LF.
 */
function parseYamlExplicitSecretKeyAndColon(
  input: string,
  qPos: number,
  qCol: number,
  isFlowContext: boolean,
  findVerbatimTagEnd: (pos: number) => number,
  getLineEndFrom: (pos: number) => number,
): ExplicitYamlKeyMatch | null {
  if (qPos >= input.length || input.charCodeAt(qPos) !== 63) {
    return null;
  }
  let pos = qPos + 1;
  if (pos >= input.length) {
    return null;
  }
  const afterQCode = input.charCodeAt(pos);
  if (!isHorizontalSpaceCode(afterQCode) && !isEolCode(afterQCode)) {
    return null;
  }

  const headerSpans: ExplicitHeaderSpan[] = [];

  const skipToNextKeyNode = (eolPos: number): number => {
    let p = advancePastEol(input, eolPos);
    while (p < input.length) {
      const lineEnd = getLineEndFrom(p);
      const indent = leadingIndentLengthAt(input, p);
      const contentStart = p + indent;
      if (contentStart >= lineEnd) {
        p = advancePastEol(input, lineEnd);
        continue;
      }
      if (input.charCodeAt(contentStart) === 35) {
        headerSpans.push({ kind: "comment", start: contentStart, end: lineEnd });
        p = advancePastEol(input, lineEnd);
        continue;
      }
      if (indent === 0 && isYamlDocumentMarkerAt(input, contentStart)) {
        return -1;
      }
      if (isFlowContext) {
        const c = input.charCodeAt(contentStart);
        if (isYamlFlowPlainStopCode(c) || c === 58) {
          return -1;
        }
        return contentStart;
      }
      if (indent > qCol) {
        return contentStart;
      }
      return -1;
    }
    return -1;
  };

  while (pos < input.length && isHorizontalSpaceCode(input.charCodeAt(pos))) {
    pos += 1;
  }
  if (pos >= input.length) {
    return null;
  }
  if (isEolCode(input.charCodeAt(pos))) {
    pos = skipToNextKeyNode(pos);
    if (pos === -1) {
      return null;
    }
  } else if (pos > qPos + 1 && input.charCodeAt(pos) === 35) {
    const commentEnd = getLineEndFrom(pos);
    if (commentEnd >= input.length) {
      return null;
    }
    headerSpans.push({ kind: "comment", start: pos, end: commentEnd });
    pos = skipToNextKeyNode(commentEnd);
    if (pos === -1) {
      return null;
    }
  }

  // Allow up to 2 optional YAML node properties (`&anchor`, `!tag`, `!<...>`) before the key node.
  for (let p = 0; p < 2 && pos < input.length; p += 1) {
    let isVerbatim = false;
    let propEnd = findVerbatimTagEnd(pos);
    if (propEnd !== -1) {
      isVerbatim = true;
    } else {
      propEnd = findNonVerbatimPropertyEndIn(input, pos, isFlowContext);
      if (propEnd === -1) {
        break;
      }
    }

    if (isVerbatim) {
      headerSpans.push({ kind: "prop", start: pos + 2, end: propEnd - 1 });
    } else if (propEnd > pos + 1) {
      headerSpans.push({ kind: "prop", start: pos + 1, end: propEnd });
    }

    let wsEnd = propEnd;
    while (wsEnd < input.length && isHorizontalSpaceCode(input.charCodeAt(wsEnd))) {
      wsEnd += 1;
    }
    if (wsEnd >= input.length) {
      return null;
    }
    const nextCode = input.charCodeAt(wsEnd);
    if (isEolCode(nextCode)) {
      pos = skipToNextKeyNode(wsEnd);
      if (pos === -1) {
        return null;
      }
      continue;
    }
    if (wsEnd > propEnd && nextCode === 35) {
      const commentEnd = getLineEndFrom(wsEnd);
      if (commentEnd >= input.length) {
        return null;
      }
      headerSpans.push({ kind: "comment", start: wsEnd, end: commentEnd });
      pos = skipToNextKeyNode(commentEnd);
      if (pos === -1) {
        return null;
      }
      continue;
    }
    if (wsEnd > propEnd || isVerbatim) {
      pos = wsEnd;
      continue;
    }
    return null;
  }

  if (pos >= input.length) {
    return null;
  }

  const keyStartCode = input.charCodeAt(pos);
  let keyWasQuoted = false;
  let afterKeyPos = -1;
  let colonProbePos = -1;

  if (keyStartCode === 34) {
    // Double-quoted key (supports YAML `\` + EOL line folding and `\xHH` / `\uHHHH` / `\UHHHHHHHH` escapes).
    const decodedKey = decodeYamlDoubleQuotedSecretKey(input, pos, { allowLineFold: true });
    if (!decodedKey) {
      return null;
    }
    afterKeyPos = decodedKey.afterQuotePos;
    keyWasQuoted = true;
  } else if (keyStartCode === 39) {
    // Single-quoted key.
    let i = pos + 1;
    let closed = false;
    while (i < input.length) {
      const c = input.charCodeAt(i);
      if (c === 39) {
        if (i + 1 < input.length && input.charCodeAt(i + 1) === 39) {
          return null;
        }
        closed = true;
        afterKeyPos = i + 1;
        break;
      }
      if (!isSecretFieldKeyCharCode(c) || i - (pos + 1) >= 256) {
        return null;
      }
      i += 1;
    }
    if (!closed || !isSecretFieldKeyName(input.slice(pos + 1, afterKeyPos - 1))) {
      return null;
    }
    keyWasQuoted = true;
  } else if (!isFlowContext && (keyStartCode === 124 || keyStartCode === 62)) {
    // Block-scalar explicit key (e.g. `? |-\n  password\n: dummy marker`).
    const headerEnd = getLineEndFrom(pos);
    const headerSlice = input.slice(pos, headerEnd);
    if (!YAML_BLOCK_SCALAR_INDICATOR_ONLY_RE.test(headerSlice)) {
      return null;
    }
    const relHashIdx = headerSlice.indexOf("#");
    if (relHashIdx !== -1) {
      headerSpans.push({ kind: "comment", start: pos + relHashIdx, end: headerEnd });
    }
    if (headerEnd >= input.length) {
      return null;
    }
    let linePos = advancePastEol(input, headerEnd);
    let bodyKey = "";
    let nonBlankBodyLines = 0;
    while (linePos < input.length) {
      const lineEnd = getLineEndFrom(linePos);
      const indent = leadingIndentLengthAt(input, linePos);
      const contentStart = linePos + indent;
      if (contentStart >= lineEnd) {
        linePos = advancePastEol(input, lineEnd);
        continue;
      }
      if (indent === 0 && isYamlDocumentMarkerAt(input, contentStart)) {
        return null;
      }
      if (indent <= qCol) {
        colonProbePos = linePos;
        break;
      }
      nonBlankBodyLines += 1;
      if (nonBlankBodyLines > 1) {
        return null;
      }
      const trimmed = input.slice(contentStart, lineEnd).trim();
      if (!isSecretFieldKeyName(trimmed)) {
        return null;
      }
      bodyKey = trimmed;
      linePos = advancePastEol(input, lineEnd);
    }
    if (!bodyKey || colonProbePos === -1) {
      return null;
    }
  } else {
    // Unquoted secret key.
    let kEnd = pos;
    while (kEnd < input.length && isSecretFieldKeyCharCode(input.charCodeAt(kEnd))) {
      kEnd += 1;
    }
    if (kEnd === pos || !isSecretFieldKeyName(input.slice(pos, kEnd))) {
      return null;
    }
    afterKeyPos = kEnd;
  }

  if (colonProbePos === -1) {
    let p = afterKeyPos;
    while (p < input.length && isHorizontalSpaceCode(input.charCodeAt(p))) {
      p += 1;
    }
    if (p >= input.length) {
      return null;
    }

    // Same-line `:` inside a flow collection (`{? password : dummy}`, `{? "password":dummy}`).
    if (isFlowContext && input.charCodeAt(p) === 58) {
      const afterColonIdx = p + 1;
      if (
        afterColonIdx < input.length &&
        !keyWasQuoted &&
        !isYamlFlowIndicatorOrBoundaryAt(input, afterColonIdx)
      ) {
        return null;
      }
      let afterSep = afterColonIdx;
      while (afterSep < input.length && isHorizontalSpaceCode(input.charCodeAt(afterSep))) {
        afterSep += 1;
      }
      return {
        colonPos: p,
        colonLineStart: -1,
        afterSep,
        colonIndent: qCol,
        hasSpaceAfterSep: afterSep > afterColonIdx,
        isFlow: true,
        headerSpans,
      };
    }

    // Otherwise, key line must end cleanly (optional `# comment` preceded by space, then EOL).
    if (input.charCodeAt(p) === 35) {
      if (p === afterKeyPos) {
        return null;
      }
      const commentEnd = getLineEndFrom(p);
      headerSpans.push({ kind: "comment", start: p, end: commentEnd });
      p = commentEnd;
    }
    if (p >= input.length || !isEolCode(input.charCodeAt(p))) {
      return null;
    }
    colonProbePos = advancePastEol(input, p);
  }

  // Locate the matching `:` value line, skipping blank lines and comment-only lines.
  let linePos = colonProbePos;
  while (linePos < input.length) {
    const lineEnd = getLineEndFrom(linePos);
    const indent = leadingIndentLengthAt(input, linePos);
    const contentStart = linePos + indent;
    if (contentStart >= lineEnd) {
      linePos = advancePastEol(input, lineEnd);
      continue;
    }
    if (input.charCodeAt(contentStart) === 35) {
      headerSpans.push({ kind: "comment", start: contentStart, end: lineEnd });
      linePos = advancePastEol(input, lineEnd);
      continue;
    }
    if (indent === 0 && isYamlDocumentMarkerAt(input, contentStart)) {
      return null;
    }
    if (input.charCodeAt(contentStart) !== 58) {
      return null;
    }
    if (!isFlowContext && indent < qCol) {
      return null;
    }
    const afterColonIdx = contentStart + 1;
    if (afterColonIdx < input.length) {
      const afterColonCode = input.charCodeAt(afterColonIdx);
      const validAfterColon = isFlowContext
        ? keyWasQuoted || isYamlFlowIndicatorOrBoundaryAt(input, afterColonIdx)
        : isHorizontalSpaceCode(afterColonCode) || isEolCode(afterColonCode);
      if (!validAfterColon) {
        return null;
      }
    }
    let afterSep = afterColonIdx;
    while (afterSep < input.length && isHorizontalSpaceCode(input.charCodeAt(afterSep))) {
      afterSep += 1;
    }
    return {
      colonPos: contentStart,
      colonLineStart: linePos,
      afterSep,
      colonIndent: indent,
      hasSpaceAfterSep: afterSep > afterColonIdx,
      isFlow: isFlowContext,
      headerSpans,
    };
  }

  return null;
}

interface TextLine {
  content: string;
  eol: string;
}

function splitLinesPreservingEol(input: string): TextLine[] {
  const lines: TextLine[] = [];
  let start = 0;
  let i = 0;
  while (i < input.length) {
    const ch = input[i];
    if (ch === "\r") {
      const eol = input[i + 1] === "\n" ? "\r\n" : "\r";
      lines.push({ content: input.slice(start, i), eol });
      i += eol.length;
      start = i;
    } else if (ch === "\n") {
      lines.push({ content: input.slice(start, i), eol: "\n" });
      i += 1;
      start = i;
    } else {
      i += 1;
    }
  }
  if (start < input.length) {
    lines.push({ content: input.slice(start), eol: "" });
  }
  return lines;
}

function leadingIndentLength(line: string): number {
  let i = 0;
  while (i < line.length && (line[i] === " " || line[i] === "\t")) {
    i += 1;
  }
  return i;
}

function leadingIndentLengthAt(input: string, lineStart: number): number {
  let i = lineStart;
  while (i < input.length) {
    const code = input.charCodeAt(i);
    if (code !== 32 && code !== 9) {
      break;
    }
    i += 1;
  }
  return i - lineStart;
}

function isEolCode(code: number): boolean {
  return code === 10 || code === 13;
}

function findLineEnd(input: string, start: number): number {
  let i = start;
  while (i < input.length && !isEolCode(input.charCodeAt(i))) {
    i += 1;
  }
  return i;
}

function advancePastEol(input: string, lineEnd: number): number {
  if (lineEnd >= input.length) {
    return lineEnd;
  }
  if (input.charCodeAt(lineEnd) === 13 && input.charCodeAt(lineEnd + 1) === 10) {
    return lineEnd + 2;
  }
  return lineEnd + 1;
}

function isHorizontalSpaceCode(code: number): boolean {
  return code === 32 || code === 9;
}

function isVerbatimTagWhitespaceCode(input: string, pos: number): boolean {
  const code = input.charCodeAt(pos);
  if (code <= 0x20 || code === 0x7f) {
    return true;
  }
  if (code >= 0x80) {
    return /\s/.test(input[pos]!);
  }
  return false;
}

function isYamlTagParamStopCode(code: number): boolean {
  // Stop credential query/param values inside YAML tags/properties cleanly at `&`, `;`, `#`, `>`, or whitespace/control.
  return code === 38 || code === 59 || code === 35 || code === 62 || isControlOrWhitespace(code);
}

function scrubYamlTagParamBody(tagBody: string): { text: string; count: number } {
  if (!tagBody.includes("=")) {
    return { text: tagBody, count: 0 };
  }

  VERBATIM_TAG_EQ_SECRET_RE.lastIndex = 0;
  let out = "";
  let copyFrom = 0;
  let count = 0;

  let match: RegExpExecArray | null;
  while ((match = VERBATIM_TAG_EQ_SECRET_RE.exec(tagBody)) !== null) {
    const valueStart = match.index + match[0].length;
    let valueEnd = valueStart;
    while (valueEnd < tagBody.length && !isYamlTagParamStopCode(tagBody.charCodeAt(valueEnd))) {
      valueEnd += 1;
    }

    const rawValue = tagBody.slice(valueStart, valueEnd);
    if (!rawValue || ALREADY_REDACTED_EXACT_RE.test(rawValue)) {
      VERBATIM_TAG_EQ_SECRET_RE.lastIndex = valueEnd;
      continue;
    }

    out += tagBody.slice(copyFrom, valueStart);
    out += "[REDACTED:SECRET]";
    copyFrom = valueEnd;
    count += 1;
    VERBATIM_TAG_EQ_SECRET_RE.lastIndex = valueEnd;
  }

  if (count === 0) {
    return { text: tagBody, count: 0 };
  }

  out += tagBody.slice(copyFrom);
  return { text: out, count };
}

function isBareKvStopChar(ch: string): boolean {
  const code = ch.charCodeAt(0);
  if (code <= 0x20 || code === 0x7f) {
    return true;
  }
  return (
    ch === "'" ||
    ch === '"' ||
    ch === "`" ||
    ch === "," ||
    ch === ";" ||
    ch === "}" ||
    ch === "{"
  );
}

function isYamlUnquotedKeyChar(code: number): boolean {
  return (
    (code >= 65 && code <= 90) ||
    (code >= 97 && code <= 122) ||
    (code >= 48 && code <= 57) ||
    code === 95 ||
    code === 45 ||
    code === 46
  );
}

/**
 * Checks whether the line content starting at `contentStart` looks like a nested YAML mapping
 * entry (`key: value`, `key:`, `"key": value`, `'key': value`) so an indented block mapping
 * under a secret key (e.g. `password:\n\n  later_key: ok` or `password:\n  api_key: secret`)
 * is not swallowed as a single scalar value.
 */
function isYamlNestedMappingEntryAt(input: string, contentStart: number): boolean {
  if (contentStart >= input.length) {
    return false;
  }
  const firstCode = input.charCodeAt(contentStart);
  let i = contentStart;
  if (firstCode === 34 || firstCode === 39) {
    const quoteCode = firstCode;
    i += 1;
    while (i < input.length) {
      const c = input.charCodeAt(i);
      if (isEolCode(c)) {
        return false;
      }
      if (c === quoteCode) {
        if (quoteCode === 39 && input.charCodeAt(i + 1) === 39) {
          i += 2;
          continue;
        }
        i += 1;
        break;
      }
      if (c === 92 && quoteCode === 34) {
        i += i + 1 < input.length && !isEolCode(input.charCodeAt(i + 1)) ? 2 : 1;
        continue;
      }
      i += 1;
    }
    if (i <= contentStart + 1 || input.charCodeAt(i - 1) !== quoteCode) {
      return false;
    }
  } else {
    while (i < input.length) {
      if (!isYamlUnquotedKeyChar(input.charCodeAt(i))) {
        break;
      }
      i += 1;
    }
    if (i === contentStart) {
      return false;
    }
  }

  while (i < input.length && isHorizontalSpaceCode(input.charCodeAt(i))) {
    i += 1;
  }
  if (i >= input.length || input.charCodeAt(i) !== 58) {
    return false;
  }
  const afterColon = i + 1;
  if (afterColon >= input.length) {
    return true;
  }
  const nextCode = input.charCodeAt(afterColon);
  return isHorizontalSpaceCode(nextCode) || isEolCode(nextCode);
}

function isYamlFlowPlainStopCode(code: number): boolean {
  // Flow indicators: `,` (44), `[` (91), `]` (93), `{` (123), `}` (125)
  return code === 44 || code === 91 || code === 93 || code === 123 || code === 125;
}

function isYamlFlowIndicatorOrBoundaryAt(input: string, pos: number): boolean {
  if (pos >= input.length) {
    return true;
  }
  const nextCode = input.charCodeAt(pos);
  return (
    isHorizontalSpaceCode(nextCode) || isEolCode(nextCode) || isYamlFlowPlainStopCode(nextCode)
  );
}

/**
 * Scans a single line of a YAML plain scalar starting at `start` without slicing the remaining
 * line. Stops at EOL, a YAML inline comment (`[ \t]#`), (in flow context) flow indicators and
 * mapping separators, or (in block context) an inline `key:` mapping separator following an
 * earlier value token, while preserving `[REDACTED:...]` placeholders atomically in O(n) time.
 */
function scanYamlPlainScalarLine(
  input: string,
  start: number,
  isFlowContext: boolean,
): { contentEnd: number; lineEnd: number; stoppedEarly: boolean } {
  let i = start;
  let lastNonWs = start;
  let stoppedEarly = false;

  // Single-pass O(1)-per-char inline `key:` detector for block-context plain scalars so
  // inline multi-KV lines (e.g. `password: v0 password: v1` or `password: v0, other: safe`)
  // stop cleanly before the sibling key without lookahead or quadratic rescanning.
  let inToken = false;
  let tokenStart = start;
  let tokenPrevContentEnd = start;
  let tokenValidKey = false;
  let tokenQuote = 0; // 0 = unquoted, 34 = `"`, 39 = `'`, -1 = closed quoted key
  let tokenEscape = false;
  let lastCompletedTokenStart = start;
  let lastCompletedTokenPrevContentEnd = start;
  let lastCompletedTokenValidKey = false;

  while (i < input.length) {
    const code = input.charCodeAt(i);
    if (isEolCode(code)) {
      break;
    }

    if (code === 91 && input.startsWith(ALREADY_REDACTED_PREFIX, i)) {
      let j = i + ALREADY_REDACTED_PREFIX.length;
      while (j < input.length) {
        const c = input.charCodeAt(j);
        if ((c >= 65 && c <= 90) || (c >= 48 && c <= 57) || c === 95) {
          j += 1;
        } else {
          break;
        }
      }
      if (j > i + ALREADY_REDACTED_PREFIX.length && input.charCodeAt(j) === 93) {
        i = j + 1;
        lastNonWs = i;
        inToken = false;
        lastCompletedTokenValidKey = false;
        continue;
      }
    }

    // YAML inline comment: `#` preceded by horizontal whitespace.
    if (code === 35 && i > start && isHorizontalSpaceCode(input.charCodeAt(i - 1))) {
      stoppedEarly = true;
      break;
    }

    if (isFlowContext && isYamlFlowPlainStopCode(code)) {
      stoppedEarly = true;
      break;
    }

    if (isFlowContext && code === 58) {
      const nextCode = i + 1 < input.length ? input.charCodeAt(i + 1) : -1;
      if (
        nextCode === -1 ||
        isHorizontalSpaceCode(nextCode) ||
        isEolCode(nextCode) ||
        isYamlFlowPlainStopCode(nextCode)
      ) {
        stoppedEarly = true;
        break;
      }
    }

    if (!isFlowContext) {
      const inOpenQuote = inToken && (tokenQuote === 34 || tokenQuote === 39);
      if (isHorizontalSpaceCode(code)) {
        if (inToken && !inOpenQuote) {
          lastCompletedTokenStart = tokenStart;
          lastCompletedTokenPrevContentEnd = tokenPrevContentEnd;
          lastCompletedTokenValidKey = tokenValidKey;
          inToken = false;
        }
        i += 1;
        continue;
      }

      if (!inOpenQuote && code === 58) {
        const nextCode = i + 1 < input.length ? input.charCodeAt(i + 1) : -1;
        if (nextCode === -1 || isHorizontalSpaceCode(nextCode) || isEolCode(nextCode)) {
          const matchedActiveKey =
            inToken && tokenStart > start && tokenValidKey && (tokenQuote === 0 || tokenQuote === -1);
          const matchedSpacedKey =
            !inToken && lastCompletedTokenStart > start && lastCompletedTokenValidKey;
          if (matchedActiveKey || matchedSpacedKey) {
            let cutEnd = matchedActiveKey ? tokenPrevContentEnd : lastCompletedTokenPrevContentEnd;
            while (cutEnd > start && isHorizontalSpaceCode(input.charCodeAt(cutEnd - 1))) {
              cutEnd -= 1;
            }
            if (cutEnd > start) {
              const sepCode = input.charCodeAt(cutEnd - 1);
              if (sepCode === 44 || sepCode === 59) {
                cutEnd -= 1;
                while (cutEnd > start && isHorizontalSpaceCode(input.charCodeAt(cutEnd - 1))) {
                  cutEnd -= 1;
                }
              }
            }
            lastNonWs = cutEnd;
            stoppedEarly = true;
            break;
          }
        }
      }

      if (!inOpenQuote && (code === 44 || code === 59)) {
        inToken = false;
        lastCompletedTokenValidKey = false;
        lastNonWs = i + 1;
        i += 1;
        continue;
      }

      if (!inToken) {
        inToken = true;
        tokenStart = i;
        tokenPrevContentEnd = lastNonWs;
        lastCompletedTokenValidKey = false;
        if (code === 34 || code === 39) {
          tokenQuote = code;
          tokenValidKey = false;
          tokenEscape = false;
        } else {
          tokenQuote = 0;
          tokenValidKey = isYamlUnquotedKeyChar(code);
        }
      } else if (tokenQuote === 0) {
        if (!isYamlUnquotedKeyChar(code)) {
          tokenValidKey = false;
        }
      } else if (tokenQuote === 34) {
        if (tokenEscape) {
          tokenEscape = false;
        } else if (code === 92) {
          tokenEscape = true;
        } else if (code === 34) {
          tokenQuote = -1;
          tokenValidKey = i > tokenStart + 1;
        }
      } else if (tokenQuote === 39) {
        if (code === 39) {
          if (input.charCodeAt(i + 1) === 39) {
            lastNonWs = i + 2;
            i += 2;
            continue;
          }
          tokenQuote = -1;
          tokenValidKey = i > tokenStart + 1;
        }
      } else if (tokenQuote === -1) {
        tokenQuote = 0;
        tokenValidKey = false;
      }

      lastNonWs = i + 1;
      i += 1;
      continue;
    }

    if (!isHorizontalSpaceCode(code)) {
      lastNonWs = i + 1;
    }
    i += 1;
  }

  return { contentEnd: lastNonWs, lineEnd: i, stoppedEarly };
}

function isYamlDocumentMarkerAt(input: string, pos: number): boolean {
  if (pos + 3 > input.length) {
    return false;
  }
  const c0 = input.charCodeAt(pos);
  if (
    (c0 === 45 && input.charCodeAt(pos + 1) === 45 && input.charCodeAt(pos + 2) === 45) ||
    (c0 === 46 && input.charCodeAt(pos + 1) === 46 && input.charCodeAt(pos + 2) === 46)
  ) {
    if (pos + 3 === input.length) {
      return true;
    }
    const next = input.charCodeAt(pos + 3);
    return isHorizontalSpaceCode(next) || isEolCode(next);
  }
  return false;
}

/**
 * Scans a full YAML plain scalar (multi-word and multiline continuations up to any comment,
 * flow terminator, document marker, nested mapping entry, or block dedent) in strictly O(n)
 * total work.
 */
function scanYamlPlainScalarEnd(
  input: string,
  valueStart: number,
  baseIndent: number,
  isFlowContext: boolean,
): number {
  const firstLine = scanYamlPlainScalarLine(input, valueStart, isFlowContext);
  let scalarEnd = firstLine.contentEnd;
  if (firstLine.stoppedEarly || firstLine.lineEnd >= input.length) {
    return scalarEnd;
  }

  let pos = advancePastEol(input, firstLine.lineEnd);
  while (pos < input.length) {
    let probe = pos;
    let contContentStart = -1;
    while (probe < input.length) {
      const probeIndent = leadingIndentLengthAt(input, probe);
      const probeContent = probe + probeIndent;
      if (probeContent >= input.length) {
        break;
      }
      const c = input.charCodeAt(probeContent);
      if (isEolCode(c)) {
        probe = advancePastEol(input, probeContent);
        continue;
      }
      if (c === 35) {
        // Comment-only line terminates a YAML plain scalar.
        break;
      }
      if (probeIndent === 0 && isYamlDocumentMarkerAt(input, probeContent)) {
        // YAML document marker (`---` or `...` at column 0) terminates a plain scalar.
        break;
      }
      if (isFlowContext) {
        if (!isYamlFlowPlainStopCode(c) && !isYamlNestedMappingEntryAt(input, probeContent)) {
          contContentStart = probeContent;
        }
      } else if (probeIndent > baseIndent && !isYamlNestedMappingEntryAt(input, probeContent)) {
        contContentStart = probeContent;
      }
      break;
    }

    if (contContentStart === -1) {
      break;
    }

    const contLine = scanYamlPlainScalarLine(input, contContentStart, isFlowContext);
    if (contLine.contentEnd === contContentStart) {
      break;
    }
    scalarEnd = contLine.contentEnd;
    if (contLine.stoppedEarly || contLine.lineEnd >= input.length) {
      break;
    }
    pos = advancePastEol(input, contLine.lineEnd);
  }

  return scalarEnd;
}

function scrubYamlBlockScalars(input: string): { text: string; count: number } {
  if (
    (!input.includes("\n") && !input.includes("\r")) ||
    !input.includes(":") ||
    (!input.includes("|") && !input.includes(">"))
  ) {
    return { text: input, count: 0 };
  }

  const lines = splitLinesPreservingEol(input);
  const hasExplicitKeyCandidate = input.includes("?");
  let lineStarts: number[] | undefined;
  let findVerbatimTagEndInBlock: ((pos: number) => number) | undefined;
  let cachedBlockLineEndStart = -1;
  let cachedBlockLineEnd = -1;
  const getBlockLineEndFrom = (pos: number): number => {
    if (pos >= cachedBlockLineEndStart && pos <= cachedBlockLineEnd) {
      return cachedBlockLineEnd;
    }
    const end = findLineEnd(input, pos);
    cachedBlockLineEndStart = pos;
    cachedBlockLineEnd = end;
    return end;
  };
  if (hasExplicitKeyCandidate) {
    lineStarts = new Array<number>(lines.length);
    let offset = 0;
    for (let idx = 0; idx < lines.length; idx += 1) {
      lineStarts[idx] = offset;
      offset += lines[idx]!.content.length + lines[idx]!.eol.length;
    }
    findVerbatimTagEndInBlock = createVerbatimTagFinder(input);
  }
  const out: string[] = [];
  let count = 0;
  let i = 0;

  while (i < lines.length) {
    const line = lines[i]!;
    let keyIndent = -1;
    let headerEndIdx = i;

    const headerMatch = YAML_BLOCK_SCALAR_HEADER_RE.exec(line.content);
    if (headerMatch) {
      keyIndent = headerMatch[1]!.length;
    } else {
      const escHeaderMatch =
        line.content.includes('"') && line.content.includes("\\")
          ? YAML_ESCAPED_QUOTED_BLOCK_HEADER_RE.exec(line.content)
          : null;
      if (
        escHeaderMatch &&
        decodeYamlDoubleQuotedSecretKey(escHeaderMatch[2]!, 0, { allowLineFold: false })
      ) {
        keyIndent = escHeaderMatch[1]!.length;
      } else {
        const keyOnlyMatch = YAML_BLOCK_SCALAR_KEY_ONLY_RE.exec(line.content);
        const escKeyOnlyMatch =
          !keyOnlyMatch && line.content.includes('"') && line.content.includes("\\")
            ? YAML_ESCAPED_QUOTED_BLOCK_KEY_ONLY_RE.exec(line.content)
            : null;
        const resolvedKeyOnlyIndent = keyOnlyMatch
          ? keyOnlyMatch[1]!.length
          : escKeyOnlyMatch &&
              decodeYamlDoubleQuotedSecretKey(escKeyOnlyMatch[2]!, 0, { allowLineFold: false })
            ? escKeyOnlyMatch[1]!.length
            : -1;
        if (resolvedKeyOnlyIndent !== -1) {
          const candidateKeyIndent = resolvedKeyOnlyIndent;
          let probe = i + 1;
          while (probe < lines.length) {
            const probeContent = lines[probe]!.content;
            const trimmed = probeContent.trim();
            if (trimmed.length === 0 || trimmed.startsWith("#")) {
              probe += 1;
              continue;
            }
            const probeIndent = leadingIndentLength(probeContent);
            if (probeIndent <= candidateKeyIndent) {
              break;
            }
            if (YAML_NEXT_LINE_BLOCK_SCALAR_RE.test(probeContent)) {
              keyIndent = candidateKeyIndent;
              headerEndIdx = probe;
              break;
            }
            if (YAML_NEXT_LINE_PROPERTY_ONLY_RE.test(probeContent)) {
              probe += 1;
              continue;
            }
            break;
          }
        } else if (hasExplicitKeyCandidate) {
        const explicitPrefix = YAML_EXPLICIT_PREFIX_RE.exec(line.content);
        if (explicitPrefix) {
          const qCol = explicitPrefix[1]!.length;
          const explicit = parseYamlExplicitSecretKeyAndColon(
            input,
            lineStarts![i]! + qCol,
            qCol,
            false,
            findVerbatimTagEndInBlock!,
            getBlockLineEndFrom,
          );
          if (explicit && explicit.colonLineStart !== -1) {
            let colonLineIdx = i + 1;
            while (
              colonLineIdx < lines.length &&
              lineStarts![colonLineIdx]! < explicit.colonLineStart
            ) {
              colonLineIdx += 1;
            }
            if (
              colonLineIdx < lines.length &&
              lineStarts![colonLineIdx] === explicit.colonLineStart
            ) {
              const afterColon = lines[colonLineIdx]!.content.slice(explicit.colonIndent + 1);
              if (YAML_EXPLICIT_COLON_BLOCK_HEADER_RE.test(afterColon)) {
                keyIndent = explicit.colonIndent;
                headerEndIdx = colonLineIdx;
              } else if (YAML_EXPLICIT_COLON_KEY_ONLY_RE.test(afterColon)) {
                let probe = colonLineIdx + 1;
                while (probe < lines.length) {
                  const probeContent = lines[probe]!.content;
                  const trimmed = probeContent.trim();
                  if (trimmed.length === 0 || trimmed.startsWith("#")) {
                    probe += 1;
                    continue;
                  }
                  const probeIndent = leadingIndentLength(probeContent);
                  if (probeIndent <= explicit.colonIndent) {
                    break;
                  }
                  if (YAML_NEXT_LINE_BLOCK_SCALAR_RE.test(probeContent)) {
                    keyIndent = explicit.colonIndent;
                    headerEndIdx = probe;
                    break;
                  }
                  if (YAML_NEXT_LINE_PROPERTY_ONLY_RE.test(probeContent)) {
                    probe += 1;
                    continue;
                  }
                  break;
                }
              }
            }
          }
        }
      }
      }
    }

    if (keyIndent === -1) {
      out.push(line.content + line.eol);
      i += 1;
      continue;
    }

    for (let h = i; h <= headerEndIdx; h += 1) {
      out.push(lines[h]!.content + lines[h]!.eol);
    }

    let j = headerEndIdx + 1;
    let firstBodyIndent = "";
    let lastNonBlankBodyLine = -1;

    while (j < lines.length) {
      const candidate = lines[j]!.content;
      if (candidate.trim().length === 0) {
        j += 1;
        continue;
      }
      const indentLen = leadingIndentLength(candidate);
      if (indentLen <= keyIndent) {
        break;
      }
      if (!firstBodyIndent) {
        firstBodyIndent = candidate.slice(0, indentLen);
      }
      lastNonBlankBodyLine = j;
      j += 1;
    }

    if (lastNonBlankBodyLine === -1) {
      i = headerEndIdx + 1;
      continue;
    }

    const bodyRaw = lines
      .slice(headerEndIdx + 1, lastNonBlankBodyLine + 1)
      .map((l) => l.content)
      .join("\n")
      .trim();

    if (ALREADY_REDACTED_EXACT_RE.test(bodyRaw)) {
      for (let k = headerEndIdx + 1; k <= lastNonBlankBodyLine; k += 1) {
        out.push(lines[k]!.content + lines[k]!.eol);
      }
    } else {
      count += 1;
      out.push(`${firstBodyIndent}[REDACTED:SECRET]${lines[lastNonBlankBodyLine]!.eol}`);
    }

    i = lastNonBlankBodyLine + 1;
  }

  return { text: out.join(""), count };
}

function isQuotedKeyStartAt(input: string, index: number, quoteChar: "'" | '"'): boolean {
  const re = quoteChar === '"' ? JSON_KEY_AT_RE : SINGLE_QUOTED_KEY_AT_RE;
  re.lastIndex = index;
  return re.test(input);
}

function isTrailingLogFieldAt(input: string, index: number): boolean {
  TRAILING_LOG_FIELD_AT_RE.lastIndex = index;
  return TRAILING_LOG_FIELD_AT_RE.test(input);
}

function isValidMultilineQuoteClose(
  input: string,
  closeIdx: number,
  lineStart: number,
  quoteChar: "'" | '"',
  lineEnd: number = input.length,
  checkKvOpenPrefix = true,
  trailingMode: "strict" | "log_field" | "any_whitespace" = "log_field",
): boolean {
  if (isQuotedKeyStartAt(input, closeIdx, quoteChar)) {
    return false;
  }
  let j = closeIdx + 1;
  while (j < lineEnd && isHorizontalSpaceCode(input.charCodeAt(j))) {
    j += 1;
  }
  const atLineEnd = j === lineEnd || isEolCode(input.charCodeAt(j));
  const hasHorizontalSpace = j > closeIdx + 1;
  const hasTrailingComment = !atLineEnd && hasHorizontalSpace && input.charCodeAt(j) === 35;
  if (checkKvOpenPrefix) {
    const beforeQuoteOnLine = input.slice(lineStart, closeIdx);
    if (LINE_KV_SECRET_OPEN_QUOTE_RE.test(beforeQuoteOnLine)) {
      return false;
    }
    if (!atLineEnd && LINE_ANY_KV_OPEN_QUOTE_RE.test(beforeQuoteOnLine)) {
      return false;
    }
  }
  if (!atLineEnd && !hasTrailingComment) {
    const ch = input[j]!;
    if (ch !== "," && ch !== "}" && ch !== "]" && ch !== ";") {
      if (!hasHorizontalSpace) {
        return false;
      }
      if (trailingMode === "strict") {
        return false;
      }
      if (trailingMode === "log_field" && !isTrailingLogFieldAt(input, j)) {
        return false;
      }
    }
  }
  return true;
}

function findFirstUnescapedQuoteOnLine(
  input: string,
  start: number,
  lineEnd: number,
  quoteChar: "'" | '"',
): number {
  let i = start;
  while (i < lineEnd) {
    const ch = input[i]!;
    if (ch === quoteChar) {
      if (quoteChar === "'" && i + 1 < lineEnd && input[i + 1] === "'") {
        i += 2;
        continue;
      }
      return i;
    }
    if (ch === "\\") {
      if (quoteChar === '"') {
        i += i + 1 < lineEnd ? 2 : 1;
        continue;
      }
      const next = i + 1 < lineEnd ? input[i + 1] : undefined;
      if (next === "\\") {
        i += 2;
        continue;
      }
      if (next === "'") {
        if (i + 2 < lineEnd && input[i + 2] === "'") {
          i += 1;
          continue;
        }
        i += 2;
        continue;
      }
    }
    i += 1;
  }
  return -1;
}

/**
 * Finds the next non-blank indented continuation line for a YAML multiline quoted scalar.
 * Returns the position of the first non-whitespace char on that line if its indentation exceeds
 * `keyIndent` (or if it is a closed zero-indent continuation inside a top-level flow mapping)
 * and any unescaped quote on that line is a valid closing quote rather than a new JSON/YAML key
 * or KV secret opener; returns -1 if the scalar cannot validly continue past `eolPos`.
 */
function findYamlQuotedContinuation(
  input: string,
  eolPos: number,
  keyIndent: number,
  quoteChar: "'" | '"',
  allowZeroIndentClosedQuote: boolean,
): number {
  let pos = advancePastEol(input, eolPos);
  while (pos < input.length) {
    const lineEnd = findLineEnd(input, pos);
    const indentLen = leadingIndentLengthAt(input, pos);
    const contentStart = pos + indentLen;
    if (contentStart >= lineEnd) {
      // Blank line inside a YAML multiline quoted scalar is allowed if a validly indented line follows.
      pos = advancePastEol(input, lineEnd);
      continue;
    }
    if (indentLen > keyIndent) {
      const closeIdx = findFirstUnescapedQuoteOnLine(input, contentStart, lineEnd, quoteChar);
      if (
        closeIdx !== -1 &&
        !isValidMultilineQuoteClose(
          input,
          closeIdx,
          pos,
          quoteChar,
          lineEnd,
          true,
          "any_whitespace",
        )
      ) {
        return -1;
      }
      return contentStart;
    }
    if (
      allowZeroIndentClosedQuote &&
      keyIndent === 0 &&
      indentLen === 0 &&
      !isYamlNestedMappingEntryAt(input, contentStart)
    ) {
      const closeIdx = findFirstUnescapedQuoteOnLine(input, contentStart, lineEnd, quoteChar);
      if (
        closeIdx !== -1 &&
        isValidMultilineQuoteClose(input, closeIdx, pos, quoteChar, lineEnd, true, "log_field")
      ) {
        return contentStart;
      }
    }
    return -1;
  }
  return -1;
}

function isYamlSequenceIndicatorAt(input: string, pos: number): boolean {
  if (pos >= input.length || input.charCodeAt(pos) !== 45) {
    return false;
  }
  const next = pos + 1;
  if (next >= input.length) {
    return true;
  }
  const nextCode = input.charCodeAt(next);
  return isHorizontalSpaceCode(nextCode) || isEolCode(nextCode);
}

/**
 * Scans a YAML block sequence (`- item ...`) used as the value of a secret mapping key
 * (either same-indent or indented) through the last item/continuation before the next
 * sibling mapping key, dedent, or document marker. Strictly O(n) total work.
 */
function scanYamlSecretBlockSequenceEnd(input: string, seqStart: number): number {
  let lineStart = seqStart;
  while (lineStart > 0 && isHorizontalSpaceCode(input.charCodeAt(lineStart - 1))) {
    lineStart -= 1;
  }
  const seqIndent = seqStart - lineStart;
  let seqEnd = seqStart;
  let linePos = lineStart;

  while (linePos < input.length) {
    const lineEnd = findLineEnd(input, linePos);
    const indent = leadingIndentLengthAt(input, linePos);
    const contentStart = linePos + indent;
    if (contentStart >= lineEnd) {
      linePos = advancePastEol(input, lineEnd);
      continue;
    }
    if (input.charCodeAt(contentStart) === 35) {
      linePos = advancePastEol(input, lineEnd);
      continue;
    }
    if (indent === 0 && isYamlDocumentMarkerAt(input, contentStart)) {
      break;
    }
    if (
      indent > seqIndent ||
      (indent === seqIndent && isYamlSequenceIndicatorAt(input, contentStart))
    ) {
      seqEnd = lineEnd;
      linePos = advancePastEol(input, lineEnd);
      continue;
    }
    break;
  }

  return seqEnd;
}

const EMPTY_FLOW_SEQ_RE = /^\[\s*\]$/;

/**
 * Scans a YAML flow sequence (`[...]`) used as the value of a secret mapping key, tracking
 * nested `[...]`/`{...}`, YAML single- and double-quoted scalars (with `''` and `\` escapes),
 * verbatim tags (`!<...>`), and `# ...` inline comments. Stops cleanly at the matching `]` (or
 * before an unmatched enclosing `}` or column-0 YAML document marker if unclosed) in strictly
 * O(n) total work. Fails closed to `input.length` if nesting depth exceeds 1,024 so deeply nested
 * flow sequences can never terminate early and expose trailing values under a secret key.
 */
function scanYamlFlowSequenceEnd(
  input: string,
  seqStart: number,
  findVerbatimTagEnd: (pos: number) => number,
  inOuterFlowCollection: boolean,
): { end: number; closed: boolean } {
  const stack: Array<91 | 123> = [91];
  let i = seqStart + 1;
  let quote: 0 | 34 | 39 = 0;
  let quoteEscape = false;
  let tokenState: "expect_node" | "in_property" | "after_verbatim_tag" | "in_plain" | "after_json_node" =
    "expect_node";
  let atColZero = false;
  let prevWasWs = false;
  let inComment = false;
  let lastContentEnd = seqStart + 1;

  while (i < input.length) {
    const code = input.charCodeAt(i);

    if (code === 10 || code === 13) {
      i = advancePastEol(input, i);
      atColZero = true;
      prevWasWs = true;
      inComment = false;
      if (quote === 34) {
        quoteEscape = false;
      } else if (
        quote === 0 &&
        (tokenState === "in_property" || tokenState === "after_verbatim_tag")
      ) {
        tokenState = "expect_node";
      }
      continue;
    }

    if (inComment) {
      i += 1;
      continue;
    }

    if (quote === 34) {
      atColZero = false;
      prevWasWs = false;
      if (quoteEscape) {
        quoteEscape = false;
      } else if (code === 92) {
        quoteEscape = true;
      } else if (code === 34) {
        quote = 0;
        tokenState = "after_json_node";
      }
      lastContentEnd = i + 1;
      i += 1;
      continue;
    }

    if (quote === 39) {
      atColZero = false;
      prevWasWs = false;
      if (code === 39) {
        if (input.charCodeAt(i + 1) === 39) {
          lastContentEnd = i + 2;
          i += 2;
          continue;
        }
        quote = 0;
        tokenState = "after_json_node";
      }
      lastContentEnd = i + 1;
      i += 1;
      continue;
    }

    if (isHorizontalSpaceCode(code)) {
      atColZero = false;
      prevWasWs = true;
      if (tokenState === "in_property" || tokenState === "after_verbatim_tag") {
        tokenState = "expect_node";
      }
      i += 1;
      continue;
    }

    if (atColZero && isYamlDocumentMarkerAt(input, i)) {
      return { end: lastContentEnd, closed: false };
    }

    if (code === 35 && prevWasWs) {
      inComment = true;
      atColZero = false;
      prevWasWs = false;
      i += 1;
      continue;
    }

    const canStartNode = tokenState === "expect_node" || tokenState === "after_verbatim_tag";

    if (canStartNode && code === 33) {
      const vEnd = findVerbatimTagEnd(i);
      if (vEnd !== -1) {
        i = vEnd;
        lastContentEnd = vEnd;
        tokenState = "after_verbatim_tag";
        atColZero = false;
        prevWasWs = false;
        continue;
      }
    }

    if (canStartNode && (code === 33 || code === 38)) {
      tokenState = "in_property";
      lastContentEnd = i + 1;
      atColZero = false;
      prevWasWs = false;
      i += 1;
      continue;
    }

    if (canStartNode && (code === 34 || code === 39)) {
      quote = code as 34 | 39;
      quoteEscape = false;
      lastContentEnd = i + 1;
      atColZero = false;
      prevWasWs = false;
      i += 1;
      continue;
    }

    if (code === 91 || code === 123) {
      if (stack.length >= 1024) {
        return { end: input.length, closed: false };
      }
      stack.push(code as 91 | 123);
      tokenState = "expect_node";
      lastContentEnd = i + 1;
      atColZero = false;
      prevWasWs = false;
      i += 1;
      continue;
    }

    if (code === 93 || code === 125) {
      const expectedOpen: 91 | 123 = code === 93 ? 91 : 123;
      if (stack[stack.length - 1] === expectedOpen) {
        stack.pop();
        if (stack.length === 0) {
          return { end: i + 1, closed: true };
        }
        tokenState = "after_json_node";
        lastContentEnd = i + 1;
        atColZero = false;
        prevWasWs = false;
        i += 1;
        continue;
      }
      if (code === 125 && inOuterFlowCollection && !stack.includes(123)) {
        return { end: lastContentEnd, closed: false };
      }
      const matchIdx = stack.lastIndexOf(expectedOpen);
      if (matchIdx !== -1) {
        stack.length = matchIdx;
        if (stack.length === 0) {
          return { end: i + 1, closed: true };
        }
        tokenState = "after_json_node";
      }
      lastContentEnd = i + 1;
      atColZero = false;
      prevWasWs = false;
      i += 1;
      continue;
    }

    if (code === 44) {
      tokenState = "expect_node";
      lastContentEnd = i + 1;
      atColZero = false;
      prevWasWs = false;
      i += 1;
      continue;
    }

    if (code === 58) {
      if (
        tokenState === "after_json_node" ||
        tokenState === "after_verbatim_tag" ||
        isYamlFlowIndicatorOrBoundaryAt(input, i + 1)
      ) {
        tokenState = "expect_node";
      } else if (tokenState === "expect_node") {
        tokenState = "in_plain";
      }
      lastContentEnd = i + 1;
      atColZero = false;
      prevWasWs = false;
      i += 1;
      continue;
    }

    if (code === 63) {
      if (canStartNode && isYamlFlowIndicatorOrBoundaryAt(input, i + 1)) {
        tokenState = "expect_node";
      } else if (canStartNode) {
        tokenState = "in_plain";
      }
      lastContentEnd = i + 1;
      atColZero = false;
      prevWasWs = false;
      i += 1;
      continue;
    }

    if (
      tokenState === "expect_node" ||
      tokenState === "after_json_node" ||
      tokenState === "after_verbatim_tag"
    ) {
      tokenState = "in_plain";
    }
    lastContentEnd = i + 1;
    atColZero = false;
    prevWasWs = false;
    i += 1;
  }

  return { end: lastContentEnd, closed: false };
}

/**
 * Finds the start of the next indented YAML node (property, block indicator, or scalar) after
 * an EOL, skipping arbitrary blank lines and comment-only lines (`# ...`).
 * Also accepts a same-indent YAML block sequence (`- ...`) in block mapping value position.
 * Because skipped blank/comment lines can never themselves be YAML mapping key headers, every
 * line in a document is visited at most O(1) times across all matches — strictly O(n) total.
 */
function findNextYamlIndentedNode(
  input: string,
  eolPos: number,
  baseIndent: number,
  isFlowContext = false,
  commentSpans?: ExplicitHeaderSpan[],
): number {
  let pos = advancePastEol(input, eolPos);
  while (pos < input.length) {
    const lineEnd = findLineEnd(input, pos);
    const indentLen = leadingIndentLengthAt(input, pos);
    const contentStart = pos + indentLen;
    if (contentStart >= lineEnd) {
      pos = advancePastEol(input, lineEnd);
      continue;
    }
    const c = input.charCodeAt(contentStart);
    if (c === 35) {
      commentSpans?.push({ kind: "comment", start: contentStart, end: lineEnd });
      pos = advancePastEol(input, lineEnd);
      continue;
    }
    if (indentLen === 0 && isYamlDocumentMarkerAt(input, contentStart)) {
      return -1;
    }
    if (indentLen > baseIndent) {
      return contentStart;
    }
    if (
      !isFlowContext &&
      indentLen === baseIndent &&
      isYamlSequenceIndicatorAt(input, contentStart)
    ) {
      return contentStart;
    }
    if (
      isFlowContext &&
      (!isYamlFlowPlainStopCode(c) || c === 91) &&
      !isYamlNestedMappingEntryAt(input, contentStart)
    ) {
      return contentStart;
    }
    return -1;
  }
  return -1;
}

/**
 * Linear-time O(n) key/value secret scrubber supporting:
 * - Unquoted, single-quoted, and double-quoted keys with `:` or `=` separators
 * - Optional YAML node properties (`&anchor`, `!!str`, `!custom`, `!<...>`) strictly in YAML
 *   block or flow mapping context (never mid-line prose), skipping arbitrary blank and comment-only
 *   lines between key / properties and the indented value, and never falsely redacting tags with
 *   no following scalar value
 * - Full YAML plain scalars in block and flow mappings (inline untagged, tagged, and next-line
 *   indented — including multi-word values and indented multiline continuations up to any comment,
 *   flow terminator, inline/nested mapping entry, or dedent)
 * - YAML single-quoted (`''` doubled-apostrophe escapes before backslash) and double-quoted
 *   multiline continuations in both block mappings and flow mappings (`{...}`, `,`)
 * - Backtick-quoted strings, unterminated quotes, and O(n) single-line bare values without
 *   repeated end-of-line scanning
 * - O(n) YAML block-scalar header guard so `|` / `>` headers already handled by
 *   `scrubYamlBlockScalars` are preserved verbatim
 */
function scrubKvSecretFields(input: string): { text: string; count: number } {
  if (!input.includes(":") && !input.includes("=")) {
    return { text: input, count: 0 };
  }

  KV_SECRET_KEY_SEP_RE.lastIndex = 0;
  let out = "";
  let copyFrom = 0;
  let count = 0;

  // Incremental O(n) line & YAML flow-collection state tracker (tracks `{...}`, `[...]`, and
  // single/double-quoted strings inside flow collections so quoted delimiters never corrupt depth).
  let scannedPos = 0;
  let currentLineStart = 0;
  let currentLineIndent = 0;
  let inLeadingIndent = true;
  let lineIsBlockPrefix = true;
  let pendingBlockIndicator = false;
  let prevNonWsCode = -1;
  let prevNonWsWasBlockIndicatorSpace = false;
  let inLineComment = false;
  const yamlFlowStack: Array<{ kind: 123 | 91; indent: number }> = [];
  let flowQuote: 0 | 34 | 39 = 0;
  let flowQuoteEscape = false;
  let pendingSingleQuoteEscape = false;
  // Tracks whether the YAML flow scanner is at a token-start position where a new flow node
  // (and therefore a single/double-quoted scalar) may start:
  // - "expect_node": at flow collection start (`{`, `[`), after `,`, mapping `:`, explicit `?`,
  //   or whitespace/EOL ending a YAML node property (`&anchor`, `!tag`, `!<...>`)
  // - "in_property": inside a `&anchor` or shorthand `!tag` token started at "expect_node"
  // - "after_verbatim_tag": immediately after the closing `>` of a `!<...>` verbatim tag;
  //   whitespace/EOL transitions to "expect_node", while an adjacent non-delimiter char
  //   transitions to "in_plain"
  // - "in_plain": inside a plain scalar; quotes encountered here are literal characters, even
  //   after internal spaces or multiline continuation breaks
  // - "after_json_node": immediately after a closed `"..."`, `'...'`, `}`, or `]`; allows
  //   JSON-style adjacent `:` without following whitespace while rejecting stray opening quotes
  let flowTokenState:
    | "expect_node"
    | "in_property"
    | "after_verbatim_tag"
    | "in_plain"
    | "after_json_node" = "expect_node";
  // True inside a flow collection when positioned at a new entry/key start (after `{`, `[`,
  // `,`, `? `, or node properties attached to that key), so tagged/anchored flow secret keys
  // like `{!<tag:example.org,2020:k> password: secret}` stay recognized as YAML flow entries.
  let flowAtEntryStart = false;
  // Top-level (outside flow collections) property state so a verbatim tag, shorthand tag,
  // non-specific `!`, or anchor before a top-level flow collection (`config: !<tag:...> {...}`)
  // or block key (`&a !<tag:...> password: ...` / `!<tag:...> &a password: ...`) preserves
  // block-prefix indentation and flow context without leaking delimiters inside `!<...>`.
  // 0 = none, 1 = inside shorthand tag or anchor, 2 = immediately after closed verbatim `>`,
  // 3 = after whitespace following a top-level property (ready for `{`/`[` or next property).
  let topLevelPropertyState: 0 | 1 | 2 | 3 = 0;
  let topLevelPropKind: "none" | "tag" | "anchor" = "none";
  let topLevelPropHasBody = false;
  let topLevelPropAtBlockPrefix = false;
  let topLevelPropBlockIndent = -1;
  let blockPropertyKeyIndent = -1;
  let blockPrefixPropCount = 0;
  const findVerbatimTagEnd = createVerbatimTagFinder(input);
  let verbatimTagEnd = -1;
  let verbatimTagAtBlockPrefix = false;
  let verbatimTagBlockIndent = -1;
  let nonVerbatimPropEnd = -1;
  let nonVerbatimPropKind: "tag" | "anchor" = "tag";
  let nonVerbatimPropAtBlockPrefix = false;
  let nonVerbatimPropBlockIndent = -1;

  const resetTopLevelPropertyState = () => {
    topLevelPropertyState = 0;
    topLevelPropKind = "none";
    topLevelPropHasBody = false;
    topLevelPropAtBlockPrefix = false;
    topLevelPropBlockIndent = -1;
    verbatimTagAtBlockPrefix = false;
    verbatimTagBlockIndent = -1;
    nonVerbatimPropEnd = -1;
    nonVerbatimPropKind = "tag";
    nonVerbatimPropAtBlockPrefix = false;
    nonVerbatimPropBlockIndent = -1;
    blockPropertyKeyIndent = -1;
    blockPrefixPropCount = 0;
  };

  const finishVerbatimTag = () => {
    verbatimTagEnd = -1;
    prevNonWsCode = 62;
    prevNonWsWasBlockIndicatorSpace = false;
    if (yamlFlowStack.length > 0) {
      flowTokenState = "after_verbatim_tag";
    } else {
      topLevelPropertyState = 2;
      topLevelPropKind = "none";
      topLevelPropHasBody = false;
      if (verbatimTagAtBlockPrefix) {
        lineIsBlockPrefix = true;
        blockPropertyKeyIndent = verbatimTagBlockIndent;
        blockPrefixPropCount += 1;
        verbatimTagAtBlockPrefix = false;
        verbatimTagBlockIndent = -1;
      } else {
        blockPropertyKeyIndent = -1;
        blockPrefixPropCount = 0;
      }
    }
  };

  const finishNonVerbatimProp = () => {
    const endPos = nonVerbatimPropEnd;
    nonVerbatimPropEnd = -1;
    prevNonWsCode = endPos > 0 ? input.charCodeAt(endPos - 1) : -1;
    prevNonWsWasBlockIndicatorSpace = false;
    if (yamlFlowStack.length > 0) {
      flowTokenState = "in_property";
    } else {
      topLevelPropertyState = 1;
      topLevelPropKind = nonVerbatimPropKind;
      topLevelPropHasBody = true;
      topLevelPropAtBlockPrefix = nonVerbatimPropAtBlockPrefix;
      topLevelPropBlockIndent = nonVerbatimPropBlockIndent;
      nonVerbatimPropAtBlockPrefix = false;
      nonVerbatimPropBlockIndent = -1;
    }
  };

  const findNonVerbatimPropertyEnd = (startPos: number, inFlow: boolean): number =>
    findNonVerbatimPropertyEndIn(input, startPos, inFlow);

  // O(1)-amortized line-end cache so repeated lookups on a single physical line never rescan.
  let cachedLineEndStart = -1;
  let cachedLineEnd = -1;
  const getLineEndFrom = (pos: number): number => {
    if (pos >= cachedLineEndStart && pos <= cachedLineEnd) {
      return cachedLineEnd;
    }
    const end = findLineEnd(input, pos);
    cachedLineEndStart = pos;
    cachedLineEnd = end;
    return end;
  };

  const advanceScannerTo = (targetPos: number, trackFlowBraces: boolean) => {
    if (!trackFlowBraces && scannedPos < targetPos) {
      resetTopLevelPropertyState();
    }
    while (scannedPos < targetPos) {
      if (trackFlowBraces && verbatimTagEnd !== -1) {
        const stopAt = targetPos < verbatimTagEnd ? targetPos : verbatimTagEnd;
        scannedPos = stopAt;
        if (scannedPos === verbatimTagEnd) {
          finishVerbatimTag();
        }
        continue;
      }
      if (trackFlowBraces && nonVerbatimPropEnd !== -1) {
        const stopAt = targetPos < nonVerbatimPropEnd ? targetPos : nonVerbatimPropEnd;
        scannedPos = stopAt;
        if (scannedPos === nonVerbatimPropEnd) {
          finishNonVerbatimProp();
        }
        continue;
      }

      const code = input.charCodeAt(scannedPos);
      if (code === 10 || code === 13) {
        if (code === 13 && input.charCodeAt(scannedPos + 1) === 10) {
          scannedPos += 2;
        } else {
          scannedPos += 1;
        }
        currentLineStart = scannedPos;
        currentLineIndent = 0;
        inLeadingIndent = true;
        lineIsBlockPrefix = true;
        pendingBlockIndicator = false;
        prevNonWsCode = -1;
        prevNonWsWasBlockIndicatorSpace = false;
        inLineComment = false;
        if (trackFlowBraces) {
          flowQuoteEscape = false;
          pendingSingleQuoteEscape = false;
          resetTopLevelPropertyState();
          if (
            flowQuote === 0 &&
            (yamlFlowStack.length === 0 ||
              flowTokenState === "in_property" ||
              flowTokenState === "after_verbatim_tag")
          ) {
            flowTokenState = "expect_node";
          }
        }
        continue;
      }

      if (isHorizontalSpaceCode(code)) {
        if (inLeadingIndent) {
          currentLineIndent += 1;
        }
        if (pendingBlockIndicator) {
          pendingBlockIndicator = false;
        }
        if (prevNonWsCode === 45 || prevNonWsCode === 63 || prevNonWsCode === 58) {
          prevNonWsWasBlockIndicatorSpace = true;
        }
        if (trackFlowBraces) {
          if (flowQuote === 34 && flowQuoteEscape) {
            flowQuoteEscape = false;
          } else if (flowQuote === 0 && !inLineComment) {
            if (yamlFlowStack.length > 0) {
              if (flowTokenState === "in_property" || flowTokenState === "after_verbatim_tag") {
                flowTokenState = "expect_node";
              }
            } else if (topLevelPropertyState === 1) {
              const validProp =
                topLevelPropKind === "tag" ||
                (topLevelPropKind === "anchor" && topLevelPropHasBody);
              if (validProp) {
                topLevelPropertyState = 3;
                if (topLevelPropAtBlockPrefix) {
                  lineIsBlockPrefix = true;
                  blockPropertyKeyIndent = topLevelPropBlockIndent;
                  blockPrefixPropCount += 1;
                }
              } else {
                topLevelPropertyState = 0;
                blockPropertyKeyIndent = -1;
                blockPrefixPropCount = 0;
              }
              topLevelPropKind = "none";
              topLevelPropHasBody = false;
              topLevelPropAtBlockPrefix = false;
              topLevelPropBlockIndent = -1;
            } else if (topLevelPropertyState === 2) {
              topLevelPropertyState = 3;
            }
          }
        }
        scannedPos += 1;
        continue;
      }

      const wasInLeadingIndent = inLeadingIndent;
      const wasValidBlockPrefix = lineIsBlockPrefix && !pendingBlockIndicator;
      inLeadingIndent = false;

      if (lineIsBlockPrefix) {
        if (pendingBlockIndicator) {
          lineIsBlockPrefix = false;
          pendingBlockIndicator = false;
        } else if (
          (code === 45 || code === 63 || code === 58) &&
          blockPropertyKeyIndent === -1
        ) {
          pendingBlockIndicator = true;
        } else {
          lineIsBlockPrefix = false;
        }
      }

      if (trackFlowBraces) {
        if (
          wasInLeadingIndent &&
          currentLineIndent === 0 &&
          isYamlDocumentMarkerAt(input, scannedPos)
        ) {
          yamlFlowStack.length = 0;
          flowQuote = 0;
          flowQuoteEscape = false;
          pendingSingleQuoteEscape = false;
          flowTokenState = "expect_node";
          flowAtEntryStart = false;
          verbatimTagEnd = -1;
          resetTopLevelPropertyState();
        } else if (flowQuote === 34) {
          if (flowQuoteEscape) {
            flowQuoteEscape = false;
          } else if (code === 92) {
            flowQuoteEscape = true;
          } else if (code === 34) {
            flowQuote = 0;
            flowTokenState = "after_json_node";
            prevNonWsCode = 34;
            prevNonWsWasBlockIndicatorSpace = false;
          }
          scannedPos += 1;
          continue;
        } else if (flowQuote === 39) {
          if (pendingSingleQuoteEscape) {
            pendingSingleQuoteEscape = false;
          } else if (code === 39) {
            if (input.charCodeAt(scannedPos + 1) === 39) {
              if (scannedPos + 2 <= targetPos) {
                scannedPos += 2;
                continue;
              }
              pendingSingleQuoteEscape = true;
            } else {
              flowQuote = 0;
              flowTokenState = "after_json_node";
              prevNonWsCode = 39;
              prevNonWsWasBlockIndicatorSpace = false;
            }
          }
          scannedPos += 1;
          continue;
        } else if (!inLineComment) {
          const flowCanStartNode =
            yamlFlowStack.length > 0 &&
            (flowTokenState === "expect_node" || flowTokenState === "after_verbatim_tag");
          const canStartTopLevelProperty =
            yamlFlowStack.length === 0 &&
            (wasInLeadingIndent ||
              prevNonWsCode === 58 ||
              prevNonWsCode === 61 ||
              prevNonWsWasBlockIndicatorSpace ||
              topLevelPropertyState === 2 ||
              topLevelPropertyState === 3);
          const canStartVerbatimTag = code === 33 && (flowCanStartNode || canStartTopLevelProperty);

          if (
            code === 35 &&
            (wasInLeadingIndent ||
              (scannedPos > currentLineStart &&
                isHorizontalSpaceCode(input.charCodeAt(scannedPos - 1))))
          ) {
            inLineComment = true;
            if (yamlFlowStack.length === 0) {
              resetTopLevelPropertyState();
            }
          } else if (canStartVerbatimTag) {
            const vEnd = findVerbatimTagEnd(scannedPos);
            if (vEnd !== -1) {
              verbatimTagEnd = vEnd;
              if (yamlFlowStack.length === 0) {
                verbatimTagAtBlockPrefix = wasValidBlockPrefix && blockPrefixPropCount < 2;
                verbatimTagBlockIndent =
                  blockPropertyKeyIndent !== -1
                    ? blockPropertyKeyIndent
                    : scannedPos - currentLineStart;
                topLevelPropertyState = 0;
                topLevelPropKind = "none";
                topLevelPropHasBody = false;
                topLevelPropAtBlockPrefix = false;
                topLevelPropBlockIndent = -1;
              }
              const stopAt = targetPos < vEnd ? targetPos : vEnd;
              scannedPos = stopAt;
              if (scannedPos === vEnd) {
                finishVerbatimTag();
              }
              continue;
            }
            const pEnd = findNonVerbatimPropertyEnd(scannedPos, yamlFlowStack.length > 0);
            if (pEnd !== -1) {
              nonVerbatimPropEnd = pEnd;
              nonVerbatimPropKind = "tag";
              if (yamlFlowStack.length === 0) {
                nonVerbatimPropAtBlockPrefix = wasValidBlockPrefix && blockPrefixPropCount < 2;
                nonVerbatimPropBlockIndent =
                  blockPropertyKeyIndent !== -1
                    ? blockPropertyKeyIndent
                    : scannedPos - currentLineStart;
                if (!nonVerbatimPropAtBlockPrefix) {
                  blockPropertyKeyIndent = -1;
                  blockPrefixPropCount = 0;
                }
                topLevelPropertyState = 0;
                topLevelPropKind = "none";
                topLevelPropHasBody = false;
                topLevelPropAtBlockPrefix = false;
                topLevelPropBlockIndent = -1;
              }
              const stopAt = targetPos < pEnd ? targetPos : pEnd;
              scannedPos = stopAt;
              if (scannedPos === pEnd) {
                finishNonVerbatimProp();
              }
              continue;
            }
            if (yamlFlowStack.length > 0) {
              flowTokenState = "in_property";
            } else {
              topLevelPropertyState = 1;
              topLevelPropKind = "tag";
              topLevelPropHasBody = false;
              topLevelPropAtBlockPrefix = wasValidBlockPrefix && blockPrefixPropCount < 2;
              topLevelPropBlockIndent =
                blockPropertyKeyIndent !== -1
                  ? blockPropertyKeyIndent
                  : scannedPos - currentLineStart;
              if (!topLevelPropAtBlockPrefix) {
                blockPropertyKeyIndent = -1;
                blockPrefixPropCount = 0;
              }
            }
          } else if (flowCanStartNode && (code === 34 || code === 39)) {
            flowQuote = code as 34 | 39;
            flowQuoteEscape = false;
            pendingSingleQuoteEscape = false;
            flowAtEntryStart = false;
            prevNonWsCode = code;
            prevNonWsWasBlockIndicatorSpace = false;
            scannedPos += 1;
            continue;
          } else if (code === 123 || code === 91) {
            if (
              flowCanStartNode ||
              wasInLeadingIndent ||
              prevNonWsCode === 58 ||
              prevNonWsCode === 91 ||
              prevNonWsCode === 123 ||
              prevNonWsCode === 44 ||
              prevNonWsCode === 61 ||
              prevNonWsWasBlockIndicatorSpace ||
              topLevelPropertyState === 2 ||
              topLevelPropertyState === 3
            ) {
              if (yamlFlowStack.length < 1024) {
                yamlFlowStack.push({ kind: code as 123 | 91, indent: currentLineIndent });
              }
              flowTokenState = "expect_node";
              flowAtEntryStart = true;
              resetTopLevelPropertyState();
            } else if (yamlFlowStack.length > 0) {
              flowTokenState = "in_plain";
              flowAtEntryStart = false;
            } else {
              resetTopLevelPropertyState();
            }
          } else if (code === 125 || code === 93) {
            const expectedOpen = code === 125 ? 123 : 91;
            if (
              yamlFlowStack.length > 0 &&
              yamlFlowStack[yamlFlowStack.length - 1]!.kind === expectedOpen
            ) {
              yamlFlowStack.pop();
              flowTokenState = yamlFlowStack.length > 0 ? "after_json_node" : "expect_node";
              flowAtEntryStart = false;
            } else if (yamlFlowStack.length === 0) {
              resetTopLevelPropertyState();
            }
          } else if (yamlFlowStack.length > 0) {
            if (code === 44) {
              flowTokenState = "expect_node";
              flowAtEntryStart = true;
            } else if (code === 58) {
              if (
                flowTokenState === "after_json_node" ||
                flowTokenState === "after_verbatim_tag" ||
                isYamlFlowIndicatorOrBoundaryAt(input, scannedPos + 1)
              ) {
                flowTokenState = "expect_node";
                flowAtEntryStart = false;
              } else if (flowTokenState === "expect_node") {
                flowTokenState = "in_plain";
                flowAtEntryStart = false;
              }
            } else if (code === 63) {
              if (
                flowCanStartNode &&
                isYamlFlowIndicatorOrBoundaryAt(input, scannedPos + 1)
              ) {
                flowTokenState = "expect_node";
                flowAtEntryStart = true;
              } else if (flowCanStartNode) {
                flowTokenState = "in_plain";
                flowAtEntryStart = false;
              }
            } else if (flowCanStartNode) {
              if (code === 33 || code === 38) {
                const pEnd = findNonVerbatimPropertyEnd(scannedPos, true);
                if (pEnd !== -1) {
                  nonVerbatimPropEnd = pEnd;
                  nonVerbatimPropKind = code === 33 ? "tag" : "anchor";
                  const stopAt = targetPos < pEnd ? targetPos : pEnd;
                  scannedPos = stopAt;
                  if (scannedPos === pEnd) {
                    finishNonVerbatimProp();
                  }
                  continue;
                }
                flowTokenState = "in_property";
              } else {
                flowTokenState = "in_plain";
                flowAtEntryStart = false;
              }
            } else if (flowTokenState === "after_json_node") {
              flowTokenState = "in_plain";
              flowAtEntryStart = false;
            }
          } else {
            if (canStartTopLevelProperty && code === 38) {
              const pEnd = findNonVerbatimPropertyEnd(scannedPos, false);
              if (pEnd !== -1) {
                nonVerbatimPropEnd = pEnd;
                nonVerbatimPropKind = "anchor";
                nonVerbatimPropAtBlockPrefix = wasValidBlockPrefix && blockPrefixPropCount < 2;
                nonVerbatimPropBlockIndent =
                  blockPropertyKeyIndent !== -1
                    ? blockPropertyKeyIndent
                    : scannedPos - currentLineStart;
                if (!nonVerbatimPropAtBlockPrefix) {
                  blockPropertyKeyIndent = -1;
                  blockPrefixPropCount = 0;
                }
                topLevelPropertyState = 0;
                topLevelPropKind = "none";
                topLevelPropHasBody = false;
                topLevelPropAtBlockPrefix = false;
                topLevelPropBlockIndent = -1;
                const stopAt = targetPos < pEnd ? targetPos : pEnd;
                scannedPos = stopAt;
                if (scannedPos === pEnd) {
                  finishNonVerbatimProp();
                }
                continue;
              }
              topLevelPropertyState = 1;
              topLevelPropKind = "anchor";
              topLevelPropHasBody = false;
              topLevelPropAtBlockPrefix = wasValidBlockPrefix && blockPrefixPropCount < 2;
              topLevelPropBlockIndent =
                blockPropertyKeyIndent !== -1
                  ? blockPropertyKeyIndent
                  : scannedPos - currentLineStart;
              if (!topLevelPropAtBlockPrefix) {
                blockPropertyKeyIndent = -1;
                blockPrefixPropCount = 0;
              }
            } else if (topLevelPropertyState === 1) {
              const validBodyChar =
                topLevelPropKind === "anchor"
                  ? code !== 44 && code !== 91 && code !== 93 && code !== 123 && code !== 125
                  : topLevelPropKind === "tag" &&
                    code !== 44 &&
                    code !== 91 &&
                    code !== 93 &&
                    code !== 123 &&
                    code !== 125 &&
                    code !== 60 &&
                    code !== 62;
              if (validBodyChar) {
                topLevelPropHasBody = true;
              } else {
                resetTopLevelPropertyState();
              }
            } else {
              resetTopLevelPropertyState();
            }
          }
        }
      }

      prevNonWsCode = code;
      prevNonWsWasBlockIndicatorSpace = false;
      scannedPos += 1;
    }
  };

  const hasExplicitYamlCandidate = input.includes("?") && input.includes(":");
  const hasEscapedQuotedKeyCandidate = input.includes('"') && input.includes("\\");
  YAML_EXPLICIT_Q_RE.lastIndex = 0;
  ESCAPED_QUOTED_KEY_SEP_RE.lastIndex = 0;
  let kvMatch: RegExpExecArray | null = KV_SECRET_KEY_SEP_RE.exec(input);
  let qMatch: RegExpExecArray | null = hasExplicitYamlCandidate
    ? YAML_EXPLICIT_Q_RE.exec(input)
    : null;
  let escMatch: RegExpExecArray | null = hasEscapedQuotedKeyCandidate
    ? ESCAPED_QUOTED_KEY_SEP_RE.exec(input)
    : null;

  const advanceCursorsTo = (pos: number) => {
    if (kvMatch !== null && kvMatch.index < pos) {
      KV_SECRET_KEY_SEP_RE.lastIndex = pos;
      kvMatch = KV_SECRET_KEY_SEP_RE.exec(input);
    }
    if (qMatch !== null && qMatch.index < pos) {
      YAML_EXPLICIT_Q_RE.lastIndex = pos;
      qMatch = YAML_EXPLICIT_Q_RE.exec(input);
    }
    if (escMatch !== null && escMatch.index < pos) {
      ESCAPED_QUOTED_KEY_SEP_RE.lastIndex = pos;
      escMatch = ESCAPED_QUOTED_KEY_SEP_RE.exec(input);
    }
  };

  const flushHeaderSpans = (spans: readonly ExplicitHeaderSpan[]) => {
    for (const span of spans) {
      if (span.start < copyFrom) {
        continue;
      }
      const scrubbed =
        span.kind === "prop"
          ? scrubYamlTagParamBody(input.slice(span.start, span.end))
          : scrubYamlCommentKvSecrets(input.slice(span.start, span.end));
      if (scrubbed.count > 0) {
        out += input.slice(copyFrom, span.start);
        out += scrubbed.text;
        copyFrom = span.end;
        count += scrubbed.count;
      }
    }
  };

  while (kvMatch !== null || qMatch !== null || escMatch !== null) {
    let nextKind: "kv" | "explicit_q" | "escaped_key" = "kv";
    let nextIndex = kvMatch !== null ? kvMatch.index : Number.POSITIVE_INFINITY;
    if (qMatch !== null && qMatch.index < nextIndex) {
      nextKind = "explicit_q";
      nextIndex = qMatch.index;
    }
    if (escMatch !== null && escMatch.index < nextIndex) {
      nextKind = "escaped_key";
      nextIndex = escMatch.index;
    }
    const isExplicitQ = nextKind === "explicit_q";

    let afterSep: number;
    let sep: string;
    let isYamlBlockMappingLine: boolean;
    let isYamlFlowMappingEntry: boolean;
    let isYamlContext: boolean;
    let continuationBaseIndent: number;
    let hasSpaceAfterSep: boolean;

    if (isExplicitQ) {
      const qPos = qMatch!.index;
      qMatch = YAML_EXPLICIT_Q_RE.exec(input);

      advanceScannerTo(qPos, true);

      if (
        verbatimTagEnd > scannedPos ||
        nonVerbatimPropEnd > scannedPos ||
        flowQuote !== 0 ||
        inLineComment
      ) {
        continue;
      }

      const hasValidBlockPrefix = lineIsBlockPrefix && !pendingBlockIndicator;
      const isBlockExplicit =
        yamlFlowStack.length === 0 && hasValidBlockPrefix && blockPropertyKeyIndent === -1;
      const isFlowExplicit =
        yamlFlowStack.length > 0 &&
        (flowAtEntryStart ||
          prevNonWsCode === 123 ||
          prevNonWsCode === 91 ||
          prevNonWsCode === 44);
      if (!isBlockExplicit && !isFlowExplicit) {
        continue;
      }

      const explicit = parseYamlExplicitSecretKeyAndColon(
        input,
        qPos,
        qPos - currentLineStart,
        isFlowExplicit,
        findVerbatimTagEnd,
        getLineEndFrom,
      );
      if (!explicit) {
        continue;
      }

      flushHeaderSpans(explicit.headerSpans);

      afterSep = explicit.afterSep;
      sep = ":";
      isYamlBlockMappingLine = !explicit.isFlow;
      isYamlFlowMappingEntry = explicit.isFlow;
      isYamlContext = true;
      continuationBaseIndent = explicit.isFlow
        ? yamlFlowStack[yamlFlowStack.length - 1]!.indent
        : explicit.colonIndent;
      hasSpaceAfterSep = explicit.hasSpaceAfterSep;
    } else {
      let match: RegExpExecArray;
      if (nextKind === "escaped_key") {
        match = escMatch!;
        escMatch = ESCAPED_QUOTED_KEY_SEP_RE.exec(input);
        if (
          !match[1]!.includes("\\") ||
          !decodeYamlDoubleQuotedSecretKey(input, match.index, { allowLineFold: true })
        ) {
          continue;
        }
      } else {
        match = kvMatch!;
        kvMatch = KV_SECRET_KEY_SEP_RE.exec(input);
      }
      const matchStart = match.index;
      afterSep = matchStart + match[0].length;
      sep = match[3]!;

      advanceScannerTo(matchStart, true);

      // Inside a valid closed YAML verbatim tag URI (`!<...>`), keep the tag opaque to YAML
      // delimiter/flow-depth/quote tracking and ignore `:` URI segments (`!<tag:...:password:v1>`),
      // while still redacting recognized credential `=` query/param values within tag URI bounds.
      if (verbatimTagEnd > scannedPos) {
        if (sep !== "=") {
          continue;
        }
        const tagContentEnd = verbatimTagEnd - 1;
        let valueEnd = afterSep;
        while (valueEnd < tagContentEnd && !isYamlTagParamStopCode(input.charCodeAt(valueEnd))) {
          valueEnd += 1;
        }
        const rawValue = input.slice(afterSep, valueEnd);
        if (rawValue && !ALREADY_REDACTED_EXACT_RE.test(rawValue)) {
          out += input.slice(copyFrom, afterSep);
          out += "[REDACTED:SECRET]";
          copyFrom = valueEnd;
          count += 1;
        }
        advanceCursorsTo(valueEnd);
        advanceScannerTo(valueEnd, true);
        continue;
      }

      // Inside a valid shorthand YAML tag (`!example?password=...`, `!!tag?token=...`) or anchor
      // (`&a?password=...`), redact recognized credential `=` param values within property bounds
      // while preserving YAML block/flow property tracking for subsequent keys and values.
      if (nonVerbatimPropEnd > scannedPos) {
        if (sep === "=") {
          let valueEnd = afterSep;
          while (
            valueEnd < nonVerbatimPropEnd &&
            !isYamlTagParamStopCode(input.charCodeAt(valueEnd))
          ) {
            valueEnd += 1;
          }
          const rawValue = input.slice(afterSep, valueEnd);
          if (rawValue && !ALREADY_REDACTED_EXACT_RE.test(rawValue)) {
            out += input.slice(copyFrom, afterSep);
            out += "[REDACTED:SECRET]";
            copyFrom = valueEnd;
            count += 1;
          }
          advanceCursorsTo(valueEnd);
          advanceScannerTo(valueEnd, true);
          continue;
        }
        if (afterSep < nonVerbatimPropEnd) {
          continue;
        }
      }

      // Inside a YAML/shell `# ...` line comment (whether standalone or trailing on a header
      // line scrubbed in isolation), delegate the rest of the comment line to
      // `scrubYamlCommentKvSecrets` so brace-delimited values like `api_key={DUMMY}` are
      // redacted consistently with whole-document header-comment scrubbing.
      if (inLineComment) {
        const commentEnd = getLineEndFrom(matchStart);
        const commentScrub = scrubYamlCommentKvSecrets(input.slice(matchStart, commentEnd));
        if (commentScrub.count > 0) {
          out += input.slice(copyFrom, matchStart);
          out += commentScrub.text;
          copyFrom = commentEnd;
          count += commentScrub.count;
        }
        advanceCursorsTo(commentEnd);
        advanceScannerTo(commentEnd, true);
        continue;
      }

      const hasValidBlockPrefix = lineIsBlockPrefix && !pendingBlockIndicator;
      isYamlBlockMappingLine = sep === ":" && hasValidBlockPrefix;
      isYamlFlowMappingEntry =
        sep === ":" &&
        yamlFlowStack.length > 0 &&
        flowQuote === 0 &&
        !inLineComment &&
        (hasValidBlockPrefix ||
          flowAtEntryStart ||
          prevNonWsCode === 123 ||
          prevNonWsCode === 91 ||
          prevNonWsCode === 44);
      isYamlContext = isYamlBlockMappingLine || isYamlFlowMappingEntry;
      continuationBaseIndent = isYamlFlowMappingEntry
        ? yamlFlowStack[yamlFlowStack.length - 1]!.indent
        : isYamlBlockMappingLine
          ? blockPropertyKeyIndent !== -1
            ? blockPropertyKeyIndent
            : matchStart - currentLineStart
          : -1;
      hasSpaceAfterSep =
        afterSep > matchStart && isHorizontalSpaceCode(input.charCodeAt(afterSep - 1));
    }

    let valueStart = afterSep;
    let isNextLineIndented = false;

    if (valueStart >= input.length) {
      if (isExplicitQ) {
        advanceCursorsTo(afterSep);
        advanceScannerTo(afterSep, true);
      }
      continue;
    }

    if (isYamlContext) {
      const startCode = input.charCodeAt(valueStart);
      if (isEolCode(startCode)) {
        const skippedCommentSpans: ExplicitHeaderSpan[] = [];
        const nextNode = findNextYamlIndentedNode(
          input,
          valueStart,
          continuationBaseIndent,
          isYamlFlowMappingEntry,
          skippedCommentSpans,
        );
        if (nextNode === -1) {
          if (isExplicitQ) {
            advanceCursorsTo(afterSep);
            advanceScannerTo(afterSep, true);
          }
          continue;
        }
        flushHeaderSpans(skippedCommentSpans);
        valueStart = nextNode;
        isNextLineIndented = true;
      } else if (startCode === 35 && hasSpaceAfterSep) {
        // Inline YAML comment directly after key (`password: # comment\n  'dummyvalue'`).
        const commentLineEnd = getLineEndFrom(valueStart);
        flushHeaderSpans([{ kind: "comment", start: valueStart, end: commentLineEnd }]);
        const skippedCommentSpans: ExplicitHeaderSpan[] = [];
        const nextNode =
          commentLineEnd < input.length
            ? findNextYamlIndentedNode(
                input,
                commentLineEnd,
                continuationBaseIndent,
                isYamlFlowMappingEntry,
                skippedCommentSpans,
              )
            : -1;
        if (nextNode === -1) {
          advanceCursorsTo(commentLineEnd);
          advanceScannerTo(commentLineEnd, true);
          continue;
        }
        flushHeaderSpans(skippedCommentSpans);
        valueStart = nextNode;
        isNextLineIndented = true;
      } else if (
        isYamlFlowMappingEntry &&
        (startCode === 44 || startCode === 125 || startCode === 93)
      ) {
        if (isExplicitQ) {
          advanceCursorsTo(valueStart);
          advanceScannerTo(valueStart, true);
        }
        continue;
      }
    } else if (isEolCode(input.charCodeAt(valueStart))) {
      // Non-YAML `key:\n  value`: only match immediate next indented non-blank line.
      if (sep !== ":") {
        continue;
      }
      const nextLineStart = advancePastEol(input, valueStart);
      if (nextLineStart >= input.length) {
        continue;
      }
      const nextIndent = leadingIndentLengthAt(input, nextLineStart);
      const nextContentStart = nextLineStart + nextIndent;
      if (
        nextContentStart >= input.length ||
        isEolCode(input.charCodeAt(nextContentStart)) ||
        nextIndent === 0
      ) {
        continue;
      }
      valueStart = nextContentStart;
      isNextLineIndented = true;
    }

    // Only in actual YAML block or flow mapping context (never mid-line prose), allow up to 2
    // optional YAML node properties (`&anchor`, `!!str`, `!custom`, `!<...>`) before the scalar
    // value, skipping arbitrary blank lines and comment-only lines between properties and value.
    // If no scalar value follows the properties (e.g. `password: !!str`), preserve verbatim with 0 redactions.
    let hasYamlNodeProperty = false;
    if (isYamlContext) {
      let propPos = valueStart;
      let propNextLine = isNextLineIndented;
      let propExhaustedWithoutValue = false;
      let propEndPos = valueStart;

      for (let p = 0; p < 2 && propPos < input.length; p += 1) {
        let isVerbatimTagProp = false;
        let propEnd = -1;
        const verbatimEnd = findVerbatimTagEnd(propPos);
        if (verbatimEnd !== -1) {
          isVerbatimTagProp = true;
          propEnd = verbatimEnd;
        } else {
          propEnd = findNonVerbatimPropertyEnd(propPos, isYamlFlowMappingEntry);
          if (propEnd === -1) {
            break;
          }
        }

        if (isVerbatimTagProp) {
          const tagScrub = scrubYamlTagParamBody(input.slice(propPos + 2, propEnd - 1));
          if (tagScrub.count > 0) {
            out += input.slice(copyFrom, propPos + 2);
            out += tagScrub.text;
            copyFrom = propEnd - 1;
            count += tagScrub.count;
          }
        } else if (propEnd > propPos + 1) {
          const propScrub = scrubYamlTagParamBody(input.slice(propPos + 1, propEnd));
          if (propScrub.count > 0) {
            out += input.slice(copyFrom, propPos + 1);
            out += propScrub.text;
            copyFrom = propEnd;
            count += propScrub.count;
          }
        }

        hasYamlNodeProperty = true;
        propEndPos = propEnd;

        let wsEnd = propEnd;
        while (wsEnd < input.length && isHorizontalSpaceCode(input.charCodeAt(wsEnd))) {
          wsEnd += 1;
        }

        if (wsEnd >= input.length) {
          propExhaustedWithoutValue = true;
          propEndPos = wsEnd;
          break;
        }

        const nextCode = input.charCodeAt(wsEnd);
        if (
          isYamlFlowMappingEntry &&
          (nextCode === 44 || nextCode === 125 || nextCode === 93)
        ) {
          propExhaustedWithoutValue = true;
          propEndPos = wsEnd;
          break;
        }

        if (wsEnd > propEnd && nextCode === 35) {
          const commentLineEnd = getLineEndFrom(wsEnd);
          flushHeaderSpans([{ kind: "comment", start: wsEnd, end: commentLineEnd }]);
          propEndPos = commentLineEnd;
          const propCommentSpans: ExplicitHeaderSpan[] = [];
          const nextNode =
            commentLineEnd < input.length
              ? findNextYamlIndentedNode(
                  input,
                  commentLineEnd,
                  continuationBaseIndent,
                  isYamlFlowMappingEntry,
                  propCommentSpans,
                )
              : -1;
          if (nextNode !== -1) {
            flushHeaderSpans(propCommentSpans);
            propPos = nextNode;
            propNextLine = true;
            continue;
          }
          propExhaustedWithoutValue = true;
          break;
        }

        if (isEolCode(nextCode)) {
          propEndPos = wsEnd;
          const propCommentSpans: ExplicitHeaderSpan[] = [];
          const nextNode = findNextYamlIndentedNode(
            input,
            wsEnd,
            continuationBaseIndent,
            isYamlFlowMappingEntry,
            propCommentSpans,
          );
          if (nextNode !== -1) {
            flushHeaderSpans(propCommentSpans);
            propPos = nextNode;
            propNextLine = true;
            continue;
          }
          propExhaustedWithoutValue = true;
          break;
        }

        if (wsEnd > propEnd || isVerbatimTagProp) {
          propPos = wsEnd;
          continue;
        }

        break;
      }

      if (propExhaustedWithoutValue) {
        advanceCursorsTo(propEndPos);
        advanceScannerTo(propEndPos, true);
        continue;
      }

      valueStart = propPos;
      isNextLineIndented = propNextLine;
    }

    // If an indented next line under a YAML key starts a nested mapping (`later_key: ok`,
    // `api_key: nested_secret`, or `{...}`), do not swallow it as a scalar value — let the loop
    // advance naturally to inspect any nested secret keys.
    if (
      isNextLineIndented &&
      isYamlContext &&
      (input[valueStart] === "{" || isYamlNestedMappingEntryAt(input, valueStart))
    ) {
      advanceCursorsTo(valueStart);
      continue;
    }

    const firstChar = input[valueStart]!;
    let openQuote = "";
    let closeQuote = "";
    let closedFlowCollection = false;
    let valueEnd = valueStart;
    let matchEnd = valueStart;

    if (
      isNextLineIndented &&
      isYamlBlockMappingLine &&
      !isYamlFlowMappingEntry &&
      isYamlSequenceIndicatorAt(input, valueStart)
    ) {
      const seqEnd = scanYamlSecretBlockSequenceEnd(input, valueStart);
      valueEnd = seqEnd;
      matchEnd = seqEnd;
    } else if (firstChar === "'") {
      openQuote = "'";
      let i = valueStart + 1;
      let closed = false;
      const allowZeroIndentQuote = isYamlFlowMappingEntry;
      while (i < input.length) {
        const ch = input[i]!;
        if (ch === "'") {
          if (input[i + 1] === "'") {
            i += 2;
            continue;
          }
          if (isQuotedKeyStartAt(input, i, "'")) {
            valueEnd = i;
            matchEnd = i;
            break;
          }
          closed = true;
          valueEnd = i;
          matchEnd = i + 1;
          closeQuote = "'";
          break;
        }
        if (ch === "\\") {
          const next = input[i + 1];
          if (next === "\\") {
            i += 2;
            continue;
          }
          if (next === "'") {
            if (input[i + 2] === "'") {
              // In YAML `'demo\''tail'`, `\` is literal and `''` is an escaped apostrophe.
              // Consume `\` literally so the next iteration handles `''`.
              i += 1;
              continue;
            }
            i += 2;
            continue;
          }
          if (next !== undefined && next !== "\r" && next !== "\n") {
            i += 2;
            continue;
          }
          i += 1;
          continue;
        }
        if (ch === "\r" || ch === "\n") {
          if (isYamlContext) {
            const contPos = findYamlQuotedContinuation(
              input,
              i,
              continuationBaseIndent,
              "'",
              allowZeroIndentQuote,
            );
            if (contPos !== -1) {
              i = contPos;
              continue;
            }
          }
          valueEnd = i;
          matchEnd = i;
          break;
        }
        i += 1;
      }
      if (!closed && matchEnd === valueStart) {
        valueEnd = i;
        matchEnd = i;
      }
    } else if (firstChar === '"') {
      openQuote = '"';
      let i = valueStart + 1;
      let closed = false;
      const allowZeroIndentQuote = isYamlFlowMappingEntry;
      while (i < input.length) {
        const ch = input[i]!;
        if (ch === '"') {
          if (isQuotedKeyStartAt(input, i, '"')) {
            valueEnd = i;
            matchEnd = i;
            break;
          }
          closed = true;
          valueEnd = i;
          matchEnd = i + 1;
          closeQuote = '"';
          break;
        }
        if (ch === "\\") {
          const next = input[i + 1];
          if (next === "\r" || next === "\n") {
            if (isYamlContext) {
              const contPos = findYamlQuotedContinuation(
                input,
                i + 1,
                continuationBaseIndent,
                '"',
                allowZeroIndentQuote,
              );
              if (contPos !== -1) {
                i = contPos;
                continue;
              }
            }
            valueEnd = i + 1;
            matchEnd = i + 1;
            break;
          }
          i += next !== undefined ? 2 : 1;
          continue;
        }
        if (ch === "\r" || ch === "\n") {
          if (isYamlContext) {
            const contPos = findYamlQuotedContinuation(
              input,
              i,
              continuationBaseIndent,
              '"',
              allowZeroIndentQuote,
            );
            if (contPos !== -1) {
              i = contPos;
              continue;
            }
          }
          valueEnd = i;
          matchEnd = i;
          break;
        }
        i += 1;
      }
      if (!closed && matchEnd === valueStart) {
        valueEnd = i;
        matchEnd = i;
      }
    } else if (firstChar === "`") {
      openQuote = "`";
      let i = valueStart + 1;
      let closed = false;
      while (i < input.length) {
        const ch = input[i]!;
        if (ch === "`") {
          closed = true;
          valueEnd = i;
          matchEnd = i + 1;
          closeQuote = "`";
          break;
        }
        if (ch === "\\") {
          const next = input[i + 1];
          if (next === "\r" || next === "\n") {
            valueEnd = i + 1;
            matchEnd = i + 1;
            break;
          }
          i += next !== undefined ? 2 : 1;
          continue;
        }
        if (ch === "\r" || ch === "\n") {
          valueEnd = i;
          matchEnd = i;
          break;
        }
        i += 1;
      }
      if (!closed && matchEnd === valueStart) {
        valueEnd = i;
        matchEnd = i;
      }
    } else {
      // Unquoted / bare scalar value.
      // Only check YAML block-scalar indicators when actually on a YAML block mapping line and
      // starting with `|` or `>`, avoiding O(n^2) end-of-line scanning on long single-line inputs.
      if (isYamlBlockMappingLine && (firstChar === "|" || firstChar === ">")) {
        const lineEnd = getLineEndFrom(valueStart);
        const headerSlice = input.slice(valueStart, lineEnd);
        if (YAML_BLOCK_SCALAR_REST_RE.test(headerSlice)) {
          const relHashIdx = headerSlice.indexOf("#");
          if (relHashIdx !== -1) {
            flushHeaderSpans([{ kind: "comment", start: valueStart + relHashIdx, end: lineEnd }]);
          }
          advanceCursorsTo(lineEnd);
          advanceScannerTo(lineEnd, false);
          continue;
        }
      }

      // An inline flow mapping (`password: {api_key: ...}`) is a nested collection, not a plain
      // scalar — let the loop advance into `{...}` to inspect any nested secret keys.
      if (isYamlContext && firstChar === "{") {
        advanceCursorsTo(valueStart);
        continue;
      }

      if (isYamlContext && firstChar === "[") {
        const seqScan = scanYamlFlowSequenceEnd(
          input,
          valueStart,
          findVerbatimTagEnd,
          yamlFlowStack.length > 0,
        );
        valueEnd = seqScan.end;
        matchEnd = seqScan.end;
        closedFlowCollection = seqScan.closed;
      } else if (
        isYamlContext &&
        (hasYamlNodeProperty ||
          isNextLineIndented ||
          isYamlFlowMappingEntry ||
          (isYamlBlockMappingLine && hasSpaceAfterSep))
      ) {
        const scalarEnd = scanYamlPlainScalarEnd(
          input,
          valueStart,
          continuationBaseIndent,
          isYamlFlowMappingEntry,
        );
        valueEnd = scalarEnd;
        matchEnd = scalarEnd;
      } else if (isNextLineIndented) {
        const lineEnd = getLineEndFrom(valueStart);
        valueEnd = lineEnd;
        matchEnd = lineEnd;
      } else {
        // Strictly O(value_length) scan without scanning to end of line.
        let i = valueStart;
        while (i < input.length && !isBareKvStopChar(input[i]!)) {
          i += 1;
        }
        valueEnd = i;
        matchEnd = i;
      }
    }

    const rawValue = input.slice(valueStart + openQuote.length, valueEnd);
    if (
      !rawValue ||
      ALREADY_REDACTED_EXACT_RE.test(rawValue) ||
      (closedFlowCollection && EMPTY_FLOW_SEQ_RE.test(rawValue))
    ) {
      advanceCursorsTo(matchEnd);
      advanceScannerTo(matchEnd, false);
      if (yamlFlowStack.length > 0 && matchEnd > valueStart) {
        flowTokenState = closeQuote || closedFlowCollection ? "after_json_node" : "in_plain";
        flowAtEntryStart = false;
      }
      continue;
    }

    out += input.slice(copyFrom, valueStart);
    out += `${openQuote}[REDACTED:SECRET]${closeQuote}`;
    copyFrom = matchEnd;
    count += 1;
    advanceCursorsTo(matchEnd);
    advanceScannerTo(matchEnd, false);
    if (yamlFlowStack.length > 0 && matchEnd > valueStart) {
      flowTokenState = closeQuote || closedFlowCollection ? "after_json_node" : "in_plain";
      flowAtEntryStart = false;
    }
  }

  if (count === 0) {
    return { text: input, count: 0 };
  }

  out += input.slice(copyFrom);
  return { text: out, count };
}

function isEmailLocalChar(code: number): boolean {
  return (
    (code >= 65 && code <= 90) || // A-Z
    (code >= 97 && code <= 122) || // a-z
    (code >= 48 && code <= 57) || // 0-9
    code === 46 || // .
    code === 95 || // _
    code === 37 || // %
    code === 43 || // +
    code === 45 // -
  );
}

function isEmailDomainChar(code: number): boolean {
  return (
    (code >= 65 && code <= 90) || // A-Z
    (code >= 97 && code <= 122) || // a-z
    (code >= 48 && code <= 57) || // 0-9
    code === 46 || // .
    code === 45 // -
  );
}

function isAsciiLetter(code: number): boolean {
  return (code >= 65 && code <= 90) || (code >= 97 && code <= 122);
}

function isWordChar(code: number): boolean {
  return (
    (code >= 65 && code <= 90) || // A-Z
    (code >= 97 && code <= 122) || // a-z
    (code >= 48 && code <= 57) || // 0-9
    code === 95 // _
  );
}

// Linear-time `@`-anchored email scanner equivalent to
// `/\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b/g`.
// Anchoring on `@` eliminates quadratic backtracking on long dotted identifiers without `@`
// as well as repeated dotted domain segments.
function scrubEmails(input: string): { text: string; count: number } {
  let at = input.indexOf("@");
  if (at === -1) {
    return { text: input, count: 0 };
  }

  const parts: string[] = [];
  let cursor = 0;
  let count = 0;
  const len = input.length;

  while (at !== -1) {
    // 1. Scan backward within [cursor, at) for the maximal local-part run.
    let runStart = at;
    while (runStart > cursor && isEmailLocalChar(input.charCodeAt(runStart - 1))) {
      runStart -= 1;
    }

    // 2. Find the leftmost index in [runStart, at) where a word boundary `\b` holds.
    let start = -1;
    if (runStart < at) {
      const prevIsWord = runStart > 0 && isWordChar(input.charCodeAt(runStart - 1));
      if (prevIsWord) {
        if (!isWordChar(input.charCodeAt(runStart))) {
          start = runStart;
        } else {
          for (let i = runStart + 1; i < at; i += 1) {
            if (!isWordChar(input.charCodeAt(i))) {
              start = i;
              break;
            }
          }
        }
      } else {
        for (let i = runStart; i < at; i += 1) {
          if (isWordChar(input.charCodeAt(i))) {
            start = i;
            break;
          }
        }
      }
    }

    if (start === -1) {
      at = input.indexOf("@", at + 1);
      continue;
    }

    // 3. Scan forward from `at + 1` for the maximal domain run `[A-Za-z0-9.-]`.
    let runEnd = at + 1;
    while (runEnd < len && isEmailDomainChar(input.charCodeAt(runEnd))) {
      runEnd += 1;
    }

    // 4. Find the longest prefix [at + 1, matchEnd) matching `[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b`.
    let matchEnd = -1;
    let end = runEnd;
    while (end > at + 2) {
      const prevCode = input.charCodeAt(end - 1);
      if (isAsciiLetter(prevCode) && (end === len || !isWordChar(input.charCodeAt(end)))) {
        let k = end - 1;
        while (k > at + 1 && isAsciiLetter(input.charCodeAt(k - 1))) {
          k -= 1;
        }
        if (end - k >= 2 && k - 1 >= at + 2 && input.charCodeAt(k - 1) === 46 /* '.' */) {
          matchEnd = end;
          break;
        }
        end = k;
      } else {
        end -= 1;
      }
    }

    if (matchEnd !== -1) {
      parts.push(input.slice(cursor, start), "[REDACTED:EMAIL]");
      count += 1;
      cursor = matchEnd;
      at = input.indexOf("@", cursor);
    } else {
      at = input.indexOf("@", at + 1);
    }
  }

  if (count === 0) {
    return { text: input, count: 0 };
  }
  parts.push(input.slice(cursor));
  return { text: parts.join(""), count };
}

// Matches international/JP/US phone numbers while avoiding ISO dates (YYYY-MM-DD) and plain numbers.
const PHONE_RE =
  /(?<![A-Za-z0-9-])(?:\+\d{1,3}[\s-]?(?:\(\d{1,4}\)|\d{1,4})[\s-]?\d{2,4}[\s-]?\d{3,4}|0\d{1,4}-\d{1,4}-\d{4}|\(\d{3}\)\s?\d{3}-\d{4})(?![A-Za-z0-9-])/g;

const HIGH_ENTROPY_TOKEN_RE = /(?<![A-Za-z0-9+/_-])([A-Za-z0-9+/_-]{28,}={0,2})(?![A-Za-z0-9+/_=-])/g;

const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const PURE_HEX_RE = /^[0-9a-f]{32,64}$/i;
const ALREADY_REDACTED_PREFIX = "[REDACTED:";
const ALREADY_REDACTED_EXACT_RE = /^\[REDACTED:[A-Z0-9_]+\]$/;

// Keep relative paths such as src/home/example intact. Also recognize local file URLs.
const PATH_START = String.raw`(?<![\p{L}\p{N}_.@~/\\-])(?:[Ff][Ii][Ll][Ee]://(?:/(?=[A-Za-z]:))?)?`;
const PATH_SEPARATOR = String.raw`[/\\]+`;
const PATH_SEGMENT_CHAR = String.raw`[^\s/\\'"\u2019\x60<>()\[\]{},;:|]`;
const PATH_TAIL = String.raw`[^\s'"\x60<>()\[\]{},;:|]*`;
const APOSTROPHE_IN_NAME = String.raw`(?<=[\p{L}\p{N}])\\?['\u2019](?=[\p{L}\p{N}])`;
const USER_SEGMENT = String.raw`(?:${PATH_SEGMENT_CHAR}|${APOSTROPHE_IN_NAME})+`;
// For bare Windows home paths without a trailing separator, consume space-separated:
// 1. Title Case, initial, or all-uppercase surname tokens (e.g. `Carol Smith`, `Carol SMITH`,
//    `Mary O'Brien`, `Carol O’Neil`, `Carol J. Smith`) while excluding short uppercase English
//    connectors so trailing prose like `C:\Users\Alice wrote code` or `C:\Users\Alice AND C:\Users\Bob`
//    is never swallowed; or
// 2. Multi-word account names of any capitalization (e.g. `C:\Users\alice smith`,
//    `C:\Users\alice o'neil`, `C:\Users\alice may`) when the path ends at line/string end,
//    a closing delimiter, punctuation, another drive path, or a recognized English prose
//    stopword/verb (so `C:\Users\alice smith is ready` becomes `[REDACTED:HOME] is ready`
//    and a bare path ending in a stopword word like `C:\Users\alice may` at end-of-input or
//    before punctuation/delimiters is still fully redacted, while `C:\Users\alice in workspace`,
//    `C:\Users\Alice wrote code`, and `C:\Users\Alice and C:\Users\Bob` keep their trailing
//    prose intact).
// Also prevent the slash-terminated multi-word Windows username matcher from crossing prose
// stopwords (e.g. `C:/Users/Carol Smith and docs/readme` -> `[REDACTED:HOME] and docs/readme`).
const WINDOWS_BARE_UPPER_STOPWORDS = String.raw`(?:AND|OR|TO|IN|ON|AT|BY|FOR|OF|IS|WAS|ARE|HAS|HAVE|HAD|THE|WITH|FROM|BUT|NOT|NOR|YET|SO|AS)`;
const WINDOWS_BARE_UPPER_PART = String.raw`(?!${WINDOWS_BARE_UPPER_STOPWORDS}(?![\p{L}\p{N}_'\u2019-]))\p{Lu}(?:${APOSTROPHE_IN_NAME}|[\p{Lu}-])+(?<![-])`;
const WINDOWS_BARE_NAME_PART = String.raw`(?:\p{Lu}\.|\p{Lu}(?:${APOSTROPHE_IN_NAME}|[\p{Lu}\p{N}_-])*\p{Ll}(?:${APOSTROPHE_IN_NAME}|[\p{L}\p{N}_-])*|${WINDOWS_BARE_UPPER_PART})`;
const WINDOWS_BARE_NAME_BOUNDARY = String.raw`(?=$|[\s"\x60<>()\[\]{},;|]|['\u2019](?![\p{L}\p{N}])|:(?![/\\])|[.!?](?=$|[\s'"\u2019\x60<>()\[\]{},;:|]))`;
const WINDOWS_BARE_PROSE_STOPWORDS = String.raw`(?:and|or|to|in|on|at|by|for|of|is|was|are|were|be|been|being|the|a|an|with|from|but|not|nor|yet|so|as|if|then|else|when|where|while|into|onto|over|under|about|after|before|between|through|during|without|within|that|this|these|those|which|who|whom|whose|has|have|had|do|does|did|can|could|will|would|shall|should|may|might|must|wrote|read|reads|edited|ran|run|runs|exited|exit|failed|fail|fails|passed|pass|exists|exist|missing|found|opened|closed|created|deleted|removed|updated|changed|fixed|built|started|stopped|returned|printed|logged|contains|uses|used|needs|wants|says|said|told|asked|checked|tested|pushed|pulled|merged|committed|cloned|installed|configured|worked|works|working|ready|done|here|there|now|today|already|still|also|only|just|true|false)`;
const WINDOWS_BARE_LOWER_PART = String.raw`(?!${WINDOWS_BARE_PROSE_STOPWORDS}(?![\p{L}\p{N}_'\u2019-]))(?:\p{Ll}\.|[\p{Ll}\p{Lo}](?:${APOSTROPHE_IN_NAME}|[\p{L}\p{N}_-])*)`;
const WINDOWS_BARE_ISOLATED_FIRST = String.raw`(?:\p{L}\.|${USER_SEGMENT}(?<![.!?]))`;
const WINDOWS_BARE_ISOLATED_PART = String.raw`(?:${WINDOWS_BARE_NAME_PART}|${WINDOWS_BARE_LOWER_PART})`;
const WINDOWS_BARE_HARD_END_BODY = String.raw`$|\r\n?|\n|["\x60<>()\[\]{},;|]|['\u2019](?![\p{L}\p{N}])|:(?![/\\])|[.!?](?=$|[\s'"\u2019\x60<>()\[\]{},;:|])|[ \t]+(?:$|\r\n?|\n|[>)\]},;|]|["\x60'\u2019](?=$|[\s>)\]},;:.!?])|:(?![/\\])|[.!?](?=$|[\s'"\u2019\x60<>()\[\]{},;:|]))`;
const WINDOWS_BARE_HARD_END = String.raw`(?=${WINDOWS_BARE_HARD_END_BODY})`;
const WINDOWS_BARE_HARD_END_PART = String.raw`(?:\p{L}\.|[\p{L}\p{N}_](?:${APOSTROPHE_IN_NAME}|[\p{L}\p{N}_-])*(?<![-]))`;
const WINDOWS_BARE_ISOLATED_END = String.raw`(?=${WINDOWS_BARE_HARD_END_BODY}| +(?:[A-Za-z]:[/\\]|(?:${WINDOWS_BARE_PROSE_STOPWORDS}|${WINDOWS_BARE_UPPER_STOPWORDS})(?![\p{L}\p{N}_'\u2019-])))`;
const WINDOWS_SLASH_CONT_SEGMENT = String.raw`(?!${WINDOWS_BARE_PROSE_STOPWORDS}(?![\p{L}\p{N}_'\u2019/\\-])|${WINDOWS_BARE_UPPER_STOPWORDS}(?![\p{L}\p{N}_'\u2019/\\-]))${USER_SEGMENT}`;
const WINDOWS_USER = String.raw`${USER_SEGMENT}(?: +${WINDOWS_SLASH_CONT_SEGMENT})+(?=[/\\])|${WINDOWS_BARE_NAME_PART}(?: +${WINDOWS_BARE_NAME_PART})+(?: +${WINDOWS_BARE_HARD_END_PART}${WINDOWS_BARE_HARD_END}|${WINDOWS_BARE_NAME_BOUNDARY})|${WINDOWS_BARE_ISOLATED_FIRST}(?: +${WINDOWS_BARE_ISOLATED_PART}){0,2} +${WINDOWS_BARE_HARD_END_PART}${WINDOWS_BARE_HARD_END}|${WINDOWS_BARE_ISOLATED_FIRST}(?: +${WINDOWS_BARE_ISOLATED_PART}){1,3}${WINDOWS_BARE_ISOLATED_END}|${USER_SEGMENT}`;
const HOME_PATH_RE = new RegExp(
  `${PATH_START}(?:[A-Za-z]:${PATH_SEPARATOR}[Uu][Ss][Ee][Rr][Ss]${PATH_SEPARATOR}(?:${WINDOWS_USER})|${PATH_SEPARATOR}(?:[Hh][Oo][Mm][Ee]|[Uu][Ss][Ee][Rr][Ss])${PATH_SEPARATOR}${USER_SEGMENT})` +
    `(${PATH_SEPARATOR}${PATH_TAIL})?`,
  "gu",
);
const STANDALONE_HOME_PATH_RE =
  /^(?:file:\/\/(?:\/(?=[A-Za-z]:))?)?(?:[A-Za-z]:[/\\]+Users[/\\]+[^/\\\r\n]+|[/\\]+(?:home|Users)[/\\]+[^/\\\r\n]+)([/\\][^\r\n]*)?$/i;

const QUOTED_HOME_PREFIX_START = String.raw`(?:file://(?:/(?=[A-Za-z]:))?)?`;
const SQ_USER_SEGMENT = String.raw`(?:\\'(?=[\p{L}\p{N}])|(?<=[\p{L}\p{N}])''?(?=[\p{L}\p{N}])|[^/\\'\r\n])+`;
const SQ_REST_CHAR = String.raw`\\'(?=[\p{L}\p{N}])|\\(?!'(?=[\p{L}\p{N}]))|(?<=[\p{L}\p{N}])''?(?=[\p{L}\p{N}])|[^\\'\r\n]`;
const QUOTED_HOME_PATH_PATTERNS: readonly RegExp[] = [
  // Double-quoted paths: allow spaces and apostrophes freely inside "...".
  // Consume a single separator before the tail so unterminated quotes cannot backtrack O(N^2) across separator runs.
  new RegExp(
    `(")(${QUOTED_HOME_PREFIX_START}(?:[A-Za-z]:[/\\\\]+Users[/\\\\]+[^/\\\\"\\r\\n]+|[/\\\\]+(?:home|Users)[/\\\\]+[^/\\\\"\\r\\n]+))((?:[/\\\\][^"\\r\\n]*)?)(")`,
    "giu",
  ),
  // Backtick-quoted paths: allow spaces and apostrophes freely inside `...`.
  new RegExp(
    "(`)" +
      `(${QUOTED_HOME_PREFIX_START}(?:[A-Za-z]:[/\\\\]+Users[/\\\\]+[^/\\\\\`\\r\\n]+|[/\\\\]+(?:home|Users)[/\\\\]+[^/\\\\\`\\r\\n]+))((?:[/\\\\][^\`\\r\\n]*)?)` +
      "(`)",
    "giu",
  ),
  // Single-quoted paths: allow spaces, escaped \', and internal alphanumeric'alphanumeric apostrophes.
  new RegExp(
    `(')(${QUOTED_HOME_PREFIX_START}(?:[A-Za-z]:[/\\\\]+Users[/\\\\]+${SQ_USER_SEGMENT}|[/\\\\]+(?:home|Users)[/\\\\]+${SQ_USER_SEGMENT}))((?:[/\\\\](?:${SQ_REST_CHAR})*)?)(')`,
    "giu",
  ),
];

export function scrubLocalPaths(
  input: string,
  workspaceRoot?: string,
  options?: { standalonePath?: boolean },
): Pick<ScrubResult, "text" | "count"> {
  let text = input;
  let count = 0;

  if (workspaceRoot) {
    const root = normalizePathForMatch(workspaceRoot);
    const isWindowsRoot = /^[a-z]:\//i.test(root) || /^[a-z]:$/i.test(root);
    const flags = isWindowsRoot ? "giu" : "gu";
    const prefix = (root === "/" ? "" : root)
      .split("/")
      .map((part) => part.replace(/[.*+?^${}()|[\]\\]/g, "\\$&"))
      .join(PATH_SEPARATOR);
    // Converting a path relative to the parent of a home directory would expose the username.
    const canContainHomes = /^(?:\/(?:home|Users)?|[a-z]:(?:\/Users)?)$/i.test(root);

    if (prefix) {
      const workspacePath = new RegExp(`${PATH_START}${prefix}${PATH_SEPARATOR}(${PATH_TAIL})`, flags);
      text = text.replace(workspacePath, (full, relativePath: string) => {
        if (canContainHomes && full.search(HOME_PATH_RE) !== -1) {
          return full;
        }
        count += 1;
        return relativePath.replace(/[/\\]+/g, "/");
      });

      if (!canContainHomes) {
        const bareWorkspaceRoot = new RegExp(
          `${PATH_START}${prefix}(?=$|[\\s'"\\x60<>()\\[\\]{},;:|])`,
          flags,
        );
        text = text.replace(bareWorkspaceRoot, () => {
          count += 1;
          return ".";
        });
      }
    }
  }

  // Handle quoted paths first so usernames containing spaces or apostrophes are masked cleanly.
  for (const quotedPattern of QUOTED_HOME_PATH_PATTERNS) {
    text = text.replace(
      quotedPattern,
      (_full, quote: string, _homePrefix: string, rest: string) => {
        count += 1;
        const cleanRest = rest ? rest.replace(/[/\\]+/g, "/") : "";
        return `${quote}[REDACTED:HOME]${cleanRest}${quote}`;
      },
    );
  }

  if (options?.standalonePath) {
    const standaloneMatch = STANDALONE_HOME_PATH_RE.exec(text);
    if (standaloneMatch) {
      count += 1;
      const rest = standaloneMatch[1];
      return {
        text: "[REDACTED:HOME]" + (rest ? rest.replace(/[/\\]+/g, "/") : ""),
        count,
      };
    }
  }

  text = text.replace(HOME_PATH_RE, (_full, rest: string | undefined) => {
    count += 1;
    return "[REDACTED:HOME]" + (rest?.replace(/[/\\]+/g, "/") ?? "");
  });
  return { text, count };
}

export function shannonEntropy(input: string): number {
  if (input.length === 0) {
    return 0;
  }
  const counts = new Map<string, number>();
  for (const ch of input) {
    counts.set(ch, (counts.get(ch) ?? 0) + 1);
  }
  let entropy = 0;
  for (const count of counts.values()) {
    const p = count / input.length;
    entropy -= p * Math.log2(p);
  }
  return entropy;
}

const BASE64_TOKEN_RE = /^[A-Za-z0-9+/]+={0,2}$/;
const TRAILING_FILE_EXT_RE =
  /^\.(?:ts|tsx|js|jsx|mjs|cjs|json|md|txt|ya?ml|toml|html|css|scss|py|go|rs|java|rb|php|sh|sql|xml|csv|svg|png|jpe?g|gif|webp|pdf|lock|map|c|cc|cpp|h|hpp)(?![A-Za-z0-9_-])/i;

const KNOWN_PATH_ROOTS = new Set([
  "src",
  "lib",
  "app",
  "apps",
  "api",
  "pkg",
  "pkgs",
  "packages",
  "package",
  "test",
  "tests",
  "spec",
  "specs",
  "docs",
  "doc",
  "dist",
  "build",
  "out",
  "public",
  "static",
  "assets",
  "components",
  "pages",
  "routes",
  "views",
  "models",
  "controllers",
  "services",
  "utils",
  "helpers",
  "config",
  "configs",
  "scripts",
  "bin",
  "cmd",
  "internal",
  "vendor",
  "modules",
  "plugins",
  "themes",
  "templates",
  "fixtures",
  "examples",
  "demo",
  "demos",
  "tools",
  "infra",
  "deploy",
  "migrations",
  "schemas",
  "types",
  "hooks",
  "store",
  "styles",
  "usr",
  "var",
  "etc",
  "opt",
  "tmp",
  "srv",
  "mnt",
  "dev",
  "proc",
  "sys",
  "root",
  "home",
  "Users",
  "Library",
  "System",
  "Windows",
  "Applications",
  "Volumes",
  "com",
  "org",
  "net",
  "io",
  "gov",
  "edu",
]);

const PATH_LIKE_SEGMENT_RE = /^(?:[a-z]{3,}|v\d+(?:(?:alpha|beta|rc)\d*)?|\d{2,})$/;
const SIMPLE_WORD_SEGMENT_RE = /^(?:[a-z]{2,}\d*|[A-Z]{2,5}\d*|v\d+(?:(?:alpha|beta|rc)\d*)?|\d{2,})$/;

function isAsciiLower(code: number): boolean {
  return code >= 97 && code <= 122;
}

function isAsciiUpper(code: number): boolean {
  return code >= 65 && code <= 90;
}

function isAsciiDigit(code: number): boolean {
  return code >= 48 && code <= 57;
}

/**
 * Single-pass O(n) camelCase / PascalCase / acronym path-segment classifier.
 * Avoids regex backtracking on repeated version/digit runs and avoids `Math.max(...array)` spread.
 */
function isWordLikePathSegment(segment: string): boolean {
  if (SIMPLE_WORD_SEGMENT_RE.test(segment)) {
    return true;
  }

  const n = segment.length;
  if (n < 3) {
    return false;
  }

  let i = 0;
  let wordCount = 0;
  let totalWordChars = 0;
  let maxWordLen = 0;
  let digitGroupCount = 0;

  const recordWord = (len: number) => {
    wordCount += 1;
    totalWordChars += len;
    if (len > maxWordLen) {
      maxWordLen = len;
    }
  };

  // First token: `[a-z]{2,}`, `[A-Z][a-z]+`, or `[A-Z]{2,5}` (followed by `[A-Z][a-z]`, digit, or end).
  const firstCode = segment.charCodeAt(0);
  if (isAsciiLower(firstCode)) {
    let j = 1;
    while (j < n && isAsciiLower(segment.charCodeAt(j))) {
      j += 1;
    }
    if (j < 2) {
      return false;
    }
    recordWord(j);
    i = j;
  } else if (isAsciiUpper(firstCode)) {
    let upperEnd = 1;
    while (upperEnd < n && isAsciiUpper(segment.charCodeAt(upperEnd))) {
      upperEnd += 1;
    }
    if (upperEnd === 1) {
      let wordEnd = 1;
      while (wordEnd < n && isAsciiLower(segment.charCodeAt(wordEnd))) {
        wordEnd += 1;
      }
      if (wordEnd === 1) {
        return false;
      }
      recordWord(wordEnd);
      i = wordEnd;
    } else if (upperEnd < n && isAsciiLower(segment.charCodeAt(upperEnd))) {
      const acronymLen = upperEnd - 1;
      if (acronymLen < 2 || acronymLen > 5) {
        return false;
      }
      recordWord(acronymLen);
      i = upperEnd - 1;
    } else if (upperEnd === n || isAsciiDigit(segment.charCodeAt(upperEnd))) {
      if (upperEnd > 5) {
        return false;
      }
      recordWord(upperEnd);
      i = upperEnd;
    } else {
      return false;
    }
  } else {
    return false;
  }

  // Remaining tokens: `[A-Z][a-z]+`, `[A-Z]{2,5}`, `[Vv]\d+`, `\d+` (before `[A-Z][a-z]` or at end),
  // or trailing `[A-Z]?\d*$`.
  while (i < n) {
    const code = segment.charCodeAt(i);
    if (isAsciiUpper(code)) {
      let upperEnd = i + 1;
      while (upperEnd < n && isAsciiUpper(segment.charCodeAt(upperEnd))) {
        upperEnd += 1;
      }
      const upperLen = upperEnd - i;
      if (upperLen === 1) {
        if (upperEnd < n && isAsciiLower(segment.charCodeAt(upperEnd))) {
          let wordEnd = upperEnd + 1;
          while (wordEnd < n && isAsciiLower(segment.charCodeAt(wordEnd))) {
            wordEnd += 1;
          }
          recordWord(wordEnd - i);
          i = wordEnd;
        } else if (code === 86 && upperEnd < n && isAsciiDigit(segment.charCodeAt(upperEnd))) {
          // Version token `V\d+`
          let digitEnd = upperEnd + 1;
          while (digitEnd < n && isAsciiDigit(segment.charCodeAt(digitEnd))) {
            digitEnd += 1;
          }
          digitGroupCount += 1;
          if (digitGroupCount > 2) {
            return false;
          }
          i = digitEnd;
        } else if (upperEnd === n) {
          // Trailing single uppercase letter `[A-Z]?$`
          i = upperEnd;
        } else if (isAsciiDigit(segment.charCodeAt(upperEnd))) {
          // Trailing `[A-Z]\d*$`
          let digitEnd = upperEnd + 1;
          while (digitEnd < n && isAsciiDigit(segment.charCodeAt(digitEnd))) {
            digitEnd += 1;
          }
          if (digitEnd !== n) {
            return false;
          }
          digitGroupCount += 1;
          if (digitGroupCount > 2) {
            return false;
          }
          i = digitEnd;
        } else {
          return false;
        }
      } else if (upperEnd < n && isAsciiLower(segment.charCodeAt(upperEnd))) {
        const acronymLen = upperLen - 1;
        if (acronymLen < 2 || acronymLen > 5) {
          return false;
        }
        recordWord(acronymLen);
        i = upperEnd - 1;
      } else if (upperEnd === n || isAsciiDigit(segment.charCodeAt(upperEnd))) {
        if (upperLen > 5) {
          return false;
        }
        recordWord(upperLen);
        i = upperEnd;
      } else {
        return false;
      }
    } else if (code === 118 && i + 1 < n && isAsciiDigit(segment.charCodeAt(i + 1))) {
      // Lowercase version token `v\d+`
      let digitEnd = i + 2;
      while (digitEnd < n && isAsciiDigit(segment.charCodeAt(digitEnd))) {
        digitEnd += 1;
      }
      digitGroupCount += 1;
      if (digitGroupCount > 2) {
        return false;
      }
      i = digitEnd;
    } else if (isAsciiDigit(code)) {
      let digitEnd = i + 1;
      while (digitEnd < n && isAsciiDigit(segment.charCodeAt(digitEnd))) {
        digitEnd += 1;
      }
      digitGroupCount += 1;
      if (digitGroupCount > 2) {
        return false;
      }
      if (digitEnd < n) {
        const nextCode = segment.charCodeAt(digitEnd);
        const afterNext = digitEnd + 1 < n ? segment.charCodeAt(digitEnd + 1) : -1;
        if (!(isAsciiUpper(nextCode) && afterNext !== -1 && isAsciiLower(afterNext))) {
          return false;
        }
      }
      i = digitEnd;
    } else {
      return false;
    }
  }

  // Reject alternating 2-char mixed-case noise (e.g. AbCdEfGhIjKl) and overly fragmented chunks.
  if (wordCount === 0 || maxWordLen < 3) {
    return false;
  }
  const avgWordLen = totalWordChars / wordCount;
  return avgWordLen >= 3.0 || (wordCount <= 4 && avgWordLen >= 2.5);
}

function hasHighEntropyNonWordSegments(segments: readonly string[]): {
  suspicious: boolean;
  pathLikeCount: number;
  allWordLike: boolean;
} {
  let pathLikeCount = 0;
  let allWordLike = true;
  let nonWordLikeCombined = "";
  for (const segment of segments) {
    if (PATH_LIKE_SEGMENT_RE.test(segment)) {
      pathLikeCount += 1;
    }
    if (!isWordLikePathSegment(segment)) {
      allWordLike = false;
      if (!PURE_HEX_RE.test(segment)) {
        if (segment.length >= 16 && shannonEntropy(segment) >= 3.8) {
          return { suspicious: true, pathLikeCount, allWordLike };
        }
        nonWordLikeCombined += segment;
      }
    }
  }
  if (nonWordLikeCombined.length >= 16 && shannonEntropy(nonWordLikeCombined) >= 3.8) {
    return { suspicious: true, pathLikeCount, allWordLike };
  }
  return { suspicious: false, pathLikeCount, allWordLike };
}

function isLikelyPathWithSlashes(token: string, trailingText: string, precededByDot: boolean): boolean {
  // Standard Base64 uses only [A-Za-z0-9+/] (with optional trailing `=`); tokens with `-` or `_`
  // alongside `/` are paths or URLs rather than standard Base64 secrets.
  if (!BASE64_TOKEN_RE.test(token)) {
    return true;
  }
  if (TRAILING_FILE_EXT_RE.test(trailingText)) {
    return true;
  }
  // Explicit Base64 padding without a trailing file extension is a strong non-path signal.
  if (token.endsWith("=")) {
    return false;
  }
  // Internal consecutive slashes (e.g. Base64 `//`) are not normal relative paths.
  if (token.slice(1).includes("//")) {
    return false;
  }

  const segments = token.split("/").filter(Boolean);
  if (segments.length === 0) {
    return true;
  }
  // A single non-empty segment surrounded by multiple slashes (e.g. `//.../` in Base64) is not a path.
  if (segments.length === 1 && (token.match(/\//g)?.length ?? 0) >= 2) {
    return false;
  }
  const firstSegment = segments[0]!;
  // URL paths immediately after a hostname dot (e.g. `example.com/api/...`, `app.internal/...`).
  if (precededByDot && /^[a-z]{2,12}$/.test(firstSegment)) {
    return true;
  }

  // Evaluate high-entropy non-word-like segments BEFORE granting KNOWN_PATH_ROOTS exemption,
  // so Base64 secrets starting with a known root (e.g. `src/def/GhIjKlMnOpQrStUvWxYzABCD`)
  // are never mistaken for benign source paths.
  const analysis = hasHighEntropyNonWordSegments(segments);
  if (analysis.suspicious) {
    return false;
  }
  if (KNOWN_PATH_ROOTS.has(firstSegment)) {
    return true;
  }

  return analysis.pathLikeCount >= 2 || analysis.allWordLike;
}

function isLikelySecretHighEntropy(token: string, trailingText = "", precededByDot = false): boolean {
  if (token.length < 28) {
    return false;
  }
  if (UUID_RE.test(token) || PURE_HEX_RE.test(token)) {
    return false;
  }
  // Avoid flagging genuine file/URL paths (e.g. src/components/SomethingLong/index.ts,
  // clientV2/BuildOutput2026/ReleaseCandidate3), while still catching standard Base64 secrets
  // containing slashes even when unpadded or digit-free.
  if (token.includes("/") && isLikelyPathWithSlashes(token, trailingText, precededByDot)) {
    return false;
  }
  // Avoid flagging unspaced `+` identifier expressions like `firstVariableName+secondVariableName`.
  if (!token.includes("/") && token.includes("+") && !token.endsWith("=")) {
    const plusParts = token.split("+").filter(Boolean);
    if (plusParts.length >= 2 && plusParts.every(isWordLikePathSegment)) {
      return false;
    }
  }
  // Require mixed case plus either digits or a standard Base64 symbol (`+`, `/`, `=`) so
  // plain camelCase / snake_case identifiers with no digits are never flagged, while
  // digit-free Base64 secrets (e.g. containing `/` or `+`) are still caught.
  const hasLower = /[a-z]/.test(token);
  const hasUpper = /[A-Z]/.test(token);
  const hasDigit = /\d/.test(token);
  const hasBase64Symbol = BASE64_TOKEN_RE.test(token) && /[+/=]/.test(token);
  if (!hasLower || !hasUpper || (!hasDigit && !hasBase64Symbol)) {
    return false;
  }
  const minEntropy = hasDigit ? 3.8 : 4.0;
  return shannonEntropy(token) >= minEntropy;
}

function redactJsonSecretFields(input: string): { text: string; count: number } {
  JSON_SECRET_FIELD_PREFIX_RE.lastIndex = 0;
  let match = JSON_SECRET_FIELD_PREFIX_RE.exec(input);
  if (!match) {
    return { text: input, count: 0 };
  }

  const parts: string[] = [];
  let cursor = 0;
  let count = 0;

  while (match) {
    const valueStart = match.index + match[0].length;
    let i = valueStart;
    let crossedNewline = false;
    let prevLineEnd = input.length;
    let lineStart = valueStart;
    let quotesSeenOnLine = 0;
    let closeQuoteIdx = -1;
    let boundaryStopIdx = -1;

    while (i < input.length) {
      const ch = input[i]!;
      if (ch === "\\") {
        if (i + 1 < input.length) {
          const next = input[i + 1]!;
          if (next === "\r") {
            prevLineEnd = i + 1;
            crossedNewline = true;
            quotesSeenOnLine = 0;
            if (i + 2 < input.length && input[i + 2] === "\n") {
              lineStart = i + 3;
              i += 3;
            } else {
              lineStart = i + 2;
              i += 2;
            }
            continue;
          }
          if (next === "\n") {
            prevLineEnd = i + 1;
            crossedNewline = true;
            quotesSeenOnLine = 0;
            lineStart = i + 2;
            i += 2;
            continue;
          }
          i += 2;
          continue;
        }
        i += 1;
        continue;
      }
      if (ch === "\r") {
        prevLineEnd = i;
        crossedNewline = true;
        quotesSeenOnLine = 0;
        if (i + 1 < input.length && input[i + 1] === "\n") {
          lineStart = i + 2;
          i += 2;
        } else {
          lineStart = i + 1;
          i += 1;
        }
        continue;
      }
      if (ch === "\n") {
        prevLineEnd = i;
        crossedNewline = true;
        quotesSeenOnLine = 0;
        lineStart = i + 1;
        i += 1;
        continue;
      }
      if (ch === '"') {
        if (crossedNewline) {
          const checkKvOpenPrefix = quotesSeenOnLine <= 2;
          const trailingMode = quotesSeenOnLine === 0 ? "log_field" : "strict";
          if (
            isValidMultilineQuoteClose(
              input,
              i,
              lineStart,
              '"',
              input.length,
              checkKvOpenPrefix,
              trailingMode,
            )
          ) {
            closeQuoteIdx = i;
            break;
          }
          if (isQuotedKeyStartAt(input, i, '"')) {
            const linePrefix = input.slice(lineStart, i);
            boundaryStopIdx = JSON_KEY_LINE_PREFIX_RE.test(linePrefix) ? prevLineEnd : i;
            break;
          }
          if (checkKvOpenPrefix && LINE_KV_SECRET_OPEN_QUOTE_RE.test(input.slice(lineStart, i))) {
            boundaryStopIdx = prevLineEnd;
            break;
          }
          // Stray unescaped quote inside an unclosed multiline secret; keep scanning.
          quotesSeenOnLine += 1;
          i += 1;
          continue;
        }
        if (!isQuotedKeyStartAt(input, i, '"')) {
          closeQuoteIdx = i;
        }
        break;
      }
      i += 1;
    }

    let valueEnd: number;
    let nextSearchIdx: number;
    let suffix: string;
    if (closeQuoteIdx !== -1) {
      valueEnd = closeQuoteIdx;
      nextSearchIdx = closeQuoteIdx + 1;
      suffix = '"';
    } else if (!crossedNewline && i < input.length && input[i] === '"') {
      valueEnd = i;
      nextSearchIdx = i;
      suffix = "";
    } else if (boundaryStopIdx !== -1) {
      valueEnd = boundaryStopIdx;
      nextSearchIdx = boundaryStopIdx;
      suffix = "";
    } else {
      // Unclosed/truncated multiline secret reaching EOF: fail closed and redact through end of input.
      valueEnd = input.length;
      nextSearchIdx = input.length;
      suffix = "";
    }

    const value = input.slice(valueStart, valueEnd);
    if (value && !ALREADY_REDACTED_EXACT_RE.test(value)) {
      parts.push(input.slice(cursor, valueStart), "[REDACTED:SECRET]", suffix);
      cursor = nextSearchIdx;
      count += 1;
    }

    JSON_SECRET_FIELD_PREFIX_RE.lastIndex = nextSearchIdx;
    match = JSON_SECRET_FIELD_PREFIX_RE.exec(input);
  }

  if (count === 0) {
    return { text: input, count: 0 };
  }
  parts.push(input.slice(cursor));
  return { text: parts.join(""), count };
}

export function scrubPii(input: string): ScrubResult {
  if (!input) {
    return { text: input, count: 0, categories: [] };
  }

  let text = input;
  let count = 0;
  const categories = new Set<RedactionCategory>();

  const emailResult = scrubEmails(text);
  if (emailResult.count > 0) {
    text = emailResult.text;
    count += emailResult.count;
    categories.add("pii_email");
  }

  text = text.replace(PHONE_RE, () => {
    count += 1;
    categories.add("pii_phone");
    return "[REDACTED:PHONE]";
  });

  return {
    text,
    count,
    categories: Array.from(categories),
  };
}

export function scrubSecretsAndPii(input: string, options: ScrubOptions = {}): ScrubResult {
  if (!input) {
    return { text: input, count: 0, categories: [] };
  }

  const redactPii = options.redactPii ?? true;
  const redactHighEntropy = options.redactHighEntropy ?? true;

  let text = input;
  let count = 0;
  const categories = new Set<RedactionCategory>();

  const record = (category: RedactionCategory, n = 1) => {
    if (n > 0) {
      count += n;
      categories.add(category);
    }
  };

  const privateKeys = scanPrivateKeyBlocks(text);
  text = privateKeys.text;
  record("private_key", privateKeys.completeCount);

  const connResult = scrubConnectionStrings(text);
  text = connResult.text;
  record("connection_string", connResult.count);

  text = text.replace(BEARER_TOKEN_RE, (_m, prefix: string, token: string) => {
    if (token.startsWith(ALREADY_REDACTED_PREFIX)) {
      return `${prefix}${token}`;
    }
    record("bearer_token");
    return `${prefix}[REDACTED:BEARER]`;
  });

  text = text.replace(JWT_RE, () => {
    record("jwt");
    return "[REDACTED:JWT]";
  });

  for (const pattern of API_KEY_PATTERNS) {
    text = text.replace(pattern, () => {
      record("api_key");
      return "[REDACTED:API_KEY]";
    });
  }

  const jsonSecrets = redactJsonSecretFields(text);
  text = jsonSecrets.text;
  record("secret_field", jsonSecrets.count);

  const yamlBlockResult = scrubYamlBlockScalars(text);
  text = yamlBlockResult.text;
  record("secret_field", yamlBlockResult.count);

  const kvResult = scrubKvSecretFields(text);
  text = kvResult.text;
  record("secret_field", kvResult.count);

  if (options.redactLocalPaths ?? true) {
    const localPaths = scrubLocalPaths(text, options.workspaceRoot, {
      standalonePath: options.standalonePath,
    });
    text = localPaths.text;
    record("local_path", localPaths.count);
  }

  if (redactPii) {
    const pii = scrubPii(text);
    text = pii.text;
    if (pii.count > 0) {
      count += pii.count;
      for (const category of pii.categories) {
        categories.add(category);
      }
    }
  }

  if (redactHighEntropy) {
    text = text.replace(HIGH_ENTROPY_TOKEN_RE, (full, token: string, offset: number, source: string) => {
      const trailingText = source.slice(offset + full.length, offset + full.length + 12);
      const redactSegments = (): string | null => {
        if (!token.includes("/")) {
          return null;
        }
        const segments = token.split("/");
        let segmentHits = 0;
        const scrubbed = segments.map((segment, idx) => {
          const segTrailing = idx === segments.length - 1 ? trailingText : "";
          if (isLikelySecretHighEntropy(segment, segTrailing)) {
            segmentHits += 1;
            return "[REDACTED:HIGH_ENTROPY]";
          }
          return segment;
        });
        if (segmentHits > 0) {
          record("high_entropy", segmentHits);
          return scrubbed.join("/");
        }
        return null;
      };

      const precededByDot = offset > 0 && source[offset - 1] === ".";
      // When immediately preceded by `.` (e.g. `discord.com/api/webhooks/...`), or for a
      // root-relative path under a known root (e.g. `/api/webhooks/<id>/<secret>`) whose other
      // segments are benign, prefer redacting individual secret segments so the URL remains readable.
      if (precededByDot) {
        const segmentResult = redactSegments();
        if (segmentResult !== null) {
          return segmentResult;
        }
      } else if (token.startsWith("/") && !token.slice(1).includes("//") && !token.endsWith("=")) {
        const nonEmpty = token.split("/").filter(Boolean);
        if (nonEmpty.length >= 2 && KNOWN_PATH_ROOTS.has(nonEmpty[0]!)) {
          const remaining = nonEmpty.filter((seg, idx) => {
            const segTrailing = idx === nonEmpty.length - 1 ? trailingText : "";
            return !isLikelySecretHighEntropy(seg, segTrailing);
          });
          if (remaining.length < nonEmpty.length && !hasHighEntropyNonWordSegments(remaining).suspicious) {
            const segmentResult = redactSegments();
            if (segmentResult !== null) {
              return segmentResult;
            }
          }
        }
      }

      if (isLikelySecretHighEntropy(token, trailingText, precededByDot)) {
        record("high_entropy");
        return "[REDACTED:HIGH_ENTROPY]";
      }

      const segmentResult = redactSegments();
      if (segmentResult !== null) {
        return segmentResult;
      }

      return full;
    });
  }

  return {
    text,
    count,
    categories: Array.from(categories),
  };
}
