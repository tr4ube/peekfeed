import {
  PRIVATE_KEY_END_SOURCE,
  SECRET_FIELD_KEY_PATTERN,
  scanPrivateKeyBlocks,
  scrubSecretsAndPii,
} from "../security/scrubber.ts";

const ANSI_ESCAPE_RE = new RegExp(
  [
    // OSC (7-bit ESC ] or 8-bit C1 0x9d) terminated by BEL, ST (ESC \ or 0x9c), or end/next ESC
    "(?:\\x1b\\]|\\x9d)[^\\x07\\x1b\\x9c]*(?:\\x07|\\x1b\\\\|\\x9c)?",
    // DCS / SOS / PM / APC (7-bit ESC P/X/^/_ or 8-bit C1 0x90/0x98/0x9e/0x9f) terminated by ST or end/next ESC
    "(?:\\x1b[PX^_]|[\\x90\\x98\\x9e\\x9f])[^\\x1b\\x9c]*(?:\\x1b\\\\|\\x9c)?",
    // CSI (7-bit ESC [ or 8-bit C1 0x9b): parameter bytes, intermediate bytes, final byte
    "(?:\\x1b\\[|\\x9b)[\\x30-\\x3f]*[\\x20-\\x2f]*[\\x40-\\x7e]?",
    // nF sequences (ESC + intermediate bytes + optional final byte) and 2-byte ESC sequences
    "\\x1b(?:[\\x20-\\x2f]+[\\x30-\\x7e]?|[\\x30-\\x7e])",
  ].join("|"),
  "g",
);

const NON_NEWLINE_CONTROL_RE = /[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f]/g;

const AUTH_HEADER_NAME_PATTERN =
  "(?:(?:proxy-)?authorization|cookie|set-cookie|api[-_]?key|x-[a-z0-9-]*(?:auth|token|key|secret|signature|sig|credential|session|cookie)[a-z0-9-]*)";

const JSON_AUTH_HEADER_RE = new RegExp(
  `("${AUTH_HEADER_NAME_PATTERN}"\\s*:\\s*")([^"\\\\]*(?:\\\\.[^"\\\\]*)*)(")`,
  "gi",
);

const DQ_AUTH_HEADER_RE = new RegExp(
  `(")(${AUTH_HEADER_NAME_PATTERN})\\s*:\\s*([^"\\\\\\r\\n]*(?:\\\\.[^"\\\\\\r\\n]*)*)(")`,
  "gi",
);

const SQ_AUTH_HEADER_RE = new RegExp(
  `(')(${AUTH_HEADER_NAME_PATTERN})\\s*:\\s*([^'\\\\\\r\\n]*(?:\\\\.[^'\\\\\\r\\n]*)*)(')`,
  "gi",
);

const UNQUOTED_AUTH_HEADER_RE = new RegExp(
  `(?<![A-Za-z0-9_-])(${AUTH_HEADER_NAME_PATTERN})\\s*:\\s*(?!\\[REDACTED:)([^\\r\\n]+)`,
  "gi",
);

const SENSITIVE_KV_PARAM_RE =
  /((?:^|[?&,\s"'({\[;])(?:[A-Za-z0-9_-]*[-_])?(?:token|secret|password|passwd|pwd|api[-_]?key|signature|sig|credential|auth|authorization|cookie|session|access[-_]?key|private[-_]?key|sas)\s*[=:]\s*)(?!\[REDACTED:)([^\s&"'`,;}\])<>]+)/gi;

const SHORT_BEARER_RE = /\b(Bearer\s+)(?!\[REDACTED:)([^\s"'`,;}\])<>]+)/gi;

export interface TunnelDiagnosticStream {
  text: string;
  truncated?: boolean;
}

export interface RedactTunnelOutputOptions {
  /**
   * Set true when the captured log buffer dropped an earlier prefix (e.g. `.slice(-N)`),
   * so any partial leading line whose header/URL prefix may have been cut off is discarded.
   */
  truncated?: boolean;
}

interface OuterDelimiterState {
  square: number;
  paren: number;
  brace: number;
  doubleQuote: boolean;
  singleQuote: boolean;
}

const PEM_TAIL_CHARS = 160;
const DISCARD_TAIL_CHARS = 256;
const PRIVATE_KEY_END_RE = new RegExp(PRIVATE_KEY_END_SOURCE);
const OPEN_JSON_SECRET_STRING_RE = new RegExp(
  `("(?:${AUTH_HEADER_NAME_PATTERN}|${SECRET_FIELD_KEY_PATTERN})"\\s*:\\s*")([^"\\\\]*(?:\\\\[\\s\\S][^"\\\\]*)*\\\\?)$`,
  "i",
);
const OPEN_JSON_SECRET_KEY_COLON_LINE_RE = new RegExp(
  `"(?:${AUTH_HEADER_NAME_PATTERN}|${SECRET_FIELD_KEY_PATTERN})"\\s*:\\s*\\n$`,
  "i",
);
const YAML_SECRET_KEY_SOURCE = `(?:${AUTH_HEADER_NAME_PATTERN}|${SECRET_FIELD_KEY_PATTERN})`;
const YAML_BLOCK_SCALAR_IND_SOURCE = String.raw`[|>](?:[+-][1-9]|[1-9][+-]|[+-]|[1-9])?`;
const YAML_VERBATIM_TAG_SOURCE = String.raw`!<[^>\s]+>`;
const YAML_NON_VERBATIM_PROP_SOURCE = String.raw`(?:![^\s,\[\]{}<>]*|&[^\s,\[\]{}]+)`;
const YAML_NODE_PROPS_PREFIX_SOURCE = String.raw`(?:${YAML_VERBATIM_TAG_SOURCE}[ \t]*|${YAML_NON_VERBATIM_PROP_SOURCE}[ \t]+){0,2}`;
const YAML_NODE_PROP_PAIR_SOURCE = String.raw`(?:${YAML_VERBATIM_TAG_SOURCE}(?:[ \t]*(?:${YAML_VERBATIM_TAG_SOURCE}|${YAML_NON_VERBATIM_PROP_SOURCE}))?|${YAML_NON_VERBATIM_PROP_SOURCE}(?:[ \t]+(?:${YAML_VERBATIM_TAG_SOURCE}|${YAML_NON_VERBATIM_PROP_SOURCE}))?)`;
const YAML_BLOCK_SCALAR_VALUE_REST_RE = new RegExp(
  `^${YAML_NODE_PROPS_PREFIX_SOURCE}${YAML_BLOCK_SCALAR_IND_SOURCE}(?:[ \\t]+#[^\\r\\n]*)?[ \\t]*$`,
);
const YAML_NEXT_LINE_BLOCK_SCALAR_RE = new RegExp(
  `^[ \\t]+${YAML_NODE_PROPS_PREFIX_SOURCE}${YAML_BLOCK_SCALAR_IND_SOURCE}(?:[ \\t]+#[^\\r\\n]*)?[ \\t]*$`,
);
const YAML_NEXT_LINE_PROPERTY_ONLY_RE = new RegExp(
  `^[ \\t]+${YAML_NODE_PROP_PAIR_SOURCE}(?:[ \\t]+#[^\\r\\n]*)?[ \\t]*$`,
);
const YAML_LINE_PREFIX_RE = /^[ \t]*(?:-[ \t]+)*$/;
const SECRET_FIELD_KEY_EXACT_RE = new RegExp(`^${SECRET_FIELD_KEY_PATTERN}$`, "i");
const ALREADY_REDACTED_LINE_RE = /^\[REDACTED:[A-Z0-9_]+\]$/;
const YAML_SECRET_HEADER_AFTER_INDENT_RE = new RegExp(
  `^(?:-[ \\t]+)*${YAML_NODE_PROPS_PREFIX_SOURCE}(?:${YAML_SECRET_KEY_SOURCE}|"${YAML_SECRET_KEY_SOURCE}"|'${YAML_SECRET_KEY_SOURCE}')[ \\t]*([:=])`,
  "i",
);
const OPEN_YAML_SECRET_LINE_RE = new RegExp(
  `(?:(?<![A-Za-z0-9_-])${YAML_SECRET_KEY_SOURCE}|"${YAML_SECRET_KEY_SOURCE}"|'${YAML_SECRET_KEY_SOURCE}')[ \\t]*(?:=[ \\t]*|:(?:[ \\t]*${YAML_NODE_PROPS_PREFIX_SOURCE}(${YAML_BLOCK_SCALAR_IND_SOURCE})(?:[ \\t]+#[^\\n]*)?[ \\t]*|[ \\t]*${YAML_NODE_PROP_PAIR_SOURCE}(?:[ \\t]+#[^\\n]*)?[ \\t]*|[ \\t]+#[^\\n]*|[ \\t]*))\\n$`,
  "i",
);

const CURL_NO_ARG_SHORT_FLAGS = new Set([
  "a",
  "q",
  "f",
  "G",
  "g",
  "I",
  "0",
  "k",
  "4",
  "6",
  "j",
  "l",
  "L",
  "M",
  "n",
  ":",
  "N",
  "Z",
  "#",
  "p",
  "J",
  "O",
  "R",
  "S",
  "i",
  "s",
  "2",
  "3",
  "1",
  "B",
  "v",
  "V",
]);

function isAsciiLetter(code: number): boolean {
  return (code >= 0x41 && code <= 0x5a) || (code >= 0x61 && code <= 0x7a);
}

function isUrlSchemeChar(code: number): boolean {
  return (
    isAsciiLetter(code) ||
    (code >= 0x30 && code <= 0x39) ||
    code === 0x2b /* + */ ||
    code === 0x2d /* - */ ||
    code === 0x2e /* . */
  );
}

function isWordChar(code: number): boolean {
  return isAsciiLetter(code) || (code >= 0x30 && code <= 0x39) || code === 0x5f /* _ */;
}

function isWhitespaceCode(code: number): boolean {
  return (
    code === 0x20 ||
    code === 0x09 ||
    code === 0x0a ||
    code === 0x0d ||
    code === 0x0b ||
    code === 0x0c ||
    (code > 0x7f && /\s/.test(String.fromCharCode(code)))
  );
}

function isUrlHardStopCode(code: number, stopOnSingleQuote = false): boolean {
  return (
    isWhitespaceCode(code) ||
    code === 0x22 /* " */ ||
    (stopOnSingleQuote && code === 0x27 /* ' */) ||
    code === 0x60 /* ` */ ||
    code === 0x3c /* < */ ||
    code === 0x3e /* > */
  );
}

function isRelativeUrlBoundary(code: number): boolean {
  return (
    isWhitespaceCode(code) ||
    code === 0x22 /* " */ ||
    code === 0x27 /* ' */ ||
    code === 0x28 /* ( */ ||
    code === 0x5b /* [ */ ||
    code === 0x7b /* { */ ||
    code === 0x3c /* < */ ||
    code === 0x60 /* ` */
  );
}

function updateOuterDelimiters(
  text: string,
  from: number,
  to: number,
  state: OuterDelimiterState,
): void {
  for (let i = from; i < to; i += 1) {
    const code = text.charCodeAt(i);
    if (code === 0x0a /* \n */ || code === 0x0d /* \r */) {
      state.square = 0;
      state.paren = 0;
      state.brace = 0;
      state.doubleQuote = false;
      state.singleQuote = false;
    } else if (state.doubleQuote && code === 0x5c /* \ */ && i + 1 < to) {
      i += 1;
    } else if (code === 0x22 /* " */ && !state.singleQuote) {
      state.doubleQuote = !state.doubleQuote;
    } else if (code === 0x27 /* ' */) {
      if (state.singleQuote) {
        state.singleQuote = false;
      } else if (i === 0 || !isWordChar(text.charCodeAt(i - 1))) {
        state.singleQuote = true;
      }
    } else if (code === 0x5b /* [ */) {
      state.square += 1;
    } else if (code === 0x5d /* ] */) {
      if (state.square > 0) state.square -= 1;
    } else if (code === 0x28 /* ( */) {
      state.paren += 1;
    } else if (code === 0x29 /* ) */) {
      if (state.paren > 0) state.paren -= 1;
    } else if (code === 0x7b /* { */) {
      state.brace += 1;
    } else if (code === 0x7d /* } */) {
      if (state.brace > 0) state.brace -= 1;
    }
  }
}

function isTrailingWrapperPunctuation(code: number): boolean {
  return (
    code === 0x3a /* : */ ||
    code === 0x2c /* , */ ||
    code === 0x3b /* ; */ ||
    code === 0x2e /* . */ ||
    code === 0x21 /* ! */
  );
}

/**
 * Linear-time URL token scanner that keeps balanced `[...]`, `(...)`, and `{...}` inside
 * IPv6 hosts, paths, queries, and fragments (e.g. `https://[::1]/?item[]=dummy#frag`).
 * Inside a query (`?`) or fragment (`#`), unmatched closing wrappers (`)`, `]`, `}`) do not
 * stop the scan early when URL-like characters continue after them; only trailing wrapper
 * punctuation at the end of the token is trimmed back.
 */
function scanUrlTokenEnd(
  text: string,
  start: number,
  outer: OuterDelimiterState,
  startInQueryOrFragment = false,
  stopOnSingleQuote = false,
): number {
  const len = text.length;
  let innerSquare = 0;
  let innerParen = 0;
  let innerBrace = 0;
  let inQueryOrFragment = startInQueryOrFragment;
  let trailingEnd = -1;
  let i = start;

  while (i < len) {
    const code = text.charCodeAt(i);
    if (isUrlHardStopCode(code, stopOnSingleQuote)) {
      break;
    }

    if (code === 0x3f /* ? */ || code === 0x23 /* # */) {
      inQueryOrFragment = true;
      trailingEnd = -1;
    } else if (code === 0x5b /* [ */) {
      innerSquare += 1;
      trailingEnd = -1;
    } else if (code === 0x5d /* ] */) {
      if (innerSquare > 0) {
        innerSquare -= 1;
        trailingEnd = -1;
      } else if (!inQueryOrFragment && outer.square > 0) {
        break;
      } else if (trailingEnd === -1) {
        trailingEnd = i;
      }
    } else if (code === 0x28 /* ( */) {
      innerParen += 1;
      trailingEnd = -1;
    } else if (code === 0x29 /* ) */) {
      if (innerParen > 0) {
        innerParen -= 1;
        trailingEnd = -1;
      } else if (!inQueryOrFragment && outer.paren > 0) {
        break;
      } else if (trailingEnd === -1) {
        trailingEnd = i;
      }
    } else if (code === 0x7b /* { */) {
      innerBrace += 1;
      trailingEnd = -1;
    } else if (code === 0x7d /* } */) {
      if (innerBrace > 0) {
        innerBrace -= 1;
        trailingEnd = -1;
      } else if (!inQueryOrFragment && outer.brace > 0) {
        break;
      } else if (trailingEnd === -1) {
        trailingEnd = i;
      }
    } else if (trailingEnd === -1 || !isTrailingWrapperPunctuation(code)) {
      trailingEnd = -1;
    }

    i += 1;
  }

  return trailingEnd !== -1 ? trailingEnd : i;
}

function scrubUrlToken(scheme: string, rest: string): string {
  const hashIdx = rest.indexOf("#");
  const hasHash = hashIdx !== -1;
  const beforeHash = hasHash ? rest.slice(0, hashIdx) : rest;

  const queryIdx = beforeHash.indexOf("?");
  const hasQuery = queryIdx !== -1;
  const beforeQuery = hasQuery ? beforeHash.slice(0, queryIdx) : beforeHash;

  const slashIdx = beforeQuery.indexOf("/");
  const authority = slashIdx === -1 ? beforeQuery : beforeQuery.slice(0, slashIdx);
  const pathPart = slashIdx === -1 ? "" : beforeQuery.slice(slashIdx);

  const atIdx = authority.lastIndexOf("@");
  const scrubbedAuthority =
    atIdx === -1 ? authority : `[REDACTED:CREDENTIALS]@${authority.slice(atIdx + 1)}`;

  const queryPart = hasQuery ? "?[REDACTED:QUERY]" : "";
  const fragmentPart = hasHash ? "#[REDACTED:FRAGMENT]" : "";
  return `${scheme}${scrubbedAuthority}${pathPart}${queryPart}${fragmentPart}`;
}

function redactUrlTokens(text: string): string {
  const firstSep = text.indexOf("://");
  if (firstSep === -1) {
    return text;
  }

  const outer: OuterDelimiterState = {
    square: 0,
    paren: 0,
    brace: 0,
    doubleQuote: false,
    singleQuote: false,
  };
  const parts: string[] = [];
  let cursor = 0;
  let sepIdx = firstSep;

  while (sepIdx !== -1) {
    let schemeStart = sepIdx;
    while (schemeStart > cursor && isUrlSchemeChar(text.charCodeAt(schemeStart - 1))) {
      schemeStart -= 1;
    }
    while (schemeStart < sepIdx && !isAsciiLetter(text.charCodeAt(schemeStart))) {
      schemeStart += 1;
    }

    const restStart = sepIdx + 3;
    const hasValidScheme =
      schemeStart < sepIdx && (schemeStart === 0 || !isWordChar(text.charCodeAt(schemeStart - 1)));

    if (!hasValidScheme) {
      updateOuterDelimiters(text, cursor, restStart, outer);
      parts.push(text.slice(cursor, restStart));
      cursor = restStart;
      sepIdx = text.indexOf("://", cursor);
      continue;
    }

    updateOuterDelimiters(text, cursor, schemeStart, outer);
    const stopOnSingleQuote =
      outer.singleQuote || (schemeStart > 0 && text.charCodeAt(schemeStart - 1) === 0x27 /* ' */);
    const end = scanUrlTokenEnd(text, restStart, outer, false, stopOnSingleQuote);
    if (end === restStart) {
      parts.push(text.slice(cursor, restStart));
      cursor = restStart;
      sepIdx = text.indexOf("://", cursor);
      continue;
    }

    parts.push(text.slice(cursor, schemeStart));
    parts.push(scrubUrlToken(text.slice(schemeStart, restStart), text.slice(restStart, end)));
    cursor = end;
    sepIdx = text.indexOf("://", cursor);
  }

  if (cursor < text.length) {
    parts.push(text.slice(cursor));
  }
  return parts.join("");
}

interface RedactionEdit {
  start: number;
  end: number;
  replacement: string;
}

export function redactRelativeUrlQueries(text: string, edits?: RedactionEdit[]): string {
  const firstQ = text.indexOf("?");
  if (firstQ === -1) {
    return text;
  }

  const outer: OuterDelimiterState = {
    square: 0,
    paren: 0,
    brace: 0,
    doubleQuote: false,
    singleQuote: false,
  };
  const parts: string[] = [];
  let cursor = 0;
  let qIdx = firstQ;

  while (qIdx !== -1) {
    let tokStart = qIdx;
    while (tokStart > cursor) {
      const code = text.charCodeAt(tokStart - 1);
      if (isUrlHardStopCode(code, false) || code === 0x3f /* ? */ || code === 0x23 /* # */) {
        break;
      }
      if (
        (code === 0x5b /* [ */ ||
          code === 0x28 /* ( */ ||
          code === 0x7b /* { */ ||
          code === 0x27 /* ' */) &&
        tokStart < qIdx &&
        text.charCodeAt(tokStart) === 0x2f /* / */
      ) {
        break;
      }
      tokStart -= 1;
    }

    const isRelativePath =
      tokStart < qIdx &&
      text.charCodeAt(tokStart) === 0x2f /* / */ &&
      (tokStart === 0 || isRelativeUrlBoundary(text.charCodeAt(tokStart - 1)));

    if (!isRelativePath) {
      const next = qIdx + 1;
      updateOuterDelimiters(text, cursor, next, outer);
      parts.push(text.slice(cursor, next));
      cursor = next;
      qIdx = text.indexOf("?", cursor);
      continue;
    }

    updateOuterDelimiters(text, cursor, tokStart, outer);
    const stopOnSingleQuote =
      outer.singleQuote || (tokStart > 0 && text.charCodeAt(tokStart - 1) === 0x27 /* ' */);
    const queryStart = qIdx + 1;
    const end = scanUrlTokenEnd(text, queryStart, outer, true, stopOnSingleQuote);
    if (end === queryStart) {
      updateOuterDelimiters(text, tokStart, queryStart, outer);
      parts.push(text.slice(cursor, queryStart));
      cursor = queryStart;
      qIdx = text.indexOf("?", cursor);
      continue;
    }

    const tail = text.slice(queryStart, end);
    const replacement = tail.includes("#")
      ? "[REDACTED:QUERY]#[REDACTED:FRAGMENT]"
      : "[REDACTED:QUERY]";

    parts.push(text.slice(cursor, queryStart), replacement);
    edits?.push({ start: queryStart, end, replacement });
    cursor = end;
    qIdx = text.indexOf("?", cursor);
  }

  if (cursor < text.length) {
    parts.push(text.slice(cursor));
  }
  return parts.join("");
}

function isHorizontalWhitespace(code: number): boolean {
  return code === 0x20 /* space */ || code === 0x09 /* \t */;
}

function isCliPrefixBoundary(code: number): boolean {
  return (
    isWhitespaceCode(code) ||
    code === 0x3b /* ; */ ||
    code === 0x7c /* | */ ||
    code === 0x26 /* & */ ||
    code === 0x28 /* ( */ ||
    code === 0x5b /* [ */ ||
    code === 0x2c /* , */ ||
    code === 0x7b /* { */
  );
}

function isShellArgDelimiter(code: number): boolean {
  return (
    isWhitespaceCode(code) ||
    code === 0x3b /* ; */ ||
    code === 0x7c /* | */ ||
    code === 0x26 /* & */ ||
    code === 0x28 /* ( */ ||
    code === 0x29 /* ) */ ||
    code === 0x3c /* < */ ||
    code === 0x3e /* > */
  );
}

function isOuterQuotedContinuation(code: number, inArray: boolean, inObject: boolean): boolean {
  if (isShellArgDelimiter(code)) {
    return false;
  }
  if ((inArray || inObject) && code === 0x2c /* , */) {
    return false;
  }
  if (inArray && code === 0x5d /* ] */) {
    return false;
  }
  if (inObject && code === 0x7d /* } */) {
    return false;
  }
  return true;
}

function shellLineContinuationLen(text: string, idx: number): number {
  if (idx + 1 >= text.length || text.charCodeAt(idx) !== 0x5c /* \ */) {
    return 0;
  }
  const next = text.charCodeAt(idx + 1);
  if (next === 0x0a /* \n */) {
    return 2;
  }
  if (next === 0x0d /* \r */) {
    return idx + 2 < text.length && text.charCodeAt(idx + 2) === 0x0a /* \n */ ? 3 : 2;
  }
  return 0;
}

function skipShellLineContinuations(text: string, start: number): number {
  let i = start;
  while (i < text.length) {
    const contLen = shellLineContinuationLen(text, i);
    if (contLen === 0) {
      break;
    }
    i += contLen;
  }
  return i;
}

function skipShellArgSeparator(
  text: string,
  start: number,
): { end: number; sawWhitespace: boolean; endedWithBackslash: boolean } {
  const len = text.length;
  let i = start;
  let sawWhitespace = false;
  while (i < len) {
    const code = text.charCodeAt(i);
    if (isHorizontalWhitespace(code)) {
      sawWhitespace = true;
      i += 1;
      continue;
    }
    const contLen = shellLineContinuationLen(text, i);
    if (contLen > 0) {
      i += contLen;
      continue;
    }
    if (code === 0x5c /* \ */ && i + 1 === len) {
      return { end: len, sawWhitespace, endedWithBackslash: true };
    }
    break;
  }
  return { end: i, sawWhitespace, endedWithBackslash: false };
}

/**
 * Matches `-u` or a curl short-option cluster whose leading flags are all no-argument
 * curl options followed by `u` (e.g., `-su`, `-sLu`, `-sSu`, `-fsSLu`), while rejecting
 * clusters containing preceding argument-taking options such as `-ou`, `-sou`, `-Hu`, or `-sHu`.
 */
function matchShortUserFlagEnd(
  text: string,
  dashIdx: number,
  allowContinuations = true,
): number {
  const len = text.length;
  if (dashIdx >= len || text.charCodeAt(dashIdx) !== 0x2d /* - */) {
    return -1;
  }
  let j = dashIdx + 1;
  while (j < len) {
    if (allowContinuations) {
      const contLen = shellLineContinuationLen(text, j);
      if (contLen > 0) {
        j += contLen;
        continue;
      }
    }
    const ch = text[j]!;
    if (ch === "u") {
      return j + 1;
    }
    if (!CURL_NO_ARG_SHORT_FLAGS.has(ch)) {
      return -1;
    }
    j += 1;
  }
  return -1;
}

/** Checks discarded diagnostic chunks for syntax that could carry a CLI secret across a newline. */
export function createOverflowCliContinuationCheck() {
  let atOptionBoundary = true;
  let inShortCluster = false;
  let lastNonWhitespace = "";
  let uncertain = false;

  return {
    feed(text: string) {
      for (let i = 0; i < text.length && !uncertain; i += 1) {
        const ch = text[i]!;
        const code = text.charCodeAt(i);
        // Terminal sanitization can join option fragments across stripped controls.
        if ((code < 0x20 && code !== 0x09 && code !== 0x0d) || (code >= 0x7f && code <= 0x9f)) {
          uncertain = true;
          break;
        }
        if (inShortCluster && ch === "u") {
          uncertain = true;
          break;
        }
        // The second dash of --user keeps the scan active, as do clustered short flags.
        inShortCluster = (ch === "-" && atOptionBoundary) ||
          (inShortCluster && (ch === "-" || CURL_NO_ARG_SHORT_FLAGS.has(ch)));
        atOptionBoundary = isCliPrefixBoundary(code) || ch === '"' || ch === "'" || ch === "`";
        if (!isWhitespaceCode(code)) {
          lastNonWhitespace = ch;
        }
      }
    },
    mayContinue: () => uncertain || lastNonWhitespace === "\\",
  };
}

function isJsonClosingQuoteAt(text: string, idx: number): boolean {
  if (idx >= text.length || text.charCodeAt(idx) !== 0x22 /* " */) {
    return false;
  }
  const nextIdx = idx + 1;
  if (nextIdx >= text.length) {
    return true;
  }
  const next = text.charCodeAt(nextIdx);
  return (
    isWhitespaceCode(next) ||
    next === 0x7d /* } */ ||
    next === 0x5d /* ] */ ||
    next === 0x2c /* , */ ||
    next === 0x3a /* : */ ||
    next === 0x29 /* ) */
  );
}

type CliQuoteKind = "double" | "single" | "json-double";
type ShellQuoteKind = CliQuoteKind | "ansi-single" | "backtick";

interface QuotedSegmentScanResult {
  end: number;
  closed: boolean;
  /** True when the enclosing JSON string terminated an open `json-double` segment. */
  stoppedAtJsonBoundary: boolean;
  escaped: boolean;
  jsonEscapedRun: number;
}

/**
 * Scans from `valueStart` (immediately after an opening quote, or resuming mid-segment with
 * `initialEscaped` / `initialJsonEscapedRun`) across line breaks until the matching unescaped
 * closing quote, or to EOF if unterminated. For JSON-escaped `\"...\"`, an unescaped `"`
 * closes the enclosing JSON string and stops the scan safely.
 */
function scanQuotedSegmentEnd(
  text: string,
  valueStart: number,
  quoteKind: ShellQuoteKind,
  initialEscaped = false,
  initialJsonEscapedRun = 0,
): QuotedSegmentScanResult {
  const len = text.length;
  let i = valueStart;

  if (quoteKind === "single") {
    while (i < len) {
      const c = text.charCodeAt(i);
      i += 1;
      if (c === 0x27 /* ' */) {
        return {
          end: i,
          closed: true,
          stoppedAtJsonBoundary: false,
          escaped: false,
          jsonEscapedRun: 0,
        };
      }
    }
    return {
      end: len,
      closed: false,
      stoppedAtJsonBoundary: false,
      escaped: false,
      jsonEscapedRun: 0,
    };
  }

  if (quoteKind === "double" || quoteKind === "ansi-single" || quoteKind === "backtick") {
    const closeCode =
      quoteKind === "double"
        ? 0x22 /* " */
        : quoteKind === "ansi-single"
          ? 0x27 /* ' */
          : 0x60 /* ` */;
    let escaped = initialEscaped;
    while (i < len) {
      const c = text.charCodeAt(i);
      i += 1;
      if (escaped) {
        escaped = false;
        continue;
      }
      if (c === 0x5c /* \ */) {
        escaped = true;
        continue;
      }
      if (c === closeCode) {
        return {
          end: i,
          closed: true,
          stoppedAtJsonBoundary: false,
          escaped: false,
          jsonEscapedRun: 0,
        };
      }
    }
    return {
      end: len,
      closed: false,
      stoppedAtJsonBoundary: false,
      escaped,
      jsonEscapedRun: 0,
    };
  }

  // quoteKind === "json-double" (\"...\")
  let bsRun = initialJsonEscapedRun;
  while (i < len) {
    const c = text.charCodeAt(i);
    if (c === 0x5c /* \ */) {
      bsRun = (bsRun + 1) % 4;
      i += 1;
      continue;
    }
    if (c === 0x22 /* " */) {
      if (bsRun === 0 || bsRun === 2) {
        // Unescaped `"` (or `\\"`): closes the enclosing JSON string, not `json-double`.
        return {
          end: i,
          closed: false,
          stoppedAtJsonBoundary: true,
          escaped: false,
          jsonEscapedRun: 0,
        };
      }
      if (bsRun === 1) {
        // `\"`: closes the JSON-escaped double-quoted shell segment.
        return {
          end: i + 1,
          closed: true,
          stoppedAtJsonBoundary: false,
          escaped: false,
          jsonEscapedRun: 0,
        };
      }
      // bsRun === 3 (`\\\"`): escaped quote inside the shell string.
      bsRun = 0;
      i += 1;
      continue;
    }
    bsRun = 0;
    i += 1;
  }
  return {
    end: len,
    closed: false,
    stoppedAtJsonBoundary: false,
    escaped: false,
    jsonEscapedRun: bsRun,
  };
}

function scanArrayUnquotedToken(text: string, start: number): number {
  const len = text.length;
  let i = start;
  while (i < len) {
    const code = text.charCodeAt(i);
    if (
      isShellArgDelimiter(code) ||
      code === 0x2c /* , */ ||
      code === 0x5d /* ] */ ||
      code === 0x7d /* } */
    ) {
      break;
    }
    i += 1;
  }
  return i;
}

type CliOpenState =
  | {
      kind: "shell-token";
      inJsonString: boolean;
      quote: ShellQuoteKind | null;
      escaped: boolean;
      jsonEscapedRun: number;
      outerQuoteToken?: string;
      inOuterQuote: boolean;
      inArray: boolean;
      inObject: boolean;
    }
  | {
      kind: "awaiting-shell-value";
      inJsonString: boolean;
      pendingBackslash: boolean;
      emitPrefix?: string;
    }
  | {
      kind: "awaiting-array-value";
      sawComma: boolean;
    }
  | {
      kind: "array-quoted-value";
      quoteKind: CliQuoteKind;
      quoteToken: string;
      escaped: boolean;
      jsonEscapedRun: number;
    }
  | {
      kind: "array-unquoted-value";
    };

interface ShellArgScanResult {
  end: number;
  openState: CliOpenState | null;
}

/**
 * Consumes a single contiguous shell argv token starting at `start`, including
 * mixed-quoted concatenations such as `build:"dummy phrase"`, `'user':"a \"b\" c"`,
 * `build:$'a \'b\''`, backslash-escaped characters, shell line continuations (`\` + `\r?\n`),
 * and JSON-escaped `\"...\"` values. Open quotes continue across line breaks until the
 * matching unescaped closing quote, or safely to EOF when unterminated, in linear time.
 */
function scanShellArgTokenWithState(
  text: string,
  start: number,
  inJsonString = false,
  initialEscaped = false,
  inArray = false,
  inObject = false,
): ShellArgScanResult {
  const len = text.length;
  let i = start;
  let escaped = initialEscaped;

  while (i < len) {
    const code = text.charCodeAt(i);

    if (escaped) {
      escaped = false;
      if (code === 0x0d /* \r */ && i + 1 < len && text.charCodeAt(i + 1) === 0x0a /* \n */) {
        i += 2;
      } else {
        i += 1;
      }
      continue;
    }

    if (!isOuterQuotedContinuation(code, inArray, inObject)) {
      return { end: i, openState: null };
    }

    if (code === 0x22 /* " */) {
      if (inJsonString) {
        return { end: i, openState: null };
      }
      const res = scanQuotedSegmentEnd(text, i + 1, "double");
      i = res.end;
      if (!res.closed) {
        return {
          end: i,
          openState: {
            kind: "shell-token",
            inJsonString,
            quote: "double",
            escaped: res.escaped,
            jsonEscapedRun: 0,
            inOuterQuote: false,
            inArray,
            inObject,
          },
        };
      }
      continue;
    }

    if (code === 0x27 /* ' */) {
      const res = scanQuotedSegmentEnd(text, i + 1, "single");
      i = res.end;
      if (!res.closed) {
        return {
          end: i,
          openState: {
            kind: "shell-token",
            inJsonString,
            quote: "single",
            escaped: false,
            jsonEscapedRun: 0,
            inOuterQuote: false,
            inArray,
            inObject,
          },
        };
      }
      continue;
    }

    if (code === 0x24 /* $ */ && i + 1 < len && text.charCodeAt(i + 1) === 0x27 /* ' */) {
      const res = scanQuotedSegmentEnd(text, i + 2, "ansi-single");
      i = res.end;
      if (!res.closed) {
        return {
          end: i,
          openState: {
            kind: "shell-token",
            inJsonString,
            quote: "ansi-single",
            escaped: res.escaped,
            jsonEscapedRun: 0,
            inOuterQuote: false,
            inArray,
            inObject,
          },
        };
      }
      continue;
    }

    if (code === 0x60 /* ` */) {
      const res = scanQuotedSegmentEnd(text, i + 1, "backtick");
      i = res.end;
      if (!res.closed) {
        return {
          end: i,
          openState: {
            kind: "shell-token",
            inJsonString,
            quote: "backtick",
            escaped: res.escaped,
            jsonEscapedRun: 0,
            inOuterQuote: false,
            inArray,
            inObject,
          },
        };
      }
      continue;
    }

    if (code === 0x5c /* \ */) {
      const contLen = shellLineContinuationLen(text, i);
      if (contLen > 0) {
        i += contLen;
        continue;
      }
      if (i + 1 < len) {
        const next = text.charCodeAt(i + 1);
        if (next === 0x22 /* " */) {
          // JSON-escaped double-quoted segment: \"...\"
          const res = scanQuotedSegmentEnd(text, i + 2, "json-double");
          i = res.end;
          if (!res.closed) {
            if (res.stoppedAtJsonBoundary) {
              return { end: i, openState: null };
            }
            return {
              end: i,
              openState: {
                kind: "shell-token",
                inJsonString,
                quote: "json-double",
                escaped: false,
                jsonEscapedRun: res.jsonEscapedRun,
                inOuterQuote: false,
                inArray,
                inObject,
              },
            };
          }
          if (isJsonClosingQuoteAt(text, i)) {
            return { end: i, openState: null };
          }
          continue;
        }
        i += 2;
        continue;
      }
      // Trailing backslash right at EOF: could escape the next char or form a line continuation.
      return {
        end: len,
        openState: {
          kind: "shell-token",
          inJsonString,
          quote: null,
          escaped: true,
          jsonEscapedRun: 0,
          inOuterQuote: false,
          inArray,
          inObject,
        },
      };
    }

    i += 1;
  }

  return {
    end: i,
    openState: {
      kind: "shell-token",
      inJsonString,
      quote: null,
      escaped: false,
      jsonEscapedRun: 0,
      inOuterQuote: false,
      inArray,
      inObject,
    },
  };
}

function redactCliUserCredentialsWithState(
  text: string,
  initialOuterSquare = 0,
  initialOuterBrace = 0,
  edits?: RedactionEdit[],
): {
  text: string;
  openState: CliOpenState | null;
} {
  const len = text.length;
  const parts: string[] = [];
  let cursor = 0;
  let i = 0;
  let openState: CliOpenState | null = null;

  const replaceCredential = (start: number, end: number, closingQuote = "") => {
    const replacement = `[REDACTED:CREDENTIALS]${closingQuote}`;
    parts.push(text.slice(cursor, start), replacement);
    edits?.push({ start, end, replacement });
    cursor = end;
  };

  // Linear-time structured container tracker so `,`, `]`, and `}` act as delimiters
  // only in JSON/array/object contexts and NOT in plain shell arguments.
  let metaPos = 0;
  let outerSquare = initialOuterSquare;
  let outerBrace = initialOuterBrace;
  let lastNonWsCode = 0;

  const advanceMetaTo = (target: number) => {
    while (metaPos < target) {
      const c = text.charCodeAt(metaPos);
      if (!isWhitespaceCode(c)) {
        lastNonWsCode = c;
      }
      if (c === 0x5b /* [ */) {
        outerSquare += 1;
      } else if (c === 0x5d /* ] */ && outerSquare > 0) {
        outerSquare -= 1;
      } else if (c === 0x7b /* { */) {
        outerBrace += 1;
      } else if (c === 0x7d /* } */ && outerBrace > 0) {
        outerBrace -= 1;
      }
      metaPos += 1;
    }
  };

  const skipRedactedMetaTo = (target: number) => {
    metaPos = target;
    lastNonWsCode = 0;
  };

  while (i < len) {
    const code = text.charCodeAt(i);
    const isJsonQuoteStart =
      code === 0x5c /* \ */ && i + 1 < len && text.charCodeAt(i + 1) === 0x22 /* " */;
    const isQuoteStart = code === 0x22 /* " */ || code === 0x27 /* ' */ || isJsonQuoteStart;

    if (code !== 0x2d /* - */ && !isQuoteStart) {
      i += 1;
      continue;
    }

    if (i > 0) {
      const prev = text.charCodeAt(i - 1);
      const validBoundary =
        isCliPrefixBoundary(prev) ||
        (isJsonQuoteStart && prev === 0x22 /* " */) ||
        (isQuoteStart && prev === 0x3a /* : */);
      if (!validBoundary) {
        i += 1;
        continue;
      }
    }

    advanceMetaTo(i);
    const inArray =
      lastNonWsCode === 0x5b /* [ */ || (lastNonWsCode === 0x2c /* , */ && outerSquare > 0);
    const inObject =
      lastNonWsCode === 0x7b /* { */ ||
      (lastNonWsCode === 0x3a /* : */ && outerBrace > 0) ||
      (lastNonWsCode === 0x2c /* , */ && outerBrace > 0 && outerSquare === 0);
    const inStructuredContainer = inArray || inObject;

    // Quoted option forms:
    // - "--user=...", '--user=...', \"--user=...\", "-u=...", "-su=...", etc.
    // - "--user" <arg>, "-u" <arg>, "-su" <arg>, '--user' <arg>, \"--user\" <arg>
    // - JSON/array argv: ["--user","<arg>"], ["-u", "<arg>"], ["-su", "<arg>"], [\"--user\",\"<arg>\"]
    // - Outer-quoted attached short option: "-udemo:dummy", "-sudemo:dummy", '-udemo:dummy', \"-udemo:dummy\"
    if (isQuoteStart) {
      const quoteKind: CliQuoteKind = isJsonQuoteStart
        ? "json-double"
        : code === 0x22
          ? "double"
          : "single";
      const quoteToken =
        quoteKind === "json-double" ? '\\"' : quoteKind === "double" ? '"' : "'";
      const innerStart = i + quoteToken.length;
      const inJson = quoteKind === "json-double";

      const shortFlagInnerEnd = matchShortUserFlagEnd(text, innerStart, false);

      // 1. Outer-quoted --user=... or -u=... / -su=...
      let eqEnd = -1;
      if (text.startsWith("--user=", innerStart)) {
        eqEnd = innerStart + 7;
      } else if (
        shortFlagInnerEnd !== -1 &&
        shortFlagInnerEnd < len &&
        text.charCodeAt(shortFlagInnerEnd) === 0x3d /* = */
      ) {
        eqEnd = shortFlagInnerEnd + 1;
      }

      if (eqEnd !== -1) {
        const res = scanQuotedSegmentEnd(text, eqEnd, quoteKind);
        let j = res.end;
        let tailOpenState: CliOpenState | null = null;
        if (!res.closed) {
          if (!res.stoppedAtJsonBoundary) {
            tailOpenState = {
              kind: "shell-token",
              inJsonString: inJson,
              quote: quoteKind,
              escaped: res.escaped,
              jsonEscapedRun: res.jsonEscapedRun,
              outerQuoteToken: quoteToken,
              inOuterQuote: true,
              inArray,
              inObject,
            };
          }
        } else if (
          j < len &&
          isOuterQuotedContinuation(text.charCodeAt(j), inArray, inObject) &&
          !(inJson && isJsonClosingQuoteAt(text, j))
        ) {
          const cont = scanShellArgTokenWithState(text, j, inJson, false, inArray, inObject);
          j = cont.end;
          tailOpenState = cont.openState;
        } else if (j === len && !inStructuredContainer) {
          tailOpenState = {
            kind: "shell-token",
            inJsonString: inJson,
            quote: null,
            escaped: false,
            jsonEscapedRun: 0,
            inOuterQuote: false,
            inArray,
            inObject,
          };
        }

        replaceCredential(eqEnd, j, res.closed ? quoteToken : "");
        i = j;
        skipRedactedMetaTo(j);
        if (j === len && tailOpenState) {
          openState = tailOpenState;
        }
        continue;
      }

      // 2. Complete quoted option name: "--user", "-u", "-su", '--user', '-u', \"--user\", \"-u\"
      let optEnd = -1;
      let isShortQuoted = false;
      if (text.startsWith(`--user${quoteToken}`, innerStart)) {
        optEnd = innerStart + 6 + quoteToken.length;
      } else if (shortFlagInnerEnd !== -1 && text.startsWith(quoteToken, shortFlagInnerEnd)) {
        optEnd = shortFlagInnerEnd + quoteToken.length;
        isShortQuoted = true;
      }

      if (optEnd !== -1) {
        const afterOptCont = inStructuredContainer ? optEnd : skipShellLineContinuations(text, optEnd);

        // "--user"=<arg>, "-u"=<arg>, "-su"=<arg>
        if (afterOptCont < len && text.charCodeAt(afterOptCont) === 0x3d /* = */) {
          const valueStart = afterOptCont + 1;
          if (valueStart === len) {
            replaceCredential(valueStart, len);
            i = len;
            skipRedactedMetaTo(len);
            openState = {
              kind: "shell-token",
              inJsonString: inJson,
              quote: null,
              escaped: false,
              jsonEscapedRun: 0,
              inOuterQuote: false,
              inArray: false,
              inObject: false,
            };
            continue;
          }
          const argScan = scanShellArgTokenWithState(text, valueStart, inJson);
          if (argScan.end > valueStart) {
            replaceCredential(valueStart, argScan.end);
            i = argScan.end;
            skipRedactedMetaTo(argScan.end);
            if (argScan.end === len && argScan.openState) {
              openState = argScan.openState;
            }
            continue;
          }
          i = valueStart;
          continue;
        }

        // Attached continuation right after quoted short flag, e.g. "-u"demo:dummy, "-u",dummy (in shell)
        if (
          isShortQuoted &&
          afterOptCont < len &&
          isOuterQuotedContinuation(text.charCodeAt(afterOptCont), inArray, inObject) &&
          !(inJson && isJsonClosingQuoteAt(text, afterOptCont))
        ) {
          const argScan = scanShellArgTokenWithState(
            text,
            afterOptCont,
            inJson,
            false,
            inArray,
            inObject,
          );
          if (argScan.end > afterOptCont) {
            replaceCredential(afterOptCont, argScan.end);
            i = argScan.end;
            skipRedactedMetaTo(argScan.end);
            if (argScan.end === len && argScan.openState) {
              openState = argScan.openState;
            }
            continue;
          }
        }

        // JSON/array argv separator: optional whitespace, ',', optional whitespace (ONLY in array/object context)
        if (inStructuredContainer) {
          let wsEnd = optEnd;
          while (wsEnd < len && isWhitespaceCode(text.charCodeAt(wsEnd))) {
            wsEnd += 1;
          }
          if (wsEnd === len) {
            parts.push(text.slice(cursor, len));
            cursor = len;
            i = len;
            skipRedactedMetaTo(len);
            openState = { kind: "awaiting-array-value", sawComma: false };
            continue;
          }
          if (text.charCodeAt(wsEnd) === 0x2c /* , */) {
            let valueStart = wsEnd + 1;
            while (valueStart < len && isWhitespaceCode(text.charCodeAt(valueStart))) {
              valueStart += 1;
            }
            if (valueStart === len) {
              parts.push(text.slice(cursor, len));
              cursor = len;
              i = len;
              skipRedactedMetaTo(len);
              openState = { kind: "awaiting-array-value", sawComma: true };
              continue;
            }
            const valCode = text.charCodeAt(valueStart);
            if (valCode === 0x22 /* " */) {
              const res = scanQuotedSegmentEnd(text, valueStart + 1, "double");
              replaceCredential(valueStart + 1, res.end, res.closed ? '"' : "");
              i = res.end;
              skipRedactedMetaTo(res.end);
              if (!res.closed) {
                openState = {
                  kind: "array-quoted-value",
                  quoteKind: "double",
                  quoteToken: '"',
                  escaped: res.escaped,
                  jsonEscapedRun: 0,
                };
              }
              continue;
            }
            if (valCode === 0x27 /* ' */) {
              const res = scanQuotedSegmentEnd(text, valueStart + 1, "single");
              replaceCredential(valueStart + 1, res.end, res.closed ? "'" : "");
              i = res.end;
              skipRedactedMetaTo(res.end);
              if (!res.closed) {
                openState = {
                  kind: "array-quoted-value",
                  quoteKind: "single",
                  quoteToken: "'",
                  escaped: false,
                  jsonEscapedRun: 0,
                };
              }
              continue;
            }
            if (
              valCode === 0x5c /* \ */ &&
              valueStart + 1 < len &&
              text.charCodeAt(valueStart + 1) === 0x22 /* " */
            ) {
              const res = scanQuotedSegmentEnd(text, valueStart + 2, "json-double");
              replaceCredential(valueStart + 2, res.end, res.closed ? '\\"' : "");
              i = res.end;
              skipRedactedMetaTo(res.end);
              if (!res.closed && !res.stoppedAtJsonBoundary) {
                openState = {
                  kind: "array-quoted-value",
                  quoteKind: "json-double",
                  quoteToken: '\\"',
                  escaped: false,
                  jsonEscapedRun: res.jsonEscapedRun,
                };
              }
              continue;
            }
            const argEnd = scanArrayUnquotedToken(text, valueStart);
            if (argEnd > valueStart) {
              replaceCredential(valueStart, argEnd);
              i = argEnd;
              skipRedactedMetaTo(argEnd);
              if (argEnd === len) {
                openState = { kind: "array-unquoted-value" };
              }
              continue;
            }
            i = valueStart;
            continue;
          }
        }

        // Shell whitespace / line-continuation separator: "--user" <arg>, "-u" <arg>, "-su" <arg>
        const sep = skipShellArgSeparator(text, optEnd);
        if (sep.sawWhitespace || sep.end > optEnd) {
          if (sep.end === len) {
            parts.push(text.slice(cursor, len));
            cursor = len;
            i = len;
            skipRedactedMetaTo(len);
            openState = {
              kind: "awaiting-shell-value",
              inJsonString: inJson,
              pendingBackslash: sep.endedWithBackslash,
            };
            continue;
          }
          if (sep.sawWhitespace) {
            const argScan = scanShellArgTokenWithState(text, sep.end, inJson);
            if (argScan.end > sep.end) {
              replaceCredential(sep.end, argScan.end);
              i = argScan.end;
              skipRedactedMetaTo(argScan.end);
              if (argScan.end === len && argScan.openState) {
                openState = argScan.openState;
              }
              continue;
            }
            i = sep.end;
            continue;
          }
        }

        i = optEnd;
        continue;
      }

      // 3. Outer-quoted attached short option: "-udemo:dummy", "-sudemo:dummy", '-udemo:dummy', \"-udemo:dummy\"
      if (shortFlagInnerEnd !== -1) {
        const valueStart = shortFlagInnerEnd;
        const res = scanQuotedSegmentEnd(text, valueStart, quoteKind);
        let j = res.end;
        let tailOpenState: CliOpenState | null = null;
        if (!res.closed) {
          if (!res.stoppedAtJsonBoundary) {
            tailOpenState = {
              kind: "shell-token",
              inJsonString: inJson,
              quote: quoteKind,
              escaped: res.escaped,
              jsonEscapedRun: res.jsonEscapedRun,
              outerQuoteToken: quoteToken,
              inOuterQuote: true,
              inArray,
              inObject,
            };
          }
        } else if (
          j < len &&
          isOuterQuotedContinuation(text.charCodeAt(j), inArray, inObject) &&
          !(inJson && isJsonClosingQuoteAt(text, j))
        ) {
          const cont = scanShellArgTokenWithState(text, j, inJson, false, inArray, inObject);
          j = cont.end;
          tailOpenState = cont.openState;
        } else if (j === len && !inStructuredContainer) {
          tailOpenState = {
            kind: "shell-token",
            inJsonString: inJson,
            quote: null,
            escaped: false,
            jsonEscapedRun: 0,
            inOuterQuote: false,
            inArray,
            inObject,
          };
        }

        replaceCredential(valueStart, j, res.closed ? quoteToken : "");
        i = j;
        skipRedactedMetaTo(j);
        if (j === len && tailOpenState) {
          openState = tailOpenState;
        }
        continue;
      }

      i += 1;
      continue;
    }

    // Unquoted --user or -u / grouped curl short flag (-su, -sLu, -sSu, ...)
    let flagEnd = -1;
    let isShort = false;
    if (text.startsWith("--user", i)) {
      flagEnd = i + 6;
    } else {
      const shortEnd = matchShortUserFlagEnd(text, i, true);
      if (shortEnd !== -1) {
        flagEnd = shortEnd;
        isShort = true;
      }
    }

    if (flagEnd === -1) {
      i += 1;
      continue;
    }

    const afterCont = skipShellLineContinuations(text, flagEnd);
    if (afterCont >= len) {
      if (afterCont > flagEnd) {
        parts.push(text.slice(cursor, len));
        cursor = len;
        i = len;
        skipRedactedMetaTo(len);
        openState = {
          kind: "awaiting-shell-value",
          inJsonString: false,
          pendingBackslash: false,
        };
        continue;
      }
      i += 1;
      continue;
    }

    if (afterCont === len - 1 && text.charCodeAt(afterCont) === 0x5c /* \ */) {
      parts.push(text.slice(cursor, len));
      cursor = len;
      i = len;
      skipRedactedMetaTo(len);
      openState = {
        kind: "awaiting-shell-value",
        inJsonString: false,
        pendingBackslash: true,
      };
      continue;
    }

    const afterFlag = text.charCodeAt(afterCont);

    // --user=<arg> or -u=<arg> or -su=<arg>
    if (afterFlag === 0x3d /* = */) {
      const valueStart = afterCont + 1;
      if (valueStart === len) {
        replaceCredential(valueStart, len);
        i = len;
        skipRedactedMetaTo(len);
        openState = {
          kind: "shell-token",
          inJsonString: false,
          quote: null,
          escaped: false,
          jsonEscapedRun: 0,
          inOuterQuote: false,
          inArray: false,
          inObject: false,
        };
        continue;
      }
      const argScan = scanShellArgTokenWithState(text, valueStart);
      if (argScan.end > valueStart) {
        replaceCredential(valueStart, argScan.end);
        i = argScan.end;
        skipRedactedMetaTo(argScan.end);
        if (argScan.end === len && argScan.openState) {
          openState = argScan.openState;
        }
        continue;
      }
      i = valueStart;
      continue;
    }

    // --user <arg>, -u <arg>, -su <arg> (including shell line continuations `\` + `\r?\n`)
    if (isHorizontalWhitespace(afterFlag)) {
      const sep = skipShellArgSeparator(text, afterCont);
      if (sep.end === len) {
        parts.push(text.slice(cursor, len));
        cursor = len;
        i = len;
        skipRedactedMetaTo(len);
        openState = {
          kind: "awaiting-shell-value",
          inJsonString: false,
          pendingBackslash: sep.endedWithBackslash,
        };
        continue;
      }
      const argScan = scanShellArgTokenWithState(text, sep.end);
      if (argScan.end > sep.end) {
        replaceCredential(sep.end, argScan.end);
        i = argScan.end;
        skipRedactedMetaTo(argScan.end);
        if (argScan.end === len && argScan.openState) {
          openState = argScan.openState;
        }
        continue;
      }
      i = sep.end;
      continue;
    }

    // Attached short flag: -udemo:dummy, -sudemo:dummy, -u"demo:dummy", -uuser:"p a s s", etc.
    if (isShort) {
      const argScan = scanShellArgTokenWithState(text, afterCont);
      if (argScan.end > afterCont) {
        replaceCredential(afterCont, argScan.end);
        i = argScan.end;
        skipRedactedMetaTo(argScan.end);
        if (argScan.end === len && argScan.openState) {
          openState = argScan.openState;
        }
        continue;
      }
    }

    i += 1;
  }

  if (cursor === 0) {
    return { text, openState };
  }
  if (cursor < len) {
    parts.push(text.slice(cursor));
  }
  return { text: parts.join(""), openState };
}

/** Scan one original diagnostic line, including any credential continued from its predecessor. */
export function redactCurlCredentialLine(line: string, initial: CliOpenState | null) {
  const input = line + "\n";
  const edits: RedactionEdit[] = [];
  let offset = 0;
  let prefix = "";
  if (initial) {
    const continuation = consumeCliOpenState(input, initial);
    offset = continuation.consumed;
    prefix = continuation.nextState ? "" : continuation.emit;
    if (offset > 0) {
      edits.push({ start: 0, end: Math.min(offset, line.length), replacement: prefix });
    }
    if (continuation.nextState) {
      return { text: "", edits, state: continuation.nextState };
    }
  }

  const credentialEdits: RedactionEdit[] = [];
  const next = redactCliUserCredentialsWithState(input.slice(offset), 0, 0, credentialEdits);
  for (const edit of credentialEdits) {
    edits.push({
      start: edit.start + offset,
      end: Math.min(edit.end + offset, line.length),
      replacement: edit.replacement,
    });
  }
  return { text: (prefix + next.text).replace(/\n$/, ""), edits, state: next.openState };
}

type DiscardLineYamlPhase =
  | "after-colon"
  | "after-equals"
  | "prop-bang"
  | "prop-body"
  | "verbatim-tag"
  | "block-ind-start"
  | "block-ind-chomp"
  | "block-ind-digit"
  | "block-ind-done"
  | "comment";

interface DiscardLineYamlHeader {
  baseIndent: number;
  isBlockScalar: boolean;
  phase: DiscardLineYamlPhase;
  needSpaceBeforeComment: boolean;
  propCount: number;
}

interface DiscardLineContext {
  outerSquare: number;
  outerBrace: number;
  yamlHeader?: DiscardLineYamlHeader | null;
}

type StreamActiveState =
  | {
      kind: "cli";
      state: CliOpenState;
      returnToDiscardLine?: DiscardLineContext;
      suppressEmit?: boolean;
    }
  | {
      kind: "pem-key";
      tail: string;
      returnToDiscardLine?: DiscardLineContext;
    }
  | {
      kind: "json-string";
      escaped: boolean;
      returnToDiscardLine?: DiscardLineContext;
      suppressEmit?: boolean;
    }
  | {
      kind: "awaiting-json-value";
      suppressEmit?: boolean;
    }
  | {
      kind: "yaml-secret";
      baseIndent: number;
      isBlockScalar: boolean;
      lineState: "line-start" | "in-secret-line" | "in-comment-line";
      lineIndent: number;
      indentBuf: string;
      emitted: boolean;
      needEol: boolean;
      suppressEmit?: boolean;
    }
  | {
      kind: "discard-line";
      tail: string;
      outerSquare: number;
      outerBrace: number;
      yamlHeader?: DiscardLineYamlHeader | null;
    };

function createYamlSecretState(
  baseIndent: number,
  isBlockScalar: boolean,
  suppressEmit = false,
  emitted = false,
): Extract<StreamActiveState, { kind: "yaml-secret" }> {
  return {
    kind: "yaml-secret",
    baseIndent,
    isBlockScalar,
    lineState: "line-start",
    lineIndent: 0,
    indentBuf: "",
    emitted,
    needEol: false,
    suppressEmit,
  };
}

function leadingIndentLength(line: string): number {
  let idx = 0;
  while (idx < line.length && isHorizontalWhitespace(line.charCodeAt(idx))) {
    idx += 1;
  }
  return idx;
}

function isStartOfYamlMappingLine(src: string, matchOffset: number): boolean {
  let keyStart = matchOffset;
  if (keyStart < src.length && src.charCodeAt(keyStart) === 0x0a /* \n */) {
    return true;
  }
  if (keyStart < src.length && isHorizontalWhitespace(src.charCodeAt(keyStart))) {
    keyStart += 1;
  }
  const lineStart = src.lastIndexOf("\n", Math.max(0, keyStart - 1)) + 1;
  return YAML_LINE_PREFIX_RE.test(src.slice(lineStart, keyStart));
}

function isNextLineYamlSiblingOrSecretKey(
  src: string,
  matchOffset: number,
  valueStart: number,
  restOfLine: string,
): boolean {
  const nlIdx = src.lastIndexOf("\n", valueStart - 1);
  if (nlIdx < matchOffset) {
    return false;
  }
  let keyStart = matchOffset;
  if (keyStart < src.length && src.charCodeAt(keyStart) === 0x0a /* \n */) {
    keyStart += 1;
  }
  while (keyStart < nlIdx && isHorizontalWhitespace(src.charCodeAt(keyStart))) {
    keyStart += 1;
  }
  if (nlIdx < keyStart) {
    return false;
  }
  const keyLineStart = src.lastIndexOf("\n", Math.max(0, keyStart - 1)) + 1;
  const keyIndent = leadingIndentLength(src.slice(keyLineStart, keyStart));
  const valIndent = valueStart - (nlIdx + 1);
  if (valIndent <= keyIndent) {
    return true;
  }
  return YAML_SECRET_HEADER_AFTER_INDENT_RE.test(restOfLine.slice(0, 512));
}

function advanceDiscardLineYamlHeader(
  header: DiscardLineYamlHeader | null | undefined,
  chunk: string,
): DiscardLineYamlHeader | null {
  if (!header) {
    return null;
  }
  if (chunk.length === 0 || header.phase === "comment") {
    return header;
  }
  let { baseIndent, isBlockScalar, phase, needSpaceBeforeComment, propCount } = header;
  for (let i = 0; i < chunk.length; i += 1) {
    const code = chunk.charCodeAt(i);
    if (phase === "comment") {
      break;
    }
    if (phase === "verbatim-tag") {
      if (isHorizontalWhitespace(code)) {
        return null;
      }
      if (code === 0x3e /* > */) {
        phase = "after-colon";
        needSpaceBeforeComment = true;
      }
      continue;
    }
    if (phase === "prop-bang") {
      if (code === 0x3c /* < */) {
        phase = "verbatim-tag";
        continue;
      }
      if (isHorizontalWhitespace(code)) {
        phase = "after-colon";
        needSpaceBeforeComment = false;
        continue;
      }
      if (
        code === 0x2c /* , */ ||
        code === 0x5b /* [ */ ||
        code === 0x5d /* ] */ ||
        code === 0x7b /* { */ ||
        code === 0x7d /* } */ ||
        code === 0x3e /* > */
      ) {
        return null;
      }
      phase = "prop-body";
      continue;
    }
    if (phase === "prop-body") {
      if (isHorizontalWhitespace(code)) {
        phase = "after-colon";
        needSpaceBeforeComment = false;
        continue;
      }
      if (
        code === 0x2c /* , */ ||
        code === 0x5b /* [ */ ||
        code === 0x5d /* ] */ ||
        code === 0x7b /* { */ ||
        code === 0x7d /* } */ ||
        code === 0x3c /* < */ ||
        code === 0x3e /* > */
      ) {
        return null;
      }
      continue;
    }
    if (isHorizontalWhitespace(code)) {
      if (
        phase === "block-ind-start" ||
        phase === "block-ind-chomp" ||
        phase === "block-ind-digit"
      ) {
        phase = "block-ind-done";
      }
      needSpaceBeforeComment = false;
      continue;
    }
    if (phase === "after-equals") {
      return null;
    }
    if (code === 0x23 /* # */ && !needSpaceBeforeComment) {
      phase = "comment";
      break;
    }
    if (phase === "after-colon") {
      if (code === 0x7c /* | */ || code === 0x3e /* > */) {
        isBlockScalar = true;
        phase = "block-ind-start";
        needSpaceBeforeComment = true;
        continue;
      }
      if (code === 0x21 /* ! */ && propCount < 2) {
        propCount += 1;
        phase = "prop-bang";
        needSpaceBeforeComment = true;
        continue;
      }
      if (code === 0x26 /* & */ && propCount < 2) {
        propCount += 1;
        phase = "prop-body";
        needSpaceBeforeComment = true;
        continue;
      }
      return null;
    }
    if (phase === "block-ind-start") {
      if (code === 0x2b /* + */ || code === 0x2d /* - */) {
        phase = "block-ind-chomp";
        needSpaceBeforeComment = true;
        continue;
      }
      if (code >= 0x31 /* 1 */ && code <= 0x39 /* 9 */) {
        phase = "block-ind-digit";
        needSpaceBeforeComment = true;
        continue;
      }
      return null;
    }
    if (phase === "block-ind-chomp") {
      if (code >= 0x31 /* 1 */ && code <= 0x39 /* 9 */) {
        phase = "block-ind-done";
        needSpaceBeforeComment = true;
        continue;
      }
      return null;
    }
    if (phase === "block-ind-digit") {
      if (code === 0x2b /* + */ || code === 0x2d /* - */) {
        phase = "block-ind-done";
        needSpaceBeforeComment = true;
        continue;
      }
      return null;
    }
    return null;
  }
  return { baseIndent, isBlockScalar, phase, needSpaceBeforeComment, propCount };
}

function parseDiscardLineYamlHeaderPrefix(line: string): DiscardLineYamlHeader | null {
  const indentLen = leadingIndentLength(line);
  if (indentLen >= line.length) {
    return null;
  }
  const head = line.slice(indentLen, indentLen + 512);
  const match = YAML_SECRET_HEADER_AFTER_INDENT_RE.exec(head);
  if (!match) {
    return null;
  }
  const sep = match[1]!;
  const afterSepStart = indentLen + match[0].length;
  const initial: DiscardLineYamlHeader = {
    baseIndent: indentLen,
    isBlockScalar: false,
    phase: sep === ":" ? "after-colon" : "after-equals",
    needSpaceBeforeComment: true,
    propCount: 0,
  };
  return advanceDiscardLineYamlHeader(initial, line.slice(afterSepStart));
}

function isPotentialYamlHeaderLine(line: string): boolean {
  if (/[:=][ \t]*$/.test(line)) {
    return true;
  }
  const parsed = parseDiscardLineYamlHeaderPrefix(line);
  return parsed !== null && parsed.phase !== "verbatim-tag";
}

function detectOpenYamlSecretState(text: string): StreamActiveState | null {
  if (!text.endsWith("\n") || (!text.includes(":") && !text.includes("="))) {
    return null;
  }

  let lineEnd = text.length - 1;
  const prevNl = text.lastIndexOf("\n", lineEnd - 1);
  const lastLine = text.slice(prevNl + 1, lineEnd);

  const lastHeader = parseDiscardLineYamlHeaderPrefix(lastLine);
  if (lastHeader && lastHeader.phase !== "verbatim-tag") {
    return createYamlSecretState(lastHeader.baseIndent, lastHeader.isBlockScalar, false, false);
  }
  const midLineProbe =
    lastLine.length > DISCARD_TAIL_CHARS ? lastLine.slice(-DISCARD_TAIL_CHARS) : lastLine;
  const midLineMatch = OPEN_YAML_SECRET_LINE_RE.exec(`${midLineProbe}\n`);
  if (midLineMatch) {
    return createYamlSecretState(0, Boolean(midLineMatch[1]), false, false);
  }

  let minNonBlankIndent = Infinity;
  let sawRedactedBody = false;
  let sawNextLineBlockIndicator = false;

  while (lineEnd >= 0) {
    const startNl = lineEnd > 0 ? text.lastIndexOf("\n", lineEnd - 1) : -1;
    const line = text.slice(startNl + 1, lineEnd);

    const trimmed = line.trim();
    if (trimmed.length === 0 || trimmed.startsWith("#")) {
      if (startNl === -1) {
        break;
      }
      lineEnd = startNl;
      continue;
    }

    const indent = leadingIndentLength(line);
    const header = parseDiscardLineYamlHeaderPrefix(line);
    if (header && header.phase !== "verbatim-tag") {
      if (header.baseIndent < minNonBlankIndent) {
        return createYamlSecretState(
          header.baseIndent,
          header.isBlockScalar || sawNextLineBlockIndicator,
          false,
          sawRedactedBody,
        );
      }
    } else if (minNonBlankIndent > 0 && (line.includes(":") || line.includes("="))) {
      const lineTailProbe =
        line.length > DISCARD_TAIL_CHARS ? line.slice(-DISCARD_TAIL_CHARS) : line;
      const lineMidMatch = OPEN_YAML_SECRET_LINE_RE.exec(`${lineTailProbe}\n`);
      if (lineMidMatch) {
        return createYamlSecretState(
          0,
          Boolean(lineMidMatch[1]) || sawNextLineBlockIndicator,
          false,
          sawRedactedBody,
        );
      }
    }

    if (indent < minNonBlankIndent) {
      minNonBlankIndent = indent;
    }
    if (minNonBlankIndent === 0) {
      break;
    }

    if (trimmed === "[REDACTED:SECRET]") {
      sawRedactedBody = true;
    } else if (YAML_NEXT_LINE_BLOCK_SCALAR_RE.test(line)) {
      sawNextLineBlockIndicator = true;
    } else if (!YAML_NEXT_LINE_PROPERTY_ONLY_RE.test(line)) {
      break;
    }

    if (startNl === -1) {
      break;
    }
    lineEnd = startNl;
  }

  return null;
}

function advanceBracketDepth(text: string, ctx: DiscardLineContext): void {
  for (let i = 0; i < text.length; i += 1) {
    const c = text.charCodeAt(i);
    if (c === 0x5b /* [ */) {
      ctx.outerSquare += 1;
    } else if (c === 0x5d /* ] */ && ctx.outerSquare > 0) {
      ctx.outerSquare -= 1;
    } else if (c === 0x7b /* { */) {
      ctx.outerBrace += 1;
    } else if (c === 0x7d /* } */ && ctx.outerBrace > 0) {
      ctx.outerBrace -= 1;
    }
  }
}

function attachDiscardLineContext(
  state: StreamActiveState,
  ctx: DiscardLineContext,
): StreamActiveState {
  if (state.kind === "cli" || state.kind === "pem-key" || state.kind === "json-string") {
    return { ...state, returnToDiscardLine: ctx };
  }
  return state;
}

function countTrailingBackslashes(value: string): number {
  let count = 0;
  for (let k = value.length - 1; k >= 0 && value.charCodeAt(k) === 0x5c; k -= 1) {
    count += 1;
  }
  return count;
}

function detectDiscardLineOpenState(
  probe: string,
  nlEnded: boolean,
  outerSquare: number,
  outerBrace: number,
): StreamActiveState | null {
  // Strip complete armored private/secret key blocks so closed blocks on the same
  // oversized line never masquerade as unclosed openers.
  const pemRemoved = scanPrivateKeyBlocks(probe, PEM_TAIL_CHARS);
  const cliResult = redactCliUserCredentialsWithState(
    pemRemoved.text,
    outerSquare,
    outerBrace,
  );
  const pemAfterCli = scanPrivateKeyBlocks(cliResult.text, PEM_TAIL_CHARS);
  const openJsonMatch = OPEN_JSON_SECRET_STRING_RE.exec(cliResult.text);
  const openJsonIdx =
    openJsonMatch && openJsonMatch.index !== undefined ? openJsonMatch.index : -1;

  if (
    pemAfterCli.unclosedBeginIdx !== -1 &&
    (openJsonIdx === -1 || pemAfterCli.unclosedBeginIdx < openJsonIdx)
  ) {
    return { kind: "pem-key", tail: pemAfterCli.unclosedTail };
  }

  if (openJsonMatch && openJsonIdx !== -1) {
    const valuePart = openJsonMatch[2] ?? "";
    return {
      kind: "json-string",
      escaped: countTrailingBackslashes(valuePart) % 2 === 1,
      suppressEmit: true,
    };
  }

  if (cliResult.openState) {
    return {
      kind: "cli",
      state: cliResult.openState,
      suppressEmit: true,
    };
  }

  if (nlEnded) {
    if (OPEN_JSON_SECRET_KEY_COLON_LINE_RE.test(cliResult.text)) {
      return { kind: "awaiting-json-value", suppressEmit: true };
    }
    const yamlMatch = OPEN_YAML_SECRET_LINE_RE.exec(cliResult.text);
    if (yamlMatch) {
      return createYamlSecretState(0, Boolean(yamlMatch[1]), true, false);
    }
  }

  return null;
}

function redactTransportYamlBlockScalars(input: string): string {
  if (
    !input.includes("\n") ||
    !input.includes(":") ||
    (!input.includes("|") && !input.includes(">"))
  ) {
    return input;
  }

  const lines = input.split("\n");
  const out: string[] = [];
  let changed = false;
  let i = 0;

  while (i < lines.length) {
    const line = lines[i]!;
    let baseIndent = -1;
    let headerEndIdx = i;

    const parsedHeader = parseDiscardLineYamlHeaderPrefix(line);
    if (parsedHeader && parsedHeader.phase !== "verbatim-tag") {
      if (parsedHeader.isBlockScalar) {
        baseIndent = parsedHeader.baseIndent;
      } else {
        let probe = i + 1;
        while (probe < lines.length) {
          const probeLine = lines[probe]!;
          const trimmed = probeLine.trim();
          if (trimmed.length === 0 || trimmed.startsWith("#")) {
            probe += 1;
            continue;
          }
          const probeIndent = leadingIndentLength(probeLine);
          if (probeIndent <= parsedHeader.baseIndent) {
            break;
          }
          if (YAML_NEXT_LINE_BLOCK_SCALAR_RE.test(probeLine)) {
            baseIndent = parsedHeader.baseIndent;
            headerEndIdx = probe;
            break;
          }
          if (YAML_NEXT_LINE_PROPERTY_ONLY_RE.test(probeLine)) {
            probe += 1;
            continue;
          }
          break;
        }
      }
    } else if (line.includes(":") && (line.includes("|") || line.includes(">"))) {
      const probeTail = line.length > DISCARD_TAIL_CHARS ? line.slice(-DISCARD_TAIL_CHARS) : line;
      const midMatch = OPEN_YAML_SECRET_LINE_RE.exec(`${probeTail}\n`);
      if (midMatch && midMatch[1]) {
        baseIndent = 0;
      }
    }

    if (baseIndent === -1) {
      out.push(line);
      i += 1;
      continue;
    }

    for (let h = i; h <= headerEndIdx; h += 1) {
      out.push(lines[h]!);
    }

    let j = headerEndIdx + 1;
    let firstBodyIndent = "";
    let lastNonBlankBodyLine = -1;

    while (j < lines.length) {
      const candidate = lines[j]!;
      const trimmedCandidate = candidate.trim();
      if (trimmedCandidate.length === 0) {
        j += 1;
        continue;
      }
      const indentLen = leadingIndentLength(candidate);
      if (indentLen <= baseIndent) {
        if (trimmedCandidate.startsWith("#")) {
          j += 1;
          continue;
        }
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
      .join("\n")
      .trim();

    if (
      ALREADY_REDACTED_LINE_RE.test(bodyRaw) ||
      scanPrivateKeyBlocks(bodyRaw, PEM_TAIL_CHARS).unclosedBeginIdx !== -1
    ) {
      for (let k = headerEndIdx + 1; k <= lastNonBlankBodyLine; k += 1) {
        out.push(lines[k]!);
      }
    } else {
      changed = true;
      out.push(`${firstBodyIndent}[REDACTED:SECRET]`);
    }

    i = lastNonBlankBodyLine + 1;
  }

  return changed ? out.join("\n") : input;
}

function redactNormalizedTextWithOpenState(normalized: string): {
  text: string;
  openState: StreamActiveState | null;
} {
  // Strip complete armored private/secret key blocks first so single-line auth
  // header scrubbers cannot erase a BEGIN marker on line 1 and expose line 2+.
  let text = scanPrivateKeyBlocks(normalized, PEM_TAIL_CHARS).text;

  // Scrub YAML block scalar bodies before single-line header/KV regexes so `key: |`
  // headers (including auth header names and mid-line log prefixes) never lose their
  // block-scalar indicator and expose indented body lines.
  text = redactTransportYamlBlockScalars(text);

  text = text.replace(JSON_AUTH_HEADER_RE, "$1[REDACTED:AUTH]$3");
  text = text.replace(DQ_AUTH_HEADER_RE, "$1$2: [REDACTED:AUTH]$4");
  text = text.replace(SQ_AUTH_HEADER_RE, "$1$2: [REDACTED:AUTH]$4");
  text = text.replace(
    UNQUOTED_AUTH_HEADER_RE,
    (full, headerName: string, value: string, offset: number, src: string) => {
      const valueStart = offset + full.length - value.length;
      if (isNextLineYamlSiblingOrSecretKey(src, offset, valueStart, value)) {
        return full;
      }
      if (YAML_BLOCK_SCALAR_VALUE_REST_RE.test(value)) {
        return full;
      }
      const colonIdx = full.indexOf(":");
      if (
        colonIdx !== -1 &&
        SECRET_FIELD_KEY_EXACT_RE.test(headerName) &&
        isStartOfYamlMappingLine(src, offset) &&
        ((value.startsWith("#") &&
          full.length > value.length &&
          isHorizontalWhitespace(full.charCodeAt(full.length - value.length - 1))) ||
          YAML_NEXT_LINE_PROPERTY_ONLY_RE.test(` ${value}`))
      ) {
        return full;
      }
      const pemInValue = scanPrivateKeyBlocks(value, PEM_TAIL_CHARS);
      if (pemInValue.unclosedBeginIdx !== -1) {
        return `${headerName}: [REDACTED:AUTH] ${pemInValue.text.slice(pemInValue.unclosedBeginIdx)}`;
      }
      return `${headerName}: [REDACTED:AUTH]`;
    },
  );

  text = redactUrlTokens(text);
  text = redactRelativeUrlQueries(text);
  text = text.replace(
    SENSITIVE_KV_PARAM_RE,
    (full, prefix: string, _value: string, offset: number, src: string) => {
      if (prefix.includes(":")) {
        const valueStart = offset + prefix.length;
        const lineEnd = src.indexOf("\n", valueStart);
        const restOfLine =
          lineEnd === -1 ? src.slice(valueStart) : src.slice(valueStart, lineEnd);
        if (isNextLineYamlSiblingOrSecretKey(src, offset, valueStart, restOfLine)) {
          return full;
        }
        if (YAML_BLOCK_SCALAR_VALUE_REST_RE.test(restOfLine)) {
          return full;
        }
        if (
          isStartOfYamlMappingLine(src, offset) &&
          ((restOfLine.startsWith("#") &&
            prefix.length > 0 &&
            isHorizontalWhitespace(prefix.charCodeAt(prefix.length - 1))) ||
            YAML_NEXT_LINE_PROPERTY_ONLY_RE.test(` ${restOfLine}`))
        ) {
          return full;
        }
      }
      return `${prefix}[REDACTED:SECRET]`;
    },
  );
  text = text.replace(SHORT_BEARER_RE, "$1[REDACTED:BEARER]");

  const cliResult = redactCliUserCredentialsWithState(text);
  text = cliResult.text;

  text = scrubSecretsAndPii(text, {
    redactPii: true,
    redactHighEntropy: true,
    redactLocalPaths: true,
  }).text;

  const pemAfterScrub = scanPrivateKeyBlocks(text, PEM_TAIL_CHARS);
  const openJsonMatch = OPEN_JSON_SECRET_STRING_RE.exec(text);
  const openJsonIdx =
    openJsonMatch && openJsonMatch.index !== undefined ? openJsonMatch.index : -1;

  // Detect unclosed armored private/secret key block vs unclosed JSON secret string
  // by whichever construct opened earliest before EOF.
  if (
    pemAfterScrub.unclosedBeginIdx !== -1 &&
    (openJsonIdx === -1 || pemAfterScrub.unclosedBeginIdx < openJsonIdx)
  ) {
    text = `${text.slice(0, pemAfterScrub.unclosedBeginIdx)}[REDACTED:PRIVATE_KEY]`;
    return {
      text,
      openState: { kind: "pem-key", tail: pemAfterScrub.unclosedTail },
    };
  }

  if (openJsonMatch && openJsonIdx !== -1) {
    const valuePart = openJsonMatch[2] ?? "";
    const prefix = openJsonMatch[1] ?? "";
    text = `${text.slice(0, openJsonIdx)}${prefix}[REDACTED:SECRET]`;
    return {
      text,
      openState: { kind: "json-string", escaped: countTrailingBackslashes(valuePart) % 2 === 1 },
    };
  }

  if (cliResult.openState) {
    return { text, openState: { kind: "cli", state: cliResult.openState } };
  }

  if (OPEN_JSON_SECRET_KEY_COLON_LINE_RE.test(text)) {
    return { text, openState: { kind: "awaiting-json-value" } };
  }

  const openYamlState = detectOpenYamlSecretState(text);
  if (openYamlState) {
    return { text, openState: openYamlState };
  }

  return { text, openState: null };
}

/**
 * Redacts captured tunnel subprocess stdout/stderr before embedding it in startup
 * failure errors (early exit, timeout). Strips ANSI/control sequences, scrubs HTTP
 * authorization/cookie/secret headers, strips URL userinfo/query/fragment parameters
 * (including signed URLs such as `?token=...` and `?X-Amz-Signature=...`), and runs
 * the repository's `scrubSecretsAndPii` pipeline.
 *
 * When `options.truncated` is true, prior multiline redaction state (such as an open
 * quoted `-u`/`--user` credential, PEM block, or JSON secret string) is unknown, so the
 * truncated stream is suppressed fail-closed. Streaming callers that want to retain safe
 * trailing diagnostics across truncation should accumulate via `createTunnelDiagnosticBuffer`.
 */
export function redactTunnelDiagnosticOutput(
  raw: string,
  options: RedactTunnelOutputOptions = {},
): string {
  if (!raw) {
    return "";
  }

  if (options.truncated) {
    return "[REDACTED:TRUNCATED_OUTPUT]";
  }

  const normalized = raw
    .replace(ANSI_ESCAPE_RE, "")
    .replace(/\r\n?/g, "\n")
    .replace(NON_NEWLINE_CONTROL_RE, "");

  return redactNormalizedTextWithOpenState(normalized).text.trim();
}

export interface TunnelDiagnosticBuffer {
  /** Feeds raw decoded subprocess output into the stateful streaming redactor. */
  append(chunk: string): void;
  /** Returns the bounded, fully redacted diagnostic tail for startup error reporting. */
  toRedactedString(): string;
  /** Clears retained buffers and parser state. */
  clear(): void;
}

type AnsiStreamMode = "none" | "esc" | "csi" | "nf" | "string";

function trimCommittedTail(text: string, maxChars: number): string {
  if (text.length <= maxChars) {
    return text;
  }
  const dropMin = text.length - maxChars;
  const nlIdx = text.indexOf("\n", dropMin - 1);
  if (nlIdx !== -1 && nlIdx + 1 < text.length) {
    return text.slice(nlIdx + 1);
  }
  return "";
}

function consumeCliOpenState(
  chunk: string,
  state: CliOpenState,
): {
  consumed: number;
  nextState: CliOpenState | null;
  emit: string;
} {
  const len = chunk.length;

  if (state.kind === "shell-token") {
    let i = 0;
    let emit = "";
    let inOuterQuote = state.inOuterQuote;

    if (state.quote !== null) {
      const res = scanQuotedSegmentEnd(
        chunk,
        0,
        state.quote,
        state.escaped,
        state.jsonEscapedRun,
      );
      if (!res.closed) {
        if (res.stoppedAtJsonBoundary) {
          return { consumed: res.end, nextState: null, emit: "" };
        }
        return {
          consumed: len,
          nextState: {
            ...state,
            escaped: res.escaped,
            jsonEscapedRun: res.jsonEscapedRun,
          },
          emit: "",
        };
      }
      i = res.end;
      if (inOuterQuote && state.outerQuoteToken) {
        emit += state.outerQuoteToken;
        inOuterQuote = false;
      }
      if (state.quote === "json-double" && isJsonClosingQuoteAt(chunk, i)) {
        return { consumed: i, nextState: null, emit };
      }
      if (i === len) {
        if (state.inArray || state.inObject) {
          return { consumed: len, nextState: null, emit };
        }
        return {
          consumed: len,
          nextState: {
            ...state,
            quote: null,
            escaped: false,
            jsonEscapedRun: 0,
            inOuterQuote: false,
          },
          emit,
        };
      }
      if (
        !isOuterQuotedContinuation(chunk.charCodeAt(i), state.inArray, state.inObject) ||
        (state.inJsonString && isJsonClosingQuoteAt(chunk, i))
      ) {
        return { consumed: i, nextState: null, emit };
      }
    }

    const argScan = scanShellArgTokenWithState(
      chunk,
      i,
      state.inJsonString,
      state.quote === null ? state.escaped : false,
      state.inArray,
      state.inObject,
    );
    return {
      consumed: argScan.end,
      nextState: argScan.end === len ? argScan.openState : null,
      emit,
    };
  }

  if (state.kind === "awaiting-shell-value") {
    let i = 0;
    if (state.pendingBackslash) {
      if (len === 0) {
        return { consumed: 0, nextState: state, emit: "" };
      }
      const first = chunk.charCodeAt(0);
      if (first === 0x0a /* \n */) {
        i = 1;
      } else {
        // The backslash escaped this character as the start of the shell argument token.
        const argScan = scanShellArgTokenWithState(chunk, 0, state.inJsonString, true);
        return {
          consumed: argScan.end,
          nextState: argScan.end === len ? argScan.openState : null,
          emit: "[REDACTED:CREDENTIALS]",
        };
      }
    }

    const sep = skipShellArgSeparator(chunk, i);
    if (sep.end === len) {
      return {
        consumed: len,
        nextState: {
          kind: "awaiting-shell-value",
          inJsonString: state.inJsonString,
          pendingBackslash: sep.endedWithBackslash,
        },
        emit: "",
      };
    }

    const argScan = scanShellArgTokenWithState(chunk, sep.end, state.inJsonString);
    if (argScan.end === sep.end) {
      // Hit a shell delimiter (e.g. `\n` or `;`) before any argument token appeared.
      return { consumed: sep.end, nextState: null, emit: "" };
    }
    return {
      consumed: argScan.end,
      nextState: argScan.end === len ? argScan.openState : null,
      emit: "[REDACTED:CREDENTIALS]",
    };
  }

  if (state.kind === "awaiting-array-value") {
    let i = 0;
    while (i < len && isWhitespaceCode(chunk.charCodeAt(i))) {
      i += 1;
    }
    if (i === len) {
      return { consumed: len, nextState: state, emit: "" };
    }
    let sawComma = state.sawComma;
    if (!sawComma) {
      if (chunk.charCodeAt(i) !== 0x2c /* , */) {
        return { consumed: i, nextState: null, emit: "" };
      }
      sawComma = true;
      i += 1;
      while (i < len && isWhitespaceCode(chunk.charCodeAt(i))) {
        i += 1;
      }
      if (i === len) {
        return { consumed: len, nextState: { kind: "awaiting-array-value", sawComma: true }, emit: "" };
      }
    }

    const valCode = chunk.charCodeAt(i);
    if (valCode === 0x22 /* " */) {
      const res = scanQuotedSegmentEnd(chunk, i + 1, "double");
      return {
        consumed: res.end,
        nextState: res.closed
          ? null
          : {
              kind: "array-quoted-value",
              quoteKind: "double",
              quoteToken: '"',
              escaped: res.escaped,
              jsonEscapedRun: 0,
            },
        emit: `"[REDACTED:CREDENTIALS]${res.closed ? '"' : ""}`,
      };
    }
    if (valCode === 0x27 /* ' */) {
      const res = scanQuotedSegmentEnd(chunk, i + 1, "single");
      return {
        consumed: res.end,
        nextState: res.closed
          ? null
          : {
              kind: "array-quoted-value",
              quoteKind: "single",
              quoteToken: "'",
              escaped: false,
              jsonEscapedRun: 0,
            },
        emit: `'[REDACTED:CREDENTIALS]${res.closed ? "'" : ""}`,
      };
    }
    if (valCode === 0x5c /* \ */ && i + 1 < len && chunk.charCodeAt(i + 1) === 0x22 /* " */) {
      const res = scanQuotedSegmentEnd(chunk, i + 2, "json-double");
      return {
        consumed: res.end,
        nextState:
          res.closed || res.stoppedAtJsonBoundary
            ? null
            : {
                kind: "array-quoted-value",
                quoteKind: "json-double",
                quoteToken: '\\"',
                escaped: false,
                jsonEscapedRun: res.jsonEscapedRun,
              },
        emit: `\\"[REDACTED:CREDENTIALS]${res.closed ? '\\"' : ""}`,
      };
    }
    const argEnd = scanArrayUnquotedToken(chunk, i);
    if (argEnd === i) {
      return { consumed: i, nextState: null, emit: "" };
    }
    return {
      consumed: argEnd,
      nextState: argEnd === len ? { kind: "array-unquoted-value" } : null,
      emit: "[REDACTED:CREDENTIALS]",
    };
  }

  if (state.kind === "array-quoted-value") {
    const res = scanQuotedSegmentEnd(
      chunk,
      0,
      state.quoteKind,
      state.escaped,
      state.jsonEscapedRun,
    );
    if (!res.closed) {
      if (res.stoppedAtJsonBoundary) {
        return { consumed: res.end, nextState: null, emit: "" };
      }
      return {
        consumed: len,
        nextState: {
          ...state,
          escaped: res.escaped,
          jsonEscapedRun: res.jsonEscapedRun,
        },
        emit: "",
      };
    }
    return { consumed: res.end, nextState: null, emit: state.quoteToken };
  }

  // state.kind === "array-unquoted-value"
  const argEnd = scanArrayUnquotedToken(chunk, 0);
  return {
    consumed: argEnd,
    nextState: argEnd === len ? state : null,
    emit: "",
  };
}

/**
 * Stateful streaming diagnostic buffer that redacts and preserves multiline redaction state
 * (open quoted `-u`/`--user` credentials, shell line continuations, PEM blocks, JSON secret
 * strings, and oversized lines) BEFORE truncating to `maxChars`, so crossing the 4,000-char
 * buffer limit can never expose the tail of a multiline credential while still preserving
 * safe trailing diagnostic lines.
 */
export function createTunnelDiagnosticBuffer(maxChars = 4000): TunnelDiagnosticBuffer {
  const limit = Math.max(256, Math.floor(maxChars));
  let ansiMode: AnsiStreamMode = "none";
  let ansiAllowBel = false;
  let ansiSawEsc = false;
  let pendingCr = false;

  let committedTail = "";
  let pending = "";
  let activeState: StreamActiveState | null = null;
  let hadContent = false;
  let droppedContent = false;

  const sanitizeStreamChunk = (raw: string): string => {
    const out: string[] = [];
    for (let idx = 0; idx < raw.length; idx += 1) {
      const code = raw.charCodeAt(idx);

      if (ansiMode !== "none") {
        if (ansiMode === "esc") {
          if (code === 0x5b /* [ */) {
            ansiMode = "csi";
            continue;
          }
          if (code === 0x5d /* ] */) {
            ansiMode = "string";
            ansiAllowBel = true;
            ansiSawEsc = false;
            continue;
          }
          if (
            code === 0x50 /* P */ ||
            code === 0x58 /* X */ ||
            code === 0x5e /* ^ */ ||
            code === 0x5f /* _ */
          ) {
            ansiMode = "string";
            ansiAllowBel = false;
            ansiSawEsc = false;
            continue;
          }
          if (code >= 0x20 && code <= 0x2f) {
            ansiMode = "nf";
            continue;
          }
          if (code >= 0x30 && code <= 0x7e) {
            ansiMode = "none";
            continue;
          }
          ansiMode = "none";
          // Fall through to process this byte normally.
        } else if (ansiMode === "csi") {
          if (code >= 0x40 && code <= 0x7e) {
            ansiMode = "none";
            continue;
          }
          if (code >= 0x20 && code <= 0x3f) {
            continue;
          }
          ansiMode = "none";
          // Malformed CSI ended early; process this byte normally.
        } else if (ansiMode === "nf") {
          if (code >= 0x30 && code <= 0x7e) {
            ansiMode = "none";
            continue;
          }
          if (code >= 0x20 && code <= 0x2f) {
            continue;
          }
          ansiMode = "none";
        } else if (ansiMode === "string") {
          if (ansiSawEsc) {
            ansiSawEsc = false;
            if (code === 0x5c /* \ */) {
              ansiMode = "none";
              continue;
            }
            // Start of a new ESC sequence terminated the previous string.
            ansiMode = "esc";
            idx -= 1;
            continue;
          }
          if (code === 0x1b /* ESC */) {
            ansiSawEsc = true;
            continue;
          }
          if (code === 0x9c /* C1 ST */ || (ansiAllowBel && code === 0x07 /* BEL */)) {
            ansiMode = "none";
            continue;
          }
          continue;
        }
      }

      if (code === 0x1b /* ESC */) {
        ansiMode = "esc";
        continue;
      }
      if (code === 0x9b /* C1 CSI */) {
        ansiMode = "csi";
        continue;
      }
      if (code === 0x9d /* C1 OSC */) {
        ansiMode = "string";
        ansiAllowBel = true;
        ansiSawEsc = false;
        continue;
      }
      if (code === 0x90 || code === 0x98 || code === 0x9e || code === 0x9f) {
        ansiMode = "string";
        ansiAllowBel = false;
        ansiSawEsc = false;
        continue;
      }

      if (code === 0x0d /* \r */) {
        pendingCr = true;
        out.push("\n");
        continue;
      }
      if (code === 0x0a /* \n */) {
        if (pendingCr) {
          pendingCr = false;
          continue;
        }
        out.push("\n");
        continue;
      }
      pendingCr = false;

      if (
        (code <= 0x08) ||
        code === 0x0b ||
        code === 0x0c ||
        (code >= 0x0e && code <= 0x1f) ||
        (code >= 0x7f && code <= 0x9f)
      ) {
        continue;
      }

      out.push(raw[idx]!);
    }
    return out.join("");
  };

  const commitRedacted = (redactedPart: string) => {
    if (!redactedPart) {
      return;
    }
    const combined = committedTail + redactedPart;
    if (combined.length > limit) {
      droppedContent = true;
      committedTail = trimCommittedTail(combined, limit);
    } else {
      committedTail = combined;
    }
  };

  const consumeActiveState = (text: string): string => {
    let remaining = text;
    while (activeState && remaining.length > 0) {
      if (activeState.kind === "cli") {
        const res = consumeCliOpenState(remaining, activeState.state);
        if (res.emit && !activeState.suppressEmit) {
          commitRedacted(res.emit);
        }
        const sawNewline =
          res.consumed > 0 && remaining.slice(0, res.consumed).includes("\n");
        const nextReturnCtx = sawNewline ? undefined : activeState.returnToDiscardLine;
        if (res.nextState) {
          activeState = {
            kind: "cli",
            state: res.nextState,
            returnToDiscardLine: nextReturnCtx,
            suppressEmit: activeState.suppressEmit,
          };
        } else if (nextReturnCtx) {
          activeState = {
            kind: "discard-line",
            tail: "",
            outerSquare: nextReturnCtx.outerSquare,
            outerBrace: nextReturnCtx.outerBrace,
            yamlHeader: nextReturnCtx.yamlHeader,
          };
        } else {
          activeState = null;
        }
        remaining = remaining.slice(res.consumed);
        continue;
      }

      if (activeState.kind === "pem-key") {
        const probe = activeState.tail + remaining;
        const endMatch = PRIVATE_KEY_END_RE.exec(probe);
        if (!endMatch || endMatch.index === undefined) {
          const nextReturnCtx = remaining.includes("\n")
            ? undefined
            : activeState.returnToDiscardLine;
          activeState = {
            kind: "pem-key",
            tail: probe.slice(-PEM_TAIL_CHARS),
            returnToDiscardLine: nextReturnCtx,
          };
          return "";
        }
        const endInProbe = endMatch.index + endMatch[0].length;
        const consumedInRemaining = Math.max(0, endInProbe - activeState.tail.length);
        const sawNewline =
          consumedInRemaining > 0 &&
          remaining.slice(0, consumedInRemaining).includes("\n");
        const nextReturnCtx = sawNewline ? undefined : activeState.returnToDiscardLine;
        activeState = nextReturnCtx
          ? {
              kind: "discard-line",
              tail: "",
              outerSquare: nextReturnCtx.outerSquare,
              outerBrace: nextReturnCtx.outerBrace,
              yamlHeader: nextReturnCtx.yamlHeader,
            }
          : null;
        remaining = remaining.slice(consumedInRemaining);
        continue;
      }

      if (activeState.kind === "json-string") {
        let escaped = activeState.escaped;
        let closedAt = -1;
        for (let k = 0; k < remaining.length; k += 1) {
          const c = remaining.charCodeAt(k);
          if (escaped) {
            escaped = false;
            continue;
          }
          if (c === 0x5c /* \ */) {
            escaped = true;
            continue;
          }
          if (c === 0x22 /* " */) {
            closedAt = k + 1;
            break;
          }
        }
        if (closedAt === -1) {
          const nextReturnCtx = remaining.includes("\n")
            ? undefined
            : activeState.returnToDiscardLine;
          activeState = {
            kind: "json-string",
            escaped,
            returnToDiscardLine: nextReturnCtx,
            suppressEmit: activeState.suppressEmit,
          };
          return "";
        }
        if (!activeState.suppressEmit) {
          commitRedacted('"');
        }
        const sawNewline = remaining.slice(0, closedAt).includes("\n");
        const nextReturnCtx = sawNewline ? undefined : activeState.returnToDiscardLine;
        activeState = nextReturnCtx
          ? {
              kind: "discard-line",
              tail: "",
              outerSquare: nextReturnCtx.outerSquare,
              outerBrace: nextReturnCtx.outerBrace,
              yamlHeader: nextReturnCtx.yamlHeader,
            }
          : null;
        remaining = remaining.slice(closedAt);
        continue;
      }

      if (activeState.kind === "awaiting-json-value") {
        let k = 0;
        while (k < remaining.length && isWhitespaceCode(remaining.charCodeAt(k))) {
          k += 1;
        }
        if (k === remaining.length) {
          if (!activeState.suppressEmit) {
            commitRedacted(remaining);
          }
          return "";
        }
        if (remaining.charCodeAt(k) === 0x22 /* " */) {
          if (!activeState.suppressEmit) {
            commitRedacted(`${remaining.slice(0, k + 1)}[REDACTED:SECRET]`);
          }
          activeState = {
            kind: "json-string",
            escaped: false,
            suppressEmit: activeState.suppressEmit,
          };
          remaining = remaining.slice(k + 1);
          continue;
        }
        if (!activeState.suppressEmit) {
          commitRedacted(remaining.slice(0, k));
        }
        activeState = null;
        remaining = remaining.slice(k);
        continue;
      }

      if (activeState.kind === "yaml-secret") {
        if (activeState.lineState === "in-comment-line") {
          const nlIdx = remaining.indexOf("\n");
          if (nlIdx === -1) {
            return "";
          }
          activeState = {
            ...activeState,
            lineState: "line-start",
            lineIndent: 0,
            indentBuf: "",
          };
          remaining = remaining.slice(nlIdx + 1);
          continue;
        }

        if (activeState.lineState === "in-secret-line") {
          const nlIdx = remaining.indexOf("\n");
          if (nlIdx === -1) {
            return "";
          }
          if (activeState.needEol && !activeState.suppressEmit) {
            commitRedacted("\n");
          }
          activeState = {
            ...activeState,
            lineState: "line-start",
            lineIndent: 0,
            indentBuf: "",
            needEol: false,
          };
          remaining = remaining.slice(nlIdx + 1);
          continue;
        }

        const maxIndentBuf = Math.max(activeState.baseIndent, 64);
        let k = 0;
        let lineIndent = activeState.lineIndent;
        let indentBuf = activeState.indentBuf;
        while (k < remaining.length && isHorizontalWhitespace(remaining.charCodeAt(k))) {
          lineIndent += 1;
          if (indentBuf.length < maxIndentBuf) {
            indentBuf += remaining[k]!;
          }
          k += 1;
        }
        if (k === remaining.length) {
          activeState = {
            ...activeState,
            lineState: "line-start",
            lineIndent,
            indentBuf,
          };
          return "";
        }
        if (remaining.charCodeAt(k) === 0x0a /* \n */) {
          if (!activeState.suppressEmit && !activeState.emitted) {
            commitRedacted("\n");
          }
          activeState = {
            ...activeState,
            lineState: "line-start",
            lineIndent: 0,
            indentBuf: "",
          };
          remaining = remaining.slice(k + 1);
          continue;
        }
        if (lineIndent <= activeState.baseIndent) {
          if (remaining.charCodeAt(k) === 0x23 /* # */) {
            const commentNlIdx = remaining.indexOf("\n", k);
            if (commentNlIdx === -1) {
              activeState = {
                ...activeState,
                lineState: "in-comment-line",
                lineIndent: 0,
                indentBuf: "",
              };
              return "";
            }
            activeState = {
              ...activeState,
              lineState: "line-start",
              lineIndent: 0,
              indentBuf: "",
            };
            remaining = remaining.slice(commentNlIdx + 1);
            continue;
          }
          const restored = indentBuf + remaining.slice(k);
          activeState = null;
          remaining = restored;
          continue;
        }

        const nlIdx = remaining.indexOf("\n", k);
        let emitted = activeState.emitted;
        let needEol = activeState.needEol;
        if (!activeState.suppressEmit && !emitted) {
          commitRedacted(`${indentBuf.slice(0, 64)}[REDACTED:SECRET]`);
          emitted = true;
          needEol = true;
        }
        if (nlIdx === -1) {
          activeState = {
            ...activeState,
            lineState: "in-secret-line",
            lineIndent: 0,
            indentBuf: "",
            emitted,
            needEol,
          };
          return "";
        }
        if (needEol && !activeState.suppressEmit) {
          commitRedacted("\n");
          needEol = false;
        }
        activeState = {
          ...activeState,
          lineState: "line-start",
          lineIndent: 0,
          indentBuf: "",
          emitted,
          needEol: false,
        };
        remaining = remaining.slice(nlIdx + 1);
        continue;
      }

      // activeState.kind === "discard-line"
      const nlIdx = remaining.indexOf("\n");
      const lineFragment = nlIdx === -1 ? remaining : remaining.slice(0, nlIdx);
      const nextYamlHeader = advanceDiscardLineYamlHeader(activeState.yamlHeader, lineFragment);
      const discardedPart = nlIdx === -1 ? remaining : remaining.slice(0, nlIdx + 1);
      const probe = activeState.tail + discardedPart;
      const detected = detectDiscardLineOpenState(
        probe,
        nlIdx !== -1,
        activeState.outerSquare,
        activeState.outerBrace,
      );
      if (detected) {
        if (nlIdx === -1) {
          const nextDiscardCtx: DiscardLineContext = {
            outerSquare: activeState.outerSquare,
            outerBrace: activeState.outerBrace,
            yamlHeader: nextYamlHeader,
          };
          advanceBracketDepth(probe, nextDiscardCtx);
          activeState = attachDiscardLineContext(detected, nextDiscardCtx);
          return "";
        }
        if (
          detected.kind === "yaml-secret" &&
          nextYamlHeader &&
          nextYamlHeader.phase === "comment"
        ) {
          activeState = createYamlSecretState(
            nextYamlHeader.baseIndent,
            nextYamlHeader.isBlockScalar || detected.isBlockScalar,
            true,
            false,
          );
        } else {
          activeState = detected;
        }
        remaining = remaining.slice(nlIdx + 1);
        continue;
      }
      if (nlIdx === -1) {
        let nextOuterSquare = activeState.outerSquare;
        let nextOuterBrace = activeState.outerBrace;
        let nextTail = probe;
        if (probe.length > DISCARD_TAIL_CHARS) {
          const dropLen = probe.length - DISCARD_TAIL_CHARS;
          const ctx: DiscardLineContext = {
            outerSquare: nextOuterSquare,
            outerBrace: nextOuterBrace,
          };
          advanceBracketDepth(probe.slice(0, dropLen), ctx);
          nextOuterSquare = ctx.outerSquare;
          nextOuterBrace = ctx.outerBrace;
          nextTail = probe.slice(dropLen);
        }
        activeState = {
          kind: "discard-line",
          tail: nextTail,
          outerSquare: nextOuterSquare,
          outerBrace: nextOuterBrace,
          yamlHeader: nextYamlHeader,
        };
        return "";
      }
      if (nextYamlHeader && nextYamlHeader.phase !== "verbatim-tag") {
        activeState = createYamlSecretState(
          nextYamlHeader.baseIndent,
          nextYamlHeader.isBlockScalar,
          true,
          false,
        );
        remaining = remaining.slice(nlIdx + 1);
        continue;
      }
      activeState = null;
      remaining = remaining.slice(nlIdx + 1);
    }
    return remaining;
  };

  const compactPending = () => {
    while (pending.length > limit) {
      const lastNl = pending.lastIndexOf("\n");
      if (lastNl !== -1) {
        let safeSplit = lastNl + 1;
        // If the line ending at `lastNl` looks like a YAML secret/block-scalar header, keep it with the next line.
        const prevNl = pending.lastIndexOf("\n", lastNl - 1);
        const lastCompleteLine = pending.slice(prevNl + 1, lastNl);
        if (prevNl !== -1 && isPotentialYamlHeaderLine(lastCompleteLine)) {
          safeSplit = prevNl + 1;
        }

        const prefix = pending.slice(0, safeSplit);
        const prefixRedacted = redactNormalizedTextWithOpenState(prefix);
        if (prefixRedacted.openState) {
          // A multiline construct is still open across `safeSplit`; commit `prefix`,
          // transition into `activeState`, and stream `tail` through `consumeActiveState`
          // so any trailing incomplete header (e.g. `  password: |` before `\n`) stays in `pending`.
          commitRedacted(prefixRedacted.text);
          activeState = prefixRedacted.openState;
          const tail = pending.slice(safeSplit);
          pending = "";
          if (tail) {
            const afterActive = consumeActiveState(tail);
            if (afterActive) {
              pending = afterActive;
              continue;
            }
          }
          return;
        }

        commitRedacted(prefixRedacted.text);
        pending = pending.slice(safeSplit);
        continue;
      }

      // Single oversized line (> limit chars) with no newline yet.
      const fullRedacted = redactNormalizedTextWithOpenState(pending);
      if (fullRedacted.openState) {
        commitRedacted(fullRedacted.text);
        activeState = fullRedacted.openState;
        pending = "";
        return;
      }

      droppedContent = true;
      const yamlHeader = parseDiscardLineYamlHeaderPrefix(pending);
      const dropLen = Math.max(0, pending.length - DISCARD_TAIL_CHARS);
      const ctx: DiscardLineContext = { outerSquare: 0, outerBrace: 0 };
      advanceBracketDepth(pending.slice(0, dropLen), ctx);
      activeState = {
        kind: "discard-line",
        tail: pending.slice(dropLen),
        outerSquare: ctx.outerSquare,
        outerBrace: ctx.outerBrace,
        yamlHeader,
      };
      pending = "";
      return;
    }
  };

  return {
    append(chunk: string): void {
      if (!chunk) {
        return;
      }
      hadContent = true;
      const clean = sanitizeStreamChunk(chunk);
      if (!clean) {
        return;
      }
      const afterActive = activeState ? consumeActiveState(clean) : clean;
      if (!afterActive) {
        return;
      }
      pending += afterActive;
      if (pending.length > limit) {
        compactPending();
      }
    },
    toRedactedString(): string {
      const pendingPart = pending ? redactNormalizedTextWithOpenState(pending).text : "";
      const combined = committedTail + pendingPart;
      if (!combined) {
        return hadContent && droppedContent ? "[REDACTED:TRUNCATED_OUTPUT]" : "";
      }
      const bounded = combined.length > limit ? trimCommittedTail(combined, limit) : combined;
      const trimmed = bounded.trim();
      if (!trimmed && hadContent && (droppedContent || combined.length > limit)) {
        return "[REDACTED:TRUNCATED_OUTPUT]";
      }
      return trimmed;
    },
    clear(): void {
      ansiMode = "none";
      ansiAllowBel = false;
      ansiSawEsc = false;
      pendingCr = false;
      committedTail = "";
      pending = "";
      activeState = null;
      hadContent = false;
      droppedContent = false;
    },
  };
}

/**
 * Redacts captured stdout and stderr diagnostic buffers independently (using each stream's
 * own truncation state) so interleaved chunks across streams can never split a header or
 * credential across another stream's output, then combines the sanitized results.
 */
export function redactTunnelStreamDiagnostics(streams: {
  stdout?: TunnelDiagnosticStream | TunnelDiagnosticBuffer;
  stderr?: TunnelDiagnosticStream | TunnelDiagnosticBuffer;
}): string {
  const parts: string[] = [];
  const resolveStream = (stream?: TunnelDiagnosticStream | TunnelDiagnosticBuffer): string => {
    if (!stream) {
      return "";
    }
    if ("toRedactedString" in stream) {
      return stream.toRedactedString();
    }
    return stream.text
      ? redactTunnelDiagnosticOutput(stream.text, { truncated: stream.truncated })
      : "";
  };
  const redactedStdout = resolveStream(streams.stdout);
  const redactedStderr = resolveStream(streams.stderr);
  if (redactedStdout) {
    parts.push(redactedStdout);
  }
  if (redactedStderr) {
    parts.push(redactedStderr);
  }
  return parts.join("\n");
}
