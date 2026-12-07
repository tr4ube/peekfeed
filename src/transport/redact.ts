import { scrubSecretsAndPii } from "../security/scrubber.ts";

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
}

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

function isUrlHardStopCode(code: number): boolean {
  return (
    isWhitespaceCode(code) ||
    code === 0x22 /* " */ ||
    code === 0x27 /* ' */ ||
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
    code === 0x5b /* [ */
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
    if (isUrlHardStopCode(code)) {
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

  const outer: OuterDelimiterState = { square: 0, paren: 0, brace: 0 };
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
    const end = scanUrlTokenEnd(text, restStart, outer);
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

function redactRelativeUrlQueries(text: string): string {
  const firstQ = text.indexOf("?");
  if (firstQ === -1) {
    return text;
  }

  const outer: OuterDelimiterState = { square: 0, paren: 0, brace: 0 };
  const parts: string[] = [];
  let cursor = 0;
  let qIdx = firstQ;

  while (qIdx !== -1) {
    let tokStart = qIdx;
    while (tokStart > cursor) {
      const code = text.charCodeAt(tokStart - 1);
      if (isUrlHardStopCode(code) || code === 0x3f /* ? */ || code === 0x23 /* # */) {
        break;
      }
      if (
        (code === 0x5b /* [ */ || code === 0x28 /* ( */) &&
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
    const queryStart = qIdx + 1;
    const end = scanUrlTokenEnd(text, queryStart, outer, true);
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

    parts.push(text.slice(cursor, queryStart));
    parts.push(replacement);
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

function isLineBreak(code: number): boolean {
  return code === 0x0a /* \n */ || code === 0x0d /* \r */;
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

function isOuterQuotedContinuation(code: number): boolean {
  return (
    !isShellArgDelimiter(code) &&
    code !== 0x2c /* , */ &&
    code !== 0x5d /* ] */ &&
    code !== 0x7d /* } */
  );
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

/**
 * Scans from `valueStart` (immediately after an opening quote) across line breaks until
 * the matching unescaped closing quote, or to EOF if unterminated. For JSON-escaped
 * `\"...\"`, an unescaped `"` closes the enclosing JSON string and stops the scan safely.
 */
function scanQuotedSegmentEnd(
  text: string,
  valueStart: number,
  quoteKind: CliQuoteKind,
): { end: number; closed: boolean } {
  const len = text.length;
  let i = valueStart;

  if (quoteKind === "single") {
    while (i < len) {
      const c = text.charCodeAt(i);
      i += 1;
      if (c === 0x27 /* ' */) {
        return { end: i, closed: true };
      }
    }
    return { end: len, closed: false };
  }

  if (quoteKind === "double") {
    while (i < len) {
      const c = text.charCodeAt(i);
      if (c === 0x5c /* \ */) {
        i += 1;
        if (i < len) {
          i += 1;
        }
        continue;
      }
      i += 1;
      if (c === 0x22 /* " */) {
        return { end: i, closed: true };
      }
    }
    return { end: len, closed: false };
  }

  // quoteKind === "json-double" (\"...\")
  while (i < len) {
    const c = text.charCodeAt(i);
    if (c === 0x22 /* " */) {
      return { end: i, closed: false };
    }
    if (c === 0x5c /* \ */ && i + 1 < len) {
      const escaped = text.charCodeAt(i + 1);
      if (escaped === 0x22 /* " */) {
        return { end: i + 2, closed: true };
      }
      if (escaped === 0x5c /* \ */) {
        if (
          i + 3 < len &&
          text.charCodeAt(i + 2) === 0x5c &&
          (text.charCodeAt(i + 3) === 0x22 || text.charCodeAt(i + 3) === 0x5c)
        ) {
          i += 4;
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
  return { end: len, closed: false };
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

/**
 * Consumes a single contiguous shell argv token starting at `start`, including
 * mixed-quoted concatenations such as `build:"dummy phrase"`, `'user':"a \"b\" c"`,
 * `build:$'a \'b\''`, backslash-escaped characters, and JSON-escaped `\"...\"` values.
 * Open quotes continue across line breaks until the matching unescaped closing quote,
 * or safely to EOF when unterminated, in linear time.
 */
function scanShellArgToken(text: string, start: number, inJsonString = false): number {
  const len = text.length;
  let i = start;

  while (i < len) {
    const code = text.charCodeAt(i);
    if (isShellArgDelimiter(code)) {
      break;
    }

    if (code === 0x22 /* " */) {
      if (inJsonString) {
        break;
      }
      const res = scanQuotedSegmentEnd(text, i + 1, "double");
      i = res.end;
      if (!res.closed) {
        return i;
      }
      continue;
    }

    if (code === 0x27 /* ' */) {
      const res = scanQuotedSegmentEnd(text, i + 1, "single");
      i = res.end;
      if (!res.closed) {
        return i;
      }
      continue;
    }

    if (code === 0x24 /* $ */ && i + 1 < len && text.charCodeAt(i + 1) === 0x27 /* ' */) {
      // ANSI-C quoted segment $'...'
      i += 2;
      let closed = false;
      while (i < len) {
        const c = text.charCodeAt(i);
        if (c === 0x5c /* \ */) {
          i += 1;
          if (i < len) {
            i += 1;
          }
          continue;
        }
        i += 1;
        if (c === 0x27 /* ' */) {
          closed = true;
          break;
        }
      }
      if (!closed) {
        return i;
      }
      continue;
    }

    if (code === 0x60 /* ` */) {
      i += 1;
      let closed = false;
      while (i < len) {
        const c = text.charCodeAt(i);
        if (c === 0x5c /* \ */) {
          i += 1;
          if (i < len) {
            i += 1;
          }
          continue;
        }
        i += 1;
        if (c === 0x60 /* ` */) {
          closed = true;
          break;
        }
      }
      if (!closed) {
        return i;
      }
      continue;
    }

    if (code === 0x5c /* \ */ && i + 1 < len) {
      const next = text.charCodeAt(i + 1);
      if (next === 0x22 /* " */) {
        // JSON-escaped double-quoted segment: \"...\"
        const res = scanQuotedSegmentEnd(text, i + 2, "json-double");
        i = res.end;
        if (!res.closed || isJsonClosingQuoteAt(text, i)) {
          return i;
        }
        continue;
      }
      if (!isLineBreak(next)) {
        i += 2;
        continue;
      }
    }

    i += 1;
  }

  return i;
}

function redactCliUserCredentials(text: string): string {
  const len = text.length;
  const parts: string[] = [];
  let cursor = 0;
  let i = 0;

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
        isCliPrefixBoundary(prev) || (isJsonQuoteStart && prev === 0x22 /* " */);
      if (!validBoundary) {
        i += 1;
        continue;
      }
    }

    // Quoted option forms:
    // - "--user=...", '--user=...', \"--user=...\", "-u=...", '-u=...', \"-u=...\"
    // - "--user" <arg>, "-u" <arg>, '--user' <arg>, '-u' <arg>, \"--user\" <arg>, \"-u\" <arg>
    // - JSON/array argv: ["--user","<arg>"], ["-u", "<arg>"], [\"--user\",\"<arg>\"]
    // - Outer-quoted attached short option: "-udemo:dummy", '-udemo:dummy', \"-udemo:dummy\"
    if (isQuoteStart) {
      const quoteKind: CliQuoteKind = isJsonQuoteStart
        ? "json-double"
        : code === 0x22
          ? "double"
          : "single";
      const quoteToken =
        quoteKind === "json-double" ? '\\"' : quoteKind === "double" ? '"' : "'";
      const innerStart = i + quoteToken.length;

      // 1. Outer-quoted --user=... or -u=...
      let eqEnd = -1;
      if (text.startsWith("--user=", innerStart)) {
        eqEnd = innerStart + 7;
      } else if (text.startsWith("-u=", innerStart)) {
        eqEnd = innerStart + 3;
      }

      if (eqEnd !== -1) {
        const res = scanQuotedSegmentEnd(text, eqEnd, quoteKind);
        let j = res.end;
        if (
          res.closed &&
          j < len &&
          isOuterQuotedContinuation(text.charCodeAt(j)) &&
          !(quoteKind === "json-double" && isJsonClosingQuoteAt(text, j))
        ) {
          j = scanShellArgToken(text, j, quoteKind === "json-double");
        }

        parts.push(text.slice(cursor, eqEnd));
        parts.push(`[REDACTED:CREDENTIALS]${res.closed ? quoteToken : ""}`);
        cursor = j;
        i = j;
        continue;
      }

      // 2. Complete quoted option name: "--user", "-u", '--user', '-u', \"--user\", \"-u\"
      let optEnd = -1;
      let isShortQuoted = false;
      if (text.startsWith(`--user${quoteToken}`, innerStart)) {
        optEnd = innerStart + 6 + quoteToken.length;
      } else if (text.startsWith(`-u${quoteToken}`, innerStart)) {
        optEnd = innerStart + 2 + quoteToken.length;
        isShortQuoted = true;
      }

      if (optEnd !== -1) {
        const inJson = quoteKind === "json-double";

        // "--user"=<arg> or "-u"=<arg>
        if (optEnd < len && text.charCodeAt(optEnd) === 0x3d /* = */) {
          const valueStart = optEnd + 1;
          const argEnd = scanShellArgToken(text, valueStart, inJson);
          if (argEnd > valueStart) {
            parts.push(text.slice(cursor, valueStart));
            parts.push("[REDACTED:CREDENTIALS]");
            cursor = argEnd;
            i = argEnd;
            continue;
          }
          i = valueStart;
          continue;
        }

        // Attached continuation right after quoted short flag, e.g. "-u"demo:dummy
        if (
          isShortQuoted &&
          optEnd < len &&
          isOuterQuotedContinuation(text.charCodeAt(optEnd)) &&
          !(inJson && isJsonClosingQuoteAt(text, optEnd))
        ) {
          const argEnd = scanShellArgToken(text, optEnd, inJson);
          if (argEnd > optEnd) {
            parts.push(text.slice(cursor, optEnd));
            parts.push("[REDACTED:CREDENTIALS]");
            cursor = argEnd;
            i = argEnd;
            continue;
          }
        }

        // JSON/array argv separator: optional whitespace, ',', optional whitespace
        let wsEnd = optEnd;
        while (wsEnd < len && isWhitespaceCode(text.charCodeAt(wsEnd))) {
          wsEnd += 1;
        }
        if (wsEnd < len && text.charCodeAt(wsEnd) === 0x2c /* , */) {
          let valueStart = wsEnd + 1;
          while (valueStart < len && isWhitespaceCode(text.charCodeAt(valueStart))) {
            valueStart += 1;
          }
          if (valueStart < len) {
            const valCode = text.charCodeAt(valueStart);
            if (valCode === 0x22 /* " */) {
              const res = scanQuotedSegmentEnd(text, valueStart + 1, "double");
              parts.push(text.slice(cursor, valueStart + 1));
              parts.push(`[REDACTED:CREDENTIALS]${res.closed ? '"' : ""}`);
              cursor = res.end;
              i = res.end;
              continue;
            }
            if (valCode === 0x27 /* ' */) {
              const res = scanQuotedSegmentEnd(text, valueStart + 1, "single");
              parts.push(text.slice(cursor, valueStart + 1));
              parts.push(`[REDACTED:CREDENTIALS]${res.closed ? "'" : ""}`);
              cursor = res.end;
              i = res.end;
              continue;
            }
            if (
              valCode === 0x5c /* \ */ &&
              valueStart + 1 < len &&
              text.charCodeAt(valueStart + 1) === 0x22 /* " */
            ) {
              const res = scanQuotedSegmentEnd(text, valueStart + 2, "json-double");
              parts.push(text.slice(cursor, valueStart + 2));
              parts.push(`[REDACTED:CREDENTIALS]${res.closed ? '\\"' : ""}`);
              cursor = res.end;
              i = res.end;
              continue;
            }
            const argEnd = scanArrayUnquotedToken(text, valueStart);
            if (argEnd > valueStart) {
              parts.push(text.slice(cursor, valueStart));
              parts.push("[REDACTED:CREDENTIALS]");
              cursor = argEnd;
              i = argEnd;
              continue;
            }
          }
          i = valueStart;
          continue;
        }

        // Shell whitespace separator: "--user" <arg>, "-u" <arg>, '-u' <arg>, \"--user\" <arg>
        if (optEnd < len && isHorizontalWhitespace(text.charCodeAt(optEnd))) {
          let valueStart = optEnd;
          while (valueStart < len && isHorizontalWhitespace(text.charCodeAt(valueStart))) {
            valueStart += 1;
          }
          const argEnd = scanShellArgToken(text, valueStart, inJson);
          if (argEnd > valueStart) {
            parts.push(text.slice(cursor, valueStart));
            parts.push("[REDACTED:CREDENTIALS]");
            cursor = argEnd;
            i = argEnd;
            continue;
          }
          i = valueStart;
          continue;
        }

        i = optEnd;
        continue;
      }

      // 3. Outer-quoted attached short option: "-udemo:dummy", '-udemo:dummy', \"-udemo:dummy\"
      if (text.startsWith("-u", innerStart)) {
        const valueStart = innerStart + 2;
        const res = scanQuotedSegmentEnd(text, valueStart, quoteKind);
        let j = res.end;
        if (
          res.closed &&
          j < len &&
          isOuterQuotedContinuation(text.charCodeAt(j)) &&
          !(quoteKind === "json-double" && isJsonClosingQuoteAt(text, j))
        ) {
          j = scanShellArgToken(text, j, quoteKind === "json-double");
        }

        parts.push(text.slice(cursor, valueStart));
        parts.push(`[REDACTED:CREDENTIALS]${res.closed ? quoteToken : ""}`);
        cursor = j;
        i = j;
        continue;
      }

      i += 1;
      continue;
    }

    // Unquoted --user or -u
    let flagEnd = -1;
    let isShort = false;
    if (text.startsWith("--user", i)) {
      flagEnd = i + 6;
    } else if (text.startsWith("-u", i)) {
      flagEnd = i + 2;
      isShort = true;
    }

    if (flagEnd === -1 || flagEnd >= len) {
      i += 1;
      continue;
    }

    const afterFlag = text.charCodeAt(flagEnd);

    // --user=<arg> or -u=<arg>
    if (afterFlag === 0x3d /* = */) {
      const valueStart = flagEnd + 1;
      const argEnd = scanShellArgToken(text, valueStart);
      if (argEnd > valueStart) {
        parts.push(text.slice(cursor, valueStart));
        parts.push("[REDACTED:CREDENTIALS]");
        cursor = argEnd;
        i = argEnd;
        continue;
      }
      i = valueStart;
      continue;
    }

    // --user <arg> or -u <arg>
    if (isHorizontalWhitespace(afterFlag)) {
      let valueStart = flagEnd;
      while (valueStart < len && isHorizontalWhitespace(text.charCodeAt(valueStart))) {
        valueStart += 1;
      }
      const argEnd = scanShellArgToken(text, valueStart);
      if (argEnd > valueStart) {
        parts.push(text.slice(cursor, valueStart));
        parts.push("[REDACTED:CREDENTIALS]");
        cursor = argEnd;
        i = argEnd;
        continue;
      }
      i = valueStart;
      continue;
    }

    // Attached short flag: -udemo:dummy, -u"demo:dummy", -uuser:"p a s s", etc.
    if (isShort) {
      const argEnd = scanShellArgToken(text, flagEnd);
      if (argEnd > flagEnd) {
        parts.push(text.slice(cursor, flagEnd));
        parts.push("[REDACTED:CREDENTIALS]");
        cursor = argEnd;
        i = argEnd;
        continue;
      }
    }

    i += 1;
  }

  if (cursor === 0) {
    return text;
  }
  if (cursor < len) {
    parts.push(text.slice(cursor));
  }
  return parts.join("");
}

/**
 * Redacts captured tunnel subprocess stdout/stderr before embedding it in startup
 * failure errors (early exit, timeout). Strips ANSI/control sequences, scrubs HTTP
 * authorization/cookie/secret headers, strips URL userinfo/query/fragment parameters
 * (including signed URLs such as `?token=...` and `?X-Amz-Signature=...`), and runs
 * the repository's `scrubSecretsAndPii` pipeline.
 */
export function redactTunnelDiagnosticOutput(
  raw: string,
  options: RedactTunnelOutputOptions = {},
): string {
  if (!raw) {
    return "";
  }

  let text = raw
    .replace(ANSI_ESCAPE_RE, "")
    .replace(/\r\n?/g, "\n")
    .replace(NON_NEWLINE_CONTROL_RE, "");

  if (options.truncated) {
    const firstNewline = text.indexOf("\n");
    if (firstNewline === -1) {
      return "[REDACTED:TRUNCATED_OUTPUT]";
    }
    text = text.slice(firstNewline + 1);
  }

  text = text.replace(JSON_AUTH_HEADER_RE, "$1[REDACTED:AUTH]$3");
  text = text.replace(DQ_AUTH_HEADER_RE, "$1$2: [REDACTED:AUTH]$4");
  text = text.replace(SQ_AUTH_HEADER_RE, "$1$2: [REDACTED:AUTH]$4");
  text = text.replace(UNQUOTED_AUTH_HEADER_RE, "$1: [REDACTED:AUTH]");

  text = redactUrlTokens(text);
  text = redactRelativeUrlQueries(text);
  text = text.replace(SENSITIVE_KV_PARAM_RE, "$1[REDACTED:SECRET]");
  text = text.replace(SHORT_BEARER_RE, "$1[REDACTED:BEARER]");
  text = redactCliUserCredentials(text);

  text = scrubSecretsAndPii(text, {
    redactPii: true,
    redactHighEntropy: true,
    redactLocalPaths: true,
  }).text;

  return text.trim();
}

/**
 * Redacts captured stdout and stderr diagnostic buffers independently (using each stream's
 * own truncation state) so interleaved chunks across streams can never split a header or
 * credential across another stream's output, then combines the sanitized results.
 */
export function redactTunnelStreamDiagnostics(streams: {
  stdout?: TunnelDiagnosticStream;
  stderr?: TunnelDiagnosticStream;
}): string {
  const parts: string[] = [];
  const redactedStdout = streams.stdout?.text
    ? redactTunnelDiagnosticOutput(streams.stdout.text, {
        truncated: streams.stdout.truncated,
      })
    : "";
  const redactedStderr = streams.stderr?.text
    ? redactTunnelDiagnosticOutput(streams.stderr.text, {
        truncated: streams.stderr.truncated,
      })
    : "";
  if (redactedStdout) {
    parts.push(redactedStdout);
  }
  if (redactedStderr) {
    parts.push(redactedStderr);
  }
  return parts.join("\n");
}
