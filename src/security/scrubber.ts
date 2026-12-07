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

const PRIVATE_KEY_RE =
  /-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----/g;

const CONNECTION_STRING_SCHEME_RE =
  /\b(postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|redis|rediss|amqp|amqps|mssql|https?):\/\//gi;

function isControlOrWhitespace(code: number): boolean {
  return code <= 0x20 || code === 0x7f;
}

function isQuoteChar(ch: string | undefined): boolean {
  return ch === "'" || ch === '"' || ch === "`";
}

function isOuterSingleQuoteClose(input: string, quoteIdx: number): boolean {
  const next = input[quoteIdx + 1];
  if (next === undefined) {
    return true;
  }
  const nextCode = next.charCodeAt(0);
  if (isControlOrWhitespace(nextCode)) {
    return true;
  }
  if (next === ")" || next === "]" || next === "}" || next === ";" || next === ">") {
    return true;
  }
  if (next === ",") {
    const afterComma = input[quoteIdx + 2];
    return (
      afterComma === undefined ||
      isControlOrWhitespace(afterComma.charCodeAt(0)) ||
      isQuoteChar(afterComma)
    );
  }
  if (next === ":" || next === "+" || next === "|") {
    const afterOp = input[quoteIdx + 2];
    return (
      afterOp !== undefined &&
      (isControlOrWhitespace(afterOp.charCodeAt(0)) || isQuoteChar(afterOp))
    );
  }
  return false;
}

function isPrevTokenSeparator(ch: string | undefined): boolean {
  return (
    ch === "," ||
    ch === ";" ||
    ch === "(" ||
    ch === "[" ||
    ch === "{" ||
    ch === "+" ||
    ch === "|"
  );
}

/**
 * Authority-bounded connection-string credential scrubber:
 * locates `<scheme>://`, scans strictly within the URI authority (never crossing `/`, `?`, `#`,
 * whitespace, control chars, or an unmatched outer closing quote), finds the last `@` inside that
 * authority, verifies `user:pass` (allowing RFC 3986 userinfo characters including `'` and `,`),
 * and replaces `userinfo@` with `[REDACTED:CREDENTIALS]@` while preserving outer quotes, host,
 * port, path, query, and fragment.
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

    let authorityEnd = authorityStart;
    while (authorityEnd < input.length) {
      const ch = input[authorityEnd]!;
      const code = ch.charCodeAt(0);
      // Hard authority terminators: path, query, fragment, whitespace/control, and non-URI delimiters.
      if (
        ch === "/" ||
        ch === "?" ||
        ch === "#" ||
        isControlOrWhitespace(code) ||
        ch === '"' ||
        ch === "`" ||
        ch === "<" ||
        ch === ">" ||
        ch === "{" ||
        ch === "}" ||
        ch === "|" ||
        ch === "^"
      ) {
        break;
      }
      if (ch === "'") {
        // Count preceding backslashes to distinguish escaped `\'` from an unescaped closing quote.
        let backslashes = 0;
        for (let b = authorityEnd - 1; b >= authorityStart && input[b] === "\\"; b -= 1) {
          backslashes += 1;
        }
        const isEscaped = backslashes % 2 === 1;
        if (!isEscaped) {
          if (outerQuote === "'") {
            if (isOuterSingleQuoteClose(input, authorityEnd)) {
              break;
            }
          } else if (
            authorityEnd > authorityStart &&
            isPrevTokenSeparator(input[authorityEnd - 1])
          ) {
            break;
          }
        }
      }
      authorityEnd += 1;
    }

    const authority = input.slice(authorityStart, authorityEnd);
    const lastAt = authority.lastIndexOf("@");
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

const SECRET_FIELD_KEY_PATTERN =
  "(?:[A-Za-z0-9_-]*[_-])?(?:password|passwd|pwd|secret|token|api[_-]?key|access[_-]?token|refresh[_-]?token|client[_-]?secret|private[_-]?key|auth[_-]?token)";

const JSON_SECRET_FIELD_RE = new RegExp(
  `("${SECRET_FIELD_KEY_PATTERN}"\\s*:\\s*")([^"\\\\]*(?:\\\\.[^"\\\\]*)*)(")`,
  "gi",
);

const KV_SECRET_KEY_PATTERN = `(?:(?<![A-Za-z0-9_-])${SECRET_FIELD_KEY_PATTERN}|"${SECRET_FIELD_KEY_PATTERN}"|'${SECRET_FIELD_KEY_PATTERN}')`;

const YAML_NODE_PROPERTY = String.raw`(?:!<[^>\s]+>|![^\s,\[\]{}<>]*|&[^\s,\[\]{}]+)`;
const YAML_NODE_PROPERTIES_PREFIX = String.raw`(?:${YAML_NODE_PROPERTY}[ \t]+){0,2}`;
const YAML_BLOCK_SCALAR_INDICATOR = String.raw`[|>](?:[+-][1-9]|[1-9][+-]|[+-]|[1-9])?`;
const YAML_BLOCK_SCALAR_HEADER_RE = new RegExp(
  `^([ \\t]*(?:-[ \\t]+)*)(${KV_SECRET_KEY_PATTERN})[ \\t]*:[ \\t]*${YAML_NODE_PROPERTIES_PREFIX}(${YAML_BLOCK_SCALAR_INDICATOR})(?:[ \\t]+#[^\\r\\n]*)?[ \\t]*$`,
  "i",
);
const YAML_BLOCK_SCALAR_KEY_ONLY_RE = new RegExp(
  `^([ \\t]*(?:-[ \\t]+)*)(${KV_SECRET_KEY_PATTERN})[ \\t]*:(?:[ \\t]*${YAML_NODE_PROPERTY}(?:[ \\t]+${YAML_NODE_PROPERTY})?)?(?:[ \\t]+#[^\\r\\n]*)?[ \\t]*$`,
  "i",
);
const YAML_NEXT_LINE_BLOCK_SCALAR_RE = new RegExp(
  `^([ \\t]+)${YAML_NODE_PROPERTIES_PREFIX}(${YAML_BLOCK_SCALAR_INDICATOR})(?:[ \\t]+#[^\\r\\n]*)?[ \\t]*$`,
);
const YAML_BLOCK_SCALAR_REST_RE = new RegExp(
  `^${YAML_NODE_PROPERTIES_PREFIX}${YAML_BLOCK_SCALAR_INDICATOR}(?:[ \\t]+#[^\\r\\n]*)?[ \\t]*$`,
);
const YAML_NODE_PROPERTIES_ONLY_RE = new RegExp(
  `^${YAML_NODE_PROPERTY}(?:[ \\t]+${YAML_NODE_PROPERTY})?(?:[ \\t]+#[^\\r\\n]*)?[ \\t]*$`,
);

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

function hasIndentedBlockScalarOnNextLine(afterHeader: string, keyIndent: number): boolean {
  const lines = splitLinesPreservingEol(afterHeader);
  for (const line of lines) {
    if (line.content.trim().length === 0) {
      continue;
    }
    const match = YAML_NEXT_LINE_BLOCK_SCALAR_RE.exec(line.content);
    return match !== null && match[1]!.length > keyIndent;
  }
  return false;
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
      const keyOnlyMatch = YAML_BLOCK_SCALAR_KEY_ONLY_RE.exec(line.content);
      if (keyOnlyMatch) {
        const candidateKeyIndent = keyOnlyMatch[1]!.length;
        let nextNonBlank = i + 1;
        while (nextNonBlank < lines.length && lines[nextNonBlank]!.content.trim().length === 0) {
          nextNonBlank += 1;
        }
        if (nextNonBlank < lines.length) {
          const nextLineMatch = YAML_NEXT_LINE_BLOCK_SCALAR_RE.exec(lines[nextNonBlank]!.content);
          if (nextLineMatch && nextLineMatch[1]!.length > candidateKeyIndent) {
            keyIndent = candidateKeyIndent;
            headerEndIdx = nextNonBlank;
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

// Value forms, in order: closed "..." / '...' (supporting both YAML `''` doubled-apostrophe
// escapes and backslash escapes) / `...`; an unterminated quote (redacted through end of line so
// trailing words never leak); or a bare token. Keys may be unquoted or wrapped in single/double
// quotes. After the separator, a single newline followed by indentation is allowed for YAML-style
// `password:\n  value`, but an unindented next line (another key) or a blank line is never
// consumed. An indented-next-line scalar is redacted through end of line so multi-word values
// never leak past the first space.
const KV_SECRET_FIELD_RE = new RegExp(
  `(${KV_SECRET_KEY_PATTERN}[ \\t]*[:=][ \\t]*(?:(?:\\r\\n?|\\n)[ \\t]+)?)(?:` +
    `(")([^"\\\\\\r\\n]*(?:\\\\.[^"\\\\\\r\\n]*)*)(")|` +
    `(')([^'\\\\\\r\\n]*(?:(?:''|\\\\.)[^'\\\\\\r\\n]*)*)(')(?!')|` +
    "(`)([^`\\\\\\r\\n]*(?:\\\\.[^`\\\\\\r\\n]*)*)(`)|" +
    `(["'\`])([^\\r\\n]*)|` +
    `(['"\`]?)((?<=[\\r\\n][ \\t]+)[^\\r\\n]+|[^\\s'",;}{\`]+)(['"\`]?))`,
  "gi",
);

const EMAIL_RE = /\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b/g;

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
const PATH_SEGMENT_CHAR = String.raw`[^\s/\\'"\x60<>()\[\]{},;:|]`;
const PATH_TAIL = String.raw`[^\s'"\x60<>()\[\]{},;:|]*`;
const USER_SEGMENT = String.raw`(?:${PATH_SEGMENT_CHAR}|(?<=\p{L})\\?'(?=\p{L}))+`;
// For bare Windows home paths without a trailing separator, consume space-separated:
// 1. Title Case, initial, or all-uppercase surname tokens (e.g. `Carol Smith`, `Carol SMITH`,
//    `Mary O'Brien`, `Carol J. Smith`) while excluding short uppercase English connectors so
//    trailing prose like `C:\Users\Alice wrote code` or `C:\Users\Alice AND C:\Users\Bob`
//    is never swallowed; or
// 2. Multi-word account names of any capitalization (e.g. `C:\Users\alice smith`,
//    `C:\Users\alice o'neil`) when the path ends at line/string end, a closing delimiter,
//    another drive path, or a recognized English prose stopword/verb (so
//    `C:\Users\alice smith is ready` becomes `[REDACTED:HOME] is ready`, while
//    `C:\Users\alice in workspace`, `C:\Users\Alice wrote code`, and
//    `C:\Users\Alice and C:\Users\Bob` keep their trailing prose intact).
const WINDOWS_BARE_UPPER_STOPWORDS = String.raw`(?:AND|OR|TO|IN|ON|AT|BY|FOR|OF|IS|WAS|ARE|HAS|HAVE|HAD|THE|WITH|FROM|BUT|NOT|NOR|YET|SO|AS)`;
const WINDOWS_BARE_UPPER_PART = String.raw`(?!${WINDOWS_BARE_UPPER_STOPWORDS}(?![\p{L}\p{N}_'-]))\p{Lu}(?:(?<=\p{L})\\?'(?=\p{L})|[\p{Lu}-])+(?<![-])`;
const WINDOWS_BARE_NAME_PART = String.raw`(?:\p{Lu}\.|\p{Lu}(?:(?<=\p{L})\\?'(?=\p{L})|[\p{Lu}\p{N}_-])*\p{Ll}(?:(?<=\p{L})\\?'(?=\p{L})|[\p{L}\p{N}_-])*|${WINDOWS_BARE_UPPER_PART})`;
const WINDOWS_BARE_NAME_BOUNDARY = String.raw`(?=$|[\s'"\x60<>()\[\]{},;|]|:(?![/\\])|[.!?](?=$|[\s'"\x60<>()\[\]{},;:|]))`;
const WINDOWS_BARE_PROSE_STOPWORDS = String.raw`(?:and|or|to|in|on|at|by|for|of|is|was|are|were|be|been|being|the|a|an|with|from|but|not|nor|yet|so|as|if|then|else|when|where|while|into|onto|over|under|about|after|before|between|through|during|without|within|that|this|these|those|which|who|whom|whose|has|have|had|do|does|did|can|could|will|would|shall|should|may|might|must|wrote|read|reads|edited|ran|run|runs|exited|exit|failed|fail|fails|passed|pass|exists|exist|missing|found|opened|closed|created|deleted|removed|updated|changed|fixed|built|started|stopped|returned|printed|logged|contains|uses|used|needs|wants|says|said|told|asked|checked|tested|pushed|pulled|merged|committed|cloned|installed|configured|worked|works|working|ready|done|here|there|now|today|already|still|also|only|just|true|false)`;
const WINDOWS_BARE_LOWER_PART = String.raw`(?!${WINDOWS_BARE_PROSE_STOPWORDS}(?![\p{L}\p{N}_'-]))(?:\p{Ll}\.|[\p{Ll}\p{Lo}](?:(?<=\p{L})\\?'(?=\p{L})|[\p{L}\p{N}_-])*)`;
const WINDOWS_BARE_ISOLATED_FIRST = String.raw`(?:\p{L}\.|(?:${PATH_SEGMENT_CHAR}|(?<=\p{L})\\?'(?=\p{L}))+(?<![.!?]))`;
const WINDOWS_BARE_ISOLATED_PART = String.raw`(?:${WINDOWS_BARE_NAME_PART}|${WINDOWS_BARE_LOWER_PART})`;
const WINDOWS_BARE_ISOLATED_END = String.raw`(?=[ \t]*(?:$|\r\n?|\n)|['"\x60<>()\[\]{},;|]|:(?![/\\])|[.!?](?=$|[\s'"\x60<>()\[\]{},;:|])| +(?:[A-Za-z]:[/\\]|(?:${WINDOWS_BARE_PROSE_STOPWORDS}|${WINDOWS_BARE_UPPER_STOPWORDS})(?![\p{L}\p{N}_'-])))`;
const WINDOWS_USER = String.raw`${USER_SEGMENT}(?: +${USER_SEGMENT})+(?=[/\\])|${WINDOWS_BARE_NAME_PART}(?: +${WINDOWS_BARE_NAME_PART})+${WINDOWS_BARE_NAME_BOUNDARY}|${WINDOWS_BARE_ISOLATED_FIRST}(?: +${WINDOWS_BARE_ISOLATED_PART}){1,3}${WINDOWS_BARE_ISOLATED_END}|${USER_SEGMENT}`;
const HOME_PATH_RE = new RegExp(
  `${PATH_START}(?:[A-Za-z]:${PATH_SEPARATOR}[Uu][Ss][Ee][Rr][Ss]${PATH_SEPARATOR}(?:${WINDOWS_USER})|${PATH_SEPARATOR}(?:[Hh][Oo][Mm][Ee]|[Uu][Ss][Ee][Rr][Ss])${PATH_SEPARATOR}${USER_SEGMENT})` +
    `(${PATH_SEPARATOR}${PATH_TAIL})?`,
  "gu",
);
const STANDALONE_HOME_PATH_RE =
  /^(?:file:\/\/(?:\/(?=[A-Za-z]:))?)?(?:[A-Za-z]:[/\\]+Users[/\\]+[^/\\\r\n]+|[/\\]+(?:home|Users)[/\\]+[^/\\\r\n]+)([/\\]+[^\r\n]*)?$/i;

const QUOTED_HOME_PREFIX_START = String.raw`(?:file://(?:/(?=[A-Za-z]:))?)?`;
const SQ_USER_SEGMENT = String.raw`(?:\\'(?=[\p{L}\p{N}])|(?<=\p{L})''?(?=\p{L})|[^/\\'\r\n])+`;
const SQ_REST_CHAR = String.raw`\\'(?=[\p{L}\p{N}])|(?<=\p{L})''?(?=\p{L})|[^'\r\n]`;
const QUOTED_HOME_PATH_PATTERNS: readonly RegExp[] = [
  // Double-quoted paths: allow spaces and apostrophes freely inside "...".
  new RegExp(
    `(")(${QUOTED_HOME_PREFIX_START}(?:[A-Za-z]:[/\\\\]+Users[/\\\\]+[^/\\\\"\\r\\n]+|[/\\\\]+(?:home|Users)[/\\\\]+[^/\\\\"\\r\\n]+))((?:[/\\\\]+[^"\\r\\n]*)?)(")`,
    "giu",
  ),
  // Backtick-quoted paths: allow spaces and apostrophes freely inside `...`.
  new RegExp(
    "(`)" +
      `(${QUOTED_HOME_PREFIX_START}(?:[A-Za-z]:[/\\\\]+Users[/\\\\]+[^/\\\\\`\\r\\n]+|[/\\\\]+(?:home|Users)[/\\\\]+[^/\\\\\`\\r\\n]+))((?:[/\\\\]+[^\`\\r\\n]*)?)` +
      "(`)",
    "giu",
  ),
  // Single-quoted paths: allow spaces, escaped \', and internal letter'letter apostrophes.
  new RegExp(
    `(')(${QUOTED_HOME_PREFIX_START}(?:[A-Za-z]:[/\\\\]+Users[/\\\\]+${SQ_USER_SEGMENT}|[/\\\\]+(?:home|Users)[/\\\\]+${SQ_USER_SEGMENT}))((?:[/\\\\]+(?:${SQ_REST_CHAR})*)?)(')`,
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

  text = text.replace(PRIVATE_KEY_RE, () => {
    record("private_key");
    return "[REDACTED:PRIVATE_KEY]";
  });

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

  text = text.replace(JSON_SECRET_FIELD_RE, (full, prefix: string, value: string, suffix: string) => {
    if (!value || ALREADY_REDACTED_EXACT_RE.test(value)) {
      return full;
    }
    record("secret_field");
    return `${prefix}[REDACTED:SECRET]${suffix}`;
  });

  const yamlBlockResult = scrubYamlBlockScalars(text);
  text = yamlBlockResult.text;
  record("secret_field", yamlBlockResult.count);

  text = text.replace(
    KV_SECRET_FIELD_RE,
    (
      full,
      prefix: string,
      dqOpen: string | undefined,
      dqVal: string | undefined,
      dqClose: string | undefined,
      sqOpen: string | undefined,
      sqVal: string | undefined,
      sqClose: string | undefined,
      btOpen: string | undefined,
      btVal: string | undefined,
      btClose: string | undefined,
      utOpen: string | undefined,
      utVal: string | undefined,
      uqOpen: string | undefined,
      uqVal: string | undefined,
      uqClose: string | undefined,
      offset: number,
      source: string,
    ) => {
      const openQuote = dqOpen ?? sqOpen ?? btOpen ?? utOpen ?? uqOpen ?? "";
      const value = dqVal ?? sqVal ?? btVal ?? utVal ?? uqVal ?? "";
      const closeQuote = dqClose ?? sqClose ?? btClose ?? uqClose ?? "";
      if (!value || ALREADY_REDACTED_EXACT_RE.test(value)) {
        return full;
      }
      if (!openQuote && !closeQuote && /:[ \t]*(?:(?:\r\n?|\n)[ \t]+)?$/.test(prefix)) {
        const tailFromValue = source.slice(offset + prefix.length);
        const lineBreakIdx = tailFromValue.search(/[\r\n]/);
        const restOfHeaderLine =
          lineBreakIdx === -1 ? tailFromValue : tailFromValue.slice(0, lineBreakIdx);
        if (YAML_BLOCK_SCALAR_REST_RE.test(restOfHeaderLine)) {
          return full;
        }
        if (
          /:[ \t]*$/.test(prefix) &&
          lineBreakIdx !== -1 &&
          YAML_NODE_PROPERTIES_ONLY_RE.test(restOfHeaderLine)
        ) {
          let lineStart = offset;
          while (lineStart > 0 && source[lineStart - 1] !== "\n" && source[lineStart - 1] !== "\r") {
            lineStart -= 1;
          }
          const keyIndent = offset - lineStart;
          if (hasIndentedBlockScalarOnNextLine(tailFromValue.slice(lineBreakIdx), keyIndent)) {
            return full;
          }
        }
      }
      record("secret_field");
      return `${prefix}${openQuote}[REDACTED:SECRET]${closeQuote}`;
    },
  );

  if (options.redactLocalPaths ?? true) {
    const localPaths = scrubLocalPaths(text, options.workspaceRoot, {
      standalonePath: options.standalonePath,
    });
    text = localPaths.text;
    record("local_path", localPaths.count);
  }

  if (redactPii) {
    text = text.replace(EMAIL_RE, () => {
      record("pii_email");
      return "[REDACTED:EMAIL]";
    });

    text = text.replace(PHONE_RE, () => {
      record("pii_phone");
      return "[REDACTED:PHONE]";
    });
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
