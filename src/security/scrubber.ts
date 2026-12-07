import type { RedactionCategory } from "../core/model.ts";
import { normalizePathForMatch } from "../core/scope.ts";

export interface ScrubOptions {
  redactPii?: boolean;
  redactHighEntropy?: boolean;
  redactLocalPaths?: boolean;
  workspaceRoot?: string;
}

export interface ScrubResult {
  text: string;
  count: number;
  categories: RedactionCategory[];
}

const PRIVATE_KEY_RE =
  /-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----/g;

// The authority capture stops at `,` `;` `@` quotes, angle brackets and whitespace so a second
// credential URL in a comma/semicolon-separated list is scanned on its own, never copied verbatim.
const CONNECTION_STRING_RE =
  /\b(postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|redis|rediss|amqp|amqps|mssql|https?):\/\/([^:\s/@"'`]*):([^@\s"'`/]+)@([^\s"'`<>@,;]*)/gi;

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

// Prefix matcher for JSON string secret fields; value boundaries are scanned in linear time
// by redactJsonSecretFields() so multiline JSON values are fully redacted while truncated
// single-line secrets never consume the opening quote of a subsequent field.
const JSON_SECRET_FIELD_PREFIX_RE = new RegExp(
  `"${SECRET_FIELD_KEY_PATTERN}"\\s*:\\s*"`,
  "gi",
);
const JSON_KEY_AT_RE = /"[A-Za-z0-9_.$@-]+"\s*:/y;
const JSON_KEY_LINE_PREFIX_RE = /^[ \t{[,]*$/;
const LINE_KV_SECRET_OPEN_QUOTE_RE = new RegExp(
  `^[ \\t]*(?:["']?${SECRET_FIELD_KEY_PATTERN}["']?[ \\t]*[:=][ \\t]*)$`,
  "i",
);

// Value forms, in order: closed "..." / '...'; an unterminated quote (redacted through end of
// line so trailing words never leak); or a bare token. After the separator, a single newline
// followed by indentation is allowed for YAML-style `password:\n  value`, but an unindented next
// line (another key) or a blank line is never consumed. An indented-next-line scalar is redacted through end of line
// so multi-word values never leak past the first space.
const KV_SECRET_FIELD_RE = new RegExp(
  `((?<![A-Za-z0-9_-])${SECRET_FIELD_KEY_PATTERN}[ \\t]*[:=][ \\t]*(?:\\r?\\n[ \\t]+)?)(?:(")([^"\\\\\\r\\n]*(?:\\\\.[^"\\\\\\r\\n]*)*)(")|(')([^'\\\\\\r\\n]*(?:\\\\.[^'\\\\\\r\\n]*)*)(')|(["'])([^\\r\\n]*)|(['"]?)((?<=\\n[ \\t]+)[^\\r\\n]+|[^\\s'",;}{\`]+)(['"]?))`,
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
const PATH_START = String.raw`(?<![\p{L}\p{N}_.@~/\\-])(?:file://(?:/(?=[A-Za-z]:))?)?`;
const PATH_SEPARATOR = String.raw`[/\\]+`;
const PATH_SEGMENT_CHAR = String.raw`[^\s/\\'"\x60<>()\[\]{},;:|]`;
const PATH_TAIL = String.raw`[^\s'"\x60<>()\[\]{},;:|]*`;
const WINDOWS_USER = String.raw`${PATH_SEGMENT_CHAR}+(?: +${PATH_SEGMENT_CHAR}+)*(?=[/\\]|['"\x60]|$)|${PATH_SEGMENT_CHAR}+`;
const HOME_PATH_RE = new RegExp(
  `${PATH_START}(?:[a-z]:${PATH_SEPARATOR}Users${PATH_SEPARATOR}(?:${WINDOWS_USER})|${PATH_SEPARATOR}(?:home|Users)${PATH_SEPARATOR}${PATH_SEGMENT_CHAR}+)` +
    `(${PATH_SEPARATOR}${PATH_TAIL})?`,
  "giu",
);

const QUOTED_HOME_PATH_RE =
  /(['"`])((?:file:\/\/(?:\/(?=[A-Za-z]:))?)?(?:[A-Za-z]:[/\\]+Users[/\\]+[^/\\"'`\r\n]+|[/\\]+(?:home|Users)[/\\]+[^/\\"'`\r\n]+))((?:[/\\]+[^"'`\r\n]*)?)\1/giu;

export function scrubLocalPaths(input: string, workspaceRoot?: string): Pick<ScrubResult, "text" | "count"> {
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
  text = text.replace(
    QUOTED_HOME_PATH_RE,
    (_full, quote: string, _homePrefix: string, rest: string) => {
      count += 1;
      const cleanRest = rest ? rest.replace(/[/\\]+/g, "/") : "";
      return `${quote}[REDACTED:HOME]${cleanRest}${quote}`;
    },
  );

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

function isLikelySecretHighEntropy(token: string): boolean {
  if (token.length < 28) {
    return false;
  }
  if (UUID_RE.test(token) || PURE_HEX_RE.test(token)) {
    return false;
  }
  // Avoid flagging file paths (e.g. src/components/SomethingLong/index.ts)
  if ((token.match(/\//g)?.length ?? 0) >= 2) {
    return false;
  }
  // Avoid camelCase / snake_case identifiers with no digits
  const hasLower = /[a-z]/.test(token);
  const hasUpper = /[A-Z]/.test(token);
  const hasDigit = /\d/.test(token);
  const classCount = Number(hasLower) + Number(hasUpper) + Number(hasDigit);
  if (classCount < 3) {
    return false;
  }
  return shannonEntropy(token) >= 3.8;
}

function isJsonKeyStartAt(input: string, index: number): boolean {
  JSON_KEY_AT_RE.lastIndex = index;
  return JSON_KEY_AT_RE.test(input);
}

function isValidMultilineJsonClose(input: string, closeIdx: number, lineStart: number): boolean {
  if (isJsonKeyStartAt(input, closeIdx)) {
    return false;
  }
  let j = closeIdx + 1;
  while (j < input.length && (input[j] === " " || input[j] === "\t")) {
    j += 1;
  }
  if (j < input.length) {
    const ch = input[j]!;
    if (ch !== "," && ch !== "}" && ch !== "]" && ch !== ";" && ch !== "\r" && ch !== "\n") {
      return false;
    }
  }
  if (j === input.length || input[j] === "\r" || input[j] === "\n") {
    const beforeQuoteOnLine = input.slice(lineStart, closeIdx);
    if (LINE_KV_SECRET_OPEN_QUOTE_RE.test(beforeQuoteOnLine)) {
      return false;
    }
  }
  return true;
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
        lineStart = i + 1;
        i += 1;
        continue;
      }
      if (ch === '"') {
        if (crossedNewline) {
          if (isValidMultilineJsonClose(input, i, lineStart)) {
            closeQuoteIdx = i;
            break;
          }
          const linePrefix = input.slice(lineStart, i);
          if (isJsonKeyStartAt(input, i)) {
            boundaryStopIdx = JSON_KEY_LINE_PREFIX_RE.test(linePrefix) ? prevLineEnd : i;
            break;
          }
          if (LINE_KV_SECRET_OPEN_QUOTE_RE.test(linePrefix)) {
            boundaryStopIdx = prevLineEnd;
            break;
          }
          // Stray unescaped quote inside an unclosed multiline secret; keep scanning.
          i += 1;
          continue;
        }
        if (!isJsonKeyStartAt(input, i)) {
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

  text = text.replace(CONNECTION_STRING_RE, (full, scheme: string, user: string, pass: string, host: string) => {
    if (ALREADY_REDACTED_EXACT_RE.test(`${user}:${pass}`)) {
      return full;
    }
    record("connection_string");
    return `${scheme}://[REDACTED:CREDENTIALS]@${host}`;
  });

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
      utOpen: string | undefined,
      utVal: string | undefined,
      uqOpen: string | undefined,
      uqVal: string | undefined,
      uqClose: string | undefined,
    ) => {
      const openQuote = dqOpen ?? sqOpen ?? utOpen ?? uqOpen ?? "";
      const value = dqVal ?? sqVal ?? utVal ?? uqVal ?? "";
      const closeQuote = dqClose ?? sqClose ?? uqClose ?? "";
      if (!value || ALREADY_REDACTED_EXACT_RE.test(value)) {
        return full;
      }
      record("secret_field");
      return `${prefix}${openQuote}[REDACTED:SECRET]${closeQuote}`;
    },
  );

  if (options.redactLocalPaths ?? true) {
    const localPaths = scrubLocalPaths(text, options.workspaceRoot);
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
    text = text.replace(HIGH_ENTROPY_TOKEN_RE, (full, token: string) => {
      if (!isLikelySecretHighEntropy(token)) {
        return full;
      }
      record("high_entropy");
      return "[REDACTED:HIGH_ENTROPY]";
    });
  }

  return {
    text,
    count,
    categories: Array.from(categories),
  };
}
