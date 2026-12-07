import { closeSync, constants, fstatSync, openSync, readdirSync, readFileSync } from "node:fs";
import { join } from "node:path";

const SENSITIVE_KEY_HINT = /(?:KEY|SECRET|TOKEN|PASS|PWD|AUTH|CREDENTIAL|PRIVATE|DSN|URI|URL|COOKIE|SESSION|SIGNING)/i;

const SAFE_COMMON_VALUES = new Set([
  "true",
  "false",
  "yes",
  "no",
  "on",
  "off",
  "null",
  "none",
  "undefined",
  "localhost",
  "127.0.0.1",
  "0.0.0.0",
  "development",
  "production",
  "staging",
  "test",
  "debug",
  "info",
  "warn",
  "error",
]);

const ENV_TEMPLATE_FILES = new Set([".env.example", ".env.sample", ".env.template"]);

export interface EnvMaskResult {
  text: string;
  count: number;
}

const ENV_QUOTES = new Set(['"', "'", "`"]);

/** A dotenv-style identifier key (what `dotenv` and Bun accept without ambiguity). */
const STRICT_ENV_KEY_RE = /^[A-Za-z_][A-Za-z0-9_]*$/;

function isInlineSpace(ch: string | undefined): boolean {
  return ch === " " || ch === "\t";
}

/** Find the first unescaped `quote` at or after `from` (dotenv / Bun style `\"` escapes). */
function findEscapeAwareClose(src: string, quote: string, from: number): number {
  for (let i = from; i < src.length; i += 1) {
    const ch = src[i];
    if (ch === "\\") {
      i += 1;
      continue;
    }
    if (ch === quote) {
      return i;
    }
  }
  return -1;
}

/**
 * Dotenv-compatible assignment parser (modelled on Node's `util.parseEnv`, which Bun and the
 * `dotenv` package agree with for the cases that matter here):
 *
 * - `#` starts a comment in unquoted values even without preceding whitespace
 *   (`TOKEN=dummy-value#comment` exposes `dummy-value` to the app);
 * - `'...'`, `"..."` and `` `...` `` values keep `#` literally and may span multiple lines;
 * - `export KEY=...` prefixes are stripped;
 * - a key that is not a plain identifier (`SOME BAD KEY`, `MY-KEY`, `1KEY`) never swallows the
 *   following lines into a multiline quoted value on its own authority: runtimes disagree (Bun drops
 *   `SOME BAD KEY="` and loads the next line's `TOKEN=...`, Node keeps the multiline value), so both
 *   readings are reported and parsing resumes on the very next line;
 * - double-quoted values expand `\n`; both the expanded and the raw on-disk form are returned so
 *   either rendering is masked. Where runtimes disagree on `\"` escapes, both readings are returned.
 *
 * Over-reporting candidate values is safe for a masker; under-reporting leaks.
 */
function parseEnvAssignments(content: string): Array<{ key: string; values: string[] }> {
  const src = content.replace(/\r\n?/g, "\n");
  const out: Array<{ key: string; values: string[] }> = [];
  let pos = 0;

  while (pos < src.length) {
    let lineEnd = src.indexOf("\n", pos);
    if (lineEnd === -1) {
      lineEnd = src.length;
    }
    const line = src.slice(pos, lineEnd);
    const trimmedLine = line.trim();
    const eqIndex = line.indexOf("=");
    if (!trimmedLine || trimmedLine.startsWith("#") || eqIndex === -1) {
      pos = lineEnd + 1;
      continue;
    }

    const key = line.slice(0, eqIndex).trim().replace(/^export\s+/, "").trim();
    if (!key) {
      pos = lineEnd + 1;
      continue;
    }

    const strictKey = STRICT_ENV_KEY_RE.test(key);

    let i = pos + eqIndex + 1;
    while (i < lineEnd && isInlineSpace(src[i])) {
      i += 1;
    }
    const first = src[i];

    if (first !== undefined && i < lineEnd && ENV_QUOTES.has(first)) {
      const close = src.indexOf(first, i + 1);
      if (close !== -1) {
        const inner = src.slice(i + 1, close);
        const values = [inner];
        if (first === '"') {
          const expanded = inner.replace(/\\n/g, "\n");
          if (expanded !== inner) {
            values.push(expanded);
          }
          const escapeAwareClose = findEscapeAwareClose(src, first, i + 1);
          if (escapeAwareClose !== -1 && escapeAwareClose !== close) {
            values.push(src.slice(i + 1, escapeAwareClose));
          }
        }
        out.push({ key, values });
        if (!strictKey && close > lineEnd) {
          // Malformed key: also parse the "swallowed" lines as standalone assignments, because a
          // runtime that rejects this key (Bun / dotenv) will load them.
          pos = lineEnd + 1;
          continue;
        }
        const nextNewline = src.indexOf("\n", close + 1);
        pos = nextNewline === -1 ? src.length : nextNewline + 1;
        continue;
      }
      // Unclosed quote: runtimes take the rest of the line verbatim (quote included).
      out.push({ key, values: [src.slice(i, lineEnd).trim()] });
      pos = lineEnd + 1;
      continue;
    }

    const rawValue = src.slice(i, lineEnd);
    const hashIdx = rawValue.indexOf("#");
    const value = (hashIdx === -1 ? rawValue : rawValue.slice(0, hashIdx)).trim();
    out.push({ key, values: [value] });
    pos = lineEnd + 1;
  }

  return out;
}

/**
 * Parse literal secret values from a `.env` file body.
 *
 * Security note: Literal value masking is a seatbelt, not a vault — values transformed
 * via base64, URL-encoding, or slicing will not match literally and rely on downstream
 * pattern/entropy scrubbing and path blocklisting.
 */
export function parseEnvLiterals(content: string): string[] {
  const literals = new Set<string>();

  for (const { key, values } of parseEnvAssignments(content)) {
    const minLen = SENSITIVE_KEY_HINT.test(key) ? 4 : 8;
    for (const value of values) {
      if (!value.trim()) {
        continue;
      }
      if (SAFE_COMMON_VALUES.has(value.toLowerCase())) {
        continue;
      }
      if (value.length < minLen) {
        continue;
      }
      literals.add(value);
    }
  }

  return Array.from(literals).sort((a, b) => b.length - a.length);
}

/**
 * Discover `.env` / `.env.*` files directly inside `workspaceDir` (excluding template examples)
 * and extract literal values to mask at share start.
 */
export function loadEnvLiteralsFromDirectory(workspaceDir: string): string[] {
  let entries: string[];
  try {
    entries = readdirSync(workspaceDir);
  } catch {
    return [];
  }

  const allValues = new Set<string>();

  for (const entry of entries) {
    if (entry !== ".env" && !entry.startsWith(".env.")) {
      continue;
    }
    if (ENV_TEMPLATE_FILES.has(entry.toLowerCase())) {
      continue;
    }

    const fullPath = join(workspaceDir, entry);
    let fd: number | undefined;
    try {
      fd = openSync(fullPath, constants.O_RDONLY | constants.O_NONBLOCK | (constants.O_NOFOLLOW ?? 0));
      if (!fstatSync(fd).isFile()) {
        continue;
      }
      const content = readFileSync(fd, "utf8");
      for (const value of parseEnvLiterals(content)) {
        allValues.add(value);
      }
    } catch {
      // Ignore symlinks or unreadable files rather than crashing share startup.
    } finally {
      if (fd !== undefined) {
        try {
          closeSync(fd);
        } catch {
          // Ignore close errors.
        }
      }
    }
  }

  return Array.from(allValues).sort((a, b) => b.length - a.length);
}

export class EnvLiteralMasker {
  private readonly literals: string[];

  constructor(literals: readonly string[] = []) {
    const unique = new Set<string>();
    for (const val of literals) {
      if (val.length >= 4 && !SAFE_COMMON_VALUES.has(val.toLowerCase())) {
        unique.add(val);
      }
    }
    this.literals = Array.from(unique).sort((a, b) => b.length - a.length);
  }

  get size(): number {
    return this.literals.length;
  }

  getLiterals(): readonly string[] {
    return this.literals;
  }

  mask(input: string): EnvMaskResult {
    if (!input || this.literals.length === 0) {
      return { text: input, count: 0 };
    }

    let current = input;
    let count = 0;

    for (const literal of this.literals) {
      if (!current.includes(literal)) {
        continue;
      }
      const parts = current.split(literal);
      count += parts.length - 1;
      current = parts.join("[REDACTED:ENV]");
    }

    return { text: current, count };
  }
}
