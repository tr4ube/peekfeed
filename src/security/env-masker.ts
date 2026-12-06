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

function addDoubleQuotedVariants(values: Set<string>, raw: string): void {
  values.add(raw);
  values.add(raw.replace(/\\n/g, "\n"));
  values.add(raw.replace(/\\(["\\])/g, "$1"));
  values.add(raw.replace(/\\(["\\n])/g, (_match, ch: string) => (ch === "n" ? "\n" : ch)));
}

function escapeRegExp(value: string): string {
  return value.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
}

function nextLineOffset(src: string, from: number): number {
  const nl = src.indexOf("\n", from);
  return nl === -1 ? src.length : nl + 1;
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
 * - double-quoted values expand `\n` and (in dotenv/Bun) `\"`/`\\`; raw, `\n`-expanded, and
 *   unescaped forms are all returned so every runtime rendering is masked. Where `close` and
 *   `escapeAwareClose` land on different lines, both continuation line offsets are explored via a
 *   visited-offset worklist so neither interpretation skips subsequent secrets.
 *
 * Over-reporting candidate values is safe for a masker; under-reporting leaks.
 */
function parseEnvAssignments(content: string): Array<{ key: string; values: string[] }> {
  const src = content.replace(/\r\n?/g, "\n");
  const out: Array<{ key: string; values: string[] }> = [];
  const visited = new Set<number>();
  const worklist: number[] = [0];

  const enqueue = (offset: number) => {
    if (offset < src.length && !visited.has(offset)) {
      worklist.push(offset);
    }
  };

  while (worklist.length > 0) {
    let pos = worklist.pop()!;
    while (pos < src.length && !visited.has(pos)) {
      visited.add(pos);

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
          const valueSet = new Set<string>();
          let escapeAwareClose = -1;
          if (first === '"') {
            addDoubleQuotedVariants(valueSet, inner);
            escapeAwareClose = findEscapeAwareClose(src, first, i + 1);
            if (escapeAwareClose !== -1 && escapeAwareClose !== close) {
              addDoubleQuotedVariants(valueSet, src.slice(i + 1, escapeAwareClose));
            }
          } else {
            valueSet.add(inner);
          }
          out.push({ key, values: Array.from(valueSet) });

          const afterClose = nextLineOffset(src, close + 1);
          if (escapeAwareClose !== -1 && escapeAwareClose !== close) {
            const afterEscClose = nextLineOffset(src, escapeAwareClose + 1);
            if (afterEscClose !== afterClose) {
              enqueue(afterEscClose);
            }
          } else if (first === '"' && escapeAwareClose === -1 && close > lineEnd) {
            enqueue(lineEnd + 1);
          }

          if (!strictKey && close > lineEnd) {
            // Malformed key: also parse the "swallowed" lines as standalone assignments, because a
            // runtime that rejects this key (Bun / dotenv) will load them.
            enqueue(afterClose);
            pos = lineEnd + 1;
            continue;
          }
          pos = afterClose;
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
  private readonly pattern: RegExp | null;

  constructor(literals: readonly string[] = []) {
    const unique = new Set<string>();
    for (const val of literals) {
      if (val.length >= 4 && !SAFE_COMMON_VALUES.has(val.toLowerCase())) {
        unique.add(val);
      }
    }
    this.literals = Array.from(unique).sort((a, b) => b.length - a.length);
    this.pattern =
      this.literals.length > 0
        ? new RegExp(this.literals.map(escapeRegExp).join("|"), "g")
        : null;
  }

  get size(): number {
    return this.literals.length;
  }

  mask(input: string): EnvMaskResult {
    if (!input || !this.pattern) {
      return { text: input, count: 0 };
    }

    let count = 0;
    const text = input.replace(this.pattern, () => {
      count += 1;
      return "[REDACTED:ENV]";
    });

    return { text, count };
  }
}
