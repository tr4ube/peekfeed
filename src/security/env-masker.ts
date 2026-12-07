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

/** Find the first unescaped `quote` at or after `from` (dotenv / Bun style `\"` / `\'` escapes). */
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
 * Find the closing `quote` at or after `from` under `python-dotenv`'s quoted regex
 * (`'((?:\\'|[^'])*)'` / `"((?:\\"|[^"])*)"`).
 *
 * Normally returns the first `quote` not directly preceded by `\` (so `\\'` still skips `'`).
 * When no unescaped `quote` exists before EOF, the regex backtracks the last `\<quote>` so `\`
 * matches `[^<quote>]` and the trailing `<quote>` closes the scalar — `backtrackClose` records
 * that position in the same O(n) pass with no backtracking.
 */
function findBackslashQuoteClose(
  src: string,
  quote: string,
  from: number,
): { close: number; backtrackClose: number } {
  let lastEscapedQuote = -1;
  for (let i = from; i < src.length; i += 1) {
    const ch = src[i];
    if (ch === "\\" && src[i + 1] === quote) {
      lastEscapedQuote = i + 1;
      i += 1;
      continue;
    }
    if (ch === quote) {
      return { close: i, backtrackClose: -1 };
    }
  }
  return { close: -1, backtrackClose: lastEscapedQuote };
}

function expandQuotedEscapes(
  raw: string,
  escapes: Readonly<Record<string, string>>,
): string {
  return raw.replace(/\\(.)/g, (match, ch: string) => escapes[ch] ?? match);
}

function addSingleQuotedVariants(values: Set<string>, raw: string): void {
  values.add(raw);
  // Unescape `\'` only while keeping `\\` intact.
  values.add(raw.replace(/\\(\\|')/g, (match, ch: string) => (ch === "'" ? "'" : match)));
  // Naive `\'` -> `'` replacement without consuming a preceding backslash (python-dotenv style).
  values.add(raw.replace(/\\'/g, "'"));
  // Unescape both `\'` and `\\`.
  values.add(expandQuotedEscapes(raw, { "'": "'", "\\": "\\" }));
}

function addDoubleQuotedVariants(values: Set<string>, raw: string): void {
  values.add(raw);
  // `\n`-only expansion (older dotenv / parsers that decode `\n` while keeping `\r` literal).
  values.add(raw.replace(/\\(\\|n)/g, (match, ch: string) => (ch === "n" ? "\n" : match)));
  values.add(raw.replace(/\\n/g, "\n"));
  // `\r`-only expansion.
  values.add(raw.replace(/\\(\\|r)/g, (match, ch: string) => (ch === "r" ? "\r" : match)));
  values.add(raw.replace(/\\r/g, "\r"));
  // Node `util.parseEnv` / Bun `--env-file`: expand `\n` and `\r` while keeping `\\` intact.
  values.add(
    raw.replace(/\\(\\|[nr])/g, (match, ch: string) =>
      ch === "n" ? "\n" : ch === "r" ? "\r" : match,
    ),
  );
  // npm `dotenv`: global `\n` and `\r` replacement without consuming preceding backslashes.
  values.add(raw.replace(/\\n/g, "\n").replace(/\\r/g, "\r"));
  // Unescape `\"` and `\\` only.
  values.add(expandQuotedEscapes(raw, { '"': '"', "\\": "\\" }));
  // Unescape `\"`, `\\`, and `\n` (leaving `\r` literal).
  values.add(expandQuotedEscapes(raw, { '"': '"', "\\": "\\", n: "\n" }));
  // Unescape `\"`, `\\`, `\n`, and `\r` (dotenv / Bun / godotenv).
  values.add(expandQuotedEscapes(raw, { '"': '"', "\\": "\\", n: "\n", r: "\r" }));
  // Unescape `\"`, `\\`, `\n`, `\r`, and `\t` (Ruby dotenv / common subset).
  values.add(
    expandQuotedEscapes(raw, { '"': '"', "\\": "\\", n: "\n", r: "\r", t: "\t" }),
  );
  // Unescape `\"`, `\'`, `\\`, `\b`, `\f`, `\n`, `\r`, `\t`, and `\v` (C-style subset without `\a`).
  values.add(
    expandQuotedEscapes(raw, {
      '"': '"',
      "'": "'",
      "\\": "\\",
      b: "\b",
      f: "\f",
      n: "\n",
      r: "\r",
      t: "\t",
      v: "\v",
    }),
  );
  // Complete python-dotenv double-quoted escapes (`\\[\\'"abfnrtv]` via `unicode-escape`).
  values.add(
    expandQuotedEscapes(raw, {
      '"': '"',
      "'": "'",
      "\\": "\\",
      a: "\x07",
      b: "\b",
      f: "\f",
      n: "\n",
      r: "\r",
      t: "\t",
      v: "\v",
    }),
  );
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
 * - double-quoted values expand `\n`, `\r` (including `\r\n`), and (across dotenv runtimes such as
 *   dotenv, Bun, godotenv, Ruby dotenv, and python-dotenv) `\t`, `\"`, `\'`, `\\`, `\a`, `\b`,
 *   `\f`, and `\v`; raw, newline/CR-expanded, and unescaped forms are all returned so every
 *   runtime rendering is masked;
 * - single-quoted values report both the POSIX/dotenv literal reading (up to the first `'`) and
 *   escape-aware / `python-dotenv` readings (handling `\'` and `\\` without expanding `\n`/`\r`).
 *   Where literal and escape-aware closing quotes land on different lines, every continuation line
 *   offset is explored via a visited-offset worklist so no interpretation skips subsequent secrets.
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
          let hasUnclosedEscapeView = false;
          const altCloses: number[] = [];
          if (first === '"' || first === "'") {
            const addVariants = first === '"' ? addDoubleQuotedVariants : addSingleQuotedVariants;
            addVariants(valueSet, inner);
            if (close > i + 1 && src[close - 1] === "\\") {
              const escapeAwareClose = findEscapeAwareClose(src, first, i + 1);
              if (escapeAwareClose === -1) {
                hasUnclosedEscapeView = true;
              } else {
                altCloses.push(escapeAwareClose);
                if (escapeAwareClose !== close) {
                  addVariants(valueSet, src.slice(i + 1, escapeAwareClose));
                }
              }

              const naiveResult = findBackslashQuoteClose(src, first, i + 1);
              if (naiveResult.close === -1) {
                hasUnclosedEscapeView = true;
              }
              const effectiveNaiveClose =
                naiveResult.close !== -1 ? naiveResult.close : naiveResult.backtrackClose;
              if (effectiveNaiveClose !== -1) {
                altCloses.push(effectiveNaiveClose);
                if (effectiveNaiveClose !== close && effectiveNaiveClose !== escapeAwareClose) {
                  addVariants(valueSet, src.slice(i + 1, effectiveNaiveClose));
                }
              }
            }
          } else {
            valueSet.add(inner);
          }

          if (hasUnclosedEscapeView) {
            valueSet.add(src.slice(i, lineEnd).trim());
          }
          out.push({ key, values: Array.from(valueSet) });

          const afterClose = nextLineOffset(src, close + 1);
          for (const altClose of altCloses) {
            if (altClose !== close) {
              const afterAltClose = nextLineOffset(src, altClose + 1);
              if (afterAltClose !== afterClose) {
                enqueue(afterAltClose);
              }
            }
          }
          if (hasUnclosedEscapeView && close > lineEnd) {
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
  // Aho-Corasick automaton over UTF-16 code units: finds the longest literal ending at every
  // index in O(input.length) time so overlapping literals starting at different positions
  // (e.g. `ABCD` + `CDdummyCredential` on `ABCDdummyCredential`) are merged without leaking tails.
  private readonly children: Array<Map<number, number>>;
  private readonly fail: number[];
  private readonly maxLen: number[];

  constructor(literals: readonly string[] = []) {
    const unique = new Set<string>();
    for (const val of literals) {
      if (val.length >= 4 && !SAFE_COMMON_VALUES.has(val.toLowerCase())) {
        unique.add(val);
      }
    }
    this.literals = Array.from(unique).sort((a, b) => b.length - a.length);
    this.children = [new Map<number, number>()];
    this.fail = [0];
    this.maxLen = [0];

    for (const literal of this.literals) {
      let node = 0;
      for (let i = 0; i < literal.length; i += 1) {
        const code = literal.charCodeAt(i);
        let next = this.children[node]!.get(code);
        if (next === undefined) {
          next = this.children.length;
          this.children[node]!.set(code, next);
          this.children.push(new Map<number, number>());
          this.fail.push(0);
          this.maxLen.push(0);
        }
        node = next;
      }
      if (literal.length > this.maxLen[node]!) {
        this.maxLen[node] = literal.length;
      }
    }

    const queue: number[] = [];
    for (const next of this.children[0]!.values()) {
      queue.push(next);
    }
    for (let head = 0; head < queue.length; head += 1) {
      const u = queue[head]!;
      for (const [code, v] of this.children[u]!) {
        let f = this.fail[u]!;
        while (f !== 0 && !this.children[f]!.has(code)) {
          f = this.fail[f]!;
        }
        const failNode = this.children[f]!.get(code) ?? 0;
        this.fail[v] = failNode;
        if (this.maxLen[failNode]! > this.maxLen[v]!) {
          this.maxLen[v] = this.maxLen[failNode]!;
        }
        queue.push(v);
      }
    }
  }

  get size(): number {
    return this.literals.length;
  }

  mask(input: string): EnvMaskResult {
    if (!input || this.literals.length === 0) {
      return { text: input, count: 0 };
    }

    const root = this.children[0]!;
    const children = this.children;
    const fail = this.fail;
    const maxLen = this.maxLen;

    // Monotonic stack of non-overlapping covered spans [start, end). Because `end = i + 1`
    // strictly increases, popping spans with `start < stackEnds[top]` merges all overlapping
    // matches (including enclosing super-matches) in O(input.length) total time without sorting.
    const stackStarts: number[] = [];
    const stackEnds: number[] = [];
    let top = -1;
    let state = 0;

    for (let i = 0; i < input.length; i += 1) {
      const code = input.charCodeAt(i);
      if (state === 0) {
        state = root.get(code) ?? 0;
      } else {
        while (state !== 0 && !children[state]!.has(code)) {
          state = fail[state]!;
        }
        state = children[state]!.get(code) ?? 0;
      }

      const matchLen = maxLen[state]!;
      if (matchLen > 0) {
        let start = i + 1 - matchLen;
        const end = i + 1;
        while (top >= 0 && start < stackEnds[top]!) {
          if (stackStarts[top]! < start) {
            start = stackStarts[top]!;
          }
          top -= 1;
        }
        top += 1;
        stackStarts[top] = start;
        stackEnds[top] = end;
      }
    }

    if (top === -1) {
      return { text: input, count: 0 };
    }

    const parts: string[] = [];
    let cursor = 0;
    for (let k = 0; k <= top; k += 1) {
      const start = stackStarts[k]!;
      const end = stackEnds[k]!;
      if (start > cursor) {
        parts.push(input.slice(cursor, start));
      }
      parts.push("[REDACTED:ENV]");
      cursor = end;
    }
    if (cursor < input.length) {
      parts.push(input.slice(cursor));
    }

    return { text: parts.join(""), count: top + 1 };
  }
}
