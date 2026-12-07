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

export interface EnvLiteralSpan {
  start: number;
  end: number;
}

export interface EnvLiteralMaskerOptions {
  /**
   * When true, keep every non-empty literal verbatim instead of filtering
   * values shorter than 4 characters or in `SAFE_COMMON_VALUES`.
   */
  exactLiterals?: boolean;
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
  if (!raw.includes("\\")) {
    return;
  }
  // Unescape `\'` only while keeping `\\` intact.
  values.add(raw.replace(/\\(\\|')/g, (match, ch: string) => (ch === "'" ? "'" : match)));
  // Naive `\'` -> `'` replacement without consuming a preceding backslash (python-dotenv style).
  values.add(raw.replace(/\\'/g, "'"));
  // Unescape both `\'` and `\\`.
  values.add(expandQuotedEscapes(raw, { "'": "'", "\\": "\\" }));
}

function addDoubleQuotedVariants(values: Set<string>, raw: string): void {
  values.add(raw);
  if (!raw.includes("\\")) {
    return;
  }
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

function addUnquotedVariants(values: Set<string>, rawValue: string): void {
  const hashIdx = rawValue.indexOf("#");
  const strictValue = (hashIdx === -1 ? rawValue : rawValue.slice(0, hashIdx)).trim();
  if (strictValue) {
    values.add(strictValue);
  }
  if (hashIdx !== -1) {
    // POSIX sh / Bash (`source .env`) and python-dotenv preserve `#` unless preceded by
    // whitespace — including a leading `#` immediately after `=` (`TOKEN=#secret`), while
    // `TOKEN= # comment` has whitespace before `#` and remains a comment.
    const wsHashIdx = rawValue.search(/\s#/);
    const embeddedHashValue = (wsHashIdx === -1 ? rawValue : rawValue.slice(0, wsHashIdx)).trim();
    if (embeddedHashValue) {
      values.add(embeddedHashValue);
    }
  }
}

/**
 * Dotenv-compatible assignment parser covering cross-runtime differences across Node's
 * `util.parseEnv`, Bun, npm `dotenv`, `python-dotenv`, `godotenv`, and shell-like loaders:
 *
 * - unquoted values with embedded or leading `#` report both the strict-comment reading (cut at
 *   the first `#`, matching Node `util.parseEnv` / Bun / npm `dotenv`) and the shell /
 *   `python-dotenv` reading (preserving `#` not preceded by whitespace — including a leading `#`
 *   immediately after `=` as in `TOKEN=#secret` — while still treating whitespace-introduced `#`
 *   such as `TOKEN= # comment` as a comment) before length filtering;
 * - `'...'`, `"..."` and `` `...` `` values keep `#` literally and may span multiple lines;
 * - `` `...` `` quotes are not recognized by `python-dotenv` (which treats backticks as ordinary
 *   characters), so backtick values also record the unquoted line reading and multiline backtick
 *   values explore the next physical line so intervening standalone assignments are never hidden;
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
  const src = content.includes("\r") ? content.replace(/\r\n?/g, "\n") : content;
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

      const rhsStart = pos + eqIndex + 1;
      let i = rhsStart;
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
            // python-dotenv treats backticks as ordinary unquoted characters.
            addUnquotedVariants(valueSet, src.slice(i, lineEnd));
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

          if ((first === "`" || !strictKey) && close > lineEnd) {
            // Backtick quotes are ordinary characters in python-dotenv (and malformed keys are
            // rejected by Bun / dotenv), so also parse the "swallowed" lines as standalone
            // assignments while still exploring `afterClose`.
            enqueue(afterClose);
            pos = lineEnd + 1;
            continue;
          }
          pos = afterClose;
          continue;
        }
        // Unclosed quote: runtimes take the rest of the line verbatim (quote included).
        // For unclosed backticks, also record the unquoted python-dotenv reading (e.g. stripping
        // trailing whitespace-introduced `#` comments).
        const unclosedSet = new Set<string>([src.slice(i, lineEnd).trim()]);
        if (first === "`") {
          addUnquotedVariants(unclosedSet, src.slice(i, lineEnd));
        }
        out.push({ key, values: Array.from(unclosedSet) });
        pos = lineEnd + 1;
        continue;
      }

      const rawValue = src.slice(rhsStart, lineEnd);
      const unquotedValues = new Set<string>();
      addUnquotedVariants(unquotedValues, rawValue);
      out.push({ key, values: Array.from(unquotedValues) });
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

const TRIE_LEAF_EDGE = -1;
const TRIE_MULTI_EDGE = -2;
const MAX_TRIE_LITERAL_LENGTH = 512;
const MAX_TRIE_NODES = 32_768;

function renderRedactedSpans(
  input: string,
  starts: readonly number[],
  ends: readonly number[],
  count: number,
): EnvMaskResult {
  const parts: string[] = [];
  let cursor = 0;
  for (let k = 0; k < count; k += 1) {
    const start = starts[k]!;
    const end = ends[k]!;
    if (start > cursor) {
      parts.push(input.slice(cursor, start));
    }
    parts.push("[REDACTED:ENV]");
    cursor = end;
  }
  if (cursor < input.length) {
    parts.push(input.slice(cursor));
  }
  return { text: parts.join(""), count };
}

export class EnvLiteralMasker {
  private readonly literals: readonly string[];
  private readonly totalLiterals: number;
  // Compact Aho-Corasick automaton over UTF-16 code units for short/medium literals up to
  // MAX_TRIE_NODES total states: leaf and single-child nodes store their transition inline in
  // flat Int32Arrays without allocating a Map; only branching nodes (>= 2 children) allocate a Map.
  // Long or overflow literals bypass trie expansion and are matched directly via O(n) substring
  // scanning so huge dotenv values never cause startup memory blowup while remaining fully masked.
  private readonly hasTrie: boolean;
  private readonly singleCode: Int32Array;
  private readonly singleChild: Int32Array;
  private readonly multiChildren: Array<Map<number, number> | undefined>;
  private readonly fail: Int32Array;
  private readonly maxLen: Int32Array;
  private readonly directLiterals: string[];
  private readonly minDirectLiteralLength: number;

  static fromExactLiterals(literals: readonly string[]): EnvLiteralMasker {
    return new EnvLiteralMasker(literals, { exactLiterals: true });
  }

  constructor(literals: readonly string[] = [], options: EnvLiteralMaskerOptions = {}) {
    const exactLiterals = options.exactLiterals === true;
    const unique = new Set<string>();
    for (const val of literals) {
      if (exactLiterals) {
        if (val.length > 0) {
          unique.add(val);
        }
      } else if (val.length >= 4 && !SAFE_COMMON_VALUES.has(val.toLowerCase())) {
        unique.add(val);
      }
    }
    // Sort ascending by length so short/medium literals pack tightly into the bounded trie and
    // directLiterals stay length-ordered for O(1) short-input early exits.
    const sortedAsc = Array.from(unique).sort((a, b) => a.length - b.length);
    this.literals = Object.freeze([...sortedAsc].reverse());
    this.totalLiterals = sortedAsc.length;

    const directLiterals: string[] = [];
    const singleCode: number[] = [TRIE_LEAF_EDGE];
    const singleChild: number[] = [0];
    const multiChildren: Array<Map<number, number> | undefined> = [undefined];
    const maxLen: number[] = [0];
    let trieLiteralCount = 0;

    const getBuildChild = (node: number, code: number): number => {
      const sc = singleCode[node]!;
      if (sc === code) {
        return singleChild[node]!;
      }
      if (sc === TRIE_MULTI_EDGE) {
        return multiChildren[node]!.get(code) ?? -1;
      }
      return -1;
    };

    const addBuildChild = (node: number, code: number, next: number): void => {
      const sc = singleCode[node]!;
      if (sc === TRIE_LEAF_EDGE) {
        singleCode[node] = code;
        singleChild[node] = next;
      } else if (sc === TRIE_MULTI_EDGE) {
        multiChildren[node]!.set(code, next);
      } else {
        const map = new Map<number, number>();
        map.set(sc, singleChild[node]!);
        map.set(code, next);
        singleCode[node] = TRIE_MULTI_EDGE;
        singleChild[node] = 0;
        multiChildren[node] = map;
      }
    };

    for (const literal of sortedAsc) {
      if (
        literal.length > MAX_TRIE_LITERAL_LENGTH ||
        singleCode.length + literal.length > MAX_TRIE_NODES
      ) {
        directLiterals.push(literal);
        continue;
      }
      trieLiteralCount += 1;
      let node = 0;
      for (let i = 0; i < literal.length; i += 1) {
        const code = literal.charCodeAt(i);
        let next = getBuildChild(node, code);
        if (next === -1) {
          next = singleCode.length;
          addBuildChild(node, code, next);
          singleCode.push(TRIE_LEAF_EDGE);
          singleChild.push(0);
          multiChildren.push(undefined);
          maxLen.push(0);
        }
        node = next;
      }
      if (literal.length > maxLen[node]!) {
        maxLen[node] = literal.length;
      }
    }

    this.directLiterals = directLiterals;
    this.minDirectLiteralLength =
      directLiterals.length > 0 ? directLiterals[0]!.length : Number.POSITIVE_INFINITY;

    if (trieLiteralCount === 0) {
      this.hasTrie = false;
      this.singleCode = new Int32Array(0);
      this.singleChild = new Int32Array(0);
      this.multiChildren = [];
      this.fail = new Int32Array(0);
      this.maxLen = new Int32Array(0);
      return;
    }

    const fail = new Int32Array(singleCode.length);
    const queue: number[] = [];

    const visitChildren = (u: number, isRoot: boolean): void => {
      const sc = singleCode[u]!;
      if (sc === TRIE_LEAF_EDGE) {
        return;
      }
      if (sc === TRIE_MULTI_EDGE) {
        for (const [code, v] of multiChildren[u]!) {
          if (!isRoot) {
            let f = fail[u]!;
            let next = getBuildChild(f, code);
            while (next === -1 && f !== 0) {
              f = fail[f]!;
              next = getBuildChild(f, code);
            }
            const resolved = next === -1 ? 0 : next;
            fail[v] = resolved;
            if (maxLen[resolved]! > maxLen[v]!) {
              maxLen[v] = maxLen[resolved]!;
            }
          }
          queue.push(v);
        }
      } else {
        const v = singleChild[u]!;
        if (!isRoot) {
          let f = fail[u]!;
          let next = getBuildChild(f, sc);
          while (next === -1 && f !== 0) {
            f = fail[f]!;
            next = getBuildChild(f, sc);
          }
          const resolved = next === -1 ? 0 : next;
          fail[v] = resolved;
          if (maxLen[resolved]! > maxLen[v]!) {
            maxLen[v] = maxLen[resolved]!;
          }
        }
        queue.push(v);
      }
    };

    visitChildren(0, true);
    for (let head = 0; head < queue.length; head += 1) {
      visitChildren(queue[head]!, false);
    }

    this.hasTrie = true;
    this.singleCode = new Int32Array(singleCode);
    this.singleChild = new Int32Array(singleChild);
    this.multiChildren = multiChildren;
    this.fail = fail;
    this.maxLen = new Int32Array(maxLen);
  }

  get size(): number {
    return this.totalLiterals;
  }

  getLiterals(): readonly string[] {
    return this.literals;
  }

  private getChild(node: number, code: number): number {
    const sc = this.singleCode[node]!;
    if (sc === code) {
      return this.singleChild[node]!;
    }
    if (sc === TRIE_MULTI_EDGE) {
      return this.multiChildren[node]!.get(code) ?? -1;
    }
    return -1;
  }

  private computeMergedSpans(input: string): {
    starts: number[];
    ends: number[];
    count: number;
  } {
    if (!input || this.totalLiterals === 0) {
      return { starts: [], ends: [], count: 0 };
    }

    // Monotonic stack of non-overlapping covered spans [start, end) from the Aho-Corasick pass.
    // Because `end = i + 1` strictly increases, popping spans with `start < stackEnds[top]`
    // merges all overlapping matches (including enclosing super-matches) in O(input.length) time.
    const stackStarts: number[] = [];
    const stackEnds: number[] = [];
    let top = -1;

    if (this.hasTrie) {
      const fail = this.fail;
      const maxLen = this.maxLen;
      let state = 0;

      for (let i = 0; i < input.length; i += 1) {
        const code = input.charCodeAt(i);
        if (state === 0) {
          const next = this.getChild(0, code);
          state = next === -1 ? 0 : next;
        } else {
          let next = this.getChild(state, code);
          while (next === -1 && state !== 0) {
            state = fail[state]!;
            next = this.getChild(state, code);
          }
          state = next === -1 ? 0 : next;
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
    }

    let mergedStarts = stackStarts;
    let mergedEnds = stackEnds;
    let mergedCount = top + 1;
    mergedStarts.length = mergedCount;
    mergedEnds.length = mergedCount;

    if (this.directLiterals.length > 0 && input.length >= this.minDirectLiteralLength) {
      let scratchStarts: number[] | undefined;
      let scratchEnds: number[] | undefined;

      // Merge each direct literal's sorted match runs incrementally via a two-pointer linear merge
      // into the disjoint sorted interval list so stored intervals stay strictly bounded by
      // O(input.length / minLiteralLength) regardless of how many literals match.
      for (const literal of this.directLiterals) {
        if (mergedCount === 1 && mergedStarts[0] === 0 && mergedEnds[0] === input.length) {
          break;
        }
        const len = literal.length;
        if (len > input.length) {
          break;
        }
        let idx = input.indexOf(literal, 0);
        if (idx === -1) {
          continue;
        }

        const existingCount = mergedCount;
        let outStarts: number[];
        let outEnds: number[];
        let existingIdx = 0;

        if (existingCount === 0) {
          outStarts = mergedStarts;
          outEnds = mergedEnds;
        } else {
          if (scratchStarts === undefined) {
            scratchStarts = [];
            scratchEnds = [];
          } else {
            scratchStarts.length = 0;
            scratchEnds!.length = 0;
          }
          outStarts = scratchStarts;
          outEnds = scratchEnds!;
        }

        const appendSpan = (start: number, end: number): void => {
          const last = outEnds.length - 1;
          if (last >= 0 && start < outEnds[last]!) {
            if (end > outEnds[last]!) {
              outEnds[last] = end;
            }
          } else {
            outStarts.push(start);
            outEnds.push(end);
          }
        };

        while (idx !== -1) {
          const runStart = idx;
          let lastPos = idx;
          let runEnd = idx + len;
          let nextIdx = input.indexOf(literal, idx + 1);
          if (nextIdx !== -1 && nextIdx < runEnd) {
            // Self-overlapping periodic run: extend in O(run length) time rather than repeated
            // indexOf calls so pathological inputs like "a".repeat(200_000) stay strictly O(n).
            const step = nextIdx - idx;
            lastPos = nextIdx;
            runEnd = lastPos + len;
            while (runEnd + step <= input.length) {
              let matchedStep = true;
              for (let j = 0; j < step; j += 1) {
                if (input.charCodeAt(runEnd + j) !== input.charCodeAt(runEnd + j - step)) {
                  matchedStep = false;
                  break;
                }
              }
              if (!matchedStep) {
                break;
              }
              lastPos += step;
              runEnd += step;
            }
            const searchFrom = step <= (len >> 1) ? lastPos + len - step + 1 : lastPos + 1;
            nextIdx = input.indexOf(literal, searchFrom);
          }

          while (existingIdx < existingCount && mergedStarts[existingIdx]! <= runStart) {
            appendSpan(mergedStarts[existingIdx]!, mergedEnds[existingIdx]!);
            existingIdx += 1;
          }
          appendSpan(runStart, runEnd);
          idx = nextIdx;
        }

        while (existingIdx < existingCount) {
          appendSpan(mergedStarts[existingIdx]!, mergedEnds[existingIdx]!);
          existingIdx += 1;
        }

        if (existingCount > 0) {
          scratchStarts = mergedStarts;
          scratchEnds = mergedEnds;
          mergedStarts = outStarts;
          mergedEnds = outEnds;
        }
        mergedCount = mergedStarts.length;
      }
    }

    return { starts: mergedStarts, ends: mergedEnds, count: mergedCount };
  }

  /**
   * Finds all matching literal spans in `input` using bounded `O(input.length)` memory
   * (Aho-Corasick monotonic stack + periodic-run direct-literal merge, zero quadratic
   * span allocations or sorting).
   */
  findSpans(input: string, options: { mergeAdjacent?: boolean } = {}): EnvLiteralSpan[] {
    const { starts, ends, count } = this.computeMergedSpans(input);
    if (count === 0) {
      return [];
    }
    const mergeAdjacent = options.mergeAdjacent === true;
    const spans: EnvLiteralSpan[] = [];
    for (let k = 0; k < count; k += 1) {
      const start = starts[k]!;
      const end = ends[k]!;
      if (mergeAdjacent && spans.length > 0 && start <= spans[spans.length - 1]!.end) {
        if (end > spans[spans.length - 1]!.end) {
          spans[spans.length - 1]!.end = end;
        }
      } else {
        spans.push({ start, end });
      }
    }
    return spans;
  }

  mask(input: string): EnvMaskResult {
    const { starts, ends, count } = this.computeMergedSpans(input);
    if (count === 0) {
      return { text: input, count: 0 };
    }

    return renderRedactedSpans(input, starts, ends, count);
  }
}
