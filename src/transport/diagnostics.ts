import { EnvLiteralMasker } from "../security/env-masker.ts";
import { PRIVATE_KEY_BEGIN_SOURCE, PRIVATE_KEY_END_SOURCE, scrubSecretsAndPii } from "../security/scrubber.ts";
import { sanitizeTerminalText } from "../tui/host-tui.ts";
import {
  advanceDiagnosticYamlFlowDepth,
  COMMENT_ONLY_LINE_RE,
  createOverflowLineTracker,
  detectDiagnosticYamlSecretMappingLine,
  detectExplicitYamlKeyLine,
  findUnescapedQuote,
  INCOMPLETE_URL_CREDENTIALS_RE,
  isDiagnosticSecretKeyName,
  parseDiagnosticYamlSecretKeyAt,
  scanDiagnosticDoubleQuotedKeyFragment,
  skipDiagnosticYamlProperties,
  YAML_BLOCK_SCALAR_AFTER_COLON_RE,
  YAML_BLOCK_SCALAR_INDICATOR_ONLY_RE,
  YAML_PROPERTY_ONLY_AFTER_COLON_RE,
  YAML_PROPERTY_ONLY_LINE_RE,
  type PendingFoldedKeyState,
} from "./diagnostic-yaml-state.ts";

import {
  createOverflowCliContinuationCheck,
  redactCurlCredentialLine,
  redactRelativeUrlQueries,
} from "./redact.ts";

const DEFAULT_MAX_DIAGNOSTIC_CHARS = 2000;
const DEFAULT_MAX_LINE_CHARS = 512;
const DEFAULT_MAX_PENDING_LINE_CHARS = 16_384;
const TRUNCATED_OVERSIZED_STREAM = "[diagnostic output truncated: oversized line omitted]";

const ALREADY_REDACTED_EXACT_RE = /^\[REDACTED:[A-Z0-9_]+\]$/;
const PEM_BEGIN_RE = new RegExp(PRIVATE_KEY_BEGIN_SOURCE, "i");
const PEM_END_RE = new RegExp(PRIVATE_KEY_END_SOURCE, "i");
const PEM_SINGLE_LINE_RE = new RegExp(`${PRIVATE_KEY_BEGIN_SOURCE}[^\\r\\n]*?${PRIVATE_KEY_END_SOURCE}`, "gi");
const ALREADY_REDACTED_URI_USERINFO_RE = /^\[REDACTED:[A-Z0-9_]+\]@/;
const AUTH_HEADER_RE = /\b((?:Proxy-)?Authorization["']?[ \t]*:[ \t]*)([^\r\n]+)/gi;
const AUTH_SCHEME_PREFIX_RE =
  /^(Basic|Bearer|Digest|Token|ApiKey|OAuth|AWS4-HMAC-SHA256|Negotiate|NTLM|HOBA|Mutual|SCRAM-SHA-256|SCRAM-SHA-1|VAPID|DPoP)[ \t]+/i;
const ALREADY_REDACTED_AUTH_VALUE_RE =
  /^(?:Bearer[ \t]+\[REDACTED:BEARER\]|(?:(?:Basic|Bearer|Digest|Token|ApiKey|OAuth|AWS4-HMAC-SHA256|Negotiate|NTLM|HOBA|Mutual|SCRAM-SHA-256|SCRAM-SHA-1|VAPID|DPoP)[ \t]+)?\[REDACTED:AUTH\])$/i;
const BEARER_TOKEN_LINE_RE = /\b(Bearer[ \t]+)([A-Za-z0-9._~+/=-]{8,})/gi;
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

const HOLD_TRIE_LEAF_EDGE = -1;
const HOLD_TRIE_MULTI_EDGE = -2;
const MAX_HOLD_TRIE_PREFIX_LENGTH = 512;
const MAX_HOLD_TRIE_NODES = 32_768;

interface HoldPrefixMatcher {
  /**
   * Returns the length of the longest proper multiline literal prefix matching the end of
   * `lines.join("\n") + "\n"`, or 0 if none matches.
   */
  findLongestSuffixLength(lines: readonly string[], totalChars: number): number;
}

interface MultilineLiteralMatcher {
  spanMatcher: EnvLiteralMasker;
  holdPrefixMatcher: HoldPrefixMatcher;
  hasSingleLineTrailingNewlineLiteral: boolean;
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
  /**
   * When true, encountering a line longer than `maxPendingLineChars` emits the truncation marker,
   * tracks multiline secret state across the discarded overflow bytes, and resumes processing
   * when the continuation state is known. Defaults to false.
   */
  continueAfterOversizedLine?: boolean;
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

function buildHoldPrefixMatcher(holdPrefixes: readonly string[]): HoldPrefixMatcher {
  if (holdPrefixes.length === 0) {
    return {
      findLongestSuffixLength: () => 0,
    };
  }

  // Sort ascending by length so short prefixes pack tightly into the bounded reverse trie first.
  const sortedAsc = [...holdPrefixes].sort((a, b) => a.length - b.length);
  const singleCode: number[] = [HOLD_TRIE_LEAF_EDGE];
  const singleChild: number[] = [0];
  const multiChildren: Array<Map<number, number> | undefined> = [undefined];
  const isTerminal: number[] = [0];
  const directPrefixes: string[] = [];
  let trieCount = 0;

  const getBuildChild = (node: number, code: number): number => {
    const sc = singleCode[node]!;
    if (sc === code) {
      return singleChild[node]!;
    }
    if (sc === HOLD_TRIE_MULTI_EDGE) {
      return multiChildren[node]!.get(code) ?? -1;
    }
    return -1;
  };

  const addBuildChild = (node: number, code: number, next: number): void => {
    const sc = singleCode[node]!;
    if (sc === HOLD_TRIE_LEAF_EDGE) {
      singleCode[node] = code;
      singleChild[node] = next;
    } else if (sc === HOLD_TRIE_MULTI_EDGE) {
      multiChildren[node]!.set(code, next);
    } else {
      const map = new Map<number, number>();
      map.set(sc, singleChild[node]!);
      map.set(code, next);
      singleCode[node] = HOLD_TRIE_MULTI_EDGE;
      singleChild[node] = 0;
      multiChildren[node] = map;
    }
  };

  for (const prefix of sortedAsc) {
    if (
      prefix.length > MAX_HOLD_TRIE_PREFIX_LENGTH ||
      singleCode.length + prefix.length > MAX_HOLD_TRIE_NODES
    ) {
      directPrefixes.push(prefix);
      continue;
    }
    trieCount += 1;
    let node = 0;
    for (let i = prefix.length - 1; i >= 0; i -= 1) {
      const code = prefix.charCodeAt(i);
      let next = getBuildChild(node, code);
      if (next === -1) {
        next = singleCode.length;
        addBuildChild(node, code, next);
        singleCode.push(HOLD_TRIE_LEAF_EDGE);
        singleChild.push(0);
        multiChildren.push(undefined);
        isTerminal.push(0);
      }
      node = next;
    }
    isTerminal[node] = 1;
  }

  // Sort overflow direct prefixes descending by length so the first `endsWith` match wins.
  directPrefixes.sort((a, b) => b.length - a.length);
  const minDirectLen =
    directPrefixes.length > 0
      ? directPrefixes[directPrefixes.length - 1]!.length
      : Number.POSITIVE_INFINITY;
  const maxDirectLen = directPrefixes.length > 0 ? directPrefixes[0]!.length : 0;

  const hasTrie = trieCount > 0;
  const flatCode = hasTrie ? new Int32Array(singleCode) : new Int32Array(0);
  const flatChild = hasTrie ? new Int32Array(singleChild) : new Int32Array(0);
  const flatTerminal = hasTrie ? new Uint8Array(isTerminal) : new Uint8Array(0);

  const getChild = (node: number, code: number): number => {
    const sc = flatCode[node]!;
    if (sc === code) {
      return flatChild[node]!;
    }
    if (sc === HOLD_TRIE_MULTI_EDGE) {
      return multiChildren[node]!.get(code) ?? -1;
    }
    return -1;
  };

  return {
    findLongestSuffixLength(lines: readonly string[], totalChars: number): number {
      let best = 0;
      if (hasTrie && totalChars > 0) {
        // Walk backwards over the virtual string `lines.join("\n") + "\n"` starting at its final `\n`.
        let next = getChild(0, 10);
        if (next !== -1) {
          let node = next;
          let walked = 1;
          if (flatTerminal[node] === 1) {
            best = 1;
          }
          outer: for (let lineIdx = lines.length - 1; lineIdx >= 0; lineIdx -= 1) {
            const line = lines[lineIdx]!;
            for (let charIdx = line.length - 1; charIdx >= 0; charIdx -= 1) {
              next = getChild(node, line.charCodeAt(charIdx));
              if (next === -1) {
                break outer;
              }
              node = next;
              walked += 1;
              if (flatTerminal[node] === 1) {
                best = walked;
              }
            }
            if (lineIdx > 0) {
              next = getChild(node, 10);
              if (next === -1) {
                break outer;
              }
              node = next;
              walked += 1;
              if (flatTerminal[node] === 1) {
                best = walked;
              }
            }
          }
        }
      }

      if (directPrefixes.length > 0 && totalChars >= minDirectLen && maxDirectLen > best) {
        const tailParts: string[] = ["\n"];
        let needed = Math.min(totalChars, maxDirectLen) - 1;
        for (let lineIdx = lines.length - 1; lineIdx >= 0 && needed > 0; lineIdx -= 1) {
          const line = lines[lineIdx]!;
          if (line.length >= needed) {
            tailParts.push(line.slice(line.length - needed));
            needed = 0;
          } else {
            tailParts.push(line);
            needed -= line.length;
            if (lineIdx > 0 && needed > 0) {
              tailParts.push("\n");
              needed -= 1;
            }
          }
        }
        const tail = tailParts.reverse().join("");
        for (const prefix of directPrefixes) {
          if (prefix.length <= best) {
            break;
          }
          if (tail.endsWith(prefix)) {
            best = prefix.length;
            break;
          }
        }
      }

      return best;
    },
  };
}

function buildMultilineLiteralMatcher(
  allLiterals: readonly string[] | null,
  unifiedSpanMatcher: EnvLiteralMasker | null = null,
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
  let hasSingleLineTrailingNewlineLiteral = false;
  for (const lit of multilineLiterals) {
    if (lit.length > maxLiteralChars) {
      maxLiteralChars = lit.length;
    }
    let idx = lit.indexOf("\n");
    if (idx === lit.length - 1) {
      hasSingleLineTrailingNewlineLiteral = true;
    }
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
    // Match both multiline and single-line literals on the original unredacted window so
    // single-line secrets overlapping a multiline prefix/suffix merge into one span before
    // any replacement can destroy the shared characters.
    spanMatcher: unifiedSpanMatcher ?? EnvLiteralMasker.fromExactLiterals(allLiterals),
    holdPrefixMatcher: buildHoldPrefixMatcher(Array.from(holdPrefixSet)),
    hasSingleLineTrailingNewlineLiteral,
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
  preserveLeadingZeroSpan = false,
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
  for (let idx = 0; idx < spans.length; idx += 1) {
    const span = spans[idx]!;
    const { start: s, end: e } = span;
    const keepLeadingZero = preserveLeadingZeroSpan && idx === 0 && s === 0;
    if (s >= e) {
      if (keepLeadingZero) {
        projected.push({ start: 0, end: 0 });
      }
      continue;
    }

    // If the entire literal span was already completely replaced by a single redaction edit,
    // no characters of the literal remain in the transformed text (except an active crossing
    // continuation anchored at 0, which must remain anchored at 0 so it merges cleanly).
    if (!keepLeadingZero) {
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
    } else if (keepLeadingZero) {
      projected.push({ start: 0, end: 0 });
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
  flush(): void;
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
  edit: TextEdit | null;
  keepPending: boolean;
  inBlockComment: boolean;
  unclosedQuote: '"' | "'" | null;
} {
  const len = line.length;
  const trivia = skipArrayTrivia(line, 0, inBlockComment);
  if (trivia.kind === "eol") {
    return {
      line,
      edit: null,
      keepPending: true,
      inBlockComment: trivia.inBlockComment,
      unclosedQuote: null,
    };
  }

  const pos = trivia.pos;
  const ch = line[pos]!;

  if (ch === "]" || ch === ")" || ch === "}") {
    return { line, edit: null, keepPending: false, inBlockComment: false, unclosedQuote: null };
  }

  if (ch === '"' || ch === "'") {
    const scanned = scanQuotedStringElement(line, pos, ch, null);
    const unclosedQuote = !scanned.closed && scanned.end === len ? ch : null;
    const rawInner = line.slice(pos + 1, scanned.contentEnd);
    if (rawInner.length === 0 || isAlreadyRedactedToken(rawInner)) {
      return { line, edit: null, keepPending: false, inBlockComment: false, unclosedQuote };
    }
    const replacement = `${ch}[REDACTED:SECRET]${scanned.closed ? ch : ""}`;
    return {
      line: line.slice(0, pos) + replacement + line.slice(scanned.end),
      edit: { start: pos, end: scanned.end, replacement },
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
      return { line, edit: null, keepPending: false, inBlockComment: false, unclosedQuote: null };
    }
    const escapedQuote = `\\${quoteChar}`;
    const replacement = `${escapedQuote}[REDACTED:SECRET]${scanned.closed ? escapedQuote : ""}`;
    return {
      line: line.slice(0, pos) + replacement + line.slice(scanned.end),
      edit: { start: pos, end: scanned.end, replacement },
      keepPending: false,
      inBlockComment: false,
      unclosedQuote: null,
    };
  }

  return { line, edit: null, keepPending: false, inBlockComment: false, unclosedQuote: null };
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

    if (lastAt >= authStart) {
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
        text: `${prefix}[REDACTED:SECRET]`,
        edits: [{ start: valOffset, end: line.length, replacement: "[REDACTED:SECRET]" }],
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

function applyRegexEdits(
  text: string,
  regex: RegExp,
  buildEdit: (match: RegExpExecArray) => TextEdit | null,
): { text: string; edits: TextEdit[] } {
  regex.lastIndex = 0;
  let edits: TextEdit[] | null = null;
  let match: RegExpExecArray | null;
  while ((match = regex.exec(text)) !== null) {
    if (match[0].length === 0) {
      regex.lastIndex += 1;
      continue;
    }
    const edit = buildEdit(match);
    if (edit) {
      if (!edits) edits = [];
      edits.push(edit);
    }
  }
  if (!edits || edits.length === 0) {
    return { text, edits: [] };
  }
  let out = "";
  let pos = 0;
  for (const edit of edits) {
    out += text.slice(pos, edit.start) + edit.replacement;
    pos = edit.end;
  }
  return { text: out + text.slice(pos), edits };
}

function applyLineStructuralPreRedaction(
  cleanLine: string,
  spans: readonly TextSpan[],
  lineOffset = 0,
  preserveLeadingZeroSpan = false,
): {
  text: string;
  spans: TextSpan[];
  pendingArraySecretValue: boolean;
  inArrayBlockComment: boolean;
  secretContinuation: SecretContinuationIndent | null;
  unclosedQuote: QuoteDelimiter | null;
} {
  let literalSpans = spans as TextSpan[];
  const project = (edits: readonly TextEdit[]) => {
    if (literalSpans.length === 0 || edits.length === 0) {
      return;
    }
    const shifted =
      lineOffset === 0
        ? edits
        : edits.map((ed) => ({
            start: ed.start + lineOffset,
            end: ed.end + lineOffset,
            replacement: ed.replacement,
          }));
    literalSpans = projectSpansThroughEdits(literalSpans, shifted, preserveLeadingZeroSpan);
  };

  // Redact arbitrary scheme://userinfo@host URIs (with or without `:password`, including
  // commas and all RFC 3986 sub-delims) BEFORE literal replacement and scrubSecretsAndPii so
  // user-only credentials never leak and EMAIL_RE cannot eat `pass@host` leaving `user`.
  const uriRedacted = redactUriCredentials(cleanLine);
  let text = uriRedacted.text;
  project(uriRedacted.edits);

  const incompleteUriRedacted = applyRegexEdits(text, INCOMPLETE_URL_CREDENTIALS_RE, (m) => {
    const schemePrefix = m[1]!;
    const rest = m[0].slice(schemePrefix.length);
    if (rest.startsWith("[REDACTED:")) {
      return null;
    }
    return {
      start: m.index + schemePrefix.length,
      end: m.index + m[0].length,
      replacement: "[REDACTED:CREDENTIALS]",
    };
  });
  text = incompleteUriRedacted.text;
  project(incompleteUriRedacted.edits);

  const urlRedacted = redactUrlQueryAndFragment(text);
  text = urlRedacted.text;
  project(urlRedacted.edits);

  // Redact CLI secret flags BEFORE literal replacement and scrubSecretsAndPii so
  // KV_SECRET_FIELD_RE cannot stop early at commas, semicolons, quotes, or backslash escapes.
  const cliRedacted = redactCliSecretFlags(text);
  text = cliRedacted.text;
  project(cliRedacted.edits);

  // Redact full line-oriented YAML / key-value, prefixed, and structured JSON secret scalars
  // BEFORE literal replacement so literal spans overlapping key names never expose values.
  const fieldRedacted = redactLineSecretFields(text);
  text = fieldRedacted.text;
  project(fieldRedacted.edits);

  // Redact single-line PEM blocks and HTTP auth/cookie/secret headers BEFORE literal replacement
  // so literal spans overlapping header names or auth schemes never expose header values.
  const pemRedacted = applyRegexEdits(text, PEM_SINGLE_LINE_RE, (m) => ({
    start: m.index,
    end: m.index + m[0].length,
    replacement: "[REDACTED:PRIVATE_KEY]",
  }));
  text = pemRedacted.text;
  project(pemRedacted.edits);

  const authRedacted = applyRegexEdits(text, AUTH_HEADER_RE, (m) => {
    const prefix = m[1]!;
    const value = m[2]!;
    const trimmed = value.trim();
    if (ALREADY_REDACTED_AUTH_VALUE_RE.test(trimmed)) {
      return null;
    }
    const schemeMatch = AUTH_SCHEME_PREFIX_RE.exec(trimmed);
    if (schemeMatch) {
      const leadingWs = value.length - value.trimStart().length;
      const rest = trimmed.slice(schemeMatch[0].length);
      const isSingleBearer =
        schemeMatch[1]!.toLowerCase() === "bearer" && /^[A-Za-z0-9._~+/=-]{8,}$/.test(rest);
      return {
        start: m.index + prefix.length + leadingWs + schemeMatch[0].length,
        end: m.index + m[0].length,
        replacement: isSingleBearer ? "[REDACTED:BEARER]" : "[REDACTED:AUTH]",
      };
    }
    return {
      start: m.index + prefix.length,
      end: m.index + m[0].length,
      replacement: "[REDACTED:AUTH]",
    };
  });
  text = authRedacted.text;
  project(authRedacted.edits);

  const bearerRedacted = applyRegexEdits(text, BEARER_TOKEN_LINE_RE, (m) => {
    const prefix = m[1]!;
    const value = m[2]!;
    if (isAlreadyRedactedToken(value)) {
      return null;
    }
    return {
      start: m.index + prefix.length,
      end: m.index + m[0].length,
      replacement: "[REDACTED:BEARER]",
    };
  });
  text = bearerRedacted.text;
  project(bearerRedacted.edits);

  const basicRedacted = applyRegexEdits(text, BASIC_TOKEN_RE, (m) => {
    const prefix = m[1]!;
    const value = m[2]!;
    if (isAlreadyRedactedToken(value) || /^[a-z]+$/.test(value)) {
      return null;
    }
    return {
      start: m.index + prefix.length,
      end: m.index + m[0].length,
      replacement: "[REDACTED:AUTH]",
    };
  });
  text = basicRedacted.text;
  project(basicRedacted.edits);

  const cookieRedacted = applyRegexEdits(text, COOKIE_HEADER_RE, (m) => {
    const prefix = m[1]!;
    const value = m[2]!;
    if (isAlreadyRedactedToken(value)) {
      return null;
    }
    return {
      start: m.index + prefix.length,
      end: m.index + m[0].length,
      replacement: "[REDACTED:COOKIE]",
    };
  });
  text = cookieRedacted.text;
  project(cookieRedacted.edits);

  const secretHeaderRedacted = applyRegexEdits(text, SECRET_HEADER_RE, (m) => {
    const prefix = m[1]!;
    const value = m[2]!;
    if (isAlreadyRedactedToken(value)) {
      return null;
    }
    return {
      start: m.index + prefix.length,
      end: m.index + m[0].length,
      replacement: "[REDACTED:SECRET]",
    };
  });
  text = secretHeaderRedacted.text;
  project(secretHeaderRedacted.edits);

  const relativeQueryEdits: TextEdit[] = [];
  text = redactRelativeUrlQueries(text, relativeQueryEdits);
  project(relativeQueryEdits);

  return {
    text,
    spans: literalSpans,
    pendingArraySecretValue: cliRedacted.pendingArraySecretValue,
    inArrayBlockComment: cliRedacted.inArrayBlockComment,
    secretContinuation: fieldRedacted.secretContinuation,
    unclosedQuote: fieldRedacted.unclosedQuote ?? cliRedacted.unclosedQuote,
  };
}

function preScrubGroupLines(
  groupLines: readonly string[],
  initialSpans: readonly TextSpan[],
  initialState: StructuralState,
  preserveLeadingZeroSpan: boolean,
  firstCurlLine?: ReturnType<typeof redactCurlCredentialLine>,
): { textWithNl: string; spans: TextSpan[]; hasCurlEdits: boolean } {
  const state: StructuralState = { ...initialState };
  let spans: TextSpan[] = initialSpans.map((s) => ({ start: s.start, end: s.end }));
  const transformedLines = new Array<string>(groupLines.length);
  let lineOffset = 0;
  let hasCurlEdits = false;

  const projectLineEdits = (edits: readonly TextEdit[]) => {
    if (spans.length === 0 || edits.length === 0) {
      return;
    }
    const shifted =
      lineOffset === 0
        ? edits
        : edits.map((ed) => ({
            start: ed.start + lineOffset,
            end: ed.end + lineOffset,
            replacement: ed.replacement,
          }));
    spans = projectSpansThroughEdits(spans, shifted, preserveLeadingZeroSpan);
  };

  for (let i = 0; i < groupLines.length; i += 1) {
    const curlLine = (i === 0 ? firstCurlLine : undefined) ??
      redactCurlCredentialLine(groupLines[i]!, state.curl);
    state.curl = curlLine.state;
    hasCurlEdits ||= curlLine.edits.length > 0;
    projectLineEdits(curlLine.edits);
    const cleanLine = curlLine.text;
    const isBlank = cleanLine.trim().length === 0;
    const lineIndent = isBlank ? 0 : measureLeadingIndent(cleanLine);

    if (
      state.pendingSecretContinuation !== null &&
      !isBlank &&
      !isSecretContinuationLine(cleanLine, lineIndent, state.pendingSecretContinuation)
    ) {
      state.pendingSecretContinuation = null;
    }

    if (state.inPrivateKeyBlock) {
      const endMatch = PEM_END_RE.exec(cleanLine);
      if (endMatch) {
        const afterEnd = cleanLine
          .slice(endMatch.index + endMatch[0].length)
          .replace(PEM_SINGLE_LINE_RE, "[REDACTED:PRIVATE_KEY]");
        if (!PEM_BEGIN_RE.test(afterEnd)) {
          state.inPrivateKeyBlock = false;
          if (state.pendingUnclosedQuote !== null) {
            const quoteScan = scanUnclosedQuoteContinuation(afterEnd, state.pendingUnclosedQuote);
            if (quoteScan.closed) {
              state.pendingUnclosedQuote = null;
            }
          }
        }
      }
      if (cleanLine.length > 0) {
        projectLineEdits([
          { start: 0, end: cleanLine.length, replacement: "[REDACTED:PRIVATE_KEY]" },
        ]);
        transformedLines[i] = "[REDACTED:PRIVATE_KEY]";
      } else {
        transformedLines[i] = cleanLine;
      }
      lineOffset += transformedLines[i]!.length + 1;
      continue;
    }

    if (state.pendingUnclosedQuote !== null) {
      state.pendingArraySecretValue = false;
      state.inArrayBlockComment = false;
      if (isBlank) {
        transformedLines[i] = cleanLine;
        lineOffset += cleanLine.length + 1;
        continue;
      }
      if (PEM_BEGIN_RE.test(cleanLine)) {
        const afterSingleLineScrub = cleanLine.replace(
          PEM_SINGLE_LINE_RE,
          "[REDACTED:PRIVATE_KEY]",
        );
        const remainingBegin = PEM_BEGIN_RE.exec(afterSingleLineScrub);
        if (remainingBegin) {
          const beforeBegin = afterSingleLineScrub.slice(0, remainingBegin.index);
          if (scanUnclosedQuoteContinuation(beforeBegin, state.pendingUnclosedQuote).closed) {
            state.pendingUnclosedQuote = null;
          }
          state.inPrivateKeyBlock = true;
          projectLineEdits([
            { start: 0, end: cleanLine.length, replacement: "[REDACTED:PRIVATE_KEY]" },
          ]);
          transformedLines[i] = "[REDACTED:PRIVATE_KEY]";
          lineOffset += transformedLines[i]!.length + 1;
          continue;
        }
      }
      const quoteScan = scanUnclosedQuoteContinuation(cleanLine, state.pendingUnclosedQuote);
      if (!quoteScan.closed) {
        projectLineEdits([{ start: 0, end: cleanLine.length, replacement: "[REDACTED:SECRET]" }]);
        transformedLines[i] = "[REDACTED:SECRET]";
        lineOffset += transformedLines[i]!.length + 1;
        continue;
      }
      state.pendingUnclosedQuote = null;
      const afterQuote = cleanLine.slice(quoteScan.end);
      const siblingMatch = /^([ \t]*[,;])([ \t]*["']?[A-Za-z0-9_.-]+["']?[ \t]*[:=].*)$/.exec(
        afterQuote,
      );
      if (siblingMatch) {
        const prefixReplacement = "[REDACTED:SECRET]";
        projectLineEdits([{ start: 0, end: quoteScan.end, replacement: prefixReplacement }]);
        const siblingOffset = lineOffset + prefixReplacement.length + siblingMatch[1]!.length;
        const siblingResult = applyLineStructuralPreRedaction(
          siblingMatch[2]!,
          spans,
          siblingOffset,
          preserveLeadingZeroSpan,
        );
        spans = siblingResult.spans;
        if (siblingResult.unclosedQuote !== null) {
          state.pendingUnclosedQuote = siblingResult.unclosedQuote;
        } else if (siblingResult.secretContinuation !== null) {
          state.pendingSecretContinuation = siblingResult.secretContinuation;
        }
        if (siblingResult.pendingArraySecretValue) {
          state.pendingArraySecretValue = true;
          state.inArrayBlockComment = siblingResult.inArrayBlockComment;
        }
        transformedLines[i] = `${prefixReplacement}${siblingMatch[1]!}${siblingResult.text}`;
        lineOffset += transformedLines[i]!.length + 1;
        continue;
      }
      if (afterQuote.trim().length > 0 && !/^[ \t]*[,}\];]*[ \t]*$/.test(afterQuote)) {
        const tailResult = applyLineStructuralPreRedaction(afterQuote, []);
        if (tailResult.unclosedQuote !== null) {
          state.pendingUnclosedQuote = tailResult.unclosedQuote;
        }
      }
      projectLineEdits([{ start: 0, end: cleanLine.length, replacement: "[REDACTED:SECRET]" }]);
      transformedLines[i] = "[REDACTED:SECRET]";
      lineOffset += transformedLines[i]!.length + 1;
      continue;
    }

    let workingLine = cleanLine;
    if (PEM_BEGIN_RE.test(workingLine)) {
      const singleLinePem = applyRegexEdits(workingLine, PEM_SINGLE_LINE_RE, (m) => ({
        start: m.index,
        end: m.index + m[0].length,
        replacement: "[REDACTED:PRIVATE_KEY]",
      }));
      const remainingBegin = PEM_BEGIN_RE.exec(singleLinePem.text);
      if (remainingBegin) {
        state.inPrivateKeyBlock = true;
        state.pendingArraySecretValue = false;
        state.inArrayBlockComment = false;
        if (state.pendingSecretContinuation !== null) {
          projectLineEdits([
            { start: 0, end: cleanLine.length, replacement: "[REDACTED:PRIVATE_KEY]" },
          ]);
          transformedLines[i] = "[REDACTED:PRIVATE_KEY]";
        } else {
          projectLineEdits(singleLinePem.edits);
          const beforeBegin = singleLinePem.text.slice(0, remainingBegin.index);
          const prefixResult = beforeBegin
            ? applyLineStructuralPreRedaction(
                beforeBegin,
                spans,
                lineOffset,
                preserveLeadingZeroSpan,
              )
            : null;
          if (prefixResult) {
            spans = prefixResult.spans;
            if (prefixResult.unclosedQuote !== null) {
              state.pendingUnclosedQuote = prefixResult.unclosedQuote;
            }
          }
          const newPrefix = prefixResult ? prefixResult.text : "";
          const tailLen = singleLinePem.text.length - remainingBegin.index;
          projectLineEdits([
            {
              start: newPrefix.length,
              end: newPrefix.length + tailLen,
              replacement: "[REDACTED:PRIVATE_KEY]",
            },
          ]);
          transformedLines[i] = `${newPrefix}[REDACTED:PRIVATE_KEY]`;
        }
        lineOffset += transformedLines[i]!.length + 1;
        continue;
      }
      projectLineEdits(singleLinePem.edits);
      workingLine = singleLinePem.text;
    }

    if (state.pendingSecretContinuation !== null) {
      state.pendingArraySecretValue = false;
      state.inArrayBlockComment = false;
      if (!isBlank) {
        projectLineEdits([{ start: 0, end: workingLine.length, replacement: "[REDACTED:SECRET]" }]);
        transformedLines[i] = "[REDACTED:SECRET]";
      } else {
        transformedLines[i] = workingLine;
      }
      lineOffset += transformedLines[i]!.length + 1;
      continue;
    }

    let leadingArrayUnclosedQuote: QuoteDelimiter | null = null;
    if (state.pendingArraySecretValue) {
      const arrayStep = redactLeadingArrayElement(workingLine, state.inArrayBlockComment);
      state.pendingArraySecretValue = arrayStep.keepPending;
      state.inArrayBlockComment = arrayStep.inBlockComment;
      if (arrayStep.keepPending) {
        const commentResult = applyLineStructuralPreRedaction(
          workingLine,
          spans,
          lineOffset,
          preserveLeadingZeroSpan,
        );
        spans = commentResult.spans;
        transformedLines[i] = commentResult.text;
        lineOffset += transformedLines[i]!.length + 1;
        continue;
      }
      if (arrayStep.edit) {
        projectLineEdits([arrayStep.edit]);
      }
      leadingArrayUnclosedQuote = arrayStep.unclosedQuote;
      workingLine = arrayStep.line;
    }

    const lineResult = applyLineStructuralPreRedaction(
      workingLine,
      spans,
      lineOffset,
      preserveLeadingZeroSpan,
    );
    spans = lineResult.spans;
    const effectiveUnclosedQuote = lineResult.unclosedQuote ?? leadingArrayUnclosedQuote;
    if (effectiveUnclosedQuote !== null) {
      state.pendingUnclosedQuote = effectiveUnclosedQuote;
    } else if (lineResult.secretContinuation !== null) {
      state.pendingSecretContinuation = lineResult.secretContinuation;
    } else if (
      TRAILING_SECRET_KEY_RE.test(workingLine) ||
      SENSITIVE_HEADER_LINE_RE.test(workingLine)
    ) {
      state.pendingSecretContinuation = {
        itemIndent: lineIndent,
        keyIndent: lineIndent,
        mode: "block",
      };
    }
    if (lineResult.pendingArraySecretValue) {
      state.pendingArraySecretValue = true;
      state.inArrayBlockComment = lineResult.inArrayBlockComment;
    }

    transformedLines[i] = lineResult.text;
    lineOffset += transformedLines[i]!.length + 1;
  }

  return {
    textWithNl: `${transformedLines.join("\n")}\n`,
    spans: mergeSpans(spans),
    hasCurlEdits,
  };
}

const OPAQUE_REDACTION_PLACEHOLDER_RE = /^\[REDACTED(?::[A-Z0-9_]+)?\]$/;

function findSingleOpaqueMask(cleanLine: string, preMasked: string): TextSpan | null {
  let prefixLen = 0;
  const minLen = Math.min(cleanLine.length, preMasked.length);
  while (prefixLen < minLen && cleanLine.charCodeAt(prefixLen) === preMasked.charCodeAt(prefixLen)) {
    prefixLen += 1;
  }
  let suffixLen = 0;
  while (
    suffixLen < cleanLine.length - prefixLen &&
    suffixLen < preMasked.length - prefixLen &&
    cleanLine.charCodeAt(cleanLine.length - 1 - suffixLen) ===
      preMasked.charCodeAt(preMasked.length - 1 - suffixLen)
  ) {
    suffixLen += 1;
  }
  const replacement = preMasked.slice(prefixLen, preMasked.length - suffixLen);
  return OPAQUE_REDACTION_PLACEHOLDER_RE.test(replacement)
    ? { start: prefixLen, end: cleanLine.length - suffixLen }
    : null;
}

function isRedactionCoveredBySingleOpaqueMask(
  cleanLine: string,
  preMasked: string,
  origPreText: string,
  origScrubbed: string,
): boolean {
  const span = findSingleOpaqueMask(cleanLine, preMasked);
  if (!span) return false;

  const untouchedPrefix = cleanLine.slice(0, span.start);
  const untouchedSuffix = cleanLine.slice(span.end);
  const covered = (redacted: string) =>
    redacted.length >= untouchedPrefix.length + untouchedSuffix.length &&
    redacted.startsWith(untouchedPrefix) &&
    redacted.endsWith(untouchedSuffix);
  return covered(origPreText) && covered(origScrubbed);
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
  // derive structural continuation state from the original line while ensuring structural or
  // post-literal redaction cannot be defeated when the callback mutates syntax tokens (e.g.,
  // `password`, `https`, `Authorization`, `Cookie`, `Bearer`, or CLI flags).
  if (isOpaque && literalSecretMasker) {
    const preMasked = applyLiteralSecretMasker(cleanLine, literalSecretMasker);
    if (preMasked !== cleanLine) {
      const origPre = applyLineStructuralPreRedaction(cleanLine, []);
      const origScrubbed = scrubPostLiteralStages(origPre.text, workspaceRoot);
      const maskedPre = applyLineStructuralPreRedaction(preMasked, []);
      const maskedScrubbed = scrubPostLiteralStages(
        applyLiteralSecretMasker(maskedPre.text, literalSecretMasker),
        workspaceRoot,
      );
      const safeToEmitMasked =
        (origPre.text === cleanLine && origScrubbed === cleanLine) ||
        isRedactionCoveredBySingleOpaqueMask(cleanLine, preMasked, origPre.text, origScrubbed);
      return {
        text: safeToEmitMasked ? maskedScrubbed : "[REDACTED:ENV]",
        pendingArraySecretValue: origPre.pendingArraySecretValue,
        inArrayBlockComment: origPre.inArrayBlockComment,
        secretContinuation: origPre.secretContinuation,
        unclosedQuote: origPre.unclosedQuote,
      };
    }
  }

  // Identify exact literal spans on the ORIGINAL line BEFORE URI/URL/CLI/field/header rewrites so
  // transformations (such as `?query` -> `?[REDACTED:QUERY]`) never defeat exact masking,
  // while structural redaction and continuation detection still operate on untouched original syntax.
  const initialLiteralSpans = spanMatcher
    ? spanMatcher.findSpans(cleanLine, { mergeAdjacent: true })
    : [];
  const preRedacted = applyLineStructuralPreRedaction(cleanLine, initialLiteralSpans);
  let text = preRedacted.text;
  const literalSpans = preRedacted.spans;
  const pendingArraySecretValue = preRedacted.pendingArraySecretValue;
  const inArrayBlockComment = preRedacted.inArrayBlockComment;
  const secretContinuation = preRedacted.secretContinuation;
  const unclosedQuote = preRedacted.unclosedQuote;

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

interface StructuralState {
  curl: ReturnType<typeof redactCurlCredentialLine>["state"];
  inPrivateKeyBlock: boolean;
  pendingUnclosedQuote: QuoteDelimiter | null;
  pendingSecretContinuation: SecretContinuationIndent | null;
  pendingArraySecretValue: boolean;
  inArrayBlockComment: boolean;
  pendingExplicitKeyIndent: number | null;
  pendingExplicitKeyIsFlow: boolean;
  pendingExplicitQuestionIndent: number | null;
  pendingExplicitQuestionIsFlow: boolean;
  pendingFoldedKey: PendingFoldedKeyState | null;
  yamlFlowDepth: number;
}

interface ActiveCrossingMatch {
  hasCurlEdits: boolean;
  /** Single-line masked prefix strictly before the active crossing `[REDACTED:ENV]` span. */
  leadingText: string;
  /** Number of leading chars of the remaining `heldLines` joined text already covered by the active span. */
  coveredChars: number;
  /** Structural state captured BEFORE the first original line merged into this output line. */
  preState: StructuralState;
  /** Structural state after replaying all original lines already compacted out of `heldLines`. */
  replayedState: StructuralState;
}

function collectRelativeSpans(
  rawMatches: readonly TextSpan[],
  startIdx: number,
  groupBase: number,
  exclusiveEnd: number,
  leadingCoveredChars: number | null,
): { spans: TextSpan[]; nextIdx: number } {
  const spans: TextSpan[] = [];
  if (leadingCoveredChars !== null) {
    spans.push({ start: 0, end: leadingCoveredChars });
  }
  let idx = startIdx;
  while (idx < rawMatches.length && rawMatches[idx]!.end <= groupBase) {
    idx += 1;
  }
  while (idx < rawMatches.length && rawMatches[idx]!.start < exclusiveEnd) {
    const m = rawMatches[idx]!;
    const relStart = m.start - groupBase;
    const relEnd = m.end - groupBase;
    const prev = spans.length > 0 ? spans[spans.length - 1]! : null;
    if (prev !== null && relStart < prev.end) {
      if (relEnd > prev.end) {
        prev.end = relEnd;
      }
    } else {
      spans.push({ start: relStart, end: relEnd });
    }
    idx += 1;
  }
  return { spans, nextIdx: idx };
}

function mergeAdjacentWithActiveMatch(
  rawMatches: readonly TextSpan[],
  activeMatch: ActiveCrossingMatch | null,
): TextSpan[] {
  const merged: TextSpan[] = [];
  if (activeMatch !== null) {
    merged.push({ start: 0, end: activeMatch.coveredChars });
  }
  for (const m of rawMatches) {
    const prev = merged.length > 0 ? merged[merged.length - 1]! : null;
    if (prev !== null && m.start <= prev.end) {
      if (m.end > prev.end) {
        prev.end = m.end;
      }
    } else {
      merged.push({ start: m.start, end: m.end });
    }
  }
  return merged;
}

/**
 * Selects only spans that cross/consume a newline or continue `activeMatch` from the
 * unified (multiline + single-line) strictly-overlapping match list.
 *
 * Because `rawMatches` already merged every single-line literal that strictly overlaps
 * a multiline literal on the original unredacted window, any remaining span that contains
 * no newline and does not strictly overlap `activeMatch` is completely disjoint from all
 * cross-line replacements and is deferred to per-line `scrubDiagnosticLine()` so URI/URL/
 * CLI/field parsers still see intact single-line syntax before literal masking.
 */
function selectCrossLineSpans(
  rawMatches: readonly TextSpan[],
  lineEnds: readonly number[],
  activeMatch: ActiveCrossingMatch | null,
): TextSpan[] {
  const selected: TextSpan[] = [];
  let lineIdx = 0;

  if (activeMatch !== null) {
    selected.push({ start: 0, end: activeMatch.coveredChars });
  }

  for (const m of rawMatches) {
    if (activeMatch !== null && m.start < selected[0]!.end) {
      if (m.end > selected[0]!.end) {
        selected[0]!.end = m.end;
      }
      continue;
    }
    while (lineIdx < lineEnds.length && lineEnds[lineIdx]! < m.start) {
      lineIdx += 1;
    }
    const containsNewline = lineIdx < lineEnds.length && lineEnds[lineIdx]! < m.end;
    if (!containsNewline) {
      continue;
    }
    const prev = selected.length > 0 ? selected[selected.length - 1]! : null;
    if (prev !== null && m.start <= prev.end) {
      if (m.end > prev.end) {
        prev.end = m.end;
      }
    } else {
      selected.push({ start: m.start, end: m.end });
    }
  }

  return selected;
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
  private readonly continueAfterOversizedLine: boolean;
  private readonly workspaceRoot?: string;
  private readonly literalSecretMasker?: TunnelLiteralSecretMasker;
  private readonly literalSpanMatcher: EnvLiteralMasker | null;
  private readonly hasOpaqueLiteralMasker: boolean;
  private readonly multilineMatcher: MultilineLiteralMatcher | null;
  private readonly redactedLines: string[] = [];
  private readonly previewHeldLinesFns: Array<() => string[]> = [];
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
    this.continueAfterOversizedLine = options.continueAfterOversizedLine ?? false;
    this.workspaceRoot = options.workspaceRoot;
    this.literalSecretMasker = options.literalSecretMasker;
    const extractedLiterals = extractMaskerLiterals(options.literalSecretMasker);
    this.hasOpaqueLiteralMasker =
      extractedLiterals === null && options.literalSecretMasker !== undefined;
    this.literalSpanMatcher =
      extractedLiterals && extractedLiterals.length > 0
        ? EnvLiteralMasker.fromExactLiterals(extractedLiterals)
        : null;
    this.multilineMatcher = buildMultilineLiteralMatcher(
      extractedLiterals,
      this.literalSpanMatcher,
    );
  }

  createStreamCollector(): TunnelStreamDiagnosticCollector {
    let pendingLine = "";
    let streamSuppressed = false;
    let overflowTracker: Pick<ReturnType<typeof createOverflowLineTracker>, "feed" | "finish"> | null = null;
    let inPrivateKeyBlock = false;
    let pendingUnclosedQuote: QuoteDelimiter | null = null;
    let pendingSecretContinuation: SecretContinuationIndent | null = null;
    let pendingArraySecretValue = false;
    let inArrayBlockComment = false;
    let pendingExplicitKeyIndent: number | null = null;
    let pendingExplicitKeyIsFlow = false;
    let pendingExplicitQuestionIndent: number | null = null;
    let pendingExplicitQuestionIsFlow = false;
    let pendingFoldedKey: PendingFoldedKeyState | null = null;
    let yamlFlowDepth = 0;
    let heldLines: string[] = [];
    let heldChars = 0;
    let activeMatch: ActiveCrossingMatch | null = null;
    const maxHeldChars = this.multilineMatcher
      ? Math.max(this.maxPendingLineChars, this.multilineMatcher.maxLiteralChars * 2)
      : 0;
    let curlState: StructuralState["curl"] = null;
    const defaultSink = (line: string) => {
      this.appendRedactedLine(line.length > this.maxTotalChars ? "[REDACTED:TRUNCATED_OUTPUT]" : line);
    };

    const clearPendingYamlKeyStates = () => {
      pendingExplicitKeyIndent = null;
      pendingExplicitKeyIsFlow = false;
      pendingExplicitQuestionIndent = null;
      pendingExplicitQuestionIsFlow = false;
      pendingFoldedKey = null;
    };

    const snapshotState = (): StructuralState => ({
      curl: curlState,
      inPrivateKeyBlock,
      pendingUnclosedQuote,
      pendingSecretContinuation,
      pendingArraySecretValue,
      inArrayBlockComment,
      pendingExplicitKeyIndent,
      pendingExplicitKeyIsFlow,
      pendingExplicitQuestionIndent,
      pendingExplicitQuestionIsFlow,
      pendingFoldedKey,
      yamlFlowDepth,
    });

    const restoreState = (state: StructuralState): void => {
      curlState = state.curl;
      inPrivateKeyBlock = state.inPrivateKeyBlock;
      pendingUnclosedQuote = state.pendingUnclosedQuote;
      pendingSecretContinuation = state.pendingSecretContinuation;
      pendingArraySecretValue = state.pendingArraySecretValue;
      inArrayBlockComment = state.inArrayBlockComment;
      pendingExplicitKeyIndent = state.pendingExplicitKeyIndent;
      pendingExplicitKeyIsFlow = state.pendingExplicitKeyIsFlow;
      pendingExplicitQuestionIndent = state.pendingExplicitQuestionIndent;
      pendingExplicitQuestionIsFlow = state.pendingExplicitQuestionIsFlow;
      pendingFoldedKey = state.pendingFoldedKey;
      yamlFlowDepth = state.yamlFlowDepth;
    };

    const suppressOversizedStream = () => {
      pendingLine = "";
      overflowTracker = null;
      heldLines = [];
      heldChars = 0;
      activeMatch = null;
      streamSuppressed = true;
      curlState = null;
      inPrivateKeyBlock = false;
      pendingUnclosedQuote = null;
      pendingSecretContinuation = null;
      pendingArraySecretValue = false;
      inArrayBlockComment = false;
      clearPendingYamlKeyStates();
      yamlFlowDepth = 0;
      this.appendRedactedLine(TRUNCATED_OVERSIZED_STREAM);
    };

    const beginOverflowLine = (firstChunk: string, secondChunk?: string) => {
      pendingLine = "";
      this.appendRedactedLine(TRUNCATED_OVERSIZED_STREAM);
      // These continuations require the full line to recover their state.
      if (
        curlState !== null || pendingArraySecretValue || pendingUnclosedQuote === "`" ||
        pendingSecretContinuation?.mode === "plain"
      ) {
        streamSuppressed = true;
        return;
      }
      const structural = createOverflowLineTracker({
        inPrivateKeyBlock,
        openQuotedSecretQuote:
          pendingUnclosedQuote === '"' || pendingUnclosedQuote === "'" ? pendingUnclosedQuote : null,
        yamlSecretBlockIndent:
          pendingSecretContinuation !== null &&
          pendingSecretContinuation.mode === "block" &&
          !pendingSecretContinuation.allowEqualIndentSequence
            ? pendingSecretContinuation.keyIndent
            : null,
        pendingSecretKeyIndent:
          pendingSecretContinuation !== null && pendingSecretContinuation.allowEqualIndentSequence
            ? pendingSecretContinuation.keyIndent
            : null,
        pendingSecretKeyIsFlow: false,
        pendingExplicitKeyIndent,
        pendingExplicitKeyIsFlow,
        pendingExplicitQuestionIndent,
        pendingExplicitQuestionIsFlow,
        pendingFoldedKey,
        pendingSecretSeqIndent: null,
        yamlFlowDepth,
      });
      const cli = createOverflowCliContinuationCheck();
      overflowTracker = {
        feed(chunk: string) {
          cli.feed(chunk);
          structural.feed(chunk);
        },
        finish() {
          if (cli.mayContinue()) streamSuppressed = true;
          return structural.finish();
        },
      };
      overflowTracker.feed(firstChunk);
      if (secondChunk) {
        overflowTracker.feed(secondChunk);
      }
    };

    const finishOverflowLine = () => {
      if (!overflowTracker) {
        return;
      }
      const next = overflowTracker.finish();
      overflowTracker = null;
      inPrivateKeyBlock = next.inPrivateKeyBlock;
      pendingUnclosedQuote = next.openQuotedSecretQuote;
      pendingExplicitKeyIndent = next.pendingExplicitKeyIndent;
      pendingExplicitKeyIsFlow = next.pendingExplicitKeyIsFlow;
      pendingExplicitQuestionIndent = next.pendingExplicitQuestionIndent;
      pendingExplicitQuestionIsFlow = next.pendingExplicitQuestionIsFlow;
      pendingFoldedKey = next.pendingFoldedKey;
      yamlFlowDepth = next.yamlFlowDepth;
      pendingArraySecretValue = false;
      inArrayBlockComment = false;
      if (next.yamlSecretBlockIndent !== null) {
        pendingSecretContinuation = {
          itemIndent: next.yamlSecretBlockIndent,
          keyIndent: next.yamlSecretBlockIndent,
          mode: "block",
        };
      } else if (next.pendingSecretSeqIndent !== null) {
        pendingSecretContinuation = {
          itemIndent: next.pendingSecretSeqIndent,
          keyIndent: next.pendingSecretSeqIndent,
          mode: "block",
          allowEqualIndentSequence: true,
        };
      } else if (next.pendingSecretKeyIndent !== null) {
        pendingSecretContinuation = {
          itemIndent: next.pendingSecretKeyIndent,
          keyIndent: next.pendingSecretKeyIndent,
          mode: "block",
          allowEqualIndentSequence: true,
        };
      } else {
        pendingSecretContinuation = null;
      }
    };

    const scrubExplicitColonValue = (
      leadingPrefix: string,
      afterColon: string,
      colonIndent: number,
      isFlow: boolean,
      scrubLine: (line: string) => ReturnType<typeof scrubDiagnosticLine>,
    ): string => {
      if (!isFlow && YAML_BLOCK_SCALAR_AFTER_COLON_RE.test(afterColon)) {
        pendingSecretContinuation = {
          itemIndent: colonIndent,
          keyIndent: colonIndent,
          mode: "block",
        };
        return `${leadingPrefix} [REDACTED:SECRET]`;
      }
      if (YAML_PROPERTY_ONLY_AFTER_COLON_RE.test(afterColon)) {
        pendingSecretContinuation = {
          itemIndent: colonIndent,
          keyIndent: colonIndent,
          mode: "block",
          allowEqualIndentSequence: !isFlow,
        };
        return `${leadingPrefix}${afterColon ? scrubLine(afterColon).text : ""}`;
      }
      const synthetic = isFlow ? `{password:${afterColon}` : `password:${afterColon}`;
      const scrubbedResult = scrubLine(synthetic);
      if (scrubbedResult.unclosedQuote !== null) {
        pendingUnclosedQuote = scrubbedResult.unclosedQuote;
      } else if (!isFlow) {
        pendingSecretContinuation = {
          itemIndent: colonIndent,
          keyIndent: colonIndent,
          mode: "plain",
        };
      }
      const syntheticPrefix = isFlow ? "{password:" : "password:";
      if (scrubbedResult.text.startsWith(syntheticPrefix)) {
        return `${leadingPrefix}${scrubbedResult.text.slice(syntheticPrefix.length)}`;
      }
      return `${leadingPrefix} [REDACTED:SECRET]`;
    };

    const commitStructuralLine = (
      cleanLine: string,
      emitSink: ((line: string) => void) | null,
      useOriginalMasker = true,
    ) => {
      const scrubLine = (line: string) =>
        scrubDiagnosticLine(
          line,
          this.workspaceRoot,
          useOriginalMasker ? this.literalSecretMasker : this.literalSpanMatcher ?? undefined,
          this.literalSpanMatcher,
          useOriginalMasker && this.hasOpaqueLiteralMasker,
        );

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
            if (emitSink) {
              emitSink("[REDACTED:PRIVATE_KEY]");
            }
            return;
          }
        }
        const quoteScan = scanUnclosedQuoteContinuation(cleanLine, pendingUnclosedQuote);
        if (!quoteScan.closed) {
          if (emitSink) {
            emitSink("[REDACTED:SECRET]");
          }
          return;
        }
        pendingUnclosedQuote = null;
        const afterQuote = cleanLine.slice(quoteScan.end);
        const siblingMatch = /^([ \t]*[,;])([ \t]*["']?[A-Za-z0-9_.-]+["']?[ \t]*[:=].*)$/.exec(
          afterQuote,
        );
        if (siblingMatch) {
          const scrubbedSibling = scrubLine(siblingMatch[2]!);
          if (scrubbedSibling.unclosedQuote !== null) {
            pendingUnclosedQuote = scrubbedSibling.unclosedQuote;
          } else if (scrubbedSibling.secretContinuation !== null) {
            pendingSecretContinuation = scrubbedSibling.secretContinuation;
          }
          if (scrubbedSibling.pendingArraySecretValue) {
            pendingArraySecretValue = true;
            inArrayBlockComment = scrubbedSibling.inArrayBlockComment;
          }
          if (emitSink) {
            emitSink(`[REDACTED:SECRET]${siblingMatch[1]!}${scrubbedSibling.text.trimEnd()}`);
          }
          return;
        }
        if (afterQuote.trim().length > 0 && !/^[ \t]*[,}\];]*[ \t]*$/.test(afterQuote)) {
          const scrubbedTail = scrubLine(afterQuote);
          if (scrubbedTail.unclosedQuote !== null) {
            pendingUnclosedQuote = scrubbedTail.unclosedQuote;
          }
        }
        if (emitSink) {
          emitSink("[REDACTED:SECRET]");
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
            if (emitSink) {
              emitSink("[REDACTED:PRIVATE_KEY]");
            }
          } else {
            const beforeBegin = afterSingleLineScrub.slice(0, remainingBegin.index);
            const scrubbedPrefixResult = beforeBegin
              ? scrubLine(beforeBegin)
              : null;
            if (scrubbedPrefixResult?.unclosedQuote) {
              pendingUnclosedQuote = scrubbedPrefixResult.unclosedQuote;
            }
            if (emitSink) {
              const scrubbedPrefix = scrubbedPrefixResult ? scrubbedPrefixResult.text : "";
              emitSink(`${scrubbedPrefix}[REDACTED:PRIVATE_KEY]`);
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
        const trimmedCont = workingLine.trimStart();
        if (
          (trimmedCont[0] === '"' || trimmedCont[0] === "'") &&
          findUnescapedQuote(trimmedCont, 1, trimmedCont[0]) === -1
        ) {
          pendingUnclosedQuote = trimmedCont[0];
          pendingSecretContinuation = null;
        }
        if (emitSink) {
          emitSink("[REDACTED:SECRET]");
        }
        return;
      }

      const prevFlowDepth = yamlFlowDepth;
      const leadingWsMatch = /^([ \t]*)/.exec(workingLine);
      const leadingWs = leadingWsMatch ? leadingWsMatch[1]! : "";
      const trimmedLine = workingLine.slice(leadingWs.length);

      if (pendingFoldedKey !== null) {
        const savedFolded = pendingFoldedKey;
        const frag = scanDiagnosticDoubleQuotedKeyFragment(
          workingLine,
          leadingWs.length,
          savedFolded.decoded,
        );
        if (frag?.status === "folded") {
          pendingFoldedKey = { ...savedFolded, decoded: frag.decoded };
          if (emitSink) {
            const scrubbed = scrubLine(workingLine).text.trimEnd();
            if (scrubbed.length > 0) emitSink(scrubbed);
          }
          return;
        }
        pendingFoldedKey = null;
        if (frag?.status === "closed") {
          yamlFlowDepth = advanceDiagnosticYamlFlowDepth(
            workingLine.slice(frag.afterQuotePos),
            prevFlowDepth,
          );
          if (isDiagnosticSecretKeyName(frag.decoded)) {
            const rest = workingLine.slice(frag.afterQuotePos);
            if (savedFolded.mode === "explicit") {
              if (/^[ \t]*(?:#.*)?$/.test(rest)) {
                pendingExplicitKeyIndent = savedFolded.indent;
                pendingExplicitKeyIsFlow = savedFolded.isFlow;
                if (emitSink) {
                  const scrubbed = scrubLine(workingLine).text.trimEnd();
                  if (scrubbed.length > 0) emitSink(scrubbed);
                }
                return;
              }
              const inlineColon = /^([ \t]*:)(.*)$/.exec(rest);
              if (inlineColon) {
                const out = scrubExplicitColonValue(
                  scrubLine(workingLine.slice(0, frag.afterQuotePos)).text + inlineColon[1]!,
                  inlineColon[2]!,
                  savedFolded.indent,
                  savedFolded.isFlow,
                  scrubLine,
                ).trimEnd();
                if (emitSink && out.length > 0) emitSink(out);
                return;
              }
            } else {
              const sepMatch = /^([ \t]*[:=])(.*)$/.exec(rest);
              if (sepMatch) {
                const sep = sepMatch[1]!.trim();
                const afterSep = sepMatch[2]!;
                const prefixText =
                  scrubLine(workingLine.slice(0, frag.afterQuotePos)).text + sepMatch[1]!;
                if (sep === ":" && YAML_BLOCK_SCALAR_AFTER_COLON_RE.test(afterSep)) {
                  pendingSecretContinuation = {
                    itemIndent: savedFolded.indent,
                    keyIndent: savedFolded.indent,
                    mode: "block",
                  };
                  if (emitSink) emitSink(`${prefixText} [REDACTED:SECRET]`.trimEnd());
                  return;
                }
                const out = scrubExplicitColonValue(
                  prefixText,
                  afterSep,
                  savedFolded.indent,
                  savedFolded.isFlow,
                  scrubLine,
                ).trimEnd();
                if (emitSink && out.length > 0) emitSink(out);
                return;
              }
            }
          }
          if (emitSink) {
            const scrubbed = scrubLine(workingLine).text.trimEnd();
            if (scrubbed.length > 0) emitSink(scrubbed);
          }
          return;
        }
      }

      if (pendingExplicitQuestionIndent !== null) {
        if (isBlank) {
          return;
        }
        if (COMMENT_ONLY_LINE_RE.test(workingLine)) {
          if (emitSink) {
            const scrubbed = scrubLine(workingLine).text.trimEnd();
            if (scrubbed.length > 0) emitSink(scrubbed);
          }
          return;
        }
        if (pendingExplicitQuestionIsFlow || lineIndent > pendingExplicitQuestionIndent) {
          if (
            YAML_PROPERTY_ONLY_LINE_RE.test(workingLine) ||
            (!pendingExplicitQuestionIsFlow &&
              YAML_BLOCK_SCALAR_INDICATOR_ONLY_RE.test(trimmedLine))
          ) {
            yamlFlowDepth = advanceDiagnosticYamlFlowDepth(workingLine, prevFlowDepth);
            if (emitSink) {
              const scrubbed = scrubLine(workingLine).text.trimEnd();
              if (scrubbed.length > 0) emitSink(scrubbed);
            }
            return;
          }
          const afterProps = skipDiagnosticYamlProperties(workingLine, leadingWs.length);
          if (afterProps < workingLine.length && workingLine[afterProps] === '"') {
            const frag = scanDiagnosticDoubleQuotedKeyFragment(workingLine, afterProps + 1, "");
            if (frag?.status === "folded") {
              pendingFoldedKey = {
                decoded: frag.decoded,
                mode: "explicit",
                indent: pendingExplicitQuestionIndent,
                isFlow: pendingExplicitQuestionIsFlow,
              };
              pendingExplicitQuestionIndent = null;
              pendingExplicitQuestionIsFlow = false;
              if (emitSink) {
                const scrubbed = scrubLine(workingLine).text.trimEnd();
                if (scrubbed.length > 0) emitSink(scrubbed);
              }
              return;
            }
          }
          const afterKey = parseDiagnosticYamlSecretKeyAt(workingLine, leadingWs.length);
          if (afterKey !== -1 && /^[ \t]*(?:#.*)?$/.test(workingLine.slice(afterKey))) {
            pendingExplicitKeyIndent = pendingExplicitQuestionIndent;
            pendingExplicitKeyIsFlow = pendingExplicitQuestionIsFlow;
            pendingExplicitQuestionIndent = null;
            pendingExplicitQuestionIsFlow = false;
            yamlFlowDepth = advanceDiagnosticYamlFlowDepth(workingLine, prevFlowDepth);
            if (emitSink) {
              const scrubbed = scrubLine(workingLine).text.trimEnd();
              if (scrubbed.length > 0) emitSink(scrubbed);
            }
            return;
          }
        }
        pendingExplicitQuestionIndent = null;
        pendingExplicitQuestionIsFlow = false;
      }

      if (pendingExplicitKeyIndent !== null) {
        if (isBlank) {
          return;
        }
        if (COMMENT_ONLY_LINE_RE.test(workingLine)) {
          if (emitSink) {
            const scrubbed = scrubLine(workingLine).text.trimEnd();
            if (scrubbed.length > 0) emitSink(scrubbed);
          }
          return;
        }
        const isFlowExplicit = pendingExplicitKeyIsFlow;
        const validColon = isFlowExplicit
          ? trimmedLine.startsWith(":")
          : lineIndent >= pendingExplicitKeyIndent &&
            (trimmedLine === ":" || /^:[ \t]/.test(trimmedLine));
        if (validColon) {
          pendingExplicitKeyIndent = null;
          pendingExplicitKeyIsFlow = false;
          const afterColon = trimmedLine.slice(1);
          const result = scrubExplicitColonValue(
            `${leadingWs}:`,
            afterColon,
            lineIndent,
            isFlowExplicit,
            scrubLine,
          ).trimEnd();
          yamlFlowDepth = advanceDiagnosticYamlFlowDepth(workingLine, prevFlowDepth);
          if (isFlowExplicit && yamlFlowDepth > 0 && pendingUnclosedQuote === null) {
            const trailingExplicit = detectExplicitYamlKeyLine(afterColon, prevFlowDepth);
            if (trailingExplicit?.kind === "secret_key") {
              pendingExplicitKeyIndent = trailingExplicit.indent;
              pendingExplicitKeyIsFlow = true;
            } else if (trailingExplicit?.kind === "question_only") {
              pendingExplicitQuestionIndent = trailingExplicit.indent;
              pendingExplicitQuestionIsFlow = true;
            } else if (trailingExplicit?.kind === "folded_key") {
              pendingFoldedKey = {
                decoded: trailingExplicit.decoded,
                mode: "explicit",
                indent: trailingExplicit.indent,
                isFlow: true,
              };
            }
          }
          if (emitSink && result.length > 0) {
            emitSink(result);
          }
          return;
        }
        pendingExplicitKeyIndent = null;
        pendingExplicitKeyIsFlow = false;
      }

      let leadingArrayUnclosedQuote: QuoteDelimiter | null = null;
      if (pendingArraySecretValue) {
        const arrayStep = redactLeadingArrayElement(workingLine, inArrayBlockComment);
        pendingArraySecretValue = arrayStep.keepPending;
        inArrayBlockComment = arrayStep.inBlockComment;
        if (arrayStep.keepPending) {
          if (emitSink) {
            const scrubbedComment = scrubLine(workingLine).text.trimEnd();
            if (scrubbedComment.length > 0) {
              emitSink(scrubbedComment);
            }
          }
          return;
        }
        leadingArrayUnclosedQuote = arrayStep.unclosedQuote;
        workingLine = arrayStep.line;
      }

      const mappingLine = detectDiagnosticYamlSecretMappingLine(workingLine);
      if (mappingLine?.kind === "block_scalar") {
        clearPendingYamlKeyStates();
        pendingSecretContinuation = {
          itemIndent: mappingLine.indent,
          keyIndent: mappingLine.indent,
          mode: "block",
        };
        yamlFlowDepth = advanceDiagnosticYamlFlowDepth(workingLine, prevFlowDepth);
        if (emitSink) {
          const sanitizedPrefix = scrubLine(workingLine.slice(0, mappingLine.prefixEnd)).text;
          emitSink(`${sanitizedPrefix} [REDACTED:SECRET]`.trimEnd());
        }
        return;
      }

      const scrubbedResult = scrubLine(workingLine);
      const effectiveUnclosedQuote = scrubbedResult.unclosedQuote ?? leadingArrayUnclosedQuote;
      if (effectiveUnclosedQuote !== null) {
        clearPendingYamlKeyStates();
        pendingUnclosedQuote = effectiveUnclosedQuote;
      } else if (scrubbedResult.secretContinuation !== null) {
        clearPendingYamlKeyStates();
        pendingSecretContinuation = scrubbedResult.secretContinuation;
      } else if (
        mappingLine?.kind === "unterminated_quote" &&
        scrubbedResult.text === workingLine
      ) {
        clearPendingYamlKeyStates();
        pendingUnclosedQuote = mappingLine.quote;
      } else if (mappingLine?.kind === "folded_key") {
        clearPendingYamlKeyStates();
        pendingFoldedKey = {
          decoded: mappingLine.decoded,
          mode: "mapping",
          indent: mappingLine.indent,
          isFlow: false,
        };
      } else if (mappingLine?.kind === "key_only") {
        clearPendingYamlKeyStates();
        pendingSecretContinuation = {
          itemIndent: mappingLine.indent,
          keyIndent: mappingLine.indent,
          mode: "block",
          allowEqualIndentSequence: true,
        };
      } else if (
        TRAILING_SECRET_KEY_RE.test(workingLine) ||
        SENSITIVE_HEADER_LINE_RE.test(workingLine)
      ) {
        clearPendingYamlKeyStates();
        pendingSecretContinuation = { itemIndent: lineIndent, keyIndent: lineIndent, mode: "block" };
      } else {
        const explicitKey = detectExplicitYamlKeyLine(workingLine, prevFlowDepth);
        if (explicitKey?.kind === "secret_key") {
          clearPendingYamlKeyStates();
          pendingExplicitKeyIndent = explicitKey.indent;
          pendingExplicitKeyIsFlow = explicitKey.isFlow;
        } else if (explicitKey?.kind === "question_only") {
          clearPendingYamlKeyStates();
          pendingExplicitQuestionIndent = explicitKey.indent;
          pendingExplicitQuestionIsFlow = explicitKey.isFlow;
        } else if (explicitKey?.kind === "folded_key") {
          clearPendingYamlKeyStates();
          pendingFoldedKey = {
            decoded: explicitKey.decoded,
            mode: "explicit",
            indent: explicitKey.indent,
            isFlow: explicitKey.isFlow,
          };
        }
      }
      yamlFlowDepth = advanceDiagnosticYamlFlowDepth(workingLine, prevFlowDepth);

      if (scrubbedResult.pendingArraySecretValue) {
        pendingArraySecretValue = true;
        inArrayBlockComment = scrubbedResult.inArrayBlockComment;
      }
      if (!emitSink) {
        return;
      }
      const scrubbed = scrubbedResult.text.trimEnd();
      if (scrubbed.length === 0) {
        return;
      }
      emitSink(scrubbed);
    };

    const commitCompleteLine = (line: string, emitSink: ((line: string) => void) | null) => {
      const curlLine = redactCurlCredentialLine(line, curlState);
      curlState = curlLine.state;
      if (emitSink && curlLine.edits.length > 0) {
        const saved = snapshotState();
        const literalSpans = this.literalSpanMatcher?.findSpans(line, { mergeAdjacent: true }) ?? [];
        let suppressLine = false;
        if (this.hasOpaqueLiteralMasker) {
          const masked = applyLiteralSecretMasker(line, this.literalSecretMasker);
          if (masked !== line) {
            // Use only the masked span. Callback output may still contain raw credentials.
            const span = findSingleOpaqueMask(line, masked);
            if (span && span.start < span.end) {
              literalSpans.push(span);
            } else {
              suppressLine = true;
            }
          }
        }

        if (suppressLine) {
          emitSink("[REDACTED:ENV]");
        } else {
          const prepared = preScrubGroupLines([line], literalSpans, saved, false, curlLine);
          const safe = applySpansReplacement(
            prepared.textWithNl,
            prepared.spans,
            "[REDACTED:ENV]",
          ).slice(0, -1);
          commitStructuralLine(safe, emitSink, false);
          restoreState(saved);
        }
        // Replay the original syntax for the other structural continuations.
        commitStructuralLine(line, null, false);
        return;
      }
      commitStructuralLine(line, emitSink);
    };

    const commitLinesSlice = (
      lines: readonly string[],
      lineStarts: readonly number[],
      lineEnds: readonly number[],
      spans: readonly TextSpan[],
      rawMatches: readonly TextSpan[],
      leadingMatch: ActiveCrossingMatch | null,
      emitSink: (line: string) => void,
    ) => {
      if (lines.length === 0) {
        return;
      }
      if (spans.length === 0 && leadingMatch === null) {
        for (const line of lines) {
          commitCompleteLine(line, emitSink);
        }
        return;
      }

      const consumedBreak = new Array<boolean>(Math.max(0, lines.length - 1)).fill(false);
      let sIdx = 0;
      for (let k = 0; k < lines.length - 1; k += 1) {
        const nlPos = lineEnds[k]!;
        while (sIdx < spans.length && spans[sIdx]!.end <= nlPos) {
          sIdx += 1;
        }
        if (sIdx < spans.length && spans[sIdx]!.start <= nlPos && nlPos < spans[sIdx]!.end) {
          consumedBreak[k] = true;
        }
      }

      const groups: number[][] = [];
      let currGroup: number[] = [0];
      for (let k = 0; k < lines.length - 1; k += 1) {
        if (consumedBreak[k]) {
          currGroup.push(k + 1);
        } else {
          groups.push(currGroup);
          currGroup = [k + 1];
        }
      }
      groups.push(currGroup);

      let spanCursor = 0;
      let rawCursor = 0;

      for (let g = 0; g < groups.length; g += 1) {
        const idxs = groups[g]!;
        const firstIdx = idxs[0]!;
        const lastIdx = idxs[idxs.length - 1]!;
        const groupBase = lineStarts[firstIdx]!;
        const groupEnd = lineEnds[lastIdx]! + 1;
        const isLeadingGroup = g === 0 && leadingMatch !== null;

        while (spanCursor < spans.length && spans[spanCursor]!.end <= groupBase) {
          spanCursor += 1;
        }
        const hasCrossSpan =
          isLeadingGroup || (spanCursor < spans.length && spans[spanCursor]!.start < groupEnd);

        if (!hasCrossSpan && idxs.length === 1) {
          commitCompleteLine(lines[firstIdx]!, emitSink);
          continue;
        }

        // Collect all literal spans (both cross-line and single-line) inside this group on
        // the original unredacted window, shifted to group-relative coordinates, then project
        // them through per-line structural redaction BEFORE applying `[REDACTED:ENV]` so a
        // literal span overlapping a key/scheme/header prefix can never expose its secret value.
        const collected = collectRelativeSpans(
          rawMatches,
          rawCursor,
          groupBase,
          groupEnd,
          isLeadingGroup ? leadingMatch.coveredChars : null,
        );
        const groupSpans = collected.spans;
        rawCursor = collected.nextIdx;

        const groupLines = lines.slice(firstIdx, lastIdx + 1);
        const saved = snapshotState();
        const preScrubStartState = isLeadingGroup ? leadingMatch.replayedState : saved;
        const preScrubbed = preScrubGroupLines(
          groupLines,
          groupSpans,
          preScrubStartState,
          isLeadingGroup,
        );

        const useOriginalMasker = !preScrubbed.hasCurlEdits && !leadingMatch?.hasCurlEdits;
        let replaced: string;
        if (isLeadingGroup) {
          let out = `${leadingMatch.leadingText}[REDACTED:ENV]`;
          let pos = preScrubbed.spans[0]!.end;
          for (let i = 1; i < preScrubbed.spans.length; i += 1) {
            const s = preScrubbed.spans[i]!;
            out += `${preScrubbed.textWithNl.slice(pos, s.start)}[REDACTED:ENV]`;
            pos = s.end;
          }
          replaced = out + preScrubbed.textWithNl.slice(pos);
        } else {
          replaced = applySpansReplacement(
            preScrubbed.textWithNl,
            preScrubbed.spans,
            "[REDACTED:ENV]",
          );
        }

        const finalNlIdx = preScrubbed.textWithNl.length - 1;
        const lastSpan =
          preScrubbed.spans.length > 0 ? preScrubbed.spans[preScrubbed.spans.length - 1]! : null;
        const finalNlConsumed =
          lastSpan !== null && lastSpan.start <= finalNlIdx && finalNlIdx < lastSpan.end;
        if (!finalNlConsumed && replaced.endsWith("\n")) {
          replaced = replaced.slice(0, -1);
        }

        if (isLeadingGroup) {
          // Emit the merged line with the structural state from before the crossing match began,
          // then advance from the compacted replay state across the remaining original lines.
          restoreState(leadingMatch.preState);
          commitStructuralLine(replaced, emitSink, useOriginalMasker);
          restoreState(leadingMatch.replayedState);
          for (const idx of idxs) {
            commitCompleteLine(lines[idx]!, null);
          }
          continue;
        }

        // Snapshot structural state before emitting the multiline-masked line, then replay the
        // original lines without emission so cross-line structural continuations (quotes, YAML
        // blocks, PEM blocks, CLI arrays) stay faithful to the original output.
        commitStructuralLine(replaced, emitSink, useOriginalMasker);
        restoreState(saved);
        for (const idx of idxs) {
          commitCompleteLine(lines[idx]!, null);
        }
      }
    };

    const computeLineBounds = (lines: readonly string[]): { starts: number[]; ends: number[] } => {
      const starts = new Array<number>(lines.length);
      const ends = new Array<number>(lines.length);
      let cursor = 0;
      for (let i = 0; i < lines.length; i += 1) {
        starts[i] = cursor;
        cursor += lines[i]!.length;
        ends[i] = cursor;
        cursor += 1;
      }
      return { starts, ends };
    };

    const resolveFullyCoveredHeldWindow = (): {
      lineStarts: number[];
      lineEnds: number[];
      spans: TextSpan[];
      rawMatches: TextSpan[];
    } | null => {
      const matcher = this.multilineMatcher;
      if (!matcher || streamSuppressed || heldLines.length === 0) {
        return null;
      }
      const rawWithNl = `${heldLines.join("\n")}\n`;
      const longestHoldLen = matcher.holdPrefixMatcher.findLongestSuffixLength(
        heldLines,
        heldChars,
      );
      const earliestHoldPos = rawWithNl.length - longestHoldLen;
      const rawMatches = matcher.spanMatcher.findSpans(rawWithNl);
      const coverageSpans = mergeAdjacentWithActiveMatch(rawMatches, activeMatch);
      if (coverageSpans.length === 0) {
        return null;
      }
      const lastCoverage = coverageSpans[coverageSpans.length - 1]!;
      // Only release held lines at flush/format when every character of the held multiline-secret
      // prefix is already completely covered by complete literal secret match(es).
      // Unmatched partial prefixes stay withheld so truncated secrets never leak.
      if (lastCoverage.start > earliestHoldPos || lastCoverage.end < rawWithNl.length - 1) {
        return null;
      }
      const { starts, ends } = computeLineBounds(heldLines);
      const spans = selectCrossLineSpans(rawMatches, ends, activeMatch);
      return { lineStarts: starts, lineEnds: ends, spans, rawMatches };
    };

    const flushHeld = () => {
      const resolved = resolveFullyCoveredHeldWindow();
      if (!resolved) {
        return;
      }
      const toFlush = heldLines;
      const leadingMatch = activeMatch;
      heldLines = [];
      heldChars = 0;
      activeMatch = null;
      commitLinesSlice(
        toFlush,
        resolved.lineStarts,
        resolved.lineEnds,
        resolved.spans,
        resolved.rawMatches,
        leadingMatch,
        defaultSink,
      );
    };

    if (this.multilineMatcher !== null) {
      this.previewHeldLinesFns.push(() => {
        const resolved = resolveFullyCoveredHeldWindow();
        if (!resolved) {
          return [];
        }
        const saved = snapshotState();
        const preview: string[] = [];
        try {
          commitLinesSlice(
            heldLines,
            resolved.lineStarts,
            resolved.lineEnds,
            resolved.spans,
            resolved.rawMatches,
            activeMatch,
            (line) => preview.push(line),
          );
        } finally {
          restoreState(saved);
        }
        return preview;
      });
    }

    const processCleanLine = (cleanLine: string) => {
      const matcher = this.multilineMatcher;
      if (!matcher) {
        commitCompleteLine(cleanLine, defaultSink);
        return;
      }

      heldLines.push(cleanLine);
      heldChars += cleanLine.length + 1;

      // 1. Check against the UNREDACTED held lines whether the trailing suffix still matches any
      // known multiline literal prefix before replacing completed shorter matches, so shorter
      // matches (e.g. `alpha\nbravo`) never destroy the prefix of longer ones (`alpha\nbravo\ncharlie`).
      const longestHoldLen = matcher.holdPrefixMatcher.findLongestSuffixLength(
        heldLines,
        heldChars,
      );
      const earliestHoldPos = heldChars - longestHoldLen;

      if (longestHoldLen === 0) {
        // Nothing at the end of `heldLines` can extend into a future multiline literal: flush all.
        if (
          heldLines.length === 1 &&
          activeMatch === null &&
          !matcher.hasSingleLineTrailingNewlineLiteral
        ) {
          const onlyLine = heldLines[0]!;
          heldLines = [];
          heldChars = 0;
          commitCompleteLine(onlyLine, defaultSink);
          return;
        }
        const toFlush = heldLines;
        const leadingMatch = activeMatch;
        heldLines = [];
        heldChars = 0;
        activeMatch = null;
        const { starts, ends } = computeLineBounds(toFlush);
        const rawWithNl = `${toFlush.join("\n")}\n`;
        const rawMatches = matcher.spanMatcher.findSpans(rawWithNl);
        const spans = selectCrossLineSpans(rawMatches, ends, leadingMatch);
        commitLinesSlice(toFlush, starts, ends, spans, rawMatches, leadingMatch, defaultSink);
        return;
      }

      const { starts: lineStarts, ends: lineEnds } = computeLineBounds(heldLines);
      let holdFromIdx = heldLines.length - 1;
      for (let k = heldLines.length - 1; k >= 0; k -= 1) {
        if (lineStarts[k]! <= earliestHoldPos) {
          holdFromIdx = k;
          break;
        }
      }

      if (holdFromIdx === 0) {
        if ((activeMatch ? activeMatch.leadingText.length : 0) + heldChars > maxHeldChars) {
          suppressOversizedStream();
        }
        return;
      }

      // 2. Lines `0 .. holdFromIdx - 1` cannot start any future multiline literal match. Resolve
      // completed multiline matches across the unredacted window, commit lines strictly before any
      // match bridging `splitPos`, and compact any bridging match into O(1) crossing state while
      // keeping `heldLines[holdFromIdx..]` unredacted for future longer matches.
      const splitPos = lineStarts[holdFromIdx]!;
      const rawWithNl = `${heldLines.join("\n")}\n`;
      const rawMatches = matcher.spanMatcher.findSpans(rawWithNl);
      const spans = selectCrossLineSpans(rawMatches, lineEnds, activeMatch);

      let crossingIdx = -1;
      let beforeSplitSpanCount = 0;
      for (let i = 0; i < spans.length; i += 1) {
        const s = spans[i]!;
        if (s.start >= splitPos) {
          break;
        }
        if (s.end >= splitPos) {
          crossingIdx = i;
          break;
        }
        beforeSplitSpanCount = i + 1;
      }

      if (crossingIdx === -1) {
        let beforeSplitRawCount = 0;
        while (beforeSplitRawCount < rawMatches.length && rawMatches[beforeSplitRawCount]!.start < splitPos) {
          beforeSplitRawCount += 1;
        }
        const toFlush = heldLines.slice(0, holdFromIdx);
        const leadingMatch = activeMatch;
        activeMatch = null;
        heldLines = heldLines.slice(holdFromIdx);
        commitLinesSlice(
          toFlush,
          lineStarts.slice(0, holdFromIdx),
          lineEnds.slice(0, holdFromIdx),
          spans.slice(0, beforeSplitSpanCount),
          rawMatches.slice(0, beforeSplitRawCount),
          leadingMatch,
          defaultSink,
        );
      } else {
        const crossingSpan = spans[crossingIdx]!;
        let groupStartIdx = holdFromIdx - 1;
        while (groupStartIdx > 0 && lineStarts[groupStartIdx]! > crossingSpan.start) {
          groupStartIdx -= 1;
        }
        for (let i = crossingIdx - 1; i >= 0; i -= 1) {
          if (groupStartIdx === 0) {
            break;
          }
          const prev = spans[i]!;
          if (prev.end < lineStarts[groupStartIdx]!) {
            break;
          }
          while (groupStartIdx > 0 && lineStarts[groupStartIdx]! > prev.start) {
            groupStartIdx -= 1;
          }
        }

        if (groupStartIdx > 0) {
          const groupBase = lineStarts[groupStartIdx]!;
          let beforeGroupSpanCount = 0;
          for (let i = 0; i < crossingIdx; i += 1) {
            if (spans[i]!.start >= groupBase) {
              break;
            }
            beforeGroupSpanCount = i + 1;
          }
          let beforeGroupRawCount = 0;
          while (
            beforeGroupRawCount < rawMatches.length &&
            rawMatches[beforeGroupRawCount]!.start < groupBase
          ) {
            beforeGroupRawCount += 1;
          }
          const toFlush = heldLines.slice(0, groupStartIdx);
          const leadingMatch = activeMatch;
          activeMatch = null;
          commitLinesSlice(
            toFlush,
            lineStarts.slice(0, groupStartIdx),
            lineEnds.slice(0, groupStartIdx),
            spans.slice(0, beforeGroupSpanCount),
            rawMatches.slice(0, beforeGroupRawCount),
            leadingMatch,
            defaultSink,
          );
        }

        const groupBase = lineStarts[groupStartIdx]!;
        const inheritingActive = groupStartIdx === 0 && activeMatch !== null;
        const newPreState = inheritingActive ? activeMatch!.preState : snapshotState();

        let newLeadingText: string;
        let hasCurlEdits = inheritingActive && activeMatch!.hasCurlEdits;
        if (inheritingActive && crossingIdx === 0) {
          newLeadingText = activeMatch!.leadingText;
        } else {
          const prefixLines = heldLines.slice(groupStartIdx, holdFromIdx);
          const prefixLenWithNl = splitPos - groupBase;
          const prefixSpans = collectRelativeSpans(
            rawMatches,
            0,
            groupBase,
            crossingSpan.start,
            inheritingActive ? activeMatch!.coveredChars : null,
          ).spans;
          const crossingRelStart = crossingSpan.start - groupBase;
          const lastPrefixSpan =
            prefixSpans.length > 0 ? prefixSpans[prefixSpans.length - 1]! : null;
          if (lastPrefixSpan !== null && crossingRelStart < lastPrefixSpan.end) {
            lastPrefixSpan.end = prefixLenWithNl;
          } else {
            prefixSpans.push({ start: crossingRelStart, end: prefixLenWithNl });
          }

          const preScrubStartState = inheritingActive ? activeMatch!.replayedState : newPreState;
          const preScrubbed = preScrubGroupLines(
            prefixLines,
            prefixSpans,
            preScrubStartState,
            inheritingActive,
          );
          hasCurlEdits ||= preScrubbed.hasCurlEdits;
          const projected = preScrubbed.spans;
          if (inheritingActive && projected.length === 1 && projected[0]!.start === 0) {
            newLeadingText = activeMatch!.leadingText;
          } else {
            const lastIdx = projected.length - 1;
            let out = "";
            let pos = 0;
            let sIdx = 0;
            if (inheritingActive && lastIdx > 0) {
              out = `${activeMatch!.leadingText}[REDACTED:ENV]`;
              pos = projected[0]!.end;
              sIdx = 1;
            }
            for (let i = sIdx; i < lastIdx; i += 1) {
              const s = projected[i]!;
              out += `${preScrubbed.textWithNl.slice(pos, s.start)}[REDACTED:ENV]`;
              pos = s.end;
            }
            newLeadingText = out + preScrubbed.textWithNl.slice(pos, projected[lastIdx]!.start);
          }
        }

        if (inheritingActive) {
          restoreState(activeMatch!.replayedState);
        }
        for (let i = groupStartIdx; i < holdFromIdx; i += 1) {
          commitCompleteLine(heldLines[i]!, null);
        }
        const newReplayedState = snapshotState();

        activeMatch = {
          leadingText: newLeadingText,
          hasCurlEdits,
          coveredChars: crossingSpan.end - splitPos,
          preState: newPreState,
          replayedState: newReplayedState,
        };
        heldLines = heldLines.slice(holdFromIdx);
      }

      heldChars = 0;
      for (const line of heldLines) {
        heldChars += line.length + 1;
      }
      if ((activeMatch ? activeMatch.leadingText.length : 0) + heldChars > maxHeldChars) {
        suppressOversizedStream();
      }
    };

    return {
      push: (text: string) => {
        if (!text || streamSuppressed) return;
        let pos = 0;
        while (pos < text.length && !streamSuppressed) {
          const nlIdx = text.indexOf("\n", pos);
          if (overflowTracker !== null) {
            if (nlIdx === -1) {
              overflowTracker.feed(text.slice(pos));
              return;
            }
            const seg = text.slice(pos, nlIdx);
            overflowTracker.feed(seg.endsWith("\r") ? seg.slice(0, -1) : seg);
            finishOverflowLine();
            pos = nlIdx + 1;
            continue;
          }
          if (nlIdx === -1) {
            const remainder = text.slice(pos);
            if (pendingLine.length + remainder.length > this.maxPendingLineChars) {
              if (this.continueAfterOversizedLine && heldLines.length === 0 && activeMatch === null) {
                beginOverflowLine(pendingLine, remainder);
                return;
              }
              suppressOversizedStream();
              return;
            }
            pendingLine += remainder;
            return;
          }

          const segment = text.slice(pos, nlIdx);
          if (pendingLine.length + segment.length > this.maxPendingLineChars) {
            if (this.continueAfterOversizedLine && heldLines.length === 0 && activeMatch === null) {
              const trimmedSeg = segment.endsWith("\r") ? segment.slice(0, -1) : segment;
              const trimmedPending =
                trimmedSeg.length === 0 && pendingLine.endsWith("\r")
                  ? pendingLine.slice(0, -1)
                  : pendingLine;
              beginOverflowLine(trimmedPending, trimmedSeg);
              finishOverflowLine();
              pos = nlIdx + 1;
              continue;
            }
            suppressOversizedStream();
            return;
          }
          const rawLine = (pendingLine + segment).replace(/\r$/, "");
          pendingLine = "";
          processCleanLine(sanitizeTerminalText(rawLine));
          pos = nlIdx + 1;
        }
      },
      flush: () => {
        flushHeld();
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
    if (this.previewHeldLinesFns.length === 0) {
      return this.redactedLines.join("\n").trim();
    }
    const previewLines: string[] = [];
    for (const getPreview of this.previewHeldLinesFns) {
      for (const line of getPreview()) {
        previewLines.push(line);
      }
    }
    if (previewLines.length === 0) {
      return this.redactedLines.join("\n").trim();
    }
    const combined = [...this.redactedLines];
    let total = this.totalChars;
    for (const line of previewLines) {
      const bounded = boundRedactedLine(line, this.maxLineChars);
      const addedChars = bounded.length + (combined.length > 0 ? 1 : 0);
      combined.push(bounded);
      total += addedChars;
      while (combined.length > 1 && total > this.maxTotalChars) {
        const removed = combined.shift()!;
        total -= removed.length + 1;
      }
    }
    return combined.join("\n").trim();
  }
}
