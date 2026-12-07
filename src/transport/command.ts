import { spawn, type ChildProcess } from "node:child_process";
import { randomBytes } from "node:crypto";
import { StringDecoder } from "node:string_decoder";
import { scrubSecretsAndPii } from "../security/scrubber.ts";
import type {
  PendingTransportHandle,
  StreamTransportAdapter,
  TransportErrorWithPendingHandle,
  TransportHandle,
} from "./types.ts";

const GENERIC_HTTPS_URL_RE = /https:\/\/[a-z0-9.-]+\.[a-z]{2,}(?::\d+)?(?:[/?][^\s"<>`\x00-\x1f\x7f#]*)?/i;
const URL_AUTHORITY_CREDENTIALS_RE = /([a-z][a-z0-9+.-]*:\/\/)[^\s"<>`\x00-\x1f\x7f/?#]*@/gi;
// Redact incomplete/unterminated URL authorities containing userinfo (e.g. "https://user:pass" paused before "@host")
// while leaving normal host:port and IPv6 literals intact.
const INCOMPLETE_URL_CREDENTIALS_RE =
  /([a-z][a-z0-9+.-]*:\/\/)(?!\[REDACTED:CREDENTIALS\])(?!\[[0-9a-f:.]+\](?::\d+)?(?:[/?#\s"<>'`)\]},;\x00-\x1f\x7f]|$))[^\s"<>`\x00-\x1f\x7f/?#@:]*:(?!\d+(?:[/?#\s"<>'`)\]},;\x00-\x1f\x7f]|$))[^\s"<>`\x00-\x1f\x7f/?#]*/gi;
const SECRET_KEY_CORE =
  "(?:[A-Za-z0-9_-]*[_-])?(?:password|passwd|pwd|secret|token|api[_-]?key|access[_-]?token|refresh[_-]?token|client[_-]?secret|private[_-]?key|auth[_-]?token)";
const SECRET_KEY_SUFFIX_RE =
  /(?:^|[_-])(?:password|passwd|pwd|secret|token|api[_-]?key|access[_-]?token|refresh[_-]?token|client[_-]?secret|private[_-]?key|auth[_-]?token)$/i;
const KEY_WORD_CHAR_RE = /[A-Za-z0-9_-]/;
const PEM_HEADER_CHAR_RE = /[A-Z0-9 -]/;
const MAX_KEY_TAIL_CHARS = 32;
const PEM_TAIL_CHARS = 16;
const SECRET_KEY_ONLY_LINE_RE = new RegExp(
  `(?<![A-Za-z0-9_-])(?:["']?${SECRET_KEY_CORE}["']?)[ \\t]*[:=][ \\t]*(?:#.*)?$`,
  "i",
);
const QUOTED_SECRET_OPEN_RE = new RegExp(
  `(?<![A-Za-z0-9_-])(?:["']?${SECRET_KEY_CORE}["']?)[ \\t]*[:=][ \\t]*(["'])`,
  "gi",
);
const JSON_KEY_AT_RE = /"[A-Za-z0-9_.$@-]+"\s*:/y;
const YAML_BLOCK_SCALAR_SECRET_RE = new RegExp(
  `^(([ \\t]*(?:-[ \\t]+)?)(?:["']?${SECRET_KEY_CORE}["']?)[ \\t]*:[ \\t]*)(?:(?:![^\\s]*|&[^\\s]+)[ \\t]+)*[|>](?:[+-][1-9]|[1-9][+-]|[+-]|[1-9])?[ \\t]*(?:#.*)?$`,
  "i",
);
const LEADING_INDENT_RE = /^([ \t]*)/;
const LEADING_KEY_PREFIX_RE = /^([ \t]*(?:-[ \t]+)?)/;
const BLANK_LINE_RE = /^[ \t]*$/;
const COMMENT_ONLY_LINE_RE = /^[ \t]*#/;
const YAML_BLOCK_SCALAR_INDICATOR_ONLY_RE =
  /^[|>](?:[+-][1-9]|[1-9][+-]|[+-]|[1-9])?[ \t]*(?:#.*)?$/;
const YAML_BLOCK_SCALAR_AFTER_COLON_RE =
  /^[ \t]*(?:(?:!<[^>\s]+>[ \t]*|(?:![^\s,\[\]{}<>]*|&[^\s,\[\]{}]+)[ \t]+){0,2})[|>](?:[+-][1-9]|[1-9][+-]|[+-]|[1-9])?[ \t]*(?:#.*)?$/;
const YAML_PROPERTY_ONLY_AFTER_COLON_RE =
  /^[ \t]*(?:(?:!<[^>\s]+>|![^\s,\[\]{}<>]*|&[^\s,\[\]{}]+)(?:[ \t]+(?:!<[^>\s]+>|![^\s,\[\]{}<>]*|&[^\s,\[\]{}]+))?)?[ \t]*(?:#.*)?$/;
const YAML_PROPERTY_ONLY_LINE_RE =
  /^[ \t]*(?:!<[^>\s]+>|![^\s,\[\]{}<>]*|&[^\s,\[\]{}]+)(?:[ \t]+(?:!<[^>\s]+>|![^\s,\[\]{}<>]*|&[^\s,\[\]{}]+))?[ \t]*(?:#.*)?$/;
const YAML_EXPLICIT_Q_PREFIX_RE = /^([ \t]*(?:(?:-[ \t]+)|(?::[ \t]+))*|\{[ \t]*)\?(?=$|[ \t])/;
const PRIVATE_KEY_BEGIN_RE = /-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----/;
const PRIVATE_KEY_END_RE = /-----END [A-Z0-9 ]*PRIVATE KEY-----/;
const SINGLE_QUOTE_PREFIX_BOUNDARY_RE = /[=:(\[{,]$/;
const MAX_PENDING_TOKEN_CHARS = 8_192;
const MAX_DIAGNOSTIC_LOG_CHARS = 4_000;
const MAX_PENDING_LOG_LINE_CHARS = 16_384;
const SAFE_STREAM_ID_RE = /^[A-Za-z0-9._][A-Za-z0-9._-]*$/;
const MAX_STREAM_ID_LENGTH = 128;
const WRAPPING_PAIRS: ReadonlyArray<readonly [string, string]> = [
  ["(", ")"],
  ["[", "]"],
  ["{", "}"],
];

function isHardDelimiterChar(ch: string): boolean {
  const code = ch.charCodeAt(0);
  if (code <= 0x20 || code === 0x7f) return true;
  if (ch === '"' || ch === "<" || ch === ">" || ch === "`") return true;
  return /\s/.test(ch);
}

function sanitizeDiagnosticLine(line: string): string {
  const withoutFullCreds = line.replace(URL_AUTHORITY_CREDENTIALS_RE, "$1[REDACTED:CREDENTIALS]@");
  const withoutIncompleteCreds = withoutFullCreds.replace(
    INCOMPLETE_URL_CREDENTIALS_RE,
    "$1[REDACTED:CREDENTIALS]",
  );
  return scrubSecretsAndPii(withoutIncompleteCreds, {
    redactPii: true,
    redactHighEntropy: true,
    redactLocalPaths: true,
  }).text;
}

function measureIndent(prefix: string): number {
  let cols = 0;
  for (let i = 0; i < prefix.length; i += 1) {
    cols += prefix[i] === "\t" ? 4 - (cols % 4) : 1;
  }
  return cols;
}

function isJsonKeyStartAt(line: string, index: number): boolean {
  JSON_KEY_AT_RE.lastIndex = index;
  return JSON_KEY_AT_RE.test(line);
}

function findUnescapedQuote(line: string, start: number, quote: '"' | "'"): number {
  let i = start;
  while (i < line.length) {
    const ch = line[i]!;
    if (ch === "\\") {
      i += 2;
      continue;
    }
    if (ch === quote) {
      return i;
    }
    i += 1;
  }
  return -1;
}

function findQuotedSecretOpenEndingAt(line: string, quoteIdx: number, quote: '"' | "'"): number {
  QUOTED_SECRET_OPEN_RE.lastIndex = 0;
  let match = QUOTED_SECRET_OPEN_RE.exec(line);
  while (match) {
    const openQuotePos = match.index + match[0].length - 1;
    if (openQuotePos === quoteIdx && match[1] === quote) {
      return match.index;
    }
    if (openQuotePos > quoteIdx) {
      break;
    }
    match = QUOTED_SECRET_OPEN_RE.exec(line);
  }
  return -1;
}

function detectUnterminatedQuotedSecret(line: string): '"' | "'" | null {
  QUOTED_SECRET_OPEN_RE.lastIndex = 0;
  let match = QUOTED_SECRET_OPEN_RE.exec(line);
  while (match) {
    const quote = match[1] as '"' | "'";
    const valueStart = match.index + match[0].length;
    const closeIdx = findUnescapedQuote(line, valueStart, quote);
    if (closeIdx === -1) {
      return quote;
    }
    if (quote === '"' && isJsonKeyStartAt(line, closeIdx)) {
      QUOTED_SECRET_OPEN_RE.lastIndex = closeIdx;
    } else {
      QUOTED_SECRET_OPEN_RE.lastIndex = closeIdx + 1;
    }
    match = QUOTED_SECRET_OPEN_RE.exec(line);
  }
  return null;
}

function isSecretKeyTail(tail: string, overflowed: boolean): boolean {
  if (!tail) return false;
  return SECRET_KEY_SUFFIX_RE.test(overflowed ? `x${tail}` : tail);
}

function isDiagnosticSecretKeyCharCode(code: number): boolean {
  return (
    (code >= 65 && code <= 90) ||
    (code >= 97 && code <= 122) ||
    (code >= 48 && code <= 57) ||
    code === 95 ||
    code === 45
  );
}

interface PendingFoldedKeyState {
  decoded: string;
  mode: "explicit" | "mapping";
  indent: number;
  isFlow: boolean;
}

function isDiagnosticSecretKeyName(decoded: string): boolean {
  if (!decoded) return false;
  return isSecretKeyTail(
    decoded.length > MAX_KEY_TAIL_CHARS ? decoded.slice(-MAX_KEY_TAIL_CHARS) : decoded,
    decoded.length > MAX_KEY_TAIL_CHARS,
  );
}

function scanDiagnosticDoubleQuotedKeyFragment(
  line: string,
  start: number,
  initialDecoded: string,
):
  | { status: "closed"; decoded: string; afterQuotePos: number }
  | { status: "folded"; decoded: string }
  | null {
  let i = start;
  let decoded = initialDecoded;
  while (i < line.length) {
    const c = line.charCodeAt(i);
    if (c === 34) {
      return { status: "closed", decoded, afterQuotePos: i + 1 };
    }
    if (c === 92) {
      if (i + 1 === line.length) {
        return { status: "folded", decoded };
      }
      const nextCode = line.charCodeAt(i + 1);
      if (nextCode === 120 && i + 3 < line.length) {
        const hex = line.slice(i + 2, i + 4);
        if (!/^[0-9a-fA-F]{2}$/.test(hex)) return null;
        const cp = Number.parseInt(hex, 16);
        if (!isDiagnosticSecretKeyCharCode(cp) || decoded.length >= 256) return null;
        decoded += String.fromCodePoint(cp);
        i += 4;
        continue;
      }
      if (nextCode === 117 && i + 5 < line.length) {
        const hex = line.slice(i + 2, i + 6);
        if (!/^[0-9a-fA-F]{4}$/.test(hex)) return null;
        const cp = Number.parseInt(hex, 16);
        if ((cp >= 0xd800 && cp <= 0xdfff) || !isDiagnosticSecretKeyCharCode(cp) || decoded.length >= 256) {
          return null;
        }
        decoded += String.fromCodePoint(cp);
        i += 6;
        continue;
      }
      if (nextCode === 85 && i + 9 < line.length) {
        const hex = line.slice(i + 2, i + 10);
        if (!/^[0-9a-fA-F]{8}$/.test(hex)) return null;
        const cp = Number.parseInt(hex, 16);
        if (
          cp > 0x10ffff ||
          (cp >= 0xd800 && cp <= 0xdfff) ||
          !isDiagnosticSecretKeyCharCode(cp) ||
          decoded.length >= 256
        ) {
          return null;
        }
        decoded += String.fromCodePoint(cp);
        i += 10;
        continue;
      }
      return null;
    }
    if (!isDiagnosticSecretKeyCharCode(c) || decoded.length >= 256) {
      return null;
    }
    decoded += line[i]!;
    i += 1;
  }
  return null;
}

function decodeDiagnosticDoubleQuotedSecretKey(
  line: string,
  openQuotePos: number,
): { decoded: string; afterQuotePos: number } | null {
  if (openQuotePos >= line.length || line.charCodeAt(openQuotePos) !== 34) {
    return null;
  }
  const res = scanDiagnosticDoubleQuotedKeyFragment(line, openQuotePos + 1, "");
  if (!res || res.status !== "closed" || !isDiagnosticSecretKeyName(res.decoded)) {
    return null;
  }
  return { decoded: res.decoded, afterQuotePos: res.afterQuotePos };
}

function skipDiagnosticYamlProperties(line: string, start: number): number {
  let pos = start;
  for (let p = 0; p < 2 && pos < line.length; p += 1) {
    if (line.startsWith("!<", pos)) {
      const closeIdx = line.indexOf(">", pos + 2);
      if (closeIdx === -1 || /[\s]/.test(line.slice(pos + 2, closeIdx))) {
        break;
      }
      pos = closeIdx + 1;
    } else if (line[pos] === "!" || line[pos] === "&") {
      let end = pos + 1;
      while (end < line.length && !/[\s,\[\]{}]/.test(line[end]!)) {
        end += 1;
      }
      if (line[pos] === "&" && end === pos + 1) {
        break;
      }
      pos = end;
    } else {
      break;
    }
    while (pos < line.length && (line[pos] === " " || line[pos] === "\t")) {
      pos += 1;
    }
  }
  return pos;
}

function parseDiagnosticYamlSecretKeyAt(line: string, start: number): number {
  const pos = skipDiagnosticYamlProperties(line, start);
  if (pos >= line.length) return -1;
  const ch = line[pos]!;
  if (ch === '"') {
    const decoded = decodeDiagnosticDoubleQuotedSecretKey(line, pos);
    return decoded ? decoded.afterQuotePos : -1;
  }
  if (ch === "'") {
    const closeIdx = line.indexOf("'", pos + 1);
    if (closeIdx === -1) return -1;
    const raw = line.slice(pos + 1, closeIdx);
    if (!/^[A-Za-z0-9_-]{1,256}$/.test(raw)) return -1;
    const isSecret = isSecretKeyTail(
      raw.length > MAX_KEY_TAIL_CHARS ? raw.slice(-MAX_KEY_TAIL_CHARS) : raw,
      raw.length > MAX_KEY_TAIL_CHARS,
    );
    return isSecret ? closeIdx + 1 : -1;
  }
  let end = pos;
  while (end < line.length && isDiagnosticSecretKeyCharCode(line.charCodeAt(end))) {
    end += 1;
  }
  if (end === pos) return -1;
  const raw = line.slice(pos, end);
  const isSecret = isSecretKeyTail(
    raw.length > MAX_KEY_TAIL_CHARS ? raw.slice(-MAX_KEY_TAIL_CHARS) : raw,
    raw.length > MAX_KEY_TAIL_CHARS,
  );
  return isSecret ? end : -1;
}

type ExplicitYamlKeyDetection =
  | { kind: "secret_key" | "question_only"; indent: number; isFlow: boolean }
  | { kind: "folded_key"; indent: number; isFlow: boolean; decoded: string };

function classifyExplicitYamlKeyTail(
  line: string,
  afterQPos: number,
  qIndent: number,
  isFlow: boolean,
): ExplicitYamlKeyDetection | null {
  let pos = afterQPos;
  while (pos < line.length && (line[pos] === " " || line[pos] === "\t")) {
    pos += 1;
  }
  if (pos >= line.length || line[pos] === "#") {
    return { kind: "question_only", indent: qIndent, isFlow };
  }
  const afterProps = skipDiagnosticYamlProperties(line, pos);
  if (afterProps >= line.length || line[afterProps] === "#") {
    return { kind: "question_only", indent: qIndent, isFlow };
  }
  if (!isFlow && YAML_BLOCK_SCALAR_INDICATOR_ONLY_RE.test(line.slice(afterProps))) {
    return { kind: "question_only", indent: qIndent, isFlow };
  }
  if (line[afterProps] === '"') {
    const frag = scanDiagnosticDoubleQuotedKeyFragment(line, afterProps + 1, "");
    if (frag?.status === "folded") {
      return { kind: "folded_key", indent: qIndent, isFlow, decoded: frag.decoded };
    }
  }
  const afterKey = parseDiagnosticYamlSecretKeyAt(line, pos);
  if (afterKey === -1) {
    return null;
  }
  const rest = line.slice(afterKey);
  if (/^[ \t]*(?:#.*)?$/.test(rest)) {
    return { kind: "secret_key", indent: qIndent, isFlow };
  }
  return null;
}

function advanceDiagnosticYamlFlowDepth(line: string, initialDepth: number): number {
  let depth = initialDepth;
  let quote: 0 | 34 | 39 = 0;
  for (let i = 0; i < line.length; i += 1) {
    const code = line.charCodeAt(i);
    if (quote === 34) {
      if (code === 92) {
        i += 1;
        continue;
      }
      if (code === 34) {
        quote = 0;
      }
      continue;
    }
    if (quote === 39) {
      if (code === 39) {
        if (line.charCodeAt(i + 1) === 39) {
          i += 1;
          continue;
        }
        quote = 0;
      }
      continue;
    }
    if (code === 35 && (i === 0 || line[i - 1] === " " || line[i - 1] === "\t")) {
      break;
    }
    if (code === 34 || code === 39) {
      quote = code;
      continue;
    }
    if (code === 123) {
      depth += 1;
    } else if (code === 125 && depth > 0) {
      depth -= 1;
    }
  }
  return depth;
}

function detectExplicitYamlKeyLine(
  line: string,
  initialFlowDepth = 0,
): ExplicitYamlKeyDetection | null {
  const prefixMatch = YAML_EXPLICIT_Q_PREFIX_RE.exec(line);
  if (prefixMatch) {
    const prefix = prefixMatch[1]!;
    const isFlow = prefix.startsWith("{") || initialFlowDepth > 0;
    const qIndent = isFlow ? 0 : measureIndent(prefix);
    const hit = classifyExplicitYamlKeyTail(line, prefixMatch[0].length, qIndent, isFlow);
    if (hit) {
      return hit;
    }
  }

  // Also detect an explicit `?` key after another entry inside a YAML flow mapping,
  // e.g. `{safe: yes, ? password` or `, ? "pass\`.
  if (initialFlowDepth === 0 && !line.includes("{")) {
    return null;
  }
  let depth = initialFlowDepth;
  let atEntryStart = initialFlowDepth > 0;
  let quote: 0 | 34 | 39 = 0;
  for (let i = 0; i < line.length; i += 1) {
    const code = line.charCodeAt(i);
    if (quote === 34) {
      if (code === 92) {
        i += 1;
        continue;
      }
      if (code === 34) {
        quote = 0;
      }
      continue;
    }
    if (quote === 39) {
      if (code === 39) {
        if (line.charCodeAt(i + 1) === 39) {
          i += 1;
          continue;
        }
        quote = 0;
      }
      continue;
    }
    if (code === 35 && (i === 0 || line[i - 1] === " " || line[i - 1] === "\t")) {
      break;
    }
    if (code === 34 || code === 39) {
      quote = code;
      atEntryStart = false;
      continue;
    }
    if (code === 123) {
      depth += 1;
      atEntryStart = true;
      continue;
    }
    if (code === 125) {
      if (depth > 0) depth -= 1;
      atEntryStart = false;
      continue;
    }
    if (code === 44 && depth > 0) {
      atEntryStart = true;
      continue;
    }
    if (code === 32 || code === 9) {
      continue;
    }
    if (
      code === 63 &&
      depth > 0 &&
      atEntryStart &&
      (i + 1 >= line.length || line[i + 1] === " " || line[i + 1] === "\t")
    ) {
      const hit = classifyExplicitYamlKeyTail(line, i + 1, 0, true);
      if (hit) {
        return hit;
      }
      atEntryStart = false;
      continue;
    }
    atEntryStart = false;
  }
  return null;
}

type DiagnosticYamlSecretMappingLine =
  | { kind: "block_scalar"; indent: number; prefixEnd: number }
  | { kind: "key_only"; indent: number }
  | { kind: "folded_key"; indent: number; decoded: string }
  | { kind: "unterminated_quote"; quote: '"' | "'" };

function detectDiagnosticYamlSecretMappingLine(
  line: string,
): DiagnosticYamlSecretMappingLine | null {
  const leadingMatch = LEADING_KEY_PREFIX_RE.exec(line);
  const start = leadingMatch ? leadingMatch[0].length : 0;
  const keyIndent = measureIndent(leadingMatch?.[0] ?? "");
  const afterProps = skipDiagnosticYamlProperties(line, start);
  if (afterProps < line.length && line[afterProps] === '"') {
    const frag = scanDiagnosticDoubleQuotedKeyFragment(line, afterProps + 1, "");
    if (frag?.status === "folded") {
      return { kind: "folded_key", indent: keyIndent, decoded: frag.decoded };
    }
  }
  const afterKey = parseDiagnosticYamlSecretKeyAt(line, start);
  if (afterKey === -1) {
    return null;
  }
  const sepMatch = /^([ \t]*[:=])(.*)$/.exec(line.slice(afterKey));
  if (!sepMatch) {
    return null;
  }
  const sep = sepMatch[1]!.trim();
  const afterSep = sepMatch[2]!;
  const prefixEnd = afterKey + sepMatch[1]!.length;
  if (sep === ":" && YAML_BLOCK_SCALAR_AFTER_COLON_RE.test(afterSep)) {
    return { kind: "block_scalar", indent: keyIndent, prefixEnd };
  }
  if (YAML_PROPERTY_ONLY_AFTER_COLON_RE.test(afterSep)) {
    return { kind: "key_only", indent: keyIndent };
  }
  let valPos = 0;
  while (valPos < afterSep.length && (afterSep[valPos] === " " || afterSep[valPos] === "\t")) {
    valPos += 1;
  }
  valPos = skipDiagnosticYamlProperties(afterSep, valPos);
  if (valPos < afterSep.length && (afterSep[valPos] === '"' || afterSep[valPos] === "'")) {
    const quote = afterSep[valPos] as '"' | "'";
    if (findUnescapedQuote(afterSep, valPos + 1, quote) === -1) {
      return { kind: "unterminated_quote", quote };
    }
  }
  return null;
}

interface DiagnosticMultilineState {
  inPrivateKeyBlock: boolean;
  openQuotedSecretQuote: '"' | "'" | null;
  yamlSecretBlockIndent: number | null;
  pendingSecretKeyIndent: number | null;
  pendingSecretKeyIsFlow: boolean;
  pendingExplicitKeyIndent: number | null;
  pendingExplicitKeyIsFlow: boolean;
  pendingExplicitQuestionIndent: number | null;
  pendingExplicitQuestionIsFlow: boolean;
  pendingFoldedKey: PendingFoldedKeyState | null;
  pendingSecretSeqIndent: number | null;
  yamlFlowDepth: number;
}

/**
 * O(1)-memory streaming state tracker for oversized diagnostic lines (>16 KiB).
 * Continues tracking PEM private keys, multiline quoted secrets, YAML block scalars,
 * and secret-key-only lines across the discarded suffix so no multiline secret opened
 * past the buffer cap can leak on subsequent lines.
 */
function createOverflowLineTracker(initial: DiagnosticMultilineState) {
  let pemTail = "";
  let pemHeaderKind: "begin" | "end" | null = null;
  let openedPemOnThisLine = false;

  let overflowOpenQuote: '"' | "'" | null = null;
  let overflowEscaped = false;
  let kvStage: "idle" | "in_key" | "after_key_ws" | "after_sep" = "idle";
  let keyTail = "";
  let keyOverflowed = false;
  let tailKeyOnly: "none" | "after_sep" | "comment" = "none";

  let inLeadingWs = true;
  let leadingIndent = 0;
  let dashIndent = 0;
  let sawDashSpace = false;
  let keyIndent = 0;
  let lineStartStage:
    | "leading_ws"
    | "after_dash"
    | "after_explicit_q"
    | "in_explicit_key"
    | "after_explicit_key_ws"
    | "explicit_key_comment"
    | "in_key"
    | "after_key_ws"
    | "after_sep"
    | "yaml_tag_or_anchor"
    | "yaml_block_header"
    | "yaml_block_trailing_ws"
    | "yaml_block_comment"
    | "failed" = "leading_ws";
  let lineKeyTail = "";
  let lineKeyOverflowed = false;
  let yamlSawSign = false;
  let yamlSawDigit = false;
  let sawListDash = false;
  let isCommentLine = false;
  let explicitQIndent = 0;
  let sawExplicitSpace = false;

  const advanceIndent = (cols: number, ch: string): number =>
    ch === "\t" ? cols + (4 - (cols % 4)) : cols + 1;

  const feedPemChar = (ch: string) => {
    if (initial.inPrivateKeyBlock) {
      return;
    }
    pemTail = pemTail.length >= PEM_TAIL_CHARS ? pemTail.slice(1) + ch : pemTail + ch;
    if (pemHeaderKind !== null) {
      if (pemTail.endsWith("PRIVATE KEY-----")) {
        openedPemOnThisLine = pemHeaderKind === "begin";
        pemHeaderKind = null;
      } else if (!PEM_HEADER_CHAR_RE.test(ch)) {
        pemHeaderKind = null;
      }
    }
    if (pemTail.endsWith("-----BEGIN ")) {
      pemHeaderKind = "begin";
    } else if (pemTail.endsWith("-----END ")) {
      pemHeaderKind = "end";
    }
  };

  const feedLineStartChar = (ch: string) => {
    if (
      lineStartStage === "failed" ||
      lineStartStage === "yaml_block_comment" ||
      lineStartStage === "explicit_key_comment"
    ) {
      return;
    }
    if (lineStartStage === "leading_ws") {
      if (ch === " " || ch === "\t") {
        leadingIndent = advanceIndent(leadingIndent, ch);
        return;
      }
      inLeadingWs = false;
      keyIndent = leadingIndent;
      if (ch === "#") {
        isCommentLine = true;
        lineStartStage = "failed";
        return;
      }
      if (ch === "?") {
        explicitQIndent = leadingIndent;
        sawExplicitSpace = false;
        lineStartStage = "after_explicit_q";
        return;
      }
      if (ch === "-") {
        dashIndent = leadingIndent + 1;
        sawDashSpace = false;
        lineStartStage = "after_dash";
        return;
      }
      if (ch === '"' || ch === "'") {
        lineKeyTail = "";
        lineKeyOverflowed = false;
        lineStartStage = "in_key";
        return;
      }
      if (KEY_WORD_CHAR_RE.test(ch)) {
        lineKeyTail = ch;
        lineKeyOverflowed = false;
        lineStartStage = "in_key";
        return;
      }
      lineStartStage = "failed";
      return;
    }
    if (lineStartStage === "after_explicit_q") {
      if (ch === " " || ch === "\t") {
        sawExplicitSpace = true;
        return;
      }
      if (!sawExplicitSpace) {
        lineStartStage = "failed";
        return;
      }
      if (ch === '"' || ch === "'") {
        lineKeyTail = "";
        lineKeyOverflowed = false;
        lineStartStage = "in_explicit_key";
        return;
      }
      if (KEY_WORD_CHAR_RE.test(ch)) {
        lineKeyTail = ch;
        lineKeyOverflowed = false;
        lineStartStage = "in_explicit_key";
        return;
      }
      lineStartStage = "failed";
      return;
    }
    if (lineStartStage === "in_explicit_key") {
      if (KEY_WORD_CHAR_RE.test(ch)) {
        if (lineKeyTail.length >= MAX_KEY_TAIL_CHARS) {
          lineKeyTail = lineKeyTail.slice(1) + ch;
          lineKeyOverflowed = true;
        } else {
          lineKeyTail += ch;
        }
        return;
      }
      if (!isSecretKeyTail(lineKeyTail, lineKeyOverflowed)) {
        lineStartStage = "failed";
        return;
      }
      if (ch === '"' || ch === "'" || ch === " " || ch === "\t") {
        lineStartStage = "after_explicit_key_ws";
        return;
      }
      lineStartStage = "failed";
      return;
    }
    if (lineStartStage === "after_explicit_key_ws") {
      if (ch === " " || ch === "\t") {
        return;
      }
      if (ch === "#") {
        lineStartStage = "explicit_key_comment";
        return;
      }
      lineStartStage = "failed";
      return;
    }
    if (lineStartStage === "after_dash") {
      if (ch === " " || ch === "\t") {
        dashIndent = advanceIndent(dashIndent, ch);
        sawDashSpace = true;
        sawListDash = true;
        return;
      }
      if (!sawDashSpace) {
        lineStartStage = "failed";
        return;
      }
      sawListDash = true;
      keyIndent = dashIndent;
      if (ch === "?") {
        explicitQIndent = dashIndent;
        sawExplicitSpace = false;
        lineStartStage = "after_explicit_q";
        return;
      }
      if (ch === '"' || ch === "'") {
        lineKeyTail = "";
        lineKeyOverflowed = false;
        lineStartStage = "in_key";
        return;
      }
      if (KEY_WORD_CHAR_RE.test(ch)) {
        lineKeyTail = ch;
        lineKeyOverflowed = false;
        lineStartStage = "in_key";
        return;
      }
      lineStartStage = "failed";
      return;
    }
    if (lineStartStage === "in_key") {
      if (KEY_WORD_CHAR_RE.test(ch)) {
        if (lineKeyTail.length >= MAX_KEY_TAIL_CHARS) {
          lineKeyTail = lineKeyTail.slice(1) + ch;
          lineKeyOverflowed = true;
        } else {
          lineKeyTail += ch;
        }
        return;
      }
      if (!isSecretKeyTail(lineKeyTail, lineKeyOverflowed)) {
        lineStartStage = "failed";
        return;
      }
      if (ch === '"' || ch === "'" || ch === " " || ch === "\t") {
        lineStartStage = "after_key_ws";
        return;
      }
      if (ch === ":") {
        lineStartStage = "after_sep";
        return;
      }
      lineStartStage = "failed";
      return;
    }
    if (lineStartStage === "after_key_ws") {
      if (ch === " " || ch === "\t") {
        return;
      }
      if (ch === ":") {
        lineStartStage = "after_sep";
        return;
      }
      lineStartStage = "failed";
      return;
    }
    if (lineStartStage === "after_sep") {
      if (ch === " " || ch === "\t") {
        return;
      }
      if (ch === "!" || ch === "&") {
        lineStartStage = "yaml_tag_or_anchor";
        return;
      }
      if (ch === "|" || ch === ">") {
        yamlSawSign = false;
        yamlSawDigit = false;
        lineStartStage = "yaml_block_header";
        return;
      }
      lineStartStage = "failed";
      return;
    }
    if (lineStartStage === "yaml_tag_or_anchor") {
      if (ch === " " || ch === "\t") {
        lineStartStage = "after_sep";
      }
      return;
    }
    if (lineStartStage === "yaml_block_header") {
      if ((ch === "+" || ch === "-") && !yamlSawSign) {
        yamlSawSign = true;
        return;
      }
      if (ch >= "1" && ch <= "9" && !yamlSawDigit) {
        yamlSawDigit = true;
        return;
      }
      if (ch === " " || ch === "\t") {
        lineStartStage = "yaml_block_trailing_ws";
        return;
      }
      if (ch === "#") {
        lineStartStage = "yaml_block_comment";
        return;
      }
      lineStartStage = "failed";
      return;
    }
    if (lineStartStage === "yaml_block_trailing_ws") {
      if (ch === " " || ch === "\t") {
        return;
      }
      if (ch === "#") {
        lineStartStage = "yaml_block_comment";
        return;
      }
      lineStartStage = "failed";
    }
  };

  const feedQuotedSecretChar = (ch: string, wasLeadingWs: boolean) => {
    if (initial.openQuotedSecretQuote !== null) {
      return;
    }
    // Indented quoted value on the line following a secret-key-only line (e.g. `password:\n  "secret...`).
    if (
      wasLeadingWs &&
      ch !== " " &&
      ch !== "\t" &&
      initial.pendingSecretKeyIndent !== null &&
      leadingIndent > initial.pendingSecretKeyIndent &&
      (ch === '"' || ch === "'")
    ) {
      overflowOpenQuote = ch;
      overflowEscaped = false;
      kvStage = "idle";
      tailKeyOnly = "none";
      return;
    }

    if (overflowOpenQuote !== null) {
      if (overflowEscaped) {
        overflowEscaped = false;
        return;
      }
      if (ch === "\\") {
        overflowEscaped = true;
        return;
      }
      if (ch === overflowOpenQuote) {
        overflowOpenQuote = null;
        kvStage = "idle";
        tailKeyOnly = "none";
      }
      return;
    }

    if (tailKeyOnly === "after_sep") {
      if (ch === "#") {
        tailKeyOnly = "comment";
      } else if (ch !== " " && ch !== "\t") {
        tailKeyOnly = "none";
      }
    }

    if (KEY_WORD_CHAR_RE.test(ch)) {
      if (kvStage === "in_key") {
        if (keyTail.length >= MAX_KEY_TAIL_CHARS) {
          keyTail = keyTail.slice(1) + ch;
          keyOverflowed = true;
        } else {
          keyTail += ch;
        }
      } else {
        kvStage = "in_key";
        keyTail = ch;
        keyOverflowed = false;
      }
      return;
    }

    if (ch === '"' || ch === "'") {
      if (kvStage === "after_sep") {
        overflowOpenQuote = ch;
        overflowEscaped = false;
        kvStage = "idle";
        tailKeyOnly = "none";
        return;
      }
      if (kvStage === "in_key" && isSecretKeyTail(keyTail, keyOverflowed)) {
        kvStage = "after_key_ws";
        return;
      }
      kvStage = "idle";
      return;
    }

    if (ch === ":" || ch === "=") {
      if (
        (kvStage === "in_key" && isSecretKeyTail(keyTail, keyOverflowed)) ||
        kvStage === "after_key_ws"
      ) {
        kvStage = "after_sep";
        tailKeyOnly = "after_sep";
        return;
      }
      kvStage = "idle";
      return;
    }

    if (ch === " " || ch === "\t") {
      if (kvStage === "in_key") {
        kvStage = isSecretKeyTail(keyTail, keyOverflowed) ? "after_key_ws" : "idle";
      }
      return;
    }

    kvStage = "idle";
  };

  const feedChar = (ch: string) => {
    const wasLeadingWs = inLeadingWs;
    feedPemChar(ch);
    feedLineStartChar(ch);
    feedQuotedSecretChar(ch, wasLeadingWs);
  };

  return {
    feed(str: string) {
      for (let i = 0; i < str.length; i += 1) {
        feedChar(str[i]!);
      }
    },
    feedChar,
    finish(): DiagnosticMultilineState {
      const next: DiagnosticMultilineState = { ...initial };

      if (!next.inPrivateKeyBlock && openedPemOnThisLine) {
        next.inPrivateKeyBlock = true;
      }
      if (next.openQuotedSecretQuote === null && overflowOpenQuote !== null) {
        next.openQuotedSecretQuote = overflowOpenQuote;
      }

      if (next.yamlSecretBlockIndent !== null && !inLeadingWs && leadingIndent <= next.yamlSecretBlockIndent) {
        next.yamlSecretBlockIndent = null;
      }

      if (
        !initial.inPrivateKeyBlock &&
        initial.openQuotedSecretQuote === null &&
        next.yamlSecretBlockIndent === null
      ) {
        if (next.pendingSecretSeqIndent !== null) {
          if (inLeadingWs || isCommentLine) {
            return next;
          }
          if (
            leadingIndent > next.pendingSecretSeqIndent ||
            (leadingIndent === next.pendingSecretSeqIndent && sawListDash)
          ) {
            return next;
          }
          next.pendingSecretSeqIndent = null;
        }

        if (
          next.pendingSecretKeyIndent !== null &&
          !next.pendingSecretKeyIsFlow &&
          !inLeadingWs &&
          !isCommentLine &&
          leadingIndent >= next.pendingSecretKeyIndent &&
          sawListDash
        ) {
          next.pendingSecretSeqIndent = leadingIndent;
          next.pendingSecretKeyIndent = null;
          next.pendingSecretKeyIsFlow = false;
          return next;
        }

        const isYamlBlock =
          lineStartStage === "yaml_block_header" ||
          lineStartStage === "yaml_block_trailing_ws" ||
          lineStartStage === "yaml_block_comment";
        const isExplicitSecretKey =
          (lineStartStage === "in_explicit_key" &&
            isSecretKeyTail(lineKeyTail, lineKeyOverflowed)) ||
          lineStartStage === "after_explicit_key_ws" ||
          lineStartStage === "explicit_key_comment";
        const isSecretKeyOnly = tailKeyOnly === "after_sep" || tailKeyOnly === "comment";

        if (next.inPrivateKeyBlock || next.openQuotedSecretQuote !== null) {
          next.pendingSecretKeyIndent = null;
          next.pendingSecretKeyIsFlow = false;
          next.pendingExplicitKeyIndent = null;
          next.pendingExplicitKeyIsFlow = false;
          next.pendingExplicitQuestionIndent = null;
          next.pendingExplicitQuestionIsFlow = false;
          next.pendingFoldedKey = null;
          next.pendingSecretSeqIndent = null;
        } else if (isYamlBlock) {
          next.yamlSecretBlockIndent = keyIndent;
          next.pendingSecretKeyIndent = null;
          next.pendingSecretKeyIsFlow = false;
          next.pendingExplicitKeyIndent = null;
          next.pendingExplicitKeyIsFlow = false;
          next.pendingExplicitQuestionIndent = null;
          next.pendingExplicitQuestionIsFlow = false;
          next.pendingFoldedKey = null;
          next.pendingSecretSeqIndent = null;
        } else if (isExplicitSecretKey) {
          next.pendingExplicitKeyIndent = explicitQIndent;
          next.pendingExplicitKeyIsFlow = false;
          next.pendingExplicitQuestionIndent = null;
          next.pendingExplicitQuestionIsFlow = false;
          next.pendingSecretKeyIndent = null;
          next.pendingSecretKeyIsFlow = false;
          next.pendingFoldedKey = null;
          next.pendingSecretSeqIndent = null;
        } else if (isSecretKeyOnly) {
          next.pendingSecretKeyIndent = sawListDash ? keyIndent : leadingIndent;
          next.pendingSecretKeyIsFlow = false;
          next.pendingExplicitKeyIndent = null;
          next.pendingExplicitKeyIsFlow = false;
          next.pendingExplicitQuestionIndent = null;
          next.pendingExplicitQuestionIsFlow = false;
          next.pendingFoldedKey = null;
          next.pendingSecretSeqIndent = null;
        } else {
          if (next.pendingSecretKeyIndent !== null) {
            if (!inLeadingWs && !isCommentLine && leadingIndent <= next.pendingSecretKeyIndent) {
              next.pendingSecretKeyIndent = null;
              next.pendingSecretKeyIsFlow = false;
            }
          }
          if (next.pendingExplicitKeyIndent !== null && !inLeadingWs && !isCommentLine) {
            next.pendingExplicitKeyIndent = null;
            next.pendingExplicitKeyIsFlow = false;
          }
          if (next.pendingExplicitQuestionIndent !== null && !inLeadingWs && !isCommentLine) {
            next.pendingExplicitQuestionIndent = null;
            next.pendingExplicitQuestionIsFlow = false;
          }
          if (next.pendingFoldedKey !== null && !inLeadingWs && !isCommentLine) {
            next.pendingFoldedKey = null;
          }
        }
      }

      return next;
    },
  };
}

export function createDiagnosticLogBuffer() {
  const sanitizedLines: string[] = [];
  let sanitizedChars = 0;
  let pendingLine = "";
  let overflowTracker: ReturnType<typeof createOverflowLineTracker> | null = null;
  let pendingCr = false;
  let inPrivateKeyBlock = false;
  let openQuotedSecretQuote: '"' | "'" | null = null;
  let yamlSecretBlockIndent: number | null = null;
  let pendingSecretKeyIndent: number | null = null;
  let pendingSecretKeyIsFlow = false;
  let pendingExplicitKeyIndent: number | null = null;
  let pendingExplicitKeyIsFlow = false;
  let pendingExplicitQuestionIndent: number | null = null;
  let pendingExplicitQuestionIsFlow = false;
  let pendingFoldedKey: PendingFoldedKeyState | null = null;
  let pendingSecretSeqIndent: number | null = null;
  let yamlFlowDepth = 0;

  const clearPendingYamlKeyStates = (preserveSecretSeq = false) => {
    pendingSecretKeyIndent = null;
    pendingSecretKeyIsFlow = false;
    pendingExplicitKeyIndent = null;
    pendingExplicitKeyIsFlow = false;
    pendingExplicitQuestionIndent = null;
    pendingExplicitQuestionIsFlow = false;
    pendingFoldedKey = null;
    if (!preserveSecretSeq) {
      pendingSecretSeqIndent = null;
    }
  };

  const pushSanitizedLine = (cleanLine: string) => {
    let entry = cleanLine;
    if (entry.length > MAX_DIAGNOSTIC_LOG_CHARS) {
      // Entry is already fully redacted; drop leading excess to stay within budget.
      entry = entry.slice(-MAX_DIAGNOSTIC_LOG_CHARS);
      sanitizedLines.length = 0;
      sanitizedChars = 0;
    }
    sanitizedLines.push(entry);
    sanitizedChars += entry.length + (sanitizedLines.length > 1 ? 1 : 0);
    while (sanitizedChars > MAX_DIAGNOSTIC_LOG_CHARS && sanitizedLines.length > 1) {
      const removed = sanitizedLines.shift()!;
      sanitizedChars -= removed.length + 1;
    }
  };

  const scrubExplicitColonValue = (
    leadingPrefix: string,
    afterColon: string,
    lineIndent: number,
    isFlow: boolean,
  ): string => {
    if (!isFlow && YAML_BLOCK_SCALAR_AFTER_COLON_RE.test(afterColon)) {
      yamlSecretBlockIndent = lineIndent;
      return `${leadingPrefix}${sanitizeDiagnosticLine(afterColon)}`;
    }
    if (YAML_PROPERTY_ONLY_AFTER_COLON_RE.test(afterColon)) {
      pendingSecretKeyIndent = lineIndent;
      pendingSecretKeyIsFlow = isFlow;
      return `${leadingPrefix}${afterColon ? sanitizeDiagnosticLine(afterColon) : ""}`;
    }
    const synthetic = isFlow ? `{password:${afterColon}` : `password:${afterColon}`;
    const unterminatedQuote = detectUnterminatedQuotedSecret(synthetic);
    if (unterminatedQuote !== null) {
      openQuotedSecretQuote = unterminatedQuote;
    } else if (!isFlow) {
      pendingSecretKeyIndent = lineIndent;
      pendingSecretKeyIsFlow = false;
    }
    const scrubbed = sanitizeDiagnosticLine(synthetic);
    const syntheticPrefix = isFlow ? "{password:" : "password:";
    if (scrubbed.startsWith(syntheticPrefix)) {
      return `${leadingPrefix}${scrubbed.slice(syntheticPrefix.length)}`;
    }
    return `${leadingPrefix} [REDACTED:SECRET]`;
  };

  const processLine = (rawLine: string): string | null => {
    let line = rawLine;
    const prevFlowDepth = yamlFlowDepth;

    if (inPrivateKeyBlock) {
      const endMatch = PRIVATE_KEY_END_RE.exec(line);
      if (!endMatch) {
        return null;
      }
      inPrivateKeyBlock = false;
      clearPendingYamlKeyStates(true);
      line = line.slice(endMatch.index + endMatch[0].length);
      if (!line) {
        return null;
      }
    }

    if (openQuotedSecretQuote !== null) {
      const closeIdx = findUnescapedQuote(line, 0, openQuotedSecretQuote);
      if (closeIdx === -1) {
        return null;
      }
      const activeQuote = openQuotedSecretQuote;
      openQuotedSecretQuote = null;
      clearPendingYamlKeyStates(true);
      if (activeQuote === '"' && isJsonKeyStartAt(line, closeIdx)) {
        line = line.slice(closeIdx);
      } else {
        const kvStart = findQuotedSecretOpenEndingAt(line, closeIdx, activeQuote);
        line = kvStart !== -1 ? line.slice(kvStart) : line.slice(closeIdx + 1);
      }
      if (!line) {
        return null;
      }
    }

    if (yamlSecretBlockIndent !== null) {
      if (BLANK_LINE_RE.test(line)) {
        return null;
      }
      const lineIndent = measureIndent(LEADING_INDENT_RE.exec(line)?.[1] ?? "");
      if (lineIndent > yamlSecretBlockIndent) {
        return null;
      }
      yamlSecretBlockIndent = null;
    }

    if (pendingFoldedKey !== null) {
      const saved = pendingFoldedKey;
      const leadingWs = LEADING_INDENT_RE.exec(line)?.[1] ?? "";
      const frag = scanDiagnosticDoubleQuotedKeyFragment(line, leadingWs.length, saved.decoded);
      if (frag?.status === "folded") {
        pendingFoldedKey = { ...saved, decoded: frag.decoded };
        return sanitizeDiagnosticLine(line);
      }
      pendingFoldedKey = null;
      if (frag?.status === "closed") {
        yamlFlowDepth = advanceDiagnosticYamlFlowDepth(line.slice(frag.afterQuotePos), prevFlowDepth);
        if (isDiagnosticSecretKeyName(frag.decoded)) {
          const rest = line.slice(frag.afterQuotePos);
          if (saved.mode === "explicit") {
            if (/^[ \t]*(?:#.*)?$/.test(rest)) {
              pendingExplicitKeyIndent = saved.indent;
              pendingExplicitKeyIsFlow = saved.isFlow;
              return sanitizeDiagnosticLine(line);
            }
            const inlineColon = /^([ \t]*:)(.*)$/.exec(rest);
            if (inlineColon) {
              return scrubExplicitColonValue(
                sanitizeDiagnosticLine(line.slice(0, frag.afterQuotePos)) + inlineColon[1]!,
                inlineColon[2]!,
                saved.indent,
                saved.isFlow,
              );
            }
          } else {
            const sepMatch = /^([ \t]*[:=])(.*)$/.exec(rest);
            if (sepMatch) {
              const sep = sepMatch[1]!.trim();
              const afterSep = sepMatch[2]!;
              const prefixText = sanitizeDiagnosticLine(line.slice(0, frag.afterQuotePos)) + sepMatch[1]!;
              if (sep === ":" && YAML_BLOCK_SCALAR_AFTER_COLON_RE.test(afterSep)) {
                yamlSecretBlockIndent = saved.indent;
                return `${prefixText} [REDACTED:SECRET]`;
              }
              return scrubExplicitColonValue(prefixText, afterSep, saved.indent, saved.isFlow);
            }
          }
        }
        return sanitizeDiagnosticLine(line);
      }
    }

    // Handle an enclosing secret sequence (or the first `- ` sequence item under a pending
    // block secret key) BEFORE nested block-scalar / PEM checks so a deeper nested block
    // scalar (e.g. `password:\n- token: |\n    inner\n- DUMMY`) never clears
    // `pendingSecretSeqIndent` and leaks subsequent same-indent items.
    if (pendingSecretSeqIndent !== null) {
      if (BLANK_LINE_RE.test(line)) {
        return "";
      }
      const leadingWs = LEADING_INDENT_RE.exec(line)?.[1] ?? "";
      const lineIndent = measureIndent(leadingWs);
      const trimmed = line.slice(leadingWs.length);
      if (lineIndent === 0 && /^(?:---|\.\.\.)(?:[ \t]|$)/.test(trimmed)) {
        pendingSecretSeqIndent = null;
      } else if (lineIndent > pendingSecretSeqIndent) {
        const nestedBegin = PRIVATE_KEY_BEGIN_RE.exec(line);
        if (
          nestedBegin &&
          !PRIVATE_KEY_END_RE.test(line.slice(nestedBegin.index + nestedBegin[0].length))
        ) {
          inPrivateKeyBlock = true;
        }
        return null;
      } else if (COMMENT_ONLY_LINE_RE.test(line)) {
        return sanitizeDiagnosticLine(line);
      } else if (
        lineIndent === pendingSecretSeqIndent &&
        (trimmed === "-" || /^-[ \t]/.test(trimmed))
      ) {
        const itemBegin = PRIVATE_KEY_BEGIN_RE.exec(line);
        if (
          itemBegin &&
          !PRIVATE_KEY_END_RE.test(line.slice(itemBegin.index + itemBegin[0].length))
        ) {
          inPrivateKeyBlock = true;
        }
        return `${leadingWs}- [REDACTED:SECRET]`;
      } else {
        pendingSecretSeqIndent = null;
      }
    }

    if (
      pendingSecretKeyIndent !== null &&
      !pendingSecretKeyIsFlow &&
      !BLANK_LINE_RE.test(line) &&
      !COMMENT_ONLY_LINE_RE.test(line)
    ) {
      const leadingWs = LEADING_INDENT_RE.exec(line)?.[1] ?? "";
      const lineIndent = measureIndent(leadingWs);
      const trimmed = line.slice(leadingWs.length);
      if (
        lineIndent >= pendingSecretKeyIndent &&
        (trimmed === "-" || /^-[ \t]/.test(trimmed))
      ) {
        const itemBegin = PRIVATE_KEY_BEGIN_RE.exec(line);
        if (
          itemBegin &&
          !PRIVATE_KEY_END_RE.test(line.slice(itemBegin.index + itemBegin[0].length))
        ) {
          inPrivateKeyBlock = true;
        }
        pendingSecretSeqIndent = lineIndent;
        pendingSecretKeyIndent = null;
        pendingSecretKeyIsFlow = false;
        return `${leadingWs}- [REDACTED:SECRET]`;
      }
    }

    const beginMatch = PRIVATE_KEY_BEGIN_RE.exec(line);
    if (beginMatch) {
      const afterBegin = line.slice(beginMatch.index + beginMatch[0].length);
      if (!PRIVATE_KEY_END_RE.test(afterBegin)) {
        const prefix = line.slice(0, beginMatch.index);
        const sanitizedPrefix = prefix ? sanitizeDiagnosticLine(prefix) : "";
        inPrivateKeyBlock = true;
        const unterminatedQuote = detectUnterminatedQuotedSecret(line);
        if (unterminatedQuote !== null) {
          openQuotedSecretQuote = unterminatedQuote;
        }
        clearPendingYamlKeyStates();
        return `${sanitizedPrefix}[REDACTED:PRIVATE_KEY]`;
      }
    }

    const yamlBlockMatch = YAML_BLOCK_SCALAR_SECRET_RE.exec(line);
    if (yamlBlockMatch) {
      clearPendingYamlKeyStates();
      yamlSecretBlockIndent = measureIndent(yamlBlockMatch[2] ?? "");
      const sanitizedPrefix = sanitizeDiagnosticLine(yamlBlockMatch[1]!);
      return `${sanitizedPrefix}[REDACTED:SECRET]`;
    }

    const mappingLine = detectDiagnosticYamlSecretMappingLine(line);
    if (mappingLine?.kind === "block_scalar") {
      clearPendingYamlKeyStates();
      yamlSecretBlockIndent = mappingLine.indent;
      const sanitizedPrefix = sanitizeDiagnosticLine(line.slice(0, mappingLine.prefixEnd));
      return `${sanitizedPrefix} [REDACTED:SECRET]`;
    }

    if (pendingExplicitQuestionIndent !== null) {
      if (BLANK_LINE_RE.test(line)) {
        return "";
      }
      if (COMMENT_ONLY_LINE_RE.test(line)) {
        return sanitizeDiagnosticLine(line);
      }
      const leadingWs = LEADING_INDENT_RE.exec(line)?.[1] ?? "";
      const lineIndent = measureIndent(leadingWs);
      const trimmed = line.slice(leadingWs.length);
      if (pendingExplicitQuestionIsFlow || lineIndent > pendingExplicitQuestionIndent) {
        if (
          YAML_PROPERTY_ONLY_LINE_RE.test(line) ||
          (!pendingExplicitQuestionIsFlow && YAML_BLOCK_SCALAR_INDICATOR_ONLY_RE.test(trimmed))
        ) {
          yamlFlowDepth = advanceDiagnosticYamlFlowDepth(line, prevFlowDepth);
          return sanitizeDiagnosticLine(line);
        }
        const afterProps = skipDiagnosticYamlProperties(line, leadingWs.length);
        if (afterProps < line.length && line[afterProps] === '"') {
          const frag = scanDiagnosticDoubleQuotedKeyFragment(line, afterProps + 1, "");
          if (frag?.status === "folded") {
            pendingFoldedKey = {
              decoded: frag.decoded,
              mode: "explicit",
              indent: pendingExplicitQuestionIndent,
              isFlow: pendingExplicitQuestionIsFlow,
            };
            pendingExplicitQuestionIndent = null;
            pendingExplicitQuestionIsFlow = false;
            return sanitizeDiagnosticLine(line);
          }
        }
        const afterKey = parseDiagnosticYamlSecretKeyAt(line, leadingWs.length);
        if (afterKey !== -1 && /^[ \t]*(?:#.*)?$/.test(line.slice(afterKey))) {
          pendingExplicitKeyIndent = pendingExplicitQuestionIndent;
          pendingExplicitKeyIsFlow = pendingExplicitQuestionIsFlow;
          pendingExplicitQuestionIndent = null;
          pendingExplicitQuestionIsFlow = false;
          yamlFlowDepth = advanceDiagnosticYamlFlowDepth(line, prevFlowDepth);
          return sanitizeDiagnosticLine(line);
        }
      }
      pendingExplicitQuestionIndent = null;
      pendingExplicitQuestionIsFlow = false;
    }

    if (pendingExplicitKeyIndent !== null) {
      if (BLANK_LINE_RE.test(line)) {
        return "";
      }
      if (COMMENT_ONLY_LINE_RE.test(line)) {
        return sanitizeDiagnosticLine(line);
      }
      const leadingWs = LEADING_INDENT_RE.exec(line)?.[1] ?? "";
      const lineIndent = measureIndent(leadingWs);
      const trimmed = line.slice(leadingWs.length);
      const isFlowExplicit = pendingExplicitKeyIsFlow;
      const validColon = isFlowExplicit
        ? trimmed.startsWith(":")
        : lineIndent >= pendingExplicitKeyIndent && (trimmed === ":" || /^:[ \t]/.test(trimmed));
      if (validColon) {
        pendingExplicitKeyIndent = null;
        pendingExplicitKeyIsFlow = false;
        const afterColon = trimmed.slice(1);
        const result = scrubExplicitColonValue(
          `${leadingWs}:`,
          afterColon,
          lineIndent,
          isFlowExplicit,
        );
        yamlFlowDepth = advanceDiagnosticYamlFlowDepth(line, prevFlowDepth);
        if (isFlowExplicit && yamlFlowDepth > 0 && openQuotedSecretQuote === null) {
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
        return result;
      }
      pendingExplicitKeyIndent = null;
      pendingExplicitKeyIsFlow = false;
    }

    if (pendingSecretKeyIndent !== null) {
      if (BLANK_LINE_RE.test(line)) {
        return "";
      }
      const leadingWs = LEADING_INDENT_RE.exec(line)?.[1] ?? "";
      const lineIndent = measureIndent(leadingWs);
      const trimmed = line.slice(leadingWs.length);
      if (
        !pendingSecretKeyIsFlow &&
        lineIndent > pendingSecretKeyIndent &&
        COMMENT_ONLY_LINE_RE.test(line)
      ) {
        return null;
      }
      if (COMMENT_ONLY_LINE_RE.test(line)) {
        return sanitizeDiagnosticLine(line);
      }
      if (pendingSecretKeyIsFlow) {
        pendingSecretKeyIndent = null;
        pendingSecretKeyIsFlow = false;
        yamlFlowDepth = advanceDiagnosticYamlFlowDepth(line, prevFlowDepth);
        if (!/^[},\]]/.test(trimmed)) {
          const synthetic = `{password: ${trimmed}`;
          const scrubbed = sanitizeDiagnosticLine(synthetic);
          if (scrubbed.startsWith("{password: ")) {
            return `${leadingWs}${scrubbed.slice("{password: ".length)}`;
          }
          return `${leadingWs}[REDACTED:SECRET]`;
        }
      } else if (
        lineIndent >= pendingSecretKeyIndent &&
        (trimmed === "-" || /^-[ \t]/.test(trimmed))
      ) {
        pendingSecretSeqIndent = lineIndent;
        pendingSecretKeyIndent = null;
        pendingSecretKeyIsFlow = false;
        return `${leadingWs}- [REDACTED:SECRET]`;
      } else if (lineIndent > pendingSecretKeyIndent) {
        if (YAML_BLOCK_SCALAR_INDICATOR_ONLY_RE.test(trimmed)) {
          yamlSecretBlockIndent = pendingSecretKeyIndent;
          pendingSecretKeyIndent = null;
          pendingSecretKeyIsFlow = false;
          return `${leadingWs}${sanitizeDiagnosticLine(trimmed)}`;
        }
        if (YAML_PROPERTY_ONLY_LINE_RE.test(line)) {
          return sanitizeDiagnosticLine(line);
        }
        if (
          (trimmed[0] === '"' || trimmed[0] === "'") &&
          findUnescapedQuote(trimmed, 1, trimmed[0]) === -1
        ) {
          openQuotedSecretQuote = trimmed[0];
          pendingSecretKeyIndent = null;
          pendingSecretKeyIsFlow = false;
        }
        return `${leadingWs}[REDACTED:SECRET]`;
      } else {
        pendingSecretKeyIndent = null;
        pendingSecretKeyIsFlow = false;
      }
    }

    const sanitized = sanitizeDiagnosticLine(line);
    const unterminatedQuote = detectUnterminatedQuotedSecret(line);
    if (unterminatedQuote !== null) {
      clearPendingYamlKeyStates();
      openQuotedSecretQuote = unterminatedQuote;
    } else if (mappingLine?.kind === "unterminated_quote") {
      clearPendingYamlKeyStates();
      openQuotedSecretQuote = mappingLine.quote;
    } else if (mappingLine?.kind === "folded_key") {
      clearPendingYamlKeyStates();
      pendingFoldedKey = {
        decoded: mappingLine.decoded,
        mode: "mapping",
        indent: mappingLine.indent,
        isFlow: false,
      };
    } else if (SECRET_KEY_ONLY_LINE_RE.test(line) || mappingLine?.kind === "key_only") {
      clearPendingYamlKeyStates();
      pendingSecretKeyIndent =
        mappingLine?.kind === "key_only"
          ? mappingLine.indent
          : measureIndent(LEADING_KEY_PREFIX_RE.exec(line)?.[1] ?? "");
    } else {
      const explicitKey = detectExplicitYamlKeyLine(line, prevFlowDepth);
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
    yamlFlowDepth = advanceDiagnosticYamlFlowDepth(line, prevFlowDepth);
    return sanitized;
  };

  const commitPendingLine = () => {
    if (overflowTracker !== null) {
      const nextState = overflowTracker.finish();
      inPrivateKeyBlock = nextState.inPrivateKeyBlock;
      openQuotedSecretQuote = nextState.openQuotedSecretQuote;
      yamlSecretBlockIndent = nextState.yamlSecretBlockIndent;
      pendingSecretKeyIndent = nextState.pendingSecretKeyIndent;
      pendingSecretKeyIsFlow = nextState.pendingSecretKeyIsFlow;
      pendingExplicitKeyIndent = nextState.pendingExplicitKeyIndent;
      pendingExplicitKeyIsFlow = nextState.pendingExplicitKeyIsFlow;
      pendingExplicitQuestionIndent = nextState.pendingExplicitQuestionIndent;
      pendingExplicitQuestionIsFlow = nextState.pendingExplicitQuestionIsFlow;
      pendingFoldedKey = nextState.pendingFoldedKey;
      pendingSecretSeqIndent = nextState.pendingSecretSeqIndent;
      yamlFlowDepth = nextState.yamlFlowDepth;
      overflowTracker = null;
      pendingLine = "";
      return;
    }
    const line = pendingLine;
    pendingLine = "";
    const sanitized = processLine(line);
    if (sanitized !== null) {
      pushSanitizedLine(sanitized);
    }
  };

  const handleOversizedPendingLine = () => {
    const line = pendingLine;
    pendingLine = "";
    overflowTracker = createOverflowLineTracker({
      inPrivateKeyBlock,
      openQuotedSecretQuote,
      yamlSecretBlockIndent,
      pendingSecretKeyIndent,
      pendingSecretKeyIsFlow,
      pendingExplicitKeyIndent,
      pendingExplicitKeyIsFlow,
      pendingExplicitQuestionIndent,
      pendingExplicitQuestionIsFlow,
      pendingFoldedKey,
      pendingSecretSeqIndent,
      yamlFlowDepth,
    });
    overflowTracker.feed(line);
  };

  return {
    append(text: string) {
      for (let i = 0; i < text.length; i += 1) {
        const ch = text[i]!;
        if (pendingCr) {
          pendingCr = false;
          if (ch === "\n") {
            continue;
          }
        }
        if (ch === "\r" || ch === "\n") {
          if (ch === "\r") {
            pendingCr = true;
          }
          commitPendingLine();
          continue;
        }
        if (overflowTracker !== null) {
          overflowTracker.feedChar(ch);
          continue;
        }
        pendingLine += ch;
        if (pendingLine.length > MAX_PENDING_LOG_LINE_CHARS) {
          // Drop the entire oversized unredacted line rather than slicing into a secret key or URL,
          // while continuing to track multiline secret state across the discarded suffix.
          handleOversizedPendingLine();
        }
      }
    },
    getSanitized(): string {
      // Only return completed (newline-terminated) lines; never flush unfinished trailing lines
      // that may have been cut off mid-credential or mid-JSON string.
      return sanitizedLines.join("\n");
    },
  };
}

function isSingleQuoteBoundaryPrefix(beforeQuote: string): boolean {
  return beforeQuote.length === 0 || SINGLE_QUOTE_PREFIX_BOUNDARY_RE.test(beforeQuote);
}

function stripMatchedWrappers(prefix: string, candidate: string): string {
  let c = candidate;
  const openers: string[] = [];
  for (let i = prefix.length - 1; i >= 0; i -= 1) {
    const ch = prefix[i]!;
    if (ch === "'") {
      if (isSingleQuoteBoundaryPrefix(prefix.slice(0, i))) {
        openers.unshift(ch);
        continue;
      }
      break;
    }
    if (WRAPPING_PAIRS.some(([o]) => o === ch)) {
      openers.unshift(ch);
      continue;
    }
    break;
  }
  for (const open of openers) {
    if (c.length === 0) break;
    const close = c[c.length - 1];
    const matched =
      (open === "'" && close === "'") ||
      WRAPPING_PAIRS.some(([o, cl]) => o === open && cl === close);
    if (!matched) break;
    c = c.slice(0, -1);
  }
  return c;
}

function stripSurroundingDelimiters(prefix: string, candidate: string): string {
  if (prefix.endsWith("'") && isSingleQuoteBoundaryPrefix(prefix.slice(0, -1))) {
    const structuredFieldEnd = /'(?=[,;]+(?:[A-Za-z0-9_-]+=|'[A-Za-z0-9_-]+':))/.exec(candidate);
    if (structuredFieldEnd) {
      return candidate.slice(0, structuredFieldEnd.index);
    }
    const closingQuoteMatch = /^([\s\S]*)'[,;.)\]}]*$/.exec(candidate);
    if (closingQuoteMatch) {
      return closingQuoteMatch[1]!;
    }
  }
  return stripMatchedWrappers(prefix, candidate);
}

function extractValidatedTunnelUrl(token: string, urlPattern: RegExp): string | undefined {
  const schemeMatch = /https?:\/\//i.exec(token);
  if (!schemeMatch) {
    return undefined;
  }
  const prefix = token.slice(0, schemeMatch.index);
  const candidate = stripSurroundingDelimiters(prefix, token.slice(schemeMatch.index));

  const schemeIdx = candidate.indexOf("://");
  if (schemeIdx === -1) {
    return undefined;
  }
  const afterScheme = candidate.slice(schemeIdx + 3);
  const authorityEnd = afterScheme.search(/[/?#]/);
  const rawAuthority = authorityEnd === -1 ? afterScheme : afterScheme.slice(0, authorityEnd);
  if (!rawAuthority || rawAuthority.includes("@") || rawAuthority.includes("\\")) {
    return undefined;
  }

  let parsed: URL;
  try {
    parsed = new URL(candidate);
  } catch {
    return undefined;
  }
  if (parsed.protocol !== "https:" && parsed.protocol !== "http:") {
    return undefined;
  }
  if (parsed.username || parsed.password) {
    return undefined;
  }
  if (parsed.hash || candidate.includes("#")) {
    return undefined;
  }
  if (!parsed.hostname) {
    return undefined;
  }

  const nonGlobalPattern = new RegExp(urlPattern.source, urlPattern.flags.replace(/[gy]/g, ""));
  const match = nonGlobalPattern.exec(candidate);
  if (!match || match.index !== 0 || match[0] !== candidate) {
    return undefined;
  }

  // Preserve the published pathname (including signed trailing slashes like `/room/` and `//`),
  // only omitting the implicit single `/` on a bare root origin with no query string.
  const isBareRoot = !parsed.search && parsed.pathname === "/";
  const pathPart = isBareRoot ? "" : parsed.pathname;
  return `${parsed.origin}${pathPart}${parsed.search}`;
}

export type ProcessKillFn = (pid: number, signal?: NodeJS.Signals | number) => unknown;

export interface WindowsProcessTreeHandle {
  /**
   * Returns `true` ONLY when the Windows process tree (leader + all descendants) is confirmed empty.
   * Returns `false` if any descendant may still be alive or emptiness cannot be confirmed.
   */
  isTreeEmpty: () => boolean | Promise<boolean>;
  /**
   * Terminates the entire Windows process tree (including surviving descendants after shell exit)
   * and confirms emptiness before resolving. Must preserve the handle for retry on rejection.
   */
  terminateTree: () => Promise<void>;
}

export interface CommandTunnelOptions {
  /**
   * Shell command template containing `{port}`, e.g.:
   * `ngrok http {port}` or `ssh -R 80:127.0.0.1:{port} nokey@localhost.run`
   */
  commandTemplate: string;
  /** Optional custom regex to extract the public HTTPS URL from stdout/stderr. */
  urlPattern?: RegExp;
  /** Timeout in ms waiting for public URL. Defaults to 20000ms. */
  startupTimeoutMs?: number;
  spawnImpl?: typeof spawn;
  /** Optional custom signal function for POSIX process-group teardown (for deterministic unit tests). */
  killImpl?: ProcessKillFn;
  /** Override platform detection (for deterministic cross-platform Windows teardown tests). */
  isWindows?: boolean;
  /** Optional custom taskkill runner for Windows fallback teardown tests. */
  taskkillImpl?: (pid: number) => Promise<TaskkillResult>;
  /**
   * Optional Windows process-tree handle factory (for deterministic tests or custom supervision).
   * On Windows with the default spawner, CommandTunnelAdapter automatically uses a Job Object supervisor.
   */
  createWindowsTreeHandle?: (child: ChildProcess) => WindowsProcessTreeHandle;
  /** Override whether to launch the Windows Job Object PowerShell supervisor (for deterministic spawn tests). */
  useWindowsJobSupervisor?: boolean;
  /** Override SIGTERM grace window in ms for teardown (defaults to 2000ms). */
  termGraceMs?: number;
  /** Override post-SIGKILL reap/probe window in ms for teardown (defaults to 1000ms). */
  killWaitMs?: number;
  /** Optional custom teardown implementation (for deterministic unit tests). */
  terminateImpl?: (child: ChildProcess, groupKnownGone: () => boolean) => Promise<void>;
}

const IS_WINDOWS = process.platform === "win32";
const TERM_GRACE_MS = 2000;
const KILL_WAIT_MS = 1000;
const POLL_MS = 25;
const EARLY_EXIT_DRAIN_MS = 50;
const PINNED_IDLE_GRACE_MS = 50;

/**
 * Lightweight POSIX group-leader supervisor.
 *
 * Spawned with `detached: true` so its PID === PGID === SID. It launches the user shell command
 * inside the same process group, closes its own stdout/stderr and fd 4 (descendant sentinel pipe)
 * so EOF reflects the inner command and its descendants, ignores SIGTERM after forking so PGID
 * remains pinned across graceful shutdown, and spawns a concurrent parent-control pipe watcher
 * (with stdin duplicated via fd 5 to avoid POSIX non-interactive background `</dev/null`).
 *
 * - If the parent dies unexpectedly (`SIGKILL` / crash) while the tunnel is running, fd 0 hits
 *   EOF immediately and the watcher terminates the owned process group (`SIGTERM`, brief grace,
 *   then `SIGKILL` to `0`) so the tunnel cannot stay public and no orphan helpers remain.
 * - Once the inner command exits (or `SIGUSR1` asks the supervisor to `SIGKILL` a stubborn inner
 *   command), the supervisor immediately kills and reaps its watcher child BEFORE reporting the
 *   exit code on fd 3 and closing fd 3, then blocks directly on fd 5 with zero child processes.
 *   That guarantees orderly `close()` never leaves an un-reaped watcher zombie in the PGID under
 *   a non-reaping PID 1 while still keeping PGID pinned (and watching parent EOF) until teardown.
 */
const POSIX_SUPERVISOR_SCRIPT = [
  "stop_requested=0",
  'trap "stop_requested=1" USR1',
  'trap ":" TERM',
  '"/bin/sh" -c "$1" </dev/null 3>&- &',
  "cmd_pid=$!",
  "exec 5<&0 </dev/null >/dev/null 2>&1 4>&-",
  'trap "" TERM',
  "(",
  "  while IFS= read -r _; do :; done",
  "  kill -TERM 0 2>/dev/null || true",
  "  sleep 0.2 2>/dev/null || sleep 1 2>/dev/null || true",
  "  kill -KILL 0 2>/dev/null || true",
  ") <&5 3>&- 5<&- &",
  "watcher_pid=$!",
  'trap \'stop_requested=1; kill -KILL "$cmd_pid" 2>/dev/null || true\' USR1',
  'if [ "$stop_requested" -eq 1 ]; then kill -KILL "$cmd_pid" 2>/dev/null || true; fi',
  'wait "$cmd_pid"',
  "code=$?",
  'trap "" USR1',
  'wait "$cmd_pid" 2>/dev/null || true',
  'kill -KILL "$watcher_pid" 2>/dev/null || true',
  'wait "$watcher_pid" 2>/dev/null || true',
  'printf "%s\\n" "$code" >&3 2>/dev/null || true',
  "exec 3>&-",
  "while IFS= read -r _ <&5; do :; done",
  "kill -TERM 0 2>/dev/null || true",
  "sleep 0.2 2>/dev/null || sleep 1 2>/dev/null || true",
  "kill -KILL 0 2>/dev/null || true",
  'exit "$code"',
].join("\n");

/**
 * Lightweight Windows Job Object supervisor (zero external dependencies).
 *
 * Launches `cmd.exe /d /s /c <command>` suspended, assigns it to a kernel Job Object configured
 * with `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`, and resumes it. Because the Job Object owns the
 * entire process tree by kernel handle (never by a recyclable PID):
 * - When `cmd.exe` exits with zero active processes remaining in the job (`ActiveProcesses == 0`),
 *   the supervisor closes the job and exits immediately with `cmd.exe`'s exit code.
 * - If any descendant survives `cmd.exe`, the supervisor stays alive holding the Job Object open
 *   until either all descendants exit or the parent writes `"TERMINATE\n"` to stdin, triggering
 *   `TerminateJobObject` and waiting for `ActiveProcesses == 0` before exiting.
 */
const WINDOWS_SUPERVISOR_UNCONFIRMED_ACTIVE_EXIT_CODE = 1;
const WINDOWS_SUPERVISOR_UNCONFIRMED_EXIT_CODE = 3;
const WINDOWS_SUPERVISOR_CTRL_PREFIX = "__PEEKFEED_WIN_SUPERVISOR__:";

type WindowsSupervisorOutcome =
  | "confirmed_empty"
  | "setup_failed"
  | "unconfirmed_orphan"
  | "unconfirmed_active";

interface WindowsSupervisorState {
  outcome: WindowsSupervisorOutcome | null;
  childExitCode: number | null;
}

export const WINDOWS_JOB_SUPERVISOR_SCRIPT = `
$ErrorActionPreference = 'Stop'
$cmdB64 = $env:PEEKFEED_TUNNEL_CMD_B64
[Environment]::SetEnvironmentVariable('PEEKFEED_TUNNEL_CMD_B64', $null)
$ctrlToken = $env:PEEKFEED_SUPERVISOR_TOKEN
[Environment]::SetEnvironmentVariable('PEEKFEED_SUPERVISOR_TOKEN', $null)
if (-not $cmdB64) { exit 2 }
$cmdText = [System.Text.Encoding]::UTF8.GetString([System.Convert]::FromBase64String($cmdB64))
$killWaitMs = 1000
if ($env:PEEKFEED_KILL_WAIT_MS) {
  [int]::TryParse($env:PEEKFEED_KILL_WAIT_MS, [ref]$killWaitMs) | Out-Null
  [Environment]::SetEnvironmentVariable('PEEKFEED_KILL_WAIT_MS', $null)
}
function Write-SupervisorStatus([string]$status) {
  if ($ctrlToken) {
    [Console]::Error.WriteLine('')
    [Console]::Error.WriteLine(('__PEEKFEED_WIN_SUPERVISOR__:' + $ctrlToken + ':' + $status))
  }
}

Add-Type -TypeDefinition @"
using System;
using System.Collections.Concurrent;
using System.IO;
using System.Runtime.InteropServices;
using System.Text;
using System.Threading;

public static class PeekfeedWinJob {
  public const uint CREATE_SUSPENDED = 0x00000004;
  public const uint JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE = 0x00002000;
  public const int JobObjectBasicAccountingInformation = 1;
  public const int JobObjectExtendedLimitInformation = 9;
  public const uint STILL_ACTIVE = 259;
  public const uint WAIT_OBJECT_0 = 0x00000000;

  [StructLayout(LayoutKind.Sequential)]
  public struct STARTUPINFO {
    public uint cb;
    public string lpReserved;
    public string lpDesktop;
    public string lpTitle;
    public uint dwX, dwY, dwXSize, dwYSize, dwXCountChars, dwYCountChars, dwFillAttribute, dwFlags;
    public ushort wShowWindow, cbReserved2;
    public IntPtr lpReserved2, hStdInput, hStdOutput, hStdError;
  }

  [StructLayout(LayoutKind.Sequential)]
  public struct PROCESS_INFORMATION {
    public IntPtr hProcess, hThread;
    public uint dwProcessId, dwThreadId;
  }

  [StructLayout(LayoutKind.Sequential)]
  public struct JOBOBJECT_BASIC_LIMIT_INFORMATION {
    public long PerProcessUserTimeLimit, PerJobUserTimeLimit;
    public uint LimitFlags;
    public UIntPtr MinimumWorkingSetSize, MaximumWorkingSetSize;
    public uint ActiveProcessLimit;
    public UIntPtr Affinity;
    public uint PriorityClass, SchedulingClass;
  }

  [StructLayout(LayoutKind.Sequential)]
  public struct IO_COUNTERS {
    public ulong ReadOperationCount, WriteOperationCount, OtherOperationCount;
    public ulong ReadTransferCount, WriteTransferCount, OtherTransferCount;
  }

  [StructLayout(LayoutKind.Sequential)]
  public struct JOBOBJECT_EXTENDED_LIMIT_INFORMATION {
    public JOBOBJECT_BASIC_LIMIT_INFORMATION BasicLimitInformation;
    public IO_COUNTERS IoInfo;
    public UIntPtr ProcessMemoryLimit, JobMemoryLimit, PeakProcessMemoryUsed, PeakJobMemoryUsed;
  }

  [StructLayout(LayoutKind.Sequential)]
  public struct JOBOBJECT_BASIC_ACCOUNTING_INFORMATION {
    public long TotalUserTime, TotalKernelTime, ThisPeriodTotalUserTime, ThisPeriodTotalKernelTime;
    public uint TotalPageFaultCount, TotalProcesses, ActiveProcesses, TotalTerminatedProcesses;
  }

  [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
  public static extern IntPtr CreateJobObjectW(IntPtr lpJobAttributes, string lpName);

  [DllImport("kernel32.dll", SetLastError = true)]
  public static extern bool SetInformationJobObject(IntPtr hJob, int infoClass, IntPtr lpInfo, uint cbLength);

  [DllImport("kernel32.dll", SetLastError = true)]
  public static extern bool QueryInformationJobObject(IntPtr hJob, int infoClass, IntPtr lpInfo, uint cbLength, out uint lpReturnLength);

  [DllImport("kernel32.dll", SetLastError = true)]
  public static extern bool AssignProcessToJobObject(IntPtr hJob, IntPtr hProcess);

  [DllImport("kernel32.dll", SetLastError = true)]
  public static extern bool TerminateJobObject(IntPtr hJob, uint uExitCode);

  [DllImport("kernel32.dll", SetLastError = true)]
  public static extern bool TerminateProcess(IntPtr hProcess, uint uExitCode);

  [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
  public static extern bool CreateProcessW(
    string lpApplicationName, string lpCommandLine, IntPtr lpProcessAttributes, IntPtr lpThreadAttributes,
    bool bInheritHandles, uint dwCreationFlags, IntPtr lpEnvironment, string lpCurrentDirectory,
    ref STARTUPINFO lpStartupInfo, out PROCESS_INFORMATION lpProcessInformation);

  [DllImport("kernel32.dll", SetLastError = true)]
  public static extern uint ResumeThread(IntPtr hThread);

  [DllImport("kernel32.dll", SetLastError = true)]
  public static extern uint WaitForSingleObject(IntPtr hHandle, uint dwMilliseconds);

  [DllImport("kernel32.dll", SetLastError = true)]
  public static extern bool GetExitCodeProcess(IntPtr hProcess, out uint lpExitCode);

  [DllImport("kernel32.dll", SetLastError = true)]
  public static extern bool CloseHandle(IntPtr hObject);

  public static bool ConfigureKillOnClose(IntPtr hJob) {
    var ext = new JOBOBJECT_EXTENDED_LIMIT_INFORMATION();
    ext.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
    int size = Marshal.SizeOf(typeof(JOBOBJECT_EXTENDED_LIMIT_INFORMATION));
    IntPtr ptr = Marshal.AllocHGlobal(size);
    try {
      Marshal.StructureToPtr(ext, ptr, false);
      return SetInformationJobObject(hJob, JobObjectExtendedLimitInformation, ptr, (uint)size);
    } finally {
      Marshal.FreeHGlobal(ptr);
    }
  }

  public static bool TerminateAndWaitProcess(IntPtr hProcess, uint exitCode, uint waitMs) {
    uint effectiveWait = waitMs < 50 ? 50 : waitMs;
    bool terminated = TerminateProcess(hProcess, exitCode);
    if (!terminated) {
      // TerminateProcess returns false if the process already exited or access failed;
      // confirm exit via WaitForSingleObject before treating teardown as complete.
      return WaitForSingleObject(hProcess, effectiveWait) == WAIT_OBJECT_0;
    }
    return WaitForSingleObject(hProcess, effectiveWait) == WAIT_OBJECT_0;
  }

  public static uint GetActiveProcesses(IntPtr hJob) {
    int size = Marshal.SizeOf(typeof(JOBOBJECT_BASIC_ACCOUNTING_INFORMATION));
    IntPtr buf = Marshal.AllocHGlobal(size);
    try {
      uint retLen;
      if (!QueryInformationJobObject(hJob, JobObjectBasicAccountingInformation, buf, (uint)size, out retLen)) {
        return 1;
      }
      var info = (JOBOBJECT_BASIC_ACCOUNTING_INFORMATION)Marshal.PtrToStructure(buf, typeof(JOBOBJECT_BASIC_ACCOUNTING_INFORMATION));
      return info.ActiveProcesses;
    } finally {
      Marshal.FreeHGlobal(buf);
    }
  }

  private static readonly ConcurrentQueue<string> _controlLines = new ConcurrentQueue<string>();
  private static volatile bool _stdinClosed = false;

  public static void StartStdinReader() {
    var thread = new Thread(() => {
      try {
        using (var reader = new StreamReader(Console.OpenStandardInput(), Encoding.UTF8, false, 1024, true)) {
          string line;
          while ((line = reader.ReadLine()) != null) {
            _controlLines.Enqueue(line);
          }
        }
      } catch {
        // Treat stdin read failure as EOF so the supervisor tears down the job cleanly.
      } finally {
        _stdinClosed = true;
      }
    });
    thread.IsBackground = true;
    thread.Start();
  }

  public static bool TryDequeueControlLine(out string line) {
    return _controlLines.TryDequeue(out line);
  }

  public static bool IsStdinClosed() {
    return _stdinClosed;
  }
}
"@

$hJob = [PeekfeedWinJob]::CreateJobObjectW([IntPtr]::Zero, $null)
if ($hJob -eq [IntPtr]::Zero) { exit 2 }

if (-not [PeekfeedWinJob]::ConfigureKillOnClose($hJob)) {
  [PeekfeedWinJob]::CloseHandle($hJob) | Out-Null
  exit 2
}

$si = New-Object PeekfeedWinJob+STARTUPINFO
$si.cb = [uint32][System.Runtime.InteropServices.Marshal]::SizeOf($si)
$pi = New-Object PeekfeedWinJob+PROCESS_INFORMATION
$comspec = if ($env:ComSpec) { $env:ComSpec } else { 'cmd.exe' }
$cmdLine = '"' + $comspec + '" /d /s /c "' + $cmdText + '"'
if (-not [PeekfeedWinJob]::CreateProcessW($comspec, $cmdLine, [IntPtr]::Zero, [IntPtr]::Zero, $true, [PeekfeedWinJob]::CREATE_SUSPENDED, [IntPtr]::Zero, $null, [ref]$si, [ref]$pi)) {
  [PeekfeedWinJob]::CloseHandle($hJob) | Out-Null
  exit 2
}

if (-not [PeekfeedWinJob]::AssignProcessToJobObject($hJob, $pi.hProcess)) {
  $terminated = [PeekfeedWinJob]::TerminateAndWaitProcess($pi.hProcess, 1, [uint32][Math]::Max(50, $killWaitMs))
  [PeekfeedWinJob]::TerminateJobObject($hJob, 1) | Out-Null
  [PeekfeedWinJob]::CloseHandle($pi.hThread) | Out-Null
  [PeekfeedWinJob]::CloseHandle($pi.hProcess) | Out-Null
  [PeekfeedWinJob]::CloseHandle($hJob) | Out-Null
  if (-not $terminated) {
    Write-SupervisorStatus 'UNCONFIRMED_ORPHAN'
    [Console]::Error.WriteLine('Failed to confirm termination of suspended child process after AssignProcessToJobObject failure')
    exit 3
  }
  Write-SupervisorStatus 'SETUP_FAILED'
  exit 2
}
if ([PeekfeedWinJob]::ResumeThread($pi.hThread) -eq [uint32]::MaxValue) {
  $terminated = [PeekfeedWinJob]::TerminateAndWaitProcess($pi.hProcess, 1, [uint32][Math]::Max(50, $killWaitMs))
  [PeekfeedWinJob]::TerminateJobObject($hJob, 1) | Out-Null
  [PeekfeedWinJob]::CloseHandle($pi.hThread) | Out-Null
  [PeekfeedWinJob]::CloseHandle($pi.hProcess) | Out-Null
  [PeekfeedWinJob]::CloseHandle($hJob) | Out-Null
  if (-not $terminated) {
    Write-SupervisorStatus 'UNCONFIRMED_ORPHAN'
    [Console]::Error.WriteLine('Failed to confirm termination of child process after ResumeThread failure')
    exit 3
  }
  Write-SupervisorStatus 'SETUP_FAILED'
  exit 2
}
[PeekfeedWinJob]::CloseHandle($pi.hThread) | Out-Null

[PeekfeedWinJob]::StartStdinReader()
$childExited = $false
$childCode = [uint32]0

while ($true) {
  $shouldTerminate = $false
  $stdinEof = $false
  $ctrlLine = $null
  while ([PeekfeedWinJob]::TryDequeueControlLine([ref]$ctrlLine)) {
    if ($null -ne $ctrlLine -and $ctrlLine.Trim() -eq 'TERMINATE') {
      $shouldTerminate = $true
    }
  }
  if ([PeekfeedWinJob]::IsStdinClosed()) {
    $shouldTerminate = $true
    $stdinEof = $true
  }
  if ($shouldTerminate) {
    [PeekfeedWinJob]::TerminateJobObject($hJob, 1) | Out-Null
    $deadline = [DateTime]::UtcNow.AddMilliseconds([Math]::Max(50, $killWaitMs))
    while ([PeekfeedWinJob]::GetActiveProcesses($hJob) -gt 0 -and [DateTime]::UtcNow -lt $deadline) {
      Start-Sleep -Milliseconds 25
    }
    if ([PeekfeedWinJob]::GetActiveProcesses($hJob) -eq 0) {
      [PeekfeedWinJob]::CloseHandle($pi.hProcess) | Out-Null
      [PeekfeedWinJob]::CloseHandle($hJob) | Out-Null
      Write-SupervisorStatus 'TERMINATED_EMPTY'
      exit 0
    }
    if ($stdinEof) {
      [PeekfeedWinJob]::CloseHandle($pi.hProcess) | Out-Null
      [PeekfeedWinJob]::CloseHandle($hJob) | Out-Null
      Write-SupervisorStatus 'UNCONFIRMED_ACTIVE'
      exit 1
    }
  }

  if (-not $childExited) {
    $wait = [PeekfeedWinJob]::WaitForSingleObject($pi.hProcess, 25)
    if ($wait -eq 0) {
      $code = [uint32]0
      [PeekfeedWinJob]::GetExitCodeProcess($pi.hProcess, [ref]$code) | Out-Null
      $childCode = [uint32]$code
      $childExited = $true
    }
  } else {
    Start-Sleep -Milliseconds 25
  }

  if ($childExited -and [PeekfeedWinJob]::GetActiveProcesses($hJob) -eq 0) {
    [PeekfeedWinJob]::CloseHandle($pi.hProcess) | Out-Null
    [PeekfeedWinJob]::CloseHandle($hJob) | Out-Null
    Write-SupervisorStatus ('CHILD_EXITED:' + $childCode)
    exit 0
  }
}
`;

function createWindowsJobSupervisorHandle(
  child: ChildProcess,
  killWaitMs: number,
  state: WindowsSupervisorState,
): WindowsProcessTreeHandle {
  const isUnconfirmedOrphanExit = () =>
    state.outcome === "unconfirmed_orphan" ||
    (state.outcome !== "confirmed_empty" &&
      state.outcome !== "setup_failed" &&
      child.exitCode === WINDOWS_SUPERVISOR_UNCONFIRMED_EXIT_CODE);
  const isUnconfirmedActiveExit = () =>
    state.outcome === "unconfirmed_active" ||
    (state.outcome === null && child.exitCode === WINDOWS_SUPERVISOR_UNCONFIRMED_ACTIVE_EXIT_CODE);
  const isGone = () => child.exitCode !== null || !!child.signalCode;
  return {
    isTreeEmpty: () => isGone() && !isUnconfirmedOrphanExit() && !isUnconfirmedActiveExit(),
    terminateTree: async () => {
      if (isUnconfirmedOrphanExit()) {
        throw new Error(
          "Windows tunnel supervisor failed to confirm termination of unassigned child process",
        );
      }
      if (isUnconfirmedActiveExit()) {
        throw new Error(
          "Windows tunnel supervisor exited with active tunnel processes still running",
        );
      }
      if (isGone()) {
        return;
      }
      try {
        if (child.stdin && !child.stdin.destroyed && child.stdin.writable) {
          child.stdin.write("TERMINATE\n");
        }
      } catch {
        // Ignore broken-pipe write errors if supervisor is already exiting.
      }
      await waitForExit(child, killWaitMs);
      if (isUnconfirmedOrphanExit()) {
        throw new Error(
          "Windows tunnel supervisor failed to confirm termination of unassigned child process",
        );
      }
      if (isUnconfirmedActiveExit()) {
        throw new Error(
          "Windows tunnel supervisor exited with active tunnel processes still running",
        );
      }
      if (!isGone()) {
        throw new Error("Failed to confirm Windows tunnel process tree termination");
      }
    },
  };
}

const sleep = (ms: number) => new Promise<void>((r) => setTimeout(r, ms));

function isEsrchError(err: unknown): boolean {
  return (
    typeof err === "object" &&
    err !== null &&
    "code" in err &&
    (err as { code?: unknown }).code === "ESRCH"
  );
}

/**
 * Signal or probe the whole POSIX process group led by `pid`.
 * Returns `true` when the signal/probe succeeded, `false` ONLY when the OS reports `ESRCH`
 * (process group confirmed absent). Re-throws `EPERM` and any other unexpected error.
 */
export function signalGroup(
  pid: number,
  signal: NodeJS.Signals | 0,
  killFn: ProcessKillFn = process.kill,
): boolean {
  try {
    killFn(-pid, signal);
    return true;
  } catch (err) {
    if (isEsrchError(err)) {
      return false;
    }
    throw err;
  }
}

async function waitForGroupGone(
  pid: number,
  timeoutMs: number,
  killFn: ProcessKillFn = process.kill,
): Promise<boolean> {
  const deadline = Date.now() + timeoutMs;
  while (signalGroup(pid, 0, killFn)) {
    if (Date.now() >= deadline) return false;
    await sleep(POLL_MS);
  }
  return true;
}

function waitForExit(child: ChildProcess, timeoutMs: number): Promise<void> {
  return new Promise((resolveDone) => {
    if (child.exitCode !== null || child.signalCode) {
      resolveDone();
      return;
    }
    const onExit = () => {
      clearTimeout(timer);
      resolveDone();
    };
    const timer = setTimeout(() => {
      child.off?.("exit", onExit);
      resolveDone();
    }, timeoutMs);
    child.once("exit", onExit);
  });
}

/** taskkill exit code when the target PID does not exist (already gone). */
const TASKKILL_NOT_FOUND = 128;

export interface TaskkillResult {
  code: number | null;
  error?: Error;
}

function parseTrustedWindowsSystemRoot(raw: string | undefined): string | undefined {
  if (typeof raw !== "string") return undefined;
  const trimmed = raw.trim();
  if (!trimmed || trimmed.includes("\0") || /[\r\n]/.test(trimmed)) return undefined;
  if (!/^[A-Za-z]:[\\/]/.test(trimmed)) return undefined;
  const drive = trimmed.slice(0, 2);
  const rest = trimmed.slice(2);
  const segments = rest.split(/[\\/]+/).filter((seg) => seg.length > 0);
  if (segments.length === 0) return undefined;
  if (segments.some((seg) => seg === "." || seg === "..")) return undefined;
  return `${drive}\\${segments.join("\\")}`;
}

export function resolveWindowsSystemExecutable(
  relativePath: string,
  env: NodeJS.ProcessEnv = process.env,
): string {
  const rawRoot =
    env.SystemRoot?.trim() ||
    env.SYSTEMROOT?.trim() ||
    env.WINDIR?.trim() ||
    env.windir?.trim();
  const systemRoot = parseTrustedWindowsSystemRoot(rawRoot) ?? "C:\\Windows";
  return `${systemRoot}\\${relativePath}`;
}

export function resolveWindowsPowerShellPath(env: NodeJS.ProcessEnv = process.env): string {
  return resolveWindowsSystemExecutable("System32\\WindowsPowerShell\\v1.0\\powershell.exe", env);
}

/** Run `taskkill /PID <pid> /T /F`. Never throws; reports exit code or spawn error. */
export function runTaskkill(pid: number, spawnImpl: typeof spawn = spawn): Promise<TaskkillResult> {
  return new Promise((resolveDone) => {
    try {
      const taskkillPath = resolveWindowsSystemExecutable("System32\\taskkill.exe");
      const killer = spawnImpl(taskkillPath, ["/PID", String(pid), "/T", "/F"], {
        stdio: "ignore",
        windowsHide: true,
      });
      killer.once("error", (error) => resolveDone({ code: null, error }));
      killer.once("exit", (code) => resolveDone({ code }));
    } catch (error) {
      resolveDone({ code: null, error: error instanceof Error ? error : new Error(String(error)) });
    }
  });
}

function destroyStdio(child: ChildProcess): void {
  const streams = new Set<unknown>([
    child.stdout,
    child.stderr,
    child.stdin,
    ...(Array.isArray(child.stdio) ? child.stdio : []),
  ]);
  for (const stream of streams) {
    try {
      if (stream && typeof (stream as { destroy?: () => void }).destroy === "function") {
        (stream as { destroy: () => void }).destroy();
      }
    } catch {
      // ignore
    }
  }
}

export interface TerminateOptions {
  isWindows?: boolean;
  taskkill?: (pid: number) => Promise<TaskkillResult>;
  /** Custom kill implementation for POSIX process-group signaling (defaults to `process.kill`). */
  killImpl?: ProcessKillFn;
  /** Override SIGTERM grace window in ms (defaults to 2000ms). */
  termGraceMs?: number;
  /** Override post-SIGKILL reap/probe window in ms (defaults to 1000ms). */
  killWaitMs?: number;
  /**
   * True when `child` is the POSIX PGID-pinning supervisor (ignores SIGTERM so PGID remains
   * pinned through graceful shutdown until atomic SIGKILL of `-pgid`).
   */
  pinnedPosixSupervisor?: boolean;
  /**
   * Waits for tracked descendants (sentinel pipe / inner shell) to exit after SIGTERM so a
   * pinned POSIX supervisor can escalate to SIGKILL immediately once cooperative children exit.
   */
  waitForDescendantsGone?: (timeoutMs: number) => Promise<void>;
  /**
   * True (default) when `child` is a shell wrapper (`shell: true`) that may have spawned
   * descendant processes. On Windows, if the shell leader has already exited before tree kill
   * starts (or exits before `taskkill /T /F` finds it), descendant termination cannot be
   * confirmed without risking a recycled PID — so teardown fails closed unless `shellWrapped`
   * is explicitly `false` or a `windowsTree` handle confirms emptiness / terminates the tree.
   */
  shellWrapped?: boolean;
  /**
   * Optional Windows process-tree handle (e.g. backed by a Windows Job Object) that tracks
   * process-tree emptiness after shell exit and terminates surviving descendants safely without
   * relying on a potentially recycled shell PID.
   */
  windowsTree?: WindowsProcessTreeHandle;
}

/** Tears down the tunnel process tree. Rejects if teardown could not be confirmed. */
export async function terminate(
  child: ChildProcess,
  groupKnownGone: () => boolean,
  opts: TerminateOptions = {},
): Promise<void> {
  const isWindows = opts.isWindows ?? IS_WINDOWS;
  const taskkill = opts.taskkill ?? ((p: number) => runTaskkill(p));
  const killFn = opts.killImpl ?? process.kill;
  const termGraceMs = opts.termGraceMs ?? TERM_GRACE_MS;
  const killWaitMs = opts.killWaitMs ?? KILL_WAIT_MS;
  const pinnedPosixSupervisor = opts.pinnedPosixSupervisor ?? false;
  const shellWrapped = opts.shellWrapped ?? true;
  const windowsTree = opts.windowsTree;
  const pid = child.pid;
  const leaderGoneAtStart = child.exitCode !== null || !!child.signalCode;
  let confirmedTerminated = false;

  try {
    if (isWindows && windowsTree) {
      if (leaderGoneAtStart && (await windowsTree.isTreeEmpty())) {
        confirmedTerminated = true;
        return;
      }
      await windowsTree.terminateTree();
      await waitForExit(child, killWaitMs);
      if (!(await windowsTree.isTreeEmpty())) {
        throw new Error("Failed to confirm Windows tunnel process tree termination");
      }
      confirmedTerminated = true;
      return;
    } else if (isWindows && pid !== undefined) {
      if (leaderGoneAtStart) {
        // Windows can reuse a PID immediately after the leader exits, so never call taskkill
        // on an already-exited PID (it could terminate an unrelated process tree).
        if (shellWrapped && !groupKnownGone()) {
          throw new Error(
            "Failed to confirm tunnel process tree termination (shell leader already exited before tree kill; refusing to run taskkill on a potentially recycled PID)",
          );
        }
        confirmedTerminated = true;
        return;
      }
      const res = await taskkill(pid);
      if (res.code !== 0) {
        const taskkillDetail = res.error ? `error: ${res.error.message}` : `exit code ${res.code}`;
        // Re-read leader state: it may have exited while taskkill was running.
        const leaderGone = child.exitCode !== null || !!child.signalCode;
        if (!leaderGone) {
          // Tree kill failed while the shell leader is still alive: never call child.kill()
          // here, because killing the shell alone while descendants survive would drop the
          // leader PID and trap every subsequent retry in the already-exited-leader guard.
          throw new Error(
            `Failed to terminate tunnel process tree (taskkill ${taskkillDetail}); preserving live leader for retry`,
          );
        } else if (res.code !== TASKKILL_NOT_FOUND || (shellWrapped && !groupKnownGone())) {
          // For a shell-wrapped command on Windows, exit code 128 ("not found") only proves the
          // shell PID was absent when taskkill ran; descendant tunnel processes may still be alive.
          throw new Error(
            res.code === TASKKILL_NOT_FOUND
              ? `Failed to confirm tunnel process tree termination (taskkill ${taskkillDetail}; shell leader exited before tree kill could confirm descendants)`
              : `Failed to terminate tunnel process tree (taskkill ${taskkillDetail})`,
          );
        }
      } else {
        await waitForExit(child, killWaitMs);
      }
    } else if (!isWindows && pid !== undefined) {
      if (leaderGoneAtStart) {
        if (groupKnownGone() || !signalGroup(pid, 0, killFn)) {
          confirmedTerminated = true;
          return;
        }
        // Once the POSIX group leader has exited and been reaped, the OS may reuse its PGID for
        // an unrelated process group. Never send destructive signals to an unpinned PGID.
        throw new Error(
          "Failed to confirm tunnel process group termination (process group leader already exited before teardown; refusing to signal a potentially reused PGID)",
        );
      }

      if (pinnedPosixSupervisor) {
        // The supervisor leader is alive (pinning PGID === pid) and ignores SIGTERM so PGID
        // ownership stays guaranteed across the graceful SIGTERM window through atomic SIGKILL.
        const termSignaled = signalGroup(pid, "SIGTERM", killFn);
        if (!termSignaled) {
          // ESRCH: entire group (including leader) is already confirmed absent.
          await waitForExit(child, killWaitMs);
          confirmedTerminated = true;
          return;
        }

        if (opts.waitForDescendantsGone) {
          await opts.waitForDescendantsGone(termGraceMs);
        } else {
          await sleep(termGraceMs);
        }

        // Re-verify the pinning leader is still alive before sending SIGKILL to `-pid`.
        if (child.exitCode !== null || !!child.signalCode) {
          if (!signalGroup(pid, 0, killFn)) {
            confirmedTerminated = true;
            return;
          }
          throw new Error(
            "Failed to confirm tunnel process group termination (process group leader exited during teardown; refusing to send SIGKILL to a potentially reused PGID)",
          );
        }

        const killSignaled = signalGroup(pid, "SIGKILL", killFn);
        const gone = killSignaled ? await waitForGroupGone(pid, killWaitMs, killFn) : true;
        if (!gone) {
          throw new Error("Failed to terminate tunnel process group");
        }
        await waitForExit(child, killWaitMs);
      } else {
        // Unpinned POSIX group leader: safe to send SIGTERM while leader is alive, then wait
        // for confirmed ESRCH. Never escalate to SIGKILL if the leader exited in the meantime.
        const termSignaled = signalGroup(pid, "SIGTERM", killFn);
        if (!termSignaled) {
          await waitForExit(child, killWaitMs);
          confirmedTerminated = true;
          return;
        }
        if (!(await waitForGroupGone(pid, termGraceMs, killFn))) {
          if (child.exitCode !== null || !!child.signalCode) {
            if (!signalGroup(pid, 0, killFn)) {
              confirmedTerminated = true;
              return;
            }
            throw new Error(
              "Failed to confirm tunnel process group termination (process group leader exited during teardown; refusing to send SIGKILL to a potentially reused PGID)",
            );
          }
          const killSignaled = signalGroup(pid, "SIGKILL", killFn);
          const gone = killSignaled ? await waitForGroupGone(pid, killWaitMs, killFn) : true;
          if (!gone) {
            throw new Error("Failed to terminate tunnel process group");
          }
          await waitForExit(child, killWaitMs);
        } else {
          await waitForExit(child, killWaitMs);
        }
      }
    } else if (!leaderGoneAtStart) {
      // No pid (e.g. injected spawn stub): fall back to signalling the child directly.
      const exited = waitForExit(child, termGraceMs);
      try {
        child.kill("SIGTERM");
      } catch {
        // ignore
      }
      await exited;
      if (child.exitCode === null && !child.signalCode) {
        try {
          child.kill("SIGKILL");
        } catch {
          // ignore
        }
      }
    }
    confirmedTerminated = true;
  } finally {
    // Preserve control/stdio pipes across retryable failures while a pinning supervisor or live
    // Windows leader/tree handle is still alive so subsequent retries remain possible.
    const preserveLiveSupervisorStdio =
      !confirmedTerminated &&
      child.exitCode === null &&
      !child.signalCode &&
      (pinnedPosixSupervisor || isWindows);
    if (!preserveLiveSupervisorStdio) {
      destroyStdio(child);
    }
  }
}

const stopping = new WeakMap<ChildProcess, Promise<void>>();

/**
 * Shared teardown: concurrent callers get the exact same in-flight promise, and once teardown
 * succeeds every subsequent caller receives that resolved promise. If an attempt rejects, the
 * cache entry is cleared before rejecting so a later caller can retry cleanup.
 */
function stopProcess(
  child: ChildProcess,
  groupKnownGone: () => boolean,
  terminateImpl: (child: ChildProcess, groupKnownGone: () => boolean) => Promise<void> = terminate,
): Promise<void> {
  let p = stopping.get(child);
  if (!p) {
    let raw: Promise<void>;
    try {
      raw = terminateImpl(child, groupKnownGone);
    } catch (err) {
      raw = Promise.reject(err);
    }
    const attempt: Promise<void> = raw.catch((err) => {
      if (stopping.get(child) === attempt) {
        stopping.delete(child);
      }
      throw err;
    });
    stopping.set(child, attempt);
    p = attempt;
  }
  return p;
}

/**
 * Generic pluggable command tunnel adapter so any CLI tunnel tool (ngrok, bore,
 * localhost.run, tailscale funnel, corporate tunnel) works without modifying peekfeed.
 */
export class CommandTunnelAdapter implements StreamTransportAdapter {
  readonly mode = "local_tunnel" as const;
  private readonly options: CommandTunnelOptions;

  constructor(options: CommandTunnelOptions) {
    if (!options.commandTemplate.trim()) {
      throw new Error("commandTemplate is required");
    }
    this.options = options;
  }

  async start(params: {
    localPort: number;
    streamId: string;
    signal?: AbortSignal;
    onPendingHandle?: (handle: PendingTransportHandle) => void | Promise<void>;
  }): Promise<TransportHandle> {
    if (
      !Number.isInteger(params.localPort) ||
      params.localPort < 1 ||
      params.localPort > 65535
    ) {
      throw new Error("Invalid localPort for command tunnel: expected an integer in 1..65535");
    }
    if (
      typeof params.streamId !== "string" ||
      params.streamId.length === 0 ||
      params.streamId.length > MAX_STREAM_ID_LENGTH ||
      !SAFE_STREAM_ID_RE.test(params.streamId)
    ) {
      throw new Error(
        `Invalid streamId for command tunnel: must be 1..${MAX_STREAM_ID_LENGTH} characters matching /^[A-Za-z0-9._][A-Za-z0-9._-]*$/ (cannot start with '-')`,
      );
    }
    if (params.signal?.aborted) {
      throw new Error("Tunnel startup aborted");
    }

    const command = this.options.commandTemplate
      .replaceAll("{port}", String(params.localPort))
      .replaceAll("{streamId}", params.streamId);
    const urlPattern = this.options.urlPattern ?? GENERIC_HTTPS_URL_RE;
    const timeoutMs = this.options.startupTimeoutMs ?? 20_000;
    const spawnFn = this.options.spawnImpl ?? spawn;
    const killFn = this.options.killImpl ?? process.kill;
    const effectiveIsWindows = this.options.isWindows ?? IS_WINDOWS;
    const usePosixSupervisor = !effectiveIsWindows && !this.options.spawnImpl;
    const useWindowsJobSupervisor =
      this.options.useWindowsJobSupervisor ??
      (effectiveIsWindows && !this.options.spawnImpl && !this.options.createWindowsTreeHandle);

    const windowsSupervisorToken = useWindowsJobSupervisor
      ? randomBytes(16).toString("hex")
      : "";
    const windowsSupervisorState: WindowsSupervisorState = {
      outcome: null,
      childExitCode: null,
    };

    const child = usePosixSupervisor
      ? spawnFn("/bin/sh", ["-c", POSIX_SUPERVISOR_SCRIPT, "_", command], {
          detached: true,
          windowsHide: true,
          stdio: ["pipe", "pipe", "pipe", "pipe", "pipe"],
        })
      : useWindowsJobSupervisor
        ? spawnFn(
            resolveWindowsPowerShellPath(),
            ["-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command", WINDOWS_JOB_SUPERVISOR_SCRIPT],
            {
              detached: false,
              windowsHide: true,
              stdio: ["pipe", "pipe", "pipe"],
              env: {
                ...process.env,
                PEEKFEED_TUNNEL_CMD_B64: Buffer.from(command, "utf8").toString("base64"),
                PEEKFEED_KILL_WAIT_MS: String(this.options.killWaitMs ?? KILL_WAIT_MS),
                PEEKFEED_SUPERVISOR_TOKEN: windowsSupervisorToken,
              },
            },
          )
        : spawnFn(command, {
            shell: true,
            // POSIX: own process group so close()/failure can signal the shell AND its children.
            detached: !effectiveIsWindows,
            windowsHide: true,
            stdio: ["ignore", "pipe", "pipe"],
          });

    const windowsTree: WindowsProcessTreeHandle | undefined = this.options.createWindowsTreeHandle
      ? this.options.createWindowsTreeHandle(child)
      : useWindowsJobSupervisor
        ? createWindowsJobSupervisorHandle(
            child,
            this.options.killWaitMs ?? KILL_WAIT_MS,
            windowsSupervisorState,
          )
        : undefined;
    if (useWindowsJobSupervisor) {
      child.stdin?.on("error", () => {
        // Ignore broken-pipe errors if the Windows Job supervisor exits early.
      });
    }

    let groupGone = false;
    const groupKnownGone = () => groupGone;

    // POSIX supervisor tracking: fd 3 reports inner-shell exit code; fd 4 stays open until
    // the inner shell and all descendants inheriting fd 4 have exited.
    let innerExited = false;
    let innerExitCode: number | null = null;
    let descendantPipeClosed = false;
    const innerExitWaiters = new Set<() => void>();
    const descendantPipeWaiters = new Set<() => void>();
    let onInnerEarlyExit: ((code: number | null) => void) | undefined;

    if (usePosixSupervisor) {
      child.stdin?.on("error", () => {
        // Ignore broken-pipe errors if the supervisor exits unexpectedly.
      });
      const exitPipe = child.stdio[3] as NodeJS.ReadableStream | null | undefined;
      const sentinelPipe = child.stdio[4] as NodeJS.ReadableStream | null | undefined;

      if (exitPipe) {
        let exitCodeBuf = "";
        exitPipe.on("error", () => {
          // ignore
        });
        exitPipe.on("data", (chunk: Buffer | string) => {
          exitCodeBuf += typeof chunk === "string" ? chunk : chunk.toString("utf8");
        });
        const markInnerExited = () => {
          if (innerExited) return;
          innerExited = true;
          const parsed = Number.parseInt(exitCodeBuf.trim(), 10);
          innerExitCode = Number.isFinite(parsed) ? parsed : null;
          for (const notify of innerExitWaiters) notify();
          innerExitWaiters.clear();
          onInnerEarlyExit?.(innerExitCode);
        };
        exitPipe.once("end", markInnerExited);
        exitPipe.once("close", markInnerExited);
      } else {
        innerExited = true;
      }

      if (sentinelPipe) {
        sentinelPipe.on("error", () => {
          // ignore
        });
        const markDescendantsClosed = () => {
          if (descendantPipeClosed) return;
          descendantPipeClosed = true;
          for (const notify of descendantPipeWaiters) notify();
          descendantPipeWaiters.clear();
        };
        sentinelPipe.once("end", markDescendantsClosed);
        sentinelPipe.once("close", markDescendantsClosed);
        sentinelPipe.resume();
      } else {
        descendantPipeClosed = true;
      }
    } else {
      child.once("exit", () => {
        if (!effectiveIsWindows && child.pid !== undefined) {
          try {
            if (!signalGroup(child.pid, 0, killFn)) {
              groupGone = true;
            }
          } catch {
            // EPERM or other error is NOT proof that the group is gone.
          }
        }
      });
    }

    const waitForConditionsOrExit = (
      isDone: () => boolean,
      waiterSets: ReadonlyArray<Set<() => void>>,
      timeoutMs: number,
    ): Promise<void> =>
      new Promise((resolveDone) => {
        if (isDone() || child.exitCode !== null || child.signalCode) {
          resolveDone();
          return;
        }
        const cleanup = () => {
          clearTimeout(timer);
          for (const waiters of waiterSets) {
            waiters.delete(check);
          }
          child.off?.("exit", onExit);
        };
        const onExit = () => {
          cleanup();
          resolveDone();
        };
        const check = () => {
          if (isDone() || child.exitCode !== null || child.signalCode) {
            cleanup();
            resolveDone();
          }
        };
        const timer = setTimeout(onExit, timeoutMs);
        for (const waiters of waiterSets) {
          waiters.add(check);
        }
        child.once("exit", onExit);
      });

    const effectiveTerminateImpl =
      this.options.terminateImpl ??
      ((targetChild: ChildProcess, knownGone: () => boolean) => {
        if (!usePosixSupervisor) {
          return terminate(targetChild, knownGone, {
            isWindows: effectiveIsWindows,
            taskkill: this.options.taskkillImpl,
            windowsTree,
            killImpl: killFn,
            termGraceMs: this.options.termGraceMs,
            killWaitMs: this.options.killWaitMs,
          });
        }
        const pipeAlreadyClosed = descendantPipeClosed;
        const innerAlreadyExited = innerExited;
        return terminate(targetChild, knownGone, {
          killImpl: killFn,
          termGraceMs: this.options.termGraceMs,
          killWaitMs: this.options.killWaitMs,
          pinnedPosixSupervisor: true,
          waitForDescendantsGone: async (graceMs: number) => {
            if (!pipeAlreadyClosed || !innerAlreadyExited) {
              await waitForConditionsOrExit(
                () => descendantPipeClosed && innerExited,
                [descendantPipeWaiters, innerExitWaiters],
                graceMs,
              );
            } else {
              await waitForExit(targetChild, Math.min(PINNED_IDLE_GRACE_MS, graceMs));
            }
            if (
              !innerExited &&
              targetChild.pid !== undefined &&
              targetChild.exitCode === null &&
              !targetChild.signalCode
            ) {
              // Inner shell ignored SIGTERM; ask the supervisor to SIGKILL and reap its direct
              // children (inner shell + EOF watcher) before terminate() kills the supervisor so
              // no un-reaped watcher/shell zombies linger under a non-reaping PID 1.
              try {
                killFn(targetChild.pid, "SIGUSR1");
              } catch {
                // Best-effort pre-reap; authoritative SIGKILL -pgid runs next in terminate().
              }
              await waitForConditionsOrExit(
                () => innerExited,
                [innerExitWaiters],
                Math.min(this.options.killWaitMs ?? KILL_WAIT_MS, 250),
              );
            }
          },
        });
      });

    const closeTransport = () => stopProcess(child, groupKnownGone, effectiveTerminateImpl);
    const pendingHandle: PendingTransportHandle = { close: closeTransport };

    const toError = (err: unknown): Error =>
      err instanceof Error ? err : new Error(String(err));

    const buildTeardownFailureError = (
      causeErr: Error,
      teardownErr: unknown,
    ): TransportErrorWithPendingHandle => {
      const teardownMessage =
        teardownErr instanceof Error ? teardownErr.message : String(teardownErr);
      const combined = new Error(`${causeErr.message}\n${teardownMessage}`, {
        cause: causeErr,
      }) as TransportErrorWithPendingHandle;
      combined.pendingHandle = pendingHandle;
      combined.teardownError = teardownErr;
      return combined;
    };

    const publicUrl = await new Promise<string>((resolveUrl, rejectUrl) => {
      let settled = false;
      let startupDetached = false;
      let registrationPending = false;
      let pendingResolvedUrl: string | undefined;
      let stdoutEnded = !child.stdout;
      let stderrEnded = !child.stderr;
      let earlyExitTimer: ReturnType<typeof setTimeout> | undefined;
      let pendingInnerExitCode: number | null | undefined;
      let pendingWinExitCode: number | null | undefined;
      let forwardWinStderrText: ((text: string) => void) | undefined;
      let forwardWinStderrEnd: (() => void) | undefined;
      let onWindowsControlUpdate: (() => void) | undefined;

      const createStreamScanner = () => {
        const decoder = new StringDecoder("utf8");
        const diagnosticLogs = createDiagnosticLogBuffer();
        let pending = "";
        let discardUntilDelimiter = false;

        const emitPendingToken = (): boolean => {
          if (!pending) return false;
          const token = pending;
          pending = "";
          const validUrl = extractValidatedTunnelUrl(token, urlPattern);
          if (validUrl) {
            finish(null, validUrl);
            return true;
          }
          return false;
        };

        const consumeText = (text: string, flushRemaining: boolean) => {
          if (settled || startupDetached) return;
          if (text) {
            diagnosticLogs.append(text);
          }
          if (pendingResolvedUrl !== undefined) {
            return;
          }

          for (let i = 0; i < text.length; i += 1) {
            if (settled || startupDetached || pendingResolvedUrl !== undefined) return;
            const ch = text[i]!;

            if (isHardDelimiterChar(ch)) {
              if (discardUntilDelimiter) {
                discardUntilDelimiter = false;
                pending = "";
              } else if (emitPendingToken()) {
                return;
              }
              continue;
            }

            if (discardUntilDelimiter) {
              continue;
            }

            pending += ch;
            if (pending.length > MAX_PENDING_TOKEN_CHARS) {
              const schemeMatch = /https?:\/\//i.exec(pending);
              if (schemeMatch) {
                const keepFrom = Math.max(0, schemeMatch.index - 8);
                const urlTail = pending.slice(keepFrom);
                if (urlTail.length > MAX_PENDING_TOKEN_CHARS) {
                  discardUntilDelimiter = true;
                  pending = "";
                } else {
                  pending = urlTail;
                }
              } else {
                // Keep enough tail to preserve any partial scheme prefix and quote/wrapper prefix.
                pending = pending.slice(-16);
              }
            }
          }

          if (flushRemaining && !settled && !startupDetached && pendingResolvedUrl === undefined) {
            // Never flush unfinished (non-newline-terminated) diagnostic lines on stream EOF.
            if (discardUntilDelimiter) {
              discardUntilDelimiter = false;
              pending = "";
            } else {
              emitPendingToken();
            }
          }
        };

        return {
          onData: (chunk: Buffer | string) => {
            const text = typeof chunk === "string" ? chunk : decoder.write(chunk);
            if (text) consumeText(text, false);
          },
          onEnd: () => {
            const remaining = decoder.end();
            consumeText(remaining, true);
          },
          consumeText,
          getSanitizedLogs: () => diagnosticLogs.getSanitized(),
        };
      };

      const stdoutScanner = createStreamScanner();
      const stderrScanner = createStreamScanner();
      const getDiagnosticOutput = () =>
        [stdoutScanner.getSanitizedLogs(), stderrScanner.getSanitizedLogs()]
          .filter((part) => part.length > 0)
          .join("\n");

      const reportEarlyExit = (code: number | null) => {
        finish(
          new Error(
            `Tunnel command exited early (code=${code ?? "null"}). Output:\n${getDiagnosticOutput()}`,
          ),
        );
      };

      const maybeFinishPendingInnerExit = () => {
        if (settled || startupDetached || pendingInnerExitCode === undefined) return;
        if (stdoutEnded && stderrEnded) {
          const code = pendingInnerExitCode;
          pendingInnerExitCode = undefined;
          reportEarlyExit(code);
        }
      };

      const maybeFinishPendingWinExit = () => {
        if (settled || startupDetached || pendingWinExitCode === undefined) return;
        if (
          windowsSupervisorState.childExitCode !== null ||
          windowsSupervisorState.outcome === "unconfirmed_orphan" ||
          windowsSupervisorState.outcome === "unconfirmed_active" ||
          stderrEnded
        ) {
          const fallbackCode = pendingWinExitCode;
          pendingWinExitCode = undefined;
          reportEarlyExit(windowsSupervisorState.childExitCode ?? fallbackCode);
        }
      };

      const onStdoutEnd = () => {
        stdoutEnded = true;
        stdoutScanner.onEnd();
        maybeFinishPendingInnerExit();
      };

      const onStderrEnd = () => {
        stderrEnded = true;
        if (useWindowsJobSupervisor) {
          stderrScanner.consumeText("", true);
          maybeFinishPendingWinExit();
        } else {
          stderrScanner.onEnd();
        }
        maybeFinishPendingInnerExit();
      };

      const ignoreLateChildError = () => {
        // Prevent late spawn errors emitted during teardown from crashing as unhandled events.
      };

      const onAbort = () => {
        finish(new Error("Tunnel startup aborted"));
      };

      const onChildError = (err: Error) => {
        finish(err);
      };

      const onChildExit = (code: number | null) => {
        if (useWindowsJobSupervisor) {
          if (
            windowsSupervisorState.childExitCode !== null ||
            windowsSupervisorState.outcome === "unconfirmed_orphan" ||
            windowsSupervisorState.outcome === "unconfirmed_active" ||
            stderrEnded
          ) {
            reportEarlyExit(windowsSupervisorState.childExitCode ?? code);
            return;
          }
          pendingWinExitCode = code;
          earlyExitTimer = setTimeout(() => {
            if (!settled && !startupDetached && pendingWinExitCode !== undefined) {
              const fallbackCode = pendingWinExitCode;
              pendingWinExitCode = undefined;
              reportEarlyExit(windowsSupervisorState.childExitCode ?? fallbackCode);
            }
          }, EARLY_EXIT_DRAIN_MS);
          return;
        }
        reportEarlyExit(code);
      };

      const detachStartupListeners = () => {
        if (startupDetached) return;
        startupDetached = true;
        clearTimeout(timer);
        if (earlyExitTimer) {
          clearTimeout(earlyExitTimer);
          earlyExitTimer = undefined;
        }
        onInnerEarlyExit = undefined;
        onWindowsControlUpdate = undefined;
        forwardWinStderrText = undefined;
        forwardWinStderrEnd = undefined;
        params.signal?.removeEventListener("abort", onAbort);
        child.stdout?.off("data", stdoutScanner.onData);
        child.stdout?.off("end", onStdoutEnd);
        if (!useWindowsJobSupervisor) {
          child.stderr?.off("data", stderrScanner.onData);
          child.stderr?.off("end", onStderrEnd);
        }
        child.off("exit", onChildExit);
        child.on("error", ignoreLateChildError);
        child.off("error", onChildError);
      };

      const completeSuccess = (url: string) => {
        if (settled) return;
        settled = true;
        detachStartupListeners();
        child.off("error", ignoreLateChildError);
        // Keep stdio draining so long-lived tunnel processes cannot block on full pipe buffers.
        child.stdout?.resume();
        child.stderr?.resume();
        if (usePosixSupervisor) {
          (child.stdio[3] as NodeJS.ReadableStream | null | undefined)?.resume?.();
          child.unref?.();
        }
        resolveUrl(url);
      };

      const finish = (err: Error | null, url?: string) => {
        if (settled) return;
        if (err) {
          settled = true;
          detachStartupListeners();
          // Finish teardown BEFORE rejecting so callers never observe failure while the tunnel lives.
          void closeTransport().then(
            () => rejectUrl(err),
            (teardownErr) => rejectUrl(buildTeardownFailureError(err, teardownErr)),
          );
        } else if (registrationPending) {
          if (pendingResolvedUrl === undefined) {
            pendingResolvedUrl = url!;
          }
        } else {
          completeSuccess(url!);
        }
      };

      const timer = setTimeout(() => {
        const waitingFor =
          pendingResolvedUrl !== undefined ? "tunnel handle registration" : "tunnel URL";
        finish(
          new Error(
            `Timed out after ${timeoutMs}ms waiting for ${waitingFor}. Output:\n${getDiagnosticOutput()}`,
          ),
        );
      }, timeoutMs);

      child.once("error", onChildError);
      child.once("exit", onChildExit);

      if (params.onPendingHandle) {
        let regResult: unknown;
        try {
          regResult = params.onPendingHandle(pendingHandle);
        } catch (regErr) {
          finish(toError(regErr));
          return;
        }
        if (
          regResult !== null &&
          (typeof regResult === "object" || typeof regResult === "function") &&
          typeof (regResult as PromiseLike<unknown>).then === "function"
        ) {
          registrationPending = true;
          Promise.resolve(regResult).then(
            () => {
              registrationPending = false;
              if (settled) return;
              if (params.signal?.aborted) {
                onAbort();
                return;
              }
              if (child.exitCode !== null || child.signalCode !== null) {
                reportEarlyExit(
                  useWindowsJobSupervisor
                    ? (windowsSupervisorState.childExitCode ?? child.exitCode)
                    : child.exitCode,
                );
                return;
              }
              if (usePosixSupervisor && (innerExited || pendingInnerExitCode !== undefined)) {
                reportEarlyExit(pendingInnerExitCode ?? innerExitCode);
                return;
              }
              if (pendingResolvedUrl !== undefined) {
                completeSuccess(pendingResolvedUrl);
              }
            },
            (regErr) => {
              registrationPending = false;
              finish(toError(regErr));
            },
          );
        }
      }

      if (usePosixSupervisor) {
        onInnerEarlyExit = (code: number | null) => {
          if (settled || startupDetached) return;
          pendingInnerExitCode = code;
          if (stdoutEnded && stderrEnded) {
            maybeFinishPendingInnerExit();
            return;
          }
          // Give buffered stdout/stderr from the exited inner shell a brief window to flush
          // before failing startup (a surviving background child may keep stdout/stderr open).
          earlyExitTimer = setTimeout(() => {
            if (!settled && !startupDetached && pendingInnerExitCode !== undefined) {
              const exitCode = pendingInnerExitCode;
              pendingInnerExitCode = undefined;
              reportEarlyExit(exitCode);
            }
          }, EARLY_EXIT_DRAIN_MS);
        };
        if (innerExited) {
          onInnerEarlyExit(innerExitCode);
        }
      }

      if (params.signal) {
        if (params.signal.aborted) {
          onAbort();
          return;
        }
        params.signal.addEventListener("abort", onAbort, { once: true });
      }

      child.stdout?.on("data", stdoutScanner.onData);
      child.stdout?.once("end", onStdoutEnd);
      if (useWindowsJobSupervisor && child.stderr) {
        const ctrlPrefix = `${WINDOWS_SUPERVISOR_CTRL_PREFIX}${windowsSupervisorToken}:`;
        const winStderrDecoder = new StringDecoder("utf8");
        let pendingCtrlBuf = "";

        const tryConsumeWinControlLine = (rawLine: string): boolean => {
          const line = rawLine.endsWith("\r") ? rawLine.slice(0, -1) : rawLine;
          if (!line.startsWith(ctrlPrefix)) {
            return false;
          }
          const payload = line.slice(ctrlPrefix.length);
          if (payload.startsWith("CHILD_EXITED:")) {
            const parsed = Number.parseInt(payload.slice("CHILD_EXITED:".length).trim(), 10);
            windowsSupervisorState.outcome = "confirmed_empty";
            if (Number.isFinite(parsed)) {
              windowsSupervisorState.childExitCode = parsed;
            }
          } else if (payload === "TERMINATED_EMPTY") {
            windowsSupervisorState.outcome = "confirmed_empty";
          } else if (payload === "SETUP_FAILED") {
            windowsSupervisorState.outcome = "setup_failed";
          } else if (payload === "UNCONFIRMED_ORPHAN") {
            windowsSupervisorState.outcome = "unconfirmed_orphan";
          } else if (payload === "UNCONFIRMED_ACTIVE") {
            windowsSupervisorState.outcome = "unconfirmed_active";
          }
          onWindowsControlUpdate?.();
          return true;
        };

        const processWinStderrText = (text: string, flush: boolean) => {
          let combined = pendingCtrlBuf + text;
          pendingCtrlBuf = "";
          let start = 0;
          while (true) {
            const nl = combined.indexOf("\n", start);
            if (nl === -1) break;
            const line = combined.slice(start, nl);
            start = nl + 1;
            if (!tryConsumeWinControlLine(line)) {
              forwardWinStderrText?.(`${line}\n`);
            }
          }
          const rest = combined.slice(start);
          if (rest) {
            if (flush) {
              if (!tryConsumeWinControlLine(rest)) {
                forwardWinStderrText?.(rest);
              }
            } else if (
              ctrlPrefix.startsWith(rest) ||
              rest.startsWith(ctrlPrefix)
            ) {
              pendingCtrlBuf = rest;
            } else {
              forwardWinStderrText?.(rest);
            }
          }
        };

        forwardWinStderrText = (text) => stderrScanner.consumeText(text, false);
        forwardWinStderrEnd = onStderrEnd;
        onWindowsControlUpdate = maybeFinishPendingWinExit;

        child.stderr.on("data", (chunk: Buffer | string) => {
          const text = typeof chunk === "string" ? chunk : winStderrDecoder.write(chunk);
          if (text) {
            processWinStderrText(text, false);
          }
        });
        child.stderr.once("end", () => {
          const remaining = winStderrDecoder.end();
          processWinStderrText(remaining, true);
          forwardWinStderrEnd?.();
        });
      } else {
        child.stderr?.on("data", stderrScanner.onData);
        child.stderr?.once("end", onStderrEnd);
      }
    });

    return {
      mode: "local_tunnel",
      publicUrl,
      // Not `async`: concurrent callers share the in-flight promise, succeeded teardowns stay cached,
      // and failed attempts clear the cache in stopProcess() so subsequent close() calls can retry.
      close: closeTransport,
    };
  }
}
