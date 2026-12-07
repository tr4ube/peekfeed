import { scrubSecretsAndPii } from "../security/scrubber.ts";

const URL_AUTHORITY_CREDENTIALS_RE = /([a-z][a-z0-9+.-]*:\/\/)[^\s"<>`\x00-\x1f\x7f/?#]*@/gi;
// Redact incomplete/unterminated URL authorities containing userinfo (e.g. "https://user:pass" paused before "@host")
// while leaving normal host:port and IPv6 literals intact.
export const INCOMPLETE_URL_CREDENTIALS_RE =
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
export const COMMENT_ONLY_LINE_RE = /^[ \t]*#/;
export const YAML_BLOCK_SCALAR_INDICATOR_ONLY_RE =
  /^[|>](?:[+-][1-9]|[1-9][+-]|[+-]|[1-9])?[ \t]*(?:#.*)?$/;
export const YAML_BLOCK_SCALAR_AFTER_COLON_RE =
  /^[ \t]*(?:(?:!<[^>\s]+>[ \t]*|(?:![^\s,\[\]{}<>]*|&[^\s,\[\]{}]+)[ \t]+){0,2})[|>](?:[+-][1-9]|[1-9][+-]|[+-]|[1-9])?[ \t]*(?:#.*)?$/;
export const YAML_PROPERTY_ONLY_AFTER_COLON_RE =
  /^[ \t]*(?:(?:!<[^>\s]+>|![^\s,\[\]{}<>]*|&[^\s,\[\]{}]+)(?:[ \t]+(?:!<[^>\s]+>|![^\s,\[\]{}<>]*|&[^\s,\[\]{}]+))?)?[ \t]*(?:#.*)?$/;
export const YAML_PROPERTY_ONLY_LINE_RE =
  /^[ \t]*(?:!<[^>\s]+>|![^\s,\[\]{}<>]*|&[^\s,\[\]{}]+)(?:[ \t]+(?:!<[^>\s]+>|![^\s,\[\]{}<>]*|&[^\s,\[\]{}]+))?[ \t]*(?:#.*)?$/;
const YAML_EXPLICIT_Q_PREFIX_RE = /^([ \t]*(?:(?:-[ \t]+)|(?::[ \t]+))*|\{[ \t]*)\?(?=$|[ \t])/;
const PRIVATE_KEY_BEGIN_RE = /-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----/;
const PRIVATE_KEY_END_RE = /-----END [A-Z0-9 ]*PRIVATE KEY-----/;
const MAX_DIAGNOSTIC_LOG_CHARS = 4_000;
const MAX_PENDING_LOG_LINE_CHARS = 16_384;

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

export function isJsonKeyStartAt(line: string, index: number): boolean {
  JSON_KEY_AT_RE.lastIndex = index;
  return JSON_KEY_AT_RE.test(line);
}

export function findUnescapedQuote(line: string, start: number, quote: '"' | "'"): number {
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

export function findQuotedSecretOpenEndingAt(line: string, quoteIdx: number, quote: '"' | "'"): number {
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

export interface PendingFoldedKeyState {
  decoded: string;
  mode: "explicit" | "mapping";
  indent: number;
  isFlow: boolean;
}

export function isDiagnosticSecretKeyName(decoded: string): boolean {
  if (!decoded) return false;
  return isSecretKeyTail(
    decoded.length > MAX_KEY_TAIL_CHARS ? decoded.slice(-MAX_KEY_TAIL_CHARS) : decoded,
    decoded.length > MAX_KEY_TAIL_CHARS,
  );
}

export function scanDiagnosticDoubleQuotedKeyFragment(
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

export function skipDiagnosticYamlProperties(line: string, start: number): number {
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

export function parseDiagnosticYamlSecretKeyAt(line: string, start: number): number {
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

export function advanceDiagnosticYamlFlowDepth(line: string, initialDepth: number): number {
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

export function detectExplicitYamlKeyLine(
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

export function detectDiagnosticYamlSecretMappingLine(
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

export interface DiagnosticMultilineState {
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
export function createOverflowLineTracker(initial: DiagnosticMultilineState) {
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
