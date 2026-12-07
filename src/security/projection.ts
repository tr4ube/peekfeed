import { createHmac, randomBytes, randomUUID } from "node:crypto";
import {
  DEFAULT_DISCLOSURE_CONFIG,
  type DisclosureConfig,
  type EventSpeaker,
  type ProjectedAttachment,
  type ProjectedStreamEvent,
  type RawAgentEvent,
  type RawFileChangeEvent,
  type RedactionCategory,
  type RedactionReport,
  type SpeakerKind,
  type SubagentStatus,
} from "../core/model.ts";
import {
  collectBlocklistBaseDirs,
  PathSourceBlocklist,
  type BlocklistOptions,
} from "./blocklist.ts";
import { EnvLiteralMasker } from "./env-masker.ts";
import { scrubSecretsAndPii } from "./scrubber.ts";

export interface RedactionPipelineOptions {
  envLiterals?: readonly string[];
  blocklist?: BlocklistOptions;
  redactHighEntropy?: boolean;
  workspaceRoot?: string;
}

export type DropReason =
  | "blocked_path"
  | "blocked_source"
  | "disclosure_activity_only"
  | "disclosure_chat_only";

export type ProjectionResult =
  | { status: "emitted"; event: ProjectedStreamEvent }
  | { status: "dropped"; reason: DropReason };

class RedactionAccumulator {
  count = 0;
  readonly categories = new Set<RedactionCategory>();

  add(category: RedactionCategory, n = 1): void {
    if (n > 0) {
      this.count += n;
      this.categories.add(category);
    }
  }

  merge(count: number, categories: readonly RedactionCategory[]): void {
    this.count += count;
    for (const c of categories) {
      this.categories.add(c);
    }
  }

  toReport(): RedactionReport {
    return {
      count: this.count,
      categories: Array.from(this.categories),
    };
  }
}

const MAX_ATTACHMENTS_PER_EVENT = 16;
const MAX_ATTACHMENT_BYTES = 4 * 1024 * 1024;
const MAX_SUBAGENT_SUMMARY_CHARS = 220;
const REDACTION_TOKEN_RE = /\[REDACTED(?::[A-Z0-9_]+)?\]/g;
const REDACTION_TOKEN_CATEGORY: Readonly<Record<string, RedactionCategory>> = {
  "[REDACTED:ENV]": "env_literal",
  "[REDACTED:PRIVATE_KEY]": "private_key",
  "[REDACTED:CREDENTIALS]": "connection_string",
  "[REDACTED:BEARER]": "bearer_token",
  "[REDACTED:JWT]": "jwt",
  "[REDACTED:API_KEY]": "api_key",
  "[REDACTED:SECRET]": "secret_field",
  "[REDACTED:PATH]": "local_path",
  "[REDACTED:EMAIL]": "pii_email",
  "[REDACTED:PHONE]": "pii_phone",
  "[REDACTED:HIGH_ENTROPY]": "high_entropy",
};
const FALLBACK_MIME_TYPE = "application/octet-stream";
const RFC6838_MIME_RE =
  /^[a-zA-Z0-9][a-zA-Z0-9!#$&^_.+-]{0,126}\/[a-zA-Z0-9][a-zA-Z0-9!#$&^_.+-]{0,126}$/;

const VALID_CHANGE_TYPES = new Set<RawFileChangeEvent["changeType"]>([
  "create",
  "modify",
  "delete",
  "rename",
]);
const VALID_SPEAKER_KINDS = new Set<SpeakerKind>([
  "human",
  "agent",
  "bot",
  "subagent",
]);
const VALID_ATTACHMENT_KINDS = new Set<ProjectedAttachment["kind"]>([
  "image",
  "file",
]);
const VALID_SUBAGENT_STATUSES = new Set<SubagentStatus>([
  "running",
  "done",
  "failed",
]);
const VALID_ACTIVITY_SUPPRESSED_FIELDS = new Set<"rawStdout" | "rawFileContent">([
  "rawStdout",
  "rawFileContent",
]);
const VALID_FILE_CHANGE_SUPPRESSED_FIELDS = new Set<"rawFileContent">([
  "rawFileContent",
]);
const VALID_REDACTION_CATEGORIES = new Set<RedactionCategory>([
  "env_literal",
  "api_key",
  "bearer_token",
  "jwt",
  "connection_string",
  "private_key",
  "secret_field",
  "high_entropy",
  "pii_email",
  "pii_phone",
  "local_path",
  "blocked_path",
]);

function isPlainObject(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

export function normalizeFileChangeType(value: unknown): RawFileChangeEvent["changeType"] {
  return typeof value === "string" &&
    VALID_CHANGE_TYPES.has(value as RawFileChangeEvent["changeType"])
    ? (value as RawFileChangeEvent["changeType"])
    : "modify";
}

export function normalizeSpeakerKind(value: unknown, fallback: SpeakerKind): SpeakerKind {
  return typeof value === "string" && VALID_SPEAKER_KINDS.has(value as SpeakerKind)
    ? (value as SpeakerKind)
    : fallback;
}

export function normalizeAttachmentKind(value: unknown): ProjectedAttachment["kind"] {
  return typeof value === "string" &&
    VALID_ATTACHMENT_KINDS.has(value as ProjectedAttachment["kind"])
    ? (value as ProjectedAttachment["kind"])
    : "file";
}

export function normalizeSubagentStatus(value: unknown): SubagentStatus {
  return typeof value === "string" && VALID_SUBAGENT_STATUSES.has(value as SubagentStatus)
    ? (value as SubagentStatus)
    : "running";
}

function normalizeSuppressedFields<T extends string>(
  value: unknown,
  allowed: ReadonlySet<T>,
): T[] {
  if (!Array.isArray(value)) {
    return [];
  }
  const normalized: T[] = [];
  for (const entry of value) {
    if (typeof entry === "string" && allowed.has(entry as T) && !normalized.includes(entry as T)) {
      normalized.push(entry as T);
    }
  }
  return normalized;
}

interface FirstLineSpan {
  text: string;
  lineStart: number;
  lineEnd: number;
  eolEnd: number;
}

interface RedactionTokenSpan {
  start: number;
  end: number;
  token: string;
}

function isHighSurrogate(code: number): boolean {
  return code >= 0xd800 && code <= 0xdbff;
}

function isLowSurrogate(code: number): boolean {
  return code >= 0xdc00 && code <= 0xdfff;
}

function isLineBreakChar(ch: string | undefined): boolean {
  return ch === "\n" || ch === "\r" || ch === "\u2028" || ch === "\u2029";
}

function findFirstNonEmptyLineSpan(text: string): FirstLineSpan | undefined {
  let pos = 0;
  while (pos <= text.length) {
    let lineEnd = pos;
    while (lineEnd < text.length && !isLineBreakChar(text[lineEnd])) {
      lineEnd += 1;
    }
    const eolEnd =
      lineEnd >= text.length
        ? text.length
        : text[lineEnd] === "\r" && text[lineEnd + 1] === "\n"
          ? lineEnd + 2
          : lineEnd + 1;
    const trimmed = text.slice(pos, lineEnd).trim();
    if (trimmed.length > 0) {
      return { text: trimmed, lineStart: pos, lineEnd, eolEnd };
    }
    if (lineEnd >= text.length) {
      break;
    }
    pos = eolEnd;
  }
  return undefined;
}

function firstNonEmptyLine(text: string): string | undefined {
  return findFirstNonEmptyLineSpan(text)?.text;
}

function hasRedactionToken(text: string): boolean {
  REDACTION_TOKEN_RE.lastIndex = 0;
  return REDACTION_TOKEN_RE.test(text);
}

function commonPrefixLength(a: string, b: string): number {
  const limit = Math.min(a.length, b.length);
  let i = 0;
  while (i < limit && a.charCodeAt(i) === b.charCodeAt(i)) {
    i += 1;
  }
  return i;
}

function findRedactionTokenCovering(text: string, index: number): RedactionTokenSpan | undefined {
  REDACTION_TOKEN_RE.lastIndex = 0;
  for (
    let match = REDACTION_TOKEN_RE.exec(text);
    match !== null;
    match = REDACTION_TOKEN_RE.exec(text)
  ) {
    const start = match.index;
    const end = start + match[0].length;
    if (start <= index && index < end) {
      return { start, end, token: match[0] };
    }
    if (start > index) {
      break;
    }
  }
  return undefined;
}

function findLastRedactionToken(text: string): RedactionTokenSpan | undefined {
  REDACTION_TOKEN_RE.lastIndex = 0;
  let last: RedactionTokenSpan | undefined;
  for (
    let match = REDACTION_TOKEN_RE.exec(text);
    match !== null;
    match = REDACTION_TOKEN_RE.exec(text)
  ) {
    last = { start: match.index, end: match.index + match[0].length, token: match[0] };
  }
  return last;
}

function truncateSubagentSummary(text: string, maxChars = MAX_SUBAGENT_SUMMARY_CHARS): string {
  if (text.length <= maxChars) {
    return text;
  }
  let cut = Math.max(0, maxChars - 3);
  REDACTION_TOKEN_RE.lastIndex = 0;
  for (let match = REDACTION_TOKEN_RE.exec(text); match !== null; match = REDACTION_TOKEN_RE.exec(text)) {
    const start = match.index;
    const end = start + match[0].length;
    if (start < cut && end > cut) {
      // Never slice through the middle of a [REDACTED:...] placeholder token.
      cut = end;
      break;
    }
    if (start >= cut) {
      break;
    }
  }
  if (cut >= text.length) {
    return text;
  }
  if (cut > 0 && isHighSurrogate(text.charCodeAt(cut - 1)) && isLowSurrogate(text.charCodeAt(cut))) {
    cut -= 1;
  }
  return `${text.slice(0, cut)}...`;
}

function decodeAttachment(encoded: string): Buffer {
  const decoded = Buffer.from(encoded, "base64");
  if (decoded.byteLength === decoded.buffer.byteLength) return decoded;
  // Node may return a slice of a pool or of a much larger allocation for
  // whitespace-heavy base64. Charge the store for exactly what it retains.
  const bytes = Buffer.allocUnsafeSlow(decoded.length);
  decoded.copy(bytes);
  return bytes;
}

export interface ProjectionContext {
  expandedSubagentIds?: ReadonlySet<string>;
  onAttachment?: (attachment: ProjectedAttachment, bytes: Buffer) => void;
}

export type ProjectedIdentifierKind = "event" | "subagent" | "speaker";

export interface RedactProjectedEventOptions {
  /**
   * Optional canonical raw-identifier resolver (e.g. from a session's alias-to-raw map).
   * When provided, identifier redaction hashes the canonical raw identity instead of
   * re-hashing an already-projected identifier.
   */
  resolveRawIdentifier?: (id: string, kind: ProjectedIdentifierKind) => string;
}

export class RedactionPipeline {
  private readonly blocklist: PathSourceBlocklist;
  private readonly envMasker: EnvLiteralMasker;
  private readonly redactHighEntropy: boolean;
  private readonly workspaceRoot?: string;
  private readonly identifierSalt = randomBytes(16);

  constructor(options: RedactionPipelineOptions = {}) {
    this.blocklist = new PathSourceBlocklist(options.blocklist);
    this.envMasker = new EnvLiteralMasker(options.envLiterals);
    this.redactHighEntropy = options.redactHighEntropy ?? true;
    this.workspaceRoot = options.workspaceRoot;
  }

  redactText(
    input: string,
    disclosure: DisclosureConfig = DEFAULT_DISCLOSURE_CONFIG,
    acc?: RedactionAccumulator,
    options?: { standalonePath?: boolean },
  ): string {
    if (typeof input !== "string" || !input) {
      return "";
    }

    // Stage 2: .env literal value masker
    const envMasked = this.envMasker.mask(input);
    if (envMasked.count > 0) {
      acc?.add("env_literal", envMasked.count);
    }

    // Stage 3: Secret & PII pattern / entropy scrubber
    const scrubbed = scrubSecretsAndPii(envMasked.text, {
      redactPii: disclosure.redactPii,
      redactHighEntropy: this.redactHighEntropy,
      workspaceRoot: this.workspaceRoot,
      standalonePath: options?.standalonePath,
    });
    if (scrubbed.count > 0) {
      acc?.merge(scrubbed.count, scrubbed.categories);
    }

    return scrubbed.text;
  }

  redactIdentifier(
    input: string,
    disclosure: DisclosureConfig = DEFAULT_DISCLOSURE_CONFIG,
    acc?: RedactionAccumulator,
  ): string {
    if (typeof input !== "string" || !input) {
      return "";
    }
    const scrubbed = this.redactText(input, disclosure, acc);
    if (scrubbed === input) {
      return input;
    }
    const digest = createHmac("sha256", this.identifierSalt)
      .update(input)
      .digest("hex")
      .slice(0, 8);
    return `${scrubbed}-id${digest}`;
  }

  isBlockedAttachmentPath(filePath: string, baseDirs?: readonly string[]): boolean {
    if (typeof filePath !== "string" || filePath.length === 0 || filePath.includes("\0")) {
      return true;
    }
    const effectiveBaseDirs =
      baseDirs ??
      (this.workspaceRoot && this.workspaceRoot.length > 0 && !this.workspaceRoot.includes("\0")
        ? [this.workspaceRoot]
        : []);
    return this.blocklist.isBlockedResolvedPath(filePath, {
      baseDirs: effectiveBaseDirs,
      failClosedOnUnresolvableSymlink: true,
    });
  }

  sanitizeMimeType(
    input: string,
    disclosure: DisclosureConfig = DEFAULT_DISCLOSURE_CONFIG,
    acc?: RedactionAccumulator,
  ): string {
    if (typeof input !== "string" || !input) {
      return FALLBACK_MIME_TYPE;
    }
    const semiIdx = input.indexOf(";");
    const essence = (semiIdx >= 0 ? input.slice(0, semiIdx) : input).trim();
    if (!RFC6838_MIME_RE.test(essence)) {
      return FALLBACK_MIME_TYPE;
    }
    const scrubbedOriginal = this.redactText(essence, disclosure, acc);
    if (scrubbedOriginal !== essence) {
      return FALLBACK_MIME_TYPE;
    }
    const normalized = essence.toLowerCase();
    if (normalized !== essence) {
      const scrubbedLower = this.redactText(normalized, disclosure, acc);
      if (scrubbedLower !== normalized) {
        return FALLBACK_MIME_TYPE;
      }
    }
    const subtype = normalized.slice(normalized.indexOf("/") + 1);
    if (subtype.startsWith("x-")) {
      const bareExperimental = subtype.slice(2);
      if (bareExperimental && this.redactText(bareExperimental, disclosure, acc) !== bareExperimental) {
        return FALLBACK_MIME_TYPE;
      }
    }
    return normalized;
  }

  checkBlocklist(
    rawEvent: RawAgentEvent,
  ): { blocked: boolean; reason?: "blocked_path" | "blocked_source" } {
    return this.blocklist.checkEvent(rawEvent, { workspaceRoot: this.workspaceRoot });
  }

  private redactSubagentTranscriptFirstLine(
    rawTranscript: string,
    firstSpan: FirstLineSpan,
    disclosure: DisclosureConfig,
    precomputedTranscript: string | undefined,
    acc: RedactionAccumulator,
  ): string | undefined {
    // Single-line transcript: no hidden line 2+ exists, so normal full-text redaction is exact.
    if (firstSpan.lineEnd >= rawTranscript.length) {
      const transcriptAcc = new RedactionAccumulator();
      const fullRedacted =
        precomputedTranscript ?? this.redactText(rawTranscript, disclosure, transcriptAcc);
      const redactedFirstLine = firstNonEmptyLine(fullRedacted);
      if (redactedFirstLine === undefined) {
        return undefined;
      }
      if (precomputedTranscript === undefined && redactedFirstLine !== firstSpan.text) {
        const lineAcc = new RedactionAccumulator();
        this.redactText(firstSpan.text, disclosure, lineAcc);
        if (lineAcc.count > 0) {
          acc.merge(lineAcc.count, Array.from(lineAcc.categories));
        } else {
          acc.merge(transcriptAcc.count, Array.from(transcriptAcc.categories));
        }
      }
      return truncateSubagentSummary(redactedFirstLine);
    }

    const rawHead = rawTranscript.slice(0, firstSpan.lineEnd);
    const rawEol = rawTranscript.slice(firstSpan.lineEnd, firstSpan.eolEnd);
    const rawTail = rawTranscript.slice(firstSpan.eolEnd);

    const headAcc = new RedactionAccumulator();
    const redactedHead = this.redactText(rawHead, disclosure, headAcc);
    const lineOnlySummary = firstNonEmptyLine(redactedHead);
    if (lineOnlySummary === undefined) {
      return undefined;
    }

    const transcriptAcc = new RedactionAccumulator();
    const fullRedacted =
      precomputedTranscript ?? this.redactText(rawTranscript, disclosure, transcriptAcc);

    let envMaskCheck: { crossed: boolean; full: { text: string; count: number } } | undefined;
    const getEnvMaskCheck = (): { crossed: boolean; full: { text: string; count: number } } => {
      if (envMaskCheck === undefined) {
        const envFull = this.envMasker.mask(rawTranscript);
        const envHead = this.envMasker.mask(rawHead);
        const envTail = this.envMasker.mask(rawTail);
        const crossed =
          envFull.text !== `${envHead.text}${rawEol}${envTail.text}` ||
          envFull.count !== envHead.count + envTail.count;
        envMaskCheck = { crossed, full: envFull };
      }
      return envMaskCheck;
    };

    // Fast path: the original first-line separator survived intact immediately after redactedHead.
    // When redactedHead has no [REDACTED:...] token, this proves no redaction crossed lineEnd;
    // when it does, also confirm envMasker did not cross lineEnd (prevents placeholder spoofing).
    const hasPreservedEolAfterHead =
      fullRedacted.startsWith(`${redactedHead}${rawEol}`) &&
      !(rawEol === "\r" && fullRedacted[redactedHead.length + 1] === "\n");
    if (
      hasPreservedEolAfterHead &&
      (!hasRedactionToken(redactedHead) || !getEnvMaskCheck().crossed)
    ) {
      if (precomputedTranscript === undefined && headAcc.count > 0) {
        acc.merge(headAcc.count, Array.from(headAcc.categories));
      }
      return truncateSubagentSummary(lineOnlySummary);
    }

    const fullFirstLine = firstNonEmptyLine(fullRedacted);
    if (fullFirstLine === undefined) {
      return undefined;
    }

    const { crossed: envCrossed, full: envFull } = getEnvMaskCheck();
    const envIsCleanCut = (offset: number): boolean => {
      const left = this.envMasker.mask(rawTranscript.slice(0, offset));
      const right = this.envMasker.mask(rawTranscript.slice(offset));
      return left.text + right.text === envFull.text && left.count + right.count === envFull.count;
    };

    const verifyEnvPrefixBoundary = (prefix: string): boolean => {
      if (!envCrossed || !hasRedactionToken(prefix)) {
        return true;
      }
      const lastTok = findLastRedactionToken(prefix);
      if (lastTok === undefined) {
        return true;
      }
      const literalTail = prefix.slice(lastTok.end);
      if (literalTail.length === 0) {
        return false;
      }
      let searchFrom = firstSpan.lineStart;
      let checked = 0;
      while (searchFrom <= rawHead.length - literalTail.length && checked < 16) {
        const idx = rawHead.indexOf(literalTail, searchFrom);
        if (idx === -1) {
          break;
        }
        checked += 1;
        const splitOffset = idx + literalTail.length;
        if (envIsCleanCut(splitOffset)) {
          const leftRedacted = this.redactText(rawTranscript.slice(0, splitOffset), disclosure);
          if (leftRedacted.trimStart() === prefix) {
            return true;
          }
        }
        searchFrom = idx + 1;
      }
      return false;
    };

    const lcp = commonPrefixLength(lineOnlySummary, fullFirstLine);
    let safeSummary: string | undefined;
    let crossingToken: string | undefined;
    let prefixHadRedactions = false;

    if (lcp < lineOnlySummary.length) {
      // A multiline redaction started on line 1 and swallowed lineEnd into line 2+: keep only
      // the verified line-1 prefix and the crossing [REDACTED:...] token, clipping strictly at
      // lineEnd so zero characters from line 2+ ever appear in summary.
      const tok = findRedactionTokenCovering(fullFirstLine, lcp);
      if (tok !== undefined) {
        const prefix = fullFirstLine.slice(0, tok.start);
        if (verifyEnvPrefixBoundary(prefix)) {
          safeSummary = fullFirstLine.slice(0, tok.end).trim();
          crossingToken = tok.token;
          prefixHadRedactions = hasRedactionToken(prefix);
        }
      }
    } else {
      // fullFirstLine begins with all of lineOnlySummary.
      const trailingOnFull = fullFirstLine.slice(lineOnlySummary.length);
      const trimEnd =
        firstSpan.lineStart +
        rawTranscript.slice(firstSpan.lineStart, firstSpan.lineEnd).trimEnd().length;
      const envStartedAtOrAfterLine1 =
        !envCrossed ||
        envIsCleanCut(firstSpan.lineEnd) ||
        (trimEnd < firstSpan.lineEnd && envIsCleanCut(trimEnd));

      if (envStartedAtOrAfterLine1 && /^\s*\[REDACTED(?::[A-Z0-9_]+)?\]/.test(trailingOnFull)) {
        // Crossing redaction started at lineEnd (or trailing whitespace after line 1);
        // lineOnlySummary is untouched and contains zero characters from line 2+.
        safeSummary = lineOnlySummary;
      } else {
        const lastTok = findLastRedactionToken(lineOnlySummary);
        if (lastTok !== undefined && lastTok.end === lineOnlySummary.length) {
          const prefixBeforeLastTok = lineOnlySummary.slice(0, lastTok.start);
          if (verifyEnvPrefixBoundary(prefixBeforeLastTok)) {
            safeSummary = lineOnlySummary;
            crossingToken = lastTok.token;
            prefixHadRedactions = true;
          }
        }
      }
    }

    if (safeSummary === undefined) {
      // Fail closed if the original line-1 boundary cannot be preserved cleanly.
      return undefined;
    }

    if (precomputedTranscript === undefined && safeSummary !== firstSpan.text) {
      if (lcp < lineOnlySummary.length && crossingToken !== undefined) {
        if (prefixHadRedactions && headAcc.count > 0) {
          acc.merge(headAcc.count, Array.from(headAcc.categories));
        }
        const crossingCategory = REDACTION_TOKEN_CATEGORY[crossingToken];
        if (crossingCategory !== undefined) {
          acc.add(crossingCategory, 1);
        } else {
          acc.merge(transcriptAcc.count, Array.from(transcriptAcc.categories));
        }
      } else if (headAcc.count > 0) {
        acc.merge(headAcc.count, Array.from(headAcc.categories));
      } else if (crossingToken !== undefined) {
        const crossingCategory = REDACTION_TOKEN_CATEGORY[crossingToken];
        if (crossingCategory !== undefined) {
          acc.add(crossingCategory, 1);
        } else {
          acc.merge(transcriptAcc.count, Array.from(transcriptAcc.categories));
        }
      } else {
        acc.merge(transcriptAcc.count, Array.from(transcriptAcc.categories));
      }
    }

    return truncateSubagentSummary(safeSummary);
  }

  project(
    rawEvent: RawAgentEvent,
    seq: number,
    disclosure: DisclosureConfig = DEFAULT_DISCLOSURE_CONFIG,
    ctx: ProjectionContext = {},
  ): ProjectionResult {
    // Stage 1: Path & Source Blocklist (checks supplied paths + resolved symlink/realpaths)
    const blockCheck = this.checkBlocklist(rawEvent);
    if (blockCheck.blocked) {
      return { status: "dropped", reason: blockCheck.reason! };
    }

    // Stage 4 (early gate): Enforce the host's disclosure ceiling.
    if (rawEvent.kind === "message" && disclosure.level === "activity_only") {
      return { status: "dropped", reason: "disclosure_activity_only" };
    }
    if (
      disclosure.level === "chat_only" &&
      (rawEvent.kind === "tool_call" ||
        rawEvent.kind === "file_change" ||
        rawEvent.kind === "subagent_event")
    ) {
      return { status: "dropped", reason: "disclosure_chat_only" };
    }

    const eventRepoPath =
      typeof rawEvent.context?.repoPath === "string" &&
      rawEvent.context.repoPath.length > 0 &&
      !rawEvent.context.repoPath.includes("\0")
        ? rawEvent.context.repoPath
        : undefined;
    const baseDirs = collectBlocklistBaseDirs(rawEvent, this.workspaceRoot);
    const acc = new RedactionAccumulator();
    const safeEventId = this.redactIdentifier(
      typeof rawEvent.id === "string" ? rawEvent.id : "",
      disclosure,
      acc,
    );
    const clean = (value: unknown): string | undefined =>
      typeof value === "string" ? this.redactText(value, disclosure, acc) : undefined;
    const cleanStr = (value: unknown, fallback = ""): string =>
      typeof value === "string" ? this.redactText(value, disclosure, acc) : fallback;
    const cleanPath = (filePath: unknown): string => {
      return typeof filePath === "string"
        ? this.redactText(filePath, disclosure, acc, { standalonePath: true })
        : "";
    };

    switch (rawEvent.kind) {
      case "goal_update": {
        return {
          status: "emitted",
          event: {
            seq,
            id: safeEventId,
            ts: rawEvent.ts,
            kind: "goal_update",
            payload: {
              goal: cleanStr(rawEvent.goal),
            },
            redactions: acc.toReport(),
          },
        };
      }

      case "tool_call": {
        const suppressedFields: ("rawStdout" | "rawFileContent")[] = [];
        let rawStdout: string | undefined;
        let rawFileContent: string | undefined;

        if (rawEvent.rawStdout !== undefined) {
          if (disclosure.includeRawStdout) {
            rawStdout = clean(rawEvent.rawStdout);
          } else {
            suppressedFields.push("rawStdout");
          }
        }

        if (rawEvent.rawFileContent !== undefined) {
          if (disclosure.includeRawFileContent) {
            rawFileContent = clean(rawEvent.rawFileContent);
          } else {
            suppressedFields.push("rawFileContent");
          }
        }

        return {
          status: "emitted",
          event: {
            seq,
            id: safeEventId,
            ts: rawEvent.ts,
            kind: "activity",
            payload: {
              toolName: cleanStr(rawEvent.toolName),
              summary: cleanStr(rawEvent.summary),
              filePath: rawEvent.filePath === undefined ? undefined : cleanPath(rawEvent.filePath),
              command: clean(rawEvent.command),
              diffSummary: clean(rawEvent.diffSummary),
              diffPatch: clean(rawEvent.diffPatch),
              rawStdout,
              rawFileContent,
              suppressedFields,
            },
            redactions: acc.toReport(),
          },
        };
      }

      case "file_change": {
        const suppressedFields: ("rawFileContent")[] = [];
        let rawFileContent: string | undefined;

        if (rawEvent.rawFileContent !== undefined) {
          if (disclosure.includeRawFileContent) {
            rawFileContent = clean(rawEvent.rawFileContent);
          } else {
            suppressedFields.push("rawFileContent");
          }
        }

        return {
          status: "emitted",
          event: {
            seq,
            id: safeEventId,
            ts: rawEvent.ts,
            kind: "file_change",
            payload: {
              filePath: cleanPath(rawEvent.filePath),
              changeType: normalizeFileChangeType(rawEvent.changeType),
              diffSummary: clean(rawEvent.diffSummary),
              diffPatch: clean(rawEvent.diffPatch),
              rawFileContent,
              suppressedFields,
            },
            redactions: acc.toReport(),
          },
        };
      }

      case "message": {
        // system / developer already dropped in Stage 1
        const safeRole = rawEvent.role === "user" ? "user" : "assistant";
        const defaultSpeakerName = safeRole === "user" ? "user" : "assistant";
        const defaultSpeakerKind: SpeakerKind = safeRole === "user" ? "human" : "agent";
        const rawSpeaker: unknown = rawEvent.speaker;
        const speaker: EventSpeaker = isPlainObject(rawSpeaker)
          ? {
              name: cleanStr(rawSpeaker.name, defaultSpeakerName),
              kind: normalizeSpeakerKind(rawSpeaker.kind, defaultSpeakerKind),
              id:
                typeof rawSpeaker.id === "string"
                  ? this.redactIdentifier(rawSpeaker.id, disclosure, acc)
                  : undefined,
            }
          : {
              name: defaultSpeakerName,
              kind: defaultSpeakerKind,
            };

        const text = cleanStr(rawEvent.text);
        let attachments: ProjectedAttachment[] | undefined;
        if (Array.isArray(rawEvent.attachments) && rawEvent.attachments.length > 0) {
          const safeAttachments: ProjectedAttachment[] = [];
          const accepted: { attachment: ProjectedAttachment; encoded: string }[] = [];
          for (const att of rawEvent.attachments.slice(0, MAX_ATTACHMENTS_PER_EVENT)) {
            if (!att || typeof att !== "object" || Array.isArray(att)) {
              acc.add("blocked_path");
              continue;
            }
            const attRecord = att as unknown as Record<string, unknown>;
            const rawAttName: unknown = attRecord.name;
            let blockedOrMalformed =
              typeof rawAttName !== "string" ||
              rawAttName.trim().length === 0 ||
              this.blocklist.isBlockedResolvedPath(rawAttName, {
                basePath: eventRepoPath,
                baseDirs,
                failClosedOnUnresolvableSymlink: false,
              });
            if (!blockedOrMalformed) {
              for (const field of ["sourcePath", "filePath", "path"] as const) {
                if (attRecord[field] !== undefined) {
                  const rawAttPath: unknown = attRecord[field];
                  if (
                    typeof rawAttPath !== "string" ||
                    rawAttPath.length === 0 ||
                    rawAttPath.includes("\0") ||
                    this.blocklist.isBlockedResolvedPath(rawAttPath, {
                      basePath: eventRepoPath,
                      baseDirs,
                      failClosedOnUnresolvableSymlink: true,
                    })
                  ) {
                    blockedOrMalformed = true;
                    break;
                  }
                }
              }
            }
            if (blockedOrMalformed) {
              acc.add("blocked_path");
              continue;
            }
            const id = randomUUID();
            const encoded = attRecord.dataBase64;
            // Bound input length first, including padding and ignored base64 characters.
            const withinLimit =
              typeof encoded === "string" &&
              encoded.length > 0 &&
              encoded.length <= 4 * Math.ceil(MAX_ATTACHMENT_BYTES / 3) &&
              Buffer.byteLength(encoded, "base64") <= MAX_ATTACHMENT_BYTES;
            const shared = withinLimit && disclosure.attachmentPolicy === "auto_share";
            const rawSummary =
              typeof attRecord.summary === "string" ? attRecord.summary : attRecord.altText;
            const attachment: ProjectedAttachment = {
              id,
              name: this.redactText(rawAttName as string, disclosure, acc),
              mimeType: this.sanitizeMimeType(
                typeof attRecord.mimeType === "string" ? attRecord.mimeType : "",
                disclosure,
                acc,
              ),
              kind: normalizeAttachmentKind(attRecord.kind),
              summary: clean(rawSummary),
              shared,
              url: shared ? `/api/stream/attachments/${id}` : undefined,
            };
            safeAttachments.push(attachment);
            if (withinLimit && ctx.onAttachment) {
              accepted.push({ attachment, encoded });
            }
          }
          // Decode one at a time after the whole message passes projection.
          for (const { attachment, encoded } of accepted) {
            ctx.onAttachment!(attachment, decodeAttachment(encoded));
          }
          if (safeAttachments.length > 0) {
            attachments = safeAttachments;
          }
        }

        return {
          status: "emitted",
          event: {
            seq,
            id: safeEventId,
            ts: rawEvent.ts,
            kind: "chat",
            payload: {
              role: safeRole,
              speaker,
              text,
              attachments,
            },
            redactions: acc.toReport(),
          },
        };
      }

      case "subagent_event": {
        const safeTouchedFiles: string[] = [];
        if (Array.isArray(rawEvent.touchedFiles)) {
          for (const filePath of rawEvent.touchedFiles) {
            if (
              typeof filePath !== "string" ||
              filePath.length === 0 ||
              filePath.includes("\0") ||
              this.blocklist.isBlockedResolvedPath(filePath, {
                basePath: eventRepoPath,
                baseDirs,
                failClosedOnUnresolvableSymlink: false,
              })
            ) {
              return { status: "dropped", reason: "blocked_path" };
            }
            safeTouchedFiles.push(cleanPath(filePath));
          }
        }

        const rawChildId = typeof rawEvent.childId === "string" ? rawEvent.childId : "";
        const safeChildId = this.redactIdentifier(rawChildId, disclosure, acc);
        const safeParentChildId =
          typeof rawEvent.parentChildId === "string"
            ? this.redactIdentifier(rawEvent.parentChildId, disclosure, acc)
            : undefined;
        const safeParentEventId = this.redactIdentifier(
          typeof rawEvent.parentEventId === "string" ? rawEvent.parentEventId : "",
          disclosure,
          acc,
        );
        const isTrackExpanded =
          disclosure.includeSubagentLogs ||
          (ctx.expandedSubagentIds?.has(rawChildId) ?? false) ||
          (ctx.expandedSubagentIds?.has(safeChildId) ?? false);
        const logsHidden = !isTrackExpanded;
        // Never expose subagent conversation transcripts under activity_only (Logs only).
        const transcript =
          logsHidden || disclosure.level === "activity_only"
            ? undefined
            : clean(rawEvent.rawTranscript);
        const toolLog = logsHidden ? undefined : clean(rawEvent.rawToolLog);

        let summary: string | undefined;
        if (rawEvent.summary !== undefined) {
          const rawFirstLineSpan =
            rawEvent.rawTranscript !== undefined
              ? findFirstNonEmptyLineSpan(rawEvent.rawTranscript)
              : undefined;
          if (rawFirstLineSpan !== undefined && rawEvent.summary === rawFirstLineSpan.text) {
            // Summary matches the first line of rawTranscript: redact in the full transcript
            // context so secrets spanning either line 1's display cutoff or line 1->2 are masked,
            // while strictly preserving the original first-line boundary so zero characters from
            // hidden line 2+ can ever be pulled into the public summary.
            summary = this.redactSubagentTranscriptFirstLine(
              rawEvent.rawTranscript!,
              rawFirstLineSpan,
              disclosure,
              transcript,
              acc,
            );
          } else {
            const redactedSummary = clean(rawEvent.summary);
            summary = redactedSummary === undefined ? undefined : truncateSubagentSummary(redactedSummary);
          }
        }

        return {
          status: "emitted",
          event: {
            seq,
            id: safeEventId,
            ts: rawEvent.ts,
            kind: "subagent_summary",
            payload: {
              parentEventId: safeParentEventId,
              parentChildId: safeParentChildId,
              childId: safeChildId,
              title: cleanStr(rawEvent.title),
              status: normalizeSubagentStatus(rawEvent.status),
              touchedFiles: safeTouchedFiles,
              summary,
              logsHidden,
              transcript,
              toolLog,
            },
            redactions: acc.toReport(),
          },
        };
      }
    }
  }

  redactProjectedEvent(
    event: ProjectedStreamEvent,
    disclosure: DisclosureConfig = DEFAULT_DISCLOSURE_CONFIG,
    options?: RedactProjectedEventOptions,
  ): ProjectedStreamEvent {
    const acc = new RedactionAccumulator();
    const rawRedactions: unknown = event.redactions;
    if (isPlainObject(rawRedactions)) {
      const priorCount =
        typeof rawRedactions.count === "number" &&
        Number.isFinite(rawRedactions.count) &&
        rawRedactions.count > 0
          ? rawRedactions.count
          : 0;
      const priorCategories: RedactionCategory[] = [];
      if (Array.isArray(rawRedactions.categories)) {
        for (const cat of rawRedactions.categories) {
          if (typeof cat === "string" && VALID_REDACTION_CATEGORIES.has(cat as RedactionCategory)) {
            priorCategories.push(cat as RedactionCategory);
          }
        }
      }
      acc.merge(priorCount, priorCategories);
    }
    const redactId = (id: unknown, kind: ProjectedIdentifierKind): string => {
      if (typeof id !== "string" || !id) {
        return "";
      }
      const canonicalRaw = options?.resolveRawIdentifier?.(id, kind) ?? id;
      return this.redactIdentifier(canonicalRaw, disclosure, acc);
    };
    const safeEventId = redactId(event.id, "event");
    const clean = (value: unknown): string | undefined =>
      typeof value === "string" ? this.redactText(value, disclosure, acc) : undefined;
    const cleanStr = (value: unknown, fallback = ""): string =>
      typeof value === "string" ? this.redactText(value, disclosure, acc) : fallback;

    switch (event.kind) {
      case "goal_update":
        return {
          seq: event.seq,
          id: safeEventId,
          ts: event.ts,
          kind: "goal_update",
          payload: {
            goal: cleanStr(event.payload.goal),
          },
          redactions: acc.toReport(),
        };

      case "activity":
        return {
          seq: event.seq,
          id: safeEventId,
          ts: event.ts,
          kind: "activity",
          payload: {
            toolName: cleanStr(event.payload.toolName),
            summary: cleanStr(event.payload.summary),
            filePath: clean(event.payload.filePath),
            command: clean(event.payload.command),
            diffSummary: clean(event.payload.diffSummary),
            diffPatch: clean(event.payload.diffPatch),
            rawStdout: clean(event.payload.rawStdout),
            rawFileContent: clean(event.payload.rawFileContent),
            suppressedFields: normalizeSuppressedFields(
              event.payload.suppressedFields,
              VALID_ACTIVITY_SUPPRESSED_FIELDS,
            ),
          },
          redactions: acc.toReport(),
        };

      case "file_change":
        return {
          seq: event.seq,
          id: safeEventId,
          ts: event.ts,
          kind: "file_change",
          payload: {
            filePath: cleanStr(event.payload.filePath),
            changeType: normalizeFileChangeType(event.payload.changeType),
            diffSummary: clean(event.payload.diffSummary),
            diffPatch: clean(event.payload.diffPatch),
            rawFileContent: clean(event.payload.rawFileContent),
            suppressedFields: normalizeSuppressedFields(
              event.payload.suppressedFields,
              VALID_FILE_CHANGE_SUPPRESSED_FIELDS,
            ),
          },
          redactions: acc.toReport(),
        };

      case "chat": {
        const safeRole = event.payload.role === "user" ? "user" : "assistant";
        const defaultSpeakerName = safeRole === "user" ? "user" : "assistant";
        const defaultSpeakerKind: SpeakerKind = safeRole === "user" ? "human" : "agent";
        const rawSpeaker: unknown = event.payload.speaker;
        const speaker: EventSpeaker = isPlainObject(rawSpeaker)
          ? {
              name: cleanStr(rawSpeaker.name, defaultSpeakerName),
              kind: normalizeSpeakerKind(rawSpeaker.kind, defaultSpeakerKind),
              id:
                typeof rawSpeaker.id === "string"
                  ? redactId(rawSpeaker.id, "speaker")
                  : undefined,
            }
          : {
              name: defaultSpeakerName,
              kind: defaultSpeakerKind,
            };

        const rawAttachments: unknown = event.payload.attachments;
        const attachments: ProjectedAttachment[] | undefined = Array.isArray(rawAttachments)
          ? rawAttachments
              .filter((att): att is Record<string, unknown> => isPlainObject(att))
              .map((att) => {
                const safeAttId = typeof att.id === "string" && att.id ? att.id : randomUUID();
                const shared = att.shared === true;
                const expectedUrl = `/api/stream/attachments/${safeAttId}`;
                return {
                  id: safeAttId,
                  name: cleanStr(att.name),
                  mimeType: this.sanitizeMimeType(
                    typeof att.mimeType === "string" ? att.mimeType : "",
                    disclosure,
                    acc,
                  ),
                  kind: normalizeAttachmentKind(att.kind),
                  summary: clean(att.summary),
                  shared,
                  url: shared && att.url === expectedUrl ? expectedUrl : undefined,
                };
              })
          : undefined;

        return {
          seq: event.seq,
          id: safeEventId,
          ts: event.ts,
          kind: "chat",
          payload: {
            role: safeRole,
            speaker,
            text: cleanStr(event.payload.text),
            attachments,
          },
          redactions: acc.toReport(),
        };
      }

      case "subagent_summary": {
        const rawTouched: unknown = event.payload.touchedFiles;
        const touchedFiles = Array.isArray(rawTouched)
          ? rawTouched
              .filter((entry): entry is string => typeof entry === "string")
              .map((entry) => cleanStr(entry))
          : [];
        return {
          seq: event.seq,
          id: safeEventId,
          ts: event.ts,
          kind: "subagent_summary",
          payload: {
            parentEventId: redactId(event.payload.parentEventId, "event"),
            parentChildId:
              typeof event.payload.parentChildId === "string"
                ? redactId(event.payload.parentChildId, "subagent")
                : undefined,
            childId: redactId(event.payload.childId, "subagent"),
            title: cleanStr(event.payload.title),
            status: normalizeSubagentStatus(event.payload.status),
            touchedFiles,
            summary: clean(event.payload.summary),
            logsHidden: Boolean(event.payload.logsHidden),
            transcript: clean(event.payload.transcript),
            toolLog: clean(event.payload.toolLog),
          },
          redactions: acc.toReport(),
        };
      }
    }
  }
}
