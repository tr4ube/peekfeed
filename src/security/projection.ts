import { createHmac, randomBytes, randomUUID } from "node:crypto";
import {
  DEFAULT_DISCLOSURE_CONFIG,
  type DisclosureConfig,
  type EventSpeaker,
  type ProjectedAttachment,
  type ProjectedStreamEvent,
  type RawAgentEvent,
  type RedactionCategory,
  type RedactionReport,
} from "../core/model.ts";
import { PathSourceBlocklist, type BlocklistOptions } from "./blocklist.ts";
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
const FALLBACK_MIME_TYPE = "application/octet-stream";
const RFC6838_MIME_RE =
  /^[a-zA-Z0-9][a-zA-Z0-9!#$&^_.+-]{0,126}\/[a-zA-Z0-9][a-zA-Z0-9!#$&^_.+-]{0,126}$/;

function isHighSurrogate(code: number): boolean {
  return code >= 0xd800 && code <= 0xdbff;
}

function isLowSurrogate(code: number): boolean {
  return code >= 0xdc00 && code <= 0xdfff;
}

function firstNonEmptyLine(text: string): string | undefined {
  return text.split(/\r?\n/).find((line) => line.trim().length > 0)?.trim();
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
    if (!input) {
      return input;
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
    if (!input) {
      return input;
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

  project(
    rawEvent: RawAgentEvent,
    seq: number,
    disclosure: DisclosureConfig = DEFAULT_DISCLOSURE_CONFIG,
    ctx: ProjectionContext = {},
  ): ProjectionResult {
    // Stage 1: Path & Source Blocklist
    const blockCheck = this.blocklist.checkEvent(rawEvent);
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

    const acc = new RedactionAccumulator();
    const safeEventId = this.redactIdentifier(rawEvent.id, disclosure, acc);
    const clean = (value: string | undefined): string | undefined =>
      value === undefined ? undefined : this.redactText(value, disclosure, acc);
    const cleanPath = (filePath: string): string => {
      return this.redactText(filePath, disclosure, acc, { standalonePath: true });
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
              goal: this.redactText(rawEvent.goal, disclosure, acc),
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
              toolName: this.redactText(rawEvent.toolName, disclosure, acc),
              summary: this.redactText(rawEvent.summary, disclosure, acc),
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
              changeType: rawEvent.changeType,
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
        const speaker: EventSpeaker = rawEvent.speaker
          ? {
              name: this.redactText(rawEvent.speaker.name, disclosure, acc),
              kind: rawEvent.speaker.kind,
              id:
                rawEvent.speaker.id === undefined
                  ? undefined
                  : this.redactIdentifier(rawEvent.speaker.id, disclosure, acc),
            }
          : {
              name: safeRole === "user" ? "user" : "assistant",
              kind: safeRole === "user" ? "human" : "agent",
            };

        const text = this.redactText(rawEvent.text, disclosure, acc);
        let attachments: ProjectedAttachment[] | undefined;
        if (rawEvent.attachments && rawEvent.attachments.length > 0) {
          const safeAttachments: ProjectedAttachment[] = [];
          const accepted: { attachment: ProjectedAttachment; encoded: string }[] = [];
          for (const att of rawEvent.attachments.slice(0, MAX_ATTACHMENTS_PER_EVENT)) {
            if (
              this.blocklist.isBlockedPath(att.name) ||
              (att.sourcePath && this.blocklist.isBlockedPath(att.sourcePath))
            ) {
              acc.add("blocked_path");
              continue;
            }
            const id = randomUUID();
            const encoded = att.dataBase64;
            // Bound input length first, including padding and ignored base64 characters.
            const withinLimit = typeof encoded === "string" && encoded.length > 0 &&
              encoded.length <= 4 * Math.ceil(MAX_ATTACHMENT_BYTES / 3) &&
              Buffer.byteLength(encoded, "base64") <= MAX_ATTACHMENT_BYTES;
            const shared = withinLimit && disclosure.attachmentPolicy === "auto_share";
            const attachment: ProjectedAttachment = {
              id,
              name: this.redactText(att.name, disclosure, acc),
              mimeType: this.sanitizeMimeType(att.mimeType, disclosure, acc),
              kind: att.kind,
              summary: clean(att.summary ?? att.altText),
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
        for (const filePath of rawEvent.touchedFiles ?? []) {
          if (this.blocklist.isBlockedPath(filePath)) {
            acc.add("blocked_path");
          } else {
            safeTouchedFiles.push(cleanPath(filePath));
          }
        }

        const safeChildId = this.redactIdentifier(rawEvent.childId, disclosure, acc);
        const safeParentChildId =
          rawEvent.parentChildId === undefined
            ? undefined
            : this.redactIdentifier(rawEvent.parentChildId, disclosure, acc);
        const safeParentEventId = this.redactIdentifier(rawEvent.parentEventId, disclosure, acc);
        const isTrackExpanded =
          disclosure.includeSubagentLogs ||
          (ctx.expandedSubagentIds?.has(rawEvent.childId) ?? false) ||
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
          const rawFirstLine =
            rawEvent.rawTranscript !== undefined ? firstNonEmptyLine(rawEvent.rawTranscript) : undefined;
          if (rawFirstLine !== undefined && rawEvent.summary === rawFirstLine) {
            // Summary matches the first line of rawTranscript: redact the complete transcript first
            // so secrets spanning either line 1's display cutoff or line 1->2 are masked before
            // extracting the first line and applying the display length limit.
            const transcriptAcc = new RedactionAccumulator();
            const fullRedactedTranscript =
              transcript ?? this.redactText(rawEvent.rawTranscript!, disclosure, transcriptAcc);
            const redactedFirstLine = firstNonEmptyLine(fullRedactedTranscript);
            if (redactedFirstLine !== undefined) {
              if (transcript === undefined && redactedFirstLine !== rawFirstLine) {
                const lineAcc = new RedactionAccumulator();
                this.redactText(rawFirstLine, disclosure, lineAcc);
                if (lineAcc.count > 0) {
                  acc.merge(lineAcc.count, Array.from(lineAcc.categories));
                } else {
                  acc.merge(transcriptAcc.count, Array.from(transcriptAcc.categories));
                }
              }
              summary = truncateSubagentSummary(redactedFirstLine);
            }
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
              title: this.redactText(rawEvent.title, disclosure, acc),
              status: rawEvent.status,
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
    acc.merge(event.redactions.count, event.redactions.categories);
    const redactId = (id: string, kind: ProjectedIdentifierKind): string => {
      const canonicalRaw = options?.resolveRawIdentifier?.(id, kind) ?? id;
      return this.redactIdentifier(canonicalRaw, disclosure, acc);
    };
    const safeEventId = redactId(event.id, "event");
    const clean = (value: string | undefined): string | undefined =>
      value === undefined ? undefined : this.redactText(value, disclosure, acc);
    const cleanStr = (value: string): string => this.redactText(value, disclosure, acc);

    switch (event.kind) {
      case "goal_update":
        return {
          ...event,
          id: safeEventId,
          payload: {
            ...event.payload,
            goal: cleanStr(event.payload.goal),
          },
          redactions: acc.toReport(),
        };

      case "activity":
        return {
          ...event,
          id: safeEventId,
          payload: {
            ...event.payload,
            toolName: cleanStr(event.payload.toolName),
            summary: cleanStr(event.payload.summary),
            filePath: clean(event.payload.filePath),
            command: clean(event.payload.command),
            diffSummary: clean(event.payload.diffSummary),
            diffPatch: clean(event.payload.diffPatch),
            rawStdout: clean(event.payload.rawStdout),
            rawFileContent: clean(event.payload.rawFileContent),
          },
          redactions: acc.toReport(),
        };

      case "file_change":
        return {
          ...event,
          id: safeEventId,
          payload: {
            ...event.payload,
            filePath: cleanStr(event.payload.filePath),
            diffSummary: clean(event.payload.diffSummary),
            diffPatch: clean(event.payload.diffPatch),
            rawFileContent: clean(event.payload.rawFileContent),
          },
          redactions: acc.toReport(),
        };

      case "chat": {
        const attachments = event.payload.attachments?.map((att) => ({
          ...att,
          name: cleanStr(att.name),
          mimeType: this.sanitizeMimeType(att.mimeType, disclosure, acc),
          summary: clean(att.summary),
        }));
        return {
          ...event,
          id: safeEventId,
          payload: {
            ...event.payload,
            speaker: {
              ...event.payload.speaker,
              name: cleanStr(event.payload.speaker.name),
              id:
                event.payload.speaker.id === undefined
                  ? undefined
                  : redactId(event.payload.speaker.id, "speaker"),
            },
            text: cleanStr(event.payload.text),
            attachments,
          },
          redactions: acc.toReport(),
        };
      }

      case "subagent_summary":
        return {
          ...event,
          id: safeEventId,
          payload: {
            ...event.payload,
            parentEventId: redactId(event.payload.parentEventId, "event"),
            parentChildId:
              event.payload.parentChildId === undefined
                ? undefined
                : redactId(event.payload.parentChildId, "subagent"),
            childId: redactId(event.payload.childId, "subagent"),
            title: cleanStr(event.payload.title),
            touchedFiles: event.payload.touchedFiles.map(cleanStr),
            summary: clean(event.payload.summary),
            transcript: clean(event.payload.transcript),
            toolLog: clean(event.payload.toolLog),
          },
          redactions: acc.toReport(),
        };
    }
  }
}
