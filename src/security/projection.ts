import { createHmac, randomBytes, randomUUID } from "node:crypto";
import {
  DEFAULT_DISCLOSURE_CONFIG,
  isValidDateTimestamp,
  type DisclosureConfig,
  type EventSpeaker,
  type ProjectedAttachment,
  type ProjectedStreamEvent,
  type RawAgentEvent,
  type RedactionCategory,
  type RedactionReport,
} from "../core/model.ts";
import { MAX_ATTACHMENTS_PER_EVENT } from "../core/scope.ts";
import { PathSourceBlocklist, type BlocklistOptions } from "./blocklist.ts";
import { EnvLiteralMasker } from "./env-masker.ts";
import { scrubSecretsAndPii } from "./scrubber.ts";

function isRecord(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

function isSpeakerKind(value: unknown): value is EventSpeaker["kind"] {
  return value === "human" || value === "agent" || value === "bot" || value === "subagent";
}

function isChangeType(value: unknown): value is "create" | "modify" | "delete" | "rename" {
  return value === "create" || value === "modify" || value === "delete" || value === "rename";
}

function isSubagentStatus(value: unknown): value is "running" | "done" | "failed" {
  return value === "running" || value === "done" || value === "failed";
}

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

const MAX_ATTACHMENT_BYTES = 4 * 1024 * 1024;
const FALLBACK_MIME_TYPE = "application/octet-stream";
const GENERATED_ID_SUFFIX_RE = /(-id)(_*[0-9a-f]{8})$/;
const RFC6838_MIME_RE =
  /^[a-zA-Z0-9][a-zA-Z0-9!#$&^_.+-]{0,126}\/[a-zA-Z0-9][a-zA-Z0-9!#$&^_.+-]{0,126}$/;
const STANDARD_MIME_TOP_LEVEL_TYPES = new Set([
  "application",
  "audio",
  "example",
  "font",
  "image",
  "message",
  "model",
  "multipart",
  "text",
  "video",
]);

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
  resolveRawIdentifier?: (id: string, kind: ProjectedIdentifierKind) => string | undefined;
}

export class RedactionPipeline {
  private readonly blocklist: PathSourceBlocklist;
  private readonly envMasker: EnvLiteralMasker;
  private readonly redactHighEntropy: boolean;
  private readonly workspaceRoot?: string;
  private readonly identifierSalt = randomBytes(16);

  constructor(options: RedactionPipelineOptions = {}) {
    this.blocklist = new PathSourceBlocklist({
      ...options.blocklist,
      workspaceRoot: options.blocklist?.workspaceRoot ?? options.workspaceRoot,
    });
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
    if (typeof input !== "string") {
      return "";
    }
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
    return this.redactIdentifierInternal(input, disclosure, acc, true);
  }

  private redactIdentifierInternal(
    input: string,
    disclosure: DisclosureConfig,
    acc: RedactionAccumulator | undefined,
    escapeGeneratedSuffix: boolean,
  ): string {
    if (typeof input !== "string" || !input) {
      return "";
    }
    const scrubbed = this.redactText(input, disclosure, acc);
    if (scrubbed === input) {
      if (escapeGeneratedSuffix && GENERATED_ID_SUFFIX_RE.test(input)) {
        return input.replace(GENERATED_ID_SUFFIX_RE, "$1_$2");
      }
      return input;
    }
    const digest = createHmac("sha256", this.identifierSalt)
      .update(input)
      .digest("hex")
      .slice(0, 8);
    return `${scrubbed}-id${digest}`;
  }

  sanitizeMimeType(
    input: unknown,
    disclosure: DisclosureConfig = DEFAULT_DISCLOSURE_CONFIG,
    acc?: RedactionAccumulator,
  ): string {
    if (typeof input !== "string" || !input) {
      return FALLBACK_MIME_TYPE;
    }
    const semiIdx = input.indexOf(";");
    const rawBase = (semiIdx >= 0 ? input.slice(0, semiIdx) : input).trim();
    if (!RFC6838_MIME_RE.test(rawBase)) {
      return FALLBACK_MIME_TYPE;
    }
    const normalized = rawBase.toLowerCase();
    if (this.envMasker.mask(rawBase).count > 0 || this.envMasker.mask(normalized).count > 0) {
      acc?.add("env_literal");
      return FALLBACK_MIME_TYPE;
    }
    // Scrub both original casing (for case-sensitive prefixes/JWTs/high-entropy tokens)
    // and normalized lowercase (for uppercase spellings of lowercase-prefix API keys).
    // For standard IANA top-level types, inspect only the subtype so an uppercase type
    // like "APPLICATION/x-pkcs7-certificates" cannot combine with a benign digit-bearing
    // subtype into a false-positive high-entropy token.
    const slashIdx = rawBase.indexOf("/");
    const normalizedType = normalized.slice(0, slashIdx);
    const isStandardTopLevel = STANDARD_MIME_TOP_LEVEL_TYPES.has(normalizedType);
    const rawSubtype = rawBase.slice(slashIdx + 1);
    const normalizedSubtype = normalized.slice(slashIdx + 1);
    const targets: string[] = [
      isStandardTopLevel ? rawSubtype : rawBase,
    ];
    const normalizedTarget = isStandardTopLevel ? normalizedSubtype : normalized;
    if (normalizedTarget !== targets[0]) {
      targets.push(normalizedTarget);
    }
    if (normalizedSubtype.startsWith("x-")) {
      const bareRaw = rawSubtype.slice(2);
      const bareNorm = normalizedSubtype.slice(2);
      if (bareRaw) {
        targets.push(bareRaw);
      }
      if (bareNorm && bareNorm !== bareRaw) {
        targets.push(bareNorm);
      }
    }
    const scrubOptions = {
      redactPii: disclosure.redactPii,
      redactHighEntropy: this.redactHighEntropy,
      redactLocalPaths: false,
    };
    let maxCount = 0;
    const categories = new Set<RedactionCategory>();
    for (const target of targets) {
      const res = scrubSecretsAndPii(target, scrubOptions);
      if (res.count > 0) {
        maxCount = Math.max(maxCount, res.count);
        for (const cat of res.categories) {
          categories.add(cat);
        }
      }
    }
    if (maxCount > 0) {
      acc?.merge(maxCount, Array.from(categories));
      return FALLBACK_MIME_TYPE;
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

    const eventBasePath = this.blocklist.resolveEventBasePath(rawEvent);
    const acc = new RedactionAccumulator();
    const safeEventId =
      typeof rawEvent.id === "string" ? this.redactIdentifier(rawEvent.id, disclosure, acc) : "";
    const clean = (value: unknown): string | undefined =>
      typeof value === "string" ? this.redactText(value, disclosure, acc) : undefined;
    const cleanRequired = (value: unknown, fallback = ""): string =>
      typeof value === "string" ? this.redactText(value, disclosure, acc) : fallback;
    const cleanPath = (filePath: string): string => {
      return this.redactText(filePath, disclosure, acc, { standalonePath: true });
    };

    const eventTs = isValidDateTimestamp(rawEvent.ts) ? rawEvent.ts : Number.NaN;
    switch (rawEvent.kind) {
      case "goal_update": {
        return {
          status: "emitted",
          event: {
            seq,
            id: safeEventId,
            ts: eventTs,
            kind: "goal_update",
            payload: {
              goal: cleanRequired(rawEvent.goal, ""),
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
            ts: eventTs,
            kind: "activity",
            payload: {
              toolName: cleanRequired(rawEvent.toolName, "tool"),
              summary: cleanRequired(rawEvent.summary, ""),
              filePath: typeof rawEvent.filePath === "string" ? cleanPath(rawEvent.filePath) : undefined,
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
            ts: eventTs,
            kind: "file_change",
            payload: {
              filePath: typeof rawEvent.filePath === "string" ? cleanPath(rawEvent.filePath) : "",
              changeType: isChangeType(rawEvent.changeType) ? rawEvent.changeType : "modify",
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
        // Defense in depth: system / developer / memory messages are dropped in Stage 1.
        if (rawEvent.role === "system" || rawEvent.role === "developer" || rawEvent.isMemory) {
          return { status: "dropped", reason: "blocked_source" };
        }
        const safeRole = rawEvent.role === "user" ? "user" : "assistant";
        const defaultSpeakerName = safeRole === "user" ? "user" : "assistant";
        const defaultSpeakerKind: EventSpeaker["kind"] = safeRole === "user" ? "human" : "agent";
        const rawSpeaker = rawEvent.speaker as unknown;
        const speakerObj = isRecord(rawSpeaker) ? rawSpeaker : undefined;
        const speaker: EventSpeaker = speakerObj
          ? {
              name: cleanRequired(speakerObj.name, defaultSpeakerName),
              kind: isSpeakerKind(speakerObj.kind) ? speakerObj.kind : defaultSpeakerKind,
              id:
                typeof speakerObj.id === "string"
                  ? this.redactIdentifier(speakerObj.id, disclosure, acc)
                  : undefined,
            }
          : {
              name: defaultSpeakerName,
              kind: defaultSpeakerKind,
            };

        const text = cleanRequired(rawEvent.text, "");
        let attachments: ProjectedAttachment[] | undefined;
        if (rawEvent.attachments !== undefined) {
          if (!Array.isArray(rawEvent.attachments)) {
            acc.add("blocked_path");
          } else if (rawEvent.attachments.length > 0) {
            const safeAttachments: ProjectedAttachment[] = [];
            const accepted: { attachment: ProjectedAttachment; encoded: string }[] = [];
            const limit = Math.min(rawEvent.attachments.length, MAX_ATTACHMENTS_PER_EVENT);
            for (let i = 0; i < limit; i += 1) {
              const att = rawEvent.attachments[i] as unknown;
              if (!isRecord(att)) {
                acc.add("blocked_path");
                continue;
              }
              const rawName = att.name;
              const rawSourcePath = att.sourcePath;
              if (
                typeof rawName !== "string" ||
                this.blocklist.isBlockedPath(rawName, rawSourcePath === undefined ? eventBasePath : undefined) ||
                (rawSourcePath !== undefined &&
                  (typeof rawSourcePath !== "string" ||
                    rawSourcePath.length === 0 ||
                    this.blocklist.isBlockedPath(rawSourcePath, eventBasePath)))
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
              const rawSummary = typeof att.summary === "string" ? att.summary : att.altText;
              const attachment: ProjectedAttachment = {
                id,
                name: cleanPath(rawName),
                mimeType: this.sanitizeMimeType(att.mimeType, disclosure, acc),
                kind: att.kind === "image" ? "image" : "file",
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
        }

        return {
          status: "emitted",
          event: {
            seq,
            id: safeEventId,
            ts: eventTs,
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
        const rawTouchedFiles = rawEvent.touchedFiles as unknown;
        if (rawTouchedFiles !== undefined) {
          if (!Array.isArray(rawTouchedFiles)) {
            return { status: "dropped", reason: "blocked_path" };
          }
          for (let i = 0; i < rawTouchedFiles.length; i += 1) {
            const filePath = rawTouchedFiles[i];
            if (
              typeof filePath !== "string" ||
              filePath.length === 0 ||
              this.blocklist.isBlockedPath(filePath, eventBasePath)
            ) {
              // Drop the entire subagent event when any touched file is blocked or invalid so
              // content-bearing fields (`summary`, `title`, `transcript`, `toolLog`) whose
              // provenance cannot be separated from the blocked file never disclose its contents.
              return { status: "dropped", reason: "blocked_path" };
            }
            safeTouchedFiles.push(cleanPath(filePath));
          }
        }

        const safeChildId =
          typeof rawEvent.childId === "string"
            ? this.redactIdentifier(rawEvent.childId, disclosure, acc)
            : "";
        const safeParentChildId =
          typeof rawEvent.parentChildId === "string"
            ? this.redactIdentifier(rawEvent.parentChildId, disclosure, acc)
            : undefined;
        const safeParentEventId =
          typeof rawEvent.parentEventId === "string"
            ? this.redactIdentifier(rawEvent.parentEventId, disclosure, acc)
            : "";

        const isTrackExpanded =
          disclosure.includeSubagentLogs ||
          (safeChildId !== "" && (ctx.expandedSubagentIds?.has(safeChildId) ?? false));
        const logsHidden = !isTrackExpanded;
        // Never expose subagent conversation transcripts under activity_only (Logs only).
        const transcript =
          logsHidden || disclosure.level === "activity_only"
            ? undefined
            : clean(rawEvent.rawTranscript);
        const toolLog = logsHidden ? undefined : clean(rawEvent.rawToolLog);

        return {
          status: "emitted",
          event: {
            seq,
            id: safeEventId,
            ts: eventTs,
            kind: "subagent_summary",
            payload: {
              parentEventId: safeParentEventId,
              parentChildId: safeParentChildId,
              childId: safeChildId,
              title: cleanRequired(rawEvent.title, "subagent"),
              status: isSubagentStatus(rawEvent.status) ? rawEvent.status : "running",
              touchedFiles: safeTouchedFiles,
              summary: clean(rawEvent.summary),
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
      const canonicalRaw = options?.resolveRawIdentifier?.(id, kind);
      if (canonicalRaw !== undefined && canonicalRaw !== id) {
        return this.redactIdentifierInternal(canonicalRaw, disclosure, acc, true);
      }
      return this.redactIdentifierInternal(id, disclosure, acc, false);
    };
    const safeEventId = redactId(event.id, "event");
    const clean = (value: string | undefined): string | undefined =>
      value === undefined ? undefined : this.redactText(value, disclosure, acc);
    const cleanStr = (value: string): string => this.redactText(value, disclosure, acc);
    const cleanPath = (value: string): string =>
      this.redactText(value, disclosure, acc, { standalonePath: true });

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
            filePath: event.payload.filePath === undefined ? undefined : cleanPath(event.payload.filePath),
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
            filePath: cleanPath(event.payload.filePath),
            diffSummary: clean(event.payload.diffSummary),
            diffPatch: clean(event.payload.diffPatch),
            rawFileContent: clean(event.payload.rawFileContent),
          },
          redactions: acc.toReport(),
        };

      case "chat": {
        const attachments = event.payload.attachments?.map((att) => ({
          ...att,
          name: cleanPath(att.name),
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
            touchedFiles: event.payload.touchedFiles.map(cleanPath),
            summary: clean(event.payload.summary),
            transcript: clean(event.payload.transcript),
            toolLog: clean(event.payload.toolLog),
          },
          redactions: acc.toReport(),
        };
    }
  }
}
