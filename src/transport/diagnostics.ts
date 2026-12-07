import { scrubSecretsAndPii } from "../security/scrubber.ts";
import { sanitizeTerminalText } from "../tui/host-tui.ts";

const DEFAULT_MAX_DIAGNOSTIC_CHARS = 2000;
const DEFAULT_MAX_LINE_CHARS = 512;
const DEFAULT_MAX_PENDING_LINE_CHARS = 16_384;
const TRUNCATED_OVERSIZED_STREAM = "[diagnostic output truncated: oversized line omitted]";

const ALREADY_REDACTED_EXACT_RE = /^\[REDACTED:[A-Z0-9_]+\]$/;
const PEM_BEGIN_RE = /-----BEGIN [A-Z0-9 ]{0,40}PRIVATE KEY(?: BLOCK)?-----/i;
const PEM_END_RE = /-----END [A-Z0-9 ]{0,40}PRIVATE KEY(?: BLOCK)?-----/i;
const PEM_SINGLE_LINE_RE =
  /-----BEGIN [A-Z0-9 ]{0,40}PRIVATE KEY(?: BLOCK)?-----[\s\S]*?-----END [A-Z0-9 ]{0,40}PRIVATE KEY(?: BLOCK)?-----/gi;
const GENERIC_URI_CREDS_RE =
  /\b([a-z][a-z0-9+.-]{1,15}):\/\/([^:\s/@"'`]*):([^@\s"'`/]+)@([^\s"'`<>@,;]*)/gi;
const AUTH_HEADER_RE = /\b((?:Proxy-)?Authorization["']?[ \t]*:[ \t]*)([^\r\n]+)/gi;
const AUTH_SCHEME_PREFIX_RE =
  /^(Basic|Bearer|Digest|Token|ApiKey|OAuth|AWS4-HMAC-SHA256|Negotiate|NTLM|HOBA|Mutual|SCRAM-SHA-256|SCRAM-SHA-1|VAPID|DPoP)[ \t]+/i;
const ALREADY_REDACTED_AUTH_VALUE_RE =
  /^(?:Bearer[ \t]+\[REDACTED:BEARER\]|(?:(?:Basic|Bearer|Digest|Token|ApiKey|OAuth|AWS4-HMAC-SHA256|Negotiate|NTLM|HOBA|Mutual|SCRAM-SHA-256|SCRAM-SHA-1|VAPID|DPoP)[ \t]+)?\[REDACTED:AUTH\])$/i;
const BASIC_TOKEN_RE = /\b(Basic[ \t]+)([A-Za-z0-9+/]{8,}={0,2})(?=$|[\s,;'"`<>()\[\]{}])/gi;
const COOKIE_HEADER_RE = /\b((?:Set-)?Cookie["']?[ \t]*:[ \t]*)([^\r\n]+)/gi;
const SECRET_HEADER_RE =
  /\b((?:X-(?:Api|Auth|Access|Session|Refresh|Secret|Csrf|Xsrf|Amz-Security|Amz-Credential|Amz-Signature|Goog-Api|Functions|Client|Private|Internal)[A-Za-z0-9-]*|Api-Key|Private-Token|Ocp-Apim-Subscription-Key|Proxy-Authenticate|WWW-Authenticate)["']?[ \t]*:[ \t]*)([^\r\n]+)/gi;
const CLI_SECRET_FLAG_RE =
  /((?:^|[\s"'`(\[,])--?(?:(?:[a-z0-9]+[-_])*(?:token|authtoken|password|passwd|pwd|secret|apikey|key|auth|passphrase|credential|credentials)|p)(?:[ \t]*=[ \t]*|[ \t]+))(?:"(?:\\[^\r\n]|[^"\\\r\n])*"(?:\\[^\r\n]|[^\s"'`\\])*|'(?:[^'\r\n]*)'(?:(?:\\'|"'")'(?:[^'\r\n]*)')*(?:\\[^\r\n]|[^\s"'`\\])*|\\"(?:\\(?:\\|[^"\\\r\n])|[^"\\\r\n])*\\"|["'][^\r\n]*|(?:\\[^\r\n]|[^\s"'`\\])+)/gi;
const URL_QUERY_OR_HASH_RE = /([a-z][a-z0-9+.-]{1,15}:\/\/[^\s"'`<>?#]+)([?#][^\s"'`<>]*)/gi;
const TRAILING_SECRET_KEY_RE =
  /(?:^|[\s,{])["']?(?:(?:proxy-)?authorization|(?:set-)?cookie|(?:[A-Za-z0-9]+[_-])*(?:password|passwd|pwd|secret|token|api[_-]?key|access[_-]?token|refresh[_-]?token|client[_-]?secret|private[_-]?key|auth[_-]?token))["']?[ \t]*[:=][ \t]*(?:[|>](?:[+-]\d?|\d[+-]?)?(?:[ \t]+#[^\r\n]*)?)?[ \t]*$/i;
const SENSITIVE_HEADER_LINE_RE =
  /\b(?:(?:Proxy-)?Authorization|(?:Set-)?Cookie|X-(?:Api|Auth|Access|Session|Refresh|Secret|Csrf|Xsrf|Amz-Security|Amz-Credential|Amz-Signature|Goog-Api|Functions|Client|Private|Internal)[A-Za-z0-9-]*|Api-Key|Private-Token|Ocp-Apim-Subscription-Key|Proxy-Authenticate|WWW-Authenticate)["']?[ \t]*:/i;

export interface TunnelDiagnosticLogOptions {
  maxTotalChars?: number;
  maxLineChars?: number;
  maxPendingLineChars?: number;
  workspaceRoot?: string;
}

export interface TunnelStreamDiagnosticCollector {
  push(text: string): void;
}

function isAlreadyRedactedToken(value: string): boolean {
  const unquoted = value.trim().replace(/^["']|["']$/g, "");
  return ALREADY_REDACTED_EXACT_RE.test(unquoted);
}

function scrubDiagnosticLine(cleanLine: string, workspaceRoot?: string): string {
  // Redact arbitrary scheme://user:pass@host URIs (e.g. socks5://, ssh://) BEFORE
  // scrubSecretsAndPii so EMAIL_RE cannot eat `pass@host` and leave `user` visible.
  let text = cleanLine.replace(
    GENERIC_URI_CREDS_RE,
    (full, scheme: string, user: string, pass: string, host: string) => {
      if (isAlreadyRedactedToken(`${user}:${pass}`) || isAlreadyRedactedToken(user) || isAlreadyRedactedToken(pass)) {
        return full;
      }
      return `${scheme}://[REDACTED:CREDENTIALS]@${host}`;
    },
  );

  text = text.replace(URL_QUERY_OR_HASH_RE, (full, base: string, suffix: string) => {
    const marker = suffix.startsWith("#") ? "#[REDACTED:FRAGMENT]" : "?[REDACTED:QUERY]";
    if (suffix === marker) {
      return full;
    }
    return `${base}${marker}`;
  });

  // Redact CLI secret flags BEFORE scrubSecretsAndPii so KV_SECRET_FIELD_RE cannot stop early
  // at commas, semicolons, quotes, or backslash escapes inside `--flag=value` / `--flag value`.
  text = text.replace(CLI_SECRET_FLAG_RE, (full, prefix: string) => {
    const rawValue = full.slice(prefix.length);
    if (!rawValue || isAlreadyRedactedToken(rawValue)) {
      return full;
    }
    return `${prefix}[REDACTED:SECRET]`;
  });

  text = scrubSecretsAndPii(text, {
    redactPii: true,
    redactHighEntropy: true,
    redactLocalPaths: true,
    workspaceRoot,
  }).text;

  // Redact entire Authorization / Proxy-Authorization header field values through end-of-line
  // so multi-parameter schemes (Digest, AWS4-HMAC-SHA256, OAuth, Negotiate, etc.) never leak.
  text = text.replace(AUTH_HEADER_RE, (full, prefix: string, value: string) => {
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

  text = text.replace(BASIC_TOKEN_RE, (full, prefix: string, value: string) => {
    if (isAlreadyRedactedToken(value) || /^[a-z]+$/.test(value)) {
      return full;
    }
    return `${prefix}[REDACTED:AUTH]`;
  });

  text = text.replace(COOKIE_HEADER_RE, (full, prefix: string, value: string) => {
    if (isAlreadyRedactedToken(value)) {
      return full;
    }
    return `${prefix}[REDACTED:COOKIE]`;
  });

  text = text.replace(SECRET_HEADER_RE, (full, prefix: string, value: string) => {
    if (isAlreadyRedactedToken(value)) {
      return full;
    }
    return `${prefix}[REDACTED:SECRET]`;
  });

  return text;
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

/**
 * Buffers complete newline-terminated lines from tunnel subprocess streams, sanitizes and
 * redacts each complete line before retention, withholds unfinished trailing fragments so
 * partial credentials/URLs are never exposed, and bounds total diagnostic output AFTER
 * redaction by dropping oldest complete lines.
 */
export class TunnelDiagnosticLog {
  private readonly maxTotalChars: number;
  private readonly maxLineChars: number;
  private readonly maxPendingLineChars: number;
  private readonly workspaceRoot?: string;
  private readonly redactedLines: string[] = [];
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
    this.workspaceRoot = options.workspaceRoot;
  }

  createStreamCollector(): TunnelStreamDiagnosticCollector {
    let pendingLine = "";
    let streamSuppressed = false;
    let inPrivateKeyBlock = false;
    let pendingSecretContinuation = false;

    const suppressOversizedStream = () => {
      pendingLine = "";
      streamSuppressed = true;
      inPrivateKeyBlock = false;
      pendingSecretContinuation = false;
      this.appendRedactedLine(TRUNCATED_OVERSIZED_STREAM);
    };

    const commitCompleteLine = (rawLine: string) => {
      const cleanLine = sanitizeTerminalText(rawLine);

      if (inPrivateKeyBlock) {
        const endMatch = PEM_END_RE.exec(cleanLine);
        if (endMatch) {
          const afterEnd = cleanLine
            .slice(endMatch.index + endMatch[0].length)
            .replace(PEM_SINGLE_LINE_RE, "[REDACTED:PRIVATE_KEY]");
          if (!PEM_BEGIN_RE.test(afterEnd)) {
            inPrivateKeyBlock = false;
          }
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
          pendingSecretContinuation = false;
          const beforeBegin = afterSingleLineScrub.slice(0, remainingBegin.index);
          const scrubbedPrefix = beforeBegin
            ? scrubDiagnosticLine(beforeBegin, this.workspaceRoot)
            : "";
          this.appendRedactedLine(`${scrubbedPrefix}[REDACTED:PRIVATE_KEY]`);
          return;
        }
        workingLine = afterSingleLineScrub;
      }

      if (pendingSecretContinuation) {
        if (workingLine.trim().length === 0) {
          return;
        }
        if (/^\s+\S/.test(workingLine)) {
          this.appendRedactedLine("[REDACTED:SECRET]");
          return;
        }
        pendingSecretContinuation = false;
      }

      if (TRAILING_SECRET_KEY_RE.test(workingLine) || SENSITIVE_HEADER_LINE_RE.test(workingLine)) {
        pendingSecretContinuation = true;
      }

      const scrubbed = scrubDiagnosticLine(workingLine, this.workspaceRoot).trimEnd();
      if (scrubbed.length === 0) {
        return;
      }
      this.appendRedactedLine(scrubbed);
    };

    return {
      push: (text: string) => {
        if (!text || streamSuppressed) return;
        let pos = 0;
        while (pos < text.length) {
          const nlIdx = text.indexOf("\n", pos);
          if (nlIdx === -1) {
            const remainder = text.slice(pos);
            if (pendingLine.length + remainder.length > this.maxPendingLineChars) {
              suppressOversizedStream();
              return;
            }
            pendingLine += remainder;
            return;
          }

          const segment = text.slice(pos, nlIdx);
          if (pendingLine.length + segment.length > this.maxPendingLineChars) {
            suppressOversizedStream();
            return;
          }
          const rawLine = (pendingLine + segment).replace(/\r$/, "");
          pendingLine = "";
          commitCompleteLine(rawLine);
          pos = nlIdx + 1;
        }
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
    return this.redactedLines.join("\n").trim();
  }
}
