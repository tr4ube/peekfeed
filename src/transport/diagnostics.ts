import { scrubSecretsAndPii } from "../security/scrubber.ts";
import { sanitizeTerminalText } from "../tui/host-tui.ts";

const DEFAULT_MAX_DIAGNOSTIC_CHARS = 2000;
const DEFAULT_MAX_LINE_CHARS = 512;
const DEFAULT_MAX_PENDING_LINE_CHARS = 16_384;
const OMITTED_OVERSIZED_LINE = "[omitted oversized diagnostic line]";

const PEM_BEGIN_RE = /-----BEGIN [A-Z0-9 ]{0,40}PRIVATE KEY-----/i;
const PEM_END_RE = /-----END [A-Z0-9 ]{0,40}PRIVATE KEY-----/i;
const GENERIC_URI_CREDS_RE =
  /\b([a-z][a-z0-9+.-]{1,15}):\/\/([^:\s/@"'`]*):([^@\s"'`/]+)@([^\s"'`<>@,;]*)/gi;
const AUTH_HEADER_RE =
  /\b((?:Proxy-)?Authorization[ \t]*:[ \t]*(?:Basic|Bearer|Digest|Token|ApiKey|OAuth|AWS4-HMAC-SHA256)[ \t]+)([^\s,;]+)/gi;
const BASIC_TOKEN_RE = /\b(Basic[ \t]+)([A-Za-z0-9+/]{8,}={0,2})(?=$|[\s,;'"`<>()\[\]{}])/gi;
const COOKIE_HEADER_RE = /\b((?:Set-)?Cookie[ \t]*:[ \t]*)([^\r\n]+)/gi;
const CLI_SECRET_FLAG_RE =
  /((?:^|[\s"'`(])--(?:[a-z0-9]+-)*(?:token|authtoken|password|passwd|secret|apikey|key|auth)(?:[ \t]*=[ \t]*|[ \t]+))(?:"[^"]*"|'[^']*'|["'][^\r\n]*|[^\s"'`<>()\[\]{},;]+)/gi;
const URL_QUERY_OR_HASH_RE = /([a-z][a-z0-9+.-]{1,15}:\/\/[^\s"'`<>?#]+)([?#][^\s"'`<>]*)/gi;
const TRAILING_SECRET_KEY_RE =
  /(?:^|[\s,{])["']?(?:[A-Za-z0-9]+[_-])*(?:password|passwd|pwd|secret|token|api[_-]?key|access[_-]?token|refresh[_-]?token|client[_-]?secret|private[_-]?key|auth[_-]?token)["']?[ \t]*[:=][ \t]*(?:[|>][+-]?)?[ \t]*$/i;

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
  const unquoted = value.replace(/^["']|["']$/g, "");
  return unquoted.startsWith("[REDACTED:");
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

  text = scrubSecretsAndPii(text, {
    redactPii: true,
    redactHighEntropy: true,
    redactLocalPaths: true,
    workspaceRoot,
  }).text;

  text = text.replace(AUTH_HEADER_RE, (full, prefix: string, value: string) => {
    if (isAlreadyRedactedToken(value)) {
      return full;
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
    if (isAlreadyRedactedToken(value.trim())) {
      return full;
    }
    return `${prefix}[REDACTED:COOKIE]`;
  });

  text = text.replace(CLI_SECRET_FLAG_RE, (full, prefix: string) => {
    const rawValue = full.slice(prefix.length);
    if (!rawValue || isAlreadyRedactedToken(rawValue)) {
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
    let discardCurrentLine = false;
    let inPrivateKeyBlock = false;
    let pendingSecretContinuation = false;

    const commitCompleteLine = (rawLine: string) => {
      const cleanLine = sanitizeTerminalText(rawLine);

      if (inPrivateKeyBlock) {
        if (PEM_END_RE.test(cleanLine)) {
          inPrivateKeyBlock = false;
        }
        return;
      }

      if (PEM_BEGIN_RE.test(cleanLine)) {
        const afterSingleLineScrub = cleanLine.replace(
          /-----BEGIN [A-Z0-9 ]{0,40}PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]{0,40}PRIVATE KEY-----/gi,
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
      }

      if (pendingSecretContinuation) {
        if (/^[ ]+\S/.test(cleanLine)) {
          this.appendRedactedLine("[REDACTED:SECRET]");
          return;
        }
        pendingSecretContinuation = false;
      }

      if (TRAILING_SECRET_KEY_RE.test(cleanLine)) {
        pendingSecretContinuation = true;
      }

      const scrubbed = scrubDiagnosticLine(cleanLine, this.workspaceRoot).trimEnd();
      if (scrubbed.length === 0) {
        return;
      }
      this.appendRedactedLine(scrubbed);
    };

    return {
      push: (text: string) => {
        if (!text) return;
        let pos = 0;
        while (pos < text.length) {
          const nlIdx = text.indexOf("\n", pos);
          if (discardCurrentLine) {
            if (nlIdx === -1) {
              return;
            }
            discardCurrentLine = false;
            pendingLine = "";
            this.appendRedactedLine(OMITTED_OVERSIZED_LINE);
            pos = nlIdx + 1;
            continue;
          }

          if (nlIdx === -1) {
            const remainder = text.slice(pos);
            if (pendingLine.length + remainder.length > this.maxPendingLineChars) {
              pendingLine = "";
              discardCurrentLine = true;
            } else {
              pendingLine += remainder;
            }
            return;
          }

          const segment = text.slice(pos, nlIdx);
          if (pendingLine.length + segment.length > this.maxPendingLineChars) {
            pendingLine = "";
            this.appendRedactedLine(OMITTED_OVERSIZED_LINE);
          } else {
            const rawLine = (pendingLine + segment).replace(/\r$/, "");
            pendingLine = "";
            commitCompleteLine(rawLine);
          }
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
