import { scrubSecretsAndPii } from "../security/scrubber.ts";

const ANSI_ESCAPE_RE = new RegExp(
  [
    // OSC (7-bit ESC ] or 8-bit C1 0x9d) terminated by BEL, ST (ESC \ or 0x9c), or end/next ESC
    "(?:\\x1b\\]|\\x9d)[^\\x07\\x1b\\x9c]*(?:\\x07|\\x1b\\\\|\\x9c)?",
    // DCS / SOS / PM / APC (7-bit ESC P/X/^/_ or 8-bit C1 0x90/0x98/0x9e/0x9f) terminated by ST or end/next ESC
    "(?:\\x1b[PX^_]|[\\x90\\x98\\x9e\\x9f])[^\\x1b\\x9c]*(?:\\x1b\\\\|\\x9c)?",
    // CSI (7-bit ESC [ or 8-bit C1 0x9b): parameter bytes, intermediate bytes, final byte
    "(?:\\x1b\\[|\\x9b)[\\x30-\\x3f]*[\\x20-\\x2f]*[\\x40-\\x7e]?",
    // nF sequences (ESC + intermediate bytes + optional final byte) and 2-byte ESC sequences
    "\\x1b(?:[\\x20-\\x2f]+[\\x30-\\x7e]?|[\\x30-\\x7e])",
  ].join("|"),
  "g",
);

const NON_NEWLINE_CONTROL_RE = /[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f]/g;

const AUTH_HEADER_NAME_PATTERN =
  "(?:(?:proxy-)?authorization|cookie|set-cookie|api[-_]?key|x-[a-z0-9-]*(?:auth|token|key|secret|signature|sig|credential|session|cookie)[a-z0-9-]*)";

const JSON_AUTH_HEADER_RE = new RegExp(
  `("${AUTH_HEADER_NAME_PATTERN}"\\s*:\\s*")([^"\\\\]*(?:\\\\.[^"\\\\]*)*)(")`,
  "gi",
);

const DQ_AUTH_HEADER_RE = new RegExp(
  `(")(${AUTH_HEADER_NAME_PATTERN})\\s*:\\s*([^"\\\\\\r\\n]*(?:\\\\.[^"\\\\\\r\\n]*)*)(")`,
  "gi",
);

const SQ_AUTH_HEADER_RE = new RegExp(
  `(')(${AUTH_HEADER_NAME_PATTERN})\\s*:\\s*([^'\\\\\\r\\n]*(?:\\\\.[^'\\\\\\r\\n]*)*)(')`,
  "gi",
);

const UNQUOTED_AUTH_HEADER_RE = new RegExp(
  `(?<![A-Za-z0-9_-])(${AUTH_HEADER_NAME_PATTERN})\\s*:\\s*(?!\\[REDACTED:)([^\\r\\n]+)`,
  "gi",
);

const URL_TOKEN_RE =
  /\b([a-z][a-z0-9+.-]*:\/\/)((?:[^\s"'`<>)\]}?#/]*@)?\[[0-9a-f:.]+(?:%[0-9a-z._~+-]+)?\][^\s"'`<>)\]}]*|[^\s"'`<>)\]}]+)/gi;

const RELATIVE_URL_QUERY_RE = /(^|[\s"'(\[])(\/[^\s"'`<>?#]*)\?([^\s"'`<>#)\]}]+)/g;

const SENSITIVE_KV_PARAM_RE =
  /((?:^|[?&,\s"'({\[;])(?:[A-Za-z0-9_-]*[-_])?(?:token|secret|password|passwd|pwd|api[-_]?key|signature|sig|credential|auth|authorization|cookie|session|access[-_]?key|private[-_]?key|sas)\s*[=:]\s*)(?!\[REDACTED:)([^\s&"'`,;}\])<>]+)/gi;

const SHORT_BEARER_RE = /\b(Bearer\s+)(?!\[REDACTED:)([^\s"'`,;}\])<>]+)/gi;

const CLI_USER_CRED_RE =
  /((?:^|[\s;|&(])(?:-u|--user)(?:=|\s+))(?:"(?:\\.|[^"\\\r\n])*"?|'[^'\r\n]*'?|`[^`\r\n]*`?|\\"(?:\\\\.|[^"\\\r\n])*(?:\\")?|[^\s"'`]+)|((?:^|[\s;|&(])-u)(?:"(?:\\.|[^"\\\r\n])*"?|'[^'\r\n]*'?|`[^`\r\n]*`?)|((?:^|[\s;|&(])"(?:-u|--user)=)(?:\\.|[^"\\\r\n])*("?)|((?:^|[\s;|&(])'(?:-u|--user)=)[^'\r\n]*('?)/g;

export interface TunnelDiagnosticStream {
  text: string;
  truncated?: boolean;
}

export interface RedactTunnelOutputOptions {
  /**
   * Set true when the captured log buffer dropped an earlier prefix (e.g. `.slice(-N)`),
   * so any partial leading line whose header/URL prefix may have been cut off is discarded.
   */
  truncated?: boolean;
}

function scrubUrlToken(scheme: string, rest: string): string {
  const hashIdx = rest.indexOf("#");
  const hasHash = hashIdx !== -1;
  const beforeHash = hasHash ? rest.slice(0, hashIdx) : rest;

  const queryIdx = beforeHash.indexOf("?");
  const hasQuery = queryIdx !== -1;
  const beforeQuery = hasQuery ? beforeHash.slice(0, queryIdx) : beforeHash;

  const slashIdx = beforeQuery.indexOf("/");
  const authority = slashIdx === -1 ? beforeQuery : beforeQuery.slice(0, slashIdx);
  const pathPart = slashIdx === -1 ? "" : beforeQuery.slice(slashIdx);

  const atIdx = authority.lastIndexOf("@");
  const scrubbedAuthority =
    atIdx === -1 ? authority : `[REDACTED:CREDENTIALS]@${authority.slice(atIdx + 1)}`;

  const queryPart = hasQuery ? "?[REDACTED:QUERY]" : "";
  const fragmentPart = hasHash ? "#[REDACTED:FRAGMENT]" : "";
  return `${scheme}${scrubbedAuthority}${pathPart}${queryPart}${fragmentPart}`;
}

/**
 * Redacts captured tunnel subprocess stdout/stderr before embedding it in startup
 * failure errors (early exit, timeout). Strips ANSI/control sequences, scrubs HTTP
 * authorization/cookie/secret headers, strips URL userinfo/query/fragment parameters
 * (including signed URLs such as `?token=...` and `?X-Amz-Signature=...`), and runs
 * the repository's `scrubSecretsAndPii` pipeline.
 */
export function redactTunnelDiagnosticOutput(
  raw: string,
  options: RedactTunnelOutputOptions = {},
): string {
  if (!raw) {
    return "";
  }

  let text = raw
    .replace(ANSI_ESCAPE_RE, "")
    .replace(/\r\n?/g, "\n")
    .replace(NON_NEWLINE_CONTROL_RE, "");

  if (options.truncated) {
    const firstNewline = text.indexOf("\n");
    if (firstNewline === -1) {
      return "[REDACTED:TRUNCATED_OUTPUT]";
    }
    text = text.slice(firstNewline + 1);
  }

  text = text.replace(JSON_AUTH_HEADER_RE, "$1[REDACTED:AUTH]$3");
  text = text.replace(DQ_AUTH_HEADER_RE, "$1$2: [REDACTED:AUTH]$4");
  text = text.replace(SQ_AUTH_HEADER_RE, "$1$2: [REDACTED:AUTH]$4");
  text = text.replace(UNQUOTED_AUTH_HEADER_RE, "$1: [REDACTED:AUTH]");

  text = text.replace(URL_TOKEN_RE, (_full, scheme: string, rest: string) =>
    scrubUrlToken(scheme, rest),
  );
  text = text.replace(RELATIVE_URL_QUERY_RE, "$1$2?[REDACTED:QUERY]");
  text = text.replace(SENSITIVE_KV_PARAM_RE, "$1[REDACTED:SECRET]");
  text = text.replace(SHORT_BEARER_RE, "$1[REDACTED:BEARER]");
  text = text.replace(
    CLI_USER_CRED_RE,
    (
      _full,
      spacedPrefix: string | undefined,
      attachedShortPrefix: string | undefined,
      dqOuterPrefix: string | undefined,
      dqClose: string | undefined,
      sqOuterPrefix: string | undefined,
      sqClose: string | undefined,
    ) => {
      if (spacedPrefix !== undefined) {
        return `${spacedPrefix}[REDACTED:CREDENTIALS]`;
      }
      if (attachedShortPrefix !== undefined) {
        return `${attachedShortPrefix}[REDACTED:CREDENTIALS]`;
      }
      if (dqOuterPrefix !== undefined) {
        return `${dqOuterPrefix}[REDACTED:CREDENTIALS]${dqClose ?? ""}`;
      }
      if (sqOuterPrefix !== undefined) {
        return `${sqOuterPrefix}[REDACTED:CREDENTIALS]${sqClose ?? ""}`;
      }
      return "[REDACTED:CREDENTIALS]";
    },
  );

  text = scrubSecretsAndPii(text, {
    redactPii: true,
    redactHighEntropy: true,
    redactLocalPaths: true,
  }).text;

  return text.trim();
}

/**
 * Redacts captured stdout and stderr diagnostic buffers independently (using each stream's
 * own truncation state) so interleaved chunks across streams can never split a header or
 * credential across another stream's output, then combines the sanitized results.
 */
export function redactTunnelStreamDiagnostics(streams: {
  stdout?: TunnelDiagnosticStream;
  stderr?: TunnelDiagnosticStream;
}): string {
  const parts: string[] = [];
  const redactedStdout = streams.stdout?.text
    ? redactTunnelDiagnosticOutput(streams.stdout.text, {
        truncated: streams.stdout.truncated,
      })
    : "";
  const redactedStderr = streams.stderr?.text
    ? redactTunnelDiagnosticOutput(streams.stderr.text, {
        truncated: streams.stderr.truncated,
      })
    : "";
  if (redactedStdout) {
    parts.push(redactedStdout);
  }
  if (redactedStderr) {
    parts.push(redactedStderr);
  }
  return parts.join("\n");
}
