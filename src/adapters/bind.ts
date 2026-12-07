import { createHash, randomBytes, timingSafeEqual } from "node:crypto";
import {
  closeSync,
  constants,
  fstatSync,
  lstatSync,
  openSync,
  readSync,
  realpathSync,
  type BigIntStats,
  type Stats,
} from "node:fs";
import { resolve } from "node:path";
import type { ConsentCheckStatus, DirectoryConsentSnapshot, DirectoryConsentStore } from "./consents.ts";
import {
  discoverSessionsWithMeta,
  type DiscoveredAgentKind,
  type DiscoveredSession,
  type DiscoverSessionsOptions,
} from "./discover.ts";
import { isWithin } from "./drift-guard.ts";
import { parseExactStatId, parseExactStatSize, sameStatId, type FileStatId } from "./stat-id.ts";

/**
 * Zero-Patch Nonce Bind.
 *
 * The host asks the agent it wants to share to run `echo pf-bind-<hex>`. The agent harness writes
 * that command into its own session log as a structured tool/command-execution record, and peekfeed
 * binds to the one local session file containing such a record — no harness patches, hooks, or
 * session-id plumbing required.
 *
 * Security: only structured *command execution* records count (Claude `tool_use`, Codex
 * `function_call` / `local_shell_call` / `exec_command_begin`, generic shell `tool_call.command`). Tool
 * output, user messages, and assistant prose never match, so the launcher's own stderr hint
 * (`Ask your agent to run once: echo pf-bind-…`) landing in *its* `tool_result` cannot hijack the
 * bind. If more than one session executed the nonce, binding fails closed.
 */
export const BIND_NONCE_PREFIX = "pf-bind-";

const BIND_NONCE_PATTERN = /^pf-bind-[0-9a-f]{8,32}$/;
const DEFAULT_MAX_SCAN_BYTES = 256 * 1024;
const DEFAULT_MAX_BASELINE_PREFIX_BYTES = 64 * 1024 * 1024;
const BASELINE_IO_CHUNK_BYTES = 64 * 1024;
const EMPTY_SHA256_HEX = createHash("sha256").update(Buffer.alloc(0)).digest("hex");
const DEFAULT_MAX_CANDIDATES = 40;
const DEFAULT_TIMEOUT_MS = 60_000;
const DEFAULT_POLL_INTERVAL_MS = 400;
const DEFAULT_MAX_BIND_SCAN_RETRIES = 2;

type CommandValueKind = "string" | "argv" | "string-or-argv";

interface ToolCommandSchema {
  readonly field: string;
  readonly valueKind: CommandValueKind;
  readonly validateShellOverride?: boolean;
}

const CLAUDE_TOOL_SCHEMAS: Readonly<Record<string, ToolCommandSchema>> = {
  bash: { field: "command", valueKind: "string" },
  shell: { field: "command", valueKind: "string" },
};

const CODEX_TOOL_SCHEMAS: Readonly<Record<string, ToolCommandSchema>> = {
  exec_command: { field: "cmd", valueKind: "string", validateShellOverride: true },
  shell_command: { field: "command", valueKind: "string" },
  shell: { field: "command", valueKind: "string-or-argv" },
  local_shell: { field: "command", valueKind: "string-or-argv" },
  "container.exec": { field: "cmd", valueKind: "string-or-argv" },
  bash: { field: "command", valueKind: "string" },
};

const GENERIC_COMMAND_SCHEMA: ToolCommandSchema = { field: "command", valueKind: "string-or-argv" };

const GENERIC_TOOL_SCHEMAS: Readonly<Record<string, ToolCommandSchema>> = {
  sh: GENERIC_COMMAND_SCHEMA,
  bash: GENERIC_COMMAND_SCHEMA,
  zsh: GENERIC_COMMAND_SCHEMA,
  dash: GENERIC_COMMAND_SCHEMA,
  ksh: GENERIC_COMMAND_SCHEMA,
  shell: GENERIC_COMMAND_SCHEMA,
  shell_command: GENERIC_COMMAND_SCHEMA,
  local_shell: GENERIC_COMMAND_SCHEMA,
  exec_command: GENERIC_COMMAND_SCHEMA,
  run_command: GENERIC_COMMAND_SCHEMA,
  run_shell_command: GENERIC_COMMAND_SCHEMA,
  command_execution: GENERIC_COMMAND_SCHEMA,
  "container.exec": GENERIC_COMMAND_SCHEMA,
};

/** Thrown when more than one candidate session executed the same bind nonce. */
export class AmbiguousBindNonceError extends Error {
  constructor() {
    super("Ambiguous bind nonce: matched multiple sessions");
    this.name = "AmbiguousBindNonceError";
  }
}

/**
 * Thrown when a bind-nonce scan matched a session but omitted additional eligible candidates
 * (due to `maxCandidates` or discovery `limit`) or could not inspect one or more candidates
 * (due to identity changes, discovery truncation, or I/O errors), so uniqueness across all
 * eligible sessions cannot be proven.
 */
export class IncompleteBindScanError extends Error {
  readonly scannedCandidates: number;
  readonly omittedCandidates: number;
  readonly discoveryTruncated: boolean;
  readonly unreadableCandidates: number;
  readonly unverifiedCandidates: number;

  constructor(details: {
    scannedCandidates: number;
    omittedCandidates: number;
    discoveryTruncated: boolean;
    unreadableCandidates?: number;
    unverifiedCandidates?: number;
  }) {
    const unreadableCandidates = details.unreadableCandidates ?? 0;
    const unverifiedCandidates = details.unverifiedCandidates ?? 0;
    const reasons: string[] = [];
    if (details.omittedCandidates > 0) {
      reasons.push(
        `${details.omittedCandidates} eligible candidate(s) exceeded maxCandidates (${details.scannedCandidates})`,
      );
    }
    if (details.discoveryTruncated) {
      reasons.push("session discovery was truncated");
    }
    if (unreadableCandidates > 0) {
      reasons.push(`${unreadableCandidates} candidate(s) could not be read or changed identity during scan`);
    }
    if (unverifiedCandidates > 0) {
      reasons.push(`${unverifiedCandidates} candidate(s) exceeded maxScanBytes without a complete interval scan`);
    }
    super(
      `Incomplete bind nonce scan: cannot prove uniqueness (${reasons.join("; ") || "eligible candidates omitted"})`,
    );
    this.name = "IncompleteBindScanError";
    this.scannedCandidates = details.scannedCandidates;
    this.omittedCandidates = details.omittedCandidates;
    this.discoveryTruncated = details.discoveryTruncated;
    this.unreadableCandidates = unreadableCandidates;
    this.unverifiedCandidates = unverifiedCandidates;
  }
}

/**
 * Thrown when a bind-nonce scan configured to abort on revocation detects that an Antigravity
 * candidate's directory consent was revoked before or during scanning.
 */
export class BindConsentRevokedError extends Error {
  constructor() {
    super("Bind nonce scan aborted: Antigravity directory consent was revoked");
    this.name = "BindConsentRevokedError";
  }
}

export interface BindScanConsentOptions {
  /** Consent store used to revalidate Antigravity candidates before read, after match, and before return. */
  consentStore?: DirectoryConsentStore;
  /** Optional explicit Antigravity brain directory override matching discovery options. */
  antigravityBrainDir?: string;
  /**
   * How to handle revoked/invalid Antigravity consent during candidate scanning:
   * - `"skip"` (default): skip/discard unauthorized candidates without reading them.
   * - `"throw"`: throw {@link BindConsentRevokedError} immediately without reading the revoked candidate.
   */
  onRevokedConsent?: "skip" | "throw";
}

export interface BindScanFsOps {
  realpathSync?: typeof realpathSync;
  lstatSync?: typeof lstatSync;
  openSync?: typeof openSync;
  fstatSync?: typeof fstatSync;
  readSync?: typeof readSync;
  closeSync?: typeof closeSync;
}

export interface BindCandidateBaseline {
  readonly sourceLocation: string;
  readonly agent?: DiscoveredAgentKind;
  readonly dev: FileStatId;
  readonly ino: FileStatId;
  /**
   * Verified JSONL record boundary offset at baseline capture (`0` or immediately after `\n`),
   * backing up over any trailing unfinished record so a record completed after nonce issuance
   * is scanned in full.
   */
  readonly offset: number;
  /**
   * Hex-encoded SHA-256 digest of `[0, offset)` captured in bounded chunks. Present whenever
   * `!incomplete` and re-verified before trusting `offset` on files larger than `maxScanBytes`.
   */
  readonly prefixSha256?: string;
  /**
   * `true` when the baseline could not be cryptographically anchored at a complete record
   * boundary within configured bounds (e.g., the trailing unfinished record already exceeded
   * `maxScanBytes` or `offset` exceeded `maxBaselinePrefixBytes`). Scanning a file larger than
   * `maxScanBytes` with an incomplete baseline fails closed as `"incomplete"`.
   */
  readonly incomplete?: boolean;
}

export interface CaptureBaselineOptions {
  /** Scan window budget used to bound trailing unfinished JSONL records (default 256 KiB). */
  maxScanBytes?: number;
  /** Upper cap in bytes on pre-baseline prefixes hashed with SHA-256 (default 64 MiB). */
  maxBaselinePrefixBytes?: number;
}

export type BindBaselineMap = ReadonlyMap<string, BindCandidateBaseline>;

export interface BindSearchOptions extends DiscoverSessionsOptions {
  /**
   * Default `false`: only sessions verified to belong to `workspaceDir` are scanned.
   * When `true`, foreign-workspace sessions are scanned too, but still only those whose
   * workspace was verified on disk (`resolvedWorkspaceDir`).
   */
  allowAnyWorkspace?: boolean;
  /** Tail bytes scanned per candidate file (default 256 KiB). */
  maxScanBytes?: number;
  /** Upper cap in bytes on pre-baseline prefixes hashed/verified with SHA-256 (default 64 MiB). */
  maxBaselinePrefixBytes?: number;
  /** Maximum number of (newest) candidate files scanned per search (default 40). */
  maxCandidates?: number;
  /**
   * Optional baseline snapshot captured via {@link captureBindBaseline} before revealing the
   * nonce. Allows verifying each existing candidate's entire post-issuance interval `[offset, size]`
   * without failing on pre-existing log history larger than `maxScanBytes`.
   */
  baseline?: BindBaselineMap;
  /**
   * Test seam: invoked after discovery pinned each candidate's `(dev, ino)` and before any file
   * is scanned, so tests can swap a file and prove the pinned identity is enforced.
   */
  onCandidatesDiscovered?: (candidates: readonly DiscoveredSession[]) => void | Promise<void>;
  /**
   * Test seam: override filesystem operations used when scanning candidate file tails.
   */
  fsOps?: BindScanFsOps;
}

export interface BindWaitOptions extends BindSearchOptions {
  /** Give up after this many ms (default 60s). */
  timeoutMs?: number;
  /** Delay between scans (default 400ms). */
  pollIntervalMs?: number;
  signal?: AbortSignal;
}

function assertBindNonce(nonce: string): void {
  if (typeof nonce !== "string" || !BIND_NONCE_PATTERN.test(nonce)) {
    throw new Error("Invalid bind nonce format");
  }
}

function positiveInt(value: number | undefined, fallback: number): number {
  return typeof value === "number" && Number.isFinite(value) && value > 0 ? Math.floor(value) : fallback;
}

export function generateBindNonce(): string {
  return `${BIND_NONCE_PREFIX}${randomBytes(6).toString("hex")}`;
}

export function formatBindCommand(nonce: string): string {
  assertBindNonce(nonce);
  return `echo ${nonce}`;
}

type JsonObject = Record<string, unknown>;

function asObject(value: unknown): JsonObject | undefined {
  return value !== null && typeof value === "object" && !Array.isArray(value) ? (value as JsonObject) : undefined;
}

function unwrapJsonQuotedString(value: unknown): unknown {
  if (typeof value === "string" && value.length >= 2 && value.startsWith('"') && value.endsWith('"')) {
    try {
      const parsed: unknown = JSON.parse(value);
      if (typeof parsed === "string") return parsed;
    } catch {
      // Keep original string if not a valid JSON string literal.
    }
  }
  return value;
}

/** Trusted executable path prefix shared by shell-text and direct-argv bind matching. */
const TRUSTED_BIN_PREFIX = String.raw`(?:(?:\/usr)?\/bin\/)?`;
const TRUSTED_SHELL_EXECUTABLE_PATTERN = new RegExp(`^${TRUSTED_BIN_PREFIX}(?:ba|z|da|k)?sh$`);
const TRUSTED_ECHO_EXECUTABLE_PATTERN = new RegExp(`^${TRUSTED_BIN_PREFIX}echo$`);
const TRUSTED_PRINTF_EXECUTABLE_PATTERN = new RegExp(`^${TRUSTED_BIN_PREFIX}printf$`);

/** A command from a structured execution record: shell text, or a direct `echo` argv (boundaries kept). */
type BindCommand = { kind: "shell"; text: string } | { kind: "direct-echo"; arg: string };

function commandText(value: unknown): BindCommand | undefined {
  if (typeof value === "string") return { kind: "shell", text: value };
  if (Array.isArray(value) && value.every((part) => typeof part === "string")) {
    const parts = value as string[];
    // `["bash", "-lc", "<script>"]`: the script is the shell command string, not an argument list.
    // Only `-c` / `-lc` count: other flag clusters (e.g. `-nc`, which disables execution) never do.
    if (
      parts.length >= 3 &&
      TRUSTED_SHELL_EXECUTABLE_PATTERN.test(parts[0]!) &&
      (parts[1] === "-c" || parts[1] === "-lc")
    ) {
      return { kind: "shell", text: parts[2]! };
    }
    // Any other argv keeps its boundaries: only a direct `echo <nonce>` or `printf '%s\n' <nonce>`
    // invocation counts, and its nonce argument is compared as-is (never re-joined into a shell string).
    if (parts.length === 2 && TRUSTED_ECHO_EXECUTABLE_PATTERN.test(parts[0]!)) {
      return { kind: "direct-echo", arg: parts[1]! };
    }
    if (
      parts.length === 3 &&
      TRUSTED_PRINTF_EXECUTABLE_PATTERN.test(parts[0]!) &&
      (parts[1] === "%s\\n" || parts[1] === "%s")
    ) {
      return { kind: "direct-echo", arg: parts[2]! };
    }
    return undefined;
  }
  return undefined;
}

function isTrustedShellOverride(value: unknown): boolean {
  if (value === undefined) return true;
  if (typeof value !== "string") return false;
  return value === "" || TRUSTED_SHELL_EXECUTABLE_PATTERN.test(value);
}

function commandFromSchema(obj: JsonObject | undefined, schema: ToolCommandSchema): BindCommand | undefined {
  if (!obj) return undefined;
  if (schema.validateShellOverride) {
    const shell = Object.prototype.hasOwnProperty.call(obj, "shell") ? obj.shell : undefined;
    if (!isTrustedShellOverride(shell)) return undefined;
  }
  const raw = obj[schema.field];
  if (schema.valueKind === "string") {
    return typeof raw === "string" ? { kind: "shell", text: raw } : undefined;
  }
  if (schema.valueKind === "argv") {
    return Array.isArray(raw) ? commandText(raw) : undefined;
  }
  return commandText(raw);
}

function lookupToolSchema(
  schemas: Readonly<Record<string, ToolCommandSchema>>,
  name: unknown,
): ToolCommandSchema | undefined {
  if (typeof name !== "string") return undefined;
  const key = name.toLowerCase();
  return Object.prototype.hasOwnProperty.call(schemas, key) ? schemas[key] : undefined;
}

function parseArguments(value: unknown): JsonObject | undefined {
  if (typeof value === "string") {
    try {
      return asObject(JSON.parse(value));
    } catch {
      return undefined;
    }
  }
  return asObject(value);
}

function matchesStandaloneBindLine(line: string, nonce: string): boolean {
  // Nonce is validated as `pf-bind-[0-9a-f]+`, so it contains no regex metacharacters except `-`.
  // Matches ONLY a standalone `echo <nonce>` or `printf '%s\n' <nonce>` (with optional balanced
  // single/double quotes and optional trailing `#` comment separated by horizontal whitespace).
  // Compound/conditional chains (`&&`, `||`, `;`, `|`, `&`), subshells, redirections, control
  // flow (`if`/`while`/`case`), extra arguments, and bare `\r` never match.
  const trailing = String.raw`(?:[ \t]+#.*|[ \t]*)$`;
  const echoPattern = new RegExp(
    String.raw`^[ \t]*${TRUSTED_BIN_PREFIX}echo[ \t]+(['"]?)${nonce}\1${trailing}`,
  );
  const printfPattern = new RegExp(
    String.raw`^[ \t]*${TRUSTED_BIN_PREFIX}printf[ \t]+(?:'%s(?:\\n)?'|"%s(?:\\n)?")[ \t]+(['"]?)${nonce}\1${trailing}`,
  );
  return echoPattern.test(line) || printfPattern.test(line);
}

/**
 * Advances past the `'...'` body of a bash/zsh/ksh ANSI-C quoted string `$'...'`, starting at the
 * opening `'` (`quoteIndex`). Inside `$'...'`, backslash escapes the next character (so `\'` and
 * `\\` stay inside the string, while `\\'` closes it). Returns the index immediately after the
 * closing `'`, or `command.length` if unclosed.
 */
function scanAnsiCQuoteEnd(command: string, quoteIndex: number): number {
  const n = command.length;
  let i = quoteIndex + 1;
  while (i < n) {
    const c = command[i]!;
    if (c === "\\") {
      i = i + 1 < n ? i + 2 : n;
    } else if (c === "'") {
      return i + 1;
    } else {
      i++;
    }
  }
  return n;
}

/**
 * Removes backslash-newline (LF) line continuations outside single quotes, which POSIX shells
 * delete before operator recognition (so `<\<newline><EOF` is `<<EOF`). Single-quoted strings,
 * ANSI-C `$'...'` strings, and comments are copied verbatim; an escaped backslash (`\\`) never
 * starts a continuation.
 *
 * Returns `undefined` (fail closed) on an unquoted backslash-CRLF: Bash does not treat it as a
 * continuation (the backslash quotes the `\r` and the `\n` ends the command), so stripping it
 * could manufacture a match such as `ec\<CR><LF>ho <nonce>`.
 *
 * A `#` only starts a comment at a word boundary (tracked in `atWordBoundary`): after unescaped
 * whitespace or an operator character, never after a word character, quote or escaped character
 * such as `\ `. A removed continuation leaves the boundary state unchanged.
 */
function collapseLineContinuations(command: string): string | undefined {
  const n = command.length;
  let out = "";
  let i = 0;
  let inDouble = false;
  let atWordBoundary = true;
  while (i < n) {
    const c = command[i]!;
    if (c === "\\") {
      if (command[i + 1] === "\n") {
        i += 2;
      } else if (command[i + 1] === "\r" && command[i + 2] === "\n") {
        return undefined;
      } else {
        out += command.slice(i, i + 2);
        i += 2;
        atWordBoundary = false;
      }
    } else if (c === "$" && !inDouble) {
      let j = i + 1;
      while (command[j] === "\\" && command[j + 1] === "\n") j += 2;
      if (command[j] === "'") {
        const end = scanAnsiCQuoteEnd(command, j);
        out += "$" + command.slice(j, end);
        i = end;
        atWordBoundary = false;
      } else {
        out += c;
        i++;
        atWordBoundary = false;
      }
    } else if (c === "'" && !inDouble) {
      const close = command.indexOf("'", i + 1);
      const end = close === -1 ? n : close + 1;
      out += command.slice(i, end);
      i = end;
      atWordBoundary = false;
    } else if (c === '"') {
      inDouble = !inDouble;
      out += c;
      i++;
      atWordBoundary = false;
    } else if (c === "#" && !inDouble && atWordBoundary) {
      const nl = command.indexOf("\n", i);
      const end = nl === -1 ? n : nl;
      out += command.slice(i, end);
      i = end;
    } else {
      out += c;
      i++;
      if (!inDouble) atWordBoundary = /[ \t\n;&|()<>]/.test(c);
    }
  }
  return out;
}

/**
 * True when `rawCommand` runs ONLY a standalone bind execution command (`echo <nonce>` or
 * `printf '%s\n' <nonce>`), optionally surrounded by blank or `#` comment-only lines.
 * Compound or conditional shell chains (`&&`, `||`, `;`, `|`, `&`, subshells, `if ...; then ...`,
 * multi-command scripts, here-documents, redirections, quoted/commented text) always fail closed
 * so unexecuted or short-circuited branches can never hijack binding.
 */
function commandRunsBindEcho(rawCommand: string, nonce: string): boolean {
  const command = collapseLineContinuations(rawCommand);
  if (command === undefined) return false;
  const executableLines = command
    .split("\n")
    .filter((line) => !/^[ \t]*(?:#.*)?$/.test(line));
  if (executableLines.length !== 1) return false;
  return matchesStandaloneBindLine(executableLines[0]!, nonce);
}

const FAILED_TOOL_STATUS_RE = /^(?:error|denied|rejected|aborted|cancelled|canceled|failed|timeout|timed_out)$/i;
const COMPLETED_TOOL_STATUS_RE = /^(?:done|completed|succeeded|ok)$/i;
const CODEX_NON_ZERO_EXIT_BANNER_RE =
  /^(?:Process exited with code|Command exited with code|Exit code:)\s*(?!0(?:\.|\s|$))-?\d+/im;
const CODEX_DENIAL_TEXT_RE =
  /\b(?:rejected|denied|aborted|cancelled|canceled|permission denied|not approved|(?:doesn't|does not) want to proceed)\b/i;

function nonEmptyTrimmedString(value: unknown): string | undefined {
  if (typeof value !== "string") return undefined;
  const trimmed = value.trim();
  return trimmed.length > 0 ? trimmed : undefined;
}

function isFailedToolStatus(value: unknown): boolean {
  return typeof value === "string" && FAILED_TOOL_STATUS_RE.test(value.trim());
}

function isCompletedToolStatus(value: unknown): boolean {
  return typeof value === "string" && COMPLETED_TOOL_STATUS_RE.test(value.trim());
}

function inspectExitCode(obj: JsonObject): "zero" | "nonzero" | "absent" {
  const candidates: unknown[] = [];
  if (Object.prototype.hasOwnProperty.call(obj, "exitCode") && obj.exitCode !== undefined) {
    candidates.push(obj.exitCode);
  }
  if (Object.prototype.hasOwnProperty.call(obj, "exit_code") && obj.exit_code !== undefined) {
    candidates.push(obj.exit_code);
  }
  const meta = asObject(obj.metadata);
  if (meta) {
    if (Object.prototype.hasOwnProperty.call(meta, "exitCode") && meta.exitCode !== undefined) {
      candidates.push(meta.exitCode);
    }
    if (Object.prototype.hasOwnProperty.call(meta, "exit_code") && meta.exit_code !== undefined) {
      candidates.push(meta.exit_code);
    }
  }
  if (candidates.length === 0) return "absent";
  return candidates.every((value) => value === 0) ? "zero" : "nonzero";
}

function hasExplicitErrorField(obj: JsonObject): boolean {
  if (
    obj.is_error === true ||
    obj.isError === true ||
    obj.denied === true ||
    isFailedToolStatus(obj.status) ||
    obj.error === true ||
    (typeof obj.error === "string" && obj.error.trim().length > 0) ||
    asObject(obj.error) !== undefined ||
    (Array.isArray(obj.error) && obj.error.length > 0)
  ) {
    return true;
  }
  const meta = asObject(obj.metadata);
  if (meta) {
    return (
      meta.is_error === true ||
      meta.isError === true ||
      meta.denied === true ||
      isFailedToolStatus(meta.status) ||
      meta.error === true ||
      (typeof meta.error === "string" && meta.error.trim().length > 0) ||
      asObject(meta.error) !== undefined ||
      (Array.isArray(meta.error) && meta.error.length > 0)
    );
  }
  return false;
}

function hasNonCompletedStatus(obj: JsonObject): boolean {
  if (obj.status !== undefined && !isCompletedToolStatus(obj.status)) {
    return true;
  }
  const meta = asObject(obj.metadata);
  return meta !== undefined && meta.status !== undefined && !isCompletedToolStatus(meta.status);
}

function commandMatchesBindNonce(command: BindCommand, nonce: string): boolean {
  return command.kind === "direct-echo" ? command.arg === nonce : commandRunsBindEcho(command.text, nonce);
}

function outputContainsStandaloneNonceLine(text: string, nonce: string): boolean {
  return text
    .replace(/\r\n/g, "\n")
    .split("\n")
    .some((line) => line.trim() === nonce);
}

/**
 * True when normalized command output contains ONLY the expected bind nonce
 * (ignoring benign surrounding whitespace / blank lines and rejecting any extra lines or text).
 */
function outputIsCleanBindNonce(text: string, nonce: string): boolean {
  const nonEmptyLines = text
    .replace(/\r\n/g, "\n")
    .split("\n")
    .map((line) => line.trim())
    .filter((line) => line.length > 0);
  return nonEmptyLines.length === 1 && nonEmptyLines[0] === nonce;
}

/**
 * True when an Antigravity `run_command` output is either clean nonce output or the exact
 * `Command exited with code 0.\n\nCommand output:\n<nonce>` wrapper with no extra lines.
 */
function outputIsCleanAntigravityBindNonce(text: string, nonce: string): boolean {
  if (outputIsCleanBindNonce(text, nonce)) return true;
  const nonEmptyLines = text
    .replace(/\r\n/g, "\n")
    .split("\n")
    .map((line) => line.trim())
    .filter((line) => line.length > 0);
  return (
    nonEmptyLines.length === 3 &&
    /^Command exited with code 0\.?$/.test(nonEmptyLines[0]!) &&
    nonEmptyLines[1] === "Command output:" &&
    nonEmptyLines[2] === nonce
  );
}

function extractTextContent(content: unknown): string | undefined {
  if (typeof content === "string") return content;
  if (!Array.isArray(content)) return undefined;
  const parts: string[] = [];
  for (const item of content) {
    const obj = asObject(item);
    if (!obj) return undefined;
    if (obj.type !== undefined && obj.type !== "text") return undefined;
    if (typeof obj.text !== "string") return undefined;
    parts.push(obj.text);
  }
  return parts.join("\n");
}

interface AntigravityResponseCandidate {
  readonly resp: JsonObject;
  readonly ancestors: readonly JsonObject[];
}

const ANTIGRAVITY_NESTED_RESPONSE_KEYS = [
  "toolResponse",
  "tool_response",
  "functionResponse",
  "function_response",
  "toolResult",
  "tool_result",
] as const;

const ANTIGRAVITY_RESPONSE_TYPES = new Set([
  "tool_response",
  "tool_result",
  "tool_output",
  "function_response",
  "toolresponse",
  "functionresponse",
]);

function pushAntigravityResponseOrNested(
  obj: JsonObject,
  ancestors: readonly JsonObject[],
  out: AntigravityResponseCandidate[],
  depth = 0,
): void {
  if (depth < 4) {
    const childAncestors = [...ancestors, obj];
    let hadNested = false;
    for (const key of ANTIGRAVITY_NESTED_RESPONSE_KEYS) {
      const nested = asObject(obj[key]);
      if (nested) {
        hadNested = true;
        pushAntigravityResponseOrNested(nested, childAncestors, out, depth + 1);
      }
    }
    if (hadNested) return;
  }
  out.push({ resp: obj, ancestors });
}

function pushAntigravityPartResponses(
  items: readonly unknown[],
  baseAncestors: readonly JsonObject[],
  out: AntigravityResponseCandidate[],
): void {
  for (const item of items) {
    const obj = asObject(item);
    if (!obj) continue;
    const itemAncestors = [...baseAncestors, obj];
    let hadNested = false;
    for (const key of ANTIGRAVITY_NESTED_RESPONSE_KEYS) {
      const nested = asObject(obj[key]);
      if (nested) {
        hadNested = true;
        pushAntigravityResponseOrNested(nested, itemAncestors, out);
      }
    }
    if (!hadNested && typeof obj.type === "string") {
      const itemType = obj.type.trim().toLowerCase();
      if (ANTIGRAVITY_RESPONSE_TYPES.has(itemType)) {
        out.push({ resp: obj, ancestors: baseAncestors });
      }
    }
  }
}

function extractAntigravityResponseObjects(record: JsonObject): AntigravityResponseCandidate[] {
  const out: AntigravityResponseCandidate[] = [];
  for (const key of ANTIGRAVITY_NESTED_RESPONSE_KEYS) {
    const nested = asObject(record[key]);
    if (nested) pushAntigravityResponseOrNested(nested, [record], out);
  }
  for (const key of [
    "toolResponses",
    "tool_responses",
    "functionResponses",
    "function_responses",
    "toolResults",
    "tool_results",
  ]) {
    const arr = record[key];
    if (Array.isArray(arr)) {
      for (const item of arr) {
        const obj = asObject(item);
        if (obj) pushAntigravityResponseOrNested(obj, [record], out);
      }
    }
  }
  for (const key of ["parts", "content"]) {
    const arr = record[key];
    if (Array.isArray(arr)) {
      pushAntigravityPartResponses(arr, [record], out);
    }
  }
  const contentObj = asObject(record.content);
  if (contentObj && Array.isArray(contentObj.parts)) {
    pushAntigravityPartResponses(contentObj.parts, [record, contentObj], out);
  }
  // Emit the enclosing envelope on its own only when it has no nested response child objects;
  // otherwise evaluate each nested response together with its ancestors as a single candidate
  // so a completed outer envelope can never independently confirm a pending/denied child.
  if (out.length === 0) {
    const typeLower = typeof record.type === "string" ? record.type.trim().toLowerCase() : "";
    if (ANTIGRAVITY_RESPONSE_TYPES.has(typeLower)) {
      out.push({ resp: record, ancestors: [] });
    }
  }
  return out;
}

const ANTIGRAVITY_OUTPUT_FIELDS = [
  "output",
  "stdout",
  "rawStdout",
  "aggregated_output",
  "formatted_output",
  "content",
  "text",
  "result",
] as const;

const ANTIGRAVITY_ANCESTOR_OUTPUT_FIELDS = [
  ...ANTIGRAVITY_OUTPUT_FIELDS,
  "response",
  "payload",
] as const;

const ANTIGRAVITY_DIRECT_OUTPUT_FIELDS = new Set<string>([
  "output",
  "stdout",
  "rawStdout",
  "aggregated_output",
  "formatted_output",
]);

function isAntigravityNestedOrTypedResponse(obj: JsonObject): boolean {
  for (const key of ANTIGRAVITY_NESTED_RESPONSE_KEYS) {
    if (asObject(obj[key]) !== undefined) return true;
  }
  const typeLower = typeof obj.type === "string" ? obj.type.trim().toLowerCase() : "";
  return ANTIGRAVITY_RESPONSE_TYPES.has(typeLower);
}

function hasNonEmptyStderr(container: JsonObject): boolean {
  const meta = asObject(container.metadata);
  for (const target of meta ? [container, meta] : [container]) {
    for (const s of [target.stderr, target.rawStderr]) {
      if (typeof s === "string" ? s.trim().length > 0 : (extractTextContent(s)?.trim().length ?? 0) > 0) {
        return true;
      }
    }
  }
  return false;
}

function valueHasFailureBanner(
  value: unknown,
  options: { skipObjects?: ReadonlySet<JsonObject>; skipAntigravityResponseItems?: boolean } = {},
): boolean {
  if (typeof value === "string") {
    return value.trim().length > 0 && textHasCodexFailureBanner(value);
  }
  if (Array.isArray(value)) {
    for (const item of value) {
      if (typeof item === "string") {
        if (item.trim().length > 0 && textHasCodexFailureBanner(item)) return true;
        continue;
      }
      const obj = asObject(item);
      if (!obj) continue;
      if (options.skipObjects?.has(obj)) continue;
      if (options.skipAntigravityResponseItems && isAntigravityNestedOrTypedResponse(obj)) continue;
      if (obj.type === "error" || hasExplicitErrorField(obj) || inspectExitCode(obj) === "nonzero") {
        return true;
      }
      if (typeof obj.text === "string" && obj.text.trim().length > 0 && textHasCodexFailureBanner(obj.text)) {
        return true;
      }
    }
    return false;
  }
  return false;
}

const MAX_NESTED_CONTAINER_DEPTH = 8;
const NESTED_RESULT_OBJECT_FIELDS = ["output", "result", "response", "payload"] as const;
const DIRECT_OUTPUT_OBJECT_FIELDS = [
  "aggregated_output",
  "formatted_output",
  "stdout",
  "rawStdout",
  "content",
  "text",
] as const;

interface CollectedContainers {
  readonly containers: JsonObject[];
  readonly depthExceeded: boolean;
}

function collectNestedContainers(
  roots: readonly (JsonObject | undefined)[],
  jsonFields: readonly string[] = NESTED_RESULT_OBJECT_FIELDS,
  directObjectFields: readonly string[] = DIRECT_OUTPUT_OBJECT_FIELDS,
  maxDepth: number = MAX_NESTED_CONTAINER_DEPTH,
): CollectedContainers {
  const containers: JsonObject[] = [];
  const seen = new Set<JsonObject>();
  const queue: Array<{ obj: JsonObject; depth: number }> = [];
  let depthExceeded = false;

  for (const root of roots) {
    if (!root || seen.has(root)) continue;
    seen.add(root);
    queue.push({ obj: root, depth: 0 });
  }

  for (let i = 0; i < queue.length; i += 1) {
    const { obj, depth } = queue[i]!;
    containers.push(obj);
    for (const field of jsonFields) {
      const nested = tryParseJsonObject(obj[field]);
      if (!nested || seen.has(nested)) continue;
      if (depth >= maxDepth) {
        depthExceeded = true;
        continue;
      }
      seen.add(nested);
      queue.push({ obj: nested, depth: depth + 1 });
    }
    for (const field of directObjectFields) {
      const nested = asObject(obj[field]);
      if (!nested || seen.has(nested)) continue;
      if (depth >= maxDepth) {
        depthExceeded = true;
        continue;
      }
      seen.add(nested);
      queue.push({ obj: nested, depth: depth + 1 });
    }
  }

  return { containers, depthExceeded };
}

function inspectNestedAntigravityObject(
  obj: JsonObject,
): "denied" | "nonfinal" | "ok" {
  const { containers, depthExceeded } = collectNestedContainers([obj]);
  if (depthExceeded) return "denied";
  let hasNonFinal = false;
  for (const container of containers) {
    if (
      hasExplicitErrorField(container) ||
      inspectExitCode(container) === "nonzero" ||
      hasNonEmptyStderr(container)
    ) {
      return "denied";
    }
    for (const field of ANTIGRAVITY_ANCESTOR_OUTPUT_FIELDS) {
      if (!Object.prototype.hasOwnProperty.call(container, field) || container[field] === undefined) continue;
      const raw = container[field];
      if ((NESTED_RESULT_OBJECT_FIELDS as readonly string[]).includes(field) && tryParseJsonObject(raw) !== undefined) {
        continue;
      }
      if (asObject(raw) !== undefined) continue;
      if (valueHasFailureBanner(raw)) return "denied";
    }
    if (hasNonCompletedStatus(container)) {
      hasNonFinal = true;
    }
  }
  return hasNonFinal ? "nonfinal" : "ok";
}

function evaluateAntigravityToolResponse(
  resp: JsonObject,
  nonce: string,
  ancestors: readonly JsonObject[] = [],
): { callId?: string; verdict: "confirmed" | "denied" | "none" } {
  const inner = asObject(resp.response) ?? asObject(resp.result) ?? asObject(resp.payload);
  let callId =
    nonEmptyTrimmedString(resp.tool_call_id) ??
    nonEmptyTrimmedString(resp.toolCallId) ??
    nonEmptyTrimmedString(resp.call_id) ??
    nonEmptyTrimmedString(resp.callId) ??
    nonEmptyTrimmedString(resp.tool_use_id) ??
    nonEmptyTrimmedString(resp.id) ??
    (inner
      ? nonEmptyTrimmedString(inner.tool_call_id) ??
        nonEmptyTrimmedString(inner.toolCallId) ??
        nonEmptyTrimmedString(inner.call_id) ??
        nonEmptyTrimmedString(inner.callId) ??
        nonEmptyTrimmedString(inner.id)
      : undefined);
  if (!callId) {
    for (let i = ancestors.length - 1; i >= 0; i -= 1) {
      const ancestor = ancestors[i]!;
      callId =
        nonEmptyTrimmedString(ancestor.tool_call_id) ??
        nonEmptyTrimmedString(ancestor.toolCallId) ??
        nonEmptyTrimmedString(ancestor.call_id) ??
        nonEmptyTrimmedString(ancestor.callId) ??
        nonEmptyTrimmedString(ancestor.tool_use_id);
      if (callId) break;
    }
  }
  if (!callId) return { verdict: "none" };

  const respName = nonEmptyTrimmedString(resp.name) ?? (inner ? nonEmptyTrimmedString(inner.name) : undefined);
  if (respName !== undefined && respName !== "run_command") {
    return { callId, verdict: "none" };
  }

  const outerExit = inspectExitCode(resp);
  const innerExit = inner ? inspectExitCode(inner) : "absent";
  const allContainers: JsonObject[] = [...ancestors, resp, ...(inner ? [inner] : [])];
  const containerSet = new Set<JsonObject>(allContainers);

  for (const container of allContainers) {
    if (
      hasExplicitErrorField(container) ||
      inspectExitCode(container) === "nonzero" ||
      hasNonEmptyStderr(container)
    ) {
      return { callId, verdict: "denied" };
    }
  }

  // Inspect output/text fields on ancestor envelopes so an outer TOOL_RESPONSE (or other ancestor)
  // carrying a denial/error in `output`/`stdout`/`content`/`text`/`result` is preserved even when
  // its nested response contains a clean nonce for the same call.
  let ancestorNonFinal = false;
  let ancestorOutputConflict = false;
  for (const ancestor of ancestors) {
    const ancestorType = typeof ancestor.type === "string" ? ancestor.type.trim().toLowerCase() : "";
    const isAncestorResponseEnvelope = ANTIGRAVITY_RESPONSE_TYPES.has(ancestorType);
    for (const field of ANTIGRAVITY_ANCESTOR_OUTPUT_FIELDS) {
      if (!Object.prototype.hasOwnProperty.call(ancestor, field) || ancestor[field] === undefined) continue;
      const raw = ancestor[field];
      const rawObj = asObject(raw);
      if (rawObj && containerSet.has(rawObj)) continue;
      const parsed = tryParseJsonObject(raw);
      if (parsed) {
        if (field === "content" && Array.isArray(parsed.parts)) continue;
        const nestedVerdict = inspectNestedAntigravityObject(parsed);
        if (nestedVerdict === "denied") {
          return { callId, verdict: "denied" };
        }
        if (nestedVerdict === "nonfinal") {
          ancestorNonFinal = true;
        }
        if (ANTIGRAVITY_DIRECT_OUTPUT_FIELDS.has(field) || isAncestorResponseEnvelope) {
          ancestorOutputConflict = true;
        }
        continue;
      }
      if (
        valueHasFailureBanner(raw, {
          skipObjects: containerSet,
          skipAntigravityResponseItems: true,
        })
      ) {
        return { callId, verdict: "denied" };
      }
      if (ANTIGRAVITY_DIRECT_OUTPUT_FIELDS.has(field) || isAncestorResponseEnvelope) {
        if (Array.isArray(raw)) {
          for (const item of raw) {
            if (typeof item === "string") {
              if (item.trim().length > 0 && !outputIsCleanAntigravityBindNonce(item, nonce)) {
                ancestorOutputConflict = true;
              }
              continue;
            }
            const itemObj = asObject(item);
            if (!itemObj) {
              ancestorOutputConflict = true;
              continue;
            }
            if (containerSet.has(itemObj) || isAntigravityNestedOrTypedResponse(itemObj)) continue;
            if (
              typeof itemObj.text !== "string" ||
              (itemObj.text.trim().length > 0 && !outputIsCleanAntigravityBindNonce(itemObj.text, nonce))
            ) {
              ancestorOutputConflict = true;
            }
          }
        } else {
          const text = extractTextContent(raw);
          if (text === undefined || (text.trim().length > 0 && !outputIsCleanAntigravityBindNonce(text, nonce))) {
            ancestorOutputConflict = true;
          }
        }
      }
    }
  }

  const outputCandidates: unknown[] = [];
  for (const container of inner ? [inner, resp] : [resp]) {
    for (const field of ANTIGRAVITY_OUTPUT_FIELDS) {
      if (Object.prototype.hasOwnProperty.call(container, field) && container[field] !== undefined) {
        if (container === resp && field === "result" && container[field] === inner) continue;
        outputCandidates.push(container[field]);
      }
    }
    if (container === resp) {
      for (const extraField of ["response", "payload"] as const) {
        const extraVal = container[extraField];
        if (extraVal !== undefined && extraVal !== inner) {
          outputCandidates.push(extraVal);
        }
      }
    }
  }

  let allOutputsClean = outputCandidates.length > 0;
  for (const raw of outputCandidates) {
    const parsed = tryParseJsonObject(raw);
    if (parsed) {
      const nestedVerdict = inspectNestedAntigravityObject(parsed);
      if (nestedVerdict === "denied") {
        return { callId, verdict: "denied" };
      }
      allOutputsClean = false;
      continue;
    }
    if (valueHasFailureBanner(raw)) {
      return { callId, verdict: "denied" };
    }
    const text = extractTextContent(raw);
    if (text === undefined) {
      allOutputsClean = false;
      continue;
    }
    if (textHasCodexFailureBanner(text)) {
      return { callId, verdict: "denied" };
    }
    if (!outputIsCleanAntigravityBindNonce(text, nonce)) {
      allOutputsClean = false;
    }
  }

  if (ancestorNonFinal || allContainers.some((container) => hasNonCompletedStatus(container))) {
    return { callId, verdict: "none" };
  }

  if (ancestorOutputConflict) {
    return { callId, verdict: "none" };
  }

  if (outputCandidates.length > 0) {
    return { callId, verdict: allOutputsClean ? "confirmed" : "none" };
  }

  const ownStatusValues = [
    resp.status,
    asObject(resp.metadata)?.status,
    inner?.status,
    inner ? asObject(inner.metadata)?.status : undefined,
  ].filter((v) => v !== undefined);
  const hasCompletedStatus = ownStatusValues.length > 0 && ownStatusValues.every((v) => isCompletedToolStatus(v));
  const hasZeroExit = outerExit === "zero" || innerExit === "zero";

  if (hasCompletedStatus && hasZeroExit) {
    return { callId, verdict: "confirmed" };
  }
  return { callId, verdict: "none" };
}

const CODEX_STDERR_FIELDS = ["stderr", "rawStderr"] as const;
const CODEX_OUTPUT_FIELDS = [
  "aggregated_output",
  "formatted_output",
  "stdout",
  "rawStdout",
  "output",
  "result",
] as const;
const CODEX_FAILURE_TEXT_FIELDS = [
  ...CODEX_OUTPUT_FIELDS,
  "response",
  "payload",
  "content",
  "text",
] as const;

function tryParseJsonObject(value: unknown): JsonObject | undefined {
  const direct = asObject(value);
  if (direct) return direct;
  if (typeof value === "string") {
    const trimmed = value.trim();
    if (trimmed.startsWith("{") && trimmed.endsWith("}")) {
      try {
        return asObject(JSON.parse(trimmed));
      } catch {
        return undefined;
      }
    }
  }
  return undefined;
}

function textHasCodexFailureBanner(text: string): boolean {
  return CODEX_NON_ZERO_EXIT_BANNER_RE.test(text) || CODEX_DENIAL_TEXT_RE.test(text);
}

function collectCodexContainers(record: JsonObject | undefined, payload: JsonObject): CollectedContainers {
  return collectNestedContainers(
    [record, payload],
    NESTED_RESULT_OBJECT_FIELDS,
    DIRECT_OUTPUT_OBJECT_FIELDS,
  );
}

function codexContainersHaveFailure(containers: readonly JsonObject[]): boolean {
  for (const container of containers) {
    if (hasExplicitErrorField(container) || inspectExitCode(container) === "nonzero") {
      return true;
    }
    const meta = asObject(container.metadata);
    for (const target of meta ? [container, meta] : [container]) {
      for (const field of CODEX_STDERR_FIELDS) {
        if (valueHasFailureBanner(target[field])) {
          return true;
        }
      }
    }
    for (const field of CODEX_FAILURE_TEXT_FIELDS) {
      const raw = container[field];
      if (raw === undefined) continue;
      // When output/result is an object or JSON-encoded object, collectCodexContainers has already
      // recursively collected it into `containers` (or set `depthExceeded = true` to fail closed),
      // so inspecting it structurally avoids false positives on benign keys like `"denied":false`.
      if ((NESTED_RESULT_OBJECT_FIELDS as readonly string[]).includes(field) && tryParseJsonObject(raw) !== undefined) {
        continue;
      }
      if (asObject(raw) !== undefined) {
        continue;
      }
      if (valueHasFailureBanner(raw)) {
        return true;
      }
    }
  }
  return false;
}

function evaluateCodexCallOutput(
  payload: JsonObject,
  nonce: string,
  record?: JsonObject,
): "confirmed" | "denied" | "none" {
  const rawOutput = payload.output;
  const parsedObj = tryParseJsonObject(rawOutput);
  const { containers, depthExceeded } = collectCodexContainers(record, payload);

  if (depthExceeded || codexContainersHaveFailure(containers)) {
    return "denied";
  }

  if (containers.some((container) => hasNonCompletedStatus(container))) {
    return "none";
  }

  let outputText: string | undefined;
  if (parsedObj) {
    outputText =
      typeof parsedObj.output === "string"
        ? parsedObj.output
        : typeof parsedObj.stdout === "string"
          ? parsedObj.stdout
          : "";
  } else if (typeof rawOutput === "string") {
    outputText = rawOutput;
  }

  if (outputText !== undefined && outputContainsStandaloneNonceLine(outputText, nonce)) {
    return "confirmed";
  }
  return "none";
}

function evaluateCodexExecCommandEnd(
  payload: JsonObject,
  nonce: string,
  record?: JsonObject,
): "confirmed" | "denied" | "none" {
  const { containers, depthExceeded } = collectCodexContainers(record, payload);
  if (depthExceeded || codexContainersHaveFailure(containers)) {
    return "denied";
  }
  if (containers.some((container) => hasNonCompletedStatus(container))) {
    return "none";
  }
  const outputContainers: JsonObject[] = [payload];
  for (const field of ["output", "result"] as const) {
    const parsed = tryParseJsonObject(payload[field]);
    if (parsed) outputContainers.push(parsed);
  }
  for (const container of outputContainers) {
    for (const field of CODEX_OUTPUT_FIELDS) {
      const raw = container[field];
      if ((NESTED_RESULT_OBJECT_FIELDS as readonly string[]).includes(field) && tryParseJsonObject(raw) !== undefined) {
        continue;
      }
      const text = extractTextContent(raw);
      if (text !== undefined && outputContainsStandaloneNonceLine(text, nonce)) {
        return "confirmed";
      }
    }
  }
  return "none";
}

/** Commands from structured command-execution records only (never tool output or prose). */
function executedCommands(record: JsonObject, agent: DiscoveredAgentKind): BindCommand[] {
  if (agent === "claude") {
    if (record.type !== "assistant") return [];
    const content = asObject(record.message)?.content;
    if (!Array.isArray(content)) return [];
    const out: BindCommand[] = [];
    for (const block of content) {
      const b = asObject(block);
      if (b?.type !== "tool_use") continue;
      if (b.is_error === true || isFailedToolStatus(b.status)) continue;
      const schema = lookupToolSchema(CLAUDE_TOOL_SCHEMAS, b.name);
      if (!schema) continue;
      const cmd = commandFromSchema(asObject(b.input), schema);
      if (cmd !== undefined) out.push(cmd);
    }
    return out;
  }
  if (agent === "codex") {
    const payload = asObject(record.payload);
    if (!payload) return [];
    if (record.type === "response_item") {
      if (
        hasExplicitErrorField(record) ||
        hasExplicitErrorField(payload) ||
        inspectExitCode(record) === "nonzero" ||
        inspectExitCode(payload) === "nonzero"
      ) {
        return [];
      }
      if (payload.type === "function_call" || payload.type === "custom_tool_call") {
        const schema = lookupToolSchema(CODEX_TOOL_SCHEMAS, payload.name);
        if (!schema) return [];
        const rawArgs = payload.type === "function_call" ? payload.arguments : payload.input;
        const cmd = commandFromSchema(parseArguments(rawArgs), schema);
        return cmd !== undefined ? [cmd] : [];
      }
      if (payload.type === "local_shell_call") {
        const action = asObject(payload.action);
        if (!action || (action.type !== undefined && action.type !== "exec")) return [];
        const cmd = commandFromSchema(action, { field: "command", valueKind: "argv" });
        return cmd !== undefined ? [cmd] : [];
      }
      return [];
    }
    if (record.type === "event_msg" && payload.type === "exec_command_begin") {
      if (
        hasExplicitErrorField(record) ||
        hasExplicitErrorField(payload) ||
        inspectExitCode(record) === "nonzero" ||
        inspectExitCode(payload) === "nonzero"
      ) {
        return [];
      }
      const cmd = commandFromSchema(payload, { field: "command", valueKind: "argv" });
      return cmd !== undefined ? [cmd] : [];
    }
    return [];
  }
  if (agent === "antigravity") {
    if (record.type !== "PLANNER_RESPONSE" || !Array.isArray(record.tool_calls)) return [];
    const out: BindCommand[] = [];
    for (const call of record.tool_calls) {
      const c = asObject(call);
      if (c?.name !== "run_command") continue;
      if (hasExplicitErrorField(c) || inspectExitCode(c) === "nonzero") continue;
      const args = asObject(c.args);
      if (typeof args?.CommandLine !== "string") continue;
      const unwrapped = unwrapJsonQuotedString(args.CommandLine);
      if (typeof unwrapped === "string") {
        out.push({ kind: "shell", text: unwrapped });
      }
    }
    return out;
  }
  // generic RawAgentEvent JSONL
  if (record.kind === "tool_call") {
    if (hasExplicitErrorField(record) || inspectExitCode(record) === "nonzero") return [];
    const schema = lookupToolSchema(GENERIC_TOOL_SCHEMAS, record.toolName);
    if (!schema) return [];
    const command = commandFromSchema(record, schema);
    return command !== undefined ? [command] : [];
  }
  return [];
}

/**
 * True when `line` is a structured command-execution record (for `agent`'s log format) whose
 * command runs `echo <nonce>`. Tool results, user/assistant text, and stdout never match.
 */
export function isStructuredBindExecutionLine(line: string, agent: DiscoveredAgentKind, nonce: string): boolean {
  if (typeof nonce !== "string" || !BIND_NONCE_PATTERN.test(nonce)) return false;
  if (typeof line !== "string" || !line.includes(nonce)) return false;
  let record: JsonObject | undefined;
  try {
    record = asObject(JSON.parse(line));
  } catch {
    return false;
  }
  if (!record) return false;
  return executedCommands(record, agent).some((command) => commandMatchesBindNonce(command, nonce));
}

/**
 * Scans a transcript's JSONL lines and correlates tool call requests with execution evidence so
 * denied, aborted, or pending unapproved tool requests can never bind a session.
 */
export function transcriptLinesHaveBindExecution(
  lines: readonly string[],
  agent: DiscoveredAgentKind,
  nonce: string,
): boolean {
  if (typeof nonce !== "string" || !BIND_NONCE_PATTERN.test(nonce)) return false;

  if (agent === "claude") {
    const requestedBindIds = new Set<string>();
    const confirmedBindIds = new Set<string>();
    const deniedIds = new Set<string>();

    for (const rawLine of lines) {
      const trimmed = rawLine.trim();
      if (!trimmed) continue;
      if (!trimmed.includes(nonce) && !trimmed.includes("tool_result")) continue;
      let record: JsonObject | undefined;
      try {
        record = asObject(JSON.parse(trimmed));
      } catch {
        continue;
      }
      if (!record) continue;

      if (record.type === "assistant") {
        const message = asObject(record.message);
        const content = message?.content;
        if (!Array.isArray(content)) continue;
        for (const block of content) {
          const b = asObject(block);
          if (b?.type !== "tool_use") continue;
          const id = nonEmptyTrimmedString(b.id);
          if (!id) continue;
          if (
            hasExplicitErrorField(record) ||
            hasExplicitErrorField(message!) ||
            hasExplicitErrorField(b) ||
            inspectExitCode(record) === "nonzero" ||
            inspectExitCode(message!) === "nonzero" ||
            inspectExitCode(b) === "nonzero"
          ) {
            deniedIds.add(id);
            continue;
          }
          const schema = lookupToolSchema(CLAUDE_TOOL_SCHEMAS, b.name);
          if (!schema) continue;
          const cmd = commandFromSchema(asObject(b.input), schema);
          if (cmd !== undefined && commandMatchesBindNonce(cmd, nonce)) {
            requestedBindIds.add(id);
          }
        }
        continue;
      }

      if (record.type === "user") {
        const message = asObject(record.message);
        const content = message?.content;
        if (!Array.isArray(content)) continue;
        for (const block of content) {
          const b = asObject(block);
          if (b?.type !== "tool_result") continue;
          const toolUseId = nonEmptyTrimmedString(b.tool_use_id);
          if (!toolUseId) continue;

          const rawToolUseResults = [
            record.toolUseResult,
            record.tool_use_result,
            b.toolUseResult,
            b.tool_use_result,
          ].filter((value) => value !== undefined);
          const toolUseResultObjects: JsonObject[] = [];
          const toolUseResultNonObjects: unknown[] = [];
          for (const value of rawToolUseResults) {
            const parsed = tryParseJsonObject(value);
            if (parsed) {
              toolUseResultObjects.push(parsed);
            } else {
              toolUseResultNonObjects.push(value);
            }
          }
          const nestedToolUseResults = collectNestedContainers(toolUseResultObjects);
          if (nestedToolUseResults.depthExceeded) {
            deniedIds.add(toolUseId);
            continue;
          }

          const containers: JsonObject[] = [record, message!, b, ...nestedToolUseResults.containers];
          if (
            containers.some(
              (container) =>
                hasExplicitErrorField(container) ||
                inspectExitCode(container) === "nonzero" ||
                container.interrupted === true ||
                asObject(container.metadata)?.interrupted === true ||
                hasNonEmptyStderr(container),
            ) ||
            toolUseResultNonObjects.some((value) => valueHasFailureBanner(value))
          ) {
            deniedIds.add(toolUseId);
            continue;
          }

          let toolUseResultDenied = false;
          let toolUseResultOutputConflict = false;
          for (const container of nestedToolUseResults.containers) {
            for (const field of ANTIGRAVITY_ANCESTOR_OUTPUT_FIELDS) {
              if (!Object.prototype.hasOwnProperty.call(container, field) || container[field] === undefined) continue;
              const raw = container[field];
              if (
                (NESTED_RESULT_OBJECT_FIELDS as readonly string[]).includes(field) &&
                tryParseJsonObject(raw) !== undefined
              ) {
                continue;
              }
              if (asObject(raw) !== undefined) continue;
              if (valueHasFailureBanner(raw)) {
                toolUseResultDenied = true;
                break;
              }
              const fieldText = extractTextContent(raw);
              if (
                fieldText !== undefined &&
                fieldText.trim().length > 0 &&
                !outputIsCleanBindNonce(fieldText, nonce)
              ) {
                toolUseResultOutputConflict = true;
              }
            }
            if (toolUseResultDenied) break;
          }
          if (!toolUseResultDenied) {
            for (const field of ["stdout", "rawStdout", "output", "aggregated_output", "formatted_output", "text", "result", "response", "payload"] as const) {
              if (!Object.prototype.hasOwnProperty.call(b, field) || b[field] === undefined) continue;
              const raw = b[field];
              const parsed = tryParseJsonObject(raw);
              if (parsed) {
                const nestedBlock = collectNestedContainers([parsed]);
                if (
                  nestedBlock.depthExceeded ||
                  nestedBlock.containers.some(
                    (c) =>
                      hasExplicitErrorField(c) ||
                      inspectExitCode(c) === "nonzero" ||
                      c.interrupted === true ||
                      asObject(c.metadata)?.interrupted === true ||
                      hasNonEmptyStderr(c) ||
                      ANTIGRAVITY_ANCESTOR_OUTPUT_FIELDS.some((f) => {
                        const v = c[f];
                        if (v === undefined) return false;
                        if ((NESTED_RESULT_OBJECT_FIELDS as readonly string[]).includes(f) && tryParseJsonObject(v) !== undefined) {
                          return false;
                        }
                        if (asObject(v) !== undefined) return false;
                        return valueHasFailureBanner(v);
                      }),
                  )
                ) {
                  toolUseResultDenied = true;
                  break;
                }
                continue;
              }
              if (valueHasFailureBanner(raw)) {
                toolUseResultDenied = true;
                break;
              }
            }
          }
          if (toolUseResultDenied || valueHasFailureBanner(b.content)) {
            deniedIds.add(toolUseId);
            continue;
          }

          const text = extractTextContent(b.content);
          // When status (or metadata.status) is explicitly present on the tool_result or its
          // enclosing record/message, require an affirmative completed status while preserving
          // ordinary status-less Claude tool_result blocks.
          if (containers.some((container) => hasNonCompletedStatus(container))) {
            continue;
          }
          if (toolUseResultOutputConflict) {
            continue;
          }
          if (!requestedBindIds.has(toolUseId)) continue;
          if (text !== undefined && outputIsCleanBindNonce(text, nonce)) {
            confirmedBindIds.add(toolUseId);
          }
        }
      }
    }

    for (const id of confirmedBindIds) {
      if (!deniedIds.has(id)) return true;
    }
    return false;
  }

  if (agent === "codex") {
    const requestedBindCallIds = new Set<string>();
    const confirmedCallIds = new Set<string>();
    const deniedCallIds = new Set<string>();

    for (const rawLine of lines) {
      const trimmed = rawLine.trim();
      if (!trimmed) continue;
      if (
        !trimmed.includes(nonce) &&
        !trimmed.includes("exec_command_begin") &&
        !trimmed.includes("exec_command_end") &&
        !trimmed.includes("_call_output")
      ) {
        continue;
      }
      let record: JsonObject | undefined;
      try {
        record = asObject(JSON.parse(trimmed));
      } catch {
        continue;
      }
      if (!record) continue;
      const payload = asObject(record.payload);
      if (!payload) continue;

      if (record.type === "response_item") {
        if (payload.type === "function_call" || payload.type === "custom_tool_call") {
          const callId = nonEmptyTrimmedString(payload.call_id);
          if (!callId) continue;
          if (
            hasExplicitErrorField(record) ||
            hasExplicitErrorField(payload) ||
            inspectExitCode(record) === "nonzero" ||
            inspectExitCode(payload) === "nonzero"
          ) {
            deniedCallIds.add(callId);
            continue;
          }
          const schema = lookupToolSchema(CODEX_TOOL_SCHEMAS, payload.name);
          if (!schema) continue;
          const rawArgs = payload.type === "function_call" ? payload.arguments : payload.input;
          const cmd = commandFromSchema(parseArguments(rawArgs), schema);
          if (cmd !== undefined && commandMatchesBindNonce(cmd, nonce)) {
            requestedBindCallIds.add(callId);
          }
          continue;
        }
        if (payload.type === "local_shell_call") {
          const callId = nonEmptyTrimmedString(payload.call_id) ?? nonEmptyTrimmedString(payload.id);
          if (!callId) continue;
          if (
            hasExplicitErrorField(record) ||
            hasExplicitErrorField(payload) ||
            inspectExitCode(record) === "nonzero" ||
            inspectExitCode(payload) === "nonzero"
          ) {
            deniedCallIds.add(callId);
            continue;
          }
          const action = asObject(payload.action);
          if (!action || (action.type !== undefined && action.type !== "exec")) continue;
          const cmd = commandFromSchema(action, { field: "command", valueKind: "argv" });
          if (cmd !== undefined && commandMatchesBindNonce(cmd, nonce)) {
            requestedBindCallIds.add(callId);
          }
          continue;
        }
        if (
          payload.type === "function_call_output" ||
          payload.type === "custom_tool_call_output" ||
          payload.type === "local_shell_call_output"
        ) {
          const callId = nonEmptyTrimmedString(payload.call_id) ?? nonEmptyTrimmedString(payload.id);
          if (!callId) continue;
          const verdict = evaluateCodexCallOutput(payload, nonce, record);
          if (verdict === "denied") {
            deniedCallIds.add(callId);
          } else if (verdict === "confirmed" && requestedBindCallIds.has(callId)) {
            confirmedCallIds.add(callId);
          }
        }
        continue;
      }

      if (record.type === "event_msg") {
        if (payload.type === "exec_command_begin") {
          const callId = nonEmptyTrimmedString(payload.call_id);
          if (!callId) continue;
          if (
            hasExplicitErrorField(record) ||
            hasExplicitErrorField(payload) ||
            inspectExitCode(record) === "nonzero" ||
            inspectExitCode(payload) === "nonzero"
          ) {
            deniedCallIds.add(callId);
            continue;
          }
          if (payload.command !== undefined) {
            const cmd = commandFromSchema(payload, { field: "command", valueKind: "argv" });
            if (cmd !== undefined && commandMatchesBindNonce(cmd, nonce)) {
              requestedBindCallIds.add(callId);
            }
          }
          continue;
        }
        if (payload.type === "exec_command_end") {
          const callId = nonEmptyTrimmedString(payload.call_id);
          if (!callId) continue;
          const verdict = evaluateCodexExecCommandEnd(payload, nonce, record);
          if (verdict === "denied") {
            deniedCallIds.add(callId);
          } else if (verdict === "confirmed" && requestedBindCallIds.has(callId)) {
            confirmedCallIds.add(callId);
          }
        }
      }
    }

    for (const callId of confirmedCallIds) {
      if (!deniedCallIds.has(callId)) return true;
    }
    return false;
  }

  if (agent === "antigravity") {
    const requestedBindIds = new Set<string>();
    const confirmedBindIds = new Set<string>();
    const deniedIds = new Set<string>();

    for (const rawLine of lines) {
      const trimmed = rawLine.trim();
      if (!trimmed || !trimmed.startsWith("{")) continue;
      let record: JsonObject | undefined;
      try {
        record = asObject(JSON.parse(trimmed));
      } catch {
        continue;
      }
      if (!record) continue;

      if (record.type === "PLANNER_RESPONSE" && Array.isArray(record.tool_calls)) {
        const recordFailed = hasExplicitErrorField(record) || inspectExitCode(record) === "nonzero";
        for (const call of record.tool_calls) {
          const c = asObject(call);
          if (c?.name !== "run_command") continue;
          const id =
            nonEmptyTrimmedString(c.id) ??
            nonEmptyTrimmedString(c.call_id) ??
            nonEmptyTrimmedString(c.callId) ??
            nonEmptyTrimmedString(c.tool_call_id) ??
            nonEmptyTrimmedString(c.toolCallId);
          if (!id) continue;
          if (recordFailed || hasExplicitErrorField(c) || inspectExitCode(c) === "nonzero") {
            deniedIds.add(id);
            continue;
          }
          const args = asObject(c.args);
          if (typeof args?.CommandLine !== "string") continue;
          const unwrapped = unwrapJsonQuotedString(args.CommandLine);
          if (typeof unwrapped === "string" && commandMatchesBindNonce({ kind: "shell", text: unwrapped }, nonce)) {
            requestedBindIds.add(id);
          }
        }
      }

      const responses = extractAntigravityResponseObjects(record);
      const recordVerdicts = new Map<string, Set<"confirmed" | "denied" | "none">>();
      for (const { resp, ancestors } of responses) {
        const { callId, verdict } = evaluateAntigravityToolResponse(resp, nonce, ancestors);
        if (!callId) continue;
        let verdicts = recordVerdicts.get(callId);
        if (!verdicts) {
          verdicts = new Set();
          recordVerdicts.set(callId, verdicts);
        }
        verdicts.add(verdict);
      }
      for (const [callId, verdicts] of recordVerdicts) {
        if (verdicts.has("denied")) {
          deniedIds.add(callId);
        } else if (verdicts.has("confirmed") && !verdicts.has("none") && requestedBindIds.has(callId)) {
          confirmedBindIds.add(callId);
        }
      }
    }

    for (const id of confirmedBindIds) {
      if (!deniedIds.has(id)) return true;
    }
    return false;
  }

  if (agent === "generic") {
    const requestedBindIds = new Set<string>();
    const confirmedBindIds = new Set<string>();
    const deniedIds = new Set<string>();
    let anonymousConfirmSeq = 0;

    for (const rawLine of lines) {
      const trimmed = rawLine.trim();
      if (!trimmed || !trimmed.startsWith("{")) continue;
      let record: JsonObject | undefined;
      try {
        record = asObject(JSON.parse(trimmed));
      } catch {
        continue;
      }
      if (!record) continue;

      const kind = typeof record.kind === "string" ? record.kind : "";

      if (kind === "tool_call") {
        const callId =
          nonEmptyTrimmedString(record.call_id) ??
          nonEmptyTrimmedString(record.callId) ??
          nonEmptyTrimmedString(record.tool_call_id) ??
          nonEmptyTrimmedString(record.toolCallId) ??
          nonEmptyTrimmedString(record.id);

        const exitState = inspectExitCode(record);
        const failed =
          hasExplicitErrorField(record) ||
          exitState === "nonzero" ||
          (typeof record.stderr === "string" && record.stderr.trim().length > 0) ||
          (typeof record.rawStderr === "string" && record.rawStderr.trim().length > 0);
        if (failed) {
          if (callId) deniedIds.add(callId);
          continue;
        }

        const schema = lookupToolSchema(GENERIC_TOOL_SCHEMAS, record.toolName);
        const command = schema ? commandFromSchema(record, schema) : undefined;
        const matchesCommand = command !== undefined && commandMatchesBindNonce(command, nonce);

        if (matchesCommand && callId) {
          requestedBindIds.add(callId);
        }
        const isKnownBindRequest =
          matchesCommand ||
          (callId !== undefined &&
            requestedBindIds.has(callId) &&
            (record.toolName === undefined || schema !== undefined) &&
            record.command === undefined);
        if (!isKnownBindRequest) continue;

        // Pending/running/in_progress/unknown statuses NEVER confirm.
        if (hasNonCompletedStatus(record)) {
          continue;
        }

        const outputCandidates: unknown[] = [];
        for (const field of ["rawStdout", "stdout", "output"]) {
          if (Object.prototype.hasOwnProperty.call(record, field) && record[field] !== undefined) {
            outputCandidates.push(record[field]);
          }
        }
        let hasCleanInlineOutput = false;
        let inlineOutputInvalid = false;
        for (const raw of outputCandidates) {
          const text = extractTextContent(raw);
          if (text === undefined) {
            inlineOutputInvalid = true;
            break;
          }
          if (CODEX_NON_ZERO_EXIT_BANNER_RE.test(text) || CODEX_DENIAL_TEXT_RE.test(text)) {
            if (callId) deniedIds.add(callId);
            inlineOutputInvalid = true;
            break;
          }
          if (!outputIsCleanBindNonce(text, nonce)) {
            inlineOutputInvalid = true;
            break;
          }
          hasCleanInlineOutput = true;
        }
        if (inlineOutputInvalid) continue;

        const hasAffirmativeCompletion =
          isCompletedToolStatus(record.status) || exitState === "zero" || hasCleanInlineOutput;
        if (hasAffirmativeCompletion) {
          const confirmKey = callId ?? `__generic_anon_${++anonymousConfirmSeq}`;
          confirmedBindIds.add(confirmKey);
        }
        continue;
      }

      if (kind === "tool_result") {
        const callId =
          nonEmptyTrimmedString(record.tool_call_id) ??
          nonEmptyTrimmedString(record.toolCallId) ??
          nonEmptyTrimmedString(record.call_id) ??
          nonEmptyTrimmedString(record.callId) ??
          nonEmptyTrimmedString(record.tool_use_id) ??
          nonEmptyTrimmedString(record.toolUseId) ??
          nonEmptyTrimmedString(record.id);
        if (!callId) continue;

        if (record.toolName !== undefined && !lookupToolSchema(GENERIC_TOOL_SCHEMAS, record.toolName)) {
          continue;
        }

        const exitState = inspectExitCode(record);
        if (
          hasExplicitErrorField(record) ||
          exitState === "nonzero" ||
          (typeof record.stderr === "string" && record.stderr.trim().length > 0) ||
          (typeof record.rawStderr === "string" && record.rawStderr.trim().length > 0)
        ) {
          deniedIds.add(callId);
          continue;
        }

        if (hasNonCompletedStatus(record)) {
          continue;
        }

        const outputCandidates: unknown[] = [];
        for (const field of ["rawStdout", "stdout", "output", "content", "text", "result"]) {
          if (Object.prototype.hasOwnProperty.call(record, field) && record[field] !== undefined) {
            outputCandidates.push(record[field]);
          }
        }
        let hasCleanOutput = false;
        let outputInvalid = false;
        for (const raw of outputCandidates) {
          const text = extractTextContent(raw);
          if (text === undefined) {
            outputInvalid = true;
            break;
          }
          if (CODEX_NON_ZERO_EXIT_BANNER_RE.test(text) || CODEX_DENIAL_TEXT_RE.test(text)) {
            deniedIds.add(callId);
            outputInvalid = true;
            break;
          }
          if (!outputIsCleanBindNonce(text, nonce)) {
            outputInvalid = true;
            break;
          }
          hasCleanOutput = true;
        }
        if (outputInvalid) continue;
        if (!requestedBindIds.has(callId)) continue;

        if (hasCleanOutput || (isCompletedToolStatus(record.status) && exitState === "zero")) {
          confirmedBindIds.add(callId);
        }
      }
    }

    for (const id of confirmedBindIds) {
      if (!deniedIds.has(id)) return true;
    }
    return false;
  }

  return false;
}

interface CandidateVersionStamp {
  readonly dev: bigint;
  readonly ino: bigint;
  readonly size: bigint;
  readonly mtimeNs: bigint | undefined;
  readonly ctimeNs: bigint | undefined;
  readonly mtimeMs: number;
  readonly ctimeMs: number;
}

type TailBindScanOutcome =
  | { status: "match"; stamp: CandidateVersionStamp }
  | { status: "no_match"; stamp: CandidateVersionStamp }
  | { status: "incomplete"; stamp: CandidateVersionStamp }
  | { status: "changed" }
  | { status: "unreadable" };

function parseSha256Hex(value: string | undefined): Buffer | undefined {
  if (typeof value !== "string" || !/^[0-9a-fA-F]{64}$/.test(value)) return undefined;
  const buf = Buffer.from(value, "hex");
  return buf.length === 32 ? buf : undefined;
}

function readStatTimestamp(
  stat: { ctimeNs?: unknown; mtimeNs?: unknown; ctimeMs?: unknown; mtimeMs?: unknown },
  field: "ctime" | "mtime",
): bigint | number | undefined {
  const ns = field === "ctime" ? stat.ctimeNs : stat.mtimeNs;
  if (typeof ns === "bigint") return ns;
  const ms = field === "ctime" ? stat.ctimeMs : stat.mtimeMs;
  if (typeof ms === "number" && Number.isFinite(ms)) return ms;
  return undefined;
}

function readExactFdRange(
  fd: number,
  buffer: Buffer,
  length: number,
  position: number,
  fsReadSync: typeof readSync,
): boolean {
  let totalRead = 0;
  while (totalRead < length) {
    const remaining = length - totalRead;
    let bytesRead: number;
    try {
      bytesRead = fsReadSync(fd, buffer, totalRead, remaining, position + totalRead);
    } catch (err) {
      if ((err as NodeJS.ErrnoException).code === "EINTR") continue;
      return false;
    }
    if (bytesRead <= 0 || bytesRead > remaining) return false;
    totalRead += bytesRead;
  }
  return true;
}

function toBigIntStatField(value: number | bigint): bigint | undefined {
  if (typeof value === "bigint") return value;
  if (typeof value === "number" && Number.isFinite(value)) return BigInt(Math.trunc(value));
  return undefined;
}

function nsToMs(ns: bigint): number {
  return Number(ns / 1_000_000_000n) * 1000 + Number(ns % 1_000_000_000n) / 1_000_000;
}

function extractVersionStamp(stat: Stats | BigIntStats): CandidateVersionStamp | undefined {
  if (!stat.isFile()) return undefined;
  const nlink = toBigIntStatField(stat.nlink);
  if (nlink === undefined || nlink <= 0n) return undefined;
  const dev = parseExactStatId(stat.dev);
  const ino = parseExactStatId(stat.ino);
  const size = parseExactStatSize(stat.size);
  if (dev === undefined || ino === undefined || size === undefined) return undefined;

  const big = stat as Partial<BigIntStats>;
  const mtimeNs = typeof big.mtimeNs === "bigint" ? big.mtimeNs : undefined;
  const ctimeNs = typeof big.ctimeNs === "bigint" ? big.ctimeNs : undefined;
  const mtimeMs = mtimeNs !== undefined ? nsToMs(mtimeNs) : Number(stat.mtimeMs);
  const ctimeMs = ctimeNs !== undefined ? nsToMs(ctimeNs) : Number(stat.ctimeMs);
  if (!Number.isFinite(mtimeMs) || !Number.isFinite(ctimeMs)) return undefined;

  return { dev, ino, size: BigInt(size), mtimeNs, ctimeNs, mtimeMs, ctimeMs };
}

function versionStampsEqual(a: CandidateVersionStamp, b: CandidateVersionStamp): boolean {
  if (a.dev !== b.dev || a.ino !== b.ino || a.size !== b.size) return false;
  if (a.mtimeNs !== undefined && b.mtimeNs !== undefined) {
    if (a.mtimeNs !== b.mtimeNs) return false;
  } else if (a.mtimeMs !== b.mtimeMs) {
    return false;
  }
  if (a.ctimeNs !== undefined && b.ctimeNs !== undefined) {
    if (a.ctimeNs !== b.ctimeNs) return false;
  } else if (a.ctimeMs !== b.ctimeMs) {
    return false;
  }
  return true;
}

function matchesExpectedIdentity(
  stamp: CandidateVersionStamp,
  expectedIdentity?: { dev?: FileStatId; ino?: FileStatId },
): boolean {
  if (expectedIdentity?.dev !== undefined && !sameStatId(expectedIdentity.dev, stamp.dev)) {
    return false;
  }
  if (expectedIdentity?.ino !== undefined && !sameStatId(expectedIdentity.ino, stamp.ino)) {
    return false;
  }
  return true;
}

function hashOpenFdPrefix(
  fd: number,
  byteLength: number,
  fsReadSync: typeof readSync,
): { digest: Buffer; lastByte: number | undefined } | undefined {
  const hash = createHash("sha256");
  if (byteLength === 0) {
    return { digest: hash.digest(), lastByte: undefined };
  }
  const chunkSize = Math.min(BASELINE_IO_CHUNK_BYTES, byteLength);
  const chunk = Buffer.allocUnsafe(chunkSize);
  let pos = 0;
  let lastByte: number | undefined;
  while (pos < byteLength) {
    const toRead = Math.min(chunkSize, byteLength - pos);
    if (!readExactFdRange(fd, chunk, toRead, pos, fsReadSync)) {
      return undefined;
    }
    hash.update(chunk.subarray(0, toRead));
    lastByte = chunk[toRead - 1];
    pos += toRead;
  }
  return { digest: hash.digest(), lastByte };
}

/**
 * Back up from `statSize` to the start of any trailing unfinished JSONL record (the byte
 * immediately after the last `\n` before `statSize`, or `0` if there is no `\n` and the file fits
 * within `maxScanBytes`). If the trailing unfinished record alone exceeds `maxScanBytes`, marks
 * `incomplete: true` so scanning a file larger than `maxScanBytes` fails closed.
 */
function findTrailingRecordBoundary(
  fd: number,
  statSize: number,
  maxScanBytes: number,
  fsReadSync: typeof readSync,
): { boundaryOffset: number; incomplete: boolean } | undefined {
  if (statSize === 0) {
    return { boundaryOffset: 0, incomplete: false };
  }
  // A newline at index `k` yields `boundaryOffset = k + 1` with `statSize - boundaryOffset <= maxScanBytes`
  // iff `k >= statSize - maxScanBytes - 1`.
  const windowStart = Math.max(0, statSize - maxScanBytes - 1);
  const windowLen = statSize - windowStart;
  const chunk = Buffer.allocUnsafe(Math.min(BASELINE_IO_CHUNK_BYTES, windowLen));
  let cursor = statSize;
  while (cursor > windowStart) {
    const chunkStart = Math.max(windowStart, cursor - chunk.length);
    const chunkLen = cursor - chunkStart;
    if (!readExactFdRange(fd, chunk, chunkLen, chunkStart, fsReadSync)) {
      return undefined;
    }
    const relNewline = chunk.subarray(0, chunkLen).lastIndexOf(0x0a);
    if (relNewline !== -1) {
      return { boundaryOffset: chunkStart + relNewline + 1, incomplete: false };
    }
    cursor = chunkStart;
  }
  if (windowStart === 0 && statSize <= maxScanBytes) {
    return { boundaryOffset: 0, incomplete: false };
  }
  return { boundaryOffset: 0, incomplete: true };
}

/**
 * Snapshot a candidate file's exact canonical identity `(dev, ino)`, verified JSONL record
 * boundary offset, and cryptographic SHA-256 digest of `[0, offset)` at nonce issuance.
 * Returns `undefined` if the path is not canonical, is a symlink, is not a regular file, fails
 * identity checks, or cannot be stat'd/read safely.
 */
export function captureCandidateBaseline(
  candidate: { sourceLocation: string; agent?: DiscoveredAgentKind; dev?: FileStatId; ino?: FileStatId },
  fsOps?: BindScanFsOps,
  options?: CaptureBaselineOptions,
): BindCandidateBaseline | undefined {
  const fsRealpathSync = fsOps?.realpathSync ?? realpathSync;
  const fsLstatSync = fsOps?.lstatSync ?? lstatSync;
  const fsOpenSync = fsOps?.openSync ?? openSync;
  const fsFstatSync = fsOps?.fstatSync ?? fstatSync;
  const fsReadSync = fsOps?.readSync ?? readSync;
  const fsCloseSync = fsOps?.closeSync ?? closeSync;
  const maxScanBytes = positiveInt(options?.maxScanBytes, DEFAULT_MAX_SCAN_BYTES);
  const maxBaselinePrefixBytes = positiveInt(options?.maxBaselinePrefixBytes, DEFAULT_MAX_BASELINE_PREFIX_BYTES);
  let fd: number | undefined;
  try {
    if (fsRealpathSync(candidate.sourceLocation) !== candidate.sourceLocation) return undefined;
    fd = fsOpenSync(candidate.sourceLocation, constants.O_RDONLY | constants.O_NONBLOCK | (constants.O_NOFOLLOW ?? 0));
    const stat = fsFstatSync(fd, { bigint: true } as Parameters<typeof fstatSync>[1]);
    const statDev = parseExactStatId(stat.dev);
    const statIno = parseExactStatId(stat.ino);
    const statSize = parseExactStatSize(stat.size);
    const statCtime = readStatTimestamp(stat, "ctime");
    const statMtime = readStatTimestamp(stat, "mtime");
    if (
      !stat.isFile() ||
      stat.nlink === 0n ||
      stat.nlink === (0 as unknown as bigint) ||
      statDev === undefined ||
      statIno === undefined ||
      statSize === undefined ||
      statCtime === undefined ||
      statMtime === undefined
    ) {
      return undefined;
    }
    if (candidate.dev !== undefined && !sameStatId(candidate.dev, statDev)) return undefined;
    if (candidate.ino !== undefined && !sameStatId(candidate.ino, statIno)) return undefined;

    const boundary = findTrailingRecordBoundary(fd, statSize, maxScanBytes, fsReadSync);
    if (!boundary) return undefined;

    let offset = boundary.boundaryOffset;
    let prefixSha256: string | undefined;
    let incomplete = boundary.incomplete;

    if (!incomplete) {
      if (offset > maxBaselinePrefixBytes) {
        incomplete = true;
      } else if (offset === 0) {
        prefixSha256 = EMPTY_SHA256_HEX;
      } else {
        const hashed = hashOpenFdPrefix(fd, offset, fsReadSync);
        if (!hashed) return undefined;
        // Re-verify the hashed prefix ends at LF (guards against concurrent in-place mutation
        // between boundary search and prefix hashing).
        if (hashed.lastByte !== 0x0a) {
          offset = 0;
          incomplete = true;
        } else {
          prefixSha256 = hashed.digest.toString("hex");
        }
      }
    }

    const pathStat = fsLstatSync(candidate.sourceLocation, { bigint: true } as Parameters<typeof lstatSync>[1]);
    const pathDev = parseExactStatId(pathStat.dev);
    const pathIno = parseExactStatId(pathStat.ino);
    if (
      pathStat.isSymbolicLink() ||
      !pathStat.isFile() ||
      pathStat.nlink === 0n ||
      pathStat.nlink === (0 as unknown as bigint) ||
      pathDev === undefined ||
      pathIno === undefined ||
      pathDev !== statDev ||
      pathIno !== statIno ||
      fsRealpathSync(candidate.sourceLocation) !== candidate.sourceLocation
    ) {
      return undefined;
    }

    const postFdStat = fsFstatSync(fd, { bigint: true } as Parameters<typeof fstatSync>[1]);
    const postDev = parseExactStatId(postFdStat.dev);
    const postIno = parseExactStatId(postFdStat.ino);
    const postSize = parseExactStatSize(postFdStat.size);
    const postCtime = readStatTimestamp(postFdStat, "ctime");
    const postMtime = readStatTimestamp(postFdStat, "mtime");
    if (
      !postFdStat.isFile() ||
      postFdStat.nlink === 0n ||
      postFdStat.nlink === (0 as unknown as bigint) ||
      postDev === undefined ||
      postIno === undefined ||
      postSize === undefined ||
      postDev !== statDev ||
      postIno !== statIno
    ) {
      return undefined;
    }
    if (
      postSize !== statSize ||
      postCtime === undefined ||
      postMtime === undefined ||
      postCtime !== statCtime ||
      postMtime !== statMtime
    ) {
      offset = 0;
      prefixSha256 = undefined;
      incomplete = true;
    }

    return {
      sourceLocation: candidate.sourceLocation,
      ...(candidate.agent !== undefined ? { agent: candidate.agent } : {}),
      dev: statDev,
      ino: statIno,
      offset,
      ...(prefixSha256 !== undefined ? { prefixSha256 } : {}),
      ...(incomplete ? { incomplete: true } : {}),
    };
  } catch {
    return undefined;
  } finally {
    if (fd !== undefined) {
      try {
        fsCloseSync(fd);
      } catch {
        // ignore
      }
    }
  }
}

/**
 * Snapshot all currently discoverable eligible candidates' `(dev, ino, offset, prefixSha256)`
 * baselines before revealing a newly generated bind nonce. Pass the returned map as
 * `options.baseline` to {@link findSessionByBindNonce} or {@link waitForBindNonce}.
 */
export async function captureBindBaseline(options: BindSearchOptions = {}): Promise<BindBaselineMap> {
  const {
    allowAnyWorkspace = false,
    maxScanBytes,
    maxBaselinePrefixBytes,
    maxCandidates,
    baseline: _baseline,
    onCandidatesDiscovered: _onCandidatesDiscovered,
    fsOps,
    ...discoverOptions
  } = options;
  const candidateCap = positiveInt(maxCandidates, DEFAULT_MAX_CANDIDATES);
  const requestedLimit =
    typeof discoverOptions.limit === "number" && Number.isFinite(discoverOptions.limit)
      ? Math.max(0, Math.floor(discoverOptions.limit))
      : discoverOptions.limit === Infinity
        ? Infinity
        : Math.max(candidateCap * 4, 200);
  const baselines = new Map<string, BindCandidateBaseline>();
  if (requestedLimit === 0) return baselines;

  const callerFilter = discoverOptions.sessionFilter;
  const isEligibleForBind = (session: DiscoveredSession): boolean =>
    (session.matchesWorkspace ||
      (allowAnyWorkspace && typeof session.resolvedWorkspaceDir === "string" && session.resolvedWorkspaceDir !== "")) &&
    (!callerFilter || callerFilter(session));

  const { sessions } = await discoverSessionsWithMeta({
    ...discoverOptions,
    sessionFilter: isEligibleForBind,
    limit: requestedLimit,
  });

  const captureOptions: CaptureBaselineOptions = {
    maxScanBytes,
    maxBaselinePrefixBytes,
  };
  const fsRealpathSync = fsOps?.realpathSync ?? realpathSync;
  const fsLstatSync = fsOps?.lstatSync ?? lstatSync;
  let consentSnapshot: DirectoryConsentSnapshot | undefined;
  const isWithinExplicitAntigravityRoot = (sourceLocation: string): boolean => {
    if (
      discoverOptions.antigravityBrainDir === undefined ||
      discoverOptions.antigravityBrainDir.trim() === ""
    ) {
      return false;
    }
    try {
      const canonicalRoot = fsRealpathSync(resolve(discoverOptions.antigravityBrainDir));
      const rootStat = fsLstatSync(canonicalRoot, { bigint: true } as Parameters<typeof lstatSync>[1]);
      if (!rootStat.isDirectory()) return false;
      return isWithin(canonicalRoot, sourceLocation) && fsRealpathSync(sourceLocation) === sourceLocation;
    } catch {
      return false;
    }
  };
  const isAntigravityAuthorized = (sourceLocation: string): boolean => {
    if (!discoverOptions.consentStore) {
      return isWithinExplicitAntigravityRoot(sourceLocation);
    }
    const checked = checkAntigravityCandidateConsent(
      discoverOptions.consentStore,
      consentSnapshot,
      sourceLocation,
      discoverOptions.antigravityBrainDir,
      fsRealpathSync,
    );
    consentSnapshot = checked.snapshot;
    return checked.status === "valid";
  };

  for (const session of sessions) {
    if (session.agent === "antigravity" && !isAntigravityAuthorized(session.sourceLocation)) {
      continue;
    }
    const entry = captureCandidateBaseline(
      {
        sourceLocation: session.sourceLocation,
        agent: session.agent,
        dev: session.dev,
        ino: session.ino,
      },
      fsOps,
      captureOptions,
    );
    if (!entry) continue;
    if (session.agent === "antigravity" && !isAntigravityAuthorized(session.sourceLocation)) {
      continue;
    }
    baselines.set(session.sourceLocation, entry);
  }
  for (const [sourceLocation, entry] of [...baselines.entries()]) {
    if (entry.agent === "antigravity" && !isAntigravityAuthorized(sourceLocation)) {
      baselines.delete(sourceLocation);
    }
  }
  return baselines;
}

/**
 * Inspect the post-baseline interval (bounded by `maxScanBytes`) of a regular, non-symlinked
 * candidate file for a bind execution record.
 * Captures a BigInt content-version stamp (`dev`, `ino`, `size`, `mtimeNs`, `ctimeNs`) from the
 * open fd at read time and verifies path/inode identity and stamp stability before returning.
 * - Returns `{ status: "unreadable" }` whenever pre-read or post-read path/inode identity
 *   verification fails or an I/O / premature-EOF error prevents inspecting the planned window.
 * - Returns `{ status: "changed" }` when a candidate's content-version stamp mutated mid-read
 *   while its `(dev, ino)` identity stayed intact.
 * - Returns `{ status: "incomplete", stamp }` when the candidate did not match within the last
 *   `maxScanBytes` AND either the pre-baseline prefix `[0, baselineOffset)` could not be
 *   cryptographically verified unchanged (missing/incomplete baseline, same-inode rewrite, or
 *   non-LF boundary) OR bytes after `baselineOffset` fell outside the scanned window.
 */
function scanFileTailForBindExecution(
  sourceLocation: string,
  agent: DiscoveredAgentKind,
  nonce: string,
  maxScanBytes: number,
  expectedIdentity?: {
    dev?: FileStatId;
    ino?: FileStatId;
    baselineOffset?: number;
    baselinePrefixSha256?: string;
    baselineIncomplete?: boolean;
  },
  fsOps?: BindScanFsOps,
  maxBaselinePrefixBytes: number = DEFAULT_MAX_BASELINE_PREFIX_BYTES,
): TailBindScanOutcome {
  const fsRealpathSync = fsOps?.realpathSync ?? realpathSync;
  const fsLstatSync = fsOps?.lstatSync ?? lstatSync;
  const fsOpenSync = fsOps?.openSync ?? openSync;
  const fsFstatSync = fsOps?.fstatSync ?? fstatSync;
  const fsReadSync = fsOps?.readSync ?? readSync;
  const fsCloseSync = fsOps?.closeSync ?? closeSync;
  let fd: number | undefined;
  try {
    // discoverSessions already canonicalises sourceLocation; refuse anything that no longer is.
    if (fsRealpathSync(sourceLocation) !== sourceLocation) return { status: "unreadable" };
    fd = fsOpenSync(sourceLocation, constants.O_RDONLY | constants.O_NONBLOCK | (constants.O_NOFOLLOW ?? 0));
    const stat = fsFstatSync(fd, { bigint: true } as Parameters<typeof fstatSync>[1]);
    const preStamp = extractVersionStamp(stat);
    if (!preStamp || !matchesExpectedIdentity(preStamp, expectedIdentity)) {
      return { status: "unreadable" };
    }

    const verifyPostReadPathAndStamp = (): "ok" | "changed" | "unreadable" => {
      const pathStat = fsLstatSync(sourceLocation, { bigint: true } as Parameters<typeof lstatSync>[1]);
      if (pathStat.isSymbolicLink()) return "unreadable";
      const postPathStamp = extractVersionStamp(pathStat);
      if (!postPathStamp) return "unreadable";
      if (postPathStamp.dev !== preStamp.dev || postPathStamp.ino !== preStamp.ino) return "unreadable";
      if (!matchesExpectedIdentity(postPathStamp, expectedIdentity)) return "unreadable";
      if (fsRealpathSync(sourceLocation) !== sourceLocation) return "unreadable";
      if (!versionStampsEqual(preStamp, postPathStamp)) return "changed";
      const postFdStat = fsFstatSync(fd!, { bigint: true } as Parameters<typeof fstatSync>[1]);
      const postFdStamp = extractVersionStamp(postFdStat);
      if (!postFdStamp || postFdStamp.dev !== preStamp.dev || postFdStamp.ino !== preStamp.ino) {
        return "unreadable";
      }
      if (!versionStampsEqual(preStamp, postFdStamp)) return "changed";
      return "ok";
    };

    const statSize = Number(preStamp.size);
    if (statSize === 0) {
      const postStatus = verifyPostReadPathAndStamp();
      if (postStatus === "ok") return { status: "no_match", stamp: preStamp };
      return { status: postStatus };
    }

    const rawBaseline = expectedIdentity?.baselineOffset;
    const expectedPrefixDigest = parseSha256Hex(expectedIdentity?.baselinePrefixSha256);

    let intervalStart = 0;
    let intervalTruncated = false;
    let verifiedBaselineBoundary = false;

    if (statSize > maxScanBytes) {
      // When the file exceeds maxScanBytes, we can only skip [0, baselineOffset) if:
      // 1. Baseline capture succeeded completely at a verified record boundary,
      // 2. baselineOffset is in (0, statSize] and within the prefix verification cap,
      // 3. The post-baseline interval [baselineOffset, statSize] fits within maxScanBytes, AND
      // 4. [0, baselineOffset) still matches the captured SHA-256 digest and ends with LF (0x0a),
      //    proving no same-inode rewrite occurred.
      const candidateBaselineUsable =
        expectedIdentity?.baselineIncomplete !== true &&
        typeof rawBaseline === "number" &&
        Number.isSafeInteger(rawBaseline) &&
        rawBaseline > 0 &&
        rawBaseline <= statSize &&
        rawBaseline <= maxBaselinePrefixBytes &&
        statSize - rawBaseline <= maxScanBytes &&
        expectedPrefixDigest !== undefined;

      if (candidateBaselineUsable) {
        const hashed = hashOpenFdPrefix(fd, rawBaseline, fsReadSync);
        if (!hashed) return { status: "unreadable" };
        const prefixMatches =
          hashed.digest.length === expectedPrefixDigest.length &&
          timingSafeEqual(hashed.digest, expectedPrefixDigest) &&
          hashed.lastByte === 0x0a;
        if (prefixMatches) {
          intervalStart = rawBaseline;
          verifiedBaselineBoundary = true;
          intervalTruncated = false;
        } else {
          // Same-inode rewrite or non-LF boundary: fail closed unless the tail itself matches.
          intervalStart = 0;
          intervalTruncated = true;
        }
      } else {
        intervalStart = 0;
        intervalTruncated = true;
      }
    }

    if (statSize === intervalStart) {
      const postStatus = verifyPostReadPathAndStamp();
      if (postStatus !== "ok") return { status: postStatus };
      return intervalTruncated
        ? { status: "incomplete", stamp: preStamp }
        : { status: "no_match", stamp: preStamp };
    }

    const intervalBytes = statSize - intervalStart;
    if (intervalBytes > maxScanBytes) {
      intervalTruncated = true;
    }
    const length = intervalTruncated ? maxScanBytes : intervalBytes;
    const start = statSize - length;
    const hasPrecedingByte = start > 0;
    const readStart = hasPrecedingByte ? start - 1 : 0;
    const readLength = length + (hasPrecedingByte ? 1 : 0);
    const buffer = Buffer.alloc(readLength);

    if (!readExactFdRange(fd, buffer, readLength, readStart, fsReadSync)) {
      return { status: "unreadable" };
    }
    // Recheck candidate pathname identity and content-version stamp while fd is still open so an
    // unlinked, symlink-swapped, replaced, or concurrently rewritten/appended transcript is never
    // accepted stale.
    const postStatus = verifyPostReadPathAndStamp();
    if (postStatus !== "ok") return { status: postStatus };

    const startsAtLineBoundary = !hasPrecedingByte || buffer[0] === 0x0a;
    let haystack = hasPrecedingByte ? buffer.subarray(1, readLength) : buffer.subarray(0, readLength);
    if (!startsAtLineBoundary) {
      if (verifiedBaselineBoundary) {
        // Concurrent in-place mutation changed the verified LF boundary mid-scan; fail closed.
        intervalTruncated = true;
      }
      // Window starts mid-line; discard only the incomplete leading line fragment.
      const firstNewline = haystack.indexOf(0x0a);
      if (firstNewline === -1) {
        return intervalTruncated
          ? { status: "incomplete", stamp: preStamp }
          : { status: "no_match", stamp: preStamp };
      }
      haystack = haystack.subarray(firstNewline + 1);
    }

    if (haystack.indexOf(nonce) !== -1) {
      const lines = haystack.toString("utf8").split("\n");
      if (transcriptLinesHaveBindExecution(lines, agent, nonce)) {
        return { status: "match", stamp: preStamp };
      }
    }
    return intervalTruncated
      ? { status: "incomplete", stamp: preStamp }
      : { status: "no_match", stamp: preStamp };
  } catch {
    return { status: "unreadable" };
  } finally {
    if (fd !== undefined) {
      try {
        fsCloseSync(fd);
      } catch {
        // ignore
      }
    }
  }
}

function verifyPostPassCandidateStamp(
  sourceLocation: string,
  recordedStamp: CandidateVersionStamp,
  expectedIdentity?: { dev?: FileStatId; ino?: FileStatId },
  fsOps?: BindScanFsOps,
): "ok" | "changed" | "unreadable" {
  const fsRealpathSync = fsOps?.realpathSync ?? realpathSync;
  const fsLstatSync = fsOps?.lstatSync ?? lstatSync;
  try {
    if (fsRealpathSync(sourceLocation) !== sourceLocation) return "unreadable";
    const pathStat = fsLstatSync(sourceLocation, { bigint: true } as Parameters<typeof lstatSync>[1]);
    if (pathStat.isSymbolicLink()) return "unreadable";
    const currentStamp = extractVersionStamp(pathStat);
    if (!currentStamp) return "unreadable";
    if (currentStamp.dev !== recordedStamp.dev || currentStamp.ino !== recordedStamp.ino) {
      return "unreadable";
    }
    if (!matchesExpectedIdentity(currentStamp, expectedIdentity)) return "unreadable";
    if (fsRealpathSync(sourceLocation) !== sourceLocation) return "unreadable";
    if (!versionStampsEqual(recordedStamp, currentStamp)) return "changed";
    return "ok";
  } catch {
    return "unreadable";
  }
}

export interface BindCandidateScanReport<T> {
  match: T | undefined;
  scannedCandidates: number;
  unreadableCandidates: number;
  unverifiedCandidates?: number;
  unstableCandidates?: number;
}

export interface ScanCandidatesForBindNonceOptions extends BindScanConsentOptions {
  /**
   * When true, throw {@link IncompleteBindScanError} if ANY candidate was unreadable or unverified,
   * even when no candidate matched in the scanned tail (e.g. revalidating a cached bind match).
   */
  failOnUnreadable?: boolean;
  /**
   * Optional canonical `sourceLocation` of an already-matched candidate whose own post-match
   * tail growth (`"incomplete"` status) should not count as an unverified competitor during
   * cached-match revalidation (identity, readability, consent, and stability are still verified).
   */
  ignoreUnverifiedSourceLocation?: string;
}

function checkSnapshotConsent(
  snapshot: DirectoryConsentSnapshot,
  agent: "antigravity",
  dir: string,
): ConsentCheckStatus {
  try {
    if (typeof snapshot.checkConsentStatus === "function") {
      return snapshot.checkConsentStatus(agent, dir);
    }
    return snapshot.hasValidConsent(agent, dir) ? "valid" : "invalid";
  } catch {
    return "io_error";
  }
}

function checkAntigravityCandidateConsent(
  store: DirectoryConsentStore,
  currentSnapshot: DirectoryConsentSnapshot | undefined,
  sourceLocation: string,
  explicitBrainDir: string | undefined,
  fsRealpathSync: typeof realpathSync = realpathSync,
): { snapshot: DirectoryConsentSnapshot | undefined; status: ConsentCheckStatus } {
  let snapshot: DirectoryConsentSnapshot;
  try {
    snapshot =
      typeof store.refreshSnapshot === "function"
        ? store.refreshSnapshot(currentSnapshot)
        : store.snapshot();
  } catch {
    return { snapshot: undefined, status: "io_error" };
  }

  if (explicitBrainDir !== undefined) {
    const status = checkSnapshotConsent(snapshot, "antigravity", explicitBrainDir);
    if (status !== "valid") {
      return { snapshot, status };
    }
    let canonicalRoot: string;
    try {
      canonicalRoot = fsRealpathSync(resolve(explicitBrainDir));
    } catch {
      return { snapshot, status: "invalid" };
    }
    return {
      snapshot,
      status: isWithin(canonicalRoot, sourceLocation) ? "valid" : "invalid",
    };
  }

  let sawIoError = false;
  for (const grant of snapshot.grants) {
    if (grant.agent !== "antigravity" || !isWithin(grant.realpath, sourceLocation)) continue;
    const status = checkSnapshotConsent(snapshot, "antigravity", grant.realpath);
    if (status === "valid") {
      return { snapshot, status: "valid" };
    }
    if (status === "io_error") {
      sawIoError = true;
    }
  }
  return { snapshot, status: sawIoError ? "io_error" : "invalid" };
}

function scanCandidateListReport<
  T extends {
    sourceLocation: string;
    agent: DiscoveredAgentKind;
    dev?: FileStatId;
    ino?: FileStatId;
    baselineOffset?: number;
    baselinePrefixSha256?: string;
    baselineIncomplete?: boolean;
    baseline?: BindCandidateBaseline;
  },
>(options: {
  nonce: string;
  candidates: readonly T[];
  scanBytes: number;
  maxBaselinePrefixBytes: number;
  fsOps?: BindScanFsOps;
  consentStore?: DirectoryConsentStore;
  antigravityBrainDir?: string;
  onRevokedConsent: "skip" | "throw";
  baseline?: BindBaselineMap;
  eligibleLocations?: ReadonlySet<string>;
  ignoreUnverifiedSourceLocation?: string;
}): {
  match: T | undefined;
  scannedCandidates: number;
  unreadableCandidates: number;
  unverifiedCandidates: number;
  unstableCandidates: number;
  consentSnapshotErrored: boolean;
} {
  const {
    nonce,
    candidates,
    scanBytes,
    maxBaselinePrefixBytes,
    fsOps,
    consentStore,
    antigravityBrainDir,
    onRevokedConsent,
    baseline,
    eligibleLocations,
    ignoreUnverifiedSourceLocation,
  } = options;

  for (let attempt = 0; attempt <= DEFAULT_MAX_BIND_SCAN_RETRIES; attempt += 1) {
    // Scan every candidate (no early return) so a second match or unreadable/unverified candidate is detected and binding fails closed.
    const matches = new Map<string, T>();
    const scannedStamps: Array<{
      candidate: T;
      stamp: CandidateVersionStamp;
      expectedDev?: FileStatId;
      expectedIno?: FileStatId;
    }> = [];
    let unreadableCandidates = 0;
    let unverifiedCandidates = 0;
    let changedDuringPass = 0;
    let consentSnapshot: DirectoryConsentSnapshot | undefined;
    let consentSnapshotErrored = false;

    const verifyAntigravityConsent = (sourceLocation: string): boolean => {
      if (!consentStore) return true;
      const checked = checkAntigravityCandidateConsent(
        consentStore,
        consentSnapshot,
        sourceLocation,
        antigravityBrainDir,
        fsOps?.realpathSync ?? realpathSync,
      );
      consentSnapshot = checked.snapshot;
      if (checked.status === "io_error") {
        consentSnapshotErrored = true;
        return false;
      }
      if (checked.status !== "valid") {
        if (onRevokedConsent === "throw") {
          throw new BindConsentRevokedError();
        }
        return false;
      }
      return true;
    };

    for (const candidate of candidates) {
      if (candidate.agent === "antigravity" && !verifyAntigravityConsent(candidate.sourceLocation)) {
        continue;
      }
      if (candidate.baseline && candidate.baseline.sourceLocation !== candidate.sourceLocation) {
        unreadableCandidates += 1;
        continue;
      }
      const base = baseline?.get(candidate.sourceLocation) ?? candidate.baseline;
      if (
        base &&
        ((candidate.dev !== undefined && !sameStatId(candidate.dev, base.dev)) ||
          (candidate.ino !== undefined && !sameStatId(candidate.ino, base.ino)))
      ) {
        // Candidate inode changed between baseline capture and discovery; fail closed.
        unreadableCandidates += 1;
        continue;
      }
      const expectedDev = base ? base.dev : candidate.dev;
      const expectedIno = base ? base.ino : candidate.ino;
      const outcome = scanFileTailForBindExecution(
        candidate.sourceLocation,
        candidate.agent,
        nonce,
        scanBytes,
        base
          ? {
              dev: base.dev,
              ino: base.ino,
              baselineOffset: base.offset,
              baselinePrefixSha256: base.prefixSha256,
              baselineIncomplete: base.incomplete,
            }
          : {
              dev: candidate.dev,
              ino: candidate.ino,
              baselineOffset: candidate.baselineOffset,
              baselinePrefixSha256: candidate.baselinePrefixSha256,
              baselineIncomplete: candidate.baselineIncomplete,
            },
        fsOps,
        maxBaselinePrefixBytes,
      );
      if (outcome.status === "match") {
        if (candidate.agent === "antigravity" && !verifyAntigravityConsent(candidate.sourceLocation)) {
          continue;
        }
        matches.set(candidate.sourceLocation, candidate);
        scannedStamps.push({ candidate, stamp: outcome.stamp, expectedDev, expectedIno });
      } else if (outcome.status === "no_match") {
        scannedStamps.push({ candidate, stamp: outcome.stamp, expectedDev, expectedIno });
      } else if (outcome.status === "incomplete") {
        if (candidate.sourceLocation !== ignoreUnverifiedSourceLocation) {
          unverifiedCandidates += 1;
        }
        scannedStamps.push({ candidate, stamp: outcome.stamp, expectedDev, expectedIno });
      } else if (outcome.status === "changed") {
        changedDuringPass += 1;
      } else {
        unreadableCandidates += 1;
      }
    }

    // If a baseline was captured at nonce issuance, any baseline candidate that disappeared from the
    // eligible set (other than a revoked Antigravity session under onRevokedConsent === "skip") cannot
    // be proven non-matching.
    if (baseline && eligibleLocations) {
      for (const [sourceLocation, base] of baseline) {
        if (eligibleLocations.has(sourceLocation)) continue;
        if (base.agent === "antigravity" && !verifyAntigravityConsent(sourceLocation)) {
          continue;
        }
        unreadableCandidates += 1;
      }
    }

    // Revalidate every retained Antigravity match after all candidates finish scanning so a
    // revocation occurring during a later candidate's scan is handled per onRevokedConsent
    // before counting matches or reporting ambiguity.
    for (const [sourceLocation, candidate] of [...matches.entries()]) {
      if (candidate.agent === "antigravity" && !verifyAntigravityConsent(sourceLocation)) {
        matches.delete(sourceLocation);
      }
    }
    if (matches.size > 1) throw new AmbiguousBindNonceError();

    let postPassUnstable = 0;
    for (const { candidate, stamp, expectedDev, expectedIno } of scannedStamps) {
      if (candidate.agent === "antigravity" && !verifyAntigravityConsent(candidate.sourceLocation)) {
        matches.delete(candidate.sourceLocation);
        continue;
      }
      const postStatus = verifyPostPassCandidateStamp(
        candidate.sourceLocation,
        stamp,
        { dev: expectedDev, ino: expectedIno },
        fsOps,
      );
      if (postStatus !== "ok") {
        postPassUnstable += 1;
      }
    }

    const totalUnstable = changedDuringPass + postPassUnstable;
    if (totalUnstable === 0) {
      const [match] = matches.values();
      return {
        match,
        scannedCandidates: candidates.length,
        unreadableCandidates,
        unverifiedCandidates,
        unstableCandidates: 0,
        consentSnapshotErrored,
      };
    }

    if (attempt === DEFAULT_MAX_BIND_SCAN_RETRIES) {
      const [match] = matches.values();
      return {
        match,
        scannedCandidates: candidates.length,
        unreadableCandidates: unreadableCandidates + totalUnstable,
        unverifiedCandidates,
        unstableCandidates: totalUnstable,
        consentSnapshotErrored,
      };
    }
  }

  return {
    match: undefined,
    scannedCandidates: candidates.length,
    unreadableCandidates: candidates.length,
    unverifiedCandidates: 0,
    unstableCandidates: candidates.length,
    consentSnapshotErrored: false,
  };
}

/**
 * Scan ONLY the explicitly supplied candidate sessions for `echo <nonce>`, returning both the
 * unique match (if any) and the unreadable/unstable candidate count. Captures a content-version
 * stamp (`dev`, `ino`, `size`, `mtimeNs`, `ctimeNs`) for every candidate when its tail is read and
 * re-stats every scanned candidate after the pass finishes, retrying up to
 * {@link DEFAULT_MAX_BIND_SCAN_RETRIES} times if any candidate changed concurrently so a concurrent
 * append to an earlier candidate during sequential scanning can never yield a stale unique match.
 * Throws {@link AmbiguousBindNonceError} when more than one candidate matched, throws
 * {@link BindConsentRevokedError} when `options.onRevokedConsent === "throw"` and an Antigravity
 * candidate's consent is revoked, and throws {@link IncompleteBindScanError} when Antigravity
 * consent verification encounters an I/O error.
 */
export function scanCandidatesForBindNonceReport<
  T extends {
    sourceLocation: string;
    agent: DiscoveredAgentKind;
    dev?: FileStatId;
    ino?: FileStatId;
    baselineOffset?: number;
    baselinePrefixSha256?: string;
    baselineIncomplete?: boolean;
    baseline?: BindCandidateBaseline;
  },
>(
  nonce: string,
  candidates: readonly T[],
  maxScanBytes?: number,
  fsOps?: BindScanFsOps,
  options?: ScanCandidatesForBindNonceOptions,
): BindCandidateScanReport<T> {
  assertBindNonce(nonce);
  const scanBytes = positiveInt(maxScanBytes, DEFAULT_MAX_SCAN_BYTES);
  const report = scanCandidateListReport({
    nonce,
    candidates,
    scanBytes,
    maxBaselinePrefixBytes: DEFAULT_MAX_BASELINE_PREFIX_BYTES,
    fsOps,
    consentStore: options?.consentStore,
    antigravityBrainDir: options?.antigravityBrainDir,
    onRevokedConsent: options?.onRevokedConsent ?? "skip",
    ignoreUnverifiedSourceLocation: options?.ignoreUnverifiedSourceLocation,
  });
  if (report.consentSnapshotErrored) {
    throw new IncompleteBindScanError({
      scannedCandidates: report.scannedCandidates,
      omittedCandidates: 0,
      discoveryTruncated: true,
      unreadableCandidates: report.unreadableCandidates,
      unverifiedCandidates: report.unverifiedCandidates,
    });
  }
  return {
    match: report.match,
    scannedCandidates: report.scannedCandidates,
    unreadableCandidates: report.unreadableCandidates,
    ...(report.unverifiedCandidates > 0 ? { unverifiedCandidates: report.unverifiedCandidates } : {}),
    ...(report.unstableCandidates > 0 ? { unstableCandidates: report.unstableCandidates } : {}),
  };
}

/**
 * Scan ONLY the explicitly supplied candidate sessions for `echo <nonce>`.
 * Returns the single matching candidate, `undefined` when none match, throws
 * {@link AmbiguousBindNonceError} when more than one candidate matched, throws
 * {@link IncompleteBindScanError} when a match coexists with any unreadable/uninspected candidate
 * (or whenever `options.failOnUnreadable` is true and any candidate is unreadable/unverified) or
 * when Antigravity consent verification encounters an I/O error, and throws
 * {@link BindConsentRevokedError} when `options.onRevokedConsent === "throw"` and an Antigravity
 * candidate's consent is revoked before reading, after matching, or before returning.
 */
export function scanCandidatesForBindNonce<
  T extends {
    sourceLocation: string;
    agent: DiscoveredAgentKind;
    dev?: FileStatId;
    ino?: FileStatId;
    baselineOffset?: number;
    baselinePrefixSha256?: string;
    baselineIncomplete?: boolean;
    baseline?: BindCandidateBaseline;
  },
>(
  nonce: string,
  candidates: readonly T[],
  maxScanBytes?: number,
  fsOps?: BindScanFsOps,
  options?: ScanCandidatesForBindNonceOptions,
): T | undefined {
  const report = scanCandidatesForBindNonceReport(nonce, candidates, maxScanBytes, fsOps, options);
  const unverifiedCandidates = report.unverifiedCandidates ?? 0;
  if (
    (report.unreadableCandidates > 0 || unverifiedCandidates > 0) &&
    (report.match !== undefined || options?.failOnUnreadable)
  ) {
    throw new IncompleteBindScanError({
      scannedCandidates: report.scannedCandidates,
      omittedCandidates: 0,
      discoveryTruncated: false,
      unreadableCandidates: report.unreadableCandidates,
      unverifiedCandidates,
    });
  }
  return report.match;
}

/**
 * Find the single session that executed `echo <nonce>`. Returns `undefined` when none did,
 * throws {@link AmbiguousBindNonceError} when several did, and throws
 * {@link IncompleteBindScanError} when discovery was truncated (including by `limit`) or a match
 * is found while eligible candidates were omitted (by `maxCandidates`), unreadable/changed
 * identity, or had post-baseline intervals exceeding `maxScanBytes` so uniqueness cannot be
 * proven (fail closed — never guess).
 */
export async function findSessionByBindNonce(
  nonce: string,
  options: BindSearchOptions = {},
): Promise<DiscoveredSession | undefined> {
  assertBindNonce(nonce);
  const {
    allowAnyWorkspace = false,
    maxScanBytes,
    maxBaselinePrefixBytes,
    maxCandidates,
    baseline,
    onCandidatesDiscovered,
    fsOps,
    ...discoverOptions
  } = options;
  const scanBytes = positiveInt(maxScanBytes, DEFAULT_MAX_SCAN_BYTES);
  const baselinePrefixCap = positiveInt(maxBaselinePrefixBytes, DEFAULT_MAX_BASELINE_PREFIX_BYTES);
  const candidateCap = positiveInt(maxCandidates, DEFAULT_MAX_CANDIDATES);
  const requestedLimit =
    typeof discoverOptions.limit === "number" && Number.isFinite(discoverOptions.limit)
      ? Math.max(0, Math.floor(discoverOptions.limit))
      : discoverOptions.limit === Infinity
        ? Infinity
        : Math.max(candidateCap * 4, 200);
  const probeLimit =
    Number.isFinite(requestedLimit) && requestedLimit < Number.MAX_SAFE_INTEGER
      ? requestedLimit + 1
      : requestedLimit;

  if (requestedLimit === 0) return undefined;

  const callerFilter = discoverOptions.sessionFilter;
  const isEligibleForBind = (session: DiscoveredSession): boolean =>
    (session.matchesWorkspace ||
      (allowAnyWorkspace && typeof session.resolvedWorkspaceDir === "string" && session.resolvedWorkspaceDir !== "")) &&
    (!callerFilter || callerFilter(session));

  const { sessions: rawSessions, truncated } = await discoverSessionsWithMeta({
    ...discoverOptions,
    // Apply eligibility before bounded collection so ineligible transcripts never evict eligible candidates,
    // and fetch one extra slot so truncation of eligible sessions is detected.
    sessionFilter: isEligibleForBind,
    limit: probeLimit,
  });

  const discoveryOverflow = Number.isFinite(requestedLimit) && rawSessions.length > requestedLimit;
  const sessions = discoveryOverflow ? rawSessions.slice(0, requestedLimit) : rawSessions;
  // Because discoverSessionsWithMeta already filtered candidates with isEligibleForBind,
  // every entry in rawSessions is eligible; any overflow therefore omitted an eligible session.
  const limitTruncated = discoveryOverflow;

  const eligible = [...sessions].sort((a, b) => b.updatedAt - a.updatedAt);
  const eligibleLocations = new Set(eligible.map((s) => s.sourceLocation));

  const candidates = eligible.slice(0, candidateCap);
  const omittedCandidates = eligible.length - candidates.length;

  await onCandidatesDiscovered?.(candidates);

  // Scan every candidate (no early return) with content-version stamp validation, baseline
  // prefix verification, and Antigravity consent checks so any concurrent append, second match,
  // unreadable/unverified candidate, or discovery truncation fails closed.
  const report = scanCandidateListReport({
    nonce,
    candidates,
    scanBytes,
    maxBaselinePrefixBytes: baselinePrefixCap,
    fsOps,
    consentStore: discoverOptions.consentStore,
    antigravityBrainDir: discoverOptions.antigravityBrainDir,
    onRevokedConsent: "skip",
    baseline,
    eligibleLocations,
  });
  const discoveryTruncated = truncated || limitTruncated || report.consentSnapshotErrored;
  if (
    discoveryTruncated ||
    (report.match !== undefined &&
      (omittedCandidates > 0 || report.unreadableCandidates > 0 || report.unverifiedCandidates > 0))
  ) {
    throw new IncompleteBindScanError({
      scannedCandidates: candidates.length,
      omittedCandidates,
      discoveryTruncated,
      unreadableCandidates: report.unreadableCandidates,
      unverifiedCandidates: report.unverifiedCandidates,
    });
  }
  return report.match;
}

function abortableDelay(ms: number, signal: AbortSignal | undefined): Promise<void> {
  return new Promise((resolveDelay) => {
    if (signal?.aborted) {
      resolveDelay();
      return;
    }
    const done = () => {
      clearTimeout(timer);
      signal?.removeEventListener("abort", done);
      resolveDelay();
    };
    const timer = setTimeout(done, ms);
    signal?.addEventListener("abort", done, { once: true });
  });
}

/**
 * Polls {@link findSessionByBindNonce}; ambiguity ({@link AmbiguousBindNonceError}) and
 * incomplete-scan ({@link IncompleteBindScanError}) errors are thrown immediately, not retried.
 */
export async function waitForBindNonce(
  nonce: string,
  options: BindWaitOptions = {},
): Promise<DiscoveredSession | undefined> {
  assertBindNonce(nonce);
  const { timeoutMs, pollIntervalMs, signal, ...searchOptions } = options;
  const timeout = typeof timeoutMs === "number" && Number.isFinite(timeoutMs) && timeoutMs >= 0
    ? timeoutMs
    : DEFAULT_TIMEOUT_MS;
  const interval = positiveInt(pollIntervalMs, DEFAULT_POLL_INTERVAL_MS);
  const deadline = Date.now() + timeout;

  while (!signal?.aborted) {
    const found = await findSessionByBindNonce(nonce, searchOptions);
    if (found) return found;
    const remaining = deadline - Date.now();
    if (remaining <= 0 || signal?.aborted) return undefined;
    await abortableDelay(Math.min(interval, remaining), signal);
  }
  return undefined;
}
