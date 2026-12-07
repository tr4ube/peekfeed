import { randomBytes } from "node:crypto";
import { closeSync, constants, fstatSync, openSync, readSync, realpathSync } from "node:fs";
import {
  discoverSessions,
  type DiscoveredAgentKind,
  type DiscoveredSession,
  type DiscoverSessionsOptions,
} from "./discover.ts";

/**
 * Zero-Patch Nonce Bind.
 *
 * The host asks the agent it wants to share to run `echo pf-bind-<hex>`. The agent harness writes
 * that command into its own session log as a structured tool/command-execution record, and peekfeed
 * binds to the one local session file containing such a record — no harness patches, hooks, or
 * session-id plumbing required.
 *
 * Security: only structured *command execution* records count (Claude `tool_use`, Codex
 * `function_call` / `local_shell_call` / `exec_command_begin`, generic `tool_call.command`). Tool
 * output, user messages, and assistant prose never match, so the launcher's own stderr hint
 * (`Ask your agent to run once: echo pf-bind-…`) landing in *its* `tool_result` cannot hijack the
 * bind. If more than one session executed the nonce, binding fails closed.
 */
export const BIND_NONCE_PREFIX = "pf-bind-";

const BIND_NONCE_PATTERN = /^pf-bind-[0-9a-f]{8,32}$/;
const DEFAULT_MAX_SCAN_BYTES = 256 * 1024;
const DEFAULT_MAX_CANDIDATES = 40;
const DEFAULT_TIMEOUT_MS = 60_000;
const DEFAULT_POLL_INTERVAL_MS = 400;

type CommandValueKind = "string" | "string-or-argv";

interface ToolCommandSchema {
  readonly field: string;
  readonly valueKind: CommandValueKind;
}

const CLAUDE_TOOL_SCHEMAS: Readonly<Record<string, ToolCommandSchema>> = {
  bash: { field: "command", valueKind: "string" },
  shell: { field: "command", valueKind: "string-or-argv" },
};

const CODEX_TOOL_SCHEMAS: Readonly<Record<string, ToolCommandSchema>> = {
  exec_command: { field: "cmd", valueKind: "string" },
  shell_command: { field: "command", valueKind: "string" },
  shell: { field: "command", valueKind: "string-or-argv" },
  local_shell: { field: "command", valueKind: "string-or-argv" },
  "container.exec": { field: "cmd", valueKind: "string-or-argv" },
  bash: { field: "command", valueKind: "string" },
};

/** Thrown when more than one candidate session executed the same bind nonce. */
export class AmbiguousBindNonceError extends Error {
  constructor() {
    super("Ambiguous bind nonce: matched multiple sessions");
    this.name = "AmbiguousBindNonceError";
  }
}

export interface BindSearchOptions extends DiscoverSessionsOptions {
  /**
   * Default `false`: only sessions verified to belong to `workspaceDir` are scanned.
   * When `true`, foreign-workspace sessions are scanned too, but still only those whose
   * workspace was verified on disk (`resolvedWorkspaceDir`).
   */
  allowAnyWorkspace?: boolean;
  /** Tail bytes scanned per candidate file (default 256 KiB). */
  maxScanBytes?: number;
  /** Maximum number of (newest) candidate files scanned per search (default 40). */
  maxCandidates?: number;
  /**
   * Test seam: invoked after discovery pinned each candidate's `(dev, ino)` and before any file
   * is scanned, so tests can swap a file and prove the pinned identity is enforced.
   */
  onCandidatesDiscovered?: (candidates: readonly DiscoveredSession[]) => void | Promise<void>;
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

function commandFromSchema(obj: JsonObject | undefined, schema: ToolCommandSchema): BindCommand | undefined {
  if (!obj) return undefined;
  const raw = obj[schema.field];
  if (schema.valueKind === "string") {
    return typeof raw === "string" ? { kind: "shell", text: raw } : undefined;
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
        const cmd = commandFromSchema(action, { field: "command", valueKind: "string-or-argv" });
        return cmd !== undefined ? [cmd] : [];
      }
      return [];
    }
    if (record.type === "event_msg" && payload.type === "exec_command_begin") {
      const cmd = commandFromSchema(payload, { field: "command", valueKind: "string-or-argv" });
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
    const command = commandFromSchema(record, { field: "command", valueKind: "string-or-argv" });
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
  return executedCommands(record, agent).some((command) =>
    command.kind === "direct-echo" ? command.arg === nonce : commandRunsBindEcho(command.text, nonce),
  );
}

/** True when the last `maxScanBytes` of a regular, non-symlinked file hold a bind execution record. */
function fileTailHasBindExecution(
  sourceLocation: string,
  agent: DiscoveredAgentKind,
  nonce: string,
  maxScanBytes: number,
  expectedIdentity?: { dev?: number; ino?: number },
): boolean {
  let fd: number | undefined;
  try {
    // discoverSessions already canonicalises sourceLocation; refuse anything that no longer is.
    if (realpathSync(sourceLocation) !== sourceLocation) return false;
    fd = openSync(sourceLocation, constants.O_RDONLY | constants.O_NONBLOCK | (constants.O_NOFOLLOW ?? 0));
    const stat = fstatSync(fd);
    if (!stat.isFile() || stat.size === 0 || stat.nlink === 0) return false;
    if (expectedIdentity?.dev !== undefined && stat.dev !== expectedIdentity.dev) return false;
    if (expectedIdentity?.ino !== undefined && stat.ino !== expectedIdentity.ino) return false;
    const length = Math.min(stat.size, maxScanBytes);
    const start = stat.size - length;
    const buffer = Buffer.alloc(length);
    const bytesRead = readSync(fd, buffer, 0, length, start);
    const haystack = buffer.subarray(0, bytesRead);
    if (haystack.indexOf(nonce) === -1) return false;
    const lines = haystack.toString("utf8").split("\n");
    // A window that starts mid-file begins with a partial record; never trust it.
    if (start > 0) lines.shift();
    return lines.some((line) => isStructuredBindExecutionLine(line.trim(), agent, nonce));
  } catch {
    return false;
  } finally {
    if (fd !== undefined) {
      try {
        closeSync(fd);
      } catch {
        // ignore
      }
    }
  }
}

/**
 * Scan ONLY the explicitly supplied candidate sessions for `echo <nonce>`.
 * Returns the single matching candidate, `undefined` when none match, or throws
 * {@link AmbiguousBindNonceError} when more than one candidate matched.
 */
export function scanCandidatesForBindNonce<
  T extends { sourceLocation: string; agent: DiscoveredAgentKind; dev?: number; ino?: number },
>(
  nonce: string,
  candidates: readonly T[],
  maxScanBytes?: number,
): T | undefined {
  assertBindNonce(nonce);
  const scanBytes = positiveInt(maxScanBytes, DEFAULT_MAX_SCAN_BYTES);
  const matches = new Map<string, T>();
  for (const candidate of candidates) {
    if (
      fileTailHasBindExecution(candidate.sourceLocation, candidate.agent, nonce, scanBytes, {
        dev: candidate.dev,
        ino: candidate.ino,
      })
    ) {
      matches.set(candidate.sourceLocation, candidate);
    }
  }
  if (matches.size > 1) throw new AmbiguousBindNonceError();
  const [match] = matches.values();
  return match;
}

/**
 * Find the single session that executed `echo <nonce>`. Returns `undefined` when none did and
 * throws {@link AmbiguousBindNonceError} when several did (fail closed — never guess).
 */
export async function findSessionByBindNonce(
  nonce: string,
  options: BindSearchOptions = {},
): Promise<DiscoveredSession | undefined> {
  assertBindNonce(nonce);
  const { allowAnyWorkspace = false, maxScanBytes, maxCandidates, onCandidatesDiscovered, ...discoverOptions } = options;
  const scanBytes = positiveInt(maxScanBytes, DEFAULT_MAX_SCAN_BYTES);
  const candidateCap = positiveInt(maxCandidates, DEFAULT_MAX_CANDIDATES);

  const sessions = await discoverSessions({
    ...discoverOptions,
    // Discovery sorts workspace matches first; fetch extra so filtering still leaves enough.
    limit: discoverOptions.limit ?? Math.max(candidateCap * 4, 200),
  });

  const candidates = sessions
    .filter((session) =>
      session.matchesWorkspace ||
      (allowAnyWorkspace && typeof session.resolvedWorkspaceDir === "string" && session.resolvedWorkspaceDir !== ""),
    )
    .sort((a, b) => b.updatedAt - a.updatedAt)
    .slice(0, candidateCap);

  await onCandidatesDiscovered?.(candidates);

  // Scan every candidate (no early return) so a second match is detected and binding fails closed.
  const matches = new Map<string, DiscoveredSession>();
  for (const session of candidates) {
    if (
      fileTailHasBindExecution(session.sourceLocation, session.agent, nonce, scanBytes, {
        dev: session.dev,
        ino: session.ino,
      })
    ) {
      matches.set(session.sourceLocation, session);
    }
  }
  if (matches.size > 1) throw new AmbiguousBindNonceError();
  const [match] = matches.values();
  return match;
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

/** Polls {@link findSessionByBindNonce}; an ambiguity error is thrown immediately, not retried. */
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
