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
const CLAUDE_SHELL_TOOL_PATTERN = /^(?:bash|shell)$/i;
const CODEX_SHELL_TOOL_PATTERN = /^(?:shell|shell_command|exec_command|local_shell|container\.exec|bash)$/i;
const DEFAULT_MAX_SCAN_BYTES = 256 * 1024;
const DEFAULT_MAX_CANDIDATES = 40;
const DEFAULT_TIMEOUT_MS = 60_000;
const DEFAULT_POLL_INTERVAL_MS = 400;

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
      /^(?:.*\/)?(?:ba|z|da|k)?sh$/.test(parts[0]!) &&
      (parts[1] === "-c" || parts[1] === "-lc")
    ) {
      return { kind: "shell", text: parts[2]! };
    }
    // Any other argv keeps its boundaries: only a direct `echo <nonce>` invocation counts, and its
    // single argument is compared as-is (never re-joined into a shell string).
    if (parts.length === 2 && /^(?:.*\/)?echo$/.test(parts[0]!)) return { kind: "direct-echo", arg: parts[1]! };
    return undefined;
  }
  return undefined;
}

function commandFromFields(obj: JsonObject | undefined): BindCommand[] {
  if (!obj) return [];
  const out: BindCommand[] = [];
  for (const key of ["command", "cmd"]) {
    const command = commandText(obj[key]);
    if (command !== undefined) out.push(command);
  }
  return out;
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

function bindEchoPattern(nonce: string): RegExp {
  // Nonce is validated as `pf-bind-[0-9a-f]+`, so it contains no regex metacharacters except `-`.
  // Anchored at the scan position (sticky); quotes must be balanced and the nonce must end at a
  // shell token boundary (exact match: a longer nonce sharing our prefix never counts).
  return new RegExp(String.raw`echo[ \t]+(['"]?)${nonce}\1(?=[ \t\n]|$|;|&|\|)`, "y");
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
 * True when `command` runs `echo <nonce>` at an actual executable command position: at the start
 * of the string/line or right after an unquoted `;`, `&&`, `||`, `|`, `&` or newline. Text inside
 * quotes, arguments of other commands, and anything after an unquoted `#` comment never counts.
 */
function commandRunsBindEcho(rawCommand: string, nonce: string): boolean {
  const command = collapseLineContinuations(rawCommand);
  if (command === undefined) return false;
  const pattern = bindEchoPattern(nonce);
  const n = command.length;
  let i = 0;
  let atCommandStart = true;
  let found = false;
  while (i < n) {
    const ch = command[i];
    if (ch === "\n" || ch === ";" || ch === "|") {
      atCommandStart = true;
      i++;
      continue;
    }
    if (ch === "&") {
      // `2>&1`, `<&3`, `&>file` are redirections, not command separators.
      if (command[i - 1] !== ">" && command[i - 1] !== "<" && command[i + 1] !== ">") atCommandStart = true;
      i++;
      continue;
    }
    if (ch === " " || ch === "\t") {
      i++;
      continue;
    }
    if (ch === "#") {
      // `#` at the start of a word introduces a comment through the end of the line.
      const nl = command.indexOf("\n", i);
      if (nl === -1) break;
      i = nl;
      continue;
    }
    if (atCommandStart) {
      pattern.lastIndex = i;
      if (pattern.test(command)) found = true;
      atCommandStart = false;
    }
    // Consume one shell word (honouring quotes/escapes) so separators or `#` inside it are inert.
    while (i < n) {
      const c = command[i];
      if (c === "\\") {
        i += 2;
      } else if (c === "$" && command[i + 1] === "'") {
        i = scanAnsiCQuoteEnd(command, i + 1);
      } else if (c === "'") {
        const close = command.indexOf("'", i + 1);
        i = close === -1 ? n : close + 1;
      } else if (c === '"') {
        i++;
        while (i < n && command[i] !== '"') i += command[i] === "\\" ? 2 : 1;
        i++;
      } else if (c === "<" && command[i + 1] === "<") {
        // Unquoted here-document / here-string: bodies are not commands. Real bind commands never
        // use them, so fail closed rather than parse here-doc bodies.
        return false;
      } else if (c === " " || c === "\t" || c === "\n" || c === ";" || c === "|" || c === "&") {
        break;
      } else {
        i++;
      }
    }
  }
  return found;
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
      if (typeof b.name !== "string" || !CLAUDE_SHELL_TOOL_PATTERN.test(b.name)) continue;
      out.push(...commandFromFields(asObject(b.input)));
    }
    return out;
  }
  if (agent === "codex") {
    const payload = asObject(record.payload);
    if (!payload) return [];
    if (record.type === "response_item") {
      if (payload.type === "function_call" || payload.type === "custom_tool_call") {
        if (typeof payload.name !== "string" || !CODEX_SHELL_TOOL_PATTERN.test(payload.name)) return [];
        return commandFromFields(parseArguments(payload.arguments ?? payload.input));
      }
      if (payload.type === "local_shell_call") {
        return commandFromFields(asObject(payload.action));
      }
      return [];
    }
    if (record.type === "event_msg" && payload.type === "exec_command_begin") {
      return commandFromFields(payload);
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
      const cmd = commandText(unwrapJsonQuotedString(args?.CommandLine ?? args?.command ?? args?.cmd));
      if (cmd !== undefined) out.push(cmd);
    }
    return out;
  }
  // generic RawAgentEvent JSONL
  if (record.kind === "tool_call") {
    const command = commandText(record.command);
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
