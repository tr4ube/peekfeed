import { createHash, randomUUID } from "node:crypto";
import {
  closeSync,
  constants,
  fstatSync,
  lstatSync,
  openSync,
  readdirSync,
  readFileSync,
  realpathSync,
  type BigIntStats,
} from "node:fs";
import { basename, dirname, isAbsolute, join, relative, resolve, sep } from "node:path";
import type { RawAgentEvent, RawSubagentEvent } from "../core/model.ts";
import { stripSystemReminders } from "./claude.ts";
import {
  statDevBigInt,
  statInoBigInt,
  statMtimeMsNumber,
  statNlinkBigInt,
  statSizeNumber,
  toFsIdentityValue,
  type FsIdentityValue,
} from "./fs-identity.ts";
import {
  computeHistoryObservedFingerprint,
  JsonlFileTailer,
  normalizeFsPin,
  SourceLostError,
  type ObservedByteFingerprint,
  type PinnedFsOps,
} from "./jsonl-tailer.ts";
import type { PublisherAdapter, SessionDescriptor } from "./types.ts";

export interface AntigravityFsOps extends PinnedFsOps {
  realpathSync?: ((path: string) => string) & { native?: (path: string) => string };
}

export interface AntigravityAdapterOptions {
  /** Opt-in directory of conversation folders and/or direct JSONL transcript files. */
  brainDir?: string;
  /**
   * Pinned canonical path of `brainDir` captured at discovery/selection time.
   * When set, `brainDir` must freshly resolve to this exact canonical path before reads and watches.
   */
  pinnedBrainDir?: string;
  /** Pinned device ID of `brainDir` captured at discovery/selection time. */
  pinnedBrainDirDev?: FsIdentityValue;
  /** Pinned inode ID of `brainDir` captured at discovery/selection time. */
  pinnedBrainDirIno?: FsIdentityValue;
  pollIntervalMs?: number;
  /**
   * Test seam: invoked after pre-watch identity checks pass and right before `new JsonlFileTailer`
   * runs its initial pinned open, so tests can deterministically simulate a file swap in that window.
   */
  beforeTailerStart?: () => void;
  /**
   * Test seam: invoked after `new JsonlFileTailer` opens and samples its starting offset, right before
   * `tailer.start()` performs its synchronous initial drain, so tests can deterministically append
   * records in that startup window.
   */
  beforeTailerDrain?: () => void;
  /** Test seam: override synchronous filesystem calls. */
  fsOps?: AntigravityFsOps;
}

// Capture recognized tag prefixes even when their attributes or closing ">" are truncated.
// A bracketed identifier such as RULE[/path/with>chars.md] is consumed as a unit so ">" or "/"
// inside it is never mistaken for the tag end or a self-closing "/>". An unterminated "[" stops
// the match without a ">" so callers fail closed.
const INTERNAL_TAG = /<\s*(\/?)\s*(ADDITIONAL_METADATA|CONTEXT_SUMMARY|t3_context|t3_code_instructions|runtime_info|RULE|user_rules|USER_SETTINGS_CHANGE|system-reminder|SYSTEM_MESSAGE)(?=[\s/\[>]|$)\s*(\[[^\]]*\])?(?:(?:[^<>"'\[]|"[^"]*"|'[^']*'|\[[^\]]*\])*(>))?/gi;
const USER_REQUEST_TAG = /<\s*(\/?)\s*USER_REQUEST\s*>/gi;
const DELEGATED_TASK = /^Delegated task (\S+) \(([^\r\n]*?)\) \[([^\]\r\n]+)\]:/;

function cleanWhitespace(text: string): string {
  return text.replace(/\r\n/g, "\n").replace(/[ \t]+$/gm, "").replace(/\n{3,}/g, "\n\n").trim();
}

function stripInternalBlocks(text: string): string {
  const openTags: string[] = [];
  const visible: string[] = [];
  let cursor = 0;
  for (const match of text.matchAll(INTERNAL_TAG)) {
    if (openTags.length === 0) visible.push(text.slice(cursor, match.index));
    // Treat malformed tags and mismatched closes conservatively.
    if (!match[4]) return visible.join("");
    // Track the exact bracketed identifier so only an identical closing tag pops the block.
    const key = match[2]!.toLowerCase() + (match[3] ?? "");
    if (!match[1]) {
      if (!/\/\s*>$/.test(match[0])) openTags.push(key);
    } else if (openTags.at(-1) === key) {
      openTags.pop();
    }
    cursor = match.index + match[0].length;
  }
  if (openTags.length === 0) visible.push(text.slice(cursor));
  return visible.join("");
}

function scrubText(value: unknown): string {
  return typeof value === "string"
    ? cleanWhitespace(stripSystemReminders(stripInternalBlocks(value)))
    : "";
}

export function sanitizeAntigravityUserContent(raw: string): string {
  const visible = scrubText(raw);
  const requests: string[] = [];
  let depth = 0;
  let cursor = 0;
  let request = "";
  for (const match of visible.matchAll(USER_REQUEST_TAG)) {
    if (depth > 0) request += visible.slice(cursor, match.index);
    cursor = match.index + match[0].length;
    if (!match[1]) {
      depth += 1;
    } else if (depth > 0 && --depth === 0) {
      requests.push(cleanWhitespace(request));
      request = "";
    }
  }
  if (depth > 0) requests.push(cleanWhitespace(request + visible.slice(cursor)));
  return requests.length > 0 ? requests.filter(Boolean).join("\n\n") : visible;
}

function asRecord(value: unknown): Record<string, unknown> | undefined {
  return value !== null && typeof value === "object" && !Array.isArray(value)
    ? value as Record<string, unknown>
    : undefined;
}

function unwrapArgString(value: unknown): string | undefined {
  if (typeof value !== "string") return undefined;
  let text = value;
  if (text.length >= 2 && text.startsWith('"') && text.endsWith('"')) {
    try {
      const parsed = JSON.parse(text);
      if (typeof parsed === "string") text = parsed;
    } catch {
      // Keep original string if not valid JSON string literal.
    }
  }
  return text.trim() ? text : undefined;
}

function nonEmptyString(value: unknown): string | undefined {
  return unwrapArgString(value);
}

function parseTimestamp(value: unknown, fallback: number): number {
  const ts = typeof value === "string" ? Date.parse(value) : value;
  return typeof ts === "number" && Number.isFinite(ts) ? ts : fallback;
}

function childIdForTask(taskId: string): string {
  return `agy-task-${createHash("sha256").update(taskId).digest("hex").slice(0, 32)}`;
}

function parseToolCall(
  call: unknown,
  id: string,
  ts: number,
  parentEventId: string,
): RawAgentEvent | undefined {
  const tool = asRecord(call);
  const name = scrubText(tool?.name);
  if (!name) return undefined;
  const args = asRecord(tool?.args);
  const filePath = nonEmptyString(args?.Path);
  const cwd = nonEmptyString(args?.Cwd ?? args?.cwd);
  const summary = scrubText(unwrapArgString(args?.toolSummary));
  const context = cwd ? { repoPath: cwd } : undefined;

  switch (name) {
    case "edit_file":
    case "write_file":
      if (!filePath) return undefined;
      return {
        id, ts, kind: "file_change", filePath,
        ...(context ? { context } : {}),
        changeType: name === "write_file" ? "create" : "modify",
        diffSummary: name,
      };
    case "run_command": {
      const command = nonEmptyString(args?.CommandLine);
      const shortCommand = scrubText(command).slice(0, 80);
      return {
        id, ts, kind: "tool_call", toolName: name, command,
        ...(context ? { context } : {}),
        summary: summary || shortCommand || "run_command call",
      };
    }
    case "read_file":
      return {
        id, ts, kind: "tool_call", toolName: name, filePath,
        ...(context ? { context } : {}),
        summary: filePath ? `Read ${filePath}` : "read_file call",
      };
    case "update_steps": {
      let rawSteps: unknown = args?.steps;
      if (typeof rawSteps === "string") {
        try { rawSteps = JSON.parse(rawSteps); } catch { rawSteps = undefined; }
      }
      if (!Array.isArray(rawSteps)) break;
      const steps = rawSteps.map(asRecord);
      const goal = scrubText(steps.find((step) => step?.status === "in_progress")?.title);
      if (goal) return { id, ts, kind: "goal_update", goal, ...(context ? { context } : {}) };
      const done = steps.filter((step) => step?.status === "done" || step?.status === "completed").length;
      return { id, ts, kind: "tool_call", toolName: name, ...(context ? { context } : {}), summary: `${done}/${steps.length} steps done` };
    }
    case "mcp_t3-code_delegate_task":
    case "invoke_subagent": {
      const role = scrubText(unwrapArgString(args?.Role));
      const taskId = nonEmptyString(args?.taskId);
      return {
        id, ts, kind: "subagent_event", parentEventId,
        childId: taskId ? childIdForTask(taskId) : id,
        ...(context ? { context } : {}),
        title: (scrubText(unwrapArgString(args?.title)) || role || "Subagent task").slice(0, 80),
        status: "running",
        summary: summary || role,
      };
    }
  }
  return { id, ts, kind: "tool_call", toolName: name, summary: summary || `${name} call`, filePath, ...(context ? { context } : {}) };
}

export class AntigravitySessionParser {
  private readonly unindexedPrefix: string;
  private unindexedSequence: number;

  constructor(unindexedPrefix = `agy-unindexed-${randomUUID()}`, unindexedSequence = 0) {
    this.unindexedPrefix = unindexedPrefix;
    this.unindexedSequence = unindexedSequence;
  }

  clone(): AntigravitySessionParser {
    return new AntigravitySessionParser(this.unindexedPrefix, this.unindexedSequence);
  }

  parseLine(rawLine: string, fallbackTs = Date.now()): RawAgentEvent[] {
    let record: Record<string, unknown> | undefined;
    try {
      record = asRecord(JSON.parse(rawLine));
    } catch {
      return [];
    }
    if (!record || (record.type !== "USER_INPUT" && record.type !== "PLANNER_RESPONSE")) return [];

    const baseId = Number.isSafeInteger(record.step_index)
      ? `agy-${record.step_index}`
      : `${this.unindexedPrefix}-${++this.unindexedSequence}`;
    const ts = parseTimestamp(record.created_at, fallbackTs);
    if (record.type === "USER_INPUT") {
      const cleaned = typeof record.content === "string" ? sanitizeAntigravityUserContent(record.content) : "";
      if (!cleaned) return [];
      const delegation = DELEGATED_TASK.exec(cleaned);
      if (delegation) {
        const [, taskId, title, status] = delegation;
        const event: RawSubagentEvent = {
          id: `${baseId}-subagent`,
          ts,
          kind: "subagent_event",
          parentEventId: baseId,
          childId: childIdForTask(taskId!),
          title: scrubText(title).slice(0, 80) || "Subagent task",
          status: status === "completed" ? "done" : status === "failed" ? "failed" : "running",
          summary: scrubText(cleaned.slice(delegation[0].length)).slice(0, 280),
        };
        return [event];
      }
      return [{ id: `${baseId}-user`, ts, kind: "message", role: "user", text: cleaned }];
    }

    const events: RawAgentEvent[] = [];
    const text = scrubText(record.content);
    const messageId = `${baseId}-assistant`;
    if (text) events.push({ id: messageId, ts, kind: "message", role: "assistant", text });
    if (Array.isArray(record.tool_calls)) {
      record.tool_calls.forEach((call, i) => {
        const id = `${baseId}-${i}`;
        const event = parseToolCall(call, id, ts, text ? messageId : id);
        if (event) events.push(event);
      });
    }
    return events;
  }
}

function isWithin(root: string, path: string): boolean {
  const rel = relative(root, path);
  return rel !== ".." && !rel.startsWith(`..${sep}`) && !isAbsolute(rel);
}

function resolveRealpath(path: string, fsOps?: AntigravityFsOps): string {
  if (fsOps?.realpathSync?.native) {
    return fsOps.realpathSync.native(path);
  }
  if (fsOps?.realpathSync) {
    return fsOps.realpathSync(path);
  }
  return realpathSync.native(path);
}

function sameFile(actual: BigIntStats, expected: BigIntStats): boolean {
  return (
    actual.isFile() &&
    statDevBigInt(actual) === statDevBigInt(expected) &&
    statInoBigInt(actual) === statInoBigInt(expected)
  );
}

function assertPinnedIdentity(
  stat: BigIntStats,
  session: Pick<SessionDescriptor, "pinnedDev" | "pinnedIno">,
): void {
  const expectedDev = normalizeFsPin(session.pinnedDev, "Antigravity transcript device pin");
  const expectedIno = normalizeFsPin(session.pinnedIno, "Antigravity transcript inode pin");
  if (expectedDev !== undefined && statDevBigInt(stat) !== expectedDev) {
    throw new SourceLostError("Antigravity transcript device does not match pin");
  }
  if (expectedIno !== undefined && statInoBigInt(stat) !== expectedIno) {
    throw new SourceLostError("Antigravity transcript inode does not match pin");
  }
}

interface AntigravityHistoryHandoff {
  path: string;
  dev: bigint;
  ino: bigint;
  offset: number;
  observedByteLength: number;
  observedFingerprint?: ObservedByteFingerprint;
  checkpointInvalidated?: boolean;
  parser: AntigravitySessionParser;
  pendingEvents?: RawAgentEvent[];
  requestedStartOffset?: number;
}

function checkedSource(
  filePath: string,
  root?: string,
  fsOps?: AntigravityFsOps,
  minObservedSize?: number,
): { path: string; stat: BigIntStats; firstSize: number } {
  const fsLstat = fsOps?.lstatSync ?? lstatSync;
  const first = fsLstat(filePath, { bigint: true });
  if (!first.isFile()) throw new Error("Antigravity transcript must be a regular file");
  const firstSize = statSizeNumber(first);
  if (minObservedSize !== undefined && firstSize < minObservedSize) {
    throw new SourceLostError("Antigravity transcript shrunk during path validation");
  }
  const path = resolveRealpath(filePath, fsOps);
  if (root !== undefined && !isWithin(root, path)) {
    throw new Error("Antigravity transcript is outside brainDir");
  }
  const second = fsLstat(path, { bigint: true });
  if (!sameFile(second, first)) {
    throw new Error("Antigravity transcript changed during path validation");
  }
  if (statSizeNumber(second) < firstSize) {
    throw new SourceLostError("Antigravity transcript shrunk during path validation");
  }
  return { path, stat: second, firstSize };
}

function describeFile(
  filePath: string,
  title?: string,
  updatedAt?: number,
  pin?: { dev: bigint; ino: bigint },
): SessionDescriptor {
  const logDir = dirname(filePath);
  const generatedDir = dirname(logDir);
  const nestedTranscript = basename(filePath) === "transcript.jsonl" &&
    basename(logDir) === "logs" && basename(generatedDir) === ".system_generated";
  const sessionId = nestedTranscript ? basename(dirname(generatedDir)) : basename(filePath, ".jsonl");
  return {
    kind: "custom",
    sessionId,
    title: title ?? `Antigravity (${sessionId})`,
    sourceLocation: filePath,
    updatedAt,
    ...(pin !== undefined
      ? { pinnedDev: toFsIdentityValue(pin.dev), pinnedIno: toFsIdentityValue(pin.ino) }
      : {}),
  };
}

export class AntigravityTranscriptAdapter implements PublisherAdapter {
  readonly kind = "custom" as const;
  private readonly brainDir?: string;
  private readonly pinnedBrainDir?: string;
  private readonly pinnedBrainDirDev?: bigint;
  private readonly pinnedBrainDirIno?: bigint;
  private readonly pollIntervalMs: number;
  private readonly beforeTailerStart?: () => void;
  private readonly beforeTailerDrain?: () => void;
  private readonly fsOps?: AntigravityFsOps;
  private readonly historyPins = new WeakMap<
    SessionDescriptor,
    {
      path: string;
      dev: bigint;
      ino: bigint;
      observedByteLength: number;
      observedFingerprint?: ObservedByteFingerprint;
    }
  >();
  private readonly historyHandoffs = new WeakMap<SessionDescriptor, AntigravityHistoryHandoff>();

  constructor(options: AntigravityAdapterOptions = {}) {
    this.fsOps = options.fsOps;
    this.brainDir = options.brainDir ? resolve(options.brainDir) : undefined;
    let pinnedBrainDir = options.pinnedBrainDir ? resolve(options.pinnedBrainDir) : undefined;
    let pinnedBrainDirDev = normalizeFsPin(
      options.pinnedBrainDirDev,
      "Antigravity brainDir device pin",
    );
    let pinnedBrainDirIno = normalizeFsPin(
      options.pinnedBrainDirIno,
      "Antigravity brainDir inode pin",
    );
    const fsLstat = this.fsOps?.lstatSync ?? lstatSync;
    if (this.brainDir !== undefined && pinnedBrainDir === undefined) {
      try {
        const stat = fsLstat(this.brainDir, { bigint: true });
        if (stat.isDirectory()) {
          const canonical = resolveRealpath(this.brainDir, this.fsOps);
          const canonicalStat = fsLstat(canonical, { bigint: true });
          const statDev = statDevBigInt(stat);
          const statIno = statInoBigInt(stat);
          const canonicalDev = statDevBigInt(canonicalStat);
          const canonicalIno = statInoBigInt(canonicalStat);
          if (canonicalStat.isDirectory() && canonicalDev === statDev && canonicalIno === statIno) {
            pinnedBrainDir = canonical;
            pinnedBrainDirDev ??= canonicalDev;
            pinnedBrainDirIno ??= canonicalIno;
          }
        }
      } catch {
        // Directory may not exist yet (e.g. discoverSessions() on a missing root).
      }
    }
    this.pinnedBrainDir = pinnedBrainDir;
    this.pinnedBrainDirDev = pinnedBrainDirDev;
    this.pinnedBrainDirIno = pinnedBrainDirIno;
    this.pollIntervalMs = options.pollIntervalMs ?? 200;
    this.beforeTailerStart = options.beforeTailerStart;
    this.beforeTailerDrain = options.beforeTailerDrain;
  }

  static descriptorForFile(filePath: string, title?: string): SessionDescriptor {
    let updatedAt: number | undefined;
    try {
      const stat = lstatSync(filePath, { bigint: true });
      if (stat.isFile()) updatedAt = statMtimeMsNumber(stat);
    } catch {
      // A descriptor can be created before its source exists.
    }
    return describeFile(filePath, title, updatedAt);
  }

  private canonicalBrainDir(): { path: string; stat: BigIntStats } | undefined {
    const configuredDir = this.brainDir ?? this.pinnedBrainDir;
    if (configuredDir === undefined) return undefined;
    const fsLstat = this.fsOps?.lstatSync ?? lstatSync;
    let stat: BigIntStats;
    try {
      stat = fsLstat(configuredDir, { bigint: true });
    } catch (err) {
      if (this.pinnedBrainDir !== undefined && (err as NodeJS.ErrnoException)?.code === "ENOENT") {
        throw new SourceLostError("Antigravity brainDir disappeared");
      }
      throw err;
    }
    if (!stat.isDirectory()) {
      if (this.pinnedBrainDir !== undefined) {
        throw new SourceLostError("Antigravity brainDir must be a directory");
      }
      throw new Error("Antigravity brainDir must be a directory");
    }
    const resolvedPath = resolveRealpath(configuredDir, this.fsOps);
    const canonicalStat = fsLstat(resolvedPath, { bigint: true });
    const statDev = statDevBigInt(stat);
    const statIno = statInoBigInt(stat);
    const canonicalDev = statDevBigInt(canonicalStat);
    const canonicalIno = statInoBigInt(canonicalStat);
    if (!canonicalStat.isDirectory() || canonicalDev !== statDev || canonicalIno !== statIno) {
      throw new SourceLostError("Antigravity brainDir changed during path validation");
    }
    if (this.pinnedBrainDir !== undefined && resolvedPath !== this.pinnedBrainDir) {
      throw new SourceLostError("Antigravity brainDir canonical path does not match authorized root");
    }
    if (this.pinnedBrainDirDev !== undefined && canonicalDev !== this.pinnedBrainDirDev) {
      throw new SourceLostError("Antigravity brainDir device does not match authorized root");
    }
    if (this.pinnedBrainDirIno !== undefined && canonicalIno !== this.pinnedBrainDirIno) {
      throw new SourceLostError("Antigravity brainDir inode does not match authorized root");
    }
    return { path: resolvedPath, stat: canonicalStat };
  }

  private assertBrainRootUnchanged(
    expected: { path: string; stat: BigIntStats } | undefined,
    context: string,
  ): void {
    if (expected === undefined) return;
    const current = this.canonicalBrainDir();
    if (
      !current ||
      current.path !== expected.path ||
      statDevBigInt(current.stat) !== statDevBigInt(expected.stat) ||
      statInoBigInt(current.stat) !== statInoBigInt(expected.stat)
    ) {
      throw new SourceLostError(`Antigravity brainDir changed ${context}`);
    }
  }

  async discoverSessions(): Promise<SessionDescriptor[]> {
    const sessions: SessionDescriptor[] = [];
    const fsLstat = this.fsOps?.lstatSync ?? lstatSync;
    try {
      const brainRoot = this.canonicalBrainDir();
      if (brainRoot === undefined) return [];
      const root = brainRoot.path;
      for (const entry of readdirSync(root, { withFileTypes: true })) {
        try {
          let filePath = join(root, entry.name);
          if (entry.isDirectory()) {
            const generated = join(filePath, ".system_generated");
            const logs = join(generated, "logs");
            if (
              !fsLstat(generated, { bigint: true }).isDirectory() ||
              !fsLstat(logs, { bigint: true }).isDirectory()
            ) {
              continue;
            }
            filePath = join(logs, "transcript.jsonl");
          } else if (!entry.isFile() || !entry.name.endsWith(".jsonl")) {
            continue;
          }
          const { path, stat } = checkedSource(filePath, root, this.fsOps);
          this.assertBrainRootUnchanged(brainRoot, "during discovery");
          sessions.push(
            describeFile(path, undefined, statMtimeMsNumber(stat), {
              dev: statDevBigInt(stat),
              ino: statInoBigInt(stat),
            }),
          );
        } catch {
          // Skip incomplete, inaccessible, or unsafe transcript paths.
        }
      }
    } catch {
      return [];
    }
    return sessions.sort((a, b) => b.updatedAt! - a.updatedAt!);
  }

  async readHistory(session: SessionDescriptor): Promise<RawAgentEvent[]> {
    const brainRoot = this.canonicalBrainDir();
    const { path, stat } = checkedSource(session.sourceLocation, brainRoot?.path, this.fsOps);
    assertPinnedIdentity(stat, session);
    const fsOpen = this.fsOps?.openSync ?? openSync;
    const fsFstat = this.fsOps?.fstatSync ?? fstatSync;
    const fsReadFile = this.fsOps?.readFileSync ?? readFileSync;
    const fsClose = this.fsOps?.closeSync ?? closeSync;
    const fd = fsOpen(path, constants.O_RDONLY | constants.O_NONBLOCK | (constants.O_NOFOLLOW ?? 0));
    let raw: Buffer;
    let fdStat: BigIntStats;
    let observedByteLength: number;
    try {
      fdStat = fsFstat(fd, { bigint: true });
      if (!sameFile(fdStat, stat)) throw new Error("Antigravity transcript changed before history read");
      if (statNlinkBigInt(fdStat) === 0n) {
        throw new SourceLostError("Antigravity transcript was unlinked before history read");
      }
      assertPinnedIdentity(fdStat, session);
      this.assertBrainRootUnchanged(brainRoot, "before history read");
      const prePathSize = statSizeNumber(stat);
      const preFdSize = statSizeNumber(fdStat);
      if (preFdSize < prePathSize) {
        throw new SourceLostError("Antigravity transcript shrunk before history read");
      }
      let highObservedSize = Math.max(prePathSize, preFdSize);
      raw = fsReadFile(fd);
      if (raw.length < highObservedSize) {
        throw new SourceLostError("Antigravity transcript shrunk during history read");
      }
      highObservedSize = Math.max(highObservedSize, raw.length);

      const afterFdStat = fsFstat(fd, { bigint: true });
      if (!sameFile(afterFdStat, fdStat) || statNlinkBigInt(afterFdStat) === 0n) {
        throw new SourceLostError("Antigravity transcript changed or was unlinked during history read");
      }
      const afterFdSize = statSizeNumber(afterFdStat);
      if (afterFdSize < highObservedSize) {
        throw new SourceLostError("Antigravity transcript shrunk during history read");
      }
      highObservedSize = Math.max(highObservedSize, afterFdSize);
      this.assertBrainRootUnchanged(brainRoot, "during history read");
      let afterSource: { path: string; stat: BigIntStats; firstSize: number };
      try {
        afterSource = checkedSource(
          session.sourceLocation,
          brainRoot?.path,
          this.fsOps,
          highObservedSize,
        );
      } catch (err) {
        if (err instanceof SourceLostError) throw err;
        throw new SourceLostError(
          err instanceof Error
            ? `Antigravity transcript changed during history read: ${err.message}`
            : "Antigravity transcript changed during history read",
        );
      }
      if (afterSource.path !== path || !sameFile(afterSource.stat, fdStat)) {
        throw new SourceLostError("Antigravity transcript changed during history read");
      }
      assertPinnedIdentity(afterSource.stat, session);
      const afterPathSize = statSizeNumber(afterSource.stat);
      if (afterSource.firstSize < highObservedSize || afterPathSize < highObservedSize) {
        throw new SourceLostError("Antigravity transcript shrunk after history read");
      }
      observedByteLength = Math.max(highObservedSize, afterSource.firstSize, afterPathSize);
      this.assertBrainRootUnchanged(brainRoot, "after history read");
    } finally {
      fsClose(fd);
    }

    const parser = new AntigravitySessionParser();
    const events: RawAgentEvent[] = [];
    let cursor = 0;
    let nlIdx = raw.indexOf(0x0a, cursor);
    while (nlIdx !== -1) {
      let lineEnd = nlIdx;
      if (lineEnd > cursor && raw[lineEnd - 1] === 0x0d) {
        lineEnd -= 1;
      }
      const line = raw.subarray(cursor, lineEnd).toString("utf8").trim();
      if (line) {
        events.push(...parser.parseLine(line));
      }
      cursor = nlIdx + 1;
      nlIdx = raw.indexOf(0x0a, cursor);
    }

    let handoffOffset = cursor;
    if (cursor < raw.length) {
      const trailing = raw.subarray(cursor).toString("utf8").trim();
      if (trailing) {
        let validJson = false;
        try {
          JSON.parse(trailing);
          validJson = true;
        } catch {
          validJson = false;
        }
        if (validJson) {
          events.push(...parser.parseLine(trailing));
          handoffOffset = raw.length;
        }
      }
    }

    const observedFingerprint = computeHistoryObservedFingerprint(raw, handoffOffset);
    const fdDev = statDevBigInt(fdStat);
    const fdIno = statInoBigInt(fdStat);
    this.historyPins.set(session, {
      path,
      dev: fdDev,
      ino: fdIno,
      observedByteLength,
      observedFingerprint,
    });
    this.historyHandoffs.set(session, {
      path,
      dev: fdDev,
      ino: fdIno,
      offset: handoffOffset,
      observedByteLength,
      observedFingerprint,
      parser,
    });

    return events;
  }

  async watch(
    session: SessionDescriptor,
    onEvent: (event: RawAgentEvent) => void,
    onError?: (error: Error) => void,
  ): Promise<() => void> {
    const requestedPinnedDev = normalizeFsPin(
      session.pinnedDev,
      "Antigravity transcript device pin",
    );
    const requestedPinnedIno = normalizeFsPin(
      session.pinnedIno,
      "Antigravity transcript inode pin",
    );
    const candidate = this.historyHandoffs.get(session);
    const historyPin = this.historyPins.get(session);
    const cachedPin = candidate ?? historyPin;
    const brainRoot = this.canonicalBrainDir();
    const root = brainRoot?.path;
    const source = resolve(session.sourceLocation);
    const { path, stat, firstSize } = checkedSource(source, root, this.fsOps);
    assertPinnedIdentity(stat, session);
    const statDev = statDevBigInt(stat);
    const statIno = statInoBigInt(stat);
    const statSize = statSizeNumber(stat);

    let handoff: AntigravityHistoryHandoff | undefined;
    let callerRepinnedAway = false;
    let startOffset = session.startOffset;
    let observedByteLength: number | undefined;
    let observedFingerprint: ObservedByteFingerprint | undefined;
    if (cachedPin) {
      const cachedPinMatchesFile =
        cachedPin.path === path && statDev === cachedPin.dev && statIno === cachedPin.ino;
      if (cachedPinMatchesFile) {
        const matchingHistoryPin =
          historyPin &&
          historyPin.path === path &&
          historyPin.dev === statDev &&
          historyPin.ino === statIno
            ? historyPin
            : undefined;
        observedByteLength = Math.max(
          cachedPin.observedByteLength,
          matchingHistoryPin?.observedByteLength ?? 0,
        );
        if (firstSize < observedByteLength || statSize < observedByteLength) {
          throw new SourceLostError("Antigravity transcript shrunk after history read");
        }
        observedByteLength = Math.max(observedByteLength, firstSize, statSize);
        if (candidate && candidate.requestedStartOffset === session.startOffset) {
          if (candidate.checkpointInvalidated) {
            throw new SourceLostError(
              "Antigravity transcript content changed before retry checkpoint was captured",
            );
          }
          handoff = candidate;
          startOffset = candidate.offset;
          observedFingerprint =
            candidate.observedFingerprint ?? matchingHistoryPin?.observedFingerprint;
        } else {
          if (candidate) {
            this.historyHandoffs.delete(session);
          }
          observedFingerprint =
            matchingHistoryPin?.observedFingerprint ?? cachedPin.observedFingerprint;
        }
      } else {
        const devChanged = statDev !== cachedPin.dev;
        const inoChanged = statIno !== cachedPin.ino;
        const pathChanged = path !== cachedPin.path;
        const devRefreshed =
          !devChanged || (requestedPinnedDev !== undefined && requestedPinnedDev === statDev);
        const inoRefreshed =
          !inoChanged || (requestedPinnedIno !== undefined && requestedPinnedIno === statIno);
        callerRepinnedAway =
          (devChanged || inoChanged) && !pathChanged && devRefreshed && inoRefreshed;
        if (!callerRepinnedAway) {
          throw new SourceLostError("Antigravity transcript identity changed after history read");
        }
        // Caller explicitly refreshed the descriptor pins to a replacement file after rotation;
        // discard any stale handoff and start fresh from byte 0 unless an explicit startOffset was supplied.
        if (candidate) {
          this.historyHandoffs.delete(session);
        }
        startOffset ??= 0;
      }
    }

    const pinnedDev =
      handoff !== undefined
        ? handoff.dev
        : (requestedPinnedDev ?? (callerRepinnedAway ? statDev : cachedPin?.dev) ?? statDev);
    const pinnedIno =
      handoff !== undefined
        ? handoff.ino
        : (requestedPinnedIno ?? (callerRepinnedAway ? statIno : cachedPin?.ino) ?? statIno);
    // Clone the handoff parser so a startup open/drain or initial-delivery failure never mutates
    // the preserved handoff sequence state before a caller retries watch().
    const parser = handoff ? handoff.parser.clone() : new AntigravitySessionParser();
    const fsLstat = this.fsOps?.lstatSync ?? lstatSync;
    try {
      this.assertBrainRootUnchanged(brainRoot, "before live tailing");
      const recheckStat = fsLstat(path, { bigint: true });
      if (!sameFile(recheckStat, stat)) {
        throw new SourceLostError("Antigravity transcript changed before live tailing");
      }
      const recheckSize = statSizeNumber(recheckStat);
      const minSize = Math.max(observedByteLength ?? 0, statSize);
      if (recheckSize < minSize) {
        throw new SourceLostError("Antigravity transcript shrunk before live tailing");
      }
      observedByteLength = Math.max(minSize, recheckSize);
      this.beforeTailerStart?.();
    } catch (err) {
      if (err instanceof SourceLostError) throw err;
      if ((err as NodeJS.ErrnoException)?.code === "ENOENT") {
        throw new SourceLostError("Antigravity transcript disappeared before live tailing");
      }
      throw err;
    }

    const tailer = new JsonlFileTailer(path, {
      startFrom: "end",
      pollIntervalMs: this.pollIntervalMs,
      pinnedDev,
      pinnedIno,
      startOffset,
      observedByteLength,
      observedFingerprint,
      fsOps: this.fsOps,
    });
    if (
      handoff !== undefined &&
      (!tailer.isOpen ||
        tailer.openedDevBigInt !== handoff.dev ||
        tailer.openedInoBigInt !== handoff.ino)
    ) {
      tailer.stop();
      throw new SourceLostError("Antigravity transcript identity changed before checkpoint resumption");
    }

    try {
      this.beforeTailerDrain?.();
    } catch (err) {
      tailer.stop();
      throw err;
    }

    let starting = true;
    let startupError: Error | undefined;
    const initialEvents: RawAgentEvent[] = handoff?.pendingEvents ? [...handoff.pendingEvents] : [];
    let stopped = false;
    const fail = (error: Error) => {
      if (stopped) return;
      stopped = true;
      tailer.stop();
      if (starting) {
        startupError = error;
        return;
      }
      onError?.(error);
    };
    let stop: () => void;
    try {
      stop = tailer.start((line) => {
        if (stopped) return;
        try {
          this.assertBrainRootUnchanged(brainRoot, "during live tailing");
          const minObservedSize = Math.max(observedByteLength ?? 0, tailer.observedByteLength);
          const current = checkedSource(source, root, this.fsOps, minObservedSize);
          if (current.path !== path || !sameFile(current.stat, stat)) {
            throw new SourceLostError("Antigravity transcript changed during live tailing");
          }
          const currentSize = statSizeNumber(current.stat);
          if (current.firstSize < minObservedSize || currentSize < minObservedSize) {
            throw new SourceLostError("Antigravity transcript shrunk during live tailing");
          }
          tailer.observeVerifiedSize(current.firstSize);
          tailer.observeVerifiedSize(currentSize);
          observedByteLength = Math.max(
            observedByteLength ?? 0,
            tailer.observedByteLength,
            current.firstSize,
            currentSize,
          );
        } catch (error) {
          fail(error instanceof Error ? error : new Error(String(error)));
          return;
        }
        for (const event of parser.parseLine(line)) {
          if (stopped) break;
          if (starting) {
            initialEvents.push(event);
          } else {
            onEvent(event);
          }
        }
      }, fail);
    } catch (err) {
      stopped = true;
      tailer.stop();
      throw err;
    }

    // start() may detect an open/identity failure in its synchronous first drain; never
    // consume the history handoff until the initial pinned open AND initial delivery succeed.
    if (
      startupError ||
      stopped ||
      !tailer.isOpen ||
      (handoff !== undefined &&
        (tailer.openedDevBigInt !== handoff.dev || tailer.openedInoBigInt !== handoff.ino))
    ) {
      stopped = true;
      stop();
      throw startupError ?? new SourceLostError("Antigravity transcript failed to open during startup");
    }

    try {
      this.assertBrainRootUnchanged(brainRoot, "during startup");
      const minObservedSize = Math.max(observedByteLength ?? 0, tailer.observedByteLength);
      const current = checkedSource(source, root, this.fsOps, minObservedSize);
      if (current.path !== path || !sameFile(current.stat, stat)) {
        throw new SourceLostError("Antigravity transcript changed during startup");
      }
      const currentSize = statSizeNumber(current.stat);
      if (current.firstSize < minObservedSize || currentSize < minObservedSize) {
        throw new SourceLostError("Antigravity transcript shrunk during startup");
      }
      tailer.observeVerifiedSize(current.firstSize);
      tailer.observeVerifiedSize(currentSize);
      observedByteLength = Math.max(
        observedByteLength ?? 0,
        tailer.observedByteLength,
        current.firstSize,
        currentSize,
      );
    } catch (err) {
      stopped = true;
      stop();
      throw err instanceof Error ? err : new Error(String(err));
    }

    const drainedOffset = Math.max(0, tailer.byteOffset - tailer.pendingByteLength);
    const checkpointObservedByteLength = Math.max(
      observedByteLength ?? 0,
      tailer.observedByteLength,
    );
    const needsHistoryPinUpdate = cachedPin !== undefined;
    const checkpointDev = tailer.openedDevBigInt ?? pinnedDev;
    const checkpointIno = tailer.openedInoBigInt ?? pinnedIno;

    const saveRetryCheckpoint = (fromIndex: number) => {
      const captured = tailer.captureCheckpointFingerprint();
      const observedLengthAtCheckpoint = Math.max(
        checkpointObservedByteLength,
        tailer.observedByteLength,
      );
      this.historyHandoffs.set(session, {
        path,
        dev: checkpointDev,
        ino: checkpointIno,
        offset: drainedOffset,
        observedByteLength: observedLengthAtCheckpoint,
        observedFingerprint: captured.fingerprint ?? observedFingerprint,
        ...(captured.verified ? {} : { checkpointInvalidated: true }),
        parser,
        pendingEvents: initialEvents.slice(fromIndex),
        requestedStartOffset: session.startOffset,
      });
    };

    for (let i = 0; i < initialEvents.length; i += 1) {
      if (stopped) {
        try {
          saveRetryCheckpoint(i);
        } finally {
          stop();
        }
        throw startupError ?? new SourceLostError("Antigravity transcript stopped during startup delivery");
      }
      try {
        onEvent(initialEvents[i]!);
      } catch (error) {
        stopped = true;
        try {
          saveRetryCheckpoint(i);
        } finally {
          stop();
        }
        throw error instanceof Error ? error : new Error(String(error));
      }
    }

    starting = false;
    if (candidate) {
      this.historyHandoffs.delete(session);
    }
    if (needsHistoryPinUpdate) {
      this.historyPins.set(session, {
        path,
        dev: checkpointDev,
        ino: checkpointIno,
        observedByteLength: Math.max(checkpointObservedByteLength, tailer.observedByteLength),
        observedFingerprint: tailer.getTrailingFingerprint() ?? observedFingerprint,
      });
    }

    return () => {
      stopped = true;
      stop();
    };
  }
}
