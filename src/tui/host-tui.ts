import { spawnSync } from "node:child_process";
import type { DisclosureLevel } from "../core/model.ts";
import type { SharedStreamSession } from "../core/stream.ts";
import { parseFlexibleDurationMs } from "../server/http.ts";
import { formatDiscordShareMessage } from "../web/discord.ts";

const TTL_PRESETS = ["30m", "1h", "4h"] as const;
const DISCLOSURE_MODES: Record<DisclosureLevel, { label: string; next: DisclosureLevel }> = {
  activity_plus_chat: { label: "All (Chat + Logs)", next: "chat_only" },
  chat_only: { label: "Chat only", next: "activity_only" },
  activity_only: { label: "Logs only", next: "activity_plus_chat" },
};

const ANSI = {
  reset: "\x1b[0m",
  bold: "\x1b[1m",
  dim: "\x1b[2m",
  green: "\x1b[32m",
  yellow: "\x1b[33m",
  cyan: "\x1b[36m",
  red: "\x1b[31m",
  clear: "\x1b[2J\x1b[H",
};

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

const CONTROL_WHITESPACE_RE = /\r\n|[\r\n\t]/g;
const REMAINING_CONTROL_RE = /[\x00-\x1f\x7f-\x9f]/g;

/**
 * Strips untrusted ANSI/ECMA-48 escape sequences (CSI, OSC, DCS/SOS/PM/APC,
 * 2-byte/nF ESC sequences, and 8-bit C1 equivalents) and neutralizes remaining
 * C0/C1 control characters (replacing CR/LF/TAB with spaces) while preserving
 * normal UTF-8 / Japanese text.
 */
export function sanitizeTerminalText(input: string): string {
  if (!input) {
    return "";
  }
  return input
    .replace(ANSI_ESCAPE_RE, "")
    .replace(CONTROL_WHITESPACE_RE, " ")
    .replace(REMAINING_CONTROL_RE, "");
}

function fmtRemaining(ms: number): string {
  if (ms <= 0) return "expired";
  const mins = Math.ceil(ms / 60000);
  if (mins < 60) return `${mins}m`;
  const h = Math.floor(mins / 60);
  const m = mins % 60;
  return m ? `${h}h ${m}m` : `${h}h`;
}

function tryCopyToClipboard(text: string): boolean {
  const candidates: Array<[string, string[]]> = [
    ["wl-copy", []],
    ["xclip", ["-selection", "clipboard"]],
    ["xsel", ["--clipboard", "--input"]],
    ["pbcopy", []],
  ];
  for (const [cmd, args] of candidates) {
    try {
      const res = spawnSync(cmd, args, {
        input: text,
        encoding: "utf8",
        stdio: ["pipe", "ignore", "ignore"],
        timeout: 1500,
      });
      if (!res.error && res.status === 0) {
        return true;
      }
    } catch {
      // try next clipboard utility
    }
  }
  return false;
}

export interface HostTuiOptions {
  session: SharedStreamSession;
  shareUrl: string;
  hostUiUrl: string;
  onStop: () => Promise<void> | void;
  copyToClipboard?: (text: string) => boolean;
}

/**
 * Minimal terminal-first HUD for the host so sharing works cleanly without
 * needing to keep a browser tab open. Press `p` anytime to show/open the Web preview.
 */
export class HostTerminalTui {
  private readonly session: SharedStreamSession;
  private readonly shareUrl: string;
  private readonly hostUiUrl: string;
  private readonly onStop: () => Promise<void> | void;
  private readonly copyToClipboard: (text: string) => boolean;
  private presetIdx = 2; // 4h default
  private statusNotice = "";
  private enteringCustomTtl = false;
  private customTtlBuffer = "";
  private stopping = false;
  private timer?: ReturnType<typeof setInterval>;

  constructor(options: HostTuiOptions) {
    this.session = options.session;
    this.shareUrl = options.shareUrl;
    this.hostUiUrl = options.hostUiUrl;
    this.onStop = options.onStop;
    this.copyToClipboard = options.copyToClipboard ?? tryCopyToClipboard;
  }

  private formatErrorNotice(err: unknown, fallback: string): string {
    const raw = err instanceof Error ? err.message : typeof err === "string" ? err : "";
    const sanitized = sanitizeTerminalText(raw).trim();
    return sanitized || fallback;
  }

  private async triggerStop(): Promise<void> {
    if (this.stopping) {
      return;
    }
    const selfCoordinated = Boolean(
      (this.onStop as unknown as Record<symbol, unknown>)[
        Symbol.for("peekfeed.selfCoordinatedShutdownTrigger")
      ],
    );
    this.stopping = true;
    try {
      await this.onStop();
      if (selfCoordinated) {
        this.stopping = false;
      }
    } catch (err) {
      this.stopping = false;
      this.statusNotice = this.formatErrorNotice(err, "停止に失敗しました");
      this.render();
    }
  }

  start(): () => void {
    if (!process.stdin.isTTY || !process.stdout.isTTY) {
      return () => {};
    }

    this.stopping = false;
    const copied = this.copyToClipboard(this.shareUrl);
    this.statusNotice = copied ? "共有URLをコピーしました" : `URL: ${this.shareUrl}`;

    let rawModeEnabled = false;
    let resumed = false;
    let listenerAttached = false;

    const onKey = (chunk: string) => {
      void this.handleKey(chunk).catch((err) => {
        this.statusNotice = this.formatErrorNotice(err, "操作に失敗しました");
        try {
          this.render();
        } catch {
          // ignore render errors during teardown
        }
      });
    };

    const cleanup = (swallowErrors: boolean) => {
      if (this.timer) {
        clearInterval(this.timer);
        this.timer = undefined;
      }
      let firstError: unknown;
      const runStep = (fn: () => void) => {
        try {
          fn();
        } catch (err) {
          if (!swallowErrors && firstError === undefined) {
            firstError = err;
          }
        }
      };
      if (listenerAttached) {
        listenerAttached = false;
        runStep(() => {
          process.stdin.off("data", onKey);
        });
      }
      if (rawModeEnabled) {
        rawModeEnabled = false;
        if (process.stdin.isTTY && typeof process.stdin.setRawMode === "function") {
          runStep(() => {
            process.stdin.setRawMode(false);
          });
        }
      }
      if (resumed) {
        resumed = false;
        if (typeof process.stdin.pause === "function") {
          runStep(() => {
            process.stdin.pause();
          });
        }
      }
      if (firstError !== undefined) {
        throw firstError;
      }
    };

    try {
      process.stdin.setRawMode(true);
      rawModeEnabled = true;
      process.stdin.resume();
      resumed = true;
      process.stdin.setEncoding("utf8");
      process.stdin.on("data", onKey);
      listenerAttached = true;

      this.render();
      this.timer = setInterval(() => this.render(), 1000);
    } catch (err) {
      cleanup(true);
      throw err;
    }

    return () => cleanup(false);
  }

  private async handleKey(chunk: string): Promise<void> {
    // Ctrl-C always stops immediately
    if (chunk === "\x03") {
      await this.triggerStop();
      return;
    }

    if (this.enteringCustomTtl) {
      if (chunk === "\r" || chunk === "\n") {
        const input = this.customTtlBuffer.trim();
        this.enteringCustomTtl = false;
        this.customTtlBuffer = "";
        if (input) {
          try {
            const ms = parseFlexibleDurationMs(input);
            this.session.setTtlFromNow(ms);
            this.statusNotice = `自動終了を ${input} 後に設定しました`;
          } catch (err) {
            this.statusNotice = this.formatErrorNotice(err, "時間の形式が不正です");
          }
        }
        this.render();
        return;
      }
      if (chunk === "\x1b") {
        this.enteringCustomTtl = false;
        this.customTtlBuffer = "";
        this.statusNotice = "カスタム時間入力をキャンセル";
        this.render();
        return;
      }
      if (chunk === "\x7f" || chunk === "\b") {
        this.customTtlBuffer = this.customTtlBuffer.slice(0, -1);
        this.render();
        return;
      }
      if (/^[0-9a-zA-Z.]$/.test(chunk)) {
        this.customTtlBuffer += chunk;
        this.render();
      }
      return;
    }

    const key = chunk.toLowerCase();
    if (key === "q") {
      await this.triggerStop();
      return;
    }
    if (key === "l" || key === "m") {
      try {
        const curr = this.session.getStream().disclosure.level;
        const next = DISCLOSURE_MODES[curr].next;
        this.session.setDisclosure({ level: next });
        this.statusNotice = DISCLOSURE_MODES[next].label;
      } catch (err) {
        this.statusNotice = this.formatErrorNotice(err, "公開モードの変更に失敗しました");
      }
      this.render();
      return;
    }
    if (key === "a") {
      try {
        const next = this.session.getAdmissionMode() === "auto" ? "manual" : "auto";
        this.session.setAdmissionMode(next);
        this.statusNotice = next === "auto" ? "承認モード: 自動承認" : "承認モード: 手動ノック";
      } catch (err) {
        this.statusNotice = this.formatErrorNotice(err, "承認モードの変更に失敗しました");
      }
      this.render();
      return;
    }
    if (chunk === "t") {
      const nextPresetIdx = (this.presetIdx + 1) % TTL_PRESETS.length;
      const preset = TTL_PRESETS[nextPresetIdx]!;
      try {
        this.session.setTtlFromNow(parseFlexibleDurationMs(preset));
        this.presetIdx = nextPresetIdx;
        this.statusNotice = `自動終了を ${preset} 後に変更`;
      } catch (err) {
        this.statusNotice = this.formatErrorNotice(err, "自動終了時間の変更に失敗しました");
      }
      this.render();
      return;
    }
    if (chunk === "T") {
      this.enteringCustomTtl = true;
      this.customTtlBuffer = "";
      this.render();
      return;
    }
    if (key === "y") {
      try {
        const approved = this.session.approveNextPending();
        this.statusNotice = approved ? "ノックを1件承認しました" : "待機中のノックはありません";
      } catch (err) {
        this.statusNotice = this.formatErrorNotice(err, "ノックの承認に失敗しました");
      }
      this.render();
      return;
    }
    if (key === "n") {
      try {
        const denied = this.session.denyNextPending();
        this.statusNotice = denied ? "ノックを1件断りました" : "待機中のノックはありません";
      } catch (err) {
        this.statusNotice = this.formatErrorNotice(err, "ノックの拒否に失敗しました");
      }
      this.render();
      return;
    }
    if (key === "d") {
      const st = this.session.getHostPreviewStatus();
      const message = formatDiscordShareMessage({
        shareUrl: sanitizeTerminalText(this.shareUrl),
        goal: st.currentGoal ? sanitizeTerminalText(st.currentGoal) : undefined,
        admissionMode: st.admissionMode,
        state: st.state,
      });
      const ok = this.copyToClipboard(message);
      this.statusNotice = ok
        ? st.state !== "active"
          ? "共有は終了しています"
          : st.admissionMode === "auto"
            ? "Discord用メッセージ（URL + Agentプロンプト）をコピーしました"
            : "Discord用メッセージ（手動ノック・MCP案内）をコピーしました"
        : `Discord用:\n${message}`;
      this.render();
      return;
    }
    if (key === "c") {
      const ok = this.copyToClipboard(this.shareUrl);
      this.statusNotice = ok ? "共有URLをコピーしました" : `URL: ${this.shareUrl}`;
      this.render();
      return;
    }
    if (key === "p") {
      this.statusNotice = `Webプレビュー: ${this.hostUiUrl}`;
      this.render();
    }
  }

  render(): void {
    const st = this.session.getHostPreviewStatus();
    const events = this.session.getHostPreviewEvents({ limit: 5 }).reverse();
    const liveBadge =
      st.state === "active"
        ? `${ANSI.green}● LIVE${ANSI.reset}`
        : `${ANSI.red}● ${sanitizeTerminalText(st.state.toUpperCase())}${ANSI.reset}`;
    const modeLabel = DISCLOSURE_MODES[st.disclosure.level].label;
    const admLabel = st.admissionMode === "auto" ? "自動承認" : "手動ノック";
    const safePublisherKind = sanitizeTerminalText(st.publisher.kind);
    const safeShareUrl = sanitizeTerminalText(this.shareUrl);
    const safeHostUiUrl = sanitizeTerminalText(this.hostUiUrl);
    const safeTitle = st.title ? sanitizeTerminalText(st.title).trim() : "";

    const lines: string[] = [
      ANSI.clear,
      `${liveBadge}  ${ANSI.bold}peekfeed${ANSI.reset} ${ANSI.dim}(${safePublisherKind})${ANSI.reset}   ${ANSI.bold}${st.viewerCount} watching${ANSI.reset} ${ANSI.dim}|${ANSI.reset} ${modeLabel} ${ANSI.dim}|${ANSI.reset} ${admLabel} ${ANSI.dim}| 残り ${fmtRemaining(st.remainingMs)}${ANSI.reset}`,
      `${ANSI.dim}────────────────────────────────────────────────────────────────────────${ANSI.reset}`,
      `${ANSI.dim}共有URL (Discord等に貼るだけ):${ANSI.reset} ${ANSI.cyan}${safeShareUrl}${ANSI.reset}`,
      `${ANSI.dim}Host Web プレビュー          :${ANSI.reset} ${safeHostUiUrl}`,
    ];

    if (safeTitle) {
      lines.push(`${ANSI.dim}セッションタイトル           :${ANSI.reset} ${safeTitle.slice(0, 72)}`);
    }

    if (st.pendingKnockCount > 0) {
      lines.push(
        ``,
        `${ANSI.yellow}! ノックが ${st.pendingKnockCount}件 届いています  [y] 通す  [n] 断る${ANSI.reset}`,
      );
      const pendingKnocks =
        typeof this.session.listPendingKnocks === "function"
          ? this.session.listPendingKnocks()
          : [];
      for (const knock of pendingKnocks.slice(0, 3)) {
        const guestName = sanitizeTerminalText(knock.guestName).trim() || "Guest";
        const agentName = knock.agentName ? sanitizeTerminalText(knock.agentName).trim() : "";
        const note = knock.note ? sanitizeTerminalText(knock.note).trim() : "";
        const agentPart = agentName ? ` (${agentName.slice(0, 32)})` : "";
        const notePart = note ? ` — ${note.slice(0, 60)}` : "";
        lines.push(`  ${ANSI.dim}↳${ANSI.reset} ${guestName.slice(0, 40)}${agentPart}${notePart}`);
      }
    }

    const safeGoal = st.currentGoal ? sanitizeTerminalText(st.currentGoal).trim() : "";
    lines.push(
      ``,
      `${ANSI.dim}── ゲストに今見えている内容 ────────────────────────────────────────────${ANSI.reset}`,
      `${ANSI.bold}${safeGoal || "（ゴール待機中...）"}${ANSI.reset}`,
    );

    if (events.length === 0) {
      lines.push(`${ANSI.dim}  (イベント待機中...)${ANSI.reset}`);
    } else {
      for (const ev of events) {
        const t = sanitizeTerminalText(new Date(ev.ts).toTimeString().slice(0, 5));
        const p = ev.payload as Record<string, unknown>;
        let summary: string;
        if (ev.kind === "chat") {
          const role = sanitizeTerminalText(String(p.role ?? ""));
          const text = sanitizeTerminalText(String(p.text ?? "")).slice(0, 72);
          summary = `[${role}] ${text}`;
        } else if (ev.kind === "file_change") {
          const changeType = sanitizeTerminalText(String(p.changeType ?? ""));
          const filePath = sanitizeTerminalText(String(p.filePath ?? ""));
          const diffSummary =
            typeof p.diffSummary === "string"
              ? sanitizeTerminalText(p.diffSummary).trim().slice(0, 48)
              : "";
          summary = diffSummary
            ? `${changeType} ${filePath} (${diffSummary})`
            : `${changeType} ${filePath}`;
        } else if (ev.kind === "subagent_summary") {
          const status = sanitizeTerminalText(String(p.status ?? ""));
          const title = sanitizeTerminalText(String(p.title ?? "")).slice(0, 64);
          const subSummary =
            typeof p.summary === "string"
              ? sanitizeTerminalText(p.summary).trim().slice(0, 48)
              : "";
          summary = subSummary
            ? `subagent [${status}] ${title} — ${subSummary}`
            : `subagent [${status}] ${title}`;
        } else if (ev.kind === "activity") {
          const toolName = sanitizeTerminalText(String(p.toolName ?? ""));
          const actSummary = sanitizeTerminalText(String(p.summary ?? "")).slice(0, 68);
          const filePath =
            typeof p.filePath === "string" ? sanitizeTerminalText(p.filePath).trim() : "";
          const diffSummary =
            typeof p.diffSummary === "string"
              ? sanitizeTerminalText(p.diffSummary).trim().slice(0, 48)
              : "";
          const extras: string[] = [];
          if (filePath && !actSummary.includes(filePath)) {
            extras.push(filePath);
          }
          if (diffSummary) {
            extras.push(diffSummary);
          }
          summary =
            extras.length > 0
              ? `${toolName}: ${actSummary} (${extras.join(" — ")})`
              : `${toolName}: ${actSummary}`;
        } else {
          summary = sanitizeTerminalText(String(p.goal ?? ""));
        }
        lines.push(`  ${ANSI.dim}${t}${ANSI.reset}  ${summary}`);
      }
    }

    lines.push(
      ``,
      `${ANSI.dim}────────────────────────────────────────────────────────────────────────${ANSI.reset}`,
    );

    if (this.enteringCustomTtl) {
      lines.push(
        `${ANSI.cyan}カスタム時間を入力 (例: 45m, 90m, 2h) > ${sanitizeTerminalText(this.customTtlBuffer)}_${ANSI.reset}  ${ANSI.dim}[Enter確定 / Esc取消]${ANSI.reset}`,
      );
    } else {
      lines.push(
        `${ANSI.dim}[l] All/Chat/Logs  [a] 自動/手動  [t] 30m/1h/4h  [T] 時間入力  [d] Discord用コピー  [c] URLコピー  [p] Web  [q] 停止${ANSI.reset}`,
      );
    }

    if (this.statusNotice) {
      lines.push(`${ANSI.green}${sanitizeTerminalText(this.statusNotice)}${ANSI.reset}`);
    }

    process.stdout.write(`${lines.join("\n")}\n`);
  }
}
