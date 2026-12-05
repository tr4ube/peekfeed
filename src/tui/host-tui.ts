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
  private presetIdx = 2; // 4h default
  private statusNotice = "";
  private enteringCustomTtl = false;
  private customTtlBuffer = "";
  private timer?: ReturnType<typeof setInterval>;

  constructor(options: HostTuiOptions) {
    this.session = options.session;
    this.shareUrl = options.shareUrl;
    this.hostUiUrl = options.hostUiUrl;
    this.onStop = options.onStop;
  }

  start(): () => void {
    if (!process.stdin.isTTY || !process.stdout.isTTY) {
      return () => {};
    }

    tryCopyToClipboard(this.shareUrl);
    this.statusNotice = "共有URLをコピーしました";

    process.stdin.setRawMode(true);
    process.stdin.resume();
    process.stdin.setEncoding("utf8");

    const onKey = (chunk: string) => {
      void this.handleKey(chunk);
    };
    process.stdin.on("data", onKey);

    this.render();
    this.timer = setInterval(() => this.render(), 1000);

    return () => {
      if (this.timer) {
        clearInterval(this.timer);
        this.timer = undefined;
      }
      process.stdin.off("data", onKey);
      if (process.stdin.isTTY) {
        process.stdin.setRawMode(false);
      }
    };
  }

  private async handleKey(chunk: string): Promise<void> {
    // Ctrl-C always stops immediately
    if (chunk === "\x03") {
      await this.onStop();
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
            this.statusNotice = err instanceof Error ? err.message : "時間の形式が不正です";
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
      await this.onStop();
      return;
    }
    if (key === "l" || key === "m") {
      const curr = this.session.getStream().disclosure.level;
      const next = DISCLOSURE_MODES[curr].next;
      this.session.setDisclosure({ level: next });
      this.statusNotice = DISCLOSURE_MODES[next].label;
      this.render();
      return;
    }
    if (key === "a") {
      const next = this.session.getAdmissionMode() === "auto" ? "manual" : "auto";
      this.session.setAdmissionMode(next);
      this.statusNotice = next === "auto" ? "承認モード: 自動承認" : "承認モード: 手動ノック";
      this.render();
      return;
    }
    if (chunk === "t") {
      this.presetIdx = (this.presetIdx + 1) % TTL_PRESETS.length;
      const preset = TTL_PRESETS[this.presetIdx]!;
      this.session.setTtlFromNow(parseFlexibleDurationMs(preset));
      this.statusNotice = `自動終了を ${preset} 後に変更`;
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
      const approved = this.session.approveNextPending();
      this.statusNotice = approved ? "ノックを1件承認しました" : "待機中のノックはありません";
      this.render();
      return;
    }
    if (key === "n") {
      const denied = this.session.denyNextPending();
      this.statusNotice = denied ? "ノックを1件断りました" : "待機中のノックはありません";
      this.render();
      return;
    }
    if (key === "d") {
      const st = this.session.getHostPreviewStatus();
      const message = formatDiscordShareMessage({
        shareUrl: this.shareUrl,
        goal: st.currentGoal,
        admissionMode: st.admissionMode,
        state: st.state,
      });
      const ok = tryCopyToClipboard(message);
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
      const ok = tryCopyToClipboard(this.shareUrl);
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
        : `${ANSI.red}● ${st.state.toUpperCase()}${ANSI.reset}`;
    const modeLabel = DISCLOSURE_MODES[st.disclosure.level].label;
    const admLabel = st.admissionMode === "auto" ? "自動承認" : "手動ノック";

    const lines: string[] = [
      ANSI.clear,
      `${liveBadge}  ${ANSI.bold}peekfeed${ANSI.reset} ${ANSI.dim}(${st.publisher.kind})${ANSI.reset}   ${ANSI.bold}${st.viewerCount} watching${ANSI.reset} ${ANSI.dim}|${ANSI.reset} ${modeLabel} ${ANSI.dim}|${ANSI.reset} ${admLabel} ${ANSI.dim}| 残り ${fmtRemaining(st.remainingMs)}${ANSI.reset}`,
      `${ANSI.dim}────────────────────────────────────────────────────────────────────────${ANSI.reset}`,
      `${ANSI.dim}共有URL (Discord等に貼るだけ):${ANSI.reset} ${ANSI.cyan}${this.shareUrl}${ANSI.reset}`,
      `${ANSI.dim}Host Web プレビュー          :${ANSI.reset} ${this.hostUiUrl}`,
    ];

    if (st.pendingKnockCount > 0) {
      lines.push(
        ``,
        `${ANSI.yellow}! ノックが ${st.pendingKnockCount}件 届いています  [y] 通す  [n] 断る${ANSI.reset}`,
      );
    }

    lines.push(
      ``,
      `${ANSI.dim}── ゲストに今見えている内容 ────────────────────────────────────────────${ANSI.reset}`,
      `${ANSI.bold}${st.currentGoal ?? "（ゴール待機中...）"}${ANSI.reset}`,
    );

    if (events.length === 0) {
      lines.push(`${ANSI.dim}  (イベント待機中...)${ANSI.reset}`);
    } else {
      for (const ev of events) {
        const t = new Date(ev.ts).toTimeString().slice(0, 5);
        const p = ev.payload as Record<string, unknown>;
        const summary =
          ev.kind === "chat"
            ? `[${p.role}] ${String(p.text ?? "").slice(0, 72)}`
            : ev.kind === "file_change"
              ? `${p.changeType} ${p.filePath}`
              : ev.kind === "subagent_summary"
                ? `subagent [${p.status}] ${p.title}`
                : ev.kind === "activity"
                  ? `${p.toolName}: ${String(p.summary ?? "").slice(0, 68)}`
                  : String(p.goal ?? "");
        lines.push(`  ${ANSI.dim}${t}${ANSI.reset}  ${summary}`);
      }
    }

    lines.push(
      ``,
      `${ANSI.dim}────────────────────────────────────────────────────────────────────────${ANSI.reset}`,
    );

    if (this.enteringCustomTtl) {
      lines.push(
        `${ANSI.cyan}カスタム時間を入力 (例: 45m, 90m, 2h) > ${this.customTtlBuffer}_${ANSI.reset}  ${ANSI.dim}[Enter確定 / Esc取消]${ANSI.reset}`,
      );
    } else {
      lines.push(
        `${ANSI.dim}[l] All/Chat/Logs  [a] 自動/手動  [t] 30m/1h/4h  [T] 時間入力  [d] Discord用コピー  [c] URLコピー  [p] Web  [q] 停止${ANSI.reset}`,
      );
    }

    if (this.statusNotice) {
      lines.push(`${ANSI.green}${this.statusNotice}${ANSI.reset}`);
    }

    process.stdout.write(`${lines.join("\n")}\n`);
  }
}
