import { BROWSER_MARKDOWN_SCRIPT, MARKDOWN_CSS } from "./markdown.ts";

function escapeAttr(value: string): string {
  return value
    .replaceAll("&", "&amp;")
    .replaceAll('"', "&quot;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;");
}

const POLISHED_BASE_CSS = `
:root {
  color-scheme: dark;
  --bg: #0d0e11;
  --surface: #15171c;
  --surface-2: #1b1e26;
  --surface-3: #222631;
  --user-card: #1c1f28;
  --sub-card: #13151a;
  --glass: rgba(13, 14, 17, 0.88);
  --line: rgba(255, 255, 255, 0.075);
  --line-strong: rgba(255, 255, 255, 0.13);
  --specular: inset 0 1px 0 rgba(255, 255, 255, 0.035);
  --text: #eceef2;
  --text-2: #8e95a5;
  --text-3: #5f6675;
  --live: #34d399;
  --live-bg: rgba(52, 211, 153, 0.1);
  --link: #7aa2f7;
  --amber: #e5b567;
  --amber-bg: rgba(229, 181, 103, 0.1);
  --danger: #f87171;
  --danger-bg: rgba(248, 113, 113, 0.1);
  --sky: #7aa2f7;
  --sky-bg: rgba(122, 162, 247, 0.12);
  --indigo: #7aa2f7;
  --indigo-bg: rgba(122, 162, 247, 0.1);
  --font: -apple-system, BlinkMacSystemFont, "SF Pro Text", "Inter", "Hiragino Sans", sans-serif;
  --mono: "SF Mono", "JetBrains Mono", ui-monospace, Menlo, monospace;
}
* {
  box-sizing: border-box;
  scrollbar-width: thin;
  scrollbar-color: rgba(255, 255, 255, 0.14) transparent;
}
*::-webkit-scrollbar { width: 6px; height: 6px; }
*::-webkit-scrollbar-track { background: transparent; }
*::-webkit-scrollbar-thumb {
  background: rgba(255, 255, 255, 0.14);
  border-radius: 999px;
}
*::-webkit-scrollbar-thumb:hover { background: rgba(255, 255, 255, 0.24); }
html, body { margin: 0; padding: 0; }
body {
  min-height: 100vh;
  background: var(--bg);
  color: var(--text);
  font-family: var(--font);
  font-size: 14.5px;
  line-height: 1.72;
  -webkit-font-smoothing: antialiased;
  text-rendering: optimizeLegibility;
}
.topbar {
  position: sticky;
  top: 0;
  z-index: 25;
  background: rgba(13, 14, 17, 0.86);
  backdrop-filter: blur(18px) saturate(130%);
  border-bottom: 1px solid var(--line);
}
.topbar-in {
  max-width: 780px;
  margin: 0 auto;
  min-height: 48px;
  padding: 6px 20px;
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 10px;
  flex-wrap: wrap;
  font-size: 12.5px;
  color: var(--text-2);
}
.brand-row {
  display: flex;
  align-items: center;
  gap: 8px;
  min-width: 0;
  flex-wrap: wrap;
}
.status-pill {
  display: inline-flex;
  align-items: center;
  gap: 6px;
  padding: 2px 7px 2px 6px;
  border-radius: 999px;
  font-family: var(--mono);
  font-size: 10px;
  font-weight: 600;
  letter-spacing: 0.05em;
  border: 1px solid var(--line);
  background: var(--surface);
  color: var(--text-2);
  flex-shrink: 0;
}
.status-pill.stopped {
  border-color: rgba(248, 113, 113, 0.24);
  background: var(--danger-bg);
  color: var(--danger);
}
.dot {
  width: 6px;
  height: 6px;
  border-radius: 50%;
  flex-shrink: 0;
  background: var(--live);
  box-shadow: 0 0 8px rgba(52, 211, 153, 0.55);
}
.dot.pulse {
  animation: pulse-dot 2.2s ease-in-out infinite;
}
.dot.stopped {
  background: var(--danger);
  box-shadow: 0 0 6px rgba(248, 113, 113, 0.4);
  animation: none;
}
@keyframes pulse-dot {
  0%, 100% { opacity: 1; transform: scale(1); }
  50% { opacity: 0.45; transform: scale(0.84); }
}
.brand {
  color: var(--text);
  font-weight: 600;
  letter-spacing: -0.02em;
}
.meta-mono {
  font-family: var(--mono);
  font-size: 11px;
  color: var(--text-3);
}
.shield-badge {
  display: inline-flex;
  align-items: center;
  gap: 4px;
  padding: 2px 7px;
  border-radius: 6px;
  border: 1px solid var(--line);
  background: var(--surface);
  color: var(--text-2);
  font-size: 11px;
  font-weight: 500;
  white-space: nowrap;
}
.freshness-pill {
  display: inline-flex;
  align-items: center;
  gap: 5px;
  padding: 2px 8px 2px 6px;
  border-radius: 999px;
  font-family: var(--mono);
  font-size: 10.5px;
  font-weight: 500;
  border: 1px solid var(--line);
  background: var(--surface);
  color: var(--text-2);
  white-space: nowrap;
  flex-shrink: 0;
}
.freshness-pill.live {
  border-color: rgba(52, 211, 153, 0.28);
  background: var(--live-bg);
  color: var(--live);
}
.freshness-pill.amber {
  border-color: rgba(229, 181, 103, 0.28);
  background: var(--amber-bg);
  color: var(--amber);
}
.freshness-pill.neutral {
  border-color: var(--line-strong);
  background: var(--surface-2);
  color: var(--text-2);
}
.freshness-dot {
  width: 5px;
  height: 5px;
  border-radius: 50%;
  flex-shrink: 0;
  background: var(--text-3);
}
.freshness-pill.live .freshness-dot {
  background: var(--live);
  box-shadow: 0 0 6px rgba(52, 211, 153, 0.55);
}
.freshness-pill.amber .freshness-dot {
  background: var(--amber);
}
.col {
  max-width: 780px;
  margin: 0 auto;
  padding: 24px 22px 136px;
}
.eyebrow {
  font-family: var(--mono);
  font-size: 10.5px;
  letter-spacing: 0.04em;
  color: var(--text-3);
  margin-bottom: 8px;
  display: flex;
  justify-content: space-between;
  align-items: center;
  flex-wrap: wrap;
  gap: 8px;
}
.goal {
  margin: 0 0 12px;
  font-size: 19px;
  font-weight: 600;
  letter-spacing: -0.02em;
  line-height: 1.38;
  color: var(--text);
}
.files {
  display: flex;
  align-items: center;
  flex-wrap: wrap;
  gap: 6px;
  overflow-x: auto;
  scrollbar-width: none;
  padding: 2px 0;
}
.files::-webkit-scrollbar { display: none; }
.file-chip {
  display: inline-flex;
  align-items: center;
  gap: 5px;
  padding: 2px 8px;
  border-radius: 6px;
  border: 1px solid var(--line);
  background: var(--surface);
  color: var(--text-2);
  font-family: var(--mono);
  font-size: 11px;
  white-space: nowrap;
  flex-shrink: 0;
  transition: all 0.14s ease;
}
button.file-chip {
  cursor: pointer;
}
button.file-chip:hover {
  color: var(--text);
  border-color: var(--line-strong);
  background: var(--surface-2);
}
button.file-chip.active {
  background: var(--sky-bg);
  border-color: rgba(122, 162, 247, 0.42);
  color: #bcd3fb;
}
.feed {
  display: flex;
  flex-direction: column;
  gap: 18px;
}
.feed-empty {
  padding: 28px 20px;
  border-radius: 10px;
  border: 1px dashed var(--line-strong);
  background: var(--surface);
  text-align: center;
  color: var(--text-2);
  font-size: 13px;
}
.feed-empty button {
  margin-top: 10px;
  border: 1px solid var(--line-strong);
  background: var(--surface-2);
  color: var(--text);
  border-radius: 8px;
  padding: 5px 12px;
  font-family: var(--font);
  font-size: 12px;
  cursor: pointer;
}
.chat-card {
  display: flex;
  flex-direction: column;
  gap: 5px;
}
.chat-card.is-user {
  align-items: flex-end;
}
.chat-card.is-assistant {
  align-items: stretch;
}
.turn-who {
  font-size: 11.5px;
  color: var(--text-3);
  display: flex;
  align-items: center;
  gap: 6px;
}
.turn-who-user {
  font-family: var(--mono);
  font-size: 10.5px;
  padding-right: 4px;
}
.turn-who-assistant {
  margin-bottom: 1px;
}
.assistant-name {
  font-weight: 500;
  color: var(--text-2);
}
.meta-sep {
  opacity: 0.45;
}
.user-quote {
  margin-left: auto;
  max-width: 82%;
  background: var(--user-card);
  border: 1px solid rgba(255, 255, 255, 0.08);
  border-radius: 16px 16px 4px 16px;
  padding: 11px 16px;
  color: var(--text);
}
.user-quote .md-body {
  font-size: 14px;
  line-height: 1.62;
}
.assistant-msg {
  padding: 0;
  color: var(--text);
}
.step-row {
  display: flex;
  align-items: flex-start;
  justify-content: space-between;
  gap: 12px;
  padding: 7px 11px;
  border-radius: 8px;
  background: var(--surface);
  border: 1px solid var(--line);
  font-size: 12px;
  color: var(--text-2);
}
.step-main {
  display: flex;
  align-items: baseline;
  gap: 8px;
  min-width: 0;
  flex: 1;
  word-break: break-word;
}
.step-dot {
  width: 6px;
  height: 6px;
  border-radius: 50%;
  background: var(--text-3);
  flex-shrink: 0;
  transform: translateY(-1px);
}
.step-dot.done { background: var(--live); }
.step-row code {
  font-family: var(--mono);
  font-size: 11.5px;
  color: var(--text);
}
.step-tag {
  font-family: var(--mono);
  font-size: 10.5px;
  color: var(--text-3);
  flex-shrink: 0;
  white-space: nowrap;
}
.event-card {
  border-radius: 8px;
  background: transparent;
  border: 0;
  border-bottom: 1px solid var(--line);
  padding: 6px 8px;
  display: flex;
  flex-direction: column;
  gap: 5px;
  transition: background 0.12s ease;
}
.event-card:hover {
  background: rgba(255, 255, 255, 0.024);
}
.event-card:last-child {
  border-bottom-color: transparent;
}
.event-head {
  display: flex;
  align-items: baseline;
  justify-content: space-between;
  gap: 10px;
}
.event-head-left {
  display: flex;
  align-items: baseline;
  gap: 7px;
  min-width: 0;
  flex: 1;
  flex-wrap: wrap;
}
.step-icon {
  font-family: var(--mono);
  font-size: 11px;
  color: var(--text-3);
  flex-shrink: 0;
  min-width: 15px;
  text-align: center;
}
.tool-label {
  font-size: 12.5px;
  font-weight: 500;
  color: var(--text-2);
  flex-shrink: 0;
}
.event-summary {
  font-size: 12.5px;
  color: var(--text-3);
  word-break: break-word;
}
.event-summary.is-cmd {
  font-family: var(--mono);
  font-size: 11.5px;
  color: var(--text-2);
}
.cmd-snippet {
  font-family: var(--mono);
  font-size: 11.5px;
  color: var(--text-2);
  background: var(--surface);
  border: 1px solid var(--line);
  border-radius: 7px;
  padding: 6px 10px;
  overflow-x: auto;
  white-space: pre-wrap;
  word-break: break-all;
  margin-left: 22px;
}
.chg-badge {
  display: inline-flex;
  align-items: center;
  padding: 0 5px;
  border-radius: 4px;
  font-family: var(--mono);
  font-size: 9.5px;
  font-weight: 600;
  letter-spacing: 0.04em;
  text-transform: uppercase;
  flex-shrink: 0;
}
.chg-create {
  background: rgba(52, 211, 153, 0.1);
  color: #6ee7b7;
}
.chg-modify {
  background: rgba(255, 255, 255, 0.06);
  color: var(--text-2);
}
.chg-delete {
  background: rgba(248, 113, 113, 0.1);
  color: #fda4af;
}
.chg-rename {
  background: rgba(122, 162, 247, 0.1);
  color: #9ab8fb;
}
.file-path {
  font-family: var(--mono);
  font-size: 12px;
  min-width: 0;
  word-break: break-all;
}
.file-dir {
  color: var(--text-3);
}
.file-base {
  color: var(--text);
  font-weight: 500;
}
.diff-details {
  margin-top: 2px;
  margin-left: 22px;
}
.diff-summary-toggle {
  cursor: pointer;
  list-style: none;
  display: inline-flex;
  align-items: center;
  gap: 5px;
  font-family: var(--mono);
  font-size: 11px;
  color: var(--text-3);
  user-select: none;
}
.diff-summary-toggle::-webkit-details-marker { display: none; }
.diff-summary-toggle::before {
  content: "▸";
  font-size: 10px;
  color: var(--text-3);
  transition: transform 0.14s ease;
}
.diff-details[open] > .diff-summary-toggle::before {
  transform: rotate(90deg);
}
.diff-summary-toggle:hover { color: var(--text-2); }
.burst-card {
  position: relative;
  border-left: 1px solid rgba(255, 255, 255, 0.09);
  margin-left: 6px;
  padding-left: 10px;
}
.burst-head {
  width: 100%;
  border: 0;
  border-radius: 7px;
  background: transparent;
  color: var(--text-2);
  padding: 5px 8px;
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 10px;
  cursor: pointer;
  text-align: left;
  font-family: var(--font);
  font-size: 12.5px;
  transition: background 0.13s ease, color 0.13s ease;
}
.burst-head:hover {
  background: rgba(255, 255, 255, 0.035);
  color: var(--text);
}
.burst-head-left {
  display: flex;
  align-items: baseline;
  gap: 7px;
  min-width: 0;
  flex: 1;
}
.burst-chev {
  font-family: var(--mono);
  font-size: 10px;
  color: var(--text-3);
  transition: transform 0.14s ease;
  display: inline-block;
  flex-shrink: 0;
}
.burst-head[aria-expanded="true"] .burst-chev {
  transform: rotate(90deg);
}
.burst-title {
  color: var(--text-2);
  font-weight: 500;
  white-space: nowrap;
}
.burst-head:hover .burst-title {
  color: var(--text);
}
.burst-detail {
  color: var(--text-3);
  font-size: 12px;
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
  min-width: 0;
}
.burst-body {
  margin-top: 4px;
  padding: 2px 0 4px 4px;
  display: flex;
  flex-direction: column;
  gap: 1px;
}
.subagent-card {
  border-radius: 10px;
  background: var(--sub-card);
  border: 1px solid var(--line);
  padding: 12px 14px;
  display: flex;
  flex-direction: column;
  gap: 8px;
}
.sub-head {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 10px;
  flex-wrap: wrap;
}
.sub-head-left {
  display: flex;
  align-items: center;
  gap: 8px;
  min-width: 0;
  flex-wrap: wrap;
}
.sub-pill {
  display: inline-flex;
  align-items: center;
  gap: 5px;
  padding: 1px 7px;
  border-radius: 999px;
  font-family: var(--mono);
  font-size: 10px;
  font-weight: 500;
  text-transform: lowercase;
  border: 1px solid var(--line);
  background: var(--surface);
  color: var(--text-2);
}
.sub-dot {
  width: 6px;
  height: 6px;
  border-radius: 50%;
  background: var(--text-3);
}
.sub-pill.running .sub-dot {
  background: var(--amber);
  animation: pulse-dot 1.4s ease-in-out infinite;
}
.sub-pill.done .sub-dot {
  background: var(--live);
}
.sub-pill.failed .sub-dot {
  background: var(--danger);
}
.sub-title {
  font-size: 13.5px;
  font-weight: 600;
  color: var(--text);
  letter-spacing: -0.01em;
}
.sub-files {
  display: flex;
  flex-wrap: wrap;
  gap: 5px;
}
.subagent-card .diff-details {
  margin-left: 0;
}
.sub-raw-pre {
  margin: 8px 0 0;
  padding: 10px 12px;
  border-radius: 8px;
  background: var(--bg);
  border: 1px solid var(--line);
  font-family: var(--mono);
  font-size: 11.5px;
  line-height: 1.5;
  color: var(--text-2);
  overflow-x: auto;
  white-space: pre-wrap;
  word-break: break-word;
}
.redact {
  display: inline-block;
  font-family: var(--mono);
  font-size: 10.5px;
  padding: 0 6px;
  border-radius: 4px;
  background: rgba(255, 255, 255, 0.05);
  border: 1px solid rgba(255, 255, 255, 0.1);
  color: var(--text-2);
  letter-spacing: 0.03em;
}
.live-wait {
  display: inline-flex;
  align-items: center;
  gap: 7px;
  margin-top: 24px;
  font-family: var(--mono);
  font-size: 11.5px;
  color: var(--text-3);
}
.live-wait-dot {
  width: 5px;
  height: 5px;
  border-radius: 50%;
  background: var(--live);
  opacity: 0.75;
}
.cursor {
  display: inline-block;
  width: 5px;
  height: 12px;
  background: var(--text-3);
  animation: blink 1.15s steps(2, start) infinite;
}
@keyframes blink { to { opacity: 0; } }
.hidden { display: none !important; }
@media (max-width: 640px) {
  .topbar-in { padding: 8px 14px; }
  .col { padding: 18px 14px 128px; }
  .goal { font-size: 17px; }
  .user-quote { max-width: 92%; }
}
`;

const T3_MARKDOWN_OVERRIDES_CSS = `
.md-body {
  color: var(--text);
  font-size: 14.5px;
  line-height: 1.72;
}
.md-body a {
  color: var(--link);
  border-bottom-color: rgba(122, 162, 247, 0.3);
}
.md-body a:hover {
  color: #9ab8fb;
  border-bottom-color: rgba(154, 184, 251, 0.65);
}
.md-body code {
  background: var(--surface-2);
  border-color: var(--line);
  color: #dbe2f0;
}
.md-code-wrap {
  background: var(--surface);
  border-color: var(--line);
}
.md-table-wrap {
  background: var(--surface);
  border-color: var(--line);
}
.diff-block {
  background: var(--surface);
  border-color: var(--line);
}
`;

const SHARED_VIEWER_JS = String.raw`
    function esc(s) {
      return String(s ?? "")
        .replaceAll("&", "&amp;")
        .replaceAll("<", "&lt;")
        .replaceAll(">", "&gt;")
        .replaceAll('"', "&quot;")
        .replaceAll("'", "&#39;");
    }
    function hl(s) {
      return esc(s).replace(/\[REDACTED:[A-Z_]+\]/g, (m) => '<span class="redact" title="' + esc(m) + '">REDACTED</span>');
    }
    function fmtTime(ts) {
      if (!ts) return "";
      const d = new Date(ts);
      return Number.isNaN(d.getTime()) ? "" : d.toTimeString().slice(0, 5);
    }
    function fmtRem(ms) {
      if (typeof ms !== "number" || !Number.isFinite(ms)) return "--";
      if (ms <= 0) return "終了";
      if (ms < 60000) return Math.ceil(ms / 1000) + "s";
      const totalMin = Math.ceil(ms / 60000);
      if (totalMin < 60) return totalMin + "m";
      const h = Math.floor(totalMin / 60);
      const m = totalMin % 60;
      return m ? h + "h " + m + "m" : h + "h";
    }
    function fmtRelativeAgo(ts) {
      const n = typeof ts === "number" ? ts : Date.parse(String(ts || ""));
      if (!Number.isFinite(n) || n <= 0) return "";
      const diff = Math.max(0, Date.now() - n);
      if (diff < 60000) return "たった今";
      if (diff < 3600000) return Math.floor(diff / 60000) + "分前";
      if (diff < 86400000) return Math.floor(diff / 3600000) + "時間前";
      return Math.floor(diff / 86400000) + "日前";
    }
    function resolveFreshnessView(st) {
      const f = st && st.freshness && typeof st.freshness === "object" ? st.freshness : null;
      const pubKind = st && st.publisher && typeof st.publisher.kind === "string"
        ? st.publisher.kind.toLowerCase()
        : "";
      let mode = f && typeof f.mode === "string" ? f.mode : "";
      if (!mode) {
        if (pubKind === "workspace") mode = "workspace_live";
        else if (pubKind === "demo") mode = "demo";
        else if (pubKind === "t3" || pubKind === "push") mode = "snapshot_push";
        else mode = "transcript_live";
      }
      let fallbackLabel = "Live";
      if (mode === "transcript_live") fallbackLabel = "Transcript Live";
      else if (mode === "workspace_live") fallbackLabel = "Workspace Live";
      else if (mode === "hybrid_live") fallbackLabel = "Hybrid Live";
      else if (mode === "snapshot_push") fallbackLabel = "Snapshot Push";
      else if (mode === "demo") fallbackLabel = "Demo";

      const label = f && typeof f.label === "string" && f.label.trim() ? f.label.trim() : fallbackLabel;
      const isLive = mode === "transcript_live" || mode === "workspace_live" || mode === "hybrid_live";
      const isAmber = mode === "snapshot_push" || mode === "demo";
      const variant = isLive ? "live" : isAmber ? "amber" : "neutral";

      let tooltip = label;
      const syncTs = f && typeof f.lastChatSyncAt === "number" && Number.isFinite(f.lastChatSyncAt) && f.lastChatSyncAt > 0
        ? f.lastChatSyncAt
        : null;
      if ((mode === "workspace_live" || mode === "snapshot_push") && syncTs !== null) {
        const ago = fmtRelativeAgo(syncTs);
        const clock = fmtTime(syncTs);
        const when = ago && clock ? ago + " (" + clock + ")" : (ago || clock);
        if (when) tooltip = label + " · 最終チャット同期: " + when;
      }
      return { mode, label, variant, tooltip };
    }
    function applyFreshnessBadge(pillEl, labelEl, st) {
      if (!pillEl || !labelEl) return;
      const info = resolveFreshnessView(st);
      pillEl.className = "freshness-pill " + info.variant;
      labelEl.textContent = info.label;
      pillEl.title = info.tooltip;
    }
    function splitFilePath(path) {
      const s = String(path ?? "");
      const idx = Math.max(s.lastIndexOf("/"), s.lastIndexOf("\\"));
      if (idx < 0) return { dir: "", base: s };
      return { dir: s.slice(0, idx + 1), base: s.slice(idx + 1) };
    }
    function renderFilePathHtml(path) {
      const parts = splitFilePath(path);
      return '<span class="file-path" title="' + esc(path) + '">' +
        (parts.dir ? '<span class="file-dir">' + esc(parts.dir) + '</span>' : '') +
        '<span class="file-base">' + esc(parts.base) + '</span></span>';
    }
    async function copyTextStrict(text) {
      if (!navigator.clipboard || typeof navigator.clipboard.writeText !== "function") {
        return false;
      }
      try {
        await navigator.clipboard.writeText(text);
        return true;
      } catch {
        return false;
      }
    }
    function renderMd(text) {
      const api = window.peekfeedMarkdown;
      if (api && typeof api.renderSafeMarkdown === "function") {
        const html = api.renderSafeMarkdown(String(text ?? ""));
        if (html) return html;
      }
      const trimmed = String(text ?? "").trim();
      return trimmed ? '<div class="md-body"><p>' + hl(trimmed) + '</p></div>' : "";
    }
    function renderDiff(diffPatch) {
      const api = window.peekfeedMarkdown;
      if (api && typeof api.renderSafeDiff === "function") {
        return api.renderSafeDiff(String(diffPatch ?? ""));
      }
      return '<pre class="diff-block"><code>' + esc(diffPatch) + '</code></pre>';
    }
    function decorateRedactions(root) {
      if (!root || typeof document.createTreeWalker !== "function" || typeof NodeFilter === "undefined") {
        return;
      }
      const re = /\[REDACTED:[A-Z_]+\]/g;
      const walker = document.createTreeWalker(root, NodeFilter.SHOW_TEXT, null);
      const nodes = [];
      let node;
      while ((node = walker.nextNode())) {
        const parent = node.parentElement;
        if (!parent) continue;
        const tag = parent.tagName;
        if (tag === "CODE" || tag === "PRE" || tag === "SCRIPT" || tag === "STYLE") continue;
        if (parent.closest && parent.closest("pre, code, .redact")) continue;
        if (node.nodeValue && node.nodeValue.indexOf("[REDACTED:") !== -1) {
          nodes.push(node);
        }
      }
      for (let i = 0; i < nodes.length; i += 1) {
        const textNode = nodes[i];
        const val = textNode.nodeValue || "";
        re.lastIndex = 0;
        let lastIdx = 0;
        let m;
        const frag = document.createDocumentFragment();
        while ((m = re.exec(val)) !== null) {
          if (m.index > lastIdx) {
            frag.appendChild(document.createTextNode(val.slice(lastIdx, m.index)));
          }
          const pill = document.createElement("span");
          pill.className = "redact";
          pill.title = m[0];
          pill.textContent = "REDACTED";
          frag.appendChild(pill);
          lastIdx = m.index + m[0].length;
        }
        if (lastIdx === 0) continue;
        if (lastIdx < val.length) {
          frag.appendChild(document.createTextNode(val.slice(lastIdx)));
        }
        if (textNode.parentNode) {
          textNode.parentNode.replaceChild(frag, textNode);
        }
      }
    }
    function eventSortSeq(ev) {
      if (!ev) return 0;
      if (typeof ev.firstSeq === "number") return ev.firstSeq;
      if (typeof ev.seq === "number") return ev.seq;
      return 0;
    }
    function eventLatestSeq(ev) {
      if (!ev) return null;
      if (typeof ev.latestSeq === "number") return ev.latestSeq;
      if (typeof ev.seq === "number") return ev.seq;
      return null;
    }
    function upsertEventRecord(list, byId, seenNoIdSeqs, ev, opts) {
      if (!ev) return { changed: false, isNew: false, latestSeq: null };
      const replaceSameSeq = Boolean(opts && (opts.replaceSameSeq || opts.authoritative));
      const incomingFirst = typeof ev.firstSeq === "number"
        ? ev.firstSeq
        : (typeof ev.seq === "number" ? ev.seq : null);
      const incomingLatest = eventLatestSeq(ev);
      const hasId = ev.id != null && ev.id !== "";

      if (hasId) {
        const eventId = String(ev.id);
        const existing = byId.get(eventId);
        if (existing) {
          const isOlder = incomingLatest != null && existing.latestSeq != null && incomingLatest < existing.latestSeq;
          const isSameSeq = incomingLatest != null && existing.latestSeq != null && incomingLatest === existing.latestSeq;
          if (isOlder || (isSameSeq && !replaceSameSeq)) {
            if (incomingFirst != null && (existing.firstSeq == null || incomingFirst < existing.firstSeq)) {
              existing.firstSeq = incomingFirst;
              list.sort((a, b) => eventSortSeq(a) - eventSortSeq(b));
              return { changed: true, isNew: false, latestSeq: existing.latestSeq };
            }
            return { changed: false, isNew: false, latestSeq: incomingLatest };
          }
          if (incomingFirst != null && (existing.firstSeq == null || incomingFirst < existing.firstSeq)) {
            existing.firstSeq = incomingFirst;
            list.sort((a, b) => eventSortSeq(a) - eventSortSeq(b));
          }
          existing.latestSeq = incomingLatest != null ? incomingLatest : existing.latestSeq;
          existing.seq = existing.latestSeq != null ? existing.latestSeq : ev.seq;
          existing.kind = ev.kind;
          existing.ts = ev.ts;
          existing.payload = ev.payload;
          existing.redactions = ev.redactions;
          return { changed: true, isNew: false, latestSeq: existing.latestSeq };
        }
        const entry = Object.assign({}, ev, {
          firstSeq: incomingFirst,
          latestSeq: incomingLatest,
        });
        byId.set(eventId, entry);
        const needsSort = list.length > 0 && eventSortSeq(list[list.length - 1]) > eventSortSeq(entry);
        list.push(entry);
        if (needsSort) {
          list.sort((a, b) => eventSortSeq(a) - eventSortSeq(b));
        }
        return { changed: true, isNew: true, latestSeq: incomingLatest };
      }

      if (incomingLatest != null) {
        const seqKey = "s:" + incomingLatest;
        if (seenNoIdSeqs.has(seqKey)) {
          if (!replaceSameSeq) {
            return { changed: false, isNew: false, latestSeq: incomingLatest };
          }
          for (let i = 0; i < list.length; i += 1) {
            const existing = list[i];
            if ((existing.id == null || existing.id === "") && eventLatestSeq(existing) === incomingLatest) {
              if (incomingFirst != null && (existing.firstSeq == null || incomingFirst < existing.firstSeq)) {
                existing.firstSeq = incomingFirst;
              }
              existing.latestSeq = incomingLatest;
              existing.seq = incomingLatest;
              existing.kind = ev.kind;
              existing.ts = ev.ts;
              existing.payload = ev.payload;
              existing.redactions = ev.redactions;
              return { changed: true, isNew: false, latestSeq: incomingLatest };
            }
          }
          return { changed: false, isNew: false, latestSeq: incomingLatest };
        }
        seenNoIdSeqs.add(seqKey);
      }
      const entry = Object.assign({}, ev, {
        firstSeq: incomingFirst,
        latestSeq: incomingLatest,
      });
      const needsSort = list.length > 0 && eventSortSeq(list[list.length - 1]) > eventSortSeq(entry);
      list.push(entry);
      if (needsSort) {
        list.sort((a, b) => eventSortSeq(a) - eventSortSeq(b));
      }
      return { changed: true, isNew: true, latestSeq: incomingLatest };
    }
    function collapseEventsById(events) {
      const list = [];
      const byId = new Map();
      const seenNoIdSeqs = new Set();
      if (!Array.isArray(events)) return list;
      for (let i = 0; i < events.length; i += 1) {
        upsertEventRecord(list, byId, seenNoIdSeqs, events[i]);
      }
      return list;
    }
    function isBurstCandidate(ev) {
      return ev && (ev.kind === "activity" || ev.kind === "file_change");
    }
    function buildTimelineBlocks(items, collapseBursts) {
      const blocks = [];
      let i = 0;
      while (i < items.length) {
        const item = items[i];
        if (collapseBursts && isBurstCandidate(item.ev)) {
          const group = [];
          while (i < items.length && isBurstCandidate(items[i].ev)) {
            group.push(items[i]);
            i += 1;
          }
          const first = group[0].ev;
          const firstKeySeq = first.firstSeq != null ? first.firstSeq : first.seq;
          const key = "burst:" + String(firstKeySeq != null ? firstKeySeq : first.id || i);
          blocks.push({ type: "burst", key, items: group });
        } else {
          blocks.push({ type: "event", item });
          i += 1;
        }
      }
      return blocks;
    }
    function stripMcpPrefix(name) {
      let s = String(name || "").trim();
      s = s.replace(/^Run\s+/i, "");
      if (/^mcp_t3-code_/i.test(s)) {
        s = s.replace(/^mcp_t3-code_/i, "");
        if (/^t3_/i.test(s)) s = s.slice(3);
        return s || "tool";
      }
      if (/^mcp_[a-zA-Z0-9-]+_/i.test(s)) {
        s = s.replace(/^mcp_[a-zA-Z0-9-]+_/i, "");
        return s || "tool";
      }
      return s;
    }
    function humanizeToolEvent(ev) {
      const p = (ev && ev.payload) || {};
      const rawTool = String(p.toolName || "").trim();
      const rawSummary = String(p.summary || "").trim();
      const rawCmd = String(p.command || "").trim();
      const rawFile = String(p.filePath || "").trim();
      const lowerTool = rawTool.toLowerCase();

      if (
        lowerTool === "command_execution" ||
        lowerTool === "bash" ||
        lowerTool === "shell" ||
        lowerTool === "run_command" ||
        lowerTool === "exec_command"
      ) {
        const snippet = rawCmd || (rawSummary && rawSummary.toLowerCase() !== lowerTool ? rawSummary : "");
        return {
          icon: ">_",
          kind: "terminal",
          label: "Terminal",
          detail: snippet,
          filePath: rawFile,
          showCmdBox: Boolean(rawCmd && rawCmd.length > 96),
          command: rawCmd,
        };
      }

      if (lowerTool === "dynamic_tool" || !rawTool) {
        if (rawSummary) {
          const mcpMatch = rawSummary.match(
            /^(?:Run\s+)?(mcp_[a-zA-Z0-9-]+_[a-zA-Z0-9_-]+)(?:\s*[:\-—]\s*|\s+)?([\s\S]*)$/i,
          );
          if (mcpMatch) {
            const cleanName = stripMcpPrefix(mcpMatch[1]);
            const rest = String(mcpMatch[2] || "").trim();
            return {
              icon: "○",
              kind: "tool",
              label: cleanName,
              detail: rest,
              filePath: rawFile,
              showCmdBox: false,
              command: rawCmd,
            };
          }
          const verbMatch = rawSummary.match(
            /^(Read|Edit|Write|Create|Delete|Run|Search|List|Grep|Glob|Fetch|Check|Test|Build)\b(?:\s*[:\-]\s*|\s+)?([\s\S]*)$/i,
          );
          if (verbMatch) {
            const verb = verbMatch[1].charAt(0).toUpperCase() + verbMatch[1].slice(1).toLowerCase();
            const rest = String(verbMatch[2] || "").trim();
            const isEdit = verb === "Edit" || verb === "Write" || verb === "Create" || verb === "Delete";
            const isRun = verb === "Run" || verb === "Test" || verb === "Build";
            return {
              icon: isRun ? ">_" : isEdit ? "✎" : "○",
              kind: isRun ? "terminal" : isEdit ? "edit" : "tool",
              label: verb,
              detail: (rawFile && (rest === rawFile || rest === splitFilePath(rawFile).base)) ? "" : rest,
              filePath: rawFile,
              showCmdBox: false,
              command: rawCmd,
            };
          }
          const cleaned = stripMcpPrefix(rawSummary);
          return {
            icon: "○",
            kind: "tool",
            label: cleaned.length <= 32 ? cleaned : "Tool",
            detail: cleaned.length <= 32 ? "" : cleaned,
            filePath: rawFile,
            showCmdBox: false,
            command: rawCmd,
          };
        }
        return {
          icon: "○",
          kind: "tool",
          label: "Tool",
          detail: "",
          filePath: rawFile,
          showCmdBox: false,
          command: rawCmd,
        };
      }

      if (lowerTool === "read_file" || lowerTool === "read" || lowerTool === "view_file") {
        let detail = rawSummary;
        if (detail && detail.toLowerCase().startsWith("read ")) detail = detail.slice(5).trim();
        if (rawFile && (detail === rawFile || detail === splitFilePath(rawFile).base)) detail = "";
        return { icon: "○", kind: "read", label: "Read", detail, filePath: rawFile, showCmdBox: false, command: rawCmd };
      }

      if (
        lowerTool === "edit_file" ||
        lowerTool === "edit" ||
        lowerTool === "write_file" ||
        lowerTool === "write" ||
        lowerTool === "apply_patch"
      ) {
        const label = lowerTool.startsWith("write") ? "Write" : "Edit";
        let detail = rawSummary;
        if (detail && /^(?:edit|write)\s+/i.test(detail)) {
          detail = detail.replace(/^(?:edit|write)\s+/i, "").trim();
        }
        if (rawFile && (detail === rawFile || detail === splitFilePath(rawFile).base)) detail = "";
        return { icon: "✎", kind: "edit", label, detail, filePath: rawFile, showCmdBox: false, command: rawCmd };
      }

      if (/^mcp_/i.test(rawTool)) {
        const cleanName = stripMcpPrefix(rawTool);
        let detail = rawSummary;
        if (detail) {
          detail = detail.replace(/^Run\s+/i, "").trim();
          if (detail.toLowerCase().startsWith(rawTool.toLowerCase())) {
            detail = detail.slice(rawTool.length).replace(/^\s*[:\-—]?\s*/, "").trim();
          }
        }
        return { icon: "○", kind: "tool", label: cleanName, detail, filePath: rawFile, showCmdBox: false, command: rawCmd };
      }

      let detail = rawSummary;
      if (detail && detail.toLowerCase() === lowerTool) detail = "";
      if (rawFile && detail === rawTool + " " + rawFile) detail = "";
      return {
        icon: rawCmd ? ">_" : "○",
        kind: rawCmd ? "terminal" : "tool",
        label: rawTool,
        detail,
        filePath: rawFile,
        showCmdBox: Boolean(rawCmd && rawCmd.length > 96),
        command: rawCmd,
      };
    }
    function renderFileChangeCard(ev, expandedDiffs) {
      const p = ev.payload || {};
      const chg = String(p.changeType || "modify").toLowerCase();
      const chgClass = chg === "create" || chg === "modify" || chg === "delete" || chg === "rename" ? "chg-" + chg : "chg-modify";
      const chgVerb = chg === "create" ? "Created" : chg === "delete" ? "Deleted" : chg === "rename" ? "Renamed" : "Edited";
      const stableSeq = ev.firstSeq != null ? ev.firstSeq : ev.seq;
      const diffKey = "diff:" + String(stableSeq != null ? stableSeq : ev.id || p.filePath);
      const diffOpen = expandedDiffs && expandedDiffs.has(diffKey) ? " open" : "";
      const diffHtml = p.diffPatch
        ? '<details class="diff-details" data-diff-key="' + esc(diffKey) + '"' + diffOpen + '>' +
            '<summary class="diff-summary-toggle">Diff を表示</summary>' +
            renderDiff(p.diffPatch) +
          '</details>'
        : "";
      return '<div class="event-card">' +
        '<div class="event-head">' +
          '<div class="event-head-left">' +
            '<span class="step-icon" aria-hidden="true">✎</span>' +
            '<span class="tool-label">' + esc(chgVerb) + '</span>' +
            renderFilePathHtml(p.filePath || "") +
            '<span class="chg-badge ' + chgClass + '">' + esc(chg) + '</span>' +
          '</div>' +
          '<span class="step-tag">' + fmtTime(ev.ts) + '</span>' +
        '</div>' +
        (p.diffSummary ? '<div class="event-summary" style="margin-left:22px;">' + hl(p.diffSummary) + '</div>' : '') +
        diffHtml +
      '</div>';
    }
    function renderActivityCard(ev, expandedDiffs) {
      const p = ev.payload || {};
      const info = humanizeToolEvent(ev);
      const stableSeq = ev.firstSeq != null ? ev.firstSeq : ev.seq;
      const diffKey = "diff:" + String(stableSeq != null ? stableSeq : ev.id || p.toolName);
      const diffOpen = expandedDiffs && expandedDiffs.has(diffKey) ? " open" : "";
      const diffHtml = p.diffPatch
        ? '<details class="diff-details" data-diff-key="' + esc(diffKey) + '"' + diffOpen + '>' +
            '<summary class="diff-summary-toggle">Diff を表示</summary>' +
            renderDiff(p.diffPatch) +
          '</details>'
        : "";
      const inlineDetail = info.showCmdBox
        ? (info.detail && info.detail !== info.command ? '<span class="event-summary">' + hl(info.detail) + '</span>' : '')
        : (info.detail
            ? '<span class="event-summary' + (info.kind === "terminal" ? ' is-cmd' : '') + '">' +
                hl(info.detail.length > 140 ? info.detail.slice(0, 140) + "…" : info.detail) +
              '</span>'
            : '');
      const cmdBlock = info.showCmdBox && info.command
        ? '<div class="cmd-snippet">$ ' + hl(info.command) + '</div>'
        : '';
      return '<div class="event-card">' +
        '<div class="event-head">' +
          '<div class="event-head-left">' +
            '<span class="step-icon" aria-hidden="true">' + esc(info.icon) + '</span>' +
            '<span class="tool-label">' + esc(info.label) + '</span>' +
            (info.filePath ? renderFilePathHtml(info.filePath) : '') +
            inlineDetail +
          '</div>' +
          '<span class="step-tag">' + fmtTime(ev.ts) + '</span>' +
        '</div>' +
        cmdBlock +
        (p.diffSummary ? '<div class="event-summary" style="margin-left:22px;">' + hl(p.diffSummary) + '</div>' : '') +
        diffHtml +
      '</div>';
    }
    function renderSubagentCard(ev, expandedSubagents, opts) {
      const p = ev.payload || {};
      const status = p.status === "done" || p.status === "failed" ? p.status : "running";
      const cardMod = status === "done" ? " sub-done" : status === "failed" ? " sub-failed" : "";
      const stableSeq = ev.firstSeq != null ? ev.firstSeq : ev.seq;
      const subKey = "sub:" + String(p.childId || (stableSeq != null ? stableSeq : ev.id));
      const subOpen = expandedSubagents && expandedSubagents.has(subKey) ? " open" : "";
      const clickableFiles = Boolean(opts && opts.clickableFiles);
      const touched = Array.isArray(p.touchedFiles) ? p.touchedFiles : [];
      const filesHtml = touched.length
        ? '<div class="sub-files">' + touched.map((f) => {
            const base = splitFilePath(f).base || f;
            if (clickableFiles) {
              const activeCls = opts.selectedFileFilter === f ? " active" : "";
              return '<button type="button" class="file-chip' + activeCls + '" data-file-filter="' + esc(f) + '" title="' + esc(f) + '">' + esc(base) + '</button>';
            }
            return '<span class="file-chip" title="' + esc(f) + '">' + esc(base) + '</span>';
          }).join("") + '</div>'
        : "";
      const hasDetails = Boolean(p.transcript || p.toolLog);
      const detailsHtml = hasDetails
        ? '<details class="diff-details" data-sub-key="' + esc(subKey) + '"' + subOpen + '>' +
            '<summary class="diff-summary-toggle">サブエージェント詳細ログ</summary>' +
            (p.transcript ? '<pre class="sub-raw-pre">' + hl(p.transcript) + '</pre>' : '') +
            (p.toolLog ? '<pre class="sub-raw-pre">' + hl(p.toolLog) + '</pre>' : '') +
          '</details>'
        : (p.logsHidden ? '<div class="meta-mono">詳細ログはホスト設定により非公開</div>' : '');
      return '<section class="subagent-card' + cardMod + '">' +
        '<div class="sub-head">' +
          '<div class="sub-head-left">' +
            '<span class="sub-pill ' + status + '"><span class="sub-dot"></span>' + esc(status) + '</span>' +
            '<span class="sub-title">' + hl(p.title || "Subagent") + '</span>' +
          '</div>' +
          '<span class="step-tag">' + fmtTime(ev.ts) + '</span>' +
        '</div>' +
        (p.summary ? renderMd(p.summary) : '') +
        filesHtml +
        detailsHtml +
      '</section>';
    }
    function renderBurstCard(block, expandedBursts, expandedDiffs) {
      let fileCount = 0;
      const toolLabelSet = new Set();
      const toolLabels = [];
      const editedFileSet = new Set();
      for (let i = 0; i < block.items.length; i += 1) {
        const ev = block.items[i].ev;
        const p = ev.payload || {};
        if (ev.kind === "file_change") {
          fileCount += 1;
          if (p.filePath) editedFileSet.add(p.filePath);
        } else {
          const info = humanizeToolEvent(ev);
          if (info.label && !toolLabelSet.has(info.label)) {
            toolLabelSet.add(info.label);
            toolLabels.push(info.label);
          }
        }
      }
      const totalSteps = block.items.length;
      const stepWord = totalSteps === 1 ? "1 step" : totalSteps + " steps";
      const summaryItems = [];
      const maxTools = fileCount > 0 ? 2 : 3;
      for (let i = 0; i < Math.min(toolLabels.length, maxTools); i += 1) {
        summaryItems.push(toolLabels[i]);
      }
      if (fileCount > 0) {
        const uniqueFiles = editedFileSet.size || fileCount;
        summaryItems.push("Edited " + uniqueFiles + (uniqueFiles === 1 ? " file" : " files"));
      }
      const detailText = summaryItems.join(", ");
      const firstTs = block.items[0].ev.ts;
      const lastTs = block.items[block.items.length - 1].ev.ts;
      const t1 = fmtTime(firstTs);
      const t2 = fmtTime(lastTs);
      const timeLabel = t1 && t2 && t1 !== t2 ? t1 + "–" + t2 : t1;
      const isOpen = expandedBursts.has(block.key);
      const bodyHtml = isOpen
        ? '<div class="burst-body">' + block.items.map((it) => {
            return it.ev.kind === "file_change"
              ? renderFileChangeCard(it.ev, expandedDiffs)
              : renderActivityCard(it.ev, expandedDiffs);
          }).join("") + '</div>'
        : "";
      return '<div class="burst-card">' +
        '<button type="button" class="burst-head" data-burst-toggle="' + esc(block.key) + '" aria-expanded="' + (isOpen ? "true" : "false") + '">' +
          '<span class="burst-head-left">' +
            '<span class="burst-chev">▸</span>' +
            '<span class="burst-title">' + esc(stepWord) + '</span>' +
            (detailText ? '<span class="burst-detail">· ' + esc(detailText) + '</span>' : '') +
          '</span>' +
          '<span class="step-tag">' + esc(timeLabel) + '</span>' +
        '</button>' +
        bodyHtml +
      '</div>';
    }
    function renderChatCard(ev, idx, mode) {
      const p = ev.payload || {};
      const isUser = p.role === "user";
      const rawSpeaker = (p.speaker && p.speaker.name) ? String(p.speaker.name).trim() : "";
      const timeStr = fmtTime(ev.ts);
      const attachments = Array.isArray(p.attachments) ? p.attachments : [];
      const attHtml = attachments.map((a, aIdx) => {
        if (mode === "host") {
          const imgSlot = (a.shared && a.kind === "image")
            ? '<div data-host-img-slot="' + idx + ':' + aIdx + '" style="margin-top:8px;"></div>'
            : "";
          return '<div class="step-row" style="margin-top:8px;"><div class="step-main"><span class="step-dot ' +
            (a.shared ? "done" : "") + '"></span><span><code>' + esc(a.name) + '</code>' +
            (a.summary ? ' — ' + hl(a.summary) : '') +
            ' <span class="meta-mono">(' + (a.shared ? "画像公開中" : "概要のみ") + ')</span></span></div>' +
            '<button type="button" class="btn-pill-no" style="border:1px solid var(--line-strong);border-radius:999px;padding:2px 9px;" data-att-id="' +
            esc(a.id) + '" data-att-share="' + (!a.shared ? "true" : "false") + '">' + (a.shared ? "隠す" : "見せる") + '</button></div>' + imgSlot;
        }
        if (a.shared && a.url && a.kind === "image") {
          return '<div data-img-slot="' + idx + ':' + aIdx + '" style="margin-top:10px;"></div>';
        }
        return '<div class="step-row" style="margin-top:8px;"><div class="step-main"><span class="step-dot"></span><span><code>' +
          esc(a.name) + '</code>' + (a.summary ? ' — ' + hl(a.summary) : '（概要のみ共有）') + '</span></div><span class="step-tag">attachment</span></div>';
      }).join("");

      if (isUser) {
        const showCustomSpeaker = Boolean(rawSpeaker && rawSpeaker.toLowerCase() !== "user");
        const metaParts = [];
        if (showCustomSpeaker) metaParts.push('<span>' + esc(rawSpeaker) + '</span>');
        if (timeStr) metaParts.push('<span>' + esc(timeStr) + '</span>');
        const userMeta = metaParts.length
          ? '<div class="turn-who turn-who-user">' + metaParts.join('<span class="meta-sep">·</span>') + '</div>'
          : '';
        return '<article class="chat-card is-user">' +
          '<div class="user-quote">' + renderMd(p.text || "") + '</div>' +
          attHtml +
          userMeta +
        '</article>';
      }

      const assistantName = rawSpeaker && rawSpeaker.toLowerCase() !== "assistant" ? rawSpeaker : "Assistant";
      return '<article class="chat-card is-assistant">' +
        '<div class="turn-who turn-who-assistant">' +
          '<span class="assistant-name">' + esc(assistantName) + '</span>' +
          (timeStr ? '<span class="meta-sep">·</span><span>' + esc(timeStr) + '</span>' : '') +
        '</div>' +
        '<div class="assistant-msg">' + renderMd(p.text || "") + '</div>' +
        attHtml +
      '</article>';
    }
    function wireSharedFeedHandlers(container, opts) {
      container.addEventListener("click", (e) => {
        const el = e.target instanceof Element ? e.target : null;
        if (!el) return;
        const copyBtn = el.closest(".md-copy-btn[data-copy-code]");
        if (copyBtn) {
          const wrap = copyBtn.closest(".md-code-wrap");
          const codeEl = wrap ? wrap.querySelector(".md-code-pre code") : null;
          const text = codeEl ? (codeEl.textContent || "") : "";
          copyTextStrict(text).then((ok) => {
            copyBtn.textContent = ok ? "Copied!" : "Failed";
            setTimeout(() => { copyBtn.textContent = "Copy"; }, 1400);
          });
          return;
        }
        const burstBtn = el.closest("[data-burst-toggle]");
        if (burstBtn && opts.onToggleBurst) {
          const key = burstBtn.getAttribute("data-burst-toggle");
          if (key) opts.onToggleBurst(key);
          return;
        }
        if (opts.onOtherClick) {
          opts.onOtherClick(el);
        }
      });
      container.addEventListener("toggle", (e) => {
        const target = e.target;
        if (!(target instanceof HTMLDetailsElement)) return;
        const diffKey = target.getAttribute("data-diff-key");
        if (diffKey && opts.expandedDiffs) {
          if (target.open) opts.expandedDiffs.add(diffKey);
          else opts.expandedDiffs.delete(diffKey);
        }
        const subKey = target.getAttribute("data-sub-key");
        if (subKey && opts.expandedSubagents) {
          if (target.open) opts.expandedSubagents.add(subKey);
          else opts.expandedSubagents.delete(subKey);
        }
      }, true);
    }
`;

export function renderHostUiHtml(options: { hostToken: string; shareUrl: string }): string {
  const tokenAttr = escapeAttr(options.hostToken);
  const shareAttr = escapeAttr(options.shareUrl);

  return `<!doctype html>
<html lang="ja">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>peekfeed — Host Preview</title>
  <style>
    ${POLISHED_BASE_CSS}
    ${MARKDOWN_CSS}
    ${T3_MARKDOWN_OVERRIDES_CSS}
    .top-right {
      display: flex;
      align-items: center;
      gap: 10px;
      flex-wrap: wrap;
      font-family: var(--mono);
      font-size: 11.5px;
    }
    .ttl-group {
      display: inline-flex;
      align-items: center;
      background: var(--surface);
      border: 1px solid var(--line);
      box-shadow: var(--specular);
      border-radius: 999px;
      padding: 2px;
      gap: 1px;
    }
    .ttl-group button {
      border: 0;
      background: transparent;
      color: var(--text-3);
      font-family: var(--mono);
      font-size: 11px;
      padding: 3px 8px;
      border-radius: 999px;
      cursor: pointer;
      transition: all 0.14s ease;
    }
    .ttl-group button:hover { color: var(--text-2); }
    .ttl-group button.active {
      background: var(--surface-2);
      color: var(--text);
    }
    .ttl-custom-input {
      width: 64px;
      border: 1px solid var(--line-strong);
      background: var(--bg);
      color: var(--text);
      border-radius: 999px;
      padding: 2px 8px;
      font-family: var(--mono);
      font-size: 11px;
      outline: none;
    }
    .host-files-wrap {
      padding-bottom: 18px;
      border-bottom: 1px solid var(--line);
      margin-bottom: 22px;
    }
    .dock-wrap {
      position: fixed;
      left: 0;
      right: 0;
      bottom: 22px;
      display: flex;
      flex-direction: column;
      align-items: center;
      gap: 8px;
      pointer-events: none;
      padding: 0 12px;
      z-index: 30;
    }
    .knock-pill {
      pointer-events: auto;
      display: inline-flex;
      align-items: center;
      gap: 10px;
      padding: 6px 8px 6px 14px;
      border-radius: 999px;
      background: rgba(23, 26, 33, 0.94);
      border: 1px solid var(--line-strong);
      box-shadow: var(--specular), 0 16px 40px rgba(0, 0, 0, 0.6);
      backdrop-filter: blur(22px);
      font-size: 12px;
    }
    .dock {
      pointer-events: auto;
      display: inline-flex;
      align-items: center;
      flex-wrap: wrap;
      justify-content: center;
      gap: 4px;
      padding: 5px;
      border-radius: 999px;
      background: var(--glass);
      border: 1px solid var(--line-strong);
      box-shadow: var(--specular), 0 20px 56px rgba(0, 0, 0, 0.72);
      backdrop-filter: blur(24px) saturate(140%);
    }
    .seg {
      display: inline-flex;
      background: rgba(255, 255, 255, 0.04);
      border-radius: 999px;
      padding: 2px;
    }
    .dock button {
      border: 0;
      background: transparent;
      color: var(--text-2);
      font-family: var(--font);
      font-size: 12px;
      font-weight: 500;
      padding: 5px 11px;
      border-radius: 999px;
      cursor: pointer;
      transition: all 0.14s ease;
    }
    .dock button:hover:not(:disabled) { color: var(--text); }
    .dock button:disabled {
      opacity: 0.45;
      cursor: not-allowed;
    }
    .seg button.active {
      background: var(--text);
      color: var(--bg);
      font-weight: 600;
    }
    .vdiv {
      width: 1px;
      height: 15px;
      background: var(--line-strong);
      margin: 0 2px;
    }
    .btn-pill-ok {
      border: 0;
      background: var(--text);
      color: var(--bg);
      font-family: var(--font);
      font-size: 11.5px;
      font-weight: 600;
      padding: 4px 11px;
      border-radius: 999px;
      cursor: pointer;
    }
    .btn-pill-no {
      border: 0;
      background: transparent;
      color: var(--text-2);
      font-family: var(--font);
      font-size: 11.5px;
      padding: 4px 8px;
      cursor: pointer;
    }
    .copy-group {
      display: inline-flex;
      align-items: center;
      gap: 3px;
    }
    .dock button.btn-discord {
      color: var(--text);
      font-weight: 500;
      padding: 5px 11px;
      background: rgba(255, 255, 255, 0.06);
    }
    .dock button.btn-discord:hover:not(:disabled) {
      background: rgba(255, 255, 255, 0.12);
    }
    .dock button.btn-url-mini {
      font-family: var(--mono);
      font-size: 11px;
      color: var(--text-3);
      padding: 4px 8px;
      border: 1px solid var(--line);
    }
    .dock button.btn-url-mini:hover:not(:disabled) {
      color: var(--text);
      border-color: var(--line-strong);
    }
    .btn-stop { color: var(--danger) !important; }
    .host-composer-bar {
      background: rgba(13, 14, 17, 0.72);
      border-bottom: 1px solid var(--line);
    }
    .host-composer-in {
      max-width: 780px;
      margin: 0 auto;
      padding: 8px 20px;
      display: flex;
      align-items: center;
      gap: 8px;
      flex-wrap: wrap;
    }
    .host-note-input {
      flex: 1 1 240px;
      min-width: 0;
      border: 1px solid var(--line);
      background: var(--surface);
      color: var(--text);
      border-radius: 8px;
      padding: 6px 11px;
      font-family: var(--font);
      font-size: 12.5px;
      line-height: 1.4;
      outline: none;
      transition: border-color 0.14s ease, background 0.14s ease;
    }
    .host-note-input:focus {
      border-color: var(--line-strong);
      background: var(--surface-2);
    }
    .host-note-input::placeholder { color: var(--text-3); }
    .host-note-input:disabled {
      opacity: 0.5;
      cursor: not-allowed;
    }
    .host-composer-actions {
      display: inline-flex;
      align-items: center;
      gap: 6px;
      flex-shrink: 0;
    }
    .host-note-btn {
      border: 1px solid var(--line-strong);
      background: var(--surface-2);
      color: var(--text);
      font-family: var(--font);
      font-size: 11.5px;
      font-weight: 500;
      padding: 5px 11px;
      border-radius: 8px;
      cursor: pointer;
      white-space: nowrap;
      transition: background 0.14s ease, border-color 0.14s ease, color 0.14s ease;
    }
    .host-note-btn:hover:not(:disabled) {
      background: var(--surface-3);
      border-color: rgba(255, 255, 255, 0.22);
    }
    .host-note-btn.primary {
      border-color: rgba(52, 211, 153, 0.3);
      background: var(--live-bg);
      color: var(--live);
      font-weight: 600;
    }
    .host-note-btn.primary:hover:not(:disabled) {
      background: rgba(52, 211, 153, 0.18);
      border-color: rgba(52, 211, 153, 0.45);
    }
    .host-note-btn:disabled {
      opacity: 0.45;
      cursor: not-allowed;
    }
    .host-note-feedback {
      font-family: var(--mono);
      font-size: 11px;
      color: var(--text-2);
      white-space: nowrap;
    }
    .host-note-feedback.ok { color: var(--live); }
    .host-note-feedback.err { color: var(--danger); }
    @media (max-width: 640px) {
      .host-composer-in { padding: 8px 14px; }
      .host-composer-actions { width: 100%; justify-content: flex-end; }
    }
  </style>
</head>
<body data-host-token="${tokenAttr}" data-share-url="${shareAttr}">
  <header class="topbar">
    <div class="topbar-in">
      <div class="brand-row">
        <span class="status-pill" id="host-status-pill">
          <span class="dot pulse" id="state-dot"></span>
          <span id="host-status-text">LIVE</span>
        </span>
        <span class="brand">peekfeed</span>
        <span class="freshness-pill hidden" id="host-freshness-pill">
          <span class="freshness-dot" aria-hidden="true"></span>
          <span id="host-freshness-label">Live</span>
        </span>
        <span class="meta-mono" id="pub-meta">claude · from_now</span>
        <span class="shield-badge" title="シークレット・個人情報・ローカルパスは送信前に自動マスクされています">🛡 自動マスク保護中</span>
      </div>
      <div class="top-right">
        <span id="watching-count" style="color:var(--text-2);">0 watching</span>
        <div class="ttl-group" title="自動で切れる時間">
          <button type="button" data-ttl="30m">30m</button>
          <button type="button" data-ttl="1h">1h</button>
          <button type="button" data-ttl="4h">4h</button>
          <button type="button" id="ttl-custom-btn">Custom</button>
          <input id="ttl-custom-input" class="ttl-custom-input hidden" placeholder="90m" />
        </div>
        <span id="ttl-remaining" class="meta-mono">--</span>
      </div>
    </div>
  </header>

  <div class="host-composer-bar" aria-label="ゴール設定・一言メモ送信">
    <div class="host-composer-in">
      <input
        id="host-note-input"
        class="host-note-input"
        type="text"
        maxlength="2000"
        autocomplete="off"
        placeholder="ゴールを設定 / 一言メモをライブ送信..."
        aria-label="ゴールまたは一言メモ"
      />
      <div class="host-composer-actions">
        <button type="button" id="btn-host-set-goal" class="host-note-btn" title="入力内容をセッションのゴールに設定 (Shift+Enter)">ゴール設定</button>
        <button type="button" id="btn-host-post-note" class="host-note-btn primary" title="入力内容を一言メモとしてライブ送信 (Enter)">メモ送信</button>
      </div>
      <span id="host-note-feedback" class="host-note-feedback hidden" role="status" aria-live="polite"></span>
    </div>
  </div>

  <main class="col">
    <div class="eyebrow">
      <span>Guest Preview — 相手に見えているそのまま</span>
      <span id="safety-note">secret保護 ON · raw stdout OFF</span>
    </div>

    <h1 class="goal" id="goal-box">（セッションの最初のゴール待機中...）</h1>
    <div class="host-files-wrap hidden" id="files-wrap">
      <div class="files" id="files-box"></div>
    </div>
    <div class="feed" id="feed-box"></div>
    <div class="live-wait" id="live-wait">
      <span>live</span><span>·</span><span>新しいイベントを待機中</span><span class="cursor"></span>
    </div>
  </main>

  <div class="dock-wrap">
    <div class="knock-pill hidden" id="knock-pill">
      <span>ノックが <strong id="knock-count">1</strong>件 届いています</span>
      <button class="btn-pill-no" id="knock-deny" type="button">断る</button>
      <button class="btn-pill-ok" id="knock-approve" type="button">通す</button>
    </div>

    <div class="dock">
      <div class="seg" title="ゲストへの公開上限（すべて / 会話のみ / ログのみ）">
        <button id="lvl-all" type="button" data-disclosure-level="activity_plus_chat">すべて</button>
        <button id="lvl-chat-only" type="button" data-disclosure-level="chat_only">会話のみ</button>
        <button id="lvl-act" type="button" data-disclosure-level="activity_only">ログのみ</button>
      </div>
      <span class="vdiv"></span>
      <div class="seg" title="承認方式">
        <button id="adm-auto" type="button">自動承認</button>
        <button id="adm-manual" type="button">手動ノック</button>
      </div>
      <span class="vdiv"></span>
      <div class="copy-group">
        <button id="btn-copy-discord" class="btn-discord" type="button" title="閲覧URLとAgent用プロンプトをDiscord向けにコピー">Discord用コピー</button>
        <button id="btn-copy-url" class="btn-url-mini" type="button" title="共有URLのみコピー">URL</button>
      </div>
      <span class="vdiv"></span>
      <button id="btn-stop" class="btn-stop" type="button">停止</button>
    </div>
  </div>

  <script>
${BROWSER_MARKDOWN_SCRIPT}
${SHARED_VIEWER_JS}
    const hostToken = (() => {
      const fromData = document.body.dataset.hostToken || "";
      if (fromData) return fromData;
      try {
        const rawHash = window.location.hash ? window.location.hash.slice(1) : "";
        const params = new URLSearchParams(rawHash);
        const tok = params.get("token") || "";
        if (tok && typeof history !== "undefined" && typeof history.replaceState === "function") {
          history.replaceState(null, "", window.location.pathname || "/host");
        }
        return tok;
      } catch {
        return "";
      }
    })();
    const fallbackShareUrl = document.body.dataset.shareUrl;
    const headers = { "Authorization": "Bearer " + hostToken, "Content-Type": "application/json" };
    let latestShareUrl = fallbackShareUrl;
    let latestDiscordShareText = "";
    let latestStreamState = "active";
    let latestDisclosureLevel = "activity_plus_chat";
    let latestVisibleEvents = [];
    let lastFeedSig = "";
    let pendingMutations = 0;
    let mutationGen = 0;
    let firstPendingId = null;
    let noteSending = false;
    let noteFeedbackTimer = null;

    const expandedBursts = new Set();
    const expandedDiffs = new Set();
    const expandedSubagents = new Set();

    function setCopyButtonsDisabled(disabled) {
      document.getElementById("btn-copy-discord").disabled = disabled;
      document.getElementById("btn-copy-url").disabled = disabled;
    }

    function syncComposerControls() {
      const inactive = latestStreamState !== "active";
      const disabled = noteSending || inactive;
      const inp = document.getElementById("host-note-input");
      const goalBtn = document.getElementById("btn-host-set-goal");
      const noteBtn = document.getElementById("btn-host-post-note");
      if (inp) inp.disabled = disabled;
      if (goalBtn) goalBtn.disabled = disabled;
      if (noteBtn) noteBtn.disabled = disabled;
    }

    function showNoteFeedback(message, kind) {
      const el = document.getElementById("host-note-feedback");
      if (!el) return;
      if (noteFeedbackTimer !== null && typeof clearTimeout === "function") {
        clearTimeout(noteFeedbackTimer);
        noteFeedbackTimer = null;
      }
      if (!message) {
        el.textContent = "";
        el.className = "host-note-feedback hidden";
        return;
      }
      el.textContent = String(message);
      el.className = "host-note-feedback" + (kind === "err" ? " err" : kind === "ok" ? " ok" : "");
      if (kind === "ok") {
        noteFeedbackTimer = setTimeout(() => {
          noteFeedbackTimer = null;
          el.textContent = "";
          el.className = "host-note-feedback hidden";
        }, 2400);
      }
    }

    async function submitHostQuickNote(kind) {
      if (noteSending) return;
      if (latestStreamState !== "active") {
        showNoteFeedback("共有が停止しているため送信できません", "err");
        return;
      }
      const inp = document.getElementById("host-note-input");
      const value = inp ? String(inp.value || "").trim() : "";
      if (!value) {
        showNoteFeedback("内容を入力してください", "err");
        if (inp && typeof inp.focus === "function") inp.focus();
        return;
      }
      if (kind === "goal" && value.length > 500) {
        showNoteFeedback("ゴールは500文字以内で入力してください", "err");
        return;
      }
      if (kind !== "goal" && value.length > 2000) {
        showNoteFeedback("メモは2000文字以内で入力してください", "err");
        return;
      }

      const nowTs = Date.now();
      const payload = kind === "goal"
        ? { id: "host-goal-" + nowTs, ts: nowTs, kind: "goal_update", goal: value }
        : {
            id: "host-note-" + nowTs,
            ts: nowTs,
            kind: "message",
            role: "assistant",
            speaker: { name: "Host", kind: "human" },
            text: value,
          };

      noteSending = true;
      showNoteFeedback(kind === "goal" ? "ゴール更新中..." : "送信中...", "");
      syncComposerControls();
      try {
        const res = await fetch("/api/host/ingest", {
          method: "POST",
          headers,
          body: JSON.stringify(payload),
        });
        let data = null;
        try { data = await res.json(); } catch {}
        if (!res.ok || !data || data.status !== "emitted") {
          const errMsg = (data && (data.error || data.reason))
            ? "送信されませんでした (" + String(data.error || data.reason) + ")"
            : ("送信に失敗しました (" + res.status + ")");
          showNoteFeedback(errMsg, "err");
          return;
        }
        if (inp) inp.value = "";
        showNoteFeedback(kind === "goal" ? "ゴールを更新しました ✓" : "メモを送信しました ✓", "ok");
        await refresh();
      } catch {
        showNoteFeedback("送信中に通信エラーが発生しました", "err");
      } finally {
        noteSending = false;
        syncComposerControls();
      }
    }

    async function postHost(path, body) {
      pendingMutations += 1;
      mutationGen += 1;
      setCopyButtonsDisabled(true);
      try {
        await fetch(path, { method: "POST", headers, body: JSON.stringify(body || {}) });
        await refresh();
      } finally {
        pendingMutations = Math.max(0, pendingMutations - 1);
        mutationGen += 1;
        setCopyButtonsDisabled(pendingMutations > 0 || latestStreamState !== "active");
      }
    }

    document.getElementById("lvl-all").addEventListener("click", () => {
      postHost("/api/host/disclosure", { level: "activity_plus_chat" });
    });
    document.getElementById("lvl-chat-only").addEventListener("click", () => {
      postHost("/api/host/disclosure", { level: "chat_only" });
    });
    document.getElementById("lvl-act").addEventListener("click", () => {
      postHost("/api/host/disclosure", { level: "activity_only" });
    });
    document.getElementById("adm-auto").addEventListener("click", () => {
      postHost("/api/host/admission", { mode: "auto" });
    });
    document.getElementById("adm-manual").addEventListener("click", () => {
      postHost("/api/host/admission", { mode: "manual" });
    });
    document.getElementById("btn-stop").addEventListener("click", () => {
      postHost("/api/host/stop", {});
    });

    const hostNoteInput = document.getElementById("host-note-input");
    const hostGoalBtn = document.getElementById("btn-host-set-goal");
    const hostNoteBtn = document.getElementById("btn-host-post-note");
    if (hostGoalBtn) {
      hostGoalBtn.addEventListener("click", () => {
        void submitHostQuickNote("goal");
      });
    }
    if (hostNoteBtn) {
      hostNoteBtn.addEventListener("click", () => {
        void submitHostQuickNote("note");
      });
    }
    if (hostNoteInput) {
      hostNoteInput.addEventListener("keydown", (e) => {
        if (e.isComposing || e.keyCode === 229) return;
        if (e.key === "Enter") {
          if (typeof e.preventDefault === "function") e.preventDefault();
          void submitHostQuickNote(e.shiftKey ? "goal" : "note");
        }
      });
    }

    document.getElementById("knock-approve").addEventListener("click", () => {
      if (firstPendingId) postHost("/api/host/guests/" + encodeURIComponent(firstPendingId) + "/approve", {});
    });
    document.getElementById("knock-deny").addEventListener("click", () => {
      if (firstPendingId) postHost("/api/host/guests/" + encodeURIComponent(firstPendingId) + "/deny", {});
    });

    document.getElementById("btn-copy-discord").addEventListener("click", async (e) => {
      const btn = e.currentTarget || e.target;
      const startGen = mutationGen;
      if (pendingMutations > 0) return;
      const fresh = await refresh();
      if (
        !fresh ||
        startGen !== mutationGen ||
        pendingMutations > 0 ||
        latestStreamState !== "active" ||
        !latestDiscordShareText
      ) {
        btn.textContent = "取得失敗";
        setTimeout(() => { btn.textContent = "Discord用コピー"; }, 1400);
        return;
      }
      const ok = await copyTextStrict(latestDiscordShareText);
      btn.textContent = ok ? "コピー済み ✓" : "コピー失敗";
      setTimeout(() => { btn.textContent = "Discord用コピー"; }, 1400);
    });

    document.getElementById("btn-copy-url").addEventListener("click", async (e) => {
      const btn = e.currentTarget || e.target;
      const startGen = mutationGen;
      if (pendingMutations > 0) return;
      const fresh = await refresh();
      if (
        !fresh ||
        startGen !== mutationGen ||
        pendingMutations > 0 ||
        latestStreamState !== "active"
      ) {
        btn.textContent = "×";
        setTimeout(() => { btn.textContent = "URL"; }, 1400);
        return;
      }
      const ok = await copyTextStrict(latestShareUrl);
      btn.textContent = ok ? "✓" : "×";
      setTimeout(() => { btn.textContent = "URL"; }, 1400);
    });

    document.querySelectorAll("[data-ttl]").forEach((btn) => {
      btn.addEventListener("click", () => postHost("/api/host/ttl", { duration: btn.dataset.ttl }));
    });

    const customBtn = document.getElementById("ttl-custom-btn");
    const customInput = document.getElementById("ttl-custom-input");
    customBtn.addEventListener("click", () => {
      customBtn.classList.add("hidden");
      customInput.classList.remove("hidden");
      customInput.focus();
    });
    const commitCustomTtl = async () => {
      const val = customInput.value.trim();
      customInput.value = "";
      customInput.classList.add("hidden");
      customBtn.classList.remove("hidden");
      if (val) {
        await postHost("/api/host/ttl", { duration: val });
      }
    };
    customInput.addEventListener("keydown", (e) => {
      if (e.key === "Enter") commitCustomTtl();
      if (e.key === "Escape") {
        customInput.value = "";
        customInput.classList.add("hidden");
        customBtn.classList.remove("hidden");
      }
    });
    customInput.addEventListener("blur", commitCustomTtl);

    function renderHostFeed() {
      const box = document.getElementById("feed-box");
      const indexed = latestVisibleEvents.map((ev, idx) => ({ ev, idx }));
      const collapseBursts = latestDisclosureLevel === "activity_plus_chat";
      const blocks = buildTimelineBlocks(indexed, collapseBursts);

      box.innerHTML = blocks.map((block) => {
        if (block.type === "burst") {
          return renderBurstCard(block, expandedBursts, expandedDiffs);
        }
        const ev = block.item.ev;
        const idx = block.item.idx;
        if (ev.kind === "chat") return renderChatCard(ev, idx, "host");
        if (ev.kind === "file_change") return renderFileChangeCard(ev, expandedDiffs);
        if (ev.kind === "subagent_summary") return renderSubagentCard(ev, expandedSubagents, { clickableFiles: false });
        if (ev.kind === "activity") return renderActivityCard(ev, expandedDiffs);
        return "";
      }).join("");

      decorateRedactions(box);

      box.querySelectorAll("[data-host-img-slot]").forEach((slot) => {
        const parts = String(slot.getAttribute("data-host-img-slot") || "").split(":");
        const ev = latestVisibleEvents[Number(parts[0])];
        const att = ev && ev.payload && ev.payload.attachments ? ev.payload.attachments[Number(parts[1])] : null;
        if (!att || !att.id) return;
        const img = document.createElement("img");
        img.alt = String(att.summary || att.name || "");
        img.style.maxWidth = "100%";
        img.style.borderRadius = "10px";
        img.style.border = "1px solid var(--line-strong)";
        slot.appendChild(img);
        fetch("/api/host/attachments/" + encodeURIComponent(att.id), {
          headers: { "Authorization": "Bearer " + hostToken },
        }).then((r) => (r.ok ? r.blob() : null)).then((blob) => {
          if (blob) img.src = URL.createObjectURL(blob);
        }).catch(() => {});
      });
    }

    wireSharedFeedHandlers(document.getElementById("feed-box"), {
      expandedDiffs,
      expandedSubagents,
      onToggleBurst(key) {
        if (expandedBursts.has(key)) expandedBursts.delete(key);
        else expandedBursts.add(key);
        renderHostFeed();
      },
      onOtherClick(el) {
        const target = el.closest("[data-att-id]");
        if (!target) return;
        const attId = target.getAttribute("data-att-id");
        const shouldShare = target.getAttribute("data-att-share") === "true";
        if (attId) {
          postHost("/api/host/attachments/" + encodeURIComponent(attId) + "/" + (shouldShare ? "approve" : "revoke"), {});
        }
      },
    });

    function computeFeedSignature(events, level, disclosureRevision) {
      const revPart = typeof disclosureRevision === "number" ? ":" + String(disclosureRevision) : "";
      return level + revPart + "|" + events.map((ev) => {
        const p = ev.payload || {};
        const attSig = Array.isArray(p.attachments)
          ? p.attachments.map((a) => String(a.id) + ":" + (a.shared ? "1" : "0")).join(",")
          : "";
        const discSig =
          (p.logsHidden ? "1" : "0") +
          ":" + (p.toolLog ? String(p.toolLog.length) : "0") +
          ":" + (p.transcript ? String(p.transcript.length) : "0") +
          ":" + (p.rawStdout ? String(p.rawStdout.length) : "0") +
          ":" + (p.rawFileContent ? String(p.rawFileContent.length) : "0");
        const fSeq = ev.firstSeq != null ? ev.firstSeq : ev.seq;
        const lSeq = ev.latestSeq != null ? ev.latestSeq : ev.seq;
        return String(fSeq) + "/" + String(lSeq) + ":" + String(ev.id || "") + ":" + ev.kind + ":" + String(p.status || "") + ":" + attSig + ":" + discSig;
      }).join(";");
    }

    async function refresh() {
      let res;
      try {
        res = await fetch("/api/host/state", { headers });
      } catch {
        return false;
      }
      if (!res.ok) return false;
      const data = await res.json();
      latestShareUrl = data.shareUrl || fallbackShareUrl;
      latestDiscordShareText = typeof data.discordShareText === "string" ? data.discordShareText : "";

      const st = data.status;
      latestStreamState = st.state || "stopped";
      latestDisclosureLevel = st.disclosure.level || "activity_plus_chat";
      setCopyButtonsDisabled(pendingMutations > 0 || latestStreamState !== "active");
      syncComposerControls();

      const isActive = st.state === "active";
      document.getElementById("state-dot").className = isActive ? "dot pulse" : "dot stopped";
      document.getElementById("host-status-pill").className = isActive ? "status-pill" : "status-pill stopped";
      document.getElementById("host-status-text").textContent =
        st.state === "active" ? "LIVE" : st.state === "expired" ? "EXPIRED" : "STOPPED";
      applyFreshnessBadge(
        document.getElementById("host-freshness-pill"),
        document.getElementById("host-freshness-label"),
        st,
      );
      document.getElementById("pub-meta").textContent =
        st.publisher.kind + " · " + (data.stream.scope.cutoff.mode === "from_now" ? "今から" : "全体");
      document.getElementById("watching-count").textContent = st.viewerCount + " watching";
      document.getElementById("ttl-remaining").textContent = fmtRem(st.remainingMs);

      document.getElementById("lvl-all").className = latestDisclosureLevel === "activity_plus_chat" ? "active" : "";
      document.getElementById("lvl-chat-only").className = latestDisclosureLevel === "chat_only" ? "active" : "";
      document.getElementById("lvl-act").className = latestDisclosureLevel === "activity_only" ? "active" : "";
      document.getElementById("adm-auto").className = st.admissionMode === "auto" ? "active" : "";
      document.getElementById("adm-manual").className = st.admissionMode === "manual" ? "active" : "";

      const mins = Math.round(st.remainingMs / 60000);
      document.querySelectorAll("[data-ttl]").forEach((b) => {
        const target = b.dataset.ttl === "30m" ? 30 : b.dataset.ttl === "1h" ? 60 : 240;
        b.classList.toggle("active", Math.abs(mins - target) <= 3);
      });

      const pending = data.pendingKnocks || [];
      firstPendingId = pending.length ? pending[0].guestId : null;
      const knockPill = document.getElementById("knock-pill");
      knockPill.classList.toggle("hidden", pending.length === 0 || !isActive);
      document.getElementById("knock-count").textContent = String(pending.length);

      const levelLabel = latestDisclosureLevel === "chat_only"
        ? "公開上限: 会話のみ"
        : latestDisclosureLevel === "activity_only"
          ? "公開上限: ログのみ"
          : "公開上限: すべて";
      document.getElementById("safety-note").textContent =
        levelLabel + " · secret保護 ON · raw stdout " + (st.disclosure.includeRawStdout ? "ON" : "OFF");

      document.getElementById("goal-box").innerHTML = st.currentGoal ? hl(st.currentGoal) : "（セッションの最初のゴール待機中...）";

      const activeFiles = Array.isArray(st.activeFiles) ? st.activeFiles : [];
      document.getElementById("files-wrap").classList.toggle("hidden", activeFiles.length === 0);
      document.getElementById("files-box").innerHTML = activeFiles
        .map((f) => '<span class="file-chip" title="' + esc(f) + '">' + esc(splitFilePath(f).base || f) + '</span>')
        .join("");

      document.getElementById("live-wait").classList.toggle("hidden", !isActive);

      const visibleEvents = collapseEventsById((data.events || []).filter((e) => e.kind !== "goal_update"));
      const nextSig = computeFeedSignature(visibleEvents, latestDisclosureLevel, st.disclosureRevision);
      if (nextSig !== lastFeedSig) {
        lastFeedSig = nextSig;
        latestVisibleEvents = visibleEvents;
        renderHostFeed();
      }
      return true;
    }

    refresh();
    setInterval(refresh, 1500);
  </script>
</body>
</html>`;
}

export function renderGuestUiHtml(options: { shareUrl: string; ogMetaTags?: string }): string {
  const shareAttr = escapeAttr(options.shareUrl);
  const ogBlock = options.ogMetaTags?.trim()
    ? `\n  ${options.ogMetaTags.trim().replaceAll("\n", "\n  ")}`
    : "";

  return `<!doctype html>
<html lang="ja">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>peekfeed — Shared Session</title>${ogBlock}
  <style>
    ${POLISHED_BASE_CSS}
    ${MARKDOWN_CSS}
    ${T3_MARKDOWN_OVERRIDES_CSS}
    .topbar {
      background: rgba(13, 14, 17, 0.9);
      backdrop-filter: blur(18px) saturate(130%);
    }
    .topbar-in {
      max-width: 1120px;
      min-height: 48px;
      padding: 6px 20px;
      gap: 12px;
      flex-wrap: nowrap;
    }
    .brand-row {
      flex-wrap: nowrap;
      gap: 8px;
      min-width: 0;
      flex: 1;
      overflow: hidden;
    }
    .status-pill {
      padding: 0;
      border: 0;
      background: transparent;
      color: var(--text-2);
      gap: 6px;
      font-size: 10.5px;
    }
    .status-pill.stopped {
      border: 0;
      background: transparent;
      color: var(--danger);
    }
    .session-title-bar {
      color: var(--text);
      font-size: 13px;
      font-weight: 500;
      letter-spacing: -0.01em;
      overflow: hidden;
      text-overflow: ellipsis;
      white-space: nowrap;
      min-width: 0;
    }
    .meta-sep-bar {
      color: var(--text-3);
      opacity: 0.55;
      flex-shrink: 0;
    }
    .brand-row .meta-mono {
      white-space: nowrap;
      flex-shrink: 0;
    }
    .top-right-group {
      display: inline-flex;
      align-items: center;
      gap: 8px;
      flex-shrink: 0;
    }
    .top-actions {
      display: inline-flex;
      align-items: center;
      gap: 6px;
    }
    .btn-agent {
      border: 1px solid rgba(255, 255, 255, 0.11);
      background: var(--surface-2);
      color: var(--text);
      font-family: var(--font);
      font-size: 11.5px;
      font-weight: 500;
      padding: 5px 11px;
      border-radius: 999px;
      cursor: pointer;
      transition: background 0.14s ease, border-color 0.14s ease, color 0.14s ease;
      white-space: nowrap;
    }
    .btn-agent:hover:not(:disabled) {
      background: var(--surface-3);
      border-color: rgba(255, 255, 255, 0.18);
    }
    .btn-agent:disabled {
      opacity: 0.42;
      cursor: not-allowed;
    }
    .btn-agent-secondary {
      border: 1px solid var(--line);
      background: transparent;
      color: var(--text-2);
      font-family: var(--mono);
      font-size: 11px;
      font-weight: 500;
      padding: 5px 9px;
      border-radius: 999px;
      cursor: pointer;
      transition: all 0.14s ease;
      white-space: nowrap;
    }
    .btn-agent-secondary:hover {
      color: var(--text);
      border-color: var(--line-strong);
      background: var(--surface);
    }
    .view-tabs {
      display: inline-flex;
      align-items: center;
      background: var(--surface);
      border: 1px solid var(--line);
      border-radius: 9px;
      padding: 2px;
      gap: 2px;
    }
    .view-tab {
      border: 0;
      background: transparent;
      color: var(--text-2);
      font-family: var(--font);
      font-size: 11.5px;
      font-weight: 500;
      padding: 4px 9px;
      border-radius: 7px;
      cursor: pointer;
      display: inline-flex;
      align-items: center;
      gap: 5px;
      transition: background 0.14s ease, color 0.14s ease;
      white-space: nowrap;
    }
    .view-tab:hover:not(:disabled) {
      color: var(--text);
      background: rgba(255, 255, 255, 0.04);
    }
    .view-tab.active {
      background: var(--surface-3);
      color: var(--text);
      font-weight: 500;
      box-shadow: inset 0 1px 0 rgba(255, 255, 255, 0.05);
    }
    .view-tab:disabled {
      opacity: 0.34;
      cursor: not-allowed;
    }
    .tab-count {
      font-family: var(--mono);
      font-size: 10px;
      padding: 0 5px;
      border-radius: 999px;
      background: rgba(255, 255, 255, 0.06);
      color: var(--text-3);
      line-height: 1.5;
    }
    .view-tab.active .tab-count {
      background: rgba(255, 255, 255, 0.1);
      color: var(--text-2);
    }
    .guest-col {
      max-width: 780px;
      padding: 22px 24px 128px;
    }
    .thread-head {
      padding-bottom: 14px;
      margin-bottom: 22px;
      border-bottom: 1px solid var(--line);
      display: flex;
      flex-direction: column;
      gap: 10px;
    }
    .thread-head-top {
      display: flex;
      align-items: baseline;
      justify-content: space-between;
      gap: 12px;
    }
    .thread-head .goal {
      margin: 0;
      font-size: 19px;
      font-weight: 600;
      letter-spacing: -0.02em;
      line-height: 1.38;
    }
    .thread-ttl-note {
      font-family: var(--mono);
      font-size: 11px;
      color: var(--text-3);
      white-space: nowrap;
      flex-shrink: 0;
    }
    .utility-row {
      display: flex;
      align-items: center;
      justify-content: space-between;
      gap: 10px;
      flex-wrap: wrap;
    }
    .search-wrap {
      position: relative;
      display: inline-flex;
      align-items: center;
      flex: 1;
      min-width: 180px;
      max-width: 320px;
    }
    .search-input {
      width: 100%;
      border: 1px solid var(--line);
      background: var(--surface);
      color: var(--text);
      border-radius: 8px;
      padding: 5px 62px 5px 11px;
      font-family: var(--font);
      font-size: 12px;
      outline: none;
      transition: border-color 0.14s ease, background 0.14s ease;
    }
    .search-input:focus {
      border-color: var(--line-strong);
      background: var(--surface-2);
    }
    .search-input::placeholder { color: var(--text-3); }
    .search-meta {
      position: absolute;
      right: 26px;
      font-family: var(--mono);
      font-size: 10px;
      color: var(--text-3);
      pointer-events: none;
    }
    .search-clear {
      position: absolute;
      right: 4px;
      border: 0;
      background: transparent;
      color: var(--text-2);
      font-size: 14px;
      line-height: 1;
      padding: 3px 6px;
      border-radius: 6px;
      cursor: pointer;
    }
    .search-clear:hover { color: var(--text); }
    .files-toggle {
      display: inline-flex;
      align-items: center;
      gap: 6px;
      border: 1px solid var(--line);
      background: var(--surface);
      color: var(--text-2);
      font-family: var(--mono);
      font-size: 11px;
      padding: 5px 10px;
      border-radius: 8px;
      cursor: pointer;
      white-space: nowrap;
      transition: all 0.14s ease;
    }
    .files-toggle:hover {
      color: var(--text);
      border-color: var(--line-strong);
      background: var(--surface-2);
    }
    .files-toggle.has-filter {
      border-color: rgba(122, 162, 247, 0.4);
      background: var(--sky-bg);
      color: #bcd3fb;
    }
    .files-drawer {
      padding-top: 2px;
    }
    .view-hint-bar {
      display: flex;
      align-items: center;
      justify-content: space-between;
      gap: 8px;
      flex-wrap: wrap;
      font-size: 11.5px;
      color: var(--text-2);
      background: var(--surface);
      border: 1px solid var(--line);
      border-radius: 8px;
      padding: 6px 10px;
    }
    .view-hint-sub {
      font-size: 11px;
      color: var(--text-3);
    }
    .jump-pill {
      position: fixed;
      left: 50%;
      bottom: 22px;
      transform: translateX(-50%);
      z-index: 30;
      border: 1px solid rgba(52, 211, 153, 0.32);
      background: rgba(21, 23, 28, 0.94);
      color: var(--text);
      font-family: var(--font);
      font-size: 12px;
      font-weight: 500;
      padding: 7px 15px;
      border-radius: 999px;
      box-shadow: 0 12px 32px rgba(0, 0, 0, 0.55);
      backdrop-filter: blur(16px);
      cursor: pointer;
      transition: transform 0.14s ease, background 0.14s ease;
    }
    .jump-pill:hover {
      background: var(--surface-2);
      transform: translateX(-50%) translateY(-1px);
    }
    .knock-card {
      max-width: 416px;
      margin: 82px auto 0;
      padding: 26px 24px;
      border-radius: 14px;
      background: var(--surface);
      border: 1px solid var(--line-strong);
      box-shadow: 0 24px 64px rgba(0, 0, 0, 0.5);
    }
    .knock-card h1 {
      margin: 0 0 6px;
      font-size: 16.5px;
      font-weight: 600;
      letter-spacing: -0.015em;
    }
    .knock-card p {
      margin: 0 0 18px;
      font-size: 13px;
      color: var(--text-2);
    }
    .knock-input {
      width: 100%;
      background: var(--bg);
      border: 1px solid var(--line-strong);
      color: var(--text);
      border-radius: 9px;
      padding: 9px 12px;
      font-family: var(--font);
      font-size: 13.5px;
      margin-bottom: 12px;
      outline: none;
    }
    .knock-input:focus { border-color: rgba(255, 255, 255, 0.28); }
    .knock-btn {
      width: 100%;
      border: 1px solid rgba(255, 255, 255, 0.14);
      background: var(--surface-3);
      color: var(--text);
      font-family: var(--font);
      font-size: 13px;
      font-weight: 500;
      padding: 9px 12px;
      border-radius: 9px;
      cursor: pointer;
      transition: background 0.14s ease, border-color 0.14s ease;
    }
    .knock-btn:hover:not(:disabled) {
      background: #2a2f3d;
      border-color: rgba(255, 255, 255, 0.22);
    }
    .knock-btn:disabled {
      opacity: 0.45;
      cursor: not-allowed;
    }
    .knock-status {
      margin-top: 12px;
      font-size: 12px;
      color: var(--text-2);
      text-align: center;
    }
    .sheet-backdrop {
      position: fixed;
      inset: 0;
      background: rgba(0, 0, 0, 0.68);
      backdrop-filter: blur(10px);
      display: flex;
      align-items: center;
      justify-content: center;
      padding: 16px;
      z-index: 40;
    }
    .sheet {
      width: 100%;
      max-width: 492px;
      border-radius: 14px;
      background: var(--surface);
      border: 1px solid var(--line-strong);
      box-shadow: 0 32px 90px rgba(0, 0, 0, 0.72);
      padding: 20px 22px;
    }
    .sheet-head {
      display: flex;
      align-items: center;
      justify-content: space-between;
      margin-bottom: 4px;
    }
    .sheet-head h2 {
      margin: 0;
      font-size: 14.5px;
      font-weight: 600;
      letter-spacing: -0.015em;
    }
    .x-btn {
      border: 0;
      background: transparent;
      color: var(--text-3);
      font-size: 18px;
      cursor: pointer;
      padding: 2px 6px;
    }
    .x-btn:hover { color: var(--text); }
    .sheet-note {
      margin: 6px 0 0;
      font-size: 11.5px;
      color: var(--text-2);
      background: rgba(255, 255, 255, 0.025);
      border: 1px solid var(--line);
      border-radius: 8px;
      padding: 6px 10px;
    }
    .sheet-label {
      font-family: var(--mono);
      font-size: 10px;
      text-transform: uppercase;
      letter-spacing: 0.06em;
      color: var(--text-3);
      margin: 14px 0 6px;
    }
    .prompt-box {
      position: relative;
      background: var(--bg);
      border: 1px solid var(--line);
      border-radius: 10px;
      padding: 11px 72px 11px 12px;
      font-size: 12.5px;
      color: var(--text);
      line-height: 1.55;
      word-break: break-all;
    }
    .copy-mini {
      position: absolute;
      top: 8px;
      right: 8px;
      border: 1px solid var(--line-strong);
      background: var(--surface-2);
      color: var(--text);
      font-family: var(--mono);
      font-size: 10.5px;
      font-weight: 500;
      padding: 4px 9px;
      border-radius: 6px;
      cursor: pointer;
    }
    .copy-mini:hover {
      background: var(--surface-3);
    }
    .mcp-tabs {
      display: flex;
      gap: 5px;
      flex-wrap: wrap;
      margin-bottom: 8px;
    }
    .mcp-tabs button {
      border: 1px solid var(--line);
      background: transparent;
      color: var(--text-2);
      font-family: var(--font);
      font-size: 11.5px;
      font-weight: 500;
      padding: 4px 9px;
      border-radius: 7px;
      cursor: pointer;
    }
    .mcp-tabs button.active {
      background: var(--surface-2);
      color: var(--text);
      border-color: var(--line-strong);
    }
    .mcp-shell-bar {
      display: flex;
      align-items: center;
      justify-content: space-between;
      gap: 8px;
      flex-wrap: wrap;
      margin-bottom: 6px;
    }
    .mcp-shell-label {
      font-size: 11px;
      color: var(--text-3);
      font-family: var(--mono);
    }
    .mcp-shell-tabs {
      display: flex;
      gap: 4px;
    }
    .mcp-shell-tabs button {
      border: 1px solid var(--line);
      background: transparent;
      color: var(--text-2);
      font-family: var(--mono);
      font-size: 11px;
      padding: 2px 8px;
      border-radius: 6px;
      cursor: pointer;
    }
    .mcp-shell-tabs button.active {
      background: var(--surface-2);
      color: var(--text);
      border-color: var(--line-strong);
    }
    .code-box {
      position: relative;
      background: var(--bg);
      border: 1px solid var(--line);
      border-radius: 10px;
      padding: 10px 68px 10px 12px;
      font-family: var(--mono);
      font-size: 11.5px;
      color: var(--text-2);
      line-height: 1.5;
    }
    .code-box pre {
      margin: 0;
      font-family: inherit;
      white-space: pre-wrap;
      word-break: break-all;
    }
    .sheet-foot {
      margin-top: 14px;
      padding-top: 12px;
      border-top: 1px solid var(--line);
      display: flex;
      align-items: center;
      justify-content: space-between;
      gap: 8px;
      font-size: 11.5px;
      color: var(--text-3);
    }
    .link-btn {
      border: 0;
      background: transparent;
      color: var(--link);
      font-family: var(--font);
      font-size: 11.5px;
      cursor: pointer;
      text-decoration: underline;
      text-underline-offset: 3px;
    }
    .qr-panel {
      margin-top: 10px;
      padding: 12px;
      border-radius: 10px;
      background: var(--bg);
      border: 1px solid var(--line);
      font-size: 12px;
      color: var(--text-2);
    }
    @media (max-width: 860px) {
      .topbar-in { flex-wrap: wrap; padding: 7px 14px; }
      .top-right-group { width: 100%; justify-content: space-between; }
    }
    @media (max-width: 640px) {
      .guest-col { padding: 18px 14px 120px; }
      .search-wrap { max-width: none; width: 100%; }
      .top-right-group { flex-wrap: wrap; gap: 6px; }
      .shield-badge { display: none; }
    }
  </style>
</head>
<body data-share-url="${shareAttr}">
  <header class="topbar">
    <div class="topbar-in">
      <div class="brand-row">
        <span class="status-pill" id="g-status-pill">
          <span class="dot pulse" id="g-dot"></span>
          <span id="g-status-text">LIVE</span>
        </span>
        <span class="session-title-bar" id="g-session-eyebrow">peekfeed</span>
        <span class="freshness-pill hidden" id="g-freshness-pill">
          <span class="freshness-dot" aria-hidden="true"></span>
          <span id="g-freshness-label">Live</span>
        </span>
        <span class="meta-sep-bar">·</span>
        <span class="meta-mono" id="g-meta">read-only</span>
        <span class="shield-badge" title="シークレット・個人情報・ローカルパスは送信前に自動マスク保護中です">🛡 自動マスク</span>
      </div>
      <div class="top-right-group">
        <div class="view-tabs hidden" id="g-view-tabs" role="tablist" aria-label="表示切替">
          <button type="button" class="view-tab active" role="tab" aria-selected="true" data-guest-view="all">
            すべて<span class="tab-count" data-count-for="all">0</span>
          </button>
          <button type="button" class="view-tab" role="tab" aria-selected="false" data-guest-view="chat_only">
            会話のみ<span class="tab-count" data-count-for="chat_only">0</span>
          </button>
          <button type="button" class="view-tab" role="tab" aria-selected="false" data-guest-view="activity_only">
            ログのみ<span class="tab-count" data-count-for="activity_only">0</span>
          </button>
        </div>
        <div class="top-actions">
          <button class="btn-agent hidden" id="btn-copy-agent" type="button" title="自分のAgentに渡すプロンプトをコピー（Agentにはホスト許可範囲のフルストリームが渡されます）">Agent用にコピー</button>
          <button class="btn-agent-secondary hidden" id="btn-copy-agent-cmd" type="button" title="Windows cmd.exe 向けの MCP 接続コマンドをコピー">cmd.exe用にコピー</button>
          <button class="btn-agent-secondary hidden" id="btn-open-agent" type="button" title="MCP / CLI の詳細接続方法を開く">MCP</button>
        </div>
      </div>
    </div>
  </header>

  <main class="col guest-col">
    <section id="knock-view" class="knock-card hidden">
      <h1>セッションを見るにはノックが必要です</h1>
      <p>ホストが承認するまで内容は一切送信されません。通されるとそのまま閲覧＆自分のAgentへ接続できます。</p>
      <input class="knock-input" id="inp-name" placeholder="ニックネーム（任意）" />
      <button class="knock-btn" id="btn-knock" type="button">ノックを送る</button>
      <div class="knock-status" id="knock-msg"></div>
    </section>

    <article id="live-view" class="hidden">
      <div class="thread-head" id="g-toolbar">
        <div class="thread-head-top">
          <h1 class="goal" id="g-goal">読み込み中...</h1>
          <span class="thread-ttl-note" id="g-ttl-eyebrow"></span>
        </div>
        <div class="utility-row">
          <div class="search-wrap">
            <input id="g-search" class="search-input" type="search" placeholder="検索..." aria-label="イベント検索" />
            <span id="g-search-meta" class="search-meta hidden"></span>
            <button id="g-search-clear" class="search-clear hidden" type="button" aria-label="検索をクリア">×</button>
          </div>
          <button type="button" id="g-files-toggle" class="files-toggle hidden" aria-expanded="false">0 files ▸</button>
        </div>
        <div id="g-view-hint" class="view-hint-bar hidden">
          <span id="g-view-hint-text"></span>
          <span class="view-hint-sub">Agentにはホスト許可範囲のフルストリームが渡されます</span>
        </div>
        <div class="files-drawer hidden" id="g-files-drawer">
          <div class="files" id="g-files" aria-label="アクティブファイルで絞り込み"></div>
        </div>
      </div>

      <div class="feed" id="g-feed"></div>
      <div class="live-wait" id="g-wait">
        <span class="live-wait-dot"></span><span>次の更新を待機中</span><span class="cursor"></span>
      </div>
    </article>
  </main>

  <button type="button" id="btn-jump-latest" class="jump-pill hidden">↓ 新着 0 件</button>

  <div class="sheet-backdrop hidden" id="agent-sheet">
    <div class="sheet">
      <div class="sheet-head">
        <h2>自分のエージェントに渡す（Read-Only）</h2>
        <button class="x-btn" id="btn-close-agent" type="button">×</button>
      </div>
      <div class="sheet-note">画面の表示切替に関わらず、Agentにはホストが許可した範囲のフルストリームが渡されます。</div>

      <div class="sheet-label">いちばん簡単 · 自分のAgentにそのまま貼るだけ</div>
      <div class="prompt-box">
        <button class="copy-mini" id="copy-prompt" type="button">Copy</button>
        <div id="agent-prompt-text"></div>
      </div>

      <div class="sheet-label">ライブ追従する · Read-Only MCP / CLI</div>
      <div class="mcp-tabs">
        <button class="active" data-tab="claude" type="button">Claude Code</button>
        <button data-tab="codex" type="button">Codex CLI</button>
        <button data-tab="cursor" type="button">HTTP MCP</button>
        <button data-tab="cli" type="button">CLI Watch</button>
      </div>
      <div class="mcp-shell-bar hidden" id="mcp-shell-bar">
        <span class="mcp-shell-label" id="mcp-shell-label"></span>
        <div class="mcp-shell-tabs" id="mcp-shell-tabs">
          <button class="active" data-shell="powershell" type="button">PowerShell</button>
          <button data-shell="cmd" type="button">cmd.exe</button>
        </div>
      </div>
      <div class="code-box">
        <button class="copy-mini" id="copy-cmd" type="button">Copy</button>
        <pre id="mcp-cmd-text"></pre>
      </div>

      <div class="qr-panel hidden" id="qr-panel">
        <div style="color:var(--text);font-weight:500;margin-bottom:4px;">別端末用リンク（QRは必須ではありません）</div>
        <div class="meta-mono" id="qr-url" style="word-break:break-all;color:var(--text-2);"></div>
      </div>

      <div class="sheet-foot">
        <span>相手の操作・クォータ消費は一切ありません</span>
        <button class="link-btn" id="btn-qr" type="button">共有URLを個別表示</button>
      </div>
    </div>
  </div>

  <script>
${BROWSER_MARKDOWN_SCRIPT}
${SHARED_VIEWER_JS}
    function normalizeShareBaseUrl(raw) {
      const input = String(raw || location.origin);
      try {
        const parsed = new URL(input, location.origin);
        const isBareRoot = !parsed.search && !parsed.hash && parsed.pathname === "/";
        const pathPart = isBareRoot ? "" : parsed.pathname;
        return parsed.origin + pathPart + parsed.search + parsed.hash;
      } catch {
        return input;
      }
    }

    const baseUrl = normalizeShareBaseUrl(document.body.dataset.shareUrl || location.origin);
    let guestId = null;
    let guestToken = null;
    let admissionMode = "manual";
    let streamState = "active";
    let expiresAtMs = null;
    let activeTab = "claude";
    let disclosureLevel = "activity_plus_chat";
    let allowedGuestViews = ["all", "chat_only", "activity_only"];
    let guestView = "all";
    let searchQuery = "";
    let selectedFileFilter = null;
    let activeFilesList = [];
    let filesDrawerOpen = false;
    let unreadCount = 0;
    let lastDisclosureLevel = null;
    let lastDisclosureSignature = null;
    let observedDisclosureRevision = null;
    let reconciledDisclosureRevision = null;
    let reconciledStatusRevision = null;
    let disclosureResyncRequired = false;
    let disclosureResyncPending = false;
    let disclosureResyncInFlight = false;
    let hasReceivedSseDisclosure = false;
    let syncEpoch = 0;
    let activeResyncLiveBuffer = null;
    let activeResyncEpoch = -1;
    let activeResyncAbortController = null;
    let disclosureResyncRetryTimer = null;
    let sseReconnectTimer = null;
    const MAX_DISCLOSURE_RESYNC_RETRIES = 5;
    const DISCLOSURE_RESYNC_FETCH_TIMEOUT_MS = 10000;
    const MAX_RESYNC_LIVE_BUFFER_EVENTS = 1000;
    const MAX_RESYNC_LIVE_BUFFER_BYTES = 2 * 1024 * 1024;
    let initialBacklogSettled = false;
    let liveStarted = false;
    let maxSeenSeq = 0;
    let lastStatusTitle = null;
    let lastStatusGoal = null;
    let lastStatusGoalSeq = null;
    let lastStatusLatestSeq = null;
    let sseOpenedAt = 0;
    let lastSseMessageAt = 0;
    let sseErrored = false;
    let pollInFlight = false;
    let fallbackPollTimer = null;
    let ttlTimer = null;
    let statusRefreshTimer = null;
    let statusRefreshInFlight = false;
    let statusRefreshQueued = false;
    let lastStatusRefreshAt = 0;
    let activeEventSource = null;

    const received = [];
    const byEventId = new Map();
    const seenNoIdSeqs = new Set();
    const expandedBursts = new Set();
    const expandedDiffs = new Set();
    const expandedSubagents = new Set();

    function getMaxSeq() {
      return maxSeenSeq;
    }

    function isNearBottom() {
      const doc = document.documentElement;
      const remaining = doc.scrollHeight - (window.scrollY + window.innerHeight);
      return remaining <= 120;
    }

    function updateJumpPill() {
      const btn = document.getElementById("btn-jump-latest");
      if (unreadCount > 0) {
        btn.textContent = "↓ 新着 " + unreadCount + " 件";
        btn.classList.remove("hidden");
      } else {
        btn.classList.add("hidden");
      }
    }

    function scrollToLatest(smooth) {
      unreadCount = 0;
      updateJumpPill();
      window.scrollTo({
        top: document.documentElement.scrollHeight,
        behavior: smooth ? "smooth" : "auto",
      });
    }

    window.addEventListener("scroll", () => {
      if (unreadCount > 0 && isNearBottom()) {
        unreadCount = 0;
        updateJumpPill();
      }
    }, { passive: true });

    document.getElementById("btn-jump-latest").addEventListener("click", () => {
      scrollToLatest(true);
    });

    function clearDisclosureResyncRetry() {
      if (disclosureResyncRetryTimer !== null) {
        clearTimeout(disclosureResyncRetryTimer);
        disclosureResyncRetryTimer = null;
      }
    }

    function clearSseReconnectTimer() {
      if (sseReconnectTimer !== null) {
        clearTimeout(sseReconnectTimer);
        sseReconnectTimer = null;
      }
    }

    function abortActiveResync() {
      if (activeResyncAbortController) {
        const ctrl = activeResyncAbortController;
        activeResyncAbortController = null;
        try { ctrl.abort(); } catch {}
      }
      activeResyncLiveBuffer = null;
      activeResyncEpoch = -1;
    }

    function stopLiveBackgroundTasks() {
      clearDisclosureResyncRetry();
      clearSseReconnectTimer();
      abortActiveResync();
      if (fallbackPollTimer !== null) {
        clearInterval(fallbackPollTimer);
        fallbackPollTimer = null;
      }
      if (ttlTimer !== null) {
        clearInterval(ttlTimer);
        ttlTimer = null;
      }
      if (statusRefreshTimer !== null) {
        clearTimeout(statusRefreshTimer);
        statusRefreshTimer = null;
      }
      if (activeEventSource) {
        try { activeEventSource.close(); } catch {}
        activeEventSource = null;
      }
    }

    window.addEventListener("pagehide", stopLiveBackgroundTasks);
    window.addEventListener("beforeunload", stopLiveBackgroundTasks);
    window.addEventListener("pageshow", (event) => {
      const isPersisted = Boolean(event && event.persisted);
      if (!liveStarted || streamState !== "active" || !guestToken) return;
      if (!isPersisted && activeEventSource) return;
      const nextEpoch = ++syncEpoch;
      pruneClientStateForDisclosure(disclosureLevel, { failClosedRevocable: true });
      hasReceivedSseDisclosure = false;
      startTtlTimer();
      startFallbackPollTimer();
      connectSse();
      void resyncAfterDisclosureChange(nextEpoch, 0);
    });

    function setHeaderState(state) {
      streamState = state || "stopped";
      const isActive = streamState === "active";
      document.getElementById("g-dot").className = isActive ? "dot pulse" : "dot stopped";
      document.getElementById("g-status-pill").className = isActive ? "status-pill" : "status-pill stopped";
      document.getElementById("g-status-text").textContent =
        streamState === "active" ? "LIVE" : streamState === "expired" ? "EXPIRED" : "STOPPED";
      const copyAgentBtn = document.getElementById("btn-copy-agent");
      if (copyAgentBtn) copyAgentBtn.disabled = !isActive;
      const copyAgentCmdBtn = document.getElementById("btn-copy-agent-cmd");
      if (copyAgentCmdBtn) copyAgentCmdBtn.disabled = !isActive;
      if (typeof syncGuestCopyButtons === "function") {
        syncGuestCopyButtons();
      }
      if (!isActive) {
        stopLiveBackgroundTasks();
      }
    }

    function updateTtlDisplay() {
      if (expiresAtMs == null) return;
      const remMs = Math.max(0, expiresAtMs - Date.now());
      const remLabel = remMs === 0 && streamState === "active" ? "0s" : fmtRem(remMs);
      document.getElementById("g-meta").textContent = "read-only · " + remLabel;
      document.getElementById("g-ttl-eyebrow").textContent =
        streamState === "expired" ? "期限終了" : "残り " + remLabel;
    }

    function applyLifetimeSnapshot(st) {
      if (typeof st.remainingMs === "number") {
        expiresAtMs = Date.now() + st.remainingMs;
      } else if (typeof st.expiresAt === "number") {
        expiresAtMs = st.expiresAt;
      }
      if (st.state === "expired" || st.state === "stopped") {
        setHeaderState(st.state);
        document.getElementById("g-wait").textContent =
          st.state === "expired" ? "共有期限が終了しました" : "共有が終了しました";
      }
      updateTtlDisplay();
    }

    function getAdvertisedMountPath() {
      const rawAdvertised = document.body && document.body.dataset ? document.body.dataset.shareUrl : "";
      if (!rawAdvertised) return "";
      try {
        return new URL(rawAdvertised, location.origin).pathname.replace(/\\/+$/, "");
      } catch {
        return "";
      }
    }

    function buildGuestRuntimeUrl(endpointPath, extraParams) {
      const runtimeHref =
        typeof window !== "undefined" && window.location && window.location.href
          ? window.location.href
          : (location.href || location.origin);
      const u = new URL(runtimeHref);
      let mountPath = u.pathname.replace(/\\/+$/, "");
      const advertisedMount = getAdvertisedMountPath();
      if (
        mountPath &&
        mountPath !== advertisedMount &&
        (mountPath === "/guest" ||
          mountPath === "/live" ||
          mountPath.endsWith("/guest") ||
          mountPath.endsWith("/live"))
      ) {
        mountPath = mountPath.replace(/\\/(?:guest|live)$/, "");
      }
      const ep = splitEndpointPathAndQuery(endpointPath);
      const parsedEndpoint = new URL(ep.rawPath, "http://peekfeed.invalid");
      const target = new URL(u.origin);
      target.pathname = mountPath + parsedEndpoint.pathname;
      const rawBaseQuery = u.search.startsWith("?") ? u.search.slice(1) : "";
      const stripBaseKeys = isStreamEventsPath(parsedEndpoint.pathname)
        ? getStreamEventsOwnedQueryKeys()
        : null;
      target.search = mergeRawQuery(rawBaseQuery, ep.rawQuery, extraParams, stripBaseKeys);
      target.hash = "";
      return target.toString();
    }

    function buildGuestShareEndpointUrl(endpointPath, extraParams) {
      const ep = splitEndpointPathAndQuery(endpointPath);
      const rawBase = document.body.dataset.shareUrl || location.origin;
      try {
        const parsed = new URL(rawBase, location.origin);
        const parsedEp = new URL(ep.rawPath, "http://peekfeed.invalid");
        const basePath = parsed.pathname.replace(/\\/+$/, "");
        const target = new URL(parsed.origin);
        target.pathname = basePath + parsedEp.pathname;
        const rawBaseQuery = parsed.search.startsWith("?") ? parsed.search.slice(1) : "";
        const stripBaseKeys = isStreamEventsPath(parsedEp.pathname)
          ? getStreamEventsOwnedQueryKeys()
          : null;
        target.search = mergeRawQuery(rawBaseQuery, ep.rawQuery, extraParams, stripBaseKeys);
        target.hash = "";
        return target.toString();
      } catch {
        const fallback = baseUrl + ep.rawPath;
        const merged = mergeRawQuery("", ep.rawQuery, extraParams, null);
        return merged ? fallback + merged : fallback;
      }
    }

    function getStreamEventsOwnedQueryKeys() {
      return ["afterSeq", "limit", "waitMs"];
    }

    function isStreamEventsPath(pathname) {
      return pathname === "/api/stream/events" || pathname.endsWith("/api/stream/events");
    }

    function decodeRawQueryKey(rawSegment) {
      if (!rawSegment) return undefined;
      const eqIdx = rawSegment.indexOf("=");
      const rawKey = eqIdx === -1 ? rawSegment : rawSegment.slice(0, eqIdx);
      if (rawKey.length === 0) return "";
      const parsedKey = new URLSearchParams("?" + rawKey).keys().next().value;
      return parsedKey ?? "";
    }

    function deleteRawQueryKey(segments, key) {
      for (let i = segments.length - 1; i >= 0; i -= 1) {
        if (decodeRawQueryKey(segments[i]) === key) {
          segments.splice(i, 1);
        }
      }
    }

    function setRawQuerySegment(segments, key, encodedSegment) {
      let replaced = false;
      for (let i = 0; i < segments.length; i += 1) {
        if (decodeRawQueryKey(segments[i]) === key) {
          if (!replaced) {
            segments[i] = encodedSegment;
            replaced = true;
          } else {
            segments.splice(i, 1);
            i -= 1;
          }
        }
      }
      if (!replaced) {
        segments.push(encodedSegment);
      }
    }

    function mergeRawQuery(rawBaseQuery, rawEndpointQuery, extraParams, stripBaseKeys) {
      const hasExtra = Boolean(extraParams) && Object.keys(extraParams).length > 0;
      const hasStrip = Boolean(stripBaseKeys && stripBaseKeys.length > 0 && rawBaseQuery.length > 0);
      if (!rawEndpointQuery && !hasExtra && !hasStrip) {
        return rawBaseQuery ? "?" + rawBaseQuery : "";
      }
      const segments = rawBaseQuery ? rawBaseQuery.split("&") : [];
      const suppliedKeys = new Set();
      if (rawEndpointQuery) {
        const epSegs = rawEndpointQuery.split("&");
        const epKeys = new Set();
        for (let i = 0; i < epSegs.length; i += 1) {
          const rawSeg = epSegs[i];
          if (!rawSeg) continue;
          const key = decodeRawQueryKey(rawSeg);
          if (key !== undefined) {
            epKeys.add(key);
            suppliedKeys.add(key);
          }
        }
        if (epKeys.size > 0) {
          for (let i = segments.length - 1; i >= 0; i -= 1) {
            const key = decodeRawQueryKey(segments[i]);
            if (key !== undefined && epKeys.has(key)) {
              segments.splice(i, 1);
            }
          }
        }
        for (let i = 0; i < epSegs.length; i += 1) {
          const rawSeg = epSegs[i];
          if (!rawSeg) continue;
          segments.push(rawSeg);
        }
      }
      if (extraParams) {
        for (const [k, v] of Object.entries(extraParams)) {
          if (v === undefined || v === null) {
            deleteRawQueryKey(segments, k);
          } else {
            suppliedKeys.add(k);
            const encoded = new URLSearchParams([[k, String(v)]]).toString();
            setRawQuerySegment(segments, k, encoded);
          }
        }
      }
      if (hasStrip) {
        for (let i = 0; i < stripBaseKeys.length; i += 1) {
          if (!suppliedKeys.has(stripBaseKeys[i])) {
            deleteRawQueryKey(segments, stripBaseKeys[i]);
          }
        }
      }
      return segments.length > 0 ? "?" + segments.join("&") : "";
    }

    function splitEndpointPathAndQuery(endpointPath) {
      const rawEndpoint = String(endpointPath || "");
      const normalizedEndpoint = rawEndpoint.startsWith("/") ? rawEndpoint : "/" + rawEndpoint;
      const safeEndpoint = "/" + normalizedEndpoint.replace(/^\\/+/, "");
      const hashIdx = safeEndpoint.indexOf("#");
      const withoutHash = hashIdx === -1 ? safeEndpoint : safeEndpoint.slice(0, hashIdx);
      const qIdx = withoutHash.indexOf("?");
      return {
        rawPath: qIdx === -1 ? withoutHash : withoutHash.slice(0, qIdx),
        rawQuery: qIdx === -1 ? "" : withoutHash.slice(qIdx + 1),
      };
    }

    function isCrossShellSafeArg(arg) {
      const s = String(arg);
      return s.length > 0 && /^[A-Za-z0-9._:/-][A-Za-z0-9._~:/@-]*$/.test(s);
    }

    function isWindowsClient() {
      if (typeof navigator === "undefined" || !navigator) return false;
      const plat =
        (navigator.userAgentData && typeof navigator.userAgentData.platform === "string"
          ? navigator.userAgentData.platform
          : "") ||
        (typeof navigator.platform === "string" ? navigator.platform : "") ||
        (typeof navigator.userAgent === "string" ? navigator.userAgent : "");
      return /win/i.test(plat);
    }

    function shellQuotePosix(arg) {
      const s = String(arg);
      if (isCrossShellSafeArg(s)) return s;
      return "'" + s.replace(/'/g, "'\\\\''") + "'";
    }

    const POWERSHELL_SINGLE_QUOTE_RE = /['\\u2018\\u2019\\u201a\\u201b]/g;
    const POWERSHELL_NATIVE_UNSAFE_RE = /["\\r\\n\\0]/;
    const POWERSHELL_WHITESPACE_TRAILING_BS_RE = /\\s[\\s\\S]*\\\\$/;
    const DOUBLE_QUOTE_WIN_DUAL_SAFE_RE = /^[^"$\`%!\\\\\\r\\n\\0\\u201c\\u201d\\u201e\\u201f]+$/;

    function canShellQuotePowerShell(arg) {
      const s = String(arg);
      return (
        s.length > 0 &&
        !POWERSHELL_NATIVE_UNSAFE_RE.test(s) &&
        !POWERSHELL_WHITESPACE_TRAILING_BS_RE.test(s)
      );
    }

    function shellQuotePowerShell(arg) {
      const s = String(arg);
      if (isCrossShellSafeArg(s)) return s;
      if (!canShellQuotePowerShell(s)) {
        throw new Error("Argument cannot be safely quoted for PowerShell native commands");
      }
      return "'" + s.replace(POWERSHELL_SINGLE_QUOTE_RE, (q) => q + q) + "'";
    }

    function canShellQuoteCmd(arg) {
      const s = String(arg);
      return s.length > 0 && !/["!\\r\\n\\0]/.test(s);
    }

    function wrapCmdDoubleQuotedSegment(segment) {
      if (!segment) return '""';
      return '"' + segment.replace(/\\\\+$/g, (m) => m + m) + '"';
    }

    function shellQuoteCmd(arg) {
      const s = String(arg);
      if (isCrossShellSafeArg(s)) return s;
      if (!canShellQuoteCmd(s)) {
        throw new Error("Argument cannot be safely quoted for cmd.exe");
      }
      if (!s.includes("%")) {
        return wrapCmdDoubleQuotedSegment(s);
      }
      const parts = s.split("%");
      const out = [];
      for (let i = 0; i < parts.length; i += 1) {
        const part = parts[i];
        const isEdge = i === 0 || i === parts.length - 1;
        if (part.length > 0 || !isEdge) {
          out.push(wrapCmdDoubleQuotedSegment(part));
        }
        if (i < parts.length - 1) {
          out.push("%");
        }
      }
      return out.join("");
    }

    function isWindowsDualShellSafeArg(arg) {
      const s = String(arg);
      return isCrossShellSafeArg(s) || DOUBLE_QUOTE_WIN_DUAL_SAFE_RE.test(s);
    }

    function shellQuoteWindows(arg) {
      const s = String(arg);
      if (isCrossShellSafeArg(s)) return s;
      if (DOUBLE_QUOTE_WIN_DUAL_SAFE_RE.test(s)) {
        return '"' + s + '"';
      }
      return shellQuotePowerShell(s);
    }

    function shellQuote(arg) {
      return isWindowsClient() ? shellQuoteWindows(arg) : shellQuotePosix(arg);
    }

    let activeWindowsShell = "powershell";

    function getGuestAgentCopyMeta(preferredShell) {
      if (streamState !== "active") {
        return { text: "", shell: null, buttonLabel: "Agent用にコピー", showCmdButton: false };
      }
      if (admissionMode === "auto") {
        return {
          text: "この共有セッションを読んで今の作業状況を教えて: " + buildGuestShareEndpointUrl("/context.md"),
          shell: null,
          buttonLabel: "Agent用にコピー",
          showCmdButton: false,
        };
      }
      if (!isWindowsClient()) {
        return {
          text: "bun run src/cli.ts mcp " + shellQuotePosix(baseUrl),
          shell: isCrossShellSafeArg(baseUrl) ? "any" : "posix",
          buttonLabel: "Agent用にコピー",
          showCmdButton: false,
        };
      }
      if (isWindowsDualShellSafeArg(baseUrl)) {
        return {
          text: "bun run src/cli.ts mcp " + shellQuoteWindows(baseUrl),
          shell: isCrossShellSafeArg(baseUrl) ? "any" : "windows",
          buttonLabel: "Agent用にコピー",
          showCmdButton: false,
        };
      }
      const psSupported = canShellQuotePowerShell(baseUrl);
      const cmdSupported = canShellQuoteCmd(baseUrl);
      if (!psSupported && !cmdSupported) {
        return {
          text: "",
          shell: null,
          buttonLabel: "Agent用にコピー不可 (手動設定)",
          showCmdButton: false,
          unsupportedReason: "windows_shell_unsafe",
        };
      }
      const targetShell =
        preferredShell === "cmd" && cmdSupported
          ? "cmd"
          : psSupported
            ? "powershell"
            : "cmd";
      if (targetShell === "cmd") {
        return {
          text: "bun run src/cli.ts mcp " + shellQuoteCmd(baseUrl),
          shell: "cmd",
          buttonLabel: "cmd.exe用にコピー",
          showCmdButton: psSupported && cmdSupported,
        };
      }
      return {
        text: "bun run src/cli.ts mcp " + shellQuotePowerShell(baseUrl),
        shell: "powershell",
        buttonLabel: "Agent用にコピー (PowerShell)",
        showCmdButton: cmdSupported,
      };
    }

    function buildGuestAgentCopyText(preferredShell) {
      return getGuestAgentCopyMeta(preferredShell).text;
    }

    function syncGuestCopyButtons() {
      const meta = getGuestAgentCopyMeta("powershell");
      const copyBtn = document.getElementById("btn-copy" + "-agent");
      if (copyBtn) {
        copyBtn.textContent = meta.buttonLabel;
      }
      const cmdBtn = document.getElementById("btn-copy-agent-cmd");
      if (cmdBtn && cmdBtn.classList && typeof cmdBtn.classList.toggle === "function") {
        const isLiveShown = Boolean(
          copyBtn &&
            copyBtn.classList &&
            (typeof copyBtn.classList.contains === "function"
              ? !copyBtn.classList.contains("hidden")
              : typeof liveStarted !== "undefined" && liveStarted),
        );
        cmdBtn.classList.toggle("hidden", !(isLiveShown && meta.showCmdButton));
      }
    }

    function updateAgentSheet() {
      const ctxUrl = admissionMode === "auto"
        ? buildGuestShareEndpointUrl("/context.md")
        : buildGuestShareEndpointUrl("/context.md", { token: guestToken || "" });
      document.getElementById("agent-prompt-text").textContent =
        "この共有セッションを読んで今の作業状況を教えて: " + ctxUrl;
      document.getElementById("qr-url").textContent = baseUrl;

      const isWin = isWindowsClient();
      const usesToken = activeTab === "claude" || activeTab === "codex";
      const argsToQuote = usesToken && guestToken ? [baseUrl, guestToken] : [baseUrl];
      const dualSafeWin = argsToQuote.every((a) => isWindowsDualShellSafeArg(a));
      const psSafeWin = argsToQuote.every((a) => canShellQuotePowerShell(a));
      const cmdSafeWin = argsToQuote.every((a) => canShellQuoteCmd(a));
      const needsWinShellChoice = isWin && activeTab !== "cursor" && !dualSafeWin;
      const winShellUnsupported = needsWinShellChoice && !psSafeWin && !cmdSafeWin;
      if (needsWinShellChoice && !cmdSafeWin && activeWindowsShell === "cmd") {
        activeWindowsShell = "powershell";
      }
      if (needsWinShellChoice && !psSafeWin && cmdSafeWin && activeWindowsShell === "powershell") {
        activeWindowsShell = "cmd";
      }

      const cursorCmd =
        "POST " + buildGuestShareEndpointUrl("/mcp") + "\\nAuthorization: Bearer " + (guestToken || "<token>");
      let cmdText = cursorCmd;
      if (activeTab !== "cursor") {
        if (winShellUnsupported) {
          const fallbackLines = [
            "# Windows PowerShell / cmd.exe cannot safely quote this URL or token without mutating native arguments.",
            "# Configure manually (or use the HTTP/Bearer tab) with these exact values:",
            "URL: " + baseUrl,
          ];
          if (usesToken && guestToken) {
            fallbackLines.push("Token: " + guestToken);
          }
          cmdText = fallbackLines.join("\\n");
        } else {
          const quoteFn = !isWin
            ? shellQuotePosix
            : dualSafeWin
              ? shellQuoteWindows
              : activeWindowsShell === "cmd"
                ? shellQuoteCmd
                : shellQuotePowerShell;
          const quotedBaseUrl = quoteFn(baseUrl);
          const tokenFlag = usesToken && guestToken ? " --token " + quoteFn(guestToken) : "";
          const cmds = {
            claude: "claude mcp add peekfeed -- bun run src/cli.ts mcp " + quotedBaseUrl + tokenFlag,
            codex: "codex mcp add peekfeed -- bun run src/cli.ts mcp " + quotedBaseUrl + tokenFlag,
            cli: "bun run src/cli.ts watch " + quotedBaseUrl + " --json"
          };
          cmdText = cmds[activeTab];
        }
      }
      document.getElementById("mcp-cmd-text").textContent = cmdText;
      const copyCmdBtn = document.getElementById("copy-cmd");
      if (copyCmdBtn) {
        copyCmdBtn.disabled = winShellUnsupported;
      }

      const shellBar = document.getElementById("mcp-shell-bar");
      const shellLabel = document.getElementById("mcp-shell-label");
      if (shellBar && shellBar.classList) {
        shellBar.classList.toggle("hidden", !needsWinShellChoice);
      }
      if (shellLabel) {
        if (needsWinShellChoice) {
          shellLabel.textContent = winShellUnsupported
            ? "Shell: Windowsコマンド生成不可 (手動設定が必要)"
            : activeWindowsShell === "cmd"
              ? (psSafeWin ? "Shell: cmd.exe" : "Shell: cmd.exe (PowerShell不可)")
              : cmdSafeWin
                ? "Shell: PowerShell"
                : "Shell: PowerShell (cmd.exe不可)";
        } else {
          shellLabel.textContent = "";
        }
      }
      document.querySelectorAll("#mcp-shell-tabs button").forEach((b) => {
        if (b.dataset.shell === "cmd" && b.classList) {
          b.classList.toggle("hidden", !cmdSafeWin);
        }
        if (b.dataset.shell === "powershell" && b.classList) {
          b.classList.toggle("hidden", !psSafeWin);
        }
        if (b.classList) {
          b.classList.toggle("active", !winShellUnsupported && b.dataset.shell === activeWindowsShell);
        }
      });
      document.querySelectorAll(".mcp-tabs button").forEach((b) => {
        b.classList.toggle("active", b.dataset.tab === activeTab);
      });
      syncGuestCopyButtons();
    }

    document.getElementById("btn-copy-agent").addEventListener("click", async (e) => {
      const btn = e.currentTarget || e.target;
      const meta = getGuestAgentCopyMeta("powershell");
      if (!meta.text) {
        btn.textContent = meta.unsupportedReason ? "手動設定が必要" : "共有終了済み";
        setTimeout(() => { btn.textContent = getGuestAgentCopyMeta("powershell").buttonLabel; }, 1400);
        return;
      }
      const ok = await copyTextStrict(meta.text);
      btn.textContent = ok ? "コピー済み ✓" : "コピー失敗";
      setTimeout(() => { btn.textContent = getGuestAgentCopyMeta("powershell").buttonLabel; }, 1400);
    });

    const copyAgentCmdEl = document.getElementById("btn-copy-agent-cmd");
    if (copyAgentCmdEl) {
      copyAgentCmdEl.addEventListener("click", async (e) => {
        const btn = e.currentTarget || e.target;
        const meta = getGuestAgentCopyMeta("cmd");
        if (!meta.text || meta.shell !== "cmd") {
          btn.textContent = "共有終了済み";
          setTimeout(() => { btn.textContent = "cmd.exe用にコピー"; }, 1400);
          return;
        }
        const ok = await copyTextStrict(meta.text);
        btn.textContent = ok ? "コピー済み ✓" : "コピー失敗";
        setTimeout(() => { btn.textContent = "cmd.exe用にコピー"; }, 1400);
      });
    }

    document.querySelectorAll("#mcp-shell-tabs button").forEach((b) => {
      b.addEventListener("click", () => {
        activeWindowsShell = b.dataset.shell === "cmd" ? "cmd" : "powershell";
        updateAgentSheet();
      });
    });

    document.querySelectorAll(".mcp-tabs button").forEach((b) => {
      b.addEventListener("click", () => { activeTab = b.dataset.tab; updateAgentSheet(); });
    });
    document.getElementById("btn-open-agent").addEventListener("click", () => {
      updateAgentSheet();
      document.getElementById("agent-sheet").classList.remove("hidden");
    });
    document.getElementById("btn-close-agent").addEventListener("click", () => {
      document.getElementById("agent-sheet").classList.add("hidden");
    });
    document.getElementById("agent-sheet").addEventListener("click", (e) => {
      if (e.target && e.target.id === "agent-sheet") e.target.classList.add("hidden");
    });
    document.getElementById("copy-prompt").addEventListener("click", async (e) => {
      const btn = e.currentTarget || e.target;
      const ok = await copyTextStrict(document.getElementById("agent-prompt-text").textContent || "");
      btn.textContent = ok ? "Copied" : "Failed";
      setTimeout(() => { btn.textContent = "Copy"; }, 1400);
    });
    document.getElementById("copy-cmd").addEventListener("click", async (e) => {
      const btn = e.currentTarget || e.target;
      const ok = await copyTextStrict(document.getElementById("mcp-cmd-text").textContent || "");
      btn.textContent = ok ? "Copied" : "Failed";
      setTimeout(() => { btn.textContent = "Copy"; }, 1400);
    });
    document.getElementById("btn-qr").addEventListener("click", () => {
      document.getElementById("qr-panel").classList.toggle("hidden");
    });

    function restrictionHintForLevel(level) {
      if (level === "chat_only") return "ホスト設定により会話のみ公開中";
      if (level === "activity_only") return "ホスト設定によりログのみ公開中";
      return "";
    }

    function applyAllowedViews(nextAllowed, nextLevel) {
      if (nextLevel) disclosureLevel = nextLevel;
      if (Array.isArray(nextAllowed) && nextAllowed.length > 0) {
        allowedGuestViews = nextAllowed.slice();
      }
      if (!allowedGuestViews.includes(guestView)) {
        guestView = allowedGuestViews[0] || "all";
      }
      syncViewTabs();
    }

    function syncViewTabs() {
      const nonGoal = received.filter((e) => e.kind !== "goal_update");
      const counts = {
        all: nonGoal.length,
        chat_only: nonGoal.filter((e) => e.kind === "chat").length,
        activity_only: nonGoal.filter((e) => e.kind !== "chat").length,
      };
      const hint = restrictionHintForLevel(disclosureLevel);
      document.querySelectorAll("[data-guest-view]").forEach((btn) => {
        const view = btn.getAttribute("data-guest-view");
        const allowed = allowedGuestViews.includes(view);
        btn.disabled = !allowed;
        btn.setAttribute("aria-disabled", allowed ? "false" : "true");
        btn.setAttribute("aria-selected", view === guestView ? "true" : "false");
        btn.classList.toggle("active", view === guestView);
        btn.title = allowed ? "" : (hint || "ホスト設定により制限されています");
        const badge = btn.querySelector("[data-count-for]");
        if (badge) {
          badge.textContent = allowed ? String(counts[view] ?? 0) : "—";
        }
      });
      const hintBar = document.getElementById("g-view-hint");
      const hintText = document.getElementById("g-view-hint-text");
      if (hint && allowedGuestViews.length < 3) {
        hintText.textContent = hint;
        hintBar.classList.remove("hidden");
      } else {
        hintBar.classList.add("hidden");
      }
    }

    document.querySelectorAll("[data-guest-view]").forEach((btn) => {
      btn.addEventListener("click", () => {
        const view = btn.getAttribute("data-guest-view");
        if (!view || !allowedGuestViews.includes(view)) return;
        guestView = view;
        syncViewTabs();
        renderFeed();
      });
    });

    const searchInput = document.getElementById("g-search");
    const searchClear = document.getElementById("g-search-clear");
    searchInput.addEventListener("input", () => {
      searchQuery = searchInput.value.trim();
      searchClear.classList.toggle("hidden", !searchQuery);
      renderFeed();
    });
    searchClear.addEventListener("click", () => {
      searchQuery = "";
      searchInput.value = "";
      searchClear.classList.add("hidden");
      renderFeed();
      searchInput.focus();
    });

    function renderActiveFilesChips() {
      const toggleBtn = document.getElementById("g-files-toggle");
      const drawer = document.getElementById("g-files-drawer");
      const box = document.getElementById("g-files");
      if (selectedFileFilter && !activeFilesList.includes(selectedFileFilter)) {
        selectedFileFilter = null;
      }
      const hasFiles = activeFilesList.length > 0;
      if (!hasFiles) {
        filesDrawerOpen = false;
      }
      toggleBtn.classList.toggle("hidden", !hasFiles);
      drawer.classList.toggle("hidden", !hasFiles || !filesDrawerOpen);
      if (hasFiles) {
        const countLabel = activeFilesList.length + (activeFilesList.length === 1 ? " file" : " files");
        const activeBase = selectedFileFilter ? (splitFilePath(selectedFileFilter).base || selectedFileFilter) : "";
        toggleBtn.textContent = (activeBase ? countLabel + " · " + activeBase : countLabel) + (filesDrawerOpen ? " ▾" : " ▸");
        toggleBtn.setAttribute("aria-expanded", filesDrawerOpen ? "true" : "false");
        toggleBtn.classList.toggle("has-filter", Boolean(selectedFileFilter));
      } else {
        selectedFileFilter = null;
        filesDrawerOpen = false;
        toggleBtn.textContent = "0 files ▸";
        toggleBtn.setAttribute("aria-expanded", "false");
        toggleBtn.classList.remove("has-filter");
      }
      box.innerHTML = activeFilesList.map((f) => {
        const base = splitFilePath(f).base || f;
        const activeCls = selectedFileFilter === f ? " active" : "";
        return '<button type="button" class="file-chip' + activeCls + '" data-file-filter="' + esc(f) + '" title="' + esc(f) + '">' +
          esc(base) + (selectedFileFilter === f ? ' ×' : '') +
        '</button>';
      }).join("");
    }

    document.getElementById("g-files-toggle").addEventListener("click", () => {
      if (activeFilesList.length === 0) return;
      filesDrawerOpen = !filesDrawerOpen;
      renderActiveFilesChips();
    });

    function toggleFileFilter(filePath) {
      selectedFileFilter = selectedFileFilter === filePath ? null : filePath;
      renderActiveFilesChips();
      renderFeed();
    }

    document.getElementById("g-files").addEventListener("click", (e) => {
      const btn = e.target instanceof Element ? e.target.closest("[data-file-filter]") : null;
      if (!btn) return;
      const fp = btn.getAttribute("data-file-filter");
      if (fp) toggleFileFilter(fp);
    });

    function isEventAllowedByDisclosure(ev, level) {
      if (!ev) return false;
      if (level === "chat_only") return ev.kind === "chat" || ev.kind === "goal_update";
      if (level === "activity_only") return ev.kind !== "chat";
      return true;
    }

    function eventMatchesView(ev, view) {
      if (ev.kind === "goal_update") return false;
      if (view === "chat_only") return ev.kind === "chat";
      if (view === "activity_only") return ev.kind === "activity" || ev.kind === "file_change" || ev.kind === "subagent_summary";
      return true;
    }

    function eventMatchesFile(ev, targetFile) {
      if (!targetFile) return true;
      const p = ev.payload || {};
      if (p.filePath === targetFile) return true;
      if (Array.isArray(p.touchedFiles) && p.touchedFiles.includes(targetFile)) return true;
      const base = splitFilePath(targetFile).base;
      const hay = [p.text, p.summary, p.command, p.title, p.diffSummary].filter(Boolean).join(" ");
      if (!hay) return false;
      return hay.indexOf(targetFile) !== -1 || (base && hay.indexOf(base) !== -1);
    }

    function eventMatchesQuery(ev, qLower) {
      if (!qLower) return true;
      const p = ev.payload || {};
      const parts = [];
      if (ev.kind === "chat") {
        parts.push(p.text, p.role, p.speaker && p.speaker.name);
        if (Array.isArray(p.attachments)) {
          p.attachments.forEach((a) => parts.push(a.name, a.summary));
        }
      } else if (ev.kind === "activity") {
        const info = humanizeToolEvent(ev);
        parts.push(p.toolName, info.label, p.summary, p.command, p.filePath, p.diffSummary);
      } else if (ev.kind === "file_change") {
        parts.push(p.filePath, p.changeType, p.diffSummary, p.diffPatch);
      } else if (ev.kind === "subagent_summary") {
        parts.push(p.title, p.summary, p.status);
        if (Array.isArray(p.touchedFiles)) parts.push(p.touchedFiles.join(" "));
      }
      return parts.filter(Boolean).join(" ").toLowerCase().indexOf(qLower) !== -1;
    }

    function sanitizeEventForClientDisclosure(ev, level, failClosedRevocable) {
      if (!ev || !ev.payload) return ev;
      if (ev.kind === "subagent_summary") {
        if (failClosedRevocable) {
          const nextPayload = Object.assign({}, ev.payload);
          delete nextPayload.transcript;
          delete nextPayload.toolLog;
          nextPayload.logsHidden = true;
          return Object.assign({}, ev, { payload: nextPayload });
        }
        if (level === "activity_only" && ev.payload.transcript !== undefined) {
          const nextPayload = Object.assign({}, ev.payload);
          delete nextPayload.transcript;
          return Object.assign({}, ev, { payload: nextPayload });
        }
      } else if (failClosedRevocable && ev.kind === "activity") {
        if (ev.payload.rawStdout !== undefined || ev.payload.rawFileContent !== undefined) {
          const nextPayload = Object.assign({}, ev.payload);
          const suppressed = Array.isArray(nextPayload.suppressedFields)
            ? nextPayload.suppressedFields.slice()
            : [];
          if (nextPayload.rawStdout !== undefined) {
            delete nextPayload.rawStdout;
            if (!suppressed.includes("rawStdout")) suppressed.push("rawStdout");
          }
          if (nextPayload.rawFileContent !== undefined) {
            delete nextPayload.rawFileContent;
            if (!suppressed.includes("rawFileContent")) suppressed.push("rawFileContent");
          }
          nextPayload.suppressedFields = suppressed;
          return Object.assign({}, ev, { payload: nextPayload });
        }
      } else if (failClosedRevocable && ev.kind === "file_change") {
        if (ev.payload.rawFileContent !== undefined) {
          const nextPayload = Object.assign({}, ev.payload);
          delete nextPayload.rawFileContent;
          const suppressed = Array.isArray(nextPayload.suppressedFields)
            ? nextPayload.suppressedFields.slice()
            : [];
          if (!suppressed.includes("rawFileContent")) suppressed.push("rawFileContent");
          nextPayload.suppressedFields = suppressed;
          return Object.assign({}, ev, { payload: nextPayload });
        }
      } else if (failClosedRevocable && ev.kind === "chat" && Array.isArray(ev.payload.attachments)) {
        let changedAtt = false;
        const safeAtts = ev.payload.attachments.map((att) => {
          if (!att || (!att.shared && att.url === undefined)) return att;
          changedAtt = true;
          const copy = Object.assign({}, att, { shared: false });
          delete copy.url;
          return copy;
        });
        if (changedAtt) {
          return Object.assign({}, ev, {
            payload: Object.assign({}, ev.payload, { attachments: safeAtts }),
          });
        }
      }
      return ev;
    }

    function estimateResyncLiveEventBytes(ev, rawText) {
      if (typeof rawText === "string") {
        return Math.max(64, rawText.length * 2);
      }
      try {
        const serialized = JSON.stringify(ev);
        return Math.max(64, serialized ? serialized.length * 2 : 64);
      } catch {
        return 4096;
      }
    }

    function createResyncLiveBuffer(maxCount, maxBytes) {
      return {
        items: [],
        bytes: 0,
        overflowed: false,
        maxCount:
          typeof maxCount === "number" && maxCount > 0
            ? Math.floor(maxCount)
            : MAX_RESYNC_LIVE_BUFFER_EVENTS,
        maxBytes:
          typeof maxBytes === "number" && maxBytes > 0
            ? Math.floor(maxBytes)
            : MAX_RESYNC_LIVE_BUFFER_BYTES,
      };
    }

    function pushResyncLiveBuffer(buf, ev, revision, rawText) {
      if (!buf || buf.overflowed) return false;
      const itemBytes = estimateResyncLiveEventBytes(ev, rawText);
      if (buf.items.length >= buf.maxCount || buf.bytes + itemBytes > buf.maxBytes) {
        buf.overflowed = true;
        buf.items.length = 0;
        buf.bytes = 0;
        return false;
      }
      buf.items.push({ ev, revision });
      buf.bytes += itemBytes;
      return true;
    }

    function createFetchTimeout(timeoutMs, externalSignal) {
      const controller = typeof AbortController === "function" ? new AbortController() : null;
      let timerId = null;
      let timedOut = false;
      let rejectAbort = null;
      const abortPromise = new Promise((_, reject) => {
        rejectAbort = reject;
      });
      abortPromise.catch(() => {});

      const triggerAbort = (reason) => {
        if (controller && !controller.signal.aborted) {
          try {
            controller.abort(reason);
          } catch {
            try { controller.abort(); } catch {}
          }
        }
        if (rejectAbort) {
          const fn = rejectAbort;
          rejectAbort = null;
          fn(reason);
        }
      };

      const onExternalAbort = () => {
        triggerAbort(new Error("Request aborted"));
      };
      if (externalSignal) {
        if (externalSignal.aborted) {
          onExternalAbort();
        } else if (typeof externalSignal.addEventListener === "function") {
          externalSignal.addEventListener("abort", onExternalAbort, { once: true });
        }
      }

      if (typeof timeoutMs === "number" && timeoutMs > 0 && (!controller || !controller.signal.aborted)) {
        timerId = setTimeout(() => {
          timerId = null;
          timedOut = true;
          triggerAbort(new Error("Request timed out"));
        }, timeoutMs);
      }

      return {
        signal: controller ? controller.signal : undefined,
        race(promise) {
          return Promise.race([promise, abortPromise]);
        },
        isTimedOut() {
          return timedOut;
        },
        cleanup() {
          if (timerId !== null) {
            clearTimeout(timerId);
            timerId = null;
          }
          if (externalSignal && typeof externalSignal.removeEventListener === "function") {
            externalSignal.removeEventListener("abort", onExternalAbort);
          }
        },
      };
    }

    function addEventDedup(ev, outcome, opts) {
      if (!ev || !isEventAllowedByDisclosure(ev, disclosureLevel)) return false;
      const safeEv = sanitizeEventForClientDisclosure(ev, disclosureLevel);
      const incomingLatest = eventLatestSeq(safeEv);
      if (incomingLatest != null && incomingLatest > maxSeenSeq) {
        maxSeenSeq = incomingLatest;
      }
      if (activeResyncLiveBuffer && activeResyncEpoch === syncEpoch && !(opts && opts.fromBacklog)) {
        pushResyncLiveBuffer(activeResyncLiveBuffer, safeEv, observedDisclosureRevision);
      }
      const res = upsertEventRecord(received, byEventId, seenNoIdSeqs, safeEv, opts);
      if (outcome) {
        outcome.isNew = res.isNew;
        outcome.updated = res.changed && !res.isNew;
      }
      return res.changed;
    }

    function needsDisclosureReconciliation() {
      if (disclosureResyncRequired || disclosureResyncPending) return true;
      if (
        observedDisclosureRevision !== null &&
        reconciledDisclosureRevision !== null &&
        reconciledDisclosureRevision < observedDisclosureRevision
      ) {
        return true;
      }
      if (
        observedDisclosureRevision !== null &&
        reconciledStatusRevision !== null &&
        reconciledStatusRevision < observedDisclosureRevision
      ) {
        return true;
      }
      return false;
    }

    function ensureDisclosureResyncIfNeeded() {
      if (streamState !== "active" || !guestToken) return false;
      if (!needsDisclosureReconciliation()) return false;
      if (disclosureResyncInFlight || disclosureResyncRetryTimer !== null) return false;
      const nextEpoch = ++syncEpoch;
      void resyncAfterDisclosureChange(nextEpoch, 0);
      return true;
    }

    function findNewestGoalEvent(list) {
      let best = null;
      let bestSeq = -Infinity;
      for (let i = 0; i < list.length; i += 1) {
        const ev = list[i];
        if (
          !ev ||
          ev.kind !== "goal_update" ||
          !ev.payload ||
          typeof ev.payload.goal !== "string" ||
          !ev.payload.goal
        ) {
          continue;
        }
        const seq = eventLatestSeq(ev);
        const rank = seq != null ? seq : -Infinity;
        if (best === null || rank >= bestSeq) {
          best = ev;
          bestSeq = rank;
        }
      }
      return best;
    }

    function resolveDisplayedGoal(opts) {
      const preferReceived = Boolean(opts && opts.preferReceived);
      const newestGoalEv = findNewestGoalEvent(received);
      const newestGoal = newestGoalEv ? newestGoalEv.payload.goal : null;
      const newestGoalSeq = newestGoalEv ? eventLatestSeq(newestGoalEv) : null;

      if (newestGoal) {
        if (!lastStatusGoal) return newestGoal;
        if (newestGoalSeq !== null && lastStatusGoalSeq !== null) {
          if (preferReceived ? newestGoalSeq >= lastStatusGoalSeq : newestGoalSeq > lastStatusGoalSeq) {
            return newestGoal;
          }
          return lastStatusGoal;
        }
        if (preferReceived) {
          return newestGoal;
        }
      }
      return lastStatusGoal;
    }

    function setMetaContent(propertyName, value) {
      if (typeof document.querySelector !== "function") return;
      const el = document.querySelector('meta[property="' + propertyName + '"]');
      if (el && typeof el.setAttribute === "function") {
        el.setAttribute("content", value);
      }
    }

    function updateDocumentMetadata(titleText, descriptionText) {
      const safeTitle = titleText ? ("peekfeed — " + titleText) : "peekfeed — Shared Session";
      const safeDesc = descriptionText || "Read-only live agent session";
      document.title = safeTitle;
      setMetaContent("og:title", safeTitle);
      setMetaContent("og:description", safeDesc);
    }

    function renderDisplayedGoal(opts) {
      if (disclosureResyncPending) return;
      const resolvedGoal = resolveDisplayedGoal(opts);
      const showPlaceholder = Boolean(opts && opts.showPlaceholder);
      if (!resolvedGoal && !showPlaceholder) return;
      const goalEl = document.getElementById("g-goal");
      goalEl.textContent = "";
      goalEl.innerHTML = resolvedGoal ? hl(resolvedGoal) : "セッションを待機中...";
      updateDocumentMetadata(lastStatusTitle, resolvedGoal);
    }

    function pruneClientStateForDisclosure(level, opts) {
      const failClosedRevocable = Boolean(opts && opts.failClosedRevocable);
      if (failClosedRevocable) {
        disclosureResyncPending = true;
        disclosureResyncRequired = true;
        reconciledStatusRevision = null;
        lastStatusTitle = null;
        lastStatusGoal = null;
        lastStatusGoalSeq = null;
        lastStatusLatestSeq = null;
        activeFilesList = [];
        selectedFileFilter = null;
        filesDrawerOpen = false;
        renderActiveFilesChips();
        const goalEl = document.getElementById("g-goal");
        goalEl.innerHTML = "";
        goalEl.textContent = "Refreshing view…";
        const eyebrowEl = document.getElementById("g-session-eyebrow");
        eyebrowEl.innerHTML = "";
        eyebrowEl.textContent = "Refreshing view…";
        eyebrowEl.title = "";
        const freshnessPillEl = document.getElementById("g-freshness-pill");
        const freshnessLabelEl = document.getElementById("g-freshness-label");
        if (freshnessPillEl) {
          freshnessPillEl.className = "freshness-pill hidden";
          freshnessPillEl.title = "";
        }
        if (freshnessLabelEl) {
          freshnessLabelEl.textContent = "";
        }
        updateDocumentMetadata(null, "Read-only live agent session");
        received.length = 0;
        byEventId.clear();
        seenNoIdSeqs.clear();
        unreadCount = 0;
        updateJumpPill();
        syncViewTabs();
        renderFeed();
        return;
      }
      if (level === "chat_only") {
        activeFilesList = [];
        selectedFileFilter = null;
        filesDrawerOpen = false;
        renderActiveFilesChips();
      }
      const prev = received.slice();
      received.length = 0;
      byEventId.clear();
      seenNoIdSeqs.clear();
      let nextMax = 0;
      for (let i = 0; i < prev.length; i += 1) {
        const ev = prev[i];
        if (!isEventAllowedByDisclosure(ev, level)) continue;
        const safeEv = sanitizeEventForClientDisclosure(ev, level, false);
        const evLatest = eventLatestSeq(safeEv);
        if (evLatest != null && evLatest > nextMax) nextMax = evLatest;
        upsertEventRecord(received, byEventId, seenNoIdSeqs, safeEv);
      }
      maxSeenSeq = Math.max(maxSeenSeq, nextMax);
      unreadCount = 0;
      updateJumpPill();
      syncViewTabs();
      renderFeed();
    }

    async function fetchAuthorizedBacklog(activeEpoch, opts) {
      const authoritative = Boolean(opts && opts.authoritative);
      let effectiveLevel = (opts && opts.targetLevel) || disclosureLevel;
      const expectedRevision =
        opts && typeof opts.expectedRevision === "number" ? opts.expectedRevision : null;
      const targetLatestSeq =
        opts &&
        typeof opts.targetLatestSeq === "number" &&
        Number.isFinite(opts.targetLatestSeq) &&
        opts.targetLatestSeq >= 0
          ? Math.floor(opts.targetLatestSeq)
          : null;
      const maxPages =
        opts && typeof opts.maxPages === "number" && opts.maxPages > 0
          ? Math.floor(opts.maxPages)
          : 10000;
      const fetchTimeoutMs =
        opts && typeof opts.timeoutMs === "number" && opts.timeoutMs > 0
          ? opts.timeoutMs
          : DISCLOSURE_RESYNC_FETCH_TIMEOUT_MS;
      const externalSignal = opts && opts.signal ? opts.signal : undefined;
      let cursor = 0;
      const pageLimit = 500;
      let totalAdded = 0;
      let reachedEnd = false;
      let baselineRev = expectedRevision;
      let stagedMaxSeq = 0;
      const stagedReceived = authoritative ? [] : null;
      const stagedById = authoritative ? new Map() : null;
      const stagedSeenNoIdSeqs = authoritative ? new Set() : null;
      const ownsLiveBuffer = authoritative && !(opts && opts.liveBuffer);
      const liveBuffer = authoritative ? ((opts && opts.liveBuffer) || createResyncLiveBuffer()) : null;

      if (ownsLiveBuffer) {
        activeResyncLiveBuffer = liveBuffer;
        activeResyncEpoch = activeEpoch;
      }

      try {
        for (let page = 0; page < maxPages; page += 1) {
          if (liveBuffer && liveBuffer.overflowed) {
            return { aborted: true, totalAdded, overflowed: true };
          }
          const pageTimeout = createFetchTimeout(fetchTimeoutMs, externalSignal);
          let payload;
          try {
            const fetchOpts = { headers: { "Authorization": "Bearer " + guestToken } };
            if (pageTimeout.signal) fetchOpts.signal = pageTimeout.signal;
            const eventsRes = await pageTimeout.race(
              fetch(
                buildGuestRuntimeUrl("/api/stream/events", { afterSeq: cursor, limit: pageLimit, waitMs: undefined }),
                fetchOpts,
              ),
            );
            if (activeEpoch !== syncEpoch) return { aborted: true, totalAdded };
            if (!eventsRes.ok) return { aborted: true, totalAdded, status: eventsRes.status };
            payload = await pageTimeout.race(eventsRes.json());
          } catch {
            return { aborted: true, totalAdded, timedOut: pageTimeout.isTimedOut() };
          } finally {
            pageTimeout.cleanup();
          }
          if (activeEpoch !== syncEpoch) return { aborted: true, totalAdded };
          if (liveBuffer && liveBuffer.overflowed) {
            return { aborted: true, totalAdded, overflowed: true };
          }
          if (typeof payload.disclosureRevision === "number") {
            const pageRev = payload.disclosureRevision;
            if (observedDisclosureRevision !== null && pageRev < observedDisclosureRevision) {
              return { aborted: true, totalAdded, staleRevision: true };
            }
            if (observedDisclosureRevision === null || pageRev > observedDisclosureRevision) {
              observedDisclosureRevision = pageRev;
            }
            if (!authoritative && reconciledStatusRevision !== null && pageRev !== reconciledStatusRevision) {
              return { aborted: true, totalAdded, revisionChanged: true };
            }
            if (baselineRev === null) {
              baselineRev = pageRev;
            } else if (pageRev !== baselineRev) {
              return { aborted: true, totalAdded, revisionChanged: true };
            }
          }
          if (!authoritative && payload.disclosureLevel && lastDisclosureLevel === null) {
            applyAllowedViews(payload.allowedGuestViews, payload.disclosureLevel);
            effectiveLevel = disclosureLevel;
          }
          const freshEvents = Array.isArray(payload.events) ? payload.events : [];
          for (let i = 0; i < freshEvents.length; i += 1) {
            const ev = freshEvents[i];
            if (authoritative) {
              if (!ev || !isEventAllowedByDisclosure(ev, effectiveLevel)) continue;
              const safeEv = sanitizeEventForClientDisclosure(ev, effectiveLevel);
              const incomingLatest = eventLatestSeq(safeEv);
              if (incomingLatest != null && incomingLatest > stagedMaxSeq) {
                stagedMaxSeq = incomingLatest;
              }
              const res = upsertEventRecord(
                stagedReceived,
                stagedById,
                stagedSeenNoIdSeqs,
                safeEv,
                { replaceSameSeq: true },
              );
              if (res.changed) {
                totalAdded += 1;
              }
            } else {
              if (addEventDedup(ev, null, { replaceSameSeq: true, fromBacklog: true })) {
                totalAdded += 1;
              }
            }
          }
          const nextCursor = typeof payload.nextCursor === "number" ? payload.nextCursor : cursor;
          const prevCursor = cursor;
          if (nextCursor > cursor) {
            cursor = nextCursor;
          }
          if (authoritative) {
            if (cursor > stagedMaxSeq) stagedMaxSeq = cursor;
          } else if (cursor > maxSeenSeq) {
            maxSeenSeq = cursor;
          }
          const boundarySeq =
            targetLatestSeq !== null
              ? targetLatestSeq
              : (!authoritative && lastStatusLatestSeq !== null ? lastStatusLatestSeq : null);
          if (
            freshEvents.length === 0 ||
            nextCursor <= prevCursor ||
            (boundarySeq !== null && cursor >= boundarySeq)
          ) {
            reachedEnd = true;
            break;
          }
        }
        if (!reachedEnd) {
          return { aborted: true, totalAdded };
        }
        if (authoritative) {
          if (activeEpoch !== syncEpoch) return { aborted: true, totalAdded };
          if (liveBuffer && liveBuffer.overflowed) {
            return { aborted: true, totalAdded, overflowed: true };
          }
          received.length = 0;
          byEventId.clear();
          seenNoIdSeqs.clear();
          for (let i = 0; i < stagedReceived.length; i += 1) {
            const ev = stagedReceived[i];
            received.push(ev);
            if (ev.id != null && ev.id !== "") {
              byEventId.set(String(ev.id), ev);
            } else {
              const evLatest = eventLatestSeq(ev);
              if (evLatest != null) seenNoIdSeqs.add("s:" + evLatest);
            }
          }
          const bufferedItems = liveBuffer && Array.isArray(liveBuffer.items) ? liveBuffer.items : null;
          if (bufferedItems && bufferedItems.length > 0) {
            const unverifiedBoundarySeq = targetLatestSeq !== null ? targetLatestSeq : cursor;
            for (let i = 0; i < bufferedItems.length; i += 1) {
              const buffered = bufferedItems[i];
              const liveEv = buffered && buffered.ev ? buffered.ev : buffered;
              const liveRev = buffered && typeof buffered.revision === "number" ? buffered.revision : null;
              if (baselineRev !== null && liveRev !== baselineRev) continue;
              const liveLatest = eventLatestSeq(liveEv);
              if (liveLatest == null) continue;
              if (baselineRev === null && liveLatest <= unverifiedBoundarySeq) continue;
              if (!isEventAllowedByDisclosure(liveEv, effectiveLevel)) continue;
              const safeLiveEv = sanitizeEventForClientDisclosure(liveEv, effectiveLevel);
              if (liveLatest > stagedMaxSeq) stagedMaxSeq = liveLatest;
              const liveRes = upsertEventRecord(received, byEventId, seenNoIdSeqs, safeLiveEv);
              if (liveRes.changed) {
                totalAdded += 1;
              }
            }
          }
          maxSeenSeq = stagedMaxSeq;
        }
      } finally {
        if (ownsLiveBuffer && activeResyncLiveBuffer === liveBuffer) {
          activeResyncLiveBuffer = null;
          activeResyncEpoch = -1;
        }
      }

      const newestGoalEv = findNewestGoalEvent(received);
      const latestGoal = newestGoalEv ? newestGoalEv.payload.goal : null;
      if (!authoritative && latestGoal && !disclosureResyncPending) {
        renderDisplayedGoal({ preferReceived: false });
      }
      return { aborted: false, totalAdded, baselineRev, latestGoal };
    }

    async function loadInitialBacklog(epoch) {
      const activeEpoch = typeof epoch === "number" ? epoch : syncEpoch;
      try {
        const result = await fetchAuthorizedBacklog(activeEpoch);
        if (activeEpoch !== syncEpoch) return;
        if (result.aborted) {
          disclosureResyncRequired = true;
          if (result.staleRevision || result.revisionChanged) {
            const nextEpoch = ++syncEpoch;
            pruneClientStateForDisclosure(disclosureLevel, { failClosedRevocable: true });
            void resyncAfterDisclosureChange(nextEpoch, 0);
          }
          return;
        }
        const backlogRev = typeof result.baselineRev === "number" ? result.baselineRev : null;
        if (
          backlogRev !== null &&
          reconciledStatusRevision !== null &&
          backlogRev !== reconciledStatusRevision
        ) {
          disclosureResyncRequired = true;
          const nextEpoch = ++syncEpoch;
          pruneClientStateForDisclosure(disclosureLevel, { failClosedRevocable: true });
          void resyncAfterDisclosureChange(nextEpoch, 0);
          return;
        }
        if (backlogRev !== null) {
          reconciledDisclosureRevision = backlogRev;
        } else if (observedDisclosureRevision !== null && reconciledDisclosureRevision === null) {
          reconciledDisclosureRevision = observedDisclosureRevision;
        }
        syncViewTabs();
        renderFeed();
      } catch {} finally {
        if (activeEpoch === syncEpoch) {
          initialBacklogSettled = true;
        }
      }
    }

    function scheduleDisclosureResyncRetry(expectedEpoch, nextAttempt) {
      clearDisclosureResyncRetry();
      if (streamState !== "active" || !guestToken) return;
      if (expectedEpoch !== syncEpoch) return;
      if (nextAttempt > MAX_DISCLOSURE_RESYNC_RETRIES) return;
      const delayMs = Math.min(5000, 300 * Math.pow(2, Math.max(0, nextAttempt - 1)));
      disclosureResyncRetryTimer = setTimeout(() => {
        disclosureResyncRetryTimer = null;
        if (streamState !== "active" || !guestToken || expectedEpoch !== syncEpoch) return;
        void resyncAfterDisclosureChange(expectedEpoch, nextAttempt);
      }, delayMs);
    }

    async function resyncAfterDisclosureChange(epoch, retryAttempt) {
      const attempt = typeof retryAttempt === "number" && retryAttempt >= 0 ? retryAttempt : 0;
      const activeEpoch = typeof epoch === "number" ? epoch : ++syncEpoch;
      clearDisclosureResyncRetry();
      abortActiveResync();
      disclosureResyncInFlight = true;
      pruneClientStateForDisclosure(disclosureLevel, { failClosedRevocable: true });
      const resyncLiveBuffer = createResyncLiveBuffer();
      const resyncController = typeof AbortController === "function" ? new AbortController() : null;
      activeResyncLiveBuffer = resyncLiveBuffer;
      activeResyncEpoch = activeEpoch;
      activeResyncAbortController = resyncController;

      let succeeded = false;
      let terminalAuthError = false;
      let statusData = null;
      let backlogResult = null;
      try {
        const statusTimeout = createFetchTimeout(
          DISCLOSURE_RESYNC_FETCH_TIMEOUT_MS,
          resyncController ? resyncController.signal : undefined,
        );
        let statusRes = null;
        try {
          const statusFetchOpts = { headers: { "Authorization": "Bearer " + guestToken } };
          if (statusTimeout.signal) statusFetchOpts.signal = statusTimeout.signal;
          statusRes = await statusTimeout.race(
            fetch(buildGuestRuntimeUrl("/api/stream/status"), statusFetchOpts),
          );
          if (activeEpoch !== syncEpoch) return;
          if (statusRes.status === 403) {
            terminalAuthError = true;
            try {
              const { code } = await statusTimeout.race(statusRes.json());
              if (activeEpoch !== syncEpoch) return;
              if (code === "STREAM_EXPIRED") applyLifetimeSnapshot({ state: "expired", remainingMs: 0 });
              if (code === "STREAM_STOPPED") applyLifetimeSnapshot({ state: "stopped", remainingMs: 0 });
            } catch {}
            return;
          }
          if (statusRes.ok) {
            statusData = await statusTimeout.race(statusRes.json());
          }
        } finally {
          statusTimeout.cleanup();
        }
        if (activeEpoch !== syncEpoch) return;
        if (statusRes && statusRes.ok && statusData) {
          const statusRev = typeof statusData.disclosureRevision === "number" ? statusData.disclosureRevision : null;
          if (
            resyncLiveBuffer.overflowed ||
            (statusRev !== null && observedDisclosureRevision !== null && statusRev < observedDisclosureRevision)
          ) {
            statusData = null;
          } else {
            if (statusRev !== null) {
              observedDisclosureRevision =
                observedDisclosureRevision === null ? statusRev : Math.max(observedDisclosureRevision, statusRev);
            }
            const targetLevel = (statusData.disclosure && statusData.disclosure.level) || disclosureLevel;
            applyAllowedViews(statusData.allowedGuestViews, targetLevel);
            if (targetLevel) lastDisclosureLevel = targetLevel;

            const statusLatestSeq =
              typeof statusData.latestSeq === "number" &&
              Number.isFinite(statusData.latestSeq) &&
              statusData.latestSeq >= 0
                ? Math.floor(statusData.latestSeq)
                : null;
            // Reconcile the full retained authorized backlog up to the status snapshot's latestSeq
            // boundary via forward cursor pagination, keeping any revision-verified newer events.
            backlogResult = await fetchAuthorizedBacklog(activeEpoch, {
              authoritative: true,
              targetLevel,
              expectedRevision: statusRev,
              targetLatestSeq: statusLatestSeq,
              liveBuffer: resyncLiveBuffer,
              timeoutMs: DISCLOSURE_RESYNC_FETCH_TIMEOUT_MS,
              signal: resyncController ? resyncController.signal : undefined,
            });
            if (activeEpoch !== syncEpoch) return;
            if (!backlogResult.aborted && !resyncLiveBuffer.overflowed) {
              succeeded = true;
            } else if (backlogResult.status === 403) {
              terminalAuthError = true;
            }
          }
        }
      } catch {} finally {
        if (activeResyncAbortController === resyncController) {
          activeResyncAbortController = null;
        }
        if (activeResyncLiveBuffer === resyncLiveBuffer) {
          activeResyncLiveBuffer = null;
          activeResyncEpoch = -1;
        }
        if (activeEpoch === syncEpoch) {
          disclosureResyncInFlight = false;
        }
      }
      if (activeEpoch !== syncEpoch) return;
      if (succeeded && statusData) {
        clearDisclosureResyncRetry();
        disclosureResyncPending = false;
        disclosureResyncRequired = false;
        const statusRev = typeof statusData.disclosureRevision === "number" ? statusData.disclosureRevision : null;
        const finalRev =
          backlogResult && typeof backlogResult.baselineRev === "number"
            ? backlogResult.baselineRev
            : statusRev;
        if (finalRev !== null) {
          reconciledDisclosureRevision = finalRev;
          observedDisclosureRevision =
            observedDisclosureRevision === null ? finalRev : Math.max(observedDisclosureRevision, finalRev);
        }
        applyStatusSnapshot(statusData, { fromResync: true });
        pruneClientStateForDisclosure(disclosureLevel);
        return;
      }
      pruneClientStateForDisclosure(disclosureLevel, { failClosedRevocable: true });
      if (!terminalAuthError) {
        scheduleDisclosureResyncRetry(activeEpoch, attempt + 1);
      }
    }

    function applyStatusSnapshot(st, opts) {
      if (!st) return;
      const fromResync = Boolean(opts && opts.fromResync);
      const nextLevel = st.disclosure && st.disclosure.level;
      const nextDisclosureRev = typeof st.disclosureRevision === "number" ? st.disclosureRevision : null;

      if (!fromResync && nextDisclosureRev !== null && observedDisclosureRevision !== null && nextDisclosureRev < observedDisclosureRevision) {
        applyLifetimeSnapshot(st);
        if (!ensureDisclosureResyncIfNeeded() && reconciledStatusRevision === null) {
          scheduleRefreshStatus(200);
        }
        return;
      }

      if (st.admissionMode) admissionMode = st.admissionMode;
      if (st.state === "active" && streamState === "active") setHeaderState(st.state);
      applyLifetimeSnapshot(st);

      const nextDisclosureSig = st.disclosure
        ? JSON.stringify(st.disclosure) + "|rev:" + (nextDisclosureRev !== null ? String(nextDisclosureRev) : "")
        : (nextDisclosureRev !== null ? "rev:" + String(nextDisclosureRev) : null);
      const revisionChangedLive = Boolean(
        nextDisclosureRev !== null && (
          (observedDisclosureRevision !== null && nextDisclosureRev !== observedDisclosureRevision) ||
          (observedDisclosureRevision === null && reconciledDisclosureRevision !== null && nextDisclosureRev !== reconciledDisclosureRevision)
        )
      );
      const disclosureChangedLive = Boolean(
        (nextLevel && lastDisclosureLevel !== null && nextLevel !== lastDisclosureLevel) ||
        (nextDisclosureSig !== null && lastDisclosureSignature !== null && nextDisclosureSig !== lastDisclosureSignature) ||
        revisionChangedLive
      );
      const stricterOnBoot = Boolean(nextLevel && lastDisclosureLevel === null && nextLevel !== disclosureLevel);
      if (nextLevel) lastDisclosureLevel = nextLevel;
      if (nextDisclosureSig !== null) lastDisclosureSignature = nextDisclosureSig;
      if (nextDisclosureRev !== null) {
        observedDisclosureRevision =
          observedDisclosureRevision === null ? nextDisclosureRev : Math.max(observedDisclosureRevision, nextDisclosureRev);
      }
      applyAllowedViews(st.allowedGuestViews, nextLevel);

      if (!fromResync && disclosureChangedLive) {
        const nextEpoch = ++syncEpoch;
        pruneClientStateForDisclosure(disclosureLevel, { failClosedRevocable: true });
        void resyncAfterDisclosureChange(nextEpoch, 0);
        return;
      }

      if (!fromResync && needsDisclosureReconciliation()) {
        ensureDisclosureResyncIfNeeded();
        return;
      }

      if (nextDisclosureRev !== null) {
        reconciledStatusRevision = nextDisclosureRev;
      }
      const pubKind = st.publisher && st.publisher.kind ? st.publisher.kind : "agent";
      const barTitle = st.title ? st.title : (pubKind + " session");
      lastStatusTitle = typeof st.title === "string" && st.title ? st.title : null;
      const eyebrowEl = document.getElementById("g-session-eyebrow");
      eyebrowEl.innerHTML = "";
      eyebrowEl.textContent = barTitle;
      eyebrowEl.title = pubKind + (st.title ? " · " + st.title : "");
      applyFreshnessBadge(
        document.getElementById("g-freshness-pill"),
        document.getElementById("g-freshness-label"),
        st,
      );
      const nextStatusGoal = typeof st.currentGoal === "string" && st.currentGoal ? st.currentGoal : null;
      const nextStatusSeq =
        typeof st.latestSeq === "number" && Number.isFinite(st.latestSeq) && st.latestSeq >= 0
          ? Math.floor(st.latestSeq)
          : null;
      if (nextStatusSeq !== null) {
        lastStatusLatestSeq =
          fromResync || lastStatusLatestSeq === null
            ? nextStatusSeq
            : Math.max(lastStatusLatestSeq, nextStatusSeq);
      }
      if (
        fromResync ||
        nextStatusSeq === null ||
        lastStatusGoalSeq === null ||
        nextStatusSeq >= lastStatusGoalSeq
      ) {
        lastStatusGoal = nextStatusGoal;
        lastStatusGoalSeq = nextStatusSeq;
      }
      renderDisplayedGoal({ preferReceived: fromResync, showPlaceholder: true });

      activeFilesList =
        disclosureLevel === "chat_only"
          ? []
          : (Array.isArray(st.activeFiles) ? st.activeFiles : []);
      renderActiveFilesChips();
      updateAgentSheet();

      if (!fromResync && stricterOnBoot && received.length > 0) {
        pruneClientStateForDisclosure(disclosureLevel);
      }
    }

    async function refreshStatus() {
      if (!guestToken) return;
      if (statusRefreshInFlight) {
        statusRefreshQueued = true;
        return;
      }
      statusRefreshInFlight = true;
      const epoch = syncEpoch;
      const statusTimeout = createFetchTimeout(DISCLOSURE_RESYNC_FETCH_TIMEOUT_MS);
      try {
        const fetchOpts = { headers: { "Authorization": "Bearer " + guestToken } };
        if (statusTimeout.signal) fetchOpts.signal = statusTimeout.signal;
        const res = await statusTimeout.race(
          fetch(buildGuestRuntimeUrl("/api/stream/status"), fetchOpts),
        );
        if (res.status === 403) {
          const { code } = await statusTimeout.race(res.json());
          if (epoch !== syncEpoch || streamState !== "active") return;
          if (code === "STREAM_EXPIRED") applyLifetimeSnapshot({ state: "expired", remainingMs: 0 });
          if (code === "STREAM_STOPPED") applyLifetimeSnapshot({ state: "stopped", remainingMs: 0 });
          return;
        }
        if (epoch !== syncEpoch || !res.ok) return;
        const st = await statusTimeout.race(res.json());
        if (epoch !== syncEpoch || streamState !== "active") return;
        lastStatusRefreshAt = Date.now();
        applyStatusSnapshot(st);
      } catch {} finally {
        statusTimeout.cleanup();
        statusRefreshInFlight = false;
        if (statusRefreshQueued && streamState === "active") {
          statusRefreshQueued = false;
          scheduleRefreshStatus(800);
        }
      }
    }

    function scheduleRefreshStatus(delayMs) {
      const wait = typeof delayMs === "number" ? delayMs : 800;
      if (statusRefreshTimer !== null) return;
      statusRefreshTimer = setTimeout(() => {
        statusRefreshTimer = null;
        if (streamState !== "active") return;
        void refreshStatus();
      }, wait);
    }

    function isSseStale(now) {
      const ts = typeof now === "number" ? now : Date.now();
      if (sseErrored) return true;
      if (lastSseMessageAt === 0) {
        return sseOpenedAt > 0 ? (ts - sseOpenedAt > 4000) : true;
      }
      return ts - lastSseMessageAt > 20000;
    }

    async function pollIncrementalEvents(opts) {
      if (streamState !== "active" || document.visibilityState === "hidden" || pollInFlight || !guestToken) {
        return;
      }
      if (!isSseStale()) return;

      const waitMs = opts && typeof opts.waitMs === "number" && opts.waitMs > 0 ? opts.waitMs : 0;
      const pollParams = waitMs > 0
        ? { afterSeq: getMaxSeq(), limit: 200, waitMs }
        : { afterSeq: getMaxSeq(), limit: 200, waitMs: undefined };
      pollInFlight = true;
      const activeEpoch = syncEpoch;
      try {
        const res = await fetch(
          buildGuestRuntimeUrl("/api/stream/events", pollParams),
          { headers: { "Authorization": "Bearer " + guestToken } },
        );
        if (activeEpoch !== syncEpoch) return;
        if (res.status === 403) {
          try {
            const infoRes = await fetch(buildGuestRuntimeUrl("/api/info"));
            if (activeEpoch !== syncEpoch) return;
            if (infoRes.ok) {
              const info = await infoRes.json();
              if (activeEpoch !== syncEpoch) return;
              if (info.state && info.state !== "active") {
                setHeaderState(info.state);
                document.getElementById("g-wait").textContent =
                  info.state === "expired" ? "共有期限が終了しました" : "共有が終了しました";
                return;
              }
            }
          } catch {}
          setHeaderState("stopped");
          document.getElementById("g-wait").textContent = "切断されました";
          return;
        }
        if (!res.ok) return;
        const payload = await res.json();
        if (activeEpoch !== syncEpoch) return;
        const nextPollRev = typeof payload.disclosureRevision === "number" ? payload.disclosureRevision : null;
        const nextPollLevel = typeof payload.disclosureLevel === "string" ? payload.disclosureLevel : null;
        if (nextPollRev !== null && observedDisclosureRevision !== null && nextPollRev < observedDisclosureRevision) {
          ensureDisclosureResyncIfNeeded();
          return;
        }
        const disclosureLevelChanged = Boolean(nextPollLevel && nextPollLevel !== disclosureLevel);
        const isNewObservedRev = Boolean(
          nextPollRev !== null &&
          observedDisclosureRevision !== null &&
          nextPollRev !== observedDisclosureRevision
        );
        const disclosureRevChanged = Boolean(
          nextPollRev !== null && (
            isNewObservedRev ||
            (reconciledDisclosureRevision !== null && nextPollRev !== reconciledDisclosureRevision)
          )
        );
        if (nextPollRev !== null) {
          observedDisclosureRevision =
            observedDisclosureRevision === null ? nextPollRev : Math.max(observedDisclosureRevision, nextPollRev);
        }
        // Check disclosure changes or unreconciled state BEFORE applying any rows or advancing maxSeenSeq!
        if (disclosureLevelChanged || isNewObservedRev) {
          const nextEpoch = ++syncEpoch;
          applyAllowedViews(payload.allowedGuestViews, nextPollLevel);
          if (nextPollLevel) lastDisclosureLevel = nextPollLevel;
          pruneClientStateForDisclosure(disclosureLevel, { failClosedRevocable: true });
          void resyncAfterDisclosureChange(nextEpoch, 0);
          return;
        }
        if (disclosureRevChanged || needsDisclosureReconciliation()) {
          applyAllowedViews(payload.allowedGuestViews, nextPollLevel);
          if (nextPollLevel) lastDisclosureLevel = nextPollLevel;
          if (!disclosureResyncPending) {
            pruneClientStateForDisclosure(disclosureLevel, { failClosedRevocable: true });
          }
          ensureDisclosureResyncIfNeeded();
          return;
        }

        const freshEvents = Array.isArray(payload.events) ? payload.events : [];
        const wasNearBottom = isNearBottom();
        let addedAny = false;
        let addedVisible = 0;
        let updatedVisible = false;
        let needsStatus = false;
        for (let i = 0; i < freshEvents.length; i += 1) {
          const ev = freshEvents[i];
          const outcome = { isNew: false, updated: false };
          if (!addEventDedup(ev, outcome)) continue;
          addedAny = true;
          if (ev.kind === "goal_update" && ev.payload && ev.payload.goal) {
            renderDisplayedGoal({ preferReceived: true });
          }
          if (ev.kind === "goal_update" || ev.kind === "file_change" || ev.kind === "subagent_summary") {
            needsStatus = true;
          }
          if (eventMatchesView(ev, guestView)) {
            if (outcome.isNew) addedVisible += 1;
            else updatedVisible = true;
          }
        }
        if (typeof payload.nextCursor === "number" && payload.nextCursor > maxSeenSeq) {
          maxSeenSeq = payload.nextCursor;
        }
        if (addedAny) {
          syncViewTabs();
          renderFeed();
          if (needsStatus) {
            scheduleRefreshStatus();
          }
          if ((addedVisible > 0 || updatedVisible) && initialBacklogSettled) {
            if (wasNearBottom) {
              scrollToLatest(true);
            } else if (addedVisible > 0) {
              unreadCount += addedVisible;
              updateJumpPill();
            }
          }
        } else if (Date.now() - lastStatusRefreshAt > 12000) {
          scheduleRefreshStatus(200);
        }
      } catch {} finally {
        pollInFlight = false;
        if (waitMs > 0 && streamState === "active" && document.visibilityState !== "hidden" && isSseStale()) {
          setTimeout(() => { void pollIncrementalEvents({ waitMs }); }, 50);
        }
      }
    }

    function renderFeed() {
      const box = document.getElementById("g-feed");
      if (disclosureResyncPending) {
        const searchMeta = document.getElementById("g-search-meta");
        searchMeta.classList.add("hidden");
        box.innerHTML = '<div class="feed-empty"><div>Refreshing view…</div></div>';
        return;
      }
      const qLower = searchQuery.toLowerCase();
      const nonGoal = received.filter((e) => e.kind !== "goal_update");
      const filtered = [];
      for (let i = 0; i < received.length; i += 1) {
        const ev = received[i];
        if (!eventMatchesView(ev, guestView)) continue;
        if (!eventMatchesFile(ev, selectedFileFilter)) continue;
        if (!eventMatchesQuery(ev, qLower)) continue;
        filtered.push({ ev, idx: i });
      }

      const searchMeta = document.getElementById("g-search-meta");
      if (searchQuery) {
        searchMeta.textContent = filtered.length + "件";
        searchMeta.classList.remove("hidden");
      } else {
        searchMeta.classList.add("hidden");
      }

      if (filtered.length === 0 && nonGoal.length > 0 && (searchQuery || selectedFileFilter || guestView !== "all")) {
        box.innerHTML =
          '<div class="feed-empty">' +
            '<div>条件に一致するイベントがありません</div>' +
            ((searchQuery || selectedFileFilter)
              ? '<button type="button" data-clear-filters="1">検索・ファイル絞り込みを解除</button>'
              : '') +
          '</div>';
        return;
      }

      const collapseBursts = guestView === "all" && !searchQuery && !selectedFileFilter;
      const blocks = buildTimelineBlocks(filtered, collapseBursts);

      box.innerHTML = blocks.map((block) => {
        if (block.type === "burst") {
          return renderBurstCard(block, expandedBursts, expandedDiffs);
        }
        const ev = block.item.ev;
        const idx = block.item.idx;
        if (ev.kind === "chat") return renderChatCard(ev, idx, "guest");
        if (ev.kind === "file_change") return renderFileChangeCard(ev, expandedDiffs);
        if (ev.kind === "subagent_summary") {
          return renderSubagentCard(ev, expandedSubagents, {
            clickableFiles: true,
            selectedFileFilter,
          });
        }
        return renderActivityCard(ev, expandedDiffs);
      }).join("");

      decorateRedactions(box);

      box.querySelectorAll("[data-img-slot]").forEach((slot) => {
        const parts = String(slot.getAttribute("data-img-slot") || "").split(":");
        const ev = received[Number(parts[0])];
        const att = ev && ev.payload && ev.payload.attachments ? ev.payload.attachments[Number(parts[1])] : null;
        if (!att || !att.url || typeof att.url !== "string" || !att.url.startsWith("/") || att.url.startsWith("//")) return;
        const img = document.createElement("img");
        img.src = buildGuestRuntimeUrl(att.url, { token: guestToken || "" });
        img.alt = String(att.summary || att.name || "");
        img.style.maxWidth = "100%";
        img.style.borderRadius = "10px";
        img.style.border = "1px solid var(--line-strong)";
        slot.appendChild(img);
      });
    }

    wireSharedFeedHandlers(document.getElementById("g-feed"), {
      expandedDiffs,
      expandedSubagents,
      onToggleBurst(key) {
        if (expandedBursts.has(key)) expandedBursts.delete(key);
        else expandedBursts.add(key);
        renderFeed();
      },
      onOtherClick(el) {
        const clearBtn = el.closest("[data-clear-filters]");
        if (clearBtn) {
          searchQuery = "";
          searchInput.value = "";
          searchClear.classList.add("hidden");
          selectedFileFilter = null;
          renderActiveFilesChips();
          renderFeed();
          return;
        }
        const fileBtn = el.closest("[data-file-filter]");
        if (fileBtn) {
          const fp = fileBtn.getAttribute("data-file-filter");
          if (fp) toggleFileFilter(fp);
        }
      },
    });

    async function sendKnock(name) {
      const res = await fetch(buildGuestRuntimeUrl("/api/knock"), {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ guestName: name || "Guest", agentName: "Web Viewer" }),
      });
      if (!res.ok) {
        document.getElementById("knock-msg").textContent = "接続できませんでした";
        return;
      }
      const data = await res.json();
      guestId = data.guestId;
      guestToken = data.guestToken;
      if (data.state === "approved") {
        enterLive();
      } else {
        document.getElementById("btn-knock").disabled = true;
        document.getElementById("knock-msg").textContent = "ノックを送りました。ホストの承認を待っています...";
        pollApproval();
      }
    }

    document.getElementById("btn-knock").addEventListener("click", () => {
      sendKnock(document.getElementById("inp-name").value.trim());
    });

    async function pollApproval() {
      const res = await fetch(buildGuestRuntimeUrl("/api/knock/" + encodeURIComponent(guestId) + "/status"), {
        headers: { "Authorization": "Bearer " + guestToken },
      });
      if (!res.ok) return;
      const st = await res.json();
      if (st.state === "approved") {
        enterLive();
        return;
      }
      if (st.state === "denied" || st.state === "revoked" || st.streamState !== "active") {
        setHeaderState(st.streamState === "expired" ? "expired" : "stopped");
        document.getElementById("knock-msg").textContent = "接続できませんでした (" + st.state + ")";
        return;
      }
      setTimeout(pollApproval, 1000);
    }

    function scheduleSseReconnect(delayMs) {
      clearSseReconnectTimer();
      if (streamState !== "active" || !guestToken) return;
      const wait = typeof delayMs === "number" && delayMs >= 0 ? delayMs : 250;
      sseReconnectTimer = setTimeout(() => {
        sseReconnectTimer = null;
        if (streamState !== "active" || !guestToken || activeEventSource) return;
        connectSse();
      }, wait);
    }

    function startFallbackPollTimer() {
      if (fallbackPollTimer !== null) return;
      fallbackPollTimer = setInterval(() => {
        void pollIncrementalEvents({ waitMs: 20000 });
      }, 1000);
    }

    function startTtlTimer() {
      if (ttlTimer !== null) return;
      ttlTimer = setInterval(() => {
        updateTtlDisplay();
        if (
          streamState === "active" &&
          (
            (expiresAtMs !== null && Date.now() >= expiresAtMs) ||
            (needsDisclosureReconciliation() && !disclosureResyncInFlight && disclosureResyncRetryTimer === null)
          )
        ) {
          void refreshStatus();
        }
      }, 15000);
    }

    function connectSse() {
      clearSseReconnectTimer();
      if (activeEventSource) {
        try { activeEventSource.close(); } catch {}
        activeEventSource = null;
      }
      if (streamState !== "active" || !guestToken) return;
      sseOpenedAt = Date.now();
      const es = new EventSource(buildGuestRuntimeUrl("/api/stream/sse", { token: guestToken }));
      activeEventSource = es;
      let sseConnectionRevision = null;

      es.addEventListener("error", () => {
        if (activeEventSource !== es) return;
        sseErrored = true;
      });

      es.addEventListener("ping", (msg) => {
        if (activeEventSource !== es) return;
        lastSseMessageAt = Date.now();
        sseErrored = false;
        let data;
        try { data = JSON.parse(msg.data); } catch { return; }
        if (data) applyLifetimeSnapshot(data);
      });

      es.addEventListener("disclosure", (msg) => {
        if (activeEventSource !== es) return;
        let data;
        try { data = JSON.parse(msg.data); } catch { return; }
        const incomingRev = typeof data.disclosureRevision === "number" ? data.disclosureRevision : null;
        if (incomingRev !== null && observedDisclosureRevision !== null && incomingRev < observedDisclosureRevision) {
          try { es.close(); } catch {}
          if (activeEventSource === es) {
            activeEventSource = null;
          }
          sseErrored = true;
          ensureDisclosureResyncIfNeeded();
          scheduleSseReconnect(250);
          return;
        }
        lastSseMessageAt = Date.now();
        sseErrored = false;
        if (incomingRev !== null) {
          sseConnectionRevision = incomingRev;
        }
        const levelChanged = Boolean(data.level && data.level !== disclosureLevel);
        const isReconnect = hasReceivedSseDisclosure;
        const revMismatch = Boolean(
          incomingRev !== null && (
            (reconciledDisclosureRevision !== null && incomingRev !== reconciledDisclosureRevision) ||
            (reconciledStatusRevision !== null && incomingRev !== reconciledStatusRevision) ||
            (observedDisclosureRevision !== null && incomingRev !== observedDisclosureRevision)
          )
        );
        const hasUnreconciledCachedData = Boolean(
          incomingRev !== null &&
          reconciledDisclosureRevision === null &&
          received.length > 0
        );
        const sameRevisionResyncInFlight = Boolean(
          disclosureResyncInFlight &&
          !levelChanged &&
          incomingRev !== null &&
          observedDisclosureRevision !== null &&
          incomingRev === observedDisclosureRevision
        );
        hasReceivedSseDisclosure = true;

        if (incomingRev !== null) {
          observedDisclosureRevision =
            observedDisclosureRevision === null ? incomingRev : Math.max(observedDisclosureRevision, incomingRev);
        }

        if (sameRevisionResyncInFlight) {
          applyAllowedViews(data.allowedGuestViews, data.level);
          if (data.level) lastDisclosureLevel = data.level;
          return;
        }

        if (!levelChanged && !isReconnect && !revMismatch && !hasUnreconciledCachedData && !needsDisclosureReconciliation()) {
          applyAllowedViews(data.allowedGuestViews, data.level);
          if (data.level) lastDisclosureLevel = data.level;
          return;
        }
        const epoch = ++syncEpoch;
        applyAllowedViews(data.allowedGuestViews, data.level);
        if (data.level) lastDisclosureLevel = data.level;
        pruneClientStateForDisclosure(disclosureLevel, { failClosedRevocable: true });
        void resyncAfterDisclosureChange(epoch, 0);
      });

      es.addEventListener("stream_event", (msg) => {
        if (activeEventSource !== es) return;
        if (
          sseConnectionRevision === null ||
          (observedDisclosureRevision !== null && sseConnectionRevision < observedDisclosureRevision)
        ) {
          return;
        }
        if (
          disclosureResyncPending &&
          activeResyncLiveBuffer &&
          activeResyncEpoch === syncEpoch &&
          activeResyncLiveBuffer.overflowed
        ) {
          lastSseMessageAt = Date.now();
          sseErrored = false;
          return;
        }
        let ev;
        try { ev = JSON.parse(msg.data); } catch { return; }
        lastSseMessageAt = Date.now();
        sseErrored = false;
        if (disclosureResyncPending) {
          if (
            activeResyncLiveBuffer &&
            activeResyncEpoch === syncEpoch &&
            sseConnectionRevision !== null
          ) {
            pushResyncLiveBuffer(activeResyncLiveBuffer, ev, sseConnectionRevision, msg.data);
          }
          return;
        }
        const wasNearBottom = isNearBottom();
        const outcome = { isNew: false, updated: false };
        const added = addEventDedup(ev, outcome);
        if (!added) return;
        if (ev.kind === "goal_update" && ev.payload && ev.payload.goal) {
          renderDisplayedGoal({ preferReceived: true });
        }
        syncViewTabs();
        renderFeed();
        if (ev.kind === "goal_update" || ev.kind === "file_change" || ev.kind === "subagent_summary") {
          scheduleRefreshStatus();
        }
        if (eventMatchesView(ev, guestView) && initialBacklogSettled) {
          if (wasNearBottom) {
            scrollToLatest(true);
          } else if (outcome.isNew) {
            unreadCount += 1;
            updateJumpPill();
          }
        }
      });

      es.addEventListener("revoked", () => {
        if (activeEventSource !== es) return;
        setHeaderState("stopped");
        document.getElementById("g-wait").textContent = "切断されました";
      });

      es.addEventListener("closed", (msg) => {
        if (activeEventSource !== es) return;
        let reason = "";
        try { reason = JSON.parse(msg.data).reason || ""; } catch {}
        setHeaderState(reason.indexOf("expired") !== -1 ? "expired" : "stopped");
        document.getElementById("g-wait").textContent = "共有が終了しました";
      });
    }

    function openLiveStream() {
      const startEpoch = syncEpoch;
      void refreshStatus();
      void loadInitialBacklog(startEpoch);
      connectSse();
      setTimeout(() => { initialBacklogSettled = true; }, 1200);
      startFallbackPollTimer();
    }

    document.addEventListener("visibilitychange", () => {
      if (document.visibilityState !== "hidden" && liveStarted && streamState === "active") {
        void pollIncrementalEvents();
      }
    });

    function enterLive() {
      if (liveStarted) return;
      liveStarted = true;
      document.getElementById("knock-view").classList.add("hidden");
      document.getElementById("live-view").classList.remove("hidden");
      document.getElementById("g-view-tabs").classList.remove("hidden");
      document.getElementById("btn-copy-agent").classList.remove("hidden");
      document.getElementById("btn-open-agent").classList.remove("hidden");
      updateAgentSheet();
      startTtlTimer();
      openLiveStream();
    }

    async function boot() {
      try {
        const res = await fetch(buildGuestRuntimeUrl("/api/info"));
        if (res.ok) {
          const info = await res.json();
          admissionMode = info.admissionMode || "manual";
          if (typeof info.remainingMs === "number") {
            expiresAtMs = Date.now() + info.remainingMs;
            updateTtlDisplay();
          }
          if (info.state !== "active") {
            setHeaderState(info.state);
            document.getElementById("knock-view").classList.remove("hidden");
            document.getElementById("btn-knock").disabled = true;
            document.getElementById("knock-msg").textContent = "この共有は終了しました (" + info.state + ")";
            return;
          }
          if (admissionMode === "auto") {
            await sendKnock("Guest");
            return;
          }
        }
      } catch {}
      document.getElementById("knock-view").classList.remove("hidden");
    }

    boot();
  </script>
</body>
</html>`;
}
