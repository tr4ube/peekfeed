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
      return safeString(s)
        .replaceAll("&", "&amp;")
        .replaceAll("<", "&lt;")
        .replaceAll(">", "&gt;")
        .replaceAll('"', "&quot;")
        .replaceAll("'", "&#39;");
    }
    function safeString(s) {
      if (typeof s === "string") return s;
      if (s === null || s === undefined) return "";
      if (typeof s === "number" || typeof s === "boolean") return String(s);
      return "";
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
      const s = safeString(path);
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
      const str = safeString(text);
      const api = window.peekfeedMarkdown;
      if (api && typeof api.renderSafeMarkdown === "function") {
        const html = api.renderSafeMarkdown(str);
        if (html) return html;
      }
      const trimmed = str.trim();
      return trimmed ? '<div class="md-body"><p>' + hl(trimmed) + '</p></div>' : "";
    }
    function renderDiff(diffPatch) {
      const str = safeString(diffPatch);
      const api = window.peekfeedMarkdown;
      if (api && typeof api.renderSafeDiff === "function") {
        return api.renderSafeDiff(str);
      }
      return '<pre class="diff-block"><code>' + esc(str) + '</code></pre>';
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
    const VALID_WIRE_EVENT_KINDS = new Set([
      "goal_update",
      "activity",
      "file_change",
      "chat",
      "subagent_summary",
    ]);
    const VALID_WIRE_CHAT_ROLES = new Set(["user", "assistant"]);
    const VALID_WIRE_SPEAKER_KINDS = new Set(["human", "agent", "bot", "subagent"]);
    const VALID_WIRE_FILE_CHANGE_TYPES = new Set(["create", "modify", "delete", "rename"]);
    const VALID_WIRE_SUBAGENT_STATUSES = new Set(["running", "done", "failed"]);
    const VALID_WIRE_ACTIVITY_SUPPRESSED_FIELDS = new Set(["rawStdout", "rawFileContent"]);
    const VALID_WIRE_FILE_CHANGE_SUPPRESSED_FIELDS = new Set(["rawFileContent"]);
    const SAFE_ATTACHMENT_ID_RE = /^[A-Za-z0-9._-]+$/;
    function isPlainRecordObject(value) {
      return (
        Boolean(value) &&
        typeof value === "object" &&
        !Array.isArray(value) &&
        Object.prototype.toString.call(value) === "[object Object]"
      );
    }
    function isOptionalString(value) {
      return value === undefined || typeof value === "string";
    }
    function isOptionalBoolean(value) {
      return value === undefined || typeof value === "boolean";
    }
    function isStringArray(value) {
      if (!Array.isArray(value)) return false;
      for (let i = 0; i < value.length; i += 1) {
        if (typeof value[i] !== "string") return false;
      }
      return true;
    }
    function isEnumStringArray(value, allowedSet) {
      if (!Array.isArray(value)) return false;
      for (let i = 0; i < value.length; i += 1) {
        if (typeof value[i] !== "string" || !allowedSet.has(value[i])) return false;
      }
      return true;
    }
    function isValidAttachmentId(value) {
      return (
        typeof value === "string" &&
        value.length > 0 &&
        value.length <= 256 &&
        SAFE_ATTACHMENT_ID_RE.test(value) &&
        value !== "." &&
        value !== ".." &&
        value.indexOf("..") === -1
      );
    }
    function buildGuestAttachmentPath(attId) {
      if (!isValidAttachmentId(attId)) return null;
      return "/api/stream/attachments/" + encodeURIComponent(attId);
    }
    function isValidWireAttachment(att) {
      if (!isPlainRecordObject(att)) return false;
      if (!isValidAttachmentId(att.id)) return false;
      if (
        typeof att.name !== "string" ||
        typeof att.mimeType !== "string" ||
        (att.kind !== "image" && att.kind !== "file") ||
        !isOptionalString(att.summary) ||
        typeof att.shared !== "boolean" ||
        !isOptionalString(att.url)
      ) {
        return false;
      }
      const expectedUrl = buildGuestAttachmentPath(att.id);
      if (!expectedUrl) return false;
      if (att.shared === true) {
        if (att.url !== expectedUrl) return false;
      } else if (att.url !== undefined) {
        return false;
      }
      return true;
    }
    function isValidWireEventPayload(ev) {
      if (!isPlainRecordObject(ev)) return false;
      if (typeof ev.kind !== "string" || !VALID_WIRE_EVENT_KINDS.has(ev.kind)) return false;
      if (ev.id !== undefined && ev.id !== null && typeof ev.id !== "string" && typeof ev.id !== "number") {
        return false;
      }
      if (ev.ts !== undefined && (typeof ev.ts !== "number" || !Number.isFinite(ev.ts))) {
        return false;
      }
      if (!isPlainRecordObject(ev.payload)) return false;
      const p = ev.payload;
      if (ev.kind === "chat") {
        if (typeof p.role !== "string" || !VALID_WIRE_CHAT_ROLES.has(p.role)) return false;
        if (typeof p.text !== "string") return false;
        if (
          !isPlainRecordObject(p.speaker) ||
          typeof p.speaker.name !== "string" ||
          typeof p.speaker.kind !== "string" ||
          !VALID_WIRE_SPEAKER_KINDS.has(p.speaker.kind) ||
          !isOptionalString(p.speaker.id)
        ) {
          return false;
        }
        if (p.attachments !== undefined) {
          if (!Array.isArray(p.attachments)) return false;
          for (let i = 0; i < p.attachments.length; i += 1) {
            if (!isValidWireAttachment(p.attachments[i])) return false;
          }
        }
        return true;
      }
      if (ev.kind === "activity") {
        if (typeof p.toolName !== "string" || typeof p.summary !== "string") return false;
        return (
          isEnumStringArray(p.suppressedFields, VALID_WIRE_ACTIVITY_SUPPRESSED_FIELDS) &&
          isOptionalString(p.filePath) &&
          isOptionalString(p.command) &&
          isOptionalString(p.diffSummary) &&
          isOptionalString(p.diffPatch) &&
          isOptionalString(p.rawStdout) &&
          isOptionalString(p.rawFileContent) &&
          isOptionalString(p.rawOutput)
        );
      }
      if (ev.kind === "file_change") {
        if (typeof p.filePath !== "string") return false;
        if (typeof p.changeType !== "string" || !VALID_WIRE_FILE_CHANGE_TYPES.has(p.changeType)) {
          return false;
        }
        return (
          isEnumStringArray(p.suppressedFields, VALID_WIRE_FILE_CHANGE_SUPPRESSED_FIELDS) &&
          isOptionalString(p.diffSummary) &&
          isOptionalString(p.diffPatch) &&
          isOptionalString(p.rawFileContent) &&
          isOptionalString(p.rawOutput)
        );
      }
      if (ev.kind === "subagent_summary") {
        if (
          typeof p.parentEventId !== "string" ||
          typeof p.childId !== "string" ||
          typeof p.title !== "string" ||
          typeof p.status !== "string" ||
          !VALID_WIRE_SUBAGENT_STATUSES.has(p.status) ||
          !isStringArray(p.touchedFiles) ||
          typeof p.logsHidden !== "boolean"
        ) {
          return false;
        }
        return (
          isOptionalString(p.parentChildId) &&
          isOptionalString(p.summary) &&
          isOptionalString(p.transcript) &&
          isOptionalString(p.toolLog)
        );
      }
      if (ev.kind === "goal_update") {
        return typeof p.goal === "string";
      }
      return false;
    }
    function hasClientOnlySeqFields(ev) {
      if (!ev || typeof ev !== "object") return false;
      return (
        Object.prototype.hasOwnProperty.call(ev, "firstSeq") ||
        Object.prototype.hasOwnProperty.call(ev, "latestSeq") ||
        "firstSeq" in ev ||
        "latestSeq" in ev
      );
    }
    function normalizeWireEvent(ev) {
      if (!isPlainRecordObject(ev)) return null;
      const hasSeqProp = Object.prototype.hasOwnProperty.call(ev, "seq") || "seq" in ev;
      if (hasSeqProp && ev.seq !== undefined) {
        if (typeof ev.seq !== "number" || !Number.isSafeInteger(ev.seq) || ev.seq <= 0) {
          return null;
        }
      }
      if (!isValidWireEventPayload(ev)) return null;
      if (!hasClientOnlySeqFields(ev)) return ev;
      const copy = Object.assign({}, ev);
      delete copy.firstSeq;
      delete copy.latestSeq;
      return copy;
    }
    function eventSortSeq(ev) {
      if (!ev) return 0;
      if (typeof ev.firstSeq === "number" && Number.isFinite(ev.firstSeq)) return ev.firstSeq;
      if (typeof ev.seq === "number" && Number.isFinite(ev.seq)) return ev.seq;
      return 0;
    }
    function eventLatestSeq(ev) {
      if (!ev) return null;
      if (typeof ev.latestSeq === "number" && Number.isFinite(ev.latestSeq)) return ev.latestSeq;
      if (typeof ev.seq === "number" && Number.isFinite(ev.seq)) return ev.seq;
      return null;
    }
    function upsertEventRecord(list, byId, seenNoIdSeqs, ev, opts) {
      if (!ev) return { changed: false, isNew: false, latestSeq: null, payloadUpdated: false };
      const replaceSameSeq = Boolean(opts && (opts.replaceSameSeq || opts.authoritative));
      const incomingFirst = typeof ev.firstSeq === "number" && Number.isFinite(ev.firstSeq)
        ? ev.firstSeq
        : (typeof ev.seq === "number" && Number.isFinite(ev.seq) ? ev.seq : null);
      const incomingLatest = eventLatestSeq(ev);
      const hasId = ev.id != null && ev.id !== "";

      if (hasId) {
        const eventId = String(ev.id);
        const existing = byId.get(eventId);
        if (existing) {
          const isOlder = incomingLatest != null && existing.latestSeq != null && incomingLatest < existing.latestSeq;
          const isSameSeq = incomingLatest != null && existing.latestSeq != null && incomingLatest === existing.latestSeq;
          if (isOlder || (isSameSeq && !replaceSameSeq)) {
            let resorted = false;
            if (incomingFirst != null && (existing.firstSeq == null || incomingFirst < existing.firstSeq)) {
              existing.firstSeq = incomingFirst;
              list.sort((a, b) => eventSortSeq(a) - eventSortSeq(b));
              resorted = true;
            }
            if (resorted) {
              return { changed: true, isNew: false, latestSeq: existing.latestSeq, payloadUpdated: false };
            }
            return { changed: false, isNew: false, latestSeq: incomingLatest, payloadUpdated: false };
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
          return { changed: true, isNew: false, latestSeq: existing.latestSeq, payloadUpdated: true };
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
        return { changed: true, isNew: true, latestSeq: incomingLatest, payloadUpdated: true };
      }

      if (incomingLatest != null) {
        const seqKey = "s:" + incomingLatest;
        if (seenNoIdSeqs.has(seqKey)) {
          if (!replaceSameSeq) {
            return { changed: false, isNew: false, latestSeq: incomingLatest, payloadUpdated: false };
          }
          for (let i = 0; i < list.length; i += 1) {
            const existing = list[i];
            if (existing && (existing.id == null || existing.id === "") && eventLatestSeq(existing) === incomingLatest) {
              if (incomingFirst != null && (existing.firstSeq == null || incomingFirst < existing.firstSeq)) {
                existing.firstSeq = incomingFirst;
                list.sort((a, b) => eventSortSeq(a) - eventSortSeq(b));
              }
              existing.latestSeq = incomingLatest;
              existing.seq = incomingLatest;
              existing.kind = ev.kind;
              existing.ts = ev.ts;
              existing.payload = ev.payload;
              existing.redactions = ev.redactions;
              return { changed: true, isNew: false, latestSeq: incomingLatest, payloadUpdated: true };
            }
          }
          return { changed: false, isNew: false, latestSeq: incomingLatest, payloadUpdated: false };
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
      return { changed: true, isNew: true, latestSeq: incomingLatest, payloadUpdated: true };
    }
    function collapseEventsById(events) {
      const list = [];
      const byId = new Map();
      const seenNoIdSeqs = new Set();
      if (!Array.isArray(events)) return list;
      for (let i = 0; i < events.length; i += 1) {
        const wireEv = normalizeWireEvent(events[i]);
        if (!wireEv) continue;
        upsertEventRecord(list, byId, seenNoIdSeqs, wireEv);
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
      let s = safeString(name).trim();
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
      const p = isPlainRecordObject(ev && ev.payload) ? ev.payload : {};
      const rawTool = typeof p.toolName === "string" ? p.toolName.trim() : "";
      const rawSummary = typeof p.summary === "string" ? p.summary.trim() : "";
      const rawCmd = typeof p.command === "string" ? p.command.trim() : "";
      const rawFile = typeof p.filePath === "string" ? p.filePath.trim() : "";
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
      const p = isPlainRecordObject(ev && ev.payload) ? ev.payload : {};
      const chg = (typeof p.changeType === "string" && p.changeType ? p.changeType : "modify").toLowerCase();
      const chgClass = chg === "create" || chg === "modify" || chg === "delete" || chg === "rename" ? "chg-" + chg : "chg-modify";
      const chgVerb = chg === "create" ? "Created" : chg === "delete" ? "Deleted" : chg === "rename" ? "Renamed" : "Edited";
      const stableSeq = ev.firstSeq != null ? ev.firstSeq : ev.seq;
      const diffKey = "diff:" + safeString(stableSeq != null ? stableSeq : (ev.id || p.filePath));
      const diffOpen = expandedDiffs && expandedDiffs.has(diffKey) ? " open" : "";
      const diffHtml = typeof p.diffPatch === "string" && p.diffPatch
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
            renderFilePathHtml(typeof p.filePath === "string" ? p.filePath : "") +
            '<span class="chg-badge ' + chgClass + '">' + esc(chg) + '</span>' +
          '</div>' +
          '<span class="step-tag">' + fmtTime(ev.ts) + '</span>' +
        '</div>' +
        (typeof p.diffSummary === "string" && p.diffSummary ? '<div class="event-summary" style="margin-left:22px;">' + hl(p.diffSummary) + '</div>' : '') +
        diffHtml +
      '</div>';
    }
    function renderActivityCard(ev, expandedDiffs) {
      const p = isPlainRecordObject(ev && ev.payload) ? ev.payload : {};
      const info = humanizeToolEvent(ev);
      const stableSeq = ev.firstSeq != null ? ev.firstSeq : ev.seq;
      const diffKey = "diff:" + safeString(stableSeq != null ? stableSeq : (ev.id || p.toolName));
      const diffOpen = expandedDiffs && expandedDiffs.has(diffKey) ? " open" : "";
      const diffHtml = typeof p.diffPatch === "string" && p.diffPatch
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
        (typeof p.diffSummary === "string" && p.diffSummary ? '<div class="event-summary" style="margin-left:22px;">' + hl(p.diffSummary) + '</div>' : '') +
        diffHtml +
      '</div>';
    }
    function renderSubagentCard(ev, expandedSubagents, opts) {
      const p = isPlainRecordObject(ev && ev.payload) ? ev.payload : {};
      const status = p.status === "done" || p.status === "failed" ? p.status : "running";
      const cardMod = status === "done" ? " sub-done" : status === "failed" ? " sub-failed" : "";
      const stableSeq = ev.firstSeq != null ? ev.firstSeq : ev.seq;
      const subKey = "sub:" + safeString((typeof p.childId === "string" && p.childId) ? p.childId : (stableSeq != null ? stableSeq : ev.id));
      const subOpen = expandedSubagents && expandedSubagents.has(subKey) ? " open" : "";
      const clickableFiles = Boolean(opts && opts.clickableFiles);
      const touched = Array.isArray(p.touchedFiles)
        ? p.touchedFiles.filter((f) => typeof f === "string")
        : [];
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
      const transcriptText = typeof p.transcript === "string" && p.transcript ? p.transcript : "";
      const toolLogText = typeof p.toolLog === "string" && p.toolLog ? p.toolLog : "";
      const hasDetails = Boolean(transcriptText || toolLogText);
      const detailsHtml = hasDetails
        ? '<details class="diff-details" data-sub-key="' + esc(subKey) + '"' + subOpen + '>' +
            '<summary class="diff-summary-toggle">サブエージェント詳細ログ</summary>' +
            (transcriptText ? '<pre class="sub-raw-pre">' + hl(transcriptText) + '</pre>' : '') +
            (toolLogText ? '<pre class="sub-raw-pre">' + hl(toolLogText) + '</pre>' : '') +
          '</details>'
        : (p.logsHidden ? '<div class="meta-mono">詳細ログはホスト設定により非公開</div>' : '');
      const subTitle = typeof p.title === "string" && p.title ? p.title : "Subagent";
      return '<section class="subagent-card' + cardMod + '">' +
        '<div class="sub-head">' +
          '<div class="sub-head-left">' +
            '<span class="sub-pill ' + status + '"><span class="sub-dot"></span>' + esc(status) + '</span>' +
            '<span class="sub-title">' + hl(subTitle) + '</span>' +
          '</div>' +
          '<span class="step-tag">' + fmtTime(ev.ts) + '</span>' +
        '</div>' +
        (typeof p.summary === "string" && p.summary ? renderMd(p.summary) : '') +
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
        const p = isPlainRecordObject(ev && ev.payload) ? ev.payload : {};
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
      const p = isPlainRecordObject(ev && ev.payload) ? ev.payload : {};
      const isUser = p.role === "user";
      const rawSpeaker = (isPlainRecordObject(p.speaker) && typeof p.speaker.name === "string")
        ? p.speaker.name.trim()
        : "";
      const timeStr = fmtTime(ev && ev.ts);
      const attachments = Array.isArray(p.attachments) ? p.attachments : [];
      const attHtml = attachments.map((a, aIdx) => {
        if (!isPlainRecordObject(a)) return "";
        const attName = typeof a.name === "string" ? a.name : "";
        const attSummary = typeof a.summary === "string" ? a.summary : "";
        if (mode === "host") {
          const hasSafeHostId = isValidAttachmentId(a.id);
          const imgSlot = (a.shared && a.kind === "image" && hasSafeHostId)
            ? '<div data-host-img-slot="' + idx + ':' + aIdx + '" style="margin-top:8px;"></div>'
            : "";
          return '<div class="step-row" style="margin-top:8px;"><div class="step-main"><span class="step-dot ' +
            (a.shared ? "done" : "") + '"></span><span><code>' + esc(attName) + '</code>' +
            (attSummary ? ' — ' + hl(attSummary) : '') +
            ' <span class="meta-mono">(' + (a.shared ? "画像公開中" : "概要のみ") + ')</span></span></div>' +
            '<button type="button" class="btn-pill-no" style="border:1px solid var(--line-strong);border-radius:999px;padding:2px 9px;" data-att-id="' +
            esc(typeof a.id === "string" ? a.id : "") + '" data-att-share="' + (!a.shared ? "true" : "false") + '">' + (a.shared ? "隠す" : "見せる") + '</button></div>' + imgSlot;
        }
        const safeGuestAttPath = buildGuestAttachmentPath(a.id);
        if (a.shared === true && safeGuestAttPath && a.url === safeGuestAttPath && a.kind === "image") {
          return '<div data-img-slot="' + idx + ':' + aIdx + '" style="margin-top:10px;"></div>';
        }
        return '<div class="step-row" style="margin-top:8px;"><div class="step-main"><span class="step-dot"></span><span><code>' +
          esc(attName) + '</code>' + (attSummary ? ' — ' + hl(attSummary) : '（概要のみ共有）') + '</span></div><span class="step-tag">attachment</span></div>';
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
        const att = ev && isPlainRecordObject(ev.payload) && Array.isArray(ev.payload.attachments)
          ? ev.payload.attachments[Number(parts[1])]
          : null;
        if (!isPlainRecordObject(att) || !isValidAttachmentId(att.id)) return;
        const img = document.createElement("img");
        img.alt = typeof att.summary === "string" && att.summary
          ? att.summary
          : (typeof att.name === "string" ? att.name : "");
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
        const p = isPlainRecordObject(ev && ev.payload) ? ev.payload : {};
        const attSig = Array.isArray(p.attachments)
          ? p.attachments.map((a) => isPlainRecordObject(a) ? safeString(a.id) + ":" + (a.shared ? "1" : "0") : "").join(",")
          : "";
        const discSig =
          (p.logsHidden ? "1" : "0") +
          ":" + (typeof p.toolLog === "string" ? String(p.toolLog.length) : "0") +
          ":" + (typeof p.transcript === "string" ? String(p.transcript.length) : "0") +
          ":" + (typeof p.rawStdout === "string" ? String(p.rawStdout.length) : "0") +
          ":" + (typeof p.rawFileContent === "string" ? String(p.rawFileContent.length) : "0");
        const fSeq = ev.firstSeq != null ? ev.firstSeq : ev.seq;
        const lSeq = ev.latestSeq != null ? ev.latestSeq : ev.seq;
        return safeString(fSeq) + "/" + safeString(lSeq) + ":" + safeString(ev.id) + ":" + safeString(ev.kind) + ":" + (typeof p.status === "string" ? p.status : "") + ":" + attSig + ":" + discSig;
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

export function renderGuestUiHtml(options: {
  shareUrl: string;
  ogMetaTags?: string;
  pagePath?: string;
}): string {
  const shareAttr = escapeAttr(options.shareUrl);
  const pagePathAttr = options.pagePath ? ` data-page-path="${escapeAttr(options.pagePath)}"` : "";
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
    .gap-notice-bar {
      display: flex;
      align-items: center;
      justify-content: space-between;
      gap: 8px;
      flex-wrap: wrap;
      font-size: 11.5px;
      color: #f6d38b;
      background: rgba(224, 175, 104, 0.12);
      border: 1px solid rgba(224, 175, 104, 0.38);
      border-radius: 8px;
      padding: 6px 10px;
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
<body data-share-url="${shareAttr}"${pagePathAttr}>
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
        <div id="g-gap-notice" class="gap-notice-bar hidden" role="status" aria-live="polite">
          <span id="g-gap-notice-text"></span>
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
      const loc = (typeof window !== "undefined" && window.location) || (typeof location !== "undefined" ? location : { origin: "", href: "" });
      const locOrigin = loc.origin || "";
      const input = String(raw || locOrigin);
      try {
        const parsed = new URL(input, locOrigin || undefined);
        const isBareRoot = !parsed.search && !parsed.hash && parsed.pathname === "/";
        const pathPart = isBareRoot ? "" : parsed.pathname;
        return parsed.origin + pathPart + parsed.search + parsed.hash;
      } catch {
        return input;
      }
    }

    const baseUrl = normalizeShareBaseUrl(
      document.body.dataset.shareUrl ||
        ((typeof window !== "undefined" && window.location && window.location.origin) ||
          (typeof location !== "undefined" ? location.origin : "")),
    );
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
    let currentDisclosureConfig = null;
    let currentDisclosureRevision = null;
    let lastDisclosureSignature = null;
    let observedDisclosureRevision = null;
    let reconciledDisclosureRevision = null;
    let reconciledStatusRevision = null;
    let initialHistoryLoaded = false;
    let initialHistoryDisclosureRevision = null;
    let lastSseDisclosureRevision = null;
    let disclosureResyncRequired = false;
    let disclosureResyncPending = false;
    let disclosureResyncInFlight = false;
    let hasReceivedSseDisclosure = false;
    let syncEpoch = 0;
    let activeResyncLiveBuffer = null;
    let activeResyncEpoch = -1;
    let activeResyncAbortController = null;
    let activeResyncOverflowBuckets = new Map();
    let activeResyncOverflowUnknownSeqCount = 0;
    let feedGapNotice = null;
    let disclosureResyncRetryTimer = null;
    let sseReconnectTimer = null;
    const MAX_DISCLOSURE_RESYNC_RETRIES = 5;
    const DISCLOSURE_RESYNC_FETCH_TIMEOUT_MS = 10000;
    const POLL_FETCH_TIMEOUT_BUFFER_MS = 10000;
    const APPROVAL_POLL_FETCH_TIMEOUT_MS = 10000;
    const MAX_RESYNC_LIVE_BUFFER_EVENTS = 1000;
    const MAX_RESYNC_LIVE_BUFFER_BYTES = 2 * 1024 * 1024;
    const MAX_RESYNC_OVERFLOW_BUCKET_RANGES = 512;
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
    let activePollAbortController = null;
    let approvalPollTimer = null;
    let approvalPollGeneration = 0;
    let activeApprovalPoll = null;
    let scheduledApprovalPoll = null;
    let approvalPollSuspendedByPagehide = null;
    let activeApprovalPollAbortController = null;
    const activeTerminalInfoAbortControllers = new Set();
    let pollRearmTimer = null;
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

    function clearPollRearmTimer() {
      if (pollRearmTimer !== null) {
        clearTimeout(pollRearmTimer);
        pollRearmTimer = null;
      }
    }

    function clearApprovalPollTimer() {
      if (approvalPollTimer !== null) {
        clearTimeout(approvalPollTimer);
        approvalPollTimer = null;
      }
      scheduledApprovalPoll = null;
    }

    function clearSuspendedApprovalPoll() {
      approvalPollSuspendedByPagehide = null;
    }

    function hasActiveApprovalPollFor(targetGuestId, targetGuestToken) {
      if (!targetGuestId || !targetGuestToken) return false;
      if (
        activeApprovalPoll &&
        activeApprovalPoll.guestId === targetGuestId &&
        activeApprovalPoll.guestToken === targetGuestToken
      ) {
        return true;
      }
      if (
        approvalPollTimer !== null &&
        scheduledApprovalPoll &&
        scheduledApprovalPoll.guestId === targetGuestId &&
        scheduledApprovalPoll.guestToken === targetGuestToken
      ) {
        return true;
      }
      return false;
    }

    function isApprovalPollSuspendedFor(targetGuestId, targetGuestToken) {
      return Boolean(
        targetGuestId &&
        targetGuestToken &&
        approvalPollSuspendedByPagehide &&
        approvalPollSuspendedByPagehide.guestId === targetGuestId &&
        approvalPollSuspendedByPagehide.guestToken === targetGuestToken,
      );
    }

    function cancelApprovalPoll() {
      approvalPollGeneration += 1;
      clearApprovalPollTimer();
      activeApprovalPoll = null;
      clearSuspendedApprovalPoll();
      if (activeApprovalPollAbortController) {
        const ctrl = activeApprovalPollAbortController;
        activeApprovalPollAbortController = null;
        try { ctrl.abort(); } catch {}
      }
    }

    function abortActiveTerminalInfoLookups(isTeardown) {
      for (const ctrl of Array.from(activeTerminalInfoAbortControllers)) {
        activeTerminalInfoAbortControllers.delete(ctrl);
        if (isTeardown && typeof ctrl._markTeardown === "function") {
          ctrl._markTeardown();
        }
        try { ctrl.abort(); } catch {}
      }
    }

    function abortActivePoll() {
      clearPollRearmTimer();
      if (activePollAbortController) {
        const ctrl = activePollAbortController;
        activePollAbortController = null;
        try { ctrl.abort(); } catch {}
      }
    }

    function clearDisclosureResyncState() {
      disclosureResyncPending = false;
      disclosureResyncInFlight = false;
      abortActiveResync();
      activeResyncOverflowBuckets = new Map();
      activeResyncOverflowUnknownSeqCount = 0;
      clearDisclosureResyncRetry();
    }

    function renderFeedGapNotice() {
      const bar = document.getElementById("g-gap-notice");
      const textEl = document.getElementById("g-gap-notice-text");
      if (!bar || !textEl) return;
      const clearGapBar = () => {
        textEl.textContent = "";
        bar.classList.add("hidden");
        if (typeof bar.removeAttribute === "function") {
          bar.removeAttribute("data-gap-from");
          bar.removeAttribute("data-gap-to");
          bar.removeAttribute("data-gap-count");
          bar.removeAttribute("data-gap-min");
          bar.removeAttribute("data-gap-max");
          bar.removeAttribute("data-gap-certainty");
        }
      };
      if (!feedGapNotice) {
        clearGapBar();
        return;
      }
      const minLost =
        typeof feedGapNotice.minLost === "number" && Number.isFinite(feedGapNotice.minLost)
          ? Math.max(0, Math.floor(feedGapNotice.minLost))
          : (typeof feedGapNotice.missingCount === "number" && Number.isFinite(feedGapNotice.missingCount)
              ? Math.max(0, Math.floor(feedGapNotice.missingCount))
              : 0);
      const maxLost =
        typeof feedGapNotice.maxLost === "number" && Number.isFinite(feedGapNotice.maxLost)
          ? Math.max(minLost, Math.floor(feedGapNotice.maxLost))
          : minLost;
      if (maxLost <= 0) {
        clearGapBar();
        return;
      }
      const rangeLabel = feedGapNotice.fromSeq === feedGapNotice.toSeq
        ? ("seq " + feedGapNotice.fromSeq)
        : ("seq " + feedGapNotice.fromSeq + "〜" + feedGapNotice.toSeq);
      if (minLost === maxLost) {
        textEl.textContent =
          "高負荷により一部のイベントが欠落しました（" +
          rangeLabel +
          " / " +
          minLost +
          "件・サーバー保持上限超過）";
        bar.setAttribute("data-gap-count", String(minLost));
        bar.setAttribute("data-gap-certainty", "exact");
      } else if (minLost > 0) {
        textEl.textContent =
          "高負荷により一部のイベントが欠落しました（" +
          rangeLabel +
          " / 少なくとも" +
          minLost +
          "件・最大" +
          maxLost +
          "件・サーバー保持上限超過）";
        if (typeof bar.removeAttribute === "function") {
          bar.removeAttribute("data-gap-count");
        }
        bar.setAttribute("data-gap-certainty", "bounded");
      } else {
        textEl.textContent =
          "高負荷により一部のイベントが欠落した可能性があります（" +
          rangeLabel +
          " / 最大" +
          maxLost +
          "件欠落の可能性・サーバー保持上限超過）";
        if (typeof bar.removeAttribute === "function") {
          bar.removeAttribute("data-gap-count");
        }
        bar.setAttribute("data-gap-certainty", "possible");
      }
      bar.setAttribute("data-gap-from", String(feedGapNotice.fromSeq));
      bar.setAttribute("data-gap-to", String(feedGapNotice.toSeq));
      bar.setAttribute("data-gap-min", String(minLost));
      bar.setAttribute("data-gap-max", String(maxLost));
      bar.classList.remove("hidden");
    }

    function addSeqToOverflowRanges(ranges, seq) {
      const len = ranges.length;
      if (len === 0) {
        ranges.push({ lo: seq, hi: seq, count: 1, maxCount: 1, exact: true });
        return;
      }
      const last = ranges[len - 1];
      if (seq > last.hi) {
        if (last.exact && seq === last.hi + 1) {
          last.hi = seq;
          last.count += 1;
          last.maxCount = last.count;
          return;
        }
        ranges.push({ lo: seq, hi: seq, count: 1, maxCount: 1, exact: true });
      } else {
        let left = 0;
        let right = len;
        while (left < right) {
          const mid = (left + right) >>> 1;
          if (ranges[mid].hi < seq) left = mid + 1;
          else right = mid;
        }
        if (left < len && ranges[left].lo <= seq) {
          const cur = ranges[left];
          if (!cur.exact && seq !== cur.lo && seq !== cur.hi) {
            const span = cur.hi - cur.lo + 1;
            const prevMax = typeof cur.maxCount === "number" ? cur.maxCount : cur.count;
            if (cur.hi > cur.lo && cur.count === 2 && prevMax === 2) {
              // Only the two endpoints were previously observed, so the first interior seq is provably newly distinct.
              cur.count = 3;
              cur.maxCount = 3;
              if (cur.count >= span) {
                cur.count = span;
                cur.maxCount = span;
                cur.exact = true;
              }
            } else if (prevMax < span) {
              // Exact interior membership is no longer tracked once an interior observation may already exist:
              // keep guaranteed-distinct count conservative (never flip to exact on duplicate interior replays)
              // and raise only the conservative upper bound maxCount.
              cur.maxCount = prevMax + 1;
            }
          }
          return;
        }
        const prev = left > 0 ? ranges[left - 1] : null;
        const next = left < len ? ranges[left] : null;
        const touchPrev = Boolean(prev && prev.exact && seq === prev.hi + 1);
        const touchNext = Boolean(next && next.exact && seq === next.lo - 1);
        if (touchPrev && touchNext) {
          prev.hi = next.hi;
          prev.count += next.count + 1;
          prev.maxCount = prev.count;
          ranges.splice(left, 1);
          return;
        }
        if (touchPrev) {
          prev.hi = seq;
          prev.count += 1;
          prev.maxCount = prev.count;
          return;
        }
        if (touchNext) {
          next.lo = seq;
          next.count += 1;
          next.maxCount = next.count;
          return;
        }
        ranges.splice(left, 0, { lo: seq, hi: seq, count: 1, maxCount: 1, exact: true });
      }
      if (ranges.length > MAX_RESYNC_OVERFLOW_BUCKET_RANGES) {
        let bestIdx = 0;
        let bestGap = Infinity;
        let bestSpan = Infinity;
        for (let i = 0; i < ranges.length - 1; i += 1) {
          const a = ranges[i];
          const b = ranges[i + 1];
          const gap = b.lo - a.hi;
          const span = b.hi - a.lo + 1;
          if (gap < bestGap || (gap === bestGap && span < bestSpan)) {
            bestGap = gap;
            bestSpan = span;
            bestIdx = i;
          }
        }
        const a = ranges[bestIdx];
        const b = ranges[bestIdx + 1];
        const span = b.hi - a.lo + 1;
        const aMax = typeof a.maxCount === "number" ? a.maxCount : a.count;
        const bMax = typeof b.maxCount === "number" ? b.maxCount : b.count;
        const totalMin = Math.min(span, a.count + b.count);
        const totalMax = Math.min(span, aMax + bMax);
        ranges[bestIdx] = {
          lo: a.lo,
          hi: b.hi,
          count: totalMin,
          maxCount: Math.max(totalMin, totalMax),
          exact: totalMin === span,
        };
        ranges.splice(bestIdx + 1, 1);
      }
    }

    function addObservedSeqRange(ranges, rawLo, rawHi) {
      if (!Array.isArray(ranges) || typeof rawLo !== "number" || !Number.isFinite(rawLo)) return;
      const lo = Math.floor(rawLo);
      const hi = typeof rawHi === "number" && Number.isFinite(rawHi) ? Math.floor(rawHi) : lo;
      const start = Math.min(lo, hi);
      const end = Math.max(lo, hi);
      if (ranges.length === 0) {
        ranges.push([start, end]);
        return;
      }
      const last = ranges[ranges.length - 1];
      if (start > last[1] + 1) {
        ranges.push([start, end]);
        return;
      }
      if (start >= last[0] && start <= last[1] + 1) {
        if (end > last[1]) last[1] = end;
        return;
      }
      let left = 0;
      let right = ranges.length;
      while (left < right) {
        const mid = (left + right) >>> 1;
        if (ranges[mid][1] + 1 < start) {
          left = mid + 1;
        } else {
          right = mid;
        }
      }
      let mergedStart = start;
      let mergedEnd = end;
      let mergeEndIdx = left;
      while (mergeEndIdx < ranges.length && ranges[mergeEndIdx][0] <= mergedEnd + 1) {
        if (ranges[mergeEndIdx][0] < mergedStart) mergedStart = ranges[mergeEndIdx][0];
        if (ranges[mergeEndIdx][1] > mergedEnd) mergedEnd = ranges[mergeEndIdx][1];
        mergeEndIdx += 1;
      }
      ranges.splice(left, mergeEndIdx - left, [mergedStart, mergedEnd]);
    }

    function observedSeqRangesContain(ranges, targetSeq) {
      if (!Array.isArray(ranges) || typeof targetSeq !== "number" || !Number.isFinite(targetSeq)) {
        return false;
      }
      const target = Math.floor(targetSeq);
      let left = 0;
      let right = ranges.length - 1;
      while (left <= right) {
        const mid = (left + right) >>> 1;
        const r = ranges[mid];
        if (target < r[0]) {
          right = mid - 1;
        } else if (target > r[1]) {
          left = mid + 1;
        } else {
          return true;
        }
      }
      return false;
    }

    function countObservedSeqsInRange(ranges, lo, hi) {
      if (!Array.isArray(ranges) || ranges.length === 0 || hi < lo) return 0;
      let left = 0;
      let right = ranges.length;
      while (left < right) {
        const mid = (left + right) >>> 1;
        if (ranges[mid][1] < lo) left = mid + 1;
        else right = mid;
      }
      let total = 0;
      for (let i = left; i < ranges.length; i += 1) {
        const r = ranges[i];
        if (r[0] > hi) break;
        const overlapLo = r[0] > lo ? r[0] : lo;
        const overlapHi = r[1] < hi ? r[1] : hi;
        if (overlapHi >= overlapLo) {
          total += overlapHi - overlapLo + 1;
        }
      }
      return total;
    }

    function recordObservedEventSeqs(observedSeqs, ev, observedSeqsByKind) {
      if (!Array.isArray(observedSeqs) || !ev) return;
      const seq = typeof ev.seq === "number" && Number.isFinite(ev.seq) ? Math.floor(ev.seq) : null;
      const latest = eventLatestSeq(ev);
      const first = typeof ev.firstSeq === "number" && Number.isFinite(ev.firstSeq) ? Math.floor(ev.firstSeq) : null;
      let kindRanges = null;
      if (observedSeqsByKind instanceof Map && typeof ev.kind === "string" && ev.kind) {
        kindRanges = observedSeqsByKind.get(ev.kind);
        if (!kindRanges) {
          kindRanges = [];
          observedSeqsByKind.set(ev.kind, kindRanges);
        }
      }
      if (seq !== null) {
        addObservedSeqRange(observedSeqs, seq, seq);
        if (kindRanges) addObservedSeqRange(kindRanges, seq, seq);
      }
      if (latest !== null && latest !== seq) {
        addObservedSeqRange(observedSeqs, latest, latest);
        if (kindRanges) addObservedSeqRange(kindRanges, latest, latest);
      }
      if (first !== null && first !== seq && first !== latest) {
        addObservedSeqRange(observedSeqs, first, first);
        if (kindRanges) addObservedSeqRange(kindRanges, first, first);
      }
    }

    function collectSnapshotSeqIntervals(snapshotOrList) {
      if (!snapshotOrList) return [];
      if (!Array.isArray(snapshotOrList) && Array.isArray(snapshotOrList.observedSeqs)) {
        return snapshotOrList.observedSeqs;
      }
      const list = Array.isArray(snapshotOrList) ? snapshotOrList : snapshotOrList.list;
      if (!Array.isArray(list) || list.length === 0) return [];
      const exactRanges = [];
      for (let i = 0; i < list.length; i += 1) {
        recordObservedEventSeqs(exactRanges, list[i]);
      }
      return exactRanges;
    }

    function subtractSeqIntervals(lo, hi, covered) {
      if (hi < lo) return [];
      if (!Array.isArray(covered) || covered.length === 0) return [[lo, hi]];
      let left = 0;
      let right = covered.length;
      while (left < right) {
        const mid = (left + right) >>> 1;
        if (covered[mid][1] < lo) left = mid + 1;
        else right = mid;
      }
      const out = [];
      let cur = lo;
      for (let i = left; i < covered.length && cur <= hi; i += 1) {
        const cLo = covered[i][0];
        const cHi = covered[i][1];
        if (cLo > hi) break;
        if (cLo > cur) {
          out.push([cur, Math.min(hi, cLo - 1)]);
        }
        if (cHi >= cur) {
          cur = cHi + 1;
        }
      }
      if (cur <= hi) {
        out.push([cur, hi]);
      }
      return out;
    }

    function recordResyncOverflowEvent(ev, entryRev) {
      if (!ev || typeof ev !== "object") return;
      const ovSeq = eventLatestSeq(ev);
      if (ovSeq == null) {
        activeResyncOverflowUnknownSeqCount += 1;
        return;
      }
      const evRev = extractDisclosureRevision(ev);
      const bucketKey = (entryRev || "") + "|" + (evRev || "") + "|" + (ev.kind || "");
      const existing = activeResyncOverflowBuckets.get(bucketKey);
      if (existing) {
        if (ovSeq < existing.minSeq) existing.minSeq = ovSeq;
        if (ovSeq > existing.maxSeq) existing.maxSeq = ovSeq;
        existing.count += 1;
        addSeqToOverflowRanges(existing.ranges, ovSeq);
      } else {
        activeResyncOverflowBuckets.set(bucketKey, {
          minSeq: ovSeq,
          maxSeq: ovSeq,
          count: 1,
          ranges: [{ lo: ovSeq, hi: ovSeq, count: 1, maxCount: 1, exact: true }],
          kind: ev.kind || "",
          entryRev,
          evRev,
        });
      }
    }

    function snapshotHasSeq(snapshotOrList, targetSeq) {
      if (!snapshotOrList || targetSeq == null || typeof targetSeq !== "number" || !Number.isFinite(targetSeq)) {
        return false;
      }
      if (!Array.isArray(snapshotOrList) && Array.isArray(snapshotOrList.observedSeqs)) {
        return observedSeqRangesContain(snapshotOrList.observedSeqs, targetSeq);
      }
      const list = Array.isArray(snapshotOrList) ? snapshotOrList : snapshotOrList.list;
      if (!Array.isArray(list)) return false;
      const target = Math.floor(targetSeq);
      for (let i = 0; i < list.length; i += 1) {
        const ev = list[i];
        if (!ev) continue;
        const first = typeof ev.firstSeq === "number" ? ev.firstSeq : null;
        const seq = typeof ev.seq === "number" ? ev.seq : null;
        const latest = eventLatestSeq(ev);
        if (first === target || seq === target || latest === target) return true;
      }
      return false;
    }
    function stopLiveBackgroundTasks() {
      cancelApprovalPoll();
      clearDisclosureResyncRetry();
      clearSseReconnectTimer();
      abortActiveResync();
      abortActiveTerminalInfoLookups(true);
      abortActivePoll();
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
      clearDisclosureResyncState();
      if (activeEventSource) {
        try { activeEventSource.close(); } catch {}
        activeEventSource = null;
      }
    }

    // Defer teardown to pagehide rather than beforeunload: a canceled navigation
    // fires beforeunload with no subsequent pagehide/pageshow, which would
    // otherwise freeze an already-approved guest's EventSource and timers.
    window.addEventListener("pagehide", (event) => {
      const isExplicitNonPersisted = Boolean(event && event.persisted === false);
      let suspendedAuth = null;
      if (!isExplicitNonPersisted && !liveStarted && streamState === "active" && guestId && guestToken) {
        if (
          hasActiveApprovalPollFor(guestId, guestToken) ||
          isApprovalPollSuspendedFor(guestId, guestToken)
        ) {
          suspendedAuth = { guestId, guestToken };
        }
      }
      stopLiveBackgroundTasks();
      approvalPollSuspendedByPagehide = suspendedAuth;
    });
    window.addEventListener("pageshow", (event) => {
      const isPersisted = Boolean(event && event.persisted);
      if (!liveStarted) {
        if (
          isPersisted &&
          streamState === "active" &&
          guestId &&
          guestToken &&
          isApprovalPollSuspendedFor(guestId, guestToken)
        ) {
          clearSuspendedApprovalPoll();
          void pollApproval();
        } else if (isPersisted) {
          clearSuspendedApprovalPoll();
        }
        return;
      }
      if (streamState !== "active" || !guestToken) return;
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
        syncEpoch += 1;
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
        const locOrigin =
          (typeof window !== "undefined" && window.location && window.location.origin) ||
          (typeof location !== "undefined" ? location.origin : "");
        return new URL(rawAdvertised, locOrigin || undefined).pathname.replace(/\\/+$/, "");
      } catch {
        return "";
      }
    }

    function buildGuestRuntimeUrl(endpointPath, extraParams) {
      const loc =
        (typeof window !== "undefined" && window.location) ||
        (typeof location !== "undefined" ? location : { origin: "", href: "" });
      const runtimeHref = loc.href || loc.origin;
      const u = new URL(runtimeHref);
      let mountPath = u.pathname.replace(/\\/+$/, "");
      const renderedPagePath =
        typeof document !== "undefined" && document.body && document.body.dataset
          ? document.body.dataset.pagePath
          : undefined;
      if (renderedPagePath === "/") {
        // Sidecar served the mount root directly: keep the entire external mount path intact.
      } else if (renderedPagePath === "/guest" || renderedPagePath === "/live") {
        if (mountPath === renderedPagePath || mountPath.endsWith(renderedPagePath)) {
          mountPath = mountPath.slice(0, -renderedPagePath.length);
        }
      } else {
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
      }
      const ep = splitEndpointPathAndQuery(endpointPath);
      const parsedEndpoint = new URL(ep.rawPath, "http://peekfeed.invalid");
      const target = new URL(u.origin);
      target.pathname = mountPath + parsedEndpoint.pathname;
      const rawBaseQuery = u.search.startsWith("?") ? u.search.slice(1) : "";
      const stripBaseKeys = getOwnedQueryKeysForEndpoint(parsedEndpoint.pathname);
      target.search = mergeRawQuery(rawBaseQuery, ep.rawQuery, extraParams, stripBaseKeys);
      target.hash = "";
      return target.toString();
    }

    function buildGuestShareEndpointUrl(endpointPath, extraParams) {
      const ep = splitEndpointPathAndQuery(endpointPath);
      const locOrigin =
        (typeof window !== "undefined" && window.location && window.location.origin) ||
        (typeof location !== "undefined" ? location.origin : "");
      const rawBase = document.body.dataset.shareUrl || locOrigin;
      try {
        const parsed = new URL(rawBase, locOrigin || undefined);
        const parsedEp = new URL(ep.rawPath, "http://peekfeed.invalid");
        const basePath = parsed.pathname.replace(/\\/+$/, "");
        const target = new URL(parsed.origin);
        target.pathname = basePath + parsedEp.pathname;
        const rawBaseQuery = parsed.search.startsWith("?") ? parsed.search.slice(1) : "";
        const stripBaseKeys = getOwnedQueryKeysForEndpoint(parsedEp.pathname);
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

    function getOwnedQueryKeysForEndpoint(pathname) {
      if (isStreamEventsPath(pathname)) return getStreamEventsOwnedQueryKeys();
      if (pathname === "/api/stream/sse" || pathname.endsWith("/api/stream/sse")) return ["afterSeq"];
      if (pathname === "/api/stream/search" || pathname.endsWith("/api/stream/search")) return ["q"];
      return null;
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
      if (!targetFile || typeof targetFile !== "string") return true;
      const p = isPlainRecordObject(ev && ev.payload) ? ev.payload : {};
      if (typeof p.filePath === "string" && p.filePath === targetFile) return true;
      if (Array.isArray(p.touchedFiles) && p.touchedFiles.includes(targetFile)) return true;
      const base = splitFilePath(targetFile).base;
      const hay = [p.text, p.summary, p.command, p.title, p.diffSummary]
        .filter((v) => typeof v === "string" && v.length > 0)
        .join(" ");
      if (!hay) return false;
      return hay.indexOf(targetFile) !== -1 || (base && hay.indexOf(base) !== -1);
    }

    function eventMatchesQuery(ev, qLower) {
      if (!qLower) return true;
      const p = isPlainRecordObject(ev && ev.payload) ? ev.payload : {};
      const parts = [];
      if (ev.kind === "chat") {
        parts.push(p.text, p.role, isPlainRecordObject(p.speaker) ? p.speaker.name : "");
        if (Array.isArray(p.attachments)) {
          p.attachments.forEach((a) => {
            if (isPlainRecordObject(a)) parts.push(a.name, a.summary);
          });
        }
      } else if (ev.kind === "activity") {
        const info = humanizeToolEvent(ev);
        parts.push(p.toolName, info.label, p.summary, p.command, p.filePath, p.diffSummary);
      } else if (ev.kind === "file_change") {
        parts.push(p.filePath, p.changeType, p.diffSummary, p.diffPatch);
      } else if (ev.kind === "subagent_summary") {
        parts.push(p.title, p.summary, p.status);
        if (Array.isArray(p.touchedFiles)) {
          parts.push(p.touchedFiles.filter((f) => typeof f === "string" && f.length > 0).join(" "));
        }
      }
      return parts
        .filter((v) => typeof v === "string" && v.length > 0)
        .join(" ")
        .toLowerCase()
        .indexOf(qLower) !== -1;
    }

    function stableJson(val) {
      if (val === null || typeof val !== "object") return JSON.stringify(val);
      if (Array.isArray(val)) return "[" + val.map(stableJson).join(",") + "]";
      const keys = Object.keys(val).sort();
      return "{" + keys.map((k) => JSON.stringify(k) + ":" + stableJson(val[k])).join(",") + "}";
    }

    function extractDisclosureConfig(src) {
      if (src && typeof src === "object" && src.disclosure && typeof src.disclosure === "object") {
        return src.disclosure;
      }
      return null;
    }

    function extractDisclosureRevision(src) {
      if (!src || typeof src !== "object") return null;
      if (typeof src.disclosureRevision === "number" || typeof src.disclosureRevision === "string") {
        return String(src.disclosureRevision);
      }
      return null;
    }

    function parseNumericRevision(rev) {
      if (rev === null || rev === undefined) return null;
      const s = String(rev);
      if (!/^[0-9]+$/.test(s)) return null;
      const n = Number(s);
      return Number.isSafeInteger(n) ? n : null;
    }

    function buildDisclosureSignature(src, fallbackLevel) {
      const cfg = extractDisclosureConfig(src);
      const rev = extractDisclosureRevision(src);
      const lvl = (cfg && cfg.level) || (src && (src.disclosureLevel || src.level)) || fallbackLevel || null;
      if (!cfg && rev === null && !lvl) return null;
      const base = cfg ? stableJson(cfg) : stableJson({ level: lvl });
      return rev !== null ? (base + "|rev:" + rev) : base;
    }

    function recordDisclosurePolicy(src, fallbackLevel) {
      const cfg = extractDisclosureConfig(src);
      const rev = extractDisclosureRevision(src);
      const revNum = parseNumericRevision(rev);
      const lvl = (cfg && cfg.level) || (src && (src.disclosureLevel || src.level)) || fallbackLevel || null;
      const prevRev = currentDisclosureRevision;
      const prevCfg = currentDisclosureConfig;
      const preserveFullConfigForLevelOnly = Boolean(
        !cfg &&
        prevCfg !== null &&
        (!lvl || prevCfg.level === lvl) &&
        (prevRev === null || rev === null || rev === prevRev),
      );
      if (lvl) {
        disclosureLevel = lvl;
        lastDisclosureLevel = lvl;
      }
      if (cfg) {
        currentDisclosureConfig = Object.assign({}, cfg);
      } else if (lvl && currentDisclosureConfig && currentDisclosureConfig.level !== lvl) {
        currentDisclosureConfig = Object.assign({}, currentDisclosureConfig, { level: lvl });
      }
      if (rev !== null) {
        currentDisclosureRevision = rev;
      }
      if (revNum !== null) {
        observedDisclosureRevision =
          observedDisclosureRevision === null ? revNum : Math.max(observedDisclosureRevision, revNum);
      }
      if (preserveFullConfigForLevelOnly) {
        const effRev = rev !== null ? rev : prevRev;
        lastDisclosureSignature = effRev !== null ? (stableJson(prevCfg) + "|rev:" + effRev) : stableJson(prevCfg);
        return;
      }
      const sig = buildDisclosureSignature(src, lvl);
      if (sig !== null && (cfg || rev !== null || lastDisclosureSignature === null)) {
        lastDisclosureSignature = sig;
      }
    }

    function isTerminalStreamStatus(status) {
      return status === 401 || status === 403 || status === 410;
    }

    function applyTerminalStreamResponse(res, activeEpoch, opts) {
      if (!res || !isTerminalStreamStatus(res.status)) return Promise.resolve();
      if (typeof activeEpoch === "number" && activeEpoch !== syncEpoch) return Promise.resolve();
      if (streamState !== "active") return Promise.resolve();
      const status = res.status;
      clearDisclosureResyncState();

      // Immediately transition out of LIVE and stop all live background activity on terminal headers.
      if (status === 410) {
        applyLifetimeSnapshot({ state: "stopped", remainingMs: 0 });
      } else {
        setHeaderState("stopped");
        const waitEl = document.getElementById("g-wait");
        if (waitEl) waitEl.textContent = "切断されました";
      }

      const stoppedEpoch = syncEpoch;
      const options = opts && typeof opts === "object" ? opts : {};
      const externalSignal = options.signal;
      const abortResponse = typeof options.abortResponse === "function" ? options.abortResponse : null;
      const timeoutMs =
        typeof options.timeoutMs === "number" && options.timeoutMs > 0
          ? options.timeoutMs
          : DISCLOSURE_RESYNC_FETCH_TIMEOUT_MS;

      if (externalSignal && externalSignal.aborted) {
        if (abortResponse) {
          try { abortResponse(); } catch {}
        }
        return Promise.resolve();
      }

      let abortedByTeardown = false;
      const refineController = typeof AbortController === "function" ? new AbortController() : null;
      let refineTimeout = null;
      const abortTrackedRefinement = () => {
        if (refineController && !refineController.signal.aborted) {
          try { refineController.abort(); } catch {}
        }
        if (refineTimeout && typeof refineTimeout.abort === "function") {
          try { refineTimeout.abort(); } catch {}
        }
      };
      const teardownHandle = {
        _markTeardown: () => {
          abortedByTeardown = true;
        },
        abort: abortTrackedRefinement,
      };
      activeTerminalInfoAbortControllers.add(teardownHandle);

      const onExternalAbort = () => {
        abortTrackedRefinement();
      };
      if (externalSignal && typeof externalSignal.addEventListener === "function") {
        externalSignal.addEventListener("abort", onExternalAbort, { once: true });
      }

      refineTimeout = createFetchTimeout(
        timeoutMs,
        refineController ? refineController.signal : externalSignal,
      );

      let cleanedUp = false;
      const cleanupRefinement = (shouldAbortBody) => {
        if (cleanedUp) return;
        cleanedUp = true;
        refineTimeout.cleanup();
        if (externalSignal && typeof externalSignal.removeEventListener === "function") {
          externalSignal.removeEventListener("abort", onExternalAbort);
        }
        activeTerminalInfoAbortControllers.delete(teardownHandle);
        if (shouldAbortBody && abortResponse) {
          try { abortResponse(); } catch {}
        }
      };

      const isStillCurrent = () =>
        !abortedByTeardown &&
        syncEpoch === stoppedEpoch &&
        streamState === "stopped" &&
        (!externalSignal || !externalSignal.aborted);

      const finishWithBody = (errBody, bodyAbortedOrTimedOut) => {
        if (!isStillCurrent()) {
          cleanupRefinement(bodyAbortedOrTimedOut);
          return Promise.resolve();
        }
        const code = errBody && typeof errBody.code === "string" ? errBody.code : "";
        const reason =
          errBody && typeof (errBody.reason || errBody.error) === "string"
            ? String(errBody.reason || errBody.error)
            : "";
        const lowerReason = reason.toLowerCase();

        if (code === "STREAM_EXPIRED" || lowerReason.indexOf("expired") !== -1) {
          cleanupRefinement(false);
          applyLifetimeSnapshot({ state: "expired", remainingMs: 0 });
          return Promise.resolve();
        }
        if (status === 410) {
          cleanupRefinement(bodyAbortedOrTimedOut);
          return Promise.resolve();
        }
        if (code === "STREAM_STOPPED") {
          cleanupRefinement(false);
          applyLifetimeSnapshot({ state: "stopped", remainingMs: 0 });
          return Promise.resolve();
        }
        if (code === "GUEST_NOT_APPROVED" || bodyAbortedOrTimedOut || refineTimeout.isTimedOut()) {
          cleanupRefinement(bodyAbortedOrTimedOut || refineTimeout.isTimedOut());
          return Promise.resolve();
        }

        const infoFetchOpts = refineTimeout.signal ? { signal: refineTimeout.signal } : {};
        let infoFetchPromise;
        try {
          infoFetchPromise = fetch(buildGuestRuntimeUrl("/api/info"), infoFetchOpts);
        } catch {
          cleanupRefinement(false);
          return Promise.resolve();
        }
        return refineTimeout.race(infoFetchPromise)
          .then((infoRes) => {
            if (!isStillCurrent()) return null;
            if (!infoRes || !infoRes.ok || typeof infoRes.json !== "function") return null;
            return refineTimeout.race(infoRes.json());
          })
          .then((info) => {
            if (!isStillCurrent()) return;
            if (info && (info.state === "expired" || info.state === "stopped")) {
              cleanupRefinement(false);
              applyLifetimeSnapshot({ state: info.state, remainingMs: 0 });
            }
          })
          .catch(() => {})
          .finally(() => {
            cleanupRefinement(false);
          });
      };

      return new Promise((resolve) => {
        let settled = false;
        const done = (errBody, bodyAbortedOrTimedOut) => {
          if (settled) return;
          settled = true;
          if (bodyAbortedOrTimedOut && abortResponse) {
            try { abortResponse(); } catch {}
          }
          Promise.resolve(finishWithBody(errBody, bodyAbortedOrTimedOut)).then(resolve, resolve);
        };

        let bodyPromise = null;
        try {
          bodyPromise = typeof res.json === "function" ? Promise.resolve(res.json()) : null;
        } catch {
          bodyPromise = null;
        }
        if (!bodyPromise) {
          done(null, false);
          return;
        }

        bodyPromise.then(
          (val) => done(val, false),
          () => done(null, abortedByTeardown || refineTimeout.isTimedOut()),
        );
        refineTimeout.race(new Promise(() => {})).catch(() => {
          done(null, true);
        });
      });
    }

    async function applyTerminalStreamStatus(status, errBody, activeEpoch, opts) {
      if (typeof activeEpoch === "number" && activeEpoch !== syncEpoch) return;
      if (streamState !== "active") return;
      clearDisclosureResyncState();
      const code = errBody && typeof errBody.code === "string" ? errBody.code : "";
      const reason =
        errBody && typeof (errBody.reason || errBody.error) === "string"
          ? String(errBody.reason || errBody.error)
          : "";
      const lowerReason = reason.toLowerCase();

      if (status === 410) {
        const nextState =
          code === "STREAM_EXPIRED" || lowerReason.indexOf("expired") !== -1
            ? "expired"
            : "stopped";
        applyLifetimeSnapshot({ state: nextState, remainingMs: 0 });
        return;
      }

      if (code === "STREAM_EXPIRED" || lowerReason.indexOf("expired") !== -1) {
        applyLifetimeSnapshot({ state: "expired", remainingMs: 0 });
        return;
      }
      if (code === "STREAM_STOPPED") {
        applyLifetimeSnapshot({ state: "stopped", remainingMs: 0 });
        return;
      }
      if (code === "GUEST_NOT_APPROVED") {
        setHeaderState("stopped");
        const waitEl = document.getElementById("g-wait");
        if (waitEl) waitEl.textContent = "切断されました";
        return;
      }

      const options = opts && typeof opts === "object" ? opts : {};
      const externalSignal = options.signal;
      const timeoutMs =
        typeof options.timeoutMs === "number" && options.timeoutMs > 0
          ? options.timeoutMs
          : DISCLOSURE_RESYNC_FETCH_TIMEOUT_MS;

      setHeaderState("stopped");
      const waitEl = document.getElementById("g-wait");
      if (waitEl) waitEl.textContent = "切断されました";
      const stoppedEpoch = syncEpoch;

      let abortedByTeardown = false;

      if (!externalSignal || !externalSignal.aborted) {
        const infoController = typeof AbortController === "function" ? new AbortController() : null;
        const onExternalAbort = () => {
          if (infoController && !infoController.signal.aborted) {
            try { infoController.abort(); } catch {}
          }
        };
        if (infoController) {
          infoController._markTeardown = () => {
            abortedByTeardown = true;
          };
          activeTerminalInfoAbortControllers.add(infoController);
        }
        if (externalSignal && typeof externalSignal.addEventListener === "function") {
          externalSignal.addEventListener("abort", onExternalAbort, { once: true });
        }
        const infoTimeout = createFetchTimeout(
          timeoutMs,
          infoController ? infoController.signal : externalSignal,
        );
        try {
          const infoFetchOpts = infoTimeout.signal ? { signal: infoTimeout.signal } : {};
          const infoRes = await infoTimeout.race(fetch(buildGuestRuntimeUrl("/api/info"), infoFetchOpts));
          if (abortedByTeardown || syncEpoch !== stoppedEpoch || streamState !== "stopped") return;
          if (infoRes && infoRes.ok) {
            const info = await infoTimeout.race(infoRes.json());
            if (abortedByTeardown || syncEpoch !== stoppedEpoch || streamState !== "stopped") return;
            if (info && (info.state === "expired" || info.state === "stopped")) {
              if (infoController) {
                activeTerminalInfoAbortControllers.delete(infoController);
              }
              applyLifetimeSnapshot({ state: info.state, remainingMs: 0 });
              return;
            }
          }
        } catch {} finally {
          infoTimeout.cleanup();
          if (externalSignal && typeof externalSignal.removeEventListener === "function") {
            externalSignal.removeEventListener("abort", onExternalAbort);
          }
          if (infoController) {
            activeTerminalInfoAbortControllers.delete(infoController);
          }
        }
      }
    }

    function sanitizeEventForClientDisclosure(ev, level, opts) {
      if (!ev || !isPlainRecordObject(ev.payload)) return ev;
      const stripRevocable = typeof opts === "boolean" ? opts : Boolean(opts && opts.stripRevocable);
      const cfg =
        opts && typeof opts === "object" && opts.config !== undefined
          ? opts.config
          : currentDisclosureConfig;
      const disallowRawStdout =
        stripRevocable ||
        Boolean(cfg && (cfg.includeRawStdout === false || cfg.rawStdout === false));
      const disallowRawFile =
        stripRevocable ||
        Boolean(cfg && (cfg.includeRawFileContent === false || cfg.rawFileContent === false));
      const disallowSubagentLogs =
        stripRevocable ||
        Boolean(cfg && (cfg.includeSubagentLogs === false || cfg.subagentLogs === false));
      const disallowAttachments =
        stripRevocable ||
        Boolean(cfg && cfg.attachmentPolicy === "summary_only");
      let nextPayload = null;
      const ensureCopy = () => {
        if (!nextPayload) nextPayload = Object.assign({}, ev.payload);
        return nextPayload;
      };
      const addSuppressed = (field) => {
        const copy = ensureCopy();
        const suppressed = Array.isArray(copy.suppressedFields)
          ? copy.suppressedFields.slice()
          : [];
        if (!suppressed.includes(field)) suppressed.push(field);
        copy.suppressedFields = suppressed;
      };
      if (ev.kind === "activity") {
        if (disallowRawStdout && ev.payload.rawStdout !== undefined) {
          delete ensureCopy().rawStdout;
          addSuppressed("rawStdout");
        }
        if (disallowRawFile && ev.payload.rawFileContent !== undefined) {
          delete ensureCopy().rawFileContent;
          addSuppressed("rawFileContent");
        }
        if ((disallowRawStdout || disallowRawFile) && ev.payload.rawOutput !== undefined) {
          delete ensureCopy().rawOutput;
        }
      } else if (ev.kind === "file_change") {
        if (disallowRawFile && ev.payload.rawFileContent !== undefined) {
          delete ensureCopy().rawFileContent;
          addSuppressed("rawFileContent");
        }
        if (disallowRawFile && ev.payload.rawOutput !== undefined) {
          delete ensureCopy().rawOutput;
        }
      } else if (ev.kind === "subagent_summary") {
        const explicitlyAuthorized = !stripRevocable && ev.payload.logsHidden === false;
        const hideLogs =
          stripRevocable ||
          ev.payload.logsHidden === true ||
          (disallowSubagentLogs && !explicitlyAuthorized);
        if (hideLogs) {
          if (ev.payload.transcript !== undefined) {
            delete ensureCopy().transcript;
          }
          if (ev.payload.toolLog !== undefined) {
            delete ensureCopy().toolLog;
          }
          if (ev.payload.logsHidden !== true) {
            ensureCopy().logsHidden = true;
          }
        } else if (level === "activity_only" && ev.payload.transcript !== undefined) {
          delete ensureCopy().transcript;
        }
      } else if (ev.kind === "chat" && disallowAttachments && Array.isArray(ev.payload.attachments)) {
        let changedAtt = false;
        const safeAtts = ev.payload.attachments.map((att) => {
          if (!isPlainRecordObject(att) || (!att.shared && att.url === undefined)) return att;
          changedAtt = true;
          const copy = Object.assign({}, att, { shared: false });
          delete copy.url;
          return copy;
        });
        if (changedAtt) {
          ensureCopy().attachments = safeAtts;
        }
      }
      return nextPayload ? Object.assign({}, ev, { payload: nextPayload }) : ev;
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

    function createResyncLiveBuffer(maxCount, maxBytes, dropOnOverflow) {
      return {
        items: [],
        bytes: 0,
        overflowed: false,
        dropOnOverflow: dropOnOverflow !== false,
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
      if (!buf) return false;
      const wireEv = normalizeWireEvent(ev);
      if (!wireEv) return false;
      const revStr = revision !== null && revision !== undefined ? String(revision) : null;
      if (buf.overflowed) {
        if (!buf.dropOnOverflow) {
          recordResyncOverflowEvent(wireEv, revStr);
        }
        return false;
      }
      const itemBytes = estimateResyncLiveEventBytes(wireEv, rawText);
      if (buf.items.length >= buf.maxCount || buf.bytes + itemBytes > buf.maxBytes) {
        buf.overflowed = true;
        if (buf.dropOnOverflow) {
          buf.items.length = 0;
          buf.bytes = 0;
        } else {
          recordResyncOverflowEvent(wireEv, revStr);
        }
        return false;
      }
      buf.items.push({ ev: wireEv, revision });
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
          const p = Promise.resolve(promise);
          p.catch(() => {});
          return Promise.race([p, abortPromise]);
        },
        isTimedOut() {
          return timedOut;
        },
        abort(reason) {
          triggerAbort(reason || new Error("Request aborted"));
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
      const wireEv = normalizeWireEvent(ev);
      if (!wireEv || !isEventAllowedByDisclosure(wireEv, disclosureLevel)) return false;
      const safeEv = sanitizeEventForClientDisclosure(wireEv, disclosureLevel);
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
          typeof ev.payload.goal !== "string"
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

      if (newestGoal !== null) {
        if (lastStatusGoal === null) return newestGoal;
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
      if (resolvedGoal === null && !showPlaceholder) return;
      const goalEl = document.getElementById("g-goal");
      goalEl.textContent = "";
      goalEl.innerHTML = resolvedGoal ? hl(resolvedGoal) : "セッションを待機中...";
      updateDocumentMetadata(lastStatusTitle, resolvedGoal);
    }

    function clearClientStateForDisclosureResync() {
      pruneClientStateForDisclosure(disclosureLevel, { failClosedRevocable: true });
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
        feedGapNotice = null;
        renderFeedGapNotice();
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
        const safeEv = sanitizeEventForClientDisclosure(ev, level, opts);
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

    function isSseEventCompatibleWithRevision(rawEv, sseRev, expectedRev) {
      if (expectedRev === null || expectedRev === undefined) return true;
      const expectedStr = String(expectedRev);
      const evRev = extractDisclosureRevision(rawEv);
      if (evRev !== null && evRev !== expectedStr) return false;
      if (sseRev === null || sseRev === undefined) return false;
      return String(sseRev) === expectedStr;
    }

    function isEventAlreadyInSnapshot(snapshot, rawEv, evSeq) {
      if (!snapshot || !rawEv) return true;
      const hasId = rawEv.id != null && rawEv.id !== "";
      if (hasId) {
        const existing = snapshot.byId ? snapshot.byId.get(String(rawEv.id)) : null;
        if (!existing) return false;
        if (evSeq == null) return true;
        const incomingFirst =
          typeof rawEv.firstSeq === "number" && Number.isFinite(rawEv.firstSeq)
            ? rawEv.firstSeq
            : evSeq;
        if (incomingFirst != null && (existing.firstSeq == null || incomingFirst < existing.firstSeq)) {
          return false;
        }
        return existing.latestSeq != null && evSeq <= existing.latestSeq;
      }
      if (evSeq != null && snapshot.seenNoIdSeqs && snapshot.seenNoIdSeqs.has("s:" + evSeq)) {
        return true;
      }
      return false;
    }

    function mergeBufferedEventsIntoSnapshot(
      snapshot,
      bufferedItems,
      targetLevel,
      targetConfig,
      expectedRev,
      unverifiedBoundarySeq,
    ) {
      const startCursor = typeof snapshot.cursor === "number" ? snapshot.cursor : 0;
      if (!Array.isArray(snapshot.observedSeqs)) {
        snapshot.observedSeqs = [];
      }
      if (!(snapshot.observedSeqsByKind instanceof Map)) {
        snapshot.observedSeqsByKind = new Map();
      }
      let contiguousCursor = startCursor;
      let maxMergedSeq = startCursor;
      let mergedCount = 0;
      if (!Array.isArray(bufferedItems) || bufferedItems.length === 0) {
        return { contiguousCursor, maxMergedSeq, mergedCount };
      }
      const effLevel = targetLevel || disclosureLevel;
      const effConfig = targetConfig !== undefined ? targetConfig : currentDisclosureConfig;
      const expectedStr = expectedRev !== null && expectedRev !== undefined ? String(expectedRev) : null;
      const candidates = [];
      for (let i = 0; i < bufferedItems.length; i += 1) {
        const entry = bufferedItems[i];
        const rawEv = normalizeWireEvent(entry && entry.ev ? entry.ev : entry);
        const entryRev = entry && entry.ev !== undefined ? entry.revision : null;
        if (!rawEv || !isEventAllowedByDisclosure(rawEv, effLevel)) continue;
        if (!isSseEventCompatibleWithRevision(rawEv, entryRev, expectedStr)) continue;
        const evSeq = eventLatestSeq(rawEv);
        if (expectedStr === null && unverifiedBoundarySeq !== null && unverifiedBoundarySeq !== undefined && evSeq != null && evSeq <= unverifiedBoundarySeq) {
          continue;
        }
        if (isEventAlreadyInSnapshot(snapshot, rawEv, evSeq)) {
          recordObservedEventSeqs(snapshot.observedSeqs, rawEv, snapshot.observedSeqsByKind);
          continue;
        }
        candidates.push({ rawEv, evSeq, idx: i });
      }
      candidates.sort((a, b) => {
        const aSeq = a.evSeq == null ? Infinity : a.evSeq;
        const bSeq = b.evSeq == null ? Infinity : b.evSeq;
        return (aSeq - bSeq) || (a.idx - b.idx);
      });
      for (let i = 0; i < candidates.length; i += 1) {
        const rawEv = candidates[i].rawEv;
        const evSeq = candidates[i].evSeq;
        if (isEventAlreadyInSnapshot(snapshot, rawEv, evSeq)) {
          recordObservedEventSeqs(snapshot.observedSeqs, rawEv, snapshot.observedSeqsByKind);
          continue;
        }
        const safeEv = sanitizeEventForClientDisclosure(rawEv, effLevel, { config: effConfig });
        const safeLatest = eventLatestSeq(safeEv);
        if (safeLatest != null && safeLatest > maxMergedSeq) {
          maxMergedSeq = safeLatest;
        }
        recordObservedEventSeqs(snapshot.observedSeqs, safeEv, snapshot.observedSeqsByKind);
        const res = upsertEventRecord(snapshot.list, snapshot.byId, snapshot.seenNoIdSeqs, safeEv);
        if (res.changed) {
          mergedCount += 1;
          if (res.payloadUpdated !== false) {
            if (safeEv.kind === "goal_update" && safeEv.payload && typeof safeEv.payload.goal === "string") {
              if (safeLatest == null || snapshot.latestGoalSeq == null || safeLatest >= snapshot.latestGoalSeq) {
                snapshot.latestGoal = safeEv.payload.goal;
                if (safeLatest != null) snapshot.latestGoalSeq = safeLatest;
              }
            }
            if (safeEv.kind === "goal_update" || safeEv.kind === "file_change" || safeEv.kind === "subagent_summary") {
              snapshot.needsStatusRefresh = true;
            }
          }
        }
        if (evSeq != null && evSeq > contiguousCursor && evSeq <= contiguousCursor + 1) {
          contiguousCursor = evSeq;
        }
      }
      if (maxMergedSeq > snapshot.cursor) {
        snapshot.cursor = maxMergedSeq;
      }
      return { contiguousCursor, maxMergedSeq, mergedCount };
    }

    function commitRebuiltSnapshot(
      snapshot,
      bufferedItems,
      targetLevel,
      targetConfig,
      expectedRev,
      unverifiedBoundarySeq,
    ) {
      if (streamState !== "active") return;
      const effLevel = targetLevel || disclosureLevel;
      const effConfig = targetConfig !== undefined ? targetConfig : currentDisclosureConfig;
      const effRev = expectedRev !== undefined ? expectedRev : currentDisclosureRevision;

      if (Array.isArray(bufferedItems) && bufferedItems.length > 0) {
        mergeBufferedEventsIntoSnapshot(
          snapshot,
          bufferedItems,
          effLevel,
          effConfig,
          effRev,
          unverifiedBoundarySeq,
        );
      }

      const snapList = snapshot.list;
      const snapshotMaxSeq = typeof snapshot.cursor === "number" ? snapshot.cursor : 0;
      const needsStatusRefresh = Boolean(snapshot.needsStatusRefresh);

      received.length = 0;
      byEventId.clear();
      seenNoIdSeqs.clear();
      for (let i = 0; i < snapList.length; i += 1) {
        const entry = snapList[i];
        received.push(entry);
        if (entry && entry.id != null && entry.id !== "") {
          byEventId.set(String(entry.id), entry);
        } else if (entry) {
          const evLatest = eventLatestSeq(entry);
          if (evLatest != null) seenNoIdSeqs.add("s:" + evLatest);
        }
      }
      maxSeenSeq = snapshotMaxSeq;
      if (effRev !== null && effRev !== undefined) {
        initialHistoryDisclosureRevision = String(effRev);
      }
      feedGapNotice = snapshot.gapNotice ? Object.assign({}, snapshot.gapNotice) : null;
      renderFeedGapNotice();
      if (needsStatusRefresh) {
        scheduleRefreshStatus();
      }
    }

    function isValidStreamEventsPage(payload, requestedCursor) {
      if (!isPlainRecordObject(payload)) return false;
      if (!Object.prototype.hasOwnProperty.call(payload, "events") || !Array.isArray(payload.events)) {
        return false;
      }
      if (
        !Object.prototype.hasOwnProperty.call(payload, "nextCursor") ||
        typeof payload.nextCursor !== "number" ||
        !Number.isSafeInteger(payload.nextCursor) ||
        payload.nextCursor < 0
      ) {
        return false;
      }
      if (payload.events.length === 0) {
        return payload.nextCursor === requestedCursor;
      }
      if (payload.nextCursor <= requestedCursor) {
        return false;
      }
      let prevSeq = requestedCursor;
      for (let i = 0; i < payload.events.length; i += 1) {
        const ev = payload.events[i];
        if (!isPlainRecordObject(ev)) {
          return false;
        }
        if (hasClientOnlySeqFields(ev)) {
          return false;
        }
        if (typeof ev.seq !== "number" || !Number.isSafeInteger(ev.seq) || ev.seq <= prevSeq) {
          return false;
        }
        if (!isValidWireEventPayload(ev)) {
          return false;
        }
        prevSeq = ev.seq;
      }
      return payload.nextCursor === prevSeq;
    }

    async function fetchAuthorizedBacklog(activeEpoch, opts) {
      const options = opts || {};
      const authoritative = Boolean(options.authoritative);
      const rebuildSnapshot = Boolean(options.rebuildSnapshot);
      const isSnapshotMode = authoritative || rebuildSnapshot;
      const deferCommit = Boolean(options.deferCommit);
      const dedupOpts = options.replaceSameSeq || authoritative ? { replaceSameSeq: true } : undefined;

      let effectiveLevel = options.targetLevel || options.expectedDisclosureLevel || disclosureLevel;
      const expectedCfg =
        options.expectedDisclosure !== undefined ? options.expectedDisclosure : currentDisclosureConfig;
      const expectedConfigSig = expectedCfg ? stableJson(expectedCfg) : null;
      const expectedRevStr =
        options.expectedDisclosureRevision !== undefined && options.expectedDisclosureRevision !== null
          ? String(options.expectedDisclosureRevision)
          : (typeof options.expectedRevision === "number"
            ? String(options.expectedRevision)
            : (isSnapshotMode ? currentDisclosureRevision : null));
      const expectedRevNum = parseNumericRevision(expectedRevStr);
      const targetLatestSeq =
        typeof options.targetLatestSeq === "number" &&
        Number.isFinite(options.targetLatestSeq) &&
        options.targetLatestSeq >= 0
          ? Math.floor(options.targetLatestSeq)
          : null;
      const maxPages =
        typeof options.maxPages === "number" && options.maxPages > 0
          ? Math.floor(options.maxPages)
          : 10000;
      const fetchTimeoutMs =
        typeof options.timeoutMs === "number" && options.timeoutMs > 0
          ? options.timeoutMs
          : DISCLOSURE_RESYNC_FETCH_TIMEOUT_MS;
      const externalSignal = options.signal ? options.signal : undefined;

      let cursor = typeof options.startCursor === "number" && options.startCursor > 0 ? options.startCursor : 0;
      const pageLimit = 500;
      const baseSnap = isSnapshotMode && options.baseSnapshot ? options.baseSnapshot : null;
      let latestGoal = baseSnap && typeof baseSnap.latestGoal === "string" ? baseSnap.latestGoal : null;
      let latestGoalSeq = baseSnap && typeof baseSnap.latestGoalSeq === "number" ? baseSnap.latestGoalSeq : null;
      let needsStatusRefresh = Boolean(baseSnap && baseSnap.needsStatusRefresh);
      let totalAdded = 0;
      let reachedEnd = false;
      let baselineRevNum = expectedRevNum;
      let pageBaselineLevel = null;
      let pageBaselineConfigSig = null;
      let pageBaselineRevision = null;
      let pagesFetched = 0;
      let allPagesVerifiedFullDisclosure = true;
      let allPagesHadRevision = true;
      let firstReturnedSeq = null;
      let snapshotMaxSeq = baseSnap && typeof baseSnap.cursor === "number" ? baseSnap.cursor : cursor;
      const snapList = isSnapshotMode ? (baseSnap ? baseSnap.list : []) : null;
      const snapById = isSnapshotMode ? (baseSnap ? baseSnap.byId : new Map()) : null;
      const snapSeenNoIdSeqs = isSnapshotMode ? (baseSnap ? baseSnap.seenNoIdSeqs : new Set()) : null;
      const snapObservedSeqs = isSnapshotMode
        ? (baseSnap && Array.isArray(baseSnap.observedSeqs) ? baseSnap.observedSeqs : [])
        : null;
      const snapObservedSeqsByKind = isSnapshotMode
        ? (baseSnap && baseSnap.observedSeqsByKind instanceof Map ? baseSnap.observedSeqsByKind : new Map())
        : null;
      const ownsLiveBuffer = authoritative && !options.liveBuffer;
      const liveBuffer = options.liveBuffer
        ? options.liveBuffer
        : (ownsLiveBuffer ? createResyncLiveBuffer(undefined, undefined, false) : null);

      if (activeEpoch !== syncEpoch || streamState !== "active") {
        return { aborted: true, complete: false, totalAdded };
      }

      if (ownsLiveBuffer) {
        activeResyncLiveBuffer = liveBuffer;
        activeResyncEpoch = activeEpoch;
      }

      try {
        for (let page = 0; page < maxPages; page += 1) {
          if (liveBuffer && liveBuffer.overflowed && liveBuffer.dropOnOverflow) {
            return { aborted: true, complete: false, totalAdded, overflowed: true };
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
            if (activeEpoch !== syncEpoch || streamState !== "active") {
              return { aborted: true, complete: false, totalAdded };
            }
            if (!eventsRes.ok) {
              let errBody = null;
              if (isTerminalStreamStatus(eventsRes.status)) {
                try { errBody = await pageTimeout.race(eventsRes.json()); } catch {}
                if (activeEpoch !== syncEpoch || streamState !== "active") {
                  return { aborted: true, complete: false, totalAdded };
                }
              }
              return {
                aborted: !rebuildSnapshot,
                complete: false,
                failed: true,
                status: eventsRes.status,
                errBody,
                totalAdded,
              };
            }
            payload = await pageTimeout.race(eventsRes.json());
          } catch {
            return {
              aborted: !rebuildSnapshot,
              complete: false,
              failed: true,
              totalAdded,
              timedOut: pageTimeout.isTimedOut(),
            };
          } finally {
            pageTimeout.cleanup();
          }
          if (activeEpoch !== syncEpoch || streamState !== "active") {
            return { aborted: true, complete: false, totalAdded };
          }
          if (liveBuffer && liveBuffer.overflowed && liveBuffer.dropOnOverflow) {
            return { aborted: true, complete: false, totalAdded, overflowed: true };
          }

          const prevCursor = cursor;
          if (!isValidStreamEventsPage(payload, prevCursor)) {
            return {
              aborted: !rebuildSnapshot,
              complete: false,
              failed: true,
              invalidPage: true,
              totalAdded,
            };
          }

          pagesFetched += 1;
          const pageCfg = extractDisclosureConfig(payload);
          const pageCfgSig = pageCfg ? stableJson(pageCfg) : null;
          const pageRevStr = extractDisclosureRevision(payload);
          const pageRevNum = parseNumericRevision(pageRevStr);
          const pageLevel = (pageCfg && pageCfg.level) || (typeof payload.disclosureLevel === "string" ? payload.disclosureLevel : null);

          if (!pageCfgSig && pageRevStr === null) {
            allPagesVerifiedFullDisclosure = false;
          }
          if (pageRevStr === null) {
            allPagesHadRevision = false;
          }

          if (pageRevNum !== null) {
            if (observedDisclosureRevision !== null && pageRevNum < observedDisclosureRevision) {
              return { aborted: true, complete: false, totalAdded, staleRevision: true };
            }
            if (observedDisclosureRevision === null || pageRevNum > observedDisclosureRevision) {
              observedDisclosureRevision = pageRevNum;
            }
            if (!isSnapshotMode && reconciledStatusRevision !== null && pageRevNum !== reconciledStatusRevision) {
              return {
                aborted: true,
                complete: false,
                totalAdded,
                revisionChanged: true,
                disclosureChanged: true,
                disclosureLevel: pageLevel || effectiveLevel,
                disclosure: pageCfg || undefined,
                disclosureRevision: payload.disclosureRevision,
                allowedGuestViews: payload.allowedGuestViews,
              };
            }
            if (baselineRevNum === null) {
              baselineRevNum = pageRevNum;
            } else if (pageRevNum !== baselineRevNum) {
              return {
                aborted: true,
                complete: false,
                totalAdded,
                revisionChanged: true,
                disclosureChanged: true,
                disclosureLevel: pageLevel || effectiveLevel,
                disclosure: pageCfg || undefined,
                disclosureRevision: payload.disclosureRevision,
                allowedGuestViews: payload.allowedGuestViews,
              };
            }
          }

          const liveExpectedLevel = isSnapshotMode
            ? effectiveLevel
            : (options.expectedDisclosureLevel || lastDisclosureLevel);
          const liveExpectedConfigSig = isSnapshotMode
            ? expectedConfigSig
            : (options.expectedDisclosure !== undefined
              ? expectedConfigSig
              : (currentDisclosureConfig ? stableJson(currentDisclosureConfig) : null));
          const liveExpectedRevision = isSnapshotMode
            ? expectedRevStr
            : (options.expectedDisclosureRevision !== undefined && options.expectedDisclosureRevision !== null
              ? String(options.expectedDisclosureRevision)
              : currentDisclosureRevision);

          const levelMismatch = Boolean(
            pageLevel &&
            ((liveExpectedLevel !== null && pageLevel !== liveExpectedLevel) ||
              (pageBaselineLevel !== null && pageLevel !== pageBaselineLevel)),
          );
          const configMismatch = Boolean(
            pageCfgSig !== null &&
            ((liveExpectedConfigSig !== null && pageCfgSig !== liveExpectedConfigSig) ||
              (pageBaselineConfigSig !== null && pageCfgSig !== pageBaselineConfigSig)),
          );
          const revMismatch = Boolean(
            (pageRevStr !== null &&
              ((liveExpectedRevision !== null && pageRevStr !== liveExpectedRevision) ||
                (pageBaselineRevision !== null && pageRevStr !== pageBaselineRevision))) ||
            (pageRevStr === null && pageBaselineRevision !== null) ||
            (!isSnapshotMode && pageRevStr === null && liveExpectedRevision !== null),
          );

          if (levelMismatch || configMismatch || revMismatch) {
            return {
              aborted: true,
              complete: false,
              revisionChanged: true,
              disclosureChanged: true,
              disclosureLevel: pageLevel || effectiveLevel,
              disclosure: pageCfg || undefined,
              disclosureRevision: pageRevStr !== null ? payload.disclosureRevision : undefined,
              allowedGuestViews: payload.allowedGuestViews,
              totalAdded,
            };
          }

          if (pageLevel !== null) pageBaselineLevel = pageLevel;
          if (pageCfgSig !== null) pageBaselineConfigSig = pageCfgSig;
          if (pageRevStr !== null) pageBaselineRevision = pageRevStr;

          if (!isSnapshotMode) {
            if (pageLevel && lastDisclosureLevel === null) {
              applyAllowedViews(payload.allowedGuestViews, pageLevel);
              recordDisclosurePolicy(payload, pageLevel);
              effectiveLevel = disclosureLevel;
            } else if ((pageCfg || pageRevStr !== null) && (currentDisclosureConfig === null || currentDisclosureRevision === null)) {
              recordDisclosurePolicy(payload, pageLevel || disclosureLevel);
            }
          }

          const freshEvents = Array.isArray(payload.events) ? payload.events : [];
          for (let i = 0; i < freshEvents.length; i += 1) {
            const ev = freshEvents[i];
            if (isSnapshotMode) {
              const wireEv = normalizeWireEvent(ev);
              if (!wireEv || !isEventAllowedByDisclosure(wireEv, effectiveLevel)) continue;
              const safeEv = sanitizeEventForClientDisclosure(wireEv, effectiveLevel, { config: expectedCfg });
              const evLatest = eventLatestSeq(safeEv);
              const evEarliest = evLatest;
              if (evEarliest != null && (firstReturnedSeq === null || evEarliest < firstReturnedSeq)) {
                firstReturnedSeq = evEarliest;
              }
              if (evLatest != null && evLatest > snapshotMaxSeq) {
                snapshotMaxSeq = evLatest;
              }
              recordObservedEventSeqs(snapObservedSeqs, safeEv, snapObservedSeqsByKind);
              const res = upsertEventRecord(
                snapList,
                snapById,
                snapSeenNoIdSeqs,
                safeEv,
                dedupOpts || { replaceSameSeq: true },
              );
              if (res.changed) {
                totalAdded += 1;
                if (res.payloadUpdated !== false && safeEv.kind === "goal_update" && safeEv.payload && typeof safeEv.payload.goal === "string") {
                  if (evLatest == null || latestGoalSeq == null || evLatest >= latestGoalSeq) {
                    latestGoal = safeEv.payload.goal;
                    if (evLatest != null) latestGoalSeq = evLatest;
                  }
                }
              }
            } else {
              if (addEventDedup(ev, null, { replaceSameSeq: true, fromBacklog: true })) {
                totalAdded += 1;
                if (ev.kind === "goal_update" && ev.payload && typeof ev.payload.goal === "string") {
                  latestGoal = ev.payload.goal;
                }
              }
            }
          }

          const nextCursor = payload.nextCursor;
          if (nextCursor > cursor) {
            cursor = nextCursor;
          }
          if (isSnapshotMode) {
            if (cursor > snapshotMaxSeq) snapshotMaxSeq = cursor;
          } else if (cursor > maxSeenSeq) {
            maxSeenSeq = cursor;
          }

          if (liveBuffer && liveBuffer.overflowed && !liveBuffer.dropOnOverflow && freshEvents.length < pageLimit) {
            reachedEnd = true;
            break;
          }
          const hasMore = typeof payload.hasMore === "boolean" ? payload.hasMore : null;
          const boundarySeq =
            targetLatestSeq !== null
              ? targetLatestSeq
              : (!isSnapshotMode && lastStatusLatestSeq !== null ? lastStatusLatestSeq : null);
          if (
            hasMore === false ||
            freshEvents.length === 0 ||
            (boundarySeq !== null && cursor >= boundarySeq)
          ) {
            reachedEnd = true;
            break;
          }
        }

        if (!reachedEnd) {
          return { aborted: !rebuildSnapshot, complete: false, failed: true, totalAdded };
        }

        if (isSnapshotMode) {
          if (activeEpoch !== syncEpoch || streamState !== "active") {
            return { aborted: true, complete: false, totalAdded };
          }
          if (liveBuffer && liveBuffer.overflowed && liveBuffer.dropOnOverflow) {
            return { aborted: true, complete: false, totalAdded, overflowed: true };
          }
          const snapshot = {
            list: snapList,
            byId: snapById,
            seenNoIdSeqs: snapSeenNoIdSeqs,
            observedSeqs: snapObservedSeqs,
            observedSeqsByKind: snapObservedSeqsByKind,
            cursor: snapshotMaxSeq,
            latestGoal,
            latestGoalSeq,
            needsStatusRefresh,
          };
          const resolvedRev = pagesFetched > 0 && allPagesHadRevision ? pageBaselineRevision : null;
          if (deferCommit) {
            return {
              aborted: false,
              complete: true,
              totalAdded,
              firstReturnedSeq,
              baselineRev: baselineRevNum,
              allPagesVerifiedFullDisclosure: pagesFetched > 0 && allPagesVerifiedFullDisclosure,
              disclosureRevision: resolvedRev,
              snapshot,
            };
          }
          const unverifiedBoundarySeq = targetLatestSeq !== null ? targetLatestSeq : cursor;
          const bufferedItems = liveBuffer && Array.isArray(liveBuffer.items) ? liveBuffer.items : null;
          commitRebuiltSnapshot(
            snapshot,
            bufferedItems,
            effectiveLevel,
            expectedCfg,
            baselineRevNum !== null ? String(baselineRevNum) : expectedRevStr,
            unverifiedBoundarySeq,
          );
          const newestGoalEv = findNewestGoalEvent(received);
          const committedGoal = newestGoalEv ? newestGoalEv.payload.goal : latestGoal;
          return {
            aborted: false,
            complete: true,
            totalAdded,
            baselineRev: baselineRevNum,
            disclosureRevision: resolvedRev,
            latestGoal: committedGoal,
          };
        }
      } finally {
        if (ownsLiveBuffer && activeResyncLiveBuffer === liveBuffer) {
          activeResyncLiveBuffer = null;
          activeResyncEpoch = -1;
        }
      }

      if (activeEpoch !== syncEpoch || streamState !== "active") {
        return { aborted: true, complete: false, totalAdded };
      }
      const newestGoalEv = findNewestGoalEvent(received);
      const finalLatestGoal = newestGoalEv ? newestGoalEv.payload.goal : latestGoal;
      if (finalLatestGoal !== null && !disclosureResyncPending) {
        renderDisplayedGoal({ preferReceived: false });
      }
      return {
        aborted: false,
        complete: true,
        totalAdded,
        baselineRev: baselineRevNum,
        disclosureRevision: pagesFetched > 0 && allPagesHadRevision ? pageBaselineRevision : null,
        latestGoal: finalLatestGoal,
      };
    }

    async function loadInitialBacklog(epoch) {
      const activeEpoch = typeof epoch === "number" ? epoch : syncEpoch;
      if (activeEpoch !== syncEpoch || streamState !== "active") return;
      try {
        const result = await fetchAuthorizedBacklog(activeEpoch);
        if (activeEpoch !== syncEpoch || streamState !== "active") return;
        if (result.disclosureChanged || result.staleRevision || result.revisionChanged) {
          disclosureResyncRequired = true;
          const nextEpoch = ++syncEpoch;
          pruneClientStateForDisclosure(disclosureLevel, { failClosedRevocable: true });
          void resyncAfterDisclosureChange(nextEpoch, 0);
          return;
        }
        if (result.failed && isTerminalStreamStatus(result.status)) {
          await applyTerminalStreamStatus(result.status, result.errBody, activeEpoch);
          return;
        }
        if (result.aborted) {
          disclosureResyncRequired = true;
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
        if (result.complete) {
          initialHistoryLoaded = true;
          initialHistoryDisclosureRevision =
            result.disclosureRevision !== undefined && result.disclosureRevision !== null
              ? String(result.disclosureRevision)
              : null;
        }
        syncViewTabs();
        renderFeed();
      } catch {} finally {
        if (activeEpoch === syncEpoch && streamState === "active") {
          initialBacklogSettled = true;
        }
      }
    }

    function scheduleDisclosureResyncRetry(expectedEpoch, nextAttempt) {
      clearDisclosureResyncRetry();
      if (streamState !== "active" || !guestToken) return;
      if (expectedEpoch !== syncEpoch) return;
      const attemptNum = typeof nextAttempt === "number" && nextAttempt >= 1 ? nextAttempt : 1;
      if (attemptNum > MAX_DISCLOSURE_RESYNC_RETRIES) return;
      const delayMs = Math.min(5000, 300 * Math.pow(2, Math.max(0, attemptNum - 1)));
      disclosureResyncRetryTimer = setTimeout(() => {
        disclosureResyncRetryTimer = null;
        if (streamState !== "active" || !guestToken || expectedEpoch !== syncEpoch) return;
        void resyncAfterDisclosureChange(expectedEpoch, attemptNum);
      }, delayMs);
    }

    async function resyncAfterDisclosureChange(epoch, retryAttempt) {
      if (streamState !== "active") {
        clearDisclosureResyncState();
        return;
      }
      const attempt = typeof retryAttempt === "number" && retryAttempt >= 0 ? retryAttempt : 0;
      const activeEpoch = typeof epoch === "number" ? epoch : ++syncEpoch;
      clearDisclosureResyncRetry();
      abortActiveResync();
      disclosureResyncInFlight = true;
      activeResyncOverflowBuckets = new Map();
      activeResyncOverflowUnknownSeqCount = 0;
      pruneClientStateForDisclosure(disclosureLevel, { failClosedRevocable: true });
      const resyncLiveBuffer = createResyncLiveBuffer(undefined, undefined, true);
      const resyncController = typeof AbortController === "function" ? new AbortController() : null;
      activeResyncLiveBuffer = resyncLiveBuffer;
      activeResyncEpoch = activeEpoch;
      activeResyncAbortController = resyncController;

      let succeeded = false;
      let terminalAuthError = false;
      let restartedResync = false;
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
          if (activeEpoch !== syncEpoch || streamState !== "active") return;
          if (isTerminalStreamStatus(statusRes.status)) {
            terminalAuthError = true;
            let errBody = null;
            try { errBody = await statusTimeout.race(statusRes.json()); } catch {}
            if (activeEpoch !== syncEpoch || streamState !== "active") return;
            await applyTerminalStreamStatus(statusRes.status, errBody, activeEpoch);
            return;
          }
          if (statusRes.ok) {
            statusData = await statusTimeout.race(statusRes.json());
          }
        } finally {
          statusTimeout.cleanup();
        }
        if (activeEpoch !== syncEpoch || streamState !== "active") return;
        if (statusRes && statusRes.ok && statusData) {
          if (statusData.state === "expired" || statusData.state === "stopped") {
            terminalAuthError = true;
            applyLifetimeSnapshot(statusData);
            return;
          }
          const statusRevStr = extractDisclosureRevision(statusData);
          const statusRev = parseNumericRevision(statusRevStr);
          if (
            resyncLiveBuffer.overflowed ||
            (statusRev !== null && observedDisclosureRevision !== null && statusRev < observedDisclosureRevision)
          ) {
            statusData = null;
          } else {
            const targetLevel = (statusData.disclosure && statusData.disclosure.level) || disclosureLevel;
            const startDisclosureSig = buildDisclosureSignature(statusData, targetLevel);
            applyAllowedViews(statusData.allowedGuestViews, targetLevel);
            recordDisclosurePolicy(statusData, targetLevel);

            const statusLatestSeq =
              typeof statusData.latestSeq === "number" &&
              Number.isFinite(statusData.latestSeq) &&
              statusData.latestSeq >= 0
                ? Math.floor(statusData.latestSeq)
                : null;

            // Transition live buffer into backlog phase: preserve bounded prefix (<= maxCount, <= maxBytes)
            // and track overflow seq-ranges for catch-up and eviction gap detection.
            resyncLiveBuffer.dropOnOverflow = false;

            backlogResult = await fetchAuthorizedBacklog(activeEpoch, {
              authoritative: true,
              rebuildSnapshot: true,
              replaceSameSeq: true,
              deferCommit: true,
              targetLevel,
              expectedRevision: statusRev,
              expectedDisclosureLevel: targetLevel,
              expectedDisclosure: statusData.disclosure || currentDisclosureConfig,
              expectedDisclosureRevision: statusRevStr !== null ? statusRevStr : currentDisclosureRevision,
              targetLatestSeq: statusLatestSeq,
              liveBuffer: resyncLiveBuffer,
              timeoutMs: DISCLOSURE_RESYNC_FETCH_TIMEOUT_MS,
              signal: resyncController ? resyncController.signal : undefined,
            });
            if (activeEpoch !== syncEpoch || streamState !== "active") return;

            if (backlogResult.disclosureChanged || backlogResult.revisionChanged) {
              restartedResync = true;
              const nextEpoch = ++syncEpoch;
              applyAllowedViews(backlogResult.allowedGuestViews, backlogResult.disclosureLevel || targetLevel);
              recordDisclosurePolicy(backlogResult, backlogResult.disclosureLevel || targetLevel);
              void resyncAfterDisclosureChange(nextEpoch, 0);
              return;
            }
            if (isTerminalStreamStatus(backlogResult.status)) {
              terminalAuthError = true;
              await applyTerminalStreamStatus(backlogResult.status, backlogResult.errBody, activeEpoch);
              return;
            }
            if (backlogResult.complete && backlogResult.snapshot) {
              let trailingCheckNeeded = !backlogResult.allPagesVerifiedFullDisclosure;
              let catchUpPasses = 0;
              const maxCatchUpPasses = 20;
              let resyncGap = null;
              const gapIntervalsByKind = new Map();
              const gapUnionSlots = [];
              let catchUpFailed = false;
              const rebuildResyncGap = () => {
                if (gapUnionSlots.length === 0) {
                  resyncGap = null;
                  return;
                }
                const allIntervals = [];
                for (const list of gapIntervalsByKind.values()) {
                  for (let i = 0; i < list.length; i += 1) {
                    allIntervals.push(list[i]);
                  }
                }
                if (allIntervals.length === 0) {
                  resyncGap = null;
                  return;
                }
                allIntervals.sort((a, b) => (a.lo - b.lo) || (a.hi - b.hi));
                let totalMin = 0;
                let totalMax = 0;
                let clusterLo = allIntervals[0].lo;
                let clusterHi = allIntervals[0].hi;
                let clusterMin = allIntervals[0].minCount;
                let clusterMax = allIntervals[0].maxCount;
                const flushCluster = () => {
                  const clusterSlots = countObservedSeqsInRange(gapUnionSlots, clusterLo, clusterHi);
                  const cappedMax = Math.min(clusterSlots, clusterMax);
                  const cappedMin = Math.min(cappedMax, clusterMin);
                  totalMin += cappedMin;
                  totalMax += cappedMax;
                };
                for (let i = 1; i < allIntervals.length; i += 1) {
                  const cur = allIntervals[i];
                  if (cur.lo <= clusterHi) {
                    if (cur.hi > clusterHi) clusterHi = cur.hi;
                    clusterMin += cur.minCount;
                    clusterMax += cur.maxCount;
                  } else {
                    flushCluster();
                    clusterLo = cur.lo;
                    clusterHi = cur.hi;
                    clusterMin = cur.minCount;
                    clusterMax = cur.maxCount;
                  }
                }
                flushCluster();
                if (totalMax <= 0) {
                  resyncGap = null;
                  return;
                }
                resyncGap = {
                  fromSeq: gapUnionSlots[0][0],
                  toSeq: gapUnionSlots[gapUnionSlots.length - 1][1],
                  missingCount: totalMin === totalMax ? totalMin : null,
                  minLost: totalMin,
                  maxLost: totalMax,
                  reason: "resync_overflow_gap",
                };
              };
              const recordGapRange = (gapFrom, gapTo, minCountArg, maxCountArg, isExact, kindKey, uncoveredSegs) => {
                const lo = Math.min(gapFrom, gapTo);
                const hi = Math.max(gapFrom, gapTo);
                const span = Math.max(1, hi - lo + 1);
                const exactInput =
                  isExact !== undefined
                    ? Boolean(isExact)
                    : ((minCountArg === undefined || minCountArg === null) &&
                       (maxCountArg === undefined || maxCountArg === null));
                let minCount;
                let maxCount;
                let exact;
                if (exactInput) {
                  minCount = span;
                  maxCount = span;
                  exact = true;
                } else {
                  const rawMax =
                    maxCountArg !== undefined && maxCountArg !== null
                      ? maxCountArg
                      : minCountArg;
                  maxCount = Math.max(0, Math.min(span, Math.floor(rawMax || 0)));
                  if (maxCount <= 0) return;
                  const rawMin =
                    minCountArg !== undefined && minCountArg !== null
                      ? minCountArg
                      : 0;
                  minCount = Math.max(0, Math.min(maxCount, Math.floor(rawMin || 0)));
                  exact = minCount === span && maxCount === span;
                }
                if (Array.isArray(uncoveredSegs) && uncoveredSegs.length > 0) {
                  for (let k = 0; k < uncoveredSegs.length; k += 1) {
                    addObservedSeqRange(gapUnionSlots, uncoveredSegs[k][0], uncoveredSegs[k][1]);
                  }
                } else {
                  addObservedSeqRange(gapUnionSlots, lo, hi);
                }
                const bucketKind = kindKey || "__default__";
                let intervals = gapIntervalsByKind.get(bucketKind);
                if (!intervals) {
                  intervals = [];
                  gapIntervalsByKind.set(bucketKind, intervals);
                }
                intervals.push({ lo, hi, minCount, maxCount, exact });
                intervals.sort((a, b) => (a.lo - b.lo) || (a.hi - b.hi));
                const mergedIntervals = [intervals[0]];
                for (let i = 1; i < intervals.length; i += 1) {
                  const cur = intervals[i];
                  const prev = mergedIntervals[mergedIntervals.length - 1];
                  if (cur.lo <= prev.hi || (cur.lo === prev.hi + 1 && prev.exact && cur.exact)) {
                    const nextHi = Math.max(prev.hi, cur.hi);
                    const nextSpan = nextHi - prev.lo + 1;
                    let nextMin;
                    let nextMax;
                    let nextExact;
                    if (prev.exact && cur.exact) {
                      nextMin = nextSpan;
                      nextMax = nextSpan;
                      nextExact = true;
                    } else if (prev.exact || cur.exact) {
                      const ex = prev.exact ? prev : cur;
                      const un = prev.exact ? cur : prev;
                      const exSpan = ex.hi - ex.lo + 1;
                      const unSpan = un.hi - un.lo + 1;
                      const overlap = Math.max(0, Math.min(ex.hi, un.hi) - Math.max(ex.lo, un.lo) + 1);
                      const unOutsideEx = Math.max(0, unSpan - overlap);
                      nextMin = exSpan + Math.max(0, un.minCount - overlap);
                      nextMax = Math.min(nextSpan, exSpan + Math.min(un.maxCount, unOutsideEx));
                      nextMin = Math.min(nextMax, nextMin);
                      nextExact = nextMin === nextSpan && nextMax === nextSpan;
                    } else {
                      const overlap = Math.max(0, Math.min(prev.hi, cur.hi) - cur.lo + 1);
                      nextMin = Math.max(prev.minCount, cur.minCount, prev.minCount + cur.minCount - overlap);
                      nextMax = Math.min(nextSpan, prev.maxCount + cur.maxCount);
                      nextMin = Math.min(nextMax, nextMin);
                      nextExact = nextMin === nextSpan && nextMax === nextSpan;
                    }
                    prev.hi = nextHi;
                    prev.minCount = nextMin;
                    prev.maxCount = nextMax;
                    prev.exact = nextExact;
                  } else {
                    mergedIntervals.push(cur);
                  }
                }
                intervals.length = 0;
                for (let i = 0; i < mergedIntervals.length; i += 1) {
                  intervals.push(mergedIntervals[i]);
                }
                rebuildResyncGap();
              };
              const recordBucketRangesInWindows = (
                bucket,
                windows,
                snapshotCovered,
                kindRanges,
                snapshotMaxSeq,
              ) => {
                if (!bucket || !Array.isArray(windows) || windows.length === 0) return;
                const firstWindowMin = windows[0][0];
                const lastWindowMax = windows[windows.length - 1][1];
                if (lastWindowMax < firstWindowMin) return;
                const seqInWindows = (seq) => {
                  for (let w = 0; w < windows.length; w += 1) {
                    if (seq >= windows[w][0] && seq <= windows[w][1]) return true;
                  }
                  return false;
                };
                const bucketKind = bucket.kind || "__bucket__";
                const ranges =
                  Array.isArray(bucket.ranges) && bucket.ranges.length > 0
                    ? bucket.ranges
                    : [{
                        lo: bucket.minSeq,
                        hi: bucket.maxSeq,
                        count: bucket.maxSeq > bucket.minSeq ? 2 : 1,
                        maxCount: Math.min(bucket.count || 1, bucket.maxSeq - bucket.minSeq + 1),
                        exact: bucket.maxSeq === bucket.minSeq,
                      }];
                for (let j = 0; j < ranges.length; j += 1) {
                  const r = ranges[j];
                  if (r.hi < firstWindowMin) continue;
                  if (r.lo > lastWindowMax) break;
                  if (r.exact) {
                    for (let w = 0; w < windows.length; w += 1) {
                      const clippedLo = Math.max(r.lo, windows[w][0]);
                      const clippedHi = Math.min(r.hi, windows[w][1]);
                      if (clippedHi < clippedLo) continue;
                      const uncovered = subtractSeqIntervals(clippedLo, clippedHi, snapshotCovered);
                      for (let k = 0; k < uncovered.length; k += 1) {
                        recordGapRange(uncovered[k][0], uncovered[k][1], undefined, undefined, true, bucketKind);
                      }
                    }
                    continue;
                  }
                  // Compacted range r has r.hi > r.lo and guaranteed bucket events at r.lo and r.hi.
                  // Evaluate endpoints exactly first so retained or out-of-window endpoints are never overcounted.
                  const loInWindow = seqInWindows(r.lo);
                  const hiInWindow = r.hi > r.lo && seqInWindows(r.hi);
                  const loUncovered = loInWindow && !observedSeqRangesContain(snapshotCovered, r.lo);
                  const hiUncovered = hiInWindow && !observedSeqRangesContain(snapshotCovered, r.hi);
                  if (loUncovered) {
                    recordGapRange(r.lo, r.lo, 1, 1, true, bucketKind);
                  }
                  if (hiUncovered) {
                    recordGapRange(r.hi, r.hi, 1, 1, true, bucketKind);
                  }
                  const endpointCount = r.hi > r.lo ? 2 : 1;
                  const rangeMinCount = r.count;
                  const rangeMaxCount = typeof r.maxCount === "number" ? Math.max(rangeMinCount, r.maxCount) : rangeMinCount;
                  const interiorMinCount = Math.max(0, rangeMinCount - endpointCount);
                  const interiorMaxCount = Math.max(interiorMinCount, rangeMaxCount - endpointCount);
                  const intLo = r.lo + 1;
                  const intHi = r.hi - 1;
                  if (interiorMaxCount <= 0 || intHi < intLo) continue;
                  const intUncovered = [];
                  for (let w = 0; w < windows.length; w += 1) {
                    const clippedIntLo = Math.max(intLo, windows[w][0]);
                    const clippedIntHi = Math.min(intHi, windows[w][1]);
                    if (clippedIntHi < clippedIntLo) continue;
                    const segs = subtractSeqIntervals(clippedIntLo, clippedIntHi, snapshotCovered);
                    for (let k = 0; k < segs.length; k += 1) {
                      intUncovered.push(segs[k]);
                    }
                  }
                  if (intUncovered.length === 0) continue;
                  const interiorSpan = intHi - intLo + 1;
                  let effectiveInteriorMin = interiorMinCount;
                  let effectiveInteriorMax = interiorMaxCount;
                  let effectiveInteriorSpan = interiorSpan;
                  if (r.hi > lastWindowMax && Array.isArray(kindRanges)) {
                    const afterLo = Math.max(intLo, lastWindowMax + 1);
                    if (afterLo <= intHi) {
                      const retainedAfterWindow = countObservedSeqsInRange(kindRanges, afterLo, intHi);
                      effectiveInteriorMin = Math.max(0, interiorMinCount - retainedAfterWindow);
                      effectiveInteriorMax = Math.max(
                        effectiveInteriorMin,
                        interiorMaxCount - retainedAfterWindow,
                      );
                      if (typeof snapshotMaxSeq === "number" && snapshotMaxSeq >= intHi) {
                        effectiveInteriorSpan = Math.max(0, Math.min(intHi, lastWindowMax) - intLo + 1);
                      } else if (retainedAfterWindow > 0) {
                        effectiveInteriorSpan = Math.max(1, interiorSpan - retainedAfterWindow);
                      }
                    }
                  }
                  if (effectiveInteriorMax <= 0 || effectiveInteriorSpan <= 0) continue;
                  let intUncoveredSpan = 0;
                  for (let k = 0; k < intUncovered.length; k += 1) {
                    intUncoveredSpan += intUncovered[k][1] - intUncovered[k][0] + 1;
                  }
                  const excludedInteriorSpan = Math.max(0, effectiveInteriorSpan - intUncoveredSpan);
                  const maxPossible = Math.min(effectiveInteriorMax, intUncoveredSpan);
                  if (maxPossible <= 0) continue;
                  const minPossible = Math.min(
                    maxPossible,
                    Math.max(0, effectiveInteriorMin - excludedInteriorSpan),
                  );
                  const gapIntLo = intUncovered[0][0];
                  const gapIntHi = intUncovered[intUncovered.length - 1][1];
                  const gapIntSpan = gapIntHi - gapIntLo + 1;
                  recordGapRange(
                    gapIntLo,
                    gapIntHi,
                    minPossible,
                    maxPossible,
                    minPossible === gapIntSpan && maxPossible === gapIntSpan,
                    bucketKind,
                    intUncovered,
                  );
                }
              };

              while (activeEpoch === syncEpoch && streamState === "active") {
                if (activeResyncEpoch === activeEpoch && resyncLiveBuffer.overflowed) {
                  if (catchUpPasses >= maxCatchUpPasses) {
                    catchUpFailed = true;
                    break;
                  }
                  catchUpPasses += 1;
                  const overflowItems = resyncLiveBuffer.items.slice();
                  const overflowBuckets = Array.from(activeResyncOverflowBuckets.values());
                  const overflowUnknownSeqCount = activeResyncOverflowUnknownSeqCount;
                  resyncLiveBuffer.items.length = 0;
                  resyncLiveBuffer.bytes = 0;
                  resyncLiveBuffer.overflowed = false;
                  activeResyncOverflowBuckets = new Map();
                  activeResyncOverflowUnknownSeqCount = 0;

                  const expectedRevForMerge =
                    backlogResult.baselineRev !== null && backlogResult.baselineRev !== undefined
                      ? String(backlogResult.baselineRev)
                      : (statusRevStr !== null ? statusRevStr : currentDisclosureRevision);
                  const merged = mergeBufferedEventsIntoSnapshot(
                    backlogResult.snapshot,
                    overflowItems,
                    targetLevel,
                    statusData.disclosure || currentDisclosureConfig,
                    expectedRevForMerge,
                    null,
                  );

                  let expectedOverflowMinSeq = null;
                  let expectedOverflowMaxSeq = null;
                  let allOverflowMaxSeq = null;
                  const allowedOverflowBuckets = [];
                  const allowedBucketCountByKind = new Map();
                  const initialFirstReturnedSeq =
                    typeof backlogResult.firstReturnedSeq === "number" ? backlogResult.firstReturnedSeq : null;
                  for (let i = 0; i < overflowBuckets.length; i += 1) {
                    const b = overflowBuckets[i];
                    if (allOverflowMaxSeq === null || b.maxSeq > allOverflowMaxSeq) {
                      allOverflowMaxSeq = b.maxSeq;
                    }
                    if (!isEventAllowedByDisclosure({ kind: b.kind }, targetLevel)) continue;
                    if (
                      !isSseEventCompatibleWithRevision(
                        b.evRev !== null ? { disclosureRevision: b.evRev } : {},
                        b.entryRev,
                        expectedRevForMerge,
                      )
                    ) {
                      continue;
                    }
                    allowedOverflowBuckets.push(b);
                    if (b.kind) {
                      allowedBucketCountByKind.set(b.kind, (allowedBucketCountByKind.get(b.kind) || 0) + 1);
                    }
                    if (b.maxSeq <= merged.contiguousCursor) continue;
                    const effectiveMin = Math.max(b.minSeq, merged.contiguousCursor + 1);
                    if (expectedOverflowMinSeq === null || effectiveMin < expectedOverflowMinSeq) {
                      expectedOverflowMinSeq = effectiveMin;
                    }
                    if (expectedOverflowMaxSeq === null || b.maxSeq > expectedOverflowMaxSeq) {
                      expectedOverflowMaxSeq = b.maxSeq;
                    }
                  }
                  const catchUp = await fetchAuthorizedBacklog(activeEpoch, {
                    authoritative: true,
                    rebuildSnapshot: true,
                    replaceSameSeq: true,
                    deferCommit: true,
                    startCursor: merged.contiguousCursor,
                    baseSnapshot: backlogResult.snapshot,
                    targetLevel,
                    expectedRevision: statusRev,
                    expectedDisclosureLevel: targetLevel,
                    expectedDisclosure: statusData.disclosure || currentDisclosureConfig,
                    expectedDisclosureRevision: expectedRevForMerge,
                    liveBuffer: resyncLiveBuffer,
                    timeoutMs: DISCLOSURE_RESYNC_FETCH_TIMEOUT_MS,
                    signal: resyncController ? resyncController.signal : undefined,
                  });
                  if (activeEpoch !== syncEpoch || streamState !== "active") return;
                  if (catchUp.disclosureChanged || catchUp.revisionChanged) {
                    restartedResync = true;
                    const nextEpoch = ++syncEpoch;
                    applyAllowedViews(catchUp.allowedGuestViews, catchUp.disclosureLevel || targetLevel);
                    recordDisclosurePolicy(catchUp, catchUp.disclosureLevel || targetLevel);
                    void resyncAfterDisclosureChange(nextEpoch, 0);
                    return;
                  }
                  if (isTerminalStreamStatus(catchUp.status)) {
                    terminalAuthError = true;
                    await applyTerminalStreamStatus(catchUp.status, catchUp.errBody, activeEpoch);
                    return;
                  }
                  if (!catchUp.complete || !catchUp.snapshot) {
                    catchUpFailed = true;
                    break;
                  }
                  let catchUpWindow = null;
                  let unseenTailRange = null;
                  if (expectedOverflowMinSeq !== null) {
                    const headMissed =
                      (catchUp.firstReturnedSeq === null || catchUp.firstReturnedSeq > expectedOverflowMinSeq) &&
                      !snapshotHasSeq(catchUp.snapshot, expectedOverflowMinSeq);
                    if (headMissed) {
                      const gapTo =
                        catchUp.firstReturnedSeq !== null
                          ? Math.max(expectedOverflowMinSeq, catchUp.firstReturnedSeq - 1)
                          : Math.max(expectedOverflowMinSeq, expectedOverflowMaxSeq);
                      catchUpWindow = [expectedOverflowMinSeq, gapTo];
                      if (allOverflowMaxSeq !== null && gapTo > allOverflowMaxSeq) {
                        unseenTailRange = [Math.max(expectedOverflowMinSeq, allOverflowMaxSeq + 1), gapTo];
                      }
                    } else if (
                      expectedOverflowMaxSeq !== null &&
                      catchUp.snapshot.cursor < expectedOverflowMaxSeq &&
                      !snapshotHasSeq(catchUp.snapshot, expectedOverflowMaxSeq)
                    ) {
                      const gapFrom = Math.max(expectedOverflowMinSeq, catchUp.snapshot.cursor + 1);
                      catchUpWindow = [gapFrom, expectedOverflowMaxSeq];
                    }
                  } else if (overflowUnknownSeqCount > 0 && catchUp.firstReturnedSeq === null) {
                    recordGapRange(
                      merged.contiguousCursor + 1,
                      merged.contiguousCursor + overflowUnknownSeqCount,
                      undefined,
                      undefined,
                      true,
                      "__unknown__",
                    );
                  }
                  if (allowedOverflowBuckets.length > 0 && (initialFirstReturnedSeq !== null || catchUpWindow !== null)) {
                    const catchUpCovered = collectSnapshotSeqIntervals(catchUp.snapshot);
                    const catchUpKindMap =
                      catchUp.snapshot && catchUp.snapshot.observedSeqsByKind instanceof Map
                        ? catchUp.snapshot.observedSeqsByKind
                        : null;
                    const catchUpCursor =
                      typeof catchUp.snapshot.cursor === "number" ? catchUp.snapshot.cursor : null;
                    for (let i = 0; i < allowedOverflowBuckets.length; i += 1) {
                      const b = allowedOverflowBuckets[i];
                      const bucketWindows = [];
                      if (initialFirstReturnedSeq !== null && b.minSeq < initialFirstReturnedSeq) {
                        const preGapTo = Math.min(b.maxSeq, initialFirstReturnedSeq - 1);
                        if (preGapTo >= b.minSeq) {
                          bucketWindows.push([b.minSeq, preGapTo]);
                        }
                      }
                      if (catchUpWindow !== null) {
                        bucketWindows.push(catchUpWindow);
                      }
                      if (bucketWindows.length === 0) continue;
                      const kindRanges =
                        b.kind && allowedBucketCountByKind.get(b.kind) === 1 && catchUpKindMap
                          ? catchUpKindMap.get(b.kind) || []
                          : null;
                      recordBucketRangesInWindows(
                        b,
                        bucketWindows,
                        catchUpCovered,
                        kindRanges,
                        catchUpCursor,
                      );
                    }
                    if (unseenTailRange !== null) {
                      const unseenSegs = subtractSeqIntervals(unseenTailRange[0], unseenTailRange[1], catchUpCovered);
                      for (let k = 0; k < unseenSegs.length; k += 1) {
                        recordGapRange(unseenSegs[k][0], unseenSegs[k][1], undefined, undefined, true, "__unseen__");
                      }
                    }
                  }
                  backlogResult.snapshot = catchUp.snapshot;
                  if (!catchUp.allPagesVerifiedFullDisclosure) {
                    trailingCheckNeeded = true;
                  }
                  continue;
                }

                if (trailingCheckNeeded && startDisclosureSig !== null) {
                  trailingCheckNeeded = false;
                  const trailingTimeout = createFetchTimeout(
                    DISCLOSURE_RESYNC_FETCH_TIMEOUT_MS,
                    resyncController ? resyncController.signal : undefined,
                  );
                  let trailingRes = null;
                  let trailingSt = null;
                  try {
                    const trailingOpts = { headers: { "Authorization": "Bearer " + guestToken } };
                    if (trailingTimeout.signal) trailingOpts.signal = trailingTimeout.signal;
                    trailingRes = await trailingTimeout.race(
                      fetch(buildGuestRuntimeUrl("/api/stream/status"), trailingOpts),
                    );
                    if (activeEpoch !== syncEpoch || streamState !== "active") return;
                    if (!trailingRes.ok) {
                      if (isTerminalStreamStatus(trailingRes.status)) {
                        terminalAuthError = true;
                        let errBody = null;
                        try { errBody = await trailingTimeout.race(trailingRes.json()); } catch {}
                        if (activeEpoch !== syncEpoch || streamState !== "active") return;
                        await applyTerminalStreamStatus(trailingRes.status, errBody, activeEpoch);
                        return;
                      }
                      catchUpFailed = true;
                      break;
                    }
                    trailingSt = await trailingTimeout.race(trailingRes.json());
                  } finally {
                    trailingTimeout.cleanup();
                  }
                  if (activeEpoch !== syncEpoch || streamState !== "active") return;
                  if (trailingSt && (trailingSt.state === "expired" || trailingSt.state === "stopped")) {
                    terminalAuthError = true;
                    applyLifetimeSnapshot(trailingSt);
                    return;
                  }
                  const endDisclosureSig = buildDisclosureSignature(
                    trailingSt,
                    trailingSt && trailingSt.disclosure && trailingSt.disclosure.level,
                  );
                  if (endDisclosureSig !== null && endDisclosureSig !== startDisclosureSig) {
                    restartedResync = true;
                    const nextEpoch = ++syncEpoch;
                    applyStatusSnapshot(trailingSt, { fromResync: true });
                    void resyncAfterDisclosureChange(nextEpoch, 0);
                    return;
                  }
                  if (activeResyncEpoch === activeEpoch && resyncLiveBuffer.overflowed) {
                    continue;
                  }
                }
                break;
              }

              if (!catchUpFailed && activeEpoch === syncEpoch && streamState === "active") {
                backlogResult.snapshot.gapNotice = resyncGap;
                const finalRevStr =
                  backlogResult.baselineRev !== null && backlogResult.baselineRev !== undefined
                    ? String(backlogResult.baselineRev)
                    : (statusRevStr !== null ? statusRevStr : currentDisclosureRevision);
                const unverifiedBoundarySeq =
                  statusLatestSeq !== null ? statusLatestSeq : backlogResult.snapshot.cursor;
                const bufferedItems =
                  activeResyncEpoch === activeEpoch ? resyncLiveBuffer.items.slice() : [];
                commitRebuiltSnapshot(
                  backlogResult.snapshot,
                  bufferedItems,
                  targetLevel,
                  statusData.disclosure || currentDisclosureConfig,
                  finalRevStr,
                  unverifiedBoundarySeq,
                );
                succeeded = true;
              }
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
      if (activeEpoch !== syncEpoch || streamState !== "active" || restartedResync) return;
      if (succeeded && statusData) {
        clearDisclosureResyncRetry();
        disclosureResyncPending = false;
        disclosureResyncRequired = false;
        activeResyncOverflowBuckets = new Map();
        activeResyncOverflowUnknownSeqCount = 0;
        const statusRev = parseNumericRevision(extractDisclosureRevision(statusData));
        const finalRev =
          backlogResult && typeof backlogResult.baselineRev === "number"
            ? backlogResult.baselineRev
            : statusRev;
        if (finalRev !== null) {
          reconciledDisclosureRevision = finalRev;
          observedDisclosureRevision =
            observedDisclosureRevision === null ? finalRev : Math.max(observedDisclosureRevision, finalRev);
          currentDisclosureRevision = String(finalRev);
        }
        applyStatusSnapshot(statusData, { fromResync: true });
        pruneClientStateForDisclosure(disclosureLevel);
        return;
      }
      if (!terminalAuthError) {
        pruneClientStateForDisclosure(disclosureLevel, { failClosedRevocable: true });
        scheduleDisclosureResyncRetry(activeEpoch, attempt + 1);
      }
    }

    function applyStatusSnapshot(st, opts) {
      if (!st) return;
      const fromResync = Boolean(opts && opts.fromResync);
      const nextLevel = st.disclosure && st.disclosure.level;
      const nextCfg = extractDisclosureConfig(st);
      const nextRevStr = extractDisclosureRevision(st);
      const nextDisclosureRev = parseNumericRevision(nextRevStr);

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
      if (streamState !== "active") return;

      const nextSig = buildDisclosureSignature(st, nextLevel);
      const levelChangedLive = Boolean(nextLevel && lastDisclosureLevel !== null && nextLevel !== lastDisclosureLevel);
      const revChangedLive = Boolean(
        (nextRevStr !== null && currentDisclosureRevision !== null && nextRevStr !== currentDisclosureRevision) ||
        (nextDisclosureRev !== null && (
          (observedDisclosureRevision !== null && nextDisclosureRev !== observedDisclosureRevision) ||
          (observedDisclosureRevision === null && reconciledDisclosureRevision !== null && nextDisclosureRev !== reconciledDisclosureRevision)
        )),
      );
      const cfgChangedLive = Boolean(
        nextCfg !== null &&
        currentDisclosureConfig !== null &&
        stableJson(nextCfg) !== stableJson(currentDisclosureConfig),
      );
      const sameRevFillingConfig = Boolean(
        nextRevStr !== null &&
        currentDisclosureRevision !== null &&
        nextRevStr === currentDisclosureRevision &&
        currentDisclosureConfig === null,
      );
      const sigChangedLive = Boolean(
        !sameRevFillingConfig &&
        nextSig !== null &&
        lastDisclosureSignature !== null &&
        nextSig !== lastDisclosureSignature,
      );
      const disclosureChangedLive = levelChangedLive || revChangedLive || cfgChangedLive || sigChangedLive;
      const stricterOnBoot = Boolean(
        lastDisclosureLevel === null &&
        ((nextLevel && nextLevel !== disclosureLevel) ||
          (st.disclosure &&
            (st.disclosure.includeRawStdout === false ||
              st.disclosure.rawStdout === false ||
              st.disclosure.includeRawFileContent === false ||
              st.disclosure.rawFileContent === false ||
              st.disclosure.includeSubagentLogs === false ||
              st.disclosure.subagentLogs === false ||
              st.disclosure.attachmentPolicy === "summary_only"))),
      );
      recordDisclosurePolicy(st, nextLevel);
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
      const nextStatusGoal = typeof st.currentGoal === "string" ? st.currentGoal : null;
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
          : (Array.isArray(st.activeFiles)
              ? st.activeFiles.filter((f) => typeof f === "string" && f.length > 0)
              : []);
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
      let statusReleased = false;
      const epoch = syncEpoch;
      const statusTimeout = createFetchTimeout(DISCLOSURE_RESYNC_FETCH_TIMEOUT_MS);
      const releaseStatusRefresh = () => {
        if (statusReleased) return;
        statusReleased = true;
        statusTimeout.cleanup();
        statusRefreshInFlight = false;
      };
      try {
        const fetchOpts = { headers: { "Authorization": "Bearer " + guestToken } };
        if (statusTimeout.signal) fetchOpts.signal = statusTimeout.signal;
        const res = await statusTimeout.race(
          fetch(buildGuestRuntimeUrl("/api/stream/status"), fetchOpts),
        );
        if (epoch !== syncEpoch || streamState !== "active") return;
        if (isTerminalStreamStatus(res.status)) {
          releaseStatusRefresh();
          await applyTerminalStreamResponse(res, epoch, {
            timeoutMs: DISCLOSURE_RESYNC_FETCH_TIMEOUT_MS,
            abortResponse: () => {
              statusTimeout.abort(new Error("Terminal status body timed out"));
            },
          });
          return;
        }
        if (epoch !== syncEpoch || !res.ok) return;
        const st = await statusTimeout.race(res.json());
        if (epoch !== syncEpoch || streamState !== "active") return;
        lastStatusRefreshAt = Date.now();
        applyStatusSnapshot(st);
      } catch {} finally {
        releaseStatusRefresh();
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
      if (
        streamState !== "active" ||
        document.visibilityState === "hidden" ||
        pollInFlight ||
        disclosureResyncInFlight ||
        disclosureResyncRetryTimer !== null ||
        !guestToken
      ) {
        return;
      }
      if (!isSseStale()) return;

      const waitMs = opts && typeof opts.waitMs === "number" && opts.waitMs > 0 ? opts.waitMs : 0;
      const pollTimeoutMs = waitMs + POLL_FETCH_TIMEOUT_BUFFER_MS;
      clearPollRearmTimer();
      const pollController = typeof AbortController === "function" ? new AbortController() : null;
      activePollAbortController = pollController;
      const pollTimeout = createFetchTimeout(
        pollTimeoutMs,
        pollController ? pollController.signal : undefined,
      );
      pollInFlight = true;
      let pollReleased = false;
      const releasePoll = () => {
        if (pollReleased) return;
        pollReleased = true;
        pollTimeout.cleanup();
        if (activePollAbortController === pollController) {
          activePollAbortController = null;
        }
        pollInFlight = false;
      };
      let pollSucceeded = false;
      const activeEpoch = syncEpoch;
      try {
        const requestedCursor = getMaxSeq();
        const pollParams = waitMs > 0
          ? { afterSeq: requestedCursor, limit: 200, waitMs }
          : { afterSeq: requestedCursor, limit: 200, waitMs: undefined };
        const fetchOpts = { headers: { "Authorization": "Bearer " + guestToken } };
        if (pollTimeout.signal) fetchOpts.signal = pollTimeout.signal;
        const res = await pollTimeout.race(
          fetch(
            buildGuestRuntimeUrl("/api/stream/events", pollParams),
            fetchOpts,
          ),
        );
        if (activeEpoch !== syncEpoch) return;
        if (streamState !== "active") return;
        if (pollTimeout.signal && pollTimeout.signal.aborted) return;
        if (isTerminalStreamStatus(res.status)) {
          releasePoll();
          void applyTerminalStreamResponse(res, activeEpoch, {
            timeoutMs: DISCLOSURE_RESYNC_FETCH_TIMEOUT_MS,
            abortResponse: () => {
              if (pollController && !pollController.signal.aborted) {
                try { pollController.abort(); } catch {}
              }
              pollTimeout.abort(new Error("Terminal poll body timed out"));
            },
          }).catch(() => {});
          return;
        }
        if (!res.ok) return;
        const payload = await pollTimeout.race(res.json());
        if (activeEpoch !== syncEpoch) return;
        if (streamState !== "active") return;
        if (pollTimeout.signal && pollTimeout.signal.aborted) return;
        if (!isValidStreamEventsPage(payload, requestedCursor)) return;
        pollSucceeded = true;

        const pollCfg = extractDisclosureConfig(payload);
        const pollCfgSig = pollCfg ? stableJson(pollCfg) : null;
        const pollRevStr = extractDisclosureRevision(payload);
        const nextPollRev = parseNumericRevision(pollRevStr);
        const nextPollLevel = (pollCfg && pollCfg.level) || (typeof payload.disclosureLevel === "string" ? payload.disclosureLevel : null);
        if (nextPollRev !== null && observedDisclosureRevision !== null && nextPollRev < observedDisclosureRevision) {
          ensureDisclosureResyncIfNeeded();
          return;
        }
        const disclosureLevelChanged = Boolean(nextPollLevel && nextPollLevel !== disclosureLevel);
        const pollCfgChanged = Boolean(
          pollCfgSig !== null &&
          currentDisclosureConfig !== null &&
          pollCfgSig !== stableJson(currentDisclosureConfig),
        );
        const isNewObservedRev = Boolean(
          (nextPollRev !== null && observedDisclosureRevision !== null && nextPollRev !== observedDisclosureRevision) ||
          (pollRevStr !== null && currentDisclosureRevision !== null && pollRevStr !== currentDisclosureRevision),
        );
        const disclosureRevChanged = Boolean(
          nextPollRev !== null && (
            isNewObservedRev ||
            (reconciledDisclosureRevision !== null && nextPollRev !== reconciledDisclosureRevision)
          ),
        );
        if (nextPollRev !== null) {
          observedDisclosureRevision =
            observedDisclosureRevision === null ? nextPollRev : Math.max(observedDisclosureRevision, nextPollRev);
        }
        // Check disclosure changes or unreconciled state BEFORE applying any rows or advancing maxSeenSeq!
        if (disclosureLevelChanged || pollCfgChanged || isNewObservedRev) {
          const nextEpoch = ++syncEpoch;
          applyAllowedViews(payload.allowedGuestViews, nextPollLevel || disclosureLevel);
          recordDisclosurePolicy(payload, nextPollLevel || disclosureLevel);
          pruneClientStateForDisclosure(disclosureLevel, { failClosedRevocable: true });
          void resyncAfterDisclosureChange(nextEpoch, 0);
          return;
        }
        if (disclosureRevChanged || needsDisclosureReconciliation()) {
          applyAllowedViews(payload.allowedGuestViews, nextPollLevel || disclosureLevel);
          recordDisclosurePolicy(payload, nextPollLevel || disclosureLevel);
          if (!disclosureResyncPending) {
            pruneClientStateForDisclosure(disclosureLevel, { failClosedRevocable: true });
          }
          ensureDisclosureResyncIfNeeded();
          return;
        }
        if (
          (pollCfg && currentDisclosureConfig === null) ||
          (pollRevStr !== null && currentDisclosureRevision === null) ||
          (lastDisclosureSignature === null && (pollCfg || pollRevStr !== null))
        ) {
          recordDisclosurePolicy(payload, nextPollLevel || disclosureLevel);
        }
        const freshEvents = payload.events;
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
          if (ev.kind === "goal_update" && ev.payload && typeof ev.payload.goal === "string") {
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
        releasePoll();
        if (
          pollSucceeded &&
          waitMs > 0 &&
          streamState === "active" &&
          document.visibilityState !== "hidden" &&
          isSseStale() &&
          (!pollController || !pollController.signal.aborted)
        ) {
          clearPollRearmTimer();
          pollRearmTimer = setTimeout(() => {
            pollRearmTimer = null;
            void pollIncrementalEvents({ waitMs });
          }, 50);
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
        const att = ev && isPlainRecordObject(ev.payload) && Array.isArray(ev.payload.attachments)
          ? ev.payload.attachments[Number(parts[1])]
          : null;
        if (!isPlainRecordObject(att) || att.shared !== true) return;
        const safeAttPath = buildGuestAttachmentPath(att.id);
        if (!safeAttPath || att.url !== safeAttPath) return;
        const img = document.createElement("img");
        img.src = buildGuestRuntimeUrl(safeAttPath, { token: guestToken || "" });
        img.alt = typeof att.summary === "string" && att.summary
          ? att.summary
          : (typeof att.name === "string" ? att.name : "");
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
      const btn = document.getElementById("btn-knock");
      const msgEl = document.getElementById("knock-msg");
      const knockView = document.getElementById("knock-view");
      if (btn && btn.disabled) return false;
      if (btn) btn.disabled = true;
      clearSuspendedApprovalPoll();
      try {
        const res = await fetch(buildGuestRuntimeUrl("/api/knock"), {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ guestName: name || "Guest", agentName: "Web Viewer" }),
        });
        if (!res.ok) {
          if (btn) btn.disabled = false;
          if (msgEl) msgEl.textContent = "接続できませんでした";
          if (knockView && !liveStarted) knockView.classList.remove("hidden");
          return false;
        }
        const data = await res.json();
        cancelApprovalPoll();
        guestId = data.guestId;
        guestToken = data.guestToken;
        if (data.state === "approved") {
          enterLive();
          return true;
        } else {
          if (knockView && !liveStarted) knockView.classList.remove("hidden");
          if (msgEl) msgEl.textContent = "ノックを送りました。ホストの承認を待っています...";
          void pollApproval();
          return false;
        }
      } catch {
        if (btn) btn.disabled = false;
        if (msgEl) msgEl.textContent = "接続できませんでした（通信エラー）";
        if (knockView && !liveStarted) knockView.classList.remove("hidden");
        return false;
      }
    }

    document.getElementById("btn-knock").addEventListener("click", () => {
      void sendKnock(document.getElementById("inp-name").value.trim());
    });

    function scheduleApprovalPoll(delayMs, expectedGen, expectedGuestId, expectedGuestToken) {
      if (
        liveStarted ||
        streamState !== "active" ||
        approvalPollGeneration !== expectedGen ||
        guestId !== expectedGuestId ||
        guestToken !== expectedGuestToken
      ) {
        return;
      }
      clearApprovalPollTimer();
      scheduledApprovalPoll = { guestId: expectedGuestId, guestToken: expectedGuestToken };
      approvalPollTimer = setTimeout(() => {
        approvalPollTimer = null;
        scheduledApprovalPoll = null;
        if (
          liveStarted ||
          streamState !== "active" ||
          approvalPollGeneration !== expectedGen ||
          guestId !== expectedGuestId ||
          guestToken !== expectedGuestToken
        ) {
          return;
        }
        void pollApproval();
      }, delayMs);
    }

    async function pollApproval() {
      if (liveStarted || streamState !== "active" || !guestId || !guestToken) return;
      const pollGuestId = guestId;
      const pollGuestToken = guestToken;
      cancelApprovalPoll();
      const pollGen = approvalPollGeneration;
      const pollState = { gen: pollGen, guestId: pollGuestId, guestToken: pollGuestToken };
      activeApprovalPoll = pollState;
      const pollController = typeof AbortController === "function" ? new AbortController() : null;
      activeApprovalPollAbortController = pollController;
      const pollTimeout = createFetchTimeout(
        APPROVAL_POLL_FETCH_TIMEOUT_MS,
        pollController ? pollController.signal : undefined,
      );
      const isCurrentPoll = () =>
        !liveStarted &&
        streamState === "active" &&
        approvalPollGeneration === pollGen &&
        guestId === pollGuestId &&
        guestToken === pollGuestToken;
      const releaseApprovalPoll = () => {
        pollTimeout.cleanup();
        if (activeApprovalPoll === pollState) {
          activeApprovalPoll = null;
        }
        if (activeApprovalPollAbortController === pollController) {
          activeApprovalPollAbortController = null;
        }
      };
      const btn = document.getElementById("btn-knock");
      const msgEl = document.getElementById("knock-msg");
      try {
        const fetchOpts = { headers: { "Authorization": "Bearer " + pollGuestToken } };
        if (pollTimeout.signal) fetchOpts.signal = pollTimeout.signal;
        const res = await pollTimeout.race(
          fetch(
            buildGuestRuntimeUrl("/api/knock/" + encodeURIComponent(pollGuestId) + "/status"),
            fetchOpts,
          ),
        );
        if (!isCurrentPoll()) return;
        if (res.status === 403 || res.status === 404) {
          if (btn) btn.disabled = false;
          if (msgEl) msgEl.textContent = "接続できませんでした (" + res.status + ")";
          return;
        }
        if (res.status >= 500 || res.status === 429) {
          scheduleApprovalPoll(2000, pollGen, pollGuestId, pollGuestToken);
          return;
        }
        if (!res.ok) {
          if (btn) btn.disabled = false;
          if (msgEl) msgEl.textContent = "接続できませんでした (" + res.status + ")";
          return;
        }
        const st = await pollTimeout.race(res.json());
        if (!isCurrentPoll()) return;
        if (!st || typeof st !== "object") {
          scheduleApprovalPoll(2000, pollGen, pollGuestId, pollGuestToken);
          return;
        }
        if (st.state === "approved") {
          releaseApprovalPoll();
          enterLive();
          return;
        }
        if (st.state === "denied" || st.state === "revoked" || st.streamState !== "active") {
          releaseApprovalPoll();
          setHeaderState(st.streamState === "expired" ? "expired" : "stopped");
          if (msgEl) msgEl.textContent = "接続できませんでした (" + st.state + ")";
          return;
        }
        scheduleApprovalPoll(1000, pollGen, pollGuestId, pollGuestToken);
      } catch {
        if (!isCurrentPoll()) return;
        scheduleApprovalPoll(2000, pollGen, pollGuestId, pollGuestToken);
      } finally {
        releaseApprovalPoll();
      }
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
      if (streamState !== "active") return;
      sseOpenedAt = Date.now();
      const es = new EventSource(buildGuestRuntimeUrl("/api/stream/sse", { token: guestToken || "" }));
      activeEventSource = es;
      let sseConnectionRevision = null;

      es.addEventListener("error", () => {
        if (activeEventSource !== es) return;
        sseErrored = true;
        lastSseDisclosureRevision = null;
      });

      es.addEventListener("ping", (msg) => {
        if (activeEventSource !== es || streamState !== "active") return;
        lastSseMessageAt = Date.now();
        sseErrored = false;
        let data;
        try { data = JSON.parse(msg.data); } catch { return; }
        if (data) applyLifetimeSnapshot(data);
      });

      es.addEventListener("disclosure", (msg) => {
        if (activeEventSource !== es || streamState !== "active") return;
        let data;
        try { data = JSON.parse(msg.data); } catch { return; }
        const sseRev = extractDisclosureRevision(data);
        const incomingRev = parseNumericRevision(sseRev);
        const curRevNum = parseNumericRevision(currentDisclosureRevision);
        const effectiveObservedRev =
          observedDisclosureRevision !== null ? observedDisclosureRevision : curRevNum;
        if (incomingRev !== null && effectiveObservedRev !== null && incomingRev < effectiveObservedRev) {
          try { es.close(); } catch {}
          if (activeEventSource === es) {
            activeEventSource = null;
          }
          sseErrored = true;
          lastSseDisclosureRevision = null;
          ensureDisclosureResyncIfNeeded();
          scheduleSseReconnect(250);
          return;
        }
        lastSseMessageAt = Date.now();
        sseErrored = false;
        if (incomingRev !== null) {
          sseConnectionRevision = incomingRev;
        }
        lastSseDisclosureRevision = sseRev;
        const levelChanged = Boolean(data.level && data.level !== disclosureLevel);
        const isReconnect = hasReceivedSseDisclosure;
        const revUnavailable = sseRev === null;
        const revMismatch = Boolean(
          (incomingRev !== null && (
            (reconciledDisclosureRevision !== null && incomingRev !== reconciledDisclosureRevision) ||
            (reconciledStatusRevision !== null && incomingRev !== reconciledStatusRevision) ||
            (observedDisclosureRevision !== null && incomingRev !== observedDisclosureRevision)
          )) ||
          (sseRev !== null && (
            (initialHistoryDisclosureRevision !== null && sseRev !== initialHistoryDisclosureRevision) ||
            (currentDisclosureRevision !== null && sseRev !== currentDisclosureRevision)
          )),
        );
        const hasUnreconciledCachedData = Boolean(
          incomingRev !== null &&
          reconciledDisclosureRevision === null &&
          received.length > 0,
        );
        const initialHistoryUnverified =
          initialHistoryLoaded && initialHistoryDisclosureRevision === null && received.length > 0;
        const sameRevisionResyncInFlight = Boolean(
          disclosureResyncInFlight &&
          !levelChanged &&
          incomingRev !== null &&
          observedDisclosureRevision !== null &&
          incomingRev === observedDisclosureRevision,
        );
        hasReceivedSseDisclosure = true;

        if (incomingRev !== null) {
          observedDisclosureRevision =
            observedDisclosureRevision === null ? incomingRev : Math.max(observedDisclosureRevision, incomingRev);
        }

        if (sameRevisionResyncInFlight) {
          applyAllowedViews(data.allowedGuestViews, data.level);
          recordDisclosurePolicy(data, data.level);
          return;
        }

        if (
          !levelChanged &&
          !isReconnect &&
          !revMismatch &&
          !hasUnreconciledCachedData &&
          !initialHistoryUnverified &&
          !needsDisclosureReconciliation()
        ) {
          applyAllowedViews(data.allowedGuestViews, data.level);
          recordDisclosurePolicy(data, data.level);
          if (revUnavailable && initialHistoryLoaded) {
            void refreshStatus();
          }
          return;
        }
        const epoch = ++syncEpoch;
        applyAllowedViews(data.allowedGuestViews, data.level);
        recordDisclosurePolicy(data, data.level);
        pruneClientStateForDisclosure(disclosureLevel, { failClosedRevocable: true });
        void resyncAfterDisclosureChange(epoch, 0);
      });

      es.addEventListener("stream_event", (msg) => {
        if (activeEventSource !== es || streamState !== "active") return;
        const expectedActiveRev =
          observedDisclosureRevision !== null ? String(observedDisclosureRevision) : currentDisclosureRevision;
        if (
          expectedActiveRev !== null &&
          (
            (sseConnectionRevision === null && lastSseDisclosureRevision === null) ||
            (sseConnectionRevision !== null && observedDisclosureRevision !== null && sseConnectionRevision < observedDisclosureRevision)
          )
        ) {
          return;
        }
        if (
          disclosureResyncPending &&
          activeResyncLiveBuffer &&
          activeResyncEpoch === syncEpoch &&
          activeResyncLiveBuffer.overflowed &&
          activeResyncLiveBuffer.dropOnOverflow
        ) {
          lastSseMessageAt = Date.now();
          sseErrored = false;
          return;
        }
        let ev;
        try { ev = JSON.parse(msg.data); } catch { return; }
        if (!isPlainRecordObject(ev) || hasClientOnlySeqFields(ev)) {
          return;
        }
        ev = normalizeWireEvent(ev);
        if (!ev) {
          return;
        }
        if (disclosureResyncPending) {
          lastSseMessageAt = Date.now();
          sseErrored = false;
          if (activeResyncLiveBuffer && activeResyncEpoch === syncEpoch) {
            const entryRev = sseConnectionRevision !== null ? sseConnectionRevision : lastSseDisclosureRevision;
            pushResyncLiveBuffer(activeResyncLiveBuffer, ev, entryRev, msg.data);
          }
          return;
        }
        if (!isSseEventCompatibleWithRevision(ev, lastSseDisclosureRevision, expectedActiveRev)) {
          return;
        }
        lastSseMessageAt = Date.now();
        sseErrored = false;
        const wasNearBottom = isNearBottom();
        const outcome = { isNew: false, updated: false };
        const added = addEventDedup(ev, outcome);
        if (!added) return;
        if (ev.kind === "goal_update" && ev.payload && typeof ev.payload.goal === "string") {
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
        if (activeEventSource !== es || streamState !== "active") return;
        setHeaderState("stopped");
        document.getElementById("g-wait").textContent = "切断されました";
      });

      es.addEventListener("closed", (msg) => {
        if (activeEventSource !== es || streamState !== "active") return;
        let reason = "";
        try { reason = JSON.parse(msg.data).reason || ""; } catch {}
        setHeaderState(reason.indexOf("expired") !== -1 ? "expired" : "stopped");
        document.getElementById("g-wait").textContent = "共有が終了しました";
      });
    }

    function openLiveStream() {
      const startEpoch = syncEpoch;
      sseOpenedAt = Date.now();
      lastSseDisclosureRevision = null;
      hasReceivedSseDisclosure = false;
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
      cancelApprovalPoll();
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
            const entered = await sendKnock("Guest");
            if (!entered && !liveStarted) {
              document.getElementById("knock-view").classList.remove("hidden");
            }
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
