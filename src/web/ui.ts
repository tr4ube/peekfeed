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
  --bg: #08090B;
  --surface: #111318;
  --surface-2: #171A21;
  --surface-3: #1E222B;
  --glass: rgba(14, 16, 21, 0.84);
  --line: rgba(255, 255, 255, 0.072);
  --line-strong: rgba(255, 255, 255, 0.14);
  --specular: inset 0 1px 0 rgba(255, 255, 255, 0.05);
  --text: #F2F4F8;
  --text-2: #9AA1AE;
  --text-3: #636B78;
  --live: #34D399;
  --live-bg: rgba(52, 211, 153, 0.12);
  --amber: #FBBF24;
  --amber-bg: rgba(251, 191, 36, 0.12);
  --danger: #F87171;
  --danger-bg: rgba(248, 113, 113, 0.12);
  --sky: #38BDF8;
  --sky-bg: rgba(56, 189, 248, 0.12);
  --indigo: #818CF8;
  --indigo-bg: rgba(129, 140, 248, 0.11);
  --font: -apple-system, BlinkMacSystemFont, "SF Pro Text", "Inter", "Hiragino Sans", sans-serif;
  --mono: "SF Mono", "JetBrains Mono", ui-monospace, Menlo, monospace;
}
* { box-sizing: border-box; }
html, body { margin: 0; padding: 0; }
body {
  min-height: 100vh;
  background:
    radial-gradient(760px 320px at 50% -60px, rgba(255, 255, 255, 0.048), transparent 72%),
    var(--bg);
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
  background: rgba(8, 9, 11, 0.8);
  backdrop-filter: blur(20px) saturate(140%);
  border-bottom: 1px solid var(--line);
}
.topbar-in {
  max-width: 760px;
  margin: 0 auto;
  min-height: 52px;
  padding: 6px 22px;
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
  padding: 2px 8px 2px 7px;
  border-radius: 999px;
  font-family: var(--mono);
  font-size: 10.5px;
  font-weight: 600;
  letter-spacing: 0.05em;
  border: 1px solid rgba(52, 211, 153, 0.25);
  background: var(--live-bg);
  color: var(--live);
  flex-shrink: 0;
}
.status-pill.stopped {
  border-color: rgba(248, 113, 113, 0.28);
  background: var(--danger-bg);
  color: var(--danger);
}
.dot {
  width: 7px;
  height: 7px;
  border-radius: 50%;
  flex-shrink: 0;
  background: var(--live);
  box-shadow: 0 0 10px rgba(52, 211, 153, 0.7);
}
.dot.pulse {
  animation: pulse-dot 2s ease-in-out infinite;
}
.dot.stopped {
  background: var(--danger);
  box-shadow: 0 0 8px rgba(248, 113, 113, 0.45);
  animation: none;
}
@keyframes pulse-dot {
  0%, 100% { opacity: 1; transform: scale(1); }
  50% { opacity: 0.52; transform: scale(0.84); }
}
.brand {
  color: var(--text);
  font-weight: 600;
  letter-spacing: -0.02em;
}
.meta-mono {
  font-family: var(--mono);
  font-size: 11.5px;
  color: var(--text-3);
}
.shield-badge {
  display: inline-flex;
  align-items: center;
  gap: 5px;
  padding: 2px 8px;
  border-radius: 999px;
  border: 1px solid rgba(52, 211, 153, 0.2);
  background: rgba(52, 211, 153, 0.07);
  color: #86EFAC;
  font-size: 11px;
  font-weight: 500;
  white-space: nowrap;
}
.col {
  max-width: 760px;
  margin: 0 auto;
  padding: 28px 22px 144px;
}
.eyebrow {
  font-family: var(--mono);
  font-size: 10.5px;
  letter-spacing: 0.06em;
  text-transform: uppercase;
  color: var(--text-3);
  margin-bottom: 8px;
  display: flex;
  justify-content: space-between;
  align-items: center;
  flex-wrap: wrap;
  gap: 8px;
}
.goal {
  margin: 0 0 14px;
  font-size: 20px;
  font-weight: 600;
  letter-spacing: -0.026em;
  line-height: 1.38;
  color: var(--text);
}
.files {
  display: flex;
  align-items: center;
  gap: 6px;
  overflow-x: auto;
  scrollbar-width: thin;
  padding-bottom: 4px;
}
.file-chip {
  display: inline-flex;
  align-items: center;
  gap: 5px;
  padding: 3px 9px;
  border-radius: 999px;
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
  border-color: rgba(56, 189, 248, 0.42);
  color: #BAE6FD;
}
.feed {
  display: flex;
  flex-direction: column;
  gap: 16px;
}
.feed-empty {
  padding: 26px 20px;
  border-radius: 12px;
  border: 1px dashed var(--line-strong);
  background: rgba(17, 19, 24, 0.55);
  text-align: center;
  color: var(--text-2);
  font-size: 13px;
}
.feed-empty button {
  margin-top: 10px;
  border: 1px solid var(--line-strong);
  background: var(--surface-2);
  color: var(--text);
  border-radius: 999px;
  padding: 5px 12px;
  font-family: var(--font);
  font-size: 12px;
  cursor: pointer;
}
.chat-card {
  display: flex;
  flex-direction: column;
  gap: 6px;
}
.turn-who {
  font-family: var(--mono);
  font-size: 11px;
  color: var(--text-3);
  display: flex;
  align-items: center;
  gap: 8px;
}
.speaker-badge {
  display: inline-flex;
  align-items: center;
  gap: 5px;
  padding: 1px 7px;
  border-radius: 999px;
  font-size: 10.5px;
  font-weight: 600;
  border: 1px solid var(--line);
  background: var(--surface);
  color: var(--text-2);
}
.speaker-badge.role-user {
  border-color: rgba(56, 189, 248, 0.25);
  background: rgba(56, 189, 248, 0.08);
  color: #BAE6FD;
}
.speaker-badge.role-assistant {
  border-color: rgba(52, 211, 153, 0.24);
  background: rgba(52, 211, 153, 0.08);
  color: #A7F3D0;
}
.user-quote {
  padding: 10px 14px;
  border-left: 2.5px solid rgba(56, 189, 248, 0.45);
  border-radius: 0 10px 10px 0;
  background: rgba(56, 189, 248, 0.04);
  color: var(--text);
}
.assistant-msg {
  padding: 2px 0;
  color: var(--text);
}
.step-row {
  display: flex;
  align-items: flex-start;
  justify-content: space-between;
  gap: 12px;
  padding: 9px 13px;
  border-radius: 10px;
  background: var(--surface);
  border: 1px solid var(--line);
  box-shadow: var(--specular);
  font-size: 12.5px;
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
  font-size: 12px;
  color: var(--text);
}
.step-tag {
  font-family: var(--mono);
  font-size: 10.5px;
  color: var(--text-3);
  flex-shrink: 0;
}
.event-card {
  border-radius: 11px;
  background: var(--surface);
  border: 1px solid var(--line);
  box-shadow: var(--specular);
  padding: 10px 13px;
  display: flex;
  flex-direction: column;
  gap: 7px;
}
.event-head {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 10px;
  flex-wrap: wrap;
}
.event-head-left {
  display: flex;
  align-items: center;
  gap: 8px;
  min-width: 0;
  flex: 1;
  flex-wrap: wrap;
}
.tool-badge {
  display: inline-flex;
  align-items: center;
  padding: 2px 7px;
  border-radius: 6px;
  background: var(--surface-2);
  border: 1px solid var(--line-strong);
  font-family: var(--mono);
  font-size: 11px;
  font-weight: 600;
  color: var(--text);
  flex-shrink: 0;
}
.event-summary {
  font-size: 13px;
  color: var(--text-2);
  word-break: break-word;
}
.cmd-snippet {
  font-family: var(--mono);
  font-size: 11.5px;
  color: #CBD5E1;
  background: var(--bg);
  border: 1px solid var(--line);
  border-radius: 7px;
  padding: 6px 10px;
  overflow-x: auto;
  white-space: pre-wrap;
  word-break: break-all;
}
.chg-badge {
  display: inline-flex;
  align-items: center;
  padding: 2px 7px;
  border-radius: 6px;
  font-family: var(--mono);
  font-size: 10px;
  font-weight: 700;
  letter-spacing: 0.05em;
  text-transform: uppercase;
  flex-shrink: 0;
}
.chg-create {
  background: var(--live-bg);
  color: #6EE7B7;
  border: 1px solid rgba(52, 211, 153, 0.28);
}
.chg-modify {
  background: var(--amber-bg);
  color: #FCD34D;
  border: 1px solid rgba(251, 191, 36, 0.28);
}
.chg-delete {
  background: var(--danger-bg);
  color: #FDA4AF;
  border: 1px solid rgba(251, 113, 133, 0.3);
}
.chg-rename {
  background: var(--sky-bg);
  color: #7DD3FC;
  border: 1px solid rgba(56, 189, 248, 0.28);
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
  font-weight: 600;
}
.diff-details {
  margin-top: 2px;
  border-top: 1px solid var(--line);
  padding-top: 6px;
}
.diff-summary-toggle {
  cursor: pointer;
  list-style: none;
  display: inline-flex;
  align-items: center;
  gap: 6px;
  font-family: var(--mono);
  font-size: 11px;
  color: var(--text-2);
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
.diff-summary-toggle:hover { color: var(--text); }
.burst-card {
  border-radius: 12px;
  background: rgba(17, 19, 24, 0.78);
  border: 1px solid var(--line);
  box-shadow: var(--specular);
  overflow: hidden;
}
.burst-head {
  width: 100%;
  border: 0;
  background: transparent;
  color: var(--text-2);
  padding: 10px 13px;
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 10px;
  cursor: pointer;
  text-align: left;
  font-family: var(--font);
  font-size: 12.5px;
  transition: background 0.14s ease, color 0.14s ease;
}
.burst-head:hover {
  background: rgba(255, 255, 255, 0.03);
  color: var(--text);
}
.burst-head-left {
  display: flex;
  align-items: center;
  gap: 8px;
  min-width: 0;
  flex-wrap: wrap;
}
.burst-chev {
  font-family: var(--mono);
  font-size: 10px;
  color: var(--text-3);
  transition: transform 0.15s ease;
  display: inline-block;
}
.burst-head[aria-expanded="true"] .burst-chev {
  transform: rotate(90deg);
}
.burst-title {
  color: var(--text);
  font-weight: 500;
}
.burst-preview {
  display: inline-flex;
  align-items: center;
  gap: 5px;
  flex-wrap: wrap;
}
.burst-chip {
  font-family: var(--mono);
  font-size: 10.5px;
  padding: 1px 6px;
  border-radius: 5px;
  background: var(--surface-2);
  border: 1px solid var(--line);
  color: var(--text-2);
}
.burst-body {
  padding: 0 10px 10px;
  display: flex;
  flex-direction: column;
  gap: 8px;
  border-top: 1px solid var(--line);
  padding-top: 10px;
  background: rgba(8, 9, 11, 0.35);
}
.subagent-card {
  border-radius: 12px;
  background: linear-gradient(180deg, rgba(129, 140, 248, 0.07), rgba(17, 19, 24, 0.94) 55%);
  border: 1px solid rgba(129, 140, 248, 0.28);
  border-left: 3px solid var(--indigo);
  box-shadow: var(--specular);
  padding: 12px 14px;
  display: flex;
  flex-direction: column;
  gap: 9px;
}
.subagent-card.sub-done {
  border-left-color: var(--live);
  border-color: rgba(52, 211, 153, 0.24);
  background: linear-gradient(180deg, rgba(52, 211, 153, 0.06), rgba(17, 19, 24, 0.94) 55%);
}
.subagent-card.sub-failed {
  border-left-color: var(--danger);
  border-color: rgba(248, 113, 113, 0.28);
  background: linear-gradient(180deg, rgba(248, 113, 113, 0.07), rgba(17, 19, 24, 0.94) 55%);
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
  padding: 2px 8px;
  border-radius: 999px;
  font-family: var(--mono);
  font-size: 10.5px;
  font-weight: 600;
  text-transform: uppercase;
  letter-spacing: 0.04em;
}
.sub-pill.running {
  background: var(--amber-bg);
  color: #FCD34D;
  border: 1px solid rgba(251, 191, 36, 0.3);
}
.sub-pill.done {
  background: var(--live-bg);
  color: #6EE7B7;
  border: 1px solid rgba(52, 211, 153, 0.3);
}
.sub-pill.failed {
  background: var(--danger-bg);
  color: #FCA5A5;
  border: 1px solid rgba(248, 113, 113, 0.3);
}
.sub-dot {
  width: 6px;
  height: 6px;
  border-radius: 50%;
  background: currentColor;
}
.sub-pill.running .sub-dot {
  animation: pulse-dot 1.4s ease-in-out infinite;
}
.sub-title {
  font-size: 14px;
  font-weight: 600;
  color: var(--text);
  letter-spacing: -0.015em;
}
.sub-files {
  display: flex;
  flex-wrap: wrap;
  gap: 6px;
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
  font-size: 11px;
  padding: 0 7px;
  border-radius: 5px;
  background: repeating-linear-gradient(
    -45deg,
    rgba(255, 255, 255, 0.05),
    rgba(255, 255, 255, 0.05) 4px,
    rgba(255, 255, 255, 0.09) 4px,
    rgba(255, 255, 255, 0.09) 8px
  );
  border: 1px solid rgba(255, 255, 255, 0.12);
  color: var(--text-2);
  letter-spacing: 0.03em;
}
.live-wait {
  display: inline-flex;
  align-items: center;
  gap: 7px;
  margin-top: 22px;
  font-family: var(--mono);
  font-size: 11.5px;
  color: var(--text-3);
}
.cursor {
  display: inline-block;
  width: 6px;
  height: 13px;
  background: var(--text-3);
  animation: blink 1.15s steps(2, start) infinite;
}
@keyframes blink { to { opacity: 0; } }
.hidden { display: none !important; }
@media (max-width: 640px) {
  .topbar-in { padding: 8px 14px; }
  .col { padding: 20px 14px 140px; }
  .goal { font-size: 17.5px; }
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
          const key = "burst:" + String(first.seq != null ? first.seq : first.id || i);
          blocks.push({ type: "burst", key, items: group });
        } else {
          blocks.push({ type: "event", item });
          i += 1;
        }
      }
      return blocks;
    }
    function renderFileChangeCard(ev, expandedDiffs) {
      const p = ev.payload || {};
      const chg = String(p.changeType || "modify").toLowerCase();
      const chgClass = chg === "create" || chg === "modify" || chg === "delete" || chg === "rename" ? "chg-" + chg : "chg-modify";
      const diffKey = "diff:" + String(ev.seq != null ? ev.seq : ev.id || p.filePath);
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
            '<span class="chg-badge ' + chgClass + '">' + esc(chg.toUpperCase()) + '</span>' +
            renderFilePathHtml(p.filePath || "") +
          '</div>' +
          '<span class="step-tag">' + fmtTime(ev.ts) + '</span>' +
        '</div>' +
        (p.diffSummary ? '<div class="event-summary">' + hl(p.diffSummary) + '</div>' : '') +
        diffHtml +
      '</div>';
    }
    function renderActivityCard(ev, expandedDiffs) {
      const p = ev.payload || {};
      const diffKey = "diff:" + String(ev.seq != null ? ev.seq : ev.id || p.toolName);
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
            '<span class="tool-badge">' + esc(p.toolName || "tool") + '</span>' +
            '<span class="event-summary">' + hl(p.summary || "") + '</span>' +
          '</div>' +
          '<span class="step-tag">' + fmtTime(ev.ts) + '</span>' +
        '</div>' +
        (p.filePath ? '<div>' + renderFilePathHtml(p.filePath) + '</div>' : '') +
        (p.command ? '<div class="cmd-snippet">$ ' + hl(p.command) + '</div>' : '') +
        (p.diffSummary ? '<div class="event-summary">' + hl(p.diffSummary) + '</div>' : '') +
        diffHtml +
      '</div>';
    }
    function renderSubagentCard(ev, expandedSubagents, opts) {
      const p = ev.payload || {};
      const status = p.status === "done" || p.status === "failed" ? p.status : "running";
      const cardMod = status === "done" ? " sub-done" : status === "failed" ? " sub-failed" : "";
      const subKey = "sub:" + String(p.childId || ev.seq || ev.id);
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
          '<span class="step-tag">subagent · ' + fmtTime(ev.ts) + '</span>' +
        '</div>' +
        (p.summary ? renderMd(p.summary) : '') +
        filesHtml +
        detailsHtml +
      '</section>';
    }
    function renderBurstCard(block, expandedBursts, expandedDiffs) {
      let toolCount = 0;
      let fileCount = 0;
      const previewSet = new Set();
      const previewItems = [];
      for (let i = 0; i < block.items.length; i += 1) {
        const ev = block.items[i].ev;
        const p = ev.payload || {};
        if (ev.kind === "file_change") {
          fileCount += 1;
          const label = splitFilePath(p.filePath || "").base || p.filePath;
          if (label && !previewSet.has(label)) {
            previewSet.add(label);
            previewItems.push(label);
          }
        } else {
          toolCount += 1;
          const label = p.filePath ? (splitFilePath(p.filePath).base || p.toolName) : p.toolName;
          if (label && !previewSet.has(label)) {
            previewSet.add(label);
            previewItems.push(label);
          }
        }
      }
      const parts = [];
      if (toolCount > 0) parts.push("ツール " + toolCount + "件");
      if (fileCount > 0) parts.push("ファイル変更 " + fileCount + "件");
      const labelText = "⚡ " + parts.join("・");
      const shown = previewItems.slice(0, 3);
      const extra = previewItems.length - shown.length;
      const previewHtml = shown.length
        ? '<span class="burst-preview">' +
            shown.map((s) => '<span class="burst-chip">' + esc(s) + '</span>').join("") +
            (extra > 0 ? '<span class="meta-mono">+' + extra + '</span>' : '') +
          '</span>'
        : "";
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
            '<span class="burst-title">' + esc(labelText) + '</span>' +
            previewHtml +
          '</span>' +
          '<span class="step-tag">' + esc(timeLabel) + '</span>' +
        '</button>' +
        bodyHtml +
      '</div>';
    }
    function renderChatCard(ev, idx, mode) {
      const p = ev.payload || {};
      const isUser = p.role === "user";
      const cls = isUser ? "user-quote" : "assistant-msg";
      const roleCls = isUser ? "role-user" : "role-assistant";
      const speakerLabel = (p.speaker && p.speaker.name) ? p.speaker.name : (p.role || "assistant");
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
      return '<article class="chat-card">' +
        '<div class="turn-who">' +
          '<span class="speaker-badge ' + roleCls + '">' + esc(speakerLabel) + '</span>' +
          '<span>' + fmtTime(ev.ts) + '</span>' +
        '</div>' +
        '<div class="' + cls + '">' + renderMd(p.text || "") + '</div>' +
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
    const hostToken = document.body.dataset.hostToken;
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

    const expandedBursts = new Set();
    const expandedDiffs = new Set();
    const expandedSubagents = new Set();

    function setCopyButtonsDisabled(disabled) {
      document.getElementById("btn-copy-discord").disabled = disabled;
      document.getElementById("btn-copy-url").disabled = disabled;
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
        img.src = "/api/host/attachments/" + encodeURIComponent(att.id) + "?token=" + encodeURIComponent(hostToken || "");
        img.alt = String(att.summary || att.name || "");
        img.style.maxWidth = "100%";
        img.style.borderRadius = "10px";
        img.style.border = "1px solid var(--line-strong)";
        slot.appendChild(img);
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

    function computeFeedSignature(events, level) {
      return level + "|" + events.map((ev) => {
        const p = ev.payload || {};
        const attSig = Array.isArray(p.attachments)
          ? p.attachments.map((a) => String(a.id) + ":" + (a.shared ? "1" : "0")).join(",")
          : "";
        return String(ev.seq) + ":" + ev.kind + ":" + String(p.status || "") + ":" + attSig;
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

      const isActive = st.state === "active";
      document.getElementById("state-dot").className = isActive ? "dot pulse" : "dot stopped";
      document.getElementById("host-status-pill").className = isActive ? "status-pill" : "status-pill stopped";
      document.getElementById("host-status-text").textContent =
        st.state === "active" ? "LIVE" : st.state === "expired" ? "EXPIRED" : "STOPPED";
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

      const visibleEvents = (data.events || []).filter((e) => e.kind !== "goal_update");
      const nextSig = computeFeedSignature(visibleEvents, latestDisclosureLevel);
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
    .top-actions {
      display: inline-flex;
      align-items: center;
      gap: 6px;
    }
    .btn-agent {
      border: 0;
      background: var(--text);
      color: var(--bg);
      font-family: var(--font);
      font-size: 12px;
      font-weight: 600;
      padding: 6px 13px;
      border-radius: 999px;
      cursor: pointer;
      transition: opacity 0.14s ease;
      white-space: nowrap;
    }
    .btn-agent:hover:not(:disabled) { opacity: 0.88; }
    .btn-agent:disabled {
      opacity: 0.45;
      cursor: not-allowed;
    }
    .btn-agent-secondary {
      border: 1px solid var(--line-strong);
      background: var(--surface);
      color: var(--text-2);
      font-family: var(--mono);
      font-size: 11px;
      font-weight: 500;
      padding: 5px 10px;
      border-radius: 999px;
      cursor: pointer;
      transition: all 0.14s ease;
    }
    .btn-agent-secondary:hover {
      color: var(--text);
      background: var(--surface-2);
    }
    .viewer-toolbar {
      position: sticky;
      top: 52px;
      z-index: 18;
      margin: 0 -22px 20px;
      padding: 10px 22px;
      background: rgba(8, 9, 11, 0.84);
      backdrop-filter: blur(18px) saturate(135%);
      border-top: 1px solid var(--line);
      border-bottom: 1px solid var(--line);
      display: flex;
      flex-direction: column;
      gap: 8px;
    }
    .toolbar-row {
      display: flex;
      align-items: center;
      justify-content: space-between;
      gap: 10px;
      flex-wrap: wrap;
    }
    .view-tabs {
      display: inline-flex;
      align-items: center;
      background: var(--surface);
      border: 1px solid var(--line);
      border-radius: 999px;
      padding: 3px;
      gap: 2px;
    }
    .view-tab {
      border: 0;
      background: transparent;
      color: var(--text-2);
      font-family: var(--font);
      font-size: 12px;
      font-weight: 500;
      padding: 5px 11px;
      border-radius: 999px;
      cursor: pointer;
      display: inline-flex;
      align-items: center;
      gap: 6px;
      transition: all 0.14s ease;
      white-space: nowrap;
    }
    .view-tab:hover:not(:disabled) {
      color: var(--text);
      background: rgba(255, 255, 255, 0.04);
    }
    .view-tab.active {
      background: var(--text);
      color: var(--bg);
      font-weight: 600;
    }
    .view-tab:disabled {
      opacity: 0.36;
      cursor: not-allowed;
    }
    .tab-count {
      font-family: var(--mono);
      font-size: 10.5px;
      padding: 0 5px;
      border-radius: 999px;
      background: rgba(255, 255, 255, 0.09);
      color: inherit;
      line-height: 1.5;
    }
    .view-tab.active .tab-count {
      background: rgba(8, 9, 11, 0.16);
    }
    .search-wrap {
      position: relative;
      display: inline-flex;
      align-items: center;
      flex: 1;
      min-width: 180px;
      max-width: 280px;
    }
    .search-input {
      width: 100%;
      border: 1px solid var(--line-strong);
      background: var(--surface);
      color: var(--text);
      border-radius: 999px;
      padding: 6px 68px 6px 13px;
      font-family: var(--font);
      font-size: 12.5px;
      outline: none;
      transition: border-color 0.14s ease, background 0.14s ease;
    }
    .search-input:focus {
      border-color: rgba(255, 255, 255, 0.32);
      background: var(--surface-2);
    }
    .search-input::placeholder { color: var(--text-3); }
    .search-meta {
      position: absolute;
      right: 28px;
      font-family: var(--mono);
      font-size: 10.5px;
      color: var(--text-3);
      pointer-events: none;
    }
    .search-clear {
      position: absolute;
      right: 6px;
      border: 0;
      background: transparent;
      color: var(--text-2);
      font-size: 15px;
      line-height: 1;
      padding: 3px 6px;
      border-radius: 999px;
      cursor: pointer;
    }
    .search-clear:hover { color: var(--text); }
    .view-hint-bar {
      display: flex;
      align-items: center;
      justify-content: space-between;
      gap: 8px;
      flex-wrap: wrap;
      font-size: 11.5px;
      color: var(--text-2);
      background: rgba(251, 191, 36, 0.07);
      border: 1px solid rgba(251, 191, 36, 0.2);
      border-radius: 8px;
      padding: 5px 10px;
    }
    .view-hint-sub {
      font-size: 11px;
      color: var(--text-3);
    }
    .jump-pill {
      position: fixed;
      left: 50%;
      bottom: 24px;
      transform: translateX(-50%);
      z-index: 30;
      border: 1px solid rgba(52, 211, 153, 0.4);
      background: rgba(17, 19, 24, 0.94);
      color: #A7F3D0;
      font-family: var(--font);
      font-size: 12.5px;
      font-weight: 600;
      padding: 8px 16px;
      border-radius: 999px;
      box-shadow: var(--specular), 0 14px 36px rgba(0, 0, 0, 0.65);
      backdrop-filter: blur(18px);
      cursor: pointer;
      transition: transform 0.14s ease, background 0.14s ease;
    }
    .jump-pill:hover {
      background: rgba(23, 26, 33, 0.98);
      transform: translateX(-50%) translateY(-1px);
    }
    .knock-card {
      max-width: 416px;
      margin: 82px auto 0;
      padding: 28px 24px;
      border-radius: 18px;
      background: var(--surface);
      border: 1px solid var(--line-strong);
      box-shadow: var(--specular), 0 24px 64px rgba(0, 0, 0, 0.55);
    }
    .knock-card h1 {
      margin: 0 0 6px;
      font-size: 17px;
      font-weight: 600;
      letter-spacing: -0.02em;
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
      border-radius: 10px;
      padding: 10px 12px;
      font-family: var(--font);
      font-size: 13.5px;
      margin-bottom: 12px;
      outline: none;
    }
    .knock-input:focus { border-color: rgba(255, 255, 255, 0.34); }
    .knock-btn {
      width: 100%;
      border: 0;
      background: var(--text);
      color: var(--bg);
      font-family: var(--font);
      font-size: 13.5px;
      font-weight: 600;
      padding: 10px;
      border-radius: 10px;
      cursor: pointer;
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
      border-radius: 18px;
      background: var(--surface);
      border: 1px solid var(--line-strong);
      box-shadow: var(--specular), 0 32px 90px rgba(0, 0, 0, 0.78);
      padding: 22px;
    }
    .sheet-head {
      display: flex;
      align-items: center;
      justify-content: space-between;
      margin-bottom: 4px;
    }
    .sheet-head h2 {
      margin: 0;
      font-size: 15px;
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
    .sheet-note {
      margin: 6px 0 0;
      font-size: 11.5px;
      color: var(--text-2);
      background: rgba(255, 255, 255, 0.03);
      border: 1px solid var(--line);
      border-radius: 8px;
      padding: 6px 10px;
    }
    .sheet-label {
      font-family: var(--mono);
      font-size: 10.5px;
      text-transform: uppercase;
      letter-spacing: 0.06em;
      color: var(--text-3);
      margin: 14px 0 6px;
    }
    .prompt-box {
      position: relative;
      background: var(--bg);
      border: 1px solid var(--line-strong);
      border-radius: 12px;
      padding: 12px 74px 12px 13px;
      font-size: 12.5px;
      color: var(--text);
      line-height: 1.55;
      word-break: break-all;
    }
    .copy-mini {
      position: absolute;
      top: 9px;
      right: 9px;
      border: 0;
      background: var(--text);
      color: var(--bg);
      font-family: var(--font);
      font-size: 11px;
      font-weight: 600;
      padding: 4px 10px;
      border-radius: 7px;
      cursor: pointer;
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
      color: var(--text-2);
      font-family: var(--font);
      font-size: 11.5px;
      cursor: pointer;
      text-decoration: underline;
      text-underline-offset: 3px;
    }
    .qr-panel {
      margin-top: 10px;
      padding: 12px;
      border-radius: 11px;
      background: var(--bg);
      border: 1px solid var(--line);
      font-size: 12px;
      color: var(--text-2);
    }
    @media (max-width: 640px) {
      .viewer-toolbar { margin: 0 -14px 16px; padding: 10px 14px; }
      .search-wrap { max-width: none; width: 100%; }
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
        <span class="brand">peekfeed</span>
        <span class="meta-mono" id="g-meta">read-only</span>
        <span class="shield-badge" title="シークレット・個人情報・ローカルパスは送信前に自動マスクされています">🛡 自動マスク保護中</span>
      </div>
      <div class="top-actions">
        <button class="btn-agent hidden" id="btn-copy-agent" type="button" title="自分のAgentに渡すプロンプトをコピー（Agentにはホスト許可範囲のフルストリームが渡されます）">Agentに読ませる</button>
        <button class="btn-agent-secondary hidden" id="btn-open-agent" type="button" title="MCP / CLI の詳細接続方法を開く">MCP</button>
      </div>
    </div>
  </header>

  <main class="col">
    <section id="knock-view" class="knock-card hidden">
      <h1>セッションを見るにはノックが必要です</h1>
      <p>ホストが承認するまで内容は一切送信されません。通されるとそのまま閲覧＆自分のAgentへ接続できます。</p>
      <input class="knock-input" id="inp-name" placeholder="ニックネーム（任意）" />
      <button class="knock-btn" id="btn-knock" type="button">ノックを送る</button>
      <div class="knock-status" id="knock-msg"></div>
    </section>

    <article id="live-view" class="hidden">
      <div class="eyebrow">
        <span id="g-session-eyebrow">Read-Only Live Session</span>
        <span id="g-ttl-eyebrow"></span>
      </div>
      <h1 class="goal" id="g-goal">読み込み中...</h1>

      <div class="viewer-toolbar" id="g-toolbar">
        <div class="toolbar-row">
          <div class="view-tabs" role="tablist" aria-label="表示切替">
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
          <div class="search-wrap">
            <input id="g-search" class="search-input" type="search" placeholder="キーワード検索..." aria-label="イベント検索" />
            <span id="g-search-meta" class="search-meta hidden"></span>
            <button id="g-search-clear" class="search-clear hidden" type="button" aria-label="検索をクリア">×</button>
          </div>
        </div>
        <div id="g-view-hint" class="view-hint-bar hidden">
          <span id="g-view-hint-text"></span>
          <span class="view-hint-sub">Agentにはホスト許可範囲のフルストリームが渡されます</span>
        </div>
        <div class="files hidden" id="g-files" aria-label="アクティブファイルで絞り込み"></div>
      </div>

      <div class="feed" id="g-feed"></div>
      <div class="live-wait" id="g-wait">
        <span>live</span><span>·</span><span>次の更新を待機中</span><span class="cursor"></span>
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
      <div class="code-box">
        <button class="copy-mini" id="copy-cmd" type="button" style="background:var(--surface-2);color:var(--text);">Copy</button>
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
    const baseUrl = (document.body.dataset.shareUrl || location.origin).replace(/\\/+$/, "");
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
    let unreadCount = 0;
    let lastDisclosureLevel = null;
    let syncEpoch = 0;
    let initialBacklogSettled = false;

    const received = [];
    const seenSeqs = new Set();
    const expandedBursts = new Set();
    const expandedDiffs = new Set();
    const expandedSubagents = new Set();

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

    function setHeaderState(state) {
      streamState = state || "stopped";
      const isActive = streamState === "active";
      document.getElementById("g-dot").className = isActive ? "dot pulse" : "dot stopped";
      document.getElementById("g-status-pill").className = isActive ? "status-pill" : "status-pill stopped";
      document.getElementById("g-status-text").textContent =
        streamState === "active" ? "LIVE" : streamState === "expired" ? "EXPIRED" : "STOPPED";
      const copyAgentBtn = document.getElementById("btn-copy-agent");
      if (copyAgentBtn) copyAgentBtn.disabled = !isActive;
    }

    function updateTtlDisplay() {
      if (expiresAtMs == null) return;
      const remMs = Math.max(0, expiresAtMs - Date.now());
      const remLabel = fmtRem(remMs);
      document.getElementById("g-meta").textContent = "read-only · " + remLabel;
      document.getElementById("g-ttl-eyebrow").textContent = remMs > 0 ? "残り " + remLabel : "期限終了";
      if (remMs <= 0 && streamState === "active") {
        setHeaderState("expired");
        document.getElementById("g-wait").textContent = "共有期限が終了しました";
      }
    }

    function buildGuestAgentCopyText() {
      if (streamState !== "active") return "";
      if (admissionMode === "auto") {
        return "この共有セッションを読んで今の作業状況を教えて: " + baseUrl + "/context.md";
      }
      return "bun run src/cli.ts mcp " + baseUrl;
    }

    function updateAgentSheet() {
      const ctxUrl = admissionMode === "auto"
        ? baseUrl + "/context.md"
        : baseUrl + "/context.md?token=" + encodeURIComponent(guestToken || "");
      document.getElementById("agent-prompt-text").textContent =
        "この共有セッションを読んで今の作業状況を教えて: " + ctxUrl;
      document.getElementById("qr-url").textContent = baseUrl;

      const tokenFlag = guestToken ? " --token " + guestToken : "";
      const cmds = {
        claude: "claude mcp add peekfeed -- bun run src/cli.ts mcp " + baseUrl + tokenFlag,
        codex: "codex mcp add peekfeed -- bun run src/cli.ts mcp " + baseUrl + tokenFlag,
        cursor: "POST " + baseUrl + "/mcp\\nAuthorization: Bearer " + (guestToken || "<token>"),
        cli: "bun run src/cli.ts watch " + baseUrl + " --json"
      };
      document.getElementById("mcp-cmd-text").textContent = cmds[activeTab];
      document.querySelectorAll(".mcp-tabs button").forEach((b) => {
        b.classList.toggle("active", b.dataset.tab === activeTab);
      });
    }

    document.getElementById("btn-copy-agent").addEventListener("click", async (e) => {
      const btn = e.currentTarget || e.target;
      const text = buildGuestAgentCopyText();
      if (!text) {
        btn.textContent = "共有終了済み";
        setTimeout(() => { btn.textContent = "Agentに読ませる"; }, 1400);
        return;
      }
      const ok = await copyTextStrict(text);
      btn.textContent = ok ? "コピー済み ✓" : "コピー失敗";
      setTimeout(() => { btn.textContent = "Agentに読ませる"; }, 1400);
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
      const box = document.getElementById("g-files");
      if (selectedFileFilter && !activeFilesList.includes(selectedFileFilter)) {
        selectedFileFilter = null;
      }
      box.classList.toggle("hidden", activeFilesList.length === 0);
      box.innerHTML = activeFilesList.map((f) => {
        const base = splitFilePath(f).base || f;
        const activeCls = selectedFileFilter === f ? " active" : "";
        return '<button type="button" class="file-chip' + activeCls + '" data-file-filter="' + esc(f) + '" title="' + esc(f) + '">' +
          esc(base) + (selectedFileFilter === f ? ' ×' : '') +
        '</button>';
      }).join("");
    }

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
        parts.push(p.toolName, p.summary, p.command, p.filePath, p.diffSummary);
      } else if (ev.kind === "file_change") {
        parts.push(p.filePath, p.changeType, p.diffSummary, p.diffPatch);
      } else if (ev.kind === "subagent_summary") {
        parts.push(p.title, p.summary, p.status);
        if (Array.isArray(p.touchedFiles)) parts.push(p.touchedFiles.join(" "));
      }
      return parts.filter(Boolean).join(" ").toLowerCase().indexOf(qLower) !== -1;
    }

    function sanitizeEventForClientDisclosure(ev, level) {
      if (
        level === "activity_only" &&
        ev &&
        ev.kind === "subagent_summary" &&
        ev.payload &&
        ev.payload.transcript !== undefined
      ) {
        const nextPayload = Object.assign({}, ev.payload);
        delete nextPayload.transcript;
        return Object.assign({}, ev, { payload: nextPayload });
      }
      return ev;
    }

    function addEventDedup(ev) {
      if (!ev || !isEventAllowedByDisclosure(ev, disclosureLevel)) return false;
      const safeEv = sanitizeEventForClientDisclosure(ev, disclosureLevel);
      const seqKey = safeEv.seq != null ? "s:" + safeEv.seq : "i:" + safeEv.id;
      if (seenSeqs.has(seqKey)) return false;
      seenSeqs.add(seqKey);
      received.push(safeEv);
      received.sort((a, b) => (a.seq || 0) - (b.seq || 0));
      return true;
    }

    function pruneClientStateForDisclosure(level) {
      if (level === "chat_only") {
        activeFilesList = [];
        selectedFileFilter = null;
        renderActiveFilesChips();
      }
      const kept = [];
      seenSeqs.clear();
      for (let i = 0; i < received.length; i += 1) {
        const ev = received[i];
        if (!isEventAllowedByDisclosure(ev, level)) continue;
        const safeEv = sanitizeEventForClientDisclosure(ev, level);
        const seqKey = safeEv.seq != null ? "s:" + safeEv.seq : "i:" + safeEv.id;
        if (seenSeqs.has(seqKey)) continue;
        seenSeqs.add(seqKey);
        kept.push(safeEv);
      }
      received.length = 0;
      for (let i = 0; i < kept.length; i += 1) received.push(kept[i]);
      unreadCount = 0;
      updateJumpPill();
      syncViewTabs();
      renderFeed();
    }

    async function resyncAfterDisclosureChange(epoch) {
      const activeEpoch = typeof epoch === "number" ? epoch : ++syncEpoch;
      pruneClientStateForDisclosure(disclosureLevel);

      try {
        const statusRes = await fetch("/api/stream/status", {
          headers: { "Authorization": "Bearer " + guestToken },
        });
        if (activeEpoch !== syncEpoch) return;
        if (statusRes.ok) {
          const st = await statusRes.json();
          if (activeEpoch !== syncEpoch) return;
          applyStatusSnapshot(st);
        }

        // Reconcile the full retained authorized backlog via forward cursor pagination.
        let cursor = 0;
        const pageLimit = 500;
        for (let page = 0; page < 10; page += 1) {
          const eventsRes = await fetch(
            "/api/stream/events?afterSeq=" + encodeURIComponent(String(cursor)) + "&limit=" + pageLimit,
            { headers: { "Authorization": "Bearer " + guestToken } },
          );
          if (activeEpoch !== syncEpoch) return;
          if (!eventsRes.ok) break;
          const payload = await eventsRes.json();
          if (activeEpoch !== syncEpoch) return;
          const freshEvents = Array.isArray(payload.events) ? payload.events : [];
          for (let i = 0; i < freshEvents.length; i += 1) {
            addEventDedup(freshEvents[i]);
          }
          const nextCursor = typeof payload.nextCursor === "number" ? payload.nextCursor : cursor;
          if (freshEvents.length < pageLimit || nextCursor <= cursor) {
            break;
          }
          cursor = nextCursor;
        }
      } catch {}
      if (activeEpoch !== syncEpoch) return;
      pruneClientStateForDisclosure(disclosureLevel);
    }

    function applyStatusSnapshot(st) {
      if (!st) return;
      if (st.admissionMode) admissionMode = st.admissionMode;
      if (st.state) setHeaderState(st.state);
      if (typeof st.expiresAt === "number") {
        expiresAtMs = st.expiresAt;
      } else if (typeof st.remainingMs === "number") {
        expiresAtMs = Date.now() + st.remainingMs;
      }
      updateTtlDisplay();

      const pubKind = st.publisher && st.publisher.kind ? st.publisher.kind : "agent";
      const titlePart = st.title ? " · " + st.title : "";
      document.getElementById("g-session-eyebrow").textContent = pubKind + " · read-only" + titlePart;
      document.getElementById("g-goal").innerHTML = st.currentGoal ? hl(st.currentGoal) : "セッションを待機中...";

      applyAllowedViews(st.allowedGuestViews, st.disclosure && st.disclosure.level);
      activeFilesList =
        disclosureLevel === "chat_only"
          ? []
          : (Array.isArray(st.activeFiles) ? st.activeFiles : []);
      renderActiveFilesChips();
      updateAgentSheet();
    }

    async function refreshStatus() {
      const epoch = syncEpoch;
      try {
        const res = await fetch("/api/stream/status", {
          headers: { "Authorization": "Bearer " + guestToken },
        });
        if (epoch !== syncEpoch || !res.ok) return;
        const st = await res.json();
        if (epoch !== syncEpoch) return;
        applyStatusSnapshot(st);
      } catch {}
    }

    function renderFeed() {
      const box = document.getElementById("g-feed");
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
        if (!att || !att.url) return;
        const img = document.createElement("img");
        img.src = att.url + "?token=" + encodeURIComponent(guestToken || "");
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
      const res = await fetch("/api/knock", {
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
      const res = await fetch("/api/knock/" + encodeURIComponent(guestId) + "/status", {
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

    function enterLive() {
      document.getElementById("knock-view").classList.add("hidden");
      document.getElementById("live-view").classList.remove("hidden");
      document.getElementById("btn-copy-agent").classList.remove("hidden");
      document.getElementById("btn-open-agent").classList.remove("hidden");
      updateAgentSheet();
      refreshStatus();
      setInterval(updateTtlDisplay, 15000);

      const es = new EventSource("/api/stream/sse?token=" + encodeURIComponent(guestToken));
      setTimeout(() => { initialBacklogSettled = true; }, 800);

      es.addEventListener("disclosure", (msg) => {
        let data;
        try { data = JSON.parse(msg.data); } catch { return; }
        const epoch = ++syncEpoch;
        const prevLevel = lastDisclosureLevel;
        const hadBuffered = received.length > 0;
        applyAllowedViews(data.allowedGuestViews, data.level);
        lastDisclosureLevel = data.level;
        pruneClientStateForDisclosure(data.level);
        if ((prevLevel !== null && prevLevel !== data.level) || hadBuffered) {
          void resyncAfterDisclosureChange(epoch);
        }
      });

      es.addEventListener("stream_event", (msg) => {
        let ev;
        try { ev = JSON.parse(msg.data); } catch { return; }
        const wasNearBottom = isNearBottom();
        const added = addEventDedup(ev);
        if (!added) return;
        if (ev.kind === "goal_update" && ev.payload && ev.payload.goal) {
          document.getElementById("g-goal").innerHTML = hl(ev.payload.goal);
        }
        syncViewTabs();
        renderFeed();
        if (ev.kind === "goal_update" || ev.kind === "file_change" || ev.kind === "subagent_summary") {
          void refreshStatus();
        }
        if (eventMatchesView(ev, guestView) && initialBacklogSettled) {
          if (wasNearBottom) {
            scrollToLatest(true);
          } else {
            unreadCount += 1;
            updateJumpPill();
          }
        }
      });

      es.addEventListener("revoked", () => {
        setHeaderState("stopped");
        document.getElementById("g-wait").textContent = "切断されました";
        es.close();
      });

      es.addEventListener("closed", (msg) => {
        let reason = "";
        try { reason = JSON.parse(msg.data).reason || ""; } catch {}
        setHeaderState(reason.indexOf("expired") !== -1 ? "expired" : "stopped");
        document.getElementById("g-wait").textContent = "共有が終了しました";
        es.close();
      });
    }

    async function boot() {
      try {
        const res = await fetch("/api/info");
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
