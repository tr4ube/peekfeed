export interface LauncherPickerUiOptions {
  launcherToken: string;
  workspaceName: string;
  tunnelAvailable: boolean;
}

function esc(value: string): string {
  return String(value ?? "")
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;")
    .replaceAll("'", "&#39;");
}

function escapeAttr(value: string): string {
  return String(value ?? "")
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;")
    .replaceAll("'", "&#39;");
}

const PICKER_CSS = `
:root {
  color-scheme: dark;
  --bg: #0d0e11;
  --surface: #15171c;
  --surface-2: #1b1e26;
  --surface-3: #222631;
  --glass: rgba(13, 14, 17, 0.88);
  --line: rgba(255, 255, 255, 0.075);
  --line-strong: rgba(255, 255, 255, 0.14);
  --specular: inset 0 1px 0 rgba(255, 255, 255, 0.035);
  --text: #eceef2;
  --text-2: #8e95a5;
  --text-3: #5f6675;
  --live: #34d399;
  --live-bg: rgba(52, 211, 153, 0.1);
  --live-line: rgba(52, 211, 153, 0.28);
  --link: #7aa2f7;
  --link-bg: rgba(122, 162, 247, 0.12);
  --amber: #e5b567;
  --amber-bg: rgba(229, 181, 103, 0.1);
  --danger: #f87171;
  --danger-bg: rgba(248, 113, 113, 0.1);
  --danger-line: rgba(248, 113, 113, 0.26);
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
  font-size: 14px;
  line-height: 1.6;
  -webkit-font-smoothing: antialiased;
  text-rendering: optimizeLegibility;
}
.hidden { display: none !important; }
button:focus-visible,
a:focus-visible,
summary:focus-visible {
  outline: 2px solid var(--link);
  outline-offset: 2px;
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
}
.brand-row {
  display: flex;
  align-items: center;
  gap: 8px;
  min-width: 0;
  flex-wrap: wrap;
}
.brand {
  color: var(--text);
  font-size: 14px;
  font-weight: 600;
  letter-spacing: -0.02em;
}
.ws-pill {
  display: inline-flex;
  align-items: center;
  max-width: 240px;
  padding: 2px 9px;
  border-radius: 999px;
  border: 1px solid var(--line-strong);
  background: var(--surface-2);
  color: var(--text);
  font-family: var(--mono);
  font-size: 11px;
  white-space: nowrap;
  overflow: hidden;
  text-overflow: ellipsis;
}
.shield-badge {
  display: inline-flex;
  align-items: center;
  gap: 5px;
  padding: 2px 8px;
  border-radius: 6px;
  border: 1px solid var(--line);
  background: var(--surface);
  color: var(--text-2);
  font-size: 11px;
  font-weight: 500;
  white-space: nowrap;
}
.btn-refresh {
  display: inline-flex;
  align-items: center;
  gap: 5px;
  padding: 5px 11px;
  border-radius: 8px;
  border: 1px solid var(--line);
  background: var(--surface);
  color: var(--text-2);
  font-family: var(--font);
  font-size: 12px;
  font-weight: 500;
  cursor: pointer;
  transition: background 0.14s ease, border-color 0.14s ease, color 0.14s ease;
}
.btn-refresh:hover:not(:disabled) {
  background: var(--surface-2);
  border-color: var(--line-strong);
  color: var(--text);
}
.btn-refresh:disabled {
  opacity: 0.45;
  cursor: not-allowed;
}

.col {
  max-width: 780px;
  margin: 0 auto;
  padding: 22px 20px 72px;
  display: flex;
  flex-direction: column;
  gap: 18px;
}

.status-banner {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 10px;
  padding: 10px 14px;
  border-radius: 10px;
  border: 1px solid var(--danger-line);
  background: var(--danger-bg);
  color: #fecaca;
  font-size: 12.5px;
}
.status-banner.info {
  border-color: rgba(122, 162, 247, 0.28);
  background: var(--link-bg);
  color: #dbeafe;
}
.banner-dismiss {
  border: 0;
  background: transparent;
  color: inherit;
  font-size: 15px;
  line-height: 1;
  cursor: pointer;
  padding: 2px 6px;
  opacity: 0.75;
}
.banner-dismiss:hover { opacity: 1; }

.active-card {
  border-radius: 12px;
  border: 1px solid var(--live-line);
  background: linear-gradient(180deg, rgba(52, 211, 153, 0.06) 0%, var(--surface) 44%);
  box-shadow: var(--specular), 0 12px 32px rgba(0, 0, 0, 0.36);
  padding: 16px 18px;
  display: flex;
  flex-direction: column;
  gap: 12px;
}
.active-head {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 10px;
  flex-wrap: wrap;
}
.active-title-group {
  display: flex;
  align-items: center;
  gap: 8px;
  min-width: 0;
  flex: 1 1 auto;
  flex-wrap: wrap;
}
.status-pill {
  display: inline-flex;
  align-items: center;
  gap: 6px;
  padding: 2px 8px 2px 7px;
  border-radius: 999px;
  font-family: var(--mono);
  font-size: 10px;
  font-weight: 600;
  letter-spacing: 0.05em;
  border: 1px solid var(--live-line);
  background: var(--live-bg);
  color: var(--live);
  flex-shrink: 0;
}
.dot {
  width: 6px;
  height: 6px;
  border-radius: 50%;
  flex-shrink: 0;
  background: var(--live);
  box-shadow: 0 0 8px rgba(52, 211, 153, 0.65);
}
.dot.pulse {
  animation: pulse-dot 2.2s ease-in-out infinite;
}
@keyframes pulse-dot {
  0%, 100% { opacity: 1; transform: scale(1); }
  50% { opacity: 0.45; transform: scale(0.84); }
}
.active-title {
  margin: 0;
  font-size: 15px;
  font-weight: 600;
  letter-spacing: -0.015em;
  color: var(--text);
  word-break: break-word;
}
.active-remaining {
  font-family: var(--mono);
  font-size: 11px;
  color: var(--text-2);
  padding: 2px 8px;
  border-radius: 999px;
  border: 1px solid var(--line);
  background: var(--surface-2);
  white-space: nowrap;
}
.active-url-row {
  display: flex;
  align-items: center;
  gap: 8px;
  flex-wrap: wrap;
}
.url-pill {
  display: inline-flex;
  align-items: center;
  max-width: 100%;
  padding: 5px 10px;
  border-radius: 8px;
  border: 1px solid var(--line);
  background: var(--bg);
  color: var(--text);
  font-family: var(--mono);
  font-size: 12px;
  word-break: break-all;
}
.active-meta-row {
  display: flex;
  align-items: center;
  gap: 6px;
  flex-wrap: wrap;
}
.meta-chip {
  display: inline-flex;
  align-items: center;
  padding: 2px 7px;
  border-radius: 6px;
  border: 1px solid var(--line);
  background: var(--surface-2);
  color: var(--text-2);
  font-family: var(--mono);
  font-size: 10.5px;
  white-space: nowrap;
}
.meta-chip.emerald {
  border-color: var(--live-line);
  background: var(--live-bg);
  color: var(--live);
}
.meta-chip.amber {
  border-color: rgba(229, 181, 103, 0.28);
  background: var(--amber-bg);
  color: var(--amber);
}
.active-ingest-note {
  padding: 7px 10px;
  border-radius: 8px;
  border: 1px solid var(--line);
  background: var(--bg);
  color: var(--text-2);
  font-family: var(--mono);
  font-size: 11px;
  word-break: break-all;
}
.active-actions {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
  flex-wrap: wrap;
  padding-top: 2px;
}
.active-actions-left {
  display: flex;
  align-items: center;
  gap: 7px;
  flex-wrap: wrap;
}
.btn-primary {
  display: inline-flex;
  align-items: center;
  justify-content: center;
  gap: 6px;
  padding: 7px 14px;
  border-radius: 8px;
  border: 1px solid var(--live-line);
  background: var(--live);
  color: #062118;
  font-family: var(--font);
  font-size: 12.5px;
  font-weight: 600;
  cursor: pointer;
  transition: filter 0.14s ease, opacity 0.14s ease;
  white-space: nowrap;
}
.btn-primary:hover:not(:disabled) { filter: brightness(1.07); }
.btn-primary:disabled {
  opacity: 0.45;
  cursor: not-allowed;
}
.btn-secondary {
  display: inline-flex;
  align-items: center;
  justify-content: center;
  gap: 5px;
  padding: 6px 11px;
  border-radius: 8px;
  border: 1px solid var(--line-strong);
  background: var(--surface-2);
  color: var(--text);
  font-family: var(--font);
  font-size: 12px;
  font-weight: 500;
  text-decoration: none;
  cursor: pointer;
  transition: background 0.14s ease, border-color 0.14s ease;
  white-space: nowrap;
}
.btn-secondary:hover:not(:disabled) {
  background: var(--surface-3);
  border-color: rgba(255, 255, 255, 0.22);
}
.btn-secondary:disabled {
  opacity: 0.45;
  cursor: not-allowed;
}
.btn-danger {
  display: inline-flex;
  align-items: center;
  justify-content: center;
  gap: 5px;
  padding: 6px 11px;
  border-radius: 8px;
  border: 1px solid var(--danger-line);
  background: var(--danger-bg);
  color: var(--danger);
  font-family: var(--font);
  font-size: 12px;
  font-weight: 500;
  cursor: pointer;
  transition: background 0.14s ease, border-color 0.14s ease;
  white-space: nowrap;
}
.btn-danger:hover:not(:disabled) {
  background: rgba(248, 113, 113, 0.18);
  border-color: rgba(248, 113, 113, 0.42);
}
.btn-danger:disabled {
  opacity: 0.45;
  cursor: not-allowed;
}

.options-card {
  border-radius: 12px;
  border: 1px solid var(--line);
  background: var(--surface);
  box-shadow: var(--specular);
  padding: 12px 14px;
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 10px 16px;
}
.opt-group {
  display: inline-flex;
  align-items: center;
  gap: 7px;
  flex-wrap: wrap;
}
.opt-label {
  font-size: 11px;
  font-weight: 500;
  color: var(--text-3);
  white-space: nowrap;
}
.seg {
  display: inline-flex;
  align-items: center;
  padding: 2px;
  border-radius: 999px;
  border: 1px solid var(--line);
  background: var(--bg);
  gap: 2px;
}
.seg-btn {
  border: 0;
  background: transparent;
  color: var(--text-2);
  font-family: var(--font);
  font-size: 11.5px;
  font-weight: 500;
  padding: 4px 10px;
  border-radius: 999px;
  cursor: pointer;
  transition: background 0.14s ease, color 0.14s ease;
  white-space: nowrap;
}
.seg-btn:hover:not(:disabled):not(.active) {
  color: var(--text);
  background: rgba(255, 255, 255, 0.04);
}
.seg-btn.active {
  background: var(--surface-2);
  color: var(--text);
  box-shadow: inset 0 0 0 1px var(--line-strong);
}
.seg-btn.active.live-accent {
  background: var(--live-bg);
  color: var(--live);
  box-shadow: inset 0 0 0 1px var(--live-line);
}
.seg-btn:disabled {
  opacity: 0.38;
  cursor: not-allowed;
}

.section {
  display: flex;
  flex-direction: column;
  gap: 10px;
}
.section-head {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
}
.section-title {
  margin: 0;
  font-size: 12.5px;
  font-weight: 600;
  letter-spacing: -0.01em;
  color: var(--text-2);
  display: inline-flex;
  align-items: center;
  gap: 7px;
}
.count-pill {
  display: inline-flex;
  align-items: center;
  justify-content: center;
  min-width: 20px;
  height: 18px;
  padding: 0 6px;
  border-radius: 999px;
  background: var(--surface-2);
  border: 1px solid var(--line);
  font-family: var(--mono);
  font-size: 10.5px;
  color: var(--text-2);
}

.session-list {
  display: flex;
  flex-direction: column;
  gap: 8px;
}
.session-row {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 12px;
  padding: 12px 14px;
  border-radius: 10px;
  border: 1px solid var(--line);
  background: var(--surface);
  box-shadow: var(--specular);
  transition: border-color 0.14s ease, background 0.14s ease;
}
.session-row:hover {
  border-color: var(--line-strong);
  background: #171a20;
}
.session-main {
  min-width: 0;
  flex: 1 1 auto;
  display: flex;
  flex-direction: column;
  gap: 5px;
}
.session-top {
  display: flex;
  align-items: center;
  gap: 8px;
  min-width: 0;
  flex-wrap: wrap;
}
.agent-badge {
  display: inline-flex;
  align-items: center;
  padding: 1px 7px;
  border-radius: 6px;
  font-family: var(--mono);
  font-size: 10.5px;
  font-weight: 500;
  border: 1px solid var(--line-strong);
  background: var(--surface-2);
  color: var(--text-2);
  flex-shrink: 0;
}
.agent-badge.claude {
  border-color: rgba(229, 181, 103, 0.28);
  background: var(--amber-bg);
  color: var(--amber);
}
.agent-badge.codex {
  border-color: rgba(122, 162, 247, 0.28);
  background: var(--link-bg);
  color: #a9c4fb;
}
.agent-badge.workspace {
  border-color: var(--live-line);
  background: var(--live-bg);
  color: var(--live);
}
.agent-badge.generic {
  border-color: var(--line-strong);
  background: var(--surface-2);
  color: var(--text-2);
}
.session-title {
  font-size: 13.5px;
  font-weight: 500;
  color: var(--text);
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
  max-width: 100%;
}
.session-sub {
  display: flex;
  align-items: center;
  gap: 8px;
  flex-wrap: wrap;
  font-size: 11.5px;
  color: var(--text-3);
}
.branch-chip {
  display: inline-flex;
  align-items: center;
  padding: 1px 7px;
  border-radius: 6px;
  border: 1px solid var(--line);
  background: var(--bg);
  color: var(--text-2);
  font-family: var(--mono);
  font-size: 10.5px;
  max-width: 220px;
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
}
.btn-start {
  display: inline-flex;
  align-items: center;
  justify-content: center;
  padding: 6px 13px;
  border-radius: 8px;
  border: 1px solid var(--line-strong);
  background: var(--surface-2);
  color: var(--text);
  font-family: var(--font);
  font-size: 12px;
  font-weight: 600;
  cursor: pointer;
  flex-shrink: 0;
  transition: background 0.14s ease, border-color 0.14s ease, color 0.14s ease;
  white-space: nowrap;
}
.btn-start:hover:not(:disabled) {
  background: var(--live-bg);
  border-color: var(--live-line);
  color: var(--live);
}
.btn-start:disabled {
  opacity: 0.45;
  cursor: not-allowed;
}

.empty-card {
  padding: 20px 18px;
  border-radius: 10px;
  border: 1px dashed var(--line-strong);
  background: var(--surface);
  color: var(--text-2);
  font-size: 13px;
  display: flex;
  flex-direction: column;
  gap: 4px;
}
.empty-title {
  color: var(--text);
  font-weight: 500;
  font-size: 13.5px;
}
.empty-desc {
  color: var(--text-2);
  font-size: 12.5px;
}

.other-details {
  border-radius: 10px;
  border: 1px solid var(--line);
  background: rgba(21, 23, 28, 0.55);
  overflow: hidden;
}
.other-summary {
  list-style: none;
  cursor: pointer;
  padding: 10px 14px;
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
  font-size: 12px;
  font-weight: 500;
  color: var(--text-2);
  user-select: none;
}
.other-summary::-webkit-details-marker { display: none; }
.other-summary:hover { color: var(--text); }
.other-summary-left {
  display: inline-flex;
  align-items: center;
  gap: 8px;
}
.other-chevron {
  display: inline-block;
  font-size: 11px;
  color: var(--text-3);
  transition: transform 0.16s ease;
}
.other-details[open] .other-chevron {
  transform: rotate(90deg);
}
.other-body {
  padding: 0 12px 12px;
  display: flex;
  flex-direction: column;
  gap: 8px;
}
.other-warn {
  font-size: 11.5px;
  color: var(--text-3);
  padding: 2px 2px 4px;
}

.quick-grid {
  display: grid;
  grid-template-columns: repeat(2, minmax(0, 1fr));
  gap: 10px;
}
.quick-card {
  border-radius: 11px;
  border: 1px solid var(--line);
  background: var(--surface);
  box-shadow: var(--specular);
  padding: 14px 16px;
  display: flex;
  flex-direction: column;
  justify-content: space-between;
  gap: 12px;
  transition: border-color 0.14s ease;
}
.quick-card:hover { border-color: var(--line-strong); }
.quick-card.primary {
  grid-column: 1 / -1;
  border-color: var(--live-line);
  background: linear-gradient(180deg, rgba(52, 211, 153, 0.06) 0%, var(--surface) 58%);
}
.quick-card.primary:hover {
  border-color: rgba(52, 211, 153, 0.44);
}
.quick-badge {
  display: inline-flex;
  align-items: center;
  gap: 6px;
  align-self: flex-start;
  padding: 2px 8px 2px 7px;
  border-radius: 999px;
  border: 1px solid var(--live-line);
  background: var(--live-bg);
  color: var(--live);
  font-family: var(--mono);
  font-size: 10px;
  font-weight: 600;
  letter-spacing: 0.05em;
  text-transform: uppercase;
  margin-bottom: 2px;
}
.quick-head {
  display: flex;
  flex-direction: column;
  gap: 4px;
}
.quick-kicker {
  font-family: var(--mono);
  font-size: 10px;
  letter-spacing: 0.04em;
  color: var(--text-3);
  text-transform: uppercase;
}
.quick-title {
  margin: 0;
  font-size: 14px;
  font-weight: 600;
  color: var(--text);
}
.quick-desc {
  margin: 0;
  font-size: 12px;
  color: var(--text-2);
  line-height: 1.55;
}
.quick-desc code {
  font-family: var(--mono);
  font-size: 11px;
  padding: 1px 5px;
  border-radius: 5px;
  border: 1px solid var(--line);
  background: var(--bg);
  color: var(--text);
}
.other-hint {
  font-size: 11px;
  color: var(--text-3);
}
.quick-foot {
  display: flex;
  align-items: center;
  justify-content: flex-end;
}

@media (max-width: 640px) {
  .topbar-in { padding: 7px 14px; }
  .col { padding: 16px 14px 56px; }
  .quick-grid { grid-template-columns: 1fr; }
  .session-row { flex-direction: column; align-items: stretch; }
  .btn-start { width: 100%; }
  .shield-badge { display: none; }
}
`;

const PICKER_SCRIPT = `
    const launcherToken = document.body.dataset.launcherToken || "";
    const tunnelAvailable = document.body.dataset.tunnelAvailable === "true";

    const selectedOptions = {
      online: tunnelAvailable,
      level: "activity_plus_chat",
      admissionMode: "auto",
      ttl: "4h",
      shareAll: false,
    };

    let currentSessions = [];
    let activeShare = null;
    let isBusy = false;
    let busyActionLabel = "";
    let busyTargetKey = "";
    let sessionsLoaded = false;
    let copyDiscordTimer = null;
    let copyUrlTimer = null;

    function esc(s) {
      return String(s ?? "")
        .replaceAll("&", "&amp;")
        .replaceAll("<", "&lt;")
        .replaceAll(">", "&gt;")
        .replaceAll('"', "&quot;")
        .replaceAll("'", "&#39;");
    }

    function escapeAttr(s) {
      return String(s ?? "")
        .replaceAll("&", "&amp;")
        .replaceAll("<", "&lt;")
        .replaceAll(">", "&gt;")
        .replaceAll('"', "&quot;")
        .replaceAll("'", "&#39;");
    }

    function isSafeHttpUrl(raw) {
      if (typeof raw !== "string") return false;
      const trimmed = raw.trim();
      if (!trimmed) return false;
      try {
        const parsed = new URL(trimmed);
        return parsed.protocol === "http:" || parsed.protocol === "https:";
      } catch {
        return false;
      }
    }

    async function copyTextStrict(text) {
      if (!text || !navigator.clipboard || typeof navigator.clipboard.writeText !== "function") {
        return false;
      }
      try {
        await navigator.clipboard.writeText(text);
        return true;
      } catch {
        return false;
      }
    }

    function authHeaders(withJson) {
      const h = { "Authorization": "Bearer " + launcherToken };
      if (withJson) h["Content-Type"] = "application/json";
      return h;
    }

    function formatAgentLabel(agent) {
      if (agent === "workspace") return "Workspace Live";
      if (agent === "antigravity") return "Antigravity";
      if (agent === "claude") return "Claude Code";
      if (agent === "codex") return "Codex CLI";
      if (agent === "t3") return "T3 Code";
      if (agent === "demo") return "Demo";
      return "JSONL";
    }

    function formatAgentClass(agent) {
      if (agent === "workspace") return "workspace";
      if (agent === "antigravity") return "t3";
      if (agent === "claude") return "claude";
      if (agent === "codex") return "codex";
      return "generic";
    }

    function formatLevelLabel(level) {
      if (level === "chat_only") return "会話のみ";
      if (level === "activity_only") return "ログのみ";
      return "すべて";
    }

    function formatAdmissionLabel(mode) {
      return mode === "manual" ? "手動ノック" : "自動承認";
    }

    function formatRelativeTime(updatedAt) {
      const ts = typeof updatedAt === "number" ? updatedAt : Date.parse(String(updatedAt || ""));
      if (!Number.isFinite(ts) || ts <= 0) return "";
      const diff = Math.max(0, Date.now() - ts);
      if (diff < 60000) return "たった今";
      if (diff < 3600000) return Math.floor(diff / 60000) + "分前";
      if (diff < 86400000) return Math.floor(diff / 3600000) + "時間前";
      return Math.floor(diff / 86400000) + "日前";
    }

    function formatRemainingTime(expiresAt) {
      if (expiresAt == null) return "";
      const expMs = typeof expiresAt === "number" ? expiresAt : Date.parse(String(expiresAt));
      if (!Number.isFinite(expMs)) return "";
      const rem = expMs - Date.now();
      if (rem <= 0) return "期限終了";
      if (rem < 60000) return "残り " + Math.ceil(rem / 1000) + "秒";
      const totalMin = Math.ceil(rem / 60000);
      if (totalMin < 60) return "残り " + totalMin + "分";
      const h = Math.floor(totalMin / 60);
      const m = totalMin % 60;
      return m ? "残り " + h + "時間 " + m + "分" : "残り " + h + "時間";
    }

    function showBanner(message, kind) {
      const el = document.getElementById("status-banner");
      const textEl = document.getElementById("status-banner-text");
      if (!el || !textEl) return;
      if (!message) {
        el.classList.add("hidden");
        textEl.textContent = "";
        return;
      }
      textEl.textContent = String(message);
      el.classList.toggle("info", kind === "info");
      el.classList.remove("hidden");
    }

    function setLinkSafe(el, rawUrl) {
      if (!el) return;
      if (isSafeHttpUrl(rawUrl)) {
        el.href = rawUrl.trim();
        el.classList.remove("hidden");
        el.removeAttribute("aria-disabled");
      } else {
        el.removeAttribute("href");
        el.classList.add("hidden");
        el.setAttribute("aria-disabled", "true");
      }
    }

    function syncOptionButtons() {
      document.querySelectorAll("[data-online]").forEach((btn) => {
        const val = btn.getAttribute("data-online") === "true";
        const active = selectedOptions.online === val;
        btn.classList.toggle("active", active);
        btn.classList.toggle("live-accent", active && val);
        btn.setAttribute("aria-pressed", active ? "true" : "false");
        btn.disabled = isBusy || (val && !tunnelAvailable);
      });
      document.querySelectorAll("[data-level]").forEach((btn) => {
        const active = btn.getAttribute("data-level") === selectedOptions.level;
        btn.classList.toggle("active", active);
        btn.setAttribute("aria-pressed", active ? "true" : "false");
        btn.disabled = isBusy;
      });
      document.querySelectorAll("[data-admission]").forEach((btn) => {
        const active = btn.getAttribute("data-admission") === selectedOptions.admissionMode;
        btn.classList.toggle("active", active);
        btn.setAttribute("aria-pressed", active ? "true" : "false");
        btn.disabled = isBusy;
      });
      document.querySelectorAll("[data-ttl]").forEach((btn) => {
        const active = btn.getAttribute("data-ttl") === selectedOptions.ttl;
        btn.classList.toggle("active", active);
        btn.setAttribute("aria-pressed", active ? "true" : "false");
        btn.disabled = isBusy;
      });
      document.querySelectorAll("[data-share-all]").forEach((btn) => {
        const val = btn.getAttribute("data-share-all") === "true";
        const active = selectedOptions.shareAll === val;
        btn.classList.toggle("active", active);
        btn.setAttribute("aria-pressed", active ? "true" : "false");
        btn.disabled = isBusy;
      });
    }

    function syncBusyControls() {
      syncOptionButtons();
      const refreshBtn = document.getElementById("btn-refresh");
      if (refreshBtn) refreshBtn.disabled = isBusy;

      document.querySelectorAll("[data-start-session]").forEach((btn) => {
        btn.disabled = isBusy;
        const sid = btn.getAttribute("data-start-session") || "";
        if (isBusy && busyTargetKey === "session:" + sid) {
          btn.textContent = busyActionLabel || "起動中...";
        } else {
          btn.textContent = "共有を開始";
        }
      });

      document.querySelectorAll("[data-start-mode]").forEach((btn) => {
        btn.disabled = isBusy;
        const mode = btn.getAttribute("data-start-mode") || "";
        if (isBusy && busyTargetKey === "mode:" + mode) {
          btn.textContent = busyActionLabel || "起動中...";
        } else if (mode === "workspace_live") {
          btn.textContent = "ワークスペース共有を開始";
        } else if (mode === "t3_ingest") {
          btn.textContent = "ライブ受信を開始";
        } else if (mode === "demo") {
          btn.textContent = "デモを起動";
        }
      });

      const stopBtn = document.getElementById("btn-stop-share");
      if (stopBtn) {
        stopBtn.disabled = isBusy;
        stopBtn.textContent = isBusy && busyTargetKey === "stop" ? (busyActionLabel || "停止中...") : "共有を停止";
      }

      const copyDiscordBtn = document.getElementById("btn-copy-discord");
      if (copyDiscordBtn) copyDiscordBtn.disabled = isBusy || !activeShare;
      const copyUrlBtn = document.getElementById("btn-copy-url");
      if (copyUrlBtn) copyUrlBtn.disabled = isBusy || !activeShare;
    }

    function setBusy(nextBusy, label, targetKey) {
      isBusy = Boolean(nextBusy);
      busyActionLabel = isBusy ? String(label || "処理中...") : "";
      busyTargetKey = isBusy ? String(targetKey || "") : "";
      syncBusyControls();
    }

    function renderActiveShare() {
      const card = document.getElementById("active-share-card");
      if (!card) return;
      if (!activeShare) {
        card.classList.add("hidden");
        syncBusyControls();
        return;
      }

      card.classList.remove("hidden");
      const titleEl = document.getElementById("active-title");
      const agentEl = document.getElementById("active-agent");
      const remEl = document.getElementById("active-remaining");
      const urlEl = document.getElementById("active-share-url");
      const transportEl = document.getElementById("active-transport");
      const freshnessEl = document.getElementById("active-freshness");
      const levelEl = document.getElementById("active-level");
      const admissionEl = document.getElementById("active-admission");
      const ingestEl = document.getElementById("active-ingest-note");
      const hostLink = document.getElementById("link-host-ui");
      const guestLink = document.getElementById("link-guest-ui");

      if (titleEl) titleEl.textContent = activeShare.title || "ライブ共有中";
      if (agentEl) {
        agentEl.textContent = formatAgentLabel(activeShare.agent);
        agentEl.className = "agent-badge " + formatAgentClass(activeShare.agent);
      }
      if (remEl) {
        const rem = formatRemainingTime(activeShare.expiresAt);
        remEl.textContent = rem || "有効";
        remEl.classList.toggle("hidden", !rem);
      }
      if (urlEl) {
        urlEl.textContent = activeShare.shareUrl || activeShare.localUrl || "";
      }
      if (transportEl) {
        transportEl.textContent = activeShare.tunnelActive ? "🌐 オンライン" : "ローカル";
        transportEl.className = activeShare.tunnelActive ? "meta-chip emerald" : "meta-chip";
      }
      if (freshnessEl) {
        const f = activeShare.freshness && typeof activeShare.freshness === "object" ? activeShare.freshness : null;
        const fLabel = f && typeof f.label === "string" ? f.label.trim() : "";
        if (fLabel) {
          const fMode = typeof f.mode === "string" ? f.mode : "";
          const isLive = fMode === "transcript_live" || fMode === "workspace_live" || fMode === "hybrid_live";
          const isAmber = fMode === "snapshot_push" || fMode === "demo";
          freshnessEl.textContent = fLabel;
          freshnessEl.className = isLive ? "meta-chip emerald" : isAmber ? "meta-chip amber" : "meta-chip";
          const syncAgo =
            (fMode === "workspace_live" || fMode === "snapshot_push") &&
            typeof f.lastChatSyncAt === "number" &&
            Number.isFinite(f.lastChatSyncAt) &&
            f.lastChatSyncAt > 0
              ? formatRelativeTime(f.lastChatSyncAt)
              : "";
          freshnessEl.title = syncAgo ? fLabel + " · 最終チャット同期: " + syncAgo : fLabel;
        } else {
          freshnessEl.textContent = "";
          freshnessEl.title = "";
          freshnessEl.className = "meta-chip hidden";
        }
      }
      if (levelEl) levelEl.textContent = "上限: " + formatLevelLabel(activeShare.disclosureLevel);
      if (admissionEl) admissionEl.textContent = formatAdmissionLabel(activeShare.admissionMode);

      if (ingestEl) {
        const ingestEndpoint = activeShare.t3IngestUrl || activeShare.ingestUrl || "";
        if (ingestEndpoint) {
          let cliHint = "";
          if (activeShare.agent === "workspace") {
            cliHint = ' · CLI: bun run src/cli.ts note "..."';
          } else if (activeShare.agent === "t3" && activeShare.hostMetaPath) {
            cliHint = " · CLI: bun run src/cli.ts ingest t3";
          }
          ingestEl.textContent = "Push 受信口: " + ingestEndpoint + cliHint;
          ingestEl.classList.remove("hidden");
        } else {
          ingestEl.textContent = "";
          ingestEl.classList.add("hidden");
        }
      }

      setLinkSafe(hostLink, activeShare.hostUiUrl);
      setLinkSafe(guestLink, activeShare.shareUrl || activeShare.localUrl);
      syncBusyControls();
    }

    function renderSessionRow(session, showWorkspaceHint) {
      const idAttr = escapeAttr(session.id || "");
      const agentLabel = esc(formatAgentLabel(session.agent));
      const agentCls = escapeAttr(formatAgentClass(session.agent));
      const titleText = esc(session.title || "(無題のセッション)");
      const relTime = esc(formatRelativeTime(session.updatedAt));
      const branchHtml = session.branch
        ? '<span class="branch-chip" title="' + escapeAttr(session.branch) + '">' + esc(session.branch) + '</span>'
        : "";
      const wsHtml = showWorkspaceHint && session.workspaceHint
        ? '<span class="branch-chip" title="' + escapeAttr(session.workspaceHint) + '">' + esc(session.workspaceHint) + '</span>'
        : "";
      const timeHtml = relTime ? '<span>' + relTime + '</span>' : "";
      const btnText = isBusy && busyTargetKey === "session:" + String(session.id || "")
        ? esc(busyActionLabel || "起動中...")
        : "共有を開始";
      const disabledAttr = isBusy ? " disabled" : "";

      return (
        '<div class="session-row">' +
          '<div class="session-main">' +
            '<div class="session-top">' +
              '<span class="agent-badge ' + agentCls + '">' + agentLabel + '</span>' +
              '<span class="session-title" title="' + escapeAttr(session.title || "") + '">' + titleText + '</span>' +
            '</div>' +
            '<div class="session-sub">' + wsHtml + branchHtml + timeHtml + '</div>' +
          '</div>' +
          '<button type="button" class="btn-start" data-start-session="' + idAttr + '"' + disabledAttr + '>' + btnText + '</button>' +
        '</div>'
      );
    }

    function renderSessions() {
      const primaryList = document.getElementById("primary-sessions-list");
      const primaryCount = document.getElementById("primary-sessions-count");
      const otherDetails = document.getElementById("other-sessions-details");
      const otherCount = document.getElementById("other-sessions-count");
      const otherList = document.getElementById("other-sessions-list");
      if (!primaryList || !primaryCount || !otherDetails || !otherCount || !otherList) return;

      const matched = [];
      const others = [];
      for (let i = 0; i < currentSessions.length; i += 1) {
        const s = currentSessions[i];
        if (!s || typeof s.id !== "string") continue;
        if (s.matchesWorkspace) matched.push(s);
        else others.push(s);
      }

      primaryCount.textContent = String(matched.length);
      if (!sessionsLoaded) {
        primaryList.innerHTML =
          '<div class="empty-card">' +
            '<div class="empty-title">セッションを探しています...</div>' +
            '<div class="empty-desc">このプロジェクトで動いている Claude Code / Codex CLI セッションを確認しています。</div>' +
          '</div>';
      } else if (matched.length === 0) {
        primaryList.innerHTML =
          '<div class="empty-card">' +
            '<div class="empty-title">このプロジェクトの実行中セッションは見つかりませんでした</div>' +
            '<div class="empty-desc">Claude Code や Codex CLI を起動してから「↻ 更新」を押すか、下のクイックスタートから T3 ライブ受信・安全デモをすぐ試せます。</div>' +
          '</div>';
      } else {
        primaryList.innerHTML = matched.map((s) => renderSessionRow(s, false)).join("");
      }

      otherCount.textContent = String(others.length);
      if (others.length === 0) {
        otherDetails.classList.add("hidden");
        otherList.innerHTML = "";
      } else {
        otherDetails.classList.remove("hidden");
        otherList.innerHTML = others.map((s) => renderSessionRow(s, true)).join("");
      }

      syncBusyControls();
    }

    async function fetchActiveShare() {
      try {
        const res = await fetch("/api/launcher/active", {
          headers: authHeaders(false),
        });
        if (!res.ok) return false;
        const data = await res.json();
        activeShare = data && data.active && data.share ? data.share : null;
        renderActiveShare();
        return true;
      } catch {
        return false;
      }
    }

    async function fetchSessions() {
      try {
        const res = await fetch("/api/launcher/sessions", {
          headers: authHeaders(false),
        });
        if (!res.ok) {
          showBanner("セッション一覧の取得に失敗しました (" + res.status + ")", "error");
          return false;
        }
        const data = await res.json();
        currentSessions = Array.isArray(data && data.sessions) ? data.sessions : [];
        sessionsLoaded = true;
        renderSessions();
        return true;
      } catch {
        showBanner("ローカルサーバーに接続できませんでした", "error");
        return false;
      }
    }

    async function refreshAll() {
      await Promise.all([fetchActiveShare(), fetchSessions()]);
    }

    async function startShare(target, targetKey) {
      if (isBusy) return;
      showBanner("");
      const willUseTunnel = Boolean(selectedOptions.online && tunnelAvailable);
      setBusy(true, willUseTunnel ? "トンネル接続中..." : "起動中...", targetKey);
      try {
        const res = await fetch("/api/launcher/start", {
          method: "POST",
          headers: authHeaders(true),
          body: JSON.stringify({
            target,
            online: willUseTunnel,
            level: selectedOptions.level,
            admissionMode: selectedOptions.admissionMode,
            ttl: selectedOptions.ttl,
            shareAll: Boolean(selectedOptions.shareAll),
          }),
        });
        let data = null;
        try { data = await res.json(); } catch {}
        const startedShare = data && data.share ? data.share : (data && data.shareUrl ? data : null);
        if (!res.ok || !startedShare) {
          const msg = (data && data.error) ? data.error : ("共有の開始に失敗しました (" + res.status + ")");
          showBanner(msg, "error");
          return;
        }
        activeShare = startedShare;
        renderActiveShare();
        window.scrollTo({ top: 0, behavior: "smooth" });
      } catch {
        showBanner("共有の開始中に通信エラーが発生しました", "error");
      } finally {
        setBusy(false, "", "");
      }
    }

    async function stopShare() {
      if (isBusy) return;
      showBanner("");
      setBusy(true, "停止中...", "stop");
      try {
        const res = await fetch("/api/launcher/stop", {
          method: "POST",
          headers: authHeaders(true),
          body: JSON.stringify({}),
        });
        if (!res.ok) {
          showBanner("共有の停止に失敗しました (" + res.status + ")", "error");
          return;
        }
        activeShare = null;
        renderActiveShare();
      } catch {
        showBanner("共有の停止中に通信エラーが発生しました", "error");
      } finally {
        setBusy(false, "", "");
      }
    }

    document.getElementById("btn-refresh").addEventListener("click", () => {
      if (isBusy) return;
      showBanner("");
      void refreshAll();
    });

    document.getElementById("btn-dismiss-banner").addEventListener("click", () => {
      showBanner("");
    });

    document.getElementById("btn-stop-share").addEventListener("click", () => {
      void stopShare();
    });

    document.getElementById("btn-copy-discord").addEventListener("click", async (e) => {
      if (isBusy) return;
      const btn = e.currentTarget || e.target;
      if (copyDiscordTimer !== null) clearTimeout(copyDiscordTimer);
      const freshOk = await fetchActiveShare();
      const text = freshOk && activeShare ? activeShare.discordShareText : "";
      if (!text) {
        btn.textContent = "取得失敗";
        showBanner("共有テキストを取得できませんでした。共有状態を確認してください。", "error");
        copyDiscordTimer = setTimeout(() => { btn.textContent = "Discord用コピー"; copyDiscordTimer = null; }, 1600);
        return;
      }
      const copied = await copyTextStrict(text);
      if (copied) {
        btn.textContent = "コピー済み ✓";
      } else {
        btn.textContent = "コピー失敗";
        showBanner("クリップボードへのコピーに失敗しました。ブラウザの権限をご確認ください。", "error");
      }
      copyDiscordTimer = setTimeout(() => { btn.textContent = "Discord用コピー"; copyDiscordTimer = null; }, 1600);
    });

    document.getElementById("btn-copy-url").addEventListener("click", async (e) => {
      if (isBusy) return;
      const btn = e.currentTarget || e.target;
      if (copyUrlTimer !== null) clearTimeout(copyUrlTimer);
      const freshOk = await fetchActiveShare();
      const url = freshOk && activeShare ? (activeShare.shareUrl || activeShare.localUrl || "") : "";
      if (!url) {
        btn.textContent = "取得失敗";
        copyUrlTimer = setTimeout(() => { btn.textContent = "URLコピー"; copyUrlTimer = null; }, 1600);
        return;
      }
      const copied = await copyTextStrict(url);
      if (copied) {
        btn.textContent = "コピー済み ✓";
      } else {
        btn.textContent = "コピー失敗";
        showBanner("URLのコピーに失敗しました。ブラウザの権限をご確認ください。", "error");
      }
      copyUrlTimer = setTimeout(() => { btn.textContent = "URLコピー"; copyUrlTimer = null; }, 1600);
    });

    document.addEventListener("click", (e) => {
      const target = e.target && e.target.closest ? e.target : null;
      if (!target) return;

      const onlineBtn = target.closest("[data-online]");
      if (onlineBtn && !onlineBtn.disabled) {
        const nextOnline = onlineBtn.getAttribute("data-online") === "true";
        if (nextOnline && !tunnelAvailable) return;
        selectedOptions.online = nextOnline;
        syncOptionButtons();
        return;
      }

      const levelBtn = target.closest("[data-level]");
      if (levelBtn && !levelBtn.disabled) {
        selectedOptions.level = levelBtn.getAttribute("data-level") || "activity_plus_chat";
        syncOptionButtons();
        return;
      }

      const admBtn = target.closest("[data-admission]");
      if (admBtn && !admBtn.disabled) {
        selectedOptions.admissionMode = admBtn.getAttribute("data-admission") || "auto";
        syncOptionButtons();
        return;
      }

      const ttlBtn = target.closest("[data-ttl]");
      if (ttlBtn && !ttlBtn.disabled) {
        selectedOptions.ttl = ttlBtn.getAttribute("data-ttl") || "4h";
        syncOptionButtons();
        return;
      }

      const shareAllBtn = target.closest("[data-share-all]");
      if (shareAllBtn && !shareAllBtn.disabled) {
        selectedOptions.shareAll = shareAllBtn.getAttribute("data-share-all") === "true";
        syncOptionButtons();
        return;
      }

      const startSessionBtn = target.closest("[data-start-session]");
      if (startSessionBtn && !startSessionBtn.disabled) {
        const sessionId = startSessionBtn.getAttribute("data-start-session");
        if (sessionId) {
          void startShare({ kind: "discovered", id: sessionId }, "session:" + sessionId);
        }
        return;
      }

      const startModeBtn = target.closest("[data-start-mode]");
      if (startModeBtn && !startModeBtn.disabled) {
        const mode = startModeBtn.getAttribute("data-start-mode");
        if (mode === "workspace_live") {
          void startShare({ kind: "workspace_live" }, "mode:workspace_live");
        } else if (mode === "t3_ingest") {
          void startShare({ kind: "t3_ingest" }, "mode:t3_ingest");
        } else if (mode === "demo") {
          void startShare({ kind: "demo" }, "mode:demo");
        }
      }
    });

    setInterval(() => {
      if (activeShare) {
        const remEl = document.getElementById("active-remaining");
        if (remEl) {
          const rem = formatRemainingTime(activeShare.expiresAt);
          if (rem) remEl.textContent = rem;
        }
      }
      if (!isBusy && document.visibilityState !== "hidden") {
        void refreshAll();
      }
    }, 10000);

    syncOptionButtons();
    renderSessions();
    void refreshAll();
`;

export function renderLauncherPickerHtml(options: LauncherPickerUiOptions): string {
  const tokenAttr = escapeAttr(options.launcherToken);
  const wsHtml = esc(options.workspaceName || "workspace");
  const wsAttr = escapeAttr(options.workspaceName || "workspace");
  const tunnelAvailable = Boolean(options.tunnelAvailable);
  const tunnelAttr = tunnelAvailable ? "true" : "false";
  const onlineBtnClass = tunnelAvailable ? "seg-btn active live-accent" : "seg-btn";
  const onlineBtnDisabled = tunnelAvailable
    ? ""
    : ' disabled title="cloudflared が未導入のためオンライン公開は利用できません（peekfeed tunnel install で導入可能）"';
  const onlinePressed = tunnelAvailable ? "true" : "false";
  const localBtnClass = tunnelAvailable ? "seg-btn" : "seg-btn active";
  const localPressed = tunnelAvailable ? "false" : "true";

  return `<!doctype html>
<html lang="ja">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>peekfeed — セッションを選択</title>
  <style>${PICKER_CSS}</style>
</head>
<body data-launcher-token="${tokenAttr}" data-tunnel-available="${tunnelAttr}">
  <header class="topbar">
    <div class="topbar-in">
      <div class="brand-row">
        <span class="brand">peekfeed</span>
        <span class="ws-pill" title="${wsAttr}">${wsHtml}</span>
        <span class="shield-badge" title="このピッカー画面はあなたの PC 上の 127.0.0.1 のみで動作します">🛡 127.0.0.1 ローカル専用</span>
      </div>
      <button type="button" class="btn-refresh" id="btn-refresh" aria-label="セッション一覧を更新">↻ 更新</button>
    </div>
  </header>

  <main class="col">
    <div id="status-banner" class="status-banner hidden" role="alert">
      <span id="status-banner-text"></span>
      <button type="button" class="banner-dismiss" id="btn-dismiss-banner" aria-label="閉じる">×</button>
    </div>

    <section id="active-share-card" class="active-card hidden" aria-label="現在のライブ共有">
      <div class="active-head">
        <div class="active-title-group">
          <span class="status-pill"><span class="dot pulse"></span><span>LIVE</span></span>
          <span id="active-agent" class="agent-badge"></span>
          <h2 id="active-title" class="active-title">ライブ共有中</h2>
        </div>
        <span id="active-remaining" class="active-remaining"></span>
      </div>

      <div class="active-url-row">
        <span id="active-share-url" class="url-pill"></span>
      </div>

      <div class="active-meta-row">
        <span id="active-transport" class="meta-chip"></span>
        <span id="active-freshness" class="meta-chip hidden"></span>
        <span id="active-level" class="meta-chip"></span>
        <span id="active-admission" class="meta-chip"></span>
      </div>

      <div id="active-ingest-note" class="active-ingest-note hidden"></div>

      <div class="active-actions">
        <div class="active-actions-left">
          <button type="button" id="btn-copy-discord" class="btn-primary">Discord用コピー</button>
          <button type="button" id="btn-copy-url" class="btn-secondary">URLコピー</button>
          <a id="link-host-ui" class="btn-secondary hidden" target="_blank" rel="noopener noreferrer">ホスト管理画面 ↗</a>
          <a id="link-guest-ui" class="btn-secondary hidden" target="_blank" rel="noopener noreferrer">ゲスト画面 ↗</a>
        </div>
        <button type="button" id="btn-stop-share" class="btn-danger">共有を停止</button>
      </div>
    </section>

    <section class="options-card" aria-label="共有オプション">
      <div class="opt-group">
        <span class="opt-label">公開先</span>
        <div class="seg" role="group" aria-label="公開先">
          <button type="button" class="${onlineBtnClass}" data-online="true" aria-pressed="${onlinePressed}"${onlineBtnDisabled}>🌐 オンライン (Cloudflare)</button>
          <button type="button" class="${localBtnClass}" data-online="false" aria-pressed="${localPressed}">ローカルのみ</button>
        </div>
      </div>

      <div class="opt-group">
        <span class="opt-label">公開範囲上限</span>
        <div class="seg" role="group" aria-label="公開範囲上限">
          <button type="button" class="seg-btn active" data-level="activity_plus_chat" aria-pressed="true">すべて</button>
          <button type="button" class="seg-btn" data-level="chat_only" aria-pressed="false">会話のみ</button>
          <button type="button" class="seg-btn" data-level="activity_only" aria-pressed="false">ログのみ</button>
        </div>
      </div>

      <div class="opt-group">
        <span class="opt-label">参加方式</span>
        <div class="seg" role="group" aria-label="参加方式">
          <button type="button" class="seg-btn active" data-admission="auto" aria-pressed="true">自動承認</button>
          <button type="button" class="seg-btn" data-admission="manual" aria-pressed="false">手動ノック</button>
        </div>
      </div>

      <div class="opt-group">
        <span class="opt-label">有効期限</span>
        <div class="seg" role="group" aria-label="有効期限">
          <button type="button" class="seg-btn" data-ttl="30m" aria-pressed="false">30m</button>
          <button type="button" class="seg-btn" data-ttl="1h" aria-pressed="false">1h</button>
          <button type="button" class="seg-btn active" data-ttl="4h" aria-pressed="true">4h</button>
        </div>
      </div>

      <div class="opt-group">
        <span class="opt-label">履歴</span>
        <div class="seg" role="group" aria-label="履歴">
          <button type="button" class="seg-btn active" data-share-all="false" aria-pressed="true">これから</button>
          <button type="button" class="seg-btn" data-share-all="true" aria-pressed="false">過去も含む</button>
        </div>
      </div>
    </section>

    <section class="section" aria-label="このプロジェクトのセッション">
      <div class="section-head">
        <h2 class="section-title">
          <span>このプロジェクトのセッション</span>
          <span id="primary-sessions-count" class="count-pill">0</span>
        </h2>
      </div>
      <div id="primary-sessions-list" class="session-list"></div>

      <details id="other-sessions-details" class="other-details hidden">
        <summary class="other-summary">
          <span class="other-summary-left">
            <span class="other-chevron">▸</span>
            <span>他のプロジェクトの最近のセッション</span>
            <span id="other-sessions-count" class="count-pill">0</span>
          </span>
          <span class="other-hint">クリックで表示</span>
        </summary>
        <div class="other-body">
          <div class="other-warn">別ディレクトリのセッションです。共有前にプロジェクト名をご確認ください。</div>
          <div id="other-sessions-list" class="session-list"></div>
        </div>
      </details>
    </section>

    <section class="section" aria-label="クイックスタート">
      <div class="section-head">
        <h2 class="section-title"><span>クイックスタート</span></h2>
      </div>
      <div class="quick-grid">
        <div class="quick-card primary">
          <div class="quick-head">
            <span class="quick-badge"><span class="dot"></span><span>UNIVERSAL LIVE</span></span>
            <h3 class="quick-title">このワークスペースをライブ共有</h3>
            <p class="quick-desc">T3 / Antigravity / Cursor など全アプリ対応。ファイル変更・差分・Git を約300msで自動ライブ配信（Push / メモ受信口も同時起動）。</p>
          </div>
          <div class="quick-foot">
            <button type="button" class="btn-primary" data-start-mode="workspace_live">ワークスペース共有を開始</button>
          </div>
        </div>

        <div class="quick-card">
          <div class="quick-head">
            <span class="quick-kicker">Push Ingest</span>
            <h3 class="quick-title">T3 / 外部 Agent ライブ受信</h3>
            <p class="quick-desc">1 クリックで Push 受信口（<code>/api/host/ingest/t3</code>）と公開 URL を起動します。</p>
          </div>
          <div class="quick-foot">
            <button type="button" class="btn-start" data-start-mode="t3_ingest">ライブ受信を開始</button>
          </div>
        </div>

        <div class="quick-card">
          <div class="quick-head">
            <span class="quick-kicker">Sandbox Demo</span>
            <h3 class="quick-title">安全デモを試す</h3>
            <p class="quick-desc">1 クリックで合成デモセッションを起動して、公開 UI や自動マスク動作を確認できます。</p>
          </div>
          <div class="quick-foot">
            <button type="button" class="btn-start" data-start-mode="demo">デモを起動</button>
          </div>
        </div>
      </div>
    </section>
  </main>

  <script>
${PICKER_SCRIPT}
  </script>
</body>
</html>`;
}
