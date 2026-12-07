export interface LauncherPickerUiOptions {
  launcherToken?: string;
  workspaceName: string;
  workspacePathHint?: string;
  tunnelAvailable: boolean;
  bootstrapMode?: boolean;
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
  --line: rgba(255, 255, 255, 0.075);
  --line-strong: rgba(255, 255, 255, 0.14);
  --specular: inset 0 1px 0 rgba(255, 255, 255, 0.035);
  --text: #eceef2;
  --text-2: #8e95a5;
  --text-3: #5f6675;
  --live: #34d399;
  --live-bg: rgba(52, 211, 153, 0.11);
  --live-line: rgba(52, 211, 153, 0.32);
  --amber: #f59e0b;
  --amber-text: #fcd34d;
  --amber-bg: rgba(245, 158, 11, 0.11);
  --amber-line: rgba(245, 158, 11, 0.34);
  --danger: #f87171;
  --danger-bg: rgba(248, 113, 113, 0.11);
  --danger-line: rgba(248, 113, 113, 0.32);
  --blue: #60a5fa;
  --blue-text: #93c5fd;
  --blue-bg: rgba(96, 165, 250, 0.11);
  --blue-line: rgba(96, 165, 250, 0.32);
  --font: "Inter", -apple-system, BlinkMacSystemFont, "SF Pro Text", "Hiragino Sans", "Hiragino Kaku Gothic ProN", "Noto Sans JP", sans-serif;
  --mono: "JetBrains Mono", "SF Mono", ui-monospace, Menlo, Consolas, monospace;
}
*, *::before, *::after {
  box-sizing: border-box;
  scrollbar-width: thin;
  scrollbar-color: rgba(255, 255, 255, 0.14) transparent;
}
html, body { margin: 0; padding: 0; }
body {
  min-height: 100vh;
  background: var(--bg);
  color: var(--text);
  font-family: var(--font);
  font-size: 13.5px;
  line-height: 1.5;
  -webkit-font-smoothing: antialiased;
  text-rendering: optimizeLegibility;
}
.hidden { display: none !important; }
button:focus-visible,
a:focus-visible,
input:focus-visible,
summary:focus-visible {
  outline: 2px solid var(--blue);
  outline-offset: 2px;
}

/* Topbar */
.topbar {
  position: sticky;
  top: 0;
  z-index: 25;
  background: rgba(13, 14, 17, 0.88);
  backdrop-filter: blur(18px) saturate(130%);
  border-bottom: 1px solid var(--line);
}
.topbar-in {
  max-width: 640px;
  margin: 0 auto;
  min-height: 48px;
  padding: 6px 16px;
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
  flex-wrap: wrap;
}
.brand-row {
  display: flex;
  align-items: center;
  gap: 8px;
  min-width: 0;
  flex-wrap: wrap;
}
.brand-mark {
  width: 22px;
  height: 22px;
  border-radius: 6px;
  background: linear-gradient(135deg, rgba(52, 211, 153, 0.24), rgba(52, 211, 153, 0.06));
  border: 1px solid var(--live-line);
  display: inline-flex;
  align-items: center;
  justify-content: center;
  font-family: var(--mono);
  font-size: 11px;
  font-weight: 700;
  color: var(--live);
  flex-shrink: 0;
}
.brand {
  color: var(--text);
  font-size: 14px;
  font-weight: 650;
  letter-spacing: -0.02em;
}
.ws-pill {
  display: inline-flex;
  align-items: center;
  max-width: 190px;
  padding: 2px 8px;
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
  gap: 4px;
  padding: 2px 7px;
  border-radius: 6px;
  border: 1px solid var(--line);
  background: var(--surface);
  color: var(--text-2);
  font-size: 10.5px;
  font-weight: 500;
  white-space: nowrap;
}
.topbar-actions {
  display: flex;
  align-items: center;
  gap: 8px;
}
.micro-link-btn {
  border: 0;
  background: transparent;
  padding: 3px 4px;
  color: var(--text-2);
  font-family: var(--font);
  font-size: 11.5px;
  text-decoration: underline;
  text-decoration-color: rgba(255, 255, 255, 0.2);
  text-underline-offset: 3px;
  cursor: pointer;
  white-space: nowrap;
}
.micro-link-btn:hover:not(:disabled) {
  color: var(--text);
}
.micro-link-btn:disabled {
  opacity: 0.45;
  cursor: not-allowed;
}
.btn-refresh {
  display: inline-flex;
  align-items: center;
  gap: 4px;
  padding: 4px 10px;
  border-radius: 7px;
  border: 1px solid var(--line);
  background: var(--surface);
  color: var(--text-2);
  font-family: var(--font);
  font-size: 11.5px;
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

/* Main Column */
.col {
  max-width: 640px;
  margin: 0 auto;
  padding: 18px 16px 64px;
  display: flex;
  flex-direction: column;
  gap: 12px;
}

/* Generic chips & badges */
.chip {
  display: inline-flex;
  align-items: center;
  gap: 4px;
  padding: 2px 8px;
  border-radius: 999px;
  font-size: 11px;
  font-weight: 500;
  border: 1px solid var(--line-strong);
  background: var(--surface-2);
  color: var(--text-2);
  white-space: nowrap;
}
.chip.emerald {
  border-color: var(--live-line);
  background: var(--live-bg);
  color: var(--live);
}
.chip.amber {
  border-color: var(--amber-line);
  background: var(--amber-bg);
  color: var(--amber-text);
}
.chip.red {
  border-color: var(--danger-line);
  background: var(--danger-bg);
  color: var(--danger);
}
.chip.blue {
  border-color: var(--blue-line);
  background: var(--blue-bg);
  color: var(--blue-text);
}
.mono { font-family: var(--mono); }

.agent-badge {
  display: inline-flex;
  align-items: center;
  padding: 1px 7px;
  border-radius: 5px;
  font-family: var(--mono);
  font-size: 10.5px;
  font-weight: 600;
  border: 1px solid var(--line-strong);
  background: var(--surface-3);
  color: var(--text-2);
  flex-shrink: 0;
}
.agent-badge.claude {
  border-color: var(--amber-line);
  background: var(--amber-bg);
  color: var(--amber-text);
}
.agent-badge.codex {
  border-color: var(--blue-line);
  background: var(--blue-bg);
  color: var(--blue-text);
}
.agent-badge.workspace {
  border-color: var(--live-line);
  background: var(--live-bg);
  color: var(--live);
}
.agent-badge.antigravity {
  border-color: rgba(167, 139, 250, 0.34);
  background: rgba(167, 139, 250, 0.12);
  color: #c4b5fd;
}

/* Status banner */
.status-banner {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 10px;
  padding: 9px 12px;
  border-radius: 9px;
  border: 1px solid var(--danger-line);
  background: var(--danger-bg);
  color: #fecaca;
  font-size: 12.5px;
}
.status-banner.info {
  border-color: var(--blue-line);
  background: var(--blue-bg);
  color: #dbeafe;
}
.banner-dismiss {
  border: 0;
  background: transparent;
  color: inherit;
  font-size: 16px;
  line-height: 1;
  cursor: pointer;
  padding: 0 4px;
  opacity: 0.75;
}
.banner-dismiss:hover { opacity: 1; }

/* Paste local path panel */
.paste-panel {
  border-radius: 10px;
  border: 1px solid var(--line-strong);
  background: var(--surface);
  padding: 12px 14px;
  display: flex;
  flex-direction: column;
  gap: 8px;
}
.paste-head {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
  font-size: 12px;
  font-weight: 600;
  color: var(--text);
}
.input-row {
  display: flex;
  align-items: center;
  gap: 8px;
}
.text-input {
  flex: 1 1 auto;
  min-width: 0;
  padding: 7px 10px;
  border-radius: 7px;
  border: 1px solid var(--line-strong);
  background: var(--bg);
  color: var(--text);
  font-family: var(--mono);
  font-size: 12px;
}
.text-input::placeholder { color: var(--text-3); }
.inline-feedback {
  font-size: 11.5px;
  color: var(--text-2);
}
.inline-feedback.err { color: var(--danger); }
.inline-feedback.ok { color: var(--live); }

/* Shutter Shell Card */
.shutter-card {
  border-radius: 12px;
  border: 1px solid var(--line);
  background: var(--surface);
  box-shadow: var(--specular), 0 12px 32px rgba(0, 0, 0, 0.34);
  padding: 14px;
  display: flex;
  flex-direction: column;
  gap: 11px;
}

/* State 1: Pinned Target Card */
.target-card {
  background: var(--surface-2);
  border: 1px solid var(--live-line);
  border-radius: 10px;
  padding: 11px 13px;
  display: flex;
  flex-direction: column;
  gap: 6px;
}
.target-card.stale {
  border-color: var(--amber-line);
  background: rgba(245, 158, 11, 0.06);
}
.target-top {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
  flex-wrap: wrap;
}
.target-title-wrap {
  display: flex;
  align-items: center;
  gap: 7px;
  min-width: 0;
  flex-wrap: wrap;
}
.target-title {
  margin: 0;
  font-size: 14.5px;
  font-weight: 650;
  color: var(--text);
  word-break: break-word;
}
.target-meta {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
  flex-wrap: wrap;
  font-size: 12px;
  color: var(--text-2);
}
.pin-row {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
  padding-top: 6px;
  border-top: 1px dashed rgba(255, 255, 255, 0.1);
  font-size: 11px;
  color: var(--text-3);
  flex-wrap: wrap;
}
.pin-id {
  color: var(--live);
  font-family: var(--mono);
  font-weight: 600;
}

/* Primary CTA */
.btn-primary-cta {
  width: 100%;
  border: 1px solid var(--live-line);
  border-radius: 9px;
  background: var(--live);
  color: #061812;
  font-family: var(--font);
  font-size: 13.5px;
  font-weight: 700;
  padding: 10px 14px;
  display: inline-flex;
  align-items: center;
  justify-content: center;
  gap: 8px;
  cursor: pointer;
  letter-spacing: -0.01em;
  box-shadow: 0 3px 14px rgba(52, 211, 153, 0.18);
  transition: filter 0.14s ease, opacity 0.14s ease;
}
.btn-primary-cta:hover:not(:disabled) { filter: brightness(1.06); }
.btn-primary-cta:disabled {
  background: var(--surface-3);
  border-color: var(--line-strong);
  color: var(--text-3);
  box-shadow: none;
  cursor: not-allowed;
}
.btn-primary-cta.local-mode:not(:disabled) {
  background: var(--surface-2);
  border-color: var(--live-line);
  color: var(--live);
  box-shadow: none;
}
.btn-primary-cta.local-mode:hover:not(:disabled) {
  background: var(--live-bg);
}

/* Compact buttons */
.btn-sm {
  display: inline-flex;
  align-items: center;
  justify-content: center;
  gap: 5px;
  padding: 5px 10px;
  border-radius: 7px;
  font-family: var(--font);
  font-size: 11.5px;
  font-weight: 600;
  border: 1px solid var(--line-strong);
  background: var(--surface-3);
  color: var(--text);
  text-decoration: none;
  cursor: pointer;
  white-space: nowrap;
  transition: background 0.14s ease, border-color 0.14s ease, opacity 0.14s ease;
}
.btn-sm:hover:not(:disabled) {
  background: #2a303f;
  border-color: rgba(255, 255, 255, 0.22);
}
.btn-sm:disabled { opacity: 0.45; cursor: not-allowed; }
.btn-sm.emerald {
  background: var(--live);
  border-color: var(--live);
  color: #061812;
}
.btn-sm.emerald:hover:not(:disabled) { filter: brightness(1.06); }
.btn-sm.emerald-soft {
  background: var(--live-bg);
  border-color: var(--live-line);
  color: var(--live);
}
.btn-sm.red-soft {
  background: var(--danger-bg);
  border-color: var(--danger-line);
  color: var(--danger);
}
.btn-sm.red-soft:hover:not(:disabled) {
  background: rgba(248, 113, 113, 0.2);
}
.btn-sm.amber-soft {
  background: var(--amber-bg);
  border-color: var(--amber-line);
  color: var(--amber-text);
}
.btn-sm.blue-soft {
  background: var(--blue-bg);
  border-color: var(--blue-line);
  color: var(--blue-text);
}

/* Workspace Live fallback strip */
.fallback-strip {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 10px;
  padding: 9px 11px;
  border-radius: 9px;
  background: var(--surface-2);
  border: 1px solid var(--line);
}
.fallback-text {
  display: flex;
  flex-direction: column;
  gap: 2px;
  min-width: 0;
}
.fallback-title {
  font-size: 12.5px;
  font-weight: 600;
  color: var(--text);
}
.fallback-sub {
  font-size: 11px;
  color: var(--text-2);
}

/* Quiet footer + Adjust drawer */
.quiet-footer {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
  padding-top: 9px;
  border-top: 1px solid var(--line);
  font-size: 11.5px;
  color: var(--text-2);
  flex-wrap: wrap;
}
.footer-summary {
  color: var(--text-2);
  word-break: break-word;
}
.btn-adjust {
  display: inline-flex;
  align-items: center;
  gap: 4px;
  padding: 3px 9px;
  border-radius: 6px;
  border: 1px solid var(--line-strong);
  background: var(--surface-2);
  color: var(--text);
  font-family: var(--font);
  font-size: 11.5px;
  font-weight: 600;
  cursor: pointer;
  white-space: nowrap;
}
.btn-adjust:hover:not(:disabled) { background: var(--surface-3); }

.adjust-drawer {
  border-radius: 9px;
  border: 1px solid var(--line);
  background: #111318;
  padding: 11px 12px;
  display: flex;
  flex-direction: column;
  gap: 10px;
}
.adjust-grid {
  display: flex;
  flex-wrap: wrap;
  gap: 9px 14px;
  align-items: center;
}
.opt-group {
  display: inline-flex;
  align-items: center;
  gap: 6px;
  flex-wrap: wrap;
}
.opt-label {
  font-size: 11px;
  color: var(--text-3);
  font-weight: 500;
}
.seg {
  display: inline-flex;
  align-items: center;
  padding: 2px;
  border-radius: 7px;
  border: 1px solid var(--line);
  background: var(--bg);
  gap: 2px;
}
.seg-btn {
  border: 0;
  background: transparent;
  color: var(--text-2);
  font-family: var(--font);
  font-size: 11px;
  font-weight: 500;
  padding: 3.5px 8.5px;
  border-radius: 5px;
  cursor: pointer;
  white-space: nowrap;
}
.seg-btn:hover:not(:disabled):not(.active) {
  color: var(--text);
  background: rgba(255, 255, 255, 0.04);
}
.seg-btn.active {
  background: var(--surface-3);
  color: var(--text);
  font-weight: 600;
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
.drawer-foot {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
  padding-top: 8px;
  border-top: 1px solid var(--line);
  flex-wrap: wrap;
}

/* History preview box */
.preview-box {
  border-radius: 8px;
  border: 1px solid var(--blue-line);
  background: var(--blue-bg);
  padding: 9px 11px;
  display: flex;
  flex-direction: column;
  gap: 6px;
  font-size: 11.5px;
}
.preview-sample {
  font-family: var(--mono);
  font-size: 11px;
  background: var(--bg);
  border: 1px solid var(--line);
  border-radius: 6px;
  padding: 6px 8px;
  color: var(--text-2);
  white-space: pre-wrap;
  word-break: break-word;
  max-height: 110px;
  overflow: auto;
}
.preview-actions {
  display: flex;
  align-items: center;
  gap: 6px;
  flex-wrap: wrap;
}

/* State 2: Ambiguous Chooser */
.amber-banner {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
  padding: 8px 11px;
  border-radius: 8px;
  background: var(--amber-bg);
  border: 1px solid var(--amber-line);
  font-size: 12px;
  color: var(--amber-text);
  font-weight: 600;
  flex-wrap: wrap;
}
.candidate-list {
  display: flex;
  flex-direction: column;
  gap: 7px;
}
.candidate-item {
  width: 100%;
  text-align: left;
  background: var(--surface-2);
  border: 1px solid var(--line-strong);
  border-radius: 9px;
  padding: 9px 11px;
  display: flex;
  align-items: flex-start;
  gap: 9px;
  cursor: pointer;
  color: var(--text);
  font-family: var(--font);
  transition: border-color 0.14s ease, background 0.14s ease;
}
.candidate-item:hover {
  border-color: rgba(255, 255, 255, 0.26);
  background: #1f232d;
}
.candidate-item.selected {
  border-color: var(--live-line);
  background: rgba(52, 211, 153, 0.08);
}
.radio-dot {
  width: 14px;
  height: 14px;
  border-radius: 50%;
  border: 1.5px solid var(--text-3);
  margin-top: 2px;
  flex-shrink: 0;
  display: inline-flex;
  align-items: center;
  justify-content: center;
}
.candidate-item.selected .radio-dot {
  border-color: var(--live);
  background: var(--live);
  box-shadow: inset 0 0 0 3px var(--surface-2);
}
.cand-main {
  flex: 1 1 auto;
  min-width: 0;
  display: flex;
  flex-direction: column;
  gap: 3px;
}
.cand-top {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
  flex-wrap: wrap;
  font-size: 12.5px;
  font-weight: 600;
}
.cand-sub {
  display: flex;
  align-items: center;
  gap: 7px;
  flex-wrap: wrap;
  font-size: 11px;
  color: var(--text-2);
  font-family: var(--mono);
}

/* Nonce bind box */
.nonce-box {
  display: flex;
  flex-direction: column;
  gap: 7px;
  padding: 9px 11px;
  border-radius: 9px;
  background: #12151c;
  border: 1px dashed var(--amber-line);
}
.nonce-top {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
  flex-wrap: wrap;
}
.nonce-cmd {
  font-family: var(--mono);
  font-size: 11.5px;
  color: var(--text);
  background: var(--bg);
  border: 1px solid var(--line-strong);
  padding: 4px 8px;
  border-radius: 6px;
  user-select: all;
}
.nonce-bottom {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
  flex-wrap: wrap;
  font-size: 11px;
  color: var(--text-2);
}
.wait-badge {
  display: inline-flex;
  align-items: center;
  gap: 5px;
  padding: 2px 8px;
  border-radius: 999px;
  background: var(--amber-bg);
  border: 1px solid var(--amber-line);
  color: var(--amber-text);
  font-size: 11px;
  font-weight: 600;
}
.pulse-dot {
  width: 6px;
  height: 6px;
  border-radius: 50%;
  background: var(--amber);
  animation: pulse-dot 1.8s ease-in-out infinite;
}

/* State 3: Live Pill + Drift Guard + Inline Knock */
.live-pill {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 10px;
  padding: 9px 13px;
  border-radius: 999px;
  background: var(--surface-2);
  border: 1px solid var(--live-line);
  box-shadow: 0 6px 20px rgba(0, 0, 0, 0.35);
  flex-wrap: wrap;
}
.live-pill-left {
  display: flex;
  align-items: center;
  gap: 7px;
  min-width: 0;
  flex-wrap: wrap;
  font-size: 12.5px;
  font-weight: 600;
}
.live-dot {
  width: 8px;
  height: 8px;
  border-radius: 50%;
  background: var(--live);
  box-shadow: 0 0 0 3px rgba(52, 211, 153, 0.22);
  flex-shrink: 0;
  animation: pulse-dot 2.2s ease-in-out infinite;
}
@keyframes pulse-dot {
  0%, 100% { opacity: 1; transform: scale(1); }
  50% { opacity: 0.45; transform: scale(0.84); }
}
.live-pill-actions {
  display: flex;
  align-items: center;
  gap: 6px;
  flex-shrink: 0;
}
.live-meta-bar {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
  flex-wrap: wrap;
  padding: 0 4px;
  font-size: 11.5px;
  color: var(--text-2);
}
.live-meta-left,
.live-meta-right {
  display: flex;
  align-items: center;
  gap: 6px;
  flex-wrap: wrap;
}
.drift-pill {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 10px;
  padding: 9px 12px;
  border-radius: 10px;
  border: 1px solid var(--amber-line);
  background: var(--amber-bg);
  color: var(--amber-text);
  flex-wrap: wrap;
}
.drift-left {
  display: flex;
  flex-direction: column;
  gap: 2px;
}
.drift-title {
  font-size: 12.5px;
  font-weight: 650;
  display: inline-flex;
  align-items: center;
  gap: 6px;
}
.pause-dot {
  width: 7px;
  height: 7px;
  border-radius: 50%;
  background: var(--amber);
  box-shadow: 0 0 0 3px rgba(245, 158, 11, 0.22);
  flex-shrink: 0;
}
.drift-detail {
  font-size: 11px;
  color: #fde68a;
}

/* Inline Knock Strip */
.knock-strip {
  background: var(--amber-bg);
  border: 1px solid var(--amber-line);
  border-radius: 10px;
  padding: 10px 12px;
  display: flex;
  flex-direction: column;
  gap: 8px;
}
.knock-head {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
  font-size: 11px;
  color: var(--amber-text);
  flex-wrap: wrap;
}
.knock-list {
  display: flex;
  flex-direction: column;
  gap: 7px;
}
.knock-row {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
  padding: 7px 9px;
  border-radius: 8px;
  background: rgba(13, 14, 17, 0.48);
  border: 1px solid rgba(245, 158, 11, 0.22);
  flex-wrap: wrap;
}
.knock-who {
  font-size: 12.5px;
  font-weight: 600;
  color: var(--text);
  word-break: break-word;
}
.knock-actions {
  display: flex;
  align-items: center;
  gap: 6px;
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

/* State 4A, 4B, 4C Recovery Cards */
.recovery-box {
  background: var(--surface-2);
  border: 1px solid var(--amber-line);
  border-radius: 10px;
  padding: 11px 13px;
  display: flex;
  flex-direction: column;
  gap: 8px;
}
.recovery-head {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
  flex-wrap: wrap;
}
.recovery-title {
  font-size: 12.5px;
  font-weight: 650;
  color: #fde68a;
}
.url-row {
  display: flex;
  align-items: center;
  gap: 8px;
  flex-wrap: wrap;
}
.url-pill {
  flex: 1 1 200px;
  min-width: 0;
  padding: 6px 10px;
  border-radius: 7px;
  background: var(--bg);
  border: 1px solid var(--line-strong);
  color: var(--text);
  font-family: var(--mono);
  font-size: 12px;
  user-select: all;
  word-break: break-all;
}

.error-box {
  background: var(--danger-bg);
  border: 1px solid var(--danger-line);
  border-radius: 10px;
  padding: 11px 13px;
  display: flex;
  flex-direction: column;
  gap: 6px;
}
.error-row {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
  flex-wrap: wrap;
}
.error-title {
  font-size: 12.5px;
  font-weight: 650;
  color: #fca5a5;
}
.error-sub {
  font-size: 11.5px;
  color: #fecaca;
}

.reauth-box {
  background: var(--blue-bg);
  border: 1px solid var(--blue-line);
  border-radius: 12px;
  padding: 16px;
  display: flex;
  flex-direction: column;
  gap: 8px;
}
.reauth-head {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
  flex-wrap: wrap;
}
.reauth-title {
  font-size: 13.5px;
  font-weight: 650;
  color: var(--blue-text);
}
.reauth-desc {
  margin: 0;
  font-size: 13px;
  color: #dbeafe;
  line-height: 1.55;
}

/* State 5: First-Run / Opt-in Consent */
.firstrun-grid {
  display: grid;
  grid-template-columns: repeat(2, minmax(0, 1fr));
  gap: 10px;
}
.setup-card {
  background: var(--surface-2);
  border: 1px solid var(--line-strong);
  border-radius: 10px;
  padding: 13px;
  display: flex;
  flex-direction: column;
  justify-content: space-between;
  gap: 10px;
}
.setup-card.highlight {
  border-color: var(--live-line);
  background: linear-gradient(180deg, rgba(52, 211, 153, 0.07), var(--surface-2) 56%);
}
.setup-head {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 6px;
  flex-wrap: wrap;
}
.setup-title {
  margin: 0;
  font-size: 13px;
  font-weight: 650;
  color: var(--text);
}
.setup-target-row {
  display: flex;
  align-items: center;
  gap: 6px;
  flex-wrap: wrap;
  margin-top: 6px;
  padding: 5px 8px;
  border-radius: 7px;
  background: var(--bg);
  border: 1px solid var(--live-line);
  font-size: 11.5px;
}
.setup-desc {
  margin: 6px 0 0;
  font-size: 11.5px;
  color: var(--text-2);
  line-height: 1.5;
}
.consent-list {
  display: flex;
  flex-direction: column;
  gap: 5px;
  margin-top: 6px;
}
.consent-item {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 6px;
  padding: 5px 8px;
  border-radius: 6px;
  background: var(--bg);
  border: 1px solid var(--line);
  font-size: 11px;
}
.consent-path {
  font-family: var(--mono);
  color: var(--text);
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
  min-width: 0;
  flex: 1 1 auto;
}
.consent-form {
  display: flex;
  flex-direction: column;
  gap: 6px;
  margin-top: 6px;
}
.setup-actions {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
  flex-wrap: wrap;
}

/* Collapsed secondary details (other projects / demo) */
.other-details {
  border-radius: 9px;
  border: 1px solid var(--line);
  background: rgba(21, 23, 28, 0.55);
  overflow: hidden;
}
.other-summary {
  list-style: none;
  cursor: pointer;
  padding: 9px 12px;
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
  font-size: 12px;
  color: var(--text-2);
  user-select: none;
}
.other-summary::-webkit-details-marker { display: none; }
.other-summary:hover { color: var(--text); }
.other-body {
  padding: 0 12px 12px;
  display: flex;
  flex-direction: column;
  gap: 7px;
}
.loading-card {
  padding: 18px 16px;
  border-radius: 10px;
  border: 1px dashed var(--line-strong);
  background: var(--surface);
  color: var(--text-2);
  font-size: 12.5px;
}

@media (max-width: 600px) {
  .firstrun-grid { grid-template-columns: 1fr; }
  .shield-badge { display: none; }
  .live-pill { border-radius: 12px; }
}
`;

const PICKER_SCRIPT = `
    const bodyDataset = (document.body && document.body.dataset) ? document.body.dataset : {};
    const bootstrapMode = bodyDataset.bootstrapMode === "true" || !bodyDataset.launcherToken;
    const tunnelAvailable = bodyDataset.tunnelAvailable === "true";
    const workspaceName = bodyDataset.workspaceName || "workspace";
    const workspacePathHint = bodyDataset.workspacePathHint || "";

    // Closure-only bearer token (held strictly in JS memory)
    const BEARER_REFRESH_TIMEOUT_MS = 5000;
    const NONCE_POLL_TIMEOUT_MS = 5000;
    const LAUNCHER_READ_TIMEOUT_MS = 8000;
    const LIVE_ADJUST_TIMEOUT_MS = 8000;
    const TTL_RECONCILE_TOLERANCE_MS = 10000;
    const LIVE_TTL_PRESET_MATCH_TOLERANCE_MS = 3 * 60 * 1000;
    const LIVE_TTL_PRESETS = [
      { label: "30m", ms: 30 * 60 * 1000 },
      { label: "1h", ms: 60 * 60 * 1000 },
      { label: "4h", ms: 4 * 60 * 60 * 1000 },
    ];
    const activeReadTimeouts = new Set();
    const activeMutationTimeouts = new Set();
    const activeShareReadTimeouts = new Set();
    let activeShareRequestSeq = 0;
    const sessionsReadTimeouts = new Set();
    let sessionsRequestSeq = 0;
    let activeSessionsFetch = null;
    let lastCompletedSessionsSeq = 0;
    let lastCompletedSessionsOk = false;
    const consentsReadTimeouts = new Set();
    let consentsRequestSeq = 0;
    let sessionBearer = "";
    let bearerExpiresAt = 0;
    let bearerGeneration = 0;
    let bearerRefreshPromise = null;
    let bearerRefreshAbort = null;
    let authState = bootstrapMode ? "bootstrapping" : "ready";

    // Safe defaults matching Host UX v3 API boundary
    const selectedOptions = {
      online: tunnelAvailable,
      level: "activity_plus_chat",
      admissionMode: "manual",
      ttl: "4h",
      shareAll: false,
    };

    let currentSessions = [];
    let currentSnapshotId = "";
    let sessionsLoaded = false;
    let sessionsAmbiguous = false;
    let sessionsTruncated = false;
    let ambiguousPins = [];
    let pinnedSessionKey = "";
    let pinnedSessionObj = null;
    let pinnedSessionStale = false;
    let explicitlySelectedKey = "";
    let altCandidatesOpen = false;

    let activeShare = null;
    let pendingKnocks = [];
    let consentsList = [];
    let consentSuggestions = [];

    let isBusy = false;
    let busyActionLabel = "";
    let busyTargetKey = "";

    let shutterAdjustOpen = false;
    let liveAdjustOpen = false;
    let pastePathOpen = false;

    let clipboardRecoveryNeeded = false;
    let lastFailedStart = null;

    let approvedPreviewId = "";
    let previewData = null;
    let previewGeneration = 0;

    let activeNonce = null;
    let activeNonceCommand = "";
    let noncePollTimer = null;
    let noncePollInFlightGen = null;
    let noncePollAbort = null;
    let bindGeneration = 0;
    let nonceStatusText = "";
    let copyButtonTimer = null;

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
      if (!text || !navigator || !navigator.clipboard || typeof navigator.clipboard.writeText !== "function") {
        return false;
      }
      try {
        await navigator.clipboard.writeText(text);
        return true;
      } catch {
        return false;
      }
    }

    function generateClientRequestId() {
      if (typeof crypto !== "undefined" && crypto && typeof crypto.randomUUID === "function") {
        return crypto.randomUUID();
      }
      return "xxxxxxxx-xxxx-4xxx-yxxx-xxxxxxxxxxxx".replace(/[xy]/g, (c) => {
        const r = Math.floor(Math.random() * 16);
        const v = c === "x" ? r : ((r & 3) | 8);
        return v.toString(16);
      });
    }

    function authHeaders(withJson) {
      const h = {};
      if (sessionBearer) h["Authorization"] = "Bearer " + sessionBearer;
      if (withJson) h["Content-Type"] = "application/json";
      return h;
    }

    function sessionKey(s) {
      if (!s || typeof s !== "object") return "";
      if (typeof s.pin === "string" && s.pin) return s.pin;
      if (typeof s.id === "string" && s.id) return s.id;
      return "";
    }

    function shortPinLabel(s) {
      if (!s || typeof s !== "object") return "";
      if (typeof s.shortId === "string" && s.shortId) return s.shortId;
      const raw = (typeof s.id === "string" && s.id) || (typeof s.pin === "string" && s.pin) || "";
      return raw.length > 12 ? raw.slice(0, 12) : raw;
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
      if (agent === "antigravity") return "antigravity";
      if (agent === "claude") return "claude";
      if (agent === "codex") return "codex";
      return "generic";
    }

    function formatLevelLabel(level) {
      if (level === "chat_only") return "会話のみ";
      if (level === "activity_only") return "活動のみ";
      return "活動＋会話";
    }

    function formatAdmissionLabel(mode) {
      return mode === "manual" ? "ノック承認" : "自動承認";
    }

    function formatUpdatedAgo(updatedAt) {
      const ts = typeof updatedAt === "number" ? updatedAt : Date.parse(String(updatedAt || ""));
      if (!Number.isFinite(ts) || ts <= 0) return "";
      const diffSec = Math.max(0, Math.floor((Date.now() - ts) / 1000));
      if (diffSec < 60) return Math.max(1, diffSec) + "秒前に更新";
      const diffMin = Math.floor(diffSec / 60);
      if (diffMin < 60) return diffMin + "分前に更新";
      const diffHr = Math.floor(diffMin / 60);
      if (diffHr < 24) return diffHr + "時間前に更新";
      return Math.floor(diffHr / 24) + "日前に更新";
    }

    function formatRelativeTime(updatedAt) {
      const ts = typeof updatedAt === "number" ? updatedAt : Date.parse(String(updatedAt || ""));
      if (!Number.isFinite(ts) || ts <= 0) return "";
      const diff = Math.max(0, Date.now() - ts);
      if (diff < 60000) return Math.max(1, Math.floor(diff / 1000)) + "秒前";
      if (diff < 3600000) return Math.floor(diff / 60000) + "分前";
      if (diff < 86400000) return Math.floor(diff / 3600000) + "時間前";
      return Math.floor(diff / 86400000) + "日前";
    }

    function parseExpiresAtMs(expiresAt) {
      if (typeof expiresAt === "number") {
        return Number.isFinite(expiresAt) ? expiresAt : NaN;
      }
      if (expiresAt == null || expiresAt === "") return NaN;
      return Date.parse(String(expiresAt));
    }

    function parseTtlDurationMs(durationOrBody) {
      let raw = durationOrBody;
      if (raw && typeof raw === "object") {
        if (typeof raw.ttlMs === "number" && Number.isFinite(raw.ttlMs) && raw.ttlMs > 0) {
          return raw.ttlMs;
        }
        raw = raw.duration;
      }
      if (typeof raw !== "string") return null;
      const trimmed = raw.trim().toLowerCase();
      const match = trimmed.match(/^(\\d+(?:\\.\\d+)?)\\s*(ms|s|sec|secs|m|min|mins|h|hr|hrs)?$/);
      if (!match) return null;
      const value = Number(match[1]);
      if (!Number.isFinite(value) || value <= 0) return null;
      const unit = match[2] || "m";
      let ms;
      if (unit === "ms") ms = Math.round(value);
      else if (unit.startsWith("s")) ms = Math.round(value * 1000);
      else if (unit.startsWith("h")) ms = Math.round(value * 60 * 60 * 1000);
      else ms = Math.round(value * 60 * 1000);
      return Number.isFinite(ms) && ms > 0 ? ms : null;
    }

    function resolveActiveShareTtlPreset(share, nowMs) {
      if (!share) return "";
      const expMs = parseExpiresAtMs(share.expiresAt);
      if (!Number.isFinite(expMs)) return "";
      const refNow = typeof nowMs === "number" && Number.isFinite(nowMs) ? nowMs : Date.now();
      const remMs = expMs - refNow;
      if (remMs <= 0) return "";
      let bestLabel = "";
      let bestDiff = Infinity;
      for (let i = 0; i < LIVE_TTL_PRESETS.length; i += 1) {
        const diff = Math.abs(remMs - LIVE_TTL_PRESETS[i].ms);
        if (diff <= LIVE_TTL_PRESET_MATCH_TOLERANCE_MS && diff < bestDiff) {
          bestDiff = diff;
          bestLabel = LIVE_TTL_PRESETS[i].label;
        }
      }
      return bestLabel;
    }

    function formatRemainingTime(expiresAt) {
      if (expiresAt == null) return "";
      const expMs = parseExpiresAtMs(expiresAt);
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

    function primaryCtaText() {
      const useOnline = Boolean(selectedOptions.online && tunnelAvailable);
      return useOnline ? "ライブ共有してDiscord用にコピー ↵" : "ローカル共有を開始してURLコピー";
    }

    function defaultsFooterSummary() {
      const levelLabel = formatLevelLabel(selectedOptions.level);
      const scopeLabel = selectedOptions.shareAll ? "過去分含む" : "今から";
      const admLabel = formatAdmissionLabel(selectedOptions.admissionMode);
      const ttlLabel = selectedOptions.ttl || "4h";
      const prefix = (!selectedOptions.online || !tunnelAvailable) ? "ローカル限定 · " : "";
      return "🛡 自動マスク · " + prefix + levelLabel + " · " + scopeLabel + " · " + admLabel + " · " + ttlLabel;
    }

    function clearEl(el) {
      if (!el) return;
      if (typeof el.replaceChildren === "function") {
        el.replaceChildren();
      } else {
        el.innerHTML = "";
        if (Array.isArray(el.children)) el.children.length = 0;
      }
    }

    function makeNode(tag, className, text) {
      if (typeof document.createElement !== "function") return null;
      const el = document.createElement(tag);
      if (className) el.className = className;
      if (text !== undefined && text !== null) el.textContent = String(text);
      return el;
    }

    function appendChildSafe(parent, child) {
      if (parent && child && typeof parent.appendChild === "function") {
        parent.appendChild(child);
      }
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

    function createRequestTimeout(timeoutMs, label) {
      const controller = typeof AbortController === "function" ? new AbortController() : null;
      const prefix = label || "Request";
      let timerId = null;
      let timedOut = false;
      let aborted = false;
      let rejectAbort = null;
      const abortPromise = new Promise((_, reject) => {
        rejectAbort = reject;
      });
      abortPromise.catch(() => {});

      const triggerAbort = (reason) => {
        aborted = true;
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

      if (typeof timeoutMs === "number" && timeoutMs > 0) {
        timerId = setTimeout(() => {
          timerId = null;
          timedOut = true;
          triggerAbort(new Error(prefix + " timed out"));
        }, timeoutMs);
      }

      return {
        signal: controller ? controller.signal : undefined,
        race(promise) {
          const p = Promise.resolve(promise);
          p.catch(() => {});
          return Promise.race([p, abortPromise]);
        },
        abort(reason) {
          triggerAbort(reason || new Error(prefix + " aborted"));
        },
        isTimedOut() {
          return timedOut;
        },
        isAborted() {
          return aborted;
        },
        cleanup() {
          if (timerId !== null) {
            if (typeof clearTimeout === "function") clearTimeout(timerId);
            timerId = null;
          }
        },
      };
    }

    function createBearerRefreshTimeout(timeoutMs) {
      return createRequestTimeout(timeoutMs, "Bearer refresh");
    }

    function invalidateActiveShareReads(reason) {
      activeShareRequestSeq += 1;
      for (const reqTimeout of Array.from(activeShareReadTimeouts)) {
        activeShareReadTimeouts.delete(reqTimeout);
        activeReadTimeouts.delete(reqTimeout);
        try { reqTimeout.abort(new Error(reason || "Active share read superseded")); } catch {}
        reqTimeout.cleanup();
      }
      return activeShareRequestSeq;
    }

    function invalidateSessionReads(reason) {
      sessionsRequestSeq += 1;
      activeSessionsFetch = null;
      for (const reqTimeout of Array.from(sessionsReadTimeouts)) {
        sessionsReadTimeouts.delete(reqTimeout);
        activeReadTimeouts.delete(reqTimeout);
        try { reqTimeout.abort(new Error(reason || "Sessions read superseded")); } catch {}
        reqTimeout.cleanup();
      }
      return sessionsRequestSeq;
    }

    function invalidateConsentReads(reason) {
      consentsRequestSeq += 1;
      for (const reqTimeout of Array.from(consentsReadTimeouts)) {
        consentsReadTimeouts.delete(reqTimeout);
        activeReadTimeouts.delete(reqTimeout);
        try { reqTimeout.abort(new Error(reason || "Consents read superseded")); } catch {}
        reqTimeout.cleanup();
      }
      return consentsRequestSeq;
    }

    function enterReauthState() {
      stopNoncePolling();
      invalidateActiveShareReads("Reauth required");
      invalidateSessionReads("Reauth required");
      invalidateConsentReads("Reauth required");
      for (const reqTimeout of Array.from(activeReadTimeouts)) {
        activeReadTimeouts.delete(reqTimeout);
        try { reqTimeout.abort(new Error("Reauth required")); } catch {}
        reqTimeout.cleanup();
      }
      for (const reqTimeout of Array.from(activeMutationTimeouts)) {
        activeMutationTimeouts.delete(reqTimeout);
        try { reqTimeout.abort(new Error("Reauth required")); } catch {}
        reqTimeout.cleanup();
      }
      if (bearerRefreshAbort) {
        try { bearerRefreshAbort.abort(new Error("Reauth required")); } catch {}
        bearerRefreshAbort = null;
      }
      previewGeneration += 1;
      sessionBearer = "";
      bearerExpiresAt = 0;
      bearerGeneration += 1;
      authState = "reauth_needed";
      renderAll();
    }

    function handleAuthStatus(res) {
      if (bootstrapMode && res && res.status === 401) {
        enterReauthState();
        return false;
      }
      return true;
    }

    async function authenticatedFetch(url, init, withJson, isStillValid) {
      for (let attempt = 0; attempt < 2; attempt += 1) {
        while (bearerRefreshPromise) {
          try { await bearerRefreshPromise; } catch {}
        }
        if (init && init.signal && init.signal.aborted) {
          throw (init.signal.reason || new Error("Request aborted"));
        }
        if (typeof isStillValid === "function" && !isStillValid()) return null;
        if (authState !== "ready") return null;
        const sentBearer = sessionBearer;
        const sentGen = bearerGeneration;
        const reqInit = Object.assign({}, init || {}, {
          headers: Object.assign({}, (init && init.headers) || {}, authHeaders(Boolean(withJson))),
        });
        const res = await fetch(url, reqInit);
        if (init && init.signal && init.signal.aborted) {
          throw (init.signal.reason || new Error("Request aborted"));
        }
        if (typeof isStillValid === "function" && !isStillValid()) return null;
        if (bootstrapMode && res && res.status === 401) {
          while (bearerRefreshPromise) {
            try { await bearerRefreshPromise; } catch {}
          }
          if (init && init.signal && init.signal.aborted) {
            throw (init.signal.reason || new Error("Request aborted"));
          }
          if (typeof isStillValid === "function" && !isStillValid()) return null;
          if (authState !== "ready") return null;
          if (sessionBearer && (bearerGeneration !== sentGen || sessionBearer !== sentBearer)) {
            if (attempt === 0) continue;
            return res;
          }
          enterReauthState();
          return null;
        }
        return res;
      }
      return null;
    }

    function invalidateHistoryPreview() {
      previewGeneration += 1;
      approvedPreviewId = "";
      previewData = null;
      selectedOptions.shareAll = false;
    }

    function stopNoncePolling() {
      if (noncePollTimer !== null) {
        if (typeof clearTimeout === "function") clearTimeout(noncePollTimer);
        if (typeof clearInterval === "function") clearInterval(noncePollTimer);
        noncePollTimer = null;
      }
      if (noncePollAbort) {
        const activeAbort = noncePollAbort;
        noncePollAbort = null;
        try { activeAbort.abort(new Error("Bind polling stopped")); } catch {}
        activeAbort.cleanup();
      }
      noncePollInFlightGen = null;
      activeNonce = null;
      bindGeneration += 1;
    }

    function scheduleNextNoncePoll(expectedGen, expectedNonce) {
      if (noncePollTimer !== null) {
        if (typeof clearTimeout === "function") clearTimeout(noncePollTimer);
        noncePollTimer = null;
      }
      if (!activeNonce || activeNonce !== expectedNonce || bindGeneration !== expectedGen || authState !== "ready") {
        return;
      }
      noncePollTimer = setTimeout(() => {
        noncePollTimer = null;
        if (bindGeneration !== expectedGen || activeNonce !== expectedNonce || authState !== "ready") {
          return;
        }
        void pollNonceBind();
      }, 1500);
    }

    function syncOptionButtons() {
      const effectiveLevel = activeShare && activeShare.disclosureLevel ? activeShare.disclosureLevel : selectedOptions.level;
      const effectiveAdm = activeShare && activeShare.admissionMode ? activeShare.admissionMode : selectedOptions.admissionMode;
      const effectiveTtl = activeShare
        ? resolveActiveShareTtlPreset(activeShare)
        : (selectedOptions.ttl || "4h");
      const effectiveOnline = selectedOptions.online && tunnelAvailable;

      document.querySelectorAll("[data-online]").forEach((btn) => {
        const val = btn.getAttribute("data-online") === "true";
        const active = effectiveOnline === val;
        btn.classList.toggle("active", active);
        btn.classList.toggle("live-accent", active && val);
        btn.setAttribute("aria-pressed", active ? "true" : "false");
        btn.disabled = isBusy || (val && !tunnelAvailable);
      });
      document.querySelectorAll("[data-level]").forEach((btn) => {
        const active = btn.getAttribute("data-level") === effectiveLevel;
        btn.classList.toggle("active", active);
        btn.setAttribute("aria-pressed", active ? "true" : "false");
        btn.disabled = isBusy;
      });
      document.querySelectorAll("[data-admission]").forEach((btn) => {
        const active = btn.getAttribute("data-admission") === effectiveAdm;
        btn.classList.toggle("active", active);
        btn.setAttribute("aria-pressed", active ? "true" : "false");
        btn.disabled = isBusy;
      });
      document.querySelectorAll("[data-ttl]").forEach((btn) => {
        const active = Boolean(effectiveTtl) && btn.getAttribute("data-ttl") === effectiveTtl;
        btn.classList.toggle("active", active);
        btn.setAttribute("aria-pressed", active ? "true" : "false");
        btn.disabled = isBusy;
      });

      const summary = defaultsFooterSummary();
      const shutterFoot = document.getElementById("shutter-footer-summary");
      if (shutterFoot) shutterFoot.textContent = summary;
      const ambigFoot = document.getElementById("ambig-footer-summary");
      if (ambigFoot) ambigFoot.textContent = summary;
      const firstrunFoot = document.getElementById("firstrun-footer-summary");
      if (firstrunFoot) firstrunFoot.textContent = summary;
    }

    function renderPreviewBox(containerId) {
      const box = document.getElementById(containerId);
      if (!box) return;
      if (!previewData) {
        box.classList.add("hidden");
        clearEl(box);
        return;
      }
      box.classList.remove("hidden");
      clearEl(box);

      const head = makeNode("div", "inline-feedback ok",
        "事前確認済み: 最大 " + String(previewData.maxEventCount ?? 0) + " 件（マスク済みサンプル）"
      );
      appendChildSafe(box, head);

      const sampleText = typeof previewData.redactedSample === "string"
        ? previewData.redactedSample
        : Array.isArray(previewData.redactedSample)
          ? previewData.redactedSample.map((x) => typeof x === "string" ? x : JSON.stringify(x)).join("\\n")
          : "(サンプルなし)";
      const pre = makeNode("div", "preview-sample", sampleText);
      appendChildSafe(box, pre);

      const actions = makeNode("div", "preview-actions");
      const applyBtn = makeNode("button", "btn-sm emerald", "過去分を含める設定を適用");
      if (applyBtn) {
        applyBtn.type = "button";
        applyBtn.setAttribute("data-apply-preview", "true");
        appendChildSafe(actions, applyBtn);
      }
      const cancelBtn = makeNode("button", "btn-sm", "キャンセル");
      if (cancelBtn) {
        cancelBtn.type = "button";
        cancelBtn.setAttribute("data-cancel-preview", "true");
        appendChildSafe(actions, cancelBtn);
      }
      appendChildSafe(box, actions);
    }

    function renderTunnelErrorBox() {
      const box = document.getElementById("state-tunnel-error");
      if (!box) return;
      if (!lastFailedStart) {
        box.classList.add("hidden");
        return;
      }
      box.classList.remove("hidden");
      const titleEl = document.getElementById("tunnel-error-title");
      const subEl = document.getElementById("tunnel-error-sub");
      const retryBtn = document.getElementById("btn-retry-start");
      if (titleEl) {
        titleEl.textContent = lastFailedStart.isTunnel
          ? "⚠ トンネル接続に失敗しました"
          : "⚠ 共有の開始に失敗しました";
      }
      if (subEl) {
        subEl.textContent = lastFailedStart.message || "ネットワークまたはトンネルの状態を確認してリトライしてください。既存のライブ共有は維持されます。";
      }
      if (retryBtn) {
        retryBtn.disabled = isBusy;
        retryBtn.textContent = isBusy && busyTargetKey === "retry" ? (busyActionLabel || "再試行中...") : "リトライ";
      }
    }

    function renderClipboardRecoveryBox() {
      const box = document.getElementById("clipboard-recovery-box");
      if (!box) return;
      if (!activeShare || !clipboardRecoveryNeeded) {
        box.classList.add("hidden");
        return;
      }
      box.classList.remove("hidden");
      const urlEl = document.getElementById("recovery-share-url");
      const copyBtn = document.getElementById("btn-recovery-copy");
      if (urlEl) urlEl.textContent = activeShare.shareUrl || activeShare.localUrl || "";
      if (copyBtn) {
        copyBtn.disabled = isBusy;
        copyBtn.textContent = activeShare.tunnelActive && activeShare.discordShareText
          ? "Discord用コピー"
          : "URLコピー";
      }
    }

    function renderKnockStrip() {
      const strip = document.getElementById("knock-strip");
      const listEl = document.getElementById("knock-list");
      const countEl = document.getElementById("knock-count-label");
      if (!strip || !listEl) return;

      const knocks = Array.isArray(pendingKnocks) ? pendingKnocks : [];
      if (!activeShare || knocks.length === 0) {
        strip.classList.add("hidden");
        clearEl(listEl);
        return;
      }

      strip.classList.remove("hidden");
      if (countEl) {
        const sidText = activeShare.shareId ? " · " + String(activeShare.shareId) : "";
        countEl.textContent = "🔔 参加リクエスト (" + knocks.length + "件" + sidText + ")";
      }

      clearEl(listEl);
      for (let i = 0; i < knocks.length; i += 1) {
        const k = knocks[i];
        if (!k || typeof k !== "object") continue;
        const guestId = String(k.id || k.guestId || "");
        const guestName = String(k.name || k.displayName || "ゲスト");

        const row = makeNode("div", "knock-row");
        const who = makeNode("div", "knock-who", "「" + guestName + "」(自己申告) がノック中");
        const actions = makeNode("div", "knock-actions");

        const approveBtn = makeNode("button", "btn-sm emerald", "許可");
        if (approveBtn) {
          approveBtn.type = "button";
          approveBtn.setAttribute("data-knock-approve", guestId);
          if (activeShare.shareId) approveBtn.setAttribute("data-share-id", String(activeShare.shareId));
          approveBtn.disabled = isBusy;
          appendChildSafe(actions, approveBtn);
        }

        const denyBtn = makeNode("button", "btn-sm red-soft", "拒否");
        if (denyBtn) {
          denyBtn.type = "button";
          denyBtn.setAttribute("data-knock-deny", guestId);
          if (activeShare.shareId) denyBtn.setAttribute("data-share-id", String(activeShare.shareId));
          denyBtn.disabled = isBusy;
          appendChildSafe(actions, denyBtn);
        }

        appendChildSafe(row, who);
        appendChildSafe(row, actions);
        appendChildSafe(listEl, row);
      }
    }

    function renderActiveShare() {
      const section = document.getElementById("state-live-pill");
      if (!section) return;
      if (!activeShare) {
        section.classList.add("hidden");
        renderClipboardRecoveryBox();
        renderKnockStrip();
        return;
      }

      section.classList.remove("hidden");

      const titleEl = document.getElementById("active-title");
      const maskedEl = document.getElementById("active-masked-count");
      const agentEl = document.getElementById("active-agent");
      const remEl = document.getElementById("active-remaining");
      const transportEl = document.getElementById("active-transport");
      const freshnessEl = document.getElementById("active-freshness");
      const shareIdEl = document.getElementById("active-share-id");
      const ingestEl = document.getElementById("active-ingest-note");
      const hostLink = document.getElementById("link-host-ui");
      const guestLink = document.getElementById("link-guest-ui");
      const driftEl = document.getElementById("drift-warning-pill");
      const driftDetailEl = document.getElementById("drift-warning-detail");
      const stopBtn = document.getElementById("btn-stop-share");
      const copyBtn = document.getElementById("btn-pill-copy");
      const liveDrawer = document.getElementById("live-adjust-drawer");

      if (titleEl) titleEl.textContent = activeShare.title || workspaceName || "ライブ共有中";
      if (maskedEl) {
        const count = Number(
          activeShare.maskedCount ?? activeShare.redactedCount ?? activeShare.redactionCount ?? 0,
        );
        const safeCount = Number.isFinite(count) && count >= 0 ? Math.floor(count) : 0;
        maskedEl.textContent = "🛡 " + safeCount + "件マスク";
      }
      if (agentEl) {
        agentEl.textContent = formatAgentLabel(activeShare.agent);
        agentEl.className = "agent-badge " + formatAgentClass(activeShare.agent);
      }
      if (remEl) {
        const rem = formatRemainingTime(activeShare.expiresAt);
        remEl.textContent = rem || "有効";
      }
      if (transportEl) {
        transportEl.textContent = activeShare.tunnelActive ? "🌐 オンライン" : "ローカルのみ";
        transportEl.className = activeShare.tunnelActive ? "chip emerald" : "chip";
      }
      if (freshnessEl) {
        const f = activeShare.freshness && typeof activeShare.freshness === "object" ? activeShare.freshness : null;
        const fLabel = f && typeof f.label === "string" ? f.label.trim() : "";
        if (fLabel) {
          const fMode = typeof f.mode === "string" ? f.mode : "";
          const isLive = fMode === "transcript_live" || fMode === "workspace_live" || fMode === "hybrid_live";
          const isAmber = fMode === "snapshot_push" || fMode === "demo";
          freshnessEl.textContent = fLabel;
          freshnessEl.className = isLive ? "chip emerald" : isAmber ? "chip amber" : "chip";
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
          freshnessEl.className = "chip hidden";
        }
      }
      if (shareIdEl) {
        if (activeShare.shareId) {
          shareIdEl.textContent = "shareId: " + String(activeShare.shareId);
          shareIdEl.classList.remove("hidden");
        } else {
          shareIdEl.textContent = "";
          shareIdEl.classList.add("hidden");
        }
      }

      if (driftEl) {
        const reason = typeof activeShare.pauseReason === "string"
          ? activeShare.pauseReason
          : (activeShare.paused ? "source_lost" : "");
        if (reason) {
          driftEl.classList.remove("hidden");
          if (driftDetailEl) {
            driftDetailEl.textContent = reason === "workspace_drift"
              ? "ワークスペース外のパスを検知したため配信を一時停止しました（workspace_drift）"
              : reason === "line_too_long"
                ? "上限を超える巨大なログ行を検知したため安全のため配信を一時停止しました（line_too_long）"
                : "監視対象ファイルの変更または消失を検知したため配信を一時停止しました（" + reason + "）";
          }
        } else {
          driftEl.classList.add("hidden");
        }
      }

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

      if (stopBtn) {
        stopBtn.disabled = isBusy;
        stopBtn.textContent = isBusy && busyTargetKey === "stop" ? (busyActionLabel || "停止中...") : "■ 停止";
      }
      if (copyBtn) {
        copyBtn.disabled = isBusy;
      }
      if (liveDrawer) {
        liveDrawer.classList.toggle("hidden", !liveAdjustOpen);
      }

      setLinkSafe(hostLink, activeShare.hostUiUrl);
      setLinkSafe(guestLink, activeShare.shareUrl || activeShare.localUrl);

      renderClipboardRecoveryBox();
      renderKnockStrip();
      renderPreviewBox("live-preview-box");
    }

    function buildCandidateButton(s, isSelected) {
      const key = sessionKey(s);
      const btn = makeNode("button", isSelected ? "candidate-item selected" : "candidate-item");
      if (!btn) return null;
      btn.type = "button";
      btn.setAttribute("data-select-candidate", key);
      btn.setAttribute("aria-pressed", isSelected ? "true" : "false");

      const radio = makeNode("span", "radio-dot");
      const main = makeNode("div", "cand-main");
      const top = makeNode("div", "cand-top");

      const leftTop = makeNode("span", "target-title-wrap");
      appendChildSafe(leftTop, makeNode("span", "agent-badge " + formatAgentClass(s.agent), formatAgentLabel(s.agent)));
      appendChildSafe(leftTop, makeNode("span", "", s.title || "(無題のセッション)"));
      const sid = shortPinLabel(s);
      if (sid) appendChildSafe(leftTop, makeNode("span", "mono", sid));
      appendChildSafe(top, leftTop);

      const ago = formatUpdatedAgo(s.updatedAt);
      if (ago) appendChildSafe(top, makeNode("span", "chip emerald", ago));

      const sub = makeNode("div", "cand-sub");
      if (s.branch) appendChildSafe(sub, makeNode("span", "", s.branch));
      if (typeof s.changedFilesCount === "number") {
        appendChildSafe(sub, makeNode("span", "", "変更 " + s.changedFilesCount + " files"));
      }
      if (s.workspaceHint && !s.matchesWorkspace) {
        appendChildSafe(sub, makeNode("span", "", s.workspaceHint));
      }

      appendChildSafe(main, top);
      appendChildSafe(main, sub);
      appendChildSafe(btn, radio);
      appendChildSafe(btn, main);
      return btn;
    }

    function renderShutterState(matched) {
      const card = document.getElementById("pinned-target-card");
      const titleEl = document.getElementById("pinned-title");
      const agentEl = document.getElementById("pinned-agent");
      const agoEl = document.getElementById("pinned-updated-ago");
      const metaEl = document.getElementById("pinned-meta");
      const pinIdEl = document.getElementById("pinned-id-label");
      const altBtn = document.getElementById("btn-toggle-alt-candidates");
      const altList = document.getElementById("alt-candidates-list");
      const ctaBtn = document.getElementById("btn-shutter-start");
      const adjustDrawer = document.getElementById("shutter-adjust-drawer");

      const target = pinnedSessionObj;
      if (card) card.classList.toggle("stale", pinnedSessionStale);
      if (titleEl) titleEl.textContent = (target && target.title) || workspaceName;
      if (agentEl && target) {
        agentEl.textContent = formatAgentLabel(target.agent);
        agentEl.className = "agent-badge " + formatAgentClass(target.agent);
      }
      if (agoEl && target) {
        agoEl.textContent = pinnedSessionStale
          ? "対象が更新一覧から消失"
          : (formatUpdatedAgo(target.updatedAt) || "検出済み");
        agoEl.className = pinnedSessionStale ? "chip amber" : "chip emerald";
      }
      if (metaEl && target) {
        const parts = [];
        if (workspacePathHint) parts.push(workspacePathHint);
        else parts.push(workspaceName);
        if (target.branch) parts.push(target.branch);
        if (typeof target.changedFilesCount === "number") parts.push("編集 " + target.changedFilesCount + " files");
        metaEl.textContent = parts.join(" · ");
      }
      if (pinIdEl && target) {
        pinIdEl.textContent = shortPinLabel(target) || "pinned";
      }

      const otherCount = matched.filter((s) => sessionKey(s) !== pinnedSessionKey).length;
      if (altBtn) {
        if (otherCount > 0) {
          altBtn.textContent = "他候補 +" + otherCount;
          altBtn.classList.remove("hidden");
        } else {
          altBtn.classList.add("hidden");
          altCandidatesOpen = false;
        }
      }
      if (altList) {
        if (altCandidatesOpen && otherCount > 0) {
          altList.classList.remove("hidden");
          clearEl(altList);
          for (let i = 0; i < matched.length; i += 1) {
            const s = matched[i];
            const k = sessionKey(s);
            const node = buildCandidateButton(s, k === pinnedSessionKey);
            appendChildSafe(altList, node);
          }
        } else {
          altList.classList.add("hidden");
          clearEl(altList);
        }
      }

      if (ctaBtn) {
        const useOnline = Boolean(selectedOptions.online && tunnelAvailable);
        ctaBtn.classList.toggle("local-mode", !useOnline);
        ctaBtn.disabled = isBusy || !target || pinnedSessionStale;
        if (isBusy && busyTargetKey === "shutter") {
          ctaBtn.textContent = busyActionLabel || "起動中...";
        } else if (pinnedSessionStale) {
          ctaBtn.textContent = "対象が変更されました — 候補を選び直してください";
        } else {
          ctaBtn.textContent = primaryCtaText();
        }
      }

      if (adjustDrawer) {
        adjustDrawer.classList.toggle("hidden", !shutterAdjustOpen);
      }
      renderPreviewBox("shutter-preview-box");
    }

    function renderAmbiguousState(matched) {
      const listEl = document.getElementById("ambiguous-candidates-list");
      const bannerEl = document.getElementById("ambiguous-banner-text");
      const ctaBtn = document.getElementById("btn-ambiguous-start");
      const nonceBoxEl = document.getElementById("nonce-box");
      const nonceBtnEl = document.getElementById("btn-nonce-bind");
      const nonceCmdEl = document.getElementById("nonce-cmd-text");
      const nonceWaitEl = document.getElementById("nonce-wait-badge");
      const nonceStatusEl = document.getElementById("nonce-status-text");
      const canNonceBind = Boolean(sessionsAmbiguous && !sessionsTruncated && ambiguousPins.length >= 2);

      if (bannerEl) {
        bannerEl.textContent = sessionsTruncated
          ? "⚠ セッション探索が上限に達したため自動選択を保留しました — 対象を選んでください"
          : ("⚠ 同じリポジトリで " + matched.length + " 件が直近更新 — 対象を選んでください");
      }
      if (listEl) {
        clearEl(listEl);
        for (let i = 0; i < matched.length; i += 1) {
          const s = matched[i];
          const k = sessionKey(s);
          const node = buildCandidateButton(s, Boolean(explicitlySelectedKey && k === explicitlySelectedKey));
          appendChildSafe(listEl, node);
        }
      }
      if (nonceBoxEl) {
        nonceBoxEl.classList.toggle("hidden", !canNonceBind);
      }
      if (nonceBtnEl) {
        nonceBtnEl.disabled = !canNonceBind || isBusy;
      }
      if (nonceCmdEl) {
        nonceCmdEl.textContent = activeNonceCommand || "echo pf-bind-...";
      }
      if (nonceWaitEl) {
        const waitingForNonce = Boolean(canNonceBind && activeNonce && (noncePollTimer !== null || noncePollInFlightGen === bindGeneration));
        nonceWaitEl.classList.toggle("hidden", !waitingForNonce);
      }
      if (nonceStatusEl) {
        nonceStatusEl.textContent = nonceStatusText || "対象エージェントで 1回実行すると自動で特定されます";
      }

      if (ctaBtn) {
        const hasChoice = Boolean(explicitlySelectedKey && pinnedSessionObj && !pinnedSessionStale);
        const useOnline = Boolean(selectedOptions.online && tunnelAvailable);
        ctaBtn.classList.toggle("local-mode", hasChoice && !useOnline);
        ctaBtn.disabled = isBusy || !hasChoice;
        if (isBusy && busyTargetKey === "shutter") {
          ctaBtn.textContent = busyActionLabel || "起動中...";
        } else if (!hasChoice) {
          ctaBtn.textContent = "対象を選ぶと共有ボタンが有効になります";
        } else {
          ctaBtn.textContent = primaryCtaText();
        }
      }
      renderPreviewBox("shutter-preview-box");
    }

    function renderConsentsSection() {
      const listEl = document.getElementById("consents-list");
      const sugEl = document.getElementById("consent-suggestions");
      if (listEl) {
        clearEl(listEl);
        for (let i = 0; i < consentsList.length; i += 1) {
          const c = consentsList[i];
          if (!c || typeof c !== "object") continue;
          const row = makeNode("div", "consent-item");
          const pathSpan = makeNode("span", "consent-path", String(c.path || c.directoryPath || ""));
          if (pathSpan) pathSpan.title = String(c.path || c.directoryPath || "");
          const revokeBtn = makeNode("button", "btn-sm red-soft", "解除");
          if (revokeBtn) {
            revokeBtn.type = "button";
            revokeBtn.setAttribute("data-revoke-consent", String(c.id || ""));
            revokeBtn.disabled = isBusy;
          }
          appendChildSafe(row, pathSpan);
          appendChildSafe(row, revokeBtn);
          appendChildSafe(listEl, row);
        }
      }
      if (sugEl) {
        clearEl(sugEl);
        for (let i = 0; i < consentSuggestions.length; i += 1) {
          const s = consentSuggestions[i];
          const pathVal = typeof s === "string" ? s : (s && typeof s.path === "string" ? s.path : "");
          if (!pathVal) continue;
          const row = makeNode("div", "consent-item");
          const pathSpan = makeNode("span", "consent-path", pathVal);
          if (pathSpan) pathSpan.title = pathVal;
          const allowBtn = makeNode("button", "btn-sm blue-soft", "許可");
          if (allowBtn) {
            allowBtn.type = "button";
            allowBtn.setAttribute("data-grant-consent-path", pathVal);
            allowBtn.disabled = isBusy;
          }
          appendChildSafe(row, pathSpan);
          appendChildSafe(row, allowBtn);
          appendChildSafe(sugEl, row);
        }
      }
    }

    function renderOtherSessions(others) {
      const details = document.getElementById("other-sessions-details");
      const countEl = document.getElementById("other-sessions-count");
      const listEl = document.getElementById("other-sessions-list");
      if (!details || !countEl || !listEl) return;

      countEl.textContent = String(others.length);
      if (others.length === 0 || activeShare || authState !== "ready") {
        details.classList.add("hidden");
        clearEl(listEl);
        return;
      }

      details.classList.remove("hidden");
      clearEl(listEl);
      for (let i = 0; i < others.length; i += 1) {
        const s = others[i];
        const k = sessionKey(s);
        const node = buildCandidateButton(s, k === pinnedSessionKey);
        appendChildSafe(listEl, node);
      }
    }

    function renderAll() {
      const reauthEl = document.getElementById("state-reauth");
      const loadingEl = document.getElementById("state-loading");
      const shutterEl = document.getElementById("state-shutter");
      const ambigEl = document.getElementById("state-ambiguous");
      const firstrunEl = document.getElementById("state-firstrun");
      const liveEl = document.getElementById("state-live-pill");
      const pasteEl = document.getElementById("paste-path-panel");
      const shutterDrawerEl = document.getElementById("shutter-adjust-drawer");
      const refreshBtn = document.getElementById("btn-refresh");
      const pasteToggleBtn = document.getElementById("btn-toggle-paste-path");

      if (pasteEl) pasteEl.classList.toggle("hidden", !pastePathOpen || authState !== "ready");
      if (refreshBtn) refreshBtn.disabled = isBusy || authState !== "ready";
      if (pasteToggleBtn) pasteToggleBtn.disabled = isBusy || authState !== "ready";

      if (authState === "reauth_needed") {
        if (reauthEl) reauthEl.classList.remove("hidden");
        if (loadingEl) loadingEl.classList.add("hidden");
        if (shutterEl) shutterEl.classList.add("hidden");
        if (ambigEl) ambigEl.classList.add("hidden");
        if (firstrunEl) firstrunEl.classList.add("hidden");
        if (liveEl) liveEl.classList.add("hidden");
        if (shutterDrawerEl) shutterDrawerEl.classList.add("hidden");
        renderTunnelErrorBox();
        renderOtherSessions([]);
        return;
      }

      if (reauthEl) reauthEl.classList.add("hidden");

      if (authState === "bootstrapping") {
        if (loadingEl) loadingEl.classList.remove("hidden");
        if (shutterEl) shutterEl.classList.add("hidden");
        if (ambigEl) ambigEl.classList.add("hidden");
        if (firstrunEl) firstrunEl.classList.add("hidden");
        if (liveEl) liveEl.classList.add("hidden");
        if (shutterDrawerEl) shutterDrawerEl.classList.add("hidden");
        renderOtherSessions([]);
        return;
      }

      renderTunnelErrorBox();

      const matched = [];
      const others = [];
      for (let i = 0; i < currentSessions.length; i += 1) {
        const s = currentSessions[i];
        if (!s || !sessionKey(s)) continue;
        if (s.matchesWorkspace) matched.push(s);
        else others.push(s);
      }

      if (activeShare) {
        if (loadingEl) loadingEl.classList.add("hidden");
        if (shutterEl) shutterEl.classList.add("hidden");
        if (ambigEl) ambigEl.classList.add("hidden");
        if (firstrunEl) firstrunEl.classList.add("hidden");
        if (shutterDrawerEl) shutterDrawerEl.classList.add("hidden");
        renderActiveShare();
        syncOptionButtons();
        renderOtherSessions([]);
        return;
      }

      if (liveEl) liveEl.classList.add("hidden");

      if (!sessionsLoaded) {
        if (loadingEl) loadingEl.classList.remove("hidden");
        if (shutterEl) shutterEl.classList.add("hidden");
        if (ambigEl) ambigEl.classList.add("hidden");
        if (firstrunEl) firstrunEl.classList.add("hidden");
        if (shutterDrawerEl) shutterDrawerEl.classList.add("hidden");
        renderOtherSessions([]);
        return;
      }

      if (loadingEl) loadingEl.classList.add("hidden");

      const requiresExplicitChoice = sessionsAmbiguous || (sessionsTruncated && !explicitlySelectedKey);
      if (requiresExplicitChoice && matched.length > 0) {
        if (shutterEl) shutterEl.classList.add("hidden");
        if (firstrunEl) firstrunEl.classList.add("hidden");
        if (ambigEl) ambigEl.classList.remove("hidden");
        renderAmbiguousState(matched);
      } else if (pinnedSessionObj) {
        if (ambigEl) ambigEl.classList.add("hidden");
        if (firstrunEl) firstrunEl.classList.add("hidden");
        if (shutterEl) shutterEl.classList.remove("hidden");
        renderShutterState(matched);
      } else {
        if (ambigEl) ambigEl.classList.add("hidden");
        if (shutterEl) shutterEl.classList.add("hidden");
        if (firstrunEl) firstrunEl.classList.remove("hidden");
        renderConsentsSection();
      }

      if (shutterDrawerEl) {
        shutterDrawerEl.classList.toggle("hidden", !shutterAdjustOpen);
      }

      syncOptionButtons();
      renderOtherSessions(others);

      document.querySelectorAll("[data-start-mode]").forEach((btn) => {
        btn.disabled = isBusy;
      });
    }

    function reconcilePinnedSelection(data) {
      const list = Array.isArray(data && data.sessions) ? data.sessions : [];
      currentSessions = list;
      currentSnapshotId = data && typeof data.snapshotId === "string" ? data.snapshotId : "";
      sessionsAmbiguous = Boolean(data && data.ambiguous);
      sessionsTruncated = Boolean(data && data.truncated);
      ambiguousPins = Array.isArray(data && data.ambiguousPins) ? data.ambiguousPins : [];
      sessionsLoaded = true;
      if (
        (!sessionsAmbiguous || sessionsTruncated || ambiguousPins.length < 2) &&
        (activeNonce || noncePollTimer !== null || noncePollAbort)
      ) {
        stopNoncePolling();
      }

      const byKey = new Map();
      const byPin = new Map();
      const matched = [];
      for (let i = 0; i < list.length; i += 1) {
        const s = list[i];
        const k = sessionKey(s);
        if (!k) continue;
        byKey.set(k, s);
        if (typeof s.pin === "string" && s.pin) {
          byPin.set(s.pin, s);
        }
        if (s.matchesWorkspace) matched.push(s);
      }

      // NEVER silently retarget or adopt a different inode on background refresh (H6).
      // Match strictly by exact verified pin first, or by verified server identityHash (which binds dev+ino+workspace).
      // Never accept an unpinned s.id match as an exact pin match.
      if (pinnedSessionKey) {
        const pinnedPin =
          pinnedSessionObj && typeof pinnedSessionObj.pin === "string" && pinnedSessionObj.pin
            ? pinnedSessionObj.pin
            : "";
        if (pinnedPin && byPin.has(pinnedPin)) {
          pinnedSessionObj = byPin.get(pinnedPin);
          pinnedSessionStale = false;
          return;
        }
        const pinnedIdent =
          pinnedSessionObj && typeof pinnedSessionObj.identityHash === "string"
            ? pinnedSessionObj.identityHash
            : "";
        if (pinnedIdent) {
          let sameInode = null;
          for (let i = 0; i < list.length; i += 1) {
            if (list[i] && list[i].identityHash === pinnedIdent) {
              sameInode = list[i];
              break;
            }
          }
          if (sameInode) {
            // Adopt the refreshed server pin for the verified same inode (dev+ino+workspace).
            const prevKey = pinnedSessionKey;
            const nextKey = sessionKey(sameInode);
            const nextPin = typeof sameInode.pin === "string" ? sameInode.pin : "";
            pinnedSessionObj = sameInode;
            if (nextKey) {
              pinnedSessionKey = nextKey;
              if (explicitlySelectedKey && explicitlySelectedKey === prevKey) {
                explicitlySelectedKey = nextKey;
              }
            }
            if (nextPin !== pinnedPin) {
              invalidateHistoryPreview();
            }
            pinnedSessionStale = false;
            return;
          }
        }
        if (pinnedSessionObj && pinnedSessionObj._manualResolved) {
          // Keep explicitly resolved local path pinned
          pinnedSessionStale = false;
        } else {
          pinnedSessionStale = true;
        }
        return;
      }

      // If ambiguous or truncated, do NOT auto-pin (Enter and CTA stay locked until user chooses)
      if (sessionsAmbiguous || sessionsTruncated) {
        return;
      }

      // Initial pin when nothing is pinned yet
      if (data && typeof data.focus === "string" && data.focus && byKey.has(data.focus)) {
        pinnedSessionKey = data.focus;
        pinnedSessionObj = byKey.get(data.focus);
        pinnedSessionStale = false;
      } else if (data && data.focus === null) {
        return;
      } else if (matched.length > 0) {
        pinnedSessionKey = sessionKey(matched[0]);
        pinnedSessionObj = matched[0];
        pinnedSessionStale = false;
      }
    }

    function selectCandidateExplicitly(key) {
      if (!key) return;
      let found = null;
      for (let i = 0; i < currentSessions.length; i += 1) {
        if (sessionKey(currentSessions[i]) === key) {
          found = currentSessions[i];
          break;
        }
      }
      if (!found && pinnedSessionObj && sessionKey(pinnedSessionObj) === key) {
        found = pinnedSessionObj;
      }
      if (!found) return;
      stopNoncePolling();
      invalidateHistoryPreview();
      pinnedSessionKey = key;
      explicitlySelectedKey = key;
      pinnedSessionObj = found;
      pinnedSessionStale = false;
      altCandidatesOpen = false;
      renderAll();
    }

    function findSessionByExactPin(pin, identityHash) {
      if (!pin) return null;
      for (let i = 0; i < currentSessions.length; i += 1) {
        const s = currentSessions[i];
        if (s && typeof s.pin === "string" && s.pin === pin) {
          if (
            identityHash &&
            typeof s.identityHash === "string" &&
            s.identityHash &&
            s.identityHash !== identityHash
          ) {
            continue;
          }
          return s;
        }
      }
      return null;
    }

    function findSessionByPinOrIdentity(pin, identityHash) {
      const exact = findSessionByExactPin(pin, identityHash);
      if (exact) return exact;
      if (identityHash) {
        for (let i = 0; i < currentSessions.length; i += 1) {
          const s = currentSessions[i];
          if (s && typeof s.identityHash === "string" && s.identityHash === identityHash) {
            return s;
          }
        }
      }
      return null;
    }

    async function maybeRefreshBearer() {
      if (!bootstrapMode || !sessionBearer || authState !== "ready" || isBusy) return;
      if (bearerExpiresAt > 0 && Date.now() < bearerExpiresAt - 120000) return;
      if (bearerRefreshPromise) {
        await bearerRefreshPromise;
        return;
      }
      const sentBearer = sessionBearer;
      const sentGen = bearerGeneration;
      const refreshTimeout = createBearerRefreshTimeout(BEARER_REFRESH_TIMEOUT_MS);
      let run = null;
      run = (async () => {
        try {
          const fetchOpts = {
            method: "POST",
            headers: authHeaders(true),
            body: JSON.stringify({}),
          };
          if (refreshTimeout.signal) {
            fetchOpts.signal = refreshTimeout.signal;
          }
          const res = await refreshTimeout.race(fetch("/api/launcher/refresh", fetchOpts));
          if (res && res.status === 401) {
            if (authState === "ready" && bearerGeneration === sentGen && sessionBearer === sentBearer) {
              enterReauthState();
            }
            return;
          }
          if (!res || !res.ok) return;
          const data = await refreshTimeout.race(res.json());
          if (authState !== "ready" || bearerGeneration !== sentGen || sessionBearer !== sentBearer) return;
          if (data && typeof data.sessionBearer === "string" && data.sessionBearer.trim()) {
            sessionBearer = data.sessionBearer.trim();
            bearerGeneration += 1;
          }
          if (data && typeof data.expiresAt === "number") {
            bearerExpiresAt = data.expiresAt;
          }
        } catch {
          // Keep current bearer until next poll or subsequent 401 triggers reauth
        } finally {
          refreshTimeout.cleanup();
          if (bearerRefreshAbort === refreshTimeout) {
            bearerRefreshAbort = null;
          }
          if (bearerRefreshPromise === run) {
            bearerRefreshPromise = null;
          }
        }
      })();
      bearerRefreshAbort = refreshTimeout;
      bearerRefreshPromise = run;
      try {
        await run;
      } finally {
        refreshTimeout.cleanup();
        if (bearerRefreshAbort === refreshTimeout) {
          bearerRefreshAbort = null;
        }
        if (bearerRefreshPromise === run) {
          bearerRefreshPromise = null;
        }
      }
    }

    async function fetchActiveShare() {
      if (authState !== "ready") return false;
      const reqSeq = invalidateActiveShareReads("Superseded by newer active share read");
      const reqTimeout = createRequestTimeout(LAUNCHER_READ_TIMEOUT_MS, "Active share fetch");
      activeReadTimeouts.add(reqTimeout);
      activeShareReadTimeouts.add(reqTimeout);
      try {
        const fetchOpts = reqTimeout.signal ? { signal: reqTimeout.signal } : {};
        const isCurrentRead = () =>
          authState === "ready" && !reqTimeout.isAborted() && reqSeq === activeShareRequestSeq;
        const res = await reqTimeout.race(
          authenticatedFetch("/api/launcher/active", fetchOpts, false, isCurrentRead),
        );
        if (!res || authState !== "ready" || reqTimeout.isAborted() || reqSeq !== activeShareRequestSeq) return false;
        if (!res.ok) return false;
        const data = await reqTimeout.race(res.json());
        if (authState !== "ready" || reqTimeout.isAborted() || reqSeq !== activeShareRequestSeq) return false;
        activeShare = data && data.active && data.share ? data.share : null;
        pendingKnocks = Array.isArray(data && data.pendingKnocks)
          ? data.pendingKnocks
          : (activeShare && Array.isArray(activeShare.pendingKnocks) ? activeShare.pendingKnocks : []);
        if (!activeShare) {
          clipboardRecoveryNeeded = false;
          if (!selectedOptions.ttl) {
            selectedOptions.ttl = "4h";
          }
        }
        renderAll();
        return true;
      } catch {
        return false;
      } finally {
        activeShareReadTimeouts.delete(reqTimeout);
        activeReadTimeouts.delete(reqTimeout);
        reqTimeout.cleanup();
      }
    }

    async function fetchSessions() {
      if (authState !== "ready") return false;
      const reqSeq = invalidateSessionReads("Superseded by newer sessions read");
      const reqTimeout = createRequestTimeout(LAUNCHER_READ_TIMEOUT_MS, "Sessions fetch");
      activeReadTimeouts.add(reqTimeout);
      sessionsReadTimeouts.add(reqTimeout);
      const entry = { seq: reqSeq, promise: null };
      activeSessionsFetch = entry;
      const run = (async () => {
        let ok = false;
        try {
          const fetchOpts = reqTimeout.signal ? { signal: reqTimeout.signal } : {};
          const isCurrentRead = () =>
            authState === "ready" && !reqTimeout.isAborted() && reqSeq === sessionsRequestSeq;
          const res = await reqTimeout.race(
            authenticatedFetch("/api/launcher/sessions", fetchOpts, false, isCurrentRead),
          );
          if (!res || authState !== "ready" || reqTimeout.isAborted() || reqSeq !== sessionsRequestSeq) return false;
          if (!res.ok) {
            showBanner("セッション一覧の取得に失敗しました (" + res.status + ")", "error");
            return false;
          }
          const data = await reqTimeout.race(res.json());
          if (authState !== "ready" || reqTimeout.isAborted() || reqSeq !== sessionsRequestSeq) return false;
          reconcilePinnedSelection(data);
          renderAll();
          ok = true;
          return true;
        } catch {
          if (authState === "ready" && reqSeq === sessionsRequestSeq && (!reqTimeout.isAborted() || reqTimeout.isTimedOut())) {
            showBanner("ローカルサーバーに接続できませんでした", "error");
          }
          return false;
        } finally {
          sessionsReadTimeouts.delete(reqTimeout);
          activeReadTimeouts.delete(reqTimeout);
          reqTimeout.cleanup();
          if (reqSeq >= lastCompletedSessionsSeq && (ok || reqSeq === sessionsRequestSeq)) {
            lastCompletedSessionsSeq = reqSeq;
            lastCompletedSessionsOk = ok;
          }
          if (activeSessionsFetch === entry) {
            activeSessionsFetch = null;
          }
        }
      })();
      entry.promise = run;
      return run;
    }

    async function refreshSessionsForBind(expectedBindGen) {
      if (authState !== "ready" || bindGeneration !== expectedBindGen) return false;
      const minSeq = sessionsRequestSeq + 1;
      let ok = await fetchSessions();
      while (authState === "ready" && bindGeneration === expectedBindGen) {
        if (ok) return true;
        const current = activeSessionsFetch;
        if (current && current.seq >= minSeq && current.promise) {
          ok = await current.promise;
          continue;
        }
        if (lastCompletedSessionsSeq >= minSeq && lastCompletedSessionsSeq === sessionsRequestSeq) {
          return lastCompletedSessionsOk;
        }
        return false;
      }
      return false;
    }

    async function fetchConsents() {
      if (authState !== "ready") return false;
      const reqSeq = invalidateConsentReads("Superseded by newer consents read");
      const reqTimeout = createRequestTimeout(LAUNCHER_READ_TIMEOUT_MS, "Consents fetch");
      activeReadTimeouts.add(reqTimeout);
      consentsReadTimeouts.add(reqTimeout);
      try {
        const fetchOpts = reqTimeout.signal ? { signal: reqTimeout.signal } : {};
        const isCurrentRead = () =>
          authState === "ready" && !reqTimeout.isAborted() && reqSeq === consentsRequestSeq;
        const res = await reqTimeout.race(
          authenticatedFetch("/api/launcher/consents", fetchOpts, false, isCurrentRead),
        );
        if (!res || authState !== "ready" || reqTimeout.isAborted() || reqSeq !== consentsRequestSeq) return false;
        if (!res.ok) return false;
        const data = await reqTimeout.race(res.json());
        if (authState !== "ready" || reqTimeout.isAborted() || reqSeq !== consentsRequestSeq) return false;
        consentsList = Array.isArray(data && data.consents) ? data.consents : [];
        consentSuggestions = Array.isArray(data && data.suggestions) ? data.suggestions : [];
        renderConsentsSection();
        return true;
      } catch {
        return false;
      } finally {
        consentsReadTimeouts.delete(reqTimeout);
        activeReadTimeouts.delete(reqTimeout);
        reqTimeout.cleanup();
      }
    }

    async function refreshAll() {
      if (authState !== "ready") return;
      await Promise.all([fetchActiveShare(), fetchSessions(), fetchConsents()]);
    }

    function buildDiscoveredTarget(session) {
      const target = { kind: "discovered" };
      if (session && typeof session.id === "string" && session.id) target.id = session.id;
      if (session && typeof session.pin === "string" && session.pin) target.pin = session.pin;
      return target;
    }

    function shareCopyPayload(share) {
      if (!share) return "";
      if (share.tunnelActive && typeof share.discordShareText === "string" && share.discordShareText) {
        return share.discordShareText;
      }
      return share.shareUrl || share.localUrl || "";
    }

    async function executeStartRequest(payload, targetKey) {
      if (isBusy || authState !== "ready") return;
      showBanner("");
      const willUseTunnel = Boolean(payload.online && tunnelAvailable);
      isBusy = true;
      invalidateActiveShareReads("Start share started");
      busyActionLabel = willUseTunnel ? "トンネル接続中..." : "起動中...";
      busyTargetKey = targetKey;
      renderAll();

      try {
        const res = await authenticatedFetch("/api/launcher/start", {
          method: "POST",
          body: JSON.stringify(payload),
        }, true);
        if (!res) return;
        let data = null;
        try { data = await res.json(); } catch {}
        const startedShare = data && data.share
          ? data.share
          : (data && (data.shareUrl || data.localUrl) ? data : null);

        if (!res.ok || !startedShare) {
          const msg = (data && data.error) ? String(data.error) : ("共有の開始に失敗しました (" + res.status + ")");
          lastFailedStart = {
            clientRequestId: payload.clientRequestId,
            payload,
            targetKey,
            isTunnel: willUseTunnel,
            message: msg,
          };
          renderAll();
          return;
        }

        stopNoncePolling();
        invalidateActiveShareReads("Start share succeeded");
        lastFailedStart = null;
        activeShare = startedShare;
        pendingKnocks = Array.isArray(data && data.pendingKnocks)
          ? data.pendingKnocks
          : (Array.isArray(startedShare.pendingKnocks) ? startedShare.pendingKnocks : []);

        // Attempt clipboard copy ONLY AFTER start succeeds; NEVER re-call start on copy denial
        const toCopy = shareCopyPayload(activeShare);
        const copied = toCopy ? await copyTextStrict(toCopy) : false;
        clipboardRecoveryNeeded = !copied;

        renderAll();
        if (copied) {
          flashCopySuccess("btn-pill-copy");
        }
        if (window && typeof window.scrollTo === "function") {
          window.scrollTo({ top: 0, behavior: "smooth" });
        }
      } catch {
        lastFailedStart = {
          clientRequestId: payload.clientRequestId,
          payload,
          targetKey,
          isTunnel: willUseTunnel,
          message: "共有の開始中に通信エラーが発生しました",
        };
        renderAll();
      } finally {
        isBusy = false;
        busyActionLabel = "";
        busyTargetKey = "";
        renderAll();
      }
    }

    async function startShare(target, targetKey) {
      const willUseTunnel = Boolean(selectedOptions.online && tunnelAvailable);
      const payload = {
        clientRequestId: generateClientRequestId(),
        target,
        online: willUseTunnel,
        level: selectedOptions.level,
        admissionMode: selectedOptions.admissionMode,
        ttl: selectedOptions.ttl || "4h",
        shareAll: Boolean(selectedOptions.shareAll),
      };
      if (payload.shareAll && approvedPreviewId) {
        payload.previewId = approvedPreviewId;
      }
      await executeStartRequest(payload, targetKey);
    }

    async function retryFailedStart() {
      if (!lastFailedStart || isBusy) return;
      // Reuse the EXACT same clientRequestId without disturbing any active share
      await executeStartRequest(lastFailedStart.payload, "retry");
    }

    function flashCopySuccess(btnId) {
      const btn = document.getElementById(btnId);
      if (!btn) return;
      const original = btnId === "btn-pill-copy" ? "コピー" : btn.textContent;
      btn.textContent = "コピー済";
      if (copyButtonTimer !== null) clearTimeout(copyButtonTimer);
      copyButtonTimer = setTimeout(() => {
        const current = document.getElementById(btnId);
        if (current) current.textContent = original;
        copyButtonTimer = null;
      }, 1800);
    }

    async function copyActiveShareOnly(triggerBtnId) {
      if (!activeShare || isBusy) return;
      const text = shareCopyPayload(activeShare);
      const copied = text ? await copyTextStrict(text) : false;
      if (copied) {
        clipboardRecoveryNeeded = false;
        renderClipboardRecoveryBox();
        flashCopySuccess(triggerBtnId || "btn-pill-copy");
      } else {
        clipboardRecoveryNeeded = true;
        renderClipboardRecoveryBox();
      }
    }

    async function stopShare() {
      if (isBusy || authState !== "ready") return;
      showBanner("");
      isBusy = true;
      invalidateActiveShareReads("Stop share started");
      busyActionLabel = "停止中...";
      busyTargetKey = "stop";
      renderAll();

      try {
        if (!activeShare || !activeShare.shareId) {
          await fetchActiveShare();
          return;
        }
        const stopUrl = "/api/host/shares/" + encodeURIComponent(String(activeShare.shareId)) + "/stop";
        const res = await authenticatedFetch(stopUrl, {
          method: "POST",
          body: JSON.stringify({}),
        }, true);
        if (!res) return;
        if (res.status === 409) {
          showBanner("共有状態が更新されていました。最新の状態を読み込みます。", "info");
          await fetchActiveShare();
          return;
        }
        if (!res.ok) {
          showBanner("共有の停止に失敗しました (" + res.status + ")", "error");
          return;
        }
        invalidateActiveShareReads("Stop share succeeded");
        activeShare = null;
        pendingKnocks = [];
        clipboardRecoveryNeeded = false;
        liveAdjustOpen = false;
        if (!selectedOptions.ttl) {
          selectedOptions.ttl = "4h";
        }
        renderAll();
      } catch {
        showBanner("共有の停止中に通信エラーが発生しました", "error");
      } finally {
        isBusy = false;
        busyActionLabel = "";
        busyTargetKey = "";
        renderAll();
      }
    }

    async function respondToKnock(shareId, guestId, decision) {
      if (isBusy || !guestId || authState !== "ready") return;
      const sid = shareId || (activeShare && activeShare.shareId ? String(activeShare.shareId) : "");
      if (!sid) {
        showBanner("shareId が取得できないためノック操作できません", "error");
        return;
      }
      isBusy = true;
      invalidateActiveShareReads("Knock response started");
      busyActionLabel = "処理中...";
      busyTargetKey = "knock:" + guestId;
      renderAll();
      try {
        const path = "/api/host/shares/" + encodeURIComponent(sid) +
          "/knock/" + encodeURIComponent(guestId) + "/" + decision;
        const res = await authenticatedFetch(path, {
          method: "POST",
          body: JSON.stringify({}),
        }, true);
        if (!res) return;
        if (res.status === 409) {
          showBanner("共有状態が更新されていました。最新状態を再取得します。", "info");
          await fetchActiveShare();
          return;
        }
        if (!res.ok) {
          showBanner("ノックの" + (decision === "approve" ? "許可" : "拒否") + "に失敗しました (" + res.status + ")", "error");
          return;
        }
        invalidateActiveShareReads("Knock response succeeded");
        pendingKnocks = pendingKnocks.filter((k) => String(k.id || k.guestId || "") !== guestId);
        renderAll();
        await fetchActiveShare();
      } catch {
        showBanner("ノック処理中に通信エラーが発生しました", "error");
      } finally {
        isBusy = false;
        busyActionLabel = "";
        busyTargetKey = "";
        renderAll();
      }
    }

    function applyConfirmedLiveOption(kind, body) {
      if (kind === "disclosure" && body && typeof body.level === "string") {
        selectedOptions.level = body.level;
      } else if (kind === "admission" && body && typeof body.mode === "string") {
        selectedOptions.admissionMode = body.mode;
      } else if (kind === "ttl" && body && typeof body.duration === "string") {
        selectedOptions.ttl = body.duration;
      }
    }

    function isLiveShareOptionApplied(
      kind,
      body,
      currentShare,
      expectedShareId,
      prevExpiresAt,
      requestStartedAt,
      reconciledAt,
    ) {
      if (!currentShare || String(currentShare.shareId || "") !== expectedShareId) {
        return false;
      }
      if (kind === "disclosure" && body && typeof body.level === "string") {
        return currentShare.disclosureLevel === body.level;
      }
      if (kind === "admission" && body && typeof body.mode === "string") {
        return currentShare.admissionMode === body.mode;
      }
      if (kind === "ttl") {
        const requestedMs = parseTtlDurationMs(body);
        if (!requestedMs) return false;
        const curExp = parseExpiresAtMs(currentShare.expiresAt);
        if (!Number.isFinite(curExp)) return false;
        const prevExp = parseExpiresAtMs(prevExpiresAt);
        if (Number.isFinite(prevExp) && curExp === prevExp) {
          return false;
        }
        const endMs =
          typeof reconciledAt === "number" && Number.isFinite(reconciledAt)
            ? reconciledAt
            : Date.now();
        const startMs =
          typeof requestStartedAt === "number" && Number.isFinite(requestStartedAt)
            ? Math.min(requestStartedAt, endMs)
            : endMs;
        const toleranceMs = Math.min(
          TTL_RECONCILE_TOLERANCE_MS,
          Math.max(2000, Math.floor(requestedMs * 0.1)),
        );
        const minExpectedExp = startMs + requestedMs - toleranceMs;
        const maxExpectedExp = endMs + requestedMs + toleranceMs;
        return curExp >= minExpectedExp && curExp <= maxExpectedExp;
      }
      return false;
    }

    async function updateLiveShareOption(kind, body) {
      if (!activeShare || !activeShare.shareId || isBusy || authState !== "ready") return;
      const targetShareId = String(activeShare.shareId);
      const prevExpiresAt = activeShare.expiresAt;
      const requestStartedAt = Date.now();
      showBanner("");
      isBusy = true;
      invalidateActiveShareReads("Live share option update started");
      busyActionLabel = "更新中...";
      busyTargetKey = "live-opt";
      renderAll();
      const mutationTimeout = createRequestTimeout(LIVE_ADJUST_TIMEOUT_MS, "Live share option update");
      activeMutationTimeouts.add(mutationTimeout);
      try {
        const url = "/api/host/shares/" + encodeURIComponent(targetShareId) + "/" + kind;
        const fetchOpts = {
          method: "POST",
          body: JSON.stringify(body),
        };
        if (mutationTimeout.signal) {
          fetchOpts.signal = mutationTimeout.signal;
        }
        const isCurrentMutation = () => authState === "ready" && !mutationTimeout.isAborted();
        const res = await mutationTimeout.race(
          authenticatedFetch(url, fetchOpts, true, isCurrentMutation),
        );
        mutationTimeout.cleanup();
        if (!res) return;
        if (res.status === 409) {
          showBanner("共有状態が切り替わりました。最新状態を読み込みます。", "info");
          await fetchActiveShare();
          if (kind === "ttl" && activeShare) {
            selectedOptions.ttl = resolveActiveShareTtlPreset(activeShare);
          }
          return;
        }
        if (!res.ok) {
          showBanner("設定の変更に失敗しました (" + res.status + ")", "error");
          await fetchActiveShare();
          if (kind === "ttl" && activeShare) {
            selectedOptions.ttl = resolveActiveShareTtlPreset(activeShare);
          }
          return;
        }
        applyConfirmedLiveOption(kind, body);
        await fetchActiveShare();
      } catch {
        mutationTimeout.cleanup();
        if (authState !== "ready") return;
        const timedOut = mutationTimeout.isTimedOut();
        const reconciled = await fetchActiveShare();
        const reconciledAt = Date.now();
        if (authState !== "ready") return;
        if (reconciled) {
          if (!activeShare || String(activeShare.shareId || "") !== targetShareId) {
            showBanner("共有状態が切り替わりました。最新の状態を表示しています。", "info");
          } else if (
            isLiveShareOptionApplied(
              kind,
              body,
              activeShare,
              targetShareId,
              prevExpiresAt,
              requestStartedAt,
              reconciledAt,
            )
          ) {
            applyConfirmedLiveOption(kind, body);
            showBanner(
              timedOut
                ? "応答はタイムアウトしましたが、サーバー側で設定変更が反映されていました。"
                : "通信が中断しましたが、サーバー側で設定変更が反映されていました。",
              "info",
            );
          } else {
            if (kind === "ttl" && activeShare) {
              selectedOptions.ttl = resolveActiveShareTtlPreset(activeShare, reconciledAt);
            }
            showBanner(
              timedOut
                ? "設定変更の応答がタイムアウトしました。現在の共有状態を再取得しました。"
                : "設定の変更中に通信エラーが発生しました。現在の共有状態を再取得しました。",
              "error",
            );
          }
        } else {
          showBanner(
            timedOut
              ? "設定変更の応答がタイムアウトしました。最新の共有状態を確認できませんでした。"
              : "設定の変更中に通信エラーが発生しました",
            "error",
          );
        }
      } finally {
        activeMutationTimeouts.delete(mutationTimeout);
        mutationTimeout.cleanup();
        isBusy = false;
        busyActionLabel = "";
        busyTargetKey = "";
        renderAll();
      }
    }

    async function requestHistoryPreview() {
      if (isBusy || authState !== "ready") return;
      const reqGen = previewGeneration;
      const target = pinnedSessionObj;
      const body = {
        disclosure: selectedOptions.level,
      };
      if (target && target.pin) body.pin = target.pin;
      if (target && target.id) body.id = target.id;
      if (activeShare && activeShare.shareId) body.shareId = activeShare.shareId;

      isBusy = true;
      busyActionLabel = "確認中...";
      busyTargetKey = "preview";
      renderAll();
      try {
        const res = await authenticatedFetch("/api/launcher/preview", {
          method: "POST",
          body: JSON.stringify(body),
        }, true, () => authState === "ready" && previewGeneration === reqGen);
        if (!res || previewGeneration !== reqGen || authState !== "ready") return;
        let data = null;
        try { data = await res.json(); } catch {}
        if (previewGeneration !== reqGen || authState !== "ready") return;
        if (!res.ok || !data || !data.previewId) {
          showBanner((data && data.error) ? String(data.error) : "過去分の事前確認に失敗しました", "error");
          return;
        }
        previewData = data;
        approvedPreviewId = String(data.previewId);
        renderAll();
      } catch {
        if (previewGeneration !== reqGen || authState !== "ready") return;
        showBanner("過去分の事前確認中に通信エラーが発生しました", "error");
      } finally {
        isBusy = false;
        busyActionLabel = "";
        busyTargetKey = "";
        renderAll();
      }
    }

    async function startNonceBind() {
      if (isBusy || authState !== "ready" || !sessionsAmbiguous || sessionsTruncated || ambiguousPins.length < 2) return;
      stopNoncePolling();
      const startGen = bindGeneration;
      nonceStatusText = "特定コマンドを発行中...";
      renderAll();
      try {
        const res = await authenticatedFetch("/api/launcher/bind", {
          method: "POST",
          body: JSON.stringify({ snapshotId: currentSnapshotId || undefined, pins: ambiguousPins }),
        }, true, () => authState === "ready" && bindGeneration === startGen);
        if (
          !res ||
          bindGeneration !== startGen ||
          authState !== "ready" ||
          !sessionsAmbiguous ||
          sessionsTruncated ||
          ambiguousPins.length < 2
        ) {
          return;
        }
        let data = null;
        try { data = await res.json(); } catch {}
        if (
          bindGeneration !== startGen ||
          authState !== "ready" ||
          !sessionsAmbiguous ||
          sessionsTruncated ||
          ambiguousPins.length < 2
        ) {
          return;
        }
        const nonce = data && typeof data.nonce === "string" ? data.nonce : "";
        if (!res.ok || !nonce) {
          nonceStatusText = (data && data.error) ? String(data.error) : "特定コマンドの発行に失敗しました";
          renderAll();
          return;
        }
        activeNonce = nonce;
        activeNonceCommand = (data && typeof data.command === "string" && data.command)
          ? data.command
          : ("echo " + nonce);
        const copied = await copyTextStrict(activeNonceCommand);
        if (bindGeneration !== startGen || activeNonce !== nonce || authState !== "ready") return;
        nonceStatusText = copied
          ? "コマンドをコピーしました。対象セッションで実行してください。"
          : "上のコマンドを手動コピーして対象セッションで実行してください。";

        scheduleNextNoncePoll(startGen, nonce);
        renderAll();
      } catch {
        if (bindGeneration !== startGen || authState !== "ready") return;
        nonceStatusText = "特定コマンドの発行中に通信エラーが発生しました";
        renderAll();
      }
    }

    async function pollNonceBind() {
      if (!activeNonce || authState !== "ready") {
        stopNoncePolling();
        return;
      }
      if (noncePollInFlightGen === bindGeneration) {
        return;
      }
      if (noncePollTimer !== null) {
        if (typeof clearTimeout === "function") clearTimeout(noncePollTimer);
        noncePollTimer = null;
      }
      const nonce = activeNonce;
      const pollGen = bindGeneration;
      const pollTimeout = createRequestTimeout(NONCE_POLL_TIMEOUT_MS, "Bind poll");
      noncePollInFlightGen = pollGen;
      noncePollAbort = pollTimeout;
      let shouldReschedule = false;
      try {
        const fetchOpts = pollTimeout.signal ? { signal: pollTimeout.signal } : {};
        const isCurrentPoll = () =>
          authState === "ready" && bindGeneration === pollGen && activeNonce === nonce && !pollTimeout.isAborted();
        const res = await pollTimeout.race(
          authenticatedFetch("/api/launcher/bind/" + encodeURIComponent(nonce), fetchOpts, false, isCurrentPoll),
        );
        if (bindGeneration !== pollGen || activeNonce !== nonce || pollTimeout.isAborted()) return;
        if (!res) {
          if (authState !== "ready") {
            stopNoncePolling();
          } else if (bindGeneration === pollGen && activeNonce === nonce) {
            shouldReschedule = true;
          }
          return;
        }
        if (res.status === 409) {
          let errData = null;
          try {
            errData = await pollTimeout.race(res.json());
          } catch {
            // Unreadable, malformed, or timed-out 409 body: still stop polling with a neutral message.
          }
          if (
            bindGeneration !== pollGen ||
            activeNonce !== nonce ||
            authState !== "ready" ||
            (pollTimeout.isAborted() && !pollTimeout.isTimedOut())
          ) {
            return;
          }
          const errError = errData && typeof errData.error === "string" ? errData.error.trim().toLowerCase() : "";
          const errCodeField = errData && typeof errData.code === "string" ? errData.code.trim().toLowerCase() : "";
          const errCode = errError || errCodeField;
          stopNoncePolling();
          if (errError === "stale_selection" || errCodeField === "stale_selection") {
            const staleGen = bindGeneration;
            nonceStatusText = "セッション一覧の有効期限が切れました。最新の一覧を取得しています...";
            renderAll();
            const refreshed = await refreshSessionsForBind(staleGen);
            if (authState !== "ready" || bindGeneration !== staleGen) return;
            nonceStatusText = refreshed
              ? "セッション一覧を更新しました。一覧から選択するか、再度コマンドを発行してください。"
              : "セッション一覧の有効期限が切れました。一覧を更新して再度お試しください。";
            renderAll();
            return;
          } else if (errCode === "incomplete_bind_scan") {
            nonceStatusText = "一部の候補セッションを読み取れなかったため特定を中断しました。一覧から手動で選択するか、再度コマンドを発行してください。";
          } else if (errCode === "consent_revoked") {
            nonceStatusText = "対象フォルダの許可が解除されたため特定を中断しました。許可を確認して再度お試しください。";
          } else if (
            errCode === "ambiguous_bind_nonce" ||
            errCode === "ambiguous_bind" ||
            errCode.indexOf("ambiguous") !== -1
          ) {
            nonceStatusText = "複数セッションで一致しました。一覧から手動で選択してください。";
          } else {
            nonceStatusText = "セッションの自動特定を完了できませんでした。一覧から手動で選択するか、再度コマンドを発行してください。";
          }
          renderAll();
          return;
        }
        if (res.status === 404 || res.status === 410) {
          stopNoncePolling();
          nonceStatusText = "待機期限が切れました。必要なら再度発行してください。";
          renderAll();
          return;
        }
        if (!res.ok) {
          shouldReschedule = true;
          return;
        }
        let data = null;
        try {
          data = await pollTimeout.race(res.json());
        } catch (err) {
          if (pollTimeout.isTimedOut() || pollTimeout.isAborted()) {
            throw err;
          }
        }
        if (bindGeneration !== pollGen || activeNonce !== nonce || pollTimeout.isAborted()) return;
        if (data && (data.matched || data.status === "matched")) {
          const matchedPin = typeof data.pin === "string" ? data.pin : "";
          // Require a non-empty identityHash returned directly by the bind endpoint when adopting a rotated pin.
          const matchedIdentityHash =
            typeof data.identityHash === "string" && data.identityHash.trim()
              ? data.identityHash.trim()
              : "";
          const matchedSnapshotId =
            typeof data.snapshotId === "string" && data.snapshotId.trim()
              ? data.snapshotId.trim()
              : "";
          const pinRefreshed = Boolean(data.pinRefreshed);
          stopNoncePolling();
          const matchGen = bindGeneration;
          // Only adopt directly from the local cache on an exact current-snapshot pin match;
          // if the server rotated/refreshed the pin or snapshot, always refresh from /api/launcher/sessions
          // instead of adopting an expired local entry by identityHash alone.
          let matchedSession =
            !pinRefreshed && (!matchedSnapshotId || !currentSnapshotId || matchedSnapshotId === currentSnapshotId)
              ? findSessionByExactPin(matchedPin, matchedIdentityHash)
              : null;
          if (!matchedSession) {
            const refreshed = await refreshSessionsForBind(matchGen);
            if (authState !== "ready" || bindGeneration !== matchGen) return;
            if (refreshed) {
              matchedSession = findSessionByPinOrIdentity(matchedPin, matchedIdentityHash);
            }
          }
          if (authState !== "ready" || bindGeneration !== matchGen) return;
          if (matchedSession) {
            nonceStatusText = "対象セッションを特定しました。";
            selectCandidateExplicitly(sessionKey(matchedSession));
          } else {
            nonceStatusText = "特定されたセッションが変更または消失しました。一覧から再選択してください。";
            renderAll();
          }
          return;
        }
        shouldReschedule = true;
      } catch {
        // Keep waiting until next poll if this nonce/generation is still active
        if (bindGeneration === pollGen && activeNonce === nonce && authState === "ready") {
          shouldReschedule = true;
        }
      } finally {
        pollTimeout.cleanup();
        if (noncePollAbort === pollTimeout) {
          noncePollAbort = null;
        }
        if (noncePollInFlightGen === pollGen) {
          noncePollInFlightGen = null;
        }
        if (shouldReschedule && bindGeneration === pollGen && activeNonce === nonce && authState === "ready") {
          scheduleNextNoncePoll(pollGen, nonce);
        }
      }
    }

    async function resolveManualPath() {
      const input = document.getElementById("paste-path-input");
      const fb = document.getElementById("paste-path-feedback");
      if (!input || isBusy || authState !== "ready") return;
      const rawPath = String(input.value || "").trim();
      if (!rawPath) {
        if (fb) {
          fb.textContent = "ローカルパスまたは .jsonl ファイルパスを入力してください";
          fb.className = "inline-feedback err";
        }
        return;
      }
      isBusy = true;
      busyActionLabel = "検証中...";
      busyTargetKey = "resolve-path";
      if (fb) {
        fb.textContent = "パスを検証しています...";
        fb.className = "inline-feedback";
      }
      renderAll();
      try {
        const res = await authenticatedFetch("/api/launcher/resolve-path", {
          method: "POST",
          body: JSON.stringify({ path: rawPath }),
        }, true);
        if (!res) return;
        let data = null;
        try { data = await res.json(); } catch {}
        const resolved = data && (data.session || data.candidate || (data.pin || data.id ? data : null));
        if (!res.ok || !resolved) {
          if (fb) {
            fb.textContent = (data && data.error) ? String(data.error) : "パスを解決できませんでした (" + res.status + ")";
            fb.className = "inline-feedback err";
          }
          return;
        }
        const key = sessionKey(resolved);
        if (key) {
          stopNoncePolling();
          resolved._manualResolved = true;
          invalidateHistoryPreview();
          pinnedSessionKey = key;
          explicitlySelectedKey = key;
          pinnedSessionObj = resolved;
          pinnedSessionStale = false;
          sessionsAmbiguous = false;
          pastePathOpen = false;
          input.value = "";
          if (fb) fb.textContent = "";
        }
        renderAll();
      } catch {
        if (fb) {
          fb.textContent = "パス検証中に通信エラーが発生しました";
          fb.className = "inline-feedback err";
        }
      } finally {
        isBusy = false;
        busyActionLabel = "";
        busyTargetKey = "";
        renderAll();
      }
    }

    async function grantConsent(dirPath) {
      const fb = document.getElementById("consent-feedback");
      const trimmed = String(dirPath || "").trim();
      if (!trimmed || isBusy || authState !== "ready") return;
      isBusy = true;
      invalidateConsentReads("Consent grant started");
      invalidateSessionReads("Consent grant started");
      busyActionLabel = "許可中...";
      busyTargetKey = "consent";
      renderAll();
      try {
        const res = await authenticatedFetch("/api/launcher/consents", {
          method: "POST",
          body: JSON.stringify({ path: trimmed }),
        }, true);
        if (!res) return;
        let data = null;
        try { data = await res.json(); } catch {}
        if (!res.ok) {
          if (fb) {
            fb.textContent = (data && data.error) ? String(data.error) : "フォルダ許可に失敗しました (" + res.status + ")";
            fb.className = "inline-feedback err";
          }
          return;
        }
        invalidateConsentReads("Consent grant succeeded");
        invalidateSessionReads("Consent grant succeeded");
        const granted =
          data && data.consent && typeof data.consent === "object"
            ? data.consent
            : (data && data.grant && typeof data.grant === "object"
                ? data.grant
                : (data && typeof data.id === "string" && (typeof data.path === "string" || typeof data.directoryPath === "string")
                    ? data
                    : { id: "", agent: "antigravity", path: trimmed }));
        const grantedPath = String(granted.path || granted.directoryPath || trimmed);
        const grantedId = typeof granted.id === "string" ? granted.id : "";
        const localGrant = Object.assign({}, granted, {
          id: grantedId,
          path: grantedPath,
        });
        let updatedExisting = false;
        const nextConsents = [];
        for (let i = 0; i < consentsList.length; i += 1) {
          const c = consentsList[i];
          if (!c || typeof c !== "object") continue;
          const cId = typeof c.id === "string" ? c.id : "";
          const cPath = String(c.path || c.directoryPath || "");
          if ((grantedId && cId === grantedId) || cPath === grantedPath || cPath === trimmed) {
            if (!updatedExisting) {
              nextConsents.push(localGrant);
              updatedExisting = true;
            }
          } else {
            nextConsents.push(c);
          }
        }
        if (!updatedExisting) {
          nextConsents.push(localGrant);
        }
        consentsList = nextConsents;
        consentSuggestions = consentSuggestions.filter((s) => {
          const sPath = typeof s === "string" ? s : (s && typeof s.path === "string" ? s.path : "");
          return sPath !== grantedPath && sPath !== trimmed;
        });
        renderConsentsSection();
        const input = document.getElementById("consent-path-input");
        if (input) input.value = "";
        if (fb) {
          fb.textContent = "フォルダを許可しました: " + grantedPath;
          fb.className = "inline-feedback ok";
        }
        await Promise.all([fetchConsents(), fetchSessions()]);
      } catch {
        if (fb) {
          fb.textContent = "フォルダ許可中に通信エラーが発生しました";
          fb.className = "inline-feedback err";
        }
      } finally {
        isBusy = false;
        busyActionLabel = "";
        busyTargetKey = "";
        renderAll();
        renderConsentsSection();
      }
    }

    async function revokeConsent(consentId) {
      const fb = document.getElementById("consent-feedback");
      if (!consentId || isBusy || authState !== "ready") return;
      isBusy = true;
      invalidateConsentReads("Consent revoke started");
      invalidateSessionReads("Consent revoke started");
      busyActionLabel = "解除中...";
      busyTargetKey = "consent";
      renderAll();
      try {
        const res = await authenticatedFetch("/api/launcher/consents/" + encodeURIComponent(consentId), {
          method: "DELETE",
          body: JSON.stringify({}),
        }, true);
        if (!res) return;
        let data = null;
        try { data = await res.json(); } catch {}
        if (!res.ok) {
          if (fb) {
            fb.textContent = "許可の解除に失敗しました (" + res.status + ")";
            fb.className = "inline-feedback err";
          }
          return;
        }
        invalidateConsentReads("Consent revoke succeeded");
        invalidateSessionReads("Consent revoke succeeded");
        const revokedId =
          data && typeof data.id === "string" && data.id ? data.id : String(consentId);
        consentsList = consentsList.filter((c) => {
          if (!c || typeof c !== "object") return false;
          const cId = String(c.id || "");
          return cId !== revokedId && cId !== String(consentId);
        });
        renderConsentsSection();
        if (fb) {
          fb.textContent = "フォルダ許可を解除しました";
          fb.className = "inline-feedback ok";
        }
        await Promise.all([fetchConsents(), fetchSessions()]);
      } catch {
        if (fb) {
          fb.textContent = "許可の解除中に通信エラーが発生しました";
          fb.className = "inline-feedback err";
        }
      } finally {
        isBusy = false;
        busyActionLabel = "";
        busyTargetKey = "";
        renderAll();
        renderConsentsSection();
      }
    }

    function parseBootstrapFromHash() {
      try {
        const rawHash = window && window.location && typeof window.location.hash === "string"
          ? window.location.hash
          : "";
        if (!rawHash || rawHash === "#") return "";
        const stripped = rawHash.startsWith("#") ? rawHash.slice(1) : rawHash;
        if (typeof URLSearchParams === "function") {
          const params = new URLSearchParams(stripped);
          const val = params.get("bootstrap");
          if (val && val.trim()) return val.trim();
        }
        const m = /(?:^|&)bootstrap=([^&]+)/.exec(stripped);
        return m && m[1] ? decodeURIComponent(m[1]).trim() : "";
      } catch {
        return "";
      }
    }

    async function initBootstrap() {
      if (!bootstrapMode) {
        sessionBearer = bodyDataset.launcherToken || "";
        bearerGeneration += 1;
        authState = sessionBearer ? "ready" : "reauth_needed";
        renderAll();
        if (authState === "ready") {
          await refreshAll();
        }
        return;
      }

      const bootstrapTok = parseBootstrapFromHash();
      if (bootstrapTok) {
        if (window && window.history && typeof window.history.replaceState === "function") {
          try {
            window.history.replaceState(null, "", "/");
          } catch {}
        }
        authState = "bootstrapping";
        renderAll();
        try {
          const res = await fetch("/api/launcher/bootstrap", {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ bootstrap: bootstrapTok }),
          });
          let data = null;
          try { data = await res.json(); } catch {}
          const bearer = data && typeof data.sessionBearer === "string" ? data.sessionBearer.trim() : "";
          if (!res.ok || !bearer) {
            enterReauthState();
            return;
          }
          sessionBearer = bearer;
          bearerExpiresAt = data && typeof data.expiresAt === "number" ? data.expiresAt : 0;
          bearerGeneration += 1;
          authState = "ready";
          renderAll();
          await refreshAll();
          return;
        } catch {
          enterReauthState();
          return;
        }
      }

      if (!sessionBearer) {
        enterReauthState();
        return;
      }

      authState = "ready";
      renderAll();
      await refreshAll();
    }

    // Direct button listeners
    const btnRefresh = document.getElementById("btn-refresh");
    if (btnRefresh) {
      btnRefresh.addEventListener("click", () => {
        if (isBusy || authState !== "ready") return;
        showBanner("");
        void refreshAll();
      });
    }

    const btnDismissBanner = document.getElementById("btn-dismiss-banner");
    if (btnDismissBanner) {
      btnDismissBanner.addEventListener("click", () => showBanner(""));
    }

    const btnTogglePaste = document.getElementById("btn-toggle-paste-path");
    if (btnTogglePaste) {
      btnTogglePaste.addEventListener("click", () => {
        pastePathOpen = !pastePathOpen;
        renderAll();
      });
    }

    const btnResolvePath = document.getElementById("btn-resolve-path");
    if (btnResolvePath) {
      btnResolvePath.addEventListener("click", () => {
        void resolveManualPath();
      });
    }

    const btnShutterStart = document.getElementById("btn-shutter-start");
    if (btnShutterStart) {
      btnShutterStart.addEventListener("click", () => {
        if (isBusy || !pinnedSessionObj || pinnedSessionStale) return;
        void startShare(buildDiscoveredTarget(pinnedSessionObj), "shutter");
      });
    }

    const btnAmbigStart = document.getElementById("btn-ambiguous-start");
    if (btnAmbigStart) {
      btnAmbigStart.addEventListener("click", () => {
        if (isBusy || !explicitlySelectedKey || !pinnedSessionObj || pinnedSessionStale) return;
        void startShare(buildDiscoveredTarget(pinnedSessionObj), "shutter");
      });
    }

    const btnNonceBind = document.getElementById("btn-nonce-bind");
    if (btnNonceBind) {
      btnNonceBind.addEventListener("click", () => {
        void startNonceBind();
      });
    }

    const btnToggleAlt = document.getElementById("btn-toggle-alt-candidates");
    if (btnToggleAlt) {
      btnToggleAlt.addEventListener("click", () => {
        altCandidatesOpen = !altCandidatesOpen;
        renderAll();
      });
    }

    const btnToggleShutterAdj = document.getElementById("btn-toggle-adjust");
    if (btnToggleShutterAdj) {
      btnToggleShutterAdj.addEventListener("click", () => {
        shutterAdjustOpen = !shutterAdjustOpen;
        renderAll();
      });
    }

    const btnToggleAmbigAdj = document.getElementById("btn-toggle-ambig-adjust");
    if (btnToggleAmbigAdj) {
      btnToggleAmbigAdj.addEventListener("click", () => {
        shutterAdjustOpen = !shutterAdjustOpen;
        renderAll();
      });
    }

    const btnToggleFirstrunAdj = document.getElementById("btn-toggle-firstrun-adjust");
    if (btnToggleFirstrunAdj) {
      btnToggleFirstrunAdj.addEventListener("click", () => {
        shutterAdjustOpen = !shutterAdjustOpen;
        renderAll();
      });
    }

    const btnToggleLiveAdj = document.getElementById("btn-live-adjust");
    if (btnToggleLiveAdj) {
      btnToggleLiveAdj.addEventListener("click", () => {
        liveAdjustOpen = !liveAdjustOpen;
        renderAll();
      });
    }

    const btnPillCopy = document.getElementById("btn-pill-copy");
    if (btnPillCopy) {
      btnPillCopy.addEventListener("click", () => {
        void copyActiveShareOnly("btn-pill-copy");
      });
    }

    const btnRecoveryCopy = document.getElementById("btn-recovery-copy");
    if (btnRecoveryCopy) {
      btnRecoveryCopy.addEventListener("click", () => {
        void copyActiveShareOnly("btn-recovery-copy");
      });
    }

    const btnStopShare = document.getElementById("btn-stop-share");
    if (btnStopShare) {
      btnStopShare.addEventListener("click", () => {
        void stopShare();
      });
    }

    const btnDriftStop = document.getElementById("btn-drift-stop");
    if (btnDriftStop) {
      btnDriftStop.addEventListener("click", () => {
        void stopShare();
      });
    }

    const btnRetryStart = document.getElementById("btn-retry-start");
    if (btnRetryStart) {
      btnRetryStart.addEventListener("click", () => {
        void retryFailedStart();
      });
    }

    const btnDismissTunnelErr = document.getElementById("btn-dismiss-tunnel-error");
    if (btnDismissTunnelErr) {
      btnDismissTunnelErr.addEventListener("click", () => {
        lastFailedStart = null;
        renderAll();
      });
    }

    const btnPreviewHistory = document.getElementById("btn-preview-history");
    if (btnPreviewHistory) {
      btnPreviewHistory.addEventListener("click", () => {
        void requestHistoryPreview();
      });
    }

    const btnLivePreviewHistory = document.getElementById("btn-live-preview-history");
    if (btnLivePreviewHistory) {
      btnLivePreviewHistory.addEventListener("click", () => {
        void requestHistoryPreview();
      });
    }

    const btnGrantConsent = document.getElementById("btn-grant-consent");
    if (btnGrantConsent) {
      btnGrantConsent.addEventListener("click", () => {
        const input = document.getElementById("consent-path-input");
        void grantConsent(input ? input.value : "");
      });
    }

    // Delegated click handlers (zero inline on*= handlers)
    document.addEventListener("click", (e) => {
      const target = e && e.target && e.target.closest ? e.target : null;
      if (!target) return;

      const candBtn = target.closest("[data-select-candidate]");
      if (candBtn) {
        const key = candBtn.getAttribute("data-select-candidate");
        if (key) selectCandidateExplicitly(key);
        return;
      }

      const onlineBtn = target.closest("[data-online]");
      if (onlineBtn && !onlineBtn.disabled) {
        const nextOnline = onlineBtn.getAttribute("data-online") === "true";
        if (nextOnline && !tunnelAvailable) return;
        selectedOptions.online = nextOnline;
        renderAll();
        return;
      }

      const levelBtn = target.closest("[data-level]");
      if (levelBtn && !levelBtn.disabled) {
        const nextLevel = levelBtn.getAttribute("data-level") || "activity_plus_chat";
        invalidateHistoryPreview();
        if (activeShare && activeShare.shareId) {
          void updateLiveShareOption("disclosure", { level: nextLevel });
        } else {
          selectedOptions.level = nextLevel;
          renderAll();
        }
        return;
      }

      const admBtn = target.closest("[data-admission]");
      if (admBtn && !admBtn.disabled) {
        const nextAdm = admBtn.getAttribute("data-admission") || "manual";
        if (activeShare && activeShare.shareId) {
          void updateLiveShareOption("admission", { mode: nextAdm });
        } else {
          selectedOptions.admissionMode = nextAdm;
          renderAll();
        }
        return;
      }

      const ttlBtn = target.closest("[data-ttl]");
      if (ttlBtn && !ttlBtn.disabled) {
        const nextTtl = ttlBtn.getAttribute("data-ttl") || "4h";
        if (activeShare && activeShare.shareId) {
          void updateLiveShareOption("ttl", { duration: nextTtl });
        } else {
          selectedOptions.ttl = nextTtl;
          renderAll();
        }
        return;
      }

      const applyPrevBtn = target.closest("[data-apply-preview]");
      if (applyPrevBtn) {
        if (!approvedPreviewId) return;
        selectedOptions.shareAll = true;
        previewData = null;
        renderAll();
        return;
      }

      const cancelPrevBtn = target.closest("[data-cancel-preview]");
      if (cancelPrevBtn) {
        invalidateHistoryPreview();
        renderAll();
        return;
      }

      const approveBtn = target.closest("[data-knock-approve]");
      if (approveBtn && !approveBtn.disabled) {
        const guestId = approveBtn.getAttribute("data-knock-approve");
        const shareId = approveBtn.getAttribute("data-share-id") || "";
        if (guestId) void respondToKnock(shareId, guestId, "approve");
        return;
      }

      const denyBtn = target.closest("[data-knock-deny]");
      if (denyBtn && !denyBtn.disabled) {
        const guestId = denyBtn.getAttribute("data-knock-deny");
        const shareId = denyBtn.getAttribute("data-share-id") || "";
        if (guestId) void respondToKnock(shareId, guestId, "deny");
        return;
      }

      const revokeBtn = target.closest("[data-revoke-consent]");
      if (revokeBtn && !revokeBtn.disabled) {
        const cid = revokeBtn.getAttribute("data-revoke-consent");
        if (cid) void revokeConsent(cid);
        return;
      }

      const grantSugBtn = target.closest("[data-grant-consent-path]");
      if (grantSugBtn && !grantSugBtn.disabled) {
        const p = grantSugBtn.getAttribute("data-grant-consent-path");
        if (p) void grantConsent(p);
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

    // Keyboard Enter shortcut: ONLY fires in Ready Shutter (or Ambiguous AFTER explicit selection)
    document.addEventListener("keydown", (e) => {
      if (!e || e.key !== "Enter" || e.isComposing || e.metaKey || e.ctrlKey || e.altKey || e.shiftKey) return;
      if (isBusy || authState !== "ready" || activeShare) return;
      const tag = e.target && typeof e.target.tagName === "string" ? e.target.tagName.toUpperCase() : "";
      if (tag === "INPUT" || tag === "TEXTAREA" || tag === "BUTTON" || tag === "A" || tag === "SELECT") return;
      if ((sessionsAmbiguous || sessionsTruncated) && !explicitlySelectedKey) return;
      if (!pinnedSessionObj || pinnedSessionStale) return;
      if (typeof e.preventDefault === "function") e.preventDefault();
      void startShare(buildDiscoveredTarget(pinnedSessionObj), "shutter");
    });

    let refreshAllInFlight = false;
    setInterval(() => {
      if (authState !== "ready") return;
      if (activeShare) {
        const remEl = document.getElementById("active-remaining");
        if (remEl) {
          const rem = formatRemainingTime(activeShare.expiresAt);
          if (rem) remEl.textContent = rem;
        }
      }
      if (isBusy) return;
      void (async () => {
        if (authState !== "ready" || isBusy) return;
        await maybeRefreshBearer();
        if (authState !== "ready" || isBusy) return;
        if (document.visibilityState === "hidden" || refreshAllInFlight) return;
        refreshAllInFlight = true;
        try {
          await refreshAll();
        } finally {
          refreshAllInFlight = false;
        }
      })();
    }, 10000);

    void initBootstrap();
`;

export function renderLauncherPickerHtml(options: LauncherPickerUiOptions): string {
  const bootstrapMode = Boolean(options.bootstrapMode) || !options.launcherToken;
  const wsName = options.workspaceName || "workspace";
  const wsHtml = esc(wsName);
  const wsAttr = escapeAttr(wsName);
  const wsPathHint = options.workspacePathHint ? options.workspacePathHint : "";
  const wsPathHtml = esc(wsPathHint);
  const wsPathAttr = escapeAttr(wsPathHint);
  const tunnelAvailable = Boolean(options.tunnelAvailable);
  const tunnelAttr = tunnelAvailable ? "true" : "false";

  // CRITICAL: In bootstrapMode, embed ZERO secret tokens anywhere in HTML
  const tokenDataAttr = bootstrapMode ? "" : ` data-launcher-token="${escapeAttr(options.launcherToken ?? "")}"`;

  const onlineBtnClass = tunnelAvailable ? "seg-btn active live-accent" : "seg-btn";
  const onlineBtnDisabled = tunnelAvailable
    ? ""
    : ' disabled title="cloudflared が未導入のためオンライン公開は利用できません（peekfeed tunnel install で導入可能）"';
  const onlinePressed = tunnelAvailable ? "true" : "false";
  const localBtnClass = tunnelAvailable ? "seg-btn" : "seg-btn active";
  const localPressed = tunnelAvailable ? "false" : "true";
  const initialCtaLabel = tunnelAvailable
    ? "ライブ共有してDiscord用にコピー ↵"
    : "ローカル共有を開始してURLコピー";
  const initialFooterSummary = tunnelAvailable
    ? "🛡 自動マスク · 活動＋会話 · 今から · ノック承認 · 4h"
    : "🛡 自動マスク · ローカル限定 · 活動＋会話 · 今から · ノック承認 · 4h";

  return `<!doctype html>
<html lang="ja">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>peekfeed — ${wsHtml}</title>
  <style>${PICKER_CSS}</style>
</head>
<body data-bootstrap-mode="${bootstrapMode ? "true" : "false"}"${tokenDataAttr} data-tunnel-available="${tunnelAttr}" data-workspace-name="${wsAttr}" data-workspace-path-hint="${wsPathAttr}">
  <header class="topbar">
    <div class="topbar-in">
      <div class="brand-row">
        <span class="brand-mark">pf</span>
        <span class="brand">peekfeed</span>
        <span class="ws-pill" title="${wsAttr}">${wsHtml}</span>
        <span class="shield-badge" title="この画面はあなたの PC 上の 127.0.0.1 のみで動作します">🛡 127.0.0.1 ローカル専用</span>
      </div>
      <div class="topbar-actions">
        <button type="button" class="micro-link-btn" id="btn-toggle-paste-path">パス / .jsonl 貼付</button>
        <button type="button" class="btn-refresh" id="btn-refresh" aria-label="一覧を更新">↻ 更新</button>
      </div>
    </div>
  </header>

  <main class="col">
    <div id="status-banner" class="status-banner hidden" role="alert">
      <span id="status-banner-text"></span>
      <button type="button" class="banner-dismiss" id="btn-dismiss-banner" aria-label="閉じる">×</button>
    </div>

    <!-- Optional Explicit Local Path / .jsonl Input -->
    <section id="paste-path-panel" class="paste-panel hidden" aria-label="ローカルパスまたは .jsonl を貼付">
      <div class="paste-head">
        <span>ローカルパス / .jsonl を直接指定</span>
      </div>
      <div class="input-row">
        <input id="paste-path-input" class="text-input" type="text" placeholder="/path/to/session.jsonl またはワークスペースパス" autocomplete="off" />
        <button type="button" class="btn-sm emerald-soft" id="btn-resolve-path">検証して対象に設定</button>
      </div>
      <div id="paste-path-feedback" class="inline-feedback"></div>
    </section>

    <!-- State 4C: Reload / Re-entry Card -->
    <section id="state-reauth" class="reauth-box hidden" aria-label="再認証が必要です">
      <div class="reauth-head">
        <span class="reauth-title">🔄 ブラウザ再読み込み後の再接続</span>
        <span class="chip blue">共有は継続中</span>
      </div>
      <p class="reauth-desc">再認証が必要です — 端末で peekfeed を再実行すると現在のライブ共有にそのまま再接続します（共有は停止しません）</p>
    </section>

    <!-- State 4B: Tunnel / Start Failed Recovery (Non-destructive; keeps active share alive) -->
    <section id="state-tunnel-error" class="error-box hidden" role="alert" aria-label="開始エラー">
      <div class="error-row">
        <span id="tunnel-error-title" class="error-title">⚠ トンネル接続に失敗しました</span>
        <div class="live-pill-actions">
          <button type="button" class="btn-sm red-soft" id="btn-retry-start">リトライ</button>
          <button type="button" class="banner-dismiss" id="btn-dismiss-tunnel-error" aria-label="閉じる">×</button>
        </div>
      </div>
      <div id="tunnel-error-sub" class="error-sub"></div>
    </section>

    <!-- Calm Loading Card -->
    <section id="state-loading" class="loading-card" aria-label="読み込み中">
      セッションを確認しています...
    </section>

    <!-- State 3: Live Pill + Drift Guard + Inline Knock + Clipboard Recovery -->
    <section id="state-live-pill" class="shutter-card hidden" aria-label="ライブ共有中">
      <div id="live-pill" class="live-pill">
        <div class="live-pill-left">
          <span class="live-dot"></span>
          <span class="mono" style="color:var(--live);">● LIVE</span>
          <span style="color:var(--text-3);">·</span>
          <span id="active-title">ライブ共有中</span>
          <span style="color:var(--text-3);">·</span>
          <span id="active-masked-count" class="chip">🛡 0件マスク</span>
        </div>
        <div class="live-pill-actions">
          <button type="button" class="btn-sm" id="btn-pill-copy">コピー</button>
          <button type="button" class="btn-sm red-soft" id="btn-stop-share">■ 停止</button>
        </div>
      </div>

      <!-- Drift / Source-Lost Warning Pill -->
      <div id="drift-warning-pill" class="drift-pill hidden" role="alert">
        <div class="drift-left">
          <span class="drift-title"><span class="pause-dot"></span><span>一時停止 · ソース変更を検知</span></span>
          <span id="drift-warning-detail" class="drift-detail"></span>
        </div>
        <button type="button" class="btn-sm red-soft" id="btn-drift-stop">終了</button>
      </div>

      <!-- State 4A: Clipboard Denied Recovery (NEVER calls start again) -->
      <div id="clipboard-recovery-box" class="recovery-box hidden" role="status">
        <div class="recovery-head">
          <span class="recovery-title">ライブ開始済み（コピーは下のボタンから）</span>
          <span class="chip emerald">● LIVE 継続</span>
        </div>
        <div class="url-row">
          <div id="recovery-share-url" class="url-pill"></div>
          <button type="button" class="btn-sm emerald" id="btn-recovery-copy">Discord用コピー</button>
        </div>
      </div>

      <!-- Inline Knock Approval Strip (Works with desktop notifications OFF) -->
      <div id="knock-strip" class="knock-strip hidden" aria-label="ノック承認待ち">
        <div class="knock-head">
          <span id="knock-count-label">🔔 参加リクエスト</span>
          <span>通知OFFでもこの欄に表示</span>
        </div>
        <div id="knock-list" class="knock-list"></div>
      </div>

      <div class="live-meta-bar">
        <div class="live-meta-left">
          <span id="active-agent" class="agent-badge"></span>
          <span id="active-transport" class="chip"></span>
          <span id="active-freshness" class="chip hidden"></span>
          <span id="active-remaining" class="chip mono"></span>
          <span id="active-share-id" class="chip mono hidden"></span>
        </div>
        <div class="live-meta-right">
          <a id="link-host-ui" class="btn-sm hidden" target="_blank" rel="noopener noreferrer">管理画面 ↗</a>
          <a id="link-guest-ui" class="btn-sm hidden" target="_blank" rel="noopener noreferrer">ゲスト画面 ↗</a>
          <button type="button" class="btn-adjust" id="btn-live-adjust">調整 ▾</button>
        </div>
      </div>

      <!-- Collapsed Live Adjust Drawer -->
      <div id="live-adjust-drawer" class="adjust-drawer hidden">
        <div class="adjust-grid">
          <div class="opt-group">
            <span class="opt-label">公開先</span>
            <div class="seg" role="group" aria-label="公開先">
              <button type="button" class="${onlineBtnClass}" data-online="true" aria-pressed="${onlinePressed}"${onlineBtnDisabled}>公開</button>
              <button type="button" class="${localBtnClass}" data-online="false" aria-pressed="${localPressed}">ローカル</button>
            </div>
          </div>
          <div class="opt-group">
            <span class="opt-label">参加</span>
            <div class="seg" role="group" aria-label="参加方式">
              <button type="button" class="seg-btn active" data-admission="manual" aria-pressed="true">ノック</button>
              <button type="button" class="seg-btn" data-admission="auto" aria-pressed="false">自動</button>
            </div>
          </div>
          <div class="opt-group">
            <span class="opt-label">公開範囲</span>
            <div class="seg" role="group" aria-label="公開範囲">
              <button type="button" class="seg-btn active" data-level="activity_plus_chat" aria-pressed="true">活動+会話</button>
              <button type="button" class="seg-btn" data-level="activity_only" aria-pressed="false">活動のみ</button>
              <button type="button" class="seg-btn" data-level="chat_only" aria-pressed="false">会話のみ</button>
            </div>
          </div>
          <div class="opt-group">
            <span class="opt-label">期限</span>
            <div class="seg" role="group" aria-label="有効期限">
              <button type="button" class="seg-btn active" data-ttl="4h" aria-pressed="true">4h</button>
              <button type="button" class="seg-btn" data-ttl="1h" aria-pressed="false">1h</button>
              <button type="button" class="seg-btn" data-ttl="30m" aria-pressed="false">30m</button>
            </div>
          </div>
        </div>
        <div class="drawer-foot">
          <button type="button" class="btn-sm blue-soft" id="btn-live-preview-history">過去分を含める (事前確認)</button>
        </div>
        <div id="live-preview-box" class="preview-box hidden"></div>
        <div id="active-ingest-note" class="active-ingest-note hidden"></div>
      </div>
    </section>

    <!-- State 1: Ready Shutter (1-Click Share) -->
    <section id="state-shutter" class="shutter-card hidden" aria-label="共有の準備">
      <div id="pinned-target-card" class="target-card">
        <div class="target-top">
          <div class="target-title-wrap">
            <h2 id="pinned-title" class="target-title">${wsHtml}</h2>
            <span id="pinned-agent" class="agent-badge"></span>
          </div>
          <span id="pinned-updated-ago" class="chip emerald"></span>
        </div>
        <div id="pinned-meta" class="target-meta"></div>
        <div class="pin-row">
          <span>📌 対象固定: <span id="pinned-id-label" class="pin-id"></span>（更新で切替なし）</span>
          <button type="button" class="micro-link-btn hidden" id="btn-toggle-alt-candidates">他候補</button>
        </div>
      </div>

      <div id="alt-candidates-list" class="candidate-list hidden"></div>

      <button type="button" id="btn-shutter-start" class="btn-primary-cta">${initialCtaLabel}</button>

      <div class="fallback-strip">
        <div class="fallback-text">
          <span class="fallback-title">Workspace Live に切替</span>
          <span class="fallback-sub">ファイル編集・差分のみリアルタイム · Cursor / T3 / 全アプリ対応</span>
        </div>
        <button type="button" class="btn-sm" data-start-mode="workspace_live">切替</button>
      </div>

      <div class="quiet-footer">
        <span id="shutter-footer-summary" class="footer-summary">${initialFooterSummary}</span>
        <button type="button" class="btn-adjust" id="btn-toggle-adjust">調整 ▾</button>
      </div>
    </section>

    <!-- State 2: Ambiguous Chooser (Enter & CTA locked until explicit pick) -->
    <section id="state-ambiguous" class="shutter-card hidden" aria-label="対象セッションを選択">
      <div class="amber-banner">
        <span id="ambiguous-banner-text">⚠ 同じリポジトリで複数件が直近更新 — 対象を選んでください</span>
        <span class="chip amber">Enter保留</span>
      </div>

      <div id="ambiguous-candidates-list" class="candidate-list"></div>

      <div id="nonce-box" class="nonce-box">
        <div class="nonce-top">
          <span id="nonce-cmd-text" class="nonce-cmd">echo pf-bind-...</span>
          <button type="button" class="btn-sm amber-soft" id="btn-nonce-bind">特定コマンドをコピー</button>
        </div>
        <div class="nonce-bottom">
          <span id="nonce-status-text">対象エージェントで 1回実行すると自動で特定されます</span>
          <span id="nonce-wait-badge" class="wait-badge hidden">
            <span class="pulse-dot"></span>
            <span>対象セッションでの実行を待機中...</span>
          </span>
        </div>
      </div>

      <button type="button" id="btn-ambiguous-start" class="btn-primary-cta" disabled>対象を選ぶと共有ボタンが有効になります</button>

      <div class="quiet-footer">
        <span id="ambig-footer-summary" class="footer-summary">${initialFooterSummary}</span>
        <button type="button" class="btn-adjust" id="btn-toggle-ambig-adjust">調整 ▾</button>
      </div>
    </section>

    <!-- State 5: First-Run / Opt-in Consent -->
    <section id="state-firstrun" class="shutter-card hidden" aria-label="はじめる">
      <div class="firstrun-grid">
        <div class="setup-card highlight">
          <div>
            <div class="setup-head">
              <h2 class="setup-title">⚡ Workspace Live で今すぐ開始</h2>
              <span class="chip emerald">追加権限不要</span>
            </div>
            <div class="setup-target-row">
              <span style="color:var(--live);font-weight:650;">対象: ${wsHtml}</span>
              ${wsPathHtml ? `<span class="mono" style="color:var(--text-2);font-size:10.5px;">${wsPathHtml}</span>` : ""}
            </div>
            <p class="setup-desc">ファイル編集・差分のみリアルタイム配信。フォルダ再選択なしで Cursor / Claude Desktop / T3 / 全アプリ対応。</p>
          </div>
          <div class="setup-actions">
            <span style="font-size:10.5px;color:var(--text-3);">🛡 .env・秘密鍵は自動除外</span>
            <button type="button" class="btn-sm emerald" data-start-mode="workspace_live">${wsHtml} を今すぐライブ共有</button>
          </div>
        </div>

        <div class="setup-card">
          <div>
            <div class="setup-head">
              <h2 class="setup-title">📂 会話ログの検出を追加 (任意)</h2>
              <span class="chip blue">フォルダ単位・取消可</span>
            </div>
            <p class="setup-desc">追加のログフォルダを明示オプトインで許可できます。許可したパスはいつでも解除できます。</p>
            <div id="consents-list" class="consent-list"></div>
            <div id="consent-suggestions" class="consent-list"></div>
          </div>
          <div class="consent-form">
            <div class="input-row">
              <input id="consent-path-input" class="text-input" type="text" placeholder="許可するログフォルダのパス" autocomplete="off" />
              <button type="button" class="btn-sm blue-soft" id="btn-grant-consent">許可</button>
            </div>
            <div id="consent-feedback" class="inline-feedback"></div>
          </div>
        </div>
      </div>

      <div class="quiet-footer">
        <span id="firstrun-footer-summary" class="footer-summary">${initialFooterSummary}</span>
        <button type="button" class="btn-adjust" id="btn-toggle-firstrun-adjust">調整 ▾</button>
      </div>
    </section>

    <!-- Collapsed Adjust Drawer (shared pre-live options for States 1, 2, 5) -->
    <section id="shutter-adjust-drawer" class="adjust-drawer hidden" aria-label="詳細設定">
      <div class="adjust-grid">
        <div class="opt-group">
          <span class="opt-label">公開先</span>
          <div class="seg" role="group" aria-label="公開先">
            <button type="button" class="${onlineBtnClass}" data-online="true" aria-pressed="${onlinePressed}"${onlineBtnDisabled}>公開</button>
            <button type="button" class="${localBtnClass}" data-online="false" aria-pressed="${localPressed}">ローカル</button>
          </div>
        </div>
        <div class="opt-group">
          <span class="opt-label">参加</span>
          <div class="seg" role="group" aria-label="参加方式">
            <button type="button" class="seg-btn active" data-admission="manual" aria-pressed="true">ノック</button>
            <button type="button" class="seg-btn" data-admission="auto" aria-pressed="false">自動</button>
          </div>
        </div>
        <div class="opt-group">
          <span class="opt-label">公開範囲</span>
          <div class="seg" role="group" aria-label="公開範囲">
            <button type="button" class="seg-btn active" data-level="activity_plus_chat" aria-pressed="true">活動+会話</button>
            <button type="button" class="seg-btn" data-level="activity_only" aria-pressed="false">活動のみ</button>
            <button type="button" class="seg-btn" data-level="chat_only" aria-pressed="false">会話のみ</button>
          </div>
        </div>
        <div class="opt-group">
          <span class="opt-label">期限</span>
          <div class="seg" role="group" aria-label="有効期限">
            <button type="button" class="seg-btn active" data-ttl="4h" aria-pressed="true">4h</button>
            <button type="button" class="seg-btn" data-ttl="1h" aria-pressed="false">1h</button>
            <button type="button" class="seg-btn" data-ttl="30m" aria-pressed="false">30m</button>
          </div>
        </div>
      </div>
      <div class="drawer-foot">
        <button type="button" class="btn-sm blue-soft" id="btn-preview-history">過去分を含める (事前確認)</button>
        <div class="live-pill-actions">
          <button type="button" class="btn-sm" data-start-mode="t3_ingest">T3 受信</button>
          <button type="button" class="btn-sm" data-start-mode="demo">安全デモ</button>
        </div>
      </div>
      <div id="shutter-preview-box" class="preview-box hidden"></div>
    </section>

    <!-- Collapsed Other Projects Sessions -->
    <details id="other-sessions-details" class="other-details hidden">
      <summary class="other-summary">
        <span>▸ 他のプロジェクトの最近のセッション (<span id="other-sessions-count">0</span>)</span>
        <span style="font-size:11px;color:var(--text-3);">クリックで表示</span>
      </summary>
      <div class="other-body">
        <div id="other-sessions-list" class="candidate-list"></div>
      </div>
    </details>
  </main>

  <script>${PICKER_SCRIPT}</script>
</body>
</html>`;
}
