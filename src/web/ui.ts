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
  --glass: rgba(17, 19, 24, 0.84);
  --line: rgba(255, 255, 255, 0.068);
  --line-strong: rgba(255, 255, 255, 0.13);
  --specular: inset 0 1px 0 rgba(255, 255, 255, 0.05);
  --text: #F2F4F8;
  --text-2: #9AA1AE;
  --text-3: #5C6370;
  --live: #34D399;
  --danger: #F87171;
  --font: -apple-system, BlinkMacSystemFont, "SF Pro Text", "Inter", "Hiragino Sans", sans-serif;
  --mono: "SF Mono", "JetBrains Mono", ui-monospace, Menlo, monospace;
}
* { box-sizing: border-box; }
html, body { margin: 0; padding: 0; }
body {
  min-height: 100vh;
  background:
    radial-gradient(720px 300px at 50% -60px, rgba(255, 255, 255, 0.048), transparent 72%),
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
  z-index: 20;
  background: rgba(8, 9, 11, 0.76);
  backdrop-filter: blur(20px) saturate(140%);
  border-bottom: 1px solid var(--line);
}
.topbar-in {
  max-width: 688px;
  margin: 0 auto;
  height: 52px;
  padding: 0 22px;
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 12px;
  font-size: 12.5px;
  color: var(--text-2);
}
.brand-row {
  display: flex;
  align-items: center;
  gap: 9px;
  min-width: 0;
}
.dot {
  width: 7px;
  height: 7px;
  border-radius: 50%;
  flex-shrink: 0;
  background: var(--live);
  box-shadow: 0 0 12px rgba(52, 211, 153, 0.65);
}
.dot.stopped {
  background: var(--danger);
  box-shadow: 0 0 10px rgba(248, 113, 113, 0.45);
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
.col {
  max-width: 688px;
  margin: 0 auto;
  padding: 36px 22px 136px;
}
.eyebrow {
  font-family: var(--mono);
  font-size: 10.5px;
  letter-spacing: 0.06em;
  text-transform: uppercase;
  color: var(--text-3);
  margin-bottom: 10px;
  display: flex;
  justify-content: space-between;
  align-items: center;
  gap: 10px;
}
.goal {
  margin: 0 0 12px;
  font-size: 20px;
  font-weight: 600;
  letter-spacing: -0.028em;
  line-height: 1.38;
  color: var(--text);
}
.files {
  display: flex;
  flex-wrap: wrap;
  gap: 6px 14px;
  font-family: var(--mono);
  font-size: 11.5px;
  color: var(--text-3);
  padding-bottom: 22px;
  border-bottom: 1px solid var(--line);
  margin-bottom: 26px;
}
.feed {
  display: flex;
  flex-direction: column;
  gap: 18px;
}
.turn-who {
  font-family: var(--mono);
  font-size: 11px;
  color: var(--text-3);
  margin-bottom: 5px;
  display: flex;
  align-items: center;
  gap: 8px;
}
.user-quote {
  padding-left: 14px;
  border-left: 2px solid var(--line-strong);
  color: var(--text-2);
  white-space: pre-wrap;
  word-break: break-word;
}
.assistant-msg {
  color: var(--text);
  white-space: pre-wrap;
  word-break: break-word;
}
.step-row {
  display: flex;
  align-items: baseline;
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
  word-break: break-word;
}
.step-dot {
  width: 5px;
  height: 5px;
  border-radius: 50%;
  background: var(--text-3);
  flex-shrink: 0;
  transform: translateY(-2px);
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
  border: 1px solid rgba(255, 255, 255, 0.1);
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
    .top-right {
      display: flex;
      align-items: center;
      gap: 10px;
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
    .dock button:hover { color: var(--text); }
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
    .dock button.btn-discord:hover {
      background: rgba(255, 255, 255, 0.12);
    }
    .dock button.btn-url-mini {
      font-family: var(--mono);
      font-size: 11px;
      color: var(--text-3);
      padding: 4px 8px;
      border: 1px solid var(--line);
    }
    .dock button.btn-url-mini:hover {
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
        <span class="dot" id="state-dot"></span>
        <span class="brand">peekfeed</span>
        <span class="meta-mono" id="pub-meta">claude · from_now</span>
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
    <div class="files" id="files-box"></div>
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
      <div class="seg" title="Logs only vs Full chat">
        <button id="lvl-act" type="button">Logs only</button>
        <button id="lvl-chat" type="button">Full chat</button>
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
    const hostToken = document.body.dataset.hostToken;
    const fallbackShareUrl = document.body.dataset.shareUrl;
    const headers = { "Authorization": "Bearer " + hostToken, "Content-Type": "application/json" };
    let latestShareUrl = fallbackShareUrl;
    let latestDiscordShareText = "";
    let latestStreamState = "active";
    let pendingMutations = 0;
    let firstPendingId = null;

    function esc(s) {
      return String(s ?? "")
        .replaceAll("&", "&amp;")
        .replaceAll("<", "&lt;")
        .replaceAll(">", "&gt;")
        .replaceAll('"', "&quot;")
        .replaceAll("'", "&#39;");
    }
    function hl(s) {
      return esc(s).replace(/\\[REDACTED:[A-Z_]+\\]/g, () => '<span class="redact">REDACTED</span>');
    }
    function fmtTime(ts) {
      return new Date(ts).toTimeString().slice(0, 5);
    }
    function fmtRem(ms) {
      if (ms <= 0) return "終了";
      const totalMin = Math.ceil(ms / 60000);
      if (totalMin < 60) return totalMin + "m";
      const h = Math.floor(totalMin / 60);
      const m = totalMin % 60;
      return m ? h + "h " + m + "m" : h + "h";
    }
    function setCopyButtonsDisabled(disabled) {
      document.getElementById("btn-copy-discord").disabled = disabled;
      document.getElementById("btn-copy-url").disabled = disabled;
    }
    async function postHost(path, body) {
      pendingMutations += 1;
      setCopyButtonsDisabled(true);
      try {
        await fetch(path, { method: "POST", headers, body: JSON.stringify(body || {}) });
        await refresh();
      } finally {
        pendingMutations = Math.max(0, pendingMutations - 1);
        setCopyButtonsDisabled(pendingMutations > 0 || latestStreamState !== "active");
      }
    }

    document.getElementById("lvl-act").onclick = () => postHost("/api/host/disclosure", { level: "activity_only" });
    document.getElementById("lvl-chat").onclick = () => postHost("/api/host/disclosure", { level: "activity_plus_chat" });
    document.getElementById("adm-auto").onclick = () => postHost("/api/host/admission", { mode: "auto" });
    document.getElementById("adm-manual").onclick = () => postHost("/api/host/admission", { mode: "manual" });
    document.getElementById("btn-stop").onclick = () => postHost("/api/host/stop", {});

    document.getElementById("knock-approve").onclick = () => {
      if (firstPendingId) postHost("/api/host/guests/" + encodeURIComponent(firstPendingId) + "/approve", {});
    };
    document.getElementById("knock-deny").onclick = () => {
      if (firstPendingId) postHost("/api/host/guests/" + encodeURIComponent(firstPendingId) + "/deny", {});
    };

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

    document.getElementById("btn-copy-discord").onclick = async (e) => {
      const btn = e.currentTarget || e.target;
      if (pendingMutations > 0) return;
      const fresh = await refresh();
      if (!fresh || latestStreamState !== "active" || !latestDiscordShareText) {
        btn.textContent = "取得失敗";
        setTimeout(() => { btn.textContent = "Discord用コピー"; }, 1400);
        return;
      }
      const ok = await copyTextStrict(latestDiscordShareText);
      btn.textContent = ok ? "コピー済み ✓" : "コピー失敗";
      setTimeout(() => { btn.textContent = "Discord用コピー"; }, 1400);
    };

    document.getElementById("btn-copy-url").onclick = async (e) => {
      const btn = e.currentTarget || e.target;
      if (pendingMutations > 0) return;
      const fresh = await refresh();
      if (!fresh || latestStreamState !== "active") {
        btn.textContent = "×";
        setTimeout(() => { btn.textContent = "URL"; }, 1400);
        return;
      }
      const ok = await copyTextStrict(latestShareUrl);
      btn.textContent = ok ? "✓" : "×";
      setTimeout(() => { btn.textContent = "URL"; }, 1400);
    };

    document.querySelectorAll("[data-ttl]").forEach((btn) => {
      btn.onclick = () => postHost("/api/host/ttl", { duration: btn.dataset.ttl });
    });

    const customBtn = document.getElementById("ttl-custom-btn");
    const customInput = document.getElementById("ttl-custom-input");
    customBtn.onclick = () => {
      customBtn.classList.add("hidden");
      customInput.classList.remove("hidden");
      customInput.focus();
    };
    const commitCustomTtl = async () => {
      const val = customInput.value.trim();
      customInput.value = "";
      customInput.classList.add("hidden");
      customBtn.classList.remove("hidden");
      if (val) {
        await postHost("/api/host/ttl", { duration: val });
      }
    };
    customInput.onkeydown = (e) => {
      if (e.key === "Enter") commitCustomTtl();
      if (e.key === "Escape") {
        customInput.value = "";
        customInput.classList.add("hidden");
        customBtn.classList.remove("hidden");
      }
    };
    customInput.onblur = commitCustomTtl;

    document.getElementById("feed-box").addEventListener("click", (e) => {
      const target = e.target instanceof Element ? e.target.closest("[data-att-id]") : null;
      if (!target) return;
      const attId = target.getAttribute("data-att-id");
      const shouldShare = target.getAttribute("data-att-share") === "true";
      if (attId) {
        postHost("/api/host/attachments/" + encodeURIComponent(attId) + "/" + (shouldShare ? "approve" : "revoke"), {});
      }
    });

    function renderEvent(ev) {
      const p = ev.payload;
      if (ev.kind === "chat") {
        const cls = p.role === "user" ? "user-quote" : "assistant-msg";
        const speakerLabel = (p.speaker && p.speaker.name) ? p.speaker.name : p.role;
        const attHtml = (p.attachments || []).map((a) =>
          '<div class="step-row" style="margin-top:8px;"><div class="step-main"><span class="step-dot ' +
          (a.shared ? "done" : "") + '"></span><span><code>' + esc(a.name) + '</code>' +
          (a.summary ? ' — ' + hl(a.summary) : '') +
          ' <span class="meta-mono">(' + (a.shared ? "画像公開中" : "概要のみ") + ')</span></span></div>' +
          '<button type="button" class="btn-pill-no" style="border:1px solid var(--line-strong);border-radius:999px;padding:2px 9px;" data-att-id="' +
          esc(a.id) + '" data-att-share="' + (!a.shared ? "true" : "false") + '">' + (a.shared ? "隠す" : "見せる") + '</button></div>'
        ).join("");
        return '<div><div class="turn-who"><span>' + esc(speakerLabel) + '</span><span>' + fmtTime(ev.ts) + '</span></div>' +
          '<div class="' + cls + '">' + hl(p.text) + '</div>' + attHtml + '</div>';
      }
      if (ev.kind === "file_change") {
        return '<div class="step-row"><div class="step-main"><span class="step-dot done"></span><span><code>' +
          esc(p.filePath) + '</code>' + (p.diffSummary ? ' — ' + hl(p.diffSummary) : '') +
          '</span></div><span class="step-tag">' + esc(p.changeType) + '</span></div>';
      }
      if (ev.kind === "subagent_summary") {
        const dotCls = p.status === "done" ? "step-dot done" : "step-dot";
        return '<div class="step-row"><div class="step-main"><span class="' + dotCls + '"></span><span><code>' +
          hl(p.title) + '</code>' + (p.summary ? ' — ' + hl(p.summary) : '') +
          '</span></div><span class="step-tag">subagent · ' + esc(p.status) + '</span></div>';
      }
      if (ev.kind === "activity") {
        return '<div class="step-row"><div class="step-main"><span class="step-dot"></span><span><code>' +
          esc(p.toolName) + '</code> — ' + hl(p.summary) +
          '</span></div><span class="step-tag">' + fmtTime(ev.ts) + '</span></div>';
      }
      return "";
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
      setCopyButtonsDisabled(pendingMutations > 0 || latestStreamState !== "active");
      document.getElementById("state-dot").className = st.state === "active" ? "dot" : "dot stopped";
      document.getElementById("pub-meta").textContent = st.publisher.kind + " · " + (data.stream.scope.cutoff.mode === "from_now" ? "今から" : "全体");
      document.getElementById("watching-count").textContent = st.viewerCount + " watching";
      document.getElementById("ttl-remaining").textContent = fmtRem(st.remainingMs);

      document.getElementById("lvl-act").className = st.disclosure.level === "activity_only" ? "active" : "";
      document.getElementById("lvl-chat").className = st.disclosure.level === "activity_plus_chat" ? "active" : "";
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
      knockPill.classList.toggle("hidden", pending.length === 0 || st.state !== "active");
      document.getElementById("knock-count").textContent = String(pending.length);

      document.getElementById("goal-box").innerHTML = st.currentGoal ? hl(st.currentGoal) : "（セッションの最初のゴール待機中...）";
      document.getElementById("files-box").innerHTML = st.activeFiles.map((f) => '<span>' + esc(f) + '</span>').join("");
      document.getElementById("live-wait").classList.toggle("hidden", st.state !== "active");

      const visibleEvents = (data.events || []).filter((e) => e.kind !== "goal_update");
      document.getElementById("feed-box").innerHTML = visibleEvents.map(renderEvent).join("");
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
    .btn-agent {
      border: 0;
      background: var(--text);
      color: var(--bg);
      font-family: var(--font);
      font-size: 12px;
      font-weight: 600;
      padding: 6px 14px;
      border-radius: 999px;
      cursor: pointer;
      transition: opacity 0.14s ease;
    }
    .btn-agent:hover { opacity: 0.88; }
    .knock-card {
      max-width: 400px;
      margin: 88px auto 0;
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
    .knock-input:focus { border-color: rgba(255,255,255,0.34); }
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
      max-width: 472px;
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
  </style>
</head>
<body data-share-url="${shareAttr}">
  <header class="topbar">
    <div class="topbar-in">
      <div class="brand-row">
        <span class="dot" id="g-dot"></span>
        <span class="brand">peekfeed</span>
        <span class="meta-mono" id="g-meta">read-only</span>
      </div>
      <button class="btn-agent hidden" id="btn-open-agent" type="button">Agentに渡す</button>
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
      <h1 class="goal" id="g-goal">読み込み中...</h1>
      <div class="files" id="g-files"></div>
      <div class="feed" id="g-feed"></div>
      <div class="live-wait" id="g-wait">
        <span>live</span><span>·</span><span>次の更新を待機中</span><span class="cursor"></span>
      </div>
    </article>
  </main>

  <div class="sheet-backdrop hidden" id="agent-sheet">
    <div class="sheet">
      <div class="sheet-head">
        <h2>自分のエージェントに渡す（Read-Only）</h2>
        <button class="x-btn" id="btn-close-agent" type="button">×</button>
      </div>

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
    const baseUrl = (document.body.dataset.shareUrl || location.origin).replace(/\\/+$/, "");
    let guestId = null;
    let guestToken = null;
    let admissionMode = "manual";
    let activeTab = "claude";
    const received = [];

    function esc(s) {
      return String(s ?? "")
        .replaceAll("&", "&amp;")
        .replaceAll("<", "&lt;")
        .replaceAll(">", "&gt;")
        .replaceAll('"', "&quot;")
        .replaceAll("'", "&#39;");
    }
    function hl(s) {
      return esc(s).replace(/\\[REDACTED:[A-Z_]+\\]/g, () => '<span class="redact">REDACTED</span>');
    }
    function fmtTime(ts) {
      return new Date(ts).toTimeString().slice(0, 5);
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
        cursor: 'POST ' + baseUrl + '/mcp\\nAuthorization: Bearer ' + (guestToken || "<token>"),
        cli: "bun run src/cli.ts watch " + baseUrl + " --json"
      };
      document.getElementById("mcp-cmd-text").textContent = cmds[activeTab];
      document.querySelectorAll(".mcp-tabs button").forEach((b) => {
        b.classList.toggle("active", b.dataset.tab === activeTab);
      });
    }

    document.querySelectorAll(".mcp-tabs button").forEach((b) => {
      b.onclick = () => { activeTab = b.dataset.tab; updateAgentSheet(); };
    });
    document.getElementById("btn-open-agent").onclick = () => {
      updateAgentSheet();
      document.getElementById("agent-sheet").classList.remove("hidden");
    };
    document.getElementById("btn-close-agent").onclick = () => {
      document.getElementById("agent-sheet").classList.add("hidden");
    };
    document.getElementById("agent-sheet").onclick = (e) => {
      if (e.target.id === "agent-sheet") e.target.classList.add("hidden");
    };
    document.getElementById("copy-prompt").onclick = async (e) => {
      const btn = e.currentTarget || e.target;
      let ok = false;
      try {
        if (navigator.clipboard && navigator.clipboard.writeText) {
          await navigator.clipboard.writeText(document.getElementById("agent-prompt-text").textContent);
          ok = true;
        }
      } catch {}
      btn.textContent = ok ? "Copied" : "Failed";
      setTimeout(() => { btn.textContent = "Copy"; }, 1400);
    };
    document.getElementById("copy-cmd").onclick = async (e) => {
      const btn = e.currentTarget || e.target;
      let ok = false;
      try {
        if (navigator.clipboard && navigator.clipboard.writeText) {
          await navigator.clipboard.writeText(document.getElementById("mcp-cmd-text").textContent);
          ok = true;
        }
      } catch {}
      btn.textContent = ok ? "Copied" : "Failed";
      setTimeout(() => { btn.textContent = "Copy"; }, 1400);
    };
    document.getElementById("btn-qr").onclick = () => {
      document.getElementById("qr-panel").classList.toggle("hidden");
    };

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

    document.getElementById("btn-knock").onclick = () => {
      sendKnock(document.getElementById("inp-name").value.trim());
    };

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
        document.getElementById("g-dot").className = "dot stopped";
        document.getElementById("knock-msg").textContent = "接続できませんでした (" + st.state + ")";
        return;
      }
      setTimeout(pollApproval, 1000);
    }

    function enterLive() {
      document.getElementById("knock-view").classList.add("hidden");
      document.getElementById("live-view").classList.remove("hidden");
      document.getElementById("btn-open-agent").classList.remove("hidden");
      updateAgentSheet();
      refreshStatus();
      const es = new EventSource("/api/stream/sse?token=" + encodeURIComponent(guestToken));
      es.addEventListener("stream_event", (msg) => {
        received.push(JSON.parse(msg.data));
        renderFeed();
        refreshStatus();
      });
      es.addEventListener("revoked", () => {
        document.getElementById("g-dot").className = "dot stopped";
        document.getElementById("g-wait").textContent = "切断されました";
        es.close();
      });
      es.addEventListener("closed", () => {
        document.getElementById("g-dot").className = "dot stopped";
        document.getElementById("g-wait").textContent = "共有が終了しました";
        es.close();
      });
    }

    async function refreshStatus() {
      const res = await fetch("/api/stream/status", {
        headers: { "Authorization": "Bearer " + guestToken },
      });
      if (!res.ok) return;
      const st = await res.json();
      const mins = Math.ceil(st.remainingMs / 60000);
      const rem = mins >= 60 ? Math.floor(mins / 60) + "h " + (mins % 60) + "m" : mins + "m";
      document.getElementById("g-meta").textContent = "read-only · " + rem;
      document.getElementById("g-goal").innerHTML = st.currentGoal ? hl(st.currentGoal) : "セッションを待機中...";
      document.getElementById("g-files").innerHTML = st.activeFiles.map((f) => '<span>' + esc(f) + '</span>').join("");
    }

    function renderFeed() {
      const box = document.getElementById("g-feed");
      const items = received.filter((e) => e.kind !== "goal_update");
      box.innerHTML = items.map((ev, idx) => {
        const p = ev.payload;
        if (ev.kind === "chat") {
          const cls = p.role === "user" ? "user-quote" : "assistant-msg";
          const speakerLabel = (p.speaker && p.speaker.name) ? p.speaker.name : p.role;
          const attHtml = (p.attachments || []).map((a, aIdx) => {
            if (a.shared && a.url && a.kind === "image") {
              return '<div data-img-slot="' + idx + ':' + aIdx + '" style="margin-top:10px;"></div>';
            }
            return '<div class="step-row" style="margin-top:8px;"><div class="step-main"><span class="step-dot"></span><span><code>' +
              esc(a.name) + '</code>' + (a.summary ? ' — ' + hl(a.summary) : '（概要のみ共有）') + '</span></div><span class="step-tag">attachment</span></div>';
          }).join("");
          return '<div><div class="turn-who"><span>' + esc(speakerLabel) + '</span><span>' + fmtTime(ev.ts) + '</span></div>' +
            '<div class="' + cls + '">' + hl(p.text) + '</div>' + attHtml + '</div>';
        }
        if (ev.kind === "file_change") {
          return '<div class="step-row"><div class="step-main"><span class="step-dot done"></span><span><code>' +
            esc(p.filePath) + '</code>' + (p.diffSummary ? ' — ' + hl(p.diffSummary) : '') +
            '</span></div><span class="step-tag">' + esc(p.changeType) + '</span></div>';
        }
        if (ev.kind === "subagent_summary") {
          return '<div class="step-row"><div class="step-main"><span class="step-dot ' + (p.status === "done" ? "done" : "") + '"></span><span><code>' +
            hl(p.title) + '</code>' + (p.summary ? ' — ' + hl(p.summary) : '') +
            '</span></div><span class="step-tag">subagent · ' + esc(p.status) + '</span></div>';
        }
        return '<div class="step-row"><div class="step-main"><span class="step-dot"></span><span><code>' +
          esc(p.toolName) + '</code> — ' + hl(p.summary) +
          '</span></div><span class="step-tag">' + fmtTime(ev.ts) + '</span></div>';
      }).join("");

      box.querySelectorAll("[data-img-slot]").forEach((slot) => {
        const parts = String(slot.getAttribute("data-img-slot") || "").split(":");
        const ev = items[Number(parts[0])];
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

    async function boot() {
      try {
        const res = await fetch("/api/info");
        if (res.ok) {
          const info = await res.json();
          admissionMode = info.admissionMode || "manual";
          if (info.state !== "active") {
            document.getElementById("g-dot").className = "dot stopped";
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
