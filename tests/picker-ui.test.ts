import { describe, expect, test } from "bun:test";
import { renderLauncherPickerHtml } from "../src/web/picker-ui.ts";
import { renderGuestUiHtml, renderHostUiHtml } from "../src/web/ui.ts";

function extractScriptBlocks(html: string): string[] {
  return Array.from(html.matchAll(/<script>([\s\S]*?)<\/script>/g), (m) => m[1] ?? "");
}

function stripScriptAndStyle(html: string): string {
  return html
    .replace(/<script>[\s\S]*?<\/script>/g, "")
    .replace(/<style>[\s\S]*?<\/style>/g, "");
}

function extractClientHelper(scriptBody: string, fnName: string): (...args: unknown[]) => unknown {
  const factory = new Function(
    "document",
    "window",
    "navigator",
    "fetch",
    "setInterval",
    "setTimeout",
    "clearTimeout",
    `
      const noop = () => {};
      const fakeEl = () => ({
        dataset: {},
        classList: { add: noop, remove: noop, toggle: noop },
        setAttribute: noop,
        removeAttribute: noop,
        getAttribute: () => "",
        addEventListener: noop,
        textContent: "",
        innerHTML: "",
        disabled: false,
      });
      if (!document.body) document.body = { dataset: { launcherToken: "t", tunnelAvailable: "true" } };
      if (!document.getElementById) document.getElementById = fakeEl;
      if (!document.querySelectorAll) document.querySelectorAll = () => [];
      if (!document.addEventListener) document.addEventListener = noop;
      ${scriptBody}
      return ${fnName};
    `,
  );
  return factory(
    { visibilityState: "hidden" },
    { scrollTo: () => {} },
    {},
    async () => ({ ok: false, status: 500, json: async () => ({}) }),
    () => 0,
    () => 0,
    () => {},
  ) as (...args: unknown[]) => unknown;
}

describe("Local Session Picker Web UI (picker-ui.ts)", () => {
  test("parses cleanly via new Function and contains zero inline event handlers", () => {
    const html = renderLauncherPickerHtml({
      launcherToken: "dummy-launcher-token-1234",
      workspaceName: "peekfeed",
      tunnelAvailable: true,
    });

    const scripts = extractScriptBlocks(html);
    expect(scripts.length).toBe(1);
    for (const scriptBody of scripts) {
      expect(() => new Function(scriptBody)).not.toThrow();
    }

    // Zero inline on*= handlers anywhere in HTML or JS-generated markup
    expect(html).not.toMatch(/\bonclick\s*=/i);
    expect(html).not.toMatch(/\bonerror\s*=/i);
    expect(html).not.toMatch(/\bonload\s*=/i);
    expect(html).not.toMatch(/\bonmouseover\s*=/i);
    const markupOnly = stripScriptAndStyle(html);
    expect(markupOnly).not.toMatch(/\son[a-z]+\s*=/i);
  });

  test("safely escapes XSS payloads in launcherToken and workspaceName", () => {
    const xssToken = `tok"'><script>alert('tok')</script>&x=" onmouseover="alert(1)`;
    const xssWorkspace = `<img src=x onerror=alert(1)>'&"repo</title><script>evil()</script>`;

    const html = renderLauncherPickerHtml({
      launcherToken: xssToken,
      workspaceName: xssWorkspace,
      tunnelAvailable: true,
    });

    // Must still have exactly 1 valid <script> block (no </script> breakout)
    const scripts = extractScriptBlocks(html);
    expect(scripts.length).toBe(1);
    expect(() => new Function(scripts[0]!)).not.toThrow();

    // Raw dangerous substrings must never appear unescaped (no attribute or tag breakout)
    expect(html).not.toContain("<script>alert('tok')</script>");
    expect(html).not.toContain("<script>evil()</script>");
    expect(html).not.toContain("<img src=x onerror=alert(1)>");
    expect(html).not.toContain('" onmouseover=');
    expect(html).not.toContain("onerror=alert(1)>");

    // Verify no actual HTML tag has an injected on*= attribute
    const markupOnly = stripScriptAndStyle(html);
    const tags = markupOnly.match(/<[^>]+>/g) ?? [];
    for (const tag of tags) {
      const withoutQuotedValues = tag.replace(/"[^"]*"/g, '""');
      expect(withoutQuotedValues).not.toMatch(/\son[a-z]+\s*=/i);
    }

    // Escaped entities must be present for &, <, >, ", '
    expect(html).toContain("&lt;img src=x onerror=alert(1)&gt;&#39;&amp;&quot;repo");
    expect(html).toContain(
      `data-launcher-token="tok&quot;&#39;&gt;&lt;script&gt;alert(&#39;tok&#39;)&lt;/script&gt;&amp;x=&quot; onmouseover=&quot;alert(1)"`,
    );
  });

  test("renders T3 dark workbench styling, header, active card, options, sessions, and quick-start controls", () => {
    const html = renderLauncherPickerHtml({
      launcherToken: "dummy-token",
      workspaceName: "my-workspace",
      tunnelAvailable: true,
    });

    // T3 dark workbench color tokens and 48px sticky topbar
    expect(html).toContain("--bg: #0d0e11;");
    expect(html).toContain("--surface: #15171c;");
    expect(html).toContain("--surface-2: #1b1e26;");
    expect(html).toContain("--line: rgba(255, 255, 255, 0.075);");
    expect(html).toContain("--text: #eceef2;");
    expect(html).toContain("--text-2: #8e95a5;");
    expect(html).toContain("--text-3: #5f6675;");
    expect(html).toContain("--live: #34d399;");
    expect(html).toContain("min-height: 48px;");

    // Top bar elements
    expect(html).toContain("peekfeed");
    expect(html).toContain("my-workspace");
    expect(html).toContain("127.0.0.1 ローカル専用");
    expect(html).toContain("↻ 更新");

    // Active share card actions & security link attributes
    expect(html).toContain('id="active-share-card"');
    expect(html).toContain('id="active-freshness"');
    expect(html).toContain("Discord用コピー");
    expect(html).toContain("URLコピー");
    expect(html).toContain("ホスト管理画面 ↗");
    expect(html).toContain("ゲスト画面 ↗");
    expect(html).toContain("共有を停止");
    expect(html).toContain('id="link-host-ui" class="btn-secondary hidden" target="_blank" rel="noopener noreferrer"');
    expect(html).toContain('id="link-guest-ui" class="btn-secondary hidden" target="_blank" rel="noopener noreferrer"');

    // Share options controls
    expect(html).toContain('data-online="true"');
    expect(html).toContain('data-online="false"');
    expect(html).toContain("🌐 オンライン (Cloudflare)");
    expect(html).toContain("ローカルのみ");
    expect(html).toContain('data-level="activity_plus_chat"');
    expect(html).toContain('data-level="chat_only"');
    expect(html).toContain('data-level="activity_only"');
    expect(html).toContain('data-admission="auto"');
    expect(html).toContain('data-admission="manual"');
    expect(html).toContain('data-ttl="30m"');
    expect(html).toContain('data-ttl="1h"');
    expect(html).toContain('data-ttl="4h"');
    expect(html).toContain('data-share-all="false"');
    expect(html).toContain('data-share-all="true"');

    // Detected sessions & collapsed other-projects <details>
    expect(html).toContain("このプロジェクトのセッション");
    expect(html).toContain("他のプロジェクトの最近のセッション");
    expect(html).toContain('<details id="other-sessions-details" class="other-details hidden">');
    expect(html).not.toMatch(/<details[^>]*\bopen\b/i);
    expect(html).toContain("data-start-session");

    // Quick start cards (Universal Live Workspace + Push Ingest + Demo)
    expect(html).toContain('data-start-mode="workspace_live"');
    expect(html).toContain("UNIVERSAL LIVE");
    expect(html).toContain("このワークスペースをライブ共有");
    expect(html).toContain("ワークスペース共有を開始");
    expect(html).toContain("T3 / Antigravity / Cursor など全アプリ対応。ファイル変更・差分・Git を約300msで自動ライブ配信（Push / メモ受信口も同時起動）。");
    expect(html).toContain('data-start-mode="t3_ingest"');
    expect(html).toContain('data-start-mode="demo"');
    expect(html).toContain("/api/host/ingest/t3");
    expect(html).toContain("安全デモを試す");

    // API endpoints & busy loading strings
    expect(html).toContain("/api/launcher/sessions");
    expect(html).toContain("/api/launcher/active");
    expect(html).toContain("/api/launcher/start");
    expect(html).toContain("/api/launcher/stop");
    expect(html).toContain("Authorization");
    expect(html).toContain("Bearer ");
    expect(html).toContain("起動中...");
    expect(html).toContain("トンネル接続中...");
    expect(html).toContain("停止中...");
  });

  test("handles tunnelAvailable true vs false properly", () => {
    const withTunnel = renderLauncherPickerHtml({
      launcherToken: "tok",
      workspaceName: "ws",
      tunnelAvailable: true,
    });
    expect(withTunnel).toContain('data-tunnel-available="true"');
    expect(withTunnel).toContain(
      '<button type="button" class="seg-btn active live-accent" data-online="true" aria-pressed="true">🌐 オンライン (Cloudflare)</button>',
    );
    expect(withTunnel).toContain(
      '<button type="button" class="seg-btn" data-online="false" aria-pressed="false">ローカルのみ</button>',
    );

    const withoutTunnel = renderLauncherPickerHtml({
      launcherToken: "tok",
      workspaceName: "ws",
      tunnelAvailable: false,
    });
    expect(withoutTunnel).toContain('data-tunnel-available="false"');
    expect(withoutTunnel).toMatch(
      /<button type="button" class="seg-btn" data-online="true" aria-pressed="false" disabled title="[^"]+">🌐 オンライン \(Cloudflare\)<\/button>/,
    );
    expect(withoutTunnel).toContain(
      '<button type="button" class="seg-btn active" data-online="false" aria-pressed="true">ローカルのみ</button>',
    );
  });

  test("client helpers enforce safe URL check, strict HTML/attr escaping, and honest clipboard failure", async () => {
    const html = renderLauncherPickerHtml({
      launcherToken: "tok",
      workspaceName: "ws",
      tunnelAvailable: true,
    });
    const scriptBody = extractScriptBlocks(html)[0]!;

    const isSafeHttpUrl = extractClientHelper(scriptBody, "isSafeHttpUrl") as (u: unknown) => boolean;
    expect(isSafeHttpUrl("https://abc.trycloudflare.com/share")).toBe(true);
    expect(isSafeHttpUrl("http://127.0.0.1:4321/host")).toBe(true);
    expect(isSafeHttpUrl("javascript:alert(1)")).toBe(false);
    expect(isSafeHttpUrl("data:text/html,<script>alert(1)</script>")).toBe(false);
    expect(isSafeHttpUrl("file:///etc/passwd")).toBe(false);
    expect(isSafeHttpUrl("")).toBe(false);
    expect(isSafeHttpUrl(null)).toBe(false);

    const clientEsc = extractClientHelper(scriptBody, "esc") as (s: unknown) => string;
    const clientEscapeAttr = extractClientHelper(scriptBody, "escapeAttr") as (s: unknown) => string;
    expect(clientEsc(`<>&"'`)).toBe("&lt;&gt;&amp;&quot;&#39;");
    expect(clientEscapeAttr(`<>&"'`)).toBe("&lt;&gt;&amp;&quot;&#39;");

    // Verify copyTextStrict returns false when clipboard is unavailable or rejects
    const copyFactory = new Function(
      "navigator",
      `
        const document = {
          body: { dataset: { launcherToken: "t", tunnelAvailable: "true" } },
          visibilityState: "hidden",
          getElementById: () => ({
            classList: { add() {}, remove() {}, toggle() {} },
            setAttribute() {},
            removeAttribute() {},
            addEventListener() {},
          }),
          querySelectorAll: () => [],
          addEventListener: () => {},
        };
        const window = { scrollTo() {} };
        const fetch = async () => ({ ok: false, status: 500, json: async () => ({}) });
        const setInterval = () => 0;
        const setTimeout = () => 0;
        const clearTimeout = () => {};
        ${scriptBody}
        return copyTextStrict;
      `,
    );

    const copyNoClipboard = copyFactory({}) as (text: string) => Promise<boolean>;
    expect(await copyNoClipboard("hello")).toBe(false);

    const copyRejecting = copyFactory({
      clipboard: {
        writeText: async () => {
          throw new Error("Permission denied");
        },
      },
    }) as (text: string) => Promise<boolean>;
    expect(await copyRejecting("hello")).toBe(false);

    let written = "";
    const copyWorking = copyFactory({
      clipboard: {
        writeText: async (text: string) => {
          written = text;
        },
      },
    }) as (text: string) => Promise<boolean>;
    expect(await copyWorking("discord-text")).toBe(true);
    expect(written).toBe("discord-text");
  });

  test("picker handles workspace_live start, workspace badge, active-freshness pill, and CLI hints safely", async () => {
    const html = renderLauncherPickerHtml({
      launcherToken: "dummy-launcher-token",
      workspaceName: "peekfeed",
      tunnelAvailable: true,
    });
    const scriptBody = extractScriptBlocks(html)[0]!;

    const makeClassList = () => {
      const set = new Set<string>();
      return {
        add: (...cls: string[]) => cls.forEach((c) => set.add(c)),
        remove: (...cls: string[]) => cls.forEach((c) => set.delete(c)),
        toggle: (c: string, force?: boolean) => {
          if (force === undefined) {
            if (set.has(c)) set.delete(c);
            else set.add(c);
          } else if (force) set.add(c);
          else set.delete(c);
        },
        contains: (c: string) => set.has(c),
      };
    };

    const makeEl = (id = "") => ({
      id,
      className: "",
      classList: makeClassList(),
      textContent: "",
      innerHTML: "",
      title: "",
      href: "",
      disabled: false,
      dataset: {} as Record<string, string>,
      setAttribute: () => {},
      removeAttribute: () => {},
      getAttribute: () => "",
      addEventListener: () => {},
    });

    const elements = new Map<string, ReturnType<typeof makeEl>>();
    const getEl = (id: string) => {
      let el = elements.get(id);
      if (!el) {
        el = makeEl(id);
        elements.set(id, el);
      }
      return el;
    };

    const docListeners = new Map<string, Array<(e: unknown) => void>>();
    const fetchCalls: Array<{ url: string; init?: RequestInit }> = [];

    const fakeFetch = async (url: string, init?: RequestInit) => {
      fetchCalls.push({ url, init });
      if (url === "/api/launcher/start") {
        return {
          ok: true,
          status: 200,
          json: async () => ({
            share: {
              shareUrl: "https://ws.trycloudflare.com",
              localUrl: "http://127.0.0.1:4321",
              hostUiUrl: "http://127.0.0.1:4321/host?token=abc",
              title: "peekfeed workspace",
              agent: "workspace",
              tunnelActive: true,
              disclosureLevel: "activity_plus_chat",
              admissionMode: "auto",
              expiresAt: Date.now() + 3_600_000,
              ingestUrl: "http://127.0.0.1:4321/api/host/ingest",
              t3IngestUrl: "http://127.0.0.1:4321/api/host/ingest/t3",
              freshness: {
                mode: "workspace_live",
                label: "Workspace Live <img onerror=alert(1)>",
                workspaceLive: true,
                lastChatSyncAt: Date.now() - 120_000,
              },
            },
          }),
        };
      }
      if (url === "/api/launcher/active") {
        return { ok: true, status: 200, json: async () => ({ active: false, share: null }) };
      }
      if (url === "/api/launcher/sessions") {
        return { ok: true, status: 200, json: async () => ({ sessions: [] }) };
      }
      return { ok: false, status: 404, json: async () => ({}) };
    };

    const api = new Function(
      "document",
      "window",
      "navigator",
      "fetch",
      "setInterval",
      "setTimeout",
      "clearTimeout",
      `
        ${scriptBody}
        return {
          formatAgentLabel,
          formatAgentClass,
          setActiveShare: (s) => { activeShare = s; renderActiveShare(); },
        };
      `,
    )(
      {
        visibilityState: "visible",
        body: { dataset: { launcherToken: "dummy-launcher-token", tunnelAvailable: "true" } },
        getElementById: (id: string) => getEl(id),
        querySelectorAll: () => [],
        addEventListener: (type: string, fn: (e: unknown) => void) => {
          const list = docListeners.get(type) ?? [];
          list.push(fn);
          docListeners.set(type, list);
        },
      },
      { scrollTo: () => {} },
      {},
      fakeFetch,
      () => 0,
      () => 0,
      () => {},
    ) as {
      formatAgentLabel: (a: string) => string;
      formatAgentClass: (a: string) => string;
      setActiveShare: (s: Record<string, unknown>) => void;
    };

    expect(api.formatAgentLabel("workspace")).toBe("Workspace Live");
    expect(api.formatAgentClass("workspace")).toBe("workspace");

    // Simulate clicking data-start-mode="workspace_live"
    const clickHandlers = docListeners.get("click") ?? [];
    const fakeBtn = {
      disabled: false,
      getAttribute: (attr: string) => (attr === "data-start-mode" ? "workspace_live" : null),
      closest: (sel: string) => (sel === "[data-start-mode]" ? fakeBtn : null),
    };
    for (const h of clickHandlers) {
      h({ target: fakeBtn });
    }
    await new Promise((r) => setTimeout(r, 20));

    const startReq = fetchCalls.find((c) => c.url === "/api/launcher/start");
    expect(startReq).toBeDefined();
    const sentBody = JSON.parse(String(startReq!.init?.body ?? "{}")) as Record<string, unknown>;
    expect(sentBody.target).toEqual({ kind: "workspace_live" });
    expect(sentBody.online).toBe(true);
    expect(sentBody.level).toBe("activity_plus_chat");

    // Active share card reflects workspace emerald styling, freshness textContent (no innerHTML), and note CLI hint
    expect(getEl("active-agent").textContent).toBe("Workspace Live");
    expect(getEl("active-agent").className).toBe("agent-badge workspace");
    expect(getEl("active-freshness").textContent).toBe("Workspace Live <img onerror=alert(1)>");
    expect(getEl("active-freshness").innerHTML).toBe("");
    expect(getEl("active-freshness").className).toBe("meta-chip emerald");
    expect(getEl("active-freshness").title).toContain("最終チャット同期");
    expect(getEl("active-ingest-note").textContent).toContain('CLI: bun run src/cli.ts note "..."');

    // T3 active share keeps t3 CLI hint and amber tint for snapshot_push
    api.setActiveShare({
      shareUrl: "http://127.0.0.1:4321",
      localUrl: "http://127.0.0.1:4321",
      hostUiUrl: "http://127.0.0.1:4321/host?token=abc",
      title: "T3 thread",
      agent: "t3",
      tunnelActive: false,
      disclosureLevel: "activity_plus_chat",
      admissionMode: "auto",
      expiresAt: Date.now() + 3_600_000,
      t3IngestUrl: "http://127.0.0.1:4321/api/host/ingest/t3",
      hostMetaPath: "/tmp/host.json",
      freshness: { mode: "snapshot_push", label: "Snapshot Push" },
    });
    expect(getEl("active-freshness").textContent).toBe("Snapshot Push");
    expect(getEl("active-freshness").className).toBe("meta-chip amber");
    expect(getEl("active-ingest-note").textContent).toContain("CLI: bun run src/cli.ts ingest t3");
  });
});

describe("Web UI Freshness Badges & Host Quick-Note Bar (ui.ts)", () => {
  test("Guest & Host UI scripts parse cleanly, have zero inline on*= handlers, and escape XSS", () => {
    const cleanGuestHtml = renderGuestUiHtml({ shareUrl: "https://example.test/share" });
    const cleanHostHtml = renderHostUiHtml({
      hostToken: "dummy-host-token-clean",
      shareUrl: "https://example.test/share",
    });

    for (const html of [cleanGuestHtml, cleanHostHtml]) {
      const scripts = extractScriptBlocks(html);
      expect(scripts.length).toBe(1);
      expect(() => new Function(scripts[0]!)).not.toThrow();

      expect(html).not.toMatch(/\bonclick\s*=/i);
      expect(html).not.toMatch(/\bonerror\s*=/i);
      expect(html).not.toMatch(/\bonload\s*=/i);
      expect(html).not.toMatch(/\bonmouseover\s*=/i);

      const markupOnly = stripScriptAndStyle(html);
      expect(markupOnly).not.toMatch(/\son[a-z]+\s*=/i);
    }

    const xssPayload = `tok"'><script>alert(1)</script>&x=" onclick="evil()`;
    const xssGuestHtml = renderGuestUiHtml({ shareUrl: `https://example.test/?q=${xssPayload}` });
    const xssHostHtml = renderHostUiHtml({
      hostToken: xssPayload,
      shareUrl: `https://example.test/?q=${xssPayload}`,
    });

    for (const html of [xssGuestHtml, xssHostHtml]) {
      const scripts = extractScriptBlocks(html);
      expect(scripts.length).toBe(1);
      expect(() => new Function(scripts[0]!)).not.toThrow();

      expect(html).not.toContain("<script>alert(1)</script>");
      expect(html).not.toContain('" onclick="evil()');

      const markupOnly = stripScriptAndStyle(html);
      const tags = markupOnly.match(/<[^>]+>/g) ?? [];
      for (const tag of tags) {
        const withoutQuotedValues = tag.replace(/"[^"]*"/g, '""');
        expect(withoutQuotedValues).not.toMatch(/\son[a-z]+\s*=/i);
      }
    }

    // Freshness badge DOM markers in both Guest & Host topbars
    expect(cleanGuestHtml).toContain('id="g-freshness-pill"');
    expect(cleanGuestHtml).toContain('id="g-freshness-label"');
    expect(cleanHostHtml).toContain('id="host-freshness-pill"');
    expect(cleanHostHtml).toContain('id="host-freshness-label"');

    // Host 1-line Goal / Quick Note bar DOM markers
    expect(cleanHostHtml).toContain('id="host-note-input"');
    expect(cleanHostHtml).toContain('placeholder="ゴールを設定 / 一言メモをライブ送信..."');
    expect(cleanHostHtml).toContain('id="btn-host-set-goal"');
    expect(cleanHostHtml).toContain("ゴール設定");
    expect(cleanHostHtml).toContain('id="btn-host-post-note"');
    expect(cleanHostHtml).toContain("メモ送信");
    expect(cleanHostHtml).toContain("/api/host/ingest");
  });

  test("Freshness badge helper renders live/amber classes, fallbacks, tooltips, and strict textContent", () => {
    const guestHtml = renderGuestUiHtml({ shareUrl: "https://example.test" });
    const scriptBody = extractScriptBlocks(guestHtml)[0]!;
    const startIdx = scriptBody.indexOf("function esc(s)");
    const endIdx = scriptBody.indexOf("function wireSharedFeedHandlers(");
    const helperSrc = scriptBody.slice(startIdx, endIdx);

    const helpers = new Function(
      "window",
      `${helperSrc}\nreturn { resolveFreshnessView, applyFreshnessBadge };`,
    )({}) as {
      resolveFreshnessView: (st: unknown) => { mode: string; label: string; variant: string; tooltip: string };
      applyFreshnessBadge: (
        pill: { className: string; title: string },
        label: { textContent: string; innerHTML: string },
        st: unknown,
      ) => void;
    };

    // Live modes get emerald "live" variant
    for (const mode of ["transcript_live", "workspace_live", "hybrid_live"] as const) {
      const info = helpers.resolveFreshnessView({ freshness: { mode, label: "Live Label" } });
      expect(info.variant).toBe("live");
      expect(info.label).toBe("Live Label");
    }

    // Snapshot / demo get "amber" variant
    for (const mode of ["snapshot_push", "demo"] as const) {
      const info = helpers.resolveFreshnessView({ freshness: { mode, label: "Static Label" } });
      expect(info.variant).toBe("amber");
    }

    // workspace_live / snapshot_push with lastChatSyncAt add tooltip suffix
    const wsSync = helpers.resolveFreshnessView({
      freshness: { mode: "workspace_live", label: "Workspace Live", lastChatSyncAt: Date.now() - 65_000 },
    });
    expect(wsSync.tooltip).toContain("最終チャット同期");

    // Fallback when freshness is absent
    const fallback = helpers.resolveFreshnessView({ publisher: { kind: "workspace" } });
    expect(fallback.mode).toBe("workspace_live");
    expect(fallback.label).toBe("Workspace Live");
    expect(fallback.variant).toBe("live");

    // Strict textContent (never innerHTML) even with untrusted XSS label
    const pill = { className: "freshness-pill hidden", title: "" };
    const label = { textContent: "", innerHTML: "" };
    helpers.applyFreshnessBadge(pill, label, {
      freshness: { mode: "hybrid_live", label: "<img src=x onerror=alert(1)>" },
    });
    expect(pill.className).toBe("freshness-pill live");
    expect(label.textContent).toBe("<img src=x onerror=alert(1)>");
    expect(label.innerHTML).toBe("");
  });

  test("Host 1-line Goal / Quick Note bar POSTs goal_update & message to /api/host/ingest and handles errors", async () => {
    const hostHtml = renderHostUiHtml({
      hostToken: "dummy-host-token-999",
      shareUrl: "https://host.example.test",
    });
    const scriptBody = extractScriptBlocks(hostHtml)[0]!;

    const makeClassList = () => {
      const set = new Set<string>();
      return {
        add: (...cls: string[]) => cls.forEach((c) => set.add(c)),
        remove: (...cls: string[]) => cls.forEach((c) => set.delete(c)),
        toggle: (c: string, force?: boolean) => {
          if (force === undefined) {
            if (set.has(c)) set.delete(c);
            else set.add(c);
          } else if (force) set.add(c);
          else set.delete(c);
        },
        contains: (c: string) => set.has(c),
      };
    };

    const makeEl = (id = "") => {
      const listeners = new Map<string, Array<(e: unknown) => void>>();
      return {
        id,
        className: "",
        classList: makeClassList(),
        textContent: "",
        innerHTML: "",
        value: "",
        title: "",
        disabled: false,
        dataset: {} as Record<string, string>,
        listeners,
        addEventListener: (type: string, fn: (e: unknown) => void) => {
          const list = listeners.get(type) ?? [];
          list.push(fn);
          listeners.set(type, list);
        },
        querySelectorAll: () => [],
        focus: () => {},
      };
    };

    const elements = new Map<string, ReturnType<typeof makeEl>>();
    const getEl = (id: string) => {
      let el = elements.get(id);
      if (!el) {
        el = makeEl(id);
        elements.set(id, el);
      }
      return el;
    };

    const ingestRequests: Array<{ auth: string; body: Record<string, unknown> }> = [];
    let failNextIngest = false;

    const fakeFetch = async (url: string, init?: RequestInit) => {
      if (url === "/api/host/ingest") {
        const hdrs = (init?.headers ?? {}) as Record<string, string>;
        const parsed = JSON.parse(String(init?.body ?? "{}")) as Record<string, unknown>;
        ingestRequests.push({ auth: hdrs["Authorization"] ?? "", body: parsed });
        if (failNextIngest) {
          failNextIngest = false;
          return { ok: false, status: 400, json: async () => ({ error: "Invalid payload" }) };
        }
        if (parsed.text === "DROPPED_NOTE") {
          return { ok: true, status: 200, json: async () => ({ status: "dropped", reason: "blocked_content" }) };
        }
        return { ok: true, status: 200, json: async () => ({ status: "emitted", seq: 1 }) };
      }
      if (url === "/api/host/state") {
        return {
          ok: true,
          status: 200,
          json: async () => ({
            shareUrl: "https://host.example.test",
            discordShareText: "share",
            status: {
              state: "active",
              publisher: { kind: "workspace" },
              freshness: {
                mode: "workspace_live",
                label: "Workspace Live",
                workspaceLive: true,
                lastChatSyncAt: Date.now() - 30_000,
              },
              viewerCount: 1,
              remainingMs: 3_600_000,
              admissionMode: "auto",
              disclosure: { level: "activity_plus_chat", includeRawStdout: false },
              currentGoal: "Initial goal",
              activeFiles: [],
            },
            stream: { scope: { cutoff: { mode: "from_now" } } },
            pendingKnocks: [],
            events: [],
          }),
        };
      }
      return { ok: false, status: 404, json: async () => ({}) };
    };

    const fakeDoc = {
      body: { dataset: { hostToken: "dummy-host-token-999", shareUrl: "https://host.example.test" } },
      getElementById: (id: string) => getEl(id),
      querySelectorAll: () => [],
      createElement: () => makeEl(),
    };

    const api = new Function(
      "window",
      "document",
      "navigator",
      "fetch",
      "setTimeout",
      "clearTimeout",
      "setInterval",
      "Element",
      "HTMLDetailsElement",
      `${scriptBody}\nreturn { submitHostQuickNote, refresh };`,
    )(
      {},
      fakeDoc,
      { clipboard: { writeText: async () => {} } },
      fakeFetch,
      () => 1,
      () => {},
      () => 1,
      class {},
      class {},
    ) as {
      submitHostQuickNote: (kind: "goal" | "note") => Promise<void>;
      refresh: () => Promise<boolean>;
    };

    await api.refresh();
    expect(getEl("host-freshness-label").textContent).toBe("Workspace Live");
    expect(getEl("host-freshness-pill").className).toBe("freshness-pill live");
    expect(getEl("host-freshness-pill").title).toContain("最終チャット同期");

    // 1. Set goal via button click
    const inputEl = getEl("host-note-input");
    inputEl.value = "Ship universal workspace live mode";
    await api.submitHostQuickNote("goal");
    expect(ingestRequests.length).toBe(1);
    expect(ingestRequests[0]!.auth).toBe("Bearer dummy-host-token-999");
    expect(ingestRequests[0]!.body.kind).toBe("goal_update");
    expect(ingestRequests[0]!.body.goal).toBe("Ship universal workspace live mode");
    expect(String(ingestRequests[0]!.body.id)).toMatch(/^host-goal-\d+$/);
    expect(inputEl.value).toBe("");

    // 2. Post quick note via Enter keydown
    inputEl.value = "Deploying fix now";
    const keydowns = inputEl.listeners.get("keydown") ?? [];
    expect(keydowns.length).toBe(1);
    keydowns[0]!({ key: "Enter", shiftKey: false, isComposing: false, preventDefault: () => {} });
    await new Promise((r) => setTimeout(r, 20));
    expect(ingestRequests.length).toBe(2);
    expect(ingestRequests[1]!.body.kind).toBe("message");
    expect(ingestRequests[1]!.body.role).toBe("assistant");
    expect(ingestRequests[1]!.body.speaker).toEqual({ name: "Host", kind: "human" });
    expect(ingestRequests[1]!.body.text).toBe("Deploying fix now");
    expect(String(ingestRequests[1]!.body.id)).toMatch(/^host-note-\d+$/);
    expect(inputEl.value).toBe("");

    // 3. Goal > 500 chars is rejected client-side with inline feedback
    inputEl.value = "x".repeat(501);
    await api.submitHostQuickNote("goal");
    expect(ingestRequests.length).toBe(2);
    expect(getEl("host-note-feedback").textContent).toContain("500");

    // 4. Dropped response (HTTP 200 with status:"dropped") preserves draft and shows inline error
    inputEl.value = "DROPPED_NOTE";
    await api.submitHostQuickNote("note");
    expect(inputEl.value).toBe("DROPPED_NOTE");
    expect(getEl("host-note-feedback").className).toContain("err");
    expect(getEl("host-note-feedback").textContent).toContain("blocked_content");

    // 5. Server error preserves input text and displays crisp inline error feedback
    inputEl.value = "Retry me";
    failNextIngest = true;
    await api.submitHostQuickNote("note");
    expect(ingestRequests.length).toBe(4);
    expect(inputEl.value).toBe("Retry me");
    expect(getEl("host-note-feedback").className).toContain("err");
    expect(getEl("host-note-feedback").textContent).toContain("Invalid payload");
  });
});
