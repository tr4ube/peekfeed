import { describe, expect, test } from "bun:test";
import { renderLauncherPickerHtml } from "../src/web/picker-ui.ts";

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

    // Quick start cards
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
});
