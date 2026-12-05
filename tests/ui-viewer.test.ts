import { describe, expect, test } from "bun:test";
import {
  BROWSER_MARKDOWN_SCRIPT,
  MARKDOWN_CSS,
  renderGuestUiHtml,
  renderHostUiHtml,
  renderSafeDiff,
  renderSafeMarkdown,
} from "../src/index.ts";

function extractScriptBlocks(html: string): string[] {
  return Array.from(html.matchAll(/<script>([\s\S]*?)<\/script>/g), (m) => m[1] ?? "");
}

function stripScriptAndStyle(html: string): string {
  return html
    .replace(/<script>[\s\S]*?<\/script>/g, "")
    .replace(/<style>[\s\S]*?<\/style>/g, "");
}

describe("Web UI Viewer (Guest & Host)", () => {
  test("index.ts exports markdown helpers and browser assets", () => {
    expect(typeof renderSafeMarkdown).toBe("function");
    expect(typeof renderSafeDiff).toBe("function");
    expect(typeof BROWSER_MARKDOWN_SCRIPT).toBe("string");
    expect(typeof MARKDOWN_CSS).toBe("string");

    // Verify BROWSER_MARKDOWN_SCRIPT executes cleanly and attaches peekfeedMarkdown
    const fakeRoot: Record<string, unknown> = {};
    const runner = new Function("window", BROWSER_MARKDOWN_SCRIPT);
    runner(fakeRoot);
    const api = fakeRoot.peekfeedMarkdown as {
      renderSafeMarkdown: (md: string) => string;
      renderSafeDiff: (diff: string) => string;
    };
    expect(api).toBeDefined();
    expect(api.renderSafeMarkdown("**hello**")).toContain("<strong>hello</strong>");
    expect(api.renderSafeDiff("+added\n-removed")).toContain("diff-add");
  });

  test("renderGuestUiHtml parses cleanly with zero inline event handlers and embeds all viewer features", () => {
    const html = renderGuestUiHtml({
      shareUrl: "https://guest.example.test",
    });

    // All inline <script> blocks must be valid JavaScript
    const scripts = extractScriptBlocks(html);
    expect(scripts.length).toBeGreaterThan(0);
    for (const scriptBody of scripts) {
      expect(() => new Function(scriptBody)).not.toThrow();
    }

    // Zero inline onclick=/onerror=/onload= or any on*= attributes in HTML markup
    expect(html).not.toMatch(/\bonclick\s*=/i);
    expect(html).not.toMatch(/\bonerror\s*=/i);
    expect(html).not.toMatch(/\bonload\s*=/i);
    const markupOnly = stripScriptAndStyle(html);
    expect(markupOnly).not.toMatch(/\son[a-z]+\s*=/i);

    // Markdown & Diff CSS + runtime integration + code copy handler
    expect(html).toContain(".md-body");
    expect(html).toContain(".diff-block");
    expect(html).toContain("peekfeedMarkdown");
    expect(html).toContain("renderSafeMarkdown");
    expect(html).toContain("renderSafeDiff");
    expect(html).toContain('.md-copy-btn[data-copy-code]');

    // 3-way Guest view switcher & counts
    expect(html).toContain('data-guest-view="all"');
    expect(html).toContain('data-guest-view="chat_only"');
    expect(html).toContain('data-guest-view="activity_only"');
    expect(html).toContain("すべて");
    expect(html).toContain("会話のみ");
    expect(html).toContain("ログのみ");
    expect(html).toContain('data-count-for="all"');
    expect(html).toContain('data-count-for="chat_only"');
    expect(html).toContain('data-count-for="activity_only"');

    // Live SSE disclosure listener + resync of /api/stream/status & /api/stream/events
    expect(html).toContain('addEventListener("disclosure"');
    expect(html).toContain("allowedGuestViews");
    expect(html).toContain("/api/stream/status");
    expect(html).toContain("/api/stream/events");
    expect(html).toContain("ホスト設定により会話のみ公開中");
    expect(html).toContain("ホスト設定によりログのみ公開中");
    expect(html).toContain("Agentにはホスト許可範囲のフルストリームが渡されます");

    // Collapsible tool bursts, rich file changes, rich subagent cards
    expect(html).toContain("expandedBursts");
    expect(html).toContain("data-burst-toggle");
    expect(html).toContain("diff-details");
    expect(html).toContain("subagent-card");
    expect(html).toContain("chg-create");
    expect(html).toContain("chg-modify");
    expect(html).toContain("chg-delete");
    expect(html).toContain("chg-rename");

    // Utility bar: search, active file chips, smart auto-scroll jump pill, 1-click Agent copy, header badges
    expect(html).toContain('id="g-search"');
    expect(html).toContain('id="g-search-clear"');
    expect(html).toContain('id="g-search-meta"');
    expect(html).toContain('id="g-files"');
    expect(html).toContain("data-file-filter");
    expect(html).toContain('id="btn-jump-latest"');
    expect(html).toContain("↓ 新着");
    expect(html).toContain('id="btn-copy-agent"');
    expect(html).toContain("Agentに読ませる");
    expect(html).toContain("/context.md");
    expect(html).toContain("bun run src/cli.ts mcp ");
    expect(html).toContain("自動マスク保護中");
    expect(html).toContain("LIVE");
    expect(html).toContain("STOPPED");
    expect(html).toContain("EXPIRED");

    // Safe DOM-based <img> creation
    expect(html).toContain('document.createElement("img")');
    expect(markupOnly).not.toContain("<img ");
  });

  test("renderHostUiHtml parses cleanly with zero inline event handlers and upgrades to 3-mode disclosure ceiling", () => {
    const html = renderHostUiHtml({
      hostToken: "dummy-host-token-xyz",
      shareUrl: "https://host.example.test",
    });

    // All inline <script> blocks must be valid JavaScript
    const scripts = extractScriptBlocks(html);
    expect(scripts.length).toBeGreaterThan(0);
    for (const scriptBody of scripts) {
      expect(() => new Function(scriptBody)).not.toThrow();
    }

    // Zero inline onclick=/onerror=/onload= or any on*= attributes in HTML markup
    expect(html).not.toMatch(/\bonclick\s*=/i);
    expect(html).not.toMatch(/\bonerror\s*=/i);
    expect(html).not.toMatch(/\bonload\s*=/i);
    const markupOnly = stripScriptAndStyle(html);
    expect(markupOnly).not.toMatch(/\son[a-z]+\s*=/i);

    // 3-mode disclosure ceiling buttons
    expect(html).toContain('id="lvl-all"');
    expect(html).toContain('id="lvl-chat-only"');
    expect(html).toContain('id="lvl-act"');
    expect(html).toContain("activity_plus_chat");
    expect(html).toContain("chat_only");
    expect(html).toContain("activity_only");
    expect(html).toContain("すべて");
    expect(html).toContain("会話のみ");
    expect(html).toContain("ログのみ");

    // Markdown, Diff, Bursts, Subagent cards, and code copy in Host Preview
    expect(html).toContain(".md-body");
    expect(html).toContain(".diff-block");
    expect(html).toContain("peekfeedMarkdown");
    expect(html).toContain("renderSafeMarkdown");
    expect(html).toContain("renderSafeDiff");
    expect(html).toContain('.md-copy-btn[data-copy-code]');
    expect(html).toContain("expandedBursts");
    expect(html).toContain("subagent-card");

    // Preserved Host controls & security invariants
    expect(html).toContain("data-att-id");
    expect(html).toContain('document.createElement("img")');
    expect(markupOnly).not.toContain("<img ");
    expect(html).toContain('id="btn-copy-discord"');
    expect(html).toContain("data.discordShareText");
    expect(html).toContain('id="btn-copy-url"');
    expect(html).toContain('id="adm-auto"');
    expect(html).toContain('id="adm-manual"');
    expect(html).toContain('id="knock-pill"');
    expect(html).toContain('id="btn-stop"');
    expect(html).toContain("自動マスク保護中");
  });

  test("escapes XSS payloads in shareUrl and hostToken attributes", () => {
    const payload = '"><script>alert("xss")</script>';
    const guestHtml = renderGuestUiHtml({ shareUrl: `https://example.test/?x=${payload}` });
    const hostHtml = renderHostUiHtml({
      hostToken: payload,
      shareUrl: `https://example.test/?x=${payload}`,
    });

    expect(guestHtml).not.toContain(payload);
    expect(hostHtml).not.toContain(payload);
    expect(guestHtml).toContain("&quot;&gt;&lt;script&gt;");
    expect(hostHtml).toContain("&quot;&gt;&lt;script&gt;");
  });

  test("guards Guest disclosure downgrades against stale status races and guards Host copy against concurrent mutations", () => {
    const guestHtml = renderGuestUiHtml({ shareUrl: "https://example.test" });
    const hostHtml = renderHostUiHtml({ hostToken: "tok", shareUrl: "https://example.test" });

    // Guest synchronously prunes disallowed state on disclosure, checks syncEpoch after await in refreshStatus & resync,
    // and paginates the full authorized backlog via nextCursor
    expect(guestHtml).toContain("function pruneClientStateForDisclosure(");
    expect(guestHtml).toContain("function sanitizeEventForClientDisclosure(");
    expect(guestHtml).toContain("if (epoch !== syncEpoch || !res.ok) return;");
    expect(guestHtml).toContain("if (activeEpoch !== syncEpoch) return;");
    expect(guestHtml).toContain("payload.nextCursor");

    // Host captures mutationGen before refresh and rechecks before clipboard write on both Discord and URL copy
    expect(hostHtml).toContain("let mutationGen = 0;");
    expect(hostHtml).toContain("const startGen = mutationGen;");
    expect(hostHtml).toContain("startGen !== mutationGen");
  });
});
