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

    // Utility bar: search, collapsible active file chips drawer, smart auto-scroll jump pill, 1-click Agent copy, header badges
    expect(html).toContain('id="g-search"');
    expect(html).toContain('id="g-search-clear"');
    expect(html).toContain('id="g-search-meta"');
    expect(html).toContain('id="g-files"');
    expect(html).toContain('id="g-files-toggle"');
    expect(html).toContain('id="g-files-drawer"');
    expect(html).toContain("data-file-filter");
    expect(html).toContain('id="btn-jump-latest"');
    expect(html).toContain("↓ 新着");
    expect(html).toContain('id="btn-copy-agent"');
    expect(html).toContain("Agent用にコピー");
    expect(html).toContain("/context.md");
    expect(html).toContain("bun run src/cli.ts mcp ");
    expect(html).toContain("🛡 自動マスク");
    expect(html).toContain("自動マスク保護中");
    expect(html).toContain("LIVE");
    expect(html).toContain("STOPPED");
    expect(html).toContain("EXPIRED");

    // T3-style dark workbench styling & layout markers
    expect(html).toContain("--bg: #0d0e11;");
    expect(html).toContain("--user-card: #1c1f28;");
    expect(html).toContain("--sub-card: #13151a;");
    expect(html).toContain("--link: #7aa2f7;");
    expect(html).toContain("min-height: 48px;");
    expect(html).toContain("max-width: 780px;");
    expect(html).toContain("margin-left: auto;");
    expect(html).toContain("chat-card is-user");
    expect(html).toContain("chat-card is-assistant");
    expect(html).not.toContain('"⚡ "');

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

  test("Guest UI implements HTTP-first backlog loading, debounced status refresh, and resilient incremental fallback polling", () => {
    const guestHtml = renderGuestUiHtml({ shareUrl: "https://tunnel.trycloudflare.com" });

    // HTTP-first initial backlog loading in openLiveStream() alongside EventSource
    expect(guestHtml).toContain("function openLiveStream()");
    expect(guestHtml).toContain("void loadInitialBacklog(startEpoch);");
    expect(guestHtml).toContain("function fetchAuthorizedBacklog(activeEpoch)");
    expect(guestHtml).toContain("const pageLimit = 500;");
    expect(guestHtml).toContain("for (let page = 0; page < 10; page += 1)");

    // Resilient incremental HTTP fallback polling every 3000ms when SSE is stale (>4s) or errored
    expect(guestHtml).toContain("let lastSseMessageAt = 0;");
    expect(guestHtml).toContain("let maxSeq = 0;");
    expect(guestHtml).toContain("async function pollIncrementalEvents()");
    expect(guestHtml).toContain('document.visibilityState === "hidden"');
    expect(guestHtml).toContain("Date.now() - lastSseMessageAt > 4000");
    expect(guestHtml).toContain('"/api/stream/events?afterSeq=" + encodeURIComponent(String(maxSeq)) + "&limit=200"');
    expect(guestHtml).toContain(", 3000);");

    // Debounced status refresh (~800ms) instead of bursting /api/stream/status on every SSE event
    expect(guestHtml).toContain("function scheduleRefreshStatus(delayMs)");
    expect(guestHtml).toContain("const wait = typeof delayMs === \"number\" ? delayMs : 800;");
    expect(guestHtml).toContain("scheduleRefreshStatus();");
    const sseStreamEventIdx = guestHtml.indexOf('es.addEventListener("stream_event"');
    const sseRevokedIdx = guestHtml.indexOf('es.addEventListener("revoked"');
    expect(sseStreamEventIdx).toBeGreaterThan(0);
    expect(sseRevokedIdx).toBeGreaterThan(sseStreamEventIdx);
    const streamEventHandler = guestHtml.slice(sseStreamEventIdx, sseRevokedIdx);
    expect(streamEventHandler).toContain("lastSseMessageAt = Date.now();");
    expect(streamEventHandler).toContain("scheduleRefreshStatus();");
    expect(streamEventHandler).not.toContain("refreshStatus();");
  });

  test("humanizes internal tool names and renders quiet T3-style steps and bursts", () => {
    const guestHtml = renderGuestUiHtml({ shareUrl: "https://guest.example.test" });
    const scripts = extractScriptBlocks(guestHtml);
    const scriptBody = scripts[0] ?? "";

    // Extract shared helper functions up to wireSharedFeedHandlers and execute them in isolation
    const startIdx = scriptBody.indexOf("function esc(s)");
    const endIdx = scriptBody.indexOf("function wireSharedFeedHandlers(");
    expect(startIdx).toBeGreaterThan(0);
    expect(endIdx).toBeGreaterThan(startIdx);

    const helperSrc = scriptBody.slice(startIdx, endIdx);
    const fakeWindow: Record<string, unknown> = {};
    new Function("window", BROWSER_MARKDOWN_SCRIPT)(fakeWindow);
    const helpers = new Function(
      "window",
      `${helperSrc}\nreturn { humanizeToolEvent, renderActivityCard, renderFileChangeCard, renderBurstCard, renderChatCard };`,
    )(fakeWindow) as {
      humanizeToolEvent: (ev: unknown) => { icon: string; label: string; detail: string };
      renderActivityCard: (ev: unknown, expandedDiffs: Set<string>) => string;
      renderFileChangeCard: (ev: unknown, expandedDiffs: Set<string>) => string;
      renderBurstCard: (block: unknown, expandedBursts: Set<string>, expandedDiffs: Set<string>) => string;
      renderChatCard: (ev: unknown, idx: number, mode: string) => string;
    };

    const cmdInfo = helpers.humanizeToolEvent({
      payload: { toolName: "command_execution", command: "bun test", summary: "Run tests" },
    });
    expect(cmdInfo.label).toBe("Terminal");
    expect(cmdInfo.icon).toBe(">_");
    expect(cmdInfo.detail).toBe("bun test");

    const mcpDelegate = helpers.humanizeToolEvent({
      payload: { toolName: "dynamic_tool", summary: "Run mcp_t3-code_delegate_task" },
    });
    expect(mcpDelegate.label).toBe("delegate_task");

    const mcpWorktree = helpers.humanizeToolEvent({
      payload: { toolName: "dynamic_tool", summary: "Run mcp_t3-code_t3_worktree_status" },
    });
    expect(mcpWorktree.label).toBe("worktree_status");

    const readDyn = helpers.humanizeToolEvent({
      payload: { toolName: "dynamic_tool", summary: "Read src/web/ui.ts", filePath: "src/web/ui.ts" },
    });
    expect(readDyn.label).toBe("Read");
    expect(readDyn.icon).toBe("○");

    const burstHtml = helpers.renderBurstCard(
      {
        key: "burst:1",
        items: [
          { ev: { seq: 1, kind: "activity", ts: 1700000000000, payload: { toolName: "command_execution", command: "bun test" } } },
          { ev: { seq: 2, kind: "activity", ts: 1700000001000, payload: { toolName: "dynamic_tool", summary: "Read src/web/ui.ts" } } },
          { ev: { seq: 3, kind: "file_change", ts: 1700000002000, payload: { filePath: "src/web/ui.ts", changeType: "modify" } } },
        ],
      },
      new Set(),
      new Set(),
    );
    expect(burstHtml).toContain("3 steps");
    expect(burstHtml).toContain("Terminal, Read, Edited 1 file");
    expect(burstHtml).not.toContain("⚡");
    expect(burstHtml).not.toContain("command_execution");

    const userHtml = helpers.renderChatCard(
      { seq: 4, kind: "chat", ts: 1700000003000, payload: { role: "user", text: "hi" } },
      0,
      "guest",
    );
    expect(userHtml).toContain("chat-card is-user");
    expect(userHtml).toContain("user-quote");
    expect(userHtml).not.toContain("speaker-badge");

    const assistantHtml = helpers.renderChatCard(
      { seq: 5, kind: "chat", ts: 1700000004000, payload: { role: "assistant", text: "done" } },
      1,
      "guest",
    );
    expect(assistantHtml).toContain("chat-card is-assistant");
    expect(assistantHtml).toContain("Assistant");
    expect(assistantHtml).not.toContain("speaker-badge");
  });
});
