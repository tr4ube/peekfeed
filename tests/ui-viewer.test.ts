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
    expect(guestHtml).toContain("function fetchAuthorizedBacklog(activeEpoch, opts)");
    expect(guestHtml).toContain("const pageLimit = 500;");
    expect(guestHtml).toContain("for (let page = 0; page < maxPages; page += 1)");

    // Resilient incremental HTTP fallback polling every 3000ms when SSE is stale (>20s after heartbeat, >4s silent connect) or errored
    expect(guestHtml).toContain("let lastSseMessageAt = 0;");
    expect(guestHtml).toContain("let maxSeenSeq = 0;");
    expect(guestHtml).toContain("function getMaxSeq()");
    expect(guestHtml).toContain("async function pollIncrementalEvents(opts)");
    expect(guestHtml).toContain("waitMs: 20000");
    expect(guestHtml).toContain('document.visibilityState === "hidden"');
    expect(guestHtml).toContain("ts - sseOpenedAt > 4000");
    expect(guestHtml).toContain("ts - lastSseMessageAt > 20000");
    expect(guestHtml).toContain('es.addEventListener("ping"');
    expect(guestHtml).toContain('buildGuestRuntimeUrl("/api/stream/events", pollParams)');
    expect(guestHtml).toContain("const requestedCursor = getMaxSeq();");
    expect(guestHtml).toContain("afterSeq: requestedCursor, limit: 200");
    expect(guestHtml).toContain(", 1000);");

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

  test("Guest UI runtime upserts live revisions by id in-place without duplicates, preserves firstSeq order, advances maxSeenSeq, and handles SSE ping health", async () => {
    const guestHtml = renderGuestUiHtml({ shareUrl: "https://tunnel.trycloudflare.com" });
    const scripts = extractScriptBlocks(guestHtml);
    const scriptBody = scripts[0] ?? "";

    // Build a minimal DOM/EventSource/fetch harness to execute the real Guest UI script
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
      const attrs = new Map<string, string>();
      const listeners = new Map<string, Array<(e: unknown) => void>>();
      const el = {
        id,
        className: "",
        classList: makeClassList(),
        textContent: "",
        innerHTML: "",
        value: "",
        title: "",
        disabled: false,
        dataset: {} as Record<string, string>,
        style: {} as Record<string, string>,
        addEventListener: (type: string, fn: (e: unknown) => void) => {
          const list = listeners.get(type) ?? [];
          list.push(fn);
          listeners.set(type, list);
        },
        setAttribute: (k: string, v: string) => attrs.set(k, v),
        getAttribute: (k: string) => attrs.get(k) ?? null,
        querySelector: () => null,
        querySelectorAll: () => [],
        appendChild: () => {},
        focus: () => {},
      };
      return el;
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

    let nowMs = 1_700_000_000_000;
    const RealDate = Date;
    const FakeDate = class extends RealDate {
      static override now() {
        return nowMs;
      }
    };

    let scrollHeight = 2000;
    let scrollY = 1900; // near bottom initially
    const innerHeight = 800;

    const esListeners = new Map<string, Array<(ev: { data?: string }) => void>>();
    const createdEventSources: Array<{ url: string; closed: boolean; emit: (type: string, data?: unknown) => void }> = [];
    class FakeEventSource {
      url: string;
      closed = false;
      constructor(url: string) {
        this.url = url;
        createdEventSources.push({
          url,
          closed: false,
          emit: (type, data) => {
            const list = esListeners.get(type) ?? [];
            const payload = data === undefined ? {} : { data: typeof data === "string" ? data : JSON.stringify(data) };
            for (const fn of list) fn(payload);
          },
        });
      }
      addEventListener(type: string, fn: (ev: { data?: string }) => void) {
        const list = esListeners.get(type) ?? [];
        list.push(fn);
        esListeners.set(type, list);
      }
      close() {
        this.closed = true;
      }
    }

    const fetchCalls: string[] = [];
    const origin = "https://tunnel.trycloudflare.com";
    const fakeFetch = async (url: string) => {
      fetchCalls.push(url);
      const pathname = new URL(url, "https://tunnel.trycloudflare.com").pathname;
      if (pathname === "/api/info") {
        return {
          ok: true,
          status: 200,
          json: async () => ({ state: "active", admissionMode: "auto", remainingMs: 600_000 }),
        };
      }
      if (pathname === "/api/knock") {
        return {
          ok: true,
          status: 200,
          json: async () => ({ guestId: "g1", guestToken: "tok1", state: "approved" }),
        };
      }
      if (pathname === "/api/stream/status") {
        return {
          ok: true,
          status: 200,
          json: async () => ({
            state: "active",
            admissionMode: "auto",
            remainingMs: 600_000,
            publisher: { kind: "codex" },
            title: "Test Session",
            currentGoal: "Ship streaming upsert",
            disclosure: { level: "activity_plus_chat" },
            allowedGuestViews: ["all", "chat_only", "activity_only"],
            activeFiles: [],
          }),
        };
      }
      if (pathname === "/api/stream/events") {
        return {
          ok: true,
          status: 200,
          json: async () => ({ events: [], nextCursor: 0 }),
        };
      }
      return { ok: false, status: 404, json: async () => ({}) };
    };

    const fakeDoc = {
      visibilityState: "visible",
      body: { dataset: { shareUrl: "https://tunnel.trycloudflare.com" } },
      documentElement: {
        get scrollHeight() {
          return scrollHeight;
        },
      },
      getElementById: (id: string) => getEl(id),
      querySelectorAll: () => [],
      addEventListener: () => {},
      createElement: () => makeEl(),
    };

    const fakeWin: Record<string, unknown> = {
      get scrollY() {
        return scrollY;
      },
      innerHeight,
      addEventListener: () => {},
      scrollTo: () => {},
    };

    const timeouts: Array<{ fn: () => void; ms: number }> = [];
    const intervals: Array<{ fn: () => void; ms: number }> = [];
    const fakeSetTimeout = (fn: () => void, ms: number) => {
      timeouts.push({ fn, ms });
      return timeouts.length;
    };
    const fakeSetInterval = (fn: () => void, ms: number) => {
      intervals.push({ fn, ms });
      return intervals.length;
    };

    // Expose internal test hooks cleanly at the end of the Guest script without modifying production code
    const instrumented = `${scriptBody}
    return {
      getReceived: () => received,
      getMaxSeq,
      getUnreadCount: () => unreadCount,
      getSseState: () => ({ lastSseMessageAt, sseErrored, sseOpenedAt }),
      isSseStale,
      pollIncrementalEvents,
      pruneClientStateForDisclosure,
      setInitialBacklogSettled: (v) => { initialBacklogSettled = v; },
    };`;

    const api = new Function(
      "window",
      "document",
      "location",
      "navigator",
      "fetch",
      "EventSource",
      "Date",
      "setTimeout",
      "clearTimeout",
      "setInterval",
      "clearInterval",
      "Element",
      "HTMLDetailsElement",
      instrumented,
    )(
      fakeWin,
      fakeDoc,
      { origin: "https://tunnel.trycloudflare.com" },
      { clipboard: { writeText: async () => {} } },
      fakeFetch,
      FakeEventSource,
      FakeDate,
      fakeSetTimeout,
      () => {},
      fakeSetInterval,
      () => {},
      class {},
      class {},
    ) as {
      getReceived: () => Array<{
        id: string;
        seq: number;
        firstSeq?: number;
        latestSeq?: number;
        kind: string;
        payload: { text?: string };
      }>;
      getMaxSeq: () => number;
      getUnreadCount: () => number;
      getSseState: () => { lastSseMessageAt: number; sseErrored: boolean; sseOpenedAt: number };
      isSseStale: (now?: number) => boolean;
      pollIncrementalEvents: () => Promise<void>;
      pruneClientStateForDisclosure: (level: string) => void;
      setInitialBacklogSettled: (v: boolean) => void;
    };

    // Wait for boot -> auto knock -> enterLive -> openLiveStream microtasks
    await new Promise((r) => setTimeout(r, 10));
    expect(createdEventSources.length).toBe(1);
    const es = createdEventSources[0]!;

    // Verify initial silent connect fallback threshold (>4s when lastSseMessageAt === 0)
    expect(api.getSseState().lastSseMessageAt).toBe(0);
    expect(api.isSseStale(nowMs + 3000)).toBe(false);
    expect(api.isSseStale(nowMs + 4500)).toBe(true);

    // Server always sends opening disclosure frame with revision before stream_event rows
    es.emit("disclosure", {
      level: "activity_plus_chat",
      disclosureRevision: 0,
      allowedGuestViews: ["all", "chat_only", "activity_only"],
    });

    // Emit running message m1 (seq 2), then m2 (seq 3)
    es.emit("stream_event", {
      id: "m1",
      seq: 2,
      ts: nowMs,
      kind: "chat",
      payload: { role: "assistant", speaker: { name: "Assistant", kind: "agent" }, text: "Working..." },
      redactions: { count: 0, categories: [] },
    });
    es.emit("stream_event", {
      id: "m2",
      seq: 3,
      ts: nowMs + 1000,
      kind: "chat",
      payload: { role: "assistant", speaker: { name: "Assistant", kind: "agent" }, text: "Middle step" },
      redactions: { count: 0, categories: [] },
    });

    expect(api.getReceived().length).toBe(2);
    expect(api.getMaxSeq()).toBe(3);

    // Simulate user scrolled up after initial backlog settled
    api.setInitialBacklogSettled(true);
    scrollY = 0;

    // Emit final revision for m1 at seq 5
    es.emit("stream_event", {
      id: "m1",
      seq: 5,
      ts: nowMs + 2000,
      kind: "chat",
      payload: { role: "assistant", speaker: { name: "Assistant", kind: "agent" }, text: "All done!" },
      redactions: { count: 0, categories: [] },
    });

    const afterUpdate = api.getReceived();
    // Only 1 card exists for m1 (no duplicate), stays BEFORE m2 (firstSeq 2 < 3)
    expect(afterUpdate.length).toBe(2);
    expect(afterUpdate[0]!.id).toBe("m1");
    expect(afterUpdate[0]!.firstSeq).toBe(2);
    expect(afterUpdate[0]!.latestSeq).toBe(5);
    expect(afterUpdate[0]!.payload.text).toBe("All done!");
    expect(afterUpdate[1]!.id).toBe("m2");
    expect(afterUpdate[1]!.firstSeq).toBe(3);
    // maxSeenSeq advances to 5 even though m1 is at index 0
    expect(api.getMaxSeq()).toBe(5);
    // In-place update does NOT increment unreadCount
    expect(api.getUnreadCount()).toBe(0);

    const feedHtml = getEl("g-feed").innerHTML;
    expect(feedHtml).toContain("All done!");
    expect(feedHtml).not.toContain("Working...");
    expect(feedHtml.indexOf("All done!")).toBeLessThan(feedHtml.indexOf("Middle step"));
    expect(feedHtml.match(/class="chat-card /g)?.length).toBe(2);

    // Out-of-order older revision (seq 4) must NOT overwrite "All done!"
    es.emit("stream_event", {
      id: "m1",
      seq: 4,
      ts: nowMs + 1500,
      kind: "chat",
      payload: { role: "assistant", speaker: { name: "Assistant", kind: "agent" }, text: "Stale revision" },
      redactions: { count: 0, categories: [] },
    });
    expect(api.getReceived()[0]!.payload.text).toBe("All done!");
    expect(api.getReceived()[0]!.latestSeq).toBe(5);
    expect(getEl("g-feed").innerHTML).not.toContain("Stale revision");

    // Genuinely new event while scrolled up DOES increment unreadCount
    es.emit("stream_event", {
      id: "a1",
      seq: 6,
      ts: nowMs + 2500,
      kind: "activity",
      payload: { toolName: "read_file", summary: "Read src/web/ui.ts", filePath: "src/web/ui.ts", suppressedFields: [] },
      redactions: { count: 0, categories: [] },
    });
    expect(api.getUnreadCount()).toBe(1);
    expect(api.getMaxSeq()).toBe(6);

    // Disclosure prune keeps maxSeenSeq monotonic (6) rather than regressing to surviving seq (5)
    api.pruneClientStateForDisclosure("chat_only");
    expect(api.getReceived().map((e) => e.id)).toEqual(["m1", "m2"]);
    expect(api.getReceived()[0]!.payload.text).toBe("All done!");
    expect(api.getMaxSeq()).toBe(6);

    // Out-of-order arrival where revision 12 arrives BEFORE original seq 7 still corrects firstSeq ordering
    es.emit("stream_event", {
      id: "m-late",
      seq: 12,
      ts: nowMs + 3000,
      kind: "chat",
      payload: { role: "assistant", speaker: { name: "Assistant", kind: "agent" }, text: "Final late" },
      redactions: { count: 0, categories: [] },
    });
    es.emit("stream_event", {
      id: "m-between",
      seq: 9,
      ts: nowMs + 2800,
      kind: "chat",
      payload: { role: "user", speaker: { name: "User", kind: "human" }, text: "Between msg" },
      redactions: { count: 0, categories: [] },
    });
    es.emit("stream_event", {
      id: "m-late",
      seq: 7,
      ts: nowMs + 2600,
      kind: "chat",
      payload: { role: "assistant", speaker: { name: "Assistant", kind: "agent" }, text: "Stale early" },
      redactions: { count: 0, categories: [] },
    });
    const orderedIds = api.getReceived().map((e) => e.id);
    expect(orderedIds.indexOf("m-late")).toBeLessThan(orderedIds.indexOf("m-between"));
    expect(api.getReceived().find((e) => e.id === "m-late")?.payload.text).toBe("Final late");

    // SSE error makes SSE stale and fallback poll uses monotonic getMaxSeq() === 12
    es.emit("error");
    expect(api.getSseState().sseErrored).toBe(true);
    expect(api.isSseStale(nowMs)).toBe(true);
    const beforePollCount = fetchCalls.length;
    await api.pollIncrementalEvents();
    const pollCall = fetchCalls
      .slice(beforePollCount)
      .find((u) => new URL(u, "https://tunnel.trycloudflare.com").pathname === "/api/stream/events");
    expect(pollCall).toBe("https://tunnel.trycloudflare.com/api/stream/events?afterSeq=12&limit=200");

    // Named SSE "ping" clears sseErrored and updates lastSseMessageAt so 15s heartbeat avoids unnecessary polls
    nowMs += 15_000;
    es.emit("ping", { ts: nowMs });
    expect(api.getSseState().sseErrored).toBe(false);
    expect(api.getSseState().lastSseMessageAt).toBe(nowMs);
    expect(api.isSseStale(nowMs + 15_000)).toBe(false);
    expect(api.isSseStale(nowMs + 20_500)).toBe(true);

    // Confirm pollIncrementalEvents skips fetch when healthy 15s after ping
    nowMs += 15_000;
    const beforeHealthyPoll = fetchCalls.length;
    await api.pollIncrementalEvents();
    expect(fetchCalls.length).toBe(beforeHealthyPoll);
  });

  test("Host UI preview collapses revised event ids cleanly while preserving firstSeq order and detecting newer revisions", async () => {
    const hostHtml = renderHostUiHtml({
      hostToken: "dummy-host-token-xyz",
      shareUrl: "https://host.example.test",
    });
    const scripts = extractScriptBlocks(hostHtml);
    const scriptBody = scripts[0] ?? "";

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
      value: "",
      title: "",
      disabled: false,
      dataset: {} as Record<string, string>,
      addEventListener: () => {},
      querySelectorAll: () => [],
      focus: () => {},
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

    let stateEvents: Array<Record<string, unknown>> = [
      {
        id: "m1",
        seq: 2,
        ts: 1700000001000,
        kind: "chat",
        payload: { role: "assistant", speaker: { name: "Assistant", kind: "agent" }, text: "Working..." },
        redactions: { count: 0, categories: [] },
      },
      {
        id: "m2",
        seq: 3,
        ts: 1700000002000,
        kind: "chat",
        payload: { role: "assistant", speaker: { name: "Assistant", kind: "agent" }, text: "Follow-up card" },
        redactions: { count: 0, categories: [] },
      },
      {
        id: "m1",
        seq: 5,
        ts: 1700000003000,
        kind: "chat",
        payload: { role: "assistant", speaker: { name: "Assistant", kind: "agent" }, text: "All done!" },
        redactions: { count: 0, categories: [] },
      },
      {
        id: "m1",
        seq: 4,
        ts: 1700000002500,
        kind: "chat",
        payload: { role: "assistant", speaker: { name: "Assistant", kind: "agent" }, text: "Stale intermediate" },
        redactions: { count: 0, categories: [] },
      },
    ];

    const fakeFetch = async () => ({
      ok: true,
      status: 200,
      json: async () => ({
        shareUrl: "https://host.example.test",
        discordShareText: "share",
        status: {
          state: "active",
          publisher: { kind: "codex" },
          viewerCount: 1,
          remainingMs: 3_600_000,
          admissionMode: "auto",
          disclosure: { level: "activity_plus_chat", includeRawStdout: false },
          currentGoal: "Verify host preview upsert",
          activeFiles: [],
        },
        stream: { scope: { cutoff: { mode: "from_now" } } },
        pendingKnocks: [],
        events: stateEvents,
      }),
    });

    const fakeDoc = {
      body: { dataset: { hostToken: "dummy-host-token-xyz", shareUrl: "https://host.example.test" } },
      getElementById: (id: string) => getEl(id),
      querySelectorAll: () => [],
      createElement: () => makeEl(),
    };

    const instrumented = `${scriptBody}
    return {
      refresh,
      getVisibleEvents: () => latestVisibleEvents,
    };`;

    const api = new Function(
      "window",
      "document",
      "navigator",
      "fetch",
      "setTimeout",
      "setInterval",
      "Element",
      "HTMLDetailsElement",
      instrumented,
    )(
      {},
      fakeDoc,
      { clipboard: { writeText: async () => {} } },
      fakeFetch,
      () => 1,
      () => 1,
      class {},
      class {},
    ) as {
      refresh: () => Promise<boolean>;
      getVisibleEvents: () => Array<{ id: string; firstSeq?: number; latestSeq?: number; payload: { text?: string } }>;
    };

    await new Promise((r) => setTimeout(r, 10));
    const visible1 = api.getVisibleEvents();
    expect(visible1.length).toBe(2);
    expect(visible1[0]!.id).toBe("m1");
    expect(visible1[0]!.firstSeq).toBe(2);
    expect(visible1[0]!.latestSeq).toBe(5);
    expect(visible1[0]!.payload.text).toBe("All done!");
    expect(visible1[1]!.id).toBe("m2");

    const feedHtml1 = getEl("feed-box").innerHTML;
    expect(feedHtml1).toContain("All done!");
    expect(feedHtml1).not.toContain("Working...");
    expect(feedHtml1).not.toContain("Stale intermediate");
    expect(feedHtml1.indexOf("All done!")).toBeLessThan(feedHtml1.indexOf("Follow-up card"));
    expect(feedHtml1.match(/class="chat-card /g)?.length).toBe(2);

    // Newer revision arrives on next poll -> signature changes and Host Preview updates in-place
    stateEvents = [
      ...stateEvents,
      {
        id: "m1",
        seq: 7,
        ts: 1700000004000,
        kind: "chat",
        payload: { role: "assistant", speaker: { name: "Assistant", kind: "agent" }, text: "Final revision!" },
        redactions: { count: 0, categories: [] },
      },
    ];
    await api.refresh();
    const visible2 = api.getVisibleEvents();
    expect(visible2.length).toBe(2);
    expect(visible2[0]!.id).toBe("m1");
    expect(visible2[0]!.firstSeq).toBe(2);
    expect(visible2[0]!.latestSeq).toBe(7);
    expect(visible2[0]!.payload.text).toBe("Final revision!");

    const feedHtml2 = getEl("feed-box").innerHTML;
    expect(feedHtml2).toContain("Final revision!");
    expect(feedHtml2).not.toContain("All done!");
    expect(feedHtml2.indexOf("Final revision!")).toBeLessThan(feedHtml2.indexOf("Follow-up card"));
  });
});
