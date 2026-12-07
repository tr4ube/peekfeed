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

interface FakeEl {
  id: string;
  tagName: string;
  type: string;
  className: string;
  textContent: string;
  innerHTML: string;
  value: string;
  title: string;
  href: string;
  disabled: boolean;
  dataset: Record<string, string>;
  attrs: Record<string, string>;
  children: FakeEl[];
  listeners: Map<string, Array<(e: unknown) => void>>;
  classList: {
    add: (...cls: string[]) => void;
    remove: (...cls: string[]) => void;
    toggle: (c: string, force?: boolean) => void;
    contains: (c: string) => boolean;
  };
  setAttribute: (k: string, v: string) => void;
  removeAttribute: (k: string) => void;
  getAttribute: (k: string) => string | null;
  addEventListener: (type: string, fn: (e: unknown) => void) => void;
  appendChild: (child: FakeEl) => FakeEl;
  replaceChildren: (...nodes: FakeEl[]) => void;
  closest: (sel: string) => FakeEl | null;
  click: () => void;
}

function makeFakeEl(tagName = "div", id = ""): FakeEl {
  const clsSet = new Set<string>();
  const attrs: Record<string, string> = {};
  const listeners = new Map<string, Array<(e: unknown) => void>>();
  const el: FakeEl = {
    id,
    tagName: tagName.toUpperCase(),
    type: "",
    className: "",
    textContent: "",
    innerHTML: "",
    value: "",
    title: "",
    href: "",
    disabled: false,
    dataset: {},
    attrs,
    children: [],
    listeners,
    classList: {
      add: (...cls: string[]) => cls.forEach((c) => clsSet.add(c)),
      remove: (...cls: string[]) => cls.forEach((c) => clsSet.delete(c)),
      toggle: (c: string, force?: boolean) => {
        if (force === undefined) {
          if (clsSet.has(c)) clsSet.delete(c);
          else clsSet.add(c);
        } else if (force) clsSet.add(c);
        else clsSet.delete(c);
      },
      contains: (c: string) => clsSet.has(c),
    },
    setAttribute: (k: string, v: string) => {
      attrs[k] = String(v);
    },
    removeAttribute: (k: string) => {
      delete attrs[k];
    },
    getAttribute: (k: string) => (k in attrs ? attrs[k]! : null),
    addEventListener: (type: string, fn: (e: unknown) => void) => {
      const list = listeners.get(type) ?? [];
      list.push(fn);
      listeners.set(type, list);
    },
    appendChild: (child: FakeEl) => {
      el.children.push(child);
      return child;
    },
    replaceChildren: (...nodes: FakeEl[]) => {
      el.children.length = 0;
      el.children.push(...nodes);
    },
    closest: (sel: string) => {
      const m = /^\[([a-z0-9-]+)\]$/i.exec(sel);
      if (m && m[1]! in attrs) return el;
      return null;
    },
    click: () => {
      const hs = listeners.get("click") ?? [];
      for (const fn of hs) fn({ currentTarget: el, target: el });
    },
  };
  return el;
}

function collectText(el: FakeEl): string {
  const parts: string[] = [];
  if (el.textContent) parts.push(el.textContent);
  for (const ch of el.children) parts.push(collectText(ch));
  return parts.join(" ");
}

function findDescendants(el: FakeEl, pred: (node: FakeEl) => boolean): FakeEl[] {
  const out: FakeEl[] = [];
  if (pred(el)) out.push(el);
  for (const ch of el.children) out.push(...findDescendants(ch, pred));
  return out;
}

interface HarnessOptions {
  html: string;
  hash?: string;
  clipboard?: { writeText: (text: string) => Promise<void> } | null;
  fetchImpl: (url: string, init?: RequestInit) => Promise<{
    ok: boolean;
    status: number;
    json: () => Promise<unknown>;
  }>;
}

function createPickerHarness(opts: HarnessOptions) {
  const scriptBody = extractScriptBlocks(opts.html)[0]!;
  const elements = new Map<string, FakeEl>();
  const getEl = (id: string) => {
    let el = elements.get(id);
    if (!el) {
      el = makeFakeEl("div", id);
      elements.set(id, el);
    }
    return el;
  };

  // Parse body data-* attributes from rendered HTML
  const bodyTagMatch = /<body\b([^>]*)>/i.exec(opts.html);
  const bodyAttrsStr = bodyTagMatch?.[1] ?? "";
  const dataset: Record<string, string> = {};
  for (const m of bodyAttrsStr.matchAll(/data-([a-z0-9-]+)="([^"]*)"/gi)) {
    const camel = m[1]!.replace(/-([a-z])/g, (_, c: string) => c.toUpperCase());
    dataset[camel] = m[2]!;
  }

  const docListeners = new Map<string, Array<(e: unknown) => void>>();
  const replaceStateCalls: Array<{ state: unknown; title: string; url: string }> = [];
  const intervalCallbacks: Array<() => void> = [];
  let nextIntervalId = 1;

  const fakeDoc = {
    visibilityState: "visible",
    body: { dataset },
    getElementById: (id: string) => getEl(id),
    querySelectorAll: () => [],
    createElement: (tag: string) => makeFakeEl(tag),
    addEventListener: (type: string, fn: (e: unknown) => void) => {
      const list = docListeners.get(type) ?? [];
      list.push(fn);
      docListeners.set(type, list);
    },
  };

  const fakeWindow = {
    location: { hash: opts.hash ?? "" },
    history: {
      replaceState: (state: unknown, title: string, url: string) => {
        replaceStateCalls.push({ state, title, url });
        fakeWindow.location.hash = "";
      },
    },
    scrollTo: () => {},
  };

  const fakeNavigator = opts.clipboard === null ? {} : { clipboard: opts.clipboard };

  const api = new Function(
    "document",
    "window",
    "navigator",
    "fetch",
    "setInterval",
    "clearInterval",
    "setTimeout",
    "clearTimeout",
    `
      ${scriptBody}
      return {
        esc,
        escapeAttr,
        isSafeHttpUrl,
        copyTextStrict,
        formatAgentLabel,
        formatAgentClass,
        formatUpdatedAgo,
        refreshAll,
        fetchSessions,
        fetchActiveShare,
        maybeRefreshBearer,
        pollNonceBind,
        getState: () => ({
          authState,
          hasBearer: Boolean(sessionBearer),
          bearerExpiresAt,
          pinnedSessionKey,
          pinnedSessionStale,
          sessionsAmbiguous,
          explicitlySelectedKey,
          activeShare,
          pendingKnocks,
          clipboardRecoveryNeeded,
          lastFailedStart,
          selectedOptions: { ...selectedOptions },
        }),
        setBearerExpiresAt: (ts) => { bearerExpiresAt = ts; },
        setActiveShare: (s, knocks) => {
          activeShare = s;
          pendingKnocks = Array.isArray(knocks) ? knocks : (s && Array.isArray(s.pendingKnocks) ? s.pendingKnocks : []);
          renderAll();
        },
      };
    `,
  )(
    fakeDoc,
    fakeWindow,
    fakeNavigator,
    opts.fetchImpl,
    (fn: () => void) => {
      intervalCallbacks.push(fn);
      return nextIntervalId++;
    },
    () => {},
    () => 1,
    () => {},
  ) as {
    esc: (s: unknown) => string;
    escapeAttr: (s: unknown) => string;
    isSafeHttpUrl: (u: unknown) => boolean;
    copyTextStrict: (t: string) => Promise<boolean>;
    formatAgentLabel: (a: string) => string;
    formatAgentClass: (a: string) => string;
    formatUpdatedAgo: (ts: unknown) => string;
    refreshAll: () => Promise<void>;
    fetchSessions: () => Promise<boolean>;
    fetchActiveShare: () => Promise<boolean>;
    maybeRefreshBearer: () => Promise<void>;
    pollNonceBind: () => Promise<void>;
    getState: () => Record<string, unknown>;
    setBearerExpiresAt: (ts: number) => void;
    setActiveShare: (s: Record<string, unknown> | null, knocks?: unknown[]) => void;
  };

  const dispatchDocClick = (targetEl: FakeEl) => {
    for (const fn of docListeners.get("click") ?? []) {
      fn({ target: targetEl });
    }
  };

  const dispatchDocKeydown = (key: string, targetTag = "BODY") => {
    let prevented = false;
    for (const fn of docListeners.get("keydown") ?? []) {
      fn({
        key,
        isComposing: false,
        metaKey: false,
        ctrlKey: false,
        altKey: false,
        shiftKey: false,
        target: { tagName: targetTag },
        preventDefault: () => {
          prevented = true;
        },
      });
    }
    return prevented;
  };

  return { api, getEl, replaceStateCalls, intervalCallbacks, dispatchDocClick, dispatchDocKeydown, fakeWindow };
}

describe("Host UX v3 Shutter -> Live Pill Browser UI (picker-ui.ts)", () => {
  test("parses cleanly via new Function, has zero inline on*= handlers, and escapes XSS safely", () => {
    const html = renderLauncherPickerHtml({
      launcherToken: "dummy-launcher-token-1234",
      workspaceName: "peekfeed",
      workspacePathHint: "~/src/peekfeed",
      tunnelAvailable: true,
    });

    const scripts = extractScriptBlocks(html);
    expect(scripts.length).toBe(1);
    expect(() => new Function(scripts[0]!)).not.toThrow();

    expect(html).not.toMatch(/\bonclick\s*=/i);
    expect(html).not.toMatch(/\bonerror\s*=/i);
    expect(html).not.toMatch(/\bonload\s*=/i);
    expect(html).not.toMatch(/\bonmouseover\s*=/i);
    const markupOnly = stripScriptAndStyle(html);
    expect(markupOnly).not.toMatch(/\son[a-z]+\s*=/i);

    const xssToken = `tok"'><script>alert('tok')</script>&x=" onmouseover="alert(1)`;
    const xssWorkspace = `<img src=x onerror=alert(1)>'&"repo</title><script>evil()</script>`;
    const xssPath = `~/repo/"'><script>pwn()</script>`;

    const xssHtml = renderLauncherPickerHtml({
      launcherToken: xssToken,
      workspaceName: xssWorkspace,
      workspacePathHint: xssPath,
      tunnelAvailable: true,
    });

    const xssScripts = extractScriptBlocks(xssHtml);
    expect(xssScripts.length).toBe(1);
    expect(() => new Function(xssScripts[0]!)).not.toThrow();

    expect(xssHtml).not.toContain("<script>alert('tok')</script>");
    expect(xssHtml).not.toContain("<script>evil()</script>");
    expect(xssHtml).not.toContain("<script>pwn()</script>");
    expect(xssHtml).not.toContain("<img src=x onerror=alert(1)>");
    expect(xssHtml).not.toContain('" onmouseover=');

    const xssMarkup = stripScriptAndStyle(xssHtml);
    const tags = xssMarkup.match(/<[^>]+>/g) ?? [];
    for (const tag of tags) {
      const withoutQuotedValues = tag.replace(/"[^"]*"/g, '""');
      expect(withoutQuotedValues).not.toMatch(/\son[a-z]+\s*=/i);
    }

    expect(xssHtml).toContain("&lt;img src=x onerror=alert(1)&gt;&#39;&amp;&quot;repo");
  });

  test("bootstrapMode: true embeds ZERO secret tokens, exchanges #bootstrap= via history.replaceState, and supports sliding refresh", async () => {
    const dummySecret = "synthetic-secret-must-not-appear-in-html";
    const html = renderLauncherPickerHtml({
      launcherToken: dummySecret,
      workspaceName: "peekfeed",
      tunnelAvailable: true,
      bootstrapMode: true,
    });

    // Zero secret tokens in HTML and no data-launcher-token attribute
    expect(html).not.toContain(dummySecret);
    expect(html).not.toContain("data-launcher-token");
    expect(html).toContain('data-bootstrap-mode="true"');
    // Also never touches localStorage or document.cookie in script
    expect(html).not.toContain("localStorage");
    expect(html).not.toContain("sessionStorage");
    expect(html).not.toContain("document.cookie");

    const fetchCalls: Array<{ url: string; method: string; headers: Record<string, string>; body?: string }> = [];
    const h = createPickerHarness({
      html,
      hash: "#bootstrap=synthetic-boot-tok-999",
      clipboard: { writeText: async () => {} },
      fetchImpl: async (url, init) => {
        const headers = (init?.headers ?? {}) as Record<string, string>;
        fetchCalls.push({
          url,
          method: init?.method ?? "GET",
          headers,
          body: init?.body ? String(init.body) : undefined,
        });
        if (url === "/api/launcher/bootstrap") {
          return {
            ok: true,
            status: 200,
            json: async () => ({
              sessionBearer: "closure-bearer-abc",
              expiresAt: Date.now() + 900_000,
            }),
          };
        }
        if (url === "/api/launcher/refresh") {
          return {
            ok: true,
            status: 200,
            json: async () => ({
              sessionBearer: "closure-bearer-rotated",
              expiresAt: Date.now() + 900_000,
            }),
          };
        }
        if (url === "/api/launcher/active") {
          return { ok: true, status: 200, json: async () => ({ active: false, share: null }) };
        }
        if (url === "/api/launcher/sessions") {
          return {
            ok: true,
            status: 200,
            json: async () => ({
              sessions: [
                { id: "sess_1", pin: "pin_1", agent: "claude", title: "peekfeed", updatedAt: Date.now() - 4000, matchesWorkspace: true, branch: "main" },
              ],
            }),
          };
        }
        if (url === "/api/launcher/consents") {
          return { ok: true, status: 200, json: async () => ({ consents: [] }) };
        }
        return { ok: false, status: 404, json: async () => ({}) };
      },
    });

    await new Promise((r) => setTimeout(r, 25));

    // Fragment immediately wiped via history.replaceState(null, "", "/")
    expect(h.replaceStateCalls.length).toBe(1);
    expect(h.replaceStateCalls[0]).toEqual({ state: null, title: "", url: "/" });

    // POST /api/launcher/bootstrap with Content-Type: application/json and { bootstrap }
    const bootCall = fetchCalls.find((c) => c.url === "/api/launcher/bootstrap");
    expect(bootCall).toBeDefined();
    expect(bootCall!.method).toBe("POST");
    expect(bootCall!.headers["Content-Type"]).toBe("application/json");
    expect(bootCall!.headers["Authorization"]).toBeUndefined();
    expect(JSON.parse(bootCall!.body!)).toEqual({ bootstrap: "synthetic-boot-tok-999" });

    // Subsequent GETs use closure-only sessionBearer
    const sessionsCall = fetchCalls.find((c) => c.url === "/api/launcher/sessions");
    expect(sessionsCall?.headers["Authorization"]).toBe("Bearer closure-bearer-abc");
    expect(h.api.getState().authState).toBe("ready");

    // Sliding renewal via POST /api/launcher/refresh when near expiry
    h.api.setBearerExpiresAt(Date.now() + 30_000);
    await h.api.maybeRefreshBearer();
    const refreshCall = fetchCalls.find((c) => c.url === "/api/launcher/refresh");
    expect(refreshCall).toBeDefined();
    expect(refreshCall!.method).toBe("POST");
    expect(refreshCall!.headers["Authorization"]).toBe("Bearer closure-bearer-abc");

    await h.api.fetchActiveShare();
    const activeAfterRefresh = fetchCalls.filter((c) => c.url === "/api/launcher/active").at(-1);
    expect(activeAfterRefresh?.headers["Authorization"]).toBe("Bearer closure-bearer-rotated");
  });

  test("bootstrapMode reload without #bootstrap= renders State 4C Reload Re-entry Card cleanly", async () => {
    const html = renderLauncherPickerHtml({
      workspaceName: "peekfeed",
      tunnelAvailable: true,
      bootstrapMode: true,
    });

    expect(html).toContain(
      "再認証が必要です — 端末で peekfeed を再実行すると現在のライブ共有にそのまま再接続します（共有は停止しません）",
    );

    const fetchCalls: string[] = [];
    const h = createPickerHarness({
      html,
      hash: "",
      clipboard: { writeText: async () => {} },
      fetchImpl: async (url) => {
        fetchCalls.push(url);
        return { ok: false, status: 401, json: async () => ({}) };
      },
    });

    await new Promise((r) => setTimeout(r, 20));
    expect(h.api.getState().authState).toBe("reauth_needed");
    expect(h.getEl("state-reauth").classList.contains("hidden")).toBe(false);
    expect(h.getEl("state-shutter").classList.contains("hidden")).toBe(true);
    expect(h.getEl("state-live-pill").classList.contains("hidden")).toBe(true);
    // Does not issue unauthenticated API calls
    expect(fetchCalls.length).toBe(0);
  });

  test("State 1 Ready Shutter shows upfront 活動＋会話 footer, stable pin on refresh, local CTA toggle, and safe defaults payload", async () => {
    const html = renderLauncherPickerHtml({
      launcherToken: "legacy-tok",
      workspaceName: "peekfeed",
      workspacePathHint: "~/src/peekfeed",
      tunnelAvailable: true,
    });

    // Upfront footer before clicking + collapsed 調整 ▾ drawer + Workspace Live row + Path paste link
    expect(html).toContain("🛡 自動マスク · 活動＋会話 · 今から · ノック承認 · 4h");
    expect(html).toContain("調整 ▾");
    expect(html).toContain('id="shutter-adjust-drawer" class="adjust-drawer hidden"');
    expect(html).toContain("ライブ共有してDiscord用にコピー ↵");
    expect(html).toContain("Workspace Live に切替");
    expect(html).toContain("ファイル編集・差分のみリアルタイム · Cursor / T3 / 全アプリ対応");
    expect(html).toContain("パス / .jsonl 貼付");

    // Local-only mode when tunnelAvailable: false
    const localHtml = renderLauncherPickerHtml({
      launcherToken: "legacy-tok",
      workspaceName: "peekfeed",
      tunnelAvailable: false,
    });
    expect(localHtml).toContain("ローカル共有を開始してURLコピー");

    let sessionPollCount = 0;
    const startBodies: Array<Record<string, unknown>> = [];
    let copiedText = "";

    const h = createPickerHarness({
      html,
      clipboard: {
        writeText: async (text) => {
          copiedText = text;
        },
      },
      fetchImpl: async (url, init) => {
        if (url === "/api/launcher/active") {
          return { ok: true, status: 200, json: async () => ({ active: false, share: null }) };
        }
        if (url === "/api/launcher/sessions") {
          sessionPollCount += 1;
          const sessions =
            sessionPollCount === 1
              ? [
                  {
                    id: "sess_9f3a",
                    pin: "pin_9f3a",
                    agent: "claude",
                    title: "Fix redactor",
                    updatedAt: Date.now() - 4000,
                    matchesWorkspace: true,
                    branch: "main",
                    changedFilesCount: 3,
                    preview: "SECRET RAW ASSISTANT TEXT MUST NOT RENDER",
                  },
                  {
                    id: "sess_other",
                    pin: "pin_other",
                    agent: "codex",
                    title: "Older session",
                    updatedAt: Date.now() - 600_000,
                    matchesWorkspace: true,
                    branch: "feat/old",
                  },
                ]
              : [
                  // Second refresh puts sess_other first — MUST NOT retarget pinned sess_9f3a!
                  {
                    id: "sess_other",
                    pin: "pin_other",
                    agent: "codex",
                    title: "Older session",
                    updatedAt: Date.now() - 2000,
                    matchesWorkspace: true,
                    branch: "feat/old",
                  },
                  {
                    id: "sess_9f3a",
                    pin: "pin_9f3a",
                    agent: "claude",
                    title: "Fix redactor",
                    updatedAt: Date.now() - 12000,
                    matchesWorkspace: true,
                    branch: "main",
                    changedFilesCount: 3,
                  },
                ];
          return { ok: true, status: 200, json: async () => ({ sessions, ambiguous: false }) };
        }
        if (url === "/api/launcher/start") {
          const parsed = JSON.parse(String(init?.body ?? "{}")) as Record<string, unknown>;
          startBodies.push(parsed);
          return {
            ok: true,
            status: 200,
            json: async () => ({
              share: {
                shareId: "sh_8e2c",
                shareUrl: "https://pf-7a9c.trycloudflare.com",
                localUrl: "http://127.0.0.1:4321",
                discordShareText: "Discord live: https://pf-7a9c.trycloudflare.com",
                title: "Fix redactor",
                agent: "claude",
                tunnelActive: Boolean(parsed.online),
                disclosureLevel: parsed.level,
                admissionMode: parsed.admissionMode,
                maskedCount: 3,
                expiresAt: Date.now() + 14_400_000,
              },
            }),
          };
        }
        if (url === "/api/launcher/consents") {
          return { ok: true, status: 200, json: async () => ({ consents: [] }) };
        }
        return { ok: false, status: 404, json: async () => ({}) };
      },
    });

    await new Promise((r) => setTimeout(r, 25));

    // Pinned top session shown with honest "X秒前に更新", zero raw preview text
    expect(h.getEl("state-shutter").classList.contains("hidden")).toBe(false);
    expect(h.getEl("pinned-title").textContent).toBe("Fix redactor");
    expect(h.getEl("pinned-updated-ago").textContent).toMatch(/^\d+秒前に更新$/);
    expect(h.getEl("pinned-id-label").textContent).toBe("sess_9f3a");
    expect(h.getEl("shutter-footer-summary").textContent).toBe("🛡 自動マスク · 活動＋会話 · 今から · ノック承認 · 4h");
    expect(h.getEl("btn-shutter-start").textContent).toBe("ライブ共有してDiscord用にコピー ↵");

    // Background refresh MUST NEVER silently retarget pinned selection
    await h.api.fetchSessions();
    expect(h.api.getState().pinnedSessionKey).toBe("pin_9f3a");
    expect(h.getEl("pinned-title").textContent).toBe("Fix redactor");

    // Toggle Local-only -> CTA label automatically changes to ローカル共有を開始してURLコピー
    const localToggle = makeFakeEl("button");
    localToggle.setAttribute("data-online", "false");
    h.dispatchDocClick(localToggle);
    expect(h.getEl("btn-shutter-start").textContent).toBe("ローカル共有を開始してURLコピー");

    // Toggle back to Online
    const onlineToggle = makeFakeEl("button");
    onlineToggle.setAttribute("data-online", "true");
    h.dispatchDocClick(onlineToggle);
    expect(h.getEl("btn-shutter-start").textContent).toBe("ライブ共有してDiscord用にコピー ↵");

    // Click primary CTA
    h.getEl("btn-shutter-start").click();
    await new Promise((r) => setTimeout(r, 25));

    expect(startBodies.length).toBe(1);
    const req = startBodies[0]!;
    expect(typeof req.clientRequestId).toBe("string");
    expect(String(req.clientRequestId).length).toBeGreaterThanOrEqual(16);
    expect(req.target).toEqual({ kind: "discovered", id: "sess_9f3a", pin: "pin_9f3a" });
    expect(req.online).toBe(true);
    expect(req.level).toBe("activity_plus_chat");
    expect(req.admissionMode).toBe("manual");
    expect(req.ttl).toBe("4h");
    expect(req.shareAll).toBe(false);
    expect(copiedText).toBe("Discord live: https://pf-7a9c.trycloudflare.com");
    expect(h.getEl("btn-pill-copy").textContent).toBe("コピー済");
    expect(h.getEl("active-masked-count").textContent).toBe("🛡 3件マスク");
  });

  test("State 2 Ambiguous Chooser locks Enter & CTA until click, and Nonce Bind resolves target", async () => {
    const html = renderLauncherPickerHtml({
      launcherToken: "legacy-tok",
      workspaceName: "peekfeed",
      tunnelAvailable: true,
    });

    let startCalls = 0;
    let bindPollCount = 0;
    let copiedNonceCmd = "";

    const h = createPickerHarness({
      html,
      clipboard: {
        writeText: async (text) => {
          copiedNonceCmd = text;
        },
      },
      fetchImpl: async (url) => {
        if (url === "/api/launcher/active") {
          return { ok: true, status: 200, json: async () => ({ active: false }) };
        }
        if (url === "/api/launcher/sessions") {
          return {
            ok: true,
            status: 200,
            json: async () => ({
              ambiguous: true,
              ambiguousPins: ["pin_a", "pin_b"],
              focus: null,
              sessions: [
                { id: "sess_a", pin: "pin_a", agent: "claude", title: "Alpha", updatedAt: Date.now() - 4000, matchesWorkspace: true, branch: "feat/a" },
                { id: "sess_b", pin: "pin_b", agent: "codex", title: "Beta", updatedAt: Date.now() - 10000, matchesWorkspace: true, branch: "main" },
              ],
            }),
          };
        }
        if (url === "/api/launcher/bind") {
          return {
            ok: true,
            status: 200,
            json: async () => ({ nonce: "pf-bind-7k2m", command: "echo pf-bind-7k2m" }),
          };
        }
        if (url === "/api/launcher/bind/pf-bind-7k2m") {
          bindPollCount += 1;
          if (bindPollCount === 1) {
            return { ok: true, status: 200, json: async () => ({ matched: false, status: "pending" }) };
          }
          return { ok: true, status: 200, json: async () => ({ matched: true, pin: "pin_b" }) };
        }
        if (url === "/api/launcher/start") {
          startCalls += 1;
          return { ok: true, status: 200, json: async () => ({ share: { shareId: "sh_1", shareUrl: "https://ex.test" } }) };
        }
        return { ok: false, status: 404, json: async () => ({}) };
      },
    });

    await new Promise((r) => setTimeout(r, 25));

    // State 2 active, CTA disabled, Enter key does NOT trigger start
    expect(h.getEl("state-ambiguous").classList.contains("hidden")).toBe(false);
    expect(h.getEl("btn-ambiguous-start").disabled).toBe(true);
    h.dispatchDocKeydown("Enter");
    await new Promise((r) => setTimeout(r, 20));
    expect(startCalls).toBe(0);

    // Click Nonce Bind ("特定コマンドをコピー")
    h.getEl("btn-nonce-bind").click();
    await new Promise((r) => setTimeout(r, 25));
    expect(copiedNonceCmd).toBe("echo pf-bind-7k2m");
    expect(h.getEl("nonce-cmd-text").textContent).toBe("echo pf-bind-7k2m");
    expect(h.getEl("nonce-wait-badge").classList.contains("hidden")).toBe(false);

    // First poll: still pending
    await h.api.pollNonceBind();
    expect(h.getEl("btn-ambiguous-start").disabled).toBe(true);

    // Second poll: matched pin_b -> unlocks CTA & Enter!
    await h.api.pollNonceBind();
    expect(h.api.getState().explicitlySelectedKey).toBe("pin_b");
    expect(h.getEl("btn-ambiguous-start").disabled).toBe(false);
    expect(h.getEl("btn-ambiguous-start").textContent).toBe("ライブ共有してDiscord用にコピー ↵");

    // Enter now works!
    h.dispatchDocKeydown("Enter");
    await new Promise((r) => setTimeout(r, 25));
    expect(startCalls).toBe(1);
  });

  test("Truncated 1-match discovery suppresses auto-focus, hides nonce-bind, and allows explicit selection", async () => {
    const html = renderLauncherPickerHtml({
      launcherToken: "legacy-tok",
      workspaceName: "peekfeed",
      tunnelAvailable: true,
    });

    let bindCalls = 0;
    let startCalls = 0;
    const h = createPickerHarness({
      html,
      fetchImpl: async (url) => {
        if (url === "/api/launcher/active") {
          return { ok: true, status: 200, json: async () => ({ active: false }) };
        }
        if (url === "/api/launcher/sessions") {
          return {
            ok: true,
            status: 200,
            json: async () => ({
              snapshotId: "snap_trunc_1",
              ambiguous: false,
              ambiguousPins: [],
              focus: null,
              truncated: true,
              sessions: [
                { id: "sess_only", pin: "pin_only", agent: "claude", title: "Only Visible", updatedAt: Date.now() - 4000, matchesWorkspace: true, branch: "main" },
              ],
            }),
          };
        }
        if (url === "/api/launcher/bind") {
          bindCalls += 1;
          return { ok: false, status: 409, json: async () => ({ error: "not_ambiguous" }) };
        }
        if (url === "/api/launcher/start") {
          startCalls += 1;
          return { ok: true, status: 200, json: async () => ({ share: { shareId: "sh_trunc", shareUrl: "https://ex.test" } }) };
        }
        return { ok: false, status: 404, json: async () => ({}) };
      },
    });

    await new Promise((r) => setTimeout(r, 25));

    // Auto-focus is suppressed: chooser is shown, nonce-box is hidden, and Enter does not start.
    expect(h.getEl("state-ambiguous").classList.contains("hidden")).toBe(false);
    expect(h.getEl("state-shutter").classList.contains("hidden")).toBe(true);
    expect(h.getEl("nonce-box").classList.contains("hidden")).toBe(true);
    expect(h.getEl("btn-ambiguous-start").disabled).toBe(true);

    h.getEl("btn-nonce-bind").click();
    h.dispatchDocKeydown("Enter");
    await new Promise((r) => setTimeout(r, 20));
    expect(bindCalls).toBe(0);
    expect(startCalls).toBe(0);

    // Explicitly selecting the 1 visible candidate transitions cleanly to Ready Shutter and allows starting.
    const candButtons = findDescendants(
      h.getEl("ambiguous-candidates-list"),
      (node) => node.getAttribute("data-select-candidate") === "pin_only",
    );
    expect(candButtons).toHaveLength(1);
    h.dispatchDocClick(candButtons[0]!);
    await new Promise((r) => setTimeout(r, 20));
    expect(h.getEl("state-shutter").classList.contains("hidden")).toBe(false);
    expect(h.api.getState().explicitlySelectedKey).toBe("pin_only");

    h.dispatchDocKeydown("Enter");
    await new Promise((r) => setTimeout(r, 25));
    expect(startCalls).toBe(1);
    expect(bindCalls).toBe(0);
  });

  test("Truncated 2+ ambiguous discovery hides and disables nonce-bind while preserving manual selection", async () => {
    const html = renderLauncherPickerHtml({
      launcherToken: "legacy-tok",
      workspaceName: "peekfeed",
      tunnelAvailable: true,
    });

    let bindCalls = 0;
    let startCalls = 0;
    const h = createPickerHarness({
      html,
      fetchImpl: async (url) => {
        if (url === "/api/launcher/active") {
          return { ok: true, status: 200, json: async () => ({ active: false }) };
        }
        if (url === "/api/launcher/sessions") {
          return {
            ok: true,
            status: 200,
            json: async () => ({
              snapshotId: "snap_trunc_2",
              ambiguous: true,
              ambiguousPins: ["pin_a", "pin_b"],
              focus: null,
              truncated: true,
              sessions: [
                { id: "sess_a", pin: "pin_a", agent: "claude", title: "Visible A", updatedAt: Date.now() - 4000, matchesWorkspace: true, branch: "feat/a" },
                { id: "sess_b", pin: "pin_b", agent: "claude", title: "Visible B", updatedAt: Date.now() - 8000, matchesWorkspace: true, branch: "feat/b" },
              ],
            }),
          };
        }
        if (url === "/api/launcher/bind") {
          bindCalls += 1;
          return { ok: false, status: 409, json: async () => ({ error: "discovery_truncated" }) };
        }
        if (url === "/api/launcher/start") {
          startCalls += 1;
          return { ok: true, status: 200, json: async () => ({ share: { shareId: "sh_trunc_2", shareUrl: "https://ex.test" } }) };
        }
        return { ok: false, status: 404, json: async () => ({}) };
      },
    });

    await new Promise((r) => setTimeout(r, 25));

    // Even with 2 visible ambiguous pins, truncated discovery MUST hide & disable nonce-bind and lock auto-focus.
    expect(h.getEl("state-ambiguous").classList.contains("hidden")).toBe(false);
    expect(h.getEl("state-shutter").classList.contains("hidden")).toBe(true);
    expect(h.getEl("nonce-box").classList.contains("hidden")).toBe(true);
    expect(h.getEl("btn-nonce-bind").disabled).toBe(true);
    expect(h.getEl("btn-ambiguous-start").disabled).toBe(true);

    h.getEl("btn-nonce-bind").click();
    h.dispatchDocKeydown("Enter");
    await new Promise((r) => setTimeout(r, 20));
    expect(bindCalls).toBe(0);
    expect(startCalls).toBe(0);

    // Manual selection of a visible candidate enables the start CTA while keeping nonce-bind hidden & disabled.
    const candButtons = findDescendants(
      h.getEl("ambiguous-candidates-list"),
      (node) => node.getAttribute("data-select-candidate") === "pin_b",
    );
    expect(candButtons).toHaveLength(1);
    h.dispatchDocClick(candButtons[0]!);
    await new Promise((r) => setTimeout(r, 20));
    expect(h.api.getState().explicitlySelectedKey).toBe("pin_b");
    expect(h.getEl("btn-ambiguous-start").disabled).toBe(false);
    expect(h.getEl("nonce-box").classList.contains("hidden")).toBe(true);
    expect(h.getEl("btn-nonce-bind").disabled).toBe(true);

    h.dispatchDocKeydown("Enter");
    await new Promise((r) => setTimeout(r, 25));
    expect(startCalls).toBe(1);
    expect(bindCalls).toBe(0);
  });

  test("State 3 & 4A/4B: Clipboard-denied keeps LIVE without re-calling start, Inline Knock uses strict textContent + share-scoped routes, Drift Guard & Retry reuse clientRequestId", async () => {
    const html = renderLauncherPickerHtml({
      launcherToken: "legacy-tok",
      workspaceName: "peekfeed",
      tunnelAvailable: true,
    });

    const requests: Array<{ url: string; method: string; body?: Record<string, unknown> }> = [];
    let allowClipboard = false;
    let failFirstStart = true;
    let serverActiveShare: Record<string, unknown> | null = null;

    const h = createPickerHarness({
      html,
      clipboard: {
        writeText: async () => {
          if (!allowClipboard) throw new Error("NotAllowedError");
        },
      },
      fetchImpl: async (url, init) => {
        const body = init?.body ? (JSON.parse(String(init.body)) as Record<string, unknown>) : undefined;
        requests.push({ url, method: init?.method ?? "GET", body });

        if (url === "/api/launcher/active") {
          return {
            ok: true,
            status: 200,
            json: async () => (serverActiveShare ? { active: true, share: serverActiveShare } : { active: false }),
          };
        }
        if (url === "/api/launcher/sessions") {
          return {
            ok: true,
            status: 200,
            json: async () => ({
              sessions: [
                { id: "sess_1", pin: "pin_1", agent: "claude", title: "peekfeed", updatedAt: Date.now() - 3000, matchesWorkspace: true },
              ],
            }),
          };
        }
        if (url === "/api/launcher/start") {
          if (failFirstStart) {
            failFirstStart = false;
            return { ok: false, status: 502, json: async () => ({ error: "tunnel_unverified" }) };
          }
          serverActiveShare = {
            shareId: "sh_live_99",
            shareUrl: "https://pf-7a9c.trycloudflare.com",
            localUrl: "http://127.0.0.1:4321",
            discordShareText: "Discord: https://pf-7a9c.trycloudflare.com",
            title: "peekfeed",
            agent: "claude",
            tunnelActive: true,
            disclosureLevel: "activity_plus_chat",
            admissionMode: "manual",
            maskedCount: 5,
            pauseReason: "workspace_drift",
            expiresAt: Date.now() + 3_600_000,
            pendingKnocks: [
              { id: "g_xss", name: "<img src=x onerror=alert(1)>Alex" },
            ],
          };
          return {
            ok: true,
            status: 200,
            json: async () => ({ share: serverActiveShare }),
          };
        }
        if (url === "/api/launcher/preview") {
          return {
            ok: true,
            status: 200,
            json: async () => ({
              previewId: "prev_123",
              maxEventCount: 12,
              redactedSample: "[REDACTED] sample line",
            }),
          };
        }
        if (url.startsWith("/api/host/shares/")) {
          if (url.endsWith("/stop")) serverActiveShare = null;
          return { ok: true, status: 200, json: async () => ({ ok: true }) };
        }
        return { ok: false, status: 404, json: async () => ({}) };
      },
    });

    await new Promise((r) => setTimeout(r, 25));

    // 1. First start fails (502 tunnel_unverified) -> State 4B shown
    h.getEl("btn-shutter-start").click();
    await new Promise((r) => setTimeout(r, 25));
    expect(h.getEl("state-tunnel-error").classList.contains("hidden")).toBe(false);
    const firstStartReq = requests.find((r) => r.url === "/api/launcher/start");
    const firstClientReqId = firstStartReq?.body?.clientRequestId;
    expect(typeof firstClientReqId).toBe("string");

    // 2. Click [リトライ] -> reuses EXACT same clientRequestId!
    h.getEl("btn-retry-start").click();
    await new Promise((r) => setTimeout(r, 25));
    const startReqs = requests.filter((r) => r.url === "/api/launcher/start");
    expect(startReqs.length).toBe(2);
    expect(startReqs[1]!.body?.clientRequestId).toBe(firstClientReqId);

    // 3. Clipboard was denied -> MUST NOT claim "コピー済", MUST show State 4A recovery & stay LIVE
    expect(h.getEl("btn-pill-copy").textContent).not.toBe("コピー済");
    expect(h.getEl("clipboard-recovery-box").classList.contains("hidden")).toBe(false);
    expect(h.getEl("recovery-share-url").textContent).toBe("https://pf-7a9c.trycloudflare.com");

    // Clicking [Discord用コピー] in recovery box MUST NEVER call /api/launcher/start again!
    allowClipboard = true;
    h.getEl("btn-recovery-copy").click();
    await new Promise((r) => setTimeout(r, 25));
    expect(requests.filter((r) => r.url === "/api/launcher/start").length).toBe(2);
    expect(h.getEl("clipboard-recovery-box").classList.contains("hidden")).toBe(true);

    // 4. Drift Guard warning pill visible when pauseReason === "workspace_drift"
    expect(h.getEl("drift-warning-pill").classList.contains("hidden")).toBe(false);
    expect(h.getEl("drift-warning-detail").textContent).toContain("workspace_drift");

    // 5. Inline Knock strip renders 「<name>」(自己申告) がノック中 via strict textContent (no innerHTML)
    const knockStrip = h.getEl("knock-strip");
    const knockList = h.getEl("knock-list");
    expect(knockStrip.classList.contains("hidden")).toBe(false);
    expect(knockList.innerHTML).toBe("");
    const knockText = collectText(knockList);
    expect(knockText).toContain("「<img src=x onerror=alert(1)>Alex」(自己申告) がノック中");

    // Approve knock -> POST /api/host/shares/sh_live_99/knock/g_xss/approve
    const approveBtn = findDescendants(knockList, (el) => el.getAttribute("data-knock-approve") === "g_xss")[0]!;
    expect(approveBtn).toBeDefined();
    h.dispatchDocClick(approveBtn);
    await new Promise((r) => setTimeout(r, 25));
    expect(requests.some((r) => r.url === "/api/host/shares/sh_live_99/knock/g_xss/approve" && r.method === "POST")).toBe(true);

    // Live disclosure / admission / ttl toggles use share-scoped routes
    const lvlBtn = makeFakeEl("button");
    lvlBtn.setAttribute("data-level", "activity_only");
    h.dispatchDocClick(lvlBtn);
    await new Promise((r) => setTimeout(r, 20));
    expect(requests.some((r) => r.url === "/api/host/shares/sh_live_99/disclosure" && r.body?.level === "activity_only")).toBe(true);

    const admBtn = makeFakeEl("button");
    admBtn.setAttribute("data-admission", "auto");
    h.dispatchDocClick(admBtn);
    await new Promise((r) => setTimeout(r, 20));
    expect(requests.some((r) => r.url === "/api/host/shares/sh_live_99/admission" && r.body?.admissionMode === "auto")).toBe(true);

    const ttlBtn = makeFakeEl("button");
    ttlBtn.setAttribute("data-ttl", "1h");
    h.dispatchDocClick(ttlBtn);
    await new Promise((r) => setTimeout(r, 20));
    expect(requests.some((r) => r.url === "/api/host/shares/sh_live_99/ttl" && r.body?.ttl === "1h")).toBe(true);

    // History preview opt-in -> POST /api/launcher/preview
    h.getEl("btn-live-preview-history").click();
    await new Promise((r) => setTimeout(r, 20));
    expect(requests.some((r) => r.url === "/api/launcher/preview" && r.method === "POST")).toBe(true);

    // Stop share -> POST /api/host/shares/sh_live_99/stop
    h.getEl("btn-stop-share").click();
    await new Promise((r) => setTimeout(r, 25));
    expect(requests.some((r) => r.url === "/api/host/shares/sh_live_99/stop" && r.method === "POST")).toBe(true);
  });

  test("State 5 First-Run renders Workspace Live 1-click start & revocable directory consent controls", async () => {
    const html = renderLauncherPickerHtml({
      launcherToken: "legacy-tok",
      workspaceName: "my-repo",
      workspacePathHint: "~/src/my-repo",
      tunnelAvailable: true,
    });

    expect(html).toContain("my-repo を今すぐライブ共有");
    expect(html).toContain("会話ログの検出を追加 (任意)");

    const calls: Array<{ url: string; method: string; body?: Record<string, unknown> }> = [];
    const h = createPickerHarness({
      html,
      clipboard: { writeText: async () => {} },
      fetchImpl: async (url, init) => {
        const body = init?.body ? (JSON.parse(String(init.body)) as Record<string, unknown>) : undefined;
        calls.push({ url, method: init?.method ?? "GET", body });
        if (url === "/api/launcher/active") {
          return { ok: true, status: 200, json: async () => ({ active: false }) };
        }
        if (url === "/api/launcher/sessions") {
          return { ok: true, status: 200, json: async () => ({ sessions: [] }) };
        }
        if (url === "/api/launcher/consents" && (!init?.method || init.method === "GET")) {
          return {
            ok: true,
            status: 200,
            json: async () => ({
              consents: [{ id: "con_1", path: "/synthetic/logs/agent-a" }],
            }),
          };
        }
        if (url === "/api/launcher/consents" && init?.method === "POST") {
          return { ok: true, status: 200, json: async () => ({ ok: true }) };
        }
        if (url === "/api/launcher/consents/con_1" && init?.method === "DELETE") {
          return { ok: true, status: 200, json: async () => ({ ok: true }) };
        }
        if (url === "/api/launcher/start") {
          return {
            ok: true,
            status: 200,
            json: async () => ({
              share: {
                shareUrl: "https://ws.trycloudflare.com",
                localUrl: "http://127.0.0.1:4321",
                title: "my-repo (Workspace Live)",
                agent: "workspace",
                tunnelActive: true,
                expiresAt: Date.now() + 3_600_000,
                ingestUrl: "http://127.0.0.1:4321/api/host/ingest",
                freshness: { mode: "workspace_live", label: "Workspace Live" },
              },
            }),
          };
        }
        return { ok: false, status: 404, json: async () => ({}) };
      },
    });

    await new Promise((r) => setTimeout(r, 25));

    // State 5 active with exact directory path rendered via textContent
    expect(h.getEl("state-firstrun").classList.contains("hidden")).toBe(false);
    const consentsList = h.getEl("consents-list");
    expect(collectText(consentsList)).toContain("/synthetic/logs/agent-a");

    // Revoke consent calls DELETE /api/launcher/consents/con_1
    const revokeBtn = findDescendants(consentsList, (el) => el.getAttribute("data-revoke-consent") === "con_1")[0]!;
    h.dispatchDocClick(revokeBtn);
    await new Promise((r) => setTimeout(r, 25));
    expect(calls.some((c) => c.url === "/api/launcher/consents/con_1" && c.method === "DELETE")).toBe(true);

    // Grant consent calls POST /api/launcher/consents
    h.getEl("consent-path-input").value = "/synthetic/logs/agent-b";
    h.getEl("btn-grant-consent").click();
    await new Promise((r) => setTimeout(r, 25));
    expect(calls.some((c) => c.url === "/api/launcher/consents" && c.method === "POST" && c.body?.path === "/synthetic/logs/agent-b")).toBe(true);

    // Start Workspace Live directly from State 5
    const wsBtn = makeFakeEl("button");
    wsBtn.setAttribute("data-start-mode", "workspace_live");
    h.dispatchDocClick(wsBtn);
    await new Promise((r) => setTimeout(r, 25));
    const startReq = calls.find((c) => c.url === "/api/launcher/start");
    expect(startReq?.body?.target).toEqual({ kind: "workspace_live" });
    expect(h.getEl("active-ingest-note").textContent).toContain('CLI: bun run src/cli.ts note "..."');
  });

  test("client helpers enforce safe URLs, escaping, honest clipboard failure, and agent labels", async () => {
    const html = renderLauncherPickerHtml({
      launcherToken: "tok",
      workspaceName: "ws",
      tunnelAvailable: true,
    });

    const h = createPickerHarness({
      html,
      clipboard: null,
      fetchImpl: async () => ({ ok: false, status: 500, json: async () => ({}) }),
    });

    expect(h.api.isSafeHttpUrl("https://abc.trycloudflare.com")).toBe(true);
    expect(h.api.isSafeHttpUrl("http://127.0.0.1:4321")).toBe(true);
    expect(h.api.isSafeHttpUrl("javascript:alert(1)")).toBe(false);
    expect(h.api.isSafeHttpUrl("data:text/html,<script>alert(1)</script>")).toBe(false);
    expect(h.api.isSafeHttpUrl("file:///etc/passwd")).toBe(false);
    expect(h.api.isSafeHttpUrl("")).toBe(false);
    expect(h.api.isSafeHttpUrl(null)).toBe(false);

    expect(h.api.esc(`<>&"'`)).toBe("&lt;&gt;&amp;&quot;&#39;");
    expect(h.api.escapeAttr(`<>&"'`)).toBe("&lt;&gt;&amp;&quot;&#39;");
    expect(h.api.formatAgentLabel("workspace")).toBe("Workspace Live");
    expect(h.api.formatAgentClass("workspace")).toBe("workspace");
    expect(await h.api.copyTextStrict("hello")).toBe(false);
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
