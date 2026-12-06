import { afterEach, describe, expect, test } from "bun:test";
import { mkdirSync, mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { PeekfeedLauncherServer } from "../src/server/launcher.ts";
import { renderSafeMarkdown } from "../src/web/markdown.ts";
import { renderLauncherPickerHtml } from "../src/web/picker-ui.ts";
import { renderGuestUiHtml } from "../src/web/ui.ts";

function extractScriptBlocks(html: string): string[] {
  return Array.from(html.matchAll(/<script>([\s\S]*?)<\/script>/g), (m) => m[1] ?? "");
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
  scrollTop: number;
  scrollHeight: number;
  clientHeight: number;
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
  querySelectorAll: (sel: string) => FakeEl[];
  closest: (sel: string) => FakeEl | null;
  focus: () => void;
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
    scrollTop: 0,
    scrollHeight: 100,
    clientHeight: 100,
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
    querySelectorAll: () => [],
    closest: (sel: string) => {
      const m = /^\[([a-z0-9-]+)\]$/i.exec(sel);
      if (m && m[1]! in attrs) return el;
      return null;
    },
    focus: () => {},
    click: () => {
      const hs = listeners.get("click") ?? [];
      for (const fn of hs) fn({ currentTarget: el, target: el });
    },
  };
  return el;
}

function findDescendants(el: FakeEl, pred: (node: FakeEl) => boolean): FakeEl[] {
  const out: FakeEl[] = [];
  if (pred(el)) out.push(el);
  for (const ch of el.children) out.push(...findDescendants(ch, pred));
  return out;
}

interface PickerHarnessOptions {
  html: string;
  hash?: string;
  fetchImpl: (url: string, init?: RequestInit) => Promise<{
    ok: boolean;
    status: number;
    json: () => Promise<unknown>;
  }>;
}

function createPickerHarness(opts: PickerHarnessOptions) {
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

  const bodyTagMatch = /<body\b([^>]*)>/i.exec(opts.html);
  const bodyAttrsStr = bodyTagMatch?.[1] ?? "";
  const dataset: Record<string, string> = {};
  for (const m of bodyAttrsStr.matchAll(/data-([a-z0-9-]+)="([^"]*)"/gi)) {
    const camel = m[1]!.replace(/-([a-z])/g, (_, c: string) => c.toUpperCase());
    dataset[camel] = m[2]!;
  }

  const docListeners = new Map<string, Array<(e: unknown) => void>>();
  const intervalCallbacks: Array<{ fn: () => void; ms: number }> = [];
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

  const fakeWin = {
    location: { hash: opts.hash ?? "" },
    history: { replaceState: () => {} },
    scrollTo: () => {},
  };

  const api = new Function(
    "window",
    "document",
    "navigator",
    "fetch",
    "setTimeout",
    "clearTimeout",
    "setInterval",
    "clearInterval",
    "URL",
    "URLSearchParams",
    "crypto",
    `${scriptBody}
    return {
      fetchSessions,
      fetchActiveShare,
      refreshAll,
      maybeRefreshBearer,
      pollNonceBind,
      selectCandidateExplicitly,
      requestHistoryPreview,
      startShare,
      setBusy: (v) => { isBusy = v; },
      setBearerExpiresAt: (v) => { bearerExpiresAt = v; },
      setAuthState: (v) => { authState = v; },
      setApprovedPreview: (id, shareAll) => { approvedPreviewId = id; selectedOptions.shareAll = shareAll; },
      getState: () => ({
        authState,
        sessionBearer,
        bearerExpiresAt,
        isBusy,
        activeShare,
        pinnedSessionKey,
        explicitlySelectedKey,
        pinnedSessionObj,
        pinnedSessionStale,
        approvedPreviewId,
        selectedOptions,
        nonceStatusText,
        activeNonce,
        noncePollTimer,
      }),
    };`,
  )(
    fakeWin,
    fakeDoc,
    { clipboard: { writeText: async () => {} } },
    opts.fetchImpl,
    setTimeout,
    clearTimeout,
    (fn: () => void, ms: number) => {
      intervalCallbacks.push({ fn, ms });
      return nextIntervalId++;
    },
    () => {},
    URL,
    URLSearchParams,
    crypto,
  ) as {
    fetchSessions: () => Promise<boolean>;
    fetchActiveShare: () => Promise<boolean>;
    refreshAll: () => Promise<void>;
    maybeRefreshBearer: () => Promise<void>;
    pollNonceBind: () => Promise<void>;
    selectCandidateExplicitly: (k: string) => void;
    requestHistoryPreview: () => Promise<void>;
    startShare: (target: unknown, key: string) => Promise<void>;
    setBusy: (v: boolean) => void;
    setBearerExpiresAt: (v: number) => void;
    setAuthState: (v: string) => void;
    setApprovedPreview: (id: string, shareAll: boolean) => void;
    getState: () => {
      authState: string;
      sessionBearer: string;
      bearerExpiresAt: number;
      isBusy: boolean;
      activeShare: Record<string, unknown> | null;
      pinnedSessionKey: string;
      explicitlySelectedKey: string;
      pinnedSessionObj: Record<string, unknown> | null;
      pinnedSessionStale: boolean;
      approvedPreviewId: string;
      selectedOptions: Record<string, unknown>;
      nonceStatusText: string;
      activeNonce: string;
      noncePollTimer: unknown;
    };
  };

  return {
    api,
    getEl,
    intervalCallbacks,
    dispatchDocClick: (target: FakeEl) => {
      const hs = docListeners.get("click") ?? [];
      for (const fn of hs) fn({ target });
    },
  };
}

interface GuestHarnessOptions {
  fetchImpl: (url: string, init?: RequestInit) => Promise<{
    ok: boolean;
    status: number;
    json: () => Promise<unknown>;
  }>;
  autoBoot?: boolean;
}

function createGuestHarness(opts: GuestHarnessOptions) {
  const html = renderGuestUiHtml({ shareUrl: "https://guest.example.test" });
  const scripts = extractScriptBlocks(html);
  const appScript = scripts[0]!;

  const elements = new Map<string, FakeEl>();
  const getEl = (id: string) => {
    let el = elements.get(id);
    if (!el) {
      el = makeFakeEl("div", id);
      elements.set(id, el);
    }
    return el;
  };

  const docListeners = new Map<string, Array<(e: unknown) => void>>();
  const scheduledTimeouts: Array<{ id: number; fn: () => void; ms: number; cleared: boolean }> = [];
  const scheduledIntervals: Array<{ id: number; fn: () => void; ms: number; cleared: boolean }> = [];
  let nextTimerId = 1;

  const fakeDoc = {
    visibilityState: "visible",
    body: { dataset: { shareUrl: "https://guest.example.test" } },
    documentElement: { scrollHeight: 800 },
    getElementById: (id: string) => getEl(id),
    querySelectorAll: () => [],
    createElement: (tag: string) => makeFakeEl(tag),
    createTreeWalker: () => ({ nextNode: () => null }),
    createDocumentFragment: () => makeFakeEl("fragment"),
    createTextNode: (t: string) => ({ nodeValue: t }),
    addEventListener: (type: string, fn: (e: unknown) => void) => {
      const list = docListeners.get(type) ?? [];
      list.push(fn);
      docListeners.set(type, list);
    },
  };

  const fakeWin: Record<string, unknown> = {
    location: { origin: "https://guest.example.test" },
    innerHeight: 800,
    scrollY: 0,
    scrollTo: () => {},
    addEventListener: () => {},
  };

  const createdEventSources: Array<{ url: string; closed: boolean; listeners: Map<string, Array<(e: unknown) => void>> }> = [];
  class FakeEventSource {
    url: string;
    closed = false;
    listeners = new Map<string, Array<(e: unknown) => void>>();
    constructor(url: string) {
      this.url = url;
      createdEventSources.push(this);
    }
    addEventListener(type: string, fn: (e: unknown) => void) {
      const list = this.listeners.get(type) ?? [];
      list.push(fn);
      this.listeners.set(type, list);
    }
    close() {
      this.closed = true;
    }
  }

  // Optionally suppress automatic boot() at the end of the script so tests control boot/live flow cleanly
  const patchedAppScript = opts.autoBoot
    ? appScript
    : appScript.replace(/\bboot\(\);\s*$/, "");

  const api = new Function(
    "window",
    "document",
    "navigator",
    "fetch",
    "EventSource",
    "setTimeout",
    "clearTimeout",
    "setInterval",
    "clearInterval",
    "Element",
    "NodeFilter",
    "requestAnimationFrame",
    `${patchedAppScript}
    return {
      boot,
      sendKnock,
      pollApproval,
      pollIncrementalEvents,
      resyncAfterDisclosureChange,
      fetchAuthorizedBacklog,
      addEventDedup,
      upsertEventRecord,
      enterLive,
      setGuestAuth: (id, tok) => { guestId = id; guestToken = tok; },
      setSseErrored: (v) => { sseErrored = v; },
      setDisclosureLevel: (lvl) => { disclosureLevel = lvl; lastDisclosureLevel = lvl; },
      getState: () => ({
        streamState,
        disclosureLevel,
        guestId,
        guestToken,
        liveStarted,
        pollInFlight,
        fallbackPollTimer,
        received: received.slice(),
        maxSeenSeq,
      }),
    };`,
  )(
    fakeWin,
    fakeDoc,
    { clipboard: { writeText: async () => {} } },
    opts.fetchImpl,
    FakeEventSource,
    (fn: () => void, ms: number) => {
      const id = nextTimerId++;
      scheduledTimeouts.push({ id, fn, ms, cleared: false });
      return id;
    },
    (id: number) => {
      const t = scheduledTimeouts.find((x) => x.id === id);
      if (t) t.cleared = true;
    },
    (fn: () => void, ms: number) => {
      const id = nextTimerId++;
      scheduledIntervals.push({ id, fn, ms, cleared: false });
      return id;
    },
    (id: number) => {
      const t = scheduledIntervals.find((x) => x.id === id);
      if (t) t.cleared = true;
    },
    class {},
    { SHOW_TEXT: 4 },
    (fn: () => void) => fn(),
  ) as {
    boot: () => Promise<void>;
    sendKnock: (name: string) => Promise<void>;
    pollApproval: () => Promise<void>;
    pollIncrementalEvents: (opts?: { waitMs?: number }) => Promise<void>;
    resyncAfterDisclosureChange: (epoch?: number) => Promise<void>;
    fetchAuthorizedBacklog: (epoch: number, opts?: { replaceSameSeq?: boolean }) => Promise<unknown>;
    addEventDedup: (ev: unknown, outcome?: unknown, opts?: { replaceSameSeq?: boolean }) => boolean;
    upsertEventRecord: (
      list: unknown[],
      byId: Map<string, unknown>,
      seenNoIdSeqs: Set<string>,
      ev: unknown,
      opts?: { replaceSameSeq?: boolean },
    ) => { changed: boolean; isNew: boolean; latestSeq: number | null };
    enterLive: () => void;
    setGuestAuth: (id: string, tok: string) => void;
    setSseErrored: (v: boolean) => void;
    setDisclosureLevel: (lvl: string) => void;
    getState: () => {
      streamState: string;
      disclosureLevel: string;
      guestId: string | null;
      guestToken: string | null;
      liveStarted: boolean;
      pollInFlight: boolean;
      fallbackPollTimer: number | null;
      received: Array<Record<string, unknown>>;
      maxSeenSeq: number;
    };
  };

  return {
    api,
    getEl,
    scheduledTimeouts,
    scheduledIntervals,
    createdEventSources,
  };
}

let tmpRoot: string | undefined;
let activeLauncher: PeekfeedLauncherServer | undefined;

afterEach(async () => {
  try {
    await activeLauncher?.close();
  } catch {}
  activeLauncher = undefined;
  if (tmpRoot) {
    rmSync(tmpRoot, { recursive: true, force: true });
    tmpRoot = undefined;
  }
});

describe("Web UI Hardening regressions", () => {
  test("Bug 1 E2E: Live Adjust Drawer sends { mode } and { duration } and succeeds (200) against real PeekfeedLauncherServer", async () => {
    tmpRoot = mkdtempSync(join(tmpdir(), "peekfeed-web-ui-hardening-"));
    const workspaceDir = join(tmpRoot, "repo-live-adjust");
    mkdirSync(join(workspaceDir, ".git"), { recursive: true });

    activeLauncher = new PeekfeedLauncherServer({
      workspaceDir,
      renderHtml: renderLauncherPickerHtml,
      disableControlFile: true,
      consentConfigDir: join(tmpRoot, "consents-cfg"),
      discoverOptions: {
        claudeProjectsDir: join(tmpRoot, "empty-claude"),
        codexSessionsDir: join(tmpRoot, "empty-codex"),
        antigravityDir: join(tmpRoot, "empty-agy"),
      },
    });
    const addr = await activeLauncher.start();

    const htmlRes = await fetch(`${addr.localUrl}/`);
    expect(htmlRes.status).toBe(200);
    const html = await htmlRes.text();

    const observedResponses: Array<{ url: string; method: string; status: number; body?: Record<string, unknown> }> = [];
    const h = createPickerHarness({
      html,
      hash: `#bootstrap=${encodeURIComponent(addr.bootstrapToken)}`,
      fetchImpl: async (url, init) => {
        const headers: Record<string, string> = {
          Origin: addr.localUrl,
          "Sec-Fetch-Site": "same-origin",
          ...((init?.headers as Record<string, string>) ?? {}),
        };
        const res = await fetch(`${addr.localUrl}${url}`, {
          method: init?.method ?? "GET",
          headers,
          body: init?.body,
        });
        const data = await res.json();
        observedResponses.push({
          url,
          method: init?.method ?? "GET",
          status: res.status,
          body: init?.body ? (JSON.parse(String(init.body)) as Record<string, unknown>) : undefined,
        });
        return {
          ok: res.ok,
          status: res.status,
          json: async () => data,
        };
      },
    });

    await new Promise((r) => setTimeout(r, 80));
    expect(h.api.getState().authState).toBe("ready");

    // Start a synthetic demo share through the picker UI
    await h.api.startShare({ kind: "demo" }, "mode:demo");
    const activeBefore = h.api.getState().activeShare;
    expect(activeBefore).not.toBeNull();
    const shareId = String(activeBefore!.shareId);
    expect(shareId).toBeTruthy();

    // Click Live Adjust Drawer [data-admission="auto"] -> POST /api/host/shares/:shareId/admission { mode: "auto" }
    const admBtn = makeFakeEl("button");
    admBtn.setAttribute("data-admission", "auto");
    h.dispatchDocClick(admBtn);
    await new Promise((r) => setTimeout(r, 80));

    const admCall = observedResponses.find((r) => r.url === `/api/host/shares/${shareId}/admission`);
    expect(admCall).toBeDefined();
    expect(admCall!.status).toBe(200);
    expect(admCall!.body).toEqual({ mode: "auto" });
    expect(h.api.getState().activeShare?.admissionMode).toBe("auto");

    // Click Live Adjust Drawer [data-ttl="1h"] -> POST /api/host/shares/:shareId/ttl { duration: "1h" }
    const ttlBtn = makeFakeEl("button");
    ttlBtn.setAttribute("data-ttl", "1h");
    h.dispatchDocClick(ttlBtn);
    await new Promise((r) => setTimeout(r, 80));

    const ttlCall = observedResponses.find((r) => r.url === `/api/host/shares/${shareId}/ttl`);
    expect(ttlCall).toBeDefined();
    expect(ttlCall!.status).toBe(200);
    expect(ttlCall!.body).toEqual({ duration: "1h" });
    const updatedExpiresAt = Number(h.api.getState().activeShare?.expiresAt ?? 0);
    const remainingMs = updatedExpiresAt - Date.now();
    expect(remainingMs).toBeGreaterThan(50 * 60 * 1000);
    expect(remainingMs).toBeLessThanOrEqual(61 * 60 * 1000);
  });

  test("Bug 2: 10s interval serializes maybeRefreshBearer() strictly before refreshAll() and prevents 401 lockout", async () => {
    const html = renderLauncherPickerHtml({
      bootstrapMode: true,
      workspaceName: "peekfeed",
      tunnelAvailable: true,
    });

    let activeBearer = "bearer_v1";
    let refreshCount = 0;
    const callOrder: Array<{ url: string; auth: string; status: number }> = [];
    let releaseRefresh!: () => void;
    const refreshHold = new Promise<void>((r) => {
      releaseRefresh = r;
    });

    const h = createPickerHarness({
      html,
      hash: "#bootstrap=boot_tok_1",
      fetchImpl: async (url, init) => {
        const hdrs = (init?.headers ?? {}) as Record<string, string>;
        const auth = hdrs["Authorization"] ?? "";
        if (url === "/api/launcher/bootstrap") {
          return {
            ok: true,
            status: 200,
            json: async () => ({ sessionBearer: activeBearer, expiresAt: Date.now() + 60_000 }),
          };
        }
        if (auth !== `Bearer ${activeBearer}`) {
          callOrder.push({ url, auth, status: 401 });
          return { ok: false, status: 401, json: async () => ({ error: "unauthorized" }) };
        }
        if (url === "/api/launcher/refresh") {
          refreshCount += 1;
          // Server immediately rotates single active bearer hash
          activeBearer = `bearer_v${refreshCount + 1}`;
          if (refreshCount === 1) {
            await refreshHold;
          }
          callOrder.push({ url, auth, status: 200 });
          return {
            ok: true,
            status: 200,
            json: async () => ({ sessionBearer: activeBearer, expiresAt: Date.now() + 900_000 }),
          };
        }
        callOrder.push({ url, auth, status: 200 });
        if (url === "/api/launcher/active") return { ok: true, status: 200, json: async () => ({ active: false }) };
        if (url === "/api/launcher/sessions") return { ok: true, status: 200, json: async () => ({ sessions: [] }) };
        if (url === "/api/launcher/consents") return { ok: true, status: 200, json: async () => ({ consents: [] }) };
        return { ok: false, status: 404, json: async () => ({}) };
      },
    });

    await new Promise((r) => setTimeout(r, 30));
    expect(h.api.getState().authState).toBe("ready");
    expect(h.api.getState().sessionBearer).toBe("bearer_v1");

    const tick = h.intervalCallbacks.find((c) => c.ms === 10000);
    expect(tick).toBeDefined();
    callOrder.length = 0;

    // While isBusy is true, the interval must skip maybeRefreshBearer() and refreshAll()
    h.api.setBusy(true);
    tick!.fn();
    await new Promise((r) => setTimeout(r, 20));
    expect(refreshCount).toBe(0);
    expect(callOrder.length).toBe(0);
    h.api.setBusy(false);

    // Trigger two overlapping ticks while refresh is in-flight:
    // intervalInFlight must block the second tick, and refreshAll must NOT start until refresh finishes
    tick!.fn();
    tick!.fn();
    await new Promise((r) => setTimeout(r, 20));
    expect(refreshCount).toBe(1);
    expect(callOrder.length).toBe(0); // refreshAll has NOT started with the invalidated bearer!

    releaseRefresh();
    await new Promise((r) => setTimeout(r, 30));

    expect(h.api.getState().authState).toBe("ready");
    expect(h.api.getState().sessionBearer).toBe("bearer_v2");
    expect(callOrder.some((c) => c.status === 401)).toBe(false);
    expect(callOrder[0]!.url).toBe("/api/launcher/refresh");
    expect(callOrder[0]!.auth).toBe("Bearer bearer_v1");
    const pollCalls = callOrder.slice(1);
    expect(pollCalls.length).toBe(3);
    for (const c of pollCalls) {
      expect(c.auth).toBe("Bearer bearer_v2");
      expect(c.status).toBe(200);
    }

    // Re-check authState before writing sessionBearer: if reauth occurs mid-refresh, do not resurrect bearer
    let releaseSecondRefresh!: () => void;
    const secondHold = new Promise<void>((r) => {
      releaseSecondRefresh = r;
    });
    const h2 = createPickerHarness({
      html,
      hash: "#bootstrap=boot_tok_2",
      fetchImpl: async (url) => {
        if (url === "/api/launcher/bootstrap") {
          return {
            ok: true,
            status: 200,
            json: async () => ({ sessionBearer: "b1", expiresAt: Date.now() + 10_000 }),
          };
        }
        if (url === "/api/launcher/refresh") {
          await secondHold;
          return {
            ok: true,
            status: 200,
            json: async () => ({ sessionBearer: "b2_resurrected", expiresAt: Date.now() + 900_000 }),
          };
        }
        return { ok: true, status: 200, json: async () => ({ active: false, sessions: [], consents: [] }) };
      },
    });
    await new Promise((r) => setTimeout(r, 25));
    const p = h2.api.maybeRefreshBearer();
    h2.api.setAuthState("reauth_needed");
    releaseSecondRefresh();
    await p;
    expect(h2.api.getState().authState).toBe("reauth_needed");
    expect(h2.api.getState().sessionBearer).not.toBe("b2_resurrected");
  });

  test("Bug 3A: reconcilePinnedSelection adopts refreshed sameInode pin, preserves radio highlight, invalidates previewId, and still rejects inode change", async () => {
    const html = renderLauncherPickerHtml({
      launcherToken: "legacy-tok",
      workspaceName: "peekfeed",
      tunnelAvailable: true,
    });

    let gen = 1;
    let identHash = "ident_same_inode_abc";
    const startBodies: Array<Record<string, unknown>> = [];

    const h = createPickerHarness({
      html,
      fetchImpl: async (url, init) => {
        if (url === "/api/launcher/active") return { ok: true, status: 200, json: async () => ({ active: false }) };
        if (url === "/api/launcher/consents") return { ok: true, status: 200, json: async () => ({ consents: [] }) };
        if (url === "/api/launcher/sessions") {
          return {
            ok: true,
            status: 200,
            json: async () => ({
              ambiguous: true,
              ambiguousPins: [`pin_a_gen${gen}`, `pin_b_gen${gen}`],
              sessions: [
                {
                  id: "sess_a",
                  pin: `pin_a_gen${gen}`,
                  identityHash: identHash,
                  agent: "claude",
                  title: `Alpha gen ${gen}`,
                  updatedAt: Date.now() - 2000,
                  matchesWorkspace: true,
                },
                {
                  id: "sess_b",
                  pin: `pin_b_gen${gen}`,
                  identityHash: "ident_other_xyz",
                  agent: "codex",
                  title: "Beta",
                  updatedAt: Date.now() - 5000,
                  matchesWorkspace: true,
                },
              ],
            }),
          };
        }
        if (url === "/api/launcher/start") {
          startBodies.push(JSON.parse(String(init?.body ?? "{}")) as Record<string, unknown>);
          return { ok: true, status: 200, json: async () => ({ share: { shareId: "sh_rot", shareUrl: "https://ex.test" } }) };
        }
        return { ok: false, status: 404, json: async () => ({}) };
      },
    });

    await new Promise((r) => setTimeout(r, 25));
    h.api.selectCandidateExplicitly("pin_a_gen1");
    h.api.setApprovedPreview("prev_pin_a_gen1", true);
    expect(h.api.getState().pinnedSessionKey).toBe("pin_a_gen1");
    expect(h.api.getState().explicitlySelectedKey).toBe("pin_a_gen1");
    expect(h.api.getState().approvedPreviewId).toBe("prev_pin_a_gen1");

    // Rotate snapshot pin 4 times (past the server's 3-generation cap!)
    for (gen = 2; gen <= 5; gen += 1) {
      await h.api.fetchSessions();
      expect(h.api.getState().pinnedSessionKey).toBe(`pin_a_gen${gen}`);
      expect(h.api.getState().explicitlySelectedKey).toBe(`pin_a_gen${gen}`);
      expect(h.api.getState().pinnedSessionStale).toBe(false);
      // Pin-bound previewId must be cleared when pin rotates
      expect(h.api.getState().approvedPreviewId).toBe("");
      expect(h.api.getState().selectedOptions.shareAll).toBe(false);

      // Radio highlight must remain on the adopted candidate
      const candBtns = findDescendants(
        h.getEl("ambiguous-candidates-list"),
        (el) => el.getAttribute("data-select-candidate") === `pin_a_gen${gen}`,
      );
      expect(candBtns.length).toBe(1);
      expect(candBtns[0]!.getAttribute("aria-pressed")).toBe("true");
      expect(candBtns[0]!.className).toContain("selected");
    }

    // Starting share uses the fresh gen5 pin, never stale gen1
    h.getEl("btn-ambiguous-start").click();
    await new Promise((r) => setTimeout(r, 25));
    expect(startBodies.length).toBe(1);
    expect(startBodies[0]!.target).toEqual({ kind: "discovered", id: "sess_a", pin: "pin_a_gen5" });
    expect(startBodies[0]!.previewId).toBeUndefined();

    // H6 invariant: if identityHash changes (different inode), MUST mark stale rather than adopt
    gen = 6;
    identHash = "ident_DIFFERENT_INODE";
    await h.api.fetchSessions();
    expect(h.api.getState().pinnedSessionStale).toBe(true);
    expect(h.api.getState().pinnedSessionKey).toBe("pin_a_gen5");
  });

  test("Bug 3B: pollNonceBind falls back to data.id and fetchSessions() when pin rotated before match", async () => {
    const html = renderLauncherPickerHtml({
      launcherToken: "legacy-tok",
      workspaceName: "peekfeed",
      tunnelAvailable: true,
    });

    // Scenario 1: currentSessions already rotated to pin_b_gen2 while bind returns old pin_b_gen1 + id sess_b
    let sessionsGen = 1;
    const h = createPickerHarness({
      html,
      fetchImpl: async (url) => {
        if (url === "/api/launcher/active") return { ok: true, status: 200, json: async () => ({ active: false }) };
        if (url === "/api/launcher/consents") return { ok: true, status: 200, json: async () => ({ consents: [] }) };
        if (url === "/api/launcher/sessions") {
          return {
            ok: true,
            status: 200,
            json: async () => ({
              ambiguous: true,
              ambiguousPins: [`pin_a_g${sessionsGen}`, `pin_b_g${sessionsGen}`],
              sessions: [
                { id: "sess_a", pin: `pin_a_g${sessionsGen}`, agent: "claude", title: "Alpha", updatedAt: Date.now() - 2000, matchesWorkspace: true },
                { id: "sess_b", pin: `pin_b_g${sessionsGen}`, agent: "codex", title: "Beta", updatedAt: Date.now() - 3000, matchesWorkspace: true },
              ],
            }),
          };
        }
        if (url === "/api/launcher/bind") {
          return { ok: true, status: 200, json: async () => ({ nonce: "pf-bind-rot", command: "echo pf-bind-rot" }) };
        }
        if (url === "/api/launcher/bind/pf-bind-rot") {
          return { ok: true, status: 200, json: async () => ({ matched: true, status: "matched", pin: "pin_b_g1", id: "sess_b" }) };
        }
        return { ok: false, status: 404, json: async () => ({}) };
      },
    });

    await new Promise((r) => setTimeout(r, 25));
    h.getEl("btn-nonce-bind").click();
    await new Promise((r) => setTimeout(r, 25));

    // Background refresh rotates pins to gen2 before bind poll returns gen1 pin
    sessionsGen = 2;
    await h.api.fetchSessions();

    await h.api.pollNonceBind();
    expect(h.api.getState().explicitlySelectedKey).toBe("pin_b_g2");
    expect(h.api.getState().pinnedSessionKey).toBe("pin_b_g2");
    expect(h.getEl("btn-ambiguous-start").disabled).toBe(false);
    expect(h.getEl("nonce-status-text").textContent).toBe("対象セッションを特定しました。");

    // Scenario 2: matched session is not in currentSessions yet -> awaits fetchSessions() then matches by id
    let fetchSessionsCalls = 0;
    const h2 = createPickerHarness({
      html,
      fetchImpl: async (url) => {
        if (url === "/api/launcher/active") return { ok: true, status: 200, json: async () => ({ active: false }) };
        if (url === "/api/launcher/consents") return { ok: true, status: 200, json: async () => ({ consents: [] }) };
        if (url === "/api/launcher/sessions") {
          fetchSessionsCalls += 1;
          if (fetchSessionsCalls === 1) {
            return {
              ok: true,
              status: 200,
              json: async () => ({
                ambiguous: true,
                ambiguousPins: ["pin_a_old", "pin_x_old"],
                sessions: [
                  { id: "sess_a", pin: "pin_a_old", agent: "claude", title: "Alpha", updatedAt: Date.now() - 2000, matchesWorkspace: true },
                ],
              }),
            };
          }
          return {
            ok: true,
            status: 200,
            json: async () => ({
              ambiguous: false,
              focus: "pin_c_fresh",
              sessions: [
                { id: "sess_c", pin: "pin_c_fresh", agent: "codex", title: "Charlie", updatedAt: Date.now() - 1000, matchesWorkspace: true },
              ],
            }),
          };
        }
        if (url === "/api/launcher/bind") {
          return { ok: true, status: 200, json: async () => ({ nonce: "pf-bind-refetch", command: "echo pf-bind-refetch" }) };
        }
        if (url === "/api/launcher/bind/pf-bind-refetch") {
          return { ok: true, status: 200, json: async () => ({ matched: true, status: "matched", pin: "pin_c_old", id: "sess_c" }) };
        }
        return { ok: false, status: 404, json: async () => ({}) };
      },
    });

    await new Promise((r) => setTimeout(r, 25));
    h2.getEl("btn-nonce-bind").click();
    await new Promise((r) => setTimeout(r, 25));
    await h2.api.pollNonceBind();
    expect(fetchSessionsCalls).toBe(2);
    expect(h2.api.getState().explicitlySelectedKey).toBe("pin_c_fresh");
    expect(h2.api.getState().pinnedSessionKey).toBe("pin_c_fresh");
  });

  test("Bug 4: Guest long-poll handles HTTP 410 stream termination and avoids 50ms retry storm on 5xx / network errors", async () => {
    // 4A: HTTP 410 stream_expired -> transitions to expired, updates g-wait, stops polling
    const hExpired = createGuestHarness({
      fetchImpl: async (url) => {
        if (url.startsWith("/api/stream/events")) {
          return { ok: false, status: 410, json: async () => ({ error: "stream_expired", reason: "stream_expired" }) };
        }
        return { ok: true, status: 200, json: async () => ({ state: "active", events: [] }) };
      },
    });
    hExpired.api.setGuestAuth("g1", "tok1");
    hExpired.api.enterLive();
    hExpired.api.setSseErrored(true);
    hExpired.scheduledTimeouts.length = 0;

    await hExpired.api.pollIncrementalEvents({ waitMs: 20000 });
    expect(hExpired.api.getState().streamState).toBe("expired");
    expect(hExpired.getEl("g-status-text").textContent).toBe("EXPIRED");
    expect(hExpired.getEl("g-wait").textContent).toBe("共有期限が終了しました");
    expect(hExpired.scheduledTimeouts.filter((t) => t.ms === 50).length).toBe(0);
    expect(hExpired.api.getState().fallbackPollTimer).toBeNull();

    // 4B: HTTP 410 stream_stopped -> transitions to stopped, updates g-wait, stops polling
    const hStopped = createGuestHarness({
      fetchImpl: async (url) => {
        if (url.startsWith("/api/stream/events")) {
          return { ok: false, status: 410, json: async () => ({ error: "share_replaced", reason: "share_replaced" }) };
        }
        return { ok: true, status: 200, json: async () => ({ state: "active", events: [] }) };
      },
    });
    hStopped.api.setGuestAuth("g2", "tok2");
    hStopped.api.enterLive();
    hStopped.api.setSseErrored(true);
    hStopped.scheduledTimeouts.length = 0;

    await hStopped.api.pollIncrementalEvents({ waitMs: 20000 });
    expect(hStopped.api.getState().streamState).toBe("stopped");
    expect(hStopped.getEl("g-status-text").textContent).toBe("STOPPED");
    expect(hStopped.getEl("g-wait").textContent).toBe("共有が終了しました");
    expect(hStopped.scheduledTimeouts.filter((t) => t.ms === 50).length).toBe(0);

    // 4C: HTTP 503 and network errors do NOT schedule 50ms immediate re-arm; HTTP 200 DOES
    let pollMode: "503" | "network" | "200" = "503";
    const hErr = createGuestHarness({
      fetchImpl: async (url) => {
        if (url.startsWith("/api/stream/events") && url.includes("waitMs=")) {
          if (pollMode === "503") {
            return { ok: false, status: 503, json: async () => ({ error: "unavailable" }) };
          }
          if (pollMode === "network") {
            throw new Error("synthetic network disconnect");
          }
          return { ok: true, status: 200, json: async () => ({ events: [], nextCursor: 0 }) };
        }
        return { ok: true, status: 200, json: async () => ({ state: "active", events: [], nextCursor: 0 }) };
      },
    });
    hErr.api.setGuestAuth("g3", "tok3");
    hErr.api.enterLive();
    hErr.api.setSseErrored(true);
    hErr.scheduledTimeouts.length = 0;

    await hErr.api.pollIncrementalEvents({ waitMs: 20000 });
    expect(hErr.api.getState().streamState).toBe("active");
    expect(hErr.scheduledTimeouts.filter((t) => t.ms === 50).length).toBe(0);

    pollMode = "network";
    await hErr.api.pollIncrementalEvents({ waitMs: 20000 });
    expect(hErr.scheduledTimeouts.filter((t) => t.ms === 50).length).toBe(0);

    pollMode = "200";
    await hErr.api.pollIncrementalEvents({ waitMs: 20000 });
    expect(hErr.scheduledTimeouts.filter((t) => t.ms === 50).length).toBe(1);
  });

  test("Bug 5: resyncAfterDisclosureChange replaces server-updated payloads on existing seqs while normal dedup still skips duplicates", async () => {
    let serverWidened = false;
    const h = createGuestHarness({
      fetchImpl: async (url) => {
        if (url === "/api/stream/status") {
          return {
            ok: true,
            status: 200,
            json: async () => ({
              state: "active",
              disclosure: { level: "activity_plus_chat" },
              allowedGuestViews: ["all", "chat_only", "activity_only"],
              activeFiles: [],
            }),
          };
        }
        if (url.startsWith("/api/stream/events")) {
          const events = serverWidened
            ? [
                // Older revision of sub_1 (seq 2) must NOT overwrite latest revision (seq 5)
                { id: "sub_1", seq: 2, kind: "subagent_summary", ts: 200, payload: { title: "old rev" }, redactions: [] },
                // Latest revision of sub_1 (seq 5) now has widened transcript + updated redactions
                {
                  id: "sub_1",
                  seq: 5,
                  kind: "subagent_summary",
                  ts: 500,
                  payload: { title: "Worker", transcript: "Full approved transcript" },
                  redactions: [{ kind: "token", count: 1 }],
                },
                // Attachment on chat event (seq 6) approved with url
                {
                  id: "chat_att",
                  seq: 6,
                  kind: "chat",
                  ts: 600,
                  payload: {
                    role: "assistant",
                    text: "Screenshot",
                    attachments: [{ id: "att_1", name: "shot.png", url: "/api/stream/attachments/att_1" }],
                  },
                  redactions: [],
                },
                // No-id event at seq 7 with updated payload
                {
                  seq: 7,
                  kind: "activity",
                  ts: 700,
                  payload: { summary: "Updated no-id summary", detail: "revealed" },
                  redactions: [{ kind: "env", count: 2 }],
                },
              ]
            : [];
          return { ok: true, status: 200, json: async () => ({ events, nextCursor: 7 }) };
        }
        return { ok: true, status: 200, json: async () => ({}) };
      },
    });

    h.api.setGuestAuth("g5", "tok5");
    h.api.setDisclosureLevel("activity_plus_chat");

    // Seed initial client state with older/restricted payloads at seq 5, 6, 7
    expect(
      h.api.addEventDedup({
        id: "sub_1",
        seq: 5,
        kind: "subagent_summary",
        ts: 500,
        payload: { title: "Worker" },
        redactions: [],
      }),
    ).toBe(true);
    expect(
      h.api.addEventDedup({
        id: "chat_att",
        seq: 6,
        kind: "chat",
        ts: 600,
        payload: { role: "assistant", text: "Screenshot", attachments: [{ id: "att_1", name: "shot.png" }] },
        redactions: [],
      }),
    ).toBe(true);
    expect(
      h.api.addEventDedup({
        seq: 7,
        kind: "activity",
        ts: 700,
        payload: { summary: "Initial no-id summary" },
        redactions: [],
      }),
    ).toBe(true);

    // Normal SSE/poll dedup (replaceSameSeq = false) MUST still drop same-seq updates
    expect(
      h.api.addEventDedup({
        id: "sub_1",
        seq: 5,
        kind: "subagent_summary",
        ts: 500,
        payload: { title: "Should be ignored on normal dedup" },
        redactions: [],
      }),
    ).toBe(false);
    expect(
      h.api.addEventDedup({
        seq: 7,
        kind: "activity",
        ts: 700,
        payload: { summary: "Should be ignored on normal dedup" },
        redactions: [],
      }),
    ).toBe(false);

    // Now run resyncAfterDisclosureChange -> MUST replace same-seq payloads & redactions
    serverWidened = true;
    await h.api.resyncAfterDisclosureChange();

    const recs = h.api.getState().received;
    expect(recs.length).toBe(3);

    const sub = recs.find((e) => e.id === "sub_1")!;
    expect((sub.payload as Record<string, unknown>).title).toBe("Worker");
    expect((sub.payload as Record<string, unknown>).transcript).toBe("Full approved transcript");
    expect(sub.redactions).toEqual([{ kind: "token", count: 1 }]);

    const chat = recs.find((e) => e.id === "chat_att")!;
    const atts = (chat.payload as { attachments: Array<Record<string, unknown>> }).attachments;
    expect(atts[0]!.url).toBe("/api/stream/attachments/att_1");

    const noId = recs.find((e) => e.id == null)!;
    expect((noId.payload as Record<string, unknown>).summary).toBe("Updated no-id summary");
    expect((noId.payload as Record<string, unknown>).detail).toBe("revealed");
    expect(noId.redactions).toEqual([{ kind: "env", count: 2 }]);
  });

  test("Bug 6: sendKnock disables #btn-knock before fetch (no double-submit) and pollApproval retries 5xx/network errors and handles terminal 403/404", async () => {
    // 6A: Double-click guard + network error recovery on sendKnock
    let knockCalls = 0;
    let releaseKnock!: () => void;
    const knockHold = new Promise<void>((r) => {
      releaseKnock = r;
    });
    let failKnock = true;

    const h1 = createGuestHarness({
      fetchImpl: async (url) => {
        if (url === "/api/knock") {
          knockCalls += 1;
          if (knockCalls === 1) await knockHold;
          if (failKnock) throw new Error("synthetic network failure");
          return { ok: true, status: 200, json: async () => ({ guestId: "g_k1", guestToken: "t_k1", state: "pending" }) };
        }
        return { ok: true, status: 200, json: async () => ({ state: "pending", streamState: "active" }) };
      },
    });

    const p1 = h1.api.sendKnock("Alice");
    // Button is disabled immediately BEFORE fetch resolves, so second call is a no-op
    expect(h1.getEl("btn-knock").disabled).toBe(true);
    const p2 = h1.api.sendKnock("Alice");
    releaseKnock();
    await Promise.all([p1, p2]);
    expect(knockCalls).toBe(1);
    // Network failure re-enables button and displays error
    expect(h1.getEl("btn-knock").disabled).toBe(false);
    expect(h1.getEl("knock-msg").textContent).toContain("接続できませんでした");

    // 6B: pollApproval retries 503 and network errors with 2000ms backoff, then enters live on approval
    let statusStep = 0;
    const h2 = createGuestHarness({
      fetchImpl: async (url) => {
        if (url === "/api/knock/g_retry/status") {
          statusStep += 1;
          if (statusStep === 1) return { ok: false, status: 503, json: async () => ({ error: "busy" }) };
          if (statusStep === 2) throw new Error("transient disconnect");
          return { ok: true, status: 200, json: async () => ({ state: "approved", streamState: "active" }) };
        }
        return { ok: true, status: 200, json: async () => ({ state: "active", events: [], nextCursor: 0 }) };
      },
    });
    h2.api.setGuestAuth("g_retry", "t_retry");
    h2.getEl("btn-knock").disabled = true;

    // Step 1: 503 -> schedules 2000ms retry
    await h2.api.pollApproval();
    expect(h2.scheduledTimeouts.length).toBe(1);
    expect(h2.scheduledTimeouts[0]!.ms).toBe(2000);
    expect(h2.api.getState().liveStarted).toBe(false);

    // Step 2: network error -> schedules 2000ms retry
    await h2.api.pollApproval();
    expect(h2.scheduledTimeouts.length).toBe(2);
    expect(h2.scheduledTimeouts[1]!.ms).toBe(2000);
    expect(h2.api.getState().liveStarted).toBe(false);

    // Step 3: 200 approved -> enters live!
    await h2.api.pollApproval();
    expect(h2.api.getState().liveStarted).toBe(true);

    // 6C: pollApproval on terminal 403 and 404 shows error, re-enables #btn-knock, and stops polling
    for (const terminalStatus of [403, 404] as const) {
      const hTerm = createGuestHarness({
        fetchImpl: async () => ({ ok: false, status: terminalStatus, json: async () => ({ error: "denied" }) }),
      });
      hTerm.api.setGuestAuth("g_term", "t_term");
      hTerm.getEl("btn-knock").disabled = true;
      await hTerm.api.pollApproval();
      expect(hTerm.getEl("btn-knock").disabled).toBe(false);
      expect(hTerm.getEl("knock-msg").textContent).toContain(String(terminalStatus));
      expect(hTerm.scheduledTimeouts.length).toBe(0);
    }
  });

  test("Bug 7: markdown isFenceClose and matchHeading run in linear O(n) time without ReDoS on 100KB adversarial inputs", () => {
    const headingAdversarial = "# a" + " ".repeat(99990) + "b";
    const headingTrailingHashAdversarial = "# a" + " ".repeat(99990) + "###";
    const fenceAdversarial = "```\n" + "a" + " ".repeat(99990) + "b\n```";
    const fenceSpacesAdversarial = "```\n" + " ".repeat(99990) + "\n```";

    const t0 = performance.now();
    const hOut = renderSafeMarkdown(headingAdversarial);
    const hMs = performance.now() - t0;
    expect(hMs).toBeLessThan(150);
    expect(hOut).toContain("<h1>a");
    expect(hOut).toContain("b</h1>");

    const t1 = performance.now();
    const hHashOut = renderSafeMarkdown(headingTrailingHashAdversarial);
    const hHashMs = performance.now() - t1;
    expect(hHashMs).toBeLessThan(150);
    expect(hHashOut).toContain("<h1>a</h1>");

    const t2 = performance.now();
    const fOut = renderSafeMarkdown(fenceAdversarial);
    const fMs = performance.now() - t2;
    expect(fMs).toBeLessThan(150);
    expect(fOut).toContain("<pre");
    expect(fOut).toContain("b</code></pre>");

    const t3 = performance.now();
    const fSpacesOut = renderSafeMarkdown(fenceSpacesAdversarial);
    const fSpacesMs = performance.now() - t3;
    expect(fSpacesMs).toBeLessThan(150);
    expect(fSpacesOut).toContain("<pre");

    // Edge cases preserve exact heading & fence semantics
    expect(renderSafeMarkdown("# C#")).toContain("<h1>C#</h1>");
    expect(renderSafeMarkdown("   ### Foo   ###   ")).toContain("<h3>Foo</h3>");
    expect(renderSafeMarkdown("# ###")).toContain("<h1>###</h1>");
    expect(renderSafeMarkdown("####### Not a heading")).not.toContain("<h");
    expect(renderSafeMarkdown("    # Four leading spaces")).not.toContain("<h1>");
    expect(renderSafeMarkdown("```\ncode\n   ```   ")).toContain("code</code></pre>");
    expect(renderSafeMarkdown("```\ncode\n    ```\nstill inside\n```")).toContain("still inside");
  });
});
